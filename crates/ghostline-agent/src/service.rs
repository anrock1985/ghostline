//! Управляющий сервер агента: именованный канал `\\.\pipe\ghostline-agent`.
//!
//! Каждое подключение внешнего приложения обслуживается отдельным потоком:
//! запросы читаются последовательно, ответы и события пишет отдельный поток,
//! чтобы медленное приложение не блокировало поток сессии. Несколько
//! приложений могут управлять одними и теми же сессиями и получать одни и те
//! же события.

use crate::client::{Outcome, SessionConfig, SessionRequest, SessionShared, start_session};
use crate::event::EventBus;
use crate::tools::Tools;
use ghostline_proto::control::{
    AGENT_CAP_COMMANDS, AGENT_CAP_LAUNCH, AGENT_CAP_LOGIN, AGENT_CAP_RELOGIN, AGENT_CAP_SNAPSHOT,
    AGENT_CAP_WORLD_EVENTS, ControlHeader, ControlMessage, LaunchSettings, LoginRequest,
    SessionEvent, SessionSummary, Status,
};
use ghostline_proto::control::{CONTROL_HEADER_LEN, CONTROL_VERSION};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Настройки агента, общие для всех сессий.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub version: String,
    pub tools: Tools,
    pub log_dir: PathBuf,
    pub backend: u32,
    pub pipe_name: String,
}

impl AgentConfig {
    pub const fn capabilities() -> u32 {
        AGENT_CAP_LAUNCH
            | AGENT_CAP_LOGIN
            | AGENT_CAP_COMMANDS
            | AGENT_CAP_WORLD_EVENTS
            | AGENT_CAP_SNAPSHOT
            | AGENT_CAP_RELOGIN
    }
}

struct SessionEntry {
    settings: LaunchSettings,
    shared: Arc<SessionShared>,
    tx: Sender<SessionRequest>,
}

/// Состояние агента: сессии и шина событий.
pub struct Agent {
    config: AgentConfig,
    bus: Arc<EventBus>,
    sessions: Mutex<BTreeMap<u32, SessionEntry>>,
    next_id: AtomicU32,
    shutting_down: AtomicBool,
}

impl Agent {
    pub fn new(config: AgentConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            bus: Arc::new(EventBus::new()),
            sessions: Mutex::new(BTreeMap::new()),
            next_id: AtomicU32::new(1),
            shutting_down: AtomicBool::new(false),
        })
    }

    pub fn config(&self) -> &AgentConfig {
        &self.config
    }

    /// Запускает клиент, ставит адаптер и ждёт готовности сессии.
    pub fn launch(&self, settings: LaunchSettings) -> ControlMessage {
        if self.shutting_down.load(Ordering::Relaxed) {
            return ControlMessage::LaunchAck {
                session_id: 0,
                status: Status::Busy as u32,
                pid: 0,
                message: "агент завершает работу".to_owned(),
            };
        }
        let settings = settings.normalized();
        // `backend` в запросе: 0 — как у агента, 1 — engine_packet, 2 — none.
        // Проверенный режим агента остаётся значением по умолчанию, чтобы
        // приложение могло не знать о флагах запуска.
        let backend = match settings.backend {
            0 => self.config.backend,
            1 => 1,
            2 => 0,
            other => {
                return ControlMessage::LaunchAck {
                    session_id: 0,
                    status: Status::InvalidRequest as u32,
                    pid: 0,
                    message: format!("backend={other}: допустимы 0 (как у агента), 1, 2"),
                };
            }
        };
        let session_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let shared = Arc::new(SessionShared::new(session_id, &settings.login.user));
        let log_dir = if settings.log_dir.trim().is_empty() {
            self.config.log_dir.clone()
        } else {
            PathBuf::from(settings.log_dir.trim())
        };
        let config = Arc::new(SessionConfig {
            tools: self.config.tools.clone(),
            log_dir,
            backend,
        });
        let (ready_tx, ready_rx) = mpsc::channel();
        let tx = start_session(
            settings.clone(),
            config,
            self.bus.clone(),
            shared.clone(),
            ready_tx,
        );

        let timeout =
            Duration::from_millis(u64::from(settings.attach_timeout_ms)) + Duration::from_secs(120);
        match ready_rx.recv_timeout(timeout) {
            Ok(Ok(pid)) => {
                self.sessions.lock().expect("сессии").insert(
                    session_id,
                    SessionEntry {
                        settings,
                        shared,
                        tx,
                    },
                );
                ControlMessage::LaunchAck {
                    session_id,
                    status: Status::Ok as u32,
                    pid,
                    message: String::new(),
                }
            }
            Ok(Err(message)) => ControlMessage::LaunchAck {
                session_id: 0,
                status: Status::LaunchFailed as u32,
                pid: 0,
                message,
            },
            Err(_) => {
                let _ = tx.send(SessionRequest::Stop);
                ControlMessage::LaunchAck {
                    session_id: 0,
                    status: Status::Transport as u32,
                    pid: 0,
                    message: "сессия не сообщила о готовности вовремя".to_owned(),
                }
            }
        }
    }

    pub fn close(&self, session_id: u32) -> ControlMessage {
        let outcome = self.request_session(session_id, |reply| SessionRequest::Close { reply });
        // Поток сессии завершается на любом ответе на `Close`; запись без
        // владельца не должна оставаться в списке. PID и причина ошибки уже
        // переданы приложению в `CloseAck`.
        self.sessions.lock().expect("сессии").remove(&session_id);
        match outcome {
            Ok(outcome) if outcome.is_ok() => ControlMessage::CloseAck {
                session_id,
                status: Status::Ok as u32,
                message: String::new(),
            },
            Ok(outcome) => ControlMessage::CloseAck {
                session_id,
                status: outcome.status as u32,
                message: outcome.message,
            },
            Err(message) => ControlMessage::CloseAck {
                session_id,
                status: Status::UnknownSession as u32,
                message,
            },
        }
    }

    pub fn relogin(&self, session_id: u32, request: LoginRequest) -> ControlMessage {
        let (settings, tx) = {
            let sessions = self.sessions.lock().expect("сессии");
            let Some(entry) = sessions.get(&session_id) else {
                return ControlMessage::ReloginAck {
                    session_id,
                    status: Status::UnknownSession as u32,
                    pid: 0,
                    message: format!("сессия {session_id} не найдена"),
                };
            };
            (entry.settings.clone(), entry.tx.clone())
        };
        let (reply_tx, reply_rx) = mpsc::channel();
        let _ = tx.send(SessionRequest::Close { reply: reply_tx });
        let _ = reply_rx.recv_timeout(Duration::from_secs(10));
        let _ = tx.send(SessionRequest::Stop);
        self.sessions.lock().expect("сессии").remove(&session_id);

        // Пустые реквизиты означают «повторить прежний вход»: так приложение
        // может перезапустить клиент, не храня пароль повторно.
        let mut relaunch = settings;
        if request.is_complete() {
            relaunch.login = request;
        }
        match self.launch(relaunch) {
            ControlMessage::LaunchAck {
                session_id: new_id,
                status,
                pid,
                message,
            } => ControlMessage::ReloginAck {
                session_id: new_id,
                status,
                pid,
                message,
            },
            other => ControlMessage::ReloginAck {
                session_id,
                status: Status::Transport as u32,
                pid: 0,
                message: format!("неожиданный ответ запуска: {other:?}"),
            },
        }
    }

    pub fn login(&self, session_id: u32, request: LoginRequest) -> ControlMessage {
        match self.request_session(session_id, |reply| SessionRequest::Login { request, reply }) {
            Ok(outcome) => ControlMessage::LoginAck {
                session_id,
                status: outcome.status as u32,
                message: outcome.message,
            },
            Err(message) => ControlMessage::LoginAck {
                session_id,
                status: Status::UnknownSession as u32,
                message,
            },
        }
    }

    pub fn command(
        &self,
        session_id: u32,
        command_id: u32,
        command: ghostline_proto::control::Command,
    ) -> ControlMessage {
        match self.request_session(session_id, |reply| SessionRequest::Command {
            command_id,
            command,
            reply,
        }) {
            Ok(outcome) => ControlMessage::CommandAck {
                session_id,
                command_id,
                status: outcome.status as u32,
                message: outcome.message,
            },
            Err(message) => ControlMessage::CommandAck {
                session_id,
                command_id,
                status: Status::UnknownSession as u32,
                message,
            },
        }
    }

    pub fn query_world(&self, session_id: u32) -> ControlMessage {
        let entry = {
            let sessions = self.sessions.lock().expect("сессии");
            sessions.get(&session_id).map(|entry| entry.tx.clone())
        };
        let Some(tx) = entry else {
            return ControlMessage::Error {
                code: Status::UnknownSession as u32,
                related_seq: 0,
                message: format!("сессия {session_id} не найдена"),
            };
        };
        let (reply_tx, reply_rx) = mpsc::channel();
        if tx
            .send(SessionRequest::QueryWorld { reply: reply_tx })
            .is_err()
        {
            return ControlMessage::Error {
                code: Status::NotReady as u32,
                related_seq: 0,
                message: "поток сессии завершился".to_owned(),
            };
        }
        match reply_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(snapshot) => ControlMessage::WorldSnapshot {
                session_id,
                snapshot,
            },
            Err(_) => ControlMessage::Error {
                code: Status::Busy as u32,
                related_seq: 0,
                message: "сессия не ответила на запрос мира".to_owned(),
            },
        }
    }

    pub fn list(&self) -> ControlMessage {
        let sessions = self.sessions.lock().expect("сессии");
        let summaries = sessions
            .iter()
            .map(|(id, entry)| SessionSummary {
                session_id: *id,
                pid: entry.shared.pid(),
                phase: entry.shared.phase() as u8,
                character_name: entry.shared.character(),
                account: entry.shared.account(),
            })
            .collect();
        ControlMessage::ListSessionsAck {
            sessions: summaries,
        }
    }

    fn request_session(
        &self,
        session_id: u32,
        build: impl FnOnce(Sender<Outcome>) -> SessionRequest,
    ) -> Result<Outcome, String> {
        let tx = {
            let sessions = self.sessions.lock().expect("сессии");
            sessions
                .get(&session_id)
                .map(|entry| entry.tx.clone())
                .ok_or_else(|| format!("сессия {session_id} не найдена"))?
        };
        let (reply_tx, reply_rx) = mpsc::channel();
        tx.send(build(reply_tx))
            .map_err(|_| "поток сессии завершился".to_owned())?;
        reply_rx
            .recv_timeout(Duration::from_secs(15))
            .map_err(|_| "сессия не ответила вовремя".to_owned())
    }

    /// Останавливает все клиенты при завершении агента.
    ///
    /// Потоки сессий получают `Stop`, но агент не ждёт их планирования: при
    /// выходе процесса клиенты должны быть закрыты гарантированно, поэтому
    /// завершение процессов выполняется здесь же по известным PID.
    pub fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::Relaxed);
        let entries: Vec<(Sender<SessionRequest>, u32)> = self
            .sessions
            .lock()
            .expect("сессии")
            .values()
            .map(|entry| (entry.tx.clone(), entry.shared.pid()))
            .collect();
        for (tx, pid) in entries {
            let _ = tx.send(SessionRequest::Stop);
            if pid != 0 {
                let _ = crate::launch::terminate_process(pid, Duration::from_secs(5));
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    pub fn subscribe(&self) -> std::sync::mpsc::Receiver<ControlMessage> {
        self.bus.subscribe()
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn publish(&self, message: &ControlMessage) {
        self.bus.publish(message);
    }
}

/// Читает один управляющий кадр из байтового канала.
#[cfg_attr(not(windows), allow(dead_code))]
fn read_frame(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut header_bytes = [0_u8; CONTROL_HEADER_LEN];
    reader.read_exact(&mut header_bytes)?;
    let header = ControlHeader::from_bytes(&header_bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let mut frame = header.to_bytes().to_vec();
    let payload_len = header.payload_len as usize;
    let mut payload = vec![0_u8; payload_len];
    reader.read_exact(&mut payload)?;
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Обслуживает одно управляющее соединение.
#[cfg_attr(not(windows), allow(dead_code))]
fn handle_connection(agent: Arc<Agent>, pipe: std::fs::File) {
    // Ответ несёт `seq` запроса: внешнее приложение может сопоставлять
    // ответы без разбора полей.
    // Ограниченная очередь защищает агент от приложения, которое перестало
    // читать: ответы ждут места (обратное давление), а события при переполнении
    // отбрасываются — состояние всегда можно получить через `QueryWorld`.
    const OUT_QUEUE: usize = 4096;
    let (out_tx, out_rx) = mpsc::sync_channel::<(u32, ControlMessage)>(OUT_QUEUE);
    let alive = Arc::new(AtomicBool::new(true));
    let mut reader = match pipe.try_clone() {
        Ok(file) => file,
        Err(_) => return,
    };

    let writer_alive = alive.clone();
    let mut writer_pipe = pipe;
    std::thread::spawn(move || {
        while let Ok((seq, message)) = out_rx.recv() {
            let Ok(frame) = message.encode_frame(0, seq) else {
                continue;
            };
            if writer_pipe.write_all(&frame).is_err() {
                break;
            }
            let _ = writer_pipe.flush();
        }
        writer_alive.store(false, Ordering::Relaxed);
    });

    let events = agent.subscribe();
    let forward_tx = out_tx.clone();
    let forward_alive = alive.clone();
    std::thread::spawn(move || {
        // Потерянные при переполнении события нельзя скрывать: приложение
        // должно узнать, что модель мира устарела, и обновить её запросом.
        let mut dropped: BTreeMap<u32, u64> = BTreeMap::new();
        while forward_alive.load(Ordering::Relaxed) {
            match events.recv_timeout(Duration::from_millis(100)) {
                Ok(message) => {
                    // События самостоятельны: `seq = 0`, различать их нужно по
                    // `SessionEvent` и `session_id`.
                    match forward_tx.try_send((0, message)) {
                        Ok(()) => {}
                        Err(mpsc::TrySendError::Full(message)) => {
                            if let ControlMessage::SessionEvent { session_id, .. } = &message.1 {
                                *dropped.entry(*session_id).or_insert(0) += 1;
                            }
                            continue;
                        }
                        Err(mpsc::TrySendError::Disconnected(_)) => break,
                    }
                    for (session_id, count) in std::mem::take(&mut dropped) {
                        let warning = ControlMessage::SessionEvent {
                            session_id,
                            event: SessionEvent::Error {
                                code: Status::Busy as u32,
                                message: format!(
                                    "приложение не читало канал: потеряно событий {count}; \
                                     обновите мир через QueryWorld"
                                ),
                            },
                        };
                        let _ = forward_tx.try_send((0, warning));
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });

    loop {
        let frame = match read_frame(&mut reader) {
            Ok(frame) => frame,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(error) => {
                let _ = out_tx.send((
                    0,
                    ControlMessage::Error {
                        code: Status::InvalidRequest as u32,
                        related_seq: 0,
                        message: format!("кадр управления не прочитан: {error}"),
                    },
                ));
                break;
            }
        };
        let (header, message) = match ControlMessage::decode_frame(&frame) {
            Ok(decoded) => decoded,
            Err(error) => {
                let _ = out_tx.send((
                    0,
                    ControlMessage::Error {
                        code: Status::InvalidRequest as u32,
                        related_seq: 0,
                        message: error.to_string(),
                    },
                ));
                continue;
            }
        };
        let reply = dispatch(&agent, message);
        if out_tx.send((header.seq, reply)).is_err() {
            break;
        }
    }

    alive.store(false, Ordering::Relaxed);
}

#[cfg_attr(not(windows), allow(dead_code))]
fn dispatch(agent: &Arc<Agent>, message: ControlMessage) -> ControlMessage {
    match message {
        ControlMessage::Hello {
            client_protocol, ..
        } => {
            let capabilities = AgentConfig::capabilities();
            if client_protocol != CONTROL_VERSION {
                return ControlMessage::Error {
                    code: Status::InvalidRequest as u32,
                    related_seq: 0,
                    message: format!(
                        "версия управляющего протокола {client_protocol} не поддерживается \
                         (нужна {CONTROL_VERSION})"
                    ),
                };
            }
            ControlMessage::HelloAck {
                protocol: CONTROL_VERSION,
                abi: ghostline_proto::ABI_VERSION,
                agent_version: agent.config().version.clone(),
                capabilities,
                session_count: agent
                    .sessions
                    .lock()
                    .expect("сессии")
                    .len()
                    .min(usize::from(u16::MAX)) as u16,
            }
        }
        ControlMessage::LaunchClient { settings } => agent.launch(settings),
        ControlMessage::CloseClient { session_id } => agent.close(session_id),
        ControlMessage::Login {
            session_id,
            request,
        } => agent.login(session_id, request),
        ControlMessage::Relogin {
            session_id,
            request,
        } => agent.relogin(session_id, request),
        ControlMessage::Command {
            session_id,
            command_id,
            command,
        } => agent.command(session_id, command_id, command),
        ControlMessage::ListSessions => agent.list(),
        ControlMessage::QueryWorld { session_id } => agent.query_world(session_id),
        other => {
            let error = ControlMessage::Error {
                code: Status::InvalidRequest as u32,
                related_seq: 0,
                message: format!("агент не принимает кадр вида 0x{:04x}", other.kind() as u16),
            };
            agent.publish(&error);
            error
        }
    }
}

/// Запускает управляющий сервер и не возвращает управление.
#[cfg(windows)]
pub fn serve(agent: Arc<Agent>) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use winapi::um::namedpipeapi::ConnectNamedPipe;
    const ERROR_PIPE_CONNECTED: u32 = 535;

    loop {
        let pipe = create_control_pipe(&agent.config().pipe_name)?;
        let connected =
            unsafe { ConnectNamedPipe(pipe.as_raw_handle() as _, std::ptr::null_mut()) };
        if connected == 0
            && unsafe { winapi::um::errhandlingapi::GetLastError() } != ERROR_PIPE_CONNECTED
        {
            continue;
        }
        let agent = agent.clone();
        std::thread::spawn(move || handle_connection(agent, pipe));
    }
}

#[cfg(not(windows))]
pub fn serve(_agent: Arc<Agent>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "управляющий канал поддерживается только на Windows",
    ))
}

#[cfg(windows)]
fn create_control_pipe(name: &str) -> io::Result<std::fs::File> {
    use std::os::windows::io::FromRawHandle;
    use winapi::shared::minwindef::HLOCAL;
    use winapi::shared::sddl::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use winapi::um::handleapi::INVALID_HANDLE_VALUE;
    use winapi::um::minwinbase::SECURITY_ATTRIBUTES;
    use winapi::um::namedpipeapi::CreateNamedPipeW;
    use winapi::um::winbase::LocalFree;
    use winapi::um::winbase::{
        PIPE_ACCESS_DUPLEX, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
        PIPE_WAIT,
    };

    // Локальное приложение может работать без прав администратора, поэтому
    // канал доступен всем локальным пользователям и помечен низкой целостностью
    // (запись разрешена процессам среднего уровня). Удалённые клиенты запрещены.
    let sddl: Vec<u16> = "D:(A;;GA;;;WD)S:(ML;;NW;;;LW)\0".encode_utf16().collect();
    let mut descriptor = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let handle = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            &mut attributes,
        )
    };
    unsafe { LocalFree(descriptor as HLOCAL) };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { std::fs::File::from_raw_handle(handle as _) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_frame_requires_exact_payload() {
        let message = ControlMessage::Hello {
            client_protocol: CONTROL_VERSION,
            client_abi: 1,
            client_flags: 0,
        };
        let frame = message.encode_frame(0, 3).expect("кадр");
        let mut reader = std::io::Cursor::new(frame.clone());
        let parsed = read_frame(&mut reader).expect("кадр прочитан");
        assert_eq!(parsed, frame);

        let mut truncated = std::io::Cursor::new(frame[..frame.len() - 1].to_vec());
        assert!(read_frame(&mut truncated).is_err());
    }

    #[test]
    fn dispatch_rejects_unknown_client_protocol() {
        let config = AgentConfig {
            version: "test".to_owned(),
            tools: Tools::from_dir(std::env::temp_dir()),
            log_dir: std::env::temp_dir(),
            backend: 0,
            pipe_name: r"\\.\pipe\ghostline-test".to_owned(),
        };
        let agent = Agent::new(config);
        let reply = dispatch(
            &agent,
            ControlMessage::Hello {
                client_protocol: 99,
                client_abi: 1,
                client_flags: 0,
            },
        );
        assert!(matches!(reply, ControlMessage::Error { .. }));
    }

    #[test]
    fn dispatch_rejects_unknown_backend_without_launching() {
        let config = AgentConfig {
            version: "test".to_owned(),
            tools: Tools::from_dir(std::env::temp_dir()),
            log_dir: std::env::temp_dir(),
            backend: 1,
            pipe_name: r"\\.\pipe\ghostline-test".to_owned(),
        };
        let agent = Agent::new(config);
        let reply = dispatch(
            &agent,
            ControlMessage::LaunchClient {
                settings: LaunchSettings {
                    game_path: std::env::temp_dir().display().to_string(),
                    backend: 9,
                    ..LaunchSettings::default()
                },
            },
        );
        match reply {
            ControlMessage::LaunchAck {
                session_id, status, ..
            } => {
                assert_eq!(session_id, 0);
                assert_eq!(status, Status::InvalidRequest as u32);
            }
            other => panic!("ожидался LaunchAck, получено {other:?}"),
        }
        match agent.list() {
            ControlMessage::ListSessionsAck { sessions } => assert!(sessions.is_empty()),
            other => panic!("ожидался список сессий, получено {other:?}"),
        }
    }
}
