//! Управляющий сервер агента: именованный канал `\\.\pipe\ghostline-agent`.
//!
//! Каждое подключение внешнего приложения обслуживается отдельным потоком:
//! запросы читаются последовательно, ответы и события пишет отдельный поток,
//! чтобы медленное приложение не блокировало поток сессии. Несколько
//! приложений могут управлять одними и теми же сессиями и получать одни и те
//! же события.

use crate::client::{
    CreateMode, Outcome, SessionConfig, SessionRequest, SessionShared, start_session,
};
use crate::diag;
use crate::event::{BusMessage, EventBus};
use crate::event_dump::{EventDump, EventDumpMeta};
use crate::resources::{AttemptHandle, ResourceMonitor};
use crate::tools::Tools;
use crate::trace::{self, Trace};
use ghostline_proto::control::{
    AGENT_CAP_ACTOR_CP_CLASS, AGENT_CAP_ACTOR_POSITION, AGENT_CAP_CHARACTER_STATE,
    AGENT_CAP_CLIENT_MOVEMENT, AGENT_CAP_COMMANDS, AGENT_CAP_CREATE_CHARACTER, AGENT_CAP_DOORS,
    AGENT_CAP_DOORS_REVISION, AGENT_CAP_LAUNCH, AGENT_CAP_LOGIN, AGENT_CAP_PARTY,
    AGENT_CAP_PARTY_ACTIONS, AGENT_CAP_RELOGIN, AGENT_CAP_SERVER_LIST, AGENT_CAP_SNAPSHOT,
    AGENT_CAP_STOP_MOVEMENT, AGENT_CAP_SUMMON_KIND, AGENT_CAP_TARGETED_ACTIONS,
    AGENT_CAP_WORLD_EVENTS, CharacterState, ControlHeader, ControlMessage, LaunchSettings,
    LoginRequest, SessionEvent, SessionSummary, Status,
};
use ghostline_proto::control::{CONTROL_HEADER_LEN, CONTROL_VERSION};
use std::collections::BTreeMap;
#[cfg(not(windows))]
use std::io::Write;
use std::io::{self, Read};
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
    /// Способ отправки кадра создания персонажа по умолчанию.
    pub create_mode: CreateMode,
}

impl AgentConfig {
    pub const fn capabilities() -> u32 {
        AGENT_CAP_LAUNCH
            | AGENT_CAP_LOGIN
            | AGENT_CAP_COMMANDS
            | AGENT_CAP_WORLD_EVENTS
            | AGENT_CAP_SNAPSHOT
            | AGENT_CAP_RELOGIN
            | AGENT_CAP_CREATE_CHARACTER
            | AGENT_CAP_CHARACTER_STATE
            | AGENT_CAP_SERVER_LIST
            | AGENT_CAP_CLIENT_MOVEMENT
            | AGENT_CAP_DOORS
            | AGENT_CAP_DOORS_REVISION
            | AGENT_CAP_SUMMON_KIND
            | AGENT_CAP_PARTY
            | AGENT_CAP_ACTOR_CP_CLASS
            | AGENT_CAP_ACTOR_POSITION
            | AGENT_CAP_STOP_MOVEMENT
            | AGENT_CAP_PARTY_ACTIONS
            | AGENT_CAP_TARGETED_ACTIONS
    }
}

struct SessionEntry {
    settings: LaunchSettings,
    shared: Arc<SessionShared>,
    tx: Sender<SessionRequest>,
    attempt: AttemptHandle,
}

/// Состояние агента: сессии и шина событий.
pub struct Agent {
    config: AgentConfig,
    bus: Arc<EventBus>,
    trace: Trace,
    resources: ResourceMonitor,
    sessions: Mutex<BTreeMap<u32, SessionEntry>>,
    next_id: AtomicU32,
    shutting_down: AtomicBool,
}

impl Agent {
    pub fn new(config: AgentConfig) -> Arc<Self> {
        let trace = Trace::start(&config.log_dir);
        let resources = ResourceMonitor::start(std::process::id(), crate::client::tick_ms());
        Arc::new(Self {
            config,
            bus: Arc::new(EventBus::new()),
            trace,
            resources,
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
        let attempt = self.resources.start_attempt(session_id, log_dir.clone());
        let meta = EventDumpMeta {
            launch_id: attempt.launch_id().to_owned(),
            session_id,
            agent_pid: std::process::id(),
            agent_version: self.config.version.clone(),
            log_dir: log_dir.clone(),
            started_ms: crate::client::tick_ms(),
        };
        let dump = match EventDump::start(&log_dir, meta) {
            Ok(dump) => dump,
            Err(error) => {
                diag::log_error(
                    &log_dir,
                    session_id,
                    Status::LaunchFailed,
                    &format!("дамп событий недоступен: {error}"),
                );
                attempt.finish("dump_failed");
                return ControlMessage::LaunchAck {
                    session_id: 0,
                    status: Status::LaunchFailed as u32,
                    pid: 0,
                    message: format!("дамп событий недоступен: {error}"),
                };
            }
        };
        dump.record(format_args!(
            "event=attempt_start session={session_id} backend={backend} auto_login={} auto_enter_world={}",
            u8::from(settings.login.is_complete()),
            u8::from(settings.login.auto_enter_world)
        ));
        attempt.set_event_dump(dump.clone());
        let config = Arc::new(SessionConfig {
            tools: self.config.tools.clone(),
            log_dir,
            backend,
            create_mode: self.config.create_mode,
            trace: self.trace.clone(),
            dump: dump.clone(),
            attempt: attempt.clone(),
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
                        attempt,
                    },
                );
                ControlMessage::LaunchAck {
                    session_id,
                    status: Status::Ok as u32,
                    pid,
                    message: String::new(),
                }
            }
            Ok(Err(message)) => {
                attempt.finish("launch_failed");
                ControlMessage::LaunchAck {
                    session_id: 0,
                    status: Status::LaunchFailed as u32,
                    pid: 0,
                    message,
                }
            }
            Err(_) => {
                dump.record(format_args!("event=launch_timeout session={session_id}"));
                attempt.finish("launch_timeout");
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
        let attempt = self
            .sessions
            .lock()
            .expect("сессии")
            .get(&session_id)
            .map(|entry| entry.attempt.clone());
        let outcome = self.request_session(session_id, |reply| SessionRequest::Close { reply });
        if let Some(attempt) = attempt {
            attempt.finish("close");
        }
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
        let (settings, tx, attempt) = {
            let sessions = self.sessions.lock().expect("сессии");
            let Some(entry) = sessions.get(&session_id) else {
                return ControlMessage::ReloginAck {
                    session_id,
                    status: Status::UnknownSession as u32,
                    pid: 0,
                    message: format!("сессия {session_id} не найдена"),
                };
            };
            (
                entry.settings.clone(),
                entry.tx.clone(),
                entry.attempt.clone(),
            )
        };
        let (reply_tx, reply_rx) = mpsc::channel();
        let _ = tx.send(SessionRequest::Close { reply: reply_tx });
        let _ = reply_rx.recv_timeout(Duration::from_secs(10));
        attempt.finish("close");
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
        subscriber: u64,
        command_id: u32,
        command: ghostline_proto::control::Command,
    ) -> ControlMessage {
        match self.request_session(session_id, |reply| SessionRequest::Command {
            subscriber,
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

    /// Ставит запрос мира в очередь сессии.
    ///
    /// Снимок не возвращается напрямую: сессия публикует его через шину в
    /// упорядоченный поток событий этого соединения (барьер доставки).
    /// `None` означает, что ответ придёт шиной; `Some` — немедленная ошибка.
    pub fn query_world(
        &self,
        session_id: u32,
        subscriber: u64,
        seq: u32,
    ) -> Option<ControlMessage> {
        let entry = {
            let sessions = self.sessions.lock().expect("сессии");
            sessions.get(&session_id).map(|entry| entry.tx.clone())
        };
        let Some(tx) = entry else {
            return Some(ControlMessage::Error {
                code: Status::UnknownSession as u32,
                related_seq: seq,
                message: format!("сессия {session_id} не найдена"),
            });
        };
        if tx
            .send(SessionRequest::QueryWorld { subscriber, seq })
            .is_err()
        {
            return Some(ControlMessage::Error {
                code: Status::NotReady as u32,
                related_seq: seq,
                message: "поток сессии завершился".to_owned(),
            });
        }
        None
    }

    /// Ставит запрос дверей в очередь сессии.
    ///
    /// Ответ идёт шиной в том же порядке, что и события, поэтому `revision`
    /// снимка не обгоняет изменения и не отстаёт от них.
    pub fn query_doors(
        &self,
        session_id: u32,
        subscriber: u64,
        seq: u32,
    ) -> Option<ControlMessage> {
        let entry = {
            let sessions = self.sessions.lock().expect("сессии");
            sessions.get(&session_id).map(|entry| entry.tx.clone())
        };
        let Some(tx) = entry else {
            return Some(ControlMessage::Error {
                code: Status::UnknownSession as u32,
                related_seq: seq,
                message: format!("сессия {session_id} не найдена"),
            });
        };
        if tx
            .send(SessionRequest::QueryDoors { subscriber, seq })
            .is_err()
        {
            return Some(ControlMessage::Error {
                code: Status::NotReady as u32,
                related_seq: seq,
                message: "поток сессии завершился".to_owned(),
            });
        }
        None
    }

    /// Ставит запрос состава игровой группы в очередь сессии.
    ///
    /// При отсутствии данных группы сервер отвечает `PartyAck` со
    /// `state = Unknown`, а не пустым составом.
    pub fn query_party(
        &self,
        session_id: u32,
        subscriber: u64,
        seq: u32,
    ) -> Option<ControlMessage> {
        let entry = {
            let sessions = self.sessions.lock().expect("сессии");
            sessions.get(&session_id).map(|entry| entry.tx.clone())
        };
        let Some(tx) = entry else {
            return Some(ControlMessage::Error {
                code: Status::UnknownSession as u32,
                related_seq: seq,
                message: format!("сессия {session_id} не найдена"),
            });
        };
        if tx
            .send(SessionRequest::QueryParty { subscriber, seq })
            .is_err()
        {
            return Some(ControlMessage::Error {
                code: Status::NotReady as u32,
                related_seq: seq,
                message: "поток сессии завершился".to_owned(),
            });
        }
        None
    }

    /// Возвращает восстановимое состояние списка персонажей сессии.
    pub fn query_characters(&self, session_id: u32) -> ControlMessage {
        let entry = {
            let sessions = self.sessions.lock().expect("сессии");
            sessions.get(&session_id).map(|entry| entry.tx.clone())
        };
        let Some(tx) = entry else {
            return ControlMessage::CharactersAck {
                session_id,
                status: Status::UnknownSession as u32,
                state: CharacterState::default(),
                message: format!("сессия {session_id} не найдена"),
            };
        };
        let (reply_tx, reply_rx) = mpsc::channel();
        if tx
            .send(SessionRequest::QueryCharacters { reply: reply_tx })
            .is_err()
        {
            return ControlMessage::CharactersAck {
                session_id,
                status: Status::NotReady as u32,
                state: CharacterState::default(),
                message: "поток сессии завершился".to_owned(),
            };
        }
        match reply_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(state) => ControlMessage::CharactersAck {
                session_id,
                status: Status::Ok as u32,
                state,
                message: String::new(),
            },
            Err(_) => ControlMessage::CharactersAck {
                session_id,
                status: Status::Busy as u32,
                state: CharacterState::default(),
                message: "сессия не ответила на запрос персонажей".to_owned(),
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
                server_id: entry.shared.server_id(),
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
        // Итог каждой активной попытки пишется до выхода процесса и до того,
        // как `Stop` в потоке сессии может завершить попытку другой причиной.
        self.resources.finish_all("shutdown");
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

    pub fn subscribe(&self) -> (u64, std::sync::mpsc::Receiver<BusMessage>) {
        self.bus.subscribe()
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn publish(&self, message: &ControlMessage) {
        self.bus.publish(message);
    }
}

/// Пауза между проверками доступных байтов канала.
///
/// Флаг асинхронного ввода-вывода именованного канала.
#[cfg(windows)]
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
#[cfg(windows)]
const WAIT_OBJECT_0: u32 = 0;
#[cfg(windows)]
const ERROR_IO_PENDING: i32 = 997;
#[cfg(windows)]
const ERROR_OPERATION_ABORTED: i32 = 995;
#[cfg(windows)]
const ERROR_PIPE_CONNECTED: i32 = 535;
#[cfg(windows)]
const ERROR_BROKEN_PIPE: i32 = 109;
#[cfg(windows)]
const ERROR_NO_DATA: i32 = 232;
#[cfg(windows)]
const ERROR_PIPE_NOT_CONNECTED: i32 = 233;

/// Канал закрыт или ещё не подключён: для читателя это конец потока.
#[cfg(windows)]
fn pipe_closed(error: i32) -> bool {
    matches!(
        error,
        ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED | ERROR_OPERATION_ABORTED
    )
}

/// Читающее представление управляющего канала.
///
/// Канал открыт с `FILE_FLAG_OVERLAPPED`: чтение ждёт событие завершения, а не
/// опрашивает `PeekNamedPipe`. Ожидающее чтение больше не блокирует запись
/// ответа, поэтому пауза 5 мс и опрос не нужны.
struct ControlPipeReader {
    pipe: std::fs::File,
    #[cfg(windows)]
    event: winapi::um::winnt::HANDLE,
    /// Счётчики для диагностики асинхронного пути.
    reads: u64,
    waits: u64,
    bytes: u64,
    errors: u64,
}

impl ControlPipeReader {
    fn new(pipe: std::fs::File) -> io::Result<Self> {
        #[cfg(windows)]
        {
            use winapi::um::synchapi::CreateEventW;
            let event = unsafe { CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null_mut()) };
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                pipe,
                event,
                reads: 0,
                waits: 0,
                bytes: 0,
                errors: 0,
            })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {
                pipe,
                reads: 0,
                waits: 0,
                bytes: 0,
                errors: 0,
            })
        }
    }

    fn stats(&self) -> (u64, u64, u64, u64) {
        (self.reads, self.waits, self.bytes, self.errors)
    }
}

#[cfg(windows)]
impl Drop for ControlPipeReader {
    fn drop(&mut self) {
        unsafe { winapi::um::handleapi::CloseHandle(self.event) };
    }
}

impl Read for ControlPipeReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        #[cfg(not(windows))]
        {
            self.pipe.read(buffer)
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use winapi::um::errhandlingapi::GetLastError;
            use winapi::um::fileapi::ReadFile;
            use winapi::um::ioapiset::GetOverlappedResult;
            use winapi::um::minwinbase::OVERLAPPED;
            use winapi::um::synchapi::{ResetEvent, WaitForSingleObject};
            use winapi::um::winbase::INFINITE;
            use winapi::um::winnt::HANDLE;

            let handle = self.pipe.as_raw_handle() as HANDLE;
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = self.event;
            unsafe { ResetEvent(self.event) };
            let mut transferred = 0_u32;
            let ok = unsafe {
                ReadFile(
                    handle,
                    buffer.as_mut_ptr() as *mut winapi::ctypes::c_void,
                    buffer.len().min(u32::MAX as usize) as u32,
                    &mut transferred,
                    &mut overlapped,
                )
            };
            if ok != 0 {
                self.reads += 1;
                self.bytes += u64::from(transferred);
                return Ok(transferred as usize);
            }
            let error = unsafe { GetLastError() } as i32;
            if pipe_closed(error) {
                return Ok(0);
            }
            if error != ERROR_IO_PENDING {
                self.errors += 1;
                return Err(io::Error::from_raw_os_error(error));
            }
            self.waits += 1;
            let wait = unsafe { WaitForSingleObject(self.event, INFINITE) };
            if wait != WAIT_OBJECT_0 {
                self.errors += 1;
                return Err(io::Error::last_os_error());
            }
            let done = unsafe { GetOverlappedResult(handle, &mut overlapped, &mut transferred, 0) };
            if done == 0 {
                let error = unsafe { GetLastError() } as i32;
                if pipe_closed(error) {
                    return Ok(0);
                }
                self.errors += 1;
                return Err(io::Error::from_raw_os_error(error));
            }
            self.reads += 1;
            self.bytes += u64::from(transferred);
            Ok(transferred as usize)
        }
    }
}

/// Пишущее представление управляющего канала.
///
/// На Windows каждая запись тоже идёт через `OVERLAPPED` и собственное событие:
/// синхронный `WriteFile` на handle с `FILE_FLAG_OVERLAPPED` недопустим.
struct ControlPipeWriter {
    pipe: std::fs::File,
    #[cfg(windows)]
    event: winapi::um::winnt::HANDLE,
    writes: u64,
    waits: u64,
    bytes: u64,
    errors: u64,
}

// Событие и handle принадлежат потоку записи; передача структуры в этот поток
// безопасна.
#[cfg(windows)]
unsafe impl Send for ControlPipeWriter {}

impl ControlPipeWriter {
    fn new(pipe: std::fs::File) -> io::Result<Self> {
        #[cfg(windows)]
        {
            use winapi::um::synchapi::CreateEventW;
            let event = unsafe { CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null_mut()) };
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                pipe,
                event,
                writes: 0,
                waits: 0,
                bytes: 0,
                errors: 0,
            })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {
                pipe,
                writes: 0,
                waits: 0,
                bytes: 0,
                errors: 0,
            })
        }
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        #[cfg(not(windows))]
        {
            self.pipe.write_all(bytes)?;
            self.writes += 1;
            self.bytes += bytes.len() as u64;
            Ok(())
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use winapi::um::errhandlingapi::GetLastError;
            use winapi::um::fileapi::WriteFile;
            use winapi::um::ioapiset::GetOverlappedResult;
            use winapi::um::minwinbase::OVERLAPPED;
            use winapi::um::synchapi::{ResetEvent, WaitForSingleObject};
            use winapi::um::winbase::INFINITE;
            use winapi::um::winnt::HANDLE;

            let handle = self.pipe.as_raw_handle() as HANDLE;
            let mut offset = 0usize;
            while offset < bytes.len() {
                let len = (bytes.len() - offset).min(u32::MAX as usize) as u32;
                let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
                overlapped.hEvent = self.event;
                unsafe { ResetEvent(self.event) };
                let mut written = 0_u32;
                let ok = unsafe {
                    WriteFile(
                        handle,
                        bytes.as_ptr().add(offset) as *const winapi::ctypes::c_void,
                        len,
                        &mut written,
                        &mut overlapped,
                    )
                };
                if ok == 0 {
                    let error = unsafe { GetLastError() } as i32;
                    if error != ERROR_IO_PENDING {
                        self.errors += 1;
                        return Err(io::Error::from_raw_os_error(error));
                    }
                    self.waits += 1;
                    let wait = unsafe { WaitForSingleObject(self.event, INFINITE) };
                    if wait != WAIT_OBJECT_0 {
                        self.errors += 1;
                        return Err(io::Error::last_os_error());
                    }
                    let done =
                        unsafe { GetOverlappedResult(handle, &mut overlapped, &mut written, 0) };
                    if done == 0 {
                        self.errors += 1;
                        return Err(io::Error::last_os_error());
                    }
                }
                if written == 0 {
                    self.errors += 1;
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "канал не принял ни байта",
                    ));
                }
                offset += written as usize;
                self.writes += 1;
                self.bytes += u64::from(written);
            }
            Ok(())
        }
    }

    fn stats(&self) -> (u64, u64, u64, u64) {
        (self.writes, self.waits, self.bytes, self.errors)
    }

    fn flush(&mut self) -> io::Result<()> {
        #[cfg(not(windows))]
        {
            self.pipe.flush()
        }
        #[cfg(windows)]
        {
            // Перекрытая запись завершается до возврата из `write_all`; буфер
            // ОС отдельного сброса не требует.
            Ok(())
        }
    }
}

#[cfg(windows)]
impl Drop for ControlPipeWriter {
    fn drop(&mut self) {
        unsafe { winapi::um::handleapi::CloseHandle(self.event) };
    }
}

/// Читает один управляющий кадр из байтового канала в переиспользуемый буфер.
#[cfg_attr(not(windows), allow(dead_code))]
fn read_frame(reader: &mut impl Read, frame: &mut Vec<u8>) -> io::Result<()> {
    frame.clear();
    let mut header_bytes = [0_u8; CONTROL_HEADER_LEN];
    reader.read_exact(&mut header_bytes)?;
    let header = ControlHeader::from_bytes(&header_bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    frame.extend_from_slice(&header.to_bytes());
    let payload_len = header.payload_len as usize;
    frame.resize(CONTROL_HEADER_LEN + payload_len, 0);
    reader.read_exact(&mut frame[CONTROL_HEADER_LEN..])?;
    Ok(())
}

/// Накопленные потери ограниченной очереди одного соединения.
///
/// Потери нельзя скрывать: приложение должно узнать, что модель мира устарела,
/// и обновить её запросом. Счётчик хранится до следующей успешной постановки
/// кадра, потому что предупреждение тоже может не поместиться.
#[derive(Default)]
#[cfg_attr(not(windows), allow(dead_code))]
struct ForwardState {
    dropped: BTreeMap<u32, (u64, u32)>,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl ForwardState {
    /// Учитывает отброшенное событие и возвращает данные для трассы, если это
    /// `SessionEvent`. Снимок не отбрасывается: он ждёт места.
    fn note_dropped(&mut self, message: &ControlMessage) -> Option<(u32, u32)> {
        let ControlMessage::SessionEvent {
            session_id,
            revision,
            ..
        } = message
        else {
            return None;
        };
        let entry = self.dropped.entry(*session_id).or_insert((0, 0));
        entry.0 += 1;
        entry.1 = entry.1.max(*revision);
        Some((*session_id, *revision))
    }

    /// Забирает предупреждения `BUSY` по накопленным потерям.
    fn take_warnings(&mut self) -> Vec<ControlMessage> {
        std::mem::take(&mut self.dropped)
            .into_iter()
            .map(
                |(session_id, (count, revision))| ControlMessage::SessionEvent {
                    session_id,
                    revision,
                    event: SessionEvent::Error {
                        code: Status::Busy as u32,
                        message: format!(
                            "приложение не читало канал: потеряно событий {count}; \
                         обновите мир через QueryWorld"
                        ),
                    },
                },
            )
            .collect()
    }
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
    let (out_tx, out_rx) = mpsc::sync_channel::<BusMessage>(OUT_QUEUE);
    let alive = Arc::new(AtomicBool::new(true));
    let mut reader = match pipe.try_clone().and_then(ControlPipeReader::new) {
        Ok(reader) => reader,
        Err(_) => return,
    };

    let (subscriber, events) = agent.subscribe();
    let writer_alive = alive.clone();
    let writer_trace = agent.trace.clone();
    let writer_bus = agent.bus.clone();
    let mut writer_pipe = match ControlPipeWriter::new(pipe) {
        Ok(writer) => writer,
        Err(_) => return,
    };
    std::thread::spawn(move || {
        while let Ok((seq, message)) = out_rx.recv() {
            let session_id = message.session_id();
            let kind = message.kind();
            let details = trace::control_fields(&message);
            // Формат расширенных кадров зависит от флагов этого соединения.
            let client_flags = writer_bus.flags(subscriber);
            // Сообщение лежит в `Arc`: при одном подписчике кадр кодируется
            // без копирования, при нескольких копия нужна только для кадра с
            // подставляемым кодом ошибки.
            let encoded = match Arc::try_unwrap(message) {
                Ok(owned) => owned
                    .with_error_code()
                    .encode_frame_with_flags(0, seq, client_flags),
                Err(shared) if shared.error_details().is_some() => shared
                    .as_ref()
                    .clone()
                    .with_error_code()
                    .encode_frame_with_flags(0, seq, client_flags),
                Err(shared) => shared.encode_frame_with_flags(0, seq, client_flags),
            };
            let Ok(frame) = encoded else {
                writer_trace.record(format_args!(
                    "event=control_write result=encode_error connection={subscriber} session={session_id} seq={seq} kind={kind:?}{details}"
                ));
                continue;
            };
            if writer_pipe.write_all(&frame).is_err() {
                writer_trace.record(format_args!(
                    "event=control_write result=io_error connection={subscriber} session={session_id} seq={seq} kind={kind:?}{details}"
                ));
                break;
            }
            writer_trace.record(format_args!(
                "event=control_write result=written connection={subscriber} session={session_id} seq={seq} kind={kind:?}{details}"
            ));
            let _ = writer_pipe.flush();
        }
        let (writes, waits, bytes, errors) = writer_pipe.stats();
        writer_trace.record(format_args!(
            "event=control_pipe_write_summary connection={subscriber} writes={writes} waits={waits} bytes={bytes} errors={errors}"
        ));
        writer_alive.store(false, Ordering::Relaxed);
    });

    let forward_tx = out_tx.clone();
    let forward_alive = alive.clone();
    let forward_log = agent.config().log_dir.clone();
    let forward_trace = agent.trace.clone();
    std::thread::spawn(move || {
        let mut state = ForwardState::default();
        while forward_alive.load(Ordering::Relaxed) {
            match events.recv_timeout(Duration::from_millis(100)) {
                Ok((seq, message)) => {
                    // События самостоятельны: `seq = 0`, различать их нужно по
                    // `SessionEvent` и `session_id`. Снимок мира несёт `seq`
                    // запроса, поэтому приходит в общем потоке и не теряется.
                    match forward_tx.try_send((seq, message)) {
                        Ok(()) => {}
                        Err(mpsc::TrySendError::Full((seq, message))) => {
                            if matches!(&*message, ControlMessage::WorldSnapshot { .. }) {
                                if forward_tx.send((seq, message)).is_err() {
                                    break;
                                }
                            } else {
                                if let Some((session_id, revision)) = state.note_dropped(&message) {
                                    forward_trace.record(format_args!(
                                        "event=control_drop connection={subscriber} session={session_id} revision={revision} reason=queue_full"
                                    ));
                                }
                                continue;
                            }
                        }
                        Err(mpsc::TrySendError::Disconnected(_)) => break,
                    }
                    for warning in state.take_warnings() {
                        diag::log_message(&forward_log, warning.session_id(), &warning);
                        let _ = forward_tx.try_send((0, Arc::new(warning)));
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });

    let mut frame = Vec::new();
    loop {
        if let Err(error) = read_frame(&mut reader, &mut frame) {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                break;
            }
            let reply = ControlMessage::Error {
                code: Status::InvalidRequest as u32,
                related_seq: 0,
                message: format!("кадр управления не прочитан: {error}"),
            };
            diag::log_message(&agent.config().log_dir, reply.session_id(), &reply);
            let _ = out_tx.send((0, Arc::new(reply)));
            break;
        }
        // Флаги соединения заданы его `Hello`; до него они нулевые, как у
        // прежних приложений.
        let client_flags = agent.bus.flags(subscriber);
        let (header, message) = match ControlMessage::decode_frame_with_flags(&frame, client_flags)
        {
            Ok(decoded) => decoded,
            Err(error) => {
                let reply = ControlMessage::Error {
                    code: Status::InvalidRequest as u32,
                    related_seq: 0,
                    message: error.to_string(),
                };
                diag::log_message(&agent.config().log_dir, reply.session_id(), &reply);
                let _ = out_tx.send((0, Arc::new(reply)));
                continue;
            }
        };
        let request_session = message.session_id();
        let kind = message.kind();
        let seq = header.seq;
        let details = trace::control_fields(&message);
        agent.trace.record(format_args!(
            "event=control_read connection={subscriber} session={request_session} seq={seq} kind={kind:?}{details}"
        ));
        let reply = dispatch(&agent, subscriber, header.seq, message);
        if let Some(reply) = reply {
            let scope = match reply.session_id() {
                0 => request_session,
                session_id => session_id,
            };
            diag::log_message(&agent.config().log_dir, scope, &reply);
            if out_tx.send((header.seq, Arc::new(reply))).is_err() {
                break;
            }
        }
    }

    let (reads, waits, bytes, errors) = reader.stats();
    agent.trace.record(format_args!(
        "event=control_pipe_read_summary connection={subscriber} reads={reads} waits={waits} bytes={bytes} errors={errors}"
    ));
    agent.bus.unsubscribe(subscriber);
    agent.trace.record(format_args!(
        "event=control_disconnected connection={subscriber}"
    ));
    alive.store(false, Ordering::Relaxed);
}

#[cfg_attr(not(windows), allow(dead_code))]
fn dispatch(
    agent: &Arc<Agent>,
    subscriber: u64,
    seq: u32,
    message: ControlMessage,
) -> Option<ControlMessage> {
    Some(match message {
        ControlMessage::Hello {
            client_protocol,
            client_flags,
            ..
        } => {
            let capabilities = AgentConfig::capabilities();
            if client_protocol != CONTROL_VERSION {
                return Some(ControlMessage::Error {
                    code: Status::InvalidRequest as u32,
                    related_seq: 0,
                    message: format!(
                        "версия управляющего протокола {client_protocol} не поддерживается \
                         (нужна {CONTROL_VERSION})"
                    ),
                });
            }
            // Новые виды событий (двери) выдаются только тем приложениям,
            // которые явно объявили поддержку: старый декодер отвергает
            // неизвестный вид кадра.
            agent.bus.set_flags(subscriber, client_flags);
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
        } => agent.command(session_id, subscriber, command_id, command),
        ControlMessage::ListSessions => agent.list(),
        ControlMessage::QueryWorld { session_id } => {
            return agent.query_world(session_id, subscriber, seq);
        }
        ControlMessage::QueryDoors { session_id } => {
            return agent.query_doors(session_id, subscriber, seq);
        }
        ControlMessage::QueryParty { session_id } => {
            return agent.query_party(session_id, subscriber, seq);
        }
        ControlMessage::QueryCharacters { session_id } => agent.query_characters(session_id),
        other => {
            let error = ControlMessage::Error {
                code: Status::InvalidRequest as u32,
                related_seq: 0,
                message: format!("агент не принимает кадр вида 0x{:04x}", other.kind() as u16),
            };
            agent.publish(&error);
            error
        }
    })
}

/// Запускает управляющий сервер и не возвращает управление.
#[cfg(windows)]
pub fn serve(agent: Arc<Agent>) -> io::Result<()> {
    loop {
        let pipe = create_control_pipe(&agent.config().pipe_name)?;
        if let Err(_error) = connect_control_pipe(&pipe) {
            // Отказ подключения не фатален: канал закрывается и создаётся
            // заново. Пауза исключает активный цикл при постоянной ошибке.
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        let agent = agent.clone();
        std::thread::spawn(move || handle_connection(agent, pipe));
    }
}

/// Ожидает подключение к каналу через `OVERLAPPED`.
///
/// Соединение серверного конца должно быть асинхронным: канал создан с
/// `FILE_FLAG_OVERLAPPED`, а блокирующий вызов на таком handle запрещён.
#[cfg(windows)]
fn connect_control_pipe(pipe: &std::fs::File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use winapi::um::errhandlingapi::GetLastError;
    use winapi::um::handleapi::CloseHandle;
    use winapi::um::ioapiset::GetOverlappedResult;
    use winapi::um::minwinbase::OVERLAPPED;
    use winapi::um::namedpipeapi::ConnectNamedPipe;
    use winapi::um::synchapi::{CreateEventW, WaitForSingleObject};
    use winapi::um::winbase::INFINITE;
    use winapi::um::winnt::HANDLE;

    let handle = pipe.as_raw_handle() as HANDLE;
    let event = unsafe { CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null_mut()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    overlapped.hEvent = event;
    let ok = unsafe { ConnectNamedPipe(handle, &mut overlapped) };
    let result = if ok != 0 {
        Ok(())
    } else {
        let error = unsafe { GetLastError() } as i32;
        if error == ERROR_PIPE_CONNECTED {
            Ok(())
        } else if error == ERROR_IO_PENDING {
            let wait = unsafe { WaitForSingleObject(event, INFINITE) };
            if wait != WAIT_OBJECT_0 {
                Err(io::Error::last_os_error())
            } else {
                let mut transferred = 0_u32;
                let done =
                    unsafe { GetOverlappedResult(handle, &mut overlapped, &mut transferred, 0) };
                if done != 0 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error())
                }
            }
        } else {
            Err(io::Error::from_raw_os_error(error))
        }
    };
    unsafe { CloseHandle(event) };
    result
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
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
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
        let mut buffer = Vec::new();
        let mut reader = std::io::Cursor::new(frame.clone());
        read_frame(&mut reader, &mut buffer).expect("кадр прочитан");
        assert_eq!(buffer, frame);

        let mut truncated = std::io::Cursor::new(frame[..frame.len() - 1].to_vec());
        assert!(read_frame(&mut truncated, &mut buffer).is_err());
    }

    /// `TASK-EID-0017`: возможность ревизии дверей объявляется в первом
    /// `HelloAck` ещё до того, как приложение установит свой флаг.
    #[test]
    fn first_hello_ack_announces_door_revision() {
        let config = AgentConfig {
            version: "test".to_owned(),
            tools: Tools::from_dir(std::env::temp_dir()),
            log_dir: std::env::temp_dir(),
            backend: 0,
            pipe_name: r"\\.\pipe\ghostline-test".to_owned(),
            create_mode: CreateMode::Client,
        };
        let agent = Agent::new(config);
        let reply = dispatch(
            &agent,
            1,
            1,
            ControlMessage::Hello {
                client_protocol: CONTROL_VERSION,
                client_abi: 1,
                client_flags: 0,
            },
        );
        match reply {
            Some(ControlMessage::HelloAck { capabilities, .. }) => {
                assert_ne!(capabilities & AGENT_CAP_DOORS, 0);
                assert_ne!(capabilities & AGENT_CAP_DOORS_REVISION, 0);
                assert_ne!(capabilities & AGENT_CAP_SUMMON_KIND, 0);
                assert_ne!(capabilities & AGENT_CAP_PARTY, 0);
                assert_ne!(capabilities & AGENT_CAP_ACTOR_CP_CLASS, 0);
                assert_ne!(capabilities & AGENT_CAP_ACTOR_POSITION, 0);
                assert_ne!(capabilities & AGENT_CAP_STOP_MOVEMENT, 0);
                assert_ne!(capabilities & AGENT_CAP_PARTY_ACTIONS, 0);
                assert_ne!(capabilities & AGENT_CAP_TARGETED_ACTIONS, 0);
            }
            other => panic!("ожидался HelloAck, получено {other:?}"),
        }
    }

    #[test]
    fn dispatch_rejects_unknown_client_protocol() {
        let config = AgentConfig {
            version: "test".to_owned(),
            tools: Tools::from_dir(std::env::temp_dir()),
            log_dir: std::env::temp_dir(),
            backend: 0,
            pipe_name: r"\\.\pipe\ghostline-test".to_owned(),
            create_mode: CreateMode::Client,
        };
        let agent = Agent::new(config);
        let reply = dispatch(
            &agent,
            1,
            0,
            ControlMessage::Hello {
                client_protocol: 99,
                client_abi: 1,
                client_flags: 0,
            },
        );
        assert!(matches!(reply, Some(ControlMessage::Error { .. })));
    }

    /// `TASK-EID-0021`: ошибка после старта попытки сохраняет исходный
    /// результат запуска, доступные замеры, итог и явную причину
    /// недоступности счётчиков.
    #[test]
    fn failed_launch_keeps_result_and_resource_summary() {
        let dir = std::env::temp_dir().join(format!(
            "ghostline-resources-launch-failed-{}-{}",
            std::process::id(),
            crate::client::tick_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("каталог теста");

        let config = AgentConfig {
            version: "test".to_owned(),
            tools: Tools::from_dir(std::env::temp_dir()),
            log_dir: dir.clone(),
            backend: 0,
            pipe_name: r"\\.\pipe\ghostline-test".to_owned(),
            create_mode: CreateMode::Client,
        };
        let agent = Agent::new(config);
        let reply = agent.launch(LaunchSettings {
            game_path: dir.join("missing").display().to_string(),
            ..LaunchSettings::default()
        });
        let ControlMessage::LaunchAck {
            session_id, status, ..
        } = reply
        else {
            panic!("ожидался LaunchAck, получено {reply:?}");
        };
        assert_eq!(session_id, 0);
        assert_eq!(status, Status::LaunchFailed as u32);

        let log = std::fs::read_to_string(dir.join("ghostline-agent.log")).expect("журнал");
        let start = log
            .lines()
            .find(|line| line.contains("event=resource_sample"))
            .unwrap_or_else(|| panic!("нет начального замера: {log}"));
        assert!(start.contains("launch_id="), "{start}");
        assert!(start.contains("scope=process"), "{start}");
        let ends = log
            .lines()
            .filter(|line| line.contains("event=resource_summary"))
            .collect::<Vec<_>>();
        assert_eq!(ends.len(), 1, "журнал: {log}");
        assert!(ends[0].contains("end_reason=launch_failed"), "{log}");
        assert!(ends[0].contains("unavailable="), "{log}");
        assert!(log.contains("ERR-GL-026"), "{log}");

        let launch_id = start
            .split(' ')
            .find_map(|field| field.strip_prefix("launch_id="))
            .expect("launch_id начального замера");
        let dump_dir = dir.join("event-dump").join(launch_id);
        let dump = std::fs::read_to_string(dump_dir.join("part-0001.log")).expect("дамп событий");
        let header = dump.lines().next().expect("заголовок дампа");
        assert!(header.contains("event_dump schema=2"), "{header}");
        assert!(
            header.contains(&format!("launch_id=\"{launch_id}\"")),
            "{header}"
        );
        assert!(header.contains("session=1"), "{header}");
        assert!(header.contains("agent_version=\"test\""), "{header}");
        assert!(header.contains("control_protocol=2"), "{header}");
        assert!(
            dump.contains(&format!(
                "launch_id={launch_id} event=attempt_start session=1"
            )),
            "{dump}"
        );
        assert!(
            dump.contains(
                "event=launch_failed session=1 stage=resolve client_started=0 game_events=0"
            ),
            "{dump}"
        );
        assert!(!dump.contains("event=packet_in"), "{dump}");
        assert!(!dump.contains("event=world_applied"), "{dump}");
        assert!(dump.contains("event=attempt_finish session=1"), "{dump}");
        assert!(
            dump.contains("event=dump_summary complete=1 lost=0 parts=1"),
            "{dump}"
        );
        assert!(dump.contains("reason=\"launch_failed\""), "{dump}");
        for (index, line) in dump.lines().enumerate() {
            assert_eq!(
                line.split_whitespace()
                    .filter(|field| field.starts_with("launch_id="))
                    .count(),
                1,
                "в строке должен быть один launch_id: {line}"
            );
            assert_eq!(
                line.split_whitespace()
                    .filter(|field| field.starts_with("session="))
                    .count(),
                1,
                "в строке должна быть одна session: {line}"
            );
            if index == 0 {
                continue;
            }
            if let Some(rest) = line.strip_prefix("event_seq=") {
                let seq = rest
                    .split_whitespace()
                    .next()
                    .and_then(|value| value.parse::<u64>().ok())
                    .expect("event_seq");
                assert_eq!(seq as usize, index, "нарушен порядок событий: {line}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unavailable_event_dump_refuses_launch_and_keeps_reason() {
        let dir = std::env::temp_dir().join(format!(
            "ghostline-event-dump-unavailable-{}-{}",
            std::process::id(),
            crate::client::tick_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("каталог теста");
        std::fs::write(dir.join("event-dump"), b"blocked").expect("препятствие дампу");

        let config = AgentConfig {
            version: "test".to_owned(),
            tools: Tools::from_dir(std::env::temp_dir()),
            log_dir: dir.clone(),
            backend: 0,
            pipe_name: r"\\.\pipe\ghostline-test".to_owned(),
            create_mode: CreateMode::Client,
        };
        let agent = Agent::new(config);
        let reply = agent.launch(LaunchSettings {
            game_path: dir.join("missing").display().to_string(),
            ..LaunchSettings::default()
        });
        let ControlMessage::LaunchAck {
            session_id,
            status,
            message,
            ..
        } = reply
        else {
            panic!("ожидался LaunchAck, получено {reply:?}");
        };
        assert_eq!(session_id, 0);
        assert_eq!(status, Status::LaunchFailed as u32);
        assert!(message.contains("дамп событий недоступен"), "{message}");
        match agent.list() {
            ControlMessage::ListSessionsAck { sessions } => assert!(sessions.is_empty()),
            other => panic!("ожидался список сессий, получено {other:?}"),
        }
        let log = std::fs::read_to_string(dir.join("ghostline-agent.log")).expect("журнал");
        assert!(log.contains("ERR-GL-106"), "{log}");
        assert!(log.contains("дамп событий недоступен"), "{log}");
        assert!(log.contains("end_reason=dump_failed"), "{log}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dispatch_rejects_unknown_backend_without_launching() {
        let config = AgentConfig {
            version: "test".to_owned(),
            tools: Tools::from_dir(std::env::temp_dir()),
            log_dir: std::env::temp_dir(),
            backend: 1,
            pipe_name: r"\\.\pipe\ghostline-test".to_owned(),
            create_mode: CreateMode::Client,
        };
        let agent = Agent::new(config);
        let reply = dispatch(
            &agent,
            1,
            0,
            ControlMessage::LaunchClient {
                settings: LaunchSettings {
                    game_path: std::env::temp_dir().display().to_string(),
                    backend: 9,
                    ..LaunchSettings::default()
                },
            },
        );
        match reply {
            Some(ControlMessage::LaunchAck {
                session_id, status, ..
            }) => {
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

    /// `REQUIREMENT-DIAG-01`: код в кадре и код в журнале — один и тот же, а
    /// текст кадра начинается с постоянного кода.
    #[test]
    fn error_frame_and_log_share_the_code() {
        let log_dir = std::env::temp_dir().join(format!(
            "ghostline-diag-frame-{}-{}",
            std::process::id(),
            crate::client::tick_ms()
        ));
        let _ = std::fs::remove_dir_all(&log_dir);
        std::fs::create_dir_all(&log_dir).expect("каталог журнала");

        let reply = ControlMessage::CommandAck {
            session_id: 5,
            command_id: 7,
            status: Status::NotReady as u32,
            message: "сессия занята".to_owned(),
        };
        diag::log_message(&log_dir, reply.session_id(), &reply);

        let frame = reply
            .with_error_code()
            .encode_frame(0, 3)
            .expect("кадр ответа");
        let (_, decoded) = ControlMessage::decode_frame(&frame).expect("кадр разобран");
        let ControlMessage::CommandAck {
            status, message, ..
        } = decoded
        else {
            panic!("ожидался CommandAck");
        };
        let code = Status::from_u32(status)
            .and_then(Status::error_code)
            .expect("постоянный код");
        assert_eq!(code, "ERR-GL-102");
        assert_eq!(message, "ERR-GL-102 — сессия занята");

        let log = std::fs::read_to_string(log_dir.join("ghostline-agent.log")).expect("журнал");
        assert!(log.contains(code), "в журнале нет {code}: {log}");
        assert!(log.contains("session=5"), "в журнале нет сессии: {log}");
        let _ = std::fs::remove_dir_all(&log_dir);
    }

    /// `TASK-EID-0001`: при переполнении ограниченной очереди последнее
    /// событие перед тишиной теряется, счётчик потерь сохраняется до
    /// следующей постановки, а предупреждение `BUSY` может снова не поместиться.
    #[test]
    fn overflow_keeps_losses_and_warning_reports_busy() {
        let (sender, receiver) = mpsc::sync_channel::<BusMessage>(1);
        sender
            .send((0, Arc::new(ControlMessage::ListSessions)))
            .expect("занять очередь");

        let event = |revision| ControlMessage::SessionEvent {
            session_id: 5,
            revision,
            event: SessionEvent::Error {
                code: 1,
                message: String::new(),
            },
        };
        let mut state = ForwardState::default();

        // Последнее событие перед периодом тишины уже не помещается: оно
        // теряется, но ревизия и число потерь остаются в состоянии.
        let last = Arc::new(event(11));
        assert!(matches!(
            sender.try_send((0, Arc::clone(&last))),
            Err(mpsc::TrySendError::Full(_))
        ));
        assert_eq!(state.note_dropped(&last), Some((5, 11)));
        assert_eq!(state.note_dropped(&Arc::new(event(13))), Some((5, 13)));

        // Снимок не относится к потерянным событиям.
        assert_eq!(
            state.note_dropped(&ControlMessage::WorldSnapshot {
                session_id: 5,
                snapshot: ghostline_proto::control::WorldSnapshot::default(),
                doors_revision: 0,
            }),
            None
        );

        // После освобождения места цикл сначала ставит следующее событие, и
        // предупреждение снова не помещается — повторное переполнение может
        // оставить приложение без `BUSY`.
        receiver.recv().expect("освободить очередь");
        sender
            .try_send((0, Arc::new(event(14))))
            .expect("следующее событие");
        let warnings = state.take_warnings();
        assert_eq!(warnings.len(), 1);
        let ControlMessage::SessionEvent {
            session_id,
            revision,
            event: SessionEvent::Error { code, message },
        } = &warnings[0]
        else {
            panic!("ожидалось предупреждение BUSY");
        };
        assert_eq!(*session_id, 5);
        assert_eq!(*revision, 13);
        assert_eq!(*code, Status::Busy as u32);
        assert!(message.contains("потеряно событий 2"), "{message}");
        assert!(matches!(
            sender.try_send((0, Arc::new(warnings[0].clone()))),
            Err(mpsc::TrySendError::Full(_))
        ));
        assert!(state.take_warnings().is_empty());
    }
}
