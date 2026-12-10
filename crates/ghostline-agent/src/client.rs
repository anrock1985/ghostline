//! Сессия одного клиента: соединение с адаптером, автовход, модель мира и
//! выполнение команд внешнего приложения.
//!
//! Сессия живёт в отдельном потоке: медленный клиент одного персонажа не
//! задерживает остальные. Управляющие соединения общаются с ней через канал,
//! а события мира уходят в общую [`EventBus`].

use crate::event::EventBus;
use crate::launch;
use crate::session::{LoginAction, LoginMachine};
use crate::tools::Tools;
use crate::world::World;
use ghostline_l2::client;
use ghostline_l2::server::{decode_game, decode_login};
use ghostline_l2::{LoginEvent, Position, ServerEvent};
use ghostline_probe::Transport;
use ghostline_probe::pipe::PipeTransport;
use ghostline_proto::control::{
    Command, ControlMessage, LaunchSettings, LoginRequest, SessionEvent, Status, WorldSnapshot,
};
use ghostline_proto::{
    ABI_VERSION, Message, PKT_AUTH_STREAM, PKT_DECRYPTED, PROTOCOL_VERSION, SessionPhase,
    StreamKind,
};
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Всё, что нужно сессии для запуска и подключения.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub tools: Tools,
    pub log_dir: PathBuf,
    pub backend: u32,
}

/// Состояние, которое читают управляющие соединения без обращения к потоку.
#[derive(Debug)]
pub struct SessionShared {
    pub session_id: u32,
    pid: AtomicU32,
    phase: AtomicU8,
    account: Mutex<String>,
    character: Mutex<String>,
}

impl SessionShared {
    pub fn new(session_id: u32, account: &str) -> Self {
        Self {
            session_id,
            pid: AtomicU32::new(0),
            phase: AtomicU8::new(SessionPhase::Disconnected as u8),
            account: Mutex::new(account.to_owned()),
            character: Mutex::new(String::new()),
        }
    }

    pub fn pid(&self) -> u32 {
        self.pid.load(Ordering::Relaxed)
    }

    fn set_pid(&self, pid: u32) {
        self.pid.store(pid, Ordering::Relaxed);
    }

    pub fn phase(&self) -> SessionPhase {
        SessionPhase::from_u8(self.phase.load(Ordering::Relaxed))
            .unwrap_or(SessionPhase::Disconnected)
    }

    fn set_phase(&self, phase: SessionPhase) {
        self.phase.store(phase as u8, Ordering::Relaxed);
    }

    pub fn account(&self) -> String {
        self.account.lock().expect("учётная запись").clone()
    }

    pub fn character(&self) -> String {
        self.character.lock().expect("персонаж").clone()
    }

    pub fn set_character(&self, name: &str) {
        *self.character.lock().expect("персонаж") = name.to_owned();
    }

    fn set_account(&self, account: &str) {
        *self.account.lock().expect("учётная запись") = account.to_owned();
    }
}

/// Результат команды или запроса.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub status: Status,
    pub message: String,
}

impl Outcome {
    pub fn ok() -> Self {
        Self {
            status: Status::Ok,
            message: String::new(),
        }
    }

    pub fn error(status: Status, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn is_ok(&self) -> bool {
        self.status == Status::Ok
    }
}

/// Запрос к потоку сессии.
pub enum SessionRequest {
    Command {
        command_id: u32,
        command: Command,
        reply: Sender<Outcome>,
    },
    Login {
        request: LoginRequest,
        reply: Sender<Outcome>,
    },
    QueryWorld {
        reply: Sender<WorldSnapshot>,
    },
    Close {
        reply: Sender<Outcome>,
    },
    Stop,
}

/// Запускает поток сессии и возвращает канал управления.
pub fn start_session(
    settings: LaunchSettings,
    config: Arc<SessionConfig>,
    bus: Arc<EventBus>,
    shared: Arc<SessionShared>,
    ready: Sender<Result<u32, String>>,
) -> Sender<SessionRequest> {
    let (sender, receiver) = mpsc::channel();
    let session_id = shared.session_id;
    std::thread::spawn(move || {
        run_session(session_id, settings, config, bus, shared, ready, receiver)
    });
    sender
}

fn run_session(
    session_id: u32,
    settings: LaunchSettings,
    config: Arc<SessionConfig>,
    bus: Arc<EventBus>,
    shared: Arc<SessionShared>,
    ready: Sender<Result<u32, String>>,
    requests: Receiver<SessionRequest>,
) {
    let settings = settings.normalized();
    let (transport, pid, already_attached) = match connect_process(session_id, &settings, &config) {
        Ok(connected) => connected,
        Err(message) => {
            shared.set_phase(SessionPhase::Disconnected);
            let _ = ready.send(Err(message.clone()));
            bus.publish(&ControlMessage::SessionEvent {
                session_id,
                event: SessionEvent::Error {
                    code: Status::LaunchFailed as u32,
                    message,
                },
            });
            return;
        }
    };
    shared.set_pid(pid);

    if !already_attached {
        let flag = session_log_dir(&config, session_id).join("scan_complete.flag");
        if !launch::wait_scan_complete(&flag, Duration::from_secs(60)) {
            bus.publish(&ControlMessage::SessionEvent {
                session_id,
                event: SessionEvent::Error {
                    code: Status::NotReady as u32,
                    message: "адаптер не сообщил о завершении сканирования за 60 с".to_owned(),
                },
            });
        }
    }

    let mut runtime = Runtime {
        session_id,
        transport,
        bus,
        shared,
        world: World::default(),
        machine: None,
        seq: 1,
        buffer: Vec::with_capacity(ghostline_proto::MAX_FRAME_LEN),
        closing: false,
    };

    if settings.login.is_complete() {
        let mut machine = LoginMachine::new(settings.login.clone(), Instant::now());
        let actions = machine.start(Instant::now());
        runtime.machine = Some(machine);
        runtime.apply_actions(actions);
    }

    let _ = ready.send(Ok(pid));
    runtime.run(requests);
}

fn connect_process(
    session_id: u32,
    settings: &LaunchSettings,
    config: &SessionConfig,
) -> Result<(PipeTransport, u32, bool), String> {
    if settings.game_path.trim().is_empty() {
        return Err("не задан game_path: укажите каталог system или путь к l2.exe".to_owned());
    }
    let exe = launch::resolve_game_exe(std::path::Path::new(&settings.game_path))?;
    let launched = launch::launch_client(&exe, settings.deelevate_client)?;
    let log_dir = session_log_dir(config, session_id);
    let _ = std::fs::create_dir_all(&log_dir);
    let _ = std::fs::remove_file(log_dir.join("scan_complete.flag"));

    let report = match config.tools.attach(
        launched.pid,
        config.backend,
        &log_dir,
        Duration::from_millis(u64::from(settings.attach_timeout_ms)),
    ) {
        Ok(report) => report,
        Err(message) => {
            let _ = launch::terminate_process(launched.pid, Duration::from_secs(5));
            return Err(message);
        }
    };

    if !launch::wait_pipe_ready(&report.pipe, Duration::from_secs(15)) {
        let _ = launch::terminate_process(launched.pid, Duration::from_secs(5));
        return Err(format!("канал {} не появился за 15 с", report.pipe));
    }

    let mut transport = PipeTransport::connect(launched.pid, Duration::from_secs(10))
        .map_err(|error| format!("подключение к адаптеру: {error}"))?;
    if let Err(message) = handshake(&mut transport, launched.pid) {
        let _ = launch::terminate_process(launched.pid, Duration::from_secs(5));
        return Err(message);
    }
    Ok((transport, launched.pid, report.already_attached))
}

fn session_log_dir(config: &SessionConfig, session_id: u32) -> PathBuf {
    config.log_dir.join(format!("session-{session_id}"))
}

fn handshake(transport: &mut PipeTransport, pid: u32) -> Result<(), String> {
    let hello = Message::Hello {
        client_protocol: PROTOCOL_VERSION,
        client_abi: ABI_VERSION,
        client_flags: 0,
        client_pid: pid,
    };
    let frame = hello
        .encode_frame(0, 0)
        .map_err(|error| format!("Hello: {error}"))?;
    transport
        .send(&frame, Some(Instant::now() + Duration::from_secs(5)))
        .map_err(|error| format!("отправка Hello: {error}"))?;

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut buffer = Vec::with_capacity(ghostline_proto::MAX_FRAME_LEN);
    loop {
        if Instant::now() >= deadline {
            return Err("адаптер не ответил на Hello за 10 с".to_owned());
        }
        match transport.recv(&mut buffer, Some(deadline)) {
            Ok(0) => return Err("адаптер закрыл канал во время рукопожатия".to_owned()),
            Ok(_) => match Message::decode_frame(&buffer) {
                Ok((_, Message::HelloAck { .. })) => return Ok(()),
                Ok((_, Message::Error { message, .. })) => {
                    return Err(format!("адаптер отверг Hello: {message}"));
                }
                Ok(_) => {}
                Err(error) => return Err(format!("битый кадр рукопожатия: {error}")),
            },
            Err(error) if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {}
            Err(error) => return Err(format!("ошибка канала рукопожатия: {error}")),
        }
    }
}

struct Runtime {
    session_id: u32,
    transport: PipeTransport,
    bus: Arc<EventBus>,
    shared: Arc<SessionShared>,
    world: World,
    machine: Option<LoginMachine>,
    seq: u32,
    buffer: Vec<u8>,
    closing: bool,
}

impl Runtime {
    fn run(mut self, requests: Receiver<SessionRequest>) {
        loop {
            while let Ok(request) = requests.try_recv() {
                if self.handle_request(request) {
                    self.finish();
                    return;
                }
            }
            if self.closing {
                self.finish();
                return;
            }

            let now = Instant::now();
            match self
                .transport
                .recv(&mut self.buffer, Some(now + Duration::from_millis(10)))
            {
                Ok(0) => {
                    self.report_disconnected("адаптер закрыл канал");
                    self.finish();
                    return;
                }
                Ok(read) => {
                    let frame = self.buffer[..read].to_vec();
                    self.handle_frame(&frame);
                }
                Err(error)
                    if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {}
                Err(error) => {
                    self.report_disconnected(&format!("ошибка канала адаптера: {error}"));
                    self.finish();
                    return;
                }
            }
            self.tick();
        }
    }

    fn finish(&self) {
        self.shared.set_phase(SessionPhase::Disconnected);
    }

    fn tick(&mut self) {
        let now = Instant::now();
        if let Some(machine) = self.machine.as_mut() {
            let actions = machine.tick(now);
            self.apply_actions(actions);
        }
    }

    fn handle_frame(&mut self, frame: &[u8]) {
        let (header, message) = match Message::decode_frame(frame) {
            Ok(decoded) => decoded,
            Err(error) => {
                self.publish_error(
                    Status::Transport,
                    format!("битый кадр адаптера (seq={}): {error}", self.seq),
                );
                return;
            }
        };
        let tick = tick_ms();
        match message {
            Message::Ping { client_tick_ms } => {
                let pong = Message::Pong {
                    client_tick_ms,
                    bridge_tick_ms: tick,
                };
                let _ = self.send_message(pong, header.seq);
            }
            Message::SessionState {
                state, reason_code, ..
            } => {
                self.on_session_state(state, reason_code);
            }
            Message::PacketIn {
                stream,
                pkt_flags,
                raw,
                ..
            } => {
                if pkt_flags & PKT_DECRYPTED == 0 {
                    return;
                }
                self.on_packet_in(stream, &raw);
            }
            Message::PacketOut {
                stream,
                pkt_flags,
                raw,
                ..
            } => {
                if pkt_flags & PKT_DECRYPTED == 0 {
                    return;
                }
                if let Some(opcode) = ghostline_proto::packet_opcode(&raw) {
                    let now = Instant::now();
                    if let Some(machine) = self.machine.as_mut() {
                        match stream {
                            StreamKind::Login => machine.on_login_out(opcode, pkt_flags, now),
                            StreamKind::Game => machine.on_game_out(opcode, pkt_flags, now),
                            StreamKind::Unknown => {}
                        }
                    }
                }
            }
            Message::Error { message, .. } => {
                self.publish_error(Status::Transport, message);
            }
            Message::StopAck { .. } => {}
            other => {
                // WindowEvent/Snapshot/Pong и служебные подтверждения не влияют
                // на вход и мир: внешнее приложение получает только факты.
                let _ = other;
            }
        }
    }

    fn on_session_state(&mut self, state: SessionPhase, reason: u32) {
        let now = Instant::now();
        let actions = self
            .machine
            .as_mut()
            .map(|machine| machine.on_session_state(state, reason, now))
            .unwrap_or_default();
        self.apply_actions(actions);
        if state == SessionPhase::Disconnected && self.world.entered_world {
            self.world.entered_world = false;
            self.world.set_phase(SessionPhase::Disconnected as u8);
            self.shared.set_phase(SessionPhase::Disconnected);
            self.publish_phase(SessionPhase::Disconnected, reason);
        }
    }

    fn on_packet_in(&mut self, stream: StreamKind, raw: &[u8]) {
        match stream {
            StreamKind::Login => {
                let event = match decode_login(raw) {
                    Ok(event) => event,
                    Err(error) => {
                        self.publish_error(
                            Status::Transport,
                            format!("login-кадр не разобран: {error}"),
                        );
                        return;
                    }
                };
                if let LoginEvent::CharacterSelected { name, object_id } = &event {
                    self.world.set_own(*object_id, name);
                    self.shared.set_character(name);
                }
                let now = Instant::now();
                let actions = self
                    .machine
                    .as_mut()
                    .map(|machine| machine.on_login_event(&event, now))
                    .unwrap_or_default();
                self.apply_actions(actions);
            }
            StreamKind::Game => {
                let event = match decode_game(raw) {
                    Ok(ServerEvent::Login(event)) => {
                        // Список персонажей сервер присылает по игровому
                        // соединению: это шаг входа, а не событие мира.
                        let now = Instant::now();
                        let actions = self
                            .machine
                            .as_mut()
                            .map(|machine| machine.on_login_event(&event, now))
                            .unwrap_or_default();
                        self.apply_actions(actions);
                        return;
                    }
                    Ok(ServerEvent::World(event)) => event,
                    Err(error) => {
                        self.publish_error(
                            Status::Transport,
                            format!("игровой кадр не разобран: {error}"),
                        );
                        return;
                    }
                };
                let now = Instant::now();
                let actions = self
                    .machine
                    .as_mut()
                    .map(|machine| machine.on_world_event(&event, now))
                    .unwrap_or_default();
                let applied = self.world.apply(event, tick_ms());
                if applied.entered_world
                    && let Some(own) = self.world.own()
                {
                    self.shared.set_character(&own.name);
                    self.shared.set_phase(SessionPhase::InGame);
                    // Готовность персонажа — это появление своего персонажа в
                    // мире, а не маркер выбора: только здесь снимок мира уже
                    // содержит данные.
                    self.publish_phase(SessionPhase::InGame, 0);
                }
                if applied.left_world {
                    self.shared.set_phase(SessionPhase::CharSelect);
                    self.publish_phase(SessionPhase::CharSelect, 0);
                }
                if let Some(forward) = applied.forward {
                    self.bus.publish(&ControlMessage::SessionEvent {
                        session_id: self.session_id,
                        event: SessionEvent::World(forward),
                    });
                }
                self.apply_actions(actions);
            }
            StreamKind::Unknown => {}
        }
    }

    fn apply_actions(&mut self, actions: Vec<LoginAction>) {
        for action in actions {
            match action {
                LoginAction::SendPacket { stream, frame } => {
                    let flags = match stream {
                        StreamKind::Login => PKT_DECRYPTED | PKT_AUTH_STREAM,
                        _ => PKT_DECRYPTED,
                    };
                    let message = Message::SendPacket {
                        stream,
                        pkt_flags: flags,
                        raw: frame,
                    };
                    if let Err(message) = self.send_message(message, 0) {
                        self.publish_error(Status::Transport, message);
                    }
                }
                LoginAction::ServerLogin {
                    server_id,
                    ip,
                    port,
                } => {
                    let message = Message::ServerLogin {
                        server_id,
                        ip,
                        port,
                    };
                    if let Err(message) = self.send_message(message, 0) {
                        self.publish_error(Status::Transport, message);
                    }
                }
                LoginAction::AuthLogin {
                    user,
                    password,
                    login_type,
                } => {
                    let message = Message::AuthLogin {
                        user,
                        password,
                        login_type,
                    };
                    if let Err(message) = self.send_message(message, 0) {
                        self.publish_error(Status::Transport, message);
                    }
                }
                LoginAction::Phase(event) => {
                    if let SessionEvent::PhaseChanged { phase, reason } = &event
                        && let Ok(phase) = SessionPhase::from_u8(*phase)
                    {
                        self.shared.set_phase(phase);
                        self.world.set_phase(phase as u8);
                        let _ = reason;
                    }
                    self.bus.publish(&ControlMessage::SessionEvent {
                        session_id: self.session_id,
                        event,
                    });
                }
                LoginAction::Error(message) => {
                    self.publish_error(Status::Rejected, message);
                }
            }
        }
        // Неудачный шаг входа освобождает машину, только если клиент остался
        // на входе: там `Login` безопасно повторить. На выборе персонажа
        // auth-соединение уже другое, и нужен `Relogin`.
        let failed_at_login = self
            .machine
            .as_ref()
            .is_some_and(|machine| machine.failed() && machine.phase() == SessionPhase::Login);
        if failed_at_login {
            self.machine = None;
        }
    }

    fn publish_phase(&self, phase: SessionPhase, reason: u32) {
        self.bus.publish(&ControlMessage::SessionEvent {
            session_id: self.session_id,
            event: SessionEvent::PhaseChanged {
                phase: phase as u8,
                reason,
            },
        });
    }

    fn publish_error(&self, status: Status, message: String) {
        self.bus.publish(&ControlMessage::SessionEvent {
            session_id: self.session_id,
            event: SessionEvent::Error {
                code: status as u32,
                message,
            },
        });
    }

    fn report_disconnected(&self, message: &str) {
        self.publish_error(Status::Transport, message.to_owned());
        self.publish_phase(SessionPhase::Disconnected, 1);
    }

    fn send_message(&mut self, message: Message, related_seq: u32) -> Result<(), String> {
        let frame = message
            .encode_frame(0, self.seq)
            .map_err(|error| format!("кадр к адаптеру: {error}"))?;
        self.seq = self.seq.wrapping_add(1);
        self.transport
            .send(&frame, Some(Instant::now() + Duration::from_secs(2)))
            .map_err(|error| format!("отправка в адаптер (seq={related_seq}): {error}"))
    }

    fn send_game_frame(&mut self, frame: Vec<u8>) -> Result<(), String> {
        self.send_message(
            Message::SendPacket {
                stream: StreamKind::Game,
                pkt_flags: PKT_DECRYPTED,
                raw: frame,
            },
            0,
        )
    }

    fn handle_request(&mut self, request: SessionRequest) -> bool {
        match request {
            SessionRequest::Command { command, reply, .. } => {
                let outcome = self.run_command(command);
                let _ = reply.send(outcome);
                false
            }
            SessionRequest::Login { request, reply } => {
                if let Some(machine) = self.machine.as_ref() {
                    let message = if machine.failed() {
                        "вход завершился на выборе персонажа: используйте Relogin"
                    } else {
                        "вход уже выполняется для этой сессии"
                    };
                    let _ = reply.send(Outcome::error(Status::Busy, message));
                    return false;
                }
                if !request.is_complete() {
                    let _ = reply.send(Outcome::error(
                        Status::InvalidRequest,
                        "нужны имя пользователя и пароль",
                    ));
                    return false;
                }
                self.shared.set_account(&request.user);
                let mut machine = LoginMachine::new(request, Instant::now());
                let actions = machine.start(Instant::now());
                self.machine = Some(machine);
                self.apply_actions(actions);
                let _ = reply.send(Outcome::ok());
                false
            }
            SessionRequest::QueryWorld { reply } => {
                let snapshot = self.world.snapshot(tick_ms());
                let _ = reply.send(snapshot);
                false
            }
            SessionRequest::Close { reply } => {
                let mut outcome = Outcome::ok();
                if self.shared.phase() == SessionPhase::InGame {
                    // Штатный выход: клиент сам отправит `LogoutRequest` и
                    // успеет его записать до завершения процесса.
                    match client::logout() {
                        Ok(frame) => match self.send_game_frame(frame) {
                            Ok(()) => std::thread::sleep(Duration::from_millis(300)),
                            Err(message) => outcome = Outcome::error(Status::Transport, message),
                        },
                        Err(error) => {
                            outcome =
                                Outcome::error(Status::Rejected, format!("LogoutRequest: {error}"));
                        }
                    }
                }
                if self.shared.pid() != 0
                    && let Err(message) =
                        launch::terminate_process(self.shared.pid(), Duration::from_secs(5))
                {
                    outcome = Outcome::error(Status::Transport, message);
                }
                let _ = reply.send(outcome);
                self.closing = true;
                true
            }
            SessionRequest::Stop => {
                if self.shared.pid() != 0 {
                    let _ = launch::terminate_process(self.shared.pid(), Duration::from_secs(5));
                }
                self.closing = true;
                true
            }
        }
    }

    fn run_command(&mut self, command: Command) -> Outcome {
        let origin = self
            .world
            .own()
            .map(|actor| actor.position)
            .unwrap_or_default();
        match command {
            Command::MoveTo { x, y, z } => {
                self.send_game(client::move_to(Position::new(x, y, z), origin, 1))
            }
            Command::Attack { object_id } => self.send_game(client::attack(object_id, origin, 0)),
            Command::Action {
                object_id,
                action_id,
            } => {
                let shift = u8::from(action_id != 0);
                self.send_game(client::action(object_id, origin, shift))
            }
            Command::Say {
                chat_type,
                text,
                target,
            } => self.send_game(client::say(chat_type, &text, &target)),
            Command::UseSkill {
                skill_id,
                ctrl_pressed,
                shift_pressed,
            } => self.send_game(client::use_skill(skill_id, ctrl_pressed, shift_pressed)),
            Command::TargetSelect { object_id } => {
                // Цель подтверждает сервер (`TargetSelected`); локальная
                // модель не должна опережать его.
                self.send_game(client::action(object_id, origin, 0))
            }
            Command::TargetCancel => self.send_game(client::target_cancel(0)),
            Command::EnterWorld => self.send_game(client::enter_world()),
            Command::Logout => self.send_game(client::logout()),
            Command::Restart => self.send_game(client::restart()),
            Command::RestartPoint { point } => self.send_game(client::restart_point(point)),
            Command::ValidatePosition { x, y, z, heading } => self.send_game(
                client::validate_position(Position::new(x, y, z), heading, 0),
            ),
            Command::UseItem { object_id } => self.send_game(client::use_item(object_id)),
            Command::RequestItemList => self.send_game(client::request_item_list()),
            Command::Raw { stream, frame } => {
                let stream = match stream {
                    1 => StreamKind::Login,
                    2 => StreamKind::Game,
                    _ => {
                        return Outcome::error(
                            Status::InvalidRequest,
                            "поток Raw должен быть 1 (login) или 2 (game)",
                        );
                    }
                };
                let flags = match stream {
                    StreamKind::Login => PKT_DECRYPTED | PKT_AUTH_STREAM,
                    _ => PKT_DECRYPTED,
                };
                match self.send_message(
                    Message::SendPacket {
                        stream,
                        pkt_flags: flags,
                        raw: frame,
                    },
                    0,
                ) {
                    Ok(()) => Outcome::ok(),
                    Err(message) => Outcome::error(Status::Transport, message),
                }
            }
        }
    }

    fn send_game(&mut self, frame: Result<Vec<u8>, ghostline_l2::DecodeError>) -> Outcome {
        match frame {
            Ok(frame) => match self.send_game_frame(frame) {
                Ok(()) => Outcome::ok(),
                Err(message) => Outcome::error(Status::Transport, message),
            },
            Err(error) => Outcome::error(Status::Rejected, format!("кадр команды: {error}")),
        }
    }
}

/// Монотонное время агента в миллисекундах для снимков мира.
pub fn tick_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}
