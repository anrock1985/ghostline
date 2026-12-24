//! Сессия одного клиента: соединение с адаптером, автовход, модель мира и
//! выполнение команд внешнего приложения.
//!
//! Сессия живёт в отдельном потоке: медленный клиент одного персонажа не
//! задерживает остальные. Управляющие соединения общаются с ней через канал,
//! а события мира уходят в общую [`EventBus`].

use crate::diag;
use crate::event::EventBus;
use crate::event_dump::{self, EventDump};
use crate::launch;
use crate::movement::{
    CommandOrigin, MovementEpoch, StopGuard, adapter_clock_ms, confirms_position,
};
use crate::packet_dump::{Direction, PacketDump};
use crate::resources::AttemptHandle;
use crate::session::{LoginAction, LoginMachine};
use crate::tools::Tools;
use crate::trace::{self, Trace};
use crate::world::World;
use ghostline_l2::client;
use ghostline_l2::server::{decode_game, decode_login};
use ghostline_l2::{CharTemplate, LoginEvent, Position, ServerEvent, WorldEvent};
use ghostline_probe::Transport;
use ghostline_probe::pipe::PipeTransport;
use ghostline_proto::control::{
    CLIENT_FLAG_DOOR_EVENTS, CLIENT_FLAG_DOORS_REVISION, CLIENT_FLAG_PARTY_ACTIONS,
    CLIENT_FLAG_PARTY_EVENTS, CharacterCreationResult, CharacterEntry, CharacterState,
    CharacterTemplate, Command, ControlMessage, ExpectedTarget, LaunchSettings, LoginRequest,
    PartyActionReason, PartyChange, PartyInviteCloseReason, SessionEvent, Status,
};
use ghostline_proto::{
    ABI_VERSION, Message, PKT_AUTH_STREAM, PKT_DECRYPTED, PROTOCOL_VERSION, SessionPhase,
    StreamKind,
};
use std::collections::HashMap;
use std::fmt;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Пауза перед повторным запросом таблицы классов `NewCharacter` (`0x0E`).
const CREATION_TEMPLATE_RETRY: Duration = Duration::from_millis(1_000);
/// Сколько раз запрашивать таблицу классов, если сервер её не прислал.
const CREATION_TEMPLATE_MAX_ATTEMPTS: u8 = 4;
/// Сколько ждать ответ сервера на `CharCreate` (`0x19`/`0x1A`).
const CREATION_RESULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Способ отправки кадра создания персонажа.
///
/// Живой клиент перед `CharCreate` (`0x0B`) запрашивает таблицу классов
/// `NewCharacter` (`0x0E`) и подставляет базовые характеристики класса из ответа
/// `CharTemplates` (`0x17`). Автономный путь шлёт `0x0B` сразу с нулевыми
/// характеристиками: сервер, по спецификации Interlude, значения из кадра не
/// использует. Режим задаётся флагом агента `--create-mode`, значением по
/// умолчанию выбран `client` — путь, которым пользуется живой клиент.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateMode {
    /// Как живой клиент: `0x0E` → `0x17` → `0x0B` с характеристиками класса.
    Client,
    /// Напрямую: `0x0B` с нулевыми характеристиками, без запроса `0x0E`.
    Direct,
}

impl CreateMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Direct => "direct",
        }
    }
}

/// Всё, что нужно сессии для запуска и подключения.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub tools: Tools,
    pub log_dir: PathBuf,
    pub backend: u32,
    /// Способ отправки кадра создания персонажа (см. [`CreateMode`]).
    pub create_mode: CreateMode,
    pub(crate) trace: Trace,
    /// Обязательный локальный дамп событий попытки.
    pub(crate) dump: EventDump,
    /// Попытка для замеров ресурсов и итоговой записи журнала.
    pub(crate) attempt: AttemptHandle,
}

/// Состояние, которое читают управляющие соединения без обращения к потоку.
#[derive(Debug)]
pub struct SessionShared {
    pub session_id: u32,
    pid: AtomicU32,
    phase: AtomicU8,
    /// Запрошенный при входе мир; заменяется фактически выбранным сервером.
    server_id: AtomicU32,
    account: Mutex<String>,
    character: Mutex<String>,
}

impl SessionShared {
    pub fn new(session_id: u32, account: &str) -> Self {
        Self {
            session_id,
            pid: AtomicU32::new(0),
            phase: AtomicU8::new(SessionPhase::Disconnected as u8),
            server_id: AtomicU32::new(0),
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

    pub fn server_id(&self) -> u32 {
        self.server_id.load(Ordering::Relaxed)
    }

    fn set_server_id(&self, server_id: u32) {
        self.server_id.store(server_id, Ordering::Relaxed);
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
        subscriber: u64,
        command_id: u32,
        command: Command,
        reply: Sender<Outcome>,
    },
    Login {
        request: LoginRequest,
        reply: Sender<Outcome>,
    },
    QueryWorld {
        /// Подписчик, которому сессия отправит снимок через шину.
        subscriber: u64,
        /// `seq` запроса: ответ должен нести его же.
        seq: u32,
    },
    QueryDoors {
        subscriber: u64,
        seq: u32,
    },
    QueryParty {
        subscriber: u64,
        seq: u32,
    },
    QueryCharacters {
        reply: Sender<CharacterState>,
    },
    Close {
        reply: Sender<Outcome>,
    },
    Stop,
}

/// Запускает поток сессии и возвращает канал управления.
pub(crate) fn start_session(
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
    let attempt = config.attempt.clone();
    let settings = settings.normalized();
    let (transport, pid, already_attached) = match connect_process(session_id, &settings, &config) {
        Ok(connected) => connected,
        Err(failure) => {
            shared.set_phase(SessionPhase::Disconnected);
            record_event(
                &config.trace,
                &config.dump,
                format_args!(
                    "event=launch_failed session={session_id} stage={} client_started={} game_events=0 message={}",
                    failure.stage,
                    u8::from(failure.client_started),
                    event_dump::quote(&failure.message)
                ),
            );
            attempt.finish("launch_failed");
            let message = failure.message;
            let _ = ready.send(Err(message.clone()));
            // Код и текст ошибки попадут в журнал при отправке `LaunchAck`:
            // запись на месте ответа исключает дубль одной и той же ошибки.
            bus.publish(&ControlMessage::SessionEvent {
                session_id,
                revision: 0,
                event: SessionEvent::Error {
                    code: Status::LaunchFailed as u32,
                    message,
                },
            });
            return;
        }
    };
    shared.set_pid(pid);
    attempt.set_client_pid(pid);
    record_event(
        &config.trace,
        &config.dump,
        format_args!(
            "event=session_ready session={session_id} client_pid={pid} backend={}",
            config.backend
        ),
    );

    if !already_attached {
        let flag = session_log_dir(&config, session_id).join("scan_complete.flag");
        if !launch::wait_scan_complete(&flag, Duration::from_secs(60)) {
            let message = "адаптер не сообщил о завершении сканирования за 60 с";
            record_event(
                &config.trace,
                &config.dump,
                format_args!(
                    "event=session_error session={session_id} code={} message={}",
                    Status::NotReady as u32,
                    event_dump::quote(message)
                ),
            );
            diag::log_error(&config.log_dir, session_id, Status::NotReady, message);
            bus.publish(&ControlMessage::SessionEvent {
                session_id,
                revision: 0,
                event: SessionEvent::Error {
                    code: Status::NotReady as u32,
                    message: message.to_owned(),
                },
            });
        }
    }

    let mut runtime = Runtime {
        session_id,
        transport,
        bus,
        shared,
        log_dir: config.log_dir.clone(),
        trace: config.trace.clone(),
        dump: config.dump.clone(),
        packet_dump: PacketDump::start_if_enabled(&config.log_dir, session_id, pid),
        world: World::default(),
        movement_epoch: None,
        command_origin: CommandOrigin::default(),
        stop_guard: StopGuard::default(),
        machine: None,
        templates: Vec::new(),
        characters: Vec::new(),
        characters_ready: false,
        creation: None,
        creation_pending: false,
        creation_deadline: None,
        create_mode: config.create_mode,
        pending_creation: None,
        seq: 1,
        buffer: Vec::with_capacity(ghostline_proto::MAX_FRAME_LEN),
        closing: false,
        end_reason: "disconnected",
        attempt,
        party_invites: PartyInvites::default(),
    };

    let (machine, actions) = start_login_machine(&settings.login);
    runtime.machine = Some(machine);
    runtime.apply_actions(actions);

    let _ = ready.send(Ok(pid));
    runtime.run(requests);
}

/// Запуск сессии всегда создаёт машину входа: с пустыми реквизитами она
/// объявляет `Login` и ничего не отправляет, чтобы стадия не осталась
/// `Disconnected` до первого ручного действия.
fn start_login_machine(request: &LoginRequest) -> (LoginMachine, Vec<LoginAction>) {
    let now = Instant::now();
    let mut machine = LoginMachine::new(request.clone(), now);
    let actions = machine.start(now);
    (machine, actions)
}

struct LaunchFailure {
    stage: &'static str,
    client_started: bool,
    message: String,
}

impl LaunchFailure {
    fn before_client(stage: &'static str, message: String) -> Self {
        Self {
            stage,
            client_started: false,
            message,
        }
    }

    fn after_client(stage: &'static str, message: String) -> Self {
        Self {
            stage,
            client_started: true,
            message,
        }
    }
}

fn connect_process(
    session_id: u32,
    settings: &LaunchSettings,
    config: &SessionConfig,
) -> Result<(PipeTransport, u32, bool), LaunchFailure> {
    if settings.game_path.trim().is_empty() {
        return Err(LaunchFailure::before_client(
            "config",
            "не задан game_path: укажите каталог system или путь к l2.exe".to_owned(),
        ));
    }
    let exe = launch::resolve_game_exe(std::path::Path::new(&settings.game_path))
        .map_err(|message| LaunchFailure::before_client("resolve", message))?;
    let launched = launch::launch_client(&exe, settings.deelevate_client)
        .map_err(|message| LaunchFailure::before_client("start_client", message))?;
    record_event(
        &config.trace,
        &config.dump,
        format_args!(
            "event=client_launched session={session_id} client_pid={}",
            launched.pid
        ),
    );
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
            return Err(LaunchFailure::after_client("attach", message));
        }
    };
    record_event(
        &config.trace,
        &config.dump,
        format_args!(
            "event=adapter_attached session={session_id} client_pid={} already_attached={}",
            launched.pid, report.already_attached
        ),
    );

    if !launch::wait_pipe_ready(&report.pipe, Duration::from_secs(15)) {
        let _ = launch::terminate_process(launched.pid, Duration::from_secs(5));
        return Err(LaunchFailure::after_client(
            "pipe_ready",
            format!("канал {} не появился за 15 с", report.pipe),
        ));
    }

    let mut transport = match PipeTransport::connect(launched.pid, Duration::from_secs(10)) {
        Ok(transport) => transport,
        Err(error) => {
            let _ = launch::terminate_process(launched.pid, Duration::from_secs(5));
            return Err(LaunchFailure::after_client(
                "connect_pipe",
                format!("подключение к адаптеру: {error}"),
            ));
        }
    };
    if let Err(message) = handshake(&mut transport, launched.pid) {
        let _ = launch::terminate_process(launched.pid, Duration::from_secs(5));
        return Err(LaunchFailure::after_client("handshake", message));
    }
    Ok((transport, launched.pid, report.already_attached))
}

fn record_event(trace: &Trace, dump: &EventDump, entry: fmt::Arguments<'_>) {
    trace.record(entry);
    dump.record(entry);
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

fn party_action_reason_name(reason: PartyActionReason) -> &'static str {
    match reason {
        PartyActionReason::InviterMismatch => "inviter_mismatch",
        PartyActionReason::OfferReplaced => "offer_replaced",
        PartyActionReason::OfferClosed => "offer_closed",
        PartyActionReason::GenerationMismatch => "generation_mismatch",
        PartyActionReason::NoOffer => "no_offer",
        PartyActionReason::Ambiguous => "ambiguous",
        PartyActionReason::Expired => "expired",
        PartyActionReason::TransportFailed => "transport_failed",
    }
}

struct Runtime {
    session_id: u32,
    transport: PipeTransport,
    bus: Arc<EventBus>,
    shared: Arc<SessionShared>,
    /// Базовый каталог журналов: ошибки сессии пишутся с тем же кодом, что
    /// уходит приложению.
    log_dir: PathBuf,
    trace: Trace,
    dump: EventDump,
    packet_dump: Option<PacketDump>,
    world: World,
    movement_epoch: Option<MovementEpoch>,
    command_origin: CommandOrigin,
    /// Защита `StopMovement` от более позднего ручного или нового движения.
    stop_guard: StopGuard,
    machine: Option<LoginMachine>,
    /// Последняя таблица классов `CharTemplates` (`0x17`) текущей сессии.
    templates: Vec<CharTemplate>,
    /// Последний список персонажей (`0x13`) текущей сессии.
    characters: Vec<CharacterEntry>,
    /// Список персонажей уже приходил в этой сессии.
    characters_ready: bool,
    /// Результат последнего создания персонажа.
    creation: Option<CharacterCreationResult>,
    /// Кадр создания отправлен, а результат ещё не получен.
    creation_pending: bool,
    /// Когда перестать ждать результат создания.
    creation_deadline: Option<Instant>,
    /// Способ отправки кадра создания персонажа.
    create_mode: CreateMode,
    /// Создание, ожидающее таблицу классов (`0x17`) в режиме
    /// [`CreateMode::Client`]. Пока таблицы нет, запрос `NewCharacter` (`0x0E`)
    /// повторяется, а кадр `0x0B` не отправляется.
    pending_creation: Option<PendingCreation>,
    seq: u32,
    buffer: Vec<u8>,
    closing: bool,
    /// Причина завершения попытки для итоговой записи ресурсов.
    end_reason: &'static str,
    /// Регистрация попытки для замеров ресурсов и итога в журнале.
    attempt: AttemptHandle,
    /// Входящие предложения группы и история закрытых в текущем поколении.
    party_invites: PartyInvites,
}

/// Открытое предложение вступить в группу.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PartyOffer {
    generation: u32,
    id: u32,
    inviter_name: String,
    item_distribution: u32,
    /// Имя отправителя пустое или иное неоднозначное состояние: ответ
    /// запрещён, пока предложение не заменено.
    ambiguous: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClosedOffer {
    Replaced,
    Closed,
}

/// Локальное состояние предложений группы в пределах поколения сессии.
///
/// Серверный кадр `0x39` не содержит ID приглашения или отправителя, поэтому
/// ID выдаёт агент. При новом `0x39` предыдущее предложение закрывается как
/// заменённое; ответ на него уже не передаётся.
#[derive(Debug, Default)]
struct PartyInvites {
    initialized: bool,
    generation: u32,
    next_offer_id: u32,
    open: Option<PartyOffer>,
    closed: HashMap<u32, ClosedOffer>,
}

impl PartyInvites {
    fn close(&mut self, kind: ClosedOffer) -> Option<(u32, u32)> {
        let offer = self.open.take()?;
        self.closed.insert(offer.id, kind);
        Some((offer.generation, offer.id))
    }

    fn check_answer(
        &self,
        generation: u32,
        offer_id: u32,
        inviter_name: &str,
        in_game: bool,
    ) -> Result<(), PartyActionReason> {
        if generation != self.generation {
            return Err(PartyActionReason::GenerationMismatch);
        }
        if !in_game {
            return Err(if self.open.is_some() {
                PartyActionReason::OfferClosed
            } else {
                PartyActionReason::NoOffer
            });
        }
        match &self.open {
            Some(offer) if offer.id == offer_id => {
                if offer.ambiguous {
                    return Err(PartyActionReason::Ambiguous);
                }
                if offer.inviter_name != inviter_name {
                    return Err(PartyActionReason::InviterMismatch);
                }
                Ok(())
            }
            _ => Err(match self.closed.get(&offer_id) {
                Some(ClosedOffer::Replaced) => PartyActionReason::OfferReplaced,
                Some(ClosedOffer::Closed) => PartyActionReason::OfferClosed,
                None => PartyActionReason::NoOffer,
            }),
        }
    }
}

/// Проверяет ожидаемого адресата по последнему наблюдённому состоянию мира.
///
/// Сравниваются поколение, собственный `target_id`, наличие записи объекта и
/// её `incarnation`. Перемещение того же экземпляра не меняет `incarnation`,
/// поэтому не отменяет действие.
fn check_expected_target(
    world: &World,
    in_game: bool,
    expected: ExpectedTarget,
) -> Result<(), String> {
    if !in_game {
        return Err("сессия не в игровом мире".to_owned());
    }
    if world.generation != expected.generation {
        return Err(format!(
            "поколение мира изменилось: ожидалось {}, текущее {}",
            expected.generation, world.generation
        ));
    }
    if expected.object_id == 0 || world.target_id != expected.object_id {
        return Err(format!(
            "выбранная цель не совпадает: ожидался объект {}, текущая цель {}",
            expected.object_id, world.target_id
        ));
    }
    let Some(actor) = world.actors.get(&expected.object_id) else {
        return Err(format!(
            "объект {} отсутствует в наблюдаемом мире",
            expected.object_id
        ));
    };
    if expected.incarnation == 0 || actor.incarnation != expected.incarnation {
        return Err(format!(
            "экземпляр объекта {} изменился: ожидался {}, наблюдаемый {}",
            expected.object_id, expected.incarnation, actor.incarnation
        ));
    }
    Ok(())
}

/// Параметры создания персонажа, ожидающего таблицу классов.
#[derive(Debug, Clone)]
struct PendingCreation {
    name: String,
    race: u32,
    sex: u32,
    class_id: u32,
    hair_style: u32,
    hair_color: u32,
    face: u32,
    /// Сколько раз уже отправлен запрос `NewCharacter` (`0x0E`).
    attempts: u8,
    /// Когда повторить запрос, если таблица всё ещё не пришла.
    due: Instant,
}

impl Runtime {
    fn record_event(&self, entry: fmt::Arguments<'_>) {
        record_event(&self.trace, &self.dump, entry);
    }

    fn run(mut self, requests: Receiver<SessionRequest>) {
        loop {
            if let Some(error) = self.dump.failure() {
                self.publish_error(
                    Status::NotReady,
                    format!("запись дампа событий прервана: {error}"),
                );
                let pid = self.shared.pid();
                if pid != 0 {
                    let _ = launch::terminate_process(pid, Duration::from_secs(5));
                }
                self.finish("dump_write_failed");
                return;
            }
            while let Ok(request) = requests.try_recv() {
                if self.handle_request(request) {
                    self.finish(self.end_reason);
                    return;
                }
            }
            if self.closing {
                self.finish(self.end_reason);
                return;
            }

            let now = Instant::now();
            match self
                .transport
                .recv(&mut self.buffer, Some(now + Duration::from_millis(10)))
            {
                Ok(0) => {
                    self.report_disconnected("адаптер закрыл канал");
                    self.finish("disconnected");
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
                    self.finish("transport_error");
                    return;
                }
            }
            self.tick();
        }
    }

    fn finish(&mut self, reason: &str) {
        self.close_open_invite(PartyInviteCloseReason::ConnectionLost);
        self.attempt.finish(reason);
        self.shared.set_phase(SessionPhase::Disconnected);
    }

    fn tick(&mut self) {
        let now = Instant::now();
        if let Some(machine) = self.machine.as_mut() {
            let actions = machine.tick(now);
            self.apply_actions(actions);
        }
        self.retry_pending_creation(now);
        self.expire_creation(now);
    }

    /// Создание без ответа сервера не должно оставлять приложение в вечном
    /// ожидании: исход неизвестен, поэтому сообщаем об этом и снимаем флаг.
    fn expire_creation(&mut self, now: Instant) {
        let Some(deadline) = self.creation_deadline else {
            return;
        };
        if now < deadline {
            return;
        }
        self.cancel_creation_pending();
        self.publish_error(
            Status::NotReady,
            format!(
                "сервер не ответил на создание персонажа за {} с; \
                 исход неизвестен, проверьте список персонажей",
                CREATION_RESULT_TIMEOUT.as_secs(),
            ),
        );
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
                state,
                reason_code,
                tick_ms,
            } => {
                self.record_event(format_args!(
                    "event=adapter_state session={} adapter_seq={} adapter_tick={tick_ms} state={state:?} reason={reason_code}",
                    self.session_id, header.seq
                ));
                self.on_session_state(state, reason_code);
            }
            Message::PacketIn {
                tick_ms,
                stream,
                pkt_flags,
                raw,
            } => {
                let fields = trace::packet_fields(stream, pkt_flags, &raw, true);
                self.record_event(format_args!(
                    "event=packet_in session={} adapter_seq={} adapter_tick={tick_ms} own_id={} {fields}",
                    self.session_id, header.seq, self.world.own_id
                ));
                if let Some(dump) = &self.packet_dump {
                    dump.record(Direction::In, tick_ms, stream, pkt_flags, &raw);
                }
                if pkt_flags & PKT_DECRYPTED == 0 {
                    return;
                }
                self.on_packet_in(stream, &raw, header.seq, tick_ms);
            }
            Message::PacketOut {
                tick_ms,
                stream,
                pkt_flags,
                raw,
            } => {
                let fields = trace::packet_fields(stream, pkt_flags, &raw, false);
                self.record_event(format_args!(
                    "event=packet_out session={} adapter_seq={} adapter_tick={tick_ms} own_id={} {fields}",
                    self.session_id, header.seq, self.world.own_id
                ));
                if let Some(dump) = &self.packet_dump {
                    dump.record(Direction::Out, tick_ms, stream, pkt_flags, &raw);
                }
                if pkt_flags & PKT_DECRYPTED == 0 {
                    return;
                }
                if let Some(event) = self
                    .current_movement_epoch()
                    .and_then(|epoch| epoch.observe(stream, pkt_flags, tick_ms, &raw))
                {
                    match &event {
                        SessionEvent::ClientPositionReported { position, .. } => {
                            self.command_origin.client_position(tick_ms, *position);
                        }
                        SessionEvent::MoveToObserved {
                            adapter_tick_ms,
                            synthetic,
                            ..
                        } => {
                            self.stop_guard.note_observed(*adapter_tick_ms, *synthetic);
                        }
                        _ => {}
                    }
                    self.publish_movement(event, None);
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
            Message::SendPacketAck {
                status,
                bridge_tick_ms,
            } => {
                self.record_event(format_args!(
                    "event=adapter_send_ack session={} adapter_seq={} adapter_tick={bridge_tick_ms} status={status}",
                    self.session_id, header.seq
                ));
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
        if state == SessionPhase::Disconnected {
            self.close_open_invite(PartyInviteCloseReason::ConnectionLost);
        }
        if state == SessionPhase::Disconnected && self.world.entered_world {
            self.world.entered_world = false;
            self.world.set_phase(SessionPhase::Disconnected as u8);
            self.shared.set_phase(SessionPhase::Disconnected);
            self.publish_phase(SessionPhase::Disconnected, reason);
        }
        if state == SessionPhase::Disconnected {
            self.stop_guard.reset();
            self.sync_invite_generation();
        }
    }

    fn on_packet_in(
        &mut self,
        stream: StreamKind,
        raw: &[u8],
        adapter_seq: u32,
        adapter_tick_ms: u64,
    ) {
        match stream {
            StreamKind::Login => {
                let event = match decode_login(raw) {
                    Ok(event) => event,
                    Err(error) => {
                        self.trace_decode_result(adapter_seq, "login_error");
                        self.publish_error(
                            Status::Transport,
                            format!("login-кадр не разобран: {error}"),
                        );
                        return;
                    }
                };
                self.trace_decode_result(adapter_seq, "login");
                if let LoginEvent::CharacterSelected { name, object_id } = &event {
                    self.world.set_own(*object_id, name);
                    self.shared.set_character(name);
                }
                self.publish_login_event(&event);
                if matches!(event, LoginEvent::CharTemplates { .. }) {
                    self.resolve_pending_creation();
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
                        self.trace_decode_result(adapter_seq, "login");
                        // Список персонажей и ответы создания сервер присылает
                        // по игровому соединению: это шаги входа, не событие мира.
                        self.publish_login_event(&event);
                        if matches!(event, LoginEvent::CharTemplates { .. }) {
                            self.resolve_pending_creation();
                        }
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
                        self.trace_decode_result(adapter_seq, "world_error");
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
                let event_name = trace::world_name(&event);
                let details = trace::world_fields(&event);
                let previous_own_id = self.world.own_id;
                let own_position = confirms_position(&event, previous_own_id);
                let own_teleported = matches!(&event, ghostline_l2::WorldEvent::Teleported { object_id, .. }
                    if *object_id == previous_own_id);
                // Удаление двери нужно передать расширенным клиентам отдельным
                // уведомлением: обычный `Removed` не несёт `door_id`.
                let removed_door = match &event {
                    WorldEvent::Removed { object_id } => self.world.door(*object_id),
                    _ => None,
                };
                let party_revision_before = self.world.party_revision;
                let generation_before = self.world.generation;
                let applied = self.world.apply(event, tick_ms());
                if self.world.generation != generation_before {
                    self.sync_invite_generation();
                } else if self.world.party_revision != party_revision_before {
                    self.close_open_invite(PartyInviteCloseReason::CompositionChanged);
                }
                if self.world.entered_world
                    && (applied.entered_world
                        || own_teleported
                        || previous_own_id != self.world.own_id)
                {
                    self.movement_epoch = Some(MovementEpoch {
                        generation: self.world.generation,
                        object_id: self.world.own_id,
                        since_tick_ms: adapter_tick_ms,
                    });
                    self.command_origin = CommandOrigin::default();
                    self.command_origin.server_position(adapter_tick_ms);
                    self.stop_guard.reset();
                } else if own_position {
                    self.command_origin.server_position(adapter_tick_ms);
                }
                if applied.left_world || !self.world.entered_world {
                    self.stop_guard.reset();
                }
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
                let filtered = applied.forward.is_none();
                // Двери идут отдельным кадром `DoorEvent`: старые приложения
                // отвергают неизвестный вид `SessionEvent::World`, поэтому
                // событие получают только те, кто объявил флаг в `Hello`.
                let subscribers = match applied.forward {
                    Some(WorldEvent::DoorInfo { object_id, door_id }) => self.bus.publish_flagged(
                        &ControlMessage::DoorEvent {
                            session_id: self.session_id,
                            generation: self.world.generation,
                            revision: self.world.revision,
                            object_id,
                            door_id,
                            open: None,
                            present: true,
                            doors_revision: self.world.doors_revision,
                        },
                        CLIENT_FLAG_DOOR_EVENTS,
                    ),
                    Some(WorldEvent::DoorStatus {
                        object_id,
                        door_id,
                        open,
                    }) => self.bus.publish_flagged(
                        &ControlMessage::DoorEvent {
                            session_id: self.session_id,
                            generation: self.world.generation,
                            revision: self.world.revision,
                            object_id,
                            door_id,
                            open: Some(open),
                            present: true,
                            doors_revision: self.world.doors_revision,
                        },
                        CLIENT_FLAG_DOOR_EVENTS,
                    ),
                    Some(WorldEvent::PartyAll { .. }) => {
                        if self.world.party_revision != party_revision_before {
                            self.publish_party_event(PartyChange::Snapshot)
                        } else {
                            0
                        }
                    }
                    Some(WorldEvent::PartyAdd { .. }) => {
                        if self.world.party_revision != party_revision_before {
                            self.publish_party_event(PartyChange::MemberAdded)
                        } else {
                            0
                        }
                    }
                    Some(WorldEvent::PartyMemberUpdate { .. }) => {
                        if self.world.party_revision != party_revision_before {
                            self.publish_party_event(PartyChange::MemberUpdated)
                        } else {
                            0
                        }
                    }
                    Some(WorldEvent::PartyDeleted { .. }) => {
                        if self.world.party_revision != party_revision_before {
                            self.publish_party_event(PartyChange::MemberRemoved)
                        } else {
                            0
                        }
                    }
                    Some(WorldEvent::PartyCleared) => {
                        if self.world.party_revision != party_revision_before {
                            self.publish_party_event(PartyChange::Cleared)
                        } else {
                            0
                        }
                    }
                    Some(WorldEvent::AskJoinParty {
                        name,
                        item_distribution,
                    }) => {
                        let typed =
                            self.publish_party_invite(name, item_distribution, adapter_tick_ms);
                        // Прежним соединениям без флага оставляем сырой
                        // `Unknown`, как было до появления типизации.
                        if self.world.forward_unknown {
                            let legacy = self.bus.publish_to_unflagged(
                                &ControlMessage::SessionEvent {
                                    session_id: self.session_id,
                                    revision: self.world.revision,
                                    event: SessionEvent::World(WorldEvent::Unknown {
                                        opcode: 0x39,
                                        frame: raw.to_vec(),
                                    }),
                                },
                                CLIENT_FLAG_PARTY_ACTIONS,
                            );
                            typed + legacy
                        } else {
                            typed
                        }
                    }
                    Some(WorldEvent::JoinParty { response }) => {
                        let typed = self.bus.publish_flagged(
                            &ControlMessage::SessionEvent {
                                session_id: self.session_id,
                                revision: self.world.revision,
                                event: SessionEvent::World(WorldEvent::JoinParty { response }),
                            },
                            CLIENT_FLAG_PARTY_ACTIONS,
                        );
                        if self.world.forward_unknown {
                            let legacy = self.bus.publish_to_unflagged(
                                &ControlMessage::SessionEvent {
                                    session_id: self.session_id,
                                    revision: self.world.revision,
                                    event: SessionEvent::World(WorldEvent::Unknown {
                                        opcode: 0x3a,
                                        frame: raw.to_vec(),
                                    }),
                                },
                                CLIENT_FLAG_PARTY_ACTIONS,
                            );
                            typed + legacy
                        } else {
                            typed
                        }
                    }
                    Some(forward) => self.bus.publish(&ControlMessage::SessionEvent {
                        session_id: self.session_id,
                        revision: self.world.revision,
                        event: SessionEvent::World(forward),
                    }),
                    None => 0,
                };
                if let Some(door) = removed_door {
                    let removed_subscribers = self.bus.publish_flagged(
                        &ControlMessage::DoorEvent {
                            session_id: self.session_id,
                            generation: self.world.generation,
                            revision: self.world.revision,
                            object_id: door.object_id,
                            door_id: door.door_id,
                            open: None,
                            present: false,
                            doors_revision: self.world.doors_revision,
                        },
                        CLIENT_FLAG_DOOR_EVENTS | CLIENT_FLAG_DOORS_REVISION,
                    );
                    self.record_event(format_args!(
                        "event=door_removed session={} object={} door={} revision={} doors_revision={} subscribers={removed_subscribers}",
                        self.session_id,
                        door.object_id,
                        door.door_id,
                        self.world.revision,
                        self.world.doors_revision
                    ));
                }
                self.record_event(format_args!(
                    "event=world_applied session={} adapter_seq={adapter_seq} generation={} revision={} own_id={} world_event={event_name} queued={} subscribers={subscribers} filtered={filtered}{details}",
                    self.session_id, self.world.generation, self.world.revision, self.world.own_id, subscribers > 0
                ));
                self.apply_actions(actions);
            }
            StreamKind::Unknown => {}
        }
    }

    fn trace_decode_result(&self, adapter_seq: u32, result: &str) {
        self.record_event(format_args!(
            "event=decode session={} adapter_seq={adapter_seq} result={result}",
            self.session_id
        ));
    }

    fn current_movement_epoch(&self) -> Option<MovementEpoch> {
        self.movement_epoch
            .filter(|epoch| epoch.matches(&self.world))
    }

    fn publish_party_event(&self, change: PartyChange) -> usize {
        let party = self.world.party_view();
        let member_count = party.members.len();
        let subscribers = self.bus.publish_flagged(
            &ControlMessage::PartyEvent {
                session_id: self.session_id,
                generation: self.world.generation,
                revision: self.world.revision,
                party_revision: party.party_revision,
                change,
                state: party.state,
                leader_id: party.leader_id,
                distribution: party.distribution,
                own_included: party.own_included,
                members: party.members,
            },
            CLIENT_FLAG_PARTY_EVENTS,
        );
        self.record_event(format_args!(
            "event=party_event session={} change={} generation={} revision={} party_revision={} state={} leader={} own_included={} members={} subscribers={subscribers}",
            self.session_id,
            change as u8,
            self.world.generation,
            self.world.revision,
            party.party_revision,
            party.state as u8,
            party.leader_id,
            party.own_included,
            member_count
        ));
        subscribers
    }

    /// Закрывает открытое предложение и сбрасывает историю при смене
    /// поколения мира. Предложение прежнего поколения закрывается как
    /// `generation_changed`; ответ на него отклоняется.
    fn sync_invite_generation(&mut self) {
        let current = self.world.generation;
        if self.party_invites.initialized && self.party_invites.generation == current {
            return;
        }
        if self.party_invites.initialized
            && let Some((generation, offer_id)) = self.party_invites.close(ClosedOffer::Closed)
        {
            self.publish_invite_closed(
                generation,
                offer_id,
                PartyInviteCloseReason::GenerationChanged,
            );
        }
        self.party_invites.initialized = true;
        self.party_invites.generation = current;
        self.party_invites.next_offer_id = 0;
        self.party_invites.closed.clear();
    }

    fn publish_invite_closed(
        &self,
        generation: u32,
        offer_id: u32,
        reason: PartyInviteCloseReason,
    ) -> usize {
        let subscribers = self.bus.publish_flagged(
            &ControlMessage::PartyInviteClosed {
                session_id: self.session_id,
                generation,
                offer_id,
                reason,
            },
            CLIENT_FLAG_PARTY_ACTIONS,
        );
        self.record_event(format_args!(
            "event=party_invite_closed session={} generation={generation} offer_id={offer_id} reason={} subscribers={subscribers}",
            self.session_id, reason as u8
        ));
        subscribers
    }

    fn close_open_invite(&mut self, reason: PartyInviteCloseReason) {
        if let Some((generation, offer_id)) = self.party_invites.close(ClosedOffer::Closed) {
            self.publish_invite_closed(generation, offer_id, reason);
        }
    }

    fn publish_party_invite(
        &mut self,
        inviter_name: String,
        item_distribution: u32,
        observed_tick_ms: u64,
    ) -> usize {
        self.sync_invite_generation();
        let replaced = self.party_invites.close(ClosedOffer::Replaced);
        let replaces_offer_id = match replaced {
            Some((generation, offer_id)) => {
                self.publish_invite_closed(generation, offer_id, PartyInviteCloseReason::Replaced);
                offer_id
            }
            None => 0,
        };
        self.party_invites.next_offer_id = self.party_invites.next_offer_id.wrapping_add(1);
        if self.party_invites.next_offer_id == 0 {
            self.party_invites.next_offer_id = 1;
        }
        let offer = PartyOffer {
            generation: self.world.generation,
            id: self.party_invites.next_offer_id,
            ambiguous: inviter_name.is_empty(),
            inviter_name: inviter_name.clone(),
            item_distribution,
        };
        let offer_id = offer.id;
        self.party_invites.open = Some(offer);
        let subscribers = self.bus.publish_flagged(
            &ControlMessage::PartyInvite {
                session_id: self.session_id,
                generation: self.world.generation,
                offer_id,
                inviter_name,
                item_distribution,
                observed_tick_ms,
                replaces_offer_id,
            },
            CLIENT_FLAG_PARTY_ACTIONS,
        );
        self.record_event(format_args!(
            "event=party_invite session={} generation={} offer_id={offer_id} replaces={replaces_offer_id} inviter_len={} item_distribution={item_distribution} subscribers={subscribers}",
            self.session_id,
            self.world.generation,
            self.party_invites
                .open
                .as_ref()
                .map_or(0, |offer| offer.inviter_name.len())
        ));
        subscribers
    }

    fn publish_party_action_result(
        &self,
        subscriber: u64,
        generation: u32,
        command_id: u32,
        offer_id: u32,
        transmitted: bool,
        reason: Option<PartyActionReason>,
    ) {
        self.bus.publish_to(
            subscriber,
            0,
            &ControlMessage::PartyActionResult {
                session_id: self.session_id,
                generation,
                command_id,
                offer_id,
                transmitted,
                reason,
            },
        );
        self.record_event(format_args!(
            "event=party_action_result session={} connection={subscriber} command_id={command_id} generation={generation} offer_id={offer_id} transmitted={transmitted} reason={}",
            self.session_id,
            reason.map_or(0, |reason| reason as u8)
        ));
    }

    fn answer_party_invite(
        &mut self,
        subscriber: u64,
        command_id: u32,
        generation: u32,
        offer_id: u32,
        inviter_name: &str,
        response: u32,
    ) -> Outcome {
        self.sync_invite_generation();
        let in_game = self.shared.phase() == SessionPhase::InGame;
        if let Err(reason) =
            self.party_invites
                .check_answer(generation, offer_id, inviter_name, in_game)
        {
            self.publish_party_action_result(
                subscriber,
                generation,
                command_id,
                offer_id,
                false,
                Some(reason),
            );
            return Outcome::error(
                Status::Rejected,
                format!(
                    "ответ на приглашение не передан: {}",
                    party_action_reason_name(reason)
                ),
            );
        }
        // Помечаем предложение использованным до отправки: повтор после
        // ошибки транспорта не должен передать второй кадр.
        self.party_invites.close(ClosedOffer::Closed);
        let outcome = self.send_game(client::answer_party_invite(response));
        let transmitted = outcome.is_ok();
        let (close_reason, result_reason) = if transmitted {
            (PartyInviteCloseReason::Answered, None)
        } else {
            (
                PartyInviteCloseReason::Ambiguous,
                Some(PartyActionReason::TransportFailed),
            )
        };
        self.publish_invite_closed(generation, offer_id, close_reason);
        self.publish_party_action_result(
            subscriber,
            generation,
            command_id,
            offer_id,
            transmitted,
            result_reason,
        );
        outcome
    }

    fn publish_movement(&mut self, event: SessionEvent, subscriber: Option<u64>) {
        self.world.revision = self.world.revision.wrapping_add(1);
        let message = ControlMessage::SessionEvent {
            session_id: self.session_id,
            revision: self.world.revision,
            event,
        };
        if let Some(subscriber) = subscriber {
            self.bus.publish_to(subscriber, 0, &message);
        } else {
            self.bus.publish(&message);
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
                    // Фактически выбранный мир: его подтверждает сам сервер.
                    self.shared.set_server_id(server_id);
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
                        self.sync_invite_generation();
                        self.record_event(format_args!(
                            "event=phase session={} phase={} reason={reason}",
                            self.session_id, phase as u8
                        ));
                    }
                    self.bus.publish(&ControlMessage::SessionEvent {
                        session_id: self.session_id,
                        revision: self.world.revision,
                        event,
                    });
                }
                LoginAction::Error(message) => {
                    self.publish_error(Status::Rejected, message);
                }
                LoginAction::NotReady(message) => {
                    self.publish_error(Status::NotReady, message);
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

    /// Публикует внешнему приложению событие шага входа: список персонажей,
    /// таблицу классов и результат создания. Остальные шаги входа наружу не
    /// выходят. Таблица классов запоминается: по ней агент в режиме
    /// [`CreateMode::Client`] заполняет характеристики в кадре `0x0B`.
    fn publish_login_event(&mut self, event: &LoginEvent) {
        let session_event = match event {
            LoginEvent::CharacterSelection { characters } => {
                self.characters = characters
                    .iter()
                    .map(|character| CharacterEntry {
                        slot: character.slot,
                        name: character.name.clone(),
                        object_id: character.object_id,
                    })
                    .collect();
                self.characters_ready = true;
                SessionEvent::CharacterList {
                    characters: self.characters.clone(),
                }
            }
            LoginEvent::CharTemplates { templates } => {
                self.templates = templates.clone();
                SessionEvent::CharacterTemplates {
                    templates: templates
                        .iter()
                        .copied()
                        .map(CharacterTemplate::from)
                        .collect(),
                }
            }
            LoginEvent::CharCreateOk => {
                self.finish_creation(CharacterCreationResult {
                    ok: true,
                    reason: 0,
                });
                SessionEvent::CharacterCreated {
                    ok: true,
                    reason: 0,
                }
            }
            LoginEvent::CharCreateFail { reason } => {
                self.finish_creation(CharacterCreationResult {
                    ok: false,
                    reason: *reason,
                });
                SessionEvent::CharacterCreated {
                    ok: false,
                    reason: *reason,
                }
            }
            _ => return,
        };
        let description = match &session_event {
            SessionEvent::CharacterList { characters } => {
                format!("kind=CharacterList count={}", characters.len())
            }
            SessionEvent::CharacterTemplates { templates } => {
                format!("kind=CharacterTemplates count={}", templates.len())
            }
            SessionEvent::CharacterCreated { ok, reason } => {
                format!("kind=CharacterCreated ok={ok} reason={reason}")
            }
            _ => "kind=session_event".to_owned(),
        };
        self.record_event(format_args!(
            "event=login_event session={} {description}",
            self.session_id
        ));
        self.bus.publish(&ControlMessage::SessionEvent {
            session_id: self.session_id,
            revision: self.world.revision,
            event: session_event,
        });
    }

    /// Запоминает исход создания: он нужен приложению, если событие
    /// `CharacterCreated` было потеряно вместе с управляющим каналом.
    fn finish_creation(&mut self, result: CharacterCreationResult) {
        self.creation = Some(result);
        self.creation_pending = false;
        self.creation_deadline = None;
    }

    fn publish_phase(&self, phase: SessionPhase, reason: u32) {
        self.record_event(format_args!(
            "event=phase session={} phase={} reason={reason}",
            self.session_id, phase as u8
        ));
        self.bus.publish(&ControlMessage::SessionEvent {
            session_id: self.session_id,
            revision: self.world.revision,
            event: SessionEvent::PhaseChanged {
                phase: phase as u8,
                reason,
            },
        });
    }

    fn publish_error(&self, status: Status, message: String) {
        self.record_event(format_args!(
            "event=session_error session={} code={} message={}",
            self.session_id,
            status as u32,
            event_dump::quote(&message)
        ));
        diag::log_error(&self.log_dir, self.session_id, status, &message);
        self.bus.publish(&ControlMessage::SessionEvent {
            session_id: self.session_id,
            revision: self.world.revision,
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
        let adapter_seq = self.seq;
        let frame = message
            .encode_frame(0, self.seq)
            .map_err(|error| format!("кадр к адаптеру: {error}"))?;
        self.seq = self.seq.wrapping_add(1);
        let result = self
            .transport
            .send(&frame, Some(Instant::now() + Duration::from_secs(2)))
            .map_err(|error| format!("отправка в адаптер (seq={related_seq}): {error}"));
        if let Message::SendPacket {
            stream,
            pkt_flags,
            raw,
        } = &message
        {
            let fields = trace::packet_fields(*stream, *pkt_flags, raw, false);
            self.record_event(format_args!(
                "event=adapter_send session={} adapter_seq={adapter_seq} own_id={} sent={} {fields}",
                self.session_id, self.world.own_id, result.is_ok()
            ));
        }
        result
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
            SessionRequest::Command {
                subscriber,
                command_id,
                command,
                reply,
            } => {
                let details = trace::command_fields(&command);
                self.record_event(format_args!(
                    "event=command session={} command_id={command_id} generation={} revision={} own_id={}{details}",
                    self.session_id, self.world.generation, self.world.revision, self.world.own_id
                ));
                let outcome = self.run_command(command, subscriber, command_id);
                let _ = reply.send(outcome);
                false
            }
            SessionRequest::Login { request, reply } => {
                if let Some(machine) = self.machine.as_ref() {
                    let can_start = machine.waiting_for_manual_login();
                    if !can_start {
                        let message = if machine.failed() {
                            "вход завершился на выборе персонажа: используйте Relogin"
                        } else if machine.has_empty_credentials() {
                            "клиент уже прошёл авторизацию: используйте Relogin"
                        } else {
                            "вход уже выполняется для этой сессии"
                        };
                        let _ = reply.send(Outcome::error(Status::Busy, message));
                        return false;
                    }
                }
                if !request.is_complete() {
                    let _ = reply.send(Outcome::error(
                        Status::InvalidRequest,
                        "нужны имя пользователя и пароль",
                    ));
                    return false;
                }
                self.shared.set_account(&request.user);
                self.shared.set_server_id(u32::from(request.server_id));
                let (machine, actions) = start_login_machine(&request);
                self.machine = Some(machine);
                self.apply_actions(actions);
                let _ = reply.send(Outcome::ok());
                false
            }
            SessionRequest::QueryWorld { subscriber, seq } => {
                // Снимок идёт через шину в том же порядке, что и события:
                // приложение не увидит состояние новее последующих изменений.
                let snapshot = self.world.snapshot(tick_ms());
                if let Some(own) = &snapshot.own {
                    let at = trace::position(own.position);
                    self.record_event(format_args!(
                        "event=snapshot session={} connection={subscriber} request_seq={seq} generation={} revision={} doors_revision={} own_id={} position={at} target={}",
                        self.session_id, snapshot.generation, snapshot.revision, self.world.doors_revision, own.object_id, snapshot.target_id
                    ));
                }
                self.bus.publish_to(
                    subscriber,
                    seq,
                    &ControlMessage::WorldSnapshot {
                        session_id: self.session_id,
                        snapshot,
                        doors_revision: self.world.doors_revision,
                    },
                );
                false
            }
            SessionRequest::QueryDoors { subscriber, seq } => {
                // Снимок дверей не входит в `WorldSnapshot`: старые
                // приложения разбирают его по прежним полям.
                let doors = self.world.door_list();
                self.record_event(format_args!(
                    "event=doors_snapshot session={} connection={subscriber} request_seq={seq} generation={} revision={} doors_revision={} doors={}",
                    self.session_id,
                    self.world.generation,
                    self.world.revision,
                    self.world.doors_revision,
                    doors.len()
                ));
                self.bus.publish_to(
                    subscriber,
                    seq,
                    &ControlMessage::DoorsAck {
                        session_id: self.session_id,
                        status: Status::Ok as u32,
                        generation: self.world.generation,
                        revision: self.world.revision,
                        doors_revision: self.world.doors_revision,
                        doors,
                        message: String::new(),
                    },
                );
                false
            }
            SessionRequest::QueryParty { subscriber, seq } => {
                // Снимок группы не входит в `WorldSnapshot`: старые
                // приложения разбирают его по прежним полям.
                let party = self.world.party_view();
                self.record_event(format_args!(
                    "event=party_snapshot session={} connection={subscriber} request_seq={seq} generation={} revision={} party_revision={} state={} leader={} own_included={} members={}",
                    self.session_id,
                    self.world.generation,
                    self.world.revision,
                    party.party_revision,
                    party.state as u8,
                    party.leader_id,
                    party.own_included,
                    party.members.len()
                ));
                self.bus.publish_to(
                    subscriber,
                    seq,
                    &ControlMessage::PartyAck {
                        session_id: self.session_id,
                        status: Status::Ok as u32,
                        generation: self.world.generation,
                        revision: self.world.revision,
                        party_revision: party.party_revision,
                        state: party.state,
                        leader_id: party.leader_id,
                        distribution: party.distribution,
                        own_included: party.own_included,
                        members: party.members,
                        message: String::new(),
                    },
                );
                false
            }
            SessionRequest::QueryCharacters { reply } => {
                let _ = reply.send(CharacterState {
                    characters: self.characters.clone(),
                    list_ready: self.characters_ready,
                    creation: self.creation,
                    creation_pending: self.creation_pending,
                });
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
                self.attempt.finish("close");
                let _ = reply.send(outcome);
                self.end_reason = "close";
                self.closing = true;
                true
            }
            SessionRequest::Stop => {
                if self.shared.pid() != 0 {
                    let _ = launch::terminate_process(self.shared.pid(), Duration::from_secs(5));
                }
                self.attempt.finish("stop");
                self.end_reason = "stop";
                self.closing = true;
                true
            }
        }
    }

    fn run_command(&mut self, command: Command, subscriber: u64, command_id: u32) -> Outcome {
        let server_position = self
            .world
            .own()
            .map(|actor| actor.position)
            .unwrap_or_default();
        let origin = if self.current_movement_epoch().is_some() {
            self.command_origin.position(server_position)
        } else {
            server_position
        };
        match command {
            Command::MoveTo { x, y, z } => {
                self.request_move(Position::new(x, y, z), origin, subscriber, command_id)
            }
            Command::MoveToFrom {
                origin,
                destination,
            } => self.request_move(destination, origin, subscriber, command_id),
            Command::StopMovement {
                generation,
                object_id,
                expected_move_tick_ms,
            } => self.request_stop(
                generation,
                object_id,
                expected_move_tick_ms,
                origin,
                subscriber,
                command_id,
            ),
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
                expected,
            } => {
                if let Some(expected) = expected
                    && let Err(message) = check_expected_target(
                        &self.world,
                        self.shared.phase() == SessionPhase::InGame,
                        expected,
                    )
                {
                    return Outcome::error(Status::TargetMismatch, message);
                }
                self.send_game(client::use_skill(skill_id, ctrl_pressed, shift_pressed))
            }
            Command::TargetSelect { object_id } => {
                // Цель подтверждает сервер (`TargetSelected`); локальная
                // модель не должна опережать его.
                self.send_game(client::action(object_id, origin, 0))
            }
            Command::TargetCancel => self.send_game(client::target_cancel(0)),
            Command::SetRunning { running } => {
                self.send_game(client::change_move_type(u32::from(running)))
            }
            Command::SetStanding { standing } => {
                self.send_game(client::change_wait_type(u32::from(standing)))
            }
            Command::ChooseNpcDialogAction {
                dialog_revision,
                action_index,
            } => {
                match self
                    .world
                    .take_npc_dialog_action(dialog_revision, action_index)
                {
                    Ok(action) => self.send_game(client::npc_dialog_action(&action)),
                    Err(Status::NotReady) => {
                        Outcome::error(Status::NotReady, "нет активной страницы диалога NPC")
                    }
                    Err(status) => Outcome::error(status, "нет такого действия в диалоге NPC"),
                }
            }
            Command::EnterWorld => self.send_game(client::enter_world()),
            Command::Logout => self.send_game(client::logout()),
            Command::Restart => self.send_game(client::restart()),
            Command::RestartPoint { point } => self.send_game(client::restart_point(point)),
            Command::ValidatePosition { x, y, z, heading } => self.send_game(
                client::validate_position(Position::new(x, y, z), heading, 0),
            ),
            Command::UseItem {
                object_id,
                expected,
            } => {
                // Для безадресного предмета `expected = None`: условие цели
                // не задаётся и действие не блокируется.
                if let Some(expected) = expected
                    && let Err(message) = check_expected_target(
                        &self.world,
                        self.shared.phase() == SessionPhase::InGame,
                        expected,
                    )
                {
                    return Outcome::error(Status::TargetMismatch, message);
                }
                self.send_game(client::use_item(object_id))
            }
            Command::RequestItemList => self.send_game(client::request_item_list()),
            Command::RequestQuestList => self.send_game(client::request_quest_list()),
            Command::DropItem {
                object_id, count, ..
            }
            | Command::DestroyItem { object_id, count }
                if object_id == 0 || count == 0 =>
            {
                Outcome::error(
                    Status::InvalidRequest,
                    "нужны ненулевые object_id и количество",
                )
            }
            Command::DropItem {
                object_id,
                count,
                position,
            } => self.send_game(client::drop_item(object_id, count, position)),
            Command::DestroyItem { object_id, count } => {
                self.send_game(client::destroy_item(object_id, count))
            }
            Command::CreateCharacter {
                name,
                race,
                sex,
                class_id,
                hair_style,
                hair_color,
                face,
            } => self.create_character(name, race, sex, class_id, hair_style, hair_color, face),
            Command::SelectCharacter { slot } => {
                // Выбор персонажа принимает сервер кадром `CharacterSelected`
                // (`0x15`); локальная модель не должна опережать его.
                self.send_game(client::char_selected(slot))
            }
            Command::AnswerPartyInvite {
                generation,
                offer_id,
                inviter_name,
                response,
            } => {
                if self.bus.flags(subscriber) & CLIENT_FLAG_PARTY_ACTIONS == 0 {
                    return Outcome::error(
                        Status::Rejected,
                        "команда действий группы требует CLIENT_FLAG_PARTY_ACTIONS",
                    );
                }
                self.answer_party_invite(
                    subscriber,
                    command_id,
                    generation,
                    offer_id,
                    &inviter_name,
                    response,
                )
            }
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

    fn request_move(
        &mut self,
        destination: Position,
        origin: Position,
        subscriber: u64,
        command_id: u32,
    ) -> Outcome {
        let frame = client::move_to(destination, origin, 1);
        let epoch = self.current_movement_epoch();
        let requested_tick = adapter_clock_ms();
        let outcome = self.send_game(frame);
        if outcome.is_ok()
            && let (Some(epoch), Some(adapter_tick_ms)) = (epoch, requested_tick)
        {
            self.stop_guard.note_requested(adapter_tick_ms);
            self.publish_movement(
                SessionEvent::MoveToRequested {
                    command_id,
                    generation: epoch.generation,
                    object_id: epoch.object_id,
                    adapter_tick_ms,
                },
                Some(subscriber),
            );
        }
        outcome
    }

    /// Посылает `CannotMoveAnymore` для текущего движения, если оно ещё не
    /// заменено более поздним ручным направлением или новой командой.
    fn request_stop(
        &mut self,
        generation: u32,
        object_id: u32,
        expected_move_tick_ms: u64,
        position: Position,
        subscriber: u64,
        command_id: u32,
    ) -> Outcome {
        let Some(epoch) = self.current_movement_epoch() else {
            return Outcome::error(Status::NotReady, "сессия не в игровом мире");
        };
        if epoch.generation != generation || epoch.object_id != object_id {
            return Outcome::error(
                Status::Rejected,
                "поколение или объект не совпадают с текущим миром",
            );
        }
        if expected_move_tick_ms == 0 {
            return Outcome::error(
                Status::InvalidRequest,
                "нужен ненулевой expected_move_tick_ms исходного движения",
            );
        }
        if let Err(message) = self
            .stop_guard
            .check(expected_move_tick_ms, epoch.since_tick_ms)
        {
            return Outcome::error(Status::Rejected, message.to_owned());
        }
        let heading = self.world.own().map_or(0, |actor| actor.heading);
        let frame = client::cannot_move_anymore(position, heading);
        let requested_tick = adapter_clock_ms();
        let outcome = self.send_game(frame);
        if outcome.is_ok()
            && let Some(adapter_tick_ms) = requested_tick
        {
            self.publish_movement(
                SessionEvent::StopMovementRequested {
                    command_id,
                    generation: epoch.generation,
                    object_id: epoch.object_id,
                    adapter_tick_ms,
                },
                Some(subscriber),
            );
        }
        outcome
    }

    /// Отправляет кадр создания персонажа (`0x0B`).
    ///
    /// В режиме [`CreateMode::Client`] сначала запрашивает таблицу классов
    /// `NewCharacter` (`0x0E`); характеристики берутся из ответа `0x17` по паре
    /// `(race, class_id)`. Если таблицы для этого класса нет, команда
    /// отклоняется `INVALID_REQUEST`: приложение должно скорректировать
    /// параметры. В режиме [`CreateMode::Direct`] кадр уходит сразу с нулевыми
    /// характеристиками.
    #[allow(clippy::too_many_arguments)]
    fn create_character(
        &mut self,
        name: String,
        race: u32,
        sex: u32,
        class_id: u32,
        hair_style: u32,
        hair_color: u32,
        face: u32,
    ) -> Outcome {
        if self.create_mode == CreateMode::Direct {
            return self.send_create_frame(
                name, race, sex, class_id, hair_style, hair_color, face, None,
            );
        }
        if let Some(template) = self.find_template(race, class_id) {
            return self.send_create_frame(
                name,
                race,
                sex,
                class_id,
                hair_style,
                hair_color,
                face,
                Some(template),
            );
        }
        // Таблица уже известна, но нужного класса в ней нет: повторный запрос
        // ничего не изменит, отвечаем сразу, чтобы приложение исправило
        // параметры.
        if !self.templates.is_empty() {
            return Outcome::error(
                Status::InvalidRequest,
                format!(
                    "класс {class_id} (раса {race}) отсутствует в таблице сервера; \
                     уточните расу и класс",
                ),
            );
        }
        // Таблицы ещё нет: запрашиваем `0x0E` и ждём `0x17`.
        let pending = PendingCreation {
            name,
            race,
            sex,
            class_id,
            hair_style,
            hair_color,
            face,
            attempts: 1,
            due: Instant::now() + CREATION_TEMPLATE_RETRY,
        };
        self.pending_creation = Some(pending);
        self.mark_creation_pending();
        let outcome = self.send_game(client::request_new_character());
        if !outcome.is_ok() {
            self.cancel_creation_pending();
        }
        outcome
    }

    /// Создание принято: приложение увидит его «в процессе», даже если
    /// управляющий канал оборвётся до ответа сервера.
    fn mark_creation_pending(&mut self) {
        self.creation_pending = true;
        self.creation_deadline = Some(Instant::now() + CREATION_RESULT_TIMEOUT);
    }

    fn cancel_creation_pending(&mut self) {
        self.creation_pending = false;
        self.creation_deadline = None;
    }

    /// Ищет характеристики класса в последней таблице `0x17`.
    fn find_template(&self, race: u32, class_id: u32) -> Option<CharTemplate> {
        class_template_for(&self.templates, race, class_id)
    }

    /// Продолжает создание, ожидавшее таблицу классов.
    ///
    /// Вызывается на каждый кадр `0x17`: если в таблице есть нужный класс,
    /// отправляет `0x0B` с его характеристиками. Если класса нет — завершает
    /// ожидание с ошибкой `INVALID_REQUEST`, чтобы приложение исправило
    /// параметры. По истечении паузы запрос `0x0E` повторяется.
    fn resolve_pending_creation(&mut self) {
        let Some(pending) = self.pending_creation.as_ref() else {
            return;
        };
        let race = pending.race;
        let class_id = pending.class_id;
        if let Some(template) = self.find_template(race, class_id) {
            let pending = self.pending_creation.take().expect("ожидание проверено");
            self.send_create_frame(
                pending.name,
                pending.race,
                pending.sex,
                pending.class_id,
                pending.hair_style,
                pending.hair_color,
                pending.face,
                Some(template),
            );
        } else {
            self.pending_creation = None;
            self.cancel_creation_pending();
            self.publish_error(
                Status::InvalidRequest,
                format!(
                    "класс {class_id} (раса {race}) отсутствует в таблице сервера; \
                     уточните расу и класс",
                ),
            );
        }
    }

    /// Повторяет запрос `NewCharacter`, если таблица классов задерживается.
    fn retry_pending_creation(&mut self, now: Instant) {
        let Some(pending) = self.pending_creation.as_mut() else {
            return;
        };
        if now < pending.due {
            return;
        }
        if pending.attempts >= CREATION_TEMPLATE_MAX_ATTEMPTS {
            let pending = self.pending_creation.take().expect("ожидание проверено");
            self.cancel_creation_pending();
            self.publish_error(
                Status::NotReady,
                format!(
                    "сервер не прислал таблицу классов за {} попыток создания {:?}",
                    CREATION_TEMPLATE_MAX_ATTEMPTS, pending.name,
                ),
            );
            return;
        }
        pending.attempts += 1;
        pending.due = now + CREATION_TEMPLATE_RETRY;
        let _ = self.send_game(client::request_new_character());
    }

    /// Собирает и отправляет `0x0B`; характеристики берёт из шаблона, иначе нули.
    #[allow(clippy::too_many_arguments)]
    fn send_create_frame(
        &mut self,
        name: String,
        race: u32,
        sex: u32,
        class_id: u32,
        hair_style: u32,
        hair_color: u32,
        face: u32,
        template: Option<CharTemplate>,
    ) -> Outcome {
        let stats = template.unwrap_or(CharTemplate {
            race,
            class_id,
            str: 0,
            dex: 0,
            con: 0,
            int: 0,
            wit: 0,
            men: 0,
        });
        let creation = ghostline_l2::client::CharacterCreation {
            name: name.as_str(),
            race,
            sex,
            class_id,
            int: stats.int,
            str: stats.str,
            con: stats.con,
            men: stats.men,
            dex: stats.dex,
            wit: stats.wit,
            hair_style,
            hair_color,
            face,
        };
        let outcome = self.send_game(ghostline_l2::client::create_character(&creation));
        if outcome.is_ok() {
            self.mark_creation_pending();
        }
        outcome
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

/// Находит характеристики класса по паре `(race, class_id)` в таблице `0x17`.
///
/// Проверяются оба поля: одну и ту же расу могут иметь разные классы, а один
/// идентификатор класса — разные расы.
fn class_template_for(
    templates: &[CharTemplate],
    race: u32,
    class_id: u32,
) -> Option<CharTemplate> {
    templates
        .iter()
        .copied()
        .find(|template| template.race == race && template.class_id == class_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template(race: u32, class_id: u32, stats: [u32; 6]) -> CharTemplate {
        let [str, dex, con, int, wit, men] = stats;
        CharTemplate {
            race,
            class_id,
            str,
            dex,
            con,
            int,
            wit,
            men,
        }
    }

    #[test]
    fn class_template_matches_race_and_class_together() {
        let templates = vec![
            template(4, 53, [39, 29, 45, 20, 10, 27]),
            template(0, 53, [1, 2, 3, 4, 5, 6]),
            template(4, 54, [7, 8, 9, 10, 11, 12]),
        ];
        let found = class_template_for(&templates, 4, 53).expect("шаблон найден");
        assert_eq!(found.str, 39);
        assert_eq!(found.wit, 10);
        // Класс 53 есть только у расы 4: другая раса не подходит.
        assert!(class_template_for(&templates, 2, 53).is_none());
        // Раса 4 есть, но класса 99 в таблице нет.
        assert!(class_template_for(&templates, 4, 99).is_none());
        // Тот же класс у расы 0 даёт свои характеристики, а не раса 4.
        assert_eq!(class_template_for(&templates, 0, 53).unwrap().str, 1);
    }

    #[test]
    fn missing_template_is_none() {
        assert!(class_template_for(&[], 4, 53).is_none());
    }

    #[test]
    fn expected_target_check_rejects_change_unselect_remove_and_generation() {
        use ghostline_l2::{Actor, ActorKind, Position, WorldEvent};

        let mut world = World::default();
        let mut own = Actor::new(7, ActorKind::Player);
        own.name = "Me".to_owned();
        world.apply(WorldEvent::UserInfo { actor: own }, 1);
        let mut target = Actor::new(100, ActorKind::Npc);
        target.name = "A".to_owned();
        world.apply(WorldEvent::NpcInfo { actor: target }, 2);
        world.apply(
            WorldEvent::OwnTargetSelected {
                target_id: 100,
                color: 0,
            },
            3,
        );
        let expected = ExpectedTarget {
            generation: world.generation,
            object_id: 100,
            incarnation: world.actors[&100].incarnation,
        };
        assert!(expected.incarnation != 0);
        assert!(check_expected_target(&world, true, expected).is_ok());

        // Перемещение того же экземпляра не отменяет действие.
        world.apply(
            WorldEvent::Stopped {
                object_id: 100,
                position: Position::new(5, 6, 7),
                heading: 1,
            },
            4,
        );
        assert!(check_expected_target(&world, true, expected).is_ok());

        // Смена цели на B.
        world.apply(
            WorldEvent::OwnTargetSelected {
                target_id: 101,
                color: 0,
            },
            5,
        );
        assert!(check_expected_target(&world, true, expected).is_err());

        // Снятие цели.
        world.apply(
            WorldEvent::OwnTargetSelected {
                target_id: 100,
                color: 0,
            },
            6,
        );
        world.apply(
            WorldEvent::TargetUnselected {
                object_id: 7,
                position: Position::default(),
            },
            7,
        );
        assert!(check_expected_target(&world, true, expected).is_err());

        // Удаление и повторное появление под тем же ID.
        world.apply(
            WorldEvent::OwnTargetSelected {
                target_id: 100,
                color: 0,
            },
            8,
        );
        world.apply(WorldEvent::Removed { object_id: 100 }, 9);
        assert!(check_expected_target(&world, true, expected).is_err());
        let mut reappeared = Actor::new(100, ActorKind::Npc);
        reappeared.name = "A".to_owned();
        world.apply(WorldEvent::NpcInfo { actor: reappeared }, 10);
        assert_ne!(world.actors[&100].incarnation, expected.incarnation);
        assert!(check_expected_target(&world, true, expected).is_err());

        // Смена поколения и состояния не InGame.
        let current = ExpectedTarget {
            generation: world.generation,
            object_id: 100,
            incarnation: world.actors[&100].incarnation,
        };
        assert!(check_expected_target(&world, true, current).is_ok());
        assert!(check_expected_target(&world, false, current).is_err());
        world.set_phase(2);
        assert!(check_expected_target(&world, true, current).is_err());
    }

    #[test]
    fn party_invite_is_single_use_and_replacement_rejects_old_offer() {
        let mut invites = PartyInvites::default();
        invites.initialized = true;
        invites.generation = 3;
        invites.next_offer_id = 1;
        invites.open = Some(PartyOffer {
            generation: 3,
            id: 1,
            inviter_name: "A".to_owned(),
            item_distribution: 0,
            ambiguous: false,
        });
        assert!(invites.check_answer(3, 1, "A", true).is_ok());
        assert_eq!(
            invites.check_answer(3, 1, "B", true),
            Err(PartyActionReason::InviterMismatch)
        );
        assert_eq!(
            invites.check_answer(2, 1, "A", true),
            Err(PartyActionReason::GenerationMismatch)
        );
        assert_eq!(
            invites.check_answer(3, 9, "A", true),
            Err(PartyActionReason::NoOffer)
        );
        assert_eq!(
            invites.check_answer(3, 1, "A", false),
            Err(PartyActionReason::OfferClosed)
        );
        // Неактуальное поколение важнее состояния стадии: ответ на старое
        // предложение получает generation_mismatch и после выхода из мира.
        assert_eq!(
            invites.check_answer(2, 1, "A", false),
            Err(PartyActionReason::GenerationMismatch)
        );

        // Второе приглашение заменяет первое; ответ на прежнее отклоняется.
        assert_eq!(invites.close(ClosedOffer::Replaced), Some((3, 1)));
        invites.next_offer_id = 2;
        invites.open = Some(PartyOffer {
            generation: 3,
            id: 2,
            inviter_name: "C".to_owned(),
            item_distribution: 0,
            ambiguous: false,
        });
        assert_eq!(
            invites.check_answer(3, 1, "A", true),
            Err(PartyActionReason::OfferReplaced)
        );
        assert!(invites.check_answer(3, 2, "C", true).is_ok());

        // После передачи предложение закрыто: повтор не передаётся.
        invites.close(ClosedOffer::Closed);
        assert_eq!(
            invites.check_answer(3, 2, "C", true),
            Err(PartyActionReason::OfferClosed)
        );

        // Неоднозначное предложение не отвечается.
        invites.open = Some(PartyOffer {
            generation: 3,
            id: 3,
            inviter_name: String::new(),
            item_distribution: 0,
            ambiguous: true,
        });
        assert_eq!(
            invites.check_answer(3, 3, "", true),
            Err(PartyActionReason::Ambiguous)
        );
    }

    #[test]
    fn empty_launch_credentials_announce_login_phase() {
        let (machine, actions) = start_login_machine(&LoginRequest::default());
        assert_eq!(machine.phase(), SessionPhase::Login);
        assert!(machine.waiting_for_manual_login());
        assert!(matches!(
            actions.as_slice(),
            [LoginAction::Phase(SessionEvent::PhaseChanged {
                phase: 1,
                reason: 0
            })]
        ));
    }
}
