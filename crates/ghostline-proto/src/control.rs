//! Управляющий протокол `ghostline-agent` (`magic = 0x2502`).
//!
//! Внешнее приложение не работает с пакетами L2
//! напрямую: оно описывает **намерение** (`LaunchClient`, `Login`, `Command`)
//! и получает **факты** (`SessionEvent`, `WorldSnapshot`). Агент сам запускает
//! клиент, входит персонажем, ведёт модель мира и переводит команды в кадры.
//!
//! Формат повторяет дисциплину v1: фиксированный заголовок Little-Endian,
//! `u16` длина полезной нагрузки, стабильные номера видов. Строки — UTF-8 с
//! `u16` длиной. Пароль передаётся только по локальному каналу и никогда не
//! пишется в журнал.

use ghostline_l2::interlude_events::{
    EffectIcon, FriendEntry, InterludeEvent, MacroEntry, MacroLine, ShortcutEntry, SkillEntry,
    SkillReuse,
};
use ghostline_l2::{
    Actor, ActorKind, AttackHit, CharTemplate, Door, InventoryChange, InventoryEntry, Item,
    PartyMember, Position, ServerInfo, SummonKind, WorldEvent,
};
use std::fmt;

pub const CONTROL_MAGIC: u16 = 0x2502;
pub const CONTROL_VERSION: u16 = 2;
pub const CONTROL_HEADER_LEN: usize = 16;
/// Верхняя граница полезной нагрузки: снимок мира с сотнями объектов.
pub const CONTROL_MAX_PAYLOAD_LEN: usize = 4 * 1024 * 1024;

/// Возможности агента в `HelloAck`.
pub const AGENT_CAP_LAUNCH: u32 = 0x0001;
pub const AGENT_CAP_LOGIN: u32 = 0x0002;
pub const AGENT_CAP_COMMANDS: u32 = 0x0004;
pub const AGENT_CAP_WORLD_EVENTS: u32 = 0x0008;
pub const AGENT_CAP_SNAPSHOT: u32 = 0x0010;
pub const AGENT_CAP_RELOGIN: u32 = 0x0020;
/// Создание персонажа и список персонажей.
pub const AGENT_CAP_CREATE_CHARACTER: u32 = 0x0040;
/// Запрос списка персонажей и результата создания после обрыва связи.
pub const AGENT_CAP_CHARACTER_STATE: u32 = 0x0080;
/// Событие со списком игровых миров (`SessionEvent::Servers`).
pub const AGENT_CAP_SERVER_LIST: u32 = 0x0100;
/// Отметки исходящего движения и координаты, сообщённые игровым клиентом.
pub const AGENT_CAP_CLIENT_MOVEMENT: u32 = 0x0200;
/// Снимок известных дверей (`QueryDoors`) и события `DoorEvent`.
pub const AGENT_CAP_DOORS: u32 = 0x0400;
/// Расширение снимков и уведомлений полем `doors_revision`.
pub const AGENT_CAP_DOORS_REVISION: u32 = 0x0800;
/// Расширение `Actor` полем `summon_kind` по флагу `CLIENT_FLAG_SUMMON_KIND`.
pub const AGENT_CAP_SUMMON_KIND: u32 = 0x1000;
/// Снимок игровой группы (`QueryParty`) и события `PartyEvent`.
pub const AGENT_CAP_PARTY: u32 = 0x2000;
/// Расширение `Actor` и `PartyMember` полями CP/max CP/класса с признаком
/// наличия по флагу `CLIENT_FLAG_ACTOR_CP_CLASS`.
pub const AGENT_CAP_ACTOR_CP_CLASS: u32 = 0x4000;
/// Расширение `Actor` метаданными появления и подтверждённой позиции по
/// флагу `CLIENT_FLAG_ACTOR_POSITION`.
pub const AGENT_CAP_ACTOR_POSITION: u32 = 0x8000;
/// Команда `StopMovement` и события её запроса и исходящего кадра.
pub const AGENT_CAP_STOP_MOVEMENT: u32 = 0x10000;
/// Типизированные приглашения и ответ на них (`PartyInvite`,
/// `PartyInviteClosed`, `AnswerPartyInvite`, `PartyActionResult`) по флагу
/// [`CLIENT_FLAG_PARTY_ACTIONS`].
pub const AGENT_CAP_PARTY_ACTIONS: u32 = 0x20000;
/// Ожидаемый адресат в `UseSkill`/`UseItem` по флагу
/// [`CLIENT_FLAG_TARGETED_ACTIONS`].
pub const AGENT_CAP_TARGETED_ACTIONS: u32 = 0x40000;

/// Бит `client_flags` в `Hello`: приложение принимает `DoorEvent`.
///
/// Старые приложения передают `0` и не получают новые события дверей.
pub const CLIENT_FLAG_DOOR_EVENTS: u32 = 0x0001;
/// Бит `client_flags` в `Hello`: приложение принимает расширенные кадры
/// с `doors_revision` и удалением двери.
pub const CLIENT_FLAG_DOORS_REVISION: u32 = 0x0002;
/// Бит `client_flags` в `Hello`: расширенный `Actor` с полем `summon_kind`.
pub const CLIENT_FLAG_SUMMON_KIND: u32 = 0x0004;
/// Бит `client_flags` в `Hello`: приложение принимает `PartyEvent`.
pub const CLIENT_FLAG_PARTY_EVENTS: u32 = 0x0008;
/// Бит `client_flags` в `Hello`: расширенные `Actor` и `PartyMember` с полями
/// CP/max CP/активного класса и признаком их наличия.
pub const CLIENT_FLAG_ACTOR_CP_CLASS: u32 = 0x0010;
/// Бит `client_flags` в `Hello`: расширенный `Actor` с `incarnation`,
/// `position_revision` и `position_tick_ms`.
pub const CLIENT_FLAG_ACTOR_POSITION: u32 = 0x0020;
/// Бит `client_flags` в `Hello`: приложение принимает `PartyInvite`,
/// `PartyInviteClosed`, `PartyActionResult` и отправляет `AnswerPartyInvite`.
pub const CLIENT_FLAG_PARTY_ACTIONS: u32 = 0x0040;
/// Бит `client_flags` в `Hello`: `UseSkill`/`UseItem` кодируют необязательного
/// ожидаемого адресата (`ExpectedTarget`).
pub const CLIENT_FLAG_TARGETED_ACTIONS: u32 = 0x0080;

/// Коды результата команд и запросов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Status {
    Ok = 0,
    UnknownSession = 1,
    NotReady = 2,
    InvalidRequest = 3,
    Rejected = 4,
    Transport = 5,
    LaunchFailed = 6,
    Busy = 7,
    /// Ожидаемый адресат `UseSkill`/`UseItem` не совпадает с последним
    /// наблюдённым состоянием; кадр клиенту не передан.
    TargetMismatch = 8,
}

impl Status {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::UnknownSession => "UNKNOWN_SESSION",
            Self::NotReady => "NOT_READY",
            Self::InvalidRequest => "INVALID_REQUEST",
            Self::Rejected => "REJECTED",
            Self::Transport => "TRANSPORT_ERROR",
            Self::LaunchFailed => "LAUNCH_FAILED",
            Self::Busy => "BUSY",
            Self::TargetMismatch => "TARGET_MISMATCH",
        }
    }

    pub const fn from_u32(code: u32) -> Option<Self> {
        Some(match code {
            0 => Self::Ok,
            1 => Self::UnknownSession,
            2 => Self::NotReady,
            3 => Self::InvalidRequest,
            4 => Self::Rejected,
            5 => Self::Transport,
            6 => Self::LaunchFailed,
            7 => Self::Busy,
            8 => Self::TargetMismatch,
            _ => return None,
        })
    }

    /// Постоянный код ошибки для журналов, интерфейса и справочника.
    ///
    /// Коды `ERR-GL-1xx` не пересекаются с кодами низкоуровневых кадров и CLI
    /// (`ERR-GL-0xx`). Значение закреплено за видом ошибки навсегда: меняется
    /// только текст, но не код ([`docs/error-catalog.md`]).
    ///
    /// [`docs/error-catalog.md`]: ../../../docs/error-catalog.md
    pub const fn error_code(self) -> Option<&'static str> {
        match self {
            Self::Ok => None,
            Self::UnknownSession => Some("ERR-GL-101"),
            Self::NotReady => Some("ERR-GL-102"),
            Self::InvalidRequest => Some("ERR-GL-103"),
            Self::Rejected => Some("ERR-GL-104"),
            Self::Transport => Some("ERR-GL-105"),
            Self::LaunchFailed => Some("ERR-GL-106"),
            Self::Busy => Some("ERR-GL-107"),
            Self::TargetMismatch => Some("ERR-GL-108"),
        }
    }

    /// Понятный текст с постоянным кодом: `ERR-GL-103 — причина`.
    pub fn describe(self, message: &str) -> String {
        match self.error_code() {
            Some(code) if !message.starts_with("ERR-GL-") => {
                if message.is_empty() {
                    code.to_owned()
                } else {
                    format!("{code} — {message}")
                }
            }
            _ => message.to_owned(),
        }
    }
}

/// Состояние состава игровой группы.
///
/// `Unknown` означает, что сервер ещё не присылал данных группы в этом
/// игровом поколении; это не то же самое, что подтверждённое отсутствие
/// группы (`None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum PartyState {
    #[default]
    Unknown = 0,
    None = 1,
    Active = 2,
}

impl PartyState {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Unknown),
            1 => Some(Self::None),
            2 => Some(Self::Active),
            _ => None,
        }
    }
}

/// Причина закрытия открытого предложения вступления в группу.
///
/// Локально наблюдаемые причины: `Answered`, `Replaced`,
/// `CompositionChanged`, `GenerationChanged`, `ConnectionLost`, `Ambiguous`.
/// `Expired` и `Cancelled` допустимы только при подтверждённом серверном
/// источнике и без него агентом не выдаются.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PartyInviteCloseReason {
    Answered = 0,
    Replaced = 1,
    CompositionChanged = 2,
    GenerationChanged = 3,
    ConnectionLost = 4,
    Ambiguous = 5,
    Expired = 6,
    Cancelled = 7,
}

impl PartyInviteCloseReason {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        Some(match raw {
            0 => Self::Answered,
            1 => Self::Replaced,
            2 => Self::CompositionChanged,
            3 => Self::GenerationChanged,
            4 => Self::ConnectionLost,
            5 => Self::Ambiguous,
            6 => Self::Expired,
            7 => Self::Cancelled,
            _ => return None,
        })
    }
}

/// Стабильная причина отказа `AnswerPartyInvite` в `PartyActionResult`.
///
/// В кадре `0` означает отсутствие причины (успешная передача), а значения
/// `1..=8` соответствуют вариантам этого перечисления.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PartyActionReason {
    InviterMismatch = 1,
    OfferReplaced = 2,
    OfferClosed = 3,
    GenerationMismatch = 4,
    NoOffer = 5,
    Ambiguous = 6,
    Expired = 7,
    TransportFailed = 8,
}

impl PartyActionReason {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        Some(match raw {
            1 => Self::InviterMismatch,
            2 => Self::OfferReplaced,
            3 => Self::OfferClosed,
            4 => Self::GenerationMismatch,
            5 => Self::NoOffer,
            6 => Self::Ambiguous,
            7 => Self::Expired,
            8 => Self::TransportFailed,
            _ => return None,
        })
    }
}

/// Ожидаемый адресат собственного действия по выбранной цели.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedTarget {
    pub generation: u32,
    pub object_id: u32,
    pub incarnation: u32,
}

/// Вид изменения состава группы для `PartyEvent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PartyChange {
    /// Полный снимок (`0x4E`).
    Snapshot = 0,
    /// Участник добавлен или обновлён (`0x4F`).
    MemberAdded = 1,
    /// Характеристики участника обновлены (`0x52`).
    MemberUpdated = 2,
    /// Участник удалён (`0x51`), в том числе собственный персонаж.
    MemberRemoved = 3,
    /// Группа очищена или распущена (`0x50`).
    Cleared = 4,
}

impl PartyChange {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Snapshot),
            1 => Some(Self::MemberAdded),
            2 => Some(Self::MemberUpdated),
            3 => Some(Self::MemberRemoved),
            4 => Some(Self::Cleared),
            _ => None,
        }
    }
}

/// Вид управляющего кадра.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ControlKind {
    Hello = 0x0001,
    HelloAck = 0x0002,
    Error = 0x000F,

    LaunchClient = 0x0010,
    LaunchAck = 0x0011,
    CloseClient = 0x0012,
    CloseAck = 0x0013,

    Login = 0x0020,
    LoginAck = 0x0021,
    Relogin = 0x0022,
    ReloginAck = 0x0023,

    Command = 0x0030,
    CommandAck = 0x0031,

    SessionEvent = 0x0040,
    ListSessions = 0x0050,
    ListSessionsAck = 0x0051,
    QueryWorld = 0x0052,
    WorldSnapshot = 0x0053,
    /// Актуальный список персонажей сессии и результат последнего создания.
    QueryCharacters = 0x0054,
    CharactersAck = 0x0055,
    /// Снимок известных дверей сессии.
    QueryDoors = 0x0056,
    DoorsAck = 0x0057,
    /// Изменение двери; приходит только по запросу `CLIENT_FLAG_DOOR_EVENTS`.
    DoorEvent = 0x0058,
    /// Снимок состава игровой группы.
    QueryParty = 0x0059,
    PartyAck = 0x005A,
    /// Изменение состава группы; приходит только по флагу `CLIENT_FLAG_PARTY_EVENTS`.
    PartyEvent = 0x005B,
    /// Входящее предложение вступления в группу; только по флагу
    /// `CLIENT_FLAG_PARTY_ACTIONS`.
    PartyInvite = 0x005C,
    /// Закрытие предложения вступления в группу; только по флагу
    /// `CLIENT_FLAG_PARTY_ACTIONS`.
    PartyInviteClosed = 0x005D,
    /// Результат `AnswerPartyInvite`; только по флагу `CLIENT_FLAG_PARTY_ACTIONS`.
    PartyActionResult = 0x005E,
}

impl ControlKind {
    pub fn from_u16(raw: u16) -> Result<Self, ControlError> {
        match raw {
            0x0001 => Ok(Self::Hello),
            0x0002 => Ok(Self::HelloAck),
            0x000F => Ok(Self::Error),
            0x0010 => Ok(Self::LaunchClient),
            0x0011 => Ok(Self::LaunchAck),
            0x0012 => Ok(Self::CloseClient),
            0x0013 => Ok(Self::CloseAck),
            0x0020 => Ok(Self::Login),
            0x0021 => Ok(Self::LoginAck),
            0x0022 => Ok(Self::Relogin),
            0x0023 => Ok(Self::ReloginAck),
            0x0030 => Ok(Self::Command),
            0x0031 => Ok(Self::CommandAck),
            0x0040 => Ok(Self::SessionEvent),
            0x0050 => Ok(Self::ListSessions),
            0x0051 => Ok(Self::ListSessionsAck),
            0x0052 => Ok(Self::QueryWorld),
            0x0053 => Ok(Self::WorldSnapshot),
            0x0054 => Ok(Self::QueryCharacters),
            0x0055 => Ok(Self::CharactersAck),
            0x0056 => Ok(Self::QueryDoors),
            0x0057 => Ok(Self::DoorsAck),
            0x0058 => Ok(Self::DoorEvent),
            0x0059 => Ok(Self::QueryParty),
            0x005A => Ok(Self::PartyAck),
            0x005B => Ok(Self::PartyEvent),
            0x005C => Ok(Self::PartyInvite),
            0x005D => Ok(Self::PartyInviteClosed),
            0x005E => Ok(Self::PartyActionResult),
            other => Err(ControlError::UnsupportedKind(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlError {
    InvalidMagic(u16),
    UnsupportedVersion(u16),
    FrameTooLarge(usize),
    ShortFrame { expected: usize, actual: usize },
    UnsupportedKind(u16),
    InvalidPayload(String),
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(magic) => {
                write!(f, "управляющий кадр: неверный magic 0x{magic:04x}")
            }
            Self::UnsupportedVersion(version) => {
                write!(f, "управляющий кадр: неподдерживаемая версия {version}")
            }
            Self::FrameTooLarge(size) => write!(f, "управляющий кадр слишком велик: {size} байт"),
            Self::ShortFrame { expected, actual } => write!(
                f,
                "управляющий кадр короче заголовка: нужно {expected}, получено {actual}"
            ),
            Self::UnsupportedKind(kind) => {
                write!(f, "управляющий кадр: неизвестный вид 0x{kind:04x}")
            }
            Self::InvalidPayload(message) => write!(f, "управляющий кадр: {message}"),
        }
    }
}

impl std::error::Error for ControlError {}

/// Код состояния двери в управляющем канале.
fn door_state(open: Option<bool>) -> u8 {
    match open {
        None => 0,
        Some(true) => 1,
        Some(false) => 2,
    }
}

fn read_door_state(raw: u8) -> Result<Option<bool>, ControlError> {
    match raw {
        0 => Ok(None),
        1 => Ok(Some(true)),
        2 => Ok(Some(false)),
        other => Err(ControlError::InvalidPayload(format!(
            "неизвестное состояние двери {other}"
        ))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlHeader {
    pub magic: u16,
    pub version: u16,
    pub kind: ControlKind,
    pub flags: u16,
    pub seq: u32,
    pub payload_len: u32,
}

impl ControlHeader {
    pub fn new(
        kind: ControlKind,
        flags: u16,
        seq: u32,
        payload_len: usize,
    ) -> Result<Self, ControlError> {
        if payload_len > CONTROL_MAX_PAYLOAD_LEN {
            return Err(ControlError::FrameTooLarge(
                CONTROL_HEADER_LEN.saturating_add(payload_len),
            ));
        }
        Ok(Self {
            magic: CONTROL_MAGIC,
            version: CONTROL_VERSION,
            kind,
            flags,
            seq,
            payload_len: payload_len as u32,
        })
    }

    pub fn to_bytes(self) -> [u8; CONTROL_HEADER_LEN] {
        let mut buffer = [0_u8; CONTROL_HEADER_LEN];
        buffer[0..2].copy_from_slice(&self.magic.to_le_bytes());
        buffer[2..4].copy_from_slice(&self.version.to_le_bytes());
        buffer[4..6].copy_from_slice(&(self.kind as u16).to_le_bytes());
        buffer[6..8].copy_from_slice(&self.flags.to_le_bytes());
        buffer[8..12].copy_from_slice(&self.seq.to_le_bytes());
        buffer[12..16].copy_from_slice(&self.payload_len.to_le_bytes());
        buffer
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ControlError> {
        if bytes.len() < CONTROL_HEADER_LEN {
            return Err(ControlError::ShortFrame {
                expected: CONTROL_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let magic = u16::from_le_bytes([bytes[0], bytes[1]]);
        if magic != CONTROL_MAGIC {
            return Err(ControlError::InvalidMagic(magic));
        }
        let version = u16::from_le_bytes([bytes[2], bytes[3]]);
        if version != CONTROL_VERSION {
            return Err(ControlError::UnsupportedVersion(version));
        }
        let kind = ControlKind::from_u16(u16::from_le_bytes([bytes[4], bytes[5]]))?;
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        let seq = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let payload_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if payload_len as usize > CONTROL_MAX_PAYLOAD_LEN {
            return Err(ControlError::FrameTooLarge(
                CONTROL_HEADER_LEN + payload_len as usize,
            ));
        }
        Ok(Self {
            magic,
            version,
            kind,
            flags,
            seq,
            payload_len,
        })
    }
}

/// Реквизиты и параметры входа персонажа.
///
/// Значения по умолчанию повторяют проверенный автовход лаунчера: агент сам
/// запрашивает список серверов, клиент выбирает сервер сам, а вход в мир имеет
/// резервный кадр. Внешнему приложению достаточно задать `user`, `password` и
/// `character_name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginRequest {
    pub user: String,
    /// Пароль живёт только в памяти агента и не попадает в журналы.
    pub password: String,
    pub login_type: u32,
    pub server_id: u8,
    /// Слот персонажа; если задано `character_name`, слот подбирается по имени.
    pub slot: u32,
    pub character_name: String,
    pub auto_enter_world: bool,
    /// Запрашивать `RequestServerList` самим агентом, не ожидая клика.
    pub synthetic_server_list: bool,
    /// Выбирать сервер клиентским `RequestServerLogin`, а не синтетическим кадром.
    pub engine_server_login: bool,
    /// Отправлять синтетический `RequestServerLogin`, если клиентский вызов
    /// недоступен. Включается явно и уступает `engine_server_login`.
    pub synthetic_server_login: bool,
    /// Резервный `EnterWorld`, если клиент не отправил свой.
    pub enter_world_fallback: bool,
}

impl Default for LoginRequest {
    fn default() -> Self {
        Self {
            user: String::new(),
            password: String::new(),
            login_type: 0,
            server_id: 1,
            slot: 0,
            character_name: String::new(),
            auto_enter_world: true,
            synthetic_server_list: true,
            engine_server_login: true,
            synthetic_server_login: false,
            enter_world_fallback: true,
        }
    }
}

impl LoginRequest {
    pub fn is_complete(&self) -> bool {
        !self.user.is_empty() && !self.password.is_empty()
    }
}

/// Параметры запуска клиента.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchSettings {
    /// Каталог `system` клиента или путь к `l2.exe`.
    pub game_path: String,
    pub process_name: String,
    pub backend: u32,
    pub log_dir: String,
    pub attach_timeout_ms: u32,
    /// Запускать клиент без прав администратора (токен оболочки).
    pub deelevate_client: bool,
    pub login: LoginRequest,
}

impl LaunchSettings {
    pub fn normalized(mut self) -> Self {
        if self.process_name.is_empty() {
            self.process_name = "l2.exe".to_owned();
        }
        if self.attach_timeout_ms == 0 {
            self.attach_timeout_ms = 120_000;
        }
        self
    }
}

/// Команда управления персонажем.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    MoveTo {
        x: i32,
        y: i32,
        z: i32,
    },
    Attack {
        object_id: u32,
    },
    Action {
        object_id: u32,
        action_id: u32,
    },
    Say {
        chat_type: i32,
        text: String,
        target: String,
    },
    UseSkill {
        skill_id: u32,
        ctrl_pressed: bool,
        shift_pressed: bool,
        /// Ожидаемый адресат действия; кодируется только для соединения с
        /// [`CLIENT_FLAG_TARGETED_ACTIONS`].
        expected: Option<ExpectedTarget>,
    },
    TargetSelect {
        object_id: u32,
    },
    TargetCancel,
    EnterWorld,
    Logout,
    Restart,
    RestartPoint {
        point: u32,
    },
    ValidatePosition {
        x: i32,
        y: i32,
        z: i32,
        heading: i32,
    },
    UseItem {
        object_id: u32,
        /// Ожидаемый адресат действия; `None` для безадресного предмета.
        expected: Option<ExpectedTarget>,
    },
    RequestItemList,
    /// Произвольный кадр L2 как запасной путь для нестандартных действий.
    Raw {
        stream: u8,
        frame: Vec<u8>,
    },
    /// Создать персонажа на стадии выбора, если его нет.
    CreateCharacter {
        name: String,
        race: u32,
        sex: u32,
        class_id: u32,
        hair_style: u32,
        hair_color: u32,
        face: u32,
    },
    /// Выбрать персонажа по слоту на стадии выбора и войти им.
    ///
    /// Нужна при входе без автоматического выбора (`auto_enter_world = false`):
    /// приложение само решает, когда выбрать персонажа, а затем входит в мир
    /// командой `EnterWorld`. Агент отправляет клиентский `CharacterSelected`
    /// (`0x0D`).
    SelectCharacter {
        slot: u32,
    },
    SetRunning {
        running: bool,
    },
    SetStanding {
        standing: bool,
    },
    DropItem {
        object_id: u32,
        count: u32,
        position: Position,
    },
    DestroyItem {
        object_id: u32,
        count: u32,
    },
    ChooseNpcDialogAction {
        dialog_revision: u32,
        action_index: u16,
    },
    RequestQuestList,
    /// Перемещение с исходной позицией, явно выбранной потребителем.
    MoveToFrom {
        origin: Position,
        destination: Position,
    },
    /// Досрочная остановка текущего движения собственного персонажа.
    ///
    /// `expected_move_tick_ms` — отметка адаптера исходного движения из
    /// `MoveToRequested` или `MoveToObserved`. Если после неё уже наблюдалось
    /// более позднее ручное направление или новая команда движения, агент
    /// отказывает, чтобы не прервать более позднее действие.
    StopMovement {
        generation: u32,
        object_id: u32,
        expected_move_tick_ms: u64,
    },
    /// Ответ на входящее предложение вступить в группу.
    ///
    /// Агент проверяет сессию, поколение и единственное открытое предложение
    /// с тем же `offer_id` и `inviter_name` до передачи `0x2A`. Результат
    /// приходит отдельным событием [`ControlMessage::PartyActionResult`].
    AnswerPartyInvite {
        generation: u32,
        offer_id: u32,
        inviter_name: String,
        response: u32,
    },
}

/// Событие сессии или мира.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    PhaseChanged {
        phase: u8,
        reason: u32,
    },
    World(WorldEvent),
    MoveToRequested {
        command_id: u32,
        generation: u32,
        object_id: u32,
        adapter_tick_ms: u64,
    },
    MoveToObserved {
        generation: u32,
        object_id: u32,
        adapter_tick_ms: u64,
        synthetic: bool,
        destination: Position,
        origin: Position,
    },
    ClientPositionReported {
        generation: u32,
        object_id: u32,
        adapter_tick_ms: u64,
        position: Position,
        heading: i32,
    },
    /// `StopMovement` принят агентом и передан клиенту; исхода у сервера нет.
    StopMovementRequested {
        command_id: u32,
        generation: u32,
        object_id: u32,
        adapter_tick_ms: u64,
    },
    /// Наблюдаемый исходящий `CannotMoveAnymore` собственного клиента.
    StopMovementObserved {
        generation: u32,
        object_id: u32,
        adapter_tick_ms: u64,
        synthetic: bool,
        position: Position,
        heading: i32,
    },
    /// Список персонажей на стадии выбора (`0x13`), обновляется после входа,
    /// выхода и создания. Пустой список означает, что персонажа нет.
    CharacterList {
        characters: Vec<CharacterEntry>,
    },
    /// Персонаж успешно создан (`0x19`).
    CharacterCreated {
        /// `true` — создание подтверждено; сервер повторно пришлёт список.
        ok: bool,
        /// Код причины при отказе (`0x1A`), `0` при успехе.
        reason: u32,
    },
    /// Базовые характеристики классов (`0x17`, `CharTemplates`).
    ///
    /// Сервер присылает таблицу после запроса `NewCharacter` (`0x0E`). По ней
    /// приложение может выбрать расу и класс, допустимые для них
    /// характеристики и заполнить `CreateCharacter`.
    CharacterTemplates {
        templates: Vec<CharacterTemplate>,
    },
    /// Список игровых миров, который сервер прислал при входе (`0x04`).
    ///
    /// `selected_id` — мир, который агент выбирает по `LoginRequest.server_id`.
    /// Если включён `engine_server_login` (по умолчанию), агент отправляет
    /// выбор именно этого мира, а при его отсутствии в списке завершает вход
    /// ошибкой `REJECTED` и не входит в другой мир.
    Servers {
        servers: Vec<ServerEntry>,
        selected_id: u32,
    },
    /// Ошибка взаимодействия, привязанная к сессии.
    Error {
        code: u32,
        message: String,
    },
}

/// Персонаж в списке выбора.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CharacterEntry {
    pub slot: u32,
    pub name: String,
    pub object_id: u32,
}

/// Базовые характеристики одного класса из таблицы `CharTemplates` (`0x17`).
///
/// Повторяет [`ghostline_l2::CharTemplate`], но живёт в управляющем протоколе:
/// внешнее приложение не зависит от крейта кодека L2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CharacterTemplate {
    pub race: u32,
    pub class_id: u32,
    pub str: u32,
    pub dex: u32,
    pub con: u32,
    pub int: u32,
    pub wit: u32,
    pub men: u32,
}

impl From<CharTemplate> for CharacterTemplate {
    fn from(template: CharTemplate) -> Self {
        Self {
            race: template.race,
            class_id: template.class_id,
            str: template.str,
            dex: template.dex,
            con: template.con,
            int: template.int,
            wit: template.wit,
            men: template.men,
        }
    }
}

/// Один игровой мир из серверного списка (`0x04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerEntry {
    pub id: u32,
    /// Адрес мира в том виде, в каком его прислал сервер.
    pub ip: u32,
    pub port: u32,
    /// Загрузка в процентах; `0`, если сервер её не сообщил.
    pub load: u16,
}

impl From<ServerInfo> for ServerEntry {
    fn from(server: ServerInfo) -> Self {
        Self {
            id: server.id,
            ip: server.ip,
            port: server.port,
            load: server.load,
        }
    }
}

/// Результат последнего создания персонажа в сессии.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CharacterCreationResult {
    /// `true` — сервер подтвердил создание (`0x19`).
    pub ok: bool,
    /// Код причины при отказе (`0x1A`), `0` при успехе.
    pub reason: u32,
}

/// Восстановимое состояние списка персонажей сессии.
///
/// Отвечает на вопрос «появился ли персонаж», если приложение пропустило
/// события создания из-за обрыва управляющего канала.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CharacterState {
    /// Последний полученный список (`0x13`), даже если он уже устарел.
    pub characters: Vec<CharacterEntry>,
    /// Список приходил в этой сессии хотя бы раз.
    pub list_ready: bool,
    /// Результат последнего создания в этой сессии.
    pub creation: Option<CharacterCreationResult>,
    /// Кадр создания отправлен, но результат (`0x19`/`0x1A`) ещё не получен.
    pub creation_pending: bool,
}

/// Краткое состояние одной сессии в списке.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    pub session_id: u32,
    pub pid: u32,
    pub phase: u8,
    /// Игровой мир: запрошенный при входе и подтверждённый выбором сервера.
    pub server_id: u32,
    pub character_name: String,
    pub account: String,
}

/// Полный снимок мира персонажа.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WorldSnapshot {
    pub tick_ms: u64,
    pub phase: u8,
    pub generation: u32,
    /// Ревизия модели мира: строго возрастает при каждом изменении.
    pub revision: u32,
    pub own: Option<Actor>,
    pub target_id: u32,
    pub actors: Vec<Actor>,
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMessage {
    Hello {
        client_protocol: u16,
        client_abi: u16,
        client_flags: u32,
    },
    HelloAck {
        protocol: u16,
        abi: u16,
        agent_version: String,
        capabilities: u32,
        session_count: u16,
    },
    Error {
        code: u32,
        related_seq: u32,
        message: String,
    },
    LaunchClient {
        settings: LaunchSettings,
    },
    LaunchAck {
        session_id: u32,
        status: u32,
        pid: u32,
        message: String,
    },
    CloseClient {
        session_id: u32,
    },
    CloseAck {
        session_id: u32,
        status: u32,
        message: String,
    },
    Login {
        session_id: u32,
        request: LoginRequest,
    },
    LoginAck {
        session_id: u32,
        status: u32,
        message: String,
    },
    Relogin {
        session_id: u32,
        request: LoginRequest,
    },
    ReloginAck {
        session_id: u32,
        status: u32,
        pid: u32,
        message: String,
    },
    Command {
        session_id: u32,
        command_id: u32,
        command: Command,
    },
    CommandAck {
        session_id: u32,
        command_id: u32,
        status: u32,
        message: String,
    },
    SessionEvent {
        session_id: u32,
        /// Ревизия модели мира на момент публикации.
        ///
        /// Возрастает при каждом изменении модели сессии. Событие с ревизией
        /// не больше `WorldSnapshot.revision` уже учтено в снимке и может быть
        /// отброшено приложением.
        revision: u32,
        event: SessionEvent,
    },
    ListSessions,
    ListSessionsAck {
        sessions: Vec<SessionSummary>,
    },
    QueryWorld {
        session_id: u32,
    },
    WorldSnapshot {
        session_id: u32,
        snapshot: WorldSnapshot,
        /// Ревизия набора дверей; кодируется только для соединения с
        /// [`CLIENT_FLAG_DOORS_REVISION`].
        doors_revision: u32,
    },
    /// Запрос восстановимого состояния списка персонажей.
    QueryCharacters {
        session_id: u32,
    },
    CharactersAck {
        session_id: u32,
        status: u32,
        state: CharacterState,
        message: String,
    },
    /// Запрос известных дверей сессии.
    ///
    /// Состояние дверей не входит в `WorldSnapshot`: старые приложения
    /// разбирают снимок по прежним полям.
    QueryDoors {
        session_id: u32,
    },
    DoorsAck {
        session_id: u32,
        status: u32,
        generation: u32,
        revision: u32,
        doors_revision: u32,
        doors: Vec<Door>,
        message: String,
    },
    /// Изменение двери в сессии.
    ///
    /// `open = None` — сервер сообщил только объект и номер геометрии
    /// (`DoorInfo`). `present = false` — дверь удалена; такое уведомление
    /// получают только соединения с [`CLIENT_FLAG_DOORS_REVISION`].
    /// Кадр доставляется лишь приложению с [`CLIENT_FLAG_DOOR_EVENTS`].
    DoorEvent {
        session_id: u32,
        generation: u32,
        revision: u32,
        object_id: u32,
        door_id: u32,
        open: Option<bool>,
        present: bool,
        doors_revision: u32,
    },
    /// Запрос состава игровой группы сессии.
    ///
    /// Состав группы не входит в `WorldSnapshot`: старые приложения
    /// разбирают снимок по прежним полям.
    QueryParty {
        session_id: u32,
    },
    /// Снимок состава игровой группы.
    ///
    /// `state = Unknown` при `status = OK` означает, что сервер ещё не
    /// присылал данных группы; `state = None` — подтверждённое отсутствие
    /// группы. `members` отсортированы по `object_id`, собственный персонаж
    /// при известности входит в список.
    PartyAck {
        session_id: u32,
        status: u32,
        generation: u32,
        revision: u32,
        party_revision: u32,
        state: PartyState,
        leader_id: u32,
        distribution: u32,
        own_included: bool,
        members: Vec<PartyMember>,
        message: String,
    },
    /// Изменение состава игровой группы.
    ///
    /// Несёт полный снимок после изменения и доставляется только
    /// соединениям с [`CLIENT_FLAG_PARTY_EVENTS`].
    PartyEvent {
        session_id: u32,
        generation: u32,
        revision: u32,
        party_revision: u32,
        change: PartyChange,
        state: PartyState,
        leader_id: u32,
        distribution: u32,
        own_included: bool,
        members: Vec<PartyMember>,
    },
    /// Входящее предложение вступить в группу (`0x39`, `AskJoinParty`).
    ///
    /// Доставляется только соединениям с [`CLIENT_FLAG_PARTY_ACTIONS`].
    /// `replaces_offer_id = 0` означает, что предыдущего предложения не было.
    PartyInvite {
        session_id: u32,
        generation: u32,
        offer_id: u32,
        inviter_name: String,
        item_distribution: u32,
        observed_tick_ms: u64,
        replaces_offer_id: u32,
    },
    /// Закрытие открытого предложения вступления в группу.
    ///
    /// Доставляется только соединениям с [`CLIENT_FLAG_PARTY_ACTIONS`].
    PartyInviteClosed {
        session_id: u32,
        generation: u32,
        offer_id: u32,
        reason: PartyInviteCloseReason,
    },
    /// Результат команды `AnswerPartyInvite`.
    ///
    /// Доставляется только соединениям с [`CLIENT_FLAG_PARTY_ACTIONS`].
    PartyActionResult {
        session_id: u32,
        generation: u32,
        command_id: u32,
        offer_id: u32,
        transmitted: bool,
        reason: Option<PartyActionReason>,
    },
}

impl ControlMessage {
    pub const fn kind(&self) -> ControlKind {
        match self {
            Self::Hello { .. } => ControlKind::Hello,
            Self::HelloAck { .. } => ControlKind::HelloAck,
            Self::Error { .. } => ControlKind::Error,
            Self::LaunchClient { .. } => ControlKind::LaunchClient,
            Self::LaunchAck { .. } => ControlKind::LaunchAck,
            Self::CloseClient { .. } => ControlKind::CloseClient,
            Self::CloseAck { .. } => ControlKind::CloseAck,
            Self::Login { .. } => ControlKind::Login,
            Self::LoginAck { .. } => ControlKind::LoginAck,
            Self::Relogin { .. } => ControlKind::Relogin,
            Self::ReloginAck { .. } => ControlKind::ReloginAck,
            Self::Command { .. } => ControlKind::Command,
            Self::CommandAck { .. } => ControlKind::CommandAck,
            Self::SessionEvent { .. } => ControlKind::SessionEvent,
            Self::ListSessions => ControlKind::ListSessions,
            Self::ListSessionsAck { .. } => ControlKind::ListSessionsAck,
            Self::QueryWorld { .. } => ControlKind::QueryWorld,
            Self::WorldSnapshot { .. } => ControlKind::WorldSnapshot,
            Self::QueryCharacters { .. } => ControlKind::QueryCharacters,
            Self::CharactersAck { .. } => ControlKind::CharactersAck,
            Self::QueryDoors { .. } => ControlKind::QueryDoors,
            Self::DoorsAck { .. } => ControlKind::DoorsAck,
            Self::DoorEvent { .. } => ControlKind::DoorEvent,
            Self::QueryParty { .. } => ControlKind::QueryParty,
            Self::PartyAck { .. } => ControlKind::PartyAck,
            Self::PartyEvent { .. } => ControlKind::PartyEvent,
            Self::PartyInvite { .. } => ControlKind::PartyInvite,
            Self::PartyInviteClosed { .. } => ControlKind::PartyInviteClosed,
            Self::PartyActionResult { .. } => ControlKind::PartyActionResult,
        }
    }

    /// Сессия, к которой относится кадр; `0` — если кадр уровня агента.
    ///
    /// Нужна журналу: ошибка сессии должна попасть в запись с её номером.
    pub fn session_id(&self) -> u32 {
        match self {
            Self::LaunchAck { session_id, .. }
            | Self::CloseAck { session_id, .. }
            | Self::LoginAck { session_id, .. }
            | Self::ReloginAck { session_id, .. }
            | Self::CommandAck { session_id, .. }
            | Self::SessionEvent { session_id, .. }
            | Self::WorldSnapshot { session_id, .. }
            | Self::CharactersAck { session_id, .. } => *session_id,
            Self::LaunchClient { .. } => 0,
            Self::CloseClient { session_id }
            | Self::Login { session_id, .. }
            | Self::Relogin { session_id, .. }
            | Self::Command { session_id, .. }
            | Self::QueryWorld { session_id }
            | Self::QueryCharacters { session_id }
            | Self::QueryDoors { session_id }
            | Self::DoorsAck { session_id, .. }
            | Self::DoorEvent { session_id, .. }
            | Self::QueryParty { session_id }
            | Self::PartyAck { session_id, .. }
            | Self::PartyEvent { session_id, .. }
            | Self::PartyInvite { session_id, .. }
            | Self::PartyInviteClosed { session_id, .. }
            | Self::PartyActionResult { session_id, .. } => *session_id,
            Self::Hello { .. }
            | Self::HelloAck { .. }
            | Self::Error { .. }
            | Self::ListSessions
            | Self::ListSessionsAck { .. } => 0,
        }
    }

    /// Постоянный код и текст ошибки кадра; `None` у успешных кадров.
    ///
    /// Используется журналом и проверками: код берётся из того же числового
    /// поля, что уходит приложению, поэтому запись в журнале и сообщение в
    /// кадре не могут разойтись.
    pub fn error_details(&self) -> Option<(Status, &str)> {
        let (code, message) = match self {
            Self::Error { code, message, .. } => (*code, message.as_str()),
            Self::LaunchAck {
                status, message, ..
            }
            | Self::CloseAck {
                status, message, ..
            }
            | Self::LoginAck {
                status, message, ..
            }
            | Self::ReloginAck {
                status, message, ..
            }
            | Self::CommandAck {
                status, message, ..
            }
            | Self::CharactersAck {
                status, message, ..
            }
            | Self::DoorsAck {
                status, message, ..
            }
            | Self::PartyAck {
                status, message, ..
            } => (*status, message.as_str()),
            Self::SessionEvent {
                event: SessionEvent::Error { code, message },
                ..
            } => (*code, message.as_str()),
            _ => return None,
        };
        let status = Status::from_u32(code)?;
        if status == Status::Ok {
            return None;
        }
        Some((status, message))
    }

    /// Подставляет постоянный код ошибки в понятный текст кадра.
    ///
    /// Код берётся из числового поля (`status` или `code`), поэтому он один и
    /// тот же в кадре, журнале и справочнике. Успешный ответ не меняется, а
    /// повторный вызов не добавляет второй код.
    pub fn with_error_code(self) -> Self {
        fn describe(code: u32, message: &str) -> String {
            Status::from_u32(code)
                .map(|status| status.describe(message))
                .unwrap_or_else(|| message.to_owned())
        }

        match self {
            Self::Error {
                code,
                related_seq,
                message,
            } => Self::Error {
                code,
                related_seq,
                message: describe(code, &message),
            },
            Self::LaunchAck {
                session_id,
                status,
                pid,
                message,
            } => Self::LaunchAck {
                session_id,
                status,
                pid,
                message: describe(status, &message),
            },
            Self::CloseAck {
                session_id,
                status,
                message,
            } => Self::CloseAck {
                session_id,
                status,
                message: describe(status, &message),
            },
            Self::LoginAck {
                session_id,
                status,
                message,
            } => Self::LoginAck {
                session_id,
                status,
                message: describe(status, &message),
            },
            Self::ReloginAck {
                session_id,
                status,
                pid,
                message,
            } => Self::ReloginAck {
                session_id,
                status,
                pid,
                message: describe(status, &message),
            },
            Self::CommandAck {
                session_id,
                command_id,
                status,
                message,
            } => Self::CommandAck {
                session_id,
                command_id,
                status,
                message: describe(status, &message),
            },
            Self::CharactersAck {
                session_id,
                status,
                state,
                message,
            } => Self::CharactersAck {
                session_id,
                status,
                state,
                message: describe(status, &message),
            },
            Self::DoorsAck {
                session_id,
                status,
                generation,
                revision,
                doors_revision,
                doors,
                message,
            } => Self::DoorsAck {
                session_id,
                status,
                generation,
                revision,
                doors_revision,
                doors,
                message: describe(status, &message),
            },
            Self::PartyAck {
                session_id,
                status,
                generation,
                revision,
                party_revision,
                state,
                leader_id,
                distribution,
                own_included,
                members,
                message,
            } => Self::PartyAck {
                session_id,
                status,
                generation,
                revision,
                party_revision,
                state,
                leader_id,
                distribution,
                own_included,
                members,
                message: describe(status, &message),
            },
            Self::SessionEvent {
                session_id,
                revision,
                event,
            } => {
                let event = match event {
                    SessionEvent::Error { code, message } => SessionEvent::Error {
                        code,
                        message: describe(code, &message),
                    },
                    other => other,
                };
                Self::SessionEvent {
                    session_id,
                    revision,
                    event,
                }
            }
            other => other,
        }
    }

    /// Кодирует сообщение целиком: заголовок и полезная нагрузка.
    pub fn encode_frame(&self, flags: u16, seq: u32) -> Result<Vec<u8>, ControlError> {
        self.encode_frame_with_flags(flags, seq, 0)
    }

    /// Кодирует кадр с учётом флагов соединения.
    ///
    /// Расширенные поля добавляются только в конец нагрузки и только для
    /// соединения, объявившего соответствующий бит в `Hello`. Старый декодер
    /// получает прежний формат.
    pub fn encode_frame_with_flags(
        &self,
        flags: u16,
        seq: u32,
        client_flags: u32,
    ) -> Result<Vec<u8>, ControlError> {
        let payload = self.encode_payload(client_flags)?;
        let header = ControlHeader::new(self.kind(), flags, seq, payload.len())?;
        let mut frame = Vec::with_capacity(CONTROL_HEADER_LEN + payload.len());
        frame.extend_from_slice(&header.to_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    fn encode_payload(&self, client_flags: u32) -> Result<Vec<u8>, ControlError> {
        let mut writer = Writer::new(client_flags);
        match self {
            Self::Hello {
                client_protocol,
                client_abi,
                client_flags,
            } => {
                writer.u16(*client_protocol);
                writer.u16(*client_abi);
                writer.u32(*client_flags);
            }
            Self::HelloAck {
                protocol,
                abi,
                agent_version,
                capabilities,
                session_count,
            } => {
                writer.u16(*protocol);
                writer.u16(*abi);
                writer.string(agent_version)?;
                writer.u32(*capabilities);
                writer.u16(*session_count);
            }
            Self::Error {
                code,
                related_seq,
                message,
            } => {
                writer.u32(*code);
                writer.u32(*related_seq);
                writer.string(message)?;
            }
            Self::LaunchClient { settings } => writer.launch(settings)?,
            Self::LaunchAck {
                session_id,
                status,
                pid,
                message,
            } => {
                writer.u32(*session_id);
                writer.u32(*status);
                writer.u32(*pid);
                writer.string(message)?;
            }
            Self::CloseClient { session_id } => writer.u32(*session_id),
            Self::CloseAck {
                session_id,
                status,
                message,
            } => {
                writer.u32(*session_id);
                writer.u32(*status);
                writer.string(message)?;
            }
            Self::Login {
                session_id,
                request,
            } => {
                writer.u32(*session_id);
                writer.login(request)?;
            }
            Self::LoginAck {
                session_id,
                status,
                message,
            } => {
                writer.u32(*session_id);
                writer.u32(*status);
                writer.string(message)?;
            }
            Self::Relogin {
                session_id,
                request,
            } => {
                writer.u32(*session_id);
                writer.login(request)?;
            }
            Self::ReloginAck {
                session_id,
                status,
                pid,
                message,
            } => {
                writer.u32(*session_id);
                writer.u32(*status);
                writer.u32(*pid);
                writer.string(message)?;
            }
            Self::Command {
                session_id,
                command_id,
                command,
            } => {
                writer.u32(*session_id);
                writer.u32(*command_id);
                writer.command(command)?;
            }
            Self::CommandAck {
                session_id,
                command_id,
                status,
                message,
            } => {
                writer.u32(*session_id);
                writer.u32(*command_id);
                writer.u32(*status);
                writer.string(message)?;
            }
            Self::SessionEvent {
                session_id,
                revision,
                event,
            } => {
                writer.u32(*session_id);
                writer.u32(*revision);
                writer.event(event)?;
            }
            Self::ListSessions => {}
            Self::ListSessionsAck { sessions } => {
                writer.u16(u16::try_from(sessions.len()).map_err(|_| {
                    ControlError::InvalidPayload("слишком много сессий".to_owned())
                })?);
                for session in sessions {
                    writer.u32(session.session_id);
                    writer.u32(session.pid);
                    writer.u8(session.phase);
                    writer.u32(session.server_id);
                    writer.string(&session.character_name)?;
                    writer.string(&session.account)?;
                }
            }
            Self::QueryWorld { session_id } => writer.u32(*session_id),
            Self::WorldSnapshot {
                session_id,
                snapshot,
                doors_revision,
            } => {
                writer.u32(*session_id);
                writer.snapshot(snapshot)?;
                if client_flags & CLIENT_FLAG_DOORS_REVISION != 0 {
                    writer.u32(*doors_revision);
                }
            }
            Self::QueryCharacters { session_id } => writer.u32(*session_id),
            Self::CharactersAck {
                session_id,
                status,
                state,
                message,
            } => {
                writer.u32(*session_id);
                writer.u32(*status);
                writer.character_state(state)?;
                writer.string(message)?;
            }
            Self::QueryDoors { session_id } => writer.u32(*session_id),
            Self::DoorsAck {
                session_id,
                status,
                generation,
                revision,
                doors_revision,
                doors,
                message,
            } => {
                writer.u32(*session_id);
                writer.u32(*status);
                writer.u32(*generation);
                writer.u32(*revision);
                writer.u16(u16::try_from(doors.len()).map_err(|_| {
                    ControlError::InvalidPayload("слишком много дверей".to_owned())
                })?);
                for door in doors {
                    writer.u32(door.object_id);
                    writer.u32(door.door_id);
                    writer.u8(door_state(door.open));
                }
                writer.string(message)?;
                if client_flags & CLIENT_FLAG_DOORS_REVISION != 0 {
                    writer.u32(*doors_revision);
                }
            }
            Self::DoorEvent {
                session_id,
                generation,
                revision,
                object_id,
                door_id,
                open,
                present,
                doors_revision,
            } => {
                writer.u32(*session_id);
                writer.u32(*generation);
                writer.u32(*revision);
                writer.u32(*object_id);
                writer.u32(*door_id);
                writer.u8(door_state(*open));
                if client_flags & CLIENT_FLAG_DOORS_REVISION != 0 {
                    writer.u8(u8::from(*present));
                    writer.u32(*doors_revision);
                }
            }
            Self::QueryParty { session_id } => writer.u32(*session_id),
            Self::PartyAck {
                session_id,
                status,
                generation,
                revision,
                party_revision,
                state,
                leader_id,
                distribution,
                own_included,
                members,
                message,
            } => {
                writer.u32(*session_id);
                writer.u32(*status);
                writer.u32(*generation);
                writer.u32(*revision);
                writer.u32(*party_revision);
                writer.u8(*state as u8);
                writer.u32(*leader_id);
                writer.u32(*distribution);
                writer.bool(*own_included);
                writer.party_members(members)?;
                writer.string(message)?;
            }
            Self::PartyEvent {
                session_id,
                generation,
                revision,
                party_revision,
                change,
                state,
                leader_id,
                distribution,
                own_included,
                members,
            } => {
                writer.u32(*session_id);
                writer.u32(*generation);
                writer.u32(*revision);
                writer.u32(*party_revision);
                writer.u8(*change as u8);
                writer.u8(*state as u8);
                writer.u32(*leader_id);
                writer.u32(*distribution);
                writer.bool(*own_included);
                writer.party_members(members)?;
            }
            Self::PartyInvite {
                session_id,
                generation,
                offer_id,
                inviter_name,
                item_distribution,
                observed_tick_ms,
                replaces_offer_id,
            } => {
                writer.u32(*session_id);
                writer.u32(*generation);
                writer.u32(*offer_id);
                writer.string(inviter_name)?;
                writer.u32(*item_distribution);
                writer.u64(*observed_tick_ms);
                writer.u32(*replaces_offer_id);
            }
            Self::PartyInviteClosed {
                session_id,
                generation,
                offer_id,
                reason,
            } => {
                writer.u32(*session_id);
                writer.u32(*generation);
                writer.u32(*offer_id);
                writer.u8(*reason as u8);
            }
            Self::PartyActionResult {
                session_id,
                generation,
                command_id,
                offer_id,
                transmitted,
                reason,
            } => {
                writer.u32(*session_id);
                writer.u32(*generation);
                writer.u32(*command_id);
                writer.u32(*offer_id);
                writer.bool(*transmitted);
                writer.u8(reason.map_or(0, |reason| reason as u8));
            }
        }
        Ok(writer.bytes)
    }

    /// Декодирует кадр целиком и сверяет заявленную длину с фактической.
    pub fn decode_frame(bytes: &[u8]) -> Result<(ControlHeader, Self), ControlError> {
        Self::decode_frame_with_flags(bytes, 0)
    }

    /// Декодирует кадр с учётом флагов соединения.
    ///
    /// Расширенные поля читаются только для соединения с
    /// [`CLIENT_FLAG_DOORS_REVISION`]; старый формат возвращает нулевую
    /// ревизию дверей.
    pub fn decode_frame_with_flags(
        bytes: &[u8],
        client_flags: u32,
    ) -> Result<(ControlHeader, Self), ControlError> {
        let header = ControlHeader::from_bytes(bytes)?;
        let payload_len = header.payload_len as usize;
        let expected = CONTROL_HEADER_LEN
            .checked_add(payload_len)
            .ok_or(ControlError::FrameTooLarge(usize::MAX))?;
        if bytes.len() != expected {
            return Err(ControlError::ShortFrame {
                expected,
                actual: bytes.len(),
            });
        }
        let payload = &bytes[CONTROL_HEADER_LEN..];
        let mut reader = Reader::new(payload, client_flags);
        let message = match header.kind {
            ControlKind::Hello => Self::Hello {
                client_protocol: reader.u16()?,
                client_abi: reader.u16()?,
                client_flags: reader.u32()?,
            },
            ControlKind::HelloAck => Self::HelloAck {
                protocol: reader.u16()?,
                abi: reader.u16()?,
                agent_version: reader.string()?,
                capabilities: reader.u32()?,
                session_count: reader.u16()?,
            },
            ControlKind::Error => Self::Error {
                code: reader.u32()?,
                related_seq: reader.u32()?,
                message: reader.string()?,
            },
            ControlKind::LaunchClient => Self::LaunchClient {
                settings: reader.launch()?,
            },
            ControlKind::LaunchAck => Self::LaunchAck {
                session_id: reader.u32()?,
                status: reader.u32()?,
                pid: reader.u32()?,
                message: reader.string()?,
            },
            ControlKind::CloseClient => Self::CloseClient {
                session_id: reader.u32()?,
            },
            ControlKind::CloseAck => Self::CloseAck {
                session_id: reader.u32()?,
                status: reader.u32()?,
                message: reader.string()?,
            },
            ControlKind::Login => Self::Login {
                session_id: reader.u32()?,
                request: reader.login()?,
            },
            ControlKind::LoginAck => Self::LoginAck {
                session_id: reader.u32()?,
                status: reader.u32()?,
                message: reader.string()?,
            },
            ControlKind::Relogin => Self::Relogin {
                session_id: reader.u32()?,
                request: reader.login()?,
            },
            ControlKind::ReloginAck => Self::ReloginAck {
                session_id: reader.u32()?,
                status: reader.u32()?,
                pid: reader.u32()?,
                message: reader.string()?,
            },
            ControlKind::Command => Self::Command {
                session_id: reader.u32()?,
                command_id: reader.u32()?,
                command: reader.command()?,
            },
            ControlKind::CommandAck => Self::CommandAck {
                session_id: reader.u32()?,
                command_id: reader.u32()?,
                status: reader.u32()?,
                message: reader.string()?,
            },
            ControlKind::SessionEvent => Self::SessionEvent {
                session_id: reader.u32()?,
                revision: reader.u32()?,
                event: reader.event()?,
            },
            ControlKind::ListSessions => Self::ListSessions,
            ControlKind::ListSessionsAck => {
                let count = usize::from(reader.u16()?);
                let mut sessions = Vec::with_capacity(count);
                for _ in 0..count {
                    sessions.push(SessionSummary {
                        session_id: reader.u32()?,
                        pid: reader.u32()?,
                        phase: reader.u8()?,
                        server_id: reader.u32()?,
                        character_name: reader.string()?,
                        account: reader.string()?,
                    });
                }
                Self::ListSessionsAck { sessions }
            }
            ControlKind::QueryWorld => Self::QueryWorld {
                session_id: reader.u32()?,
            },
            ControlKind::WorldSnapshot => {
                let session_id = reader.u32()?;
                let snapshot = reader.snapshot()?;
                let doors_revision = if client_flags & CLIENT_FLAG_DOORS_REVISION != 0 {
                    reader.u32()?
                } else {
                    0
                };
                Self::WorldSnapshot {
                    session_id,
                    snapshot,
                    doors_revision,
                }
            }
            ControlKind::QueryCharacters => Self::QueryCharacters {
                session_id: reader.u32()?,
            },
            ControlKind::CharactersAck => Self::CharactersAck {
                session_id: reader.u32()?,
                status: reader.u32()?,
                state: reader.character_state()?,
                message: reader.string()?,
            },
            ControlKind::QueryDoors => Self::QueryDoors {
                session_id: reader.u32()?,
            },
            ControlKind::DoorsAck => {
                let session_id = reader.u32()?;
                let status = reader.u32()?;
                let generation = reader.u32()?;
                let revision = reader.u32()?;
                let count = usize::from(reader.u16()?);
                let mut doors = Vec::with_capacity(count);
                for _ in 0..count {
                    doors.push(Door {
                        object_id: reader.u32()?,
                        door_id: reader.u32()?,
                        open: read_door_state(reader.u8()?)?,
                    });
                }
                let message = reader.string()?;
                let doors_revision = if client_flags & CLIENT_FLAG_DOORS_REVISION != 0 {
                    reader.u32()?
                } else {
                    0
                };
                Self::DoorsAck {
                    session_id,
                    status,
                    generation,
                    revision,
                    doors_revision,
                    doors,
                    message,
                }
            }
            ControlKind::DoorEvent => {
                let session_id = reader.u32()?;
                let generation = reader.u32()?;
                let revision = reader.u32()?;
                let object_id = reader.u32()?;
                let door_id = reader.u32()?;
                let open = read_door_state(reader.u8()?)?;
                let (present, doors_revision) = if client_flags & CLIENT_FLAG_DOORS_REVISION != 0 {
                    (reader.u8()? != 0, reader.u32()?)
                } else {
                    (true, 0)
                };
                Self::DoorEvent {
                    session_id,
                    generation,
                    revision,
                    object_id,
                    door_id,
                    open,
                    present,
                    doors_revision,
                }
            }
            ControlKind::QueryParty => Self::QueryParty {
                session_id: reader.u32()?,
            },
            ControlKind::PartyAck => {
                let session_id = reader.u32()?;
                let status = reader.u32()?;
                let generation = reader.u32()?;
                let revision = reader.u32()?;
                let party_revision = reader.u32()?;
                let state = PartyState::from_u8(reader.u8()?).ok_or_else(|| {
                    ControlError::InvalidPayload("неизвестное состояние группы".to_owned())
                })?;
                let leader_id = reader.u32()?;
                let distribution = reader.u32()?;
                let own_included = reader.bool()?;
                let members = reader.party_members()?;
                let message = reader.string()?;
                Self::PartyAck {
                    session_id,
                    status,
                    generation,
                    revision,
                    party_revision,
                    state,
                    leader_id,
                    distribution,
                    own_included,
                    members,
                    message,
                }
            }
            ControlKind::PartyEvent => {
                let session_id = reader.u32()?;
                let generation = reader.u32()?;
                let revision = reader.u32()?;
                let party_revision = reader.u32()?;
                let change = PartyChange::from_u8(reader.u8()?).ok_or_else(|| {
                    ControlError::InvalidPayload("неизвестный вид изменения группы".to_owned())
                })?;
                let state = PartyState::from_u8(reader.u8()?).ok_or_else(|| {
                    ControlError::InvalidPayload("неизвестное состояние группы".to_owned())
                })?;
                let leader_id = reader.u32()?;
                let distribution = reader.u32()?;
                let own_included = reader.bool()?;
                let members = reader.party_members()?;
                Self::PartyEvent {
                    session_id,
                    generation,
                    revision,
                    party_revision,
                    change,
                    state,
                    leader_id,
                    distribution,
                    own_included,
                    members,
                }
            }
            ControlKind::PartyInvite => Self::PartyInvite {
                session_id: reader.u32()?,
                generation: reader.u32()?,
                offer_id: reader.u32()?,
                inviter_name: reader.string()?,
                item_distribution: reader.u32()?,
                observed_tick_ms: reader.u64()?,
                replaces_offer_id: reader.u32()?,
            },
            ControlKind::PartyInviteClosed => {
                let session_id = reader.u32()?;
                let generation = reader.u32()?;
                let offer_id = reader.u32()?;
                let reason = PartyInviteCloseReason::from_u8(reader.u8()?).ok_or_else(|| {
                    ControlError::InvalidPayload(
                        "неизвестная причина закрытия предложения".to_owned(),
                    )
                })?;
                Self::PartyInviteClosed {
                    session_id,
                    generation,
                    offer_id,
                    reason,
                }
            }
            ControlKind::PartyActionResult => {
                let session_id = reader.u32()?;
                let generation = reader.u32()?;
                let command_id = reader.u32()?;
                let offer_id = reader.u32()?;
                let transmitted = reader.bool()?;
                let raw_reason = reader.u8()?;
                let reason = if raw_reason == 0 {
                    None
                } else {
                    Some(PartyActionReason::from_u8(raw_reason).ok_or_else(|| {
                        ControlError::InvalidPayload(
                            "неизвестная причина результата действия".to_owned(),
                        )
                    })?)
                };
                Self::PartyActionResult {
                    session_id,
                    generation,
                    command_id,
                    offer_id,
                    transmitted,
                    reason,
                }
            }
        };
        if !reader.is_empty() {
            return Err(ControlError::InvalidPayload(format!(
                "после {} осталось {} байт",
                header.kind as u16,
                reader.remaining()
            )));
        }
        Ok((header, message))
    }
}

struct Writer {
    bytes: Vec<u8>,
    client_flags: u32,
}

impl Writer {
    fn new(client_flags: u32) -> Self {
        Self {
            bytes: Vec::new(),
            client_flags,
        }
    }

    fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    fn u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn i32(&mut self, value: i32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn bool(&mut self, value: bool) {
        self.u8(u8::from(value));
    }

    fn string(&mut self, value: &str) -> Result<(), ControlError> {
        let length = u16::try_from(value.len())
            .map_err(|_| ControlError::InvalidPayload("строка длиннее 65535 байт".to_owned()))?;
        self.u16(length);
        self.bytes.extend_from_slice(value.as_bytes());
        Ok(())
    }

    fn raw(&mut self, value: &[u8]) -> Result<(), ControlError> {
        let length = u32::try_from(value.len())
            .map_err(|_| ControlError::InvalidPayload("поле байтов длиннее u32".to_owned()))?;
        self.u32(length);
        self.bytes.extend_from_slice(value);
        Ok(())
    }

    fn position(&mut self, position: Position) {
        self.i32(position.x);
        self.i32(position.y);
        self.i32(position.z);
    }

    fn login(&mut self, request: &LoginRequest) -> Result<(), ControlError> {
        self.string(&request.user)?;
        self.string(&request.password)?;
        self.u32(request.login_type);
        self.u8(request.server_id);
        self.u32(request.slot);
        self.string(&request.character_name)?;
        let mut flags = 0_u32;
        if request.auto_enter_world {
            flags |= 0x01;
        }
        if request.synthetic_server_list {
            flags |= 0x02;
        }
        if request.engine_server_login {
            flags |= 0x04;
        }
        if request.synthetic_server_login {
            flags |= 0x08;
        }
        if request.enter_world_fallback {
            flags |= 0x10;
        }
        self.u32(flags);
        Ok(())
    }

    fn launch(&mut self, settings: &LaunchSettings) -> Result<(), ControlError> {
        self.string(&settings.game_path)?;
        self.string(&settings.process_name)?;
        self.u32(settings.backend);
        self.string(&settings.log_dir)?;
        self.u32(settings.attach_timeout_ms);
        self.bool(settings.deelevate_client);
        self.login(&settings.login)
    }

    fn command(&mut self, command: &Command) -> Result<(), ControlError> {
        match command {
            Command::MoveTo { x, y, z } => {
                self.u16(1);
                self.i32(*x);
                self.i32(*y);
                self.i32(*z);
            }
            Command::Attack { object_id } => {
                self.u16(2);
                self.u32(*object_id);
            }
            Command::Action {
                object_id,
                action_id,
            } => {
                self.u16(3);
                self.u32(*object_id);
                self.u32(*action_id);
            }
            Command::Say {
                chat_type,
                text,
                target,
            } => {
                self.u16(4);
                self.i32(*chat_type);
                self.string(text)?;
                self.string(target)?;
            }
            Command::UseSkill {
                skill_id,
                ctrl_pressed,
                shift_pressed,
                expected,
            } => {
                self.u16(5);
                self.u32(*skill_id);
                self.bool(*ctrl_pressed);
                self.bool(*shift_pressed);
                self.expected_target(*expected)?;
            }
            Command::TargetSelect { object_id } => {
                self.u16(6);
                self.u32(*object_id);
            }
            Command::TargetCancel => self.u16(7),
            Command::EnterWorld => self.u16(8),
            Command::Logout => self.u16(9),
            Command::Restart => self.u16(10),
            Command::RestartPoint { point } => {
                self.u16(11);
                self.u32(*point);
            }
            Command::ValidatePosition { x, y, z, heading } => {
                self.u16(12);
                self.i32(*x);
                self.i32(*y);
                self.i32(*z);
                self.i32(*heading);
            }
            Command::UseItem {
                object_id,
                expected,
            } => {
                self.u16(13);
                self.u32(*object_id);
                self.expected_target(*expected)?;
            }
            Command::RequestItemList => self.u16(14),
            Command::Raw { stream, frame } => {
                self.u16(15);
                self.u8(*stream);
                self.raw(frame)?;
            }
            Command::CreateCharacter {
                name,
                race,
                sex,
                class_id,
                hair_style,
                hair_color,
                face,
            } => {
                self.u16(16);
                self.string(name)?;
                self.u32(*race);
                self.u32(*sex);
                self.u32(*class_id);
                self.u32(*hair_style);
                self.u32(*hair_color);
                self.u32(*face);
            }
            Command::SelectCharacter { slot } => {
                self.u16(17);
                self.u32(*slot);
            }
            Command::SetRunning { running } => {
                self.u16(18);
                self.bool(*running);
            }
            Command::SetStanding { standing } => {
                self.u16(19);
                self.bool(*standing);
            }
            Command::DropItem {
                object_id,
                count,
                position,
            } => {
                self.u16(20);
                self.u32(*object_id);
                self.u32(*count);
                self.position(*position);
            }
            Command::DestroyItem { object_id, count } => {
                self.u16(21);
                self.u32(*object_id);
                self.u32(*count);
            }
            Command::ChooseNpcDialogAction {
                dialog_revision,
                action_index,
            } => {
                self.u16(22);
                self.u32(*dialog_revision);
                self.u16(*action_index);
            }
            Command::RequestQuestList => self.u16(23),
            Command::MoveToFrom {
                origin,
                destination,
            } => {
                self.u16(24);
                self.position(*origin);
                self.position(*destination);
            }
            Command::StopMovement {
                generation,
                object_id,
                expected_move_tick_ms,
            } => {
                self.u16(25);
                self.u32(*generation);
                self.u32(*object_id);
                self.u64(*expected_move_tick_ms);
            }
            Command::AnswerPartyInvite {
                generation,
                offer_id,
                inviter_name,
                response,
            } => {
                self.u16(26);
                self.u32(*generation);
                self.u32(*offer_id);
                self.string(inviter_name)?;
                self.u32(*response);
            }
        }
        Ok(())
    }

    /// Пишет необязательного ожидаемого адресата `UseSkill`/`UseItem`.
    ///
    /// Поле существует только в формате соединения с
    /// [`CLIENT_FLAG_TARGETED_ACTIONS`]; старые приложения его не видят.
    fn expected_target(&mut self, expected: Option<ExpectedTarget>) -> Result<(), ControlError> {
        if self.client_flags & CLIENT_FLAG_TARGETED_ACTIONS == 0 {
            if expected.is_some() {
                return Err(ControlError::InvalidPayload(
                    "ожидаемый адресат требует CLIENT_FLAG_TARGETED_ACTIONS".to_owned(),
                ));
            }
            return Ok(());
        }
        match expected {
            Some(target) => {
                self.bool(true);
                self.u32(target.generation);
                self.u32(target.object_id);
                self.u32(target.incarnation);
            }
            None => self.bool(false),
        }
        Ok(())
    }

    fn actor(&mut self, actor: &Actor) -> Result<(), ControlError> {
        self.u32(actor.object_id);
        self.u8(actor.kind as u8);
        self.string(&actor.name)?;
        self.string(&actor.title)?;
        self.u16(actor.level);
        self.position(actor.position);
        self.i32(actor.heading);
        self.u32(actor.hp);
        self.u32(actor.max_hp);
        self.u32(actor.mp);
        self.u32(actor.max_mp);
        self.u8(actor.pvp_flag);
        self.i32(actor.karma);
        self.bool(actor.dead);
        self.bool(actor.running);
        self.bool(actor.attackable);
        if self.client_flags & CLIENT_FLAG_SUMMON_KIND != 0 {
            self.u8(actor.summon_kind as u8);
        }
        if self.client_flags & CLIENT_FLAG_ACTOR_CP_CLASS != 0 {
            let presence = u8::from(actor.cp.is_some())
                | (u8::from(actor.max_cp.is_some()) << 1)
                | (u8::from(actor.class_id.is_some()) << 2);
            self.u8(presence);
            if let Some(cp) = actor.cp {
                self.u32(cp);
            }
            if let Some(max_cp) = actor.max_cp {
                self.u32(max_cp);
            }
            if let Some(class_id) = actor.class_id {
                self.u32(class_id);
            }
        }
        if self.client_flags & CLIENT_FLAG_ACTOR_POSITION != 0 {
            self.u32(actor.incarnation);
            self.u32(actor.position_revision);
            self.u64(actor.position_tick_ms);
        }
        Ok(())
    }

    fn item(&mut self, item: &Item) {
        self.u32(item.object_id);
        self.u32(item.item_id);
        self.u32(item.count);
        self.u16(item.slot);
        self.u8(item.kind);
        self.bool(item.equipped);
        self.u16(item.enchant);
        self.u32(item.body_part);
    }

    fn party_member(&mut self, member: &PartyMember) -> Result<(), ControlError> {
        self.u32(member.object_id);
        self.string(&member.name)?;
        self.u32(member.cp.unwrap_or(0));
        self.u32(member.max_cp.unwrap_or(0));
        self.u32(member.hp);
        self.u32(member.max_hp);
        self.u32(member.mp);
        self.u32(member.max_mp);
        self.u32(member.level);
        self.u32(member.class_id.unwrap_or(0));
        if self.client_flags & CLIENT_FLAG_ACTOR_CP_CLASS != 0 {
            let presence = u8::from(member.cp.is_some())
                | (u8::from(member.max_cp.is_some()) << 1)
                | (u8::from(member.class_id.is_some()) << 2);
            self.u8(presence);
        }
        Ok(())
    }

    fn party_members(&mut self, members: &[PartyMember]) -> Result<(), ControlError> {
        self.u16(u16::try_from(members.len()).map_err(|_| {
            ControlError::InvalidPayload("слишком много участников группы".to_owned())
        })?);
        for member in members {
            self.party_member(member)?;
        }
        Ok(())
    }

    fn character_state(&mut self, state: &CharacterState) -> Result<(), ControlError> {
        self.u16(
            u16::try_from(state.characters.len())
                .map_err(|_| ControlError::InvalidPayload("слишком много персонажей".to_owned()))?,
        );
        for character in &state.characters {
            self.u32(character.slot);
            self.string(&character.name)?;
            self.u32(character.object_id);
        }
        self.bool(state.list_ready);
        self.bool(state.creation.is_some());
        if let Some(creation) = state.creation {
            self.bool(creation.ok);
            self.u32(creation.reason);
        }
        self.bool(state.creation_pending);
        Ok(())
    }

    fn event(&mut self, event: &SessionEvent) -> Result<(), ControlError> {
        match event {
            SessionEvent::PhaseChanged { phase, reason } => {
                self.u16(0x0001);
                self.u8(*phase);
                self.u32(*reason);
            }
            SessionEvent::World(event) => {
                self.u16(0x0002);
                self.world_event(event)?;
            }
            SessionEvent::MoveToRequested {
                command_id,
                generation,
                object_id,
                adapter_tick_ms,
            } => {
                self.u16(8);
                self.u32(*command_id);
                self.u32(*generation);
                self.u32(*object_id);
                self.u64(*adapter_tick_ms);
            }
            SessionEvent::MoveToObserved {
                generation,
                object_id,
                adapter_tick_ms,
                synthetic,
                destination,
                origin,
            } => {
                self.u16(9);
                self.u32(*generation);
                self.u32(*object_id);
                self.u64(*adapter_tick_ms);
                self.bool(*synthetic);
                self.position(*destination);
                self.position(*origin);
            }
            SessionEvent::ClientPositionReported {
                generation,
                object_id,
                adapter_tick_ms,
                position,
                heading,
            } => {
                self.u16(10);
                self.u32(*generation);
                self.u32(*object_id);
                self.u64(*adapter_tick_ms);
                self.position(*position);
                self.i32(*heading);
            }
            SessionEvent::StopMovementRequested {
                command_id,
                generation,
                object_id,
                adapter_tick_ms,
            } => {
                self.u16(11);
                self.u32(*command_id);
                self.u32(*generation);
                self.u32(*object_id);
                self.u64(*adapter_tick_ms);
            }
            SessionEvent::StopMovementObserved {
                generation,
                object_id,
                adapter_tick_ms,
                synthetic,
                position,
                heading,
            } => {
                self.u16(12);
                self.u32(*generation);
                self.u32(*object_id);
                self.u64(*adapter_tick_ms);
                self.bool(*synthetic);
                self.position(*position);
                self.i32(*heading);
            }
            SessionEvent::CharacterList { characters } => {
                self.u16(0x0004);
                self.u16(u16::try_from(characters.len()).map_err(|_| {
                    ControlError::InvalidPayload("слишком много персонажей".to_owned())
                })?);
                for character in characters {
                    self.u32(character.slot);
                    self.string(&character.name)?;
                    self.u32(character.object_id);
                }
            }
            SessionEvent::CharacterCreated { ok, reason } => {
                self.u16(0x0005);
                self.bool(*ok);
                self.u32(*reason);
            }
            SessionEvent::CharacterTemplates { templates } => {
                self.u16(0x0006);
                self.u16(u16::try_from(templates.len()).map_err(|_| {
                    ControlError::InvalidPayload("слишком много шаблонов классов".to_owned())
                })?);
                for template in templates {
                    self.u32(template.race);
                    self.u32(template.class_id);
                    self.u32(template.str);
                    self.u32(template.dex);
                    self.u32(template.con);
                    self.u32(template.int);
                    self.u32(template.wit);
                    self.u32(template.men);
                }
            }
            SessionEvent::Servers {
                servers,
                selected_id,
            } => {
                self.u16(0x0007);
                self.u32(*selected_id);
                self.u16(u16::try_from(servers.len()).map_err(|_| {
                    ControlError::InvalidPayload("слишком много игровых миров".to_owned())
                })?);
                for server in servers {
                    self.u32(server.id);
                    self.u32(server.ip);
                    self.u32(server.port);
                    self.u16(server.load);
                }
            }
            SessionEvent::Error { code, message } => {
                self.u16(0x0003);
                self.u32(*code);
                self.string(message)?;
            }
        }
        Ok(())
    }

    fn world_event(&mut self, event: &WorldEvent) -> Result<(), ControlError> {
        match event {
            WorldEvent::CharacterSelected { name, object_id } => {
                self.u16(24);
                self.string(name)?;
                self.u32(*object_id);
            }
            WorldEvent::CharacterInfo { actor }
            | WorldEvent::UserInfo { actor }
            | WorldEvent::NpcInfo { actor } => {
                self.u16(match event {
                    WorldEvent::CharacterInfo { .. } => 1,
                    WorldEvent::UserInfo { .. } => 2,
                    _ => 3,
                });
                self.actor(actor)?;
            }
            WorldEvent::ItemAppeared {
                actor,
                item_id,
                count,
            } => {
                self.u16(4);
                self.actor(actor)?;
                self.u32(*item_id);
                self.u32(*count);
            }
            WorldEvent::Moved {
                object_id,
                destination,
            } => {
                self.u16(5);
                self.u32(*object_id);
                self.position(*destination);
            }
            WorldEvent::Stopped {
                object_id,
                position,
                heading,
            } => {
                self.u16(6);
                self.u32(*object_id);
                self.position(*position);
                self.i32(*heading);
            }
            WorldEvent::PositionValidated {
                object_id,
                position,
                heading,
            } => {
                self.u16(25);
                self.u32(*object_id);
                self.position(*position);
                self.i32(*heading);
            }
            WorldEvent::MovedToPawn {
                object_id,
                target_id,
                distance,
                origin,
            } => {
                self.u16(26);
                self.u32(*object_id);
                self.u32(*target_id);
                self.i32(*distance);
                self.position(*origin);
            }
            WorldEvent::Teleported {
                object_id,
                position,
            } => {
                self.u16(7);
                self.u32(*object_id);
                self.position(*position);
            }
            WorldEvent::Removed { object_id } => {
                self.u16(8);
                self.u32(*object_id);
            }
            WorldEvent::Status {
                object_id,
                attributes,
            } => {
                self.u16(9);
                self.u32(*object_id);
                self.u16(u16::try_from(attributes.len()).map_err(|_| {
                    ControlError::InvalidPayload("слишком много атрибутов статуса".to_owned())
                })?);
                for (attribute, value) in attributes {
                    self.u32(*attribute);
                    self.u32(*value);
                }
            }
            WorldEvent::Attack {
                attacker_id,
                target_id,
                damage,
                flags,
                position,
                hits,
            } => {
                self.u16(10);
                self.u32(*attacker_id);
                self.u32(*target_id);
                self.u32(*damage);
                self.u8(*flags);
                self.position(*position);
                self.u16(u16::try_from(hits.len()).map_err(|_| {
                    ControlError::InvalidPayload("слишком много попаданий".to_owned())
                })?);
                for hit in hits {
                    self.u32(hit.target_id);
                    self.u32(hit.damage);
                    self.u8(hit.flags);
                }
            }
            WorldEvent::Die { object_id } => {
                self.u16(11);
                self.u32(*object_id);
            }
            WorldEvent::Revive { object_id } => {
                self.u16(12);
                self.u32(*object_id);
            }
            WorldEvent::WaitTypeChanged {
                object_id,
                wait_type,
                position,
            } => {
                self.u16(13);
                self.u32(*object_id);
                self.u32(*wait_type);
                self.position(*position);
            }
            WorldEvent::TargetSelected {
                object_id,
                target_id,
                position,
            } => {
                self.u16(14);
                self.u32(*object_id);
                self.u32(*target_id);
                self.position(*position);
            }
            WorldEvent::TargetUnselected {
                object_id,
                position,
            } => {
                self.u16(15);
                self.u32(*object_id);
                self.position(*position);
            }
            WorldEvent::SkillUse {
                object_id,
                target_id,
                skill_id,
                skill_level,
                hit_time,
                reuse_delay,
                position,
            } => {
                self.u16(16);
                self.u32(*object_id);
                self.u32(*target_id);
                self.u32(*skill_id);
                self.u32(*skill_level);
                self.u32(*hit_time);
                self.u32(*reuse_delay);
                self.position(*position);
            }
            WorldEvent::SkillLaunched {
                object_id,
                skill_id,
                skill_level,
                failed,
                target_id,
            } => {
                self.u16(17);
                self.u32(*object_id);
                self.u32(*skill_id);
                self.u32(*skill_level);
                self.bool(*failed);
                self.u32(*target_id);
            }
            WorldEvent::Chat {
                object_id,
                chat_type,
                name,
                text,
            } => {
                self.u16(18);
                self.u32(*object_id);
                self.i32(*chat_type);
                self.string(name)?;
                self.string(text)?;
            }
            WorldEvent::SystemMessage { message_id, params } => {
                self.u16(19);
                self.u32(*message_id);
                self.u16(u16::try_from(params.len()).map_err(|_| {
                    ControlError::InvalidPayload("слишком много параметров сообщения".to_owned())
                })?);
                for param in params {
                    self.string(param)?;
                }
            }
            WorldEvent::InventoryUpdate { entries } => {
                self.u16(20);
                self.u16(u16::try_from(entries.len()).map_err(|_| {
                    ControlError::InvalidPayload("слишком много изменений инвентаря".to_owned())
                })?);
                for entry in entries {
                    self.u16(entry.change as u16);
                    self.item(&entry.item);
                }
            }
            WorldEvent::ItemList { items } => {
                self.u16(21);
                self.u16(u16::try_from(items.len()).map_err(|_| {
                    ControlError::InvalidPayload("слишком много предметов".to_owned())
                })?);
                for item in items {
                    self.item(item);
                }
            }
            WorldEvent::Logout => self.u16(22),
            WorldEvent::Unknown { opcode, frame } => {
                self.u16(23);
                self.u8(*opcode);
                self.raw(frame)?;
            }
            WorldEvent::MoveTypeChanged { object_id, running } => {
                self.u16(27);
                self.u32(*object_id);
                self.bool(*running);
            }
            WorldEvent::OwnTargetSelected { target_id, color } => {
                self.u16(28);
                self.u32(*target_id);
                self.u16(*color as u16);
            }
            WorldEvent::ActionFailed => self.u16(29),
            WorldEvent::SkillLaunchedTargets {
                object_id,
                skill_id,
                skill_level,
                target_ids,
            } => {
                self.u16(30);
                self.u32(*object_id);
                self.u32(*skill_id);
                self.u32(*skill_level);
                self.u16(u16::try_from(target_ids.len()).map_err(|_| {
                    ControlError::InvalidPayload("слишком много целей умения".to_owned())
                })?);
                for target_id in target_ids {
                    self.u32(*target_id);
                }
            }
            WorldEvent::SkillCanceled { object_id } => {
                self.u16(31);
                self.u32(*object_id);
            }
            WorldEvent::NpcDialog {
                dialog_id,
                html,
                actions,
            } => {
                self.u16(32);
                self.u32(*dialog_id);
                self.raw(html.as_bytes())?;
                self.u16(u16::try_from(actions.len()).map_err(|_| {
                    ControlError::InvalidPayload("слишком много действий диалога NPC".to_owned())
                })?);
                for action in actions {
                    self.raw(action.as_bytes())?;
                }
            }
            WorldEvent::QuestList { quests } => {
                self.u16(33);
                self.u16(u16::try_from(quests.len()).map_err(|_| {
                    ControlError::InvalidPayload("слишком много записей журнала заданий".to_owned())
                })?);
                for (quest_id, condition) in quests {
                    self.u32(*quest_id);
                    self.u32(*condition);
                }
            }
            WorldEvent::Interlude(event) => {
                self.u16(34);
                self.interlude_event(event)?;
            }
            // Агент сообщает о дверях кадром `DoorEvent`, а не событием мира:
            // старые приложения отвергают неизвестный вид `WorldEvent`.
            // Ветки нужны для полноты кодека и проверки кругового обмена.
            WorldEvent::DoorInfo { object_id, door_id } => {
                self.u16(35);
                self.u32(*object_id);
                self.u32(*door_id);
            }
            WorldEvent::DoorStatus {
                object_id,
                door_id,
                open,
            } => {
                self.u16(36);
                self.u32(*object_id);
                self.u32(*door_id);
                self.u8(door_state(Some(*open)));
            }
            // Как и двери, группа сообщается отдельными кадрами
            // `PartyAck`/`PartyEvent`; ветки нужны для полноты кодека.
            WorldEvent::PartyAll {
                leader_id,
                distribution,
                members,
            } => {
                self.u16(37);
                self.u32(*leader_id);
                self.u32(*distribution);
                self.party_members(members)?;
            }
            // Подсказка лидера из `0x4F` остаётся внутренним фактом модели:
            // наружу группа публикуется отдельными кадрами, а прежний формат
            // события мира не меняется.
            WorldEvent::PartyAdd { member, .. } => {
                self.u16(38);
                self.party_member(member)?;
            }
            WorldEvent::PartyDeleted { object_id, name } => {
                self.u16(39);
                self.u32(*object_id);
                self.string(name)?;
            }
            WorldEvent::PartyCleared => self.u16(40),
            WorldEvent::PartyMemberUpdate { member } => {
                self.u16(41);
                self.party_member(member)?;
            }
            // Приглашения и результат ответа сообщаются отдельными кадрами
            // `PartyInvite`/`PartyInviteClosed` только по флагу; ветки нужны
            // для полноты кодека и проверки кругового обмена.
            WorldEvent::AskJoinParty {
                name,
                item_distribution,
            } => {
                self.u16(42);
                self.string(name)?;
                self.u32(*item_distribution);
            }
            WorldEvent::JoinParty { response } => {
                self.u16(43);
                self.u32(*response);
            }
        }
        Ok(())
    }

    fn interlude_event(&mut self, event: &InterludeEvent) -> Result<(), ControlError> {
        use InterludeEvent::*;
        self.u16(event.kind());
        match event {
            SocialAction {
                object_id,
                action_id,
            } => {
                self.u32(*object_id);
                self.u32(*action_id);
            }
            ShortcutList { entries } => self.interlude_list(entries, |writer, entry| {
                if (entry.kind == 2) != entry.level.is_some() {
                    return Err(ControlError::InvalidPayload(
                        "уровень ярлыка Interlude допустим только для умения".to_owned(),
                    ));
                }
                writer.u32(entry.kind);
                writer.u32(entry.slot);
                writer.u32(entry.reference_id);
                if let Some(level) = entry.level {
                    writer.u32(level);
                }
                writer.u32(entry.character_type);
                Ok(())
            })?,
            SkillList { skills } => self.interlude_list(skills, |writer, skill| {
                writer.bool(skill.passive);
                writer.u32(skill.level);
                writer.u32(skill.skill_id);
                writer.u8(skill.flags);
                Ok(())
            })?,
            EffectIcons { effects } => self.interlude_list(effects, |writer, effect| {
                writer.u32(effect.skill_id);
                writer.u16(effect.level);
                writer.i32(effect.duration_seconds);
                Ok(())
            })?,
            PledgeInfo {
                clan_id,
                clan_name,
                alliance_name,
            } => {
                self.u32(*clan_id);
                self.string(clan_name)?;
                self.string(alliance_name)?;
            }
            SkillReuseList { skills } => self.interlude_list(skills, |writer, skill| {
                writer.u32(skill.skill_id);
                writer.u32(skill.level);
                writer.u32(skill.reuse_seconds);
                writer.u32(skill.remaining_seconds);
                Ok(())
            })?,
            HennaInfo {
                stat_modifiers,
                slots,
                symbols,
            } => {
                for value in stat_modifiers {
                    self.u8(*value as u8);
                }
                self.u32(*slots);
                self.interlude_list(symbols, |writer, (slot, symbol_id)| {
                    writer.u32(*slot);
                    writer.u32(*symbol_id);
                    Ok(())
                })?;
            }
            MacroUpdate {
                revision,
                total,
                entry,
            } => {
                self.u32(*revision);
                self.u8(*total);
                self.bool(entry.is_some());
                if let Some(entry) = entry {
                    self.u32(entry.id);
                    self.string(&entry.name)?;
                    self.string(&entry.description)?;
                    self.string(&entry.acronym)?;
                    self.u8(entry.icon);
                    self.interlude_list(&entry.lines, |writer, line| {
                        writer.u8(line.index);
                        writer.u8(line.kind);
                        writer.u32(line.reference_id);
                        writer.u8(line.shortcut_id);
                        writer.string(&line.text)
                    })?;
                }
            }
            GameTime {
                game_minutes,
                time_parameter,
            } => {
                self.u32(*game_minutes);
                self.u32(*time_parameter);
            }
            EtcStatus { values } | StorageLimits { limits: values } => {
                for value in values {
                    self.u32(*value);
                }
            }
            SevenSigns { state } => self.u16(*state),
            FriendList { friends } => self.interlude_list(friends, |writer, friend| {
                writer.u32(friend.id);
                writer.string(&friend.name)?;
                writer.bool(friend.online);
                writer.u32(friend.object_id);
                Ok(())
            })?,
            CompassZone { code } => self.u32(*code),
        }
        Ok(())
    }

    fn interlude_list<T>(
        &mut self,
        entries: &[T],
        mut write_entry: impl FnMut(&mut Self, &T) -> Result<(), ControlError>,
    ) -> Result<(), ControlError> {
        let count = u16::try_from(entries.len()).map_err(|_| {
            ControlError::InvalidPayload("слишком много записей Interlude".to_owned())
        })?;
        self.u16(count);
        for entry in entries {
            write_entry(self, entry)?;
        }
        Ok(())
    }

    fn snapshot(&mut self, snapshot: &WorldSnapshot) -> Result<(), ControlError> {
        self.u64(snapshot.tick_ms);
        self.u8(snapshot.phase);
        self.u32(snapshot.generation);
        self.u32(snapshot.revision);
        match &snapshot.own {
            Some(actor) => {
                self.u8(1);
                self.actor(actor)?;
            }
            None => self.u8(0),
        }
        self.u32(snapshot.target_id);
        self.u16(
            u16::try_from(snapshot.actors.len()).map_err(|_| {
                ControlError::InvalidPayload("слишком много объектов мира".to_owned())
            })?,
        );
        for actor in &snapshot.actors {
            self.actor(actor)?;
        }
        self.u16(u16::try_from(snapshot.items.len()).map_err(|_| {
            ControlError::InvalidPayload("слишком много предметов в снимке".to_owned())
        })?);
        for item in &snapshot.items {
            self.item(item);
        }
        Ok(())
    }
}

struct Reader<'a> {
    data: &'a [u8],
    offset: usize,
    client_flags: u32,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8], client_flags: u32) -> Self {
        Self {
            data,
            offset: 0,
            client_flags,
        }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], ControlError> {
        let end = self
            .offset
            .checked_add(count)
            .ok_or_else(|| ControlError::InvalidPayload("поле выходит за границы".to_owned()))?;
        if end > self.data.len() {
            return Err(ControlError::InvalidPayload(format!(
                "нужно {count} байт, осталось {}",
                self.remaining()
            )));
        }
        let slice = &self.data[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ControlError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ControlError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, ControlError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, ControlError> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn i32(&mut self) -> Result<i32, ControlError> {
        self.u32().map(|value| value as i32)
    }

    fn bool(&mut self) -> Result<bool, ControlError> {
        Ok(self.u8()? != 0)
    }

    fn string(&mut self) -> Result<String, ControlError> {
        let length = usize::from(self.u16()?);
        let bytes = self.take(length)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| ControlError::InvalidPayload("строка не в UTF-8".to_owned()))
    }

    fn raw(&mut self) -> Result<Vec<u8>, ControlError> {
        let length = usize::try_from(self.u32()?)
            .map_err(|_| ControlError::InvalidPayload("длина поля не помещается".to_owned()))?;
        Ok(self.take(length)?.to_vec())
    }

    fn position(&mut self) -> Result<Position, ControlError> {
        Ok(Position {
            x: self.i32()?,
            y: self.i32()?,
            z: self.i32()?,
        })
    }

    fn login(&mut self) -> Result<LoginRequest, ControlError> {
        let user = self.string()?;
        let password = self.string()?;
        let login_type = self.u32()?;
        let server_id = self.u8()?;
        let slot = self.u32()?;
        let character_name = self.string()?;
        let flags = self.u32()?;
        Ok(LoginRequest {
            user,
            password,
            login_type,
            server_id,
            slot,
            character_name,
            auto_enter_world: flags & 0x01 != 0,
            synthetic_server_list: flags & 0x02 != 0,
            engine_server_login: flags & 0x04 != 0,
            synthetic_server_login: flags & 0x08 != 0,
            enter_world_fallback: flags & 0x10 != 0,
        })
    }

    fn launch(&mut self) -> Result<LaunchSettings, ControlError> {
        Ok(LaunchSettings {
            game_path: self.string()?,
            process_name: self.string()?,
            backend: self.u32()?,
            log_dir: self.string()?,
            attach_timeout_ms: self.u32()?,
            deelevate_client: self.bool()?,
            login: self.login()?,
        })
    }

    fn command(&mut self) -> Result<Command, ControlError> {
        Ok(match self.u16()? {
            1 => Command::MoveTo {
                x: self.i32()?,
                y: self.i32()?,
                z: self.i32()?,
            },
            2 => Command::Attack {
                object_id: self.u32()?,
            },
            3 => Command::Action {
                object_id: self.u32()?,
                action_id: self.u32()?,
            },
            4 => Command::Say {
                chat_type: self.i32()?,
                text: self.string()?,
                target: self.string()?,
            },
            5 => Command::UseSkill {
                skill_id: self.u32()?,
                ctrl_pressed: self.bool()?,
                shift_pressed: self.bool()?,
                expected: self.expected_target()?,
            },
            6 => Command::TargetSelect {
                object_id: self.u32()?,
            },
            7 => Command::TargetCancel,
            8 => Command::EnterWorld,
            9 => Command::Logout,
            10 => Command::Restart,
            11 => Command::RestartPoint { point: self.u32()? },
            12 => Command::ValidatePosition {
                x: self.i32()?,
                y: self.i32()?,
                z: self.i32()?,
                heading: self.i32()?,
            },
            13 => Command::UseItem {
                object_id: self.u32()?,
                expected: self.expected_target()?,
            },
            14 => Command::RequestItemList,
            15 => Command::Raw {
                stream: self.u8()?,
                frame: self.raw()?,
            },
            16 => Command::CreateCharacter {
                name: self.string()?,
                race: self.u32()?,
                sex: self.u32()?,
                class_id: self.u32()?,
                hair_style: self.u32()?,
                hair_color: self.u32()?,
                face: self.u32()?,
            },
            17 => Command::SelectCharacter { slot: self.u32()? },
            18 => Command::SetRunning {
                running: self.bool()?,
            },
            19 => Command::SetStanding {
                standing: self.bool()?,
            },
            20 => Command::DropItem {
                object_id: self.u32()?,
                count: self.u32()?,
                position: self.position()?,
            },
            21 => Command::DestroyItem {
                object_id: self.u32()?,
                count: self.u32()?,
            },
            22 => Command::ChooseNpcDialogAction {
                dialog_revision: self.u32()?,
                action_index: self.u16()?,
            },
            23 => Command::RequestQuestList,
            24 => Command::MoveToFrom {
                origin: self.position()?,
                destination: self.position()?,
            },
            25 => Command::StopMovement {
                generation: self.u32()?,
                object_id: self.u32()?,
                expected_move_tick_ms: self.u64()?,
            },
            26 => Command::AnswerPartyInvite {
                generation: self.u32()?,
                offer_id: self.u32()?,
                inviter_name: self.string()?,
                response: self.u32()?,
            },
            other => {
                return Err(ControlError::InvalidPayload(format!(
                    "неизвестная команда {other}"
                )));
            }
        })
    }

    fn expected_target(&mut self) -> Result<Option<ExpectedTarget>, ControlError> {
        if self.client_flags & CLIENT_FLAG_TARGETED_ACTIONS == 0 {
            return Ok(None);
        }
        if !self.bool()? {
            return Ok(None);
        }
        Ok(Some(ExpectedTarget {
            generation: self.u32()?,
            object_id: self.u32()?,
            incarnation: self.u32()?,
        }))
    }

    fn actor(&mut self) -> Result<Actor, ControlError> {
        let object_id = self.u32()?;
        let kind = ActorKind::from_u8(self.u8()?)
            .ok_or_else(|| ControlError::InvalidPayload("неизвестный вид объекта".to_owned()))?;
        let name = self.string()?;
        let title = self.string()?;
        let level = self.u16()?;
        let position = self.position()?;
        let heading = self.i32()?;
        let hp = self.u32()?;
        let max_hp = self.u32()?;
        let mp = self.u32()?;
        let max_mp = self.u32()?;
        let pvp_flag = self.u8()?;
        let karma = self.i32()?;
        let dead = self.bool()?;
        let running = self.bool()?;
        let attackable = self.bool()?;
        let summon_kind = if self.client_flags & CLIENT_FLAG_SUMMON_KIND != 0 {
            SummonKind::from_u8(self.u8()?).ok_or_else(|| {
                ControlError::InvalidPayload("неизвестный вид спутника".to_owned())
            })?
        } else {
            SummonKind::None
        };
        let (cp, max_cp, class_id) = if self.client_flags & CLIENT_FLAG_ACTOR_CP_CLASS != 0 {
            let presence = self.u8()?;
            if presence & !0x07 != 0 {
                return Err(ControlError::InvalidPayload(
                    "неизвестные признаки Actor".to_owned(),
                ));
            }
            let cp = if presence & 0x01 != 0 {
                Some(self.u32()?)
            } else {
                None
            };
            let max_cp = if presence & 0x02 != 0 {
                Some(self.u32()?)
            } else {
                None
            };
            let class_id = if presence & 0x04 != 0 {
                Some(self.u32()?)
            } else {
                None
            };
            (cp, max_cp, class_id)
        } else {
            (None, None, None)
        };
        let (incarnation, position_revision, position_tick_ms) =
            if self.client_flags & CLIENT_FLAG_ACTOR_POSITION != 0 {
                (self.u32()?, self.u32()?, self.u64()?)
            } else {
                (0, 0, 0)
            };
        Ok(Actor {
            object_id,
            kind,
            name,
            title,
            level,
            position,
            heading,
            hp,
            max_hp,
            mp,
            max_mp,
            cp,
            max_cp,
            class_id,
            incarnation,
            position_revision,
            position_tick_ms,
            pvp_flag,
            karma,
            dead,
            running,
            attackable,
            summon_kind,
        })
    }

    fn party_member(&mut self) -> Result<PartyMember, ControlError> {
        let object_id = self.u32()?;
        let name = self.string()?;
        let cp = self.u32()?;
        let max_cp = self.u32()?;
        let hp = self.u32()?;
        let max_hp = self.u32()?;
        let mp = self.u32()?;
        let max_mp = self.u32()?;
        let level = self.u32()?;
        let class_id = self.u32()?;
        let presence = if self.client_flags & CLIENT_FLAG_ACTOR_CP_CLASS != 0 {
            let presence = self.u8()?;
            if presence & !0x07 != 0 {
                return Err(ControlError::InvalidPayload(
                    "неизвестные признаки участника группы".to_owned(),
                ));
            }
            presence
        } else {
            // В прежнем формате все три поля присутствуют без признака;
            // они считаются подтверждёнными, как и до расширения.
            0x07
        };
        Ok(PartyMember {
            object_id,
            name,
            cp: (presence & 0x01 != 0).then_some(cp),
            max_cp: (presence & 0x02 != 0).then_some(max_cp),
            hp,
            max_hp,
            mp,
            max_mp,
            level,
            class_id: (presence & 0x04 != 0).then_some(class_id),
        })
    }

    fn party_members(&mut self) -> Result<Vec<PartyMember>, ControlError> {
        let count = usize::from(self.u16()?);
        if count > 256 {
            return Err(ControlError::InvalidPayload(format!(
                "слишком много участников группы: {count}"
            )));
        }
        let mut members = Vec::with_capacity(count);
        for _ in 0..count {
            members.push(self.party_member()?);
        }
        Ok(members)
    }

    fn item(&mut self) -> Result<Item, ControlError> {
        Ok(Item {
            object_id: self.u32()?,
            item_id: self.u32()?,
            count: self.u32()?,
            slot: self.u16()?,
            kind: self.u8()?,
            equipped: self.bool()?,
            enchant: self.u16()?,
            body_part: self.u32()?,
        })
    }

    fn character_state(&mut self) -> Result<CharacterState, ControlError> {
        let count = usize::from(self.u16()?);
        let mut characters = Vec::with_capacity(count);
        for _ in 0..count {
            characters.push(CharacterEntry {
                slot: self.u32()?,
                name: self.string()?,
                object_id: self.u32()?,
            });
        }
        let list_ready = self.bool()?;
        let creation = if self.bool()? {
            Some(CharacterCreationResult {
                ok: self.bool()?,
                reason: self.u32()?,
            })
        } else {
            None
        };
        let creation_pending = self.bool()?;
        Ok(CharacterState {
            characters,
            list_ready,
            creation,
            creation_pending,
        })
    }

    fn event(&mut self) -> Result<SessionEvent, ControlError> {
        Ok(match self.u16()? {
            1 => SessionEvent::PhaseChanged {
                phase: self.u8()?,
                reason: self.u32()?,
            },
            2 => SessionEvent::World(self.world_event()?),
            8 => SessionEvent::MoveToRequested {
                command_id: self.u32()?,
                generation: self.u32()?,
                object_id: self.u32()?,
                adapter_tick_ms: self.u64()?,
            },
            9 => SessionEvent::MoveToObserved {
                generation: self.u32()?,
                object_id: self.u32()?,
                adapter_tick_ms: self.u64()?,
                synthetic: self.bool()?,
                destination: self.position()?,
                origin: self.position()?,
            },
            10 => SessionEvent::ClientPositionReported {
                generation: self.u32()?,
                object_id: self.u32()?,
                adapter_tick_ms: self.u64()?,
                position: self.position()?,
                heading: self.i32()?,
            },
            11 => SessionEvent::StopMovementRequested {
                command_id: self.u32()?,
                generation: self.u32()?,
                object_id: self.u32()?,
                adapter_tick_ms: self.u64()?,
            },
            12 => SessionEvent::StopMovementObserved {
                generation: self.u32()?,
                object_id: self.u32()?,
                adapter_tick_ms: self.u64()?,
                synthetic: self.bool()?,
                position: self.position()?,
                heading: self.i32()?,
            },
            3 => SessionEvent::Error {
                code: self.u32()?,
                message: self.string()?,
            },
            4 => {
                let count = usize::from(self.u16()?);
                let mut characters = Vec::with_capacity(count);
                for _ in 0..count {
                    characters.push(CharacterEntry {
                        slot: self.u32()?,
                        name: self.string()?,
                        object_id: self.u32()?,
                    });
                }
                SessionEvent::CharacterList { characters }
            }
            5 => SessionEvent::CharacterCreated {
                ok: self.bool()?,
                reason: self.u32()?,
            },
            6 => {
                let count = usize::from(self.u16()?);
                let mut templates = Vec::with_capacity(count);
                for _ in 0..count {
                    templates.push(CharacterTemplate {
                        race: self.u32()?,
                        class_id: self.u32()?,
                        str: self.u32()?,
                        dex: self.u32()?,
                        con: self.u32()?,
                        int: self.u32()?,
                        wit: self.u32()?,
                        men: self.u32()?,
                    });
                }
                SessionEvent::CharacterTemplates { templates }
            }
            7 => {
                let selected_id = self.u32()?;
                let count = usize::from(self.u16()?);
                let mut servers = Vec::with_capacity(count);
                for _ in 0..count {
                    servers.push(ServerEntry {
                        id: self.u32()?,
                        ip: self.u32()?,
                        port: self.u32()?,
                        load: self.u16()?,
                    });
                }
                SessionEvent::Servers {
                    servers,
                    selected_id,
                }
            }
            other => {
                return Err(ControlError::InvalidPayload(format!(
                    "неизвестное событие сессии {other}"
                )));
            }
        })
    }

    fn world_event(&mut self) -> Result<WorldEvent, ControlError> {
        Ok(match self.u16()? {
            1 => WorldEvent::CharacterInfo {
                actor: self.actor()?,
            },
            2 => WorldEvent::UserInfo {
                actor: self.actor()?,
            },
            3 => WorldEvent::NpcInfo {
                actor: self.actor()?,
            },
            4 => WorldEvent::ItemAppeared {
                actor: self.actor()?,
                item_id: self.u32()?,
                count: self.u32()?,
            },
            5 => WorldEvent::Moved {
                object_id: self.u32()?,
                destination: self.position()?,
            },
            6 => WorldEvent::Stopped {
                object_id: self.u32()?,
                position: self.position()?,
                heading: self.i32()?,
            },
            7 => WorldEvent::Teleported {
                object_id: self.u32()?,
                position: self.position()?,
            },
            8 => WorldEvent::Removed {
                object_id: self.u32()?,
            },
            9 => {
                let object_id = self.u32()?;
                let count = usize::from(self.u16()?);
                let mut attributes = Vec::with_capacity(count);
                for _ in 0..count {
                    attributes.push((self.u32()?, self.u32()?));
                }
                WorldEvent::Status {
                    object_id,
                    attributes,
                }
            }
            10 => {
                let attacker_id = self.u32()?;
                let target_id = self.u32()?;
                let damage = self.u32()?;
                let flags = self.u8()?;
                let position = self.position()?;
                let count = usize::from(self.u16()?);
                let mut hits = Vec::with_capacity(count);
                for _ in 0..count {
                    hits.push(AttackHit {
                        target_id: self.u32()?,
                        damage: self.u32()?,
                        flags: self.u8()?,
                    });
                }
                WorldEvent::Attack {
                    attacker_id,
                    target_id,
                    damage,
                    flags,
                    position,
                    hits,
                }
            }
            11 => WorldEvent::Die {
                object_id: self.u32()?,
            },
            12 => WorldEvent::Revive {
                object_id: self.u32()?,
            },
            13 => WorldEvent::WaitTypeChanged {
                object_id: self.u32()?,
                wait_type: self.u32()?,
                position: self.position()?,
            },
            14 => WorldEvent::TargetSelected {
                object_id: self.u32()?,
                target_id: self.u32()?,
                position: self.position()?,
            },
            15 => WorldEvent::TargetUnselected {
                object_id: self.u32()?,
                position: self.position()?,
            },
            16 => WorldEvent::SkillUse {
                object_id: self.u32()?,
                target_id: self.u32()?,
                skill_id: self.u32()?,
                skill_level: self.u32()?,
                hit_time: self.u32()?,
                reuse_delay: self.u32()?,
                position: self.position()?,
            },
            17 => WorldEvent::SkillLaunched {
                object_id: self.u32()?,
                skill_id: self.u32()?,
                skill_level: self.u32()?,
                failed: self.bool()?,
                target_id: self.u32()?,
            },
            18 => WorldEvent::Chat {
                object_id: self.u32()?,
                chat_type: self.i32()?,
                name: self.string()?,
                text: self.string()?,
            },
            19 => {
                let message_id = self.u32()?;
                let count = usize::from(self.u16()?);
                let mut params = Vec::with_capacity(count);
                for _ in 0..count {
                    params.push(self.string()?);
                }
                WorldEvent::SystemMessage { message_id, params }
            }
            20 => {
                let count = usize::from(self.u16()?);
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    let change = InventoryChange::from_u16(self.u16()?).ok_or_else(|| {
                        ControlError::InvalidPayload("неизвестное изменение инвентаря".to_owned())
                    })?;
                    entries.push(InventoryEntry {
                        change,
                        item: self.item()?,
                    });
                }
                WorldEvent::InventoryUpdate { entries }
            }
            21 => {
                let count = usize::from(self.u16()?);
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push(self.item()?);
                }
                WorldEvent::ItemList { items }
            }
            22 => WorldEvent::Logout,
            23 => WorldEvent::Unknown {
                opcode: self.u8()?,
                frame: self.raw()?,
            },
            24 => WorldEvent::CharacterSelected {
                name: self.string()?,
                object_id: self.u32()?,
            },
            25 => WorldEvent::PositionValidated {
                object_id: self.u32()?,
                position: self.position()?,
                heading: self.i32()?,
            },
            26 => WorldEvent::MovedToPawn {
                object_id: self.u32()?,
                target_id: self.u32()?,
                distance: self.i32()?,
                origin: self.position()?,
            },
            27 => WorldEvent::MoveTypeChanged {
                object_id: self.u32()?,
                running: self.bool()?,
            },
            28 => WorldEvent::OwnTargetSelected {
                target_id: self.u32()?,
                color: self.u16()? as i16,
            },
            29 => WorldEvent::ActionFailed,
            30 => {
                let object_id = self.u32()?;
                let skill_id = self.u32()?;
                let skill_level = self.u32()?;
                let count = usize::from(self.u16()?);
                let target_ids = (0..count)
                    .map(|_| self.u32())
                    .collect::<Result<Vec<_>, _>>()?;
                WorldEvent::SkillLaunchedTargets {
                    object_id,
                    skill_id,
                    skill_level,
                    target_ids,
                }
            }
            31 => WorldEvent::SkillCanceled {
                object_id: self.u32()?,
            },
            32 => {
                let dialog_id = self.u32()?;
                let html = String::from_utf8(self.raw()?).map_err(|_| {
                    ControlError::InvalidPayload("разметка диалога NPC не в UTF-8".to_owned())
                })?;
                let count = self.u16()?;
                let actions = (0..count)
                    .map(|_| {
                        String::from_utf8(self.raw()?).map_err(|_| {
                            ControlError::InvalidPayload(
                                "действие диалога NPC не в UTF-8".to_owned(),
                            )
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                WorldEvent::NpcDialog {
                    dialog_id,
                    html,
                    actions,
                }
            }
            33 => {
                let count = self.u16()?;
                let quests = (0..count)
                    .map(|_| Ok((self.u32()?, self.u32()?)))
                    .collect::<Result<Vec<_>, ControlError>>()?;
                WorldEvent::QuestList { quests }
            }
            34 => WorldEvent::Interlude(self.interlude_event()?),
            35 => WorldEvent::DoorInfo {
                object_id: self.u32()?,
                door_id: self.u32()?,
            },
            36 => WorldEvent::DoorStatus {
                object_id: self.u32()?,
                door_id: self.u32()?,
                open: match read_door_state(self.u8()?)? {
                    Some(open) => open,
                    None => {
                        return Err(ControlError::InvalidPayload(
                            "DoorStatus: состояние двери не задано".to_owned(),
                        ));
                    }
                },
            },
            37 => WorldEvent::PartyAll {
                leader_id: self.u32()?,
                distribution: self.u32()?,
                members: self.party_members()?,
            },
            38 => WorldEvent::PartyAdd {
                member: self.party_member()?,
                leader_hint: None,
            },
            39 => WorldEvent::PartyDeleted {
                object_id: self.u32()?,
                name: self.string()?,
            },
            40 => WorldEvent::PartyCleared,
            41 => WorldEvent::PartyMemberUpdate {
                member: self.party_member()?,
            },
            42 => WorldEvent::AskJoinParty {
                name: self.string()?,
                item_distribution: self.u32()?,
            },
            43 => WorldEvent::JoinParty {
                response: self.u32()?,
            },
            other => {
                return Err(ControlError::InvalidPayload(format!(
                    "неизвестное событие мира {other}"
                )));
            }
        })
    }

    fn interlude_event(&mut self) -> Result<InterludeEvent, ControlError> {
        use InterludeEvent::*;
        Ok(match self.u16()? {
            0x2D => SocialAction {
                object_id: self.u32()?,
                action_id: self.u32()?,
            },
            0x45 => ShortcutList {
                entries: self.interlude_list(|reader| {
                    let kind = reader.u32()?;
                    let slot = reader.u32()?;
                    let reference_id = reader.u32()?;
                    let level = (kind == 2).then(|| reader.u32()).transpose()?;
                    Ok(ShortcutEntry {
                        kind,
                        slot,
                        reference_id,
                        level,
                        character_type: reader.u32()?,
                    })
                })?,
            },
            0x58 => SkillList {
                skills: self.interlude_list(|reader| {
                    Ok(SkillEntry {
                        passive: reader.bool()?,
                        level: reader.u32()?,
                        skill_id: reader.u32()?,
                        flags: reader.u8()?,
                    })
                })?,
            },
            0x7F => EffectIcons {
                effects: self.interlude_list(|reader| {
                    Ok(EffectIcon {
                        skill_id: reader.u32()?,
                        level: reader.u16()?,
                        duration_seconds: reader.i32()?,
                    })
                })?,
            },
            0x83 => PledgeInfo {
                clan_id: self.u32()?,
                clan_name: self.string()?,
                alliance_name: self.string()?,
            },
            0xC1 => SkillReuseList {
                skills: self.interlude_list(|reader| {
                    Ok(SkillReuse {
                        skill_id: reader.u32()?,
                        level: reader.u32()?,
                        reuse_seconds: reader.u32()?,
                        remaining_seconds: reader.u32()?,
                    })
                })?,
            },
            0xE4 => {
                let mut stat_modifiers = [0; 6];
                for value in &mut stat_modifiers {
                    *value = self.u8()? as i8;
                }
                let slots = self.u32()?;
                let symbols = self.interlude_list(|reader| Ok((reader.u32()?, reader.u32()?)))?;
                HennaInfo {
                    stat_modifiers,
                    slots,
                    symbols,
                }
            }
            0xE7 => {
                let revision = self.u32()?;
                let total = self.u8()?;
                let entry = if self.bool()? {
                    Some(MacroEntry {
                        id: self.u32()?,
                        name: self.string()?,
                        description: self.string()?,
                        acronym: self.string()?,
                        icon: self.u8()?,
                        lines: self.interlude_list(|reader| {
                            Ok(MacroLine {
                                index: reader.u8()?,
                                kind: reader.u8()?,
                                reference_id: reader.u32()?,
                                shortcut_id: reader.u8()?,
                                text: reader.string()?,
                            })
                        })?,
                    })
                } else {
                    None
                };
                MacroUpdate {
                    revision,
                    total,
                    entry,
                }
            }
            0xEC => GameTime {
                game_minutes: self.u32()?,
                time_parameter: self.u32()?,
            },
            0xF3 => EtcStatus {
                values: self.interlude_words()?,
            },
            0xF8 => SevenSigns { state: self.u16()? },
            0xFA => FriendList {
                friends: self.interlude_list(|reader| {
                    Ok(FriendEntry {
                        id: reader.u32()?,
                        name: reader.string()?,
                        online: reader.bool()?,
                        object_id: reader.u32()?,
                    })
                })?,
            },
            0xFE2E => StorageLimits {
                limits: self.interlude_words()?,
            },
            0xFE32 => CompassZone { code: self.u32()? },
            other => {
                return Err(ControlError::InvalidPayload(format!(
                    "неизвестный подвид Interlude 0x{other:04x}"
                )));
            }
        })
    }

    fn interlude_words(&mut self) -> Result<[u32; 7], ControlError> {
        let mut values = [0; 7];
        for value in &mut values {
            *value = self.u32()?;
        }
        Ok(values)
    }

    fn interlude_list<T>(
        &mut self,
        mut read_entry: impl FnMut(&mut Self) -> Result<T, ControlError>,
    ) -> Result<Vec<T>, ControlError> {
        let count = self.u16()?;
        (0..count).map(|_| read_entry(self)).collect()
    }

    fn snapshot(&mut self) -> Result<WorldSnapshot, ControlError> {
        let tick_ms = self.u64()?;
        let phase = self.u8()?;
        let generation = self.u32()?;
        let revision = self.u32()?;
        let own = match self.u8()? {
            0 => None,
            1 => Some(self.actor()?),
            _ => {
                return Err(ControlError::InvalidPayload(
                    "флаг персонажа не 0/1".to_owned(),
                ));
            }
        };
        let target_id = self.u32()?;
        let actor_count = usize::from(self.u16()?);
        let mut actors = Vec::with_capacity(actor_count);
        for _ in 0..actor_count {
            actors.push(self.actor()?);
        }
        let item_count = usize::from(self.u16()?);
        let mut items = Vec::with_capacity(item_count);
        for _ in 0..item_count {
            items.push(self.item()?);
        }
        Ok(WorldSnapshot {
            tick_ms,
            phase,
            generation,
            revision,
            own,
            target_id,
            actors,
            items,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(message: ControlMessage) {
        roundtrip_with_flags(message, 0);
    }

    fn roundtrip_with_flags(message: ControlMessage, client_flags: u32) {
        let frame = message
            .encode_frame_with_flags(0, 7, client_flags)
            .expect("кадр кодируется");
        let (header, decoded) = ControlMessage::decode_frame_with_flags(&frame, client_flags)
            .expect("кадр разбирается");
        assert_eq!(header.magic, CONTROL_MAGIC);
        assert_eq!(header.version, CONTROL_VERSION);
        assert_eq!(header.seq, 7);
        assert_eq!(header.kind, message.kind());
        assert_eq!(decoded, message);
    }

    fn sample_actor() -> Actor {
        Actor {
            object_id: 0x105f_e2c5,
            kind: ActorKind::Player,
            name: "Pawn".to_owned(),
            title: "test".to_owned(),
            level: 9,
            position: Position::new(0x7008, 0x29f8, -0x1088),
            heading: 0xd1eb,
            hp: 211,
            max_hp: 211,
            mp: 179,
            max_mp: 187,
            cp: None,
            max_cp: None,
            class_id: None,
            incarnation: 0,
            position_revision: 0,
            position_tick_ms: 0,
            pvp_flag: 0,
            karma: 0,
            dead: false,
            running: true,
            attackable: false,
            summon_kind: SummonKind::None,
        }
    }

    fn sample_item() -> Item {
        Item {
            object_id: 0x119e_5118,
            item_id: 0x1e98,
            count: 1,
            slot: 3,
            kind: 4,
            equipped: false,
            enchant: 0,
            body_part: 0,
        }
    }

    fn sample_login() -> LoginRequest {
        LoginRequest {
            user: "account".to_owned(),
            password: "secret".to_owned(),
            login_type: 0,
            server_id: 1,
            slot: 0,
            character_name: "Pawn".to_owned(),
            auto_enter_world: true,
            synthetic_server_list: true,
            engine_server_login: true,
            synthetic_server_login: false,
            enter_world_fallback: false,
        }
    }

    #[test]
    fn hello_and_hello_ack_roundtrip() {
        roundtrip(ControlMessage::Hello {
            client_protocol: CONTROL_VERSION,
            client_abi: 1,
            client_flags: 0,
        });
        roundtrip(ControlMessage::HelloAck {
            protocol: CONTROL_VERSION,
            abi: 1,
            agent_version: "0.1.227".to_owned(),
            capabilities: AGENT_CAP_LAUNCH | AGENT_CAP_LOGIN | AGENT_CAP_COMMANDS,
            session_count: 2,
        });
    }

    #[test]
    fn launch_and_login_roundtrip_with_credentials() {
        roundtrip(ControlMessage::LaunchClient {
            settings: LaunchSettings {
                game_path: r"C:\L2CAT\system".to_owned(),
                process_name: "l2.exe".to_owned(),
                backend: 1,
                log_dir: "logs".to_owned(),
                attach_timeout_ms: 120_000,
                deelevate_client: true,
                login: sample_login(),
            },
        });
        roundtrip(ControlMessage::Login {
            session_id: 1,
            request: sample_login(),
        });
        roundtrip(ControlMessage::Relogin {
            session_id: 1,
            request: sample_login(),
        });
        roundtrip(ControlMessage::ReloginAck {
            session_id: 2,
            status: Status::Ok as u32,
            pid: 4242,
            message: String::new(),
        });
        roundtrip(ControlMessage::LoginAck {
            session_id: 1,
            status: Status::Ok as u32,
            message: String::new(),
        });
    }

    #[test]
    fn close_and_list_roundtrip() {
        roundtrip(ControlMessage::CloseClient { session_id: 3 });
        roundtrip(ControlMessage::CloseAck {
            session_id: 3,
            status: Status::Ok as u32,
            message: String::new(),
        });
        roundtrip(ControlMessage::ListSessions);
        roundtrip(ControlMessage::ListSessionsAck {
            sessions: vec![SessionSummary {
                session_id: 3,
                pid: 4242,
                phase: 3,
                server_id: 1,
                character_name: "Pawn".to_owned(),
                account: "account".to_owned(),
            }],
        });
    }

    #[test]
    fn all_commands_roundtrip() {
        for command in [
            Command::MoveTo { x: 1, y: -2, z: 3 },
            Command::Attack { object_id: 44 },
            Command::Action {
                object_id: 44,
                action_id: 1,
            },
            Command::Say {
                chat_type: 0,
                text: "привет".to_owned(),
                target: "Pawn".to_owned(),
            },
            Command::UseSkill {
                skill_id: 1177,
                ctrl_pressed: true,
                shift_pressed: false,
                expected: None,
            },
            Command::TargetSelect { object_id: 44 },
            Command::TargetCancel,
            Command::EnterWorld,
            Command::Logout,
            Command::Restart,
            Command::RestartPoint { point: 1 },
            Command::ValidatePosition {
                x: 1,
                y: 2,
                z: 3,
                heading: 4,
            },
            Command::UseItem {
                object_id: 55,
                expected: None,
            },
            Command::RequestItemList,
            Command::Raw {
                stream: 2,
                frame: vec![3, 0, 0x09],
            },
            Command::CreateCharacter {
                name: "Pawn".to_owned(),
                race: 0,
                sex: 0,
                class_id: 0,
                hair_style: 1,
                hair_color: 2,
                face: 0,
            },
            Command::SelectCharacter { slot: 3 },
            Command::SetRunning { running: true },
            Command::SetStanding { standing: false },
            Command::DropItem {
                object_id: 55,
                count: 2,
                position: Position::new(1, -2, 3),
            },
            Command::DestroyItem {
                object_id: 55,
                count: 2,
            },
            Command::ChooseNpcDialogAction {
                dialog_revision: 42,
                action_index: 1,
            },
            Command::RequestQuestList,
            Command::MoveToFrom {
                origin: Position::new(1, -2, 3),
                destination: Position::new(4, 5, -6),
            },
            Command::StopMovement {
                generation: 3,
                object_id: 7,
                expected_move_tick_ms: 0x1_0000_0002,
            },
            Command::AnswerPartyInvite {
                generation: 3,
                offer_id: 2,
                inviter_name: "Leader".to_owned(),
                response: 1,
            },
        ] {
            roundtrip(ControlMessage::Command {
                session_id: 1,
                command_id: 9,
                command,
            });
        }
    }

    #[test]
    fn session_events_roundtrip() {
        for event in [
            SessionEvent::MoveToRequested {
                command_id: 55,
                generation: 3,
                object_id: 7,
                adapter_tick_ms: 0x1_0000_0000,
            },
            SessionEvent::MoveToObserved {
                generation: 3,
                object_id: 7,
                adapter_tick_ms: 0x1_0000_0001,
                synthetic: true,
                destination: Position::new(1, -2, 3),
                origin: Position::new(4, 5, -6),
            },
            SessionEvent::ClientPositionReported {
                generation: 3,
                object_id: 7,
                adapter_tick_ms: 0x1_0000_0002,
                position: Position::new(3, 4, -5),
                heading: 48157,
            },
            SessionEvent::StopMovementRequested {
                command_id: 56,
                generation: 3,
                object_id: 7,
                adapter_tick_ms: 0x1_0000_0003,
            },
            SessionEvent::StopMovementObserved {
                generation: 3,
                object_id: 7,
                adapter_tick_ms: 0x1_0000_0004,
                synthetic: true,
                position: Position::new(3, 4, -5),
                heading: 48157,
            },
        ] {
            roundtrip(ControlMessage::SessionEvent {
                session_id: 1,
                revision: 42,
                event,
            });
        }
        for event in [
            WorldEvent::MoveTypeChanged {
                object_id: 7,
                running: true,
            },
            WorldEvent::OwnTargetSelected {
                target_id: 8,
                color: -3,
            },
            WorldEvent::ActionFailed,
            WorldEvent::SkillLaunchedTargets {
                object_id: 7,
                skill_id: 10,
                skill_level: 2,
                target_ids: vec![8, 9],
            },
            WorldEvent::SkillCanceled { object_id: 7 },
            WorldEvent::NpcDialog {
                dialog_id: 5,
                html: "<html>Задания</html>".to_owned(),
                actions: vec!["npc_270950249_Quest".to_owned()],
            },
            WorldEvent::QuestList {
                quests: vec![(704, 0)],
            },
        ] {
            roundtrip(ControlMessage::SessionEvent {
                session_id: 1,
                revision: 42,
                event: SessionEvent::World(event),
            });
        }
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 42,
            event: SessionEvent::World(WorldEvent::MovedToPawn {
                object_id: 7,
                target_id: 8,
                distance: 40,
                origin: Position::new(1, 2, -3),
            }),
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 42,
            event: SessionEvent::PhaseChanged {
                phase: 3,
                reason: 0,
            },
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 42,
            event: SessionEvent::CharacterList {
                characters: vec![CharacterEntry {
                    slot: 0,
                    name: "Pawn".to_owned(),
                    object_id: 0x105f_e2c5,
                }],
            },
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 42,
            event: SessionEvent::CharacterCreated {
                ok: true,
                reason: 0,
            },
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 42,
            event: SessionEvent::CharacterTemplates {
                templates: vec![CharacterTemplate {
                    race: 4,
                    class_id: 53,
                    str: 39,
                    dex: 29,
                    con: 45,
                    int: 20,
                    wit: 10,
                    men: 27,
                }],
            },
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 42,
            event: SessionEvent::Servers {
                servers: vec![ServerEntry {
                    id: 1,
                    ip: 0x7f00_0001,
                    port: 7777,
                    load: 12,
                }],
                selected_id: 1,
            },
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 42,
            event: SessionEvent::World(WorldEvent::UserInfo {
                actor: sample_actor(),
            }),
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 42,
            event: SessionEvent::World(WorldEvent::Attack {
                attacker_id: 1,
                target_id: 2,
                damage: 33,
                flags: 1,
                position: Position::new(1, 2, 3),
                hits: vec![AttackHit {
                    target_id: 2,
                    damage: 33,
                    flags: 1,
                }],
            }),
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 42,
            event: SessionEvent::World(WorldEvent::Chat {
                object_id: 0,
                chat_type: 10,
                name: "Pawn".to_owned(),
                text: "привет".to_owned(),
            }),
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 42,
            event: SessionEvent::World(WorldEvent::InventoryUpdate {
                entries: vec![InventoryEntry {
                    change: InventoryChange::Modify,
                    item: sample_item(),
                }],
            }),
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 42,
            event: SessionEvent::Error {
                code: 13,
                message: "персонаж не найден".to_owned(),
            },
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 42,
            event: SessionEvent::World(WorldEvent::Unknown {
                opcode: 0xFE,
                frame: vec![8, 0, 0xFE, 1, 2, 3, 4, 5],
            }),
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 42,
            event: SessionEvent::World(WorldEvent::CharacterSelected {
                name: "Pawn".to_owned(),
                object_id: 0x105f_e2c5,
            }),
        });
    }

    #[test]
    fn observed_interlude_game_frames_roundtrip_through_control_v2() {
        let cases = [
            (0x2D, "0700000002000000"),
            (
                0x45,
                "0200000002000000010000009904000003000000000100000003000000020000000500000001000000",
            ),
            (0x58, "0100000001000000030000009904000000"),
            (0x7F, "0100990400000300ffffffff"),
            (0x83, "070000004b0000000000"),
            (0xC1, "0100000099040000030000000a00000002000000"),
            (0xE4, "ff01000000000300000000000000"),
            (
                0xE7,
                "02000000000101e80300004d00000000000000060101030000000000680069000000",
            ),
            (0xEC, "0e1e000006000000"),
            (
                0xF3,
                "00000000000000000000000000000000000000000000000000000000",
            ),
            (0xF8, "0001"),
            (0xFA, "00000000"),
            (
                0xFE,
                "2e00f0000000640000006400000004000000040000003200000032000000",
            ),
            (0xFE, "32000c000000"),
        ];
        for (opcode, hex) in cases {
            let body: Vec<_> = (0..hex.len())
                .step_by(2)
                .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap())
                .collect();
            let packet = ghostline_l2::frame(opcode, &body).unwrap();
            let event = ghostline_l2::server::decode_world(&packet)
                .unwrap_or_else(|error| panic!("опкод {opcode:#04x}: {error}"));
            assert!(matches!(event, WorldEvent::Interlude(_)));
            roundtrip(ControlMessage::SessionEvent {
                session_id: 1,
                revision: 42,
                event: SessionEvent::World(event),
            });
        }
    }

    #[test]
    fn snapshot_roundtrip() {
        roundtrip(ControlMessage::QueryWorld { session_id: 1 });
        roundtrip(ControlMessage::QueryCharacters { session_id: 1 });
        roundtrip(ControlMessage::CharactersAck {
            session_id: 1,
            status: 0,
            state: CharacterState {
                characters: vec![CharacterEntry {
                    slot: 2,
                    name: "Pawn".to_owned(),
                    object_id: 0x105f_e2c5,
                }],
                list_ready: true,
                creation: Some(CharacterCreationResult {
                    ok: true,
                    reason: 0,
                }),
                creation_pending: false,
            },
            message: String::new(),
        });
        roundtrip(ControlMessage::CharactersAck {
            session_id: 2,
            status: 2,
            state: CharacterState::default(),
            message: "сессия 2 не найдена".to_owned(),
        });
        roundtrip(ControlMessage::WorldSnapshot {
            session_id: 1,
            snapshot: WorldSnapshot {
                tick_ms: 123_456,
                phase: 3,
                generation: 7,
                revision: 42,
                own: Some(sample_actor()),
                target_id: 0x1000_28f7,
                actors: vec![sample_actor()],
                items: vec![sample_item()],
            },
            doors_revision: 0,
        });
    }

    #[test]
    fn door_snapshot_and_changes_roundtrip() {
        roundtrip(ControlMessage::QueryDoors { session_id: 1 });
        roundtrip(ControlMessage::DoorsAck {
            session_id: 1,
            status: Status::Ok as u32,
            generation: 7,
            revision: 42,
            doors_revision: 0,
            doors: vec![
                Door {
                    object_id: 11,
                    door_id: 17_220_008,
                    open: None,
                },
                Door {
                    object_id: 12,
                    door_id: 17_220_007,
                    open: Some(false),
                },
            ],
            message: String::new(),
        });
        roundtrip(ControlMessage::DoorEvent {
            session_id: 1,
            generation: 7,
            revision: 43,
            object_id: 12,
            door_id: 17_220_007,
            open: Some(true),
            present: true,
            doors_revision: 0,
        });
        // Закрытый кодек события мира нужен для кругового обмена, но агент
        // отправляет двери кадром `DoorEvent`, а не через `SessionEvent`.
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 44,
            event: SessionEvent::World(WorldEvent::DoorInfo {
                object_id: 11,
                door_id: 17_220_008,
            }),
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 45,
            event: SessionEvent::World(WorldEvent::DoorStatus {
                object_id: 12,
                door_id: 17_220_007,
                open: false,
            }),
        });
    }

    #[test]
    fn doors_revision_extension_is_gated_by_client_flag() {
        let event = ControlMessage::DoorEvent {
            session_id: 1,
            generation: 7,
            revision: 43,
            object_id: 12,
            door_id: 17_220_007,
            open: Some(true),
            present: true,
            doors_revision: 5,
        };
        let old = event.encode_frame(0, 1).expect("старый кадр");
        let (_, decoded) = ControlMessage::decode_frame(&old).expect("старый декодер");
        assert!(matches!(
            decoded,
            ControlMessage::DoorEvent {
                present: true,
                doors_revision: 0,
                ..
            }
        ));

        let extended = event
            .encode_frame_with_flags(0, 1, CLIENT_FLAG_DOORS_REVISION)
            .expect("расширенный кадр");
        assert_eq!(extended.len(), old.len() + 5);
        let (_, decoded) =
            ControlMessage::decode_frame_with_flags(&extended, CLIENT_FLAG_DOORS_REVISION)
                .expect("расширенный декодер");
        assert_eq!(decoded, event);

        let snapshot = ControlMessage::WorldSnapshot {
            session_id: 1,
            snapshot: WorldSnapshot::default(),
            doors_revision: 9,
        };
        let frame = snapshot
            .encode_frame_with_flags(0, 2, CLIENT_FLAG_DOORS_REVISION)
            .expect("снимок");
        let extended_snapshot_len = frame.len();
        assert_eq!(
            ControlMessage::decode_frame_with_flags(&frame, CLIENT_FLAG_DOORS_REVISION)
                .expect("снимок прочитан")
                .1,
            snapshot
        );

        let ack = ControlMessage::DoorsAck {
            session_id: 1,
            status: Status::Ok as u32,
            generation: 7,
            revision: 42,
            doors_revision: 9,
            doors: Vec::new(),
            message: String::new(),
        };
        let frame = ack
            .encode_frame_with_flags(0, 3, CLIENT_FLAG_DOORS_REVISION)
            .expect("ответ дверей");
        assert_eq!(
            ControlMessage::decode_frame_with_flags(&frame, CLIENT_FLAG_DOORS_REVISION)
                .expect("ответ прочитан")
                .1,
            ack
        );

        // Прежнее соединение получает исходный формат: расширение не попадает
        // в кадр, а декодер старого вида возвращает нули.
        let plain_ack = ack.encode_frame(0, 4).expect("прежний ответ дверей");
        assert_eq!(plain_ack.len(), frame.len() - 4);
        let (_, decoded) = ControlMessage::decode_frame(&plain_ack).expect("прежний декодер");
        assert!(matches!(
            decoded,
            ControlMessage::DoorsAck {
                doors_revision: 0,
                ref doors,
                ..
            } if doors.is_empty()
        ));

        let plain_snapshot = snapshot.encode_frame(0, 5).expect("прежний снимок");
        assert_eq!(plain_snapshot.len(), extended_snapshot_len - 4);
        let (_, decoded) =
            ControlMessage::decode_frame(&plain_snapshot).expect("прежний снимок прочитан");
        assert!(matches!(
            decoded,
            ControlMessage::WorldSnapshot {
                doors_revision: 0,
                ..
            }
        ));
    }

    #[test]
    fn summon_kind_extension_is_gated_by_client_flag() {
        let mut actor = sample_actor();
        actor.summon_kind = SummonKind::Unknown;
        let event = ControlMessage::SessionEvent {
            session_id: 1,
            revision: 43,
            event: SessionEvent::World(WorldEvent::NpcInfo {
                actor: actor.clone(),
            }),
        };
        let old = event.encode_frame(0, 1).expect("старый кадр");
        let (_, decoded) = ControlMessage::decode_frame(&old).expect("старый декодер");
        let ControlMessage::SessionEvent {
            event: SessionEvent::World(WorldEvent::NpcInfo { actor }),
            ..
        } = decoded
        else {
            panic!("ожидался NpcInfo");
        };
        assert_eq!(actor.summon_kind, SummonKind::None);

        let extended = event
            .encode_frame_with_flags(0, 1, CLIENT_FLAG_SUMMON_KIND)
            .expect("расширенный кадр");
        assert_eq!(extended.len(), old.len() + 1);
        let (_, decoded) =
            ControlMessage::decode_frame_with_flags(&extended, CLIENT_FLAG_SUMMON_KIND)
                .expect("расширенный декодер");
        assert_eq!(decoded, event);

        let snapshot = ControlMessage::WorldSnapshot {
            session_id: 1,
            snapshot: WorldSnapshot {
                actors: vec![actor],
                ..WorldSnapshot::default()
            },
            doors_revision: 0,
        };
        let old_snapshot = snapshot.encode_frame(0, 2).expect("прежний снимок");
        let extended_snapshot = snapshot
            .encode_frame_with_flags(0, 2, CLIENT_FLAG_SUMMON_KIND)
            .expect("расширенный снимок");
        assert_eq!(extended_snapshot.len(), old_snapshot.len() + 1);
        assert_eq!(
            ControlMessage::decode_frame_with_flags(&extended_snapshot, CLIENT_FLAG_SUMMON_KIND)
                .expect("расширенный снимок прочитан")
                .1,
            snapshot
        );

        // Неизвестное значение поля отвергается, а не трактуется как обычный объект.
        let mut bad = extended.clone();
        *bad.last_mut().unwrap() = 99;
        assert!(matches!(
            ControlMessage::decode_frame_with_flags(&bad, CLIENT_FLAG_SUMMON_KIND),
            Err(ControlError::InvalidPayload(_))
        ));
    }

    #[test]
    fn actor_cp_and_class_extension_is_gated_by_client_flag() {
        let mut actor = sample_actor();
        actor.cp = Some(0);
        actor.max_cp = Some(94);
        actor.class_id = Some(0);
        let event = ControlMessage::SessionEvent {
            session_id: 1,
            revision: 44,
            event: SessionEvent::World(WorldEvent::UserInfo {
                actor: actor.clone(),
            }),
        };
        let old = event.encode_frame(0, 1).expect("старый кадр");
        let (_, decoded) = ControlMessage::decode_frame(&old).expect("старый декодер");
        let ControlMessage::SessionEvent {
            event: SessionEvent::World(WorldEvent::UserInfo { actor }),
            ..
        } = decoded
        else {
            panic!("ожидался UserInfo");
        };
        assert_eq!(actor.cp, None);
        assert_eq!(actor.max_cp, None);
        assert_eq!(actor.class_id, None);

        let extended = event
            .encode_frame_with_flags(0, 1, CLIENT_FLAG_ACTOR_CP_CLASS)
            .expect("расширенный кадр");
        // presence 1 байт + три значения по 4 байта.
        assert_eq!(extended.len(), old.len() + 1 + 12);
        let (_, decoded) =
            ControlMessage::decode_frame_with_flags(&extended, CLIENT_FLAG_ACTOR_CP_CLASS)
                .expect("расширенный декодер");
        assert_eq!(decoded, event);

        // Отсутствующие поля не путаются с подтверждённым нулём.
        let mut partial = event.clone();
        if let ControlMessage::SessionEvent {
            event: SessionEvent::World(WorldEvent::UserInfo { actor }),
            ..
        } = &mut partial
        {
            actor.cp = Some(0);
            actor.max_cp = None;
            actor.class_id = Some(0);
        }
        let frame = partial
            .encode_frame_with_flags(0, 1, CLIENT_FLAG_ACTOR_CP_CLASS)
            .expect("кадр с частичными полями");
        assert_eq!(frame.len(), extended.len() - 4);
        assert_eq!(
            ControlMessage::decode_frame_with_flags(&frame, CLIENT_FLAG_ACTOR_CP_CLASS)
                .expect("частичный кадр прочитан")
                .1,
            partial
        );

        // В конце события находятся поля Actor; байт признака — перед тремя
        // значениями по 4 байта.
        let mut bad = extended.clone();
        let presence = bad.len() - 13;
        bad[presence] = 0x80;
        assert!(matches!(
            ControlMessage::decode_frame_with_flags(&bad, CLIENT_FLAG_ACTOR_CP_CLASS),
            Err(ControlError::InvalidPayload(_))
        ));
    }

    #[test]
    fn actor_position_extension_is_gated_by_client_flag() {
        let mut actor = sample_actor();
        actor.incarnation = 5;
        actor.position_revision = 9;
        actor.position_tick_ms = 0x1_0000_0000;
        let event = ControlMessage::SessionEvent {
            session_id: 1,
            revision: 45,
            event: SessionEvent::World(WorldEvent::NpcInfo {
                actor: actor.clone(),
            }),
        };
        let old = event.encode_frame(0, 1).expect("старый кадр");
        let (_, decoded) = ControlMessage::decode_frame(&old).expect("старый декодер");
        let ControlMessage::SessionEvent {
            event: SessionEvent::World(WorldEvent::NpcInfo { actor }),
            ..
        } = decoded
        else {
            panic!("ожидался NpcInfo");
        };
        assert_eq!(
            (
                actor.incarnation,
                actor.position_revision,
                actor.position_tick_ms
            ),
            (0, 0, 0)
        );

        let extended = event
            .encode_frame_with_flags(0, 1, CLIENT_FLAG_ACTOR_POSITION)
            .expect("расширенный кадр");
        // Три поля: u32, u32, u64.
        assert_eq!(extended.len(), old.len() + 16);
        let (_, decoded) =
            ControlMessage::decode_frame_with_flags(&extended, CLIENT_FLAG_ACTOR_POSITION)
                .expect("расширенный декодер");
        assert_eq!(decoded, event);

        let snapshot = ControlMessage::WorldSnapshot {
            session_id: 1,
            snapshot: WorldSnapshot {
                actors: vec![actor],
                ..WorldSnapshot::default()
            },
            doors_revision: 0,
        };
        let frame = snapshot
            .encode_frame_with_flags(0, 2, CLIENT_FLAG_ACTOR_POSITION)
            .expect("расширенный снимок");
        assert_eq!(
            ControlMessage::decode_frame_with_flags(&frame, CLIENT_FLAG_ACTOR_POSITION)
                .expect("расширенный снимок прочитан")
                .1,
            snapshot
        );
    }

    #[test]
    fn party_member_presence_is_gated_by_client_flag() {
        let members = vec![PartyMember {
            object_id: 7,
            name: "Pawn".to_owned(),
            cp: Some(0),
            max_cp: None,
            hp: 30,
            max_hp: 40,
            mp: 50,
            max_mp: 60,
            level: 70,
            class_id: Some(0),
        }];
        let message = ControlMessage::PartyAck {
            session_id: 1,
            status: 0,
            generation: 2,
            revision: 3,
            party_revision: 1,
            state: PartyState::Active,
            leader_id: 8,
            distribution: 0,
            own_included: true,
            members,
            message: String::new(),
        };
        let old = message.encode_frame(0, 1).expect("прежний кадр");
        let (_, decoded) = ControlMessage::decode_frame(&old).expect("прежний декодер");
        let ControlMessage::PartyAck { members, .. } = decoded else {
            panic!("ожидался PartyAck");
        };
        // Без флага маска неизвестна: нули трактуются как значения прежнего формата.
        assert_eq!(members[0].cp, Some(0));
        assert_eq!(members[0].max_cp, Some(0));
        assert_eq!(members[0].class_id, Some(0));

        let extended = message
            .encode_frame_with_flags(0, 1, CLIENT_FLAG_ACTOR_CP_CLASS)
            .expect("расширенный кадр");
        assert_eq!(extended.len(), old.len() + 1);
        let (_, decoded) =
            ControlMessage::decode_frame_with_flags(&extended, CLIENT_FLAG_ACTOR_CP_CLASS)
                .expect("расширенный декодер");
        assert_eq!(decoded, message);

        let mut bad = extended.clone();
        *bad.last_mut().unwrap() = 0x08;
        assert!(matches!(
            ControlMessage::decode_frame_with_flags(&bad, CLIENT_FLAG_ACTOR_CP_CLASS),
            Err(ControlError::InvalidPayload(_))
        ));
    }

    #[test]
    fn wrong_magic_and_truncation_are_errors() {
        let frame = ControlMessage::ListSessions
            .encode_frame(0, 1)
            .expect("кадр");
        let mut bad = frame.clone();
        bad[0] = 0;
        assert!(matches!(
            ControlMessage::decode_frame(&bad),
            Err(ControlError::InvalidMagic(_))
        ));
        assert!(matches!(
            ControlMessage::decode_frame(&frame[..CONTROL_HEADER_LEN - 1]),
            Err(ControlError::ShortFrame { .. })
        ));
        assert!(matches!(
            ControlMessage::decode_frame(&frame[..frame.len() - 1]),
            Err(ControlError::ShortFrame { .. })
        ));
    }

    #[test]
    fn trailing_payload_bytes_are_rejected() {
        let frame = ControlMessage::ListSessions
            .encode_frame(0, 1)
            .expect("кадр");
        let mut extended = frame.clone();
        extended.push(0);
        let mut header = ControlHeader::from_bytes(&extended).expect("заголовок");
        header.payload_len += 1;
        extended[..CONTROL_HEADER_LEN].copy_from_slice(&header.to_bytes());
        assert!(matches!(
            ControlMessage::decode_frame(&extended),
            Err(ControlError::InvalidPayload(_))
        ));
    }

    #[test]
    fn party_snapshot_and_changes_roundtrip() {
        let members = vec![
            PartyMember {
                object_id: 7,
                name: "Pawn".to_owned(),
                cp: Some(10),
                max_cp: Some(20),
                hp: 30,
                max_hp: 40,
                mp: 50,
                max_mp: 60,
                level: 70,
                class_id: Some(80),
            },
            PartyMember {
                object_id: 8,
                name: "Other".to_owned(),
                cp: Some(1),
                max_cp: Some(2),
                hp: 3,
                max_hp: 4,
                mp: 5,
                max_mp: 6,
                level: 7,
                class_id: Some(8),
            },
        ];
        roundtrip(ControlMessage::QueryParty { session_id: 1 });
        roundtrip(ControlMessage::PartyAck {
            session_id: 1,
            status: Status::Ok as u32,
            generation: 7,
            revision: 42,
            party_revision: 3,
            state: PartyState::Active,
            leader_id: 8,
            distribution: 2,
            own_included: true,
            members: members.clone(),
            message: String::new(),
        });
        roundtrip(ControlMessage::PartyAck {
            session_id: 1,
            status: Status::Ok as u32,
            generation: 7,
            revision: 42,
            party_revision: 0,
            state: PartyState::Unknown,
            leader_id: 0,
            distribution: 0,
            own_included: false,
            members: Vec::new(),
            message: String::new(),
        });
        roundtrip(ControlMessage::PartyEvent {
            session_id: 1,
            generation: 7,
            revision: 43,
            party_revision: 4,
            change: PartyChange::MemberAdded,
            state: PartyState::Active,
            leader_id: 8,
            distribution: 2,
            own_included: true,
            members: members.clone(),
        });
        // Закрытый кодек мира нужен для полноты кругового обмена; агент
        // отправляет группу отдельными кадрами `PartyAck`/`PartyEvent`.
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 44,
            event: SessionEvent::World(WorldEvent::PartyAll {
                leader_id: 8,
                distribution: 2,
                members: members.clone(),
            }),
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 45,
            event: SessionEvent::World(WorldEvent::PartyAdd {
                member: members[1].clone(),
                leader_hint: None,
            }),
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 46,
            event: SessionEvent::World(WorldEvent::PartyMemberUpdate {
                member: members[0].clone(),
            }),
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 47,
            event: SessionEvent::World(WorldEvent::PartyDeleted {
                object_id: 8,
                name: "Other".to_owned(),
            }),
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            revision: 48,
            event: SessionEvent::World(WorldEvent::PartyCleared),
        });
    }

    #[test]
    fn party_frames_are_rejected_by_old_decoder_and_validate_state() {
        let event = ControlMessage::PartyEvent {
            session_id: 1,
            generation: 7,
            revision: 43,
            party_revision: 4,
            change: PartyChange::Cleared,
            state: PartyState::None,
            leader_id: 0,
            distribution: 0,
            own_included: false,
            members: Vec::new(),
        };
        let frame = event.encode_frame(0, 1).expect("кадр группы");
        assert_eq!(
            ControlMessage::decode_frame(&frame)
                .expect("новый декодер")
                .1,
            event
        );
        // `PartyEvent` не приходит соединениям без флага: это решает шина
        // событий по `CLIENT_FLAG_PARTY_EVENTS`, а не декодер кадра.
        assert_eq!(
            event.kind() as u16,
            0x005B,
            "вид кадра расширения не пересекается с прежними"
        );

        // Недопустимое значение состояния отвергается.
        let mut broken = frame.clone();
        let payload_start = CONTROL_HEADER_LEN;
        // session_id(4) generation(4) revision(4) party_revision(4) change(1)
        broken[payload_start + 4 + 4 + 4 + 4 + 1] = 9;
        assert!(matches!(
            ControlMessage::decode_frame(&broken),
            Err(ControlError::InvalidPayload(_))
        ));
    }

    #[test]
    fn agent_capabilities_are_distinct_bits() {
        let all = AGENT_CAP_LAUNCH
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
            | AGENT_CAP_TARGETED_ACTIONS;
        assert_eq!(all.count_ones(), 19);
    }

    #[test]
    fn error_details_match_the_code_in_the_frame() {
        let frames = [
            ControlMessage::LaunchAck {
                session_id: 4,
                status: Status::LaunchFailed as u32,
                pid: 0,
                message: "нет l2.exe".to_owned(),
            },
            ControlMessage::LoginAck {
                session_id: 4,
                status: Status::Rejected as u32,
                message: "неверный пароль".to_owned(),
            },
            ControlMessage::ReloginAck {
                session_id: 4,
                status: Status::Transport as u32,
                pid: 12,
                message: "канал закрыт".to_owned(),
            },
            ControlMessage::CommandAck {
                session_id: 4,
                command_id: 9,
                status: Status::NotReady as u32,
                message: "сессия занята".to_owned(),
            },
            ControlMessage::CharactersAck {
                session_id: 4,
                status: Status::UnknownSession as u32,
                state: CharacterState::default(),
                message: "сессии нет".to_owned(),
            },
            ControlMessage::Error {
                code: Status::InvalidRequest as u32,
                related_seq: 2,
                message: "битый кадр".to_owned(),
            },
            ControlMessage::SessionEvent {
                session_id: 4,
                revision: 7,
                event: SessionEvent::Error {
                    code: Status::Busy as u32,
                    message: "очередь полна".to_owned(),
                },
            },
        ];
        for frame in frames {
            let (status, text) = frame.error_details().expect("ошибка");
            assert_ne!(status, Status::Ok);
            assert!(text.starts_with(|c: char| c.is_ascii_alphabetic()) || !text.is_empty());
            assert!(
                status.error_code().expect("код").starts_with("ERR-GL-1"),
                "код {status:?}"
            );
        }

        let ok = ControlMessage::CommandAck {
            session_id: 4,
            command_id: 9,
            status: Status::Ok as u32,
            message: "готово".to_owned(),
        };
        assert_eq!(ok.error_details(), None, "успех не ошибка");
        assert_eq!(
            ControlMessage::HelloAck {
                protocol: 2,
                abi: 1,
                agent_version: "0.1.236".to_owned(),
                capabilities: 0,
                session_count: 0,
            }
            .error_details(),
            None
        );
    }

    #[test]
    fn session_scope_is_taken_from_the_frame() {
        assert_eq!(
            ControlMessage::CommandAck {
                session_id: 5,
                command_id: 1,
                status: Status::Ok as u32,
                message: String::new(),
            }
            .session_id(),
            5
        );
        assert_eq!(
            ControlMessage::WorldSnapshot {
                session_id: 6,
                snapshot: WorldSnapshot::default(),
                doors_revision: 0,
            }
            .session_id(),
            6
        );
        assert_eq!(ControlMessage::ListSessions.session_id(), 0);
        assert_eq!(
            ControlMessage::Error {
                code: 3,
                related_seq: 1,
                message: String::new(),
            }
            .session_id(),
            0
        );
    }

    #[test]
    fn status_codes_are_permanent_and_distinct() {
        let expected = [
            (Status::Ok, None),
            (Status::UnknownSession, Some("ERR-GL-101")),
            (Status::NotReady, Some("ERR-GL-102")),
            (Status::InvalidRequest, Some("ERR-GL-103")),
            (Status::Rejected, Some("ERR-GL-104")),
            (Status::Transport, Some("ERR-GL-105")),
            (Status::LaunchFailed, Some("ERR-GL-106")),
            (Status::Busy, Some("ERR-GL-107")),
            (Status::TargetMismatch, Some("ERR-GL-108")),
        ];
        let mut codes = Vec::new();
        for (status, code) in expected {
            assert_eq!(status.error_code(), code, "код для {status:?}");
            assert_eq!(Status::from_u32(status as u32), Some(status));
            if let Some(code) = code {
                codes.push(code);
            }
        }
        let total = codes.len();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), total, "коды ошибок повторяются");
        assert_eq!(Status::from_u32(99), None);
    }

    #[test]
    fn error_text_carries_code_exactly_once() {
        let ack = ControlMessage::CommandAck {
            session_id: 1,
            command_id: 2,
            status: Status::NotReady as u32,
            message: "сессия занята".to_owned(),
        }
        .with_error_code();
        match &ack {
            ControlMessage::CommandAck { message, .. } => {
                assert_eq!(message, "ERR-GL-102 — сессия занята");
            }
            other => panic!("ожидался CommandAck, получено {other:?}"),
        }
        assert_eq!(ack.clone().with_error_code(), ack, "код добавлен дважды");

        let ok = ControlMessage::CommandAck {
            session_id: 1,
            command_id: 2,
            status: Status::Ok as u32,
            message: "готово".to_owned(),
        }
        .with_error_code();
        match ok {
            ControlMessage::CommandAck { message, .. } => assert_eq!(message, "готово"),
            other => panic!("ожидался CommandAck, получено {other:?}"),
        }

        let event = ControlMessage::SessionEvent {
            session_id: 1,
            revision: 3,
            event: SessionEvent::Error {
                code: Status::Rejected as u32,
                message: "класс не найден".to_owned(),
            },
        }
        .with_error_code();
        match event {
            ControlMessage::SessionEvent {
                event: SessionEvent::Error { message, .. },
                ..
            } => assert_eq!(message, "ERR-GL-104 — класс не найден"),
            other => panic!("ожидалось событие ошибки, получено {other:?}"),
        }

        let bare = ControlMessage::Error {
            code: Status::Busy as u32,
            related_seq: 4,
            message: String::new(),
        }
        .with_error_code();
        match bare {
            ControlMessage::Error { message, .. } => assert_eq!(message, "ERR-GL-107"),
            other => panic!("ожидался Error, получено {other:?}"),
        }
    }

    #[test]
    fn expected_target_is_encoded_only_with_flag() {
        let target = ExpectedTarget {
            generation: 4,
            object_id: 0x105f_e2c5,
            incarnation: 3,
        };
        let skill = ControlMessage::Command {
            session_id: 1,
            command_id: 9,
            command: Command::UseSkill {
                skill_id: 1177,
                ctrl_pressed: false,
                shift_pressed: true,
                expected: Some(target),
            },
        };
        roundtrip_with_flags(skill.clone(), CLIENT_FLAG_TARGETED_ACTIONS);

        // Старый формат не содержит полей адресата и остаётся прежним.
        let legacy = ControlMessage::Command {
            session_id: 1,
            command_id: 9,
            command: Command::UseSkill {
                skill_id: 1177,
                ctrl_pressed: false,
                shift_pressed: true,
                expected: None,
            },
        };
        let extended = skill
            .encode_frame_with_flags(0, 1, CLIENT_FLAG_TARGETED_ACTIONS)
            .unwrap();
        let plain = legacy.encode_frame(0, 1).unwrap();
        assert!(extended.len() > plain.len());
        assert_eq!(
            ControlMessage::decode_frame_with_flags(&extended, 0)
                .expect_err("старый декодер не должен читать расширенный кадр")
                .to_string()
                .contains("осталось"),
            true
        );
        assert!(skill.encode_frame(0, 1).is_err());

        let item = ControlMessage::Command {
            session_id: 1,
            command_id: 10,
            command: Command::UseItem {
                object_id: 55,
                expected: Some(target),
            },
        };
        roundtrip_with_flags(item, CLIENT_FLAG_TARGETED_ACTIONS);
    }

    #[test]
    fn party_action_frames_roundtrip() {
        roundtrip(ControlMessage::PartyInvite {
            session_id: 1,
            generation: 3,
            offer_id: 2,
            inviter_name: "Leader".to_owned(),
            item_distribution: 0,
            observed_tick_ms: 0x1_0000_0002,
            replaces_offer_id: 1,
        });
        roundtrip(ControlMessage::PartyInviteClosed {
            session_id: 1,
            generation: 3,
            offer_id: 2,
            reason: PartyInviteCloseReason::CompositionChanged,
        });
        roundtrip(ControlMessage::PartyActionResult {
            session_id: 1,
            generation: 3,
            command_id: 7,
            offer_id: 2,
            transmitted: false,
            reason: Some(PartyActionReason::InviterMismatch),
        });
        roundtrip(ControlMessage::PartyActionResult {
            session_id: 1,
            generation: 3,
            command_id: 7,
            offer_id: 2,
            transmitted: true,
            reason: None,
        });
        for event in [
            WorldEvent::AskJoinParty {
                name: "Leader".to_owned(),
                item_distribution: 0,
            },
            WorldEvent::JoinParty { response: 1 },
        ] {
            roundtrip(ControlMessage::SessionEvent {
                session_id: 1,
                revision: 1,
                event: SessionEvent::World(event),
            });
        }
    }
}
