//! Управляющий протокол `ghostline-agent` (`magic = 0x2502`).
//!
//! Внешнее приложение (например, `eidolon`) не работает с пакетами L2
//! напрямую: оно описывает **намерение** (`LaunchClient`, `Login`, `Command`)
//! и получает **факты** (`SessionEvent`, `WorldSnapshot`). Агент сам запускает
//! клиент, входит персонажем, ведёт модель мира и переводит команды в кадры.
//!
//! Формат повторяет дисциплину v1: фиксированный заголовок Little-Endian,
//! `u16` длина полезной нагрузки, стабильные номера видов. Строки — UTF-8 с
//! `u16` длиной. Пароль передаётся только по локальному каналу и никогда не
//! пишется в журнал.

use ghostline_l2::{
    Actor, ActorKind, AttackHit, InventoryChange, InventoryEntry, Item, Position, WorldEvent,
};
use std::fmt;

pub const CONTROL_MAGIC: u16 = 0x2502;
pub const CONTROL_VERSION: u16 = 1;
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
    },
    RequestItemList,
    /// Произвольный кадр L2 как запасной путь для нестандартных действий.
    Raw {
        stream: u8,
        frame: Vec<u8>,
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
    /// Ошибка взаимодействия, привязанная к сессии.
    Error {
        code: u32,
        message: String,
    },
}

/// Краткое состояние одной сессии в списке.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    pub session_id: u32,
    pub pid: u32,
    pub phase: u8,
    pub character_name: String,
    pub account: String,
}

/// Полный снимок мира персонажа.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WorldSnapshot {
    pub tick_ms: u64,
    pub phase: u8,
    pub generation: u32,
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
        }
    }

    /// Кодирует сообщение целиком: заголовок и полезная нагрузка.
    pub fn encode_frame(&self, flags: u16, seq: u32) -> Result<Vec<u8>, ControlError> {
        let payload = self.encode_payload()?;
        let header = ControlHeader::new(self.kind(), flags, seq, payload.len())?;
        let mut frame = Vec::with_capacity(CONTROL_HEADER_LEN + payload.len());
        frame.extend_from_slice(&header.to_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    fn encode_payload(&self) -> Result<Vec<u8>, ControlError> {
        let mut writer = Writer::default();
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
            Self::SessionEvent { session_id, event } => {
                writer.u32(*session_id);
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
                    writer.string(&session.character_name)?;
                    writer.string(&session.account)?;
                }
            }
            Self::QueryWorld { session_id } => writer.u32(*session_id),
            Self::WorldSnapshot {
                session_id,
                snapshot,
            } => {
                writer.u32(*session_id);
                writer.snapshot(snapshot)?;
            }
        }
        Ok(writer.bytes)
    }

    /// Декодирует кадр целиком и сверяет заявленную длину с фактической.
    pub fn decode_frame(bytes: &[u8]) -> Result<(ControlHeader, Self), ControlError> {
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
        let mut reader = Reader::new(payload);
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
                        character_name: reader.string()?,
                        account: reader.string()?,
                    });
                }
                Self::ListSessionsAck { sessions }
            }
            ControlKind::QueryWorld => Self::QueryWorld {
                session_id: reader.u32()?,
            },
            ControlKind::WorldSnapshot => Self::WorldSnapshot {
                session_id: reader.u32()?,
                snapshot: reader.snapshot()?,
            },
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

#[derive(Default)]
struct Writer {
    bytes: Vec<u8>,
}

impl Writer {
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
            } => {
                self.u16(5);
                self.u32(*skill_id);
                self.bool(*ctrl_pressed);
                self.bool(*shift_pressed);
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
            Command::UseItem { object_id } => {
                self.u16(13);
                self.u32(*object_id);
            }
            Command::RequestItemList => self.u16(14),
            Command::Raw { stream, frame } => {
                self.u16(15);
                self.u8(*stream);
                self.raw(frame)?;
            }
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
                position,
            } => {
                self.u16(5);
                self.u32(*object_id);
                self.position(*position);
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
        }
        Ok(())
    }

    fn snapshot(&mut self, snapshot: &WorldSnapshot) -> Result<(), ControlError> {
        self.u64(snapshot.tick_ms);
        self.u8(snapshot.phase);
        self.u32(snapshot.generation);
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
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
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
            },
            14 => Command::RequestItemList,
            15 => Command::Raw {
                stream: self.u8()?,
                frame: self.raw()?,
            },
            other => {
                return Err(ControlError::InvalidPayload(format!(
                    "неизвестная команда {other}"
                )));
            }
        })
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
            pvp_flag,
            karma,
            dead,
            running,
            attackable,
        })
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

    fn event(&mut self) -> Result<SessionEvent, ControlError> {
        Ok(match self.u16()? {
            1 => SessionEvent::PhaseChanged {
                phase: self.u8()?,
                reason: self.u32()?,
            },
            2 => SessionEvent::World(self.world_event()?),
            3 => SessionEvent::Error {
                code: self.u32()?,
                message: self.string()?,
            },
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
                position: self.position()?,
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
            other => {
                return Err(ControlError::InvalidPayload(format!(
                    "неизвестное событие мира {other}"
                )));
            }
        })
    }

    fn snapshot(&mut self) -> Result<WorldSnapshot, ControlError> {
        let tick_ms = self.u64()?;
        let phase = self.u8()?;
        let generation = self.u32()?;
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
        let frame = message.encode_frame(0, 7).expect("кадр кодируется");
        let (header, decoded) = ControlMessage::decode_frame(&frame).expect("кадр разбирается");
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
            pvp_flag: 0,
            karma: 0,
            dead: false,
            running: true,
            attackable: false,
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
            Command::UseItem { object_id: 55 },
            Command::RequestItemList,
            Command::Raw {
                stream: 2,
                frame: vec![3, 0, 0x09],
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
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            event: SessionEvent::PhaseChanged {
                phase: 3,
                reason: 0,
            },
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            event: SessionEvent::World(WorldEvent::UserInfo {
                actor: sample_actor(),
            }),
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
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
            event: SessionEvent::World(WorldEvent::Chat {
                object_id: 0,
                chat_type: 10,
                name: "Pawn".to_owned(),
                text: "привет".to_owned(),
            }),
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            event: SessionEvent::World(WorldEvent::InventoryUpdate {
                entries: vec![InventoryEntry {
                    change: InventoryChange::Modify,
                    item: sample_item(),
                }],
            }),
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            event: SessionEvent::Error {
                code: 13,
                message: "персонаж не найден".to_owned(),
            },
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            event: SessionEvent::World(WorldEvent::Unknown {
                opcode: 0xFE,
                frame: vec![8, 0, 0xFE, 1, 2, 3, 4, 5],
            }),
        });
        roundtrip(ControlMessage::SessionEvent {
            session_id: 1,
            event: SessionEvent::World(WorldEvent::CharacterSelected {
                name: "Pawn".to_owned(),
                object_id: 0x105f_e2c5,
            }),
        });
    }

    #[test]
    fn snapshot_roundtrip() {
        roundtrip(ControlMessage::QueryWorld { session_id: 1 });
        roundtrip(ControlMessage::WorldSnapshot {
            session_id: 1,
            snapshot: WorldSnapshot {
                tick_ms: 123_456,
                phase: 3,
                generation: 7,
                own: Some(sample_actor()),
                target_id: 0x1000_28f7,
                actors: vec![sample_actor()],
                items: vec![sample_item()],
            },
        });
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
    fn agent_capabilities_are_distinct_bits() {
        let all = AGENT_CAP_LAUNCH
            | AGENT_CAP_LOGIN
            | AGENT_CAP_COMMANDS
            | AGENT_CAP_WORLD_EVENTS
            | AGENT_CAP_SNAPSHOT
            | AGENT_CAP_RELOGIN;
        assert_eq!(all.count_ones(), 6);
    }
}
