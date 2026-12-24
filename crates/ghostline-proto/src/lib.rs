//! Zero-dependency binary codec for the `ghostline` v1 IPC contract (`magic = 0x2501`).

/// Инструменты криптоанализа игрового протокола L2 (общие для адаптера и лаунчера).
pub mod control;
pub mod l2crypt;

use std::fmt;

pub const MAGIC: u16 = 0x2501;
pub const PROTOCOL_VERSION: u16 = 1;
pub const ABI_VERSION: u16 = 1;

pub const HEADER_LEN: usize = 16;
pub const MAX_FRAME_LEN: usize = 65_536;
pub const MAX_PAYLOAD_LEN: usize = MAX_FRAME_LEN - HEADER_LEN;

pub const FLAG_ACK_REQUIRED: u16 = 0x0001;
pub const FLAG_TRUNCATED: u16 = 0x0002;

pub const CAP_WINDOW_EVENTS: u32 = 0x0001;
pub const CAP_VISIBLE_MARKER: u32 = 0x0002;
pub const CAP_PACKET_IN: u32 = 0x0004;
pub const CAP_PACKET_OUT: u32 = 0x0008;
pub const CAP_SEND_PACKET: u32 = 0x0010;

pub const PKT_DECRYPTED: u8 = 0x01;
pub const PKT_SYNTHETIC: u8 = 0x02;
/// Кадр снят с **авторизационного** сокета (`CAuthSocket`), а не с игрового.
///
/// Оба соединения публикуют в один `RING_IN`, но это разные потоки кадров:
/// потребитель не должен применять игровые опкоды к login/char-select пакетам.
/// Битый флаг переводит кадр в [`StreamKind::Login`].
pub const PKT_AUTH_STREAM: u8 = 0x04;

/// Код режима бэкенда `none` для `GhostlineSetBackend(mode: u32)` (`03` §3.3).
pub const BACKEND_MODE_NONE: u32 = 0;
/// Код режима бэкенда `engine_packet` (Вариант A).
pub const BACKEND_MODE_ENGINE_PACKET: u32 = 1;

/// Строковое имя режима бэкенда в его код для `ghostline-ctl attach --backend <name>`.
///
/// Неизвестное имя — `None`: опечатка не должна включать вмешательство в клиент
/// (безопасный отказ, ср. `GHOSTLINE_BACKEND` в адаптере).
pub fn backend_mode_code(name: &str) -> Option<u32> {
    match name.trim() {
        "none" => Some(BACKEND_MODE_NONE),
        "engine_packet" => Some(BACKEND_MODE_ENGINE_PACKET),
        _ => None,
    }
}

/// Имя режима бэкенда по его коду для `ghostline-ctl attach --backend <name>`.
///
/// Обратное преобразование к [`backend_mode_code`]. Неизвестный код — `None`,
/// чтобы агент не передавал CLI число вместо документированного имени.
pub fn backend_mode_name(code: u32) -> Option<&'static str> {
    match code {
        BACKEND_MODE_NONE => Some("none"),
        BACKEND_MODE_ENGINE_PACKET => Some("engine_packet"),
        _ => None,
    }
}

pub fn pipe_name_for_pid(pid: u32) -> String {
    format!(r"\\.\pipe\ghostline-{pid}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum FrameKind {
    Hello = 0x0001,
    HelloAck = 0x0002,
    Ping = 0x0003,
    Pong = 0x0004,
    Error = 0x000F,

    SetMarker = 0x0010,
    SetMarkerAck = 0x0011,
    Snapshot = 0x0012,
    SnapshotAck = 0x0013,

    WindowEvent = 0x0020,
    SessionState = 0x0021,

    PacketIn = 0x0030,
    PacketOut = 0x0031,
    SendPacket = 0x0032,
    SendPacketAck = 0x0033,
    ServerLogin = 0x0034,
    ServerLoginAck = 0x0035,
    AuthLogin = 0x0036,
    AuthLoginAck = 0x0037,

    Stop = 0x0040,
    StopAck = 0x0041,
}

impl FrameKind {
    pub fn from_u16(raw: u16) -> Result<Self, ProtoError> {
        match raw {
            0x0001 => Ok(Self::Hello),
            0x0002 => Ok(Self::HelloAck),
            0x0003 => Ok(Self::Ping),
            0x0004 => Ok(Self::Pong),
            0x000F => Ok(Self::Error),
            0x0010 => Ok(Self::SetMarker),
            0x0011 => Ok(Self::SetMarkerAck),
            0x0012 => Ok(Self::Snapshot),
            0x0013 => Ok(Self::SnapshotAck),
            0x0020 => Ok(Self::WindowEvent),
            0x0021 => Ok(Self::SessionState),
            0x0030 => Ok(Self::PacketIn),
            0x0031 => Ok(Self::PacketOut),
            0x0032 => Ok(Self::SendPacket),
            0x0033 => Ok(Self::SendPacketAck),
            0x0034 => Ok(Self::ServerLogin),
            0x0035 => Ok(Self::ServerLoginAck),
            0x0036 => Ok(Self::AuthLogin),
            0x0037 => Ok(Self::AuthLoginAck),
            0x0040 => Ok(Self::Stop),
            0x0041 => Ok(Self::StopAck),
            other => Err(ProtoError::UnsupportedKind(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ErrorCode {
    InvalidMagicOrVersion = 1,
    FrameTooLarge = 2,
    ShortFrame = 3,
    UnsupportedKind = 4,
    InvalidPayload = 5,
    CapabilityNotSupported = 10,
    SessionNotReady = 11,
    SendQueueFull = 12,
    AccessDenied = 20,
    ArchMismatch = 21,
    ConflictingModule = 22,
    WindowNotFound = 23,
    Timeout = 24,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidMagicOrVersion => "ERR-GL-001",
            Self::FrameTooLarge => "ERR-GL-002",
            Self::ShortFrame => "ERR-GL-003",
            Self::UnsupportedKind => "ERR-GL-004",
            Self::InvalidPayload => "ERR-GL-005",
            Self::CapabilityNotSupported => "ERR-GL-010",
            Self::SessionNotReady => "ERR-GL-011",
            Self::SendQueueFull => "ERR-GL-012",
            Self::AccessDenied => "ERR-GL-020",
            Self::ArchMismatch => "ERR-GL-021",
            Self::ConflictingModule => "ERR-GL-022",
            Self::WindowNotFound => "ERR-GL-023",
            Self::Timeout => "ERR-GL-024",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    InvalidMagic(u16),
    UnsupportedVersion(u16),
    FrameTooLarge(usize),
    ShortFrame { expected: usize, actual: usize },
    UnsupportedKind(u16),
    InvalidPayload(&'static str),
}

impl ProtoError {
    pub const fn error_code(&self) -> ErrorCode {
        match self {
            Self::InvalidMagic(_) | Self::UnsupportedVersion(_) => ErrorCode::InvalidMagicOrVersion,
            Self::FrameTooLarge(_) => ErrorCode::FrameTooLarge,
            Self::ShortFrame { .. } => ErrorCode::ShortFrame,
            Self::UnsupportedKind(_) => ErrorCode::UnsupportedKind,
            Self::InvalidPayload(_) => ErrorCode::InvalidPayload,
        }
    }
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => {
                write!(f, "{} invalid magic: 0x{m:04x}", self.error_code().as_str())
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "{} unsupported version: {v}", self.error_code().as_str())
            }
            Self::FrameTooLarge(n) => write!(
                f,
                "{} frame too large: {n} bytes",
                self.error_code().as_str()
            ),
            Self::ShortFrame { expected, actual } => {
                write!(
                    f,
                    "{} short frame: expected {expected}, got {actual}",
                    self.error_code().as_str()
                )
            }
            Self::UnsupportedKind(k) => write!(
                f,
                "{} unsupported kind: 0x{k:04x}",
                self.error_code().as_str()
            ),
            Self::InvalidPayload(msg) => {
                write!(f, "{} invalid payload: {msg}", self.error_code().as_str())
            }
        }
    }
}

impl std::error::Error for ProtoError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub magic: u16,
    pub version: u16,
    pub kind: FrameKind,
    pub flags: u16,
    pub seq: u32,
    pub payload_len: u32,
}

impl FrameHeader {
    pub fn new(
        kind: FrameKind,
        flags: u16,
        seq: u32,
        payload_len: usize,
    ) -> Result<Self, ProtoError> {
        if payload_len > MAX_PAYLOAD_LEN {
            // `HEADER_LEN + payload_len` не должно переполнять `usize` на 32-битной
            // цели (шаг 6.4 плана 12).
            return Err(ProtoError::FrameTooLarge(
                HEADER_LEN.saturating_add(payload_len),
            ));
        }
        Ok(Self {
            magic: MAGIC,
            version: PROTOCOL_VERSION,
            kind,
            flags,
            seq,
            payload_len: payload_len as u32,
        })
    }

    pub fn to_bytes(self) -> [u8; HEADER_LEN] {
        let mut buf = [0_u8; HEADER_LEN];
        buf[0..2].copy_from_slice(&self.magic.to_le_bytes());
        buf[2..4].copy_from_slice(&self.version.to_le_bytes());
        buf[4..6].copy_from_slice(&(self.kind as u16).to_le_bytes());
        buf[6..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..12].copy_from_slice(&self.seq.to_le_bytes());
        buf[12..16].copy_from_slice(&self.payload_len.to_le_bytes());
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() < HEADER_LEN {
            return Err(ProtoError::ShortFrame {
                expected: HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let magic = u16::from_le_bytes([bytes[0], bytes[1]]);
        if magic != MAGIC {
            return Err(ProtoError::InvalidMagic(magic));
        }
        let version = u16::from_le_bytes([bytes[2], bytes[3]]);
        if version != PROTOCOL_VERSION {
            return Err(ProtoError::UnsupportedVersion(version));
        }
        let kind = FrameKind::from_u16(u16::from_le_bytes([bytes[4], bytes[5]]))?;
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        let seq = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let payload_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if (payload_len as usize) > MAX_PAYLOAD_LEN {
            return Err(ProtoError::FrameTooLarge(HEADER_LEN + payload_len as usize));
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamKind {
    Unknown = 0,
    Login = 1,
    Game = 2,
}

impl StreamKind {
    pub fn from_u8(raw: u8) -> Result<Self, ProtoError> {
        match raw {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Login),
            2 => Ok(Self::Game),
            _ => Err(ProtoError::InvalidPayload("unknown stream kind")),
        }
    }
}

/// Опкод пакета L2 из кадра (`u16 length` + тело).
///
/// `None`, если кадр короче трёх байт или заявленная длина не совпадает с
/// фактической: битому полю длины нельзя доверять, и опкод из такого кадра не
/// извлекается. Правило общее для адаптера (определение стадии) и probe
/// (маскирование), чтобы оба опирались на одно определение.
pub fn packet_opcode(raw: &[u8]) -> Option<u8> {
    if raw.len() < 3 {
        return None;
    }
    let claimed = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    if claimed != raw.len() {
        return None;
    }
    Some(raw[2])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionPhase {
    Disconnected = 0,
    Login = 1,
    CharSelect = 2,
    InGame = 3,
    Closing = 4,
}

impl SessionPhase {
    pub fn from_u8(raw: u8) -> Result<Self, ProtoError> {
        match raw {
            0 => Ok(Self::Disconnected),
            1 => Ok(Self::Login),
            2 => Ok(Self::CharSelect),
            3 => Ok(Self::InGame),
            4 => Ok(Self::Closing),
            _ => Err(ProtoError::InvalidPayload("unknown session phase")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Hello {
        client_protocol: u16,
        client_abi: u16,
        client_flags: u32,
        client_pid: u32,
    },
    HelloAck {
        protocol: u16,
        abi: u16,
        capabilities: u32,
        host_pid: u32,
        generation: u32,
        session_id: u32,
        hwnd: u64,
    },
    Ping {
        client_tick_ms: u64,
    },
    Pong {
        client_tick_ms: u64,
        bridge_tick_ms: u64,
    },
    Error {
        error_code: u32,
        related_seq: u32,
        message: String,
    },
    SetMarker {
        marker: u32,
    },
    SetMarkerAck {
        marker: u32,
        applied: u32,
    },
    Snapshot,
    SnapshotAck {
        marker: u32,
        minimized: u32,
        focused: u32,
        generation: u32,
        session_id: u32,
    },
    WindowEvent {
        tick_ms: u64,
        minimized: bool,
        focused: bool,
    },
    SessionState {
        tick_ms: u64,
        state: SessionPhase,
        reason_code: u32,
    },
    PacketIn {
        tick_ms: u64,
        stream: StreamKind,
        pkt_flags: u8,
        raw: Vec<u8>,
    },
    PacketOut {
        tick_ms: u64,
        stream: StreamKind,
        pkt_flags: u8,
        raw: Vec<u8>,
    },
    SendPacket {
        stream: StreamKind,
        pkt_flags: u8,
        raw: Vec<u8>,
    },
    SendPacketAck {
        status: u32,
        bridge_tick_ms: u64,
    },
    /// Просьба вызвать клиентский `UNetworkHandler::RequestServerLogin`.
    ///
    /// В отличие от `SendPacket` кадр собирает не probe, а сам клиент: движку
    /// передаётся тот же `L2ParamStack` (`serverId`, `ip`, `port`), который
    /// строит обработчик окна выбора сервера. Так клиент сам открывает игровое
    /// соединение после `PlayOk`.
    ServerLogin {
        server_id: u32,
        ip: u32,
        port: u32,
    },
    ServerLoginAck {
        status: u32,
    },
    /// Просьба вызвать клиентский `UNetworkHandler::RequestAuthLogin`.
    ///
    /// Метод сам копирует реквизиты в клиентские буферы, разрешает имя
    /// auth-сервера, открывает соединение и отправляет `RequestGGAuth`.
    /// `login_type` — третий аргумент метода (в штатном входе клиент передаёт
    /// тип входа сохранённого аккаунта).
    AuthLogin {
        user: String,
        password: String,
        login_type: u32,
    },
    AuthLoginAck {
        status: u32,
    },
    Stop {
        reason: String,
    },
    StopAck {
        ok: bool,
    },
}

impl Message {
    pub const fn kind(&self) -> FrameKind {
        match self {
            Self::Hello { .. } => FrameKind::Hello,
            Self::HelloAck { .. } => FrameKind::HelloAck,
            Self::Ping { .. } => FrameKind::Ping,
            Self::Pong { .. } => FrameKind::Pong,
            Self::Error { .. } => FrameKind::Error,
            Self::SetMarker { .. } => FrameKind::SetMarker,
            Self::SetMarkerAck { .. } => FrameKind::SetMarkerAck,
            Self::Snapshot => FrameKind::Snapshot,
            Self::SnapshotAck { .. } => FrameKind::SnapshotAck,
            Self::WindowEvent { .. } => FrameKind::WindowEvent,
            Self::SessionState { .. } => FrameKind::SessionState,
            Self::PacketIn { .. } => FrameKind::PacketIn,
            Self::PacketOut { .. } => FrameKind::PacketOut,
            Self::SendPacket { .. } => FrameKind::SendPacket,
            Self::SendPacketAck { .. } => FrameKind::SendPacketAck,
            Self::ServerLogin { .. } => FrameKind::ServerLogin,
            Self::ServerLoginAck { .. } => FrameKind::ServerLoginAck,
            Self::AuthLogin { .. } => FrameKind::AuthLogin,
            Self::AuthLoginAck { .. } => FrameKind::AuthLoginAck,
            Self::Stop { .. } => FrameKind::Stop,
            Self::StopAck { .. } => FrameKind::StopAck,
        }
    }

    pub fn encode_frame(&self, flags: u16, seq: u32) -> Result<Vec<u8>, ProtoError> {
        let mut payload = Vec::new();
        match self {
            Self::Hello {
                client_protocol,
                client_abi,
                client_flags,
                client_pid,
            } => {
                payload.extend_from_slice(&client_protocol.to_le_bytes());
                payload.extend_from_slice(&client_abi.to_le_bytes());
                payload.extend_from_slice(&client_flags.to_le_bytes());
                payload.extend_from_slice(&client_pid.to_le_bytes());
            }
            Self::HelloAck {
                protocol,
                abi,
                capabilities,
                host_pid,
                generation,
                session_id,
                hwnd,
            } => {
                payload.extend_from_slice(&protocol.to_le_bytes());
                payload.extend_from_slice(&abi.to_le_bytes());
                payload.extend_from_slice(&capabilities.to_le_bytes());
                payload.extend_from_slice(&host_pid.to_le_bytes());
                payload.extend_from_slice(&generation.to_le_bytes());
                payload.extend_from_slice(&session_id.to_le_bytes());
                payload.extend_from_slice(&hwnd.to_le_bytes());
            }
            Self::Ping { client_tick_ms } => {
                payload.extend_from_slice(&client_tick_ms.to_le_bytes());
            }
            Self::Pong {
                client_tick_ms,
                bridge_tick_ms,
            } => {
                payload.extend_from_slice(&client_tick_ms.to_le_bytes());
                payload.extend_from_slice(&bridge_tick_ms.to_le_bytes());
            }
            Self::Error {
                error_code,
                related_seq,
                message,
            } => {
                let bytes = message.as_bytes();
                let msg_len = u16::try_from(bytes.len())
                    .map_err(|_| ProtoError::FrameTooLarge(HEADER_LEN + 10 + bytes.len()))?;
                payload.extend_from_slice(&error_code.to_le_bytes());
                payload.extend_from_slice(&related_seq.to_le_bytes());
                payload.extend_from_slice(&msg_len.to_le_bytes());
                payload.extend_from_slice(bytes);
            }
            Self::SetMarker { marker } => {
                payload.extend_from_slice(&marker.to_le_bytes());
            }
            Self::SetMarkerAck { marker, applied } => {
                payload.extend_from_slice(&marker.to_le_bytes());
                payload.extend_from_slice(&applied.to_le_bytes());
            }
            Self::Snapshot => {}
            Self::SnapshotAck {
                marker,
                minimized,
                focused,
                generation,
                session_id,
            } => {
                payload.extend_from_slice(&marker.to_le_bytes());
                payload.extend_from_slice(&minimized.to_le_bytes());
                payload.extend_from_slice(&focused.to_le_bytes());
                payload.extend_from_slice(&generation.to_le_bytes());
                payload.extend_from_slice(&session_id.to_le_bytes());
            }
            Self::WindowEvent {
                tick_ms,
                minimized,
                focused,
            } => {
                payload.extend_from_slice(&tick_ms.to_le_bytes());
                payload.push(u8::from(*minimized));
                payload.push(u8::from(*focused));
                payload.extend_from_slice(&0_u16.to_le_bytes());
            }
            Self::SessionState {
                tick_ms,
                state,
                reason_code,
            } => {
                payload.extend_from_slice(&tick_ms.to_le_bytes());
                payload.push(*state as u8);
                payload.extend_from_slice(&[0_u8; 3]);
                payload.extend_from_slice(&reason_code.to_le_bytes());
            }
            Self::PacketIn {
                tick_ms,
                stream,
                pkt_flags,
                raw,
            }
            | Self::PacketOut {
                tick_ms,
                stream,
                pkt_flags,
                raw,
            } => {
                let raw_len = u32::try_from(raw.len())
                    .map_err(|_| ProtoError::FrameTooLarge(MAX_FRAME_LEN + 1))?;
                payload.extend_from_slice(&tick_ms.to_le_bytes());
                payload.push(*stream as u8);
                payload.push(*pkt_flags);
                payload.extend_from_slice(&0_u16.to_le_bytes());
                payload.extend_from_slice(&raw_len.to_le_bytes());
                payload.extend_from_slice(raw);
            }
            Self::SendPacket {
                stream,
                pkt_flags,
                raw,
            } => {
                let raw_len = u32::try_from(raw.len())
                    .map_err(|_| ProtoError::FrameTooLarge(MAX_FRAME_LEN + 1))?;
                payload.push(*stream as u8);
                payload.push(*pkt_flags);
                payload.extend_from_slice(&0_u16.to_le_bytes());
                payload.extend_from_slice(&raw_len.to_le_bytes());
                payload.extend_from_slice(raw);
            }
            Self::SendPacketAck {
                status,
                bridge_tick_ms,
            } => {
                payload.extend_from_slice(&status.to_le_bytes());
                payload.extend_from_slice(&bridge_tick_ms.to_le_bytes());
            }
            Self::ServerLogin {
                server_id,
                ip,
                port,
            } => {
                payload.extend_from_slice(&server_id.to_le_bytes());
                payload.extend_from_slice(&ip.to_le_bytes());
                payload.extend_from_slice(&port.to_le_bytes());
            }
            Self::ServerLoginAck { status } => {
                payload.extend_from_slice(&status.to_le_bytes());
            }
            Self::AuthLogin {
                user,
                password,
                login_type,
            } => {
                for text in [user, password] {
                    let bytes = text.as_bytes();
                    let len = u16::try_from(bytes.len())
                        .map_err(|_| ProtoError::FrameTooLarge(HEADER_LEN + 6 + bytes.len()))?;
                    payload.extend_from_slice(&len.to_le_bytes());
                    payload.extend_from_slice(bytes);
                }
                payload.extend_from_slice(&login_type.to_le_bytes());
            }
            Self::AuthLoginAck { status } => {
                payload.extend_from_slice(&status.to_le_bytes());
            }
            Self::Stop { reason } => {
                let bytes = reason.as_bytes();
                let msg_len = u16::try_from(bytes.len())
                    .map_err(|_| ProtoError::FrameTooLarge(HEADER_LEN + 2 + bytes.len()))?;
                payload.extend_from_slice(&msg_len.to_le_bytes());
                payload.extend_from_slice(bytes);
            }
            Self::StopAck { ok } => {
                payload.push(u8::from(*ok));
            }
        }

        let header = FrameHeader::new(self.kind(), flags, seq, payload.len())?;
        let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
        frame.extend_from_slice(&header.to_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    pub fn decode_frame(bytes: &[u8]) -> Result<(FrameHeader, Self), ProtoError> {
        if bytes.len() > MAX_FRAME_LEN {
            return Err(ProtoError::FrameTooLarge(bytes.len()));
        }
        let header = FrameHeader::from_bytes(bytes)?;
        let expected_len = HEADER_LEN + header.payload_len as usize;
        if bytes.len() != expected_len {
            return Err(ProtoError::ShortFrame {
                expected: expected_len,
                actual: bytes.len(),
            });
        }
        let p = &bytes[HEADER_LEN..expected_len];
        let msg = match header.kind {
            FrameKind::Hello => {
                require_exact(p, 12)?;
                Self::Hello {
                    client_protocol: read_u16(p, 0),
                    client_abi: read_u16(p, 2),
                    client_flags: read_u32(p, 4),
                    client_pid: read_u32(p, 8),
                }
            }
            FrameKind::HelloAck => {
                require_exact(p, 28)?;
                Self::HelloAck {
                    protocol: read_u16(p, 0),
                    abi: read_u16(p, 2),
                    capabilities: read_u32(p, 4),
                    host_pid: read_u32(p, 8),
                    generation: read_u32(p, 12),
                    session_id: read_u32(p, 16),
                    hwnd: read_u64(p, 20),
                }
            }
            FrameKind::Ping => {
                require_exact(p, 8)?;
                Self::Ping {
                    client_tick_ms: read_u64(p, 0),
                }
            }
            FrameKind::Pong => {
                require_exact(p, 16)?;
                Self::Pong {
                    client_tick_ms: read_u64(p, 0),
                    bridge_tick_ms: read_u64(p, 8),
                }
            }
            FrameKind::Error => {
                if p.len() < 10 {
                    return Err(ProtoError::InvalidPayload("error payload too short"));
                }
                let error_code = read_u32(p, 0);
                let related_seq = read_u32(p, 4);
                let msg_len = read_u16(p, 8) as usize;
                if p.len() != 10 + msg_len {
                    return Err(ProtoError::InvalidPayload("error message length mismatch"));
                }
                let message = std::str::from_utf8(&p[10..])
                    .map_err(|_| ProtoError::InvalidPayload("error message is not valid utf-8"))?
                    .to_owned();
                Self::Error {
                    error_code,
                    related_seq,
                    message,
                }
            }
            FrameKind::SetMarker => {
                require_exact(p, 4)?;
                Self::SetMarker {
                    marker: read_u32(p, 0),
                }
            }
            FrameKind::SetMarkerAck => {
                require_exact(p, 8)?;
                Self::SetMarkerAck {
                    marker: read_u32(p, 0),
                    applied: read_u32(p, 4),
                }
            }
            FrameKind::Snapshot => {
                require_exact(p, 0)?;
                Self::Snapshot
            }
            FrameKind::SnapshotAck => {
                require_exact(p, 20)?;
                Self::SnapshotAck {
                    marker: read_u32(p, 0),
                    minimized: read_u32(p, 4),
                    focused: read_u32(p, 8),
                    generation: read_u32(p, 12),
                    session_id: read_u32(p, 16),
                }
            }
            FrameKind::WindowEvent => {
                require_exact(p, 12)?;
                if p[8] > 1 || p[9] > 1 {
                    return Err(ProtoError::InvalidPayload(
                        "boolean flag > 1 in WindowEvent",
                    ));
                }
                Self::WindowEvent {
                    tick_ms: read_u64(p, 0),
                    minimized: p[8] == 1,
                    focused: p[9] == 1,
                }
            }
            FrameKind::SessionState => {
                require_exact(p, 16)?;
                Self::SessionState {
                    tick_ms: read_u64(p, 0),
                    state: SessionPhase::from_u8(p[8])?,
                    reason_code: read_u32(p, 12),
                }
            }
            FrameKind::PacketIn => {
                let (tick_ms, stream, pkt_flags, raw) = decode_observed_packet(p)?;
                Self::PacketIn {
                    tick_ms,
                    stream,
                    pkt_flags,
                    raw,
                }
            }
            FrameKind::PacketOut => {
                let (tick_ms, stream, pkt_flags, raw) = decode_observed_packet(p)?;
                Self::PacketOut {
                    tick_ms,
                    stream,
                    pkt_flags,
                    raw,
                }
            }
            FrameKind::SendPacket => {
                if p.len() < 8 {
                    return Err(ProtoError::InvalidPayload("SendPacket payload too short"));
                }
                let stream = StreamKind::from_u8(p[0])?;
                let pkt_flags = p[1];
                let raw_len = read_u32(p, 4) as usize;
                // Сравнение через вычитание — без переполнения `16 + raw_len`
                // на 32-битной цели (шаг 6.4 плана 12).
                if raw_len != p.len() - 8 {
                    return Err(ProtoError::InvalidPayload("SendPacket raw_len mismatch"));
                }
                Self::SendPacket {
                    stream,
                    pkt_flags,
                    raw: p[8..].to_vec(),
                }
            }
            FrameKind::SendPacketAck => {
                require_exact(p, 12)?;
                Self::SendPacketAck {
                    status: read_u32(p, 0),
                    bridge_tick_ms: read_u64(p, 4),
                }
            }
            FrameKind::ServerLogin => {
                require_exact(p, 12)?;
                Self::ServerLogin {
                    server_id: read_u32(p, 0),
                    ip: read_u32(p, 4),
                    port: read_u32(p, 8),
                }
            }
            FrameKind::ServerLoginAck => {
                require_exact(p, 4)?;
                Self::ServerLoginAck {
                    status: read_u32(p, 0),
                }
            }
            FrameKind::AuthLogin => {
                let (user, offset) = read_auth_login_string(p, 0)?;
                let (password, offset) = read_auth_login_string(p, offset)?;
                if offset + 4 != p.len() {
                    return Err(ProtoError::InvalidPayload("auth login login_type mismatch"));
                }
                Self::AuthLogin {
                    user,
                    password,
                    login_type: read_u32(p, offset),
                }
            }
            FrameKind::AuthLoginAck => {
                require_exact(p, 4)?;
                Self::AuthLoginAck {
                    status: read_u32(p, 0),
                }
            }
            FrameKind::Stop => {
                if p.len() < 2 {
                    return Err(ProtoError::InvalidPayload("stop payload too short"));
                }
                let msg_len = read_u16(p, 0) as usize;
                if p.len() != 2 + msg_len {
                    return Err(ProtoError::InvalidPayload("stop reason length mismatch"));
                }
                let reason = std::str::from_utf8(&p[2..])
                    .map_err(|_| ProtoError::InvalidPayload("stop reason is not valid utf-8"))?
                    .to_owned();
                Self::Stop { reason }
            }
            FrameKind::StopAck => {
                require_exact(p, 1)?;
                Self::StopAck { ok: p[0] != 0 }
            }
        };
        Ok((header, msg))
    }
}

fn require_exact(p: &[u8], expected: usize) -> Result<(), ProtoError> {
    if p.len() != expected {
        return Err(ProtoError::InvalidPayload(
            "unexpected fixed payload length",
        ));
    }
    Ok(())
}

/// Читает строку автовхода (`u16` длина + UTF-8) начиная со смещения `offset`.
///
/// Возвращает саму строку и смещение сразу после неё. Ошибка `InvalidPayload`
/// при нехватке байт длины/тела или неверной UTF-8.
fn read_auth_login_string(p: &[u8], offset: usize) -> Result<(String, usize), ProtoError> {
    if offset + 2 > p.len() {
        return Err(ProtoError::InvalidPayload(
            "auth login string length truncated",
        ));
    }
    let len = read_u16(p, offset) as usize;
    let start = offset + 2;
    let end = start + len;
    if end > p.len() {
        return Err(ProtoError::InvalidPayload(
            "auth login string body truncated",
        ));
    }
    let text = std::str::from_utf8(&p[start..end])
        .map_err(|_| ProtoError::InvalidPayload("auth login string is not valid utf-8"))?
        .to_owned();
    Ok((text, end))
}

fn decode_observed_packet(p: &[u8]) -> Result<(u64, StreamKind, u8, Vec<u8>), ProtoError> {
    if p.len() < 16 {
        return Err(ProtoError::InvalidPayload(
            "observed packet payload too short",
        ));
    }
    let tick_ms = read_u64(p, 0);
    let stream = StreamKind::from_u8(p[8])?;
    let pkt_flags = p[9];
    let raw_len = read_u32(p, 12) as usize;
    // Сравниваем через вычитание уже проверенной длины, а не `16 + raw_len`:
    // на 32-битной цели сложение с произвольным `u32` могло переполниться
    // (шаг 6.4 плана 12). `raw_len` входит в `usize` без потерь.
    if raw_len != p.len() - 16 {
        return Err(ProtoError::InvalidPayload(
            "observed packet raw_len mismatch",
        ));
    }
    Ok((tick_ms, stream, pkt_flags, p[16..].to_vec()))
}

fn read_u16(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([buf[offset], buf[offset + 1]])
}

fn read_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

fn read_u64(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_messages() {
        let cases = vec![
            Message::Hello {
                client_protocol: PROTOCOL_VERSION,
                client_abi: ABI_VERSION,
                client_flags: 0,
                client_pid: 4242,
            },
            Message::HelloAck {
                protocol: PROTOCOL_VERSION,
                abi: ABI_VERSION,
                capabilities: CAP_WINDOW_EVENTS
                    | CAP_VISIBLE_MARKER
                    | CAP_PACKET_IN
                    | CAP_SEND_PACKET,
                host_pid: 26592,
                generation: 2,
                session_id: 0xDEAD_BEEF,
                hwnd: 0x0012_04A0,
            },
            Message::Ping {
                client_tick_ms: 123_456,
            },
            Message::Pong {
                client_tick_ms: 123_456,
                bridge_tick_ms: 123_460,
            },
            Message::Error {
                error_code: ErrorCode::CapabilityNotSupported as u32,
                related_seq: 7,
                message: "CAP_SEND_PACKET is not enabled".to_owned(),
            },
            Message::SetMarker { marker: 485_220 },
            Message::SetMarkerAck {
                marker: 485_220,
                applied: 1,
            },
            Message::Snapshot,
            Message::SnapshotAck {
                marker: 485_220,
                minimized: 0,
                focused: 1,
                generation: 2,
                session_id: 0xDEAD_BEEF,
            },
            Message::WindowEvent {
                tick_ms: 987_654,
                minimized: true,
                focused: false,
            },
            Message::SessionState {
                tick_ms: 987_655,
                state: SessionPhase::InGame,
                reason_code: 0,
            },
            Message::PacketIn {
                tick_ms: 1_000_001,
                stream: StreamKind::Game,
                pkt_flags: PKT_DECRYPTED,
                raw: vec![0x04, 0x10, 0x20, 0x30],
            },
            Message::PacketOut {
                tick_ms: 1_000_002,
                stream: StreamKind::Game,
                pkt_flags: PKT_DECRYPTED | PKT_SYNTHETIC,
                raw: vec![0x01, 0xAA, 0xBB],
            },
            Message::SendPacket {
                stream: StreamKind::Game,
                pkt_flags: PKT_DECRYPTED,
                raw: vec![0x04, 0x77, 0x88, 0x99],
            },
            Message::SendPacketAck {
                status: 0,
                bridge_tick_ms: 1_000_005,
            },
            Message::ServerLogin {
                server_id: 1,
                ip: 0x12ba_4b05,
                port: 7778,
            },
            Message::ServerLoginAck { status: 0 },
            Message::AuthLogin {
                user: "test-user".to_owned(),
                password: "p@ss word".to_owned(),
                login_type: 0,
            },
            Message::AuthLoginAck { status: 0 },
            Message::Stop {
                reason: "user requested stop".to_owned(),
            },
            Message::StopAck { ok: true },
        ];

        for (idx, msg) in cases.into_iter().enumerate() {
            let seq = (idx + 1) as u32;
            let raw = msg.encode_frame(FLAG_ACK_REQUIRED, seq).expect("encode");
            assert_eq!(u16::from_le_bytes([raw[0], raw[1]]), MAGIC);
            assert_eq!(u16::from_le_bytes([raw[2], raw[3]]), PROTOCOL_VERSION);
            let (header, decoded) = Message::decode_frame(&raw).expect("decode");
            assert_eq!(header.magic, MAGIC);
            assert_eq!(header.version, PROTOCOL_VERSION);
            assert_eq!(header.flags, FLAG_ACK_REQUIRED);
            assert_eq!(header.seq, seq);
            assert_eq!(decoded, msg);
        }
    }

    #[test]
    fn golden_packet_in_frame_from_capture() {
        // Кадр из прогона 0.1.193: игровой IN, `flags=0x01`, `raw` начинается
        // с `u16 length` (0x0003) и опкода `0x38`. Байты зафиксированы явно,
        // чтобы изменение раскладки кадра ломало контракт заметно (S2-IF-10).
        let msg = Message::PacketIn {
            tick_ms: 1,
            stream: StreamKind::Game,
            pkt_flags: PKT_DECRYPTED,
            raw: vec![0x03, 0x00, 0x38],
        };
        let frame = msg.encode_frame(0, 1).expect("encode");
        let expected: Vec<u8> = vec![
            0x01, 0x25, // magic 0x2501
            0x01, 0x00, // protocol v1
            0x30, 0x00, // PacketIn
            0x00, 0x00, // frame flags
            0x01, 0x00, 0x00, 0x00, // seq
            0x13, 0x00, 0x00, 0x00, // payload len 19
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tick_ms
            0x02, // stream = Game
            0x01, // pkt_flags = PKT_DECRYPTED
            0x00, 0x00, // reserved
            0x03, 0x00, 0x00, 0x00, // raw_len
            0x03, 0x00, 0x38, // raw
        ];
        assert_eq!(frame, expected);
        let (header, decoded) = Message::decode_frame(&frame).expect("decode");
        assert_eq!(header.kind, FrameKind::PacketIn);
        assert_eq!(decoded, msg);
    }

    #[test]
    fn packet_opcode_requires_matching_length() {
        assert_eq!(packet_opcode(&[3, 0, 0x13]), Some(0x13));
        // Заявленная длина не совпадает с фактической — доверять опкоду нельзя.
        assert_eq!(packet_opcode(&[9, 9, 0x13]), None);
        assert_eq!(packet_opcode(&[1, 0]), None);
    }

    #[test]
    fn packet_frames_keep_stream_and_flags_matrix() {
        // Матрица `stream × pkt_flags` для всех трёх пакетных кадров: ни поток,
        // ни флаги не теряются и не подменяются при кодировании (S2-IF-10).
        let streams = [StreamKind::Unknown, StreamKind::Login, StreamKind::Game];
        let flags = [
            0_u8,
            PKT_DECRYPTED,
            PKT_SYNTHETIC,
            PKT_AUTH_STREAM,
            PKT_DECRYPTED | PKT_SYNTHETIC | PKT_AUTH_STREAM,
        ];
        let raw = vec![0x04, 0x00, 0x2d, 0x76, 0x00, 0x00, 0x00];
        for stream in streams {
            for pkt_flags in flags {
                let messages = [
                    Message::PacketIn {
                        tick_ms: 42,
                        stream,
                        pkt_flags,
                        raw: raw.clone(),
                    },
                    Message::PacketOut {
                        tick_ms: 43,
                        stream,
                        pkt_flags,
                        raw: raw.clone(),
                    },
                    Message::SendPacket {
                        stream,
                        pkt_flags,
                        raw: raw.clone(),
                    },
                ];
                for msg in messages {
                    let frame = msg.encode_frame(0, 7).expect("encode");
                    let (_, decoded) = Message::decode_frame(&frame).expect("decode");
                    assert_eq!(decoded, msg, "stream={stream:?} flags=0x{pkt_flags:02x}");
                }
            }
        }
    }

    #[test]
    fn rejects_bad_magic_version_and_oversize() {
        let mut frame = Message::Snapshot.encode_frame(0, 1).unwrap();
        frame[0] = 0xFF;
        assert_eq!(
            Message::decode_frame(&frame).unwrap_err().error_code(),
            ErrorCode::InvalidMagicOrVersion
        );

        let mut frame = Message::Snapshot.encode_frame(0, 1).unwrap();
        frame[2] = 99;
        assert_eq!(
            Message::decode_frame(&frame).unwrap_err().error_code(),
            ErrorCode::InvalidMagicOrVersion
        );

        let oversize = Message::SendPacket {
            stream: StreamKind::Game,
            pkt_flags: PKT_DECRYPTED,
            raw: vec![0_u8; MAX_PAYLOAD_LEN],
        };
        assert_eq!(
            oversize.encode_frame(0, 1).unwrap_err().error_code(),
            ErrorCode::FrameTooLarge
        );
    }

    #[test]
    fn pipe_name_matches_contract() {
        assert_eq!(pipe_name_for_pid(26592), r"\\.\pipe\ghostline-26592");
    }

    /// Спецификация и кодек не должны расходиться: эталонный документ лежит в
    /// репозитории, поэтому проверка идёт на хосте без Windows (`S2-IF-10`).
    #[test]
    fn contract_doc_covers_codec_constants() {
        const DOC: &str = include_str!("../../../docs/ghostline/04-ipc-v1.md");
        let doc_lower = DOC.to_lowercase();

        assert!(
            doc_lower.contains(&format!("0x{MAGIC:04x}")),
            "magic отсутствует в спецификации"
        );
        assert!(
            DOC.contains(&format!("| `{PROTOCOL_VERSION}` |")),
            "версия протокола"
        );
        assert!(DOC.contains(&format!("| `{ABI_VERSION}` |")), "версия ABI");
        assert!(DOC.contains(r"\\.\pipe\ghostline-<pid>"), "имя канала");

        for kind in [
            FrameKind::Hello,
            FrameKind::HelloAck,
            FrameKind::Ping,
            FrameKind::Pong,
            FrameKind::Error,
            FrameKind::SetMarker,
            FrameKind::SetMarkerAck,
            FrameKind::Snapshot,
            FrameKind::SnapshotAck,
            FrameKind::WindowEvent,
            FrameKind::SessionState,
            FrameKind::PacketIn,
            FrameKind::PacketOut,
            FrameKind::SendPacket,
            FrameKind::SendPacketAck,
            FrameKind::ServerLogin,
            FrameKind::ServerLoginAck,
            FrameKind::Stop,
            FrameKind::StopAck,
        ] {
            let code = format!("0x{:04x}", kind as u16);
            assert!(
                doc_lower.contains(&code),
                "тип сообщения {kind:?} ({code}) не описан"
            );
        }

        for (value, name) in [
            (PKT_DECRYPTED, "PKT_DECRYPTED"),
            (PKT_SYNTHETIC, "PKT_SYNTHETIC"),
            (PKT_AUTH_STREAM, "PKT_AUTH_STREAM"),
        ] {
            assert!(
                doc_lower.contains(&format!("`0x{value:02x}`")),
                "флаг {name} без значения"
            );
            assert!(DOC.contains(name), "флаг {name} не назван");
        }

        for (value, name) in [
            (CAP_WINDOW_EVENTS, "CAP_WINDOW_EVENTS"),
            (CAP_VISIBLE_MARKER, "CAP_VISIBLE_MARKER"),
            (CAP_PACKET_IN, "CAP_PACKET_IN"),
            (CAP_PACKET_OUT, "CAP_PACKET_OUT"),
            (CAP_SEND_PACKET, "CAP_SEND_PACKET"),
        ] {
            assert!(
                doc_lower.contains(&format!("`0x{value:04x}`")),
                "способность {name} без значения"
            );
            assert!(DOC.contains(name), "способность {name} не названа");
        }

        for (phase, text) in [
            (SessionPhase::Disconnected, "`Disconnected`"),
            (SessionPhase::Login, "`Login`"),
            (SessionPhase::CharSelect, "`CharSelect`"),
            (SessionPhase::InGame, "`InGame`"),
            (SessionPhase::Closing, "`Closing`"),
        ] {
            let value = phase as u8;
            assert!(
                DOC.contains(&format!("`{value}={}`", text.trim_matches('`'))),
                "стадия {text}"
            );
        }

        for code in [
            ErrorCode::InvalidMagicOrVersion,
            ErrorCode::FrameTooLarge,
            ErrorCode::ShortFrame,
            ErrorCode::UnsupportedKind,
            ErrorCode::InvalidPayload,
            ErrorCode::CapabilityNotSupported,
            ErrorCode::SessionNotReady,
            ErrorCode::SendQueueFull,
            ErrorCode::AccessDenied,
            ErrorCode::ArchMismatch,
            ErrorCode::ConflictingModule,
            ErrorCode::WindowNotFound,
            ErrorCode::Timeout,
        ] {
            assert!(
                DOC.contains(code.as_str()),
                "код {} не описан",
                code.as_str()
            );
        }

        for status in [
            crate::control::Status::UnknownSession,
            crate::control::Status::NotReady,
            crate::control::Status::InvalidRequest,
            crate::control::Status::Rejected,
            crate::control::Status::Transport,
            crate::control::Status::LaunchFailed,
            crate::control::Status::Busy,
            crate::control::Status::TargetMismatch,
        ] {
            let code = status.error_code().expect("код ошибки");
            assert!(DOC.contains(code), "код {code} не описан в спецификации");
        }
    }

    #[test]
    fn backend_mode_names_map_to_codes() {
        assert_eq!(backend_mode_code("none"), Some(BACKEND_MODE_NONE));
        assert_eq!(
            backend_mode_code("engine_packet"),
            Some(BACKEND_MODE_ENGINE_PACKET)
        );
        assert_eq!(
            backend_mode_code(" engine_packet "),
            Some(BACKEND_MODE_ENGINE_PACKET)
        );
        assert_eq!(backend_mode_code("engine_call"), None);
        assert_eq!(backend_mode_code("typo"), None);
    }

    #[test]
    fn backend_mode_codes_map_back_to_names() {
        for name in ["none", "engine_packet"] {
            let code = backend_mode_code(name).expect("код режима");
            assert_eq!(backend_mode_name(code), Some(name));
        }
        assert_eq!(backend_mode_name(9), None);
    }

    /// Строит кадр PacketIn с объявленной `raw_len` в поле и произвольным числом
    /// фактических байт, минуя проверки энкодера (шаг 6.4 плана 12).
    fn packet_in_with_declared_len(declared: u32, actual_payload: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&1_u64.to_le_bytes()); // tick_ms
        payload.push(StreamKind::Game as u8);
        payload.push(PKT_DECRYPTED);
        payload.extend_from_slice(&0_u16.to_le_bytes());
        payload.extend_from_slice(&declared.to_le_bytes());
        payload.extend_from_slice(actual_payload);
        let header = FrameHeader::new(FrameKind::PacketIn, 0, 1, payload.len()).unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&header.to_bytes());
        frame.extend_from_slice(&payload);
        frame
    }

    #[test]
    fn observed_packet_accepts_exact_declared_len() {
        // Допустимая граница: объявленная длина равна фактическому остатку.
        let frame = packet_in_with_declared_len(3, &[0x03, 0x00, 0x38]);
        let (_, msg) = Message::decode_frame(&frame).unwrap();
        match msg {
            Message::PacketIn { raw, .. } => assert_eq!(raw, vec![0x03, 0x00, 0x38]),
            other => panic!("ожидался PacketIn, получено {other:?}"),
        }
    }

    #[test]
    fn observed_packet_rejects_len_off_by_one_without_panic() {
        // Ошибка на один байт не должна приводить к панике (шаг 6.4).
        let frame = packet_in_with_declared_len(4, &[0x03, 0x00, 0x38]);
        let err = Message::decode_frame(&frame).unwrap_err();
        assert_eq!(err.error_code(), ErrorCode::InvalidPayload);
    }

    #[test]
    fn observed_packet_rejects_max_declared_len_without_overflow() {
        // Максимальное представимое значение поля длины: `u32::MAX` не должно
        // вызывать переполнение при `16 + raw_len` на 32-битной цели.
        let frame = packet_in_with_declared_len(u32::MAX, &[0x03, 0x00, 0x38]);
        let err = Message::decode_frame(&frame).unwrap_err();
        assert_eq!(err.error_code(), ErrorCode::InvalidPayload);
    }

    #[test]
    fn send_packet_rejects_oversize_declared_len_without_overflow() {
        let mut payload = Vec::new();
        payload.push(StreamKind::Game as u8);
        payload.push(PKT_DECRYPTED);
        payload.extend_from_slice(&0_u16.to_le_bytes());
        payload.extend_from_slice(&u32::MAX.to_le_bytes());
        payload.extend_from_slice(&[0xAA, 0xBB]);
        let header = FrameHeader::new(FrameKind::SendPacket, 0, 1, payload.len()).unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&header.to_bytes());
        frame.extend_from_slice(&payload);
        let err = Message::decode_frame(&frame).unwrap_err();
        assert_eq!(err.error_code(), ErrorCode::InvalidPayload);
    }
}
