//! Опциональная запись игровых кадров до декодирования в агенте.

use crate::{client::tick_ms, diag, trace::TraceFile};
use ghostline_proto::control::Status;
use ghostline_proto::{PKT_AUTH_STREAM, PKT_DECRYPTED, StreamKind};
use std::fmt::Write as _;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};

const QUEUE_SIZE: usize = 512;
const FILE_LIMIT: u64 = 64 * 1024 * 1024;
const WRITE_BATCH: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    In,
    Out,
}

struct Packet {
    direction: Direction,
    tick: u64,
    unix_ms: u64,
    flags: u8,
    raw: Vec<u8>,
}

pub(crate) struct PacketDump {
    sender: SyncSender<Packet>,
    dropped: Arc<AtomicU64>,
}

impl PacketDump {
    pub(crate) fn start_if_enabled(log_dir: &Path, session_id: u32, pid: u32) -> Option<Self> {
        if !std::env::var_os("GHOSTLINE_GAME_DUMP").is_some_and(|value| value == "1") {
            return None;
        }
        let (sender, receiver) = mpsc::sync_channel(QUEUE_SIZE);
        let dropped = Arc::new(AtomicU64::new(0));
        let lost = Arc::clone(&dropped);
        let dir = log_dir.to_owned();
        let worker = std::thread::Builder::new()
            .name("ghostline-game-dump".to_owned())
            .spawn(move || {
                if let Err(error) = write_packets(&dir, session_id, pid, &receiver, &lost) {
                    log_error(&dir, session_id, &error);
                }
            });
        if let Err(error) = worker {
            log_error(log_dir, session_id, &error);
            return None;
        }
        Some(Self { sender, dropped })
    }

    pub(crate) fn record(
        &self,
        direction: Direction,
        tick: u64,
        stream: StreamKind,
        flags: u8,
        raw: &[u8],
    ) {
        if !should_dump(direction, stream, flags, raw) {
            return;
        }
        let packet = Packet {
            direction,
            tick,
            unix_ms: tick_ms(),
            flags,
            raw: raw.to_vec(),
        };
        if let Err(TrySendError::Full(_)) = self.sender.try_send(packet) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn log_error(log_dir: &Path, session_id: u32, error: &io::Error) {
    diag::log_error(
        log_dir,
        session_id,
        Status::NotReady,
        &format!("дамп игровых пакетов: {error}"),
    );
}

fn should_dump(direction: Direction, stream: StreamKind, flags: u8, raw: &[u8]) -> bool {
    if stream != StreamKind::Game || flags & (PKT_DECRYPTED | PKT_AUTH_STREAM) != PKT_DECRYPTED {
        return false;
    }
    // Для фильтра не доверяем длине из заголовка: повреждённый игровой
    // кадр должен остаться в записи, но AuthLogin и обмен ключом исключаются.
    let Some(opcode) = raw.get(2) else {
        return false;
    };
    *opcode != 0x00 && !(direction == Direction::Out && *opcode == 0x08)
}

fn write_packets(
    log_dir: &Path,
    session_id: u32,
    pid: u32,
    receiver: &Receiver<Packet>,
    lost: &AtomicU64,
) -> io::Result<()> {
    let Ok(mut packet) = receiver.recv() else {
        return Ok(());
    };
    let dump = log_dir.join("decrypted");
    let current = dump.join(format!("session-{session_id}-{pid}.log"));
    let previous = dump.join(format!("session-{session_id}-{pid}.previous.log"));
    let mut file = TraceFile::open(&current, &previous, FILE_LIMIT)?;
    file.write(&format!(
        "# session={session_id} client_pid={pid} first_adapter_tick={} first_received_unix_ms={}\n",
        packet.tick, packet.unix_ms
    ))?;
    loop {
        let dropped = lost.swap(0, Ordering::Relaxed);
        if dropped != 0 {
            file.write(&format!("# t={} dropped={dropped}\n", packet.tick))?;
        }
        file.write(&packet_line(&packet))?;
        for pending in receiver.try_iter().take(WRITE_BATCH - 1) {
            file.write(&packet_line(&pending))?;
        }
        file.flush()?;
        let Ok(next) = receiver.recv() else {
            return Ok(());
        };
        packet = next;
    }
}

fn packet_line(packet: &Packet) -> String {
    let direction = match packet.direction {
        Direction::In => "IN",
        Direction::Out => "OUT",
    };
    let mut line = format!(
        "t={} {direction} stream=game flags=0x{:02x} len={} hex=",
        packet.tick,
        packet.flags,
        packet.raw.len()
    );
    line.reserve(packet.raw.len() * 2 + 1);
    for byte in &packet.raw {
        let _ = write!(line, "{byte:02x}");
    }
    line.push('\n');
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_probe_format_with_original_adapter_time_and_bytes() {
        let packet = Packet {
            direction: Direction::In,
            tick: 42,
            unix_ms: 100,
            flags: PKT_DECRYPTED,
            raw: vec![3, 0, 0xa6],
        };
        assert_eq!(
            packet_line(&packet),
            "t=42 IN stream=game flags=0x01 len=3 hex=0300a6\n"
        );
        let packet = Packet {
            direction: Direction::Out,
            ..packet
        };
        assert_eq!(
            packet_line(&packet),
            "t=42 OUT stream=game flags=0x01 len=3 hex=0300a6\n"
        );
    }

    #[test]
    fn protects_authorization_and_keys_without_requiring_a_known_world_opcode() {
        let flags = PKT_DECRYPTED;
        let unknown = [99, 0, 0xfe];
        assert!(should_dump(
            Direction::In,
            StreamKind::Game,
            flags,
            &unknown
        ));
        assert!(!should_dump(Direction::In, StreamKind::Game, 0, &unknown));
        assert!(!should_dump(
            Direction::Out,
            StreamKind::Login,
            flags,
            &unknown
        ));
        assert!(!should_dump(
            Direction::Out,
            StreamKind::Game,
            flags | PKT_AUTH_STREAM,
            &unknown
        ));
        assert!(!should_dump(
            Direction::Out,
            StreamKind::Game,
            flags,
            &[99, 0, 0x08]
        ));
        assert!(!should_dump(
            Direction::In,
            StreamKind::Game,
            flags,
            &[3, 0, 0x00]
        ));
        assert!(should_dump(
            Direction::In,
            StreamKind::Game,
            flags,
            &[3, 0, 0x08]
        ));
    }

    #[test]
    fn writes_session_file_with_clock_anchor_and_loss_marker() {
        let root = std::env::temp_dir().join(format!(
            "ghostline-game-dump-{}-{}",
            std::process::id(),
            tick_ms()
        ));
        let (sender, receiver) = mpsc::channel();
        sender
            .send(Packet {
                direction: Direction::Out,
                tick: 42,
                unix_ms: 100,
                flags: PKT_DECRYPTED,
                raw: vec![3, 0, 0xfe],
            })
            .unwrap();
        drop(sender);
        write_packets(&root, 9, 1000, &receiver, &AtomicU64::new(2)).unwrap();

        let directory = root.join("decrypted");
        let current = directory.join("session-9-1000.log");
        assert_eq!(
            std::fs::read_to_string(&current).unwrap(),
            concat!(
                "# session=9 client_pid=1000 first_adapter_tick=42 first_received_unix_ms=100\n",
                "# t=42 dropped=2\n",
                "t=42 OUT stream=game flags=0x01 len=3 hex=0300fe\n"
            )
        );
        std::fs::remove_file(current).unwrap();
        std::fs::remove_dir(directory).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
