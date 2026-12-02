//! Ядро тестового клиента `ghostline-probe`: разбор аргументов, наблюдение
//! потока `PacketIn`/`PacketOut` и формирование отчёта о прогоне.
//!
//! Крейт разделён так же, как адаптер: переносимое **ядро** (этот модуль)
//! тестируется на хосте, а работа с именованным пайпом Windows живёт в
//! [`pipe`]. Ядро не зависит от ОС, поэтому сценарий наблюдения проверяется
//! без клиента L2.
//!
//! В режиме `watch` probe **ничего не меняет в игре** (`INV-GL-24`): отправляет
//! только `Hello` для рукопожатия и периодический `Ping` для замера живости и
//! RTT, а всё остальное лишь читает и складывает в файл.

use ghostline_proto::{
    ABI_VERSION, MAX_FRAME_LEN, Message, PROTOCOL_VERSION, StreamKind,
};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// `ERROR_NO_DATA` от `ReadFile` в неблокирующем режиме пайпа: данных сейчас нет.
pub const ERROR_NO_DATA: i32 = 232;

/// Сколько последних пакетов держать для сводки.
pub const SAMPLE_CAPACITY: usize = 8;

/// Сколько байт от начала пакета показывать в сводке (в дамп пишутся все байты).
pub const SUMMARY_PREFIX_BYTES: usize = 24;

/// Режим работы probe. Пока реализован только наблюдательный `watch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Watch,
}

/// Разобранные аргументы командной строки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub command: Command,
    pub pid: u32,
    pub dump: PathBuf,
    /// Ограничение по времени; `None` — до закрытия канала.
    pub duration_ms: Option<u64>,
    /// Остановиться после стольких пакетов `PacketIn`+`PacketOut`; `None` — без предела.
    pub max_packets: Option<u64>,
    /// Интервал `Ping`; `0` — не пинговать.
    pub ping_ms: u64,
    /// Печатать итоговую сводку как JSON.
    pub json: bool,
}

impl Options {
    /// Путь дампа по умолчанию, если `--dump` не задан.
    pub fn default_dump(pid: u32) -> PathBuf {
        PathBuf::from(format!("ghostline-watch-{pid}.log"))
    }
}

/// Разбирает аргументы после имени программы.
///
/// Формат: `ghostline-probe watch --pid <PID> [--dump <file>] [--duration-ms <MS>]
/// [--max-packets <N>] [--ping-ms <MS>] [--json]`.
pub fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut iter = args.iter();
    let command = match iter.next().map(String::as_str) {
        Some("watch") => Command::Watch,
        Some(other) => return Err(format!("unknown command: {other}")),
        None => return Err("missing command (expected `watch`)".to_owned()),
    };

    let mut pid: Option<u32> = None;
    let mut dump: Option<PathBuf> = None;
    let mut duration_ms: Option<u64> = None;
    let mut max_packets: Option<u64> = None;
    let mut ping_ms: u64 = 1000;
    let mut json = false;

    let rest: Vec<&String> = iter.collect();
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            "--pid" => {
                i += 1;
                let val = rest.get(i).ok_or("--pid requires a value")?;
                let parsed: u32 = val.parse().map_err(|_| format!("invalid --pid: {val}"))?;
                if parsed == 0 {
                    return Err("--pid must be > 0".to_owned());
                }
                pid = Some(parsed);
            }
            "--dump" => {
                i += 1;
                let val = rest.get(i).ok_or("--dump requires a value")?;
                if val.is_empty() || val.starts_with("--") {
                    return Err("--dump requires a path".to_owned());
                }
                dump = Some(PathBuf::from(val.as_str()));
            }
            "--duration-ms" => {
                i += 1;
                let val = rest.get(i).ok_or("--duration-ms requires a value")?;
                let parsed: u64 = val
                    .parse()
                    .map_err(|_| format!("invalid --duration-ms: {val}"))?;
                if parsed == 0 {
                    return Err("--duration-ms must be > 0".to_owned());
                }
                duration_ms = Some(parsed);
            }
            "--max-packets" => {
                i += 1;
                let val = rest.get(i).ok_or("--max-packets requires a value")?;
                let parsed: u64 = val
                    .parse()
                    .map_err(|_| format!("invalid --max-packets: {val}"))?;
                if parsed == 0 {
                    return Err("--max-packets must be > 0".to_owned());
                }
                max_packets = Some(parsed);
            }
            "--ping-ms" => {
                i += 1;
                let val = rest.get(i).ok_or("--ping-ms requires a value")?;
                ping_ms = val.parse().map_err(|_| format!("invalid --ping-ms: {val}"))?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }

    let pid = pid.ok_or("watch requires --pid <PID>")?;
    let dump = dump.unwrap_or_else(|| Options::default_dump(pid));
    Ok(Options {
        command,
        pid,
        dump,
        duration_ms,
        max_packets,
        ping_ms,
        json,
    })
}

/// Сведения из `HelloAck` — что именно предоставляет адаптер.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloInfo {
    pub protocol: u16,
    pub abi: u16,
    pub capabilities: u32,
    pub host_pid: u32,
    pub generation: u32,
    pub session_id: u32,
    pub hwnd: u64,
}

/// Один запомненный пакет — короткий префикс для сводки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    pub direction: &'static str,
    pub tick_ms: u64,
    pub stream: StreamKind,
    pub pkt_flags: u8,
    pub len: usize,
    pub prefix: Vec<u8>,
}

/// Накопленная статистика наблюдения.
#[derive(Debug, Default)]
pub struct WatchStats {
    pub hello_ack: Option<HelloInfo>,
    pub pings_sent: u64,
    pub pongs: u64,
    pub window_events: u64,
    pub session_states: u64,
    pub packet_in: u64,
    pub packet_out: u64,
    pub errors: u64,
    pub decode_errors: u64,
    pub in_bytes: u64,
    pub out_bytes: u64,
    pub last_rtt_ms: Option<u64>,
    pub last_error: Option<String>,
    pub samples: VecDeque<Sample>,
}

impl WatchStats {
    /// Обрабатывает одно входящее сообщение. Возвращает `true`, если наблюдение
    /// пора завершить (достигнут предел `--max-packets`).
    ///
    /// В дамп попадает по строке на каждый `PacketIn`/`PacketOut` с полными
    /// байтами; сводка хранит лишь короткий префикс, чтобы не расти.
    pub fn on_message(
        &mut self,
        msg: &Message,
        opts: &Options,
        dump: Option<&mut dyn Write>,
    ) -> io::Result<bool> {
        match msg {
            Message::HelloAck {
                protocol,
                abi,
                capabilities,
                host_pid,
                generation,
                session_id,
                hwnd,
            } => {
                self.hello_ack = Some(HelloInfo {
                    protocol: *protocol,
                    abi: *abi,
                    capabilities: *capabilities,
                    host_pid: *host_pid,
                    generation: *generation,
                    session_id: *session_id,
                    hwnd: *hwnd,
                });
            }
            Message::Pong {
                client_tick_ms,
                bridge_tick_ms: _,
            } => {
                self.pongs += 1;
                self.last_rtt_ms = Some(now_ms().saturating_sub(*client_tick_ms));
            }
            Message::WindowEvent { .. } => self.window_events += 1,
            Message::SessionState { .. } => self.session_states += 1,
            Message::Error {
                error_code,
                related_seq,
                message,
            } => {
                self.errors += 1;
                self.last_error = Some(format!(
                    "{} related_seq={related_seq}: {message}",
                    error_code
                ));
            }
            Message::PacketIn {
                tick_ms,
                stream,
                pkt_flags,
                raw,
            } => {
                self.packet_in += 1;
                self.in_bytes += raw.len() as u64;
                self.record_packet("IN", *tick_ms, *stream, *pkt_flags, raw, dump)?;
            }
            Message::PacketOut {
                tick_ms,
                stream,
                pkt_flags,
                raw,
            } => {
                self.packet_out += 1;
                self.out_bytes += raw.len() as u64;
                self.record_packet("OUT", *tick_ms, *stream, *pkt_flags, raw, dump)?;
            }
            // Прочие сообщения в режиме наблюдения не важны.
            _ => {}
        }

        Ok(match opts.max_packets {
            Some(limit) => self.packet_in + self.packet_out >= limit,
            None => false,
        })
    }

    fn record_packet(
        &mut self,
        direction: &'static str,
        tick_ms: u64,
        stream: StreamKind,
        pkt_flags: u8,
        raw: &[u8],
        dump: Option<&mut dyn Write>,
    ) -> io::Result<()> {
        if let Some(writer) = dump {
            writeln!(
                writer,
                "t={tick_ms} {direction} stream={} flags=0x{pkt_flags:02x} len={} hex={}",
                stream_name(stream),
                raw.len(),
                hex(raw)
            )?;
        }

        if self.samples.len() >= SAMPLE_CAPACITY {
            self.samples.pop_front();
        }
        self.samples.push_back(Sample {
            direction,
            tick_ms,
            stream,
            pkt_flags,
            len: raw.len(),
            prefix: raw[..raw.len().min(SUMMARY_PREFIX_BYTES)].to_vec(),
        });
        Ok(())
    }

    /// Строка о возможностях адаптера из `HelloAck` (или пометка об отсутствии).
    pub fn caps_line(&self) -> String {
        match &self.hello_ack {
            Some(info) => format!(
                "hello_ack: protocol={} abi={} caps={} host_pid={} generation={} session={:08x} hwnd=0x{:x}",
                info.protocol,
                info.abi,
                caps_to_string(info.capabilities),
                info.host_pid,
                info.generation,
                info.session_id,
                info.hwnd
            ),
            None => "hello_ack: НЕ ПОЛУЧЕН (адаптер не ответил на Hello)".to_owned(),
        }
    }

    /// Многострочная сводка прогона.
    pub fn format_summary(&self, opts: &Options) -> String {
        let mut out = String::new();
        out.push_str(&format!("probe: watch pid={}\n", opts.pid));
        out.push_str(&self.caps_line());
        out.push('\n');
        out.push_str(&format!(
            "traffic: packet_in={} ({} байт) packet_out={} ({} байт)\n",
            self.packet_in, self.in_bytes, self.packet_out, self.out_bytes
        ));
        out.push_str(&format!(
            "events: window={} session={} pings={} pongs={} rtt_ms={}\n",
            self.window_events,
            self.session_states,
            self.pings_sent,
            self.pongs,
            self.last_rtt_ms
                .map(|rtt| rtt.to_string())
                .unwrap_or_else(|| "?".to_owned())
        ));
        out.push_str(&format!(
            "errors: errors={} decode_errors={}{}\n",
            self.errors,
            self.decode_errors,
            self.last_error
                .as_ref()
                .map(|msg| format!(" last=\"{msg}\""))
                .unwrap_or_default()
        ));

        if !self.samples.is_empty() {
            out.push_str(&format!("last {} packets:\n", self.samples.len()));
            for sample in &self.samples {
                out.push_str(&format!(
                    "  {:>3} t={} stream={} flags=0x{:02x} len={} prefix={}\n",
                    sample.direction,
                    sample.tick_ms,
                    stream_name(sample.stream),
                    sample.pkt_flags,
                    sample.len,
                    hex(&sample.prefix),
                ));
            }
        }
        out
    }

    /// Однострочная сводка в формате JSON.
    pub fn to_json(&self, opts: &Options) -> String {
        let (caps, hello_present) = match &self.hello_ack {
            Some(info) => (info.capabilities, true),
            None => (0, false),
        };
        format!(
            "{{\"status\":\"ok\",\"command\":\"watch\",\"pid\":{},\"hello_ack\":{},\
\"capabilities\":{},\"packet_in\":{},\"packet_out\":{},\"in_bytes\":{},\"out_bytes\":{},\
\"window_events\":{},\"session_states\":{},\"pings\":{},\"pongs\":{},\"rtt_ms\":{},\
\"errors\":{},\"decode_errors\":{}}}",
            opts.pid,
            hello_present,
            caps,
            self.packet_in,
            self.packet_out,
            self.in_bytes,
            self.out_bytes,
            self.window_events,
            self.session_states,
            self.pings_sent,
            self.pongs,
            self.last_rtt_ms
                .map(|rtt| rtt.to_string())
                .unwrap_or_else(|| "null".to_owned()),
            self.errors,
            self.decode_errors,
        )
    }
}

/// Транспорт кадров: одна запись — одно сообщение, одно чтение — одно сообщение.
///
/// Абстракция нужна, чтобы ядро наблюдения тестировалось на хосте без пайпа
/// (см. тесты модуля и `INV-GL-24`).
pub trait Transport {
    /// Отправляет кадр как одно сообщение.
    fn send(&mut self, frame: &[u8]) -> io::Result<()>;
    /// Читает одно сообщение в `out` (очищая его). Возвращает число прочитанных
    /// байт; `0` означает закрытие канала. Отсутствие данных сейчас выражается
    /// ошибкой с `raw_os_error() == Some(`[`ERROR_NO_DATA`]`)`.
    fn recv(&mut self, out: &mut Vec<u8>) -> io::Result<usize>;
}

/// Гоняет наблюдение по транспорту и возвращает накопленную статистику.
///
/// Отправляет `Hello`, затем читает кадры до истечения `--duration-ms`, до
/// `--max-packets` или до закрытия канала. Периодически шлёт `Ping`.
pub fn run_watch<T: Transport>(
    transport: &mut T,
    opts: &Options,
    mut dump: Option<&mut dyn Write>,
) -> io::Result<WatchStats> {
    let mut stats = WatchStats::default();
    let start = now_ms();
    let mut seq: u32 = 1;
    let mut next_ping = start.saturating_add(opts.ping_ms);

    let hello = Message::Hello {
        client_protocol: PROTOCOL_VERSION,
        client_abi: ABI_VERSION,
        client_flags: 0,
        client_pid: std::process::id(),
    };
    transport.send(&encode(&hello, seq)?)?;

    let mut buf = Vec::with_capacity(MAX_FRAME_LEN);
    loop {
        if let Some(limit) = opts.duration_ms
            && now_ms().saturating_sub(start) >= limit
        {
            break;
        }

        if opts.ping_ms > 0 && now_ms() >= next_ping {
            seq = seq.wrapping_add(1);
            let tick = now_ms();
            let ping = Message::Ping {
                client_tick_ms: tick,
            };
            transport.send(&encode(&ping, seq)?)?;
            stats.pings_sent += 1;
            next_ping = now_ms().saturating_add(opts.ping_ms);
        }

        match transport.recv(&mut buf) {
            Ok(0) => break,
            Ok(_) => match Message::decode_frame(&buf) {
                Ok((_header, msg)) => {
                    let stop = match dump.as_mut() {
                        Some(writer) => stats.on_message(&msg, opts, Some(&mut **writer))?,
                        None => stats.on_message(&msg, opts, None)?,
                    };
                    if stop {
                        break;
                    }
                }
                Err(err) => {
                    stats.decode_errors += 1;
                    stats.last_error = Some(err.to_string());
                }
            },
            Err(err) if err.raw_os_error() == Some(ERROR_NO_DATA) => {
                thread_sleep(Duration::from_millis(5));
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread_sleep(Duration::from_millis(5));
            }
            Err(err) => return Err(err),
        }
    }

    Ok(stats)
}

fn encode(msg: &Message, seq: u32) -> io::Result<Vec<u8>> {
    msg.encode_frame(0, seq)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))
}

/// Открывает файл дампа для записи.
pub fn open_dump(path: &Path) -> io::Result<BufWriter<File>> {
    let file = File::create(path)?;
    Ok(BufWriter::new(file))
}

fn thread_sleep(d: Duration) {
    std::thread::sleep(d);
}

/// Имя потока пакетов для строки лога.
fn stream_name(stream: StreamKind) -> &'static str {
    match stream {
        StreamKind::Unknown => "unknown",
        StreamKind::Login => "login",
        StreamKind::Game => "game",
    }
}

/// Человекочитаемое перечисление установленных возможностей.
pub fn caps_to_string(caps: u32) -> String {
    let mut parts = Vec::new();
    if caps & ghostline_proto::CAP_WINDOW_EVENTS != 0 {
        parts.push("window");
    }
    if caps & ghostline_proto::CAP_VISIBLE_MARKER != 0 {
        parts.push("marker");
    }
    if caps & ghostline_proto::CAP_PACKET_IN != 0 {
        parts.push("packet_in");
    }
    if caps & ghostline_proto::CAP_PACKET_OUT != 0 {
        parts.push("packet_out");
    }
    if caps & ghostline_proto::CAP_SEND_PACKET != 0 {
        parts.push("send_packet");
    }
    if parts.is_empty() {
        format!("0x{caps:08x}(none)")
    } else {
        format!("0x{caps:08x}({})", parts.join("|"))
    }
}

/// Нижний hex без разделителей — для строк дампа и сводки.
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
        out.push(char::from_digit((byte & 0x0F) as u32, 16).unwrap_or('0'));
    }
    out
}

/// Монотонные миллисекунды от первого обращения — единая шкала для probe.
pub fn now_ms() -> u64 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed().as_millis() as u64
}

pub mod pipe;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Транспорт-заглушка: отдаёт заранее заданные кадры и копит отправленные.
    #[derive(Default)]
    struct MockTransport {
        incoming: VecDeque<Vec<u8>>,
        sent: Vec<Vec<u8>>,
    }

    impl Transport for MockTransport {
        fn send(&mut self, frame: &[u8]) -> io::Result<()> {
            self.sent.push(frame.to_vec());
            Ok(())
        }

        fn recv(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
            match self.incoming.pop_front() {
                Some(frame) => {
                    out.clear();
                    out.extend_from_slice(&frame);
                    Ok(frame.len())
                }
                None => Err(io::Error::from_raw_os_error(ERROR_NO_DATA)),
            }
        }
    }

    fn opts_example() -> Options {
        parse_args(
            &["watch", "--pid", "4242"]
                .into_iter()
                .map(String::from)
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    #[test]
    fn parses_watch_with_defaults() {
        let opts = opts_example();
        assert_eq!(opts.command, Command::Watch);
        assert_eq!(opts.pid, 4242);
        assert_eq!(opts.dump, PathBuf::from("ghostline-watch-4242.log"));
        assert_eq!(opts.ping_ms, 1000);
        assert!(opts.duration_ms.is_none());
    }

    #[test]
    fn rejects_unknown_and_missing() {
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["typo".to_owned()]).is_err());
        assert!(parse_args(&["watch".to_owned()]).is_err());
        let bad = ["watch", "--pid", "0"]
            .map(String::from)
            .to_vec();
        assert!(parse_args(&bad).is_err());
    }

    #[test]
    fn full_flags_are_parsed() {
        let args = [
            "watch",
            "--pid",
            "77",
            "--dump",
            "d.log",
            "--duration-ms",
            "5000",
            "--max-packets",
            "10",
            "--ping-ms",
            "250",
            "--json",
        ]
        .map(String::from)
        .to_vec();
        let opts = parse_args(&args).unwrap();
        assert_eq!(opts.dump, PathBuf::from("d.log"));
        assert_eq!(opts.duration_ms, Some(5000));
        assert_eq!(opts.max_packets, Some(10));
        assert_eq!(opts.ping_ms, 250);
        assert!(opts.json);
    }

    #[test]
    fn watch_sends_hello_then_collects_packets_until_limit() {
        let mut transport = MockTransport::default();
        let hello_ack = Message::HelloAck {
            protocol: PROTOCOL_VERSION,
            abi: ABI_VERSION,
            capabilities: ghostline_proto::CAP_PACKET_IN | ghostline_proto::CAP_WINDOW_EVENTS,
            host_pid: 99,
            generation: 1,
            session_id: 0xABCD,
            hwnd: 0x100,
        };
        transport
            .incoming
            .push_back(hello_ack.encode_frame(0, 0).unwrap());
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 5,
                stream: StreamKind::Game,
                pkt_flags: ghostline_proto::PKT_DECRYPTED,
                raw: vec![0x03, 0x00, 0x38],
            }
            .encode_frame(0, 1)
            .unwrap(),
        );
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 6,
                stream: StreamKind::Game,
                pkt_flags: ghostline_proto::PKT_DECRYPTED,
                raw: vec![0x04, 0x00, 0x01, 0x00],
            }
            .encode_frame(0, 2)
            .unwrap(),
        );

        let mut opts = opts_example();
        opts.max_packets = Some(2);
        opts.ping_ms = 0;

        let mut dump = Vec::new();
        let stats = run_watch(&mut transport, &opts, Some(&mut dump)).unwrap();

        assert_eq!(stats.packet_in, 2);
        assert!(stats.hello_ack.is_some());
        assert_eq!(stats.hello_ack.as_ref().unwrap().capabilities, 5);
        // Первый кадр — Hello с корректным magic.
        assert_eq!(&transport.sent[0][0..2], &[0x01, 0x25]);
        let dump_text = String::from_utf8(dump).unwrap();
        assert!(dump_text.contains("IN stream=game"));
        assert!(dump_text.contains("len=3 hex=030038"));

        let summary = stats.format_summary(&opts);
        assert!(summary.contains("packet_in=2"));
        assert!(summary.contains("packet_in"));
        let json = stats.to_json(&opts);
        assert!(json.contains("\"packet_in\":2"));
    }

    #[test]
    fn caps_string_lists_known_flags() {
        let s = caps_to_string(ghostline_proto::CAP_PACKET_IN | ghostline_proto::CAP_SEND_PACKET);
        assert!(s.contains("packet_in"));
        assert!(s.contains("send_packet"));
        assert_eq!(caps_to_string(0), "0x00000000(none)");
    }
}
