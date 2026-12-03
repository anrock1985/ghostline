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
//!
//! # Один абсолютный дедлайн
//!
//! Наблюдение ограничено **одним** абсолютным временем окончания (дедлайн,
//! [`run_watch`]). И отправка кадра, и ожидание чтения получают этот дедлайн,
//! поэтому цикл не может «застрять» в блокирующей операции и перешагнуть
//! заданную длительность. Именно этот дефект — запрос 60 000 мс, а фактическое
//! время около 128 000 мс — зафиксирован прогоном 16576
//! (`docs/stage1/11-watch-acceptance-fix-plan.md`, шаг 4). Следующее
//! пробуждение — ближайшее из дедлайна, срока очередного `Ping` и готовности
//! операции.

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

/// `ERROR_BROKEN_PIPE` — канал закрыт другой стороной.
pub const ERROR_BROKEN_PIPE: i32 = 109;

/// `ERROR_PIPE_NOT_CONNECTED` — канал не подключён (тоже конец канала).
pub const ERROR_PIPE_NOT_CONNECTED: i32 = 233;

/// `ERROR_IO_PENDING` — overlapped-операция ещё не завершена.
pub const ERROR_IO_PENDING: i32 = 997;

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

/// Причина штатного завершения наблюдения.
///
/// Ошибку процесса, формата отчёта, записи дампа или транспорта нельзя выдавать
/// за штатное завершение: такие случаи выражаются [`WatchStats::fatal_error`] и
/// ненулевым кодом процесса (`docs/stage1/11-watch-acceptance-fix-plan.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StopReason {
    /// Истёк срок наблюдения (`--duration-ms`).
    #[default]
    DurationElapsed,
    /// Достигнут предел пакетов (`--max-packets`).
    PacketLimit,
    /// Канал закрыт другой стороной.
    PeerClosed,
}

impl StopReason {
    /// Текстовое имя причины для отчёта.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DurationElapsed => "duration_elapsed",
            Self::PacketLimit => "packet_limit",
            Self::PeerClosed => "peer_closed",
        }
    }
}

/// Накопленная статистика наблюдения и контекст прогона.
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
    /// Причина штатного завершения; значима только при пустом `fatal_error`.
    pub stop_reason: StopReason,
    /// Запрошенная длительность (`--duration-ms`), иначе `None`.
    pub requested_ms: Option<u64>,
    /// Установление канала до начала наблюдения.
    pub connect_ms: u64,
    /// Фактическое время наблюдения от отправки `Hello` до выхода из цикла.
    pub elapsed_ms: u64,
    /// Время от последнего прочитанного кадра до завершения наблюдения.
    pub close_ms: u64,
    /// Неустранимая ошибка прогона: сбой записи дампа или транспорта. Непустое
    /// значение означает `status="error"` и ненулевой код процесса.
    pub fatal_error: Option<String>,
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
        out.push_str(&format!(
            "run: stop_reason={} requested_ms={} elapsed_ms={} connect_ms={} close_ms={}\n",
            self.stop_reason.as_str(),
            self.requested_ms
                .map(|ms| ms.to_string())
                .unwrap_or_else(|| "?".to_owned()),
            self.elapsed_ms,
            self.connect_ms,
            self.close_ms,
        ));
        if let Some(err) = &self.fatal_error {
            out.push_str(&format!("fatal_error: {err}\n"));
        }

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
    ///
    /// Поля `host_pid`, `protocol`, `abi`, `generation`, `session_id` берутся
    /// **только** из `HelloAck`; при отсутствии ответа они равны `null`, а не
    /// числам из аргументов запуска. При неустранимой ошибке `status="error"`
    /// и заполнено поле `message`, но успевшие счётчики сохраняются.
    pub fn to_json(&self, opts: &Options) -> String {
        let status = if self.fatal_error.is_some() {
            "error"
        } else {
            "ok"
        };
        let (protocol, abi, capabilities, host_pid, generation, session_id) = match &self.hello_ack {
            Some(info) => (
                info.protocol.to_string(),
                info.abi.to_string(),
                info.capabilities.to_string(),
                info.host_pid.to_string(),
                info.generation.to_string(),
                info.session_id.to_string(),
            ),
            None => (
                "null".to_owned(),
                "null".to_owned(),
                "null".to_owned(),
                "null".to_owned(),
                "null".to_owned(),
                "null".to_owned(),
            ),
        };
        let rtt = self
            .last_rtt_ms
            .map(|rtt| rtt.to_string())
            .unwrap_or_else(|| "null".to_owned());
        let requested = self
            .requested_ms
            .map(|ms| ms.to_string())
            .unwrap_or_else(|| "null".to_owned());
        let message = match &self.fatal_error {
            Some(text) => format!(",\"message\":\"{}\"", escape_json(text)),
            None => String::new(),
        };
        format!(
            "{{\"status\":\"{status}\",\"command\":\"watch\",\"pid\":{},\"hello_ack\":{},\
\"protocol\":{protocol},\"abi\":{abi},\"capabilities\":{capabilities},\"host_pid\":{host_pid},\
\"generation\":{generation},\"session_id\":{session_id},\"packet_in\":{},\"packet_out\":{},\
\"in_bytes\":{},\"out_bytes\":{},\"window_events\":{},\"session_states\":{},\"pings\":{},\
\"pongs\":{},\"rtt_ms\":{rtt},\"errors\":{},\"decode_errors\":{},\"requested_ms\":{requested},\
\"elapsed_ms\":{},\"connect_ms\":{},\"close_ms\":{},\"stop_reason\":\"{}\"{message}}}",
            opts.pid,
            self.hello_ack.is_some(),
            self.packet_in,
            self.packet_out,
            self.in_bytes,
            self.out_bytes,
            self.window_events,
            self.session_states,
            self.pings_sent,
            self.pongs,
            self.errors,
            self.decode_errors,
            self.elapsed_ms,
            self.connect_ms,
            self.close_ms,
            self.stop_reason.as_str(),
        )
    }
}

/// Escapes a string for inclusion in a JSON document (probe report).
fn escape_json(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c => out.push(c),
        }
    }
    out
}

/// Транспорт кадров: одна запись — одно сообщение, одно чтение — одно сообщение.
///
/// Абстракция нужна, чтобы ядро наблюдения тестировалось на хосте без пайпа
/// (см. тесты модуля и `INV-GL-24`).
///
/// Каждая операция получает **абсолютный** `deadline` (общий дедлайн прогона):
/// реализация обязана прекратить блокирующее ожидание к этому моменту и вернуть
/// [`io::ErrorKind::TimedOut`] или [`io::ErrorKind::WouldBlock`]. Так один
/// медленный `send` не может «съесть» окно наблюдения
/// (`docs/stage1/11-watch-acceptance-fix-plan.md`, шаг 4).
pub trait Transport {
    /// Отправляет кадр как одно сообщение, не позже `deadline`.
    fn send(&mut self, frame: &[u8], deadline: Option<Instant>) -> io::Result<()>;
    /// Читает одно сообщение в `out` (очищая его) до `deadline`. Возвращает
    /// число прочитанных байт; `0` означает закрытие канала. Отсутствие данных
    /// сейчас выражается ошибкой `WouldBlock`/`TimedOut` либо `ERROR_NO_DATA`.
    fn recv(&mut self, out: &mut Vec<u8>, deadline: Option<Instant>) -> io::Result<usize>;
}

/// Следующее пробуждение цикла: ближайшее из дедлайна и срока `Ping`.
fn next_wakeup(deadline: Option<Instant>, next_ping: Option<Instant>) -> Option<Instant> {
    match (deadline, next_ping) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Гоняет наблюдение по транспорту и возвращает накопленную статистику.
///
/// Отправляет `Hello`, затем читает кадры до истечения `--duration-ms`, до
/// `--max-packets` или до закрытия канала. Периодически шлёт `Ping`.
///
/// Дедлайн — **одно** абсолютное время, вычисленное до отправки `Hello`; оно
/// передаётся и в отправку, и в чтение, поэтому фактическое время наблюдения
/// не превышает запрошенное (`docs/stage1/11-watch-acceptance-fix-plan.md`,
/// шаг 4). Транспортная ошибка не считается штатным завершением: она попадает
/// в [`WatchStats::fatal_error`], а прогон завершается со статусом `error`.
pub fn run_watch<T: Transport>(
    transport: &mut T,
    opts: &Options,
    mut dump: Option<&mut dyn Write>,
) -> io::Result<WatchStats> {
    let mut stats = WatchStats {
        requested_ms: opts.duration_ms,
        ..WatchStats::default()
    };
    let start = Instant::now();
    let deadline = opts.duration_ms.map(|ms| start + Duration::from_millis(ms));

    let mut seq: u32 = 1;
    let mut next_ping = (opts.ping_ms > 0).then(|| start + Duration::from_millis(opts.ping_ms));

    let hello = Message::Hello {
        client_protocol: PROTOCOL_VERSION,
        client_abi: ABI_VERSION,
        client_flags: 0,
        client_pid: std::process::id(),
    };
    if let Err(err) = transport.send(&encode(&hello, seq)?, deadline) {
        stats.fatal_error = Some(format!("отправка Hello: {err}"));
        stats.elapsed_ms = start.elapsed().as_millis() as u64;
        return Ok(stats);
    }

    let mut buf = Vec::with_capacity(MAX_FRAME_LEN);
    let mut last_frame: Option<Instant> = None;
    loop {
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            stats.stop_reason = StopReason::DurationElapsed;
            break;
        }

        if let Some(ping_at) = next_ping
            && Instant::now() >= ping_at
        {
            seq = seq.wrapping_add(1);
            let tick = now_ms();
            let ping = Message::Ping {
                client_tick_ms: tick,
            };
            if let Err(err) = transport.send(&encode(&ping, seq)?, deadline) {
                stats.fatal_error = Some(format!("отправка Ping: {err}"));
                break;
            }
            stats.pings_sent += 1;
            next_ping = Some(Instant::now() + Duration::from_millis(opts.ping_ms));
        }

        let wake = next_wakeup(deadline, next_ping);
        match transport.recv(&mut buf, wake) {
            Ok(0) => {
                stats.stop_reason = StopReason::PeerClosed;
                break;
            }
            Ok(_) => {
                let mut stop = false;
                match Message::decode_frame(&buf) {
                    Ok((_header, msg)) => {
                        let outcome = match dump.as_mut() {
                            Some(writer) => stats.on_message(&msg, opts, Some(&mut **writer)),
                            None => stats.on_message(&msg, opts, None),
                        };
                        match outcome {
                            Ok(limit_reached) => stop = limit_reached,
                            Err(err) => {
                                stats.fatal_error = Some(format!("запись дампа: {err}"));
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        stats.decode_errors += 1;
                        stats.last_error = Some(err.to_string());
                    }
                }
                last_frame = Some(Instant::now());
                if stop {
                    stats.stop_reason = StopReason::PacketLimit;
                    break;
                }
            }
            Err(err) if err.raw_os_error() == Some(ERROR_NO_DATA) => {
                let _ = err;
            }
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                let _ = err;
            }
            Err(err) if err.raw_os_error() == Some(ERROR_BROKEN_PIPE) => {
                stats.stop_reason = StopReason::PeerClosed;
                break;
            }
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_NOT_CONNECTED) => {
                stats.stop_reason = StopReason::PeerClosed;
                break;
            }
            Err(err) => {
                stats.fatal_error = Some(format!("чтение канала: {err}"));
                break;
            }
        }
    }

    stats.elapsed_ms = start.elapsed().as_millis() as u64;
    // `close_ms` — сколько времени прошло от последнего принятого кадра до
    // завершения наблюдения: по нему видно «молчание» канала в конце окна.
    stats.close_ms = match last_frame {
        Some(at) => at.elapsed().as_millis() as u64,
        None => stats.elapsed_ms,
    };

    // Итоговый сброс дампа — тоже часть прогона: ошибка записи на диск делает
    // результат недостоверным и должна быть возвращена вызывающему
    // (`docs/stage1/11-watch-acceptance-fix-plan.md`, шаг 1.5), даже если все
    // пакеты уже посчитаны.
    if let Some(writer) = dump.as_mut()
        && let Err(err) = writer.flush()
        && stats.fatal_error.is_none()
    {
        stats.fatal_error = Some(format!("сброс дампа: {err}"));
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
    ///
    /// По умолчанию пустая очередь даёт `ERROR_NO_DATA` (повтор). `peer_closed`
    /// переключает на EOF (`ERROR_BROKEN_PIPE`), `fatal_read` — на неустранимую
    /// ошибку, `send_delay` моделирует задержанную запись.
    #[derive(Default)]
    struct MockTransport {
        incoming: VecDeque<Vec<u8>>,
        sent: Vec<Vec<u8>>,
        peer_closed: bool,
        fatal_read: Option<i32>,
        send_delay: Option<Duration>,
    }

    impl Transport for MockTransport {
        fn send(&mut self, frame: &[u8], _deadline: Option<Instant>) -> io::Result<()> {
            if let Some(delay) = self.send_delay {
                std::thread::sleep(delay);
            }
            self.sent.push(frame.to_vec());
            Ok(())
        }

        fn recv(&mut self, out: &mut Vec<u8>, _deadline: Option<Instant>) -> io::Result<usize> {
            if let Some(code) = self.fatal_read {
                return Err(io::Error::from_raw_os_error(code));
            }
            match self.incoming.pop_front() {
                Some(frame) => {
                    out.clear();
                    out.extend_from_slice(&frame);
                    Ok(frame.len())
                }
                None if self.peer_closed => Ok(0),
                None => Err(io::Error::from_raw_os_error(ERROR_NO_DATA)),
            }
        }
    }

    /// `Write`, который успешно принимает записи, но падает на `flush()`.
    struct FailingFlushWriter;

    impl Write for FailingFlushWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flush отказал"))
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

        assert_eq!(stats.stop_reason, StopReason::PacketLimit);
        assert!(stats.fatal_error.is_none());

        let summary = stats.format_summary(&opts);
        assert!(summary.contains("packet_in=2"));
        assert!(summary.contains("packet_in"));
        let json = stats.to_json(&opts);
        assert!(json.contains("\"packet_in\":2"));
        assert!(json.contains("\"status\":\"ok\""));
    }

    #[test]
    fn watch_stops_on_eof_with_peer_closed() {
        let mut transport = MockTransport {
            peer_closed: true,
            ..MockTransport::default()
        };
        let mut opts = opts_example();
        opts.ping_ms = 0;

        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert_eq!(stats.stop_reason, StopReason::PeerClosed);
        assert!(stats.fatal_error.is_none());
    }

    #[test]
    fn watch_stops_on_duration_with_duration_elapsed() {
        let mut transport = MockTransport::default();
        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.duration_ms = Some(30);

        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert_eq!(stats.stop_reason, StopReason::DurationElapsed);
        // Фактическое время не должно превышать запрошенный дедлайн заметно
        // (допуск на планировщик).
        assert!(stats.elapsed_ms < 250, "elapsed_ms={}", stats.elapsed_ms);
        assert_eq!(stats.requested_ms, Some(30));
    }

    #[test]
    fn watch_reports_transport_error_as_fatal_not_success() {
        let mut transport = MockTransport {
            fatal_read: Some(5),
            ..MockTransport::default()
        };
        let mut opts = opts_example();
        opts.ping_ms = 0;

        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert!(stats.fatal_error.is_some());
        let json = stats.to_json(&opts);
        assert!(json.contains("\"status\":\"error\""));
        assert!(json.contains("\"message\""));
    }

    #[test]
    fn watch_reports_dump_flush_error_as_fatal() {
        let mut transport = MockTransport::default();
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
        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.max_packets = Some(1);

        let mut writer = FailingFlushWriter;
        let stats = run_watch(&mut transport, &opts, Some(&mut writer)).unwrap();
        assert!(stats.fatal_error.is_some());
        assert_eq!(stats.packet_in, 1);
        assert!(stats.to_json(&opts).contains("\"status\":\"error\""));
    }

    #[test]
    fn watch_deadline_is_not_exceeded_by_slow_send() {
        // Задержанная запись Ping не должна растягивать окно: дедлайн остаётся
        // общим для отправки и чтения (регресс прогона 16576, шаг 4).
        let mut transport = MockTransport {
            send_delay: Some(Duration::from_millis(40)),
            ..MockTransport::default()
        };
        let mut opts = opts_example();
        opts.duration_ms = Some(50);
        opts.ping_ms = 1;

        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert!(
            stats.elapsed_ms < 400,
            "дедлайн нарушен: elapsed_ms={}",
            stats.elapsed_ms
        );
    }

    #[test]
    fn json_null_fields_when_no_hello_ack() {
        let opts = opts_example();
        let stats = WatchStats::default();
        let json = stats.to_json(&opts);
        assert!(json.contains("\"host_pid\":null"));
        assert!(json.contains("\"protocol\":null"));
        assert!(json.contains("\"session_id\":null"));
        assert!(json.contains("\"stop_reason\":\"duration_elapsed\""));
        assert!(json.contains("\"requested_ms\":null"));
    }

    #[test]
    fn caps_string_lists_known_flags() {
        let s = caps_to_string(ghostline_proto::CAP_PACKET_IN | ghostline_proto::CAP_SEND_PACKET);
        assert!(s.contains("packet_in"));
        assert!(s.contains("send_packet"));
        assert_eq!(caps_to_string(0), "0x00000000(none)");
    }
}
