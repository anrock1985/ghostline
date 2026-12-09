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
//! (`docs/stage1/14-decrypted-capture.md`, раздел 12). Следующее
//! пробуждение — ближайшее из дедлайна, срока очередного `Ping` и готовности
//! операции.

use ghostline_proto::{
    ABI_VERSION, ErrorCode, MAX_FRAME_LEN, Message, PROTOCOL_VERSION, SessionPhase, StreamKind,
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
    /// Идентификатор прогона, связанный с именами журнала и дампа.
    ///
    /// Задаётся пусковым сценарием (`--run-id <id>`), попадает в дамп, сводку и
    /// JSON, чтобы артефакты одного запуска связывались между собой (шаг 4.3
    /// плана 12). `None` — идентификатор не передан (ручной запуск).
    pub run_id: Option<String>,
    /// Включать сырые байты (`hex=`) в дамп и префиксы в сводку.
    ///
    /// **По умолчанию сырые байты пишутся для обоих потоков.** Дампы содержат
    /// реквизиты входа и ключи сессии, поэтому не публикуются и не попадают в
    /// репозиторий. Отключается флагом `--no-raw` — тогда остаются только
    /// метаданные: время, направление, флаг и длина.
    pub raw: bool,
    /// Кадр для однократной отправки `SendPacket`.
    ///
    /// Нужен для обязательного эхо-теста (`03` §7.3): probe отправляет те же
    /// байты, что клиент уже отправил сам, и по синтетическому `PacketOut` и
    /// ответу сервера подтверждает путь отправки. Стадия ожидания зависит от
    /// [`Self::send_stream`]: `Game` ждёт `InGame`, `Login` — вход до списка
    /// персонажей. `None` — режим только наблюдения (в игру ничего не уходит).
    pub send_hex: Option<Vec<u8>>,
    /// Соединение для `send_hex`: игровое (`InGame`) или авторизационное
    /// (`Login`). Задаётся `--send-stream login|game`, по умолчанию `Game`.
    pub send_stream: StreamKind,
}

impl Options {
    /// Путь дампа по умолчанию, если `--dump` не задан.
    pub fn default_dump(pid: u32) -> PathBuf {
        PathBuf::from(format!("ghostline-watch-{pid}.log"))
    }
}

/// Разбирает строку hex-байтов, допуская пробелы, `:` и `-` как разделители.
///
/// Используется `--send-hex`: человек копирует байты кадра из дампа, и формат
/// копии не должен требовать ручной чистки.
fn parse_hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    let mut digits = Vec::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_ascii_whitespace() || ch == ':' || ch == '-' {
            continue;
        }
        let digit = ch
            .to_digit(16)
            .ok_or_else(|| format!("--send-hex: не hex-цифра: {ch}"))?;
        digits.push(digit as u8);
    }
    if digits.is_empty() {
        return Err("--send-hex requires a value".to_owned());
    }
    if digits.len() % 2 != 0 {
        return Err("--send-hex requires an even number of hex digits".to_owned());
    }
    Ok(digits.chunks_exact(2).map(|pair| (pair[0] << 4) | pair[1]).collect())
}

/// Разбирает аргументы после имени программы.
///
/// Формат: `ghostline-probe watch --pid <PID> [--dump <file>] [--duration-ms <MS>]
/// [--max-packets <N>] [--ping-ms <MS>] [--send-hex <HEX>] [--json]`.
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
    let mut raw = true;
    let mut run_id: Option<String> = None;
    let mut send_hex: Option<Vec<u8>> = None;
    let mut send_stream = StreamKind::Game;

    let rest: Vec<&String> = iter.collect();
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            "--raw" => raw = true,
            "--no-raw" => raw = false,
            "--run-id" => {
                i += 1;
                let val = rest.get(i).ok_or("--run-id requires a value")?;
                if val.is_empty() || val.starts_with("--") {
                    return Err("--run-id requires a value".to_owned());
                }
                run_id = Some((*val).clone());
            }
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
            "--send-hex" => {
                i += 1;
                let val = rest.get(i).ok_or("--send-hex requires a value")?;
                if val.starts_with("--") {
                    return Err("--send-hex requires a value".to_owned());
                }
                send_hex = Some(parse_hex_bytes(val)?);
            }
            "--send-stream" => {
                i += 1;
                let val = rest.get(i).ok_or("--send-stream requires a value")?;
                send_stream = match val.as_str() {
                    "game" => StreamKind::Game,
                    "login" => StreamKind::Login,
                    other => return Err(format!("invalid --send-stream: {other}")),
                };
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
        raw,
        run_id,
        send_hex,
        send_stream,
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
/// ненулевым кодом процесса (`docs/stage1/14-decrypted-capture.md`).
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
    /// Последняя полученная стадия сессии и упорядоченная трасса переходов.
    pub session_phase: Option<SessionPhase>,
    pub session_trace: Vec<SessionPhase>,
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
    /// Длительность **закрытия транспорта** (освобождение дескриптора канала),
    /// измеряется вызывающим после [`run_watch`]. Отдельно от `close_ms`, чтобы
    /// не путать «молчание канала в конце окна» и «время собственно закрытия»
    /// (шаг 7.3 плана 12). `None` — не измерялось (тесты ядра).
    pub transport_close_ms: Option<u64>,
    /// Фактическое время наблюдения по **внешним** монотонным часам вокруг
    /// [`run_watch`], независимо от внутреннего `elapsed_ms`. Нужно, чтобы
    /// заметить превышение контрольного окна даже при зависшем системном
    /// завершении (шаг 7.4 плана 12). `None` — не измерялось (тесты ядра).
    pub external_elapsed_ms: Option<u64>,
    /// Неустранимая ошибка прогона: сбой записи дампа или транспорта. Непустое
    /// значение означает `status="error"` и ненулевой код процесса.
    pub fatal_error: Option<String>,
    /// Идентификатор прогона (`--run-id`); `None` — не передан.
    pub run_id: Option<String>,
    /// Сколько пакетных событий пришло **до** подтверждённого рукопожатия и было
    /// отброшено, не попав в дамп текущей сессии (шаг 6.2 плана 12).
    pub events_before_ack: u64,
    /// Длина `SendPacket`, которую probe отправил в мире (`None` — не
    /// отправляли).
    pub sent_packet: Option<usize>,
    /// Статус полученного `SendPacketAck` (`None` — подтверждения не было).
    pub send_ack: Option<u32>,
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
                // Сверяем версию протокола, ABI и PID владельца с ожидаемыми; при
                // расхождении закрываем соединение явной ошибкой (шаг 6.1).
                if let Err(reason) = Self::check_hello_ack(self.hello_ack.as_ref().unwrap(), opts) {
                    self.fatal_error = Some(reason);
                }
            }
            Message::Pong {
                client_tick_ms,
                bridge_tick_ms: _,
            } => {
                self.pongs += 1;
                self.last_rtt_ms = Some(now_ms().saturating_sub(*client_tick_ms));
            }
            Message::WindowEvent { .. } => self.window_events += 1,
            Message::SessionState { state, .. } => {
                self.session_states += 1;
                self.session_phase = Some(*state);
                // Трассу печатаем без повторов подряд: повторное объявление
                // текущей стадии (например, при подключении потребителя) не
                // является переходом.
                if self.session_trace.last() != Some(state) {
                    const MAX_TRACE: usize = 16;
                    if self.session_trace.len() == MAX_TRACE {
                        self.session_trace.remove(0);
                    }
                    self.session_trace.push(*state);
                }
            }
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
            Message::SendPacketAck { status, .. } => {
                // Транспортное подтверждение отправки — обязательное
                // доказательство эхо-теста (`03` §7.3, `§2.4.4`).
                self.send_ack = Some(*status);
            }
            Message::PacketIn {
                tick_ms,
                stream,
                pkt_flags,
                raw,
            } => {
                if self.hello_ack.is_none() {
                    // До подтверждённого рукопожатия события нового поколения не
                    // принимаются (шаг 6.2 плана 12).
                    self.events_before_ack += 1;
                } else {
                    self.packet_in += 1;
                    self.in_bytes += raw.len() as u64;
                    self.record_packet(
                        "IN",
                        *tick_ms,
                        *stream,
                        *pkt_flags,
                        raw,
                        dump,
                        opts.raw,
                    )?;
                }
            }
            Message::PacketOut {
                tick_ms,
                stream,
                pkt_flags,
                raw,
            } => {
                if self.hello_ack.is_none() {
                    self.events_before_ack += 1;
                } else {
                    self.packet_out += 1;
                    self.out_bytes += raw.len() as u64;
                    self.record_packet(
                        "OUT",
                        *tick_ms,
                        *stream,
                        *pkt_flags,
                        raw,
                        dump,
                        opts.raw,
                    )?;
                }
            }
            // Прочие сообщения в режиме наблюдения не важны.
            _ => {}
        }

        Ok(match opts.max_packets {
            Some(limit) => self.packet_in + self.packet_out >= limit,
            None => false,
        })
    }

    /// Проверяет поля `HelloAck` на совместимость с ожиданиями probe.
    ///
    /// При расхождении возвращает текст причины: соединение должно быть закрыто
    /// явной ошибкой до учёта событий (`INV-GL-28`, шаг 6.1 плана 12).
    pub fn check_hello_ack(info: &HelloInfo, opts: &Options) -> Result<(), String> {
        if info.protocol != PROTOCOL_VERSION {
            return Err(format!(
                "несовместимая версия протокола: ожидалась {PROTOCOL_VERSION}, получена {}",
                info.protocol
            ));
        }
        if info.abi != ABI_VERSION {
            return Err(format!(
                "несовместимый ABI: ожидался {ABI_VERSION}, получен {}",
                info.abi
            ));
        }
        // PID владельца пайпа. У адаптера это PID процесса l2 (совпадает с
        // `opts.pid`); проверяем оба, чтобы поймать и чужой канал, и чужой ответ.
        if info.host_pid != opts.pid && info.host_pid != std::process::id() {
            return Err(format!(
                "чужой host_pid в HelloAck: ожидался {} (или свой {}), получен {}",
                opts.pid,
                std::process::id(),
                info.host_pid
            ));
        }
        Ok(())
    }

    fn record_packet(
        &mut self,
        direction: &'static str,
        tick_ms: u64,
        stream: StreamKind,
        pkt_flags: u8,
        raw: &[u8],
        dump: Option<&mut dyn Write>,
        include_raw: bool,
    ) -> io::Result<()> {
        // Сырые байты пишутся по умолчанию. `--no-raw` оставляет только
        // метаданные: время, направление, флаг и длину.
        if let Some(writer) = dump {
            if include_raw {
                writeln!(
                    writer,
                    "t={tick_ms} {direction} stream={} flags=0x{pkt_flags:02x} len={} hex={}",
                    stream_name(stream),
                    raw.len(),
                    hex(raw)
                )?;
            } else {
                writeln!(
                    writer,
                    "t={tick_ms} {direction} stream={} flags=0x{pkt_flags:02x} len={}",
                    stream_name(stream),
                    raw.len(),
                )?;
            }
        }

        if self.samples.len() >= SAMPLE_CAPACITY {
            self.samples.pop_front();
        }
        let prefix = if include_raw {
            raw[..raw.len().min(SUMMARY_PREFIX_BYTES)].to_vec()
        } else {
            Vec::new()
        };
        self.samples.push_back(Sample {
            direction,
            tick_ms,
            stream,
            pkt_flags,
            len: raw.len(),
            prefix,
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
        out.push_str(&format!(
            "probe: watch pid={} version={}\n",
            opts.pid,
            env!("CARGO_PKG_VERSION")
        ));
        out.push_str(&self.caps_line());
        out.push('\n');
        out.push_str(&format!(
            "run_id: {}\n",
            self.run_id.as_deref().unwrap_or("(не задан)")
        ));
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
        if !self.session_trace.is_empty() {
            let trace: Vec<&str> = self
                .session_trace
                .iter()
                .map(|phase| session_phase_name(*phase))
                .collect();
            out.push_str(&format!("session: {}\n", trace.join(" -> ")));
        }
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
        if let Some(ms) = self.transport_close_ms {
            out.push_str(&format!(
                "transport_close_ms: {ms} (от последнего кадра до освобождения канала)\n"
            ));
        }
        if let Some(ms) = self.external_elapsed_ms {
            let verdict = match self.requested_ms {
                Some(requested) if ms > requested.saturating_add(1000) => {
                    " (ПРЕВЫШЕНИЕ контрольного окна по внешним часам)"
                }
                _ => "",
            };
            out.push_str(&format!("external_elapsed_ms: {ms}{verdict}\n"));
        }
        if let Some(err) = &self.fatal_error {
            out.push_str(&format!("fatal_error: {err}\n"));
        }
        if self.events_before_ack > 0 {
            out.push_str(&format!(
                "events_before_ack: {} (отброшены до рукопожатия)\n",
                self.events_before_ack
            ));
        }
        if let Some(len) = self.sent_packet {
            let ack = self
                .send_ack
                .map(|status| status.to_string())
                .unwrap_or_else(|| "no-ack".to_owned());
            out.push_str(&format!("send: frame_len={len} ack_status={ack}\n"));
        } else if opts.send_hex.is_some() {
            // Кадр не ушёл: обычно прогон закончился до нужной стадии или канал
            // отправки не объявился. Стадия объясняет, чего не хватило.
            let phase = self
                .session_phase
                .map(session_phase_name)
                .unwrap_or("unknown");
            let expected = match opts.send_stream {
                StreamKind::Login => "Login",
                _ => "InGame",
            };
            out.push_str(&format!(
                "send: не отправлен (нужна стадия {expected}, текущая {phase})\n"
            ));
        }

        if !self.samples.is_empty() {
            out.push_str(&format!("last {} packets:\n", self.samples.len()));
            for sample in &self.samples {
                let prefix = if sample.prefix.is_empty() {
                    String::new()
                } else {
                    format!(" prefix={}", hex(&sample.prefix))
                };
                out.push_str(&format!(
                    "  {:>3} t={} stream={} flags=0x{:02x} len={}{}\n",
                    sample.direction,
                    sample.tick_ms,
                    stream_name(sample.stream),
                    sample.pkt_flags,
                    sample.len,
                    prefix,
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
        let run_id = match &self.run_id {
            Some(id) => format!("\"{}\"", escape_json(id)),
            None => "null".to_owned(),
        };
        let session_phase = self
            .session_phase
            .map(|phase| (phase as u8).to_string())
            .unwrap_or_else(|| "null".to_owned());
        let sent_packet = self
            .sent_packet
            .map(|len| len.to_string())
            .unwrap_or_else(|| "null".to_owned());
        let send_ack = self
            .send_ack
            .map(|status| status.to_string())
            .unwrap_or_else(|| "null".to_owned());
        format!(
            "{{\"status\":\"{status}\",\"command\":\"watch\",\"version\":\"{}\",\"pid\":{},\
\"hello_ack\":{},\"protocol\":{protocol},\"abi\":{abi},\"capabilities\":{capabilities},\
\"host_pid\":{host_pid},\"generation\":{generation},\"session_id\":{session_id},\
\"session_phase\":{session_phase},\"packet_in\":{},\"packet_out\":{},\
\"in_bytes\":{},\"out_bytes\":{},\"window_events\":{},\"session_states\":{},\"pings\":{},\
\"pongs\":{},\"rtt_ms\":{rtt},\"errors\":{},\"decode_errors\":{},\"requested_ms\":{requested},\
\"elapsed_ms\":{},\"connect_ms\":{},\"close_ms\":{},\"stop_reason\":\"{}\",\"run_id\":{run_id},\
\"events_before_ack\":{},\"sent_packet\":{sent_packet},\"send_ack\":{send_ack},\
\"transport_close_ms\":{},\"external_elapsed_ms\":{}{message}}}",
            env!("CARGO_PKG_VERSION"),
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
            self.events_before_ack,
            self.transport_close_ms
                .map(|ms| ms.to_string())
                .unwrap_or_else(|| "null".to_owned()),
            self.external_elapsed_ms
                .map(|ms| ms.to_string())
                .unwrap_or_else(|| "null".to_owned()),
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
/// (`docs/stage1/14-decrypted-capture.md`, раздел 12).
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

/// Отправляет `Stop` и дочитывает ответ вместе с досланными наблюдениями.
///
/// Останавливается на `StopAck`, EOF, ошибке транспорта или по короткому
/// собственному дедлайну (500 мс). Присланные кадры учитываются обычным
/// [`WatchStats::on_message`], поэтому попавший в хвост `PacketIn`/`PacketOut`
/// не теряется.
fn drain_after_stop<T: Transport>(
    transport: &mut T,
    stats: &mut WatchStats,
    buf: &mut Vec<u8>,
    dump: &mut Option<&mut dyn Write>,
    opts: &Options,
    seq: u32,
) -> io::Result<()> {
    let stop = Message::Stop {
        reason: stats.stop_reason.as_str().to_owned(),
    };
    let deadline = Instant::now() + Duration::from_millis(500);
    if transport.send(&encode(&stop, seq)?, Some(deadline)).is_err() {
        return Ok(());
    }

    loop {
        if Instant::now() >= deadline {
            break;
        }
        match transport.recv(buf, Some(deadline)) {
            Ok(0) => break,
            Ok(_) => match Message::decode_frame(buf) {
                Ok((_header, msg)) => {
                    if matches!(msg, Message::StopAck { .. }) {
                        break;
                    }
                    let outcome = match dump.as_mut() {
                        Some(writer) => stats.on_message(&msg, opts, Some(&mut **writer)),
                        None => stats.on_message(&msg, opts, None),
                    };
                    if outcome.is_err() {
                        break;
                    }
                }
                Err(err) => {
                    stats.decode_errors += 1;
                    stats.last_error = Some(err.to_string());
                }
            },
            Err(err) if err.raw_os_error() == Some(ERROR_NO_DATA) => {}
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }
    }
    Ok(())
}

/// Гоняет наблюдение по транспорту и возвращает накопленную статистику.
///
/// Отправляет `Hello`, затем читает кадры до истечения `--duration-ms`, до
/// `--max-packets` или до закрытия канала. Периодически шлёт `Ping`.
/// Перед закрытием канала отправляет `Stop`, чтобы адаптер дослал хвост
/// накопленных наблюдений и не учёл его как потерянный.
///
/// Дедлайн — **одно** абсолютное время, вычисленное до отправки `Hello`; оно
/// передаётся и в отправку, и в чтение, поэтому фактическое время наблюдения
/// не превышает запрошенное (`docs/stage1/14-decrypted-capture.md`,
/// раздел 12). Транспортная ошибка не считается штатным завершением: она попадает
/// в [`WatchStats::fatal_error`], а прогон завершается со статусом `error`.
pub fn run_watch<T: Transport>(
    transport: &mut T,
    opts: &Options,
    mut dump: Option<&mut dyn Write>,
) -> io::Result<WatchStats> {
    let mut stats = WatchStats {
        requested_ms: opts.duration_ms,
        run_id: opts.run_id.clone(),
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
    let mut send_pending = opts.send_hex.clone();
    // Стадия и флаг кадра зависят от выбранного соединения: login-кадр
    // отправляется на входе до списка персонажей и обязан нести
    // `PKT_AUTH_STREAM`, игровой — только в мире.
    let send_phase = match opts.send_stream {
        StreamKind::Login => SessionPhase::Login,
        _ => SessionPhase::InGame,
    };
    let send_flags = if opts.send_stream == StreamKind::Login {
        ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM
    } else {
        ghostline_proto::PKT_DECRYPTED
    };
    let mut next_send_attempt = start;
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
                        // Несовместимый HelloAck (шаг 6.1): закрываем соединение
                        // явной ошибкой, не принимая события.
                        if stats.fatal_error.is_some() {
                            break;
                        }
                        // Эхо-тест (`03` §7.3): ровно один кадр, только в мире и
                        // когда канал отправки уже может его принять. До `InGame`
                        // адаптер отвечает `SESSION_NOT_READY`, до установки
                        // оконного насоса — `CAPABILITY_NOT_SUPPORTED`; оба отказа
                        // кадр в очередь не ставят, поэтому попытку повторяем.
                        let send_due = send_pending.is_some()
                            && stats.hello_ack.is_some()
                            && stats.session_phase == Some(send_phase)
                            && stats.send_ack.is_none()
                            && Instant::now() >= next_send_attempt;
                        if send_due
                            && let Some(raw) = send_pending.clone()
                        {
                            let payload_len = raw.len();
                            seq = seq.wrapping_add(1);
                            // Подтверждение и отказ приходят отдельными кадрами;
                            // повтор через секунду не дублирует кадр, потому что
                            // `SendPacketAck` останавливает отправку.
                            next_send_attempt = Instant::now() + Duration::from_millis(1000);
                            let frame = Message::SendPacket {
                                stream: opts.send_stream,
                                pkt_flags: send_flags,
                                raw,
                            };
                            match encode(&frame, seq) {
                                Ok(bytes) => match transport.send(&bytes, deadline) {
                                    Ok(()) => {
                                        stats.sent_packet = Some(payload_len);
                                    }
                                    Err(err) => {
                                        stats.fatal_error =
                                            Some(format!("отправка SendPacket: {err}"));
                                        break;
                                    }
                                },
                                Err(err) => {
                                    stats.fatal_error =
                                        Some(format!("кодирование SendPacket: {err}"));
                                    break;
                                }
                            }
                        }
                        // Явный отказ адаптера. Повторяем только отказы,
                        // связанные с ещё не готовым каналом: до `InGame` это
                        // `SESSION_NOT_READY`, до установки насоса —
                        // `CAPABILITY_NOT_SUPPORTED`. Неверная длина или стадия
                        // кадра повтором не лечатся, и такой кадр нужно
                        // исправлять, а не отправлять снова.
                        if let Message::Error { error_code, .. } = &msg
                            && send_pending.is_some()
                            && stats.send_ack.is_none()
                            && matches!(
                                *error_code,
                                code if code == ErrorCode::SessionNotReady as u32
                                    || code == ErrorCode::CapabilityNotSupported as u32
                            )
                        {
                            next_send_attempt = Instant::now() + Duration::from_millis(1000);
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

    // Штатный Stop до закрытия канала: адаптер досылает накопленные
    // наблюдения и только затем отвечает StopAck. Без Stop конец сеанса
    // (закрытие probe) превращал хвост очереди в учтённые потери — прогон
    // 0.1.193 дал IN=8 OUT=5 на завершении. Досыл идёт после расчёта
    // `elapsed_ms`, чтобы не раздувать окно наблюдения.
    if stats.fatal_error.is_none() && stats.hello_ack.is_some() {
        drain_after_stop(
            transport,
            &mut stats,
            &mut buf,
            &mut dump,
            opts,
            seq.wrapping_add(1),
        )?;
    }

    // `close_ms` — сколько времени прошло от последнего принятого кадра до
    // завершения наблюдения: по нему видно «молчание» канала в конце окна.
    stats.close_ms = match last_frame {
        Some(at) => at.elapsed().as_millis() as u64,
        None => stats.elapsed_ms,
    };

    // Итоговый сброс дампа — тоже часть прогона: ошибка записи на диск делает
    // результат недостоверным и должна быть возвращена вызывающему
    // (`docs/stage1/14-decrypted-capture.md`, раздел 12), даже если все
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

/// Имя стадии сессии для журнала и сводки probe.
fn session_phase_name(phase: SessionPhase) -> &'static str {
    match phase {
        SessionPhase::Disconnected => "Disconnected",
        SessionPhase::Login => "Login",
        SessionPhase::CharSelect => "CharSelect",
        SessionPhase::InGame => "InGame",
        SessionPhase::Closing => "Closing",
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

    fn opts_example_owned() -> Vec<String> {
        ["watch", "--pid", "4242"]
            .into_iter()
            .map(String::from)
            .collect()
    }

    /// Транспорт, который запоминает переданные дедлайны и имитирует ожидание
    /// с учётом остатка времени: «спит» не дольше дедлайна, затем отдаёт
    /// [`ERROR_NO_DATA`] (шаг 7.2 плана 12).
    ///
    /// Так проверяется, что один медленный `recv` не «съедает» окно: заглушка,
    /// игнорирующая дедлайн, раньше маскировала серьёзное превышение
    /// (тест с окном 50 мс и пределом 400 мс).
    #[derive(Default)]
    struct DeadlineRecordingTransport {
        recv_deadlines: Vec<Option<Instant>>,
        send_deadlines: Vec<Option<Instant>>,
    }

    impl Transport for DeadlineRecordingTransport {
        fn send(&mut self, _frame: &[u8], deadline: Option<Instant>) -> io::Result<()> {
            self.send_deadlines.push(deadline);
            Ok(())
        }

        fn recv(&mut self, out: &mut Vec<u8>, deadline: Option<Instant>) -> io::Result<usize> {
            self.recv_deadlines.push(deadline);
            // Имитируем ожидание: спим до дедлайна (не дальше), потом «нет данных».
            if let Some(dl) = deadline {
                let now = Instant::now();
                if dl > now {
                    std::thread::sleep(dl - now);
                }
            }
            out.clear();
            Err(io::Error::from_raw_os_error(ERROR_NO_DATA))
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
        parse_args(&opts_example_owned()).unwrap()
    }

    /// Кадр `HelloAck` с совместимыми версиями и ожидаемым `host_pid` (`4242`).
    fn valid_ack_frame() -> Vec<u8> {
        Message::HelloAck {
            protocol: PROTOCOL_VERSION,
            abi: ABI_VERSION,
            capabilities: 0x0f,
            host_pid: 4242,
            generation: 1,
            session_id: 0xABCD,
            hwnd: 1,
        }
        .encode_frame(0, 0)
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
    fn parses_send_hex_with_separators() {
        let args = ["watch", "--pid", "4242", "--send-hex", "0D:00-38  aa"]
            .map(String::from)
            .to_vec();
        let opts = parse_args(&args).unwrap();
        assert_eq!(opts.send_hex, Some(vec![0x0D, 0x00, 0x38, 0xAA]));
    }

    #[test]
    fn rejects_bad_send_hex() {
        for bad in ["", "0", "0g", "---"] {
            let args = ["watch", "--pid", "4242", "--send-hex", bad]
                .map(String::from)
                .to_vec();
            assert!(parse_args(&args).is_err(), "принят некорректный hex: {bad}");
        }
    }

    #[test]
    fn parses_send_stream_and_defaults_to_game() {
        let default = parse_args(&["watch", "--pid", "4242"].map(String::from).to_vec()).unwrap();
        assert_eq!(default.send_stream, StreamKind::Game);
        let login = parse_args(
            &[
                "watch",
                "--pid",
                "4242",
                "--send-stream",
                "login",
            ]
            .map(String::from)
            .to_vec(),
        )
        .unwrap();
        assert_eq!(login.send_stream, StreamKind::Login);
        let bad = parse_args(
            &[
                "watch",
                "--pid",
                "4242",
                "--send-stream",
                "other",
            ]
            .map(String::from)
            .to_vec(),
        );
        assert!(bad.is_err());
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
        transport.incoming.push_back(valid_ack_frame());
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
        opts.raw = true;

        let mut dump = Vec::new();
        let stats = run_watch(&mut transport, &opts, Some(&mut dump)).unwrap();

        assert_eq!(stats.packet_in, 2);
        assert!(stats.hello_ack.is_some());
        assert_eq!(stats.hello_ack.as_ref().unwrap().capabilities, 0x0f);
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
    fn watch_sends_one_packet_after_ack_and_records_ack() {
        let ack = Message::SendPacketAck {
            status: 0,
            bridge_tick_ms: 77,
        }
        .encode_frame(0, 3)
        .unwrap();
        let in_game = Message::SessionState {
            tick_ms: 1,
            state: SessionPhase::InGame,
            reason_code: 0,
        }
        .encode_frame(0, 2)
        .unwrap();
        let mut transport = MockTransport {
            peer_closed: true,
            ..MockTransport::default()
        };
        transport.incoming.push_back(valid_ack_frame());
        transport.incoming.push_back(in_game);
        transport.incoming.push_back(ack);

        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.send_hex = Some(vec![0x03, 0x00, 0x38]);

        let stats = run_watch(&mut transport, &opts, None).unwrap();

        // Первый кадр — Hello, второй — однократный SendPacket после `InGame`.
        assert!(transport.sent.len() >= 2);
        let packet = Message::decode_frame(&transport.sent[1]).unwrap().1;
        match packet {
            Message::SendPacket {
                stream,
                pkt_flags,
                raw,
            } => {
                assert_eq!(stream, StreamKind::Game);
                assert_eq!(pkt_flags, ghostline_proto::PKT_DECRYPTED);
                assert_eq!(raw, vec![0x03, 0x00, 0x38]);
            }
            other => panic!("ожидался SendPacket, пришло {other:?}"),
        }
        assert_eq!(stats.sent_packet, Some(3));
        assert_eq!(stats.send_ack, Some(0));
        assert!(stats.format_summary(&opts).contains("send: frame_len=3 ack_status=0"));
        assert!(stats.to_json(&opts).contains("\"sent_packet\":3"));
    }

    #[test]
    fn watch_waits_for_in_game_before_sending() {
        let mut transport = MockTransport {
            peer_closed: true,
            ..MockTransport::default()
        };
        transport.incoming.push_back(valid_ack_frame());

        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.send_hex = Some(vec![0x03, 0x00, 0x38]);

        let stats = run_watch(&mut transport, &opts, None).unwrap();

        // До `InGame` кадр не уходит: адаптер отклонил бы его по стадии.
        assert_eq!(stats.sent_packet, None);
        assert_eq!(stats.send_ack, None);
        let sent_packets = transport
            .sent
            .iter()
            .filter(|frame| {
                matches!(
                    Message::decode_frame(frame).map(|(_, msg)| msg),
                    Ok(Message::SendPacket { .. })
                )
            })
            .count();
        assert_eq!(sent_packets, 0);
        assert!(
            stats
                .format_summary(&opts)
                .contains("send: не отправлен")
        );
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
        transport.incoming.push_back(valid_ack_frame());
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
    fn watch_passes_absolute_deadline_to_send_and_recv() {
        // Транспорт запоминает дедлайны; проверяем, что общий абсолютный предел
        // доходит и до отправки, и до чтения, и что фактическое время уложилось
        // в запрошенное окно с малым допуском планировщика (шаг 7.2 плана 12).
        let mut transport = DeadlineRecordingTransport::default();
        let mut opts = opts_example();
        opts.duration_ms = Some(60);
        opts.ping_ms = 20;

        let stats = run_watch(&mut transport, &opts, None).unwrap();

        assert!(
            !transport.recv_deadlines.is_empty(),
            "recv не получил ни одного дедлайна"
        );
        assert!(
            !transport.send_deadlines.is_empty(),
            "send не получил ни одного дедлайна"
        );
        assert!(
            transport.recv_deadlines.iter().all(|d| d.is_some()),
            "recv вызван без дедлайна"
        );
        assert!(
            transport.send_deadlines.iter().all(|d| d.is_some()),
            "send вызван без дедлайна"
        );
        // Серьёзное превышение (как прежние 50/400) должно ловиться тестом.
        assert!(
            stats.elapsed_ms < 250,
            "окно нарушено: elapsed_ms={} при запросе {:?}",
            stats.elapsed_ms,
            opts.duration_ms
        );
        assert_eq!(stats.stop_reason, StopReason::DurationElapsed);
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

    #[test]
    fn no_raw_masks_payload_marker_in_all_outputs() {
        // `--no-raw`: маркер не должен попасть ни в дамп, ни в сводку, ни в JSON.
        // Сохраняются направление, длина и количество событий.
        let marker = b"GHOSTLINE-SECRET-MARKER";
        let mut packet = vec![0x14, 0x00];
        packet.extend_from_slice(marker);

        let mut transport = MockTransport::default();
        transport.incoming.push_back(valid_ack_frame());
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 5,
                stream: StreamKind::Game,
                pkt_flags: ghostline_proto::PKT_DECRYPTED,
                raw: packet.clone(),
            }
            .encode_frame(0, 1)
            .unwrap(),
        );

        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.max_packets = Some(1);
        opts.raw = false;

        let mut dump = Vec::new();
        let stats = run_watch(&mut transport, &opts, Some(&mut dump)).unwrap();

        let dump_text = String::from_utf8(dump).unwrap();
        let summary = stats.format_summary(&opts);
        let json = stats.to_json(&opts);

        for output in [&dump_text, &summary, &json] {
            assert!(
                !output.contains("GHOSTLINE-SECRET-MARKER"),
                "маркер найден как строка: {output}"
            );
            assert!(
                !output.contains("hex="),
                "сырые байты попали в вывод: {output}"
            );
            assert!(
                !output.contains("47534f53544c494e45"),
                "маркер найден как hex: {output}"
            );
        }

        // Метаданные сохранены: направление, длина пакета (2 + marker.len()).
        assert!(dump_text.contains("IN stream=game"));
        assert!(dump_text.contains(&format!("len={}", packet.len())));
        assert_eq!(stats.packet_in, 1);
        assert_eq!(stats.in_bytes, packet.len() as u64);
    }

    #[test]
    fn default_watch_includes_full_bytes_in_dump_and_summary() {
        // По умолчанию сырые байты пишутся: hex в дампе и prefix в сводке.
        let packet = vec![0x03, 0x00, 0x38];
        let mut transport = MockTransport::default();
        transport.incoming.push_back(valid_ack_frame());
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 7,
                stream: StreamKind::Game,
                pkt_flags: ghostline_proto::PKT_DECRYPTED,
                raw: packet.clone(),
            }
            .encode_frame(0, 1)
            .unwrap(),
        );

        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.max_packets = Some(1);

        let mut dump = Vec::new();
        let stats = run_watch(&mut transport, &opts, Some(&mut dump)).unwrap();
        let dump_text = String::from_utf8(dump).unwrap();
        assert!(dump_text.contains("len=3 hex=030038"));
        assert!(stats.format_summary(&opts).contains("prefix=030038"));
    }

    #[test]
    fn login_stream_bytes_are_written_without_mask() {
        // Маскировки нет (решение владельца): login-кадр пишется в дамп как есть,
        // включая hex и префикс сводки. Защита — в том, что дампы не попадают
        // в репозиторий и не публикуются.
        let login = b"LOGIN=admin\0PASSWORD=secret".to_vec();
        let mut transport = MockTransport::default();
        transport.incoming.push_back(valid_ack_frame());
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 1,
                stream: StreamKind::Login,
                pkt_flags: ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                raw: login.clone(),
            }
            .encode_frame(0, 1)
            .unwrap(),
        );

        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.max_packets = Some(1);

        let mut dump = Vec::new();
        let stats = run_watch(&mut transport, &opts, Some(&mut dump)).unwrap();
        let dump_text = String::from_utf8(dump).unwrap();
        assert!(dump_text.contains(&format!(
            "IN stream=login flags=0x05 len={} hex={}",
            login.len(),
            hex(&login)
        )));
        let prefix = &login[..login.len().min(SUMMARY_PREFIX_BYTES)];
        assert!(
            stats
                .format_summary(&opts)
                .contains(&format!("prefix={}", hex(prefix)))
        );
        assert_eq!(stats.packet_in, 1);
    }

    #[test]
    fn session_state_frames_are_traced_in_order() {
        // Порядок событий (S2-IF-12): стадия приходит до пакета, который её
        // вызвал; повторное объявление той же стадии не создаёт переход.
        let mut transport = MockTransport::default();
        transport.incoming.push_back(valid_ack_frame());
        for (seq, phase) in [
            (1, SessionPhase::Login),
            (2, SessionPhase::Login),
            (3, SessionPhase::InGame),
        ] {
            transport.incoming.push_back(
                Message::SessionState {
                    tick_ms: seq as u64,
                    state: phase,
                    reason_code: 0,
                }
                .encode_frame(0, seq)
                .unwrap(),
            );
        }
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 4,
                stream: StreamKind::Game,
                pkt_flags: ghostline_proto::PKT_DECRYPTED,
                raw: vec![0x03, 0x00, 0x38],
            }
            .encode_frame(0, 4)
            .unwrap(),
        );

        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.max_packets = Some(1);

        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert_eq!(stats.session_states, 3);
        assert_eq!(
            stats.session_trace,
            vec![SessionPhase::Login, SessionPhase::InGame]
        );
        assert_eq!(stats.packet_in, 1);
        let summary = stats.format_summary(&opts);
        assert!(summary.contains("session: Login -> InGame"));
        assert!(stats.to_json(&opts).contains("\"session_phase\":3"));
    }

    #[test]
    fn no_raw_flag_disables_bytes() {
        let args = ["watch", "--pid", "77", "--no-raw"]
            .map(String::from)
            .to_vec();
        let opts = parse_args(&args).unwrap();
        assert!(!opts.raw);
    }

    #[test]
    fn run_id_reaches_dump_summary_and_json() {
        let mut opts = opts_example();
        opts.ping_ms = 0;
        // Без дедлайна и без предела пустой транспорт крутится вечно — задаём
        // короткий предел пакетов, чтобы наблюдение завершилось.
        opts.max_packets = Some(1);
        opts.run_id = Some("20261203-034844-abcdef01".to_owned());

        let mut transport = MockTransport::default();
        transport.incoming.push_back(valid_ack_frame());
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 1,
                stream: StreamKind::Game,
                pkt_flags: ghostline_proto::PKT_DECRYPTED,
                raw: vec![0x03, 0x00, 0x38],
            }
            .encode_frame(0, 1)
            .unwrap(),
        );
        let mut dump = Vec::new();
        let stats = run_watch(&mut transport, &opts, Some(&mut dump)).unwrap();

        assert!(stats.format_summary(&opts).contains("run_id: 20261203-034844-abcdef01"));
        assert!(stats.to_json(&opts).contains("\"run_id\":\"20261203-034844-abcdef01\""));
        assert_eq!(stats.run_id.as_deref(), Some("20261203-034844-abcdef01"));
    }

    #[test]
    fn run_id_is_null_when_not_provided() {
        let opts = opts_example();
        let stats = WatchStats::default();
        assert!(stats.to_json(&opts).contains("\"run_id\":null"));
    }

    #[test]
    fn incompatible_hello_ack_is_fatal() {
        // Чужой host_pid: соединение закрывается явной ошибкой (шаг 6.1).
        let mut transport = MockTransport::default();
        transport.incoming.push_back(
            Message::HelloAck {
                protocol: PROTOCOL_VERSION,
                abi: ABI_VERSION,
                capabilities: 0x0f,
                host_pid: 424242,
                generation: 1,
                session_id: 0xABCD,
                hwnd: 1,
            }
            .encode_frame(0, 0)
            .unwrap(),
        );
        let mut opts = opts_example();
        opts.ping_ms = 0;
        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert!(stats.fatal_error.is_some(), "чужой host_pid должен быть фатальным");
        assert!(stats.to_json(&opts).contains("\"status\":\"error\""));

        // Несовместимый ABI — тоже отказ.
        let mut transport = MockTransport::default();
        transport.incoming.push_back(
            Message::HelloAck {
                protocol: PROTOCOL_VERSION,
                abi: ABI_VERSION + 1,
                capabilities: 0x0f,
                host_pid: 4242,
                generation: 1,
                session_id: 0xABCD,
                hwnd: 1,
            }
            .encode_frame(0, 0)
            .unwrap(),
        );
        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert!(stats.fatal_error.is_some());
    }

    #[test]
    fn events_before_ack_are_dropped_not_counted() {
        // Пакет приходит до HelloAck: он не должен пополнить дамп сессии
        // (шаг 6.2), но и не исчезает молча — учитывается отдельно.
        let mut transport = MockTransport::default();
        let early = Message::PacketIn {
            tick_ms: 1,
            stream: StreamKind::Game,
            pkt_flags: ghostline_proto::PKT_DECRYPTED,
            raw: vec![0x03, 0x00, 0x38],
        };
        transport.incoming.push_back(early.encode_frame(0, 1).unwrap());
        transport.incoming.push_back(
            Message::HelloAck {
                protocol: PROTOCOL_VERSION,
                abi: ABI_VERSION,
                capabilities: 0x0f,
                host_pid: 4242,
                generation: 1,
                session_id: 0xABCD,
                hwnd: 1,
            }
            .encode_frame(0, 2)
            .unwrap(),
        );
        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.max_packets = Some(1);
        opts.duration_ms = Some(30);

        let mut dump = Vec::new();
        let stats = run_watch(&mut transport, &opts, Some(&mut dump)).unwrap();
        assert_eq!(stats.events_before_ack, 1);
        assert_eq!(stats.packet_in, 0);
        let dump_text = String::from_utf8(dump).unwrap();
        assert!(!dump_text.contains("IN stream"));
        assert!(stats.format_summary(&opts).contains("events_before_ack: 1"));
        assert!(stats.to_json(&opts).contains("\"events_before_ack\":1"));
    }

    #[test]
    fn close_ms_measures_channel_silence_not_transport_close() {
        // `close_ms` — это время от последнего кадра до конца наблюдения, а не
        // время закрытия дескриптора. Последнее живёт в отдельном
        // `transport_close_ms`, который заполняет вызывающий (шаг 7.3).
        let mut transport = MockTransport::default();
        transport.incoming.push_back(valid_ack_frame());
        transport.peer_closed = true;
        let mut opts = opts_example();
        opts.ping_ms = 0;

        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert_eq!(stats.stop_reason, StopReason::PeerClosed);
        // Покадровое закрытие: молчание измеряется, отдельное поле не задано
        // (его ставит точка входа probe).
        assert!(stats.close_ms <= stats.elapsed_ms);
        assert_eq!(stats.transport_close_ms, None);
    }

    #[test]
    fn full_flags_include_raw_and_run_id() {
        let args = [
            "watch",
            "--pid",
            "77",
            "--raw",
            "--run-id",
            "abc-123",
            "--json",
        ]
        .map(String::from)
        .to_vec();
        let opts = parse_args(&args).unwrap();
        assert!(opts.raw);
        assert_eq!(opts.run_id.as_deref(), Some("abc-123"));
    }
}
