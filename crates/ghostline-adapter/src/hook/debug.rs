//! Диагностическое состояние перехвата `Engine.dll`.
//!
//! Пока решение не стабилизировано, нужен подробный обзор того, что реально
//! приходит и уходит через хуки. Здесь собирается всё, что можно собрать **без
//! блокировки** в потоке игры (`INV-GL-11`): счётчики вызовов, последние
//! аргументы детуров, счётчики разбора потока и кольцо последних сэмплов
//! пакетов. Формирование текстового снимка делает IPC-поток (обычной стрoкой),
//! потому что читать доли из горячего пути нельзя.
//!
//! Модуль **без `cfg(windows)`**: атомарная логика и форматирование
//! тестируются на хосте.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use super::engine::BODY_PROBES;

/// Сколько последних сэмплов хранить для снимка.
pub const SAMPLE_CAPACITY: usize = 16;

/// Сколько байт пакета показывать в сэмпле.
pub const SAMPLE_PREFIX_BYTES: usize = 24;

/// Сколько снятых цепочек возвратов хранить (по одной на первые сокетные
/// вызовы каждого направления).
pub const CHAIN_CAPACITY: usize = 4;

/// Направление наблюдения.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
}

impl Direction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::In => "IN",
            Self::Out => "OUT",
        }
    }
}

/// Один сэмпл пакета (или отметки о срабатывании) для снимка.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    pub seq: u64,
    pub direction: Direction,
    pub tick_ms: u64,
    pub thread_id: u32,
    pub declared_len: Option<u16>,
    pub prefix: Vec<u8>,
}

/// Живая цепочка возвратов приёма, снятая прямо в детуре сокетного `recv`.
///
/// Нужна, чтобы **без отладчика** увидеть внутренний путь приёма в `Engine.dll`:
/// `recv` вызывается из скрытого модуля, и адреса возврата на стеке — это
/// реальные кадры сетевого цикла. Все адреса хранятся как RVA (`адрес − база`),
/// поэтому координаты постоянны между запусками (`INV-GL-40`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainCapture {
    /// Направление сокетного вызова, из которого снята цепочка.
    pub direction: Direction,
    pub tick_ms: u64,
    pub thread_id: u32,
    /// База `Engine.dll` на момент снятия.
    pub base: u32,
    /// Возвраты внутри `[base, base+SizeOfImage)`, по порядку от вершины стека.
    pub frames_rva: Vec<u32>,
}

/// Счётчики вызовов и результатов разбора (все — атомарные).
///
/// Счётчики **накопительные** и живут всё время процесса: по ним видно, на
/// какой границе расходятся вызовы детура, сформированные события и успешно
/// опубликованные кадры (`docs/stage1/11-watch-acceptance-fix-plan.md`, шаг 5).
#[derive(Debug, Default)]
pub struct Counters {
    /// Сколько раз детур приёма был **вызван** (включая пустые `len<=0`).
    pub recv_entries: AtomicU64,
    /// Сколько из этих вызовов принесли непустой буфер и попали в разбор.
    pub recv_calls: AtomicU64,
    pub send_calls: AtomicU64,
    /// Счётчики слоя сокетов (перехват IAT `ws2_32!recv/send/select`).
    pub iat_recv_calls: AtomicU64,
    pub iat_send_calls: AtomicU64,
    pub iat_select_calls: AtomicU64,
    pub iat_async_select_calls: AtomicU64,
    pub iat_recv_bytes: AtomicU64,
    pub iat_send_bytes: AtomicU64,
    pub iat_last_recv_len: AtomicI64,
    pub iat_last_send_len: AtomicI64,
    /// Счётчики попаданий в тела `Engine.dll`, наблюдаемые диагностическим
    /// слоем одновременно с функциональными `ReceivedRawPacket`/`SendRawBunch`
    /// (`INV-GL-40`). Индекс — позиция в [`BODY_PROBES`]; снимок показывает,
    /// какое тело реально на живом пути, поэтому направление определяется
    /// одним прогоном.
    pub body_hits: [AtomicU64; BODY_PROBES.len()],
    pub assembled_packets: AtomicU64,
    pub assembler_resyncs: AtomicU64,
    pub sample_store_busy: AtomicU64,
    /// Сколько кадров `PacketIn` успешно записано в Pipe.
    pub recv_published: AtomicU64,
    /// Сколько входящих наблюдений потеряно (кольцо занято/переполнено).
    pub recv_lost: AtomicU64,
    /// Сколько кадров `PacketOut` успешно записано в Pipe.
    pub send_published: AtomicU64,
    /// Сколько исходящих наблюдений потеряно.
    pub send_lost: AtomicU64,
    pub last_recv_data: AtomicUsize,
    pub last_recv_len: AtomicI64,
    pub last_recv_this: AtomicUsize,
    pub last_send_bunch: AtomicUsize,
    pub last_send_merge: AtomicI64,
    pub last_send_this: AtomicUsize,
    pub last_send_thread: AtomicU64,
    /// Сколько раз снятие цепочки возвратов дало хотя бы один кадр внутри
    /// `Engine.dll` (счётчик успешных снимков наблюдаемого пути приёма/отправки).
    pub chain_captures: AtomicU64,
}

/// Разделяемое диагностическое состояние.
pub struct DebugState {
    counters: Counters,
    samples: Mutex<VecDeque<Sample>>,
    /// Снятые цепочки возвратов сокетных вызовов (по направлению). Копится
    /// несколько первых снимков, дальше не перезаписывается — путь стабилен.
    chains: Mutex<Vec<ChainCapture>>,
    next_seq: AtomicU64,
    started: Instant,
    last_snapshot: Mutex<SnapshotCursor>,
    /// Номер генерации/сессии активного подключения — для привязки снимка.
    session_note: Mutex<String>,
}

#[derive(Debug, Clone, Copy, Default)]
struct SnapshotCursor {
    recv_calls: u64,
    send_calls: u64,
    assembled_packets: u64,
    assembler_resyncs: u64,
    at: Option<Instant>,
}

impl Default for DebugState {
    fn default() -> Self {
        Self::new()
    }
}

impl DebugState {
    /// Новое пустое состояние.
    pub fn new() -> Self {
        Self {
            counters: Counters::default(),
            samples: Mutex::new(VecDeque::with_capacity(SAMPLE_CAPACITY)),
            chains: Mutex::new(Vec::with_capacity(CHAIN_CAPACITY)),
            next_seq: AtomicU64::new(1),
            started: Instant::now(),
            last_snapshot: Mutex::new(SnapshotCursor::default()),
            session_note: Mutex::new(String::new()),
        }
    }

    /// Учитывает **каждый** вход в детур приёма, даже с пустым буфером.
    ///
    /// Отдельно от [`record_recv`](Self::record_recv): это различает «детур не
    /// вызывается вовсе» и «вызывается, но данных нет» — ключевая диагностика
    /// при поиске живой точки.
    pub fn record_recv_entry(&self) {
        self.counters.recv_entries.fetch_add(1, Ordering::Relaxed);
    }

    /// Учитывает вызов сокетного `recv` и пришедший объём.
    pub fn record_iat_recv(&self, len: i32) {
        self.counters.iat_recv_calls.fetch_add(1, Ordering::Relaxed);
        if len > 0 {
            self.counters
                .iat_recv_bytes
                .fetch_add(len as u64, Ordering::Relaxed);
        }
        self.counters
            .iat_last_recv_len
            .store(len as i64, Ordering::Relaxed);
    }

    /// Учитывает вызов сокетного `send` и отправленный объём.
    pub fn record_iat_send(&self, len: i32) {
        self.counters.iat_send_calls.fetch_add(1, Ordering::Relaxed);
        if len > 0 {
            self.counters
                .iat_send_bytes
                .fetch_add(len as u64, Ordering::Relaxed);
        }
        self.counters
            .iat_last_send_len
            .store(len as i64, Ordering::Relaxed);
    }

    /// Учитывает вызов сокетного `select` (признак живого сетевого цикла).
    pub fn record_iat_select(&self) {
        self.counters
            .iat_select_calls
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Учитывает вызов `WSAAsyncSelect` (регистрация сокета на окно).
    pub fn record_iat_async_select(&self) {
        self.counters
            .iat_async_select_calls
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Сохраняет снятую цепочку возвратов сокетного вызова.
    ///
    /// Хранится несколько первых цепочек каждого направления: путь приёма
    /// стабилен, поэтому повторные снимки не нужны. Запись — через `try_lock`,
    /// чтобы детур не блокировался (`INV-GL-11`).
    pub fn record_chain(&self, capture: ChainCapture) {
        self.counters.chain_captures.fetch_add(1, Ordering::Relaxed);
        let Ok(mut guard) = self.chains.try_lock() else {
            return;
        };
        if guard.len() >= CHAIN_CAPACITY {
            return;
        }
        guard.push(capture);
    }

    /// Учитывает попадание в диагностический зонд тела `Engine.dll` по индексу
    /// из [`BODY_PROBES`]. Вызывается из naked-детура, поэтому только
    /// атомарный инкремент, без блокировок и форматирования.
    pub fn record_body_hit(&self, index: usize) {
        if let Some(counter) = self.counters.body_hits.get(index) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Записывает вызов детура приёма: аргументы и, если есть, сэмпл байтов.
    ///
    /// Не блокируется: кольцо сэмплов берётся через `try_lock`, при занятости
    /// счётчик `sample_store_busy` растёт, а сам вызов всё равно учитывается.
    pub fn record_recv(&self, this: usize, data: usize, len: i32, bytes: &[u8], thread_id: u32) {
        self.counters.recv_calls.fetch_add(1, Ordering::Relaxed);
        self.counters.last_recv_this.store(this, Ordering::Relaxed);
        self.counters.last_recv_data.store(data, Ordering::Relaxed);
        self.counters
            .last_recv_len
            .store(len as i64, Ordering::Relaxed);
        self.push_sample(Direction::In, bytes, thread_id);
    }

    /// Записывает вызов детура отправки (plaintext пока не читаем — только args).
    pub fn record_send(&self, this: usize, bunch: usize, merge: i32, thread_id: u32) {
        self.counters.send_calls.fetch_add(1, Ordering::Relaxed);
        self.counters.last_send_this.store(this, Ordering::Relaxed);
        self.counters
            .last_send_bunch
            .store(bunch, Ordering::Relaxed);
        self.counters
            .last_send_merge
            .store(merge as i64, Ordering::Relaxed);
        self.counters
            .last_send_thread
            .store(u64::from(thread_id), Ordering::Relaxed);
    }

    /// Учитывает успешную публикацию кадра наблюдения в Pipe.
    pub fn record_published(&self, direction: Direction) {
        match direction {
            Direction::In => self.counters.recv_published.fetch_add(1, Ordering::Relaxed),
            Direction::Out => self.counters.send_published.fetch_add(1, Ordering::Relaxed),
        };
    }

    /// Учитывает потерянное наблюдение (кольцо занято или пакет не влез).
    pub fn record_lost(&self, direction: Direction) {
        match direction {
            Direction::In => self.counters.recv_lost.fetch_add(1, Ordering::Relaxed),
            Direction::Out => self.counters.send_lost.fetch_add(1, Ordering::Relaxed),
        };
    }

    /// Учитывает результат нарезки потока: сколько целых пакетов и была ли
    /// рассинхронизация.
    pub fn record_assembled(&self, packets: usize, resynced: bool) {
        if packets > 0 {
            self.counters
                .assembled_packets
                .fetch_add(packets as u64, Ordering::Relaxed);
        }
        if resynced {
            self.counters
                .assembler_resyncs
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Записывает пролог, прочитанный по адресу тела перед установкой хука.
    pub fn record_prologue(&self, direction: Direction, addr: u32, bytes: &[u8]) {
        let mut guard = self.session_note.lock().unwrap_or_else(|e| e.into_inner());
        let line = format!(
            "prologue {:>3} addr=0x{addr:08x} bytes={}",
            direction.as_str(),
            hex(bytes)
        );
        if !guard.is_empty() {
            guard.push('\n');
        }
        guard.push_str(&line);
    }

    /// Сведения об установке (база, трамплины, прологи) — печатаются **один
    /// раз** при установке, а не в каждом периодическом снимке (шаг 5.3).
    pub fn install_notes(&self) -> String {
        self.session_note
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Добавляет произвольную заметку об установке (база, трамплины, потоки).
    pub fn note(&self, line: &str) {
        let mut guard = self.session_note.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.is_empty() {
            guard.push('\n');
        }
        guard.push_str(line);
    }

    fn push_sample(&self, direction: Direction, bytes: &[u8], thread_id: u32) {
        let Ok(mut guard) = self.samples.try_lock() else {
            self.counters
                .sample_store_busy
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        if guard.len() >= SAMPLE_CAPACITY {
            guard.pop_front();
        }
        let declared_len = if bytes.len() >= 2 {
            Some(u16::from_le_bytes([bytes[0], bytes[1]]))
        } else {
            None
        };
        let prefix = bytes[..bytes.len().min(SAMPLE_PREFIX_BYTES)].to_vec();
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        guard.push_back(Sample {
            seq,
            direction,
            tick_ms: now_ms(),
            thread_id,
            declared_len,
            prefix,
        });
    }

    /// Формирует многострочный снимок: счётчики, темп, последние аргументы,
    /// заметки установки и последние сэмплы. Читается IPC-потоком.
    pub fn snapshot(&self) -> String {
        let mut out = String::new();
        let now = Instant::now();

        let recv_entries = self.counters.recv_entries.load(Ordering::Relaxed);
        let recv = self.counters.recv_calls.load(Ordering::Relaxed);
        let send = self.counters.send_calls.load(Ordering::Relaxed);
        let iat_recv = self.counters.iat_recv_calls.load(Ordering::Relaxed);
        let iat_send = self.counters.iat_send_calls.load(Ordering::Relaxed);
        let iat_select = self.counters.iat_select_calls.load(Ordering::Relaxed);
        let iat_async = self.counters.iat_async_select_calls.load(Ordering::Relaxed);
        let iat_recv_bytes = self.counters.iat_recv_bytes.load(Ordering::Relaxed);
        let iat_send_bytes = self.counters.iat_send_bytes.load(Ordering::Relaxed);
        let iat_last_recv = self.counters.iat_last_recv_len.load(Ordering::Relaxed);
        let iat_last_send = self.counters.iat_last_send_len.load(Ordering::Relaxed);
        let assembled = self.counters.assembled_packets.load(Ordering::Relaxed);
        let resyncs = self.counters.assembler_resyncs.load(Ordering::Relaxed);
        let busy = self.counters.sample_store_busy.load(Ordering::Relaxed);
        let recv_published = self.counters.recv_published.load(Ordering::Relaxed);
        let recv_lost = self.counters.recv_lost.load(Ordering::Relaxed);
        let send_published = self.counters.send_published.load(Ordering::Relaxed);
        let send_lost = self.counters.send_lost.load(Ordering::Relaxed);

        let (rate_recv, rate_send, dt) = {
            let mut cursor = self.last_snapshot.lock().unwrap_or_else(|e| e.into_inner());
            let dt = cursor
                .at
                .map(|prev| now.duration_since(prev).as_secs_f64())
                .unwrap_or_else(|| now.duration_since(self.started).as_secs_f64())
                .max(f64::MIN_POSITIVE);
            let rate_recv = (recv - cursor.recv_calls) as f64 / dt;
            let rate_send = (send - cursor.send_calls) as f64 / dt;
            cursor.recv_calls = recv;
            cursor.send_calls = send;
            cursor.assembled_packets = assembled;
            cursor.assembler_resyncs = resyncs;
            cursor.at = Some(now);
            (rate_recv, rate_send, dt)
        };

        out.push_str(&format!(
            "calls: recv={recv} ({rate_recv:.1}/s) send={send} ({rate_send:.1}/s) entries={recv_entries}\n"
        ));
        out.push_str(&format!(
            "socket IAT: recv={iat_recv} bytes={iat_recv_bytes} last={iat_last_recv} \
             send={iat_send} bytes={iat_send_bytes} last={iat_last_send} \
             select={iat_select} async={iat_async}\n"
        ));
        let probes: Vec<String> = BODY_PROBES
            .iter()
            .enumerate()
            .map(|(index, probe)| {
                let hits = self
                    .counters
                    .body_hits
                    .get(index)
                    .map(|c| c.load(Ordering::Relaxed))
                    .unwrap_or(0);
                format!("{}={hits}", probe.label)
            })
            .collect();
        out.push_str(&format!("body probes: {}\n", probes.join(" ")));
        out.push_str(&format!(
            "stream: assembled_packets={assembled} resyncs={resyncs} sample_store_busy={busy} dt={dt:.1}s\n"
        ));
        out.push_str(&format!(
            "published: IN={recv_published} lost={recv_lost} OUT={send_published} lost={send_lost}\n"
        ));
        out.push_str(&format!(
            "last recv: this=0x{:08x} data=0x{:08x} len={}\n",
            self.counters.last_recv_this.load(Ordering::Relaxed),
            self.counters.last_recv_data.load(Ordering::Relaxed),
            self.counters.last_recv_len.load(Ordering::Relaxed),
        ));
        out.push_str(&format!(
            "last send: this=0x{:08x} bunch=0x{:08x} merge={} tid={}\n",
            self.counters.last_send_this.load(Ordering::Relaxed),
            self.counters.last_send_bunch.load(Ordering::Relaxed),
            self.counters.last_send_merge.load(Ordering::Relaxed),
            self.counters.last_send_thread.load(Ordering::Relaxed),
        ));

        let captures = self.counters.chain_captures.load(Ordering::Relaxed);
        out.push_str(&format!("chain captures: {captures}\n"));
        let chains = self.chains.lock().unwrap_or_else(|e| e.into_inner());
        for chain in chains.iter() {
            let frames: Vec<String> = chain
                .frames_rva
                .iter()
                .map(|rva| format!("0x{rva:x}"))
                .collect();
            let frames_text = if frames.is_empty() {
                "none".to_owned()
            } else {
                frames.join(" ")
            };
            out.push_str(&format!(
                "  chain {:>3} t={}ms tid={} base=0x{:08x} ret={}\n",
                chain.direction.as_str(),
                chain.tick_ms,
                chain.thread_id,
                chain.base,
                frames_text,
            ));
        }

        let samples = self.samples.lock().unwrap_or_else(|e| e.into_inner());
        out.push_str(&format!("last {} samples:\n", samples.len()));
        for sample in samples.iter() {
            let declared = sample
                .declared_len
                .map(|len| len.to_string())
                .unwrap_or_else(|| "?".to_owned());
            out.push_str(&format!(
                "  #{:<5} {:>3} t={}ms tid={} declared={declared} prefix={}\n",
                sample.seq,
                sample.direction.as_str(),
                sample.tick_ms,
                sample.thread_id,
                hex(&sample.prefix),
            ));
        }
        out
    }
}

/// Нижний hex без разделителей-регистра, для строк лога.
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
        out.push(char::from_digit((byte & 0x0F) as u32, 16).unwrap_or('0'));
    }
    out
}

/// Монотонные миллисекунды от первого обращения — для меток сэмплов.
/// Платформенно-независимая (не `GetTickCount64`), потому что модуль хостовый.
fn now_ms() -> u64 {
    use std::sync::OnceLock;
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed().as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_counters_and_sample_ring() {
        let state = DebugState::new();
        state.record_recv_entry();
        state.record_recv(0x1000, 0x2000, 5, &[0x05, 0x00, 0x01, 0xAA, 0xBB], 7);
        state.record_recv(0x1000, 0x2001, 3, &[0x03, 0x00, 0x38], 7);
        state.record_send(0x1000, 0x3000, 1, 7);
        state.record_assembled(2, false);

        assert_eq!(state.counters.recv_calls.load(Ordering::Relaxed), 2);
        assert_eq!(state.counters.send_calls.load(Ordering::Relaxed), 1);
        assert_eq!(state.counters.assembled_packets.load(Ordering::Relaxed), 2);

        state.record_published(Direction::In);
        state.record_published(Direction::In);
        state.record_lost(Direction::In);
        state.record_published(Direction::Out);

        let snapshot = state.snapshot();
        assert!(snapshot.contains("recv=2"));
        assert!(snapshot.contains("send=1"));
        assert!(snapshot.contains("entries=1"));
        assert!(snapshot.contains("declared=5"));
        assert!(snapshot.contains("prefix=050001aabb"));
        assert!(snapshot.contains("IN"));
        assert!(snapshot.contains("published: IN=2 lost=1 OUT=1 lost=0"));
    }

    #[test]
    fn socket_layer_counters_appear_in_snapshot() {
        let state = DebugState::new();
        state.record_iat_recv(16384);
        state.record_iat_recv(-1);
        state.record_iat_send(120);
        state.record_iat_select();
        state.record_iat_async_select();

        let snapshot = state.snapshot();
        assert!(snapshot.contains("socket IAT: recv=2 bytes=16384 last=-1"));
        assert!(snapshot.contains("send=1 bytes=120 last=120"));
        assert!(snapshot.contains("select=1 async=1"));
    }

    #[test]
    fn chain_captures_appear_in_snapshot() {
        let state = DebugState::new();
        state.record_chain(ChainCapture {
            direction: Direction::In,
            tick_ms: 42,
            thread_id: 7,
            base: 0x00C3_0000,
            frames_rva: vec![0x120A03, 0x060D83],
        });

        let snapshot = state.snapshot();
        assert!(snapshot.contains("chain captures: 1"));
        assert!(snapshot.contains("chain  IN t=42ms tid=7 base=0x00c30000 ret=0x120a03 0x60d83"));
    }

    #[test]
    fn body_probe_counters_appear_in_snapshot() {
        let state = DebugState::new();
        state.record_body_hit(0);
        state.record_body_hit(1);
        state.record_body_hit(1);
        // Вне диапазона — не паникует и не учитывается.
        state.record_body_hit(BODY_PROBES.len());

        let snapshot = state.snapshot();
        assert!(snapshot.contains("body probes:"));
        let first = BODY_PROBES[0].label;
        let second = BODY_PROBES[1].label;
        assert!(snapshot.contains(&format!("{first}=1")));
        assert!(snapshot.contains(&format!("{second}=2")));
    }

    #[test]
    fn sample_ring_is_bounded() {
        let state = DebugState::new();
        for i in 0..(SAMPLE_CAPACITY + 5) {
            state.record_recv(0, 0, 3, &[0x03, 0x00, i as u8], 1);
        }
        let guard = state.samples.lock().unwrap();
        assert_eq!(guard.len(), SAMPLE_CAPACITY);
    }

    #[test]
    fn install_notes_are_separate_from_periodic_snapshot() {
        let state = DebugState::new();
        state.note("base=0x00c30000");
        state.record_prologue(Direction::In, 0x00C3_0000 + 0x465450, &[0x55, 0x8B, 0xEC]);

        let notes = state.install_notes();
        assert!(notes.contains("base=0x00c30000"));
        assert!(notes.contains("prologue"));
        assert!(notes.contains("0x01095450"));

        // Периодический снимок не повторяет сведения об установке (шаг 5.3).
        let snapshot = state.snapshot();
        assert!(!snapshot.contains("install notes"));
        assert!(!snapshot.contains("base=0x00c30000"));
    }
}
