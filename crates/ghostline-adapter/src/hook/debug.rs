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

use super::engine::{BODY_PROBES, vtable_class_by_rva};

/// Сколько последних сэмплов хранить для снимка.
pub const SAMPLE_CAPACITY: usize = 16;

/// Сколько байт пакета показывать в сэмпле.
pub const SAMPLE_PREFIX_BYTES: usize = 24;

/// Сколько снятых цепочек возвратов хранить (по одной на первые сокетные
/// вызовы каждого направления).
pub const CHAIN_CAPACITY: usize = 4;

/// Путь зонда приёма: ещё не срабатывал.
pub const RECV_PROBE_NONE: u64 = 0;
/// Зонд клиентского обработчика `CClientSocket`/`CDummySocket` (`+0x74`).
pub const RECV_PROBE_CLIENT: u64 = 1;
/// Зонд обработчика `CAuthSocket` (`+0x74`).
pub const RECV_PROBE_AUTH: u64 = 2;

/// Сколько байт шифртекста снимать в паре с состоянием крипты.
///
/// Хватает на два полных блока GameCrypt (16 байт) и на несколько коротких
/// пакетов: цель — проверить расшифровку офлайн без нового прогона.
pub const RECV_PROBE_CAPTURE_BODY: usize = 128;

/// Сколько байт ключевого материала GameCrypt снимать (`this+0x50D1`).
///
/// Раскладка: байт 0 не используется, `[1..9]` — статический ключ, `[9..17]` —
/// 64-битный счётчик. Больше не нужно: этого достаточно для полной
/// реконструкции шифра.
pub const RECV_PROBE_KEY_LEN: usize = 17;

/// Полное состояние Blowfish/NewCrypt: `P[18]` и четыре таблицы `S[256]`
/// по 4 байта — 4168 байт. Снимается целиком, чтобы авторизационный путь
/// можно было расшифровать офлайн без второго прогона.
pub const RECV_PROBE_BLOWFISH_STATE_LEN: usize = 18 * 4 + 4 * 256 * 4;

/// Снятая пара «состояние крипты + шифртекст» первого вызова зонда на объекте
/// с включённой криптой.
///
/// Это ответ на вопрос, каким ключом и каким алгоритмом клиент шифрует трафик:
/// байты сняты **до** вызова тела, поэтому офлайн-расшифровка проверяется на
/// реальных данных, а не на реконструкции по догадкам.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecvProbeCapture {
    /// [`RECV_PROBE_CLIENT`] или [`RECV_PROBE_AUTH`].
    pub path: u64,
    /// Объект сокета (`this`).
    pub this: usize,
    /// Указатель на vtable объекта (`*(u32*)this`).
    pub vtable: usize,
    /// Флаг включённой крипты `[this+0x50BC]`.
    pub crypto_flag: i64,
    /// Полная длина кадра из аргумента обработчика.
    pub frame_len: i64,
    /// Тело кадра (`len-2` байт с `buf+2`), усечённое до
    /// [`RECV_PROBE_CAPTURE_BODY`].
    pub body: Vec<u8>,
    /// Ключевой материал GameCrypt с `this+0x50D1` (клиентский путь) либо
    /// начало состояния Blowfish с `this+0x6C3C` (авторизационный путь).
    pub state: Vec<u8>,
    /// Смещение снятого состояния внутри объекта (для расшифровки офлайн).
    pub state_offset: u32,
    /// Шесть слотов **живой** vtable объекта: `+0x70`, `+0x74`, `+0x78`,
    /// `+0x7C`, `+0x80`, `+0x84` (абсолютные адреса процесса).
    ///
    /// Файл и память могут расходиться: секция `.code`, где лежат vtable, имеет
    /// права на запись, поэтому клиент или серверный патч вправе заменить слот
    /// крипты. Ровно это объясняет, почему тело `+0x74` при ненулевом флаге
    /// обязано вызвать `+0x7C`, а наш детур на thunk'е не срабатывает.
    pub vtable_slots: Vec<u32>,
    /// Куда ведёт каждый слот из [`Self::vtable_slots`] после разрешения
    /// `E9 rel32`: абсолютный адрес тела (или `0`, если слот не `E9`/нечитаем).
    ///
    /// Это и есть решающий факт: тело `+0x74` зовёт `[vtbl+0x7C]`, поэтому
    /// цель этого слота обязана быть thunk'ом GameCrypt. Если она другая —
    /// живая таблица отличается от файла, и хукать надо то, что в памяти.
    pub vtable_targets: Vec<u32>,
    /// Окно объекта вокруг флага крипты: 128 байт с `this+0x50A0`.
    ///
    /// Нужно, чтобы понять, что реально лежит в `[this+0x50BC]` (флаг или
    /// указатель на объект крипты) и где начинается ключевой материал.
    pub crypto_window: Vec<u8>,
    /// Первые байты **живого** тела обработчика `+0x74`, на которое прыгает
    /// детур. Если клиент или серверный патч изменил код обработчика, файл и
    /// память разойдутся — и дамп покажет это раньше, чем догадка.
    pub body_prologue: Vec<u8>,
}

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
/// опубликованные кадры (см. `docs/ghostline/07-diagnostics-and-signatures.md`).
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
    /// Публикатор `OUT`: успешные постановки в кольцо и отказы при заполнении.
    pub out_pushed: AtomicU64,
    pub out_ring_full: AtomicU64,
    /// Сколько раз детур сигналил публикатору о новом кадре.
    pub out_signals: AtomicU64,
    /// Сколько записей публикатор извлёк из кольца.
    pub out_drained: AtomicU64,
    /// Сколько записей опубликовано и сколько отброшено как некорректные.
    pub out_published: AtomicU64,
    pub out_invalid: AtomicU64,
    /// Сколько раз публикатор ушёл в ожидание события (простой без спина).
    pub out_idle_waits: AtomicU64,
    /// Сколько раз фоновый поток пережидал окно заморозки потоков.
    pub freeze_waits: AtomicU64,
    /// Сколько раз сработал GameCrypt-дешифр (открытые IN-пакеты).
    pub gamecrypt_decrypt_hits: AtomicU64,
    /// Сколько раз сработал GameCrypt-шифр (открытые OUT-пакеты).
    pub gamecrypt_encrypt_hits: AtomicU64,
    /// Снятое состояние GameCrypt на первом вызове по направлению: 17 байт
    /// (байт 0 не используется, далее статический ключ и счётчик). Детур только
    /// **копирует** сюда байты, без блокировок и форматирования (`INV-GL-11`);
    /// разбирает и печатает их IPC-поток в [`DebugState::snapshot`].
    pub gamecrypt_decrypt_key17: Mutex<Option<[u8; 17]>>,
    pub gamecrypt_encrypt_key17: Mutex<Option<[u8; 17]>>,
    /// Зонды обработчиков приёма по слотам vtable `+0x74`: клиентского
    /// (`CClientSocket`/`CDummySocket`) и авторизационного (`CAuthSocket`).
    /// Отвечают на вопрос, какой путь приёма живой и включена ли у объекта
    /// крипта (`[this+0x50BC]`), не требуя отладчика.
    pub recv_probe_client_hits: AtomicU64,
    pub recv_probe_auth_hits: AtomicU64,
    /// Сколько вызовов зонда пришлось на объект с включённой криптой.
    pub recv_probe_client_crypto_on: AtomicU64,
    pub recv_probe_auth_crypto_on: AtomicU64,
    /// Сколько вызовов пришло с длиной, кратной 8 (признак блочного шифра).
    pub recv_probe_client_align8: AtomicU64,
    pub recv_probe_auth_align8: AtomicU64,
    /// Сколько открытых IN-кадров опубликовала обёртка **клиентского**
    /// обработчика `+0x74` (`CClientSocket`/`CDummySocket`).
    ///
    /// Это основной путь IN: клиентская крипта в прогоне `0.1.183` оказалась
    /// вне `Engine.dll`, поэтому GameCrypt-хук молчит, а открытые байты даёт
    /// возврат самого обработчика. Ненулевое значение при `gamecrypt: decrypt=0`
    /// — норма, а не сбой.
    ///
    /// Кадры авторизационного сокета (`CAuthSocket`) сюда не входят: это другое
    /// соединение, и по этому счётчику решают, можно ли глушить сокетный слой
    /// игрового IN.
    pub recv_probe_plaintext_published: AtomicU64,
    /// Путь последнего вызова зонда: [`RECV_PROBE_CLIENT`] или
    /// [`RECV_PROBE_AUTH`]; `NONE` — зонд ещё не срабатывал.
    pub recv_probe_last_path: AtomicU64,
    /// Последний вызов зонда: объект, его vtable, флаг крипты и длина.
    pub recv_probe_last_this: AtomicUsize,
    pub recv_probe_last_vtable: AtomicUsize,
    pub recv_probe_last_flag: AtomicI64,
    pub recv_probe_last_len: AtomicI64,
    /// Первый вызов зонда на объекте с включённой криптой: состояние крипты и
    /// шифртекст, снятые **до** вызова тела. Это пара «состояние + байты», по
    /// которой расшифровка проверяется офлайн без нового прогона.
    pub recv_probe_capture: Mutex<Option<RecvProbeCapture>>,
    /// Сколько раз снимок уже выводил содержимое снятой пары. Полное состояние
    /// Blowfish — 4168 байт, поэтому подробности печатаются один раз, а не в
    /// каждой секундной строке снимка.
    pub recv_probe_capture_reported: AtomicU64,
    /// База `Engine.dll` этого запуска (`0` — ещё не известна). Нужна, чтобы
    /// перевести `vtable` объекта зонда в RVA и назвать класс.
    pub engine_base: AtomicU64,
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

    /// Учитывает попадание в детур GameCrypt (дешифр или шифр).
    pub fn record_gamecrypt(&self, decrypt: bool) {
        let counter = if decrypt {
            &self.counters.gamecrypt_decrypt_hits
        } else {
            &self.counters.gamecrypt_encrypt_hits
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Запоминает состояние GameCrypt (17 байт) при первом вызове направления.
    ///
    /// Вызывается из детура, поэтому только `try_lock` + копия 17 байт: ни
    /// файлового ввода-вывода, ни форматирования (`INV-GL-11`). Если замок
    /// занят IPC-потоком, состояние не сохраняется — следующая попытка придёт
    /// со следующим пакетом.
    /// # Safety
    ///
    /// `key` должен указывать на доступные для чтения 17 байт; вызов
    /// выполняется из детура GameCrypt с ключом, переданным в `key`.
    pub unsafe fn record_gamecrypt_state(&self, decrypt: bool, key: *const u8) {
        if key.is_null() {
            return;
        }
        let slot = if decrypt {
            &self.counters.gamecrypt_decrypt_key17
        } else {
            &self.counters.gamecrypt_encrypt_key17
        };
        let Ok(mut guard) = slot.try_lock() else {
            return;
        };
        if guard.is_some() {
            return;
        }
        let mut state = [0_u8; 17];
        // Чтение источника не выходит за 17 байт ключа GameCrypt.
        unsafe {
            std::ptr::copy_nonoverlapping(key, state.as_mut_ptr(), state.len());
        }
        *guard = Some(state);
    }

    /// Счётчик попаданий GameCrypt-дешифра.
    pub fn counters_gamecrypt_decrypt_hits(&self) -> u64 {
        self.counters.gamecrypt_decrypt_hits.load(Ordering::Relaxed)
    }

    /// Счётчик попаданий GameCrypt-шифра.
    pub fn counters_gamecrypt_encrypt_hits(&self) -> u64 {
        self.counters.gamecrypt_encrypt_hits.load(Ordering::Relaxed)
    }

    /// Запоминает базу `Engine.dll` для перевода vtable объектов в RVA.
    pub fn set_engine_base(&self, base: u32) {
        self.counters
            .engine_base
            .store(u64::from(base), Ordering::SeqCst);
    }

    /// Учитывает вызов зонда обработчика приёма.
    ///
    /// `path` — [`RECV_PROBE_CLIENT`] или [`RECV_PROBE_AUTH`]. Вызывается из
    /// детура, поэтому только атомарные операции: ни блокировок, ни
    /// форматирования (`INV-GL-11`).
    pub fn record_recv_probe(&self, path: u64, this: usize, vtable: usize, flag: i64, len: i64) {
        match path {
            RECV_PROBE_AUTH => {
                self.counters
                    .recv_probe_auth_hits
                    .fetch_add(1, Ordering::Relaxed);
                if flag != 0 {
                    self.counters
                        .recv_probe_auth_crypto_on
                        .fetch_add(1, Ordering::Relaxed);
                }
                if len > 2 && (len - 2) % 8 == 0 {
                    self.counters
                        .recv_probe_auth_align8
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            _ => {
                self.counters
                    .recv_probe_client_hits
                    .fetch_add(1, Ordering::Relaxed);
                if flag != 0 {
                    self.counters
                        .recv_probe_client_crypto_on
                        .fetch_add(1, Ordering::Relaxed);
                }
                if len > 2 && (len - 2) % 8 == 0 {
                    self.counters
                        .recv_probe_client_align8
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        self.counters
            .recv_probe_last_path
            .store(path, Ordering::Relaxed);
        self.counters
            .recv_probe_last_this
            .store(this, Ordering::Relaxed);
        self.counters
            .recv_probe_last_vtable
            .store(vtable, Ordering::Relaxed);
        self.counters
            .recv_probe_last_flag
            .store(flag, Ordering::Relaxed);
        self.counters
            .recv_probe_last_len
            .store(len, Ordering::Relaxed);
    }

    /// Сохраняет состояние крипты и шифртекст первого вызова на объекте с
    /// включённой криптой.
    ///
    /// Не блокируется: `try_lock`, при занятости снимок пропускается, и
    /// следующая попытка придёт со следующим кадром. Состояние копируется
    /// из памяти клиента — адреса уже проверены вызывающей стороной
    /// (`range_is_readable`), потому что детур не должен падать из-за
    /// нечитаемого поля.
    pub fn record_recv_probe_capture(&self, capture: RecvProbeCapture) {
        let Ok(mut guard) = self.counters.recv_probe_capture.try_lock() else {
            return;
        };
        if guard.is_some() {
            return;
        }
        *guard = Some(capture);
    }

    /// Учитывает открытый IN-кадр, опубликованный обёрткой `+0x74`.
    pub fn record_recv_probe_plaintext(&self) {
        self.counters
            .recv_probe_plaintext_published
            .fetch_add(1, Ordering::Relaxed);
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

    /// Учитывает постановку кадра в кольцо публикатора `OUT`.
    pub fn record_out_push(&self, pushed: bool) {
        if pushed {
            self.counters.out_pushed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.counters.out_ring_full.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Учитывает сигнал публикатору `OUT`.
    pub fn record_out_signal(&self) {
        self.counters.out_signals.fetch_add(1, Ordering::Relaxed);
    }

    /// Учитывает извлечение записи публикатором `OUT`.
    pub fn record_out_drain(&self) {
        self.counters.out_drained.fetch_add(1, Ordering::Relaxed);
    }

    /// Учитывает публикацию записи `OUT` и отбраковку некорректной.
    pub fn record_out_publish(&self, valid: bool) {
        if valid {
            self.counters.out_published.fetch_add(1, Ordering::Relaxed);
        } else {
            self.counters.out_invalid.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Учитывает уход публикатора `OUT` в ожидание события.
    pub fn record_out_idle_wait(&self) {
        self.counters.out_idle_waits.fetch_add(1, Ordering::Relaxed);
    }

    /// Учитывает ожидание снятия заморозки потоков.
    pub fn record_freeze_wait(&self) {
        self.counters.freeze_waits.fetch_add(1, Ordering::Relaxed);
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

    /// Строка снимка о зондах обработчиков приёма.
    ///
    /// Отвечает на три вопроса одним прогоном: какой `+0x74` реально
    /// вызывается (значит, какой класс сокета живой), включена ли у объекта
    /// крипта (`[this+0x50BC]`) и каким ключом/алгоритмом шифруется тело.
    fn recv_probe_snapshot(&self) -> String {
        let client_hits = self.counters.recv_probe_client_hits.load(Ordering::Relaxed);
        let auth_hits = self.counters.recv_probe_auth_hits.load(Ordering::Relaxed);
        if client_hits == 0 && auth_hits == 0 {
            return "recv probe: не срабатывал (ни один +0x74 не вызывался)\n".to_owned();
        }
        let mut out = format!(
            "recv probe: client={client_hits} (crypto_on={} align8={}) \
             auth={auth_hits} (crypto_on={} align8={}) plaintext_pub={}\n",
            self.counters
                .recv_probe_client_crypto_on
                .load(Ordering::Relaxed),
            self.counters
                .recv_probe_client_align8
                .load(Ordering::Relaxed),
            self.counters
                .recv_probe_auth_crypto_on
                .load(Ordering::Relaxed),
            self.counters.recv_probe_auth_align8.load(Ordering::Relaxed),
            self.counters
                .recv_probe_plaintext_published
                .load(Ordering::Relaxed),
        );
        let path = self.counters.recv_probe_last_path.load(Ordering::Relaxed);
        let path_name = match path {
            RECV_PROBE_AUTH => "CAuthSocket",
            RECV_PROBE_CLIENT => "CClientSocket",
            _ => "none",
        };
        let this = self.counters.recv_probe_last_this.load(Ordering::Relaxed);
        let vtable = self.counters.recv_probe_last_vtable.load(Ordering::Relaxed);
        let flag = self.counters.recv_probe_last_flag.load(Ordering::Relaxed);
        let len = self.counters.recv_probe_last_len.load(Ordering::Relaxed);
        out.push_str(&format!(
            "  live path: {path_name} last this=0x{this:08x} vtable=0x{vtable:08x} \
             crypto_flag={flag} frame_len={len}\n"
        ));
        // Vtable получается из `*(u32*)this`, а слоты `+0x70/+0x74` у трёх
        // сетевых классов разные. Сверка по RVA называет класс без ручной
        // расшифровки адресов и заодно ловит случай, когда путь и vtable
        // противоречат друг другу (значит, детур стоит не там).
        if vtable != 0 {
            let base = self.counters.engine_base.load(Ordering::Relaxed);
            let rva = if base != 0 {
                Some(vtable.wrapping_sub(base as usize) as u32)
            } else {
                None
            };
            out.push_str(&format!(
                "  vtable class: {} (base=0x{base:08x} rva={})\n",
                vtable_class_by_rva(rva),
                rva.map_or_else(|| "?".to_owned(), |value| format!("0x{value:x}")),
            ));
        }
        let Ok(guard) = self.counters.recv_probe_capture.try_lock() else {
            out.push_str("  capture: занят\n");
            return out;
        };
        let Some(capture) = guard.as_ref() else {
            out.push_str("  capture: нет (крипта ни разу не была включена)\n");
            return out;
        };
        let capture_path = match capture.path {
            RECV_PROBE_AUTH => "CAuthSocket",
            RECV_PROBE_CLIENT => "CClientSocket",
            _ => "none",
        };
        out.push_str(&format!(
            "  capture: path={capture_path} this=0x{:08x} vtable=0x{:08x} \
             crypto_flag={} frame_len={} state_offset=0x{:x}\n",
            capture.this,
            capture.vtable,
            capture.crypto_flag,
            capture.frame_len,
            capture.state_offset
        ));
        // Слоты живой vtable и цели их `E9` компактны (6 слов) и решают вопрос
        // «совпадает ли память с файлом», поэтому печатаются в каждой строке.
        let base = self.counters.engine_base.load(Ordering::Relaxed) as u32;
        let as_rva = |value: u32| {
            if value == 0 {
                "--------".to_owned()
            } else if base != 0 {
                format!("{:08x}", value.wrapping_sub(base))
            } else {
                format!("{value:08x}")
            }
        };
        if !capture.vtable_slots.is_empty() {
            out.push_str(&format!(
                "  live vtable slots rva(+70,+74,+78,+7c,+80,+84): {}\n",
                capture
                    .vtable_slots
                    .iter()
                    .map(|slot| as_rva(*slot))
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
        if !capture.vtable_targets.is_empty() {
            out.push_str(&format!(
                "  live vtable targets rva(+70..+84): {}\n",
                capture
                    .vtable_targets
                    .iter()
                    .map(|target| as_rva(*target))
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
            // Решающий слот: тело `+0x74` при ненулевом флаге всегда зовёт
            // `[vtbl+0x7C]`. Сравниваем **сырой слот**, а не разрешённую цель:
            // GameCrypt-хук ставится раньше зондов, поэтому у исправного thunk'а
            // разрешённая цель — уже наш детур.
            let decrypt_slot = capture.vtable_slots.get(3).copied().unwrap_or(0);
            let expected_thunk = base.wrapping_add(0x3116);
            let expected_body = base.wrapping_add(0x102070);
            let verdict = if base == 0 {
                "база неизвестна"
            } else if decrypt_slot == expected_thunk {
                "+7c -> thunk дешифра (хук должен работать)"
            } else if decrypt_slot == expected_body {
                "+7c -> тело напрямую (thunk обойдён)"
            } else if decrypt_slot == 0 {
                "+7c нечитаем"
            } else {
                "+7c -> ДРУГОЙ адрес: живая таблица подменена"
            };
            out.push_str(&format!("  slot +7c verdict: {verdict}\n"));
        }
        // Подробности (байты) печатаются один раз: состояние Blowfish — 4 КБ.
        if self
            .counters
            .recv_probe_capture_reported
            .fetch_add(1, Ordering::Relaxed)
            > 0
        {
            return out;
        }
        out.push_str(&format!(
            "  capture body({}): {}\n",
            capture.body.len(),
            hex_bytes(&capture.body)
        ));
        out.push_str(&format!(
            "  capture state({}): {}\n",
            capture.state.len(),
            hex_bytes(&capture.state)
        ));
        if !capture.crypto_window.is_empty() {
            out.push_str(&format!(
                "  crypto window({}): {}\n",
                capture.crypto_window.len(),
                hex_bytes(&capture.crypto_window)
            ));
        }
        if !capture.body_prologue.is_empty() {
            out.push_str(&format!(
                "  live body prologue({}): {}\n",
                capture.body_prologue.len(),
                hex_bytes(&capture.body_prologue)
            ));
        }
        out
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
        let out_pushed = self.counters.out_pushed.load(Ordering::Relaxed);
        let out_ring_full = self.counters.out_ring_full.load(Ordering::Relaxed);
        let out_signals = self.counters.out_signals.load(Ordering::Relaxed);
        let out_drained = self.counters.out_drained.load(Ordering::Relaxed);
        let out_published = self.counters.out_published.load(Ordering::Relaxed);
        let out_invalid = self.counters.out_invalid.load(Ordering::Relaxed);
        let out_idle_waits = self.counters.out_idle_waits.load(Ordering::Relaxed);
        let freeze_waits = self.counters.freeze_waits.load(Ordering::Relaxed);
        out.push_str(&format!(
            "out publisher: pushed={out_pushed} ring_full={out_ring_full} signals={out_signals} \
             drained={out_drained} published={out_published} invalid={out_invalid} \
             idle_waits={out_idle_waits} freeze_waits={freeze_waits}\n"
        ));
        let gc_dec = self.counters.gamecrypt_decrypt_hits.load(Ordering::Relaxed);
        let gc_enc = self.counters.gamecrypt_encrypt_hits.load(Ordering::Relaxed);
        out.push_str(&format!("gamecrypt: decrypt={gc_dec} encrypt={gc_enc}\n"));
        for (label, slot) in [
            ("IN", &self.counters.gamecrypt_decrypt_key17),
            ("OUT", &self.counters.gamecrypt_encrypt_key17),
        ] {
            let Ok(guard) = slot.try_lock() else {
                continue;
            };
            let Some(state) = guard.as_ref() else {
                continue;
            };
            let counter = u64::from_le_bytes([
                state[9], state[10], state[11], state[12], state[13], state[14], state[15],
                state[16],
            ]);
            out.push_str(&format!(
                "gamecrypt state {label}: key17={} static_key={} counter={}\n",
                hex_bytes(state),
                hex_bytes(&state[1..9]),
                counter
            ));
        }
        out.push_str(&format!(
            "last recv: this=0x{:08x} data=0x{:08x} len={}\n",
            self.counters.last_recv_this.load(Ordering::Relaxed),
            self.counters.last_recv_data.load(Ordering::Relaxed),
            self.counters.last_recv_len.load(Ordering::Relaxed),
        ));
        out.push_str(&self.recv_probe_snapshot());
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

/// Тот же hex, но байты разделены пробелами — читаемее в снимке состояния.
fn hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| hex(&[*byte]))
        .collect::<Vec<_>>()
        .join(" ")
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

    /// Зонд, который ещё не срабатывал, обязан сообщать об этом прямо: иначе
    /// «нет строки» неотличимо от «нет попаданий».
    #[test]
    fn recv_probe_snapshot_reports_silence_without_hits() {
        let state = DebugState::new();
        let text = state.snapshot();
        assert!(
            text.contains("recv probe: не срабатывал"),
            "снимок без попаданий должен явно говорить о молчании: {text}"
        );
    }

    /// Счётчики разделяются по путям: клиентский `+0x74` и авторизационный
    /// различаются флагом крипты и выравниванием длины. Без разделения нельзя
    /// понять, какой класс сокета живой.
    #[test]
    fn recv_probe_separates_client_and_auth_paths() {
        let state = DebugState::new();
        // Клиент: крипта включена, тело 8-байтно выровнено (frame_len-2 кратно 8).
        state.record_recv_probe(RECV_PROBE_CLIENT, 0x1234_5678, 0x1088_B52C, 1, 186);
        // Авторизация: крипта выключена, тело не выровнено.
        state.record_recv_probe(RECV_PROBE_AUTH, 0x1000_2000, 0x1088_B69C, 0, 11);

        let text = state.snapshot();
        assert!(
            text.contains("client=1 (crypto_on=1 align8=1)"),
            "клиентский путь должен учитывать крипту и выравнивание: {text}"
        );
        assert!(
            text.contains("auth=1 (crypto_on=0 align8=0)"),
            "auth-путь не должен наследовать счётчики клиента: {text}"
        );
        assert!(
            text.contains("live path: CAuthSocket last this=0x10002000 vtable=0x1088b69c"),
            "последним вызывался auth-обработчик: {text}"
        );
    }

    /// Счётчик открытых IN-кадров обязан быть виден в снимке: при подменённой
    /// клиентской крипте он единственное свидетельство, что поток идёт через
    /// обёртку `+0x74`, а не через GameCrypt.
    #[test]
    fn recv_probe_snapshot_reports_plaintext_publications() {
        let state = DebugState::new();
        state.record_recv_probe(RECV_PROBE_CLIENT, 0x1234_5678, 0x1088_B52C, 1, 23);
        state.record_recv_probe_plaintext();
        state.record_recv_probe_plaintext();

        let text = state.snapshot();
        assert!(
            text.contains("plaintext_pub=2"),
            "снимок должен показывать открытые кадры обёртки: {text}"
        );
    }

    /// Снятая пара «состояние + шифртекст» печатается с параметрами объекта,
    /// по которым офлайн-расшифровка воспроизводится без догадок.
    #[test]
    fn recv_probe_capture_is_reported_once_with_state_and_body() {
        let state = DebugState::new();
        state.record_recv_probe(RECV_PROBE_CLIENT, 0x2000_0000, 0x1088_B52C, 1, 12);
        state.record_recv_probe_capture(RecvProbeCapture {
            path: RECV_PROBE_CLIENT,
            this: 0x2000_0000,
            vtable: 0x1088_B52C,
            crypto_flag: 1,
            frame_len: 12,
            body: vec![0xAA, 0xBB],
            state: vec![0x11, 0x22, 0x33],
            state_offset: 0x50D1,
            vtable_slots: vec![0x0241_2AC6, 0x0240_89E0, 0x0240_E408, 0x0240_3116],
            vtable_targets: vec![0x0252_B410, 0x0252_0E60, 0x0250_1FD0, 0x0240_3116],
            crypto_window: vec![0x01, 0x00, 0x00, 0x00],
            body_prologue: vec![0x53, 0x55, 0x8B, 0xE9],
        });

        state.set_engine_base(0x0240_0000);
        let first = state.snapshot();
        assert!(first.contains("capture: path=CClientSocket"));
        assert!(first.contains("state_offset=0x50d1"));
        assert!(first.contains("capture body(2): aa bb"));
        assert!(first.contains("capture state(3): 11 22 33"));
        // Живые слоты и цели переходов: по ним видно, совпадает ли память с
        // файлом. Печатаются в RVA от базы образа.
        assert!(
            first.contains("live vtable slots rva(+70,+74,+78,+7c,+80,+84): 00012ac6 000089e0 0000e408 00003116"),
            "слоты живой vtable должны печататься в RVA: {first}"
        );
        assert!(
            first
                .contains("live vtable targets rva(+70..+84): 0012b410 00120e60 00101fd0 00003116"),
            "цели переходов должны печататься в RVA: {first}"
        );
        assert!(
            first.contains("slot +7c verdict: +7c -> thunk дешифра (хук должен работать)"),
            "слот +7c на thunk — норма, вердикт должен это сказать: {first}"
        );
        assert!(first.contains("live body prologue(4): 53 55 8b e9"));

        // Второй снимок не повторяет байты: 4 КБ состояния в каждой секундной
        // строке лога недопустимы.
        let second = state.snapshot();
        assert!(second.contains("capture: path=CClientSocket"));
        assert!(second.contains("live vtable slots rva(+70,+74,+78,+7c,+80,+84)"));
        assert!(!second.contains("capture body(2)"));
        assert!(!second.contains("capture state(3)"));
        assert!(!second.contains("live body prologue(4)"));
    }

    /// Если слот `+0x7C` ведёт прямо в тело (thunk обойдён) или в чужой адрес,
    /// вердикт обязан называть это прямым текстом: иначе молчание GameCrypt
    /// снова придётся объяснять догадками.
    #[test]
    fn recv_probe_verdict_flags_bypassed_and_replaced_decrypt_slot() {
        const BASE: usize = 0x0240_0000;
        let capture = |slot: u32| RecvProbeCapture {
            path: RECV_PROBE_CLIENT,
            this: 0x2000_0000,
            vtable: 0x1088_B52C,
            crypto_flag: 1,
            frame_len: 12,
            body: vec![],
            state: vec![],
            state_offset: 0x50D1,
            vtable_slots: vec![0, 0, 0, slot],
            // Цель `E9` после установки хука уже указывает в наш детур — она не
            // должна влиять на вердикт, иначе исправная конфигурация краснеет.
            vtable_targets: vec![0, 0, 0, 0x0FFA_0000],
            crypto_window: vec![],
            body_prologue: vec![],
        };
        let snapshot = |slot: u32| {
            let state = DebugState::new();
            state.record_recv_probe(RECV_PROBE_CLIENT, 0x2000_0000, 0x1088_B52C, 1, 12);
            state.set_engine_base(BASE as u32);
            state.record_recv_probe_capture(capture(slot));
            state.snapshot()
        };

        let normal = snapshot((BASE + 0x3116) as u32);
        assert!(
            normal.contains("+7c -> thunk дешифра (хук должен работать)"),
            "слот на thunk — норма при уже установленном хуке: {normal}"
        );
        let body_direct = snapshot((BASE + 0x102070) as u32);
        assert!(
            body_direct.contains("+7c -> тело напрямую (thunk обойдён)"),
            "прямой переход в тело должен распознаваться: {body_direct}"
        );
        let replaced = snapshot((BASE + 0x556677) as u32);
        assert!(
            replaced.contains("+7c -> ДРУГОЙ адрес: живая таблица подменена"),
            "чужой адрес должен распознаваться: {replaced}"
        );
    }

    #[test]
    fn out_publisher_counters_appear_in_snapshot() {
        let state = DebugState::new();
        state.record_out_push(true);
        state.record_out_push(false);
        state.record_out_signal();
        state.record_out_drain();
        state.record_out_publish(true);
        state.record_out_publish(false);
        state.record_out_idle_wait();
        state.record_freeze_wait();

        let snapshot = state.snapshot();
        assert!(
            snapshot.contains(
                "out publisher: pushed=1 ring_full=1 signals=1 drained=1 published=1 \
                 invalid=1 idle_waits=1 freeze_waits=1"
            ),
            "счётчики публикатора: {snapshot}"
        );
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
