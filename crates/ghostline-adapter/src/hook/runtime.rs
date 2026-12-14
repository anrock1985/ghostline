//! Платформенный слой бэкенда `engine_packet` (Вариант A): вывод базы
//! `Engine.dll`, установка трамплинных хуков и детуры.
//!
//! Только `cfg(windows)`. Вся арифметика и разбор пакетов живут в переносимом
//! ядре (`engine`, `packet`, `events`), здесь — работа с памятью процесса и
//! потоками.
//!
//! # Правила горячего пути
//!
//! Детур исполняется в потоке игры. Он **не блокируется, не пишет в Pipe и не
//! вызывает игровые функции** (`INV-GL-11`, `03` §6.4): только копирует байты в
//! ограниченный буфер через неблокирующий [`PacketRing`] и вызывает оригинал
//! через трамплин.
//!
//! # Что подтверждено, а что черновое
//!
//! - Адресация тел (`база + RVA`) и вывод базы из IAT — по подтверждённым
//!   данным (см. `docs/ghostline/03-client-integration.md`).
//! - Приём: открытый текст снимает **обёртка обработчика `+0x74`** после
//!   возврата реального тела — путь не зависит от того, где реализована крипта
//!   (см. `docs/ghostline/04-ipc-v1.md`).
//! - Отправка: код шифра живёт в чужом модуле, поэтому перехватывается не код,
//!   а **ячейка vtable `+0x78`**; детур копирует тело до шифрования
//!   (см. `docs/ghostline/04-ipc-v1.md`).
//! - Функциональные хуки `ReceivedRawPacket`/`SendRawBunch` на этой сборке не
//!   вызываются: их счётчики остаются нулевыми, и это норма.

use super::debug::{
    ChainCapture, DebugState, Direction, RECV_PROBE_AUTH, RECV_PROBE_BLOWFISH_STATE_LEN,
    RECV_PROBE_CAPTURE_BODY, RECV_PROBE_CLIENT, RECV_PROBE_KEY_LEN, RecvProbeCapture,
};
use super::engine::{
    AUTH_CRYPT_STATE_OFFSET, BODY_PROBES, CLIENT_CRYPT_KEY_OFFSET, CRYPTO_ENABLED_OFFSET,
    CryptThunkSource, ENGINE_IMAGE_SIZE, EngineLayout, EngineRvas, L2_IAT_SLOT0_RVA,
    L2_IAT_SLOT1_RVA, SOCKET_HANDLE_OFFSET, body_address, engine_base_from_iat, looks_like_body,
    resolve_crypt_thunk_source,
};
use super::events::{CommandQueue, ObservedPacket, PacketRing, SendCommand};
use super::imports::{ImageMemory, find_import_slot, find_import_slot_by_value, import_slots};
use super::packet;
use super::rtti::{
    SocketClass, SocketVtables, enumerate_rtti_names, image_size_from_headers,
    resolve_socket_classes,
};
use super::scanner::{ScanResult, learn_signature_from_backward_scan};
use super::signature_cache::SignatureCache;
use super::signature_debug::find_function_entry_backward_default;
use super::{HookError, InlineHook, PROLOGUE_LEN, SlotHook, ThunkHook, encode_jmp_rel32};
use crate::backend;
use crate::diag;
use ghostline_proto::{PKT_DECRYPTED, StreamKind};
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

// ============================================================================
// Lock-free ring buffer for OUT packet capture from body probes
// ============================================================================

/// Single OUT packet metadata for lock-free ring buffer.
#[repr(C, align(16))]
struct OutPacketMeta {
    buf_ptr: *const u8,
    len: u16,
    probe_index: u8,
    _pad: [u8; 5],
    tick_ms: u64,
}

/// Lock-free SPSC ring buffer for OUT packets.
/// Producer: body probe detours (indices 5, 6, 7 = send_cand1/2/3).
/// Consumer: background thread that publishes to OUT ring.
struct OutPacketRing {
    mask: usize,
    buffer: std::ptr::NonNull<OutPacketMeta>,
    head: AtomicUsize, // producer index
    tail: AtomicUsize, // consumer index
}

unsafe impl Send for OutPacketRing {}
unsafe impl Sync for OutPacketRing {}

impl OutPacketRing {
    const fn new(capacity: usize) -> Self {
        assert!(capacity.is_power_of_two(), "capacity must be power of two");
        Self {
            mask: capacity - 1,
            buffer: std::ptr::NonNull::dangling(),
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }

    fn init(&mut self, capacity: usize) {
        let layout = std::alloc::Layout::array::<OutPacketMeta>(capacity).unwrap();
        self.buffer =
            std::ptr::NonNull::new(unsafe { std::alloc::alloc(layout) as *mut OutPacketMeta })
                .unwrap();
        self.mask = capacity - 1;
        self.head.store(0, Ordering::Relaxed);
        self.tail.store(0, Ordering::Relaxed);
    }

    /// Try to push OUT packet metadata. Returns false if full.
    #[inline]
    fn try_push(&self, meta: OutPacketMeta) -> bool {
        let head = self.head.load(Ordering::Acquire);
        let next = (head + 1) & self.mask;
        if next == self.tail.load(Ordering::Acquire) {
            return false; // full
        }
        unsafe { self.buffer.as_ptr().add(head).write(meta) };
        self.head.store(next, Ordering::Release);
        true
    }

    /// Pop one metadata. Returns None if empty.
    fn pop(&self) -> Option<OutPacketMeta> {
        let tail = self.tail.load(Ordering::Acquire);
        if tail == self.head.load(Ordering::Acquire) {
            return None;
        }
        let meta = unsafe { self.buffer.as_ptr().add(tail).read() };
        self.tail.store((tail + 1) & self.mask, Ordering::Release);
        Some(meta)
    }
}

/// Global OUT packet ring (4096 entries = 64KB).
static OUT_PACKET_RING: OnceLock<OutPacketRing> = OnceLock::new();

fn out_packet_ring() -> &'static OutPacketRing {
    OUT_PACKET_RING.get_or_init(|| {
        let mut ring = OutPacketRing::new(4096);
        ring.init(4096);
        ring
    })
}

/// Background thread handle for OUT packet publishing.
static OUT_PUBLISHER_THREAD: Mutex<Option<std::thread::JoinHandle<()>>> = Mutex::new(None);

/// Мьютекс и условная переменная ожидания публикатора `OUT`.
///
/// Детур кладёт кадр в кольцо и под этим же мьютексом будит публикатор, а сам
/// публикатор проверяет кольцо и засыпает под мьютексом. Общий порядок
/// исключает потерянное пробуждение без активного ожидания: в простое поток
/// спит, пока не появится кадр или не истечёт окно перепроверки заморозки.
static OUT_WAKE_LOCK: Mutex<()> = Mutex::new(());
static OUT_WAKE: Condvar = Condvar::new();

/// Будит публикатор после постановки кадра в `OUT`-кольцо.
fn notify_out_packet() {
    // Poison не должен останавливать сессию: важнее доставить наблюдение.
    let _guard = OUT_WAKE_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    OUT_WAKE.notify_one();
    debug().record_out_signal();
}

/// Проверяет кадр и публикует его в направление `OUT`.
fn publish_out_meta(meta: OutPacketMeta) {
    if meta.buf_ptr.is_null() || meta.len < 2 || meta.len > 0xFFFF {
        debug().record_out_publish(false);
        return;
    }
    let declared_len =
        unsafe { u16::from_le_bytes([*meta.buf_ptr, *meta.buf_ptr.add(1)]) as usize };
    if declared_len != meta.len as usize {
        debug().record_out_publish(false);
        return;
    }
    debug().record_out_publish(true);
    let chunk = unsafe { std::slice::from_raw_parts(meta.buf_ptr, meta.len as usize) };
    publish_socket_chunk(Direction::Out, chunk, 0);
}

/// Потоки адаптера, которые [`ThreadFreezer`] обязан **не** усыплять.
///
/// Заморозка патчей останавливает все прочие потоки `l2.exe`. Собственные
/// фоновые потоки адаптера (обслуживание pipe, публикация OUT, страж хуков)
/// исполняют **наш** код, а не код движка, поэтому их остановка не нужна и
/// опасна: остановленный посреди `diag::log_line` поток держит мьютекс лога, и
/// следующий `log_line` под заморозкой зависает навсегда. Именно это
/// оборвало прогон `0.1.189` — лог остановился ровно на входе в заморозку.
///
/// Поток установки/снятия хуков исключается отдельно как текущий; здесь
/// регистрируются остальные. Записи без блокировок: `tid` пишется один раз при
/// старте потока, чтение — атомарное.
const MAX_OWN_THREADS: usize = 8;
static OWN_THREAD_IDS: [AtomicU32; MAX_OWN_THREADS] =
    [const { AtomicU32::new(0) }; MAX_OWN_THREADS];

/// Регистрирует текущий поток как «свой», чтобы заморозка его пропускала.
pub fn register_own_thread() {
    let tid = unsafe { GetCurrentThreadId() };
    for slot in OWN_THREAD_IDS.iter() {
        if slot
            .compare_exchange(0, tid, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return;
        }
    }
}

/// Принадлежит ли `tid` потоку адаптера.
fn is_own_thread(tid: u32) -> bool {
    OWN_THREAD_IDS
        .iter()
        .any(|slot| slot.load(Ordering::SeqCst) == tid)
}

/// Признак активной заморозки игровых потоков.
///
/// Пока он ненулевой, собственные фоновые потоки адаптера обязаны **не
/// касаться кучи**: остановленный игровой поток может держать блокировку
/// аллокатора, и любая аллокация нашего потока встанет навсегда. Поэтому
/// циклы обслуживания pipe, публикации OUT и стража хуков вызывают
/// [`wait_while_frozen`] и пережидают окно патча.
static FREEZE_ACTIVE: AtomicU32 = AtomicU32::new(0);

/// Сигнал снятия заморозки.
///
/// Собственные фоновые потоки ждут событие вместо спина 200 мкс: под
/// заморозкой они не трогают кучу, а возобновляются сразу после снятия флага.
static FREEZE_WAKE_LOCK: Mutex<()> = Mutex::new(());
static FREEZE_WAKE: Condvar = Condvar::new();

/// Пережидает окно заморозки потоков, не трогая кучу.
///
/// Вызывать в начале каждой итерации собственного фонового цикла адаптера.
pub fn wait_while_frozen() {
    let mut guard = FREEZE_WAKE_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if FREEZE_ACTIVE.load(Ordering::SeqCst) != 0 {
        debug().record_freeze_wait();
    }
    while FREEZE_ACTIVE.load(Ordering::SeqCst) != 0 {
        let (next_guard, _) = FREEZE_WAKE
            .wait_timeout(guard, std::time::Duration::from_millis(10))
            .unwrap_or_else(|poison| poison.into_inner());
        guard = next_guard;
    }
}

/// Start background thread that drains OUT_PACKET_RING and publishes to OUT ring.
fn start_out_publisher() {
    let mut guard = OUT_PUBLISHER_THREAD.lock().unwrap();
    if guard.is_some() {
        return;
    }
    let handle = std::thread::spawn(|| {
        register_own_thread();
        let ring = out_packet_ring();
        loop {
            // Окно патча: не трогаем кучу, пока игровые потоки остановлены.
            wait_while_frozen();
            // Опустошаем кольцо, пока есть кадры: детур только сигналит.
            while let Some(meta) = ring.pop() {
                debug().record_out_drain();
                publish_out_meta(meta);
            }
            // Ожидание события вместо спина: детур будит нас при появлении
            // кадра. Сигнал под общим мьютексом не теряется; заморозку
            // проверяет следующая итерация после пробуждения.
            let guard = OUT_WAKE_LOCK
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if let Some(meta) = ring.pop() {
                debug().record_out_drain();
                drop(guard);
                publish_out_meta(meta);
                continue;
            }
            debug().record_out_idle_wait();
            let _guard = OUT_WAKE
                .wait(guard)
                .unwrap_or_else(|poison| poison.into_inner());
        }
    });
    *guard = Some(handle);
}

pub const CURRENT_PROCESS: isize = -1;
const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
const THREAD_SUSPEND_RESUME: u32 = 0x0002;
const PAGE_READWRITE: u32 = 0x04;
pub const MEM_COMMIT: u32 = 0x1000;
/// Memory protection constants for VirtualQuery
pub const PAGE_READONLY: u32 = 0x02;
pub const PAGE_READWRITE_: u32 = 0x04;
pub const PAGE_WRITECOPY: u32 = 0x08;
pub const PAGE_EXECUTE: u32 = 0x10;
pub const PAGE_EXECUTE_READ: u32 = 0x20;
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
pub const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
pub const PAGE_GUARD: u32 = 0x100;
/// Верхняя граница пользовательского адресного пространства 32-битного процесса.
const USER_SPACE_END: usize = 0x8000_0000;

/// Минимальные поля `MEMORY_BASIC_INFORMATION` (32-битная раскладка).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MemoryBasicInformation {
    pub base_address: usize,
    pub allocation_base: usize,
    pub allocation_protect: u32,
    pub region_size: usize,
    pub state: u32,
    pub protect: u32,
    pub kind: u32,
}

/// Прямоугольник окна (`RECT`): нужен, чтобы выбрать главное окно процесса по
/// площади, как это делает нативный загрузчик.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct WindowRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

/// Запись о потоке для [`CreateToolhelp32Snapshot`] (`THREADENTRY32`).
///
/// Раскладка обязана совпадать с Win32 **точно до байта**: ядро сверяет
/// `dw_size` с собственным `sizeof(THREADENTRY32)` и при несовпадении
/// возвращает `FALSE` (`ERROR_INVALID_PARAMETER`). Пропущенное поле
/// `tp_delta_pri` укоротило бы структуру до 24 байт вместо 28, и перечисление
/// молча не вернуло бы ни одного потока — заморозка бы не состоялась
/// (наблюдалось `suspended_threads=0`).
#[repr(C)]
struct ThreadEntry32 {
    dw_size: u32,
    cnt_usage: u32,
    th32_thread_id: u32,
    th32_owner_process_id: u32,
    tp_base_pri: i32,
    tp_delta_pri: i32,
    dw_flags: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn GetModuleFileNameW(module: *mut c_void, filename: *mut u16, size: u32) -> u32;
    pub fn GetCurrentProcessId() -> u32;
    pub fn GetCurrentThreadId() -> u32;
    fn GetTickCount64() -> u64;
    pub fn ReadProcessMemory(
        process: isize,
        base: *const c_void,
        buffer: *mut c_void,
        size: usize,
        read: *mut usize,
    ) -> i32;
    pub fn WriteProcessMemory(
        process: isize,
        base: *mut c_void,
        buffer: *const c_void,
        size: usize,
        written: *mut usize,
    ) -> i32;
    fn VirtualProtect(
        address: *mut c_void,
        size: usize,
        new_protect: u32,
        old_protect: *mut u32,
    ) -> i32;
    pub fn VirtualQuery(
        address: *const c_void,
        buffer: *mut MemoryBasicInformation,
        length: usize,
    ) -> usize;
    fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> isize;
    fn Thread32First(snapshot: isize, entry: *mut ThreadEntry32) -> i32;
    fn Thread32Next(snapshot: isize, entry: *mut ThreadEntry32) -> i32;
    fn OpenThread(access: u32, inherit: i32, thread_id: u32) -> isize;
    fn SuspendThread(thread: isize) -> u32;
    fn ResumeThread(thread: isize) -> u32;
    fn CloseHandle(handle: isize) -> i32;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn GetLastError() -> u32;
}

const INVALID_HANDLE_VALUE: isize = -1;
const THREAD_QUERY_INFORMATION: u32 = 0x0040;
const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
/// Класс `ThreadQuerySetWin32StartAddress` для `NtQueryInformationThread`.
const THREAD_QUERY_SET_WIN32_START_ADDRESS: u32 = 9;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationThread(
        thread: isize,
        class: u32,
        info: *mut c_void,
        info_len: u32,
        ret: *mut u32,
    ) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SetWindowLongW(hwnd: *mut c_void, index: i32, value: i32) -> i32;
    fn GetWindowLongW(hwnd: *mut c_void, index: i32) -> i32;
    fn CallWindowProcW(
        prev: WndProc,
        hwnd: *mut c_void,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize;
    fn DefWindowProcW(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn PostMessageW(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> i32;
    fn EnumWindows(callback: Option<EnumWindowsCallback>, lparam: isize) -> i32;
    fn GetWindowThreadProcessId(hwnd: *mut c_void, pid: *mut u32) -> u32;
    fn GetClassNameW(hwnd: *mut c_void, class: *mut u16, max_count: i32) -> i32;
    fn IsWindow(hwnd: *mut c_void) -> i32;
    fn IsWindowVisible(hwnd: *mut c_void) -> i32;
    fn GetWindowRect(hwnd: *mut c_void, rect: *mut WindowRect) -> i32;
}

/// Оконная процедура клиента. Адаптер подменяет её на время сеанса, чтобы
/// drain очереди `SendPacket` исполнялся в игровом потоке (`03` §7.4).
type WndProc = unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize;

/// Колбэк [`EnumWindows`]: `1` продолжает перебор.
type EnumWindowsCallback = unsafe extern "system" fn(*mut c_void, isize) -> i32;

/// Ошибка установки бэкенда. Все варианты — безопасный отказ: клиент остаётся
/// нетронутым, бэкенд не активируется.
#[derive(Debug)]
pub enum EngineHookError {
    /// Не удалось прочитать слот IAT (память недоступна).
    IatRead { slot: &'static str, code: u32 },
    /// База `Engine.dll` не определена: слоты не разрешены или расходятся.
    BaseUnresolved,
    /// По адресу тела нет стандартного пролога MSVC — вероятно, не та сборка.
    UnexpectedPrologue { rva: u32 },
    /// SHA-256 `l2.exe`/`Engine.dll` не совпали с профилем (`INV-GL-09`).
    ProfileMismatch(String),
    /// Не удалось поставить трамплинный хук.
    HookFailed(super::HookError),
}

impl std::fmt::Display for EngineHookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IatRead { slot, code } => {
                write!(f, "не удалось прочитать IAT {slot} (код {code})")
            }
            Self::BaseUnresolved => write!(f, "база Engine.dll не определена по IAT"),
            Self::UnexpectedPrologue { rva } => {
                write!(f, "по RVA тела 0x{rva:x} нет стандартного пролога MSVC")
            }
            Self::ProfileMismatch(detail) => {
                write!(f, "профиль сборки не совпал: {detail}")
            }
            Self::HookFailed(err) => write!(f, "установка хука не удалась: {err:?}"),
        }
    }
}

impl std::error::Error for EngineHookError {}

/// Буферы наблюдений, общие для всех установок.
///
/// Живут в статике, потому что доступны из детуров вне владельца [`EngineBridge`],
/// и создаются один раз: переподключение (regeneration) переустанавливает хуки,
/// но буферы и их содержимое сохраняются.
static RING_IN: OnceLock<Arc<PacketRing>> = OnceLock::new();
static RING_OUT: OnceLock<Arc<PacketRing>> = OnceLock::new();

/// Накопитель хвоста входящего потока (поток приёма один — гонки нет).
static ASSEMBLER: OnceLock<Mutex<packet::PacketAssembler>> = OnceLock::new();

/// Диагностическое состояние перехвата (счётчики, сэмплы, заметки установки).
static DEBUG: OnceLock<DebugState> = OnceLock::new();

/// Счётчики попаданий в детуры — быстрый доступ без блокировки.
static RECV_HITS: AtomicU64 = AtomicU64::new(0);
static SEND_HITS: AtomicU64 = AtomicU64::new(0);

/// Доступ к диагностике (ленивая инициализация).
fn debug() -> &'static DebugState {
    DEBUG.get_or_init(DebugState::new)
}

/// Идентификатор текущего потока — для пометки сэмплов (поток игры/приёма).
fn current_tid() -> u32 {
    unsafe { GetCurrentThreadId() }
}

/// Исполняется ли прямо сейчас синтетическая отправка в этом потоке.
fn in_synthetic_send() -> bool {
    let tid = SYNTHETIC_SEND_TID.load(Ordering::SeqCst);
    tid != 0 && tid == current_tid()
}

/// Оригинальные точки входа, снятые трамплином. `0` — хук не активен.
static ORIG_SEND: AtomicUsize = AtomicUsize::new(0);
static ORIG_RECV: AtomicUsize = AtomicUsize::new(0);

/// Адреса тел GameCrypt, на которые переадресуют перехваченные thunk'и.
/// Тело вызывается напрямую (thunk уже перезаписан на детур), поэтому храним
/// именно тело, а не thunk.
static GAMECRYPT_DECRYPT_ORIG: AtomicUsize = AtomicUsize::new(0);
static GAMECRYPT_ENCRYPT_ORIG: AtomicUsize = AtomicUsize::new(0);

/// Тела обработчиков приёма, на которые переадресуют перехваченные thunk'и
/// `+0x74` (`CClientSocket`/`CDummySocket` и `CAuthSocket`).
///
/// Заполняются **до** установки соответствующего thunk-хука, чтобы первый же
/// вызов детура уже имел куда перейти.
static RECV_PROBE_CLIENT_BODY: AtomicUsize = AtomicUsize::new(0);
static RECV_PROBE_AUTH_BODY: AtomicUsize = AtomicUsize::new(0);

/// Активна ли обёртка **клиентского** обработчика `+0x74`, публикующая
/// открытый кадр.
///
/// Если да, IAT-путь перестаёт публиковать IN-кадры: они пришли бы в Pipe
/// дважды — сначала зашифрованными с сокетного слоя, потом открытыми из
/// обёртки. Флаг ставится после **первой успешной публикации** обёртки, а не
/// при установке хука: пока обёртка не доказала, что стоит на живом пути,
/// сокетный слой остаётся страховкой. Снимается при восстановлении хуков.
static RECV_PLAINTEXT_ACTIVE: AtomicU32 = AtomicU32::new(0);

/// Активен ли детур шифра, публикующий открытый OUT.
///
/// Симметричен [`RECV_PLAINTEXT_ACTIVE`]: пока шифр-хук (thunk или ячейка
/// vtable) не опубликовал ни одного открытого кадра, сокетный слой публикует
/// OUT зашифрованным — это страховка, ведь код крипты может жить в чужом
/// модуле и хук может не встать. После первой успешной публикации открытого
/// OUT сокетный слой перестаёт дублировать те же байты шифртекстом. Флаг
/// ставится только у клиентского пути отправки.
static SEND_PLAINTEXT_ACTIVE: AtomicU32 = AtomicU32::new(0);

/// Адрес thunk и эффективный детур установленной клиентской обёртки `+0x74`.
///
/// Нужны стражу: он перепроверяет, жив ли патч и указывает ли живой слот
/// vtable всё ещё на этот thunk. Если обёртка перестала вызываться, а мьют
/// [`RECV_PLAINTEXT_ACTIVE`] остался, IN исчез бы совсем при живом клиенте.
static RECV_CLIENT_HOOK_TARGET: AtomicUsize = AtomicUsize::new(0);
static RECV_CLIENT_HOOK_DETOUR: AtomicUsize = AtomicUsize::new(0);

/// Адрес ячейки `CClientSocket+0x78` и наш детур шифра.
///
/// Нужны стражу: клиент может заменить указатель ячейки своим модулем крипты
/// уже после раннего attach. Тогда детур перестаёт вызываться, и страж
/// возвращает подмену, запомнив новый оригинал. Если восстановить не удалось,
/// мьют [`SEND_PLAINTEXT_ACTIVE`] снимается, чтобы OUT не исчез вовсе.
static SEND_SLOT_HOOK_TARGET: AtomicUsize = AtomicUsize::new(0);
static SEND_SLOT_HOOK_DETOUR: AtomicUsize = AtomicUsize::new(0);

/// Оригинал шифра авторизационного сокета (`CAuthSocket+0x80`).
///
/// Здесь перехватывается **ячейка vtable**, а не код: тело `0x10403140` лежит
/// в `Engine.dll`, но решение I4 — держать auth-путь отдельно от игрового
/// (`CClientSocket+0x78`) и не смешивать их мьюты.
static AUTH_ENCRYPT_ORIG: AtomicUsize = AtomicUsize::new(0);
/// Ячейка `CAuthSocket+0x80` и её детур — для стража и диагностики.
static AUTH_SLOT_HOOK_TARGET: AtomicUsize = AtomicUsize::new(0);
static AUTH_SLOT_HOOK_DETOUR: AtomicUsize = AtomicUsize::new(0);

/// Живые контексты соединений, снятые с хуков.
///
/// `CClientSocket*` нужен `SendPacket` в игре: клиентский `Send` принимает
/// объект первым аргументом и сам шифрует/пишет в сокет. `CAuthSocket*` нужен
/// `SendPacket` на входе (`stream=Login`). Адреса обновляются на каждом кадре —
/// объект может быть пересоздан при переподключении.
static CLIENT_SOCKET_CONTEXT: AtomicUsize = AtomicUsize::new(0);
static AUTH_SOCKET_CONTEXT: AtomicUsize = AtomicUsize::new(0);

/// Номер поколения авторизационного соединения.
///
/// Увеличивается, когда живой `CAuthSocket*` меняется на другой объект. По нему
/// IPC-поток отличает повторный вход (новый сокет входа) от запоздалого кадра
/// прежнего соединения и возвращает стадию в `Login` (`S2-ER-09`).
static AUTH_SOCKET_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Последний опознанный сокет: `handle` ОС и признак авторизационного
/// соединения.
///
/// Сокетный слой (`ws2_32!send`/`recv`) не знает, игровой это сокет или
/// авторизационный: детур видит только `SOCKET`. Поэтому связь «handle →
/// поток» запоминается при каждом входе в обработчик соединения (там известен
/// `CAuthSocket*`/`CClientSocket*` и его `[this+0x38]`). Тогда login-дубли
/// сокетного слоя помечаются `PKT_AUTH_STREAM`, а не выдают себя за игровой OUT.
static SOCKET_STREAM_HANDLE: AtomicU64 = AtomicU64::new(0);
static SOCKET_STREAM_IS_AUTH: AtomicBool = AtomicBool::new(false);


/// Поток, который прямо сейчас исполняет `SendPacket` через клиентский `Send`.
///
/// Ноль — синтетической отправки нет. Пока флаг выставлен, шифр-детур
/// `+0x78` не публикует тот же кадр вторым событием: открытые байты уже
/// уйдут из drain как `PKT_SYNTHETIC`. Сравнение с `GetCurrentThreadId`
/// защищает от чужого потока, который в это же время отправил настоящий кадр.
static SYNTHETIC_SEND_TID: AtomicU32 = AtomicU32::new(0);

/// Момент завершения установки хуков (`S2-ER-03`).
///
/// Ноль — хуки ещё не готовы. Первые Login-кадры IN и OUT фиксируются один раз
/// каждый, чтобы по журналу был виден зазор «хук → первый кадр входа».
static HOOKS_READY_MS: AtomicU64 = AtomicU64::new(0);
static FIRST_LOGIN_IN_MS: AtomicU64 = AtomicU64::new(0);
static FIRST_LOGIN_OUT_MS: AtomicU64 = AtomicU64::new(0);

/// Очередь `SendPacket` и окно, в процедуре которого её разбирает игровой поток.
///
/// `INV-GL-11`: отправка никогда не выполняется из детура. IPC-поток только
/// кладёт кадр в очередь и будит окно; вызов клиентского `Send` делает игровой
/// поток в подменённой `WndProc`.
static SEND_COMMANDS: OnceLock<Arc<CommandQueue>> = OnceLock::new();
static SEND_PUMP_HWND: AtomicUsize = AtomicUsize::new(0);
static SEND_PUMP_OLD_PROC: AtomicUsize = AtomicUsize::new(0);
static SEND_PUMP_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Окно, переданное загрузчиком при attach: обычно заставка, из неё насос
/// переезжает на главное окно процесса, как только оно появится.
static SEND_PUMP_PREFERRED: AtomicUsize = AtomicUsize::new(0);
/// Один раз сообщаем, что ждём окно и что попытка подмены не удалась: страж
/// повторяет их каждые 2 секунды и без этого засорил бы журнал.
static SEND_PUMP_WAIT_LOGGED: AtomicBool = AtomicBool::new(false);
static SEND_PUMP_FAILURE_LOGGED: AtomicBool = AtomicBool::new(false);

/// Сообщение, которым IPC-поток будит окно для drain очереди отправки.
const WM_GHOSTLINE_SEND: u32 = 0x8000 + 0x100;
/// Сообщение, которым IPC-поток просит игровой поток вызвать `RequestServerLogin`.
const WM_GHOSTLINE_LOGIN: u32 = 0x8000 + 0x101;
/// Сообщение, которым IPC-поток просит игровой поток вызвать `RequestAuthLogin`.
const WM_GHOSTLINE_AUTH_LOGIN: u32 = 0x8000 + 0x102;
const GWL_WNDPROC: i32 = -4;

/// Сколько команд отправки исполнять за один заход в оконную процедуру.
const SEND_DRAIN_BATCH: usize = 8;

/// Трамплины диагностических зондов тел `Engine.dll` (позиция — индекс в
/// [`BODY_PROBES`]). Зонд попадает в `jmp dword ptr [BODY_TRAMPS + idx*4]`,
/// поэтому таблица обязана жить всё время процесса.
#[cfg(target_arch = "x86")]
static BODY_TRAMPS: [AtomicUsize; BODY_PROBES.len()] =
    [const { AtomicUsize::new(0) }; BODY_PROBES.len()];

/// Записывает попадание в зонд тела из naked-детура и захватывает OUT пакеты
/// для send_cand* (индексы 5, 6, 7).
///
/// Вызывается из горячего пути: атомарный инкремент + lock-free push OUT пакета.
/// Аргументы: index (зонд), orig_esp (указатель на стек ПОСЛЕ pushfd+pushad).
///
/// Стек в момент вызова record_body_probe:
///   pushfd (4 байта) + pushad (32 байта) = 36 байт сохранено
///   orig_esp указывает на сохранённый EAX (начало pushad области)
///   Оригинальный стек вызова send-функции находится на orig_esp + 36 (9 u32 слова):
///     [orig_esp + 36] = return address
///     [orig_esp + 40] = this (ECX, для thiscall)
///     [orig_esp + 44] = buffer pointer (arg1)
///     [orig_esp + 48] = length (arg2)
#[cfg(target_arch = "x86")]
extern "C" fn record_body_probe(index: usize, orig_esp: *const u32) {
    debug().record_body_hit(index);
    
    // Только для send_cand1/2/3 (индексы 5, 6, 7) захватываем OUT пакеты
    if index >= 5 && index <= 7 {
        if orig_esp.is_null() {
            return;
        }
        
        // orig_esp указывает на область pushad. Оригинальные аргументы на orig_esp + 36 байт (9 u32).
        // thiscall: [orig_esp+36]=ret, [+40]=this, [+44]=buf, [+48]=len
        let buf_ptr = unsafe { *orig_esp.add(11) } as *const u8;  // +44 байт
        let len = unsafe { *orig_esp.add(12) } as u16;           // +48 байт
        
        // Быстрая валидация L2 пакета
        if !buf_ptr.is_null() && len > 0 && len <= 0xFFFF && len >= packet::MIN_PACKET_LEN as u16 {
            // Проверяем объявленную длину
            if len >= 2 {
                let declared_len =
                    unsafe { u16::from_le_bytes([*buf_ptr, *buf_ptr.add(1)]) as u16 };
                if declared_len == len {
                    let meta = OutPacketMeta {
                        buf_ptr,
                        len,
                        probe_index: index as u8,
                        _pad: [0; 5],
                        tick_ms: crate::hook::debug_logger::now_ms(),
                    };
                    // Lock-free push (drop if full - acceptable for observation)
                    let pushed = out_packet_ring().try_push(meta);
                    debug().record_out_push(pushed);
                    if pushed {
                        notify_out_packet();
                    }
                }
            }
        }
    }
    
    // NOTA: start_out_publisher() убран отсюда — publisher запускается при инициализации
    // в engine_hook::install, чтобы избежать создания потока из контекста хука.
}

/// Кастомный обработчик для WSASend body probe (index 7).
/// WSASend(stdcall, 7 args): s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, lpOverlapped, lpCompletionRoutine
/// lpBuffers -> WSABUF { len (u32), buf (char*) }
#[cfg(target_arch = "x86")]
extern "C" fn record_body_probe_wsasend(index: usize, orig_esp: *const u32) {
    debug().record_body_hit(index);
    
    if orig_esp.is_null() {
        return;
    }
    
    // orig_esp указывает на область pushad (32 байта).
    // После pushad стек вызова WSASend(stdcall):
    //   [orig_esp + 36] = return address
    //   [orig_esp + 40] = s (socket)
    //   [orig_esp + 44] = lpBuffers (LPWSABUF)
    //   [orig_esp + 48] = dwBufferCount
    //   ...
    // lpBuffers — это массив WSABUF, нужно прочитать первый элемент.
    // WSABUF: len (u32), buf (u8*)
    let socket = unsafe { *orig_esp.add(10) } as u32;           // +40 байт (s)
    let lp_buffers = unsafe { *orig_esp.add(11) } as *const u32;  // +44 байт (lpBuffers)
    let buf_count = unsafe { *orig_esp.add(12) } as u32;         // +48 байт (dwBufferCount)
    
    if lp_buffers.is_null() || buf_count == 0 {
        return;
    }
    
    // Читаем первый WSABUF: len (4 байта), buf (4 байта)
    let first_buf_len = unsafe { *lp_buffers } as u32;
    let first_buf_ptr = unsafe { *(lp_buffers.add(1)) } as *const u8;
    
    if !first_buf_ptr.is_null() && first_buf_len > 0 && first_buf_len <= 0xFFFF {
        diag::log_line(&format!(
            "body_probe_wsasend: hit! buf=0x{:08x} len={} count={}",
            first_buf_ptr as usize, first_buf_len, buf_count
        ));
        
        // Валидация L2 пакета по объявленной длине
        if first_buf_len >= 2 {
            let declared_len =
                unsafe { u16::from_le_bytes([*first_buf_ptr, *first_buf_ptr.add(1)]) as u32 };
            if declared_len == first_buf_len && SEND_PLAINTEXT_ACTIVE.load(Ordering::SeqCst) == 0 {
                if let Some(ring) = RING_OUT.get() {
                    let tick = crate::hook::debug_logger::now_ms();
                    let packet = unsafe {
                        std::slice::from_raw_parts(first_buf_ptr, first_buf_len as usize)
                    }
                    .to_vec();
                    let _ = ring.try_push(ObservedPacket::new(
                        tick,
                        IAT_PKT_FLAGS | socket_stream_flags(socket),
                        packet,
                    ));
                    diag::log_line(&format!(
                        "body_probe_wsasend: published OUT len={}",
                        first_buf_len
                    ));
                }
            } else {
                diag::log_line(&format!(
                    "body_probe_wsasend: length mismatch declared={} actual={}",
                    declared_len, first_buf_len
                ));
            }
        }
    }
}

/// Генерирует naked-детур зонда: сохраняет регистры и флаги, учитывает
/// попадание, захватывает OUT пакет (для send_cand*), переходит в трамплин.
///
/// Соглашение вызова не нарушается: `pushad`/`popad` и `push`/`add esp,8`
/// сбалансированы. Оригинальный ESP передаётся в `record_body_probe` для
/// чтения аргументов OUT пакета (buf, len) с оригинального стека.
#[cfg(target_arch = "x86")]
macro_rules! body_probe_detour {
    ($name:ident, $index:literal) => {
        #[unsafe(naked)]
        #[allow(unsafe_op_in_unsafe_fn)]
        extern "C" fn $name() {
            core::arch::naked_asm!(
                "pushfd",
                "pushad",
                "push esp",          // orig_esp
                "push {index}",      // index
                "call {record}",
                // Снимаем ВСЁ, что лежит над блоком pushad: возврат call,
                // index и orig_esp. Возврат call уже снят `ret` record,
                // поэтому над pushad остаются ровно index и orig_esp.
                "add esp, 8",
                "popad",
                "popfd",
                "jmp dword ptr [{tramps} + {offset}]",
                index = const $index,
                offset = const $index * 4,
                record = sym record_body_probe,
                tramps = sym BODY_TRAMPS,
            );
        }
    };
}

#[cfg(target_arch = "x86")]
body_probe_detour!(body_probe0, 0);
#[cfg(target_arch = "x86")]
body_probe_detour!(body_probe1, 1);
#[cfg(target_arch = "x86")]
body_probe_detour!(body_probe2, 2);
#[cfg(target_arch = "x86")]
body_probe_detour!(body_probe3, 3);
#[cfg(target_arch = "x86")]
body_probe_detour!(body_probe4, 4);
#[cfg(target_arch = "x86")]
body_probe_detour!(body_probe5, 5);
#[cfg(target_arch = "x86")]
body_probe_detour!(body_probe6, 6);
#[cfg(target_arch = "x86")]
body_probe_detour!(body_probe7, 7);
#[cfg(target_arch = "x86")]
body_probe_detour!(body_probe8, 8);

/// Кастомный детур для WSASend body probe (index 7) — извлекает WSABUF параметры и публикует OUT пакеты.
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
#[allow(unsafe_op_in_unsafe_fn)]
extern "C" fn body_probe_wsasend() {
    core::arch::naked_asm!(
        "pushfd",
        "pushad",
        "push esp",              // orig_esp (arg2, правый)
        "push {index}",          // index (arg1)
        "call {record}",
        "add esp, 8",            // index + orig_esp (возврат снят `ret`)
        "popad",
        "popfd",
        "jmp dword ptr [{tramps} + {offset}]",
        index = const 7,
        record = sym record_body_probe_wsasend,
        tramps = sym BODY_TRAMPS,
        offset = const 28,  // index 7 * 4 = 28
    );
}

/// Адрес naked-детура зонда по индексу в [`BODY_PROBES`] (`0` — вне диапазона).
#[cfg(target_arch = "x86")]
fn body_probe_detour(index: usize) -> usize {
    match index {
        0 => body_probe0 as *const () as usize,
        1 => body_probe1 as *const () as usize,
        2 => body_probe2 as *const () as usize,
        3 => body_probe3 as *const () as usize,
        4 => body_probe4 as *const () as usize,
        5 => body_probe5 as *const () as usize,
        6 => body_probe6 as *const () as usize,
        7 => body_probe_wsasend as *const () as usize,  // WSASend custom detour
        8 => body_probe8 as *const () as usize,       // SendPacket custom detour
        _ => 0,
    }
}

/// На `x86_64` нативные зонды тел не собираются: массив пуст, установка
/// пропускается. В проекте целевой платформы `i686-pc-windows-gnu` этот путь
/// не задействуется.
#[cfg(not(target_arch = "x86"))]
fn body_probe_detour(_index: usize) -> usize {
    0
}

// ============================================================================
// Диагностика выбора сервера: `UNetworkHandler::RequestServerLogin`
// ============================================================================

/// `this` объекта `UNetworkHandler`, снятый с первого же пакета в
/// `AddNetworkQueue`.
///
/// Клиент вызывает выбор сервера как метод этого объекта, а не как свободную
/// функцию: без `this` будущий автовход не сможет повторить его вызов из
/// игрового потока. Значение нужно и для чтения полей объекта при разборе
/// журнала.
static UNETWORKHANDLER_THIS: AtomicU32 = AtomicU32::new(0);

/// Трамплины диагностических хуков выбора сервера.
static SERVER_LOGIN_ORIG: AtomicUsize = AtomicUsize::new(0);
static NETWORK_QUEUE_ORIG: AtomicUsize = AtomicUsize::new(0);
static AUTH_SELECT_SUCCESS_ORIG: AtomicUsize = AtomicUsize::new(0);
/// Трамплин и счётчик хука `UNetworkHandler::RequestAuthLogin`.
///
/// Аргументы первого живого вызова показывают, откуда клиент берёт логин и
/// пароль сохранённого аккаунта и что значит третий параметр. Это исходные
/// данные для собственного вызова входа.
static AUTH_LOGIN_ORIG: AtomicUsize = AtomicUsize::new(0);
static AUTH_LOGIN_HITS: AtomicU32 = AtomicU32::new(0);
/// Адрес тела `UNetworkHandler::RequestAuthLogin`, разрешённый по экспорту.
///
/// Вызывается напрямую из игрового потока для автоматического входа: метод сам
/// копирует реквизиты, открывает auth-соединение и запускает GameGuard.
static AUTH_LOGIN_BODY_ADDR: AtomicU32 = AtomicU32::new(0);
/// Запрос на клиентский `RequestAuthLogin`, ждущий игрового потока.
///
/// Реквизиты хранятся строками: тело принимает указатели на UTF-16, буферы
/// живут на стеке `WndProc` и освобождаются после вызова.
static AUTH_LOGIN_REQUEST: Mutex<Option<AuthLoginRequest>> = Mutex::new(None);

/// Когда запрос автовхода поставлен в очередь (мс `GetTickCount64`).
///
/// От этой точки считается ожидание готовности клиента: быстрый клиент
/// проходит проверку за сотни миллисекунд, медленный — за несколько секунд.
static AUTH_LOGIN_REQUESTED_AT_MS: AtomicU64 = AtomicU64::new(0);
/// Один фоновый наблюдатель на запрос: опрашивает объект и окно, затем будит
/// игровой поток. Повторный запуск не создаёт второй поток.
static AUTH_LOGIN_WAITER_ACTIVE: AtomicBool = AtomicBool::new(false);

/// `this` живого `UNetworkHandler`, найденный потоком ожидания.
///
/// Игровой поток использует его без повторного полного сканирования адресного
/// пространства; адрес всё равно перепроверяется по vtable перед вызовом.
static AUTH_LOGIN_READY_HANDLER: AtomicU32 = AtomicU32::new(0);

/// Предел ожидания живого `UNetworkHandler`; дальше вход отменяется.
const AUTH_LOGIN_READY_TIMEOUT_MS: u64 = 20_000;
/// Паузы между проверками готовности.
///
/// Полное сканирование адресного пространства дорого, а клиент в это время
/// загружается. Поэтому проверки идут с ростом паузы: сразу, через 0.5, 1.5,
/// 3.5, 7.5 и 11.5 с. Быстрый клиент находится на первой проверке, медленный
/// получает несколько попыток без постоянной нагрузки.
const AUTH_LOGIN_POLL_SCHEDULE_MS: [u64; 5] = [500, 1_000, 2_000, 4_000, 4_000];

/// `this` объекта `UGameEngine`, снятый при подтверждении выбора сервера
/// (`OnAuthServerSelectSuccess`).
///
/// Значение показывает, что клиент действительно обработал `PlayOk` и перешёл
/// к игровому соединению, а не проигнорировал его из-за невыставленного
/// состояния выбора.
static GAME_ENGINE_THIS: AtomicU32 = AtomicU32::new(0);

/// Адрес тела `UNetworkHandler::GetServerID`, разрешённый по экспорту.
///
/// Нужен только для чтения текущего выбранного сервера из детура: значение
/// показывает, успел ли клиент выставить выбор до отправки запроса.
static GET_SERVER_ID_ADDR: AtomicU32 = AtomicU32::new(0);

/// Сколько попаданий подробно логировать. Дальше счётчик растёт молча, чтобы
/// ручной выбор не засорил журнал.
const SERVER_SELECT_LOG_HITS: u32 = 8;
/// Сколько слов стека печатать от адреса возврата.
const SERVER_SELECT_STACK_WORDS: usize = 24;
/// Сколько байт `L2ParamStack` и объекта `UNetworkHandler` печатать.
const SERVER_SELECT_PARAM_DUMP: usize = 0x80;
const SERVER_SELECT_OBJECT_DUMP: usize = 0x100;
/// Сколько байт буфера параметров, на который ссылается `L2ParamStack`, печатать.
///
/// В `0.1.214` выяснилось, что сам объект `L2ParamStack` — тонкая обёртка
/// (`0x10` байт), а значения лежат в отдельном буфере. Без его дампа нельзя
/// собрать такой же стек для автоматического вызова.
const SERVER_SELECT_PARAM_BUFFER_DUMP: usize = 0x40;
/// Сколько байт кода функции извлечения параметра печатать.
const SERVER_SELECT_POP_CODE_DUMP: usize = 0x40;

/// Глобальная ячейка с указателем на функцию извлечения параметра.
///
/// Тело `RequestServerLogin` читает указатель инструкцией `mov edi,[abs]` и
/// вызывает его с `ecx = &L2ParamStack`. Ячейка находится разбором головы
/// тела при установке хука: RVA у разных сборок может отличаться.
static SERVER_LOGIN_POP_GLOBAL: AtomicU32 = AtomicU32::new(0);
/// Ячейки, куда тело складывает извлечённые значения (`mov [abs],eax`).
///
/// По ним видно, что именно клиент достал из стека при ручном выборе сервера:
/// `serverId`, адрес и порт сервера.
static SERVER_LOGIN_VALUE_GLOBALS: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];

/// Адрес vtable живого объекта `UNetworkHandler` в памяти процесса.
///
/// Клиент хранит его первым полем объекта. По этому значению объект ищется в
/// куче, чтобы автоматический вызов не зависел от ручного щелчка.
static UNETWORKHANDLER_VTABLE_VA: AtomicU32 = AtomicU32::new(0);
/// Вторая vtable класса `UNetworkHandler` (вторая база, RTTI).
///
/// Живой объект держит её указатель в поле `+0x34`. Проверка обоих указателей
/// отсекает ложные совпадения сканера: адрес vtable встречается в памяти и сам
/// по себе, без объекта.
static UNETWORKHANDLER_SECONDARY_VTABLE_VA: AtomicU32 = AtomicU32::new(0);
/// Ячейка vtable со слотом `RequestServerLogin` (`vtable + slot`).
///
/// Вызов идёт через неё, а не через адрес тела: в ячейке стоит либо исходный
/// thunk, либо наш детур, который сначала пишет снимок аргументов.
static SERVER_LOGIN_SLOT_ADDR: AtomicU32 = AtomicU32::new(0);

/// Запрос на клиентский `RequestServerLogin`, ждущий игрового потока.
///
/// IPC-поток только кладёт запрос и будит окно; сам вызов делает `WndProc`
/// (`INV-GL-11`). Одновременно допускается один запрос: повторный выбор сервера
/// не должен наложиться на предыдущий.
static SERVER_LOGIN_REQUEST: Mutex<Option<ServerLoginRequest>> = Mutex::new(None);
/// Сколько байт объекта читать при проверке кандидата в `UNetworkHandler`.
const SERVER_LOGIN_HANDLER_HEAD: usize = 0x40;
/// Поле `+0x34` — указатель второй vtable; смещение подтверждено прогонами
/// `0.1.214` и `0.1.215` (объект ручного вызова).
const SERVER_LOGIN_SECONDARY_VTABLE_OFFSET: usize = 0x34;
/// Поле `+0x04` — константа конструктора (`0x2b62` в обоих прогонах).
const SERVER_LOGIN_HANDLER_MARKER_OFFSET: usize = 0x04;
const SERVER_LOGIN_HANDLER_MARKER: u32 = 0x2b62;
/// Раскладка `L2ParamStack` из прогона `0.1.215`:
/// `buffer`, `used`, `count`, `kinds` (по `0x10` байт).
///
/// Стек собирается на стеке игрового потока: значения `serverId`, `ip`, `port`
/// лежат подряд в буфере, ровно как их кладёт окно выбора сервера.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ServerLoginRequest {
    server_id: u32,
    ip: u32,
    port: u32,
}

/// Реквизиты автоматического входа для `UNetworkHandler::RequestAuthLogin`.
///
/// Метод объявлен как `int(unsigned short* user, unsigned short* password, int)`,
/// поэтому строки конвертируются в UTF-16 уже в игровом потоке.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AuthLoginRequest {
    user: String,
    password: String,
    login_type: u32,
}

/// Структура аргумента `RequestServerLogin(L2ParamStack&)`.
///
/// Значения `used = 0`, `count = 3`, `kinds = 0x0b` сняты с живого вызова
/// (`0.1.215`); менять их нельзя — тело разбирает стек по этим полям.
#[repr(C)]
struct L2ParamStack {
    buffer: *const u32,
    used: u32,
    count: u32,
    kinds: u32,
}
/// Выполнен ли поиск экземпляров на ранней стадии (появился auth-сокет).
static UNH_SCAN_LOGIN_DONE: AtomicBool = AtomicBool::new(false);
/// Запрошен ли повторный поиск после первого вызова `RequestServerLogin`.
static UNH_SCAN_HIT_PENDING: AtomicBool = AtomicBool::new(false);
static UNH_SCAN_HIT_DONE: AtomicBool = AtomicBool::new(false);

static SERVER_LOGIN_HITS: AtomicU32 = AtomicU32::new(0);
static NETWORK_QUEUE_HITS: AtomicU32 = AtomicU32::new(0);
static AUTH_SELECT_SUCCESS_HITS: AtomicU32 = AtomicU32::new(0);

/// Таблица «RVA тела экспорта → декорированное имя» для расшифровки кадров.
///
/// Строится один раз при установке. Ключ — адрес **тела** после разворота
/// thunk: экспорт указывает на короткий `jmp`, и без разворота кадр стека
/// получал имя соседнего экспорта со смещением в сотни килобайт.
static EXPORT_BODY_TABLE: OnceLock<Vec<(u32, String)>> = OnceLock::new();

/// Ключевые слова экрана входа для отбора экспортов.
///
/// Список намеренно узкий: `Server`, `Wnd`, `Net` и `User` давали сотни
/// совпадений и обрезали вывод на середине, так что нужные имена терялись.
const LOGIN_KEYWORDS: [&str; 6] = ["Auth", "Login", "Account", "Password", "Connect", "Socket"];

/// База и размер образа `l2.exe` в памяти.
///
/// PE-заголовки основного модуля протектор может стереть, поэтому размер
/// берётся из карты памяти ([`module_image_size`]) и запоминается: разбор
/// кадров стека должен быть дешёвым и не ходить в `VirtualQuery` на каждый
/// адрес.
static L2_IMAGE_BASE: AtomicU32 = AtomicU32::new(0);
static L2_IMAGE_SIZE: AtomicU32 = AtomicU32::new(0);

/// Строит таблицу имён экспортов `Engine.dll` и снимает диагностику входа.
fn build_export_name_table(base: u32) {
    let image = ProcessImage { base };
    let entries = crate::hook::exports::export_entries(&image);
    let count = entries.len();

    let mut bodies: Vec<(u32, String)> = entries
        .iter()
        .map(|entry| {
            let body = crate::hook::exports::follow_export_thunk(
                &image,
                entry.function_rva,
                ENGINE_IMAGE_SIZE,
            );
            (body, entry.name.clone())
        })
        .collect();
    bodies.sort_by_key(|(rva, _)| *rva);
    bodies.dedup_by_key(|(rva, _)| *rva);

    log_login_exports("engine", base, &entries, &image, ENGINE_IMAGE_SIZE);
    log_login_bodies("engine", base, &entries, &image, ENGINE_IMAGE_SIZE);
    let _ = EXPORT_BODY_TABLE.set(bodies);

    // `l2.exe` — основной модуль игры: экран входа и список сохранённых
    // аккаунтов живут в нём. Чтение идёт через `ReadProcessMemory`
    // (`ProcessImage`), а не побайтовым копированием: скан не должен падать на
    // закрытой странице.
    let l2_base = l2_exe_base();
    if l2_base != 0 && l2_base != base {
        let l2_image = ProcessImage { base: l2_base };
        let l2_entries = crate::hook::exports::export_entries(&l2_image);
        let l2_size = image_size_from_headers(&l2_image)
            .or_else(|| module_image_size(l2_base))
            .unwrap_or(0);
        L2_IMAGE_BASE.store(l2_base, Ordering::SeqCst);
        L2_IMAGE_SIZE.store(l2_size, Ordering::SeqCst);
        if l2_size != 0 {
            log_login_exports("l2.exe", l2_base, &l2_entries, &l2_image, l2_size);
        } else {
            diag::log_line("exports[l2.exe]: размер образа не определён");
        }

        let engine_image = RttiProcessImage { base };
        let engine_size = image_size_from_headers(&engine_image).unwrap_or(ENGINE_IMAGE_SIZE);
        log_keyword_rtti("engine", &engine_image, engine_size);
        if l2_size == 0 {
            diag::log_line("rtti[l2.exe]: размер образа не определён");
        } else {
            diag::log_line(&format!(
                "rtti[l2.exe]: размер образа из карты памяти = 0x{l2_size:x}"
            ));
            log_keyword_rtti("l2.exe", &l2_image, l2_size);
        }
    }

    diag::log_line(&format!(
        "engine_hook: export name table built, {count} entries"
    ));
}

/// Печатает экспорты экрана входа: имя, RVA thunk и RVA тела.
///
/// Тело печатается рядом с thunk, потому что имя нужно привязывать к кадру
/// стека: кадр всегда лежит в теле, а не в thunk'е.
fn log_login_exports(
    label: &str,
    base: u32,
    entries: &[crate::hook::exports::ExportEntry],
    image: &impl ImageMemory,
    image_size: u32,
) {
    const LIMIT: usize = 600;
    let mut printed = 0_usize;
    for entry in entries {
        if !LOGIN_KEYWORDS
            .iter()
            .any(|keyword| entry.name.contains(keyword))
        {
            continue;
        }
        let body =
            crate::hook::exports::follow_export_thunk(image, entry.function_rva, image_size);
        diag::log_line(&format!(
            "exports[{label}]: name={} thunk=0x{:x} body=0x{body:x} va=0x{:08x}",
            entry.name,
            entry.function_rva,
            base.wrapping_add(body)
        ));
        printed += 1;
        if printed >= LIMIT {
            diag::log_line(&format!("exports[{label}]: достигнут лимит {LIMIT}"));
            break;
        }
    }
    diag::log_line(&format!(
        "exports[{label}]: всего экспортов={}, совпадений по словам входа={printed}",
        entries.len()
    ));
}

/// Печатает головы тел функций, участвующих во входе.
///
/// По ним разбирается, какие поля объекта читает вход: в прогоне `0.1.217`
/// тело функции входа было видно только с адреса возврата, а `GetUserAccount`
/// и `GetUserPassword` показывают, где клиент хранит реквизиты сохранённого
/// аккаунта.
fn log_login_bodies(
    label: &str,
    base: u32,
    entries: &[crate::hook::exports::ExportEntry],
    image: &impl ImageMemory,
    image_size: u32,
) {
    const NEEDLES: [&str; 6] = [
        "RequestAuthLogin@UNetworkHandler",
        "GetUserAccount@UNetworkHandler",
        "GetUserPassword@UNetworkHandler",
        "AuthReconnect@UNetworkHandler",
        "RequestGGAuth@UNetworkHandler",
        "??0CAuthSocket@@",
    ];
    const HEAD: usize = 0x60;
    for needle in NEEDLES {
        let Some(entry) = entries.iter().find(|entry| entry.name.contains(needle)) else {
            // Часть имён необязательна для входа: печатаем нейтрально, чтобы
            // отсутствие диагностического экспорта не выглядело ошибкой.
            diag::log_line(&format!(
                "login_body[{label}]: {needle} отсутствует в таблице экспортов (необязательное имя)"
            ));
            continue;
        };
        let body =
            crate::hook::exports::follow_export_thunk(image, entry.function_rva, image_size);
        diag::log_line(&format!(
            "login_body[{label}]: {} body=0x{body:x} va=0x{:08x}",
            entry.name,
            base.wrapping_add(body)
        ));
        log_hex_block(
            &format!("login_body[{label}]:   code"),
            base.wrapping_add(body) as usize,
            HEAD,
        );
    }

    // Метод соединения `CAuthSocket` называется по-разному в сборках, поэтому
    // ищется по двум подстрокам одновременно. Совпадений бывает несколько
    // (`Connect`, `ConnectFailed`, `ConnectSuccess`), печатаются все: по коду
    // видно, какой из них действительно открывает соединение.
    let mut connect_printed = 0_usize;
    for entry in entries
        .iter()
        .filter(|entry| entry.name.contains("Connect") && entry.name.contains("CAuthSocket"))
    {
        let body =
            crate::hook::exports::follow_export_thunk(image, entry.function_rva, image_size);
        diag::log_line(&format!(
            "login_body[{label}]: {} body=0x{body:x} va=0x{:08x}",
            entry.name,
            base.wrapping_add(body)
        ));
        log_hex_block(
            &format!("login_body[{label}]:   connect-code"),
            base.wrapping_add(body) as usize,
            HEAD,
        );
        connect_printed += 1;
        if connect_printed >= 6 {
            break;
        }
    }
    if connect_printed == 0 {
        diag::log_line(&format!(
            "login_body[{label}]: Connect@CAuthSocket отсутствует в таблице экспортов (необязательное имя)"
        ));
    }
}

/// Печатает RTTI-имена классов, относящиеся к экрану входа и сети.
fn log_keyword_rtti(label: &str, image: &impl ImageMemory, size: u32) {
    const KEYWORDS: [&str; 12] = [
        "Login", "Auth", "Account", "Connect", "Socket", "Server", "Wnd", "Window", "Net",
        "User", "Password", "Guard",
    ];
    const LIMIT: usize = 500;
    let names = enumerate_rtti_names(image, size);
    let total = names.len();
    let mut printed = 0_usize;
    for name in &names {
        if !KEYWORDS.iter().any(|keyword| name.contains(keyword)) {
            continue;
        }
        diag::log_line(&format!("rtti[{label}]: {name}"));
        printed += 1;
        if printed >= LIMIT {
            diag::log_line(&format!("rtti[{label}]: достигнут лимит {LIMIT}"));
            break;
        }
    }
    diag::log_line(&format!(
        "rtti[{label}]: всего классов={total}, совпадений по словам={printed}"
    ));
}

/// Печатает слоты vtable класса с именами ближайших тел экспортов.
///
/// Слот `Connect` у `CAuthSocket` — штатная точка открытия auth-соединения.
/// Имена нужны, чтобы следующий релиз поставил хук на конкретный слот, а не
/// искал метод перебором.
#[cfg(target_arch = "x86")]
fn log_vtable_methods(base: u32, label: &str, vtable_rva: u32, link_slot_va: u32) {
    const MAX_SLOTS: usize = 120;
    const MAX_OFFSET: u32 = 0x8000;
    const MAX_PRINTED: usize = 80;
    let image = ProcessImage { base };
    let vtable_va = base.wrapping_add(vtable_rva);
    let mut printed = 0_usize;
    for slot in 0..MAX_SLOTS {
        let offset = (slot * 4) as u32;
        let slot_addr = vtable_va.wrapping_add(offset) as usize;
        let Some(value) = read_u32_checked(slot_addr) else {
            break;
        };
        if value < base || value.wrapping_sub(base) >= ENGINE_IMAGE_SIZE {
            continue;
        }
        let body = crate::hook::exports::follow_export_thunk(
            &image,
            value.wrapping_sub(base),
            ENGINE_IMAGE_SIZE,
        );
        let Some((name, distance)) = nearest_export_body(body) else {
            continue;
        };
        if distance > MAX_OFFSET {
            continue;
        }
        // Метод, который сам вызывает `connect`, — кандидат на
        // `CAuthSocket::Connect`. Адрес слота импорта передаётся снаружи, потому
        // что проба ставится на тот же слот.
        let marker = if link_slot_va != 0
            && body_calls_absolute_slot(base.wrapping_add(body), link_slot_va)
        {
            " calls_connect=true"
        } else {
            ""
        };
        diag::log_line(&format!(
            "vtable[{label}]: slot=+0x{offset:x} va=0x{value:08x} body=0x{body:x} \
             name={name}{marker}"
        ));
        printed += 1;
        if printed >= MAX_PRINTED {
            break;
        }
    }
    diag::log_line(&format!("vtable[{label}]: подписано слотов={printed}"));
}

/// Ищет в начале кода метода `call dword ptr [slot_va]` (`FF 15 imm32`).
///
/// Так выглядит вызов импорта `ws2_32!connect` из тела `Engine.dll`: клиент
/// вызывает его через свою IAT. Совпадение означает, что метод открывает
/// соединение, то есть это и есть `CAuthSocket::Connect`.
#[cfg(target_arch = "x86")]
fn body_calls_absolute_slot(body_va: u32, slot_va: u32) -> bool {
    const WINDOW: usize = 0x400;
    let address = body_va as usize;
    if !range_is_readable(address, WINDOW) {
        return false;
    }
    let bytes = unsafe { std::slice::from_raw_parts(address as *const u8, WINDOW) };
    let needle = slot_va.to_le_bytes();
    let mut index = 0_usize;
    while index + 6 <= WINDOW {
        if bytes[index] == 0xff
            && bytes[index + 1] == 0x15
            && bytes[index + 2..index + 6] == needle
        {
            return true;
        }
        index += 1;
    }
    false
}

/// Ближайшее тело экспорта ниже `rva`: имя и смещение внутри тела.
///
/// `None` — таблица ещё не построена или адрес ниже первого тела. Смещение
/// возвращается и при точном совпадении (ноль), чтобы вызывающий код не
/// сравнивал строки.
fn nearest_export_body(rva: u32) -> Option<(&'static str, u32)> {
    let table = EXPORT_BODY_TABLE.get()?;
    match table.binary_search_by_key(&rva, |(start, _)| *start) {
        Ok(index) => Some((table[index].1.as_str(), 0)),
        Err(0) => None,
        Err(index) => {
            let (start, name) = &table[index - 1];
            Some((name.as_str(), rva.saturating_sub(*start)))
        }
    }
}

/// Имя функции, внутри которой лежит `rva`, по ближайшему телу экспорта.
///
/// Это приближение: смежные экспорты не задают границы тел. Поэтому рядом
/// печатается смещение от начала тела — по нему видно, попали ли мы внутрь
/// правдоподобной функции или в чужой хвост.
#[cfg(target_arch = "x86")]
fn describe_rva(rva: u32) -> String {
    if rva == 0 {
        return "-".to_string();
    }
    if !(0x1000..ENGINE_IMAGE_SIZE).contains(&rva) {
        return format!("outside-engine(0x{rva:08x})");
    }
    match nearest_export_body(rva) {
        Some((name, 0)) => name.to_string(),
        Some((name, offset)) => format!("{name}+0x{offset:x}"),
        None => format!("rva=0x{rva:x}"),
    }
}

/// Печатает hex-дамп до `max` байт, не выходя за читаемый регион.
#[cfg(target_arch = "x86")]
fn log_hex_block(label: &str, addr: usize, max: usize) {
    if addr == 0 {
        diag::log_line(&format!("{label}: addr=0, dump skipped"));
        return;
    }
    let available = readable_region_end(addr)
        .map(|end| end.saturating_sub(addr))
        .unwrap_or(0)
        .min(max);
    if available < 4 || !range_is_readable(addr, available) {
        diag::log_line(&format!("{label}: 0x{addr:08x} unreadable"));
        return;
    }
    let bytes = unsafe { std::slice::from_raw_parts(addr as *const u8, available) };
    for (line, chunk) in bytes.chunks(16).enumerate() {
        let hex: String = chunk
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let ascii: String = chunk
            .iter()
            .map(|&byte| {
                if (0x20..0x7f).contains(&byte) {
                    byte as char
                } else {
                    '.'
                }
            })
            .collect();
        diag::log_line(&format!(
            "{label}: +0x{:03x}: {hex:<47} |{ascii}|",
            line * 16
        ));
    }
}

/// Безопасно проходит по EBP-цепочке вверх и возвращает адреса возврата.
///
/// Чтение проверяется `VirtualQuery`: стек у вершины может упираться в
/// незарезервированную страницу, и прямое чтение уронило бы клиент.
#[cfg(target_arch = "x86")]
fn safe_ebp_chain(mut ebp: usize) -> Vec<usize> {
    let mut frames = Vec::new();
    for _ in 0..32 {
        if ebp < 0x10000 || ebp >= 0x7fff_f000 || ebp & 3 != 0 {
            break;
        }
        if !range_is_readable(ebp, 8) {
            break;
        }
        let next_ebp = unsafe { *(ebp as *const u32) } as usize;
        let ret_addr = unsafe { *((ebp + 4) as *const u32) } as usize;
        if ret_addr == 0 {
            break;
        }
        frames.push(ret_addr);
        if next_ebp <= ebp {
            break;
        }
        ebp = next_ebp;
    }
    frames
}

/// Разбирает голову `RequestServerLogin`, чтобы найти ячейку указателя на
/// функцию извлечения параметра и ячейки результатов.
///
/// Тело начинается одинаково: `mov edi,[abs]` (глобальная функция извлечения)
/// и два `mov [abs],eax` (извлечённые значения). Адреса зависят от сборки,
/// поэтому не зашиты: они читаются из кода и проверяются на попадание в образ.
#[cfg(target_arch = "x86")]
fn resolve_server_login_layout(base: u32, body_rva: u32) {
    const HEAD_LEN: usize = 96;

    let mut code = [0_u8; HEAD_LEN];
    if !read_bytes(base.wrapping_add(body_rva), &mut code) {
        diag::log_line("engine_hook: server_login layout — голова тела не читается");
        return;
    }

    let image_end = base.saturating_add(ENGINE_IMAGE_SIZE);
    let in_image = |va: u32| va >= base && va < image_end;

    let mut pop_global = 0_u32;
    let mut values = [0_u32; 2];
    let mut value_count = 0_usize;
    let mut index = 0_usize;
    while index + 6 <= code.len() {
        match (code[index], code[index + 1]) {
            (0x8B, 0x3D) if pop_global == 0 => {
                let abs = u32::from_le_bytes([
                    code[index + 2],
                    code[index + 3],
                    code[index + 4],
                    code[index + 5],
                ]);
                if in_image(abs) {
                    pop_global = abs;
                }
            }
            (0xA3, _) if value_count < values.len() => {
                let abs = u32::from_le_bytes([
                    code[index + 1],
                    code[index + 2],
                    code[index + 3],
                    code[index + 4],
                ]);
                if in_image(abs) {
                    values[value_count] = abs;
                    value_count += 1;
                }
            }
            _ => {}
        }
        index += 1;
    }

    SERVER_LOGIN_POP_GLOBAL.store(pop_global, Ordering::SeqCst);
    for (slot, value) in SERVER_LOGIN_VALUE_GLOBALS.iter().zip(values.iter()) {
        slot.store(*value, Ordering::SeqCst);
    }
    diag::log_line(&format!(
        "engine_hook: server_login layout pop_global=0x{pop_global:08x} \
         values=0x{:08x},0x{:08x}",
        values[0], values[1]
    ));
}

/// Может ли регион содержать экземпляры объектов.
///
/// Подходят только записываемые страницы: в коде адрес vtable тоже встречается
/// как непосредственное значение (`mov [obj], <vtable>`), и поиск по
/// исполняемым секциям дал бы ложные «объекты».
#[cfg(target_arch = "x86")]
fn region_may_hold_objects(info: &MemoryBasicInformation) -> bool {
    let writable = info.protect
        & (PAGE_READWRITE_ | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)
        != 0;
    info.state == MEM_COMMIT && writable && info.protect & PAGE_GUARD == 0
}

/// Ищет в памяти объекты, первое поле которых равно адресу vtable.
///
/// Нужно, чтобы найти живой `UNetworkHandler*` до ручного выбора сервера:
/// клиент создаёт объект при подключении, а его адрес нигде не экспортируется.
/// Чтение идёт страницами через [`read_bytes`]: освобождённая или защищённая
/// страница вернёт `false`, а не уронит клиент.
#[cfg(target_arch = "x86")]
fn scan_objects_by_vtable(vtable_va: u32, limit: usize) -> Vec<u32> {
    let mut found = Vec::new();
    if vtable_va == 0 {
        return found;
    }
    let needle = vtable_va.to_le_bytes();
    let mut addr = 0x0001_0000_usize;
    while addr < USER_SPACE_END && found.len() < limit {
        let mut info: MemoryBasicInformation = unsafe { std::mem::zeroed() };
        let written = unsafe {
            VirtualQuery(
                addr as *const c_void,
                &mut info,
                std::mem::size_of::<MemoryBasicInformation>(),
            )
        };
        if written == 0 {
            break;
        }
        let region_base = info.base_address as usize;
        let region_size = info.region_size.max(0x1000);
        let region_end = region_base.saturating_add(region_size);

        if region_may_hold_objects(&info) {
            let mut page = region_base;
            while page < region_end && found.len() < limit {
                let len = (region_end - page).min(0x1000);
                let mut chunk = [0_u8; 0x1000];
                if read_bytes(page as u32, &mut chunk[..len]) {
                    let mut offset = 0;
                    while offset + 4 <= len && found.len() < limit {
                        if chunk[offset..offset + 4] == needle {
                            found.push((page + offset) as u32);
                        }
                        offset += 4;
                    }
                }
                page += len;
            }
        }

        if region_end <= addr {
            break;
        }
        addr = region_end;
    }
    found
}

/// Печатает найденные экземпляры `UNetworkHandler` и текущий `GetServerID`.
#[cfg(target_arch = "x86")]
fn log_unh_instances(reason: &str) {
    let vtable_va = UNETWORKHANDLER_VTABLE_VA.load(Ordering::SeqCst);
    if vtable_va == 0 {
        diag::log_line(&format!(
            "server_select: instances={reason} vtable неизвестна, поиск пропущен"
        ));
        return;
    }

    let instances = scan_objects_by_vtable(vtable_va, 8);
    let hooked_this = UNETWORKHANDLER_THIS.load(Ordering::SeqCst);
    let get_server_id_addr = GET_SERVER_ID_ADDR.load(Ordering::SeqCst) as usize;
    let mut described = Vec::new();
    for instance in &instances {
        let server_id = if get_server_id_addr != 0 {
            let get_server_id: unsafe extern "thiscall" fn(*mut c_void) -> i32 =
                unsafe { std::mem::transmute(get_server_id_addr) };
            unsafe { get_server_id(*instance as *mut c_void) }
        } else {
            -1
        };
        let mark = if *instance == hooked_this { " same-as-hook" } else { "" };
        described.push(format!(
            "0x{instance:08x}(server_id={server_id}){mark}"
        ));
    }
    diag::log_line(&format!(
        "server_select: instances={reason} vtable=0x{vtable_va:08x} \
         count={} [{}]",
        instances.len(),
        described.join(", ")
    ));
}

/// Ищет живой `UNetworkHandler` для автоматического вызова.
///
/// Сканер находит все места, где первое поле равно адресу vtable. Сам адрес
/// vtable встречается в памяти и без объекта, поэтому кандидат проверяется по
/// второй vtable (`+0x34`) и константе конструктора (`+0x04`). Из подходящих
/// берётся объект с наименьшим адресом: `UNetworkHandler` логина создаётся
/// раньше игрового, и в прогонах `0.1.214`/`0.1.215` ручной вызов попадал
/// именно в него.
#[cfg(target_arch = "x86")]
fn find_server_login_handler(reason: &str) -> Option<u32> {
    find_server_login_handler_impl(reason, true)
}

/// Тихий вариант сканера для опроса готовности: не пишет журнал на каждой
/// проверке, пока объект ещё не появился.
#[cfg(target_arch = "x86")]
fn find_server_login_handler_quiet() -> Option<u32> {
    find_server_login_handler_impl("auth", false)
}

#[cfg(target_arch = "x86")]
fn find_server_login_handler_impl(reason: &str, verbose: bool) -> Option<u32> {
    let vtable_va = UNETWORKHANDLER_VTABLE_VA.load(Ordering::SeqCst);
    if vtable_va == 0 {
        if verbose {
            diag::log_line(&format!(
                "server_login: instances={reason} — vtable UNetworkHandler неизвестна"
            ));
        }
        return None;
    }
    let secondary_va = UNETWORKHANDLER_SECONDARY_VTABLE_VA.load(Ordering::SeqCst);
    let candidates = scan_objects_by_vtable(vtable_va, 8);
    let mut described = Vec::new();
    let mut best: Option<u32> = None;
    for instance in candidates {
        let mut head = [0_u8; SERVER_LOGIN_HANDLER_HEAD];
        if !read_bytes(instance, &mut head) {
            if verbose {
                described.push(format!("0x{instance:08x}(unreadable)"));
            }
            continue;
        }
        let word = |offset: usize| -> u32 {
            u32::from_le_bytes([
                head[offset],
                head[offset + 1],
                head[offset + 2],
                head[offset + 3],
            ])
        };
        let primary_ok = word(0) == vtable_va;
        let secondary_ok = secondary_va != 0
            && word(SERVER_LOGIN_SECONDARY_VTABLE_OFFSET) == secondary_va;
        let marker_ok = word(SERVER_LOGIN_HANDLER_MARKER_OFFSET) == SERVER_LOGIN_HANDLER_MARKER;
        if verbose {
            described.push(format!(
                "0x{instance:08x}(primary={primary_ok} secondary={secondary_ok} marker={marker_ok} \
                 +04=0x{:08x} +08=0x{:08x} +34=0x{:08x})",
                word(4),
                word(8),
                word(SERVER_LOGIN_SECONDARY_VTABLE_OFFSET)
            ));
        }
        if !primary_ok || !secondary_ok || !marker_ok {
            continue;
        }
        // Все проверки пройдены: из подходящих берётся объект с наименьшим
        // адресом. `UNetworkHandler` логина создаётся раньше игрового, и в
        // прогонах `0.1.214`/`0.1.215` ручной вызов попадал именно в него.
        let replace = best.map_or(true, |best_addr| instance < best_addr);
        if replace {
            best = Some(instance);
        }
    }
    if verbose {
        diag::log_line(&format!(
            "server_login: instances={reason} vtable=0x{vtable_va:08x} \
             secondary=0x{secondary_va:08x} count={} [{}]",
            described.len(),
            described.join(", ")
        ));
    }
    match best {
        Some(instance) => {
            if verbose {
                diag::log_line(&format!("server_login: выбран 0x{instance:08x}"));
            }
            Some(instance)
        }
        None => {
            if verbose {
                diag::log_line("server_login: подходящий объект не найден");
            }
            None
        }
    }
}

/// Вызывает клиентский `RequestServerLogin` в игровом потоке.
///
/// Исполняется только из подменённой `WndProc`. Стек параметров повторяет
/// живой вызов `0.1.215`: `serverId`, `ip`, `port` — три `u32` подряд.
#[cfg(target_arch = "x86")]
fn execute_server_login_request() {
    let request = {
        let mut pending = match SERVER_LOGIN_REQUEST.lock() {
            Ok(pending) => pending,
            Err(poisoned) => poisoned.into_inner(),
        };
        pending.take()
    };
    let Some(request) = request else {
        return;
    };
    let tid = current_tid();
    let Some(handler) = find_server_login_handler("auto") else {
        diag::log_line(&format!(
            "server_login: tid={tid} объект не найден — автоматический выбор сервера отменён"
        ));
        return;
    };
    let slot_addr = SERVER_LOGIN_SLOT_ADDR.load(Ordering::SeqCst) as usize;
    let Some(entry) = read_u32_checked(slot_addr) else {
        diag::log_line(&format!(
            "server_login: tid={tid} слот 0x{slot_addr:08x} не читается — вызов отменён"
        ));
        return;
    };
    if !range_is_executable(entry) {
        diag::log_line(&format!(
            "server_login: tid={tid} вход 0x{entry:08x} не исполняемый — вызов отменён"
        ));
        return;
    }

    let base = ENGINE_BASE.load(Ordering::SeqCst);
    let values = [request.server_id, request.ip, request.port];
    let stack = L2ParamStack {
        buffer: values.as_ptr(),
        used: 0,
        count: values.len() as u32,
        kinds: 0x0b,
    };
    let values_text = values
        .iter()
        .map(|value| format!("0x{value:08x}"))
        .collect::<Vec<_>>()
        .join(",");
    diag::log_line(&format!(
        "server_login: tid={tid} this=0x{handler:08x} entry=0x{entry:08x} \
         rva=0x{:x} values=[{values_text}]",
        entry.wrapping_sub(base)
    ));

    // `this` фиксируется для сводки: если детур слота не сработает, журнал всё
    // равно покажет, какой объект выбран.
    UNETWORKHANDLER_THIS.store(handler, Ordering::SeqCst);
    type RequestServerLogin = unsafe extern "thiscall" fn(*mut c_void, *const L2ParamStack) -> i32;
    let request_server_login: RequestServerLogin = unsafe { std::mem::transmute(entry) };
    let ret = unsafe { request_server_login(handler as *mut c_void, &stack) };

    let value_1 = SERVER_LOGIN_VALUE_GLOBALS[0].load(Ordering::SeqCst) as usize;
    let value_2 = SERVER_LOGIN_VALUE_GLOBALS[1].load(Ordering::SeqCst) as usize;
    diag::log_line(&format!(
        "server_login: tid={tid} вызов завершён ret=0x{ret:08x} values_after=0x{:08x},0x{:08x}",
        read_u32_checked(value_1).unwrap_or(0),
        read_u32_checked(value_2).unwrap_or(0)
    ));
}

/// Проверяет, что по адресу всё ещё лежит объект `UNetworkHandler` логина.
///
/// Поток ожидания находит объект, не засоряя журнал; игровой поток получает
/// адрес и перед вызовом перепроверяет vtable, secondary vtable и маркер:
/// объект мог быть уничтожен, если клиент пересоздал сессию.
#[cfg(target_arch = "x86")]
fn auth_login_handler_is_live(handler: u32) -> bool {
    let vtable_va = UNETWORKHANDLER_VTABLE_VA.load(Ordering::SeqCst);
    if handler == 0 || vtable_va == 0 {
        return false;
    }
    let address = handler as usize;
    if read_u32_checked(address) != Some(vtable_va) {
        return false;
    }
    let secondary_va = UNETWORKHANDLER_SECONDARY_VTABLE_VA.load(Ordering::SeqCst);
    if secondary_va != 0
        && read_u32_checked(address + SERVER_LOGIN_SECONDARY_VTABLE_OFFSET) != Some(secondary_va)
    {
        return false;
    }
    read_u32_checked(address + SERVER_LOGIN_HANDLER_MARKER_OFFSET) == Some(SERVER_LOGIN_HANDLER_MARKER)
}

/// Вызывает клиентский `RequestAuthLogin` в игровом потоке.
///
/// Исполняется только из подменённой `WndProc`, как и выбор сервера: тело
/// работает с состоянием `UNetworkHandler` и сокетом, которыми владеет игровой
/// поток. После вызова клиент сам разрешает имя auth-сервера, открывает
/// соединение и запускает GameGuard.
#[cfg(target_arch = "x86")]
fn execute_auth_login_request() {
    let request = {
        let mut pending = match AUTH_LOGIN_REQUEST.lock() {
            Ok(pending) => pending,
            Err(poisoned) => poisoned.into_inner(),
        };
        pending.take()
    };
    let Some(request) = request else {
        return;
    };
    let tid = current_tid();
    let body_addr = AUTH_LOGIN_BODY_ADDR.load(Ordering::SeqCst) as usize;
    if body_addr == 0 {
        diag::log_line(&format!(
            "auth_login: tid={tid} адрес RequestAuthLogin неизвестен — вход отменён"
        ));
        return;
    }
    if !range_is_executable(body_addr as u32) {
        diag::log_line(&format!(
            "auth_login: tid={tid} адрес 0x{body_addr:08x} не исполняемый — вход отменён"
        ));
        return;
    }
    let ready = AUTH_LOGIN_READY_HANDLER.load(Ordering::SeqCst);
    let handler = if ready != 0 && auth_login_handler_is_live(ready) {
        diag::log_line(&format!(
            "auth_login: tid={tid} this=0x{ready:08x} подтверждён потоком ожидания"
        ));
        ready
    } else {
        let Some(found) = find_server_login_handler("auth") else {
            diag::log_line(&format!(
                "auth_login: tid={tid} объект UNetworkHandler не найден — вход отменён"
            ));
            return;
        };
        found
    };
    AUTH_LOGIN_READY_HANDLER.store(0, Ordering::SeqCst);

    let user: Vec<u16> = request.user.encode_utf16().chain(std::iter::once(0)).collect();
    let password: Vec<u16> = request
        .password
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let base = ENGINE_BASE.load(Ordering::SeqCst);
    let body_rva = (body_addr as u32).wrapping_sub(base);
    diag::log_line(&format!(
        "auth_login: tid={tid} this=0x{handler:08x} body=0x{body_addr:08x} \
         rva=0x{body_rva:x} user_len={} pass_len={} login_type={}",
        request.user.encode_utf16().count(),
        request.password.encode_utf16().count(),
        request.login_type,
    ));

    type RequestAuthLogin =
        unsafe extern "thiscall" fn(*mut c_void, *const u16, *const u16, u32) -> i32;
    let request_auth_login: RequestAuthLogin = unsafe { std::mem::transmute(body_addr) };
    let ret = unsafe {
        request_auth_login(
            handler as *mut c_void,
            user.as_ptr(),
            password.as_ptr(),
            request.login_type,
        )
    };
    diag::log_line(&format!(
        "auth_login: tid={tid} вызов завершён ret=0x{ret:08x}"
    ));
}

/// Обработчик попадания в тело `UNetworkHandler::RequestServerLogin`.
/// Вход — `esp` после `pushfd`/`pushad`. Смещения: `+0` EDI, `+8` EBP,
/// `+24` ECX (`this`), `+36` адрес возврата, `+40` первый аргумент
/// (`L2ParamStack&`). Тело функции ещё не исполнялось: дампы описывают
/// состояние до отправки запроса.
#[cfg(target_arch = "x86")]
extern "C" fn record_server_login(esp_after_pushad: *const u32) {
    let hit = SERVER_LOGIN_HITS.fetch_add(1, Ordering::Relaxed) + 1;
    if esp_after_pushad.is_null() || hit > SERVER_SELECT_LOG_HITS {
        return;
    }

    let base = ENGINE_BASE.load(Ordering::SeqCst);
    let this = unsafe { *esp_after_pushad.add(6) } as usize;
    let frame_base = unsafe { *esp_after_pushad.add(2) } as usize;
    let origin = unsafe { esp_after_pushad.add(9) } as usize;
    let ret = read_u32_checked(origin).unwrap_or(0);
    let arg1 = read_u32_checked(origin + 4).unwrap_or(0) as usize;
    let arg2 = read_u32_checked(origin + 8).unwrap_or(0) as usize;
    let ret_rva = ret.wrapping_sub(base);

    diag::log_line(&format!(
        "server_select: RequestServerLogin hit={hit} tid={} this=0x{this:08x} ret=0x{ret:08x} \
         rva=0x{ret_rva:x} caller={} arg1=0x{arg1:08x} arg2=0x{arg2:08x}",
        current_tid(),
        describe_rva(ret_rva)
    ));

    let mut words = String::new();
    for index in 0..SERVER_SELECT_STACK_WORDS {
        if index > 0 {
            words.push(' ');
        }
        let word = read_u32_checked(origin + index * 4).unwrap_or(0);
        words.push_str(&format!("{word:08x}"));
    }
    diag::log_line(&format!(
        "server_select:   stack[ret..+0x{:x}]={words}",
        SERVER_SELECT_STACK_WORDS * 4
    ));

    let frames = safe_ebp_chain(frame_base);
    let mut chain = String::new();
    for (depth, frame) in frames.iter().enumerate() {
        if depth > 0 {
            chain.push_str(" <- ");
        }
        let rva = (*frame as u32).wrapping_sub(base);
        chain.push_str(&format!("0x{frame:08x}[{}]", describe_rva(rva)));
    }
    diag::log_line(&format!("server_select:   chain={chain}"));

    log_hex_block("server_select:   paramstack", arg1, SERVER_SELECT_PARAM_DUMP);
    log_hex_block("server_select:   object", this, SERVER_SELECT_OBJECT_DUMP);

    // Буфер, на который ссылается `L2ParamStack`: здесь лежат сами параметры.
    let buffer = read_u32_checked(arg1).unwrap_or(0) as usize;
    log_hex_block(
        "server_select:   paramstack-buf",
        buffer,
        SERVER_SELECT_PARAM_BUFFER_DUMP,
    );

    // Функция извлечения параметра: её код покажет, как разобрать буфер.
    let pop_global = SERVER_LOGIN_POP_GLOBAL.load(Ordering::SeqCst) as usize;
    if pop_global != 0 {
        let pop_fn = read_u32_checked(pop_global).unwrap_or(0);
        let pop_rva = pop_fn.wrapping_sub(base);
        diag::log_line(&format!(
            "server_select:   pop-fn=0x{pop_fn:08x} rva=0x{pop_rva:x} \
             desc={} global=0x{pop_global:08x}",
            describe_rva(pop_rva)
        ));
        log_hex_block(
            "server_select:   pop-fn-code",
            pop_fn as usize,
            SERVER_SELECT_POP_CODE_DUMP,
        );
    }

    // Значения после предыдущего вызова: тело складывает их в глобальные
    // ячейки. На первом вызове они ещё нулевые, на следующем — уже результат.
    let value_1 = SERVER_LOGIN_VALUE_GLOBALS[0].load(Ordering::SeqCst) as usize;
    let value_2 = SERVER_LOGIN_VALUE_GLOBALS[1].load(Ordering::SeqCst) as usize;
    if value_1 != 0 || value_2 != 0 {
        diag::log_line(&format!(
            "server_select:   values-before 0x{value_1:08x}=0x{:08x} 0x{value_2:08x}=0x{:08x}",
            read_u32_checked(value_1).unwrap_or(0),
            read_u32_checked(value_2).unwrap_or(0)
        ));
    }
    // После этого вызова объект уже точно существует: ищем его в куче.
    UNH_SCAN_HIT_PENDING.store(true, Ordering::SeqCst);

    let get_server_id_addr = GET_SERVER_ID_ADDR.load(Ordering::SeqCst) as usize;
    if get_server_id_addr != 0 && this != 0 {
        let get_server_id: unsafe extern "thiscall" fn(*mut c_void) -> i32 =
            unsafe { std::mem::transmute(get_server_id_addr) };
        let server_id = unsafe { get_server_id(this as *mut c_void) };
        diag::log_line(&format!(
            "server_select:   GetServerID(this)=0x{server_id:x} ({server_id})"
        ));
    }
}

/// Обработчик попадания в `UNetworkHandler::AddNetworkQueue`.
///
/// Метод виртуальный и вызывается на каждом принятом пакете, поэтому здесь
/// только сохраняется `this` и пишутся первые попадания.
#[cfg(target_arch = "x86")]
extern "C" fn record_network_queue(esp_after_pushad: *const u32) {
    let hit = NETWORK_QUEUE_HITS.fetch_add(1, Ordering::Relaxed) + 1;
    if esp_after_pushad.is_null() {
        return;
    }

    let this = unsafe { *esp_after_pushad.add(6) } as usize;
    if this != 0 {
        UNETWORKHANDLER_THIS.store(this as u32, Ordering::SeqCst);
    }
    if hit > 4 {
        return;
    }

    let base = ENGINE_BASE.load(Ordering::SeqCst);
    let origin = unsafe { esp_after_pushad.add(9) } as usize;
    let ret = read_u32_checked(origin).unwrap_or(0);
    let arg1 = read_u32_checked(origin + 4).unwrap_or(0);
    let ret_rva = ret.wrapping_sub(base);
    diag::log_line(&format!(
        "server_select: AddNetworkQueue hit={hit} this=0x{this:08x} packet=0x{arg1:08x} \
         ret=0x{ret:08x} rva=0x{ret_rva:x} caller={}",
        describe_rva(ret_rva)
    ));
}

/// Детур тела `UNetworkHandler::RequestServerLogin`: только снимок аргументов,
/// затем переход в оригинальный пролог.
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
#[allow(unsafe_op_in_unsafe_fn)]
extern "C" fn server_login_detour() {
    core::arch::naked_asm!(
        "pushfd",
        "pushad",
        "push esp",
        "call {record}",
        "add esp, 4",
        "popad",
        "popfd",
        "jmp dword ptr [{orig}]",
        record = sym record_server_login,
        orig = sym SERVER_LOGIN_ORIG,
    );
}

/// Детур слота vtable `UNetworkHandler::RequestAuthLogin`.
///
/// Метод объявлен как `int(unsigned short* user, unsigned short* password, int)`,
/// то есть `thiscall`: `this` в `ECX`, аргументы на стеке. Детур снимает
/// регистры и аргументы до перехода в оригинал.
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
#[allow(unsafe_op_in_unsafe_fn)]
extern "C" fn auth_login_detour() {
    core::arch::naked_asm!(
        "pushfd",
        "pushad",
        "push esp",
        "call {record}",
        "add esp, 4",
        "popad",
        "popfd",
        "jmp dword ptr [{orig}]",
        record = sym record_auth_login,
        orig = sym AUTH_LOGIN_ORIG,
    );
}

/// Печатает аргументы живого вызова `RequestAuthLogin`.
///
/// Логин и пароль приходят указателями на UTF-16 (`PAG`): дамп показывает, что
/// именно клиент передаёт при входе сохранённым аккаунтом, и где лежат строки.
/// Третий параметр и адрес возврата показывают, откуда вызван метод.
#[cfg(target_arch = "x86")]
extern "C" fn record_auth_login(esp_after_pushad: *const u32) {
    let hit = AUTH_LOGIN_HITS.fetch_add(1, Ordering::Relaxed) + 1;
    if esp_after_pushad.is_null() || hit > SERVER_SELECT_LOG_HITS {
        return;
    }

    let this = unsafe { *esp_after_pushad.add(6) } as usize;
    let frame_base = unsafe { *esp_after_pushad.add(2) } as usize;
    let origin = unsafe { esp_after_pushad.add(9) } as usize;
    let ret = read_u32_checked(origin).unwrap_or(0);
    let user = read_u32_checked(origin + 4).unwrap_or(0) as usize;
    let password = read_u32_checked(origin + 8).unwrap_or(0) as usize;
    let third = read_u32_checked(origin + 12).unwrap_or(0);

    diag::log_line(&format!(
        "auth_login: hit={hit} tid={} this=0x{this:08x} ret=0x{ret:08x}[{}] \
         user=0x{user:08x} pass=0x{password:08x} third=0x{third:08x}",
        current_tid(),
        describe_any_address(ret as usize),
    ));

    // Строки читаются как UTF-16: для решения об автовходе достаточно увидеть,
    // что клиент передаёт, и в каком виде (реквизиты сохранённого аккаунта).
    log_wide_string("auth_login:   user", user);
    log_wide_string("auth_login:   pass", password);

    let frames = safe_ebp_chain(frame_base);
    let mut chain = String::new();
    for frame in frames.iter().take(LOGIN_TRACE_MAX_FRAMES) {
        if !chain.is_empty() {
            chain.push_str(" <- ");
        }
        chain.push_str(&format!("0x{frame:08x}[{}]", describe_any_address(*frame)));
    }
    diag::log_line(&format!("auth_login:   chain={chain}"));

    if hit <= 4 {
        let start = function_start_for_frame(ret as usize);
        log_hex_block(
            &format!(
                "auth_login:   code@0x{start:08x}[{}]",
                describe_any_address(start)
            ),
            start,
            LOGIN_TRACE_CODE_DUMP,
        );
    }
}

/// Печатает UTF-16 строку по указателю (до 64 символов).
#[cfg(target_arch = "x86")]
fn log_wide_string(label: &str, address: usize) {
    const MAX_CHARS: usize = 64;
    if address == 0 {
        diag::log_line(&format!("{label}: null"));
        return;
    }
    let mut text = String::new();
    let mut readable = false;
    for index in 0..MAX_CHARS {
        let char_address = address + index * 2;
        if !range_is_readable(char_address, 2) {
            break;
        }
        readable = true;
        let unit = unsafe { *(char_address as *const u16) };
        if unit == 0 {
            break;
        }
        text.push(char::from_u32(unit as u32).unwrap_or('?'));
    }
    if !readable {
        diag::log_line(&format!("{label}: unreadable(0x{address:08x})"));
        return;
    }
    diag::log_line(&format!("{label}: \"{text}\""));
}

/// Детур тела `UNetworkHandler::AddNetworkQueue`: сохраняет `this`, затем
/// переходит в оригинальный пролог.
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
#[allow(unsafe_op_in_unsafe_fn)]
extern "C" fn network_queue_detour() {
    core::arch::naked_asm!(
        "pushfd",
        "pushad",
        "push esp",
        "call {record}",
        "add esp, 4",
        "popad",
        "popfd",
        "jmp dword ptr [{orig}]",
        record = sym record_network_queue,
        orig = sym NETWORK_QUEUE_ORIG,
    );
}

/// Обработчик попадания в `UGameEngine::OnAuthServerSelectSuccess`.
///
/// Клиент вызывает его, когда `PlayOk` принят и выбор сервера подтверждён.
/// Снимок `this` и кадра стека показывает, что клиент дошёл до этого шага.
#[cfg(target_arch = "x86")]
extern "C" fn record_auth_select_success(esp_after_pushad: *const u32) {
    let hit = AUTH_SELECT_SUCCESS_HITS.fetch_add(1, Ordering::Relaxed) + 1;
    if esp_after_pushad.is_null() {
        return;
    }

    let this = unsafe { *esp_after_pushad.add(6) } as usize;
    if this != 0 {
        GAME_ENGINE_THIS.store(this as u32, Ordering::SeqCst);
    }
    if hit > 4 {
        return;
    }

    let base = ENGINE_BASE.load(Ordering::SeqCst);
    let origin = unsafe { esp_after_pushad.add(9) } as usize;
    let ret = read_u32_checked(origin).unwrap_or(0);
    let ret_rva = ret.wrapping_sub(base);
    diag::log_line(&format!(
        "server_select: OnAuthServerSelectSuccess hit={hit} this=0x{this:08x} \
         ret=0x{ret:08x} rva=0x{ret_rva:x} caller={}",
        describe_rva(ret_rva)
    ));
}

/// Детур тела `UGameEngine::OnAuthServerSelectSuccess`.
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
#[allow(unsafe_op_in_unsafe_fn)]
extern "C" fn auth_select_success_detour() {
    core::arch::naked_asm!(
        "pushfd",
        "pushad",
        "push esp",
        "call {record}",
        "add esp, 4",
        "popad",
        "popfd",
        "jmp dword ptr [{orig}]",
        record = sym record_auth_select_success,
        orig = sym AUTH_SELECT_SUCCESS_ORIG,
    );
}

/// Сколько байт головы тела печатать при установке.
const SERVER_SELECT_BODY_HEAD: usize = 32;
/// До какого смещения просматривать vtable в поисках слота метода.
const SERVER_SELECT_VTABLE_SCAN: usize = 0x2000;
/// Биты защиты страницы, разрешающие исполнение.
const PAGE_EXECUTE_MASK: u32 = 0x10 | 0x20 | 0x40 | 0x80;

/// Печатает голову функции.
///
/// Нужна, даже если слот vtable найден: у этого клиента прологи бывают без
/// `55 8B EC 6A FF 68`, и байты заранее объясняют, почему хук по прологу
/// невозможен и как выглядит вход в тело.
#[cfg(target_arch = "x86")]
fn log_body_head(label: &str, base: u32, body_rva: u32) {
    let addr = base.wrapping_add(body_rva) as usize;
    let available = SERVER_SELECT_BODY_HEAD.min(
        readable_region_end(addr)
            .map(|end| end.saturating_sub(addr))
            .unwrap_or(0),
    );
    if available == 0 || !range_is_readable(addr, available) {
        diag::log_line(&format!(
            "engine_hook: server_select {label} body rva=0x{body_rva:x} head unreadable"
        ));
        return;
    }
    let bytes = unsafe { std::slice::from_raw_parts(addr as *const u8, available) };
    let hex = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    diag::log_line(&format!(
        "engine_hook: server_select {label} body rva=0x{body_rva:x} head={hex}"
    ));
}

/// Идёт по `E9`-переходам до конечного тела и возвращает его абсолютный адрес.
#[cfg(target_arch = "x86")]
fn follow_thunk_body(base: u32, image_size: u32, addr: u32) -> u32 {
    let mut current = addr;
    for _ in 0..4 {
        if !range_is_readable(current as usize, 5) {
            return current;
        }
        let mut bytes = [0_u8; 5];
        unsafe {
            ptr::copy_nonoverlapping(current as *const u8, bytes.as_mut_ptr(), 5);
        }
        if bytes[0] != 0xE9 {
            return current;
        }
        let relative = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as i64;
        let next = (current as i64 + 5 + relative) as u64;
        if next == 0 || next.wrapping_sub(base as u64) >= image_size as u64 {
            return current;
        }
        current = next as u32;
    }
    current
}

/// Исполняема ли страница по адресу.
///
/// Отделяет слоты vtable (код) от её начала: следующий vtable открывается
/// указателем на `CompleteObjectLocator`, который лежит в неисполняемой
/// `.rdata`. Это даёт безопасную границу просмотра без знания размера класса.
#[cfg(target_arch = "x86")]
fn range_is_executable(addr: u32) -> bool {
    let mut info: MemoryBasicInformation = unsafe { std::mem::zeroed() };
    let written = unsafe {
        VirtualQuery(
            addr as *const c_void,
            &mut info,
            std::mem::size_of::<MemoryBasicInformation>(),
        )
    };
    written != 0
        && info.state == MEM_COMMIT
        && info.protect & 0x100 == 0
        && info.protect & PAGE_EXECUTE_MASK != 0
}

/// Смещение слота vtable, чья цель после разворота `E9` равна телу функции.
#[cfg(target_arch = "x86")]
fn vtable_slot_for_body(
    base: u32,
    image_size: u32,
    vtable_rva: u32,
    body_rva: u32,
) -> Option<u32> {
    let vtable_addr = base.wrapping_add(vtable_rva);
    let body_addr = base.wrapping_add(body_rva);
    let mut slot = 0_usize;
    while slot < SERVER_SELECT_VTABLE_SCAN {
        let value = read_u32_checked(vtable_addr as usize + slot)?;
        if value == 0 {
            slot += 4;
            continue;
        }
        // Конец таблицы: указатель на COL лежит в неисполняемой `.rdata`.
        if !range_is_executable(value) {
            return None;
        }
        if follow_thunk_body(base, image_size, value) == body_addr {
            return Some(slot as u32);
        }
        slot += 4;
    }
    None
}

/// Ставит диагностические хуки выбора сервера через слоты vtable.
///
/// Хук на теле по прологу не встаёт: у этого клиента методы собраны без
/// стандартного `55 8B EC 6A FF 68` (прогон `0.1.213`). Поэтому меняется
/// **ячейка vtable**: клиент вызывает виртуальный метод через неё, а детур
/// сохраняет исходный указатель и переходит в него после снятия снимка.
#[cfg(target_arch = "x86")]
fn install_server_select_hooks(layout: &EngineLayout) -> Vec<(&'static str, SlotHook)> {
    let base = layout.base();
    let image = ProcessImage { base };
    let mut hooks = Vec::new();

    let get_server_id_rva = crate::hook::exports::resolve_export_body(
        &image,
        "GetServerID@UNetworkHandler",
        ENGINE_IMAGE_SIZE,
    );
    match get_server_id_rva {
        Some(rva) => {
            GET_SERVER_ID_ADDR.store(base.wrapping_add(rva), Ordering::SeqCst);
            diag::log_line(&format!(
                "engine_hook: server_select GetServerID rva=0x{rva:x}"
            ));
        }
        None => diag::log_line("engine_hook: server_select GetServerID не найден"),
    }

    install_server_select_slot(
        layout,
        &image,
        "add_network_queue",
        ".?AVUNetworkHandler@@",
        "AddNetworkQueue@UNetworkHandler",
        network_queue_detour as *const () as usize,
        &NETWORK_QUEUE_ORIG,
        &mut hooks,
    );

    install_server_select_slot(
        layout,
        &image,
        "request_server_login",
        ".?AVUNetworkHandler@@",
        "RequestServerLogin@UNetworkHandler",
        server_login_detour as *const () as usize,
        &SERVER_LOGIN_ORIG,
        &mut hooks,
    );

    // `RequestAuthLogin` вызывается клиентом на `GGAuth`; снимок аргументов
    // показывает реквизиты сохранённого аккаунта и третий параметр метода.
    install_server_select_slot(
        layout,
        &image,
        "request_auth_login",
        ".?AVUNetworkHandler@@",
        "RequestAuthLogin@UNetworkHandler",
        auth_login_detour as *const () as usize,
        &AUTH_LOGIN_ORIG,
        &mut hooks,
    );

    install_server_select_slot(
        layout,
        &image,
        "auth_server_select_success",
        ".?AVUGameEngine@@",
        "OnAuthServerSelectSuccess@UGameEngine",
        auth_select_success_detour as *const () as usize,
        &AUTH_SELECT_SUCCESS_ORIG,
        &mut hooks,
    );

    hooks
}

/// Ставит один хук выбора сервера в слот vtable найденного класса.
#[cfg(target_arch = "x86")]
#[allow(clippy::too_many_arguments)]
fn install_server_select_slot(
    layout: &EngineLayout,
    image: &ProcessImage,
    label: &'static str,
    rtti_name: &str,
    export_needle: &str,
    detour: usize,
    original: &'static AtomicUsize,
    hooks: &mut Vec<(&'static str, SlotHook)>,
) {
    let base = layout.base();
    let Some(body_rva) = crate::hook::exports::resolve_export_body(
        image,
        export_needle,
        ENGINE_IMAGE_SIZE,
    ) else {
        diag::log_line(&format!(
            "engine_hook: server_select {label} — экспорт не найден"
        ));
        return;
    };
    log_body_head(label, base, body_rva);
    // Тело `RequestAuthLogin` вызывается напрямую при автоматическом входе:
    // адрес экспорта не зависит от слота vtable, который у этой сборки ведёт
    // не на тело метода.
    if label == "request_auth_login" {
        AUTH_LOGIN_BODY_ADDR.store(base.wrapping_add(body_rva), Ordering::SeqCst);
        diag::log_line(&format!(
            "engine_hook: auth_login body=0x{:08x} rva=0x{body_rva:x}",
            base.wrapping_add(body_rva)
        ));
    }
    // Голова `RequestServerLogin` описывает, откуда тело берёт параметры:
    // ячейку указателя на функцию извлечения и ячейки результатов.
    if label == "request_server_login" {
        resolve_server_login_layout(base, body_rva);
    }

    let vtables = match crate::hook::rtti::resolve_vtables_by_rtti_name(
        image,
        base,
        ENGINE_IMAGE_SIZE,
        rtti_name,
    ) {
        Ok(vtables) => vtables,
        Err(reason) => {
            diag::log_line(&format!(
                "engine_hook: server_select {label} — vtable {rtti_name} не разрешена: {reason}"
            ));
            return;
        }
    };
    let listed = vtables
        .iter()
        .map(|rva| format!("0x{rva:x}"))
        .collect::<Vec<_>>()
        .join(",");
    diag::log_line(&format!(
        "engine_hook: server_select {label} vtables=[{listed}] body=0x{body_rva:x}"
    ));

    // Слот ищется во всех таблицах класса: метод может принадлежать любой из
    // баз (у `UNetworkHandler` их две — `UObject` и `FExec`).
    let found = vtables
        .iter()
        .find_map(|&vtable_rva| {
            vtable_slot_for_body(base, ENGINE_IMAGE_SIZE, vtable_rva, body_rva)
                .map(|slot| (vtable_rva, slot))
        });
    let Some((vtable_rva, slot)) = found else {
        diag::log_line(&format!(
            "engine_hook: server_select {label} — слот с телом 0x{body_rva:x} не найден ни в одной vtable"
        ));
        return;
    };
    // Живой объект `UNetworkHandler` опознаётся по первому полю — адресу этой
    // vtable; адрес сохраняется для поиска объекта в куче.
    if label == "request_server_login" {
        UNETWORKHANDLER_VTABLE_VA.store(base.wrapping_add(vtable_rva), Ordering::SeqCst);
        // Вторая база класса проверяется по полю `+0x34`: одной vtable мало,
        // адрес встречается в памяти сам по себе.
        let secondary = vtables
            .iter()
            .copied()
            .find(|rva| *rva != vtable_rva)
            .map(|rva| base.wrapping_add(rva))
            .unwrap_or(0);
        UNETWORKHANDLER_SECONDARY_VTABLE_VA.store(secondary, Ordering::SeqCst);
    }
    let slot_addr = base.wrapping_add(vtable_rva).wrapping_add(slot);
    let Some(value) = read_u32_checked(slot_addr as usize) else {
        diag::log_line(&format!(
            "engine_hook: server_select {label} — слот +0x{slot:x} @0x{slot_addr:08x} не читается"
        ));
        return;
    };
    // Оригинал запоминается до записи ячейки: детур может сработать сразу.
    original.store(value as usize, Ordering::SeqCst);
    // Вызов из игрового потока идёт через эту ячейку: там либо исходный thunk,
    // либо детур, который сначала пишет снимок аргументов.
    if label == "request_server_login" {
        SERVER_LOGIN_SLOT_ADDR.store(slot_addr, Ordering::SeqCst);
    }

    let prepared = match unsafe { SlotHook::prepare(slot_addr as usize, detour) } {
        Ok(prepared) => prepared,
        Err(err) => {
            original.store(0, Ordering::SeqCst);
            diag::log_line(&format!(
                "engine_hook: server_select {label} — prepare @0x{slot_addr:08x} не удался: {err:?}"
            ));
            return;
        }
    };
    let (result, suspended) = {
        let freezer = ThreadFreezer::suspend_all();
        let suspended = freezer.suspended();
        let result = unsafe { SlotHook::commit(prepared) };
        drop(freezer);
        (result, suspended)
    };
    match result {
        Ok(hook) => {
            diag::log_line(&format!(
                "engine_hook: server_select {label} hooked vtable=0x{vtable_rva:x} slot=+0x{slot:x} \
                 addr=0x{slot_addr:08x} orig=0x{value:08x} ({suspended} threads suspended)"
            ));
            hooks.push((label, hook));
        }
        Err(err) => {
            original.store(0, Ordering::SeqCst);
            diag::log_line(&format!(
                "engine_hook: server_select {label} — commit @0x{slot_addr:08x} не удался: {err:?}"
            ));
        }
    }
}

/// На `x86_64` нативные детуры выбора сервера не собираются.
#[cfg(not(target_arch = "x86"))]
fn install_server_select_hooks(_layout: &EngineLayout) -> Vec<(&'static str, SlotHook)> {
    Vec::new()
}

/// Оригиналы сокетного слоя (после подмены слотов IAT `Engine.dll`).
/// Единый массив, потому что на него ссылается naked-ассемблер детуров
/// (`jmp dword ptr [IAT_TRAMPS + 4*i]`). Индексы совпадают с `IAT_KIND_*`.
/// Отдельная линия диагностики: работает, даже если тела `Engine.dll`
/// окажутся не на живом пути.
/// Размер 6: recv(0), send(1), select(2), async_select(3), WSASend(4), l2.exe WSASend(5).
static IAT_TRAMPS: [AtomicUsize; 7] = [const { AtomicUsize::new(0) }; 7];

/// База `Engine.dll` — для фильтрации кадров живой цепочки приёма/отправки.
pub static ENGINE_BASE: AtomicU32 = AtomicU32::new(0);

/// RVA vtable клиентского сокета, разрешённая RTTI (или профилем при
/// подтверждённом SHA-256). Нужна стражу: без неё он не может перепроверить
/// живой слот `+0x74` после переподключения.
static RESOLVED_CLIENT_VTABLE: AtomicU32 = AtomicU32::new(0);

/// Идентификаторы сокетных функций для общего обработчика детуров.
const IAT_KIND_RECV: u32 = 0;
const IAT_KIND_SEND: u32 = 1;
const IAT_KIND_SELECT: u32 = 2;
const IAT_KIND_ASYNC_SELECT: u32 = 3;
const IAT_KIND_WSASEND: u32 = 4;       // WSASend в Engine.dll
const IAT_KIND_L2_WSASEND: u32 = 5;    // WSASend в l2.exe
const IAT_KIND_L2_SEND: u32 = 6;       // send в l2.exe

/// Сколько слов стека просматривать при снятии цепочки возвратов.
const CHAIN_SCAN_WORDS: usize = 128;

/// Сколько кадров цепочки сохранять (первое направление приёма/отправки).
const CHAIN_MAX_FRAMES: usize = 16;

/// Флаги пакета на сокетном слое: байты ещё зашифрованы (открыт только
/// двухбайтовый префикс длины, `07` §8.2), поэтому `PKT_DECRYPTED` не ставится.
/// Так внешний потребитель не примет шифртекст за расшифрованный пакет.
const IAT_PKT_FLAGS: u8 = 0;

/// Накопители потока на сокетном слое (шифртекст): разметка по префиксу длины
/// работает и до расшифровки, поэтому поток режется теми же пакетами, что и
/// после расшифровки. Отдельный накопитель на направление.
static IAT_ASSEMBLER_IN: OnceLock<Mutex<packet::PacketAssembler>> = OnceLock::new();
static IAT_ASSEMBLER_OUT: OnceLock<Mutex<packet::PacketAssembler>> = OnceLock::new();

/// Накопители открытого потока под обёрткой `+0x74` **не нужны**: обработчик
/// получает ровно один кадр с его начала, а барьер `declared == len` уже стоит
/// в [`publish_decrypted_packet`]. Второй, потоковый разбор того же буфера дал
/// бы лишнее состояние, способное разойтись с публикатором.
///
/// Условие пересмотра: если в прогоне `plaintext_pub` окажется заметно меньше
/// `recv probe client` при одном и том же числе пакетов, значит обработчик всё же
/// получает склеенный буфер. Тогда нужен разбор потока, но **единственный** —
/// отдельный накопитель на соединение и никакого «быстрого пути» рядом.

/// По одному снятию цепочки на направление: путь стабилен, повторять не нужно.
static CHAIN_CAPTURED_IN: AtomicU32 = AtomicU32::new(0);
static CHAIN_CAPTURED_OUT: AtomicU32 = AtomicU32::new(0);

/// По одному снятию цепочки для первых кадров входа `RequestGGAuth` и
/// `AuthLogin`. Нужны, чтобы найти штатную функцию входа по сохранённому
/// аккаунту без образа на диске.
static LOGIN_TRACE_GGAUTH: AtomicBool = AtomicBool::new(false);
static LOGIN_TRACE_AUTHLOGIN: AtomicBool = AtomicBool::new(false);
/// Сколько байт кода печатать у каждого кадра цепочки входа.
const LOGIN_TRACE_CODE_DUMP: usize = 0x40;
/// Сколько кадров цепочки печатать (защита от зацикливания).
const LOGIN_TRACE_MAX_FRAMES: usize = 10;

/// Подменённый слот импорта: адрес ячейки IAT и исходный указатель.
struct IatHook {
    slot_addr: u32,
    original: usize,
    detour: usize,
    /// Слот относится к пути приёма (`recv`/`WSARecv`), а не отправки.
    inbound: bool,
}

impl IatHook {
    /// Находит слот `ws2_32!function` в образе `Engine.dll` и подменяет
    /// указатель на `detour`.
    ///
    /// `Engine.dll` — **bound import**: у её дескрипторов `OriginalFirstThunk`
    /// равен нулю, поэтому имён в образе нет и слот нельзя найти по имени
    /// (см. `docs/ghostline/03-client-integration.md`). Слот ищется по значению: он
    /// опознаётся по совпадению с адресом, который `GetProcAddress` даёт для
    /// реального `ws2_32!function`. Если адрес экспорта получить не удалось,
    /// остаётся поиск по имени (для образов с обычной таблицей имён).
    ///
    /// Исходный указатель публикуется в `orig_slot` **до** записи в IAT:
    /// иначе первый же вызов детура мог бы увидеть `orig=0` и вернуть ошибку
    /// игре. При неудаче `orig_slot` сбрасывается обратно.
    fn install(
        engine_base: u32,
        function: &str,
        detour: usize,
        orig_slot: &AtomicUsize,
        inbound: bool,
    ) -> Option<Self> {
        let image = ProcessImage { base: engine_base };
        let slot_rva = ws2_export_address(function)
            .and_then(|target| find_import_slot_by_value(&image, "ws2_32.dll", target))
            .or_else(|| find_import_slot(&image, "ws2_32.dll", function))?;
        let slot_addr = engine_base.wrapping_add(slot_rva);
        let original = read_u32(slot_addr).ok()? as usize;
        if original == 0 || original == detour {
            return None;
        }
        orig_slot.store(original, Ordering::SeqCst);
        let installed = write_u32(slot_addr, detour as u32)
            && read_u32(slot_addr).map(|v| v as usize) == Ok(detour);
        if !installed {
            orig_slot.store(0, Ordering::SeqCst);
            write_u32(slot_addr, original as u32);
            return None;
        }
        Some(Self {
            slot_addr,
            original,
            detour,
            inbound,
        })
    }

    /// Стоит ли в слоте по-прежнему наш детур (защита могла восстановить IAT).
    fn verify(&self) -> bool {
        read_u32(self.slot_addr).map(|v| v as usize) == Ok(self.detour)
    }

    /// Возвращает исходный указатель в слот.
    fn uninstall(&self) {
        write_u32(self.slot_addr, self.original as u32);
    }
}

/// Общий предварительный обработчик сокетных детуров.
///
/// Вызывается из naked-обёрток **до** оригинала, когда стек ещё содержит живые
/// кадры `Engine.dll`. `esp` — указатель на стек детура сразу после `call [IAT]`:
/// `esp[0]` — адрес возврата в `Engine.dll`, `esp[1..]` — аргументы stdcall.
///
/// Ничего не блокирует и не вызывает игровые функции (`INV-GL-11`): только
/// атомарные счётчики, один проход по стеку и `try_lock`-буфер.
///
/// Pre-хук для сокетных функций: ТОЛЬКО stack capture для recv.
/// Для send НЕ делаем stack capture — это вызывает input lag.
#[cfg(target_arch = "x86")]
unsafe extern "C" fn iat_pre(kind: u32, esp: *const u32) {
    match kind {
        IAT_KIND_RECV => {
            capture_chain(Direction::In, esp);
        }
        IAT_KIND_SEND => {
            // НЕ делаем stack capture на send — это вызывает input lag.
            // OUT пакеты снимает `iat_send_simple_record` до вызова оригинала.
            debug().record_iat_send(0); // counter only
        }
        IAT_KIND_SELECT => debug().record_iat_select(),
        IAT_KIND_ASYNC_SELECT => debug().record_iat_async_select(),
        _ => {}
    }
}

/// Учитывает результат `recv` и снимает байты приёма.
///
/// Вызывается из naked-обёртки `recv` **после** оригинала: объём известен, буфер
/// заполнен. Возвращает полученное число байт, чтобы трейсер вернул его игре.
#[cfg(target_arch = "x86")]
unsafe extern "C" fn iat_recv_post(received: i32, buf: *const u8, socket: u32) -> i32 {
    debug().record_iat_recv(received);
    // Когда работает обёртка `+0x74`, IN-кадры публикует она — уже открытыми.
    // Сокетный слой здесь видел бы те же байты ещё зашифрованными, и в Pipe
    // попали бы два кадра на один пакет.
    if received > 0 && !buf.is_null() && RECV_PLAINTEXT_ACTIVE.load(Ordering::SeqCst) == 0 {
        let chunk = unsafe { std::slice::from_raw_parts(buf, received as usize) };
        publish_socket_chunk(Direction::In, chunk, socket);
    }
    received
}

/// Снимает цепочку возвратов живого сокетного вызова.
///
/// Проводит **EBP-based stack walk** — следует по цепочке frame pointers
/// (saved EBP), собирая адреса возврата из каждого кадра. Это даёт
/// настоящий call stack, а не просто слова в стеке.
/// Вызывается **до** оригинала, поэтому стек ещё содержит код движка.
/// Направление снимается один раз: путь стабилен, повторные снимки
/// только зашумят лог.
#[cfg(target_arch = "x86")]
fn capture_chain(direction: Direction, esp: *const u32) {
    let base = ENGINE_BASE.load(Ordering::SeqCst);
    if base == 0 {
        return;
    }
    let flag = match direction {
        Direction::In => &CHAIN_CAPTURED_IN,
        Direction::Out => &CHAIN_CAPTURED_OUT,
    };
    if flag.swap(1, Ordering::SeqCst) != 0 {
        return;
    }

    let mut frames = Vec::new();

    // Walk stack from esp upward: return addresses are at esp[0], esp[1], ...
    // but we need to skip the detour's own frame and find Engine.dll addresses.
    // The stack layout at detour entry:
    // esp[0] = return address to Engine.dll (after call ws2_32!recv)
    // esp[1] = socket, esp[2] = buf, esp[3] = len, esp[4] = flags
    // Higher indices = caller's stack frames
    //
    // Слова выше `esp` могут выйти за зафиксированную страницу стека: вершина
    // стека часто стоит у границы региона, и `esp + 4*128` попадает в
    // незарезервированную память. Прямое чтение там давало `0xC0000005` и
    // роняло клиент (прогон `0.1.188`, RVA `0xF0E0`). Поэтому граница
    // читаемого региона запрашивается один раз, и съём останавливается на ней:
    // уже собранные кадры ниже по стеку сохраняются.
    let read_limit = readable_region_end(esp as usize)
        .map(|region_end| region_end.saturating_sub(std::mem::size_of::<u32>()));
    if let Some(read_limit) = read_limit {
        for index in 0..CHAIN_SCAN_WORDS {
            let word_addr = esp as usize + index * std::mem::size_of::<u32>();
            if word_addr > read_limit {
                break;
            }
            let addr = unsafe { *esp.add(index) };
            let rva = addr.wrapping_sub(base);
            if (0x1000..ENGINE_IMAGE_SIZE).contains(&rva) {
                frames.push(rva);
                if frames.len() >= CHAIN_MAX_FRAMES {
                    break;
                }
            }
        }
    }

    debug().record_chain(ChainCapture {
        direction,
        tick_ms: now_ms(),
        thread_id: current_tid(),
        base,
        frames_rva: frames,
    });
}

/// Нарезает кусок сокетного потока и кладёт целые пакеты в кольцо направления.
///
/// Байты на этом слое **зашифрованы**; разметка по двухбайтовому префиксу
/// длины работает и до расшифровки (`07` §8.2.1), поэтому поток режется на
/// пакеты. Кадры помечаются [`IAT_PKT_FLAGS`] (без `PKT_DECRYPTED`), чтобы
/// потребитель не счёл шифртекст расшифрованным пакетом.
fn publish_socket_chunk(direction: Direction, chunk: &[u8], socket: u32) {
    // Когда шифр-хук уже доказал, что публикует открытый OUT (через thunk или
    // ячейку vtable), сокетный слой не дублирует те же байты шифртекстом.
    // Проверка здесь, а не в каждом детуре: исходящих путей несколько
    // (`send`/`sendto`, `WSASend`, `l2.exe`), и мьют обязан действовать для всех.
    if direction == Direction::Out && SEND_PLAINTEXT_ACTIVE.load(Ordering::SeqCst) != 0 {
        return;
    }
    // Синтетическая отправка адаптера уже публикуется как `PKT_SYNTHETIC`;
    // сокетный дубль того же кадра — шум, а не независимое наблюдение.
    if direction == Direction::Out && in_synthetic_send() {
        return;
    }
    let flags = IAT_PKT_FLAGS | socket_stream_flags(socket);
    let assembler = match direction {
        Direction::In => &IAT_ASSEMBLER_IN,
        Direction::Out => &IAT_ASSEMBLER_OUT,
    };
    let ring = match direction {
        Direction::In => RING_IN.get(),
        Direction::Out => RING_OUT.get(),
    };
    let asm = assembler.get_or_init(|| Mutex::new(packet::PacketAssembler::new()));
    let Ok(mut guard) = asm.try_lock() else {
        // Занятость накопителя (второй сокетный поток в том же направлении) —
        // тоже потеря: считаем её явно, иначе `lost=0` перестаёт быть правдой.
        debug().record_lost(direction);
        return;
    };
    let packets = match guard.push(chunk) {
        Ok(packets) => packets,
        Err(_) => {
            debug().record_lost(direction);
            return;
        }
    };
    drop(guard);
    let Some(ring) = ring else {
        debug().record_lost(direction);
        return;
    };
    for packet in packets {
        if !ring.try_push(ObservedPacket::new(now_ms(), flags, packet)) {
            debug().record_lost(direction);
        }
    }
}

/// Публикует уже **расшифрованный** пакет L2 (`u16 length` + тело) в кольцо
/// направления с флагом `PKT_DECRYPTED`.
///
/// В отличие от [`publish_socket_chunk`] поток уже собран в целый пакет
/// (GameCrypt получает ровно тело одного пакета), поэтому накопитель не нужен.
/// Длина в префиксе не совпадает с фактической только при рассинхроне — такой
/// пакет отбрасываем со счётчиком потерь.
///
/// Возвращает `true`, если пакет действительно попал в кольцо. Это нужно
/// вызывающему, который по факту успешной публикации решает, можно ли отключить
/// дублирующий путь.
fn publish_decrypted_packet(direction: Direction, packet: Vec<u8>) -> bool {
    publish_decrypted_packet_flagged(direction, packet, PKT_DECRYPTED)
}

/// То же, но с явными флагами: авторизационный путь помечает кадр
/// [`ghostline_proto::PKT_AUTH_STREAM`], чтобы потребитель не применил игровые
/// опкоды к login/char-select пакетам.
fn publish_decrypted_packet_flagged(direction: Direction, packet: Vec<u8>, flags: u8) -> bool {
    // Проверка кадра — та же, что перед постановкой исходящего пакета в очередь:
    // одна реализация на все пути, чтобы правила не разошлись.
    if packet::validate_outgoing(&packet).is_err() {
        debug().record_lost(direction);
        return false;
    }
    let Some(ring) = (match direction {
        Direction::In => RING_IN.get(),
        Direction::Out => RING_OUT.get(),
    }) else {
        debug().record_lost(direction);
        return false;
    };
    if ring.try_push(ObservedPacket::new(now_ms(), flags, packet)) {
        true
    } else {
        debug().record_lost(direction);
        false
    }
}

/// Запоминает живой контекст соединения, снятый с хука.
///
/// `this` проверяется на читаемость: сокет-объект мог быть освобождён, и
/// сохранять его без проверки значило бы затем разыменовать освобождённую
/// память при `SendPacket`.
#[cfg(target_arch = "x86")]
fn remember_socket_context(context: usize, auth: bool) {
    if context == 0 || !range_is_readable(context, 0x40) {
        return;
    }
    // `[this+0x38]` — handle сокета, который этот объект использует для
    // `send`/`recv` (`0x104029B0`, `0x10403040`). Сокетный слой видит только
    // handle, поэтому именно он связывает кадр с игровым или авторизационным
    // соединением.
    let socket = read_u32_checked(context + SOCKET_HANDLE_OFFSET as usize).unwrap_or(0);
    if socket != 0 {
        SOCKET_STREAM_HANDLE.store(u64::from(socket), Ordering::SeqCst);
        SOCKET_STREAM_IS_AUTH.store(auth, Ordering::SeqCst);
    }
    if auth {
        let previous = AUTH_SOCKET_CONTEXT.swap(context, Ordering::SeqCst);
        if previous != context {
            // Новый объект авторизационного соединения — повторный вход, а не
            // запоздалый кадр прежнего сокета.
            AUTH_SOCKET_GENERATION.fetch_add(1, Ordering::SeqCst);
        }
    } else {
        CLIENT_SOCKET_CONTEXT.store(context, Ordering::SeqCst);
    }
}

/// Поколение авторизационного соединения (см. [`AUTH_SOCKET_GENERATION`]).
pub fn auth_socket_generation() -> u64 {
    AUTH_SOCKET_GENERATION.load(Ordering::SeqCst)
}

/// Дополнительные флаги кадра по handle сокета, снятому сокетным слоем.
///
/// Возвращает `PKT_AUTH_STREAM` только для сокета, который последним опознан
/// как `CAuthSocket`. Значение `0` — обычный игровой сокет либо handle ещё не
/// наблюдался.
fn socket_stream_flags(socket: u32) -> u8 {
    if socket != 0 && u64::from(socket) == SOCKET_STREAM_HANDLE.load(Ordering::SeqCst) {
        if SOCKET_STREAM_IS_AUTH.load(Ordering::SeqCst) {
            return ghostline_proto::PKT_AUTH_STREAM;
        }
    }
    0
}

/// Отмечает первый Login-кадр IN и печатает зазор от готовности хуков.
///
/// Сравнение с нулём — однократное: повторные кадры входа не должны забивать
/// журнал и не должны перезаписывать первое измерение (`S2-ER-03`).
#[cfg(target_arch = "x86")]
fn note_first_login_in(tick_ms: u64) {
    let ready = HOOKS_READY_MS.load(Ordering::SeqCst);
    if ready == 0 {
        return;
    }
    if FIRST_LOGIN_IN_MS
        .compare_exchange(0, tick_ms, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        diag::log_line(&format!(
            "S2-ER-03: хук → первый Login-кадр IN = {} ms (hook_ms={ready}, frame_ms={tick_ms})",
            tick_ms.saturating_sub(ready)
        ));
    }
}

/// Отмечает первый Login-кадр OUT (шифр авторизационного сокета).
#[cfg(target_arch = "x86")]
fn note_first_login_out(tick_ms: u64) {
    let ready = HOOKS_READY_MS.load(Ordering::SeqCst);
    if ready == 0 {
        return;
    }
    if FIRST_LOGIN_OUT_MS
        .compare_exchange(0, tick_ms, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        diag::log_line(&format!(
            "S2-ER-03: хук → первый Login-кадр OUT = {} ms (hook_ms={ready}, frame_ms={tick_ms})",
            tick_ms.saturating_sub(ready)
        ));
    }
}

/// Вместимость очереди команд `SendPacket`.
///
/// Команда кладётся IPC-потоком и забирается игровым потоком. Ёмкость
/// ограничена, чтобы при остановившемся игровом цикле адаптер не рос в памяти,
/// а внешний код получил `ERR-GL-012`.
const SEND_QUEUE_CAPACITY: usize = 64;

/// Очередь команд отправки. Создаётся при установке хуков.
fn send_queue() -> &'static Arc<CommandQueue> {
    SEND_COMMANDS.get_or_init(|| Arc::new(CommandQueue::with_capacity(SEND_QUEUE_CAPACITY)))
}

/// Адрес проверенного `CClientSocket::Send` текущего образа.
///
/// Проверяется пролог (`mov eax, 0x2000; call _alloca`): адрес фиксирован для
/// этого билда, но доверять ему без проверки нельзя — при обновлении клиента
/// вызов чужого кода из игрового потока уронил бы игру.
#[cfg(target_arch = "x86")]
fn client_send_path(base: u32) -> Option<usize> {
    if base == 0 {
        return None;
    }
    let addr = body_address(base, EngineRvas::CLIENT_SEND);
    let mut prologue = [0_u8; 6];
    if read_bytes(addr, &mut prologue) && prologue == [0xB8, 0x00, 0x20, 0x00, 0x00, 0xE8] {
        Some(addr as usize)
    } else {
        None
    }
}

/// Адрес проверенного `CAuthSocket::Send` текущего образа.
///
/// Пролог отличается размером буфера: авторизационный `Send` резервирует
/// `0x2004` байта (`mov eax, 0x2004; call _alloca`). Как и для игрового пути,
/// адрес берётся из профиля и подтверждается формой, а не хешем сборки.
#[cfg(target_arch = "x86")]
fn auth_send_path(base: u32) -> Option<usize> {
    if base == 0 {
        return None;
    }
    let addr = body_address(base, EngineRvas::AUTH_SEND);
    let mut prologue = [0_u8; 6];
    if read_bytes(addr, &mut prologue) && prologue == [0xB8, 0x04, 0x20, 0x00, 0x00, 0xE8] {
        Some(addr as usize)
    } else {
        None
    }
}

/// Стоит ли наша процедура на главном окне процесса.
///
/// Общая часть игрового и авторизационного каналов: drain очереди выполняется
/// только из игрового потока, а точкой входа служит подменённый `WndProc`.
fn pump_window_ready() -> bool {
    if !SEND_PUMP_ACTIVE.load(Ordering::SeqCst) {
        return false;
    }
    #[cfg(target_arch = "x86")]
    {
        let hwnd = SEND_PUMP_HWND.load(Ordering::SeqCst);
        if hwnd == 0 {
            return false;
        }
        let ours = ghostline_wndproc as *const () as i32;
        let current = unsafe { GetWindowLongW(hwnd as *mut c_void, GWL_WNDPROC) };
        current == ours
    }
    #[cfg(not(target_arch = "x86"))]
    {
        false
    }
}

/// Готов ли канал `SendPacket` для игрового соединения.
pub fn send_path_ready() -> bool {
    if !pump_window_ready() {
        return false;
    }
    #[cfg(target_arch = "x86")]
    {
        client_send_path(ENGINE_BASE.load(Ordering::SeqCst)).is_some()
    }
    #[cfg(not(target_arch = "x86"))]
    {
        false
    }
}

/// Готов ли канал `SendPacket` для авторизационного соединения.
///
/// Нужны три условия: оконный насос, проверенный `CAuthSocket::Send` и живой
/// `CAuthSocket*`. Без объекта отправлять некому, а угадывать адрес нельзя.
pub fn login_send_path_ready() -> bool {
    if !pump_window_ready() {
        return false;
    }
    #[cfg(target_arch = "x86")]
    {
        auth_context_ready()
            && auth_send_path(ENGINE_BASE.load(Ordering::SeqCst)).is_some()
    }
    #[cfg(not(target_arch = "x86"))]
    {
        false
    }
}

/// Ставит проверенный кадр в очередь отправки и будит игровой поток.
///
/// `stream` выбирает соединение: `Game` уйдёт через `CClientSocket::Send`,
/// `Login` — через `CAuthSocket::Send`. Возвращает `false`, если канал нужного
/// потока не готов или очередь заполнена. Сама отправка выполняется только в
/// игровом потоке (`INV-GL-11`).
pub fn enqueue_send_command(stream: StreamKind, raw: Vec<u8>) -> bool {
    let ready = match stream {
        StreamKind::Game => send_path_ready(),
        StreamKind::Login => login_send_path_ready(),
        StreamKind::Unknown => false,
    };
    if !ready {
        return false;
    }
    if !send_queue().push(SendCommand { stream, raw }) {
        return false;
    }
    let hwnd = SEND_PUMP_HWND.load(Ordering::SeqCst) as *mut c_void;
    if !hwnd.is_null() {
        let posted = unsafe { PostMessageW(hwnd, WM_GHOSTLINE_SEND, 0, 0) } != 0;
        if !posted {
            // Кадр уже в очереди: следующий успешный `PostMessage` или любое
            // сообщение окна разберёт его. Молча терять команду нельзя, но и
            // отказ `Ack` здесь дал бы дубль при повторе.
            diag::log_line("send_packet: PostMessageW failed, command stays queued");
        }
    } else {
        diag::log_line("send_packet: pump hwnd is null, command stays queued");
    }
    true
}

/// Сколько команд отправки ещё ждёт игровой поток (диагностика).
pub fn pending_send_commands() -> usize {
    SEND_COMMANDS.get().map(|queue| queue.len()).unwrap_or(0)
}

/// Ставит запрос на клиентский `RequestServerLogin` в очередь игрового потока.
///
/// `ip` и `port` передаются сырыми значениями из `ServerList`: тело само
/// разложит их по своим ячейкам. Вызов делает `WndProc`, как и отправку
/// `SendPacket`, поэтому объект `UNetworkHandler` используется из потока,
/// который им владеет (`INV-GL-11`).
pub fn request_server_login(server_id: u32, ip: u32, port: u32) -> Result<(), &'static str> {
    if !pump_window_ready() {
        return Err("оконный насос не готов");
    }
    #[cfg(target_arch = "x86")]
    {
        if SERVER_LOGIN_SLOT_ADDR.load(Ordering::SeqCst) == 0 {
            return Err("слот RequestServerLogin не установлен");
        }
        let mut pending = match SERVER_LOGIN_REQUEST.lock() {
            Ok(pending) => pending,
            Err(poisoned) => poisoned.into_inner(),
        };
        if pending.is_some() {
            return Err("предыдущий запрос ещё не выполнен");
        }
        *pending = Some(ServerLoginRequest {
            server_id,
            ip,
            port,
        });
        let hwnd = SEND_PUMP_HWND.load(Ordering::SeqCst) as *mut c_void;
        if hwnd.is_null() || unsafe { PostMessageW(hwnd, WM_GHOSTLINE_LOGIN, 0, 0) } == 0 {
            *pending = None;
            return Err("не удалось разбудить игровой поток");
        }
        diag::log_line(&format!(
            "server_login: запрос поставлен server={server_id} ip=0x{ip:08x} port={port}"
        ));
        Ok(())
    }
    #[cfg(not(target_arch = "x86"))]
    {
        let _ = (server_id, ip, port);
        Err("RequestServerLogin доступен только в x86-сборке")
    }
}

/// Ставит запрос на клиентский `RequestAuthLogin` в очередь игрового потока.
///
/// Метод принимает логин и пароль указателями на UTF-16 и третий параметр типа
/// входа. Вызов делает `WndProc`, потому что `RequestAuthLogin` работает с
/// объектом `UNetworkHandler` и auth-сокетом из игрового потока (`INV-GL-11`).
///
/// Готовность клиента проверяет фоновый поток: ждать фиксированные секунды не
/// нужно, `RequestAuthLogin` выполняется, как только появился живой
/// `UNetworkHandler`, а главное окно клиента стало доступно.
pub fn request_auth_login(
    user: &str,
    password: &str,
    login_type: u32,
) -> Result<(), &'static str> {
    if user.is_empty() {
        return Err("не задан логин автовхода");
    }
    #[cfg(target_arch = "x86")]
    {
        if AUTH_LOGIN_BODY_ADDR.load(Ordering::SeqCst) == 0 {
            return Err("адрес RequestAuthLogin не установлен");
        }
        let mut pending = match AUTH_LOGIN_REQUEST.lock() {
            Ok(pending) => pending,
            Err(poisoned) => poisoned.into_inner(),
        };
        if pending.is_some() {
            return Err("предыдущий запрос входа ещё не выполнен");
        }
        *pending = Some(AuthLoginRequest {
            user: user.to_owned(),
            password: password.to_owned(),
            login_type,
        });
        drop(pending);
        AUTH_LOGIN_READY_HANDLER.store(0, Ordering::SeqCst);
        AUTH_LOGIN_REQUESTED_AT_MS.store(now_ms(), Ordering::SeqCst);
        diag::log_line(&format!(
            "auth_login: запрос поставлен user_len={} login_type={login_type}, ожидаю готовность клиента",
            user.chars().count()
        ));
        start_auth_login_waiter();
        Ok(())
    }
    #[cfg(not(target_arch = "x86"))]
    {
        let _ = (user, password, login_type);
        Err("RequestAuthLogin доступен только в x86-сборке")
    }
}

/// Запускает фоновое ожидание готовности клиента к `RequestAuthLogin`.
///
/// Один поток на запрос: `request_auth_login` отклоняет второй запрос, пока
/// первый не выполнен, поэтому дополнительной синхронизации не нужно.
#[cfg(target_arch = "x86")]
fn start_auth_login_waiter() {
    if AUTH_LOGIN_WAITER_ACTIVE.swap(true, Ordering::SeqCst) {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("ghostline-auth-login".to_owned())
        .spawn(|| {
            register_own_thread();
            auth_login_waiter_loop();
            AUTH_LOGIN_WAITER_ACTIVE.store(false, Ordering::SeqCst);
        });
    if spawned.is_err() {
        AUTH_LOGIN_WAITER_ACTIVE.store(false, Ordering::SeqCst);
        diag::log_line("auth_login: поток ожидания не запустился — пробую сразу");
        post_auth_login_wakeup();
    }
}

/// Ждёт появления живого `UNetworkHandler` и готового окна, затем будит
/// игровой поток.
#[cfg(target_arch = "x86")]
fn auth_login_waiter_loop() {
    let requested_at = AUTH_LOGIN_REQUESTED_AT_MS.load(Ordering::SeqCst);
    let mut schedule_index = 0_usize;
    loop {
        wait_while_frozen();
        if !auth_login_request_pending() {
            diag::log_line("auth_login: запрос снят до готовности клиента");
            return;
        }
        let elapsed = now_ms().saturating_sub(requested_at);
        let window_ready = pump_window_ready();
        let handler = find_server_login_handler_quiet();
        let handler_text = handler
            .map(|address| format!("0x{address:08x}"))
            .unwrap_or_else(|| "нет".to_owned());
        diag::log_line(&format!(
            "auth_login: проверка готовности elapsed={elapsed}ms handler={handler_text} \
             window={window_ready}"
        ));

        if let Some(handler) = handler
            && window_ready
        {
            // Адрес публикуем до пробуждения: игровой поток читает его сразу
            // после обработки сообщения и не должен снова сканировать память.
            AUTH_LOGIN_READY_HANDLER.store(handler, Ordering::SeqCst);
            if post_auth_login_wakeup() {
                diag::log_line(&format!(
                    "auth_login: готовность наступила через {elapsed} мс, \
                     запрос передан игровому потоку"
                ));
                return;
            }
            AUTH_LOGIN_READY_HANDLER.store(0, Ordering::SeqCst);
            diag::log_line("auth_login: окно сменилось во время ожидания, продолжаю");
        }

        if elapsed >= AUTH_LOGIN_READY_TIMEOUT_MS {
            let cancelled = take_auth_login_request();
            diag::log_line(&format!(
                "auth_login: готовность не наступила за {elapsed} мс \
                 (handler={handler_text} window={window_ready}) — вход отменён cancelled={cancelled}"
            ));
            return;
        }

        let delay = AUTH_LOGIN_POLL_SCHEDULE_MS
            .get(schedule_index)
            .copied()
            .unwrap_or(4_000);
        schedule_index += 1;
        std::thread::sleep(std::time::Duration::from_millis(delay));
    }
}

/// Есть ли ещё не выполненный запрос автовхода.
#[cfg(target_arch = "x86")]
fn auth_login_request_pending() -> bool {
    match AUTH_LOGIN_REQUEST.lock() {
        Ok(pending) => pending.is_some(),
        Err(poisoned) => poisoned.into_inner().is_some(),
    }
}

/// Снимает невыполненный запрос автовхода; `true`, если он был.
#[cfg(target_arch = "x86")]
fn take_auth_login_request() -> bool {
    match AUTH_LOGIN_REQUEST.lock() {
        Ok(mut pending) => pending.take().is_some(),
        Err(poisoned) => {
            let mut pending = poisoned.into_inner();
            pending.take().is_some()
        }
    }
}

/// Будит игровой поток для выполнения запроса.
#[cfg(target_arch = "x86")]
fn post_auth_login_wakeup() -> bool {
    let hwnd = SEND_PUMP_HWND.load(Ordering::SeqCst) as *mut c_void;
    if hwnd.is_null() {
        return false;
    }
    (unsafe { PostMessageW(hwnd, WM_GHOSTLINE_AUTH_LOGIN, 0, 0) }) != 0
}

/// Снят ли живой `CClientSocket*` с хуков приёма/шифра.
///
/// Без него `Send` вызывать не с чем: адрес объекта берётся только из живого
/// кадра игрового соединения, а не угадывается.
pub fn client_context_ready() -> bool {
    #[cfg(target_arch = "x86")]
    {
        let context = CLIENT_SOCKET_CONTEXT.load(Ordering::SeqCst);
        context != 0 && range_is_readable(context, 0x40)
    }
    #[cfg(not(target_arch = "x86"))]
    {
        false
    }
}

/// Снят ли живой `CAuthSocket*` с хуков авторизационного соединения.
///
/// Симметричен [`client_context_ready`]: без объекта авторизационный `Send`
/// вызывать не с чем.
pub fn auth_context_ready() -> bool {
    #[cfg(target_arch = "x86")]
    {
        let context = AUTH_SOCKET_CONTEXT.load(Ordering::SeqCst);
        context != 0 && range_is_readable(context, 0x40)
    }
    #[cfg(not(target_arch = "x86"))]
    {
        false
    }
}

/// Детур `WndProc` игры: разбирает очередь `SendPacket` в игровом потоке.
///
/// Все остальные сообщения передаются исходной процедуре без изменений: подмена
/// нужна только как точка входа в поток, который владеет `CClientSocket`.
#[cfg(target_arch = "x86")]
unsafe extern "system" fn ghostline_wndproc(
    hwnd: *mut c_void,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    if msg == WM_GHOSTLINE_SEND {
        drain_send_commands();
        return 0;
    }
    if msg == WM_GHOSTLINE_LOGIN {
        execute_server_login_request();
        return 0;
    }
    if msg == WM_GHOSTLINE_AUTH_LOGIN {
        execute_auth_login_request();
        return 0;
    }
    let old = SEND_PUMP_OLD_PROC.load(Ordering::SeqCst) as usize;
    if old == 0 {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let proc: WndProc = unsafe { std::mem::transmute(old) };
    unsafe { CallWindowProcW(proc, hwnd, msg, wparam, lparam) }
}

/// Исполняет очередь команд отправки. Вызывается **только** из `WndProc`,
/// то есть в игровом потоке.
///
/// Команда несёт свой поток: `Game` уходит через `CClientSocket::Send`,
/// `Login` — через `CAuthSocket::Send`. Функцию и объект выбираем по команде, а
/// не по очереди целиком: логин и игра могут стоять рядом.
#[cfg(target_arch = "x86")]
fn drain_send_commands() {
    let commands = send_queue().drain(SEND_DRAIN_BATCH);
    if commands.is_empty() {
        return;
    }
    let base = ENGINE_BASE.load(Ordering::SeqCst);
    let mut sent_game = 0_usize;
    let mut sent_login = 0_usize;
    for command in commands {
        if command.raw.len() < 3 {
            continue;
        }
        let sent = match command.stream {
            StreamKind::Game => send_frame(
                client_send_path(base),
                CLIENT_SOCKET_CONTEXT.load(Ordering::SeqCst),
                command.raw,
                0,
            ),
            StreamKind::Login => send_frame(
                auth_send_path(base),
                AUTH_SOCKET_CONTEXT.load(Ordering::SeqCst),
                command.raw,
                ghostline_proto::PKT_AUTH_STREAM,
            ),
            StreamKind::Unknown => false,
        };
        if !sent {
            // Команда не ушла: канал успел закрыться между постановкой и
            // разбором. Считаем это потерей канала, а не ошибкой кадра.
            diag::log_line("send_packet: command dropped, send path unavailable");
            continue;
        }
        match command.stream {
            StreamKind::Game => sent_game += 1,
            StreamKind::Login => sent_login += 1,
            StreamKind::Unknown => {}
        }
    }
    if sent_game > 0 || sent_login > 0 {
        diag::log_line(&format!(
            "send_packet: sent {sent_game} game / {sent_login} login frame(s)"
        ));
    }
    // За один заход выбирается не больше `SEND_DRAIN_BATCH` команд. Если
    // остались ещё, будим окно снова: иначе принятые командой кадры ждали бы
    // следующего `SendPacket`, которого может не быть.
    if !send_queue().is_empty() {
        let hwnd = SEND_PUMP_HWND.load(Ordering::SeqCst) as *mut c_void;
        if !hwnd.is_null() {
            unsafe { PostMessageW(hwnd, WM_GHOSTLINE_SEND, 0, 0) };
        }
    }
}

/// Исполняет один кадр через `Send` выбранного соединения.
///
/// `extra_flags` добавляет к синтетическому OUT признак потока (у логина —
/// `PKT_AUTH_STREAM`). Возвращает `false`, если адрес или объект соединения
/// недоступен; кадр тогда не отправлен и не опубликован.
#[cfg(target_arch = "x86")]
fn send_frame(
    send_addr: Option<usize>,
    context: usize,
    raw: Vec<u8>,
    extra_flags: u8,
) -> bool {
    let Some(send_addr) = send_addr else {
        return false;
    };
    if context == 0 || !range_is_readable(context, 0x40) {
        return false;
    }
    if raw.len() < 3 {
        return false;
    }
    let body = &raw[2..];
    let len = body.len() as i32;
    // Оба `Send` (`CClientSocket` и `CAuthSocket`) — cdecl: `this` первым
    // аргументом, затем формат и аргументы varargs. Формат `"b"` копирует
    // `(len, ptr)`; каждый `Send` сам пишет двухбайтовую длину в свой буфер,
    // поэтому тело передаётся без префикса.
    type SocketSend = unsafe extern "C" fn(*mut c_void, *const u8, i32, *const u8) -> i32;
    let send: SocketSend = unsafe { std::mem::transmute(send_addr) };
    // Пока идёт наш `Send`, шифр-детур не публикует тот же кадр вторым
    // событием: его опубликует drain как `PKT_SYNTHETIC` сразу после.
    SYNTHETIC_SEND_TID.store(current_tid(), Ordering::SeqCst);
    unsafe { send(context as *mut c_void, b"b\0".as_ptr(), len, body.as_ptr()) };
    SYNTHETIC_SEND_TID.store(0, Ordering::SeqCst);
    // Синтетический `PacketOut`: документирует, что адаптер велел клиенту
    // отправить. Байты открыты, поэтому `PKT_DECRYPTED | PKT_SYNTHETIC` плюс
    // признак потока. Публикация идёт тем же путём, что и настоящий OUT: та же
    // проверка кадра и тот же учёт потерь.
    publish_decrypted_packet_flagged(
        Direction::Out,
        raw,
        packet::SYNTHETIC_FLAG | extra_flags,
    );
    true
}

/// Подменяет оконную процедуру игры, чтобы получить точку входа в игровой
/// поток для `SendPacket`.
///
/// Если подмена не удалась, канал отправки остаётся недоступным: лучше явный
/// отказ, чем вызов клиента из чужого потока.
pub fn install_send_pump(hwnd: usize) -> bool {
    if hwnd == 0 {
        diag::log_line("send_pump: hwnd is null, SendPacket disabled");
        return false;
    }
    #[cfg(target_arch = "x86")]
    {
        let ours = ghostline_wndproc as *const () as i32;
        // Исходную процедуру читаем ДО подмены и сохраняем сразу: между
        // `SetWindowLongW` и записью `SEND_PUMP_OLD_PROC` окно уже вызывает
        // наш детур, и он обязан знать, кому передать сообщение.
        let previous = unsafe { GetWindowLongW(hwnd as *mut c_void, GWL_WNDPROC) };
        if previous == 0 {
            // Страж повторяет попытку каждые 2 секунды: журнал получает это
            // сообщение один раз, а не потоком.
            if !SEND_PUMP_FAILURE_LOGGED.swap(true, Ordering::SeqCst) {
                diag::log_line(&format!(
                    "send_pump: GetWindowLongW failed hwnd=0x{hwnd:08x}, SendPacket disabled"
                ));
            }
            return false;
        }
        if previous == ours {
            // Повторный вызов (например, перепроверка после подключения):
            // подмена уже стоит, но `SEND_PUMP_OLD_PROC` хранит настоящий
            // оригинал — затирать его текущим значением нельзя.
            SEND_PUMP_HWND.store(hwnd, Ordering::SeqCst);
            SEND_PUMP_ACTIVE.store(true, Ordering::SeqCst);
            return true;
        }
        SEND_PUMP_OLD_PROC.store(previous as usize, Ordering::SeqCst);
        SEND_PUMP_HWND.store(hwnd, Ordering::SeqCst);
        let old = unsafe {
            SetWindowLongW(
                hwnd as *mut c_void,
                GWL_WNDPROC,
                ghostline_wndproc as *const () as i32,
            )
        };
        if old == 0 {
            SEND_PUMP_OLD_PROC.store(0, Ordering::SeqCst);
            SEND_PUMP_HWND.store(0, Ordering::SeqCst);
            if !SEND_PUMP_FAILURE_LOGGED.swap(true, Ordering::SeqCst) {
                diag::log_line(&format!(
                    "send_pump: SetWindowLongW failed hwnd=0x{hwnd:08x}, SendPacket disabled"
                ));
            }
            return false;
        }
        SEND_PUMP_ACTIVE.store(true, Ordering::SeqCst);
        diag::log_line(&format!(
            "send_pump: WndProc subclassed hwnd=0x{hwnd:08x} old=0x{previous:08x}"
        ));
        true
    }
    #[cfg(not(target_arch = "x86"))]
    {
        let _ = hwnd;
        diag::log_line("send_pump: skipped (адаптер собран не под x86)");
        false
    }
}

/// Искомое окно для оконного насоса `SendPacket`.
struct PumpWindowSearch {
    pid: u32,
    hwnd: usize,
    best_area: i64,
}

/// Класс стартовой заставки. Она видна и подписана на момент attach, но
/// исчезает после загрузки клиента, поэтому для насоса не годится.
const SPLASH_WINDOW_CLASS: &[u8] = b"StrxPSplash";

fn is_splash_class(class: &[u16]) -> bool {
    class.len() == SPLASH_WINDOW_CLASS.len()
        && class
            .iter()
            .zip(SPLASH_WINDOW_CLASS)
            .all(|(actual, expected)| *actual == u16::from(*expected))
}

/// Перебирает видимые окна своего процесса и запоминает самое крупное, кроме
/// заставки: так выбирается главное окно клиента.
#[cfg(target_arch = "x86")]
unsafe extern "system" fn find_pump_window_cb(hwnd: *mut c_void, lparam: isize) -> i32 {
    let search = unsafe { &mut *(lparam as *mut PumpWindowSearch) };
    let mut pid = 0_u32;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    if pid != search.pid || unsafe { IsWindowVisible(hwnd) } == 0 {
        return 1;
    }
    let mut class = [0_u16; 64];
    let class_len = unsafe { GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32) };
    if class_len <= 0 || is_splash_class(&class[..class_len as usize]) {
        return 1;
    }
    let mut rect = WindowRect::default();
    if unsafe { GetWindowRect(hwnd, &mut rect) } == 0 {
        return 1;
    }
    let area = i64::from(rect.right - rect.left) * i64::from(rect.bottom - rect.top);
    if area > search.best_area {
        search.best_area = area;
        search.hwnd = hwnd as usize;
    }
    1
}

/// Находит окно, на которое можно поставить насос отправки.
///
/// Переданное при attach окно принимается, только если оно ещё живо и это не
/// заставка. Иначе выбирается самое крупное видимое окно процесса: к моменту
/// первого `SendPacket` это главное окно клиента.
#[cfg(target_arch = "x86")]
fn find_pump_window(preferred: usize) -> usize {
    if preferred != 0 {
        let hwnd = preferred as *mut c_void;
        if unsafe { IsWindow(hwnd) } != 0 && unsafe { IsWindowVisible(hwnd) } != 0 {
            let mut class = [0_u16; 64];
            let class_len = unsafe { GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32) };
            if class_len > 0 && !is_splash_class(&class[..class_len as usize]) {
                return preferred;
            }
        }
    }
    let mut search = PumpWindowSearch {
        pid: unsafe { GetCurrentProcessId() },
        hwnd: 0,
        best_area: 0,
    };
    unsafe { EnumWindows(Some(find_pump_window_cb), &mut search as *mut _ as isize) };
    search.hwnd
}

/// Поддерживает насос отправки на главном окне игры.
///
/// Окно из attach часто оказывается заставкой `StrxPSplash`: `GetWindowLongW`
/// на ней отказывает, а сама она исчезает до входа в мир. Поэтому подмена
/// ставится на главное окно (или переустанавливается, если окно пересоздали
/// либо поверх нашей процедуры появился чужой subclass). Страж вызывает
/// функцию периодически, пока канал отправки не понадобится.
#[cfg(target_arch = "x86")]
pub fn ensure_send_pump(preferred_hwnd: usize) -> bool {
    if preferred_hwnd != 0 {
        SEND_PUMP_PREFERRED.store(preferred_hwnd, Ordering::SeqCst);
    }
    if SEND_PUMP_ACTIVE.load(Ordering::SeqCst) {
        let hwnd = SEND_PUMP_HWND.load(Ordering::SeqCst) as *mut c_void;
        if !hwnd.is_null() && unsafe { IsWindow(hwnd) } != 0 {
            let ours = ghostline_wndproc as *const () as i32;
            if unsafe { GetWindowLongW(hwnd, GWL_WNDPROC) } == ours {
                return true;
            }
        } else {
            // Окно исчезло (сменилось разрешение, UI пересоздан): прежняя
            // подмена больше никуда не ведёт, ищем окно заново.
            SEND_PUMP_ACTIVE.store(false, Ordering::SeqCst);
            SEND_PUMP_HWND.store(0, Ordering::SeqCst);
            SEND_PUMP_OLD_PROC.store(0, Ordering::SeqCst);
        }
    }
    let preferred = SEND_PUMP_PREFERRED.load(Ordering::SeqCst);
    let hwnd = find_pump_window(preferred);
    if hwnd == 0 {
        if !SEND_PUMP_WAIT_LOGGED.swap(true, Ordering::SeqCst) {
            diag::log_line("send_pump: главное окно процесса ещё не создано, ждём и повторим");
        }
        return false;
    }
    install_send_pump(hwnd)
}

#[cfg(not(target_arch = "x86"))]
pub fn ensure_send_pump(_preferred_hwnd: usize) -> bool {
    false
}

/// Возвращает исходную оконную процедуру игры.
pub fn uninstall_send_pump() {
    if !SEND_PUMP_ACTIVE.swap(false, Ordering::SeqCst) {
        return;
    }
    let hwnd = SEND_PUMP_HWND.swap(0, Ordering::SeqCst) as *mut c_void;
    let old = SEND_PUMP_OLD_PROC.swap(0, Ordering::SeqCst) as i32;
    if !hwnd.is_null() && old != 0 {
        #[cfg(target_arch = "x86")]
        {
            // Возвращаем исходную процедуру только если в окне всё ещё стоит
            // наш детур: иначе другой subclass уже выстроил свою цепочку, и
            // перезапись сломала бы её.
            let current = unsafe { GetWindowLongW(hwnd, GWL_WNDPROC) };
            let ours = ghostline_wndproc as *const () as i32;
            if current == ours {
                unsafe { SetWindowLongW(hwnd, GWL_WNDPROC, old) };
                diag::log_line(&format!(
                    "send_pump: restored original WndProc hwnd=0x{:08x}",
                    hwnd as usize
                ));
            } else {
                diag::log_line(&format!(
                    "send_pump: WndProc changed by another subclass (now 0x{current:08x}), restore skipped"
                ));
            }
        }
    }
}


/// Детур обработчика приёма `+0x74`: снимает **готовый открытый** буфер.
///
/// Обработчики `CClientSocket`/`CDummySocket` (`0x10420E60`) и `CAuthSocket`
/// (`0x10402F50`) — это `thiscall`: `this` в `ecx`, аргументы `(buf, len)` на
/// стеке, возврат `ret 8`. Тело само расшифровывает `buf+2` на месте и только
/// потом копирует байты в диспетчер пакетов, поэтому после его возврата в том
/// же буфере лежит открытый текст.
///
/// Обёртка выгодна тем, что **не зависит от реализации крипты**. Прогон
/// `0.1.183` показал, что у `CClientSocket` слоты `+0x78`/`+0x7C` ведут в
/// посторонний модуль (`0x0caba1c0`/`0x0caba1e0`), а не в файловые thunk'и
/// `Engine.dll`, — поэтому хук на файловой крипте молчал при 107 вызовах
/// обработчика. Сам же обработчик `+0x74` (слот `0x89e0`) файловый и живой,
/// так что обёртка вокруг него видит открытые байты при любой крипте.
///
/// # Как читать результат
///
/// Рост `recv probe: client` при растущем `published: IN` и нулевом
/// `gamecrypt: decrypt` — норма для этого клиента: IN публикуется обёрткой
/// обработчика, а не GameCrypt-хуком. Молчание `gamecrypt: decrypt` лишь
/// означает, что крипта реализована вне `Engine.dll`.
///
/// Возврат обёртки обязан быть `ret 8`: вызывающий код (`0x10420AE1`)
/// не чистит стек сам. Это же делает и тело, которое она вызывает.
#[cfg(target_arch = "x86")]
unsafe extern "thiscall" fn recv_client_detour(this: *mut c_void, buf: *mut u8, len: i32) {
    observe_recv_path(RECV_PROBE_CLIENT as u32, this as usize, buf as usize, len);
    remember_socket_context(this as usize, false);
    let body = RECV_PROBE_CLIENT_BODY.load(Ordering::SeqCst);
    // Без тела в буфере ещё шифртекст: публиковать его как открытый нельзя, и
    // выключать сокетный путь тоже. Ноль здесь возможен только если установка
    // хука не состоялась — тогда детура на живом пути и нет.
    if body == 0 {
        return;
    }
    let call: unsafe extern "thiscall" fn(*mut c_void, *mut u8, i32) =
        unsafe { std::mem::transmute(body) };
    unsafe { call(this, buf, len) };
    publish_recv_plaintext(buf, len, true);
}

/// То же для авторизационного обработчика (`CAuthSocket`): NewCrypt/Blowfish.
#[cfg(target_arch = "x86")]
unsafe extern "thiscall" fn recv_auth_detour(this: *mut c_void, buf: *mut u8, len: i32) {
    observe_recv_path(RECV_PROBE_AUTH as u32, this as usize, buf as usize, len);
    remember_socket_context(this as usize, true);
    let body = RECV_PROBE_AUTH_BODY.load(Ordering::SeqCst);
    // Как и в клиентской обёртке: без тела буфер не расшифрован.
    if body == 0 {
        return;
    }
    let call: unsafe extern "thiscall" fn(*mut c_void, *mut u8, i32) =
        unsafe { std::mem::transmute(body) };
    unsafe { call(this, buf, len) };
    // Авторизационный путь игрового трафика не несёт: он не должен выключать
    // публикацию IN сокетным слоем, иначе до первой клиентской публикации
    // игровые кадры потерялись бы.
    publish_recv_plaintext(buf, len, false);
}

/// Публикует кадр, который обработчик приёма уже расшифровал на месте.
///
/// Вызывается **после** тела `+0x74`, поэтому префикс длины и тело — открытые
/// байты. Кадр публикуется целиком (`buf[0..len]`), без восстановления
/// префикса: обработчик его не трогал, и лишнее перекладывание только дало бы
/// шанс разойтись с объявленной длиной.
///
/// `game_stream` — это клиентский обработчик игрового соединения. Только он
/// выключает публикацию IN сокетным слоем; авторизационный путь к игровому
/// трафику отношения не имеет.
#[cfg(target_arch = "x86")]
fn publish_recv_plaintext(buf: *mut u8, len: i32, game_stream: bool) {
    if buf.is_null() || len < 2 {
        return;
    }
    let len = len as usize;
    if len > packet::MAX_PACKET_LEN || !range_is_readable(buf as usize, len) {
        debug().record_lost(Direction::In);
        return;
    }
    // Обработчик `+0x74` получает ровно **один кадр с его начала**. Это следует
    // из вызывающего кода: он копит байты в `+0x850`, читает двухбайтовый
    // префикс в `+0x5BE8` (`0x10420B7F`/`0x10402D7C`) и вызывает обработчик
    // только при равенстве накопленной длины объявленной
    // (`0x10420AC0`/`0x10402D14`), передавая в стек именно `[this+0x5BE8]`.
    // Значит накопитель потока здесь не нужен вовсе: буфер — это граница кадра,
    // и межвызовного состояния разбора у этого пути быть не должно.
    //
    // Барьер против мусора — тот же, что у всех расшифрованных кадров:
    // `publish_decrypted_packet_flagged` требует `declared == len` и отбрасывает
    // кадр со счётчиком потерь. Поэтому второй проверки длины здесь нет.
    let packet = unsafe { std::slice::from_raw_parts(buf, len) }.to_vec();
    // Авторизационное соединение идёт в тот же `RING_IN`, но это другой поток
    // кадров: метка не даёт потребителю применить игровые опкоды к login.
    let flags = if game_stream {
        PKT_DECRYPTED
    } else {
        PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM
    };
    if publish_decrypted_packet_flagged(Direction::In, packet, flags) {
        if game_stream {
            debug().record_recv_probe_plaintext();
            // Клиентская обёртка доказала, что стоит на живом пути, только если
            // кадр действительно ушёл: лишь тогда сокетный слой перестаёт
            // публиковать те же байты ещё зашифрованными. До первой удачной
            // публикации оба пути работают параллельно, поэтому сбой обёртки не
            // оставляет IN без данных вовсе.
            RECV_PLAINTEXT_ACTIVE.store(1, Ordering::SeqCst);
        } else {
            // Первый Login-кадр входа: этим измеряется зазор «хук → начало
            // входа» (`S2-ER-03`). Авторизационный приём уже даёт кадры с
            // `PKT_AUTH_STREAM`, поэтому стадия `Login` появляется до действий
            // пользователя.
            note_first_login_in(now_ms());
        }
    }
}

/// Наблюдатель вызова обработчика приёма: счётчики и первый снимок состояния
/// крипты с шифртекстом.
///
/// Исполняется в потоке приёма до крипты, поэтому читает только память
/// клиента, которую предварительно проверил на читаемость, и не блокируется
/// (`INV-GL-11`).
#[cfg(target_arch = "x86")]
extern "C" fn observe_recv_path(path: u32, this: usize, buf: usize, len: i32) {
    if this == 0 {
        return;
    }
    let flag_addr = this.wrapping_add(CRYPTO_ENABLED_OFFSET as usize);
    let flag = read_u32_checked(flag_addr).map_or(-1, i64::from);
    let vtable = read_u32_checked(this).map_or(0, |value| value as usize);

    debug().record_recv_probe(u64::from(path), this, vtable, flag, i64::from(len));

    // Снимок берётся только на объекте с включённой криптой: без неё в буфере
    // лежит открытый текст, и как «пара к состоянию» он бесполезен.
    if flag <= 0 {
        return;
    }
    let (state_offset, state_len) = if path == RECV_PROBE_AUTH as u32 {
        (AUTH_CRYPT_STATE_OFFSET, RECV_PROBE_BLOWFISH_STATE_LEN)
    } else {
        (CLIENT_CRYPT_KEY_OFFSET, RECV_PROBE_KEY_LEN)
    };
    let Some(body) = capture_ciphertext_body(buf, len) else {
        return;
    };
    let state_addr = this.wrapping_add(state_offset as usize);
    let state = if range_is_readable(state_addr, state_len) {
        unsafe { std::slice::from_raw_parts(state_addr as *const u8, state_len) }.to_vec()
    } else {
        Vec::new()
    };
    debug().record_recv_probe_capture(RecvProbeCapture {
        path: u64::from(path),
        this,
        vtable,
        crypto_flag: flag,
        frame_len: i64::from(len),
        body,
        state,
        state_offset,
        vtable_slots: capture_vtable_slots(vtable),
        vtable_targets: capture_vtable_targets(vtable),
        crypto_window: capture_window(
            this.wrapping_add(CRYPTO_WINDOW_START as usize),
            CRYPTO_WINDOW_LEN,
        ),
        body_prologue: capture_body_prologue(path),
    });
}

/// Начало окна объекта вокруг флага крипты (`0x50BC - 0x1C`).
const CRYPTO_WINDOW_START: u32 = 0x50A0;
/// Длина окна вокруг флага крипты.
const CRYPTO_WINDOW_LEN: usize = 128;
/// Сколько байт живого тела `+0x74` снимать.
const BODY_PROLOGUE_LEN: usize = 24;

/// Снимает слоты `+0x70…+0x84` живой vtable: файл и память могут расходиться.
///
/// Возвращает всегда шесть элементов: нечитаемый слот даёт `0`, но **позиция
/// сохраняется**. Отбрасывать нечитаемые нельзя — тогда `+0x7C` сдвинулся бы на
/// место `+0x80`, и вердикт по решающему слоту стал бы ложным.
#[cfg(target_arch = "x86")]
fn capture_vtable_slots(vtable: usize) -> Vec<u32> {
    const SLOTS: [usize; 6] = [0x70, 0x74, 0x78, 0x7C, 0x80, 0x84];
    if vtable == 0 {
        return Vec::new();
    }
    SLOTS
        .iter()
        .map(|slot| read_u32_checked(vtable.wrapping_add(*slot)).unwrap_or(0))
        .collect()
}

/// Снимает окно памяти объекта (для распознавания флага/указателя крипты).
#[cfg(target_arch = "x86")]
fn capture_window(addr: usize, len: usize) -> Vec<u8> {
    if addr == 0 || !range_is_readable(addr, len) {
        return Vec::new();
    }
    unsafe { std::slice::from_raw_parts(addr as *const u8, len) }.to_vec()
}

/// Разрешает `E9 rel32` в каждом слоте живой vtable и возвращает адреса тел.
///
/// Слот, который не является `E9` или ведёт в нечитаемую память, даёт `0`:
/// это тоже результат (значит, слот указывает прямо в тело, а не на thunk).
#[cfg(target_arch = "x86")]
fn capture_vtable_targets(vtable: usize) -> Vec<u32> {
    let slots = capture_vtable_slots(vtable);
    slots
        .into_iter()
        .map(|slot| resolve_thunk_target(slot as usize).unwrap_or(0) as u32)
        .collect()
}

/// Печатает слоты `+0x70…+0x84` живой vtable и цель каждого `E9` в виде RVA.
///
/// Вызывается при установке зондов, до всякого трафика: расхождение памяти с
/// файлом объясняет молчание GameCrypt-хука без ожидания пакетов. Слот `+0x7C`
/// у клиентской таблицы обязан вести в `GAMECRYPT_DECRYPT_THUNK`; если он ведёт
/// прямо в тело или в чужой код, патч thunk'а никогда не сработает.
#[cfg(target_arch = "x86")]
fn log_vtable_slots(label: &str, base: u32, vtable: usize) {
    let slots = capture_vtable_slots(vtable);
    if slots.is_empty() {
        diag::log_line(&format!(
            "recv_probe {label}: vtable 0x{vtable:08x} unreadable — слоты не проверены"
        ));
        return;
    }
    let targets = capture_vtable_targets(vtable);
    let as_rva = |value: u32| {
        if value == 0 {
            "--------".to_owned()
        } else {
            format!("{:08x}", value.wrapping_sub(base))
        }
    };
    let slot_text = slots
        .iter()
        .map(|slot| as_rva(*slot))
        .collect::<Vec<_>>()
        .join(" ");
    let target_text = targets
        .iter()
        .map(|target| as_rva(*target))
        .collect::<Vec<_>>()
        .join(" ");
    diag::log_line(&format!(
        "recv_probe {label}: vtable rva={:08x} slots(+70,+74,+78,+7c,+80,+84)=[{slot_text}] targets=[{target_text}]",
        (vtable as u32).wrapping_sub(base)
    ));
    // Вердикт по решающему слоту `+0x7C`: он обязан указывать на thunk дешифра.
    //
    // Сравниваем **сырой слот**, а не разрешённую цель `E9`: GameCrypt-хук
    // ставится раньше зондов, поэтому у исправного thunk'а разрешённая цель —
    // уже наш детур, и проверка по цели давала бы ложную тревогу.
    let decrypt_slot = slots.get(3).copied().unwrap_or(0);
    let expected_thunk = base.wrapping_add(EngineRvas::GAMECRYPT_DECRYPT_THUNK);
    let expected_body = base.wrapping_add(EngineRvas::GAMECRYPT_DECRYPT_BODY);
    let verdict = if decrypt_slot == expected_thunk {
        "файловый thunk — хук на нём"
    } else if decrypt_slot == expected_body {
        "прямо в тело — перехватывается живой слот"
    } else if decrypt_slot == 0 {
        "слот нечитаем"
    } else {
        "чужой thunk — перехватывается живой слот"
    };
    diag::log_line(&format!(
        "recv_probe {label}: slot +0x7c -> rva={} (target rva={}) ; ждали thunk={:08x} body={:08x} ; вывод: {verdict}",
        as_rva(decrypt_slot),
        as_rva(targets.get(3).copied().unwrap_or(0)),
        EngineRvas::GAMECRYPT_DECRYPT_THUNK,
        EngineRvas::GAMECRYPT_DECRYPT_BODY
    ));
    // Байты по адресу слота `+0x7C`: если он ведёт не в thunk, именно они
    // опознают реальную функцию (пролог, `E9`, мусор) без второго прогона.
    if decrypt_slot != 0 {
        let bytes = capture_window(decrypt_slot as usize, BODY_PROLOGUE_LEN);
        diag::log_line(&format!(
            "recv_probe {label}: slot +0x7c bytes@rva={}: {}",
            as_rva(decrypt_slot),
            if bytes.is_empty() {
                "unreadable".to_owned()
            } else {
                bytes
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            }
        ));
    }
}

/// Читает `E9 rel32` по адресу и возвращает абсолютный адрес перехода.
#[cfg(target_arch = "x86")]
fn resolve_thunk_target(addr: usize) -> Option<usize> {
    if addr == 0 || !range_is_readable(addr, 5) {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(addr as *const u8, 5) };
    if bytes[0] != 0xE9 {
        return None;
    }
    let relative = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    Some((addr as i64 + 5 + i64::from(relative)) as usize)
}

/// Снимает первые байты живого тела обработчика `+0x74`.
///
/// Код обработчика читается из памяти, а не из файла: если клиент или патч
/// подменил его, именно эти байты объяснят расхождение с дизассемблером.
#[cfg(target_arch = "x86")]
fn capture_body_prologue(path: u32) -> Vec<u8> {
    let slot = if path == RECV_PROBE_AUTH as u32 {
        &RECV_PROBE_AUTH_BODY
    } else {
        &RECV_PROBE_CLIENT_BODY
    };
    let body = slot.load(Ordering::SeqCst);
    if body == 0 {
        return Vec::new();
    }
    capture_window(body, BODY_PROLOGUE_LEN)
}

/// Копирует шифртекст тела кадра (`buf+2`, `len-2`) для офлайн-разбора.
///
/// Ограничения те же, что у [`copy_plaintext`]: нечитаемый диапазон не даёт
/// снимка, но не мешает клиенту продолжить приём.
#[cfg(target_arch = "x86")]
fn capture_ciphertext_body(buf: usize, len: i32) -> Option<Vec<u8>> {
    if buf == 0 || len <= 2 {
        return None;
    }
    let body_addr = buf.checked_add(2)?;
    let body_len = (len as usize - 2).min(RECV_PROBE_CAPTURE_BODY);
    if !range_is_readable(body_addr, body_len) {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(body_addr as *const u8, body_len) }.to_vec())
}

/// Читает `u32` по адресу, если он читаем. `None` — адрес недоступен, что
/// для наблюдателя равнозначно «нет данных» и не должно ронять поток клиента.
#[cfg(target_arch = "x86")]
fn read_u32_checked(addr: usize) -> Option<u32> {
    if !range_is_readable(addr, 4) {
        return None;
    }
    Some(unsafe { std::ptr::read_unaligned(addr as *const u32) })
}

/// Детур GameCrypt-дешифра `Engine.dll`: `thiscall`
/// `(this, u8* buf, u8* key, int len)`.
///
/// Порядок важен: сначала **вызываем оригинал** (он расшифровывает `buf` на
/// месте и сдвигает счётчик в `key`), затем снимаем уже открытые байты и
/// публикуем `[u16 len+2][plaintext]`. Так эффективный ключ берётся из
/// состояния клиента, а не восстанавливается догадками. В горячем пути только
/// копия байтов и неблокирующий `try_push` (`INV-GL-11`).
#[cfg(target_arch = "x86")]
unsafe extern "thiscall" fn gamecrypt_decrypt_detour(
    this: *mut c_void,
    buf: *mut u8,
    key: *mut u8,
    len: i32,
) {
    debug().record_gamecrypt(true);
    debug().record_gamecrypt_state(true, key);
    let orig = GAMECRYPT_DECRYPT_ORIG.load(Ordering::SeqCst);
    // Без оригинала байты остаются шифртекстом: публиковать их как открытые
    // нельзя. Ноль возможен только при неудачной установке хука.
    if orig == 0 {
        return;
    }
    let call: unsafe extern "thiscall" fn(*mut c_void, *mut u8, *mut u8, i32) =
        unsafe { std::mem::transmute(orig) };
    unsafe { call(this, buf, key, len) };
    // При работающей обёртке `+0x74` открытый кадр публикует она: там есть
    // префикс длины и все байты пакета. GameCrypt видит только тело, поэтому
    // остаётся запасным путём на случай, когда обёртка не встала.
    //
    // Флаг поднимает сама обёртка — уже после возврата из этого тела. Поэтому
    // самый первый кадр после установки успевает уйти дважды (здесь и из
    // обёртки). Это осознанный обмен: счётчик глубины понадобился бы в TLS, а
    // ленивая инициализация TLS и возможная аллокация в потоке игры — худший
    // риск, чем один дублирующий кадр, видимый по совпадению байтов.
    if RECV_PLAINTEXT_ACTIVE.load(Ordering::SeqCst) == 0 {
        capture_gamecrypt_plaintext(Direction::In, buf, len);
    }
}

/// Детур GameCrypt-шифра: та же сигнатура.
///
/// Копируем **plaintext до вызова оригинала**, затем вызываем шифр (он
/// перезапишет `buf` и сдвинет счётчик). Публикуем снятую копию.
#[cfg(target_arch = "x86")]
unsafe extern "thiscall" fn gamecrypt_encrypt_detour(
    this: *mut c_void,
    buf: *mut u8,
    key: *mut u8,
    len: i32,
) {
    debug().record_gamecrypt(false);
    debug().record_gamecrypt_state(false, key);
    remember_socket_context(this as usize, false);
    let plaintext = copy_plaintext(buf, len);
    let orig = GAMECRYPT_ENCRYPT_ORIG.load(Ordering::SeqCst);
    if orig != 0 {
        let call: unsafe extern "thiscall" fn(*mut c_void, *mut u8, *mut u8, i32) =
            unsafe { std::mem::transmute(orig) };
        unsafe { call(this, buf, key, len) };
    }
    if let Some(plain_body) = plaintext {
        if in_synthetic_send() {
            // Кадр отправлен самим адаптером: drain опубликует его один раз
            // как `PKT_SYNTHETIC`. Второй такой же OUT здесь был бы дублем.
            // Мьют сокетного слоя поднимаем: открытый кадр есть, а
            // шифртекст того же кадра потребителю не нужен.
            SEND_PLAINTEXT_ACTIVE.store(1, Ordering::SeqCst);
        } else {
            publish_decrypted_body(Direction::Out, plain_body);
        }
    }
}

/// Читает текущий указатель кадра (EBP).
///
/// В детуре `auth_encrypt_detour` значение снимается первым действием, пока
/// пролог не переписал регистр. По нему [`safe_ebp_chain`] восстанавливает путь
/// вызова внутри `Engine.dll`/`l2.exe`.
#[cfg(target_arch = "x86")]
fn read_frame_pointer() -> usize {
    let value: usize;
    unsafe {
        core::arch::asm!(
            "mov {}, ebp",
            out(reg) value,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

/// Описывает адрес как `engine:<экспорт>`, `l2.exe+смещение` или `outside`.
///
/// Экспорт `Engine.dll` берётся из уже построенной таблицы имён. Для `l2.exe`
/// экспортов обычно нет, поэтому показывается смещение от базы модуля.
#[cfg(target_arch = "x86")]
fn describe_any_address(addr: usize) -> String {
    let engine_base = ENGINE_BASE.load(Ordering::SeqCst) as usize;
    if engine_base != 0 && addr >= engine_base && addr < engine_base + ENGINE_IMAGE_SIZE as usize {
        return format!("engine:{}", describe_rva((addr - engine_base) as u32));
    }
    let l2_base = L2_IMAGE_BASE.load(Ordering::SeqCst) as usize;
    let l2_size = L2_IMAGE_SIZE.load(Ordering::SeqCst) as usize;
    if l2_base != 0 && l2_size != 0 && addr >= l2_base && addr < l2_base.saturating_add(l2_size) {
        return format!("l2.exe+0x{:x}", addr - l2_base);
    }
    format!("outside(0x{addr:08x})")
}

/// Проверяет, что адрес принадлежит образу `Engine.dll` или `l2.exe`.
///
/// Дешёвая проверка по запомненным границам: скан стека перебирает сотни слов
/// и не должен уточнять регионы памяти на каждом.
#[cfg(target_arch = "x86")]
fn address_in_module(addr: usize) -> bool {
    let engine_base = ENGINE_BASE.load(Ordering::SeqCst) as usize;
    if engine_base != 0 && addr >= engine_base && addr < engine_base + ENGINE_IMAGE_SIZE as usize {
        return true;
    }
    let l2_base = L2_IMAGE_BASE.load(Ordering::SeqCst) as usize;
    let l2_size = L2_IMAGE_SIZE.load(Ordering::SeqCst) as usize;
    l2_base != 0 && l2_size != 0 && addr >= l2_base && addr < l2_base.saturating_add(l2_size)
}

/// Ищет начало функции перед адресом возврата: пролог `55 8B EC` / `55 89 E5`.
///
/// Нужен для `l2.exe`, где нет таблицы экспортов: кадр стека указывает внутрь
/// обработчика, а дамп кода полезен только с начала функции.
#[cfg(target_arch = "x86")]
fn find_prologue_start(addr: usize) -> Option<usize> {
    const WINDOW: usize = 0x300;
    let begin = addr.saturating_sub(WINDOW);
    let len = addr.checked_sub(begin)?;
    if len < 3 || !range_is_readable(begin, len) {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(begin as *const u8, len) };
    let mut found = None;
    for index in 0..len.saturating_sub(2) {
        let prologue = bytes[index] == 0x55
            && ((bytes[index + 1] == 0x8B && bytes[index + 2] == 0xEC)
                || (bytes[index + 1] == 0x89 && bytes[index + 2] == 0xE5));
        if prologue {
            found = Some(begin + index);
        }
    }
    found
}

/// Начало функции для кадра стека.
///
/// Для `Engine.dll` берётся ближайшее тело экспорта, если смещение правдоподобно;
/// иначе — пролог перед адресом. Для `l2.exe` экспортов нет, остаётся пролог.
#[cfg(target_arch = "x86")]
fn function_start_for_frame(frames_address: usize) -> usize {
    let engine_base = ENGINE_BASE.load(Ordering::SeqCst) as usize;
    if engine_base != 0
        && frames_address >= engine_base
        && frames_address < engine_base + ENGINE_IMAGE_SIZE as usize
    {
        let rva = (frames_address - engine_base) as u32;
        if let Some((_, offset)) = nearest_export_body(rva) {
            if offset <= 0x8000 {
                return frames_address - offset as usize;
            }
        }
    }
    find_prologue_start(frames_address).unwrap_or_else(|| frames_address.saturating_sub(0x20))
}

/// Собирает правдоподобные адреса возврата со стека.
///
/// Цепочка по `EBP` обрывается на функциях без frame pointer (`FPO`), поэтому
/// дополнительно просматриваются слова от `ESP` вверх: адрес возврата остаётся
/// на стеке, даже если регистр `EBP` не сохранён.
#[cfg(target_arch = "x86")]
fn stack_return_candidates(stack_pointer: usize) -> Vec<usize> {
    const STACK_BYTES: usize = 0x1000;
    const MAX_FRAMES: usize = 24;
    let mut frames = Vec::new();
    if stack_pointer == 0 {
        return frames;
    }
    let mut offset = 0_usize;
    while offset < STACK_BYTES {
        let address = stack_pointer.saturating_add(offset);
        if !range_is_readable(address, 4) {
            break;
        }
        let value = unsafe { *(address as *const u32) } as usize;
        if address_in_module(value) && range_is_executable(value as u32) && !frames.contains(&value)
        {
            frames.push(value);
            if frames.len() >= MAX_FRAMES {
                break;
            }
        }
        offset += 4;
    }
    frames
}

/// Читает текущий указатель стека (`ESP`).
///
/// Снимается первым действием детура, вместе с `EBP`: скан стека ищет адреса
/// возврата выше текущей вершины.
#[cfg(target_arch = "x86")]
fn read_stack_pointer() -> usize {
    let value: usize;
    unsafe {
        core::arch::asm!(
            "mov {}, esp",
            out(reg) value,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

/// Снимает цепочку вызова первых кадров входа и печатает её в журнал.
///
/// `RequestGGAuth (0x07)` и `AuthLogin (0x00)` идут из штатной функции входа.
/// Названия кадров показывают, какая функция `Engine.dll` / `l2.exe` их
/// инициировала, а дамп кода позволяет разобрать её без образа на диске.
#[cfg(target_arch = "x86")]
fn trace_login_frame(opcode: u8, frame_pointer: usize, stack_pointer: usize) {
    let flag = match opcode {
        0x07 => &LOGIN_TRACE_GGAUTH,
        0x00 => &LOGIN_TRACE_AUTHLOGIN,
        _ => return,
    };
    if flag.swap(true, Ordering::SeqCst) {
        return;
    }

    let ebp_frames = safe_ebp_chain(frame_pointer);
    let mut stack_frames = stack_return_candidates(stack_pointer);
    stack_frames.retain(|frame| !ebp_frames.contains(frame));

    let mut chain = String::new();
    for frame in ebp_frames.iter().take(LOGIN_TRACE_MAX_FRAMES) {
        if !chain.is_empty() {
            chain.push_str(" <- ");
        }
        chain.push_str(&format!("ebp:0x{frame:08x}[{}]", describe_any_address(*frame)));
    }
    for frame in stack_frames.iter().take(LOGIN_TRACE_MAX_FRAMES) {
        if !chain.is_empty() {
            chain.push_str(" <- ");
        }
        chain.push_str(&format!("esp:0x{frame:08x}[{}]", describe_any_address(*frame)));
    }
    diag::log_line(&format!(
        "login_trace: opcode=0x{opcode:02x} tid={} ebp=0x{frame_pointer:08x} \
         esp=0x{stack_pointer:08x} chain={chain}",
        current_tid()
    ));

    // Дамп кода с начала функции: по нему видно, как она готовит пакет и какие
    // поля объекта читает. Адрес возврата сам по себе даёт только хвост.
    let mut dumped: Vec<usize> = Vec::new();
    for frame in ebp_frames
        .iter()
        .chain(stack_frames.iter())
        .take(LOGIN_TRACE_MAX_FRAMES * 2)
    {
        if describe_any_address(*frame).starts_with("outside") {
            continue;
        }
        let start = function_start_for_frame(*frame);
        if start == 0 || dumped.contains(&start) {
            continue;
        }
        dumped.push(start);
        if dumped.len() > 8 {
            break;
        }
        log_hex_block(
            &format!(
                "login_trace:   code@0x{start:08x}[{}]",
                describe_any_address(start)
            ),
            start,
            LOGIN_TRACE_CODE_DUMP,
        );
    }
}

/// Детур шифра авторизационного сокета (`CAuthSocket+0x80`).
///
/// Сигнатура подтверждена статикой (`0x10403140`): `thiscall`
/// `(this, u8* buf, int* len)`, `ret 8`. В отличие от игрового шифра длина
/// приходит **указателем**: тело скругляет `*len` до 8, дописывает XOR-контроль
/// и увеличивает `*len` на 8. Поэтому копию plaintext снимаем до вызова
/// оригинала и ровно по исходной длине; `buf` содержит только payload, без
/// двухбайтового префикса — его добавляем сами.
///
/// Кадр помечается `PKT_DECRYPTED | PKT_AUTH_STREAM` и **не** трогает
/// [`SEND_PLAINTEXT_ACTIVE`]: это разные соединения, и глушить игровой OUT из-за
/// успешной авторизационной публикации нельзя.
#[cfg(target_arch = "x86")]
unsafe extern "thiscall" fn auth_encrypt_detour(
    this: *mut c_void,
    buf: *mut u8,
    len_ptr: *mut i32,
) {
    // Снимаем EBP и ESP первым действием: пролог компилятора мог ещё не
    // тронуть регистры, и тогда это кадры вызывающего кода `Engine.dll`/`l2.exe`.
    let caller_ebp = read_frame_pointer();
    let caller_esp = read_stack_pointer();
    remember_socket_context(this as usize, true);
    let plaintext = read_auth_plaintext(buf, len_ptr);
    if let Some(body) = &plaintext {
        if !in_synthetic_send() {
            if let Some(&opcode) = body.first() {
                trace_login_frame(opcode, caller_ebp, caller_esp);
            }
        }
    }
    let orig = AUTH_ENCRYPT_ORIG.load(Ordering::SeqCst);
    if orig != 0 {
        let call: unsafe extern "thiscall" fn(*mut c_void, *mut u8, *mut i32) =
            unsafe { std::mem::transmute(orig) };
        unsafe { call(this, buf, len_ptr) };
    }
    if let Some(plain_body) = plaintext {
        if in_synthetic_send() {
            // Кадр отправлен самим адаптером: drain опубликует его один раз как
            // `PKT_SYNTHETIC | PKT_AUTH_STREAM`. Второй такой же OUT здесь был
            // бы дублем.
        } else {
            publish_auth_plaintext(plain_body);
        }
    }
}

/// Снимает plaintext авторизационного кадра до шифрования.
///
/// Длина читается из `len_ptr`; сам указатель и буфер проверяются на
/// читаемость, потому что детур исполняется в потоке клиента и ошибка чтения
/// уронила бы игру.
#[cfg(target_arch = "x86")]
fn read_auth_plaintext(buf: *mut u8, len_ptr: *mut i32) -> Option<Vec<u8>> {
    if buf.is_null() || len_ptr.is_null() || !range_is_readable(len_ptr as usize, 4) {
        return None;
    }
    let len = unsafe { std::ptr::read_unaligned(len_ptr) };
    copy_plaintext(buf, len)
}

/// Публикует открытый OUT авторизационного соединения как `stream=Login`.
#[cfg(target_arch = "x86")]
fn publish_auth_plaintext(body: Vec<u8>) {
    let total = body.len() + 2;
    if total > u16::MAX as usize {
        debug().record_lost(Direction::Out);
        return;
    }
    let mut packet = Vec::with_capacity(total);
    packet.extend_from_slice(&(total as u16).to_le_bytes());
    packet.extend_from_slice(&body);
    let flags = PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM;
    if publish_decrypted_packet_flagged(Direction::Out, packet, flags) {
        note_first_login_out(now_ms());
    }
}

/// Копирует `len` байт тела в отдельный буфер (приёмный путь: после расшифровки).
///
/// Детур исполняется в потоке игры, поэтому перед копированием проверяем, что
/// весь диапазон реально читаем. `VirtualQuery` даёт точный ответ для любой
/// базы (включая `LARGEADDRESSAWARE`-адреса выше `0x8000_0000`), но требует
/// одного вызова на пакет — для низкого трафика L2 это приемлемо, а безопасность
/// важнее: обращение по нечитаемому адресу уронило бы клиент.
///
/// Отказ проверки означает только «не публиковать кадр»: шифрование и
/// расшифровка клиента выполняются независимо от неё (у шифра копия берётся
/// до вызова тела, у дешифра — после, и в обоих случаях тело вызывается
/// всегда).
#[cfg(target_arch = "x86")]
fn copy_plaintext(buf: *mut u8, len: i32) -> Option<Vec<u8>> {
    if buf.is_null() || len <= 0 {
        return None;
    }
    let len = len as usize;
    if len > packet::MAX_PACKET_LEN || !range_is_readable(buf as usize, len) {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(buf, len) }.to_vec())
}

/// Читаем ли диапазон `[addr, addr+len)` целиком: память зафиксирована
/// (`MEM_COMMIT`), это не guard-страница и защита допускает чтение.
///
/// Проверяются все регионы, которые покрывает диапазон: он может пересекать
/// границу выделений.
#[cfg(target_arch = "x86")]
fn range_is_readable(addr: usize, len: usize) -> bool {
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_GUARD: u32 = 0x100;
    let end = match addr.checked_add(len) {
        Some(value) => value,
        None => return false,
    };
    let mut cursor = addr;
    while cursor < end {
        let mut info: MemoryBasicInformation = unsafe { std::mem::zeroed() };
        let written = unsafe {
            VirtualQuery(
                cursor as *const c_void,
                &mut info,
                std::mem::size_of::<MemoryBasicInformation>(),
            )
        };
        if written == 0 {
            return false;
        }
        if info.state != MEM_COMMIT || info.protect & PAGE_GUARD != 0 {
            return false;
        }
        // Бит защиты читаемости: PAGE_READONLY и всё, что включает чтение или
        // исполнение (0x02, 0x04, 0x20, 0x40, 0x80). PAGE_NOACCESS исключён.
        let readable = info.protect & 0xFF & !PAGE_NOACCESS != 0;
        if !readable {
            return false;
        }
        let region_end = info
            .base_address
            .saturating_add(info.region_size.max(0x1000));
        if region_end <= cursor {
            return false;
        }
        cursor = region_end;
    }
    true
}

/// Верхняя граница региона, который можно читать сплошным куском от `addr`.
///
/// Возвращает `None`, если уже сам `addr` читать нельзя. Нужна там, где надо
/// прочитать заранее неизвестное число слов (стек): один `VirtualQuery` даёт
/// границу, дальше чтение ограничивается ею без запроса на каждое слово.
#[cfg(target_arch = "x86")]
fn readable_region_end(addr: usize) -> Option<usize> {
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_GUARD: u32 = 0x100;
    let mut info: MemoryBasicInformation = unsafe { std::mem::zeroed() };
    let written = unsafe {
        VirtualQuery(
            addr as *const c_void,
            &mut info,
            std::mem::size_of::<MemoryBasicInformation>(),
        )
    };
    if written == 0 || info.state != MEM_COMMIT || info.protect & PAGE_GUARD != 0 {
        return None;
    }
    if info.protect & 0xFF & !PAGE_NOACCESS == 0 {
        return None;
    }
    let region_end = info
        .base_address
        .saturating_add(info.region_size.max(0x1000));
    if region_end <= addr {
        return None;
    }
    Some(region_end)
}

/// Публикует тело требуемого направления, восстановив открытый `u16 length`.
#[cfg(target_arch = "x86")]
fn capture_gamecrypt_plaintext(direction: Direction, buf: *mut u8, len: i32) {
    if let Some(body) = copy_plaintext(buf, len) {
        publish_decrypted_body(direction, body);
    }
}

/// Собирает `[u16 total_len][body]` и публикует как расшифрованный пакет.
///
/// GameCrypt получает тело без префикса длины (он вынесен отдельно в коде
/// клиента), поэтому префикс восстанавливаем сами: `total_len = len(body) + 2`.
#[cfg(target_arch = "x86")]
fn publish_decrypted_body(direction: Direction, body: Vec<u8>) {
    let total = body.len() + 2;
    if total > u16::MAX as usize {
        debug().record_lost(direction);
        return;
    }
    let mut packet = Vec::with_capacity(total);
    packet.extend_from_slice(&(total as u16).to_le_bytes());
    packet.extend_from_slice(&body);
    if publish_decrypted_packet(direction, packet) && direction == Direction::Out {
        // Детур шифра доказал, что публикует открытый OUT: сокетный слой
        // перестаёт дублировать шифртекст.
        SEND_PLAINTEXT_ACTIVE.store(1, Ordering::SeqCst);
    }
}

/// Naked-детур `ws2_32!recv`.
///
/// Вход: `[esp]` — возврат в `Engine.dll`, `[esp+4]` — `socket`, `[esp+8]` —
/// `buf`, `[esp+12]` — `len`, `[esp+16]` — `flags`. Порядок: снять живую цепочку
/// и аргументы (до оригинала), вызвать оригинал, учесть результат и байты
/// (после). Возврат — `ret 16` (четыре аргумента stdcall; оригинал уже снял
/// свои, наши пере-выложенные снимаем сами).
///
/// Регистры не портятся: используются только `eax`/`ecx`/`edx` (scratch), а
/// Rust-обработчики сохраняют callee-saved регистры по своему ABI.
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe extern "system" fn iat_recv_detour() {
    core::arch::naked_asm!(
        "mov edx, esp",
        "push edx",
        "push {kind}",
        "call {pre}",
        "add esp, 8",
        // Пере-выкладываем аргументы recv(socket, buf, len, flags) для оригинала:
        // stdcall, справа налево, socket — последним.
        "mov eax, [esp + 16]",
        "push eax",
        "mov eax, [esp + 16]",
        "push eax",
        "mov eax, [esp + 16]",
        "push eax",
        "mov eax, [esp + 16]",
        "push eax",
        "call dword ptr [{tramps}]",
        "mov ecx, [esp + 8]",
        "mov edx, [esp + 4]",
        "push edx",
        "push ecx",
        "push eax",
        "call {post}",
        "add esp, 12",
        "ret 16",
        kind = const IAT_KIND_RECV,
        pre = sym iat_pre,
        post = sym iat_recv_post,
        tramps = sym IAT_TRAMPS,
    );
}

/// Naked-детур `ws2_32!select` (5 аргументов, `ret 20`).
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe extern "system" fn iat_select_detour() {
    core::arch::naked_asm!(
        "mov edx, esp",
        "push edx",
        "push {kind}",
        "call {pre}",
        "add esp, 8",
        "jmp dword ptr [{tramps} + 8]",
        kind = const IAT_KIND_SELECT,
        pre = sym iat_pre,
        tramps = sym IAT_TRAMPS,
    );
}

/// Naked-детур `ws2_32!WSAAsyncSelect` (4 аргумента, `ret 16`).
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe extern "system" fn iat_async_select_detour() {
    core::arch::naked_asm!(
        "mov edx, esp",
        "push edx",
        "push {kind}",
        "call {pre}",
        "add esp, 8",
        "jmp dword ptr [{tramps} + 12]",
        kind = const IAT_KIND_ASYNC_SELECT,
        pre = sym iat_pre,
        tramps = sym IAT_TRAMPS,
    );
}

/// Naked-детур `ws2_32!WSASend` — простой паттерн pushad/popad + jmp trampoline.
/// 7 аргументов, stdcall.
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe extern "system" fn iat_wsasend_simple_detour() {
    core::arch::naked_asm!(
        "pushfd",
        "pushad",
        "push esp",              // orig_esp для логирования
        "call {record}",
        // Возврат call уже снят `ret` вызываемого record. Над блоком pushad
        // остаётся только orig_esp — снимаем его одним `add esp, 4`.
        "add esp, 4",
        "popad",
        "popfd",
        "jmp dword ptr [{tramp}]",
        record = sym iat_wsasend_simple_record,
        tramp = sym IAT_WSASEND_TRAMP,
    );
}

/// Простой обработчик WSASend (Engine.dll): логирует hit и захватывает параметры для OUT пакета.
/// WSASend имеет больше аргументов, но buf/len находятся в первом WSABUF.
#[cfg(target_arch = "x86")]
unsafe extern "C" fn iat_wsasend_simple_record(orig_esp: *const u32) {
    if orig_esp.is_null() {
        return;
    }
    
    // orig_esp указывает на область pushad (32 байта).
    // После pushad стек вызова WSASend(stdcall):
    //   [orig_esp + 36] = return address (4 байта pushfd + 32 байта pushad)
    //   [orig_esp + 40] = s (socket)
    //   [orig_esp + 44] = lpBuffers
    //   [orig_esp + 48] = dwBufferCount
    //   ...
    // lpBuffers — это массив WSABUF, нужно прочитать первый элемент.
    // WSABUF: len (u32), buf (u8*)
    let socket = unsafe { *orig_esp.add(10) } as u32;           // +40 байт (s)
    let lp_buffers = unsafe { *orig_esp.add(11) } as *const u32;  // +44 байт (lpBuffers)
    let buf_count = unsafe { *orig_esp.add(12) } as u32;         // +48 байт (dwBufferCount)
    
    if lp_buffers.is_null() || buf_count == 0 {
        return;
    }
    
    // Читаем первый WSABUF: len (4 байта), buf (4 байта)
    let first_buf_len = unsafe { *lp_buffers } as u32;
    let first_buf_ptr = unsafe { *(lp_buffers.add(1)) } as *const u8;
    
    if !first_buf_ptr.is_null() && first_buf_len > 0 && first_buf_len <= 0xFFFF {
        diag::log_line(&format!(
            "iat_wsasend_simple: hit! buf=0x{:08x} len={} count={}",
            first_buf_ptr as usize, first_buf_len, buf_count
        ));
        
        // Валидация L2 пакета по объявленной длине
        if first_buf_len >= 2 {
            let declared_len =
                unsafe { u16::from_le_bytes([*first_buf_ptr, *first_buf_ptr.add(1)]) as u32 };
            if declared_len == first_buf_len && SEND_PLAINTEXT_ACTIVE.load(Ordering::SeqCst) == 0 {
                if let Some(ring) = RING_OUT.get() {
                    let tick = crate::hook::debug_logger::now_ms();
                    let packet = unsafe {
                        std::slice::from_raw_parts(first_buf_ptr, first_buf_len as usize)
                    }
                    .to_vec();
                    let _ = ring.try_push(ObservedPacket::new(
                        tick,
                        IAT_PKT_FLAGS | socket_stream_flags(socket),
                        packet,
                    ));
                    diag::log_line(&format!(
                        "iat_wsasend_simple: published OUT len={}",
                        first_buf_len
                    ));
                }
            } else {
                diag::log_line(&format!(
                    "iat_wsasend_simple: length mismatch declared={} actual={}",
                    declared_len, first_buf_len
                ));
            }
        }
    }
}

/// Trampoline для WSASend (Engine.dll) — хранит адрес оригинального WSASend.
static IAT_WSASEND_TRAMP: AtomicUsize = AtomicUsize::new(0);

/// Trampoline для send (Engine.dll) — хранит адрес оригинального send.
static IAT_SEND_TRAMP: AtomicUsize = AtomicUsize::new(0);

/// Trampoline для sendto (Engine.dll) — отдельный слот, поэтому отдельный
/// указатель на оригинал: `send` и `sendto` хукаются независимо.
static IAT_SENDTO_TRAMP: AtomicUsize = AtomicUsize::new(0);

/// Простой, безопасный детур для Engine.dll send — паттерн pushfd/pushad/call/popad/popfd/jmp.
/// send(int s, const char* buf, int len, int flags) — stdcall, 4 аргумента = 16 байт + return address.
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe extern "system" fn iat_send_simple_detour() {
    core::arch::naked_asm!(
        "pushfd",
        "pushad",
        "push esp",              // orig_esp для чтения аргументов
        "call {record}",
        // Возврат call уже снят `ret` вызываемого record. Над блоком pushad
        // остаётся только orig_esp — снимаем его одним `add esp, 4`.
        "add esp, 4",
        "popad",
        "popfd",
        "jmp dword ptr [{tramp}]",
        record = sym iat_send_simple_record,
        tramp = sym IAT_SEND_TRAMP,
    );
}

/// Детур `ws2_32!sendto` — отдельный трамплин, общий обработчик с `send`.
///
/// `Engine.dll` импортирует и `send`, и `sendto` (`07` §5.2). На прогоне
/// `0.1.159` слой `recv` вызывался, а `send` — нет: исходящий трафик клиента
/// идёт через `sendto` (модель UE2 `FSocket::SendTo`). Раскладка первых
/// аргументов у `sendto` та же, что у `send` (`s`, `buf`, `len`), поэтому
/// обработчик общий.
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe extern "system" fn iat_sendto_simple_detour() {
    core::arch::naked_asm!(
        "pushfd",
        "pushad",
        "push esp",
        "call {record}",
        // Возврат call уже снят `ret` вызываемого record. Над блоком pushad
        // остаётся только orig_esp — снимаем его одним `add esp, 4`.
        "add esp, 4",
        "popad",
        "popfd",
        "jmp dword ptr [{tramp}]",
        record = sym iat_send_simple_record,
        tramp = sym IAT_SENDTO_TRAMP,
    );
}

/// Общий обработчик исходящих `ws2_32!send`/`ws2_32!sendto`: снимает байты
/// отправки в кольцо OUT.
///
/// Копию делаем сразу: буфер `sendto` принадлежит вызывающему и может быть
/// переиспользован после возврата, поэтому откладывать чтение на фоновый поток
/// нельзя. В файл не пишем (`INV-GL-11`).
///
/// Раскладка `pushad`-блока: `orig_esp` указывает на начало сохранённых
/// регистров; адрес возврата вызывающему — на `orig_esp + 36` (4 байта
/// `pushfd` + 32 байта `pushad`). Аргументы stdcall `send`/`sendto`:
/// `[orig_esp+40]=s`, `[+44]=buf`, `[+48]=len`.
#[cfg(target_arch = "x86")]
unsafe extern "C" fn iat_send_simple_record(orig_esp: *const u32) {
    if orig_esp.is_null() {
        return;
    }

    let socket = unsafe { *orig_esp.add(10) } as u32;           // +40 байт (s)
    let buf_ptr = unsafe { *orig_esp.add(11) } as *const u8;   // +44 байт (buf)
    let len = unsafe { *orig_esp.add(12) } as u32;             // +48 байт (len)

    if buf_ptr.is_null() || len == 0 || len > 0xFFFF {
        return;
    }

    debug().record_iat_send(len as i32);

    let chunk = unsafe { std::slice::from_raw_parts(buf_ptr, len as usize) };
    publish_socket_chunk(Direction::Out, chunk, socket);
}

/// Trampoline и счётчики проб соединения `ws2_32`.
///
/// `connect`/`WSAConnect` открывают авторизационное соединение при входе, а
/// `getaddrinfo` показывает, по какому имени клиент его ищет. Пробы нужны один
/// раз: по аргументам видно адрес и порт auth-сервера, а по цепочке — обработчик
/// экрана входа (`l2.exe`), который следующий релиз вызовет автоматически.
static IAT_CONNECT_TRAMP: AtomicUsize = AtomicUsize::new(0);
static IAT_WSA_CONNECT_TRAMP: AtomicUsize = AtomicUsize::new(0);
static IAT_GETADDRINFO_TRAMP: AtomicUsize = AtomicUsize::new(0);
static IAT_GETHOSTBYNAME_TRAMP: AtomicUsize = AtomicUsize::new(0);
static IAT_WSA_ASYNC_HOST_TRAMP: AtomicUsize = AtomicUsize::new(0);
static CONNECT_PROBE_HITS: AtomicU32 = AtomicU32::new(0);
static GETADDRINFO_PROBE_HITS: AtomicU32 = AtomicU32::new(0);
const CONNECT_PROBE_LOG_HITS: u32 = 16;

/// Детур пробы: `pushfd` + `pushad`, снимок и переход в оригинал.
///
/// Один макрос на все пробы соединения: различаются только обработчик и
/// трамплин, а раскладка аргументов stdcall у них общая.
#[cfg(target_arch = "x86")]
macro_rules! probe_detour {
    ($name:ident, $record:ident, $tramp:ident) => {
        #[cfg(target_arch = "x86")]
        #[unsafe(naked)]
        #[allow(unsafe_op_in_unsafe_fn)]
        unsafe extern "system" fn $name() {
            core::arch::naked_asm!(
                "pushfd",
                "pushad",
                "push esp",
                "call {record}",
                "add esp, 4",
                "popad",
                "popfd",
                "jmp dword ptr [{tramp}]",
                record = sym $record,
                tramp = sym $tramp,
            );
        }
    };
}

#[cfg(target_arch = "x86")]
probe_detour!(
    iat_connect_simple_detour,
    iat_connect_simple_record,
    IAT_CONNECT_TRAMP
);

#[cfg(target_arch = "x86")]
probe_detour!(
    iat_wsa_connect_simple_detour,
    iat_wsa_connect_simple_record,
    IAT_WSA_CONNECT_TRAMP
);

#[cfg(target_arch = "x86")]
probe_detour!(
    iat_getaddrinfo_simple_detour,
    iat_getaddrinfo_simple_record,
    IAT_GETADDRINFO_TRAMP
);

#[cfg(target_arch = "x86")]
probe_detour!(
    iat_gethostbyname_simple_detour,
    iat_gethostbyname_simple_record,
    IAT_GETHOSTBYNAME_TRAMP
);

#[cfg(target_arch = "x86")]
probe_detour!(
    iat_wsa_async_host_detour,
    iat_wsa_async_host_record,
    IAT_WSA_ASYNC_HOST_TRAMP
);

/// Общая часть снимка `connect`/`WSAConnect`: аргументы и цепочка.
///
/// Раскладка та же, что у `send`: `pushfd` + `pushad` дают 36 байт до адреса
/// возврата, дальше `socket`, `sockaddr*`, `namelen`. У `WSAConnect` за ними
/// идут ещё четыре аргумента, которые пробе не нужны. Цепочка снимается по
/// сохранённому `EBP` (слово `+8` в блоке `pushad`).
#[cfg(target_arch = "x86")]
unsafe fn record_connect_call(label: &str, orig_esp: *const u32) {
    let hit = CONNECT_PROBE_HITS.fetch_add(1, Ordering::SeqCst) + 1;
    if hit > CONNECT_PROBE_LOG_HITS {
        if hit == CONNECT_PROBE_LOG_HITS + 1 {
            diag::log_line("connect_probe: дальнейшие вызовы не логируются");
        }
        return;
    }

    let return_address = unsafe { *orig_esp.add(9) } as usize;
    let socket = unsafe { *orig_esp.add(10) } as u32;
    let sockaddr = unsafe { *orig_esp.add(11) } as usize;
    let namelen = unsafe { *orig_esp.add(12) } as i32;
    let saved_ebp = unsafe { *orig_esp.add(2) } as usize;

    let mut endpoint = format!("namelen={namelen}");
    if namelen >= 8 && range_is_readable(sockaddr, 8) {
        let family = unsafe { *(sockaddr as *const u16) };
        let port = unsafe { u16::from_be(*((sockaddr + 2) as *const u16)) };
        let octets = unsafe { std::slice::from_raw_parts((sockaddr + 4) as *const u8, 4) };
        endpoint = format!(
            "family={family} ip={}.{}.{}.{} port={port}",
            octets[0], octets[1], octets[2], octets[3]
        );
    }

    log_connect_chain(label, hit, socket, &endpoint, return_address, saved_ebp);
}

/// Печатает снимок соединения: аргументы, цепочку и код вызывающего.
#[cfg(target_arch = "x86")]
fn log_connect_chain(
    label: &str,
    hit: u32,
    socket: u32,
    endpoint: &str,
    return_address: usize,
    saved_ebp: usize,
) {
    let mut frames = safe_ebp_chain(saved_ebp);
    frames.retain(|frame| *frame != return_address);
    let stack_frames = stack_return_candidates(read_stack_pointer());
    let extra: Vec<usize> = stack_frames
        .into_iter()
        .filter(|frame| !frames.contains(frame))
        .collect();
    frames.extend(extra);
    let mut chain = String::new();
    for frame in frames.iter().take(12) {
        if !chain.is_empty() {
            chain.push_str(" <- ");
        }
        chain.push_str(&format!("0x{frame:08x}[{}]", describe_any_address(*frame)));
    }
    diag::log_line(&format!(
        "connect_probe: probe={label} hit={hit} tid={} s=0x{socket:08x} {endpoint} \
         ret=0x{return_address:08x}[{}] chain={chain}",
        current_tid(),
        describe_any_address(return_address)
    ));

    // Код вызывающего обработчика — исходные данные для автоматического
    // открытия соединения без щелчка.
    if hit <= 4 {
        let start = function_start_for_frame(return_address);
        log_hex_block(
            &format!(
                "connect_probe:   code@0x{start:08x}[{}]",
                describe_any_address(start)
            ),
            start,
            LOGIN_TRACE_CODE_DUMP,
        );
    }
}

/// Обработчик `ws2_32!connect(socket, sockaddr_in*, namelen)`.
#[cfg(target_arch = "x86")]
unsafe extern "C" fn iat_connect_simple_record(orig_esp: *const u32) {
    if orig_esp.is_null() {
        return;
    }
    unsafe { record_connect_call("connect", orig_esp) };
}

/// Обработчик `ws2_32!WSAConnect`: первые три аргумента те же, что у `connect`.
#[cfg(target_arch = "x86")]
unsafe extern "C" fn iat_wsa_connect_simple_record(orig_esp: *const u32) {
    if orig_esp.is_null() {
        return;
    }
    unsafe { record_connect_call("WSAConnect", orig_esp) };
}

/// Обработчик `ws2_32!getaddrinfo`: печатает искомое имя узла.
///
/// Клиент может открывать соединение по имени, и тогда `connect` покажет только
/// разрешённый адрес. Строка `node` показывает, какое имя клиент запрашивает.
#[cfg(target_arch = "x86")]
unsafe extern "C" fn iat_getaddrinfo_simple_record(orig_esp: *const u32) {
    if orig_esp.is_null() {
        return;
    }
    unsafe { record_name_lookup("getaddrinfo", orig_esp, 10, 11) };
}

/// Обработчик `ws2_32!gethostbyname` — старый способ разрешения имени.
#[cfg(target_arch = "x86")]
unsafe extern "C" fn iat_gethostbyname_simple_record(orig_esp: *const u32) {
    if orig_esp.is_null() {
        return;
    }
    unsafe { record_name_lookup("gethostbyname", orig_esp, 10, 0) };
}

/// Обработчик `ws2_32!WSAAsyncGetHostByName`: имя — третий аргумент.
///
/// Классический клиент Lineage2 разрешает адрес логин-сервера асинхронно, без
/// `getaddrinfo`, поэтому эта проба нужна наравне с остальными.
#[cfg(target_arch = "x86")]
unsafe extern "C" fn iat_wsa_async_host_record(orig_esp: *const u32) {
    if orig_esp.is_null() {
        return;
    }
    unsafe { record_name_lookup("WSAAsyncGetHostByName", orig_esp, 12, 0) };
}

/// Печатает имя узла (и службу) из аргументов разрешения имени.
///
/// Индексы — слова стека от начала блока `pushad`: адрес возврата лежит в
/// слове `+9`, аргументы начинаются с `+10`. `service_index == 0` — у вызова
/// нет второго имени.
#[cfg(target_arch = "x86")]
unsafe fn record_name_lookup(
    label: &str,
    orig_esp: *const u32,
    name_index: usize,
    service_index: usize,
) {
    let hit = GETADDRINFO_PROBE_HITS.fetch_add(1, Ordering::SeqCst) + 1;
    if hit > CONNECT_PROBE_LOG_HITS {
        if hit == CONNECT_PROBE_LOG_HITS + 1 {
            diag::log_line("connect_probe: дальнейшие разрешения имени не логируются");
        }
        return;
    }

    let return_address = unsafe { *orig_esp.add(9) } as usize;
    let name = unsafe { *orig_esp.add(name_index) } as usize;
    let service = if service_index == 0 {
        String::new()
    } else {
        let service_address = unsafe { *orig_esp.add(service_index) } as usize;
        format!(" service={}", c_string_at(service_address))
    };

    diag::log_line(&format!(
        "connect_probe: probe={label} hit={hit} tid={} ret=0x{return_address:08x}[{}] \
         node={}{service}",
        current_tid(),
        describe_any_address(return_address),
        c_string_at(name)
    ));

    if hit <= 4 {
        let start = function_start_for_frame(return_address);
        log_hex_block(
            &format!(
                "connect_probe:   code@0x{start:08x}[{}]",
                describe_any_address(start)
            ),
            start,
            LOGIN_TRACE_CODE_DUMP,
        );
    }
}

/// Читает ANSI-строку по указателю (для имён узлов и служб).
#[cfg(target_arch = "x86")]
fn c_string_at(address: usize) -> String {
    const MAX_BYTES: usize = 128;
    if address == 0 || !range_is_readable(address, 1) {
        return "-".to_string();
    }
    let mut text = String::new();
    for index in 0..MAX_BYTES {
        if !range_is_readable(address + index, 1) {
            break;
        }
        let byte = unsafe { *((address + index) as *const u8) };
        if byte == 0 {
            break;
        }
        text.push(byte as char);
    }
    if text.is_empty() {
        "-".to_string()
    } else {
        text
    }
}

/// Простой, безопасный детур для l2.exe WSASend — тот же паттерн, что для send/WSASend.
/// Сохраняет регистры, логирует hit, прыгает в оригинал через трамплин.
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe extern "system" fn l2_wsasend_simple_detour() {
    core::arch::naked_asm!(
        "pushfd",
        "pushad",
        "push esp",              // orig_esp для логирования
        "call {record}",
        // Возврат call уже снят `ret` вызываемого record. Над блоком pushad
        // остаётся только orig_esp — снимаем его одним `add esp, 4`.
        "add esp, 4",
        "popad",
        "popfd",
        "jmp dword ptr [{tramp}]",
        record = sym l2_wsasend_simple_record,
        tramp = sym L2_WSASEND_TRAMP,
    );
}

/// Простой обработчик l2.exe WSASend: логирует hit и захватывает параметры для OUT пакета.
/// WSASend имеет больше аргументов, но buf/len находятся в первом WSABUF.
#[cfg(target_arch = "x86")]
unsafe extern "C" fn l2_wsasend_simple_record(orig_esp: *const u32) {
    if orig_esp.is_null() {
        return;
    }
    
    // orig_esp указывает на область pushad (32 байта).
    // После pushad стек вызова WSASend(stdcall):
    //   [orig_esp + 36] = return address (4 байта pushfd + 32 байта pushad)
    //   [orig_esp + 40] = s (socket)
    //   [orig_esp + 44] = lpBuffers
    //   [orig_esp + 48] = dwBufferCount
    //   ...
    // lpBuffers — это массив WSABUF, нужно прочитать первый элемент.
    // WSABUF: len (u32), buf (u8*)
    let socket = unsafe { *orig_esp.add(10) } as u32;           // +40 байт (s)
    let lp_buffers = unsafe { *orig_esp.add(11) } as *const u32;  // +44 байт (lpBuffers)
    let buf_count = unsafe { *orig_esp.add(12) } as u32;         // +48 байт (dwBufferCount)
    
    if lp_buffers.is_null() || buf_count == 0 {
        return;
    }
    
    // Читаем первый WSABUF: len (4 байта), buf (4 байта)
    let first_buf_len = unsafe { *lp_buffers } as u32;
    let first_buf_ptr = unsafe { *(lp_buffers.add(1)) } as *const u8;
    
    if !first_buf_ptr.is_null() && first_buf_len > 0 && first_buf_len <= 0xFFFF {
        diag::log_line(&format!(
            "l2_wsasend_simple: hit! buf=0x{:08x} len={} count={}",
            first_buf_ptr as usize, first_buf_len, buf_count
        ));
        
        // Валидация L2 пакета по объявленной длине
        if first_buf_len >= 2 {
            let declared_len =
                unsafe { u16::from_le_bytes([*first_buf_ptr, *first_buf_ptr.add(1)]) as u32 };
            if declared_len == first_buf_len && SEND_PLAINTEXT_ACTIVE.load(Ordering::SeqCst) == 0 {
                if let Some(ring) = RING_OUT.get() {
                    let tick = crate::hook::debug_logger::now_ms();
                    let packet = unsafe {
                        std::slice::from_raw_parts(first_buf_ptr, first_buf_len as usize)
                    }
                    .to_vec();
                    let _ = ring.try_push(ObservedPacket::new(
                        tick,
                        IAT_PKT_FLAGS | socket_stream_flags(socket),
                        packet,
                    ));
                    diag::log_line(&format!(
                        "l2_wsasend_simple: published OUT len={}",
                        first_buf_len
                    ));
                }
            } else {
                diag::log_line(&format!(
                    "l2_wsasend_simple: length mismatch declared={} actual={}",
                    declared_len, first_buf_len
                ));
            }
        }
    }
}

/// Trampoline для l2.exe WSASend — хранит адрес оригинального WSASend.
static L2_WSASEND_TRAMP: AtomicUsize = AtomicUsize::new(0);

/// Trampoline для l2.exe send — хранит адрес оригинального send.
static L2_SEND_TRAMP: AtomicUsize = AtomicUsize::new(0);

/// Критические хуки, которые защита может восстанавливать — параметры для периодического переприменения.
static SEND_RAW_BUNCH_HOOK: OnceLock<(usize, usize)> = OnceLock::new(); // (target, detour)
static WSASend_BODY_PROBE_HOOK: OnceLock<(usize, usize)> = OnceLock::new(); // (target, detour)

/// Фоновый поток для периодической проверки и восстановления критических хуков.
static HOOK_GUARDIAN_THREAD: Mutex<Option<std::thread::JoinHandle<()>>> = Mutex::new(None);

/// Признак остановки стража: выставляется до снятия хуков, чтобы после
/// `uninstall` страж не поставил патч обратно.
static GUARDIAN_STOP: AtomicU32 = AtomicU32::new(0);

/// Сериализует проход стража со снятием хуков. Страж держит его только на
/// время проверок, но не во время сна, поэтому `shutdown` не ждёт 2 секунды.
static GUARDIAN_ITERATION: Mutex<()> = Mutex::new(());

/// Простой, безопасный детур для l2.exe send — паттерн pushfd/pushad/call/popad/popfd/jmp.
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
#[allow(unsafe_op_in_unsafe_fn)]
unsafe extern "system" fn l2_send_simple_detour() {
    core::arch::naked_asm!(
        "pushfd",
        "pushad",
        "push esp",              // orig_esp для логирования
        "call {record}",
        // Возврат call уже снят `ret` вызываемого record. Над блоком pushad
        // остаётся только orig_esp — снимаем его одним `add esp, 4`.
        "add esp, 4",
        "popad",
        "popfd",
        "jmp dword ptr [{tramp}]",
        record = sym l2_send_simple_record,
        tramp = sym L2_SEND_TRAMP,
    );
}

/// Простой обработчик l2.exe send: логирует hit и захватывает параметры для OUT пакета.
/// send(int s, const char* buf, int len, int flags) — stdcall, 4 аргумента = 16 байт + return address.
#[cfg(target_arch = "x86")]
unsafe extern "C" fn l2_send_simple_record(orig_esp: *const u32) {
    if orig_esp.is_null() {
        return;
    }
    
    // orig_esp указывает на область pushad (32 байта).
    // После pushad стек вызова send(stdcall):
    //   [orig_esp + 36] = return address (4 байта pushfd + 32 байта pushad)
    //   [orig_esp + 40] = s (socket)
    //   [orig_esp + 44] = buf (const char*)
    //   [orig_esp + 48] = len (int)
    //   [orig_esp + 52] = flags (int)
    let socket = unsafe { *orig_esp.add(10) } as u32;           // +40 байт (s)
    let buf_ptr = unsafe { *orig_esp.add(11) } as *const u8;   // +44 байт (buf)
    let len = unsafe { *orig_esp.add(12) } as u32;             // +48 байт (len)
    
    if buf_ptr.is_null() || len == 0 || len > 0xFFFF {
        return;
    }
    
    diag::log_line(&format!(
        "l2_send_simple: hit! buf=0x{:08x} len={}",
        buf_ptr as usize, len
    ));
    
    // Валидация L2 пакета по объявленной длине
    if len >= 2 {
        let declared_len = unsafe { u16::from_le_bytes([*buf_ptr, *buf_ptr.add(1)]) as u32 };
        if declared_len == len && SEND_PLAINTEXT_ACTIVE.load(Ordering::SeqCst) == 0 {
            if let Some(ring) = RING_OUT.get() {
                let tick = crate::hook::debug_logger::now_ms();
                let packet = unsafe { std::slice::from_raw_parts(buf_ptr, len as usize) }.to_vec();
                let _ = ring.try_push(ObservedPacket::new(
                    tick,
                    IAT_PKT_FLAGS | socket_stream_flags(socket),
                    packet,
                ));
                diag::log_line(&format!("l2_send_simple: published OUT len={}", len));
            }
        } else {
            diag::log_line(&format!(
                "l2_send_simple: length mismatch declared={} actual={}",
                declared_len, len
            ));
        }
    }
}

/// Адрес naked-детура сокетной функции по идентификатору `IAT_KIND_*`.
///
/// На `x86_64` нативные детуры не собираются (в проекте целевой платформы
/// `i686-pc-windows-gnu`), поэтому возвращается `0` — установка пропускается.
#[cfg(target_arch = "x86")]
fn iat_detour(kind: u32) -> usize {
    match kind {
        IAT_KIND_RECV => iat_recv_detour as *const () as usize,
        IAT_KIND_SEND => iat_send_simple_detour as *const () as usize,  // Simple trampoline (v0.1.153)
        IAT_KIND_SELECT => iat_select_detour as *const () as usize,
        IAT_KIND_ASYNC_SELECT => iat_async_select_detour as *const () as usize,
        IAT_KIND_WSASEND => iat_wsasend_simple_detour as *const () as usize,
        IAT_KIND_L2_WSASEND => l2_wsasend_simple_detour as *const () as usize,
        IAT_KIND_L2_SEND => l2_send_simple_detour as *const () as usize,
        _ => 0,
    }
}

/// На не-`x86` нативные сокетные детуры не собираются.
#[cfg(not(target_arch = "x86"))]
fn iat_detour(_kind: u32) -> usize {
    0
}

/// Чтение образа `Engine.dll` для RTTI-резолвера.
///
/// Использует [`read_bytes`], а не `ReadProcessMemory`: последний может
/// зависнуть на защищённых страницах (см. его документацию), а RTTI сканирует
/// весь образ.
struct RttiProcessImage {
    base: u32,
}

impl ImageMemory for RttiProcessImage {
    fn read(&self, rva: u32, out: &mut [u8]) -> bool {
        read_bytes(self.base.wrapping_add(rva), out)
    }
}

/// Разрешает vtable сетевых классов через RTTI (`S2-RS-03`).
///
/// RTTI — основной источник адреса. Если он не доказал классы, резерв
/// допустим только при совпавшем SHA-256 профиля: тогда константы заведомо
/// описывают этот образ. На неизвестной сборке без RTTI сокетные хуки не
/// ставятся — безопасный отказ (`S2-RS-05`, `S2-RS-08`).
fn resolve_socket_vtables(
    base: u32,
    profile_trusted: bool,
) -> Option<(SocketVtables, &'static str)> {
    let image = RttiProcessImage { base };
    let image_size = match image_size_from_headers(&image) {
        Some(size) => {
            diag::log_line(&format!(
                "rtti: SizeOfImage из PE-заголовков = 0x{size:x}"
            ));
            size
        }
        None => {
            diag::log_line(&format!(
                "rtti: PE-заголовки не прочитаны; граница поиска из профиля ENGINE_IMAGE_SIZE=0x{ENGINE_IMAGE_SIZE:x}"
            ));
            ENGINE_IMAGE_SIZE
        }
    };
    let report = resolve_socket_classes(&image, base, image_size);
    for line in report.lines() {
        diag::log_line(&line);
    }
    if let Some(vtables) = report.resolved_vtables() {
        // RVA профиля — эталон сверки, а не источник: несовпадение печатается,
        // но адрес берётся из RTTI.
        let profile = SocketVtables::PROFILE;
        if vtables == profile {
            diag::log_line("rtti: сверка с профилем: vtable совпали");
        } else {
            diag::log_line(&format!(
                "rtti: сверка с профилем: RTTI client=0x{:x} auth=0x{:x} dummy=0x{:x}; профиль client=0x{:x} auth=0x{:x} dummy=0x{:x} — использую RTTI",
                vtables.client,
                vtables.auth,
                vtables.dummy,
                profile.client,
                profile.auth,
                profile.dummy,
            ));
        }
        RESOLVED_CLIENT_VTABLE.store(vtables.client, Ordering::SeqCst);
        return Some((vtables, "rtti"));
    }
    if profile_trusted {
        diag::log_line(
            "rtti: RTTI не доказал классы; использую vtable профиля (SHA-256 совпал), источник=profile",
        );
        RESOLVED_CLIENT_VTABLE.store(SocketVtables::PROFILE.client, Ordering::SeqCst);
        return Some((SocketVtables::PROFILE, "profile"));
    }
    diag::log_line(
        "rtti: RTTI не доказал классы, профиль не подтверждён — сокетные хуки не ставятся (безопасный отказ)",
    );
    None
}

/// Ставит обёртки на обработчики приёма `+0x74`, публикующие открытые кадры.
///
/// Обработчик берётся из **живого** слота `+0x74` соответствующей vtable
/// (`CClientSocket`/`CDummySocket` — `0x10420E60`, `CAuthSocket` —
/// `0x10402F50`), а файловый thunk служит запасным путём. Тот же выбор, что и у
/// крипты: подменённая таблица делает файловый thunk неисполняемым, и хук на
/// нём не сработал бы.
///
/// Отказ не фатален: захват сокетного слоя продолжает работать и без обёртки.
#[cfg(not(target_arch = "x86"))]
fn install_recv_probes(_base: u32, _vtables: SocketVtables) -> Vec<ThunkHook> {
    Vec::new()
}

#[cfg(target_arch = "x86")]
fn install_recv_probes(base: u32, vtables: SocketVtables) -> Vec<ThunkHook> {
    let mut hooks = Vec::new();

    // Диагностика vtable до трафика: печатаем живое содержимое слотов `+0x70…`
    // у всех трёх известных сетевых таблиц. Если слот `+0x7C` в памяти ведёт не
    // в thunk GameCrypt, файл и память расходятся — и никакой хук на thunk не
    // сработает, сколько бы вызовов ни прошло. Секция `.code` с этими vtable
    // имеет права на запись, поэтому приватный сервер вправе заменить слот.
    for (label, rva) in [
        ("client", vtables.for_class(SocketClass::Client)),
        ("auth", vtables.for_class(SocketClass::Auth)),
        ("dummy", vtables.for_class(SocketClass::Dummy)),
    ] {
        log_vtable_slots(label, base, body_address(base, rva) as usize);
    }
    for (label, vtable_rva, thunk_rva, body_rva, body_slot, detour) in [
        (
            "client",
            vtables.for_class(SocketClass::Client),
            EngineRvas::RECV_CLIENT_THUNK,
            EngineRvas::RECV_CLIENT_BODY,
            &RECV_PROBE_CLIENT_BODY,
            recv_client_detour as *const () as usize,
        ),
        (
            "auth",
            vtables.for_class(SocketClass::Auth),
            EngineRvas::RECV_AUTH_THUNK,
            EngineRvas::RECV_AUTH_BODY,
            &RECV_PROBE_AUTH_BODY,
            recv_auth_detour as *const () as usize,
        ),
    ] {
        // Обработчик берётся из живого слота `+0x74`, а файловый thunk — запасной
        // путь. Так же, как у крипты: если клиент подменил таблицу, вызов идёт
        // не через файловый thunk, и хук на нём не сработал бы.
        let file_thunk = body_address(base, thunk_rva);
        let file_body = body_address(base, body_rva);
        let file_ok = matches!(read_thunk_target(file_thunk), Some(dest) if dest == file_body);
        let live = resolve_live_vtable_thunk(base, vtable_rva, 0x74);
        let (thunk, body) = match resolve_crypt_thunk_source(live, file_thunk, file_ok) {
            CryptThunkSource::Live { thunk, target } => {
                diag::log_line(&format!(
                    "recv_probe {label}: uses LIVE thunk 0x{thunk:08x} -> body 0x{target:08x} (file thunk 0x{file_thunk:08x} unused)"
                ));
                (thunk, target)
            }
            CryptThunkSource::File => (file_thunk, file_body),
            CryptThunkSource::Unavailable => {
                diag::log_line(&format!(
                    "recv_probe {label}: probe SKIPPED (neither live nor file thunk usable)"
                ));
                continue;
            }
        };

        // Адрес тела назначается до патча: детур может сработать сразу после
        // записи `jmp`, и он обязан уже знать, куда переадресовать вызов.
        body_slot.store(body as usize, Ordering::SeqCst);
        // Живой код обработчика: сравнение с дизассемблером файла показывает,
        // подменён ли обработчик патчем клиента или сервера.
        let prologue = capture_window(body as usize, BODY_PROLOGUE_LEN);
        diag::log_line(&format!(
            "recv_probe {label}: live body 0x{body:08x} prologue={}",
            if prologue.is_empty() {
                "unreadable".to_owned()
            } else {
                prologue
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            }
        ));
        // Подготовка аллоцирует память и пишет в лог — до заморозки потоков.
        let prepared = match unsafe { ThunkHook::prepare(thunk as usize, detour) } {
            Ok(prepared) => prepared,
            Err(err) => {
                body_slot.store(0, Ordering::SeqCst);
                diag::log_line(&format!(
                    "recv_probe {label}: install failed at 0x{thunk:08x}: {err:?}"
                ));
                continue;
            }
        };
        let (result, suspended) = {
            let freezer = ThreadFreezer::suspend_all();
            let suspended = freezer.suspended();
            // Под заморозкой — только фиксация пяти байт.
            let result = unsafe { ThunkHook::commit(prepared) };
            drop(freezer);
            (result, suspended)
        };
        match result {
            Ok(hook) => {
                if label == "client" {
                    RECV_CLIENT_HOOK_TARGET.store(hook.target() as usize, Ordering::SeqCst);
                    RECV_CLIENT_HOOK_DETOUR
                        .store(hook.effective_detour() as usize, Ordering::SeqCst);
                }
                diag::log_line(&format!(
                    "recv_probe {label}: installed thunk=0x{thunk:08x} body=0x{body:08x} ({suspended} threads suspended)"
                ));
                hooks.push(hook);
                // Флаг переключения здесь **не** ставится: обёртка может встать
                // на thunk, который живой цикл не вызывает, и тогда отключение
                // сокетного слоя оставило бы IN без данных вовсе. Переключение
                // происходит по факту первой успешной публикации обёртки
                // (`publish_recv_plaintext`), то есть только когда она доказала
                // работоспособность.
            }
            Err(err) => {
                body_slot.store(0, Ordering::SeqCst);
                diag::log_line(&format!(
                    "recv_probe {label}: install failed at 0x{thunk:08x}: {err:?}"
                ));
            }
        }
    }

    hooks
}

/// Проверяет, можно ли вообще переписать пять байт по адресу `addr`.
///
/// `VirtualProtect` возвращает страницу в исходную защиту, поэтому проверка
/// ничего не меняет. Нужна, чтобы не замораживать потоки ради патча, который
/// заведомо не встанет: у клиента слот крипты ведёт в посторонний модуль, чьи
/// страницы `VirtualProtect` не открывает (`ProtectFailed`). Попытка на
/// замороженных потоках — лишний риск дедлока на ровном месте.
fn patch_is_possible(addr: u32) -> bool {
    if addr == 0 {
        return false;
    }
    let mut old_protect = 0_u32;
    if unsafe {
        VirtualProtect(
            addr as *mut c_void,
            5,
            PAGE_EXECUTE_READWRITE,
            &mut old_protect,
        )
    } == 0
    {
        return false;
    }
    let mut restored = 0_u32;
    unsafe { VirtualProtect(addr as *mut c_void, 5, old_protect, &mut restored) };
    true
}

/// Ставит GameCrypt-хуки на пятибайтовые `jmp`-thunk'и дешифра и шифра.
///
/// Почему именно thunk, а не тело: у тел (`0x102070`/`0x100fd0`) нет пролога
/// MSVC, десятибайтовый [`InlineHook`] разорвал бы относительный переход. На
/// thunk'и (`E9 rel32`) указывают vtable-слоты `+0x7c`/`+0x78` всех трёх
/// сетевых vtable, поэтому их вызов виден и для приёма, и для отправки.
///
/// Адрес назначается в `GAMECRYPT_*_ORIG` **до** установки: детур может
/// сработать сразу после патча thunk, и он должен уже знать, куда переадресовать.
/// Возвращает установленные хуки (пустой список, если сигнатура не совпала —
/// это не фатально, захват сокетного слоя продолжает работать).
///
/// На не-x86 сборках GameCrypt не устанавливается: тела и thunk'и — 32-битный
/// код клиента, а детуры требуют `stdcall`-ABI i686.
/// Установленные хуки GameCrypt: thunk'и (код `E9` в `Engine.dll`) и подмены
/// ячеек vtable (указатели в чужой модуль, код которого патчить нельзя).
struct GamecryptHooks {
    /// `(направление, хук)`, где `true` — дешифр (IN). Направление хранится
    /// рядом: при отказе дешифра шифр остаётся единственным в массиве.
    thunks: Vec<(bool, ThunkHook)>,
    /// Подмена ячейки `CClientSocket+0x78` (шифр OUT) установлена.
    encrypt_slot: bool,
}

#[cfg(not(target_arch = "x86"))]
fn install_gamecrypt_hooks(_base: u32, _vtables: SocketVtables) -> GamecryptHooks {
    diag::log_line("gamecrypt: skipped (адаптер собран не под x86)");
    GamecryptHooks {
        thunks: Vec::new(),
        encrypt_slot: false,
    }
}

#[cfg(target_arch = "x86")]
fn install_gamecrypt_hooks(base: u32, vtables: SocketVtables) -> GamecryptHooks {
    let mut hooks = Vec::new();

    let decrypt_body = body_address(base, EngineRvas::GAMECRYPT_DECRYPT_BODY);
    let decrypt_thunk = body_address(base, EngineRvas::GAMECRYPT_DECRYPT_THUNK);
    let encrypt_body = body_address(base, EngineRvas::GAMECRYPT_ENCRYPT_BODY);
    let encrypt_thunk = body_address(base, EngineRvas::GAMECRYPT_ENCRYPT_THUNK);

    // Каждый файловый thunk обязан вести в ожидаемое тело: иначе сборка не та.
    let decrypt_file_ok = match read_thunk_target(decrypt_thunk) {
        Some(dest) if dest == decrypt_body => true,
        other => {
            diag::log_line(&format!(
                "gamecrypt: file decrypt thunk 0x{decrypt_thunk:08x} NOT -> 0x{decrypt_body:08x} (got {other:?})"
            ));
            false
        }
    };
    let encrypt_file_ok = match read_thunk_target(encrypt_thunk) {
        Some(dest) if dest == encrypt_body => true,
        other => {
            diag::log_line(&format!(
                "gamecrypt: file encrypt thunk 0x{encrypt_thunk:08x} NOT -> 0x{encrypt_body:08x} (got {other:?})"
            ));
            false
        }
    };

    // Решающий шаг: живая таблица может вести слот крипты **в другой модуль**
    // (прогон 0.1.183: `+0x7C` -> 0x0caba1e0, `+0x78` -> 0x0caba1c0). Тогда
    // файловый thunk никогда не исполняется, и хук на нём молчит, хотя клиент
    // исправно шифрует трафик. Поэтому перехватываем тот thunk, на который
    // реально указывает живой слот, а оригиналом считаем его же цель `E9`.
    let client_vtable = vtables.for_class(SocketClass::Client);
    let decrypt_live = resolve_live_vtable_thunk(base, client_vtable, 0x7C);
    let encrypt_live = resolve_live_vtable_thunk(base, client_vtable, 0x78);
    log_crypt_live_slot(
        "decrypt",
        base,
        client_vtable,
        0x7C,
        decrypt_thunk,
        decrypt_live,
    );
    log_crypt_live_slot(
        "encrypt",
        base,
        client_vtable,
        0x78,
        encrypt_thunk,
        encrypt_live,
    );

    let (decrypt_target, decrypt_orig) = match resolve_crypt_thunk_source(
        decrypt_live,
        decrypt_thunk,
        decrypt_file_ok,
    ) {
        CryptThunkSource::Live { thunk, target } => {
            diag::log_line(&format!(
                "gamecrypt: decrypt uses LIVE thunk 0x{thunk:08x} -> body 0x{target:08x} (file thunk 0x{decrypt_thunk:08x} unused)"
            ));
            (Some(thunk), target)
        }
        CryptThunkSource::File => {
            diag::log_line(&format!(
                "gamecrypt: decrypt uses file thunk 0x{decrypt_thunk:08x}"
            ));
            (Some(decrypt_thunk), decrypt_body)
        }
        CryptThunkSource::Unavailable => {
            diag::log_line("gamecrypt: decrypt hook SKIPPED (neither live nor file thunk usable)");
            (None, 0)
        }
    };
    let (encrypt_target, encrypt_orig) = match resolve_crypt_thunk_source(
        encrypt_live,
        encrypt_thunk,
        encrypt_file_ok,
    ) {
        CryptThunkSource::Live { thunk, target } => {
            diag::log_line(&format!(
                "gamecrypt: encrypt uses LIVE thunk 0x{thunk:08x} -> body 0x{target:08x} (file thunk 0x{encrypt_thunk:08x} unused)"
            ));
            (Some(thunk), target)
        }
        CryptThunkSource::File => {
            diag::log_line(&format!(
                "gamecrypt: encrypt uses file thunk 0x{encrypt_thunk:08x}"
            ));
            (Some(encrypt_thunk), encrypt_body)
        }
        CryptThunkSource::Unavailable => {
            diag::log_line("gamecrypt: encrypt hook SKIPPED (neither live nor file thunk usable)");
            (None, 0)
        }
    };

    if let Some(thunk) = decrypt_target {
        // Чужой модуль (слот ведёт вне `Engine.dll`) `VirtualProtect` не
        // открывает: патч заведомо даст `ProtectFailed`. Проверяем до
        // заморозки и не тратим на него проход потоков — IN-кадры всё равно
        // снимает обёртка `+0x74`.
        if !patch_is_possible(thunk) {
            diag::log_line(&format!(
                "gamecrypt: decrypt hook SKIPPED at 0x{thunk:08x}: страница не открывается на запись (чужой модуль), расшифровку берёт обёртка приёма"
            ));
        } else {
            GAMECRYPT_DECRYPT_ORIG.store(decrypt_orig as usize, Ordering::SeqCst);
            // Подготовка (чтение пролога, near stub, трамплин) аллоцирует
            // память и пишет в лог, поэтому идёт **до** заморозки потоков. Под
            // заморозкой остаётся только запись пяти байт.
            let prepared = unsafe {
                ThunkHook::prepare(
                    thunk as usize,
                    gamecrypt_decrypt_detour as *const () as usize,
                )
            };
            match prepared {
                Ok(prepared) => {
                    // Патч пяти байт неатомарен: поток игры, исполняющий thunk в
                    // этот момент, увидел бы смесь старого и нового перехода. На
                    // время записи замораживаем остальные потоки процесса (как и
                    // MinHook). Под заморозкой — только фиксация байт.
                    let (result, suspended) = {
                        let freezer = ThreadFreezer::suspend_all();
                        let suspended = freezer.suspended();
                        let result = unsafe { ThunkHook::commit(prepared) };
                        drop(freezer);
                        (result, suspended)
                    };
                    match result {
                        Ok(hook) => {
                            diag::log_line(&format!(
                                "gamecrypt: decrypt hook installed thunk=0x{thunk:08x} body=0x{decrypt_orig:08x} ({suspended} threads suspended)"
                            ));
                            hooks.push((true, hook));
                        }
                        Err(err) => {
                            GAMECRYPT_DECRYPT_ORIG.store(0, Ordering::SeqCst);
                            diag::log_line(&format!(
                                "gamecrypt: decrypt hook install failed at 0x{thunk:08x}: {err:?}"
                            ));
                        }
                    }
                }
                Err(err) => {
                    GAMECRYPT_DECRYPT_ORIG.store(0, Ordering::SeqCst);
                    diag::log_line(&format!(
                        "gamecrypt: decrypt hook install failed at 0x{thunk:08x}: {err:?}"
                    ));
                }
            }
        }
    }

    // Шифр OUT перехватывается **ячейкой** vtable `+0x78`, а не кодом thunk.
    // Живая ячейка меняется: до входа она указывает на файловый thunk
    // `Engine.dll`, после загрузки модуля крипты — в чужой модуль (`0.1.200`).
    // Патч файлового thunk в этом случае молчит, а подмена ячейки работает в
    // обоих состояниях: оригиналом становится её текущее значение, а страж
    // возвращает подмену, если клиент заменит указатель позже.
    let encrypt_slot = install_encrypt_slot_hook(base, client_vtable);
    if !encrypt_slot {
        // Ячейку переписать не удалось: остаётся файловый thunk, если его
        // страница открывается на запись и он ведёт в тело `Engine.dll`.
        if let Some(thunk) = encrypt_target {
            if patch_is_possible(thunk) {
                GAMECRYPT_ENCRYPT_ORIG.store(encrypt_orig as usize, Ordering::SeqCst);
                let prepared = unsafe {
                    ThunkHook::prepare(
                        thunk as usize,
                        gamecrypt_encrypt_detour as *const () as usize,
                    )
                };
                match prepared {
                    Ok(prepared) => {
                        let (result, suspended) = {
                            let freezer = ThreadFreezer::suspend_all();
                            let suspended = freezer.suspended();
                            let result = unsafe { ThunkHook::commit(prepared) };
                            drop(freezer);
                            (result, suspended)
                        };
                        match result {
                            Ok(hook) => {
                                diag::log_line(&format!(
                                    "gamecrypt: encrypt hook installed thunk=0x{thunk:08x} body=0x{encrypt_orig:08x} ({suspended} threads suspended)"
                                ));
                                hooks.push((false, hook));
                            }
                            Err(err) => {
                                GAMECRYPT_ENCRYPT_ORIG.store(0, Ordering::SeqCst);
                                diag::log_line(&format!(
                                    "gamecrypt: encrypt hook install failed at 0x{thunk:08x}: {err:?}"
                                ));
                            }
                        }
                    }
                    Err(err) => {
                        GAMECRYPT_ENCRYPT_ORIG.store(0, Ordering::SeqCst);
                        diag::log_line(&format!(
                            "gamecrypt: encrypt hook install failed at 0x{thunk:08x}: {err:?}"
                        ));
                    }
                }
            } else {
                diag::log_line(&format!(
                    "gamecrypt: encrypt hook SKIPPED at 0x{thunk:08x}: страница не открывается на запись, остаётся сокетный слой"
                ));
            }
        }
    }

    GamecryptHooks {
        thunks: hooks,
        encrypt_slot,
    }
}

/// Подменяет ячейку `CClientSocket+0x78` детуром шифра.
///
/// Ячейка vtable — данные в `.code` `Engine.dll`, поэтому она переписывается
/// независимо от того, где лежит код крипты: в файловом thunk `Engine.dll` или
/// в чужом модуле, который клиент подставляет позже. Оригиналом считается
/// **текущее значение ячейки**: именно его вызвал бы клиент. Оно хранится в
/// [`GAMECRYPT_ENCRYPT_ORIG`] и обновляется стражем при подмене ячейки.
#[cfg(target_arch = "x86")]
fn install_encrypt_slot_hook(base: u32, client_vtable: u32) -> bool {
    let slot_addr = body_address(base, client_vtable).wrapping_add(0x78);
    let detour = gamecrypt_encrypt_detour as *const () as u32;
    let original = match read_u32(slot_addr) {
        Ok(value) if value != 0 && value != detour => value,
        Ok(value) => {
            diag::log_line(&format!(
                "gamecrypt: encrypt slot +0x78 @0x{slot_addr:08x} unusable value 0x{value:08x}, slot hook skipped"
            ));
            return false;
        }
        Err(err) => {
            diag::log_line(&format!(
                "gamecrypt: encrypt slot +0x78 @0x{slot_addr:08x} unreadable (err={err}), slot hook skipped"
            ));
            return false;
        }
    };
    // Оригинал запоминается до записи: детур может сработать сразу после неё.
    GAMECRYPT_ENCRYPT_ORIG.store(original as usize, Ordering::SeqCst);
    if !write_u32(slot_addr, detour) {
        GAMECRYPT_ENCRYPT_ORIG.store(0, Ordering::SeqCst);
        diag::log_line(&format!(
            "gamecrypt: encrypt slot +0x78 @0x{slot_addr:08x} write failed, slot hook skipped"
        ));
        return false;
    }
    SEND_SLOT_HOOK_TARGET.store(slot_addr as usize, Ordering::SeqCst);
    SEND_SLOT_HOOK_DETOUR.store(detour as usize, Ordering::SeqCst);
    diag::log_line(&format!(
        "gamecrypt: encrypt slot hook installed slot=0x{slot_addr:08x} orig=0x{original:08x}"
    ));
    true
}

/// Указывает ли ячейка `CClientSocket+0x78` всё ещё на наш детур шифра.
///
/// Проверка нужна объявлению каналов (`packet_out`) и снимку диагностики: запись
/// в ячейку клиент может отменить сам, и тогда открытый OUT больше не идёт.
fn send_encrypt_slot_patched() -> bool {
    #[cfg(target_arch = "x86")]
    {
        let target = SEND_SLOT_HOOK_TARGET.load(Ordering::SeqCst) as u32;
        let detour = SEND_SLOT_HOOK_DETOUR.load(Ordering::SeqCst) as u32;
        target != 0
            && detour != 0
            && read_u32(target).is_ok_and(|value| value == detour)
    }
    #[cfg(not(target_arch = "x86"))]
    {
        false
    }
}

/// Возвращает ячейке `CClientSocket+0x78` исходный указатель шифра.
///
/// Вызывается при замороженных потоках. Если клиент уже подменил ячейку своим
/// модулем крипты, трогать её нельзя: запись устаревшего оригинала сломала бы
/// шифр. `false` означает, что наш детур не удалось откатить.
fn restore_encrypt_slot_cell() -> bool {
    let target = SEND_SLOT_HOOK_TARGET.swap(0, Ordering::SeqCst) as u32;
    let detour = SEND_SLOT_HOOK_DETOUR.swap(0, Ordering::SeqCst) as u32;
    if target == 0 || detour == 0 {
        return true;
    }
    match read_u32(target) {
        Ok(value) if value == detour => {
            let original = GAMECRYPT_ENCRYPT_ORIG.load(Ordering::SeqCst) as u32;
            original != 0 && write_u32(target, original)
        }
        // Ячейка уже не наша: клиент живёт со своей функцией шифра.
        Ok(_) => true,
        Err(_) => false,
    }
}

/// Подменяет ячейку `CAuthSocket+0x80` (шифр авторизационного соединения).
///
/// Ячейка лежит в записываемой секции `.code` `Engine.dll`, поэтому её можно
/// переписать, даже если тело шифра находится в другом модуле. Оригиналом
/// считается **текущее значение ячейки**: именно его вызвал бы клиент.
///
/// Отличается от [`install_encrypt_slot_hook`] тем, что хранится и снимается
/// отдельно от игровых слотов: auth-путь не выставляет
/// [`SEND_PLAINTEXT_ACTIVE`] и не должен глушить игровой OUT.
#[cfg(target_arch = "x86")]
fn install_auth_encrypt_slot_hook(base: u32, auth_vtable: u32) -> Option<SlotHook> {
    let slot_addr = body_address(base, auth_vtable).wrapping_add(0x80);
    let original = match read_u32(slot_addr) {
        Ok(value) if value != 0 => value,
        _ => {
            diag::log_line(&format!(
                "auth_encrypt: slot +0x80 @0x{slot_addr:08x} unreadable, hook skipped"
            ));
            return None;
        }
    };
    // Куда ведёт ячейка: тело в `Engine.dll` или thunk в чужой модуль. Это
    // только диагностика: детур всё равно переадресует вызов на живое значение.
    let expected_body = body_address(base, EngineRvas::AUTH_ENCRYPT_BODY);
    match read_thunk_target(original) {
        Some(target) => diag::log_line(&format!(
            "auth_encrypt: slot +0x80 @0x{slot_addr:08x} -> thunk 0x{original:08x} -> target 0x{target:08x}"
        )),
        None if original == expected_body => diag::log_line(&format!(
            "auth_encrypt: slot +0x80 @0x{slot_addr:08x} -> body 0x{original:08x} (совпал с файлом)"
        )),
        None => diag::log_line(&format!(
            "auth_encrypt: slot +0x80 @0x{slot_addr:08x} -> 0x{original:08x} (не файловое тело 0x{expected_body:08x}, не E9-thunk)"
        )),
    }
    AUTH_ENCRYPT_ORIG.store(original as usize, Ordering::SeqCst);
    let prepared = match unsafe {
        SlotHook::prepare(
            slot_addr as usize,
            auth_encrypt_detour as *const () as usize,
        )
    } {
        Ok(prepared) => prepared,
        Err(err) => {
            AUTH_ENCRYPT_ORIG.store(0, Ordering::SeqCst);
            diag::log_line(&format!(
                "auth_encrypt: slot hook prepare failed at 0x{slot_addr:08x}: {err:?}"
            ));
            return None;
        }
    };
    let (result, suspended) = {
        let freezer = ThreadFreezer::suspend_all();
        let suspended = freezer.suspended();
        let result = unsafe { SlotHook::commit(prepared) };
        drop(freezer);
        (result, suspended)
    };
    match result {
        Ok(hook) => {
            AUTH_SLOT_HOOK_TARGET.store(hook.target() as usize, Ordering::SeqCst);
            AUTH_SLOT_HOOK_DETOUR.store(hook.detour() as usize, Ordering::SeqCst);
            diag::log_line(&format!(
                "auth_encrypt: slot hook installed slot=0x{slot_addr:08x} orig=0x{original:08x} detour=0x{:08x} ({suspended} threads suspended)",
                hook.detour() as usize
            ));
            Some(hook)
        }
        Err(err) => {
            AUTH_ENCRYPT_ORIG.store(0, Ordering::SeqCst);
            diag::log_line(&format!(
                "auth_encrypt: slot hook install failed at 0x{slot_addr:08x}: {err:?}"
            ));
            None
        }
    }
}

/// Возвращает живой thunk слота vtable и его цель, если слот на него указывает.
///
/// Работает для любого слота: и для крипты (`+0x78`/`+0x7C`), и для обработчика
/// приёма (`+0x74`). Живой слот — единственный надёжный источник: при
/// подменённой таблице (`0.1.183`: слоты `CClientSocket` ведут в
/// `0x0caba1c0`/`0x0caba1e0`) файловый thunk вообще не исполняется, и хук на
/// нём ничего не перехватывает.
///
/// Требования к цели: это `E9 rel32` в исполняемой памяти. Цель может лежать
/// в любом модуле — детуру она безразлична, он лишь перенаправляет вызов.
#[cfg(target_arch = "x86")]
fn resolve_live_vtable_thunk(base: u32, vtable_rva: u32, slot_offset: u32) -> Option<(u32, u32)> {
    let slot_addr = body_address(base, vtable_rva).wrapping_add(slot_offset);
    let thunk = read_u32_checked(slot_addr as usize)?;
    if thunk == 0 {
        return None;
    }
    let target = read_thunk_target(thunk)?;
    Some((thunk, target))
}

/// Стоит ли по адресу `target` наш `jmp` на `detour`.
///
/// Общая проверка для стража: и для десятибайтового пролога, и для
/// пятибайтового thunk достаточно начала `E9 rel32`, потому что оба патча
/// начинаются одинаково.
fn patch_points_to(target: usize, detour: usize) -> bool {
    if target == 0 || detour == 0 {
        return false;
    }
    let mut bytes = [0_u8; 5];
    if !read_bytes(target as u32, &mut bytes) || bytes[0] != 0xE9 {
        return false;
    }
    let rel = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    let dest = (target as i64 + 5 + rel as i64) as usize;
    dest == detour
}

/// Читает цель пятибайтового `jmp rel32` по адресу thunk. `None`, если по
/// адресу не `E9` или память недоступна.
#[cfg(target_arch = "x86")]
fn read_thunk_target(addr: u32) -> Option<u32> {
    let mut bytes = [0_u8; 5];
    if !read_bytes(addr, &mut bytes) || bytes[0] != 0xE9 {
        return None;
    }
    let rel = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    Some((addr as i64 + 5 + rel as i64) as u32)
}

/// Печатает, куда ведёт живой слот крипты и где физически лежит цель.
///
/// Нужен, чтобы прогон сам отвечал на вопрос «почему хук молчит», не требуя
/// отладчика: адрес цели, регион памяти (защита, размер), признак «внутри
/// `Engine.dll` или в постороннем модуле» и первые байты пролога. В прогоне
/// `0.1.183` именно эти данные показали, что клиентская крипта живёт вне
/// `Engine.dll`: слот `+0x7C` вёл на `0x0caba1e0` с `E9`-переходом на
/// `0x0cf45de6`, а не на файловый thunk `0x3116`.
#[cfg(target_arch = "x86")]
fn log_crypt_live_slot(
    label: &str,
    base: u32,
    client_vtable: u32,
    slot_offset: u32,
    file_thunk: u32,
    live: Option<(u32, u32)>,
) {
    let slot_addr = body_address(base, client_vtable).wrapping_add(slot_offset);
    let Some((thunk, target)) = live else {
        diag::log_line(&format!(
            "gamecrypt: {label} live slot +0x{slot_offset:02x} @0x{slot_addr:08x} unreadable — взят файловый thunk 0x{file_thunk:08x}"
        ));
        return;
    };
    diag::log_line(&format!(
        "gamecrypt: {label} live slot +0x{slot_offset:02x} @0x{slot_addr:08x} -> thunk 0x{thunk:08x} -> target 0x{target:08x} ({})",
        if thunk == file_thunk { "файловый" } else { "ЧУЖОЙ модуль" }
    ));
    log_code_region(label, "target", base, target);
    let mut prologue = [0_u8; 16];
    if read_bytes(target, &mut prologue) {
        let hex = prologue
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        diag::log_line(&format!("gamecrypt: {label} target prologue={hex}"));
    } else {
        diag::log_line(&format!("gamecrypt: {label} target prologue unreadable"));
    }
}

/// Печатает регион памяти вокруг `addr`: база, размер, защита и признак
/// «внутри `Engine.dll`».
#[cfg(target_arch = "x86")]
fn log_code_region(label: &str, what: &str, base: u32, addr: u32) {
    let mut info: MemoryBasicInformation = unsafe { std::mem::zeroed() };
    let written = unsafe {
        VirtualQuery(
            addr as *const c_void,
            &mut info,
            std::mem::size_of::<MemoryBasicInformation>(),
        )
    };
    if written == 0 {
        diag::log_line(&format!(
            "gamecrypt: {label} {what} region 0x{addr:08x} — VirtualQuery failed"
        ));
        return;
    }
    let inside_engine = addr >= base && (addr as u64) < u64::from(base) + u64::from(ENGINE_IMAGE_SIZE);
    diag::log_line(&format!(
        "gamecrypt: {label} {what} region 0x{addr:08x} base=0x{:08x} size=0x{:x} protect=0x{:08x} state=0x{:x} ({})",
        info.base_address,
        info.region_size,
        info.protect,
        info.state,
        if inside_engine { "внутри Engine.dll" } else { "ВНЕ Engine.dll" }
    ));
}

/// Ставит пробу сокетного импорта: сначала в `Engine.dll`, затем в `l2.exe`.
///
/// Соединение при входе может открывать как сетевой слой движка, так и
/// обработчик экрана входа в основном модуле. Проба ставится в первый модуль,
/// где нашёлся слот импорта; при неудаче второго тоже сообщает в журнал.
fn install_value_import_probe(
    engine_base: u32,
    function: &str,
    detour: usize,
    tramp: &'static AtomicUsize,
    hooks: &mut Vec<IatHook>,
) {
    let mut installed = IatHook::install(engine_base, function, detour, tramp, false);
    let mut module = "engine";
    if installed.is_none() {
        let l2_base = l2_exe_base();
        if l2_base != 0 && l2_base != engine_base {
            installed = IatHook::install(l2_base, function, detour, tramp, false);
            module = "l2.exe";
        }
    }
    match installed {
        Some(hook) => {
            diag::log_line(&format!(
                "engine_hook: IAT probe {function} hooked module={module} \
                 slot=0x{:08x} orig=0x{:08x}",
                hook.slot_addr, hook.original
            ));
            hooks.push(hook);
        }
        None => diag::log_line(&format!(
            "engine_hook: IAT probe {function} slot not found — проба отключена"
        )),
    }
}

/// Ставит диагностические хуки на сокетные импорты `Engine.dll` и `l2.exe`.
///
/// Это независимая от тел линия наблюдения: если сокетный слой считает
/// вызовы, а тела `ReceivedRawPacket`/`SendRawBunch` молчат, значит адреса
/// тел не на живом пути. Ошибка отдельного слота не фатальна — остальные
/// продолжают работать, а в лог попадает причина.
///
/// IAT hooks: recv (Engine.dll), WSASend (Engine.dll), WSASend (l2.exe).
fn install_iat_hooks(engine_base: u32) -> Vec<IatHook> {
    let mut hooks = Vec::new();
    
    // Engine.dll imports
    // Enumerate Engine.dll ws2_32 imports for diagnostics
    let engine_image = ProcessImage { base: engine_base };
    let engine_ws2_imports: Vec<_> = import_slots(&engine_image)
        .into_iter()
        .filter(|slot| slot.module.eq_ignore_ascii_case("ws2_32.dll"))
        .collect();
    diag::log_line(&format!(
        "engine_hook: Engine.dll ws2_32.dll imports count = {}",
        engine_ws2_imports.len()
    ));
    for slot in &engine_ws2_imports {
        let fn_name = slot.function.as_deref().unwrap_or("ORDINAL");
        diag::log_line(&format!(
            "  Engine.dll IAT: ws2_32.dll!{} @ RVA 0x{:08x}",
            fn_name, slot.slot_rva
        ));
    }

    // recv — uses IAT_TRAMPS[0] (complex detour with pre/post)
    let detour = iat_detour(IAT_KIND_RECV);
    if detour != 0 {
        if let Some(orig_slot) = IAT_TRAMPS.get(IAT_KIND_RECV as usize) {
            if let Some(hook) = IatHook::install(engine_base, "recv", detour, orig_slot, true) {
                diag::log_line(&format!(
                    "engine_hook: IAT recv hooked slot=0x{:08x} orig=0x{:08x}",
                    hook.slot_addr, hook.original
                ));
                debug().note(&format!(
                    "IAT recv slot=0x{:08x} orig=0x{:08x}",
                    hook.slot_addr, hook.original
                ));
                hooks.push(hook);
            } else {
                diag::log_line("engine_hook: IAT recv slot not found — слой recv отключён");
            }
        }
    }

    // send — uses IAT_SEND_TRAMP (simple trampoline pattern, re-enabled v0.1.153)
    let detour = iat_detour(IAT_KIND_SEND);  // iat_send_simple_detour
    if detour != 0 {
        let image = ProcessImage { base: engine_base };
        let slot_rva = ws2_export_address("send")
            .and_then(|target| find_import_slot_by_value(&image, "ws2_32.dll", target))
            .or_else(|| find_import_slot(&image, "ws2_32.dll", "send"));
        if let Some(slot_rva) = slot_rva {
            let slot_addr = engine_base.wrapping_add(slot_rva);
            let original = read_u32(slot_addr).ok().map(|v| v as usize).unwrap_or(0);
            if original != 0 && original != detour {
                IAT_SEND_TRAMP.store(original, Ordering::SeqCst);
                let installed = write_u32(slot_addr, detour as u32)
                    && read_u32(slot_addr).map(|v| v as usize) == Ok(detour);
                if installed {
                    diag::log_line(&format!(
                        "engine_hook: IAT send hooked slot=0x{:08x} orig=0x{:08x}",
                        slot_addr, original
                    ));
                    debug().note(&format!(
                        "IAT send slot=0x{:08x} orig=0x{:08x}",
                        slot_addr, original
                    ));
                    hooks.push(IatHook {
                        slot_addr,
                        original,
                        detour,
                        inbound: false,
                    });
                } else {
                    diag::log_line("engine_hook: IAT send slot not found — слой send отключён");
                    IAT_SEND_TRAMP.store(0, Ordering::SeqCst);
                    write_u32(slot_addr, original as u32);
                }
            }
        } else {
            diag::log_line("engine_hook: IAT send slot not found — слой send отключён");
        }
    }

    // sendto — реальный исходящий путь этого клиента (см. детур `iat_sendto_simple_detour`).
    // Хукаем независимо от `send`: на прогоне 0.1.159 `send` не вызывался, а `recv`
    // (тот же дескриптор ws2_32) — да; значит отправка идёт через `sendto`.
    let detour = iat_sendto_simple_detour as *const () as usize;
    {
        let image = ProcessImage { base: engine_base };
        let slot_rva = ws2_export_address("sendto")
            .and_then(|target| find_import_slot_by_value(&image, "ws2_32.dll", target))
            .or_else(|| find_import_slot(&image, "ws2_32.dll", "sendto"));
        if let Some(slot_rva) = slot_rva {
            let slot_addr = engine_base.wrapping_add(slot_rva);
            let original = read_u32(slot_addr).ok().map(|v| v as usize).unwrap_or(0);
            if original != 0 && original != detour {
                IAT_SENDTO_TRAMP.store(original, Ordering::SeqCst);
                let installed = write_u32(slot_addr, detour as u32)
                    && read_u32(slot_addr).map(|v| v as usize) == Ok(detour);
                if installed {
                    diag::log_line(&format!(
                        "engine_hook: IAT sendto hooked slot=0x{:08x} orig=0x{:08x}",
                        slot_addr, original
                    ));
                    debug().note(&format!(
                        "IAT sendto slot=0x{:08x} orig=0x{:08x}",
                        slot_addr, original
                    ));
                    hooks.push(IatHook {
                        slot_addr,
                        original,
                        detour,
                        inbound: false,
                    });
                } else {
                    diag::log_line("engine_hook: IAT sendto slot not found — слой sendto отключён");
                    IAT_SENDTO_TRAMP.store(0, Ordering::SeqCst);
                    write_u32(slot_addr, original as u32);
                }
            }
        } else {
            diag::log_line("engine_hook: IAT sendto slot not found — слой sendto отключён");
        }
    }

    // connect / WSAConnect / getaddrinfo — путь открытия авторизационного
    // соединения при входе. Слот ищется по значению, как и остальные импорты:
    // у `Engine.dll` bound import без имён. Если слот не найден в `Engine.dll`,
    // проба ставится в `l2.exe`: соединение может открывать обработчик экрана
    // входа, а не сетевой слой движка.
    install_value_import_probe(
        engine_base,
        "connect",
        iat_connect_simple_detour as *const () as usize,
        &IAT_CONNECT_TRAMP,
        &mut hooks,
    );
    install_value_import_probe(
        engine_base,
        "WSAConnect",
        iat_wsa_connect_simple_detour as *const () as usize,
        &IAT_WSA_CONNECT_TRAMP,
        &mut hooks,
    );
    install_value_import_probe(
        engine_base,
        "getaddrinfo",
        iat_getaddrinfo_simple_detour as *const () as usize,
        &IAT_GETADDRINFO_TRAMP,
        &mut hooks,
    );
    install_value_import_probe(
        engine_base,
        "gethostbyname",
        iat_gethostbyname_simple_detour as *const () as usize,
        &IAT_GETHOSTBYNAME_TRAMP,
        &mut hooks,
    );
    install_value_import_probe(
        engine_base,
        "WSAAsyncGetHostByName",
        iat_wsa_async_host_detour as *const () as usize,
        &IAT_WSA_ASYNC_HOST_TRAMP,
        &mut hooks,
    );

    // WSASend — uses IAT_WSASEND_TRAMP (simple trampoline pattern)
    let detour = iat_detour(IAT_KIND_WSASEND);  // iat_wsasend_simple_detour
    if detour != 0 {
        let image = ProcessImage { base: engine_base };
        let slot_rva = ws2_export_address("WSASend")
            .and_then(|target| find_import_slot_by_value(&image, "ws2_32.dll", target))
            .or_else(|| find_import_slot(&image, "ws2_32.dll", "WSASend"));
        if let Some(slot_rva) = slot_rva {
            let slot_addr = engine_base.wrapping_add(slot_rva);
            let original = read_u32(slot_addr).ok().map(|v| v as usize).unwrap_or(0);
            if original != 0 && original != detour {
                IAT_WSASEND_TRAMP.store(original, Ordering::SeqCst);
                let installed = write_u32(slot_addr, detour as u32)
                    && read_u32(slot_addr).map(|v| v as usize) == Ok(detour);
                if installed {
                    diag::log_line(&format!(
                        "engine_hook: IAT WSASend hooked slot=0x{:08x} orig=0x{:08x}",
                        slot_addr, original
                    ));
                    debug().note(&format!(
                        "IAT WSASend slot=0x{:08x} orig=0x{:08x}",
                        slot_addr, original
                    ));
                    hooks.push(IatHook {
                        slot_addr,
                        original,
                        detour,
                        inbound: false,
                    });
                } else {
                    diag::log_line(
                        "engine_hook: IAT WSASend slot not found — слой WSASend отключён",
                    );
                    IAT_WSASEND_TRAMP.store(0, Ordering::SeqCst);
                    write_u32(slot_addr, original as u32);
                }
            }
        } else {
            diag::log_line("engine_hook: IAT WSASend slot not found — слой WSASend отключён");
        }
    }
    
    // l2.exe WSASend — критично для OUT пакетов
    diag::log_line("engine_hook: attempting l2.exe WSASend hook installation...");
    let l2_base = l2_exe_base();
    let l2_image = ProcessImage { base: l2_base };
    let wsasend_addr = ws2_export_address("WSASend");
    diag::log_line(&format!("engine_hook: ws2_export_address(WSASend) = {:?}", wsasend_addr));
    
    // Enumerate all ws2_32.dll imports in l2.exe for diagnostics
    let ws2_imports: Vec<_> = import_slots(&l2_image)
        .into_iter()
        .filter(|slot| slot.module.eq_ignore_ascii_case("ws2_32.dll"))
        .collect();
    diag::log_line(&format!("engine_hook: l2.exe ws2_32.dll imports count = {}", ws2_imports.len()));
    for slot in &ws2_imports {
        let fn_name = slot.function.as_deref().unwrap_or("ORDINAL");
        diag::log_line(&format!("  l2.exe IAT: ws2_32.dll!{} @ RVA 0x{:08x}", fn_name, slot.slot_rva));
    }
    
    let slot_rva = ws2_export_address("WSASend")
        .and_then(|target| find_import_slot_by_value(&l2_image, "ws2_32.dll", target))
        .or_else(|| find_import_slot(&l2_image, "ws2_32.dll", "WSASend"))
        .or_else(|| find_import_slot(&l2_image, "ws2_32.dll", "WSASend@20"))
        .or_else(|| find_import_slot(&l2_image, "ws2_32.dll", "WSASend@24"))
        .or_else(|| find_import_slot(&l2_image, "ws2_32.dll", "WSASend@28"))
        .or_else(|| find_import_slot(&l2_image, "ws2_32.dll", "WSASend@32"))
        .or_else(|| find_import_slot(&l2_image, "ws2_32.dll", "WSASend@36"))
        .or_else(|| find_import_slot(&l2_image, "ws2_32.dll", "WSASend@40"));
    diag::log_line(&format!("engine_hook: l2.exe WSASend slot_rva = {:?}", slot_rva));
    
    if let Some(slot_rva) = slot_rva {
        let slot_addr = l2_base.wrapping_add(slot_rva);
        let original = read_u32(slot_addr).ok().map(|v| v as usize).unwrap_or(0);
        if original != 0 {
            let detour = l2_wsasend_simple_detour as *const () as usize;
            let orig_slot = AtomicUsize::new(original);
            if let Some(hook) = IatHook::install(l2_base, "WSASend", detour, &orig_slot, false) {
                L2_WSASEND_TRAMP.store(original, Ordering::SeqCst);
                diag::log_line(&format!(
                    "engine_hook: l2.exe WSASend hooked slot=0x{:08x} orig=0x{:08x}",
                    slot_addr, original
                ));
                debug().note(&format!(
                    "IAT l2.exe WSASend slot=0x{:08x} orig=0x{:08x}",
                    slot_addr, original
                ));
                hooks.push(hook);
            } else {
                diag::log_line(&format!(
                    "engine_hook: IAT l2.exe WSASend slot not found — слой WSASend отключён"
                ));
                write_u32(slot_addr, original as u32);
            }
        }
    }
    
    // l2.exe send — альтернативный путь для OUT пакетов (BSD send)
    diag::log_line("engine_hook: attempting l2.exe send hook installation...");
    let send_addr = ws2_export_address("send");
    diag::log_line(&format!("engine_hook: ws2_export_address(send) = {:?}", send_addr));
    let slot_rva = ws2_export_address("send")
        .and_then(|target| find_import_slot_by_value(&l2_image, "ws2_32.dll", target))
        .or_else(|| find_import_slot(&l2_image, "ws2_32.dll", "send"))
        .or_else(|| find_import_slot(&l2_image, "ws2_32.dll", "send@12"));  // stdcall: SOCKET, const char*, int = 12 bytes
    diag::log_line(&format!("engine_hook: l2.exe send slot_rva = {:?}", slot_rva));
    
    if let Some(slot_rva) = slot_rva {
        let slot_addr = l2_base.wrapping_add(slot_rva);
        let original = read_u32(slot_addr).ok().map(|v| v as usize).unwrap_or(0);
        if original != 0 {
            let detour = l2_send_simple_detour as *const () as usize;
            let orig_slot = AtomicUsize::new(original);
            if let Some(hook) = IatHook::install(l2_base, "send", detour, &orig_slot, false) {
                L2_SEND_TRAMP.store(original, Ordering::SeqCst);
                diag::log_line(&format!(
                    "engine_hook: l2.exe send hooked slot=0x{:08x} orig=0x{:08x}",
                    slot_addr, original
                ));
                debug().note(&format!(
                    "IAT l2.exe send slot=0x{:08x} orig=0x{:08x}",
                    slot_addr, original
                ));
                hooks.push(hook);
            } else {
                diag::log_line(&format!(
                    "engine_hook: IAT l2.exe send slot not found — слой send отключён"
                ));
                write_u32(slot_addr, original as u32);
            }
        }
    }
    
    hooks
}

/// Маппинг метки body probe -> имя сигнатуры в сканере.
fn probe_to_sig_name(label: &str) -> Option<&'static str> {
    match label {
        "flushnet" => Some("FlushNet"),
        "sendbunch" => Some("SendBunch"),
        "sendrawbunch" => Some("SendRawBunch"),
        "readinput" => Some("ReadInput"),
        "tickflush" => Some("TickFlush"),
        "tickdispatch" => Some("TickDispatch"),
        "send_cand1" => Some("SendCandidate1"),
        "send_cand2" => Some("SendCandidate2"),
        "send_cand3" => Some("SendCandidate3"),
        "wsasend" => Some("WSASend"),
        "sendpacket" => Some("SendPacket"),
        _ => None,
    }
}

/// Множество установок зондов тел и их провал.
///
/// Возвращает установленные хуки; для каждого тела печатает, поставлен ли зонд
/// или почему нет. Недоступность одного тела не отменяет остальные: цель линии
/// — увидеть, какое из тел на живом пути, а не упасть на первом промахе.
///
/// Адрес тела разрешается динамически: SignatureCache (выученные) -> сканер -> fallback на профиль.
fn install_body_probes(
    layout: &EngineLayout,
    scan_results: &ScanResult,
    signature_cache: &SignatureCache,
    send_hook_addr: u32,
) -> Vec<(&'static str, InlineHook)> {
    let mut hooks = Vec::new();
    
    // RECON MODE: send path probes enabled by default for OUT packet capture.
    // Флаг-файл send_recon_disable.flag в каталоге логов позволяет отключить при проблемах.
    let send_recon_enabled = {
        let log_path = crate::diag::log_path();
        if !log_path.is_empty() {
            if let Some(parent) = std::path::Path::new(&log_path).parent() {
                let flag_path = parent.join("send_recon_disable.flag");
                !std::fs::metadata(&flag_path).is_ok() // enabled если НЕТ файла отключения
            } else {
                true // по умолчанию включено
            }
        } else {
            true // по умолчанию включено
        }
    };
    
    if send_recon_enabled {
        diag::log_line(
            "engine_hook: SEND PATH ENABLED — send path probes ACTIVE (body probes for sendbunch/send_cand*)",
        );
    } else {
        diag::log_line(
            "engine_hook: SEND PATH DISABLED — send path body probes disabled (disable flag file detected)",
        );
    }

    // Безопасность: inline-зонды тел ставятся без заморозки потоков и на
    // адресах, которые сканер угадывает по общему SEH-прологу. Такой зонд может
    // попасть на горячую функцию и подвесить клиент в момент записи `jmp`.
    // Наблюдалось на 0.1.160: клиент завис сразу после install, при этом все
    // счётчики равны 0 (ни один детур не вызывался). По умолчанию зонды
    // выключены; включаются явным флагом в каталоге логов.
    let body_probes_enabled = {
        let log_path = crate::diag::log_path();
        if log_path.is_empty() {
            false
        } else {
            std::path::Path::new(&log_path)
                .parent()
                .map(|dir| dir.join("body_probes_enable.flag").exists())
                .unwrap_or(false)
        }
    };
    if !body_probes_enabled {
        diag::log_line(
            "engine_hook: BODY PROBES DISABLED — inline-зонды тел не ставятся \
             (для включения создайте body_probes_enable.flag в каталоге логов)",
        );
        return hooks;
    }
    
    for (index, probe) in BODY_PROBES.iter().enumerate() {
        // Send path probes enabled by default for OUT packet capture.
        // Disable with send_recon_disable.flag in log dir if they cause instability.
        let is_send_probe = matches!(
            probe.label,
            "sendbunch" | "sendrawbunch" | "send_cand1" | "send_cand2" | "send_cand3"
        );
        if is_send_probe && !send_recon_enabled {
            diag::log_line(&format!(
                "engine_hook: body probe {} rva=0x{:x} SKIPPED (send path disabled, send_recon_disable.flag detected)",
                probe.label, probe.rva
            ));
            continue;
        }
        
        if is_send_probe && send_recon_enabled {
            diag::log_line(&format!(
                "engine_hook: body probe {} rva=0x{:x} ENABLED (send path active by default)",
                probe.label, probe.rva
            ));
        }

        // Динамическое разрешение адреса: SignatureCache -> сканер -> fallback на профиль
        let sig_name = probe_to_sig_name(probe.label);
        let (addr, src) = if let Some(sig) = sig_name {
            crate::hook::scanner::resolve_body_addr(
                &layout,
                scan_results,
                sig,
                probe.rva,
                Some(signature_cache),
            )
        } else {
            (Some(layout.body(probe.rva)), "fallback")
        };

        let Some(addr) = addr else {
            diag::log_line(&format!(
                "engine_hook: body probe {} rva=0x{:x} not found (scan + fallback failed)",
                probe.label, probe.rva
            ));
            continue;
        };

        let rva = addr.wrapping_sub(layout.base());
        
        // ПРОПУСК: если это sendbunch/sendrawbunch и hook_send уже установлен на этом же адресе,
        // не ставим диагностический зонд (он бы провалился с UnexpectedPrologue).
        if (probe.label == "sendbunch" || probe.label == "sendrawbunch") && addr == send_hook_addr {
            diag::log_line(&format!(
                "engine_hook: body probe {} SKIPPED — hook_send already installed at 0x{:08x}",
                probe.label, addr
            ));
            continue;
        }
        
        // ПРОПУСК: sendbunch body probe ОПАСЕН — вызывается из render thread (UCanvas::DrawNormalText).
        // hook_send на SendRawBunch — основной путь перехвата OUT пакетов.
        if probe.label == "sendbunch" {
            diag::log_line(&format!(
                "engine_hook: body probe sendbunch SKIPPED — called from render thread, use SendRawBunch hook"
            ));
            continue;
        }
        
        // send_cand1, send_cand2, send_cand3 — fallback адреса из профиля или backward scanner.
        // send_cand2 (0x382079) — backward scanner находит SEH prologue, а не стандартный MSVC.
        // Любой body probe на этом пути вызывает GPF в render thread (UCanvas::DrawNormalText).
        // OUT пакеты перехватываем ТОЛЬКО через:
        //   - hook_send (SendRawBunch, thiscall)
        //   - IAT send (Engine.dll, iat_send_simple_detour)
        //   - WSASend body probe (scanner found, thiscall)
        if matches!(probe.label, "send_cand1" | "send_cand2" | "send_cand3") {
            diag::log_line(&format!(
                "engine_hook: body probe {} SKIPPED — fallback/SEH address, unsafe for render thread",
                probe.label
            ));
            continue;
        }

        // sendpacket: сканер находит адрес по общему SEH-прологу (в 0.1.160 это
        // было 0x424a30), это не подтверждённый UNetConnection::SendPacket.
        // Inline-хук по угаданному адресу без заморозки потоков подвешивал
        // клиент сразу после установки (0.1.160). До подтверждения адреса
        // `SendPacket` не хукаем.
        if probe.label == "sendpacket" {
            diag::log_line(&format!(
                "engine_hook: body probe sendpacket SKIPPED — scanner-guessed address (rva=0x{:x}), not confirmed",
                probe.rva
            ));
            continue;
        }

        diag::log_line(&format!(
            "engine_hook: body probe {} rva=0x{:x} (resolved=0x{:x}, src={})",
            probe.label, probe.rva, rva, src
        ));

        let detour = body_probe_detour(index);
        if detour == 0 {
            continue;
        }

        // Логируем байты по resolved адресу ПЕРЕД попыткой хука (для диагностики пролога)
        if let Some(bytes) = read_bytes_at_addr(addr, 32) {
            let hex: String = bytes
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<Vec<_>>()
                .join(" ");
            let ascii: String = bytes
                .iter()
                .map(|&b| if b.is_ascii_graphic() { b as char } else { '.' })
                .collect();
            diag::log_line(&format!(
                "engine_hook: PROBE BYTES {} @ 0x{:x} (rva=0x{:x}, src={}): {} | {}",
                probe.label, addr, rva, src, hex, ascii
            ));
        } else {
            diag::log_line(&format!(
                "engine_hook: PROBE BYTES {} @ 0x{:x} (rva=0x{:x}, src={}): READ FAILED",
                probe.label, addr, rva, src
            ));
        }

        let hook = match unsafe { InlineHook::install(addr as usize, detour) } {
            Ok(hook) => hook,
            Err(err) => {
                diag::log_line(&format!(
                    "engine_hook: [TRACE0] Err arm entered for probe {}, err={:?}",
                    probe.label, err
                ));
                // Если UnexpectedPrologue — запускаем backward scanner для поиска реальной точки входа
                // и пробуем установить хук по исправленному адресу
                if matches!(err, HookError::UnexpectedPrologue) {
                    diag::log_line(&format!(
                        "engine_hook: [TRACE1] body probe {} rva=0x{:x} (resolved=0x{:x}) UnexpectedPrologue — запуск backward scanner...",
                        probe.label, probe.rva, rva
                    ));
                    if let Some(entry) =
                        crate::hook::signature_debug::find_function_entry_backward_default(
                            &layout, rva,
                        )
                    {
                        diag::log_line(&format!(
                            "engine_hook: [TRACE2] BACKWARD SCANNER: probe {} entry=0x{:x} (offset={} bytes back), prologue={:?}",
                            probe.label,
                            entry.entry_rva,
                            entry.offset_from_known,
                            entry.prologue_type
                        ));
                        // Логируем байты реальной точки входа для обновления сигнатуры
                        if let Some(bytes) = read_bytes_at_addr(entry.entry_addr, 32) {
                            let hex: String = bytes
                                .iter()
                                .map(|b| format!("{:02x}", b))
                                .collect::<Vec<_>>()
                                .join(" ");
                            let ascii: String = bytes
                                .iter()
                                .map(|&b| if b.is_ascii_graphic() { b as char } else { '.' })
                                .collect();
                            diag::log_line(&format!(
                                "engine_hook: ENTRY BYTES {} @ 0x{:x}: {} | {}",
                                probe.label, entry.entry_addr, hex, ascii
                            ));
                            
                            // УЧИМСЯ: сохраняем выученную сигнатуру в кэш
                            crate::hook::scanner::learn_signature_from_backward_scan(
                                probe_to_sig_name(probe.label).unwrap_or(probe.label),
                                entry.entry_rva,
                                &bytes,
                                entry.prologue_type,
                            );
                            diag::log_line(&format!(
                                "engine_hook: [TRACE3] AFTER LEARN for {}, about to retry hook at entry=0x{:x}",
                                probe.label, entry.entry_addr
                            ));
                        }
                        
                        // ПРОБУЕМ ЗАНОВО: ставим хук по реальной точке входа, найденной backward scanner'ом
                        diag::log_line(&format!(
                            "engine_hook: [TRACE4] retrying hook for {} at corrected entry 0x{:x} (rva=0x{:x})",
                            probe.label, entry.entry_addr, entry.entry_rva
                        ));
                        let corrected_rva = entry.entry_addr.wrapping_sub(layout.base());
                        if let Some(bytes) = read_bytes_at_addr(entry.entry_addr, 32) {
                            let hex: String = bytes
                                .iter()
                                .map(|b| format!("{:02x}", b))
                                .collect::<Vec<_>>()
                                .join(" ");
                            let ascii: String = bytes
                                .iter()
                                .map(|&b| if b.is_ascii_graphic() { b as char } else { '.' })
                                .collect();
                            diag::log_line(&format!(
                                "engine_hook: RETRY PROBE BYTES {} @ 0x{:x}: {} | {}",
                                probe.label, entry.entry_addr, hex, ascii
                            ));
                        }
                        match unsafe { InlineHook::install(entry.entry_addr as usize, detour) } {
                            Ok(hook) => {
                                diag::log_line(&format!(
                                    "engine_hook: [TRACE5] body probe {} SUCCESSFULLY HOOKED at corrected entry 0x{:x} (rva=0x{:x})",
                                    probe.label, entry.entry_addr, entry.entry_rva
                                ));
                                hook
                            }
                            Err(err2) => {
                                diag::log_line(&format!(
                                    "engine_hook: [TRACE6] body probe {} retry failed at corrected entry 0x{:x}: {err2:?}",
                                    probe.label, entry.entry_addr
                                ));
                                debug().note(&format!(
                                    "body probe {} retry failed: {err2:?}",
                                    probe.label
                                ));
                                continue;
                            }
                        }
                    } else {
                        diag::log_line(&format!(
                            "engine_hook: [TRACE7] backward scanner for {} found nothing (searched 2048 bytes back)",
                            probe.label
                        ));
                        diag::log_line(&format!(
                            "engine_hook: [TRACE7] body probe {} rva=0x{:x} (resolved=0x{:x}) not hooked: {err:?}",
                            probe.label, probe.rva, rva
                        ));
                        debug().note(&format!("body probe {} not hooked: {err:?}", probe.label));
                        continue;
                    }
                } else {
                    diag::log_line(&format!(
                        "engine_hook: [TRACE8] body probe {} rva=0x{:x} (resolved=0x{:x}) not hooked: {err:?}",
                        probe.label, probe.rva, rva
                    ));
                    debug().note(&format!("body probe {} not hooked: {err:?}", probe.label));
                    continue;
                }
            }
        };
        #[cfg(target_arch = "x86")]
        BODY_TRAMPS[index].store(hook.trampoline() as usize, Ordering::SeqCst);
        diag::log_line(&format!(
            "engine_hook: body probe {} rva=0x{:x} (resolved=0x{:x}, src={}) addr=0x{addr:08x} trampoline=0x{:08x}",
            probe.label,
            probe.rva,
            rva,
            src,
            hook.trampoline() as usize
        ));
        debug().note(&format!(
            "body probe {} addr=0x{addr:08x} trampoline=0x{:08x}",
            probe.label,
            hook.trampoline() as usize
        ));
        hooks.push((probe.label, hook));
    }
    hooks
}

/// Читает байты по адресу (safe wrapper для backward scanner логирования).
fn read_bytes_at_addr(addr: u32, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    if crate::hook::runtime::read_bytes(addr, &mut buf) {
        Some(buf)
    } else {
        None
    }
}

/// Ищет все загруженные копии образа `Engine.dll` по сигнатуре PE32 и
/// `SizeOfImage`.
///
/// Проверяет гипотезу «в памяти две копии»: клиент может исполнять одну, а
/// IAT `l2.exe` указывать на другую. Если найдено больше одной, координаты
/// хуков надо брать из исполняемой копии, а не из IAT.
fn find_engine_images() -> Vec<u32> {
    let mut images = Vec::new();
    let mut checked: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut address = 0_usize;
    while address < USER_SPACE_END {
        let mut info: MemoryBasicInformation = unsafe { std::mem::zeroed() };
        let written = unsafe {
            VirtualQuery(
                address as *const c_void,
                &mut info,
                std::mem::size_of::<MemoryBasicInformation>(),
            )
        };
        if written == 0 {
            break;
        }
        let size = info.region_size.max(0x1000);
        // Образ разбит на регионы по защите (заголовки, код, данные), поэтому
        // проверяем PE-заголовок по базе выделения один раз — при первом
        // исполняемом регионе. `PAGE_*EXECUTE*` — это биты 0x10/0x20/0x40/0x80.
        let executable = info.state == MEM_COMMIT && (info.protect & 0xF0) != 0;
        let allocation_base = info.allocation_base;
        if executable && checked.insert(allocation_base) {
            if image_size_at(allocation_base as u32) == Some(ENGINE_IMAGE_SIZE) {
                images.push(allocation_base as u32);
            }
        }
        let next = info.base_address.saturating_add(size);
        if next <= address {
            break;
        }
        address = next;
    }
    images
}

/// Ищет загруженный PE32-образ, чья таблица экспортов содержит `marker`.
///
/// Это адаптивный способ найти `Engine.dll`: он не опирается ни на хардкоженные
/// RVA импортов `l2.exe`, ни на `SizeOfImage`. Если сборку обновили и адреса
/// сместились, образ всё равно опознаётся по стабильному имени экспорта
/// (`SendRawBunch@UNetConnection`). Перебираются базы выделения исполнимых
/// регионов; для каждой проверяется PE32 и наличие маркера.
fn find_engine_image_by_export(marker: &str) -> Option<u32> {
    let mut address = 0_usize;
    let mut checked: std::collections::HashSet<usize> = std::collections::HashSet::new();
    while address < USER_SPACE_END {
        let mut info: MemoryBasicInformation = unsafe { std::mem::zeroed() };
        let written = unsafe {
            VirtualQuery(
                address as *const c_void,
                &mut info,
                std::mem::size_of::<MemoryBasicInformation>(),
            )
        };
        if written == 0 {
            break;
        }
        let size = info.region_size.max(0x1000);
        let executable = info.state == MEM_COMMIT && (info.protect & 0xF0) != 0;
        let allocation_base = info.allocation_base;
        if executable && checked.insert(allocation_base) {
            let base = allocation_base as u32;
            if image_size_at(base).is_some() {
                let image = ProcessImage { base };
                if crate::hook::exports::find_export_rva_by_contains(&image, marker).is_some() {
                    return Some(base);
                }
            }
        }
        let next = info.base_address.saturating_add(size);
        if next <= address {
            break;
        }
        address = next;
    }
    None
}

/// `SizeOfImage` PE32-образа по его базе, если по адресу действительно PE32.
fn image_size_at(base: u32) -> Option<u32> {
    if read_u16(base).ok()? != 0x5A4D {
        return None;
    }
    let pe_offset = read_u32(base.wrapping_add(0x3C)).ok()?;
    let pe = base.wrapping_add(pe_offset);
    if read_u32(pe).ok()? != 0x0000_4550 {
        return None;
    }
    let optional = pe.wrapping_add(4).wrapping_add(20);
    if read_u16(optional).ok()? != 0x010B {
        return None;
    }
    read_u32(optional.wrapping_add(56)).ok()
}

/// Поток процесса, чей стартовый адрес лежит внутри образа `Engine.dll`.
///
/// Это **прямое** доказательство, что образ по базе из IAT исполняется: если
/// поток стартует внутри `[base, base + SizeOfImage)`, значит код этого образа
/// работает, независимо от того, попадают ли наши хуки тел в живые вызовы
/// (`INV-GL-40`). Адрес старта читается read-only через
/// `NtQueryInformationThread`; ошибка на отдельном потоке не фатальна.
#[derive(Debug, Clone, Copy)]
struct EngineThread {
    tid: u32,
    start_address: u32,
}

/// Перечисляет потоки, стартующие внутри образа `Engine.dll`.
fn find_engine_threads(engine_base: u32) -> Vec<EngineThread> {
    let mut threads = Vec::new();
    let pid = unsafe { GetCurrentProcessId() };
    let thread_snapshot = EngineThreadEnum::new(pid);
    let mut entry = ThreadEntry32 {
        dw_size: std::mem::size_of::<ThreadEntry32>() as u32,
        cnt_usage: 0,
        th32_thread_id: 0,
        th32_owner_process_id: 0,
        tp_base_pri: 0,
        tp_delta_pri: 0,
        dw_flags: 0,
    };
    let snapshot = thread_snapshot.snapshot;
    if snapshot == INVALID_HANDLE_VALUE {
        return threads;
    }
    if unsafe { Thread32First(snapshot, &mut entry) } == 0 {
        return threads;
    }
    loop {
        if entry.th32_owner_process_id == pid
            && let Some(start_address) = thread_start_address(entry.th32_thread_id)
        {
            let offset = start_address.wrapping_sub(engine_base);
            if offset < ENGINE_IMAGE_SIZE {
                threads.push(EngineThread {
                    tid: entry.th32_thread_id,
                    start_address,
                });
            }
        }
        if unsafe { Thread32Next(snapshot, &mut entry) } == 0 {
            break;
        }
    }
    threads
}

/// Владелец снимка потоков; закрывает handle в `Drop`.
struct EngineThreadEnum {
    snapshot: isize,
}

impl EngineThreadEnum {
    fn new(pid: u32) -> Self {
        Self {
            snapshot: unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, pid) },
        }
    }
}

impl Drop for EngineThreadEnum {
    fn drop(&mut self) {
        if self.snapshot != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.snapshot) };
        }
    }
}

/// Стартовый адрес потока (`Win32StartAddress`), либо `None`.
///
/// Сначала пробуем `THREAD_QUERY_INFORMATION`, затем более слабое
/// `THREAD_QUERY_LIMITED_INFORMATION`: на защищённых клиентах первый может быть
/// запрещён, а второй доступен.
fn thread_start_address(tid: u32) -> Option<u32> {
    for access in [THREAD_QUERY_INFORMATION, THREAD_QUERY_LIMITED_INFORMATION] {
        let handle = unsafe { OpenThread(access, 0, tid) };
        if handle == 0 {
            continue;
        }
        let mut address = 0_usize;
        let status = unsafe {
            NtQueryInformationThread(
                handle,
                THREAD_QUERY_SET_WIN32_START_ADDRESS,
                &mut address as *mut usize as *mut c_void,
                std::mem::size_of::<usize>() as u32,
                ptr::null_mut(),
            )
        };
        unsafe { CloseHandle(handle) };
        if status == 0 && address != 0 {
            return Some(address as u32);
        }
    }
    None
}

/// Монотонные миллисекунды процесса для меток наблюдений.
fn now_ms() -> u64 {
    unsafe { GetTickCount64() }
}

/// Читает 4 байта по абсолютному адресу внутри своего процесса.
///
/// Через `ReadProcessMemory`, а не разыменование: так плохой адрес вернёт
/// ошибку, а не уронит клиент исключением доступа.
fn read_u32(addr: u32) -> Result<u32, u32> {
    let mut value = 0_u32;
    let mut read = 0_usize;
    let ok = unsafe {
        ReadProcessMemory(
            CURRENT_PROCESS,
            addr as *const c_void,
            &mut value as *mut u32 as *mut c_void,
            std::mem::size_of::<u32>(),
            &mut read,
        )
    };
    if ok != 0 && read == std::mem::size_of::<u32>() {
        Ok(value)
    } else {
        Err(unsafe { GetLastError() })
    }
}

/// Читает байты по абсолютному адресу внутри своего процесса.
///
/// Использует прямое чтение через указатель (без ReadProcessMemory), так как
/// адаптер инжектирован в целевой процесс и работает в его адресном пространстве.
/// ReadProcessMemory с CURRENT_PROCESS может блокироваться на защищённых
/// страницах (PAGE_GUARD, не закоммиченные страницы), вызывая зависание сканера.
/// Прямое чтение с catch_unwind обеспечивает мгновенное выполнение и безопасную
/// обработку недоступной памяти.
pub(crate) fn read_bytes(addr: u32, out: &mut [u8]) -> bool {
    if out.is_empty() {
        return true;
    }
    let ptr = addr as *const u8;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        unsafe { std::ptr::copy_nonoverlapping(ptr, out.as_mut_ptr(), out.len()) };
        true
    }));
    match result {
        Ok(true) => true,
        _ => {
            // Страница недоступна для чтения — возвращаем false, сканер пропустит чанк
            false
        }
    }
}

/// Читает 2 байта по абсолютному адресу внутри своего процесса.
fn read_u16(addr: u32) -> Result<u16, u32> {
    let mut value = 0_u16;
    let mut read = 0_usize;
    let ok = unsafe {
        ReadProcessMemory(
            CURRENT_PROCESS,
            addr as *const c_void,
            &mut value as *mut u16 as *mut c_void,
            std::mem::size_of::<u16>(),
            &mut read,
        )
    };
    if ok != 0 && read == std::mem::size_of::<u16>() {
        Ok(value)
    } else {
        Err(unsafe { GetLastError() })
    }
}

/// Записывает 4 байта по абсолютному адресу, временно снимая защиту страницы.
fn write_u32(addr: u32, value: u32) -> bool {
    let mut old_protect = 0_u32;
    let page = (addr & !0xFFF) as *mut c_void;
    let protected = unsafe { VirtualProtect(page, 0x1000, PAGE_READWRITE, &mut old_protect) } != 0;
    let mut written = 0_usize;
    let ok = unsafe {
        WriteProcessMemory(
            CURRENT_PROCESS,
            addr as *mut c_void,
            &value as *const u32 as *const c_void,
            std::mem::size_of::<u32>(),
            &mut written,
        )
    };
    if protected {
        let mut ignored = 0_u32;
        unsafe { VirtualProtect(page, 0x1000, old_protect, &mut ignored) };
    }
    ok != 0 && written == std::mem::size_of::<u32>()
}

/// Чтение образа `Engine.dll` по RVA для поиска слотов импорта.
struct ProcessImage {
    base: u32,
}

impl ImageMemory for ProcessImage {
    fn read(&self, rva: u32, out: &mut [u8]) -> bool {
        let mut read = 0_usize;
        let ok = unsafe {
            ReadProcessMemory(
                CURRENT_PROCESS,
                self.base.wrapping_add(rva) as *const c_void,
                out.as_mut_ptr() as *mut c_void,
                out.len(),
                &mut read,
            )
        };
        ok != 0 && read == out.len()
    }
}

/// База `l2.exe`: `GetModuleHandleW(NULL)` возвращает HMODULE основного
/// исполняемого файла.
fn l2_exe_base() -> u32 {
    unsafe { GetModuleHandleW(ptr::null()) as u32 }
}

/// Размер образа основного модуля по карте памяти.
///
/// PE-заголовки `l2.exe` протектор может стереть, тогда `SizeOfImage` из них
/// не прочитать. Все секции образа лежат в одном выделении, поэтому размер
/// собирается обходом `VirtualQuery` от базы, пока `AllocationBase` совпадает.
fn module_image_size(base: u32) -> Option<u32> {
    if base == 0 {
        return None;
    }
    const MAX_IMAGE_SIZE: u32 = 0x4000_0000;
    let mut address = base as usize;
    let mut total = 0_u32;
    for _ in 0..0x10000 {
        let mut info: MemoryBasicInformation = unsafe { std::mem::zeroed() };
        let written = unsafe {
            VirtualQuery(
                address as *const c_void,
                &mut info,
                std::mem::size_of::<MemoryBasicInformation>(),
            )
        };
        if written == 0 || info.allocation_base != base as usize {
            break;
        }
        let size = info.region_size.max(0x1000) as u32;
        total = total.checked_add(size)?;
        if total > MAX_IMAGE_SIZE {
            return None;
        }
        address = address.checked_add(size as usize)?;
    }
    (total >= 0x10_0000).then_some(total)
}

/// Разрешённый адрес экспорта `ws2_32!function`, либо `None`.
///
/// `GetModuleHandleW(L"ws2_32.dll")` возвращает базу загруженной библиотеки,
/// `GetProcAddress` — адрес функции. Адрес нужен как эталон для поиска слота
/// IAT в **bound import** `Engine.dll`, где имён нет (`INV-GL-40`).
fn ws2_export_address(function: &str) -> Option<u32> {
    const WS2_32: [u16; 11] = [
        b'w' as u16,
        b's' as u16,
        b'2' as u16,
        b'_' as u16,
        b'3' as u16,
        b'2' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    let mut name = Vec::with_capacity(function.len() + 1);
    name.extend_from_slice(function.as_bytes());
    name.push(0);
    let module = unsafe { GetModuleHandleW(WS2_32.as_ptr()) };
    if module.is_null() {
        return None;
    }
    let address = unsafe { GetProcAddress(module, name.as_ptr()) };
    let address = address as usize as u32;
    (address != 0).then_some(address)
}

/// Выводит базу `Engine.dll` из двух слотов IAT `l2.exe` (`07` §7.3).
///
/// Слоты IAT заданы как RVA внутри `l2.exe` (постоянны при ASLR) и берутся как
/// смещения от базы образа `l2.exe`.
pub fn resolve_engine_base() -> Result<u32, EngineHookError> {
    let l2_base = l2_exe_base();
    diag::log_line(&format!("engine_hook: l2.exe base = 0x{l2_base:08x}"));

    // 1. Профильный путь: два слота IAT `l2.exe`.
    let iat_base = match (
        read_u32(l2_base.wrapping_add(L2_IAT_SLOT0_RVA)),
        read_u32(l2_base.wrapping_add(L2_IAT_SLOT1_RVA)),
    ) {
        (Ok(slot0), Ok(slot1)) => {
            diag::log_line(&format!(
                "engine_hook: IAT slot0=0x{slot0:08x} slot1=0x{slot1:08x}"
            ));
            engine_base_from_iat(slot0, slot1)
        }
        _ => {
            diag::log_line("engine_hook: IAT slots unresolved (read failed)");
            None
        }
    };

    // 1a. Быстрый путь: если база из IAT уже содержит экспортный маркер —
    //     верю ей сразу, без дорогого перебора всех модулей.
    if let Some(base) = iat_base {
        let image = ProcessImage { base };
        if crate::hook::exports::find_export_rva_by_contains(&image, "SendRawBunch@UNetConnection")
            .is_some()
        {
            diag::log_line(&format!(
                "engine_hook: base = 0x{base:08x} (IAT + export marker OK)"
            ));
            return Ok(base);
        }
        diag::log_line(&format!(
            "engine_hook: IAT base 0x{base:08x} lacks export marker — scanning images"
        ));
    }

    // 2. Адаптивный путь: образ, чья таблица экспортов содержит маркер. Не
    //    зависит от хардкоженных RVA импортов `l2.exe` и от `SizeOfImage`.
    let export_base = find_engine_image_by_export("SendRawBunch@UNetConnection");

    match (export_base, iat_base) {
        (Some(scan), Some(iat)) if scan == iat => Ok(scan),
        (Some(scan), Some(iat)) => {
            diag::log_line(&format!(
                "engine_hook: base mismatch (export=0x{scan:08x}, iat=0x{iat:08x}); используем образ с экспортами"
            ));
            Ok(scan)
        }
        (Some(scan), None) => {
            diag::log_line(&format!(
                "engine_hook: engine base from export scan = 0x{scan:08x}"
            ));
            Ok(scan)
        }
        (None, Some(iat)) => {
            diag::log_line(&format!("engine_hook: base from IAT = 0x{iat:08x}"));
            Ok(iat)
        }
        (None, None) => {
            diag::log_line(
                "engine_hook: engine base unresolved (no export image, IAT slots unresolved/mismatched)",
            );
            Err(EngineHookError::BaseUnresolved)
        }
    }
}

/// Установленный бэкенд Варианта A: живые хуки и их буферы.
///
/// Пока объект жив, детуры активны. [`shutdown`](Self::shutdown) снимает хуки и
/// обнуляет `orig`-указатели; `Drop` делает то же самое.
pub struct EngineBridge {
    /// Inline-хуки тел приёма и отправки: `(направление, хук)`, где `true` —
    /// приём (IN). Направление хранится рядом, потому что при отказе одного из
    /// хуков второй остаётся в массиве и его индекс уже не фиксирован.
    hooks: Vec<(bool, InlineHook)>,
    /// Диагностические зонды тел `Engine.dll` (имя для лога + хук). Только
    /// счётчик попаданий; в [`BODY_PROBES`] нет поля хука, поэтому имя хранится
    /// рядом.
    body_hooks: Vec<(&'static str, InlineHook)>,
    /// Диагностика выбора сервера: `AddNetworkQueue` (даёт `this` объекта
    /// `UNetworkHandler`) и `RequestServerLogin` (аргументы и кадр стека).
    server_select_slots: Vec<(&'static str, SlotHook)>,
    /// Диагностические хуки сокетного слоя (подмена IAT `Engine.dll`).
    iat_hooks: Vec<IatHook>,
    /// Хуки GameCrypt на thunk'ах дешифра и шифра: дают открытые пакеты.
    /// `(направление, хук)`, где `true` — дешифр (IN).
    gamecrypt_thunks: Vec<(bool, ThunkHook)>,
    /// Зонды обработчиков приёма `+0x74`: какой путь живой и включена ли крипта.
    recv_probes: Vec<ThunkHook>,
    /// Подмена ячейки `CAuthSocket+0x80`: открытый OUT Login-кадра.
    auth_encrypt_slot: Option<SlotHook>,
    base: u32,
}

impl EngineBridge {
    /// Резолвит базу, проверяет прологи, ставит хуки приёма и отправки.
    ///
    /// Патч пролога выполняется при замороженных потоках, чтобы ни один поток
    /// не исполнял байты в момент перезаписи (как это делает MinHook).
    pub fn install() -> Result<Self, EngineHookError> {
        let started = std::time::Instant::now();
        diag::log_line("engine_hook: install begin");

        // Проверка профиля больше не блокирует работу: несовпадение SHA-256
        // переводит адаптер в адаптивный режим (адреса берём из таблиц IAT и
        // экспортов). Кодовые inline-хуки в этом режиме ставятся только по
        // экспортному адресу с проверенным прологом.
        let profile_trusted = match verify_profile() {
            Ok(()) => {
                diag::log_line("engine_hook: profile OK (l2.exe + Engine.dll SHA-256 matched)");
                true
            }
            Err(err) => {
                diag::log_line(&format!(
                    "engine_hook: profile check failed: {err}; АДАПТИВНЫЙ РЕЖИМ — адреса по таблицам (IAT + экспорты)"
                ));
                false
            }
        };

        // Кэш ключуется по фактической сборке клиента: при обновлении игры SHA
        // меняется, старый кэш инвалидируется, новый наполняется автоматически.
        let actual_engine_sha = engine_sha256_hex();
        if !actual_engine_sha.is_empty() {
            crate::hook::signature_cache::set_current_engine_sha256(&actual_engine_sha);
            diag::log_line(&format!(
                "engine_hook: Engine.dll actual SHA-256 = {actual_engine_sha} (trusted={profile_trusted})"
            ));
        }

        let base = resolve_engine_base()?;
        let layout = EngineLayout::new(base).ok_or(EngineHookError::BaseUnresolved)?;
        ENGINE_BASE.store(base, Ordering::SeqCst);
        debug().set_engine_base(base);
        diag::log_line(&format!("engine_hook: engine base = 0x{base:08x}"));
        debug().note(&format!("base=0x{base:08x}"));

        // Таблица имён экспортов нужна только для читаемого журнала выбора
        // сервера: кадры стека печатаются как «функция+смещение».
        build_export_name_table(base);

        // S2-RS: адрес vtable доказывается структурами образа, а не профилем.
        // `None` — безопасный отказ: сокетные хуки не ставятся вовсе.
        let socket_vtables = resolve_socket_vtables(base, profile_trusted);
        match socket_vtables {
            Some((vtables, source)) => {
                diag::log_line(&format!(
                    "engine_hook: socket vtables source={source} client=0x{:x} auth=0x{:x} dummy=0x{:x}",
                    vtables.client, vtables.auth, vtables.dummy
                ));
                // Имена слотов `CAuthSocket` — основа следующего шага: через
                // `Connect` клиент открывает auth-соединение по щелчку. Слот
                // импорта `connect` передаётся, чтобы отметить метод, который
                // действительно его вызывает.
                let connect_slot_va = ws2_export_address("connect")
                    .and_then(|target| {
                        find_import_slot_by_value(&ProcessImage { base }, "ws2_32.dll", target)
                    })
                    .map(|rva| base.wrapping_add(rva))
                    .unwrap_or(0);
                log_vtable_methods(base, "CAuthSocket", vtables.auth, connect_slot_va);
                log_vtable_methods(base, "CClientSocket", vtables.client, connect_slot_va);
            }
            None => diag::log_line(
                "engine_hook: socket vtables NOT resolved — gamecrypt и recv probes не ставятся",
            ),
        }

        // СКАНИРОВАНИЕ тел Engine.dll по сигнатурам (заменяет фиксированные RVA)
        diag::log_line("engine_hook: starting scan_engine_bodies");
        diag::flush();
        let scan_results = crate::hook::scanner::scan_engine_bodies(&layout);
        diag::log_line(&format!("engine_hook: scan complete, {} results", scan_results.len()));
        diag::flush();
        
        // Загружаем кэш выученных сигнатур для send-кандидатов
        let engine_sha256 = crate::hook::signature_cache::current_engine_sha256();
        let profile_version = crate::hook::signature_cache::current_profile_version();
        diag::log_line(&format!(
            "engine_hook: loading signature cache, expected_sha={}, expected_ver={}", engine_sha256, profile_version
        ));
        let signature_cache = SignatureCache::load(&engine_sha256, &profile_version);
        diag::log_line(&format!(
            "engine_hook: signature cache loaded, count={}, cache_sha={}, cache_ver={}, keys={:?}", 
            signature_cache.signatures.len(), signature_cache.engine_sha256, signature_cache.profile_version, 
            signature_cache.signatures.keys().collect::<Vec<_>>()
        ));
        if !signature_cache.signatures.is_empty() {
            diag::log_line(&format!(
                "engine_hook: loaded {} signatures from cache", signature_cache.signatures.len()
            ));
        }
        
        // Разрешаем адреса критически важных функций: SignatureCache -> сканер -> fallback на профиль
        diag::log_line("engine_hook: resolving recv addr (ReceivedRawPacket)");
        diag::flush();
        let (recv_addr_opt, recv_src) = crate::hook::scanner::resolve_body_addr(
            &layout,
            &scan_results,
            "ReceivedRawPacket",
            EngineRvas::RECEIVED_RAW_PACKET,
            Some(&signature_cache),
        );
        diag::log_line(&format!(
            "engine_hook: recv resolved: opt={:?}, src={}",
            recv_addr_opt.is_some(),
            recv_src
        ));
        diag::flush();
        
        // ПРИОРИТЕТ: SEND_RAW_BUNCH (0x463100) — то, что хукают открытые боты (ciws/L2Bot, xarkes).
        // SEND_BUNCH (0x45DDE0) — внутренний буфер (229k+ hits в v0.1.105, но не player actions).
        // Порядок: SEND_RAW_BUNCH -> SEND_BUNCH -> FlushNet
        diag::log_line("engine_hook: resolving send addr (SendRawBunch — primary)");
        diag::flush();
        let (send_addr_opt, send_src) = crate::hook::scanner::resolve_body_addr(
            &layout,
            &scan_results,
            "SendRawBunch",
            EngineRvas::SEND_RAW_BUNCH,
            Some(&signature_cache),
        );
        diag::log_line(&format!(
            "engine_hook: send resolved: opt={:?}, src={}",
            send_addr_opt.is_some(),
            send_src
        ));
        diag::flush();
        
        // Fallback на SendBunch если SendRawBunch не найден
        diag::log_line("engine_hook: resolving send2 addr (SendBunch fallback)");
        diag::flush();
        let (send_addr_opt2, send_src2) = if send_addr_opt.is_none() {
            crate::hook::scanner::resolve_body_addr(
                &layout,
                &scan_results,
                "SendBunch",
                EngineRvas::SEND_BUNCH,
                Some(&signature_cache),
            )
        } else {
            (send_addr_opt, send_src)
        };
        diag::log_line(&format!(
            "engine_hook: send2 resolved: opt={:?}, src={}",
            send_addr_opt2.is_some(),
            send_src2
        ));
        diag::flush();
        
        // Fallback на FlushNet если оба не найдены
        diag::log_line("engine_hook: resolving send3 addr (FlushNet fallback)");
        diag::flush();
        let (send_addr_opt3, send_src3) = if send_addr_opt2.is_none() {
            crate::hook::scanner::resolve_body_addr(
                &layout,
                &scan_results,
                "FlushNet",
                EngineRvas::FLUSH_NET,
                Some(&signature_cache),
            )
        } else {
            (send_addr_opt2, send_src2)
        };
        diag::log_line(&format!(
            "engine_hook: send3 resolved: opt={:?}, src={}",
            send_addr_opt3.is_some(),
            send_src3
        ));
        diag::flush();
        
        // Тела для inline-хуков — best-effort: отсутствие адреса или пролога не
        // прерывает установку; сокетный слой (IAT recv/sendto) работает
        // независимо и был исторически самым устойчивым.
        let recv_addr = recv_addr_opt.unwrap_or(0);
        let send_addr = send_addr_opt3.unwrap_or(0);
        
        // Вычисляем реальные RVA для корректного логирования ошибок
        let recv_rva = recv_addr.wrapping_sub(base);
        let send_rva = send_addr.wrapping_sub(base);
        
        diag::log_line(&format!(
            "engine_hook: recv_addr=0x{recv_addr:08x} (rva=0x{recv_rva:x}, src={recv_src}) send_addr=0x{send_addr:08x} (rva=0x{send_rva:x}, src={send_src3})"
        ));
        diag::flush();

        // Проверяем прологи там, где адрес найден; провал — не фатален.
        let recv_ok = recv_addr != 0 && check_prologue(recv_addr, recv_rva, Direction::In).is_ok();
        let send_ok = send_addr != 0 && check_prologue(send_addr, send_rva, Direction::Out).is_ok();
        diag::log_line(&format!(
            "engine_hook: prologue check recv={recv_ok} (src={recv_src}) send={send_ok} (src={send_src3})"
        ));
        diag::flush();

        // Буферы нужны детурам до их установки и общие для всех установок.
        let _ = RING_IN.get_or_init(|| Arc::new(PacketRing::with_capacity(4096)));
        let _ = RING_OUT.get_or_init(|| Arc::new(PacketRing::with_capacity(4096)));

        // Инициализируем publisher thread для OUT пакетов ЗДЕСЬ (до установки хуков),
        // чтобы не создавать поток из контекста naked-детура (риск General Protection Fault).
        let _ = out_packet_ring();
        start_out_publisher();

        diag::log_line("engine_hook: installing recv hook (no thread freeze)");
        diag::flush();
        let recv_hook = if recv_ok && (profile_trusted || recv_src == "export") {
            match unsafe {
                InlineHook::install(recv_addr as usize, hook_recv as *const () as usize)
            } {
                Ok(hook) => {
                    ORIG_RECV.store(hook.trampoline() as usize, Ordering::SeqCst);
                    diag::log_line(&format!(
                        "engine_hook: recv hooked rva=0x{recv_rva:x} src={recv_src} trampoline=0x{:08x}",
                        hook.trampoline() as usize
                    ));
                    debug().note(&format!(
                        "recv trampoline=0x{:08x}",
                        hook.trampoline() as usize
                    ));
                    Some(hook)
                }
                Err(err) => {
                    diag::log_line(&format!(
                        "engine_hook: recv hook install failed at 0x{recv_addr:08x}: {err:?} — работаем через IAT"
                    ));
                    None
                }
            }
        } else {
            diag::log_line(&format!(
                "engine_hook: recv hook SKIPPED (ok={recv_ok}, trusted={profile_trusted}, src={recv_src}) — работаем через IAT"
            ));
            None
        };
        diag::flush();

        diag::log_line("engine_hook: installing send hook");
        diag::flush();
        let send_hook = if send_ok && (profile_trusted || send_src3 == "export") {
            match unsafe {
                InlineHook::install(send_addr as usize, hook_send as *const () as usize)
            } {
                Ok(hook) => {
                    ORIG_SEND.store(hook.trampoline() as usize, Ordering::SeqCst);
                    diag::log_line(&format!(
                        "engine_hook: send hooked rva=0x{send_rva:x} src={send_src3} trampoline=0x{:08x}",
                        hook.trampoline() as usize
                    ));
                    debug().note(&format!(
                        "send trampoline=0x{:08x}",
                        hook.trampoline() as usize
                    ));
                    Some(hook)
                }
                Err(err) => {
                    diag::log_line(&format!(
                        "engine_hook: send hook install failed at 0x{send_addr:08x}: {err:?} — работаем через IAT"
                    ));
                    None
                }
            }
        } else {
            diag::log_line(&format!(
                "engine_hook: send hook SKIPPED (ok={send_ok}, trusted={profile_trusted}, src={send_src3}) — работаем через IAT"
            ));
            None
        };
        diag::flush();

        // Диагностические зонды остальных тел ставятся тем же проходом,
        // что и функциональные хуки. Они только считают попадания и
        // не читают данные (`INV-GL-40`).
        // Передаём send_addr, чтобы пропустить sendbunch body probe если hook_send уже стоит на SEND_BUNCH.
        let body_hooks = install_body_probes(&layout, &scan_results, &signature_cache, send_addr);

        // Сохраняем параметры критического send-хука для периодического
        // восстановления, если он поставлен.
        if let Some(hook) = send_hook.as_ref() {
            let target = hook.target() as usize;
            let effective_detour = hook.effective_detour() as usize;
            let _ = SEND_RAW_BUNCH_HOOK.set((target, effective_detour));
            diag::log_line(&format!(
                "engine_hook: SendRawBunch hook registered for guardian target=0x{target:08x} effective_detour=0x{effective_detour:08x}"
            ));
        }
        
        // WSASend body probe — запасной путь через Engine.dll WSASend wrapper
        // Ищем WSASend body probe в установленных body_hooks
        for (label, hook) in &body_hooks {
            if *label == "wsasend" {
                let target = hook.target() as usize;
                let effective_detour = hook.effective_detour() as usize;
                let _ = WSASend_BODY_PROBE_HOOK.set((target, effective_detour));
                diag::log_line(&format!(
                    "engine_hook: WSASend body probe registered for guardian target=0x{:08x} effective_detour=0x{:08x}",
                    target, effective_detour
                ));
                break;
            }
        }

        // Запускаем фоновый страж критических хуков (проверка каждые 2 сек)
        GUARDIAN_STOP.store(0, Ordering::SeqCst);
        let _ = HOOK_GUARDIAN_THREAD.lock().unwrap().insert(std::thread::spawn(|| {
            register_own_thread();
            diag::log_line("hook_guardian: started (interval=2s)");
            loop {
                std::thread::sleep(std::time::Duration::from_secs(2));
                // Проход сериализован со снятием хуков: `shutdown` выставляет
                // флаг и дожидается текущего прохода, после чего страж больше
                // не патчит и завершается.
                let _iteration = GUARDIAN_ITERATION.lock().unwrap();
                if GUARDIAN_STOP.load(Ordering::SeqCst) != 0 {
                    diag::log_line("hook_guardian: stopped");
                    break;
                }
                // Окно патча: не аллоцируем, пока игровые потоки остановлены.
                wait_while_frozen();
                
                // Проверяем и восстанавливаем SendRawBunch хук
                if let Some(&(target, effective_detour)) = SEND_RAW_BUNCH_HOOK.get() {
                    if !patch_points_to(target, effective_detour) {
                        diag::log_line(&format!(
                            "hook_guardian: SendRawBunch hook LOST at 0x{:08x} (expected detour=0x{:08x}), re-applying...", 
                            target, effective_detour
                        ));
                        if let Ok(new_hook) = unsafe { InlineHook::install(target, effective_detour) } {
                            ORIG_SEND.store(new_hook.trampoline() as usize, Ordering::SeqCst);
                            diag::log_line(&format!(
                                "hook_guardian: SendRawBunch hook RESTORED trampoline=0x{:08x}",
                                new_hook.trampoline() as usize
                            ));
                            // Деструктор вернул бы пролог, сняв только что
                            // поставленный патч. Трамплин живёт до конца
                            // процесса, поэтому хук намеренно не освобождаем.
                            std::mem::forget(new_hook);
                        }
                    }
                }
                
                // Проверяем и восстанавливаем WSASend body probe хук
                if let Some(&(target, effective_detour)) = WSASend_BODY_PROBE_HOOK.get() {
                    if !patch_points_to(target, effective_detour) {
                        diag::log_line(&format!(
                            "hook_guardian: WSASend body probe hook LOST at 0x{:08x} (expected detour=0x{:08x}), re-applying...", 
                            target, effective_detour
                        ));
                        if let Ok(new_hook) = unsafe { InlineHook::install(target, effective_detour) } {
                            // Обновляем трамплин в BODY_TRAMPS для индекса 7 (wsasend)
                            BODY_TRAMPS[7].store(new_hook.trampoline() as usize, Ordering::SeqCst);
                            diag::log_line(&format!(
                                "hook_guardian: WSASend body probe RESTORED trampoline=0x{:08x}",
                                new_hook.trampoline() as usize
                            ));
                            std::mem::forget(new_hook);
                        }
                    }
                }

                // Обёртка приёма `+0x74` — единственный источник открытого IN.
                // Если её патч пропал или живой слот vtable указывает уже на
                // другой thunk (переподключение), обёртка больше не вызывается.
                // Держать после этого сокетный слой выключенным нельзя: IN
                // исчез бы совсем при живом клиенте. Снимаем мьют и сообщаем.
                #[cfg(target_arch = "x86")]
                {
                    let client_target = RECV_CLIENT_HOOK_TARGET.load(Ordering::SeqCst);
                    let client_detour = RECV_CLIENT_HOOK_DETOUR.load(Ordering::SeqCst);
                    if client_target != 0 && RECV_PLAINTEXT_ACTIVE.load(Ordering::SeqCst) != 0 {
                        let patched = patch_points_to(client_target, client_detour);
                        let engine_base = ENGINE_BASE.load(Ordering::SeqCst);
                        let client_vtable = RESOLVED_CLIENT_VTABLE.load(Ordering::SeqCst);
                        let live_still_hooked = engine_base == 0
                            || client_vtable == 0
                            || resolve_live_vtable_thunk(engine_base, client_vtable, 0x74)
                                .is_some_and(|(thunk, _)| thunk == client_target as u32);
                        if !patched || !live_still_hooked {
                            RECV_PLAINTEXT_ACTIVE.store(0, Ordering::SeqCst);
                            diag::log_line(&format!(
                                "hook_guardian: recv probe hook inactive (patched={patched} live_slot={live_still_hooked}) at 0x{client_target:08x} — plaintext mute released, socket layer publishes IN again"
                            ));
                        }
                    }
                }

                // Подмена ячейки шифра `+0x78` — единственный источник открытого
                // OUT, когда код крипты в чужом модуле. Клиент подменяет эту
                // ячейку своим модулем крипты уже после раннего attach, поэтому
                // страж не только проверяет подмену, но и возвращает её,
                // запомнив новое живое значение как оригинал.
                #[cfg(target_arch = "x86")]
                {
                    let slot_target = SEND_SLOT_HOOK_TARGET.load(Ordering::SeqCst);
                    let slot_detour = SEND_SLOT_HOOK_DETOUR.load(Ordering::SeqCst);
                    if slot_target != 0 && slot_detour != 0 {
                        let hook_alive = match read_u32(slot_target as u32) {
                            Ok(value) if value as usize == slot_detour => true,
                            Ok(value) if value != 0 => {
                                GAMECRYPT_ENCRYPT_ORIG.store(value as usize, Ordering::SeqCst);
                                let repatched =
                                    write_u32(slot_target as u32, slot_detour as u32);
                                diag::log_line(&format!(
                                    "hook_guardian: encrypt slot replaced by client at 0x{slot_target:08x} (new orig=0x{value:08x}) — re-patched={repatched}"
                                ));
                                repatched
                            }
                            _ => false,
                        };
                        if !hook_alive && SEND_PLAINTEXT_ACTIVE.load(Ordering::SeqCst) != 0 {
                            SEND_PLAINTEXT_ACTIVE.store(0, Ordering::SeqCst);
                            diag::log_line(&format!(
                                "hook_guardian: encrypt slot hook lost at 0x{slot_target:08x} — plaintext mute released, socket layer publishes OUT again"
                            ));
                        }
                    }
                }

                // Оконный насос `SendPacket`: окно из attach часто оказывается
                // заставкой, поэтому подмена ставится на главное окно, как
                // только оно появится, и переустанавливается при потере.
                #[cfg(target_arch = "x86")]
                {
                    let preferred = SEND_PUMP_PREFERRED.load(Ordering::SeqCst);
                    ensure_send_pump(preferred);
                }
            }
        }));

        // Само-проверка: перечитываем оба пролога и убеждаемся, что по адресам
        // тел стоит `jmp` именно на наши детуры. Ловит и промах базы, и
        // перезапись патча защитой клиента — иначе счётчики молчат без причины.
        let recv_patched = recv_hook
            .as_ref()
            .map(|hook| hook.verify_patched())
            .unwrap_or(false);
        let send_patched = send_hook
            .as_ref()
            .map(|hook| hook.verify_patched())
            .unwrap_or(false);
        diag::log_line(&format!(
            "engine_hook: patch verify recv={recv_patched} send={send_patched}"
        ));
        debug().note(&format!(
            "patch verify recv={recv_patched} send={send_patched}"
        ));

        // Проверка «двух копий»: IAT `l2.exe` может указывать на один образ,
        // а исполняться будет другой. Тогда хуки по телам молчат, хотя пролог
        // и патч выглядят корректно.
        let images = find_engine_images();
        let mut bases: Vec<String> = images.iter().map(|addr| format!("0x{addr:08x}")).collect();
        if bases.is_empty() {
            bases.push("none".to_owned());
        }
        diag::log_line(&format!(
            "engine_hook: engine images in memory (iat base=0x{base:08x}): {}",
            bases.join(", ")
        ));
        debug().note(&format!(
            "engine images: {} (iat=0x{base:08x})",
            bases.join(", ")
        ));

        // Прямое доказательство исполнения образа: поток, стартующий внутри
        // `Engine.dll`. Read-only, только чтение адреса старта (`INV-GL-40`).
        let engine_threads = find_engine_threads(base);
        if engine_threads.is_empty() {
            diag::log_line(
                "engine_hook: no thread starts inside Engine.dll image — образ может не исполняться",
            );
            debug().note("engine threads: none");
        } else {
            let listed: Vec<String> = engine_threads
                .iter()
                .map(|thread| format!("tid={} start=0x{:08x}", thread.tid, thread.start_address))
                .collect();
            diag::log_line(&format!(
                "engine_hook: {} thread(s) start inside Engine.dll: {}",
                engine_threads.len(),
                listed.join(", ")
            ));
            debug().note(&format!("engine threads: {}", listed.join(", ")));
        }

        // Сокетный слой: независимая линия диагностики. Ошибка отдельного
        // слота не мешает остальным и не отменяет уже поставленные body-хуки.
        let iat_hooks = install_iat_hooks(base);

        // GameCrypt: точная расшифровка на уровне движка. Хуки на thunk'ах
        // дают открытые пакеты в обоих направлениях с флагом `PKT_DECRYPTED`.
        let gamecrypt = match socket_vtables {
            Some((vtables, _)) => install_gamecrypt_hooks(base, vtables),
            None => GamecryptHooks {
                thunks: Vec::new(),
                encrypt_slot: false,
            },
        };

        // Зонды приёма: отвечают, какой `+0x74` живой и включена ли у объекта
        // крипта. Ставятся последними, потому что они только наблюдают.
        let recv_probes = match socket_vtables {
            Some((vtables, _)) => install_recv_probes(base, vtables),
            None => Vec::new(),
        };

        // Отправка Login-кадров: подмена ячейки `CAuthSocket+0x80`. Делается
        // отдельно от GameCrypt OUT (`CClientSocket+0x78`), потому что это
        // другое соединение со своим шифром.
        let auth_encrypt_slot = match socket_vtables {
            Some((vtables, _)) => {
                install_auth_encrypt_slot_hook(base, vtables.for_class(SocketClass::Auth))
            }
            None => None,
        };

        // Диагностика выбора сервера: пассивные хуки, поведение клиента не
        // меняют. Нужны, чтобы увидеть аргументы клиентского
        // `RequestServerLogin` и получить `this` объекта `UNetworkHandler`.
        let server_select_slots = install_server_select_hooks(&layout);

        diag::log_line(&format!(
            "engine_hook: install done in {}ms (body probes={}, iat hooks={}, gamecrypt thunks={}, gamecrypt enc_slot={}, recv probes={}, auth encrypt slot={}, server select={})",
            started.elapsed().as_millis(),
            body_hooks.len(),
            iat_hooks.len(),
            gamecrypt.thunks.len(),
            gamecrypt.encrypt_slot,
            recv_probes.len(),
            auth_encrypt_slot.is_some(),
            server_select_slots.len()
        ));

        // `S2-ER-03`: момент готовности хуков. Первые Login-кадры IN/OUT
        // сравниваются с ним, чтобы в журнале был виден зазор «хук → вход».
        HOOKS_READY_MS.store(now_ms(), Ordering::SeqCst);

        // Сигнализируем лаунчеру, что сканирование и установка хуков завершены
        let scan_complete_flag = crate::diag::log_path();
        if !scan_complete_flag.is_empty() {
            if let Some(parent) = std::path::Path::new(&scan_complete_flag).parent() {
                let flag_path = parent.join("scan_complete.flag");
                let _ = std::fs::File::create(&flag_path);
                diag::log_line(&format!(
                    "engine_hook: scan_complete.flag created at {}",
                    flag_path.display()
                ));
            }
        }

        let mut inline_hooks: Vec<(bool, InlineHook)> = Vec::new();
        if let Some(hook) = recv_hook {
            inline_hooks.push((true, hook));
        }
        if let Some(hook) = send_hook {
            inline_hooks.push((false, hook));
        }
        Ok(Self {
            hooks: inline_hooks,
            body_hooks,
            server_select_slots,
            iat_hooks,
            gamecrypt_thunks: gamecrypt.thunks,
            recv_probes,
            auth_encrypt_slot,
            base,
        })
    }

    /// База `Engine.dll` этого запуска.
    pub fn base(&self) -> u32 {
        self.base
    }

    /// Фактически работающие пути перехвата для маски способностей.
    ///
    /// Проверяет **живое** состояние патчей, а не факт попытки установки:
    /// защита клиента может вернуть пролог или слот IAT, и тогда события этого
    /// направления не придут (`S2-IF-07`, `INV-GL-09`).
    pub fn installed_hooks(&self) -> crate::backend::InstalledHooks {
        // IN: inline-хук тела приёма, обёртка/дешифр GameCrypt либо сокетный
        // слой (IAT `recv`); первый даёт открытые байты, последний — как есть.
        let packet_in = self
            .hooks
            .iter()
            .any(|(inbound, hook)| *inbound && hook.verify_patched())
            || self
                .gamecrypt_thunks
                .iter()
                .any(|(inbound, hook)| *inbound && hook.verify_patched())
            || self
                .recv_probes
                .iter()
                .any(ThunkHook::verify_patched)
            || self
                .iat_hooks
                .iter()
                .any(|hook| hook.inbound && hook.verify());
        // OUT: inline-хук отправки, шифр GameCrypt (thunk или ячейка vtable)
        // либо сокетный слой (IAT `send`/`sendto`/`WSASend`).
        let packet_out = self
            .hooks
            .iter()
            .any(|(inbound, hook)| !*inbound && hook.verify_patched())
            || self
                .gamecrypt_thunks
                .iter()
                .any(|(inbound, hook)| !*inbound && hook.verify_patched())
            || send_encrypt_slot_patched()
            || self
                .iat_hooks
                .iter()
                .any(|hook| !hook.inbound && hook.verify());
        crate::backend::InstalledHooks {
            packet_in,
            packet_out,
            // Канал `SendPacket` объявляется, когда готов хотя бы один поток:
            // игровой (`CClientSocket::Send` в мире) или авторизационный
            // (`CAuthSocket::Send` на входе). Оба требуют работающего drain в
            // игровом потоке (`S2-IF-05`, `S2-IF-06`).
            send_packet: send_path_ready() || login_send_path_ready(),
        }
    }

    /// Буфер входящих наблюдений (пакеты после приёма).
    pub fn ring_in(&self) -> Arc<PacketRing> {
        Arc::clone(RING_IN.get().expect("ring_in инициализирован в install"))
    }

    /// Буфер исходящих наблюдений.
    pub fn ring_out(&self) -> Arc<PacketRing> {
        Arc::clone(RING_OUT.get().expect("ring_out инициализирован в install"))
    }

    /// Сколько раз сработал детур приёма.
    pub fn recv_hits(&self) -> u64 {
        RECV_HITS.load(Ordering::Relaxed)
    }

    /// Сколько раз сработал детур отправки.
    pub fn send_hits(&self) -> u64 {
        SEND_HITS.load(Ordering::Relaxed)
    }

    /// Сколько раз сработал GameCrypt-дешифр (открытые IN-пакеты).
    pub fn gamecrypt_decrypt_hits(&self) -> u64 {
        debug().counters_gamecrypt_decrypt_hits()
    }

    /// Сколько раз сработал GameCrypt-шифр (открытые OUT-пакеты).
    pub fn gamecrypt_encrypt_hits(&self) -> u64 {
        debug().counters_gamecrypt_encrypt_hits()
    }

    /// Отмечает успешную публикацию кадра наблюдения в Pipe (шаг 5).
    pub fn record_published(&self, direction: Direction) {
        debug().record_published(direction);
    }

    /// Отмечает потерянное наблюдение: пакет не влез в кадр (шаг 5).
    pub fn record_lost(&self, direction: Direction) {
        debug().record_lost(direction);
    }

    /// Задаёт поколение сеанса, которым помечаются новые наблюдения в обоих
    /// буферах (шаг 6.2 плана 12). Вызывается потребителем при подключении.
    pub fn set_epoch(&self, epoch: u64) {
        self.ring_in().set_epoch(epoch);
        self.ring_out().set_epoch(epoch);
    }

    /// Снимает все установленные хуки: inline-хуки тел, IAT-хуки сокетного слоя
    /// и диагностические зонды. Восстанавливает оригинальные байты в Engine.dll.
    /// Вызывается при остановке адаптера по команде `Stop` из имени pipe, чтобы
    /// игровой клиент можно было освободить без перезапуска.
    ///
    /// Патчи снимаются при **замороженных потоках**: ни один поток игры не должен
    /// исполнять перезаписываемый пролог или `E9` thunk в момент записи. Тела и
    /// указатели оригиналов при этом **не обнуляются** — поток, вошедший в детур
    /// до восстановления байтов, обязан довести вызов до оригинала.
    pub fn uninstall(&mut self) {
        diag::log_line("engine_hook: uninstall begin");

        // Подписи тел собираем **до** заморозки: рост `Vec` требует кучи, а под
        // заморозкой это недопустимо.
        let body_labels: Vec<String> = self
            .body_hooks
            .iter()
            .map(|(label, _)| (*label).to_owned())
            .collect();

        let freezer = ThreadFreezer::suspend_all();
        let suspended = freezer.suspended();

        // Снимаем диагностические зонды тел
        for (_, hook) in &mut self.body_hooks {
            hook.uninstall();
        }
        self.body_hooks.clear();

        // Снимаем диагностику выбора сервера
        for (_, hook) in &mut self.server_select_slots {
            hook.restore();
        }
        self.server_select_slots.clear();

        // Снимаем inline-хуки приёма и отправки
        for (_, hook) in &mut self.hooks {
            hook.uninstall();
        }
        self.hooks.clear();

        // Восстанавливаем IAT-слоты сокетного слоя. Указатели трамплинов
        // (`IAT_TRAMPS`, `ORIG_SEND`, `ORIG_RECV`) не обнуляем: naked-детур,
        // проскочивший между возвратом слота и обнулением, обязан вызвать
        // оригинал, иначе пакет потеряется и клиент разойдётся по протоколу.
        for hook in &self.iat_hooks {
            hook.uninstall();
        }
        let iat_count = self.iat_hooks.len();

        // GameCrypt и зонды приёма — тоже thunk-хуки: без восстановления их
        // `E9` клиент остался бы с патченными байтами и вызывал бы наши
        // детуры, у которых уже обнулён `ORIG`. Считаем отказы без аллокаций,
        // а логируем после снятия заморозки.
        let mut gamecrypt_failed = 0_usize;
        for (_, hook) in &mut self.gamecrypt_thunks {
            if !hook.restore() {
                gamecrypt_failed += 1;
            }
        }
        self.gamecrypt_thunks.clear();
        if !restore_encrypt_slot_cell() {
            gamecrypt_failed += 1;
        }
        if let Some(hook) = &mut self.auth_encrypt_slot {
            if !hook.restore() {
                gamecrypt_failed += 1;
            }
        }
        self.auth_encrypt_slot = None;
        let mut recv_failed = 0_usize;
        for hook in &mut self.recv_probes {
            if !hook.restore() {
                recv_failed += 1;
            }
        }
        self.recv_probes.clear();
        // Адреса тел (`RECV_PROBE_*_BODY`) НЕ обнуляем: они указывают в
        // `Engine.dll` и остаются валидными, а поток, уже вошедший в детур до
        // восстановления `E9`, обязан довести вызов до тела. Обнуление здесь
        // заставило бы такой вызов вернуться без обработки кадра, и клиент
        // получил бы рассинхрон протокола.
        RECV_PLAINTEXT_ACTIVE.store(0, Ordering::SeqCst);
        SEND_PLAINTEXT_ACTIVE.store(0, Ordering::SeqCst);

        drop(freezer);

        // Заморозка снята — только теперь безопасно логировать.
        diag::log_line(&format!(
            "engine_hook: uninstall freezing threads suspended={suspended}"
        ));
        for label in body_labels {
            diag::log_line(&format!("engine_hook: uninstalled body probe {label}"));
        }
        diag::log_line(&format!("engine_hook: uninstalled {iat_count} iat hooks"));
        if gamecrypt_failed > 0 {
            diag::log_line(&format!(
                "engine_hook: gamecrypt thunk restore FAILED for {gamecrypt_failed} hook(s), patch stays active"
            ));
        }
        if recv_failed > 0 {
            diag::log_line(&format!(
                "engine_hook: recv probe thunk restore FAILED for {recv_failed} hook(s), patch stays active"
            ));
        }

        // Сбрасываем базу, чтобы повторная инициализация не считала её валидной
        ENGINE_BASE.store(0, Ordering::SeqCst);

        diag::log_line("engine_hook: uninstall done");
    }

    /// Подробный снимок диагностики перехвата (для лога `DebugHooks`).
    ///
    /// Перед счётчиками печатается состояние патчей на текущий момент: защита
    /// клиента может восстановить пролог или IAT после установки, и без
    /// повторной проверки это выглядело бы как «хук молчит без причины».
    pub fn debug_snapshot(&self) -> String {
        let recv_ok = self
            .hooks
            .iter()
            .any(|(inbound, hook)| *inbound && hook.verify_patched());
        let send_ok = self
            .hooks
            .iter()
            .any(|(inbound, hook)| !*inbound && hook.verify_patched());
        let iat: Vec<String> = self
            .iat_hooks
            .iter()
            .map(|hook| format!("0x{:08x}={}", hook.slot_addr, hook.verify()))
            .collect();
        let iat_text = if iat.is_empty() {
            "none".to_owned()
        } else {
            iat.join(",")
        };
        let body: Vec<String> = self
            .body_hooks
            .iter()
            .map(|(label, hook)| format!("{label}={}", hook.verify_patched()))
            .collect();
        let body_text = if body.is_empty() {
            "none".to_owned()
        } else {
            body.join(",")
        };
        let mut gamecrypt: Vec<String> = Vec::new();
        // Направление хранится рядом с хуком: при отказе дешифра шифр может
        // оказаться единственным, и индекс уже не фиксирован.
        if let Some((_, hook)) = self
            .gamecrypt_thunks
            .iter()
            .find(|(inbound, _)| *inbound)
        {
            gamecrypt.push(format!("dec={}", hook.verify_patched()));
        }
        if let Some((_, hook)) = self
            .gamecrypt_thunks
            .iter()
            .find(|(inbound, _)| !*inbound)
        {
            gamecrypt.push(format!("enc={}", hook.verify_patched()));
        } else if send_encrypt_slot_patched() {
            gamecrypt.push("enc_slot=true".to_owned());
        } else if SEND_SLOT_HOOK_TARGET.load(Ordering::SeqCst) != 0 {
            gamecrypt.push("enc_slot=false".to_owned());
        }
        if let Some(hook) = self.auth_encrypt_slot.as_ref() {
            gamecrypt.push(format!("auth_enc_slot={}", hook.verify_patched()));
        }
        let gamecrypt_text = if gamecrypt.is_empty() {
            "none".to_owned()
        } else {
            gamecrypt.join(",")
        };
        let recv_probes = if self.recv_probes.is_empty() {
            "none".to_owned()
        } else {
            self.recv_probes
                .iter()
                .enumerate()
                .map(|(index, hook)| format!("{index}={}", hook.verify_patched()))
                .collect::<Vec<_>>()
                .join(",")
        };
        // Канал отправки: активна ли подмена `WndProc`, честна ли маска и
        // сколько команд ещё ждёт игровой поток (`S2-IF-05`).
        let send_pump = format!(
            "active={} ready={} login_ready={} pending={}",
            SEND_PUMP_ACTIVE.load(Ordering::SeqCst),
            send_path_ready(),
            login_send_path_ready(),
            pending_send_commands()
        );
        let server_select = if self.server_select_slots.is_empty() {
            "none".to_owned()
        } else {
            self.server_select_slots
                .iter()
                .map(|(label, hook)| format!("{label}={}", hook.verify_patched()))
                .collect::<Vec<_>>()
                .join(",")
        };
        // Значения, извлечённые клиентом из `L2ParamStack` при вызове
        // `RequestServerLogin`. Печатаются, чтобы после хука было видно, что
        // именно пришло из стека и куда это легло.
        #[cfg(target_arch = "x86")]
        let login_values = {
            let first = SERVER_LOGIN_VALUE_GLOBALS[0].load(Ordering::SeqCst) as usize;
            let second = SERVER_LOGIN_VALUE_GLOBALS[1].load(Ordering::SeqCst) as usize;
            format!(
                "0x{:08x},0x{:08x}",
                read_u32_checked(first).unwrap_or(0),
                read_u32_checked(second).unwrap_or(0)
            )
        };
        #[cfg(not(target_arch = "x86"))]
        let login_values = "none".to_owned();
        // Живой объект `UNetworkHandler` ищется дважды: когда появился
        // auth-сокет (объект уже создан) и после первого вызова метода. Это
        // проверка, что автовход сможет найти объект без ручного щелчка.
        #[cfg(target_arch = "x86")]
        {
            if AUTH_SOCKET_CONTEXT.load(Ordering::SeqCst) != 0
                && !UNH_SCAN_LOGIN_DONE.swap(true, Ordering::SeqCst)
            {
                log_unh_instances("login");
            }
            if UNH_SCAN_HIT_PENDING.swap(false, Ordering::SeqCst)
                && !UNH_SCAN_HIT_DONE.swap(true, Ordering::SeqCst)
            {
                log_unh_instances("hit");
            }
        }
        format!(
            "patch now: body recv={recv_ok} send={send_ok} iat={iat_text} \
             gamecrypt={gamecrypt_text} recv_probes={recv_probes} probes={body_text} \
             server_select={server_select} hits={}/{}/{} unh_this=0x{:08x} engine_this=0x{:08x} \
             login_values={login_values} send_pump={send_pump}\n{}",
            SERVER_LOGIN_HITS.load(Ordering::Relaxed),
            NETWORK_QUEUE_HITS.load(Ordering::Relaxed),
            AUTH_SELECT_SUCCESS_HITS.load(Ordering::Relaxed),
            UNETWORKHANDLER_THIS.load(Ordering::Relaxed),
            GAME_ENGINE_THIS.load(Ordering::Relaxed),
            debug().snapshot()
        )
    }

    /// Сведения об установке хука (база, трамплины, прологи); печатаются один раз.
    pub fn install_notes(&self) -> String {
        debug().install_notes()
    }

    /// Снимает хуки, не оставляя детурам пути исполнения в никуда.
    ///
    /// Порядок важен: патчи снимаются при замороженных потоках, а указатели
    /// оригиналов **не обнуляются**. Поток, вошедший в детур до возврата байтов,
    /// обязан довести вызов до оригинала — иначе кадр `ReceivedRawPacket`/
    /// `SendRawBunch` теряется и клиент расходится по протоколу. Трамплины
    /// живут до конца процесса (см. [`InlineHook::uninstall`]).
    pub fn shutdown(&mut self) {
        diag::log_line(&format!(
            "engine_hook: shutdown begin recv_hits={} send_hits={} gamecrypt dec={} enc={}",
            self.recv_hits(),
            self.send_hits(),
            self.gamecrypt_decrypt_hits(),
            self.gamecrypt_encrypt_hits()
        ));
        // Сначала останавливаем стража и дожидаемся конца его текущего
        // прохода: иначе он увидит снятый патч как «LOST» и поставит хук
        // обратно уже после `uninstall`.
        GUARDIAN_STOP.store(1, Ordering::SeqCst);
        {
            let _iteration = GUARDIAN_ITERATION.lock().unwrap();
        }

        let freezer = ThreadFreezer::suspend_all();
        let suspended = freezer.suspended();

        // Возвращаем слоты IAT тем же проходом, что и остальные патчи.
        for hook in &self.iat_hooks {
            hook.uninstall();
        }

        // GameCrypt: возвращаем thunk'и — новые вызовы идут прямо в тело.
        // Адреса тел (`GAMECRYPT_*_ORIG`) не обнуляем: они указывают в
        // `Engine.dll` и остаются валидными, а детур после восстановления thunk
        // уже никогда не исполняется. Обнуление здесь создавало бы окно, в
        // котором вошедший детур не вызвал бы оригинал и клиент получил бы
        // пакет без расшифровки.
        // Результаты собираем без аллокаций, логируем после снятия заморозки.
        let mut gamecrypt_failed = 0_usize;
        for (_, hook) in &mut self.gamecrypt_thunks {
            if !hook.restore() {
                gamecrypt_failed += 1;
            }
        }
        if !restore_encrypt_slot_cell() {
            gamecrypt_failed += 1;
        }
        if let Some(hook) = &mut self.auth_encrypt_slot {
            if !hook.restore() {
                gamecrypt_failed += 1;
            }
        }
        // Зонды приёма снимаются после GameCrypt: они тоже thunk-хуки и должны
        // вернуть исходные `E9`, чтобы клиент продолжил работать без адаптера.
        let mut recv_failed = 0_usize;
        for hook in &mut self.recv_probes {
            if !hook.restore() {
                recv_failed += 1;
            }
        }
        // Обёртки сняты, значит сокетный слой снова единственный источник
        // IN-наблюдений (как и до установки). Сами адреса тел не обнуляем:
        // поток, вошедший в детур до восстановления `E9`, должен довести вызов
        // до тела, иначе кадр был бы потерян.
        RECV_PLAINTEXT_ACTIVE.store(0, Ordering::SeqCst);
        SEND_PLAINTEXT_ACTIVE.store(0, Ordering::SeqCst);
        for (_, hook) in &mut self.hooks {
            hook.uninstall();
        }
        for (_, hook) in &mut self.body_hooks {
            hook.uninstall();
        }
        for (_, hook) in &mut self.server_select_slots {
            hook.restore();
        }
        drop(freezer);

        // Заморозка снята — только теперь безопасно логировать.
        diag::log_line(&format!(
            "engine_hook: shutdown freezing threads suspended={suspended}"
        ));
        if gamecrypt_failed > 0 {
            diag::log_line(&format!(
                "engine_hook: gamecrypt thunk restore FAILED for {gamecrypt_failed} hook(s) at shutdown"
            ));
        }
        if recv_failed > 0 {
            diag::log_line(&format!(
                "engine_hook: recv probe thunk restore FAILED for {recv_failed} hook(s) at shutdown"
            ));
        }
        diag::log_line("engine_hook: shutdown done (hooks removed)");
    }
}

impl Drop for EngineBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl std::fmt::Debug for EngineBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineBridge")
            .field("base", &format_args!("0x{:08x}", self.base))
            .field("hooks", &self.hooks.len())
            .field("recv_hits", &self.recv_hits())
            .field("send_hits", &self.send_hits())
            .field("gamecrypt_decrypt_hits", &self.gamecrypt_decrypt_hits())
            .field("gamecrypt_encrypt_hits", &self.gamecrypt_encrypt_hits())
            .finish()
    }
}

/// Проверяет SHA-256 `l2.exe` и `Engine.dll` рядом с исполняемым файлом
/// (`INV-GL-09`, `03` §5.4). Несовпадение больше не блокирует работу: вызывающий
/// код переводит адаптер в адаптивный режим.
fn verify_profile() -> Result<(), EngineHookError> {
    let exe_dir = executable_dir();
    let l2 = format!("{exe_dir}\\l2.exe");
    let engine = format!("{exe_dir}\\Engine.dll");
    super::profile::verify_ls_x10(&l2, &engine)
        .map_err(|err| EngineHookError::ProfileMismatch(err.to_string()))
}

/// Фактический SHA-256 файла `Engine.dll` рядом с `l2.exe` (hex, нижний
/// регистр). Пустая строка, если файл недоступен. Служит ключом кэша адресов и
/// сигнатур, чтобы он инвалидировался при обновлении клиента.
fn engine_sha256_hex() -> String {
    let path = format!("{}\\Engine.dll", executable_dir());
    super::profile::sha256_file_hex(&path).unwrap_or_default()
}

/// Каталог исполняемого файла текущего процесса (`l2.exe`).
fn executable_dir() -> String {
    let mut buf = [0_u16; 1024];
    let len = unsafe { GetModuleFileNameW(ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return String::new();
    }
    let path = String::from_utf16_lossy(&buf[..len as usize]);
    match path.rfind('\\') {
        Some(pos) => path[..pos].to_owned(),
        None => String::new(),
    }
}

/// Проверяет, что по адресу тела стоит стандартный пролог MSVC, и фиксирует
/// прочитанные байты в диагностике.
fn check_prologue(addr: u32, rva: u32, direction: Direction) -> Result<(), EngineHookError> {
    let mut bytes = [0_u8; PROLOGUE_LEN];
    let mut read = 0_usize;
    let ok = unsafe {
        ReadProcessMemory(
            CURRENT_PROCESS,
            addr as *const c_void,
            bytes.as_mut_ptr() as *mut c_void,
            PROLOGUE_LEN,
            &mut read,
        )
    };
    if ok != 0 && read == PROLOGUE_LEN && looks_like_body(&bytes) {
        debug().record_prologue(direction, addr, &bytes);
        Ok(())
    } else {
        Err(EngineHookError::UnexpectedPrologue { rva })
    }
}

/// Детур приёма: `UNetConnection::ReceivedRawPacket(void* data, int len)`.
///
/// `this` приходит в `ecx`, `data` и `len` — явными аргументами. Копирует байты
/// в буфер (не блокируясь), затем вызывает оригинал.
unsafe extern "thiscall" fn hook_recv(this: *mut c_void, data: *mut u8, len: i32) {
    RECV_HITS.fetch_add(1, Ordering::Relaxed);
    debug().record_recv_entry();

    if len > 0 && !data.is_null() {
        let slice = unsafe { std::slice::from_raw_parts(data, len as usize) };
        debug().record_recv(this as usize, data as usize, len, slice, current_tid());
        let (packets, resynced) = assemble_chunk(slice);
        debug().record_assembled(packets.len(), resynced);
        // Когда обёртка `+0x74` уже доказала работу, IN-кадры публикует она.
        // Здесь флаг проверяется осознанно **без** метки обёртки: этот путь
        // вызывается изнутри неё, и TLS-условие отключило бы его навсегда,
        // если бы обёртка не смогла опубликовать ни одного кадра.
        if RECV_PLAINTEXT_ACTIVE.load(Ordering::SeqCst) == 0 {
            for packet in packets {
                if let Some(ring) = RING_IN.get()
                    && !ring.try_push(ObservedPacket::new(now_ms(), PKT_DECRYPTED, packet))
                {
                    debug().record_lost(Direction::In);
                }
            }
        }
    }

    let orig = ORIG_RECV.load(Ordering::SeqCst);
    if orig != 0 {
        let call: unsafe extern "thiscall" fn(*mut c_void, *mut u8, i32) =
            unsafe { std::mem::transmute(orig) };
        unsafe { call(this, data, len) };
    }
}

/// Детур отправки: `UNetConnection::SendRawBunch(FOutBunch& bunch, int merge)`.
///
/// Читает plaintext пакеты из `FOutBunch` до шифрования и публикует в `RING_OUT`.
/// Раскладка `FOutBunch`: первые байты — поток пакетов L2 (u16 len + opcode + payload),
/// как и на приёме после расшифровки. Нарезаем через `PacketAssembler` и пушим
/// в кольцо исходящих с флагом `PKT_DECRYPTED`.
/// 
/// ВАЖНО: Используем thiscall — как рабочий hook_recv. В этой сборке SendBunch использует thiscall.
unsafe extern "thiscall" fn hook_send(this: *mut c_void, bunch: *mut c_void, merge: i32) {
    SEND_HITS.fetch_add(1, Ordering::Relaxed);
    debug().record_send(this as usize, bunch as usize, merge, current_tid());

    // ВСЕГДА логируем первый вызов + каждый 100-й для диагностики
    static SEND_CALL_COUNT: AtomicU64 = AtomicU64::new(0);
    let call_num = SEND_CALL_COUNT.fetch_add(1, Ordering::Relaxed);
    if call_num == 1 || call_num % 100 == 0 {
        diag::log_line(&format!(
            "hook_send: call #{} this=0x{:08x} bunch=0x{:08x} merge={} | hook_send@0x{:08x}",
            call_num, this as usize, bunch as usize, merge, hook_send as usize
        ));
    }

    // Логируем адрес hook_send при первом вызове для сверки с InlineHook
    if call_num == 1 {
        diag::log_line(&format!(
            "hook_send: ENTERED! hook_send addr=0x{:08x}, this=0x{:08x}, bunch=0x{:08x}",
            hook_send as usize, this as usize, bunch as usize
        ));
    }

    // Читаем FOutBunch: ожидаем, что по указателю `bunch` лежит буфер с пакетами L2.
    // Формат: [u16 total_len][u8 opcode][payload...] — тот же, что и на входящем.
    // Снимаем до 4 КБ за раз (FOutBunch может содержать несколько пакетов).
    const MAX_BUNCH_READ: usize = 4096;
    if !bunch.is_null() {
        let mut buf = [0u8; MAX_BUNCH_READ];
        if read_bytes(bunch as u32, &mut buf) {
            // Логируем первые 64 байта для анализа структуры FOutBunch (первый вызов).
            static FIRST_SEND_LOGGED: AtomicU32 = AtomicU32::new(0);
            if FIRST_SEND_LOGGED.swap(1, Ordering::Relaxed) == 0 {
                let preview_len = buf.len().min(64);
                let hex: String = buf[..preview_len]
                    .iter()
                    .map(|b| format!("{:02x}", b))
                    .collect::<Vec<_>>()
                    .join(" ");
                let ascii: String = buf[..preview_len]
                    .iter()
                    .map(|&b| if b.is_ascii_graphic() { b as char } else { '.' })
                    .collect();
                diag::log_line(&format!(
                    "hook_send: FOutBunch@0x{:08x} first {} bytes: {} | {}",
                    bunch as usize, preview_len, hex, ascii
                ));
            }

            // Нарезаем на пакеты через общий накопитель (тот же, что для приёма).
            let (packets, resynced) = assemble_chunk(&buf);
            if !packets.is_empty() {
                debug().record_assembled(packets.len(), resynced);
                if let Some(ring) = RING_OUT.get() {
                    let tick = now_ms();
                    for packet in packets {
                        if packet.len() <= backend::max_observed_raw_len() {
                            let _ = ring.try_push(ObservedPacket::new(tick, PKT_DECRYPTED, packet));
                        } else {
                            debug().record_lost(Direction::Out);
                        }
                    }
                }
            } else if call_num % 100 == 0 {
                diag::log_line(&format!(
                    "hook_send: call #{} assembled 0 packets from {} bytes",
                    call_num,
                    buf.len()
                ));
            }
        } else if call_num % 100 == 0 {
            diag::log_line(&format!(
                "hook_send: call #{} read_bytes FAILED for bunch=0x{:08x}",
                call_num, bunch as usize
            ));
        }
    } else if call_num % 100 == 0 {
        diag::log_line(&format!("hook_send: call #{} bunch=NULL", call_num));
    }

    let orig = ORIG_SEND.load(Ordering::SeqCst);
    if orig != 0 {
        let call: unsafe extern "thiscall" fn(*mut c_void, *mut c_void, i32) =
            unsafe { std::mem::transmute(orig) };
        unsafe { call(this, bunch, merge) };
    }
}

/// Нарезает кусок потока на пакеты через общий накопитель хвоста.
///
/// Возвращает пары `(пакеты, была_рассинхронизация)`. При неудачном разборе
/// детур не должен падать, а `PacketAssembler` уже сбросил мусорный хвост.
fn assemble_chunk(chunk: &[u8]) -> (Vec<Vec<u8>>, bool) {
    let asm = ASSEMBLER.get_or_init(|| Mutex::new(packet::PacketAssembler::new()));
    match asm.try_lock() {
        Ok(mut guard) => match guard.push(chunk) {
            Ok(packets) => (packets, false),
            Err(_) => (Vec::new(), true),
        },
        // Накопитель занят другим потоком — это не рассинхронизация потока,
        // а пропуск наблюдения; не считаем за resync.
        Err(_) => (Vec::new(), false),
    }
}

/// Заморозка всех потоков процесса на время патча прологов.
///
/// `MinHook` делает то же самое (`MH_EnableHook`): ни один поток не должен
/// исполнять перезаписываемые байты. Собственный поток пропускается — иначе
/// получим самоблокировку.
///
/// **Порядок критичен.** Сначала потоки перечисляются и открываются
/// (`OpenThread`), и только потом усыпляются одним проходом без аллокаций.
/// Всё, что требует кучи (рост `Vec`, `format!`) или блокировок лога, делается
/// **до** первого `SuspendThread`: остановленный поток мог держать блокировку
/// кучи или мьютекс лога, и тогда наш поток завис бы навсегда (прогон `0.1.189`:
/// лог оборвался ровно на входе в заморозку).
///
/// По той же причине вызывающий код обязан **не логировать** между созданием
/// `ThreadFreezer` и его `drop`: см. [`EngineBridge`](super::runtime::EngineBridge)
/// — все сообщения о патчах пишутся после снятия заморозки.
struct ThreadFreezer {
    threads: Vec<isize>,
    /// Ошибки перечисления/усыпления: логируются после возобновления потоков,
    /// потому что под заморозкой запись в лог может встать на блокировке кучи.
    errors: Vec<String>,
}

impl ThreadFreezer {
    fn suspend_all() -> Self {
        let pid = unsafe { GetCurrentProcessId() };
        let self_tid = unsafe { GetCurrentThreadId() };

        // Шаг 1: перечислить и открыть handle'ы, пока потоки ещё исполняются.
        // Всё, что требует кучи (рост `Vec`, `format!`) или блокировок лога,
        // делается здесь. Собственные потоки адаптера пропускаются: они
        // исполняют наш код, и остановленный посреди `diag::log_line` поток
        // держал бы мьютекс лога, на котором завис бы следующий вызов
        // ([`register_own_thread`]).
        let mut handles = Vec::new();
        let mut errors: Vec<String> = Vec::new();

        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            errors.push(format!(
                "engine_hook: thread snapshot failed (INVALID_HANDLE_VALUE) err={err}"
            ));
        } else {
            let mut entry = ThreadEntry32 {
                dw_size: std::mem::size_of::<ThreadEntry32>() as u32,
                cnt_usage: 0,
                th32_thread_id: 0,
                th32_owner_process_id: 0,
                tp_base_pri: 0,
                tp_delta_pri: 0,
                dw_flags: 0,
            };
            if unsafe { Thread32First(snapshot, &mut entry) } != 0 {
                loop {
                    let belongs_here = entry.th32_owner_process_id == pid;
                    let tid = entry.th32_thread_id;
                    let skip = tid == self_tid || is_own_thread(tid);
                    if belongs_here && !skip {
                        let handle = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, tid) };
                        if handle != 0 {
                            handles.push(handle);
                        } else {
                            let err = unsafe { GetLastError() };
                            errors.push(format!(
                                "engine_hook: OpenThread tid={tid} failed err={err}"
                            ));
                        }
                    }
                    if unsafe { Thread32Next(snapshot, &mut entry) } == 0 {
                        break;
                    }
                }
            } else {
                let err = unsafe { GetLastError() };
                errors.push(format!(
                    "engine_hook: Thread32First returned FALSE err={err} (size={}, ожидалось 28)",
                    std::mem::size_of::<ThreadEntry32>()
                ));
            }
            unsafe { CloseHandle(snapshot) };
        }

        // Шаг 2: поднять флаг заморозки, чтобы собственные фоновые потоки
        // адаптера перестали аллоцировать, затем усыпить игровые потоки без
        // единой аллокации и без записи в лог.
        FREEZE_ACTIVE.store(1, Ordering::SeqCst);
        let mut suspended: Vec<isize> = Vec::with_capacity(handles.len());
        for handle in handles {
            let previous = unsafe { SuspendThread(handle) };
            if previous == u32::MAX {
                unsafe { CloseHandle(handle) };
            } else {
                suspended.push(handle);
            }
        }

        // Шаг 3: ошибки не логируем: под заморозкой запись в лог требует кучи,
        // а остановленный игровой поток мог держать блокировку кучи. Сообщаем
        // их в `Drop` уже после возобновления потоков.
        Self {
            threads: suspended,
            errors,
        }
    }

    /// Сколько потоков удалось приостановить.
    fn suspended(&self) -> usize {
        self.threads.len()
    }
}

impl Drop for ThreadFreezer {
    fn drop(&mut self) {
        for &handle in &self.threads {
            unsafe { ResumeThread(handle) };
            unsafe { CloseHandle(handle) };
        }
        // Потоки снова исполняются — снимаем флаг и только теперь логируем.
        FREEZE_ACTIVE.store(0, Ordering::SeqCst);
        {
            let _guard = FREEZE_WAKE_LOCK
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            FREEZE_WAKE.notify_all();
        }
        if !self.errors.is_empty() {
            let lines = std::mem::take(&mut self.errors);
            for line in &lines {
                diag::log_line(line);
            }
        }
    }
}
