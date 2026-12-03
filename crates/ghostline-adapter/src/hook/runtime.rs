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
//!   данным (`docs/stage1/07-static-results.md` §7.3, `09` §4.9).
//! - Приём: `ReceivedRawPacket(void*, int)` получает явные `(data, len)`, поэтому
//!   байты снимаются напрямую. **Но** не подтверждено, приходит ли туда уже
//!   расшифрованный текст (`ls-x10-hooks.md` T2б) — это выяснит первый живой
//!   прогон; пока фиксируем байты как есть.
//! - Отправка: раскладка `FOutBunch` **не снята** (`ls-x10-hooks.md` T2а).
//!   Поэтому детур отправки пока только считает попадания (доказывает, что
//!   адрес верен и внутренние вызовы идут в тело). Чтение plaintext добавим
//!   после подтверждения раскладки.

use super::debug::{DebugState, Direction};
use super::engine::{
    EngineLayout, EngineRvas, L2_IAT_SLOT0_RVA, L2_IAT_SLOT1_RVA, engine_base_from_iat,
    looks_like_body,
};
use super::events::{ObservedPacket, PacketRing};
use super::packet;
use super::{InlineHook, PROLOGUE_LEN};
use crate::diag;
use ghostline_proto::PKT_DECRYPTED;
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

const CURRENT_PROCESS: isize = -1;
const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
const THREAD_SUSPEND_RESUME: u32 = 0x0002;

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
    fn GetCurrentProcessId() -> u32;
    fn GetCurrentThreadId() -> u32;
    fn GetTickCount64() -> u64;
    fn ReadProcessMemory(
        process: isize,
        base: *const c_void,
        buffer: *mut c_void,
        size: usize,
        read: *mut usize,
    ) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> isize;
    fn Thread32First(snapshot: isize, entry: *mut ThreadEntry32) -> i32;
    fn Thread32Next(snapshot: isize, entry: *mut ThreadEntry32) -> i32;
    fn OpenThread(access: u32, inherit: i32, thread_id: u32) -> isize;
    fn SuspendThread(thread: isize) -> u32;
    fn ResumeThread(thread: isize) -> u32;
    fn CloseHandle(handle: isize) -> i32;
    fn GetLastError() -> u32;
}

const INVALID_HANDLE_VALUE: isize = -1;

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

/// Оригинальные точки входа, снятые трамплином. `0` — хук не активен.
static ORIG_SEND: AtomicUsize = AtomicUsize::new(0);
static ORIG_RECV: AtomicUsize = AtomicUsize::new(0);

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

/// База `l2.exe`: `GetModuleHandleW(NULL)` возвращает HMODULE основного
/// исполняемого файла.
fn l2_exe_base() -> u32 {
    unsafe { GetModuleHandleW(ptr::null()) as u32 }
}

/// Выводит базу `Engine.dll` из двух слотов IAT `l2.exe` (`07` §7.3).
///
/// Слоты IAT заданы как RVA внутри `l2.exe` (постоянны при ASLR) и берутся как
/// смещения от базы образа `l2.exe`.
pub fn resolve_engine_base() -> Result<u32, EngineHookError> {
    let l2_base = l2_exe_base();
    diag::log_line(&format!("engine_hook: l2.exe base = 0x{l2_base:08x}"));
    let slot0 = read_u32(l2_base.wrapping_add(L2_IAT_SLOT0_RVA))
        .map_err(|code| {
            diag::log_line(&format!("engine_hook: IAT slot0 read failed code={code}"));
            EngineHookError::IatRead { slot: "slot0", code }
        })?;
    let slot1 = read_u32(l2_base.wrapping_add(L2_IAT_SLOT1_RVA))
        .map_err(|code| {
            diag::log_line(&format!("engine_hook: IAT slot1 read failed code={code}"));
            EngineHookError::IatRead { slot: "slot1", code }
        })?;
    diag::log_line(&format!(
        "engine_hook: IAT slot0=0x{slot0:08x} slot1=0x{slot1:08x}"
    ));
    engine_base_from_iat(slot0, slot1).ok_or_else(|| {
        diag::log_line(
            "engine_hook: IAT slots unresolved or mismatched — engine base unknown",
        );
        EngineHookError::BaseUnresolved
    })
}

/// Установленный бэкенд Варианта A: живые хуки и их буферы.
///
/// Пока объект жив, детуры активны. [`shutdown`](Self::shutdown) снимает хуки и
/// обнуляет `orig`-указатели; `Drop` делает то же самое.
pub struct EngineBridge {
    hooks: Vec<InlineHook>,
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

        if let Err(err) = verify_profile() {
            diag::log_line(&format!("engine_hook: profile check failed: {err}"));
            return Err(err);
        }
        diag::log_line("engine_hook: profile OK (l2.exe + Engine.dll SHA-256 matched)");

        let base = resolve_engine_base()?;
        let layout = EngineLayout::new(base).ok_or(EngineHookError::BaseUnresolved)?;
        diag::log_line(&format!("engine_hook: engine base = 0x{base:08x}"));
        debug().note(&format!("base=0x{base:08x}"));

        let recv_addr = layout.received_raw_packet();
        let send_addr = layout.body(EngineRvas::SEND_RAW_BUNCH);

        check_prologue(recv_addr, EngineRvas::RECEIVED_RAW_PACKET, Direction::In)?;
        check_prologue(send_addr, EngineRvas::SEND_RAW_BUNCH, Direction::Out)?;
        diag::log_line(&format!(
            "engine_hook: prologues OK recv=0x{recv_addr:08x} send=0x{send_addr:08x}"
        ));

        // Буферы нужны детурам до их установки и общие для всех установок.
        let _ = RING_IN.get_or_init(|| Arc::new(PacketRing::with_capacity(4096)));
        let _ = RING_OUT.get_or_init(|| Arc::new(PacketRing::with_capacity(4096)));

        let freezer = ThreadFreezer::suspend_all();
        diag::log_line(&format!(
            "engine_hook: {} threads suspended for patching",
            freezer.suspended()
        ));
        debug().note(&format!("suspended_threads={}", freezer.suspended()));

        let recv_hook =
            unsafe { InlineHook::install(recv_addr as usize, hook_recv as *const () as usize) }
                .map_err(EngineHookError::HookFailed)?;
        ORIG_RECV.store(recv_hook.trampoline() as usize, Ordering::SeqCst);
        diag::log_line(&format!(
            "engine_hook: recv hooked trampoline=0x{:08x}",
            recv_hook.trampoline() as usize
        ));
        debug().note(&format!("recv trampoline=0x{:08x}", recv_hook.trampoline() as usize));

        let send_hook =
            unsafe { InlineHook::install(send_addr as usize, hook_send as *const () as usize) }
                .map_err(EngineHookError::HookFailed)?;
        ORIG_SEND.store(send_hook.trampoline() as usize, Ordering::SeqCst);
        diag::log_line(&format!(
            "engine_hook: send hooked trampoline=0x{:08x}",
            send_hook.trampoline() as usize
        ));
        debug().note(&format!("send trampoline=0x{:08x}", send_hook.trampoline() as usize));

        drop(freezer); // возобновляем потоки после обоих патчей

        // Само-проверка: перечитываем оба пролога и убеждаемся, что по адресам
        // тел стоит `jmp` именно на наши детуры. Ловит и промах базы, и
        // перезапись патча защитой клиента — иначе счётчики молчат без причины.
        let recv_patched = recv_hook.verify_patched();
        let send_patched = send_hook.verify_patched();
        diag::log_line(&format!(
            "engine_hook: patch verify recv={recv_patched} send={send_patched}"
        ));
        debug().note(&format!(
            "patch verify recv={recv_patched} send={send_patched}"
        ));

        diag::log_line(&format!(
            "engine_hook: install done in {}ms",
            started.elapsed().as_millis()
        ));

        Ok(Self {
            hooks: vec![recv_hook, send_hook],
            base,
        })
    }

    /// База `Engine.dll` этого запуска.
    pub fn base(&self) -> u32 {
        self.base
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

    /// Подробный снимок диагностики перехвата (для лога `DebugHooks`).
    pub fn debug_snapshot(&self) -> String {
        debug().snapshot()
    }

    /// Сведения об установке хука (база, трамплины, прологи); печатаются один раз.
    pub fn install_notes(&self) -> String {
        debug().install_notes()
    }

    /// Снимает хуки и запрещает детурам вызывать трамплин.
    pub fn shutdown(&mut self) {
        diag::log_line(&format!(
            "engine_hook: shutdown begin recv_hits={} send_hits={}",
            self.recv_hits(),
            self.send_hits()
        ));
        ORIG_SEND.store(0, Ordering::SeqCst);
        ORIG_RECV.store(0, Ordering::SeqCst);
        let freezer = ThreadFreezer::suspend_all();
        for hook in &mut self.hooks {
            hook.uninstall();
        }
        drop(freezer);
        diag::log_line("engine_hook: shutdown done (hooks removed, threads resumed)");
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
            .finish()
    }
}

/// Проверяет SHA-256 `l2.exe` и `Engine.dll` рядом с исполняемым файлом
/// (`INV-GL-09`, `03` §5.4). При несовпадении хуки не ставятся.
fn verify_profile() -> Result<(), EngineHookError> {
    let exe_dir = executable_dir();
    let l2 = format!("{exe_dir}\\l2.exe");
    let engine = format!("{exe_dir}\\Engine.dll");
    super::profile::verify_ls_x10(&l2, &engine)
        .map_err(|err| EngineHookError::ProfileMismatch(err.to_string()))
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

    if len > 0 && !data.is_null() {
        let slice = unsafe { std::slice::from_raw_parts(data, len as usize) };
        debug().record_recv(this as usize, data as usize, len, slice, current_tid());
        let (packets, resynced) = assemble_chunk(slice);
        debug().record_assembled(packets.len(), resynced);
        for packet in packets {
            if let Some(ring) = RING_IN.get()
                && !ring.try_push(ObservedPacket::new(now_ms(), PKT_DECRYPTED, packet))
            {
                debug().record_lost(Direction::In);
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
/// Раскладка `FOutBunch` пока не снята, поэтому plaintext не читаем: детур
/// только считает попадания, а затем вызывает оригинал. Этого достаточно, чтобы
/// доказать, что адрес тела верен и внутренние вызовы идут в него; чтение
/// байтов добавится после подтверждения раскладки (`ls-x10-hooks.md` T2а).
unsafe extern "thiscall" fn hook_send(this: *mut c_void, bunch: *mut c_void, merge: i32) {
    SEND_HITS.fetch_add(1, Ordering::Relaxed);
    debug().record_send(this as usize, bunch as usize, merge, current_tid());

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
struct ThreadFreezer {
    threads: Vec<isize>,
}

impl ThreadFreezer {
    fn suspend_all() -> Self {
        let pid = unsafe { GetCurrentProcessId() };
        let self_tid = unsafe { GetCurrentThreadId() };
        let mut threads = Vec::new();

        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            diag::log_line(&format!(
                "engine_hook: thread snapshot failed (INVALID_HANDLE_VALUE) err={err}"
            ));
            return Self { threads };
        }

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
                let is_self = entry.th32_thread_id == self_tid;
                if belongs_here && !is_self {
                    let handle = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32_thread_id) };
                    if handle != 0 {
                        let previous = unsafe { SuspendThread(handle) };
                        if previous == u32::MAX {
                            let err = unsafe { GetLastError() };
                            diag::log_line(&format!(
                                "engine_hook: SuspendThread tid={} failed err={err}",
                                entry.th32_thread_id
                            ));
                            unsafe { CloseHandle(handle) };
                        } else {
                            threads.push(handle);
                        }
                    } else {
                        let err = unsafe { GetLastError() };
                        diag::log_line(&format!(
                            "engine_hook: OpenThread tid={} failed err={err}",
                            entry.th32_thread_id
                        ));
                    }
                }
                if unsafe { Thread32Next(snapshot, &mut entry) } == 0 {
                    break;
                }
            }
        } else {
            let err = unsafe { GetLastError() };
            diag::log_line(&format!(
                "engine_hook: Thread32First returned FALSE err={err} \
                 (size={}, ожидалось 28)",
                std::mem::size_of::<ThreadEntry32>()
            ));
        }

        unsafe { CloseHandle(snapshot) };
        Self { threads }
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
    }
}
