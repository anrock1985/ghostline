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
    BODY_PROBES, ENGINE_IMAGE_SIZE, EngineLayout, EngineRvas, L2_IAT_SLOT0_RVA, L2_IAT_SLOT1_RVA,
    engine_base_from_iat, looks_like_body,
};
use super::events::{ObservedPacket, PacketRing};
use super::imports::{ImageMemory, find_import_slot};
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
const PAGE_READWRITE: u32 = 0x04;
const MEM_COMMIT: u32 = 0x1000;
/// Верхняя граница пользовательского адресного пространства 32-битного процесса.
const USER_SPACE_END: usize = 0x8000_0000;

/// Минимальные поля `MEMORY_BASIC_INFORMATION` (32-битная раскладка).
#[repr(C)]
#[derive(Clone, Copy)]
struct MemoryBasicInformation {
    base_address: usize,
    allocation_base: usize,
    allocation_protect: u32,
    region_size: usize,
    state: u32,
    protect: u32,
    kind: u32,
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
    fn WriteProcessMemory(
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
    fn VirtualQuery(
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

/// Трамплины диагностических зондов тел `Engine.dll` (позиция — индекс в
/// [`BODY_PROBES`]). Зонд попадает в `jmp dword ptr [BODY_TRAMPS + idx*4]`,
/// поэтому таблица обязана жить всё время процесса.
#[cfg(target_arch = "x86")]
static BODY_TRAMPS: [AtomicUsize; BODY_PROBES.len()] =
    [const { AtomicUsize::new(0) }; BODY_PROBES.len()];

/// Записывает попадание в зонд тела из naked-детура.
///
/// Вызывается из горячего пути: только атомарный инкремент в
/// [`DebugState::record_body_hit`], без блокировок и форматирования
/// (`INV-GL-11`).
#[cfg(target_arch = "x86")]
extern "C" fn record_body_probe(index: usize) {
    debug().record_body_hit(index);
}

/// Генерирует naked-детур зонда: сохраняет регистры и флаги, учитывает
/// попадание и переходит в трамплин (оригинальный пролог + возврат в тело).
///
/// Соглашение вызова не нарушается: `pushad`/`popad` и `push`/`add esp,4`
/// сбалансированы, а трамплин исполняет тот же пролог, что и тело. Поэтому
/// аргументы и `this` доходят до оригинала без изменений.
#[cfg(target_arch = "x86")]
macro_rules! body_probe_detour {
    ($name:ident, $index:literal) => {
        #[unsafe(naked)]
        #[allow(unsafe_op_in_unsafe_fn)]
        extern "C" fn $name() {
            core::arch::naked_asm!(
                "pushfd",
                "pushad",
                "push {index}",
                "call {record}",
                "add esp, 4",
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

/// Адрес naked-детура зонда по индексу в [`BODY_PROBES`] (`0` — вне диапазона).
#[cfg(target_arch = "x86")]
fn body_probe_detour(index: usize) -> usize {
    match index {
        0 => body_probe0 as *const () as usize,
        1 => body_probe1 as *const () as usize,
        2 => body_probe2 as *const () as usize,
        3 => body_probe3 as *const () as usize,
        4 => body_probe4 as *const () as usize,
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

/// Оригиналы сокетного слоя (подмена слотов IAT `Engine.dll`).
/// Отдельная линия диагностики: она работает, даже если тела `Engine.dll`
/// окажутся не на живом пути.
static IAT_ORIG_RECV: AtomicUsize = AtomicUsize::new(0);
static IAT_ORIG_SEND: AtomicUsize = AtomicUsize::new(0);
static IAT_ORIG_SELECT: AtomicUsize = AtomicUsize::new(0);
static IAT_ORIG_ASYNC_SELECT: AtomicUsize = AtomicUsize::new(0);

/// Подменённый слот импорта: адрес ячейки IAT и исходный указатель.
struct IatHook {
    slot_addr: u32,
    original: usize,
    detour: usize,
}

impl IatHook {
    /// Находит слот `ws2_32!function` в образе `Engine.dll` и подменяет
    /// указатель на `detour`.
    ///
    /// Исходный указатель публикуется в `orig_slot` **до** записи в IAT:
    /// иначе первый же вызов детура мог бы увидеть `orig=0` и вернуть ошибку
    /// игре. При неудаче `orig_slot` сбрасывается обратно.
    fn install(
        engine_base: u32,
        function: &str,
        detour: usize,
        orig_slot: &AtomicUsize,
    ) -> Option<Self> {
        let image = ProcessImage { base: engine_base };
        let slot_rva = find_import_slot(&image, "ws2_32.dll", function)?;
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

/// Детур `ws2_32!recv`: считает вызовы и объём, байты не публикует
/// (на этом слое поток ещё зашифрован). Вызывает оригинал.
unsafe extern "system" fn iat_recv(socket: usize, buf: *mut u8, len: i32, flags: i32) -> i32 {
    let orig = IAT_ORIG_RECV.load(Ordering::SeqCst);
    if orig == 0 {
        return -1;
    }
    let call: unsafe extern "system" fn(usize, *mut u8, i32, i32) -> i32 =
        unsafe { std::mem::transmute(orig) };
    let received = unsafe { call(socket, buf, len, flags) };
    debug().record_iat_recv(received);
    received
}

/// Детур `ws2_32!send`: считает вызовы и объём, затем вызывает оригинал.
unsafe extern "system" fn iat_send(socket: usize, buf: *const u8, len: i32, flags: i32) -> i32 {
    let orig = IAT_ORIG_SEND.load(Ordering::SeqCst);
    if orig == 0 {
        return -1;
    }
    let call: unsafe extern "system" fn(usize, *const u8, i32, i32) -> i32 =
        unsafe { std::mem::transmute(orig) };
    let sent = unsafe { call(socket, buf, len, flags) };
    debug().record_iat_send(sent);
    sent
}

/// Детур `ws2_32!select`: только счётчик живого сетевого цикла.
unsafe extern "system" fn iat_select(
    nfds: i32,
    readfds: *mut c_void,
    writefds: *mut c_void,
    exceptfds: *mut c_void,
    timeout: *const c_void,
) -> i32 {
    let orig = IAT_ORIG_SELECT.load(Ordering::SeqCst);
    if orig == 0 {
        return -1;
    }
    let call: unsafe extern "system" fn(
        i32,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *const c_void,
    ) -> i32 = unsafe { std::mem::transmute(orig) };
    debug().record_iat_select();
    unsafe { call(nfds, readfds, writefds, exceptfds, timeout) }
}

/// Детур `ws2_32!WSAAsyncSelect`: счётчик регистрации сокета на окно.
unsafe extern "system" fn iat_async_select(
    socket: usize,
    window: *mut c_void,
    message: u32,
    events: i32,
) -> i32 {
    let orig = IAT_ORIG_ASYNC_SELECT.load(Ordering::SeqCst);
    if orig == 0 {
        return -1;
    }
    let call: unsafe extern "system" fn(usize, *mut c_void, u32, i32) -> i32 =
        unsafe { std::mem::transmute(orig) };
    debug().record_iat_async_select();
    unsafe { call(socket, window, message, events) }
}

/// Ставит диагностические хуки на сокетные импорты `Engine.dll`.
///
/// Это независимая от тел линия наблюдения: если сокетный слой считает
/// вызовы, а тела `ReceivedRawPacket`/`SendRawBunch` молчат, значит адреса
/// тел не на живом пути. Ошибка отдельного слота не фатальна — остальные
/// продолжают работать, а в лог попадает причина.
fn install_iat_hooks(engine_base: u32) -> Vec<IatHook> {
    [
        ("recv", iat_recv as *const () as usize, &IAT_ORIG_RECV),
        ("send", iat_send as *const () as usize, &IAT_ORIG_SEND),
        ("select", iat_select as *const () as usize, &IAT_ORIG_SELECT),
        (
            "WSAAsyncSelect",
            iat_async_select as *const () as usize,
            &IAT_ORIG_ASYNC_SELECT,
        ),
    ]
    .into_iter()
    .filter_map(|(function, detour, orig_slot)| {
        let Some(hook) = IatHook::install(engine_base, function, detour, orig_slot) else {
            diag::log_line(&format!(
                "engine_hook: IAT {function} slot not found — слой {function} отключён"
            ));
            return None;
        };
        diag::log_line(&format!(
            "engine_hook: IAT {function} hooked slot=0x{:08x} orig=0x{:08x}",
            hook.slot_addr, hook.original
        ));
        debug().note(&format!(
            "IAT {function} slot=0x{:08x} orig=0x{:08x}",
            hook.slot_addr, hook.original
        ));
        Some(hook)
    })
    .collect()
}

/// Множество установок зондов тел и их провал.
///
/// Возвращает установленные хуки; для каждого тела печатает, поставлен ли зонд
/// или почему нет. Недоступность одного тела не отменяет остальные: цель линии
/// — увидеть, какое из тел на живом пути, а не упасть на первом промахе.
fn install_body_probes(layout: &EngineLayout) -> Vec<(&'static str, InlineHook)> {
    let mut hooks = Vec::new();
    for (index, probe) in BODY_PROBES.iter().enumerate() {
        let addr = layout.body(probe.rva);
        let detour = body_probe_detour(index);
        if detour == 0 {
            continue;
        }
        let hook = match unsafe { InlineHook::install(addr as usize, detour) } {
            Ok(hook) => hook,
            Err(err) => {
                diag::log_line(&format!(
                    "engine_hook: body probe {} rva=0x{:x} not hooked: {err:?}",
                    probe.label, probe.rva
                ));
                debug().note(&format!("body probe {} not hooked: {err:?}", probe.label));
                continue;
            }
        };
        #[cfg(target_arch = "x86")]
        BODY_TRAMPS[index].store(hook.trampoline() as usize, Ordering::SeqCst);
        diag::log_line(&format!(
            "engine_hook: body probe {} rva=0x{:x} addr=0x{addr:08x} trampoline=0x{:08x}",
            probe.label,
            probe.rva,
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

/// Ищет все загруженные копии образа `Engine.dll` по сигнатуре PE32 и
/// `SizeOfImage`.
///
/// Проверяет гипотезу «в памяти две копии»: клиент может исполнять одну, а
/// IAT `l2.exe` указывать на другую. Если найдено больше одной, координаты
/// хуков надо брать из исполняемой копии, а не из IAT.
fn find_engine_images() -> Vec<u32> {
    let mut images = Vec::new();
    let mut checked: Vec<usize> = Vec::new();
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
        if executable && !checked.contains(&allocation_base) {
            checked.push(allocation_base);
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

/// Выводит базу `Engine.dll` из двух слотов IAT `l2.exe` (`07` §7.3).
///
/// Слоты IAT заданы как RVA внутри `l2.exe` (постоянны при ASLR) и берутся как
/// смещения от базы образа `l2.exe`.
pub fn resolve_engine_base() -> Result<u32, EngineHookError> {
    let l2_base = l2_exe_base();
    diag::log_line(&format!("engine_hook: l2.exe base = 0x{l2_base:08x}"));
    let slot0 = read_u32(l2_base.wrapping_add(L2_IAT_SLOT0_RVA)).map_err(|code| {
        diag::log_line(&format!("engine_hook: IAT slot0 read failed code={code}"));
        EngineHookError::IatRead {
            slot: "slot0",
            code,
        }
    })?;
    let slot1 = read_u32(l2_base.wrapping_add(L2_IAT_SLOT1_RVA)).map_err(|code| {
        diag::log_line(&format!("engine_hook: IAT slot1 read failed code={code}"));
        EngineHookError::IatRead {
            slot: "slot1",
            code,
        }
    })?;
    diag::log_line(&format!(
        "engine_hook: IAT slot0=0x{slot0:08x} slot1=0x{slot1:08x}"
    ));
    engine_base_from_iat(slot0, slot1).ok_or_else(|| {
        diag::log_line("engine_hook: IAT slots unresolved or mismatched — engine base unknown");
        EngineHookError::BaseUnresolved
    })
}

/// Установленный бэкенд Варианта A: живые хуки и их буферы.
///
/// Пока объект жив, детуры активны. [`shutdown`](Self::shutdown) снимает хуки и
/// обнуляет `orig`-указатели; `Drop` делает то же самое.
pub struct EngineBridge {
    hooks: Vec<InlineHook>,
    /// Диагностические зонды тел `Engine.dll` (имя для лога + хук). Только
    /// счётчик попаданий; в [`BODY_PROBES`] нет поля хука, поэтому имя хранится
    /// рядом.
    body_hooks: Vec<(&'static str, InlineHook)>,
    /// Диагностические хуки сокетного слоя (подмена IAT `Engine.dll`).
    iat_hooks: Vec<IatHook>,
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
        debug().note(&format!(
            "recv trampoline=0x{:08x}",
            recv_hook.trampoline() as usize
        ));

        let send_hook =
            unsafe { InlineHook::install(send_addr as usize, hook_send as *const () as usize) }
                .map_err(EngineHookError::HookFailed)?;
        ORIG_SEND.store(send_hook.trampoline() as usize, Ordering::SeqCst);
        diag::log_line(&format!(
            "engine_hook: send hooked trampoline=0x{:08x}",
            send_hook.trampoline() as usize
        ));
        debug().note(&format!(
            "send trampoline=0x{:08x}",
            send_hook.trampoline() as usize
        ));

        // Диагностические зонды остальных тел ставятся тем же замороженным
        // проходом, что и функциональные хуки. Они только считают попадания и
        // не читают данные (`INV-GL-40`).
        let body_hooks = install_body_probes(&layout);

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

        // Сокетный слой: независимая линия диагностики. Ошибка отдельного
        // слота не мешает остальным и не отменяет уже поставленные body-хуки.
        let iat_hooks = install_iat_hooks(base);

        diag::log_line(&format!(
            "engine_hook: install done in {}ms (body probes={}, iat hooks={})",
            started.elapsed().as_millis(),
            body_hooks.len(),
            iat_hooks.len()
        ));

        Ok(Self {
            hooks: vec![recv_hook, send_hook],
            body_hooks,
            iat_hooks,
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
    ///
    /// Перед счётчиками печатается состояние патчей на текущий момент: защита
    /// клиента может восстановить пролог или IAT после установки, и без
    /// повторной проверки это выглядело бы как «хук молчит без причины».
    pub fn debug_snapshot(&self) -> String {
        let recv_ok = self.hooks.first().is_some_and(InlineHook::verify_patched);
        let send_ok = self.hooks.get(1).is_some_and(InlineHook::verify_patched);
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
        format!(
            "patch now: body recv={recv_ok} send={send_ok} iat={iat_text} probes={body_text}\n{}",
            debug().snapshot()
        )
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
        // Сначала возвращаем слоты IAT, чтобы новые вызовы шли в оригинал, и
        // только потом обнуляем указатели: детур не должен увидеть `orig=0`.
        for hook in &self.iat_hooks {
            hook.uninstall();
        }
        IAT_ORIG_RECV.store(0, Ordering::SeqCst);
        IAT_ORIG_SEND.store(0, Ordering::SeqCst);
        IAT_ORIG_SELECT.store(0, Ordering::SeqCst);
        IAT_ORIG_ASYNC_SELECT.store(0, Ordering::SeqCst);

        ORIG_SEND.store(0, Ordering::SeqCst);
        ORIG_RECV.store(0, Ordering::SeqCst);
        let freezer = ThreadFreezer::suspend_all();
        for hook in &mut self.hooks {
            hook.uninstall();
        }
        for (_, hook) in &mut self.body_hooks {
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
    debug().record_recv_entry();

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
                    let handle =
                        unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32_thread_id) };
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
