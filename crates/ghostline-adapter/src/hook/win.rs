//! Реализация inline-перехвата через трамплин (только `windows`).

use super::{PROLOGUE_LEN, encode_jmp_rel32, prologue_matches};
use crate::diag;
use std::ffi::c_void;

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const TRAMPOLINE_SIZE: usize = PROLOGUE_LEN + 5;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualAlloc(addr: *mut c_void, size: usize, alloc_type: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
    fn VirtualProtect(addr: *mut c_void, size: usize, new: u32, old: *mut u32) -> i32;
    fn FlushInstructionCache(process: isize, addr: *const c_void, size: usize) -> i32;
    fn GetCurrentProcess() -> isize;
}

/// Ошибка установки перехвата. Все варианты — безопасный отказ: хук не встал,
/// код игры остался нетронутым.
#[derive(Debug, PartialEq, Eq)]
pub enum HookError {
    /// По адресу цели нет стандартного пролога MSVC — хук не поставлен.
    UnexpectedPrologue,
    /// Не удалось выделить исполняемую память под трамплин.
    TrampolineAlloc,
    /// Не удалось изменить защиту страницы цели.
    ProtectFailed,
}

/// Установленный перехват: оригинальный пролог перенесён в трамплин, на входе
/// функции стоит `jmp` на детур.
pub struct InlineHook {
    target: *mut u8,
    detour: *mut u8,
    effective_detour: *mut u8,  // реальный адрес прыжка (near stub или оригинальный detour)
    trampoline: *mut u8,
    original: [u8; PROLOGUE_LEN],
    active: bool,
}

impl InlineHook {
    /// Адрес цели хука (куда был записан jmp).
    pub fn target(&self) -> *mut u8 {
        self.target
    }
    
    /// Адрес оригинального детура.
    pub fn detour(&self) -> *mut u8 {
        self.detour
    }
    
    /// Эффективный адрес прыжка (near stub или detour).
    pub fn effective_detour(&self) -> *mut u8 {
        self.effective_detour
    }
}

// Указатели живут в адресном пространстве процесса-клиента на протяжении
// времени жизни хука; доступ к полям — read-only после установки.
unsafe impl Send for InlineHook {}
unsafe impl Sync for InlineHook {}

impl InlineHook {
    /// Ставит `jmp` с адреса `target` на `detour`, сохранив оригинальный пролог
    /// в трамплине. Требует, чтобы по `target` был стандартный пролог MSVC.
    ///
    /// # Safety
    ///
    /// `target` должен указывать на начало реальной функции в исполняемой
    /// памяти; `detour` — на корректный детур с тем же соглашением о вызове.
    /// Проверяет, помещается ли относительный прыжок в 32 бита со знаком.
    /// Используем консервативный порог 512 МБ вместо полных 2 ГБ для надежности
    /// cross-module хуков (rel32 кодируется со знаком, граничные случаи могут
    /// давать некорректный код прыжка).
    fn rel32_fits(from: usize, to: usize) -> bool {
        const MAX_REL32_DISTANCE: usize = 512 * 1024 * 1024; // 512 МБ
        let diff = to.max(from) - to.min(from);
        diff <= MAX_REL32_DISTANCE
    }

    /// Выделяет "near stub" рядом с target для дальнего прыжка к detour.
    /// Stub делает: push ecx; mov eax, detour_addr; pop ecx; jmp eax  (9 байт: 51 B8 xx xx xx xx 59 FF E0)
    /// Это сохраняет ECX (this для thiscall) и стек для перехода к детуру.
    /// 
    /// ВАЖНО: VirtualAlloc с конкретным адресом может вернуть другой адрес.
    /// Мы проверяем, что возвращённый адрес находится в пределах ±1GB от target,
    /// иначе освобождаем и пробуем следующий адрес.
    /// x86 rel32 jump поддерживает ±2GB, поэтому используем ±1GB запас.
    unsafe fn alloc_near_stub(target: usize, detour: usize) -> Result<*mut u8, HookError> {
        const SEARCH_RANGE: usize = 1024 * 1024 * 1024; // ±1GB для rel32 (x86 поддерживает ±2GB)
        
        let start = target.saturating_sub(1024 * 1024 * 1024);
        let end = target.saturating_add(1024 * 1024 * 1024);
        
        let mut addr = start & !0xFFF; // выравнивание на страницу
        while addr < end {
            let stub = VirtualAlloc(
                addr as *mut c_void,
                0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            ) as *mut u8;
            
            if !stub.is_null() {
                let stub_addr = stub as usize;
                
                // КРИТИЧНО: VirtualAlloc может вернуть адрес далеко от запрошенного.
                // Проверяем, что stub находится в пределах ±1GB от target.
                let distance = if stub_addr > target {
                    stub_addr - target
                } else {
                    target - stub_addr
                };
                
                if distance > 1024 * 1024 * 1024 {
                    // Слишком далеко - освобождаем и пробуем следующий адрес
                    diag::log_line(&format!(
                        "InlineHook: near stub at 0x{:08x} too far from target 0x{:08x} (distance={}MB), skipping",
                        stub_addr, target, distance / (1024 * 1024)
                    ));
                    VirtualFree(stub as *mut c_void, 0, MEM_RELEASE);
                    addr += 0x1000;
                    continue;
                }
                
                // Пишем: push ecx (51); mov eax, detour_addr (B8 xx xx xx xx); pop ecx (59); jmp eax (FF E0)
                // 9 байт: 51 B8 xx xx xx xx 59 FF E0
                // Это сохраняет ECX (this для thiscall) через стек.
                let mut code = [0x90_u8; 9];
                code[0] = 0x51; // push ecx
                code[1] = 0xB8; // mov eax, imm32
                code[2..6].copy_from_slice(&(detour as u32).to_le_bytes());
                code[6] = 0x59; // pop ecx
                code[7] = 0xFF; // jmp eax
                code[8] = 0xE0;
                std::ptr::copy_nonoverlapping(code.as_ptr(), stub, 9);
                
                // Flush instruction cache for the stub page
                unsafe {
                    FlushInstructionCache(GetCurrentProcess(), stub as *const c_void, 9);
                }
                
                // Verify stub content
                let mut verify = [0_u8; 9];
                std::ptr::copy_nonoverlapping(stub, verify.as_mut_ptr(), 9);
                diag::log_line(&format!(
                    "InlineHook: near stub at 0x{:08x} content: {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} (expected 51 B8 xx xx xx xx 59 FF E0)",
                    stub as usize, verify[0], verify[1], verify[2], verify[3], verify[4], verify[5], verify[6], verify[7], verify[8]
                ));
                
                return Ok(stub);
            }
            addr += 0x1000;
        }
        Err(HookError::TrampolineAlloc)
    }

    pub unsafe fn install(target: usize, detour: usize) -> Result<Self, HookError> {
        let target_ptr = target as *mut u8;
        let mut original = [0_u8; PROLOGUE_LEN];
        unsafe {
            std::ptr::copy_nonoverlapping(target_ptr, original.as_mut_ptr(), PROLOGUE_LEN);
        }
        if !prologue_matches(&original) {
            return Err(HookError::UnexpectedPrologue);
        }

        // Если detour слишком далеко для rel32 — создаём near stub.
        let effective_detour = if Self::rel32_fits(target, detour) {
            detour
        } else {
            diag::log_line(&format!(
                "InlineHook: detour too far (target=0x{:08x}, detour=0x{:08x}), allocating near stub",
                target, detour
            ));
            let stub = Self::alloc_near_stub(target, detour)?;
            diag::log_line(&format!(
                "InlineHook: near stub allocated at 0x{:08x} for target 0x{:08x}",
                stub as usize, target
            ));
            stub as usize
        };

        let trampoline = unsafe {
            VirtualAlloc(
                std::ptr::null_mut(),
                TRAMPOLINE_SIZE,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        } as *mut u8;
        if trampoline.is_null() {
            return Err(HookError::TrampolineAlloc);
        }

        // Трамплин: оригинальные байты пролога + `jmp target + PROLOGUE_LEN`.
        unsafe {
            std::ptr::copy_nonoverlapping(original.as_ptr(), trampoline, PROLOGUE_LEN);
            let back = encode_jmp_rel32(
                trampoline as usize + PROLOGUE_LEN,
                target + PROLOGUE_LEN,
            );
            std::ptr::copy_nonoverlapping(back.as_ptr(), trampoline.add(PROLOGUE_LEN), 5);
        }

        let mut old_protect = 0_u32;
        let ok = unsafe {
            VirtualProtect(
                target_ptr as *mut c_void,
                PROLOGUE_LEN,
                PAGE_EXECUTE_READWRITE,
                &mut old_protect,
            )
        };
        if ok == 0 {
            unsafe {
                VirtualFree(trampoline as *mut c_void, 0, MEM_RELEASE);
            }
            return Err(HookError::ProtectFailed);
        }

        unsafe {
            // Пролог переписывается **одним** `copy_nonoverlapping` всего блока
            // (jmp + NOP до конца): между отдельными записями не должно быть окна,
            // когда по адресу лежит недописанная последовательность. Даже при
            // замороженных потоках это убирает гонку, если заморозка не удалась.
            let mut patch = [0x90_u8; PROLOGUE_LEN];
            let jump = encode_jmp_rel32(target, effective_detour);
            patch[..jump.len()].copy_from_slice(&jump);
            diag::log_line(&format!(
                "InlineHook: patching target 0x{:08x} with jmp to 0x{:08x} (bytes: {:02x} {:02x} {:02x} {:02x} {:02x})",
                target, effective_detour, jump[0], jump[1], jump[2], jump[3], jump[4]
            ));
            std::ptr::copy_nonoverlapping(patch.as_ptr(), target_ptr, PROLOGUE_LEN);
            let mut restored = 0_u32;
            VirtualProtect(
                target_ptr as *mut c_void,
                PROLOGUE_LEN,
                old_protect,
                &mut restored,
            );
            FlushInstructionCache(GetCurrentProcess(), target_ptr as *const c_void, PROLOGUE_LEN);
            
            // Verify patch
            let mut verify = [0_u8; 5];
            std::ptr::copy_nonoverlapping(target_ptr, verify.as_mut_ptr(), 5);
            diag::log_line(&format!(
                "InlineHook: verify patch at 0x{:08x}: {:02x} {:02x} {:02x} {:02x} {:02x}",
                target, verify[0], verify[1], verify[2], verify[3], verify[4]
            ));
        }

        Ok(Self {
            target: target_ptr,
            detour: detour as *mut u8,
            effective_detour: effective_detour as *mut u8,
            trampoline,
            original,
            active: true,
        })
    }

    /// Адрес трамплина — вызывающая сторона использует его как оригинал функции.
    pub fn trampoline(&self) -> *const c_void {
        self.trampoline as *const c_void
    }

    /// Перечитывает установленный патч и сообщает, стоит ли по адресу тела
    /// `jmp` на детур. `false` — патч не применился или был перезаписан
    /// (например, античитом): тогда хук нерабочий и должен быть снят.
    pub fn verify_patched(&self) -> bool {
        if !self.active {
            return false;
        }
        let mut current = [0_u8; PROLOGUE_LEN];
        unsafe {
            std::ptr::copy_nonoverlapping(self.target, current.as_mut_ptr(), PROLOGUE_LEN);
        }
        if current[0] != 0xE9 {
            return false;
        }
        let rel = i32::from_le_bytes([current[1], current[2], current[3], current[4]]);
        let dest = (self.target as usize as i64 + 5 + rel as i64) as usize;
        dest == self.effective_detour as usize
    }

    /// Снимает хук, восстанавливая оригинальный пролог.
    pub fn uninstall(&mut self) {
        if !self.active {
            return;
        }
        unsafe {
            let mut old_protect = 0_u32;
            if VirtualProtect(
                self.target as *mut c_void,
                PROLOGUE_LEN,
                PAGE_EXECUTE_READWRITE,
                &mut old_protect,
            ) != 0
            {
                std::ptr::copy_nonoverlapping(self.original.as_ptr(), self.target, PROLOGUE_LEN);
                let mut restored = 0_u32;
                VirtualProtect(
                    self.target as *mut c_void,
                    PROLOGUE_LEN,
                    old_protect,
                    &mut restored,
                );
                FlushInstructionCache(
                    GetCurrentProcess(),
                    self.target as *const c_void,
                    PROLOGUE_LEN,
                );
            }
            VirtualFree(self.trampoline as *mut c_void, 0, MEM_RELEASE);
        }
        self.active = false;
    }
}

impl Drop for InlineHook {
    fn drop(&mut self) {
        self.uninstall();
    }
}

/// Перехват пятибайтового `jmp rel32`-thunk (`E9 xx xx xx xx`).
///
/// Такой thunk стоит между vtable-слотом и настоящим телом функции: слот
/// указывает на thunk, thunk прыгает в тело. Пролога MSVC у тела может не быть
/// (например, у GameCrypt он начинается с `83 EC 08 55 ...`), а десятибайтовый
/// [`InlineHook`] копировал бы вместе с первыми пятью байтами ещё и начало
/// тела — это разрывает относительный переход. Поэтому здесь перезаписываются
/// только пять байт самого thunk, а оригинальный `jmp` сохраняется, чтобы
/// [`restore`](Self::restore) вернул клиенту исходный переход.
///
/// Детур должен иметь то же соглашение о вызове, что и тело, на которое вёл
/// thunk: вызов из vtable приходит именно в thunk, а тот лишь переадресует.
pub struct ThunkHook {
    target: *mut u8,
    effective_detour: *mut u8,
    original: [u8; 5],
    active: bool,
}

// Адрес thunk живёт в адресном пространстве процесса-клиента; поля read-only
// после установки.
unsafe impl Send for ThunkHook {}
unsafe impl Sync for ThunkHook {}

impl ThunkHook {
    /// Ставит `jmp` с thunk-адреса `target` на `detour`, сохранив исходный
    /// пятибайтовый переход.
    ///
    /// Требует, чтобы по `target` стоял `E9 rel32`: иначе это не thunk, и
    /// установка отклоняется (`UnexpectedPrologue`) без записи в код.
    ///
    /// # Safety
    ///
    /// `target` должен указывать на исполняемый `jmp rel32`; `detour` — на
    /// детур с тем же соглашением о вызове. Для дальнего детура выделяется
    /// near stub (см. [`InlineHook`]).
    pub unsafe fn install(target: usize, detour: usize) -> Result<Self, HookError> {
        let target_ptr = target as *mut u8;
        let mut original = [0_u8; 5];
        unsafe {
            std::ptr::copy_nonoverlapping(target_ptr, original.as_mut_ptr(), 5);
        }
        if original[0] != 0xE9 {
            return Err(HookError::UnexpectedPrologue);
        }

        let effective_detour = if InlineHook::rel32_fits(target, detour) {
            detour
        } else {
            diag::log_line(&format!(
                "ThunkHook: detour too far (target=0x{:08x}, detour=0x{:08x}), allocating near stub",
                target, detour
            ));
            let stub = unsafe { InlineHook::alloc_near_stub(target, detour)? };
            stub as usize
        };

        let mut old_protect = 0_u32;
        let ok = unsafe {
            VirtualProtect(
                target_ptr as *mut c_void,
                5,
                PAGE_EXECUTE_READWRITE,
                &mut old_protect,
            )
        };
        if ok == 0 {
            return Err(HookError::ProtectFailed);
        }

        unsafe {
            let jump = encode_jmp_rel32(target, effective_detour);
            std::ptr::copy_nonoverlapping(jump.as_ptr(), target_ptr, 5);
            let mut restored = 0_u32;
            VirtualProtect(target_ptr as *mut c_void, 5, old_protect, &mut restored);
            FlushInstructionCache(GetCurrentProcess(), target_ptr as *const c_void, 5);
        }

        Ok(Self {
            target: target_ptr,
            effective_detour: effective_detour as *mut u8,
            original,
            active: true,
        })
    }

    /// Стоит ли по thunk-адресу по-прежнему наш `jmp` на детур.
    pub fn verify_patched(&self) -> bool {
        if !self.active {
            return false;
        }
        let mut current = [0_u8; 5];
        unsafe {
            std::ptr::copy_nonoverlapping(self.target, current.as_mut_ptr(), 5);
        }
        if current[0] != 0xE9 {
            return false;
        }
        let rel = i32::from_le_bytes([current[1], current[2], current[3], current[4]]);
        let dest = (self.target as usize as i64 + 5 + rel as i64) as usize;
        dest == self.effective_detour as usize
    }

    /// Возвращает исходный пятибайтовый переход по адресу thunk.
    pub fn restore(&mut self) {
        if !self.active {
            return;
        }
        unsafe {
            let mut old_protect = 0_u32;
            if VirtualProtect(
                self.target as *mut c_void,
                5,
                PAGE_EXECUTE_READWRITE,
                &mut old_protect,
            ) != 0
            {
                std::ptr::copy_nonoverlapping(self.original.as_ptr(), self.target, 5);
                let mut restored = 0_u32;
                VirtualProtect(
                    self.target as *mut c_void,
                    5,
                    old_protect,
                    &mut restored,
                );
                FlushInstructionCache(
                    GetCurrentProcess(),
                    self.target as *const c_void,
                    5,
                );
            }
        }
        self.active = false;
    }
}

impl Drop for ThunkHook {
    fn drop(&mut self) {
        self.restore();
    }
}
