//! Реализация inline-перехвата через трамплин (только `windows`).

use super::{PROLOGUE_LEN, encode_jmp_rel32, prologue_matches};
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
    trampoline: *mut u8,
    original: [u8; PROLOGUE_LEN],
    active: bool,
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
    pub unsafe fn install(target: usize, detour: usize) -> Result<Self, HookError> {
        let target_ptr = target as *mut u8;
        let mut original = [0_u8; PROLOGUE_LEN];
        unsafe {
            std::ptr::copy_nonoverlapping(target_ptr, original.as_mut_ptr(), PROLOGUE_LEN);
        }
        if !prologue_matches(&original) {
            return Err(HookError::UnexpectedPrologue);
        }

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
            let jump = encode_jmp_rel32(target, detour);
            std::ptr::copy_nonoverlapping(jump.as_ptr(), target_ptr, 5);
            // Остаток перезаписываемой части — `nop` (0x90), чтобы не оставить мусор.
            for offset in 5..PROLOGUE_LEN {
                *target_ptr.add(offset) = 0x90;
            }
            let mut restored = 0_u32;
            VirtualProtect(
                target_ptr as *mut c_void,
                PROLOGUE_LEN,
                old_protect,
                &mut restored,
            );
            FlushInstructionCache(GetCurrentProcess(), target_ptr as *const c_void, PROLOGUE_LEN);
        }

        Ok(Self {
            target: target_ptr,
            trampoline,
            original,
            active: true,
        })
    }

    /// Адрес трамплина — вызывающая сторона использует его как оригинал функции.
    pub fn trampoline(&self) -> *const c_void {
        self.trampoline as *const c_void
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
