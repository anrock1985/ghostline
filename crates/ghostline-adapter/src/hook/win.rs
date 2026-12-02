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
    detour: *mut u8,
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
            // Пролог переписывается **одним** `copy_nonoverlapping` всего блока
            // (jmp + NOP до конца): между отдельными записями не должно быть окна,
            // когда по адресу лежит недописанная последовательность. Даже при
            // замороженных потоках это убирает гонку, если заморозка не удалась.
            let mut patch = [0x90_u8; PROLOGUE_LEN];
            let jump = encode_jmp_rel32(target, detour);
            patch[..jump.len()].copy_from_slice(&jump);
            std::ptr::copy_nonoverlapping(patch.as_ptr(), target_ptr, PROLOGUE_LEN);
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
            detour: detour as *mut u8,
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
        dest == self.detour as usize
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
