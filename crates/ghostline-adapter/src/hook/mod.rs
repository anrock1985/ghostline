//! In-process перехват `Engine.dll` для бэкенда `engine_packet` (Вариант A).
//!
//! Модуль делится на две части:
//!
//! - **Ядро без обязанностей ОС** (`engine`, `packet`, `events`, `profile`,
//!   `session`, `debug`, `rtti`, `image`) — арифметика адресов, разбор потока
//!   на пакеты, буферы событий, проверка профиля и стадии сессии, разрешение
//!   vtable по RTTI. Тестируется на любой платформе
//!   (`cargo test -p ghostline-adapter`).
//! - **Платформенный слой `cfg(windows)`** (`win`, `runtime`) — установка
//!   трамплинного хука и чтение памяти процесса.
//!
//! Перехват ставится на **тела**, а не на thunk'и экспорта
//! (`docs/archive/stage1/ls-x10-hooks.md` T2а): внутренние вызовы движка идут в тело
//! напрямую. Адрес тела = `база Engine.dll + RVA тела`, база выводится из IAT
//! `l2.exe` (модуль скрыт от перечисления — `docs/archive/stage1/07-static-results.md`
//! §7.2).
//!
//! Реализация перехвата самодостаточна и опирается на **стандартный пролог
//! MSVC** (`55 8B EC 6A FF 68 xx xx xx xx`), подтверждённый на живых телах
//! (`docs/archive/stage1/09-inside-engine-bp-x32dbg.md` §4.5). Хук ставится **только**
//! при совпадении пролога, иначе возвращается ошибка — отказ безопасный
//! (`fail-closed`).
//!
//! # Отклонение от `03` §12.4
//!
//! План предлагал MinHook (BSD-2). В проекте уже есть протестированный
//! трамплинный [`InlineHook`] (см. `win.rs` и его тесты), поэтому по правилу
//! «готовое решение проекта → зависимость → новая реализация» используется он.
//! MinHook остаётся запасным вариантом, если пролог на живых телах окажется не
//! стандартным.

// Ядро: не зависит от Windows и тестируется на хосте (`cargo test -p ghostline-adapter`).
pub mod debug;
pub mod engine;
pub mod events;
pub mod image;
pub mod packet;
pub mod profile;
pub mod rtti;
pub mod session;

// Платформенный слой плюс вспомогательные модули, которым нужны адреса
// памяти процесса и системные вызовы Windows. На хосте не собираются.
#[cfg(windows)]
pub mod call_graph;
#[cfg(windows)]
pub mod debug_logger;
#[cfg(windows)]
pub mod exports;
#[cfg(windows)]
pub mod imports;
#[cfg(windows)]
pub mod memory_dumper;
#[cfg(windows)]
pub mod scanner;
#[cfg(windows)]
pub mod signature_cache;
#[cfg(windows)]
pub mod signature_debug;
#[cfg(windows)]
pub mod signature_learner;
#[cfg(windows)]
pub mod stack_walker;

#[cfg(windows)]
pub mod runtime;

/// Реэкспорт типов и функций из runtime для scanner.rs
#[cfg(windows)]
pub use runtime::{
    VirtualQuery, MemoryBasicInformation, MEM_COMMIT,
    PAGE_READONLY, PAGE_READWRITE_, PAGE_EXECUTE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
};

/// Длина перезаписываемой части пролога: префикс (6) + `imm32` push (4).
pub const PROLOGUE_LEN: usize = 10;

/// Префикс стандартного пролога MSVC:
/// `push ebp; mov ebp, esp; push -1; push imm32`.
pub const PROLOGUE_PREFIX: [u8; 6] = [0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68];

/// Проверяет, что байты начинаются со стандартного пролога MSVC.
pub fn prologue_matches(bytes: &[u8]) -> bool {
    bytes.len() >= PROLOGUE_LEN && bytes[..PROLOGUE_PREFIX.len()] == PROLOGUE_PREFIX
}

/// Кодирует `jmp rel32` из `from` в `to` (5 байт).
pub fn encode_jmp_rel32(from: usize, to: usize) -> [u8; 5] {
    let relative = (to as i64 - (from as i64 + 5)) as i32;
    let mut out = [0xE9, 0, 0, 0, 0];
    out[1..].copy_from_slice(&relative.to_le_bytes());
    out
}

#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use win::{HookError, InlineHook, SlotHook, ThunkHook};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_standard_msvc_prologue() {
        let bytes = [0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68, 0x12, 0x34, 0x56, 0x78];
        assert!(prologue_matches(&bytes));
    }

    #[test]
    fn rejects_foreign_prologue() {
        let bytes = [0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x10, 0x00, 0x00];
        assert!(!prologue_matches(&bytes));
        assert!(!prologue_matches(&bytes[..4]));
    }

    #[test]
    fn encodes_relative_jump() {
        let bytes = encode_jmp_rel32(0x1000, 0x2000);
        assert_eq!(bytes[0], 0xE9);
        assert_eq!(
            i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]),
            0xFFB
        );
    }

    #[test]
    fn encodes_backward_jump() {
        let bytes = encode_jmp_rel32(0x2000, 0x1000);
        let rel = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        assert_eq!(rel as usize as isize, 0x1000 - 0x2005);
    }
}
