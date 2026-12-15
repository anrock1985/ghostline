//! Memory dumper для диагностики: дамп памяти, строки, указатели, PE структуры.

use crate::hook::debug_logger::{LogCategory, LogContext, LogLevel};
use std::ffi::c_void;

/// Дамп памяти в hex + ASCII формате.
pub fn dump_memory(addr: u32, size: usize, label: &str) {
    let size = size.min(4096);
    let mut buf = vec![0u8; size];
    let read = unsafe {
        crate::hook::runtime::ReadProcessMemory(
            crate::hook::runtime::CURRENT_PROCESS,
            addr as *const c_void,
            buf.as_mut_ptr() as *mut c_void,
            size,
            &mut 0,
        )
    };
    if read == 0 {
        return;
    }

    let ctx = LogContext::new()
        .addr(addr)
        .extra(format!("label={}", label));
    crate::dlog_bytes!(
        LogLevel::Debug,
        LogCategory::Memory,
        &format!("dump {}", label),
        &buf,
        ctx
    );
}

/// Поиск нуль-терминированных строк в памяти (ASCII/UTF-8).
pub fn find_strings(addr: u32, size: usize, min_len: usize) -> Vec<(u32, String)> {
    let mut results = Vec::new();
    let size = size.min(4096);
    let mut buf = vec![0u8; size];
    let read = unsafe {
        crate::hook::runtime::ReadProcessMemory(
            crate::hook::runtime::CURRENT_PROCESS,
            addr as *const c_void,
            buf.as_mut_ptr() as *mut c_void,
            size,
            &mut 0,
        )
    };
    if read == 0 {
        return results;
    }

    let mut i = 0;
    while i < size {
        if buf[i] >= 0x20 && buf[i] <= 0x7E {
            let start = i;
            while i < size && buf[i] >= 0x20 && buf[i] <= 0x7E {
                i += 1;
            }
            let len = i - start;
            if len >= min_len {
                let s = String::from_utf8_lossy(&buf[start..i]).into_owned();
                results.push((addr + start as u32, s));
            }
        } else {
            i += 1;
        }
    }
    results
}

/// Дамп PE заголовка модуля.
pub fn dump_pe_header(base: u32) -> Option<PeHeaderInfo> {
    let mut dos = [0u8; 64];
    let ok = unsafe {
        crate::hook::runtime::ReadProcessMemory(
            crate::hook::runtime::CURRENT_PROCESS,
            base as *const c_void,
            dos.as_mut_ptr() as *mut c_void,
            64,
            &mut 0,
        )
    };
    if ok == 0 {
        return None;
    }
    if dos[0] != 0x4D || dos[1] != 0x5A {
        return None;
    } // MZ

    let pe_offset = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]);
    let pe_addr = base.wrapping_add(pe_offset);

    let mut pe = [0u8; 248];
    let ok = unsafe {
        crate::hook::runtime::ReadProcessMemory(
            crate::hook::runtime::CURRENT_PROCESS,
            pe_addr as *const c_void,
            pe.as_mut_ptr() as *mut c_void,
            248,
            &mut 0,
        )
    };
    if ok == 0 {
        return None;
    }
    if pe[0] != 0x50 || pe[1] != 0x45 || pe[2] != 0x00 || pe[3] != 0x00 {
        return None;
    } // PE\0\0

    let machine = u16::from_le_bytes([pe[4], pe[5]]);
    let num_sections = u16::from_le_bytes([pe[6], pe[7]]);
    let timestamp = u32::from_le_bytes([pe[8], pe[9], pe[10], pe[11]]);
    let _opt_header_size = u16::from_le_bytes([pe[20], pe[21]]);
    let characteristics = u16::from_le_bytes([pe[22], pe[23]]);

    let opt_start = 24;
    let magic = u16::from_le_bytes([pe[opt_start], pe[opt_start + 1]]);
    let is_pe32 = magic == 0x10B;
    let _opt_size = if is_pe32 { 224 } else { 240 };

    let entry_point = u32::from_le_bytes([
        pe[opt_start + 16],
        pe[opt_start + 17],
        pe[opt_start + 18],
        pe[opt_start + 19],
    ]);
    let image_base = u32::from_le_bytes([
        pe[opt_start + 28],
        pe[opt_start + 29],
        pe[opt_start + 30],
        pe[opt_start + 31],
    ]);
    let section_align = u32::from_le_bytes([
        pe[opt_start + 32],
        pe[opt_start + 33],
        pe[opt_start + 34],
        pe[opt_start + 35],
    ]);
    let file_align = u32::from_le_bytes([
        pe[opt_start + 36],
        pe[opt_start + 37],
        pe[opt_start + 38],
        pe[opt_start + 39],
    ]);
    let image_size = u32::from_le_bytes([
        pe[opt_start + 56],
        pe[opt_start + 57],
        pe[opt_start + 58],
        pe[opt_start + 59],
    ]);

    Some(PeHeaderInfo {
        base,
        pe_offset,
        machine,
        num_sections,
        timestamp,
        entry_point,
        image_base,
        section_align,
        file_align,
        image_size,
        is_pe32,
        characteristics,
    })
}

/// Информация о PE заголовке.
#[derive(Debug, Clone)]
pub struct PeHeaderInfo {
    pub base: u32,
    pub pe_offset: u32,
    pub machine: u16,
    pub num_sections: u16,
    pub timestamp: u32,
    pub entry_point: u32,
    pub image_base: u32,
    pub section_align: u32,
    pub file_align: u32,
    pub image_size: u32,
    pub is_pe32: bool,
    pub characteristics: u16,
}

impl PeHeaderInfo {
    pub fn log(&self, label: &str) {
        use crate::dlog;
        use crate::hook::debug_logger::{LogCategory, LogContext, LogLevel};
        dlog!(
            LogLevel::Info,
            LogCategory::Module,
            &format!(
                "PE header {}: base=0x{:08x} entry=0x{:08x} size=0x{:x} sections={} pe32={}",
                label,
                self.base,
                self.entry_point,
                self.image_size,
                self.num_sections,
                self.is_pe32
            ),
            LogContext::new().addr(self.base)
        );
    }
}

/// Поиск указателей в памяти (heap/stack scanning).
pub fn find_pointers(addr: u32, size: usize, target_range: (u32, u32)) -> Vec<u32> {
    let mut results = Vec::new();
    let size = size.min(4096);
    let mut buf = vec![0u8; size];
    let read = unsafe {
        crate::hook::runtime::ReadProcessMemory(
            crate::hook::runtime::CURRENT_PROCESS,
            addr as *const c_void,
            buf.as_mut_ptr() as *mut c_void,
            size,
            &mut 0,
        )
    };
    if read == 0 {
        return results;
    }

    for i in (0..size).step_by(4) {
        if i + 4 > size {
            break;
        }
        let val = u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        if val >= target_range.0 && val <= target_range.1 {
            results.push(addr + i as u32);
        }
    }
    results
}

/// Форматирование указателя как строки.
pub fn format_ptr(addr: u32) -> String {
    if addr == 0 {
        return "NULL".into();
    }
    format!("0x{:08x}", addr)
}

/// Чтение указателя из памяти.
pub fn read_ptr(addr: u32) -> Option<u32> {
    let mut val = 0u32;
    let ok = unsafe {
        crate::hook::runtime::ReadProcessMemory(
            crate::hook::runtime::CURRENT_PROCESS,
            addr as *const c_void,
            &mut val as *mut u32 as *mut c_void,
            4,
            &mut 0,
        )
    };
    if ok != 0 { Some(val) } else { None }
}

/// Запись указателя в память.
pub fn write_ptr(addr: u32, val: u32) -> bool {
    let ok = unsafe {
        crate::hook::runtime::WriteProcessMemory(
            crate::hook::runtime::CURRENT_PROCESS,
            addr as *mut c_void,
            &val as *const u32 as *const c_void,
            4,
            &mut 0,
        )
    };
    ok != 0
}
