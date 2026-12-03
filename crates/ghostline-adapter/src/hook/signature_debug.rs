//! Детальное логирование работы signature scanner.
//!
//! Логирует: позиции совпадений, near-misses, false positives, прогресс сканирования.
//!
//! Включает backward scanner для поиска точки входа функции от известного адреса внутри неё.

use crate::{dlog, dlog_bytes};
use crate::hook::debug_logger::{LogLevel, LogCategory, LogContext};
use crate::hook::engine::{EngineLayout, ENGINE_IMAGE_SIZE};
use std::sync::atomic::Ordering;

/// Результат подробного сканирования одной сигнатуры.
#[derive(Debug, Clone)]
pub struct SignatureScanResult {
    pub name: String,
    pub expected_rva: u32,
    pub found_rva: Option<u32>,
    pub matches: Vec<SignatureMatch>,
    pub scan_time_ms: u64,
    pub bytes_scanned: u32,
}

/// Одно совпадение сигнатуры.
#[derive(Debug, Clone)]
pub struct SignatureMatch {
    pub rva: u32,
    pub addr: u32,
    pub match_quality: f32, // 0.0 - 1.0
    pub matched_bytes: usize,
    pub total_bytes: usize,
    pub delta_from_expected: i32,
}

/// Детальный сканер с логированием каждого шага.
pub struct VerboseScanner {
    engine_base: u32,
    engine_end: u32,
    log_near_misses: bool,
    log_false_positives: bool,
    log_progress_every: u32,
}

impl VerboseScanner {
    pub fn new(layout: &crate::hook::engine::EngineLayout) -> Self {
        let base = layout.base();
        Self {
            engine_base: base,
            engine_end: base + crate::hook::engine::ENGINE_IMAGE_SIZE,
            log_near_misses: true,
            log_false_positives: true,
            log_progress_every: 0x100000, // каждые 1MB
        }
    }

    pub fn with_near_misses(mut self, v: bool) -> Self { self.log_near_misses = v; self }
    pub fn with_false_positives(mut self, v: bool) -> Self { self.log_false_positives = v; self }
    pub fn with_progress(mut self, every: u32) -> Self { self.log_progress_every = every; self }

    /// Сканирует одну сигнатуру с подробным логированием.
    pub fn scan_signature(
        &self,
        name: &str,
        pattern: &[u8],
        mask: &[u8],
        expected_rva: u32,
    ) -> SignatureScanResult {
        let start = crate::hook::debug_logger::now_ms();
        let mut matches = Vec::new();
        let mut bytes_scanned = 0u32;
        let len = pattern.len();
        let mut last_progress = self.engine_base;

        let mut addr = self.engine_base;
        while addr + len as u32 <= self.engine_end {
            bytes_scanned += 1;
            
            // Прогресс
            if self.log_progress_every > 0 && addr.wrapping_sub(last_progress) >= self.log_progress_every {
                let ctx = crate::hook::debug_logger::LogContext::new().addr(addr).rva(addr - self.engine_base);
                crate::dlog!(
                    crate::hook::debug_logger::LogLevel::Trace,
                    crate::hook::debug_logger::LogCategory::Signature,
                    &format!("scan progress {}: 0x{:08x} ({:.1}%)",
                        name, addr, (addr - self.engine_base) as f32 / (self.engine_end - self.engine_base) as f32 * 100.0),
                    ctx
                );
                last_progress = addr;
            }

            if self.matches_at(addr, pattern, mask) {
                let rva = addr - self.engine_base;
                let matched = self.count_matched_bytes(addr, pattern, mask);
                let quality = matched as f32 / pattern.len() as f32;
                let delta = rva as i32 - expected_rva as i32;
                
                let is_expected = expected_rva != 0 && rva == expected_rva;
                
                let match_info = SignatureMatch {
                    rva,
                    addr,
                    match_quality: quality,
                    matched_bytes: matched,
                    total_bytes: pattern.len(),
                    delta_from_expected: delta,
                };
                
                if is_expected {
                    let ctx = crate::hook::debug_logger::LogContext::new().rva(rva).addr(addr);
                    crate::dlog!(
                        crate::hook::debug_logger::LogLevel::Info,
                        crate::hook::debug_logger::LogCategory::Signature,
                        &format!("{} FOUND at RVA 0x{:06x} ✓ quality={:.1}%", name, rva, quality * 100.0),
                        ctx
                    );
                    matches.push(match_info);
                    break; // first match wins
                } else if self.log_near_misses && quality > 0.5 {
                    let ctx = crate::hook::debug_logger::LogContext::new().rva(rva).addr(addr);
                    crate::dlog!(
                        crate::hook::debug_logger::LogLevel::Debug,
                        crate::hook::debug_logger::LogCategory::Signature,
                        &format!("{} near-miss at RVA 0x{:06x} quality={:.1}% delta=0x{:x}",
                            name, rva, quality * 100.0, delta),
                        ctx
                    );
                    matches.push(match_info);
                } else if self.log_false_positives {
                    let ctx = crate::hook::debug_logger::LogContext::new().rva(rva).addr(addr);
                    crate::dlog!(
                        crate::hook::debug_logger::LogLevel::Trace,
                        crate::hook::debug_logger::LogCategory::Signature,
                        &format!("{} false positive at RVA 0x{:06x} quality={:.1}%", name, rva, quality * 100.0),
                        ctx
                    );
                    matches.push(match_info);
                }
            }
            
            addr += 1;
        }

        let scan_time = crate::hook::debug_logger::now_ms() - start;
        
        let found_rva = matches.iter().find(|m| m.delta_from_expected == 0).map(|m| m.rva);
        
        if found_rva.is_none() && expected_rva != 0 {
            let ctx = crate::hook::debug_logger::LogContext::new().rva(expected_rva);
            crate::dlog!(
                crate::hook::debug_logger::LogLevel::Warn,
                crate::hook::debug_logger::LogCategory::Signature,
                &format!("{} NOT FOUND (expected 0x{:06x}, {} candidates)", name, expected_rva, matches.len()),
                ctx
            );
        }

        SignatureScanResult {
            name: name.to_string(),
            expected_rva,
            found_rva,
            matches,
            scan_time_ms: crate::hook::debug_logger::now_ms() - start,
            bytes_scanned,
        }
    }

    fn matches_at(&self, addr: u32, pattern: &[u8], mask: &[u8]) -> bool {
        for i in 0..pattern.len() {
            if mask[i] != 0 {
                let expected = pattern[i];
                let actual = unsafe { *(addr.wrapping_add(i as u32) as *const u8) };
                if actual != expected {
                    return false;
                }
            }
        }
        true
    }

    fn count_matched_bytes(&self, addr: u32, pattern: &[u8], mask: &[u8]) -> usize {
        let mut count = 0;
        for i in 0..pattern.len() {
            if mask[i] != 0 {
                let expected = pattern[i];
                let actual = unsafe { *(addr.wrapping_add(i as u32) as *const u8) };
                if actual == expected { count += 1; }
            }
        }
        count
    }
}

static mut SCAN_START: u64 = 0;

/// Обёртка для детального сканирования с логированием (использует новый сканер с кэшем).
pub fn scan_with_debug(layout: &crate::hook::engine::EngineLayout) 
    -> crate::hook::scanner::ScanResult 
{
    unsafe { SCAN_START = crate::hook::debug_logger::now_ms(); }
    
    // Используем новый сканер с кэшем
    let results = crate::hook::scanner::scan_engine_bodies(layout);
    
    let total_time = crate::hook::debug_logger::now_ms() - unsafe { SCAN_START };
    let ctx = crate::hook::debug_logger::LogContext::new();
    crate::dlog!(
        crate::hook::debug_logger::LogLevel::Info,
        crate::hook::debug_logger::LogCategory::Signature,
        &format!("SCAN COMPLETE: {} signatures in {}ms", results.len(), total_time),
        ctx
    );
    
    results
}

/// Результат backward scan: найденная точка входа и расстояние от известного адреса.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackwardScanResult {
    /// RVA найденной точки входа (пролога функции).
    pub entry_rva: u32,
    /// Абсолютный адрес точки входа.
    pub entry_addr: u32,
    /// Смещение от известного адреса до точки входа (в байтах).
    pub offset_from_known: u32,
    /// Тип найденного пролога.
    pub prologue_type: PrologueType,
}

/// Тип пролога функции.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PrologueType {
    /// Стандартный пролог: `55 8B EC` (push ebp; mov ebp, esp)
    Standard,
    /// SEH пролог MSVC: `55 8B EC 6A FF 68 ... 64 A1 ... 50 64 89 25 ...`
    Seh,
    /// Пролог с выделением стека: `83 EC XX` (sub esp, XX)
    StackAlloc,
    /// Неизвестный/другой пролог
    Unknown,
}

/// Сканирует назад от известного адреса внутри функции для поиска точки входа.
///
/// Ищет стандартные прологи x86:
/// - `55 8B EC` — стандартный пролог (push ebp; mov ebp, esp)
/// - `55 8B EC 6A FF` — начало SEH пролога MSVC
/// - `83 EC XX` — выделение стека (sub esp, imm8)
/// - `81 EC XX XX XX XX` — выделение стека (sub esp, imm32)
///
/// Останавливается при достижении начала модуля или после max_search байт.
///
/// # Arguments
/// * `layout` — раскладка Engine.dll (база и размер)
/// * `known_rva` — известный RVA внутри функции (например, 0x3EFBF6)
/// * `max_search` — максимальное количество байт для поиска назад (по умолчанию 256)
///
/// # Returns
/// `Some(BackwardScanResult)` если найдена точка входа, `None` если не найдено.
pub fn find_function_entry_backward(
    layout: &EngineLayout,
    known_rva: u32,
    max_search: u32,
) -> Option<BackwardScanResult> {
    let base = layout.base();
    let known_addr = base + known_rva;
    let module_start = base + 0x1000; // пропускаем заголовки PE
    
    // Максимальный поиск назад
    let search_limit = max_search.min(known_rva.saturating_sub(0x1000));
    
    let mut best_match: Option<BackwardScanResult> = None;
    let mut best_distance = u32::MAX;
    
    // Лог начала сканирования
    crate::dlog!(
        crate::hook::debug_logger::LogLevel::Debug,
        crate::hook::debug_logger::LogCategory::Signature,
        &format!(
            "backward_scan: start known_rva=0x{:x} max_search={} search_limit={}",
            known_rva, max_search, search_limit
        ),
        crate::hook::debug_logger::LogContext::new().rva(known_rva)
    );
    
    let mut best_match: Option<BackwardScanResult> = None;
    let mut best_distance = u32::MAX;
    
    // Ищем назад от known_addr
    for offset in 1..=search_limit {
        let addr = known_addr.wrapping_sub(offset);
        
        // Не выходим за границы модуля
        if addr < module_start {
            break;
        }
        
        // Читаем байты по адресу
        let bytes = unsafe {
            std::slice::from_raw_parts(addr as *const u8, 16.min(search_limit - offset + 1) as usize)
        };
        
        if bytes.len() < 3 {
            continue;
        }
        
        // Лог прогресса каждые 256 байт
        if offset % 256 == 0 {
            let hex: String = bytes.iter().take(8).map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
            crate::dlog!(
                crate::hook::debug_logger::LogLevel::Trace,
                crate::hook::debug_logger::LogCategory::Signature,
                &format!("backward_scan: offset={} addr=0x{:x} bytes={}", offset, addr, hex),
                crate::hook::debug_logger::LogContext::new().addr(addr).rva(addr - base)
            );
        }
        
        if bytes.len() < 3 {
            continue;
        }
        
        // Проверяем стандартный пролог: 55 8B EC
        if bytes[0] == 0x55 && bytes[1] == 0x8B && bytes[2] == 0xEC {
            let rva = addr - base;
            let prologue_type = if bytes.len() >= 5 && bytes[3] == 0x6A && bytes[4] == 0xFF {
                PrologueType::Seh
            } else {
                PrologueType::Standard
            };
            
            let result = BackwardScanResult {
                entry_rva: rva,
                entry_addr: addr,
                offset_from_known: offset,
                prologue_type,
            };
            
            // Предпочитаем более близкий пролог
            if offset < best_distance {
                best_distance = offset;
                best_match = Some(result);
                let hex: String = bytes.iter().take(12).map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
                crate::dlog!(
                    crate::hook::debug_logger::LogLevel::Debug,
                    crate::hook::debug_logger::LogCategory::Signature,
                    &format!(
                        "backward_scan: FOUND prologue type={:?} offset={} rva=0x{:x} bytes={}",
                        prologue_type, offset, rva, hex
                    ),
                    crate::hook::debug_logger::LogContext::new().rva(rva).addr(addr)
                );
            }
        }
        
        // Проверяем SEH пролог (более полный): 55 8B EC 6A FF 68 XX XX XX XX 64 A1 00 00 00 00 50 64 89 25
        if bytes.len() >= 20 
            && bytes[0] == 0x55 && bytes[1] == 0x8B && bytes[2] == 0xEC
            && bytes[3] == 0x6A && bytes[4] == 0xFF
            && bytes[5] == 0x68
            && bytes[10] == 0x64 && bytes[11] == 0xA1
            && bytes[16] == 0x50 && bytes[17] == 0x64 && bytes[18] == 0x89 && bytes[19] == 0x25 {
            let rva = addr - base;
            let result = BackwardScanResult {
                entry_rva: rva,
                entry_addr: addr,
                offset_from_known: offset,
                prologue_type: PrologueType::Seh,
            };
            
            if offset < best_distance {
                best_distance = offset;
                best_match = Some(result);
            }
        }
        
        // Проверяем sub esp, imm8: 83 EC XX
        if bytes[0] == 0x83 && bytes[1] == 0xEC {
            let rva = addr - base;
            let result = BackwardScanResult {
                entry_rva: rva,
                entry_addr: addr,
                offset_from_known: offset,
                prologue_type: PrologueType::StackAlloc,
            };
            
            if offset < best_distance {
                best_distance = offset;
                best_match = Some(result);
            }
        }
        
        // Проверяем sub esp, imm32: 81 EC XX XX XX XX
        if bytes.len() >= 6 && bytes[0] == 0x81 && bytes[1] == 0xEC {
            let rva = addr - base;
            let result = BackwardScanResult {
                entry_rva: rva,
                entry_addr: addr,
                offset_from_known: offset,
                prologue_type: PrologueType::StackAlloc,
            };
            
            if offset < best_distance {
                best_distance = offset;
                best_match = Some(result);
            }
        }
    }
    
    if let Some(ref result) = best_match {
        crate::dlog!(
            crate::hook::debug_logger::LogLevel::Info,
            crate::hook::debug_logger::LogCategory::Signature,
            &format!(
                "backward_scan: RESULT entry_rva=0x{:x} offset={} prologue={:?}",
                result.entry_rva, result.offset_from_known, result.prologue_type
            ),
            crate::hook::debug_logger::LogContext::new().rva(result.entry_rva).addr(result.entry_addr)
        );
    } else {
        crate::dlog!(
            crate::hook::debug_logger::LogLevel::Warn,
            crate::hook::debug_logger::LogCategory::Signature,
            &format!("backward_scan: NOTHING FOUND (searched {} bytes back)", search_limit),
            crate::hook::debug_logger::LogContext::new().rva(known_rva)
        );
    }
    
    best_match
}

/// Удобная обёртка с дефолтным max_search=2048 (2 KB).
pub fn find_function_entry_backward_default(
    layout: &EngineLayout,
    known_rva: u32,
) -> Option<BackwardScanResult> {
    find_function_entry_backward(layout, known_rva, 2048)
}