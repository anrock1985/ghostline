//! Детальное логирование работы signature scanner.
//!
//! Логирует: позиции совпадений, near-misses, false positives, прогресс сканирования.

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

pub fn scan_with_debug(layout: &crate::hook::engine::EngineLayout) 
    -> Vec<(&'static str, u32)> 
{
    use crate::hook::scanner::{Signature, ENGINE_SIGNATURES};
    use crate::hook::engine::EngineRvas;
    use crate::{dlog};
    use crate::hook::debug_logger::{LogLevel, LogCategory};

    unsafe { SCAN_START = crate::hook::debug_logger::now_ms(); }
    
    let scanner = VerboseScanner::new(layout)
        .with_near_misses(true)
        .with_false_positives(false)
        .with_progress(0x100000);

    let mut results = Vec::new();
    
    for sig in ENGINE_SIGNATURES {
        let result = scanner.scan_signature(sig.name, sig.pattern, sig.mask, sig.expected_rva);
        
        // Логируем сводку
        if let Some(found) = result.found_rva {
            let ctx = crate::hook::debug_logger::LogContext::new().rva(found).extra(format!("time={}ms", result.scan_time_ms));
            dlog!(LogLevel::Info, LogCategory::Signature,
                &format!("SCAN {} -> RVA 0x{:06x} in {}ms ({} bytes, {} candidates)",
                    result.name, found, result.scan_time_ms, result.bytes_scanned, result.matches.len()),
                ctx
            );
            results.push((sig.name, found));
        } else {
            let ctx = crate::hook::debug_logger::LogContext::new().rva(result.expected_rva).extra(format!("candidates={}", result.matches.len()));
            dlog!(LogLevel::Warn, LogCategory::Signature,
                &format!("SCAN {} NOT FOUND (expected 0x{:06x}, {} candidates, {}ms)",
                    result.name, result.expected_rva, result.matches.len(), result.scan_time_ms),
                ctx
            );
        }
    }

    let total_time = crate::hook::debug_logger::now_ms() - unsafe { SCAN_START };
    let ctx = crate::hook::debug_logger::LogContext::new();
    dlog!(LogLevel::Info, LogCategory::Signature,
        &format!("SCAN COMPLETE: {} signatures in {}ms", ENGINE_SIGNATURES.len(), total_time),
        ctx
    );

    // Конвертируем в ожидаемый формат
    ENGINE_SIGNATURES.iter().filter_map(|sig| {
        scanner.scan_signature(sig.name, sig.pattern, sig.mask, sig.expected_rva)
            .found_rva
            .map(|rva| (sig.name, rva))
    }).collect()
}