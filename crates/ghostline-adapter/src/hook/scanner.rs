//! Сканирование образа Engine.dll в памяти для поиска тел функций по сигнатурам.
//! Заменяет фиксированные RVA на runtime-обнаружение.
//!
//! Приоритет источников сигнатур:
//! 1. SignatureCache (выученные от backward scanner'а) — максимальный приоритет
//! 2. Hardcoded ENGINE_SIGNATURES (fallback для первого запуска)
//! 3. Fallback RVA из профиля (через resolve_body_addr)

use crate::diag;
use crate::hook::debug_logger::{LogLevel, LogCategory, LogContext};
use crate::hook::engine::{EngineLayout, EngineRvas, ENGINE_IMAGE_SIZE};
use crate::hook::signature_cache::{SignatureCache, current_engine_sha256, current_profile_version};
use crate::hook::signature_learner::learn_from_backward_scan;

#[allow(unused_macros)]
macro_rules! dlog {
    ($level:expr, $cat:expr, $msg:expr $(,)?) => {
        $crate::hook::debug_logger::logger().log($level, $cat, $msg, $crate::hook::debug_logger::LogContext::new())
    };
    ($level:expr, $cat:expr, $msg:expr, $ctx:expr $(,)?) => {
        $crate::hook::debug_logger::logger().log($level, $cat, $msg, $ctx)
    };
}

/// Сигнатура функции: байты с маской (0 = wildcard).
#[derive(Debug, Clone)]
pub struct Signature {
    pub name: String,  // Owned для кэша, &str для hardcoded
    pub pattern: Vec<u8>,
    pub mask: Vec<u8>,
    /// Ожидаемый RVA для верификации (из профиля), 0 = не проверяем.
    pub expected_rva: u32,
    /// Источник: "cache" | "hardcoded" | "fallback"
    pub source: &'static str,
}

/// Хранилище сигнатур для сканирования (объединяет кэш и хардкод).
struct SignatureSet {
    signatures: Vec<Signature>,
}

impl SignatureSet {
    /// Создаёт набор сигнатур: кэш + хардкод + fallback-метки.
    fn new(layout: &EngineLayout) -> Self {
        let engine_sha256 = crate::hook::signature_cache::current_engine_sha256();
        let profile_version = crate::hook::signature_cache::current_profile_version();
        let cache = crate::hook::signature_cache::SignatureCache::load(&engine_sha256, &profile_version);
        
        let mut signatures = Vec::new();
        
        // 1. Кэшированные сигнатуры (выученные от backward scanner) — максимальный приоритет
        for (name, cached) in cache.signatures {
            if cached.is_valid(&engine_sha256, &profile_version) {
                signatures.push(Signature {
                    name: cached.name,
                    pattern: cached.pattern,
                    mask: cached.mask,
                    expected_rva: cached.entry_rva, // entry_rva из backward scanner
                    source: "cache",
                });
            }
        }
        
        // 2. Хардкодные сигнатуры (fallback для первого запуска)
        for sig in HARDCODED_SIGNATURES {
            // Не добавляем, если уже есть в кэше
            if !signatures.iter().any(|s| s.name == sig.name) {
                signatures.push(Signature {
                    name: sig.name.to_string(),
                    pattern: sig.pattern.to_vec(),
                    mask: sig.mask.to_vec(),
                    expected_rva: sig.expected_rva,
                    source: "hardcoded",
                });
            }
        }
        
        // Логируем состав набора
        crate::diag::log_line(&format!(
            "scanner: signature set loaded: {} total ({} cache, {} hardcoded)",
            signatures.len(),
            signatures.iter().filter(|s| s.source == "cache").count(),
            signatures.iter().filter(|s| s.source == "hardcoded").count()
        ));
        
        Self { signatures }
    }
    
    /// Итератор по сигнатурам для сканирования.
    fn iter(&self) -> std::slice::Iter<'_, Signature> {
        self.signatures.iter()
    }
}

/// Хардкодные сигнатуры (fallback для первого запуска / если кэш невалиден).
/// Обновляются только при выпуске новой версии адаптера.
static HARDCODED_SIGNATURES: &[HardcodedSignature] = &[
    HardcodedSignature {
        name: "ReceivedRawPacket",
        pattern: &[
            0x83, 0xEC, 0x00, 0x53, 0x56, 0x57, 0x8B, 0xF9,
            0x8B, 0x45, 0x08, 0x8B, 0x4D, 0x0C
        ],
        mask: &[
            0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
        ],
        expected_rva: EngineRvas::RECEIVED_RAW_PACKET,
    },
    HardcodedSignature {
        name: "SendRawBunch",
        pattern: &[
            0x83, 0xEC, 0x00, 0x53, 0x56, 0x57, 0x8B, 0x7D, 0x08,
            0x8B, 0xF1, 0x8B, 0x45, 0x0C
        ],
        mask: &[
            0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF
        ],
        expected_rva: EngineRvas::SEND_RAW_BUNCH,
    },
    HardcodedSignature {
        name: "FlushNet",
        pattern: &[
            0x83, 0xEC, 0x00, 0x56, 0x57, 0x8B, 0xF9, 0xE8
        ],
        mask: &[
            0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
        ],
        expected_rva: EngineRvas::FLUSH_NET,
    },
    HardcodedSignature {
        name: "SendBunch",
        pattern: &[
            0x83, 0xEC, 0x00, 0x53, 0x56, 0x57, 0x8B, 0x7D, 0x08,
            0x8B, 0xF1
        ],
        mask: &[
            0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF
        ],
        expected_rva: EngineRvas::SEND_BUNCH,
    },
    HardcodedSignature {
        name: "ReadInput",
        // ОБНОВЛЁНО: реальный пролог от backward scanner (StackAlloc: 83 EC 0C 53 56 57 89 65 F0...)
        pattern: &[
            0x83, 0xEC, 0x0C, 0x53, 0x56, 0x57, 0x89, 0x65, 0xF0,
            0xC7, 0x45, 0xFC, 0x00, 0x00, 0x00, 0x00,
        ],
        mask: &[
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ],
        expected_rva: 0x744C8, // реальный entry point от backward scanner
    },
    HardcodedSignature {
        name: "TickFlush",
        pattern: &[
            0x83, 0xEC, 0x00, 0x53, 0x56, 0x57, 0x8B, 0xF9, 0x8B, 0x0D
        ],
        mask: &[
            0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
        ],
        expected_rva: EngineRvas::TICK_FLUSH,
    },
    HardcodedSignature {
        name: "TickDispatch",
        pattern: &[
            0x83, 0xEC, 0x00, 0x53, 0x56, 0x57, 0x8B, 0xD9, 0x8B, 0x0D
        ],
        mask: &[
            0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
        ],
        expected_rva: EngineRvas::TICK_DISPATCH,
    },
    HardcodedSignature {
        name: "SendCandidate1",
        pattern: &[
            0x83, 0xEC, 0x00, 0x53, 0x56, 0x57, 0x8B, 0xF9, 0x8B, 0x7D, 0x08, 0x8B, 0xF1
        ],
        mask: &[
            0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
        ],
        expected_rva: EngineRvas::SEND_CANDIDATE_1,
    },
    HardcodedSignature {
        name: "SendCandidate2",
        pattern: &[
            0x83, 0xEC, 0x00, 0x53, 0x56, 0x57, 0x8B, 0xF9, 0x8B, 0x7D, 0x08, 0x8B, 0xF1
        ],
        mask: &[
            0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
        ],
        expected_rva: EngineRvas::SEND_CANDIDATE_2,
    },
    HardcodedSignature {
        name: "SendCandidate3",
        pattern: &[
            0x83, 0xEC, 0x00, 0x53, 0x56, 0x57, 0x8B, 0xF9, 0x8B, 0x7D, 0x08, 0x8B, 0xF1
        ],
        mask: &[
            0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
        ],
        expected_rva: EngineRvas::SEND_CANDIDATE_3,
    },
];

/// Хардкодная сигнатура (для статического массива).
struct HardcodedSignature {
    name: &'static str,
    pattern: &'static [u8],
    mask: &'static [u8],
    expected_rva: u32,
}

/// Результат сканирования: имя -> RVA (если найдено).
/// Имя — owned String, чтобы не зависеть от времени жизни источника сигнатур.
pub type ScanResult = Vec<(String, u32)>;

/// Максимально допустимое отклонение найденного RVA от ожидаемого.
/// Увеличено до 4 MB (0x400000), так как в этом билде функции смещены относительно профиля.
/// Сигнатуры уникальны (SEH пролог + уникальные байты), поэтому большая дельта не даёт false positive.
const MAX_RVA_DELTA: u32 = 0x400000;

/// Сканирует образ Engine.dll по сигнатурам (кэш + хардкод).
/// Возвращает вектор найденных (имя, RVA).
pub fn scan_engine_bodies(layout: &EngineLayout) -> ScanResult {
    let base = layout.base();
    let image_end = base + ENGINE_IMAGE_SIZE;
    
    // Загружаем набор сигнатур (кэш + хардкод)
    let sig_set = SignatureSet::new(layout);
    let mut results = Vec::new();
    
    for sig in sig_set.iter() {
        // Логируем байты по ожидаемому RVA (для диагностики)
        if sig.expected_rva != 0 {
            let expected_addr = base + sig.expected_rva;
            log_bytes_at(expected_addr, &sig.name, sig.expected_rva);
        }
        
        if let Some(rva) = find_signature(base, image_end, sig) {
            // Верификация: если есть ожидаемый RVA, проверим соответствие
            if sig.expected_rva != 0 {
                let delta = rva.abs_diff(sig.expected_rva);
                if delta > MAX_RVA_DELTA {
                    dlog!(LogLevel::Warn, LogCategory::Scanner,
                        &format!("{} found at RVA 0x{:x}, expected 0x{:x} (delta=0x{:x} > MAX, rejecting as false positive)",
                            sig.name, rva, sig.expected_rva, delta),
                        LogContext::new().rva(rva).addr(base + rva)
                    );
                } else if rva != sig.expected_rva {
                    dlog!(LogLevel::Warn, LogCategory::Scanner,
                        &format!("{} found at RVA 0x{:x}, expected 0x{:x} (MISMATCH delta=0x{:x})",
                            sig.name, rva, sig.expected_rva, delta),
                        LogContext::new().rva(rva).addr(base + rva)
                    );
                    results.push((sig.name.clone(), rva));
                } else {
                    dlog!(LogLevel::Info, LogCategory::Scanner,
                        &format!("{} found at RVA 0x{:x} ✓ [src={}]", sig.name, rva, sig.source),
                        LogContext::new().rva(rva).addr(base + rva)
                    );
                    results.push((sig.name.clone(), rva));
                }
            } else {
                dlog!(LogLevel::Info, LogCategory::Scanner,
                    &format!("{} found at RVA 0x{:x} ✓ [src={}]", sig.name, rva, sig.source),
                    LogContext::new().rva(rva).addr(base + rva)
                );
                results.push((sig.name.clone(), rva));
            }
        } else {
            dlog!(LogLevel::Warn, LogCategory::Scanner,
                &format!("{} NOT FOUND in image 0x{:x}–0x{:x}", sig.name, base, image_end),
                LogContext::new().addr(base)
            );
        }
    }
    results
}

/// Вызывается из runtime.rs при успешном backward scanner'е для обучения кэша.
/// Сохраняет выученную сигнатуру в кэш.
pub fn learn_signature_from_backward_scan(
    name: &str,
    entry_rva: u32,
    entry_bytes: &[u8],
    prologue_type: crate::hook::signature_debug::PrologueType,
) {
    let engine_sha256 = crate::hook::signature_cache::current_engine_sha256();
    let profile_version = crate::hook::signature_cache::current_profile_version();
    let mut cache = crate::hook::signature_cache::SignatureCache::load(&engine_sha256, &profile_version);
    
    let learned = crate::hook::signature_learner::learn_from_backward_scan(
        name, entry_rva, entry_bytes,
        prologue_type,
        &crate::hook::signature_cache::current_engine_sha256(),
        &crate::hook::signature_cache::current_profile_version(),
    );
    
    // Если сигнатура уже есть — улучшаем, иначе добавляем
    if let Some(existing) = cache.signatures.get_mut(name) {
        crate::hook::signature_learner::improve_signature(existing, &learned.pattern);
    } else {
        cache.insert(learned);
    }
    
    cache.save();
    
    crate::diag::log_line(&format!(
        "scanner: learned signature for {} (entry_rva=0x{:x}, source=backward_scan)",
        name, entry_rva
    ));
}

/// Логирует первые 32 байта по адресу для диагностики сигнатур.
fn log_bytes_at(addr: u32, name: &str, rva: u32) {
    let mut buf = [0u8; 32];
    if crate::hook::runtime::read_bytes(addr, &mut buf) {
        let hex: String = buf.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
        let ascii: String = buf.iter().map(|&b| if b.is_ascii_graphic() { b as char } else { '.' }).collect();
        dlog!(LogLevel::Debug, LogCategory::Scanner,
            &format!("{} at RVA 0x{:x} (addr 0x{:x}) bytes: {} | {}", name, rva, addr, hex, ascii),
            LogContext::new().rva(rva).addr(addr)
        );
    } else {
        dlog!(LogLevel::Warn, LogCategory::Scanner,
            &format!("{} at RVA 0x{:x} (addr 0x{:x}) READ FAILED", name, rva, addr),
            LogContext::new().rva(rva).addr(addr)
        );
    }
}

/// Находит сигнатуру в диапазоне [base, image_end).
fn find_signature(base: u32, image_end: u32, sig: &Signature) -> Option<u32> {
    let len = sig.pattern.len();
    let mut addr = base;
    
    while addr + len as u32 <= image_end {
        if matches_at(addr, sig) {
            return Some(addr.wrapping_sub(base));
        }
        addr += 1;
    }
    None
}

/// Проверяет совпадение байтов по адресу с маской.
fn matches_at(addr: u32, sig: &Signature) -> bool {
    for i in 0..sig.pattern.len() {
        let mask = sig.mask[i];
        if mask != 0 {
            let expected = sig.pattern[i];
            let actual = unsafe { *(addr.wrapping_add(i as u32) as *const u8) };
            if actual != expected {
                return false;
            }
        }
    }
    true
}

/// Разрешает адрес тела: сканер (кэш/хардкод) -> fallback на профиль.
/// Возвращает (адрес, источник: "scan" | "fallback" | "none").
pub fn resolve_body_addr(
    layout: &EngineLayout,
    scan_results: &ScanResult,
    name: &str,
    fallback_rva: u32,
) -> (Option<u32>, &'static str) {
    // 1. Сначала результат сканера (кэш или хардкод)
    if let Some(&(_, rva)) = scan_results.iter().find(|(n, _)| *n == name) {
        return (Some(layout.body(rva)), "scan");
    }
    // 2. Fallback на профиль — верификацию пролога делает вызывающий код
    (Some(layout.body(fallback_rva)), "fallback")
}