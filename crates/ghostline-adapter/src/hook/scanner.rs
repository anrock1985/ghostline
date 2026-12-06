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
use crate::hook::runtime::read_bytes;
use crate::hook::signature_cache::{SignatureCache, current_engine_sha256, current_profile_version};
use crate::hook::signature_learner::learn_from_backward_scan;
use std::time::Instant;

/// Длина быстрого префикса для поиска (байты с маской 0xFF в начале паттерна).
/// Для стандартного MSVC пролога это 3 байта: 55 8B EC (push ebp; mov ebp, esp).
const FAST_PREFIX_MAX: usize = 4;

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
/// Паттерны обновлены в 0.1.12: уникализированы через конкретный `sub esp, XX` и `mov [ebp-XX], esp`.
/// Общий SEH пролог: 55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 25 00 00 00 00
/// Далее уникальные байты для каждой функции (из debug log 0.1.11):
/// - ReceivedRawPacket: 83 EC 5C 53 56 57 89 65 F0  (sub esp,5C; push ebx,esi,edi; mov [ebp-10],esp)
/// - SendRawBunch:      83 EC 60 53 56 57 89 65 F0  (sub esp,60; push ebx,esi,edi; mov [ebp-10],esp)
/// - FlushNet:          83 EC 24 53 56 57 89 65 F0  (sub esp,24; push ebx,esi,edi; mov [ebp-10],esp)
/// - SendBunch:         83 EC 14 53 56 57 89 65 F0  (sub esp,14; push ebx,esi,edi; mov [ebp-10],esp)
/// - ReadInput:         83 EC 0C 53 56 57 89 65 F0  (без SEH, сразу sub esp,0C)
static HARDCODED_SIGNATURES: &[HardcodedSignature] = &[
    HardcodedSignature {
        name: "ReceivedRawPacket",
        // SEH пролог + уникальный sub esp,5C + push ebx,esi,edi + mov [ebp-10],esp
        pattern: &[
            0x55, 0x8B, 0xEC,           // push ebp; mov ebp, esp
            0x6A, 0xFF,                 // push -1
            0x68, 0x00, 0x00, 0x00, 0x00, // push handler (wildcard)
            0x64, 0xA1, 0x00, 0x00, 0x00, 0x00, // mov eax, fs:[0]
            0x50,                       // push eax
            0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00, // mov fs:[0], esp
            0x83, 0xEC, 0x5C,           // sub esp, 5C (УНИКАЛЬНО для ReceivedRawPacket)
            0x53, 0x56, 0x57,           // push ebx; push esi; push edi
            0x89, 0x65, 0xF0,           // mov [ebp-10], esp
        ],
        mask: &[
            0xFF, 0xFF, 0xFF,           // push ebp; mov ebp, esp
            0xFF, 0xFF,                 // push -1
            0xFF, 0x00, 0x00, 0x00, 0x00, // push handler (wildcard 4 bytes)
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // mov eax, fs:[0]
            0xFF,                       // push eax
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // mov fs:[0], esp
            0xFF, 0xFF, 0xFF,           // sub esp, 5C (конкретное значение!)
            0xFF, 0xFF, 0xFF,           // push ebx; push esi; push edi
            0xFF, 0xFF, 0xFF,           // mov [ebp-10], esp (конкретное значение!)
        ],
        expected_rva: EngineRvas::RECEIVED_RAW_PACKET,
    },
    HardcodedSignature {
        name: "SendRawBunch",
        // SEH пролог + уникальный sub esp,60 + mov [ebp-10],esp + mov edi, ecx + уникальная последовательность
        // Настоящий SendRawBunch (RVA 0x463100): после 89 65 F0 → 8B F9 C7 45 FC 00 00 00 00 9B 8B 75 08 83 7E 5C 00 74...
        // False positive (RVA 0x73db0): 8B F1 ... 9B D9 46 0C... (FPU инструкции)
        // False positive 2 (RVA 0x21ef20): тоже 8B F9, но дальше другая последовательность
        // Длина ~40 байт — уникальна для настоящего SendRawBunch
        pattern: &[
            0x55, 0x8B, 0xEC,
            0x6A, 0xFF,
            0x68, 0x00, 0x00, 0x00, 0x00,
            0x64, 0xA1, 0x00, 0x00, 0x00, 0x00,
            0x50,
            0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00,
            0x83, 0xEC, 0x60,           // sub esp, 60 (УНИКАЛЬНО)
            0x53, 0x56, 0x57,
            0x89, 0x65, 0xF0,           // mov [ebp-10], esp
            0x8B, 0xF9,                 // mov edi, ecx (vs 8B F1 у false positive 1)
            0xC7, 0x45, 0xFC, 0x00, 0x00, 0x00, 0x00, // mov [ebp-4], 0
            0x9B,                       // wait/fwait
            0x8B, 0x75, 0x08,           // mov esi, [ebp+8]
            0x83, 0x7E, 0x5C, 0x00,     // cmp dword [esi+5Ch], 0
            0x74,                       // jz short (vs 0F 85 у false positive)
        ],
        mask: &[
            0xFF, 0xFF, 0xFF,
            0xFF, 0xFF,
            0xFF, 0x00, 0x00, 0x00, 0x00,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF,           // sub esp, 60
            0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF,
            0xFF, 0xFF,                 // mov edi, ecx
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // mov [ebp-4], 0 (7 байт: C7 45 FC 00 00 00 00)
            0xFF,                       // wait
            0xFF, 0xFF, 0xFF,           // mov esi, [ebp+8]
            0xFF, 0xFF, 0xFF, 0xFF,     // cmp [esi+5Ch], 0
            0xFF,                       // jz short
        ],
        expected_rva: EngineRvas::SEND_RAW_BUNCH,
    },
    HardcodedSignature {
        name: "FlushNet",
        // SEH пролог + уникальный sub esp,24
        pattern: &[
            0x55, 0x8B, 0xEC,
            0x6A, 0xFF,
            0x68, 0x00, 0x00, 0x00, 0x00,
            0x64, 0xA1, 0x00, 0x00, 0x00, 0x00,
            0x50,
            0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00,
            0x83, 0xEC, 0x24,           // sub esp, 24 (УНИКАЛЬНО для FlushNet)
            0x53, 0x56, 0x57,
            0x89, 0x65, 0xF0,
        ],
        mask: &[
            0xFF, 0xFF, 0xFF,
            0xFF, 0xFF,
            0xFF, 0x00, 0x00, 0x00, 0x00,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF,           // sub esp, 24 (конкретное!)
            0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF,
        ],
        expected_rva: EngineRvas::FLUSH_NET,
    },
    HardcodedSignature {
        name: "SendBunch",
        // SEH пролог + уникальный sub esp,14
        pattern: &[
            0x55, 0x8B, 0xEC,
            0x6A, 0xFF,
            0x68, 0x00, 0x00, 0x00, 0x00,
            0x64, 0xA1, 0x00, 0x00, 0x00, 0x00,
            0x50,
            0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00,
            0x83, 0xEC, 0x14,           // sub esp, 14 (УНИКАЛЬНО для SendBunch)
            0x53, 0x56, 0x57,
            0x89, 0x65, 0xF0,
        ],
        mask: &[
            0xFF, 0xFF, 0xFF,
            0xFF, 0xFF,
            0xFF, 0x00, 0x00, 0x00, 0x00,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF,           // sub esp, 14 (конкретное!)
            0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF,
        ],
        expected_rva: EngineRvas::SEND_BUNCH,
    },
    HardcodedSignature {
        name: "ReadInput",
        // ОБНОВЛЁНО: реальный пролог от backward scanner (StackAlloc: 83 EC 0C 53 56 57 89 65 F0...)
        // pattern: 83 EC 0C 53 56 57 89 65 F0 C7 45 FC 00 00 00 00 (16 байт)
        pattern: &[
            0x83, 0xEC, 0x0C, 0x53, 0x56, 0x57, 0x89, 0x65, 0xF0,
            0xC7, 0x45, 0xFC, 0x00, 0x00, 0x00, 0x00,
        ],
        mask: &[
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ],
        expected_rva: 0x744C8, // реальный entry point от backward scanner
    },
    // TickFlush, TickDispatch, SendCandidate1/2/3 убраны из хардкода — placeholder'ы
    // не совпадают с реальными прологами и заставляют сканер ползть по всему образу.
    // Они выучатся через backward scanner после успешного хука сетевых функций.
    HardcodedSignature {
        name: "WSASend",
        // SEH пролог + sub esp,XX (подобрать по дампу Engine.dll)
        // В OpenSource ботах WSASend часто имеет SEH пролог + sub esp,XX
        pattern: &[
            0x55, 0x8B, 0xEC,
            0x6A, 0xFF,
            0x68, 0x00, 0x00, 0x00, 0x00,
            0x64, 0xA1, 0x00, 0x00, 0x00, 0x00,
            0x50,
            0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00,
            0x83, 0xEC, 0x28,           // sub esp, 28 (предположительно для WSASend)
            0x53, 0x56, 0x57,
            0x89, 0x65, 0xF0,
        ],
        mask: &[
            0xFF, 0xFF, 0xFF,
            0xFF, 0xFF,
            0xFF, 0x00, 0x00, 0x00, 0x00,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF,           // sub esp, XX (конкретное значение!)
            0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF,
        ],
        expected_rva: EngineRvas::SEND_RAW_BUNCH, // временно, обновится через backward scanner
    },
    HardcodedSignature {
        name: "SendPacket",
        // SEH пролог + sub esp,XX для UNetConnection::SendPacket
        // В Unreal Engine SendPacket часто имеет похожий пролог на SendRawBunch но с другим stack size
        pattern: &[
            0x55, 0x8B, 0xEC,
            0x6A, 0xFF,
            0x68, 0x00, 0x00, 0x00, 0x00,
            0x64, 0xA1, 0x00, 0x00, 0x00, 0x00,
            0x50,
            0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00,
            0x83, 0xEC, 0x40,           // sub esp, 40 (предположительно для SendPacket)
            0x53, 0x56, 0x57,
            0x89, 0x65, 0xF0,
        ],
        mask: &[
            0xFF, 0xFF, 0xFF,
            0xFF, 0xFF,
            0xFF, 0x00, 0x00, 0x00, 0x00,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF,           // sub esp, XX (конкретное значение!)
            0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF,
        ],
        expected_rva: EngineRvas::SEND_PACKET,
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
/// Увеличено до 8 MB (0x800000), так как в этом билде функции смещены относительно профиля (~3.5-4 MB).
/// Сигнатуры уникальны (SEH пролог + уникальные байты), поэтому большая дельта не даёт false positive.
const MAX_RVA_DELTA: u32 = 0x800000;

/// Сканирует образ Engine.dll по сигнатурам (кэш адресов + кэш сигнатур + хардкод).
/// Возвращает вектор найденных (имя, RVA).
pub fn scan_engine_bodies(layout: &EngineLayout) -> ScanResult {
    let base = layout.base();
    let image_end = base + ENGINE_IMAGE_SIZE;
    
    crate::diag::log_line(&format!(
        "scanner: scan_engine_bodies start base=0x{:x} end=0x{:x} size=0x{:x}",
        base, image_end, ENGINE_IMAGE_SIZE
    ));
    
    // 1. Пробуем загрузить адреса из кэша (мгновенный старт при повторных запусках)
    let engine_sha256 = crate::hook::signature_cache::current_engine_sha256();
    let profile_version = crate::hook::signature_cache::current_profile_version();
    let target_names = ["ReceivedRawPacket", "SendRawBunch", "FlushNet", "SendBunch", "ReadInput"];
    let cached = crate::hook::signature_cache::try_load_cached_addresses(layout, &engine_sha256, &profile_version, &target_names);
    
    let mut results = cached.clone();
    let cached_names: std::collections::HashSet<_> = cached.iter().map(|(n, _)| n.as_str()).collect();
    
    if !cached.is_empty() {
        crate::diag::log_line(&format!(
            "scanner: loaded {} addresses from cache, skipping scan for them",
            cached.len()
        ));
    }
    
    // 2. Загружаем набор сигнатур (кэш + хардкод) для оставшихся
    let sig_set = SignatureSet::new(layout);
    
    // Фильтруем только те сигнатуры, которых нет в кэше
    let sigs_to_scan: Vec<_> = sig_set.iter()
        .filter(|sig| !cached_names.contains(sig.name.as_str()))
        .collect();
    
    if sigs_to_scan.is_empty() {
        crate::diag::log_line(&format!(
            "scanner: all {} targets loaded from cache, skipping scan",
            target_names.len()
        ));
        return results;
    }
    
    crate::diag::log_line(&format!(
        "scanner: scanning {} remaining signatures", sigs_to_scan.len()
    ));
    
    for (idx, sig) in sigs_to_scan.iter().enumerate() {
        crate::diag::log_line(&format!(
            "scanner: scanning sig[{}/{}] name={} source={} pattern_len={} expected_rva=0x{:x}",
            idx + 1, sig_set.signatures.len(), sig.name, sig.source, sig.pattern.len(), sig.expected_rva
        ));
        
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
        
        crate::diag::log_line(&format!(
            "scanner: sig[{}/{}] {} result={}",
            idx + 1, sig_set.signatures.len(), sig.name,
            if results.iter().any(|(n, _)| *n == sig.name) { "FOUND" } else { "NOT_FOUND" }
        ));
    }
    
    crate::diag::log_line(&format!(
        "scanner: scan complete, {} results", results.len()
    ));
    
    // Объединяем с кэшированными и сохраняем новый кэш адресов
    let all_results: Vec<_> = results.into_iter().chain(cached.into_iter()).collect();
    crate::hook::signature_cache::save_addresses_cache(&all_results, layout, &engine_sha256, &profile_version);
    all_results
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

/// Находит сигнатуру в диапазоне [base, image_end) с оптимизацией:
/// - VirtualQuery для поиска EXECUTE регионов памяти
/// - Приоритетное сканирование: сначала регионы рядом с expected_rva
/// - Пакетное чтение 256KB чанками
/// - Быстрый поиск по префиксу (начальные байты с маской 0xFF, обычно 55 8B EC)
/// - Глобальный таймаут 10 сек на сигнатуру
/// Проверка таймаута внутри цикла поиска.
fn find_signature(base: u32, image_end: u32, sig: &Signature) -> Option<u32> {
    let pattern = &sig.pattern;
    let len = pattern.len();
    
    if len == 0 {
        return None;
    }
    
    let expected_rva = sig.expected_rva;
    let expected_addr = base + expected_rva;
    
    crate::diag::log_line(&format!(
        "scanner: find_signature start for {} base=0x{:x} end=0x{:x} len={} expected_rva=0x{:x} (addr=0x{:x})",
        sig.name, base, image_end, len, expected_rva, expected_addr
    ));
    
    // Глобальный таймаут на сигнатуру — защита от зависания на одном регионе
    let sig_timeout_secs = 10;
    let sig_start = Instant::now();
    
    // Получаем список читаемых регионов через VirtualQuery
    let readable_regions = get_readable_regions(base, image_end);
    
    if readable_regions.is_empty() {
        crate::diag::log_line(&format!(
            "scanner: no readable regions found for {}, falling back to byte scanner", sig.name
        ));
        return find_signature_byte(base, image_end, sig);
    }
    
    // Сортируем регионы по приоритету: ближе к expected_addr — выше приоритет
    let mut prioritized_regions = readable_regions;
    prioritized_regions.sort_by(|&(base_a, size_a), &(base_b, size_b)| {
        let mid_a = base_a as i64 + (size_a as i64 / 2);
        let mid_b = base_b as i64 + (size_b as i64 / 2);
        let dist_a = (mid_a - expected_addr as i64).abs();
        let dist_b = (mid_b - expected_addr as i64).abs();
        dist_a.cmp(&dist_b)
    });
    
    crate::diag::log_line(&format!(
        "scanner: {} executable regions sorted by proximity to expected RVA 0x{:x}",
        prioritized_regions.len(), expected_rva
    ));
    
    // Сканируем регионы по приоритету
    for (region_base, region_size) in prioritized_regions {
        // Проверяем таймаут перед каждым регионом
        if sig_start.elapsed().as_secs() >= sig_timeout_secs {
            crate::diag::log_line(&format!(
                "scanner: {} timeout after {}s, skipping remaining regions", sig.name, sig_timeout_secs
            ));
            return None;
        }
        
        crate::diag::log_line(&format!(
            "scanner: scanning region 0x{:x}-0x{:x} for {}", region_base, region_base + region_size, sig.name
        ));
        
        if region_size < len as u32 {
            continue;
        }
        
        // Сначала пробуем окно вокруг expected_rva — функция должна быть рядом
        if expected_rva != 0 && expected_addr >= region_base && expected_addr < region_base + region_size {
            let window_size: u32 = 4096; // ±4KB вокруг expected_rva
            let window_start = expected_addr.saturating_sub(window_size);
            let window_end = (expected_addr + window_size).min(region_base + region_size);
            let window_addr = window_start.max(region_base);
            
            if window_addr < window_end {
                crate::diag::log_line(&format!(
                    "scanner: {} trying window around expected_rva: 0x{:x}-0x{:x}", sig.name, window_addr, window_end
                ));
                if let Some(rva) = scan_region(base, window_addr, window_end - window_addr, sig, len, sig_start, sig_timeout_secs) {
                    crate::diag::log_line(&format!(
                        "scanner: {} found at RVA 0x{:x} in window around expected_rva", sig.name, rva
                    ));
                    let engine_sha256 = crate::hook::signature_cache::current_engine_sha256();
                    let profile_version = crate::hook::signature_cache::current_profile_version();
                    let mut results = Vec::new();
                    results.push((sig.name.clone(), rva));
                    crate::hook::signature_cache::save_addresses_cache(
                        &results, 
                        &crate::hook::engine::EngineLayout::new(base).unwrap(), 
                        &engine_sha256, &profile_version
                    );
                    return Some(rva);
                }
                crate::diag::log_line(&format!(
                    "scanner: {} not found in window around expected_rva, falling back to full region scan", sig.name
                ));
            }
        }
        
        if let Some(rva) = scan_region(base, region_base, region_size, sig, len, sig_start, sig_timeout_secs) {
            crate::diag::log_line(&format!(
                "scanner: {} found at RVA 0x{:x} in region 0x{:x}", sig.name, rva, region_base
            ));
            // Сохраняем кэш адресов после каждого успешного нахождения
            let engine_sha256 = crate::hook::signature_cache::current_engine_sha256();
            let profile_version = crate::hook::signature_cache::current_profile_version();
            let mut results = Vec::new();
            results.push((sig.name.clone(), rva));
            crate::hook::signature_cache::save_addresses_cache(
                &results, 
                &crate::hook::engine::EngineLayout::new(base).unwrap(), 
                &engine_sha256, &profile_version
            );
            return Some(rva);
        }
    }
    
    // Fallback на байтовый сканер если не нашли в читаемых регионах
    crate::diag::log_line(&format!(
        "scanner: region scan failed for {}, falling back to byte scanner", sig.name
    ));
    find_signature_byte(base, image_end, sig)
}

/// Получает список читаемых регионов памяти через VirtualQuery.
/// Возвращает вектор (base_addr, size) для регионов с READ/EXECUTE правами.
fn get_readable_regions(base: u32, image_end: u32) -> Vec<(u32, u32)> {
    use crate::hook::runtime::{VirtualQuery, MemoryBasicInformation, MEM_COMMIT, PAGE_READONLY, PAGE_READWRITE_, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD};
    
    let mut regions = Vec::new();
    let mut addr = base as usize;
    let end_addr = image_end as usize;
    
    crate::diag::log_line(&format!(
        "scanner: get_readable_regions start base=0x{:x} end=0x{:x}", base, image_end
    ));
    
    while addr < end_addr {
        let mut mbi: MemoryBasicInformation = unsafe { std::mem::zeroed() };
        let result = unsafe {
            VirtualQuery(
                addr as *const std::ffi::c_void,
                &mut mbi,
                std::mem::size_of::<MemoryBasicInformation>(),
            )
        };
        
        crate::diag::log_line(&format!(
            "scanner: VirtualQuery at 0x{:x} result={}", addr, result
        ));
        
        if result == 0 {
            crate::diag::log_line(&format!(
                "scanner: VirtualQuery returned 0 at 0x{:x}, breaking", addr
            ));
            break;
        }
        
        let region_size = mbi.region_size.max(0x1000);
        let region_base = mbi.base_address as usize;
        
        crate::diag::log_line(&format!(
            "scanner: region base=0x{:x} size=0x{:x} state=0x{:x} protect=0x{:x}",
            region_base, region_size, mbi.state, mbi.protect
        ));
        
        // Проверяем, что регион коммичен и имеет EXECUTE права (код находится в EXECUTE регионах)
        let executable = mbi.state == MEM_COMMIT 
            && (mbi.protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0
            && (mbi.protect & PAGE_GUARD) == 0; // не PAGE_GUARD
        
        if executable {
            let region_end = (region_base + region_size).min(end_addr);
            if region_end > region_base {
                regions.push((region_base as u32, (region_end - region_base) as u32));
                crate::diag::log_line(&format!(
                    "scanner: executable region 0x{:x}-0x{:x} protect=0x{:x}",
                    region_base, region_end, mbi.protect
                ));
            }
        } else {
            crate::diag::log_line(&format!(
                "scanner: skipping non-executable region 0x{:x}-0x{:x} (protect=0x{:x})",
                region_base, region_base + region_size, mbi.protect
            ));
        }
        
        let next_addr = region_base + region_size;
        if next_addr <= addr {
            break;
        }
        addr = next_addr;
    }
    
    crate::diag::log_line(&format!(
        "scanner: get_readable_regions found {} regions", regions.len()
    ));
    
    regions
}

/// Сканирует один непрерывный читаемый регион памяти.
/// Оптимизирован: быстрый поиск по префиксу (байты с маской 0xFF в начале),
/// затем проверка полного паттерна.
/// `sig_start` — время начала сканирования сигнатуры (для глобального таймаута).
fn scan_region(
    base: u32,
    region_base: u32,
    region_size: u32,
    sig: &Signature,
    len: usize,
    sig_start: Instant,
    sig_timeout_secs: u64,
) -> Option<u32> {
    const CHUNK_SIZE: usize = 256 * 1024; // 256KB чанки
    const OVERLAP: usize = 256;
    const MAX_CHUNKS_PER_REGION: usize = 4; // 1MB на регион — достаточно для большинства, быстро переходим к следующему
    
    let pattern = &sig.pattern;
    let mask = &sig.mask;
    let region_end = region_base + region_size;
    
    // Строим быстрый префикс: последовательные байты в начале паттерна с маской 0xFF.
    // Для стандартного MSVC пролога это 55 8B EC (push ebp; mov ebp, esp).
    let mut prefix_len = 0;
    while prefix_len < len.min(FAST_PREFIX_MAX) && mask[prefix_len] == 0xFF {
        prefix_len += 1;
    }
    let prefix = &pattern[..prefix_len];
    
    crate::diag::log_line(&format!(
        "scanner: {} prefix_len={} prefix={:02x?}", sig.name, prefix_len, prefix
    ));
    
    let mut addr = region_base;
    let mut chunk_buf = vec![0u8; CHUNK_SIZE + OVERLAP];
    let mut chunks_processed = 0;
    
    while addr + len as u32 <= region_end {
        // Глобальный таймаут внутри региона — защита от зависания на read_bytes
        if sig_start.elapsed().as_secs() >= sig_timeout_secs {
            crate::diag::log_line(&format!(
                "scanner: {} timeout inside region 0x{:x} after {}s", sig.name, region_base, sig_timeout_secs
            ));
            break;
        }
        // Защита от зависания на огромных регионах
        if chunks_processed >= MAX_CHUNKS_PER_REGION {
            crate::diag::log_line(&format!(
                "scanner: WARNING: max chunks ({}) reached for region 0x{:x}, stopping scan",
                MAX_CHUNKS_PER_REGION, region_base
            ));
            break;
        }
        chunks_processed += 1;
        
        let remaining = region_end - addr;
        let read_size = (remaining as usize).min(CHUNK_SIZE) as usize;
        
        if !read_bytes(addr, &mut chunk_buf[..read_size]) {
            crate::diag::log_line(&format!(
                "scanner: {} read_bytes failed at 0x{:x} in region 0x{:x} (read_size={})", sig.name, addr, region_base, read_size
            ));
            addr += read_size as u32;
            continue;
        }
        
        if read_size < len {
            addr += read_size as u32;
            continue;
        }
        
        // Быстрый поиск префикса
        let search_end = read_size - len + 1;
        let mut offset = 0usize;
        let mut pattern_checks = 0u32;
        
        while offset < search_end {
            // Проверка таймаута каждые 4096 итераций (не на каждой, чтобы не тормозить)
            if (offset & 0xFFF) == 0 && sig_start.elapsed().as_secs() >= sig_timeout_secs {
                crate::diag::log_line(&format!(
                    "scanner: {} timeout during search at offset 0x{:x}", sig.name, offset
                ));
                return None;
            }
            
            // Ищем префикс
            let mut found = false;
            if prefix_len == 1 {
                // Специализация для 1 байта — простой поиск
                for i in offset..search_end {
                    if chunk_buf[i] == prefix[0] {
                        offset = i;
                        found = true;
                        break;
                    }
                }
            } else if prefix_len == 2 {
                for i in offset..search_end {
                    if chunk_buf[i] == prefix[0] && chunk_buf[i + 1] == prefix[1] {
                        offset = i;
                        found = true;
                        break;
                    }
                }
            } else if prefix_len == 3 {
                for i in offset..search_end {
                    if chunk_buf[i] == prefix[0] && chunk_buf[i + 1] == prefix[1] && chunk_buf[i + 2] == prefix[2] {
                        offset = i;
                        found = true;
                        break;
                    }
                }
            } else {
                // Общий случай для prefix_len >= 4
                for i in offset..search_end {
                    let mut ok = true;
                    for j in 0..prefix_len {
                        if chunk_buf[i + j] != prefix[j] {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        offset = i;
                        found = true;
                        break;
                    }
                }
            }
            
            if !found {
                crate::diag::log_line(&format!(
                    "scanner: {} prefix not found in chunk at 0x{:x}, search_end={}", sig.name, addr, search_end
                ));
                break; // префикс не найден в оставшейся части чанка
            }
            
            crate::diag::log_line(&format!(
                "scanner: {} prefix found at offset 0x{:x} (addr=0x{:x}), checking full pattern", sig.name, offset, addr + offset as u32
            ));
            
            // Префикс найден — проверяем полный паттерн
            pattern_checks += 1;
            let mut ok = true;
            for i in 0..len {
                let m = mask[i];
                if m != 0 && chunk_buf[offset + i] != pattern[i] {
                    ok = false;
                    break;
                }
            }
            if ok {
                let found_addr = addr + offset as u32;
                crate::diag::log_line(&format!(
                    "scanner: {} PATTERN FOUND at offset 0x{:x} (addr=0x{:x}) pattern_checks={}", sig.name, offset, found_addr, pattern_checks
                ));
                return Some(found_addr.wrapping_sub(base));
            }
            
            offset += 1; // продолжаем поиск после текущей позиции
        }
        
        addr += (read_size.saturating_sub(OVERLAP)) as u32;
    }
    
    if chunks_processed > 0 {
        crate::diag::log_line(&format!(
            "scanner: {} scanned {} chunks in region 0x{:x}-0x{:x}", 
            sig.name, chunks_processed, region_base, region_end
        ));
    }
    None
}

/// Старый надёжный байтовый сканер (fallback).
fn find_signature_byte(base: u32, image_end: u32, sig: &Signature) -> Option<u32> {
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

/// Проверяет совпадение байтов по адресу с маской (fallback для коротких паттернов).
fn matches_at(addr: u32, sig: &Signature) -> bool {
    let len = sig.pattern.len();
    let mut buf = vec![0u8; len];
    if !read_bytes(addr, &mut buf) {
        return false;
    }
    for i in 0..len {
        let mask = sig.mask[i];
        if mask != 0 && buf[i] != sig.pattern[i] {
            return false;
        }
    }
    true
}

/// Образ `Engine.dll` для разбора PE-таблиц (импортов, экспортов) по RVA через
/// безопасное чтение памяти.
struct EngineImage {
    base: u32,
}

impl crate::hook::imports::ImageMemory for EngineImage {
    fn read(&self, rva: u32, out: &mut [u8]) -> bool {
        crate::hook::runtime::read_bytes(self.base.wrapping_add(rva), out)
    }
}

/// Похожи ли первые байты на точку входа x86-функции: `push ebp; mov ebp,esp`
/// (SEH/standard) либо `sub esp, imm` (StackAlloc без frame pointer, как
/// `UNetConnection::ReadInput`).
fn plausible_entry(bytes: &[u8]) -> bool {
    bytes.len() >= 3
        && ((bytes[0] == 0x55 && bytes[1] == 0x8B && bytes[2] == 0xEC)
            || ((bytes[0] == 0x83 || bytes[0] == 0x81) && bytes[1] == 0xEC))
}

/// Разрешает адрес тела: SignatureCache (выученные) -> сканер (кэш/хардкод) -> fallback на профиль.
/// Возвращает (адрес, источник: "export" | "cache" | "scan" | "fallback" | "none").
pub fn resolve_body_addr(
    layout: &EngineLayout,
    scan_results: &ScanResult,
    name: &str,
    fallback_rva: u32,
    signature_cache: Option<&crate::hook::signature_cache::SignatureCache>,
) -> (Option<u32>, &'static str) {
    // 0. Таблица экспортов — самый устойчивый якорь: имена стабильны, а RVA и
    //    байтовые прологи при пересборке меняются. Разворачиваем thunk к телу и
    //    принимаем адрес только если он похож на точку входа функции.
    if let Some(marker) = crate::hook::engine::export_marker(name) {
        let image = EngineImage { base: layout.base() };
        if let Some(body_rva) =
            crate::hook::exports::resolve_export_body(&image, marker, ENGINE_IMAGE_SIZE)
        {
            let mut entry = [0_u8; 4];
            let addr = layout.body(body_rva);
            let plausible = crate::hook::runtime::read_bytes(addr, &mut entry)
                && plausible_entry(&entry);
            if plausible {
                crate::diag::log_line(&format!(
                    "scanner: resolve_body_addr name={name} EXPORT HIT entry_rva=0x{body_rva:x} (marker='{marker}')"
                ));
                return (Some(addr), "export");
            }
            crate::diag::log_line(&format!(
                "scanner: resolve_body_addr name={name} EXPORT WEAK entry_rva=0x{body_rva:x} (marker='{marker}') — пролог не похож на точку входа, продолжаем поиск"
            ));
        } else {
            crate::diag::log_line(&format!(
                "scanner: resolve_body_addr name={name} EXPORT MISS (marker='{marker}')"
            ));
        }
    }
    // 1. Сначала SignatureCache (выученные сигнатуры) — максимальный приоритет для send-кандидатов
    if let Some(cache) = signature_cache {
        crate::diag::log_line(&format!(
            "scanner: resolve_body_addr name={} cache_size={} cache_sha={} cache_ver={}", 
            name, cache.signatures.len(), cache.engine_sha256, cache.profile_version
        ));
        if let Some(cached) = cache.get(name) {
            crate::diag::log_line(&format!(
                "scanner: resolve_body_addr name={} CACHE HIT entry_rva=0x{:x}", name, cached.entry_rva
            ));
            return (Some(layout.body(cached.entry_rva)), "cache");
        } else {
            crate::diag::log_line(&format!(
                "scanner: resolve_body_addr name={} CACHE MISS (keys: {:?})", 
                name, cache.signatures.keys().collect::<Vec<_>>()
            ));
        }
    } else {
        crate::diag::log_line(&format!(
            "scanner: resolve_body_addr name={} NO CACHE PROVIDED", name
        ));
    }
    // 2. Затем результат сканера (кэш адресов или хардкод)
    if let Some(&(_, rva)) = scan_results.iter().find(|(n, _)| *n == name) {
        crate::diag::log_line(&format!(
            "scanner: resolve_body_addr name={} SCAN HIT rva=0x{:x}", name, rva
        ));
        return (Some(layout.body(rva)), "scan");
    }
    // 3. Fallback на профиль — верификацию пролога делает вызывающий код
    crate::diag::log_line(&format!(
        "scanner: resolve_body_addr name={} FALLBACK rva=0x{:x}", name, fallback_rva
    ));
    (Some(layout.body(fallback_rva)), "fallback")
}