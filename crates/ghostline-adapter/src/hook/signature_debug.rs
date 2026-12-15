//! Детальное логирование работы signature scanner.
//!
//! Логирует: позиции совпадений, near-misses, false positives, прогресс сканирования.
//!
//! Включает backward scanner для поиска точки входа функции от известного адреса внутри неё.

use crate::hook::engine::EngineLayout;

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

    pub fn with_near_misses(mut self, v: bool) -> Self {
        self.log_near_misses = v;
        self
    }
    pub fn with_false_positives(mut self, v: bool) -> Self {
        self.log_false_positives = v;
        self
    }
    pub fn with_progress(mut self, every: u32) -> Self {
        self.log_progress_every = every;
        self
    }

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
            if self.log_progress_every > 0
                && addr.wrapping_sub(last_progress) >= self.log_progress_every
            {
                let ctx = crate::hook::debug_logger::LogContext::new()
                    .addr(addr)
                    .rva(addr - self.engine_base);
                crate::dlog!(
                    crate::hook::debug_logger::LogLevel::Trace,
                    crate::hook::debug_logger::LogCategory::Signature,
                    &format!(
                        "scan progress {}: 0x{:08x} ({:.1}%)",
                        name,
                        addr,
                        (addr - self.engine_base) as f32
                            / (self.engine_end - self.engine_base) as f32
                            * 100.0
                    ),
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
                    let ctx = crate::hook::debug_logger::LogContext::new()
                        .rva(rva)
                        .addr(addr);
                    crate::dlog!(
                        crate::hook::debug_logger::LogLevel::Info,
                        crate::hook::debug_logger::LogCategory::Signature,
                        &format!(
                            "{} FOUND at RVA 0x{:06x} ✓ quality={:.1}%",
                            name,
                            rva,
                            quality * 100.0
                        ),
                        ctx
                    );
                    matches.push(match_info);
                    break; // first match wins
                } else if self.log_near_misses && quality > 0.5 {
                    let ctx = crate::hook::debug_logger::LogContext::new()
                        .rva(rva)
                        .addr(addr);
                    crate::dlog!(
                        crate::hook::debug_logger::LogLevel::Debug,
                        crate::hook::debug_logger::LogCategory::Signature,
                        &format!(
                            "{} near-miss at RVA 0x{:06x} quality={:.1}% delta=0x{:x}",
                            name,
                            rva,
                            quality * 100.0,
                            delta
                        ),
                        ctx
                    );
                    matches.push(match_info);
                } else if self.log_false_positives {
                    let ctx = crate::hook::debug_logger::LogContext::new()
                        .rva(rva)
                        .addr(addr);
                    crate::dlog!(
                        crate::hook::debug_logger::LogLevel::Trace,
                        crate::hook::debug_logger::LogCategory::Signature,
                        &format!(
                            "{} false positive at RVA 0x{:06x} quality={:.1}%",
                            name,
                            rva,
                            quality * 100.0
                        ),
                        ctx
                    );
                    matches.push(match_info);
                }
            }

            addr += 1;
        }

        let _scan_time = crate::hook::debug_logger::now_ms() - start;

        let found_rva = matches
            .iter()
            .find(|m| m.delta_from_expected == 0)
            .map(|m| m.rva);

        if found_rva.is_none() && expected_rva != 0 {
            let ctx = crate::hook::debug_logger::LogContext::new().rva(expected_rva);
            crate::dlog!(
                crate::hook::debug_logger::LogLevel::Warn,
                crate::hook::debug_logger::LogCategory::Signature,
                &format!(
                    "{} NOT FOUND (expected 0x{:06x}, {} candidates)",
                    name,
                    expected_rva,
                    matches.len()
                ),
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
                if actual == expected {
                    count += 1;
                }
            }
        }
        count
    }
}

static mut SCAN_START: u64 = 0;

/// Обёртка для детального сканирования с логированием (использует новый сканер с кэшем).
pub fn scan_with_debug(
    layout: &crate::hook::engine::EngineLayout,
) -> crate::hook::scanner::ScanResult {
    unsafe {
        SCAN_START = crate::hook::debug_logger::now_ms();
    }

    // Используем новый сканер с кэшем
    let results = crate::hook::scanner::scan_engine_bodies(layout);

    let total_time = crate::hook::debug_logger::now_ms() - unsafe { SCAN_START };
    let ctx = crate::hook::debug_logger::LogContext::new();
    crate::dlog!(
        crate::hook::debug_logger::LogLevel::Info,
        crate::hook::debug_logger::LogCategory::Signature,
        &format!(
            "SCAN COMPLETE: {} signatures in {}ms",
            results.len(),
            total_time
        ),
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
/// Ищет стандартные прологи x86 в порядке приоритета:
/// 1. SEH пролог MSVC (55 8B EC 6A FF 68 ... 64 A1 ... 50 64 89 25) — реальная точка входа функции
/// 2. Стандартный пролог (55 8B EC) — если SEH не найден
/// 3. StackAlloc (83 EC XX / 81 EC XX XX XX XX) — только если выше не найдено в разумном диапазоне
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

    let mut seh_match: Option<BackwardScanResult> = None;
    let mut seh_distance = u32::MAX;
    let mut standard_match: Option<BackwardScanResult> = None;
    let mut standard_distance = u32::MAX;
    let mut stackalloc_match: Option<BackwardScanResult> = None;
    let mut stackalloc_distance = 0u32; // ищем максимальный offset (самый дальний function entry)

    // ВАЖНО: Сначала собираем ВСЕ стандартные прологи (55 8B EC) в диапазоне 50..500,
    // чтобы потом проверить каждый на предмет function entry (sub esp >= 0x14 + push regs + frame setup)
    // Это решает проблему: generic standard_match находит inner prologue раньше,
    // и мы должны отфильтровать только настоящие function entry.
    struct StandardPrologueCandidate {
        offset: u32,
        addr: u32,
        rva: u32,
    }
    let mut standard_candidates: Vec<StandardPrologueCandidate> = Vec::new();

    // Ищем назад от known_addr
    for offset in 1..=search_limit {
        let addr = known_addr.wrapping_sub(offset);

        // Не выходим за границы модуля
        if addr < module_start {
            break;
        }

        // Читаем байты по адресу
        let bytes = unsafe {
            std::slice::from_raw_parts(
                addr as *const u8,
                24.min(search_limit - offset + 1) as usize,
            )
        };

        if bytes.len() < 3 {
            continue;
        }

        // Лог прогресса каждые 256 байт
        if offset % 256 == 0 {
            let hex: String = bytes
                .iter()
                .take(8)
                .map(|b| format!("{:02x}", b))
                .collect::<Vec<_>>()
                .join(" ");
            crate::dlog!(
                crate::hook::debug_logger::LogLevel::Trace,
                crate::hook::debug_logger::LogCategory::Signature,
                &format!(
                    "backward_scan: offset={} addr=0x{:x} bytes={}",
                    offset, addr, hex
                ),
                crate::hook::debug_logger::LogContext::new()
                    .addr(addr)
                    .rva(addr - base)
            );
        }

        if bytes.len() < 3 {
            continue;
        }

        // === ПРИОРИТЕТ 1: Полный SEH пролог MSVC (гибкий) ===
        // 55 8B EC 6A FF 68 XX XX XX XX 64 A1 00 00 00 00 50 64 89 25 XX XX XX XX
        // Фиксированные байты: 0,1,2,3,4,5, 10,11,12,13,14,15, 16,17,18,19
        // Переменные: 6-9 (handler addr), 20-23 (frame addr)
        if bytes.len() >= 20
            && bytes[0] == 0x55
            && bytes[1] == 0x8B
            && bytes[2] == 0xEC
            && bytes[3] == 0x6A
            && bytes[4] == 0xFF
            && bytes[5] == 0x68
            && bytes[10] == 0x64
            && bytes[11] == 0xA1
            && bytes[12] == 0x00
            && bytes[13] == 0x00
            && bytes[14] == 0x00
            && bytes[15] == 0x00
            && bytes[16] == 0x50
            && bytes[17] == 0x64
            && bytes[18] == 0x89
            && bytes[19] == 0x25
        {
            let rva = addr - base;
            let result = BackwardScanResult {
                entry_rva: rva,
                entry_addr: addr,
                offset_from_known: offset,
                prologue_type: PrologueType::Seh,
            };

            if offset < seh_distance {
                seh_distance = offset;
                seh_match = Some(result);
                let hex: String = bytes
                    .iter()
                    .take(20)
                    .map(|b| format!("{:02x}", b))
                    .collect::<Vec<_>>()
                    .join(" ");
                crate::dlog!(
                    crate::hook::debug_logger::LogLevel::Debug,
                    crate::hook::debug_logger::LogCategory::Signature,
                    &format!(
                        "backward_scan: SEH FOUND offset={} rva=0x{:x} bytes={}",
                        offset, rva, hex
                    ),
                    crate::hook::debug_logger::LogContext::new()
                        .rva(rva)
                        .addr(addr)
                );
            }
        }

        // === Сбор стандартных прологов (55 8B EC) для проверки function entry ===
        // Запоминаем все стандартные прологи в диапазоне 50..2000 для последующей валидации
        // (расширен с 500 до 2000 - функции могут быть дальше)
        if bytes[0] == 0x55 && bytes[1] == 0x8B && bytes[2] == 0xEC && (50..=2000).contains(&offset)
        {
            standard_candidates.push(StandardPrologueCandidate {
                offset,
                addr,
                rva: addr - base,
            });
            eprintln!(
                "[BACKWARD_SCAN] collected standard prologue candidate offset={} rva=0x{:x} addr=0x{:x}",
                offset,
                addr - base,
                addr
            );
        }

        // === ДОПОЛНИТЕЛЬНЫЙ ПОИСК: ищем sub esp ≥ 0x14 БЕЗ требования 55 8B EC ===
        // Engine.dll может использовать оптимизированные прологи без frame pointer
        // Ищем: 83 EC XX (где XX >= 0x14) или 81 EC XX XX XX XX (где значение >= 0x14)
        // в диапазоне 50..2000
        if (50..=2000).contains(&offset) {
            if bytes.len() >= 3 && bytes[0] == 0x83 && bytes[1] == 0xEC {
                let stack_size = bytes[2] as u32;
                if stack_size >= 0x14 {
                    // Нашли sub esp, imm8 ≥ 0x14 - запоминаем как кандидата
                    standard_candidates.push(StandardPrologueCandidate {
                        offset,
                        addr,
                        rva: addr - base,
                    });
                    eprintln!(
                        "[BACKWARD_SCAN] collected StackAlloc(imm8) candidate offset={} rva=0x{:x} stack_size=0x{:x}",
                        offset,
                        addr - base,
                        stack_size
                    );
                }
            } else if bytes.len() >= 6 && bytes[0] == 0x81 && bytes[1] == 0xEC {
                let stack_size = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
                if stack_size >= 0x14 {
                    standard_candidates.push(StandardPrologueCandidate {
                        offset,
                        addr,
                        rva: addr - base,
                    });
                    eprintln!(
                        "[BACKWARD_SCAN] collected StackAlloc(imm32) candidate offset={} rva=0x{:x} stack_size=0x{:x}",
                        offset,
                        addr - base,
                        stack_size
                    );
                }
            }
        }

        // === ПРИОРИТЕТ 2: Стандартный пролог (55 8B EC) с 6A FF (SEH) ===
        // Только если полный SEH не найден — generic fallback
        if seh_match.is_none() && bytes[0] == 0x55 && bytes[1] == 0x8B && bytes[2] == 0xEC {
            let prologue_type = if bytes.len() >= 5 && bytes[3] == 0x6A && bytes[4] == 0xFF {
                PrologueType::Seh
            } else {
                PrologueType::Standard
            };

            let rva = addr - base;
            let result = BackwardScanResult {
                entry_rva: rva,
                entry_addr: addr,
                offset_from_known: offset,
                prologue_type,
            };

            if offset < standard_distance {
                standard_distance = offset;
                standard_match = Some(result);
                let hex: String = bytes
                    .iter()
                    .take(12)
                    .map(|b| format!("{:02x}", b))
                    .collect::<Vec<_>>()
                    .join(" ");
                crate::dlog!(
                    crate::hook::debug_logger::LogLevel::Debug,
                    crate::hook::debug_logger::LogCategory::Signature,
                    &format!(
                        "backward_scan: STANDARD FOUND type={:?} offset={} rva=0x{:x} bytes={}",
                        prologue_type, offset, rva, hex
                    ),
                    crate::hook::debug_logger::LogContext::new()
                        .rva(rva)
                        .addr(addr)
                );
            }
        }
    }

    // === ПРИОРИТЕТ 3 (действует ПЕРЕД generic Standard): StackAlloc FUNCTION ENTRY detection ===
    // Проверяем собранных кандидатов на предмет настоящего function entry.
    // Кандидаты двух типов:
    //  1. 55 8B EC пролог - смотрим вперед за sub esp ≥ 0x14
    //  2. Прямой sub esp ≥ 0x14 - валидируем на месте
    // Выбираем ДАЛЬНЕЙШИЙ (max offset) валидный function entry
    for candidate in &standard_candidates {
        // Читаем байты по адресу кандидата
        let bytes_at_candidate =
            unsafe { std::slice::from_raw_parts(candidate.addr as *const u8, 48) };

        if bytes_at_candidate.len() < 6 {
            continue;
        }

        let mut is_function_entry = false;
        let mut stack_size = 0u32;
        let mut has_55_8b_ec_prologue = false;

        // Тип 1: Кандидат это 55 8B EC - смотрим вперед (addr + 3)
        if bytes_at_candidate[0] == 0x55
            && bytes_at_candidate[1] == 0x8B
            && bytes_at_candidate[2] == 0xEC
        {
            has_55_8b_ec_prologue = true;
            let forward_bytes = unsafe {
                std::slice::from_raw_parts(
                    (candidate.addr as usize).wrapping_add(3) as *const u8,
                    48,
                )
            };

            if forward_bytes.len() >= 3 {
                // Проверяем sub esp, imm8: 83 EC XX
                if forward_bytes[0] == 0x83 && forward_bytes[1] == 0xEC {
                    stack_size = forward_bytes[2] as u32;
                    if stack_size >= 0x14 {
                        is_function_entry = true;
                    }
                }
                // Проверяем sub esp, imm32: 81 EC XX XX XX XX
                else if forward_bytes[0] == 0x81
                    && forward_bytes[1] == 0xEC
                    && forward_bytes.len() >= 6
                {
                    stack_size = u32::from_le_bytes([
                        forward_bytes[2],
                        forward_bytes[3],
                        forward_bytes[4],
                        forward_bytes[5],
                    ]);
                    if stack_size >= 0x14 {
                        is_function_entry = true;
                    }
                }
            }
        }
        // Тип 2: Кандидат это ПРЯМОЙ sub esp ≥ 0x14 - валидируем на месте
        else if bytes_at_candidate[0] == 0x83 && bytes_at_candidate[1] == 0xEC {
            stack_size = bytes_at_candidate[2] as u32;
            if stack_size >= 0x14 {
                is_function_entry = true;
            }
        } else if bytes_at_candidate[0] == 0x81
            && bytes_at_candidate[1] == 0xEC
            && bytes_at_candidate.len() >= 6
        {
            stack_size = u32::from_le_bytes([
                bytes_at_candidate[2],
                bytes_at_candidate[3],
                bytes_at_candidate[4],
                bytes_at_candidate[5],
            ]);
            if stack_size >= 0x14 {
                is_function_entry = true;
            }
        }

        // Дополнительная проверка: есть ли push regs / frame setup (для логирования)
        let check_bytes = if has_55_8b_ec_prologue {
            // Для 55 8B EC смотрим после sub esp
            unsafe {
                std::slice::from_raw_parts(
                    (candidate.addr as usize).wrapping_add(6) as *const u8,
                    32,
                )
            }
        } else {
            // Для прямого sub esp смотрим после него
            unsafe {
                std::slice::from_raw_parts(
                    (candidate.addr as usize).wrapping_add(if bytes_at_candidate[0] == 0x83 {
                        3
                    } else {
                        6
                    }) as *const u8,
                    32,
                )
            }
        };

        let has_push_regs = if is_function_entry && check_bytes.len() >= 10 {
            check_bytes[..10.min(check_bytes.len())]
                .iter()
                .any(|&b| b == 0x53 || b == 0x56 || b == 0x57)
        } else {
            false
        };

        let has_frame_setup = if is_function_entry && check_bytes.len() >= 10 {
            check_bytes[..10.min(check_bytes.len())]
                .windows(3)
                .any(|w| w == [0x89, 0x65, 0xF0])
        } else {
            false
        };

        // Forced debug output to trace what we're finding
        eprintln!(
            "[BACKWARD_SCAN] candidate offset={} rva=0x{:x} type={} is_fn_entry={} stack_size=0x{:x} push_regs={} frame_setup={} bytes={:02x?}",
            candidate.offset,
            candidate.rva,
            if has_55_8b_ec_prologue {
                "55_8B_EC"
            } else {
                "direct_sub_esp"
            },
            is_function_entry,
            stack_size,
            has_push_regs,
            has_frame_setup,
            &bytes_at_candidate[..20.min(bytes_at_candidate.len())]
        );

        if is_function_entry {
            let result = BackwardScanResult {
                entry_rva: candidate.rva,
                entry_addr: candidate.addr,
                offset_from_known: candidate.offset,
                prologue_type: PrologueType::StackAlloc,
            };

            // Для function entry выбираем ДАЛЬНЕЙШИЙ (самый дальний) offset
            if candidate.offset > stackalloc_distance {
                stackalloc_distance = candidate.offset;
                stackalloc_match = Some(result);
                let hex: String = bytes_at_candidate
                    .iter()
                    .take(32)
                    .map(|b| format!("{:02x}", b))
                    .collect::<Vec<_>>()
                    .join(" ");
                crate::dlog!(
                    crate::hook::debug_logger::LogLevel::Debug,
                    crate::hook::debug_logger::LogCategory::Signature,
                    &format!(
                        "backward_scan: StackAlloc FUNCTION ENTRY offset={} rva=0x{:x} stack_size=0x{:x} push_regs={} frame_setup={} bytes={}",
                        candidate.offset,
                        candidate.rva,
                        stack_size,
                        has_push_regs,
                        has_frame_setup,
                        hex
                    ),
                    crate::hook::debug_logger::LogContext::new()
                        .rva(candidate.rva)
                        .addr(candidate.addr)
                );
            }
        }
    }

    // === Финальный выбор: приоритет HOOKABLE PROLOGUE > SEH > Standard > StackAlloc ===
    // Важно: InlineHook требует стандартный пролог (55 8B EC или полный SEH) для установки хука.
    // StackAlloc FUNCTION ENTRY часто не имеют стандартного пролога и НЕ хукабельны.
    // SEH прологи (55 8B EC 6A FF 68...) и Standard (55 8B EC) ХУКАБЕЛЬНЫ.
    // Среди хукабельных прологов выбираем ДАЛЬНЕЙШИЙ (max offset), что ближе к реальному function entry.
    //
    // Логика:
    // 1. Собираем все хукабельные прологи: SEH + Standard (55 8B EC)
    // 2. Выбираем ДАЛЬНЕЙШИЙ (максимальный offset) - ближе к real function entry
    // 3. Только если хукабельных нет — fallback к StackAlloc (но он может не захукаться)

    // Находим самый дальний хукабельный пролог (SEH или Standard)
    let mut hookable_match: Option<BackwardScanResult> = None;
    let mut hookable_distance = 0u32; // ищем максимальный offset

    // Проверяем seh_match
    if let Some(seh) = &seh_match
        && seh.offset_from_known > hookable_distance
    {
        hookable_distance = seh.offset_from_known;
        hookable_match = Some(*seh);
    }

    // Проверяем standard_match (только если это Standard с 55 8B EC, не SEH)
    if let Some(std) = &standard_match
        && matches!(std.prologue_type, PrologueType::Standard)
        && std.offset_from_known > hookable_distance
    {
        hookable_match = Some(*std);
    }

    // Финальный выбор: хукабельный > StackAlloc > Standard(SEH) fallback
    let best_match = hookable_match
        .or(stackalloc_match)
        .or(standard_match)
        .or(seh_match);

    // Forced debug output for final result
    eprintln!(
        "[BACKWARD_SCAN] RESULT: seh_match={:?} standard_match={:?} hookable_match={:?} stackalloc_match={:?} -> best={:?}",
        seh_match
            .as_ref()
            .map(|m| (m.entry_rva, m.offset_from_known)),
        standard_match
            .as_ref()
            .map(|m| (m.entry_rva, m.offset_from_known)),
        hookable_match
            .as_ref()
            .map(|m| (m.entry_rva, m.offset_from_known)),
        stackalloc_match
            .as_ref()
            .map(|m| (m.entry_rva, m.offset_from_known)),
        best_match.as_ref().map(|m| (
            m.entry_rva,
            m.offset_from_known,
            format!("{:?}", m.prologue_type)
        ))
    );

    if let Some(ref result) = best_match {
        crate::dlog!(
            crate::hook::debug_logger::LogLevel::Info,
            crate::hook::debug_logger::LogCategory::Signature,
            &format!(
                "backward_scan: RESULT entry_rva=0x{:x} offset={} prologue={:?} (priority={})",
                result.entry_rva,
                result.offset_from_known,
                result.prologue_type,
                match result.prologue_type {
                    PrologueType::Seh => "SEH",
                    PrologueType::Standard => "Standard",
                    PrologueType::StackAlloc => "StackAlloc",
                    PrologueType::Unknown => "Unknown",
                }
            ),
            crate::hook::debug_logger::LogContext::new()
                .rva(result.entry_rva)
                .addr(result.entry_addr)
        );
    } else {
        crate::dlog!(
            crate::hook::debug_logger::LogLevel::Warn,
            crate::hook::debug_logger::LogCategory::Signature,
            &format!(
                "backward_scan: NOTHING FOUND (searched {} bytes back)",
                search_limit
            ),
            crate::hook::debug_logger::LogContext::new().rva(known_rva)
        );
    }

    best_match
}

/// Удобная обёртка с дефолтным max_search=16384 (16 KB).
pub fn find_function_entry_backward_default(
    layout: &EngineLayout,
    known_rva: u32,
) -> Option<BackwardScanResult> {
    find_function_entry_backward(layout, known_rva, 16384)
}
