//! Сканирование образа Engine.dll в памяти для поиска тел функций по сигнатурам.
//! Заменяет фиксированные RVA на runtime-обнаружение.

use crate::diag;
use crate::hook::engine::{EngineLayout, EngineRvas, ENGINE_IMAGE_SIZE};

/// Сигнатура функции: байты с маской (0 = wildcard).
#[derive(Debug, Clone)]
pub struct Signature {
    pub name: &'static str,
    pub pattern: &'static [u8],
    pub mask: &'static [u8],
    /// Ожидаемый RVA для верификации (из профиля), 0 = не проверяем.
    pub expected_rva: u32,
}

/// Известные сигнатуры тел Engine.dll (профиль ls-x10).
///
/// **Важно:** В этом билде клиент использует **SEH пролог** (MSVC `/EHsc`):
/// `55 8B EC 6A FF 68 XX XX XX XX 64 A1 00 00 00 00 50 64 89 25 00 00 00 00 83 EC XX ...`
/// стандартный пролог (6 байт) + push imm32 (4) + SEH регистрация (~16-20 байт) + sub esp + push regs.
///
/// Сигнатуры ищут **уникальную последовательность ПОСЛЕ SEH пролога** + дополнительные байты
/// для уникальности (false positive protection).
///
/// SEH пролог пропускается полностью (wildcard), поиск идёт по уникальному "хвосту" пролога.
pub const ENGINE_SIGNATURES: &[Signature] = &[
    Signature {
        name: "ReceivedRawPacket",
        // 83 EC XX 53 56 57 8B F9 8B 45 08 8B 4D 0C
        // sub esp,XX / push ebx,esi,edi / mov edi,ecx / mov eax,[ebp+8] / mov ecx,[ebp+0xC]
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
    Signature {
        name: "SendRawBunch",
        // 83 EC XX 53 56 57 8B 7D 08 8B F1 8B 45 0C
        // sub esp,XX / push ebx,esi,edi / mov edi,[ebp+8] / mov esi,ecx / mov eax,[ebp+0xC]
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
    Signature {
        name: "FlushNet",
        // 83 EC XX 56 57 8B F9 E8
        // sub esp,XX / push esi,edi / mov edi,ecx / call
        pattern: &[
            0x83, 0xEC, 0x00, 0x56, 0x57, 0x8B, 0xF9, 0xE8
        ],
        mask: &[
            0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
        ],
        expected_rva: EngineRvas::FLUSH_NET,
    },
    Signature {
        name: "SendBunch",
        // 83 EC XX 53 56 57 8B 7D 08 8B F1
        // sub esp,XX / push ebx,esi,edi / mov edi,[ebp+8] / mov esi,ecx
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
    Signature {
        name: "ReadInput",
        // 83 EC XX 56 8B F1 57
        // sub esp,XX / push esi / mov esi,ecx / push edi
        // Примечание: в логе ReadInput сдвинута, её реальный пролог начинается позже
        pattern: &[
            0x83, 0xEC, 0x00, 0x56, 0x8B, 0xF1, 0x57
        ],
        mask: &[
            0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF
        ],
        expected_rva: EngineRvas::READ_INPUT,
    },
    Signature {
        name: "TickFlush",
        // 83 EC XX 53 56 57 8B F9 8B 0D
        // sub esp,XX / push ebx,esi,edi / mov edi,ecx / mov ecx,[addr]
        pattern: &[
            0x83, 0xEC, 0x00, 0x53, 0x56, 0x57, 0x8B, 0xF9, 0x8B, 0x0D
        ],
        mask: &[
            0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
        ],
        expected_rva: EngineRvas::TICK_FLUSH,
    },
    Signature {
        name: "TickDispatch",
        // 83 EC XX 53 56 57 8B D9 8B 0D
        // sub esp,XX / push ebx,esi,edi / mov ebx,ecx / mov ecx,[addr]
        pattern: &[
            0x83, 0xEC, 0x00, 0x53, 0x56, 0x57, 0x8B, 0xD9, 0x8B, 0x0D
        ],
        mask: &[
            0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
        ],
        expected_rva: EngineRvas::TICK_DISPATCH,
    },
    Signature {
        name: "SendCandidate1",
        // 83 EC XX 53 56 57 8B F9 / 8B 7D / 8B D9
        // sub esp,XX / push ebx,esi,edi / mov edi,ecx / mov edi,[ebp+8] / mov ebx,ecx
        // Generic pattern for send candidate found via stack walk (RVA 0x3EFBF6)
        pattern: &[
            0x83, 0xEC, 0x00, 0x53, 0x56, 0x57, 0x8B, 0xF9, 0x8B, 0x7D, 0x08, 0x8B, 0xF1
        ],
        mask: &[
            0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
        ],
        expected_rva: EngineRvas::SEND_CANDIDATE_1,
    },
];

/// Результат сканирования: имя -> RVA (если найдено).
pub type ScanResult = Vec<(&'static str, u32)>;

/// Максимально допустимое отклонение найденного RVA от ожидаемого (64KB).
/// Если сигнатура найдена дальше — считаем false positive.
const MAX_RVA_DELTA: u32 = 0x10000;

/// Сканирует образ Engine.dll по сигнатурам.
/// Возвращает вектор найденных (имя, RVA).
pub fn scan_engine_bodies(layout: &EngineLayout) -> ScanResult {
    let base = layout.base();
    let image_end = base + ENGINE_IMAGE_SIZE;
    let mut results = Vec::new();

    for sig in ENGINE_SIGNATURES {
        // Сначала логируем, что лежит по ожидаемому RVA (для диагностики)
        if sig.expected_rva != 0 {
            let expected_addr = base + sig.expected_rva;
            log_bytes_at(expected_addr, sig.name, sig.expected_rva);
        }
        
        if let Some(rva) = find_signature(base, image_end, sig) {
            // Верификация: если есть ожидаемый RVA, проверим соответствие
            if sig.expected_rva != 0 {
                let delta = rva.abs_diff(sig.expected_rva);
                if delta > MAX_RVA_DELTA {
                    diag::log_line(&format!(
                        "engine_scan: {} found at RVA 0x{:x}, expected 0x{:x} (delta=0x{:x} > MAX, rejecting as false positive)",
                        sig.name, rva, sig.expected_rva, delta
                    ));
                } else if rva != sig.expected_rva {
                    diag::log_line(&format!(
                        "engine_scan: {} found at RVA 0x{:x}, expected 0x{:x} (MISMATCH delta=0x{:x})",
                        sig.name, rva, sig.expected_rva, delta
                    ));
                    results.push((sig.name, rva));
                } else {
                    diag::log_line(&format!(
                        "engine_scan: {} found at RVA 0x{:x} ✓",
                        sig.name, rva
                    ));
                    results.push((sig.name, rva));
                }
            } else {
                diag::log_line(&format!(
                    "engine_scan: {} found at RVA 0x{:x} ✓",
                    sig.name, rva
                ));
                results.push((sig.name, rva));
            }
        } else {
            diag::log_line(&format!(
                "engine_scan: {} NOT FOUND in image 0x{:x}–0x{:x}",
                sig.name, base, image_end
            ));
        }
    }
    results
}

/// Логирует первые 32 байта по адресу для диагностики сигнатур.
fn log_bytes_at(addr: u32, name: &str, rva: u32) {
    let mut buf = [0u8; 32];
    if crate::hook::runtime::read_bytes(addr, &mut buf) {
        let hex: String = buf.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
        let ascii: String = buf.iter().map(|&b| if b.is_ascii_graphic() { b as char } else { '.' }).collect();
        diag::log_line(&format!(
            "engine_scan: {} at RVA 0x{:x} (addr 0x{:x}) bytes: {} | {}",
            name, rva, addr, hex, ascii
        ));
    } else {
        diag::log_line(&format!(
            "engine_scan: {} at RVA 0x{:x} (addr 0x{:x}) READ FAILED",
            name, rva, addr
        ));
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

/// Разрешает адрес тела: сначала сканер, затем fallback на профиль (без проверки пролога — делается в runtime).
/// Возвращает (адрес, источник: "scan" | "fallback" | "none").
pub fn resolve_body_addr(
    layout: &EngineLayout,
    scan_results: &ScanResult,
    name: &str,
    fallback_rva: u32,
) -> (Option<u32>, &'static str) {
    // 1. Сначала результат сканера
    if let Some(&(_, rva)) = scan_results.iter().find(|(n, _)| *n == name) {
        return (Some(layout.body(rva)), "scan");
    }
    // 2. Fallback на профиль — верификацию пролога делает вызывающий код
    (Some(layout.body(fallback_rva)), "fallback")
}