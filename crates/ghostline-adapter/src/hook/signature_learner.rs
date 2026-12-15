//! Signature Learner — генерация сигнатур из прологов, найденных backward scanner'ом.

use crate::hook::signature_debug::PrologueType;

/// Генерирует сигнатуру (pattern + mask) из байт точки входа функции.
///
/// Берёт пролог + уникальную часть тела функции (до 32 байт всего).
/// Для StackAlloc типов захватывает больше байт после пролога,
/// чтобы сделать сигнатуру уникальной.
///
/// Возвращает (pattern, mask, длина значимой части).
pub fn generate_signature_from_entry_bytes(
    bytes: &[u8],
    prologue_type: PrologueType,
) -> (Vec<u8>, Vec<u8>, usize) {
    let max_len = bytes.len().min(32); // увеличено с 24 до 32 для уникальности
    let mut pattern = Vec::with_capacity(max_len);
    let mut mask = Vec::with_capacity(max_len);

    match prologue_type {
        crate::hook::signature_debug::PrologueType::Seh => {
            // SEH пролог MSVC:
            // 55 8B EC 6A FF 68 XX XX XX XX 64 A1 00 00 00 00 50 64 89 25
            // Фиксированные: 55 8B EC 6A FF 68 .. .. .. .. 64 A1 00 00 00 00 50 64 89 25
            // Переменные: 4 байта после 68 (handler address)
            let fixed_prefix = &[0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68];
            let fixed_suffix = &[0x64, 0xA1, 0x00, 0x00, 0x00, 0x00, 0x50, 0x64, 0x89, 0x25];

            let mut i = 0;
            // Prefix
            for &b in fixed_prefix {
                if i >= max_len {
                    break;
                }
                pattern.push(b);
                mask.push(0xFF);
                i += 1;
            }
            // Handler address (4 байта) — wildcard
            for _ in 0..4 {
                if i >= max_len {
                    break;
                }
                pattern.push(0x00);
                mask.push(0x00);
                i += 1;
            }
            // Suffix
            for &b in fixed_suffix {
                if i >= max_len {
                    break;
                }
                pattern.push(b);
                mask.push(0xFF);
                i += 1;
            }
        }
        crate::hook::signature_debug::PrologueType::Standard => {
            // Стандартный: 55 8B EC XX XX .. (push ebp; mov ebp, esp; sub esp, XX)
            // Фиксированные: 55 8B EC
            // Переменные: imm8/imm16/imm32 после sub esp
            if bytes.len() >= 3 {
                pattern.extend_from_slice(&[0x55, 0x8B, 0xEC]);
                mask.extend_from_slice(&[0xFF, 0xFF, 0xFF]);
            }
            // Остальное — wildcard (не знаем размер стека)
            for &b in &bytes[3..max_len] {
                pattern.push(b);
                mask.push(0x00);
            }
        }
        crate::hook::signature_debug::PrologueType::StackAlloc => {
            // sub esp, imm8 (83 EC XX) или sub esp, imm32 (81 EC XX XX XX XX)
            // ПРОБЛЕМА: только пролог не уникален (много sub esp, XX)
            // РЕШЕНИЕ: захватываем больше байт ПОСЛЕ пролога с маской 0xFF
            // для первых уникальных инструкций тела функции

            let prologue_len = if bytes.len() >= 2 && bytes[0] == 0x83 && bytes[1] == 0xEC {
                // sub esp, imm8
                pattern.extend_from_slice(&[0x83, 0xEC, bytes[2]]); // конкретный imm8
                mask.extend_from_slice(&[0xFF, 0xFF, 0xFF]);
                3
            } else if bytes.len() >= 6 && bytes[0] == 0x81 && bytes[1] == 0xEC {
                // sub esp, imm32
                pattern.extend_from_slice(&[0x81, 0xEC, bytes[2], bytes[3], bytes[4], bytes[5]]);
                mask.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
                6
            } else {
                // Fallback
                let fallback_len = max_len.min(bytes.len());
                pattern.extend_from_slice(&bytes[..fallback_len]);
                mask.extend_from_slice(&vec![0xFF; fallback_len]);
                fallback_len
            };

            // КРИТИЧНО: добавляем уникальные байты тела функции ПОСЛЕ пролога
            // (до max_len всего). Маска 0xFF — требовать точное совпадение.
            let remaining = max_len - prologue_len;
            if remaining > 0 && bytes.len() > prologue_len {
                let body_bytes =
                    &bytes[prologue_len..prologue_len + remaining.min(bytes.len() - prologue_len)];
                pattern.extend_from_slice(body_bytes);
                mask.extend_from_slice(&vec![0xFF; body_bytes.len()]);
            }
        }
        crate::hook::signature_debug::PrologueType::Unknown => {
            // Неизвестный пролог: берём первые байты как есть с полной маской
            for &b in &bytes[..max_len] {
                pattern.push(b);
                mask.push(0xFF);
            }
        }
    }

    let len = pattern.len();
    (pattern, mask, len)
}

/// Создаёт CachedSignature из результата backward scanner'а.
pub fn learn_from_backward_scan(
    name: &str,
    entry_rva: u32,
    entry_bytes: &[u8],
    prologue_type: crate::hook::signature_debug::PrologueType,
    engine_sha256: &str,
    profile_version: &str,
) -> crate::hook::signature_cache::CachedSignature {
    let (pattern, mask, _) = generate_signature_from_entry_bytes(entry_bytes, prologue_type);

    crate::hook::signature_cache::CachedSignature {
        name: name.to_string(),
        pattern,
        mask,
        entry_rva,
        prologue_type,
        engine_sha256: engine_sha256.to_string(),
        profile_version: profile_version.to_string(),
        learned_at: crate::hook::debug_logger::now_ms() / 1000, // секунды
        confidence: 50, // базовая уверенность, растёт при повторных находках
    }
}

/// Пытается улучшить существующую сигнатуру новыми байтами (повышает confidence).
pub fn improve_signature(
    existing: &mut crate::hook::signature_cache::CachedSignature,
    new_bytes: &[u8],
) {
    // Простая эвристика: если новые байты совпадают с паттерном — повышаем confidence
    let pattern_len = existing.pattern.len().min(new_bytes.len());
    let matches = existing
        .pattern
        .iter()
        .zip(new_bytes.iter())
        .take(pattern_len)
        .filter(|(p, b)| *p == *b)
        .count();

    if matches == pattern_len && existing.confidence < 100 {
        existing.confidence = (existing.confidence + 10).min(100);
    }
}
