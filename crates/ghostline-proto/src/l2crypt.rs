//! Криптоанализ игрового протокола L2 (потоковый XOR со сдвигом/цепочкой).
//!
//! На текущем этапе IN/OUT снимаются на сокетном слое и остаются зашифрованными
//! (`flags=0x00`). Игровой сервер Lineage 2 использует потоковый XOR-шифр; точный
//! вариант для этой сборки **ещё не подтверждён**. Модуль даёт инструменты для
//! разбора снятого дампа (`ghostline-launcher.exe --raw`):
//!
//! - [`xor_chain`] — кандидат-алгоритм L2 (XOR с предыдущим байтом и 16-байтным
//!   ключом); шифрование и дешифрование совпадают;
//! - [`recover_key_16`] — восстановление ключа по известному plaintext (например,
//!   по отправленному в чат сообщению `Say2`);
//! - [`looks_like_plaintext_body`] — эвристика «тело похоже на L2-пакет».
//!
//! Сырые байты пакетов пишутся в дамп по умолчанию (`--no-raw` отключает).
//! Модуль чистый (без `unsafe`, без `cfg(windows)`) и покрыт тестами; им
//! пользуются адаптер и `ghostline-launcher` (режим «Расшифровать»).
//!
//! Модель кандидата: тело пакета (после 2-байтового префикса длины, который
//! остаётся открытым):
//!
//! ```text
//! шифрование: c[i] = p[i] ^ key[i & 15] ^ c[i-1],   c[-1] = 0
//! дешифрование: p[i] = c[i] ^ key[i & 15] ^ c[i-1]
//! ```
//!
//! Оба направления используют предыдущий **шифрованный** байт как «цепочку»,
//! поэтому [`encrypt`] и [`xor_chain`] (дешифрование) — разные функции.

/// Известные опкоды (подмножество) L2, полезное для эвристики. Точный список —
/// в паспорте сборки; здесь достаточно «частых» клиентских и серверных опкодов.
const KNOWN_OPCODES: &[u8] = &[
    0x01, // MoveBackwardToLocation
    0x03, // RequestAction / attack
    0x04, // Action
    0x08, // AuthLogin / logout
    0x09, // logout
    0x0E, // RequestItemList
    0x0F, // RequestUnEquipItem
    0x10, // RequestDropItem
    0x14, // RequestUseItem
    0x1B, // RequestSocialAction
    0x22, // RequestTarget
    0x25, // RequestMagicSkillUse
    0x32, // ...
    0x38, // Say2
    0x3F, // RequestSkillList
    0x45, // RequestSkillUse
    0x48, // ValidatePosition
    0x4A, // StartRotating
    0x4B, // FinishRotating
    0xFE, // Extended packet
];

/// Дешифрует тело пакета (после 2-байтовой длины) кандидат-алгоритмом L2.
///
/// `out[i] = cipher[i] ^ key[i & 15] ^ cipher[i-1]`, где `prev` — предыдущий
/// **входной** (шифрованный) байт; для первого байта 0. Именно так клиент
/// расшифровывает принятый поток.
pub fn xor_chain(body: &[u8], key: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut prev = 0_u8;
    for (index, &byte) in body.iter().enumerate() {
        out.push(byte ^ key[index & 15] ^ prev);
        prev = byte;
    }
    out
}

/// Шифрует тело пакета (обратная к [`xor_chain`]):
/// `out[i] = plain[i] ^ key[i & 15] ^ out[i-1]` (предыдущий **выходной** байт).
/// Нужна для проверки и восстановления ключа; наблюдение применяет [`xor_chain`].
pub fn encrypt(plain: &[u8], key: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(plain.len());
    let mut prev = 0_u8;
    for (index, &byte) in plain.iter().enumerate() {
        let cipher = byte ^ key[index & 15] ^ prev;
        out.push(cipher);
        prev = cipher;
    }
    out
}

/// Похоже ли тело пакета на расшифрованный L2-пакет: первый байт — известный
/// опкод. Для расширенного пакета (`0xFE`) хотя бы это значение ожидаемо.
pub fn looks_like_plaintext_body(body: &[u8]) -> bool {
    body.first().is_some_and(|opcode| KNOWN_OPCODES.contains(opcode))
}

/// Восстанавливает 16-байтный ключ по известному plaintext и шифртексту.
///
/// `cipher` и `plain` — тела одинаковой длины (после 2-байтовой длины), где
/// `plain` получен из `cipher` применением [`xor_chain`] с этим ключом. Для
/// каждой позиции `k[i & 15] = cipher[i] ^ plain[i] ^ cipher[i-1]`; требуется
/// согласованность по всем позициям (≥ 16 байт). Если данные не согласованы
/// (не тот алгоритм/граница) — `None`.
pub fn recover_key_16(cipher: &[u8], plain: &[u8]) -> Option<[u8; 16]> {
    if cipher.len() != plain.len() || cipher.len() < 16 {
        return None;
    }
    let mut key = [0_u8; 16];
    let mut seen = [false; 16];
    for index in 0..cipher.len() {
        let prev = if index == 0 { 0 } else { cipher[index - 1] };
        let candidate = cipher[index] ^ plain[index] ^ prev;
        let slot = index & 15;
        if seen[slot] && key[slot] != candidate {
            return None;
        }
        key[slot] = candidate;
        seen[slot] = true;
    }
    seen.iter().all(|&s| s).then_some(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_then_decrypt_round_trips() {
        let key = [0x11_u8; 16];
        let plain = b"\x38hello world, lineage!".to_vec();
        let cipher = encrypt(&plain, &key);
        assert_ne!(cipher, plain);
        assert_eq!(xor_chain(&cipher, &key), plain);
    }

    #[test]
    fn recover_key_returns_exact_key() {
        let key: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
        let plain = b"\x38Say2 payload with a known text 0123456789".to_vec();
        let cipher = encrypt(&plain, &key);
        assert_eq!(recover_key_16(&cipher, &plain), Some(key));
    }

    #[test]
    fn recover_key_rejects_inconsistent_data() {
        let key = [0x22_u8; 16];
        let plain = b"\x38some text here to make it long enough".to_vec();
        let mut cipher = encrypt(&plain, &key);
        // Портим один байт — ключ перестанет быть согласованным.
        cipher[5] ^= 0xFF;
        assert_eq!(recover_key_16(&cipher, &plain), None);
    }

    #[test]
    fn plaintext_heuristic_matches_known_and_unknown_opcodes() {
        assert!(looks_like_plaintext_body(&[0x38, 0x00, 0x74]));
        assert!(looks_like_plaintext_body(&[0xFE, 0x00]));
        assert!(!looks_like_plaintext_body(&[0x7B, 0x11]));
        assert!(!looks_like_plaintext_body(&[]));
    }
}
