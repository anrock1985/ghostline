//! Криптоанализ игрового протокола L2 (потоковый XOR со сдвигом/цепочкой).
//!
//! На сокетном слое IN/OUT снимаются зашифрованными (`flags=0x00`). Точный
//! алгоритм этой сборки **найден статически** и подтверждён дизассемблером
//! `Engine.dll` (см. `docs/ghostline/05-l2-codec.md`): это стандартный
//! GameCrypt L2 — цепочечный XOR на префиксе из 16-байтного состояния, где
//! первые 8 байт — статический ключ сессии, а последние 8 — 64-битный счётчик,
//! растущий на длину тела каждого пакета.
//!
//! Тело пакета (после 2-байтового префикса длины, который остаётся открытым):
//!
//! ```text
//! состояние:       K[0..7]  = статический ключ (8 байт)
//!                  K[8..15] = счётчик little-endian (u64)
//! дешифрование:    p[0] = c[0] ^ K[0]
//!                  p[i] = c[i] ^ K[i&15] ^ c[i-1]   (i >= 1, c[-1] = 0)
//! шифрование:      c[0] = p[0] ^ K[0]
//!                  c[i] = p[i] ^ K[i&15] ^ c[i-1]   (i >= 1, c[-1] = 0)
//! после пакета:    counter += длина_тела      (64-битное сложение)
//! ```
//!
//! Иначе говоря, для каждого пакета эффективный 16-байтный ключ — это
//! `static_key || counter.to_le_bytes()`, а [`xor_chain`]/[`encrypt`] с этим
//! ключом дают ровно результат [`GameCrypt`]. Счётчик и есть причина, по
//! которой «простой» [`recover_key_16`] не сходится между пакетами: последние
//! 8 байт ключа дрейфуют на длину каждого тела.
//!
//! Модуль даёт инструменты для разбора снятого дампа (`ghostline-launcher.exe
//! --raw`):
//!
//! - [`GameCrypt`] — точная модель шифра с состоянием (ключ + счётчик);
//! - [`xor_chain`] — дешифрование одним 16-байтным состоянием (базовый примитив);
//! - [`recover_key_16`] — восстановление состояния по известному plaintext
//!   (годится только для **одного** пакета либо для первых 8 байт ключа);
//! - [`looks_like_plaintext_body`] — эвристика «тело похоже на L2-пакет».
//!
//! Сырые байты пакетов пишутся в дамп по умолчанию (`--no-raw` отключает).
//! Модуль чистый (без `unsafe`, без `cfg(windows)`) и покрыт тестами; им
//! пользуются адаптер и `ghostline-launcher` (режим «Расшифровать»).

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

/// Точная модель GameCrypt L2: статический 8-байтный ключ сессии и 64-битный
/// счётчик, который сдвигается на длину тела каждого пакета.
///
/// Состояние снимается напрямую с ASM-функций `Engine.dll`:
/// `decrypt@0x10402070` / `encrypt@0x10401fd0`. В памяти клиента ключ лежит
/// структурой `[u8 version][u8 key[8]][u64 counter]` (17 байт): байт 0 не
/// используется, поэтому эффективный 16-байтный префикс — это
/// `key || counter.to_le_bytes()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GameCrypt {
    /// Статический ключ сессии (8 байт, соответствует `key[1..9]` в памяти).
    pub static_key: [u8; 8],
    /// 64-битный счётчик (соответствует `key[9..17]` little-endian в памяти).
    pub counter: u64,
}

impl GameCrypt {
    /// Новое состояние из статического ключа и начального счётчика.
    pub fn new(static_key: [u8; 8], counter: u64) -> Self {
        Self {
            static_key,
            counter,
        }
    }

    /// Состояние из «эффективного» 16-байтного ключа: первые 8 байт — статический
    /// ключ, последние 8 — счётчик little-endian.
    ///
    /// Так выглядит состояние, восстановленное по известному plaintext
    /// ([`recover_key_16`]): это ровно `key17[1..17]` из памяти клиента.
    pub fn from_effective_key(key: &[u8; 16]) -> Self {
        let mut static_key = [0_u8; 8];
        static_key.copy_from_slice(&key[..8]);
        Self {
            static_key,
            counter: u64::from_le_bytes([
                key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
            ]),
        }
    }

    /// Отматывает счётчик назад на `body_len` — обратное к движению после пакета.
    ///
    /// Нужно, чтобы расшифровать пакеты, снятые **до** того, по которому
    /// восстановлен ключ: счётчик в клиенте только растёт, поэтому назад его
    /// двигают вычитанием.
    pub fn rewind(&mut self, body_len: usize) {
        self.counter = self.counter.wrapping_sub(body_len as u64);
    }

    /// Текущий эффективный 16-байтный префикс ключа: `static_key || counter_le`.
    pub fn effective_key(&self) -> [u8; 16] {
        let mut key = [0_u8; 16];
        key[..8].copy_from_slice(&self.static_key);
        key[8..].copy_from_slice(&self.counter.to_le_bytes());
        key
    }

    /// Расшифровывает тело пакета **на месте** и сдвигает счётчик на его длину.
    ///
    /// Счётчик увеличивается ровно на `body.len()`, как в ASM (`counter += len`
    /// после цикла), поэтому последовательные пакеты одного направления
    /// дешифруются при передаче одного и того же [`GameCrypt`].
    pub fn decrypt_in_place(&mut self, body: &mut [u8]) {
        let key = self.effective_key();
        let mut prev = 0_u8;
        for index in 0..body.len() {
            let cipher = body[index];
            body[index] = cipher ^ key[index & 15] ^ prev;
            prev = cipher;
        }
        self.counter = self.counter.wrapping_add(body.len() as u64);
    }

    /// Шифрует тело пакета **на месте** и сдвигает счётчик на его длину.
    ///
    /// Обратна [`decrypt_in_place`](Self::decrypt_in_place); счётчик двигается
    /// одинаково в обе стороны, поэтому пара «шифр→дешифр» возвращает исходные
    /// байты и то же состояние.
    pub fn encrypt_in_place(&mut self, body: &mut [u8]) {
        let key = self.effective_key();
        let mut prev = 0_u8;
        for index in 0..body.len() {
            let plain = body[index];
            let cipher = plain ^ key[index & 15] ^ prev;
            body[index] = cipher;
            prev = cipher;
        }
        self.counter = self.counter.wrapping_add(body.len() as u64);
    }
}

/// Восстанавливает состояние GameCrypt одного направления по известному
/// plaintext.
///
/// Ищет `known_plain` в каждом теле (по всем смещениям) и для каждого попадания
/// выводит 16-байтное состояние из формулы
/// `K[i & 15] = c[i] ^ p[i] ^ c[i-1]` (нужно ≥ 16 байт подряд, чтобы покрыть
/// все слоты). Затем отматывает счётчик на суммарную длину тел, снятых до
/// найденного, и проверяет **весь** поток одного направления: доля пакетов с
/// правдоподобным опкодом должна быть высокой. Это отсекает случайные
/// совпадения известного текста.
///
/// Возвращает состояние для **первого** тела в `bodies` (в порядке снятия).
/// `None`, если ни одно попадание не дало согласованного потока.
pub fn recover_stream_state(bodies: &[Vec<u8>], known_plain: &[u8]) -> Option<GameCrypt> {
    if known_plain.len() < 16 {
        return None;
    }
    // Сколько байт счётчик уже прошёл к началу каждого тела.
    let mut cumulative_body_bytes = Vec::with_capacity(bodies.len());
    let mut passed_bytes = 0_u64;
    for body in bodies {
        cumulative_body_bytes.push(passed_bytes);
        passed_bytes = passed_bytes.wrapping_add(body.len() as u64);
    }

    // Вывод состояния по 16 байтам дёшев; дорогая часть — проверка всего
    // потока. Собираем попадания заранее и оцениваем их отдельно.
    let mut candidates: Vec<(usize, [u8; 16])> = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        let Some(last_offset) = body.len().checked_sub(known_plain.len()) else {
            continue;
        };
        for offset in 0..=last_offset {
            if let Some(key) = recover_key_at_offset(body, known_plain, offset) {
                candidates.push((index, key));
            }
        }
    }
    if candidates.is_empty() {
        return None;
    }

    let threads = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    let best = if threads > 1 && candidates.len() >= PARALLEL_CANDIDATE_THRESHOLD {
        best_candidate_parallel(bodies, &cumulative_body_bytes, &candidates, threads)
    } else {
        best_candidate_serial(bodies, &cumulative_body_bytes, &candidates)
    };
    best.map(|(_, state)| state)
}

/// Лучший кандидат при одном потоке: первый по порядку с наибольшей оценкой.
fn best_candidate_serial(
    bodies: &[Vec<u8>],
    cumulative: &[u64],
    candidates: &[(usize, [u8; 16])],
) -> Option<(f64, GameCrypt)> {
    let mut scratch = Vec::new();
    let mut best: Option<(f64, GameCrypt)> = None;
    for &(index, key) in candidates {
        let state = candidate_state(key, cumulative[index]);
        let score = score_candidate(state, bodies, &mut scratch);
        if score
            > best
                .as_ref()
                .map_or(CANDIDATE_SCORE_FLOOR, |(best, _)| *best)
        {
            best = Some((score, state));
        }
    }
    best
}

/// Лучший кандидат при переборе в несколько потоков.
///
/// Кандидаты делятся на непрерывные части; части объединяются по порядку со
/// строгим сравнением, поэтому результат совпадает с однопоточным.
fn best_candidate_parallel(
    bodies: &[Vec<u8>],
    cumulative: &[u64],
    candidates: &[(usize, [u8; 16])],
    threads: usize,
) -> Option<(f64, GameCrypt)> {
    let chunk = candidates.len().div_ceil(threads);
    let mut results: Vec<Option<(f64, GameCrypt)>> = Vec::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = candidates
            .chunks(chunk)
            .map(|part| {
                scope.spawn(move || {
                    let mut scratch = Vec::new();
                    let mut local: Option<(f64, GameCrypt)> = None;
                    for &(index, key) in part {
                        let state = candidate_state(key, cumulative[index]);
                        let score = score_candidate(state, bodies, &mut scratch);
                        if score
                            > local
                                .as_ref()
                                .map_or(CANDIDATE_SCORE_FLOOR, |(best, _)| *best)
                        {
                            local = Some((score, state));
                        }
                    }
                    local
                })
            })
            .collect();
        for handle in handles {
            results.push(handle.join().unwrap_or(None));
        }
    });
    let mut best: Option<(f64, GameCrypt)> = None;
    for local in results.into_iter().flatten() {
        if best.as_ref().is_none_or(|(score, _)| local.0 > *score) {
            best = Some(local);
        }
    }
    best
}

/// Состояние потока для кандидата: отматывает счётчик на байты до тела.
fn candidate_state(key: [u8; 16], passed_bytes: u64) -> GameCrypt {
    let mut state = GameCrypt::from_effective_key(&key);
    state.rewind(passed_bytes as usize);
    state
}

/// Выводит 16-байтное состояние из известного plaintext, лежащего в `body` по
/// смещению `offset`. Требует ≥ 16 байт тела подряд, чтобы покрыть все слоты.
fn recover_key_at_offset(body: &[u8], known_plain: &[u8], offset: usize) -> Option<[u8; 16]> {
    let known = &known_plain[..16];
    let end = offset.checked_add(known.len())?;
    if end > body.len() {
        return None;
    }
    let mut key = [0_u8; 16];
    let mut seen = [false; 16];
    for i in offset..end {
        let prev = if i == 0 { 0 } else { body[i - 1] };
        let candidate = body[i] ^ known[i - offset] ^ prev;
        let slot = i & 15;
        if seen[slot] && key[slot] != candidate {
            return None;
        }
        key[slot] = candidate;
        seen[slot] = true;
    }
    seen.iter().all(|&value| value).then_some(key)
}

/// Порог, после которого перебор кандидатов распараллеливается: на малом
/// числе попаданий накладные расходы на потоки больше выигрыша.
const PARALLEL_CANDIDATE_THRESHOLD: usize = 8;

/// Нижняя граница оценки: кандидат ниже неё не проходит отбор.
const CANDIDATE_SCORE_FLOOR: f64 = 0.6;

/// Доля тел, которые после дешифровки начинаются с правдоподобного опкода.
///
/// Расшифровка идёт в переиспользуемый буфер `scratch`, поэтому проверка не
/// аллоцирует. Если даже все оставшиеся тела не поднимут оценку выше
/// [`CANDIDATE_SCORE_FLOOR`], возвращается `0.0`.
fn score_candidate(state: GameCrypt, bodies: &[Vec<u8>], scratch: &mut Vec<u8>) -> f64 {
    if bodies.is_empty() {
        return 0.0;
    }
    let total = bodies.len();
    let mut stream = state;
    let mut plausible = 0_u64;
    for (index, body) in bodies.iter().enumerate() {
        scratch.clear();
        scratch.extend_from_slice(body);
        stream.decrypt_in_place(scratch);
        if looks_like_plaintext_body(scratch) {
            plausible += 1;
        }
        let remaining = total - index - 1;
        if (plausible + remaining as u64) as f64 <= CANDIDATE_SCORE_FLOOR * total as f64 {
            return 0.0;
        }
    }
    plausible as f64 / total as f64
}

/// Похоже ли тело пакета на расшифрованный L2-пакет: первый байт — известный
/// опкод. Для расширенного пакета (`0xFE`) хотя бы это значение ожидаемо.
pub fn looks_like_plaintext_body(body: &[u8]) -> bool {
    body.first()
        .is_some_and(|opcode| KNOWN_OPCODES.contains(opcode))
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

    #[test]
    fn gamecrypt_round_trips_and_advances_counter_by_body_len() {
        let static_key = [0x6b, 0x60, 0xcb, 0x5b, 0x82, 0xce, 0x90, 0xb1];
        let mut tx = GameCrypt::new(static_key, 0);
        let mut rx = GameCrypt::new(static_key, 0);
        let pieces: [&[u8]; 3] = [&[0x74, 1, 2, 3], &[0x7c; 21], &[0x0e; 29]];
        for plain in pieces {
            let mut wire = plain.to_vec();
            tx.encrypt_in_place(&mut wire);
            assert_ne!(wire, plain, "шифртекст не должен совпадать с plaintext");
            let mut back = wire.clone();
            rx.decrypt_in_place(&mut back);
            assert_eq!(back, plain);
        }
        // Оба конца сдвинули счётчик на суммарную длину тел.
        let total: u64 = pieces.iter().map(|p| p.len() as u64).sum();
        assert_eq!(tx.counter, total);
        assert_eq!(rx.counter, total);
    }

    #[test]
    fn effective_key_is_static_key_followed_by_counter_le() {
        let crypt = GameCrypt::new([1, 2, 3, 4, 5, 6, 7, 8], 0x0102_0304_0506_0708);
        let key = crypt.effective_key();
        assert_eq!(&key[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&key[8..], &[8, 7, 6, 5, 4, 3, 2, 1]);
    }

    #[test]
    fn gamecrypt_first_packet_matches_xor_chain_with_zero_counter() {
        // При counter=0 первые 8 байт ключа совпадают с эффективным ключом, а
        // `xor_chain` даёт тот же результат, что `GameCrypt::decrypt_in_place`.
        let static_key = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let body = b"\x0e\x00\x00\x00coords payload example";
        let mut crypt = GameCrypt::new(static_key, 0);
        let key_before = crypt.effective_key();
        let mut dec = body.to_vec();
        crypt.decrypt_in_place(&mut dec);
        assert_eq!(dec, xor_chain(body, &key_before));
    }

    #[test]
    fn counter_drift_breaks_naive_fixed_key_between_packets() {
        // Это объясняет прежние «много конфликтов» при восстановлении key[i&15]:
        // после первого пакета последние 8 байт ключа уже другие. Тот же
        // шифртекст, дешифрованный фиксированным ключом counter=0, даёт мусор.
        let static_key = [0x9a; 8];
        let mut tx = GameCrypt::new(static_key, 0);
        let first = b"\x74AAAAAAfirst".to_vec();
        let second = b"\x74BBBBBBsecond".to_vec();
        let mut w1 = first.clone();
        tx.encrypt_in_place(&mut w1);
        let mut w2 = second.clone();
        tx.encrypt_in_place(&mut w2);

        // Верный дешифр с состоянием — восстанавливает оба пакета.
        let mut rx = GameCrypt::new(static_key, 0);
        let mut p1 = w1.clone();
        rx.decrypt_in_place(&mut p1);
        let mut p2 = w2.clone();
        rx.decrypt_in_place(&mut p2);
        assert_eq!((p1, p2), (first, second.clone()));

        // Фиксированный ключ counter=0 для второго пакета — уже неверен.
        let fixed = xor_chain(&w2, &GameCrypt::new(static_key, 0).effective_key());
        assert_ne!(fixed, second);
    }

    /// Восстановление состояния потока по известному plaintext — сценарий, в
    /// котором пользователь вводит в чат известную строку (`Say2`), а затем по
    /// снятому дампу подбирается ключ. Проверяет и найденный текст, и отсев
    /// случайных совпадений.
    #[test]
    fn recover_stream_state_finds_key_from_known_chat_text() {
        let static_key = [0x7a, 0x11, 0x3c, 0x94, 0x5e, 0xd2, 0x08, 0xbf];
        let mut tx = GameCrypt::new(static_key, 0);

        // Клиент отправил три пакета; в среднем — Say2 с известным текстом.
        let chat = b"\x38unknown\x00known chat text 0123456789";
        let plaintexts: [Vec<u8>; 3] = [
            b"\x0e\x01\x02\x03\x04\x05\x06\x07".to_vec(),
            chat.to_vec(),
            b"\x03\x10\x20\x30".to_vec(),
        ];
        let mut bodies = Vec::new();
        for plain in &plaintexts {
            let mut wire = plain.clone();
            tx.encrypt_in_place(&mut wire);
            bodies.push(wire);
        }

        // Известный фрагмент — то, что игрок набрал в чат.
        let known = b"known chat text 0123456789";
        let state = recover_stream_state(&bodies, known).expect("ключ должен найтись");
        assert_eq!(state.static_key, static_key);
        assert_eq!(state.counter, 0);

        // Найденное состояние расшифровывает весь поток, включая пакеты до чата.
        let mut rx = state;
        let mut decoded = Vec::new();
        for body in &bodies {
            let mut plain = body.clone();
            rx.decrypt_in_place(&mut plain);
            decoded.push(plain);
        }
        assert_eq!(decoded, plaintexts);
    }

    #[test]
    fn recover_stream_state_parallel_path_matches_expected_key() {
        // Много попаданий известного текста переводит перебор кандидатов на
        // несколько потоков; результат должен совпасть с однопоточным.
        let static_key = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let mut tx = GameCrypt::new(static_key, 0);
        let known = b"known chat text 0123456789";
        let mut bodies = Vec::new();
        for _ in 0..12 {
            let mut plain = vec![0x38];
            plain.extend_from_slice(known);
            plain.extend_from_slice(b"tail");
            tx.encrypt_in_place(&mut plain);
            bodies.push(plain);
        }
        let state = recover_stream_state(&bodies, known).expect("ключ должен найтись");
        assert_eq!(state.static_key, static_key);
        assert_eq!(state.counter, 0);
    }

    #[test]
    fn recover_stream_state_returns_none_for_unrelated_text() {
        let static_key = [0x33_u8; 8];
        let mut tx = GameCrypt::new(static_key, 0);
        let mut bodies = Vec::new();
        for plain in [
            b"\x0e\x00\x00\x00\x00\x00\x00\x00".to_vec(),
            b"\x03\x01\x02".to_vec(),
        ] {
            let mut wire = plain;
            tx.encrypt_in_place(&mut wire);
            bodies.push(wire);
        }
        assert_eq!(
            recover_stream_state(&bodies, b"this text was never sent!!"),
            None
        );
        // Слишком короткий известный текст не покрывает все 16 слотов.
        assert_eq!(recover_stream_state(&bodies, b"short"), None);
    }

    #[test]
    fn from_effective_key_reverses_effective_key_and_rewind_undoes_advance() {
        let static_key = [0x21, 0x43, 0x65, 0x87, 0xa9, 0xcb, 0xed, 0x0f];
        let crypt = GameCrypt::new(static_key, 0x1122_3344_5566_7788);
        let restored = GameCrypt::from_effective_key(&crypt.effective_key());
        assert_eq!(restored, crypt);

        // `rewind` — точная обратная операция к сдвигу после пакета.
        let mut state = GameCrypt::new(static_key, 500);
        let before = state.counter;
        let mut body = [0x55_u8; 21];
        state.decrypt_in_place(&mut body);
        assert_eq!(state.counter, before + 21);
        state.rewind(21);
        assert_eq!(state.counter, before);
    }

    /// Вектор, снятый **эмуляцией ASM** тела `encrypt@0x10401fd0` из
    /// `Engine.dll` (не расчётом модели): он доказывает, что реализация
    /// совпадает с кодом клиента, включая дрейф счётчика.
    ///
    /// Ключ — стандартный L2 (первые 8 байт `6b60cb5b82ce90b1`), начальный
    /// счётчик нулевой, `key17[0]` не используется.
    #[test]
    fn asm_vector_from_engine_dll_matches_implementation() {
        let static_key = [0x6b, 0x60, 0xcb, 0x5b, 0x82, 0xce, 0x90, 0xb1];
        let mut crypt = GameCrypt::new(static_key, 0);

        // Пакет 1: тело 29 байт (как пакет движения `len=31`).
        let plain1: [u8; 29] = [
            0x03, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
            0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x30,
            0x31,
        ];
        let expected1: [u8; 29] = [
            0x68, 0x49, 0xc0, 0xd8, 0x1e, 0x95, 0x43, 0xb5, 0xfd, 0xb4, 0xfe, 0xb5, 0xf9, 0xb4,
            0xfa, 0xb5, 0x8e, 0xbf, 0x26, 0x2e, 0xf8, 0x63, 0xa5, 0x43, 0x1b, 0x42, 0x18, 0x28,
            0x19,
        ];
        let mut wire1 = plain1;
        crypt.encrypt_in_place(&mut wire1);
        assert_eq!(wire1, expected1);
        assert_eq!(crypt.counter, 29);

        // Пакет 2 идёт уже с другими последними 8 байтами ключа.
        let plain2 = [0x0e_u8; 21];
        let expected2: [u8; 21] = [
            0x65, 0x0b, 0xce, 0x9b, 0x17, 0xd7, 0x49, 0xf6, 0xe5, 0xeb, 0xe5, 0xeb, 0xe5, 0xeb,
            0xe5, 0xeb, 0x8e, 0xe0, 0x25, 0x70, 0xfc,
        ];
        let mut wire2 = plain2;
        crypt.encrypt_in_place(&mut wire2);
        assert_eq!(wire2, expected2);
        assert_eq!(crypt.counter, 50);

        // Обратный ход с тем же состоянием восстанавливает оба пакета.
        let mut rx = GameCrypt::new(static_key, 0);
        let mut back1 = wire1.to_vec();
        rx.decrypt_in_place(&mut back1);
        let mut back2 = wire2.to_vec();
        rx.decrypt_in_place(&mut back2);
        assert_eq!(back1, plain1);
        assert_eq!(back2, plain2);
        assert_eq!(rx.counter, 50);
    }
}
