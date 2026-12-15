//! Профиль сборки клиента и проверка SHA-256 (`INV-GL-09`).
//!
//! Жёсткое правило (`03` §5.4): ни один оффсет не активируется, пока SHA-256
//! `l2.exe` и `Engine.dll` не совпали с профилем. Здесь лежит минимум для этой
//! проверки: собственная реализация SHA-256 (крейт `ghostline-proto` намеренно
//! без зависимостей, поэтому хэш считается здесь) и сопоставление эталонных
//! значений.
//!
//! Проверяются **файлы на диске**, а не образы в памяти: это то же самое
//! содержимое для выбранного профиля и единственный способ проверить хэш до
//! установки хуков. Модуль `Engine.dll` скрыт от перечисления загрузчика, но
//! его файл лежит рядом с `l2.exe` (см. `docs/ghostline/03-client-integration.md`).

use std::fmt;
use std::io;

/// Эталонный SHA-256 `l2.exe` профиля `ls-x10` (в нижнем регистре hex).
pub const L2_SHA256_HEX: &str = "790d9068796714389d82a400d14d26dcb9e6ecdfc6c2b5eba92ebd1a441b10ee";

/// Эталонный SHA-256 `Engine.dll` профиля `ls-x10` (в нижнем регистре hex).
pub const ENGINE_SHA256_HEX: &str =
    "508974c711f207402719e92737e211a2f029c95c2f68fc0e1c31fcbb9dbb232d";

/// Маркеры стадий сессии для этого профиля (`S2-IF-04`).
///
/// Значения подтверждены калибровочным прогоном `0.1.196` (вход с паузой на
/// выборе персонажа, `t=` дампа сопоставлен с `session state:` журнала):
///
/// * `0x00` — `KeyPacket`, первое сообщение игрового сервера сразу после
///   `PlayOk`; соединение игрового сервера означает экран выбора персонажа.
/// * `0x13` — `CharSelectionInfo` (687 байт в прогоне), собственно список
///   персонажей.
/// * `0x15` — `CharSelected` (279 байт, содержит имя персонажа), после него
///   идёт загрузка мира (`0x16`, `0x04`).
///
/// Опкоды login-сервера сюда не входят: их пространство пересекается с игровым
/// (`0x00`), поэтому вход определяется флагом авторизационного сокета. Расширять
/// таблицу только по подтверждённым кадрам, иначе стадия переключится на чужих
/// пакетах.
pub const PHASE_MARKERS: super::session::PhaseMarkers = super::session::PhaseMarkers {
    char_select_opcodes: &[0x00, 0x13],
    in_game_opcodes: &[0x15],
};

/// Причина отказа проверки профиля. Все варианты — безопасный отказ:
/// хуки не ставятся, бэкенд остаётся `none`.
#[derive(Debug)]
pub enum ProfileError {
    /// Не удалось прочитать файл (нет доступа, нет файла).
    Io { path: String, error: io::ErrorKind },
    /// SHA-256 файла не совпал с эталоном профиля.
    HashMismatch {
        path: String,
        expected: String,
        actual: String,
    },
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, error } => {
                write!(f, "не удалось прочитать {path}: {error:?}")
            }
            Self::HashMismatch {
                path,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "SHA-256 {path} не совпал: ожидался {expected}, получен {actual}"
                )
            }
        }
    }
}

impl std::error::Error for ProfileError {}

/// Сверяет SHA-256 файлов `l2.exe` и `Engine.dll` с профилем `ls-x10`.
///
/// Возвращает первый отказ либо `Ok(())`, если оба файла совпали. Проверка
/// идёт ровно по двум путям: никакие другие файлы не влияют на решение.
pub fn verify_ls_x10(l2_path: &str, engine_path: &str) -> Result<(), ProfileError> {
    verify_file(l2_path, L2_SHA256_HEX)?;
    verify_file(engine_path, ENGINE_SHA256_HEX)?;
    Ok(())
}

/// Сверяет SHA-256 одного файла с ожидаемым значением в hex (нижний регистр).
pub fn verify_file(path: &str, expected_hex: &str) -> Result<(), ProfileError> {
    let actual = sha256_file(path).map_err(|error| ProfileError::Io {
        path: path.to_owned(),
        error: error.kind(),
    })?;
    let actual_hex = to_hex(&actual);
    if actual_hex == expected_hex {
        Ok(())
    } else {
        Err(ProfileError::HashMismatch {
            path: path.to_owned(),
            expected: expected_hex.to_owned(),
            actual: actual_hex,
        })
    }
}

/// SHA-256 файла в виде hex (нижний регистр). Нужен, чтобы ключевать кэш
/// адресов/сигнатур по **фактической** сборке клиента, а не по эталону профиля.
pub fn sha256_file_hex(path: &str) -> io::Result<String> {
    Ok(to_hex(&sha256_file(path)?))
}

/// Нижний регистр hex без разделителей — как хранятся эталоны профиля.
fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
        out.push(char::from_digit((byte & 0x0F) as u32, 16).unwrap_or('0'));
    }
    out
}

/// SHA-256 содержимого файла, прочитанного потоковыми блоками.
///
/// Файлы `l2.exe` и `Engine.dll` небольшие (единицы мегабайт для `l2.exe`,
/// ~29 МБ образ `Engine.dll`), но читаем блоками, чтобы не держать файл в
/// памяти целиком.
pub fn sha256_file(path: &str) -> io::Result<[u8; 32]> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hasher.finalize())
}

/// Инкрементальный SHA-256 (FIPS 180-4). Ноль зависимостей.
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffered: usize,
    length: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Начальное состояние по спецификации.
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            buffer: [0; 64],
            buffered: 0,
            length: 0,
        }
    }

    /// Добавляет очередной блок данных. Можно вызывать многократно.
    pub fn update(&mut self, mut data: &[u8]) {
        self.length = self.length.wrapping_add(data.len() as u64);

        if self.buffered > 0 {
            let need = 64 - self.buffered;
            let take = need.min(data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffered = 0;
            }
        }

        let (blocks, rest) = data.as_chunks::<64>();
        for block in blocks {
            self.compress(block);
        }

        if !rest.is_empty() {
            self.buffer[..rest.len()].copy_from_slice(rest);
            self.buffered = rest.len();
        }
    }

    /// Завершает хэш с дополнением по спецификации и возвращает дайджест.
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.length.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buffered != 56 {
            self.update(&[0x00]);
        }
        self.update(&bit_len.to_be_bytes());
        debug_assert_eq!(self.buffered, 0);

        let mut out = [0_u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0_u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

/// Константы раундов SHA-256 (первые 32 бита дробных частей кубических корней
/// первых 64 простых чисел).
const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            to_hex(&Sha256::new().finalize()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(
            to_hex(&h.finalize()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha256_multi_block_and_chunked_updates_match() {
        // 1_000_000 байт 'a' — стандартный тестовый вектор для многоблочного ввода.
        let data = vec![b'a'; 1_000_000];
        let mut one_shot = Sha256::new();
        one_shot.update(&data);

        let mut chunked = Sha256::new();
        for chunk in data.chunks(7) {
            chunked.update(chunk);
        }

        assert_eq!(one_shot.finalize(), chunked.finalize());
        assert_eq!(
            to_hex(&Sha256::new_with(&data)),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    // helper для теста
    impl Sha256 {
        fn new_with(data: &[u8]) -> [u8; 32] {
            let mut h = Sha256::new();
            h.update(data);
            h.finalize()
        }
    }
}
