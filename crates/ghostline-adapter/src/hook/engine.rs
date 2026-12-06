//! Раскладка `Engine.dll` для профиля `ls-x10`: исправленные RVA тел функций и
//! вывод базы скрытого модуля из IAT `l2.exe`.
//!
//! Модуль сознательно **без `cfg(windows)`**: вся арифметика и проверки
//! тестируются на хосте, а платформенная часть (чтение памяти) живёт в
//! `runtime.rs`. Константы — из `docs/stage1/07-static-results.md` §6 и
//! `docs/stage1/09-inside-engine-bp-x32dbg.md` §4.5/§4.9.
//!
//! # Почему база берётся из IAT `l2.exe`
//!
//! `Engine.dll` скрыта от перечисления модулей (`07` §7.2), поэтому
//! `GetModuleHandleW(L"Engine.dll")` не работает. Но `l2.exe` импортирует её
//! статически, и IAT-слоты уже разрешены к моменту работы адаптера. Первый
//! импорт `Engine.dll` лежит по фиксированному VA `0x109A41E8` (при базе
//! `l2.exe` `0x10900000`), его RVA — `0xADD798`. Значит
//! `engine_base = *(l2_base + 0xA41E8) − 0xADD798`.
//!
//! Вторая запись служит проверкой: `*(l2_base + 0xA41EC) − 0x5777` должна дать
//! ту же базу. Если нет — IAT ещё не разрешён (клиент не вошёл в мир) или
//! сборка не та; в этом случае хуки не ставятся.

use crate::hook::PROLOGUE_PREFIX;

/// RVA тел функций `Engine.dll` (постоянны для SHA-256 `508974c7…`).
///
/// Это **тела**, а не thunk'и экспорта: внутренние вызовы движка идут в тело
/// напрямую, минуя thunk, поэтому хукать надо именно эти адреса (`ls-x10-hooks.md` T2а).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineRvas;

impl EngineRvas {
    /// `UNetConnection::SendRawBunch(FOutBunch&, int)` — отправка; bunch приходит
    /// явным аргументом, поэтому здесь виден plaintext до шифрования.
    pub const SEND_RAW_BUNCH: u32 = 0x463100;
    /// `UNetConnection::FlushNet()` — сброс исходящего буфера (вызывает `send`).
    pub const FLUSH_NET: u32 = 0x4655E0;
    /// `UChannel::SendBunch(FOutBunch*, int)` — уровень выше, до маршрутизации.
    pub const SEND_BUNCH: u32 = 0x45DDE0;
    /// `UNetConnection::ReceivedRawPacket(void*, int)` — вход сырого входящего
    /// пакета; аргументы `[esp+4]=data`, `[esp+8]=len`, `this` в `ecx`.
    pub const RECEIVED_RAW_PACKET: u32 = 0x465450;
    /// `UNetConnection::ReadInput(float)` — разбор входящих данных.
    pub const READ_INPUT: u32 = 0x462E80;
    /// `UNetDriver::TickFlush()` — общий цикл сброса.
    pub const TICK_FLUSH: u32 = 0x46C110;
    /// `UNetDriver::TickDispatch(float)` — общий цикл приёма.
    pub const TICK_DISPATCH: u32 = 0x46C1E0;
    /// Кандидат на отправку, найденный через IAT send stack walk (dev19-send-stack).
    /// Первый кадр после `call ws2_32!send` — адрес `0x3EFBF6`.
    /// Вероятно `FlushNet` или `SendRawBunch` с другим оффсетом в этом билде.
    pub const SEND_CANDIDATE_1: u32 = 0x3EFBF6;
    /// Кандидат на отправку: первый валидный кадр в OUT-цепочке над 0x3EFBF6.
    /// Выяснен через IAT send stack walk (dev19-send-stack): OUT цепочка
    /// `0x102a4f 0x3efbf6 0x382079 0x25417e...`. Это вероятная точка входа
    /// враппера отправки (вероятно `SendRawBunch` или `FlushNet`).
    pub const SEND_CANDIDATE_2: u32 = 0x382079;
    /// Кандидат на отправку: второй кадр в OUT-цепочке над 0x3EFBF6.
    /// Альтернативная точка входа отправки.
    pub const SEND_CANDIDATE_3: u32 = 0x25417E;
    /// `Engine.dll::WSASend` — найдено сканером сигнатур (sub esp, 28 паттерн).
    /// Это внутренняя функция-враппер, через которую движок вызывает ws2_32!WSASend.
    /// Хукание этого тела даст доступ к OUT пакетам ДО шифрования.
    pub const WSASend: u32 = 0x427950;
    /// `UNetConnection::SendPacket(FOutBunch&)` — отправка пакета (plaintext перед шифрованием).
    /// В некоторых билдах это отдельная функция от SendRawBunch. RVA требует сканирования.
    pub const SEND_PACKET: u32 = 0x464800;
}

/// Диагностический зонд одного тела `Engine.dll`: имя для лога и его RVA.
///
/// Функциональные хуки (`ReceivedRawPacket`, `SendRawBunch`) обрабатывают
/// данные; остальные тела — только счётчики попаданий. Список задаёт и порядок
/// строки снимка (`INV-GL-40`): по нему видно, какое тело реально на живом
/// пути, без отдельного прогона на каждую гипотезу.
#[derive(Debug, Clone, Copy)]
pub struct BodyProbe {
    /// Короткое имя для строки снимка.
    pub label: &'static str,
    /// RVA тела в `Engine.dll`.
    pub rva: u32,
}

/// Тела `Engine.dll`, наблюдаемые диагностическим слоем за один прогон.
///
/// Помимо двух функциональных точек (`ReceivedRawPacket`, `SendRawBunch`) сюда
/// входят кандидаты «живого пути», которые различают приём и отправку на разных
/// уровнях: `FlushNet`/`SendBunch` — отправка, `ReadInput`/`TickDispatch` —
/// приём, `TickFlush` — общий цикл сброса. Порядок строк снимка совпадает с
/// порядком массива.
///
/// Добавлены кандидаты `send_candidate_1..3` (RVA 0x3EFBF6, 0x382079, 0x25417E)
/// — найдены через IAT send stack walk (dev19-send-stack): OUT цепочка
/// `0x102a4f 0x3efbf6 0x382079 0x25417e...`. 0x3EFBF6 — внутри функции,
/// 0x382079 — первый валидный кадр (точка входа), 0x25417E — второй кадр.
///
/// tickflush/tickdispatch ОТКЛЮЧЕНЫ — они выполняются в главном игровом цикле
/// (рендеринг) и вызывают General Protection Fault при любом вмешательстве.
/// OUT пакеты захватываются через hook_send (SendRawBunch) и body probes send_cand*.
pub const BODY_PROBES: [BodyProbe; 9] = [
    BodyProbe {
        label: "flushnet",
        rva: EngineRvas::FLUSH_NET,
    },
    BodyProbe {
        label: "sendbunch",
        rva: EngineRvas::SEND_BUNCH,
    },
    BodyProbe {
        label: "sendrawbunch",
        rva: EngineRvas::SEND_RAW_BUNCH,
    },
    BodyProbe {
        label: "readinput",
        rva: EngineRvas::READ_INPUT,
    },
    BodyProbe {
        label: "send_cand1",
        rva: EngineRvas::SEND_CANDIDATE_1,
    },
    BodyProbe {
        label: "send_cand2",
        rva: EngineRvas::SEND_CANDIDATE_2,
    },
    BodyProbe {
        label: "send_cand3",
        rva: EngineRvas::SEND_CANDIDATE_3,
    },
    BodyProbe {
        label: "wsasend",
        rva: EngineRvas::WSASend,
    },
    BodyProbe {
        label: "sendpacket",
        rva: EngineRvas::SEND_PACKET,
    },
];

/// Подстрока экспортного имени `Engine.dll` для логического имени тела.
///
/// `Engine.dll` экспортирует методы UE2 по декорированным именам; стабильная
/// часть (`SendRawBunch@UNetConnection`) переживает пересборку, поэтому тело
/// надёжнее брать из таблицы экспортов, а не из RVA/байтовой сигнатуры.
/// `WSASend` — внутренний враппер без экспорта: вернётся `None`.
pub fn export_marker(name: &str) -> Option<&'static str> {
    Some(match name {
        "ReceivedRawPacket" => "ReceivedRawPacket@UNetConnection",
        "SendRawBunch" => "SendRawBunch@UNetConnection",
        "FlushNet" => "FlushNet@UNetConnection",
        "SendBunch" => "SendBunch@UChannel",
        "ReadInput" => "ReadInput@UNetConnection",
        "SendPacket" => "SendPacket@UNetConnection",
        _ => return None,
    })
}

/// RVA первого слота IAT `Engine.dll` внутри `l2.exe` (при базе `l2.exe`
/// `0x10900000` это VA `0x109A41E8`).
pub const L2_IAT_SLOT0_RVA: u32 = 0x000A_41E8;
/// RVA второго слота IAT (для перекрёстной проверки базы).
pub const L2_IAT_SLOT1_RVA: u32 = 0x000A_41EC;
/// RVA импорта `?GStats@@3VFStats@@A` — значение первого слота минус эта
/// константа даёт базу `Engine.dll`.
pub const ENGINE_IMPORT0_RVA: u32 = 0x00AD_D798;
/// RVA импорта `?Clear@FStats@@QAEXXZ` — проверка по второму слоту.
pub const ENGINE_IMPORT1_RVA: u32 = 0x0000_5777;

/// Полный размер образа `Engine.dll` (`07` §7.3): база + это значение — граница
/// региона модуля. Адрес тела обязан лежать строго внутри.
pub const ENGINE_IMAGE_SIZE: u32 = 0x01D7_1000;

/// База `Engine.dll`, выведенная из двух слотов IAT `l2.exe`.
///
/// Возвращает `Some(base)`, только если слоты разрешены (оба значения не нули)
/// и обе записи дают одну и ту же базу. Иначе `None` — хуки ставить нельзя.
///
/// # Examples
///
/// ```
/// # use ghostline_adapter::hook::engine::engine_base_from_iat;
/// // Прогон 8: база 0x00D30000.
/// let slot0 = 0x00D3_0000 + 0x00AD_D798;
/// let slot1 = 0x00D3_0000 + 0x0000_5777;
/// assert_eq!(engine_base_from_iat(slot0, slot1), Some(0x00D3_0000));
/// ```
pub fn engine_base_from_iat(slot0: u32, slot1: u32) -> Option<u32> {
    if slot0 == 0 || slot1 == 0 {
        return None;
    }
    let base0 = slot0.wrapping_sub(ENGINE_IMPORT0_RVA);
    let base1 = slot1.wrapping_sub(ENGINE_IMPORT1_RVA);
    if base0 == base1 && base0 != 0 {
        Some(base0)
    } else {
        None
    }
}

/// Абсолютный адрес тела функции `Engine.dll`: `база + RVA тела`.
///
/// Отдельная функция, потому что это единственное место, где встречаются обе
/// координаты; хуки и замеры должны считать адрес только так.
pub fn body_address(base: u32, rva: u32) -> u32 {
    base.wrapping_add(rva)
}

/// Лежит ли `rva` тела внутри образа `Engine.dll`.
pub fn rva_in_image(rva: u32) -> bool {
    (0x1000..ENGINE_IMAGE_SIZE).contains(&rva)
}

/// Готовая раскладка конкретного запуска: база и абсолютные адреса тел.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineLayout {
    base: u32,
}

impl EngineLayout {
    /// Создаёт раскладку по базе, проверив, что все ключевые RVA тел лежат в образе.
    pub fn new(base: u32) -> Option<Self> {
        let all_inside = [
            EngineRvas::SEND_RAW_BUNCH,
            EngineRvas::FLUSH_NET,
            EngineRvas::SEND_BUNCH,
            EngineRvas::RECEIVED_RAW_PACKET,
            EngineRvas::READ_INPUT,
            EngineRvas::TICK_FLUSH,
            EngineRvas::TICK_DISPATCH,
            EngineRvas::SEND_CANDIDATE_1,
            EngineRvas::SEND_CANDIDATE_2,
            EngineRvas::SEND_CANDIDATE_3,
        ]
        .iter()
        .all(|&rva| rva_in_image(rva));
        all_inside.then_some(Self { base })
    }

    /// База `Engine.dll` этого запуска.
    pub fn base(&self) -> u32 {
        self.base
    }

    /// Абсолютный адрес тела по его RVA.
    pub fn body(&self, rva: u32) -> u32 {
        body_address(self.base, rva)
    }

    /// Абсолютный адрес тела `SendRawBunch`.
    pub fn send_raw_bunch(&self) -> u32 {
        self.body(EngineRvas::SEND_RAW_BUNCH)
    }

    /// Абсолютный адрес тела `ReceivedRawPacket`.
    pub fn received_raw_packet(&self) -> u32 {
        self.body(EngineRvas::RECEIVED_RAW_PACKET)
    }
}

/// Проверяет, что байты по адресу походят на начало тела функции: стандартный
/// пролог MSVC (`55 8B EC 6A FF 68`).
///
/// Нужна как дешёвый «последний рубеж» перед тем как перезаписать пролог: если
/// байты не совпали, адрес, скорее всего, не тот, и хук ставить нельзя.
pub fn looks_like_body(bytes: &[u8]) -> bool {
    bytes.len() >= PROLOGUE_PREFIX.len() && bytes[..PROLOGUE_PREFIX.len()] == PROLOGUE_PREFIX
}

/// Проверяет пролог по абсолютному адресу, читая байты через переданную функцию чтения.
/// Используется runtime-слоем для верификации fallback-адресов из профиля.
pub fn looks_like_body_at<F>(addr: u32, read: F) -> bool
where
    F: FnOnce(u32, &mut [u8]) -> bool,
{
    let mut buf = [0u8; PROLOGUE_PREFIX.len()];
    if read(addr, &mut buf) {
        looks_like_body(&buf)
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_derived_when_both_slots_agree() {
        let base = 0x00C3_0000;
        let slot0 = base + ENGINE_IMPORT0_RVA;
        let slot1 = base + ENGINE_IMPORT1_RVA;
        assert_eq!(engine_base_from_iat(slot0, slot1), Some(base));
    }

    #[test]
    fn base_rejected_when_slots_disagree_or_unresolved() {
        let base = 0x02A8_0000;
        let slot0 = base + ENGINE_IMPORT0_RVA;
        let slot1 = (base + 0x1000) + ENGINE_IMPORT1_RVA; // другая база
        assert_eq!(engine_base_from_iat(slot0, slot1), None);
        assert_eq!(engine_base_from_iat(0, slot1), None);
        assert_eq!(engine_base_from_iat(slot0, 0), None);
    }

    #[test]
    fn known_run8_base_matches_documented_value() {
        // Прогон 8: BASE=CHECK=0x00D30000 (09 §4.9).
        let slot0 = 0x00D3_0000u32 + ENGINE_IMPORT0_RVA;
        let slot1 = 0x00D3_0000u32 + ENGINE_IMPORT1_RVA;
        assert_eq!(engine_base_from_iat(slot0, slot1), Some(0x00D3_0000));
    }

    #[test]
    fn bodies_land_inside_image_for_documented_bases() {
        for base in [0x00CB_0000u32, 0x00C3_0000, 0x02A8_0000, 0x00D3_0000] {
            let layout = EngineLayout::new(base).expect("layout");
            assert_eq!(layout.send_raw_bunch(), base + 0x463100);
            assert_eq!(layout.received_raw_packet(), base + 0x465450);
        }
    }

    #[test]
    fn all_documented_body_rvas_are_inside_the_image() {
        for rva in [
            EngineRvas::SEND_RAW_BUNCH,
            EngineRvas::FLUSH_NET,
            EngineRvas::SEND_BUNCH,
            EngineRvas::RECEIVED_RAW_PACKET,
            EngineRvas::READ_INPUT,
            EngineRvas::TICK_FLUSH,
            EngineRvas::TICK_DISPATCH,
        ] {
            assert!(rva_in_image(rva), "RVA 0x{rva:x} вне образа");
        }
        assert!(!rva_in_image(0));
        assert!(!rva_in_image(ENGINE_IMAGE_SIZE));
    }

    #[test]
    fn body_probes_are_inside_the_image_and_distinct() {
        let mut seen = Vec::new();
        for probe in &BODY_PROBES {
            assert!(rva_in_image(probe.rva), "RVA 0x{:x} вне образа", probe.rva);
            assert!(
                seen.iter().all(|&rva| rva != probe.rva),
                "RVA 0x{:x} повторяется",
                probe.rva
            );
            seen.push(probe.rva);
        }
    }

    #[test]
    fn prologue_recognition_matches_hook_module() {
        assert!(looks_like_body(&[0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68, 0xAA]));
        assert!(!looks_like_body(&[0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x6A, 0xFF]));
        assert!(!looks_like_body(&[0x55, 0x8B, 0xEC]));
    }

    #[test]
    fn stale_wrong_rvas_are_outside_or_mismatched() {
        // Исторически ошибочные значения (посчитаны от базы 0x01080000) сюда
        // попадать не должны: проверяем, что они не равны корректным.
        assert_ne!(EngineRvas::SEND_RAW_BUNCH, 0x13100);
        assert_ne!(EngineRvas::FLUSH_NET, 0x155E0);
    }
}
