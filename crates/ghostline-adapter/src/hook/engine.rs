//! Раскладка `Engine.dll` для профиля `ls-x10`: исправленные RVA тел функций и
//! вывод базы скрытого модуля из IAT `l2.exe`.
//!
//! Модуль сознательно **без `cfg(windows)`**: вся арифметика и проверки
//! тестируются на хосте, а платформенная часть (чтение памяти) живёт в
//! `runtime.rs`. Константы — из `docs/archive/stage1/07-static-results.md` §6 и
//! `docs/archive/stage1/09-inside-engine-bp-x32dbg.md` §4.5/§4.9.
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

    /// Тело GameCrypt-дешифра `Engine.dll`: stdcall `(u8* buf, u8* key, int len)`,
    /// `ret 12`; `buf` — тело пакета без 2-байтовой длины. Расшифровывает на месте
    /// и сдвигает 64-битный счётчик в `key[9..17]` на `len`. Вызывается из
    /// приёмного пути (`0x10420e60`) через vtable-слот `+0x7c`.
    pub const GAMECRYPT_DECRYPT_BODY: u32 = 0x102070;
    /// Тело GameCrypt-шифра `Engine.dll`: та же сигнатура, обратное преобразование
    /// (делает из plaintext шифртекст). Вызывается из пути отправки
    /// (`0x10402a24`) через vtable-слот `+0x78`. `VA 0x10401FD0`.
    pub const GAMECRYPT_ENCRYPT_BODY: u32 = 0x101FD0;
    /// Пятибайтовый `jmp rel32`-thunk тела дешифра (`E9 …`); на него указывает
    /// vtable-слот `+0x7c` всех трёх сетевых vtable (`0x1088b52c`, `0x1088b69c`,
    /// `0x1088bcf4`). Именно эта точка перехватывается хуком:
    /// `VA 0x10303116`, содержимое `E9 55 EF 0F 00` → `0x10402070`.
    pub const GAMECRYPT_DECRYPT_THUNK: u32 = 0x3116;
    /// Пятибайтовый `jmp rel32`-thunk тела шифра; vtable-слот `+0x78`:
    /// `VA 0x1030E408`, содержимое `E9 C3 3B 0F 00` → `0x10401FD0`.
    pub const GAMECRYPT_ENCRYPT_THUNK: u32 = 0xE408;

    /// Thunk обработчика приёма `CClientSocket`/`CDummySocket` (vtable-слот
    /// `+0x74`): `VA 0x103089E0`, `E9 …` → `0x10420E60`.
    ///
    /// Сам по себе GameCrypt не вызывает: обработчик приёма сначала проверяет
    /// флаг крипты у объекта (`[this+0x50BC]`) и только при ненулевом флаге
    /// зовёт слот `+0x7C` (наш [`GAMECRYPT_DECRYPT_THUNK`]). Поэтому проба на
    /// этом thunk'е отвечает сразу на два вопроса: вызывается ли путь и включена
    /// ли у объекта крипта.
    pub const RECV_CLIENT_THUNK: u32 = 0x89E0;
    /// Тело обработчика приёма `CClientSocket`/`CDummySocket`: `VA 0x10420E60`.
    /// Оригинал пробы — прыжок прямо сюда (thunk уже перезаписан).
    pub const RECV_CLIENT_BODY: u32 = 0x120E60;
    /// Thunk обработчика приёма `CAuthSocket` (vtable-слот `+0x74`):
    /// `VA 0x1030AE93`, `E9 …` → `0x10402F50`. В отличие от клиентского пути
    /// зовёт слот `+0x84` (`0x104031C0`) — Blowfish-обёртку NewCrypt, а не
    /// GameCrypt.
    pub const RECV_AUTH_THUNK: u32 = 0xAE93;
    /// Тело обработчика приёма `CAuthSocket`: `VA 0x10402F50`.
    pub const RECV_AUTH_BODY: u32 = 0x102F50;

    /// Тело шифра авторизационного сокета (`CAuthSocket+0x80`):
    /// `VA 0x10403140`, `thiscall (this, u8* buf, int* len)`, `ret 8`.
    /// Скругляет `*len` до 8, дописывает XOR-контроль и прибавляет 8 к длине.
    pub const AUTH_ENCRYPT_BODY: u32 = 0x103140;
    /// Тело дешифра авторизационного сокета (`CAuthSocket+0x84`):
    /// `VA 0x104031C0`.
    pub const AUTH_DECRYPT_BODY: u32 = 0x1031C0;

    /// `CClientSocket::Send` — отправка сырого тела через игровой сокет
    /// (`VA 0x104029B0`). Это `stdcall`-подобный вызов с аргументами
    /// `(this, fmt, ...)`; `fmt = "b"` копирует `(len, ptr)` в буфер движка.
    /// Через него исполняется `SendPacket` (`S2-IF-05`), но только из игрового
    /// потока (`INV-GL-11`).
    pub const CLIENT_SEND: u32 = 0x1029B0;

    /// `CAuthSocket::Send` — отправка сырого тела через авторизационный сокет
    /// (`VA 0x10403040`, vtable-слот `+0x68`). Как и игровой `Send`, это
    /// `cdecl`-вызов `(this, fmt, ...)`: `fmt = "b"` копирует `(len, ptr)` в
    /// буфер `0x2000`, пишет двухбайтовую длину и при `[this+0x50BC] != 0`
    /// шифрует тело слотом `+0x80`. Через него исполняется `SendPacket`
    /// (`stream=Login`, `S2-IF-06`).
    pub const AUTH_SEND: u32 = 0x103040;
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

/// Откуда брать thunk крипты: из файла или из живой таблицы.
///
/// Живая таблица — единственный надёжный источник. Прогон `0.1.183` показал,
/// что у `CClientSocket` слоты `+0x78`/`+0x7C` ведут **в другой модуль**
/// (`0x0caba1c0`/`0x0caba1e0`), а файловые thunk'и `0x3116`/`0xe408` при этом
/// не исполняются вовсе. Хук на файловом thunk'е в такой конфигурации молчит,
/// хотя клиент исправно шифрует и расшифровывает трафик.
///
/// Соглашение о вызове при этом гарантировано вызывающим кодом: `0x10420EA1`
/// делает `call *%edx` и не чистит стек, поэтому **любая** реализация в этом
/// слоте обязана быть `thiscall (buf, key, len)` с `ret 0xC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptThunkSource {
    /// Слот ведёт на thunk, отличный от файлового — перехватывать надо его.
    Live { thunk: u32, target: u32 },
    /// Слот ведёт на файловый thunk (или данные живого слота недоступны) —
    /// используется файловая реализация.
    File,
    /// Ни живой, ни файловый вариант непригоден: хук не ставится.
    Unavailable,
}

/// Выбирает источник thunk крипты по данным живого слота и файловой проверке.
///
/// `live` — `(thunk, target)` из живого слота vtable, если удалось прочитать и
/// thunk, и его цель `E9`. `file_thunk` — файловый thunk, `file_ok` — ведёт ли
/// он в ожидаемое тело.
///
/// # Examples
///
/// ```
/// # use ghostline_adapter::hook::engine::{CryptThunkSource, resolve_crypt_thunk_source};
/// // Живой слот ведёт в чужой модуль: перехватываем именно его.
/// assert_eq!(
///     resolve_crypt_thunk_source(Some((0x0caba1e0, 0x0cf45de6)), 0x0247_3116, true),
///     CryptThunkSource::Live { thunk: 0x0caba1e0, target: 0x0cf45de6 }
/// );
/// // Живой слот совпал с файловым: работаем по файлу.
/// assert_eq!(
///     resolve_crypt_thunk_source(Some((0x0247_3116, 0x0257_2070)), 0x0247_3116, true),
///     CryptThunkSource::File
/// );
/// // Слот нечитаем, но файловый thunk цел.
/// assert_eq!(
///     resolve_crypt_thunk_source(None, 0x0247_3116, true),
///     CryptThunkSource::File
/// );
/// // Непригодно всё: хук не ставится.
/// assert_eq!(
///     resolve_crypt_thunk_source(None, 0x0247_3116, false),
///     CryptThunkSource::Unavailable
/// );
/// ```
pub fn resolve_crypt_thunk_source(
    live: Option<(u32, u32)>,
    file_thunk: u32,
    file_ok: bool,
) -> CryptThunkSource {
    match live {
        Some((thunk, target)) if thunk != file_thunk => CryptThunkSource::Live { thunk, target },
        _ if file_ok => CryptThunkSource::File,
        _ => CryptThunkSource::Unavailable,
    }
}

/// Смещение флага включённой крипты в объекте сокета (`this`): байт/дворд
/// `[this+0x50BC]`.
///
/// Пишется `0x1040D067` (после рукопожатия) и обнуляется `0x1040CF8D` при
/// разрыве соединения. Оба обработчика приёма читают его перед вызовом крипты:
/// `0x10420E79` (`CClientSocket`/`CDummySocket`, GateCrypt) и `0x10402F51`
/// (`CAuthSocket`, NewCrypt). Ненулевое значение — единственное условие, при
/// котором сокетный слой вообще шифрует и расшифровывает трафик.
pub const CRYPTO_ENABLED_OFFSET: u32 = 0x50BC;

/// Смещение ключевого материала GameCrypt в объекте `CClientSocket`:
/// `0x10420E94` передаёт в слот `+0x7C` указатель `this+0x50D1`.
///
/// Раскладка подтверждена дизассемблером тела дешифра `0x10402070`: байт 0 не
/// используется, `[1..9]` — статический ключ, `[9..17]` — 64-битный счётчик.
pub const CLIENT_CRYPT_KEY_OFFSET: u32 = 0x50D1;

/// Смещение состояния NewCrypt/Blowfish в объекте `CAuthSocket`:
/// `0x104031C0` прибавляет `0x6C3C` к `this` перед вызовом обёртки.
pub const AUTH_CRYPT_STATE_OFFSET: u32 = 0x6C3C;

/// Смещение handle сокета в объектах `CClientSocket`/`CAuthSocket`.
///
/// Оба `Send` (`0x104029B0`, `0x10403040`) берут `SOCKET` из `[this+0x38]` и
/// передают его в `ws2_32!send`. По этому handle сокетный слой отличает
/// авторизационное соединение от игрового, даже не зная объекта.
pub const SOCKET_HANDLE_OFFSET: u32 = 0x38;

/// RVA vtable клиентского сокета `CClientSocket` (VA `0x1088B52C`): слоты
/// `+0x70`/`+0x74` ведут в `0x1042B410`/`0x10420E60`.
pub const VTABLE_CLIENT_SOCKET: u32 = 0x58B52C;
/// RVA vtable сокета авторизации `CAuthSocket` (VA `0x1088B69C`): `+0x74`
/// ведёт в Blowfish-путь `0x10402F50`, а `+0x80`/`+0x84` — в NewCrypt.
pub const VTABLE_AUTH_SOCKET: u32 = 0x58B69C;
/// RVA vtable `CDummySocket` (VA `0x1088BCF4`): как у клиентского сокета, но
/// без слотов NewCrypt.
pub const VTABLE_DUMMY_SOCKET: u32 = 0x58BCF4;

/// Название сетевого класса по RVA его vtable.
///
/// `None` — база образа ещё неизвестна либо RVA не совпала ни с одним из трёх
/// сетевых vtable. Это не ошибка: значение печатается в снимке как
/// «неизвестен», а путь зонда остаётся доступным отдельно.
pub fn vtable_class_by_rva(rva: Option<u32>) -> &'static str {
    match rva {
        Some(VTABLE_CLIENT_SOCKET) => "CClientSocket",
        Some(VTABLE_AUTH_SOCKET) => "CAuthSocket",
        Some(VTABLE_DUMMY_SOCKET) => "CDummySocket",
        _ => "неизвестен",
    }
}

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
            EngineRvas::GAMECRYPT_DECRYPT_BODY,
            EngineRvas::GAMECRYPT_ENCRYPT_BODY,
            EngineRvas::GAMECRYPT_DECRYPT_THUNK,
            EngineRvas::GAMECRYPT_ENCRYPT_THUNK,
            EngineRvas::RECV_CLIENT_THUNK,
            EngineRvas::RECV_CLIENT_BODY,
            EngineRvas::RECV_AUTH_THUNK,
            EngineRvas::RECV_AUTH_BODY,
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
            EngineRvas::GAMECRYPT_DECRYPT_BODY,
            EngineRvas::GAMECRYPT_ENCRYPT_BODY,
            EngineRvas::GAMECRYPT_DECRYPT_THUNK,
            EngineRvas::GAMECRYPT_ENCRYPT_THUNK,
            EngineRvas::CLIENT_SEND,
            EngineRvas::AUTH_SEND,
        ] {
            assert!(rva_in_image(rva), "RVA 0x{rva:x} вне образа");
        }
        assert!(!rva_in_image(0));
        assert!(!rva_in_image(ENGINE_IMAGE_SIZE));
    }

    #[test]
    fn gamecrypt_rvas_match_documented_absolute_addresses() {
        // Сверка с дизассемблером `engine.dll` (ImageBase 0x10300000): RVA
        // получается вычитанием базы из абсолютного адреса. Тест ловит ошибку
        // «взял старшие байты VA вместо RVA».
        const IMAGE_BASE: u32 = 0x1030_0000;
        let pairs = [
            (EngineRvas::GAMECRYPT_DECRYPT_BODY, 0x1040_2070u32),
            (EngineRvas::GAMECRYPT_ENCRYPT_BODY, 0x1040_1FD0),
            (EngineRvas::GAMECRYPT_DECRYPT_THUNK, 0x1030_3116),
            (EngineRvas::GAMECRYPT_ENCRYPT_THUNK, 0x1030_E408),
        ];
        for (rva, absolute) in pairs {
            assert_eq!(
                rva,
                absolute - IMAGE_BASE,
                "RVA 0x{rva:x} не соответствует VA 0x{absolute:08x}"
            );
        }
    }

    #[test]
    fn send_rvas_match_documented_absolute_addresses() {
        // Та же ловушка, что и у GameCrypt: RVA получается вычитанием базы
        // образа `0x10300000`, а не `0x10000000`. Ошибка в `AUTH_SEND` не
        // проявлялась до первого `SendPacket(stream=Login)`: проверка пролога
        // молча отвечала «путь не установлен».
        const IMAGE_BASE: u32 = 0x1030_0000;
        let pairs = [
            (EngineRvas::CLIENT_SEND, 0x1040_29B0u32),
            (EngineRvas::AUTH_SEND, 0x1040_3040),
        ];
        for (rva, absolute) in pairs {
            assert_eq!(
                rva,
                absolute - IMAGE_BASE,
                "RVA 0x{rva:x} не соответствует VA 0x{absolute:08x}"
            );
        }
    }

    #[test]
    fn gamecrypt_thunks_and_bodies_are_distinct_and_ordered() {
        // Тела GameCrypt лежат за пределами jump-таблицы (0x102070/0x101FD0),
        // thunk'и — в jump-таблице (0x3116/0xE408): совпадать они не должны.
        let pairs = [
            (
                EngineRvas::GAMECRYPT_DECRYPT_BODY,
                EngineRvas::GAMECRYPT_DECRYPT_THUNK,
            ),
            (
                EngineRvas::GAMECRYPT_ENCRYPT_BODY,
                EngineRvas::GAMECRYPT_ENCRYPT_THUNK,
            ),
        ];
        for (body, thunk) in pairs {
            assert_ne!(body, thunk);
            assert!(rva_in_image(body) && rva_in_image(thunk));
            // Thunk обязан лежать в jump-таблице ниже 0x10000, тело — выше.
            assert!(thunk < 0x10000, "thunk RVA 0x{thunk:x} вне jump-таблицы");
            assert!(body > 0x10000, "body RVA 0x{body:x} попал в jump-таблицу");
        }
        assert_ne!(
            EngineRvas::GAMECRYPT_DECRYPT_BODY,
            EngineRvas::GAMECRYPT_ENCRYPT_BODY
        );
        assert_ne!(
            EngineRvas::GAMECRYPT_DECRYPT_THUNK,
            EngineRvas::GAMECRYPT_ENCRYPT_THUNK
        );
    }

    #[test]
    fn recv_probe_rvas_match_documented_absolute_addresses() {
        // Сверка с дизассемблером `engine.dll` (ImageBase 0x10300000). Каждый
        // thunk обязан вести ровно в свой обработчик — иначе проба покажет
        // чужой путь и решение о точке перехвата будет неверным.
        const IMAGE_BASE: u32 = 0x1030_0000;
        let pairs = [
            (EngineRvas::RECV_CLIENT_THUNK, 0x1030_89E0u32),
            (EngineRvas::RECV_CLIENT_BODY, 0x1042_0E60),
            (EngineRvas::RECV_AUTH_THUNK, 0x1030_AE93),
            (EngineRvas::RECV_AUTH_BODY, 0x1040_2F50),
        ];
        for (rva, absolute) in pairs {
            assert_eq!(
                rva,
                absolute - IMAGE_BASE,
                "RVA 0x{rva:x} не соответствует VA 0x{absolute:08x}"
            );
        }
    }

    #[test]
    fn recv_probe_thunks_precede_their_bodies() {
        // Thunk'и лежат в jump-таблице ниже 0x10000, тела — выше. Проба ставится
        // на thunk, а оригиналом служит тело, поэтому адреса обязаны различаться.
        for (thunk, body) in [
            (EngineRvas::RECV_CLIENT_THUNK, EngineRvas::RECV_CLIENT_BODY),
            (EngineRvas::RECV_AUTH_THUNK, EngineRvas::RECV_AUTH_BODY),
        ] {
            assert_ne!(thunk, body);
            assert!(thunk < 0x10000, "thunk RVA 0x{thunk:x} вне jump-таблицы");
            assert!(body > 0x10000, "body RVA 0x{body:x} попал в jump-таблицу");
        }
    }

    #[test]
    fn crypto_flag_offset_matches_documented_this_field() {
        // `[this+0x50BC]` — флаг, который читают оба обработчика приёма
        // (`0x10420E79`, `0x10402F51`) и пишет рукопожатие (`0x1040D067`).
        assert_eq!(CRYPTO_ENABLED_OFFSET, 0x50BC);
        // Смещение внутри объекта сокета, а не внутри образа: проверка
        // `rva_in_image` к нему не применима, поэтому убеждаемся, что значение
        // заметно больше начала образа и не совпало с размером модуля.
        assert!(CRYPTO_ENABLED_OFFSET > 0x1000);
        assert_ne!(CRYPTO_ENABLED_OFFSET, ENGINE_IMAGE_SIZE);
    }

    #[test]
    fn socket_vtables_match_documented_slots() {
        // Сверка с образом: vtable = адрес COL-ссылки + 4, слоты +0x70/+0x74
        // различают три сетевых класса. Если RVA сместятся, зонд в снимке
        // назовёт класс неверно — тест обязан это поймать до запуска клиента.
        const IMAGE_BASE: u32 = 0x1030_0000;
        let pairs = [
            (VTABLE_CLIENT_SOCKET, 0x1088_B52Cu32, "CClientSocket"),
            (VTABLE_AUTH_SOCKET, 0x1088_B69C, "CAuthSocket"),
            (VTABLE_DUMMY_SOCKET, 0x1088_BCF4, "CDummySocket"),
        ];
        for (rva, absolute, class) in pairs {
            assert_eq!(rva, absolute - IMAGE_BASE, "RVA vtable {class}");
            assert_eq!(vtable_class_by_rva(Some(rva)), class);
        }
        // Три vtable обязаны различаться, иначе класс по ним не определить.
        for (index, (a, _, _)) in pairs.iter().enumerate() {
            for (b, _, _) in &pairs[index + 1..] {
                assert_ne!(a, b);
            }
        }
        // База неизвестна или RVA чужаой: имя не выдумывается.
        assert_eq!(vtable_class_by_rva(None), "неизвестен");
        assert_eq!(vtable_class_by_rva(Some(0x1234)), "неизвестен");
    }

    #[test]
    fn crypt_thunk_source_prefers_live_slot_and_falls_back_to_file() {
        // Живой слот в чужом модуле — перехват идёт туда (прогон 0.1.183).
        assert_eq!(
            resolve_crypt_thunk_source(Some((0x0caba1e0, 0x0cf45de6)), 0x0247_3116, true),
            CryptThunkSource::Live {
                thunk: 0x0caba1e0,
                target: 0x0cf45de6
            }
        );
        // Слот совпал с файловым thunk — файловая реализация и есть живая.
        assert_eq!(
            resolve_crypt_thunk_source(Some((0x0247_3116, 0x0257_2070)), 0x0247_3116, true),
            CryptThunkSource::File
        );
        // Слот нечитаем, файловый thunk цел — работаем по файлу.
        assert_eq!(
            resolve_crypt_thunk_source(None, 0x0247_3116, true),
            CryptThunkSource::File
        );
        // Живого адреса нет и файл не подтвердился — хук не ставится.
        assert_eq!(
            resolve_crypt_thunk_source(None, 0x0247_3116, false),
            CryptThunkSource::Unavailable
        );
        // Живой слот совпал с файловым, но файл не подтвердился: это не повод
        // считать слот пригодным — остаётся отказ.
        assert_eq!(
            resolve_crypt_thunk_source(Some((0x0247_3116, 0x0257_2070)), 0x0247_3116, false),
            CryptThunkSource::Unavailable
        );
    }

    #[test]
    fn crypt_state_offsets_match_call_sites() {
        // `0x10420E94` в `CClientSocket.+0x74`: `lea 0x50d1(%ebp),%ecx` —
        // второй аргумент GameCrypt-дешифра.
        assert_eq!(CLIENT_CRYPT_KEY_OFFSET, 0x50D1);
        // `0x104031D5`/`0x104031E0` в `CAuthSocket.+0x84`: `add $0x6c3c,%ecx` —
        // указатель состояния NewCrypt.
        assert_eq!(AUTH_CRYPT_STATE_OFFSET, 0x6C3C);
        // Оба смещения лежат внутри объекта сокета и не совпадают с флагом
        // крипты: иначе наблюдатель снимал бы не то поле.
        for offset in [CLIENT_CRYPT_KEY_OFFSET, AUTH_CRYPT_STATE_OFFSET] {
            assert_ne!(offset, CRYPTO_ENABLED_OFFSET);
            assert!(offset > CRYPTO_ENABLED_OFFSET);
        }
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
        assert!(!looks_like_body(&[
            0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x6A, 0xFF
        ]));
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
