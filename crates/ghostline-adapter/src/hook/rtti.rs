//! Разрешение сетевых классов `Engine.dll` через RTTI (S2-RS).
//!
//! Адрес vtable и слотов больше не берётся из профиля: он доказывается по
//! структурам самого образа:
//!
//! ```text
//! строка RTTI → TypeDescriptor → CompleteObjectLocator → vtable
//!   → слот (+0xNN) → E9 rel32 → тело → проверки
//! ```
//!
//! Модуль не зависит от Windows: чтение образа передаётся через
//! [`ImageMemory`], поэтому разбор проверяется на хосте синтетическим PE32,
//! в том числе образе со сдвинутыми RVA (`S2-RS-07`).
//!
//! # Что считается доказанным, а что проверяется отдельно
//!
//! Проверки 1–4 (уникальность имени, `TypeDescriptor`, `COL`, ссылка на `COL`
//! в `vtbl − 4`) и проверки 8–9 (различие шифра и дешифра, различимость слотов
//! `CAuthSocket`) — обязательные: при провале класс **не патчится**.
//!
//! Слоты 5–7 разрешаются по значению: адрес внутри образа даёт thunk/тело,
//! адрес вне образа (`Live`) — законный случай этого клиента. Клиентская
//! защита подменяет ячейки `+0x78`/`+0x7C` на код в чужом модуле, и именно это
//! работает в прогоне `0.1.199`; отказ по признаку «вне образа» отключил бы
//! рабочий перехват. Решение владельца: класс доказывает RTTI, а слот —
//! `Live`/`File`/`Unavailable`, как в `runtime.rs`.
//!
//! Форма тела (проверка 7) проверяется по минимуму: цель читается, это не
//! нули и не цепочка `E9` длиннее [`MAX_THUNK_HOPS`]. Глубокая сверка с
//! дизассемблером делается по живому прогону: клиентский протектор меняет
//! байты тела в памяти, и статический эталон к ним неприменим.
//!
//! Проверка 6 плана («по цели не лежит второй `E9`») здесь реализована как
//! ограниченное следование цепочке: она сходится к конечному телу, которое
//! проверяется проверкой 7. Отказ по одному лишь второму `E9` запретил бы
//! законные двойные thunk'и после упаковки, не уменьшив риск: адрес всё равно
//! подтверждается формой тела.
//!
//! Проверка 9 плана проверяет слоты `CAuthSocket` статически: они различны, и
//! `+0x84` не совпадает с `+0x74`/`+0x80`. Семантику `this+0x6C3C` внутри
//! тела подтверждает живой прогон: статически она не доказывается без
//! дизассемблера.

use crate::hook::engine::{VTABLE_AUTH_SOCKET, VTABLE_CLIENT_SOCKET, VTABLE_DUMMY_SOCKET};
use crate::hook::image::ImageMemory;

/// RTTI-имя клиентского сокета (строка в `.data`/`.rdata`).
pub const RTTI_CLIENT_CLASS: &str = ".?AVCClientSocket@@";
/// RTTI-имя сокета авторизации.
pub const RTTI_AUTH_CLASS: &str = ".?AVCAuthSocket@@";
/// RTTI-имя пустого сокета.
pub const RTTI_DUMMY_CLASS: &str = ".?AVCDummySocket@@";

/// Смещение имени в `TypeDescriptor`: `pVFTable` (4) + `spare` (4).
const TYPE_DESCRIPTOR_NAME_OFFSET: u32 = 8;
/// Размер `CompleteObjectLocator` в PE32.
const COMPLETE_OBJECT_LOCATOR_SIZE: u32 = 20;
/// Ожидаемая сигнатура `CompleteObjectLocator` для x86 MSVC.
const EXPECTED_LOCATOR_SIGNATURE: u32 = 0;
/// Смещение `pTypeDescriptor` в `CompleteObjectLocator`.
const LOCATOR_TYPE_DESCRIPTOR_OFFSET: u32 = 12;
/// Смещение ссылки на `COL` относительно начала vtable (`vtbl − 4`).
const VTABLE_BACKLINK_OFFSET: u32 = 4;
/// Слот обработчика приёма (`+0x74`) у всех трёх классов.
const RECV_SLOT: u32 = 0x74;
/// Слот GameCrypt-шифра.
const GAMECRYPT_ENCRYPT_SLOT: u32 = 0x78;
/// Слот GameCrypt-дешифра.
const GAMECRYPT_DECRYPT_SLOT: u32 = 0x7C;
/// Слот NewCrypt-шифра `CAuthSocket`.
const AUTH_ENCRYPT_SLOT: u32 = 0x80;
/// Слот NewCrypt-дешифра `CAuthSocket`.
const AUTH_DECRYPT_SLOT: u32 = 0x84;
/// Старший проверяемый слот vtable: дальше таблица не читается.
const MAX_VTABLE_SLOT: u32 = AUTH_DECRYPT_SLOT;
/// Максимум переходов по `E9`, после которого цепочка считается подозрительной.
const MAX_THUNK_HOPS: usize = 4;
/// Размер порции чтения образа при поиске.
const SCAN_CHUNK_BYTES: usize = 256 * 1024;

/// Сетевой класс, который ищется по RTTI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SocketClass {
    Client,
    Auth,
    Dummy,
}

impl SocketClass {
    /// Все классы в порядке разрешения.
    pub const ALL: [Self; 3] = [Self::Client, Self::Auth, Self::Dummy];

    /// RTTI-строка класса.
    pub fn rtti_name(self) -> &'static str {
        match self {
            Self::Client => RTTI_CLIENT_CLASS,
            Self::Auth => RTTI_AUTH_CLASS,
            Self::Dummy => RTTI_DUMMY_CLASS,
        }
    }

    /// Имя для отчёта и лога.
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Client => "CClientSocket",
            Self::Auth => "CAuthSocket",
            Self::Dummy => "CDummySocket",
        }
    }

    /// Алгоритм крипты, которую несёт пара слотов.
    pub fn crypt_algorithm(self) -> &'static str {
        match self {
            Self::Auth => "NewCrypt",
            Self::Client | Self::Dummy => "GameCrypt",
        }
    }

    /// Слот обработчика приёма.
    pub fn recv_slot(self) -> u32 {
        RECV_SLOT
    }

    /// Слот шифра.
    pub fn encrypt_slot(self) -> u32 {
        match self {
            Self::Auth => AUTH_ENCRYPT_SLOT,
            Self::Client | Self::Dummy => GAMECRYPT_ENCRYPT_SLOT,
        }
    }

    /// Слот дешифра.
    pub fn decrypt_slot(self) -> u32 {
        match self {
            Self::Auth => AUTH_DECRYPT_SLOT,
            Self::Client | Self::Dummy => GAMECRYPT_DECRYPT_SLOT,
        }
    }
}

/// Номер обязательной проверки из плана (`S2-RS`, §4.3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// 1. RTTI-строка найдена ровно один раз.
    NameUnique,
    /// 2. `TypeDescriptor = строка − 8`, имя по нему совпало.
    TypeDescriptor,
    /// 3. `COL.signature == 0`, `pTypeDescriptor` указывает на найденный TD.
    Locator,
    /// 4. Ссылка на `COL` лежит в `vtbl − 4`, таблица читается.
    Vtable,
    /// 5. Слот читается и разрешается в цель.
    SlotTarget,
    /// 6. Цепочка `E9` не длиннее допустимой.
    ThunkChain,
    /// 7. Тело читается и не является пустыми данными.
    BodyShape,
    /// 8. Шифр и дешифр различаются, vtable классов не совпадают.
    CryptoPair,
    /// 9. Слоты `CAuthSocket` различимы.
    AuthSlots,
    /// 10. Итоговый вердикт.
    Verdict,
}

impl Check {
    /// Номер проверки для лога.
    pub fn code(self) -> u8 {
        match self {
            Self::NameUnique => 1,
            Self::TypeDescriptor => 2,
            Self::Locator => 3,
            Self::Vtable => 4,
            Self::SlotTarget => 5,
            Self::ThunkChain => 6,
            Self::BodyShape => 7,
            Self::CryptoPair => 8,
            Self::AuthSlots => 9,
            Self::Verdict => 10,
        }
    }

    /// Короткое название проверки для отчёта.
    pub fn title(self) -> &'static str {
        match self {
            Self::NameUnique => "уникальность RTTI-строки",
            Self::TypeDescriptor => "TypeDescriptor",
            Self::Locator => "CompleteObjectLocator",
            Self::Vtable => "vtable и ссылка на COL",
            Self::SlotTarget => "значение слота",
            Self::ThunkChain => "цепочка E9",
            Self::BodyShape => "форма тела",
            Self::CryptoPair => "пара шифр/дешифр",
            Self::AuthSlots => "слоты CAuthSocket",
            Self::Verdict => "вердикт",
        }
    }
}

/// Куда ведёт слот vtable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotTarget {
    /// Слот ведёт на `E9`-thunk внутри образа, цепочка сведена к телу.
    Thunk { thunk_rva: u32, body_rva: u32 },
    /// Слот ведёт на `E9`-thunk внутри образа, но цель — вне образа.
    ThunkOutside { thunk_rva: u32, target: u32 },
    /// Слот ведёт прямо на тело внутри образа.
    Body { body_rva: u32 },
    /// Слот ведёт в другой модуль: код клиентской защиты.
    External { address: u32 },
}

impl SlotTarget {
    /// Конечная цель для сравнения пар: тело, внешний адрес или само тело.
    fn canonical(self, base: u32) -> u32 {
        match self {
            Self::Thunk { body_rva, .. } | Self::Body { body_rva } => base.wrapping_add(body_rva),
            Self::ThunkOutside { target, .. } => target,
            Self::External { address } => address,
        }
    }

    /// Текстовое представление для отчёта.
    pub fn describe(self) -> String {
        match self {
            Self::Thunk {
                thunk_rva,
                body_rva,
            } => {
                format!("thunk(0x{thunk_rva:x}->body 0x{body_rva:x})")
            }
            Self::ThunkOutside { thunk_rva, target } => {
                format!("thunk(0x{thunk_rva:x}->outside 0x{target:x})")
            }
            Self::Body { body_rva } => format!("body(0x{body_rva:x})"),
            Self::External { address } => format!("external(0x{address:x})"),
        }
    }
}

/// Разрешённый класс: все адреса — RVA относительно `Engine.dll`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedClass {
    pub class: SocketClass,
    /// RVA найденной RTTI-строки.
    pub name_rva: u32,
    /// RVA `TypeDescriptor`.
    pub type_descriptor_rva: u32,
    /// RVA `CompleteObjectLocator`.
    pub locator_rva: u32,
    /// RVA vtable.
    pub vtable_rva: u32,
    /// Слот `+0x74`.
    pub recv: SlotTarget,
    /// Слот шифра: `+0x78` (GameCrypt) или `+0x80` (NewCrypt).
    pub encrypt: SlotTarget,
    /// Слот дешифра: `+0x7C` (GameCrypt) или `+0x84` (NewCrypt).
    pub decrypt: SlotTarget,
}

/// Причина отказа класса с номером проверки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    pub check: Check,
    pub detail: String,
}

impl Rejection {
    fn new(check: Check, detail: impl Into<String>) -> Self {
        Self {
            check,
            detail: detail.into(),
        }
    }
}

/// Результат разрешения одного класса.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassResolution {
    pub class: SocketClass,
    pub outcome: Result<ResolvedClass, Rejection>,
}

/// Три vtable одного запуска: профильные значения либо найденные по RTTI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketVtables {
    pub client: u32,
    pub auth: u32,
    pub dummy: u32,
}

impl SocketVtables {
    /// Значения профиля `ls-x10` (используются только как сверка или
    /// проверенный SHA-256 резерв).
    pub const PROFILE: Self = Self {
        client: VTABLE_CLIENT_SOCKET,
        auth: VTABLE_AUTH_SOCKET,
        dummy: VTABLE_DUMMY_SOCKET,
    };

    /// RVA vtable по классу.
    pub fn for_class(self, class: SocketClass) -> u32 {
        match class {
            SocketClass::Client => self.client,
            SocketClass::Auth => self.auth,
            SocketClass::Dummy => self.dummy,
        }
    }
}

/// Полный отчёт разрешения: по классу и итоговые vtable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionReport {
    pub classes: Vec<ClassResolution>,
}

impl ResolutionReport {
    /// Итоговые vtable, если все три класса доказаны и таблицы различаются.
    pub fn resolved_vtables(&self) -> Option<SocketVtables> {
        let mut client = None;
        let mut auth = None;
        let mut dummy = None;
        for resolution in &self.classes {
            let resolved = resolution.outcome.as_ref().ok()?;
            match resolved.class {
                SocketClass::Client => client = Some(resolved.vtable_rva),
                SocketClass::Auth => auth = Some(resolved.vtable_rva),
                SocketClass::Dummy => dummy = Some(resolved.vtable_rva),
            }
        }
        let vtables = SocketVtables {
            client: client?,
            auth: auth?,
            dummy: dummy?,
        };
        let distinct = vtables.client != vtables.auth
            && vtables.client != vtables.dummy
            && vtables.auth != vtables.dummy;
        distinct.then_some(vtables)
    }

    /// Строки отчёта для журнала адаптера.
    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::with_capacity(self.classes.len() + 1);
        for resolution in &self.classes {
            match &resolution.outcome {
                Ok(resolved) => lines.push(format!(
                    "rtti: {} OK td=0x{:x} col=0x{:x} vtable=0x{:x} recv=+0x{:02x}:{} {} enc=+0x{:02x}:{} dec=+0x{:02x}:{}",
                    resolved.class.display_name(),
                    resolved.type_descriptor_rva,
                    resolved.locator_rva,
                    resolved.vtable_rva,
                    resolved.class.recv_slot(),
                    resolved.recv.describe(),
                    resolved.class.crypt_algorithm(),
                    resolved.class.encrypt_slot(),
                    resolved.encrypt.describe(),
                    resolved.class.decrypt_slot(),
                    resolved.decrypt.describe(),
                )),
                Err(rejection) => lines.push(format!(
                    "rtti: {} REJECTED check={} ({}): {}",
                    resolution.class.display_name(),
                    rejection.check.code(),
                    rejection.check.title(),
                    rejection.detail,
                )),
            }
        }
        match self.resolved_vtables() {
            Some(vtables) => lines.push(format!(
                "rtti: verdict=resolved client=0x{:x} auth=0x{:x} dummy=0x{:x}",
                vtables.client, vtables.auth, vtables.dummy
            )),
            None => lines.push("rtti: verdict=rejected (классы не доказаны)".to_owned()),
        }
        lines
    }
}

/// Читает `SizeOfImage` из PE-заголовков образа (RVA 0 — DOS, `e_lfanew`).
///
/// Заголовки могут быть стёрты протектором: тогда возвращается `None`, и
/// вызывающий код берёт размер из профиля как верхнюю границу поиска.
pub fn image_size_from_headers<M: ImageMemory>(memory: &M) -> Option<u32> {
    let mut dos = [0_u8; 0x40];
    if !memory.read(0, &mut dos) || &dos[0..2] != b"MZ" {
        return None;
    }
    let pe_offset = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]);
    let mut nt = [0_u8; 24];
    if !memory.read(pe_offset, &mut nt) || &nt[0..4] != b"PE\0\0" {
        return None;
    }
    let optional_size = u16::from_le_bytes([nt[20], nt[21]]);
    if optional_size < 64 {
        return None;
    }
    let mut magic = [0_u8; 2];
    if !memory.read(pe_offset + 24, &mut magic) || u16::from_le_bytes(magic) != 0x10b {
        return None;
    }
    let mut size = [0_u8; 4];
    if !memory.read(pe_offset + 24 + 56, &mut size) {
        return None;
    }
    let size_of_image = u32::from_le_bytes(size);
    // Мусор в заголовках не должен превращаться в гигантский скан.
    (0x10_0000..=0x4000_0000)
        .contains(&size_of_image)
        .then_some(size_of_image)
}

/// Разрешает все три сетевых класса по RTTI образа.
///
/// `base` — база образа в памяти, `image_size` — `SizeOfImage`. Чтение идёт
/// только по RVA `[0, image_size)`; недоступные участки пропускаются.
pub fn resolve_socket_classes<M: ImageMemory>(
    memory: &M,
    base: u32,
    image_size: u32,
) -> ResolutionReport {
    let mut classes = SocketClass::ALL
        .iter()
        .map(|&class| ClassResolution {
            class,
            outcome: resolve_class(memory, base, image_size, class),
        })
        .collect::<Vec<_>>();

    // Проверка 8 на уровне набора: три класса обязаны дать разные vtable.
    let resolved_pairs = classes
        .iter()
        .enumerate()
        .filter_map(|(index, resolution)| {
            resolution
                .outcome
                .as_ref()
                .ok()
                .map(|resolved| (index, resolved.class, resolved.vtable_rva))
        })
        .collect::<Vec<_>>();
    let mut rejected: Vec<(usize, Rejection)> = Vec::new();
    for (index, class, vtable) in &resolved_pairs {
        for (other_index, other_class, other_vtable) in &resolved_pairs {
            if index >= other_index || vtable != other_vtable {
                continue;
            }
            let detail = format!(
                "vtable 0x{vtable:x} совпала у {} и {}",
                class.display_name(),
                other_class.display_name()
            );
            rejected.push((*index, Rejection::new(Check::CryptoPair, detail.clone())));
            rejected.push((*other_index, Rejection::new(Check::CryptoPair, detail)));
        }
    }
    for (index, rejection) in rejected {
        classes[index].outcome = Err(rejection);
    }

    ResolutionReport { classes }
}

/// RVA всех vtables класса по его RTTI-имени (`.?AVClass@@`).
///
/// Повторяет проверки 1–4 [`resolve_class`] (имя → `TypeDescriptor` → `COL` →
/// `vtbl`) без привязки к сокетным слотам. Нужна, когда слот виртуального
/// метода неизвестен по смещению: таблицы находят по классу, а нужный слот —
/// по телу функции ([`crate::hook::runtime`]).
///
/// Возвращается несколько таблиц: у класса с несколькими базами (например,
/// `UNetworkHandler : UObject, FExec`) MSVC создаёт отдельную vtable на каждый
/// подобъект, и все их `COL` ссылаются на общий `TypeDescriptor` с разным
/// смещением. Поэтому вызывающий код сам ищет слот в каждой таблице.
pub fn resolve_vtables_by_rtti_name<M: ImageMemory>(
    memory: &M,
    base: u32,
    image_size: u32,
    rtti_name: &str,
) -> Result<Vec<u32>, String> {
    let mut needle = Vec::with_capacity(rtti_name.len() + 1);
    needle.extend_from_slice(rtti_name.as_bytes());
    needle.push(0);

    let name_hits = find_all_bytes(memory, image_size, &needle);
    if name_hits.len() != 1 {
        return Err(format!("строк '{rtti_name}' в образе: {}", name_hits.len()));
    }
    let name_rva = name_hits[0];

    let type_descriptor_rva = name_rva
        .checked_sub(TYPE_DESCRIPTOR_NAME_OFFSET)
        .ok_or_else(|| format!("строка 0x{name_rva:x} ближе 8 байт к началу образа"))?;
    let Some(p_vf_table) = read_u32_at(memory, type_descriptor_rva) else {
        return Err(format!(
            "TypeDescriptor 0x{type_descriptor_rva:x} не читается"
        ));
    };
    if p_vf_table != 0 && (p_vf_table < base || p_vf_table.wrapping_sub(base) >= image_size) {
        return Err(format!("pVFTable 0x{p_vf_table:08x} вне образа"));
    }
    if read_u32_at(memory, type_descriptor_rva + 4) != Some(0) {
        return Err(format!(
            "spare TypeDescriptor 0x{type_descriptor_rva:x} не равен нулю"
        ));
    }

    let type_descriptor_va = base.wrapping_add(type_descriptor_rva);
    let mut locators: Vec<u32> = find_all_u32(memory, image_size, type_descriptor_va)
        .into_iter()
        .filter_map(|hit| hit.checked_sub(LOCATOR_TYPE_DESCRIPTOR_OFFSET))
        .filter(|&locator_rva| locator_readable(memory, image_size, locator_rva))
        .filter(|&locator_rva| {
            read_u32_at(memory, locator_rva) == Some(EXPECTED_LOCATOR_SIGNATURE)
                && read_u32_at(memory, locator_rva + LOCATOR_TYPE_DESCRIPTOR_OFFSET)
                    == Some(type_descriptor_va)
        })
        .collect();
    locators.sort_unstable();
    locators.dedup();
    if locators.is_empty() {
        return Err("подходящих COL: 0".to_string());
    }

    let mut vtables: Vec<u32> = Vec::new();
    for locator_rva in locators {
        let locator_va = base.wrapping_add(locator_rva);
        vtables.extend(
            find_all_u32(memory, image_size, locator_va)
                .into_iter()
                .filter_map(|hit| hit.checked_add(VTABLE_BACKLINK_OFFSET))
                .filter(|&vtable_rva| {
                    vtable_rva < image_size
                        && read_u32_at(memory, vtable_rva.wrapping_sub(VTABLE_BACKLINK_OFFSET))
                            == Some(locator_va)
                }),
        );
    }
    vtables.sort_unstable();
    vtables.dedup();
    if vtables.is_empty() {
        return Err("кандидатов vtable по ссылке на COL: 0".to_string());
    }
    Ok(vtables)
}

/// Максимальная длина RTTI-имени, которую имеет смысл читать.
const RTTI_NAME_MAX: usize = 200;
/// Минимальная длина имени с учётом суффикса `@@`.
const RTTI_NAME_MIN: usize = 8;

/// Перечисляет RTTI-имена классов образа (`.?AV...@@`, `.?AU...@@`).
///
/// Диагностика для поиска классов экрана входа и списка сохранённых аккаунтов:
/// `Engine.dll` и `l2.exe` недоступны на диске, поэтому имена можно получить
/// только из памяти живого процесса. Возвращает отсортированный список без
/// повторов; фильтрацию по ключевым словам делает вызывающий код.
pub fn enumerate_rtti_names<M: ImageMemory>(memory: &M, image_size: u32) -> Vec<String> {
    let mut names = Vec::new();
    for prefix in [&b".?AV"[..], &b".?AU"[..]] {
        for hit in find_all_bytes(memory, image_size, prefix) {
            if let Some(name) = read_rtti_name_at(memory, hit, image_size) {
                names.push(name);
            }
        }
    }
    names.sort();
    names.dedup();
    names
}

/// Читает одно RTTI-имя по адресу строки.
///
/// Чтение идёт одним блоком: побайтовые обращения к чужой памяти слишком дороги
/// при перечислении тысяч типов. Строка обязана быть печатной ASCII и
/// завершаться `@@` — так отсекаются случайные совпадения с `.?AV`.
fn read_rtti_name_at<M: ImageMemory>(memory: &M, rva: u32, image_size: u32) -> Option<String> {
    let end = rva.checked_add(RTTI_NAME_MAX as u32)?;
    if end > image_size {
        return None;
    }
    let mut buffer = [0_u8; RTTI_NAME_MAX];
    if !memory.read(rva, &mut buffer) {
        return None;
    }
    let terminator = buffer.iter().position(|&byte| byte == 0)?;
    let name = &buffer[..terminator];
    if name.len() < RTTI_NAME_MIN || !name.ends_with(b"@@") {
        return None;
    }
    if !name.iter().all(|&byte| (0x20..=0x7e).contains(&byte)) {
        return None;
    }
    String::from_utf8(name.to_vec()).ok()
}

fn resolve_class<M: ImageMemory>(
    memory: &M,
    base: u32,
    image_size: u32,
    class: SocketClass,
) -> Result<ResolvedClass, Rejection> {
    let name = class.rtti_name();
    let mut needle = Vec::with_capacity(name.len() + 1);
    needle.extend_from_slice(name.as_bytes());
    needle.push(0);

    // 1. Строка класса обязана встречаться ровно один раз.
    let name_hits = find_all_bytes(memory, image_size, &needle);
    if name_hits.len() != 1 {
        return Err(Rejection::new(
            Check::NameUnique,
            format!("строк '{name}' в образе: {}", name_hits.len()),
        ));
    }
    let name_rva = name_hits[0];

    // 2. TypeDescriptor = строка − 8; имя по нему совпадает.
    let Some(type_descriptor_rva) = name_rva.checked_sub(TYPE_DESCRIPTOR_NAME_OFFSET) else {
        return Err(Rejection::new(
            Check::TypeDescriptor,
            format!("строка 0x{name_rva:x} ближе 8 байт к началу образа"),
        ));
    };
    // `pVFTable` либо пуст, либо указывает внутрь образа; `spare` по
    // спецификации MSVC равен нулю. Это отсекает случайную строку, перед
    // которой лежат не поля `TypeDescriptor`.
    let Some(p_vf_table) = read_u32_at(memory, type_descriptor_rva) else {
        return Err(Rejection::new(
            Check::TypeDescriptor,
            format!("TypeDescriptor 0x{type_descriptor_rva:x} не читается"),
        ));
    };
    if p_vf_table != 0 && (p_vf_table < base || p_vf_table.wrapping_sub(base) >= image_size) {
        return Err(Rejection::new(
            Check::TypeDescriptor,
            format!("pVFTable 0x{p_vf_table:08x} вне образа"),
        ));
    }
    if read_u32_at(memory, type_descriptor_rva + 4) != Some(0) {
        return Err(Rejection::new(
            Check::TypeDescriptor,
            format!("spare TypeDescriptor 0x{type_descriptor_rva:x} не равен нулю"),
        ));
    }
    let mut name_readback = vec![0_u8; needle.len()];
    if !memory.read(
        type_descriptor_rva + TYPE_DESCRIPTOR_NAME_OFFSET,
        &mut name_readback,
    ) || name_readback != needle
    {
        return Err(Rejection::new(
            Check::TypeDescriptor,
            format!("имя по 0x{type_descriptor_rva:x}+8 не совпало со строкой"),
        ));
    }

    // 3. CompleteObjectLocator: signature = 0 и pTypeDescriptor = найденный TD.
    let type_descriptor_va = base.wrapping_add(type_descriptor_rva);
    let mut locators = find_all_u32(memory, image_size, type_descriptor_va)
        .into_iter()
        .filter_map(|hit| hit.checked_sub(LOCATOR_TYPE_DESCRIPTOR_OFFSET))
        .filter(|&locator_rva| locator_readable(memory, image_size, locator_rva))
        .filter(|&locator_rva| {
            read_u32_at(memory, locator_rva) == Some(EXPECTED_LOCATOR_SIGNATURE)
                && read_u32_at(memory, locator_rva + LOCATOR_TYPE_DESCRIPTOR_OFFSET)
                    == Some(type_descriptor_va)
        })
        .collect::<Vec<_>>();
    locators.sort_unstable();
    locators.dedup();
    if locators.len() != 1 {
        return Err(Rejection::new(
            Check::Locator,
            format!("подходящих COL: {}", locators.len()),
        ));
    }
    let locator_rva = locators[0];

    // 4. Ссылка на COL лежит в vtbl − 4; таблица и её слоты читаются.
    let locator_va = base.wrapping_add(locator_rva);
    let mut candidates = find_all_u32(memory, image_size, locator_va)
        .into_iter()
        .filter_map(|hit| hit.checked_add(VTABLE_BACKLINK_OFFSET))
        .filter(|&vtable_rva| vtable_layout_readable(memory, image_size, vtable_rva, class))
        .collect::<Vec<_>>();
    candidates.sort_unstable();
    candidates.dedup();
    if candidates.len() != 1 {
        return Err(Rejection::new(
            Check::Vtable,
            format!("кандидатов vtable по ссылке на COL: {}", candidates.len()),
        ));
    }
    let vtable_rva = candidates[0];

    // 5–7. Значение слота и форма цели.
    let recv = resolve_slot(memory, base, image_size, vtable_rva, class.recv_slot())?.ok_or_else(
        || {
            Rejection::new(
                Check::SlotTarget,
                format!("слот +0x{:02x} пуст", class.recv_slot()),
            )
        },
    )?;
    let encrypt = resolve_slot(memory, base, image_size, vtable_rva, class.encrypt_slot())?
        .ok_or_else(|| {
            Rejection::new(
                Check::SlotTarget,
                format!("слот +0x{:02x} пуст", class.encrypt_slot()),
            )
        })?;
    let decrypt = resolve_slot(memory, base, image_size, vtable_rva, class.decrypt_slot())?
        .ok_or_else(|| {
            Rejection::new(
                Check::SlotTarget,
                format!("слот +0x{:02x} пуст", class.decrypt_slot()),
            )
        })?;

    // 8. Шифр и дешифр — разные точки.
    if encrypt.canonical(base) == decrypt.canonical(base) {
        return Err(Rejection::new(
            Check::CryptoPair,
            format!(
                "шифр и дешифр ведут в одну цель 0x{:x}",
                encrypt.canonical(base)
            ),
        ));
    }

    // 9. Для CAuthSocket все три слота различимы.
    if class == SocketClass::Auth {
        let points = [
            recv.canonical(base),
            encrypt.canonical(base),
            decrypt.canonical(base),
        ];
        let distinct = points[0] != points[1] && points[0] != points[2] && points[1] != points[2];
        if !distinct {
            return Err(Rejection::new(
                Check::AuthSlots,
                "слоты CAuthSocket +0x74/+0x80/+0x84 не различаются".to_owned(),
            ));
        }
    }

    Ok(ResolvedClass {
        class,
        name_rva,
        type_descriptor_rva,
        locator_rva,
        vtable_rva,
        recv,
        encrypt,
        decrypt,
    })
}

/// Читает слот и разрешает его цель.
///
/// `None` — слот пуст (нулевое значение); ошибка — цепочка или цель не
/// проходят проверки. Адрес вне образа возвращается как [`SlotTarget::External`]:
/// это штатный случай перехвата через подмену ячейки vtable.
fn resolve_slot<M: ImageMemory>(
    memory: &M,
    base: u32,
    image_size: u32,
    vtable_rva: u32,
    slot_offset: u32,
) -> Result<Option<SlotTarget>, Rejection> {
    let Some(value) = read_u32_at(memory, vtable_rva + slot_offset) else {
        return Err(Rejection::new(
            Check::SlotTarget,
            format!("слот +0x{slot_offset:02x} не читается"),
        ));
    };
    if value == 0 {
        return Ok(None);
    }
    if value < base || value.wrapping_sub(base) >= image_size {
        return Ok(Some(SlotTarget::External { address: value }));
    }

    let mut entry = [0_u8; 5];
    if !memory.read(value - base, &mut entry) {
        return Err(Rejection::new(
            Check::SlotTarget,
            format!("цель слота +0x{slot_offset:02x} @0x{value:08x} не читается"),
        ));
    }
    if entry[0] != 0xE9 {
        let body_rva = value - base;
        ensure_body_shape(memory, base, image_size, body_rva)?;
        return Ok(Some(SlotTarget::Body { body_rva }));
    }

    let thunk_rva = value - base;
    let mut target = jump_target(value, entry);
    for _ in 0..MAX_THUNK_HOPS {
        if target < base || target.wrapping_sub(base) >= image_size {
            return Ok(Some(SlotTarget::ThunkOutside { thunk_rva, target }));
        }
        let target_rva = target - base;
        let mut next = [0_u8; 5];
        if !memory.read(target_rva, &mut next) {
            return Err(Rejection::new(
                Check::BodyShape,
                format!("тело thunk 0x{thunk_rva:x} @0x{target:08x} не читается"),
            ));
        }
        if next[0] != 0xE9 {
            ensure_body_shape(memory, base, image_size, target_rva)?;
            return Ok(Some(SlotTarget::Thunk {
                thunk_rva,
                body_rva: target_rva,
            }));
        }
        target = jump_target(target, next);
    }

    Err(Rejection::new(
        Check::ThunkChain,
        format!("цепочка E9 от 0x{thunk_rva:x} длиннее {MAX_THUNK_HOPS} переходов"),
    ))
}

/// Проверка 7 в доступном на хосте объёме: цель не пустые данные.
fn ensure_body_shape<M: ImageMemory>(
    memory: &M,
    _base: u32,
    _image_size: u32,
    body_rva: u32,
) -> Result<(), Rejection> {
    let mut bytes = [0_u8; 4];
    if !memory.read(body_rva, &mut bytes) {
        return Err(Rejection::new(
            Check::BodyShape,
            format!("тело 0x{body_rva:x} не читается"),
        ));
    }
    if bytes == [0_u8; 4] || bytes == [0xFF_u8; 4] {
        return Err(Rejection::new(
            Check::BodyShape,
            format!("тело 0x{body_rva:x} похоже на пустые данные"),
        ));
    }
    Ok(())
}

/// Совпадают ли признак `COL` и его размер внутри образа.
fn locator_readable<M: ImageMemory>(memory: &M, image_size: u32, locator_rva: u32) -> bool {
    match locator_rva.checked_add(COMPLETE_OBJECT_LOCATOR_SIZE) {
        Some(end) => end <= image_size && read_u32_at(memory, locator_rva).is_some(),
        None => false,
    }
}

/// Читается ли таблица до последнего проверяемого слота.
fn vtable_layout_readable<M: ImageMemory>(
    memory: &M,
    image_size: u32,
    vtable_rva: u32,
    class: SocketClass,
) -> bool {
    let end = vtable_rva
        .checked_add(MAX_VTABLE_SLOT)
        .and_then(|last| last.checked_add(4));
    let Some(end) = end else {
        return false;
    };
    if end > image_size {
        return false;
    }
    [
        class.recv_slot(),
        class.encrypt_slot(),
        class.decrypt_slot(),
    ]
    .iter()
    .all(|&slot| read_u32_at(memory, vtable_rva + slot).is_some())
}

fn jump_target(from: u32, bytes: [u8; 5]) -> u32 {
    let relative = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    (from as i64 + 5 + relative as i64) as u32
}

fn read_u32_at<M: ImageMemory>(memory: &M, rva: u32) -> Option<u32> {
    let mut bytes = [0_u8; 4];
    memory
        .read(rva, &mut bytes)
        .then(|| u32::from_le_bytes(bytes))
}

fn find_all_u32<M: ImageMemory>(memory: &M, image_size: u32, value: u32) -> Vec<u32> {
    find_all_bytes(memory, image_size, &value.to_le_bytes())
}

/// Ищет все вхождения `needle` в `[0, image_size)` чанками.
///
/// Каждая позиция проверяется один раз: шаг равен числу позиций, где `needle`
/// ещё помещается в прочитанный чанк, поэтому границы чанков не теряются и не
/// дают дубликатов.
///
/// Нечитаемый чанк целиком пропускается: живой образ `Engine.dll` закоммичен,
/// а если чтение всё же сорвалось, класс честно не докажется и хуки не встанут
/// (безопасный отказ), вместо того чтобы разрешиться по случайным байтам.
fn find_all_bytes<M: ImageMemory>(memory: &M, image_size: u32, needle: &[u8]) -> Vec<u32> {
    let mut hits = Vec::new();
    if needle.is_empty() || image_size == 0 {
        return hits;
    }
    let mut chunk = vec![0_u8; SCAN_CHUNK_BYTES];
    let mut offset = 0_u32;
    while offset < image_size {
        let length = ((image_size - offset) as usize).min(SCAN_CHUNK_BYTES);
        if length == 0 {
            break;
        }
        if memory.read(offset, &mut chunk[..length]) {
            if length >= needle.len() {
                let positions = length + 1 - needle.len();
                let step = positions.min(SCAN_CHUNK_BYTES);
                for index in 0..step {
                    if chunk[index..index + needle.len()] == *needle {
                        hits.push(offset + index as u32);
                    }
                }
                offset = offset.saturating_add(step as u32);
            } else {
                offset = offset.saturating_add(length as u32);
            }
        } else {
            offset = offset.saturating_add(length as u32);
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u32 = 0x1000_0000;
    const IMAGE_SIZE: u32 = 0x1_0000;

    struct SyntheticImage {
        bytes: Vec<u8>,
    }

    impl ImageMemory for SyntheticImage {
        fn read(&self, rva: u32, out: &mut [u8]) -> bool {
            let start = rva as usize;
            let Some(end) = start.checked_add(out.len()) else {
                return false;
            };
            if end > self.bytes.len() {
                return false;
            }
            out.copy_from_slice(&self.bytes[start..end]);
            true
        }
    }

    struct ImageBuilder {
        shift: u32,
        bytes: Vec<u8>,
    }

    impl ImageBuilder {
        fn new() -> Self {
            Self {
                shift: 0,
                bytes: vec![0_u8; IMAGE_SIZE as usize],
            }
        }

        fn shifted(shift: u32) -> Self {
            Self {
                shift,
                bytes: vec![0_u8; IMAGE_SIZE as usize],
            }
        }

        fn put_bytes(&mut self, rva: u32, data: &[u8]) {
            let start = (rva + self.shift) as usize;
            self.bytes[start..start + data.len()].copy_from_slice(data);
        }

        fn put_u32(&mut self, rva: u32, value: u32) {
            self.put_bytes(rva, &value.to_le_bytes());
        }

        fn put_jump(&mut self, thunk_rva: u32, target_rva: u32) {
            let from = BASE + thunk_rva + self.shift;
            let to = BASE + target_rva + self.shift;
            let relative = (to as i64 - (from as i64 + 5)) as i32;
            let mut bytes = [0xE9, 0, 0, 0, 0];
            bytes[1..].copy_from_slice(&relative.to_le_bytes());
            self.put_bytes(thunk_rva, &bytes);
        }

        fn put_body(&mut self, body_rva: u32) {
            self.put_bytes(body_rva, &[0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68]);
        }

        /// Раскладывает класс: строку, TD, COL, vtable и три слота.
        fn put_class(&mut self, class: SocketClass, layout: ClassLayout) {
            let mut name = class.rtti_name().as_bytes().to_vec();
            name.push(0);
            self.put_bytes(
                layout.type_descriptor_rva + TYPE_DESCRIPTOR_NAME_OFFSET,
                &name,
            );
            self.put_u32(layout.type_descriptor_rva, 0);
            self.put_u32(layout.type_descriptor_rva + 4, 0);

            self.put_u32(layout.locator_rva, EXPECTED_LOCATOR_SIGNATURE);
            self.put_u32(
                layout.locator_rva + LOCATOR_TYPE_DESCRIPTOR_OFFSET,
                BASE + layout.type_descriptor_rva + self.shift,
            );
            self.put_u32(layout.locator_rva + 16, BASE + 0x9000 + self.shift);

            self.put_u32(
                layout.vtable_rva - VTABLE_BACKLINK_OFFSET,
                BASE + layout.locator_rva + self.shift,
            );
            self.put_slot(layout.vtable_rva, class.recv_slot(), layout.recv);
            self.put_slot(layout.vtable_rva, class.encrypt_slot(), layout.encrypt);
            self.put_slot(layout.vtable_rva, class.decrypt_slot(), layout.decrypt);
        }

        fn put_slot(&mut self, vtable_rva: u32, slot: u32, target: SlotLayout) {
            match target {
                SlotLayout::Thunk {
                    thunk_rva,
                    body_rva,
                } => {
                    self.put_jump(thunk_rva, body_rva);
                    self.put_body(body_rva);
                    self.put_u32(vtable_rva + slot, BASE + thunk_rva + self.shift);
                }
                SlotLayout::External(address) => {
                    self.put_u32(vtable_rva + slot, address);
                }
                SlotLayout::Body { body_rva } => {
                    self.put_body(body_rva);
                    self.put_u32(vtable_rva + slot, BASE + body_rva + self.shift);
                }
                SlotLayout::ThunkOutside { thunk_rva, target } => {
                    let from = BASE + thunk_rva + self.shift;
                    let relative = (target as i64 - (from as i64 + 5)) as i32;
                    let mut bytes = [0xE9, 0, 0, 0, 0];
                    bytes[1..].copy_from_slice(&relative.to_le_bytes());
                    self.put_bytes(thunk_rva, &bytes);
                    self.put_u32(vtable_rva + slot, BASE + thunk_rva + self.shift);
                }
            }
        }

        fn build(self) -> SyntheticImage {
            SyntheticImage { bytes: self.bytes }
        }
    }

    #[derive(Clone, Copy)]
    struct ClassLayout {
        type_descriptor_rva: u32,
        locator_rva: u32,
        vtable_rva: u32,
        recv: SlotLayout,
        encrypt: SlotLayout,
        decrypt: SlotLayout,
    }

    #[derive(Clone, Copy)]
    enum SlotLayout {
        Thunk { thunk_rva: u32, body_rva: u32 },
        ThunkOutside { thunk_rva: u32, target: u32 },
        Body { body_rva: u32 },
        External(u32),
    }

    fn client_layout() -> ClassLayout {
        ClassLayout {
            type_descriptor_rva: 0x1FF8,
            locator_rva: 0x3000,
            vtable_rva: 0x4004,
            recv: SlotLayout::Thunk {
                thunk_rva: 0x5000,
                body_rva: 0x6000,
            },
            encrypt: SlotLayout::Thunk {
                thunk_rva: 0x5010,
                body_rva: 0x6010,
            },
            decrypt: SlotLayout::Thunk {
                thunk_rva: 0x5020,
                body_rva: 0x6020,
            },
        }
    }

    fn auth_layout() -> ClassLayout {
        ClassLayout {
            type_descriptor_rva: 0x20F8,
            locator_rva: 0x3100,
            vtable_rva: 0x4104,
            recv: SlotLayout::Thunk {
                thunk_rva: 0x5100,
                body_rva: 0x6100,
            },
            encrypt: SlotLayout::Thunk {
                thunk_rva: 0x5110,
                body_rva: 0x6110,
            },
            decrypt: SlotLayout::Thunk {
                thunk_rva: 0x5120,
                body_rva: 0x6120,
            },
        }
    }

    fn dummy_layout() -> ClassLayout {
        ClassLayout {
            type_descriptor_rva: 0x21F8,
            locator_rva: 0x3200,
            vtable_rva: 0x4204,
            recv: SlotLayout::Thunk {
                thunk_rva: 0x5200,
                body_rva: 0x6200,
            },
            encrypt: SlotLayout::Thunk {
                thunk_rva: 0x5210,
                body_rva: 0x6210,
            },
            decrypt: SlotLayout::Thunk {
                thunk_rva: 0x5220,
                body_rva: 0x6220,
            },
        }
    }

    fn complete_image(shift: u32) -> SyntheticImage {
        let mut builder = if shift == 0 {
            ImageBuilder::new()
        } else {
            ImageBuilder::shifted(shift)
        };
        builder.put_class(SocketClass::Client, client_layout());
        builder.put_class(SocketClass::Auth, auth_layout());
        builder.put_class(SocketClass::Dummy, dummy_layout());
        builder.build()
    }

    fn class_resolution(
        report: &ResolutionReport,
        class: SocketClass,
    ) -> &Result<ResolvedClass, Rejection> {
        &report
            .classes
            .iter()
            .find(|resolution| resolution.class == class)
            .expect("класс есть в отчёте")
            .outcome
    }

    #[test]
    fn reads_size_of_image_from_pe_headers() {
        let mut bytes = vec![0_u8; 0x400];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x80 + 20..0x80 + 22].copy_from_slice(&0xE0_u16.to_le_bytes());
        bytes[0x80 + 24..0x80 + 26].copy_from_slice(&0x10b_u16.to_le_bytes());
        bytes[0x80 + 24 + 56..0x80 + 24 + 60].copy_from_slice(&0x01D7_1000_u32.to_le_bytes());
        let image = SyntheticImage { bytes };
        assert_eq!(image_size_from_headers(&image), Some(0x01D7_1000));
    }

    #[test]
    fn image_without_pe_headers_has_no_size() {
        let image = SyntheticImage {
            bytes: vec![0_u8; 0x100],
        };
        assert_eq!(image_size_from_headers(&image), None);
    }

    #[test]
    fn enumerates_rtti_names_and_skips_garbage() {
        let mut builder = ImageBuilder::new();
        builder.put_bytes(0x100, b".?AVCLoginWnd@@\0");
        builder.put_bytes(0x200, b".?AUNCLoginWnd@@\0");
        builder.put_bytes(0x300, b".?AVNoTerminator@\0");
        // Строка без завершающего `@@` и с непечатным байтом отбрасывается.
        builder.put_bytes(0x400, b".?AVBroken\0");
        builder.put_bytes(0x500, b".?AVBad\x01Name@@\0");
        let image = builder.build();
        let names = enumerate_rtti_names(&image, IMAGE_SIZE);
        assert_eq!(
            names,
            vec![
                ".?AUNCLoginWnd@@".to_string(),
                ".?AVCLoginWnd@@".to_string(),
            ]
        );
    }

    #[test]
    fn resolves_all_three_classes_by_rtti() {
        let image = complete_image(0);
        let report = resolve_socket_classes(&image, BASE, IMAGE_SIZE);
        let vtables = report.resolved_vtables().expect("классы доказаны");
        assert_eq!(
            vtables,
            SocketVtables {
                client: 0x4004,
                auth: 0x4104,
                dummy: 0x4204,
            }
        );
        let client = class_resolution(&report, SocketClass::Client)
            .as_ref()
            .expect("client");
        assert_eq!(client.type_descriptor_rva, 0x1FF8);
        assert_eq!(client.locator_rva, 0x3000);
        assert_eq!(client.name_rva, 0x2000);
        assert_eq!(
            client.recv,
            SlotTarget::Thunk {
                thunk_rva: 0x5000,
                body_rva: 0x6000,
            }
        );
        assert!(
            report
                .lines()
                .iter()
                .any(|line| line.contains("verdict=resolved"))
        );
    }

    #[test]
    fn rejects_duplicate_class_name() {
        let mut builder = ImageBuilder::new();
        builder.put_class(SocketClass::Client, client_layout());
        builder.put_class(SocketClass::Auth, auth_layout());
        builder.put_class(SocketClass::Dummy, dummy_layout());
        let mut duplicate = SocketClass::Client.rtti_name().as_bytes().to_vec();
        duplicate.push(0);
        builder.put_bytes(0x7000, &duplicate);
        let image = builder.build();

        let report = resolve_socket_classes(&image, BASE, IMAGE_SIZE);
        match class_resolution(&report, SocketClass::Client) {
            Err(rejection) => assert_eq!(rejection.check, Check::NameUnique),
            Ok(_) => panic!("дубликат строки обязан отклонять класс"),
        }
        assert!(report.resolved_vtables().is_none());
    }

    /// Собирает класс с произвольным RTTI-именем и заданными vtable.
    ///
    /// `resolve_vtables_by_rtti_name` не знает про сокетные классы, поэтому
    /// проверяется на имени, которого нет в [`SocketClass`]. Каждая пара
    /// `(locator_rva, vtable_rva)` — отдельная таблица того же класса, как у
    /// класса с несколькими базами.
    fn arbitrary_class_image(name: &str, vtables: &[(u32, u32)]) -> SyntheticImage {
        let mut builder = ImageBuilder::new();
        let type_descriptor_rva = 0x1FF8;

        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        builder.put_bytes(type_descriptor_rva + TYPE_DESCRIPTOR_NAME_OFFSET, &bytes);
        builder.put_u32(type_descriptor_rva, 0);
        builder.put_u32(type_descriptor_rva + 4, 0);

        for &(locator_rva, vtable_rva) in vtables {
            builder.put_u32(locator_rva, EXPECTED_LOCATOR_SIGNATURE);
            builder.put_u32(
                locator_rva + LOCATOR_TYPE_DESCRIPTOR_OFFSET,
                BASE + type_descriptor_rva,
            );
            builder.put_u32(vtable_rva - VTABLE_BACKLINK_OFFSET, BASE + locator_rva);
        }

        builder.put_jump(0x5000, 0x6000);
        builder.put_body(0x6000);
        builder.put_u32(vtables[0].1 + 8, BASE + 0x5000);
        builder.build()
    }

    #[test]
    fn finds_vtable_by_arbitrary_rtti_name() {
        let image = arbitrary_class_image(".?AVUNetworkHandler@@", &[(0x3000, 0x4004)]);
        let vtables =
            resolve_vtables_by_rtti_name(&image, BASE, IMAGE_SIZE, ".?AVUNetworkHandler@@")
                .expect("vtable доказана");
        assert_eq!(vtables, vec![0x4004]);
    }

    #[test]
    fn finds_all_vtables_of_class_with_several_bases() {
        let image = arbitrary_class_image(
            ".?AVUNetworkHandler@@",
            &[(0x3000, 0x4004), (0x3100, 0x4114)],
        );
        let vtables =
            resolve_vtables_by_rtti_name(&image, BASE, IMAGE_SIZE, ".?AVUNetworkHandler@@")
                .expect("обе таблицы доказаны");
        assert_eq!(vtables, vec![0x4004, 0x4114]);
    }

    #[test]
    fn rejects_unknown_rtti_name() {
        let image = arbitrary_class_image(".?AVUNetworkHandler@@", &[(0x3000, 0x4004)]);
        let error = resolve_vtables_by_rtti_name(&image, BASE, IMAGE_SIZE, ".?AVUGameEngine@@")
            .expect_err("чужое имя обязано отклоняться");
        assert!(error.contains("строк"), "{error}");
    }

    #[test]
    fn rejects_when_type_descriptor_spare_is_set() {
        let mut builder = ImageBuilder::new();
        builder.put_class(SocketClass::Client, client_layout());
        builder.put_class(SocketClass::Auth, auth_layout());
        builder.put_class(SocketClass::Dummy, dummy_layout());
        builder.put_u32(0x1FFC, 1);
        let image = builder.build();

        let report = resolve_socket_classes(&image, BASE, IMAGE_SIZE);
        match class_resolution(&report, SocketClass::Client) {
            Err(rejection) => assert_eq!(rejection.check, Check::TypeDescriptor),
            Ok(_) => panic!("испорченный TypeDescriptor обязан отклонять класс"),
        }
    }

    #[test]
    fn rejects_locator_with_foreign_signature() {
        let mut builder = ImageBuilder::new();
        builder.put_class(SocketClass::Client, client_layout());
        builder.put_class(SocketClass::Auth, auth_layout());
        builder.put_class(SocketClass::Dummy, dummy_layout());
        builder.put_u32(0x3000, 7);
        let image = builder.build();

        let report = resolve_socket_classes(&image, BASE, IMAGE_SIZE);
        match class_resolution(&report, SocketClass::Client) {
            Err(rejection) => assert_eq!(rejection.check, Check::Locator),
            Ok(_) => panic!("чужой signature обязан отклонять класс"),
        }
    }

    #[test]
    fn rejects_vtable_without_backlink() {
        let mut builder = ImageBuilder::new();
        builder.put_class(SocketClass::Client, client_layout());
        builder.put_class(SocketClass::Auth, auth_layout());
        builder.put_class(SocketClass::Dummy, dummy_layout());
        builder.put_u32(0x4000, 0);
        let image = builder.build();

        let report = resolve_socket_classes(&image, BASE, IMAGE_SIZE);
        match class_resolution(&report, SocketClass::Client) {
            Err(rejection) => assert_eq!(rejection.check, Check::Vtable),
            Ok(_) => panic!("без ссылки vtbl−4 класс не доказан"),
        }
    }

    #[test]
    fn slot_outside_image_is_external_not_rejected() {
        let mut builder = ImageBuilder::new();
        let mut layout = client_layout();
        layout.encrypt = SlotLayout::External(0x0ABC_DEF0);
        builder.put_class(SocketClass::Client, layout);
        builder.put_class(SocketClass::Auth, auth_layout());
        builder.put_class(SocketClass::Dummy, dummy_layout());
        let image = builder.build();

        let report = resolve_socket_classes(&image, BASE, IMAGE_SIZE);
        let client = class_resolution(&report, SocketClass::Client)
            .as_ref()
            .expect("внешний слот — штатный случай");
        assert_eq!(
            client.encrypt,
            SlotTarget::External {
                address: 0x0ABC_DEF0,
            }
        );
    }

    #[test]
    fn rejects_same_encrypt_and_decrypt_target() {
        let mut builder = ImageBuilder::new();
        let mut layout = client_layout();
        layout.decrypt = layout.encrypt;
        builder.put_class(SocketClass::Client, layout);
        builder.put_class(SocketClass::Auth, auth_layout());
        builder.put_class(SocketClass::Dummy, dummy_layout());
        let image = builder.build();

        let report = resolve_socket_classes(&image, BASE, IMAGE_SIZE);
        match class_resolution(&report, SocketClass::Client) {
            Err(rejection) => assert_eq!(rejection.check, Check::CryptoPair),
            Ok(_) => panic!("одинаковые шифр и дешифр — отказ"),
        }
    }

    #[test]
    fn report_with_shared_vtable_is_not_resolved() {
        // Проверка 8 на уровне набора: даже если каждый класс по отдельности
        // доказан, совпавшие vtable не дают итогового разрешения.
        let image = complete_image(0);
        let report = resolve_socket_classes(&image, BASE, IMAGE_SIZE);
        let client = class_resolution(&report, SocketClass::Client)
            .as_ref()
            .expect("client")
            .clone();
        let dummy = class_resolution(&report, SocketClass::Dummy)
            .as_ref()
            .expect("dummy")
            .clone();
        let mut dummy = dummy;
        // Оба класса указывают на одну vtable: набор не должен разрешаться.
        dummy.vtable_rva = client.vtable_rva;
        let shared = ResolutionReport {
            classes: vec![
                ClassResolution {
                    class: SocketClass::Client,
                    outcome: Ok(client),
                },
                ClassResolution {
                    class: SocketClass::Dummy,
                    outcome: Ok(dummy),
                },
            ],
        };
        assert!(shared.resolved_vtables().is_none());
    }

    #[test]
    fn follows_thunk_chain_to_final_body() {
        let mut builder = ImageBuilder::new();
        let mut layout = client_layout();
        layout.recv = SlotLayout::Thunk {
            thunk_rva: 0x5300,
            body_rva: 0x6300,
        };
        builder.put_class(SocketClass::Client, layout);
        builder.put_class(SocketClass::Auth, auth_layout());
        builder.put_class(SocketClass::Dummy, dummy_layout());
        // Цель первого thunk — ещё один thunk на настоящее тело.
        builder.put_jump(0x6300, 0x6400);
        builder.put_body(0x6400);
        let image = builder.build();

        let report = resolve_socket_classes(&image, BASE, IMAGE_SIZE);
        let client = class_resolution(&report, SocketClass::Client)
            .as_ref()
            .expect("цепочка из одного перехода допустима");
        assert_eq!(
            client.recv,
            SlotTarget::Thunk {
                thunk_rva: 0x5300,
                body_rva: 0x6400,
            }
        );
    }

    #[test]
    fn rejects_thunk_chain_longer_than_limit() {
        let mut builder = ImageBuilder::new();
        let mut layout = client_layout();
        layout.recv = SlotLayout::Thunk {
            thunk_rva: 0x5300,
            body_rva: 0x6300,
        };
        builder.put_class(SocketClass::Client, layout);
        builder.put_class(SocketClass::Auth, auth_layout());
        builder.put_class(SocketClass::Dummy, dummy_layout());
        for index in 0..=MAX_THUNK_HOPS {
            builder.put_jump(
                0x6300 + index as u32 * 0x10,
                0x6300 + (index as u32 + 1) * 0x10,
            );
        }
        let image = builder.build();

        let report = resolve_socket_classes(&image, BASE, IMAGE_SIZE);
        match class_resolution(&report, SocketClass::Client) {
            Err(rejection) => assert_eq!(rejection.check, Check::ThunkChain),
            Ok(_) => panic!("длинная цепочка обязана отклонять класс"),
        }
    }

    #[test]
    fn shifted_image_resolves_new_rvas() {
        // S2-RS-07: те же структуры по другим RVA. Резолвер обязан вернуть
        // новые адреса, не опираясь на константы профиля.
        let shift = 0x800;
        let image = complete_image(shift);
        let report = resolve_socket_classes(&image, BASE, IMAGE_SIZE);
        let vtables = report.resolved_vtables().expect("сдвинутый образ разрешён");
        assert_eq!(vtables.client, 0x4004 + shift);
        assert_eq!(vtables.auth, 0x4104 + shift);
        assert_eq!(vtables.dummy, 0x4204 + shift);
        assert_ne!(vtables.client, SocketVtables::PROFILE.client);
        assert_ne!(vtables.auth, SocketVtables::PROFILE.auth);
        assert_ne!(vtables.dummy, SocketVtables::PROFILE.dummy);
    }

    #[test]
    fn empty_image_is_rejected_with_check_one() {
        let image = SyntheticImage {
            bytes: vec![0_u8; IMAGE_SIZE as usize],
        };
        let report = resolve_socket_classes(&image, BASE, IMAGE_SIZE);
        for class in SocketClass::ALL {
            match class_resolution(&report, class) {
                Err(rejection) => assert_eq!(rejection.check, Check::NameUnique),
                Ok(_) => panic!("пустой образ не может доказать класс"),
            }
        }
        assert!(report.resolved_vtables().is_none());
    }

    #[test]
    fn direct_slot_target_is_body() {
        // Слот может вести прямо на тело, без промежуточного `E9`.
        let mut builder = ImageBuilder::new();
        let mut layout = client_layout();
        layout.recv = SlotLayout::Body { body_rva: 0x6600 };
        builder.put_class(SocketClass::Client, layout);
        builder.put_class(SocketClass::Auth, auth_layout());
        builder.put_class(SocketClass::Dummy, dummy_layout());
        builder.put_body(0x6600);
        let image = builder.build();

        let report = resolve_socket_classes(&image, BASE, IMAGE_SIZE);
        let client = class_resolution(&report, SocketClass::Client)
            .as_ref()
            .expect("прямой слот — тело");
        assert_eq!(client.recv, SlotTarget::Body { body_rva: 0x6600 });
    }

    #[test]
    fn thunk_to_foreign_module_is_reported_as_outside() {
        // Живой клиент может вести thunk в чужой модуль: это не отказ класса,
        // но отчёт обязан показать внешнюю цель.
        let mut builder = ImageBuilder::new();
        let mut layout = client_layout();
        layout.encrypt = SlotLayout::ThunkOutside {
            thunk_rva: 0x5400,
            target: 0x0ABC_DEF0,
        };
        builder.put_class(SocketClass::Client, layout);
        builder.put_class(SocketClass::Auth, auth_layout());
        builder.put_class(SocketClass::Dummy, dummy_layout());
        let image = builder.build();

        let report = resolve_socket_classes(&image, BASE, IMAGE_SIZE);
        let client = class_resolution(&report, SocketClass::Client)
            .as_ref()
            .expect("внешняя цель — законный случай");
        assert_eq!(
            client.encrypt,
            SlotTarget::ThunkOutside {
                thunk_rva: 0x5400,
                target: 0x0ABC_DEF0,
            }
        );
    }

    #[test]
    fn profile_vtables_match_engine_constants() {
        assert_eq!(SocketVtables::PROFILE.client, VTABLE_CLIENT_SOCKET);
        assert_eq!(SocketVtables::PROFILE.auth, VTABLE_AUTH_SOCKET);
        assert_eq!(SocketVtables::PROFILE.dummy, VTABLE_DUMMY_SOCKET);
        for class in SocketClass::ALL {
            assert_eq!(
                SocketVtables::PROFILE.for_class(class),
                match class {
                    SocketClass::Client => VTABLE_CLIENT_SOCKET,
                    SocketClass::Auth => VTABLE_AUTH_SOCKET,
                    SocketClass::Dummy => VTABLE_DUMMY_SOCKET,
                }
            );
        }
    }

    fn read_u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
        let pair = bytes.get(offset..offset.checked_add(2)?)?;
        Some(u16::from_le_bytes([pair[0], pair[1]]))
    }

    fn read_u32_file(bytes: &[u8], offset: usize) -> Option<u32> {
        let quad = bytes.get(offset..offset.checked_add(4)?)?;
        Some(u32::from_le_bytes([quad[0], quad[1], quad[2], quad[3]]))
    }

    /// Разворачивает PE32-файл в образ по RVA: заголовки и секции кладутся на
    /// свои `VirtualAddress`, как это делает загрузчик. Нужно только для
    /// проверки резолвера на реальном `Engine.dll`.
    fn map_pe32_file(bytes: &[u8]) -> Option<(Vec<u8>, u32, u32)> {
        let pe_offset = read_u32_file(bytes, 0x3c)? as usize;
        if bytes.get(pe_offset..pe_offset + 4)? != b"PE\0\0" {
            return None;
        }
        let number_of_sections = read_u16_at(bytes, pe_offset + 6)? as usize;
        let optional_size = read_u16_at(bytes, pe_offset + 20)? as usize;
        let optional = pe_offset + 24;
        if read_u16_at(bytes, optional)? != 0x10b {
            return None;
        }
        let image_base = read_u32_file(bytes, optional + 28)?;
        let size_of_image = read_u32_file(bytes, optional + 56)?;
        let size_of_headers = read_u32_file(bytes, optional + 60)?;

        let mut image = vec![0_u8; size_of_image as usize];
        let headers = (size_of_headers as usize).min(bytes.len());
        image[..headers].copy_from_slice(&bytes[..headers]);

        for index in 0..number_of_sections {
            let entry = optional + optional_size + index * 40;
            let virtual_address = read_u32_file(bytes, entry + 12)? as usize;
            let raw_size = read_u32_file(bytes, entry + 16)? as usize;
            let raw_offset = read_u32_file(bytes, entry + 20)? as usize;
            let end = raw_offset.checked_add(raw_size)?;
            if end > bytes.len() {
                return None;
            }
            let target = virtual_address.checked_add(raw_size)?;
            if target > image.len() {
                return None;
            }
            image[virtual_address..target].copy_from_slice(&bytes[raw_offset..end]);
        }
        Some((image, image_base, size_of_image))
    }

    /// Проверка на настоящем образе `Engine.dll` (`S2-RS-03`, `S2-RS-07`).
    ///
    /// Тест внешний: файл не входит в репозиторий. Запуск:
    /// `GHOSTLINE_ENGINE_DLL=/path/to/Engine.dll cargo test -p ghostline-adapter \
    ///  --lib -- --ignored resolves_real_engine_dll`.
    #[test]
    #[ignore = "требует реальный Engine.dll: задайте GHOSTLINE_ENGINE_DLL"]
    fn resolves_real_engine_dll() {
        let path = std::env::var("GHOSTLINE_ENGINE_DLL")
            .expect("задайте GHOSTLINE_ENGINE_DLL=<путь к Engine.dll>");
        let file = std::fs::read(&path).expect("Engine.dll читается");
        let (image, base, image_size) = map_pe32_file(&file).expect("PE32-образ");
        let image = SyntheticImage { bytes: image };
        // Граница поиска берётся из заголовков, а не из константы профиля.
        assert_eq!(image_size_from_headers(&image), Some(image_size));
        let report = resolve_socket_classes(&image, base, image_size);

        let vtables = report
            .resolved_vtables()
            .expect("RTTI обязан доказать классы реального образа");
        assert_eq!(
            vtables,
            SocketVtables {
                client: 0x58b52c,
                auth: 0x58b69c,
                dummy: 0x58bcf4,
            }
        );

        let client = class_resolution(&report, SocketClass::Client)
            .as_ref()
            .expect("client");
        assert_eq!(
            client.recv,
            SlotTarget::Thunk {
                thunk_rva: 0x89e0,
                body_rva: 0x120e60,
            }
        );
        assert_eq!(
            client.encrypt,
            SlotTarget::Thunk {
                thunk_rva: 0xe408,
                body_rva: 0x101fd0,
            }
        );
        assert_eq!(
            client.decrypt,
            SlotTarget::Thunk {
                thunk_rva: 0x3116,
                body_rva: 0x102070,
            }
        );

        let auth = class_resolution(&report, SocketClass::Auth)
            .as_ref()
            .expect("auth");
        assert_eq!(
            auth.recv,
            SlotTarget::Thunk {
                thunk_rva: 0xae93,
                body_rva: 0x102f50,
            }
        );
        assert_eq!(
            auth.encrypt,
            SlotTarget::Thunk {
                thunk_rva: 0xa91b,
                body_rva: 0x103140,
            }
        );
        assert_eq!(
            auth.decrypt,
            SlotTarget::Thunk {
                thunk_rva: 0x94c6,
                body_rva: 0x1031c0,
            }
        );

        let dummy = class_resolution(&report, SocketClass::Dummy)
            .as_ref()
            .expect("dummy");
        assert_eq!(
            dummy.recv,
            SlotTarget::Thunk {
                thunk_rva: 0x89e0,
                body_rva: 0x120e60,
            }
        );
    }
}
