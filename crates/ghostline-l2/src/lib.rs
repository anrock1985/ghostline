//! Кодек игрового протокола Lineage 2 Interlude для высокоуровневого слоя
//! `ghostline`.
//!
//! Крейт ничего не знает о транспорте и процессе клиента: он собирает
//! клиентские кадры (`client`) и разбирает серверные (`server`). Это позволяет
//! проверять протокол на синтетических кадрах без Windows и без запущенного
//! `l2.exe`.
//!
//! Модель мира намеренно «плоская»: события сообщают наблюдаемые факты
//! (`ActorAppeared`, `ActorMoved`, `Status`), а накопление состояния и правила
//! (кто мой персонаж, что считать целью) живут в `ghostline-agent`.

pub mod client;
pub mod interlude_events;
pub mod server;
pub mod wire;

pub use client::*;
pub use server::{CharTemplate, LoginEvent, ServerEvent, WorldEvent};
pub use wire::{DecodeError, Reader, body, frame, opcode, put_utf16};

/// Позиция персонажа или объекта в мире.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Position {
    pub x: i32,
    pub y: i32,
    pub z: i32,
}

impl Position {
    pub const fn new(x: i32, y: i32, z: i32) -> Self {
        Self { x, y, z }
    }
}

/// Категория объекта в мире.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ActorKind {
    Player = 1,
    Npc = 2,
    Item = 3,
}

impl ActorKind {
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Player),
            2 => Some(Self::Npc),
            3 => Some(Self::Item),
            _ => None,
        }
    }
}

/// Вид спутника (питомца или призванного существа) для объекта мира.
///
/// Значение `Unavailable` отличается от `None`: оно означает, что кадр не
/// содержал признак или его раскладка не подтверждена, поэтому объект нельзя
/// считать заведомо обычным NPC или игроком.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum SummonKind {
    /// Обычный объект: игрок, NPC или предмет на земле; не спутник.
    #[default]
    None = 0,
    /// Питомец.
    Pet = 1,
    /// Призванное существо (сервитор, саммон).
    Servitor = 2,
    /// Спутник, но питомец это или призванное существо — не определено.
    Unknown = 3,
    /// Признак не получен: кадр не содержит его или раскладка не подтверждена.
    Unavailable = 4,
}

impl SummonKind {
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::None),
            1 => Some(Self::Pet),
            2 => Some(Self::Servitor),
            3 => Some(Self::Unknown),
            4 => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// Наблюдаемое состояние объекта мира.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    pub object_id: u32,
    pub kind: ActorKind,
    pub name: String,
    pub title: String,
    pub level: u16,
    pub position: Position,
    pub heading: i32,
    pub hp: u32,
    pub max_hp: u32,
    pub mp: u32,
    pub max_mp: u32,
    /// Текущий запас CP; `None` — значение ещё не подтверждено сервером.
    pub cp: Option<u32>,
    /// Максимальный запас CP; `None` — значение ещё не подтверждено сервером.
    pub max_cp: Option<u32>,
    /// Активный идентификатор класса из хвоста `CharInfo`/`UserInfo`.
    ///
    /// `None` означает отсутствие подтверждённого значения; `Some(0)` —
    /// подтверждённый Human Fighter.
    pub class_id: Option<u32>,
    /// Номер появления записи объекта в текущем поколении мира.
    ///
    /// Назначается агентом при первом появлении объекта и меняется только
    /// после удаления и повторного появления того же `object_id` (или смены
    /// поколения). `0` — значение не заполнено (например, вне агента).
    pub incarnation: u32,
    /// Ревизия подтверждённой позиции объекта в текущем поколении мира.
    ///
    /// Растёт только при обновлении позиции или направления этого объекта
    /// серверным событием. `0` — значение не заполнено.
    pub position_revision: u32,
    /// Время агента в миллисекундах, когда позиция объекта была подтверждена.
    pub position_tick_ms: u64,
    pub pvp_flag: u8,
    pub karma: i32,
    pub dead: bool,
    pub running: bool,
    pub attackable: bool,
    /// Вид спутника по признаку сервера.
    ///
    /// Для не-`NpcInfo` объектов остаётся `SummonKind::None`; для `NpcInfo`
    /// без надёжно прочитанного признака декодер выставляет
    /// `SummonKind::Unavailable`.
    pub summon_kind: SummonKind,
}

impl Actor {
    pub fn new(object_id: u32, kind: ActorKind) -> Self {
        Self {
            object_id,
            kind,
            name: String::new(),
            title: String::new(),
            level: 0,
            position: Position::default(),
            heading: 0,
            hp: 0,
            max_hp: 0,
            mp: 0,
            max_mp: 0,
            cp: None,
            max_cp: None,
            class_id: None,
            incarnation: 0,
            position_revision: 0,
            position_tick_ms: 0,
            pvp_flag: 0,
            karma: 0,
            dead: false,
            running: false,
            attackable: false,
            summon_kind: SummonKind::None,
        }
    }
}

/// Предмет в инвентаре или на земле.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub object_id: u32,
    pub item_id: u32,
    pub count: u32,
    pub slot: u16,
    pub kind: u8,
    pub equipped: bool,
    pub enchant: u16,
    pub body_part: u32,
}

/// Запись изменения инвентаря.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum InventoryChange {
    Add = 1,
    Modify = 2,
    Remove = 3,
}

impl InventoryChange {
    pub fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::Add),
            2 => Some(Self::Modify),
            3 => Some(Self::Remove),
            _ => None,
        }
    }
}

/// Известная дверь или ворота мира.
///
/// `object_id` — объект в текущей сессии, `door_id` — идентификатор
/// геометрии из статического справочника. Состояние `None` означает, что
/// сервер ещё не сообщил его для этого объекта; открытие по умолчанию не
/// подставляется.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Door {
    pub object_id: u32,
    pub door_id: u32,
    pub open: Option<bool>,
}

/// Участник игровой группы из пакетов `PartySmallWindow*`.
///
/// Значения CP/HP/MP и класс приходят в кадре группы; синтезированная
/// агентом запись собственного персонажа заполняет только известные из
/// `UserInfo` поля, а остальные оставляет нулевыми.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PartyMember {
    pub object_id: u32,
    pub name: String,
    /// `None` — значение неизвестно (возможно только у синтезированной
    /// собственной записи, пока оно не пришло в кадре или `StatusUpdate`).
    pub cp: Option<u32>,
    /// `None` — значение неизвестно.
    pub max_cp: Option<u32>,
    pub hp: u32,
    pub max_hp: u32,
    pub mp: u32,
    pub max_mp: u32,
    pub level: u32,
    /// `None` — активный класс ещё не подтверждён; `Some(0)` — подтверждённый
    /// Human Fighter.
    pub class_id: Option<u32>,
}

/// Изменение одной ячейки инвентаря.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryEntry {
    pub change: InventoryChange,
    pub item: Item,
}

/// Персонаж в списке выбора.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CharacterSummary {
    pub slot: u32,
    pub name: String,
    pub object_id: u32,
    pub login_name: String,
}

/// Сервер в списке авторизации.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerInfo {
    pub id: u32,
    pub ip: u32,
    pub port: u32,
    /// Загрузка сервера в процентах, как её прислал сервер (0, если неизвестно).
    pub load: u16,
}

/// Попадание из серверного `Attack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttackHit {
    pub target_id: u32,
    pub damage: u32,
    pub flags: u8,
}
