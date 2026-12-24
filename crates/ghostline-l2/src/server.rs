//! Разбор серверных кадров Interlude в события мира и входа.
//!
//! Декодер намеренно не ведёт состояние: он лишь превращает кадр в факт
//! (`кто появился`, `куда пошёл`, `что сказали`). Накопление и правила — в
//! `ghostline-agent`.

use crate::interlude_events::{self, InterludeEvent};
use crate::wire::{DecodeError, Reader, body};
use crate::{
    Actor, ActorKind, AttackHit, CharacterSummary, InventoryChange, InventoryEntry, Item,
    PartyMember, Position, ServerInfo, SummonKind,
};

/// Событие авторизационного соединения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginEvent {
    KeyInit {
        key: u64,
    },
    LoginOk {
        id1: u32,
        id2: u32,
    },
    ServerList {
        servers: Vec<ServerInfo>,
    },
    PlayOk {
        id1: u32,
        id2: u32,
    },
    CharacterSelection {
        characters: Vec<CharacterSummary>,
    },
    CharacterSelected {
        name: String,
        object_id: u32,
    },
    /// Сервер прислал базовые характеристики классов (`0x17`, `CharTemplates`).
    CharTemplates {
        templates: Vec<CharTemplate>,
    },
    /// Персонаж успешно создан (`0x19`, `CharCreateSuccess`).
    CharCreateOk,
    /// Сервер отклонил создание персонажа (`0x1A`, `CharCreateFail`).
    CharCreateFail {
        reason: u32,
    },
    LoginFailed {
        reason: u32,
    },
    Unknown {
        opcode: u8,
        frame: Vec<u8>,
    },
}

/// Базовые характеристики одного класса из `CharTemplates` (`0x17`).
///
/// Раскладка сверена с живым кадром целевой сборки (сборка релиза `0.1.228`):
/// сервер присылает таблицу после запроса `NewCharacter` (`0x0E`), а клиент
/// подставляет эти характеристики в кадр `CharCreate` (`0x0B`). Сам сервер, по
/// спецификации Interlude, значения из `CharCreate` не использует.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CharTemplate {
    pub race: u32,
    pub class_id: u32,
    pub str: u32,
    pub dex: u32,
    pub con: u32,
    pub int: u32,
    pub wit: u32,
    pub men: u32,
}

/// Событие игрового соединения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorldEvent {
    Interlude(InterludeEvent),
    /// Сервер подтвердил выбор персонажа (`0x15`, игровое соединение).
    CharacterSelected {
        name: String,
        object_id: u32,
    },
    CharacterInfo {
        actor: Actor,
    },
    UserInfo {
        actor: Actor,
    },
    NpcInfo {
        actor: Actor,
    },
    ItemAppeared {
        actor: Actor,
        item_id: u32,
        count: u32,
    },
    NpcDialog {
        dialog_id: u32,
        html: String,
        actions: Vec<String>,
    },
    QuestList {
        quests: Vec<(u32, u32)>,
    },
    Moved {
        object_id: u32,
        destination: Position,
    },
    MovedToPawn {
        object_id: u32,
        target_id: u32,
        distance: i32,
        origin: Position,
    },
    Stopped {
        object_id: u32,
        position: Position,
        heading: i32,
    },
    PositionValidated {
        object_id: u32,
        position: Position,
        heading: i32,
    },
    Teleported {
        object_id: u32,
        position: Position,
    },
    Removed {
        object_id: u32,
    },
    /// Сервер сообщил объект двери и её идентификатор геометрии (`0x4C`).
    ///
    /// Состояние в этом кадре не передаётся; до `DoorStatus` оно неизвестно.
    DoorInfo {
        object_id: u32,
        door_id: u32,
    },
    /// Изменилось состояние двери (`0x4D`).
    ///
    /// Целевой профиль LS [x10] передаёт `0` для открытой двери и `1` для
    /// закрытой.
    DoorStatus {
        object_id: u32,
        door_id: u32,
        open: bool,
    },
    /// Полный снимок игровой группы (`0x4E`, `PartySmallWindowAll`).
    ///
    /// `leader_id` и `distribution` взяты из заголовка кадра. Сервер может
    /// не включать собственного персонажа в `members`; агент дополняет его
    /// по своей модели.
    PartyAll {
        leader_id: u32,
        distribution: u32,
        members: Vec<PartyMember>,
    },
    /// Участник добавлен или полностью обновлён (`0x4F`,
    /// `PartySmallWindowAdd`).
    ///
    /// `leader_hint` заполняется только для подтверждённой раскладки
    /// заголовка Interlude LS [x10]: два слова, второе равно `0`, первое
    /// ненулевое и следует за действующим лидером. Для остальных раскладок
    /// и значения распределения, отличного от `0`, поле равно `None`: тогда
    /// лидера даёт только полный `0x4E`.
    PartyAdd {
        member: PartyMember,
        leader_hint: Option<u32>,
    },
    /// Сервер сообщил об удалении участника (`0x51`,
    /// `PartySmallWindowDelete`).
    PartyDeleted {
        object_id: u32,
        name: String,
    },
    /// Группа распущена или очищена (`0x50`,
    /// `PartySmallWindowDeleteAll`).
    PartyCleared,
    /// Частичное обновление характеристик участника (`0x52`,
    /// `PartySmallWindowUpdate`).
    PartyMemberUpdate {
        member: PartyMember,
    },
    /// Входящее предложение вступить в группу (`0x39`, `AskJoinParty`).
    ///
    /// Кадр не содержит ID приглашения или отправителя; `name` — имя
    /// приглашающего из кадра, `item_distribution` — значение поля без
    /// объявленного смысла. Агент превращает событие в `PartyInvite` с
    /// локальным `offer_id`.
    AskJoinParty {
        name: String,
        item_distribution: u32,
    },
    /// Ответ сервера на приглашение/ответ (`0x3A`, `JoinParty`).
    ///
    /// Значение `response` передаётся как есть: на подтверждённом успешном
    /// пути оно равно `1`, иные значения не трактуются как отказ без
    /// отдельного наблюдения.
    JoinParty {
        response: u32,
    },
    Status {
        object_id: u32,
        attributes: Vec<(u32, u32)>,
    },
    Attack {
        attacker_id: u32,
        target_id: u32,
        damage: u32,
        flags: u8,
        position: Position,
        hits: Vec<AttackHit>,
    },
    Die {
        object_id: u32,
    },
    Revive {
        object_id: u32,
    },
    WaitTypeChanged {
        object_id: u32,
        wait_type: u32,
        position: Position,
    },
    MoveTypeChanged {
        object_id: u32,
        running: bool,
    },
    OwnTargetSelected {
        target_id: u32,
        color: i16,
    },
    ActionFailed,
    TargetSelected {
        object_id: u32,
        target_id: u32,
        position: Position,
    },
    TargetUnselected {
        object_id: u32,
        position: Position,
    },
    SkillUse {
        object_id: u32,
        target_id: u32,
        skill_id: u32,
        skill_level: u32,
        hit_time: u32,
        reuse_delay: u32,
        position: Position,
    },
    SkillLaunched {
        object_id: u32,
        skill_id: u32,
        skill_level: u32,
        failed: bool,
        target_id: u32,
    },
    SkillLaunchedTargets {
        object_id: u32,
        skill_id: u32,
        skill_level: u32,
        target_ids: Vec<u32>,
    },
    SkillCanceled {
        object_id: u32,
    },
    Chat {
        object_id: u32,
        chat_type: i32,
        name: String,
        text: String,
    },
    SystemMessage {
        message_id: u32,
        params: Vec<String>,
    },
    InventoryUpdate {
        entries: Vec<InventoryEntry>,
    },
    ItemList {
        items: Vec<Item>,
    },
    Logout,
    Unknown {
        opcode: u8,
        frame: Vec<u8>,
    },
}

/// Разобранный серверный кадр.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEvent {
    Login(LoginEvent),
    World(WorldEvent),
}

/// Разбирает серверный кадр игрового соединения.
///
/// Список персонажей (`0x13`) сервер присылает уже по игровому соединению,
/// поэтому для этой сессии он относится к шагам входа, а не к модели мира.
pub fn decode_game(frame: &[u8]) -> Result<ServerEvent, DecodeError> {
    // Список персонажей (`0x13`) и ответы создания (`0x17`/`0x19`/`0x1A`)
    // сервер присылает уже по игровому соединению, поэтому это шаги входа.
    if matches!(crate::opcode(frame).ok(), Some(0x13 | 0x17 | 0x19 | 0x1A)) {
        return decode_login(frame).map(ServerEvent::Login);
    }
    decode_world(frame).map(ServerEvent::World)
}

/// Разбирает серверный кадр login-соединения.
pub fn decode_login(frame: &[u8]) -> Result<LoginEvent, DecodeError> {
    let body = body(frame)?;
    let mut reader = Reader::new(body);
    let opcode = reader.u8()?;
    match opcode {
        0x00 => {
            reader.skip(1)?;
            let key = reader.u64()?;
            Ok(LoginEvent::KeyInit { key })
        }
        0x03 => Ok(LoginEvent::LoginOk {
            id1: reader.u32()?,
            id2: reader.u32()?,
        }),
        0x07 => Ok(LoginEvent::PlayOk {
            id1: reader.u32()?,
            id2: reader.u32()?,
        }),
        0x04 => {
            let count = usize::from(reader.u8()?);
            reader.skip(1)?;
            let mut servers = Vec::with_capacity(count);
            for _ in 0..count {
                let id = u32::from(reader.u8()?);
                let ip = reader.u32()?;
                let port = reader.u32()?;
                let tail = reader.take(12)?;
                // Загрузка сервера — первое служебное поле записи; ноль
                // означает «не сообщена».
                let load = u16::from(tail[0]) | (u16::from(tail[1]) << 8);
                servers.push(ServerInfo { id, ip, port, load });
            }
            Ok(LoginEvent::ServerList { servers })
        }
        0x13 => {
            let count = usize::try_from(reader.u32()?)
                .map_err(|_| DecodeError::new("список персонажей: слишком много записей"))?;
            if count > 65 {
                return Err(DecodeError::new(format!(
                    "список персонажей: неправдоподобное число слотов {count}"
                )));
            }
            let mut characters = Vec::with_capacity(count);
            for slot in 0..count {
                let name = reader.utf16()?;
                let object_id = reader.u32()?;
                let login_name = reader.utf16()?;
                // Фиксированный блок слота между серверами одинаков: внешность,
                // характеристики и служебные поля. Для выбора персонажа он не
                // нужен, но занимает ровно 293 байта.
                reader.skip(293)?;
                characters.push(CharacterSummary {
                    slot: slot as u32,
                    name,
                    object_id,
                    login_name,
                });
            }
            Ok(LoginEvent::CharacterSelection { characters })
        }
        0x15 => {
            let name = reader.utf16()?;
            let object_id = reader.u32()?;
            Ok(LoginEvent::CharacterSelected { name, object_id })
        }
        0x17 => {
            let count = usize::try_from(reader.u32()?)
                .map_err(|_| DecodeError::new("CharTemplates: слишком много записей"))?;
            if count > 64 {
                return Err(DecodeError::new(format!(
                    "CharTemplates: неправдоподобное число шаблонов {count}"
                )));
            }
            let mut templates = Vec::with_capacity(count);
            for _ in 0..count {
                let race = reader.u32()?;
                let class_id = reader.u32()?;
                // Каждая характеристика — тройка `u32`: служебное значение,
                // базовая величина, служебное значение.
                reader.skip(4)?;
                let str = reader.u32()?;
                reader.skip(8)?;
                let dex = reader.u32()?;
                reader.skip(8)?;
                let con = reader.u32()?;
                reader.skip(8)?;
                let int = reader.u32()?;
                reader.skip(8)?;
                let wit = reader.u32()?;
                reader.skip(8)?;
                let men = reader.u32()?;
                reader.skip(4)?;
                templates.push(CharTemplate {
                    race,
                    class_id,
                    str,
                    dex,
                    con,
                    int,
                    wit,
                    men,
                });
            }
            Ok(LoginEvent::CharTemplates { templates })
        }
        0x19 => Ok(LoginEvent::CharCreateOk),
        0x1A => Ok(LoginEvent::CharCreateFail {
            reason: reader.u32()?,
        }),
        0x01 | 0x06 | 0x14 => Ok(LoginEvent::LoginFailed {
            reason: reader.u32()?,
        }),
        other => Ok(LoginEvent::Unknown {
            opcode: other,
            frame: frame.to_vec(),
        }),
    }
}

/// Читает `isSummoned` из `NpcInfo` только при подтверждённой раскладке.
///
/// В живых кадрах LS [x10] после 18 `u32` идут 4 `f64`, затем 3 `u32` и
/// пять байт флагов: `nameabove`, `running`, `inCombat`, `alikeDead`,
/// `isSummoned`. Раскладка L2J с 5 `f64` сдвигает хвост на 8 байт, поэтому
/// перед чтением проверяем `nameabove == 1`. При нехватке байт или
/// несовпадении признак остаётся `Unavailable`: угадывать сдвиг нельзя.
fn npc_info_summon_kind(reader: &mut Reader) -> SummonKind {
    // От конца `heading` до `nameabove` — 88 байт, затем 5 байт флагов.
    if reader.remaining() < 88 + 5 || reader.skip(88).is_err() {
        return SummonKind::Unavailable;
    }
    let Ok(flags) = reader.take(5) else {
        return SummonKind::Unavailable;
    };
    if flags[0] != 1 {
        return SummonKind::Unavailable;
    }
    if flags[4] == 0 {
        SummonKind::None
    } else {
        SummonKind::Unknown
    }
}

/// Разбирает серверный кадр игрового соединения.
pub fn decode_world(frame: &[u8]) -> Result<WorldEvent, DecodeError> {
    let body = body(frame)?;
    let mut reader = Reader::new(body);
    let opcode = reader.u8()?;
    match opcode {
        0x03 => {
            let position = read_position(&mut reader)?;
            let heading = reader.i32()?;
            let object_id = reader.u32()?;
            let name = reader.utf16()?;
            let mut actor = Actor::new(object_id, ActorKind::Player);
            actor.position = position;
            actor.heading = heading;
            actor.name = name;
            if let Ok((class_id, max_cp, cp)) = read_char_info_tail(&mut reader) {
                actor.class_id = Some(class_id);
                actor.max_cp = Some(max_cp);
                actor.cp = Some(cp);
            }
            Ok(WorldEvent::CharacterInfo { actor })
        }
        0x04 => {
            let position = read_position(&mut reader)?;
            let heading = reader.i32()?;
            let object_id = reader.u32()?;
            let name = reader.utf16()?;
            reader.skip(4)?; // race
            reader.skip(4)?; // sex
            // Начальный класс не используем: при подклассе он может
            // отличаться от активного (см. `read_char_info_tail`).
            reader.skip(4)?; // class
            let level = reader.u32()?;
            reader.skip(8)?; // exp
            for _ in 0..6 {
                reader.skip(4)?; // STR..MEN
            }
            let max_hp = reader.u32()?;
            let hp = reader.u32()?;
            let max_mp = reader.u32()?;
            let mp = reader.u32()?;
            let mut actor = Actor::new(object_id, ActorKind::Player);
            actor.position = position;
            actor.heading = heading;
            actor.name = name;
            actor.level = u16::try_from(level).unwrap_or(u16::MAX);
            actor.max_hp = max_hp;
            actor.hp = hp;
            actor.max_mp = max_mp;
            actor.mp = mp;
            if let Ok((class_id, max_cp, cp)) = read_user_info_tail(&mut reader) {
                actor.class_id = Some(class_id);
                actor.max_cp = Some(max_cp);
                actor.cp = Some(cp);
            }
            Ok(WorldEvent::UserInfo { actor })
        }
        0x16 => {
            let object_id = reader.u32()?;
            reader.skip(4)?; // npc type
            let attackable = reader.u32()? != 0;
            let position = read_position(&mut reader)?;
            let heading = reader.i32()?;
            let mut actor = Actor::new(object_id, ActorKind::Npc);
            actor.position = position;
            actor.heading = heading;
            actor.attackable = attackable;
            actor.summon_kind = npc_info_summon_kind(&mut reader);
            Ok(WorldEvent::NpcInfo { actor })
        }
        0x0B => {
            let object_id = reader.u32()?;
            let item_id = reader.u32()?;
            let position = read_position(&mut reader)?;
            reader.skip(4)?; // stackable
            let count = reader.u32()?;
            let mut actor = Actor::new(object_id, ActorKind::Item);
            actor.position = position;
            Ok(WorldEvent::ItemAppeared {
                actor,
                item_id,
                count,
            })
        }
        0x0C => {
            reader.skip(4)?; // player id
            let object_id = reader.u32()?;
            let item_id = reader.u32()?;
            let position = read_position(&mut reader)?;
            reader.skip(4)?; // stackable
            let count = reader.u32()?;
            let mut actor = Actor::new(object_id, ActorKind::Item);
            actor.position = position;
            Ok(WorldEvent::ItemAppeared {
                actor,
                item_id,
                count,
            })
        }
        0x15 => Ok(WorldEvent::CharacterSelected {
            name: reader.utf16()?,
            object_id: reader.u32()?,
        }),
        0x01 => {
            let object_id = reader.u32()?;
            let destination = read_position(&mut reader)?;
            let _origin = read_position(&mut reader)?;
            Ok(WorldEvent::Moved {
                object_id,
                destination,
            })
        }
        0x47 => {
            let object_id = reader.u32()?;
            let position = read_position(&mut reader)?;
            let heading = reader.i32()?;
            Ok(WorldEvent::Stopped {
                object_id,
                position,
                heading,
            })
        }
        0x60 => Ok(WorldEvent::MovedToPawn {
            object_id: reader.u32()?,
            target_id: reader.u32()?,
            distance: reader.i32()?,
            origin: read_position(&mut reader)?,
        }),
        0x61 => Ok(WorldEvent::PositionValidated {
            object_id: reader.u32()?,
            position: read_position(&mut reader)?,
            heading: reader.i32()?,
        }),
        0x28 => {
            let object_id = reader.u32()?;
            let position = read_position(&mut reader)?;
            Ok(WorldEvent::Teleported {
                object_id,
                position,
            })
        }
        0x12 => Ok(WorldEvent::Removed {
            object_id: reader.u32()?,
        }),
        0x0E => {
            let object_id = reader.u32()?;
            let count = reader.u32()?;
            if count > 1024 {
                return Err(DecodeError::new(format!(
                    "StatusUpdate: неправдоподобное число атрибутов {count}"
                )));
            }
            let mut attributes = Vec::with_capacity(count as usize);
            for _ in 0..count {
                attributes.push((reader.u32()?, reader.u32()?));
            }
            Ok(WorldEvent::Status {
                object_id,
                attributes,
            })
        }
        0x0F => {
            let dialog_id = reader.u32()?;
            let html = reader.utf16()?;
            reader.skip(4)?;
            let actions = npc_dialog_actions(&html);
            Ok(WorldEvent::NpcDialog {
                dialog_id,
                html,
                actions,
            })
        }
        0x05 => {
            let attacker_id = reader.u32()?;
            let target_id = reader.u32()?;
            let damage = reader.u32()?;
            let flags = reader.u8()?;
            let position = read_position(&mut reader)?;
            let hit_count = usize::from(reader.u16()?);
            if hit_count > 256 {
                return Err(DecodeError::new(format!(
                    "Attack: неправдоподобное число попаданий {hit_count}"
                )));
            }
            let mut hits = Vec::with_capacity(hit_count);
            for _ in 0..hit_count {
                hits.push(AttackHit {
                    target_id: reader.u32()?,
                    damage: reader.u32()?,
                    flags: reader.u8()?,
                });
            }
            Ok(WorldEvent::Attack {
                attacker_id,
                target_id,
                damage,
                flags,
                position,
                hits,
            })
        }
        0x06 => Ok(WorldEvent::Die {
            object_id: reader.u32()?,
        }),
        0x07 => Ok(WorldEvent::Revive {
            object_id: reader.u32()?,
        }),
        0x25 => Ok(WorldEvent::ActionFailed),
        0x2E => {
            let object_id = reader.u32()?;
            let running = reader.u32()? != 0;
            reader.skip(4)?; // Сопутствующее поле режима, не используемое моделью.
            Ok(WorldEvent::MoveTypeChanged { object_id, running })
        }
        0x2F => {
            let object_id = reader.u32()?;
            let wait_type = reader.u32()?;
            let position = read_position(&mut reader)?;
            Ok(WorldEvent::WaitTypeChanged {
                object_id,
                wait_type,
                position,
            })
        }
        0x29 => {
            let object_id = reader.u32()?;
            let target_id = reader.u32()?;
            let position = read_position(&mut reader)?;
            Ok(WorldEvent::TargetSelected {
                object_id,
                target_id,
                position,
            })
        }
        0x2A => {
            let object_id = reader.u32()?;
            let position = read_position(&mut reader)?;
            Ok(WorldEvent::TargetUnselected {
                object_id,
                position,
            })
        }
        0xA6 => Ok(WorldEvent::OwnTargetSelected {
            target_id: reader.u32()?,
            color: reader.u16()? as i16,
        }),
        0x48 => {
            let object_id = reader.u32()?;
            let target_id = reader.u32()?;
            let skill_id = reader.u32()?;
            let skill_level = reader.u32()?;
            let hit_time = reader.u32()?;
            let reuse_delay = reader.u32()?;
            let position = read_position(&mut reader)?;
            Ok(WorldEvent::SkillUse {
                object_id,
                target_id,
                skill_id,
                skill_level,
                hit_time,
                reuse_delay,
                position,
            })
        }
        0x49 => Ok(WorldEvent::SkillCanceled {
            object_id: reader.u32()?,
        }),
        0x76 => read_skill_launch(&mut reader),
        0x4A => Ok(WorldEvent::Chat {
            object_id: reader.u32()?,
            chat_type: reader.i32()?,
            name: reader.utf16()?,
            text: reader.utf16()?,
        }),
        0x4C => Ok(WorldEvent::DoorInfo {
            object_id: reader.u32()?,
            door_id: reader.u32()?,
        }),
        0x4D => {
            let object_id = reader.u32()?;
            let state = reader.u32()?;
            reader.skip(4)?; // повреждение
            reader.skip(4)?; // враждебность
            let door_id = reader.u32()?;
            // В целевой сборке `0` — открыто, `1` — закрыто. Остальные
            // значения не имеют подтверждённой трактовки и не должны
            // выглядеть как известное состояние.
            let open = match state {
                0 => true,
                1 => false,
                other => {
                    return Err(DecodeError::new(format!(
                        "DoorStatusUpdate: неизвестное состояние {other}"
                    )));
                }
            };
            Ok(WorldEvent::DoorStatus {
                object_id,
                door_id,
                open,
            })
        }
        0x3A => {
            let response = reader.u32()?;
            if !reader.is_empty() {
                return Err(DecodeError::new(format!(
                    "JoinParty: лишние {} байт",
                    reader.remaining()
                )));
            }
            Ok(WorldEvent::JoinParty { response })
        }
        0x39 => {
            let name = reader.utf16()?;
            let item_distribution = reader.u32()?;
            if !reader.is_empty() {
                return Err(DecodeError::new(format!(
                    "AskJoinParty: лишние {} байт",
                    reader.remaining()
                )));
            }
            Ok(WorldEvent::AskJoinParty {
                name,
                item_distribution,
            })
        }
        0x4E => {
            let leader_id = reader.u32()?;
            let distribution = reader.u32()?;
            let count = reader.u32()?;
            let members = decode_party_members(&mut reader, count)?;
            Ok(WorldEvent::PartyAll {
                leader_id,
                distribution,
                members,
            })
        }
        0x4F => {
            let (member, leader_hint) = decode_party_add(&mut reader)?;
            Ok(WorldEvent::PartyAdd {
                member,
                leader_hint,
            })
        }
        0x50 => {
            if !reader.is_empty() {
                return Err(DecodeError::new(format!(
                    "PartySmallWindowDeleteAll: лишние {} байт",
                    reader.remaining()
                )));
            }
            Ok(WorldEvent::PartyCleared)
        }
        0x51 => {
            let object_id = reader.u32()?;
            let name = reader.utf16()?;
            if !reader.is_empty() {
                return Err(DecodeError::new(format!(
                    "PartySmallWindowDelete: лишние {} байт",
                    reader.remaining()
                )));
            }
            Ok(WorldEvent::PartyDeleted { object_id, name })
        }
        0x52 => {
            let member = read_party_member(&mut reader, 0)?;
            if !reader.is_empty() {
                return Err(DecodeError::new(format!(
                    "PartySmallWindowUpdate: лишние {} байт",
                    reader.remaining()
                )));
            }
            Ok(WorldEvent::PartyMemberUpdate { member })
        }
        0x64 => {
            let message_id = reader.u32()?;
            let count = reader.u32()?;
            if count > 64 {
                return Err(DecodeError::new(format!(
                    "SystemMessage: неправдоподобное число параметров {count}"
                )));
            }
            let mut params = Vec::with_capacity(count as usize);
            for _ in 0..count {
                params.push(read_system_param(&mut reader)?);
            }
            Ok(WorldEvent::SystemMessage { message_id, params })
        }
        0x27 => {
            let count = usize::from(reader.u16()?);
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let change = InventoryChange::from_u16(reader.u16()?).ok_or_else(|| {
                    DecodeError::new("InventoryUpdate: неизвестный тип изменения")
                })?;
                entries.push(InventoryEntry {
                    change,
                    item: read_item(&mut reader, 0)?,
                });
            }
            Ok(WorldEvent::InventoryUpdate { entries })
        }
        0x1B => {
            reader.skip(2)?; // window
            let count = usize::from(reader.u16()?);
            let mut items = Vec::with_capacity(count);
            for slot in 0..count {
                items.push(read_item(&mut reader, slot as u16)?);
            }
            Ok(WorldEvent::ItemList { items })
        }
        0x7E => Ok(WorldEvent::Logout),
        0x80 => {
            let count = reader.u16()?;
            let quests = (0..count)
                .map(|_| Ok((reader.u32()?, reader.u32()?)))
                .collect::<Result<Vec<_>, DecodeError>>()?;
            Ok(WorldEvent::QuestList { quests })
        }
        other => match interlude_events::decode(other, &mut reader)? {
            Some(event) => Ok(WorldEvent::Interlude(event)),
            None => Ok(WorldEvent::Unknown {
                opcode: other,
                frame: frame.to_vec(),
            }),
        },
    }
}

/// Разбирает список участников `PartySmallWindowAll` (`0x4E`).
///
/// В разных сборках Interlude запись участника заканчивается двумя или
/// тремя служебными `u32`. Вариант выбирается по точному исчерпанию кадра:
/// неверный хвост оставляет лишние байты или требует недостающие.
fn decode_party_members(
    reader: &mut Reader<'_>,
    count: u32,
) -> Result<Vec<PartyMember>, DecodeError> {
    let count = usize::try_from(count)
        .map_err(|_| DecodeError::new("PartySmallWindowAll: неправдоподобное число участников"))?;
    // Группа в Interlude не больше девяти человек; запас оставлен для
    // нестандартных серверов, но не позволяет выделить память по мусору.
    if count > 256 {
        return Err(DecodeError::new(format!(
            "PartySmallWindowAll: неправдоподобное число участников {count}"
        )));
    }
    let rest = reader.rest();
    let mut last_error = None;
    for tail in [2_usize, 3] {
        let mut members_reader = Reader::new(rest);
        let mut members = Vec::with_capacity(count);
        let mut parsed = true;
        for _ in 0..count {
            match read_party_member(&mut members_reader, tail) {
                Ok(member) => members.push(member),
                Err(error) => {
                    last_error = Some(error);
                    parsed = false;
                    break;
                }
            }
        }
        if parsed && members_reader.is_empty() {
            return Ok(members);
        }
        if parsed && last_error.is_none() {
            last_error = Some(DecodeError::new(format!(
                "PartySmallWindowAll: после участников осталось {} байт",
                members_reader.remaining()
            )));
        }
    }
    Err(last_error
        .unwrap_or_else(|| DecodeError::new("PartySmallWindowAll: не удалось разобрать состав")))
}

/// Разбирает `PartySmallWindowAdd` (`0x4F`).
///
/// Заголовок перед записью участника в разных сборках содержит два или три
/// `u32` (получатель/лидер, режим, служебное поле), а сама запись — два или
/// три служебных `u32` в хвосте. Перебираем допустимые сочетания и принимаем
/// только полное совпадение длины кадра. Подсказку лидера возвращаем только
/// для подтверждённой раскладки LS [x10]: два слова заголовка, второе слово
/// равно `0`, первое ненулевое. Для остальных вариантов её нет, потому что
/// публичные сборки трактуют первое слово и как `leaderId`, и как `objectId`
/// получателя.
fn decode_party_add(reader: &mut Reader<'_>) -> Result<(PartyMember, Option<u32>), DecodeError> {
    let rest = reader.rest();
    // В трёхсловном заголовке третье поле — служебное (0 или 4), тогда как
    // в двухсловном на этом месте уже начинается `object_id` участника.
    // Поэтому сначала выбираем вероятную длину заголовка, а длину хвоста
    // определяем по точному исчерпанию кадра. Иначе сдвиг на слово может
    // дать внешне правдоподобную запись с испорченным именем.
    let header_words_first = if rest.len() >= 12 {
        let third = u32::from_le_bytes([rest[8], rest[9], rest[10], rest[11]]);
        if third == 0 || third == 4 { 3 } else { 2 }
    } else {
        2
    };
    let other_header = if header_words_first == 3 { 2 } else { 3 };
    let mut last_error = None;
    for header_words in [header_words_first, other_header] {
        let leader_hint = if header_words == 2 && rest.len() >= 8 {
            let first = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
            let second = u32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]);
            if first != 0 && second == 0 {
                Some(first)
            } else {
                None
            }
        } else {
            None
        };
        for tail_words in [2_usize, 3] {
            let mut add_reader = Reader::new(rest);
            if add_reader.skip(header_words * size_of::<u32>()).is_err() {
                last_error = Some(DecodeError::new(
                    "PartySmallWindowAdd: заголовок короче схемы",
                ));
                continue;
            }
            let member = match read_party_member(&mut add_reader, tail_words) {
                Ok(member) => member,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            if !add_reader.is_empty() {
                last_error = Some(DecodeError::new(format!(
                    "PartySmallWindowAdd: после участника осталось {} байт",
                    add_reader.remaining()
                )));
                continue;
            }
            if member.object_id == 0
                || member.name.is_empty()
                || member.name.chars().any(char::is_control)
            {
                last_error = Some(DecodeError::new(
                    "PartySmallWindowAdd: некорректная запись участника",
                ));
                continue;
            }
            return Ok((member, leader_hint));
        }
    }
    Err(last_error
        .unwrap_or_else(|| DecodeError::new("PartySmallWindowAdd: не удалось разобрать участника")))
}

/// Дочитывает хвост `CharInfo` (`0x03`) до `classID`, `maxCP`, `curCP`.
///
/// Раскладка сверена с живыми кадрами LS [x10]. Начальный класс после расы и
/// пола не возвращается: в кадрах с подклассом он может отличаться от
/// активного, а хвостовое `classID` в справочниках L2J и aCis — активный класс.
/// Короткий или неполный кадр не считается ошибкой всего события: поля
/// остаются `None`, а прежние поля `Actor` сохраняются.
fn read_char_info_tail(reader: &mut Reader<'_>) -> Result<(u32, u32, u32), DecodeError> {
    reader.skip(12)?; // race, sex, начальный class
    reader.skip(12 * 4)?; // 12 полей paperdoll
    reader.skip(48)?; // z(0048)
    reader.skip(14 * 4)?; // скорости, флаги, карма и т.п.
    reader.skip(4 * 8)?; // 4 f64
    reader.skip(3 * 4)?; // HairStyle, HairColor, Face
    let _title = reader.utf16()?;
    reader.skip(5 * 4)?; // clanId, crest, ally, ally crest, siege
    reader.skip(7)?; // флаги состояния и видимости
    let cubics = reader.u16()?;
    reader.skip(usize::from(cubics) * 2)?;
    reader.skip(1)?; // findparty
    reader.skip(4)?; // abnormal effect
    reader.skip(1)?; // RecomLeft
    reader.skip(2)?; // RecomHave
    let class_id = reader.u32()?;
    let max_cp = reader.u32()?;
    let cp = reader.u32()?;
    Ok((class_id, max_cp, cp))
}

/// Дочитывает хвост `UserInfo` (`0x04`) до `classId`, `maxCP`, `curCP`.
///
/// Начальный класс после расы и пола намеренно пропускается: при активном
/// подклассе он может содержать базовый класс, тогда как хвостовое `classId`
/// по справочникам Interlude является активным (`getClassId().id`). Как и для
/// `CharInfo`, неполный кадр оставляет поля `None`, не отменяя событие.
fn read_user_info_tail(reader: &mut Reader<'_>) -> Result<(u32, u32, u32), DecodeError> {
    reader.skip(3 * 4)?; // SP, текущая и максимальная нагрузка
    reader.skip(4)?; // d(d)
    reader.skip(17 * 4)?; // 17 object ID paperdoll
    reader.skip(17 * 4)?; // 17 item ID paperdoll
    reader.skip(68)?; // z(0068)
    reader.skip(20 * 4)?; // характеристики и скорости
    reader.skip(4 * 8)?; // 4 f64
    reader.skip(4 * 4)?; // HairStyle, HairColor, Face, AccessLvl
    let _title = reader.utf16()?;
    reader.skip(5 * 4)?; // clanId, crest, ally, ally crest, relation
    reader.skip(3)?; // mountType, privateStoreType, dwarvenCraft
    reader.skip(2 * 4)?; // PKkills, PVPkills
    let cubics = reader.u16()?;
    reader.skip(usize::from(cubics) * 2)?;
    reader.skip(1)?; // findparty
    reader.skip(4)?; // abnormal effect
    reader.skip(1)?; // c(c)
    reader.skip(4)?; // clan privileges
    reader.skip(2 + 2 + 4 + 2)?; // RecomLeft, RecomHave, d(d), InventLimit
    let class_id = reader.u32()?;
    reader.skip(4)?; // sEff
    let max_cp = reader.u32()?;
    let cp = reader.u32()?;
    Ok((class_id, max_cp, cp))
}

fn read_party_member(
    reader: &mut Reader<'_>,
    tail_words: usize,
) -> Result<PartyMember, DecodeError> {
    let object_id = reader.u32()?;
    let name = reader.utf16()?;
    let cp = reader.u32()?;
    let max_cp = reader.u32()?;
    let hp = reader.u32()?;
    let max_hp = reader.u32()?;
    let mp = reader.u32()?;
    let max_mp = reader.u32()?;
    let level = reader.u32()?;
    let class_id = reader.u32()?;
    if tail_words != 0 {
        reader.skip(tail_words * size_of::<u32>())?;
    }
    Ok(PartyMember {
        object_id,
        name,
        cp: Some(cp),
        max_cp: Some(max_cp),
        hp,
        max_hp,
        mp,
        max_mp,
        level,
        class_id: Some(class_id),
    })
}

fn read_position(reader: &mut Reader<'_>) -> Result<Position, DecodeError> {
    Ok(Position {
        x: reader.i32()?,
        y: reader.i32()?,
        z: reader.i32()?,
    })
}

fn npc_dialog_actions(html: &str) -> Vec<String> {
    // Формат штатных ссылок и кнопок LS [x10]. Поля ввода со значениями
    // `$...` требуют отдельной типизации; без подстановки их не отправляем.
    html.split('<')
        .skip(1)
        .filter_map(|element| element.split_once('>').map(|(tag, _)| tag))
        .filter_map(|tag| {
            let (name, attributes) = tag.split_once(char::is_whitespace)?;
            if !name.eq_ignore_ascii_case("a") && !name.eq_ignore_ascii_case("button") {
                return None;
            }
            let (prefix, attribute) = attributes.split_once("action=\"")?;
            if !prefix.is_empty()
                && !prefix
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_whitespace)
            {
                return None;
            }
            let (value, _) = attribute.split_once('"')?;
            let action = value
                .strip_prefix("bypass -h ")
                .or_else(|| value.strip_prefix("bypass "))?;
            (!action.trim().is_empty() && !action.contains('$')).then(|| action.to_owned())
        })
        .collect()
}

fn read_skill_launch(reader: &mut Reader<'_>) -> Result<WorldEvent, DecodeError> {
    let object_id = reader.u32()?;
    let skill_id = reader.u32()?;
    let skill_level = reader.u32()?;
    let count = reader.u32()? as usize;
    if count == 1 {
        return Ok(WorldEvent::SkillLaunched {
            object_id,
            skill_id,
            skill_level,
            failed: false,
            target_id: reader.u32()?,
        });
    }
    if count > reader.remaining() / size_of::<u32>() {
        return Err(DecodeError::new("MagicSkillLaunched: список целей усечён"));
    }

    let target_ids = (0..count)
        .map(|_| reader.u32())
        .collect::<Result<Vec<_>, _>>()?;
    Ok(WorldEvent::SkillLaunchedTargets {
        object_id,
        skill_id,
        skill_level,
        target_ids,
    })
}

fn read_item(reader: &mut Reader<'_>, slot: u16) -> Result<Item, DecodeError> {
    let kind = reader.u16()? as u8;
    let object_id = reader.u32()?;
    let item_id = reader.u32()?;
    let count = reader.u32()?;
    reader.skip(2)?; // item type 2
    reader.skip(2)?; // custom type 1
    let equipped = reader.u16()? != 0;
    let body_part = reader.u32()?;
    let enchant = reader.u16()?;
    reader.skip(2)?; // custom type 2
    reader.skip(4)?; // augmentation id
    reader.skip(4)?; // shadow time
    Ok(Item {
        object_id,
        item_id,
        count,
        slot,
        kind,
        equipped,
        enchant,
        body_part,
    })
}

fn read_system_param(reader: &mut Reader<'_>) -> Result<String, DecodeError> {
    match reader.u32()? {
        0 => reader.utf16(),
        // На живом сервере числовой параметр типа `1` занимает 4 байта:
        // кадры `0x64` с ним имеют точную длину только при таком разборе.
        1 => Ok(reader.u32()?.to_string()),
        2 => Ok(reader.u32()?.to_string()),
        3 => Ok(reader.u32()?.to_string()),
        4 => {
            let item_id = reader.u32()?;
            let enchant = reader.u32()?;
            Ok(format!("item:{item_id}+{enchant}"))
        }
        other => Err(DecodeError::new(format!(
            "SystemMessage: неизвестный тип параметра {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_hex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let high = (pair[0] as char).to_digit(16).expect("hex");
                let low = (pair[1] as char).to_digit(16).expect("hex");
                (high * 16 + low) as u8
            })
            .collect()
    }

    #[test]
    fn status_update_from_live_frame() {
        let frame = parse_hex("1b000ef728001002000000090000003d0000000a0000003d000000");
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::Status {
                object_id: 0x1000_28f7,
                attributes: vec![(9, 61), (10, 61)],
            }
        );
    }

    #[test]
    fn chat_from_live_frame() {
        let frame = parse_hex("21004a000000000a0000005000610077006e000000680065006c006c006f000000");
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::Chat {
                object_id: 0,
                chat_type: 10,
                name: "Pawn".to_owned(),
                text: "hello".to_owned(),
            }
        );
    }

    #[test]
    fn inventory_update_from_live_frame() {
        let frame = parse_hex(
            "2b0027010002000400c6e25f1039000000989f0000040000000000000000000000000000000000ffffffff",
        );
        match decode_world(&frame).unwrap() {
            WorldEvent::InventoryUpdate { entries } => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].change, InventoryChange::Modify);
                assert_eq!(entries[0].item.object_id, 0x105f_e2c6);
                assert_eq!(entries[0].item.item_id, 0x39);
                assert_eq!(entries[0].item.count, 0x9f98);
                assert_eq!(entries[0].item.kind, 4);
            }
            other => panic!("ожидалось InventoryUpdate, получено {other:?}"),
        }
    }

    #[test]
    fn inventory_update_reads_change_type_per_entry() {
        let single = parse_hex(
            "2b0027010002000400c6e25f1039000000989f0000040000000000000000000000000000000000ffffffff",
        );
        let mut body = Vec::from(2_u16.to_le_bytes());
        body.extend_from_slice(&single[5..]);
        body.extend_from_slice(&3_u16.to_le_bytes());
        body.extend_from_slice(&single[7..]);
        let frame = crate::frame(0x27, &body).unwrap();
        let WorldEvent::InventoryUpdate { entries } = decode_world(&frame).unwrap() else {
            panic!("ожидалось обновление инвентаря");
        };
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].change, InventoryChange::Modify);
        assert_eq!(entries[1].change, InventoryChange::Remove);
        assert_eq!(entries[1].item.object_id, 0x105f_e2c6);
        assert_eq!(
            decode_world(&parse_hex("0500270000")).unwrap(),
            WorldEvent::InventoryUpdate {
                entries: Vec::new(),
            }
        );
    }
    #[test]
    fn item_list_from_live_frame() {
        let frame = parse_hex(
            "03011b00000700040018519e11981e000001000000050000000000000000000000000000000000ffffffff040078429e119e160000c8000000050000000000000000000000000000000000ffffffff0400cfe25f10d415000001000000050000000000000000000000000000000000ffffffff0000cee25f100600000001000000000000000100800000000000000000000000ffffffff0100cce25f10cd01000001000000010000000100000800000000000000000000ffffffff0100cae25f10a901000001000000010000000100000400000000000000000000ffffffff0400c6e25f1039000000989f0000040000000000000000000000000000000000ffffffff",
        );
        match decode_world(&frame).unwrap() {
            WorldEvent::ItemList { items } => {
                assert_eq!(items.len(), 7);
                assert_eq!(items[0].object_id, 0x119e_5118);
                assert_eq!(items[0].item_id, 0x1e98);
                assert_eq!(items[0].count, 1);
                assert!(!items[0].equipped);
            }
            other => panic!("ожидалось ItemList, получено {other:?}"),
        }
    }

    #[test]
    fn target_and_skill_from_live_frames() {
        assert_eq!(
            decode_world(&parse_hex("170029c5e25f10f7280010b86f0000682a000078efffff")).unwrap(),
            WorldEvent::TargetSelected {
                object_id: 0x105f_e2c5,
                target_id: 0x1000_28f7,
                position: Position::new(0x6fb8, 0x2a68, -0x1088),
            }
        );
        assert_eq!(
            decode_world(&parse_hex("0900a6e12800100800")).unwrap(),
            WorldEvent::OwnTargetSelected {
                target_id: 0x1000_28e1,
                color: 8,
            }
        );
        assert_eq!(
            decode_world(&parse_hex("170076c5e25f10990400000300000001000000e1280010")).unwrap(),
            WorldEvent::SkillLaunched {
                object_id: 0x105f_e2c5,
                skill_id: 1177,
                skill_level: 3,
                failed: false,
                target_id: 0x1000_28e1,
            }
        );
    }

    #[test]
    fn skill_launch_preserves_all_targets_and_rejects_a_truncated_array() {
        assert_eq!(
            decode_world(&parse_hex(
                "1b0076070000009904000003000000020000000800000009000000"
            ))
            .unwrap(),
            WorldEvent::SkillLaunchedTargets {
                object_id: 7,
                skill_id: 1177,
                skill_level: 3,
                target_ids: vec![8, 9],
            }
        );
        assert!(
            decode_world(&parse_hex("1700760700000099040000030000000200000008000000")).is_err()
        );
    }

    #[test]
    fn action_failure_and_move_mode_from_live_frames() {
        assert_eq!(
            decode_world(&parse_hex("030025")).unwrap(),
            WorldEvent::ActionFailed
        );
        assert_eq!(
            decode_world(&parse_hex("0f002ec5e25f100100000000000000")).unwrap(),
            WorldEvent::MoveTypeChanged {
                object_id: 0x105f_e2c5,
                running: true,
            }
        );
        assert_eq!(
            decode_world(&parse_hex("0f002eb52013110000000000000000")).unwrap(),
            WorldEvent::MoveTypeChanged {
                object_id: 0x1113_20b5,
                running: false,
            }
        );
        assert_eq!(
            decode_world(&parse_hex(
                "370048c5e25f10f7280010990400000300000077100000b218000008700000f829000078efffff0000000088700000e828000078efffff"
            ))
            .unwrap(),
            WorldEvent::SkillUse {
                object_id: 0x105f_e2c5,
                target_id: 0x1000_28f7,
                skill_id: 0x499,
                skill_level: 3,
                hit_time: 0x1077,
                reuse_delay: 0x18b2,
                position: Position::new(0x7008, 0x29f8, -0x1088),
            }
        );
    }

    #[test]
    fn door_frames_report_identity_and_state() {
        let mut body = Vec::new();
        body.extend_from_slice(&0x1000_2001u32.to_le_bytes());
        body.extend_from_slice(&17_220_008u32.to_le_bytes());
        let frame = crate::frame(0x4C, &body).unwrap();
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::DoorInfo {
                object_id: 0x1000_2001,
                door_id: 17_220_008,
            }
        );

        // В записи LS [x10] поле состояния — `0` для открытой двери и `1`
        // для закрытой; за ним идут повреждение, враждебность, номер
        // геометрии и пара HP.
        let mut body = Vec::new();
        for value in [0x1000_2001u32, 1, 0, 0, 17_220_008, 1, 1] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        let frame = crate::frame(0x4D, &body).unwrap();
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::DoorStatus {
                object_id: 0x1000_2001,
                door_id: 17_220_008,
                open: false,
            }
        );
        body[4] = 0;
        let frame = crate::frame(0x4D, &body).unwrap();
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::DoorStatus {
                object_id: 0x1000_2001,
                door_id: 17_220_008,
                open: true,
            }
        );
    }

    fn push_party_member(body: &mut Vec<u8>, member: &PartyMember, tail: usize) {
        body.extend_from_slice(&member.object_id.to_le_bytes());
        crate::put_utf16(body, &member.name);
        for value in [
            member.cp.unwrap_or(0),
            member.max_cp.unwrap_or(0),
            member.hp,
            member.max_hp,
            member.mp,
            member.max_mp,
            member.level,
            member.class_id.unwrap_or(0),
        ] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        for _ in 0..tail {
            body.extend_from_slice(&0_u32.to_le_bytes());
        }
    }

    fn sample_party_member(object_id: u32, name: &str) -> PartyMember {
        PartyMember {
            object_id,
            name: name.to_owned(),
            cp: Some(11),
            max_cp: Some(22),
            hp: 33,
            max_hp: 44,
            mp: 55,
            max_mp: 66,
            level: 77,
            class_id: Some(88),
        }
    }

    #[test]
    fn party_snapshot_frames_accept_both_known_tail_variants() {
        let member = sample_party_member(0x1000_2001, "Other");
        for tail in [2_usize, 3] {
            let mut body = Vec::new();
            body.extend_from_slice(&0x1000_2001_u32.to_le_bytes());
            body.extend_from_slice(&2_u32.to_le_bytes());
            body.extend_from_slice(&1_u32.to_le_bytes());
            push_party_member(&mut body, &member, tail);
            let frame = crate::frame(0x4E, &body).unwrap();
            assert_eq!(
                decode_world(&frame).unwrap(),
                WorldEvent::PartyAll {
                    leader_id: 0x1000_2001,
                    distribution: 2,
                    members: vec![member.clone()],
                },
                "tail={tail}"
            );
        }
    }

    #[test]
    fn party_add_accepts_known_header_and_tail_variants() {
        let member = sample_party_member(0x1000_2002, "Joiner");
        for (header_words, tail) in [(2_usize, 2_usize), (2, 3), (3, 2), (3, 3)] {
            let mut body = Vec::new();
            let header: &[u32] = if header_words == 2 {
                &[0x1000_2000, 1]
            } else if tail == 2 {
                &[0x1000_2000, 1, 0]
            } else {
                &[0x1000_2000, 1, 4]
            };
            for word in header {
                body.extend_from_slice(&word.to_le_bytes());
            }
            push_party_member(&mut body, &member, tail);
            let frame = crate::frame(0x4F, &body).unwrap();
            assert_eq!(
                decode_world(&frame).unwrap(),
                WorldEvent::PartyAdd {
                    member: member.clone(),
                    leader_hint: None,
                },
                "header={header_words} tail={tail}"
            );
        }
    }

    #[test]
    fn party_add_reports_leader_hint_only_for_confirmed_header() {
        let member = sample_party_member(0x1000_2002, "Joiner");
        let mut body = Vec::new();
        body.extend_from_slice(&0x1000_2000_u32.to_le_bytes());
        body.extend_from_slice(&0_u32.to_le_bytes());
        push_party_member(&mut body, &member, 2);
        let frame = crate::frame(0x4F, &body).unwrap();
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::PartyAdd {
                member: member.clone(),
                leader_hint: Some(0x1000_2000),
            }
        );

        // Второе слово, отличное от нуля, и трёхсловный заголовок не дают
        // подсказки: для них смысл первого слова не подтверждён.
        let mut nonzero_distribution = Vec::new();
        nonzero_distribution.extend_from_slice(&0x1000_2000_u32.to_le_bytes());
        nonzero_distribution.extend_from_slice(&1_u32.to_le_bytes());
        push_party_member(&mut nonzero_distribution, &member, 2);
        let frame = crate::frame(0x4F, &nonzero_distribution).unwrap();
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::PartyAdd {
                member: member.clone(),
                leader_hint: None,
            }
        );

        let mut three_words = Vec::new();
        three_words.extend_from_slice(&0x1000_2000_u32.to_le_bytes());
        three_words.extend_from_slice(&0_u32.to_le_bytes());
        three_words.extend_from_slice(&4_u32.to_le_bytes());
        push_party_member(&mut three_words, &member, 2);
        let frame = crate::frame(0x4F, &three_words).unwrap();
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::PartyAdd {
                member: member.clone(),
                leader_hint: None,
            }
        );
    }

    #[test]
    fn party_cleared_deleted_and_update_frames() {
        assert_eq!(
            decode_world(&crate::frame(0x50, &[]).unwrap()).unwrap(),
            WorldEvent::PartyCleared
        );

        let mut body = Vec::new();
        body.extend_from_slice(&0x1000_2001_u32.to_le_bytes());
        crate::put_utf16(&mut body, "Other");
        assert_eq!(
            decode_world(&crate::frame(0x51, &body).unwrap()).unwrap(),
            WorldEvent::PartyDeleted {
                object_id: 0x1000_2001,
                name: "Other".to_owned(),
            }
        );

        let member = sample_party_member(0x1000_2001, "Other");
        let mut body = Vec::new();
        push_party_member(&mut body, &member, 0);
        assert_eq!(
            decode_world(&crate::frame(0x52, &body).unwrap()).unwrap(),
            WorldEvent::PartyMemberUpdate { member }
        );
    }

    #[test]
    fn party_frames_reject_truncated_and_ambiguous_trailing_bytes() {
        let member = sample_party_member(0x1000_2001, "Other");
        let mut body = Vec::new();
        body.extend_from_slice(&0x1000_2001_u32.to_le_bytes());
        body.extend_from_slice(&2_u32.to_le_bytes());
        body.extend_from_slice(&1_u32.to_le_bytes());
        push_party_member(&mut body, &member, 3);
        // Обрезанный хвост последнего участника.
        assert!(decode_world(&crate::frame(0x4E, &body[..body.len() - 1]).unwrap()).is_err());
        // Лишние байты после полного списка.
        body.push(0);
        assert!(decode_world(&crate::frame(0x4E, &body).unwrap()).is_err());

        // Нулевой или пустой участник в 0x4F не принимается за валидный кадр.
        let mut add = Vec::new();
        add.extend_from_slice(&[0_u8; 8]);
        let mut empty = sample_party_member(0, "");
        empty.object_id = 0;
        push_party_member(&mut add, &empty, 2);
        assert!(decode_world(&crate::frame(0x4F, &add).unwrap()).is_err());

        // В 0x50 полей быть не должно.
        assert!(decode_world(&crate::frame(0x50, &[0]).unwrap()).is_err());
    }

    #[test]
    fn npc_dialog_uses_visible_actions_without_substituting_input() {
        let html = concat!(
            "<html><body><a action=\"bypass -h npc_270950249_Quest\">Quest</a>",
            "<button value=\"Coupon\" action=\"bypass -h Quest _704_Missqueen newbie_coupon\">",
            "<button action=\"bypass -h Quest _704_Missqueen $answer\">",
            "</body></html>"
        );
        let mut body = Vec::from(5_u32.to_le_bytes());
        crate::put_utf16(&mut body, html);
        body.extend_from_slice(&0_u32.to_le_bytes());
        let frame = crate::frame(0x0F, &body).unwrap();
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::NpcDialog {
                dialog_id: 5,
                html: html.to_owned(),
                actions: vec![
                    "npc_270950249_Quest".to_owned(),
                    "Quest _704_Missqueen newbie_coupon".to_owned(),
                ],
            }
        );
    }

    #[test]
    fn quest_status_from_live_frame() {
        assert_eq!(
            decode_world(&parse_hex("0d00800100c002000000000000")).unwrap(),
            WorldEvent::QuestList {
                quests: vec![(704, 0)],
            }
        );
    }

    #[test]
    fn user_info_uses_documented_field_order() {
        let mut body = vec![0x04];
        for value in [0x7008i32, 0x29f8, -0x1088, 0xd1eb] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        body.extend_from_slice(&0x105f_e2c5u32.to_le_bytes());
        crate::put_utf16(&mut body, "Pawn");
        body.extend_from_slice(&2u32.to_le_bytes()); // race
        body.extend_from_slice(&1u32.to_le_bytes()); // sex
        body.extend_from_slice(&38u32.to_le_bytes()); // class
        body.extend_from_slice(&9u32.to_le_bytes()); // level
        body.extend_from_slice(&0x7c10u64.to_le_bytes()); // exp
        for value in [23u32, 23, 24, 44, 19, 37] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        for value in [211u32, 211, 187, 179] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        let frame = crate::frame(0x04, &body[1..]).unwrap();
        let WorldEvent::UserInfo { actor } = decode_world(&frame).unwrap() else {
            panic!("ожидался UserInfo");
        };
        assert_eq!(actor.object_id, 0x105f_e2c5);
        assert_eq!(actor.name, "Pawn");
        assert_eq!(actor.level, 9);
        assert_eq!(actor.max_hp, 211);
        assert_eq!(actor.hp, 211);
        assert_eq!(actor.max_mp, 187);
        assert_eq!(actor.mp, 179);
        assert_eq!(actor.position, Position::new(0x7008, 0x29f8, -0x1088));
    }

    fn user_info_payload_with_tail(
        class_head: u32,
        class_tail: u32,
        max_cp: u32,
        cp: u32,
        tail_bytes: usize,
    ) -> Vec<u8> {
        let mut payload = Vec::new();
        for value in [0x7008i32, 0x29f8, -0x1088, 0xd1eb] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        payload.extend_from_slice(&0x105f_e2c5u32.to_le_bytes());
        crate::put_utf16(&mut payload, "Pawn");
        for value in [2u32, 1, class_head, 9] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        payload.extend_from_slice(&0x7c10u64.to_le_bytes());
        for value in [23u32, 23, 24, 44, 19, 37] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        for value in [211u32, 211, 187, 179, 100, 200, 300] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        payload.extend_from_slice(&40u32.to_le_bytes());
        payload.extend_from_slice(&[0u8; 17 * 4]);
        payload.extend_from_slice(&[0u8; 17 * 4]);
        payload.extend_from_slice(&[0u8; 68]);
        payload.extend_from_slice(&[0u8; 20 * 4]);
        payload.extend_from_slice(&[0u8; 4 * 8]);
        payload.extend_from_slice(&[0u8; 4 * 4]);
        crate::put_utf16(&mut payload, "");
        payload.extend_from_slice(&[0u8; 5 * 4]);
        payload.extend_from_slice(&[0u8; 3]);
        payload.extend_from_slice(&[0u8; 2 * 4]);
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&[0u8; 1 + 4 + 1 + 4 + 2 + 2 + 4 + 2]);
        payload.extend_from_slice(&class_tail.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&max_cp.to_le_bytes());
        payload.extend_from_slice(&cp.to_le_bytes());
        payload.extend_from_slice(&vec![0u8; tail_bytes]);
        payload
    }

    #[test]
    fn user_info_tail_reads_class_and_cp_including_zero() {
        for (class_tail, max_cp, cp, expected_class) in
            [(38u32, 94u32, 94u32, Some(38u32)), (0, 0, 0, Some(0))]
        {
            // Начальный класс намеренно отличается: активным считается хвостовой.
            let payload = user_info_payload_with_tail(110, class_tail, max_cp, cp, 42);
            let frame = crate::frame(0x04, &payload).unwrap();
            let WorldEvent::UserInfo { actor } = decode_world(&frame).unwrap() else {
                panic!("ожидался UserInfo");
            };
            assert_eq!(actor.class_id, expected_class);
            assert_eq!(actor.max_cp, Some(max_cp));
            assert_eq!(actor.cp, Some(cp));
        }
    }

    #[test]
    fn user_info_without_full_tail_leaves_unknown_fields_none() {
        let payload = user_info_payload_with_tail(38, 38, 94, 94, 42);
        let cut = payload.len() - 42 - 12; // до classId
        let frame = crate::frame(0x04, &payload[..cut]).unwrap();
        let WorldEvent::UserInfo { actor } = decode_world(&frame).unwrap() else {
            panic!("ожидался UserInfo");
        };
        assert_eq!(actor.class_id, None);
        assert_eq!(actor.max_cp, None);
        assert_eq!(actor.cp, None);
        assert_eq!(actor.hp, 211);
    }

    fn char_info_payload_with_tail(
        class_head: u32,
        class_tail: u32,
        max_cp: u32,
        cp: u32,
        tail_bytes: usize,
    ) -> Vec<u8> {
        let mut payload = Vec::new();
        for value in [0x7008i32, 0x29f8, -0x1088, 0xd1eb] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        payload.extend_from_slice(&0x116a_a06du32.to_le_bytes());
        crate::put_utf16(&mut payload, "BeTePBetePoK");
        for value in [2u32, 1, class_head] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        payload.extend_from_slice(&[0u8; 12 * 4]);
        payload.extend_from_slice(&[0u8; 48]);
        payload.extend_from_slice(&[0u8; 14 * 4]);
        payload.extend_from_slice(&[0u8; 4 * 8]);
        payload.extend_from_slice(&[0u8; 3 * 4]);
        crate::put_utf16(&mut payload, "");
        payload.extend_from_slice(&[0u8; 5 * 4]);
        payload.extend_from_slice(&[0u8; 7]);
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&[0u8; 1 + 4 + 1 + 2]);
        payload.extend_from_slice(&class_tail.to_le_bytes());
        payload.extend_from_slice(&max_cp.to_le_bytes());
        payload.extend_from_slice(&cp.to_le_bytes());
        payload.extend_from_slice(&vec![0u8; tail_bytes]);
        payload
    }

    #[test]
    fn char_info_tail_uses_tail_class_and_reads_cp() {
        for (class_tail, max_cp, cp, expected_class) in
            [(97u32, 2667u32, 2667u32, Some(97u32)), (0, 0, 0, Some(0))]
        {
            let payload = char_info_payload_with_tail(110, class_tail, max_cp, cp, 45);
            let frame = crate::frame(0x03, &payload).unwrap();
            let WorldEvent::CharacterInfo { actor } = decode_world(&frame).unwrap() else {
                panic!("ожидался CharacterInfo");
            };
            assert_eq!(actor.class_id, expected_class);
            assert_eq!(actor.max_cp, Some(max_cp));
            assert_eq!(actor.cp, Some(cp));
        }
    }

    #[test]
    fn char_info_without_full_tail_leaves_unknown_fields_none() {
        let payload = char_info_payload_with_tail(110, 97, 2667, 2667, 45);
        let cut = payload.len() - 45 - 12;
        let frame = crate::frame(0x03, &payload[..cut]).unwrap();
        let WorldEvent::CharacterInfo { actor } = decode_world(&frame).unwrap() else {
            panic!("ожидался CharacterInfo");
        };
        assert_eq!(actor.class_id, None);
        assert_eq!(actor.max_cp, None);
        assert_eq!(actor.cp, None);
        assert_eq!(actor.name, "BeTePBetePoK");
    }

    #[test]
    fn npc_info_reads_identity_and_position() {
        let mut body = vec![0x16];
        body.extend_from_slice(&0x1000_2c9bu32.to_le_bytes());
        body.extend_from_slice(&0x000f_9063u32.to_le_bytes());
        body.extend_from_slice(&1u32.to_le_bytes());
        for value in [0x79a8i32, 0x35a8, -0xe60, 0x2ef5] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        let frame = crate::frame(0x16, &body[1..]).unwrap();
        let WorldEvent::NpcInfo { actor } = decode_world(&frame).unwrap() else {
            panic!("ожидался NpcInfo");
        };
        assert_eq!(actor.object_id, 0x1000_2c9b);
        assert!(actor.attackable);
        assert_eq!(actor.position, Position::new(0x79a8, 0x35a8, -0xe60));
        assert_eq!(actor.heading, 0x2ef5);
        // Короткий кадр не содержит подтверждённой раскладки признака.
        assert_eq!(actor.summon_kind, SummonKind::Unavailable);
    }

    fn npc_info_payload(is_summoned: u8) -> Vec<u8> {
        // Полная раскладка живого кадра LS [x10]: 18 u32, 4 f64, 3 u32,
        // 5 байт флагов, затем строки и хвост.
        let mut payload = vec![0u8; 183];
        payload[0..4].copy_from_slice(&0x1000_2c9bu32.to_le_bytes());
        payload[8..12].copy_from_slice(&1u32.to_le_bytes());
        payload[12..16].copy_from_slice(&0x79a8i32.to_le_bytes());
        payload[16..20].copy_from_slice(&0x35a8i32.to_le_bytes());
        payload[20..24].copy_from_slice(&(-0xe60i32).to_le_bytes());
        payload[24..28].copy_from_slice(&0x2ef5i32.to_le_bytes());
        payload[116] = 1; // nameabove
        payload[117] = 1; // running
        payload[120] = is_summoned;
        payload
    }

    #[test]
    fn npc_info_reads_summon_kind_from_confirmed_layout() {
        for (raw, expected) in [
            (0, SummonKind::None),
            (1, SummonKind::Unknown),
            (2, SummonKind::Unknown),
        ] {
            let payload = npc_info_payload(raw);
            let frame = crate::frame(0x16, &payload).unwrap();
            assert_eq!(frame.len(), 186);
            let WorldEvent::NpcInfo { actor } = decode_world(&frame).unwrap() else {
                panic!("ожидался NpcInfo");
            };
            assert_eq!(actor.summon_kind, expected, "isSummoned={raw}");
        }
    }

    #[test]
    fn npc_info_from_live_frame_reads_summoned_flag() {
        let frame = parse_hex(
            "ba001698e8f810e6890f00010000008d700000e12b000078efffffac050000000000004d010000100100003600000015000000360000001500000036000000150000003600000015000000000000000000f03f00000060435eef3f00000000000024400000000000002e400000000000000000000000000101000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000024400000000000002e400000000000000000",
        );
        let WorldEvent::NpcInfo { actor } = decode_world(&frame).unwrap() else {
            panic!("ожидался NpcInfo");
        };
        assert_eq!(actor.object_id, 0x10f8_e898);
        assert_eq!(actor.summon_kind, SummonKind::Unknown);
    }

    #[test]
    fn npc_info_does_not_guess_shifted_or_truncated_layout() {
        // Раскладка L2J с 5 f64 сдвигает хвост: на месте nameabove — chest = 0.
        let mut shifted = npc_info_payload(2);
        shifted[116] = 0;
        let frame = crate::frame(0x16, &shifted).unwrap();
        let WorldEvent::NpcInfo { actor } = decode_world(&frame).unwrap() else {
            panic!("ожидался NpcInfo");
        };
        assert_eq!(actor.summon_kind, SummonKind::Unavailable);

        // Обрезанный кадр короче пяти байт флагов.
        let short = crate::frame(0x16, &npc_info_payload(2)[..120]).unwrap();
        let WorldEvent::NpcInfo { actor } = decode_world(&short).unwrap() else {
            panic!("ожидался NpcInfo");
        };
        assert_eq!(actor.summon_kind, SummonKind::Unavailable);
    }

    #[test]
    fn moved_from_live_frame_keeps_destination_not_origin() {
        // В записи LS [x10] NpcInfo даёт вторую точку как начальную,
        // а последующий ValidateLocation уточняет позицию до первой.
        let frame = parse_hex("1f000153340b10a86300007825000090f1ffff48630000d825000090f1ffff");
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::Moved {
                object_id: 0x100b_3453,
                destination: Position::new(25512, 9592, -3696),
            }
        );
    }

    #[test]
    fn moved_to_pawn_from_live_frame_keeps_target_and_origin() {
        let frame = parse_hex("1b0060c5e25f10695f2610b80b0000f86e0000e82a000078efffff");
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::MovedToPawn {
                object_id: 0x105f_e2c5,
                target_id: 0x1026_5f69,
                distance: 3000,
                origin: Position::new(28408, 10984, -4232),
            }
        );
    }

    #[test]
    fn system_message_from_live_frame() {
        let frame = parse_hex("1700642e00000001000000040000009904000003000000");
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::SystemMessage {
                message_id: 46,
                params: vec!["item:1177+3".to_owned()],
            }
        );
    }

    #[test]
    fn system_message_numeric_params_from_live_frame() {
        // id 35, count 1, тип 1 — 4-байтовое число 176.
        let frame = parse_hex("130064230000000100000001000000b0000000");
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::SystemMessage {
                message_id: 35,
                params: vec!["176".to_owned()],
            }
        );

        // id 95, count 2, два числовых параметра 160 и 10.
        let frame = parse_hex("1b00645f0000000200000001000000a0000000010000000a000000");
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::SystemMessage {
                message_id: 95,
                params: vec!["160".to_owned(), "10".to_owned()],
            }
        );
    }

    #[test]
    fn login_character_selection_from_live_frame() {
        let frame = parse_hex(
            "af021302000000780037005f004c0069007200610000007a0b030067006f00650061006e0072006f0063006b00730070006f0069006c000000c40d221352675010000000000100000004000000370000000100000000000000000000000000000000000000005cb2400000000000c4914050559c03e734d10c000000004000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004a9025102c054610290546103305461034054610d1f145102d40251000000000e08b25104bda1910c140231000000000000000002d40251000000000000000000000000052030000520300009103000071030000710300002f0000002b01000000000000a0090000480900004b09000000000000000000002b010000000000000000000003000000020000000200000000000000005cb2400000000000c4914000000000370000000000000000000000005000610077006e0000007a0b030067006f00650061006e0072006f0063006b00730070006f0069006c000000c40d22130000000000000000010000000200000026000000010000000000000000000000000000000000000000606a4000000000006067401c070000107c000000000000090000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000cee25f100000000000000000cae25f10cce25f100000000000000000cee25f10000000000000000000000000000000000000000000000000000000000000000000000000060000000000000000000000a9010000cd01000000000000000000000600000000000000000000000000000003000000020000000000000000606a4000000000006067400000000026000000010000000000000000",
        );
        let LoginEvent::CharacterSelection { characters } = decode_login(&frame).unwrap() else {
            panic!("ожидался список персонажей");
        };
        assert_eq!(characters.len(), 2);
        assert_eq!(characters[0].slot, 0);
        assert_eq!(characters[0].name, "x7_Lira");
        assert_eq!(characters[0].object_id, 0x30b7a);
        assert_eq!(characters[0].login_name, "goeanrockspoil");
        assert_eq!(characters[1].slot, 1);
        assert_eq!(characters[1].name, "Pawn");

        // Сервер присылает список персонажей уже по игровому соединению,
        // поэтому `decode_game` обязан вернуть его как шаг входа.
        match decode_game(&frame).unwrap() {
            ServerEvent::Login(LoginEvent::CharacterSelection { characters }) => {
                assert_eq!(characters.len(), 2);
                assert_eq!(characters[1].name, "Pawn");
            }
            other => panic!("ожидался список персонажей, получено {other:?}"),
        }
    }

    #[test]
    fn game_stream_world_frame_stays_a_world_event() {
        let mut body = Vec::new();
        crate::put_utf16(&mut body, "Pawn");
        body.extend_from_slice(&0x105f_e2c5u32.to_le_bytes());
        let frame = crate::frame(0x15, &body).unwrap();
        assert_eq!(
            decode_game(&frame).unwrap(),
            ServerEvent::World(WorldEvent::CharacterSelected {
                name: "Pawn".to_owned(),
                object_id: 0x105f_e2c5,
            })
        );
    }

    #[test]
    fn character_selected_from_game_stream_sets_own_character() {
        let mut body = Vec::new();
        crate::put_utf16(&mut body, "Pawn");
        body.extend_from_slice(&0x105f_e2c5u32.to_le_bytes());
        let frame = crate::frame(0x15, &body).unwrap();
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::CharacterSelected {
                name: "Pawn".to_owned(),
                object_id: 0x105f_e2c5,
            }
        );
    }

    #[test]
    fn short_frame_is_an_error_not_a_panic() {
        assert!(decode_world(&[0x05, 0x00, 0x03]).is_err());
        assert!(decode_login(&[0xff, 0x00, 0x03, 0x00]).is_err());
        assert!(decode_world(&parse_hex("13006153340b10a86300007825000090f1ffff")).is_err());
    }

    #[test]
    fn unknown_opcode_is_preserved() {
        let frame = parse_hex("0800fe0102030405");
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::Unknown {
                opcode: 0xFE,
                frame,
            }
        );
    }

    #[test]
    fn char_create_result_from_live_frames() {
        // Живые входящие кадры целевой сборки (сборка релиза `0.1.228`):
        // `0x19` — успех (тело `ok`), `0x1A` — отказ (reason `4` —
        // недопустимое имя).
        assert_eq!(
            decode_game(&parse_hex("07001901000000")).unwrap(),
            ServerEvent::Login(LoginEvent::CharCreateOk)
        );
        assert_eq!(
            decode_game(&parse_hex("07001a04000000")).unwrap(),
            ServerEvent::Login(LoginEvent::CharCreateFail { reason: 4 })
        );
    }

    #[test]
    fn party_invite_frames_are_typed_and_validated() {
        let mut body = Vec::new();
        crate::put_utf16(&mut body, "Leader");
        body.extend_from_slice(&0x0000_0002u32.to_le_bytes());
        assert_eq!(
            decode_world(&crate::frame(0x39, &body).unwrap()).unwrap(),
            WorldEvent::AskJoinParty {
                name: "Leader".to_owned(),
                item_distribution: 2,
            }
        );

        // Пустое имя разбирается как есть; агент помечает предложение
        // неоднозначным и не отвечает на него.
        let mut empty = Vec::new();
        crate::put_utf16(&mut empty, "");
        empty.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            decode_world(&crate::frame(0x39, &empty).unwrap()).unwrap(),
            WorldEvent::AskJoinParty {
                name: String::new(),
                item_distribution: 0,
            }
        );

        // Лишние байты и неполный кадр отвергаются.
        let mut extra = body.clone();
        extra.push(0);
        assert!(decode_world(&crate::frame(0x39, &extra).unwrap()).is_err());
        assert!(decode_world(&crate::frame(0x3A, &[1, 0, 0]).unwrap()).is_err());
        let mut join = 1u32.to_le_bytes().to_vec();
        join.push(0);
        assert!(decode_world(&crate::frame(0x3A, &join).unwrap()).is_err());
        assert_eq!(
            decode_world(&crate::frame(0x3A, &1u32.to_le_bytes()).unwrap()).unwrap(),
            WorldEvent::JoinParty { response: 1 }
        );
    }

    #[test]
    fn char_templates_from_live_frame() {
        // Живой кадр `0x17` целевой сборки: девять классов. На класс —
        // `race`, `class_id`, служебное поле, затем для каждой из шести
        // характеристик четыре служебных и базовое значение, и завершающее
        // служебное поле (всего 20 `u32`).
        let frame = parse_hex(
            "d7021709000000000000000000000046000000280000000a000000460000001e0000000a000000460000002b0000000a00000046000000150000000a000000460000000b0000000a00000046000000190000000a000000000000000a00000046000000160000000a00000046000000150000000a000000460000001b0000000a00000046000000290000000a00000046000000140000000a00000046000000270000000a000000010000001200000046000000240000000a00000046000000230000000a00000046000000240000000a00000046000000170000000a000000460000000e0000000a000000460000001a0000000a000000010000001900000046000000150000000a00000046000000180000000a00000046000000190000000a00000046000000250000000a00000046000000170000000a00000046000000280000000a000000020000001f00000046000000290000000a00000046000000220000000a00000046000000200000000a00000046000000190000000a000000460000000c0000000a000000460000001a0000000a000000020000002600000046000000170000000a00000046000000170000000a00000046000000180000000a000000460000002c0000000a00000046000000130000000a00000046000000250000000a000000030000002c00000046000000280000000a000000460000001a0000000a000000460000002f0000000a00000046000000120000000a000000460000000c0000000a000000460000001b0000000a0000000300000031000000460000001b0000000a00000046000000180000000a000000460000001f0000000a000000460000001f0000000a000000460000000f0000000a000000460000002a0000000a000000040000003500000046000000270000000a000000460000001d0000000a000000460000002d0000000a00000046000000140000000a000000460000000a0000000a000000460000001b0000000a000000",
        );
        let ServerEvent::Login(LoginEvent::CharTemplates { templates }) =
            decode_game(&frame).unwrap()
        else {
            panic!("ожидались шаблоны классов");
        };
        assert_eq!(templates.len(), 9);
        // Дворф (class `53`): значения совпадают с живым кадром `0x0B`.
        assert_eq!(templates[8].race, 4);
        assert_eq!(templates[8].class_id, 53);
        assert_eq!(templates[8].str, 39);
        assert_eq!(templates[8].dex, 29);
        assert_eq!(templates[8].con, 45);
        assert_eq!(templates[8].int, 20);
        assert_eq!(templates[8].wit, 10);
        assert_eq!(templates[8].men, 27);
    }
}
