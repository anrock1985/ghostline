//! Накопление состояния мира из потока серверных событий.
//!
//! Кодек сообщает факты, а [`World`] поддерживает актуальную картину: кто мой
//! персонаж, где находятся объекты, что в инвентаре. Снимок мира отдаётся
//! внешнему приложению по запросу и не требует повторного разбора пакетов.

use ghostline_l2::{Actor, ActorKind, Door, InventoryChange, Item, SummonKind, WorldEvent};
use ghostline_proto::control::{Status, WorldSnapshot};
use std::collections::BTreeMap;

/// Идентификаторы атрибутов `StatusUpdate` (Interlude).
pub const ATTR_LEVEL: u32 = 0x01;
pub const ATTR_CUR_HP: u32 = 0x09;
pub const ATTR_MAX_HP: u32 = 0x0A;
pub const ATTR_CUR_MP: u32 = 0x0B;
pub const ATTR_MAX_MP: u32 = 0x0C;

/// Что дало применение события.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Applied {
    /// Событие для внешнего приложения (с учётом фильтров).
    pub forward: Option<WorldEvent>,
    /// Мир впервые подтвердил вход персонажа.
    pub entered_world: bool,
    /// Сервер подтвердил выход из мира в выбор персонажа.
    pub left_world: bool,
}

/// Состояние мира одного клиента.
#[derive(Debug, Clone, Default)]
pub struct World {
    pub phase: u8,
    pub generation: u32,
    /// Ревизия модели: возрастает при каждом изменении, включая события,
    /// не попавшие в наружу из-за фильтров. Приращение не обязано быть
    /// единичным: одно серверное событие может менять несколько полей.
    pub revision: u32,
    /// Ревизия набора дверей в пределах текущего поколения.
    ///
    /// Начинается с нуля при смене поколения, растёт только при добавлении,
    /// удалении, изменении состояния или геометрии двери. Движение персонажей
    /// и повтор неизменного состояния её не меняют.
    pub doors_revision: u32,
    pub own_id: u32,
    /// Имя выбранного персонажа: устойчивый признак, если сервер выдаёт
    /// в мире другой объектный идентификатор.
    pub own_name: String,
    pub target_id: u32,
    pub actors: BTreeMap<u32, Actor>,
    /// Режим бега объектов, описание которых ещё не пришло.
    ///
    /// `MoveTypeChanged` при входе в мир может опережать `UserInfo` или
    /// `NpcInfo`; такой кадр не должен теряться, иначе `running` в снимке
    /// останется `false`, пока игрок не переключит режим.
    pending_run_modes: BTreeMap<u32, bool>,
    pub items: BTreeMap<u32, Item>,
    /// Двери и ворота, известные в этой сессии, по объектному ID.
    ///
    /// Состояние принадлежит только текущей сессии: при уходе из мира
    /// записи очищаются, при новом входе сервер присылает их заново.
    doors: BTreeMap<u32, Door>,
    pub entered_world: bool,
    pub last_event_ms: u64,
    pub forward_unknown: bool,
    npc_dialog: Option<(u32, Vec<String>)>,
}

impl World {
    /// Запоминает выбранного персонажа до первого пакета мира.
    ///
    /// Идентификатор из подтверждения выбора — предварительный: некоторые
    /// серверы выдают в мире другой объектный ID. После появления персонажа
    /// запись уточняется по имени, а повторный служебный кадр выбора не
    /// подменяет уже подтверждённый объект.
    pub fn set_own(&mut self, object_id: u32, name: &str) {
        if self.entered_world && self.own_id != 0 && self.own_id != object_id {
            return;
        }
        self.own_id = object_id;
        self.own_name = name.to_owned();
        self.revision = self.revision.wrapping_add(1);
        let pending_running = self.pending_run_modes.remove(&object_id);
        let actor = self
            .actors
            .entry(object_id)
            .or_insert_with(|| Actor::new(object_id, ActorKind::Player));
        if let Some(running) = pending_running {
            actor.running = running;
        }
        if actor.name.is_empty() {
            actor.name = name.to_owned();
        }
    }

    pub fn set_phase(&mut self, phase: u8) {
        if self.phase != phase {
            if self.phase == 3 {
                self.own_id = 0;
                self.own_name.clear();
                self.target_id = 0;
                self.actors.clear();
                self.pending_run_modes.clear();
                self.items.clear();
                self.doors.clear();
                self.npc_dialog = None;
                self.entered_world = false;
            }
            self.phase = phase;
            self.generation = self.generation.wrapping_add(1);
            self.revision = self.revision.wrapping_add(1);
            // Каждое поколение начинает набор дверей заново.
            self.doors_revision = 0;
        }
    }

    pub fn own(&self) -> Option<&Actor> {
        self.actors.get(&self.own_id)
    }

    /// Снимает страницу при выборе действия, чтобы тайм-аут не привёл
    /// к повторной отправке того же выбора.
    pub fn take_npc_dialog_action(
        &mut self,
        dialog_revision: u32,
        action_index: u16,
    ) -> Result<String, Status> {
        let Some((revision, actions)) = self.npc_dialog.as_ref() else {
            return Err(Status::NotReady);
        };
        if *revision != dialog_revision {
            return Err(Status::NotReady);
        }
        let action = actions
            .get(usize::from(action_index))
            .cloned()
            .ok_or(Status::InvalidRequest)?;
        self.npc_dialog = None;
        Ok(action)
    }

    /// Совпадает ли объект с выбранным персонажем.
    ///
    /// Имя — запасной признак: подтверждение выбора приносит идентификатор
    /// выбора, а `UserInfo` в мире может описывать тот же персонаж под другим
    /// объектным идентификатором. Имена персонажей уникальны в сессии.
    fn is_own_identity(&self, object_id: u32, name: &str) -> bool {
        (self.own_id != 0 && object_id == self.own_id)
            || (!self.own_name.is_empty()
                && !name.is_empty()
                && name.eq_ignore_ascii_case(&self.own_name))
    }

    /// Приводит собственного персонажа к фактическому объекту мира.
    ///
    /// Предварительная запись, созданная по подтверждению выбора, заменяется
    /// объектом с фактическим ID и позицией; иначе `own` в снимке остаётся без
    /// данных мира, а события движения относятся к другому идентификатору.
    fn adopt_own(&mut self, actor: &Actor) {
        if self.own_id != 0
            && self.own_id != actor.object_id
            && !self.entered_world
            && self
                .actors
                .get(&self.own_id)
                .is_some_and(|known| known.name.eq_ignore_ascii_case(&actor.name))
        {
            self.actors.remove(&self.own_id);
        }
        self.own_id = actor.object_id;
        if !actor.name.is_empty() {
            self.own_name = actor.name.clone();
        }
    }

    /// Применяет событие и решает, что отдать внешнему приложению.
    pub fn apply(&mut self, event: WorldEvent, tick_ms: u64) -> Applied {
        let mut applied = Applied::default();
        self.last_event_ms = tick_ms;
        self.revision = self.revision.wrapping_add(1);
        match &event {
            WorldEvent::CharacterSelected { name, object_id } => {
                // Сервер подтвердил выбор персонажа до загрузки мира: имя и
                // идентификатор позволяют сразу связать события с «своим».
                self.set_own(*object_id, name);
            }
            WorldEvent::CharacterInfo { actor } => {
                let is_own = self.is_own_identity(actor.object_id, &actor.name);
                if is_own {
                    self.adopt_own(actor);
                }
                self.upsert_actor(actor.clone());
                if is_own && !self.entered_world {
                    self.entered_world = true;
                    self.set_phase(3);
                    applied.entered_world = true;
                }
            }
            WorldEvent::UserInfo { actor } => {
                // `UserInfo` описывает собственного персонажа. Даже если его
                // объектный ID отличается от подтверждения выбора, это вход
                // в мир: заменяем предварительную запись фактическим объектом.
                let is_own = self.own_id == 0 || self.is_own_identity(actor.object_id, &actor.name);
                if is_own {
                    self.adopt_own(actor);
                    self.upsert_actor(actor.clone());
                    if !self.entered_world {
                        self.entered_world = true;
                        self.set_phase(3);
                        applied.entered_world = true;
                    }
                } else {
                    self.upsert_actor(actor.clone());
                }
            }
            WorldEvent::NpcInfo { actor } => {
                self.upsert_actor(actor.clone());
            }
            WorldEvent::ItemAppeared { actor, .. } => {
                // Предмет на земле виден как объект мира; инвентарь ведётся
                // отдельно через `ItemList` и `InventoryUpdate`.
                self.upsert_actor(actor.clone());
            }
            WorldEvent::NpcDialog { actions, .. } if self.entered_world => {
                self.npc_dialog = Some((self.revision, actions.clone()));
            }
            WorldEvent::Moved { .. } | WorldEvent::MovedToPawn { .. } => {
                // Начало отрезка движения не заменяет подтверждённую позицию.
            }
            WorldEvent::Stopped {
                object_id,
                position,
                heading,
            }
            | WorldEvent::PositionValidated {
                object_id,
                position,
                heading,
            } => {
                if let Some(actor) = self.actors.get_mut(object_id) {
                    actor.position = *position;
                    actor.heading = *heading;
                }
            }
            WorldEvent::Teleported {
                object_id,
                position,
            } => {
                if let Some(actor) = self.actors.get_mut(object_id) {
                    actor.position = *position;
                }
            }
            WorldEvent::Removed { object_id } => {
                self.actors.remove(object_id);
                self.pending_run_modes.remove(object_id);
                self.items.remove(object_id);
                if self.doors.remove(object_id).is_some() {
                    self.doors_revision = self.doors_revision.wrapping_add(1);
                }
                if *object_id == self.own_id && self.entered_world {
                    self.entered_world = false;
                    // Свой объект исчез из мира: клиент вернулся к выбору
                    // персонажа или игровое соединение закрывается. Окончательно
                    // это подтвердит `Logout` или разрыв канала.
                    self.set_phase(2);
                    applied.left_world = true;
                }
            }
            WorldEvent::DoorInfo { object_id, door_id } => {
                let changed = match self.doors.get_mut(object_id) {
                    Some(door) if door.door_id == *door_id => false,
                    Some(door) => {
                        // Объект переиспользован для другой геометрии: прежнее
                        // состояние к ней не относится.
                        door.door_id = *door_id;
                        door.open = None;
                        true
                    }
                    None => {
                        self.doors.insert(
                            *object_id,
                            Door {
                                object_id: *object_id,
                                door_id: *door_id,
                                open: None,
                            },
                        );
                        true
                    }
                };
                if changed {
                    self.doors_revision = self.doors_revision.wrapping_add(1);
                }
            }
            WorldEvent::DoorStatus {
                object_id,
                door_id,
                open,
            } => {
                let changed = match self.doors.get_mut(object_id) {
                    Some(door) => {
                        let mut changed = false;
                        if door.door_id != *door_id {
                            door.door_id = *door_id;
                            changed = true;
                        }
                        if door.open != Some(*open) {
                            door.open = Some(*open);
                            changed = true;
                        }
                        changed
                    }
                    None => {
                        self.doors.insert(
                            *object_id,
                            Door {
                                object_id: *object_id,
                                door_id: *door_id,
                                open: Some(*open),
                            },
                        );
                        true
                    }
                };
                if changed {
                    self.doors_revision = self.doors_revision.wrapping_add(1);
                }
            }
            WorldEvent::Status {
                object_id,
                attributes,
            } => {
                if let Some(actor) = self.actors.get_mut(object_id) {
                    for (attribute, value) in attributes {
                        match *attribute {
                            ATTR_MAX_HP => actor.max_hp = *value,
                            ATTR_CUR_HP => actor.hp = *value,
                            ATTR_MAX_MP => actor.max_mp = *value,
                            ATTR_CUR_MP => actor.mp = *value,
                            ATTR_LEVEL => actor.level = u16::try_from(*value).unwrap_or(u16::MAX),
                            _ => {}
                        }
                    }
                }
            }
            WorldEvent::Die { object_id } => {
                if let Some(actor) = self.actors.get_mut(object_id) {
                    actor.dead = true;
                }
            }
            WorldEvent::Revive { object_id } => {
                if let Some(actor) = self.actors.get_mut(object_id) {
                    actor.dead = false;
                }
            }
            WorldEvent::MoveTypeChanged { object_id, running } => {
                match self.actors.get_mut(object_id) {
                    Some(actor) => actor.running = *running,
                    None => {
                        // Кадр режима может прийти раньше описания объекта.
                        self.pending_run_modes.insert(*object_id, *running);
                    }
                }
            }
            WorldEvent::OwnTargetSelected { target_id, .. } => {
                self.target_id = *target_id;
            }
            WorldEvent::TargetSelected {
                object_id,
                target_id,
                ..
            } => {
                if *object_id == self.own_id {
                    self.target_id = *target_id;
                }
            }
            WorldEvent::TargetUnselected { object_id, .. } => {
                if *object_id == self.own_id {
                    self.target_id = 0;
                }
            }
            WorldEvent::InventoryUpdate { entries } => {
                for entry in entries {
                    match entry.change {
                        InventoryChange::Add | InventoryChange::Modify => {
                            self.items.insert(entry.item.object_id, entry.item.clone());
                        }
                        InventoryChange::Remove => {
                            self.items.remove(&entry.item.object_id);
                        }
                    }
                }
            }
            WorldEvent::ItemList { items } => {
                self.items = items
                    .iter()
                    .cloned()
                    .map(|item| (item.object_id, item))
                    .collect();
            }
            WorldEvent::Logout => {
                if self.entered_world {
                    self.entered_world = false;
                    applied.left_world = true;
                }
                // Клиент вернулся к выбору персонажа; игровое соединение уже
                // закрыто, но процесс и управляющий канал живы.
                self.set_phase(2);
            }
            WorldEvent::Unknown { .. } if !self.forward_unknown => {
                return applied;
            }
            _ => {}
        }
        applied.forward = Some(event);
        applied
    }

    fn upsert_actor(&mut self, actor: Actor) {
        match self.actors.get_mut(&actor.object_id) {
            Some(existing) => {
                // Новый кадр содержит только часть полей (например, `NpcInfo`
                // не сообщает уровень). Пустые значения не должны затирать
                // уже известные.
                if !actor.name.is_empty() {
                    existing.name = actor.name;
                }
                if !actor.title.is_empty() {
                    existing.title = actor.title;
                }
                if actor.level != 0 {
                    existing.level = actor.level;
                }
                existing.position = actor.position;
                existing.heading = actor.heading;
                if actor.max_hp != 0 {
                    existing.max_hp = actor.max_hp;
                }
                if actor.hp != 0 {
                    existing.hp = actor.hp;
                }
                if actor.max_mp != 0 {
                    existing.max_mp = actor.max_mp;
                }
                if actor.mp != 0 {
                    existing.mp = actor.mp;
                }
                existing.pvp_flag = actor.pvp_flag;
                existing.karma = actor.karma;
                existing.dead = actor.dead;
                existing.attackable = actor.attackable;
                // `Unavailable` означает отсутствие надёжно прочитанного
                // признака: он не должен затирать уже известный вид спутника.
                if actor.summon_kind != SummonKind::Unavailable {
                    existing.summon_kind = actor.summon_kind;
                }
                // Режим бега сохраняем: кадры появления его пока не декодируют.
            }
            None => {
                let mut actor = actor;
                if let Some(running) = self.pending_run_modes.remove(&actor.object_id) {
                    actor.running = running;
                }
                self.actors.insert(actor.object_id, actor);
            }
        }
    }

    /// Известные двери сессии в устойчивом порядке объектного ID.
    pub fn door_list(&self) -> Vec<Door> {
        self.doors.values().copied().collect()
    }

    /// Известная дверь по объектному ID.
    pub fn door(&self, object_id: u32) -> Option<Door> {
        self.doors.get(&object_id).copied()
    }

    /// Снимок текущего мира.
    pub fn snapshot(&self, tick_ms: u64) -> WorldSnapshot {
        WorldSnapshot {
            tick_ms,
            phase: self.phase,
            generation: self.generation,
            revision: self.revision,
            own: self.own().cloned(),
            target_id: self.target_id,
            actors: self.actors.values().cloned().collect(),
            items: self.items.values().cloned().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghostline_l2::Position;

    fn user_info(id: u32) -> WorldEvent {
        let mut actor = Actor::new(id, ActorKind::Player);
        actor.name = "Pawn".to_owned();
        actor.position = Position::new(1, 2, 3);
        actor.level = 9;
        actor.max_hp = 200;
        actor.hp = 150;
        WorldEvent::UserInfo { actor }
    }

    #[test]
    fn first_user_info_becomes_own_character_and_enters_world() {
        let mut world = World::default();
        let applied = world.apply(user_info(7), 100);
        assert!(applied.entered_world);
        assert_eq!(world.own_id, 7);
        assert_eq!(world.phase, 3);
        assert_eq!(world.own().unwrap().name, "Pawn");
        assert!(applied.forward.is_some());
    }

    #[test]
    fn summon_kind_survives_partial_refresh_and_clears_on_removal() {
        let mut world = World::default();
        world.apply(user_info(7), 100);
        let mut npc = Actor::new(42, ActorKind::Npc);
        npc.name = "Wolf".to_owned();
        npc.position = Position::new(10, 20, 30);
        npc.summon_kind = SummonKind::Unknown;
        world.apply(WorldEvent::NpcInfo { actor: npc.clone() }, 200);
        assert_eq!(
            world.actors.get(&42).unwrap().summon_kind,
            SummonKind::Unknown
        );

        // Неподтверждённая раскладка не затирает уже известный признак.
        let mut unparsed = npc.clone();
        unparsed.summon_kind = SummonKind::Unavailable;
        unparsed.position = Position::new(11, 20, 30);
        world.apply(WorldEvent::NpcInfo { actor: unparsed }, 300);
        let known = world.actors.get(&42).unwrap();
        assert_eq!(known.summon_kind, SummonKind::Unknown);
        assert_eq!(known.position, Position::new(11, 20, 30));

        // Повторный кадр с явным isSummoned=0 снимает признак спутника.
        let mut plain = npc.clone();
        plain.summon_kind = SummonKind::None;
        world.apply(WorldEvent::NpcInfo { actor: plain }, 400);
        assert_eq!(world.actors.get(&42).unwrap().summon_kind, SummonKind::None);

        // После удаления прежние сведения не переходят к новому объекту с тем же ID.
        world.apply(WorldEvent::Removed { object_id: 42 }, 500);
        assert!(!world.actors.contains_key(&42));
        let mut reappeared = Actor::new(42, ActorKind::Npc);
        reappeared.summon_kind = SummonKind::Unknown;
        world.apply(WorldEvent::NpcInfo { actor: reappeared }, 600);
        assert_eq!(
            world.actors.get(&42).unwrap().summon_kind,
            SummonKind::Unknown
        );
        assert!(world.actors.get(&42).unwrap().name.is_empty());

        // Телепорт сохраняет признак объекта.
        world.apply(
            WorldEvent::Teleported {
                object_id: 42,
                position: Position::new(99, 98, 97),
            },
            700,
        );
        let moved = world.actors.get(&42).unwrap();
        assert_eq!(moved.summon_kind, SummonKind::Unknown);
        assert_eq!(moved.position, Position::new(99, 98, 97));
    }

    #[test]
    fn world_object_id_differs_from_selected_character_id() {
        // Живой прогон: `CharacterSelected` принёс `charId` 0x30b7a, а
        // `UserInfo` описал того же персонажа объектом 0x105fe2c5.
        let mut world = World::default();
        world.set_own(0x0003_0b7a, "Pawn");

        let applied = world.apply(user_info(0x105f_e2c5), 100);

        assert!(applied.entered_world);
        assert_eq!(world.own_id, 0x105f_e2c5);
        assert_eq!(world.phase, 3);
        assert_eq!(world.own().unwrap().position, Position::new(1, 2, 3));
        // Предварительная запись по `charId` не должна остаться фантомом.
        assert!(!world.actors.contains_key(&0x0003_0b7a));
        let snapshot = world.snapshot(101);
        assert_eq!(snapshot.own.expect("свой персонаж").object_id, 0x105f_e2c5);
    }

    #[test]
    fn moved_destination_does_not_replace_confirmed_position() {
        let mut world = World::default();
        world.apply(user_info(7), 1);

        let applied = world.apply(
            WorldEvent::Moved {
                object_id: 7,
                destination: Position::new(10, 20, 30),
            },
            2,
        );

        // Назначение движения не выдаётся за подтверждённое прибытие.
        assert_eq!(world.own().unwrap().position, Position::new(1, 2, 3));
        assert!(matches!(
            applied.forward,
            Some(WorldEvent::Moved { destination, .. }) if destination == Position::new(10, 20, 30)
        ));
    }

    #[test]
    fn stopped_confirms_position_and_heading() {
        let mut world = World::default();
        world.apply(user_info(7), 1);

        world.apply(
            WorldEvent::Stopped {
                object_id: 7,
                position: Position::new(10, 20, 30),
                heading: 42,
            },
            2,
        );

        let own = world.own().unwrap();
        assert_eq!(own.position, Position::new(10, 20, 30));
        assert_eq!(own.heading, 42);
    }

    #[test]
    fn npc_movement_replay_updates_snapshot_only_after_position_validation() {
        use ghostline_l2::server::{ServerEvent, decode_game};
        use ghostline_proto::control::{ControlMessage, SessionEvent};

        let mut world = World::default();
        world.apply(user_info(7), 1);
        let object_id = 0x100b_3453;
        let origin = Position::new(25416, 9688, -3696);
        let destination = Position::new(25512, 9592, -3696);
        let mut npc = Actor::new(object_id, ActorKind::Npc);
        npc.position = origin;
        world.apply(WorldEvent::NpcInfo { actor: npc }, 2);

        let movement_frame = [
            0x1f, 0, 0x01, 0x53, 0x34, 0x0b, 0x10, 0xa8, 0x63, 0, 0, 0x78, 0x25, 0, 0, 0x90, 0xf1,
            0xff, 0xff, 0x48, 0x63, 0, 0, 0xd8, 0x25, 0, 0, 0x90, 0xf1, 0xff, 0xff,
        ];
        let ServerEvent::World(event) = decode_game(&movement_frame).unwrap() else {
            panic!("ожидалось событие мира");
        };
        assert_eq!(
            world.apply(event, 3).forward,
            Some(WorldEvent::Moved {
                object_id,
                destination,
            })
        );
        assert_eq!(world.snapshot(3).actors[1].position, origin);

        let validation_frame = [
            0x17, 0, 0x61, 0x53, 0x34, 0x0b, 0x10, 0xa8, 0x63, 0, 0, 0x78, 0x25, 0, 0, 0x90, 0xf1,
            0xff, 0xff, 0xff, 0xdf, 0, 0,
        ];
        let ServerEvent::World(event) = decode_game(&validation_frame).unwrap() else {
            panic!("ожидалось событие мира");
        };
        let published = world.apply(event, 4).forward.unwrap();
        let message = ControlMessage::SessionEvent {
            session_id: 1,
            revision: world.revision,
            event: SessionEvent::World(published),
        };
        let frame = message.encode_frame(0, 1).unwrap();
        assert_eq!(&frame[26..28], &25_u16.to_le_bytes());
        assert_eq!(
            ControlMessage::decode_frame(&frame).unwrap().1,
            ControlMessage::SessionEvent {
                session_id: 1,
                revision: world.revision,
                event: SessionEvent::World(WorldEvent::PositionValidated {
                    object_id,
                    position: destination,
                    heading: 0xdfff,
                }),
            }
        );
        let snapshot = world.snapshot(4);
        assert_eq!(snapshot.actors[1].position, destination);
        assert_eq!(snapshot.actors[1].heading, 0xdfff);
        assert_eq!(snapshot.own.unwrap().position, Position::new(1, 2, 3));
    }

    #[test]
    fn move_to_pawn_leaves_confirmed_position_and_selection_intact() {
        let mut world = World::default();
        world.apply(user_info(7), 1);
        let event = WorldEvent::MovedToPawn {
            object_id: 7,
            target_id: 8,
            distance: 40,
            origin: Position::new(10, 20, 30),
        };

        assert_eq!(world.apply(event.clone(), 2).forward, Some(event));
        let snapshot = world.snapshot(2);
        assert_eq!(snapshot.own.unwrap().position, Position::new(1, 2, 3));
        assert_eq!(snapshot.target_id, 0);
        assert_eq!(snapshot.actors.len(), 1);
    }

    #[test]
    fn position_validation_updates_own_actor_without_recreating_removed_objects() {
        let mut world = World::default();
        world.apply(user_info(7), 1);
        let own_position = Position::new(10, 20, 30);
        world.apply(
            WorldEvent::PositionValidated {
                object_id: 7,
                position: own_position,
                heading: 42,
            },
            2,
        );

        let npc = Actor::new(8, ActorKind::Npc);
        world.apply(WorldEvent::NpcInfo { actor: npc }, 3);
        world.apply(WorldEvent::Removed { object_id: 8 }, 4);
        world.apply(
            WorldEvent::PositionValidated {
                object_id: 8,
                position: Position::new(40, 50, 60),
                heading: 43,
            },
            5,
        );

        let snapshot = world.snapshot(5);
        let own = snapshot.own.unwrap();
        assert_eq!(own.position, own_position);
        assert_eq!(own.heading, 42);
        assert_eq!(snapshot.actors, vec![own]);
    }

    #[test]
    fn selection_frame_after_world_entry_does_not_replace_own_object() {
        let mut world = World::default();
        world.apply(user_info(7), 1);

        world.set_own(99, "Pawn");

        assert_eq!(world.own_id, 7);
        assert_eq!(world.own().unwrap().object_id, 7);
    }

    #[test]
    fn status_update_maps_known_attributes() {
        let mut world = World::default();
        world.apply(user_info(7), 1);
        world.apply(
            WorldEvent::Status {
                object_id: 7,
                attributes: vec![
                    (0x01, 9),
                    (0x02, 9876),
                    (0x09, 42),
                    (0x0A, 61),
                    (0x0B, 11),
                    (0x0C, 187),
                    (0x0E, 4802),
                    (0x0F, 185947684),
                    (0x7f, 99),
                ],
            },
            2,
        );
        let own = world.own().unwrap();
        assert_eq!(own.hp, 42);
        assert_eq!(own.max_hp, 61);
        assert_eq!(own.mp, 11);
        assert_eq!(own.max_mp, 187);
        assert_eq!(own.level, 9);
    }

    #[test]
    fn item_list_is_replaced_and_inventory_update_applies_changes() {
        let mut world = World::default();
        let item = Item {
            object_id: 10,
            item_id: 57,
            count: 1,
            slot: 0,
            kind: 4,
            equipped: false,
            enchant: 0,
            body_part: 0,
        };
        world.apply(
            WorldEvent::ItemList {
                items: vec![item.clone()],
            },
            1,
        );
        assert_eq!(world.items.len(), 1);
        let mut updated = item.clone();
        updated.count = 5;
        world.apply(
            WorldEvent::InventoryUpdate {
                entries: vec![ghostline_l2::InventoryEntry {
                    change: InventoryChange::Modify,
                    item: updated,
                }],
            },
            2,
        );
        assert_eq!(world.items[&10].count, 5);
        world.apply(
            WorldEvent::InventoryUpdate {
                entries: vec![ghostline_l2::InventoryEntry {
                    change: InventoryChange::Remove,
                    item,
                }],
            },
            3,
        );
        assert!(world.items.is_empty());
    }

    #[test]
    fn unknown_events_are_filtered_unless_enabled() {
        let mut world = World::default();
        let unknown = WorldEvent::Unknown {
            opcode: 0xFE,
            frame: vec![5, 0, 0xFE, 1, 2],
        };
        assert!(world.apply(unknown.clone(), 1).forward.is_none());
        world.forward_unknown = true;
        assert!(world.apply(unknown, 2).forward.is_some());
    }

    #[test]
    fn chat_is_forwarded_without_state_change() {
        let mut world = World::default();
        let applied = world.apply(
            WorldEvent::Chat {
                object_id: 0,
                chat_type: 10,
                name: "Pawn".to_owned(),
                text: "hi".to_owned(),
            },
            9,
        );
        assert!(applied.forward.is_some());
        assert_eq!(world.last_event_ms, 9);
    }

    #[test]
    fn removed_own_character_leaves_world() {
        let mut world = World::default();
        world.apply(user_info(7), 1);
        world.set_phase(3);
        let applied = world.apply(WorldEvent::Removed { object_id: 7 }, 2);
        assert!(applied.left_world);
        assert!(!world.entered_world);
        assert!(world.own().is_none());
        assert_eq!(world.phase, 2);
    }

    #[test]
    fn character_selected_names_own_before_world_load() {
        let mut world = World::default();
        world.apply(
            WorldEvent::CharacterSelected {
                name: "Pawn".to_owned(),
                object_id: 7,
            },
            1,
        );
        assert_eq!(world.own_id, 7);
        assert_eq!(world.own().unwrap().name, "Pawn");
        assert!(!world.entered_world);

        // Свой `CharInfo` приходит раньше `UserInfo` и уже подтверждает мир.
        let mut actor = Actor::new(7, ActorKind::Player);
        actor.name = "Pawn".to_owned();
        let applied = world.apply(WorldEvent::CharacterInfo { actor }, 2);
        assert!(applied.entered_world);
        assert_eq!(world.phase, 3);
    }

    #[test]
    fn logout_publishes_return_to_character_selection() {
        let mut world = World::default();
        world.apply(user_info(7), 1);
        world.apply(
            WorldEvent::OwnTargetSelected {
                target_id: 8,
                color: -3,
            },
            1,
        );
        let applied = world.apply(WorldEvent::Logout, 2);
        assert!(applied.left_world);
        assert!(!world.entered_world);
        assert_eq!(world.phase, 2);
        let snapshot = world.snapshot(2);
        assert_eq!(snapshot.target_id, 0);
        assert!(snapshot.actors.is_empty());
        assert!(snapshot.own.is_none());
        // Повторный `Logout` не создаёт второго события выхода.
        let repeated = world.apply(WorldEvent::Logout, 3);
        assert!(!repeated.left_world);
    }

    #[test]
    fn snapshot_contains_own_actors_and_items() {
        let mut world = World::default();
        world.apply(user_info(7), 1);
        let snapshot = world.snapshot(2);
        assert_eq!(snapshot.own.unwrap().object_id, 7);
        assert_eq!(snapshot.actors.len(), 1);
        assert_eq!(snapshot.phase, 3);
    }

    #[test]
    fn npc_dialog_state_follows_latest_page_and_is_cleared_on_leaving_world() {
        let mut world = World::default();
        world.apply(user_info(7), 1);
        world.apply(
            WorldEvent::NpcDialog {
                dialog_id: 5,
                html: String::new(),
                actions: vec!["npc_270950249_Quest".to_owned()],
            },
            2,
        );
        assert_eq!(world.npc_dialog.as_ref().unwrap().0, world.revision);
        let first_revision = world.revision;
        assert_eq!(
            world.take_npc_dialog_action(first_revision, 1),
            Err(Status::InvalidRequest)
        );
        assert_eq!(
            world.take_npc_dialog_action(first_revision, 0),
            Ok("npc_270950249_Quest".to_owned())
        );
        assert_eq!(
            world.take_npc_dialog_action(first_revision, 0),
            Err(Status::NotReady)
        );
        world.apply(
            WorldEvent::NpcDialog {
                dialog_id: 5,
                html: String::new(),
                actions: Vec::new(),
            },
            3,
        );
        assert_eq!(world.npc_dialog, Some((world.revision, Vec::new())));
        assert_eq!(
            world.take_npc_dialog_action(first_revision, 0),
            Err(Status::NotReady)
        );
        world.apply(WorldEvent::Logout, 4);
        assert!(world.npc_dialog.is_none());
    }

    #[test]
    fn own_target_is_confirmed_without_coordinates_and_only_own_actor_can_clear_it() {
        let mut world = World::default();
        world.apply(user_info(7), 1);
        world.apply(
            WorldEvent::OwnTargetSelected {
                target_id: 8,
                color: -3,
            },
            2,
        );
        world.apply(
            WorldEvent::TargetUnselected {
                object_id: 8,
                position: Position::default(),
            },
            3,
        );
        assert_eq!(world.snapshot(3).target_id, 8);

        world.apply(
            WorldEvent::TargetUnselected {
                object_id: 7,
                position: Position::default(),
            },
            4,
        );
        assert_eq!(world.snapshot(4).target_id, 0);
    }

    #[test]
    fn posture_and_actor_refresh_do_not_overwrite_run_mode() {
        let mut world = World::default();
        world.apply(user_info(7), 1);
        world.apply(
            WorldEvent::MoveTypeChanged {
                object_id: 7,
                running: true,
            },
            2,
        );
        world.apply(
            WorldEvent::WaitTypeChanged {
                object_id: 7,
                wait_type: 0,
                position: Position::new(1, 2, 3),
            },
            3,
        );
        world.apply(user_info(7), 4);
        assert!(world.snapshot(4).own.unwrap().running);
        world.apply(
            WorldEvent::MoveTypeChanged {
                object_id: 7,
                running: false,
            },
            5,
        );
        assert!(!world.snapshot(5).own.unwrap().running);
    }

    #[test]
    fn run_mode_arriving_before_actor_is_applied_on_first_description() {
        // Живой прогон: `MoveTypeChanged` своего объекта пришёл раньше
        // `UserInfo`, когда объекта в модели ещё не было.
        let mut world = World::default();
        world.apply(
            WorldEvent::MoveTypeChanged {
                object_id: 7,
                running: true,
            },
            1,
        );
        assert!(world.actors.is_empty());

        world.apply(user_info(7), 2);

        assert!(world.snapshot(2).own.unwrap().running);
    }

    #[test]
    fn pending_run_mode_is_forgotten_with_removed_object() {
        let mut world = World::default();
        world.apply(
            WorldEvent::MoveTypeChanged {
                object_id: 9,
                running: true,
            },
            1,
        );
        world.apply(WorldEvent::Removed { object_id: 9 }, 2);

        let mut npc = Actor::new(9, ActorKind::Npc);
        npc.name = "Wolf".to_owned();
        world.apply(WorldEvent::NpcInfo { actor: npc }, 3);

        assert!(!world.actors[&9].running);
    }

    #[test]
    fn door_identity_and_state_are_session_scoped() {
        let mut world = World::default();
        world.apply(user_info(7), 1);

        world.apply(
            WorldEvent::DoorInfo {
                object_id: 11,
                door_id: 17_220_008,
            },
            2,
        );
        let known = world.door_list();
        assert_eq!(known.len(), 1);
        assert_eq!(known[0].door_id, 17_220_008);
        assert_eq!(known[0].open, None, "без статуса состояние неизвестно");

        world.apply(
            WorldEvent::DoorStatus {
                object_id: 11,
                door_id: 17_220_008,
                open: false,
            },
            3,
        );
        assert_eq!(world.door_list()[0].open, Some(false));

        // Повторный `DoorInfo` не сбрасывает уже полученное состояние.
        world.apply(
            WorldEvent::DoorInfo {
                object_id: 11,
                door_id: 17_220_008,
            },
            4,
        );
        assert_eq!(world.door_list()[0].open, Some(false));

        world.apply(WorldEvent::Removed { object_id: 11 }, 5);
        assert!(world.door_list().is_empty());

        // При уходе из мира состояния не переносятся в следующий вход.
        world.apply(
            WorldEvent::DoorStatus {
                object_id: 12,
                door_id: 17_220_007,
                open: false,
            },
            6,
        );
        assert_eq!(world.door_list().len(), 1);
        world.set_phase(2);
        assert!(world.door_list().is_empty());
        assert!(world.snapshot(7).actors.is_empty());
    }

    #[test]
    fn doors_revision_changes_only_with_the_door_set() {
        let mut world = World::default();
        world.apply(user_info(7), 1);
        assert_eq!(world.doors_revision, 0);

        // Движение и появление объектов набор дверей не меняют.
        world.apply(
            WorldEvent::Moved {
                object_id: 7,
                destination: Position::new(10, 20, 30),
            },
            2,
        );
        world.apply(
            WorldEvent::NpcInfo {
                actor: Actor::new(20, ActorKind::Npc),
            },
            3,
        );
        assert_eq!(world.doors_revision, 0);

        world.apply(
            WorldEvent::DoorInfo {
                object_id: 11,
                door_id: 17_220_008,
            },
            4,
        );
        assert_eq!(world.doors_revision, 1);

        // Повтор той же геометрии — не изменение.
        world.apply(
            WorldEvent::DoorInfo {
                object_id: 11,
                door_id: 17_220_008,
            },
            5,
        );
        assert_eq!(world.doors_revision, 1);

        world.apply(
            WorldEvent::DoorStatus {
                object_id: 11,
                door_id: 17_220_008,
                open: false,
            },
            6,
        );
        assert_eq!(world.doors_revision, 2);

        // Повтор неизменного состояния — не изменение.
        world.apply(
            WorldEvent::DoorStatus {
                object_id: 11,
                door_id: 17_220_008,
                open: false,
            },
            7,
        );
        assert_eq!(world.doors_revision, 2);

        // Смена геометрии у того же объекта — изменение.
        world.apply(
            WorldEvent::DoorStatus {
                object_id: 11,
                door_id: 17_220_007,
                open: false,
            },
            8,
        );
        assert_eq!(world.doors_revision, 3);

        world.apply(WorldEvent::Removed { object_id: 11 }, 9);
        assert_eq!(world.doors_revision, 4);
        // Пустой набор после удаления последней двери отличается от отказа и
        // доступен отдельным списком.
        assert!(world.door_list().is_empty());
        assert!(world.door(11).is_none());
        // Повторное удаление уже отсутствующей двери — не изменение.
        world.apply(WorldEvent::Removed { object_id: 11 }, 10);
        assert_eq!(world.doors_revision, 4);

        world.apply(
            WorldEvent::DoorInfo {
                object_id: 12,
                door_id: 17_220_006,
            },
            11,
        );
        assert_eq!(world.doors_revision, 5);
        world.set_phase(2);
        assert_eq!(world.doors_revision, 0);
    }

    #[test]
    fn revision_grows_with_every_change_and_reaches_snapshot() {
        let mut world = World::default();
        assert_eq!(world.revision, 0);
        let before = world.revision;
        world.apply(user_info(7), 1);
        assert!(world.revision > before, "событие должно менять ревизию");
        let applied = world.revision;
        // Повторный вход в мир не меняет стадию, но событие всё равно
        // относится к новой ревизии: приложение отличит его от снимка.
        world.apply(user_info(7), 2);
        assert!(world.revision > applied);
        let snapshot = world.snapshot(3);
        assert_eq!(snapshot.revision, world.revision);
        assert_eq!(snapshot.generation, world.generation);
        // Стадия меняется — возрастает и поколение состояния.
        world.set_phase(2);
        assert_eq!(world.generation, snapshot.generation + 1);
        assert!(world.revision > snapshot.revision);
    }
}
