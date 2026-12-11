//! Накопление состояния мира из потока серверных событий.
//!
//! Кодек сообщает факты, а [`World`] поддерживает актуальную картину: кто мой
//! персонаж, где находятся объекты, что в инвентаре. Снимок мира отдаётся
//! внешнему приложению по запросу и не требует повторного разбора пакетов.

use ghostline_l2::{Actor, ActorKind, InventoryChange, Item, WorldEvent};
use ghostline_proto::control::WorldSnapshot;
use std::collections::BTreeMap;

/// Идентификаторы атрибутов `StatusUpdate` (Interlude).
pub const ATTR_MAX_HP: u32 = 0x01;
pub const ATTR_MAX_MP: u32 = 0x02;
pub const ATTR_CUR_HP: u32 = 0x09;
pub const ATTR_CUR_MP: u32 = 0x0A;
pub const ATTR_LEVEL: u32 = 0x0F;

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
#[derive(Debug, Clone)]
pub struct World {
    pub phase: u8,
    pub generation: u32,
    /// Ревизия модели: возрастает при каждом изменении, включая события,
    /// не попавшие в наружу из-за фильтров. Приращение не обязано быть
    /// единичным: одно серверное событие может менять несколько полей.
    pub revision: u32,
    pub own_id: u32,
    pub target_id: u32,
    pub actors: BTreeMap<u32, Actor>,
    pub items: BTreeMap<u32, Item>,
    pub entered_world: bool,
    pub last_event_ms: u64,
    pub forward_unknown: bool,
}

impl Default for World {
    fn default() -> Self {
        Self {
            phase: 0,
            generation: 0,
            revision: 0,
            own_id: 0,
            target_id: 0,
            actors: BTreeMap::new(),
            items: BTreeMap::new(),
            entered_world: false,
            last_event_ms: 0,
            forward_unknown: false,
        }
    }
}

impl World {
    /// Запоминает выбранного персонажа до первого пакета мира.
    pub fn set_own(&mut self, object_id: u32, name: &str) {
        self.own_id = object_id;
        self.revision = self.revision.wrapping_add(1);
        let actor = self
            .actors
            .entry(object_id)
            .or_insert_with(|| Actor::new(object_id, ActorKind::Player));
        if actor.name.is_empty() {
            actor.name = name.to_owned();
        }
    }

    pub fn set_phase(&mut self, phase: u8) {
        if self.phase != phase {
            self.phase = phase;
            self.generation = self.generation.wrapping_add(1);
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn own(&self) -> Option<&Actor> {
        self.actors.get(&self.own_id)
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
                self.upsert_actor(actor.clone());
                if actor.object_id == self.own_id && self.own_id != 0 && !self.entered_world {
                    self.entered_world = true;
                    self.set_phase(3);
                    applied.entered_world = true;
                }
            }
            WorldEvent::UserInfo { actor } => {
                if self.own_id == 0 {
                    self.own_id = actor.object_id;
                }
                self.upsert_actor(actor.clone());
                if actor.object_id == self.own_id && !self.entered_world {
                    self.entered_world = true;
                    self.set_phase(3);
                    applied.entered_world = true;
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
            WorldEvent::Moved {
                object_id,
                position,
            } => {
                if let Some(actor) = self.actors.get_mut(object_id) {
                    actor.position = *position;
                }
            }
            WorldEvent::Stopped {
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
                self.items.remove(object_id);
                if *object_id == self.own_id && self.entered_world {
                    self.entered_world = false;
                    // Свой объект исчез из мира: клиент вернулся к выбору
                    // персонажа или игровое соединение закрывается. Окончательно
                    // это подтвердит `Logout` или разрыв канала.
                    self.set_phase(2);
                    applied.left_world = true;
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
            WorldEvent::WaitTypeChanged { object_id, .. } => {
                if let Some(actor) = self.actors.get_mut(object_id) {
                    actor.running = false;
                }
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
            WorldEvent::Unknown { .. } => {
                if !self.forward_unknown {
                    return applied;
                }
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
                existing.running = actor.running;
                existing.attackable = actor.attackable;
            }
            None => {
                self.actors.insert(actor.object_id, actor);
            }
        }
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
    fn status_update_maps_known_attributes() {
        let mut world = World::default();
        world.apply(user_info(7), 1);
        world.apply(
            WorldEvent::Status {
                object_id: 7,
                attributes: vec![
                    (ATTR_CUR_HP, 42),
                    (ATTR_MAX_HP, 500),
                    (ATTR_CUR_MP, 11),
                    (ATTR_LEVEL, 20),
                    (0x7f, 99),
                ],
            },
            2,
        );
        let own = world.own().unwrap();
        assert_eq!(own.hp, 42);
        assert_eq!(own.max_hp, 500);
        assert_eq!(own.mp, 11);
        assert_eq!(own.level, 20);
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
        let applied = world.apply(WorldEvent::Logout, 2);
        assert!(applied.left_world);
        assert!(!world.entered_world);
        assert_eq!(world.phase, 2);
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
