//! Накопление состояния мира из потока серверных событий.
//!
//! Кодек сообщает факты, а [`World`] поддерживает актуальную картину: кто мой
//! персонаж, где находятся объекты, что в инвентаре. Снимок мира отдаётся
//! внешнему приложению по запросу и не требует повторного разбора пакетов.

use ghostline_l2::{
    Actor, ActorKind, Door, InventoryChange, Item, PartyMember, SummonKind, WorldEvent,
};
use ghostline_proto::control::{PartyState, Status, WorldSnapshot};
use std::collections::BTreeMap;

/// Идентификаторы атрибутов `StatusUpdate` (Interlude).
pub const ATTR_LEVEL: u32 = 0x01;
pub const ATTR_CUR_HP: u32 = 0x09;
pub const ATTR_MAX_HP: u32 = 0x0A;
pub const ATTR_CUR_MP: u32 = 0x0B;
pub const ATTR_MAX_MP: u32 = 0x0C;
pub const ATTR_CUR_CP: u32 = 0x21;
pub const ATTR_MAX_CP: u32 = 0x22;

/// Публичное состояние игровой группы на момент снимка.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PartyView {
    pub state: PartyState,
    pub leader_id: u32,
    pub distribution: u32,
    pub own_included: bool,
    pub members: Vec<PartyMember>,
    pub party_revision: u32,
}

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
    /// Ревизия состава игровой группы в пределах текущего поколения.
    ///
    /// Начинается с нуля при смене поколения и растёт при изменении
    /// состояния группы, лидера, режима распределения или состава участников.
    pub party_revision: u32,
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
    /// Состояние игровой группы (`Unknown` до первых кадров `0x4E`–`0x52`).
    party_state: PartyState,
    party_members: BTreeMap<u32, PartyMember>,
    party_leader_id: u32,
    party_distribution: u32,
    /// Запрет подсказок лидера из частичного `0x4F` до следующего полного
    /// `0x4E`. Включается после расхождения с подтверждённым лидером или
    /// удаления лидера: частичный кадр не должен молча менять или возвращать
    /// права.
    party_leader_hints_blocked: bool,
    /// ID записи собственного персонажа, синтезированной агентом, если
    /// сервер исключил его из списка `PartySmallWindowAll`/`Add`.
    party_synthetic_own: Option<u32>,
    pub entered_world: bool,
    pub last_event_ms: u64,
    pub forward_unknown: bool,
    /// Следующий номер появления объекта в текущем поколении мира.
    next_actor_incarnation: u32,
    npc_dialog: Option<(u32, Vec<String>)>,
}

/// Выдаёт следующий ненулевой номер появления объекта в поколении.
fn next_actor_incarnation(next: &mut u32) -> u32 {
    *next = next.wrapping_add(1);
    if *next == 0 {
        *next = 1;
    }
    *next
}

/// Назначает новую инкарнацию и обнуляет ревизию позиции.
///
/// `incarnation = 0` зарезервирован для незаполненного значения: так выглядит
/// предварительная запись до первого кадра мира и объекты вне агента.
fn assign_actor_incarnation(next: &mut u32, actor: &mut Actor) {
    actor.incarnation = next_actor_incarnation(next);
    actor.position_revision = 0;
    actor.position_tick_ms = 0;
}

/// Отмечает подтверждённую сервером позицию объекта.
///
/// Ревизия считается внутри инкарнации: при первом появлении она равна `1`,
/// затем растёт на каждом подтверждающем событии этого объекта. Ноль не
/// выдаётся за ревизию, даже при переполнении счётчика.
fn confirm_actor_position(next: &mut u32, actor: &mut Actor, tick_ms: u64) {
    if actor.incarnation == 0 {
        assign_actor_incarnation(next, actor);
    }
    actor.position_revision = actor.position_revision.wrapping_add(1);
    if actor.position_revision == 0 {
        actor.position_revision = 1;
    }
    actor.position_tick_ms = tick_ms;
}

impl World {
    /// Запоминает выбранного персонажа до первого пакета мира.
    ///
    /// Идентификатор из подтверждения выбора — предварительный: некоторые
    /// серверы выдают в мире другой объектный ID. После появления персонажа
    /// запись уточняется по имени, а повторный служебный кадр выбора не
    /// подменяет уже подтверждённый объект.
    pub fn set_own(&mut self, object_id: u32, name: &str) {
        let party_before = self.party_view();
        self.set_own_inner(object_id, name);
        if self.party_view() != party_before {
            self.party_revision = self.party_revision.wrapping_add(1);
        }
    }

    fn set_own_inner(&mut self, object_id: u32, name: &str) {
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
        self.sync_party_own();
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
                self.next_actor_incarnation = 0;
            }
            self.phase = phase;
            self.generation = self.generation.wrapping_add(1);
            self.revision = self.revision.wrapping_add(1);
            // Каждое поколение начинает набор дверей и группу заново.
            self.doors_revision = 0;
            self.reset_party();
        }
    }

    fn reset_party(&mut self) {
        self.party_state = PartyState::Unknown;
        self.party_members.clear();
        self.party_leader_id = 0;
        self.party_distribution = 0;
        self.party_leader_hints_blocked = false;
        self.party_synthetic_own = None;
        self.party_revision = 0;
    }

    fn clear_party(&mut self, state: PartyState) {
        self.party_state = state;
        self.party_members.clear();
        self.party_leader_id = 0;
        self.party_distribution = 0;
        self.party_leader_hints_blocked = false;
        self.party_synthetic_own = None;
    }

    fn is_own_party_member(&self, member: &PartyMember) -> bool {
        (self.own_id != 0 && member.object_id == self.own_id)
            || (!self.own_name.is_empty()
                && !member.name.is_empty()
                && member.name.eq_ignore_ascii_case(&self.own_name))
    }

    fn own_party_member(&self) -> Option<PartyMember> {
        if self.own_id == 0 {
            return None;
        }
        let actor = self.actors.get(&self.own_id);
        let name = actor
            .map(|actor| actor.name.clone())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| self.own_name.clone());
        Some(PartyMember {
            object_id: self.own_id,
            name,
            cp: actor.and_then(|actor| actor.cp),
            max_cp: actor.and_then(|actor| actor.max_cp),
            hp: actor.map_or(0, |actor| actor.hp),
            max_hp: actor.map_or(0, |actor| actor.max_hp),
            mp: actor.map_or(0, |actor| actor.mp),
            max_mp: actor.map_or(0, |actor| actor.max_mp),
            level: actor.map_or(0, |actor| u32::from(actor.level)),
            class_id: actor.and_then(|actor| actor.class_id),
        })
    }

    /// Пересобирает синтезированную запись собственного персонажа.
    ///
    /// Некоторые серверы исключают получателя из `0x4E`/`0x4F`; без этой
    /// записи состав группы казался бы неполным. Запись из серверного кадра
    /// всегда приоритетнее и не подменяется.
    fn sync_party_own(&mut self) {
        if self.party_state != PartyState::Active {
            return;
        }
        if let Some(id) = self.party_synthetic_own.take() {
            self.party_members.remove(&id);
        }
        if self
            .party_members
            .values()
            .any(|member| self.is_own_party_member(member))
        {
            return;
        }
        if let Some(member) = self.own_party_member() {
            let id = member.object_id;
            self.party_members.insert(id, member);
            self.party_synthetic_own = Some(id);
        }
    }

    fn upsert_party_member(&mut self, member: &PartyMember) {
        let is_own = self.is_own_party_member(member);
        if is_own {
            if let Some(id) = self.party_synthetic_own.take()
                && id != member.object_id
            {
                self.party_members.remove(&id);
            }
        }
        self.party_members.insert(member.object_id, member.clone());
        self.sync_party_own();
    }

    /// Публичное состояние группы в устойчивом порядке `object_id`.
    pub fn party_view(&self) -> PartyView {
        let members: Vec<PartyMember> = self.party_members.values().cloned().collect();
        let own_included = self.party_state == PartyState::Active
            && members
                .iter()
                .any(|member| self.is_own_party_member(member));
        PartyView {
            state: self.party_state,
            leader_id: self.party_leader_id,
            distribution: self.party_distribution,
            own_included,
            members,
            party_revision: self.party_revision,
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
        let party_generation = self.generation;
        let party_before = self.party_view();
        self.last_event_ms = tick_ms;
        self.revision = self.revision.wrapping_add(1);
        match &event {
            WorldEvent::CharacterSelected { name, object_id } => {
                // Сервер подтвердил выбор персонажа до загрузки мира: имя и
                // идентификатор позволяют сразу связать события с «своим».
                self.set_own_inner(*object_id, name);
            }
            WorldEvent::CharacterInfo { actor } => {
                let is_own = self.is_own_identity(actor.object_id, &actor.name);
                if is_own {
                    self.adopt_own(actor);
                }
                self.upsert_actor(actor.clone(), tick_ms);
                if is_own {
                    self.sync_party_own();
                    if !self.entered_world {
                        self.entered_world = true;
                        self.set_phase(3);
                        applied.entered_world = true;
                    }
                }
            }
            WorldEvent::UserInfo { actor } => {
                // `UserInfo` описывает собственного персонажа. Даже если его
                // объектный ID отличается от подтверждения выбора, это вход
                // в мир: заменяем предварительную запись фактическим объектом.
                let is_own = self.own_id == 0 || self.is_own_identity(actor.object_id, &actor.name);
                if is_own {
                    self.adopt_own(actor);
                    self.upsert_actor(actor.clone(), tick_ms);
                    self.sync_party_own();
                    if !self.entered_world {
                        self.entered_world = true;
                        self.set_phase(3);
                        applied.entered_world = true;
                    }
                } else {
                    self.upsert_actor(actor.clone(), tick_ms);
                }
            }
            WorldEvent::NpcInfo { actor } => {
                self.upsert_actor(actor.clone(), tick_ms);
            }
            WorldEvent::ItemAppeared { actor, .. } => {
                // Предмет на земле виден как объект мира; инвентарь ведётся
                // отдельно через `ItemList` и `InventoryUpdate`.
                self.upsert_actor(actor.clone(), tick_ms);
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
                    confirm_actor_position(&mut self.next_actor_incarnation, actor, tick_ms);
                }
            }
            WorldEvent::Teleported {
                object_id,
                position,
            } => {
                if let Some(actor) = self.actors.get_mut(object_id) {
                    actor.position = *position;
                    confirm_actor_position(&mut self.next_actor_incarnation, actor, tick_ms);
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
            WorldEvent::PartyAll {
                leader_id,
                distribution,
                members,
            } => {
                self.party_state = PartyState::Active;
                self.party_leader_id = *leader_id;
                self.party_distribution = *distribution;
                self.party_leader_hints_blocked = false;
                self.party_members.clear();
                for member in members {
                    self.party_members.insert(member.object_id, member.clone());
                }
                self.party_synthetic_own = None;
                self.sync_party_own();
            }
            WorldEvent::PartyAdd {
                member,
                leader_hint,
            } => {
                self.party_state = PartyState::Active;
                // Полный `0x4E` всегда приоритетнее. Подсказка `0x4F`
                // подтверждена только для распределения `0`; при
                // расхождении с уже известным лидером частичный кадр не
                // меняет роль, а сбрасывает её и блокирует дальнейшие
                // подсказки до полного снимка.
                if let Some(leader_id) = *leader_hint
                    && !self.party_leader_hints_blocked
                {
                    if self.party_distribution != 0 {
                        // Подсказка приходит только при втором слове `0`,
                        // значит подтверждённый ранее режим противоречит
                        // частичному кадру: лидера не меняем, а снимаем до
                        // полного снимка.
                        self.party_leader_id = 0;
                        self.party_leader_hints_blocked = true;
                    } else if self.party_leader_id == 0 {
                        self.party_leader_id = leader_id;
                    } else if self.party_leader_id != leader_id {
                        self.party_leader_id = 0;
                        self.party_leader_hints_blocked = true;
                    }
                }
                self.upsert_party_member(member);
            }
            WorldEvent::PartyMemberUpdate { member } => {
                // Частичное обновление не создаёт группу из неизвестности.
                if self.party_state == PartyState::Active {
                    self.upsert_party_member(member);
                }
            }
            WorldEvent::PartyDeleted { object_id, name } => {
                let own = (self.own_id != 0 && *object_id == self.own_id)
                    || (!self.own_name.is_empty()
                        && !name.is_empty()
                        && name.eq_ignore_ascii_case(&self.own_name));
                if own {
                    self.clear_party(PartyState::None);
                } else if self.party_state == PartyState::Active {
                    let removed = if self.party_members.remove(object_id).is_some() {
                        Some(*object_id)
                    } else {
                        self.party_members
                            .iter()
                            .find(|(_, member)| {
                                !name.is_empty() && member.name.eq_ignore_ascii_case(name)
                            })
                            .map(|(id, _)| *id)
                    };
                    if let Some(id) = removed {
                        if self.party_leader_id == id {
                            // Прежний лидер покинул группу; нового не угадываем
                            // до следующего полного снимка `0x4E`.
                            self.party_leader_id = 0;
                            self.party_leader_hints_blocked = true;
                        }
                        self.party_members.remove(&id);
                    }
                    self.sync_party_own();
                }
            }
            WorldEvent::PartyCleared => {
                self.clear_party(PartyState::None);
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
                            ATTR_CUR_CP => actor.cp = Some(*value),
                            ATTR_MAX_CP => actor.max_cp = Some(*value),
                            ATTR_LEVEL => actor.level = u16::try_from(*value).unwrap_or(u16::MAX),
                            _ => {}
                        }
                    }
                }
                if *object_id == self.own_id {
                    self.sync_party_own();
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
        if self.generation == party_generation && self.party_view() != party_before {
            self.party_revision = self.party_revision.wrapping_add(1);
        }
        applied.forward = Some(event);
        applied
    }

    fn upsert_actor(&mut self, actor: Actor, tick_ms: u64) {
        let mut next = self.next_actor_incarnation;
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
                // `None` означает отсутствие подтверждённого значения в этом
                // кадре и не затирает прежнее. `Some(0)` — действительный ноль
                // (например, нулевые CP или Human Fighter).
                if actor.cp.is_some() {
                    existing.cp = actor.cp;
                }
                if actor.max_cp.is_some() {
                    existing.max_cp = actor.max_cp;
                }
                if actor.class_id.is_some() {
                    existing.class_id = actor.class_id;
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
                // Появление и полное обновление содержит подтверждённую
                // позицию; предварительная запись из выбора персонажа до
                // первого кадра мира (`incarnation = 0`) становится реальной.
                confirm_actor_position(&mut next, existing, tick_ms);
                // Режим бега сохраняем: кадры появления его пока не декодируют.
            }
            None => {
                let mut actor = actor;
                if let Some(running) = self.pending_run_modes.remove(&actor.object_id) {
                    actor.running = running;
                }
                assign_actor_incarnation(&mut next, &mut actor);
                confirm_actor_position(&mut next, &mut actor, tick_ms);
                self.actors.insert(actor.object_id, actor);
            }
        }
        self.next_actor_incarnation = next;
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

    fn party_member(id: u32, name: &str) -> PartyMember {
        PartyMember {
            object_id: id,
            name: name.to_owned(),
            cp: Some(100),
            max_cp: Some(100),
            hp: 200,
            max_hp: 200,
            mp: 50,
            max_mp: 50,
            level: 20,
            class_id: Some(1),
        }
    }

    #[test]
    fn party_state_distinguishes_unknown_none_and_active() {
        let mut world = World::default();
        assert_eq!(world.party_view().state, PartyState::Unknown);

        world.apply(user_info(7), 100);
        // Частичное обновление или удаление без известного состава не делают
        // группу «активной» с неполным списком.
        world.apply(
            WorldEvent::PartyMemberUpdate {
                member: party_member(8, "Other"),
            },
            120,
        );
        assert_eq!(world.party_view().state, PartyState::Unknown);
        world.apply(
            WorldEvent::PartyDeleted {
                object_id: 8,
                name: "Other".to_owned(),
            },
            140,
        );
        assert_eq!(world.party_view().state, PartyState::Unknown);

        // Полный снимок без собственного персонажа: агент дополняет его сам.
        world.apply(
            WorldEvent::PartyAll {
                leader_id: 8,
                distribution: 1,
                members: vec![party_member(8, "Other")],
            },
            200,
        );
        let view = world.party_view();
        assert_eq!(view.state, PartyState::Active);
        assert_eq!(view.leader_id, 8);
        assert_eq!(view.distribution, 1);
        assert!(view.own_included);
        assert_eq!(view.members.len(), 2);
        assert_eq!(view.members[0].object_id, 7);
        assert_eq!(view.members[0].name, "Pawn");
        assert_eq!(view.members[0].hp, 150);
        assert_eq!(view.members[0].max_hp, 200);
        assert_eq!(view.members[1].object_id, 8);
        assert_eq!(view.party_revision, 1);

        // Участник добавляется без дублей; повтор того же кадра не меняет
        // ревизию.
        let third = party_member(9, "Third");
        world.apply(
            WorldEvent::PartyAdd {
                member: third.clone(),
                leader_hint: None,
            },
            300,
        );
        assert_eq!(world.party_view().members.len(), 3);
        assert_eq!(world.party_view().party_revision, 2);
        world.apply(
            WorldEvent::PartyAdd {
                member: third,
                leader_hint: None,
            },
            400,
        );
        assert_eq!(world.party_view().members.len(), 3);
        assert_eq!(world.party_view().party_revision, 2);

        // Частичное обновление меняет данные участника, а не состав.
        let mut updated = party_member(9, "Third");
        updated.hp = 10;
        world.apply(
            WorldEvent::PartyMemberUpdate {
                member: updated.clone(),
            },
            500,
        );
        let view = world.party_view();
        assert_eq!(view.members.len(), 3);
        assert_eq!(
            view.members
                .iter()
                .find(|member| member.object_id == 9)
                .unwrap()
                .hp,
            10
        );
        assert_eq!(view.party_revision, 3);

        // Смена лидера приходит полным снимком `0x4E`; собственный персонаж
        // теперь приходит от сервера и заменяет синтезированную запись.
        let mut own = party_member(7, "Pawn");
        own.hp = 160;
        world.apply(
            WorldEvent::PartyAll {
                leader_id: 9,
                distribution: 2,
                members: vec![own, party_member(8, "Other"), updated],
            },
            600,
        );
        let view = world.party_view();
        assert_eq!(view.leader_id, 9);
        assert_eq!(view.distribution, 2);
        assert_eq!(view.members.len(), 3);
        assert_eq!(
            view.members
                .iter()
                .find(|member| member.object_id == 7)
                .unwrap()
                .hp,
            160
        );
        assert_eq!(view.party_revision, 4);

        // Удаление лидера не угадывает нового лидера до полного снимка.
        world.apply(
            WorldEvent::PartyDeleted {
                object_id: 9,
                name: "Third".to_owned(),
            },
            700,
        );
        let view = world.party_view();
        assert_eq!(view.leader_id, 0);
        assert_eq!(view.members.len(), 2);
        assert_eq!(view.party_revision, 5);

        // Выход собственного персонажа означает подтверждённое отсутствие
        // группы, а не неизвестность.
        world.apply(
            WorldEvent::PartyDeleted {
                object_id: 7,
                name: "Pawn".to_owned(),
            },
            800,
        );
        let view = world.party_view();
        assert_eq!(view.state, PartyState::None);
        assert!(view.members.is_empty());
        assert!(!view.own_included);
        assert_eq!(view.party_revision, 6);

        // Роспуск группы также даёт подтверждённое отсутствие.
        world.apply(
            WorldEvent::PartyAll {
                leader_id: 8,
                distribution: 0,
                members: vec![party_member(8, "Other")],
            },
            900,
        );
        assert_eq!(world.party_view().state, PartyState::Active);
        world.apply(WorldEvent::PartyCleared, 1_000);
        let view = world.party_view();
        assert_eq!(view.state, PartyState::None);
        assert!(view.members.is_empty());
        assert_eq!(view.party_revision, 8, "снимок и очистка — два изменения");

        // Повтор после уже подтверждённой очистки ревизию не двигает.
        world.apply(WorldEvent::PartyCleared, 1_100);
        assert_eq!(world.party_view().party_revision, 8);
    }

    #[test]
    fn party_add_leader_hint_prefers_snapshot_and_blocks_on_conflict() {
        let mut world = World::default();
        world.apply(user_info(7), 100);

        // Первая группа приходит частичным `0x4F` с подтверждённой
        // раскладкой: подсказка задаёт лидера, пока полного `0x4E` не было.
        world.apply(
            WorldEvent::PartyAdd {
                member: party_member(8, "Other"),
                leader_hint: Some(8),
            },
            200,
        );
        let view = world.party_view();
        assert_eq!(view.state, PartyState::Active);
        assert_eq!(view.leader_id, 8);
        assert_eq!(view.distribution, 0);
        assert!(view.own_included);
        assert_eq!(view.party_revision, 1);

        // Совпадающая подсказка не меняет роль и ревизию без нового
        // участника.
        world.apply(
            WorldEvent::PartyAdd {
                member: party_member(8, "Other"),
                leader_hint: Some(8),
            },
            300,
        );
        assert_eq!(world.party_view().leader_id, 8);
        assert_eq!(world.party_view().party_revision, 1);

        // Полный снимок приоритетнее и заменяет лидера и распределение.
        world.apply(
            WorldEvent::PartyAll {
                leader_id: 9,
                distribution: 2,
                members: vec![party_member(8, "Other"), party_member(9, "Leader")],
            },
            400,
        );
        let view = world.party_view();
        assert_eq!(view.leader_id, 9);
        assert_eq!(view.distribution, 2);
        assert_eq!(view.party_revision, 2);

        // Расхождение частичного кадра с подтверждённым лидером не меняет
        // роль, а сбрасывает её и блокирует подсказки до полного `0x4E`.
        world.apply(
            WorldEvent::PartyAdd {
                member: party_member(10, "Third"),
                leader_hint: Some(8),
            },
            500,
        );
        let view = world.party_view();
        assert_eq!(view.leader_id, 0);
        assert_eq!(view.members.len(), 4);
        assert_eq!(view.party_revision, 3);

        // Следующая подсказка, даже совпадающая с прежним снимком,
        // игнорируется до полного снимка.
        world.apply(
            WorldEvent::PartyAdd {
                member: party_member(11, "Fourth"),
                leader_hint: Some(9),
            },
            600,
        );
        let view = world.party_view();
        assert_eq!(view.leader_id, 0);
        assert_eq!(view.members.len(), 5);
        assert_eq!(view.party_revision, 4);

        // Новый полный снимок снимает блокировку и снова задаёт лидера.
        world.apply(
            WorldEvent::PartyAll {
                leader_id: 9,
                distribution: 0,
                members: vec![party_member(8, "Other"), party_member(9, "Leader")],
            },
            700,
        );
        assert_eq!(world.party_view().leader_id, 9);

        // После удаления лидера `0x51` подсказки `0x4F` не назначают
        // нового лидера до полного снимка.
        world.apply(
            WorldEvent::PartyDeleted {
                object_id: 9,
                name: "Leader".to_owned(),
            },
            800,
        );
        assert_eq!(world.party_view().leader_id, 0);
        world.apply(
            WorldEvent::PartyAdd {
                member: party_member(12, "Fifth"),
                leader_hint: Some(8),
            },
            900,
        );
        assert_eq!(world.party_view().leader_id, 0);
        world.apply(
            WorldEvent::PartyAll {
                leader_id: 8,
                distribution: 0,
                members: vec![party_member(8, "Other")],
            },
            1_000,
        );
        assert_eq!(world.party_view().leader_id, 8);
    }

    #[test]
    fn party_add_without_hint_keeps_leader_unknown_until_snapshot() {
        let mut world = World::default();
        world.apply(
            WorldEvent::PartyAdd {
                member: party_member(8, "Other"),
                leader_hint: None,
            },
            100,
        );
        let view = world.party_view();
        assert_eq!(view.state, PartyState::Active);
        assert_eq!(view.leader_id, 0);
        assert_eq!(view.distribution, 0);
        assert_eq!(view.party_revision, 1);
    }

    #[test]
    fn party_resets_to_unknown_on_phase_change_without_duplicates() {
        let mut world = World::default();
        world.apply(user_info(7), 100);
        world.apply(
            WorldEvent::PartyAll {
                leader_id: 8,
                distribution: 0,
                members: vec![party_member(8, "Other")],
            },
            200,
        );
        assert_eq!(world.party_view().state, PartyState::Active);
        assert_eq!(world.party_view().party_revision, 1);

        // Смена стадии и новое поколение: группа снова неизвестна, ревизия
        // состава обнуляется.
        world.set_phase(2);
        let view = world.party_view();
        assert_eq!(view.state, PartyState::Unknown);
        assert!(view.members.is_empty());
        assert_eq!(view.party_revision, 0);

        // Возврат в мир и повторный снимок не дают дублей.
        world.apply(user_info(7), 300);
        world.apply(
            WorldEvent::PartyAdd {
                member: party_member(8, "Other"),
                leader_hint: None,
            },
            400,
        );
        let view = world.party_view();
        assert_eq!(view.state, PartyState::Active);
        assert_eq!(view.members.len(), 2);
        assert_eq!(view.party_revision, 1);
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

    #[test]
    fn status_update_applies_cp_and_max_cp_including_zero() {
        let mut world = World::default();
        world.apply(user_info(7), 1);
        world.apply(
            WorldEvent::Status {
                object_id: 7,
                attributes: vec![(ATTR_CUR_CP, 94), (ATTR_MAX_CP, 200)],
            },
            2,
        );
        let own = world.own().unwrap();
        assert_eq!(own.cp, Some(94));
        assert_eq!(own.max_cp, Some(200));

        // Действительный ноль CP — подтверждённое значение, а не отсутствие.
        world.apply(
            WorldEvent::Status {
                object_id: 7,
                attributes: vec![(ATTR_CUR_CP, 0)],
            },
            3,
        );
        let own = world.own().unwrap();
        assert_eq!(own.cp, Some(0));
        assert_eq!(own.max_cp, Some(200));
    }

    #[test]
    fn actor_cp_and_class_merge_preserves_presence() {
        let mut world = World::default();
        let mut first = Actor::new(7, ActorKind::Player);
        first.name = "Pawn".to_owned();
        first.position = Position::new(1, 2, 3);
        first.hp = 150;
        first.cp = Some(0);
        first.max_cp = Some(591);
        first.class_id = Some(0);
        world.apply(WorldEvent::UserInfo { actor: first }, 1);
        let own = world.own().unwrap();
        assert_eq!(own.cp, Some(0));
        assert_eq!(own.max_cp, Some(591));
        assert_eq!(own.class_id, Some(0));

        // Частичный кадр без новых полей не стирает подтверждённые значения.
        world.apply(user_info(7), 2);
        let own = world.own().unwrap();
        assert_eq!(own.cp, Some(0));
        assert_eq!(own.max_cp, Some(591));
        assert_eq!(own.class_id, Some(0));

        // Новое подтверждённое значение заменяет прежнее.
        let mut next = Actor::new(7, ActorKind::Player);
        next.name = "Pawn".to_owned();
        next.cp = Some(42);
        next.max_cp = Some(591);
        next.class_id = Some(38);
        world.apply(WorldEvent::UserInfo { actor: next }, 3);
        let own = world.own().unwrap();
        assert_eq!(own.cp, Some(42));
        assert_eq!(own.class_id, Some(38));
    }

    #[test]
    fn own_synthetic_party_member_preserves_unknown_and_confirmed_zero() {
        let mut world = World::default();
        world.apply(user_info(7), 1);
        world.apply(
            WorldEvent::PartyAll {
                leader_id: 8,
                distribution: 0,
                members: vec![party_member(8, "Other")],
            },
            2,
        );
        let view = world.party_view();
        let own = view
            .members
            .iter()
            .find(|member| member.object_id == 7)
            .unwrap();
        assert_eq!(own.cp, None);
        assert_eq!(own.max_cp, None);
        assert_eq!(own.class_id, None);

        world.apply(
            WorldEvent::Status {
                object_id: 7,
                attributes: vec![(ATTR_CUR_CP, 0), (ATTR_MAX_CP, 94)],
            },
            3,
        );
        let mut own_actor = Actor::new(7, ActorKind::Player);
        own_actor.name = "Pawn".to_owned();
        own_actor.class_id = Some(0);
        world.apply(WorldEvent::UserInfo { actor: own_actor }, 4);
        let view = world.party_view();
        let own = view
            .members
            .iter()
            .find(|member| member.object_id == 7)
            .unwrap();
        assert_eq!(own.cp, Some(0));
        assert_eq!(own.max_cp, Some(94));
        assert_eq!(own.class_id, Some(0));
    }

    #[test]
    fn own_cp_and_class_do_not_carry_to_new_generation() {
        let mut world = World::default();
        let mut first = Actor::new(7, ActorKind::Player);
        first.name = "Pawn".to_owned();
        first.cp = Some(94);
        first.max_cp = Some(94);
        first.class_id = Some(110);
        world.apply(WorldEvent::UserInfo { actor: first }, 1);

        world.set_phase(2);
        world.set_phase(3);
        world.apply(user_info(7), 2);
        let own = world.own().unwrap();
        assert_eq!(own.cp, None);
        assert_eq!(own.max_cp, None);
        assert_eq!(own.class_id, None);
    }

    #[test]
    fn actor_position_metadata_tracks_appearance_and_confirmations() {
        let mut world = World::default();
        world.set_own(7, "Pawn");
        // Предварительная запись до первого кадра мира не имеет инкарнации.
        let provisional = world.own().unwrap();
        assert_eq!(provisional.incarnation, 0);
        assert_eq!(provisional.position_revision, 0);
        assert_eq!(provisional.position_tick_ms, 0);

        world.apply(user_info(7), 100);
        let own = world.own().unwrap();
        let incarnation = own.incarnation;
        assert_ne!(incarnation, 0);
        assert_eq!(own.position_revision, 1);
        assert_eq!(own.position_tick_ms, 100);

        // Назначение движения позицию не подтверждает.
        world.apply(
            WorldEvent::Moved {
                object_id: 7,
                destination: Position::new(10, 20, 30),
            },
            150,
        );
        let own = world.own().unwrap();
        assert_eq!(own.incarnation, incarnation);
        assert_eq!(own.position_revision, 1);
        assert_eq!(own.position_tick_ms, 100);

        // Уточнение и остановка подтверждают новую позицию.
        world.apply(
            WorldEvent::PositionValidated {
                object_id: 7,
                position: Position::new(5, 6, 7),
                heading: 42,
            },
            200,
        );
        let own = world.own().unwrap();
        assert_eq!(own.incarnation, incarnation);
        assert_eq!(own.position_revision, 2);
        assert_eq!(own.position_tick_ms, 200);
        assert_eq!(own.position, Position::new(5, 6, 7));

        // Второй наблюдаемый объект получает собственную инкарнацию и
        // ревизию, не зависящую от обновлений своего персонажа.
        let mut npc = Actor::new(42, ActorKind::Npc);
        npc.position = Position::new(1, 2, 3);
        world.apply(WorldEvent::NpcInfo { actor: npc.clone() }, 300);
        let first = world.actors[&42].clone();
        assert_ne!(first.incarnation, incarnation);
        assert_eq!(first.position_revision, 1);
        assert_eq!(first.position_tick_ms, 300);

        // Повторное событие с теми же координатами остаётся свежим
        // подтверждением позиции этого объекта.
        world.apply(WorldEvent::NpcInfo { actor: npc }, 350);
        let repeated = world.actors[&42].clone();
        assert_eq!(repeated.incarnation, first.incarnation);
        assert_eq!(repeated.position_revision, 2);
        assert_eq!(repeated.position_tick_ms, 350);

        // После удаления и повторного появления тот же object_id — новый
        // объект с новой инкарнацией и свежей ревизией.
        world.apply(WorldEvent::Removed { object_id: 42 }, 400);
        let mut reappeared = Actor::new(42, ActorKind::Npc);
        reappeared.position = Position::new(9, 8, 7);
        world.apply(WorldEvent::NpcInfo { actor: reappeared }, 500);
        let fresh = world.actors[&42].clone();
        assert_ne!(fresh.incarnation, first.incarnation);
        assert_eq!(fresh.position_revision, 1);
        assert_eq!(fresh.position_tick_ms, 500);

        world.apply(
            WorldEvent::Teleported {
                object_id: 7,
                position: Position::new(11, 12, 13),
            },
            600,
        );
        let own = world.own().unwrap();
        assert_eq!(own.incarnation, incarnation);
        assert_eq!(own.position_revision, 3);
        assert_eq!(own.position_tick_ms, 600);

        // Новое поколение мира начинает инкарнации и ревизии заново.
        world.set_phase(2);
        world.set_phase(3);
        let mut next = Actor::new(7, ActorKind::Player);
        next.name = "Pawn".to_owned();
        next.position = Position::new(20, 21, 22);
        world.apply(WorldEvent::UserInfo { actor: next }, 700);
        let fresh_own = world.own().unwrap();
        assert_eq!(fresh_own.incarnation, 1);
        assert_eq!(fresh_own.position_revision, 1);
        assert_eq!(fresh_own.position_tick_ms, 700);
    }
}
