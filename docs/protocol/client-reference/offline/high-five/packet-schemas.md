# Схемы игровых сообщений High Five

Источник каждой схемы — указанный в [PROVENANCE.md](PROVENANCE.md) локальный
снимок. Ниже перечислены игровой UI-минимум и безопасные служебные события;
это не полный список зарегистрированных классов.

## Общая структура предмета: `readItem`

`readItem` используется `ItemList`, `InventoryUpdate` и рядом других
контейнеров. Это важнее имени пакета: дельта и полный список используют одну
и ту же запись.

| Порядок | Поле | Тип | Сохранность в `L2Item` |
| --- | --- | --- | --- |
| 1–2 | `ObjectId`, `Id` | `D`, `D` | сохранено; экземпляр и шаблон — разные ID |
| 3 | location | `D` | выброшено |
| 4 | `Count` | `Q` | сохранено |
| 5–6 | type2, customType | `H`, `H` | выброшено |
| 7 | `IsEquipped` | `H` | сохранено как `== 1` |
| 8 | bodyPart | `D` | выброшено |
| 9 | `EnchantLevel` | `H` | сохранено |
| 10 | customType2 | `H` | выброшено |
| 11 | `AugmentBonus` | `D` | сохранено |
| 12–13 | mana, time | `D`, `D` | выброшено |
| 14–15 | attackElementType, `AttackElementVal` | `H`, `H` | первый выброшен, второй сохранён |
| 16–21 | `DefAttFire`, `Water`, `Wind`, `Earth`, `Holly`, `Unholly` | 6 × `H` | сохранено |
| 22–24 | enchantOption1..3 | 3 × `H` | выброшено |

`InventoryUpdateMutator` ищет прежнюю запись по **`Id` (шаблону)**, а не по
`ObjectId`, игнорирует поле update type и затем добавляет новую запись. Поэтому
этот кэш нельзя использовать как доказательство корректного учёта двух
экземпляров одного шаблона.

## Входящие S→C

### S→C `NpcInfo` `0C` {#sc-npc-info-0c}

`C opcode`, `D ObjectId`, `D templateIdMinus1000000`, `D attackable`,
`loc`, `D heading`, `D pad`, `D mAtkSpeed`, `D pAtkSpeed`, затем шесть `D`
скоростей (run/walk/swim-run/swim-walk/fly-run/fly-walk), два `D`-дубля,
`F speedMultiplier`, `F atkSpeedMultiplier`, два `F` collision, три `D`
display-item, `C unknown`, `C running`, `C inCombat`, `C dead`, `C summon`,
`D unknown`, `S serverName`, `D unknown`, `S title`, три `D` pad, пять `D`
visual/clan, два `C` zone/team, два `F` collision, `D enchant`, `D flying`,
два `D` visual, `C targetable`, `C showName`, два `D` visual.

Декодер сохраняет `ObjectId`, нормализованный template `Id`, координаты,
heading, скорости, множители, running/combat/dead/targetable и title. Имя из
провода выброшено: вместо него модель создаёт `Mob #<template>` либо
`NPC #<template>`. Мутатор добавляет новую сущность либо обновляет лишь часть
этих полей в `CreaturesList`.

### S→C `CharInfo` `31` {#sc-char-info-31}

`C opcode`, `loc`, `D vehicleId`, `D ObjectId`, `S name`, `D race`, `D sex`,
`D baseClass`, 21 × `D` paperdoll display, 21 × `D` augmentation, `D`
talismanSlots, `D canEquipCloak`, `D pvpFlag`, `D karma`, скорости и
множители, внешний вид, `S title`, clan/ally IDs, флаги posture/run/combat,
private store, cubics (`H count`, `H[]`), визуальные эффекты, recomm/class,
noble/hero/fishing, координаты рыбалки, heading и последующие H5 visual/pad
поля.

В модели остаются наблюдаемые identity/position, раса/класс, clan, скорость,
posture, private-store, noble/hero/fishing и heading. Предметы paperdoll,
pvpFlag, невидимость, mount и большая часть visual-полей выбрасываются.

### S→C `UserInfo` `32` {#sc-user-info-32}

Полный снимок собственного персонажа. Начало: `C opcode`, `D x/y/z`,
`D vehicleId`, `D ObjectId`, `S name`, race/sex/baseClass, `D level`, `Q exp`,
`F levelPercent`, шесть базовых статов, HP/MP/SP, load/maxLoad. Дальше идут
три прохода paperdoll, боевые статы, скорость, внешность, clan, состояние,
репутация, класс, CP, флаги, атрибуты и vitality. В модель попадают поля,
которые перечислены в `L2User`: в частности HP/MP/CP, load, класс, combat
stats, clan, PK/PvP kills, fame и vitality. Не считать пакет вечным снимком:
его позже частично меняют другие сообщения.

### S→C `DeleteObject` `08` {#sc-delete-object-08}

`C opcode`, `D ObjectId`, `D unknown`. Мутатор удаляет ID из `CreaturesList`,
`DroppedItems`, `PrivateStoreList`; если это цель `ActiveChar`, сбрасывает её.
Это «больше нет в локальном кэше», а не причина исчезновения.

### S→C `StatusUpdate` `18` {#sc-status-update-18}

`C opcode`, `D ObjectId`, `D attributeCount`, затем `attributeCount` пар
`D statusId`, `D value`. Декодер хранит все пары. Мутатор применяет HP/MP,
level/exp, базовые и боевые статы; `CUR_LOAD`, `MAX_LOAD`, PvP, karma и CP
помечены `todo`, следовательно **выброшены**. Неприсланные статусы не
обнуляются.

### S→C `AbnormalStatusUpdate` `85` {#sc-abnormal-status-update-85}

`C opcode`, `H count`, затем `D skillId`, `H skillLevel`, `D remainingTime`.
Для собственного персонажа мутатор заменяет список бафов: все три поля
сохранены. Единица remainingTime не выведена этим снимком.

### S→C `PartySpelled` `F4` {#sc-party-spelled-f4}

`C opcode`, `D charType`, `D partyMemberObjectId`, `D count`, затем
`D skillId`, `H skillLevel`, `D skillTime`. В пакете `skillTime` прочитан, но
не передан в `L2Buff`; мутатор очищает и заново наполняет бафы только уже
известного участника. Для UI группы время **выброшено**.

### S→C `PartySmallWindowAll` `4E` {#sc-party-small-window-all-4e}

`C opcode`, `D leaderObjectId`, `D distributionType`, `D memberCount`, далее
на участника: `D ObjectId`, `S name`, CP/HP/MP и максимумы (6 × `D`), level,
class, pad, race, два pad; затем `D summonObjectId` и, только если он положителен,
summon block (`D id`, `D type`, `S name`, HP/MP/max/level). Суммонный block
считывается, но выбрасывается. Мутатор полного списка очищает состав и кладёт
полученные записи.

### S→C `PartyMemberPosition` `BA` {#sc-party-member-position-ba}

`C opcode`, `D count`, затем `D ObjectId`, `loc`. Позиция применяется только
к уже известному члену `PartyList`; неизвестный ID не создаёт сущность.

### S→C `MyTargetSelected` `B9` {#sc-my-target-selected-b9}

`C opcode`, `D CreatureObjectId`, `H color`, `D pad`. Сохранён только ID;
мутатор назначает цель, лишь если соответствующая creature уже есть в кэше,
но событие генерирует и при её отсутствии.

### S→C `TargetSelected` `23` {#sc-target-selected-23}

`C opcode`, `D ObjectId`, `D TargetObjectId`, `loc`, `D unknown`. Мутатор
изменит ссылку на цель, только если в кэше известны оба объекта; событие
содержит IDs и loc независимо от этого.

### S→C `MoveToLocation` `2F` {#sc-move-to-location-2f}

`C opcode`, `D ObjectId`, `loc destination`, `loc currentLocation`. Это
заявленное движение, не достижение точки; соседний `ValidateLocation` `79`
имеет `C opcode`, `D ObjectId`, `loc`, `D heading`.

### S→C `SpawnItem` `05` / `DropItem` `16` / `GetItem` `17` {#sc-ground-items}

`SpawnItem`: `C`, `D ObjectId`, `D itemId`, `loc`, `D stackable`, `Q count`,
два `D unknown`. `DropItem` добавляет перед этим `D characterObjectId` и имеет
один завершающий unknown. `GetItem`: `C`, `D playerId`, `D objectId`, `loc` —
в данной реализации все его поля выброшены. Наблюдение выброса или подбора не
само по себе дельта инвентаря.

### S→C `ItemList` `11` и `InventoryUpdate` `21` {#sc-inventory-update-21}

`ItemList`: `C opcode`, `H showWindow`, `H count`, затем `readItem`; каждому
ставится `IsQuest=false`. Мутатор **добавляет**, не очищая список. `InventoryUpdate`:
`C opcode`, `H count`, затем `H updateType` (комментарий: 1 add, 2 modify,
3 remove) и `readItem`; updateType декодером выбрасывается. См. ограничения
общей структуры предмета выше.

### S→C `ActionFailed` `1F` {#sc-action-failed-1f}

Только `C opcode`; нет ID цели, умения или операции. Это безопасное служебное
предупреждение, но его нельзя достоверно связать с последней исходящей командой.

## Исходящие C→S

### C→S `Action` `1F` {#cs-action-1f}

`C 1F`, `D objectId`, `D originX`, `D originY`, `D originZ`, `C shift`.
Команда `target` подставляет последние локальные координаты `ActiveChar`.
Это намерение взаимодействовать/выбрать, а не подтверждение цели.

### C→S `AttackRequest` `32` {#cs-attack-request-32}

`C 32`, `D objectId`, `D originX`, `D originY`, `D originZ`, `C forceShift`.
Публичный `CommandAttack` использует именно этот класс, а не одноимённый
исходящий `Attack` с иным назначением.

### C→S `RequestMagicSkillUse` `39` {#cs-request-magic-skill-use-39}

`C 39`, `D skillId`, `D ctrlPressed` (`0|1`), `C shiftPressed` (`0|1`).
Только запрос применения: нужное подтверждение ищут среди последующих
наблюдений, а не в факте кодирования пакета.

## Безопасный поиск расширения

Для новых строк сначала найдите класс по имени/`xNN_` в закреплённом источнике,
зафиксируйте каждый `read*`/`write*` по порядку, затем мутатор и изменяемую
коллекцию. Если класса или мутора нет, в справочнике следует явно оставить
«неизвестно», а не восстанавливать формат по другой хронике.
