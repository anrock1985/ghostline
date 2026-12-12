# 3. Серверные события: схемы мира и интерфейса

<a id="world-and-target"></a>

Все строки в этой главе имеют направление С→К и основаны на pyph. Схемы
массивов сокращены до повторяемой записи: полное выражение и неименованные
служебные поля остаются в закреплённом исходнике. L2ex-сверка отмечена только
там, где этот сервер действительно реализует сообщение.

## Мир, AOI, перемещение и цель

| Тип | Имя | Ключевые поля по порядку | Правило модели |
|---|---|---|---|
| `01` | `MoveToLocation` | `ObjectID, ToX, ToY, ToZ, OrigX, OrigY, OrigZ:d` | начало/цель движения, не финальная позиция |
| `03` | `CharInfo` | `X,Y,Z,Heading,ObjectID:d`, `Name:s`, внешность, PvP/karma, скорости, коэффициенты, клан/статусы | создать/обновить видимого игрока; имя не ключ |
| `04` | `UserInfo` | `X,Y,Z,Heading,ObjectID:d`, `Name:s`, раса/класс/level, EXP, базовые статы, HP/MP, экипировка, боевые статы, скорости, клан и флаги | снимок собственного персонажа; L2ex реализует укороченную форму |
| `0B` | `SpawnItem` | `ObjectID, ItemID, X,Y,Z, Stackable, Count:d`, затем `d` | наземный предмет — отдельный экземпляр |
| `0D` | `GetItem` | `PlayerID,ObjectID,X,Y,Z:d` | наблюдайте также обновление инвентаря |
| `0E` | `StatusUpdate` | `ObjectID:d`, `AttribCount:h`, повтор `(AttrID:d, AttrValue:d)` | меняются только присланные атрибуты; L2ex использует 32-битный count |
| `12` | `DeleteObject` | `ObjectID:d`, затем неименованный `d` в pyph | убрать из AOI, но не объявлять смерть; L2ex второго поля не пишет |
| `16` | `NpcInfo` | `ObjectID,NpcTypeId,IsAttackable,X,Y,Z,Heading:d`, скорости, размеры, экипировка, флаги, `Name,Title:s`, эффекты | `NpcTypeId` не заменяет `ObjectID`; L2ex подтверждает другую конкретную форму |
| `28` | `TeleportToLocation` | `targetId,X,Y,Z:d` | новое положение приходит без доказательства причины |
| `29` | `TargetSelected` | `ObjectID,TargetID,X,Y,Z:d` | цель выбрана наблюдаемым объектом |
| `2A` | `TargetUnselected` | `TargetID,X,Y,Z:d`, затем `d` | снять цель для указанного контекста |
| `47` | `StopMove` | `ObjectId,X,Y,Z,Heading:d` | финальная наблюдаемая позиция |
| `60` | `MoveToPawn` | `charID,targetId,distance,X,Y,Z:d` | связь движения с целью не доказывает действие |
| `61` | `ValidateLocation` | `charID,X,Y,Z,Heading:d` | серверное положение |
| `A6` | `MyTargetSelected` | `objectID:d`, `color:h` | подтверждение только собственной цели |
| `EB` | `RadarControl` | `ShowRadar,Type,X,Y,Z:d` | UI-метка, не геометрия мира |

<a id="combat-and-skills-events"></a>

## Бой, умения, статусы и эффекты

| Тип | Имя | Ключевые поля по порядку | Семантика |
|---|---|---|---|
| `05` | `Attack` | `AttackerID,TargetID,Damage:d`, `Flags:c`, `X,Y,Z:d`; затем `ListHits:h` и повтор целей/урона/флагов | одна запись может включать несколько попаданий; L2ex задаёт иную конкретную раскладку |
| `06` | `Die` | `CharID:d` и служебные `d`/флаги | смерть отличается от `DeleteObject` |
| `07` | `Revive` | `ObjectID:d` | факт возвращения к жизни |
| `2B`/`2C` | `AutoAttackStart`/`AutoAttackStop` | `TargetID:d` | состояние автоатаки, не урон |
| `48` | `MagicSkillUse` | `charID,targetID,skillID,skillLvl,hitTime,reuseDelay,X,Y,Z:d`, затем список | применение начато; L2ex подтверждает основную форму |
| `49` | `MagicSkillCanceled` | `objectID:d` | начатое применение отменено |
| `76` | `MagicSkillLaunched` | `charID,skillID,skillLvl,failed,targetId:d` | серверный результат по цели; `failed` не заменяет статус |
| `7F` | `MagicEffectIcons` | `ListCount:h`, повтор `skillID:d, Lvl:h, Duration:d` | набор видимых эффектов; единица Duration профильная |
| `CE` | `RelationChanged` | `objId,relation,autoattackable,karma,pvpflag:d` | отношение к наблюдателю, не универсальная идентичность |

<a id="inventory-and-trade-events"></a>

## Инвентарь, обмен и предметные списки

| Тип | Имя | Схема массива/ключевые поля | Правило модели |
|---|---|---|---|
| `1B` | `ItemListPacket` | `window:h`, `ListCount:h`; повтор type, `ObjectId,ItemID,Count:d`, flags, body part, enchant, augment, shadow time | полный снимок указанного окна; L2ex `ItemList` — отдельная профильная форма |
| `27` | `InventoryUpdate` | `count:h`; повтор change-kind, type, `ObjectId,ItemId,Count:d`, flags, body part, enchant, augment, shadow time | delta: менять только перечисленное |
| `1E` | `TradeStart` | `ObjectId:d`, `ListCount:h`; повтор item layout | открытие чужого торгового списка |
| `20`/`21` | `TradeOwnAdd`/`TradeOtherAdd` | `count:h`; повтор item layout | изменение предложения стороны |
| `22` | `TradeDone` | `num:d` | итог зависит от кода/контекста |
| `41`/`42` | `WareHouseDepositList`/`WareHouseWithdrawList` | `WHtype:h, PlayerAdena:d`, `ListItems:h`; повтор item layout | снимок соответствующей операции склада |
| `9A`/`9B` | private-store sell list | владелец, режим, валюта, count и повтор item/object/count/price | цена относится к строке предложения, не только к ItemID |
| `B7`/`B8` | private-store buy list | владелец, валюта, count и повтор item/object/count/ref-price/price | различать объект предмета и тип предмета |

<a id="party-chat-and-ui"></a>

## Группа, чат, задания и UI

| Тип | Имя | Ключевые поля | Семантика |
|---|---|---|---|
| `39` | `AskJoinParty` | `requestorName:s`, `itemDistribution:d` | приглашение, не состав группы |
| `3A` | `JoinParty` | `response:d` | ответ на приглашение |
| `4E` | `PartySmallWindowAll` | владелец/режим, `ListCount:d`; повтор ID, имя, CP/HP/MP, level, class | полный снимок группы |
| `4F` | `PartySmallWindowAdd` | ID и одна запись участника | добавить/обновить конкретного участника |
| `51` | `PartySmallWindowDelete` | `memObjId:d`, `memberName:s` | удалить участника |
| `52` | `PartySmallWindowUpdate` | ID, имя, CP/HP/MP, level, class | частичное обновление участника |
| `4A` | `Say2` | `ObjectID, textType:d`, `charName,Message:s` | наблюдаемый чат; текст не подтверждает игру сам по себе |
| `64` | `SystemMessage` | `MsgID:d`, `typesCount:d` | аргументы сообщения зависят от типа и профиля |
| `6E` | `ShowBoard` | `show:c`, девять строк и текущая страница | UI-доска |
| `80` | `QuestList` | count, повтор `QuestId,cond:d`; список целей/предметов | снимок заданий и прогресса |
| `A0`/`A3` | tutorial show/close | HTML-строка / нет полей | только UI-событие |
| `FA` | `FriendList` | `FriendCount:d`; повтор ID, name, online | снимок друзей |
| `FE/14` | `ExFishingEnd` | `subID:h, charObjectId:d, isWin:c` | расширенное событие, подтип обязателен |

Записи `NpcHtmlMessage` (`0F`), `ShowBoard` (`6E`) и tutorial HTML содержат
серверный текст/разметку. В модели храните их как непроверенный UI-контент, а не
как исполняемую команду или источник игровых фактов.
