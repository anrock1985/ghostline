# 2. Клиентские намерения: схемы обычных игровых действий

<a id="client-action-catalog"></a>

Все строки в этой главе имеют направление К→С. Поля после имени идут в порядке
таблицы pyph. Это описание намерения штатного клиента, а не инструкция по
формированию или подмене сообщений; результат устанавливают только наблюдаемые
С→К-события.

## Мир, перемещение и цель

| Тип | Имя | Схема полей pyph | Наблюдаемое следствие |
|---|---|---|---|
| `01` | `MoveBackwardToLocation` | `ToX, ToY, ToZ, OrigX, OrigY, OrigZ:d`; `moveByMouse:c` | движение/остановка/серверная позиция |
| `04` | `Action` | `ObjectID, OrigX, OrigY, OrigZ:d`; `ShiftFlag:c` | выбор цели, диалог или другое контекстное следствие |
| `0A` | `Attack` | `ObjectID, OrigX, OrigY, OrigZ:d`; `ShiftFlag:c` | событие атаки и отдельно изменение статуса |
| `37` | `RequestTargetCancel` | `unselect:h` | `TargetUnselected`, если профиль его присылает |
| `48` | `ValidatePosition` | `X, Y, Z, Heading, Data:d` | `ValidateLocation`/положение объекта |
| `4A` | `StartRotating` | `Degree, Side:d` | `StartRotating`/направление |
| `4B` | `FinishRotating` | `Degree, u:d` | `FinishRotating`/heading |
| `5C` | `RequestGetOnVehicle` | `ID, X, Y, Z:d` | `GetOnVehicle` либо отказ |
| `5D` | `RequestGetOffVehicle` | `ID, X, Y, Z:d` | `GetOffVehicle` либо отказ |

L2ex подтверждает форму `Action` и `AttackRequest` с последним флагом-байтом,
а `MoveToLocation` в его реализации имеет профильное дополнительное поле. Не
подменяйте `Orig*` последней локально предполагаемой позицией.

<a id="combat-and-skills"></a>

## Бой, умения и эффекты

| Тип | Имя | Схема полей pyph | С→К-подтверждение |
|---|---|---|---|
| `1B` | `RequestSocialAction` | `Action:d` | `SocialAction` |
| `2E` | `RequestMagicSkillList` | четыре `c`, затем `CharID, ObjectID:d` | список навыков |
| `2F` | `RequestMagicSkillUse` | `MagicID, CtrlPressed:d`; `ShiftPressed:c` | `MagicSkillUse`, затем launched/canceled |
| `45` | `RequestActionUse` | `ActionID, CtrlPressed:d`; `ShiftPressed:c` | профильное UI/мировое следствие |
| `58` | `RequestEnchantItem` | `ObjectID:d` | `EnchantResult` |
| `9D` | `RequestSkillCoolTime` | нет полей | информация о cooldown, если поддержана |
| `CF` | `RequestAutoSoulShot` | `ItemID:d`; `FlagON:d` | профильное изменение состояния |
| `D006` | `RequestExEnchantSkillInfo` | `subID:h`; `skillID, skillLvl:d` | `FE/18 ExEnchantSkillInfo` |
| `D007` | `RequestExEnchantSkill` | `subID:h`; `skillID, skillLvl:d` | результат зачарования/обновление навыков |

Старт применения не означает попадание: `MagicSkillUse` содержит начало и
тайминги, `MagicSkillLaunched` — выбранные сервером цели, а изменения HP/эффектов
надо получать отдельно.

<a id="inventory-and-trade"></a>

## Инвентарь, склад, торговля и магазин

| Тип | Имя | Схема полей pyph | Результат, который наблюдать |
|---|---|---|---|
| `0F` | `RequestItemList` | нет полей | полный `ItemListPacket` |
| `10` | `RequestEquipItem` | `ObjectID, Slot:d` | `InventoryUpdate`/`EquipUpdate` |
| `11` | `RequestUnEquipItem` | `Slot:d` | `InventoryUpdate`/`EquipUpdate` |
| `12` | `RequestDropItem` | `ObjectID, Count, X, Y, Z:d` | объект на земле/инвентарная delta |
| `14` | `UseItem` | `ObjectID:d`, затем неименованный `d` | инвентарь, эффект или отказ; L2ex использует другой тип `19` |
| `15` | `TradeRequest` | `ObjectID:d` | запрос/начало торговли |
| `16` | `AddTradeItem` | `TradeID, ObjectID, Count:d` | `TradeOwnAdd` |
| `17` | `TradeDone` | `Response:d` | `TradeDone`/cancel |
| `1E` | `RequestSellItem` | `ListID, SellCount:d`; повтор `ObjectID, ItemID, Count:d` | обновлённый список/инвентарь |
| `1F` | `RequestBuyItem` | `ListID, BuyCount:d`; повтор `ItemID, Count:d` | список/инвентарь |
| `31` | `SendWareHouseDepositList` | `Count:d`; повтор `ObjectID, Count:d` | склад/инвентарь |
| `32` | `SendWareHouseWithDrawList` | `Count:d`; повтор `ObjectID, Count:d` | склад/инвентарь |
| `59` | `RequestDestroyItem` | `ObjectID, Count:d` | `InventoryUpdate` |

Для каждого `Count:For...` количество принадлежит ближайшей последующей группе.
Полный список заменяет снимок, а `InventoryUpdate` меняет только перечисленные
элементы; не очищайте неупомянутые позиции.

## Группа, клан, чат и UI

| Тип | Имя | Схема полей pyph | Наблюдаемое следствие |
|---|---|---|---|
| `02` | `Say` | `Msg:s` | `Say2`/системный результат |
| `23` | `RequestCreatePledge` | `PledgeName:s` | клановое обновление/отказ |
| `24` | `RequestJoinPledge` | `Target, pledgetype:d` | приглашение/результат |
| `29` | `RequestJoinParty` | `Name:s`; `ItemDistribution:d` | `AskJoinParty`/список группы |
| `2A` | `RequestAnswerJoinParty` | `Response:d` | `JoinParty`/обновление группы |
| `2B` | `RequestWithDrawalParty` | нет полей | удаление участника/группы |
| `2C` | `RequestOustPartyMember` | `Name:s` | удаление участника |
| `38` | `Say2` | `Text:s`; `Type:d`; `Target:s` | `Say2` с автором и текстом |
| `57` | `RequestShowboard` | `flagShow:d` | `ShowBoard` |
| `5E` | `RequestFriendInvite` | `Name:s` | запрос дружбы/список |
| `60` | `RequestFriendList` | нет полей | `FriendList` |
| `63` | `RequestQuestList` | нет полей | `QuestList` |
| `7B` | `RequestTutorialLinkHtml` | `Link:s` | tutorial UI/системный результат |
| `C5` | `DlgAnswer` | `messageID, answer, un:d` | контекстное UI-событие |

`RequestBypassToServer` (`21`) и `SendBypassBuildCmd` (`5B`) намеренно не
детализированы: это серверозависимые текстовые команды, а не фиксированная схема
обычной клиентской функции для общего справочника.
