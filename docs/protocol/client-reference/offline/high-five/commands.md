# Публичные команды High Five

Справочник фиксирует **внешний контракт** закреплённого `l2js-client` (proxy `ClientCommands` и его таблицу регистрации), а не имена классов. Имена `Command…` приведены лишь как вторичная трассировка. Параметры, optional-маркеры, defaults и return взяты из фактического `execute` зарегистрированного обработчика.

«Отправляет» означает только локальный вызов сетевого отправителя; серверный эффект не гарантирован. «Условно» означает, что обработчик сначала проверяет состояние/аргумент. `nextTarget` читает модель локально и отправляет `Action` только если цель найдена.

## Внешние вызовы

| Вызов | Сигнатура обработчика | Наблюдаемое действие | Вторичный класс |
|---|---|---|---|
| `abortQuest` | `(questId: number) → void` | отправляет RequestQuestAbort | `CommandAbortQuest` |
| `acceptJoinClan` | `() → void` | отправляет RequestAnswerJoinPledge | `CommandAcceptJoinClan` |
| `acceptJoinParty` | `() → void` | отправляет RequestAnswerJoinParty | `CommandAcceptJoinParty` |
| `acceptResurrect` | `() → void` | условно отправляет DlgAnswer | `CommandAcceptResurrect` |
| `acceptTrade` | `() → void` | отправляет AnswerTradeRequest | `CommandAcceptTrade` |
| `addTradeItem` | `(item: L2Item \| number, count?: number) → void` | отправляет AddTradeItem | `CommandAddTradeItem` |
| `attack` | `(object: L2Object \| number, shift?: boolean) → void` | условно отправляет AttackRequest | `CommandAttack` |
| `autoShots` | `(item: L2Item \| ShotsType \| number, enable: boolean) → void` | отправляет RequestAutoSoulShot | `CommandAutoShots` |
| `cancelBuff` | `(object: L2Character \| number, buff: L2Buff \| number, level?: number) → void` | условно отправляет RequestDispel | `CommandCancelBuff` |
| `cancelTarget` | `() → void` | отправляет RequestTargetCancel | `CommandCancelTarget` |
| `cancelTrade` | `() → void` | отправляет AnswerTradeDone | `CommandCancelTrade` |
| `cast` | `(magicSkillId: number, ctrl?: boolean, shift?: boolean) → void` | отправляет RequestMagicSkillUse | `CommandCast` |
| `changePartyLeader` | `(member?: L2Character \| string) → void` | условно отправляет RequestChangePartyLeader | `CommandChangePartyLeader` |
| `clanInvite` | `(target?: L2Object \| number, pledgeType = 0) → void` | условно отправляет RequestJoinPledge | `CommandClanInvite` |
| `commonCraftRecipes` | `() → void` | отправляет RequestRecipeBookOpen | `CommandCommonCraftRecipes` |
| `confirmTrade` | `() → void` | отправляет AnswerTradeDone | `CommandConfirmTrade` |
| `craft` | `(recipeId: number) → void` | отправляет RequestRecipeItemMakeSelf | `CommandCraft` |
| `crystallizeItem` | `(item: L2Item \| number) → void` | отправляет ReqCrystallizeItem | `CommandCrystallizeItem` |
| `declineJoinClan` | `() → void` | отправляет RequestAnswerJoinPledge | `CommandDeclineJoinClan` |
| `declineJoinParty` | `() → void` | отправляет RequestAnswerJoinParty | `CommandDeclineJoinParty` |
| `declineResurrect` | `() → void` | условно отправляет DlgAnswer | `CommandDeclineResurrect` |
| `declineTrade` | `() → void` | отправляет AnswerTradeRequest | `CommandDeclineTrade` |
| `deleteRecipe` | `(recipe: L2Recipe \| number) → void` | отправляет RequestRecipeBookDestroy | `CommandDeleteRecipe` |
| `destroyItem` | `(item: L2Item \| number, count?: number) → void` | отправляет RequestDestroyItem | `CommandDestroyItem` |
| `dropItem` | `(objectId: number, count: number, x?: number, y?: number, z?: number) → void` | условно отправляет RequestDropItem | `CommandDropItem` |
| `dwarvenCraftRecipes` | `() → void` | исходящая отправка статически не подтверждена | `CommandDwarvenCraftRecipes` |
| `enter` | `(config?: MMOConfig \| Record<string, unknown>, charData?: L2Character) → Promise<` | условно отправляет AuthGameGuard, RequestAuthLogin, RequestServerList, RequestServerLogin, ProtocolVersion, AuthLogin, NewCharacter, CharacterCreate, CharacterSelect, RequestManorList, RequestKeyMapping, EnterWorld, Appearing, ValidatePosition | `CommandEnter` |
| `giveNickname` | `(target: L2Character \| string, nickname: string) → void` | отправляет RequestGiveNickName | `CommandGiveNickname` |
| `hit` | `(object: L2Object \| number, shift?: boolean) → void` | условно отправляет Action | `CommandHit` |
| `inventory` | `() → void` | отправляет RequestItemList | `CommandInventory` |
| `itemLink` | `(item: L2Item \| number) → void` | отправляет RequestExRqItemLink | `CommandItemLink` |
| `leaveClan` | `() → void` | отправляет RequestWithdrawalPledge | `CommandLeaveClan` |
| `leaveParty` | `() → void` | отправляет RequestWithDrawalParty | `CommandLeaveParty` |
| `logout` | `() → void` | отправляет Logout | `CommandLogout` |
| `moveTo` | `(x: number, y: number, z: number) → void` | условно отправляет MoveBackwardToLocation, ValidatePosition | `CommandMoveTo` |
| `nextTarget` | `() → L2Creature \| undefined` | условно отправляет Action | `CommandNextTarget` |
| `oustPartyMember` | `(member?: L2Character \| string) → void` | условно отправляет RequestOustPartyMember | `CommandOustPartyMember` |
| `quests` | `() → void` | отправляет RequestQuestList | `CommandQuests` |
| `recipeInfo` | `(recipe: L2Recipe \| number) → void` | отправляет RequestRecipeItemMakeInfo | `CommandRecipeInfo` |
| `requestBypass` | `(text: string) → void` | отправляет RequestBypassToServer | `CommandRequestBypass` |
| `requestDuel` | `(char?: L2Character \| string, partyDuel = false) → void` | условно отправляет RequestDuelStart | `CommandRequestDuel` |
| `requestJoinParty` | `(char?: L2Character \| string) → void` | условно отправляет RequestJoinParty | `CommandRequestJoinParty` |
| `revive` | `(where: RestartPoint = RestartPoint.TOWN) → void` | отправляет RequestRestartPoint | `CommandRevive` |
| `runWalk` | `() → void` | отправляет RequestActionUse | `CommandRunWalk` |
| `say` | `(text: string) → void` | отправляет Say2 | `CommandSay` |
| `sayToAlly` | `(text: string) → void` | отправляет Say2 | `CommandSayToAlly` |
| `sayToClan` | `(text: string) → void` | отправляет Say2 | `CommandSayToClan` |
| `sayToParty` | `(text: string) → void` | отправляет Say2 | `CommandSayToParty` |
| `sayToTrade` | `(text: string) → void` | отправляет Say2 | `CommandSayToTrade` |
| `shout` | `(text: string) → void` | отправляет Say2 | `CommandShout` |
| `sitStand` | `() → void` | отправляет RequestActionUse | `CommandSitStand` |
| `skills` | `() → void` | отправляет RequestSkillList | `CommandSkills` |
| `socialDance` | `() → void` | отправляет RequestActionUse | `CommandSocialDance` |
| `socialGreeting` | `() → void` | отправляет RequestActionUse | `CommandSocialGreeting` |
| `socialYes` | `() → void` | отправляет RequestActionUse | `CommandSocialYes` |
| `stopMove` | `() → void` | отправляет StopMove | `CommandStopMove` |
| `target` | `(target: L2Object \| number \| string, shift = false) → void` | условно отправляет Action | `CommandTarget` |
| `tell` | `(text: string, target: string) → void` | отправляет Say2 | `CommandTell` |
| `tradeRequest` | `(target?: L2Object \| number) → void` | условно отправляет TradeRequest | `CommandTradeRequest` |
| `unstuck` | `() → void` | отправляет RequestUserCommand | `CommandUnstuck` |
| `useItem` | `(item: L2Item \| number) → void` | условно отправляет UseItem | `CommandUseItem` |
| `validatePosition` | `() → void` | отправляет ValidatePosition | `CommandValidatePosition` |

## Алиасы публичного интерфейса

В интерфейсе объявлены старые имена, тогда как runtime-таблица регистрирует следующие ключи:

| Объявленный алиас | Фактический ключ proxy |
|---|---|
| `partyInvite` | `requestJoinParty` |
| `dialog` | `requestBypass` |
| `sitOrStand` | `sitStand` |

Для внешнего кода надёжнее использовать ключи из первой таблицы: proxy ищет именно их.
