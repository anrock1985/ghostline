# Потоки данных и границы доказательства

Эта таблица соединяет проводной порядок из [схем](packet-schemas.md) с тем,
что действительно увидит пользовательский интерфейс l2js-client.

| Сообщение | Декодированный результат | Мутатор / зависимость | Наблюдаемая модель | Выброшено или условие |
| --- | --- | --- | --- | --- |
| `NpcInfo 0C` | `L2Mob`/`L2Npc` | `NpcInfoMutator` | `CreaturesList` | существующая запись обновляется частично; имя синтезировано |
| `CharInfo 31` | `L2Character` | `CharInfoMutator` | `CreaturesList`, иногда `ClansList` | paperdoll и многие visual поля не доходят |
| `UserInfo 32` | `L2User` | `UserInfoMutator` | `ActiveChar` / `Me` | стартовый снимок, не вечное состояние |
| `DeleteObject 08` | ObjectId | `DeleteObjectMutator` | удаление из world/item/store, очистка цели | причина исчезновения неизвестна |
| `StatusUpdate 18` | map status/value | `StatusUpdateMutator` | часть статов creature | load, PvP, karma, CP — `todo` |
| `AbnormalStatusUpdate 85` | бафы с временем | `AbnormalStatusUpdateMutator` | собственный `BuffsList` | список заменяется |
| `PartySpelled F4` | бафы члена | `PartySpelledMutator` | `PartyList[n].Buffs` | время прочитано, но потеряно; нужен уже известный member |
| `PartySmallWindowAll 4E` | участники | `PartySmallWindowAllMutator` | `PartyList` | полностью заменяет состав; summon block потерян |
| `PartyMemberPosition BA` | ObjectId → loc | `PartyMemberPositionMutator` | известный `PartyList[n].Location` | неизвестный ID игнорируется |
| `ItemList 11` | `L2Item[]` | `ItemListMutator` | `InventoryItems` | только добавляет, не чистит |
| `InventoryUpdate 21` | `L2Item[]` | `InventoryUpdateMutator` | `InventoryItems` | update type проигнорирован; совпадение по template `Id` |
| `MyTargetSelected B9` | ObjectId | `MyTargetSelectedMutator` | `ActiveChar.Target` | ссылка только если creature есть локально |
| `TargetSelected 23` | actor/target/loc | `TargetSelectedMutator` | `CreaturesList[actor].Target` | нужны обе существующие записи |
| `ActionFailed 1F` | пустой результат | `ActionFailedMutator` | событие | не коррелируется с командой |

## Правило состояния

Коллекции — кэш последовательных входящих сообщений, а не запрос к серверу.
Используйте `ObjectId` только в пределах наблюдаемой сессии и храните момент
наблюдения вместе со значением. Отсутствие из кэша означает лишь отсутствие в
прошедшем потоке этой реализации.

## Минимальная цепочка подтверждения

```text
C→S команда
  → «отправлено / ожидает», не «успешно»
  → S→C конкретное изменение модели или событие
  → «подтверждено», «недоступно» либо «неизвестно по таймауту»
```

Например, `Action` не подтверждает цель; её подтверждает `MyTargetSelected` с
тем же ObjectId. `DeleteObject` терминально отменяет такую цель. Для расхода
предмета входящий `InventoryUpdate` всё равно ограничен дефектом сопоставления
по template ID, поэтому его надо показывать как наблюдаемую дельту, а не как
абсолютный складской учёт.

## Наследование и обработка ошибок

Все перечисленные входящие игровые классы наследуют `GameClientPacket`, который
ловит исключение `readImpl()`, пишет ошибку и возвращает `false`. Общий
`readItem` расположен там же. Следовательно, описание успешного разбора не
гарантирует, что усечённое или иной ревизии сообщение было принято: это надо
отмечать как ошибку разбора, не как «пустое обновление».
