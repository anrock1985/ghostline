# 5. L2ex: независимая сверка ключевых форм С→К

<a id="l2ex-key-forms"></a>

Эта таблица фиксирует ровно то, что кодирует серверный пакетный модуль L2ex на
commit `c028da9c7e32d3b274c2fcff8caaa9b55dbe5007`. Числа little-endian там, где
это прямо задано кодом. Это полезная альтернативная форма для сравнения с pyph,
но не retail-спецификация и не замена профиля aCis/Elbera.

Источник: [`lib/l2e/packet/server/packets.ex`](https://github.com/ignaciochemes/L2ex/blob/c028da9c7e32d3b274c2fcff8caaa9b55dbe5007/lib/l2e/packet/server/packets.ex),
Apache-2.0. Описания ниже пересказывают формат, не воспроизводят исходник.

| Тип | Имя | Форма L2ex после типа | Отличие от pyph |
|---|---|---|---|
| `04` | `UserInfo` | `x,y,z:i32le`; `heading:u32le`; `charId:u32le`; имя UTF-16LE с NUL; `hp,maxHp,pvpFlag,karma:u32le` | pyph перечисляет значительно более полный снимок персонажа; L2ex прямо помечает свою модель как сокращённую |
| `0E` | `StatusUpdate` | `objectId:u32le`, `count:u32le`, затем `count × (attributeId:u32le, value:i32le)` | pyph задаёт `AttribCount:h`; счётчик и знак значения профильно расходятся |
| `12` | `DeleteObject` | только `objectId:u32le` | в pyph после `ObjectID:d` есть ещё неименованный `d` |
| `16` | `NpcInfo` | `objectId, displayId, attackable:u32le`; `x,y,z:i32le`; `heading:u32le`; затем константы/скорости, четыре `f64le`, UI-флаги, имя и титул UTF-16LE NUL, ещё служебные значения | L2ex вычисляет `displayId = npcTypeId + 1_000_000`; переносить это правило на иной сервер нельзя |
| `A6` | `MyTargetSelected` | `targetId:u32le`, `color:u16le` | совпадает с краткой pyph-формой `objectID:d`, `color:h`; название ID различается контекстом |

Для L2ex `StatusUpdate` код также публикует известные attribute ID: level `01`,
EXP `02`, STR–MEN `03`–`08`, current/max HP `09`/`0A`, current/max MP
`0B`/`0C`, P.Atk–M.Def `11`–`19`, current/max CP `21`/`22`. Это словарь
конкретной реализации: неизвестные пары из другой сборки сохраняйте как
`attributeId/value`, не отбрасывая и не присваивая им смысл.

## Сопоставление с локальным каталогом

| Локальная pyph-запись | Сверка L2ex |
|---|---|
| [`#s-04`](04-pyph-game-message-catalog.md#s-04) | `UserInfo` |
| [`#s-0e`](04-pyph-game-message-catalog.md#s-0e) | `StatusUpdate` |
| [`#s-12`](04-pyph-game-message-catalog.md#s-12) | `DeleteObject` |
| [`#s-16`](04-pyph-game-message-catalog.md#s-16) | `NpcInfo` |
| [`#s-a6`](04-pyph-game-message-catalog.md#s-a6) | `MyTargetSelected` |
