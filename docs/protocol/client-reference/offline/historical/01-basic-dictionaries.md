# 1. Базовые словари исторических схем

Это компактная выборка именно ключей, встречающихся в полях схем. Полные
текстовые корпуса UI, игровые базы, Lua и данные защиты не переносятся.

## AttributesId: ID → нормализованное имя

| ID | Оригинал EN | Нормализованное имя |
|---:|---|---|
| `01`–`08` | Level, EXP, STR, DEX, CON, INT, WIT, MEN | level, exp, str, dex, con, int, wit, men |
| `09`–`0F` | Cur/Max HP, Cur/Max MP, SP, Cur/Max load | current/max HP, current/max MP, SP, current/max load |
| `11`–`19` | P Atk, Atk Spd, P Def, Evasion, Accuracy, Critical, M Atk, Cast Spd, M Def | физ./маг. боевые характеристики |
| `1A`, `1B` | PVP Flag, Karma | PvP-флаг, karma |
| `21`, `22` | Cur CP, Max CP | current/max CP |

Русский файл использует соответствующие машинные метки `CUR_HP`, `MAX_HP`,
`P_ATK`, `CAST_SPD`, `PVP_FLAG` и т. п.; числовые ключи совпадают с EN.

## Небольшие перечисления

| Словарь | Ключи и значения |
|---|---|
| `Races` | `0` Human, `1` Elf, `2` Dark elf, `3` Orc, `4` Dwarf, `5` Kamael; `6`–`23` — типы NPC/существ, включая Animal, Beast, Dragon, Humanoid, Undead |
| `MacroTypes` | `0` None, `1` Skill, `2` Action, `3` Text, `4` Shortcut, `5` Item, `6` Delay |
| `ShortcutTypes` | `0` None, `1` Item, `2` Skill, `3` Action, `4` Macro, `5` Recipe, `6` Bookmark |
| `Actions` | обычные базовые IDs: `0` Sit/Stand, `1` Walk/Run, `10` sell store, `28` buy store, `37` dwarven manufacture, `38` mount/dismount, `51` general manufacture, `67` steer, `68` cancel control, `69` destination map, `70` exit airship |

`ClassId` — диапазон `0`–`136`: базовые и профессии Human/Elf/Dark Elf/Orc/
Dwarf занимают `0`–`57`, третьи профессии `88`–`118`, Kamael `123`–`136`.
В исходном словаре `58`–`87` и `119`–`122` явно отмечены `none`; это не
профессии. Английские и русские названия доступны в pinned
[EN](https://github.com/eldarkg/lineage2wireshark/blob/44762d9fa378b5f0b23d5346dfbd854fc5c5eb41/content/game/en/ClassId.ini)
и [RU](https://github.com/eldarkg/lineage2wireshark/blob/44762d9fa378b5f0b23d5346dfbd854fc5c5eb41/content/game/ru/ClassId.ini)
источниках; здесь не копируется весь список имён.

## Причины ошибок login

Словари `AccountKickedReason`, `LoginFailReason`, `PlayFailReason` существуют
для login-протокола 785a, не для пяти игровых ревизий. Безопасная выжимка:
`00` — нет сообщения; `01` — системная ошибка; `02`/`03` — неверные данные;
`07` — аккаунт используется; `0F` — перегрузка; `10` — обслуживание;
`16` — ограничение IP; `24` — inactive. Остальные значения относятся к
состоянию учётной записи, возрастным/региональным правилам и сертификации;
они не являются игровыми схемами и не интерпретируются как диагностика защиты.

Первичные словари: [Attributes EN](https://github.com/eldarkg/lineage2wireshark/blob/44762d9fa378b5f0b23d5346dfbd854fc5c5eb41/content/game/en/AttributesId.ini),
[Attributes RU](https://github.com/eldarkg/lineage2wireshark/blob/44762d9fa378b5f0b23d5346dfbd854fc5c5eb41/content/game/ru/AttributesId.ini),
[Races](https://github.com/eldarkg/lineage2wireshark/blob/44762d9fa378b5f0b23d5346dfbd854fc5c5eb41/content/game/en/Races.ini),
[MacroTypes](https://github.com/eldarkg/lineage2wireshark/blob/44762d9fa378b5f0b23d5346dfbd854fc5c5eb41/content/game/en/MacroTypes.ini),
[ShortcutTypes](https://github.com/eldarkg/lineage2wireshark/blob/44762d9fa378b5f0b23d5346dfbd854fc5c5eb41/content/game/en/ShortcutTypes.ini)
и [login reasons](https://github.com/eldarkg/lineage2wireshark/tree/44762d9fa378b5f0b23d5346dfbd854fc5c5eb41/content/login/en).
