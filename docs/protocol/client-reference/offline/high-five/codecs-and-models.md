# Кодеки значений и модели

Это локальная карта enum и полей модели закреплённой библиотеки. Она объясняет,
как прочитать уже описанный пакет; не утверждает, что любое значение приходит
во всех H5-ревизиях или что модель хранит полный серверный объект.

## Базовые ID и перечисления

Полный нейтральный список значений, включая редкие коды ошибок, диалогов,
shortcut, server и action, находится в [enum-registry.md](enum-registry.md).

| Кодек | Значения в источнике | Где встречается |
| --- | --- | --- |
| `Race` | 0 Human, 1 Elf, 2 Dark Elf, 3 Orc, 4 Dwarf, 5 Kamael; далее 6–23: Animal, Beast, Bug, Castle Guard, Construct, Demonic, Divine, Dragon, Elemental, Etc, Fairy, Giant, Humanoid, Mercenary, None, Plant, Siege Weapon, Undead | `CharInfo`, `UserInfo`, party |
| `Sex` | 0 Male, 1 Female | персонаж |
| `MovementType` | 0 Walking, 1 Swimming, 2 Flying | собственный персонаж |
| `Element` | 0 Fire, 1 Water, 2 Wind, 3 Earth, 4 Holy, 5 Unholy, 65534 None | предмет/атака |
| `ItemGrade` | 0 None, 1 D, 2 C, 3 B, 4 A, 5 S, 6 S80, 7 S84 | описание предмета |
| `ItemType` | 0 Weapon, 1 Armor, 2 AttStone, 3 AttCrystal, 4 EnchantScrollWeapon, 5 EnchantScrollArmor, 6 LifeStone, 7 GemStone, 8 Etc, 9 Shot | локальная модель предмета |
| `PrivateStoreType` | 0 None, 1 Sell, 2 PrepareSell, 3 Buy, 4 PrepareBuy, 5 Manufacture, 8 PackageSell | `CharInfo`/`UserInfo` |
| `SkillOperateType` | 0 A1, 1 A2, 2 A3, 3 A4, 4 CA1, 5 CA5, 6 DA1, 7 DA2, 8 P, 9 T | модель умения |
| `QuestStepStatus` | строки `pending`, `current`, `completed`, `skipped` | локальная модель квеста, не проводной enum |

Числа для enum без явного `=` следуют TypeScript-порядку от нуля. Кодек
`L2InstanceType` также начинается с нуля и является справочным списком типов
серверной модели, а не полем показанных пакетов.

## Классы персонажа (`ClassId`)

| Диапазон ID | Имена закреплённой таблицы |
| --- | --- |
| `00`–`11` | Fighter; Warrior, Gladiator, Warlord, Knight, Paladin, DarkAvenger, Rogue, TreasureHunter, Hawkeye; Mage, Wizard, Sorceror, Necromancer, Warlock, Cleric, Bishop, Prophet |
| `12`–`1E` | ElvenFighter, ElvenKnight, TempleKnight, SwordSinger, ElvenScout, PlainsWalker, SilverRanger; ElvenMage, ElvenWizard, Spellsinger, ElementalSummoner, Oracle, Elder |
| `1F`–`2B` | DarkFighter, PalusKnight, ShillienKnight, Bladedancer, Assassin, AbyssWalker, PhantomRanger; DarkMage, DarkWizard, Spellhowler, PhantomSummoner, ShillienOracle, ShillenElder |
| `2C`–`39` | OrcFighter, OrcRaider, Destroyer, OrcMonk, Tyrant; OrcMage, OrcShaman, Overlord, Warcryer; DwarvenFighter, Scavenger, BountyHunter, Artisan, Warsmith |
| `58`–`62` | Duelist, Dreadnought, PhoenixKnight, HellKnight, Sagittarius, Adventurer, Archmage, Soultaker, ArcanaLord, Cardinal, Hierophant |
| `63`–`70` | EvaTemplar, SwordMuse, WindRider, MoonlightSentinel, MysticMuse, ElementalMaster, EvaSaint; ShillienTemplar, SpectralDancer, GhostHunter, GhostSentinel, StormScreamer, SpectralMaster, ShillienSaint |
| `71`–`76` | Titan, GrandKhavatari, Dominator, Doomcryer, FortuneSeeker, Maestro |
| `77`–`7A` | DummyEntry31..34 — не приписывать игровое значение |
| `7B`–`88` | MaleSoldier, FemaleSoldier, Trooper, Warder, Berserker, MaleSoulbreaker, FemaleSoulbreaker, Arbalester, Doombringer, MaleSoulhound, FemaleSoulhound, Trickster, Inspector, Judicator |

## Слоты предмета (`L2Item`)

| Hex | Слот |
| --- | --- |
| `0000`, `0001` | None, Underwear |
| `0002`, `0004`, `0006` | right ear, left ear, оба уха |
| `0008` | neck |
| `0010`, `0020`, `0030` | right finger, left finger, оба пальца |
| `0040`, `0080`, `0100` | head, right hand, left hand |
| `0200`, `0400`, `0800`, `1000` | gloves, chest, legs, feet |
| `2000`, `4000`, `8000` | back, обе руки, full armor |
| `010000`, `020000`, `040000`, `080000` | hair, alldress, hair2, hairall |
| `100000`, `200000`, `400000`, `10000000` | right bracelet, left bracelet, deco, belt |
| `-100`…`-104` | pet equipment: wolf, hatchling, strider, baby pet, great wolf |

`SLOT_MULTI_ALLWEAPON = SLOT_LR_HAND | SLOT_R_HAND`. В `readItem` body-part
поле сейчас считывается, но не сохраняется, поэтому слот нельзя восстановить
из `L2Item` данного декодера без отдельного расширения.

## Действия и служебные подсказки (`Actions`)

Таблица велика (300 строк), поэтому ниже — значения, которые являются обычными
кнопками/подсказками и не должны путаться с opcode: 0 Sit/Stand, 1 Walk/Run,
10 private sell, 12 social greeting, 13 victory, 14 advance, 15 pet movement,
16 pet attack, 17 pet stop, 19 pet unsummon, 21 servitor movement, 22 servitor
attack, 23 servitor stop, 24 social yes, 28 private buy, 37 dwarven manufacture,
38 mount/dismount, 51 general manufacture, 52 servitor unsummon, 53/54 move
servitor/pet to target, 61 package sell, 65 bot-report button, 67 steer, 68
cancel control, 69 destination map, 70 exit airship, 71–73 couple social.

Диапазоны 1000–1098 и 5000–5015 в этой таблице именуют специальные умения
summon/pet. Это справочные action IDs, не доказательство наличия такого умения
у конкретного персонажа.

## Остальные перечисления

Остальные перечисления — `AccountKickedReason`, `CharCreateFailReason`,
`ClanPriviledge`, `ConfirmDlgType`, `CraftType`, `Face`, `HairColor`,
`HairStyle`, `LoginFailReason`, `MacroType`, `MountType`,
`PartyDistributionType`, `PlayFailReason`, `RestartPoint`, `ServerAges`,
`ServerStatus`, `ServerTypes`, `ShortcutType`, `ShotsType`, `StoreType` и
`L2InstanceType` — приведены с точными значениями в [полном реестре](enum-registry.md).

## Поля сущностей: что может жить в локальной модели

| Тип | Наследует | Значимые поля |
| --- | --- | --- |
| `L2Object` | — | `Id`, `ObjectId`, `Name`, `X/Y/Z`, `Heading`, `Distance`; `Location` возвращает `[x,y,z,heading]` |
| `L2Creature` | `L2Object` | HP/MP и max/percent, move/combat/ready/dead flags, P/M attack и speed, скорость всех сред, title, target, race/sex/class/base-class, karma, appearance, STR/DEX/CON/INT/WIT/MEN, `Buffs` |
| `L2Character` | `L2Creature` | CP/maxCP, level, clan, party flag, `PrivateStoreType` |
| `L2User` | `L2Character` | PDef/evasion/accuracy/crit/MDef, PK/PvP, attack/defense elements, recommendation, fame/vitality, exp/SP/load, GM, clan/mount/movement, privileges, readiness gauge |
| `L2Item` | `L2Object` | count, enchant, equipped/quest/stackable/crystalizable, price/type/grade, augment, attack and defense attributes, ingredients |
| `L2DroppedItem` | `L2Item` | без дополнительных полей; координаты наследуются |
| `L2Buff` | `L2Object` | skill ID в `Id`, level, remaining time, debuff, description |
| `L2PartyMember` | `L2Character` | `IsPartyLeader` |
| `L2Skill` | `L2Object` | active/target/item/debuff/running/enchant flags, ready, level/max, reuse elapsed/remaining, operate type, MP/range/item requirements |

Производные поля модели тоже имеют границы: присваивание `Hp` пересчитывает
`HpPercent` и делает `IsDead` истинным только при нуле; `calculateDistance`
считает только плоское XY-расстояние. Ни то ни другое не является серверным
подтверждением геодоступности или смерти вне полученных данных.
