# Офлайн-реестры интерфейсов Mobius

Снимок нормализованных публичных игровых сообщений для **33** профилей Mobius из [`../../16-protocol-profiles.md`](../../16-protocol-profiles.md). Источник — commit `002f44ff013f8bd3a8ec96912d68d353e041c67d`; реестры созданы 2026-11-28. Они нужны для поиска вида сообщения в конкретной хронике без GitHub и не содержат исполняемой инфраструктуры, обходов, exploit-кода, защит либо административных инструментов.

Каждый `*.tsv` — UTF-8, табличный и машинно проверяемый файл. Строка — одно объявление из перечисления Mobius; комментарии и неявные ветви диспетчеризации не превращены в ложные записи. Поля: `direction`, `wire_opcode`, `subtype`, `enum_name`, `handler`, `status`, `source_file`. `S2C` — сервер→клиент; `C2S` — клиент→сервер; `C2S_EX` — расширенный клиентский пакет. Для `C2S_EX` внешний opcode берётся из `EX_PACKET` в `ClientPackets`, а `subtype` — именно число из `ExClientPackets`. Поэтому subtype не является ordinal enum.

`handler=-` для направления S2C означает, что исходный enum регистрирует идентификатор, а не обработчик. `status=unhandled` означает, что в клиентском enum фабрика обработчика явно `null`; это не утверждение о реакции игрового клиента. `ex_client_packets=absent` — в исходной ветке нет отдельного `ExClientPackets.java`. Реестры не перечисляют закомментированные, вычисляемые, динамически зарегистрированные и отсутствующие пакеты: это известная граница охвата, а не отсутствие номера в протоколе.

## Охват снимка

- 33/33 профиля: у всех найдены `ServerPackets.java` и `ClientPackets.java` (100% базовых реестров).
- 32/33 профиля имеют отдельный `ExClientPackets.java`; 1/33 не имеют (не подменяются пустым расширенным перечнем).
- Нормализовано 26441 S2C, 5622 C2S и 12959 C2S_EX записей; всего 45022. `5251` клиентских записей явно имеют `null`-фабрику.
- Точность относится только к указанному commit и профилю: одинаковая protocol revision не доказывает одинаковую схему поля или набор сообщений.

## Профили и счётчики

| Профиль | AllowedProtocolRevisions | Реестр | S2C | C2S | C2S_EX | Явно без обработчика | ExClientPackets |
|---|---:|---|---:|---:|---:|---:|---|
| `C1_HarbingersOfWar` | 419 | [C1_HarbingersOfWar.tsv](C1_HarbingersOfWar.tsv) | 160 | 127 | 0 | 1 | absent |
| `C4_ScionsOfDestiny` | 660 | [C4_ScionsOfDestiny.tsv](C4_ScionsOfDestiny.tsv) | 254 | 160 | 33 | 3 | present |
| `CT_0_Interlude` | 746 | [CT_0_Interlude.tsv](CT_0_Interlude.tsv) | 270 | 161 | 46 | 3 | present |
| `CT_2.4_Epilogue` | 152 | [CT_2.4_Epilogue.tsv](CT_2.4_Epilogue.tsv) | 448 | 170 | 125 | 38 | present |
| `CT_2.6_HighFive` | 267, 268, 271, 273 | [CT_2.6_HighFive.tsv](CT_2.6_HighFive.tsv) | 485 | 170 | 143 | 44 | present |
| `01.0_Ertheia` | 603, 606, 607, 610 | [01.0_Ertheia.tsv](01.0_Ertheia.tsv) | 633 | 170 | 251 | 63 | present |
| `02.5_Underground` | 28 | [02.5_Underground.tsv](02.5_Underground.tsv) | 657 | 170 | 268 | 71 | present |
| `03.0_Helios` | 64 | [03.0_Helios.tsv](03.0_Helios.tsv) | 691 | 170 | 283 | 82 | present |
| `04.0_GrandCrusade` | 110 | [04.0_GrandCrusade.tsv](04.0_GrandCrusade.tsv) | 721 | 170 | 303 | 94 | present |
| `05.0_Salvation` | 140 | [05.0_Salvation.tsv](05.0_Salvation.tsv) | 763 | 170 | 342 | 122 | present |
| `06.0_Fafurion` | 166 | [06.0_Fafurion.tsv](06.0_Fafurion.tsv) | 772 | 170 | 346 | 123 | present |
| `07.0_PreludeOfWar` | 228 | [07.0_PreludeOfWar.tsv](07.0_PreludeOfWar.tsv) | 846 | 170 | 417 | 178 | present |
| `08.2_Homunculus` | 286 | [08.2_Homunculus.tsv](08.2_Homunculus.tsv) | 897 | 170 | 461 | 198 | present |
| `09.2_ReturnOfTheQueenAnt` | 311 | [09.2_ReturnOfTheQueenAnt.tsv](09.2_ReturnOfTheQueenAnt.tsv) | 951 | 170 | 505 | 231 | present |
| `10.3_MasterClass` | 388 | [10.3_MasterClass.tsv](10.3_MasterClass.tsv) | 1065 | 170 | 605 | 275 | present |
| `11.3_Shinemaker` | 447 | [11.3_Shinemaker.tsv](11.3_Shinemaker.tsv) | 1141 | 170 | 664 | 299 | present |
| `12.3_Superion` | 502 | [12.3_Superion.tsv](12.3_Superion.tsv) | 1192 | 171 | 706 | 318 | present |
| `13.1_OrcVillage` | 507 | [13.1_OrcVillage.tsv](13.1_OrcVillage.tsv) | 1207 | 206 | 718 | 365 | present |
| `Classic_1.0` | 19 | [Classic_1.0.tsv](Classic_1.0.tsv) | 633 | 170 | 251 | 78 | present |
| `Classic_1.5_AgeOfSplendor` | 28 | [Classic_1.5_AgeOfSplendor.tsv](Classic_1.5_AgeOfSplendor.tsv) | 657 | 170 | 268 | 89 | present |
| `Classic_2.0_Saviors` | 64 | [Classic_2.0_Saviors.tsv](Classic_2.0_Saviors.tsv) | 691 | 170 | 283 | 94 | present |
| `Classic_2.5_Zaken` | 110 | [Classic_2.5_Zaken.tsv](Classic_2.5_Zaken.tsv) | 721 | 170 | 303 | 111 | present |
| `Classic_2.7_Antharas` | 140 | [Classic_2.7_Antharas.tsv](Classic_2.7_Antharas.tsv) | 763 | 170 | 342 | 149 | present |
| `Classic_2.9.5_Saviors` | 196 | [Classic_2.9.5_Saviors.tsv](Classic_2.9.5_Saviors.tsv) | 844 | 170 | 402 | 190 | present |
| `Classic_2.9_SecretOfEmpire` | 166 | [Classic_2.9_SecretOfEmpire.tsv](Classic_2.9_SecretOfEmpire.tsv) | 772 | 170 | 346 | 141 | present |
| `Classic_3.0_TheKamael` | 228 | [Classic_3.0_TheKamael.tsv](Classic_3.0_TheKamael.tsv) | 846 | 170 | 417 | 191 | present |
| `Classic_3.5_TalesUntold` | 286 | [Classic_3.5_TalesUntold.tsv](Classic_3.5_TalesUntold.tsv) | 909 | 170 | 472 | 200 | present |
| `Essence_04.2_DwellingOfSpirits` | 286 | [Essence_04.2_DwellingOfSpirits.tsv](Essence_04.2_DwellingOfSpirits.tsv) | 897 | 170 | 461 | 185 | present |
| `Essence_05.2_FrostLord` | 311 | [Essence_05.2_FrostLord.tsv](Essence_05.2_FrostLord.tsv) | 951 | 170 | 505 | 192 | present |
| `Essence_06.3_Crusader` | 388 | [Essence_06.3_Crusader.tsv](Essence_06.3_Crusader.tsv) | 1065 | 170 | 605 | 242 | present |
| `Essence_07.3_SevenSigns` | 447 | [Essence_07.3_SevenSigns.tsv](Essence_07.3_SevenSigns.tsv) | 1140 | 170 | 664 | 277 | present |
| `Essence_08.3_Guardians` | 502 | [Essence_08.3_Guardians.tsv](Essence_08.3_Guardians.tsv) | 1192 | 171 | 706 | 279 | present |
| `Essence_09.1_Warg` | 507 | [Essence_09.1_Warg.tsv](Essence_09.1_Warg.tsv) | 1207 | 206 | 718 | 325 | present |

## Быстрый поиск

`rg -n $'\tEX_HOMUNCULUS_SUMMON\t' docs/protocol/client-reference/offline/mobius` найдёт регистрацию сообщения во всех снимках. Для номерного поиска используйте границы столбцов: `rg -n $'\t0xFE\t0x259\t' docs/protocol/client-reference/offline/mobius`. Оба поиска опираются на кодировку и нормализацию TSV выше, а не на ordinal перечисления.
