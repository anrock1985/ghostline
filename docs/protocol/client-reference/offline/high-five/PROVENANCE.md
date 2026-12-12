# Происхождение и лицензия

## Первичный материал

| Атрибут | Значение |
| --- | --- |
| Проект | `npetrovski/l2js-client` |
| Закреплённый commit | `51f1cb105bcff442d9cfb3d42d2ec733c6716655` |
| Проверяемая версия | [Дерево первичного источника](https://github.com/npetrovski/l2js-client/tree/51f1cb105bcff442d9cfb3d42d2ec733c6716655) |
| package metadata | `l2js-client` 1.1.0; chronicle High Five; protocols 268, 271, 273 |
| Лицензия исходника | MIT, Copyright (c) 2020 Nikolay Petrovski |
| Материал этого каталога | самостоятельные русскоязычные нейтральные схемы 293 обычных игровых классов (177 S→C, 116 C→S), команд, enum и полей модели |

Код или существенные выдержки первичного материала в снимок не копируются;
лицензия зафиксирована как атрибут происхождения, а не как лицензия новых
схем. Порядок полей и нейтральные названия проверены по закреплённому исходнику.

## Использованные локальные файлы

`src/network/incoming/game/GameClientPacket.ts`; `x05_SpawnItem.ts`;
`x08_DeleteObject.ts`; `x0C_NpcInfo.ts`; `x11_ItemList.ts`;
`x16_DropItem.ts`; `x17_GetItem.ts`; `x18_StatusUpdate.ts`;
`x1F_ActionFailed.ts`; `x21_InventoryUpdate.ts`; `x23_TargetSelected.ts`;
`x2F_MoveToLocation.ts`; `x31_CharInfo.ts`; `x32_UserInfo.ts`;
`x4E_PartySmallWindowAll.ts`; `x79_ValidateLocation.ts`;
`x85_AbnormalStatusUpdate.ts`; `xB9_MyTargetSelected.ts`;
`xBA_PartyMemberPosition.ts`; `xF4_PartySpelled.ts`; соответствующие игровые
mutator-классы; `x1F_Action.ts`, `x32_AttackRequest.ts`,
`x39_RequestMagicSkillUse.ts`; `CommandTarget.ts`, `CommandAttack.ts`,
`CommandCast.ts`; `package.json`; `LICENSE.txt`.

Для автономных кодеков дополнительно прочитаны все файлы `src/enums/*.ts` и
модели `L2Object`, `L2Creature`, `L2Character`, `L2User`, `L2Item`, `L2Buff`,
`L2PartyMember`, `L2DroppedItem`, `L2Skill`.

## Повторная проверка

1. Убедиться, что рабочее дерево источника указывает ровно на указанный commit.
2. Сверить package metadata и полный текст `LICENSE.txt`.
3. Для каждой схемы сопоставить последовательность типов, ветви и циклы с
   классом и затем проверить выбранный мутатор.
4. Не считать компиляцию или сетевой сеанс проверкой этого справочника: его
   цель — читаемая статическая трассировка данных.
