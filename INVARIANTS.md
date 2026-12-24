# Инварианты `ghostline`

При изменении кода сверяйте гарантии в `INVARIANTS.md` того же каталога. Изменившуюся гарантию обновляйте в той же правке. Каждый ID закреплён за одной формулировкой и сохраняется при её переносе. [Требование к инвариантам](docs/requirements/infrastructure/README.md#requirement-infra-doc-06)

## Общий контракт

### INV-GL-04

| ID | Инвариант |
|---|---|
| [INV-GL-04](#inv-gl-04) | Формат кодека и обе спецификации IPC должны оставаться согласованными. Несовместимое изменение бинарного формата требует новой версии протокола. |

[Спецификация IPC v1](docs/ghostline/04-ipc-v1.md) · [Кодек](crates/ghostline-proto/src/lib.rs)

## Инварианты каталогов

Название области открывает документ целиком. Ссылка с номером ведёт к заголовку инварианта и его определению. Для индивидуального перехода добавляйте Markdown-заголовок с точным идентификатором. Общие таблицы и небольшие модули открываются целиком.

| Область | ID и определения |
|---|---|
| [Кодек IPC v1](crates/ghostline-proto/src/INVARIANTS.md) | [INV-GL-01](crates/ghostline-proto/src/INVARIANTS.md#inv-gl-01), [INV-GL-41](crates/ghostline-proto/src/INVARIANTS.md#inv-gl-41), [INV-GL-60](crates/ghostline-proto/src/INVARIANTS.md#inv-gl-60), [INV-GL-65](crates/ghostline-proto/src/INVARIANTS.md#inv-gl-65) |
| [Кодек игрового протокола L2](crates/ghostline-l2/src/INVARIANTS.md) | [INV-GL-50](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-50), [INV-GL-51](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-51), [INV-GL-52](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-52), [INV-GL-53](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-53), [INV-GL-54](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-54), [INV-GL-55](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-55), [INV-GL-58](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-58), [INV-GL-83](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-83), [INV-GL-85](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-85) |
| [Агент](crates/ghostline-agent/src/INVARIANTS.md) | [INV-GL-42](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-42), [INV-GL-43](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-43), [INV-GL-44](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-44), [INV-GL-45](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-45), [INV-GL-46](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-46), [INV-GL-47](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-47), [INV-GL-48](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-48), [INV-GL-49](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-49), [INV-GL-59](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-59), [INV-GL-61](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-61), [INV-GL-62](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-62), [INV-GL-63](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-63), [INV-GL-64](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-64), [INV-GL-66](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-66), [INV-GL-67](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-67), [INV-GL-68](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-68), [INV-GL-69](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-69), [INV-GL-70](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-70), [INV-GL-71](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-71), [INV-GL-72](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-72), [INV-GL-73](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-73), [INV-GL-74](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-74), [INV-GL-75](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-75), [INV-GL-76](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-76), [INV-GL-79](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-79), [INV-GL-80](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-80), [INV-GL-81](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-81), [INV-GL-84](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-84), [INV-GL-86](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-86), [INV-GL-87](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-87), [INV-GL-88](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-88), [INV-GL-89](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-89), [INV-GL-90](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-90) |
| [Сессия адаптера](crates/ghostline-adapter/src/INVARIANTS.md) | [INV-GL-02](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-02), [INV-GL-03](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-03), [INV-GL-28](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-28), [INV-GL-31](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-31), [INV-GL-38](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-38), [INV-GL-39](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-39), [INV-GL-40](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-40), [INV-GL-78](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-78), [INV-GL-82](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-82) |
| [Очередь наблюдений](crates/ghostline-adapter/src/hook/INVARIANTS.md) | [INV-GL-32](crates/ghostline-adapter/src/hook/INVARIANTS.md#inv-gl-32), [INV-GL-37](crates/ghostline-adapter/src/hook/INVARIANTS.md#inv-gl-37), [INV-GL-77](crates/ghostline-adapter/src/hook/INVARIANTS.md#inv-gl-77) |
| [Командная строка](crates/ghostline-ctl/src/INVARIANTS.md) | [INV-GL-05](crates/ghostline-ctl/src/INVARIANTS.md#inv-gl-05), [INV-GL-23](crates/ghostline-ctl/src/INVARIANTS.md#inv-gl-23) |
| [Тестовый клиент probe](crates/ghostline-probe/src/INVARIANTS.md) | [INV-GL-24](crates/ghostline-probe/src/INVARIANTS.md#inv-gl-24), [INV-GL-27](crates/ghostline-probe/src/INVARIANTS.md#inv-gl-27), [INV-GL-29](crates/ghostline-probe/src/INVARIANTS.md#inv-gl-29) |
| [Сборка релиза](scripts/INVARIANTS.md) | [INV-GL-06](scripts/INVARIANTS.md#inv-gl-06), [INV-GL-26](scripts/INVARIANTS.md#inv-gl-26), [INV-GL-36](scripts/INVARIANTS.md#inv-gl-36) |
| [Проверка архитектуры](native/INVARIANTS.md) | [INV-GL-13](native/INVARIANTS.md#inv-gl-13) |
| [Лаунчер релиза](crates/ghostline-launcher/src/INVARIANTS.md) | [INV-GL-25](crates/ghostline-launcher/src/INVARIANTS.md#inv-gl-25), [INV-GL-30](crates/ghostline-launcher/src/INVARIANTS.md#inv-gl-30) |
| [Проверка таймаута CLI](crates/ghostline-ctl/tests/INVARIANTS.md) | [INV-GL-14](crates/ghostline-ctl/tests/INVARIANTS.md#inv-gl-14) |
| [Хранение результатов](tools/collect/automate/INVARIANTS.md) | [INV-GL-15](tools/collect/automate/INVARIANTS.md#inv-gl-15), [INV-GL-35](tools/collect/automate/INVARIANTS.md#inv-gl-35) |
| [Завершение запуска CDB](tools/collect/cdb/INVARIANTS.md) | [INV-GL-16](tools/collect/cdb/INVARIANTS.md#inv-gl-16) |
| [Выбор процесса](tools/collect/lib/INVARIANTS.md) | [INV-GL-17](tools/collect/lib/INVARIANTS.md#inv-gl-17), [INV-GL-34](tools/collect/lib/INVARIANTS.md#inv-gl-34) |
| [Статический отчёт](tools/collect/INVARIANTS.md) | [INV-GL-18](tools/collect/INVARIANTS.md#inv-gl-18), [INV-GL-33](tools/collect/INVARIANTS.md#inv-gl-33) |
| [Локальный контрольный прогон](tools/collect/test/INVARIANTS.md) | [INV-GL-19](tools/collect/test/INVARIANTS.md#inv-gl-19) |
| [Статус сценариев](tools/collect/x64dbg/INVARIANTS.md) | [INV-GL-20](tools/collect/x64dbg/INVARIANTS.md#inv-gl-20) |
| [Исходники исследовательских диаграмм](docs/protocol/research/INVARIANTS.md) | [INV-GL-21](docs/protocol/research/INVARIANTS.md#inv-gl-21) |
| [Внутренняя документация](docs/ghostline/INVARIANTS.md) | [INV-GL-56](docs/ghostline/INVARIANTS.md#inv-gl-56) |
| [Внешняя документация](docs/external/INVARIANTS.md) | [INV-GL-57](docs/external/INVARIANTS.md#inv-gl-57) |
| [Диаграмма приёмки](docs/ghostline/09-channel-acceptance.md) | [INV-PLAN-IPC-01](docs/ghostline/INVARIANTS.md#inv-plan-ipc-01), [INV-PLAN-IPC-02](docs/ghostline/INVARIANTS.md#inv-plan-ipc-02) |

## Сборочные модули и документация

| Область | Определения |
|---|---|
| Сборка приложения агента | [build.rs](crates/ghostline-agent/INVARIANTS.md) |
| Сборка лаунчера | [build.rs](crates/ghostline-launcher/INVARIANTS.md) |
| Схемы взаимодействия | [Архитектура](docs/architecture/INVARIANTS.md) |
| Синхронные разделы | [Обмен](docs/sync/INVARIANTS.md) · [Требования и обмен](docs/requirements/INVARIANTS.md) · [Источники](docs/sources/INVARIANTS.md) · [Протоколы](docs/protocol/INVARIANTS.md) |
| Общие диаграммы | [Справочники](docs/protocol/client-reference/INVARIANTS.md) · [Проекция Ghostline](docs/protocol/ghostline/INVARIANTS.md) |

## Зарезервированные идентификаторы

Не присваивайте новым гарантиям идентификаторы `INV-S0-*` и `INV-GL-22`. Идентификаторы `INV-GL-07`–`INV-GL-12` зарезервированы за предложениями по исполнению команд, границам кадра, проверке профиля, подтверждению результата, неблокирующей обработке и завершению работы. Действующие гарантии проверяйте по таблице выше.
