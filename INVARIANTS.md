# Инварианты `ghostline`

При изменении кода сверяйте гарантии в `INVARIANTS.md` того же каталога. Изменившуюся гарантию обновляйте в той же правке. Каждый ID закреплён за одной формулировкой и сохраняется при её переносе. [Требование к инвариантам](docs/requirements.md#requirement-doc-06)

## Общий контракт

### INV-GL-04

| ID | Инвариант |
|---|---|
| [INV-GL-04](#inv-gl-04) | Формат кодека и обе спецификации IPC должны оставаться согласованными. Несовместимое изменение бинарного формата требует новой версии протокола. |

[Спецификация IPC v1](docs/ghostline/04-ipc-v1.md) · [Кодек](crates/ghostline-proto/src/lib.rs)

## Инварианты каталогов

Название области открывает документ целиком. Ссылка с номером ведёт к заголовку инварианта и его определению. Для каждого нового ID добавляйте Markdown-заголовок с точным идентификатором.

| Область | ID и определения |
|---|---|
| [Кодек IPC v1](crates/ghostline-proto/src/INVARIANTS.md) | [INV-GL-01](crates/ghostline-proto/src/INVARIANTS.md#inv-gl-01), [INV-GL-41](crates/ghostline-proto/src/INVARIANTS.md#inv-gl-41), [INV-GL-60](crates/ghostline-proto/src/INVARIANTS.md#inv-gl-60), [INV-GL-65](crates/ghostline-proto/src/INVARIANTS.md#inv-gl-65) |
| [Кодек игрового протокола L2](crates/ghostline-l2/src/INVARIANTS.md) | [INV-GL-50](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-50), [INV-GL-51](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-51), [INV-GL-52](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-52), [INV-GL-53](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-53), [INV-GL-54](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-54), [INV-GL-55](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-55), [INV-GL-58](crates/ghostline-l2/src/INVARIANTS.md#inv-gl-58) |
| [Агент](crates/ghostline-agent/src/INVARIANTS.md) | [INV-GL-42](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-42), [INV-GL-43](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-43), [INV-GL-44](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-44), [INV-GL-45](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-45), [INV-GL-46](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-46), [INV-GL-47](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-47), [INV-GL-48](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-48), [INV-GL-49](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-49), [INV-GL-59](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-59), [INV-GL-61](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-61), [INV-GL-62](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-62), [INV-GL-63](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-63), [INV-GL-64](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-64), [INV-GL-66](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-66), [INV-GL-67](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-67), [INV-GL-68](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-68), [INV-GL-69](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-69), [INV-GL-70](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-70), [INV-GL-71](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-71), [INV-GL-72](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-72), [INV-GL-73](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-73), [INV-GL-74](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-74), [INV-GL-75](crates/ghostline-agent/src/INVARIANTS.md#inv-gl-75) |
| [Сессия адаптера](crates/ghostline-adapter/src/INVARIANTS.md) | [INV-GL-02](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-02), [INV-GL-03](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-03), [INV-GL-28](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-28), [INV-GL-31](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-31), [INV-GL-38](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-38), [INV-GL-39](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-39), [INV-GL-40](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-40) |
| [Очередь наблюдений](crates/ghostline-adapter/src/hook/INVARIANTS.md) | [INV-GL-32](crates/ghostline-adapter/src/hook/INVARIANTS.md#inv-gl-32), [INV-GL-37](crates/ghostline-adapter/src/hook/INVARIANTS.md#inv-gl-37) |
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
| [Исходники исследовательских диаграмм](docs/archive/research/INVARIANTS.md) | [INV-GL-21](docs/archive/research/INVARIANTS.md#inv-gl-21) |
| [Внутренняя документация](docs/ghostline/INVARIANTS.md) | [INV-GL-56](docs/ghostline/INVARIANTS.md#inv-gl-56) |
| [Внешняя документация](docs/external/INVARIANTS.md) | [INV-GL-57](docs/external/INVARIANTS.md#inv-gl-57) |

> `INV-GL-22` (отрицательные проверки этапа 0) снят вместе с архивным стендом
> `archive/stage0`: стенд исключён, гарантии этапа 0 остаются в истории Git.
> Номер больше не переиспользуется.

## Предложения этапа 1

В § 14 плана этапа 1 зарезервированы [INV-GL-07](docs/archive/stage1/03-injection-and-control-flow.md#inv-gl-07), [INV-GL-08](docs/archive/stage1/03-injection-and-control-flow.md#inv-gl-08), [INV-GL-09](docs/archive/stage1/03-injection-and-control-flow.md#inv-gl-09), [INV-GL-10](docs/archive/stage1/03-injection-and-control-flow.md#inv-gl-10), [INV-GL-11](docs/archive/stage1/03-injection-and-control-flow.md#inv-gl-11), [INV-GL-12](docs/archive/stage1/03-injection-and-control-flow.md#inv-gl-12). При принятии предложения его ID переходит к модулю реализации после проверки поведения.

## Инварианты этапа 0

Прежние ID сохранены за исходными определениями. Определения стенда `archive/stage0` (INV-S0-*) исключены вместе с каталогом; они остаются в истории Git и не переиспользуются.

| Область | ID и определения |
|---|---|
| [Диаграмма приёмки](docs/archive/stage0/INVARIANTS.md) | [INV-PLAN-IPC-01](docs/archive/stage0/INVARIANTS.md#inv-plan-ipc-01), [INV-PLAN-IPC-02](docs/archive/stage0/INVARIANTS.md#inv-plan-ipc-02) |
