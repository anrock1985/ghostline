# Инварианты `ghostline`

При изменении кода сверяйте гарантии в `INVARIANTS.md` того же каталога. Изменившуюся гарантию обновляйте в той же правке. Каждый ID закреплён за одной формулировкой и сохраняется при её переносе. [Требование к инвариантам](docs/requirements.md#requirement-doc-06)

## Общий контракт

### INV-GL-04

| ID | Инвариант |
|---|---|
| [INV-GL-04](#inv-gl-04) | Формат кодека и обе спецификации IPC должны оставаться согласованными. Несовместимое изменение бинарного формата требует новой версии протокола. |

[Спецификация ghostline](docs/protocol-v1.md) · [Спецификация eidolon](https://github.com/anrock1985/eidolon/blob/master/docs/architecture/07-ghostline-contract.md) · [Кодек](crates/ghostline-proto/src/lib.rs)

## Инварианты каталогов

Название области открывает документ целиком. Ссылка с номером ведёт к заголовку инварианта и его определению. Для каждого нового ID добавляйте Markdown-заголовок с точным идентификатором.

| Область | ID и определения |
|---|---|
| [Кодек IPC v1](crates/ghostline-proto/src/INVARIANTS.md) | [INV-GL-01](crates/ghostline-proto/src/INVARIANTS.md#inv-gl-01) |
| [Сессия адаптера](crates/ghostline-adapter/src/INVARIANTS.md) | [INV-GL-02](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-02), [INV-GL-03](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-03), [INV-GL-28](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-28), [INV-GL-31](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-31), [INV-GL-38](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-38), [INV-GL-39](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-39), [INV-GL-40](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-40) |
| [Очередь наблюдений](crates/ghostline-adapter/src/hook/INVARIANTS.md) | [INV-GL-32](crates/ghostline-adapter/src/hook/INVARIANTS.md#inv-gl-32), [INV-GL-37](crates/ghostline-adapter/src/hook/INVARIANTS.md#inv-gl-37) |
| [Командная строка](crates/ghostline-ctl/src/INVARIANTS.md) | [INV-GL-05](crates/ghostline-ctl/src/INVARIANTS.md#inv-gl-05), [INV-GL-23](crates/ghostline-ctl/src/INVARIANTS.md#inv-gl-23) |
| [Тестовый клиент probe](crates/ghostline-probe/src/INVARIANTS.md) | [INV-GL-24](crates/ghostline-probe/src/INVARIANTS.md#inv-gl-24), [INV-GL-27](crates/ghostline-probe/src/INVARIANTS.md#inv-gl-27), [INV-GL-29](crates/ghostline-probe/src/INVARIANTS.md#inv-gl-29) |
| [Сборка комплекта](scripts/INVARIANTS.md) | [INV-GL-06](scripts/INVARIANTS.md#inv-gl-06), [INV-GL-26](scripts/INVARIANTS.md#inv-gl-26), [INV-GL-36](scripts/INVARIANTS.md#inv-gl-36) |
| [Проверка архитектуры](native/INVARIANTS.md) | [INV-GL-13](native/INVARIANTS.md#inv-gl-13) |
| [Пусковой файл комплекта](packaging/INVARIANTS.md) | [INV-GL-25](packaging/INVARIANTS.md#inv-gl-25), [INV-GL-30](packaging/INVARIANTS.md#inv-gl-30) |
| [Проверка таймаута CLI](crates/ghostline-ctl/tests/INVARIANTS.md) | [INV-GL-14](crates/ghostline-ctl/tests/INVARIANTS.md#inv-gl-14) |
| [Хранение результатов](tools/collect/automate/INVARIANTS.md) | [INV-GL-15](tools/collect/automate/INVARIANTS.md#inv-gl-15), [INV-GL-35](tools/collect/automate/INVARIANTS.md#inv-gl-35) |
| [Завершение запуска CDB](tools/collect/cdb/INVARIANTS.md) | [INV-GL-16](tools/collect/cdb/INVARIANTS.md#inv-gl-16) |
| [Выбор процесса](tools/collect/lib/INVARIANTS.md) | [INV-GL-17](tools/collect/lib/INVARIANTS.md#inv-gl-17), [INV-GL-34](tools/collect/lib/INVARIANTS.md#inv-gl-34) |
| [Статический отчёт](tools/collect/INVARIANTS.md) | [INV-GL-18](tools/collect/INVARIANTS.md#inv-gl-18), [INV-GL-33](tools/collect/INVARIANTS.md#inv-gl-33) |
| [Локальный контрольный прогон](tools/collect/test/INVARIANTS.md) | [INV-GL-19](tools/collect/test/INVARIANTS.md#inv-gl-19) |
| [Статус сценариев](tools/collect/x64dbg/INVARIANTS.md) | [INV-GL-20](tools/collect/x64dbg/INVARIANTS.md#inv-gl-20) |
| [Исходники исследовательских диаграмм](docs/research/INVARIANTS.md) | [INV-GL-21](docs/research/INVARIANTS.md#inv-gl-21) |
| [Отрицательные проверки этапа 0](archive/stage0/faults/INVARIANTS.md) | [INV-GL-22](archive/stage0/faults/INVARIANTS.md#inv-gl-22) |

## Предложения этапа 1

В § 14 плана этапа 1 зарезервированы [INV-GL-07](docs/stage1/03-injection-and-control-flow.md#inv-gl-07), [INV-GL-08](docs/stage1/03-injection-and-control-flow.md#inv-gl-08), [INV-GL-09](docs/stage1/03-injection-and-control-flow.md#inv-gl-09), [INV-GL-10](docs/stage1/03-injection-and-control-flow.md#inv-gl-10), [INV-GL-11](docs/stage1/03-injection-and-control-flow.md#inv-gl-11), [INV-GL-12](docs/stage1/03-injection-and-control-flow.md#inv-gl-12). При принятии предложения его ID переходит к модулю реализации после проверки поведения.

## Инварианты этапа 0

Прежние ID сохранены за исходными определениями.

| Область | ID и определения |
|---|---|
| [Диаграмма приёмки](docs/stage0/INVARIANTS.md) | [INV-PLAN-IPC-01](docs/stage0/INVARIANTS.md#inv-plan-ipc-01), [INV-PLAN-IPC-02](docs/stage0/INVARIANTS.md#inv-plan-ipc-02) |
| [Архивный стенд](archive/stage0/INVARIANTS.md) | [INV-S0-01](archive/stage0/INVARIANTS.md#inv-s0-01), [INV-S0-02](archive/stage0/INVARIANTS.md#inv-s0-02), [INV-S0-03](archive/stage0/INVARIANTS.md#inv-s0-03), [INV-S0-04](archive/stage0/INVARIANTS.md#inv-s0-04), [INV-S0-05](archive/stage0/INVARIANTS.md#inv-s0-05), [INV-S0-06](archive/stage0/INVARIANTS.md#inv-s0-06), [INV-S0-07](archive/stage0/INVARIANTS.md#inv-s0-07), [INV-S0-08](archive/stage0/INVARIANTS.md#inv-s0-08), [INV-S0-09](archive/stage0/INVARIANTS.md#inv-s0-09) |
| [Стенд Go](archive/stage0/go/INVARIANTS.md) | [INV-S0-GO-01](archive/stage0/go/INVARIANTS.md#inv-s0-go-01), [INV-S0-GO-02](archive/stage0/go/INVARIANTS.md#inv-s0-go-02) |
| [Стенд Rust](archive/stage0/rust/INVARIANTS.md) | [INV-S0-RUST-01](archive/stage0/rust/INVARIANTS.md#inv-s0-rust-01), [INV-S0-RUST-02](archive/stage0/rust/INVARIANTS.md#inv-s0-rust-02) |
| [Панель Go](archive/stage0/go/ig/INVARIANTS.md) | [INV-S0-GO-IG-01](archive/stage0/go/ig/INVARIANTS.md#inv-s0-go-ig-01), [INV-S0-GO-IG-02](archive/stage0/go/ig/INVARIANTS.md#inv-s0-go-ig-02) |
