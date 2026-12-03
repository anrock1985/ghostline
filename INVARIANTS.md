# Инварианты `ghostline`

При изменении кода сверяйте гарантии в `INVARIANTS.md` того же каталога. Изменившуюся гарантию обновляйте в той же правке. Каждый ID закреплён за одной формулировкой и сохраняется при её переносе. [Требование к инвариантам](docs/requirements.md#requirement-doc-06)

## Общий контракт

| ID | Инвариант |
|---|---|
| <a id="inv-gl-04"></a>`INV-GL-04` | Формат кодека и обе спецификации IPC должны оставаться согласованными. Несовместимое изменение бинарного формата требует новой версии протокола. |

[Спецификация ghostline](docs/protocol-v1.md) · [Спецификация eidolon](https://github.com/anrock1985/eidolon/blob/master/docs/architecture/07-ghostline-contract.md) · [Кодек](crates/ghostline-proto/src/lib.rs)

## Инварианты каталогов

| Область | ID и определения |
|---|---|
| Кодек IPC v1 | [INV-GL-01](crates/ghostline-proto/src/INVARIANTS.md#inv-gl-01) |
| Сессия адаптера | [INV-GL-02](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-02), [INV-GL-03](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-03), [INV-GL-28](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-28), [INV-GL-31](crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-31) |
| Командная строка | [INV-GL-05](crates/ghostline-ctl/src/INVARIANTS.md#inv-gl-05), [INV-GL-23](crates/ghostline-ctl/src/INVARIANTS.md#inv-gl-23) |
| Тестовый клиент probe | [INV-GL-24](crates/ghostline-probe/src/INVARIANTS.md#inv-gl-24), [INV-GL-27](crates/ghostline-probe/src/INVARIANTS.md#inv-gl-27), [INV-GL-29](crates/ghostline-probe/src/INVARIANTS.md#inv-gl-29) |
| Сборка комплекта | [INV-GL-06](scripts/INVARIANTS.md#inv-gl-06), [INV-GL-26](scripts/INVARIANTS.md#inv-gl-26) |
| Проверка архитектуры | [INV-GL-13](native/INVARIANTS.md#inv-gl-13) |
| Пусковой файл комплекта | [INV-GL-25](packaging/INVARIANTS.md#inv-gl-25), [INV-GL-30](packaging/INVARIANTS.md#inv-gl-30) |
| Проверка таймаута CLI | [INV-GL-14](crates/ghostline-ctl/tests/INVARIANTS.md#inv-gl-14) |
| Хранение результатов | [INV-GL-15](tools/collect/automate/INVARIANTS.md#inv-gl-15) |
| Завершение запуска CDB | [INV-GL-16](tools/collect/cdb/INVARIANTS.md#inv-gl-16) |
| Выбор процесса | [INV-GL-17](tools/collect/lib/INVARIANTS.md#inv-gl-17) |
| Статический отчёт | [INV-GL-18](tools/collect/INVARIANTS.md#inv-gl-18) |
| Локальный контрольный прогон | [INV-GL-19](tools/collect/test/INVARIANTS.md#inv-gl-19) |
| Статус сценариев | [INV-GL-20](tools/collect/x64dbg/INVARIANTS.md#inv-gl-20) |
| Исходники исследовательских диаграмм | [INV-GL-21](docs/research/INVARIANTS.md#inv-gl-21) |
| Отрицательные проверки этапа 0 | [INV-GL-22](archive/stage0/faults/INVARIANTS.md#inv-gl-22) |

Номера `INV-GL-07`–`INV-GL-12` заняты предложениями в § 14 плана этапа 1. При принятии предложения его ID переходит к модулю реализации после проверки поведения.

Прежние ID сохранены в [диаграмме приёмки](docs/stage0/INVARIANTS.md), [архивном стенде](archive/stage0/INVARIANTS.md), его реализациях на [Go](archive/stage0/go/INVARIANTS.md) и [Rust](archive/stage0/rust/INVARIANTS.md) и [архивной панели Go](archive/stage0/go/ig/INVARIANTS.md).
