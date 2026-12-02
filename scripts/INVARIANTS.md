# Инварианты. Сборка комплекта

[Реестр проекта](../INVARIANTS.md) · [REQUIREMENT-DOC-03](../docs/requirements.md#requirement-doc-03) · [Сценарий сборки](build-windows.sh)

| ID | Инвариант |
|---|---|
| <a id="inv-gl-06"></a>`INV-GL-06` | При сборке адаптера для `i686-pc-windows-gnu` наличие `_Unwind_Resume` в `libgcc_eh.a` проверяется пробной линковкой. Результат пробы определяет необходимость резервного объекта для используемой версии MinGW, включая GCC 16.2.0+. |
