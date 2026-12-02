# Сырые результаты статического сбора

Каталоги содержат неизменённые файлы, которые создал `collect-static.cmd`. Их не нужно править: разбор и выводы — в `docs/stage1/07-static-results.md`.

## `static-2026-12-02`

| Файл | Источник |
|---|---|
| `00-summary.txt` | сводка сборщика |
| `01-hashes.txt` | SHA-256 `l2.exe` и `Engine.dll` |
| `02-headers.txt` | `dumpbin /headers Engine.dll` |
| `03-imports.txt` | `dumpbin /imports` для `l2.exe` и `Engine.dll` |
| `04-exports.txt` | `dumpbin /exports Engine.dll` |
| `05-modules.txt` | модули процесса `l2.exe` |

Условия прогона: Windows 11 ARM64, клиент `C:\L2CAT\system\l2.exe` (PID 10320), 2 декабря 2026 года. Разбор: `docs/stage1/07-static-results.md`.
