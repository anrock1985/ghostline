# Сырые результаты сбора

Каталоги содержат неизменённые файлы, которые создали `collect-static.cmd` и x32dbg. Их не нужно править: разбор и выводы — в `docs/stage1/07-static-results.md`.

## `static-2026-12-02-x64`

Снято на Windows 11 x64 (компьютер `DESKTOP-8GPVB3U`), 2 декабря 2026 года, 03:43:00.

| Файл | Источник |
|---|---|
| `00-summary.txt` | сводка сборщика |
| `01-hashes.txt` | SHA-256 `l2.exe` и `Engine.dll` |
| `02-headers.txt` | `dumpbin /headers Engine.dll` |
| `03-imports.txt` | `dumpbin /imports` для `l2.exe` и `Engine.dll` |
| `04-exports.txt` | `dumpbin /exports Engine.dll` |
| `05-modules.txt` | модули процесса `l2.exe` (PID 19812, 145 модулей) |

## `scenario-1-rcv-2026-12-02.txt`

Журнал x32dbg для сценария 1: включена только точка `ws2_32.recv`, точка `send` отключена. Скрипт — `tools/collect/x64dbg/collect-both.txt`.

Снято на том же стенде Windows 11 x64. В журнале 32 события `RCV` в одном потоке `tid=17E4`, ни одного `SND` (точка `send` была выключена). Разбор — `docs/stage1/07-static-results.md` §8.
