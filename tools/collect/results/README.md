# Сырые результаты сбора

Каталоги содержат неизменённые файлы, которые создали `collect-static.cmd` и x32dbg. Их не нужно править: разбор и выводы — в [`docs/archive/stage1/07-static-results.md`](../../../docs/archive/stage1/07-static-results.md).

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

Снято на том же стенде Windows 11 x64. В журнале 32 события `RCV` в одном потоке `tid=17E4`, ни одного `SND` (точка `send` была выключена). Разбор — [`docs/archive/stage1/07-static-results.md`](../../../docs/archive/stage1/07-static-results.md) §8.

## `scenario-2-rcv-send-2026-12-02.txt`

Второй прогон на том же стенде после проверки базы `Engine.dll`: включены обе точки, `ws2_32.recv` и `ws2_32.send`, с условием `0` и логом.

Файл содержит ту часть журнала, которая предшествует аварийному завершению. В нём 11 событий `RCV` в потоке `tid=279C` с адресом возврата `0x00DD0A03`, ни одного `SND`, затем массовый выход потоков и `Process stopped with exit code 0x4000001F (1073741855)`. Разбор — [`docs/archive/stage1/07-static-results.md`](../../../docs/archive/stage1/07-static-results.md) §8.1 и §8.4.

## `scenario-3-hardware-send-2026-12-02.txt`

Третий прогон на том же стенде: программную точку `send` сняли (`Breakpoint disabled!`) и вместо неё поставили аппаратную на `ws2_32.send` (`Hardware breakpoint at 75D875A0 set!`, база `ws2_32` `0x75D70000` плюс смещение `0x175A0`). База `Engine.dll` в этом запуске — `0x00C30000` (`BASE=C30000`, `CHECK=C30000`).

Файл содержит окно сбоя движка (`General protection fault!` в цепочке `UInput::ExecInputCommands`) и следующий за ним журнал x32dbg. В журнале 11 событий `RCV` в потоке `tid=7F0` с адресом возврата `0x00D50A03`, ни одного `SND`; клиент завершился не с `0x4000001F`, а с кодом `0x1`. Разбор — [`docs/archive/stage1/07-static-results.md`](../../../docs/archive/stage1/07-static-results.md) §8.1 и §8.5.
