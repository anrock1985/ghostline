# 03. Среда разработки ghostline на Windows

<a id="среда-разработки-ghostline-на-windows" name="среда-разработки-ghostline-на-windows"></a>

Пример стенда — чистая Windows 11 ARM64 в VMware Fusion на Mac с Apple Silicon. Windows запускает приложения x86 и x64 через встроенную эмуляцию. Для сценариев x32dbg проверенные данные сняты на отдельной Windows 11 x64 (Intel/NVIDIA): там точка `recv` работает, а `Engine.dll` скрыта от списка модулей. Пусковые файлы `.cmd` вызывают штатный Windows PowerShell 5.1. [Windows 11 ARM64](https://www.microsoft.com/software-download/windows11arm64) · [Windows 11 в VMware Fusion](https://knowledge.broadcom.com/external/article/315609/) · [Эмуляция x86 и x64](https://learn.microsoft.com/en-us/windows/arm/apps-on-arm-x86-emulation)

## Что установить

| Задача | Инструменты |
|---|---|
| Получать исходники через Git | **Git for Windows ARM64**. Для работы с распакованным ZIP этот шаг можно пропустить. [Скачать Git for Windows](https://git-scm.com/install/windows) |
| Получить отчёты о заголовках, импортах и экспортах PE | **Visual Studio Build Tools 2022**. Выберите нагрузку **«Разработка классических приложений на C++»** и компонент **MSVC v143 — C++ x64/x86 build tools**. Этот компонент содержит `dumpbin.exe`. [Скачать установщик](https://aka.ms/vs/17/release/vs_buildtools.exe) · [Список компонентов](https://learn.microsoft.com/en-us/visualstudio/install/workload-component-id-vs-build-tools?view=vs-2022#desktop-development-with-c) |
| Собрать проект и запустить тесты Rust | В том же установщике выберите **Windows 11 SDK** для линковки через MSVC. Установите **Rust stable** через rustup. [Установка Rust на Windows](https://rust-lang.github.io/rustup/installation/windows.html) · [Скачать rustup](https://rustup.rs/) |
| Собрать Windows-комплект с x86-адаптером и загрузчиком | **MSYS2** с окружением **MINGW32** и пакетом `mingw-w64-i686-gcc`. Пакет добавляет `i686-w64-mingw32-gcc`, который вызывает скрипт сборки. [Скачать MSYS2](https://www.msys2.org/) · [Пакет GCC](https://packages.msys2.org/packages/mingw-w64-i686-gcc) |

Распакуйте исходники на локальный диск гостевой Windows, например в `C:\Bot\ghostline`. При переносе файлов сохраняйте CRLF в `.cmd` и UTF-8 с BOM в PowerShell-скриптах из `tools/collect`. В репозитории эти форматы уже применены. [Настройки Git для `.cmd`](../../../.gitattributes) · [Кодировки Windows PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding?view=powershell-5.1)

## Сборка и тесты

Windows-комплект включает x86-адаптер и загрузчик, x64-версии CLI `ghostline-ctl` и тестового клиента `ghostline-probe`. Скрипт явно задаёт цель `i686-pc-windows-gnu` для адаптера. На Windows CLI и probe собираются активным тулчейном (получается `.exe` без внешнего линкера); на macOS/Linux они кросс-собираются под `x86_64-pc-windows-gnu`, и тогда нужен `x86_64-w64-mingw32-gcc`. [Манифест Rust](../../../Cargo.toml) · [Скрипт сборки](../../../scripts/build-windows.sh)

### Вариант A. Собрать на Windows (в гостевой системе)

После установки rustup откройте новое окно PowerShell. Из корня репозитория выполните:

```powershell
rustup toolchain install stable
rustup target add i686-pc-windows-gnu
cargo test --workspace --locked
```

В терминале **MSYS2 MINGW64** (не MINGW32 — там только 32-битный GCC) обновите пакеты командой `pacman -Syu`. Если MSYS2 попросит перезапустить терминал, откройте его снова и повторите обновление. Затем установите 32-битный компилятор и утилиты ZIP и соберите комплект из корня репозитория.

```bash
pacman -S --needed mingw-w64-i686-gcc zip unzip
export PATH="$(cygpath -u "${CARGO_HOME:-$USERPROFILE/.cargo}")/bin:$PATH"
i686-w64-mingw32-gcc --version
bash scripts/build-windows.sh
```

MSYS2 по умолчанию сокращает унаследованный `PATH`. Строка `export PATH` добавляет Cargo, установленный через rustup. При успешной сборке каталог `builds/ghostline-<версия>/` содержит `ghostline-launcher.exe`, `ghostline.ini`, `INSTRUCTIONS.md`, `README.md`, `BUILD-INFO.txt` и `SHA256SUMS.txt`. Компоненты `ghostline-ctl.exe`, `ghostline-probe.exe`, `ghostline-loader-x86.exe` и `ghostline_adapter_x86.dll` встроены в лаунчер и отдельно не поставляются. [Как MSYS2 формирует `PATH`](https://www.msys2.org/wiki/MSYS2-introduction/#path)

### Вариант B. Собрать на macOS/Linux и перенести

Для сборки на хосте нужны `i686-w64-mingw32-gcc`, `x86_64-w64-mingw32-gcc`, `zip` и `unzip`. Запустите скрипт из корня репозитория.

```bash
bash scripts/build-windows.sh
```

Комплект публикуется в `builds/ghostline-<версия>/`. При изменении состава или бинарников выпускается новая версия: увеличьте `C` (патч) в корневом `Cargo.toml`. Скрипт не придумывает номер сам и отвергает версию не в формате `A.B.C`.

После сборки строка `ZIP-архив` показывает полный путь к `ghostline-<версия>.zip`. Перенесите архив на Windows-компьютер, распакуйте и запустите лаунчер из распакованного каталога — журналы появятся в его `logs/`. · [Выбор тулчейна в rustup](https://rust-lang.github.io/rustup/overrides.html)

## Цикл выпуска комплекта

Каждый комплект проходит один и тот же цикл. Версия — `A.B.C`, её единственный источник — `version` в корневом `Cargo.toml`; версия cargo и версия комплекта совпадают всегда.

| # | Шаг | Кто выполняет |
|---|---|---|
| 0 | Удалить прежние выпуски в `builds/`, временные файлы и артефакты cargo (`cargo clean`) | `scripts/build-windows.sh` |
| 1 | Собрать комплект из актуальных исходников | `scripts/build-windows.sh` |
| 2 | Разложить комплект в `builds/ghostline-<версия>/` | `scripts/build-windows.sh` |
| 3 | Упаковать каталог в `builds/ghostline-<версия>.zip` и проверить архив | `scripts/build-windows.sh` |
| 4 | Перенести zip на другой Windows-компьютер, распаковать и запустить `ghostline-launcher.exe` из распакованного каталога | человек |
| 5 | Журналы прогона пишутся в `logs/` распакованного каталога на том компьютере | лаунчер |
| 6 | Упаковать `logs/` и перенести обратно; прочитать журналы, выдать отчёт и список дальнейших действий | человек переносит, агент читает |
| 7 | Следующий запуск оформлять новым комплектом с увеличенным `C` | агент или разработчик |

Шаги 0–3 выполняет скрипт на машине сборки. Промежуточных каталогов нет: комплект и архив лежат прямо в `builds/`. Шаги 4–6 выполняются на Windows: путь к игре, кэш и клиент проверяются только там.

Правила шагов 4–6:

* **Сборка и прогон разнесены по машинам.** Здесь выполняются шаги 0–3, поэтому каталог `builds/ghostline-<версия>/logs/` в этом дереве не появляется, пока прогон не выполнен здесь же.
* Лаунчер запускается **только из распакованного каталога комплекта**: `ghostline.ini` и `logs/` берутся относительно него. Запуск из архива или из чужого каталога оставит настройки и журналы не там.
* Возвращённые журналы распаковываются в `runs/ghostline-<версия>/` — в каталог версии из `BUILD-INFO.txt`. `runs/` не участвует в сборке и не очищается вместе с `builds/`, поэтому журналы переживают следующий выпуск. Другое место допустимо, если человек назвал его явно.
* Если запуск выполнял человек, агент читает журналы после его команды о готовности. Если запуск выполнял агент сам, он читает журналы сразу после завершения лаунчера.
* Отчёт по прогону опирается на `logs/run-<дата-время>.log`, `logs/watch-<дата-время>.log` и `logs/ghostline-adapter-<PID-l2>.log`; состав и разбор — в [инструкции комплекта](../../../packaging/INSTRUCTIONS.md#4-артефакты-для-разбора).
* Шаг 7 не является пересборкой того же номера: шаг 0 очищает весь каталог `builds/`, поэтому пересборка без увеличения `C` не оставляет ни прежнего комплекта, ни его журналов.

Версия комплекта:

* имеет формат `A.B.C`;
* каждый новый комплект увеличивает `C` (патч) на единицу;
* берётся из `version` в корневом `Cargo.toml`, поэтому версия в cargo и версия комплекта совпадают. Скрипт сверяет формат и отвергает номер, который сам не сможет опубликовать.

## Проверка статического сборщика

Запустите `tools\collect\collect-static.cmd` двойным кликом, подтвердите UAC и выберите нужный `l2.exe`. Для полного отчёта рядом с ним должен лежать `Engine.dll`. В `C:\ghostline-data\00-summary.txt` проверьте хеши и путь к `dumpbin`, а в `02-headers.txt`, `03-imports.txt` и `04-exports.txt` — вывод PE-операций. Для списка модулей в момент сбора должен быть запущен клиент. [Инструкция для сборщика](../../../tools/collect/README.md#1-статика-collect-staticcmd)

На исходной Windows 11 ARM64 в VMware Fusion подтверждены запуск `.cmd`, запись хешей и получение списка модулей. Полный PE-отчёт и журнал сценария 1 получены 2 декабря 2026 года на Windows 11 x64: `dumpbin` найден в `Hostx64`, разбор — в [`docs/stage1/07-static-results.md`](../stage1/07-static-results.md), сырые файлы — в `tools/collect/results/static-2026-12-02-x64/`. Сборка Windows-комплекта на ARM64-ВМ ещё предстоит.

## Дополнительные инструменты

| Задача | Инструменты |
|---|---|
| `collect-x64dbg.cmd` | **x64dbg**. Для 32-битного приложения скрипт использует `x32dbg.exe`. [Скачать x64dbg](https://github.com/x64dbg/x64dbg/releases/latest) |
| `collect-cdb.cmd` | **Debugging Tools for Windows** из установщика Windows SDK. Проверьте, что установлен `Debuggers\x86\cdb.exe`. [Скачать Windows SDK](https://learn.microsoft.com/en-us/windows/apps/windows-sdk/downloads) · [Выбор компонента отладки](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/debugger-download-tools) |
| `collect-python.cmd` | **Python 3.13 x64**, `x32dbg.exe`, **Visual C++ Redistributable x86**, плагин **x64dbg-automate** и Python-пакет `x64dbg_automate`. Скрипт вызывает `python` по имени, поэтому проверьте `python --version` в новом окне `cmd.exe`. [Скачать Python](https://www.python.org/downloads/windows/) · [Скачать VC++ Runtime x86](https://aka.ms/vc14/vc_redist.x86.exe) · [Плагин](https://github.com/dariushoule/x64dbg-automate/releases) · [Пакет на PyPI](https://pypi.org/project/x64dbg_automate/0.9.2/) |
| Сборка архивного стенда `archive/stage0` (удалён) | **Go 1.24+** для варианта на Go, плюс Rust и MinGW для вариантов стенда. Стенд исключён из репозитория; при необходимости сборки возьмите исходники из истории Git. [Скачать Go](https://go.dev/dl/) |

Из корня репозитория выполните `python -m pip install -r tools\collect\automate\requirements.txt`. В файле закреплена опубликованная версия `x64dbg_automate==0.9.2`. На Windows ARM64 используйте Python x64: для него доступны готовые колёса всех зависимостей, включая `psutil`. [Требования коллектора](../../../tools/collect/automate/requirements.txt) · [Файлы psutil 6.1.1](https://pypi.org/project/psutil/6.1.1/#files)

Для сценариев на базе x32dbg используйте Windows x64 на компьютере с процессором Intel или AMD. В Windows 11 ARM64 x32dbg может подключиться к клиенту, но остановка процесса и точки останова могут не сработать. Python-коллектор использует тот же отладчик через плагин. [FAQ x64dbg об ARM64](https://github.com/x64dbg/x64dbg/wiki/Frequently-Asked-Questions) · [Проверка остановки в x32dbg](../../../tools/collect/README.md#если-после-pause-всё-ещё-running)

## Когда обновлять документ

При изменении скрипта сборки, цели Rust, цикла выпуска или зависимости коллектора обновите соответствующие команды и ссылки. При проверке на Windows укажите архитектуру гостевой системы, версии инструментов и пройденные проверки.
