# Среда разработки ghostline на Windows

Пример стенда — чистая Windows 11 ARM64 в VMware Fusion на Mac с Apple Silicon. Windows запускает приложения x86 и x64 через встроенную эмуляцию. Для сценариев x32dbg проверенные данные сняты на отдельной Windows 11 x64 (Intel/NVIDIA): там точка `recv` работает, а `Engine.dll` скрыта от списка модулей. Пусковые файлы `.cmd` вызывают штатный Windows PowerShell 5.1. [Windows 11 ARM64](https://www.microsoft.com/software-download/windows11arm64) · [Windows 11 в VMware Fusion](https://knowledge.broadcom.com/external/article/315609/) · [Эмуляция x86 и x64](https://learn.microsoft.com/en-us/windows/arm/apps-on-arm-x86-emulation)

## Что установить

| Задача | Инструменты |
|---|---|
| Получать исходники через Git | **Git for Windows ARM64**. Для работы с распакованным ZIP этот шаг можно пропустить. [Скачать Git for Windows](https://git-scm.com/install/windows) |
| Получить отчёты о заголовках, импортах и экспортах PE | **Visual Studio Build Tools 2022**. Выберите нагрузку **«Разработка классических приложений на C++»** и компонент **MSVC v143 — C++ x64/x86 build tools**. Этот компонент содержит `dumpbin.exe`. [Скачать установщик](https://aka.ms/vs/17/release/vs_buildtools.exe) · [Список компонентов](https://learn.microsoft.com/en-us/visualstudio/install/workload-component-id-vs-build-tools?view=vs-2022#desktop-development-with-c) |
| Собрать проект и запустить тесты Rust | В том же установщике выберите **Windows 11 SDK** для линковки через MSVC. Установите **Rust stable** через rustup. [Установка Rust на Windows](https://rust-lang.github.io/rustup/installation/windows.html) · [Скачать rustup](https://rustup.rs/) |
| Собрать Windows-комплект с x86-адаптером и загрузчиком | **MSYS2** с окружением **MINGW32** и пакетом `mingw-w64-i686-gcc`. Пакет добавляет `i686-w64-mingw32-gcc`, который вызывает скрипт сборки. [Скачать MSYS2](https://www.msys2.org/) · [Пакет GCC](https://packages.msys2.org/packages/mingw-w64-i686-gcc) |

Распакуйте исходники на локальный диск гостевой Windows, например в `C:\Bot\ghostline`. При переносе файлов сохраняйте CRLF в `.cmd` и UTF-8 с BOM в PowerShell-скриптах из `tools/collect`. В репозитории эти форматы уже применены. [Настройки Git для `.cmd`](../../.gitattributes) · [Кодировки Windows PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding?view=powershell-5.1)

## Сборка и тесты

Windows-комплект включает x86-адаптер и загрузчик, а также x64-версию CLI. Скрипт явно задаёт цель `i686-pc-windows-gnu` для адаптера, а CLI собирает для активного тулчейна. На ARM64 используйте `stable-x86_64-pc-windows-msvc`, чтобы получить x64-версию CLI. [Манифест Rust](../../Cargo.toml) · [Скрипт сборки](../../scripts/build-windows.sh)

После установки rustup откройте новое окно PowerShell. Из корня репозитория выполните:

```powershell
rustup toolchain install stable-x86_64-pc-windows-msvc
rustup target add i686-pc-windows-gnu --toolchain stable-x86_64-pc-windows-msvc
cargo +stable-x86_64-pc-windows-msvc test --workspace --locked
```

В терминале **MSYS2 MINGW32** обновите пакеты командой `pacman -Syu`. Если MSYS2 попросит перезапустить терминал, откройте его снова и повторите обновление. Затем выполните из корня репозитория:

```bash
pacman -S mingw-w64-i686-gcc
export PATH="$(cygpath -u "${CARGO_HOME:-$USERPROFILE/.cargo}")/bin:$PATH"
i686-w64-mingw32-gcc --version
RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-msvc bash scripts/build-windows.sh
```

MSYS2 по умолчанию сокращает унаследованный `PATH`. Строка `export PATH` добавляет Cargo, установленный через rustup. При успешной сборке в `dist/` появятся `ghostline_adapter_x86.dll`, `ghostline-loader-x86.exe` и `ghostline-ctl.exe`. [Как MSYS2 формирует `PATH`](https://www.msys2.org/wiki/MSYS2-introduction/#path) · [Выбор тулчейна в rustup](https://rust-lang.github.io/rustup/overrides.html)

## Проверка статического сборщика

Запустите `tools\collect\collect-static.cmd` двойным кликом, подтвердите UAC и выберите нужный `l2.exe`. Для полного отчёта рядом с ним должен лежать `Engine.dll`. В `C:\ghostline-data\00-summary.txt` проверьте хеши и путь к `dumpbin`, а в `02-headers.txt`, `03-imports.txt` и `04-exports.txt` — вывод PE-операций. Для списка модулей в момент сбора должен быть запущен клиент. [Инструкция для сборщика](../../tools/collect/README.md#1-статика-collect-staticcmd)

На исходной Windows 11 ARM64 в VMware Fusion подтверждены запуск `.cmd`, запись хешей и получение списка модулей. Полный PE-отчёт и журнал сценария 1 получены 2 декабря 2026 года на Windows 11 x64: `dumpbin` найден в `Hostx64`, разбор — в `docs/stage1/07-static-results.md`, сырые файлы — в `tools/collect/results/static-2026-12-02-x64/`. Сборка Windows-комплекта на ARM64-ВМ ещё предстоит.

## Дополнительные инструменты

| Задача | Инструменты |
|---|---|
| `collect-x64dbg.cmd` | **x64dbg**. Для 32-битного приложения скрипт использует `x32dbg.exe`. [Скачать x64dbg](https://github.com/x64dbg/x64dbg/releases/latest) |
| `collect-cdb.cmd` | **Debugging Tools for Windows** из установщика Windows SDK. Проверьте, что установлен `Debuggers\x86\cdb.exe`. [Скачать Windows SDK](https://learn.microsoft.com/en-us/windows/apps/windows-sdk/downloads) · [Выбор компонента отладки](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/debugger-download-tools) |
| `collect-python.cmd` | **Python 3.13 x64**, `x32dbg.exe`, **Visual C++ Redistributable x86**, плагин **x64dbg-automate** и Python-пакет `x64dbg_automate`. Скрипт вызывает `python` по имени, поэтому проверьте `python --version` в новом окне `cmd.exe`. [Скачать Python](https://www.python.org/downloads/windows/) · [Скачать VC++ Runtime x86](https://aka.ms/vc14/vc_redist.x86.exe) · [Плагин](https://github.com/dariushoule/x64dbg-automate/releases) · [Пакет на PyPI](https://pypi.org/project/x64dbg_automate/0.9.2/) |
| Сборка архивного стенда `archive/stage0` | **Go 1.24+** для варианта на Go. Дополнительные цели Rust и компиляторы MinGW зависят от варианта стенда. [Скачать Go](https://go.dev/dl/) · [Манифест Go](../../archive/stage0/go/go.mod) · [Требования стенда](../../archive/stage0/README.md#сборка-релиза) |

Из корня репозитория выполните `python -m pip install -r tools\collect\automate\requirements.txt`. В файле закреплена опубликованная версия `x64dbg_automate==0.9.2`. На Windows ARM64 используйте Python x64: для него доступны готовые колёса всех зависимостей, включая `psutil`. [Требования коллектора](../../tools/collect/automate/requirements.txt) · [Файлы psutil 6.1.1](https://pypi.org/project/psutil/6.1.1/#files)

Для сценариев на базе x32dbg используйте Windows x64 на компьютере с процессором Intel или AMD. В Windows 11 ARM64 x32dbg может подключиться к клиенту, но остановка процесса и точки останова могут не сработать. Python-коллектор использует тот же отладчик через плагин. [FAQ x64dbg об ARM64](https://github.com/x64dbg/x64dbg/wiki/Frequently-Asked-Questions) · [Проверка остановки в x32dbg](../../tools/collect/README.md#если-после-pause-всё-ещё-running)

## Когда обновлять документ

При изменении скрипта сборки, цели Rust или зависимости коллектора обновите соответствующие команды и ссылки. При проверке на Windows укажите архитектуру гостевой системы, версии инструментов и пройденные проверки.
