# ghostline

Ghostline связывает `eidolon` с локальным 32-битным клиентом на Windows. Платформенный код x86/Win32 вынесен из ядра бота в отдельный репозиторий. У моста два интерфейса.

1. Через `ghostline-ctl.exe` приложение запрашивает версию, подключает мост к выбранному процессу и проверяет состояние канала. [Команды CLI](crates/ghostline-ctl/README.md)
2. По именованному каналу `\\.\pipe\ghostline-<pid>` приложение обменивается бинарными сообщениями протокола v1 (`magic = 0x2501`). [Спецификация протокола](docs/protocol-v1.md)

---

## Структура репозитория

[Оглавление документации](docs/README.md) ведёт от требований к контракту, результатам приёмки и инвариантам модулей.

| Путь | Назначение |
|---|---|
| [Требования](docs/requirements.md) | Релевантные требования к `ghostline` (`REQUIREMENT-*`, перенесены из `eidolon` для сквозной трассируемости) |
| [Среда разработки на Windows](docs/development/windows-environment.md) | Установка зависимостей, сборка и проверка на чистой Windows 11 ARM64 в VMware Fusion |
| [Контракт v1](docs/protocol-v1.md) | Эталонная спецификация бинарного IPC-контракта `ghostline` v1 (`magic = 0x2501`) и CLI `ghostline-ctl` |
| [Этап 0](docs/stage0/README.md) | План, матрица, диаграмма и результаты приёмки этапа 0 (`v0.4.9`), паспорт клиента `l2.exe` (LS [x10]) |
| [Этап 1](docs/stage1/README.md) | План проверки транспорта и состояние работ |
| [Инструкция по сбору на Windows](tools/collect/README.md) | Выбор коллектора, действия в интерфейсе и расположение результатов |
| [Исследования](docs/research/README.md) | Низкоуровневые исследования клиентского слоя Windows (DLL, оконные хуки, память процессов, IPC) |
| [Стенд этапа 0](archive/stage0/README.md) | Перенесённый эталонный стенд этапа 0 (хост, Go/Rust адаптеры, x86-инжектор, приёмочные скрипты) |
| [ghostline-proto](crates/ghostline-proto/README.md) | Zero-dependency Rust-библиотека: заголовок кадра `0x2501`, типы сообщений, кодек и юнит-тесты |
| [ghostline-adapter](crates/ghostline-adapter/README.md) | Rust-адаптер (`cdylib`, x86/x64) для клиентского процесса и серверной стороны Named Pipe |
| [ghostline-ctl](crates/ghostline-ctl/README.md) | CLI-утилита управления подключением (`attach`, `status`, `version`, вывод `key=value` / `--json`) |
| [native/loader_x86.c](native/loader_x86.c) | Нативный 32-битный загрузчик адаптера (вынесен из стенда этапа 0) |
| [scripts/build-windows.sh](scripts/build-windows.sh) | Скрипт сборки Windows-комплекта (`x86` адаптер и загрузчик + `x64` CLI и probe) с автопробой `_Unwind_Resume` |
| [packaging/INSTRUCTIONS.md](packaging/INSTRUCTIONS.md) | Инструкция для переносимого комплекта: запуск, ожидаемые результаты, разбор сигналов и проблем |
| [packaging/](packaging/README.md) | Пусковые файлы приёмочного прогона (`run-stage1.cmd`/`.ps1`) и инструкция |
| [Инварианты](INVARIANTS.md) | Общий контракт и указатель гарантий рядом с реализацией, тестами и сценариями |

---

## Быстрая проверка (локально)

```powershell
cargo test --workspace --locked
```

Проверка сборки Windows-комплекта (в MSYS2 / Git Bash с установленными `i686-w64-mingw32-gcc` и `x86_64-w64-mingw32-gcc`):

```bash
bash scripts/build-windows.sh
```

Сборка сохраняет файлы комплекта и готовый архив `ghostline-<версия>.zip` в `builds/stage1-windows/<версия>/`. Для переноса достаточно ZIP. В его корне лежат все файлы комплекта, включая `README.md`, `BUILD-INFO.txt` и `SHA256SUMS.txt`. Для выпуска конкретной версии задайте `BUNDLE_VERSION`.

```bash
BUNDLE_VERSION=0.2.0 bash scripts/build-windows.sh
```

Приёмочный прогон на Windows выполняется двойным щелчком по `run-stage1.cmd` из комплекта; подробности — в [packaging/INSTRUCTIONS.md](packaging/INSTRUCTIONS.md).

---

## Подключение из `eidolon`

Укажите путь к собранному `ghostline-ctl.exe` через переменную окружения `GHOSTLINE_CTL` или скопируйте собранный комплект в `runtime/ghostline/` внутри `eidolon`.
