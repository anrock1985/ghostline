# ghostline

Автономный локальный клиентский транспортный мост для Windows, реализующий бинарный IPC-контракт **`ghostline` v1** (`magic = 0x2501`) поверх Windows Named Pipe (`\\.\pipe\ghostline-<pid>`).

Проект выделен из основного репозитория **`eidolon`** для строгой изоляции платформенного x86/Win32-слоя от прикладного ядра бота. Для `eidolon` мост выступает как «чёрный ящик» с двумя точками входа:
1. CLI-утилита **`ghostline-ctl.exe`** (`attach` / `status` / `version`);
2. именованный канал **`\\.\pipe\ghostline-<pid>`**, работающий по [спецификации протокола v1](docs/protocol-v1.md).

---

## Структура репозитория

| Путь | Назначение |
|---|---|
| `docs/requirements.md` | Релевантные требования к `ghostline` (`REQUIREMENT-*`, перенесены из `eidolon` для сквозной трассируемости) |
| [Среда разработки на Windows](docs/development/windows-environment.md) | Установка зависимостей, сборка и проверка на чистой Windows 11 ARM64 в VMware Fusion |
| `docs/protocol-v1.md` | Эталонная спецификация бинарного IPC-контракта `ghostline` v1 (`magic = 0x2501`) и CLI `ghostline-ctl` |
| `docs/stage0/` | План, матрица, диаграмма и результаты приёмки этапа 0 (`v0.4.9`), паспорт клиента `l2.exe` (LS [x10]) |
| `docs/research/` | Низкоуровневые исследования клиентского слоя Windows (DLL, оконные хуки, память процессов, IPC) |
| `archive/stage0/` | Перенесённый эталонный стенд этапа 0 (хост, Go/Rust адаптеры, x86-инжектор, приёмочные скрипты) |
| `crates/ghostline-proto/` | Zero-dependency Rust-библиотека: заголовок кадра `0x2501`, типы сообщений, кодек и юнит-тесты |
| `crates/ghostline-adapter/` | Rust-адаптер (`cdylib`, x86/x64) для клиентского процесса и серверной стороны Named Pipe |
| `crates/ghostline-ctl/` | CLI-утилита управления подключением (`attach`, `status`, `version`, вывод `key=value` / `--json`) |
| `native/loader_x86.c` | Нативный 32-битный загрузчик адаптера (вынесен из стенда этапа 0) |
| `scripts/build-windows.sh` | Скрипт сборки Windows-комплекта (`x86` адаптер и загрузчик + `x64` CLI) с автопробой `_Unwind_Resume` |
| `INVARIANTS.md` | Обязательные инварианты протокола, изоляции и сборки |

---

## Быстрая проверка (локально)

```powershell
cargo test --workspace
```

Проверка сборки Windows-комплекта (в MSYS2 / Git Bash с установленными `i686-w64-mingw32-gcc` и таргетом `i686-pc-windows-gnu`):

```bash
bash scripts/build-windows.sh
```

---

## Подключение из `eidolon`

Укажите путь к собранному `ghostline-ctl.exe` через переменную окружения `GHOSTLINE_CTL` или скопируйте собранный комплект в `runtime/ghostline/` внутри `eidolon`.
