# `ghostline-ctl`

CLI-утилита управления клиентским мостом `ghostline` (внешний интерфейс для `eidolon`).

```text
ghostline-ctl version [--json]
ghostline-ctl status [--pid <PID> | --process <name>] [--json]
ghostline-ctl attach [--pid <PID> | --process <name>] [--timeout-ms <MS>] [--json]
```

По умолчанию ищет единственный процесс `l2.exe`, вызывает локальный нативный загрузчик `ghostline-loader-x86.exe` с `ghostline_adapter_x86.dll` и возвращает машиночитаемый результат (`key=value` или `--json`).
