# `ghostline-ctl`

Утилита `ghostline-ctl` предоставляет `eidolon` три команды. Результат выводится в формате `key=value`. Добавьте `--json`, чтобы получить объект JSON.

```text
ghostline-ctl version [--json]
ghostline-ctl status [--pid <PID> | --process <name>] [--json]
ghostline-ctl attach --pid <PID> [--timeout-ms <MS>] [--json]
```

`version` показывает версию CLI, протокола и ABI. На Windows `status` по умолчанию ищет единственный процесс `l2.exe`. Для другого имени укажите `--process`. Если совпадений нет, команда возвращает `ERR-GL-006`, если их несколько — `ERR-GL-007`. Выбрать конкретный PID можно в диспетчере задач на вкладке **Подробности**.

`status` выводит имя канала. Поле `pipe_ready` показывает, доступен ли экземпляр канала для соединения в момент проверки. Команда берёт `protocol` и `abi` из локальной сборки.

`attach` требует явный PID и ожидает рядом с CLI файлы `ghostline-loader-x86.exe` и `ghostline_adapter_x86.dll`. Лимит `--timeout-ms` (по умолчанию 15 000 мс) общий для ожидания загрузчика и доступности канала. При его истечении CLI возвращает `ERR-GL-024` и код выхода 1. Если загрузчик уже работал, он может закончить позже. Проверьте состояние через `status --pid <PID>` перед повтором. [Контракт CLI](../../docs/protocol-v1.md#3-cli-ghostline-ctl)
