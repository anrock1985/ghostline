# Инварианты. Тестовый клиент probe

[Реестр проекта](../../../INVARIANTS.md) · [План этапа 1](../../../docs/stage1/00-plan.md) · [Наблюдение](lib.rs)

| ID | Инвариант |
|---|---|
| <a id="inv-gl-24"></a>`INV-GL-24` | В режиме `watch` `ghostline-probe` изменяет состояние игры только через рукопожатие `Hello` и периодический `Ping`. Игровые команды не отправляются: наблюдение ограничено чтением `PacketIn`/`PacketOut` и записью их в дамп. |
| <a id="inv-gl-27"></a>`INV-GL-27` | Транспорт probe различает «данных нет сейчас» и «канал закрыт»: `ERROR_NO_DATA` (232) — повтор, EOF — только `ERROR_BROKEN_PIPE` (109) и `ERROR_PIPE_NOT_CONNECTED` (233). Иначе наблюдение обрывается сразу после `Hello` на неблокирующем пайпе адаптера (`PIPE_NOWAIT`). |
| <a id="inv-gl-29"></a>`INV-GL-29` | Отчёт probe позволяет однозначно оценить прогон: поля `host_pid`, `protocol`, `abi`, `generation`, `session_id` берутся только из `HelloAck` (иначе `null`); указываются `stop_reason` (`duration_elapsed`/`packet_limit`/`peer_closed`), `requested_ms`, `elapsed_ms`, `connect_ms`, `close_ms`. Наблюдение ограничено одним абсолютным дедлайном: `send` и `recv` получают его и не могут растянуть окно. Неустранимая ошибка транспорта или записи дампа даёт `status="error"` и ненулевой код процесса, а не штатное завершение. |

