# 02. Спецификация IPC-контракта `ghostline` v1

<a id="спецификация-ipc-контракта-ghostline-v1" name="спецификация-ipc-контракта-ghostline-v1"></a>

Эталонная спецификация протокола взаимодействия между клиентским мостом **`ghostline`** и основным проектом **`eidolon`**.
Зеркальная копия спецификации хранится в `eidolon` по пути `docs/architecture/07-ghostline-contract.md`.

- **Magic:** `0x2501`
- **Protocol Version:** `1`
- **ABI Version:** `1`
- **Transport:** Windows Named Pipe (`PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT`)
- **Pipe Name:** `\\.\pipe\ghostline-<pid>`
- **Byte Order:** Little-Endian
- **Max Frame Size:** `65536` байт (`16` байт заголовок + `0..=65520` байт `payload`)

---

## 1. Заголовок кадра (`16` байт)

| Смещение | Размер | Тип | Поле | Описание |
|---:|---:|---|---|---|
| `0` | `2` | `u16` | `magic` | `0x2501` |
| `2` | `2` | `u16` | `version` | `1` |
| `4` | `2` | `u16` | `kind` | Тип сообщения |
| `6` | `2` | `u16` | `flags` | Битовая маска флагов (`0x0001 = ack_required`, `0x0002 = truncated`) |
| `8` | `4` | `u32` | `seq` | Корреляционный ID запроса/ответа или монотонный `event_seq` для событий |
| `12` | `4` | `u32` | `payload_len` | Длина `payload` (`0..=65520`) |

---

## 2. Типы сообщений (`kind: u16`)

### 2.1. Жизненный цикл (`0x0001..=0x000F`)
- `0x0001` `Hello` (Core → Bridge): `client_protocol: u16`, `client_abi: u16`, `client_flags: u32`, `client_pid: u32` (`12` байт)
- `0x0002` `HelloAck` (Bridge → Core): `protocol: u16`, `abi: u16`, `capabilities: u32`, `host_pid: u32`, `generation: u32`, `session_id: u32`, `hwnd: u64` (`28` байт)
- `0x0003` `Ping` (Core → Bridge): `client_tick_ms: u64` (`8` байт)
- `0x0004` `Pong` (Bridge → Core): `client_tick_ms: u64`, `bridge_tick_ms: u64` (`16` байт)
- `0x000F` `Error` (Bridge → Core): `error_code: u32`, `related_seq: u32`, `msg_len: u16`, `msg_utf8: [u8; msg_len]`

`capabilities: u32`:
- `0x0001` `CAP_WINDOW_EVENTS`
- `0x0002` `CAP_VISIBLE_MARKER`
- `0x0004` `CAP_PACKET_IN`
- `0x0008` `CAP_PACKET_OUT`
- `0x0010` `CAP_SEND_PACKET`

### 2.2. Диагностика окна (`0x0010..=0x001F`)
- `0x0010` `SetMarker` (Core → Bridge): `marker: u32` (`4` байта)
- `0x0011` `SetMarkerAck` (Bridge → Core): `marker: u32`, `applied: u32` (`8` байт)
- `0x0012` `Snapshot` (Core → Bridge): пустой (`0` байт)
- `0x0013` `SnapshotAck` (Bridge → Core): `marker: u32`, `minimized: u32`, `focused: u32`, `generation: u32`, `session_id: u32` (`20` байт)

### 2.3. Самостоятельные события (`0x0020..=0x002F`)
- `0x0020` `WindowEvent` (Bridge → Core): `tick_ms: u64`, `minimized: u8`, `focused: u8`, `reserved: u16` (`12` байт)
- `0x0021` `SessionState` (Bridge → Core): `tick_ms: u64`, `state: u8`, `reserved: [u8; 3]`, `reason_code: u32` (`16` байт)
  - `state`: `0=Disconnected`, `1=Login`, `2=CharSelect`, `3=InGame`, `4=Closing`

### 2.4. Пакетный интерфейс (`0x0030..=0x003F`)
- `0x0030` `PacketIn` (Bridge → Core, `S->C`): `tick_ms: u64`, `stream: u8`, `pkt_flags: u8`, `reserved: u16`, `raw_len: u32`, `raw_bytes: [u8; raw_len]`
- `0x0031` `PacketOut` (Bridge → Core, `C->S`): `tick_ms: u64`, `stream: u8`, `pkt_flags: u8`, `reserved: u16`, `raw_len: u32`, `raw_bytes: [u8; raw_len]`
- `0x0032` `SendPacket` (Core → Bridge, `C->S`): `stream: u8`, `pkt_flags: u8`, `reserved: u16`, `raw_len: u32`, `raw_bytes: [u8; raw_len]`
- `0x0033` `SendPacketAck` (Bridge → Core): `status: u32`, `bridge_tick_ms: u64` (`12` байт)

`stream`: `0=Unknown`, `1=Login`, `2=Game`.
`pkt_flags`: `0x01=PKT_DECRYPTED`, `0x02=PKT_SYNTHETIC`.

#### 2.4.1. Семантика `raw` (уточнение, формат кадра не меняется)

- `PacketIn.raw`, `PacketOut.raw` и `SendPacket.raw` содержат **полный расшифрованный пакет игрового протокола Lineage 2**, включая `u16 length` и байт опкода. Для расширенного пакета — `u16 length`, `0xFE`, `u16 sub_opcode`, затем данные.
- `u16 length` — little-endian, включает собственные два байта и опкод. Для `SendPacket` адаптер обязан проверить и при необходимости пересчитать это поле перед вызовом движка; несовпадение — `ERR-GL-005`.
- `PKT_DECRYPTED` означает, что байты уже прошли штатное шифрование клиента и не требуют криптографической обработки на стороне внешнего потребителя. Флаг не означает, что пакет изменён.
- `PKT_SYNTHETIC` ставится на пакет, созданный внешним потребителем, а не самим клиентом.

#### 2.4.2. Семантика `SendPacketAck`

- `status = 0` — кадр прошёл проверку и поставлен в очередь на исполнение в игровом потоке клиента. Это **транспортное подтверждение**, а не подтверждение отправки на сервер.
- Доказательством отправки является событие `PacketOut` с теми же байтами; доказательством эффекта — подтверждающий `PacketIn` от сервера.
- `status = 11` (`ERR-GL-011`) — игровая сессия не готова или бэкенд не установлен; `status = 12` (`ERR-GL-012`) — очередь переполнена; `status = 5` (`ERR-GL-005`) — некорректный кадр.

> Уточнения 2.4.1–2.4.2 не меняют бинарный формат v1, но должны быть зеркально внесены в спецификацию `eidolon` (`docs/architecture/07-ghostline-contract.md`).

---

## 3. CLI `ghostline-ctl`

```text
ghostline-ctl attach [--pid <PID> | --process <name>] [--timeout-ms <MS>] [--json]
ghostline-ctl status [--pid <PID> | --process <name>] [--json]
ghostline-ctl version [--json]
```

Автопоиск для `attach` предусмотрен контрактом. Текущая реализация `attach` требует явный `--pid`; поиск по имени доступен в `status`. [Команды текущей версии](../crates/ghostline-ctl/README.md)

Коды выхода: `0` (OK), `1` (ошибка среды/таймаут), `2` (аргументы/процесс не найден/несколько процессов), `3` (неверная архитектура), `4` (конфликт модуля), `5` (нет прав).

CLI также использует строковые коды `ERR-GL-006` (процесс с указанным именем отсутствует) и `ERR-GL-007` (найдено несколько процессов). Оба соответствуют коду выхода 2 команды `status`. Они не входят в перечисление `ErrorCode` бинарного кодека.

Коды ошибок (`ERR-GL-*`):
- `1` `ERR-GL-001` (`INVALID_MAGIC_OR_VERSION`)
- `2` `ERR-GL-002` (`FRAME_TOO_LARGE`)
- `3` `ERR-GL-003` (`SHORT_FRAME`)
- `4` `ERR-GL-004` (`UNSUPPORTED_KIND`)
- `5` `ERR-GL-005` (`INVALID_PAYLOAD`)
- `10` `ERR-GL-010` (`CAPABILITY_NOT_SUPPORTED`)
- `11` `ERR-GL-011` (`SESSION_NOT_READY`)
- `12` `ERR-GL-012` (`SEND_QUEUE_FULL`)
- `20` `ERR-GL-020` (`ACCESS_DENIED`)
- `21` `ERR-GL-021` (`ARCH_MISMATCH`)
- `22` `ERR-GL-022` (`CONFLICTING_MODULE`)
- `23` `ERR-GL-023` (`WINDOW_NOT_FOUND`)
- `24` `ERR-GL-024` (`TIMEOUT`)
