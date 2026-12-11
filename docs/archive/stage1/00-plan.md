# 00. План проверки отправки игровых команд через DLL (`verify-dll-game-commands`)

<a id="план-проверки-отправки-игровых-команд-через-dll-verify-dll-game-commands" name="план-проверки-отправки-игровых-команд-через-dll-verify-dll-game-commands"></a>

## Requirements

### Overview & Goals
Этап 0 ([`docs/stage0/04-windows-results.md`](../stage0/04-windows-results.md)) подтвердил только служебный IPC-канал: инжект Rust-DLL `ghostline-adapter` в `l2.exe` (x86) и обмен кадрами `0x2501` по Named Pipe `\\.\pipe\ghostline-<pid>`. В текущей реализации `Message::SendPacket` возвращает `CapabilityNotSupported`, а перехват игровых событий отсутствует.

**Цель задачи** — экспериментально подтвердить на живом клиенте **LS [x10]** (`E:\L2CAT\system\l2.exe`), что внедрённая DLL способна отправлять игровые команды персонажу и получать подтверждённый результат, а также **независимо проверить три архитектурных варианта интеграции**, чтобы выбрать наиболее надёжный для дальнейшей разработки.

---

### Критерии готовности этапа 1 (Definition of Done)

Этап 1 считается **завершённым**, когда:

1. **Входящие пакеты** — адаптер перехватывает входящий трафик на уровне `Engine.dll` (после расшифровки), публикует `PacketIn` через Named Pipe в расшифрованном виде (`PKT_DECRYPTED`), потребитель (`ghostline-probe` / внешнее приложение) получает полные пакеты с заголовками Interlude.

2. **Исходящие пакеты** — адаптер перехватывает исходящий трафик на уровне `Engine.dll` (до шифрования), публикует `PacketOut` через Named Pipe в расшифрованном виде, потребитель получает полные пакеты с заголовками Interlude.

3. **Потребитель работает с пакетами** — внешний клиент может:
   - Подключиться к `\\.\pipe\ghostline-<pid>`
   - Получать `PacketIn` / `PacketOut` в JSON v1
   - Парсить Interlude заголовки (opcode, payload)
   - Отправлять `SendPacket` для инъекции команд

4. **Стабильность** — приём работает 30+ секунд без крашей, разрывов канала, ошибок декодирования.

> **Важно:** На этом этапе **не требуется** отправка команд (`SendPacket`) — только пассивный приём IN/OUT в расшифрованном виде. Отправка команд — Этап 2.

### Scope
#### In Scope
- Живой стенд: клиент Interlude LS [x10] (`E:\L2CAT\system\l2.exe`, x86, SHA-256 `790D9068796714389D82A400D14D26DCB9E6ECDFC6C2B5EBA92EBD1A441B10EE`).
- Три контрольные команды персонажу:
  1. **Безопасное действие / чат** (например, `/loc` или `SocialAction` / сообщение в локальный чат).
  2. **Выбор цели (`Target`)** — однократный выбор видимого NPC по его `ObjectId` с подтверждением смены цели.
  3. **Короткий шаг (`Move`)** — перемещение на небольшое смещение от текущих координат с подтверждением начала движения.
- Независимая проверка **трёх вариантов интеграции** внутри `ghostline-adapter`:
  - **Вариант A**: пакетный хук `Engine.dll` на уровне расшифрованных пакетов (`PKT_DECRYPTED`).
  - **Вариант B**: прямой вызов внутренних методов `Engine.dll` (`UNetworkHandler`).
  - **Вариант C**: хук `ws2_32.dll` (`send`/`recv`) с перехватом и синхронизацией XOR-ключа.
- Отдельный диагностический инструмент `crates/ghostline-probe` для прогона сценариев, замера RTT и сохранения логов.

#### Out of Scope
- Изменение стабильного CLI-контракта `ghostline-ctl` ([`INV-GL-05`](../../../crates/ghostline-ctl/src/INVARIANTS.md#inv-gl-05)).
- Несовместимые изменения бинарного заголовка `ghostline` v1 ([`INV-GL-01`](../../../crates/ghostline-proto/src/INVARIANTS.md#inv-gl-01), [`INV-GL-04`](../../../INVARIANTS.md#inv-gl-04)).
- Полноценный игровой бот, навигация или автоматический фарм.

### Functional Requirements
1. **Замкнутая проверка «команда → результат»**: для каждой из 3 команд фиксируются три отметки: отправка из `ghostline-probe`, приём и исполнение в `ghostline-adapter` (`SendPacketAck`), подтверждение от игрового сервера/клиента (`PacketIn` и видимое изменение в окне `l2.exe`).
2. **Независимость вариантов A, B, C**: каждый вариант включается отдельно (без одновременного наложения хуков разных вариантов), чтобы исключить взаимное влияние и точно определить работоспособность каждого подхода.
3. **Сопоставимость результатов**: все три варианта прогоняются одним и тем же инструментом `ghostline-probe` с одинаковым форматом отчёта (статус, RTT до `SendPacketAck`, RTT до игрового подтверждения, наличие крашей или разрыва сессии).

### Non-Functional Requirements
- **Изоляция и обратная совместимость**: при отключённом игровом бэкенде (`none`) адаптер сохраняет поведение этапа 0; все инварианты `INV-GL-01..06` остаются в силе.
- **Безопасность на живом сервере**: прогоны выполняются единичными осмысленными действиями без спама пакетов и без автоповтора `Target` по уже выбранному NPC (чтобы не спровоцировать атаку/взаимодействие).
- **Стабильность клиента**: выгрузка/отключение `ghostline-probe` не должно вешать `l2.exe` или оставлять зависшие потоки.

## Technical Design

### Current Implementation
- `crates/ghostline-proto/src/lib.rs`: уже реализует полный кодек `ghostline` v1 (`magic = 0x2501`), включая `PacketIn (0x0030)`, `PacketOut (0x0031)`, `SendPacket (0x0032)`, `SendPacketAck (0x0033)` и флаги `CAP_PACKET_IN`, `CAP_PACKET_OUT`, `CAP_SEND_PACKET`.
- `crates/ghostline-adapter/src/lib.rs`: поднимает Named Pipe `\\.\pipe\ghostline-<pid>` из `GhostlineInit(hwnd)`, обрабатывает `Hello`, `Ping`, `SetMarker`, `Snapshot` и публикует `WindowEvent`. На `Message::SendPacket` возвращает `CapabilityNotSupported`.
- `crates/ghostline-ctl/src/main.rs`: управляет инжектом (`attach`) и проверкой состояния (`status`, `version`).
- `native/loader_x86.c` и `scripts/build-windows.sh`: собирают x86 DLL и загрузчик под MinGW (`i686-pc-windows-gnu`).

### Key Decisions
1. **Единый внутренний интерфейс `GameBackend` в `ghostline-adapter` с выбором режима через `GHOSTLINE_BACKEND`**: позволяет скомпилировать все три варианта (`engine_packet`, `engine_call`, `winsock`, плюс `none`) в один адаптер и запускать их строго по одному без пересборки между прогонами.
2. **Отдельный крейт `crates/ghostline-probe`**: выносит логику тестовых сценариев, парсинга минимальных Interlude-пакетов и журналирования за пределы `ghostline-ctl`, сохраняя [`INV-GL-05`](../../../crates/ghostline-ctl/src/INVARIANTS.md#inv-gl-05).
3. **Сохранение контракта `protocol-v1.md` ([`INV-GL-04`](../../../INVARIANTS.md#inv-gl-04))**: для вариантов A и C используются штатные кадры `PacketIn`, `PacketOut`, `SendPacket` (`stream = Game`). Для варианта B тестовые вызовы инкапсулируются в `SendPacket` с флагом `PKT_SYNTHETIC` (`0x02`), чтобы не менять заголовок и типы сообщений v1 на этапе эксперимента.
4. **Диспетчеризация команд в поток игры**: вызовы в `Engine.dll` (варианты A и B) не выполняются напрямую из потока Named Pipe — адаптер кладёт команду в потокобезопасную очередь, которая дренируется из перехваченного игрового потока (или оконной процедуры `hwnd`), чтобы избежать гонок памяти в `l2.exe`.

### Proposed Changes
- Добавить в `ghostline-adapter` абстракцию `GameBackend` и очередь исходящих/входящих событий между хуками клиента и циклом Named Pipe (`win::spawn_server`).
- Реализовать три независимых модуля бэкенда:
  - `backend_engine_packet.rs` (Вариант A): перехват сетевого обработчика `Engine.dll` на границе расшифрованных пакетов (`PKT_DECRYPTED`).
  - `backend_engine_call.rs` (Вариант B): вызов внутренних C++-методов `UNetworkHandler` (`__thiscall` x86) для `Say2`/`SocialAction`, `Action`, `MoveToLocation`.
  - `backend_winsock.rs` (Вариант C): перехват `ws2_32.dll` `send`/`recv` с отслеживанием состояния XOR-ключа Interlude и синхронизацией при вставке исходящего пакета.
- Добавить `crates/ghostline-probe` для автоматизированного прогона всех 3 команд и сохранения отчётов.

### Data Models / Contracts
```rust
pub trait GameBackend: Send + Sync {
    fn capabilities(&self) -> u32;
    fn install(&self, hwnd: usize) -> Result<(), String>;
    fn send_packet(&self, stream: u8, pkt_flags: u8, raw: &[u8]) -> Result<u32, ErrorCode>;
    fn poll_events(&self) -> Vec<Message>; // PacketIn / PacketOut / SessionState
}
```
Режим работы задаётся переменной окружения `GHOSTLINE_BACKEND`:
- `none` (по умолчанию) — поведение этапа 0;
- `engine_packet` — Вариант A;
- `engine_call` — Вариант B;
- `winsock` — Вариант C.

### File Structure
- `crates/ghostline-adapter/src/lib.rs` *(modified)* — интеграция `GameBackend`, маршрутизация `SendPacket`, публикация `PacketIn`/`PacketOut`.
- `crates/ghostline-adapter/src/backend.rs` *(added)* — трейт `GameBackend`, потокобезопасные очереди и фабрика по `GHOSTLINE_BACKEND`.
- `crates/ghostline-adapter/src/backend_engine_packet.rs` *(added)* — Вариант A.
- `crates/ghostline-adapter/src/backend_engine_call.rs` *(added)* — Вариант B.
- `crates/ghostline-adapter/src/backend_winsock.rs` *(added)* — Вариант C.
- `crates/ghostline-probe/Cargo.toml` & `src/main.rs` *(added)* — стенд прогона команд и фиксации результатов.
- `Cargo.toml` *(modified)* — включение `crates/ghostline-probe` в workspace.
- [`docs/stage1/ls-x10-hooks.md`](ls-x10-hooks.md) *(added)* — паспорт найденных адресов/экспортов LS [x10].
- `docs/stage1/command-verification-results.md` *(added)* — итоговая матрица проверки A/B/C.

### Architecture Diagram
```mermaid
graph LR
  Probe[ghostline-probe] <-->|Named Pipe 0x2501| Server[adapter Pipe Loop]
  Server <--> Router[GameBackend Trait]
  Router -->|Mode A| A[Engine.dll Packet Hook]
  Router -->|Mode B| B[Engine.dll Method Call]
  Router -->|Mode C| C[ws2_32.dll + XOR Sync]
  A <--> L2[l2.exe LS x10]
  B <--> L2
  C <--> L2
```

### Risks
- **Защита клиента LS [x10]**: клиент может защищать секции кода или проверять IAT/inline-хуки; риск снимается на Этапе 1 до написания хуков.
- **Потокобезопасность `l2.exe`**: прямой вызов функций `Engine.dll` из фонового потока Pipe часто ведёт к крашу; митигация — выполнение в потоке игры через очередь.
- **Рассинхронизация XOR-ключа (Вариант C)**: вставка пакета в `ws2_32::send` без атомарной блокировки криптосостояния клиента приведёт к разрыву соединения сервером; фиксируем это как отдельный проверяемый критерий Варианта C.
- **Отсутствие серверного лога на LS [x10]**: подтверждение опирается на две независимые точки — входящий пакет/состояние в `ghostline-probe` и визуальное изменение в окне `l2.exe`.

## Testing

### Validation Approach
Проверка выполняется в два уровня:
1. **Локальная валидация сборки и контракта**: `cargo test --workspace` (проверка `ghostline-proto`, `ghostline-adapter`, `ghostline-probe` и инвариантов `INV-GL-01..06`) и кросс-сборка Windows-комплекта через `bash scripts/build-windows.sh`.
2. **Живая проверка на Windows с клиентом LS [x10]**: последовательный прогон каждого из трёх вариантов (`GHOSTLINE_BACKEND=engine_packet`, `engine_call`, `winsock`) на чистом запуске `l2.exe` с помощью `ghostline-ctl attach` и `ghostline-probe`.

### Key Scenarios
Для каждого варианта (A, B, C) выполняются 4 шага в одной игровой сессии:
1. **Пассивное наблюдение (`watch`)**: подключить `ghostline-probe`, выполнить ручное действие в игре и убедиться, что `PacketIn` (и при поддержке `PacketOut`) поступают с валидными заголовками `0x2501`.
2. **Безопасное действие / чат**: отправить команду из `ghostline-probe` → получить `SendPacketAck (status=0)` → зафиксировать ответ сервера в `PacketIn` и отображение в окне игры.
3. **Выбор цели (`Target`)**: при снятой цели отправить `Action`/`Target` с `ObjectId` видимого NPC (полученным из `PacketIn` / `NpcInfo`) → получить `SendPacketAck` → зафиксировать входящий `MyTargetSelected` с тем же `ObjectId` и рамку цели в окне игры.
4. **Короткий шаг (`Move`)**: отправить `MoveBackwardToLocation` на небольшое смещение от текущих координат героя → получить `SendPacketAck` → зафиксировать `MoveToLocation` в `PacketIn` и движение персонажа в окне игры.

### Edge Cases
- **Исчезнувший или невалидный `ObjectId` при `Target`**: клиент не должен падать; `ghostline-probe` корректно фиксирует отсутствие `MyTargetSelected` по таймауту.
- **Переподключение `ghostline-probe`**: повторное подключение к тому же `\\.\pipe\ghostline-<pid>` увеличивает `generation`, сбрасывает `event_seq` ([`INV-GL-03`](../../../crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-03)) и не дублирует хуки.
- **Штатное закрытие `l2.exe`**: после прогона не остаётся зависших процессов или заблокированных дескрипторов.

### Test Changes
- Добавить юнит-тесты в `crates/ghostline-probe` на кодирование/декодирование контрольных Interlude-пакетов и форматирование отчёта.
- Добавить юнит-тест в `crates/ghostline-adapter` на выбор бэкенда (`GHOSTLINE_BACKEND=none` по умолчанию сохраняет `CapabilityNotSupported` для `SendPacket`).
- Зафиксировать итоговую сводную таблицу (Вариант × Команда × Статус / RTT / Примечания) в `docs/stage1/command-verification-results.md`.

## Delivery Steps

### Step 1: Разведка клиента LS [x10] и фиксация точек перехвата
Зафиксированы точные точки перехвата и сигнатуры в `E:\L2CAT\system\l2.exe` и `Engine.dll` (LS [x10]) для всех трёх вариантов интеграции.

- Проверить SHA-256 `l2.exe` (`790D9068...10EE`) и `Engine.dll`, зафиксировать таблицу экспортов/импортов (`Engine.dll`, `Core.dll`, `ws2_32.dll`).
- Найти адреса/экспорты для Варианта A (обработчик расшифрованных входящих/исходящих пакетов в `Engine.dll`), Варианта B (методы `UNetworkHandler` для `Say2`/`SocialAction`, `Action`/Target, `MoveToLocation`) и Варианта C (цепочка `ws2_32.dll` `send`/`recv` и точка инициализации XOR-ключа).
- Проверить наличие защиты/античита на запись в секции кода (`VirtualProtect`) и на хуки IAT/inline.
- Сохранить паспорт адресов и оффсетов в [`docs/stage1/ls-x10-hooks.md`](ls-x10-hooks.md).

### Step 2: Создать ghostline-probe и каркас бэкендов в ghostline-adapter
Готов автономный тестовый клиент `ghostline-probe` и единый интерфейс бэкендов `GameBackend` внутри `ghostline-adapter`.

- Добавить новый крейт `crates/ghostline-probe` в workspace `Cargo.toml` с использованием `ghostline-proto`.
- Реализовать в `ghostline-probe` подключение к `\\.\pipe\ghostline-<pid>`, `Hello`, режим прослушивания (`watch` для `PacketIn`/`PacketOut`), отправку контрольных команд (`say`/`social`, `target <obj_id>`, `move <x> <y> <z>`), ожидание подтверждающего ответа и запись структурированного отчёта (RTT, статус, сырые дампы).
- В `crates/ghostline-adapter/src/lib.rs` выделить внутренний трейт `GameBackend` и выбор активного бэкенда (`none` | `engine_packet` | `engine_call` | `winsock`) через переменную окружения `GHOSTLINE_BACKEND` (по умолчанию `none` для обратной совместимости с этапом 0).
- Подключить маршрутизацию `Message::SendPacket` и публикацию `Message::PacketIn`/`Message::PacketOut` в основном цикле `win::spawn_server`, не нарушая `INV-GL-01..06`.

### Step 3: Реализовать и проверить Вариант A (пакетный хук Engine.dll)
Вариант A (пакетный хук `Engine.dll`) реализован и проверен на живом сервере LS [x10] по всем трём контрольным командам.

- Реализовать модуль `crates/ghostline-adapter/src/backend_engine_packet.rs` с хуками входящего (`PacketIn`) и исходящего (`PacketOut`) трафика `Engine.dll` на уровне расшифрованных пакетов (`PKT_DECRYPTED`).
- Реализовать безопасную отправку `SendPacket` в контексте игрового потока (очередь команд + диспетчеризация в game thread) с возвратом `SendPacketAck`.
- Выставить флаги `CAP_PACKET_IN | CAP_PACKET_OUT | CAP_SEND_PACKET` в `HelloAck` при активном бэкенде.
- Собрать Windows-комплект через `scripts/build-windows.sh` и прогнать через `ghostline-probe` три команды на LS [x10]: безопасное действие/чат, выбор NPC по ID (`MyTargetSelected`), короткий шаг (`MoveToLocation`), сохранив журнал прогона.

### Step 4: Реализовать и проверить Вариант B (вызов методов Engine.dll)
Вариант B (прямой вызов методов `Engine.dll`) реализован и проверен на живом сервере LS [x10] по всем трём контрольным командам.

- Реализовать модуль `crates/ghostline-adapter/src/backend_engine_call.rs` с вызовом внутренних методов `UNetworkHandler` (`Say`/`SocialAction`, `Action`/Target, `MoveToLocation`) с корректным соглашением о вызове (`__thiscall` / x86) в потоке игры.
- Подключить минимальный диспетчер тестовых команд поверх `SendPacket` с флагом `PKT_SYNTHETIC` (без изменения заголовка `protocol-v1.md` и без нарушения [`INV-GL-04`](../../../INVARIANTS.md#inv-gl-04)) и наблюдение результата (через `PacketIn` или чтение состояния героя).
- Собрать комплект и прогнать те же три команды через `ghostline-probe` на LS [x10], зафиксировав факт исполнения в окне клиента, ответ и возможные краши/ограничения.

### Step 5: Реализовать Вариант C (Winsock + XOR) и оформить сводную матрицу
Вариант C (хук `ws2_32.dll` + XOR-криптослой) проверен на LS [x10], а результаты всех трёх подходов сведены в итоговую матрицу выбора архитектуры.

- Реализовать модуль `crates/ghostline-adapter/src/backend_winsock.rs` с перехватом `ws2_32.dll` (`send`/`recv`) и отслеживанием состояния XOR-шифрования Interlude для корректной расшифровки `PacketIn` и вставки `SendPacket`.
- Прогнать три контрольные команды через `ghostline-probe` на LS [x10], отдельно проверив отсутствие разрыва сессии из-за рассинхронизации шифра.
- Свести результаты всех трёх вариантов (работает/не работает, стабильность, RTT, сложность поддержки) в итоговый документ `docs/stage1/command-verification-results.md` с рекомендацией основного бэкенда для `ghostline`.
