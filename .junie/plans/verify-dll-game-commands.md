---
sessionId: session-261130-052114-1b2h
---

# Requirements

### Overview & Goals
`ghostline` — это **исключительно транспортный слой двустороннего взаимодействия** между внешними приложениями-потребителями (в частности, будущим ботом `eidolon`) и игровым клиентом (`l2.exe`, x86). Вся предметная логика — парсинг игровых пакетов, модель мира (`World State`), принятие решений и сценарии вроде «отправить команду выбора цели → дождаться подтверждения» — живёт на стороне `eidolon`, а `ghostline` обеспечивает надёжную доставку исходящих команд в игровую сессию и трансляцию входящих/исходящих событий обратно потребителю.

По итогам этапа 0 (`docs/stage0/04-windows-results.md`) в `ghostline` уже работают инжект x86 DLL `ghostline-adapter`, Named Pipe `\\.\pipe\ghostline-<pid>` и бинарный протокол `0x2501`, но `Message::SendPacket` возвращает `CapabilityNotSupported`, а мост в игровую сессию отсутствует.

**Цель плана** — описать все необходимые архитектурные и кодовые изменения в `ghostline`, чтобы превратить его в полноценный двусторонний транспорт для `eidolon`, предусмотрев **несколько взаимозаменяемых техник интеграции** на уровне адаптера.

### Scope
#### In Scope (зона ответственности `ghostline`)
- **Абстракция сменных техник интеграции (`GameBackend`)** внутри `ghostline-adapter` с поддержкой нескольких вариантов:
  - **Техника A (`engine_packet`)**: перехват на пакетном уровне движка (расшифрованные входящие/исходящие буферы).
  - **Техника B (`engine_call`)**: диспетчеризация высокоуровневых вызовов методов движка через `SendPacket` (`PKT_SYNTHETIC`).
  - **Техника C (`winsock`)**: перехват на уровне системных сокетов (`ws2_32.dll`) с синхронизацией потокового шифра.
  - **Техника D (`mock` / `none`)**: безопасный режим без игрового бэкенда (`none`, поведение этапа 0) и локальный `mock`-бэкенд для тестирования протокола и интеграции с `eidolon` без запуска игрового клиента.
- **Потокобезопасный двунаправленный мост `IPC-поток ↔ игровой поток`**: ограниченные очереди (bounded queues) для команд (`SendPacket`) и событий (`PacketIn`/`PacketOut`) с политикой backpressure.
- **Жизненный цикл сессии и переподключения**: публикация `SessionState`, идемпотентность при переподключении внешнего потребителя (`generation` / `event_seq` по `INV-GL-03`) и безопасное отключение (safe detach).
- **Проверка профиля сборки клиента**: декларативный профиль совместимости (проверка идентификатора/контрольной суммы целевого бинарника) с автоматическим откатом в `none` при несовпадении.
- **Диагностический клиент `crates/ghostline-probe`**: минимальный инструмент проверки транспорта (подписка на `PacketIn`/`PacketOut`, отправка сырых тестовых `SendPacket`, замер RTT до `SendPacketAck` и ответного `PacketIn`).

#### Out of Scope (зона ответственности `eidolon` и других потребителей)
- Парсер игровых пакетов конкретных хроник (`UserInfo`, `NpcInfo`, `MyTargetSelected`, `MoveToLocation` и т.д.).
- Хранение состояния мира (`World State`), навигация, геодата и любая логика поведения бота.
- Корреляция высокоуровневых бизнес-команд (например, «выбрать цель и ждать подтверждения») — `ghostline` гарантирует только доставку кадра (`SendPacketAck`) и передачу потока событий (`PacketIn`/`PacketOut`).
- Изменение стабильного CLI-контракта `ghostline-ctl` (`INV-GL-05`) и несовместимые правки заголовка `protocol-v1.md` (`INV-GL-01`, `INV-GL-04`).

### Functional Requirements
1. **Двусторонний транспорт**: `ghostline-adapter` принимает `Message::SendPacket` от внешнего потребителя, возвращает `Message::SendPacketAck` (с `seq` и статусом постановки/исполнения) и транслирует `Message::PacketIn` / `Message::PacketOut` в реальном времени.
2. **Объявление возможностей**: при активном бэкенде `HelloAck` выставляет соответствующие флаги `CAP_PACKET_IN`, `CAP_PACKET_OUT`, `CAP_SEND_PACKET`; в режиме `none` флаги сняты и `SendPacket` возвращает `CapabilityNotSupported`.
3. **Независимость техник**: каждая техника (`engine_packet`, `engine_call`, `winsock`, `mock`, `none`) изолирована в отдельном модуле за общим трейтом `GameBackend` и активируется строго по одной через конфигурацию (`GHOSTLINE_BACKEND`).
4. **События жизненного цикла**: адаптер уведомляет внешнего потребителя о смене состояния игровой сессии (`SessionState`), чтобы `eidolon` мог корректно сбрасывать свою модель мира.

### Non-Functional Requirements
- **Неблокирующий игровой поток**: перехватчики не выполняют блокирующий I/O (`WriteFile` по Named Pipe) в потоке игры; все данные проходят через ограниченные потокобезопасные очереди с контролем переполнения.
- **Устойчивость к перезапуску потребителя**: отключение и повторное подключение `eidolon` или `ghostline-probe` к `\\.\pipe\ghostline-<pid>` увеличивает `generation`, сбрасывает `event_seq` (`INV-GL-03`) и не переустанавливает бэкенд.
- **Безопасная деградация (Fail-Safe)**: при несовпадении профиля сборки клиента или ошибке инициализации бэкенда адаптер не роняет игровой процесс, а переходит в режим `none` с фиксацией причины в `Snapshot` / логе.
- **Соблюдение инвариантов**: все существующие инварианты `INV-GL-01..06` сохраняются без исключений.

# Technical Design

### Current Implementation
- `crates/ghostline-proto/src/lib.rs`: реализует бинарный протокол `ghostline` v1 (`magic = 0x2501`), включая `PacketIn (0x0030)`, `PacketOut (0x0031)`, `SendPacket (0x0032)`, `SendPacketAck (0x0033)`, `SessionState` и флаги `CAP_PACKET_IN`, `CAP_PACKET_OUT`, `CAP_SEND_PACKET`.
- `crates/ghostline-adapter/src/lib.rs`: поднимает Named Pipe `\\.\pipe\ghostline-<pid>` из `GhostlineInit(hwnd)`, обрабатывает `Hello`, `Ping`, `SetMarker`, `Snapshot` и публикует `WindowEvent`. На `Message::SendPacket` возвращает `CapabilityNotSupported`.
- `crates/ghostline-ctl/src/main.rs`: управляет подключением (`attach`) и диагностикой (`status`, `version`).
- `native/loader_x86.c` и `scripts/build-windows.sh`: собирают x86-артефакты под Windows (`i686-pc-windows-gnu`).

### Key Decisions
1. **Тонкий транспорт без предметной логики**: `ghostline` оперирует только сырыми байтами и метаданными (`stream`, `pkt_flags`, `seq`, `timestamp_ms`), не зная семантики игровых команд. Это позволяет `eidolon` развиваться независимо и переиспользовать `ghostline` для разных хроник.
2. **Единый трейт `GameBackend` для всех техник интеграции**: позволяет держать в `ghostline-adapter` несколько реализаций (`engine_packet`, `engine_call`, `winsock`, `mock`, `none`) и переключать их через `GHOSTLINE_BACKEND` без изменения протокола `0x2501` и без пересборки.
3. **Сравнение и выбор техник интеграции**:
   - **Техника A (`engine_packet` — основная целевая)**: перехват на границе расшифрованных пакетов движка (`PKT_DECRYPTED`). Плюсы: криптографию выполняет сам клиент, один универсальный канал покрывает все игровые команды, минимальная привязка к структурам памяти. Минусы: требуется привязка к 1–2 точкам сетевого слоя конкретной сборки клиента.
   - **Техника B (`engine_call` — альтернатива для UI-согласованности)**: вызов высокоуровневых методов движка в игровом потоке через `SendPacket` с флагом `PKT_SYNTHETIC (0x02)`. Плюсы: локальное состояние и UI клиента обновляются нативно. Минусы: высокая привязка к ABI и сигнатурам конкретных методов, сложнее поддерживать при обновлениях.
   - **Техника C (`winsock` — клиент-независимая альтернатива)**: перехват системных вызовов `ws2_32.dll` (`send`/`recv`) с отслеживанием состояния потокового шифра. Плюсы: минимальная зависимость от внутренностей движка. Минусы: высокий риск рассинхронизации шифра при вставке исходящих пакетов.
   - **Техника D (`mock` — для разработки и CI)**: эмулирует приём `SendPacket` и генерацию `PacketIn` в памяти без игрового клиента, позволяя разрабатывать и тестировать `eidolon` и `ghostline-probe` локально на macOS/Linux/Windows.
4. **Двунаправленные ограниченные очереди (`IPC ↔ Game Thread`)**:
   - `tx_commands` (`IPC → Game Thread`): `SendPacket` валидируется в Pipe-потоке и кладётся в очередь; игровой поток (через диспетчер оконных сообщений `hwnd` или тик бэкенда) дренирует очередь и возвращает статус для `SendPacketAck`.
   - `rx_events` (`Game Thread → IPC`): перехваченные `PacketIn`/`PacketOut`/`SessionState` складываются в bounded ring buffer; при переполнении старые события отбрасываются с инкрементом счётчика потерь (без блокировки игры).
5. **Валидация профиля сборки клиента**: перед вызовом `GameBackend::install` адаптер сверяет профиль целевого модуля (имя, размер/SHA-256) с таблицей поддерживаемых профилей; при несовпадении безопасно активирует `NoneBackend`.

### Proposed Changes
- Выделить в `ghostline-adapter` модульную подсистему бэкендов (`backend.rs`), потокобезопасный мост очередей (`bridge.rs`) и проверку профиля клиента (`profile.rs`).
- Подключить `GameBackend` в цикл `win::spawn_server` (`crates/ghostline-adapter/src/lib.rs`): маршрутизация `SendPacket → SendPacketAck`, фоновая вычитка `rx_events` в Named Pipe, публикация `SessionState`, аккуратное снятие бэкенда при завершении (`uninstall`).
- Реализовать каркас и модули для всех четырёх техник: `backend_mock.rs` (для локальных тестов и отладки `eidolon`), `backend_engine_packet.rs` (Техника A), `backend_engine_call.rs` (Техника B), `backend_winsock.rs` (Техника C).
- Добавить легковесный крейт `crates/ghostline-probe` для сквозной проверки транспорта поверх Named Pipe без изменения `ghostline-ctl`.

### Data Models / Contracts
```rust
pub enum BackendKind {
    None,
    Mock,
    EnginePacket,
    EngineCall,
    Winsock,
}

pub struct OutboundCommand {
    pub seq: u32,
    pub stream: u8,
    pub pkt_flags: u8,
    pub payload: Vec<u8>,
}

pub trait GameBackend: Send + Sync {
    fn kind(&self) -> BackendKind;
    fn capabilities(&self) -> u32;
    fn install(&self, hwnd: usize, bridge: Arc<TransportBridge>) -> Result<(), String>;
    fn uninstall(&self);
    fn dispatch_in_game_thread(&self, cmd: OutboundCommand) -> Result<(), ErrorCode>;
}
```
Выбор активной техники задаётся переменной окружения `GHOSTLINE_BACKEND` (`none` | `mock` | `engine_packet` | `engine_call` | `winsock`; по умолчанию `none`).

### File Structure
- `crates/ghostline-adapter/src/lib.rs` *(modified)* — интеграция `TransportBridge`, `GameBackend`, маршрутизация `SendPacket`, публикация `PacketIn`/`PacketOut`/`SessionState`, обновление `HelloAck` capabilities.
- `crates/ghostline-adapter/src/bridge.rs` *(added)* — потокобезопасные ограниченные очереди `IPC ↔ Game Thread`, счётчики backpressure/drop и синхронизация `SendPacketAck`.
- `crates/ghostline-adapter/src/profile.rs` *(added)* — описание и проверка профиля сборки клиента (fail-safe откат в `none`).
- `crates/ghostline-adapter/src/backend.rs` *(added)* — трейт `GameBackend`, `BackendKind`, `NoneBackend` и фабрика по `GHOSTLINE_BACKEND`.
- `crates/ghostline-adapter/src/backend_mock.rs` *(added)* — Техника D (`mock` / loopback для локальных тестов и интеграции с `eidolon`).
- `crates/ghostline-adapter/src/backend_engine_packet.rs` *(added)* — Техника A (пакетный слой движка).
- `crates/ghostline-adapter/src/backend_engine_call.rs` *(added)* — Техника B (вызов методов движка через `PKT_SYNTHETIC`).
- `crates/ghostline-adapter/src/backend_winsock.rs` *(added)* — Техника C (сокетный уровень + синхронизация шифра).
- `crates/ghostline-probe/Cargo.toml` & `src/main.rs` *(added)* — транспортный диагностический клиент (`watch`, `send`, замер RTT).
- `Cargo.toml` *(modified)* — добавление `crates/ghostline-probe` в workspace.

### Architecture Diagram
```mermaid
graph LR
  Eidolon[eidolon / ghostline-probe] <-->|Named Pipe 0x2501| Pipe[Adapter Pipe Loop]
  Pipe <-->|Bounded Queues| Bridge[TransportBridge]
  Bridge <-->|GameBackend Trait| Router[Backend Router + Profile Guard]
  Router -->|Mode A| A[Engine Packet Layer]
  Router -->|Mode B| B[Engine Method Calls]
  Router -->|Mode C| C[Winsock + Cipher Sync]
  Router -->|Mode D| D[Mock / None]
  A <--> Client[Game Client Process]
  B <--> Client
  C <--> Client
```

### Risks
- **Гонки потоков в игровом клиенте**: прямой вызов API клиента из фонового Pipe-потока приводит к падению процесса; митигация — строгая диспетчеризация всех команд через `TransportBridge` в игровой поток.
- **Переполнение очереди при высокой интенсивности трафика**: блокировка игрового потока на записи в Named Pipe вызовет фризы; митигация — bounded ring buffer с политикой сброса и метрикой потерь в `Snapshot`.
- **Рассинхронизация потокового шифра в Технике C (`winsock`)**: вставка исходящего пакета без атомарной синхронизации состояния шифра разорвёт сессию; поэтому Техника A (`engine_packet`) зафиксирована как приоритетная.
- **Обновление сборки клиента**: смещение точек интеграции в новой версии клиента может привести к сбою; митигация — обязательная проверка профиля в `profile.rs` с автоматическим откатом в `none`.

# Testing

### Validation Approach
Проверка строится на двух уровнях:
1. **Автоматическая локальная валидация (`cargo test --workspace`)**: проверка `ghostline-proto`, `TransportBridge` (очереди, backpressure, таймауты), `profile.rs` (fail-safe откат), `MockBackend` (полный цикл `SendPacket → SendPacketAck → PacketIn`) и сохранение инвариантов `INV-GL-01..06`.
2. **Транспортная проверка на целевом стенде через `ghostline-probe`**: последовательное тестирование активных техник (`engine_packet`, `engine_call`, `winsock`) по единому протоколу — пассивное наблюдение потока, отправка сырого пакета, фиксация `SendPacketAck`, получение ответного `PacketIn` и замер RTT.

### Key Scenarios
1. **Режим по умолчанию (`GHOSTLINE_BACKEND=none`)**: `HelloAck` не содержит `CAP_SEND_PACKET`, `SendPacket` возвращает `CapabilityNotSupported` (полная обратная совместимость с этапом 0).
2. **Сквозной транспорт в режиме `mock`**: `ghostline-probe` подключается к адаптеру, отправляет `SendPacket`, получает `SendPacketAck(status=0)` и эхо/ответный `PacketIn` с монотонным `event_seq`.
3. **Переподключение внешнего потребителя (`eidolon` / `ghostline-probe`)**: разрыв и повторное подключение к Named Pipe увеличивает `generation`, сбрасывает `event_seq` (`INV-GL-03`) и не приводит к повторной установке бэкенда.
4. **Изолированная проверка техник A, B, C**: каждая техника проверяется отдельно на доставку `SendPacket` и поток `PacketIn`/`PacketOut`, с фиксацией стабильности и RTT в итоговом отчёте.

### Edge Cases
- **Переполнение `rx_events` при медленном потребителе**: игровой поток не блокируется; адаптер фиксирует счётчик отброшенных кадров.
- **Несовпадающий профиль сборки клиента**: `profile.rs` отклоняет активацию нативного бэкенда и безопасно переводит адаптер в `none`.
- **Штатное закрытие клиента или аварийное падение потребителя**: `uninstall()` корректно освобождает ресурсы без зависших потоков.

### Test Changes
- Добавить юнит-тесты в `crates/ghostline-adapter` для `bridge.rs` (конкурентная запись/чтение, backpressure), `profile.rs` (валидация и откат) и `backend_mock.rs` (полный цикл `SendPacket → SendPacketAck → PacketIn`).
- Добавить юнит-тесты в `crates/ghostline-probe` для кодирования/декодирования кадров и расчёта RTT.

# Delivery Steps

### * Step 1: Спроектировать TransportBridge, GameBackend и проверку профиля клиента
В `ghostline-adapter` создан потокобезопасный каркас для сменных бэкендов без нарушения поведения этапа 0.

- Добавить `crates/ghostline-adapter/src/bridge.rs` с ограниченными очередями `IPC ↔ Game Thread` (`tx_commands`, `rx_events`), корреляцией `SendPacketAck` и счётчиком отброшенных событий при backpressure.
- Добавить `crates/ghostline-adapter/src/backend.rs` с трейтом `GameBackend`, перечислением `BackendKind`, `NoneBackend` и фабрикой по `GHOSTLINE_BACKEND`.
- Добавить `crates/ghostline-adapter/src/profile.rs` для проверки совместимости профиля целевой сборки клиента с безопасным откатом в `none`.
- Подключить `TransportBridge` и `GameBackend` в `crates/ghostline-adapter/src/lib.rs` (маршрутизация `SendPacket`, публикация `PacketIn`/`PacketOut`/`SessionState`, динамические `capabilities` в `HelloAck`).

###   Step 2: Реализовать MockBackend и транспортный клиент ghostline-probe
Доступна сквозная локальная проверка двустороннего транспорта `ghostline` без запуска игрового клиента.

- Добавить `crates/ghostline-adapter/src/backend_mock.rs` (Техника D), эмулирующий приём `SendPacket`, возврат `SendPacketAck` и генерацию ответных `PacketIn`/`SessionState`.
- Добавить крейт `crates/ghostline-probe` в workspace `Cargo.toml` для подключения к `\\.\pipe\ghostline-<pid>`, режима `watch` (поток `PacketIn`/`PacketOut`/`SessionState`) и отправки тестовых `SendPacket` с замером RTT.
- Написать юнит- и интеграционные тесты на `bridge.rs`, `profile.rs`, `backend_mock.rs` и проверку переподключения (`generation`, `event_seq` по `INV-GL-03`).

###   Step 3: Подготовить бэкенд Техники A (пакетный слой движка)
Реализован приоритетный нативный бэкенд `engine_packet` поверх `GameBackend` и `TransportBridge`.

- Добавить `crates/ghostline-adapter/src/backend_engine_packet.rs` с захватом расшифрованных входящих (`PacketIn`) и исходящих (`PacketOut`) буферов и отправкой `SendPacket` в игровом потоке.
- Выставить `CAP_PACKET_IN | CAP_PACKET_OUT | CAP_SEND_PACKET` в `HelloAck` при активном бэкенде и обеспечить идемпотентный `uninstall()` при выгрузке.
- Проверить двусторонний обмен через `ghostline-probe` (поток `PacketIn`/`PacketOut`, `SendPacketAck` и RTT).

###   Step 4: Подготовить бэкенд Техники B (вызов методов движка)
Реализована альтернативная техника `engine_call` для сценариев, требующих нативного обновления локального UI клиента.

- Добавить `crates/ghostline-adapter/src/backend_engine_call.rs` с диспетчеризацией вызовов в игровом потоке поверх `SendPacket` с флагом `PKT_SYNTHETIC (0x02)` без изменения заголовка `protocol-v1.md` (`INV-GL-04`).
- Подключить трансляцию событий состояния обратно в `TransportBridge` и обеспечить безопасное отключение (`uninstall()`).
- Проверить работу техники через `ghostline-probe` и сравнить стабильность с Техникой A.

###   Step 5: Подготовить бэкенд Техники C (сокетный уровень) и зафиксировать матрицу выбора
Реализована клиент-независимая техника `winsock`, а все варианты сведены в итоговую матрицу выбора для интеграции с `eidolon`.

- Добавить `crates/ghostline-adapter/src/backend_winsock.rs` с перехватом сетевого уровня (`ws2_32.dll`) и модулем синхронизации состояния потокового шифра при вставке `SendPacket`.
- Проверить работу техники через `ghostline-probe`, отдельно оценив устойчивость сессии при двустороннем обмене.
- Свести результаты всех техник (`engine_packet`, `engine_call`, `winsock`, `mock`) по критериям надёжности, RTT, сложности поддержки и готовности к интеграции с `eidolon` в `docs/stage1/transport-backends-matrix.md`.