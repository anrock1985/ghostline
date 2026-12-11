# 02. Детализированный план: корректный инжект и проверка транспортного уровня

Этот документ уточняет [`00-plan.md`](00-plan.md) и [`01-transport-plan.md`](01-transport-plan.md) и выделяет **транспортный уровень** в отдельный, проверяемый до любых игровых хуков этап. Его задача — ответить на два вопроса:

1. Что именно нужно доработать, чтобы инжект `ghostline-adapter` в `l2.exe` был детерминированным, диагностируемым и безопасным.
2. Как проверить, что канал `\\.\pipe\ghostline-<pid>` действительно доставляет кадры `0x2501` в обе стороны с сохранением порядка, без потерь и без влияния на игровой клиент.

Игровой бэкенд (Варианты A/B/C), парсер пакетов и модель мира в этот этап **не входят**. Транспорт должен стать зелёным без единого хука в `Engine.dll` — через режим `loopback`.

Практическая часть — как именно DLL подключается к движку, где ставить хуки и как отправлять команды — вынесена в [`03-injection-and-control-flow.md`](03-injection-and-control-flow.md).

---

## 1. Что считается «транспортным уровнем»

Граница проверки:

```text
ghostline-ctl attach
        │  (инжект + готовность)
        ▼
ghostline-adapter (x86 DLL) ── Named Pipe 0x2501 ── ghostline-probe
        │                                              │
        │  очереди команд/событий                      │  Hello, capabilities
        │  игровой поток (WndProc)                     │  watch PacketIn/PacketOut
        │  режим loopback (без хуков)                  │  SendPacket → Ack → PacketOut
        └──────────────────────────────────────────────┘
```

Вне этапа остаются:

- перехват `Engine.dll` / `ws2_32.dll`;
- знание опкодов Interlude;
- профили и оффсеты конкретной сборки клиента (фиксируются отдельно в [`docs/stage1/ls-x10-hooks.md`](ls-x10-hooks.md));
- модель мира и сценарии внешнего приложения.

Причина такого разделения: сейчас транспорт нельзя проверить, потому что единственный производитель событий — сам Pipe-поток (`WindowEvent`), а игровой поток вообще не участвует. Любая ошибка в хуках будет неотличима от ошибки транспорта.

---

## 2. Фактическое состояние и разрывы

Проверено по коду, а не по планам. `✔` — работает и подтверждено этапом 0, `✘` — отсутствует, `!` — реализовано с дефектом.

### 2.1. Инжект и жизненный цикл

| # | Состояние | Доказательство | Оценка |
|---|---|---|---|
| I1 | `OpenProcess` → `VirtualAllocEx` → `WriteProcessMemory` → `CreateRemoteThread(LoadLibraryW)` | `native/loader_x86.c:115-186` | ✔ |
| I2 | Проверка разрядности цели (`IsWow64Process`) | `loader_x86.c:56-66,127-131` | ✔ |
| I3 | Защита от повторной загрузки и конфликта имени модуля | `loader_x86.c:68-95,136-150` | ✔ |
| I4 | `GhostlineInit` объявлен `extern "C"`, но вызывается как `LPTHREAD_START_ROUTINE` (`__stdcall`) | `crates/ghostline-adapter/src/lib.rs:319-330`, `loader_x86.c:218-219` | ! На x86 соглашение о вызове не совпадает: callee не снимает аргумент со стека. Работает «по удаче», корректность не гарантирована. |
| I5 | `GhostlineInit` всегда возвращает `0`, даже если Pipe не создан | `lib.rs:320-330` | ! Лоадер считает инжект успешным при мёртвом канале |
| I6 | Готовность канала не сигнализируется: Pipe создаётся в отдельном потоке асинхронно, `attach` возвращается раньше | `lib.rs:322-328`, `loader_x86.c:225-235` | ✘ Гонка: `attach` → `probe` может не найти Pipe |
| I7 | Повторный `GhostlineInit` после падения Pipe-потока ничего не перезапускает (`Once`) | `lib.rs:311-330` | ✘ `already_attached=1` может быть ложным успехом |
| I8 | `hwnd` не проверяется на принадлежность целевому PID, не фиксируется `thread_id` | `loader_x86.c:188-199`, `lib.rs:320-330` | ! Возможен захват чужого/служебного окна |
| I9 | Нет остановки/выгрузки: Pipe-поток живёт до завершения процесса, `DllMain`-detach не обрабатывается | `lib.rs:116-248` | ✘ Нет `detach`, нет снятия хуков в будущем |
| I10 | Режим бэкенда предполагается читать из `GHOSTLINE_BACKEND` внутри DLL | `00-plan.md:47,69-73` | ✘ Переменные окружения шелл-процесса не попадают в уже запущенный `l2.exe`; режим так не переключить |
| I11 | `status` проверяет Pipe через `std::fs::metadata` | `crates/ghostline-ctl/src/main.rs:113-114` | ! Для `\\.\pipe\...` это ненадёжно; нужен `WaitNamedPipeW` |
| I12 | `attach`/`status` не поддерживают `--process`, только `--pid` | `ctl/main.rs:104-113,135-143` | ! Противоречит [`REQUIREMENT-IG-10`](../../requirements.md#requirement-ig-10) |
| I13 | Нет мьютекса от одновременного инжекта двумя `ctl` | `loader_x86.c` целиком | ✘ Гонка двух инжекторов |

### 2.2. Pipe-транспорт

| # | Состояние | Доказательство | Оценка |
|---|---|---|---|
| P1 | Имя `\\.\pipe\ghostline-<pid>` и изоляция по PID | `ghostline-proto/src/lib.rs:25-27` | ✔ |
| P2 | `PIPE_NOWAIT` + один поток + polling `sleep(5..10ms)` | `adapter/lib.rs:20-23,131-142,217-227` | ! Легаси-режим, лишняя латентность и CPU, нет async I/O |
| P3 | `WriteFile` без проверки частичной записи/`ERROR_NO_DATA`, без retry и очереди | `adapter/lib.rs:89-104,199-203,301` | ✘ При заполнении буфера кадр теряется молча |
| P4 | Один поток и читает, и пишет; медленный `WriteFile` блокирует приём | `adapter/lib.rs:165-246` | ✘ |
| P5 | Нет ограниченной очереди событий и backpressure | `adapter/lib.rs` целиком | ✘ |
| P6 | `PacketIn`/`PacketOut` не публикуются, `SessionState` не публикуется | `adapter/lib.rs:250-302` | ✘ |
| P7 | `event_seq` используется только для `WindowEvent`; для пакетных событий не реализован | `adapter/lib.rs:190-203`, `INVARIANTS.md:9` | ! [`INV-GL-03`](../../../crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-03) не покрывает пакетный поток |
| P8 | Нет обработки `ERROR_MORE_DATA` для чтения больше буфера | `adapter/lib.rs:207-227` | ! |
| P9 | Нет политики `FLAG_TRUNCATED` для пакета > `65520` | `adapter/lib.rs`, `proto/lib.rs:13-14` | ✘ |
| P10 | Pipe создаётся без явного ACL, без `PIPE_REJECT_REMOTE_CLIENTS` и `FILE_FLAG_FIRST_PIPE_INSTANCE` | `adapter/lib.rs:131-142` | ! Регрессия относительно проверенного этапа 0 (архивный `stage0/rust/adapter.rs`, исключён; исходники — в истории Git) |
| P11 | `Error` при ошибке декодирования имеет `related_seq=0` | `adapter/lib.rs:237-244` | ! Невозможно сопоставить с запросом |
| P12 | `SendPacket` всегда `CapabilityNotSupported`, шва для бэкенда нет | `adapter/lib.rs:290-294` | ✘ Ожидаемо для этапа 0, но блокирует проверку |

### 2.3. Игровой поток и мост

| # | Состояние | Доказательство | Оценка |
|---|---|---|---|
| G1 | `hwnd` передаётся в DLL, но используется только для заголовка/состояния окна | `adapter/lib.rs:122-160,188-204` | ✘ |
| G2 | Subclassing `WndProc` не устанавливается | — | ✘ |
| G3 | Нет очереди `IPC → Game Thread`, команды негде исполнять | `adapter/lib.rs` целиком | ✘ |
| G4 | Нет обратного канала `Game Thread → IPC` для перехваченных пакетов | — | ✘ |
| G5 | Нет фабрики бэкендов и режима `none` как явной абстракции | `00-plan.md:62-73` | ✘ |

### 2.4. Инструменты проверки

| # | Состояние | Оценка |
|---|---|---|
| T1 | `crates/ghostline-probe` отсутствует в workspace (`Cargo.toml:2-6`) | ✘ Главный блокер проверки |
| T2 | Нет тестового x86-хоста с окном и message loop для воспроизводимых прогонов | ✘ Проверка возможна только на живом `l2.exe` |
| T3 | `cargo test` покрывает только кодек и упаковку версии | ✘ Транспорт не покрыт ничем |
| T4 | `scripts/build-windows.sh` не собирает probe, не пишет `BUILD-INFO.txt`/`SHA256SUMS` | ! |

---

## 3. Целевая архитектура транспорта

```text
┌──────────────────────── ghostline-probe (x64/x86) ────────────────────────┐
│ connect → Hello/HelloAck → watch / send / reconnect → NDJSON-отчёт        │
└───────────────────────────────────┬───────────────────────────────────────┘
                                    │ Named Pipe, кадры 0x2501
┌───────────────────────────────────▼───────────────────────────────────────┐
│ ghostline-adapter (x86 DLL) в l2.exe                                      │
│                                                                           │
│  Pipe reader thread ──► control => priority reply queue                   │
│         │                    │                                            │
│         │                    └──► Pipe writer thread ──► client           │
│         └── SendPacket ──► CommandQueue (bounded) ──PostMessage──┐        │
│                                                                  ▼        │
│  Game thread (WndProc subclass) ── drain ≤N команд ──► GameBackend        │
│         │                                                    │            │
│         └── SessionState/WindowEvent ◄── EventBus (bounded) ◄─┘            │
│                                            │                              │
│                                            └──► Pipe writer thread        │
└───────────────────────────────────────────────────────────────────────────┘
```

Правила владения:

| Ресурс | Владелец | Примечание |
|---|---|---|
| Pipe handle | reader + writer threads | duplex: одновременно один читает, один пишет — допустимо |
| `CommandQueue` | producer: reader, consumer: game thread | `Mutex<VecDeque>` + `Condvar`/`PostMessage` |
| `EventBus` | producer: game thread/хуки, consumer: writer | `Mutex<VecDeque>` + счётчик потерь |
| `event_seq` | один атомарный счётчик на сессию | инкремент в момент постановки события |
| `generation`, `session_id` | reader thread при `ConnectNamedPipe` | сброс `event_seq` здесь же |
| `hwnd`, `tid` | `GhostlineInit` | проверяются на принадлежность процессу |
| ready event | `GhostlineInit` | именованный объект `Local\ghostline-ready-<pid>` |

Ключевое решение: **единственный writer thread** пишет и ответы, и события. Это убирает гонку за `WriteFile`, позволяет приоритезировать ответы и централизованно обрабатывать разрыв.

---

## 4. Пакеты работ

### Пакет 0. Контракт инжекта и готовность (P0, блокирует всё)

Цель: `ghostline-ctl attach` возвращает успех только тогда, когда DLL загружена, Pipe слушает и готов принимать `Hello`.

Изменения:

1. **Соглашение о вызове.** `GhostlineVersion` и `GhostlineInit` объявить `unsafe extern "system"`. Сигнатуру `GhostlineInit(hwnd: *mut c_void) -> u32` сохранить, чтобы не менять лоадер дважды.
2. **Коды результата инициализации** (возврат `GhostlineInit`):
   - `0` — готово;
   - `1` — неверный `hwnd` (не принадлежит процессу);
   - `2` — не удалось создать Pipe;
   - `3` — не удалось установить subclass;
   - `4` — профиль клиента не поддержан, включён `none` (не ошибка).
3. **Идемпотентный перезапуск.** Заменить `Once` на состояние `NotStarted | Running | Stopped`. Если `Running`, вернуть `0`; если `Stopped`, перезапустить reader/writer, не создавая второй Pipe. Это закрывает I7.
4. **Ready-событие.** После успешного `CreateNamedPipeW` + первого `ConnectNamedPipe`-цикла создать `Local\ghostline-ready-<pid>` и держать его в сигнальном состоянии; при остановке — сбросить. Имя события — часть внутреннего контракта лоадера, не протокола.
5. **Лоадер ждёт готовности.** После `GhostlineInit` вызывать `WaitForSingleObject(ready_event, timeout_ms)`; при таймауте — код `3` и понятное сообщение. `attach` не должен возвращать `0` раньше.
6. **Проверка окна.** Перед инжектом: `GetWindowThreadProcessId(hwnd) == pid`, окно видимо, `IsWindow`. В лог и stdout добавить `hwnd` и `tid`. Позже `tid` понадобится для диагностики subclassing.
7. **Режим бэкенда через API, а не env.** Добавить экспорт `GhostlineSetBackend(mode: u32) -> u32` (`unsafe extern "system"`), вызываемый лоадером до `GhostlineInit`. Лоадер получает режим из `ghostline-ctl attach --backend`. `GHOSTLINE_BACKEND` оставить только как отладочный fallback для запуска `l2.exe` из шелла.
8. **Мьютекс инжекта.** В лоадере `CreateMutexW(L"Local\\ghostline-attach-<pid>")`; второй инжектор ждёт или завершается с явным кодом.
9. **Проверка результата загрузки.** После `LoadLibraryW` убедиться, что модуль виден в списке модулей цели, и что загружен ровно один экземпляр с ожидаемым именем.
10. **`detach`/`stop`.** Добавить экспорт `GhostlineShutdown() -> u32`: остановить reader/writer, снять subclass, остановить бэкенд, сбросить ready event, закрыть Pipe. **Не вызывать `FreeLibrary` из потока, находящегося внутри DLL**; модуль остаётся отображённым до завершения процесса. Это и есть безопасный detach для этапа 1.

Критерии готовности:

- 20 инжектов подряд: 20/20 `attach` с `ready` за `≤ 500 мс`, ни одного ложного успеха.
- Инжект в уже загруженный адаптер: один Pipe, `already_attached=1`, `ready` сигнализируется.
- Инжект в x64-процесс: `ERR-GL-021`, клиент не тронут.
- Инжект в процесс без окна: `ERR-GL-023`.
- Повторный `attach` после `detach`: канал снова готов, `generation` растёт.
- После `detach` число потоков процесса возвращается к базовому (±1), дескрипторы не растут после прогрева.

### Пакет 1. Ужесточение Pipe-транспорта (P0)

Цель: кадры не теряются и не блокируют друг друга; разрыв и переподключение детерминированы.

Изменения:

1. **Overlapped I/O вместо `PIPE_NOWAIT`.** `PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED`, `PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS`, один экземпляр. Ожидание — `WaitForMultipleObjects` на `ov.hEvent`, `stop_event` и ready-событии. Polling `sleep` убрать.
2. **Два потока.** Reader: `ConnectNamedPipe` (overlapped), затем цикл `ReadFile` + `GetOverlappedResult`, декодирование, маршрутизация. Writer: приоритетная очередь ответов, затем очередь событий; `WriteFile` + `GetOverlappedResult`, при неполной записи — повтор, при разрыве — `DisconnectNamedPipe` и инкремент `generation` на следующем подключении.
3. **ACL и anti-hijack.** `SECURITY_ATTRIBUTES` с `D:P(A;;GA;;;OW)(A;;GA;;;SY)`, `FILE_FLAG_FIRST_PIPE_INSTANCE`. На стороне probe — `GetNamedPipeServerProcessId` и сверка с целевым PID (приём был отработан в архивном `stage0/rust/ig.rs`, исключён; исходники — в истории Git).
4. **Единая нумерация событий.** Ввести `EventBus::publish(msg)`:
   - берёт `event_seq = ++counter`;
   - кодирует `msg.encode_frame(0, event_seq)`;
   - кладёт в ограниченную очередь (например, 8192 кадра или 8 МиБ);
   - при переполнении **инкрементирует `event_seq` и отбрасывает кадр**, увеличивая `dropped_events`; дыра в `event_seq` на стороне probe и есть детектор потерь ([`REQUIREMENT-IG-09`](../../requirements.md#requirement-ig-09)).
5. **Приоритеты.** `HelloAck`, `Pong`, `SnapshotAck`, `SetMarkerAck`, `SendPacketAck`, `Error` идут в priority-очередь и не стоят за тысячами `PacketIn`. Иначе RTT служебных запросов начнёт расти под нагрузкой.
6. **Обработка границ кадра.** При `ERROR_MORE_DATA` — дочитать остаток и либо собрать кадр, либо вернуть `ERR-GL-002`. При событии длиннее `MAX_PAYLOAD_LEN` — отбросить с инкрементом счётчика и записать в лог `event_dropped reason=oversize`.
7. **Корреляция ошибок.** При ошибке декодирования заполнять `related_seq` из уже прочитанного заголовка, если он валиден; иначе `0` и лог с первыми 16 байтами.
8. **Счётчики и логи.** В лог писать `pid`, `generation`, `session_id`, `event_seq`, `dropped_events`, `write_retries`, `rtt` control-кадров. Сырые байты пакетов (`hex=`) пишутся по умолчанию, `--no-raw` отключает; секреты и логин-трафик не публикуются вне внутренних артефактов ([`REQUIREMENT-DIAG-02`](../../requirements.md#requirement-diag-02)).

Критерии готовности (на тестовом хосте и на `l2.exe`):

- Control RTT (`Ping`) p99 `≤ 20 мс`, p50 `≤ 15 мс` (ориентир этапа 0: 10.6–11.7 мс).
- 10 000 `PacketIn` подряд (искусственная генерация в `loopback`/тестовом бэкенде): порядок не нарушен, `dropped_events=0`, p99 доставки `≤ 25 мс`.
- Переполнение очереди: `dropped_events > 0`, разрывы `event_seq` видны probe, клиент не падает и не блокируется.
- Обрыв Pipe во время записи: читатель и писатель завершаются, `DisconnectNamedPipe`, повторное подключение даёт `generation+1`, `event_seq` начинается с `1`, старые события не переигрываются.
- `status`/`attach` не создают ложных подключений и не «съедают» единственный экземпляр Pipe.

### Пакет 2. Мост в игровой поток (P0, без хуков)

Цель: команда из Pipe исполняется в потоке окна клиента, а не в фоновом потоке DLL.

Изменения:

1. **Subclassing.** В `GhostlineInit` (поток `CreateRemoteThread`) установить `SetWindowLongPtrW(hwnd, GWLP_WNDPROC, ghostline_wndproc)`, сохранив старую процедуру. Проверить `GetLastError()` и что старый указатель не `NULL`; при неудаче вернуть `3`.
   - Subclassing выполняется из другого потока того же процесса; сообщения всё равно доставляются в поток-владелец окна, поэтому `ghostline_wndproc` выполняется в игровом потоке.
   - В `ghostline_wndproc` обрабатывать только `WM_GHOSTLINE_DRAIN` (`RegisterWindowMessageW`) и `WM_GHOSTLINE_STOP`; всё остальное без изменений передавать в `CallWindowProcW(old, ...)`.
2. **Command queue.** Reader при валидном `SendPacket` кладёт `Command { request_seq, stream, pkt_flags, raw, deadline_tick }` в очередь и **сразу** отвечает `SendPacketAck { status: 0, bridge_tick_ms }` — это подтверждение приёма в очередь, а не исполнения. Затем `PostMessageW(hwnd, WM_GHOSTLINE_DRAIN, 0, 0)`.
   - `status=11` (`SessionNotReady`) — бэкенд не установлен или идёт остановка.
   - `status=12` (`SendQueueFull`) — очередь заполнена; команда не принята.
   - `status=5` (`InvalidPayload`) — пустой пакет или неверный `stream`.
3. **Drain в игровом потоке.** За один `WM_GHOSTLINE_DRAIN` обрабатывать не более N команд (например, 16), затем, если очередь не пуста, `PostMessage` ещё раз. Это не даёт флуду заморозить игру.
4. **Исполнение.** `GameBackend::execute(cmd)` вызывается строго из `ghostline_wndproc`. Для `none` — `Error(CapabilityNotSupported)`. Для `loopback` — эхо. Для будущих A/B/C — реальная отправка.
5. **Обратный поток.** После исполнения бэкенд публикует `PacketOut { tick_ms, stream, pkt_flags: PKT_DECRYPTED | PKT_SYNTHETIC, raw }` в `EventBus`. Это транспортное доказательство исполнения: probe видит собственный пакет в исходящем потоке.
6. **`SessionState`.** Публиковать минимум: `Disconnected` при старте сессии, `InGame` при активации бэкенда, `Closing` при `GhostlineShutdown`/разрыве. Для `loopback` — по install/stop.
7. **`WindowEvent`.** Перенести опрос окна в отдельный поток (100–250 мс), публиковать только изменения через `EventBus`; не терять события при отсутствии клиента — они просто не имеют получателя, счётчик не растёт.

Критерии готовности:

- `SendPacket` из probe не выполняется в Pipe-потоке: в логе `thread_id` исполнения совпадает с `tid` окна.
- `SendPacketAck` приходит за `≤ 20 мс` p99 при 100 командах/с, при этом `Ping` p99 не деградирует более чем на 20 %.
- 1000 команд `loopback`: 1000 `SendPacketAck(status=0)`, 1000 `PacketOut` с теми же байтами, 0 потерь, игра/хост не зависает.
- Флуд 10 000 команд без чтения: часть получает `status=12`, очередь не растёт бесконечно, клиент отвечает.
- `GhostlineShutdown` во время drain: команды после остановки не исполняются, поток не висит.

### Пакет 3. Режимы бэкенда и `loopback` (P0)

Цель: проверить весь транспорт до появления игровых хуков и сохранить поведение `none`.

Изменения:

1. `trait GameBackend`:
   ```rust
   trait GameBackend: Send + Sync {
       fn mode(&self) -> BackendMode;
       fn capabilities(&self) -> u32;
       fn install(&self, ctx: &GameContext) -> Result<(), BackendError>;
       fn execute(&self, cmd: &Command) -> Result<(), ErrorCode>;
       fn on_event(&self, evt: BridgeEvent); // опционально, для A/B/C
       fn shutdown(&self);
   }
   ```
   `GameContext { hwnd, tid, profile: ClientProfile }`.
2. `BackendMode`: `None`, `Loopback`, `EnginePacket`, `EngineCall`, `Winsock`. Разбор — из `u32`, приходящего через `GhostlineSetBackend`; неизвестное значение → `None` + лог.
3. `none.rs`: `capabilities = CAP_WINDOW_EVENTS | CAP_VISIBLE_MARKER`; `SendPacket` → `Error(10)`. Полная обратная совместимость этапа 0.
4. `loopback.rs`: `capabilities = CAP_PACKET_IN | CAP_PACKET_OUT | CAP_SEND_PACKET`; `execute` публикует `PacketOut`-эхо; по install публикует `SessionState(InGame)`. Единственное назначение — проверка транспорта, в поставку для внешнего приложения по умолчанию не включается.
5. **Safety guard профиля.** В адаптер встроить таблицу поддерживаемых профилей: `(sha256(l2.exe), sha256(Engine.dll)) -> profile_id`. Лоадер считает SHA-256 файлов (он уже вне клиента) и передаёт `profile_id` через `GhostlineSetProfile(u32)`. Адаптер при несовпадении принудительно включает `None` и сообщает `HelloAck.capabilities` без игровых флагов. Runtime-проверка внутри DLL может дополнительно сверять PE `TimeDateStamp`/`SizeOfImage` для дешёвой защиты от подмены между `attach` и стартом сессии.
6. **`HelloAck.capabilities`** формировать из активного бэкенда, а не константой (`adapter/lib.rs:262`).

Критерии готовности:

- `--backend none`: `HelloAck.capabilities == CAP_WINDOW_EVENTS|CAP_VISIBLE_MARKER`, `SendPacket → ERR-GL-010`, все тесты этапа 0 зелёные.
- `--backend loopback`: capabilities с тремя игровыми флагами, сквозной цикл `SendPacket → Ack → PacketOut` работает.
- Несовпадающий профиль: `capabilities` без игровых флагов, клиент работает, в логе `profile_mismatch`.
- Один и тот же бинарник адаптера переключает режим без пересборки.

### Пакет 4. `ghostline-probe` и тестовый хост (P0)

Цель: воспроизводимая проверка без зависимости от живой игры.

Изменения:

1. **`crates/ghostline-testhost`** (x86 exe, только для тестов): окно Win32 с message loop, загружает адаптер по пути, вызывает `GhostlineInit`, держит окно и завершается по таймауту/команде. Это позволит прогонять транспорт в CI-подобном режиме и отлаживать subclassing без `l2.exe`.
2. **`crates/ghostline-probe`**:
   - подключение по PID, `WaitNamedPipeW`, `CreateFileW`, `SetNamedPipeHandleState(PIPE_READMODE_MESSAGE)`, `GetNamedPipeServerProcessId`;
   - поток-читатель, демультиплексирование: ответы по `seq`, события по `kind` и `event_seq`, проверка монотонности и дыр;
   - команды: `hello`, `ping`, `watch`, `send-raw`, `say`, `target`, `move`, `reconnect-test`, `load-test`;
   - ожидание: `SendPacketAck` по `seq`, затем `PacketOut` с теми же байтами, затем (для реального бэкенда) `PacketIn` по предикату;
   - метрики: `attach_to_ready_ms`, `hello_ms`, control RTT p50/p95/p99, event delivery p50/p95/p99, `gaps`, `dropped`, `out_of_order`;
   - отчёт NDJSON + человекочитаемая сводка; сырые пакеты — hex, с маскированием логин-трафика.
3. **`ghostline-ctl`**: `attach --backend`, `--wait-ready-ms`, `find --process`, `detach`, `status` через `WaitNamedPipeW` + проверку PID сервера. Коды `ERR-GL-006`/`007` добавить в реестр [`docs/protocol-v1.md`](../protocol-v1.md) (сейчас требования на них ссылаются, а спецификация их не содержит).
4. **`scripts/build-windows.sh`**: собрать `ghostline-probe.exe` и `ghostline-testhost-x86.exe`, добавить `BUILD-INFO.txt` и `SHA256SUMS`.

Критерии готовности:

- `probe hello` на тестовом хосте: capabilities соответствуют режиму.
- `probe watch` показывает `WindowEvent` при сворачивании/восстановлении и `SessionState(InGame)` в `loopback`.
- `probe reconnect-test`: `generation+1`, `event_seq` с `1`, ни одного старого события.
- Отчёт содержит все метрики и воспроизводимый сценарий.

### Пакет 5. Первый реальный бэкенд (Вариант A) — только после зелёного транспорта

Цель: заменить `loopback` на реальную отправку и приём в `Engine.dll`, не меняя ни одного байта транспорта.

Изменения:

1. [`docs/stage1/ls-x10-hooks.md`](ls-x10-hooks.md): SHA-256 `l2.exe` (уже известен: `790D9068...10EE`), SHA-256 `Engine.dll`, разрядность, версия ОС, найденные точки `sendPacket`/приёма расшифрованных пакетов, способ проверки (x64dbg/IDA/Cheat Engine), результат проверки отсутствия античита. Как именно снимать эти данные — [`05-x32dbg-step-by-step.md`](05-x32dbg-step-by-step.md).
2. `backend/engine_packet.rs`: inline-хук (MinHook-подобный трамплин или собственная реализация) на границе расшифрованных пакетов; из хука — только копирование байтов в `EventBus` и `PostMessage`; никаких вызовов Pipe. Порядок инжекта, поиска точек, установки хуков и отправки команд детализирован в [`03-injection-and-control-flow.md`](03-injection-and-control-flow.md).
3. Отправка — через штатный `sendPacket` движка, строго в игровом потоке из `execute`.
4. Проверка: `watch` на живом клиенте, затем `say`, `target`, `move` по сценарию [`01-transport-plan.md`](01-transport-plan.md).

Критерии готовности: три контрольные команды дают `Ack → PacketOut` и подтверждающий `PacketIn`; клиент жив; повторный прогон после релога работает; `generation`/`event_seq` сохраняют семантику.

Варианты B и C выполнять после A и только если A не даёт нужной полноты. Матрица результатов — `docs/stage1/command-verification-results.md`.

---

## 5. Изменения по файлам

| Файл | Действие | Содержание |
|---|---|---|
| `crates/ghostline-adapter/src/lib.rs` | изменить | `extern "system"`, коды init, `GhostlineSetBackend`, `GhostlineSetProfile`, `GhostlineShutdown`, состояние вместо `Once` |
| `crates/ghostline-adapter/src/win/mod.rs` | добавить | Win32-биндинги: overlapped I/O, события, `SetWindowLongPtrW`, `PostMessageW`, `RegisterWindowMessageW`, security descriptor |
| `crates/ghostline-adapter/src/win/pipe.rs` | добавить | reader/writer threads, очереди, `ConnectNamedPipe`, `DisconnectNamedPipe`, обработка ошибок |
| `crates/ghostline-adapter/src/win/window.rs` | добавить | проверка `hwnd`/`tid`, subclass, drain, `WindowEvent` poller |
| `crates/ghostline-adapter/src/bridge.rs` | добавить | `CommandQueue`, `EventBus`, `SessionState`, `event_seq`, счётчики потерь |
| `crates/ghostline-adapter/src/backend/mod.rs` | добавить | `GameBackend`, `BackendMode`, фабрика, `ClientProfile`, guard |
| `crates/ghostline-adapter/src/backend/none.rs` | добавить | обратная совместимость |
| `crates/ghostline-adapter/src/backend/loopback.rs` | добавить | транспортная проверка |
| `crates/ghostline-adapter/src/backend/engine_packet.rs` | позже | Вариант A |
| `crates/ghostline-probe/**` | добавить | клиент протокола, сценарии, метрики, отчёт |
| `crates/ghostline-testhost/**` | добавить | x86 окно + message loop для прогонов |
| `crates/ghostline-ctl/src/main.rs` | изменить | `--backend`, `--wait-ready-ms`, `find`, `detach`, `WaitNamedPipeW`, проверка PID сервера |
| `native/loader_x86.c` | изменить | мьютекс, проверка `hwnd`/`tid`, ready event, `GhostlineSetBackend/Profile`, коды выхода |
| `scripts/build-windows.sh` | изменить | probe, testhost, `BUILD-INFO.txt`, `SHA256SUMS` |
| `Cargo.toml` | изменить | новые члены workspace |
| [`docs/protocol-v1.md`](../protocol-v1.md) | изменить | `ERR-GL-006/007`, уточнение семантики `SendPacketAck`, `event_seq` для пакетных событий |
| `INVARIANTS.md` | изменить | [`INV-GL-03`](../../../crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-03) распространить на `PacketIn`/`PacketOut`/`SessionState`; добавить инвариант «единственный writer» и «команды исполняются только в игровом потоке» |

---

## 6. Матрица проверок

| Сценарий | Условия | Ожидаемый результат |
|---|---|---|
| T-01 `attach none` | x86 testhost, `--backend none` | `attach=0`, ready ≤ 500 мс, capabilities без игровых флагов |
| T-02 `none regression` | `SendPacket` в `none` | `Error(10)`, канал жив |
| T-03 `loopback echo` | `--backend loopback`, 1000 команд | 1000 Ack(0) + 1000 PacketOut, порядок, 0 потерь |
| T-04 `control RTT` | 10 000 `Ping` | p50 ≤ 15 мс, p99 ≤ 20 мс |
| T-05 `event flood` | 10 000 событий, медленное чтение | `dropped>0` или 0 при успевании; порядок не нарушен; клиент жив |
| T-06 `backpressure` | клиент перестал читать, 50 000 событий | очередь ограничена, `SendPacket` получает `12`, нет роста памяти |
| T-07 `reconnect` | разрыв Pipe, новый `Hello` | `generation+1`, `event_seq` с 1, старые события не приходят |
| T-08 `double attach` | два `ctl attach` одновременно | один инжект, второй — предсказуемый код, один Pipe |
| T-09 `wrong target` | x64 процесс / без окна / нет прав | `ERR-GL-021` / `023` / `020`, цель не изменена |
| T-10 `profile mismatch` | подменённый хеш | `none`, capabilities без игровых флагов, клиент жив |
| T-11 `stop` | `detach` во время drain | команды не исполняются после stop, потоки завершены, Pipe закрыт |
| T-12 `live watch` | `l2.exe` LS [x10], `engine_packet` | реальные `PacketIn`, `event_seq` без дыр, 30 минут без крашей |
| T-13 `live command` | `say`/`target`/`move` | Ack → PacketOut → подтверждающий PacketIn, клиент жив |

---

## 7. Критерии приёмки этапа

Транспорт считается проверенным, когда одновременно выполнено:

1. **Инжект:** 20/20 успешных `attach` на тестовом хосте и 10/10 на `l2.exe`, ложных успехов нет, `ready` ≤ 500 мс.
2. **Идентификация:** `status` подтверждает, что Pipe принадлежит целевому PID, а не постороннему процессу.
3. **Целостность кадра:** 0 нарушений порядка, 0 «тихих» потерь; каждая потеря видна как дыра `event_seq` и счётчик.
4. **Латентность:** control RTT p99 ≤ 20 мс; доставка событий p99 ≤ 25 мс на стенде.
5. **Потокобезопасность:** все команды исполняются в потоке окна (`tid` совпадает), ни одна не исполняется в Pipe-потоке.
6. **Живучесть:** 30 минут при 20–50 пакетах/с и 1 команде/с: нет крашей, нет роста потоков/дескрипторов после прогрева, прирост памяти < 2 МиБ.
7. **Жизненный цикл:** `detach` останавливает потоки и бэкенд; повторный `attach` даёт новый `generation`; `l2.exe` корректно закрывается.
8. **Обратная совместимость:** `--backend none` проходит все сценарии этапа 0 без изменений.

---

## 8. Риски и меры

| Риск | Проявление | Мера |
|---|---|---|
| Неверное соглашение о вызове (`extern "C"` vs stdcall) | Повреждение стека при возврате из `GhostlineInit`, нестабильный инжект | Пакет 0, п. 1 |
| Subclassing не сработал (нестандартный message loop) | Команды копятся, игра не отвечает | Проверка результата `SetWindowLongPtrW`; код `3`; fallback — тик движка в Варианте A |
| `GHOSTLINE_BACKEND` не виден в уже запущенном клиенте | Режим всегда `none` | `GhostlineSetBackend` через API (Пакет 0, п. 7) |
| `PIPE_NOWAIT` + polling | Латентность, CPU, потерянные записи | Overlapped I/O (Пакет 1) |
| Посторонний процесс создал Pipe раньше | Перехват канала | `FILE_FLAG_FIRST_PIPE_INSTANCE`, ACL, проверка PID сервера |
| Антивирус/EDR реагирует на `CreateRemoteThread` | Блокировка загрузки | Исключение для стенда, прозрачный неподписанный код, документация; на `l2cat.net` боты разрешены, но AV — отдельный риск |
| Обновление клиента | Смена адресов/хешей | Safety guard, принудительный `none`, паспорт сборки |
| Утечка секретов в логи пакетов | Компрометация аккаунта | Сырые байты пишутся по умолчанию для внутренней разработки; `--no-raw` отключает; логин-трафик и ключи не публикуются вне внутренних артефактов ([`REQUIREMENT-DIAG-02`](../../requirements.md#requirement-diag-02)) |
| `FreeLibrary` во время работы потоков | Мгновенный краш | Не выгружать модуль; `shutdown` без `FreeLibrary` |

---

## 9. Рекомендуемый порядок и зависимости

```text
Пакет 0 (инжект) ──► Пакет 1 (Pipe) ──► Пакет 2 (игровой поток) ──► Пакет 3 (loopback)
                                                        │
                              Пакет 4 (probe + testhost) ┘
                                                        │
                                                        ▼
                              Пакет 5 (Вариант A) ──► B/C ──► матрица
```

Пакет 4 можно начинать параллельно с Пакетом 1: probe нужен для измерения уже готового Pipe, а testhost — для воспроизводимости.

**Минимальный путь к первому зелёному прогону:**

1. Исправить `extern "system"` и коды возврата `GhostlineInit`.
2. Добавить ready-событие и его ожидание в лоадере.
3. Заменить `metadata` на `WaitNamedPipeW` в `ctl status`.
4. Поднять `crates/ghostline-probe` с `hello`/`watch`.
5. Поднять `crates/ghostline-testhost` с окном и message loop.
6. Прогнать `attach --backend none` + `probe hello` + `probe watch`.
7. Реализовать `loopback` и `SendPacket`-маршрутизацию через очередь.
8. Установить subclass и drain в игровом потоке.
9. Прогнать T-03…T-11 на testhost.
10. Повторить T-01…T-11 на `l2.exe` без хуков, затем переходить к Пакету 5.

---

## 10. Чек-лист «инжект корректен»

- [ ] `GhostlineInit`/`GhostlineVersion` объявлены `extern "system"`.
- [ ] `GhostlineInit` возвращает различимые коды, `0` — только при живом Pipe и установленном subclass.
- [ ] Лоадер ждёт ready-событие и не рапортует успех раньше.
- [ ] `hwnd` проверен на принадлежность PID, `tid` записан в stdout и лог.
- [ ] Повторный инжект не создаёт второй Pipe и не перезапускает хуки.
- [ ] Мьютекс защищает от параллельного инжекта.
- [ ] Pipe создан с ACL, `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`.
- [ ] Клиент проверяет `GetNamedPipeServerProcessId` перед работой.
- [ ] Overlapped I/O: reader и writer разделены, stop-событие обрабатывается.
- [ ] `WriteFile` проверяет `bytes_written` и `ERROR_NO_DATA`, есть retry.
- [ ] `event_seq` монотонен, сбрасывается на новом `generation`, потери видны как дыры.
- [ ] Все команды исполняются в потоке окна; drain ограничен N за сообщение.
- [ ] `SendPacketAck` означает «принято в очередь», `PacketOut` — «исполнено».
- [ ] `none` сохраняет поведение этапа 0.
- [ ] `detach` останавливает потоки без `FreeLibrary` и без зависаний.
- [ ] `cargo test --workspace` и сборка `scripts/build-windows.sh` проходят.
- [ ] Отчёт прогона содержит версии, хеши, PID, `generation`, `event_seq`, метрики и коды ошибок.
