# 03. Как внедрять DLL и получить управление игровым клиентом

Практическое руководство: от `LoadLibraryW` в `l2.exe` до момента, когда внешний процесс отправляет пакет, клиент выполняет действие, а сервер подтверждает результат.

Документ дополняет [`02-transport-verification-plan.md`](02-transport-verification-plan.md): там описан транспорт и его приёмка, здесь — **как именно DLL подключается к игровому движку и начинает получать и отправлять команды**.

---

## 0. Главный тезис: инжект — это только 20 % работы

`CreateRemoteThread` + `LoadLibraryW` лишь загружает код в адресное пространство `l2.exe`. Сам по себе он **не даёт ни приёма, ни отправки команд**. Управление появляется только когда одновременно выполнены пять условий:

| Слой | Что даёт | Текущее состояние |
|---|---|---|
| 1. Загрузка DLL | код адаптера находится в процессе клиента | ✔ реализовано (`native/loader_x86.c`) |
| 2. Инициализация | канал, состояние, готовность, режим бэкенда | ! частично (`GhostlineInit`), нет ready и корректного ABI |
| 3. Игровой поток | право безопасно трогать движок и UI | ✘ отсутствует |
| 4. Приём пакетов | поток `PacketIn` из расшифрованного трафика | ✘ отсутствует |
| 5. Отправка пакетов | `SendPacket` → штатный отправитель движка → сервер | ✘ отсутствует |

Без слоя 3 вызов функций движка из фонового Pipe-потока даёт гонки и краши. Без слоёв 4–5 адаптер остаётся диагностическим мостом окна, как на этапе 0.

---

## 1. Полная схема управления

```mermaid
sequenceDiagram
    participant C as ghostline-ctl
    participant P as ghostline-probe
    participant L as loader_x86
    participant D as DLL (adapter)
    participant G as Game thread (WndProc)
    participant E as Engine.dll
    participant S as Game server

    C->>L: attach --pid --backend --profile
    L->>D: LoadLibraryW
    L->>D: GhostlineInit(hwnd) [remote thread]
    D->>D: validate hwnd, create pipe, subclass, ready
    D-->>L: ready event
    L-->>C: attach=0
    P->>D: Hello
    D-->>P: HelloAck(capabilities)
    D->>G: PostMessage(INSTALL)
    G->>E: install hooks (send/recv)
    G-->>D: SessionState(InGame)
    P->>D: SendPacket(raw)
    D-->>P: SendPacketAck(0)  // принято в очередь
    D->>G: PostMessage(DRAIN)
    G->>E: send(raw)
    E->>S: зашифрованный пакет
    G-->>D: PacketOut(raw)
    D-->>P: PacketOut
    S-->>E: ответ
    E->>G: hook recv (расшифровано)
    G-->>D: PacketIn(raw)
    D-->>P: PacketIn
    P->>P: сверка: Ack + PacketOut + PacketIn
```

Ключевая последовательность, которую нельзя нарушать:

```text
инжект → инициализация → subclass → установка хуков в игровом потоке
       → SessionState(InGame) → наблюдение PacketIn → первая команда
```

Если отправить команду до `SessionState(InGame)`, адаптер обязан вернуть `ERR-GL-011` (`SessionNotReady`), а не пытаться вызвать движок.

---

## 2. Шаг 1. Загрузка DLL

### 2.1. Что делает текущий лоадер

`native/loader_x86.c`:

1. `OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ)`.
2. `IsWow64Process` — отказ, если цель не x86 (`ERR-GL-021`).
3. Проверка уже загруженного модуля и конфликта имени.
4. `VirtualAllocEx` + `WriteProcessMemory` — полный Unicode-путь к DLL.
5. `CreateRemoteThread(LoadLibraryW, path)` и ожидание до 15 с.
6. Поиск главного окна процесса (`EnumWindows`, самое большое видимое окно с заголовком).
7. Вычисление RVA `GhostlineInit` через локальную `LoadLibraryExW(..., DONT_RESOLVE_DLL_REFERENCES)`.
8. `CreateRemoteThread(remote_base + rva, hwnd)`.

### 2.2. Что обязательно исправить до первого управляемого прогона

1. **Соглашение о вызове.** `GhostlineInit` вызывается как `LPTHREAD_START_ROUTINE`, то есть `__stdcall` на x86. Сейчас экспорт объявлен `extern "C"` (`crates/ghostline-adapter/src/lib.rs:319`). Исправить на `unsafe extern "system"`.
2. **Проверка окна.** До инжекта: `GetWindowThreadProcessId(hwnd, &tid)`, `tid != 0`, `GetWindowThreadProcessId` вернул именно целевой PID, `IsWindow(hwnd)`. Иначе `ERR-GL-023`.
3. **Готовность.** После `GhostlineInit` ждать именованное событие `Local\ghostline-ready-<pid>`. `CreateRemoteThread` завершается раньше, чем Pipe-поток создаст канал.
4. **Мьютекс.** `Local\ghostline-attach-<pid>` против двух одновременных `attach`.
5. **Результат инициализации.** `GhostlineInit` должен возвращать не `0` всегда, а различимые коды (см. §3).
6. **Проверка модуля.** После загрузки убедиться, что в списке модулей цели ровно один экземпляр `ghostline_adapter_x86.dll`.

### 2.3. Порядок вызовов, который считается корректным

```text
OpenProcess
  → arch check (x86)
  → attach mutex
  → module/conflict check
  → WriteProcessMemory(path)
  → CreateRemoteThread(LoadLibraryW)
  → verify module in target
  → CreateRemoteThread(GhostlineInit, hwnd)
  → WaitForSingleObject(ready_event, timeout)
  → attach=0
```

### 2.4. Почему `LoadLibraryW`, а не ручной маппинг

Для этапа 1 ручной PE-маппинг не нужен: он усложняет TLS, импорты и exception-таблицы, а выигрыша на стенде `l2cat.net` не даёт. `LoadLibraryW` использует штатный загрузчик Windows и уже подтверждён на этом клиенте. Ручной маппинг имеет смысл только при активном античите, который блокирует загрузку модулей, но это отдельный риск ([`docs/research/33-lineage2-antibot-protections.md`](../research/33-lineage2-antibot-protections.md)).

---

## 3. Шаг 2. Инициализация внутри процесса

### 3.1. Чего нельзя делать в `DllMain`

В `DllMain(DLL_PROCESS_ATTACH)` запрещено: создавать потоки, ждать, вызывать `LoadLibrary`, брать блокировки загрузчика, обращаться к Pipe. Всё это делается в `GhostlineInit`, которая вызывается отдельным потоком **после** возврата из `DllMain`.

### 3.2. Обязанности `GhostlineInit`

```rust
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GhostlineInit(hwnd: *mut c_void) -> u32 {
    // 1. Идемпотентность: Running → 0, Stopped → перезапуск, NotStarted → старт.
    // 2. Проверка hwnd: GetWindowThreadProcessId(hwnd) == GetCurrentProcessId().
    // 3. Сохранить hwnd, tid, pid.
    // 4. Создать ready event Local\ghostline-ready-<pid>.
    // 5. Запустить pipe reader + writer threads.
    // 6. Установить subclass окна и проверить результат.
    // 7. Запомнить backend mode/profile, полученные от лоадера.
    // 8. Опубликовать SessionState(Disconnected) и выставить ready.
    // 9. Вернуть код результата.
}
```

Коды результата:

| Код | Значение |
|---:|---|
| `0` | готово: Pipe слушает, subclass установлен |
| `1` | `hwnd` не принадлежит процессу |
| `2` | не удалось создать Pipe |
| `3` | не удалось установить subclass |
| `4` | профиль не поддержан, включён `none` (не ошибка) |

### 3.3. Передача режима бэкенда

Переменная окружения `GHOSTLINE_BACKEND` внутри уже запущенного `l2.exe` бесполезна: процесс стартовал со своим окружением, а `ghostline-ctl` меняет окружение только своему дочернему процессу-лоадеру. Поэтому:

1. `ghostline-ctl attach --backend engine_packet --profile ls-x10`.
2. Лоадер вычисляет `profile_id` по SHA-256 `l2.exe`/`Engine.dll`.
3. Лоадер вызывает в цели `GhostlineSetBackend(mode: u32)` и `GhostlineSetProfile(profile_id: u32)` до `GhostlineInit`.
4. `GHOSTLINE_BACKEND` остаётся только отладочным fallback для запуска клиента из шелла.

### 3.4. Что значит «готовность»

Ready-событие выставляется, когда:

- Pipe создан и ожидает подключения;
- subclass установлен;
- состояние инициализации — `Running`.

Оно **не** означает, что хуки движка уже стоят: установка хуков выполняется в игровом потоке и может занять ещё несколько миллисекунд. Отдельный `SessionState(InWorld)`/`InGame` сообщит probe, что можно отправлять команды.

---

## 4. Шаг 3. Получить игровой поток

### 4.1. Зачем это нужно

Внутри `l2.exe` почти всё не потокобезопасно:

- сетевой обработчик и очередь отправки;
- UI (выделение цели, рамка, анимации);
- внутренние структуры персонажа;
- аллокатор движка.

Вызов `sendPacket` из фонового потока DLL может сработать, а может дать порчу кучи или краш через несколько минут. Индустриальный шаблон (Rafflesia, xarkes, OBS `win-capture`) — фоновая нить только копирует данные, а действия выполняются в потоке приложения.

### 4.2. Subclassing `WndProc`

```rust
type WndProc = unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize;

static ONCE: Once = Once::new();
static mut OLD_WNDPROC: Option<WndProc> = None;

unsafe extern "system" fn ghostline_wndproc(
    hwnd: *mut c_void,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    if msg == drain_message() {
        drain_commands_bounded(16); // не больше N команд за сообщение
        if has_pending_commands() {
            PostMessageW(hwnd, drain_message(), 0, 0);
        }
        return 0;
    }
    if msg == install_message() {
        install_backend_in_game_thread();
        return 0;
    }
    match OLD_WNDPROC {
        Some(old) => CallWindowProcW(old, hwnd, msg, wparam, lparam),
        None => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}
```

Установка:

```text
drain_msg   = RegisterWindowMessageW("GhostlineDrain")
install_msg = RegisterWindowMessageW("GhostlineInstall")
old = SetWindowLongPtrW(hwnd, GWLP_WNDPROC, ghostline_wndproc as usize)
если old == 0 и GetLastError() != 0 → вернуть 3
PostMessageW(hwnd, install_msg, 0, 0)
```

Почему это работает: `SetWindowLongPtrW(GWLP_WNDPROC)` меняет процедуру окна в том же процессе, а вызывается она всегда в потоке-владельце окна. Поэтому `ghostline_wndproc` — единственное место, где разрешено трогать движок.

### 4.3. Обязательные проверки

1. `GetWindowThreadProcessId(hwnd)` совпадает с PID процесса.
2. `SetWindowLongPtrW` вернул ненулевой старый указатель.
3. `PostMessageW(install_msg)` доставлен (проверить флагом в состоянии).
4. `tid`, в котором выполнился `install_msg`, совпадает с `tid` окна — записать в лог.
5. Если окно пересоздано (смена разрешения/режима экрана), subclass теряется. Раз в 1–2 секунды watchdog проверяет `GetWindowLongPtrW(hwnd, GWLP_WNDPROC) == ghostline_wndproc`; при расхождении переустанавливает subclass и заново публикует `SessionState`. Подмена ставится не на окно из `attach` (на раннем старте это может быть заставка `StrxPSplash`), а на главное окно процесса: `EnumWindows` → самое крупное видимое окно, кроме заставки. Если главного окна ещё нет, попытка повторяется каждые 2 с.
6. Если клиент не прокачивает оконные сообщения (нестандартный цикл), `install_msg` не придёт. Тогда нужен fallback: хук тика движка. Для транспортного этапа это не требуется, но при реализации Варианта A проверить обязательно.

### 4.4. Правила drain

- Не более 16 команд за одно сообщение, чтобы флуд не заморозил игру.
- Каждая команда имеет `deadline_tick`; просроченные отбрасываются с `Timeout`.
- Никаких блокирующих вызовов (Pipe, мьютексы с ожиданием, файлы) в `WndProc`.
- Результат отправки публикуется в `EventBus`, а не пишется в Pipe напрямую.

---

## 5. Шаг 4. Найти точки входа в движке

Это единственная часть, которая требует реверс-инжиниринга и привязана к конкретной сборке клиента. Всё, что ниже, фиксируется в [`docs/stage1/ls-x10-hooks.md`](ls-x10-hooks.md).

### 5.1. Что нужно найти

| Артефакт | Зачем |
|---|---|
| Функция отправки полностью сформированного пакета (plaintext) | `SendPacket` → сервер |
| Функция приёма одного расшифрованного пакета (или буфера) | `PacketIn` |
| (опционально) функция тика/кадра движка | fallback для игрового потока |
| Точка входа/выхода шифрования | понимание границы, где байты уже plaintext |

### 5.2. Как искать

> Пошаговая инструкция с нажатиями, описанием панелей x32dbg и формой отчёта — `05-x32dbg-step-by-step.md`. Ниже — методика.

1. **От системного вызова вверх.** Поставить breakpoint на `ws2_32!send` (x86: `bp ws2_32.send`) в x32dbg. Выполнить в игре действие (шаг, чат). Просмотреть стек вызовов до `Engine.dll` — это кандидат на функцию отправки. Повторить 3–5 раз с разными действиями: стабильный кадр стека = искомая функция.
2. **От приёма.** Breakpoint на `ws2_32!recv`, затем шаг до момента, когда буфер уже расшифрован. Часто рядом находится `decrypt` и диспетчер пакетов.
3. **По сигнатурам и константам.** Найти таблицы XOR-шифра Interlude, Blowfish-константы, строки форматов (`"cSd"`, `"cdd"`), строки ошибок протокола. От них — xref к функции отправки.
4. **По косвенным вызовам.** Найти vtable сетевого обработчика (`UNetworkHandler`) и слоты `sendPacket`/`processPacket`. Адрес слота стабильнее адреса функции при мелких патчах, но зависит от сборки.
5. **Проверка кандидата.** Не верить адресу до эхо-теста (§7.3).

### 5.3. Что записать в паспорт

```text
client:        E:\L2CAT\system\l2.exe
sha256:        790D9068...10EE
engine:        Engine.dll
sha256:        <заполнить>
os:            <Windows build>
module base:   0x<...> (при конкретном запуске; RVA стабилен, база — нет)
send function: RVA 0x..., сигнатура <байты>, пролог N байт
recv function: RVA 0x..., сигнатура <байты>, пролог N байт
calling conv:  __thiscall / __cdecl / __stdcall
args:          (ctx, buffer, len) | (ctx, format, ...)
thread:        только игровой поток
evidence:      скриншот стека x64dbg + дамп пакета до/после
```

### 5.4. Жёсткое правило

Ни один оффсет не активируется, пока SHA-256 `l2.exe` и `Engine.dll` не совпали с профилем. Иначе адаптер принудительно включает `none` и не ставит хуки. Иначе первый же патч клиента превратится в краш.

### 5.5. Где ставить хуки

```text
Сервер → клиент:
  recv (зашифровано) → decrypt → [HOOK: plaintext buffer / packet] → обработчик → UI
Клиент → сервер:
  UI/команда → [HOOK: plaintext packet] → encrypt → send (зашифровано)
```

Хук ставится **на границе plaintext**. Хук на `ws2_32!send/recv` видит зашифрованные байты и требует дублирования криптографии — это Вариант C, диагностический fallback, а не основной путь.

---

## 6. Шаг 5. Приём пакетов

### 6.1. Формат пакета Interlude

```text
обычный:    [u16 total_len][u8 opcode][payload...]
расширенный:[u16 total_len][0xFE][u16 sub_opcode][payload...]
```

- `total_len` — длина всего пакета, **включая собственные 2 байта** (проверить на целевой сборке; в L2J-протоколе это так).
- Порядок байт — little-endian.
- Строки — UTF-16LE с завершающим `0x0000`, если протокол пакета это предполагает.
- Один вызов `decrypt` может вернуть **несколько** пакетов подряд. Нельзя считать «один вызов = один пакет».

### 6.2. Разбор буфера

```rust
fn split_packets(buf: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 2 <= buf.len() {
        let len = u16::from_le_bytes([buf[off], buf[off + 1]]) as usize;
        if len < 3 || off + len > buf.len() {
            break; // неполный хвост: сохранить до следующего вызова
        }
        out.push(&buf[off..off + len]);
        off += len;
    }
    out
}
```

Неполный хвост нужно хранить в буфере до следующего вызова. Если движок отдаёт уже целые пакеты, разбор не нужен, но проверить это надо явно.

### 6.3. Детур приёма

```rust
static mut ORIG_RECV: Option<unsafe extern "thiscall" fn(*mut c_void, *const u8, usize)> = None;

unsafe extern "thiscall" fn hook_recv(ctx: *mut c_void, data: *const u8, len: usize) {
    // 1. Скопировать байты в ограниченный буфер. Никакого Pipe, никаких блокировок.
    // 2. Разобрать на пакеты по u16 length.
    // 3. Для каждого: EventBus.publish(PacketIn { tick_ms, stream, PKT_DECRYPTED, raw }).
    // 4. Вызвать оригинал.
    if let Some(orig) = ORIG_RECV {
        orig(ctx, data, len);
    }
}
```

Сигнатура выше — иллюстративная. Точная зависит от найденной функции; её нужно подтвердить в паспорте.

### 6.4. Правила горячего пути

- Хук не блокируется и не пишет в Pipe.
- Копирование ограничено `MAX_FRAME_LEN`; иначе пакет отбрасывается со счётчиком.
- `event_seq` инкрементируется в момент публикации; переполнение очереди = дыра в последовательности, а не молчаливая потеря.
- Сырые байты пакетов (включая логин) пишутся по умолчанию для внутренней разработки; `--no-raw` отключает запись ([`REQUIREMENT-DIAG-02`](../../requirements.md#requirement-diag-02)).
- Хук не вызывает `sendPacket` (реентерабельность и рекурсия).

### 6.5. `stream`

`StreamKind::Login` для логин-сервера (Blowfish), `StreamKind::Game` для игрового (XOR). Если хук видит только игровой трафик, ставить `Game`. Если сомневаетесь — `Unknown` и полагаться на опкод; но для внешнего приложения лучше явный `Game`.

---

## 7. Шаг 6. Отправка команд

### 7.1. Три стратегии

| Стратегия | Суть | Пригодность |
|---|---|---|
| **S1. Низкоуровневая отправка готового буфера** | `send_raw(ctx, ptr, len)`: движок сам шифрует и пишет в сокет | **Основная** |
| **S2. Штатный `sendPacket` с format-string** | `sendPacket(ctx, "cSd", opcode, text, type)` | Только для известных действий |
| **S3. Прямой `ws2_32!send`** | своя криптография | Диагностика / Вариант C, риск рассинхронизации |

Для произвольных сырых пакетов нужна S1. S2 удобна для `Say2`/`SocialAction`, но требует отдельного формата под каждый опкод и не масштабируется на всё, что умеет внешнее приложение.

Если в сборке есть только вариативная `sendPacket(ctx, format, ...)`, всё равно ищите нижележащую функцию, принимающую готовый буфер: обычно именно она ставит длину, шифрует и кладёт в очередь.

### 7.2. Как отличить уровни

Проверять по тому, что функция делает с байтами:

- принимает `len` и не разбирает поля → уровень буфера (S1);
- принимает формат-строку и переменные → уровень форматирования (S2);
- принимает уже зашифрованные байты → слишком низко (S3).

Практический признак: поставить breakpoint на кандидата, выполнить шаг в игре и посмотреть, лежит ли в буфере plaintext с корректным `u16 length` и опкодом.

### 7.3. Обязательный эхо-тест перед первой командой

Не отправляйте синтезированный пакет, пока не подтвердили функцию отправки:

1. Захватите реальный исходящий пакет, который клиент отправил сам (например, `Say2` с уникальным текстом).
2. Через кандидата S1 повторно отправьте **те же байты**.
3. Если в чате появилось второе сообщение — функция верна, граница plaintext верна, шифрование делает движок.
4. Если клиент разорвал соединение — вы вызвали уровень ниже шифрования или передали неполный буфер. Не повторять, пока не найдена правильная точка.
5. Если ничего не произошло — вызов ушёл не в очередь отправки (нужен flush/тик) или не тот контекст.

Этот тест важнее любых предположений о сигнатурах: он проверяет всю цепочку целиком на живом сервере.

Инструмент эхо-теста — обычный запуск `ghostline-launcher.exe` с кадром в
`send_hex` секции `[launcher]` файла `ghostline.ini` (для разработки есть
`ghostline-probe watch --send-hex <hex>`): байты берутся из `hex=` уже
захваченного реального `PacketOut`. Кадр уходит один раз после того, как сессия
достигла `InGame`; до этого адаптер отвечает `ERR-GL-011`, поэтому probe
повторяет попытку раз в секунду, а `SendPacketAck` останавливает повторы. В
сводке печатается `send: frame_len=... ack_status=...`.
Успех — `ack_status=0`, синтетический `PacketOut` с `PKT_SYNTHETIC` и ответ
сервера. Подробности — в `packaging/INSTRUCTIONS.md`.

### 7.4. Контекст и поток

- Вызывать S1/S2 **только из игрового потока** (из `WndProc` drain).
- Если движок складывает пакеты в очередь и отправляет на тике, после вызова может понадобиться дать тику выполниться; не крутить свой цикл.
- Не вызывать отправку из хука приёма.
- Если `send_raw` требует сетевой контекст (`this`), сохранить его из хука отправки/приёма при первом вызове, а не угадывать.

### 7.5. `PacketOut` как доказательство

После успешного вызова бэкенд публикует:

```text
PacketOut {
  tick_ms,
  stream: Game,
  pkt_flags: PKT_DECRYPTED | PKT_SYNTHETIC,
  raw: <те же байты, что переданы в send_raw>
}
```

`SendPacketAck` подтверждает только постановку в очередь. `PacketOut` подтверждает, что движок принял пакет. `PacketIn` подтверждает, что сервер ответил. Эти три отметки нельзя смешивать.

---

## 8. Шаг 7. Формат команд

### 8.1. Что лежит в `raw`

Нормативное уточнение (формат кадра не меняется):

- `PacketIn.raw` и `PacketOut.raw` — **полный расшифрованный пакет L2**, включая `u16 length` и опкод.
- `SendPacket.raw` — тот же формат. Адаптер обязан проверить `length` и пересчитать его перед вызовом движка, если клиент прислал неверное значение.
- `pkt_flags` для игровых пакетов содержит `PKT_DECRYPTED`; `PKT_SYNTHETIC` ставится на пакет, созданный не клиентом.
- `PKT_DECRYPTED` означает «байты уже без шифрования», а не «пакет изменён».

Проверки адаптера перед постановкой в очередь:

1. `raw.len() >= 3` и `raw.len() <= MAX_FRAME_LEN`.
2. `u16::from_le_bytes(raw[0..2]) == raw.len()`.
3. `opcode = raw[2]`, опкод не `0x00`, `0xFE` обрабатывается как extended.
4. `stream == Game` для игровых команд (Login — только для диагностики).
5. Для `engine_packet` обязателен `PKT_DECRYPTED`; иначе `ERR-GL-005`.

### 8.2. Ориентировочные опкоды Interlude

Значения канонические для Interlude, но **обязательно подтвердить на LS [x10]** по реальному трафику:

| Направление | Опкод | Пакет | Назначение |
|---|---:|---|---|
| C→S | `0x01` | `MoveBackwardToLocation` | шаг/движение |
| C→S | `0x04` | `Action` | клик/выбор цели |
| C→S | `0x1B` | `RequestSocialAction` | эмоция (безопасное действие) |
| C→S | `0x38` | `Say2` | чат |
| S→C | `0x01` | `MoveToLocation` | подтверждение движения |
| S→C | `0x04` | `UserInfo` | данные персонажа |
| S→C | `0x4A` | `Say2` | сообщение в чате |

Подтверждающие серверные пакеты для цели (`MyTargetSelected`/`TargetSelected`) определяются из реального клика: их опкоды зависят от сборки, и угадывать их нельзя.

### 8.3. Безопасный путь: шаблон из реального пакета

Самый надёжный способ для `Target` и `Move` — не собирать пакет с нуля, а:

1. Захватить реальный пакет, который клиент отправил при клике по NPC / шаге.
2. Сохранить его как шаблон в `ghostline-probe` (hex).
3. Подменить только известные поля (ObjectId, координаты), пересчитать `length`.
4. Отправить через S1.
5. Сверить `PacketOut` и ответ сервера.

Так вы не зависите от точной раскладки полей и не рискуете отправить серверу мусор.

### 8.4. `Say2` с нуля

```text
[u16 length][0x38][UTF-16LE text][0x0000][u32 type]
length = 3 + 2*(chars + 1) + 4
type: 0 = ALL, 1 = SHOUT, 2 = TELL, 3 = PARTY, 4 = CLAN ...
```

Для первого теста лучше `RequestSocialAction` (эмоция), а не публичный чат: меньше внимания и меньше риска flood-фильтра. `Say2` использовать с коротким текстом в безлюдном месте либо в party/tell.

### 8.5. `Action` и `Move` — только шаблоном

Раскладка `Action` в Interlude: `objectId(u32)`, `originX/Y/Z(i32)`. В части сборок добавляется байт `actionId`. Раскладка `MoveBackwardToLocation`: `targetX/Y/Z`, `originX/Y/Z`, иногда `movementType`. Поэтому до подтверждения — только шаблон и подмена полей. Координаты брать из последнего `PacketIn` о позиции персонажа, а не из памяти.

### 8.6. Ограничение частоты

Даже на сервере с разрешёнными ботами действуют flood-фильтры и поведенческий анализ ([`docs/research/33-lineage2-antibot-protections.md`](../research/33-lineage2-antibot-protections.md)). На время проверки: не чаще одной команды в 200–500 мс, без автоповторов, без серии `Action` по одной цели.

---

## 9. Шаг 8. Полный цикл команды и что считать успехом

```text
1. probe формирует raw и отправляет SendPacket.
2. adapter: проверка кадра → CommandQueue.push → SendPacketAck(status=0).
3. probe фиксирует RTT до Ack.
4. PostMessage(DRAIN) → игровой поток.
5. backend.execute → send_raw → движок шифрует и отправляет.
6. adapter публикует PacketOut(raw) → probe видит эхо.
7. Сервер отвечает; хук приёма публикует PacketIn.
8. probe сверяет: тот же ObjectId/координаты/текст в ответе.
9. Визуальная проверка в окне клиента.
```

| Отметка | Что доказывает | Чего не доказывает |
|---|---|---|
| `SendPacketAck(0)` | кадр принят и поставлен в очередь | что движок его отправил |
| `PacketOut` | движок принял пакет в отправку | что сервер его принял |
| `PacketIn` с ожидаемым содержимым | сервер обработал и ответил | что UI отрисовал (проверять глазами) |

Таймауты: Ack — 2 с; PacketOut — 2 с; подтверждающий PacketIn — 5 с. При таймауте probe фиксирует, на какой отметке цепочка оборвалась.

---

## 10. Шаг 9. Порядок запуска и первый прогон

### 10.1. Когда инжектить

Критично: **до входа персонажем в мир**. Модель мира строится из пакетов, и начальные `UserInfo`/`NpcInfo`/`CharInfo` приходят в момент входа. Если внедриться уже в мире, эти пакеты потеряны.

Два допустимых сценария:

1. Запустить `l2.exe` → дойти до экрана выбора персонажа → `attach` → войти в мир.
2. Если уже в мире → `attach` → выйти в выбор персонажа и войти снова (релог).

После `attach` дождаться `SessionState(InGame)` и только затем отправлять команды.

### 10.2. Runbook

```powershell
# 1. Сборка комплекта
bash scripts/build-windows.sh

# 2. Проверить целевой процесс и хеши
ghostline-ctl status --process l2.exe
ghostline-ctl find --process l2.exe

# 3. Инжект с выбранным бэкендом
ghostline-ctl attach --pid <PID> --backend engine_packet --wait-ready-ms 5000

# 4. Рукопожатие
ghostline-probe hello --pid <PID>

# 5. Пассивное наблюдение: выполнить шаг в игре руками
ghostline-probe watch --pid <PID> --until-key

# 6. Безопасное действие: эмоция
ghostline-probe social --pid <PID> --id 2

# 7. Чат (короткий текст)
ghostline-probe say --pid <PID> --text "ghostline test"

# 8. Цель: ObjectId взять из последнего NpcInfo в watch
ghostline-probe target --pid <PID> --object-id 0x00012345

# 9. Короткий шаг от текущих координат
ghostline-probe move --pid <PID> --dx 0 --dy 50 --dz 0

# 10. Переподключение и отчёт
ghostline-probe reconnect-test --pid <PID>
```

### 10.3. Что должно наблюдаться

| Шаг | Признак успеха |
|---|---|
| `attach` | `status=ok`, `ready=1`, в логе адаптера `pipe_ready` |
| `hello` | `HelloAck`, `capabilities` содержит `CAP_PACKET_IN\|CAP_PACKET_OUT\|CAP_SEND_PACKET` |
| `watch` | реальные `PacketIn` идут, `event_seq` без дыр |
| `social` | анимация/эмоция в окне, `PacketOut` в probe |
| `say` | текст в чате, `PacketIn` `Say2` от сервера |
| `target` | рамка/имя цели в окне, подтверждающий `PacketIn` |
| `move` | персонаж сделал шаг, `MoveToLocation` в `PacketIn` |
| `reconnect-test` | `generation+1`, `event_seq` с 1, старые события не пришли |

---

## 11. Диагностика отказов

| Симптом | Вероятная причина | Что проверить |
|---|---|---|
| `attach` не находит Pipe | `GhostlineInit` не выполнился / упал | лог `logs\ghostline-adapter-<pid>.log` (`%TEMP%\...` — запасной), код возврата init |
| Pipe есть, `Hello` не отвечает | Pipe-поток завис / неверный режим чтения | `Generation`, `ConnectNamedPipe`, `PIPE_READMODE_MESSAGE` |
| `Hello` ок, `PacketIn` нет | хуки не установлены / не та функция / инжект после входа в мир | лог `hook_installed`, паспорт, релог |
| `PacketIn` есть, `SendPacket` → `10` | активен `none` или профиль не совпал | `--backend`, `profile_mismatch` в логе |
| `Ack=0`, `PacketOut` нет | subclass не работает / drain не вызывается / движок не принял | `tid` исполнения, `PostMessage`, результат `send_raw` |
| `PacketOut` есть, сервер молчит | неверный опкод/длина/поля, flood-фильтр, неверный слой отправки | эхо-тест, шаблон из реального пакета, пауза |
| Клиент упал | вызов движка вне игрового потока, битый трамплин, рекурсия | стек краша, `tid`, `MH_EnableHook`, лог |
| Разрыв соединения после команды | отправка ниже шифрования, неверный `length`, мусорный пакет | эхо-тест, граница plaintext |
| Кракозябры в чате | не UTF-16LE / нет `0x0000` | кодировка и длина Say2 |
| События идут рывками | очередь/`WriteFile` блокирует | writer thread, overlapped I/O, backpressure |

---

## 12. Код-скелеты

### 12.1. C-ABI и состояние

```rust
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GhostlineVersion() -> u32 { ... }

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GhostlineSetBackend(mode: u32) -> u32 { ... }

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GhostlineSetProfile(profile_id: u32) -> u32 { ... }

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GhostlineInit(hwnd: *mut c_void) -> u32 { ... }

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GhostlineShutdown() -> u32 { ... }
```

### 12.2. Очередь команд

```rust
struct Command {
    request_seq: u32,
    stream: StreamKind,
    pkt_flags: u8,
    raw: Vec<u8>,
    deadline_tick: u64,
}

struct CommandQueue {
    inner: Mutex<VecDeque<Command>>,
    capacity: usize,
}

impl CommandQueue {
    fn push(&self, cmd: Command) -> Result<(), ErrorCode> {
        let mut q = self.inner.lock().unwrap();
        if q.len() >= self.capacity {
            return Err(ErrorCode::SendQueueFull);
        }
        q.push_back(cmd);
        Ok(())
    }

    fn drain(&self, max: usize) -> Vec<Command> { ... }
}
```

### 12.3. Бэкенд

```rust
trait GameBackend: Send + Sync {
    fn capabilities(&self) -> u32;
    fn install(&self, ctx: &GameContext) -> Result<(), BackendError>;
    fn execute(&self, cmd: &Command) -> Result<(), ErrorCode>;
    fn shutdown(&self);
}
```

`execute` вызывается только из `ghostline_wndproc`. Внутри:

```rust
fn execute(&self, cmd: &Command) -> Result<(), ErrorCode> {
    if cmd.raw.len() < 3 { return Err(ErrorCode::InvalidPayload); }
    let declared = u16::from_le_bytes([cmd.raw[0], cmd.raw[1]]) as usize;
    if declared != cmd.raw.len() { return Err(ErrorCode::InvalidPayload); }

    unsafe {
        (self.send_raw)(self.net_ctx, cmd.raw.as_ptr(), cmd.raw.len());
    }
    self.events.publish_packet_out(cmd.raw.clone(), StreamKind::Game);
    Ok(())
}
```

### 12.4. Установка хука (через MinHook)

```rust
unsafe fn install_hooks(engine: &EngineProfile) -> Result<(), BackendError> {
    MH_Initialize();
    MH_CreateHook(engine.send_addr as *mut c_void, hook_send as *mut c_void, &mut ORIG_SEND);
    MH_CreateHook(engine.recv_addr as *mut c_void, hook_recv as *mut c_void, &mut ORIG_RECV);
    MH_EnableHook(MH_ALL_HOOKS); // MinHook сам замораживает потоки на время патча
    Ok(())
}
```

MinHook — сторонняя библиотека (BSD-2-Clause). При использовании указать её в документации ([`REQUIREMENT-DOC-01`](../../requirements.md#requirement-doc-01)). Альтернатива — собственная реализация трамплина, но она требует корректного дизассемблера длин инструкций x86 и несёт высокий риск.

> **Реализация этапа 1 (каркас, не подтверждено живым прогоном).** Вместо MinHook
> используется уже протестированный трамплин проекта
> (`crates/ghostline-adapter/src/hook/`): он не разбирает произвольные инструкции,
> а опирается на **зафиксированный 10-байтовый пролог MSVC**
> (`55 8B EC 6A FF 68`), подтверждённый на живых телах (`09` §4.5). Хук ставится
> только при совпадении пролога — иначе безопасный отказ. Патч выполняется при
> замороженных потоках процесса (`ThreadFreezer`), как это делает `MH_EnableHook`.
> MinHook остаётся запасным вариантом, если на другой сборке пролог окажется иным.
>
> Режим бэкенда передаётся не переменной окружения, а экспортом
> `GhostlineSetBackend(mode)` до `GhostlineInit` (§3.3); контракт кодов режима
> живёт в `ghostline-proto`. Профиль при этом проверяется **внутри процесса** по
> SHA-256 `l2.exe`/`Engine.dll` (`INV-GL-09`), поэтому отдельный `GhostlineSetProfile`
> пока не нужен. Отправка команд (`SendPacket`) ещё не подключена — ждёт
> эхо-теста (§7.3); хук приёма уже публикует `PacketIn`.
>
> **Диагностика (до стабилизации решения).** Пока поведение не подтверждено на
> живом клиенте, адаптер ведёт подробный лог
> `logs\ghostline-adapter-<pid>.log` рядом с комплектом (каталог передаётся
> `ghostline-ctl`; та же запись дублируется в `%TEMP%\ghostline-adapter-<pid>.log`)
> (`crate::diag`). Установка хука логирует происхождение базы `Engine.dll` (база
> `l2.exe`, оба слота IAT и их сверку), прочитанные прологи тел, число
> замороженных потоков и адреса трамплинов. В цикле IPC-поток раз в секунду
> печатает снимок перехвата: счётчики вызовов детуров и их темп, число нарезанных
> пакетов и рассинхронизаций, последние аргументы `recv`/`send` и кольцо
> последних 16 сэмплов (направление, заявленная длина, префикс байтов, поток).
> Детуры при этом остаются неблокирующими (`INV-GL-11`): они только пишут в
> атомарные счётчики и берут кольцо через `try_lock`; текстовый снимок формирует
> и пишет IPC-поток. Счётчик `sample_store_busy` показывает, сколько сэмплов
> потеряно из-за занятости кольца.

---

## 13. Что должно быть в паспорте сборки

- SHA-256 `l2.exe` и `Engine.dll`, версия Windows, разрядность.
- База модулей при эталонном запуске и RVA всех точек.
- Байтовые сигнатуры прологов и длина перезаписываемой части.
- Соглашение о вызове и точные типы аргументов каждой функции.
- Проверка: скриншот стека x64dbg, дамп реального пакета до/после, результат эхо-теста.
- Наличие/отсутствие античита и проверок целостности.
- Дата и автор проверки.

Без этого паспорта включение `engine_packet` запрещено: адаптер должен уходить в `none`.

---

## 14. Предлагаемые инварианты (добавить в `INVARIANTS.md` при реализации)

### INV-GL-07

Ни одна функция игрового движка не вызывается вне потока-владельца окна клиента. Все команды проходят через `CommandQueue` и drain в `WndProc`.

### INV-GL-08

`PacketIn.raw`/`PacketOut.raw`/`SendPacket.raw` — полный расшифрованный пакет, включая `u16 length` и опкод; длина проверяется до отправки.

### INV-GL-09

Несовпадение SHA-256 профиля (`l2.exe`/`Engine.dll`) **не блокирует** установку: адаптер
переходит в **адаптивный режим**. Сокетный слой (`IAT recv/send/sendto`) работает всегда —
слоты ищутся по значению `GetProcAddress`, без RVA и байтовых сигнатур. Кодовые inline-хуки
ставятся только по адресу из **таблицы экспортов** `Engine.dll`, прошедшему проверку пролога;
иначе хук пропускается (best-effort), а захват продолжается через IAT. База `Engine.dll`
ищется по экспортному маркеру, кэш адресов/сигнатур ключуется по фактическому SHA-256 файла.

> Ранее (`до 0.1.163`) инвариант требовал жёсткого отказа и бэкенда `none` при несовпадении.
> Это мешало адаптации к обновлению клиента; подробности и порядок резолвинга —
> [документ 14](14-decrypted-capture.md) §3.

### INV-GL-10

`SendPacketAck(0)` означает только приём в очередь; доказательством отправки является `PacketOut`, доказательством эффекта — подтверждающий `PacketIn`.

### INV-GL-11

Хук приёма/отправки не блокируется, не пишет в Pipe и не вызывает игровые функции повторно.

### INV-GL-12

`GhostlineShutdown` снимает хуки и останавливает потоки, но не вызывает `FreeLibrary` из кода DLL.

---

## 15. Чек-лист «DLL начала управлять клиентом»

- [ ] `GhostlineInit` объявлен `extern "system"` и возвращает различимые коды.
- [ ] Лоадер проверяет `hwnd`/`tid` и ждёт ready-событие.
- [ ] Режим бэкенда передан через API, а не через переменную окружения.
- [ ] Pipe создан с ACL и `PIPE_REJECT_REMOTE_CLIENTS`.
- [ ] Subclass установлен, `install_msg` выполнился в потоке окна.
- [ ] Watchdog переустанавливает subclass после пересоздания окна.
- [ ] SHA-256 `l2.exe`/`Engine.dll` совпали с профилем.
- [ ] Найдены и записаны в паспорт функции отправки и приёма.
- [ ] Эхо-тест реального исходящего пакета прошёл.
- [ ] `PacketIn` идёт потоком, `event_seq` без дыр.
- [ ] `SendPacketAck` приходит, `PacketOut` подтверждает отправку.
- [ ] `social`/`say`/`target`/`move` дают видимый результат и `PacketIn`.
- [ ] Релог после `attach` ловит начальные пакеты мира.
- [ ] 30 минут работы без крашей, утечек и зависших потоков.
- [ ] `none` по-прежнему работает как на этапе 0.

---

## 16. Источники и заимствования

- [`docs/research/29-dll-injection-and-hooking.md`](../research/29-dll-injection-and-hooking.md) — способы загрузки DLL и перехвата (inline, IAT, VMT, subclassing).
- [`docs/research/30-ipc-mechanisms-and-patterns.md`](../research/30-ipc-mechanisms-and-patterns.md) — разделение IPC-потока и игрового потока, backpressure.
- [`docs/research/31-lineage2-bot-implementations.md`](../research/31-lineage2-bot-implementations.md) — `xarkes` (`sendPacket` + перехват приёма), `Rafflesia` (MinHook: `encrypt`/`decrypt`/`sendPacket`, тонкая DLL), `L2Bot2.0`.
- [`docs/research/33-lineage2-antibot-protections.md`](../research/33-lineage2-antibot-protections.md) — риски античитов и серверных фильтров.
- MinHook (TsudaKageyu, BSD-2-Clause) — библиотека inline-хуков.
- L2J Interlude protocol tables — ориентировочные опкоды и раскладки пакетов.
