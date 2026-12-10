# 02. Интеграция внешнего приложения с `ghostline-agent`

<a id="интеграция-внешнего-приложения" name="интеграция-внешнего-приложения"></a>

Руководство для разработчика внешнего приложения (например, бота `eidolon`):
как запустить агент, подключиться к нему и выполнить типовой сценарий.
Точный формат кадров — в [управляющем протоколе v1](../control-protocol-v1.md),
устройство агента — в [техническом описании](01-agent.md).

## 1. Что нужно приложению

- `ghostline-agent.exe` из комплекта `ghostline`.
- Путь к клиенту: каталог `system` или сам `l2.exe`.
- Одно или несколько подключений к именованному каналу.
- Своя логика: какого персонажа запускать и какие команды выполнять.

Агент запускается **один раз** и обслуживает все клиенты. Приложение не
запускает `l2.exe` и не подключает адаптер самостоятельно.

## 2. Запуск агента

Агент требует прав администратора: клиент игры должен получить их от
процесса-родителя. Запускайте его из уже повышенного процесса или через
`ShellExecute` с `runas`.

```text
ghostline-agent.exe --pipe \\.\pipe\eidolon-agent-<pid> --log-dir C:\eidolon\logs
```

| Аргумент | Значение по умолчанию | Зачем |
|---|---|---|
| `--pipe <имя>` | `\\.\pipe\ghostline-agent` | Отдельный канал на экземпляр приложения |
| `--log-dir <путь>` | `logs` рядом с агентом | Журналы агента и сессий |
| `--backend none\|engine_packet` | `engine_packet` | Режим адаптера |

Уникальное имя канала позволяет держать несколько независимых экземпляров
агента и не смешивать события разных ботов. Имя обязано начинаться с
`\\.\pipe\`.

После старта агент печатает строку с каналом, каталогом инструментов и
журналов. Дождитесь появления канала: повторяйте открытие при ошибках
`ERROR_FILE_NOT_FOUND` (2) и `ERROR_PIPE_BUSY` (231).

## 3. Порядок подключения

```text
открыть канал
  → Hello → HelloAck (protocol = 1, capabilities)
  → LaunchClient → LaunchAck (session_id, pid)
  → читать SessionEvent, ждать PhaseChanged { InGame }
  → Command / QueryWorld
  → CloseClient или Relogin
```

`LaunchAck` приходит после подключения адаптера и сканирования, но **до**
входа в мир. Готовность персонажа — только `PhaseChanged` со стадией `InGame`:
агент публикует её, когда свой персонаж уже есть в модели мира, поэтому
`QueryWorld` сразу после события содержит данные.

## 4. Минимальный клиент на Rust

Пример использует только стандартную библиотеку. Один поток читает кадры,
запросы сопоставляются по `seq`, события уходят в отдельный канал.

```rust
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

const MAGIC: u16 = 0x2502;
const VERSION: u16 = 1;

pub struct Frame {
    pub kind: u16,
    pub seq: u32,
    pub payload: Vec<u8>,
}

pub struct Connection {
    writer: Mutex<File>,
    next_seq: AtomicU32,
    pending: Arc<Mutex<HashMap<u32, mpsc::Sender<Frame>>>>,
    pub events: mpsc::Receiver<Frame>,
}

impl Connection {
    pub fn connect(pipe: &str) -> io::Result<Self> {
        let mut file = None;
        for _ in 0..200 {
            match OpenOptions::new().read(true).write(true).open(pipe) {
                Ok(opened) => {
                    file = Some(opened);
                    break;
                }
                Err(error)
                    if matches!(error.raw_os_error(), Some(2) | Some(231)) =>
                {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(error) => return Err(error),
            }
        }
        let reader = file.ok_or_else(|| {
            io::Error::new(io::ErrorKind::TimedOut, "канал агента не появился")
        })?;
        let writer = reader.try_clone()?;

        let pending = Arc::new(Mutex::new(HashMap::new()));
        let reader_pending = pending.clone();
        let (event_tx, event_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = reader;
            while let Ok(frame) = read_frame(&mut reader) {
                if frame.seq != 0 {
                    let waiter = reader_pending.lock().unwrap().remove(&frame.seq);
                    if let Some(waiter) = waiter {
                        let _ = waiter.send(frame);
                        continue;
                    }
                }
                if event_tx.send(frame).is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            writer: Mutex::new(writer),
            next_seq: AtomicU32::new(1),
            pending,
            events: event_rx,
        })
    }

    pub fn request(&self, kind: u16, payload: &[u8]) -> io::Result<Frame> {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.pending.lock().unwrap().insert(seq, tx);
        write_frame(&mut *self.writer.lock().unwrap(), kind, seq, payload)?;
        rx.recv_timeout(Duration::from_secs(150)).map_err(|_| {
            self.pending.lock().unwrap().remove(&seq);
            io::Error::new(io::ErrorKind::TimedOut, "агент не ответил")
        })
    }
}

fn read_frame(reader: &mut impl Read) -> io::Result<Frame> {
    let mut header = [0_u8; 16];
    reader.read_exact(&mut header)?;
    let magic = u16::from_le_bytes([header[0], header[1]]);
    let version = u16::from_le_bytes([header[2], header[3]]);
    if magic != MAGIC || version != VERSION {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "не тот протокол"));
    }
    let kind = u16::from_le_bytes([header[4], header[5]]);
    let seq = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    let len = u32::from_le_bytes([header[12], header[13], header[14], header[15]]) as usize;
    let mut payload = vec![0_u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Frame { kind, seq, payload })
}

fn write_frame(
    writer: &mut impl Write,
    kind: u16,
    seq: u32,
    payload: &[u8],
) -> io::Result<()> {
    let mut header = [0_u8; 16];
    header[0..2].copy_from_slice(&MAGIC.to_le_bytes());
    header[2..4].copy_from_slice(&VERSION.to_le_bytes());
    header[4..6].copy_from_slice(&kind.to_le_bytes());
    header[8..12].copy_from_slice(&seq.to_le_bytes());
    header[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    writer.write_all(&header)?;
    writer.write_all(payload)?;
    writer.flush()
}
```

Внимание: ответы и события приходят в один поток. Если читать канал в двух
местах, кадры перепутаются. Один читатель — обязательное правило.

## 5. Кодирование запросов

```rust
fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_string(out: &mut Vec<u8>, value: &str) {
    put_u16(out, value.len() as u16);
    out.extend_from_slice(value.as_bytes());
}

fn hello_payload() -> Vec<u8> {
    let mut payload = Vec::new();
    put_u16(&mut payload, 1); // client_protocol
    put_u16(&mut payload, 1); // client_abi
    put_u32(&mut payload, 0); // client_flags
    payload
}

fn launch_payload(
    game_path: &str,
    user: &str,
    password: &str,
    character: &str,
) -> Vec<u8> {
    let mut payload = Vec::new();
    put_string(&mut payload, game_path);
    put_string(&mut payload, "l2.exe");
    put_u32(&mut payload, 1); // backend = engine_packet
    put_string(&mut payload, ""); // log_dir агента
    put_u32(&mut payload, 120_000); // attach_timeout_ms
    payload.push(0); // deelevate_client

    put_string(&mut payload, user);
    put_string(&mut payload, password);
    put_u32(&mut payload, 0); // login_type
    payload.push(1); // server_id
    put_u32(&mut payload, 0); // slot
    put_string(&mut payload, character);
    // auto_enter_world | synthetic_server_list | engine_server_login |
    // enter_world_fallback
    put_u32(&mut payload, 0x0001 | 0x0002 | 0x0004 | 0x0010);
    payload
}

fn say_payload(session_id: u32, command_id: u32, text: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    put_u32(&mut payload, session_id);
    put_u32(&mut payload, command_id);
    put_u16(&mut payload, 4); // Command::Say
    put_u32(&mut payload, 0); // chat_type: общий чат
    put_string(&mut payload, text);
    put_string(&mut payload, ""); // адресат для шёпота
    payload
}
```

## 6. Разбор ответов

```rust
fn take_u32(payload: &mut &[u8]) -> u32 {
    let (head, tail) = payload.split_at(4);
    *payload = tail;
    u32::from_le_bytes([head[0], head[1], head[2], head[3]])
}

fn take_string(payload: &mut &[u8]) -> String {
    let len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let text = String::from_utf8(payload[2..2 + len].to_vec()).unwrap_or_default();
    *payload = &payload[2 + len..];
    text
}
```

`LaunchAck` (`kind = 0x0011`): `session_id: u32`, `status: u32`, `pid: u32`,
`message: string`. Успех — `status = 0`, `session_id != 0`.

`CommandAck` (`0x0031`): `session_id: u32`, `command_id: u32`, `status: u32`,
`message: string`. Сопоставляйте по `command_id`.

`SessionEvent` (`0x0040`): `session_id: u32`, `event: u16`, далее поля события.
`PhaseChanged` (`event = 0x0001`): `phase: u8`, `reason: u32`.
`Error` (`event = 0x0003`): `code: u32`, `message: string`.

## 7. Типовой сценарий

```rust
fn run() -> io::Result<()> {
    let conn = Connection::connect(r"\\.\pipe\eidolon-agent-4242")?;

    let hello = conn.request(0x0001, &hello_payload())?;
    assert_eq!(hello.kind, 0x0002, "ожидался HelloAck");
    // hello.payload: protocol u16, abi u16, version string,
    // capabilities u32, session_count u16

    let ack = conn.request(
        0x0010,
        &launch_payload(
            r"C:\L2CAT\system",
            "account",
            "password",
            "Ghostline",
        ),
    )?;
    let mut payload = ack.payload.as_slice();
    let session_id = take_u32(&mut payload);
    let status = take_u32(&mut payload);
    let _pid = take_u32(&mut payload);
    let message = take_string(&mut payload);
    if status != 0 {
        return Err(io::Error::other(format!(
            "запуск не удался: {message}"
        )));
    }

    // Ждём вход в мир. События приходят и от других сессий — фильтруем.
    loop {
        let frame = conn
            .events
            .recv_timeout(Duration::from_secs(180))
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "вход не завершился"))?;
        if frame.kind != 0x0040 || frame.payload.len() < 6 {
            continue;
        }
        let mut payload = frame.payload.as_slice();
        let event_session = take_u32(&mut payload);
        let event = u16::from_le_bytes([payload[0], payload[1]]);
        if event_session != session_id {
            continue;
        }
        if event == 0x0001 && payload[2] == 3 {
            break; // InGame
        }
        if event == 0x0003 {
            return Err(io::Error::other("агент сообщил об ошибке входа"));
        }
    }

    // Снимок мира.
    let mut query = Vec::new();
    put_u32(&mut query, session_id);
    let snapshot = conn.request(0x0052, &query)?;
    assert_eq!(snapshot.kind, 0x0053);

    // Команда.
    let command = conn.request(0x0030, &say_payload(session_id, 1, "hello"))?;
    assert_eq!(command.kind, 0x0031);

    // Закрытие.
    let mut close = Vec::new();
    put_u32(&mut close, session_id);
    let closed = conn.request(0x0012, &close)?;
    assert_eq!(closed.kind, 0x0013);
    Ok(())
}
```

## 8. Несколько клиентов

Каждая сессия независима: свой процесс, свой каталог журналов, свой поток.
Запускайте их одним из способов:

- **Отдельное соединение на клиента.** Самый простой путь к параллельному
  старту: `LaunchClient` синхронный, а одно соединение обрабатывает запросы
  последовательно. Несколько соединений запускают клиентов одновременно.
- **Одно соединение, последовательный старт.** Подходит, когда важнее простая
  логика, чем скорость подъёма: каждый следующий клиент запускается после
  готовности предыдущего.
- **Одно соединение для команд, отдельные для запуска.** События всё равно
  приходят во все соединения; фильтруйте по `session_id`.

Каждому клиенту нужен собственный путь к игре, только если это разные
установки. По умолчанию все используют один `game_path`.

`backend` и `deelevate_client` задаются на запуск, а не на агент. `backend = 0`
означает «как у агента» (`--backend`, по умолчанию `engine_packet`), `1` —
`engine_packet`, `2` — без хуков.

## 9. Ошибки и восстановление

| Ситуация | Что делать |
|---|---|
| `LaunchAck { LAUNCH_FAILED }` | Проверить `game_path`, права, занятость файлов; повторить с новым `session_id` |
| `SessionEvent::Error { NOT_READY }` | Дождаться `scan_complete` или повторить вход |
| `SessionEvent::Error` + `PhaseChanged { Login }` | Шаг входа не удался, клиент жив: повторите `Login` с другими реквизитами |
| `SessionEvent::Error` + `PhaseChanged { CharSelect }` | Выбор персонажа не удался, auth уже пройден: `Relogin` |
| `PhaseChanged { Disconnected }` | Сессия мертва; закрыть и запустить заново, либо `Relogin` |
| `UNKNOWN_SESSION` | Обновить список через `ListSessions`, заменить `session_id` после `Relogin` |
| `BUSY` | Вход уже идёт; ждать события стадии |
| `TRANSPORT_ERROR` | Канал адаптера или процесс оборвались; сессия завершится |

Общие правила:

- Считайте `session_id` недействительным после `CloseClient`, `Relogin` и
  `Disconnected`.
- `Relogin` с пустыми `user` и `password` перезапускает клиента с прежними
  реквизитами: пароль не нужно хранить в приложении.
- Не повторяйте `LaunchClient` с теми же реквизитами без закрытия прежней
  сессии: каждый запуск создаёт новый процесс.
- Не полагайтесь на `CommandAck` как на подтверждение игрового результата:
  ждите событие мира.
- Пароль передаётся только по локальному каналу. Не пишите его в журналы,
  сообщения об ошибках и телеметрию.
- Читайте канал непрерывно. Если приложение перестало читать, агент отбрасывает
  события при переполнении очереди (`4096` кадров) и затем присылает
  `SessionEvent::Error` с кодом `BUSY`: обновите мир через `QueryWorld`.
- При перезапуске приложения закрывайте агент, иначе останутся клиенты.

## 10. Быстрая проверка канала на Python

Скрипт подключается, здоровается и запрашивает список сессий. Полезен, чтобы
убедиться, что агент запущен и канал доступен.

```python
import struct
import time

PIPE = r"\\.\pipe\ghostline-agent"


def open_pipe():
    for _ in range(100):
        try:
            return open(PIPE, "r+b", buffering=0)
        except FileNotFoundError:
            time.sleep(0.1)
    raise SystemExit("агент не запущен или канал не появился")


def send(stream, kind, seq, payload):
    header = struct.pack(
        "<HHHHII", 0x2502, 1, kind, 0, seq, len(payload)
    )
    stream.write(header + payload)


def recv_exact(stream, size):
    chunks = []
    remaining = size
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            raise EOFError("канал закрыт")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv(stream):
    magic, version, kind, flags, seq, size = struct.unpack(
        "<HHHHII", recv_exact(stream, 16)
    )
    assert (magic, version) == (0x2502, 1)
    return kind, seq, recv_exact(stream, size)


stream = open_pipe()
send(stream, 0x0001, 1, struct.pack("<HHI", 1, 1, 0))
kind, seq, payload = recv(stream)
assert kind == 0x0002, hex(kind)
protocol, abi = struct.unpack_from("<HH", payload)
version_len = struct.unpack_from("<H", payload, 4)[0]
version = payload[6 : 6 + version_len].decode()
capabilities, session_count = struct.unpack_from(
    "<IH", payload, 6 + version_len
)
print(
    f"агент {version}, protocol={protocol}, abi={abi}, "
    f"capabilities=0x{capabilities:04x}, сессий={session_count}"
)

send(stream, 0x0050, 2, b"")
kind, seq, payload = recv(stream)
assert kind == 0x0051
(count,) = struct.unpack_from("<H", payload)
offset = 2
for _ in range(count):
    session_id, pid, phase = struct.unpack_from("<IIB", payload, offset)
    offset += 9
    name_len = struct.unpack_from("<H", payload, offset)[0]
    name = payload[offset + 2 : offset + 2 + name_len].decode()
    offset += 2 + name_len
    account_len = struct.unpack_from("<H", payload, offset)[0]
    account = payload[offset + 2 : offset + 2 + account_len].decode()
    offset += 2 + account_len
    print(f"  session={session_id} pid={pid} phase={phase} {account}/{name}")
```

## 11. Проверочный список интеграции

- [ ] Агент запущен с правами администратора и уникальным `--pipe`.
- [ ] Канал открыт с повтором на `2` и `231`.
- [ ] `Hello` → `HelloAck`, `protocol = 1`, нужные `capabilities`.
- [ ] `LaunchAck` проверяет `status` и `session_id`.
- [ ] Вход ожидается по `PhaseChanged { InGame }`, а не по `LaunchAck`.
- [ ] События фильтруются по `session_id`.
- [ ] `CommandAck` сопоставляется по `command_id`.
- [ ] После `Relogin` используется новый `session_id`.
- [ ] На `Disconnected` сессия перезапускается, а не переиспользуется.
- [ ] Пароль не попадает в журналы и телеметрию.
- [ ] При выходе приложения агент и клиенты закрываются.
