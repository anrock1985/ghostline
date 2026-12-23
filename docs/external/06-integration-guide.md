# 06. Руководство по интеграции

Практическое руководство: как собрать клиент управляющего канала от
подключения до команд и восстановления. Формат кадров описан в
[03. Управляющий протокол](03-control-protocol.md); здесь — рабочий код и
порядок действий.

Примеры используют только стандартную библиотеку Rust и стандартный модуль
Python. Их можно скопировать в проект целиком.

## 1. Что нужно реализовать

Минимальный набор:

1. Подключение к каналу с повторами при `ERROR_FILE_NOT_FOUND` и
   `ERROR_PIPE_BUSY`.
2. Запись кадра: `16` байт заголовка и нагрузка.
3. Чтение кадра: ровно `16` байт, затем ровно `payload_len`.
4. Один фоновый читатель: ответы сопоставляются по `seq`, события уходят в
   очередь приложения.
5. Кодирование запросов и разбор ответов.
6. Ожидание `PhaseChanged { InGame }` перед командами.

Главное правило: **канал читает ровно один поток**. Если читать его в двух
местах, кадры перепутаются, потому что поток байтов не разделяет ответы и
события по читателям.

## 2. Минимальный клиент на Rust

```rust
use std::collections::HashMap;
use std::fs::OpenOptions;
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
    writer: Mutex<std::fs::File>,
    next_seq: AtomicU32,
    pending: Arc<Mutex<HashMap<u32, mpsc::Sender<Frame>>>>,
    pub events: mpsc::Receiver<Frame>,
}

impl Connection {
    pub fn connect(pipe: &str) -> io::Result<Self> {
        let mut opened = None;
        for _ in 0..300 {
            match OpenOptions::new().read(true).write(true).open(pipe) {
                Ok(file) => {
                    opened = Some(file);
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
        let reader = opened.ok_or_else(|| {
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
                // События и кадры с seq=0 уходят приложению.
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

        match rx.recv_timeout(Duration::from_secs(150)) {
            Ok(frame) => Ok(frame),
            Err(_) => {
                self.pending.lock().unwrap().remove(&seq);
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "агент не ответил",
                ))
            }
        }
    }
}

fn read_frame(reader: &mut impl Read) -> io::Result<Frame> {
    let mut header = [0_u8; 16];
    reader.read_exact(&mut header)?;

    let magic = u16::from_le_bytes([header[0], header[1]]);
    let version = u16::from_le_bytes([header[2], header[3]]);
    if magic != MAGIC || version != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "другой протокол или версия",
        ));
    }

    let kind = u16::from_le_bytes([header[4], header[5]]);
    let seq = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    let len = u32::from_le_bytes([header[12], header[13], header[14], header[15]]) as usize;
    if len > 4 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "нагрузка больше 4 MiB",
        ));
    }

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
    // flags = 0
    header[8..12].copy_from_slice(&seq.to_le_bytes());
    header[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());

    writer.write_all(&header)?;
    writer.write_all(payload)?;
    writer.flush()
}
```

Тайм-аут `150` секунд — дедлайн клиента, выбранный с запасом: `LaunchClient`
синхронный и включает подключение к клиенту и его первичную инициализацию.
Приложение может задать свой дедлайн, если запускает клиентов параллельно.

## 3. Примитивы кодирования

```rust
fn put_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_i32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_bool(out: &mut Vec<u8>, value: bool) {
    out.push(u8::from(value));
}

fn put_string(out: &mut Vec<u8>, value: &str) {
    put_u16(out, value.len() as u16);
    out.extend_from_slice(value.as_bytes());
}

fn put_raw(out: &mut Vec<u8>, value: &[u8]) {
    put_u32(out, value.len() as u32);
    out.extend_from_slice(value);
}
```

Ограничение `u16` для строки — `65535` байт UTF-8. Более длинная строка
сделает кадр некодируемым; агент ответит `INVALID_REQUEST`.

## 4. Рукопожатие и запуск

```rust
fn hello_payload() -> Vec<u8> {
    let mut payload = Vec::new();
    put_u16(&mut payload, 2); // client_protocol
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
    put_u32(&mut payload, 0);          // backend: как у агента
    put_string(&mut payload, "");      // log_dir: каталог агента
    put_u32(&mut payload, 120_000);    // attach_timeout_ms
    put_bool(&mut payload, false);     // deelevate_client

    put_string(&mut payload, user);
    put_string(&mut payload, password);
    put_u32(&mut payload, 0);          // login_type
    put_u8(&mut payload, 1);           // server_id
    put_u32(&mut payload, 0);          // slot
    put_string(&mut payload, character);
    put_u32(
        &mut payload,
        0x0001 | 0x0002 | 0x0004 | 0x0010,
    );
    payload
}
```

`backend = 0` наследует режим агента. `1` — с игровым соединением, `2` — без
него (только окно и стадии). Для полноценной работы с миром нужен режим
агента по умолчанию.

Признак успеха `LaunchAck`:

```text
status = 0, session_id != 0, pid != 0
```

`LaunchAck` приходит после подключения к клиенту, но **до** входа в мир.

## 5. Полный сценарий

```rust
fn run() -> io::Result<()> {
    let connection = Connection::connect(r"\\.\pipe\myapp-agent")?;

    // 1. Рукопожатие.
    let ack = connection.request(0x0001, &hello_payload())?;
    if ack.kind != 0x0002 {
        return Err(io::Error::other("ожидался HelloAck"));
    }

    // 2. Запуск клиента.
    let ack = connection.request(
        0x0010,
        &launch_payload(r"C:\L2CAT\system", "account", "secret", "Ghostline"),
    )?;
    let mut payload = ack.payload.as_slice();
    let session_id = take_u32(&mut payload)?;
    let status = take_u32(&mut payload)?;
    let _pid = take_u32(&mut payload)?;
    let message = take_string(&mut payload)?;
    if status != 0 {
        return Err(io::Error::other(format!(
            "запуск не удался ({status}): {message}"
        )));
    }

    // 3. Ждём вход в мир.
    wait_for_in_game(&connection, session_id, Duration::from_secs(180))?;

    // 4. Снимок.
    let mut query = Vec::new();
    put_u32(&mut query, session_id);
    let snapshot = connection.request(0x0052, &query)?;
    if snapshot.kind != 0x0053 {
        return Err(io::Error::other("ожидался WorldSnapshot"));
    }

    // 5. Команда.
    let mut command = Vec::new();
    put_u32(&mut command, session_id);
    put_u32(&mut command, 1);        // command_id
    put_u16(&mut command, 4);        // Say
    put_i32(&mut command, 0);        // общий чат
    put_string(&mut command, "hello");
    put_string(&mut command, "");
    let ack = connection.request(0x0030, &command)?;
    if ack.kind != 0x0031 {
        return Err(io::Error::other("ожидался CommandAck"));
    }

    // 6. Закрытие.
    let mut close = Vec::new();
    put_u32(&mut close, session_id);
    let ack = connection.request(0x0012, &close)?;
    if ack.kind != 0x0013 {
        return Err(io::Error::other("ожидался CloseAck"));
    }
    Ok(())
}

fn wait_for_in_game(
    connection: &Connection,
    session_id: u32,
    timeout: Duration,
) -> io::Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "вход не завершился"));
        }
        let frame = connection
            .events
            .recv_timeout(remaining)
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "нет событий"))?;
        if frame.kind != 0x0040 {
            continue;
        }
        let mut payload = frame.payload.as_slice();
        if take_u32(&mut payload)? != session_id {
            continue; // событие другой сессии
        }
        let event = take_u16(&mut payload)?;
        match event {
            0x0001 => {
                let phase = take_u8(&mut payload)?;
                if phase == 3 {
                    return Ok(());
                }
            }
            0x0003 => {
                let code = take_u32(&mut payload)?;
                let message = take_string(&mut payload)?;
                return Err(io::Error::other(format!(
                    "ошибка сессии {code}: {message}"
                )));
            }
            _ => {}
        }
    }
}
```

## 6. Разбор ответов

```rust
fn take_u8(payload: &mut &[u8]) -> io::Result<u8> {
    let (head, tail) = payload.split_first().ok_or_else(short)?;
    *payload = tail;
    Ok(*head)
}

fn take_u16(payload: &mut &[u8]) -> io::Result<u16> {
    let (head, tail) = payload.split_at_checked(2).ok_or_else(short)?;
    *payload = tail;
    Ok(u16::from_le_bytes([head[0], head[1]]))
}

fn take_u32(payload: &mut &[u8]) -> io::Result<u32> {
    let (head, tail) = payload.split_at_checked(4).ok_or_else(short)?;
    *payload = tail;
    Ok(u32::from_le_bytes([head[0], head[1], head[2], head[3]]))
}

fn take_i32(payload: &mut &[u8]) -> io::Result<i32> {
    Ok(take_u32(payload)? as i32)
}

fn take_bool(payload: &mut &[u8]) -> io::Result<bool> {
    Ok(take_u8(payload)? != 0)
}

fn take_string(payload: &mut &[u8]) -> io::Result<String> {
    let len = usize::from(take_u16(payload)?);
    let (bytes, tail) = payload.split_at_checked(len).ok_or_else(short)?;
    *payload = tail;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "строка не UTF-8"))
}

fn take_raw(payload: &mut &[u8]) -> io::Result<Vec<u8>> {
    let len = take_u32(payload)? as usize;
    let (bytes, tail) = payload.split_at_checked(len).ok_or_else(short)?;
    *payload = tail;
    Ok(bytes.to_vec())
}

fn short() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "поле выходит за границы кадра")
}
```

Разбор `Actor`:

```rust
struct Position {
    x: i32,
    y: i32,
    z: i32,
}

struct Actor {
    object_id: u32,
    kind: u8,
    name: String,
    title: String,
    level: u16,
    position: Position,
    heading: i32,
    hp: u32,
    max_hp: u32,
    mp: u32,
    max_mp: u32,
    pvp_flag: u8,
    karma: i32,
    dead: bool,
    running: bool,
    attackable: bool,
}

fn take_position(payload: &mut &[u8]) -> io::Result<Position> {
    Ok(Position {
        x: take_i32(payload)?,
        y: take_i32(payload)?,
        z: take_i32(payload)?,
    })
}

fn take_actor(payload: &mut &[u8]) -> io::Result<Actor> {
    Ok(Actor {
        object_id: take_u32(payload)?,
        kind: take_u8(payload)?,
        name: take_string(payload)?,
        title: take_string(payload)?,
        level: take_u16(payload)?,
        position: take_position(payload)?,
        heading: take_i32(payload)?,
        hp: take_u32(payload)?,
        max_hp: take_u32(payload)?,
        mp: take_u32(payload)?,
        max_mp: take_u32(payload)?,
        pvp_flag: take_u8(payload)?,
        karma: take_i32(payload)?,
        dead: take_bool(payload)?,
        running: take_bool(payload)?,
        attackable: take_bool(payload)?,
    })
}
```

Порядок полей строго соответствует
[03. Управляющий протокол §3.1](03-control-protocol.md#31-actor).

## 7. Несколько клиентов

| Схема | Когда подходит | Ограничение |
|---|---|---|
| Отдельное соединение на клиента | Параллельный запуск | Больше соединений, но события общие |
| Одно соединение, последовательный запуск | Простая логика | Подъём клиентов по очереди |
| Одно соединение для команд, отдельные для запуска | Быстрый старт и общий поток событий | Нужна фильтрация по `session_id` |

`LaunchClient` синхронный: одно соединение обрабатывает запросы
последовательно, поэтому параллельный запуск на одном соединении не
ускоряется. Каждая сессия получает свой процесс и свой каталог журналов.

События приходят **во все соединения**. Дубликатов между соединениями нет:
каждое получает полный поток. Несколько соединений не увеличивают число
событий, но увеличивают число копий.

## 8. Переподключение

Приложение может потерять соединение (перезапуск агента, ошибка канала).
Порядок:

1. Закрыть соединение.
2. Открывать канал с повторами (`ERROR_FILE_NOT_FOUND`, `ERROR_PIPE_BUSY`).
3. Выполнить `Hello`.
4. Запросить `ListSessions`, если нужно восстановить список.
5. Для каждой нужной сессии выполнить `QueryWorld`.
6. Если на стадии `CharSelect` исход создания неизвестен — выполнить
   `QueryCharacters` и не повторять `CreateCharacter` до определённого ответа.

`ListSessions` возвращает `server_id` мира: по нему легко проверить, что
соединение ведёт тот мир, который ждёт приложение. Список доступных миров
приходит событием `SessionEvent::Servers`; `selected_id` в нём — мир, который
агент выбирает по `LoginRequest.server_id`. Если нужного мира в списке нет,
вход завершается `SessionEvent::Error { REJECTED }`, а не подменой мира.

Событие несёт `revision`, а снимок — `revision` своего состояния. Событие с
ревизией не больше снимка уже в нём учтено и повторно не применяется:
это восстанавливает модель без «откатов» к старым координатам. Исключение —
`MoveToRequested`, `MoveToObserved` и `ClientPositionReported`: они
увеличивают `revision`, но модель не меняют, в снимок не входят и могут
иметь ту же ревизию, что и снимок. Обрабатывайте их в порядке поступления.

`session_id` живёт в агенте, а не в соединении: после переподключения
идентификаторы остаются действительными, пока агент не перезапущен. После
перезапуска агента сессии исчезают, и клиентов нужно запускать заново.

## 9. Проверочный список

- [ ] Канал открывается с повторами на `ERROR_FILE_NOT_FOUND` и
      `ERROR_PIPE_BUSY`.
- [ ] `HelloAck` проверяется по `protocol` и `abi`, а не по строке версии.
- [ ] Канал читает один поток; ответы сопоставляются по `seq`.
- [ ] События фильтруются по `session_id`.
- [ ] `InGame` определяется событием `PhaseChanged`, а не `LaunchAck`.
- [ ] `CommandAck { OK }` не считается игровым эффектом.
- [ ] После `Relogin` используется новый `session_id`.
- [ ] Снимок запрашивается после переполнения очереди (`BUSY`).
- [ ] События с `revision` не больше `WorldSnapshot.revision` отбрасываются,
      кроме наблюдений клиентского движения.
- [ ] После обрыва на `CharSelect` исход создания проверяется
      `QueryCharacters`, а не повторным `CreateCharacter`.
- [ ] Выбранный мир подтверждается `server_id` из `ListSessions` и списком
      `SessionEvent::Servers`.
- [ ] Пароль не попадает в журналы, сообщения и телеметрию.
- [ ] При выходе приложения агент останавливается или клиенты закрываются
      явно.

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
    header = struct.pack("<HHHHII", 0x2502, 2, kind, 0, seq, len(payload))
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
    magic, version, kind, _flags, seq, size = struct.unpack(
        "<HHHHII", recv_exact(stream, 16)
    )
    assert (magic, version) == (0x2502, 2)
    return kind, seq, recv_exact(stream, size)


stream = open_pipe()
send(stream, 0x0001, 1, struct.pack("<HHI", 2, 1, 0))
kind, _seq, payload = recv(stream)
assert kind == 0x0002, hex(kind)

protocol, abi = struct.unpack_from("<HH", payload)
version_len = struct.unpack_from("<H", payload, 4)[0]
version = payload[6 : 6 + version_len].decode()
capabilities, session_count = struct.unpack_from("<IH", payload, 6 + version_len)

print(
    f"агент {version}, protocol={protocol}, abi={abi}, "
    f"capabilities=0x{capabilities:04x}, сессий={session_count}"
)

send(stream, 0x0050, 2, b"")
kind, _seq, payload = recv(stream)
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

Если скрипт печатает версию и число сессий, канал и протокол работают.

## 11. Создание персонажа на Python

Пример полного пути создания: запуск без автоматического выбора, ожидание
списка персонажей, создание и выбор.

```python
import struct
import time

PIPE = r"\\.\pipe\ghostline-agent"

# (recv/send/open_pipe — из §10)


def put_string(value):
    data = value.encode()
    return struct.pack("<H", len(data)) + data


def launch_payload(game_path, user, password):
    payload = put_string(game_path)
    payload += put_string("l2.exe")
    payload += struct.pack("<I", 0)          # backend: как у агента
    payload += put_string("")                # log_dir: каталог агента
    payload += struct.pack("<I", 120_000)    # attach_timeout_ms
    payload += struct.pack("<B", 0)          # deelevate_client: false

    # LoginRequest: приложение само управляет выбором персонажа.
    payload += put_string(user)
    payload += put_string(password)
    payload += struct.pack("<I", 0)          # login_type
    payload += struct.pack("<B", 1)          # server_id
    payload += struct.pack("<I", 0)          # slot
    payload += put_string("")                # character_name
    payload += struct.pack("<I", 0x0002 | 0x0004)  # без auto_enter_world
    return payload


def command_payload(session_id, command_id, body):
    return struct.pack("<II", session_id, command_id) + body


# Команды: kind u16 + поля.
def create_body(name, race, sex, class_id, hair, color, face):
    body = put_string(name)
    body += struct.pack("<III", race, sex, class_id)
    body += struct.pack("<III", hair, color, face)
    return struct.pack("<H", 16) + body


def select_body(slot):
    return struct.pack("<H", 17) + struct.pack("<I", slot)


stream = open_pipe()
send(stream, 0x0001, 1, struct.pack("<HHI", 2, 1, 0))   # Hello
kind, _seq, payload = recv(stream)
assert kind == 0x0002, hex(kind)                        # HelloAck

send(stream, 0x0010, 2, launch_payload(r"C:\L2CAT\system", "account", "secret"))
kind, _seq, payload = recv(stream)
assert kind == 0x0011, hex(kind)          # LaunchAck
session_id, status, pid = struct.unpack_from("<III", payload)
assert status == 0, status

# Читаем события: создаём при пустом списке, иначе выбираем персонажа.
command_id = 1
created = False
while True:
    kind, _seq, payload = recv(stream)
    if kind != 0x0040:       # SessionEvent
        continue
    _sid, event = struct.unpack_from("<IH", payload)
    offset = 6
    if event == 0x0004:      # CharacterList
        count = struct.unpack_from("<H", payload, offset)[0]
        if count == 0 and not created:
            send(stream, 0x0030, command_id, command_payload(
                session_id, command_id,
                create_body("Ghostline", 0, 1, 0, 0, 0, 0)))
            created = True
            command_id += 1
        elif count > 0:
            slot = struct.unpack_from("<I", payload, offset + 2)[0]
            send(stream, 0x0030, command_id, command_payload(
                session_id, command_id, select_body(slot)))
            command_id += 1
    elif event == 0x0005:    # CharacterCreated
        ok = payload[offset]
        reason = struct.unpack_from("<I", payload, offset + 1)[0]
        if not ok:
            # Своевременное оповещение: корректируем параметры и повторяем.
            created = False
            print(f"создание отклонено: reason={reason}")
```

Порядок: `Hello` → `HelloAck` → `LaunchClient` с `auto_enter_world = false` →
`LaunchAck` → `PhaseChanged { CharSelect }` → `CharacterList` (пусть пустой) →
команда `CreateCharacter` → `CharacterCreated` → новый `CharacterList` со
слотом → `SelectCharacter` → `EnterWorld` (`kind = 8`).

`CharacterCreated { ok = false, reason }` — своевременное оповещение об отказе:
приложение корректирует имя, расу, класс или внешность и повторяет
`CreateCharacter` без перезапуска клиента. Расу и класс подбирайте по событию
`CharacterTemplates` (`0x0006`), которое несёт характеристики классов из
`0x17`; подробнее — в `05-commands.md`.

### 11.1. Проверка обоих режимов создания

Кадр `0x0B` собирается одинаково; различается способ получения характеристик
класса. Режим задаёт флаг агента `--create-mode`:

| Режим | Что делает агент | Наблюдаемые кадры на клиенте |
|---|---|---|
| `client` (по умолчанию) | Сначала шлёт `NewCharacter` (`0x0E`), получает `CharTemplates` (`0x17`), публикует `CharacterTemplates` и берёт характеристики из таблицы | OUT `0x0E` → IN `0x17` → OUT `0x0B` |
| `direct` | Сразу шлёт `0x0B` с нулевыми характеристиками | OUT `0x0B` без `0x0E`/`0x17` |

Порядок проверки на живом клиенте:

1. Запустить агент нужным режимом, например
   `ghostline-agent.exe --create-mode client --log-dir C:\ghostline\logs`.
2. Запустить скрипт §11 до появления `SessionEvent::CharacterTemplates`
   (только для `client`): событие `0x0006` подтверждает, что агент получил
   таблицу `0x17` и готов подставить характеристики.
3. Отправить `CreateCharacter` с парой `(race, class_id)`, взятой из события
   `CharacterTemplates` (для `client`): ожидается `CharacterCreated { ok = true }`.
4. Повторить п. 3 с парой вне таблицы (для `client`): ожидается
   `SessionEvent::Error { INVALID_REQUEST }` до отправки кадра `0x0B`.
5. Перезапустить агент с `--create-mode direct` и повторить п. 3: кадр уходит
   с нулевыми характеристиками, а `CharacterTemplates` не публикуется.

В обоих режимах отказ сервера приходит одинаково — событием
`CharacterCreated { ok = false, reason }`, и приложение может исправить
параметры и повторить `CreateCharacter`.

## 12. Что дальше

### Подтверждение игровых действий

После `PhaseChanged { InGame }` начните с `QueryWorld`: сохраните
`session_id`, `generation`, `revision` и `own.object_id`. Читайте ответы
и события из одного соединения; `SessionEvent` может прийти раньше
соответствующего `CommandAck`. `seq` и `command_id` сопоставляют запрос и
ответ, а события мира сопоставляются по сессии, объектам и ревизии.

| Отправлено | Что считать наблюдаемым результатом |
|---|---|
| `TargetSelect { object_id }` | `OwnTargetSelected.target_id` или `TargetSelected` своего объекта с ожидаемой целью; при потере события проверьте `QueryWorld.target_id` |
| `MoveTo { x, y, z }` | Свежее `Stopped` или `PositionValidated` своего объекта с позицией в ожидаемом радиусе. Если нужно подтвердить именно остановку, ждите `Stopped`. `Moved.destination` — назначение отдельного отрезка |
| `StopMovement` | Только `Stopped` своего объекта (при `CLIENT_FLAG_ACTOR_POSITION` — с новой `position_revision` и `position_tick_ms`). `CommandAck { OK }`, `StopMovementRequested` и `StopMovementObserved` подтверждают лишь передачу и наблюдение кадра; `PositionValidated` остановку не доказывает. При пропуске `Stopped` исход неизвестен |
| `SetRunning { running }` | `MoveTypeChanged` своего объекта с указанным режимом; снимок хранит его в `own.running`. Кадр режима, пришедший до описания объекта, применяется при его появлении |
| `SetStanding { standing }` | `WaitTypeChanged` своего объекта. Из снимка пропущенное событие позы не восстановить |
| `UseSkill { skill_id, ctrl, shift }` | Свежие события применения и запуска для своего объекта и указанного умения; `SkillCanceled` сообщает прерывание по объекту. Урон и эффекты проверяйте отдельно |
| `DropItem` или `DestroyItem` | Изменение инвентаря своего персонажа по `InventoryUpdate` или свежему `ItemList`. Для выброса отдельно наблюдайте появление предмета на земле |
| `Action` по NPC и `ChooseNpcDialogAction` | Новая страница `NpcDialog` с собственной ревизией. Для задания или предмета отдельно наблюдайте `QuestList` или изменение инвентаря |

`ActionFailed` не содержит `command_id`. Например, когда пользователь
управляет клиентом вручную в той же сессии, приложение не может надёжно
приписать отказ собственной команде. Если после срока ожидания подтверждение
не пришло, пометьте исход неизвестным. После потери событий текущую цель
и координаты можно заново прочитать через `QueryWorld`, а инвентарь —
перечитать через `RequestItemList`. Не используйте старые наблюдения после
выхода из мира или смены поколения.

### Подход по наблюдениям клиентской позиции

Если задача допускает подтверждение **по данным клиента**, сначала
проверьте `HelloAck.capabilities & 0x0200`. Используйте одного отправителя
движения на сессию и один ожидающий подход: одновременные одинаковые
команды нельзя однозначно связать с конкретным исходящим кадром.

1. Сохраните текущие `session_id`, `generation`, ID своего объекта, цель
   и её позицию. Отправьте `MoveTo` или `MoveToFrom`. Найдите
   `MoveToRequested` с вашим `command_id`; сохраните `adapter_tick_ms`
   как нижнюю границу запроса. `CommandAck` сам по себе её не задаёт.
2. В той же сессии, поколении и для своего объекта найдите синтетическое
   `MoveToObserved` с ожидаемым назначением и отметкой не раньше границы
   запроса. Для `MoveToFrom` можно также сверить исходную позицию.
   Используйте отметку этого наблюдения как нижнюю границу отчёта о позиции.
3. Рассматривайте только `ClientPositionReported` своего объекта строго
   **после** этой отметки, с изменившейся позицией относительно исходной
   точки и в допустимом радиусе актуальной цели. Отчёт с тем же тиком
   не доказывает порядок. На LS [x10] первый отчёт после отправки может
   остаться вне радиуса: ждите до срока ожидания, а не решайте по первому
   кадру. Результат формулируйте как «по данным клиента
   достигнут радиус»: для подтверждения фактической остановки по-прежнему
   нужно отдельное серверное наблюдение.

При телепорте, смене цели или поколения, конкурирующем движении либо
потере событий сбросьте ожидание. Если новая позиция не наблюдалась,
исход неизвестен. Снимок не восстанавливает потерянный клиентский отчёт.
Если нужна следующая команда из клиентской позиции, передайте её явно
через `MoveToFrom`; она не подменяет `WorldSnapshot.own.position`.

### Свежесть позиции и остановка собственного движения

Проверьте `HelloAck.capabilities & 0x8000` (`AGENT_CAP_ACTOR_POSITION`) и при
наличии бита отправьте `Hello` с `CLIENT_FLAG_ACTOR_POSITION` (`0x0020`).
Для каждого нужного объекта запоминайте `session_id`, `generation`,
`object_id`, `incarnation` и `position_revision` вместе с
`position_tick_ms`. Новым подтверждением позиции считается только переход к
той же `incarnation` с большей `position_revision` у этого же объекта в той
же сессии и поколении. Повторный снимок с той же ревизией позицию не
обновляет; обновление другого объекта не подтверждает свежесть первого.
`Removed` или новый `incarnation` требует прекратить использование прежней
позиции до нового подтверждения; `Teleported` сохраняет `incarnation` и даёт
новую `position_revision`. `Moved` и `MovedToPawn` — назначение, а не
подтверждение. `object_id`, `incarnation` и ревизию нельзя сопоставлять между
сессиями без внешнего подтверждения одного мира и устойчивой идентичности
игрока.

Для досрочной остановки собственного движения проверьте
`HelloAck.capabilities & 0x10000` (`AGENT_CAP_STOP_MOVEMENT`). Возьмите
`generation` и `object_id` из снимка, а `expected_move_tick_ms` — из
`MoveToRequested` или `MoveToObserved` исходного движения (не из `CommandAck`).
После `CommandAck { OK }` ждите `Stopped` своего объекта; `StopMovementObserved`
подтверждает только наблюдение исходящего `CannotMoveAnymore`, а
`PositionValidated` — лишь уточнение координат. Если после исходного
движения было более позднее ручное направление (`MoveToObserved` с
`synthetic = false`) или более поздняя команда движения, агент отклонит
`StopMovement` с `REJECTED` и не отправит кадр. Уже переданный клиентом, но
ещё не доставленный агенту ручной кадр может опередить отмену: это граница
гарантии. Повторная отмена с той же отметкой допустима, если более позднего
движения не было; для уже неподвижного персонажа отдельного подтверждения
остановки нет. `generation`/`object_id` не из текущего мира дают `REJECTED`,
отсутствие `InGame` — `NOT_READY`, нулевая отметка — `INVALID_REQUEST`.

* [03. Управляющий протокол](03-control-protocol.md) — точные поля кадров.
* [04. Модель мира](04-world-model.md) — как читать состояние.
* [05. Команды](05-commands.md) — что можно делать.
* [07. Ошибки и восстановление](07-errors-recovery.md) — что делать при
  отказах.
