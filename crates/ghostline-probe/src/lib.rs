//! Ядро тестового клиента `ghostline-probe`: разбор аргументов, наблюдение
//! потока `PacketIn`/`PacketOut` и формирование отчёта о прогоне.
//!
//! Крейт разделён так же, как адаптер: переносимое **ядро** (этот модуль)
//! тестируется на хосте, а работа с именованным пайпом Windows живёт в
//! [`pipe`]. Ядро не зависит от ОС, поэтому сценарий наблюдения проверяется
//! без клиента L2.
//!
//! В режиме `watch` probe **ничего не меняет в игре** (`INV-GL-24`): отправляет
//! только `Hello` для рукопожатия и периодический `Ping` для замера живости и
//! RTT, а всё остальное лишь читает и складывает в файл.
//!
//! # Один абсолютный дедлайн
//!
//! Наблюдение ограничено **одним** абсолютным временем окончания (дедлайн,
//! [`run_watch`]). И отправка кадра, и ожидание чтения получают этот дедлайн,
//! поэтому цикл не может «застрять» в блокирующей операции и перешагнуть
//! заданную длительность. Именно этот дефект — запрос 60 000 мс, а фактическое
//! время около 128 000 мс — зафиксирован прогоном 16576
//! (см. `docs/ghostline/07-diagnostics-and-signatures.md`). Следующее
//! пробуждение — ближайшее из дедлайна, срока очередного `Ping` и готовности
//! операции.

use ghostline_proto::{
    ABI_VERSION, ErrorCode, MAX_FRAME_LEN, Message, PROTOCOL_VERSION, SessionPhase, StreamKind,
};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// `ERROR_NO_DATA` от `ReadFile` в неблокирующем режиме пайпа: данных сейчас нет.
pub const ERROR_NO_DATA: i32 = 232;

/// `ERROR_BROKEN_PIPE` — канал закрыт другой стороной.
pub const ERROR_BROKEN_PIPE: i32 = 109;

/// `ERROR_PIPE_NOT_CONNECTED` — канал не подключён (тоже конец канала).
pub const ERROR_PIPE_NOT_CONNECTED: i32 = 233;

/// `ERROR_IO_PENDING` — overlapped-операция ещё не завершена.
pub const ERROR_IO_PENDING: i32 = 997;

/// Сколько последних пакетов держать для сводки.
pub const SAMPLE_CAPACITY: usize = 8;

/// Сколько байт от начала пакета показывать в сводке (в дамп пишутся все байты).
pub const SUMMARY_PREFIX_BYTES: usize = 24;

/// Режим работы probe. Пока реализован только наблюдательный `watch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Watch,
}

/// Параметры сценария автоматического входа.
///
/// Сценарий входа по пакетам.
///
/// Клиентские экраны входа локальны: человека всё равно нужно для ввода
/// сохранённого аккаунта, а подтверждение соглашения клиент отмечает кадром
/// `RequestServerList`. Дальше probe может вести вход сам, повторяя шаги
/// клиента с паузой: `RequestServerList`, `RequestServerLogin`,
/// `CharacterSelected`, затем резервный `EnterWorld`.
/// Сервер и слот задаются явно, потому что из кадров они ещё не выведены.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoLoginOptions {
    /// `serverId` для синтетического `RequestServerLogin`.
    pub server_id: u8,
    /// Слот персонажа для `CharacterSelected`.
    pub slot: u32,
    /// Отправлять `RequestServerLogin` самим probe.
    ///
    /// С `0.1.211` кадр уходит после паузы, а не сразу по `ServerList`:
    /// слишком ранний синтетический кадр клиент игнорирует (`0.1.207`). Пауза
    /// начинается с `initial_delay_ms` и удваивается на каждом повторном
    /// `ServerList` до `packet_delay_ms`.
    pub synthetic_server_login: bool,
    /// Просить адаптер вызвать клиентский `RequestServerLogin`.
    ///
    /// В отличие от синтетического кадра, клиент сам собирает `0x02` и после
    /// `PlayOk` открывает игровое соединение (`0.1.216`). `ip` и `port` берутся
    /// из расшифрованного `ServerList`.
    pub engine_server_login: bool,
    /// Отправлять `RequestServerList` самим probe, не дожидаясь клика
    /// соглашения.
    ///
    /// Отдельного события «экран соглашения готов» клиент не публикует, поэтому
    /// признаком служит ответ: `ServerList` приходит только на принятый кадр.
    /// Первая попытка ждёт `initial_delay_ms`; если ответа нет, кадр
    /// повторяется с удвоенной паузой. Если клиент получил список, но не
    /// отреагировал на выбор сервера, `0x05` запрашивается снова.
    pub synthetic_server_list: bool,
    /// Пауза перед первой попыткой каждого шага автовхода.
    ///
    /// Быстрой машине достаточно нескольких сотен миллисекунд: кадр уходит
    /// сразу после наблюдаемого события сервера. Если клиент не успел
    /// отрисовать экран, сервер отвечает повторным списком, и следующая
    /// попытка уходит с увеличенной паузой (см. [`Self::packet_delay_ms`]).
    pub initial_delay_ms: u64,
    /// Верхняя граница паузы и предел экспоненциального роста при повторах.
    ///
    /// `CharacterSelected` через 187 мс сервер отверг повторным списком
    /// (`0.1.208`), а кадр через 1.5 с принят (`0.1.209`). Поэтому повторы
    /// удваивают паузу, пока она не достигнет этого предела; на медленной
    /// машине запас остаётся 5 с.
    pub packet_delay_ms: u64,
}

impl Default for AutoLoginOptions {
    fn default() -> Self {
        Self {
            server_id: 1,
            slot: 1,
            synthetic_server_login: false,
            engine_server_login: false,
            synthetic_server_list: false,
            initial_delay_ms: 500,
            packet_delay_ms: 5000,
        }
    }
}

/// Разобранные аргументы командной строки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub command: Command,
    pub pid: u32,
    pub dump: PathBuf,
    /// Ограничение по времени; `None` — до закрытия канала.
    pub duration_ms: Option<u64>,
    /// Остановиться после стольких пакетов `PacketIn`+`PacketOut`; `None` — без предела.
    pub max_packets: Option<u64>,
    /// Интервал `Ping`; `0` — не пинговать.
    pub ping_ms: u64,
    /// Печатать итоговую сводку как JSON.
    pub json: bool,
    /// Идентификатор прогона, связанный с именами журнала и дампа.
    ///
    /// Задаётся пусковым сценарием (`--run-id <id>`), попадает в дамп, сводку и
    /// JSON, чтобы артефакты одного запуска связывались между собой (шаг 4.3
    /// плана 12). `None` — идентификатор не передан (ручной запуск).
    pub run_id: Option<String>,
    /// Включать сырые байты (`hex=`) в дамп и префиксы в сводку.
    ///
    /// **По умолчанию сырые байты пишутся для обоих потоков.** Дампы содержат
    /// реквизиты входа и ключи сессии, поэтому не публикуются и не попадают в
    /// репозиторий. Отключается флагом `--no-raw` — тогда остаются только
    /// метаданные: время, направление, флаг и длина.
    pub raw: bool,
    /// Кадр для однократной отправки `SendPacket`.
    ///
    /// Нужен для обязательного эхо-теста (`03` §7.3): probe отправляет те же
    /// байты, что клиент уже отправил сам, и по синтетическому `PacketOut` и
    /// ответу сервера подтверждает путь отправки. Стадия ожидания зависит от
    /// [`Self::send_stream`]: `Game` ждёт `InGame`, `Login` — вход до списка
    /// персонажей. `None` — режим только наблюдения (в игру ничего не уходит).
    pub send_hex: Option<Vec<u8>>,
    /// Соединение для `send_hex`: игровое (`InGame`) или авторизационное
    /// (`Login`). Задаётся `--send-stream login|game`, по умолчанию `Game`.
    pub send_stream: StreamKind,
    /// Сценарий автоматического входа после `LoginOk`; `None` — выключен.
    pub auto_login: Option<AutoLoginOptions>,
    /// Логин для клиентского `RequestAuthLogin` при автовходе.
    ///
    /// `None` или пустая строка — экран входа остаётся человеку.
    pub auto_login_user: Option<String>,
    /// Пароль для клиентского `RequestAuthLogin`.
    ///
    /// Передаётся только для ручных прогонов: лаунчер использует
    /// [`Self::auto_login_password_env`], чтобы пароль не попадал в командную
    /// строку процесса.
    pub auto_login_password: Option<String>,
    /// Имя переменной окружения с паролем автовхода.
    ///
    /// Так пароль не виден в списке процессов и не пишется в журнал запуска.
    /// Значение аргумента `--auto-login-password` имеет приоритет.
    pub auto_login_password_env: Option<String>,
    /// Третий параметр `RequestAuthLogin`: тип входа сохранённого аккаунта.
    pub auto_login_type: u32,
}

impl Options {
    /// Путь дампа по умолчанию, если `--dump` не задан.
    pub fn default_dump(pid: u32) -> PathBuf {
        PathBuf::from(format!("ghostline-watch-{pid}.log"))
    }

    /// Пароль автовхода: явный аргумент важнее переменной окружения.
    ///
    /// Лаунчер передаёт пароль переменной окружения, поэтому он не попадает в
    /// командную строку и журнал запуска. `--auto-login-password` остаётся для
    /// ручных прогонов.
    pub fn auto_login_password_value(&self) -> Option<String> {
        if let Some(password) = &self.auto_login_password {
            return Some(password.clone());
        }
        let name = self.auto_login_password_env.as_deref()?;
        std::env::var(name).ok()
    }
}

/// `RequestKeyMapping`/подтверждение раскладки целевой сборки перед EnterWorld.
const REQUEST_KEY_MAPPING: &[u8] = &[0x05, 0x00, 0xd0, 0x08, 0x00];

/// Сколько ждать клиентский `EnterWorld` после `CharSelected`, прежде чем
/// отправить вход в мир самостоятельно. Клиент делает это за десятки
/// миллисекунд (прогон `0.1.204` runB: 148 мс, `0.1.209`: 781 мс), но запас
/// держим как у остальных шагов: на медленной машине клиент успевает
/// загрузиться, а дубль кадра не уходит.
const ENTER_WORLD_FALLBACK: Duration = Duration::from_millis(5000);

/// Сколько раз повторять `CharacterSelected`, если сервер вместо
/// `CharSelected` присылает список персонажей снова.
///
/// Паузы растут: 0.5, 1, 2 и 4 с. Первая попытка быстрая, а медленный клиент
/// получает ещё несколько шансов; после четвёртой отправка прекращается.
const MAX_CHARACTER_SELECT_ATTEMPTS: u8 = 4;

/// Сколько раз отправлять `RequestServerLogin` на повторные `ServerList`.
/// Клиент может не принять первый запрос, пока дорисовывает экран списка.
const MAX_SERVER_LOGIN_ATTEMPTS: u8 = 4;

/// Сколько раз отправлять синтетический `RequestServerList`, если сервер не
/// ответил списком. Отсутствие ответа означает, что экран соглашения ещё не
/// готов принять кадр; повтор идёт с удвоенной паузой.
const MAX_SERVER_LIST_ATTEMPTS: u8 = 4;

/// `EnterWorld` целевой сборки (`Engine.dll` SHA-256 `508974c7…232d`).
///
/// Первые 17 байт и блок в середине постоянны между сессиями (сверены прогоны
/// `0.1.204` runB и `0.1.205` runA), поэтому кадр можно повторять. Для другой
/// сборки блок нужно снять заново: сервер сверяет его с клиентом.
const ENTER_WORLD_TARGET_BUILD: &[u8] = &[
    0x6b, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0xc9, 0xbc, 0xf2, 0xa7, 0x66, 0x5a, 0x0b, 0x98, 0x36, 0xa5, 0xbd, 0x89, 0xed,
    0x7f, 0xe4, 0xd7, 0x6b, 0x49, 0xe2, 0x9f, 0xef, 0x76, 0xeb, 0xce, 0xa3, 0xfa, 0xf4, 0xbf, 0x0c,
    0x64, 0xa3, 0xb4, 0xa4, 0xce, 0xdc, 0xc6, 0x08, 0x3e, 0x6e, 0xea, 0x45, 0xca, 0xd3, 0xfe, 0x88,
    0x13, 0x87, 0xb8, 0x06, 0x2c, 0x96, 0xf0, 0x9b, 0x1e, 0x8e, 0xbc, 0xc6, 0x9b, 0x98, 0xc8, 0x63,
    0x16, 0xcf, 0xd0, 0x29, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Один шаг сценария автовхода.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AutoLoginFrame {
    /// Готовый кадр игрового протокола: probe отправляет его сам.
    SendPacket { stream: StreamKind, raw: Vec<u8> },
    /// Запрос адаптеру вызвать клиентский `RequestServerLogin`.
    ///
    /// Кадр `0x02` тогда собирает и отправляет сам клиент, а игровое
    /// соединение открывается по его собственному `PlayOk` (`0.1.216`).
    ServerLogin { server_id: u32, ip: u32, port: u32 },
    /// Запрос адаптеру вызвать клиентский `RequestAuthLogin`.
    ///
    /// Метод сам копирует реквизиты, разрешает auth-сервер, открывает
    /// соединение и запускает GameGuard, поэтому вход начинается без человека.
    AuthLogin {
        user: String,
        password: String,
        login_type: u32,
    },
}

/// Отложенный кадр автовхода и момент, когда его отправить.
#[derive(Debug, Clone)]
struct PendingFrame {
    due: Instant,
    frame: AutoLoginFrame,
}

/// Состояние сценария входа после `LoginOk`.
///
/// Каждый шаг запускается наблюдаемым кадром, но уходит не сразу: первая
/// попытка ждёт `initial_delay_ms`, повтор после отказа — вдвое дольше, до
/// `packet_delay_ms`. Клиентские экраны и игровое соединение успевают
/// подготовиться, а быстрая машина не платит фиксированные 5 с. Ранний
/// `CharacterSelected` сервер отверг (`0.1.208`), кадр после паузы принят
/// (`0.1.209`). Если человек опередил probe и отправил шаг сам, отложенный
/// кадр отменяется, чтобы не дублировать запрос.
#[derive(Debug, Clone)]
struct AutoLogin {
    opts: AutoLoginOptions,
    login_ids: Option<(u32, u32)>,
    /// Клиент сам отправил `RequestServerList` после локального соглашения.
    client_requested_server_list: bool,
    /// Сколько раз probe отправлял синтетический `RequestServerList`.
    server_list_attempts: u8,
    /// Сколько раз probe отправлял `RequestServerLogin` в ответ на списки.
    server_login_attempts: u8,
    /// Когда ушёл последний клиентский `RequestServerLogin`.
    ///
    /// Клиент отвечает своим `0x02` внутри вызова. Если ответа и игровых
    /// кадров нет, экран не принял список и `0x05` повторяется.
    server_login_sent_at: Option<Instant>,
    /// Человек сам выбрал сервер: синтетический запрос больше не нужен.
    client_selected_server: bool,
    selected_character: bool,
    /// Один отложенный кадр: шаги сценария последовательны и не накладываются.
    pending: Option<PendingFrame>,
    /// Сколько раз отправляли `CharacterSelected`. Повтор после отвергнутого
    /// выбора ограничен, чтобы не зацикливаться на недоступном персонаже.
    character_select_attempts: u8,
    /// Когда пришёл `CharSelected`: от этой точки отсчитывается резервный
    /// вход, если клиент не отправил `EnterWorld` сам.
    char_selected_at: Option<Instant>,
    sent_enter_world: bool,
    entered_world: bool,
}

impl AutoLogin {
    fn new(opts: AutoLoginOptions) -> Self {
        Self {
            opts,
            login_ids: None,
            client_requested_server_list: false,
            server_list_attempts: 0,
            server_login_attempts: 0,
            server_login_sent_at: None,
            client_selected_server: false,
            selected_character: false,
            pending: None,
            character_select_attempts: 0,
            char_selected_at: None,
            sent_enter_world: false,
            entered_world: false,
        }
    }

    /// Планирует повтор шага с экспоненциальной паузой.
    ///
    /// Номер попытки начинается с единицы: пауза равна `initial_delay_ms`,
    /// затем удваивается на каждом повторе, пока не достигнет
    /// [`AutoLoginOptions::packet_delay_ms`]. Медленный клиент получает больше
    /// времени, быстрый не ждёт фиксированные 5 с на первой попытке.
    fn schedule_retry(&mut self, attempt: u8, frame: AutoLoginFrame) {
        self.schedule_after(self.retry_delay_ms(attempt), frame);
    }

    fn schedule_after(&mut self, delay_ms: u64, frame: AutoLoginFrame) {
        self.pending = Some(PendingFrame {
            due: Instant::now() + Duration::from_millis(delay_ms),
            frame,
        });
    }

    /// Пауза перед попыткой `attempt` (нумерация с единицы).
    fn retry_delay_ms(&self, attempt: u8) -> u64 {
        let shift = attempt.saturating_sub(1).min(6);
        self.opts
            .initial_delay_ms
            .saturating_mul(1u64 << shift)
            .min(self.opts.packet_delay_ms)
    }

    /// Планирует автоматический вход через клиентский `RequestAuthLogin`.
    ///
    /// Выполняется первым шагом сценария без паузы: готовность клиента
    /// проверяет адаптер (живой `UNetworkHandler` и главное окно), поэтому
    /// фиксированное ожидание экрана входа больше не нужно.
    fn schedule_auth_login(&mut self, user: &str, password: &str, login_type: u32) {
        self.schedule_after(
            0,
            AutoLoginFrame::AuthLogin {
                user: user.to_owned(),
                password: password.to_owned(),
                login_type,
            },
        );
    }

    fn pending_opcode(&self) -> Option<u8> {
        self.pending
            .as_ref()
            .and_then(|pending| match &pending.frame {
                AutoLoginFrame::SendPacket { raw, .. } => ghostline_proto::packet_opcode(raw),
                AutoLoginFrame::ServerLogin { .. } => None,
                AutoLoginFrame::AuthLogin { .. } => None,
            })
    }

    /// Отменяет отложенный кадр с указанным опкодом.
    fn cancel_pending(&mut self, opcode: u8) {
        if self.pending_opcode() == Some(opcode) {
            self.pending = None;
        }
    }

    /// Отменяет отложенный запрос клиентского `ServerLogin`.
    ///
    /// Клиент мог выбрать сервер сам раньше нашей паузы; второй запрос
    /// не нужен и мог бы выбрать сервер дважды.
    fn cancel_pending_server_login(&mut self) {
        if matches!(
            self.pending.as_ref().map(|pending| &pending.frame),
            Some(AutoLoginFrame::ServerLogin { .. })
        ) {
            self.pending = None;
        }
    }

    /// Отменяет отложенный автоматический вход.
    ///
    /// Клиент уже отправил `AuthLogin 0x00` сам (человек успел войти), поэтому
    /// второй вызов `RequestAuthLogin` только продублировал бы соединение.
    fn cancel_pending_auth_login(&mut self) {
        if matches!(
            self.pending.as_ref().map(|pending| &pending.frame),
            Some(AutoLoginFrame::AuthLogin { .. })
        ) {
            self.pending = None;
        }
    }

    /// Возвращает кадры, которые нужно отправить в ответ на наблюдаемый пакет.
    fn on_packet(&mut self, stream: StreamKind, pkt_flags: u8, raw: &[u8]) -> Vec<AutoLoginFrame> {
        if pkt_flags & ghostline_proto::PKT_DECRYPTED == 0 {
            return Vec::new();
        }
        let Some(opcode) = ghostline_proto::packet_opcode(raw) else {
            return Vec::new();
        };
        // Любой игровой кадр означает, что клиент открыл соединение и принял
        // выбор сервера: повторять список больше не нужно.
        if stream == StreamKind::Game {
            self.server_login_sent_at = None;
        }
        match (stream, opcode) {
            (StreamKind::Login, 0x03) => self.on_login_ok(raw),
            (StreamKind::Login, 0x04) => self.on_server_list(raw),
            (StreamKind::Game, 0x13) => self.on_char_selection_info(),
            (StreamKind::Game, 0x15) => self.on_char_selected(),
            _ => Vec::new(),
        }
    }

    fn on_login_ok(&mut self, raw: &[u8]) -> Vec<AutoLoginFrame> {
        if self.login_ids.is_some() || raw.len() < 11 {
            return Vec::new();
        }
        let id1 = u32::from_le_bytes([raw[3], raw[4], raw[5], raw[6]]);
        let id2 = u32::from_le_bytes([raw[7], raw[8], raw[9], raw[10]]);
        self.login_ids = Some((id1, id2));
        // Обычно `RequestServerList` отправляет клиент после локального экрана
        // соглашения. Экспериментальный режим шлёт его сам probe.
        //
        // Готовность экрана соглашения защищённый UI отдельным событием не
        // публикует, поэтому признаком служит ответ сервера: `ServerList`
        // приходит только на принятый кадр. Первая попытка уходит через
        // `initial_delay_ms`; если ответа нет, кадр повторяется с удвоенной
        // паузой, пока не будет подтверждён.
        if self.opts.synthetic_server_list {
            self.schedule_retry(
                1,
                AutoLoginFrame::SendPacket {
                    stream: StreamKind::Login,
                    raw: login_request_frame(0x05, (id1, id2), self.opts.server_id),
                },
            );
        }
        Vec::new()
    }

    /// Планирует повтор синтетического `RequestServerList` после отправки.
    ///
    /// Сервер отвечает `ServerList` только на принятый кадр. Тишина означает,
    /// что экран ещё не готов; повтор с удвоенной паузой даёт ему время, не
    /// вводя фиксированные 5 с на успешном пути.
    fn note_server_list_sent(&mut self) {
        if !self.opts.synthetic_server_list || self.client_requested_server_list {
            return;
        }
        self.server_list_attempts += 1;
        if self.server_list_attempts >= MAX_SERVER_LIST_ATTEMPTS {
            return;
        }
        let Some(ids) = self.login_ids else {
            return;
        };
        // Номер следующей попытки: пауза удваивается относительно предыдущей.
        self.schedule_retry(
            self.server_list_attempts.saturating_add(1),
            AutoLoginFrame::SendPacket {
                stream: StreamKind::Login,
                raw: login_request_frame(0x05, ids, self.opts.server_id),
            },
        );
    }

    /// Адаптер отправил запрос клиентского `RequestServerLogin`.
    ///
    /// Клиент отвечает собственным `0x02` прямо в вызове. Если ответа нет,
    /// список серверов не был принят клиентом, и `RequestServerList`
    /// повторяется ([`Self::arm_recovery_if_due`]).
    fn note_server_login_sent(&mut self) {
        if !self.opts.synthetic_server_list || self.client_selected_server {
            return;
        }
        self.server_login_sent_at = Some(Instant::now());
    }

    /// Клиент отправил `RequestServerList 0x05`, то есть соглашение уже
    /// подтверждено. С этого момента можно выбирать сервер пакетом.
    fn note_client_request_server_list(&mut self) -> bool {
        if self.client_requested_server_list || self.login_ids.is_none() {
            return false;
        }
        self.client_requested_server_list = true;
        // Клиент запросил список сам: отложенный синтетический `0x05` не нужен,
        // а ожидание реакции на выбор сервера снимается.
        self.server_login_sent_at = None;
        self.cancel_pending(0x05);
        true
    }

    fn on_server_list(&mut self, raw: &[u8]) -> Vec<AutoLoginFrame> {
        // Любой отложенный login-кадр устарел: сервер уже ответил списком.
        self.cancel_pending(0x05);
        self.cancel_pending(0x02);
        if self.client_selected_server {
            return Vec::new();
        }
        // Список приходит только в ответ на `RequestServerList`. Если его не
        // было ни от клиента, ни от probe, кадр не отвечаем.
        if !self.client_requested_server_list && !self.opts.synthetic_server_list {
            return Vec::new();
        }
        if self.server_login_attempts >= MAX_SERVER_LOGIN_ATTEMPTS {
            return Vec::new();
        }
        // Клиентский вызов сам откроет игровое соединение, поэтому он
        // предпочтительнее синтетического кадра, который клиент игнорирует.
        if self.opts.engine_server_login {
            let Some(entry) = server_list_entry(raw, self.opts.server_id) else {
                return Vec::new();
            };
            // Каждый `ServerList` — повод выбрать сервер. Повтор означает, что
            // предыдущий запрос не дошёл, поэтому пробуем снова с увеличенной
            // паузой: быстрый клиент отвечает на первую попытку, медленный
            // получает запас на отрисовку списка.
            self.server_login_attempts += 1;
            self.schedule_retry(
                self.server_login_attempts,
                AutoLoginFrame::ServerLogin {
                    server_id: entry.id,
                    ip: entry.ip,
                    port: entry.port,
                },
            );
            return Vec::new();
        }
        if !self.opts.synthetic_server_login {
            return Vec::new();
        }
        let Some(ids) = self.login_ids else {
            return Vec::new();
        };
        // Каждый `ServerList` — повод выбрать сервер. Повтор означает, что
        // предыдущая попытка не дошла (например, клиент ещё был на экране
        // соглашения), поэтому пробуем снова с увеличенной паузой.
        self.server_login_attempts += 1;
        self.schedule_retry(
            self.server_login_attempts,
            AutoLoginFrame::SendPacket {
                stream: StreamKind::Login,
                raw: login_request_frame(0x02, ids, self.opts.server_id),
            },
        );
        Vec::new()
    }

    /// Клиент сам отправил `RequestServerLogin 0x02`, то есть человек выбрал
    /// сервер в окне списка. Синтетический запрос больше не нужен.
    fn note_client_request_server_login(&mut self) -> bool {
        if self.client_selected_server {
            return false;
        }
        self.client_selected_server = true;
        self.server_login_sent_at = None;
        self.cancel_pending(0x02);
        self.cancel_pending_server_login();
        true
    }

    /// Клиент сам отправил `CharacterSelected 0x0d`: человек успел выбрать
    /// персонажа до истечения задержки. Ручной выбор отменяет отложенную
    /// отправку, иначе сервер получил бы два подряд выбора.
    fn note_client_character_selected(&mut self) -> bool {
        if self.pending_opcode() == Some(0x0d) {
            self.cancel_pending(0x0d);
            self.selected_character = true;
            self.character_select_attempts = MAX_CHARACTER_SELECT_ATTEMPTS;
            return true;
        }
        if self.selected_character {
            return false;
        }
        self.selected_character = true;
        self.character_select_attempts = MAX_CHARACTER_SELECT_ATTEMPTS;
        true
    }

    fn on_char_selection_info(&mut self) -> Vec<AutoLoginFrame> {
        // Повторный список после отправленного выбора — сервер не принял
        // персонажа. Планируем ещё одну попытку, пока не исчерпан лимит.
        let repeated = self.character_select_attempts > 0 && self.char_selected_at.is_none();
        if self.selected_character && !repeated {
            return Vec::new();
        }
        if repeated && self.character_select_attempts >= MAX_CHARACTER_SELECT_ATTEMPTS {
            return Vec::new();
        }
        self.character_select_attempts += 1;
        self.selected_character = true;
        // Первая попытка — короткая пауза; повтор после отвергнутого кадра
        // удваивает её. Раннее отправление 0.1.208 (187 мс) сервер отверг, а
        // среди повторов находится пауза, при которой кадр принят, как в
        // прогоне 0.1.209 (1.5 с).
        self.schedule_retry(
            self.character_select_attempts,
            AutoLoginFrame::SendPacket {
                stream: StreamKind::Game,
                raw: character_selected_frame(self.opts.slot),
            },
        );
        Vec::new()
    }

    /// Пауза, после которой клиент обязан был ответить на `RequestServerLogin`.
    ///
    /// Клиент отправляет `0x02` прямо в вызове, поэтому запас нужен только на
    /// медленной машине. Значение растёт вместе с остальными повторами.
    fn recovery_timeout_ms(&self) -> u64 {
        self.retry_delay_ms(self.server_login_attempts.max(1))
    }

    /// Готовит повтор списка серверов, если клиент не принял предыдущий.
    ///
    /// Признак готовности экрана — реакция самого клиента: после
    /// `RequestServerLogin` он сразу отправляет `0x02` и открывает игровое
    /// соединение. Если ни ответа, ни игровых кадров нет, значит, экран ещё не
    /// был готов принять список; `RequestServerList` повторяется в пределах
    /// [`MAX_SERVER_LIST_ATTEMPTS`].
    fn arm_recovery_if_due(&mut self, now: Instant) {
        if self.pending.is_some() || self.client_selected_server || self.entered_world {
            return;
        }
        let Some(sent_at) = self.server_login_sent_at else {
            return;
        };
        if now.duration_since(sent_at) < Duration::from_millis(self.recovery_timeout_ms()) {
            return;
        }
        self.server_login_sent_at = None;
        if !self.opts.synthetic_server_list
            || self.client_requested_server_list
            || self.server_list_attempts >= MAX_SERVER_LIST_ATTEMPTS
        {
            return;
        }
        let Some(ids) = self.login_ids else {
            return;
        };
        // Повтор идёт тем же путём, что и первые попытки: после отправки
        // `note_server_list_sent` снова ждёт подтверждение и планирует
        // следующий повтор.
        self.schedule_retry(
            self.server_list_attempts.saturating_add(1),
            AutoLoginFrame::SendPacket {
                stream: StreamKind::Login,
                raw: login_request_frame(0x05, ids, self.opts.server_id),
            },
        );
    }

    /// Отдаёт отложенный кадр, когда истекла пауза сценария.
    fn frames_if_due(&mut self, now: Instant) -> Vec<AutoLoginFrame> {
        self.arm_recovery_if_due(now);
        let Some(pending) = self.pending.as_ref() else {
            return Vec::new();
        };
        if now < pending.due {
            return Vec::new();
        }
        let pending = self
            .pending
            .take()
            .expect("отложенный кадр только что проверен");
        vec![pending.frame]
    }

    /// Когда будить цикл наблюдения ради отложенного кадра.
    fn next_pending_at(&self) -> Option<Instant> {
        let pending = self.pending.as_ref().map(|pending| pending.due);
        let recovery = self
            .server_login_sent_at
            .map(|sent_at| sent_at + Duration::from_millis(self.recovery_timeout_ms()));
        match (pending, recovery) {
            (Some(pending), Some(recovery)) => Some(pending.min(recovery)),
            (pending, recovery) => pending.or(recovery),
        }
    }

    /// Сервер прислал список персонажей повторно после отправленного выбора:
    /// значит, `CharacterSelected` не принят.
    fn character_selection_rejected(&self) -> bool {
        self.character_select_attempts > 0 && self.char_selected_at.is_none()
    }

    fn on_char_selected(&mut self) -> Vec<AutoLoginFrame> {
        // Отложенная попытка больше не нужна: сервер принял выбор.
        self.cancel_pending(0x0d);
        // После `CharSelected` клиент сам отправляет `0xD0 0x0008` и
        // `EnterWorld`: это его штатный переход к загрузке мира. Дублировать
        // кадры нельзя — сервер получил бы два входа. Если клиент не успел за
        // отведённое время, `run_watch` отправит их резервным путём.
        if self.char_selected_at.is_none() {
            self.char_selected_at = Some(Instant::now());
        }
        Vec::new()
    }

    /// Резервный вход в мир, если клиент не отправил его сам за отведённое
    /// время после `CharSelected`.
    fn fallback_frames_if_due(&mut self, now: Instant) -> Vec<AutoLoginFrame> {
        let Some(at) = self.char_selected_at else {
            return Vec::new();
        };
        if now.duration_since(at) < ENTER_WORLD_FALLBACK {
            return Vec::new();
        }
        self.fallback_frames()
    }

    /// Резервный вход в мир, если клиент не отправил `EnterWorld` сам.
    fn fallback_frames(&mut self) -> Vec<AutoLoginFrame> {
        if !self.selected_character || self.sent_enter_world {
            return Vec::new();
        }
        self.sent_enter_world = true;
        vec![
            AutoLoginFrame::SendPacket {
                stream: StreamKind::Game,
                raw: REQUEST_KEY_MAPPING.to_vec(),
            },
            AutoLoginFrame::SendPacket {
                stream: StreamKind::Game,
                raw: ENTER_WORLD_TARGET_BUILD.to_vec(),
            },
        ]
    }

    /// Отмечает клиентский `EnterWorld` (`0x03`) после нашего `CharacterSelected`.
    fn note_client_enter_world(&mut self) -> bool {
        if !self.selected_character || self.sent_enter_world {
            return false;
        }
        self.sent_enter_world = true;
        true
    }

    /// Первый игровой кадр после `EnterWorld` подтверждает вход в мир.
    fn confirm_world(&mut self, stream: StreamKind) -> bool {
        if self.sent_enter_world && !self.entered_world && stream == StreamKind::Game {
            self.entered_world = true;
            return true;
        }
        false
    }
}

/// Текст шага сценария для отчёта: по кадру видно, на какое событие сервера
/// probe ответил.
/// `PacketOut`, который отправил сам человек.
///
/// Адаптер публикует собственные `SendPacket` тем же потоком `PacketOut`, но
/// помечает их [`ghostline_proto::PKT_SYNTHETIC`]. Без этой проверки probe
/// принял бы свой `RequestServerList` за клик и записал ложное событие.
fn is_client_packet(pkt_flags: u8) -> bool {
    pkt_flags & ghostline_proto::PKT_DECRYPTED != 0
        && pkt_flags & ghostline_proto::PKT_SYNTHETIC == 0
}

fn auto_login_event(
    tick_ms: u64,
    stream: StreamKind,
    opcode: Option<u8>,
    opts: &AutoLoginOptions,
) -> String {
    match (stream, opcode) {
        (StreamKind::Login, Some(0x05)) => {
            format!("t={tick_ms} LoginOk -> RequestServerList")
        }
        (StreamKind::Login, Some(0x02)) => format!(
            "t={tick_ms} ServerList -> RequestServerLogin(server={})",
            opts.server_id
        ),
        (StreamKind::Game, Some(0x0d)) => format!(
            "t={tick_ms} CharSelectionInfo -> CharacterSelected(slot={})",
            opts.slot
        ),
        (StreamKind::Game, Some(0xd0)) => {
            format!("t={tick_ms} fallback -> 0xD0 0x0008")
        }
        (StreamKind::Game, Some(0x03)) => {
            format!("t={tick_ms} fallback -> EnterWorld")
        }
        _ => format!("t={tick_ms} sent stream={stream:?} opcode={opcode:?}"),
    }
}

/// `RequestServerList` (`0x05`) или `RequestServerLogin` (`0x02`):
/// длина, опкод, два `loginOkId`, `serverId`.
fn login_request_frame(opcode: u8, ids: (u32, u32), server_id: u8) -> Vec<u8> {
    let mut raw = Vec::with_capacity(12);
    raw.extend_from_slice(&12u16.to_le_bytes());
    raw.push(opcode);
    raw.extend_from_slice(&ids.0.to_le_bytes());
    raw.extend_from_slice(&ids.1.to_le_bytes());
    raw.push(server_id);
    raw
}

/// Запись списка серверов, нужная клиентскому `RequestServerLogin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ServerListEntry {
    id: u32,
    ip: u32,
    port: u32,
}

/// Заголовок `ServerList`: `len:2`, `opcode:1`, `count:1`, `unknown:1`.
const SERVER_LIST_HEADER_LEN: usize = 5;
/// Размер одной записи `ServerList` в целевой сборке.
///
/// Проверено на живом кадре `0.1.215` (`count=11`, длина `0xf2`): `id:1`,
/// `ip:4`, `port:4`, затем 12 байт сведений о сервере (загрузка, максимум и
/// служебные поля). Для входа нужны только первые девять.
const SERVER_LIST_ENTRY_LEN: usize = 21;

/// Находит запись выбранного сервера в расшифрованном `ServerList` (`0x04`).
///
/// `ip` и `port` возвращаются как есть, без преобразования порядка байт:
/// `RequestServerLogin` получает ровно те значения, которые лежат в кадре.
fn server_list_entry(raw: &[u8], server_id: u8) -> Option<ServerListEntry> {
    if raw.len() < SERVER_LIST_HEADER_LEN || raw[2] != 0x04 {
        return None;
    }
    let count = raw[3] as usize;
    if raw.len() < SERVER_LIST_HEADER_LEN + count * SERVER_LIST_ENTRY_LEN {
        return None;
    }
    for index in 0..count {
        let base = SERVER_LIST_HEADER_LEN + index * SERVER_LIST_ENTRY_LEN;
        let id = raw[base] as u32;
        if id != u32::from(server_id) {
            continue;
        }
        return Some(ServerListEntry {
            id,
            ip: u32::from_le_bytes([raw[base + 1], raw[base + 2], raw[base + 3], raw[base + 4]]),
            port: u32::from_le_bytes([raw[base + 5], raw[base + 6], raw[base + 7], raw[base + 8]]),
        });
    }
    None
}

/// `CharacterSelected 0x0d`: длина, опкод, слот, 14 нулевых байт.
fn character_selected_frame(slot: u32) -> Vec<u8> {
    let mut raw = vec![0u8; 21];
    raw[0..2].copy_from_slice(&21u16.to_le_bytes());
    raw[2] = 0x0d;
    raw[3..7].copy_from_slice(&slot.to_le_bytes());
    raw
}

/// Разбирает строку hex-байтов, допуская пробелы, `:` и `-` как разделители.
///
/// Используется `--send-hex`: человек копирует байты кадра из дампа, и формат
/// копии не должен требовать ручной чистки.
fn parse_hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    let mut digits = Vec::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_ascii_whitespace() || ch == ':' || ch == '-' {
            continue;
        }
        let digit = ch
            .to_digit(16)
            .ok_or_else(|| format!("--send-hex: не hex-цифра: {ch}"))?;
        digits.push(digit as u8);
    }
    if digits.is_empty() {
        return Err("--send-hex requires a value".to_owned());
    }
    if digits.len() % 2 != 0 {
        return Err("--send-hex requires an even number of hex digits".to_owned());
    }
    Ok(digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| (pair[0] << 4) | pair[1])
        .collect())
}

/// Разбирает аргументы после имени программы.
///
/// Формат: `ghostline-probe watch --pid <PID> [--dump <file>] [--duration-ms <MS>]
/// [--max-packets <N>] [--ping-ms <MS>] [--send-hex <HEX>] [--json]`.
pub fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut iter = args.iter();
    let command = match iter.next().map(String::as_str) {
        Some("watch") => Command::Watch,
        Some(other) => return Err(format!("unknown command: {other}")),
        None => return Err("missing command (expected `watch`)".to_owned()),
    };

    let mut pid: Option<u32> = None;
    let mut dump: Option<PathBuf> = None;
    let mut duration_ms: Option<u64> = None;
    let mut max_packets: Option<u64> = None;
    let mut ping_ms: u64 = 1000;
    let mut json = false;
    let mut raw = true;
    let mut run_id: Option<String> = None;
    let mut send_hex: Option<Vec<u8>> = None;
    let mut send_stream = StreamKind::Game;
    let mut auto_login_enabled = false;
    let mut auto_login = AutoLoginOptions::default();
    let mut auto_login_user: Option<String> = None;
    let mut auto_login_password: Option<String> = None;
    let mut auto_login_password_env: Option<String> = None;
    let mut auto_login_type: u32 = 0;

    let rest: Vec<&String> = iter.collect();
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            "--raw" => raw = true,
            "--no-raw" => raw = false,
            "--run-id" => {
                i += 1;
                let val = rest.get(i).ok_or("--run-id requires a value")?;
                if val.is_empty() || val.starts_with("--") {
                    return Err("--run-id requires a value".to_owned());
                }
                run_id = Some((*val).clone());
            }
            "--pid" => {
                i += 1;
                let val = rest.get(i).ok_or("--pid requires a value")?;
                let parsed: u32 = val.parse().map_err(|_| format!("invalid --pid: {val}"))?;
                if parsed == 0 {
                    return Err("--pid must be > 0".to_owned());
                }
                pid = Some(parsed);
            }
            "--dump" => {
                i += 1;
                let val = rest.get(i).ok_or("--dump requires a value")?;
                if val.is_empty() || val.starts_with("--") {
                    return Err("--dump requires a path".to_owned());
                }
                dump = Some(PathBuf::from(val.as_str()));
            }
            "--duration-ms" => {
                i += 1;
                let val = rest.get(i).ok_or("--duration-ms requires a value")?;
                let parsed: u64 = val
                    .parse()
                    .map_err(|_| format!("invalid --duration-ms: {val}"))?;
                if parsed == 0 {
                    return Err("--duration-ms must be > 0".to_owned());
                }
                duration_ms = Some(parsed);
            }
            "--max-packets" => {
                i += 1;
                let val = rest.get(i).ok_or("--max-packets requires a value")?;
                let parsed: u64 = val
                    .parse()
                    .map_err(|_| format!("invalid --max-packets: {val}"))?;
                if parsed == 0 {
                    return Err("--max-packets must be > 0".to_owned());
                }
                max_packets = Some(parsed);
            }
            "--ping-ms" => {
                i += 1;
                let val = rest.get(i).ok_or("--ping-ms requires a value")?;
                ping_ms = val
                    .parse()
                    .map_err(|_| format!("invalid --ping-ms: {val}"))?;
            }
            "--send-hex" => {
                i += 1;
                let val = rest.get(i).ok_or("--send-hex requires a value")?;
                if val.starts_with("--") {
                    return Err("--send-hex requires a value".to_owned());
                }
                send_hex = Some(parse_hex_bytes(val)?);
            }
            "--send-stream" => {
                i += 1;
                let val = rest.get(i).ok_or("--send-stream requires a value")?;
                send_stream = match val.as_str() {
                    "game" => StreamKind::Game,
                    "login" => StreamKind::Login,
                    other => return Err(format!("invalid --send-stream: {other}")),
                };
            }
            "--auto-login" => auto_login_enabled = true,
            "--auto-login-server" => {
                i += 1;
                let val = rest.get(i).ok_or("--auto-login-server requires a value")?;
                auto_login.server_id = val
                    .parse()
                    .map_err(|_| format!("invalid --auto-login-server: {val}"))?;
            }
            "--auto-login-slot" => {
                i += 1;
                let val = rest.get(i).ok_or("--auto-login-slot requires a value")?;
                auto_login.slot = val
                    .parse()
                    .map_err(|_| format!("invalid --auto-login-slot: {val}"))?;
            }
            "--auto-login-synthetic-server-login" => {
                auto_login.synthetic_server_login = true;
            }
            "--auto-login-engine-server-login" => {
                auto_login.engine_server_login = true;
            }
            "--auto-login-synthetic-server-list" => {
                auto_login.synthetic_server_list = true;
            }
            "--auto-login-user" => {
                i += 1;
                let val = rest.get(i).ok_or("--auto-login-user requires a value")?;
                auto_login_user = Some((*val).clone());
            }
            "--auto-login-password" => {
                i += 1;
                let val = rest
                    .get(i)
                    .ok_or("--auto-login-password requires a value")?;
                auto_login_password = Some((*val).clone());
            }
            "--auto-login-password-env" => {
                i += 1;
                let val = rest
                    .get(i)
                    .ok_or("--auto-login-password-env requires a name")?;
                auto_login_password_env = Some((*val).clone());
            }
            "--auto-login-type" => {
                i += 1;
                let val = rest.get(i).ok_or("--auto-login-type requires a value")?;
                auto_login_type = val
                    .parse()
                    .map_err(|_| format!("invalid --auto-login-type: {val}"))?;
            }
            "--auto-login-initial-delay-ms" => {
                i += 1;
                let val = rest
                    .get(i)
                    .ok_or("--auto-login-initial-delay-ms requires a value")?;
                auto_login.initial_delay_ms = val
                    .parse()
                    .map_err(|_| format!("invalid --auto-login-initial-delay-ms: {val}"))?;
            }
            "--auto-login-packet-delay-ms" => {
                i += 1;
                let val = rest
                    .get(i)
                    .ok_or("--auto-login-packet-delay-ms requires a value")?;
                auto_login.packet_delay_ms = val
                    .parse()
                    .map_err(|_| format!("invalid --auto-login-packet-delay-ms: {val}"))?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }

    let pid = pid.ok_or("watch requires --pid <PID>")?;
    let dump = dump.unwrap_or_else(|| Options::default_dump(pid));
    if auto_login_enabled && send_hex.is_some() {
        return Err("--auto-login cannot be combined with --send-hex".to_owned());
    }
    Ok(Options {
        command,
        pid,
        dump,
        duration_ms,
        max_packets,
        ping_ms,
        json,
        raw,
        run_id,
        send_hex,
        send_stream,
        auto_login: auto_login_enabled.then_some(auto_login),
        auto_login_user,
        auto_login_password,
        auto_login_password_env,
        auto_login_type,
    })
}

/// Сведения из `HelloAck` — что именно предоставляет адаптер.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloInfo {
    pub protocol: u16,
    pub abi: u16,
    pub capabilities: u32,
    pub host_pid: u32,
    pub generation: u32,
    pub session_id: u32,
    pub hwnd: u64,
}

/// Один запомненный пакет — короткий префикс для сводки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    pub direction: &'static str,
    pub tick_ms: u64,
    pub stream: StreamKind,
    pub pkt_flags: u8,
    pub len: usize,
    pub prefix: Vec<u8>,
}

/// Причина штатного завершения наблюдения.
///
/// Ошибку процесса, формата отчёта, записи дампа или транспорта нельзя выдавать
/// за штатное завершение: такие случаи выражаются [`WatchStats::fatal_error`] и
/// ненулевым кодом процесса (см. `docs/ghostline/07-diagnostics-and-signatures.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StopReason {
    /// Истёк срок наблюдения (`--duration-ms`).
    #[default]
    DurationElapsed,
    /// Достигнут предел пакетов (`--max-packets`).
    PacketLimit,
    /// Канал закрыт другой стороной.
    PeerClosed,
}

impl StopReason {
    /// Текстовое имя причины для отчёта.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DurationElapsed => "duration_elapsed",
            Self::PacketLimit => "packet_limit",
            Self::PeerClosed => "peer_closed",
        }
    }
}

/// Накопленная статистика наблюдения и контекст прогона.
#[derive(Debug, Default)]
pub struct WatchStats {
    pub hello_ack: Option<HelloInfo>,
    pub pings_sent: u64,
    pub pongs: u64,
    pub window_events: u64,
    pub session_states: u64,
    pub packet_in: u64,
    pub packet_out: u64,
    pub errors: u64,
    pub decode_errors: u64,
    pub in_bytes: u64,
    pub out_bytes: u64,
    pub last_rtt_ms: Option<u64>,
    pub last_error: Option<String>,
    pub samples: VecDeque<Sample>,
    /// Последняя полученная стадия сессии и упорядоченная трасса переходов.
    pub session_phase: Option<SessionPhase>,
    pub session_trace: Vec<SessionPhase>,
    /// Причина штатного завершения; значима только при пустом `fatal_error`.
    pub stop_reason: StopReason,
    /// Запрошенная длительность (`--duration-ms`), иначе `None`.
    pub requested_ms: Option<u64>,
    /// Установление канала до начала наблюдения.
    pub connect_ms: u64,
    /// Фактическое время наблюдения от отправки `Hello` до выхода из цикла.
    pub elapsed_ms: u64,
    /// Время от последнего прочитанного кадра до завершения наблюдения.
    pub close_ms: u64,
    /// Длительность **закрытия транспорта** (освобождение дескриптора канала),
    /// измеряется вызывающим после [`run_watch`]. Отдельно от `close_ms`, чтобы
    /// не путать «молчание канала в конце окна» и «время собственно закрытия»
    /// (шаг 7.3 плана 12). `None` — не измерялось (тесты ядра).
    pub transport_close_ms: Option<u64>,
    /// Фактическое время наблюдения по **внешним** монотонным часам вокруг
    /// [`run_watch`], независимо от внутреннего `elapsed_ms`. Нужно, чтобы
    /// заметить превышение контрольного окна даже при зависшем системном
    /// завершении (шаг 7.4 плана 12). `None` — не измерялось (тесты ядра).
    pub external_elapsed_ms: Option<u64>,
    /// Неустранимая ошибка прогона: сбой записи дампа или транспорта. Непустое
    /// значение означает `status="error"` и ненулевой код процесса.
    pub fatal_error: Option<String>,
    /// Идентификатор прогона (`--run-id`); `None` — не передан.
    pub run_id: Option<String>,
    /// Сколько пакетных событий пришло **до** подтверждённого рукопожатия и было
    /// отброшено, не попав в дамп текущей сессии (шаг 6.2 плана 12).
    pub events_before_ack: u64,
    /// Длина `SendPacket`, которую probe отправил в мире (`None` — не
    /// отправляли).
    pub sent_packet: Option<usize>,
    /// Статус полученного `SendPacketAck` (`None` — подтверждения не было).
    pub send_ack: Option<u32>,
    /// Сколько кадров отправил сценарий автовхода.
    pub auto_login_sent: u64,
    /// Сколько запросов `ServerLogin` отправлено адаптеру (вызов клиента).
    pub auto_login_engine_requests: u64,
    /// Сколько подтверждений `SendPacketAck` получено в сценарии.
    pub auto_login_acks: u64,
    /// Сколько подтверждений пришло с ненулевым статусом.
    pub auto_login_ack_errors: u64,
    /// Сценарий увидел первый игровой кадр после `EnterWorld`.
    pub auto_login_entered_world: bool,
    /// Шаги сценария автовхода с метками времени.
    pub auto_login_events: Vec<String>,
}

struct PacketRecord<'a> {
    direction: &'static str,
    tick_ms: u64,
    stream: StreamKind,
    pkt_flags: u8,
    raw: &'a [u8],
}

impl WatchStats {
    /// Обрабатывает одно входящее сообщение. Возвращает `true`, если наблюдение
    /// пора завершить (достигнут предел `--max-packets`).
    ///
    /// В дамп попадает по строке на каждый `PacketIn`/`PacketOut` с полными
    /// байтами; сводка хранит лишь короткий префикс, чтобы не расти.
    pub fn on_message(
        &mut self,
        msg: &Message,
        opts: &Options,
        dump: Option<&mut dyn Write>,
    ) -> io::Result<bool> {
        match msg {
            Message::HelloAck {
                protocol,
                abi,
                capabilities,
                host_pid,
                generation,
                session_id,
                hwnd,
            } => {
                self.hello_ack = Some(HelloInfo {
                    protocol: *protocol,
                    abi: *abi,
                    capabilities: *capabilities,
                    host_pid: *host_pid,
                    generation: *generation,
                    session_id: *session_id,
                    hwnd: *hwnd,
                });
                // Сверяем версию протокола, ABI и PID владельца с ожидаемыми; при
                // расхождении закрываем соединение явной ошибкой (шаг 6.1).
                if let Err(reason) = Self::check_hello_ack(self.hello_ack.as_ref().unwrap(), opts) {
                    self.fatal_error = Some(reason);
                }
            }
            Message::Pong {
                client_tick_ms,
                bridge_tick_ms: _,
            } => {
                self.pongs += 1;
                self.last_rtt_ms = Some(now_ms().saturating_sub(*client_tick_ms));
            }
            Message::WindowEvent { .. } => self.window_events += 1,
            Message::SessionState { state, .. } => {
                self.session_states += 1;
                self.session_phase = Some(*state);
                // Трассу печатаем без повторов подряд: повторное объявление
                // текущей стадии (например, при подключении потребителя) не
                // является переходом.
                if self.session_trace.last() != Some(state) {
                    const MAX_TRACE: usize = 16;
                    if self.session_trace.len() == MAX_TRACE {
                        self.session_trace.remove(0);
                    }
                    self.session_trace.push(*state);
                }
            }
            Message::Error {
                error_code,
                related_seq,
                message,
            } => {
                self.errors += 1;
                self.last_error = Some(format!(
                    "{} related_seq={related_seq}: {message}",
                    error_code
                ));
            }
            Message::SendPacketAck { status, .. } => {
                // Транспортное подтверждение отправки — обязательное
                // доказательство эхо-теста (`03` §7.3, `§2.4.4`).
                self.send_ack = Some(*status);
                if opts.auto_login.is_some() {
                    self.auto_login_acks += 1;
                    if *status != 0 {
                        self.auto_login_ack_errors += 1;
                    }
                }
            }
            Message::ServerLoginAck { status } => {
                if opts.auto_login.is_some() {
                    self.auto_login_events
                        .push(format!("t={} ServerLogin ack status={status}", now_ms()));
                }
            }
            Message::AuthLoginAck { status } => {
                if opts.auto_login.is_some() {
                    self.auto_login_events
                        .push(format!("t={} AuthLogin ack status={status}", now_ms()));
                }
            }
            Message::PacketIn {
                tick_ms,
                stream,
                pkt_flags,
                raw,
            } => {
                if self.hello_ack.is_none() {
                    // До подтверждённого рукопожатия события нового поколения не
                    // принимаются (шаг 6.2 плана 12).
                    self.events_before_ack += 1;
                } else {
                    self.packet_in += 1;
                    self.in_bytes += raw.len() as u64;
                    self.record_packet(
                        PacketRecord {
                            direction: "IN",
                            tick_ms: *tick_ms,
                            stream: *stream,
                            pkt_flags: *pkt_flags,
                            raw,
                        },
                        dump,
                        opts.raw,
                    )?;
                }
            }
            Message::PacketOut {
                tick_ms,
                stream,
                pkt_flags,
                raw,
            } => {
                if self.hello_ack.is_none() {
                    self.events_before_ack += 1;
                } else {
                    self.packet_out += 1;
                    self.out_bytes += raw.len() as u64;
                    self.record_packet(
                        PacketRecord {
                            direction: "OUT",
                            tick_ms: *tick_ms,
                            stream: *stream,
                            pkt_flags: *pkt_flags,
                            raw,
                        },
                        dump,
                        opts.raw,
                    )?;
                }
            }
            // Прочие сообщения в режиме наблюдения не важны.
            _ => {}
        }

        Ok(match opts.max_packets {
            Some(limit) => self.packet_in + self.packet_out >= limit,
            None => false,
        })
    }

    /// Проверяет поля `HelloAck` на совместимость с ожиданиями probe.
    ///
    /// При расхождении возвращает текст причины: соединение должно быть закрыто
    /// явной ошибкой до учёта событий (`INV-GL-28`, шаг 6.1 плана 12).
    pub fn check_hello_ack(info: &HelloInfo, opts: &Options) -> Result<(), String> {
        if info.protocol != PROTOCOL_VERSION {
            return Err(format!(
                "несовместимая версия протокола: ожидалась {PROTOCOL_VERSION}, получена {}",
                info.protocol
            ));
        }
        if info.abi != ABI_VERSION {
            return Err(format!(
                "несовместимый ABI: ожидался {ABI_VERSION}, получен {}",
                info.abi
            ));
        }
        // PID владельца пайпа. У адаптера это PID процесса l2 (совпадает с
        // `opts.pid`); проверяем оба, чтобы поймать и чужой канал, и чужой ответ.
        if info.host_pid != opts.pid && info.host_pid != std::process::id() {
            return Err(format!(
                "чужой host_pid в HelloAck: ожидался {} (или свой {}), получен {}",
                opts.pid,
                std::process::id(),
                info.host_pid
            ));
        }
        Ok(())
    }

    fn record_packet(
        &mut self,
        record: PacketRecord<'_>,
        dump: Option<&mut dyn Write>,
        include_raw: bool,
    ) -> io::Result<()> {
        let PacketRecord {
            direction,
            tick_ms,
            stream,
            pkt_flags,
            raw,
        } = record;
        // Сырые байты пишутся по умолчанию. `--no-raw` оставляет только
        // метаданные: время, направление, флаг и длину.
        if let Some(writer) = dump {
            if include_raw {
                writeln!(
                    writer,
                    "t={tick_ms} {direction} stream={} flags=0x{pkt_flags:02x} len={} hex={}",
                    stream_name(stream),
                    raw.len(),
                    hex(raw)
                )?;
            } else {
                writeln!(
                    writer,
                    "t={tick_ms} {direction} stream={} flags=0x{pkt_flags:02x} len={}",
                    stream_name(stream),
                    raw.len(),
                )?;
            }
        }

        if self.samples.len() >= SAMPLE_CAPACITY {
            self.samples.pop_front();
        }
        let prefix = if include_raw {
            raw[..raw.len().min(SUMMARY_PREFIX_BYTES)].to_vec()
        } else {
            Vec::new()
        };
        self.samples.push_back(Sample {
            direction,
            tick_ms,
            stream,
            pkt_flags,
            len: raw.len(),
            prefix,
        });
        Ok(())
    }

    /// Строка о возможностях адаптера из `HelloAck` (или пометка об отсутствии).
    pub fn caps_line(&self) -> String {
        match &self.hello_ack {
            Some(info) => format!(
                "hello_ack: protocol={} abi={} caps={} host_pid={} generation={} session={:08x} hwnd=0x{:x}",
                info.protocol,
                info.abi,
                caps_to_string(info.capabilities),
                info.host_pid,
                info.generation,
                info.session_id,
                info.hwnd
            ),
            None => "hello_ack: НЕ ПОЛУЧЕН (адаптер не ответил на Hello)".to_owned(),
        }
    }

    /// Многострочная сводка прогона.
    pub fn format_summary(&self, opts: &Options) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "probe: watch pid={} version={}\n",
            opts.pid,
            env!("CARGO_PKG_VERSION")
        ));
        out.push_str(&self.caps_line());
        out.push('\n');
        out.push_str(&format!(
            "run_id: {}\n",
            self.run_id.as_deref().unwrap_or("(не задан)")
        ));
        out.push_str(&format!(
            "traffic: packet_in={} ({} байт) packet_out={} ({} байт)\n",
            self.packet_in, self.in_bytes, self.packet_out, self.out_bytes
        ));
        out.push_str(&format!(
            "events: window={} session={} pings={} pongs={} rtt_ms={}\n",
            self.window_events,
            self.session_states,
            self.pings_sent,
            self.pongs,
            self.last_rtt_ms
                .map(|rtt| rtt.to_string())
                .unwrap_or_else(|| "?".to_owned())
        ));
        out.push_str(&format!(
            "errors: errors={} decode_errors={}{}\n",
            self.errors,
            self.decode_errors,
            self.last_error
                .as_ref()
                .map(|msg| format!(" last=\"{msg}\""))
                .unwrap_or_default()
        ));
        if !self.session_trace.is_empty() {
            let trace: Vec<&str> = self
                .session_trace
                .iter()
                .map(|phase| session_phase_name(*phase))
                .collect();
            out.push_str(&format!("session: {}\n", trace.join(" -> ")));
        }
        out.push_str(&format!(
            "run: stop_reason={} requested_ms={} elapsed_ms={} connect_ms={} close_ms={}\n",
            self.stop_reason.as_str(),
            self.requested_ms
                .map(|ms| ms.to_string())
                .unwrap_or_else(|| "?".to_owned()),
            self.elapsed_ms,
            self.connect_ms,
            self.close_ms,
        ));
        if let Some(ms) = self.transport_close_ms {
            out.push_str(&format!(
                "transport_close_ms: {ms} (от последнего кадра до освобождения канала)\n"
            ));
        }
        if let Some(ms) = self.external_elapsed_ms {
            let verdict = match self.requested_ms {
                Some(requested) if ms > requested.saturating_add(1000) => {
                    " (ПРЕВЫШЕНИЕ контрольного окна по внешним часам)"
                }
                _ => "",
            };
            out.push_str(&format!("external_elapsed_ms: {ms}{verdict}\n"));
        }
        if let Some(err) = &self.fatal_error {
            out.push_str(&format!("fatal_error: {err}\n"));
        }
        if self.events_before_ack > 0 {
            out.push_str(&format!(
                "events_before_ack: {} (отброшены до рукопожатия)\n",
                self.events_before_ack
            ));
        }
        if let Some(len) = self.sent_packet {
            let ack = self
                .send_ack
                .map(|status| status.to_string())
                .unwrap_or_else(|| "no-ack".to_owned());
            out.push_str(&format!("send: frame_len={len} ack_status={ack}\n"));
        } else if opts.send_hex.is_some() {
            // Кадр не ушёл: обычно прогон закончился до нужной стадии или канал
            // отправки не объявился. Стадия объясняет, чего не хватило.
            let phase = self
                .session_phase
                .map(session_phase_name)
                .unwrap_or("unknown");
            let expected = match opts.send_stream {
                StreamKind::Login => "Login",
                _ => "InGame",
            };
            out.push_str(&format!(
                "send: не отправлен (нужна стадия {expected}, текущая {phase})\n"
            ));
        }
        if opts.auto_login.is_some() {
            out.push_str(&format!(
                "auto_login: sent={} engine_requests={} acks={} ack_errors={} entered_world={}\n",
                self.auto_login_sent,
                self.auto_login_engine_requests,
                self.auto_login_acks,
                self.auto_login_ack_errors,
                self.auto_login_entered_world,
            ));
            for event in &self.auto_login_events {
                out.push_str(&format!("  {event}\n"));
            }
        }

        if !self.samples.is_empty() {
            out.push_str(&format!("last {} packets:\n", self.samples.len()));
            for sample in &self.samples {
                let prefix = if sample.prefix.is_empty() {
                    String::new()
                } else {
                    format!(" prefix={}", hex(&sample.prefix))
                };
                out.push_str(&format!(
                    "  {:>3} t={} stream={} flags=0x{:02x} len={}{}\n",
                    sample.direction,
                    sample.tick_ms,
                    stream_name(sample.stream),
                    sample.pkt_flags,
                    sample.len,
                    prefix,
                ));
            }
        }
        out
    }

    /// Однострочная сводка в формате JSON.
    ///
    /// Поля `host_pid`, `protocol`, `abi`, `generation`, `session_id` берутся
    /// **только** из `HelloAck`; при отсутствии ответа они равны `null`, а не
    /// числам из аргументов запуска. При неустранимой ошибке `status="error"`
    /// и заполнено поле `message`, но успевшие счётчики сохраняются.
    pub fn to_json(&self, opts: &Options) -> String {
        let status = if self.fatal_error.is_some() {
            "error"
        } else {
            "ok"
        };
        let (protocol, abi, capabilities, host_pid, generation, session_id) = match &self.hello_ack
        {
            Some(info) => (
                info.protocol.to_string(),
                info.abi.to_string(),
                info.capabilities.to_string(),
                info.host_pid.to_string(),
                info.generation.to_string(),
                info.session_id.to_string(),
            ),
            None => (
                "null".to_owned(),
                "null".to_owned(),
                "null".to_owned(),
                "null".to_owned(),
                "null".to_owned(),
                "null".to_owned(),
            ),
        };
        let rtt = self
            .last_rtt_ms
            .map(|rtt| rtt.to_string())
            .unwrap_or_else(|| "null".to_owned());
        let requested = self
            .requested_ms
            .map(|ms| ms.to_string())
            .unwrap_or_else(|| "null".to_owned());
        let message = match &self.fatal_error {
            Some(text) => format!(",\"message\":\"{}\"", escape_json(text)),
            None => String::new(),
        };
        let run_id = match &self.run_id {
            Some(id) => format!("\"{}\"", escape_json(id)),
            None => "null".to_owned(),
        };
        let session_phase = self
            .session_phase
            .map(|phase| (phase as u8).to_string())
            .unwrap_or_else(|| "null".to_owned());
        let sent_packet = self
            .sent_packet
            .map(|len| len.to_string())
            .unwrap_or_else(|| "null".to_owned());
        let send_ack = self
            .send_ack
            .map(|status| status.to_string())
            .unwrap_or_else(|| "null".to_owned());
        let auto_login = match opts.auto_login {
            Some(_) => format!(
                "{{\"sent\":{},\"engine_requests\":{},\"acks\":{},\"ack_errors\":{},\
                 \"entered_world\":{}}}",
                self.auto_login_sent,
                self.auto_login_engine_requests,
                self.auto_login_acks,
                self.auto_login_ack_errors,
                self.auto_login_entered_world,
            ),
            None => "null".to_owned(),
        };
        format!(
            "{{\"status\":\"{status}\",\"command\":\"watch\",\"version\":\"{}\",\"pid\":{},\
\"hello_ack\":{},\"protocol\":{protocol},\"abi\":{abi},\"capabilities\":{capabilities},\
\"host_pid\":{host_pid},\"generation\":{generation},\"session_id\":{session_id},\
\"session_phase\":{session_phase},\"packet_in\":{},\"packet_out\":{},\
\"in_bytes\":{},\"out_bytes\":{},\"window_events\":{},\"session_states\":{},\"pings\":{},\
\"pongs\":{},\"rtt_ms\":{rtt},\"errors\":{},\"decode_errors\":{},\"requested_ms\":{requested},\
\"elapsed_ms\":{},\"connect_ms\":{},\"close_ms\":{},\"stop_reason\":\"{}\",\"run_id\":{run_id},\
\"events_before_ack\":{},\"sent_packet\":{sent_packet},\"send_ack\":{send_ack},\"auto_login\":{auto_login},\
\"transport_close_ms\":{},\"external_elapsed_ms\":{}{message}}}",
            env!("CARGO_PKG_VERSION"),
            opts.pid,
            self.hello_ack.is_some(),
            self.packet_in,
            self.packet_out,
            self.in_bytes,
            self.out_bytes,
            self.window_events,
            self.session_states,
            self.pings_sent,
            self.pongs,
            self.errors,
            self.decode_errors,
            self.elapsed_ms,
            self.connect_ms,
            self.close_ms,
            self.stop_reason.as_str(),
            self.events_before_ack,
            self.transport_close_ms
                .map(|ms| ms.to_string())
                .unwrap_or_else(|| "null".to_owned()),
            self.external_elapsed_ms
                .map(|ms| ms.to_string())
                .unwrap_or_else(|| "null".to_owned()),
        )
    }
}

/// Escapes a string for inclusion in a JSON document (probe report).
fn escape_json(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c => out.push(c),
        }
    }
    out
}

/// Транспорт кадров: одна запись — одно сообщение, одно чтение — одно сообщение.
///
/// Абстракция нужна, чтобы ядро наблюдения тестировалось на хосте без пайпа
/// (см. тесты модуля и `INV-GL-24`).
///
/// Каждая операция получает **абсолютный** `deadline` (общий дедлайн прогона):
/// реализация обязана прекратить блокирующее ожидание к этому моменту и вернуть
/// [`io::ErrorKind::TimedOut`] или [`io::ErrorKind::WouldBlock`]. Так один
/// медленный `send` не может «съесть» окно наблюдения
/// (см. `docs/ghostline/07-diagnostics-and-signatures.md`).
pub trait Transport {
    /// Отправляет кадр как одно сообщение, не позже `deadline`.
    fn send(&mut self, frame: &[u8], deadline: Option<Instant>) -> io::Result<()>;
    /// Читает одно сообщение в `out` (очищая его) до `deadline`. Возвращает
    /// число прочитанных байт; `0` означает закрытие канала. Отсутствие данных
    /// сейчас выражается ошибкой `WouldBlock`/`TimedOut` либо `ERROR_NO_DATA`.
    fn recv(&mut self, out: &mut Vec<u8>, deadline: Option<Instant>) -> io::Result<usize>;
}

/// Следующее пробуждение цикла: ближайшее из дедлайна и срока `Ping`.
fn next_wakeup(
    deadline: Option<Instant>,
    next_ping: Option<Instant>,
    next_due: Option<Instant>,
) -> Option<Instant> {
    [deadline, next_ping, next_due].into_iter().flatten().min()
}

/// Отправляет `Stop` и дочитывает ответ вместе с досланными наблюдениями.
///
/// Останавливается на `StopAck`, EOF, ошибке транспорта или по короткому
/// собственному дедлайну (500 мс). Присланные кадры учитываются обычным
/// [`WatchStats::on_message`], поэтому попавший в хвост `PacketIn`/`PacketOut`
/// не теряется.
fn drain_after_stop<T: Transport>(
    transport: &mut T,
    stats: &mut WatchStats,
    buf: &mut Vec<u8>,
    dump: &mut Option<&mut dyn Write>,
    opts: &Options,
    seq: u32,
) -> io::Result<()> {
    let stop = Message::Stop {
        reason: stats.stop_reason.as_str().to_owned(),
    };
    let deadline = Instant::now() + Duration::from_millis(500);
    if transport
        .send(&encode(&stop, seq)?, Some(deadline))
        .is_err()
    {
        return Ok(());
    }

    loop {
        if Instant::now() >= deadline {
            break;
        }
        match transport.recv(buf, Some(deadline)) {
            Ok(0) => break,
            Ok(_) => match Message::decode_frame(buf) {
                Ok((_header, msg)) => {
                    if matches!(msg, Message::StopAck { .. }) {
                        break;
                    }
                    let outcome = match dump.as_mut() {
                        Some(writer) => stats.on_message(&msg, opts, Some(&mut **writer)),
                        None => stats.on_message(&msg, opts, None),
                    };
                    if outcome.is_err() {
                        break;
                    }
                }
                Err(err) => {
                    stats.decode_errors += 1;
                    stats.last_error = Some(err.to_string());
                }
            },
            Err(err) if err.raw_os_error() == Some(ERROR_NO_DATA) => {}
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }
    }
    Ok(())
}

/// Отправляет кадры сценария автовхода и обновляет его счётчики.
///
/// Возвращает `false`, если прогон нужно остановить: причина уже записана в
/// [`WatchStats::fatal_error`].
fn send_auto_login_frames<T: Transport>(
    transport: &mut T,
    stats: &mut WatchStats,
    seq: &mut u32,
    frames: Vec<AutoLoginFrame>,
    opts: &AutoLoginOptions,
    tick_ms: u64,
    deadline: Option<Instant>,
) -> bool {
    for frame in frames {
        let (command, event) = match frame {
            AutoLoginFrame::SendPacket { stream, raw } => {
                let flags = match stream {
                    StreamKind::Login => {
                        ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM
                    }
                    _ => ghostline_proto::PKT_DECRYPTED,
                };
                let opcode = ghostline_proto::packet_opcode(&raw);
                let event = auto_login_event(tick_ms, stream, opcode, opts);
                (
                    Message::SendPacket {
                        stream,
                        pkt_flags: flags,
                        raw,
                    },
                    event,
                )
            }
            AutoLoginFrame::ServerLogin {
                server_id,
                ip,
                port,
            } => {
                let event = format!(
                    "t={tick_ms} ServerList -> engine RequestServerLogin(server={server_id}, \
                     ip=0x{ip:08x}, port={port})"
                );
                (
                    Message::ServerLogin {
                        server_id,
                        ip,
                        port,
                    },
                    event,
                )
            }
            AutoLoginFrame::AuthLogin {
                user,
                password,
                login_type,
            } => {
                let event = format!(
                    "t={tick_ms} client RequestAuthLogin(user_len={}, login_type={login_type})",
                    user.chars().count()
                );
                (
                    Message::AuthLogin {
                        user,
                        password,
                        login_type,
                    },
                    event,
                )
            }
        };
        let is_engine_request = matches!(
            command,
            Message::ServerLogin { .. } | Message::AuthLogin { .. }
        );
        *seq = seq.wrapping_add(1);
        let bytes = match encode(&command, *seq) {
            Ok(bytes) => bytes,
            Err(err) => {
                stats.fatal_error = Some(format!("кодирование кадра автовхода: {err}"));
                return false;
            }
        };
        if let Err(err) = transport.send(&bytes, deadline) {
            stats.fatal_error = Some(format!("отправка кадра автовхода: {err}"));
            return false;
        }
        if is_engine_request {
            stats.auto_login_engine_requests += 1;
        } else {
            stats.auto_login_sent += 1;
        }
        stats.auto_login_events.push(event);
    }
    true
}

/// Отправляет резервный вход в мир, если после `CharSelected` клиент молчит
/// дольше [`ENTER_WORLD_FALLBACK`]. Возвращает `false`, если прогон нужно
/// остановить.
fn auto_login_fallback<T: Transport>(
    transport: &mut T,
    stats: &mut WatchStats,
    seq: &mut u32,
    auto_login: &mut Option<AutoLogin>,
    deadline: Option<Instant>,
) -> bool {
    let Some(scenario) = auto_login.as_mut() else {
        return true;
    };
    let frames = scenario.fallback_frames_if_due(Instant::now());
    if frames.is_empty() {
        return true;
    }
    let scenario_opts = scenario.opts;
    stats.auto_login_events.push(format!(
        "t={} client did not send EnterWorld, using fallback",
        now_ms()
    ));
    send_auto_login_frames(
        transport,
        stats,
        seq,
        frames,
        &scenario_opts,
        now_ms(),
        deadline,
    )
}

/// Гоняет наблюдение по транспорту и возвращает накопленную статистику.
///
/// Отправляет `Hello`, затем читает кадры до истечения `--duration-ms`, до
/// `--max-packets` или до закрытия канала. Периодически шлёт `Ping`.
/// Перед закрытием канала отправляет `Stop`, чтобы адаптер дослал хвост
/// накопленных наблюдений и не учёл его как потерянный.
///
/// Дедлайн — **одно** абсолютное время, вычисленное до отправки `Hello`; оно
/// передаётся и в отправку, и в чтение, поэтому фактическое время наблюдения
/// не превышает запрошенное. Транспортная ошибка не считается штатным завершением: она попадает
/// в [`WatchStats::fatal_error`], а прогон завершается со статусом `error`.
pub fn run_watch<T: Transport>(
    transport: &mut T,
    opts: &Options,
    mut dump: Option<&mut dyn Write>,
) -> io::Result<WatchStats> {
    let mut stats = WatchStats {
        requested_ms: opts.duration_ms,
        run_id: opts.run_id.clone(),
        ..WatchStats::default()
    };
    let start = Instant::now();
    let deadline = opts.duration_ms.map(|ms| start + Duration::from_millis(ms));

    let mut seq: u32 = 1;
    let mut next_ping = (opts.ping_ms > 0).then(|| start + Duration::from_millis(opts.ping_ms));

    let hello = Message::Hello {
        client_protocol: PROTOCOL_VERSION,
        client_abi: ABI_VERSION,
        client_flags: 0,
        client_pid: std::process::id(),
    };
    if let Err(err) = transport.send(&encode(&hello, seq)?, deadline) {
        stats.fatal_error = Some(format!("отправка Hello: {err}"));
        stats.elapsed_ms = start.elapsed().as_millis() as u64;
        return Ok(stats);
    }

    let mut buf = Vec::with_capacity(MAX_FRAME_LEN);
    let mut last_frame: Option<Instant> = None;
    let send_pending = opts.send_hex.clone();
    // Стадия и флаг кадра зависят от выбранного соединения: login-кадр
    // отправляется на входе до списка персонажей и обязан нести
    // `PKT_AUTH_STREAM`, игровой — только в мире.
    let send_phase = match opts.send_stream {
        StreamKind::Login => SessionPhase::Login,
        _ => SessionPhase::InGame,
    };
    let send_flags = if opts.send_stream == StreamKind::Login {
        ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM
    } else {
        ghostline_proto::PKT_DECRYPTED
    };
    let mut auto_login = opts.auto_login.map(AutoLogin::new);
    // Автоматический вход — первый шаг сценария: клиентский
    // `RequestAuthLogin` открывает auth-соединение, после чего обычная цепочка
    // `LoginOk` → `ServerList` → `RequestServerLogin` продолжается без человека.
    if let Some(scenario) = auto_login.as_mut() {
        let user = opts.auto_login_user.as_deref().unwrap_or("");
        let password = opts.auto_login_password_value().unwrap_or_default();
        if !user.is_empty() && password.is_empty() {
            // Без пароля сервер отклонит вход; без этой строки причина
            // выглядит как «клиент не отправил RequestAuthLogin».
            eprintln!(
                "auto_login: пароль пуст (--auto-login-password или переменная окружения не заданы)"
            );
        }
        if !user.is_empty() {
            scenario.schedule_auth_login(user, &password, opts.auto_login_type);
        }
    }
    let mut next_send_attempt = start;
    loop {
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            stats.stop_reason = StopReason::DurationElapsed;
            break;
        }

        if let Some(ping_at) = next_ping
            && Instant::now() >= ping_at
        {
            seq = seq.wrapping_add(1);
            let tick = now_ms();
            let ping = Message::Ping {
                client_tick_ms: tick,
            };
            if let Err(err) = transport.send(&encode(&ping, seq)?, deadline) {
                stats.fatal_error = Some(format!("отправка Ping: {err}"));
                break;
            }
            stats.pings_sent += 1;
            next_ping = Some(Instant::now() + Duration::from_millis(opts.ping_ms));
        }

        // Отложенные кадры автовхода: первая попытка шага ждёт
        // `initial_delay_ms`, повтор после ответа сервера — вдвое дольше, до
        // `packet_delay_ms`.
        if let Some(scenario) = auto_login.as_mut() {
            let frames = scenario.frames_if_due(Instant::now());
            if !frames.is_empty() {
                let scenario_opts = scenario.opts;
                let sent_server_list = scenario_opts.synthetic_server_list
                    && frames.iter().any(|frame| {
                        matches!(
                            frame,
                            AutoLoginFrame::SendPacket { stream: StreamKind::Login, raw }
                                if ghostline_proto::packet_opcode(raw) == Some(0x05)
                        )
                    });
                let sent_server_login = frames
                    .iter()
                    .any(|frame| matches!(frame, AutoLoginFrame::ServerLogin { .. }));
                if !send_auto_login_frames(
                    transport,
                    &mut stats,
                    &mut seq,
                    frames,
                    &scenario_opts,
                    now_ms(),
                    deadline,
                ) {
                    break;
                }
                if sent_server_list {
                    scenario.note_server_list_sent();
                }
                if sent_server_login {
                    scenario.note_server_login_sent();
                }
            }
        }
        let next_due = auto_login.as_ref().and_then(AutoLogin::next_pending_at);
        let wake = next_wakeup(deadline, next_ping, next_due);
        match transport.recv(&mut buf, wake) {
            Ok(0) => {
                stats.stop_reason = StopReason::PeerClosed;
                break;
            }
            Ok(_) => {
                let mut stop = false;
                match Message::decode_frame(&buf) {
                    Ok((_header, msg)) => {
                        let outcome = match dump.as_mut() {
                            Some(writer) => stats.on_message(&msg, opts, Some(&mut **writer)),
                            None => stats.on_message(&msg, opts, None),
                        };
                        match outcome {
                            Ok(limit_reached) => stop = limit_reached,
                            Err(err) => {
                                stats.fatal_error = Some(format!("запись дампа: {err}"));
                                break;
                            }
                        }
                        // Несовместимый HelloAck (шаг 6.1): закрываем соединение
                        // явной ошибкой, не принимая события.
                        if stats.fatal_error.is_some() {
                            break;
                        }
                        // Сценарий автовхода: каждый шаг запускается кадром
                        // сервера, поэтому отправка не зависит от таймера и не
                        // обгоняет клиент.
                        if let Some(scenario) = auto_login.as_mut() {
                            match &msg {
                                Message::PacketIn {
                                    tick_ms,
                                    stream,
                                    pkt_flags,
                                    raw,
                                } => {
                                    let is_char_list = *stream == StreamKind::Game
                                        && ghostline_proto::packet_opcode(raw) == Some(0x13);
                                    // Признак отказа проверяем до обработки: первый
                                    // список ещё не считается повторным.
                                    let rejected =
                                        is_char_list && scenario.character_selection_rejected();
                                    let frames = scenario.on_packet(*stream, *pkt_flags, raw);
                                    let had_frames = !frames.is_empty();
                                    if rejected {
                                        stats.auto_login_events.push(format!(
                                            "t={tick_ms} CharSelectionInfo repeated: server did not accept CharacterSelected(slot={})",
                                            scenario.opts.slot
                                        ));
                                    }
                                    let scenario_opts = scenario.opts;
                                    if !send_auto_login_frames(
                                        transport,
                                        &mut stats,
                                        &mut seq,
                                        frames,
                                        &scenario_opts,
                                        *tick_ms,
                                        deadline,
                                    ) {
                                        break;
                                    }
                                    if !had_frames && scenario.confirm_world(*stream) {
                                        stats.auto_login_entered_world = true;
                                        stats.auto_login_events.push(format!(
                                            "t={tick_ms} world confirmed: first game frame after EnterWorld"
                                        ));
                                    }
                                }
                                Message::PacketOut {
                                    tick_ms,
                                    stream,
                                    pkt_flags,
                                    raw,
                                } if is_client_packet(*pkt_flags) => {
                                    let opcode = ghostline_proto::packet_opcode(raw);
                                    match (*stream, opcode) {
                                        // Клиент сам отправил вход: отложенный
                                        // автоматический `RequestAuthLogin` больше
                                        // не нужен, иначе соединение откроется дважды.
                                        (StreamKind::Login, Some(0x00)) => {
                                            scenario.cancel_pending_auth_login();
                                            stats
                                                .auto_login_events
                                                .push(format!("t={tick_ms} client sent AuthLogin"));
                                        }
                                        // Клиент подтвердил локальное соглашение и
                                        // сам запросил список серверов.
                                        (StreamKind::Login, Some(0x05)) => {
                                            if scenario.note_client_request_server_list() {
                                                stats.auto_login_events.push(format!(
                                                    "t={tick_ms} client sent RequestServerList (agreement confirmed)"
                                                ));
                                            }
                                        }
                                        // Клиент принял вызов и сам отправил
                                        // `RequestServerLogin`: это и есть
                                        // подтверждение выбранного сервера.
                                        (StreamKind::Login, Some(0x02)) => {
                                            if scenario.note_client_request_server_login() {
                                                stats.auto_login_events.push(format!(
                                                    "t={tick_ms} client sent RequestServerLogin (server request accepted)"
                                                ));
                                            }
                                        }
                                        // Клиент сам выбрал персонажа: отложенная
                                        // отправка отменяется, дубль не нужен.
                                        (StreamKind::Game, Some(0x0d)) => {
                                            if scenario.note_client_character_selected() {
                                                stats.auto_login_events.push(format!(
                                                    "t={tick_ms} client sent CharacterSelected (selected by user)"
                                                ));
                                            }
                                        }
                                        // Клиент штатно отвечает на `CharSelected`
                                        // собственным `EnterWorld`; резервный вход
                                        // тогда не нужен.
                                        (StreamKind::Game, Some(0x03))
                                            if scenario.note_client_enter_world() =>
                                        {
                                            stats.auto_login_events.push(format!(
                                                "t={tick_ms} client sent EnterWorld"
                                            ));
                                        }
                                        _ => {}
                                    }
                                }
                                _ => {}
                            }
                        }
                        // Эхо-тест (`03` §7.3): ровно один кадр, только в мире и
                        // когда канал отправки уже может его принять. До `InGame`
                        // адаптер отвечает `SESSION_NOT_READY`, до установки
                        // оконного насоса — `CAPABILITY_NOT_SUPPORTED`; оба отказа
                        // кадр в очередь не ставят, поэтому попытку повторяем.
                        let send_due = send_pending.is_some()
                            && stats.hello_ack.is_some()
                            && stats.session_phase == Some(send_phase)
                            && stats.send_ack.is_none()
                            && Instant::now() >= next_send_attempt;
                        if send_due && let Some(raw) = send_pending.clone() {
                            let payload_len = raw.len();
                            seq = seq.wrapping_add(1);
                            // Подтверждение и отказ приходят отдельными кадрами;
                            // повтор через секунду не дублирует кадр, потому что
                            // `SendPacketAck` останавливает отправку.
                            next_send_attempt = Instant::now() + Duration::from_millis(1000);
                            let frame = Message::SendPacket {
                                stream: opts.send_stream,
                                pkt_flags: send_flags,
                                raw,
                            };
                            match encode(&frame, seq) {
                                Ok(bytes) => match transport.send(&bytes, deadline) {
                                    Ok(()) => {
                                        stats.sent_packet = Some(payload_len);
                                    }
                                    Err(err) => {
                                        stats.fatal_error =
                                            Some(format!("отправка SendPacket: {err}"));
                                        break;
                                    }
                                },
                                Err(err) => {
                                    stats.fatal_error =
                                        Some(format!("кодирование SendPacket: {err}"));
                                    break;
                                }
                            }
                        }
                        // Явный отказ адаптера. Повторяем только отказы,
                        // связанные с ещё не готовым каналом: до `InGame` это
                        // `SESSION_NOT_READY`, до установки насоса —
                        // `CAPABILITY_NOT_SUPPORTED`. Неверная длина или стадия
                        // кадра повтором не лечатся, и такой кадр нужно
                        // исправлять, а не отправлять снова.
                        if let Message::Error { error_code, .. } = &msg
                            && send_pending.is_some()
                            && stats.send_ack.is_none()
                            && matches!(
                                *error_code,
                                code if code == ErrorCode::SessionNotReady as u32
                                    || code == ErrorCode::CapabilityNotSupported as u32
                            )
                        {
                            next_send_attempt = Instant::now() + Duration::from_millis(1000);
                        }
                    }
                    Err(err) => {
                        stats.decode_errors += 1;
                        stats.last_error = Some(err.to_string());
                    }
                }
                last_frame = Some(Instant::now());
                if stop {
                    stats.stop_reason = StopReason::PacketLimit;
                    break;
                }
            }
            Err(err) if err.raw_os_error() == Some(ERROR_NO_DATA) => {
                let _ = err;
                if !auto_login_fallback(transport, &mut stats, &mut seq, &mut auto_login, deadline)
                {
                    break;
                }
            }
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                let _ = err;
                if !auto_login_fallback(transport, &mut stats, &mut seq, &mut auto_login, deadline)
                {
                    break;
                }
            }
            Err(err) if err.raw_os_error() == Some(ERROR_BROKEN_PIPE) => {
                stats.stop_reason = StopReason::PeerClosed;
                break;
            }
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_NOT_CONNECTED) => {
                stats.stop_reason = StopReason::PeerClosed;
                break;
            }
            Err(err) => {
                stats.fatal_error = Some(format!("чтение канала: {err}"));
                break;
            }
        }
    }

    stats.elapsed_ms = start.elapsed().as_millis() as u64;

    // Штатный Stop до закрытия канала: адаптер досылает накопленные
    // наблюдения и только затем отвечает StopAck. Без Stop конец сеанса
    // (закрытие probe) превращал хвост очереди в учтённые потери — прогон
    // 0.1.193 дал IN=8 OUT=5 на завершении. Досыл идёт после расчёта
    // `elapsed_ms`, чтобы не раздувать окно наблюдения.
    if stats.fatal_error.is_none() && stats.hello_ack.is_some() {
        drain_after_stop(
            transport,
            &mut stats,
            &mut buf,
            &mut dump,
            opts,
            seq.wrapping_add(1),
        )?;
    }

    // `close_ms` — сколько времени прошло от последнего принятого кадра до
    // завершения наблюдения: по нему видно «молчание» канала в конце окна.
    stats.close_ms = match last_frame {
        Some(at) => at.elapsed().as_millis() as u64,
        None => stats.elapsed_ms,
    };

    // Итоговый сброс дампа — тоже часть прогона: ошибка записи на диск делает
    // результат недостоверным и должна быть возвращена вызывающему
    // (см. `docs/ghostline/07-diagnostics-and-signatures.md`), даже если все
    // пакеты уже посчитаны.
    if let Some(writer) = dump.as_mut()
        && let Err(err) = writer.flush()
        && stats.fatal_error.is_none()
    {
        stats.fatal_error = Some(format!("сброс дампа: {err}"));
    }

    Ok(stats)
}

fn encode(msg: &Message, seq: u32) -> io::Result<Vec<u8>> {
    msg.encode_frame(0, seq)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))
}

/// Открывает файл дампа для записи.
pub fn open_dump(path: &Path) -> io::Result<BufWriter<File>> {
    let file = File::create(path)?;
    Ok(BufWriter::new(file))
}

/// Имя потока пакетов для строки лога.
fn stream_name(stream: StreamKind) -> &'static str {
    match stream {
        StreamKind::Unknown => "unknown",
        StreamKind::Login => "login",
        StreamKind::Game => "game",
    }
}

/// Имя стадии сессии для журнала и сводки probe.
fn session_phase_name(phase: SessionPhase) -> &'static str {
    match phase {
        SessionPhase::Disconnected => "Disconnected",
        SessionPhase::Login => "Login",
        SessionPhase::CharSelect => "CharSelect",
        SessionPhase::InGame => "InGame",
        SessionPhase::Closing => "Closing",
    }
}

/// Человекочитаемое перечисление установленных возможностей.
pub fn caps_to_string(caps: u32) -> String {
    let mut parts = Vec::new();
    if caps & ghostline_proto::CAP_WINDOW_EVENTS != 0 {
        parts.push("window");
    }
    if caps & ghostline_proto::CAP_VISIBLE_MARKER != 0 {
        parts.push("marker");
    }
    if caps & ghostline_proto::CAP_PACKET_IN != 0 {
        parts.push("packet_in");
    }
    if caps & ghostline_proto::CAP_PACKET_OUT != 0 {
        parts.push("packet_out");
    }
    if caps & ghostline_proto::CAP_SEND_PACKET != 0 {
        parts.push("send_packet");
    }
    if parts.is_empty() {
        format!("0x{caps:08x}(none)")
    } else {
        format!("0x{caps:08x}({})", parts.join("|"))
    }
}

/// Нижний hex без разделителей — для строк дампа и сводки.
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
        out.push(char::from_digit((byte & 0x0F) as u32, 16).unwrap_or('0'));
    }
    out
}

/// Миллисекунды системного таймера.
///
/// На Windows это `GetTickCount64` — та же шкала, в которой адаптер заполняет
/// `tick_ms` наблюдений, поэтому шаги сценария и кадры клиента в одном журнале
/// сравнимы. На хосте (тесты) берётся монотонный счётчик от первого обращения.
#[cfg(windows)]
pub fn now_ms() -> u64 {
    unsafe extern "system" {
        fn GetTickCount64() -> u64;
    }
    // SAFETY: функция ядра без предусловий, доступна на всех поддерживаемых
    // версиях Windows.
    unsafe { GetTickCount64() }
}

/// Монотонные миллисекунды от первого обращения — шкала тестов на хосте.
#[cfg(not(windows))]
pub fn now_ms() -> u64 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed().as_millis() as u64
}

pub mod pipe;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Транспорт-заглушка: отдаёт заранее заданные кадры и копит отправленные.
    ///
    /// По умолчанию пустая очередь даёт `ERROR_NO_DATA` (повтор). `peer_closed`
    /// переключает на EOF (`ERROR_BROKEN_PIPE`), `fatal_read` — на неустранимую
    /// ошибку, `send_delay` моделирует задержанную запись.
    #[derive(Default)]
    struct MockTransport {
        incoming: VecDeque<Vec<u8>>,
        sent: Vec<Vec<u8>>,
        peer_closed: bool,
        fatal_read: Option<i32>,
        send_delay: Option<Duration>,
    }

    impl Transport for MockTransport {
        fn send(&mut self, frame: &[u8], _deadline: Option<Instant>) -> io::Result<()> {
            if let Some(delay) = self.send_delay {
                std::thread::sleep(delay);
            }
            self.sent.push(frame.to_vec());
            Ok(())
        }

        fn recv(&mut self, out: &mut Vec<u8>, _deadline: Option<Instant>) -> io::Result<usize> {
            if let Some(code) = self.fatal_read {
                return Err(io::Error::from_raw_os_error(code));
            }
            match self.incoming.pop_front() {
                Some(frame) => {
                    out.clear();
                    out.extend_from_slice(&frame);
                    Ok(frame.len())
                }
                None if self.peer_closed => Ok(0),
                None => Err(io::Error::from_raw_os_error(ERROR_NO_DATA)),
            }
        }
    }

    fn opts_example_owned() -> Vec<String> {
        ["watch", "--pid", "4242"]
            .into_iter()
            .map(String::from)
            .collect()
    }

    /// Транспорт, который запоминает переданные дедлайны и имитирует ожидание
    /// с учётом остатка времени: «спит» не дольше дедлайна, затем отдаёт
    /// [`ERROR_NO_DATA`] (шаг 7.2 плана 12).
    ///
    /// Так проверяется, что один медленный `recv` не «съедает» окно: заглушка,
    /// игнорирующая дедлайн, раньше маскировала серьёзное превышение
    /// (тест с окном 50 мс и пределом 400 мс).
    #[derive(Default)]
    struct DeadlineRecordingTransport {
        recv_deadlines: Vec<Option<Instant>>,
        send_deadlines: Vec<Option<Instant>>,
    }

    impl Transport for DeadlineRecordingTransport {
        fn send(&mut self, _frame: &[u8], deadline: Option<Instant>) -> io::Result<()> {
            self.send_deadlines.push(deadline);
            Ok(())
        }

        fn recv(&mut self, out: &mut Vec<u8>, deadline: Option<Instant>) -> io::Result<usize> {
            self.recv_deadlines.push(deadline);
            // Имитируем ожидание: спим до дедлайна (не дальше), потом «нет данных».
            if let Some(dl) = deadline {
                let now = Instant::now();
                if dl > now {
                    std::thread::sleep(dl - now);
                }
            }
            out.clear();
            Err(io::Error::from_raw_os_error(ERROR_NO_DATA))
        }
    }

    /// `Write`, который успешно принимает записи, но падает на `flush()`.
    struct FailingFlushWriter;

    impl Write for FailingFlushWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flush отказал"))
        }
    }

    fn opts_example() -> Options {
        parse_args(&opts_example_owned()).unwrap()
    }

    #[test]
    fn auto_login_password_prefers_explicit_argument_over_env_name() {
        // Лаунчер передаёт имя переменной, ручной прогон — значение. Явный
        // аргумент должен побеждать, иначе нельзя переопределить ini.
        let args = [
            "watch",
            "--pid",
            "4242",
            "--auto-login",
            "--auto-login-user",
            "account",
            "--auto-login-password",
            "from-argument",
            "--auto-login-password-env",
            "GHOSTLINE_TEST_PASSWORD_ABSENT",
        ]
        .map(String::from)
        .to_vec();
        let opts = parse_args(&args).unwrap();
        assert_eq!(
            opts.auto_login_password_value().as_deref(),
            Some("from-argument")
        );
    }

    #[test]
    fn auto_login_password_env_name_without_variable_is_none() {
        let args = [
            "watch",
            "--pid",
            "4242",
            "--auto-login",
            "--auto-login-user",
            "account",
            "--auto-login-password-env",
            "GHOSTLINE_TEST_PASSWORD_ABSENT",
        ]
        .map(String::from)
        .to_vec();
        let opts = parse_args(&args).unwrap();
        assert_eq!(opts.auto_login_password_value(), None);
    }

    /// Минимальный расшифрованный игровой кадр с заданным опкодом.
    fn packet(opcode: u8) -> Vec<u8> {
        vec![3, 0, opcode]
    }

    /// `LoginOk` (`0x03`) с двумя идентификаторами сессии.
    fn login_ok_frame_bytes(id1: u32, id2: u32) -> Vec<u8> {
        let mut raw = vec![0u8; 74];
        raw[0..2].copy_from_slice(&74u16.to_le_bytes());
        raw[2] = 0x03;
        raw[3..7].copy_from_slice(&id1.to_le_bytes());
        raw[7..11].copy_from_slice(&id2.to_le_bytes());
        raw
    }

    /// Расшифрованный `ServerList` (`0x04`) с записями `(id, ip, port)`.
    fn server_list_frame(entries: &[(u8, [u8; 4], u16)]) -> Vec<u8> {
        let len = SERVER_LIST_HEADER_LEN + entries.len() * SERVER_LIST_ENTRY_LEN;
        let mut raw = Vec::with_capacity(len);
        raw.extend_from_slice(&(len as u16).to_le_bytes());
        raw.push(0x04);
        raw.push(entries.len() as u8);
        raw.push(0);
        for (id, ip, port) in entries {
            raw.push(*id);
            raw.extend_from_slice(ip);
            raw.extend_from_slice(&u32::from(*port).to_le_bytes());
            // Сведения о сервере (загрузка, максимум, служебные поля): для входа
            // не нужны, но длина записи должна совпадать с живым кадром.
            raw.extend_from_slice(&[0_u8; 12]);
        }
        raw
    }

    /// Кадр `HelloAck` с совместимыми версиями и ожидаемым `host_pid` (`4242`).
    fn valid_ack_frame() -> Vec<u8> {
        Message::HelloAck {
            protocol: PROTOCOL_VERSION,
            abi: ABI_VERSION,
            capabilities: 0x0f,
            host_pid: 4242,
            generation: 1,
            session_id: 0xABCD,
            hwnd: 1,
        }
        .encode_frame(0, 0)
        .unwrap()
    }

    #[test]
    fn parses_watch_with_defaults() {
        let opts = opts_example();
        assert_eq!(opts.command, Command::Watch);
        assert_eq!(opts.pid, 4242);
        assert_eq!(opts.dump, PathBuf::from("ghostline-watch-4242.log"));
        assert_eq!(opts.ping_ms, 1000);
        assert!(opts.duration_ms.is_none());
    }

    #[test]
    fn rejects_unknown_and_missing() {
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["typo".to_owned()]).is_err());
        assert!(parse_args(&["watch".to_owned()]).is_err());
        let bad = ["watch", "--pid", "0"].map(String::from).to_vec();
        assert!(parse_args(&bad).is_err());
    }

    #[test]
    fn parses_send_hex_with_separators() {
        let args = ["watch", "--pid", "4242", "--send-hex", "0D:00-38  aa"]
            .map(String::from)
            .to_vec();
        let opts = parse_args(&args).unwrap();
        assert_eq!(opts.send_hex, Some(vec![0x0D, 0x00, 0x38, 0xAA]));
    }

    #[test]
    fn rejects_bad_send_hex() {
        for bad in ["", "0", "0g", "---"] {
            let args = ["watch", "--pid", "4242", "--send-hex", bad]
                .map(String::from)
                .to_vec();
            assert!(parse_args(&args).is_err(), "принят некорректный hex: {bad}");
        }
    }

    #[test]
    fn parses_send_stream_and_defaults_to_game() {
        let default = parse_args(&["watch", "--pid", "4242"].map(String::from)).unwrap();
        assert_eq!(default.send_stream, StreamKind::Game);
        let login =
            parse_args(&["watch", "--pid", "4242", "--send-stream", "login"].map(String::from))
                .unwrap();
        assert_eq!(login.send_stream, StreamKind::Login);
        let bad =
            parse_args(&["watch", "--pid", "4242", "--send-stream", "other"].map(String::from));
        assert!(bad.is_err());
    }

    #[test]
    fn full_flags_are_parsed() {
        let args = [
            "watch",
            "--pid",
            "77",
            "--dump",
            "d.log",
            "--duration-ms",
            "5000",
            "--max-packets",
            "10",
            "--ping-ms",
            "250",
            "--json",
        ]
        .map(String::from)
        .to_vec();
        let opts = parse_args(&args).unwrap();
        assert_eq!(opts.dump, PathBuf::from("d.log"));
        assert_eq!(opts.duration_ms, Some(5000));
        assert_eq!(opts.max_packets, Some(10));
        assert_eq!(opts.ping_ms, 250);
        assert!(opts.json);
    }

    #[test]
    fn watch_sends_hello_then_collects_packets_until_limit() {
        let mut transport = MockTransport::default();
        transport.incoming.push_back(valid_ack_frame());
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 5,
                stream: StreamKind::Game,
                pkt_flags: ghostline_proto::PKT_DECRYPTED,
                raw: vec![0x03, 0x00, 0x38],
            }
            .encode_frame(0, 1)
            .unwrap(),
        );
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 6,
                stream: StreamKind::Game,
                pkt_flags: ghostline_proto::PKT_DECRYPTED,
                raw: vec![0x04, 0x00, 0x01, 0x00],
            }
            .encode_frame(0, 2)
            .unwrap(),
        );

        let mut opts = opts_example();
        opts.max_packets = Some(2);
        opts.ping_ms = 0;
        opts.raw = true;

        let mut dump = Vec::new();
        let stats = run_watch(&mut transport, &opts, Some(&mut dump)).unwrap();

        assert_eq!(stats.packet_in, 2);
        assert!(stats.hello_ack.is_some());
        assert_eq!(stats.hello_ack.as_ref().unwrap().capabilities, 0x0f);
        // Первый кадр — Hello с корректным magic.
        assert_eq!(&transport.sent[0][0..2], &[0x01, 0x25]);
        let dump_text = String::from_utf8(dump).unwrap();
        assert!(dump_text.contains("IN stream=game"));
        assert!(dump_text.contains("len=3 hex=030038"));

        assert_eq!(stats.stop_reason, StopReason::PacketLimit);
        assert!(stats.fatal_error.is_none());

        let summary = stats.format_summary(&opts);
        assert!(summary.contains("packet_in=2"));
        assert!(summary.contains("packet_in"));
        let json = stats.to_json(&opts);
        assert!(json.contains("\"packet_in\":2"));
        assert!(json.contains("\"status\":\"ok\""));
    }

    #[test]
    fn watch_stops_on_eof_with_peer_closed() {
        let mut transport = MockTransport {
            peer_closed: true,
            ..MockTransport::default()
        };
        let mut opts = opts_example();
        opts.ping_ms = 0;

        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert_eq!(stats.stop_reason, StopReason::PeerClosed);
        assert!(stats.fatal_error.is_none());
    }

    #[test]
    fn watch_sends_one_packet_after_ack_and_records_ack() {
        let ack = Message::SendPacketAck {
            status: 0,
            bridge_tick_ms: 77,
        }
        .encode_frame(0, 3)
        .unwrap();
        let in_game = Message::SessionState {
            tick_ms: 1,
            state: SessionPhase::InGame,
            reason_code: 0,
        }
        .encode_frame(0, 2)
        .unwrap();
        let mut transport = MockTransport {
            peer_closed: true,
            ..MockTransport::default()
        };
        transport.incoming.push_back(valid_ack_frame());
        transport.incoming.push_back(in_game);
        transport.incoming.push_back(ack);

        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.send_hex = Some(vec![0x03, 0x00, 0x38]);

        let stats = run_watch(&mut transport, &opts, None).unwrap();

        // Первый кадр — Hello, второй — однократный SendPacket после `InGame`.
        assert!(transport.sent.len() >= 2);
        let packet = Message::decode_frame(&transport.sent[1]).unwrap().1;
        match packet {
            Message::SendPacket {
                stream,
                pkt_flags,
                raw,
            } => {
                assert_eq!(stream, StreamKind::Game);
                assert_eq!(pkt_flags, ghostline_proto::PKT_DECRYPTED);
                assert_eq!(raw, vec![0x03, 0x00, 0x38]);
            }
            other => panic!("ожидался SendPacket, пришло {other:?}"),
        }
        assert_eq!(stats.sent_packet, Some(3));
        assert_eq!(stats.send_ack, Some(0));
        assert!(
            stats
                .format_summary(&opts)
                .contains("send: frame_len=3 ack_status=0")
        );
        assert!(stats.to_json(&opts).contains("\"sent_packet\":3"));
    }

    #[test]
    fn watch_waits_for_in_game_before_sending() {
        let mut transport = MockTransport {
            peer_closed: true,
            ..MockTransport::default()
        };
        transport.incoming.push_back(valid_ack_frame());

        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.send_hex = Some(vec![0x03, 0x00, 0x38]);

        let stats = run_watch(&mut transport, &opts, None).unwrap();

        // До `InGame` кадр не уходит: адаптер отклонил бы его по стадии.
        assert_eq!(stats.sent_packet, None);
        assert_eq!(stats.send_ack, None);
        let sent_packets = transport
            .sent
            .iter()
            .filter(|frame| {
                matches!(
                    Message::decode_frame(frame).map(|(_, msg)| msg),
                    Ok(Message::SendPacket { .. })
                )
            })
            .count();
        assert_eq!(sent_packets, 0);
        assert!(stats.format_summary(&opts).contains("send: не отправлен"));
    }

    #[test]
    fn watch_stops_on_duration_with_duration_elapsed() {
        let mut transport = MockTransport::default();
        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.duration_ms = Some(30);

        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert_eq!(stats.stop_reason, StopReason::DurationElapsed);
        // Фактическое время не должно превышать запрошенный дедлайн заметно
        // (допуск на планировщик).
        assert!(stats.elapsed_ms < 250, "elapsed_ms={}", stats.elapsed_ms);
        assert_eq!(stats.requested_ms, Some(30));
    }

    #[test]
    fn watch_reports_transport_error_as_fatal_not_success() {
        let mut transport = MockTransport {
            fatal_read: Some(5),
            ..MockTransport::default()
        };
        let mut opts = opts_example();
        opts.ping_ms = 0;

        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert!(stats.fatal_error.is_some());
        let json = stats.to_json(&opts);
        assert!(json.contains("\"status\":\"error\""));
        assert!(json.contains("\"message\""));
    }

    #[test]
    fn watch_reports_dump_flush_error_as_fatal() {
        let mut transport = MockTransport::default();
        transport.incoming.push_back(valid_ack_frame());
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 5,
                stream: StreamKind::Game,
                pkt_flags: ghostline_proto::PKT_DECRYPTED,
                raw: vec![0x03, 0x00, 0x38],
            }
            .encode_frame(0, 1)
            .unwrap(),
        );
        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.max_packets = Some(1);

        let mut writer = FailingFlushWriter;
        let stats = run_watch(&mut transport, &opts, Some(&mut writer)).unwrap();
        assert!(stats.fatal_error.is_some());
        assert_eq!(stats.packet_in, 1);
        assert!(stats.to_json(&opts).contains("\"status\":\"error\""));
    }

    #[test]
    fn watch_deadline_is_not_exceeded_by_slow_send() {
        // Задержанная запись Ping не должна растягивать окно: дедлайн остаётся
        // общим для отправки и чтения (регресс прогона 16576, шаг 4).
        let mut transport = MockTransport {
            send_delay: Some(Duration::from_millis(40)),
            ..MockTransport::default()
        };
        let mut opts = opts_example();
        opts.duration_ms = Some(50);
        opts.ping_ms = 1;

        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert!(
            stats.elapsed_ms < 400,
            "дедлайн нарушен: elapsed_ms={}",
            stats.elapsed_ms
        );
    }

    #[test]
    fn watch_passes_absolute_deadline_to_send_and_recv() {
        // Транспорт запоминает дедлайны; проверяем, что общий абсолютный предел
        // доходит и до отправки, и до чтения, и что фактическое время уложилось
        // в запрошенное окно с малым допуском планировщика (шаг 7.2 плана 12).
        let mut transport = DeadlineRecordingTransport::default();
        let mut opts = opts_example();
        opts.duration_ms = Some(60);
        opts.ping_ms = 20;

        let stats = run_watch(&mut transport, &opts, None).unwrap();

        assert!(
            !transport.recv_deadlines.is_empty(),
            "recv не получил ни одного дедлайна"
        );
        assert!(
            !transport.send_deadlines.is_empty(),
            "send не получил ни одного дедлайна"
        );
        assert!(
            transport.recv_deadlines.iter().all(|d| d.is_some()),
            "recv вызван без дедлайна"
        );
        assert!(
            transport.send_deadlines.iter().all(|d| d.is_some()),
            "send вызван без дедлайна"
        );
        // Серьёзное превышение (как прежние 50/400) должно ловиться тестом.
        assert!(
            stats.elapsed_ms < 250,
            "окно нарушено: elapsed_ms={} при запросе {:?}",
            stats.elapsed_ms,
            opts.duration_ms
        );
        assert_eq!(stats.stop_reason, StopReason::DurationElapsed);
    }

    #[test]
    fn json_null_fields_when_no_hello_ack() {
        let opts = opts_example();
        let stats = WatchStats::default();
        let json = stats.to_json(&opts);
        assert!(json.contains("\"host_pid\":null"));
        assert!(json.contains("\"protocol\":null"));
        assert!(json.contains("\"session_id\":null"));
        assert!(json.contains("\"stop_reason\":\"duration_elapsed\""));
        assert!(json.contains("\"requested_ms\":null"));
    }

    #[test]
    fn caps_string_lists_known_flags() {
        let s = caps_to_string(ghostline_proto::CAP_PACKET_IN | ghostline_proto::CAP_SEND_PACKET);
        assert!(s.contains("packet_in"));
        assert!(s.contains("send_packet"));
        assert_eq!(caps_to_string(0), "0x00000000(none)");
    }

    #[test]
    fn no_raw_masks_payload_marker_in_all_outputs() {
        // `--no-raw`: маркер не должен попасть ни в дамп, ни в сводку, ни в JSON.
        // Сохраняются направление, длина и количество событий.
        let marker = b"GHOSTLINE-SECRET-MARKER";
        let mut packet = vec![0x14, 0x00];
        packet.extend_from_slice(marker);

        let mut transport = MockTransport::default();
        transport.incoming.push_back(valid_ack_frame());
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 5,
                stream: StreamKind::Game,
                pkt_flags: ghostline_proto::PKT_DECRYPTED,
                raw: packet.clone(),
            }
            .encode_frame(0, 1)
            .unwrap(),
        );

        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.max_packets = Some(1);
        opts.raw = false;

        let mut dump = Vec::new();
        let stats = run_watch(&mut transport, &opts, Some(&mut dump)).unwrap();

        let dump_text = String::from_utf8(dump).unwrap();
        let summary = stats.format_summary(&opts);
        let json = stats.to_json(&opts);

        for output in [&dump_text, &summary, &json] {
            assert!(
                !output.contains("GHOSTLINE-SECRET-MARKER"),
                "маркер найден как строка: {output}"
            );
            assert!(
                !output.contains("hex="),
                "сырые байты попали в вывод: {output}"
            );
            assert!(
                !output.contains("47534f53544c494e45"),
                "маркер найден как hex: {output}"
            );
        }

        // Метаданные сохранены: направление, длина пакета (2 + marker.len()).
        assert!(dump_text.contains("IN stream=game"));
        assert!(dump_text.contains(&format!("len={}", packet.len())));
        assert_eq!(stats.packet_in, 1);
        assert_eq!(stats.in_bytes, packet.len() as u64);
    }

    #[test]
    fn default_watch_includes_full_bytes_in_dump_and_summary() {
        // По умолчанию сырые байты пишутся: hex в дампе и prefix в сводке.
        let packet = vec![0x03, 0x00, 0x38];
        let mut transport = MockTransport::default();
        transport.incoming.push_back(valid_ack_frame());
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 7,
                stream: StreamKind::Game,
                pkt_flags: ghostline_proto::PKT_DECRYPTED,
                raw: packet.clone(),
            }
            .encode_frame(0, 1)
            .unwrap(),
        );

        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.max_packets = Some(1);

        let mut dump = Vec::new();
        let stats = run_watch(&mut transport, &opts, Some(&mut dump)).unwrap();
        let dump_text = String::from_utf8(dump).unwrap();
        assert!(dump_text.contains("len=3 hex=030038"));
        assert!(stats.format_summary(&opts).contains("prefix=030038"));
    }

    #[test]
    fn login_stream_bytes_are_written_without_mask() {
        // Маскировки нет (решение владельца): login-кадр пишется в дамп как есть,
        // включая hex и префикс сводки. Защита — в том, что дампы не попадают
        // в репозиторий и не публикуются.
        let login = b"LOGIN=admin\0PASSWORD=secret".to_vec();
        let mut transport = MockTransport::default();
        transport.incoming.push_back(valid_ack_frame());
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 1,
                stream: StreamKind::Login,
                pkt_flags: ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                raw: login.clone(),
            }
            .encode_frame(0, 1)
            .unwrap(),
        );

        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.max_packets = Some(1);

        let mut dump = Vec::new();
        let stats = run_watch(&mut transport, &opts, Some(&mut dump)).unwrap();
        let dump_text = String::from_utf8(dump).unwrap();
        assert!(dump_text.contains(&format!(
            "IN stream=login flags=0x05 len={} hex={}",
            login.len(),
            hex(&login)
        )));
        let prefix = &login[..login.len().min(SUMMARY_PREFIX_BYTES)];
        assert!(
            stats
                .format_summary(&opts)
                .contains(&format!("prefix={}", hex(prefix)))
        );
        assert_eq!(stats.packet_in, 1);
    }

    #[test]
    fn session_state_frames_are_traced_in_order() {
        // Порядок событий (S2-IF-12): стадия приходит до пакета, который её
        // вызвал; повторное объявление той же стадии не создаёт переход.
        let mut transport = MockTransport::default();
        transport.incoming.push_back(valid_ack_frame());
        for (seq, phase) in [
            (1, SessionPhase::Login),
            (2, SessionPhase::Login),
            (3, SessionPhase::InGame),
        ] {
            transport.incoming.push_back(
                Message::SessionState {
                    tick_ms: seq as u64,
                    state: phase,
                    reason_code: 0,
                }
                .encode_frame(0, seq)
                .unwrap(),
            );
        }
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 4,
                stream: StreamKind::Game,
                pkt_flags: ghostline_proto::PKT_DECRYPTED,
                raw: vec![0x03, 0x00, 0x38],
            }
            .encode_frame(0, 4)
            .unwrap(),
        );

        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.max_packets = Some(1);

        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert_eq!(stats.session_states, 3);
        assert_eq!(
            stats.session_trace,
            vec![SessionPhase::Login, SessionPhase::InGame]
        );
        assert_eq!(stats.packet_in, 1);
        let summary = stats.format_summary(&opts);
        assert!(summary.contains("session: Login -> InGame"));
        assert!(stats.to_json(&opts).contains("\"session_phase\":3"));
    }

    #[test]
    fn no_raw_flag_disables_bytes() {
        let args = ["watch", "--pid", "77", "--no-raw"]
            .map(String::from)
            .to_vec();
        let opts = parse_args(&args).unwrap();
        assert!(!opts.raw);
    }

    #[test]
    fn run_id_reaches_dump_summary_and_json() {
        let mut opts = opts_example();
        opts.ping_ms = 0;
        // Без дедлайна и без предела пустой транспорт крутится вечно — задаём
        // короткий предел пакетов, чтобы наблюдение завершилось.
        opts.max_packets = Some(1);
        opts.run_id = Some("20261203-034844-abcdef01".to_owned());

        let mut transport = MockTransport::default();
        transport.incoming.push_back(valid_ack_frame());
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 1,
                stream: StreamKind::Game,
                pkt_flags: ghostline_proto::PKT_DECRYPTED,
                raw: vec![0x03, 0x00, 0x38],
            }
            .encode_frame(0, 1)
            .unwrap(),
        );
        let mut dump = Vec::new();
        let stats = run_watch(&mut transport, &opts, Some(&mut dump)).unwrap();

        assert!(
            stats
                .format_summary(&opts)
                .contains("run_id: 20261203-034844-abcdef01")
        );
        assert!(
            stats
                .to_json(&opts)
                .contains("\"run_id\":\"20261203-034844-abcdef01\"")
        );
        assert_eq!(stats.run_id.as_deref(), Some("20261203-034844-abcdef01"));
    }

    #[test]
    fn run_id_is_null_when_not_provided() {
        let opts = opts_example();
        let stats = WatchStats::default();
        assert!(stats.to_json(&opts).contains("\"run_id\":null"));
    }

    #[test]
    fn incompatible_hello_ack_is_fatal() {
        // Чужой host_pid: соединение закрывается явной ошибкой (шаг 6.1).
        let mut transport = MockTransport::default();
        transport.incoming.push_back(
            Message::HelloAck {
                protocol: PROTOCOL_VERSION,
                abi: ABI_VERSION,
                capabilities: 0x0f,
                host_pid: 424242,
                generation: 1,
                session_id: 0xABCD,
                hwnd: 1,
            }
            .encode_frame(0, 0)
            .unwrap(),
        );
        let mut opts = opts_example();
        opts.ping_ms = 0;
        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert!(
            stats.fatal_error.is_some(),
            "чужой host_pid должен быть фатальным"
        );
        assert!(stats.to_json(&opts).contains("\"status\":\"error\""));

        // Несовместимый ABI — тоже отказ.
        let mut transport = MockTransport::default();
        transport.incoming.push_back(
            Message::HelloAck {
                protocol: PROTOCOL_VERSION,
                abi: ABI_VERSION + 1,
                capabilities: 0x0f,
                host_pid: 4242,
                generation: 1,
                session_id: 0xABCD,
                hwnd: 1,
            }
            .encode_frame(0, 0)
            .unwrap(),
        );
        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert!(stats.fatal_error.is_some());
    }

    #[test]
    fn events_before_ack_are_dropped_not_counted() {
        // Пакет приходит до HelloAck: он не должен пополнить дамп сессии
        // (шаг 6.2), но и не исчезает молча — учитывается отдельно.
        let mut transport = MockTransport::default();
        let early = Message::PacketIn {
            tick_ms: 1,
            stream: StreamKind::Game,
            pkt_flags: ghostline_proto::PKT_DECRYPTED,
            raw: vec![0x03, 0x00, 0x38],
        };
        transport
            .incoming
            .push_back(early.encode_frame(0, 1).unwrap());
        transport.incoming.push_back(
            Message::HelloAck {
                protocol: PROTOCOL_VERSION,
                abi: ABI_VERSION,
                capabilities: 0x0f,
                host_pid: 4242,
                generation: 1,
                session_id: 0xABCD,
                hwnd: 1,
            }
            .encode_frame(0, 2)
            .unwrap(),
        );
        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.max_packets = Some(1);
        opts.duration_ms = Some(30);

        let mut dump = Vec::new();
        let stats = run_watch(&mut transport, &opts, Some(&mut dump)).unwrap();
        assert_eq!(stats.events_before_ack, 1);
        assert_eq!(stats.packet_in, 0);
        let dump_text = String::from_utf8(dump).unwrap();
        assert!(!dump_text.contains("IN stream"));
        assert!(stats.format_summary(&opts).contains("events_before_ack: 1"));
        assert!(stats.to_json(&opts).contains("\"events_before_ack\":1"));
    }

    #[test]
    fn close_ms_measures_channel_silence_not_transport_close() {
        // `close_ms` — это время от последнего кадра до конца наблюдения, а не
        // время закрытия дескриптора. Последнее живёт в отдельном
        // `transport_close_ms`, который заполняет вызывающий (шаг 7.3).
        let mut transport = MockTransport::default();
        transport.incoming.push_back(valid_ack_frame());
        transport.peer_closed = true;
        let mut opts = opts_example();
        opts.ping_ms = 0;

        let stats = run_watch(&mut transport, &opts, None).unwrap();
        assert_eq!(stats.stop_reason, StopReason::PeerClosed);
        // Покадровое закрытие: молчание измеряется, отдельное поле не задано
        // (его ставит точка входа probe).
        assert!(stats.close_ms <= stats.elapsed_ms);
        assert_eq!(stats.transport_close_ms, None);
    }

    #[test]
    fn full_flags_include_raw_and_run_id() {
        let args = [
            "watch", "--pid", "77", "--raw", "--run-id", "abc-123", "--json",
        ]
        .map(String::from)
        .to_vec();
        let opts = parse_args(&args).unwrap();
        assert!(opts.raw);
        assert_eq!(opts.run_id.as_deref(), Some("abc-123"));
    }

    #[test]
    fn auto_login_flags_are_parsed_and_cannot_be_mixed_with_send_hex() {
        let args = [
            "watch",
            "--pid",
            "77",
            "--auto-login",
            "--auto-login-server",
            "7",
            "--auto-login-slot",
            "3",
        ]
        .map(String::from)
        .to_vec();
        let opts = parse_args(&args).unwrap();
        assert_eq!(
            opts.auto_login,
            Some(AutoLoginOptions {
                server_id: 7,
                slot: 3,
                synthetic_server_login: false,
                engine_server_login: false,
                synthetic_server_list: false,
                initial_delay_ms: 500,
                packet_delay_ms: 5000
            })
        );
        assert!(opts.send_hex.is_none());

        // Флаг экспериментального синтетического `RequestServerLogin`.
        let synthetic = [
            "watch",
            "--pid",
            "77",
            "--auto-login",
            "--auto-login-synthetic-server-login",
        ]
        .map(String::from)
        .to_vec();
        assert!(
            parse_args(&synthetic)
                .unwrap()
                .auto_login
                .unwrap()
                .synthetic_server_login
        );

        let mixed = [
            "watch",
            "--pid",
            "77",
            "--auto-login",
            "--send-hex",
            "030038",
        ]
        .map(String::from)
        .to_vec();
        assert!(parse_args(&mixed).is_err());
    }

    #[test]
    fn auto_login_scenario_walks_server_frames() {
        let mut scenario = AutoLogin::new(AutoLoginOptions {
            server_id: 7,
            slot: 3,
            synthetic_server_login: false,
            engine_server_login: false,
            synthetic_server_list: false,
            initial_delay_ms: 0,
            packet_delay_ms: 0,
        });
        let login_ok = login_ok_frame_bytes(0x1111_1111, 0x2222_2222);
        // Сокетный дубль зашифрован и не должен запускать сценарий.
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_AUTH_STREAM,
                    &login_ok
                )
                .is_empty()
        );
        let first = scenario.on_packet(
            StreamKind::Login,
            ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
            &login_ok,
        );
        // `RequestServerList` шлёт клиент после локального соглашения; сценарий
        // его не дублирует и только запоминает идентификаторы сессии.
        assert!(first.is_empty());
        assert!(scenario.login_ids.is_some());
        // Повторный LoginOk ничего не меняет.
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &login_ok,
                )
                .is_empty()
        );
        // До клиентского `0x05` список серверов ещё не запрашивался.
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &packet(0x04),
                )
                .is_empty()
        );
        // Клиент подтвердил соглашение и отправил `RequestServerList`.
        assert!(scenario.note_client_request_server_list());
        assert!(!scenario.note_client_request_server_list());
        // `ServerList` только показывает окно выбора сервера: синтетический
        // `RequestServerLogin` по умолчанию не отправляется.
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &packet(0x04),
                )
                .is_empty()
        );
        // Человек выбрал сервер, клиент отправил `0x02` сам.
        assert!(scenario.note_client_request_server_login());
        assert!(!scenario.note_client_request_server_login());
        let third = scenario.on_packet(
            StreamKind::Game,
            ghostline_proto::PKT_DECRYPTED,
            &packet(0x13),
        );
        // Реакция отложена: кадр уходит по истечении задержки после списка.
        assert!(third.is_empty());
        assert_eq!(
            scenario.frames_if_due(Instant::now()),
            vec![AutoLoginFrame::SendPacket {
                stream: StreamKind::Game,
                raw: character_selected_frame(3),
            }]
        );
        let fourth = scenario.on_packet(
            StreamKind::Game,
            ghostline_proto::PKT_DECRYPTED,
            &packet(0x15),
        );
        // Штатный клиент после `CharSelected` сам шлёт `0xD0` и `EnterWorld`,
        // поэтому сценарий дублировать их не должен.
        assert!(fourth.is_empty());
        assert!(scenario.fallback_frames_if_due(Instant::now()).is_empty());

        // Резервный путь: клиент молчит дольше таймаута — вход отправляем сами.
        let after_timeout = Instant::now() + ENTER_WORLD_FALLBACK;
        let fallback = scenario.fallback_frames_if_due(after_timeout);
        assert_eq!(fallback.len(), 2);
        assert_eq!(
            fallback[0],
            AutoLoginFrame::SendPacket {
                stream: StreamKind::Game,
                raw: REQUEST_KEY_MAPPING.to_vec(),
            }
        );
        assert_eq!(
            fallback[1],
            AutoLoginFrame::SendPacket {
                stream: StreamKind::Game,
                raw: ENTER_WORLD_TARGET_BUILD.to_vec(),
            }
        );
        assert!(scenario.fallback_frames_if_due(after_timeout).is_empty());
        assert!(scenario.confirm_world(StreamKind::Game));
        assert!(!scenario.confirm_world(StreamKind::Game));
    }

    #[test]
    fn auto_login_synthetic_server_login_is_delayed() {
        let mut scenario = AutoLogin::new(AutoLoginOptions {
            server_id: 7,
            slot: 3,
            synthetic_server_login: true,
            engine_server_login: false,
            synthetic_server_list: false,
            initial_delay_ms: 0,
            packet_delay_ms: 0,
        });
        let login_ok = login_ok_frame_bytes(0x1111_1111, 0x2222_2222);
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &login_ok,
                )
                .is_empty()
        );
        assert!(scenario.note_client_request_server_list());
        let scheduled = scenario.on_packet(
            StreamKind::Login,
            ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
            &packet(0x04),
        );
        // Реакция отложена общей паузой сценария.
        assert!(scheduled.is_empty());
        assert_eq!(
            scenario.frames_if_due(Instant::now()),
            vec![AutoLoginFrame::SendPacket {
                stream: StreamKind::Login,
                raw: login_request_frame(0x02, (0x1111_1111, 0x2222_2222), 7),
            }]
        );
        // Клиент сам отправил `0x02`: повторные синтетические попытки не нужны.
        assert!(scenario.note_client_request_server_login());
        assert!(!scenario.note_client_request_server_login());
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &packet(0x04),
                )
                .is_empty()
        );
        assert!(scenario.frames_if_due(Instant::now()).is_empty());
    }

    #[test]
    fn auto_login_engine_server_login_uses_server_list_entry() {
        let mut scenario = AutoLogin::new(AutoLoginOptions {
            server_id: 7,
            slot: 3,
            synthetic_server_login: false,
            engine_server_login: true,
            synthetic_server_list: false,
            initial_delay_ms: 0,
            packet_delay_ms: 0,
        });
        let login_ok = login_ok_frame_bytes(0x1111_1111, 0x2222_2222);
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &login_ok,
                )
                .is_empty()
        );
        assert!(scenario.note_client_request_server_list());

        // Нужный сервер стоит вторым: сценарий обязан взять его запись, а не
        // первую в списке.
        let list = server_list_frame(&[
            (1, [0x05, 0x4b, 0xba, 0x12], 7778),
            (7, [0x0a, 0x00, 0x00, 0x01], 7779),
        ]);
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &list,
                )
                .is_empty()
        );
        assert_eq!(
            scenario.frames_if_due(Instant::now()),
            vec![AutoLoginFrame::ServerLogin {
                server_id: 7,
                ip: 0x0100_000a,
                port: 7779,
            }]
        );

        // Клиент сам отправил `0x02` после вызова: повторный список не
        // планирует новый запрос.
        assert!(scenario.note_client_request_server_login());
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &list,
                )
                .is_empty()
        );
        assert!(scenario.frames_if_due(Instant::now()).is_empty());
    }

    #[test]
    fn auto_login_engine_server_login_is_cancelled_by_client_request() {
        let mut scenario = AutoLogin::new(AutoLoginOptions {
            server_id: 7,
            slot: 3,
            synthetic_server_login: false,
            engine_server_login: true,
            synthetic_server_list: false,
            initial_delay_ms: 1500,
            packet_delay_ms: 1500,
        });
        let login_ok = login_ok_frame_bytes(0x1111_1111, 0x2222_2222);
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &login_ok,
                )
                .is_empty()
        );
        assert!(scenario.note_client_request_server_list());
        let list = server_list_frame(&[(7, [0x0a, 0x00, 0x00, 0x01], 7779)]);
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &list,
                )
                .is_empty()
        );
        // Запрос ещё ждёт паузы, но человек успел выбрать сервер сам.
        assert!(scenario.next_pending_at().is_some());
        assert!(scenario.note_client_request_server_login());
        assert!(scenario.frames_if_due(Instant::now()).is_empty());
        assert!(scenario.next_pending_at().is_none());
    }

    #[test]
    fn auto_login_engine_server_login_skips_unknown_or_short_server_list() {
        let mut scenario = AutoLogin::new(AutoLoginOptions {
            server_id: 7,
            slot: 3,
            synthetic_server_login: false,
            engine_server_login: true,
            synthetic_server_list: false,
            initial_delay_ms: 0,
            packet_delay_ms: 0,
        });
        let login_ok = login_ok_frame_bytes(0x1111_1111, 0x2222_2222);
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &login_ok,
                )
                .is_empty()
        );
        assert!(scenario.note_client_request_server_list());
        // Обрезанный кадр и список без нужного `serverId` не дают запроса.
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &packet(0x04),
                )
                .is_empty()
        );
        let other = server_list_frame(&[(1, [0x05, 0x4b, 0xba, 0x12], 7778)]);
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &other,
                )
                .is_empty()
        );
        assert!(scenario.frames_if_due(Instant::now()).is_empty());
    }

    #[test]
    fn server_list_entry_reads_id_ip_port() {
        let list = server_list_frame(&[
            (1, [0x05, 0x4b, 0xba, 0x12], 7778),
            (0x3a, [0x36, 0x25, 0xa9, 0x27], 7777),
        ]);
        assert_eq!(
            server_list_entry(&list, 1),
            Some(ServerListEntry {
                id: 1,
                ip: 0x12ba_4b05,
                port: 7778,
            })
        );
        assert_eq!(
            server_list_entry(&list, 0x3a),
            Some(ServerListEntry {
                id: 0x3a,
                ip: 0x27a9_2536,
                port: 7777,
            })
        );
        assert_eq!(server_list_entry(&list, 2), None);
        assert_eq!(
            server_list_entry(&list[..SERVER_LIST_HEADER_LEN + 5], 1),
            None
        );
    }

    #[test]
    fn auto_login_synthetic_server_list_retries_until_server_list() {
        let mut scenario = AutoLogin::new(AutoLoginOptions {
            server_id: 7,
            slot: 3,
            synthetic_server_login: false,
            engine_server_login: false,
            synthetic_server_list: true,
            initial_delay_ms: 500,
            packet_delay_ms: 5000,
        });
        let login_ok = login_ok_frame_bytes(0x1111_1111, 0x2222_2222);
        let scheduled_at = Instant::now();
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &login_ok,
                )
                .is_empty()
        );
        // Первая попытка ждёт короткую `initial_delay_ms`, а не полный предел:
        // экран соглашения обычно готов раньше, а ранний кадр 0.1.206 терялся.
        assert!(scenario.frames_if_due(Instant::now()).is_empty());
        let first_due = scenario.next_pending_at().expect("кадр запланирован");
        assert!(first_due.duration_since(scheduled_at) >= Duration::from_millis(400));
        assert_eq!(
            scenario.frames_if_due(first_due),
            vec![AutoLoginFrame::SendPacket {
                stream: StreamKind::Login,
                raw: login_request_frame(0x05, (0x1111_1111, 0x2222_2222), 7),
            }]
        );

        // Сервер не ответил: сценарий планирует повтор с удвоенной паузой.
        scenario.note_server_list_sent();
        let retry_due = scenario.next_pending_at().expect("повтор запланирован");
        assert_eq!(
            scenario.frames_if_due(retry_due),
            vec![AutoLoginFrame::SendPacket {
                stream: StreamKind::Login,
                raw: login_request_frame(0x05, (0x1111_1111, 0x2222_2222), 7),
            }]
        );

        // Ответный `ServerList` подтверждает готовность и снимает повтор.
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &packet(0x04),
                )
                .is_empty()
        );
        assert!(scenario.frames_if_due(Instant::now()).is_empty());
        assert!(scenario.next_pending_at().is_none());

        // Повторный LoginOk уже не перепланирует кадр: идентификаторы сессии
        // запомнены один раз.
        assert!(scenario.login_ids.is_some());

        // Клиент успел подтвердить соглашение сам: отложенный синтетический
        // `0x05` отменяется.
        let mut second = AutoLogin::new(AutoLoginOptions {
            server_id: 7,
            slot: 3,
            synthetic_server_login: false,
            engine_server_login: false,
            synthetic_server_list: true,
            initial_delay_ms: 500,
            packet_delay_ms: 5000,
        });
        assert!(
            second
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &login_ok,
                )
                .is_empty()
        );
        let due = second.next_pending_at().expect("кадр запланирован");
        assert!(second.note_client_request_server_list());
        assert!(second.frames_if_due(due).is_empty());
        assert!(second.next_pending_at().is_none());
    }

    #[test]
    fn auto_login_synthetic_server_list_stops_after_limit() {
        let mut scenario = AutoLogin::new(AutoLoginOptions {
            server_id: 7,
            slot: 3,
            synthetic_server_login: false,
            engine_server_login: false,
            synthetic_server_list: true,
            initial_delay_ms: 0,
            packet_delay_ms: 0,
        });
        let login_ok = login_ok_frame_bytes(0x1111_1111, 0x2222_2222);
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &login_ok,
                )
                .is_empty()
        );
        // Каждая отправка без ответа планирует следующую, пока не исчерпан
        // лимит: четыре попытки, затем сценарий ждёт человека или отказа.
        for _ in 0..MAX_SERVER_LIST_ATTEMPTS {
            let due = scenario.next_pending_at().expect("попытка запланирована");
            assert_eq!(scenario.frames_if_due(due).len(), 1);
            scenario.note_server_list_sent();
        }
        assert!(scenario.next_pending_at().is_none());
    }

    #[test]
    fn auto_login_repeats_server_list_when_client_ignores_login() {
        let mut scenario = AutoLogin::new(AutoLoginOptions {
            server_id: 7,
            slot: 3,
            synthetic_server_login: false,
            engine_server_login: true,
            synthetic_server_list: true,
            initial_delay_ms: 0,
            packet_delay_ms: 0,
        });
        let login_ok = login_ok_frame_bytes(0x1111_1111, 0x2222_2222);
        let list = server_list_frame(&[(7, [0x0a, 0x00, 0x00, 0x01], 7779)]);
        let auth_flags = ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM;

        assert!(
            scenario
                .on_packet(StreamKind::Login, auth_flags, &login_ok)
                .is_empty()
        );
        assert_eq!(scenario.frames_if_due(Instant::now()).len(), 1);
        scenario.note_server_list_sent();

        // Сервер принял `0x05` и ответил списком: сценарий просит клиента
        // выбрать сервер.
        assert!(
            scenario
                .on_packet(StreamKind::Login, auth_flags, &list)
                .is_empty()
        );
        assert_eq!(
            scenario.frames_if_due(Instant::now()),
            vec![AutoLoginFrame::ServerLogin {
                server_id: 7,
                ip: 0x0100_000a,
                port: 7779,
            }]
        );
        scenario.note_server_login_sent();

        // Клиент не отреагировал на вызов: ни `0x02`, ни игровых кадров.
        // Признак готовности экрана не подтверждён, поэтому `0x05` повторяется.
        assert_eq!(
            scenario.frames_if_due(Instant::now() + Duration::from_secs(1)),
            vec![AutoLoginFrame::SendPacket {
                stream: StreamKind::Login,
                raw: login_request_frame(0x05, (0x1111_1111, 0x2222_2222), 7),
            }]
        );
        scenario.note_server_list_sent();

        // Повторный список и успешный ответ клиента снимают ожидание: через
        // любое время новых `0x05` не будет.
        assert!(
            scenario
                .on_packet(StreamKind::Login, auth_flags, &list)
                .is_empty()
        );
        assert_eq!(
            scenario
                .frames_if_due(Instant::now() + Duration::from_secs(1))
                .len(),
            1
        );
        scenario.note_server_login_sent();
        assert!(scenario.note_client_request_server_login());
        assert!(
            scenario
                .frames_if_due(Instant::now() + Duration::from_secs(30))
                .is_empty()
        );
        assert!(scenario.next_pending_at().is_none());
    }

    #[test]
    fn auto_login_synthetic_server_login_retries_on_repeated_server_list() {
        let mut scenario = AutoLogin::new(AutoLoginOptions {
            server_id: 7,
            slot: 3,
            synthetic_server_login: true,
            engine_server_login: false,
            synthetic_server_list: false,
            initial_delay_ms: 0,
            packet_delay_ms: 0,
        });
        let login_ok = login_ok_frame_bytes(0x1111_1111, 0x2222_2222);
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &login_ok,
                )
                .is_empty()
        );
        assert!(scenario.note_client_request_server_list());
        for _ in 0..MAX_SERVER_LOGIN_ATTEMPTS {
            assert!(
                scenario
                    .on_packet(
                        StreamKind::Login,
                        ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                        &packet(0x04),
                    )
                    .is_empty()
            );
            assert_eq!(scenario.frames_if_due(Instant::now()).len(), 1);
        }
        // Лимит исчерпан: следующий список уже не вызывает отправку.
        assert!(
            scenario
                .on_packet(
                    StreamKind::Login,
                    ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                    &packet(0x04),
                )
                .is_empty()
        );
        assert!(scenario.frames_if_due(Instant::now()).is_empty());
    }

    #[test]
    fn client_packet_filter_ignores_synthetic_echo() {
        use ghostline_proto::{PKT_AUTH_STREAM, PKT_DECRYPTED, PKT_SYNTHETIC};

        // Реальные кадры клиента: расшифрованный login и игровой.
        assert!(is_client_packet(PKT_DECRYPTED | PKT_AUTH_STREAM));
        assert!(is_client_packet(PKT_DECRYPTED));
        // Собственный `SendPacket` адаптера помечен `PKT_SYNTHETIC`.
        assert!(!is_client_packet(PKT_DECRYPTED | PKT_SYNTHETIC));
        assert!(!is_client_packet(
            PKT_DECRYPTED | PKT_SYNTHETIC | PKT_AUTH_STREAM
        ));
        // Зашифрованный кадр без расшифровки действием человека не считается.
        assert!(!is_client_packet(0));
    }

    #[test]
    fn auto_login_notes_client_enter_world_and_skips_fallback() {
        let mut scenario = AutoLogin::new(AutoLoginOptions {
            server_id: 7,
            slot: 3,
            synthetic_server_login: false,
            engine_server_login: false,
            synthetic_server_list: false,
            initial_delay_ms: 0,
            packet_delay_ms: 0,
        });
        assert!(
            scenario
                .on_packet(
                    StreamKind::Game,
                    ghostline_proto::PKT_DECRYPTED,
                    &packet(0x13)
                )
                .is_empty()
        );
        assert_eq!(scenario.frames_if_due(Instant::now()).len(), 1);
        assert!(
            scenario
                .on_packet(
                    StreamKind::Game,
                    ghostline_proto::PKT_DECRYPTED,
                    &packet(0x15)
                )
                .is_empty()
        );
        // Клиент прислал собственный `EnterWorld` — резерв не нужен.
        assert!(scenario.note_client_enter_world());
        assert!(!scenario.note_client_enter_world());
        let after_timeout = Instant::now() + ENTER_WORLD_FALLBACK;
        assert!(scenario.fallback_frames_if_due(after_timeout).is_empty());
    }

    #[test]
    fn auto_login_retries_rejected_character_selection_once() {
        let mut scenario = AutoLogin::new(AutoLoginOptions {
            server_id: 7,
            slot: 3,
            synthetic_server_login: false,
            engine_server_login: false,
            synthetic_server_list: false,
            initial_delay_ms: 0,
            packet_delay_ms: 0,
        });
        // Первый список: отправка запланирована.
        assert!(
            scenario
                .on_packet(
                    StreamKind::Game,
                    ghostline_proto::PKT_DECRYPTED,
                    &packet(0x13)
                )
                .is_empty()
        );
        assert_eq!(scenario.frames_if_due(Instant::now()).len(), 1);
        // Сервер не принял выбор и прислал список снова: каждая следующая
        // попытка планируется, пока не исчерпан лимит.
        for _ in 1..MAX_CHARACTER_SELECT_ATTEMPTS {
            assert!(
                scenario
                    .on_packet(
                        StreamKind::Game,
                        ghostline_proto::PKT_DECRYPTED,
                        &packet(0x13)
                    )
                    .is_empty()
            );
            assert!(scenario.character_selection_rejected());
            assert_eq!(scenario.frames_if_due(Instant::now()).len(), 1);
        }
        // Лимит исчерпан: повторный список больше не планирует отправку.
        assert!(
            scenario
                .on_packet(
                    StreamKind::Game,
                    ghostline_proto::PKT_DECRYPTED,
                    &packet(0x13)
                )
                .is_empty()
        );
        assert!(scenario.character_selection_rejected());
        assert!(scenario.frames_if_due(Instant::now()).is_empty());
    }

    #[test]
    fn auto_login_client_character_selection_cancels_delayed_frame() {
        let mut scenario = AutoLogin::new(AutoLoginOptions {
            server_id: 7,
            slot: 3,
            synthetic_server_login: false,
            engine_server_login: false,
            synthetic_server_list: false,
            initial_delay_ms: 1500,
            packet_delay_ms: 1500,
        });
        assert!(
            scenario
                .on_packet(
                    StreamKind::Game,
                    ghostline_proto::PKT_DECRYPTED,
                    &packet(0x13)
                )
                .is_empty()
        );
        // Человек выбрал персонажа сам: отложенная отправка отменяется, и
        // сервер не получает второй выбор.
        assert!(scenario.note_client_character_selected());
        assert!(!scenario.note_client_character_selected());
        assert!(scenario.frames_if_due(Instant::now()).is_empty());
    }

    #[test]
    fn watch_auto_login_selects_character_and_confirms_world() {
        let mut transport = MockTransport::default();
        transport.incoming.push_back(valid_ack_frame());
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 10,
                stream: StreamKind::Login,
                pkt_flags: ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                raw: login_ok_frame_bytes(0x1111_1111, 0x2222_2222),
            }
            .encode_frame(0, 1)
            .unwrap(),
        );
        // Клиент после локального соглашения сам отправил RequestServerList.
        transport.incoming.push_back(
            Message::PacketOut {
                tick_ms: 15,
                stream: StreamKind::Login,
                pkt_flags: ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                raw: packet(0x05),
            }
            .encode_frame(0, 2)
            .unwrap(),
        );
        // Человек выбрал сервер; клиент сам отправил RequestServerLogin.
        transport.incoming.push_back(
            Message::PacketOut {
                tick_ms: 25,
                stream: StreamKind::Login,
                pkt_flags: ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                raw: login_request_frame(0x02, (0x1111_1111, 0x2222_2222), 7),
            }
            .encode_frame(0, 3)
            .unwrap(),
        );
        for (tick, stream, pkt_flags, opcode) in [
            (
                20,
                StreamKind::Login,
                ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
                0x04,
            ),
            (30, StreamKind::Game, ghostline_proto::PKT_DECRYPTED, 0x13),
            (40, StreamKind::Game, ghostline_proto::PKT_DECRYPTED, 0x15),
        ] {
            transport.incoming.push_back(
                Message::PacketIn {
                    tick_ms: tick,
                    stream,
                    pkt_flags,
                    raw: packet(opcode),
                }
                .encode_frame(0, tick as u32)
                .unwrap(),
            );
        }
        // Клиент сам отвечает на `CharSelected` собственным `EnterWorld`.
        transport.incoming.push_back(
            Message::PacketOut {
                tick_ms: 50,
                stream: StreamKind::Game,
                pkt_flags: ghostline_proto::PKT_DECRYPTED,
                raw: packet(0x03),
            }
            .encode_frame(0, 5)
            .unwrap(),
        );
        transport.incoming.push_back(
            Message::PacketIn {
                tick_ms: 60,
                stream: StreamKind::Game,
                pkt_flags: ghostline_proto::PKT_DECRYPTED,
                raw: packet(0x16),
            }
            .encode_frame(0, 6)
            .unwrap(),
        );

        let mut opts = opts_example();
        opts.ping_ms = 0;
        opts.duration_ms = Some(30);
        opts.auto_login = Some(AutoLoginOptions {
            server_id: 7,
            slot: 3,
            synthetic_server_login: false,
            engine_server_login: false,
            synthetic_server_list: false,
            initial_delay_ms: 0,
            packet_delay_ms: 0,
        });

        let stats = run_watch(&mut transport, &opts, None).unwrap();
        // Один кадр: CharacterSelected. `RequestServerList` и
        // `RequestServerLogin` отправил клиент, вход в мир — тоже клиент.
        assert_eq!(stats.auto_login_sent, 1);
        assert_eq!(stats.auto_login_acks, 0);
        assert!(stats.auto_login_entered_world);
        let summary = stats.format_summary(&opts);
        assert!(summary.contains(
            "auto_login: sent=1 engine_requests=0 acks=0 ack_errors=0 entered_world=true"
        ));
        assert!(summary.contains("client sent RequestServerList (agreement confirmed)"));
        assert!(summary.contains("client sent RequestServerLogin (server request accepted)"));
        assert!(summary.contains("CharSelectionInfo -> CharacterSelected(slot=3)"));
        assert!(!summary.contains("CharSelectionInfo repeated"));
        assert!(summary.contains("client sent EnterWorld"));
    }

    #[test]
    fn auto_login_schedules_auth_login_first_step() {
        let mut scenario = AutoLogin::new(AutoLoginOptions {
            initial_delay_ms: 0,
            packet_delay_ms: 0,
            ..AutoLoginOptions::default()
        });
        scenario.schedule_auth_login("user", "p@ss", 2);
        let frames = scenario.frames_if_due(Instant::now());
        assert_eq!(frames.len(), 1);
        match &frames[0] {
            AutoLoginFrame::AuthLogin {
                user,
                password,
                login_type,
            } => {
                assert_eq!(user, "user");
                assert_eq!(password, "p@ss");
                assert_eq!(*login_type, 2);
            }
            other => panic!("ожидался AuthLogin, получено {other:?}"),
        }
    }

    #[test]
    fn auto_login_cancels_pending_auth_login_when_client_logs_in() {
        let mut scenario = AutoLogin::new(AutoLoginOptions {
            initial_delay_ms: 0,
            packet_delay_ms: 0,
            ..AutoLoginOptions::default()
        });
        scenario.schedule_auth_login("user", "pass", 0);
        scenario.cancel_pending_auth_login();
        assert!(scenario.frames_if_due(Instant::now()).is_empty());
    }
}
