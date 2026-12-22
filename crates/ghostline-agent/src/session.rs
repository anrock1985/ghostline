//! Автоматический вход персонажа в мир.
//!
//! Машина повторяет шаги, которые делает человек в окнах клиента:
//! `LoginOk → RequestServerList → ServerList → RequestServerLogin → PlayOk →
//! CharSelectInfo → CharacterSelected → EnterWorld`. Пакеты входа собирает сам
//! клиент через адаптер, а агент лишь подаёт недостающие кадры и события.
//!
//! Всё состояние и решения здесь чистые: [`Instant`] передаётся снаружи, кадры
//! не отправляются. Поэтому сценарий проверяется на хосте без Windows.

use ghostline_l2::{LoginEvent, ServerInfo, WorldEvent, client};
use ghostline_proto::control::{LoginRequest, ServerEntry, SessionEvent};
use ghostline_proto::{SessionPhase, StreamKind};
use std::time::{Duration, Instant};

/// Пауза перед первой попыткой шага; дальше удваивается.
const INITIAL_DELAY: Duration = Duration::from_millis(500);
/// Предел паузы повторов.
const MAX_DELAY: Duration = Duration::from_millis(5_000);
/// Сколько повторять шаг, если сервер не подтвердил его.
const MAX_ATTEMPTS: u8 = 4;
/// Резервный вход в мир после `CharSelected`.
const ENTER_WORLD_FALLBACK: Duration = Duration::from_millis(5_000);
/// Полный предел входа: дальше сессия считается неуспешной.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(120);

/// Шаг, который агент должен выполнить.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginAction {
    SendPacket {
        stream: StreamKind,
        frame: Vec<u8>,
    },
    ServerLogin {
        server_id: u32,
        ip: u32,
        port: u32,
    },
    AuthLogin {
        user: String,
        password: String,
        login_type: u32,
    },
    Phase(SessionEvent),
    Error(String),
    NotReady(String),
}

#[derive(Debug, Clone)]
struct Pending {
    due: Instant,
    action: LoginAction,
}

/// Машина автовхода одной сессии.
pub struct LoginMachine {
    request: LoginRequest,
    phase: SessionPhase,
    login_ids: Option<(u32, u32)>,
    client_requested_server_list: bool,
    client_selected_server: bool,
    selected_character: bool,
    #[allow(dead_code)]
    character_object_id: u32,
    /// Имя выбранного персонажа: им же подтверждается вход в мир, если сервер
    /// выдал собственный объект под другим идентификатором.
    character_name: String,
    char_selected_at: Option<Instant>,
    entered_world: bool,
    fallback_sent: bool,
    pending: Option<Pending>,
    server_login_attempts: u8,
    character_select_attempts: u8,
    /// Адаптер один раз объявляет текущую стадию сразу после `Hello`.
    /// Для нового процесса это `Disconnected`: соединения ещё нет, и такое
    /// сообщение не должно выглядеть потерей связи.
    initial_state_announced: bool,
    started_at: Instant,
    failed: bool,
}

impl LoginMachine {
    pub fn new(request: LoginRequest, now: Instant) -> Self {
        Self {
            request,
            phase: SessionPhase::Login,
            login_ids: None,
            client_requested_server_list: false,
            client_selected_server: false,
            selected_character: false,
            character_object_id: 0,
            character_name: String::new(),
            char_selected_at: None,
            entered_world: false,
            fallback_sent: false,
            pending: None,
            server_login_attempts: 0,
            character_select_attempts: 0,
            initial_state_announced: false,
            started_at: now,
            failed: false,
        }
    }

    pub fn phase(&self) -> SessionPhase {
        self.phase
    }

    pub fn entered_world(&self) -> bool {
        self.entered_world
    }

    /// Машина сдалась: сессия жива, но шаг входа нужно повторить.
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// Машина запущена с пустыми реквизитами и ждёт ручного входа:
    /// кадры не отправляются, общий предел входа не применяется.
    /// После ручного `PlayOk` стадия уже `CharSelect`, поэтому вход
    /// с реквизитами требует `Relogin`.
    pub fn waiting_for_manual_login(&self) -> bool {
        !self.request.is_complete()
            && self.phase == SessionPhase::Login
            && !self.failed
            && !self.entered_world
    }

    /// Сессия запущена без реквизитов: машина только наблюдает стадию.
    pub fn has_empty_credentials(&self) -> bool {
        !self.request.is_complete()
    }

    pub fn character_object_id(&self) -> u32 {
        self.character_object_id
    }

    /// Первый шаг: передать реквизиты клиенту.
    ///
    /// `AuthLogin` вызывает клиентский обработчик, который сам открывает
    /// auth-соединение и проходит GameGuard. Если реквизитов нет, сессия ждёт
    /// ручного входа; машина не отправляет ничего, но объявляет стадию
    /// `Login`, чтобы приложение могло её наблюдать.
    pub fn start(&mut self, now: Instant) -> Vec<LoginAction> {
        let mut actions = Vec::new();
        self.phase = SessionPhase::Login;
        actions.push(LoginAction::Phase(SessionEvent::PhaseChanged {
            phase: SessionPhase::Login as u8,
            reason: 0,
        }));
        if !self.request.is_complete() {
            let _ = now;
            return actions;
        }
        actions.push(LoginAction::AuthLogin {
            user: self.request.user.clone(),
            password: self.request.password.clone(),
            login_type: self.request.login_type,
        });
        let _ = now;
        actions
    }

    pub fn on_login_event(&mut self, event: &LoginEvent, now: Instant) -> Vec<LoginAction> {
        if self.failed {
            return Vec::new();
        }
        // Без реквизитов автовход не начинается: ручной вход ведёт сам
        // клиент, машина не шлёт синтетические кадры и не выбирает
        // персонажа сама. Обновляется только наблюдаемая стадия.
        let manual = !self.request.is_complete();
        match event {
            LoginEvent::LoginOk { id1, id2 } => {
                if manual {
                    return Vec::new();
                }
                if self.login_ids.is_none() {
                    self.login_ids = Some((*id1, *id2));
                    if self.request.synthetic_server_list {
                        self.schedule(1, self.request_server_list_action(), now);
                    }
                }
                Vec::new()
            }
            LoginEvent::ServerList { servers } => {
                self.cancel_pending_login();
                if manual {
                    return Vec::new();
                }
                // Список миров публикуется наружу: приложение проверяет, что
                // нужный мир доступен, и подтверждает выбор по `selected_id`.
                let mut actions = vec![LoginAction::Phase(SessionEvent::Servers {
                    servers: servers.iter().copied().map(ServerEntry::from).collect(),
                    selected_id: u32::from(self.request.server_id),
                })];
                if self.client_selected_server {
                    return actions;
                }
                if self.server_login_attempts >= MAX_ATTEMPTS {
                    return actions;
                }
                if self.request.engine_server_login {
                    let Some(entry) = select_server(servers, self.request.server_id) else {
                        actions.extend(self.fail(format!(
                            "сервер {} отсутствует в списке",
                            self.request.server_id
                        )));
                        return actions;
                    };
                    self.server_login_attempts += 1;
                    let attempt = self.server_login_attempts;
                    self.schedule(
                        attempt,
                        LoginAction::ServerLogin {
                            server_id: entry.id,
                            ip: entry.ip,
                            port: entry.port,
                        },
                        now,
                    );
                    return actions;
                }
                if self.request.synthetic_server_login {
                    self.server_login_attempts += 1;
                    let attempt = self.server_login_attempts;
                    self.schedule(attempt, self.request_server_login_action(), now);
                }
                actions
            }
            LoginEvent::PlayOk { .. } => {
                self.cancel_pending_login();
                self.phase = SessionPhase::CharSelect;
                vec![LoginAction::Phase(SessionEvent::PhaseChanged {
                    phase: SessionPhase::CharSelect as u8,
                    reason: 0,
                })]
            }
            LoginEvent::CharacterSelection { characters } => {
                if manual {
                    return Vec::new();
                }
                // Вход без автоматического выбора: приложение само решает,
                // когда выбрать персонажа (команда `SelectCharacter`), поэтому
                // машина останавливается на стадии выбора и ничего не шлёт.
                if !self.request.auto_enter_world {
                    return Vec::new();
                }
                if self.selected_character && self.char_selected_at.is_none() {
                    // Сервер прислал список повторно: выбор не принят.
                    if self.character_select_attempts >= MAX_ATTEMPTS {
                        return Vec::new();
                    }
                } else if self.selected_character {
                    return Vec::new();
                }
                let slot = match self.resolve_slot(characters) {
                    Ok(slot) => slot,
                    Err(message) => return self.fail(message),
                };
                self.selected_character = true;
                self.character_select_attempts += 1;
                let attempt = self.character_select_attempts;
                self.schedule(
                    attempt,
                    match client::char_selected(slot) {
                        Ok(frame) => LoginAction::SendPacket {
                            stream: StreamKind::Game,
                            frame,
                        },
                        Err(error) => {
                            return self.fail(format!("CharacterSelected: {error}"));
                        }
                    },
                    now,
                );
                Vec::new()
            }
            LoginEvent::CharacterSelected { name, object_id } => {
                self.cancel_pending_character_select();
                self.character_object_id = *object_id;
                self.character_name = name.clone();
                if self.char_selected_at.is_none() {
                    self.char_selected_at = Some(now);
                }
                Vec::new()
            }
            LoginEvent::LoginFailed { reason } => {
                if manual {
                    return Vec::new();
                }
                self.fail(format!("сервер отклонил вход (reason={reason})"))
            }
            LoginEvent::KeyInit { .. }
            | LoginEvent::Unknown { .. }
            | LoginEvent::CharTemplates { .. }
            | LoginEvent::CharCreateOk
            | LoginEvent::CharCreateFail { .. } => Vec::new(),
        }
    }

    /// Клиент отправил кадр авторизационного потока.
    pub fn on_login_out(&mut self, opcode: u8, pkt_flags: u8, _now: Instant) {
        if pkt_flags & ghostline_proto::PKT_SYNTHETIC != 0 {
            return;
        }
        match opcode {
            0x05 => {
                self.client_requested_server_list = true;
                if matches!(
                    self.pending.as_ref().map(|pending| &pending.action),
                    Some(LoginAction::SendPacket { .. })
                ) {
                    self.pending = None;
                }
            }
            0x02 => {
                self.client_selected_server = true;
                self.cancel_pending_login();
            }
            _ => {}
        }
    }

    /// Клиент отправил кадр игрового потока.
    pub fn on_game_out(&mut self, opcode: u8, pkt_flags: u8, _now: Instant) {
        if pkt_flags & ghostline_proto::PKT_SYNTHETIC != 0 {
            return;
        }
        match opcode {
            0x0D => {
                self.selected_character = true;
                self.character_select_attempts = MAX_ATTEMPTS;
                self.cancel_pending_character_select();
            }
            0x03 => {
                // Клиент сам вошёл в мир; резервный кадр больше не нужен.
                self.fallback_sent = true;
            }
            _ => {}
        }
    }

    /// Игровое событие подтверждает выбор персонажа и вход в мир.
    ///
    /// `InGame` публикует вызывающий код по факту появления своего персонажа в
    /// модели мира: маркер адаптера приходит раньше загрузки мира и готовностью
    /// не является.
    pub fn on_world_event(&mut self, event: &WorldEvent, now: Instant) -> Vec<LoginAction> {
        if self.entered_world {
            return Vec::new();
        }
        if let WorldEvent::CharacterSelected { name, object_id } = event {
            self.character_object_id = *object_id;
            self.character_name = name.clone();
            if self.char_selected_at.is_none() {
                self.char_selected_at = Some(now);
            }
            self.cancel_pending_character_select();
            return Vec::new();
        }
        let entered = match event {
            WorldEvent::CharacterInfo { actor } => {
                self.is_own_identity(actor.object_id, &actor.name)
            }
            WorldEvent::UserInfo { actor } => {
                let is_own = self.character_object_id == 0
                    || self.is_own_identity(actor.object_id, &actor.name);
                if is_own && self.character_object_id != actor.object_id {
                    // В мире собственный объект может прийти под другим
                    // идентификатором, чем при подтверждении выбора. Имя уже
                    // совпало, поэтому дальше опираемся на фактический ID.
                    self.character_object_id = actor.object_id;
                }
                is_own
            }
            _ => false,
        };
        if !entered {
            return Vec::new();
        }
        self.entered_world = true;
        self.phase = SessionPhase::InGame;
        self.cancel_pending_character_select();
        Vec::new()
    }

    /// Совпадает ли объект с выбранным персонажем по ID или имени.
    fn is_own_identity(&self, object_id: u32, name: &str) -> bool {
        (self.character_object_id != 0 && object_id == self.character_object_id)
            || (!self.character_name.is_empty()
                && !name.is_empty()
                && name.eq_ignore_ascii_case(&self.character_name))
    }

    pub fn on_session_state(
        &mut self,
        phase: SessionPhase,
        reason: u32,
        now: Instant,
    ) -> Vec<LoginAction> {
        if self.entered_world || self.failed {
            return Vec::new();
        }
        // Пустые реквизиты: автовход не начинается, потерю соединения
        // клиент переживает в ручном режиме — это не ошибка машины.
        if !self.request.is_complete() {
            return Vec::new();
        }
        let is_initial_announcement = !self.initial_state_announced;
        self.initial_state_announced = true;
        if phase == SessionPhase::Disconnected {
            // Адаптер сразу после `Hello` объявляет текущую стадию. Для нового
            // процесса это `Disconnected` до начала соединения: терять ещё
            // нечего, поэтому первый такой кадр не является ошибкой входа.
            if is_initial_announcement && self.login_ids.is_none() {
                return Vec::new();
            }
            // Клиент мог потерять только игровое соединение и остаться на
            // экране входа: процесс жив, поэтому это ошибка шага, а не смерть
            // сессии. Приложение может повторить `Login`.
            return self.fail(format!("клиент разорвал соединение (reason={reason})"));
        }
        let _ = (phase, now);
        Vec::new()
    }

    /// Ближайший срок, когда машине нужно проснуться.
    pub fn next_deadline(&self) -> Option<Instant> {
        if !self.request.is_complete() {
            return None;
        }
        let pending = self.pending.as_ref().map(|pending| pending.due);
        let fallback = self.fallback_deadline();
        let timeout = self.started_at + LOGIN_TIMEOUT;
        [pending, fallback, Some(timeout)]
            .into_iter()
            .flatten()
            .min()
    }

    /// Выполняет отложенные шаги и проверяет тайм-ауты.
    pub fn tick(&mut self, now: Instant) -> Vec<LoginAction> {
        if self.failed || !self.request.is_complete() {
            // Пустые реквизиты: машина ждёт ручного входа, предел входа не
            // применяется.
            return Vec::new();
        }
        if let Some(pending) = self.pending.as_ref()
            && now >= pending.due
        {
            let pending = self.pending.take().expect("срок проверен");
            return vec![pending.action];
        }
        if let Some(deadline) = self.fallback_deadline()
            && now >= deadline
            && !self.fallback_sent
        {
            self.fallback_sent = true;
            return self.fallback_actions();
        }
        if now.duration_since(self.started_at) >= LOGIN_TIMEOUT && !self.entered_world {
            // Без автоматического входа машина доводит только до выбора
            // персонажа: ожидание ручного входа не является ошибкой.
            if self.request.auto_enter_world {
                return self.fail_not_ready(format!(
                    "вход не завершился за {} с: проверьте окно клиента \
                     (соглашение, GameGuard) и сеть",
                    LOGIN_TIMEOUT.as_secs()
                ));
            }
            return Vec::new();
        }
        Vec::new()
    }

    fn fallback_deadline(&self) -> Option<Instant> {
        if !self.request.auto_enter_world
            || !self.request.enter_world_fallback
            || self.entered_world
            || self.fallback_sent
            || self.char_selected_at.is_none()
        {
            return None;
        }
        self.char_selected_at.map(|at| at + ENTER_WORLD_FALLBACK)
    }

    fn fallback_actions(&self) -> Vec<LoginAction> {
        let mut actions = Vec::new();
        if let Ok(frame) = client::request_key_mapping() {
            actions.push(LoginAction::SendPacket {
                stream: StreamKind::Game,
                frame,
            });
        }
        if let Ok(frame) = client::enter_world() {
            actions.push(LoginAction::SendPacket {
                stream: StreamKind::Game,
                frame,
            });
        }
        actions
    }

    fn resolve_slot(&self, characters: &[ghostline_l2::CharacterSummary]) -> Result<u32, String> {
        if self.request.character_name.is_empty() {
            return Ok(self.request.slot);
        }
        characters
            .iter()
            .find(|character| {
                character
                    .name
                    .eq_ignore_ascii_case(self.request.character_name.trim())
            })
            .map(|character| character.slot)
            .ok_or_else(|| {
                format!(
                    "персонаж {:?} не найден в списке слотов",
                    self.request.character_name
                )
            })
    }

    fn request_server_list_action(&self) -> LoginAction {
        let Some(ids) = self.login_ids else {
            return LoginAction::Error("нет идентификаторов LoginOk".to_owned());
        };
        match client::login_request(0x05, ids, self.request.server_id) {
            Ok(frame) => LoginAction::SendPacket {
                stream: StreamKind::Login,
                frame,
            },
            Err(error) => LoginAction::Error(format!("RequestServerList: {error}")),
        }
    }

    fn request_server_login_action(&self) -> LoginAction {
        let Some(ids) = self.login_ids else {
            return LoginAction::Error("нет идентификаторов LoginOk".to_owned());
        };
        match client::login_request(0x02, ids, self.request.server_id) {
            Ok(frame) => LoginAction::SendPacket {
                stream: StreamKind::Login,
                frame,
            },
            Err(error) => LoginAction::Error(format!("RequestServerLogin: {error}")),
        }
    }

    fn cancel_pending_login(&mut self) {
        if matches!(
            self.pending.as_ref().map(|pending| &pending.action),
            Some(LoginAction::SendPacket {
                stream: StreamKind::Login,
                ..
            }) | Some(LoginAction::ServerLogin { .. })
        ) {
            self.pending = None;
        }
    }

    fn cancel_pending_character_select(&mut self) {
        if matches!(
            self.pending.as_ref().map(|pending| &pending.action),
            Some(LoginAction::SendPacket {
                stream: StreamKind::Game,
                ..
            })
        ) {
            self.pending = None;
        }
    }

    fn schedule(&mut self, attempt: u8, action: LoginAction, now: Instant) {
        self.pending = Some(Pending {
            due: now + retry_delay(attempt),
            action,
        });
    }

    fn fail(&mut self, message: String) -> Vec<LoginAction> {
        self.fail_with(LoginAction::Error(message))
    }

    /// Вход не завершился за отведённое время: это не отказ клиента или игры,
    /// а отсутствие прогресса, поэтому код результата — `NOT_READY`.
    fn fail_not_ready(&mut self, message: String) -> Vec<LoginAction> {
        self.fail_with(LoginAction::NotReady(message))
    }

    fn fail_with(&mut self, action: LoginAction) -> Vec<LoginAction> {
        self.failed = true;
        self.pending = None;
        // Ошибка шага входа не делает процесс мёртвым. Стадия остаётся той,
        // где клиент реально находится: `Login` — можно повторить, на выборе
        // персонажа — нужен `Relogin`, потому что auth-соединение уже прошло.
        let phase = self.phase;
        vec![
            action,
            LoginAction::Phase(SessionEvent::PhaseChanged {
                phase: phase as u8,
                reason: 1,
            }),
        ]
    }
}

fn retry_delay(attempt: u8) -> Duration {
    let shift = attempt.saturating_sub(1).min(6);
    INITIAL_DELAY.saturating_mul(1_u32 << shift).min(MAX_DELAY)
}

fn select_server(servers: &[ServerInfo], id: u8) -> Option<&ServerInfo> {
    servers.iter().find(|server| server.id == u32::from(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghostline_l2::CharacterSummary;

    fn request() -> LoginRequest {
        LoginRequest {
            user: "account".to_owned(),
            password: "secret".to_owned(),
            login_type: 0,
            server_id: 1,
            slot: 0,
            character_name: "Pawn".to_owned(),
            auto_enter_world: true,
            synthetic_server_list: true,
            engine_server_login: true,
            synthetic_server_login: false,
            enter_world_fallback: true,
        }
    }

    fn login_ok() -> LoginEvent {
        LoginEvent::LoginOk { id1: 11, id2: 22 }
    }

    fn server_list() -> LoginEvent {
        LoginEvent::ServerList {
            servers: vec![ServerInfo {
                id: 1,
                ip: 0x7f000001,
                port: 7777,
                load: 10,
            }],
        }
    }

    fn character_info() -> WorldEvent {
        let mut actor = ghostline_l2::Actor::new(77, ghostline_l2::ActorKind::Player);
        actor.name = "Pawn".to_owned();
        WorldEvent::UserInfo { actor }
    }

    fn drain_due(machine: &mut LoginMachine) -> Vec<LoginAction> {
        let deadline = machine.next_deadline().expect("срок есть");
        machine.tick(deadline)
    }

    #[test]
    fn complete_request_starts_auth_login() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(request(), now);
        let actions = machine.start(now);
        assert_eq!(actions.len(), 2);
        assert!(matches!(actions[0], LoginAction::Phase(_)));
        assert!(matches!(
            &actions[1],
            LoginAction::AuthLogin { user, .. } if user == "account"
        ));
    }

    #[test]
    fn missing_credentials_wait_for_manual_login() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(LoginRequest::default(), now);
        let actions = machine.start(now);
        assert_eq!(actions.len(), 1);
        assert!(matches!(
            &actions[0],
            LoginAction::Phase(SessionEvent::PhaseChanged {
                phase: 1,
                reason: 0
            })
        ));
        assert_eq!(machine.phase(), SessionPhase::Login);
        assert!(machine.waiting_for_manual_login());
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, LoginAction::AuthLogin { .. }))
        );
        // Ручной вход не ограничивается общим пределом автовхода: машина
        // остаётся в ожидании без ошибки и без назначенных сроков.
        assert!(machine.next_deadline().is_none());
        let later = machine.tick(now + LOGIN_TIMEOUT * 2);
        assert!(later.is_empty());
        assert!(!machine.failed());
        assert_eq!(machine.phase(), SessionPhase::Login);
    }

    #[test]
    fn manual_login_with_empty_credentials_does_not_send_or_select() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(LoginRequest::default(), now);
        machine.start(now);

        // Шаги ручного входа приходят от клиента, но машина не шлёт
        // синтетических кадров и не завершает вход ошибкой.
        assert!(machine.on_login_event(&login_ok(), now).is_empty());
        assert!(machine.next_deadline().is_none());
        assert!(machine.on_login_event(&server_list(), now).is_empty());
        assert!(machine.next_deadline().is_none());
        // Повторное состояние `Disconnected` в ручном режиме не ошибка.
        assert!(
            machine
                .on_session_state(SessionPhase::Disconnected, 0, now)
                .is_empty()
        );
        assert!(
            machine
                .on_session_state(SessionPhase::Disconnected, 0, now)
                .is_empty()
        );
        assert!(!machine.failed());
        assert_eq!(machine.phase(), SessionPhase::Login);
        assert!(machine.waiting_for_manual_login());
        let play = machine.on_login_event(&LoginEvent::PlayOk { id1: 1, id2: 2 }, now);
        assert!(matches!(
            play.as_slice(),
            [LoginAction::Phase(SessionEvent::PhaseChanged {
                phase: 2,
                reason: 0
            })]
        ));
        assert_eq!(machine.phase(), SessionPhase::CharSelect);
        assert!(!machine.waiting_for_manual_login());

        let actions = machine.on_login_event(
            &LoginEvent::CharacterSelection {
                characters: vec![CharacterSummary {
                    slot: 0,
                    name: "Pawn".to_owned(),
                    object_id: 77,
                    login_name: "account".to_owned(),
                }],
            },
            now,
        );
        assert!(actions.is_empty());
        assert!(!machine.failed());
        assert!(machine.next_deadline().is_none());
        assert!(
            machine
                .on_login_event(&LoginEvent::LoginFailed { reason: 7 }, now)
                .is_empty()
        );
        assert!(!machine.failed());
    }

    #[test]
    fn full_automatic_login_reaches_world() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(request(), now);
        machine.start(now);
        assert!(machine.on_login_event(&login_ok(), now).is_empty());
        let request_list = drain_due(&mut machine);
        assert!(matches!(
            &request_list[0],
            LoginAction::SendPacket {
                stream: StreamKind::Login,
                ..
            }
        ));
        let servers = machine.on_login_event(&server_list(), now);
        assert!(matches!(
            servers.as_slice(),
            [LoginAction::Phase(SessionEvent::Servers {
                selected_id: 1,
                ..
            })]
        ));
        let select_server = drain_due(&mut machine);
        assert!(matches!(
            select_server[0],
            LoginAction::ServerLogin {
                server_id: 1,
                port: 7777,
                ..
            }
        ));
        let play = machine.on_login_event(&LoginEvent::PlayOk { id1: 1, id2: 2 }, now);
        assert!(matches!(
            play[0],
            LoginAction::Phase(SessionEvent::PhaseChanged { phase: 2, .. })
        ));
        let characters = vec![CharacterSummary {
            slot: 0,
            name: "Pawn".to_owned(),
            object_id: 77,
            login_name: "account".to_owned(),
        }];
        assert!(
            machine
                .on_login_event(&LoginEvent::CharacterSelection { characters }, now)
                .is_empty()
        );
        let select_character = drain_due(&mut machine);
        assert!(matches!(
            &select_character[0],
            LoginAction::SendPacket {
                stream: StreamKind::Game,
                frame,
            } if frame[2] == 0x0D
        ));
        assert!(
            machine
                .on_login_event(
                    &LoginEvent::CharacterSelected {
                        name: "Pawn".to_owned(),
                        object_id: 77,
                    },
                    now
                )
                .is_empty()
        );
        // Вход в мир подтверждает модель мира: машина лишь прекращает
        // тайм-аут и резервный вход.
        let entered = machine.on_world_event(&character_info(), now);
        assert!(entered.is_empty());
        assert!(machine.entered_world());
        assert_eq!(machine.character_object_id(), 77);
    }

    #[test]
    fn user_info_with_other_world_object_id_enters_world_by_name() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(request(), now);

        // Подтверждение выбора приносит идентификатор выбора...
        let selected = WorldEvent::CharacterSelected {
            name: "Pawn".to_owned(),
            object_id: 77,
        };
        assert!(machine.on_world_event(&selected, now).is_empty());

        // ...а сервер в мире описывает того же персонажа другим объектом.
        let mut actor = ghostline_l2::Actor::new(0x105f_e2c5, ghostline_l2::ActorKind::Player);
        actor.name = "Pawn".to_owned();
        let entered = machine.on_world_event(&WorldEvent::UserInfo { actor }, now);

        assert!(entered.is_empty());
        assert!(machine.entered_world());
        assert_eq!(machine.character_object_id(), 0x105f_e2c5);
    }

    #[test]
    fn user_info_with_other_name_does_not_enter_world() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(request(), now);
        let selected = WorldEvent::CharacterSelected {
            name: "Pawn".to_owned(),
            object_id: 77,
        };
        assert!(machine.on_world_event(&selected, now).is_empty());

        let mut actor = ghostline_l2::Actor::new(0x105f_e2c5, ghostline_l2::ActorKind::Player);
        actor.name = "Other".to_owned();
        machine.on_world_event(&WorldEvent::UserInfo { actor }, now);

        assert!(!machine.entered_world());
        assert_eq!(machine.character_object_id(), 77);
    }

    #[test]
    fn game_stream_character_selected_arms_enter_world_fallback() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(request(), now);
        machine.start(now);
        machine.on_login_event(&login_ok(), now);
        drain_due(&mut machine);
        machine.on_login_event(&server_list(), now);
        drain_due(&mut machine);
        machine.on_login_event(&LoginEvent::PlayOk { id1: 1, id2: 2 }, now);
        machine.on_login_event(
            &LoginEvent::CharacterSelection {
                characters: vec![CharacterSummary {
                    slot: 0,
                    name: "Pawn".to_owned(),
                    object_id: 77,
                    login_name: "account".to_owned(),
                }],
            },
            now,
        );
        drain_due(&mut machine);

        // Клиент получает `CharSelected` уже в игровом потоке, а не в login.
        let selected = WorldEvent::CharacterSelected {
            name: "Pawn".to_owned(),
            object_id: 77,
        };
        assert!(machine.on_world_event(&selected, now).is_empty());
        assert_eq!(machine.character_object_id(), 77);

        let deadline = machine.next_deadline().expect("резервный вход назначен");
        let actions = machine.tick(deadline);
        assert!(actions.iter().any(|action| matches!(
            action,
            LoginAction::SendPacket {
                stream: StreamKind::Game,
                frame,
            } if frame[2] == 0x03
        )));
    }

    #[test]
    fn failed_login_keeps_session_alive_for_retry() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(request(), now);
        machine.start(now);
        let actions = machine.on_login_event(&LoginEvent::LoginFailed { reason: 7 }, now);
        assert!(machine.failed());
        assert!(matches!(&actions[0], LoginAction::Error(_)));
        assert!(matches!(
            actions[1],
            LoginAction::Phase(SessionEvent::PhaseChanged { phase: 1, .. })
        ));
        assert!(!actions.iter().any(|action| matches!(
            action,
            LoginAction::Phase(SessionEvent::PhaseChanged { phase: 0, .. })
        )));
    }

    #[test]
    fn initial_disconnected_announcement_does_not_fail_login() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(request(), now);
        machine.start(now);

        // Адаптер объявляет текущую стадию сразу после `Hello`: у нового
        // процесса соединения ещё нет, поэтому `Disconnected` — не ошибка.
        let actions = machine.on_session_state(SessionPhase::Disconnected, 0, now);
        assert!(actions.is_empty());
        assert!(!machine.failed());

        // Следующее состояние `Disconnected` уже означает реальную потерю:
        // к этому моменту машина получила признаки начатого соединения.
        machine.on_login_event(&login_ok(), now);
        let request_list = drain_due(&mut machine);
        assert!(matches!(
            &request_list[0],
            LoginAction::SendPacket {
                stream: StreamKind::Login,
                ..
            }
        ));
        let actions = machine.on_session_state(SessionPhase::Disconnected, 0, now);
        assert!(machine.failed());
        assert!(matches!(&actions[0], LoginAction::Error(_)));
    }

    #[test]
    fn repeated_disconnect_before_login_ok_is_an_error() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(request(), now);
        machine.start(now);

        assert!(
            machine
                .on_session_state(SessionPhase::Disconnected, 0, now)
                .is_empty()
        );
        let actions = machine.on_session_state(SessionPhase::Disconnected, 0, now);
        assert!(machine.failed());
        assert!(matches!(&actions[0], LoginAction::Error(_)));
    }

    #[test]
    fn login_timeout_is_not_ready_not_rejected() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(request(), now);
        machine.start(now);

        let actions = machine.tick(now + LOGIN_TIMEOUT);
        assert!(machine.failed());
        assert!(matches!(
            &actions[0],
            LoginAction::NotReady(message) if message.contains("окно клиента")
        ));
        assert!(matches!(
            actions[1],
            LoginAction::Phase(SessionEvent::PhaseChanged {
                phase: 1,
                reason: 1
            })
        ));
    }

    #[test]
    fn failed_character_selection_stays_in_char_select() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(request(), now);
        machine.start(now);
        machine.on_login_event(&login_ok(), now);
        drain_due(&mut machine);
        machine.on_login_event(&server_list(), now);
        drain_due(&mut machine);
        machine.on_login_event(&LoginEvent::PlayOk { id1: 1, id2: 2 }, now);
        // Запрошенного имени нет в списке: выбор невозможен, но клиент уже
        // прошёл auth и находится на экране выбора персонажа.
        let actions = machine.on_login_event(
            &LoginEvent::CharacterSelection {
                characters: vec![CharacterSummary {
                    slot: 0,
                    name: "Other".to_owned(),
                    object_id: 77,
                    login_name: "account".to_owned(),
                }],
            },
            now,
        );
        assert!(machine.failed());
        assert_eq!(machine.phase(), SessionPhase::CharSelect);
        assert!(matches!(
            actions[1],
            LoginAction::Phase(SessionEvent::PhaseChanged { phase: 2, .. })
        ));
    }

    #[test]
    fn fallback_enter_world_fires_after_timeout() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(request(), now);
        machine.start(now);
        machine.on_login_event(&login_ok(), now);
        drain_due(&mut machine);
        machine.on_login_event(&server_list(), now);
        drain_due(&mut machine);
        machine.on_login_event(&LoginEvent::PlayOk { id1: 1, id2: 2 }, now);
        machine.on_login_event(
            &LoginEvent::CharacterSelection {
                characters: vec![CharacterSummary {
                    slot: 0,
                    name: "Pawn".to_owned(),
                    object_id: 77,
                    login_name: "account".to_owned(),
                }],
            },
            now,
        );
        drain_due(&mut machine);
        machine.on_login_event(
            &LoginEvent::CharacterSelected {
                name: "Pawn".to_owned(),
                object_id: 77,
            },
            now,
        );
        let after = now + ENTER_WORLD_FALLBACK;
        let actions = machine.tick(after);
        assert_eq!(actions.len(), 2);
        assert!(actions.iter().all(|action| matches!(
            action,
            LoginAction::SendPacket {
                stream: StreamKind::Game,
                ..
            }
        )));
    }

    #[test]
    fn unknown_character_name_is_a_clear_error() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(request(), now);
        let actions = machine.on_login_event(
            &LoginEvent::CharacterSelection {
                characters: vec![CharacterSummary {
                    slot: 0,
                    name: "Other".to_owned(),
                    object_id: 1,
                    login_name: "account".to_owned(),
                }],
            },
            now,
        );
        assert!(matches!(actions[0], LoginAction::Error(_)));
    }

    #[test]
    fn manual_login_does_not_auto_select_a_character() {
        // `auto_enter_world = false`: приложение само выбирает персонажа
        // командой `SelectCharacter`, поэтому на список машина не реагирует.
        let now = Instant::now();
        let mut request = request();
        request.auto_enter_world = false;
        let mut machine = LoginMachine::new(request, now);
        machine.start(now);
        machine.on_login_event(&login_ok(), now);
        drain_due(&mut machine);
        machine.on_login_event(&server_list(), now);
        drain_due(&mut machine);
        machine.on_login_event(&LoginEvent::PlayOk { id1: 1, id2: 2 }, now);
        let actions = machine.on_login_event(
            &LoginEvent::CharacterSelection {
                characters: vec![CharacterSummary {
                    slot: 0,
                    name: "Pawn".to_owned(),
                    object_id: 77,
                    login_name: "account".to_owned(),
                }],
            },
            now,
        );
        assert!(actions.is_empty());
        assert!(!machine.failed());
    }

    #[test]
    fn client_request_server_list_cancels_synthetic_frame() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(request(), now);
        machine.on_login_event(&login_ok(), now);
        machine.on_login_out(0x05, ghostline_proto::PKT_DECRYPTED, now);
        assert!(machine.tick(now + INITIAL_DELAY).is_empty());
    }

    #[test]
    fn client_server_choice_disables_synthetic_login() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(request(), now);
        machine.on_login_event(&login_ok(), now);
        machine.on_login_out(0x02, ghostline_proto::PKT_DECRYPTED, now);
        let servers = machine.on_login_event(&server_list(), now);
        assert!(matches!(
            servers.as_slice(),
            [LoginAction::Phase(SessionEvent::Servers {
                selected_id: 1,
                ..
            })]
        ));
        assert!(machine.tick(now + INITIAL_DELAY).is_empty());
    }

    #[test]
    fn login_failure_stops_the_machine() {
        let now = Instant::now();
        let mut machine = LoginMachine::new(request(), now);
        let actions = machine.on_login_event(&LoginEvent::LoginFailed { reason: 7 }, now);
        assert!(matches!(actions[0], LoginAction::Error(_)));
        assert!(machine.tick(now).is_empty());
    }
}
