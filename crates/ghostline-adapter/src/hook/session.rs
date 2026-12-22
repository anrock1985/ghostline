//! Определение стадии сессии по наблюдаемому потоку (`S2-IF-03/04`).
//!
//! Стадия нужна потребителю, чтобы не применять игровые опкоды к login-кадрам
//! и показывать вход/выбор персонажа/мир раздельно. Источник истины —
//! расшифрованные наблюдаемые кадры: login-поток узнаётся по флагу
//! авторизационного сокета, а границы выбора персонажа и мира — по таблице
//! маркеров опкодов из профиля.
//!
//! Модуль переносимый (без `cfg(windows)`): переходы проверяются на хосте на
//! синтетических кадрах, значения маркеров подтверждены калибровочным прогоном
//! `0.1.196` (см. `hook/profile.rs`).

use ghostline_proto::{PKT_AUTH_STREAM, PKT_DECRYPTED, SessionPhase, StreamKind, packet_opcode};

/// Таблица опкодов-маркеров стадий для **игрового** потока.
///
/// Опкоды login-сервера в таблицу не входят: их пространство опкодов
/// пересекается с игровым (`0x00` — и `Init`, и `KeyPacket`), поэтому вход
/// определяется флагом авторизационного сокета, а не опкодом. Пустой список
/// означает «маркер не задан» — тогда стадию определяет поток.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PhaseMarkers {
    pub char_select_opcodes: &'static [u8],
    pub in_game_opcodes: &'static [u8],
}

impl PhaseMarkers {
    /// Пустая таблица: выбор персонажа и мир различаются только по потоку, то
    /// есть не различаются вовсе.
    pub const EMPTY: Self = Self {
        char_select_opcodes: &[],
        in_game_opcodes: &[],
    };

    /// Стадия по опкоду игрового потока, если опкод есть в таблице.
    ///
    /// Порядок проверок фиксирован: сначала выбор персонажа, затем мир. Один и
    /// тот же опкод в двух списках — ошибка таблицы; детерминированный порядок
    /// не даёт результату зависеть от случайности.
    pub fn classify(&self, opcode: u8) -> Option<SessionPhase> {
        if self.char_select_opcodes.contains(&opcode) {
            return Some(SessionPhase::CharSelect);
        }
        if self.in_game_opcodes.contains(&opcode) {
            return Some(SessionPhase::InGame);
        }
        None
    }
}

/// Отслеживает стадию сессии по кадрам и сообщает только о переходах.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTracker {
    phase: SessionPhase,
    markers: PhaseMarkers,
    /// Клиент действительно вошёл в мир: после `CharSelected` пришёл хотя бы
    /// один игровой кадр. Стадия `InGame` выставляется по маркеру `0x15`, но
    /// отправка до первого кадра мира уходит серверу от ещё не вошедшего
    /// персонажа и теряется (прогон `0.1.204`, run A).
    world_ready: bool,
    /// Клиент получил список персонажей (`CharSelectionInfo 0x13`). Только
    /// после этого допустим `CharacterSelected`: до списка слот не к чему
    /// применять, и сервер такой кадр отбрасывает.
    char_list_ready: bool,
}

impl Default for SessionTracker {
    fn default() -> Self {
        Self::new(PhaseMarkers::EMPTY)
    }
}

impl SessionTracker {
    /// Новый трекер с заданной таблицей маркеров.
    pub fn new(markers: PhaseMarkers) -> Self {
        Self {
            phase: SessionPhase::Disconnected,
            markers,
            world_ready: false,
            char_list_ready: false,
        }
    }

    /// Текущая стадия.
    pub fn phase(&self) -> SessionPhase {
        self.phase
    }

    /// Вошёл ли клиент в мир: после `CharSelected` (`InGame`) наблюдался
    /// игровой кадр. До этого `SendPacket(stream=Game)` отклоняется
    /// `SESSION_NOT_READY`, иначе сервер отбрасывает команду персонажа,
    /// который ещё не загрузил мир.
    pub fn world_ready(&self) -> bool {
        self.world_ready
    }

    /// Получен ли список персонажей (`CharSelectionInfo 0x13`). До этого
    /// `CharacterSelected` отклоняется: слот ещё не с чем сопоставить.
    pub fn char_list_ready(&self) -> bool {
        self.char_list_ready
    }

    /// Учитывает наблюдение и возвращает новую стадию, если она изменилась.
    ///
    /// `raw` — полный кадр: первые два байта — `u16 length`, затем опкод.
    /// Расширенный пакет (`0xFE`) даёт опкод по прежнему в третьем байте:
    /// маркеры стадий задаются первым опкодом, как и в игровом протоколе.
    ///
    /// **Сырой кадр сокетного слоя не двигает стадию.** На этом слое
    /// login-трафик неотличим от игрового, а опкод — шифртекст: в прогоне
    /// `0.1.196` `Init` login-сервера дал ложный `InGame` с опкодом `0xda` и
    /// скрыл весь вход. Достоверное происхождение есть только у расшифрованного
    /// кадра (`PKT_DECRYPTED`).
    pub fn observe(&mut self, pkt_flags: u8, raw: &[u8]) -> Option<SessionPhase> {
        if pkt_flags & PKT_DECRYPTED == 0 {
            return None;
        }

        let stream = if pkt_flags & PKT_AUTH_STREAM != 0 {
            StreamKind::Login
        } else {
            StreamKind::Game
        };
        // Вход в мир подтверждает первый кадр игрового потока, пришедший уже
        // в стадии `InGame`: сам маркер `0x15` ещё не означает загрузку мира.
        let confirms_world = stream == StreamKind::Game && self.phase == SessionPhase::InGame;
        let opcode = packet_opcode(raw);

        let next = match stream {
            StreamKind::Login => {
                // Кадр авторизационного сокета не должен откатывать уже
                // достигнутый мир: после выхода в игру сокет входа может
                // ещё жить.
                if self.phase == SessionPhase::InGame {
                    self.phase
                } else {
                    SessionPhase::Login
                }
            }
            StreamKind::Game => match opcode.and_then(|opcode| self.markers.classify(opcode)) {
                Some(next) => next,
                // На экране выбора персонажа сервер присылает и служебные
                // кадры вне таблицы маркеров (`CharTemplates 0x17`, ответы
                // создания `0x19`/`0x1A`). Они не означают вход в мир: иначе
                // гейт отправки увидел бы `InGame` и отклонил `CharCreate
                // 0x0B`. Из `CharSelect` выводит только маркер `CharSelected`.
                None if self.phase == SessionPhase::CharSelect => self.phase,
                // При подключении к уже идущему сеансу история кадров
                // неизвестна: расшифрованный игровой кадр без маркера
                // считается признаком мира.
                None => SessionPhase::InGame,
            },
            StreamKind::Unknown => self.phase,
        };

        let changed = self.transition_to(next);
        // Список персонажей поднимает готовность уже после перехода: кадр
        // `0x13` может как впервые открыть `CharSelect`, так и вернуть в него
        // из мира — в обоих случаях слот снова известен.
        if stream == StreamKind::Game && opcode == Some(0x13) {
            self.char_list_ready = true;
        }
        // Мир подтверждён, только если кадр пришёл уже после `CharSelected` и
        // не вернул стадию назад.
        if confirms_world && changed.is_none() {
            self.world_ready = true;
        }
        changed
    }

    /// Помечает управляемое завершение сессии.
    pub fn close(&mut self) -> Option<SessionPhase> {
        self.transition_to(SessionPhase::Closing)
    }

    /// Начинает новую попытку входа (`S2-ER-09`).
    ///
    /// Вызывается при смене поколения авторизационного соединения: прежняя
    /// достигнутая стадия относится к отработавшему сеансу. Без сброса после
    /// выхода в мир повторный вход оставался бы `InGame`, и login-кадры нового
    /// сеанса потребитель принял бы за игровые.
    pub fn begin_new_login(&mut self) -> Option<SessionPhase> {
        if self.phase == SessionPhase::Login {
            None
        } else {
            self.transition_to(SessionPhase::Login)
        }
    }

    fn transition_to(&mut self, next: SessionPhase) -> Option<SessionPhase> {
        if next == self.phase {
            None
        } else {
            self.phase = next;
            if next != SessionPhase::InGame {
                // Любой выход из мира обнуляет готовность: следующий вход
                // обязан снова подтвердиться кадром мира.
                self.world_ready = false;
                // Список персонажей тоже относится к прошлому сеансу: после
                // выхода из мира его нужно получить заново, иначе
                // `CharacterSelected` прошёл бы без свежего `0x13`.
                self.char_list_ready = false;
            }
            Some(next)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Расшифрованный игровой кадр с заданным опкодом.
    fn packet(opcode: u8) -> Vec<u8> {
        vec![3, 0, opcode]
    }

    /// Таблица из калибровочного прогона `0.1.196`.
    fn calibrated_markers() -> PhaseMarkers {
        PhaseMarkers {
            char_select_opcodes: &[0x00, 0x13],
            in_game_opcodes: &[0x15],
        }
    }

    #[test]
    fn new_tracker_is_disconnected() {
        let tracker = SessionTracker::default();
        assert_eq!(tracker.phase(), SessionPhase::Disconnected);
    }

    #[test]
    fn raw_socket_frame_does_not_move_phase() {
        // Сокетный слой отдаёт login-трафик как игровой, а опкод — шифртекст.
        // Такой кадр не должен выдавать `InGame` (прогон 0.1.196: opcode=0xda).
        let mut tracker = SessionTracker::new(calibrated_markers());
        assert_eq!(tracker.observe(0, &[3, 0, 0xda]), None);
        assert_eq!(tracker.phase(), SessionPhase::Disconnected);
    }

    #[test]
    fn auth_stream_moves_to_login_but_never_downgrades_in_game() {
        let mut tracker = SessionTracker::new(calibrated_markers());
        assert_eq!(
            tracker.observe(PKT_DECRYPTED | PKT_AUTH_STREAM, &packet(0x00)),
            Some(SessionPhase::Login)
        );
        // Выход в мир фиксируется игровым потоком.
        assert_eq!(
            tracker.observe(PKT_DECRYPTED, &packet(0x15)),
            Some(SessionPhase::InGame)
        );
        // Поздний кадр авторизационного сокета не откатывает стадию.
        assert_eq!(
            tracker.observe(PKT_DECRYPTED | PKT_AUTH_STREAM, &packet(0x00)),
            None
        );
    }

    #[test]
    fn calibrated_markers_walk_login_char_select_and_world() {
        let mut tracker = SessionTracker::new(calibrated_markers());
        // Login-сервер: Init (0x00) приходит с флагом авторизационного сокета.
        assert_eq!(
            tracker.observe(PKT_DECRYPTED | PKT_AUTH_STREAM, &packet(0x00)),
            Some(SessionPhase::Login)
        );
        // Игровой сокет подключился: KeyPacket (0x00) — это уже выбор персонажа.
        assert_eq!(
            tracker.observe(PKT_DECRYPTED, &packet(0x00)),
            Some(SessionPhase::CharSelect)
        );
        // CharSelectionInfo (0x13) подтверждает стадию и не дублирует событие.
        assert_eq!(tracker.observe(PKT_DECRYPTED, &packet(0x13)), None);
        // CharSelected (0x15) — вход в мир.
        assert_eq!(
            tracker.observe(PKT_DECRYPTED, &packet(0x15)),
            Some(SessionPhase::InGame)
        );
        assert_eq!(tracker.observe(PKT_DECRYPTED, &packet(0x16)), None);
    }

    #[test]
    fn world_ready_only_after_first_world_frame() {
        let mut tracker = SessionTracker::new(calibrated_markers());
        let _ = tracker.observe(PKT_DECRYPTED | PKT_AUTH_STREAM, &packet(0x00));
        let _ = tracker.observe(PKT_DECRYPTED, &packet(0x13));
        // CharSelected выставляет `InGame`, но мир ещё не загружен (run A).
        let _ = tracker.observe(PKT_DECRYPTED, &packet(0x15));
        assert_eq!(tracker.phase(), SessionPhase::InGame);
        assert!(!tracker.world_ready());
        // Первый кадр игрового потока после `CharSelected` подтверждает вход.
        let _ = tracker.observe(PKT_DECRYPTED, &packet(0x16));
        assert!(tracker.world_ready());
        // Возврат к выбору персонажа снимает готовность.
        let _ = tracker.observe(PKT_DECRYPTED, &packet(0x13));
        assert!(!tracker.world_ready());
        // Следующий вход обязан снова подтвердиться кадром мира.
        let _ = tracker.observe(PKT_DECRYPTED, &packet(0x15));
        assert!(!tracker.world_ready());
    }

    #[test]
    fn char_list_ready_only_after_char_selection_info() {
        let mut tracker = SessionTracker::new(calibrated_markers());
        // KeyPacket приходит раньше списка: слот персонажа ещё неизвестен.
        let _ = tracker.observe(PKT_DECRYPTED, &packet(0x00));
        assert!(!tracker.char_list_ready());
        // Список персонажей разрешает `CharacterSelected`.
        let _ = tracker.observe(PKT_DECRYPTED, &packet(0x13));
        assert!(tracker.char_list_ready());
        // Возврат к выбору персонажа приходит тем же кадром списка.
        let _ = tracker.observe(PKT_DECRYPTED, &packet(0x15));
        let _ = tracker.observe(PKT_DECRYPTED, &packet(0x13));
        assert!(tracker.char_list_ready());
        // Новый сеанс авторизации требует новый список.
        let _ = tracker.begin_new_login();
        assert!(!tracker.char_list_ready());
    }

    #[test]
    fn new_login_generation_clears_world_ready() {
        let mut tracker = SessionTracker::new(calibrated_markers());
        let _ = tracker.observe(PKT_DECRYPTED, &packet(0x15));
        let _ = tracker.observe(PKT_DECRYPTED, &packet(0x16));
        assert!(tracker.world_ready());
        assert_eq!(tracker.begin_new_login(), Some(SessionPhase::Login));
        assert!(!tracker.world_ready());
    }

    #[test]
    fn auth_frame_in_game_does_not_confirm_world() {
        let mut tracker = SessionTracker::new(calibrated_markers());
        let _ = tracker.observe(PKT_DECRYPTED, &packet(0x15));
        // Поздний login-кадр не заменяет кадр мира.
        let _ = tracker.observe(PKT_DECRYPTED | PKT_AUTH_STREAM, &packet(0x00));
        assert_eq!(tracker.phase(), SessionPhase::InGame);
        assert!(!tracker.world_ready());
    }

    #[test]
    fn char_select_service_frames_do_not_enter_world() {
        let mut tracker = SessionTracker::new(calibrated_markers());
        assert_eq!(
            tracker.observe(PKT_DECRYPTED | PKT_AUTH_STREAM, &packet(0x00)),
            Some(SessionPhase::Login)
        );
        assert_eq!(
            tracker.observe(PKT_DECRYPTED, &packet(0x00)),
            Some(SessionPhase::CharSelect)
        );
        // Список персонажей разрешает создание.
        assert_eq!(tracker.observe(PKT_DECRYPTED, &packet(0x13)), None);
        assert!(tracker.char_list_ready());
        // Таблица классов (0x17) и ответы создания (0x19/0x1A) приходят на
        // экране выбора персонажа и не должны переводить стадию в `InGame`.
        for opcode in [0x17, 0x19, 0x1a] {
            assert_eq!(tracker.observe(PKT_DECRYPTED, &packet(opcode)), None);
            assert_eq!(tracker.phase(), SessionPhase::CharSelect);
            assert!(tracker.char_list_ready());
        }
        // После `CharSelected` стадия по-прежнему переходит в `InGame`.
        assert_eq!(
            tracker.observe(PKT_DECRYPTED, &packet(0x15)),
            Some(SessionPhase::InGame)
        );
    }

    #[test]
    fn unknown_game_opcode_falls_back_to_in_game() {
        let mut tracker = SessionTracker::new(calibrated_markers());
        // Привязка к миру в середине сессии: маркер не нужен.
        assert_eq!(
            tracker.observe(PKT_DECRYPTED, &packet(0x61)),
            Some(SessionPhase::InGame)
        );
    }

    #[test]
    fn return_to_char_select_is_reported() {
        let mut tracker = SessionTracker::new(calibrated_markers());
        let _ = tracker.observe(PKT_DECRYPTED, &packet(0x15));
        // Повторный CharSelectionInfo означает возврат к выбору персонажа.
        assert_eq!(
            tracker.observe(PKT_DECRYPTED, &packet(0x13)),
            Some(SessionPhase::CharSelect)
        );
    }

    #[test]
    fn close_reports_closing_once() {
        let mut tracker = SessionTracker::default();
        let _ = tracker.observe(PKT_DECRYPTED, &packet(0x38));
        assert_eq!(tracker.close(), Some(SessionPhase::Closing));
        assert_eq!(tracker.close(), None);
    }

    #[test]
    fn new_login_generation_rolls_back_in_game() {
        // S2-ER-09: после выхода в мир повторный вход — новый сеанс. Сброс по
        // поколению возвращает стадию `Login`, иначе login-кадры нового входа
        // шли бы в контексте прежнего мира.
        let mut tracker = SessionTracker::new(calibrated_markers());
        let _ = tracker.observe(PKT_DECRYPTED, &packet(0x15));
        assert_eq!(tracker.phase(), SessionPhase::InGame);
        assert_eq!(tracker.begin_new_login(), Some(SessionPhase::Login));
        // Повторный сброс в том же поколении не дублирует событие.
        assert_eq!(tracker.begin_new_login(), None);
    }

    #[test]
    fn broken_length_or_short_packet_does_not_panic_and_falls_back_to_stream() {
        let markers = PhaseMarkers {
            in_game_opcodes: &[0x38],
            ..PhaseMarkers::EMPTY
        };
        let mut tracker = SessionTracker::new(markers);
        // Слишком короткий кадр не паникует; опкод неизвестен, стадию задаёт поток.
        assert_eq!(
            tracker.observe(PKT_DECRYPTED, &[0x01]),
            Some(SessionPhase::InGame)
        );
        // Длина не сходится — маркер игнорируется, но стадия уже `InGame` и
        // повторно не публикуется.
        assert_eq!(tracker.observe(PKT_DECRYPTED, &[9, 9, 0x38]), None);
        assert_eq!(packet_opcode(&[9, 9, 0x38]), None);
    }
}
