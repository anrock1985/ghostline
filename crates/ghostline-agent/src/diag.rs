//! Журнал ошибок агента: один постоянный код в кадре, журнале и справочнике.
//!
//! Код берётся из [`Status`] (`ERR-GL-1xx`), а текст остаётся понятным
//! человеку. Запись идёт в тот же `ghostline-agent.log`, что и строки запуска:
//! при разборе инцидента код из журнала совпадает с кодом в сообщении
//! приложению ([`docs/error-catalog.md`]).
//!
//! [`docs/error-catalog.md`]: ../../../docs/error-catalog.md

use crate::client::tick_ms;
use ghostline_proto::control::{ControlMessage, Status};
use std::io::Write;
use std::path::Path;

/// Дописывает строку об ошибке: время, код, сессия и понятный текст.
///
/// Сессия `0` означает ошибку уровня агента, не привязанную к конкретному
/// клиенту. Ошибка `OK` не пишется: это не ошибка.
pub fn log_error(log_dir: &Path, session_id: u32, status: Status, message: &str) {
    let Some(code) = status.error_code() else {
        return;
    };
    let scope = if session_id == 0 {
        String::new()
    } else {
        format!(" session={session_id}")
    };
    let line = format!("t={} {code}{scope} — {message}\n", tick_ms());
    let _ = std::fs::create_dir_all(log_dir);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_dir.join("ghostline-agent.log"))
    {
        let _ = file.write_all(line.as_bytes());
    }
}

/// Пишет в журнал кадр с ошибкой; успешные кадры пропускаются.
///
/// Так каждая ошибка, которую увидит приложение, оставляет запись с тем же
/// кодом, что и в кадре. Вызывать один раз на создание ошибки, а не на каждую
/// отправку: событие рассылается нескольким соединениям.
pub fn log_message(log_dir: &Path, session_id: u32, message: &ControlMessage) {
    if let Some((status, text)) = message.error_details() {
        log_error(log_dir, session_id, status, text);
    }
}

/// Код и понятный текст для кадра и журнала: `ERR-GL-103 — причина`.
pub fn describe(status: Status, message: &str) -> String {
    status.describe(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_log_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ghostline-diag-{name}-{}-{}",
            std::process::id(),
            tick_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("каталог журнала");
        dir
    }

    #[test]
    fn error_line_has_code_and_scope() {
        let dir = temp_log_dir("session");
        log_error(&dir, 3, Status::NotReady, "сессия занята");
        let text = std::fs::read_to_string(dir.join("ghostline-agent.log")).expect("журнал");
        assert!(text.contains("ERR-GL-102"), "текст журнала: {text}");
        assert!(text.contains("session=3"), "текст журнала: {text}");
        assert!(text.contains("сессия занята"), "текст журнала: {text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_scope_and_success_are_handled() {
        let dir = temp_log_dir("agent");
        log_error(&dir, 0, Status::InvalidRequest, "чужой кадр");
        log_error(&dir, 0, Status::Ok, "не ошибка");
        let text = std::fs::read_to_string(dir.join("ghostline-agent.log")).expect("журнал");
        assert!(text.contains("ERR-GL-103"), "текст журнала: {text}");
        assert!(!text.contains("session="), "текст журнала: {text}");
        assert_eq!(text.lines().count(), 1, "текст журнала: {text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn text_has_code_exactly_once() {
        assert_eq!(
            describe(Status::Busy, "приложение не читает канал"),
            "ERR-GL-107 — приложение не читает канал"
        );
        assert_eq!(
            describe(Status::Busy, "ERR-GL-107 — уже с кодом"),
            "ERR-GL-107 — уже с кодом"
        );
        assert_eq!(describe(Status::Ok, "готово"), "готово");
    }

    #[test]
    fn message_log_matches_frame_status() {
        let dir = temp_log_dir("message");
        let error = ControlMessage::CommandAck {
            session_id: 5,
            command_id: 7,
            status: Status::Rejected as u32,
            message: "класс не найден".to_owned(),
        };
        log_message(&dir, 5, &error);
        let ok = ControlMessage::CommandAck {
            session_id: 5,
            command_id: 8,
            status: Status::Ok as u32,
            message: "готово".to_owned(),
        };
        log_message(&dir, 5, &ok);

        let text = std::fs::read_to_string(dir.join("ghostline-agent.log")).expect("журнал");
        assert!(text.contains("ERR-GL-104"), "текст журнала: {text}");
        assert!(text.contains("класс не найден"), "текст журнала: {text}");
        assert_eq!(
            text.lines().count(),
            1,
            "успешный кадр попал в журнал: {text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
