//! Централизованный диагностический лог адаптера.
//!
//! Основная точка записи — `logs\ghostline-adapter-<pid>.log` рядом с комплектом
//! (каталог передаёт `ghostline-ctl` через `GhostlineSetLogDir` до
//! `GhostlineInit`). Дополнительно та же строка пишется в
//! `%TEMP%\ghostline-adapter-<pid>.log` — как запасной путь, если каталог не
//! передан (ручной запуск) или недоступен для записи.
//!
//! Вызывать **только из потоков, которым можно блокироваться**: IPC-поток,
//! установка и снятие хуков. Детур движка обращаться к логу **не должен**
//! (`INV-GL-11`, `03` §6.4): он только копит счётчики в [`crate::hook::debug`],
//! а записи делает IPC-поток. На не-Windows вызовы — no-op, чтобы тесты ядра не
//! падали.
//!
//! Пока решение не стабилизировано, лог подробный: сюда попадают происхождение
//! базы `Engine.dll`, прочитанные прологи, адреса трамплинов, число замороженных
//! потоков и периодический снимок счётчиков/сэмплов перехвата.

#[cfg(windows)]
mod platform {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::sync::{Mutex, OnceLock};

    /// Каталог логов, переданный лоадером до `GhostlineInit`. `None` — писать
    /// только в `%TEMP%`.
    static CONFIGURED_DIR: Mutex<Option<String>> = Mutex::new(None);

    /// Итоговый список путей лога (каталог комплекта, затем `%TEMP%`), ленивый.
    static PATHS: OnceLock<Vec<String>> = OnceLock::new();

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcessId() -> u32;
        fn GetTickCount64() -> u64;
    }

    /// Путь в `%TEMP%` — запасной, существовал до появления каталога логов.
    fn temp_path(pid: u32) -> String {
        let temp = std::env::var("TEMP").unwrap_or_else(|_| ".".to_owned());
        format!(r"{temp}\ghostline-adapter-{pid}.log")
    }

    /// Путь в переданном каталоге комплекта, если он задан.
    fn configured_path(pid: u32) -> Option<String> {
        CONFIGURED_DIR
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
            .map(|dir| format!(r"{dir}\ghostline-adapter-{pid}.log"))
    }

    /// Список путей лога текущего процесса. Первый — основной (каталог
    /// комплекта, если задан), затем `%TEMP%`, если он отличается.
    fn paths() -> &'static [String] {
        PATHS.get_or_init(|| {
            let pid = unsafe { GetCurrentProcessId() };
            let mut result = Vec::new();
            if let Some(primary) = configured_path(pid) {
                result.push(primary);
            }
            let fallback = temp_path(pid);
            if result.first().map(|p| p != &fallback).unwrap_or(true) {
                result.push(fallback);
            }
            result
        })
    }

    /// Задаёт каталог логов (вызывается лоадером до `GhostlineInit`).
    ///
    /// Если каталог уже используется впервые записанным путём, вызов после
    /// первого `log_line` не изменит цель — порядок гарантирован вызывающим
    /// (`GhostlineSetLogDir` идёт до `GhostlineInit`).
    pub fn set_log_dir(dir: &str) {
        if let Ok(mut guard) = CONFIGURED_DIR.lock() {
            *guard = Some(dir.to_owned());
        }
    }

    pub fn log_line(msg: &str) {
        let tick = unsafe { GetTickCount64() };
        for path in paths() {
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(file, "[{tick}] {msg}");
            }
        }
    }

    pub fn flush() {
        // No-op: log_line opens and closes the file each time, so data is already on disk.
        // This function exists for API symmetry and explicit flush points in code.
    }

    /// Основной путь лога — для сообщений пользователю (например, при ошибке
    /// установки). Совпадает с первым файлом из [`paths`].
    pub fn log_path() -> &'static str {
        paths().first().map(String::as_str).unwrap_or("")
    }
}

#[cfg(not(windows))]
mod platform {
    pub fn set_log_dir(_dir: &str) {}

    pub fn log_line(_msg: &str) {}

    pub fn flush() {}

    pub fn log_path() -> &'static str {
        ""
    }
}

pub use platform::{log_line, log_path, set_log_dir, flush};
