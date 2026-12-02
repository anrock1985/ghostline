//! Централизованный диагностический лог адаптера.
//!
//! Единая точка записи в `%TEMP%\ghostline-adapter-<pid>.log`. Вызывать
//! **только из потоков, которым можно блокироваться**: IPC-поток, установка и
//! снятие хуков. Детур движка обращается к логу **не должен** (`INV-GL-11`,
//! `03` §6.4): он только копит счётчики в [`crate::hook::debug`], а записи
//! делает IPC-поток. На не-Windows вызовы — no-op, чтобы тесты ядра не падали.
//!
//! Пока решение не стабилизировано, лог подробный: сюда попадают происхождение
//! базы `Engine.dll`, прочитанные прологи, адреса трамплинов, число замороженных
//! потоков и периодический снимок счётчиков/сэмплов перехвата.

#[cfg(windows)]
mod platform {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::sync::OnceLock;

    static LOG_PATH: OnceLock<String> = OnceLock::new();

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcessId() -> u32;
        fn GetTickCount64() -> u64;
    }

    /// Путь лога текущего процесса (ленивый, один раз).
    fn path() -> &'static str {
        LOG_PATH.get_or_init(|| {
            let pid = unsafe { GetCurrentProcessId() };
            let temp = std::env::var("TEMP").unwrap_or_else(|_| ".".to_owned());
            format!(r"{temp}\ghostline-adapter-{pid}.log")
        })
    }

    pub fn log_line(msg: &str) {
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path()) {
            let tick = unsafe { GetTickCount64() };
            let _ = writeln!(file, "[{tick}] {msg}");
        }
    }

    /// Путь лога — для сообщений пользователю (например, при ошибке установки).
    pub fn log_path() -> &'static str {
        path()
    }
}

#[cfg(not(windows))]
mod platform {
    pub fn log_line(_msg: &str) {}

    pub fn log_path() -> &'static str {
        ""
    }
}

pub use platform::{log_line, log_path};
