//! Централизованный debug logging фреймворк для ghostline-adapter.
//!
//! Предоставляет структурированное логирование с категориями, уровнями,
//! контекстом и выводом в файл + stdout. Включается через `GHOSTLINE_DEBUG=1`.
//!
//! Пишет в **ту же папку**, что и адаптер-лог (настроенный через `GhostlineSetLogDir`),
//! создавая файл `ghostline-debug-<pid>.log` в той же папке.

use std::io::{self, Write};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Уровни важности сообщений.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
}

impl LogLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Trace => "TRACE",
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
        }
    }
}

/// Категории сообщений для фильтрации.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogCategory {
    General,
    Hook,
    Scanner,
    Stack,
    Memory,
    Module,
    Thread,
    Iat,
    Chain,
    Signature,
    Performance,
}

impl LogCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            LogCategory::General => "GEN",
            LogCategory::Hook => "HOOK",
            LogCategory::Scanner => "SCAN",
            LogCategory::Stack => "STACK",
            LogCategory::Memory => "MEM",
            LogCategory::Module => "MOD",
            LogCategory::Thread => "THR",
            LogCategory::Iat => "IAT",
            LogCategory::Chain => "CHN",
            LogCategory::Signature => "SIG",
            LogCategory::Performance => "PERF",
        }
    }
}

/// Контекст для сообщения лога.
#[derive(Debug, Clone, Default)]
pub struct LogContext {
    pub tid: u32,
    pub base: u32,
    pub rva: u32,
    pub addr: u32,
    pub extra: Option<String>,
}

impl LogContext {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn tid(mut self, v: u32) -> Self {
        self.tid = v;
        self
    }
    pub fn base(mut self, v: u32) -> Self {
        self.base = v;
        self
    }
    pub fn rva(mut self, v: u32) -> Self {
        self.rva = v;
        self
    }
    pub fn addr(mut self, v: u32) -> Self {
        self.addr = v;
        self
    }
    pub fn extra(mut self, v: impl Into<String>) -> Self {
        self.extra = Some(v.into());
        self
    }
}

/// Глобальный логгер.
pub struct DebugLogger {
    file: Mutex<Option<std::fs::File>>,
    level: LogLevel,
    enabled_categories: [bool; 12],
    start_time: u64,
    // Текущий путь лог-файла для обнаружения смены каталога
    current_path: Mutex<Option<String>>,
}

/// Конфигурация дебаг-логгера, передаваемая извне (через GhostlineSetDebug).
#[derive(Debug, Clone, Copy)]
pub struct DebugConfig {
    pub enabled: bool,
    pub level: LogLevel,
}

impl Default for DebugConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            level: LogLevel::Debug,
        }
    }
}

impl DebugLogger {
    fn new(config: Option<DebugConfig>) -> Self {
        let (_enabled, level) = config.map_or((false, LogLevel::Error), |c| (c.enabled, c.level));

        // Категории включены по умолчанию, можно отключить через GHOSTLINE_DEBUG_DISABLE
        let mut enabled_cats = [true; 12];
        if let Ok(disable) = std::env::var("GHOSTLINE_DEBUG_DISABLE") {
            for cat in disable.split(',') {
                match cat.trim().to_lowercase().as_str() {
                    "general" => enabled_cats[0] = false,
                    "hook" => enabled_cats[1] = false,
                    "scanner" => enabled_cats[2] = false,
                    "stack" => enabled_cats[3] = false,
                    "memory" => enabled_cats[4] = false,
                    "module" => enabled_cats[5] = false,
                    "thread" => enabled_cats[5] = false,
                    "iat" => enabled_cats[6] = false,
                    "chain" => enabled_cats[6] = false,
                    "signature" => enabled_cats[9] = false,
                    "performance" => enabled_cats[10] = false,
                    _ => {}
                }
            }
        }

        Self {
            file: Mutex::new(None),
            level,
            enabled_categories: enabled_cats,
            start_time: now_ms(),
            current_path: Mutex::new(None),
        }
    }

    /// Инициализация файла лога (вызывается при первом использовании).
    /// Если каталог изменился (вызван set_debug_log_dir) — переоткрывает файл.
    fn ensure_file(&self) -> io::Result<()> {
        let pid = unsafe { crate::hook::runtime::GetCurrentProcessId() };
        let new_path = Self::debug_log_path(pid);

        let mut file_guard = self.file.lock().unwrap();
        let mut path_guard = self.current_path.lock().unwrap();

        let should_reopen = path_guard.as_ref() != Some(&new_path);

        if file_guard.is_none() || should_reopen {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&new_path)?;
            *file_guard = Some(file);
            *path_guard = Some(new_path.clone());

            // Записать заголовок (или заголовок переоткрытия)
            let header = if should_reopen {
                format!(
                    "# ghostline-debug reopened pid={} level={} start={} path={}\n",
                    pid,
                    self.level.as_str(),
                    self.start_time,
                    new_path
                )
            } else {
                format!(
                    "# ghostline-debug pid={} level={} start={}\n",
                    pid,
                    self.level.as_str(),
                    self.start_time
                )
            };
            file_guard.as_mut().unwrap().write_all(header.as_bytes())?;
        }
        Ok(())
    }

    /// Возвращает путь к debug логу: в настроенном каталоге или в %TEMP%.
    fn debug_log_path(pid: u32) -> String {
        // Сначала пробуем каталог, заданный через set_debug_log_dir
        if let Ok(guard) = DEBUG_CONFIGURED_DIR.lock()
            && let Some(dir) = guard.as_ref()
        {
            return format!(r"{dir}\ghostline-debug-{pid}.log");
        }
        // Фоллбэк: %TEMP%
        let temp = std::env::var("TEMP").unwrap_or_else(|_| ".".to_owned());
        format!(r"{temp}\ghostline-debug-{pid}.log")
    }

    /// Основной метод логирования.
    pub fn log(&self, level: LogLevel, category: LogCategory, msg: &str, ctx: LogContext) {
        if level < self.level {
            return;
        }
        if !self.enabled_categories[category as usize] {
            return;
        }

        if let Err(e) = self.ensure_file() {
            eprintln!("debug_logger: failed to open file: {e}");
            return;
        }

        let elapsed = now_ms().saturating_sub(self.start_time);
        let ctx_str = format_ctx(&ctx);
        let line = format!(
            "[{:08}ms] [{}] [{}] {} {}\n",
            elapsed,
            level.as_str(),
            category.as_str(),
            msg,
            ctx_str
        );

        // В файл
        if let Ok(mut guard) = self.file.lock()
            && let Some(f) = guard.as_mut()
        {
            let _ = f.write_all(line.as_bytes());
            let _ = f.flush();
        }

        // В stdout для INFO+
        if level >= LogLevel::Info {
            eprint!("{}", line);
        }
    }

    /// Логирование байтов (hex dump).
    pub fn log_bytes(
        &self,
        level: LogLevel,
        category: LogCategory,
        prefix: &str,
        bytes: &[u8],
        ctx: LogContext,
    ) {
        if level < self.level {
            return;
        }
        if !self.enabled_categories[category as usize] {
            return;
        }

        let mut hex = String::with_capacity(bytes.len() * 3);
        let mut ascii = String::with_capacity(bytes.len());
        for (i, &b) in bytes.iter().enumerate() {
            hex.push_str(&format!("{:02x} ", b));
            ascii.push(if b.is_ascii_graphic() { b as char } else { '.' });
            if i % 16 == 15 {
                hex.push('\n');
                ascii.push('\n');
            }
        }

        let _ctx_str = format_ctx(&ctx);
        let line = format!(
            "[{:08}ms] [{}] [{}] {} {} bytes:\n{}\n{}\n",
            now_ms().saturating_sub(self.start_time),
            level.as_str(),
            category.as_str(),
            prefix,
            bytes.len(),
            hex,
            ascii
        );

        if let Ok(mut guard) = self.file.lock()
            && let Some(f) = guard.as_mut()
        {
            let _ = f.write_all(line.as_bytes());
            let _ = f.flush();
        }
    }
}

/// Глобальный синглтон логгера.
static LOGGER: OnceLock<DebugLogger> = OnceLock::new();

/// Каталог логов для debug logger, настраиваемый через set_debug_log_dir.
static DEBUG_CONFIGURED_DIR: Mutex<Option<String>> = Mutex::new(None);

/// Конфигурация дебаг-логгера, передаваемая через GhostlineSetDebug (из лоадера).
static DEBUG_CONFIG: OnceLock<DebugConfig> = OnceLock::new();

/// Устанавливает каталог логов для debug logger (вызывается лоадером/адаптером).
/// Файл переоткроется автоматически при следующем логировании через ensure_file().
pub fn set_debug_log_dir(dir: &str) {
    if let Ok(mut guard) = DEBUG_CONFIGURED_DIR.lock() {
        *guard = Some(dir.to_owned());
    }
}

/// Устанавливает конфигурацию дебаг-логгера (вызывается через GhostlineSetDebug из лоадера).
/// Должна быть вызвана ДО первого dlog!.
pub fn set_debug_config(config: DebugConfig) {
    let _ = DEBUG_CONFIG.set(config);
}

/// Возвращает путь к debug логу для отображения пользователю.
pub fn debug_log_path() -> String {
    let _pid = unsafe { crate::hook::runtime::GetCurrentProcessId() };
    // Сначала пробуем каталог, заданный через set_debug_log_dir
    if let Ok(guard) = DEBUG_CONFIGURED_DIR.lock()
        && let Some(dir) = guard.as_ref()
    {
        return format!(r"{dir}\ghostline-debug-{}.log", unsafe {
            crate::hook::runtime::GetCurrentProcessId()
        });
    }
    // Фоллбэк: %TEMP%
    let temp = std::env::var("TEMP").unwrap_or_else(|_| ".".to_owned());
    format!(r"{temp}\ghostline-debug-{}.log", unsafe {
        crate::hook::runtime::GetCurrentProcessId()
    })
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn format_ctx(ctx: &LogContext) -> String {
    let mut parts = Vec::new();
    if ctx.tid != 0 {
        parts.push(format!("tid={}", ctx.tid));
    }
    if ctx.base != 0 {
        parts.push(format!("base=0x{:08x}", ctx.base));
    }
    if ctx.rva != 0 {
        parts.push(format!("rva=0x{:06x}", ctx.rva));
    }
    if ctx.addr != 0 {
        parts.push(format!("addr=0x{:08x}", ctx.addr));
    }
    if let Some(e) = &ctx.extra {
        parts.push(e.clone());
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" [{}]", parts.join(" "))
    }
}

pub fn logger() -> &'static DebugLogger {
    LOGGER.get_or_init(|| {
        let config = DEBUG_CONFIG.get().copied();
        DebugLogger::new(config)
    })
}

/// Публичные макросы для удобства.
#[macro_export]
macro_rules! dlog {
    ($level:expr, $cat:expr, $msg:expr $(,)?) => {
        $crate::hook::debug_logger::logger().log(
            $level,
            $cat,
            $msg,
            $crate::hook::debug_logger::LogContext::new(),
        )
    };
    ($level:expr, $cat:expr, $msg:expr, $ctx:expr $(,)?) => {
        $crate::hook::debug_logger::logger().log($level, $cat, $msg, $ctx)
    };
}

#[macro_export]
macro_rules! dlog_bytes {
    ($level:expr, $cat:expr, $prefix:expr, $bytes:expr $(,)?) => {
        $crate::hook::debug_logger::logger().log_bytes(
            $level,
            $cat,
            $prefix,
            $bytes,
            $crate::hook::debug_logger::LogContext::new(),
        )
    };
    ($level:expr, $cat:expr, $prefix:expr, $bytes:expr, $ctx:expr $(,)?) => {
        $crate::hook::debug_logger::logger().log_bytes($level, $cat, $prefix, $bytes, $ctx)
    };
}
