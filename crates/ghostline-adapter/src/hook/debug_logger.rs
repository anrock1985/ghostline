//! Централизованный debug logging фреймворк для ghostline-adapter.
//!
//! Предоставляет структурированное логирование с категориями, уровнями,
//! контекстом и выводом в файл + stdout. Включается через `GHOSTLINE_DEBUG=1`.

use std::fmt;
use std::io::{self, Write};
use std::sync::{Mutex, OnceLock, atomic::{AtomicBool, Ordering}};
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
            LogLevel::Info  => "INFO",
            LogLevel::Warn  => "WARN",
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
            LogCategory::General     => "GEN",
            LogCategory::Hook        => "HOOK",
            LogCategory::Scanner     => "SCAN",
            LogCategory::Stack       => "STACK",
            LogCategory::Memory      => "MEM",
            LogCategory::Module      => "MOD",
            LogCategory::Thread      => "THR",
            LogCategory::Iat         => "IAT",
            LogCategory::Chain       => "CHN",
            LogCategory::Signature   => "SIG",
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
    pub fn new() -> Self { Self::default() }
    pub fn tid(mut self, v: u32) -> Self { self.tid = v; self }
    pub fn base(mut self, v: u32) -> Self { self.base = v; self }
    pub fn rva(mut self, v: u32) -> Self { self.rva = v; self }
    pub fn addr(mut self, v: u32) -> Self { self.addr = v; self }
    pub fn extra(mut self, v: impl Into<String>) -> Self { self.extra = Some(v.into()); self }
}

/// Глобальный логгер.
pub struct DebugLogger {
    file: Mutex<Option<std::fs::File>>,
    level: LogLevel,
    enabled_categories: [bool; 12],
    start_time: u64,
}

impl DebugLogger {
    fn new() -> Self {
        let level = match std::env::var("GHOSTLINE_DEBUG_LEVEL") {
            Ok(s) => match s.to_lowercase().as_str() {
                "trace" => LogLevel::Trace,
                "debug" => LogLevel::Debug,
                "info"  => LogLevel::Info,
                "warn"  => LogLevel::Warn,
                "error" => LogLevel::Error,
                _ => LogLevel::Debug,
            },
            Err(_) => LogLevel::Debug,
        };

        // Категории включены по умолчанию, можно отключить через GHOSTLINE_DEBUG_DISABLE
        let mut enabled = [true; 12];
        if let Ok(disable) = std::env::var("GHOSTLINE_DEBUG_DISABLE") {
            for cat in disable.split(',') {
                match cat.trim().to_lowercase().as_str() {
                    "general"     => enabled[0] = false,
                    "hook"        => enabled[1] = false,
                    "scanner"     => enabled[2] = false,
                    "stack"       => enabled[3] = false,
                    "memory"      => enabled[4] = false,
                    "module"      => enabled[5] = false,
                    "thread"      => enabled[6] = false,
                    "iat"         => enabled[7] = false,
                    "chain"       => enabled[8] = false,
                    "signature"   => enabled[9] = false,
                    "performance" => enabled[10] = false,
                    _ => {}
                }
            }
        }

        Self {
            file: Mutex::new(None),
            level,
            enabled_categories: enabled,
            start_time: now_ms(),
        }
    }

    /// Инициализация файла лога (вызывается при первом использовании).
    fn ensure_file(&self) -> io::Result<()> {
        let mut guard = self.file.lock().unwrap();
        if guard.is_none() {
            let pid = unsafe { crate::hook::runtime::GetCurrentProcessId() };
            let path = format!(r"C:\Bot\ghostline-debug-{}.log", pid);
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)?;
            *guard = Some(file);
            // Записать заголовок
            let header = format!(
                "# ghostline-debug pid={} level={} start={}\n",
                pid,
                self.level.as_str(),
                self.start_time
            );
            guard.as_mut().unwrap().write_all(header.as_bytes())?;
        }
        Ok(())
    }

    /// Основной метод логирования.
    pub fn log(&self, level: LogLevel, category: LogCategory, msg: &str, ctx: LogContext) {
        if level < self.level { return; }
        if !self.enabled_categories[category as usize] { return; }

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
        if let Ok(mut guard) = self.file.lock() {
            if let Some(f) = guard.as_mut() {
                let _ = f.write_all(line.as_bytes());
                let _ = f.flush();
            }
        }

        // В stdout для INFO+
        if level >= LogLevel::Info {
            eprint!("{}", line);
        }
    }

    /// Логирование байтов (hex dump).
    pub fn log_bytes(&self, level: LogLevel, category: LogCategory, prefix: &str, bytes: &[u8], ctx: LogContext) {
        if level < self.level { return; }
        if !self.enabled_categories[category as usize] { return; }

        let mut hex = String::with_capacity(bytes.len() * 3);
        let mut ascii = String::with_capacity(bytes.len());
        for (i, &b) in bytes.iter().enumerate() {
            hex.push_str(&format!("{:02x} ", b));
            ascii.push(if b.is_ascii_graphic() { b as char } else { '.' });
            if i % 16 == 15 { hex.push('\n'); ascii.push('\n'); }
        }

        let ctx_str = format_ctx(&ctx);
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

        if let Ok(mut guard) = self.file.lock() {
            if let Some(f) = guard.as_mut() {
                let _ = f.write_all(line.as_bytes());
                let _ = f.flush();
            }
        }
    }
}

/// Глобальный синглтон логгера.
static LOGGER: OnceLock<DebugLogger> = OnceLock::new();

pub fn logger() -> &'static DebugLogger {
    LOGGER.get_or_init(DebugLogger::new)
}

/// Публичные макросы для удобства.
#[macro_export]
macro_rules! dlog {
    ($level:expr, $cat:expr, $msg:expr $(,)?) => {
        $crate::hook::debug_logger::logger().log($level, $cat, $msg, $crate::hook::debug_logger::LogContext::new())
    };
    ($level:expr, $cat:expr, $msg:expr, $ctx:expr $(,)?) => {
        $crate::hook::debug_logger::logger().log($level, $cat, $msg, $ctx)
    };
}

#[macro_export]
macro_rules! dlog_bytes {
    ($level:expr, $cat:expr, $prefix:expr, $bytes:expr $(,)?) => {
        $crate::hook::debug_logger::logger().log_bytes($level, $cat, $prefix, $bytes, $crate::hook::debug_logger::LogContext::new())
    };
    ($level:expr, $cat:expr, $prefix:expr, $bytes:expr, $ctx:expr $(,)?) => {
        $crate::hook::debug_logger::logger().log_bytes($level, $cat, $prefix, $bytes, $ctx)
    };
}

fn format_ctx(ctx: &LogContext) -> String {
    let mut parts = Vec::new();
    if ctx.tid != 0 { parts.push(format!("tid={}", ctx.tid)); }
    if ctx.base != 0 { parts.push(format!("base=0x{:08x}", ctx.base)); }
    if ctx.rva != 0 { parts.push(format!("rva=0x{:06x}", ctx.rva)); }
    if ctx.addr != 0 { parts.push(format!("addr=0x{:08x}", ctx.addr)); }
    if let Some(e) = &ctx.extra { parts.push(e.clone()); }
    if parts.is_empty() { String::new() } else { format!(" [{}]", parts.join(" ")) }
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}