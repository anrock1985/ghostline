//! ghostline-launcher — полностью автоматический прогона Stage 1.
//!
//! Дабл-клик: сам поднимает UAC (один раз), находит l2.exe, делает attach,
//! запускает probe — всё в **одном окне**, без лишних консолей.
//! Все логи в logs\run-<timestamp>.log.

use ghostline_proto::{backend_mode_code, pipe_name_for_pid};
use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::ptr::null_mut;
#[cfg(windows)]
use winapi::um::shellapi::{ShellExecuteExW, SHELLEXECUTEINFOW, SEE_MASK_NOCLOSEPROCESS};
#[cfg(windows)]
use winapi::um::winuser::SW_SHOW;
#[cfg(windows)]
use winapi::um::synchapi::WaitForSingleObject;
#[cfg(windows)]
use winapi::um::winbase::INFINITE;
#[cfg(windows)]
use winapi::um::processthreadsapi::{GetExitCodeProcess, GetCurrentProcess, OpenProcessToken};
#[cfg(windows)]
use winapi::um::handleapi::CloseHandle;
#[cfg(windows)]
use winapi::um::errhandlingapi::GetLastError;
#[cfg(windows)]
use winapi::um::securitybaseapi::GetTokenInformation;
#[cfg(windows)]
use winapi::um::winnt::{TOKEN_ELEVATION, TOKEN_QUERY, HANDLE};
#[cfg(windows)]
use winapi::um::winbase::{CREATE_NO_WINDOW};
#[cfg(windows)]
use winapi::um::processthreadsapi::{STARTUPINFOW, PROCESS_INFORMATION};
#[cfg(windows)]
use std::os::windows::process::CommandExt;

// Встроенные артефакты комплекта (см. build.rs). При обычной `cargo build` пусто,
// и лаунчер ищет `ghostline-ctl.exe` и остальные файлы рядом с собой.
include!(concat!(env!("OUT_DIR"), "/embedded.rs"));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    /// Обычный запуск: attach + наблюдение + приёмка.
    Run,
    /// Снять хуки (`ctl stop`), затем обычный запуск.
    CleanThenRun,
    /// Только криптоанализ снятого дампа (без приёмки).
    Decrypt,
}

#[derive(Debug, Default)]
struct Options {
    duration_ms: u64,
    backend: Option<u32>,
    process_name: String,
    json: bool,
    no_wait: bool,
    stop: bool,
    /// Не писать сырые байты пакетов в дамп (`--no-raw`). По умолчанию пишутся.
    no_raw: bool,
    /// Путь к `l2.exe` или его папке (`--game <path>`).
    game: Option<String>,
    /// Запускать игру без прав администратора (`--no-elevate`). По умолчанию — с правами.
    no_elevate: bool,
}

struct Logger {
    file: Option<File>,
    json: bool,
}

impl Logger {
    fn new(exe_dir: &Path, json: bool) -> Self {
        let log_dir = exe_dir.join("logs");
        let _ = fs::create_dir_all(&log_dir);
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
        let log_path = log_dir.join(format!("run-{}.log", stamp));
        let mut file = File::create(&log_path).ok();
        if let Some(ref mut f) = file {
            let _ = writeln!(f, "[{}] ghostline-launcher started", chrono::Local::now().format("%H:%M:%S"));
        }
        Self { file, json }
    }

    fn log(&mut self, level: &str, msg: &str) {
        let line = if self.json {
            format!("{{\"level\":\"{}\",\"message\":\"{}\"}}", level, msg.replace('"', "\\\""))
        } else {
            format!("[{}] {}", level, msg)
        };
        println!("{}", line);
        if let Some(ref mut f) = self.file {
            let _ = writeln!(f, "{}", line);
        }
    }

    fn info(&mut self, msg: &str) { self.log("info", msg); }
    fn error(&mut self, msg: &str) { self.log("error", msg); }
}

fn current_exe_dir() -> PathBuf {
    env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Проверка прав администратора
#[cfg(windows)]
fn is_admin() -> bool {
    use std::ptr::null_mut;
    use winapi::um::processthreadsapi::{GetCurrentProcess, OpenProcessToken};
    use winapi::um::securitybaseapi::GetTokenInformation;
    use winapi::um::winnt::{TOKEN_ELEVATION, TOKEN_QUERY, HANDLE};
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut size: u32 = 0;
        let ok = GetTokenInformation(token, winapi::um::winnt::TokenElevation, &mut elevation as *mut _ as *mut _, std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut size) != 0;
        winapi::um::handleapi::CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
fn is_admin() -> bool { true }

/// Перезапуск себя с правами администратора через UAC (один раз при старте)
#[cfg(windows)]
fn relaunch_as_admin(args: &[String]) -> ExitCode {
    let exe_path = env::current_exe().unwrap();
    let exe_path_wide: Vec<u16> = OsStr::new(&exe_path).encode_wide().chain(Some(0)).collect();

    let mut cmdline = String::new();
    cmdline.push_str("--elevated");
    for a in args {
        if a != "--elevated" {
            cmdline.push(' ');
            if a.contains(' ') || a.contains('"') {
                cmdline.push('"');
                cmdline.push_str(&a.replace('"', "\\\""));
                cmdline.push('"');
            } else {
                cmdline.push_str(a);
            }
        }
    }
    let args_wide: Vec<u16> = OsStr::new(&cmdline).encode_wide().chain(Some(0)).collect();
    let verb_wide: Vec<u16> = OsStr::new("runas").encode_wide().chain(Some(0)).collect();

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb_wide.as_ptr();
    sei.lpFile = exe_path_wide.as_ptr();
    sei.lpParameters = args_wide.as_ptr();
    sei.nShow = SW_SHOW;

    unsafe {
        if ShellExecuteExW(&mut sei) == 0 {
            let err = GetLastError();
            if err == 1223 {
                eprintln!("[!] UAC отменен пользователем");
            } else {
                eprintln!("[!] Ошибка UAC: {}", err);
            }
            pause_and_exit_code(1);
        }
        WaitForSingleObject(sei.hProcess, INFINITE);
        let mut exit_code: u32 = 0;
        GetExitCodeProcess(sei.hProcess, &mut exit_code);
        CloseHandle(sei.hProcess);
        std::process::exit(exit_code as i32);
    }
}

#[cfg(not(windows))]
fn relaunch_as_admin(_args: &[String]) -> ExitCode { ExitCode::from(1) }

/// Запуск дочернего процесса БЕЗ консоли (CREATE_NO_WINDOW), с захватом stdout/stderr
#[cfg(windows)]
fn run_hidden(exe_dir: &Path, exe_name: &str, args: &[&str], logger: &mut Logger) -> Result<(i32, String, String), String> {
    let exe_path = exe_dir.join(exe_name);
    let mut cmd = Command::new(&exe_path);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);

    logger.info(&format!("Запуск (скрытый): {} {}", exe_name, args.join(" ")));

    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {}", e))?;

    let stdout = child.stdout.take().ok_or("no stdout")?;
    let stderr = child.stderr.take().ok_or("no stderr")?;

    let stdout_reader = BufReader::new(stdout);
    let stderr_reader = BufReader::new(stderr);

    let mut stdout_buf = String::new();
    let mut stderr_buf = String::new();

    for line in stdout_reader.lines() {
        if let Ok(line) = line {
            stdout_buf.push_str(&line);
            stdout_buf.push('\n');
        }
    }
    for line in stderr_reader.lines() {
        if let Ok(line) = line {
            stderr_buf.push_str(&line);
            stderr_buf.push('\n');
        }
    }

    let status = child.wait().map_err(|e| format!("wait failed: {}", e))?;
    let code = status.code().unwrap_or(-1);

    Ok((code, stdout_buf, stderr_buf))
}

#[cfg(not(windows))]
fn run_hidden(_exe_dir: &Path, _exe_name: &str, _args: &[&str], _logger: &mut Logger) -> Result<(i32, String, String), String> {
    Err("run_hidden only on Windows".to_owned())
}

fn pause_and_exit_code(code: i32) {
    println!("\nНажмите Enter для выхода...");
    let _ = io::stdin().read_line(&mut String::new());
    std::process::exit(code);
}

/// Меню выбора режима. Цифры `1`/`2`/`3` выбираются сразу; Enter или таймаут
/// (5 секунд) — обычный запуск.
fn choose_action() -> Action {
    println!();
    println!("==============================================");
    println!("  ghostline-launcher");
    println!("==============================================");
    println!("  1) Стандартный запуск (по умолчанию, 5 c)");
    println!("  2) Очистить клиент, затем стандартный запуск");
    println!("  3) Расшифровать (только криптоанализ дампа)");
    print!("Выбор [1]: ");
    let _ = io::stdout().flush();
    match read_menu_key(Duration::from_secs(5)) {
        Some('2') => Action::CleanThenRun,
        Some('3') => Action::Decrypt,
        _ => Action::Run,
    }
}

/// Читает одну цифру из консоли с таймаутом (Windows). Мышь и прочие события
/// игнорируются; при таймауте/Enter — `None` (обычный запуск).
#[cfg(windows)]
fn read_menu_key(timeout: Duration) -> Option<char> {
    use winapi::um::consoleapi::ReadConsoleInputW;
    use winapi::um::processenv::GetStdHandle;
    use winapi::um::synchapi::WaitForSingleObject;
    use winapi::um::winbase::{STD_INPUT_HANDLE, WAIT_OBJECT_0};
    use winapi::um::wincon::{INPUT_RECORD, KEY_EVENT};

    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() {
        return None;
    }
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let wait = unsafe { WaitForSingleObject(handle, remaining.as_millis() as u32) };
        if wait != WAIT_OBJECT_0 {
            return None;
        }
        let mut record: INPUT_RECORD = unsafe { std::mem::zeroed() };
        let mut read = 0_u32;
        let ok = unsafe { ReadConsoleInputW(handle, &mut record, 1, &mut read) };
        if ok == 0 || read == 0 {
            return None;
        }
        if record.EventType == KEY_EVENT {
            let key = unsafe { record.Event.KeyEvent() };
            if key.bKeyDown != 0 {
                let ch = unsafe { *key.uChar.UnicodeChar() };
                if let Some(c) = char::from_u32(ch as u32) {
                    if c.is_ascii_digit() {
                        return Some(c);
                    }
                    if c == '\r' || c == '\n' {
                        return Some('1');
                    }
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn read_menu_key(_timeout: Duration) -> Option<char> {
    None
}

/// Раскладывает встроенные артефакты во временный каталог и возвращает его.
/// Если встраивания нет (обычная cargo-сборка) — каталог комплекта.
fn materialize_tools(exe_dir: &Path) -> Result<PathBuf, String> {
    let all_embedded = !CTL_EXE.is_empty()
        && !PROBE_EXE.is_empty()
        && !LOADER_EXE.is_empty()
        && !ADAPTER_DLL.is_empty();
    if !all_embedded {
        return Ok(exe_dir.to_path_buf());
    }
    let dir = env::temp_dir().join(format!(
        "ghostline-tools-{}-{}",
        std::process::id(),
        unique_suffix()
    ));
    fs::create_dir_all(&dir).map_err(|e| format!("создать каталог инструментов: {e}"))?;
    for (name, bytes) in [
        ("ghostline-ctl.exe", CTL_EXE),
        ("ghostline-probe.exe", PROBE_EXE),
        ("ghostline-loader-x86.exe", LOADER_EXE),
        ("ghostline_adapter_x86.dll", ADAPTER_DLL),
    ] {
        fs::write(dir.join(name), bytes).map_err(|e| format!("записать {name}: {e}"))?;
    }
    Ok(dir)
}

fn unique_suffix() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Путь к `l2.exe`: из `--game`, `GHOSTLINE_L2_PATH`, `ghostline.ini`
/// (`[launcher] game_path=...`), устаревшего `game_path.txt` с путём в первой
/// строке, файла `l2.exe` рядом с лаунчером или пути по умолчанию.
fn resolve_game_exe(exe_dir: &Path, game_arg: Option<&str>) -> Option<PathBuf> {
    if let Some(arg) = game_arg {
        if let Some(path) = normalize_game_path(Path::new(arg)) {
            return Some(path);
        }
    }
    if let Ok(value) = env::var("GHOSTLINE_L2_PATH") {
        if let Some(path) = normalize_game_path(Path::new(value.trim())) {
            return Some(path);
        }
    }
    // Основной конфиг: ghostline.ini, секция [launcher], ключ game_path.
    for dir in [exe_dir.to_path_buf(), exe_dir.join("logs")] {
        if let Ok(content) = fs::read_to_string(dir.join("ghostline.ini")) {
            if let Some(value) = ini_value(&content, "launcher", "game_path") {
                if let Some(path) = normalize_game_path(Path::new(value.trim())) {
                    return Some(path);
                }
            }
        }
    }
    // Совместимость: простой файл, первая непустая строка — путь.
    for dir in [exe_dir.to_path_buf(), exe_dir.join("logs")] {
        if let Ok(content) = fs::read_to_string(dir.join("game_path.txt")) {
            if let Some(line) = content
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty() && !line.starts_with(';') && !line.starts_with('#'))
            {
                if let Some(path) = normalize_game_path(Path::new(line)) {
                    return Some(path);
                }
            }
        }
    }
    let local = exe_dir.join("l2.exe");
    if local.is_file() {
        return Some(local);
    }
    // Запасной путь по умолчанию для целевого стенда.
    let default = Path::new(r"C:\L2CAT\system\l2.exe");
    if default.is_file() {
        return Some(default.to_path_buf());
    }
    None
}

/// Все пары `key=value` из секции `section` (регистр не важен).
fn ini_pairs(content: &str, section: &str) -> Vec<(String, String)> {
    let mut current = String::new();
    let mut pairs = Vec::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
            current = name.trim().to_ascii_lowercase();
            continue;
        }
        if current == section.to_ascii_lowercase() {
            if let Some((k, v)) = line.split_once('=') {
                pairs.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
    }
    pairs
}

/// Значение `key` из секции `section` (регистр не важен).
fn ini_value(content: &str, section: &str, key: &str) -> Option<String> {
    ini_pairs(content, section)
        .into_iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

/// Булево значение INI: 1/0, true/false, yes/no, on/off.
fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Применяет настройки из `[launcher]` поверх умолчаний (аргументы применяются позже
/// и переопределяют ini).
fn apply_ini_content(opts: &mut Options, content: &str) {
    for (key, value) in ini_pairs(content, "launcher") {
        match key.as_str() {
            "game_path" => {
                if !value.is_empty() {
                    opts.game = Some(value);
                }
            }
            "duration_ms" => {
                if let Ok(ms) = value.parse::<u64>() {
                    if ms > 0 {
                        opts.duration_ms = ms;
                    }
                }
            }
            "backend" => {
                if let Some(code) = backend_mode_code(&value) {
                    opts.backend = Some(code);
                }
            }
            "process" => {
                if !value.is_empty() {
                    opts.process_name = value;
                }
            }
            "no_raw" => {
                if let Some(flag) = parse_bool(&value) {
                    opts.no_raw = flag;
                }
            }
            "no_wait" => {
                if let Some(flag) = parse_bool(&value) {
                    opts.no_wait = flag;
                }
            }
            "no_elevate" => {
                if let Some(flag) = parse_bool(&value) {
                    opts.no_elevate = flag;
                }
            }
            "json" => {
                if let Some(flag) = parse_bool(&value) {
                    opts.json = flag;
                }
            }
            _ => {}
        }
    }
}

/// Читает `ghostline.ini` рядом с лаунчером (или в `logs\`) и применяет настройки.
fn apply_ini(opts: &mut Options, exe_dir: &Path) {
    for dir in [exe_dir.to_path_buf(), exe_dir.join("logs")] {
        if let Ok(content) = fs::read_to_string(dir.join("ghostline.ini")) {
            apply_ini_content(opts, &content);
            return;
        }
    }
}

/// Путь может указывать на `l2.exe` или на папку, где он лежит.
fn normalize_game_path(path: &Path) -> Option<PathBuf> {
    if path.is_file() {
        return Some(path.to_path_buf());
    }
    if path.is_dir() {
        let candidate = path.join("l2.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Запускает `l2.exe`. По умолчанию — **с правами администратора** (наследует токен
/// лаунчера: требование сервера). При `elevate=false` — де-элевация через токен оболочки.
#[cfg(windows)]
fn start_game(exe: &Path, elevate: bool, logger: &mut Logger) -> Result<(), String> {
    if elevate {
        start_game_shell(exe, logger)?;
        logger.info("l2.exe запущен с правами администратора (требование сервера).");
        return Ok(());
    }
    match start_game_de_elevated(exe, logger) {
        Ok(()) => Ok(()),
        Err(err) => {
            logger.error(&format!(
                "Запуск без прав администратора не удался ({err}); пробую обычный запуск"
            ));
            start_game_shell(exe, logger)
        }
    }
}

#[cfg(not(windows))]
fn start_game(_exe: &Path, _elevate: bool, _logger: &mut Logger) -> Result<(), String> {
    Err("запуск игры поддерживается только на Windows".to_owned())
}

/// Запуск от имени интерактивного пользователя: берём токен процесса-оболочки
/// (explorer, средняя целостность) и создаём процесс с ним через
/// `CreateProcessWithTokenW`. Так игра не наследует права администратора.
#[cfg(windows)]
fn start_game_de_elevated(exe: &Path, logger: &mut Logger) -> Result<(), String> {
    use winapi::um::handleapi::CloseHandle;
    use winapi::um::processthreadsapi::OpenProcess;
    use winapi::um::securitybaseapi::DuplicateTokenEx;
    use winapi::um::winbase::{CreateProcessWithTokenW, LOGON_WITH_PROFILE};
    use winapi::um::winnt::{
        SecurityImpersonation, TokenPrimary, PROCESS_QUERY_INFORMATION, TOKEN_ADJUST_DEFAULT,
        TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY,
    };
    use winapi::um::winuser::{GetShellWindow, GetWindowThreadProcessId};

    unsafe {
        let shell = GetShellWindow();
        if shell.is_null() {
            return Err("нет окна оболочки".to_owned());
        }
        let mut shell_pid = 0_u32;
        GetWindowThreadProcessId(shell, &mut shell_pid);
        if shell_pid == 0 {
            return Err("не определён процесс оболочки".to_owned());
        }
        let process = OpenProcess(PROCESS_QUERY_INFORMATION, 0, shell_pid);
        if process.is_null() {
            return Err("OpenProcess(explorer) failed".to_owned());
        }
        let mut token: HANDLE = null_mut();
        let ok = OpenProcessToken(process, TOKEN_DUPLICATE, &mut token);
        CloseHandle(process);
        if ok == 0 {
            return Err("OpenProcessToken(explorer) failed".to_owned());
        }
        let mut dup: HANDLE = null_mut();
        let ok = DuplicateTokenEx(
            token,
            TOKEN_ASSIGN_PRIMARY
                | TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            null_mut(),
            SecurityImpersonation,
            TokenPrimary,
            &mut dup,
        );
        CloseHandle(token);
        if ok == 0 {
            return Err("DuplicateTokenEx failed".to_owned());
        }

        let exe_wide: Vec<u16> = OsStr::new(exe).encode_wide().chain(Some(0)).collect();
        let workdir = exe.parent().unwrap_or_else(|| Path::new("."));
        let dir_wide: Vec<u16> = OsStr::new(workdir).encode_wide().chain(Some(0)).collect();
        let mut cmdline: Vec<u16> = format!("\"{}\"", exe.display())
            .encode_utf16()
            .chain(Some(0))
            .collect();

        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessWithTokenW(
            dup,
            LOGON_WITH_PROFILE,
            exe_wide.as_ptr(),
            cmdline.as_mut_ptr(),
            0,
            null_mut(),
            dir_wide.as_ptr(),
            &mut si,
            &mut pi,
        );
        CloseHandle(dup);
        if ok == 0 {
            return Err(format!("CreateProcessWithTokenW failed err={}", GetLastError()));
        }
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        logger.info("l2.exe запущен от имени пользователя (без прав администратора).");
        Ok(())
    }
}

#[cfg(not(windows))]
fn start_game_de_elevated(_exe: &Path, _logger: &mut Logger) -> Result<(), String> {
    Err("only windows".to_owned())
}

/// Запасной запуск через оболочку (`ShellExecuteEx`), если де-элевация не удалась.
#[cfg(windows)]
fn start_game_shell(exe: &Path, _logger: &mut Logger) -> Result<(), String> {
    use winapi::um::winuser::SW_SHOWNORMAL;
    let file_wide: Vec<u16> = OsStr::new(exe).encode_wide().chain(Some(0)).collect();
    let workdir = exe.parent().unwrap_or_else(|| Path::new("."));
    let dir_wide: Vec<u16> = OsStr::new(workdir).encode_wide().chain(Some(0)).collect();
    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.lpFile = file_wide.as_ptr();
    sei.lpDirectory = dir_wide.as_ptr();
    sei.nShow = SW_SHOWNORMAL;
    if unsafe { ShellExecuteExW(&mut sei) } == 0 {
        return Err(format!("ShellExecuteEx failed err={}", unsafe { GetLastError() }));
    }
    if !sei.hProcess.is_null() {
        unsafe { CloseHandle(sei.hProcess) };
    }
    Ok(())
}

#[cfg(not(windows))]
fn start_game_shell(_exe: &Path, _logger: &mut Logger) -> Result<(), String> {
    Err("only windows".to_owned())
}

/// Если `l2.exe` не запущен — пытается запустить его из известного пути.
fn ensure_client_started(
    tools_dir: &Path,
    exe_dir: &Path,
    game_arg: Option<&str>,
    elevate: bool,
    logger: &mut Logger,
) {
    if find_client_pid(tools_dir, "l2.exe", logger).is_ok() {
        logger.info("Клиент l2.exe уже запущен.");
        return;
    }
    match resolve_game_exe(exe_dir, game_arg) {
        Some(exe) => {
            logger.info(&format!("l2.exe не запущен — запускаю: {}", exe.display()));
            if let Err(err) = start_game(&exe, elevate, logger) {
                logger.error(&format!("Не удалось запустить l2.exe: {err}"));
                logger.info("Запустите игру вручную.");
            }
        }
        None => {
            logger.info("l2.exe не запущен, и путь к нему неизвестен.");
            logger.info(
                "Укажите путь: файл game_path.txt рядом с лаунчером (папка system или сам l2.exe) либо флаг --game <path>.",
            );
        }
    }
}

/// Ожидает подтверждения пользователя, что персонаж вошёл в мир.
fn wait_for_world(logger: &mut Logger) {
    logger.info("");
    logger.info("Запустите игру (если нужно) и войдите персонажем в мир.");
    logger.info("Когда персонаж будет в мире, нажмите Enter, чтобы продолжить...");
    let _ = io::stdin().read_line(&mut String::new());
}

/// Декодирует hex без разделителей.
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
    if digits.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// Ключ потокового XOR: `GHOSTLINE_CRYPT_KEY` (32 hex) или `logs/crypt_key.bin`
/// (16 байт). `None` — ключ не задан.
fn load_crypt_key(exe_dir: &Path) -> Option<[u8; 16]> {
    if let Ok(value) = env::var("GHOSTLINE_CRYPT_KEY") {
        if let Some(bytes) = decode_hex(value.trim()) {
            if bytes.len() == 16 {
                let mut key = [0_u8; 16];
                key.copy_from_slice(&bytes);
                return Some(key);
            }
        }
    }
    let bytes = fs::read(exe_dir.join("logs").join("crypt_key.bin")).ok()?;
    if bytes.len() == 16 {
        let mut key = [0_u8; 16];
        key.copy_from_slice(&bytes);
        Some(key)
    } else {
        None
    }
}

/// Криптоанализ снятого дампа: сколько тел уже похожи на plaintext, помогает ли
/// заданный ключ. Пишет отчёт в журнал прогона.
fn run_decrypt_report(dump_path: &Path, exe_dir: &Path, logger: &mut Logger) {
    logger.info("=== РАСШИФРОВКА ===");
    let content = match fs::read_to_string(dump_path) {
        Ok(content) => content,
        Err(err) => {
            logger.error(&format!("не прочитать дамп {}: {err}", dump_path.display()));
            return;
        }
    };
    let key = load_crypt_key(exe_dir);
    logger.info(&format!(
        "Ключ: {}",
        if key.is_some() {
            "задан (16 байт)"
        } else {
            "не задан — только эвристика plaintext"
        }
    ));

    let mut total = 0_u64;
    let mut with_len = 0_u64;
    let mut plain_like = 0_u64;
    let mut decrypted_plain = 0_u64;
    let mut shown = 0;
    for line in content.lines() {
        let Some(pos) = line.find("hex=") else {
            continue;
        };
        let Some(bytes) = decode_hex(line[pos + 4..].trim()) else {
            continue;
        };
        total += 1;
        if bytes.len() < 3 {
            continue;
        }
        let declared = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
        if declared == bytes.len() {
            with_len += 1;
        }
        let body = &bytes[2..];
        if ghostline_proto::l2crypt::looks_like_plaintext_body(body) {
            plain_like += 1;
        }
        if let Some(key) = key.as_ref() {
            let decrypted = ghostline_proto::l2crypt::xor_chain(body, key);
            if ghostline_proto::l2crypt::looks_like_plaintext_body(&decrypted) {
                decrypted_plain += 1;
            }
        }
        if shown < 8 {
            shown += 1;
            let direction = line.split_whitespace().nth(1).unwrap_or("?");
            let preview: Vec<String> = body
                .iter()
                .take(16)
                .map(|b| format!("{b:02x}"))
                .collect();
            logger.info(&format!(
                "  {direction} len={} body={}",
                bytes.len(),
                preview.join(" ")
            ));
        }
    }

    logger.info(&format!(
        "Пакетов с hex: {total}; длина совпала: {with_len}; похожи на plaintext: {plain_like}; с ключом: {decrypted_plain}"
    ));
    if total == 0 {
        logger.info("В дампе нет hex-байтов (запуск был с --no-raw).");
    } else if plain_like * 2 >= total {
        logger.info("Вывод: поток уже читаем — шифрование, вероятно, выключено на сервере.");
    } else if key.is_some() && decrypted_plain > 0 {
        logger.info("Вывод: кандидат-алгоритм XOR с заданным ключом даёт правдоподобные опкоды.");
    } else {
        logger.info(
            "Вывод: тело зашифровано; нужен ключ (logs/crypt_key.bin / GHOSTLINE_CRYPT_KEY) или хук decrypt клиента.",
        );
    }
}

/// Режим только очистки клиента: находит l2.exe, вызывает ghostline-ctl stop,
/// снимает хуки с Engine.dll. Клиент остаётся работать. Возвращает true при успехе.
fn run_cleanup(logger: &mut Logger, tools_dir: &Path) -> bool {
    logger.info("Поиск клиента l2.exe...");
    let client_pid = match find_client_pid(tools_dir, "l2.exe", logger) {
        Ok(pid) => {
            logger.info(&format!("Клиент найден: pid={}", pid));
            pid
        }
        Err(e) => {
            logger.error(&format!("ERR-GL-005 — {}", e));
            logger.info("Убедитесь, что игра запущена и вы вошли в мир.");
            return false;
        }
    };

    logger.info("Режим остановки: снимаем хуки с Engine.dll...");
    let pid_str = client_pid.to_string();
    let stop_args = vec!["stop", "--pid", &pid_str, "--json"];
    let (stop_code, stop_out, stop_err) = match run_hidden(tools_dir, "ghostline-ctl.exe", &stop_args, logger) {
        Ok(r) => r,
        Err(e) => {
            logger.error(&format!("ERR-GL-024 — stop failed: {}", e));
            return false;
        }
    };
    for line in stop_out.lines() { logger.info(&format!("stop: {}", line)); }
    for line in stop_err.lines() { logger.error(&format!("stop err: {}", line)); }

    if stop_code == 0 {
        logger.info("");
        logger.info("=== ИТОГ ===");
        logger.info("Хуки сняты с Engine.dll. Клиент продолжает работу.");
        true
    } else {
        logger.error(&format!("ERR-GL-024 — stop exited with code {}", stop_code));
        false
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();

    // Проверка админа и самоподнятие через UAC (один раз при старте)
    #[cfg(windows)]
    {
        let elevated = args.iter().any(|a| a == "--elevated");
        if !elevated && !is_admin() {
            return relaunch_as_admin(&args);
        }
    }

    let exe_dir = current_exe_dir();
    // Порядок приоритетов: умолчания -> ghostline.ini -> аргументы командной строки.
    let mut opts = default_options();
    apply_ini(&mut opts, &exe_dir);
    if let Err(msg) = apply_args(&mut opts, &args) {
        let mut logger = Logger::new(&exe_dir, false);
        logger.error(&format!("ERR-GL-005 — {}", msg));
        return pause_and_exit(&mut logger, 2);
    }

    let mut logger = Logger::new(&exe_dir, opts.json);

    // Разложить встроенные артефакты (или взять файлы рядом с лаунчером).
    let tools_dir = match materialize_tools(&exe_dir) {
        Ok(dir) => dir,
        Err(err) => {
            logger.error(&format!("ERR-GL-024 — {err}"));
            return pause_and_exit(&mut logger, 6);
        }
    };
    if tools_dir != exe_dir {
        logger.info("Инструменты встроены в лаунчер и разложены во временный каталог.");
    } else {
        let required = [
            "ghostline-ctl.exe",
            "ghostline-loader-x86.exe",
            "ghostline_adapter_x86.dll",
            "ghostline-probe.exe",
        ];
        let missing: Vec<String> = required
            .iter()
            .filter(|name| !exe_dir.join(name).exists())
            .map(|s| (*s).to_string())
            .collect();
        if !missing.is_empty() {
            logger.error(&format!("ERR-GL-024 — В каталоге комплекта не хватает файлов: {}", missing.join(", ")));
            return pause_and_exit(&mut logger, 6);
        }
    }

    // Ctrl+C обработка
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = shutdown.clone();
    ctrlc::set_handler(move || {
        shutdown_clone.store(true, Ordering::SeqCst);
    }).ok();

    // Версии протокола/ABI
    let (_expected_protocol, _expected_abi) = match get_protocol_abi(&tools_dir, &mut logger) {
        Ok(v) => v,
        Err(e) => {
            logger.error(&format!("ERR-GL-024 — {}", e));
            return pause_and_exit(&mut logger, 1);
        }
    };

    // Режим только очистки клиента (из аргументов командной строки --stop)
    if opts.stop {
        let ok = run_cleanup(&mut logger, &tools_dir);
        if ok {
            return pause_and_exit(&mut logger, 0)
        } else {
            return pause_and_exit(&mut logger, 4)
        }
    }

    // Двойной щелчок (без аргументов): при необходимости запускаем l2.exe,
    // ждём подтверждения «персонаж в мире», затем показываем меню.
    // `--elevated` добавляется само-перезапуском и не считается выбором пользователя.
    let interactive = args.iter().all(|a| a == "--elevated");
    if interactive || opts.game.is_some() {
        ensure_client_started(
            &tools_dir,
            &exe_dir,
            opts.game.as_deref(),
            !opts.no_elevate,
            &mut logger,
        );
    }
    if interactive {
        wait_for_world(&mut logger);
    }
    let action = if interactive {
        choose_action()
    } else {
        Action::Run
    };
    match action {
        Action::Run => logger.info("Режим: стандартный запуск."),
        Action::CleanThenRun => {
            logger.info("Режим: очистка клиента, затем стандартный запуск.");
            let _ = run_cleanup(&mut logger, &tools_dir);
        }
        Action::Decrypt => logger.info("Режим: только расшифровка (криптоанализ дампа)."),
    }
    let decrypt_only = action == Action::Decrypt;

    // Шаг 1: Найти клиент l2.exe (для не-интерактивного запуска)
    logger.info(&format!("Поиск клиента {}...", opts.process_name));
    let client_pid = match find_client_pid(&tools_dir, &opts.process_name, &mut logger) {
        Ok(pid) => {
            logger.info(&format!("Клиент найден: pid={}", pid));
            pid
        }
        Err(e) => {
            logger.error(&format!("ERR-GL-005 — {}", e));
            logger.info("Убедитесь, что игра запущена и вы вошли в мир.");
            return pause_and_exit(&mut logger, 2);
        }
    };

    // Шаг 2: Attach адаптера (скрытый запуск)
    let backend_str = match opts.backend {
        Some(0) => "none",
        Some(1) => "engine_packet",
        _ => "engine_packet",
    };
    let pid_str = client_pid.to_string();
    logger.info(&format!("Инжект адаптера (backend={})....", backend_str));
    let attach_args = vec!["attach", "--pid", &pid_str, "--backend", backend_str, "--json"];
    let (attach_code, attach_out, attach_err) = match run_hidden(&tools_dir, "ghostline-ctl.exe", &attach_args, &mut logger) {
        Ok(r) => r,
        Err(e) => {
            logger.error(&format!("ERR-GL-024 — attach failed: {}", e));
            return pause_and_exit(&mut logger, 3);
        }
    };
    if attach_code != 0 {
        logger.error(&format!("ERR-GL-024 — attach exited with code {}", attach_code));
        for line in attach_out.lines() { logger.info(&format!("attach: {}", line)); }
        for line in attach_err.lines() { logger.error(&format!("attach err: {}", line)); }
        return pause_and_exit(&mut logger, 3);
    }
    for line in attach_out.lines() { logger.info(&format!("attach: {}", line)); }
    logger.info("Инжект успешно");

    // Шаг 3: Проверить готовность канала
    logger.info("Ожидание готовности канала...");
    let pipe = pipe_name_for_pid(client_pid);
    if !wait_pipe_ready(&pipe, Duration::from_secs(15)) {
        logger.error("Канал не готов после attach.");
        return pause_and_exit(&mut logger, 4);
    }
    logger.info("Канал готов");

    // Ждём завершения сканирования адаптером (создаёт scan_complete.flag)
    logger.info("Ожидание завершения сканирования адаптером...");
    let scan_complete_flag = exe_dir.join("logs").join("scan_complete.flag");
    let scan_timeout = Duration::from_secs(3600); // 60 минут
    let scan_start = Instant::now();
    while !scan_complete_flag.exists() {
        if scan_start.elapsed() > scan_timeout {
            logger.error("Таймаут ожидания завершения сканирования адаптером");
            return pause_and_exit(&mut logger, 7);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let scan_duration = scan_start.elapsed();
    logger.info(&format!("Сканирование завершено за {:.1} сек", scan_duration.as_secs_f64()));
    
    // Удаляем флаг
    let _ = std::fs::remove_file(&scan_complete_flag);

    // Шаг 4: Наблюдение (probe скрытый)
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let probe_dump = exe_dir.join("logs").join(format!("watch-{}.log", stamp));
    let run_id = stamp.clone();

    // Исходящие (OUT) снимаются на сокетном слое через IAT send/sendto.
    // Inline-зонды тел Engine.dll по умолчанию выключены (нестабильны без
    // заморозки потоков); включаются вручную файлом body_probes_enable.flag.
    logger.info("Захват OUT: IAT send/sendto активен (inline body probes выключены по умолчанию)");

    logger.info(&format!("Начинаю наблюдение на {} мс.", opts.duration_ms));
    logger.info("Выполняйте действия в игре: шаг, таргет NPC, скилл, чат...");
    if !opts.no_wait {
        logger.info("Нажмите Enter для начала...");
        let _ = io::stdin().read_line(&mut String::new());
    }
    if shutdown.load(Ordering::SeqCst) {
        logger.info("Прервано пользователем");
        return pause_and_exit(&mut logger, 130);
    }

    // Запуск probe (скрытый)
    let pid_str2 = client_pid.to_string();
    let dur_str = opts.duration_ms.to_string();
    let dump_str = probe_dump.to_str().unwrap().to_string();
    let run_id_str = stamp;
    let mut probe_args = vec![
        "watch",
        "--pid", &pid_str2,
        "--duration-ms", &dur_str,
        "--dump", &dump_str,
        "--run-id", &run_id_str,
    ];
    if opts.no_raw {
        probe_args.push("--no-raw");
        logger.info("NO-RAW: в дамп пишутся только метаданные (без hex=)");
    } else {
        logger.info("RAW: в дамп пишутся сырые байты пакетов (hex=)");
    }
    let (probe_code, probe_out, probe_err) = match run_hidden(&tools_dir, "ghostline-probe.exe", &probe_args, &mut logger) {
        Ok(r) => r,
        Err(e) => {
            logger.error(&format!("ERR-GL-024 — probe failed: {}", e));
            return pause_and_exit(&mut logger, 1);
        }
    };

    // Вывод probe в лог
    for line in probe_out.lines() {
        if !line.trim().is_empty() {
            logger.info(&format!("probe: {}", line));
        }
    }
    for line in probe_err.lines() {
        if !line.trim().is_empty() {
            logger.error(&format!("probe err: {}", line));
        }
    }

    if decrypt_only {
        logger.info("");
        logger.info("=== ИТОГ: РАСШИФРОВКА ===");
        run_decrypt_report(&probe_dump, &exe_dir, &mut logger);
        return pause_and_exit(&mut logger, 0);
    }

    // Итог
    if probe_code == 0 {
        logger.info("");
        logger.info("=== ИТОГ ===");
        logger.info("Дамп probe создан.");

        // Приёмка доверяет фактической строке traffic, а не только коду probe:
        // успешное завершение наблюдения ещё не значит, что оба направления
        // принесли события. При `engine_packet` нужны пакеты в обе стороны.
        let engine_packet = opts.backend.unwrap_or(1) != 0;
        match parse_traffic(&probe_out) {
            _ if !engine_packet => {
                logger.info("[+] ПРИЁМКА ПРОЙДЕНА (диагностический режим)");
                pause_and_exit(&mut logger, 0)
            }
            Some((packet_in, packet_out)) if packet_in > 0 && packet_out > 0 => {
                logger.info(&format!(
                    "Оба направления подтверждены: packet_in={} packet_out={}.",
                    packet_in, packet_out
                ));
                logger.info("[+] ПРИЁМКА ПРОЙДЕНА");
                pause_and_exit(&mut logger, 0)
            }
            Some((packet_in, packet_out)) => {
                if packet_in == 0 {
                    logger.error("Приёмка НЕ пройдена: входящее направление пусто (packet_in=0).");
                }
                if packet_out == 0 {
                    logger.error("Приёмка НЕ пройдена: исходящее направление пусто (packet_out=0).");
                }
                logger.error("Разбор: logs\\ghostline-adapter-<pid-l2>.log рядом с комплектом.");
                pause_and_exit(&mut logger, 5)
            }
            None => {
                logger.error("Приёмка НЕ пройдена: в выводе probe нет строки traffic.");
                pause_and_exit(&mut logger, 5)
            }
        }
    } else {
        logger.error(&format!("ERR-GL-024 — probe exited with code {}", probe_code));
        pause_and_exit(&mut logger, 5)
    }
}

/// Разбирает строку `traffic: packet_in=<N> (<B> байт) packet_out=<M> (<C> байт)`
/// из stdout наблюдателя. Возвращает `(packet_in, packet_out)`; `None`, если
/// строки нет или счётчики не читаются.
fn parse_traffic(probe_out: &str) -> Option<(u64, u64)> {
    let line = probe_out
        .lines()
        .find(|line| line.trim_start().starts_with("traffic:"))?;
    Some((read_counter(line, "packet_in=")?, read_counter(line, "packet_out=")?))
}

/// Читает целое число сразу после `key` в строке (до первого нецифрового символа).
fn read_counter(line: &str, key: &str) -> Option<u64> {
    let start = line.find(key)? + key.len();
    let digits: String = line[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// Значения по умолчанию — совпадают с обычным запуском.
fn default_options() -> Options {
    Options {
        duration_ms: 30_000,
        backend: None,
        process_name: "l2.exe".to_owned(),
        json: false,
        no_wait: true,
        stop: false,
        no_raw: false,
        game: None,
        no_elevate: false,
    }
}

/// Применяет аргументы командной строки поверх текущих значений (переопределяют ini).
fn apply_args(opts: &mut Options, args: &[String]) -> Result<(), String> {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--duration-ms" => {
                i += 1;
                let val = args.get(i).ok_or("--duration-ms requires a value")?;
                opts.duration_ms = val.parse().map_err(|_| format!("invalid --duration-ms: {val}"))?;
                if opts.duration_ms == 0 {
                    return Err("--duration-ms must be > 0".to_owned());
                }
            }
            "--backend" => {
                i += 1;
                let val = args.get(i).ok_or("--backend requires a value")?;
                let code = backend_mode_code(val)
                    .ok_or_else(|| format!("unknown --backend: {val}"))?;
                opts.backend = Some(code);
            }
            "--process" => {
                i += 1;
                let val = args.get(i).ok_or("--process requires a value")?;
                if val.is_empty() || val.starts_with("--") {
                    return Err("--process requires a name".to_owned());
                }
                opts.process_name = val.clone();
            }
            "--json" => opts.json = true,
            "--raw" => {}, // принято для совместимости: сырые байты теперь по умолчанию
            "--no-raw" => opts.no_raw = true,
            "--game" => {
                i += 1;
                let val = args.get(i).ok_or("--game requires a path")?;
                if val.is_empty() || val.starts_with("--") {
                    return Err("--game requires a path".to_owned());
                }
                opts.game = Some(val.clone());
            }
            "--no-elevate" => opts.no_elevate = true,
            "--no-wait" => opts.no_wait = true,
            "--wait" => opts.no_wait = false,
            "--stop" => opts.stop = true,
            "--elevated" => {},
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    Ok(())
}

/// Умолчания + аргументы (без ini) — используется в тестах.
fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut opts = default_options();
    apply_args(&mut opts, args)?;
    Ok(opts)
}

fn print_usage() {
    println!("ghostline-launcher — полностью автоматический прогон Stage 1 (дабл-клик)");
    println!();
    println!("Сам поднимает UAC (один раз), делает attach, запускает probe — в одном окне.");
    println!();
    println!("Опции:");
    println!("  --duration-ms <MS>   Длительность наблюдения (default: 30000)");
    println!("  --process <name>     Имя процесса (default: l2.exe)");
    println!("  --game <path>        Путь к l2.exe или его папке (для автозапуска игры)");
    println!("  --no-elevate         Запустить игру без прав администратора (по умолчанию — с правами)");
    println!("  --wait               Ждать Enter перед наблюдением");
    println!("  --no-wait            Не ждать Enter (default)");
    println!("  --stop               Только снять хуки с Engine.dll и выйти (освободить клиент)");
    println!("  --raw                Принято для совместимости: сырые байты пишутся по умолчанию");
    println!("  --no-raw             Не писать сырые байты (только метаданные)");
    println!("  --json               JSON вывод");
}

fn get_protocol_abi(exe_dir: &Path, _logger: &mut Logger) -> Result<(u32, u32), String> {
    let output = Command::new(exe_dir.join("ghostline-ctl.exe"))
        .arg("version")
        .arg("--json")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to run ghostline-ctl version: {e}"))?;

    if !output.status.success() {
        return Err("ghostline-ctl version failed".to_owned());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut protocol = 0;
    let mut abi = 0;

    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&stdout) {
        protocol = val.get("protocol").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        abi = val.get("abi").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    }

    if protocol == 0 || abi == 0 {
        return Err("could not determine protocol/abi".to_owned());
    }
    Ok((protocol, abi))
}

fn find_client_pid(exe_dir: &Path, process_name: &str, _logger: &mut Logger) -> Result<u32, String> {
    let output = Command::new(exe_dir.join("ghostline-ctl.exe"))
        .args(["status", "--process", process_name, "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to run ghostline-ctl status: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("ghostline-ctl status failed: {}", stderr));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&stdout) {
        if let Some(pid) = val.get("pid").and_then(|v| v.as_u64()) {
            return Ok(pid as u32);
        }
    }
    Err("could not parse pid".to_owned())
}

fn wait_pipe_ready(pipe_name: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pipe_ready(pipe_name) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[cfg(windows)]
fn pipe_ready(name: &str) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use std::ffi::OsStr;
    use winapi::um::namedpipeapi::WaitNamedPipeW;
    let wide: Vec<u16> = OsStr::new(name).encode_wide().chain(Some(0)).collect();
    unsafe { WaitNamedPipeW(wide.as_ptr(), 1) != 0 }
}

#[cfg(not(windows))]
fn pipe_ready(_: &str) -> bool { false }

fn pause_and_exit(logger: &mut Logger, code: i32) -> ExitCode {
    logger.info("");
    logger.info("Нажмите Enter для выхода...");
    let _ = io::stdin().read_line(&mut String::new());
    ExitCode::from(code as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_options_defaults() {
        let args: Vec<String> = vec![];
        let opts = parse_options(&args).unwrap();
        assert_eq!(opts.duration_ms, 30_000);
        assert_eq!(opts.process_name, "l2.exe");
        assert!(!opts.json);
        assert!(opts.no_wait);
        assert!(!opts.stop);
    }

    #[test]
    fn test_parse_game_path() {
        let args: Vec<String> = ["--game", r"C:\L2CAT\system"].map(String::from).to_vec();
        let opts = parse_options(&args).unwrap();
        assert_eq!(opts.game.as_deref(), Some(r"C:\L2CAT\system"));
    }

    #[test]
    fn test_ini_value_parses_launcher_section() {
        let ini = "; comment\n[launcher]\ngame_path=C:\\L2CAT\\system\n";
        assert_eq!(
            ini_value(ini, "launcher", "game_path").as_deref(),
            Some(r"C:\L2CAT\system")
        );
        assert_eq!(ini_value(ini, "other", "game_path"), None);
        assert_eq!(
            ini_value("[Launcher]\nGame_Path = X\n", "launcher", "game_path").as_deref(),
            Some("X")
        );
    }

    #[test]
    fn test_ini_applies_all_settings() {
        let ini = "[launcher]\ngame_path=C:\\Game\\system\nduration_ms=5000\n\
                   backend=engine_packet\nprocess=game.exe\nno_raw=1\nno_wait=0\n\
                   no_elevate=1\njson=1\n";
        let mut opts = default_options();
        apply_ini_content(&mut opts, ini);
        assert_eq!(opts.game.as_deref(), Some(r"C:\Game\system"));
        assert_eq!(opts.duration_ms, 5000);
        assert!(opts.backend.is_some());
        assert_eq!(opts.process_name, "game.exe");
        assert!(opts.no_raw);
        assert!(!opts.no_wait);
        assert!(opts.no_elevate);
        assert!(opts.json);
    }

    #[test]
    fn test_args_override_ini() {
        let ini = "[launcher]\nduration_ms=5000\nprocess=game.exe\n";
        let mut opts = default_options();
        apply_ini_content(&mut opts, ini);
        let args: Vec<String> = ["--duration-ms", "7000"].map(String::from).to_vec();
        apply_args(&mut opts, &args).unwrap();
        assert_eq!(opts.duration_ms, 7000);
        assert_eq!(opts.process_name, "game.exe");
    }

    #[test]
    fn test_parse_traffic_reads_both_directions() {
        let out = "hello_ack: protocol=1\ntraffic: packet_in=110 (3258 байт) packet_out=0 (0 байт)\nrun: stop_reason=duration_elapsed";
        assert_eq!(parse_traffic(out), Some((110, 0)));
        let both = "traffic: packet_in=12 (34 байт) packet_out=7 (56 байт)";
        assert_eq!(parse_traffic(both), Some((12, 7)));
    }

    #[test]
    fn test_parse_traffic_missing_or_broken_is_none() {
        assert_eq!(parse_traffic("run: stop_reason=x"), None);
        assert_eq!(parse_traffic("traffic: packet_in=abc packet_out=1"), None);
        assert_eq!(parse_traffic("traffic: packet_in=1"), None);
    }
}