//! ghostline-launcher — полностью автоматический прогона Stage 1.
//!
//! Дабл-клик: сам поднимает UAC (один раз), находит l2.exe, делает attach,
//! запускает probe — всё в **одном окне**, без лишних консолей.
//! Журнал запуска хранится в logs/run-<ID>.log.

mod journal;

use ghostline_proto::{PKT_DECRYPTED, backend_mode_code, pipe_name_for_pid};
use std::env;
use std::fs::{self, File};
use std::io::{self, Write};
#[cfg(windows)]
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::ptr::null_mut;
#[cfg(windows)]
use winapi::um::errhandlingapi::GetLastError;
#[cfg(windows)]
use winapi::um::handleapi::CloseHandle;
#[cfg(windows)]
use winapi::um::processthreadsapi::{GetExitCodeProcess, OpenProcessToken};
#[cfg(windows)]
use winapi::um::processthreadsapi::{PROCESS_INFORMATION, STARTUPINFOW};
#[cfg(windows)]
use winapi::um::shellapi::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
#[cfg(windows)]
use winapi::um::synchapi::WaitForSingleObject;
#[cfg(windows)]
use winapi::um::winbase::CREATE_NO_WINDOW;
#[cfg(windows)]
use winapi::um::winbase::INFINITE;
#[cfg(windows)]
use winapi::um::winnt::HANDLE;
#[cfg(windows)]
use winapi::um::winuser::SW_SHOW;

// Встроенные артефакты релиза (см. build.rs). При обычной `cargo build` пусто,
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
    /// Калибровка стадий: длинное окно наблюдения с паузами.
    Calibrate,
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
    /// Таймаут ожидания `scan_complete.flag`, секунды.
    scan_timeout_secs: u64,
    /// Таймаут меню (автовыбор стандартного запуска), секунды.
    menu_timeout_secs: u64,
    /// Каталог логов (иначе `logs` рядом с лаунчером).
    log_dir: Option<String>,
    /// Hex-кадр для однократного `SendPacket` после рукопожатия.
    ///
    /// Передаётся probe как `--send-hex`; нужен для эхо-теста пути отправки
    /// (`03` §7.3). `None` — обычное наблюдение без отправки в игру.
    send_hex: Option<String>,
    /// Соединение для `send_hex`: `game` (в мире) или `login` (на входе).
    ///
    /// Передаётся probe как `--send-stream`; `None` — поведение по умолчанию
    /// (`game`).
    send_stream: Option<String>,
    /// Сценарий автовхода: probe сам проходит шаги входа пакетами
    /// (`RequestServerList`, `RequestServerLogin`, `CharacterSelected`) и вход
    /// в мир. Человек выбирает сохранённый аккаунт.
    auto_login: bool,
    /// `serverId` для синтетического `RequestServerLogin`.
    auto_login_server: u8,
    /// Слот персонажа для `CharacterSelected`.
    auto_login_slot: u32,
    /// Отправлять `RequestServerLogin` из probe (резервный путь; основной —
    /// клиентский вызов в игровом потоке).
    auto_login_synthetic_server_login: bool,
    /// Просить адаптер вызвать клиентский `RequestServerLogin` (по умолчанию
    /// выключено до подтверждения на живом прогоне).
    auto_login_engine_server_login: bool,
    /// Отправлять `RequestServerList` из probe, не дожидаясь подтверждения
    /// соглашения (основной путь автоматического входа).
    auto_login_synthetic_server_list: bool,
    /// Пауза перед первой попыткой каждого шага автовхода.
    ///
    /// Быстрой машине достаточно нескольких сотен миллисекунд; адресный вход
    /// ждёт готовности клиента в адаптере и этой паузы не использует.
    auto_login_initial_delay_ms: u64,
    /// Предел экспоненциальной паузы при повторах шагов автовхода.
    ///
    /// Первая попытка ждёт `auto_login_initial_delay_ms`, каждая следующая —
    /// вдвое дольше, пока пауза не достигнет этого предела. Слишком ранний
    /// кадр сервер отвергает (`0.1.208`), поэтому на медленной машине запас
    /// остаётся 5 с.
    auto_login_packet_delay_ms: u64,
    /// Логин для автоматического входа (пусто — экран входа остаётся человеку).
    auto_login_user: String,
    /// Пароль для автоматического входа.
    auto_login_password: String,
    /// Третий параметр `RequestAuthLogin`: тип входа сохранённого аккаунта.
    auto_login_type: u32,
}

struct Logger {
    file: File,
    json: bool,
    id: String,
}

impl Logger {
    fn new(log_dir: &Path) -> io::Result<Self> {
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
        let prefix = format!("{stamp}-{}", std::process::id());
        let fallback = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|root| root.is_absolute())
            .map(|root| root.join("Ghostline").join("logs"));
        let (file, id) = journal::open_startup(log_dir, fallback.as_deref(), &prefix)?;
        Ok(Self {
            file,
            json: false,
            id,
        })
    }

    fn log(&mut self, level: &str, msg: &str) {
        let line = if self.json {
            format!(
                "{{\"level\":\"{}\",\"message\":\"{}\"}}",
                level,
                msg.replace('"', "\\\"")
            )
        } else {
            format!("[{}] {}", level, msg)
        };
        if let Err(error) = writeln!(self.file, "{line}") {
            eprintln!("ERR-GL-025 — запись журнала прервана: {error}");
        }
        println!("{line}");
    }

    fn info(&mut self, msg: &str) {
        self.log("info", msg);
    }
    fn error(&mut self, msg: &str) {
        self.log("error", msg);
    }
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
    use winapi::um::winnt::{HANDLE, TOKEN_ELEVATION, TOKEN_QUERY};
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut size: u32 = 0;
        let ok = GetTokenInformation(
            token,
            winapi::um::winnt::TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        ) != 0;
        winapi::um::handleapi::CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
#[allow(dead_code)]
fn is_admin() -> bool {
    true
}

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
                eprintln!("[!] ERR-GL-020 — ошибка UAC: {}", err);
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
#[allow(dead_code)]
fn relaunch_as_admin(_args: &[String]) -> ExitCode {
    ExitCode::from(1)
}

/// Ключи командной строки, значения которых нельзя писать в журнал.
#[cfg_attr(not(windows), allow(dead_code))]
const SECRET_ARGUMENTS: [&str; 2] = ["--auto-login-user", "--auto-login-password"];

/// Переменная окружения, через которую probe получает пароль автовхода.
const AUTO_LOGIN_PASSWORD_ENV: &str = "GHOSTLINE_AUTO_LOGIN_PASSWORD";

/// Собирает командную строку для журнала, заменяя значения реквизитов.
///
/// Сам запуск получает настоящие аргументы: функция нужна только для текста
/// журнала, чтобы логин и пароль не оседали в `run-*.log`.
#[cfg_attr(not(windows), allow(dead_code))]
fn redacted_command_line(args: &[&str]) -> String {
    let mut parts = Vec::with_capacity(args.len());
    let mut hide_value = false;
    for arg in args {
        if hide_value {
            parts.push("***".to_owned());
            hide_value = false;
            continue;
        }
        parts.push((*arg).to_owned());
        hide_value = SECRET_ARGUMENTS.contains(arg);
    }
    parts.join(" ")
}

/// Запуск дочернего процесса БЕЗ консоли (CREATE_NO_WINDOW), с захватом stdout/stderr
#[cfg(windows)]
fn run_hidden(
    exe_dir: &Path,
    exe_name: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    logger: &mut Logger,
) -> Result<(i32, String, String), String> {
    let exe_path = exe_dir.join(exe_name);
    let mut cmd = Command::new(&exe_path);
    cmd.args(args)
        .envs(envs.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);

    logger.info(&format!(
        "Запуск (скрытый): {} {}",
        exe_name,
        redacted_command_line(args)
    ));

    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {}", e))?;

    let stdout = child.stdout.take().ok_or("no stdout")?;
    let stderr = child.stderr.take().ok_or("no stderr")?;

    let stdout_reader = BufReader::new(stdout);
    let stderr_reader = BufReader::new(stderr);

    let mut stdout_buf = String::new();
    let mut stderr_buf = String::new();

    for line in stdout_reader.lines().map_while(Result::ok) {
        stdout_buf.push_str(&line);
        stdout_buf.push('\n');
    }
    for line in stderr_reader.lines().map_while(Result::ok) {
        stderr_buf.push_str(&line);
        stderr_buf.push('\n');
    }

    let status = child.wait().map_err(|e| format!("wait failed: {}", e))?;
    let code = status.code().unwrap_or(-1);

    Ok((code, stdout_buf, stderr_buf))
}

#[cfg(not(windows))]
fn run_hidden(
    _exe_dir: &Path,
    _exe_name: &str,
    _args: &[&str],
    _envs: &[(&str, &str)],
    _logger: &mut Logger,
) -> Result<(i32, String, String), String> {
    Err("run_hidden only on Windows".to_owned())
}

#[allow(dead_code)]
fn pause_and_exit_code(code: i32) {
    println!("\nНажмите Enter для выхода...");
    let _ = io::stdin().read_line(&mut String::new());
    std::process::exit(code);
}

/// Меню выбора режима.
///
/// В меню только необязательные режимы: стандартный запуск выполняется сам,
/// если ничего не выбрано. Цифры `2`…`4` читаются сразу; Enter или таймаут —
/// стандартный запуск. Номера режимов сохранены прежними, чтобы совпадали с
/// `INSTRUCTIONS.md`.
fn choose_action(timeout: Duration) -> Action {
    println!();
    println!("==============================================");
    println!("  ghostline-launcher");
    println!("==============================================");
    println!("  2) Очистить клиент, затем стандартный запуск");
    println!("  3) Расшифровать (только криптоанализ дампа)");
    println!("  4) Калибровка входа (длинное окно наблюдения)");
    print!(
        "Выбор [Enter — стандартный запуск, {} c]: ",
        timeout.as_secs()
    );
    let _ = io::stdout().flush();
    // `ReadConsoleInputW` не эхоит символ — печатаем выбор явно, чтобы было
    // видно, какой вариант сработал. Enter и любая другая цифра означают
    // стандартный запуск: это режим по умолчанию, отдельного пункта у него нет.
    let choice = match read_menu_key(timeout) {
        Some(c @ ('2' | '3' | '4')) => Some(c),
        _ => None,
    };
    match choice {
        Some(c) => println!("{c}"),
        None => println!("стандартный запуск (по умолчанию)"),
    }
    match choice {
        Some('2') => Action::CleanThenRun,
        Some('3') => Action::Decrypt,
        Some('4') => Action::Calibrate,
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
                        return None;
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
/// Если встраивания нет (обычная cargo-сборка) — каталог релиза.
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

/// Каталог логов: из `log_dir` в конфиге (относительный путь — от каталога
/// лаунчера) либо `logs` рядом с лаунчером.
fn resolve_log_dir(exe_dir: &Path, value: Option<&str>) -> PathBuf {
    match value.map(str::trim) {
        Some(v) if !v.is_empty() => {
            let path = Path::new(v);
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                exe_dir.join(path)
            }
        }
        _ => exe_dir.join("logs"),
    }
}

/// Путь к `l2.exe`: из `--game`, `GHOSTLINE_L2_PATH`, `ghostline.ini`
/// (`[launcher] game_path=...`), устаревшего `game_path.txt` с путём в первой
/// строке, файла `l2.exe` рядом с лаунчером или пути по умолчанию.
fn resolve_game_exe(exe_dir: &Path, game_arg: Option<&str>) -> Option<PathBuf> {
    if let Some(arg) = game_arg
        && let Some(path) = normalize_game_path(Path::new(arg))
    {
        return Some(path);
    }
    if let Ok(value) = env::var("GHOSTLINE_L2_PATH")
        && let Some(path) = normalize_game_path(Path::new(value.trim()))
    {
        return Some(path);
    }
    // Основной конфиг: ghostline.ini, секция [launcher], ключ game_path.
    for dir in [exe_dir.to_path_buf(), exe_dir.join("logs")] {
        if let Ok(content) = fs::read_to_string(dir.join("ghostline.ini"))
            && let Some(value) = ini_value(&content, "launcher", "game_path")
            && let Some(path) = normalize_game_path(Path::new(value.trim()))
        {
            return Some(path);
        }
    }
    // Совместимость: простой файл, первая непустая строка — путь.
    for dir in [exe_dir.to_path_buf(), exe_dir.join("logs")] {
        if let Ok(content) = fs::read_to_string(dir.join("game_path.txt"))
            && let Some(line) = content
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty() && !line.starts_with(';') && !line.starts_with('#'))
            && let Some(path) = normalize_game_path(Path::new(line))
        {
            return Some(path);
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
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            current = name.trim().to_ascii_lowercase();
            continue;
        }
        if current == section.to_ascii_lowercase()
            && let Some((k, v)) = line.split_once('=')
        {
            pairs.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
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
                if let Ok(ms) = value.parse::<u64>()
                    && ms > 0
                {
                    opts.duration_ms = ms;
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
            // Кадр эхо-теста задаётся в ini, чтобы весь прогон шёл двойным
            // щелчком по лаунчеру. Формат проверяет probe: шестнадцатеричные
            // цифры с необязательными разделителями.
            "send_hex" => {
                if !value.is_empty() {
                    opts.send_hex = Some(value);
                }
            }
            // Соединение для эхо-кадра: `game` ждёт входа в мир, `login` —
            // экрана входа. Неверное значение игнорируется: probe всё равно
            // проверит аргумент, а опечатка не должна молча менять цель.
            "send_stream" => {
                let normalized = value.trim().to_ascii_lowercase();
                if normalized == "game" || normalized == "login" {
                    opts.send_stream = Some(normalized);
                }
            }
            "auto_login" => {
                if let Some(flag) = parse_bool(&value) {
                    opts.auto_login = flag;
                }
            }
            "auto_login_server" => {
                if let Ok(server_id) = value.trim().parse::<u8>()
                    && server_id > 0
                {
                    opts.auto_login_server = server_id;
                }
            }
            "auto_login_slot" => {
                if let Ok(slot) = value.trim().parse::<u32>() {
                    opts.auto_login_slot = slot;
                }
            }
            // Эксперимент: probe сам отправляет `RequestServerLogin`.
            "auto_login_synthetic_server_login" => {
                if let Some(flag) = parse_bool(&value) {
                    opts.auto_login_synthetic_server_login = flag;
                }
            }
            // Клиентский вызов `RequestServerLogin`: соединение открывает сам
            // клиент, поэтому этот режим предпочтительнее синтетического кадра.
            "auto_login_engine_server_login" => {
                if let Some(flag) = parse_bool(&value) {
                    opts.auto_login_engine_server_login = flag;
                }
            }
            // Эксперимент: probe сам запрашивает список серверов, не дожидаясь
            // клика соглашения. Ранний запрос клиент может не показать.
            "auto_login_synthetic_server_list" => {
                if let Some(flag) = parse_bool(&value) {
                    opts.auto_login_synthetic_server_list = flag;
                }
            }
            // Пауза перед первой попыткой шага автовхода. Повтор после отказа
            // удваивает её до `auto_login_packet_delay_ms`.
            "auto_login_initial_delay_ms" => {
                if let Ok(delay) = value.trim().parse::<u64>() {
                    opts.auto_login_initial_delay_ms = delay;
                }
            }
            // Предел паузы при повторах шагов автовхода: экран клиента должен
            // успеть отрисоваться, иначе сервер отвергает кадр (`0.1.208`).
            "auto_login_packet_delay_ms" => {
                if let Ok(delay) = value.trim().parse::<u64>() {
                    opts.auto_login_packet_delay_ms = delay;
                }
            }
            // Реквизиты автоматического входа. Пустой логин оставляет экран
            // входа человеку; значения передаются probe как есть.
            "auto_login_user" => {
                opts.auto_login_user = value.trim().to_owned();
            }
            "auto_login_password" => {
                opts.auto_login_password = value.trim().to_owned();
            }
            "auto_login_type" => {
                if let Ok(login_type) = value.trim().parse::<u32>() {
                    opts.auto_login_type = login_type;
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
            "scan_timeout_secs" => {
                if let Ok(secs) = value.parse::<u64>()
                    && secs > 0
                {
                    opts.scan_timeout_secs = secs;
                }
            }
            "menu_timeout_secs" => {
                if let Ok(secs) = value.parse::<u64>()
                    && secs > 0
                {
                    opts.menu_timeout_secs = secs;
                }
            }
            "log_dir" if !value.trim().is_empty() => {
                opts.log_dir = Some(value.trim().to_string());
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
        PROCESS_QUERY_INFORMATION, SecurityImpersonation, TOKEN_ADJUST_DEFAULT,
        TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY, TokenPrimary,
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
            return Err(format!(
                "CreateProcessWithTokenW failed err={}",
                GetLastError()
            ));
        }
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        logger.info("l2.exe запущен от имени пользователя (без прав администратора).");
        Ok(())
    }
}

#[cfg(not(windows))]
#[allow(dead_code)]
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
        return Err(format!("ShellExecuteEx failed err={}", unsafe {
            GetLastError()
        }));
    }
    if !sei.hProcess.is_null() {
        unsafe { CloseHandle(sei.hProcess) };
    }
    Ok(())
}

#[cfg(not(windows))]
#[allow(dead_code)]
fn start_game_shell(_exe: &Path, _logger: &mut Logger) -> Result<(), String> {
    Err("only windows".to_owned())
}

/// Если `l2.exe` не запущен — пытается запустить его из известного пути.
///
/// Возвращает `true`, если клиент запущен **этим** вызовом: тогда вызывающий
/// дожидается появления процесса и измеряет зазор «старт → attach`
/// (`S2-ER-03`). `false` — клиент уже работал или запустить не удалось.
fn ensure_client_started(
    tools_dir: &Path,
    exe_dir: &Path,
    game_arg: Option<&str>,
    elevate: bool,
    logger: &mut Logger,
) -> bool {
    if find_client_pid(tools_dir, "l2.exe", logger).is_ok() {
        logger.info("Клиент l2.exe уже запущен.");
        return false;
    }
    match resolve_game_exe(exe_dir, game_arg) {
        Some(exe) => {
            logger.info(&format!("l2.exe не запущен — запускаю: {}", exe.display()));
            match start_game(&exe, elevate, logger) {
                Ok(()) => true,
                Err(err) => {
                    logger.error(&format!("Не удалось запустить l2.exe: {err}"));
                    logger.info("Запустите игру вручную.");
                    false
                }
            }
        }
        None => {
            logger.info("l2.exe не запущен, и путь к нему неизвестен.");
            logger.info(
                "Укажите путь: ключ game_path в ghostline.ini (секция [launcher]) либо флаг --game <path>.",
            );
            false
        }
    }
}

/// Ожидает появления процесса клиента после запуска.
///
/// `ShellExecuteEx` возвращается раньше, чем `l2.exe` реально появится в
/// списке процессов (особенно если запуск идёт через заставку/лаунчер), поэтому
/// сразу после `start_game` поиск pid может не найти процесс. Ожидание конечно,
/// чтобы лаунчер не завис при неудачном старте.
fn wait_for_client_pid(
    tools_dir: &Path,
    process_name: &str,
    timeout: Duration,
    logger: &mut Logger,
) -> Result<u32, String> {
    let started = Instant::now();
    loop {
        match find_client_pid(tools_dir, process_name, logger) {
            Ok(pid) => {
                logger.info(&format!(
                    "Процесс {} появился через {} мс после запуска.",
                    process_name,
                    started.elapsed().as_millis()
                ));
                return Ok(pid);
            }
            Err(err) => {
                if started.elapsed() >= timeout {
                    return Err(format!(
                        "процесс {process_name} не появился за {:.1} с ({err})",
                        timeout.as_secs_f64()
                    ));
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

/// Декодирует hex без разделителей.
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
    if !digits.len().is_multiple_of(2) {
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

/// Флаги кадра из строки дампа (`flags=0x01`). `None`, если поля нет.
fn parse_pkt_flags(line: &str) -> Option<u8> {
    let pos = line.find("flags=0x")?;
    let rest = &line[pos + "flags=0x".len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    u8::from_str_radix(&digits, 16).ok()
}

/// Ключ потокового XOR: `GHOSTLINE_CRYPT_KEY` (32 hex) или `logs/crypt_key.bin`
/// (16 байт). `None` — ключ не задан.
fn load_crypt_key(logs_dir: &Path) -> Option<[u8; 16]> {
    if let Ok(value) = env::var("GHOSTLINE_CRYPT_KEY")
        && let Some(bytes) = decode_hex(value.trim())
        && bytes.len() == 16
    {
        let mut key = [0_u8; 16];
        key.copy_from_slice(&bytes);
        return Some(key);
    }
    let bytes = fs::read(logs_dir.join("crypt_key.bin")).ok()?;
    if bytes.len() == 16 {
        let mut key = [0_u8; 16];
        key.copy_from_slice(&bytes);
        Some(key)
    } else {
        None
    }
}

/// Разобранный дамп: тела шифртекста по направлениям и статистика по кадрам,
/// которые хук уже расшифровал.
#[derive(Debug, Default)]
pub struct DumpStreams {
    /// Тела `IN` с сокетного слоя (ещё зашифрованы), в порядке дампа.
    pub cipher_in: Vec<Vec<u8>>,
    /// То же для `OUT`.
    pub cipher_out: Vec<Vec<u8>>,
    pub total: u64,
    pub with_len: u64,
    /// Тела, которые уже похожи на plaintext (без учёта флагов).
    pub plain_like: u64,
    pub decrypted_in: u64,
    pub decrypted_out: u64,
    pub decrypted_plausible: u64,
}

/// Разбирает текст дампа в потоки тел.
///
/// Ключевое правило: кадры с флагом [`PKT_DECRYPTED`] (`flags=0x01`) — это
/// результат хука, тело в них уже открыто; в криптоанализ они не идут, а
/// проверяются отдельно. Иначе после включения хука шифртекст и plaintext
/// смешались бы в одном списке, и любая оценка доли читаемых тел или
/// восстановление ключа стали бы бессмысленными.
pub fn parse_dump_streams(content: &str) -> DumpStreams {
    let mut parsed = DumpStreams::default();
    for line in content.lines() {
        let Some(pos) = line.find("hex=") else {
            continue;
        };
        let Some(bytes) = decode_hex(line[pos + 4..].trim()) else {
            continue;
        };
        parsed.total += 1;
        if bytes.len() < 3 {
            continue;
        }
        let declared = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
        if declared == bytes.len() {
            parsed.with_len += 1;
        }
        let body = bytes[2..].to_vec();
        let is_out = line.contains(" OUT ");
        let is_decrypted = parse_pkt_flags(line).is_some_and(|flags| flags & PKT_DECRYPTED != 0);
        if is_decrypted {
            if ghostline_proto::l2crypt::looks_like_plaintext_body(&body) {
                parsed.decrypted_plausible += 1;
            }
            if is_out {
                parsed.decrypted_out += 1;
            } else if line.contains(" IN ") {
                parsed.decrypted_in += 1;
            }
            continue;
        }
        if ghostline_proto::l2crypt::looks_like_plaintext_body(&body) {
            parsed.plain_like += 1;
        }
        if is_out {
            parsed.cipher_out.push(body);
        } else if line.contains(" IN ") {
            parsed.cipher_in.push(body);
        }
    }
    parsed
}

/// Криптоанализ снятого дампа: сколько тел уже похожи на plaintext и можно ли
/// расшифровать поток моделью GameCrypt (см. `docs/ghostline/05-l2-codec.md`).
///
/// Порядок шагов повторяет то, как это делается вручную:
/// 1. если задан 16-байтный ключ — применить его к началу каждого направления
///    (годится, когда дамп начинается с первого пакета сессии);
/// 2. если задан известный текст — восстановить состояние потока по нему
///    ([`recover_stream_state`]); так ключ находится из `Say2`, отправленного в
///    чат, даже если до него ушли другие пакеты.
fn run_decrypt_report(dump_path: &Path, logs_dir: &Path, logger: &mut Logger) {
    logger.info("=== РАСШИФРОВКА ===");
    let content = match fs::read_to_string(dump_path) {
        Ok(content) => content,
        Err(err) => {
            logger.error(&format!("не прочитать дамп {}: {err}", dump_path.display()));
            return;
        }
    };

    // Разбор дампа: кадры хука (`flags=0x01`) отделяются от шифртекста
    // сокетного слоя (`flags=0x00`) — см. [`parse_dump_streams`].
    let parsed = parse_dump_streams(&content);
    let bodies_in = &parsed.cipher_in;
    let bodies_out = &parsed.cipher_out;
    let total = parsed.total;
    let with_len = parsed.with_len;
    let plain_like = parsed.plain_like;
    let decrypted_in = parsed.decrypted_in;
    let decrypted_out = parsed.decrypted_out;
    let decrypted_plausible = parsed.decrypted_plausible;

    logger.info(&format!(
        "Пакетов с hex: {total}; длина совпала: {with_len}; уже похожи на plaintext: {plain_like}; тел IN={}, OUT={}",
        bodies_in.len(),
        bodies_out.len()
    ));

    if decrypted_in + decrypted_out > 0 {
        logger.info(&format!(
            "Кадры хука GameCrypt (flags=0x01): IN={decrypted_in}, OUT={decrypted_out}, \
             правдоподобных опкодов {decrypted_plausible}"
        ));
        if decrypted_plausible * 2 >= decrypted_in + decrypted_out {
            logger.info(
                "Вывод: хук уже даёт читаемый plaintext — восстановление ключа не требуется.",
            );
            return;
        }
        logger.info("Хук дал кадры, но опкоды не подтвердились — проверьте лог адаптера.");
    }

    if total == 0 {
        logger.info("В дампе нет hex-байтов (запуск был с --no-raw).");
        return;
    }
    if plain_like * 2 >= total {
        logger.info("Вывод: поток уже читаем — шифрование, вероятно, выключено на сервере.");
        return;
    }

    // Шаг 1: готовый ключ (16 байт) от начала сессии.
    if let Some(key) = load_crypt_key(logs_dir) {
        logger.info(&format!(
            "Ключ из crypt_key.bin/GHOSTLINE_CRYPT_KEY: {}",
            hex_key(&key)
        ));
        report_fixed_key("IN", bodies_in, &key, logger);
        report_fixed_key("OUT", bodies_out, &key, logger);
    } else {
        logger.info("Готовый ключ не задан (logs/crypt_key.bin или GHOSTLINE_CRYPT_KEY).");
    }

    // Шаг 2: восстановление по известному тексту.
    match load_known_plaintext(logs_dir) {
        Some(known) => {
            logger.info(&format!(
                "Известный текст: {} байт — ищу его в потоке и восстанавливаю состояние",
                known.len()
            ));
            for (label, bodies) in [("IN", &bodies_in), ("OUT", &bodies_out)] {
                let started = Instant::now();
                let recovered = ghostline_proto::l2crypt::recover_stream_state(bodies, &known);
                let elapsed_ms = started.elapsed().as_millis();
                logger.info(&format!(
                    "  {label}: перебор завершён за {elapsed_ms} мс (тел {}, параллельных потоков {})",
                    bodies.len(),
                    std::thread::available_parallelism()
                        .map(|count| count.get())
                        .unwrap_or(1)
                ));
                match recovered {
                    Some(state) => {
                        logger.info(&format!(
                            "  {label}: состояние найдено; статический ключ={}, счётчик на начале потока={}",
                            hex_key(&state.static_key),
                            state.counter
                        ));
                        report_fixed_key_stream(label, bodies, state, logger);
                    }
                    None => logger.info(&format!(
                        "  {label}: известный текст не найден в потоке (или совпадение не подтвердилось)"
                    )),
                }
            }
        }
        None => logger.info(
            "Известный текст не задан: положите его в logs/known_plain.txt (или GHOSTLINE_KNOWN_PLAIN), \
             чтобы восстановить ключ по Say2.",
        ),
    }
}

/// Печатает шестнадцатеричное представление ключа через пробелы.
fn hex_key(key: &[u8]) -> String {
    key.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Применяет готовый 16-байтный ключ к началу потока и печатает, сколько тел
/// после этого начинаются с правдоподобного опкода.
fn report_fixed_key(direction: &str, bodies: &[Vec<u8>], key: &[u8; 16], logger: &mut Logger) {
    if bodies.is_empty() {
        return;
    }
    let state = ghostline_proto::l2crypt::GameCrypt::from_effective_key(key);
    report_fixed_key_stream(direction, bodies, state, logger);
}

/// Применяет состояние к потоку тел и печатает долю правдоподобных опкодов и
/// первые расшифрованные тела.
fn report_fixed_key_stream(
    direction: &str,
    bodies: &[Vec<u8>],
    mut state: ghostline_proto::l2crypt::GameCrypt,
    logger: &mut Logger,
) {
    let mut plausible = 0_usize;
    let mut shown = 0_usize;
    for body in bodies {
        let mut plain = body.clone();
        state.decrypt_in_place(&mut plain);
        if ghostline_proto::l2crypt::looks_like_plaintext_body(&plain) {
            plausible += 1;
        }
        if shown < 5 {
            shown += 1;
            let preview: Vec<String> = plain.iter().take(20).map(|b| format!("{b:02x}")).collect();
            logger.info(&format!(
                "  {direction} plain len={} body={}",
                body.len(),
                preview.join(" ")
            ));
        }
    }
    logger.info(&format!(
        "  {direction}: правдоподобных опкодов {plausible} из {} ({:.0}%)",
        bodies.len(),
        100.0 * plausible as f64 / bodies.len() as f64
    ));
}

/// Известный текст для восстановления ключа: `GHOSTLINE_KNOWN_PLAIN` (строка)
/// или `logs/known_plain.txt`. `None` — не задан.
fn load_known_plaintext(logs_dir: &Path) -> Option<Vec<u8>> {
    if let Ok(value) = env::var("GHOSTLINE_KNOWN_PLAIN") {
        let trimmed = value.trim_end_matches(['\r', '\n']).to_string();
        if trimmed.len() >= 16 {
            return Some(trimmed.into_bytes());
        }
    }
    let text = fs::read_to_string(logs_dir.join("known_plain.txt")).ok()?;
    let trimmed = text.trim_end_matches(['\r', '\n']).to_string();
    (trimmed.len() >= 16).then(|| trimmed.into_bytes())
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
    let (stop_code, stop_out, stop_err) =
        match run_hidden(tools_dir, "ghostline-ctl.exe", &stop_args, &[], logger) {
            Ok(r) => r,
            Err(e) => {
                logger.error(&format!("ERR-GL-024 — stop failed: {}", e));
                return false;
            }
        };
    for line in stop_out.lines() {
        logger.info(&format!("stop: {}", line));
    }
    for line in stop_err.lines() {
        logger.error(&format!("stop err: {}", line));
    }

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
    let exe_dir = current_exe_dir();
    let default_logs = exe_dir.join("logs");
    let mut logger = match Logger::new(&default_logs) {
        Ok(logger) => logger,
        Err(error) => {
            eprintln!("ERR-GL-025 — невозможно открыть журнал запуска: {error}");
            return ExitCode::from(1);
        }
    };
    let args: Vec<String> = env::args().skip(1).collect();

    // Проверка админа и самоподнятие через UAC (один раз при старте)
    #[cfg(windows)]
    {
        let elevated = args.iter().any(|a| a == "--elevated");
        if !elevated && !is_admin() {
            return relaunch_as_admin(&args);
        }
    }

    if let Err(error) = writeln!(logger.file, "event=settings_started") {
        eprintln!("ERR-GL-025 — {error}");
        return ExitCode::from(1);
    }
    // Порядок приоритетов: умолчания -> ghostline.ini -> аргументы командной строки.
    let mut opts = default_options();
    apply_ini(&mut opts, &exe_dir);
    if apply_args(&mut opts, &args).is_err() {
        logger.error("ERR-GL-005 — неверные параметры запуска event=arguments_invalid");
        return pause_and_exit(&mut logger, 2);
    }
    if validate_options(&opts).is_err() {
        logger.error("ERR-GL-005 — неверные настройки event=settings_invalid");
        return pause_and_exit(&mut logger, 2);
    }

    // Каталог логов: из конфига (по умолчанию `logs` рядом с лаунчером).
    let logs_dir = resolve_log_dir(&exe_dir, opts.log_dir.as_deref());
    logger.json = opts.json;
    if logs_dir != default_logs
        && let Err(error) = journal::relocate(&mut logger.file, &logs_dir, &logger.id)
    {
        logger.error(&format!("ERR-GL-025 — {error}"));
        return ExitCode::from(1);
    }
    logger.info(&format!(
        "ghostline-launcher version {} (протокол/ABI уточняются у ghostline-ctl)",
        env!("CARGO_PKG_VERSION")
    ));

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
            logger.error(&format!(
                "ERR-GL-024 — В каталоге релиза не хватает файлов: {}",
                missing.join(", ")
            ));
            return pause_and_exit(&mut logger, 6);
        }
    }

    // Ctrl+C обработка
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = shutdown.clone();
    ctrlc::set_handler(move || {
        shutdown_clone.store(true, Ordering::SeqCst);
    })
    .ok();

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
            return pause_and_exit(&mut logger, 0);
        } else {
            return pause_and_exit(&mut logger, 4);
        }
    }

    // Двойной щелчок (без аргументов): при необходимости запускаем l2.exe.
    // Ручной Enter больше не требуется: attach выполняется сразу, а наблюдение
    // начинается до ввода логина (`S2-ER-01`, `S2-ER-03`).
    // `--elevated` добавляется само-перезапуском и не считается выбором пользователя.
    let interactive = args.iter().all(|a| a == "--elevated");
    let mut launched = false;
    if interactive || opts.game.is_some() {
        launched = ensure_client_started(
            &tools_dir,
            &exe_dir,
            opts.game.as_deref(),
            !opts.no_elevate,
            &mut logger,
        );
    }
    let launch_marker = Instant::now();
    let action = if interactive {
        choose_action(Duration::from_secs(opts.menu_timeout_secs))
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
        Action::Calibrate => {
            logger.info("Режим: калибровка стадий входа.");
            apply_calibration(&mut opts);
            log_calibration_steps(&mut logger, opts.duration_ms);
        }
    }
    let decrypt_only = action == Action::Decrypt;
    let calibration = action == Action::Calibrate;

    // Шаг 1: Найти клиент l2.exe. После собственного запуска процесс может
    // появиться не сразу, поэтому ждём его появления ограниченное время.
    logger.info(&format!("Поиск клиента {}...", opts.process_name));
    let pid_result = if launched {
        wait_for_client_pid(
            &tools_dir,
            &opts.process_name,
            Duration::from_secs(opts.scan_timeout_secs),
            &mut logger,
        )
    } else {
        find_client_pid(&tools_dir, &opts.process_name, &mut logger)
    };
    let client_pid = match pid_result {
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
    if launched {
        logger.info(&format!(
            "Зазор «запуск клиента → процесс найден»: {} мс",
            launch_marker.elapsed().as_millis()
        ));
    }

    // Шаг 2: Attach адаптера (скрытый запуск)
    let backend_str = match opts.backend {
        Some(0) => "none",
        Some(1) => "engine_packet",
        _ => "engine_packet",
    };
    let pid_str = client_pid.to_string();
    logger.info(&format!("Инжект адаптера (backend={})....", backend_str));
    // Каталог логов (из конфига) ctl передаёт загрузчику/адаптеру, чтобы
    // адаптер-лог и scan_complete.flag попали туда же, где их ждёт лаунчер.
    let _ = std::fs::create_dir_all(&logs_dir);
    // Убираем возможный флаг прошлого прогона, чтобы не «пройти» ожидание преждевременно.
    let _ = std::fs::remove_file(logs_dir.join("scan_complete.flag"));
    let logs_str = logs_dir.to_string_lossy().to_string();
    let attach_args = vec![
        "attach",
        "--pid",
        &pid_str,
        "--backend",
        backend_str,
        "--log-dir",
        &logs_str,
        "--json",
    ];
    let (attach_code, attach_out, attach_err) = match run_hidden(
        &tools_dir,
        "ghostline-ctl.exe",
        &attach_args,
        &[],
        &mut logger,
    ) {
        Ok(r) => r,
        Err(e) => {
            logger.error(&format!("ERR-GL-024 — attach failed: {}", e));
            return pause_and_exit(&mut logger, 3);
        }
    };
    if attach_code != 0 {
        logger.error(&format!(
            "ERR-GL-024 — attach exited with code {}",
            attach_code
        ));
        for line in attach_out.lines() {
            logger.info(&format!("attach: {}", line));
        }
        for line in attach_err.lines() {
            logger.error(&format!("attach err: {}", line));
        }
        return pause_and_exit(&mut logger, 3);
    }
    for line in attach_out.lines() {
        logger.info(&format!("attach: {}", line));
    }
    logger.info("Инжект успешно");
    // `S2-ER-02`: в логе должны быть pid, hwnd и класс окна, выбранного
    // загрузчиком. Класс показывает, взято ли главное окно клиента или
    // заставка/служебное окно.
    let attach_hwnd =
        json_string_field(&attach_out, "hwnd").unwrap_or_else(|| "unknown".to_owned());
    let attach_class =
        json_string_field(&attach_out, "window_class").unwrap_or_else(|| "unknown".to_owned());
    logger.info(&format!(
        "Окно клиента: pid={client_pid} hwnd={attach_hwnd} class={attach_class}"
    ));
    if launched {
        logger.info(&format!(
            "Зазор «запуск клиента → attach»: {} мс",
            launch_marker.elapsed().as_millis()
        ));
    }

    // Шаг 3: Проверить готовность канала
    logger.info("Ожидание готовности канала...");
    let pipe = pipe_name_for_pid(client_pid);
    if !wait_pipe_ready(&pipe, Duration::from_secs(15)) {
        logger.error("Канал не готов после attach.");
        return pause_and_exit(&mut logger, 4);
    }
    logger.info("Канал готов");

    // Ждём завершения сканирования адаптером (создаёт scan_complete.flag в том же
    // каталоге логов, что передан ctl через --log-dir).
    let scan_complete_flag = logs_dir.join("scan_complete.flag");
    logger.info(&format!(
        "Ожидание завершения сканирования адаптером (флаг: {})...",
        scan_complete_flag.display()
    ));
    let scan_timeout = Duration::from_secs(opts.scan_timeout_secs);
    let scan_start = Instant::now();
    while !scan_complete_flag.exists() {
        if scan_start.elapsed() > scan_timeout {
            logger.error(&format!(
                "Таймаут ожидания сканирования: флаг {} не появился за {} с.",
                scan_complete_flag.display(),
                scan_timeout.as_secs()
            ));
            logger.error("Проверьте лог адаптера в том же каталоге logs.");
            return pause_and_exit(&mut logger, 7);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let scan_duration = scan_start.elapsed();
    logger.info(&format!(
        "Сканирование завершено за {:.1} сек",
        scan_duration.as_secs_f64()
    ));

    // Удаляем флаг
    let _ = std::fs::remove_file(&scan_complete_flag);

    // Шаг 4: Наблюдение (probe скрытый)
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let probe_dump = logs_dir.join(format!("watch-{}.log", stamp));

    // Исходящие (OUT) снимаются на сокетном слое через IAT send/sendto.
    // Inline-зонды тел Engine.dll по умолчанию выключены (нестабильны без
    // заморозки потоков); включаются вручную файлом body_probes_enable.flag.
    logger.info("Захват OUT: IAT send/sendto активен (inline body probes выключены по умолчанию)");

    logger.info(&format!("Начинаю наблюдение на {} мс.", opts.duration_ms));
    logger.info("Ручной Enter не требуется: хуки уже стоят, окно наблюдения открыто.");
    if calibration {
        logger.info(
            "Кадры перехода стадии будут записаны в журнал адаптера (строка session state:).",
        );
    } else if opts.auto_login {
        logger.info("Ручной вход не нужен: адаптер и probe проходят вход и входят в мир сами.");
        if !opts.auto_login_user.is_empty() && opts.auto_login_password.is_empty() {
            logger.error(
                "Пароль автовхода пуст: заполните auto_login_password в ghostline.ini, иначе сервер отклонит вход.",
            );
        } else if !opts.auto_login_user.is_empty() {
            logger.info(
                "Пароль передаётся probe переменной окружения GHOSTLINE_AUTO_LOGIN_PASSWORD, в командной строке его нет.",
            );
        }
    } else {
        logger.info("Введите логин и пароль СЕЙЧАС, если вы ещё не вошли.");
        logger.info("Затем выполняйте действия в игре: шаг, таргет NPC, скилл, чат...");
    }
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
        "--pid",
        &pid_str2,
        "--duration-ms",
        &dur_str,
        "--dump",
        &dump_str,
        "--run-id",
        &run_id_str,
    ];
    let mut probe_env: Vec<(&str, &str)> = Vec::new();
    if opts.no_raw {
        probe_args.push("--no-raw");
        logger.info("NO-RAW: в дамп пишутся только метаданные (без hex=)");
    } else {
        logger.info("RAW: сырые байты обоих потоков пишутся в дамп (дампа не пересылать)");
    }
    if let Some(hex) = opts.send_hex.as_deref() {
        probe_args.push("--send-hex");
        probe_args.push(hex);
        if let Some(stream) = opts.send_stream.as_deref() {
            probe_args.push("--send-stream");
            probe_args.push(stream);
        }
        logger.info(&format!(
            "SEND: однократная отправка SendPacket в поток {} (эхо-тест)",
            opts.send_stream.as_deref().unwrap_or("game")
        ));
    }
    let auto_login_server = opts.auto_login_server.to_string();
    let auto_login_slot = opts.auto_login_slot.to_string();
    let auto_login_initial_delay_ms = opts.auto_login_initial_delay_ms.to_string();
    let auto_login_packet_delay_ms = opts.auto_login_packet_delay_ms.to_string();
    let auto_login_type = opts.auto_login_type.to_string();
    if opts.auto_login {
        probe_args.push("--auto-login");
        probe_args.push("--auto-login-server");
        probe_args.push(&auto_login_server);
        probe_args.push("--auto-login-slot");
        probe_args.push(&auto_login_slot);
        probe_args.push("--auto-login-initial-delay-ms");
        probe_args.push(&auto_login_initial_delay_ms);
        probe_args.push("--auto-login-packet-delay-ms");
        probe_args.push(&auto_login_packet_delay_ms);
        if !opts.auto_login_user.is_empty() {
            probe_args.push("--auto-login-user");
            probe_args.push(&opts.auto_login_user);
            // Пароль идёт переменной окружения: так он не виден в списке
            // процессов и не попадает в журнал запуска.
            probe_args.push("--auto-login-password-env");
            probe_args.push(AUTO_LOGIN_PASSWORD_ENV);
            probe_args.push("--auto-login-type");
            probe_args.push(&auto_login_type);
            probe_env.push((AUTO_LOGIN_PASSWORD_ENV, opts.auto_login_password.as_str()));
        }
        if opts.auto_login_synthetic_server_login {
            probe_args.push("--auto-login-synthetic-server-login");
        }
        if opts.auto_login_engine_server_login {
            probe_args.push("--auto-login-engine-server-login");
        }
        if opts.auto_login_synthetic_server_list {
            probe_args.push("--auto-login-synthetic-server-list");
        }
        logger.info(&format!(
            "AUTO-LOGIN: probe проходит шаги входа пакетами, первая пауза {} мс, предел {} мс; слот={}, server id={}",
            opts.auto_login_initial_delay_ms,
            opts.auto_login_packet_delay_ms,
            opts.auto_login_slot,
            opts.auto_login_server
        ));
        let credentials_ready = !opts.auto_login_user.is_empty();
        if opts.auto_login_synthetic_server_list {
            if credentials_ready {
                logger.info(
                    "Ничего не нажимайте: адаптер сам вызовет RequestAuthLogin, затем probe запросит список серверов и выберет сервер клиентским RequestServerLogin.",
                );
            } else {
                logger.info("Выберите сохранённый аккаунт двойным щелчком.");
            }
            if opts.auto_login_engine_server_login {
                logger.info(
                    "Probe сам запросит список серверов и попросит клиент выбрать сервер; персонажа и вход в мир probe выполнит сам.",
                );
            } else {
                logger.info(
                    "Probe сам запросит список серверов; затем выберите сервер одним щелчком — персонажа и вход в мир probe выполнит сам.",
                );
            }
        } else if credentials_ready {
            logger.info(
                "Ничего не нажимайте: адаптер сам вызовет RequestAuthLogin, дальше probe входит сам.",
            );
        } else {
            logger.info("Выберите сохранённый аккаунт двойным щелчком; дальше probe входит сам.");
        }
        if opts.auto_login_synthetic_server_list {
            logger.info(
                "AUTO-LOGIN: probe сам отправит RequestServerList после LoginOk, не дожидаясь соглашения.",
            );
        }
        if opts.auto_login_engine_server_login {
            logger.info(
                "AUTO-LOGIN: выбор сервера выполнит сам клиент (RequestServerLogin в игровом потоке).",
            );
        }
        if opts.auto_login_synthetic_server_login {
            logger.info("AUTO-LOGIN (резервный путь): probe сам отправит RequestServerLogin.");
        }
        if opts.auto_login_user.is_empty() {
            logger.info(
                "AUTO-LOGIN: логин/пароль не заданы (auto_login_user) — вход выполняет человек.",
            );
        } else {
            logger.info(
                "AUTO-LOGIN: вход выполнит клиентский RequestAuthLogin; логин/пароль из ghostline.ini.",
            );
        }
    }
    let (probe_code, probe_out, probe_err) = match run_hidden(
        &tools_dir,
        "ghostline-probe.exe",
        &probe_args,
        &probe_env,
        &mut logger,
    ) {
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
        run_decrypt_report(&probe_dump, &logs_dir, &mut logger);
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
        if opts.auto_login {
            match parse_auto_login(&probe_out) {
                Some(summary) => {
                    logger.info(&format!("AUTO-LOGIN ИТОГ: {summary}"));
                    if !summary.contains("entered_world=true") {
                        logger.error(
                            "Автовход не завершён: персонаж не в мире. Остановка видна в списке событий auto_login выше.",
                        );
                    }
                }
                None => logger.error("Автовход: в выводе probe нет строки auto_login."),
            }
        }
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
                    logger
                        .error("Приёмка НЕ пройдена: исходящее направление пусто (packet_out=0).");
                }
                logger.error("Разбор: logs\\ghostline-adapter-<pid-l2>.log рядом с релизом.");
                pause_and_exit(&mut logger, 5)
            }
            None => {
                logger.error("Приёмка НЕ пройдена: в выводе probe нет строки traffic.");
                pause_and_exit(&mut logger, 5)
            }
        }
    } else {
        logger.error(&format!(
            "ERR-GL-024 — probe exited with code {}",
            probe_code
        ));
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
    Some((
        read_counter(line, "packet_in=")?,
        read_counter(line, "packet_out=")?,
    ))
}

/// Возвращает строку `auto_login: sent=… acks=… entered_world=…` из stdout
/// наблюдателя; `None`, если её нет.
fn parse_auto_login(probe_out: &str) -> Option<&str> {
    probe_out
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("auto_login:"))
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

/// Значение строкового поля из JSON-вывода `ghostline-ctl attach`.
///
/// Разбор намеренно минимальный: нужны только `hwnd` и `window_class`, а
/// значения этих полей не содержат кавычек и управляющих символов (их
/// экранирует `escape_json` в ctl).
fn json_string_field(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = text.find(&needle)? + needle.len();
    let rest = &text[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

/// Минимальное окно калибровки: вход, пауза на выборе персонажа, вход в мир.
const CALIBRATION_DURATION_MS: u64 = 90_000;

/// Переводит настройки в режим калибровки стадий.
///
/// Калибровке нужно окно, в которое помещаются три паузы; остальные значения
/// берутся из ini и аргументов. Явно заданное большее окно не уменьшается:
/// длительность наблюдения выбирает человек.
fn apply_calibration(opts: &mut Options) {
    if opts.duration_ms < CALIBRATION_DURATION_MS {
        opts.duration_ms = CALIBRATION_DURATION_MS;
    }
}

/// Печатает сценарий калибровки: паузы создают в дампе разрывы, по которым
/// видны границы стадий (логин → выбор персонажа → мир).
fn log_calibration_steps(logger: &mut Logger, duration_ms: u64) {
    logger.info("Сценарий калибровки (окно наблюдения уже идёт):");
    logger.info("  1. ~7 секунд ничего не вводите на экране логина.");
    logger.info("  2. Введите логин и пароль, войдите.");
    logger.info("  3. На экране выбора персонажа не делайте ничего ~10 секунд.");
    logger.info("  4. Выберите персонажа, войдите в мир и постойте на месте ~10 секунд.");
    logger.info("  5. Затем подвигайтесь и сделайте 2–3 действия (таргет, скилл, чат).");
    logger.info(&format!(
        "Наблюдение завершится само через {duration_ms} мс."
    ));
}

/// Значения по умолчанию — совпадают с обычным запуском.
fn default_options() -> Options {
    Options {
        duration_ms: 60_000,
        backend: None,
        process_name: "l2.exe".to_owned(),
        json: false,
        no_wait: true,
        stop: false,
        no_raw: false,
        game: None,
        no_elevate: false,
        scan_timeout_secs: 30,
        menu_timeout_secs: 3,
        log_dir: None,
        send_hex: None,
        send_stream: None,
        auto_login: false,
        auto_login_server: 1,
        auto_login_slot: 1,
        auto_login_synthetic_server_login: false,
        auto_login_engine_server_login: false,
        auto_login_synthetic_server_list: false,
        auto_login_initial_delay_ms: 500,
        auto_login_packet_delay_ms: 5000,
        auto_login_user: String::new(),
        auto_login_password: String::new(),
        auto_login_type: 0,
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
                opts.duration_ms = val
                    .parse()
                    .map_err(|_| format!("invalid --duration-ms: {val}"))?;
                if opts.duration_ms == 0 {
                    return Err("--duration-ms must be > 0".to_owned());
                }
            }
            "--backend" => {
                i += 1;
                let val = args.get(i).ok_or("--backend requires a value")?;
                let code =
                    backend_mode_code(val).ok_or_else(|| format!("unknown --backend: {val}"))?;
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
            "--raw" => {} // принято для совместимости: сырые байты теперь по умолчанию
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
            "--scan-timeout-secs" => {
                i += 1;
                let val = args.get(i).ok_or("--scan-timeout-secs requires a value")?;
                opts.scan_timeout_secs = val
                    .parse()
                    .map_err(|_| format!("invalid --scan-timeout-secs: {val}"))?;
                if opts.scan_timeout_secs == 0 {
                    return Err("--scan-timeout-secs must be > 0".to_owned());
                }
            }
            "--menu-timeout-secs" => {
                i += 1;
                let val = args.get(i).ok_or("--menu-timeout-secs requires a value")?;
                opts.menu_timeout_secs = val
                    .parse()
                    .map_err(|_| format!("invalid --menu-timeout-secs: {val}"))?;
                if opts.menu_timeout_secs == 0 {
                    return Err("--menu-timeout-secs must be > 0".to_owned());
                }
            }
            "--log-dir" => {
                i += 1;
                let val = args.get(i).ok_or("--log-dir requires a path")?;
                if val.is_empty() || val.starts_with("--") {
                    return Err("--log-dir requires a path".to_owned());
                }
                opts.log_dir = Some(val.clone());
            }
            "--no-wait" => opts.no_wait = true,
            "--wait" => opts.no_wait = false,
            "--stop" => opts.stop = true,
            "--send-hex" => {
                i += 1;
                let val = args.get(i).ok_or("--send-hex requires a value")?;
                if val.is_empty() || val.starts_with("--") {
                    return Err("--send-hex requires a value".to_owned());
                }
                opts.send_hex = Some(val.clone());
            }
            "--send-stream" => {
                i += 1;
                let val = args.get(i).ok_or("--send-stream requires a value")?;
                let normalized = val.trim().to_ascii_lowercase();
                if normalized != "game" && normalized != "login" {
                    return Err(format!("invalid --send-stream: {val}"));
                }
                opts.send_stream = Some(normalized);
            }
            "--auto-login" => opts.auto_login = true,
            "--auto-login-server" => {
                i += 1;
                let val = args.get(i).ok_or("--auto-login-server requires a value")?;
                let server_id: u8 = val
                    .parse()
                    .map_err(|_| format!("invalid --auto-login-server: {val}"))?;
                if server_id == 0 {
                    return Err("--auto-login-server must be > 0".to_owned());
                }
                opts.auto_login_server = server_id;
            }
            "--auto-login-slot" => {
                i += 1;
                let val = args.get(i).ok_or("--auto-login-slot requires a value")?;
                opts.auto_login_slot = val
                    .parse()
                    .map_err(|_| format!("invalid --auto-login-slot: {val}"))?;
            }
            "--auto-login-synthetic-server-login" => {
                opts.auto_login_synthetic_server_login = true;
            }
            "--auto-login-engine-server-login" => {
                opts.auto_login_engine_server_login = true;
            }
            "--auto-login-synthetic-server-list" => {
                opts.auto_login_synthetic_server_list = true;
            }
            "--auto-login-initial-delay-ms" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or("--auto-login-initial-delay-ms requires a value")?;
                opts.auto_login_initial_delay_ms = val
                    .parse()
                    .map_err(|_| format!("invalid --auto-login-initial-delay-ms: {val}"))?;
            }
            "--auto-login-packet-delay-ms" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or("--auto-login-packet-delay-ms requires a value")?;
                opts.auto_login_packet_delay_ms = val
                    .parse()
                    .map_err(|_| format!("invalid --auto-login-packet-delay-ms: {val}"))?;
            }
            "--auto-login-user" => {
                i += 1;
                let val = args.get(i).ok_or("--auto-login-user requires a value")?;
                opts.auto_login_user = val.clone();
            }
            "--auto-login-password" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or("--auto-login-password requires a value")?;
                opts.auto_login_password = val.clone();
            }
            "--auto-login-type" => {
                i += 1;
                let val = args.get(i).ok_or("--auto-login-type requires a value")?;
                opts.auto_login_type = val
                    .parse()
                    .map_err(|_| format!("invalid --auto-login-type: {val}"))?;
            }
            "--elevated" => {}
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

/// Проверяет несовместимые сочетания настроек перед запуском.
fn validate_options(opts: &Options) -> Result<(), String> {
    if opts.auto_login && opts.send_hex.is_some() {
        return Err("auto_login несовместим с send_hex: выберите автовход или эхо-тест".to_owned());
    }
    Ok(())
}

/// Умолчания + аргументы (без ini) — используется в тестах.
#[cfg(test)]
fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut opts = default_options();
    apply_args(&mut opts, args)?;
    validate_options(&opts)?;
    Ok(opts)
}

fn print_usage() {
    println!("ghostline-launcher — полностью автоматический прогон Stage 1 (дабл-клик)");
    println!();
    println!("Сам поднимает UAC (один раз), делает attach, запускает probe — в одном окне.");
    println!();
    println!("Опции:");
    println!("  --duration-ms <MS>   Длительность наблюдения (default: 60000)");
    println!("  --process <name>     Имя процесса (default: l2.exe)");
    println!("  --game <path>        Путь к l2.exe или его папке (для автозапуска игры)");
    println!(
        "  --no-elevate         Запустить игру без прав администратора (по умолчанию — с правами)"
    );
    println!("  --scan-timeout-secs <N>  Таймаут ожидания сканирования (default: 30)");
    println!("  --menu-timeout-secs <N>  Секунд до автовыбора стандартного запуска (default: 3)");
    println!("  --log-dir <path>     Каталог логов (default: logs рядом с лаунчером)");
    println!("  --wait               Ждать Enter перед наблюдением");
    println!("  --no-wait            Не ждать Enter (default)");
    println!("  --stop               Только снять хуки с Engine.dll и выйти (освободить клиент)");
    println!("  --send-hex <HEX>     Один раз отправить кадр SendPacket (эхо-тест)");
    println!("  --send-stream <s>    Соединение для send-hex: game (default) или login");
    println!(
        "  --auto-login         Самому пройти вход пакетами и войти в мир (логин/пароль из ini)"
    );
    println!(
        "  --auto-login-server <N>  serverId для синтетического RequestServerLogin (резервный путь)"
    );
    println!("  --auto-login-slot <N>    Слот персонажа для автовхода (default: 1)");
    println!(
        "  --auto-login-synthetic-server-login  Отправлять RequestServerLogin из probe (резервный путь)"
    );
    println!(
        "  --auto-login-engine-server-login     Выбор сервера клиентским RequestServerLogin (игровой поток)"
    );
    println!(
        "  --auto-login-synthetic-server-list   Отправлять RequestServerList из probe после LoginOk (основной путь)"
    );
    println!(
        "  --auto-login-packet-delay-ms <MS>    Предел паузы при повторах шагов входа (default: 5000)"
    );
    println!("  --auto-login-user <LOGIN>            Логин для клиентского RequestAuthLogin");
    println!(
        "  --auto-login-password <PASS>         Пароль для клиентского RequestAuthLogin (в журнал не пишется)"
    );
    println!(
        "  --auto-login-password-env <NAME>     Имя переменной окружения с паролем (использует лаунчер)"
    );
    println!(
        "  --auto-login-type <N>                Третий параметр RequestAuthLogin (default: 0)"
    );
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

fn find_client_pid(
    exe_dir: &Path,
    process_name: &str,
    _logger: &mut Logger,
) -> Result<u32, String> {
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
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&stdout)
        && let Some(pid) = val.get("pid").and_then(|v| v.as_u64())
    {
        return Ok(pid as u32);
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
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use winapi::um::namedpipeapi::WaitNamedPipeW;
    let wide: Vec<u16> = OsStr::new(name).encode_wide().chain(Some(0)).collect();
    unsafe { WaitNamedPipeW(wide.as_ptr(), 1) != 0 }
}

#[cfg(not(windows))]
fn pipe_ready(_: &str) -> bool {
    false
}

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
        assert_eq!(opts.duration_ms, 60_000);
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
                   no_elevate=1\njson=1\nscan_timeout_secs=45\n\
                   menu_timeout_secs=8\nlog_dir=C:\\Game\\logs\n";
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
        assert_eq!(opts.scan_timeout_secs, 45);
        assert_eq!(opts.menu_timeout_secs, 8);
        assert_eq!(opts.log_dir.as_deref(), Some(r"C:\Game\logs"));
    }

    #[test]
    fn test_resolve_log_dir() {
        let base = Path::new("kitdir");
        assert_eq!(resolve_log_dir(base, None), base.join("logs"));
        assert_eq!(resolve_log_dir(base, Some("")), base.join("logs"));
        assert_eq!(resolve_log_dir(base, Some("custom")), base.join("custom"));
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
    fn test_send_hex_flag_is_parsed() {
        let args: Vec<String> = ["--send-hex", "030038"].map(String::from).to_vec();
        let opts = parse_options(&args).unwrap();
        assert_eq!(opts.send_hex.as_deref(), Some("030038"));

        let bad: Vec<String> = ["--send-hex", "--stop"].map(String::from).to_vec();
        assert!(parse_options(&bad).is_err());
    }

    #[test]
    fn test_ini_sets_send_hex() {
        // Эхо-тест запускается двойным щелчком: кадр задаётся в ini, а не в
        // командной строке. Пустое значение оставляет режим наблюдения.
        let ini = "[launcher]\nsend_hex=0D 00 38\n";
        let mut opts = default_options();
        apply_ini_content(&mut opts, ini);
        assert_eq!(opts.send_hex.as_deref(), Some("0D 00 38"));

        let mut opts = default_options();
        apply_ini_content(&mut opts, "[launcher]\nsend_hex=\n");
        assert_eq!(opts.send_hex, None);
    }

    #[test]
    fn test_send_stream_from_ini_and_args() {
        // Цель эхо-кадра выбирается в ini; аргумент переопределяет её.
        let mut opts = default_options();
        assert_eq!(opts.send_stream, None);
        apply_ini_content(&mut opts, "[launcher]\nsend_stream=Login\n");
        assert_eq!(opts.send_stream.as_deref(), Some("login"));

        // Опечатка не должна молча отправить кадр не в то соединение.
        let mut opts = default_options();
        apply_ini_content(&mut opts, "[launcher]\nsend_stream=chat\n");
        assert_eq!(opts.send_stream, None);

        let args: Vec<String> = ["--send-stream", "login"].map(String::from).to_vec();
        let opts = parse_options(&args).unwrap();
        assert_eq!(opts.send_stream.as_deref(), Some("login"));
        let bad: Vec<String> = ["--send-stream", "chat"].map(String::from).to_vec();
        assert!(parse_options(&bad).is_err());
    }

    #[test]
    fn test_auto_login_from_ini_and_args() {
        // Автовход включается в ini и настраивается сервером и слотом.
        let mut opts = default_options();
        assert!(!opts.auto_login);
        assert_eq!(opts.auto_login_server, 1);
        assert_eq!(opts.auto_login_slot, 1);
        assert_eq!(opts.auto_login_initial_delay_ms, 500);
        assert_eq!(opts.auto_login_packet_delay_ms, 5000);
        assert!(!opts.auto_login_synthetic_server_list);
        apply_ini_content(
            &mut opts,
            "[launcher]\nauto_login=1\nauto_login_server=4\nauto_login_slot=2\nauto_login_initial_delay_ms=300\nauto_login_packet_delay_ms=2000\nauto_login_synthetic_server_list=1\n",
        );
        assert!(opts.auto_login);
        assert_eq!(opts.auto_login_server, 4);
        assert_eq!(opts.auto_login_slot, 2);
        assert_eq!(opts.auto_login_initial_delay_ms, 300);
        assert_eq!(opts.auto_login_packet_delay_ms, 2000);
        assert!(opts.auto_login_synthetic_server_list);

        // Аргументы переопределяют ini.
        let args: Vec<String> = [
            "--auto-login",
            "--auto-login-server",
            "7",
            "--auto-login-slot",
            "3",
            "--auto-login-initial-delay-ms",
            "250",
            "--auto-login-packet-delay-ms",
            "1200",
            "--auto-login-synthetic-server-list",
        ]
        .map(String::from)
        .to_vec();
        let opts = parse_options(&args).unwrap();
        assert!(opts.auto_login);
        assert_eq!(opts.auto_login_server, 7);
        assert_eq!(opts.auto_login_slot, 3);
        assert_eq!(opts.auto_login_initial_delay_ms, 250);
        assert_eq!(opts.auto_login_packet_delay_ms, 1200);
        assert!(opts.auto_login_synthetic_server_list);

        // Нулевой serverId отвергается: probe отправил бы неверный запрос.
        let bad: Vec<String> = ["--auto-login-server", "0"].map(String::from).to_vec();
        assert!(parse_options(&bad).is_err());
    }

    #[test]
    fn test_auto_login_rejects_send_hex() {
        // Два режима несовместимы: автовход сам управляет кадрами, эхо-тест
        // отправляет один заданный кадр. Смешение дало бы непредсказуемый вход.
        let mixed: Vec<String> = ["--auto-login", "--send-hex", "030038"]
            .map(String::from)
            .to_vec();
        assert!(parse_options(&mixed).is_err());

        let mut opts = default_options();
        opts.auto_login = true;
        opts.send_hex = Some("030038".to_owned());
        assert!(validate_options(&opts).is_err());
    }

    #[test]
    fn test_default_capture_window_is_sixty_seconds() {
        // Окно по умолчанию — 60 с: вход и первые действия в мире успевают
        // без увеличения `duration_ms`.
        assert_eq!(default_options().duration_ms, 60_000);
    }

    #[test]
    fn test_calibration_keeps_longer_window() {
        // Калибровка поднимает окно до минимума, но не уменьшает заданное.
        let mut opts = default_options();
        apply_calibration(&mut opts);
        assert_eq!(opts.duration_ms, CALIBRATION_DURATION_MS);

        let mut opts = default_options();
        opts.duration_ms = 120_000;
        apply_calibration(&mut opts);
        assert_eq!(opts.duration_ms, 120_000);
    }

    #[test]
    fn test_parse_dump_streams_separates_hook_frames_from_ciphertext() {
        // Две строки шифртекста сокета и одна уже открытая хуком (`flags=0x01`).
        // Опкод `0x1f` (body начинается с 1f) есть в списке известных.
        let dump = concat!(
            "t=1 IN stream=game flags=0x00 len=6 hex=0600aabbccdd\n",
            "t=2 OUT stream=game flags=0x00 len=5 hex=0500112233\n",
            "t=3 IN stream=game flags=0x01 len=5 hex=0500030012\n",
        );
        let parsed = parse_dump_streams(dump);
        assert_eq!(parsed.total, 3);
        assert_eq!(parsed.with_len, 3);
        assert_eq!(parsed.cipher_in.len(), 1);
        assert_eq!(parsed.cipher_in[0], vec![0xaa, 0xbb, 0xcc, 0xdd]);
        assert_eq!(parsed.cipher_out.len(), 1);
        assert_eq!(parsed.cipher_out[0], vec![0x11, 0x22, 0x33]);
        // Открытый кадр не попал в криптоанализ, но учтён отдельно.
        assert_eq!(parsed.decrypted_in, 1);
        assert_eq!(parsed.decrypted_out, 0);
        assert_eq!(parsed.decrypted_plausible, 1);
    }

    #[test]
    fn test_parse_pkt_flags() {
        assert_eq!(
            parse_pkt_flags("a IN stream=game flags=0x00 len=3"),
            Some(0)
        );
        assert_eq!(
            parse_pkt_flags("a IN stream=game flags=0x01 len=3"),
            Some(1)
        );
        assert_eq!(parse_pkt_flags("a IN stream=game len=3"), None);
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

    #[test]
    fn test_parse_auto_login_finds_summary_line() {
        let out = "traffic: packet_in=6 (780 байт) packet_out=6 (471 байт)\nauto_login: sent=1 acks=1 ack_errors=0 entered_world=true\n";
        assert_eq!(
            parse_auto_login(out),
            Some("auto_login: sent=1 acks=1 ack_errors=0 entered_world=true")
        );
        assert_eq!(parse_auto_login("run: stop_reason=duration_elapsed"), None);
    }

    #[test]
    fn test_json_string_field_reads_attach_window_info() {
        let line = "{\"status\":\"ok\",\"pid\":42,\"arch\":\"x86\",\"hwnd\":\"0x00120ab4\",\
                    \"window_class\":\"LaunchUnrealUWindowsClient\",\"pipe\":\"\\\\.\\pipe\\x\"}";
        assert_eq!(
            json_string_field(line, "hwnd").as_deref(),
            Some("0x00120ab4")
        );
        assert_eq!(
            json_string_field(line, "window_class").as_deref(),
            Some("LaunchUnrealUWindowsClient")
        );
        assert_eq!(json_string_field(line, "missing"), None);
        assert_eq!(json_string_field("not json", "hwnd"), None);
    }

    #[test]
    fn test_redacted_command_line_hides_credentials() {
        // Журнал запуска не должен содержать логин и пароль автовхода.
        let args = [
            "watch",
            "--auto-login-user",
            "account",
            "--auto-login-password",
            "secret",
            "--json",
        ];
        let line = redacted_command_line(&args);
        assert!(!line.contains("account"));
        assert!(!line.contains("secret"));
        assert_eq!(
            line,
            "watch --auto-login-user *** --auto-login-password *** --json"
        );
    }
}
