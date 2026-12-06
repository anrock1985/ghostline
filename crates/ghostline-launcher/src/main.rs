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

#[derive(Debug, Default)]
struct Options {
    duration_ms: u64,
    backend: Option<u32>,
    process_name: String,
    json: bool,
    no_wait: bool,
    stop: bool,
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

/// Интерактивный вопрос при запуске без аргументов командной строки.
/// Возвращает true, если пользователь выбрал очистку клиента (y), false — нет (n, по умолчанию).
fn ask_cleanup() -> bool {
    println!("");
    println!("==============================================");
    println!("  ghostline-launcher");
    println!("==============================================");
    print!("Очистить игровой клиент (снять хуки)? [y/N]: ");
    let _ = io::stdout().flush();
    let mut input = String::new();
    match io::stdin().read_line(&mut input) {
        Ok(_) => {}
        Err(_) => return false,
    }
    let ans = input.trim().to_lowercase();
    ans == "y" || ans == "yes"
}

/// Режим только очистки клиента: находит l2.exe, вызывает ghostline-ctl stop,
/// снимает хуки с Engine.dll. Клиент остаётся работать. Возвращает true при успехе.
fn run_cleanup(logger: &mut Logger, exe_dir: &Path) -> bool {
    logger.info("Поиск клиента l2.exe...");
    let client_pid = match find_client_pid(exe_dir, "l2.exe", logger) {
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
    let (stop_code, stop_out, stop_err) = match run_hidden(exe_dir, "ghostline-ctl.exe", &stop_args, logger) {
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

    let opts = match parse_options(&args) {
        Ok(o) => o,
        Err(msg) => {
            let mut logger = Logger::new(&current_exe_dir(), false);
            logger.error(&format!("ERR-GL-005 — {}", msg));
            return pause_and_exit(&mut logger, 2);
        }
    };

    let exe_dir = current_exe_dir();
    let mut logger = Logger::new(&exe_dir, opts.json);

    // Проверить наличие всех бинарников комплекта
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

    // Ctrl+C обработка
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = shutdown.clone();
    ctrlc::set_handler(move || {
        shutdown_clone.store(true, Ordering::SeqCst);
    }).ok();

    // Версии протокола/ABI
    let (_expected_protocol, _expected_abi) = match get_protocol_abi(&exe_dir, &mut logger) {
        Ok(v) => v,
        Err(e) => {
            logger.error(&format!("ERR-GL-024 — {}", e));
            return pause_and_exit(&mut logger, 1);
        }
    };

    // Режим только очистки клиента (из аргументов командной строки --stop)
    if opts.stop {
        let ok = run_cleanup(&mut logger, &exe_dir);
        if ok {
            return pause_and_exit(&mut logger, 0)
        } else {
            return pause_and_exit(&mut logger, 4)
        }
    }

    // Интерактивный вопрос при запуске без аргументов командной строки.
    // Показывается ПОСЛЕ проверки UAC и определения PID клиента.
    if args.is_empty() {
        // Сначала находим клиента, чтобы знать его PID для отображения в меню
        let client_pid = match find_client_pid(&exe_dir, "l2.exe", &mut logger) {
            Ok(pid) => pid,
            Err(e) => {
                logger.error(&format!("ERR-GL-005 — {}", e));
                logger.info("Убедитесь, что игра запущена и вы вошли в мир.");
                return pause_and_exit(&mut logger, 2);
            }
        };
        logger.info(&format!("Клиент найден: pid={}", client_pid));

        // Спрашиваем, нужно ли очистить клиента перед обычным запуском
        if ask_cleanup() {
            logger.info("Пользователь выбрал очистку клиента...");
            let pid_str = client_pid.to_string();
            let stop_args = vec!["stop", "--pid", &pid_str, "--json"];
            let (stop_code, stop_out, stop_err) = match run_hidden(&exe_dir, "ghostline-ctl.exe", &stop_args, &mut logger) {
                Ok(r) => r,
                Err(e) => {
                    logger.error(&format!("ERR-GL-024 — stop failed: {}", e));
                    return pause_and_exit(&mut logger, 3);
                }
            };
            for line in stop_out.lines() { logger.info(&format!("stop: {}", line)); }
            for line in stop_err.lines() { logger.error(&format!("stop err: {}", line)); }

            if stop_code == 0 {
                logger.info("");
                logger.info("=== ИТОГ ОЧИСТКИ ===");
                logger.info("Хуки сняты с Engine.dll. Продолжаем обычный запуск...");
            } else {
                logger.error(&format!("ERR-GL-024 — stop exited with code {}", stop_code));
                logger.info("Продолжаем обычный запуск despite ошибки очистки...");
            }
        } else {
            logger.info("Очистка пропущена, начинаем обычный запуск...");
        }
    }

    // Шаг 1: Найти клиент l2.exe (для не-интерактивного запуска)
    logger.info(&format!("Поиск клиента {}...", opts.process_name));
    let client_pid = match find_client_pid(&exe_dir, &opts.process_name, &mut logger) {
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
    let (attach_code, attach_out, attach_err) = match run_hidden(&exe_dir, "ghostline-ctl.exe", &attach_args, &mut logger) {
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
    let probe_args = vec![
        "watch",
        "--pid", &pid_str2,
        "--duration-ms", &dur_str,
        "--dump", &dump_str,
        "--run-id", &run_id_str,
    ];
    let (probe_code, probe_out, probe_err) = match run_hidden(&exe_dir, "ghostline-probe.exe", &probe_args, &mut logger) {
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

fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut opts = Options {
        duration_ms: 30_000,
        backend: None,
        process_name: "l2.exe".to_owned(),
        json: false,
        no_wait: true,
        stop: false,
    };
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
    println!("  --wait               Ждать Enter перед наблюдением");
    println!("  --no-wait            Не ждать Enter (default)");
    println!("  --stop               Только снять хуки с Engine.dll и выйти (освободить клиент)");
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