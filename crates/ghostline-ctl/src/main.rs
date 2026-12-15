//! CLI controller (`ghostline-ctl`) implementing the `ghostline` v1 command contract.

#[cfg(windows)]
use ghostline_proto::Message;
use ghostline_proto::{ABI_VERSION, MAGIC, PROTOCOL_VERSION, backend_mode_code, pipe_name_for_pid};
use std::env;
#[cfg(windows)]
use std::ffi::c_void;
use std::path::PathBuf;
use std::process::{Child, Command, ExitCode, Stdio};
#[cfg(windows)]
use std::ptr::null_mut;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
struct Options {
    pid: Option<u32>,
    process: Option<String>,
    timeout_ms: u64,
    backend: Option<u32>,
    json: bool,
    /// Каталог логов адаптера (иначе `logs` рядом с ghostline-ctl).
    log_dir: Option<String>,
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }

    let cmd = args[0].as_str();
    let opts = match parse_options(&args[1..]) {
        Ok(o) => o,
        Err(msg) => {
            emit_error(args.iter().any(|a| a == "--json"), "ERR-GL-005", &msg);
            return ExitCode::from(2);
        }
    };

    match cmd {
        "version" => {
            if opts.json {
                println!(
                    "{{\"status\":\"ok\",\"name\":\"ghostline-ctl\",\"version\":\"{}\",\"magic\":\"0x{:04x}\",\"protocol\":{},\"abi\":{}}}",
                    env!("CARGO_PKG_VERSION"),
                    MAGIC,
                    PROTOCOL_VERSION,
                    ABI_VERSION
                );
            } else {
                println!("status=ok");
                println!("name=ghostline-ctl");
                println!("version={}", env!("CARGO_PKG_VERSION"));
                println!("magic=0x{MAGIC:04x}");
                println!("protocol={PROTOCOL_VERSION}");
                println!("abi={ABI_VERSION}");
            }
            ExitCode::SUCCESS
        }
        "status" => handle_status(&opts),
        "attach" => handle_attach(&opts),
        "stop" => handle_stop(&opts),
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        other => {
            emit_error(
                opts.json,
                "ERR-GL-004",
                &format!("unknown command: {other}"),
            );
            ExitCode::from(2)
        }
    }
}

fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut opts = Options {
        pid: None,
        process: None,
        timeout_ms: 15_000,
        backend: None,
        json: false,
        log_dir: None,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => opts.json = true,
            "--pid" => {
                i += 1;
                let val = args.get(i).ok_or("--pid requires a value")?;
                let pid: u32 = val.parse().map_err(|_| format!("invalid --pid: {val}"))?;
                if pid == 0 {
                    return Err("--pid must be > 0".to_owned());
                }
                opts.pid = Some(pid);
            }
            "--process" => {
                i += 1;
                let val = args.get(i).ok_or("--process requires a value")?;
                if val.is_empty() || val.starts_with("--") {
                    return Err("--process requires a name".to_owned());
                }
                opts.process = Some(val.clone());
            }
            "--timeout-ms" => {
                i += 1;
                let val = args.get(i).ok_or("--timeout-ms requires a value")?;
                opts.timeout_ms = val
                    .parse()
                    .map_err(|_| format!("invalid --timeout-ms: {val}"))?;
            }
            "--backend" => {
                i += 1;
                let val = args.get(i).ok_or("--backend requires a value")?;
                let code =
                    backend_mode_code(val).ok_or_else(|| format!("unknown --backend: {val}"))?;
                opts.backend = Some(code);
            }
            "--log-dir" => {
                i += 1;
                let val = args.get(i).ok_or("--log-dir requires a path")?;
                if val.is_empty() || val.starts_with("--") {
                    return Err("--log-dir requires a path".to_owned());
                }
                opts.log_dir = Some(val.clone());
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    if opts.pid.is_some() && opts.process.is_some() {
        return Err("--pid and --process are mutually exclusive".to_owned());
    }
    Ok(opts)
}

#[cfg(windows)]
fn status_pid_by_name(name: &str) -> Result<u32, (&'static str, &'static str)> {
    let lookup_error = ("ERR-GL-005", "cannot enumerate Windows processes");
    let windows_dir = env::var_os("SystemRoot").ok_or(lookup_error)?;
    let powershell =
        PathBuf::from(windows_dir).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let script = concat!(
        "$ErrorActionPreference = 'Stop'; ",
        "Get-Process | Where-Object { $_.ProcessName -eq $env:GHOSTLINE_STATUS_NAME ",
        "-or ($_.ProcessName + '.exe') -eq $env:GHOSTLINE_STATUS_NAME } ",
        "| ForEach-Object { $_.Id }"
    );
    let output = Command::new(powershell)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("GHOSTLINE_STATUS_NAME", name)
        .output()
        .map_err(|_| lookup_error)?;
    if !output.status.success() {
        return Err(lookup_error);
    }
    unique_status_pid(std::str::from_utf8(&output.stdout).map_err(|_| lookup_error)?)
}

#[cfg(any(windows, test))]
fn unique_status_pid(output: &str) -> Result<u32, (&'static str, &'static str)> {
    let mut lines = output.split_whitespace();
    let first = lines.next().ok_or(("ERR-GL-006", "process not found"))?;
    if lines.next().is_some() {
        return Err(("ERR-GL-007", "multiple matching processes; specify --pid"));
    }
    first
        .parse()
        .map_err(|_| ("ERR-GL-005", "invalid process ID"))
}

#[cfg(not(windows))]
fn status_pid_by_name(_: &str) -> Result<u32, (&'static str, &'static str)> {
    Err(("ERR-GL-005", "process lookup requires Windows"))
}

/// Имя процесса для `attach` без `--pid`: явный `--process` или `l2.exe`.
fn attach_process_name(opts: &Options) -> &str {
    opts.process.as_deref().unwrap_or("l2.exe")
}

/// PID для инъекции без `--pid`: ждёт появления единственного процесса.
///
/// `ERR-GL-007` (несколько совпадений) и ошибки перечисления возвращаются
/// сразу. Отсутствие процесса опрашивается до дедлайна и даёт `ERR-GL-006`.
#[cfg(windows)]
fn find_attach_pid(name: &str, deadline: Instant) -> Result<u32, (&'static str, &'static str)> {
    loop {
        match status_pid_by_name(name) {
            Ok(pid) => return Ok(pid),
            Err(("ERR-GL-006", _)) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(200));
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(not(windows))]
fn find_attach_pid(_: &str, _: Instant) -> Result<u32, (&'static str, &'static str)> {
    Err(("ERR-GL-005", "process lookup requires Windows"))
}

#[cfg(windows)]
fn pipe_ready(name: &str) -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn WaitNamedPipeW(name: *const u16, timeout_ms: u32) -> i32;
    }
    let name: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
    unsafe { WaitNamedPipeW(name.as_ptr(), 1) != 0 }
}

#[cfg(not(windows))]
fn pipe_ready(_: &str) -> bool {
    false
}

/// Открывает именованный канал клиента на чтение/запись (для команды `stop`).
#[cfg(windows)]
fn open_pipe(name: &str) -> Result<isize, u32> {
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const INVALID_HANDLE_VALUE: isize = -1;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: isize,
        ) -> isize;
    }
    let name: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
    let h = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            0,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        Err(get_last_error())
    } else {
        Ok(h)
    }
}

#[cfg(windows)]
fn get_last_error() -> u32 {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLastError() -> u32;
    }
    unsafe { GetLastError() }
}

#[cfg(not(windows))]
fn open_pipe(_: &str) -> Result<isize, u32> {
    Err(0)
}

/// Отправляет команду `Stop` в канал адаптера и ждёт `StopAck`.
#[cfg(windows)]
fn send_stop(pipe: isize, reason: &str, _timeout_ms: u64) -> Result<bool, String> {
    use ghostline_proto::{FrameKind, MAX_FRAME_LEN};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn WriteFile(
            file: isize,
            buffer: *const u8,
            bytes_to_write: u32,
            bytes_written: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn ReadFile(
            file: isize,
            buffer: *mut u8,
            bytes_to_read: u32,
            bytes_read: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
    }

    let msg = Message::Stop {
        reason: reason.to_owned(),
    };
    let frame = msg.encode_frame(0, 1).map_err(|e| e.to_string())?;
    if frame.len() > MAX_FRAME_LEN {
        return Err("stop frame too large".to_owned());
    }

    let mut written = 0_u32;
    let ok = unsafe {
        WriteFile(
            pipe,
            frame.as_ptr(),
            frame.len() as u32,
            &mut written,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!("WriteFile failed err={}", get_last_error()));
    }

    let mut buf = [0_u8; MAX_FRAME_LEN];
    let mut read = 0_u32;
    let ok = unsafe {
        ReadFile(
            pipe,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut read,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!("ReadFile failed err={}", get_last_error()));
    }

    let (header, reply) =
        Message::decode_frame(&buf[..read as usize]).map_err(|e| e.to_string())?;
    if header.kind != FrameKind::StopAck {
        return Err(format!("unexpected reply kind: {:?}", header.kind));
    }
    match reply {
        Message::StopAck { ok } => Ok(ok),
        other => Err(format!("unexpected reply message: {other:?}")),
    }
}

#[cfg(not(windows))]
fn send_stop(_: isize, _: &str, _: u64) -> Result<bool, String> {
    Err("stop requires Windows".to_owned())
}

/// Команда `stop`: подключается к каналу адаптера, отправляет `Stop` и ждёт `StopAck`.
/// После успешной остановки адаптер снимает хуки с Engine.dll, и игровой клиент
/// можно освободить без перезапуска.
fn handle_stop(opts: &Options) -> ExitCode {
    let pid = match opts.pid {
        Some(pid) => pid,
        None => {
            emit_error(opts.json, "ERR-GL-005", "stop requires --pid <PID>");
            return ExitCode::from(2);
        }
    };
    let pipe_name = pipe_name_for_pid(pid);

    // Ждём готовности канала (не дольше timeout_ms).
    let deadline = Instant::now() + Duration::from_millis(opts.timeout_ms);
    while !pipe_ready(&pipe_name) {
        if Instant::now() >= deadline {
            emit_error(opts.json, "ERR-GL-024", "pipe did not become ready in time");
            return ExitCode::from(1);
        }
        thread::sleep(Duration::from_millis(50));
    }

    let pipe = match open_pipe(&pipe_name) {
        Ok(h) => h,
        Err(err) => {
            emit_error(
                opts.json,
                "ERR-GL-024",
                &format!("failed to open pipe: err={err}"),
            );
            return ExitCode::from(1);
        }
    };

    let reason = format!("stop requested by ghostline-ctl pid={pid}");
    let result = send_stop(pipe, &reason, opts.timeout_ms);

    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CloseHandle(handle: isize) -> i32;
        }
        let _ = unsafe { CloseHandle(pipe) };
    }

    match result {
        Ok(true) => {
            if opts.json {
                println!("{{\"status\":\"ok\",\"pid\":{pid},\"stopped\":true}}");
            } else {
                println!("status=ok");
                println!("pid={pid}");
                println!("stopped=true");
            }
            ExitCode::SUCCESS
        }
        Ok(false) => {
            emit_error(opts.json, "ERR-GL-024", "adapter rejected stop");
            ExitCode::from(1)
        }
        Err(msg) => {
            emit_error(opts.json, "ERR-GL-024", &msg);
            ExitCode::from(1)
        }
    }
}

fn handle_status(opts: &Options) -> ExitCode {
    let pid = match opts.pid {
        Some(pid) => pid,
        None => match status_pid_by_name(opts.process.as_deref().unwrap_or("l2.exe")) {
            Ok(pid) => pid,
            Err((code, message)) => {
                emit_error(opts.json, code, message);
                return ExitCode::from(2);
            }
        },
    };
    let pipe = pipe_name_for_pid(pid);
    let ready = pipe_ready(&pipe);
    if opts.json {
        println!(
            "{{\"status\":\"ok\",\"pid\":{},\"pipe\":\"{}\",\"pipe_ready\":{},\"protocol\":{},\"abi\":{}}}",
            pid,
            escape_json(&pipe),
            ready,
            PROTOCOL_VERSION,
            ABI_VERSION
        );
    } else {
        println!("status=ok");
        println!("pid={pid}");
        println!("pipe={pipe}");
        println!("pipe_ready={}", u8::from(ready));
        println!("protocol={PROTOCOL_VERSION}");
        println!("abi={ABI_VERSION}");
    }
    ExitCode::SUCCESS
}

/// Ожидает завершения локального помощника не дольше `budget`.
///
/// Возвращает `true`, если процесс завершился в срок, `false` — если бюджет
/// исчерпан. Владение дочерним процессом остаётся у вызывающего в обоих
/// случаях (шаг 8.1 плана 12): он обязан либо дождаться, либо остановить и
/// дождаться, а не бросать работающий процесс.
fn wait_child_until(child: &mut Child, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return false;
                }
                thread::sleep(Duration::from_millis(10));
            }
            // Ошибка опроса трактуется как «не дождались»: вызывающий корректно
            // остановит и дождётся процесса.
            Err(_) => return false,
        }
    }
}

fn handle_attach(opts: &Options) -> ExitCode {
    let started = Instant::now();
    let timeout = Duration::from_millis(opts.timeout_ms);
    if timeout.is_zero() {
        emit_error(opts.json, "ERR-GL-024", "attach timed out before launch");
        return ExitCode::from(1);
    }

    let exe_dir = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    let loader = exe_dir.join("ghostline-loader-x86.exe");
    let dll = exe_dir.join("ghostline_adapter_x86.dll");

    if !loader.exists() || !dll.exists() {
        emit_error(
            opts.json,
            "ERR-GL-024",
            &format!(
                "bridge binaries not found next to ghostline-ctl (expected {} and {})",
                loader.display(),
                dll.display()
            ),
        );
        return ExitCode::from(1);
    }

    // Без `--pid` ищем единственный процесс сами: потребителю не нужно
    // самостоятельно разбирать список процессов и подставлять PID.
    let pid = match opts.pid {
        Some(pid) => pid,
        None => match find_attach_pid(attach_process_name(opts), started + timeout) {
            Ok(pid) => pid,
            Err((code, message)) => {
                emit_error(opts.json, code, message);
                return ExitCode::from(2);
            }
        },
    };

    // Каталог логов: переданный лаунчером (каталог релиза) или `logs` рядом
    // с ghostline-ctl. Адаптер пишет туда лог и `scan_complete.flag`, поэтому
    // лаунчер и ctl должны использовать один и тот же каталог.
    let log_dir = match &opts.log_dir {
        Some(dir) => PathBuf::from(dir),
        None => exe_dir.join("logs"),
    };
    let _ = std::fs::create_dir_all(&log_dir);
    // Читаем настройки дебага из окружения (наследуются от процесса-родителя)
    let debug_enabled = std::env::var("GHOSTLINE_DEBUG")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false) as u32;
    let debug_level = std::env::var("GHOSTLINE_DEBUG_LEVEL")
        .ok()
        .and_then(|v| match v.to_lowercase().as_str() {
            "trace" => Some(0),
            "debug" => Some(1),
            "info" => Some(2),
            "warn" => Some(3),
            "error" => Some(4),
            _ => None,
        })
        .unwrap_or(1); // default Debug

    let mut child = match Command::new(&loader)
        .arg(pid.to_string())
        .arg(&dll)
        .arg(opts.backend.unwrap_or(0).to_string())
        .arg(&log_dir)
        .arg(debug_enabled.to_string())
        .arg(debug_level.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            emit_error(
                opts.json,
                "ERR-GL-024",
                &format!("failed to start loader: {err}"),
            );
            return ExitCode::from(1);
        }
    };

    // Владение локальным помощником удерживаем до подтверждённого завершения
    // (шаг 8.1 плана 12): не оставляем работающий процесс после возврата.
    let finished = wait_child_until(&mut child, timeout.saturating_sub(started.elapsed()));
    if !finished {
        // Локального помощника останавливаем и дожидаемся; но инжект в целевой
        // процесс мог уже начаться и продолжиться отдельно. Исход неизвестен,
        // автоматический повтор для этого процесса запрещён.
        let _ = child.kill();
        let _ = child.wait();
        emit_error(
            opts.json,
            "ERR-GL-024",
            "loader did not finish in time; исход неизвестен, повтор не выполнять",
        );
        return ExitCode::from(1);
    }

    let output = match child.wait_with_output() {
        Ok(output) => output,
        Err(err) => {
            emit_error(
                opts.json,
                "ERR-GL-024",
                &format!("loader wait failed: {err}"),
            );
            return ExitCode::from(1);
        }
    };
    let code = output.status.code().unwrap_or(1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    if code != 0 {
        // Доказанный код ошибки из stdout загрузчика (`ERR-GL-*`) имеет
        // приоритет над общей трактовкой по коду выхода: например, отказ
        // повторной инициализации `ERR-GL-021` (шаг 8.3 плана 12).
        let explicit = stdout
            .lines()
            .find(|line| line.contains("ERR-GL-"))
            .and_then(|line| {
                line.split_whitespace()
                    .find(|tok| tok.starts_with("ERR-GL-"))
            });
        let err_code = match explicit {
            Some(found) => found,
            None => match code {
                3 => "ERR-GL-021",
                4 => "ERR-GL-022",
                5 => "ERR-GL-020",
                _ => "ERR-GL-024",
            },
        };
        let msg = stdout.lines().last().unwrap_or("loader failed").trim();
        emit_error(opts.json, err_code, msg);
        return ExitCode::from(code as u8);
    }

    let already = stdout.contains("adapter_already_loaded=1");
    let hwnd = stdout
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("hwnd="))
        .unwrap_or("0x0");
    // Класс окна нужен для S2-ER-02: по нему видно, выбрано главное окно
    // клиента или заставка/служебное окно.
    let window_class = stdout
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("window_class="))
        .unwrap_or("");
    // Доказанный фактический режим действующего сервера (шаг 8.3 плана 12).
    let proven = stdout
        .lines()
        .find_map(|line| line.strip_prefix("proven_backend_mode="))
        .map(str::trim);
    let pipe = pipe_name_for_pid(pid);

    loop {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            emit_error(opts.json, "ERR-GL-024", "pipe did not become ready in time");
            return ExitCode::from(1);
        }
        if pipe_ready(&pipe) {
            break;
        }
        thread::sleep(remaining.min(Duration::from_millis(20)));
    }

    if opts.json {
        let proven_json = match proven {
            Some(value) => format!("\"{}\"", escape_json(value)),
            None => "null".to_owned(),
        };
        println!(
            "{{\"status\":\"ok\",\"pid\":{},\"arch\":\"x86\",\"hwnd\":\"{}\",\"window_class\":\"{}\",\"pipe\":\"{}\",\"protocol\":{},\"abi\":{},\"already_attached\":{},\"backend_mode\":{}}}",
            pid,
            escape_json(hwnd),
            escape_json(window_class),
            escape_json(&pipe),
            PROTOCOL_VERSION,
            ABI_VERSION,
            already,
            proven_json
        );
    } else {
        println!("status=ok");
        println!("pid={pid}");
        println!("arch=x86");
        println!("hwnd={hwnd}");
        println!("window_class={window_class}");
        println!("pipe={pipe}");
        println!("protocol={PROTOCOL_VERSION}");
        println!("abi={ABI_VERSION}");
        println!("already_attached={}", u8::from(already));
        println!("backend_mode={}", proven.unwrap_or("не подтверждён"));
    }
    ExitCode::SUCCESS
}

fn emit_error(json: bool, code: &str, message: &str) {
    if json {
        println!(
            "{{\"status\":\"error\",\"error_code\":\"{}\",\"message\":\"{}\"}}",
            escape_json(code),
            escape_json(message)
        );
    } else {
        println!("status=error");
        println!("error_code={code}");
        println!("message={message}");
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c => out.push(c),
        }
    }
    out
}

fn print_usage() {
    eprintln!("Usage:");
    eprintln!("  ghostline-ctl version [--json]");
    eprintln!("  ghostline-ctl status [--pid <PID> | --process <name>] [--json]");
    eprintln!(
        "  ghostline-ctl attach [--pid <PID> | --process <name>] [--backend <none|engine_packet>] [--log-dir <DIR>] [--timeout-ms <MS>] [--json]"
    );
    eprintln!("  ghostline-ctl stop --pid <PID> [--timeout-ms <MS>] [--json]");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_requires_a_unique_match() {
        assert_eq!(unique_status_pid("123\r\n"), Ok(123));
        assert_eq!(unique_status_pid("").unwrap_err().0, "ERR-GL-006");
        assert_eq!(
            unique_status_pid("123\r\n456\r\n").unwrap_err().0,
            "ERR-GL-007"
        );
        assert_eq!(unique_status_pid("invalid").unwrap_err().0, "ERR-GL-005");
    }

    #[test]
    fn conflicting_selectors_are_rejected() {
        let args = ["--pid", "123", "--process", "app.exe"].map(String::from);
        assert!(parse_options(&args).is_err());
    }

    #[test]
    fn attach_defaults_to_single_l2_process() {
        let empty: [String; 0] = [];
        let opts = parse_options(&empty).unwrap();
        assert_eq!(attach_process_name(&opts), "l2.exe");

        let args = ["--process", "client.exe"].map(String::from);
        let opts = parse_options(&args).unwrap();
        assert_eq!(attach_process_name(&opts), "client.exe");
    }

    #[test]
    fn backend_flag_accepts_known_names_only() {
        let ok = ["--pid", "123", "--backend", "engine_packet"].map(String::from);
        assert_eq!(
            parse_options(&ok).unwrap().backend,
            Some(ghostline_proto::BACKEND_MODE_ENGINE_PACKET)
        );

        let none = ["--pid", "123", "--backend", "none"].map(String::from);
        assert_eq!(
            parse_options(&none).unwrap().backend,
            Some(ghostline_proto::BACKEND_MODE_NONE)
        );

        let bad = ["--pid", "123", "--backend", "typo"].map(String::from);
        assert!(parse_options(&bad).is_err());
    }

    #[test]
    fn log_dir_flag_is_parsed() {
        let args = ["--pid", "123", "--log-dir", r"C:\kit\logs"].map(String::from);
        let opts = parse_options(&args).unwrap();
        assert_eq!(opts.log_dir.as_deref(), Some(r"C:\kit\logs"));
    }
}
