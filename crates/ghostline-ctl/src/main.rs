//! CLI controller (`ghostline-ctl`) implementing the `ghostline` v1 command contract.

use ghostline_proto::{ABI_VERSION, MAGIC, PROTOCOL_VERSION, pipe_name_for_pid};
use std::env;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

#[derive(Debug, Default)]
struct Options {
    pid: Option<u32>,
    process: String,
    timeout_ms: u64,
    json: bool,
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
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        other => {
            emit_error(opts.json, "ERR-GL-004", &format!("unknown command: {other}"));
            ExitCode::from(2)
        }
    }
}

fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut opts = Options {
        pid: None,
        process: "l2.exe".to_owned(),
        timeout_ms: 15_000,
        json: false,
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
                opts.process = val.clone();
            }
            "--timeout-ms" => {
                i += 1;
                let val = args.get(i).ok_or("--timeout-ms requires a value")?;
                opts.timeout_ms = val
                    .parse()
                    .map_err(|_| format!("invalid --timeout-ms: {val}"))?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    Ok(opts)
}

fn handle_status(opts: &Options) -> ExitCode {
    let Some(pid) = opts.pid else {
        emit_error(
            opts.json,
            "ERR-GL-005",
            "status requires --pid <PID> (auto-lookup will be wired via Win32 snapshot)",
        );
        return ExitCode::from(2);
    };
    let pipe = pipe_name_for_pid(pid);
    let pipe_exists = std::fs::metadata(&pipe).is_ok();
    if opts.json {
        println!(
            "{{\"status\":\"ok\",\"pid\":{},\"pipe\":\"{}\",\"pipe_ready\":{},\"protocol\":{},\"abi\":{}}}",
            pid,
            escape_json(&pipe),
            pipe_exists,
            PROTOCOL_VERSION,
            ABI_VERSION
        );
    } else {
        println!("status=ok");
        println!("pid={pid}");
        println!("pipe={pipe}");
        println!("pipe_ready={}", u8::from(pipe_exists));
        println!("protocol={PROTOCOL_VERSION}");
        println!("abi={ABI_VERSION}");
    }
    ExitCode::SUCCESS
}

fn handle_attach(opts: &Options) -> ExitCode {
    let Some(pid) = opts.pid else {
        emit_error(
            opts.json,
            "ERR-GL-005",
            "attach currently requires explicit --pid <PID> (default process lookup pending)",
        );
        return ExitCode::from(2);
    };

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

    let output = match Command::new(&loader)
        .arg(pid.to_string())
        .arg(&dll)
        .output()
    {
        Ok(out) => out,
        Err(err) => {
            emit_error(
                opts.json,
                "ERR-GL-024",
                &format!("failed to start loader: {err}"),
            );
            return ExitCode::from(1);
        }
    };

    let code = output.status.code().unwrap_or(1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    if code != 0 {
        let err_code = match code {
            3 => "ERR-GL-021",
            4 => "ERR-GL-022",
            5 => "ERR-GL-020",
            _ => "ERR-GL-024",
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
    let pipe = pipe_name_for_pid(pid);

    if opts.json {
        println!(
            "{{\"status\":\"ok\",\"pid\":{},\"arch\":\"x86\",\"hwnd\":\"{}\",\"pipe\":\"{}\",\"protocol\":{},\"abi\":{},\"already_attached\":{}}}",
            pid,
            escape_json(hwnd),
            escape_json(&pipe),
            PROTOCOL_VERSION,
            ABI_VERSION,
            already
        );
    } else {
        println!("status=ok");
        println!("pid={pid}");
        println!("arch=x86");
        println!("hwnd={hwnd}");
        println!("pipe={pipe}");
        println!("protocol={PROTOCOL_VERSION}");
        println!("abi={ABI_VERSION}");
        println!("already_attached={}", u8::from(already));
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
    eprintln!("  ghostline-ctl attach [--pid <PID> | --process <name>] [--timeout-ms <MS>] [--json]");
}
