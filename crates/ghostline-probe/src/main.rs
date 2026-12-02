//! Точка входа `ghostline-probe` — тестовый клиент канала адаптера.
//!
//! Режим `watch` подключается к `\\.\pipe\ghostline-<pid>`, проходит рукопожатие
//! `Hello`/`HelloAck`, затем только читает поток `PacketIn`/`PacketOut` (с
//! периодическим `Ping` для живости и RTT) и пишет дамп с полными байтами пакетов.
//! В игру probe ничего не отправляет — это первый шаг «attach → наблюдать»
//! (`02` §7, `INV-GL-24`).

use ghostline_probe::{Options, open_dump, parse_args, run_watch};
use ghostline_probe::pipe::PipeTransport;
use std::env;
use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let opts = match parse_args(&args) {
        Ok(opts) => opts,
        Err(message) => {
            emit_error(&args, "ERR-GL-005", &message);
            return ExitCode::from(2);
        }
    };

    match run(&opts) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            emit_error(&args, "ERR-GL-024", &err);
            ExitCode::from(1)
        }
    }
}

fn run(opts: &Options) -> Result<(), String> {
    let ready_timeout = Duration::from_secs(5);
    let mut transport = PipeTransport::connect(opts.pid, ready_timeout)
        .map_err(|err| format!("не удалось открыть пайп: {err}"))?;

    let mut dump = open_dump(&opts.dump)
        .map_err(|err| format!("не удалось создать дамп {}: {err}", opts.dump.display()))?;
    let _ = writeln!(
        dump,
        "# ghostline-probe watch pid={} protocol={} abi={}",
        opts.pid,
        ghostline_proto::PROTOCOL_VERSION,
        ghostline_proto::ABI_VERSION
    );

    let stats = run_watch(&mut transport, opts, Some(&mut dump))
        .map_err(|err| format!("наблюдение прервалось: {err}"))?;
    let _ = dump.flush();

    if opts.json {
        println!("{}", stats.to_json(opts));
    } else {
        print!("{}", stats.format_summary(opts));
        println!("dump={}", opts.dump.display());
    }
    Ok(())
}

fn emit_error(args: &[String], code: &str, message: &str) {
    let json = args.iter().any(|arg| arg == "--json");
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
