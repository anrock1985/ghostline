//! Точка входа `ghostline-probe` — тестовый клиент канала адаптера.
//!
//! Режим `watch` подключается к `\\.\pipe\ghostline-<pid>`, проходит рукопожатие
//! `Hello`/`HelloAck`, затем только читает поток `PacketIn`/`PacketOut` (с
//! периодическим `Ping` для живости и RTT) и пишет дамп с полными байтами пакетов.
//! Без `--send-hex` probe в игру ничего не отправляет — это первый шаг
//! «attach → наблюдать» (`02` §7, `INV-GL-24`). С `--send-hex` probe после
//! `HelloAck` один раз отправляет `SendPacket` теми же байтами, что клиент уже
//! отправил сам: это обязательный эхо-тест пути отправки (`03` §7.3).
//!
//! Итог всегда печатается один раз. Неустранимая ошибка прогона даёт
//! `status="error"` в отчёте и ненулевой код процесса; ошибка запуска (канал,
//! дамп) — отдельное сообщение `ERR-GL-*` до начала наблюдения
//! (`docs/archive/stage1/14-decrypted-capture.md`, раздел 12).

use ghostline_probe::pipe::PipeTransport;
use ghostline_probe::{Options, parse_args, run_watch};
use std::env;
use std::io::Write;
use std::process::ExitCode;
use std::time::{Duration, Instant};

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
        Ok(true) => ExitCode::SUCCESS,
        // Наблюдение состоялось, но прогон завершился неустранимой ошибкой:
        // отчёт уже напечатан со `status="error"`.
        Ok(false) => ExitCode::from(1),
        Err(err) => {
            emit_error(&args, "ERR-GL-024", &err);
            ExitCode::from(1)
        }
    }
}

/// Возвращает `Ok(true)` для успешного прогона и `Ok(false)`, если наблюдение
/// состоялось, но завершилось неустранимой ошибкой транспорта или дампа.
fn run(opts: &Options) -> Result<bool, String> {
    let ready_timeout = Duration::from_secs(5);
    let connect_started = Instant::now();
    let mut transport = PipeTransport::connect(opts.pid, ready_timeout)
        .map_err(|err| format!("не удалось открыть пайп: {err}"))?;
    let connect_ms = connect_started.elapsed().as_millis() as u64;

    let mut dump = std::fs::File::create(&opts.dump)
        .map(std::io::BufWriter::new)
        .map_err(|err| format!("не удалось создать дамп {}: {err}", opts.dump.display()))?;
    // Заголовок дампа. Отдельного режима маскирования больше нет: сырые байты
    // обоих потоков пишутся одинаково.
    writeln!(
        dump,
        "# ghostline-probe watch pid={} version={} protocol={} abi={} run_id={}",
        opts.pid,
        env!("CARGO_PKG_VERSION"),
        ghostline_proto::PROTOCOL_VERSION,
        ghostline_proto::ABI_VERSION,
        opts.run_id.as_deref().unwrap_or("-"),
    )
    .map_err(|err| format!("запись заголовка дампа {}: {err}", opts.dump.display()))?;
    // Сбрасываем заголовок на диск сразу: оборванный прогон должен оставлять
    // доказательство создания файла, а не пустой файл из буфера.
    dump.flush()
        .map_err(|err| format!("сброс заголовка дампа {}: {err}", opts.dump.display()))?;

    // Внешние монотонные часы вокруг наблюдения (шаг 7.4 плана 12).
    let watch_started = Instant::now();
    let mut stats = run_watch(&mut transport, opts, Some(&mut dump))
        .map_err(|err| format!("наблюдение прервалось: {err}"))?;
    stats.connect_ms = connect_ms;
    stats.external_elapsed_ms = Some(watch_started.elapsed().as_millis() as u64);

    // Длительность собственно закрытия транспорта измеряем отдельно и явно
    // названным полем (шаг 7.3 плана 12): прежний `close_ms` — это молчание
    // канала в конце окна, а не время освобождения дескриптора.
    let close_started = Instant::now();
    drop(transport);
    stats.transport_close_ms = Some(close_started.elapsed().as_millis() as u64);

    if opts.json {
        println!("{}", stats.to_json(opts));
    } else {
        print!("{}", stats.format_summary(opts));
        println!("dump={}", opts.dump.display());
    }
    Ok(stats.fatal_error.is_none())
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
