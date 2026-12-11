//! `ghostline-agent` — единый управляющий процесс для клиентов Lineage 2.
//!
//! Внешнее приложение подключается к именованному каналу и работает только с
//! высокоуровневым протоколом `ghostline_proto::control`: запускает клиентов,
//! входит персонажами, отдаёт команды и получает события мира. Пакеты L2,
//! адаптер, загрузчик и автовход остаются внутри агента.

use ghostline_agent::client::CreateMode;
use ghostline_agent::service::{Agent, AgentConfig};
use ghostline_agent::tools::Tools;
use ghostline_agent::{AGENT_VERSION, DEFAULT_CONTROL_PIPE};
use ghostline_proto::ErrorCode;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug)]
struct Options {
    pipe: String,
    log_dir: PathBuf,
    backend: u32,
    create_mode: CreateMode,
    show_help: bool,
    show_version: bool,
}

fn main() -> ExitCode {
    let options = match parse_args() {
        Ok(options) => options,
        Err(message) => {
            eprintln!(
                "ghostline-agent: {} — {message}",
                ErrorCode::InvalidPayload.as_str()
            );
            return ExitCode::from(2);
        }
    };
    if options.show_help {
        print_help();
        return ExitCode::SUCCESS;
    }
    if options.show_version {
        println!("ghostline-agent {AGENT_VERSION}");
        return ExitCode::SUCCESS;
    }

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    let _ = std::fs::create_dir_all(&options.log_dir);
    let tools = match Tools::materialize(&exe_dir) {
        Ok(tools) => tools,
        Err(message) => {
            // Встроенные компоненты не разложены: каталог недоступен или нет
            // прав на запись.
            let code = ErrorCode::AccessDenied.as_str();
            log_line(&options.log_dir, &format!("{code} — {message}"));
            eprintln!("ghostline-agent: {code} — {message}");
            return ExitCode::from(3);
        }
    };

    let config = AgentConfig {
        version: AGENT_VERSION.to_owned(),
        tools,
        log_dir: options.log_dir.clone(),
        backend: options.backend,
        pipe_name: options.pipe.clone(),
        create_mode: options.create_mode,
    };
    let agent = Agent::new(config);
    log_line(
        &options.log_dir,
        &format!(
            "ghostline-agent {AGENT_VERSION}: канал {}, инструменты {}, журналы {}",
            options.pipe,
            agent.config().tools.dir().display(),
            options.log_dir.display()
        ),
    );
    println!(
        "ghostline-agent {AGENT_VERSION}: канал {}, инструменты {}, журналы {}",
        options.pipe,
        agent.config().tools.dir().display(),
        options.log_dir.display()
    );

    let shutdown_agent = agent.clone();
    let shutdown_log = options.log_dir.clone();
    if let Err(error) = ctrlc::set_handler(move || {
        log_line(
            &shutdown_log,
            "получен сигнал завершения: закрываю клиентов",
        );
        shutdown_agent.shutdown();
        std::process::exit(0);
    }) {
        log_line(
            &options.log_dir,
            &format!("предупреждение: обработчик Ctrl+C не установлен: {error}"),
        );
    }

    match serve(agent) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // `log_line` дублирует строку в stderr, поэтому код виден и в
            // журнале, и в выводе процесса.
            log_line(&options.log_dir, &format!("ERR-GL-024 — {error}"));
            ExitCode::from(1)
        }
    }
}

#[cfg(windows)]
fn serve(agent: Arc<Agent>) -> std::io::Result<()> {
    ghostline_agent::service::serve(agent)
}

#[cfg(not(windows))]
fn serve(_agent: Arc<Agent>) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "агент работает только на Windows",
    ))
}

fn parse_args() -> Result<Options, String> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    let mut options = Options {
        pipe: DEFAULT_CONTROL_PIPE.to_owned(),
        log_dir: exe_dir.join("logs"),
        backend: 1,
        create_mode: CreateMode::Client,
        show_help: false,
        show_version: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--pipe" => {
                options.pipe = args.next().ok_or("--pipe требует имя канала")?;
                if !options.pipe.starts_with("\\\\.\\pipe\\") {
                    return Err("имя канала должно начинаться с \\\\.\\pipe\\".to_owned());
                }
            }
            "--log-dir" => {
                options.log_dir = PathBuf::from(args.next().ok_or("--log-dir требует путь")?);
            }
            "--backend" => {
                let value = args.next().ok_or("--backend требует режим")?;
                options.backend = match value.as_str() {
                    "0" | "none" => 0,
                    "1" | "engine_packet" => 1,
                    other => return Err(format!("неизвестный режим бэкенда {other:?}")),
                };
            }
            "--create-mode" => {
                let value = args.next().ok_or("--create-mode требует режим")?;
                options.create_mode = match value.as_str() {
                    "client" => CreateMode::Client,
                    "direct" => CreateMode::Direct,
                    other => {
                        return Err(format!(
                            "неизвестный режим создания {other:?}: допустимы client и direct"
                        ));
                    }
                };
            }
            "--help" | "-h" => options.show_help = true,
            "--version" | "-V" => options.show_version = true,
            other => {
                return Err(format!("неизвестный аргумент {other:?}; см. --help"));
            }
        }
    }
    Ok(options)
}

fn print_help() {
    println!(
        "ghostline-agent {AGENT_VERSION} — управление клиентами Lineage 2\n\
         \n\
         Использование:\n\
         \x20 ghostline-agent [--pipe <имя>] [--log-dir <каталог>] [--backend none|engine_packet] [--create-mode client|direct]\n\
         \n\
         Без режимов агент работает как сервер управляющего канала.\n\
         Управление клиентом выполняет внешнее приложение по протоколу control.\n\
         \n\
         Параметры:\n\
         \x20 --pipe <имя>      имя канала (по умолчанию \\\\.\\pipe\\ghostline-agent)\n\
         \x20 --log-dir <путь> каталог журналов (по умолчанию logs рядом с агентом)\n\
         \x20 --backend <реж.> none или engine_packet (по умолчанию engine_packet)\n\
         \x20 --create-mode <реж.> client (как живой клиент) или direct (по умолчанию client)\n\
         \x20 --version         версия агента\n\
         \x20 --help            эта справка"
    );
}

fn log_line(log_dir: &std::path::Path, message: &str) {
    use std::io::Write;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    let _ = std::fs::create_dir_all(log_dir);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_dir.join("ghostline-agent.log"))
    {
        let _ = writeln!(file, "[{stamp}] {message}");
    }
    eprintln!("{message}");
}
