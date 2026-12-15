#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static NEXT_SCRATCH_DIR: AtomicU64 = AtomicU64::new(0);

/// Проверяет, жив ли процесс с заданным PID (для Unix-заглушки).
fn process_alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn scratch_dir() -> std::path::PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    loop {
        let sequence = NEXT_SCRATCH_DIR.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "ghostline-test-{}-{nonce}-{sequence}",
            std::process::id()
        ));
        match fs::create_dir(&directory) {
            Ok(()) => return directory,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => panic!("не удалось создать временный каталог {directory:?}: {error}"),
        }
    }
}

#[test]
fn cli_bounds_loader_wait_and_requires_a_ready_pipe() {
    let directory = scratch_dir();
    let cli = directory.join("ghostline-ctl");
    fs::copy(env!("CARGO_BIN_EXE_ghostline-ctl"), &cli).unwrap();
    fs::write(directory.join("ghostline_adapter_x86.dll"), []).unwrap();

    // Подмена работает только с локальными файлами теста.
    let loader = directory.join("ghostline-loader-x86.exe");
    fs::write(&loader, "#!/bin/sh\nexec sleep 5\n").unwrap();
    fs::set_permissions(&loader, fs::Permissions::from_mode(0o700)).unwrap();
    let invoke = || {
        Command::new(&cli)
            .args(["attach", "--pid", "123", "--timeout-ms", "500", "--json"])
            .output()
            .unwrap()
    };

    let started = Instant::now();
    let slow = invoke();
    assert_eq!(slow.status.code(), Some(1));
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(
        String::from_utf8(slow.stdout)
            .unwrap()
            .contains("ERR-GL-024")
    );

    fs::write(&loader, "#!/bin/sh\nexit 0\n").unwrap();
    let unavailable = invoke();
    assert_eq!(unavailable.status.code(), Some(1));
    assert!(
        String::from_utf8(unavailable.stdout)
            .unwrap()
            .contains("pipe did not become ready")
    );
    fs::remove_dir_all(directory).unwrap();
}

/// Шаг 8.1 плана 12: медленный помощник, короткий таймаут — CLI обязан не
/// оставить работающий процесс, сообщить «исход неизвестен» и не усугубить
/// проблему немедленным повтором.
#[test]
fn cli_stops_runaway_helper_and_reports_unknown_outcome() {
    let directory = scratch_dir();
    let cli = directory.join("ghostline-ctl");
    fs::copy(env!("CARGO_BIN_EXE_ghostline-ctl"), &cli).unwrap();
    fs::write(directory.join("ghostline_adapter_x86.dll"), []).unwrap();

    // Помощник печатает свой PID, затем долго спит и только после сна создаёт
    // маркер. Маркер-PID уходит по относительному пути: тест запускает CLI с
    // рабочим каталогом `directory`.
    let pid_file = directory.join("helper.pid");
    let marker = directory.join("helper.marker");
    let loader = directory.join("ghostline-loader-x86.exe");
    let script = format!(
        "#!/bin/sh\necho $$ > '{pid}'\nsleep 5\necho done > '{marker}'\nsleep 30\n",
        pid = pid_file.display(),
        marker = marker.display()
    );
    fs::write(&loader, script).unwrap();
    fs::set_permissions(&loader, fs::Permissions::from_mode(0o700)).unwrap();

    let invoke = || {
        Command::new(&cli)
            .current_dir(&directory)
            .args(["attach", "--pid", "123", "--timeout-ms", "400", "--json"])
            .output()
            .unwrap()
    };

    let output = invoke();
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("ERR-GL-024"), "stdout={stdout}");
    assert!(
        stdout.contains("исход неизвестен"),
        "должна быть пометка о неизвестном исходе: {stdout}"
    );

    // Помощник запустился и записал PID; CLI обязан был его остановить и
    // дождаться — процесса больше нет.
    let helper_pid: u32 = fs::read_to_string(&pid_file)
        .expect("помощник должен был запуститься")
        .trim()
        .parse()
        .unwrap();
    // Дадим ядру мгновение прибрать процесс.
    thread_sleep();
    assert!(
        !process_alive(helper_pid),
        "работающий помощник остался после возврата CLI (pid={helper_pid})"
    );

    // Немедленный повтор: CLI снова не должен оставить процесс и должен дать тот
    // же исход, не усугубив состояние (шаг 8.1 плана 12).
    let repeat = invoke();
    assert_eq!(repeat.status.code(), Some(1));
    assert!(
        String::from_utf8(repeat.stdout)
            .unwrap()
            .contains("ERR-GL-024"),
        "повтор должен дать тот же код"
    );

    // Помощник был остановлен: маркер, который он создал бы после сна, так и не
    // появился — иначе «остановка» была бы номинальной.
    thread_sleep();
    assert!(
        !marker.exists(),
        "остановленный помощник успел создать маркер {}",
        marker.display()
    );

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn scratch_dirs_are_unique_in_parallel() {
    let directories: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..16).map(|_| scope.spawn(scratch_dir)).collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    let unique: std::collections::HashSet<_> = directories.iter().collect();
    assert_eq!(unique.len(), directories.len());
    for directory in directories {
        fs::remove_dir_all(directory).unwrap();
    }
}

fn thread_sleep() {
    std::thread::sleep(Duration::from_millis(200));
}

/// Автопоиск процесса: `attach` без `--pid` доходит до поиска, а не отвергает
/// аргументы. На Unix сам поиск недоступен, поэтому ожидается `ERR-GL-005`;
/// отсутствие сообщения «attach requires --pid» подтверждает новую ветку.
#[test]
fn attach_without_pid_searches_for_the_client() {
    let directory = scratch_dir();
    let cli = directory.join("ghostline-ctl");
    fs::copy(env!("CARGO_BIN_EXE_ghostline-ctl"), &cli).unwrap();
    fs::write(directory.join("ghostline_adapter_x86.dll"), []).unwrap();
    fs::write(directory.join("ghostline-loader-x86.exe"), []).unwrap();

    let output = Command::new(&cli)
        .args(["attach", "--timeout-ms", "200", "--json"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("ERR-GL-005"), "stdout={stdout}");
    assert!(
        stdout.contains("process lookup requires Windows"),
        "ожидался отказ поиска на Unix: {stdout}"
    );
    assert!(
        !stdout.contains("attach requires --pid"),
        "автопоиск не должен требовать PID: {stdout}"
    );

    fs::remove_dir_all(directory).unwrap();
}
