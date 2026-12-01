#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[test]
fn cli_bounds_loader_wait_and_requires_a_ready_pipe() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory =
        std::env::temp_dir().join(format!("ghostline-test-{}-{nonce}", std::process::id()));
    fs::create_dir(&directory).unwrap();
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
