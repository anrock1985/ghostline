//! Сборка агента: встраивание инструментов запуска, манифеста UAC и иконки.
//!
//! Агент запускает клиент и ставит адаптер сам, поэтому ему нужны
//! `ghostline-ctl.exe`, `ghostline-loader-x86.exe` и
//! `ghostline_adapter_x86.dll`. `scripts/build_release.py` (вход
//! `build-release.sh`) передаёт их пути в
//! `GHOSTLINE_EMBED_*`, а [`crate::tools`] извлекает байты во временный каталог
//! при старте. Без переменных (хостовая сборка) встраивание пустое.
//!
//! Для Windows-цели ресурсы `ghostline-agent.exe` собирает `windres`: манифест
//! UAC и [иконку](../../docs/branding/ghostline.ico). Иконка получает
//! первый номер группы, поэтому Проводник и панель задач показывают её для
//! исполняемого файла. На хосте ресурсы Windows не подключаются.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let mut code = String::new();
    for (var, name) in [
        ("GHOSTLINE_EMBED_CTL", "CTL_EXE"),
        ("GHOSTLINE_EMBED_LOADER", "LOADER_EXE"),
        ("GHOSTLINE_EMBED_ADAPTER", "ADAPTER_DLL"),
    ] {
        println!("cargo:rerun-if-env-changed={var}");
        match env::var(var) {
            Ok(path) if !path.is_empty() && PathBuf::from(&path).is_file() => {
                println!("cargo:rerun-if-changed={path}");
                let escaped = path.replace('\\', "\\\\").replace('"', "\\\"");
                code.push_str(&format!(
                    "pub static {name}: &[u8] = include_bytes!(\"{escaped}\");\n"
                ));
            }
            _ => {
                code.push_str(&format!("pub static {name}: &[u8] = &[];\n"));
            }
        }
    }
    fs::write(out_dir.join("embedded.rs"), code).expect("write embedded.rs");

    embed_windows_resources();
}

/// Встраивает манифест `requireAdministrator` и иконку (только gnu-цель с windres).
fn embed_windows_resources() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let target = env::var("TARGET").unwrap_or_default();
    if !target.contains("windows-gnu") {
        return;
    }
    let prefix = if target.starts_with("i686") {
        "i686-w64-mingw32"
    } else if target.starts_with("x86_64") {
        "x86_64-w64-mingw32"
    } else {
        return;
    };
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let manifest = manifest_dir.join("ghostline-agent.manifest");
    let icon = manifest_dir.join("../../docs/branding/ghostline.ico");
    println!("cargo:rerun-if-changed={}", manifest.display());
    println!("cargo:rerun-if-changed={}", icon.display());

    let windres = format!("{prefix}-windres");
    if Command::new(&windres).arg("--version").output().is_err() {
        println!("cargo:warning={windres} не найден — манифест и иконка агента не встроены");
        return;
    }

    let mut rc_content = String::new();
    if manifest.is_file() {
        rc_content.push_str(&format!("1 24 \"{}\"\n", escape_rc_path(&manifest)));
    } else {
        println!("cargo:warning=манифест не найден: {}", manifest.display());
    }
    if icon.is_file() {
        // `1` — первый номер группы иконок: Windows выбирает его для файла.
        rc_content.push_str(&format!("1 ICON \"{}\"\n", escape_rc_path(&icon)));
    } else {
        println!("cargo:warning=иконка не найдена: {}", icon.display());
    }
    if rc_content.is_empty() {
        return;
    }

    let rc = out_dir.join("agent.rc");
    fs::write(&rc, rc_content).expect("write agent.rc");
    let obj = out_dir.join("agent_resources.o");
    let status = Command::new(&windres)
        .arg("-I")
        .arg(&manifest_dir)
        .arg(&rc)
        .arg("-O")
        .arg("coff")
        .arg("-o")
        .arg(&obj)
        .status();
    match status {
        Ok(status) if status.success() => {
            println!("cargo:rustc-link-arg-bins={}", obj.display());
        }
        _ => println!("cargo:warning=не удалось скомпилировать ресурсы агента"),
    }
}

fn escape_rc_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "\\\\")
}
