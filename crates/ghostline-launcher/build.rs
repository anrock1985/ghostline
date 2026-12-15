//! Сборка лаунчера: встраивание артефактов релиза и манифеста UAC.
//!
//! `scripts/build_release.py` (вход `build-release.sh`) собирает
//! `ghostline-ctl/probe/loader/adapter` и
//! передаёт их абсолютные пути в переменных окружения `GHOSTLINE_EMBED_*`.
//! Здесь они превращаются в `include_bytes!`, чтобы в каталоге релиза лежал
//! **только** `ghostline-launcher.exe`. При обычной `cargo build` (без переменных)
//! встраивание пустое, и лаунчер ищет файлы рядом с собой — это нужно для
//! хостовых тестов.
//!
//! Дополнительно встраивается манифест с `requireAdministrator`: двойной щелчок
//! сразу показывает стандартный UAC. Если `windres` недоступен, манифест
//! пропускается, и остаётся само-перезапуск через `ShellExecuteEx("runas")`.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let mut code = String::new();
    for (var, name) in [
        ("GHOSTLINE_EMBED_CTL", "CTL_EXE"),
        ("GHOSTLINE_EMBED_PROBE", "PROBE_EXE"),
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

    embed_manifest();
}

/// Встраивает манифест `requireAdministrator` (только gnu-цель с windres).
fn embed_manifest() {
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
    let windres = format!("{prefix}-windres");
    if Command::new(&windres).arg("--version").output().is_err() {
        println!("cargo:warning={windres} не найден — манифест requireAdministrator не встроен");
        return;
    }
    let manifest =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("ghostline-launcher.manifest");
    if !manifest.is_file() {
        println!("cargo:warning=манифест не найден: {}", manifest.display());
        return;
    }
    let rc = out_dir.join("launcher.rc");
    let rc_content = format!(
        "1 24 \"{}\"\n",
        manifest.display().to_string().replace('\\', "\\\\")
    );
    fs::write(&rc, rc_content).expect("write launcher.rc");
    let obj = out_dir.join("launcher_manifest.o");
    let manifest_dir = manifest
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let status = Command::new(&windres)
        .arg("-I")
        .arg(manifest_dir)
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
        _ => println!("cargo:warning=не удалось скомпилировать манифест через windres"),
    }
}
