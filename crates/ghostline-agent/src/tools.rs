//! Встроенные инструменты агента: `ghostline-ctl`, загрузчик и адаптер.
//!
//! Агент обязан быть одним файлом для внешнего приложения, поэтому при сборке
//! релиза (`GHOSTLINE_EMBED_*`) инструменты встраиваются и при старте
//! раскладываются во временный каталог версии. Без переменных (обычная
//! `cargo build`) агент ищет файлы рядом с собой — так работают хостовые тесты
//! и сборка из исходников.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ghostline_proto::backend_mode_name;

include!(concat!(env!("OUT_DIR"), "/embedded.rs"));

const REQUIRED: [(&str, &[u8]); 3] = [
    ("ghostline-ctl.exe", CTL_EXE),
    ("ghostline-loader-x86.exe", LOADER_EXE),
    ("ghostline_adapter_x86.dll", ADAPTER_DLL),
];

/// Результат `ghostline-ctl attach`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachReport {
    pub pid: u32,
    pub pipe: String,
    /// Адаптер уже был загружен в процесс до этого вызова.
    pub already_attached: bool,
}

/// Каталог с `ghostline-ctl.exe`, загрузчиком и адаптером.
#[derive(Debug, Clone)]
pub struct Tools {
    dir: PathBuf,
}

impl Tools {
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Каталог с инструментами, подготовленными вызывающим кодом.
    pub fn from_dir(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Встраивает (или находит) инструменты рядом с агентом.
    pub fn materialize(exe_dir: &Path) -> Result<Self, String> {
        let embedded = REQUIRED.iter().any(|(_, bytes)| !bytes.is_empty());
        if !embedded {
            let missing: Vec<&str> = REQUIRED
                .iter()
                .filter(|(name, _)| !exe_dir.join(name).is_file())
                .map(|(name, _)| *name)
                .collect();
            if !missing.is_empty() {
                return Err(format!(
                    "в каталоге {} не хватает инструментов: {}",
                    exe_dir.display(),
                    missing.join(", ")
                ));
            }
            return Ok(Self {
                dir: exe_dir.to_path_buf(),
            });
        }

        let dir = std::env::temp_dir().join(format!(
            "ghostline-agent-tools-{}",
            env!("CARGO_PKG_VERSION")
        ));
        std::fs::create_dir_all(&dir)
            .map_err(|error| format!("не удалось создать {}: {error}", dir.display()))?;
        for (name, bytes) in REQUIRED {
            write_if_changed(&dir.join(name), bytes)?;
        }
        Ok(Self { dir })
    }

    /// Запускает `ghostline-ctl attach` и ждёт завершения в пределах бюджета.
    ///
    /// `backend` — код режима внешнего протокола; CLI принимает имя режима,
    /// поэтому число переводится обратно в `none` / `engine_packet`.
    pub fn attach(
        &self,
        pid: u32,
        backend: u32,
        log_dir: &Path,
        timeout: Duration,
    ) -> Result<AttachReport, String> {
        let backend_name = backend_mode_name(backend)
            .ok_or_else(|| format!("неизвестный режим бэкенда: {backend}"))?;
        std::fs::create_dir_all(log_dir)
            .map_err(|error| format!("не удалось создать {}: {error}", log_dir.display()))?;
        let started = Instant::now();
        let mut child = Command::new(self.dir.join("ghostline-ctl.exe"))
            .arg("attach")
            .arg("--pid")
            .arg(pid.to_string())
            .arg("--backend")
            .arg(backend_name)
            .arg("--log-dir")
            .arg(log_dir)
            .arg("--json")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("не удалось запустить ghostline-ctl: {error}"))?;

        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if started.elapsed() >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(format!(
                            "attach не завершился за {timeout:?}; повтор для этого процесса запрещён"
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("ошибка ожидания ghostline-ctl: {error}"));
                }
            }
        }

        let mut stdout = String::new();
        if let Some(mut pipe) = child.stdout.take() {
            pipe.read_to_string(&mut stdout)
                .map_err(|error| format!("чтение вывода ghostline-ctl: {error}"))?;
        }
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        let status = child
            .wait()
            .map_err(|error| format!("статус ghostline-ctl: {error}"))?;
        if !status.success() {
            let message = stdout
                .lines()
                .chain(stderr.lines())
                .last()
                .unwrap_or("attach завершился с ошибкой")
                .trim()
                .to_owned();
            return Err(format!("attach exited with {:?}: {message}", status.code()));
        }
        Ok(AttachReport {
            pid,
            pipe: ghostline_proto::pipe_name_for_pid(pid),
            already_attached: stdout.contains("\"already_attached\":true"),
        })
    }
}

fn write_if_changed(path: &Path, bytes: &[u8]) -> Result<(), String> {
    // Сверяем содержимое, а не размер: инструмент, пересобранный с тем же
    // размером, не должен оставаться в кэше временного каталога.
    if let Ok(existing) = std::fs::read(path)
        && existing == bytes
    {
        return Ok(());
    }
    std::fs::write(path, bytes)
        .map_err(|error| format!("не удалось записать {}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attach_report_pipe_matches_contract() {
        let report = AttachReport {
            pid: 4242,
            pipe: ghostline_proto::pipe_name_for_pid(4242),
            already_attached: false,
        };
        assert_eq!(report.pipe, r"\\.\pipe\ghostline-4242");
    }

    #[test]
    fn materialize_reports_missing_tools_without_embedding() {
        if REQUIRED.iter().any(|(_, bytes)| !bytes.is_empty()) {
            return;
        }
        let empty =
            std::env::temp_dir().join(format!("ghostline-agent-empty-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&empty);
        let error = Tools::materialize(&empty).unwrap_err();
        assert!(error.contains("ghostline-ctl.exe"));
        std::fs::remove_dir_all(&empty).ok();
    }
}
