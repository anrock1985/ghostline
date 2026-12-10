//! Запуск, поиск и закрытие игрового клиента.
//!
//! Агент сам создаёт процесс `l2.exe`, поэтому PID известен сразу и не нужно
//! перечислять процессы. По умолчанию клиент запускается с правами
//! администратора (как в лаунчере: требование сервера), при
//! `deelevate: true` — от имени интерактивного пользователя через токен
//! оболочки, чтобы игра не наследовала права агента.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Запущенный клиент.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaunchedClient {
    pub pid: u32,
}

/// Приводит путь к `l2.exe`: принимает и файл, и каталог `system`.
pub fn resolve_game_exe(path: &Path) -> Result<PathBuf, String> {
    if path.is_file() {
        return Ok(path.to_path_buf());
    }
    if path.is_dir() {
        let candidate = path.join("l2.exe");
        if candidate.is_file() {
            return Ok(candidate);
        }
        return Err(format!("в каталоге {} нет l2.exe", path.display()));
    }
    Err(format!("путь к клиенту не найден: {}", path.display()))
}

#[cfg(windows)]
pub fn launch_client(exe: &Path, deelevate: bool) -> Result<LaunchedClient, String> {
    if deelevate {
        match start_de_elevated(exe) {
            Ok(pid) => return Ok(LaunchedClient { pid }),
            Err(error) => {
                // Как и лаунчер: если де-элевация невозможна, запускаем обычно,
                // иначе клиент не стартует вовсе.
                eprintln!("ghostline-agent: де-элевация не удалась ({error}); обычный запуск");
            }
        }
    }
    start_shell(exe)
}

#[cfg(not(windows))]
pub fn launch_client(_exe: &Path, _deelevate: bool) -> Result<LaunchedClient, String> {
    Err("запуск клиента поддерживается только на Windows".to_owned())
}

/// Ждёт готовности именованного канала адаптера.
#[cfg(windows)]
pub fn wait_pipe_ready(pipe: &str, timeout: Duration) -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn WaitNamedPipeW(name: *const u16, timeout_ms: u32) -> i32;
    }
    let wide: Vec<u16> = pipe.encode_utf16().chain(Some(0)).collect();
    let deadline = Instant::now() + timeout;
    loop {
        if unsafe { WaitNamedPipeW(wide.as_ptr(), 1) } != 0 {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(not(windows))]
pub fn wait_pipe_ready(_pipe: &str, _timeout: Duration) -> bool {
    false
}

/// Ждёт флаг завершения сканирования адаптера.
pub fn wait_scan_complete(flag: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if flag.exists() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Проверяет, жив ли процесс.
#[cfg(windows)]
pub fn is_alive(pid: u32) -> bool {
    use winapi::um::handleapi::CloseHandle;
    use winapi::um::minwinbase::STILL_ACTIVE;
    use winapi::um::processthreadsapi::{GetExitCodeProcess, OpenProcess};
    use winapi::um::winnt::{PROCESS_QUERY_LIMITED_INFORMATION, SYNCHRONIZE};

    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid);
        if process.is_null() {
            return false;
        }
        let mut code = 0_u32;
        let ok = GetExitCodeProcess(process, &mut code);
        CloseHandle(process);
        ok != 0 && code == STILL_ACTIVE as u32
    }
}

#[cfg(not(windows))]
pub fn is_alive(_pid: u32) -> bool {
    false
}

/// Завершает процесс и ждёт его остановки.
#[cfg(windows)]
pub fn terminate_process(pid: u32, timeout: Duration) -> Result<(), String> {
    use winapi::um::handleapi::CloseHandle;
    use winapi::um::processthreadsapi::{OpenProcess, TerminateProcess};
    use winapi::um::synchapi::WaitForSingleObject;
    use winapi::um::winbase::WAIT_OBJECT_0;
    use winapi::um::winnt::{PROCESS_TERMINATE, SYNCHRONIZE};

    unsafe {
        let process = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, 0, pid);
        if process.is_null() {
            // Процесс уже завершился — это успешное закрытие.
            if !is_alive(pid) {
                return Ok(());
            }
            return Err(format!(
                "OpenProcess({pid}) для завершения не удался: {}",
                std::io::Error::last_os_error()
            ));
        }
        let terminated = TerminateProcess(process, 1);
        let wait = WaitForSingleObject(process, timeout.as_millis().min(u32::MAX as u128) as u32);
        CloseHandle(process);
        if terminated == 0 {
            return Err(format!(
                "TerminateProcess({pid}) не удался: {}",
                std::io::Error::last_os_error()
            ));
        }
        if wait != WAIT_OBJECT_0 {
            return Err(format!("процесс {pid} не завершился за {timeout:?}"));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn terminate_process(_pid: u32, _timeout: Duration) -> Result<(), String> {
    Err("закрытие клиента поддерживается только на Windows".to_owned())
}

/// Запуск от имени интерактивного пользователя: токен оболочки (explorer,
/// средняя целостность) плюс `CreateProcessWithTokenW`.
#[cfg(windows)]
fn start_de_elevated(exe: &Path) -> Result<u32, String> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use winapi::shared::ntdef::HANDLE;
    use winapi::um::errhandlingapi::GetLastError;
    use winapi::um::handleapi::CloseHandle;
    use winapi::um::processthreadsapi::{OpenProcess, OpenProcessToken};
    use winapi::um::securitybaseapi::DuplicateTokenEx;
    use winapi::um::winbase::{CreateProcessWithTokenW, LOGON_WITH_PROFILE};
    use winapi::um::winnt::{
        PROCESS_QUERY_INFORMATION, SecurityImpersonation, TOKEN_ADJUST_DEFAULT,
        TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY, TokenPrimary,
    };
    use winapi::um::winuser::{GetShellWindow, GetWindowThreadProcessId};

    unsafe {
        let shell = GetShellWindow();
        if shell.is_null() {
            return Err("нет окна оболочки".to_owned());
        }
        let mut shell_pid = 0_u32;
        GetWindowThreadProcessId(shell, &mut shell_pid);
        if shell_pid == 0 {
            return Err("не определён процесс оболочки".to_owned());
        }
        let process = OpenProcess(PROCESS_QUERY_INFORMATION, 0, shell_pid);
        if process.is_null() {
            return Err("OpenProcess(explorer) failed".to_owned());
        }
        let mut token: HANDLE = null_mut();
        let ok = OpenProcessToken(process, TOKEN_DUPLICATE, &mut token);
        CloseHandle(process);
        if ok == 0 {
            return Err("OpenProcessToken(explorer) failed".to_owned());
        }
        let mut duplicated: HANDLE = null_mut();
        let ok = DuplicateTokenEx(
            token,
            TOKEN_ASSIGN_PRIMARY
                | TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            null_mut(),
            SecurityImpersonation,
            TokenPrimary,
            &mut duplicated,
        );
        CloseHandle(token);
        if ok == 0 {
            return Err("DuplicateTokenEx failed".to_owned());
        }

        let exe_wide: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
        let workdir = exe.parent().unwrap_or_else(|| Path::new("."));
        let dir_wide: Vec<u16> = workdir.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut cmdline: Vec<u16> = format!("\"{}\"", exe.display())
            .encode_utf16()
            .chain(Some(0))
            .collect();

        let mut startup: winapi::um::processthreadsapi::STARTUPINFOW = std::mem::zeroed();
        startup.cb = std::mem::size_of::<winapi::um::processthreadsapi::STARTUPINFOW>() as u32;
        let mut info: winapi::um::processthreadsapi::PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessWithTokenW(
            duplicated,
            LOGON_WITH_PROFILE,
            exe_wide.as_ptr(),
            cmdline.as_mut_ptr(),
            0,
            null_mut(),
            dir_wide.as_ptr(),
            &mut startup,
            &mut info,
        );
        CloseHandle(duplicated);
        if ok == 0 {
            return Err(format!(
                "CreateProcessWithTokenW failed err={}",
                GetLastError()
            ));
        }
        let pid = info.dwProcessId;
        CloseHandle(info.hProcess);
        CloseHandle(info.hThread);
        Ok(pid)
    }
}

/// Обычный запуск через оболочку (`ShellExecuteEx`). Процесс наследует токен
/// агента — под администратором это запуск с правами администратора.
#[cfg(windows)]
fn start_shell(exe: &Path) -> Result<LaunchedClient, String> {
    use std::os::windows::ffi::OsStrExt;
    use winapi::um::errhandlingapi::GetLastError;
    use winapi::um::handleapi::CloseHandle;
    use winapi::um::processthreadsapi::GetProcessId;
    use winapi::um::shellapi::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
    use winapi::um::winuser::SW_SHOWNORMAL;

    let file_wide: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let workdir = exe.parent().unwrap_or_else(|| Path::new("."));
    let dir_wide: Vec<u16> = workdir.as_os_str().encode_wide().chain(Some(0)).collect();
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpFile = file_wide.as_ptr();
        info.lpDirectory = dir_wide.as_ptr();
        info.nShow = SW_SHOWNORMAL;
        if ShellExecuteExW(&mut info) == 0 {
            return Err(format!("ShellExecuteEx failed err={}", GetLastError()));
        }
        if info.hProcess.is_null() {
            return Err("ShellExecuteEx не вернул процесс клиента".to_owned());
        }
        let pid = GetProcessId(info.hProcess);
        CloseHandle(info.hProcess);
        if pid == 0 {
            return Err("GetProcessId вернул 0".to_owned());
        }
        Ok(LaunchedClient { pid })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_game_exe_accepts_file_and_directory() {
        let dir = std::env::temp_dir().join(format!("ghostline-agent-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let exe = dir.join("l2.exe");
        std::fs::write(&exe, b"stub").expect("файл");
        assert_eq!(resolve_game_exe(&exe).unwrap(), exe);
        assert_eq!(resolve_game_exe(&dir).unwrap(), exe);
        std::fs::remove_file(&exe).ok();
        assert!(resolve_game_exe(&dir).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scan_complete_flag_is_reported() {
        let path =
            std::env::temp_dir().join(format!("ghostline-agent-scan-{}.flag", std::process::id()));
        std::fs::write(&path, b"1").expect("флаг");
        assert!(wait_scan_complete(&path, Duration::from_millis(10)));
        std::fs::remove_file(&path).ok();
        assert!(!wait_scan_complete(&path, Duration::from_millis(10)));
    }
}
