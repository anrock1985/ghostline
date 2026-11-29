use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static MINIMIZED: AtomicU32 = AtomicU32::new(0);
static MARKER: AtomicU32 = AtomicU32::new(0);
static SESSION_COUNTER: AtomicU32 = AtomicU32::new(0);
static LOG: OnceLock<Mutex<File>> = OnceLock::new();
static INIT: std::sync::Once = std::sync::Once::new();

const PROTOCOL: u32 = 2;
const ABI: u32 = 1;
const ADAPTER_LANG_RUST: u32 = 2;
const HELLO: u32 = 1;
const SET_MARKER: u32 = 2;
const SNAPSHOT: u32 = 3;
const WINDOW_STATE: u32 = 4;
const SESSION_INFO: u32 = 5;
const HOLD_REQUEST: u32 = 6;
const VERSION_INFO: u32 = 7;
const ADAPTER_INFO: u32 = 8;
const RESPONSE: u32 = 100;
const WINDOW_EVENT: u32 = 101;
const ERROR_REPLY: u32 = 102;
const MAX_HOLD_MS: u32 = 60_000;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const MAX_PIPE_CREATE_ATTEMPTS: u32 = 50;

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateNamedPipeW(
        lp_name: *const u16,
        dw_open_mode: u32,
        dw_pipe_mode: u32,
        n_max_instances: u32,
        n_out_buffer_size: u32,
        n_in_buffer_size: u32,
        n_default_time_out: u32,
        lp_security_attributes: *mut c_void,
    ) -> *mut c_void;

    fn ConnectNamedPipe(h_named_pipe: *mut c_void, lp_overlapped: *mut c_void) -> i32;
    fn DisconnectNamedPipe(h_named_pipe: *mut c_void) -> i32;

    fn ReadFile(
        h_file: *mut c_void,
        lp_buffer: *mut c_void,
        n_number_of_bytes_to_read: u32,
        lp_number_of_bytes_read: *mut u32,
        lp_overlapped: *mut c_void,
    ) -> i32;

    fn WriteFile(
        h_file: *mut c_void,
        lp_buffer: *const c_void,
        n_number_of_bytes_to_write: u32,
        lp_number_of_bytes_written: *mut u32,
        lp_overlapped: *mut c_void,
    ) -> i32;

    fn GetCurrentProcessId() -> u32;
    fn GetLastError() -> u32;
    fn GetTickCount64() -> u64;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_security_descriptor: *const u16,
        string_sd_revision: u32,
        security_descriptor: *mut *mut c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn IsIconic(hwnd: *mut c_void) -> i32;
    fn SetWindowTextW(hwnd: *mut c_void, lp_string: *const u16) -> i32;
}

fn init_log() {
    let path = std::env::temp_dir().join(format!(
        "lineage2-stage0-adapter-{}.log",
        unsafe { GetCurrentProcessId() }
    ));
    if let Ok(file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = LOG.set(Mutex::new(file));
        log_line("adapter phase=start");
    }
}

fn log_line(message: &str) {
    let Some(log) = LOG.get() else {
        return;
    };
    if let Ok(mut file) = log.lock() {
        let tick = unsafe { GetTickCount64() };
        let pid = unsafe { GetCurrentProcessId() };
        let _ = writeln!(file, "tick_ms={tick} pid={pid} {message}");
        let _ = file.flush();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn Stage0Version() -> u32 {
    ABI
}

#[unsafe(no_mangle)]
pub extern "C" fn Stage0Lang() -> u32 {
    ADAPTER_LANG_RUST
}

#[unsafe(no_mangle)]
pub extern "C" fn Stage0SetMarker(marker: u32) -> u32 {
    let previous = MARKER.swap(marker, Ordering::Relaxed);
    log_line(&format!(
        "adapter phase=set_marker value={marker} previous={previous}"
    ));
    previous
}

#[unsafe(no_mangle)]
pub extern "C" fn Stage0Marker() -> u32 {
    MARKER.load(Ordering::Relaxed)
}

#[unsafe(no_mangle)]
pub extern "C" fn Stage0ObserveWindow(state: u32) -> u32 {
    MINIMIZED.store(state, Ordering::Relaxed);
    state
}

#[unsafe(no_mangle)]
pub extern "C" fn Stage0Snapshot() -> u32 {
    MINIMIZED.load(Ordering::Relaxed)
}

#[unsafe(no_mangle)]
pub extern "C" fn Stage0Init(hwnd: *mut c_void) -> u32 {
    let hwnd_val = hwnd as usize;
    INIT.call_once(|| {
        init_log();
        log_line(&format!(
            "adapter phase=init lang=rust hwnd=0x{hwnd_val:x} protocol={PROTOCOL} abi={ABI}"
        ));
        let (tx, rx) = mpsc::sync_channel(64);

        thread::spawn(move || run_pipe_server(hwnd_val, rx));
        thread::spawn(move || poll_window_state(hwnd_val, tx));
    });
    0
}

fn new_session_id() -> u32 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_nanos() as u32)
        .unwrap_or(1);
    let counter = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed) + 1;
    let id = nanos ^ (unsafe { GetCurrentProcessId() } << 16) ^ counter;
    if id == 0 { 1 } else { id }
}

fn run_pipe_server(hwnd: usize, rx: mpsc::Receiver<u32>) {
    let pid = unsafe { GetCurrentProcessId() };
    let name = format!(r"\\.\pipe\lineage2-stage0-{pid}");
    let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();

    let sd = r"D:P(A;;GA;;;OW)(A;;GA;;;SY)";
    let sd_w: Vec<u16> = sd.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sec_desc: *mut c_void = ptr::null_mut();
    let sd_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sd_w.as_ptr(),
            1,
            &mut sec_desc,
            ptr::null_mut(),
        )
    };
    if sd_ok == 0 {
        let err = unsafe { GetLastError() };
        log_line(&format!(
            "adapter phase=pipe_failed reason=security_descriptor win32={err}"
        ));
        return;
    }

    let mut sa = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: sec_desc,
        b_inherit_handle: 0,
    };

    let mut pipe: *mut c_void = ptr::null_mut();
    let mut last_err = 0u32;
    for _ in 0..MAX_PIPE_CREATE_ATTEMPTS {
        pipe = unsafe {
            CreateNamedPipeW(
                name_w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                4 | 2 | 1 | 8, // PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS
                1,
                4096,
                4096,
                0,
                &mut sa as *mut _ as *mut c_void,
            )
        };
        if pipe as isize != -1 {
            break;
        }
        last_err = unsafe { GetLastError() };
        thread::sleep(Duration::from_millis(100));
    }
    unsafe {
        LocalFree(sec_desc);
    }
    if pipe.is_null() || pipe as isize == -1 {
        log_line(&format!(
            "adapter phase=pipe_failed reason=create_pipe win32={last_err}"
        ));
        return;
    }
    log_line(&format!("adapter phase=pipe_ready lang=rust name={name}"));

    loop {
        loop {
            let res = unsafe { ConnectNamedPipe(pipe, ptr::null_mut()) };
            let err = unsafe { GetLastError() };
            if res != 0 || err == 535 {
                // ERROR_PIPE_CONNECTED
                break;
            }
            if err == 232 {
                // ERROR_NO_DATA
                unsafe { DisconnectNamedPipe(pipe) };
            }
            thread::sleep(Duration::from_millis(10));
        }

        // События, произошедшие до подключения, в новую сессию не переносятся.
        while rx.try_recv().is_ok() {}
        let session = new_session_id();
        let mut sequence = 0u32;
        let mut handshake_done = false;
        log_line(&format!("adapter phase=pipe_connected session={session:08x}"));

        loop {
            if handshake_done {
                let mut write_ok = true;
                loop {
                    match rx.try_recv() {
                        Ok(state) => {
                            sequence += 1;
                            if !write_msg(pipe, WINDOW_EVENT, sequence, state) {
                                write_ok = false;
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if !write_ok {
                    break;
                }
            }

            let mut buf = [0u8; 16];
            let mut bytes_read = 0u32;
            let res = unsafe {
                ReadFile(
                    pipe,
                    buf.as_mut_ptr() as *mut c_void,
                    16,
                    &mut bytes_read,
                    ptr::null_mut(),
                )
            };

            if res == 0 {
                let err = unsafe { GetLastError() };
                if err == 232 {
                    // ERROR_NO_DATA
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                if err == 234 {
                    // ERROR_MORE_DATA
                    log_line("adapter phase=frame_oversize");
                } else {
                    log_line(&format!("adapter phase=read_failed win32={err}"));
                }
                break;
            }
            if bytes_read != 16 {
                log_line(&format!("adapter phase=frame_size actual={bytes_read}"));
                break;
            }

            let ver = u32::from_le_bytes(buf[0..4].try_into().unwrap());
            let kind = u32::from_le_bytes(buf[4..8].try_into().unwrap());
            let id = u32::from_le_bytes(buf[8..12].try_into().unwrap());
            let value = u32::from_le_bytes(buf[12..16].try_into().unwrap());

            if ver != PROTOCOL || (!handshake_done && kind != HELLO) {
                write_msg(pipe, ERROR_REPLY, id, 12);
                continue;
            }

            if kind == HELLO {
                handshake_done = true;
                while rx.try_recv().is_ok() {}
                write_msg(pipe, RESPONSE, id, pid);
            } else if kind == SNAPSHOT {
                write_msg(pipe, RESPONSE, id, MARKER.load(Ordering::Relaxed));
            } else if kind == WINDOW_STATE {
                write_msg(pipe, RESPONSE, id, MINIMIZED.load(Ordering::Relaxed));
            } else if kind == SESSION_INFO {
                write_msg(pipe, RESPONSE, id, session);
            } else if kind == VERSION_INFO {
                write_msg(pipe, RESPONSE, id, (PROTOCOL << 16) | ABI);
            } else if kind == ADAPTER_INFO {
                write_msg(pipe, RESPONSE, id, ADAPTER_LANG_RUST);
            } else if kind == SET_MARKER {
                let previous = MARKER.swap(value, Ordering::Relaxed);
                if !update_window_title(hwnd) {
                    MARKER.store(previous, Ordering::Relaxed);
                    write_msg(pipe, ERROR_REPLY, id, 3);
                    continue;
                }
                log_line(&format!(
                    "adapter phase=marker_applied value={value} previous={previous}"
                ));
                write_msg(pipe, RESPONSE, id, value);
            } else if kind == HOLD_REQUEST {
                let hold_ms = value.clamp(1, MAX_HOLD_MS);
                log_line(&format!("adapter phase=hold_begin id={id} ms={hold_ms}"));
                thread::sleep(Duration::from_millis(hold_ms as u64));
                log_line(&format!("adapter phase=hold_end id={id}"));
                write_msg(pipe, RESPONSE, id, hold_ms);
            } else {
                write_msg(pipe, ERROR_REPLY, id, 13);
            }
        }

        unsafe { DisconnectNamedPipe(pipe) };
        while rx.try_recv().is_ok() {}
        log_line(&format!("adapter phase=pipe_disconnected session={session:08x}"));
    }
}

fn write_msg(pipe: *mut c_void, kind: u32, id: u32, value: u32) -> bool {
    let mut data = [0u8; 16];
    data[0..4].copy_from_slice(&PROTOCOL.to_le_bytes());
    data[4..8].copy_from_slice(&kind.to_le_bytes());
    data[8..12].copy_from_slice(&id.to_le_bytes());
    data[12..16].copy_from_slice(&value.to_le_bytes());
    let mut written = 0u32;
    let result = unsafe {
        WriteFile(
            pipe,
            data.as_ptr() as *const c_void,
            16,
            &mut written,
            ptr::null_mut(),
        )
    };
    if result == 0 || written != 16 {
        // В неблокирующем режиме WriteFile для переполненного буфера
        // возвращает успех с нулевым числом записанных байт.
        let err = unsafe { GetLastError() };
        log_line(&format!(
            "adapter phase=write_failed kind={kind} id={id} written={written} win32={err}"
        ));
        return false;
    }
    true
}

fn update_window_title(hwnd: usize) -> bool {
    let m = MARKER.load(Ordering::Relaxed);
    let pid = unsafe { GetCurrentProcessId() };
    let title = if m == 0 {
        format!("PID {pid} | Marker cleared")
    } else {
        format!("PID {pid} | Marker {m}")
    };
    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let start = Instant::now();
    let ok = unsafe { SetWindowTextW(hwnd as *mut c_void, title_w.as_ptr()) } != 0;
    let elapsed_us = start.elapsed().as_micros();
    if !ok {
        let err = unsafe { GetLastError() };
        log_line(&format!(
            "adapter phase=window_title_failed value={m} elapsed_us={elapsed_us} win32={err} title={title:?}"
        ));
        return false;
    }
    log_line(&format!(
        "adapter phase=window_title value={m} elapsed_us={elapsed_us} title={title:?}"
    ));
    true
}

fn poll_window_state(hwnd: usize, tx: SyncSender<u32>) {
    let initial = unsafe { IsIconic(hwnd as *mut c_void) };
    let mut last_state = if initial != 0 { 1u32 } else { 0u32 };
    MINIMIZED.store(last_state, Ordering::Relaxed);
    log_line(&format!("adapter phase=window_initial minimized={last_state}"));

    loop {
        thread::sleep(Duration::from_millis(50));
        let is_iconic = unsafe { IsIconic(hwnd as *mut c_void) };
        let state = if is_iconic != 0 { 1 } else { 0 };
        if state != last_state {
            last_state = state;
            MINIMIZED.store(state, Ordering::Relaxed);
            log_line(&format!("adapter phase=window_state minimized={state}"));
            match tx.try_send(state) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    log_line(&format!("adapter phase=event_dropped minimized={state}"));
                }
                Err(TrySendError::Disconnected(_)) => return,
            }
        }
    }
}
