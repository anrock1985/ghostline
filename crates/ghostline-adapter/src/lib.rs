//! Client-side DLL adapter implementing the `ghostline` v1 Named Pipe server (`magic = 0x2501`).

use ghostline_proto::{
    ABI_VERSION, CAP_VISIBLE_MARKER, CAP_WINDOW_EVENTS, ErrorCode, FrameHeader, MAX_FRAME_LEN,
    Message, PROTOCOL_VERSION, pipe_name_for_pid,
};
use std::ffi::c_void;
use std::sync::{Mutex, Once};

#[cfg(windows)]
mod win {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::ptr::{null, null_mut};
    use std::sync::OnceLock;
    use std::thread;
    use std::time::Duration;

    const PIPE_ACCESS_DUPLEX: u32 = 3;
    const PIPE_TYPE_MESSAGE: u32 = 4;
    const PIPE_READMODE_MESSAGE: u32 = 2;
    const PIPE_NOWAIT: u32 = 1;
    const INVALID_HANDLE_VALUE: isize = -1;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const ERROR_PIPE_LISTENING: u32 = 536;
    const ERROR_NO_DATA: u32 = 232;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateNamedPipeW(
            name: *const u16,
            open_mode: u32,
            pipe_mode: u32,
            max_instances: u32,
            out_buffer_size: u32,
            in_buffer_size: u32,
            default_time_out: u32,
            security_attributes: *mut c_void,
        ) -> isize;
        fn ConnectNamedPipe(pipe: isize, overlapped: *mut c_void) -> i32;
        fn DisconnectNamedPipe(pipe: isize) -> i32;
        fn ReadFile(
            file: isize,
            buffer: *mut u8,
            bytes_to_read: u32,
            bytes_read: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn WriteFile(
            file: isize,
            buffer: *const u8,
            bytes_to_write: u32,
            bytes_written: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn GetCurrentProcessId() -> u32;
        fn GetLastError() -> u32;
        fn GetTickCount64() -> u64;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn IsIconic(hwnd: *mut c_void) -> i32;
        fn GetForegroundWindow() -> *mut c_void;
        fn SetWindowTextW(hwnd: *mut c_void, text: *const u16) -> i32;
        fn GetWindowTextW(hwnd: *mut c_void, text: *mut u16, max_count: i32) -> i32;
    }

    static LOG_PATH: OnceLock<String> = OnceLock::new();

    fn log_line(msg: &str) {
        let path = LOG_PATH.get_or_init(|| {
            let pid = unsafe { GetCurrentProcessId() };
            let temp = std::env::var("TEMP").unwrap_or_else(|_| ".".to_owned());
            format!(r"{temp}\ghostline-adapter-{pid}.log")
        });
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
            let tick = unsafe { GetTickCount64() };
            let _ = writeln!(f, "[{tick}] {msg}");
        }
    }

    fn utf16z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn write_frame(pipe: isize, msg: &Message, seq: u32) -> bool {
        let Ok(bytes) = msg.encode_frame(0, seq) else {
            return false;
        };
        let mut written = 0_u32;
        let ok = unsafe {
            WriteFile(
                pipe,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut written,
                null_mut(),
            )
        };
        ok != 0 && written as usize == bytes.len()
    }

    struct SessionState {
        generation: u32,
        session_id: u32,
        event_seq: u32,
        marker: u32,
        minimized: bool,
        focused: bool,
        original_title: String,
    }

    pub fn spawn_server(hwnd_val: usize) {
        thread::spawn(move || {
            let pid = unsafe { GetCurrentProcessId() };
            let pipe_str = pipe_name_for_pid(pid);
            let pipe_w = utf16z(&pipe_str);

            let hwnd = hwnd_val as *mut c_void;
            let mut title_buf = [0_u16; 256];
            let title_len = unsafe { GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32) };
            let original_title = if title_len > 0 {
                String::from_utf16_lossy(&title_buf[..title_len as usize])
            } else {
                format!("PID {pid}")
            };

            let pipe = unsafe {
                CreateNamedPipeW(
                    pipe_w.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT,
                    1,
                    MAX_FRAME_LEN as u32,
                    MAX_FRAME_LEN as u32,
                    0,
                    null_mut(),
                )
            };
            if pipe == INVALID_HANDLE_VALUE {
                let err = unsafe { GetLastError() };
                log_line(&format!("CreateNamedPipeW failed err={err} pipe={pipe_str}"));
                return;
            }
            log_line(&format!(
                "started pipe={pipe_str} protocol={PROTOCOL_VERSION} abi={ABI_VERSION} hwnd=0x{hwnd_val:x}"
            ));

            let mut state = SessionState {
                generation: 0,
                session_id: 0,
                event_seq: 0,
                marker: 0,
                minimized: unsafe { IsIconic(hwnd) != 0 },
                focused: unsafe { GetForegroundWindow() == hwnd },
                original_title,
            };

            let mut connected = false;
            let mut buf = vec![0_u8; MAX_FRAME_LEN];

            loop {
                if !connected {
                    let rc = unsafe { ConnectNamedPipe(pipe, null_mut()) };
                    let err = unsafe { GetLastError() };
                    if rc != 0 || err == ERROR_PIPE_CONNECTED {
                        connected = true;
                        state.generation = state.generation.wrapping_add(1);
                        let tick = unsafe { GetTickCount64() } as u32;
                        state.session_id = (pid.rotate_left(7) ^ tick ^ state.generation).max(1);
                        state.event_seq = 0;
                        log_line(&format!(
                            "client connected generation={} session={:08x}",
                            state.generation, state.session_id
                        ));
                    } else if err != ERROR_PIPE_LISTENING {
                        thread::sleep(Duration::from_millis(10));
                    } else {
                        thread::sleep(Duration::from_millis(10));
                    }
                    continue;
                }

                // Publish window state changes on the active connection.
                let min_now = unsafe { IsIconic(hwnd) != 0 };
                let foc_now = unsafe { GetForegroundWindow() == hwnd };
                if min_now != state.minimized || foc_now != state.focused {
                    state.minimized = min_now;
                    state.focused = foc_now;
                    state.event_seq = state.event_seq.wrapping_add(1);
                    let evt = Message::WindowEvent {
                        tick_ms: unsafe { GetTickCount64() },
                        minimized: min_now,
                        focused: foc_now,
                    };
                    if !write_frame(pipe, &evt, state.event_seq) {
                        unsafe { DisconnectNamedPipe(pipe) };
                        connected = false;
                        continue;
                    }
                }

                // Non-blocking read of incoming request frames.
                let mut read = 0_u32;
                let ok = unsafe {
                    ReadFile(
                        pipe,
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                        &mut read,
                        null_mut(),
                    )
                };
                if ok == 0 {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_NO_DATA {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    log_line(&format!("client disconnected read_err={err}"));
                    unsafe { DisconnectNamedPipe(pipe) };
                    connected = false;
                    continue;
                }

                let frame_slice = &buf[..read as usize];
                match Message::decode_frame(frame_slice) {
                    Ok((header, msg)) => {
                        if !handle_message(pipe, pid, hwnd, &mut state, header, msg) {
                            unsafe { DisconnectNamedPipe(pipe) };
                            connected = false;
                        }
                    }
                    Err(err) => {
                        let reply = Message::Error {
                            error_code: err.error_code() as u32,
                            related_seq: 0,
                            message: err.to_string(),
                        };
                        let _ = write_frame(pipe, &reply, 0);
                    }
                }
            }
        });
    }

    fn handle_message(
        pipe: isize,
        pid: u32,
        hwnd: *mut c_void,
        state: &mut SessionState,
        header: FrameHeader,
        msg: Message,
    ) -> bool {
        let reply = match msg {
            Message::Hello { .. } => Message::HelloAck {
                protocol: PROTOCOL_VERSION,
                abi: ABI_VERSION,
                capabilities: CAP_WINDOW_EVENTS | CAP_VISIBLE_MARKER,
                host_pid: pid,
                generation: state.generation,
                session_id: state.session_id,
                hwnd: hwnd as usize as u64,
            },
            Message::Ping { client_tick_ms } => Message::Pong {
                client_tick_ms,
                bridge_tick_ms: unsafe { GetTickCount64() },
            },
            Message::SetMarker { marker } => {
                state.marker = marker;
                let title = if marker == 0 {
                    state.original_title.clone()
                } else {
                    format!("PID {pid} | Marker {marker}")
                };
                let title_w = utf16z(&title);
                let applied = u32::from(unsafe { SetWindowTextW(hwnd, title_w.as_ptr()) != 0 });
                Message::SetMarkerAck { marker, applied }
            }
            Message::Snapshot => Message::SnapshotAck {
                marker: state.marker,
                minimized: u32::from(state.minimized),
                focused: u32::from(state.focused),
                generation: state.generation,
                session_id: state.session_id,
            },
            Message::SendPacket { .. } => Message::Error {
                error_code: ErrorCode::CapabilityNotSupported as u32,
                related_seq: header.seq,
                message: "CAP_SEND_PACKET not yet attached for this build".to_owned(),
            },
            _ => Message::Error {
                error_code: ErrorCode::UnsupportedKind as u32,
                related_seq: header.seq,
                message: "unexpected request kind".to_owned(),
            },
        };
        write_frame(pipe, &reply, header.seq)
    }

    #[allow(dead_code)]
    fn _unused_close(h: isize) {
        let _ = unsafe { CloseHandle(h) };
        let _ = null::<u16>();
    }
}

static INIT: Once = Once::new();
static INITIALIZED_HWND: Mutex<usize> = Mutex::new(0);

#[unsafe(no_mangle)]
pub extern "C" fn GhostlineVersion() -> u32 {
    ((ABI_VERSION as u32) << 16) | (PROTOCOL_VERSION as u32)
}

#[unsafe(no_mangle)]
pub extern "C" fn GhostlineInit(hwnd: *mut c_void) -> u32 {
    let hwnd_val = hwnd as usize;
    INIT.call_once(|| {
        if let Ok(mut guard) = INITIALIZED_HWND.lock() {
            *guard = hwnd_val;
        }
        #[cfg(windows)]
        win::spawn_server(hwnd_val);
    });
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_packs_abi_and_protocol() {
        let v = GhostlineVersion();
        assert_eq!((v >> 16) as u16, ABI_VERSION);
        assert_eq!((v & 0xFFFF) as u16, PROTOCOL_VERSION);
    }
}
