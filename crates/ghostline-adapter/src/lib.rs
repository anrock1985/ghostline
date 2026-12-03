//! Client-side DLL adapter implementing the `ghostline` v1 Named Pipe server (`magic = 0x2501`).

use ghostline_proto::{ABI_VERSION, PROTOCOL_VERSION};
use std::ffi::c_void;
use std::sync::{Mutex, Once};

pub mod backend;
pub mod diag;
pub mod hook;

use backend::BackendMode;

#[cfg(windows)]
mod win {
    use super::*;
    use crate::backend::BackendMode;
    use ghostline_proto::{ErrorCode, FrameHeader, MAX_FRAME_LEN, Message, pipe_name_for_pid};
    use std::ptr::{null, null_mut};
    use std::thread;
    use std::time::Duration;

    const PIPE_ACCESS_DUPLEX: u32 = 3;
    const PIPE_TYPE_MESSAGE: u32 = 4;
    const PIPE_READMODE_MESSAGE: u32 = 2;
    const PIPE_NOWAIT: u32 = 1;
    const INVALID_HANDLE_VALUE: isize = -1;
    const ERROR_PIPE_CONNECTED: u32 = 535;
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

    /// Делегирует в общий диагностический лог `crate::diag` (единая точка).
    fn log_line(msg: &str) {
        crate::diag::log_line(msg);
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
        mode: BackendMode,
        bridge: Option<hook::runtime::EngineBridge>,
        /// Tick последней публикации диагностического снимка хуков в лог.
        last_debug_log_ms: u64,
        /// Печатались ли сведения об установке хука (один раз за процесс).
        install_notes_logged: bool,
        /// Tick установления текущего соединения — для длительности сессии.
        connected_ms: u64,
    }

    impl SessionState {
        /// Способности, которые адаптер реально предоставляет в этом состоянии.
        ///
        /// Игровые флаги появляются только когда хук действительно установлен
        /// (`INV-GL-09`, `03` §5.4): режим может быть `engine_packet`, но профиль
        /// не совпасть или база не определиться — тогда честно отдаём `none`.
        fn capabilities(&self) -> u32 {
            if self.bridge.is_some() {
                self.mode.capabilities()
            } else {
                backend::BackendMode::None.capabilities()
            }
        }
    }

    pub fn spawn_server(hwnd_val: usize, mode: BackendMode) {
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

            let (bridge, bridge_error) = install_bridge(mode);
            log_line(&format!(
                "backend mode={mode:?} code={} engine_hooks={} error={:?} log={}",
                mode.to_code(),
                bridge.is_some(),
                bridge_error,
                crate::diag::log_path()
            ));

            let mut state = SessionState {
                generation: 0,
                session_id: 0,
                event_seq: 0,
                marker: 0,
                minimized: unsafe { IsIconic(hwnd) != 0 },
                focused: unsafe { GetForegroundWindow() == hwnd },
                original_title,
                mode,
                bridge,
                last_debug_log_ms: 0,
                install_notes_logged: false,
                connected_ms: 0,
            };

            let mut connected = false;
            let mut buf = vec![0_u8; MAX_FRAME_LEN];

            loop {
                // Пока решение не стабилизировано — периодический подробный
                // снимок счётчиков и сэмплов перехвата в лог, независимо от
                // того, подключён ли probe.
                log_hook_diagnostics(&mut state);

                if !connected {
                    let rc = unsafe { ConnectNamedPipe(pipe, null_mut()) };
                    let err = unsafe { GetLastError() };
                    if rc != 0 || err == ERROR_PIPE_CONNECTED {
                        connected = true;
                        state.generation = state.generation.wrapping_add(1);
                        let tick = unsafe { GetTickCount64() } as u32;
                        state.session_id = (pid.rotate_left(7) ^ tick ^ state.generation).max(1);
                        state.event_seq = 0;
                        state.connected_ms = unsafe { GetTickCount64() };
                        log_line(&format!(
                            "client connected generation={} session={:08x}",
                            state.generation, state.session_id
                        ));
                    } else {
                        // Не подключено или ошибка ожидания — короткая пауза и повтор.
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

                // Публикация накопленных наблюдений движка (PacketIn/PacketOut).
                if !publish_observed(pipe, &mut state) {
                    unsafe { DisconnectNamedPipe(pipe) };
                    connected = false;
                    continue;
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
                    let elapsed = unsafe { GetTickCount64() }.saturating_sub(state.connected_ms);
                    log_line(&format!(
                        "client disconnected read_err={err} session_ms={elapsed} \
                         (короткая сессия = probe оборвался сразу после подключения)"
                    ));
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
                capabilities: state.capabilities(),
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
            Message::SendPacket { pkt_flags, raw, .. } => {
                handle_send_packet(state, pkt_flags, raw, header.seq)
            }
            _ => Message::Error {
                error_code: ErrorCode::UnsupportedKind as u32,
                related_seq: header.seq,
                message: "unexpected request kind".to_owned(),
            },
        };
        write_frame(pipe, &reply, header.seq)
    }

    /// Периодически пишет подробный снимок диагностики перехвата в лог.
    ///
    /// Пока решение не стабилизировано, это позволяет видеть в логе адаптера
    /// счётчики вызовов, темп, последние аргументы и сэмплы заголовков пакетов,
    /// не подключаясь к Pipe. Пишется не чаще раза в секунду.
    fn log_hook_diagnostics(state: &mut SessionState) {
        let Some(bridge) = state.bridge.as_ref() else {
            return;
        };
        // Сведения об установке (база, трамплины, прологи) печатаются один раз.
        if !state.install_notes_logged {
            state.install_notes_logged = true;
            for line in bridge.install_notes().lines() {
                log_line(&format!("hooks: {line}"));
            }
        }
        let now = unsafe { GetTickCount64() };
        if now.saturating_sub(state.last_debug_log_ms) < 1000 {
            return;
        }
        state.last_debug_log_ms = now;
        let snapshot = bridge.debug_snapshot();
        for line in snapshot.lines() {
            log_line(&format!("hooks: {line}"));
        }
    }

    /// Собирает и отправляет часть накопленных наблюдений движка.
    ///
    /// Возвращает `false`, если канал оборвался при записи. За один проход
    /// отправляется ограниченное число кадров, чтобы не вытеснить чтение
    /// запросов (backpressure, `03` §6.4).
    fn publish_observed(pipe: isize, state: &mut SessionState) -> bool {
        let Some(bridge) = state.bridge.as_ref() else {
            return true;
        };

        const MAX_PER_PASS: usize = 32;
        for packet in bridge.ring_in().drain(MAX_PER_PASS) {
            if !backend::fits_observed_frame(packet.raw.len()) {
                // Пакет длиннее кадра наблюдения — отбрасываем с явным счётчиком.
                bridge.record_lost(hook::debug::Direction::In);
                state.event_seq = state.event_seq.wrapping_add(1);
                continue;
            }
            state.event_seq = state.event_seq.wrapping_add(1);
            let msg = hook::packet::packet_in(packet.tick_ms, packet.raw, packet.pkt_flags);
            if !write_frame(pipe, &msg, state.event_seq) {
                return false;
            }
            bridge.record_published(hook::debug::Direction::In);
        }

        for packet in bridge.ring_out().drain(MAX_PER_PASS) {
            if !backend::fits_observed_frame(packet.raw.len()) {
                bridge.record_lost(hook::debug::Direction::Out);
                state.event_seq = state.event_seq.wrapping_add(1);
                continue;
            }
            state.event_seq = state.event_seq.wrapping_add(1);
            let msg = hook::packet::packet_out(packet.tick_ms, packet.raw, packet.pkt_flags);
            if !write_frame(pipe, &msg, state.event_seq) {
                return false;
            }
            bridge.record_published(hook::debug::Direction::Out);
        }

        true
    }

    /// Обрабатывает запрос `SendPacket`. На этапе A канал исходящей отправки
    /// ещё не подтверждён эхо-тестом (`03` §7.3), поэтому возвращаем понятную
    /// ошибку, а не рискуем вызвать движок.
    fn handle_send_packet(
        state: &SessionState,
        pkt_flags: u8,
        raw: Vec<u8>,
        seq: u32,
    ) -> Message {
        if state.bridge.is_none() {
            return Message::Error {
                error_code: ErrorCode::CapabilityNotSupported as u32,
                related_seq: seq,
                message: "CAP_SEND_PACKET not enabled (no engine backend)".to_owned(),
            };
        }
        let _ = (pkt_flags, raw);
        Message::Error {
            error_code: ErrorCode::CapabilityNotSupported as u32,
            related_seq: seq,
            message: "engine_packet: send path pending echo-test".to_owned(),
        }
    }

    /// Устанавливает бэкенд по режиму. Возвращает мост и текст ошибки, если
    /// установить не удалось (тогда бэкенд остаётся диагностическим).
    fn install_bridge(mode: BackendMode) -> (Option<hook::runtime::EngineBridge>, Option<String>) {
        if !mode.hooks_engine() {
            return (None, None);
        }
        match hook::runtime::EngineBridge::install() {
            Ok(bridge) => (Some(bridge), None),
            Err(err) => (None, Some(err.to_string())),
        }
    }

    #[allow(dead_code)]
    fn _unused_close(h: isize) {
        let _ = unsafe { CloseHandle(h) };
        let _ = null::<u16>();
    }
}

static INIT: Once = Once::new();
static INITIALIZED_HWND: Mutex<usize> = Mutex::new(0);

/// Режим бэкенда, переданный лоадером через [`GhostlineSetBackend`] до
/// [`GhostlineInit`] (`03` §3.3). Значение `NO_BACKEND_SET` означает «API не
/// вызывался» — тогда используется отладочный fallback `GHOSTLINE_BACKEND`.
static REQUESTED_BACKEND: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(NO_BACKEND_SET);

/// Сентинел «режим не задан через API».
const NO_BACKEND_SET: u32 = u32::MAX;

/// Возвращает выбранный режим бэкенда: значение от API, иначе из окружения.
/// На не-Windows не вызывается (сервер не стартует), но остаётся проверяемым.
#[cfg_attr(not(windows), allow(dead_code))]
fn chosen_backend_mode() -> BackendMode {
    let requested = REQUESTED_BACKEND.load(std::sync::atomic::Ordering::SeqCst);
    if requested == NO_BACKEND_SET {
        BackendMode::from_env()
    } else {
        BackendMode::from_code(requested)
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn GhostlineVersion() -> u32 {
    ((ABI_VERSION as u32) << 16) | (PROTOCOL_VERSION as u32)
}

/// Задаёт режим бэкенда до [`GhostlineInit`] (`03` §3.3).
///
/// Вызывается лоадером в целевом процессе. Код режима — общий контракт
/// `ghostline_proto::BACKEND_MODE_*`. Неизвестный код — безопасный отказ:
/// сохраняем `none` и возвращаем `4` (профиль/режим не поддержан).
///
/// Возврат: `0` — принято, `4` — неизвестный режим (включён `none`).
#[unsafe(no_mangle)]
pub extern "C" fn GhostlineSetBackend(mode: u32) -> u32 {
    let recognized = BackendMode::from_code(mode).to_code() == mode;
    REQUESTED_BACKEND.store(mode, std::sync::atomic::Ordering::SeqCst);
    if recognized { 0 } else { 4 }
}

/// Задаёт каталог диагностического лога до [`GhostlineInit`].
///
/// Вызывается лоадером в целевом процессе. Каталог — это папка `logs` рядом с
/// комплектом; адаптер пишет туда `ghostline-adapter-<pid>.log`. Если каталог не
/// передан, лог по-прежнему пишется в `%TEMP%` (обратная совместимость и ручной
/// запуск). Возврат: `0` — принято (в том числе пустой путь: остаётся `%TEMP%`).
#[unsafe(no_mangle)]
pub extern "C" fn GhostlineSetLogDir(dir: *const c_void) -> u32 {
    if dir.is_null() {
        return 0;
    }
    // Лоадер передаёт строку в кодировке UTF-16 (см. loader_x86.c).
    let mut len = 0_usize;
    unsafe {
        let wide = dir as *const u16;
        while *wide.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(wide, len);
        let text = String::from_utf16_lossy(slice);
        diag::set_log_dir(&text);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn GhostlineInit(hwnd: *mut c_void) -> u32 {
    let hwnd_val = hwnd as usize;
    INIT.call_once(|| {
        if let Ok(mut guard) = INITIALIZED_HWND.lock() {
            *guard = hwnd_val;
        }
        #[cfg(windows)]
        win::spawn_server(hwnd_val, chosen_backend_mode());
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

    #[test]
    fn set_backend_accepts_known_codes_and_rejects_unknown() {
        let previous = REQUESTED_BACKEND.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(GhostlineSetBackend(ghostline_proto::BACKEND_MODE_ENGINE_PACKET), 0);
        assert_eq!(chosen_backend_mode(), BackendMode::EnginePacket);
        assert_eq!(GhostlineSetBackend(0xDEAD), 4);
        assert_eq!(chosen_backend_mode(), BackendMode::None);
        REQUESTED_BACKEND.store(previous, std::sync::atomic::Ordering::SeqCst);
    }
}
