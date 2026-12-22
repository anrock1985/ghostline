//! Client-side DLL adapter implementing the `ghostline` v1 Named Pipe server (`magic = 0x2501`).

use ghostline_proto::{ABI_VERSION, PROTOCOL_VERSION, SessionPhase};
use std::ffi::c_void;
use std::sync::Mutex;

pub mod backend;
pub mod diag;
pub mod hook;

use backend::BackendMode;

#[cfg(windows)]
mod win {
    use super::*;
    use crate::backend::BackendMode;
    use ghostline_proto::{
        ErrorCode, FrameHeader, FrameKind, MAX_FRAME_LEN, Message, SessionPhase, StreamKind,
        pipe_name_for_pid,
    };
    use std::ptr::{null, null_mut};
    use std::thread;
    use std::time::Duration;

    const PIPE_ACCESS_DUPLEX: u32 = 3;
    const PIPE_TYPE_MESSAGE: u32 = 4;
    const PIPE_READMODE_MESSAGE: u32 = 2;
    const PIPE_WAIT: u32 = 0;
    const INVALID_HANDLE_VALUE: isize = -1;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const ERROR_IO_PENDING: u32 = 997;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 258;
    const INFINITE: u32 = 0xFFFF_FFFF;

    /// `OVERLAPPED` в раскладке Win32: одинакова для x86 и x64.
    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: isize,
    }

    use std::sync::atomic::{AtomicU64, Ordering};

    static PIPE_READS: AtomicU64 = AtomicU64::new(0);
    static PIPE_READ_WAITS: AtomicU64 = AtomicU64::new(0);
    static PIPE_READ_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
    static PIPE_READ_ERRORS: AtomicU64 = AtomicU64::new(0);
    static PIPE_WRITES: AtomicU64 = AtomicU64::new(0);
    static PIPE_WRITE_WAITS: AtomicU64 = AtomicU64::new(0);
    static PIPE_WRITE_ERRORS: AtomicU64 = AtomicU64::new(0);
    static PIPE_CONNECT_WAITS: AtomicU64 = AtomicU64::new(0);

    fn pipe_snapshot() -> String {
        format!(
            "reads={} read_waits={} timeouts={} read_errors={} writes={} write_waits={} \
             write_errors={} connect_waits={}",
            PIPE_READS.load(Ordering::Relaxed),
            PIPE_READ_WAITS.load(Ordering::Relaxed),
            PIPE_READ_TIMEOUTS.load(Ordering::Relaxed),
            PIPE_READ_ERRORS.load(Ordering::Relaxed),
            PIPE_WRITES.load(Ordering::Relaxed),
            PIPE_WRITE_WAITS.load(Ordering::Relaxed),
            PIPE_WRITE_ERRORS.load(Ordering::Relaxed),
            PIPE_CONNECT_WAITS.load(Ordering::Relaxed)
        )
    }

    // Security constants
    const SECURITY_DESCRIPTOR_REVISION: u8 = 1;
    const DACL_REVISION: u8 = 1;
    const GENERIC_READ: u32 = 0x80000000;
    const GENERIC_WRITE: u32 = 0x40000000;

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
        fn CreateEventW(
            event_attributes: *mut c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> isize;
        fn ResetEvent(event: isize) -> i32;
        fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
        fn GetOverlappedResult(
            file: isize,
            overlapped: *mut Overlapped,
            transferred: *mut u32,
            wait: i32,
        ) -> i32;
        fn CancelIoEx(file: isize, overlapped: *mut Overlapped) -> i32;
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
        fn LocalAlloc(u_flags: u32, size: usize) -> *mut c_void;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn IsIconic(hwnd: *mut c_void) -> i32;
        fn GetForegroundWindow() -> *mut c_void;
        fn SetWindowTextW(hwnd: *mut c_void, text: *const u16) -> i32;
        fn GetWindowTextW(hwnd: *mut c_void, text: *mut u16, max_count: i32) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn InitializeSecurityDescriptor(security_descriptor: *mut c_void, revision: u32) -> i32;
        fn SetSecurityDescriptorDacl(
            security_descriptor: *mut c_void,
            dacl_present: i32,
            dacl: *mut c_void,
            dacl_defaulted: i32,
        ) -> i32;
        fn AllocateAndInitializeSid(
            identifier_authority: *const SID_IDENTIFIER_AUTHORITY,
            sub_authority_count: u8,
            sub_authority_0: u32,
            sub_authority_1: u32,
            sub_authority_2: u32,
            sub_authority_3: u32,
            sub_authority_4: u32,
            sub_authority_5: u32,
            sub_authority_6: u32,
            sub_authority_7: u32,
            sid: *mut *mut c_void,
        ) -> i32;
        fn FreeSid(sid: *mut c_void) -> i32;
        fn InitializeAcl(acl: *mut c_void, acl_length: u32, acl_revision: u32) -> i32;
        fn AddAccessAllowedAce(
            acl: *mut c_void,
            ace_revision: u32,
            access_mask: u32,
            sid: *mut c_void,
        ) -> i32;
    }

    #[repr(C)]
    struct SID_IDENTIFIER_AUTHORITY {
        value: [u8; 6],
    }

    #[repr(C)]
    struct SECURITY_ATTRIBUTES {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    /// Делегирует в общий диагностический лог `crate::diag` (единая точка).
    fn log_line(msg: &str) {
        crate::diag::log_line(msg);
    }

    fn utf16z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Создаёт SECURITY_ATTRIBUTES с DACL, разрешающим Everyone GENERIC_READ | GENERIC_WRITE
    unsafe fn create_pipe_security_attributes() -> *mut SECURITY_ATTRIBUTES {
        unsafe {
            // Выделяем память для SECURITY_ATTRIBUTES
            let sa = LocalAlloc(0x40, std::mem::size_of::<SECURITY_ATTRIBUTES>())
                as *mut SECURITY_ATTRIBUTES; // LMEM_ZEROINIT = 0x40
            if sa.is_null() {
                return null_mut();
            }
            (*sa).n_length = std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32;
            (*sa).b_inherit_handle = 0;

            // Выделяем память для SECURITY_DESCRIPTOR
            let sd_size = std::mem::size_of::<u64>() * 4; // выравненный буфер для SECURITY_DESCRIPTOR
            let sd = LocalAlloc(0x40, sd_size);
            if sd.is_null() {
                LocalFree(sa as *mut c_void);
                return null_mut();
            }
            (*sa).lp_security_descriptor = sd;

            // Инициализируем SECURITY_DESCRIPTOR
            if InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION as u32) == 0 {
                LocalFree(sd);
                LocalFree(sa as *mut c_void);
                return null_mut();
            }

            // Создаём SID для Everyone (S-1-1-0)
            let mut everyone_sid: *mut c_void = null_mut();
            let auth = SID_IDENTIFIER_AUTHORITY {
                value: [0, 0, 0, 0, 0, 1],
            }; // SECURITY_WORLD_SID_AUTHORITY
            if AllocateAndInitializeSid(
                &auth,
                1,
                0, // SECURITY_WORLD_RID
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut everyone_sid,
            ) == 0
            {
                LocalFree(sd);
                LocalFree(sa as *mut c_void);
                return null_mut();
            }

            // Вычисляем размер ACL: sizeof(ACL) + sizeof(ACE) + GetLengthSid(sid)
            // ACE = ACCESS_ALLOWED_ACE (8 bytes) + SID
            // Упростим: выделим достаточно большой буфер
            let acl_size = 1024;
            let acl = LocalAlloc(0x40, acl_size);
            if acl.is_null() {
                FreeSid(everyone_sid);
                LocalFree(sd);
                LocalFree(sa as *mut c_void);
                return null_mut();
            }

            // Инициализируем ACL
            if InitializeAcl(acl, acl_size as u32, DACL_REVISION as u32) == 0 {
                FreeSid(everyone_sid);
                LocalFree(acl);
                LocalFree(sd);
                LocalFree(sa as *mut c_void);
                return null_mut();
            }

            // Добавляем ACE: Everyone -> GENERIC_READ | GENERIC_WRITE
            let access_mask = GENERIC_READ | GENERIC_WRITE;
            if AddAccessAllowedAce(acl, DACL_REVISION as u32, access_mask, everyone_sid) == 0 {
                FreeSid(everyone_sid);
                LocalFree(acl);
                LocalFree(sd);
                LocalFree(sa as *mut c_void);
                return null_mut();
            }

            // Устанавливаем DACL в Security Descriptor
            if SetSecurityDescriptorDacl(sd, 1, acl, 0) == 0 {
                FreeSid(everyone_sid);
                LocalFree(acl);
                LocalFree(sd);
                LocalFree(sa as *mut c_void);
                return null_mut();
            }

            // Освобождаем SID (уже скопирован в ACL)
            FreeSid(everyone_sid);

            sa
        }
    }

    fn write_frame(pipe: isize, msg: &Message, seq: u32) -> bool {
        let Ok(bytes) = msg.encode_frame(0, seq) else {
            return false;
        };
        write_all_overlapped(pipe, &bytes)
    }

    /// Пишет весь буфер через `OVERLAPPED` и собственное событие.
    ///
    /// Канал создан с `FILE_FLAG_OVERLAPPED`, поэтому синхронный `WriteFile`
    /// на нём недопустим. Запись идёт из потока канала, а не из детура, и не
    /// блокирует игровые потоки; ожидающее чтение при этом остаётся активным.
    fn write_all_overlapped(pipe: isize, bytes: &[u8]) -> bool {
        let event = unsafe { CreateEventW(null_mut(), 0, 0, null()) };
        if event == 0 {
            PIPE_WRITE_ERRORS.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let mut overlapped: Overlapped = unsafe { std::mem::zeroed() };
        overlapped.h_event = event;
        unsafe { ResetEvent(event) };
        let mut written = 0_u32;
        let rc = unsafe {
            WriteFile(
                pipe,
                bytes.as_ptr(),
                bytes.len().min(u32::MAX as usize) as u32,
                &mut written,
                &mut overlapped as *mut Overlapped as *mut c_void,
            )
        };
        let mut ok = rc != 0;
        if !ok {
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                PIPE_WRITE_WAITS.fetch_add(1, Ordering::Relaxed);
                if unsafe { WaitForSingleObject(event, INFINITE) } == WAIT_OBJECT_0 {
                    ok =
                        unsafe { GetOverlappedResult(pipe, &mut overlapped, &mut written, 0) } != 0;
                }
            }
        }
        unsafe { CloseHandle(event) };
        // Канал в режиме сообщений: частичная запись разорвала бы кадр,
        // поэтому успех — только полная длина.
        if ok && written as usize == bytes.len() {
            PIPE_WRITES.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            PIPE_WRITE_ERRORS.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// Ожидает подключение к каналу через `OVERLAPPED`.
    fn connect_pipe(pipe: isize) -> bool {
        let event = unsafe { CreateEventW(null_mut(), 0, 0, null()) };
        if event == 0 {
            return false;
        }
        let mut overlapped: Overlapped = unsafe { std::mem::zeroed() };
        overlapped.h_event = event;
        let rc =
            unsafe { ConnectNamedPipe(pipe, &mut overlapped as *mut Overlapped as *mut c_void) };
        let mut ok = rc != 0;
        if !ok {
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_CONNECTED {
                ok = true;
            } else if err == ERROR_IO_PENDING {
                PIPE_CONNECT_WAITS.fetch_add(1, Ordering::Relaxed);
                if unsafe { WaitForSingleObject(event, INFINITE) } == WAIT_OBJECT_0 {
                    let mut transferred = 0_u32;
                    ok = unsafe { GetOverlappedResult(pipe, &mut overlapped, &mut transferred, 0) }
                        != 0;
                }
            }
        }
        unsafe { CloseHandle(event) };
        ok
    }

    enum ReadStart {
        Pending,
        Ready(u32),
        Failed(u32),
    }

    /// Ставит асинхронное чтение очередного кадра.
    fn post_read(pipe: isize, buf: &mut [u8], overlapped: &mut Overlapped) -> ReadStart {
        unsafe { ResetEvent(overlapped.h_event) };
        let mut read = 0_u32;
        let rc = unsafe {
            ReadFile(
                pipe,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read,
                overlapped as *mut Overlapped as *mut c_void,
            )
        };
        if rc != 0 {
            PIPE_READS.fetch_add(1, Ordering::Relaxed);
            return ReadStart::Ready(read);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            PIPE_READ_WAITS.fetch_add(1, Ordering::Relaxed);
            ReadStart::Pending
        } else {
            PIPE_READ_ERRORS.fetch_add(1, Ordering::Relaxed);
            ReadStart::Failed(err)
        }
    }

    struct SessionState {
        generation: u32,
        session_id: u32,
        event_seq: u32,
        marker: u32,
        minimized: bool,
        focused: bool,
        original_title: String,
        bridge: Option<hook::runtime::EngineBridge>,
        /// Tick последней публикации диагностического снимка хуков в лог.
        last_debug_log_ms: u64,
        /// Печатались ли сведения об установке хука (один раз за процесс).
        install_notes_logged: bool,
        /// Tick установления текущего соединения — для длительности сессии.
        connected_ms: u64,
        /// Стадии сессии по наблюдаемым кадрам (`S2-IF-03/04`).
        tracker: hook::session::SessionTracker,
        /// Последнее увиденное поколение авторизационного соединения
        /// (`S2-ER-09`): новое поколение — повторный вход, и запомненная
        /// стадия мира к нему не относится.
        auth_generation: u64,
        /// Запрошена остановка адаптера (команда `Stop` из pipe): после
        /// ответа `StopAck` serve-цикл завершится и хуки будут сняты.
        stop_requested: bool,
    }

    impl SessionState {
        /// Способности, которые адаптер реально предоставляет в этом состоянии.
        ///
        /// Игровые флаги появляются только когда хук действительно установлен
        /// (`INV-GL-09`, `03` §5.4): режим может быть `engine_packet`, но профиль
        /// не совпасть или база не определиться — тогда честно отдаём `none`.
        fn capabilities(&self) -> u32 {
            match &self.bridge {
                Some(bridge) => backend::capabilities_for(bridge.installed_hooks()),
                None => backend::BackendMode::None.capabilities(),
            }
        }
    }

    /// Запускает сервер: сначала **синхронно** создаёт канал (чтобы неудача
    /// создания была видна вызывающему, шаг 8.4 плана 12), затем поднимает
    /// поток обслуживания. Возврат: `Ok(())` — сервер запущен, `Err(code)` —
    /// определённая причина отказа.
    pub fn spawn_server(hwnd_val: usize, mode: BackendMode) -> Result<(), u32> {
        let pid = unsafe { GetCurrentProcessId() };
        let pipe_str = pipe_name_for_pid(pid);
        let pipe_w = utf16z(&pipe_str);

        // Создаём SECURITY_ATTRIBUTES с DACL для Everyone (R/W)
        let sa = unsafe { create_pipe_security_attributes() };

        let pipe = unsafe {
            CreateNamedPipeW(
                pipe_w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                1,
                MAX_FRAME_LEN as u32,
                MAX_FRAME_LEN as u32,
                0,
                sa as *mut c_void,
            )
        };
        if pipe == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            log_line(&format!(
                "CreateNamedPipeW failed err={err} pipe={pipe_str}"
            ));
            // Освобождаем память security attributes при ошибке
            if !sa.is_null() {
                unsafe {
                    let sd = (*sa).lp_security_descriptor;
                    LocalFree(sd);
                    LocalFree(sa as *mut c_void);
                }
            }
            return Err(err);
        }
        log_line(&format!(
            "started pipe={pipe_str} version={} protocol={PROTOCOL_VERSION} abi={ABI_VERSION} hwnd=0x{hwnd_val:x}",
            env!("CARGO_PKG_VERSION")
        ));
        debug_assert_ne!(pipe, INVALID_HANDLE_VALUE);

        // Освобождаем security attributes после успешного создания пайпа
        if !sa.is_null() {
            unsafe {
                let sd = (*sa).lp_security_descriptor;
                LocalFree(sd);
                LocalFree(sa as *mut c_void);
            }
        }

        let hwnd = hwnd_val as *mut c_void;
        let mut title_buf = [0_u16; 256];
        let title_len =
            unsafe { GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32) };
        let original_title = if title_len > 0 {
            String::from_utf16_lossy(&title_buf[..title_len as usize])
        } else {
            format!("PID {pid}")
        };

        thread::spawn(move || {
            hook::runtime::register_own_thread();
            serve(pipe, pid, hwnd_val, original_title, mode);
        });
        Ok(())
    }

    /// Цикл обслуживания канала (в отдельном потоке).
    fn serve(pipe: isize, pid: u32, hwnd_val: usize, original_title: String, mode: BackendMode) {
        let hwnd = hwnd_val as *mut c_void;
        {
            let (bridge, bridge_error) = install_bridge(mode);
            log_line(&format!(
                "backend mode={mode:?} code={} engine_hooks={} error={:?} log={}",
                mode.to_code(),
                bridge.is_some(),
                bridge_error,
                crate::diag::log_path()
            ));

            // Точка входа в игровой поток для `SendPacket`: без неё канал
            // отправки не объявляется (`S2-IF-05/07`). Окно из attach может
            // оказаться заставкой, поэтому насос ставится на главное окно
            // процесса и поддерживается стражем.
            let send_pump = bridge.is_some() && hook::runtime::ensure_send_pump(hwnd_val);
            log_line(&format!("send_pump active={send_pump}"));

            let mut state = SessionState {
                generation: 0,
                session_id: 0,
                event_seq: 0,
                marker: 0,
                minimized: unsafe { IsIconic(hwnd) != 0 },
                focused: unsafe { GetForegroundWindow() == hwnd },
                original_title,
                bridge,
                last_debug_log_ms: 0,
                install_notes_logged: false,
                connected_ms: 0,
                tracker: hook::session::SessionTracker::new(hook::profile::PHASE_MARKERS),
                auth_generation: hook::runtime::auth_socket_generation(),
                stop_requested: false,
            };

            let mut connected = false;
            let mut buf = vec![0_u8; MAX_FRAME_LEN];
            // Событие завершения асинхронного чтения. Канал создан с
            // `FILE_FLAG_OVERLAPPED`, поэтому читатель не опрашивает
            // `PeekNamedPipe` и не блокирует запись ответа.
            let read_event = unsafe { CreateEventW(null_mut(), 0, 0, null()) };
            if read_event == 0 {
                log_line("serve: CreateEventW failed; channel loop stopped");
                return;
            }
            let mut read_overlapped: Overlapped = unsafe { std::mem::zeroed() };
            read_overlapped.h_event = read_event;
            let mut read_pending = false;

            loop {
                // Окно патча хуков: собственный поток адаптера не должен
                // аллоцировать, пока игровые потоки остановлены, иначе он может
                // встать на блокировке кучи, которую держит остановленный поток.
                hook::runtime::wait_while_frozen();

                // Команда остановки от клиента: снимаем хуки, закрываем канал и
                // завершаем serve-цикл, чтобы игровой клиент можно было
                // освободить без перезапуска.
                if state.stop_requested {
                    log_line("stop: completing current session and shutting down");
                    if connected {
                        cancel_pending_read(pipe, &mut read_overlapped, &mut read_pending);
                        end_session(&mut state, "stop_requested");
                        unsafe { DisconnectNamedPipe(pipe) };
                    }
                    hook::runtime::uninstall_send_pump();
                    if let Some(mut bridge) = state.bridge.take() {
                        bridge.uninstall();
                    }
                    log_line("stop: hooks uninstalled, serve loop exiting");
                    break;
                }

                // Периодический подробный снимок счётчиков и сэмплов перехвата —
                // только пока идёт подтверждённый сеанс (шаг 5.2 плана 12). После
                // конца сеанса подготовка и запись снимков прекращаются, а
                // компонент остаётся в процессе и ждёт нового подключения.
                if connected {
                    log_hook_diagnostics(&mut state);
                }

                if !connected {
                    if connect_pipe(pipe) {
                        connected = true;
                        read_pending = false;
                        state.generation = state.generation.wrapping_add(1);
                        let tick = unsafe { GetTickCount64() } as u32;
                        state.session_id = (pid.rotate_left(7) ^ tick ^ state.generation).max(1);
                        state.event_seq = 0;
                        // Стадию не сбрасываем: она описывает игровое
                        // соединение, а не подключение потребителя. После
                        // переподключения probe должен узнать текущую стадию,
                        // а не начать с `Disconnected` при живом мире.
                        state.connected_ms = unsafe { GetTickCount64() };
                        // Наблюдения нового поколения разрешены только после
                        // подключения: события, накопленные до него, помечены
                        // прежним (нулевым) поколением и будут отброшены
                        // (шаг 6.2 плана 12).
                        if let Some(bridge) = state.bridge.as_ref() {
                            bridge.set_epoch(state.generation as u64);
                        }
                        log_line(&format!(
                            "client connected generation={} session={:08x}",
                            state.generation, state.session_id
                        ));
                    } else {
                        // Не подключено или ошибка ожидания — короткая пауза и повтор.
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                }

                // Асинхронное чтение: один кадр на операцию. Пока запрос не
                // пришёл, поток публикует наблюдения и ждёт событие чтения.
                if !read_pending {
                    match post_read(pipe, &mut buf, &mut read_overlapped) {
                        ReadStart::Pending => read_pending = true,
                        ReadStart::Ready(0) => {
                            end_session(&mut state, "read_eof");
                            unsafe { DisconnectNamedPipe(pipe) };
                            connected = false;
                            continue;
                        }
                        ReadStart::Ready(read) => {
                            if !handle_read_frame(
                                pipe,
                                pid,
                                hwnd,
                                &mut state,
                                &buf[..read as usize],
                            ) {
                                end_session(&mut state, "write_failed");
                                cancel_pending_read(pipe, &mut read_overlapped, &mut read_pending);
                                unsafe { DisconnectNamedPipe(pipe) };
                                connected = false;
                            }
                            continue;
                        }
                        ReadStart::Failed(err) => {
                            end_session(&mut state, &format!("read_err={err}"));
                            unsafe { DisconnectNamedPipe(pipe) };
                            connected = false;
                            continue;
                        }
                    }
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
                        end_session(&mut state, "write_failed");
                        cancel_pending_read(pipe, &mut read_overlapped, &mut read_pending);
                        unsafe { DisconnectNamedPipe(pipe) };
                        connected = false;
                        continue;
                    }
                }

                // Публикация накопленных наблюдений движка (PacketIn/PacketOut).
                if !publish_observed(pipe, &mut state) {
                    end_session(&mut state, "write_failed");
                    cancel_pending_read(pipe, &mut read_overlapped, &mut read_pending);
                    unsafe { DisconnectNamedPipe(pipe) };
                    connected = false;
                    continue;
                }

                // Ждём завершение асинхронного чтения. Пауза 5 мс — это
                // cadence публикации наблюдений и проверки окна, а не опрос
                // канала: запрос обрабатывается сразу по событию чтения.
                if read_pending {
                    let wait = unsafe { WaitForSingleObject(read_event, 5) };
                    if wait == WAIT_OBJECT_0 {
                        let mut read = 0_u32;
                        let done = unsafe {
                            GetOverlappedResult(pipe, &mut read_overlapped, &mut read, 0)
                        };
                        read_pending = false;
                        if done == 0 {
                            let err = unsafe { GetLastError() };
                            end_session(&mut state, &format!("read_err={err}"));
                            unsafe { DisconnectNamedPipe(pipe) };
                            connected = false;
                        } else if read == 0 {
                            end_session(&mut state, "read_eof");
                            unsafe { DisconnectNamedPipe(pipe) };
                            connected = false;
                        } else if !handle_read_frame(
                            pipe,
                            pid,
                            hwnd,
                            &mut state,
                            &buf[..read as usize],
                        ) {
                            end_session(&mut state, "write_failed");
                            unsafe { DisconnectNamedPipe(pipe) };
                            connected = false;
                        }
                    } else if wait == WAIT_TIMEOUT {
                        PIPE_READ_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
                    } else {
                        end_session(&mut state, "read_wait_failed");
                        unsafe { DisconnectNamedPipe(pipe) };
                        connected = false;
                    }
                }
            }
        }
    }

    /// Снимает ожидающее чтение перед разрывом канала.
    fn cancel_pending_read(pipe: isize, overlapped: &mut Overlapped, pending: &mut bool) {
        if *pending {
            let rc = unsafe { CancelIoEx(pipe, overlapped) };
            if rc != 0 {
                // Дождаться завершения отменённой операции, чтобы не
                // переиспользовать `OVERLAPPED` и событие до её конца.
                unsafe { WaitForSingleObject(overlapped.h_event, INFINITE) };
                let mut transferred = 0_u32;
                unsafe { GetOverlappedResult(pipe, overlapped, &mut transferred, 0) };
            }
            *pending = false;
        }
    }

    /// Разбирает один запрос потребителя. Возвращает `false`, если канал
    /// нужно закрыть.
    fn handle_read_frame(
        pipe: isize,
        pid: u32,
        hwnd: *mut c_void,
        state: &mut SessionState,
        frame: &[u8],
    ) -> bool {
        match Message::decode_frame(frame) {
            Ok((header, msg)) => {
                // Кадр `Hello` открывает сессию потребителя: сразу после
                // `HelloAck` сообщаем текущую стадию, чтобы потребитель
                // не ждал первого пакета (`S2-IF-03`). Для нового
                // процесса это `Disconnected`, после переподключения —
                // фактическая стадия игрового соединения.
                let announce_phase = msg.kind() == FrameKind::Hello;
                if !handle_message(pipe, pid, hwnd, state, header, msg) {
                    return false;
                }
                if announce_phase {
                    state.event_seq = state.event_seq.wrapping_add(1);
                    let event = Message::SessionState {
                        tick_ms: unsafe { GetTickCount64() },
                        state: state.tracker.phase(),
                        reason_code: 0,
                    };
                    if !write_frame(pipe, &event, state.event_seq) {
                        return false;
                    }
                }
                true
            }
            Err(err) => {
                let reply = Message::Error {
                    error_code: err.error_code() as u32,
                    related_seq: 0,
                    message: err.to_string(),
                };
                let _ = write_frame(pipe, &reply, 0);
                true
            }
        }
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
            Message::SendPacket {
                stream,
                pkt_flags,
                raw,
                ..
            } => handle_send_packet(state, stream, pkt_flags, raw, header.seq),
            Message::ServerLogin {
                server_id,
                ip,
                port,
            } => handle_server_login(state, server_id, ip, port, header.seq),
            Message::AuthLogin {
                user,
                password,
                login_type,
            } => handle_auth_login(state, user, password, login_type, header.seq),
            Message::Stop { reason } => {
                log_line(&format!("stop requested by client: {reason}"));
                state.stop_requested = true;
                // Сначала досылаем уже снятые наблюдения, затем сообщаем
                // `Closing` и только после этого отвечаем `StopAck`: иначе
                // хвост очереди попал бы в потери, а `Closing` оказался бы не
                // последней стадией (`S2-IF-03`, прогон 0.1.194).
                if !flush_observed(pipe, state) {
                    return false;
                }
                if let Some(phase) = state.tracker.close() {
                    state.event_seq = state.event_seq.wrapping_add(1);
                    let event = Message::SessionState {
                        tick_ms: unsafe { GetTickCount64() },
                        state: phase,
                        reason_code: 0,
                    };
                    let _ = write_frame(pipe, &event, state.event_seq);
                }
                Message::StopAck { ok: true }
            }
            _ => Message::Error {
                error_code: ErrorCode::UnsupportedKind as u32,
                related_seq: header.seq,
                message: "unexpected request kind".to_owned(),
            },
        };
        write_frame(pipe, &reply, header.seq)
    }

    /// Фиксирует **одно** завершение активного сеанса и прекращает накопление
    /// диагностики этого сеанса (шаг 5.1–5.2 плана 12).
    ///
    /// Вызывается из всех выходов активной сессии (EOF, ошибка чтения, отказ
    /// записи). Остаток очереди наблюдений, принятый, но не отправленный в
    /// канал, учитывается как потерянный: он принадлежит завершённому сеансу и
    /// не должен «утечь» в следующее подключение задним числом (шаг 6.2).
    fn end_session(state: &mut SessionState, transport_reason: &str) {
        let elapsed = unsafe { GetTickCount64() }.saturating_sub(state.connected_ms);
        log_line(&format!(
            "session end generation={} session={:08x} session_ms={} reason={transport_reason}",
            state.generation, state.session_id, elapsed
        ));

        if let Some(bridge) = state.bridge.as_ref() {
            // Сначала забираем весь остаток текущего сеанса (он помечен тем же
            // поколением) и учитываем его как потерянный, затем помечаем конец
            // сеанса нулевым поколением: события, пришедшие до следующего
            // подключения, не припишутся новому наблюдателю (шаг 6.2 плана 12).
            let leftover_in = bridge.ring_in().drain(usize::MAX).len();
            let leftover_out = bridge.ring_out().drain(usize::MAX).len();
            bridge.set_epoch(0);
            for _ in 0..leftover_in {
                bridge.record_lost(hook::debug::Direction::In);
            }
            for _ in 0..leftover_out {
                bridge.record_lost(hook::debug::Direction::Out);
            }
            log_line(&format!(
                "session end drained remaining observations IN={leftover_in} OUT={leftover_out}"
            ));
        }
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
        log_line(&format!("hooks: pipe: {}", pipe_snapshot()));
    }

    /// Собирает и отправляет часть накопленных наблюдений движка.
    ///
    /// Возвращает `false`, если канал оборвался при записи. За один проход
    /// отправляется ограниченное число кадров, чтобы не вытеснить чтение
    /// запросов (backpressure, `03` §6.4).
    fn publish_observed(pipe: isize, state: &mut SessionState) -> bool {
        if state.bridge.is_none() {
            return true;
        }

        const MAX_PER_PASS: usize = 32;
        if !publish_direction(pipe, state, hook::debug::Direction::In, MAX_PER_PASS) {
            return false;
        }
        if !publish_direction(pipe, state, hook::debug::Direction::Out, MAX_PER_PASS) {
            return false;
        }

        true
    }

    /// Досылает **все** накопленные наблюдения перед штатным завершением.
    ///
    /// Обычный проход [`publish_observed`] ограничен пачкой, чтобы не вытеснять
    /// чтение запросов. На `Stop` это ограничение вредно: остаток очереди
    /// учитывался как потерянный (прогон 0.1.194: `drained remaining IN=5`).
    /// Здесь очередь опустошается до конца, но число проходов ограничено — при
    /// непрерывном потоке завершение не должно зависать; настоящий остаток
    /// учтёт [`end_session`].
    fn flush_observed(pipe: isize, state: &mut SessionState) -> bool {
        const MAX_PASSES: usize = 32;
        for _ in 0..MAX_PASSES {
            let pending = match state.bridge.as_ref() {
                Some(bridge) => !bridge.ring_in().is_empty() || !bridge.ring_out().is_empty(),
                None => return true,
            };
            if !pending {
                return true;
            }
            if !publish_observed(pipe, state) {
                return false;
            }
        }
        log_line("stop: observation flush limit reached, rest counted as lost");
        true
    }

    /// Публикует пачку одного направления и учитывает все три исхода (шаг 6.3).
    ///
    /// Возвращает `false`, если запись в канал оборвалась. При этом весь
    /// недоставленный остаток пачки — и запись с неизвестным результатом, и
    /// элементы, до которых код не дошёл, — учитывается как потерянный с
    /// раздельными счётчиками по направлениям ([`hook::events::account_publish`]).
    /// Повторная отправка не выполняется: пачка уже извлечена из очереди.
    fn publish_direction(
        pipe: isize,
        state: &mut SessionState,
        direction: hook::debug::Direction,
        max_per_pass: usize,
    ) -> bool {
        let Some(bridge) = state.bridge.as_ref() else {
            return true;
        };
        let ring = match direction {
            hook::debug::Direction::In => bridge.ring_in(),
            hook::debug::Direction::Out => bridge.ring_out(),
        };

        let batch = ring.drain(max_per_pass);
        let total = batch.len();
        let mut delivered = 0_usize;
        let mut write_failed = false;
        // Номер события ведём локально и пишем обратно один раз: так не нужно
        // заимствовать `state` изменяемо, пока живёт `bridge`.
        let mut seq = state.event_seq;

        // Новое поколение авторизационного соединения — повторный вход. Стадию
        // сбрасываем до разбора пачки: первый login-кадр нового сеанса должен
        // прийти уже в контексте `Login`, а не прежнего `InGame` (`S2-ER-09`).
        if direction == hook::debug::Direction::In {
            let generation = hook::runtime::auth_socket_generation();
            if generation != state.auth_generation {
                state.auth_generation = generation;
                if let Some(phase) = state.tracker.begin_new_login() {
                    // Время берём у первого кадра пачки: событие обязано идти
                    // перед ним и не «убегать» вперёд по `tick_ms`.
                    let tick_ms = batch
                        .first()
                        .map(|packet| packet.tick_ms)
                        .unwrap_or_else(|| unsafe { GetTickCount64() });
                    log_line(&format!(
                        "session state: {phase:?} (new auth generation={generation})"
                    ));
                    seq = seq.wrapping_add(1);
                    let event = Message::SessionState {
                        tick_ms,
                        state: phase,
                        reason_code: 0,
                    };
                    if !write_frame(pipe, &event, seq) {
                        write_failed = true;
                    }
                }
            }
        }

        for packet in batch {
            if write_failed {
                break;
            }
            if !backend::fits_observed_frame(packet.raw.len()) {
                // Пакет длиннее кадра наблюдения — отбрасываем с явным счётчиком.
                bridge.record_lost(direction);
                seq = seq.wrapping_add(1);
                continue;
            }
            // Стадия сессии идёт перед кадром, который её вызвал: потребитель
            // сначала узнаёт фазу, затем видит пакет уже в её контексте
            // (`S2-IF-03/12`).
            if direction == hook::debug::Direction::In
                && let Some(phase) = state.tracker.observe(packet.pkt_flags, &packet.raw)
            {
                // Кадр-виновник перехода пишем в журнал адаптера: по нему
                // калибруются маркеры стадий (`PHASE_MARKERS`) без сверки
                // с внешними часами. `t=` в дампе и `[tick]` здесь — одна
                // и та же шкала `GetTickCount64`.
                let opcode = match ghostline_proto::packet_opcode(&packet.raw) {
                    Some(value) => format!("{value:#04x}"),
                    None => "-".to_owned(),
                };
                log_line(&format!(
                    "session state: {phase:?} (stream={:?}, opcode={opcode}, len={})",
                    packet.stream(),
                    packet.raw.len()
                ));
                seq = seq.wrapping_add(1);
                let event = Message::SessionState {
                    tick_ms: packet.tick_ms,
                    state: phase,
                    reason_code: 0,
                };
                if !write_frame(pipe, &event, seq) {
                    write_failed = true;
                    break;
                }
            }
            seq = seq.wrapping_add(1);
            let msg = match direction {
                hook::debug::Direction::In => {
                    let stream = packet.stream();
                    hook::packet::packet_in_streamed(
                        packet.tick_ms,
                        packet.raw,
                        packet.pkt_flags,
                        stream,
                    )
                }
                hook::debug::Direction::Out => {
                    hook::packet::packet_out(packet.tick_ms, packet.raw, packet.pkt_flags)
                }
            };
            if !write_frame(pipe, &msg, seq) {
                write_failed = true;
                break;
            }
            bridge.record_published(direction);
            delivered += 1;
        }

        state.event_seq = seq;

        if write_failed {
            let accounting = hook::events::account_publish(total, delivered, true);
            for _ in 0..accounting.lost() {
                bridge.record_lost(direction);
            }
            log_line(&format!(
                "publish {:?} aborted: dequeued={} delivered={} failed_unknown={} not_attempted={}",
                direction,
                total,
                accounting.delivered,
                accounting.failed_unknown,
                accounting.not_attempted
            ));
            return false;
        }
        true
    }

    /// Обрабатывает запрос `SendPacket`: проверяет кадр и ставит его в очередь
    /// игрового потока. Отправка выполняется только из игрового потока в
    /// подменённой `WndProc` (`INV-GL-11`, `03` §7.4).
    ///
    /// `stream` выбирает соединение и стадию: `Login` разрешён только на стадии
    /// входа и уходит через `CAuthSocket::Send`, `Game` — только в мире через
    /// `CClientSocket::Send` (`§2.4.3`).
    fn handle_send_packet(
        state: &SessionState,
        stream: StreamKind,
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
        // `engine_packet` отправляет только открытые байты: иначе они ушли бы
        // повторно зашифрованными и клиент разошёлся бы по протоколу.
        if pkt_flags & ghostline_proto::PKT_DECRYPTED == 0 {
            return Message::Error {
                error_code: ErrorCode::InvalidPayload as u32,
                related_seq: seq,
                message: "engine_packet: SendPacket requires PKT_DECRYPTED".to_owned(),
            };
        }
        // Поток определяется флагом `PKT_AUTH_STREAM`, а `stream` лишь дублирует
        // его: расхождение отправило бы кадр не в то соединение.
        let auth_flag = pkt_flags & ghostline_proto::PKT_AUTH_STREAM != 0;
        let auth_stream = match stream {
            StreamKind::Login => true,
            StreamKind::Game => false,
            StreamKind::Unknown => {
                return Message::Error {
                    error_code: ErrorCode::InvalidPayload as u32,
                    related_seq: seq,
                    message: "engine_packet: SendPacket has unknown stream".to_owned(),
                };
            }
        };
        if auth_flag != auth_stream {
            return Message::Error {
                error_code: ErrorCode::InvalidPayload as u32,
                related_seq: seq,
                message: "engine_packet: SendPacket stream and PKT_AUTH_STREAM disagree".to_owned(),
            };
        }
        if let Err(err) = hook::packet::validate_client_send(&raw) {
            return Message::Error {
                error_code: ErrorCode::InvalidPayload as u32,
                related_seq: seq,
                message: format!("engine_packet: invalid SendPacket frame: {err:?}"),
            };
        }
        // Стадия обязана совпасть с соединением (`§2.4.3`): login-кадр до
        // выбора персонажа, игровой — только в мире. Иначе кадр ушёл бы в ещё
        // не выбранный или уже закрытый сокет.
        let phase = state.tracker.phase();
        let opcode = ghostline_proto::packet_opcode(&raw);
        let expected_phase = if auth_stream {
            SessionPhase::Login
        } else {
            SessionPhase::InGame
        };
        // Кадры входа в мир и создания персонажа проходят без `world_ready`,
        // иначе автовход и создание упираются в собственный гейт:
        // `EnterWorld` нужен до появления первого кадра мира, а
        // `NewCharacter`/`CharCreate` — ещё на выборе персонажа. Порядок
        // жёсткий: `CharacterSelected 0x0d`, `NewCharacter 0x0e` и
        // `CharCreate 0x0b` — только после списка персонажей
        // (`CharSelectionInfo 0x13`) на стадии `CharSelect`, `0xD0 0x0008` и
        // `0x03` — уже после `CharSelected`.
        let gate = evaluate_send_gate(
            auth_stream,
            phase,
            opcode,
            state.tracker.world_ready(),
            state.tracker.char_list_ready(),
        );
        if gate != SendGate::Allowed {
            let message = match gate {
                SendGate::WrongStage => format!(
                    "engine_packet: SendPacket({stream:?}) requires {expected_phase:?}, current is {phase:?}"
                ),
                SendGate::CharacterListNotReady => {
                    log_line("send_packet: rejected, character list has not arrived yet");
                    "engine_packet: SendPacket(Game) waits for CharSelectionInfo before the entry command"
                        .to_owned()
                }
                SendGate::EntryNotAllowed => {
                    log_line(
                        "send_packet: rejected, entry command is not allowed in the current stage",
                    );
                    format!(
                        "engine_packet: SendPacket(Game) entry command is not allowed in {phase:?}"
                    )
                }
                SendGate::StoreNotReady => {
                    log_line("send_packet: rejected, character has not entered the world yet");
                    "engine_packet: SendPacket(Game) waits for the character to enter the world"
                        .to_owned()
                }
                SendGate::Allowed => unreachable!("allowed gate is handled above"),
            };
            return Message::Error {
                error_code: ErrorCode::SessionNotReady as u32,
                related_seq: seq,
                message,
            };
        }
        let path_ready = if auth_stream {
            hook::runtime::login_send_path_ready()
        } else {
            hook::runtime::send_path_ready()
        };
        if !path_ready {
            return Message::Error {
                error_code: ErrorCode::CapabilityNotSupported as u32,
                related_seq: seq,
                message: "engine_packet: send path not installed (no game thread pump or Send)"
                    .to_owned(),
            };
        }
        // Контекст объекта сокета снимается с живого кадра. Если его ещё нет,
        // подтверждать постановку нельзя: drain не найдёт, куда отправлять.
        let context_ready = if auth_stream {
            hook::runtime::auth_context_ready()
        } else {
            hook::runtime::client_context_ready()
        };
        if !context_ready {
            return Message::Error {
                error_code: ErrorCode::SessionNotReady as u32,
                related_seq: seq,
                message: format!(
                    "engine_packet: {} context is not captured yet",
                    if auth_stream {
                        "CAuthSocket"
                    } else {
                        "CClientSocket"
                    }
                ),
            };
        }
        if !hook::runtime::enqueue_send_command(stream, raw) {
            return Message::Error {
                error_code: ErrorCode::SendQueueFull as u32,
                related_seq: seq,
                message: "engine_packet: send queue is full".to_owned(),
            };
        }
        Message::SendPacketAck {
            status: 0,
            bridge_tick_ms: unsafe { GetTickCount64() },
        }
    }

    /// Обрабатывает запрос `ServerLogin`: проверяет стадию и ставит вызов
    /// клиентского `RequestServerLogin` в очередь игрового потока.
    ///
    /// Кадр `0x02` собирает сам клиент, поэтому здесь нет ни `raw`, ни проверки
    /// длины: значения `serverId`/`ip`/`port` берутся из расшифрованного
    /// `ServerList` и передаются в `L2ParamStack`.
    fn handle_server_login(
        state: &SessionState,
        server_id: u32,
        ip: u32,
        port: u32,
        seq: u32,
    ) -> Message {
        if state.bridge.is_none() {
            return Message::Error {
                error_code: ErrorCode::CapabilityNotSupported as u32,
                related_seq: seq,
                message: "CAP_SEND_PACKET not enabled (no engine backend)".to_owned(),
            };
        }
        let phase = state.tracker.phase();
        if phase != SessionPhase::Login {
            return Message::Error {
                error_code: ErrorCode::SessionNotReady as u32,
                related_seq: seq,
                message: format!("ServerLogin requires Login, current is {phase:?}"),
            };
        }
        match hook::runtime::request_server_login(server_id, ip, port) {
            Ok(()) => Message::ServerLoginAck { status: 0 },
            Err(reason) => Message::Error {
                error_code: ErrorCode::SessionNotReady as u32,
                related_seq: seq,
                message: format!("ServerLogin: {reason}"),
            },
        }
    }

    /// Обрабатывает запрос `AuthLogin`: проверяет стадию и ставит вызов
    /// клиентского `RequestAuthLogin` в очередь игрового потока.
    ///
    /// Кадр `0x00` собирает сам клиент: метод копирует реквизиты из UTF-16,
    /// разрешает имя auth-сервера, открывает соединение и запускает GameGuard.
    /// Стадия до первого auth-пакета — `Disconnected`, поэтому обе стадии
    /// входа допустимы.
    fn handle_auth_login(
        state: &SessionState,
        user: String,
        password: String,
        login_type: u32,
        seq: u32,
    ) -> Message {
        if state.bridge.is_none() {
            return Message::Error {
                error_code: ErrorCode::CapabilityNotSupported as u32,
                related_seq: seq,
                message: "CAP_SEND_PACKET not enabled (no engine backend)".to_owned(),
            };
        }
        let phase = state.tracker.phase();
        if !matches!(phase, SessionPhase::Disconnected | SessionPhase::Login) {
            return Message::Error {
                error_code: ErrorCode::SessionNotReady as u32,
                related_seq: seq,
                message: format!("AuthLogin requires Disconnected or Login, current is {phase:?}"),
            };
        }
        match hook::runtime::request_auth_login(&user, &password, login_type) {
            Ok(()) => Message::AuthLoginAck { status: 0 },
            Err(reason) => Message::Error {
                error_code: ErrorCode::SessionNotReady as u32,
                related_seq: seq,
                message: format!("AuthLogin: {reason}"),
            },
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

/// Снимок **фактически работающего** экземпляра адаптера: заполняется при
/// успешном запуске сервера, читается при повторной инициализации
/// (шаг 8.3 плана 12). `None` — сервер ещё не запускался.
static RUNNING_ADAPTER: Mutex<Option<RunningAdapter>> = Mutex::new(None);

/// Снимок фактически работающего экземпляра адаптера для проверки совместимости
/// при повторной инициализации (шаг 8.3 плана 12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunningAdapter {
    /// Фактический режим бэкенда уже работающего сервера.
    pub mode: BackendMode,
    /// Версия протокола действующего экземпляра.
    pub protocol: u16,
    /// Версия ABI действующего экземпляра.
    pub abi: u16,
}

/// Решение о повторной инициализации при уже работающем сервере (шаг 8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReinitsDecision {
    /// Первый запуск — инициализируем.
    FirstRun,
    /// Экземпляр совместим, режим совпал — второй сервер не нужен.
    Compatible,
    /// Уже работает экземпляр с другим фактическим режимом.
    ModeMismatch,
    /// Действующий экземпляр несовместим по протоколу или ABI.
    VersionMismatch,
}

/// Решает, можно ли повторно инициализировать сервер (переносимо, тестируется
/// на хосте, шаг 8.3 плана 12).
///
/// Совпадения имени DLL и хеша файла на диске недостаточно: сверяем фактический
/// режим и версии **действующего** экземпляра с запрошенными.
pub fn decide_reinit(
    running: Option<RunningAdapter>,
    requested_mode: BackendMode,
    requested_protocol: u16,
    requested_abi: u16,
) -> ReinitsDecision {
    let Some(adapter) = running else {
        return ReinitsDecision::FirstRun;
    };
    if adapter.protocol != requested_protocol || adapter.abi != requested_abi {
        return ReinitsDecision::VersionMismatch;
    }
    if adapter.mode != requested_mode {
        return ReinitsDecision::ModeMismatch;
    }
    ReinitsDecision::Compatible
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
/// релизом; адаптер пишет туда `ghostline-adapter-<pid>.log`. Если каталог не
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
        #[cfg(windows)]
        crate::hook::debug_logger::set_debug_log_dir(&text);
    }
    0
}

/// Устанавливает конфигурацию дебаг-логгера (включение/уровень).
/// Вызывается лоадером ДО GhostlineInit. Аргумент: packed DWORD (low 16 bits = enabled 0/1, high 16 bits = level 0..4).
/// Возврат: `0` — принято.
#[unsafe(no_mangle)]
pub extern "C" fn GhostlineSetDebug(packed: u32) -> u32 {
    #[cfg(windows)]
    {
        use crate::hook::debug_logger::{DebugConfig, LogLevel};
        let enabled = (packed & 0xFFFF) != 0;
        let level = match (packed >> 16) & 0xFFFF {
            0 => LogLevel::Trace,
            1 => LogLevel::Debug,
            2 => LogLevel::Info,
            3 => LogLevel::Warn,
            4 => LogLevel::Error,
            _ => LogLevel::Debug,
        };
        crate::hook::debug_logger::set_debug_config(DebugConfig { enabled, level });
    }
    #[cfg(not(windows))]
    let _ = packed;
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn GhostlineInit(hwnd: *mut c_void) -> u32 {
    let hwnd_val = hwnd as usize;
    if let Ok(mut guard) = INITIALIZED_HWND.lock() {
        *guard = hwnd_val;
    }

    let requested_mode = chosen_backend_mode();

    // Готовность связываем с действующим сервером (шаг 8.4 плана 12): повторный
    // запрос не поднимает второй сервер. Перед этим сверяем фактический режим и
    // версии работающего экземпляра с запрошенными (шаг 8.3): совпадения имени
    // файла и хеша на диске недостаточно.
    let running = RUNNING_ADAPTER.lock().ok().and_then(|guard| *guard);
    match decide_reinit(running, requested_mode, PROTOCOL_VERSION, ABI_VERSION) {
        ReinitsDecision::ModeMismatch => {
            diag::log_line(&format!(
                "init refused: уже работает экземпляр в режиме {:?}, запрошен {requested_mode:?}",
                running.map(|r| r.mode)
            ));
            return INIT_REFUSED_MODE;
        }
        ReinitsDecision::VersionMismatch => {
            diag::log_line(&format!(
                "init refused: несовместимая версия работающего экземпляра {running:?}"
            ));
            return INIT_REFUSED_VERSION;
        }
        ReinitsDecision::Compatible => {
            diag::log_line("init: совместимый экземпляр уже работает, второй сервер не создаётся");
            return InitOutcome::AlreadyReady.as_code();
        }
        ReinitsDecision::FirstRun => {}
    }

    #[cfg(windows)]
    {
        let outcome = init_once(|| win::spawn_server(hwnd_val, requested_mode));
        if matches!(outcome, InitOutcome::Ready)
            && let Ok(mut guard) = RUNNING_ADAPTER.lock()
        {
            *guard = Some(RunningAdapter {
                mode: requested_mode,
                protocol: PROTOCOL_VERSION,
                abi: ABI_VERSION,
            });
        }
        outcome.as_code()
    }
    #[cfg(not(windows))]
    {
        0
    }
}

/// Код отказа повторной инициализации при конфликте фактического режима
/// (шаг 8.3 плана 12). Отказ безопасный — второй сервер не создаётся.
pub const INIT_REFUSED_MODE: u32 = 4;
/// Код отказа повторной инициализации при несовместимой версии действующего
/// экземпляра (шаг 8.3 плана 12).
pub const INIT_REFUSED_VERSION: u32 = 6;

/// Доказанный режим действующего экземпляра адаптера в этом процессе.
///
/// `None` — сервер ещё не создавался, режим не подтверждён. Иначе — режим,
/// зафиксированный при успешном запуске сервера (шаг 8.3 плана 12: печатаем
/// доказанный режим, а не запрошенный аргумент).
pub fn running_adapter_mode() -> Option<BackendMode> {
    RUNNING_ADAPTER
        .lock()
        .ok()
        .and_then(|guard| guard.map(|r| r.mode))
}

/// Доказанный фактический режим действующего сервера через границу процесса.
///
/// Возврат: код режима (`ghostline_proto::BACKEND_MODE_*`) либо
/// [`NO_BACKEND_SET`], если сервер ещё не создавался — режим не подтверждён.
/// Лоадер печатает именно это значение после `GhostlineInit` (шаг 8.3 плана 12:
/// печатаем доказанный режим, а не аргумент запуска).
#[unsafe(no_mangle)]
pub extern "C" fn GhostlineRunningMode() -> u32 {
    match running_adapter_mode() {
        Some(mode) => mode.to_code(),
        None => NO_BACKEND_SET,
    }
}

/// Исход `GhostlineInit`: определённое состояние готовности (шаг 8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitOutcome {
    /// Сервер запущен (канал создан, поток обслуживания поднят).
    Ready,
    /// Запрос повторён при уже работающем сервере: второй сервер не создаётся.
    AlreadyReady,
    /// Создание сервера не удалось; код — причина (например, ошибка канала).
    Failed(u32),
}

impl InitOutcome {
    /// Код, возвращаемый через границу процесса.
    ///
    /// `0` — готовность (в том числе подтверждённая повторным запросом):
    /// действующий сервер есть, вызывающему не нужно поднимать второй.
    /// Ненулевое значение — неудача создания с причиной (шаг 8.4).
    pub fn as_code(self) -> u32 {
        match self {
            Self::Ready | Self::AlreadyReady => 0,
            Self::Failed(code) => code.max(1),
        }
    }
}

/// Переносимый переход готовности: по предыдущему состоянию и результату
/// попытки создания выдаёт определённый исход. Тестируется на хосте.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn classify_init(already_ready: bool, spawn_result: Result<(), u32>) -> InitOutcome {
    if already_ready {
        return InitOutcome::AlreadyReady;
    }
    match spawn_result {
        Ok(()) => InitOutcome::Ready,
        Err(code) => InitOutcome::Failed(code),
    }
}

/// Состояние готовности сервера: `0` — не инициализирован, `1` — готов.
#[cfg_attr(not(windows), allow(dead_code))]
static SERVER_READY: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Пытается инициализировать сервер ровно один раз, возвращая определённый исход.
#[cfg(windows)]
fn init_once(spawn: impl FnOnce() -> Result<(), u32>) -> InitOutcome {
    use std::sync::atomic::Ordering;
    if SERVER_READY.load(Ordering::SeqCst) == 1 {
        return InitOutcome::AlreadyReady;
    }
    let outcome = classify_init(false, spawn());
    if matches!(outcome, InitOutcome::Ready) {
        SERVER_READY.store(1, Ordering::SeqCst);
    }
    outcome
}

/// Решение гейта `SendPacket` по стадии и готовности сессии.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendGate {
    /// Отправка допустима.
    Allowed,
    /// Стадия не соответствует потоку.
    WrongStage,
    /// Кадр входа пришёл до `CharSelectionInfo`.
    CharacterListNotReady,
    /// Кадр входа пришёл не на той стадии.
    EntryNotAllowed,
    /// Игровой кадр пришёл до загрузки персонажа в мир.
    StoreNotReady,
}

/// Проверяет, можно ли отправить кадр в текущем состоянии сессии.
///
/// Обычный игровой кадр требует `InGame` и первого кадра мира. Кадры входа
/// (`CharacterSelected`, `0xD0 0x0008`, `EnterWorld`) и создания персонажа
/// (`NewCharacter`, `CharCreate`) — исключение: они и создают мир или
/// персонажа, поэтому проходят раньше `world_ready`, но строго по порядку —
/// после списка персонажей и на своей стадии.
#[cfg_attr(not(windows), allow(dead_code))]
fn evaluate_send_gate(
    auth_stream: bool,
    phase: SessionPhase,
    opcode: Option<u8>,
    world_ready: bool,
    char_list_ready: bool,
) -> SendGate {
    if auth_stream {
        return if phase == SessionPhase::Login {
            SendGate::Allowed
        } else {
            SendGate::WrongStage
        };
    }
    if world_ready {
        return if phase == SessionPhase::InGame {
            SendGate::Allowed
        } else {
            SendGate::WrongStage
        };
    }
    let char_select_opcode = matches!(opcode, Some(0x0d | 0x0b | 0x0e));
    let enter_world_opcode = matches!(opcode, Some(0xd0 | 0x03));
    if char_select_opcode || enter_world_opcode {
        if !char_list_ready {
            return SendGate::CharacterListNotReady;
        }
        return match (opcode, phase) {
            (Some(0x0d | 0x0b | 0x0e), SessionPhase::CharSelect) => SendGate::Allowed,
            (Some(0xd0 | 0x03), SessionPhase::InGame) => SendGate::Allowed,
            _ => SendGate::EntryNotAllowed,
        };
    }
    SendGate::StoreNotReady
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_gate_allows_entry_frames_without_world_ready() {
        // Login: только после установленного auth-соединения.
        assert_eq!(
            evaluate_send_gate(true, SessionPhase::Login, Some(0x05), false, false),
            SendGate::Allowed
        );
        assert_eq!(
            evaluate_send_gate(true, SessionPhase::CharSelect, Some(0x05), false, false),
            SendGate::WrongStage
        );
        // До списка персонажей слот неизвестен.
        assert_eq!(
            evaluate_send_gate(false, SessionPhase::CharSelect, Some(0x0d), false, false),
            SendGate::CharacterListNotReady
        );
        // CharacterSelected допустим только в CharSelect и после списка.
        assert_eq!(
            evaluate_send_gate(false, SessionPhase::CharSelect, Some(0x0d), false, true),
            SendGate::Allowed
        );
        assert_eq!(
            evaluate_send_gate(false, SessionPhase::InGame, Some(0x0d), false, true),
            SendGate::EntryNotAllowed
        );
        // Создание персонажа на CharSelect после списка: запрос таблицы
        // классов `NewCharacter` и кадр `CharCreate` проходят до мира.
        for opcode in [0x0e, 0x0b] {
            assert_eq!(
                evaluate_send_gate(false, SessionPhase::CharSelect, Some(opcode), false, false),
                SendGate::CharacterListNotReady
            );
            assert_eq!(
                evaluate_send_gate(false, SessionPhase::CharSelect, Some(opcode), false, true),
                SendGate::Allowed
            );
            assert_eq!(
                evaluate_send_gate(false, SessionPhase::InGame, Some(opcode), false, true),
                SendGate::EntryNotAllowed
            );
        }
        // 0xD0 и EnterWorld — уже после CharSelected, но до кадра мира.
        assert_eq!(
            evaluate_send_gate(false, SessionPhase::InGame, Some(0xd0), false, true),
            SendGate::Allowed
        );
        assert_eq!(
            evaluate_send_gate(false, SessionPhase::InGame, Some(0x03), false, true),
            SendGate::Allowed
        );
        // Обычная игровая команда до мира отклоняется.
        assert_eq!(
            evaluate_send_gate(false, SessionPhase::InGame, Some(0x38), false, true),
            SendGate::StoreNotReady
        );
        // После кадра мира допустима любая игровая команда.
        assert_eq!(
            evaluate_send_gate(false, SessionPhase::InGame, Some(0x38), true, true),
            SendGate::Allowed
        );
    }

    #[test]
    fn char_templates_keep_char_select_and_allow_create_frame() {
        // Регрессия 0.1.314: после `CharTemplates` (0x17) на экране выбора
        // стадия не должна становиться `InGame`, иначе гейт отклоняет
        // `CharCreate` (0x0b) как команду входа в мире.
        let mut tracker = hook::session::SessionTracker::new(hook::profile::PHASE_MARKERS);
        let _ = tracker.observe(
            ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
            &[3, 0, 0x00],
        );
        let _ = tracker.observe(ghostline_proto::PKT_DECRYPTED, &[3, 0, 0x00]);
        let _ = tracker.observe(ghostline_proto::PKT_DECRYPTED, &[3, 0, 0x13]);
        assert!(tracker.char_list_ready());
        assert_eq!(
            tracker.observe(ghostline_proto::PKT_DECRYPTED, &[3, 0, 0x17]),
            None
        );
        assert_eq!(tracker.phase(), SessionPhase::CharSelect);
        assert!(tracker.char_list_ready());
        assert_eq!(
            evaluate_send_gate(
                false,
                tracker.phase(),
                Some(0x0b),
                tracker.world_ready(),
                tracker.char_list_ready(),
            ),
            SendGate::Allowed
        );
    }

    #[test]
    fn version_packs_abi_and_protocol() {
        let v = GhostlineVersion();
        assert_eq!((v >> 16) as u16, ABI_VERSION);
        assert_eq!((v & 0xFFFF) as u16, PROTOCOL_VERSION);
    }

    #[test]
    fn set_backend_accepts_known_codes_and_rejects_unknown() {
        let previous = REQUESTED_BACKEND.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            GhostlineSetBackend(ghostline_proto::BACKEND_MODE_ENGINE_PACKET),
            0
        );
        assert_eq!(chosen_backend_mode(), BackendMode::EnginePacket);
        assert_eq!(GhostlineSetBackend(0xDEAD), 4);
        assert_eq!(chosen_backend_mode(), BackendMode::None);
        REQUESTED_BACKEND.store(previous, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn init_outcome_reports_ready_failed_and_repeat() {
        // Успешная готовность.
        assert_eq!(classify_init(false, Ok(())), InitOutcome::Ready);
        assert_eq!(InitOutcome::Ready.as_code(), 0);
        // Ресурс создания недоступен — определённая причина, ненулевой код.
        assert_eq!(classify_init(false, Err(6)), InitOutcome::Failed(6));
        assert_eq!(InitOutcome::Failed(6).as_code(), 6);
        // Повтор при действующем сервере не поднимает второй.
        assert_eq!(classify_init(true, Ok(())), InitOutcome::AlreadyReady);
        assert_eq!(InitOutcome::AlreadyReady.as_code(), 0);
        // Нулевая причина отказа всё равно даёт ненулевой код возврата.
        assert_eq!(InitOutcome::Failed(0).as_code(), 1);
    }

    #[test]
    fn reinit_refuses_when_running_instance_differs() {
        // Шаг 8.3 плана 12: уже загруженный экземпляр — сверяем фактический
        // режим и версии, а не имя/хеш файла на диске.
        let compatible = RunningAdapter {
            mode: BackendMode::EnginePacket,
            protocol: PROTOCOL_VERSION,
            abi: ABI_VERSION,
        };
        assert_eq!(
            decide_reinit(
                Some(compatible),
                BackendMode::EnginePacket,
                PROTOCOL_VERSION,
                ABI_VERSION
            ),
            ReinitsDecision::Compatible
        );
        // Другой фактический режим — отказ до повторной инициализации.
        assert_eq!(
            decide_reinit(
                Some(compatible),
                BackendMode::None,
                PROTOCOL_VERSION,
                ABI_VERSION
            ),
            ReinitsDecision::ModeMismatch
        );
        // Несовместимая версия протокола.
        assert_eq!(
            decide_reinit(Some(compatible), BackendMode::EnginePacket, 2, ABI_VERSION),
            ReinitsDecision::VersionMismatch
        );
        // Несовместимый ABI.
        assert_eq!(
            decide_reinit(
                Some(compatible),
                BackendMode::EnginePacket,
                PROTOCOL_VERSION,
                2
            ),
            ReinitsDecision::VersionMismatch
        );
        // Повторная инициализация в другом процессе (нет работающего) — первый
        // запуск.
        assert_eq!(
            decide_reinit(
                None,
                BackendMode::EnginePacket,
                PROTOCOL_VERSION,
                ABI_VERSION
            ),
            ReinitsDecision::FirstRun
        );
    }
}
