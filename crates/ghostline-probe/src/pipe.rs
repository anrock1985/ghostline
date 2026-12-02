//! Транспорт probe поверх именованного пайпа Windows.
//!
//! Пайп адаптера — **message-mode** (`PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE`),
//! поэтому каждое `WriteFile` адаптера приходит ровно одним `ReadFile`, и probe
//! не нужно склеивать кадры из потока. Клиент открывает пайп в том же
//! message-режиме.
//!
//! Чтение выполняется через **overlapped I/O** с таймаутом: иначе блокирующий
//! `ReadFile` на тихом канале не даст сработать `--duration-ms` и отправить
//! очередной `Ping`. По истечении таймаута `recv` возвращает ошибку
//! `WouldBlock`, и цикл наблюдения продолжается.
//!
//! На не-Windows платформе клиент недоступен: [`PipeTransport::connect`]
//! возвращает понятную ошибку, а ядро наблюдения всё равно тестируется на хосте
//! через заглушку [`crate::Transport`].

use std::io;
use std::time::Duration;

/// Имя пайпа для PID, с которым соединяется probe.
pub fn pipe_name(pid: u32) -> String {
    ghostline_proto::pipe_name_for_pid(pid)
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::Transport;
    use ghostline_proto::MAX_FRAME_LEN;
    use std::ffi::c_void;
    use std::ptr;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const INVALID_HANDLE_VALUE: isize = -1;
    const PIPE_READMODE_MESSAGE: u32 = 0x0000_0002;
    const INFINITE: u32 = 0xFFFF_FFFF;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 258;
    const ERROR_IO_PENDING: u32 = 997;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut c_void,
            creation: u32,
            flags: u32,
            template: isize,
        ) -> isize;
        fn ReadFile(
            handle: isize,
            buffer: *mut u8,
            to_read: u32,
            read: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn WriteFile(
            handle: isize,
            buffer: *const u8,
            to_write: u32,
            written: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn GetOverlappedResult(
            handle: isize,
            overlapped: *const Overlapped,
            transferred: *mut u32,
            wait: i32,
        ) -> i32;
        fn CancelIoEx(handle: isize, overlapped: *const Overlapped) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn WaitNamedPipeW(name: *const u16, timeout_ms: u32) -> i32;
        fn SetNamedPipeHandleState(
            handle: isize,
            mode: *mut u32,
            max_collection_count: *mut u32,
            collect_timeout: *mut u32,
        ) -> i32;
        fn CreateEventW(
            security: *mut c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> isize;
        fn WaitForSingleObject(handle: isize, timeout_ms: u32) -> u32;
        fn GetLastError() -> u32;
    }

    /// `OVERLAPPED` — раскладка зависит от разрядности (`ULONG_PTR`), поэтому
    /// поля описаны через `usize`/`isize`.
    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset_union: usize,
        event: isize,
    }

    impl Overlapped {
        fn zeroed() -> Self {
            Self {
                internal: 0,
                internal_high: 0,
                offset_union: 0,
                event: 0,
            }
        }
    }

    /// Транспорт поверх клиента именованного пайпа (message-mode, overlapped).
    pub struct PipeTransport {
        handle: isize,
        read_event: isize,
        read_buffer: Vec<u8>,
    }

    /// Таймаут одного чтения: достаточно мал, чтобы цикл успевал проверять
    /// дедлайн и слать `Ping`, но не крутился вхолостую.
    const READ_TIMEOUT_MS: u32 = 200;

    impl PipeTransport {
        /// Открывает уже созданный пайп адаптера, ожидая его готовности до
        /// `ready_timeout`.
        pub fn connect(pid: u32, ready_timeout: Duration) -> io::Result<Self> {
            let name = pipe_name(pid);
            let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let timeout_ms = ready_timeout.as_millis().min(u32::MAX as u128) as u32;
            if unsafe { WaitNamedPipeW(wide.as_ptr(), timeout_ms) } == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("pipe {name} did not become ready in {ready_timeout:?}"),
                ));
            }

            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null_mut(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    0,
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }

            // Переводим клиентскую сторону в message-режим, иначе посреди кадра
            // можно получить чтение байтового потока.
            let mut mode = PIPE_READMODE_MESSAGE;
            let ok = unsafe {
                SetNamedPipeHandleState(handle, &mut mode, ptr::null_mut(), ptr::null_mut())
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                unsafe { CloseHandle(handle) };
                return Err(err);
            }

            let read_event = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
            if read_event == 0 {
                let err = io::Error::last_os_error();
                unsafe { CloseHandle(handle) };
                return Err(err);
            }

            Ok(Self {
                handle,
                read_event,
                read_buffer: vec![0_u8; MAX_FRAME_LEN],
            })
        }

        /// Исход `ReadFile`: либо данные уже готовы (синхронное завершение),
        /// либо операция поставлена в очередь и ждёт `read_event`.
        fn begin_read(&mut self) -> io::Result<ReadStart> {
            let mut overlapped = Overlapped::zeroed();
            overlapped.event = self.read_event;
            let mut read = 0_u32;
            let capacity = self.read_buffer.len() as u32;
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    self.read_buffer.as_mut_ptr(),
                    capacity,
                    &mut read,
                    &mut overlapped,
                )
            };
            if ok != 0 {
                // Прочитано синхронно, до постановки в очередь.
                return Ok(ReadStart::Ready(read as usize));
            }
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            // Событие создано auto-reset — начинаем с чистого состояния.
            unsafe { WaitForSingleObject(self.read_event, 0) };
            Ok(ReadStart::Pending(overlapped))
        }

        fn finish_read(&mut self, overlapped: &Overlapped, out: &mut Vec<u8>) -> io::Result<usize> {
            let mut transferred = 0_u32;
            let ok = unsafe {
                GetOverlappedResult(self.handle, overlapped, &mut transferred, 0)
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            out.clear();
            out.extend_from_slice(&self.read_buffer[..transferred as usize]);
            Ok(transferred as usize)
        }

        fn take_ready(&mut self, count: usize, out: &mut Vec<u8>) -> io::Result<usize> {
            out.clear();
            out.extend_from_slice(&self.read_buffer[..count]);
            Ok(count)
        }
    }

    /// Результат запуска overlapped-чтения.
    enum ReadStart {
        /// Данные уже прочитаны синхронно.
        Ready(usize),
        /// Операция в очереди; ждём `read_event`.
        Pending(Overlapped),
    }

    impl Transport for PipeTransport {
        fn send(&mut self, frame: &[u8]) -> io::Result<()> {
            // Запись тоже overlapped: ждём её завершения, но не бесконечно.
            let mut overlapped = Overlapped::zeroed();
            let write_event = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
            if write_event == 0 {
                return Err(io::Error::last_os_error());
            }
            overlapped.event = write_event;

            let mut written = 0_u32;
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    frame.as_ptr(),
                    frame.len() as u32,
                    &mut written,
                    &mut overlapped,
                )
            };
            let result = if ok != 0 {
                Ok(written as usize)
            } else {
                let err = unsafe { GetLastError() };
                if err != ERROR_IO_PENDING {
                    Err(io::Error::from_raw_os_error(err as i32))
                } else {
                    match unsafe { WaitForSingleObject(write_event, INFINITE) } {
                        WAIT_OBJECT_0 => {
                            let mut transferred = 0_u32;
                            let done = unsafe {
                                GetOverlappedResult(self.handle, &overlapped, &mut transferred, 0)
                            };
                            if done != 0 {
                                Ok(transferred as usize)
                            } else {
                                Err(io::Error::last_os_error())
                            }
                        }
                        _ => {
                            unsafe { CancelIoEx(self.handle, &overlapped) };
                            Err(io::Error::last_os_error())
                        }
                    }
                }
            };
            unsafe { CloseHandle(write_event) };

            match result {
                Ok(n) if n == frame.len() => Ok(()),
                Ok(n) => Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("short pipe write: {n}/{}", frame.len()),
                )),
                Err(err) => Err(err),
            }
        }

        fn recv(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
            let overlapped = match self.begin_read() {
                Ok(ReadStart::Ready(count)) => return self.take_ready(count, out),
                Ok(ReadStart::Pending(overlapped)) => overlapped,
                Err(err) => return Err(err),
            };

            match unsafe { WaitForSingleObject(self.read_event, READ_TIMEOUT_MS) } {
                WAIT_OBJECT_0 => self.finish_read(&overlapped, out),
                WAIT_TIMEOUT => {
                    unsafe { CancelIoEx(self.handle, &overlapped) };
                    Err(io::Error::new(io::ErrorKind::WouldBlock, "read timeout"))
                }
                _ => {
                    unsafe { CancelIoEx(self.handle, &overlapped) };
                    Err(io::Error::last_os_error())
                }
            }
        }
    }

    impl Drop for PipeTransport {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.read_event);
                CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use crate::Transport;

    /// На не-Windows клиент пайпа недоступен; тип нужен лишь для сборки.
    pub struct PipeTransport;

    impl PipeTransport {
        pub fn connect(_pid: u32, _ready_timeout: Duration) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "именованный пайп ghostline доступен только на Windows",
            ))
        }
    }

    impl Transport for PipeTransport {
        fn send(&mut self, _frame: &[u8]) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "only on Windows"))
        }

        fn recv(&mut self, _out: &mut Vec<u8>) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "only on Windows"))
        }
    }
}

pub use imp::PipeTransport;
