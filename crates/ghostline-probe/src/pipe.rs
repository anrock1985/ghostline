//! Транспорт probe поверх именованного пайпа Windows.
//!
//! Пайп адаптера — **message-mode** (`PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE`),
//! поэтому каждое `WriteFile` адаптера приходит ровно одним `ReadFile`, и probe
//! не нужно склеивать кадры из потока. Клиент открывает пайп в том же
//! message-режиме.
//!
//! # Почему чтение делает отдельный поток
//!
//! Изначально чтение выполнялось через overlapped I/O с таймаутом, но на живом
//! прогоне это оказалось хрупким: `OVERLAPPED` должен оставаться по стабильному
//! адресу до завершения операции, а общее событие накапливало сигналы после
//! `CancelIoEx`. Оба дефекта давали `ERROR_IO_INCOMPLETE` (996) при возврате
//! `GetOverlappedResult`, и наблюдение прерывалось.
//!
//! Теперь читает выделенный поток **блокирующим** `ReadFile`, а [`Transport::recv`]
//! забирает готовые кадры из канала с таймаутом 200 мс. Так соблюдаются
//! `--duration-ms` и периодический `Ping`, а вся работа с `OVERLAPPED` исчезает.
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

/// Что означает ошибка `ReadFile` на клиенте именованного пайпа.
///
/// Классификация вынесена из платформенного модуля, чтобы её можно было
/// протестировать на хосте: путаница «нет данных сейчас» и «канал закрыт»
/// обрывала живой прогон (probe отпадал сразу после `Hello`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOutcome {
    /// Данных сейчас нет — повторить чтение (`ERROR_NO_DATA`).
    NoData,
    /// Канал закрыт другой стороной (`ERROR_BROKEN_PIPE`/`ERROR_PIPE_NOT_CONNECTED`).
    Closed,
    /// Прочая ошибка ввода-вывода.
    Fatal,
}

/// `ERROR_NO_DATA` (232) — «данных нет сейчас». Сервер создаёт пайп в режиме
/// `PIPE_NOWAIT`, поэтому клиентский `ReadFile` возвращает её вместо ожидания; это
/// **не** конец канала. EOF — только `ERROR_BROKEN_PIPE` (109) и
/// `ERROR_PIPE_NOT_CONNECTED` (233).
pub fn classify_read_error(err: u32) -> ReadOutcome {
    match err {
        232 => ReadOutcome::NoData,
        109 | 233 => ReadOutcome::Closed,
        _ => ReadOutcome::Fatal,
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::Transport;
    use ghostline_proto::MAX_FRAME_LEN;
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::thread;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: isize = -1;
    const PIPE_READMODE_MESSAGE: u32 = 0x0000_0002;

    /// Таймаут одного чтения из канала: достаточно мал, чтобы цикл успевал
    /// проверять дедлайн и слать `Ping`, но не крутился вхолостую.
    const READ_TIMEOUT: Duration = Duration::from_millis(200);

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
            overlapped: *mut c_void,
        ) -> i32;
        fn WriteFile(
            handle: isize,
            buffer: *const u8,
            to_write: u32,
            written: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn WaitNamedPipeW(name: *const u16, timeout_ms: u32) -> i32;
        fn SetNamedPipeHandleState(
            handle: isize,
            mode: *mut u32,
            max_collection_count: *mut u32,
            collect_timeout: *mut u32,
        ) -> i32;
        fn GetLastError() -> u32;
    }

    /// Транспорт поверх клиента именованного пайпа (message-mode).
    pub struct PipeTransport {
        handle: isize,
        frames: mpsc::Receiver<io::Result<Vec<u8>>>,
    }

    impl PipeTransport {
        /// Открывает уже созданный пайп адаптера, ожидая его готовности до
        /// `ready_timeout`. Чтение уходит в отдельный поток.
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
                    0,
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

            let (sender, frames) = mpsc::channel();
            spawn_reader(handle, sender);
            Ok(Self { handle, frames })
        }
    }

    /// Поток-читатель: блокирующий `ReadFile` в цикле, готовые кадры — в канал.
    ///
    /// Поток не владеет дескриптором (его закрывает [`PipeTransport`] при
    /// выгрузке), поэтому завершается сам, когда `ReadFile` вернёт ошибку
    /// закрытия. Если приёмник канала пропал, поток тоже останавливается.
    ///
    /// `ERROR_NO_DATA` (232) — это **не** конец канала, а «данных сейчас нет»:
    /// сервер создаёт пайп в неблокирующем режиме (`PIPE_NOWAIT`), поэтому
    /// клиентский `ReadFile` может вернуть 232 вместо того, чтобы ждать. Если
    /// принять 232 за EOF, наблюдение оборвётся сразу после `Hello` — именно это
    /// произошло в живом прогоне, где probe «успел подключиться и тут же отпал».
    /// Поэтому 232 — повтор с короткой паузой, а EOF — только 109/233.
    fn spawn_reader(handle: isize, sender: mpsc::Sender<io::Result<Vec<u8>>>) {
        thread::spawn(move || {
            let mut buffer = vec![0_u8; MAX_FRAME_LEN];
            loop {
                let mut read = 0_u32;
                let ok = unsafe {
                    ReadFile(
                        handle,
                        buffer.as_mut_ptr(),
                        buffer.len() as u32,
                        &mut read,
                        ptr::null_mut(),
                    )
                };
                if ok == 0 {
                    let err = unsafe { GetLastError() };
                    match classify_read_error(err) {
                        ReadOutcome::NoData => {
                            // Данных нет прямо сейчас — это не конец канала.
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        ReadOutcome::Closed => {
                            let _ = sender.send(Ok(Vec::new()));
                            break;
                        }
                        ReadOutcome::Fatal => {
                            let _ = sender.send(Err(io::Error::from_raw_os_error(err as i32)));
                            break;
                        }
                    }
                }
                // Успешное чтение нулевой длины означает закрытие канала.
                if read == 0 {
                    let _ = sender.send(Ok(Vec::new()));
                    break;
                }
                if sender.send(Ok(buffer[..read as usize].to_vec())).is_err() {
                    break;
                }
            }
        });
    }

    impl Transport for PipeTransport {
        fn send(&mut self, frame: &[u8]) -> io::Result<()> {
            // Запись синхронная: адаптер читает постоянно, поэтому блокировка
            // краткая. Отдельного потока для отправки не требуется.
            let mut written = 0_u32;
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    frame.as_ptr(),
                    frame.len() as u32,
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if written as usize == frame.len() {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("short pipe write: {written}/{}", frame.len()),
                ))
            }
        }

        fn recv(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
            match self.frames.recv_timeout(READ_TIMEOUT) {
                Ok(Ok(frame)) => {
                    out.clear();
                    out.extend_from_slice(&frame);
                    Ok(frame.len())
                }
                Ok(Err(err)) => Err(err),
                Err(RecvTimeoutError::Timeout) => {
                    Err(io::Error::new(io::ErrorKind::WouldBlock, "read timeout"))
                }
                Err(RecvTimeoutError::Disconnected) => Ok(0),
            }
        }
    }

    impl Drop for PipeTransport {
        fn drop(&mut self) {
            // Закрытие дескриптора разблокирует поток-читатель.
            unsafe { CloseHandle(self.handle) };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_read_error_treats_no_data_as_retry_not_eof() {
        // Ключевой регресс: 232 — «данных нет сейчас», а не конец канала.
        assert_eq!(classify_read_error(232), ReadOutcome::NoData);
        assert_eq!(classify_read_error(109), ReadOutcome::Closed);
        assert_eq!(classify_read_error(233), ReadOutcome::Closed);
        assert_eq!(classify_read_error(5), ReadOutcome::Fatal);
    }
}
