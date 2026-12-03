//! Транспорт probe поверх именованного пайпа Windows.
//!
//! Пайп адаптера — **message-mode** (`PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE`),
//! поэтому каждое `WriteFile` адаптера приходит ровно одним `ReadFile`, и probe
//! не нужно склеивать кадры из потока. Клиент открывает пайп в том же
//! message-режиме.
//!
//! # Отменяемый overlapped ввод-вывод
//!
//! Клиентский дескриптор открывается с `FILE_FLAG_OVERLAPPED`, а каждая
//! операция владеет **своими** событием, буфером и `OVERLAPPED` по стабильному
//! адресу. Так [`Transport::send`](crate::Transport::send) и
//! [`Transport::recv`](crate::Transport::recv) получают общий абсолютный дедлайн
//! и не могут «съесть» окно наблюдения
//! (`docs/stage1/11-watch-acceptance-fix-plan.md`, шаг 4). По дедлайну операция
//! отменяется через `CancelIoEx` и дожидается окончательного результата —
//! прошлая версия получала `ERROR_IO_INCOMPLETE` (996) из-за времени жизни
//! структуры и повторного использования события, чего здесь нет.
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

/// Коды `ReadFile`/`WriteFile`, нужные для таблицы исходов overlapped-операции.
pub const ERROR_NO_DATA: u32 = 232;
pub const ERROR_IO_PENDING: u32 = 997;
pub const ERROR_IO_INCOMPLETE: u32 = 996;

/// Переносимый исход одной overlapped-операции (шаг 7.1 плана 12).
///
/// Отделяет успех с ненулевым результатом от подтверждённой отмены и
/// от неизвестного исхода, чтобы `recv`/`send` не путали «истёк дедлайн»
/// с «канал закрыт» и не теряли кадр, пришедший одновременно с отменой.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlappedOutcome {
    /// Успех: передано `u32` байт (для чтения `0` — закрытие канала/EOF).
    Transfer(u32),
    /// Данных сейчас нет — повторить (`ERROR_NO_DATA`).
    NoData,
    /// Дедлайн: отмена подтверждена, байт не передано.
    TimedOut,
    /// Ошибка с кодом ОС; исход операции.
    OsError(u32),
}

/// Результат синхронной части `ReadFile`/`WriteFile` перед возможным ожиданием.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartOutcome {
    /// Операция завершилась сразу — результат готов.
    Ready(OverlappedOutcome),
    /// Операция принята асинхронно — нужен `WaitForSingleObject`.
    Pending,
}

/// Классифицирует синхронный результат `ReadFile`/`WriteFile` (шаг 7.1).
///
/// Различает немедленный успех, отсутствие данных сейчас и прочую ошибку; при
/// `ERROR_IO_PENDING` сообщает, что операция принята асинхронно.
pub fn classify_start(started: bool, transferred: u32, error: u32) -> StartOutcome {
    if started {
        return StartOutcome::Ready(OverlappedOutcome::Transfer(transferred));
    }
    match error {
        ERROR_NO_DATA => StartOutcome::Ready(OverlappedOutcome::NoData),
        ERROR_IO_PENDING => StartOutcome::Pending,
        other => StartOutcome::Ready(OverlappedOutcome::OsError(other)),
    }
}

/// Классифицирует исход после ожидания и, при таймауте, после отмены (шаг 7.1).
///
/// Таблица: успех после ожидания; ошибка ожидания; отказ самого ожидания
/// (`wait_error`); истечение дедлайна с **подтверждённой отменой**; успех,
/// пришедший одновременно с запросом отмены (`cancel_ok` — кадр нельзя терять,
/// в том числе нулевой = EOF).
pub fn classify_completion(
    timed_out: bool,
    wait_error: u32,
    after_ok: bool,
    after_bytes: u32,
    after_error: u32,
    cancel_ok: bool,
    cancel_bytes: u32,
) -> OverlappedOutcome {
    if wait_error != 0 {
        // Отказ самого ожидания: исход конкретной операции неизвестен.
        return OverlappedOutcome::OsError(wait_error);
    }
    if !timed_out {
        return if after_ok {
            OverlappedOutcome::Transfer(after_bytes)
        } else {
            OverlappedOutcome::OsError(after_error)
        };
    }
    if cancel_ok {
        OverlappedOutcome::Transfer(cancel_bytes)
    } else {
        OverlappedOutcome::TimedOut
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::Transport;
    use ghostline_proto::MAX_FRAME_LEN;
    use std::ffi::c_void;
    use std::ptr;
    use std::time::Instant;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const INVALID_HANDLE_VALUE: isize = -1;
    const PIPE_READMODE_MESSAGE: u32 = 0x0000_0002;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 258;
    const INFINITE: u32 = 0xFFFF_FFFF;

    /// `OVERLAPPED` в раскладке Win32: фиксированный размер для x86 и x64 при
    /// использовании `usize` под указатели (`docs/stage1/...` шаг 4).
    #[repr(C)]
    #[derive(Default)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: isize,
    }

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
        fn CloseHandle(handle: isize) -> i32;
        fn WaitNamedPipeW(name: *const u16, timeout_ms: u32) -> i32;
        fn SetNamedPipeHandleState(
            handle: isize,
            mode: *mut u32,
            max_collection_count: *mut u32,
            collect_timeout: *mut u32,
        ) -> i32;
        fn CreateEventW(
            attributes: *mut c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> isize;
        fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
        fn GetOverlappedResult(
            handle: isize,
            overlapped: *mut Overlapped,
            transferred: *mut u32,
            wait: i32,
        ) -> i32;
        fn CancelIoEx(handle: isize, overlapped: *mut Overlapped) -> i32;
        fn GetNamedPipeServerProcessId(pipe: isize, server_pid: *mut u32) -> i32;
        fn GetLastError() -> u32;
    }

    /// Сколько миллисекунд ждать до дедлайна; `None` — бесконечно.
    fn wait_ms(deadline: Option<Instant>) -> u32 {
        match deadline {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    0
                } else {
                    dl.saturating_duration_since(now)
                        .as_millis()
                        .min(u32::MAX as u128) as u32
                }
            }
            None => INFINITE,
        }
    }

    /// Переводит переносимый исход в `io::Result` для `send`/`recv`.
    ///
    /// `Transfer(bytes)` → `Ok(bytes)` (для чтения `0` — EOF, для записи —
    /// короткая запись выше по коду). `NoData` → ошибка ОС 232: «нет данных
    /// сейчас», повтор. `TimedOut` → `TimedOut`. `OsError` → ошибка ОС.
    fn outcome_to_result(outcome: OverlappedOutcome) -> io::Result<u32> {
        match outcome {
            OverlappedOutcome::Transfer(bytes) => Ok(bytes),
            OverlappedOutcome::NoData => {
                Err(io::Error::from_raw_os_error(ERROR_NO_DATA as i32))
            }
            OverlappedOutcome::TimedOut => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "overlapped operation deadline reached",
            )),
            OverlappedOutcome::OsError(code) => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }

    /// Один overlapped-вызов с собственным событием и стабильным `OVERLAPPED`.
    ///
    /// Возвращает переносимый [`OverlappedOutcome`]. При истечении дедлайна
    /// операция отменяется через `CancelIoEx` и **дожидается результата** через
    /// `GetOverlappedResult(..., wait=TRUE)`: незавершённых операций к моменту
    /// освобождения буфера не остаётся, ошибка 996 не возникает. Успех,
    /// пришедший одновременно с отменой, распознаётся отдельно и не теряет
    /// прочитанное сообщение (шаг 7.1).
    unsafe fn overlapped_io(
        handle: isize,
        write: bool,
        buffer: *mut u8,
        length: u32,
        deadline: Option<Instant>,
    ) -> OverlappedOutcome {
        let event = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
        if event == 0 {
            return OverlappedOutcome::OsError(unsafe { GetLastError() });
        }
        let mut overlapped = Overlapped {
            event,
            ..Overlapped::default()
        };

        let mut transferred = 0_u32;
        let started = if write {
            unsafe {
                WriteFile(
                    handle,
                    buffer as *const u8,
                    length,
                    &mut transferred,
                    &mut overlapped,
                )
            }
        } else {
            unsafe { ReadFile(handle, buffer, length, &mut transferred, &mut overlapped) }
        };

        let outcome = match classify_start(started != 0, transferred, unsafe { GetLastError() }) {
            StartOutcome::Ready(result) => result,
            StartOutcome::Pending => {
                let wait_rc = unsafe { WaitForSingleObject(event, wait_ms(deadline)) };
                let timed_out = wait_rc == WAIT_TIMEOUT;
                let wait_error = if wait_rc == WAIT_OBJECT_0 || timed_out {
                    0
                } else {
                    unsafe { GetLastError() }
                };
                let mut done = 0_u32;
                let after_ok = wait_error == 0
                    && unsafe { GetOverlappedResult(handle, &mut overlapped, &mut done, 1) } != 0;
                let after_error = unsafe { GetLastError() };
                if timed_out {
                    unsafe { CancelIoEx(handle, &mut overlapped) };
                }
                let mut cancel_bytes = 0_u32;
                let cancel_ok = timed_out
                    && unsafe {
                        GetOverlappedResult(handle, &mut overlapped, &mut cancel_bytes, 1)
                    } != 0;
                classify_completion(
                    timed_out,
                    wait_error,
                    after_ok,
                    done,
                    after_error,
                    cancel_ok,
                    cancel_bytes,
                )
            }
        };

        unsafe { CloseHandle(event) };
        outcome
    }

    /// Транспорт поверх клиента именованного пайпа (message-mode).
    pub struct PipeTransport {
        handle: isize,
    }

    impl PipeTransport {
        /// Открывает уже созданный пайп адаптера, ожидая его готовности до
        /// `ready_timeout`. Дескриптор — overlapped, операции отменяемы.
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

            // Проверяем владельца канала: сервер должен быть тем самым процессом
            // l2, для которого создан пайп. Чужой PID ОС — явный отказ до учёта
            // событий (шаг 6.1 плана 12).
            let mut server_pid = 0_u32;
            let owner_ok =
                unsafe { GetNamedPipeServerProcessId(handle, &mut server_pid) != 0 };
            if !owner_ok || server_pid != pid {
                let os_err = if owner_ok {
                    0
                } else {
                    unsafe { GetLastError() }
                };
                unsafe { CloseHandle(handle) };
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "pipe owner mismatch: ожидался server_pid={pid}, получен {server_pid} \
                         (owner_ok={owner_ok}, err={os_err})"
                    ),
                ));
            }

            Ok(Self { handle })
        }
    }

    impl Transport for PipeTransport {
        fn send(&mut self, frame: &[u8], deadline: Option<Instant>) -> io::Result<()> {
            let outcome = unsafe {
                overlapped_io(
                    self.handle,
                    true,
                    frame.as_ptr() as *mut u8,
                    frame.len() as u32,
                    deadline,
                )
            };
            let written = match outcome_to_result(outcome) {
                Ok(written) => written,
                Err(err) => return Err(err),
            };
            if written as usize == frame.len() {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("short pipe write: {written}/{}", frame.len()),
                ))
            }
        }

        fn recv(&mut self, out: &mut Vec<u8>, deadline: Option<Instant>) -> io::Result<usize> {
            // Буфер живёт до возврата: после отмены операция уже погашена через
            // `GetOverlappedResult`, поэтому его можно освобождать.
            let mut buffer = vec![0_u8; MAX_FRAME_LEN];
            let outcome = unsafe {
                overlapped_io(
                    self.handle,
                    false,
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                    deadline,
                )
            };
            let read = outcome_to_result(outcome)?;
            // Успешное чтение нулевой длины — закрытие канала.
            out.clear();
            out.extend_from_slice(&buffer[..read as usize]);
            Ok(read as usize)
        }
    }

    impl Drop for PipeTransport {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.handle) };
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use crate::Transport;
    use std::time::Instant;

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
        fn send(&mut self, _frame: &[u8], _deadline: Option<Instant>) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "only on Windows"))
        }

        fn recv(&mut self, _out: &mut Vec<u8>, _deadline: Option<Instant>) -> io::Result<usize> {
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

    #[test]
    fn overlapped_start_table() {
        // Немедленный успех.
        assert_eq!(
            classify_start(true, 12, 0),
            StartOutcome::Ready(OverlappedOutcome::Transfer(12))
        );
        // Нет данных сейчас → повтор, не EOF.
        assert_eq!(
            classify_start(false, 0, ERROR_NO_DATA),
            StartOutcome::Ready(OverlappedOutcome::NoData)
        );
        // Принято асинхронно → ждать.
        assert_eq!(classify_start(false, 0, ERROR_IO_PENDING), StartOutcome::Pending);
        // Прочая ошибка.
        assert_eq!(
            classify_start(false, 0, 5),
            StartOutcome::Ready(OverlappedOutcome::OsError(5))
        );
    }

    #[test]
    fn overlapped_completion_table() {
        // Успех после ожидания.
        assert_eq!(
            classify_completion(false, 0, true, 8, 0, false, 0),
            OverlappedOutcome::Transfer(8)
        );
        // Ошибка ожидания — исход неизвестен.
        assert_eq!(
            classify_completion(false, 258, false, 0, 0, false, 0),
            OverlappedOutcome::OsError(258)
        );
        // Ошибка завершения после успешного ожидания.
        assert_eq!(
            classify_completion(false, 0, false, 0, 87, false, 0),
            OverlappedOutcome::OsError(87)
        );
        // Дедлайн, отмена подтверждена, байт нет → таймаут.
        assert_eq!(
            classify_completion(true, 0, false, 0, 995, false, 0),
            OverlappedOutcome::TimedOut
        );
        // Дедлайн, но успех пришёл одновременно с отменой → байты не теряются.
        assert_eq!(
            classify_completion(true, 0, true, 0, 0, true, 5),
            OverlappedOutcome::Transfer(5)
        );
        // Дедлайн, успех с нулём байт одновременно с отменой = EOF.
        assert_eq!(
            classify_completion(true, 0, true, 0, 0, true, 0),
            OverlappedOutcome::Transfer(0)
        );
    }
}
