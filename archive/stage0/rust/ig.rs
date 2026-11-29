use std::ffi::c_void;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::io::{AsRawHandle, RawHandle};
use std::thread;
use std::time::{Duration, Instant};

const PROTOCOL: u32 = 2;
const ABI: u32 = 1;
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
const ERROR_RESPONSE: u32 = 102;

const DEFAULT_MARKER: u32 = 731;
const DEFAULT_TIMEOUT_MS: u32 = 5_000;
const DEFAULT_HOLD_MS: u32 = 10_000;
const WATCH_TIMEOUT: Duration = Duration::from_secs(120);
const SLOW_DRAIN: Duration = Duration::from_secs(5);
const MAX_SAMPLES: u32 = 10_000;
const MAX_TIMEOUT_MS: u32 = 600_000;
const MAX_HOLD_MS: u32 = 600_000;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetNamedPipeServerProcessId(pipe: RawHandle, pid: *mut u32) -> i32;
    fn SetNamedPipeHandleState(
        pipe: RawHandle,
        mode: *const u32,
        max_collection_count: *const u32,
        collect_data_timeout: *const u32,
    ) -> i32;
    fn ReadFile(
        file: RawHandle,
        buffer: *mut u8,
        bytes_to_read: u32,
        bytes_read: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn WriteFile(
        file: RawHandle,
        buffer: *const u8,
        bytes_to_write: u32,
        bytes_written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn GetTickCount64() -> u64;
}

fn tick() -> u64 {
    unsafe { GetTickCount64() }
}

#[derive(Debug)]
enum FrameError {
    Timeout,
    Short(usize),
    Oversize,
    Io(io::Error),
}

impl fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => write!(formatter, "request timeout"),
            Self::Short(size) => write!(formatter, "short frame: {size} bytes"),
            Self::Oversize => write!(formatter, "oversized frame"),
            Self::Io(error) => write!(formatter, "{error}"),
        }
    }
}

#[derive(Debug)]
enum IgError {
    NotSent {
        operation: u32,
        id: u32,
        reason: String,
    },
    Unknown {
        operation: u32,
        id: u32,
        reason: String,
    },
    Protocol(String),
    Other(String),
    SlowLost(String),
}

impl fmt::Display for IgError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSent {
                operation,
                id,
                reason,
            } => write!(
                formatter,
                "request not sent operation={operation} id={id}: {reason}"
            ),
            Self::Unknown {
                operation,
                id,
                reason,
            } => write!(
                formatter,
                "request outcome unknown operation={operation} id={id}: {reason}"
            ),
            Self::Protocol(reason) => write!(formatter, "protocol error: {reason}"),
            Self::Other(reason) => write!(formatter, "{reason}"),
            Self::SlowLost(reason) => write!(formatter, "slow receiver lost the session: {reason}"),
        }
    }
}

fn is_no_data(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock || error.raw_os_error() == Some(232)
}

fn connect(pid: u32, timeout: Duration, generation: u32) -> Result<Session, IgError> {
    let name = format!(r"\\.\pipe\lineage2-stage0-{pid}");
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        match OpenOptions::new().read(true).write(true).open(&name) {
            Ok(pipe) => {
                let mut actual = 0;
                if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut actual) } == 0 {
                    return Err(IgError::Other(format!(
                        "GetNamedPipeServerProcessId: {}",
                        io::Error::last_os_error()
                    )));
                }
                if actual != pid {
                    return Err(IgError::Other(format!(
                        "pipe server PID mismatch expected={pid} actual={actual}"
                    )));
                }
                let mode = 3_u32; // PIPE_READMODE_MESSAGE | PIPE_NOWAIT
                if unsafe {
                    SetNamedPipeHandleState(pipe.as_raw_handle(), &mode, std::ptr::null(), std::ptr::null())
                } == 0
                {
                    return Err(IgError::Other(format!(
                        "SetNamedPipeHandleState: {}",
                        io::Error::last_os_error()
                    )));
                }
                return Ok(Session {
                    pipe,
                    sequence: 0,
                    timeout,
                    generation,
                    id: 0,
                });
            }
            Err(error) if Instant::now() >= deadline => {
                return Err(IgError::Other(format!("connect to {name}: {error}")));
            }
            Err(_) => thread::sleep(Duration::from_millis(25)),
        }
    }
}

struct Session {
    pipe: File,
    sequence: u32,
    timeout: Duration,
    generation: u32,
    id: u32,
}

impl Session {
    fn read_frame(&mut self, deadline: Instant) -> Result<[u32; 4], FrameError> {
        let mut data = [0_u8; 16];
        loop {
            let mut read = 0_u32;
            let ok = unsafe {
                ReadFile(
                    self.pipe.as_raw_handle(),
                    data.as_mut_ptr(),
                    data.len() as u32,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            if ok != 0 {
                let size = read as usize;
                if size != 16 {
                    return Err(FrameError::Short(size));
                }
                let mut fields = [0_u32; 4];
                for (field, bytes) in fields.iter_mut().zip(data.chunks_exact(4)) {
                    *field = u32::from_le_bytes(bytes.try_into().unwrap());
                }
                let [version, kind, sequence, value] = fields;
                if version != PROTOCOL {
                    return Err(FrameError::Io(io::Error::other(
                        "unexpected protocol version",
                    )));
                }
                if kind == WINDOW_EVENT {
                    if sequence != self.sequence + 1 || value > 1 {
                        return Err(FrameError::Io(io::Error::other(
                            "invalid event sequence or value",
                        )));
                    }
                    self.sequence = sequence;
                    println!(
                        "ig event=window_state sequence={sequence} minimized={value} generation={} session={:08x} tick_ms={}",
                        self.generation,
                        self.id,
                        tick()
                    );
                }
                return Ok(fields);
            }
            let error = io::Error::last_os_error();
            if is_no_data(&error) {
                if Instant::now() >= deadline {
                    return Err(FrameError::Timeout);
                }
                thread::sleep(Duration::from_millis(1));
                continue;
            }
            if error.raw_os_error() == Some(234) {
                return Err(FrameError::Oversize);
            }
            return Err(FrameError::Io(error));
        }
    }

    fn write_frame(
        &mut self,
        version: u32,
        operation: u32,
        id: u32,
        value: u32,
    ) -> io::Result<()> {
        let mut data = [0_u8; 16];
        for (bytes, field) in data
            .chunks_exact_mut(4)
            .zip([version, operation, id, value])
        {
            bytes.copy_from_slice(&field.to_le_bytes());
        }
        let mut written = 0_u32;
        let ok = unsafe {
            WriteFile(
                self.pipe.as_raw_handle(),
                data.as_ptr(),
                data.len() as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if written as usize != data.len() {
            return Err(io::Error::other("short pipe write"));
        }
        Ok(())
    }

    fn exchange(
        &mut self,
        version: u32,
        operation: u32,
        id: u32,
        value: u32,
        expected_reply: u32,
    ) -> Result<u32, IgError> {
        let start = Instant::now();
        if let Err(error) = self.write_frame(version, operation, id, value) {
            return Err(IgError::NotSent {
                operation,
                id,
                reason: error.to_string(),
            });
        }
        let deadline = start + self.timeout;
        loop {
            match self.read_frame(deadline) {
                Ok([_, kind, reply_id, result]) => {
                    if kind == WINDOW_EVENT {
                        continue;
                    }
                    if kind != expected_reply || reply_id != id {
                        return Err(IgError::Protocol(format!(
                            "unexpected reply kind={kind} id={reply_id} result={result}"
                        )));
                    }
                    println!(
                        "ig phase=response operation={operation} id={id} value={result} rtt_us={} tick_ms={}",
                        start.elapsed().as_micros(),
                        tick()
                    );
                    return Ok(result);
                }
                Err(error) => {
                    println!(
                        "ig phase=connection_lost generation={} session={:08x} tick_ms={} reason={error}",
                        self.generation,
                        self.id,
                        tick()
                    );
                    return Err(IgError::Unknown {
                        operation,
                        id,
                        reason: error.to_string(),
                    });
                }
            }
        }
    }

    fn request(&mut self, operation: u32, id: u32, value: u32) -> Result<u32, IgError> {
        self.exchange(PROTOCOL, operation, id, value, RESPONSE)
    }

    fn verify(
        &mut self,
        operation: u32,
        id: u32,
        value: u32,
        expected: u32,
    ) -> Result<(), IgError> {
        let actual = self.request(operation, id, value)?;
        if actual == expected {
            return Ok(());
        }
        Err(IgError::Protocol(format!(
            "operation {operation} returned {actual}, expected {expected}"
        )))
    }

    fn read_info(&mut self, id: u32) -> Result<(), IgError> {
        let session = self.request(SESSION_INFO, id, 0)?;
        self.id = session;
        println!(
            "ig phase=session generation={} id={session:08x} tick_ms={}",
            self.generation,
            tick()
        );
        Ok(())
    }

    fn read_version(&mut self, id: u32) -> Result<(), IgError> {
        let value = self.request(VERSION_INFO, id, 0)?;
        let protocol = value >> 16;
        let abi = value & 0xffff;
        println!(
            "ig phase=version protocol={protocol} adapter_abi={abi} tick_ms={}",
            tick()
        );
        if protocol != PROTOCOL || abi != ABI {
            return Err(IgError::Protocol(format!(
                "unsupported contract protocol={protocol} abi={abi}"
            )));
        }
        Ok(())
    }

    fn read_adapter_info(&mut self, id: u32) -> Result<(), IgError> {
        let value = self.request(ADAPTER_INFO, id, 0)?;
        let lang = match value {
            1 => "go",
            2 => "rust",
            _ => "unknown",
        };
        println!(
            "ig phase=adapter lang={lang} id={value} tick_ms={}",
            tick()
        );
        Ok(())
    }

    fn exercise(
        &mut self,
        pid: u32,
        samples: u32,
        marker: u32,
        watch: bool,
    ) -> Result<(), IgError> {
        self.verify(HELLO, 1, 0, pid)?;
        self.read_info(2)?;
        self.read_version(3)?;
        self.read_adapter_info(30_001)?;

        if self.generation == 1 {
            for (version, operation, expected) in
                [(PROTOCOL + 1, HELLO, 12), (PROTOCOL, 99, 13)]
            {
                let result =
                    self.exchange(version, operation, 20_000 + expected, 0, ERROR_RESPONSE)?;
                if result != expected {
                    return Err(IgError::Protocol(format!(
                        "wrong diagnostic code: got {result} expected {expected}"
                    )));
                }
            }
            self.verify(SET_MARKER, 4, marker, marker)?;
            println!("ig phase=marker_set value={marker} tick_ms={}", tick());
            for index in 0..samples {
                self.verify(SNAPSHOT, index + 5, 0, marker)?;
            }
            return Ok(());
        }

        self.verify(SNAPSHOT, 2, 0, marker)?;
        let initial = self.request(WINDOW_STATE, 4, 0)?;
        println!(
            "ig phase=window_initial minimized={initial} tick_ms={}",
            tick()
        );
        if watch {
            println!(
                "ig phase=watch_ready marker={marker} action=minimize_then_restore_host timeout_ms={} tick_ms={}",
                WATCH_TIMEOUT.as_millis(),
                tick()
            );
            let _ = io::stdout().flush();
            // Ждём именно пару переходов: сворачивание, затем восстановление.
            // Начальное состояние не засчитывается, иначе одно действие
            // оператора могло бы закрыть проверку одним событием.
            let mut saw_minimize = false;
            let deadline = Instant::now() + WATCH_TIMEOUT;
            loop {
                let [_, kind, _, value] = self.read_frame(deadline).map_err(|error| {
                    IgError::Unknown {
                        operation: 0,
                        id: 0,
                        reason: format!("watch: {error}"),
                    }
                })?;
                if kind != WINDOW_EVENT {
                    continue;
                }
                if value == 1 {
                    saw_minimize = true;
                } else if saw_minimize {
                    break;
                }
            }
        }
        self.verify(SET_MARKER, 5, 0, 0)?;
        println!("ig phase=marker_cleared tick_ms={}", tick());
        Ok(())
    }
}

fn run_auto(
    pid: u32,
    samples: u32,
    marker: u32,
    timeout: Duration,
    watch: bool,
) -> Result<(), IgError> {
    let mut first_session = 0_u32;
    for generation in 1..=2 {
        let mut session = connect(pid, timeout, generation)?;
        println!(
            "ig phase=connected generation={generation} host_pid={pid} timeout_ms={} tick_ms={}",
            timeout.as_millis(),
            tick()
        );
        session.exercise(pid, samples, marker, watch)?;
        if generation == 1 {
            first_session = session.id;
        } else if session.id == first_session {
            return Err(IgError::Protocol(
                "ERR-STAGE0-023 session id did not change after reconnect".to_owned(),
            ));
        }
    }
    Ok(())
}

fn run_snapshot(pid: u32, timeout: Duration) -> Result<(), IgError> {
    let mut session = connect(pid, timeout, 1)?;
    session.verify(HELLO, 1, 0, pid)?;
    session.read_info(2)?;
    session.read_version(3)?;
    session.read_adapter_info(30_001)?;
    let value = session.request(SNAPSHOT, 4, 0)?;
    println!(
        "ig phase=snapshot value={value} session={:08x} tick_ms={}",
        session.id,
        tick()
    );
    Ok(())
}

fn run_visible(pid: u32, marker: u32, hold_ms: u32, timeout: Duration) -> Result<(), IgError> {
    let mut session = connect(pid, timeout, 1)?;
    session.verify(HELLO, 1, 0, pid)?;
    session.read_info(2)?;
    session.read_version(3)?;
    session.read_adapter_info(30_001)?;
    session.verify(SET_MARKER, 4, marker, marker)?;
    println!(
        "ig phase=marker_visible value={marker} hold_ms={hold_ms} session={:08x} tick_ms={}",
        session.id,
        tick()
    );
    let _ = io::stdout().flush();
    thread::sleep(Duration::from_millis(hold_ms as u64));
    let value = session.request(SNAPSHOT, 5, 0)?;
    if value != marker {
        return Err(IgError::Protocol(format!(
            "snapshot after hold returned {value}, expected {marker}"
        )));
    }
    println!("ig phase=marker_snapshot value={value} tick_ms={}", tick());
    session.verify(SET_MARKER, 6, 0, 0)?;
    println!("ig phase=marker_cleared tick_ms={}", tick());
    Ok(())
}

fn run_hold(pid: u32, hold_ms: u32, timeout: Duration) -> Result<(), IgError> {
    let mut session = connect(pid, timeout, 1)?;
    session.verify(HELLO, 1, 0, pid)?;
    session.read_info(2)?;
    session.read_version(3)?;
    session.read_adapter_info(30_001)?;
    let start = Instant::now();
    if let Err(error) = session.write_frame(PROTOCOL, HOLD_REQUEST, 4, hold_ms) {
        return Err(IgError::NotSent {
            operation: HOLD_REQUEST,
            id: 4,
            reason: error.to_string(),
        });
    }
    println!(
        "ig phase=hold_sent operation={HOLD_REQUEST} id=4 value={hold_ms} timeout_ms={} session={:08x} tick_ms={}",
        timeout.as_millis(),
        session.id,
        tick()
    );
    let _ = io::stdout().flush();
    let deadline = start + session.timeout;
    loop {
        match session.read_frame(deadline) {
            Ok([_, kind, reply_id, result]) => {
                if kind == WINDOW_EVENT {
                    continue;
                }
                if kind != RESPONSE || reply_id != 4 {
                    return Err(IgError::Protocol(format!(
                        "unexpected reply kind={kind} id={reply_id} result={result}"
                    )));
                }
                println!(
                    "ig phase=response operation={HOLD_REQUEST} id=4 value={result} rtt_us={} tick_ms={}",
                    start.elapsed().as_micros(),
                    tick()
                );
                println!("ig phase=hold_completed value={result} tick_ms={}", tick());
                return Ok(());
            }
            Err(error) => {
                println!(
                    "ig phase=connection_lost generation={} session={:08x} tick_ms={} reason={error}",
                    session.generation,
                    session.id,
                    tick()
                );
                return Err(IgError::Unknown {
                    operation: HOLD_REQUEST,
                    id: 4,
                    reason: error.to_string(),
                });
            }
        }
    }
}

fn run_slow(pid: u32, delay_ms: u32, timeout: Duration) -> Result<(), IgError> {
    let mut session = connect(pid, timeout, 1)?;
    session.verify(HELLO, 1, 0, pid)?;
    session.read_info(2)?;
    session.read_version(3)?;
    session.read_adapter_info(30_001)?;
    println!(
        "ig phase=slow_ready delay_ms={delay_ms} session={:08x} tick_ms={}",
        session.id,
        tick()
    );
    let _ = io::stdout().flush();
    thread::sleep(Duration::from_millis(delay_ms as u64));

    let deadline = Instant::now() + SLOW_DRAIN;
    let mut events = 0_u32;
    loop {
        match session.read_frame(deadline) {
            Ok([_, kind, _, _]) => {
                if kind == WINDOW_EVENT {
                    events += 1;
                }
            }
            Err(FrameError::Timeout) => break,
            Err(error) => {
                println!(
                    "ig phase=slow_connection_lost events={events} session={:08x} tick_ms={} reason={error}",
                    session.id,
                    tick()
                );
                return Err(IgError::SlowLost(error.to_string()));
            }
        }
    }
    println!(
        "ig phase=slow_drained events={events} session={:08x} tick_ms={}",
        session.id,
        tick()
    );
    let value = session.request(SNAPSHOT, 4, 0)?;
    println!(
        "ig phase=slow_recovered value={value} tick_ms={}",
        tick()
    );
    Ok(())
}

fn parse_u32(name: &str, raw: &str, min: u32, max: u32) -> Result<u32, IgError> {
    match raw.parse::<u32>() {
        Ok(value) if value >= min && value <= max => Ok(value),
        _ => Err(IgError::Other(format!("invalid {name} {raw:?}"))),
    }
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args.len() < 4 || args.len() > 7 {
        eprintln!("Usage: stage0-ig.exe HOST_PID SAMPLES auto|watch|snapshot|visible|hold|slow [MARKER] [TIMEOUT_MS] [HOLD_MS]");
        std::process::exit(2);
    }
    let mode = args[3].as_str();
    let valid_mode = matches!(
        mode,
        "auto" | "watch" | "snapshot" | "visible" | "hold" | "slow"
    );
    let parsed = (|| -> Result<(u32, u32, u32, u32, u32), IgError> {
        if !valid_mode {
            return Err(IgError::Other(format!("invalid mode {mode:?}")));
        }
        let pid = parse_u32("PID", &args[1], 1, u32::MAX)?;
        let samples = parse_u32("sample count", &args[2], 0, MAX_SAMPLES)?;
        let marker = match args.get(4) {
            Some(raw) => parse_u32("marker", raw, 1, u32::MAX)?,
            None => DEFAULT_MARKER,
        };
        let timeout_ms = match args.get(5) {
            Some(raw) => parse_u32("timeout", raw, 100, MAX_TIMEOUT_MS)?,
            None => DEFAULT_TIMEOUT_MS,
        };
        let hold_ms = match args.get(6) {
            Some(raw) => parse_u32("hold", raw, 1, MAX_HOLD_MS)?,
            None => DEFAULT_HOLD_MS,
        };
        Ok((pid, samples, marker, timeout_ms, hold_ms))
    })();
    let (pid, samples, marker, timeout_ms, hold_ms) = match parsed {
        Ok(values) => values,
        Err(error) => {
            eprintln!("ERR-STAGE0-020 {error}");
            std::process::exit(2);
        }
    };

    println!(
        "ig phase=start language=rust pid={} samples={samples} mode={mode} marker={marker} timeout_ms={timeout_ms} hold_ms={hold_ms} protocol={PROTOCOL} tick_ms={}",
        std::process::id(),
        tick()
    );
    let timeout = Duration::from_millis(timeout_ms as u64);
    let result = match mode {
        "auto" => run_auto(pid, samples, marker, timeout, false),
        "watch" => run_auto(pid, samples, marker, timeout, true),
        "snapshot" => run_snapshot(pid, timeout),
        "visible" => run_visible(pid, marker, hold_ms, timeout),
        "hold" => run_hold(pid, hold_ms, timeout),
        "slow" => run_slow(pid, hold_ms, timeout),
        _ => unreachable!(),
    };
    if let Err(error) = result {
        match &error {
            IgError::NotSent {
                operation,
                id,
                reason,
            } => {
                println!(
                    "ig phase=request_outcome=not_sent operation={operation} id={id} reason={reason} tick_ms={}",
                    tick()
                );
                std::process::exit(21);
            }
            IgError::Unknown {
                operation,
                id,
                reason,
            } => {
                println!(
                    "ig phase=request_outcome=unknown operation={operation} id={id} reason={reason} tick_ms={}",
                    tick()
                );
                std::process::exit(22);
            }
            IgError::SlowLost(_) => std::process::exit(23),
            IgError::Protocol(_) | IgError::Other(_) => {
                eprintln!("ERR-STAGE0-021 {error}");
                std::process::exit(21);
            }
        }
    }
    println!("ig phase=passed tick_ms={}", tick());
}
