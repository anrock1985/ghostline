//! Замеры ресурсов процесса сервиса по попыткам работы с клиентом.
//!
//! Один фоновый поток обслуживает все попытки процесса: снимает счётчики
//! `ghostline-agent.exe` в начале попытки, примерно каждые две секунды и перед
//! её завершением. Итог попытки и недоступные показатели пишутся в штатный
//! `ghostline-agent.log` рядом с ошибками сессии. Сбор только читает счётчики
//! ОС и не меняет результат сценария.

use crate::client::tick_ms;
use crate::event_dump::EventDump;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Период планового замера ресурсов попытки.
const SAMPLE_PERIOD: Duration = Duration::from_secs(2);
/// Постоянный код недоступного показателя в журнале.
const METRIC_UNAVAILABLE_CODE: &str = "ERR-GL-026";
const LOG_FILE: &str = "ghostline-agent.log";

/// Ошибка получения одного показателя. `group` задаёт группу полей:
/// `cpu`, `memory`, `io`, `handles` или `cpus`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MetricError {
    group: &'static str,
    detail: String,
}

impl MetricError {
    fn new(group: &'static str, detail: impl Into<String>) -> Self {
        Self {
            group,
            detail: detail.into(),
        }
    }
}

/// Счётчики процесса на один момент времени.
#[derive(Debug, Clone, Default)]
pub(crate) struct RawMetrics {
    /// Суммарное процессорное время пользователя и ядра в единицах 100 нс.
    pub cpu_ticks_100ns: Option<u64>,
    pub working_set_bytes: Option<u64>,
    pub private_bytes: Option<u64>,
    pub handles: Option<u32>,
    pub io_read_bytes: Option<u64>,
    pub io_write_bytes: Option<u64>,
    pub logical_cpus: Option<u32>,
    pub errors: Vec<MetricError>,
}

pub(crate) trait MetricsSource: Send {
    fn sample(&mut self) -> RawMetrics;
}

#[cfg(windows)]
struct WindowsSource;

#[cfg(windows)]
impl MetricsSource for WindowsSource {
    fn sample(&mut self) -> RawMetrics {
        use std::mem::{size_of, zeroed};
        use winapi::shared::minwindef::FILETIME;
        use winapi::um::errhandlingapi::GetLastError;
        use winapi::um::processthreadsapi::{
            GetCurrentProcess, GetProcessHandleCount, GetProcessTimes,
        };
        use winapi::um::psapi::{
            GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
        };
        use winapi::um::winbase::{GetActiveProcessorCount, GetProcessIoCounters};
        use winapi::um::winnt::{ALL_PROCESSOR_GROUPS, IO_COUNTERS};

        let logical_cpus = unsafe {
            let count = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
            if count == 0 { None } else { Some(count) }
        };
        let mut raw = RawMetrics {
            logical_cpus,
            ..RawMetrics::default()
        };
        if logical_cpus.is_none() {
            let error = unsafe { GetLastError() };
            raw.errors.push(MetricError::new(
                "cpus",
                format!("GetActiveProcessorCount: ошибка WinAPI {error}"),
            ));
        }

        let process = unsafe { GetCurrentProcess() };
        unsafe {
            let mut creation: FILETIME = zeroed();
            let mut exit: FILETIME = zeroed();
            let mut kernel: FILETIME = zeroed();
            let mut user: FILETIME = zeroed();
            if GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) != 0 {
                raw.cpu_ticks_100ns =
                    Some(filetime_ticks(kernel).saturating_add(filetime_ticks(user)));
            } else {
                let error = GetLastError();
                raw.errors.push(MetricError::new(
                    "cpu",
                    format!("GetProcessTimes: ошибка WinAPI {error}"),
                ));
            }

            let mut memory: PROCESS_MEMORY_COUNTERS_EX = zeroed();
            memory.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
            let memory_ok = GetProcessMemoryInfo(
                process,
                &mut memory as *mut PROCESS_MEMORY_COUNTERS_EX as *mut PROCESS_MEMORY_COUNTERS,
                memory.cb,
            );
            if memory_ok != 0 {
                raw.working_set_bytes = Some(memory.WorkingSetSize as u64);
                raw.private_bytes = Some(memory.PrivateUsage as u64);
            } else {
                let error = GetLastError();
                raw.errors.push(MetricError::new(
                    "memory",
                    format!("GetProcessMemoryInfo: ошибка WinAPI {error}"),
                ));
            }

            let mut io: IO_COUNTERS = zeroed();
            if GetProcessIoCounters(process, &mut io) != 0 {
                raw.io_read_bytes = Some(io.ReadTransferCount);
                raw.io_write_bytes = Some(io.WriteTransferCount);
            } else {
                let error = GetLastError();
                raw.errors.push(MetricError::new(
                    "io",
                    format!("GetProcessIoCounters: ошибка WinAPI {error}"),
                ));
            }

            let mut handles = 0_u32;
            if GetProcessHandleCount(process, &mut handles) != 0 {
                raw.handles = Some(handles);
            } else {
                let error = GetLastError();
                raw.errors.push(MetricError::new(
                    "handles",
                    format!("GetProcessHandleCount: ошибка WinAPI {error}"),
                ));
            }
        }
        raw
    }
}

#[cfg(windows)]
fn filetime_ticks(value: winapi::shared::minwindef::FILETIME) -> u64 {
    (u64::from(value.dwHighDateTime) << 32) | u64::from(value.dwLowDateTime)
}

#[cfg(not(windows))]
struct UnsupportedSource;

#[cfg(not(windows))]
impl MetricsSource for UnsupportedSource {
    fn sample(&mut self) -> RawMetrics {
        let detail = "счётчики процесса доступны только на Windows";
        RawMetrics {
            errors: vec![
                MetricError::new("cpu", detail),
                MetricError::new("cpus", detail),
                MetricError::new("memory", detail),
                MetricError::new("handles", detail),
                MetricError::new("io", detail),
            ],
            ..RawMetrics::default()
        }
    }
}

#[cfg(windows)]
fn platform_source() -> Box<dyn MetricsSource> {
    Box::new(WindowsSource)
}

#[cfg(not(windows))]
fn platform_source() -> Box<dyn MetricsSource> {
    Box::new(UnsupportedSource)
}

#[derive(Clone, Copy)]
struct PrevCounters {
    cpu_ticks: Option<u64>,
    io_read: Option<u64>,
    io_write: Option<u64>,
}

/// Накопленные значения одной попытки. Не зависит от потока и часов: время и
/// интервалы передаются снаружи, поэтому расчёт проверяется на хосте.
struct AttemptStats {
    launch_id: String,
    session_id: u32,
    agent_pid: u32,
    client_pid: u32,
    started_t_ms: u64,
    prev: Option<PrevCounters>,
    samples_ok: u64,
    samples_skipped: u64,
    diagnostic_logged: BTreeSet<&'static str>,
    unavailable_groups: BTreeSet<&'static str>,
    logical_cpus: Option<u32>,
    cpu_first: Option<(u64, u64)>,
    cpu_last: Option<(u64, u64)>,
    cpu_peak_pct: f64,
    working_set_start: Option<u64>,
    working_set_peak: Option<u64>,
    working_set_end: Option<u64>,
    private_start: Option<u64>,
    private_peak: Option<u64>,
    private_end: Option<u64>,
    handles_start: Option<u32>,
    handles_end: Option<u32>,
    io_read_total: u64,
    io_write_total: u64,
    io_measured: bool,
    max_sessions: usize,
}

impl AttemptStats {
    fn new(launch_id: String, session_id: u32, agent_pid: u32, started_t_ms: u64) -> Self {
        Self {
            launch_id,
            session_id,
            agent_pid,
            client_pid: 0,
            started_t_ms,
            prev: None,
            samples_ok: 0,
            samples_skipped: 0,
            diagnostic_logged: BTreeSet::new(),
            unavailable_groups: BTreeSet::new(),
            logical_cpus: None,
            cpu_first: None,
            cpu_last: None,
            cpu_peak_pct: 0.0,
            working_set_start: None,
            working_set_peak: None,
            working_set_end: None,
            private_start: None,
            private_peak: None,
            private_end: None,
            handles_start: None,
            handles_end: None,
            io_read_total: 0,
            io_write_total: 0,
            io_measured: false,
            max_sessions: 0,
        }
    }

    fn note_active_sessions(&mut self, active_sessions: usize) {
        self.max_sessions = self.max_sessions.max(active_sessions);
    }

    /// Учитывает замер и возвращает строки для журнала: `resource_sample` и,
    /// при первом отказе группы, диагностику с кодом `ERR-GL-026`.
    fn sample(
        &mut self,
        t_ms: u64,
        interval_ms: u64,
        active_sessions: usize,
        raw: &RawMetrics,
    ) -> Vec<String> {
        self.note_active_sessions(active_sessions);
        let elapsed_ms = t_ms.saturating_sub(self.started_t_ms);
        let initial = self.prev.is_none();
        let current_cpus = raw.logical_cpus.filter(|cpus| *cpus > 0);
        if let Some(cpus) = current_cpus {
            self.logical_cpus = Some(cpus);
        }

        let mut errors: BTreeMap<&'static str, String> = BTreeMap::new();
        for error in &raw.errors {
            errors
                .entry(error.group)
                .or_insert_with(|| error.detail.clone());
        }
        if raw.cpu_ticks_100ns.is_none() {
            errors
                .entry("cpu")
                .or_insert_with(|| "счётчик процессорного времени недоступен".to_owned());
        }
        if raw.working_set_bytes.is_none() || raw.private_bytes.is_none() {
            errors
                .entry("memory")
                .or_insert_with(|| "счётчик памяти недоступен".to_owned());
        }
        if raw.handles.is_none() {
            errors
                .entry("handles")
                .or_insert_with(|| "счётчик дескрипторов недоступен".to_owned());
        }
        if raw.io_read_bytes.is_none() || raw.io_write_bytes.is_none() {
            errors
                .entry("io")
                .or_insert_with(|| "счётчик ввода-вывода недоступен".to_owned());
        }
        if current_cpus.is_none() {
            errors
                .entry("cpus")
                .or_insert_with(|| "число логических процессоров недоступно".to_owned());
        }

        let cpu_ms = raw.cpu_ticks_100ns.map(|ticks| ticks / 10_000);
        let mut cpu_pct = None;
        let mut cpu_machine_pct = None;
        if let Some(current_ticks) = raw.cpu_ticks_100ns {
            let delta = if initial {
                Some(0_u64)
            } else {
                self.prev.and_then(|prev| {
                    prev.cpu_ticks
                        .map(|before| current_ticks.saturating_sub(before))
                })
            };
            if let Some(delta_ticks) = delta {
                let pct = if interval_ms == 0 {
                    0.0
                } else {
                    delta_ticks as f64 / (interval_ms as f64 * 10_000.0) * 100.0
                };
                cpu_pct = Some(pct);
                cpu_machine_pct = current_cpus.map(|cpus| pct / f64::from(cpus));
                self.cpu_peak_pct = self.cpu_peak_pct.max(pct);
            } else {
                errors.entry("cpu").or_insert_with(|| {
                    "нет предыдущего замера процессорного времени для расчёта интервала".to_owned()
                });
            }
            if self.cpu_first.is_none() {
                self.cpu_first = Some((elapsed_ms, current_ticks));
            }
            self.cpu_last = Some((elapsed_ms, current_ticks));
        }

        if let Some(working_set) = raw.working_set_bytes {
            self.working_set_start.get_or_insert(working_set);
            self.working_set_peak = Some(
                self.working_set_peak
                    .map_or(working_set, |peak| peak.max(working_set)),
            );
            self.working_set_end = Some(working_set);
        }
        if let Some(private) = raw.private_bytes {
            self.private_start.get_or_insert(private);
            self.private_peak = Some(self.private_peak.map_or(private, |peak| peak.max(private)));
            self.private_end = Some(private);
        }
        if let Some(handles) = raw.handles {
            self.handles_start.get_or_insert(handles);
            self.handles_end = Some(handles);
        }

        let mut io_read_interval = None;
        let mut io_write_interval = None;
        if let (Some(current_read), Some(current_write)) = (raw.io_read_bytes, raw.io_write_bytes) {
            let deltas = if initial {
                Some((0_u64, 0_u64))
            } else {
                self.prev
                    .and_then(|prev| match (prev.io_read, prev.io_write) {
                        (Some(before_read), Some(before_write)) => Some((
                            current_read.saturating_sub(before_read),
                            current_write.saturating_sub(before_write),
                        )),
                        _ => None,
                    })
            };
            if let Some((read_delta, write_delta)) = deltas {
                io_read_interval = Some(read_delta);
                io_write_interval = Some(write_delta);
                self.io_read_total = self.io_read_total.saturating_add(read_delta);
                self.io_write_total = self.io_write_total.saturating_add(write_delta);
                self.io_measured = true;
            } else {
                errors.entry("io").or_insert_with(|| {
                    "нет предыдущего замера ввода-вывода для расчёта интервала".to_owned()
                });
            }
        }

        self.prev = Some(PrevCounters {
            cpu_ticks: raw.cpu_ticks_100ns,
            io_read: raw.io_read_bytes,
            io_write: raw.io_write_bytes,
        });

        if errors.is_empty() {
            self.samples_ok += 1;
        } else {
            self.samples_skipped += 1;
            self.unavailable_groups.extend(errors.keys().copied());
        }

        let unavailable = errors
            .keys()
            .map(|group| format!("{group}:{METRIC_UNAVAILABLE_CODE}"))
            .collect::<Vec<_>>()
            .join(",");
        let mut fields = vec![
            format!("t={t_ms}"),
            format!("pid={}", self.agent_pid),
            "event=resource_sample".to_owned(),
            format!("launch_id={}", self.launch_id),
            format!("session={}", self.session_id),
            format!("client_pid={}", self.client_pid),
            "scope=process".to_owned(),
            format!("shared={}", u8::from(active_sessions > 1)),
            format!("active_sessions={active_sessions}"),
            format!("interval_ms={interval_ms}"),
            format!("cpus={}", number_or_unavailable(current_cpus)),
            format!("cpu_ms={}", number_or_unavailable(cpu_ms)),
            format!("cpu_pct={}", percent(cpu_pct)),
            format!("cpu_machine_pct={}", percent(cpu_machine_pct)),
            format!(
                "working_set_bytes={}",
                number_or_unavailable(raw.working_set_bytes)
            ),
            format!("private_bytes={}", number_or_unavailable(raw.private_bytes)),
            format!("handles={}", number_or_unavailable(raw.handles)),
            format!("io_read_bytes={}", number_or_unavailable(io_read_interval)),
            format!(
                "io_write_bytes={}",
                number_or_unavailable(io_write_interval)
            ),
        ];
        if !unavailable.is_empty() {
            fields.push(format!("unavailable={unavailable}"));
        }
        let mut lines = vec![fields.join(" ")];
        for (group, detail) in &errors {
            if self.diagnostic_logged.insert(group) {
                let detail = detail.replace(['\r', '\n'], " ");
                lines.push(format!(
                    "t={t_ms} pid={} {METRIC_UNAVAILABLE_CODE} session={} launch_id={} — показатель {group} недоступен: {detail}",
                    self.agent_pid, self.session_id, self.launch_id
                ));
            }
        }
        lines
    }

    /// Итог попытки: доступные значения сохраняются, недоступные группы
    /// перечислены с кодом `ERR-GL-026`.
    fn summary(&mut self, t_ms: u64, duration_ms: u64, reason: &str) -> String {
        let mut unavailable = self.unavailable_groups.clone();
        let (cpu_avg, cpu_peak) = match (self.cpu_first, self.cpu_last) {
            (Some((first_ms, first_ticks)), Some((last_ms, last_ticks))) => {
                let average = if last_ms > first_ms {
                    let delta_ticks = last_ticks.saturating_sub(first_ticks);
                    delta_ticks as f64 / (last_ms - first_ms) as f64 / 10_000.0 * 100.0
                } else {
                    0.0
                };
                (Some(average), Some(self.cpu_peak_pct))
            }
            _ => {
                unavailable.insert("cpu");
                (None, None)
            }
        };
        let cpus = self.logical_cpus.filter(|cpus| *cpus > 0);
        let (machine_avg, machine_peak) = match (cpus, cpu_avg, cpu_peak) {
            (Some(cpus), Some(avg), Some(peak)) => {
                (Some(avg / f64::from(cpus)), Some(peak / f64::from(cpus)))
            }
            (None, Some(_), Some(_)) => {
                unavailable.insert("cpus");
                (None, None)
            }
            _ => (None, None),
        };

        let working_set_peak = self.working_set_peak;
        let private_peak = self.private_peak;
        if working_set_peak.is_none() || private_peak.is_none() {
            unavailable.insert("memory");
        }
        let private_delta = match (self.private_start, self.private_end) {
            (Some(start), Some(end)) => Some(signed_delta_u64(start, end)),
            _ => {
                unavailable.insert("memory");
                None
            }
        };
        let handles_delta = match (self.handles_start, self.handles_end) {
            (Some(start), Some(end)) => Some(i64::from(end) - i64::from(start)),
            _ => {
                unavailable.insert("handles");
                None
            }
        };
        if !self.io_measured {
            unavailable.insert("io");
        }

        let mut fields = vec![
            format!("t={t_ms}"),
            format!("pid={}", self.agent_pid),
            "event=resource_summary".to_owned(),
            format!("launch_id={}", self.launch_id),
            format!("session={}", self.session_id),
            format!("client_pid={}", self.client_pid),
            "scope=process".to_owned(),
            format!("shared={}", u8::from(self.max_sessions > 1)),
            format!("max_sessions={}", self.max_sessions.max(1)),
            format!("end_reason={reason}"),
            format!("duration_ms={duration_ms}"),
            format!("samples_ok={}", self.samples_ok),
            format!("samples_skipped={}", self.samples_skipped),
            format!("cpus={}", number_or_unavailable(cpus)),
            format!("cpu_avg_pct={}", percent(cpu_avg)),
            format!("cpu_peak_pct={}", percent(cpu_peak)),
            format!("cpu_machine_avg_pct={}", percent(machine_avg)),
            format!("cpu_machine_peak_pct={}", percent(machine_peak)),
            format!(
                "working_set_peak_bytes={}",
                number_or_unavailable(working_set_peak)
            ),
            format!("private_peak_bytes={}", number_or_unavailable(private_peak)),
            format!(
                "private_delta_bytes={}",
                number_or_unavailable(private_delta)
            ),
            format!("handles_delta={}", number_or_unavailable(handles_delta)),
            format!(
                "io_read_total_bytes={}",
                number_or_unavailable(self.io_measured.then_some(self.io_read_total))
            ),
            format!(
                "io_write_total_bytes={}",
                number_or_unavailable(self.io_measured.then_some(self.io_write_total))
            ),
        ];
        if !unavailable.is_empty() {
            let list = unavailable
                .iter()
                .map(|group| format!("{group}:{METRIC_UNAVAILABLE_CODE}"))
                .collect::<Vec<_>>()
                .join(",");
            fields.push(format!("unavailable={list}"));
        }
        fields.join(" ")
    }
}

fn number_or_unavailable<T: std::fmt::Display>(value: Option<T>) -> String {
    match value {
        Some(value) => value.to_string(),
        None => "unavailable".to_owned(),
    }
}

fn percent(value: Option<f64>) -> String {
    match value {
        Some(value) => format!("{value:.2}"),
        None => "unavailable".to_owned(),
    }
}

fn signed_delta_u64(start: u64, end: u64) -> i64 {
    let delta = i128::from(end) - i128::from(start);
    delta.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn append_lines(dir: &Path, lines: &[String]) {
    if lines.is_empty() {
        return;
    }
    let _ = std::fs::create_dir_all(dir);
    let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(LOG_FILE))
    else {
        return;
    };
    for line in lines {
        let _ = file.write_all(line.as_bytes());
        let _ = file.write_all(b"\n");
    }
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Один фоновый поток замеров на процесс агента.
pub(crate) struct ResourceMonitor {
    shared: Arc<MonitorShared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

struct MonitorShared {
    agent_pid: u32,
    agent_started_ms: u64,
    period: Duration,
    state: Mutex<MonitorState>,
    wake: Condvar,
    stopped: AtomicBool,
}

struct MonitorState {
    source: Box<dyn MetricsSource>,
    attempts: BTreeMap<u64, ActiveAttempt>,
    next_key: u64,
}

struct ActiveAttempt {
    stats: AttemptStats,
    log_dir: PathBuf,
    started: Instant,
    started_t_ms: u64,
    last_sample: Instant,
    next_due: Instant,
}

/// Управление одной попыткой: PID клиента, завершение и итоговая запись.
#[derive(Clone)]
pub(crate) struct AttemptHandle {
    shared: Arc<MonitorShared>,
    key: u64,
    session_id: u32,
    launch_id: String,
    dump: Arc<Mutex<Option<EventDump>>>,
}

impl std::fmt::Debug for AttemptHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttemptHandle")
            .field("key", &self.key)
            .field("session_id", &self.session_id)
            .finish()
    }
}

impl AttemptHandle {
    /// Идентификатор попытки, совпадающий с `launch_id` в журнале замеров.
    pub(crate) fn launch_id(&self) -> &str {
        &self.launch_id
    }

    /// Привязывает к попытке обязательный дамп событий. Его итог будет
    /// записан при первом `finish` этой попытки.
    pub(crate) fn set_event_dump(&self, dump: EventDump) {
        *self.dump.lock().expect("дамп событий попытки") = Some(dump);
    }

    /// Обновляет PID клиента в последующих замерах и итоге попытки.
    pub(crate) fn set_client_pid(&self, pid: u32) {
        let mut state = self.shared.state.lock().expect("замеры ресурсов");
        if let Some(attempt) = state.attempts.get_mut(&self.key) {
            attempt.stats.client_pid = pid;
        }
    }

    /// Записывает последний замер, итог и завершает дамп событий один раз.
    /// Повторный вызов ничего не делает: исходный результат сценария и
    /// закрытие попытки не меняются.
    pub(crate) fn finish(&self, reason: &str) {
        let mut state = self.shared.state.lock().expect("замеры ресурсов");
        finish_one(&mut state, self.key, reason);
        drop(state);
        self.shared.wake.notify_all();
        let dump = self.dump.lock().expect("дамп событий попытки").take();
        if let Some(dump) = dump {
            dump.record(format_args!(
                "event=attempt_finish session={} launch_id={} reason={reason}",
                self.session_id, self.launch_id
            ));
            dump.finish(reason);
        }
    }
}

impl ResourceMonitor {
    pub(crate) fn start(agent_pid: u32, agent_started_ms: u64) -> Self {
        Self::with_source(
            agent_pid,
            agent_started_ms,
            SAMPLE_PERIOD,
            platform_source(),
        )
    }

    fn with_source(
        agent_pid: u32,
        agent_started_ms: u64,
        period: Duration,
        source: Box<dyn MetricsSource>,
    ) -> Self {
        let shared = Arc::new(MonitorShared {
            agent_pid,
            agent_started_ms,
            period,
            state: Mutex::new(MonitorState {
                source,
                attempts: BTreeMap::new(),
                next_key: 1,
            }),
            wake: Condvar::new(),
            stopped: AtomicBool::new(false),
        });
        let worker_shared = Arc::clone(&shared);
        let worker = std::thread::Builder::new()
            .name("ghostline-resources".to_owned())
            .spawn(move || worker_loop(worker_shared))
            .ok();
        Self {
            shared,
            worker: Mutex::new(worker),
        }
    }

    /// Начинает попытку и сразу пишет начальный замер. Идентификатор запуска
    /// включает время старта агента, PID и номер сессии, поэтому попытки
    /// разных запусков и повторные запуски различимы.
    pub(crate) fn start_attempt(&self, session_id: u32, log_dir: PathBuf) -> AttemptHandle {
        let mut state = self.shared.state.lock().expect("замеры ресурсов");
        let key = state.next_key;
        state.next_key = state.next_key.wrapping_add(1);
        let now = Instant::now();
        let t_ms = tick_ms();
        let raw = state.source.sample();
        let launch_id = format!(
            "{}-{}-{session_id}",
            self.shared.agent_started_ms, self.shared.agent_pid
        );
        let active_sessions = state.attempts.len() + 1;
        for attempt in state.attempts.values_mut() {
            attempt.stats.note_active_sessions(active_sessions);
        }
        let handle_launch_id = launch_id.clone();
        let mut stats = AttemptStats::new(launch_id, session_id, self.shared.agent_pid, t_ms);
        let lines = stats.sample(t_ms, 0, active_sessions, &raw);
        let attempt = ActiveAttempt {
            stats,
            log_dir: log_dir.clone(),
            started: now,
            started_t_ms: t_ms,
            last_sample: now,
            next_due: now + self.shared.period,
        };
        state.attempts.insert(key, attempt);
        append_lines(&log_dir, &lines);
        drop(state);
        self.shared.wake.notify_all();
        AttemptHandle {
            shared: Arc::clone(&self.shared),
            key,
            session_id,
            launch_id: handle_launch_id,
            dump: Arc::new(Mutex::new(None)),
        }
    }

    /// Завершает все активные попытки при остановке агента до выхода
    /// процесса: итог каждой попытки гарантированно попадает в журнал.
    pub(crate) fn finish_all(&self, reason: &str) {
        let mut state = self.shared.state.lock().expect("замеры ресурсов");
        let keys: Vec<u64> = state.attempts.keys().copied().collect();
        for key in keys {
            finish_one(&mut state, key, reason);
        }
        drop(state);
        self.shared.wake.notify_all();
    }
}

impl Drop for ResourceMonitor {
    fn drop(&mut self) {
        self.finish_all("shutdown");
        {
            let _state = self.shared.state.lock().expect("замеры ресурсов");
            self.shared.stopped.store(true, Ordering::Relaxed);
            self.shared.wake.notify_all();
        }
        if let Ok(mut worker) = self.worker.lock()
            && let Some(handle) = worker.take()
        {
            let _ = handle.join();
        }
    }
}

fn finish_one(state: &mut MonitorState, key: u64, reason: &str) {
    if !state.attempts.contains_key(&key) {
        return;
    }
    let active_sessions = state.attempts.len();
    let now = Instant::now();
    let raw = state.source.sample();
    let (lines, log_dir) = {
        let attempt = state
            .attempts
            .get_mut(&key)
            .expect("попытка проверена выше");
        let elapsed_ms = duration_ms(now.saturating_duration_since(attempt.started));
        let t_ms = attempt.started_t_ms.saturating_add(elapsed_ms);
        let interval_ms = duration_ms(now.saturating_duration_since(attempt.last_sample));
        let mut lines = attempt
            .stats
            .sample(t_ms, interval_ms, active_sessions, &raw);
        lines.push(attempt.stats.summary(t_ms, elapsed_ms, reason));
        (lines, attempt.log_dir.clone())
    };
    state.attempts.remove(&key);
    append_lines(&log_dir, &lines);
}

fn worker_loop(shared: Arc<MonitorShared>) {
    let mut state = shared.state.lock().expect("замеры ресурсов");
    loop {
        if shared.stopped.load(Ordering::Relaxed) {
            break;
        }
        let now = Instant::now();
        let due: Vec<u64> = state
            .attempts
            .iter()
            .filter(|(_, attempt)| attempt.next_due <= now)
            .map(|(key, _)| *key)
            .collect();
        if !due.is_empty() {
            let raw = state.source.sample();
            let sample_time = Instant::now();
            let active_sessions = state.attempts.len();
            for key in due {
                let (lines, log_dir) = {
                    let Some(attempt) = state.attempts.get_mut(&key) else {
                        continue;
                    };
                    let elapsed_ms =
                        duration_ms(sample_time.saturating_duration_since(attempt.started));
                    let t_ms = attempt.started_t_ms.saturating_add(elapsed_ms);
                    let interval_ms =
                        duration_ms(sample_time.saturating_duration_since(attempt.last_sample));
                    let lines = attempt
                        .stats
                        .sample(t_ms, interval_ms, active_sessions, &raw);
                    attempt.last_sample = sample_time;
                    attempt.next_due = sample_time + shared.period;
                    (lines, attempt.log_dir.clone())
                };
                append_lines(&log_dir, &lines);
            }
            continue;
        }
        let timeout = state
            .attempts
            .values()
            .map(|attempt| attempt.next_due.saturating_duration_since(now))
            .min()
            .unwrap_or(Duration::from_secs(60));
        let result = shared
            .wake
            .wait_timeout(state, timeout)
            .expect("ожидание замера ресурсов");
        state = result.0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ghostline-resources-{name}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("каталог теста");
        dir
    }

    fn raw(
        cpu_ms: u64,
        working_set: u64,
        private: u64,
        handles: u32,
        io_read: u64,
        io_write: u64,
        cpus: u32,
    ) -> RawMetrics {
        RawMetrics {
            cpu_ticks_100ns: Some(cpu_ms * 10_000),
            working_set_bytes: Some(working_set),
            private_bytes: Some(private),
            handles: Some(handles),
            io_read_bytes: Some(io_read),
            io_write_bytes: Some(io_write),
            logical_cpus: Some(cpus),
            errors: Vec::new(),
        }
    }

    fn field<'a>(line: &'a str, name: &str) -> &'a str {
        line.split(' ')
            .find_map(|part| part.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("в строке нет {name}=: {line}"))
    }

    #[derive(Clone)]
    struct FakeSource {
        state: Arc<Mutex<RawMetrics>>,
    }

    impl MetricsSource for FakeSource {
        fn sample(&mut self) -> RawMetrics {
            self.state.lock().expect("метрики").clone()
        }
    }

    #[test]
    fn sample_and_summary_use_actual_interval_units_and_peaks() {
        let mut stats = AttemptStats::new("100-42-1".to_owned(), 1, 42, 1_000_000);
        let initial = stats.sample(1_000_000, 0, 1, &raw(10, 1000, 500, 10, 100, 200, 4));
        assert_eq!(initial.len(), 1);
        let line = &initial[0];
        assert_eq!(field(line, "event"), "resource_sample");
        assert_eq!(field(line, "launch_id"), "100-42-1");
        assert_eq!(field(line, "pid"), "42");
        assert_eq!(field(line, "scope"), "process");
        assert_eq!(field(line, "shared"), "0");
        assert_eq!(field(line, "active_sessions"), "1");
        assert_eq!(field(line, "interval_ms"), "0");
        assert_eq!(field(line, "cpu_ms"), "10");
        assert_eq!(field(line, "cpu_pct"), "0.00");
        assert_eq!(field(line, "io_read_bytes"), "0");
        assert_eq!(field(line, "io_write_bytes"), "0");

        // 200 мс процессорного времени за 2000 мс: 10% одного CPU и 2.5% машины из 4 CPU.
        let second = stats.sample(1_002_000, 2000, 2, &raw(210, 2000, 800, 14, 1300, 1500, 4));
        assert_eq!(second.len(), 1);
        let line = &second[0];
        assert_eq!(field(line, "shared"), "1");
        assert_eq!(field(line, "active_sessions"), "2");
        assert_eq!(field(line, "interval_ms"), "2000");
        assert_eq!(field(line, "cpu_ms"), "210");
        assert_eq!(field(line, "cpu_pct"), "10.00");
        assert_eq!(field(line, "cpu_machine_pct"), "2.50");
        assert_eq!(field(line, "io_read_bytes"), "1200");
        assert_eq!(field(line, "io_write_bytes"), "1300");

        let third = stats.sample(1_004_000, 2000, 1, &raw(410, 1800, 700, 12, 1400, 1600, 4));
        assert_eq!(third.len(), 1);

        let summary = stats.summary(1_004_000, 4000, "close");
        assert_eq!(field(&summary, "event"), "resource_summary");
        assert_eq!(field(&summary, "shared"), "1");
        assert_eq!(field(&summary, "max_sessions"), "2");
        assert_eq!(field(&summary, "end_reason"), "close");
        assert_eq!(field(&summary, "duration_ms"), "4000");
        assert_eq!(field(&summary, "samples_ok"), "3");
        assert_eq!(field(&summary, "samples_skipped"), "0");
        assert_eq!(field(&summary, "cpu_avg_pct"), "10.00");
        assert_eq!(field(&summary, "cpu_peak_pct"), "10.00");
        assert_eq!(field(&summary, "cpu_machine_avg_pct"), "2.50");
        assert_eq!(field(&summary, "cpu_machine_peak_pct"), "2.50");
        assert_eq!(field(&summary, "working_set_peak_bytes"), "2000");
        assert_eq!(field(&summary, "private_peak_bytes"), "800");
        assert_eq!(field(&summary, "private_delta_bytes"), "200");
        assert_eq!(field(&summary, "handles_delta"), "2");
        assert_eq!(field(&summary, "io_read_total_bytes"), "1300");
        assert_eq!(field(&summary, "io_write_total_bytes"), "1400");
        assert!(!summary.contains("unavailable="), "итог: {summary}");
    }

    #[test]
    fn unavailable_metric_has_code_explanation_and_keeps_result() {
        let mut stats = AttemptStats::new("100-42-2".to_owned(), 2, 42, 1_000_000);
        let mut broken = raw(10, 1000, 500, 10, 100, 200, 4);
        broken.working_set_bytes = None;
        broken.private_bytes = None;
        broken.errors.push(MetricError::new(
            "memory",
            "GetProcessMemoryInfo: ошибка WinAPI 5",
        ));

        let first = stats.sample(1_000_000, 0, 1, &broken);
        assert_eq!(first.len(), 2, "ожидались замер и диагностика: {first:?}");
        let line = &first[0];
        assert_eq!(field(line, "working_set_bytes"), "unavailable");
        assert_eq!(field(line, "private_bytes"), "unavailable");
        assert_eq!(field(line, "unavailable"), "memory:ERR-GL-026");
        assert_eq!(field(line, "cpu_ms"), "10");
        let diagnostic = &first[1];
        assert!(diagnostic.contains("ERR-GL-026"), "{diagnostic}");
        assert!(diagnostic.contains("session=2"), "{diagnostic}");
        assert!(diagnostic.contains("launch_id=100-42-2"), "{diagnostic}");
        assert!(
            diagnostic.contains("показатель memory недоступен"),
            "{diagnostic}"
        );
        assert!(diagnostic.contains("ошибка WinAPI 5"), "{diagnostic}");

        // Повторный отказ той же группы не повторяет диагностику в каждом замере.
        let second = stats.sample(1_002_000, 2000, 1, &broken);
        assert_eq!(second.len(), 1);
        assert_eq!(field(&second[0], "unavailable"), "memory:ERR-GL-026");

        let summary = stats.summary(1_002_000, 2000, "error");
        assert_eq!(field(&summary, "end_reason"), "error");
        assert_eq!(field(&summary, "samples_ok"), "0");
        assert_eq!(field(&summary, "samples_skipped"), "2");
        assert_eq!(field(&summary, "working_set_peak_bytes"), "unavailable");
        assert_eq!(field(&summary, "private_peak_bytes"), "unavailable");
        assert_eq!(field(&summary, "private_delta_bytes"), "unavailable");
        assert_eq!(field(&summary, "unavailable"), "memory:ERR-GL-026");
        assert_eq!(field(&summary, "cpu_avg_pct"), "0.00");
        assert_eq!(field(&summary, "cpu_peak_pct"), "0.00");
    }

    #[test]
    fn repeated_attempts_start_with_independent_baselines() {
        let state = Arc::new(Mutex::new(raw(100, 1000, 500, 10, 100, 200, 4)));
        let monitor = ResourceMonitor::with_source(
            77,
            1_700_000_000_000,
            Duration::from_secs(60),
            Box::new(FakeSource {
                state: Arc::clone(&state),
            }),
        );
        let dir = temp_dir("repeated");

        let first = monitor.start_attempt(1, dir.clone());
        *state.lock().unwrap() = raw(900, 1200, 700, 12, 5000, 6000, 4);
        std::thread::sleep(Duration::from_millis(5));
        first.finish("close");

        *state.lock().unwrap() = raw(2000, 1500, 800, 13, 9000, 10000, 4);
        let second = monitor.start_attempt(2, dir.clone());
        second.finish("close");

        let text = std::fs::read_to_string(dir.join(LOG_FILE)).expect("журнал");
        let summaries: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("event=resource_summary"))
            .collect();
        assert_eq!(summaries.len(), 2, "журнал: {text}");
        let first_summary = summaries
            .iter()
            .find(|line| field(line, "launch_id") == "1700000000000-77-1")
            .expect("итог первой попытки");
        assert_eq!(field(first_summary, "io_read_total_bytes"), "4900");
        assert_eq!(field(first_summary, "io_write_total_bytes"), "5800");
        let second_summary = summaries
            .iter()
            .find(|line| field(line, "launch_id") == "1700000000000-77-2")
            .expect("итог второй попытки");
        assert_eq!(field(second_summary, "io_read_total_bytes"), "0");
        assert_eq!(field(second_summary, "io_write_total_bytes"), "0");
        assert_eq!(field(second_summary, "cpu_peak_pct"), "0.00");
        assert_eq!(field(second_summary, "private_delta_bytes"), "0");
        let second_start = text
            .lines()
            .find(|line| {
                line.contains("event=resource_sample")
                    && field(line, "launch_id") == "1700000000000-77-2"
            })
            .expect("начальный замер второй попытки");
        assert_eq!(field(second_start, "cpu_pct"), "0.00");
        assert_eq!(field(second_start, "io_read_bytes"), "0");
        assert_eq!(field(second_start, "io_write_bytes"), "0");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn monitor_writes_periodic_samples_shared_flag_and_final_summary() {
        let state = Arc::new(Mutex::new(raw(10, 1000, 500, 10, 100, 200, 4)));
        let monitor = ResourceMonitor::with_source(
            77,
            1_700_000_000_000,
            Duration::from_millis(10),
            Box::new(FakeSource {
                state: Arc::clone(&state),
            }),
        );
        let dir = temp_dir("monitor");
        let first = monitor.start_attempt(1, dir.clone());
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let text = std::fs::read_to_string(dir.join(LOG_FILE)).unwrap_or_default();
            if text.matches("event=resource_sample").count() >= 2 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "нет периодического замера: {text}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        first.set_client_pid(4242);
        let second = monitor.start_attempt(2, dir.clone());
        let text = std::fs::read_to_string(dir.join(LOG_FILE)).expect("журнал");
        assert!(
            text.lines().any(|line| {
                line.contains("event=resource_sample")
                    && field(line, "launch_id") == "1700000000000-77-2"
                    && field(line, "shared") == "1"
                    && field(line, "active_sessions") == "2"
            }),
            "журнал: {text}"
        );

        first.finish("close");
        let after_finish = std::fs::read_to_string(dir.join(LOG_FILE)).expect("журнал");
        let first_summary = after_finish
            .lines()
            .find(|line| {
                line.contains("event=resource_summary")
                    && field(line, "launch_id") == "1700000000000-77-1"
            })
            .expect("итог первой попытки");
        assert_eq!(field(first_summary, "end_reason"), "close");
        assert_eq!(field(first_summary, "client_pid"), "4242");
        assert_eq!(field(first_summary, "max_sessions"), "2");
        assert_eq!(field(first_summary, "shared"), "1");

        // Повторное завершение и прошедшее время не добавляют строк попытки.
        first.finish("error");
        std::thread::sleep(Duration::from_millis(30));
        let later = std::fs::read_to_string(dir.join(LOG_FILE)).expect("журнал");
        let first_lines = later
            .lines()
            .filter(|line| field(line, "launch_id") == "1700000000000-77-1")
            .count();
        let finish_lines = after_finish
            .lines()
            .filter(|line| field(line, "launch_id") == "1700000000000-77-1")
            .count();
        assert_eq!(first_lines, finish_lines, "журнал: {later}");

        second.finish("stop");
        let final_text = std::fs::read_to_string(dir.join(LOG_FILE)).expect("журнал");
        let summaries: Vec<&str> = final_text
            .lines()
            .filter(|line| line.contains("event=resource_summary"))
            .collect();
        assert_eq!(summaries.len(), 2, "журнал: {final_text}");
        assert!(summaries.iter().any(|line| {
            field(line, "launch_id") == "1700000000000-77-1" && field(line, "end_reason") == "close"
        }));
        assert!(summaries.iter().any(|line| {
            field(line, "launch_id") == "1700000000000-77-2"
                && field(line, "end_reason") == "stop"
                && field(line, "max_sessions") == "2"
                && field(line, "shared") == "1"
        }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finish_all_records_every_summary_once_before_exit() {
        let state = Arc::new(Mutex::new(raw(10, 1000, 500, 10, 100, 200, 4)));
        let monitor = ResourceMonitor::with_source(
            77,
            1_700_000_000_000,
            Duration::from_secs(60),
            Box::new(FakeSource {
                state: Arc::clone(&state),
            }),
        );
        let dir = temp_dir("shutdown");
        let first = monitor.start_attempt(1, dir.clone());
        let second = monitor.start_attempt(2, dir.clone());
        monitor.finish_all("shutdown");
        let text = std::fs::read_to_string(dir.join(LOG_FILE)).expect("журнал");
        assert_eq!(text.matches("event=resource_summary").count(), 2);
        assert_eq!(text.matches("end_reason=shutdown").count(), 2);

        first.finish("close");
        second.finish("error");
        let after = std::fs::read_to_string(dir.join(LOG_FILE)).expect("журнал");
        assert_eq!(after, text, "после остановки новых строк быть не должно");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
