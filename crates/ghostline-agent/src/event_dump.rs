//! Обязательный локальный дамп событий одной попытки запуска клиента.
//!
//! Дамп ведётся отдельно от обычной трассы и переносимых журналов: каталог
//! `<log_dir>/event-dump/<launch_id>/` содержит нумерованные части
//! `part-0001.log`, `part-0002.log`, ... Части не перезаписываются, поэтому
//! начало попытки сохраняется при любом числе ротаций. Формат частей —
//! `schema=2`: каждая строка события получает сквозной `event_seq` в пределах
//! попытки, а `launch_id` и `session` обязательны в каждой строке, включая
//! служебные отметки. Номер управляющего запроса в полезной нагрузке
//! называется `request_seq` и не пересекается с `event_seq`. Итоговая строка
//! `event=dump_summary` явно сообщает полноту (`complete=1|0`) и число потерь.
//! При пропуске очереди пишется `event=dump_loss`, при отказе записи —
//! `event=dump_incomplete` (если доступна запись) и ошибка в
//! `ghostline-agent.log`. Отсутствие итоговой строки означает, что дамп
//! неполон.

use crate::client::tick_ms;
use crate::diag;
use ghostline_proto::control::{CONTROL_VERSION, Status};
use std::fmt;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

const DUMP_DIR: &str = "event-dump";
/// Версия формата частей и строк дампа событий.
pub(crate) const SCHEMA_VERSION: u32 = 2;
/// Лимит одной части дампа событий. После него открывается следующая часть;
/// прежние части остаются на диске.
pub(crate) const PART_LIMIT: u64 = 8 * 1024 * 1024;
const QUEUE_CAPACITY: usize = 2048;
const WRITE_BATCH: usize = 64;

/// Метаданные попытки, связывающие дамп с запуском, сессией и журналами.
#[derive(Clone, Debug)]
pub(crate) struct EventDumpMeta {
    pub launch_id: String,
    pub session_id: u32,
    pub agent_pid: u32,
    pub agent_version: String,
    pub log_dir: PathBuf,
    pub started_ms: u64,
}

#[derive(Clone)]
pub(crate) struct EventDump {
    shared: Arc<DumpShared>,
}

struct DropStats {
    count: u64,
    first_event_seq: u64,
    last_event_seq: u64,
}

struct DumpShared {
    sender: SyncSender<DumpMessage>,
    dropped: Mutex<DropStats>,
    next_event_seq: AtomicU64,
    finish_started: AtomicBool,
    failed: AtomicBool,
    error: Mutex<Option<String>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    dir: PathBuf,
    session_id: u32,
    launch_id: String,
    log_dir: PathBuf,
}

enum DumpMessage {
    Event { event_seq: u64, line: String },
    Finish { reason: String },
}

impl fmt::Debug for EventDump {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventDump")
            .field("dir", &self.shared.dir)
            .field("failed", &self.shared.failed.load(Ordering::Relaxed))
            .finish()
    }
}

impl EventDump {
    pub(crate) fn start(log_dir: &Path, meta: EventDumpMeta) -> io::Result<Self> {
        Self::start_with_limit(log_dir, meta, PART_LIMIT)
    }

    pub(crate) fn start_with_limit(
        log_dir: &Path,
        meta: EventDumpMeta,
        limit: u64,
    ) -> io::Result<Self> {
        let dir = log_dir.join(DUMP_DIR).join(&meta.launch_id);
        fs::create_dir_all(&dir)?;
        let writer = DumpWriter::create(dir.clone(), meta.clone(), limit)?;
        let (sender, receiver) = mpsc::sync_channel(QUEUE_CAPACITY);
        let shared = Arc::new(DumpShared {
            sender,
            dropped: Mutex::new(DropStats {
                count: 0,
                first_event_seq: u64::MAX,
                last_event_seq: 0,
            }),
            next_event_seq: AtomicU64::new(1),
            finish_started: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            error: Mutex::new(None),
            worker: Mutex::new(None),
            dir,
            session_id: meta.session_id,
            launch_id: meta.launch_id.clone(),
            log_dir: log_dir.to_path_buf(),
        });
        let worker_shared = Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("ghostline-events".to_owned())
            .spawn(move || {
                let mut writer = writer;
                if let Err(error) = write_events(&mut writer, &receiver, &worker_shared) {
                    writer.write_marker(&format!(
                        "t={} pid={} session={} launch_id={} event=dump_incomplete reason=write_error\n",
                        tick_ms(),
                        std::process::id(),
                        worker_shared.session_id,
                        worker_shared.launch_id
                    ));
                    worker_shared.failed.store(true, Ordering::Release);
                    *worker_shared.error.lock().expect("ошибка дампа событий") =
                        Some(error.to_string());
                    diag::log_error(
                        &worker_shared.log_dir,
                        worker_shared.session_id,
                        Status::NotReady,
                        &format!("дамп событий: {error}"),
                    );
                }
            })?;
        *shared.worker.lock().expect("поток дампа событий") = Some(handle);
        Ok(Self { shared })
    }

    /// Добавляет событие в дамп, не блокируя поток сессии. При переполнении
    /// очереди событие пропускается, а счётчик потерь попадёт в дамп отдельной
    /// строкой `event=dump_loss`.
    pub(crate) fn record(&self, entry: fmt::Arguments<'_>) {
        if self.shared.finish_started.load(Ordering::Acquire) {
            return;
        }
        let event_seq = self.shared.next_event_seq.fetch_add(1, Ordering::Relaxed);
        let body = format!("{entry}").replace(['\r', '\n'], " ");
        let line = format!(
            "event_seq={event_seq} t={} pid={} launch_id={} {body}\n",
            tick_ms(),
            std::process::id(),
            self.shared.launch_id
        );
        match self
            .shared
            .sender
            .try_send(DumpMessage::Event { event_seq, line })
        {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.shared.note_dropped(event_seq);
            }
        }
    }

    /// Причина отказа записи, если фоновый поток не смог продолжить дамп.
    pub(crate) fn failure(&self) -> Option<String> {
        if !self.shared.failed.load(Ordering::Acquire) {
            return None;
        }
        self.shared
            .error
            .lock()
            .ok()
            .and_then(|error| error.clone())
    }

    /// Дописывает доступные события, итог полноты и останавливает поток.
    /// Повторный вызов ничего не делает.
    pub(crate) fn finish(&self, reason: &str) {
        if self.shared.finish_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.shared.sender.send(DumpMessage::Finish {
            reason: reason.to_owned(),
        });
        let handle = self
            .shared
            .worker
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

impl DumpShared {
    fn note_dropped(&self, event_seq: u64) {
        let mut dropped = self.dropped.lock().expect("потери дампа событий");
        dropped.count = dropped.count.saturating_add(1);
        dropped.first_event_seq = dropped.first_event_seq.min(event_seq);
        dropped.last_event_seq = dropped.last_event_seq.max(event_seq);
    }

    fn take_dropped(&self) -> Option<DropStats> {
        let mut dropped = self.dropped.lock().expect("потери дампа событий");
        if dropped.count == 0 {
            return None;
        }
        let taken = DropStats {
            count: dropped.count,
            first_event_seq: dropped.first_event_seq,
            last_event_seq: dropped.last_event_seq,
        };
        dropped.count = 0;
        dropped.first_event_seq = u64::MAX;
        dropped.last_event_seq = 0;
        Some(taken)
    }
}

/// Безопасное поле заголовка/события: без переводов строк и с экранированием.
pub(crate) fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\r' | '\n' => out.push(' '),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

struct DumpWriter {
    dir: PathBuf,
    meta: EventDumpMeta,
    limit: u64,
    part: u32,
    writer: Option<BufWriter<File>>,
    size: u64,
    part_has_event: bool,
}

impl DumpWriter {
    fn create(dir: PathBuf, meta: EventDumpMeta, limit: u64) -> io::Result<Self> {
        let mut writer = Self {
            dir,
            meta,
            limit,
            part: 0,
            writer: None,
            size: 0,
            part_has_event: false,
        };
        writer.open_next_part()?;
        Ok(writer)
    }

    fn open_next_part(&mut self) -> io::Result<()> {
        if let Some(writer) = self.writer.as_mut() {
            writer.flush()?;
        }
        let next = self
            .part
            .checked_add(1)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "части дампа исчерпаны"))?;
        let path = self.dir.join(format!("part-{next:04}.log"));
        // create_new не позволяет перезаписать часть прежней попытки.
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        let mut buffered = BufWriter::new(file);
        let mut header = String::new();
        let _ = writeln!(
            header,
            "# ghostline_event_dump schema={SCHEMA_VERSION} agent_version={} control_protocol={CONTROL_VERSION} launch_id={} session={} agent_pid={} part={next:04} part_limit_bytes={} started_ms={} log_dir={}",
            quote(&self.meta.agent_version),
            quote(&self.meta.launch_id),
            self.meta.session_id,
            self.meta.agent_pid,
            self.limit,
            self.meta.started_ms,
            quote(&self.meta.log_dir.display().to_string())
        );
        buffered.write_all(header.as_bytes())?;
        self.part = next;
        self.size = header.len() as u64;
        self.part_has_event = false;
        self.writer = Some(buffered);
        Ok(())
    }

    fn rotate_if_needed(&mut self, bytes: u64) -> io::Result<()> {
        if self.part_has_event && self.size.saturating_add(bytes) > self.limit {
            self.open_next_part()?;
        }
        Ok(())
    }

    fn write_line(&mut self, line: &str) -> io::Result<()> {
        let bytes = line.len() as u64;
        self.rotate_if_needed(bytes)?;
        let writer = self.writer.as_mut().expect("часть дампа открыта");
        writer.write_all(line.as_bytes())?;
        self.size = self.size.saturating_add(bytes);
        self.part_has_event = true;
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.writer.as_mut() {
            Some(writer) => writer.flush(),
            None => Ok(()),
        }
    }

    /// Последняя попытка оставить отметку в уже открытой части при ошибке.
    fn write_marker(&mut self, line: &str) {
        if let Some(writer) = self.writer.as_mut() {
            let _ = writer.write_all(line.as_bytes());
            let _ = writer.flush();
        }
    }
}

fn write_events(
    writer: &mut DumpWriter,
    receiver: &Receiver<DumpMessage>,
    shared: &DumpShared,
) -> io::Result<()> {
    let mut last_event_seq: Option<u64> = None;
    let mut total_lost = 0_u64;
    loop {
        match receiver.recv() {
            Ok(DumpMessage::Event { event_seq, line }) => {
                write_pending_loss(writer, shared, &mut total_lost, last_event_seq)?;
                writer.write_line(&line)?;
                last_event_seq = Some(event_seq);
                let mut finish: Option<String> = None;
                for _ in 0..WRITE_BATCH - 1 {
                    match receiver.try_recv() {
                        Ok(DumpMessage::Event { event_seq, line }) => {
                            write_pending_loss(writer, shared, &mut total_lost, last_event_seq)?;
                            writer.write_line(&line)?;
                            last_event_seq = Some(event_seq);
                        }
                        Ok(DumpMessage::Finish { reason }) => {
                            finish = Some(reason);
                            break;
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => {
                            finish = Some("finish_channel_closed".to_owned());
                            break;
                        }
                    }
                }
                writer.flush()?;
                if let Some(reason) = finish {
                    return write_summary(
                        writer,
                        shared,
                        &mut total_lost,
                        last_event_seq,
                        &reason,
                        reason != "finish_channel_closed",
                    );
                }
            }
            Ok(DumpMessage::Finish { reason }) => {
                // Забираем всё, что успело попасть в очередь до завершения.
                loop {
                    match receiver.try_recv() {
                        Ok(DumpMessage::Event { event_seq, line }) => {
                            write_pending_loss(writer, shared, &mut total_lost, last_event_seq)?;
                            writer.write_line(&line)?;
                            last_event_seq = Some(event_seq);
                        }
                        Ok(DumpMessage::Finish { .. }) => break,
                        Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
                    }
                }
                return write_summary(
                    writer,
                    shared,
                    &mut total_lost,
                    last_event_seq,
                    &reason,
                    true,
                );
            }
            Err(mpsc::RecvError) => {
                return write_summary(
                    writer,
                    shared,
                    &mut total_lost,
                    last_event_seq,
                    "finish_channel_closed",
                    false,
                );
            }
        }
    }
}

fn write_pending_loss(
    writer: &mut DumpWriter,
    shared: &DumpShared,
    total_lost: &mut u64,
    _last_event_seq: Option<u64>,
) -> io::Result<()> {
    let Some(dropped) = shared.take_dropped() else {
        return Ok(());
    };
    *total_lost = total_lost.saturating_add(dropped.count);
    let line = format!(
        "t={} pid={} session={} launch_id={} event=dump_loss count={} first_event_seq={} last_event_seq={}\n",
        tick_ms(),
        std::process::id(),
        writer.meta.session_id,
        writer.meta.launch_id,
        dropped.count,
        dropped.first_event_seq,
        dropped.last_event_seq
    );
    writer.write_line(&line)
}

fn write_summary(
    writer: &mut DumpWriter,
    shared: &DumpShared,
    total_lost: &mut u64,
    last_event_seq: Option<u64>,
    reason: &str,
    finish_requested: bool,
) -> io::Result<()> {
    write_pending_loss(writer, shared, total_lost, last_event_seq)?;
    let complete = finish_requested && *total_lost == 0;
    let last = last_event_seq
        .map(|event_seq| event_seq.to_string())
        .unwrap_or_else(|| "0".to_owned());
    let reason = reason.replace(['\r', '\n'], " ");
    let session_id = writer.meta.session_id;
    let launch_id = writer.meta.launch_id.clone();
    let build = |parts: u32| {
        format!(
            "t={} pid={} session={} launch_id={} event=dump_summary complete={} lost={} parts={} last_event_seq={last} reason={}\n",
            tick_ms(),
            std::process::id(),
            session_id,
            launch_id,
            u8::from(complete),
            *total_lost,
            parts,
            quote(&reason)
        )
    };
    let mut line = build(writer.part);
    if writer.part_has_event && writer.size.saturating_add(line.len() as u64) > writer.limit {
        writer.open_next_part()?;
        line = build(writer.part);
    }
    writer.write_line(&line)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ghostline-event-dump-{name}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("каталог теста");
        dir
    }

    fn meta(log_dir: &Path, launch_id: &str, session_id: u32) -> EventDumpMeta {
        EventDumpMeta {
            launch_id: launch_id.to_owned(),
            session_id,
            agent_pid: 4242,
            agent_version: "0.1.300-test".to_owned(),
            log_dir: log_dir.to_owned(),
            started_ms: 1000,
        }
    }

    fn parts(dir: &Path) -> Vec<PathBuf> {
        let mut parts: Vec<_> = fs::read_dir(dir)
            .expect("каталог дампа")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("part-") && name.ends_with(".log"))
            })
            .collect();
        parts.sort();
        parts
    }

    fn summary_line(contents: &str) -> Option<&str> {
        contents
            .lines()
            .find(|line| line.contains("event=dump_summary"))
    }

    fn field_count(line: &str, key: &str) -> usize {
        line.split_whitespace()
            .filter(|field| field.split_once('=').is_some_and(|(name, _)| name == key))
            .count()
    }

    fn assert_record_ids(line: &str, launch_id: &str, session: u32) {
        assert_eq!(field_count(line, "launch_id"), 1, "{line}");
        assert_eq!(field_count(line, "session"), 1, "{line}");
        assert!(line.contains(&format!("launch_id={launch_id} ")), "{line}");
        assert!(line.contains(&format!("session={session}")), "{line}");
    }

    #[test]
    fn preserves_first_record_across_more_than_two_rotations() {
        let root = temp_dir("rotation");
        let dump = EventDump::start_with_limit(&root, meta(&root, "1000-42-1", 1), 512)
            .expect("дамп открыт");
        for index in 0..40 {
            dump.record(format_args!("event=test session=1 index={index}"));
        }
        dump.finish("close");

        let dir = root.join(DUMP_DIR).join("1000-42-1");
        let files = parts(&dir);
        assert!(
            files.len() >= 4,
            "ожидалось не менее трёх ротаций: {files:?}"
        );

        let mut expected_seq = 1_u64;
        let mut first_event_seen = false;
        for (index, path) in files.iter().enumerate() {
            let expected_part = index + 1;
            let name = path.file_name().unwrap().to_str().unwrap();
            assert_eq!(name, format!("part-{expected_part:04}.log"));
            let text = fs::read_to_string(path).expect("часть дампа");
            let header = text.lines().next().expect("заголовок");
            assert!(
                header.starts_with("# ghostline_event_dump schema=2 "),
                "{header}"
            );
            assert!(
                header.contains(&format!("part={expected_part:04}")),
                "{header}"
            );
            assert!(header.contains("launch_id=\"1000-42-1\""), "{header}");
            assert!(
                header.contains("agent_version=\"0.1.300-test\""),
                "{header}"
            );
            assert!(header.contains("control_protocol=2"), "{header}");
            assert!(header.contains("session=1"), "{header}");
            let mut part_events = 0;
            for line in text.lines().skip(1) {
                if line.starts_with("event_seq=") {
                    let seq = line
                        .split_whitespace()
                        .next()
                        .and_then(|field| field.strip_prefix("event_seq="))
                        .and_then(|value| value.parse::<u64>().ok())
                        .expect("event_seq события");
                    assert_eq!(seq, expected_seq, "порядок событий нарушен: {line}");
                    assert_record_ids(line, "1000-42-1", 1);
                    assert_eq!(field_count(line, "seq"), 0, "{line}");
                    assert_eq!(field_count(line, "event_seq"), 1, "{line}");
                    if seq == 1 {
                        assert!(line.contains("event=test session=1 index=0"), "{line}");
                        first_event_seen = true;
                    }
                    expected_seq += 1;
                    part_events += 1;
                }
            }
            if expected_part < files.len() {
                let text = fs::read_to_string(path).unwrap();
                assert!(
                    !text.contains("event=dump_summary"),
                    "итог должен быть только в последней части"
                );
            }
            if index + 1 < files.len() {
                assert!(part_events > 0, "часть без событий: {path:?}");
            }
        }
        assert!(first_event_seen, "первая запись не сохранилась");
        let last_text = fs::read_to_string(files.last().unwrap()).unwrap();
        let summary = summary_line(&last_text).expect("итоговая строка");
        assert_record_ids(summary, "1000-42-1", 1);
        assert_eq!(field_count(summary, "event_seq"), 0, "{summary}");
        assert!(summary.contains("complete=1 lost=0"), "{summary}");
        assert!(
            summary.contains(&format!("parts={}", files.len())),
            "{summary}"
        );
        assert!(
            summary.contains(&format!("last_event_seq={}", expected_seq - 1)),
            "{summary}"
        );
        assert!(summary.contains("reason=\"close\""), "{summary}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn losses_are_marked_and_summary_is_incomplete() {
        let root = temp_dir("loss");
        let dump = EventDump::start(&root, meta(&root, "1000-42-2", 2)).expect("дамп открыт");
        dump.record(format_args!("event=test session=2 index=0"));
        for event_seq in 2..=4 {
            dump.shared.note_dropped(event_seq);
        }
        dump.shared.next_event_seq.store(5, Ordering::Relaxed);
        dump.record(format_args!("event=test session=2 index=1"));
        dump.finish("close");

        let dir = root.join(DUMP_DIR).join("1000-42-2");
        let files = parts(&dir);
        let text = fs::read_to_string(files.last().unwrap()).unwrap();
        let loss = text
            .lines()
            .find(|line| line.contains("event=dump_loss"))
            .unwrap_or_else(|| panic!("нет отметки потери: {text}"));
        assert_record_ids(loss, "1000-42-2", 2);
        assert_eq!(field_count(loss, "event_seq"), 0, "{loss}");
        assert!(loss.contains("count=3"), "{loss}");
        assert!(
            loss.contains("first_event_seq=2 last_event_seq=4"),
            "{loss}"
        );
        let summary = summary_line(&text).expect("итоговая строка");
        assert_record_ids(summary, "1000-42-2", 2);
        assert!(summary.contains("complete=0 lost=3"), "{summary}");
        assert!(summary.contains("last_event_seq=5 "), "{summary}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn schema_two_separates_event_seq_and_request_seq_and_repeats_ids() {
        let root = temp_dir("schema2");
        let dump = EventDump::start(&root, meta(&root, "1000-42-9", 7)).expect("дамп открыт");
        dump.record(format_args!(
            "event=snapshot session=7 connection=3 request_seq=42 generation=1 revision=2"
        ));
        dump.record(format_args!(
            "event=doors_snapshot session=7 connection=3 request_seq=43 generation=1 revision=2"
        ));
        dump.finish("close");

        let text = fs::read_to_string(root.join(DUMP_DIR).join("1000-42-9").join("part-0001.log"))
            .unwrap();
        let lines: Vec<&str> = text.lines().skip(1).collect();
        assert_eq!(lines.len(), 3, "{text}");
        for (index, line) in lines[..2].iter().enumerate() {
            assert_record_ids(line, "1000-42-9", 7);
            assert_eq!(
                field_count(line, "event_seq"),
                1,
                "номер события должен быть event_seq: {line}"
            );
            assert_eq!(
                field_count(line, "seq"),
                0,
                "номер запроса не должен называться seq: {line}"
            );
            assert!(
                line.starts_with(&format!("event_seq={} ", index + 1)),
                "{line}"
            );
        }
        assert!(lines[0].contains("request_seq=42"), "{}", lines[0]);
        assert!(lines[1].contains("request_seq=43"), "{}", lines[1]);
        let summary = lines[2];
        assert_record_ids(summary, "1000-42-9", 7);
        assert_eq!(field_count(summary, "event_seq"), 0, "{summary}");
        assert!(summary.contains("last_event_seq=2 "), "{summary}");
        assert!(summary.contains("complete=1 lost=0"), "{summary}");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn attempts_are_separated_and_prior_parts_are_not_overwritten() {
        let root = temp_dir("attempts");
        let first = EventDump::start(&root, meta(&root, "1000-42-1", 1)).expect("первый дамп");
        first.record(format_args!("event=test session=1 attempt=first"));
        first.finish("close");
        let second = EventDump::start(&root, meta(&root, "1000-42-2", 2)).expect("второй дамп");
        second.record(format_args!("event=test session=2 attempt=second"));
        second.finish("close");

        let first_text =
            fs::read_to_string(root.join(DUMP_DIR).join("1000-42-1").join("part-0001.log"))
                .unwrap();
        let second_text =
            fs::read_to_string(root.join(DUMP_DIR).join("1000-42-2").join("part-0001.log"))
                .unwrap();
        assert!(first_text.contains("attempt=first"), "{first_text}");
        assert!(!first_text.contains("attempt=second"), "{first_text}");
        assert!(second_text.contains("attempt=second"), "{second_text}");
        assert!(!second_text.contains("attempt=first"), "{second_text}");
        assert!(summary_line(&first_text).unwrap().contains("session=1"));
        assert!(summary_line(&second_text).unwrap().contains("session=2"));

        let before =
            fs::read_to_string(root.join(DUMP_DIR).join("1000-42-1").join("part-0001.log"))
                .unwrap();
        assert!(
            EventDump::start(&root, meta(&root, "1000-42-1", 1)).is_err(),
            "повторная попытка не должна перезаписывать часть"
        );
        let after = fs::read_to_string(root.join(DUMP_DIR).join("1000-42-1").join("part-0001.log"))
            .unwrap();
        assert_eq!(before, after);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn write_failure_keeps_available_part_and_marks_incomplete() {
        let root = temp_dir("failure");
        let dump = EventDump::start_with_limit(&root, meta(&root, "1000-42-3", 3), 256)
            .expect("дамп открыт");
        let dir = root.join(DUMP_DIR).join("1000-42-3");
        // Заранее занимаем имя следующей части каталогом: ротация не сможет
        // открыть `part-0002.log`.
        fs::create_dir(dir.join("part-0002.log")).unwrap();
        for index in 0..30 {
            dump.record(format_args!(
                "event=test session=3 index={index} payload=0123456789abcdef0123456789abcdef"
            ));
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while dump.failure().is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(dump.failure().is_some(), "отказ записи не зафиксирован");
        dump.finish("close");

        let first_text = fs::read_to_string(dir.join("part-0001.log")).unwrap();
        assert!(
            first_text.contains("event=test session=3 index=0"),
            "{first_text}"
        );
        assert!(
            first_text.contains("event=dump_incomplete reason=write_error"),
            "{first_text}"
        );
        assert!(
            !first_text.contains("event=dump_summary complete=1"),
            "неполный дамп не должен считаться полным: {first_text}"
        );
        let log = fs::read_to_string(root.join("ghostline-agent.log")).unwrap_or_default();
        assert!(log.contains("дамп событий:"), "{log}");
        fs::remove_dir_all(&root).ok();
    }
}
