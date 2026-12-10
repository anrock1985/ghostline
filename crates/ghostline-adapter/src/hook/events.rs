//! Потокобезопасные буферы между детурами движка и IPC-потоком адаптера.
//!
//! Детур работает в потоке игры, где блокировка или запись в Pipe недопустимы
//! (`INV-GL-11`, `03` §6.4). Поэтому детур только складывает событие в буфер и
//! сразу возвращается. IPC-поток забирает накопленное и отправляет кадры.
//!
//! Кольцо наблюдений **не ждёт**: продюсер пишет в свободную ячейку без
//! мьютекса, поэтому занятость потребителя не приводит к потере. Отбрасывается
//! только наблюдение, для которого нет свободной ячейки, и счётчик `dropped`
//! растёт — это явный сигнал, а не молчаливая пропажа (ср. правило про дыры в
//! `event_seq`). Очередь команд отправки использует обычный мьютекс: её
//! продюсер — IPC-поток, а не детур. Модуль без `cfg(windows)`: логика буферов
//! тестируется на хосте.

use std::cell::UnsafeCell;
use std::collections::VecDeque;
use std::mem::MaybeUninit;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use ghostline_proto::StreamKind;

/// Наблюдение за пакетом: время фиксации и сами байты (полный расшифрованный
/// пакет L2 с `u16 length`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedPacket {
    /// Момент фиксации в миллисекундах (`GetTickCount64` в бою, монотонный счётчик в тестах).
    pub tick_ms: u64,
    /// Флаги `PKT_*` из `ghostline-proto`.
    pub pkt_flags: u8,
    /// Байты пакета как есть.
    pub raw: Vec<u8>,
}

impl ObservedPacket {
    /// Новое наблюдение.
    pub fn new(tick_ms: u64, pkt_flags: u8, raw: Vec<u8>) -> Self {
        Self {
            tick_ms,
            pkt_flags,
            raw,
        }
    }

    /// Поток, к которому принадлежит кадр.
    ///
    /// `RING_IN` общий для игрового и авторизационного соединений, поэтому
    /// признак берётся из флагов, а не из кольца: иначе login/char-select кадры
    /// нельзя было бы отличить от игровых и к ним применили бы чужие опкоды.
    pub fn stream(&self) -> StreamKind {
        if self.pkt_flags & ghostline_proto::PKT_AUTH_STREAM != 0 {
            StreamKind::Login
        } else {
            StreamKind::Game
        }
    }
}

/// Очередь наблюдений фиксированной ёмкости без блокировок на стороне
/// продюсера.
///
/// Реализована как bounded MPMC-очередь Виюкова: продюсер занимает свободную
/// ячейку через `compare_exchange` и не зависит от того, держит ли потребитель
/// очередь. Наблюдение отбрасывается только при переполнении; счётчик
/// `dropped` растёт. Потребитель (IPC-поток) вызывает
/// [`drain`](Self::drain), забирая до `max` наблюдений.
pub struct PacketRing {
    /// Ячейки кольца. `sequence` доказывает, что запись в `entry` завершена
    /// (или что ячейка свободна), поэтому чтение и запись не пересекаются.
    slots: Box<[RingSlot]>,
    mask: usize,
    /// Позиция следующей записи; `dequeue` — позиция следующего чтения.
    enqueue: AtomicUsize,
    dequeue: AtomicUsize,
    dropped: AtomicU64,
    published: AtomicU64,
    /// Поколение, которым помечаются новые наблюдения. Ставится потребителем
    /// при подключении; `0` означает «сеанса нет».
    epoch: AtomicU64,
}

/// Ячейка очереди: номер последовательности и место под наблюдение.
struct RingSlot {
    sequence: AtomicUsize,
    entry: UnsafeCell<MaybeUninit<(u64, ObservedPacket)>>,
}

// SAFETY: доступ к `entry` разрешён только владельцу ячейки, которого
// доказывает `sequence` (см. `try_push`/`drain`).
unsafe impl Send for RingSlot {}
unsafe impl Sync for RingSlot {}

// SAFETY: очередь сама синхронизирует ячейки; `ObservedPacket` — `Send`.
unsafe impl Send for PacketRing {}
unsafe impl Sync for PacketRing {}

impl PacketRing {
    /// Буфер вместимостью `capacity` наблюдений.
    ///
    /// Ёмкость округляется вверх до степени двойки: этого требует маска
    /// кольца. `PacketRing::with_capacity(4096)` даёт ровно 4096 ячеек.
    pub fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.max(1).next_power_of_two();
        let slots = (0..capacity)
            .map(|index| RingSlot {
                sequence: AtomicUsize::new(index),
                entry: UnsafeCell::new(MaybeUninit::uninit()),
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            slots,
            mask: capacity - 1,
            enqueue: AtomicUsize::new(0),
            dequeue: AtomicUsize::new(0),
            dropped: AtomicU64::new(0),
            published: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
        }
    }

    /// Задаёт поколение новых наблюдений (вызывается потребителем при
    /// подключении). Продюсер читает его в [`try_push`](Self::try_push).
    pub fn set_epoch(&self, epoch: u64) {
        self.epoch.store(epoch, Ordering::SeqCst);
    }

    /// Текущее поколение наблюдений.
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    /// Складывает наблюдение, не блокируясь. Возвращает `false`, только если
    /// буфер полон. Наблюдение помечается текущим поколением очереди.
    pub fn try_push(&self, packet: ObservedPacket) -> bool {
        let epoch = self.epoch.load(Ordering::SeqCst);
        let mut position = self.enqueue.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[position & self.mask];
            let sequence = slot.sequence.load(Ordering::Acquire);
            // Разница в `isize` корректна и при переполнении счётчика позиций.
            let distance = sequence as isize - position as isize;
            if distance == 0 {
                match self.enqueue.compare_exchange_weak(
                    position,
                    position.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // SAFETY: ячейка занята этим продюсером до публикации
                        // последовательности; другие потоки её не читают.
                        unsafe { (*slot.entry.get()).write((epoch, packet)) };
                        slot.sequence
                            .store(position.wrapping_add(1), Ordering::Release);
                        self.published.fetch_add(1, Ordering::Relaxed);
                        return true;
                    }
                    Err(actual) => position = actual,
                }
            } else if distance < 0 {
                // Ячейка ещё занята записью прошлого круга — очередь полна.
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            } else {
                position = self.enqueue.load(Ordering::Relaxed);
            }
        }
    }

    /// Забирает до `max` наблюдений **текущего** поколения в порядке фиксации.
    ///
    /// Наблюдения другого (устаревшего) поколения отбрасываются и учитываются
    /// как потери: их нельзя приписать новому наблюдателю задним числом
    /// (шаг 6.2 плана 12).
    pub fn drain(&self, max: usize) -> Vec<ObservedPacket> {
        let current = self.epoch.load(Ordering::SeqCst);
        let mut out = Vec::new();
        while out.len() < max {
            let Some((packet_epoch, packet)) = self.pop_front() else {
                break;
            };
            if packet_epoch == current {
                out.push(packet);
            } else {
                // Событие прежнего поколения: это потеря старого сеанса.
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        out
    }

    /// Забирает одно наблюдение из головы очереди, если оно уже опубликовано.
    fn pop_front(&self) -> Option<(u64, ObservedPacket)> {
        let mut position = self.dequeue.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[position & self.mask];
            let sequence = slot.sequence.load(Ordering::Acquire);
            let distance = sequence as isize - position.wrapping_add(1) as isize;
            if distance == 0 {
                match self.dequeue.compare_exchange_weak(
                    position,
                    position.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // SAFETY: последовательность подтвердила, что запись
                        // завершена; ячейка теперь принадлежит потребителю.
                        let entry = unsafe { (*slot.entry.get()).assume_init_read() };
                        let next_sequence =
                            position.wrapping_add(self.mask).wrapping_add(1);
                        slot.sequence.store(next_sequence, Ordering::Release);
                        return Some(entry);
                    }
                    Err(actual) => position = actual,
                }
            } else if distance < 0 {
                // Очередь пуста: следующая запись ещё не опубликована.
                return None;
            } else {
                position = self.dequeue.load(Ordering::Relaxed);
            }
        }
    }

    /// Сколько наблюдений отброшено из-за переполнения.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Сколько наблюдений успешно принято продюсером.
    pub fn published(&self) -> u64 {
        self.published.load(Ordering::Relaxed)
    }

    /// Текущая заполненность буфера (приблизительно: учитывает и записи,
    /// которые продюсер уже занял, но ещё не опубликовал).
    pub fn len(&self) -> usize {
        let enqueue = self.enqueue.load(Ordering::Relaxed);
        let dequeue = self.dequeue.load(Ordering::Relaxed);
        enqueue.wrapping_sub(dequeue)
    }

    /// Пуст ли буфер (по возможности без ожидания).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Drop for PacketRing {
    fn drop(&mut self) {
        // Потребителей уже нет: освобождаем опубликованные, но не прочитанные
        // наблюдения. Ячейки, которые никто не занимал, остаются пустыми.
        loop {
            let position = *self.dequeue.get_mut();
            let slot = &self.slots[position & self.mask];
            if slot.sequence.load(Ordering::Relaxed) != position.wrapping_add(1) {
                break;
            }
            // SAFETY: последовательность подтверждает завершённую запись, и
            // очередь больше не используется.
            unsafe { (*slot.entry.get()).assume_init_drop() };
            *self.dequeue.get_mut() = position.wrapping_add(1);
        }
    }
}

/// Команда отправки: целевое соединение и открытый кадр L2.
///
/// `stream` выбирает сокет и функцию отправки: `Game` идёт через
/// `CClientSocket::Send`, `Login` — через `CAuthSocket::Send`. Один кадр без
/// потока отправить нельзя: игровой и авторизационный сокеты живут отдельно и
/// требуют разных криптосостояний.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendCommand {
    /// Соединение, в которое уйдёт кадр (`Game` или `Login`).
    pub stream: StreamKind,
    /// Полный кадр L2 с двухбайтовым префиксом длины.
    pub raw: Vec<u8>,
}

/// Очередь исходящих команд адаптера фиксированной ёмкости.
///
/// Кладёт IPC-поток, забирает игровой поток при drain (`03` §12.2). Мьютекс
/// здесь обычный: и продюсер, и потребитель короткие, а команда формируется не
/// в детуре, где блокировка запрещена.
pub struct CommandQueue {
    inner: Mutex<VecDeque<SendCommand>>,
    capacity: usize,
}

impl CommandQueue {
    /// Очередь вместимостью `capacity` команд.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity: capacity.max(1),
        }
    }

    /// Ставит команду в очередь. `false` — очередь полна (внешний код вернёт
    /// `ERR-GL-012 SendQueueFull`).
    pub fn push(&self, command: SendCommand) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        if guard.len() >= self.capacity {
            return false;
        }
        guard.push_back(command);
        true
    }

    /// Забирает до `max` команд в порядке постановки.
    pub fn drain(&self, max: usize) -> Vec<SendCommand> {
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        let take = max.min(guard.len());
        guard.drain(..take).collect()
    }

    /// Текущая длина очереди.
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Пуста ли очередь.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Итог публикации одной пачки наблюдений в канал.
///
/// Различаем три исхода (шаг 6.3 плана 12): **доставленные** кадры, **отказ
/// записи** (результат конкретной записи неизвестен — повторять её нельзя) и
/// **недошедшие** элементы, до отправки которых код заведомо не дошёл. И то, и
/// другое — потери, но природа разная, и в отчёте они разделены.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PublishAccounting {
    pub delivered: usize,
    pub failed_unknown: usize,
    pub not_attempted: usize,
}

impl PublishAccounting {
    /// Всего потеряно из пачки.
    pub fn lost(&self) -> usize {
        self.failed_unknown + self.not_attempted
    }
}

/// Разбирает пачку наблюдений при публикации: `total` — сколько взято из
/// очереди, `delivered` — сколько записей подтверждено, `write_failed` — была
/// ли явная ошибка записи.
///
/// Если отказа не было, все остальные элементы — `not_attempted` (до них не
/// дошли по лимиту прохода, но они уже извлечены из очереди и теряются для
/// этого сеанса). При явном отказе один элемент — `failed_unknown`, остаток —
/// `not_attempted`.
pub fn account_publish(total: usize, delivered: usize, write_failed: bool) -> PublishAccounting {
    if !write_failed {
        return PublishAccounting {
            delivered,
            failed_unknown: 0,
            not_attempted: total.saturating_sub(delivered),
        };
    }
    let remaining = total.saturating_sub(delivered);
    PublishAccounting {
        delivered,
        failed_unknown: usize::from(remaining > 0),
        not_attempted: remaining.saturating_sub(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_flag_marks_login_stream() {
        let game = ObservedPacket::new(0, ghostline_proto::PKT_DECRYPTED, vec![3, 0, 1]);
        assert_eq!(game.stream(), StreamKind::Game);
        let auth = ObservedPacket::new(
            0,
            ghostline_proto::PKT_DECRYPTED | ghostline_proto::PKT_AUTH_STREAM,
            vec![3, 0, 1],
        );
        assert_eq!(auth.stream(), StreamKind::Login);
    }

    #[test]
    fn ring_preserves_order_and_drains_bounded() {
        let ring = PacketRing::with_capacity(4);
        for i in 0..3u64 {
            assert!(ring.try_push(ObservedPacket::new(i, 1, vec![i as u8])));
        }
        let first = ring.drain(2);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].tick_ms, 0);
        assert_eq!(first[1].tick_ms, 1);
        let rest = ring.drain(10);
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].tick_ms, 2);
        assert!(ring.is_empty());
    }

    #[test]
    fn ring_reports_overflow_as_drop() {
        let ring = PacketRing::with_capacity(2);
        assert!(ring.try_push(ObservedPacket::new(0, 1, vec![0])));
        assert!(ring.try_push(ObservedPacket::new(1, 1, vec![1])));
        assert!(!ring.try_push(ObservedPacket::new(2, 1, vec![2])));
        assert_eq!(ring.dropped(), 1);
        assert_eq!(ring.published(), 2);
    }

    #[test]
    fn command_queue_honours_capacity() {
        let q = CommandQueue::with_capacity(2);
        assert!(q.push(SendCommand {
            stream: StreamKind::Game,
            raw: vec![1],
        }));
        assert!(q.push(SendCommand {
            stream: StreamKind::Login,
            raw: vec![2],
        }));
        assert!(!q.push(SendCommand {
            stream: StreamKind::Game,
            raw: vec![3],
        }));
        assert_eq!(
            q.drain(10),
            vec![
                SendCommand {
                    stream: StreamKind::Game,
                    raw: vec![1],
                },
                SendCommand {
                    stream: StreamKind::Login,
                    raw: vec![2],
                },
            ]
        );
        assert!(q.is_empty());
    }

    #[test]
    fn command_queue_drains_in_batches_preserving_order() {
        let q = CommandQueue::with_capacity(8);
        for value in 1..=5_u8 {
            assert!(q.push(SendCommand {
                stream: StreamKind::Game,
                raw: vec![value],
            }));
        }
        // Пакетный разбор `SendPacket` берёт не больше лимита и оставляет
        // остаток в исходном порядке: адаптер дошлёт его следующим заходом.
        let first: Vec<Vec<u8>> = q.drain(3).into_iter().map(|cmd| cmd.raw).collect();
        assert_eq!(first, vec![vec![1], vec![2], vec![3]]);
        assert_eq!(q.len(), 2);
        let rest: Vec<Vec<u8>> = q.drain(3).into_iter().map(|cmd| cmd.raw).collect();
        assert_eq!(rest, vec![vec![4], vec![5]]);
        assert!(q.is_empty());
    }

    #[test]
    fn command_queue_preserves_target_stream() {
        // Login и Game могут стоять в одной очереди: поток выбирается при drain
        // по каждой команде, а не по очереди целиком.
        let q = CommandQueue::with_capacity(4);
        assert!(q.push(SendCommand {
            stream: StreamKind::Login,
            raw: vec![3, 0, 0x00],
        }));
        assert!(q.push(SendCommand {
            stream: StreamKind::Game,
            raw: vec![3, 0, 0x38],
        }));
        let drained = q.drain(4);
        assert_eq!(drained[0].stream, StreamKind::Login);
        assert_eq!(drained[0].raw, vec![3, 0, 0x00]);
        assert_eq!(drained[1].stream, StreamKind::Game);
        assert_eq!(drained[1].raw, vec![3, 0, 0x38]);
    }

    #[test]
    fn publish_accounting_splits_delivered_failed_and_remaining() {
        // Пять событий, успешно записаны два, явный отказ на третьем: доставлено
        // 2, потеряно 3, из них один — с неизвестным результатом (шаг 6.3).
        let acct = account_publish(5, 2, true);
        assert_eq!(acct.delivered, 2);
        assert_eq!(acct.failed_unknown, 1);
        assert_eq!(acct.not_attempted, 2);
        assert_eq!(acct.lost(), 3);

        // Все пять доставлены — потерь нет.
        let ok = account_publish(5, 5, false);
        assert_eq!(ok.delivered, 5);
        assert_eq!(ok.lost(), 0);

        // Без отказа, но с остатком по лимиту прохода: потерянные считаются
        // «не начатыми», не «неопределёнными».
        let partial = account_publish(8, 3, false);
        assert_eq!(partial.delivered, 3);
        assert_eq!(partial.failed_unknown, 0);
        assert_eq!(partial.not_attempted, 5);
        assert_eq!(partial.lost(), 5);
    }

    #[test]
    fn ring_drops_events_from_a_previous_generation() {
        // Шаг 6.2 плана 12: наблюдения прежнего поколения не попадают в новый
        // сеанс, даже если были в очереди к моменту подключения.
        let ring = PacketRing::with_capacity(8);
        ring.set_epoch(0);
        assert!(ring.try_push(ObservedPacket::new(1, 1, vec![1])));
        assert!(ring.try_push(ObservedPacket::new(2, 1, vec![2])));
        // Потребитель подключается: новое поколение 7.
        ring.set_epoch(7);
        assert!(ring.try_push(ObservedPacket::new(3, 1, vec![3])));
        let drained = ring.drain(8);
        // События нулевого поколения отброшены и учтены как потери.
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].raw, vec![3]);
        assert_eq!(ring.dropped(), 2);
    }

    #[test]
    fn ring_respects_max_and_keeps_same_epoch_leftovers() {
        // Остаток текущего поколения сверх лимита прохода остаётся в очереди,
        // а не теряется и не подмешивается к отброшенному старому.
        let ring = PacketRing::with_capacity(8);
        ring.set_epoch(3);
        for i in 0..5u8 {
            assert!(ring.try_push(ObservedPacket::new(i as u64, 1, vec![i])));
        }
        let first = ring.drain(2);
        assert_eq!(first.len(), 2);
        assert_eq!(ring.dropped(), 0);
        let rest = ring.drain(8);
        assert_eq!(rest.len(), 3);
    }

    #[test]
    fn ring_ops_preserve_both_directions_independently() {
        // Раздельные счётчики по направлениям (шаг 6.3, оба направления).
        let ring_in = PacketRing::with_capacity(8);
        let ring_out = PacketRing::with_capacity(8);
        for i in 0..5u8 {
            assert!(ring_in.try_push(ObservedPacket::new(i as u64, 1, vec![i])));
            assert!(ring_out.try_push(ObservedPacket::new(i as u64, 1, vec![i])));
        }
        // Потребитель забирает по 2 — как в `publish_observed`.
        assert_eq!(ring_in.drain(2).len(), 2);
        assert_eq!(ring_out.drain(2).len(), 2);
        assert_eq!(ring_in.len(), 3);
        assert_eq!(ring_out.len(), 3);
    }

    #[test]
    fn ring_does_not_drop_while_consumer_is_busy() {
        // Главная причина потерь `0.1.221`/`0.1.222`: продюсер получал отказ
        // `try_lock`, пока потребитель разбирал очередь. Очередь без мьютекса
        // обязана принять все наблюдения, если для них есть свободные ячейки.
        use std::sync::Arc;
        use std::thread;

        let ring = Arc::new(PacketRing::with_capacity(1024));
        let producer_count = 4;
        let per_producer = 100;
        let mut producers = Vec::new();
        for producer in 0..producer_count {
            let ring = Arc::clone(&ring);
            producers.push(thread::spawn(move || {
                for index in 0..per_producer {
                    let tick = (producer * per_producer + index) as u64;
                    assert!(ring.try_push(ObservedPacket::new(tick, 1, vec![index as u8])));
                }
            }));
        }

        let mut received = 0;
        while producers.iter().any(|handle| !handle.is_finished()) {
            received += ring.drain(16).len();
        }
        for handle in producers {
            handle.join().expect("продюсер завершился");
        }
        received += ring.drain(usize::MAX).len();

        assert_eq!(received, producer_count * per_producer);
        assert_eq!(ring.dropped(), 0);
        assert_eq!(ring.published(), received as u64);
    }
}
