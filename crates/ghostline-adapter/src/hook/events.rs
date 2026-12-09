//! Потокобезопасные буферы между детурами движка и IPC-потоком адаптера.
//!
//! Детур работает в потоке игры, где блокировка или запись в Pipe недопустимы
//! (`INV-GL-11`, `03` §6.4). Поэтому детур только складывает событие в буфер и
//! сразу возвращается. IPC-поток забирает накопленное и отправляет кадры.
//!
//! Оба буфера **не ждут**: продюсер использует `try_lock`, поэтому никогда не
//! блокируется. Если буфер в этот момент занят или переполнен, наблюдение
//! отбрасывается и увеличивается счётчик потерь — это явный сигнал, а не
//! молчаливая пропажа (ср. правило про дыры в `event_seq`). Модуль без
//! `cfg(windows)`: логика буферов тестируется на хосте.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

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

/// Буфер наблюдений фиксированной ёмкости с неблокирующим продюсером.
///
/// Продюсер (детур) вызывает [`try_push`](Self::try_push): при занятом мьютексе
/// или переполнении наблюдение отбрасывается, счётчик `dropped` растёт. Потребитель
/// (IPC-поток) вызывает [`drain`](Self::drain), забирая до `max` наблюдений.
pub struct PacketRing {
    /// Наблюдение хранится вместе с номером поколения сеанса, при котором оно
    /// попало в очередь (шаг 6.2 плана 12). Так событие, пришедшее одновременно
    /// с отключением, нельзя задним числом приписать новому наблюдателю.
    inner: Mutex<VecDeque<(u64, ObservedPacket)>>,
    capacity: usize,
    dropped: AtomicU64,
    published: AtomicU64,
    /// Поколение, которым помечаются новые наблюдения. Ставится потребителем
    /// при подключении; `0` означает «сеанса нет».
    epoch: AtomicU64,
}

impl PacketRing {
    /// Буфер вместимостью `capacity` наблюдений.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity: capacity.max(1),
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

    /// Складывает наблюдение, не блокируясь. Возвращает `false`, если оно
    /// отброшено (мьютекс занят или буфер полон). Наблюдение помечается
    /// текущим поколением очереди.
    pub fn try_push(&self, packet: ObservedPacket) -> bool {
        let epoch = self.epoch.load(Ordering::SeqCst);
        match self.inner.try_lock() {
            Ok(mut guard) => {
                if guard.len() >= self.capacity {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                guard.push_back((epoch, packet));
                self.published.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(_) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                false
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
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut kept = VecDeque::with_capacity(guard.len());
        for (packet_epoch, packet) in guard.drain(..) {
            if packet_epoch == current {
                if out.len() < max {
                    out.push(packet);
                } else {
                    kept.push_back((packet_epoch, packet));
                }
            } else {
                // Событие прежнего поколения: это потеря старого сеанса.
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        *guard = kept;
        out
    }

    /// Сколько наблюдений отброшено из-за занятости/переполнения.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Сколько наблюдений успешно принято продюсером.
    pub fn published(&self) -> u64 {
        self.published.load(Ordering::Relaxed)
    }

    /// Текущая заполненность буфера.
    pub fn len(&self) -> usize {
        self.inner.try_lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Пуст ли буфер (по возможности без ожидания).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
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
}
