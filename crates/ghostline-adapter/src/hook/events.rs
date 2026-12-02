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
}

/// Буфер наблюдений фиксированной ёмкости с неблокирующим продюсером.
///
/// Продюсер (детур) вызывает [`try_push`](Self::try_push): при занятом мьютексе
/// или переполнении наблюдение отбрасывается, счётчик `dropped` растёт. Потребитель
/// (IPC-поток) вызывает [`drain`](Self::drain), забирая до `max` наблюдений.
pub struct PacketRing {
    inner: Mutex<VecDeque<ObservedPacket>>,
    capacity: usize,
    dropped: AtomicU64,
    published: AtomicU64,
}

impl PacketRing {
    /// Буфер вместимостью `capacity` наблюдений.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity: capacity.max(1),
            dropped: AtomicU64::new(0),
            published: AtomicU64::new(0),
        }
    }

    /// Складывает наблюдение, не блокируясь. Возвращает `false`, если оно
    /// отброшено (мьютекс занят или буфер полон).
    pub fn try_push(&self, packet: ObservedPacket) -> bool {
        match self.inner.try_lock() {
            Ok(mut guard) => {
                if guard.len() >= self.capacity {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                guard.push_back(packet);
                self.published.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(_) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Забирает до `max` наблюдений в порядке фиксации.
    pub fn drain(&self, max: usize) -> Vec<ObservedPacket> {
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        let take = max.min(guard.len());
        guard.drain(..take).collect()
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

/// Очередь исходящих команд адаптера фиксированной ёмкости.
///
/// Кладёт IPC-поток, забирает игровой поток при drain (`03` §12.2). Мьютекс
/// здесь обычный: и продюсер, и потребитель короткие, а команда формируется не
/// в детуре, где блокировка запрещена.
pub struct CommandQueue {
    inner: Mutex<VecDeque<Vec<u8>>>,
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
    pub fn push(&self, command: Vec<u8>) -> bool {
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
    pub fn drain(&self, max: usize) -> Vec<Vec<u8>> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(q.push(vec![1]));
        assert!(q.push(vec![2]));
        assert!(!q.push(vec![3]));
        assert_eq!(q.drain(10), vec![vec![1], vec![2]]);
        assert!(q.is_empty());
    }
}
