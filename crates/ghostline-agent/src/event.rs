//! Шина событий агента: одно событие — всем подключённым приложениям.
//!
//! Внешнее приложение может открыть несколько управляющих соединений;
//! отправители, чей канал закрылся, удаляются при первой же неудачной отправке.
//!
//! Через шину идёт и ответ на `QueryWorld`. Так снимок мира попадает в тот же
//! упорядоченный поток, что и события: всё, что опубликовано до снимка,
//! приложение получит до него, а всё, что после, — после. Это и есть барьер
//! между состоянием и изменениями.

use ghostline_proto::control::ControlMessage;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};

/// Кадр шины: номер запроса (для ответа) и сообщение. У событий номер равен
/// нулю, у снимка — `seq` запроса `QueryWorld`, чтобы приложение связало ответ.
pub type BusMessage = (u32, ControlMessage);

#[derive(Default)]
pub struct EventBus {
    next_subscriber: AtomicU64,
    sinks: Mutex<Vec<(u64, Sender<BusMessage>)>>,
}

impl EventBus {
    pub fn new() -> Self {
        Self::default()
    }

    /// Новый подписчик; его получатель читает события в отдельном потоке записи.
    ///
    /// Идентификатор нужен, чтобы ответить на запрос мира только этому
    /// соединению, не рассылая снимок остальным.
    pub fn subscribe(&self) -> (u64, Receiver<BusMessage>) {
        let (sender, receiver) = mpsc::channel();
        let subscriber = self.next_subscriber.fetch_add(1, Ordering::Relaxed) + 1;
        let mut sinks = self.sinks.lock().expect("шина событий");
        sinks.push((subscriber, sender));
        (subscriber, receiver)
    }

    /// Рассылает событие всем живым подписчикам.
    pub fn publish(&self, message: &ControlMessage) -> usize {
        let mut sinks = self.sinks.lock().expect("шина событий");
        sinks.retain(|(_, sink)| sink.send((0, message.clone())).is_ok());
        sinks.len()
    }

    /// Отправляет кадр одному подписчику: ответ на его запрос.
    pub fn publish_to(&self, subscriber: u64, seq: u32, message: &ControlMessage) {
        let mut sinks = self.sinks.lock().expect("шина событий");
        sinks.retain(|(id, sink)| *id != subscriber || sink.send((seq, message.clone())).is_ok());
    }

    pub fn subscriber_count(&self) -> usize {
        self.sinks.lock().expect("шина событий").len()
    }

    pub(crate) fn unsubscribe(&self, subscriber: u64) {
        let mut sinks = self.sinks.lock().expect("шина событий");
        sinks.retain(|(id, _)| *id != subscriber);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghostline_proto::control::{SessionEvent, WorldSnapshot};

    fn event(code: u32) -> ControlMessage {
        ControlMessage::SessionEvent {
            session_id: 1,
            revision: code,
            event: SessionEvent::Error {
                code,
                message: String::new(),
            },
        }
    }

    #[test]
    fn publishes_to_every_subscriber_and_drops_closed_ones() {
        let bus = EventBus::new();
        let (_, first) = bus.subscribe();
        let (_, second) = bus.subscribe();
        assert_eq!(bus.publish(&ControlMessage::ListSessions), 2);
        assert!(matches!(
            first.try_recv(),
            Ok((0, ControlMessage::ListSessions))
        ));
        assert!(matches!(
            second.try_recv(),
            Ok((0, ControlMessage::ListSessions))
        ));
        drop(second);
        assert_eq!(bus.publish(&ControlMessage::ListSessions), 1);
        assert_eq!(bus.subscriber_count(), 1);
        assert!(first.try_recv().is_ok());
        drop(first);
        assert_eq!(bus.publish(&ControlMessage::ListSessions), 0);
    }

    #[test]
    fn targeted_snapshot_keeps_order_and_does_not_leak() {
        let bus = EventBus::new();
        let (first_id, first) = bus.subscribe();
        let (_, second) = bus.subscribe();
        let snapshot = ControlMessage::WorldSnapshot {
            session_id: 1,
            snapshot: WorldSnapshot::default(),
        };

        bus.publish(&event(1));
        bus.publish_to(first_id, 7, &snapshot);
        bus.publish(&event(2));

        assert_eq!(first.try_recv().expect("событие до снимка").0, 0);
        let (seq, message) = first.try_recv().expect("снимок");
        assert_eq!(seq, 7);
        assert!(matches!(message, ControlMessage::WorldSnapshot { .. }));
        assert_eq!(first.try_recv().expect("событие после снимка").0, 0);

        // Второй подписчик получает только события, но не чужой снимок.
        assert_eq!(second.try_recv().expect("первое событие").0, 0);
        assert_eq!(second.try_recv().expect("второе событие").0, 0);
        assert!(second.try_recv().is_err());
        bus.unsubscribe(first_id);
        assert_eq!(bus.publish(&event(3)), 1);
        assert!(first.try_recv().is_err());
        assert!(second.try_recv().is_ok());
    }
}
