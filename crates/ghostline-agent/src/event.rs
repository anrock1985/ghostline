//! Шина событий агента: одно событие — всем подключённым приложениям.
//!
//! Внешнее приложение может открыть несколько управляющих соединений;
//! отправители, чей канал закрылся, удаляются при первой же неудачной отправке.

use ghostline_proto::control::ControlMessage;
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver, Sender};

#[derive(Default)]
pub struct EventBus {
    sinks: Mutex<Vec<Sender<ControlMessage>>>,
}

impl EventBus {
    pub fn new() -> Self {
        Self::default()
    }

    /// Новый подписчик; его получатель читает события в отдельном потоке записи.
    pub fn subscribe(&self) -> Receiver<ControlMessage> {
        let (sender, receiver) = mpsc::channel();
        let mut sinks = self.sinks.lock().expect("шина событий");
        sinks.push(sender);
        receiver
    }

    /// Рассылает событие всем живым подписчикам.
    pub fn publish(&self, message: &ControlMessage) {
        let mut sinks = self.sinks.lock().expect("шина событий");
        sinks.retain(|sink| sink.send(message.clone()).is_ok());
    }

    pub fn subscriber_count(&self) -> usize {
        self.sinks.lock().expect("шина событий").len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishes_to_every_subscriber_and_drops_closed_ones() {
        let bus = EventBus::new();
        let first = bus.subscribe();
        let second = bus.subscribe();
        bus.publish(&ControlMessage::ListSessions);
        assert!(matches!(first.try_recv(), Ok(ControlMessage::ListSessions)));
        assert!(matches!(
            second.try_recv(),
            Ok(ControlMessage::ListSessions)
        ));
        drop(second);
        bus.publish(&ControlMessage::ListSessions);
        assert_eq!(bus.subscriber_count(), 1);
        assert!(first.try_recv().is_ok());
    }
}
