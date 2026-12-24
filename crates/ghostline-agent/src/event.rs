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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

/// Кадр шины: номер запроса (для ответа) и сообщение. У событий номер равен
/// нулю, у снимка — `seq` запроса `QueryWorld`, чтобы приложение связало ответ.
///
/// Сообщение лежит в [`Arc`]: одна рассылка не копирует крупное событие мира
/// для каждого подписчика.
pub type BusMessage = (u32, Arc<ControlMessage>);

struct Sink {
    id: u64,
    /// Флаги, объявленные приложением в `Hello`.
    flags: u32,
    sender: Sender<BusMessage>,
}

#[derive(Default)]
pub struct EventBus {
    next_subscriber: AtomicU64,
    sinks: Mutex<Vec<Sink>>,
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
        sinks.push(Sink {
            id: subscriber,
            flags: 0,
            sender,
        });
        (subscriber, receiver)
    }

    /// Запоминает флаги соединения. Новые виды событий выдаются только тем,
    /// кто их явно запросил; неизвестный вид старый декодер отвергает.
    pub fn set_flags(&self, subscriber: u64, flags: u32) {
        let mut sinks = self.sinks.lock().expect("шина событий");
        if let Some(sink) = sinks.iter_mut().find(|sink| sink.id == subscriber) {
            sink.flags = flags;
        }
    }

    /// Возвращает флаги соединения для выбора расширенного формата кадра.
    pub fn flags(&self, subscriber: u64) -> u32 {
        let sinks = self.sinks.lock().expect("шина событий");
        sinks
            .iter()
            .find(|sink| sink.id == subscriber)
            .map(|sink| sink.flags)
            .unwrap_or(0)
    }

    /// Рассылает событие всем живым подписчикам.
    pub fn publish(&self, message: &ControlMessage) -> usize {
        let mut sinks = self.sinks.lock().expect("шина событий");
        if sinks.is_empty() {
            return 0;
        }
        let shared = Arc::new(message.clone());
        sinks.retain(|sink| sink.sender.send((0, Arc::clone(&shared))).is_ok());
        sinks.len()
    }

    /// Рассылает событие только подписчикам, объявившим все биты `mask`.
    pub fn publish_flagged(&self, message: &ControlMessage, mask: u32) -> usize {
        let mut sinks = self.sinks.lock().expect("шина событий");
        if !sinks.iter().any(|sink| sink.flags & mask == mask) {
            return 0;
        }
        let shared = Arc::new(message.clone());
        let mut delivered = 0;
        sinks.retain(|sink| {
            if sink.flags & mask != mask {
                return true;
            }
            if sink.sender.send((0, Arc::clone(&shared))).is_ok() {
                delivered += 1;
                true
            } else {
                false
            }
        });
        delivered
    }

    /// Рассылает событие только подписчикам, не объявившим все биты `mask`.
    ///
    /// Нужно для совместимости: прежний вид сырого события не должен
    /// дублироваться у соединений, которым новые типизированные события уже
    /// доставляются по отдельному флагу.
    pub fn publish_to_unflagged(&self, message: &ControlMessage, mask: u32) -> usize {
        let mut sinks = self.sinks.lock().expect("шина событий");
        if !sinks.iter().any(|sink| sink.flags & mask != mask) {
            return 0;
        }
        let shared = Arc::new(message.clone());
        let mut delivered = 0;
        sinks.retain(|sink| {
            if sink.flags & mask == mask {
                return true;
            }
            if sink.sender.send((0, Arc::clone(&shared))).is_ok() {
                delivered += 1;
                true
            } else {
                false
            }
        });
        delivered
    }

    /// Отправляет кадр одному подписчику: ответ на его запрос.
    pub fn publish_to(&self, subscriber: u64, seq: u32, message: &ControlMessage) {
        let mut sinks = self.sinks.lock().expect("шина событий");
        if !sinks.iter().any(|sink| sink.id == subscriber) {
            return;
        }
        let shared = Arc::new(message.clone());
        sinks.retain(|sink| {
            sink.id != subscriber || sink.sender.send((seq, Arc::clone(&shared))).is_ok()
        });
    }

    pub fn subscriber_count(&self) -> usize {
        self.sinks.lock().expect("шина событий").len()
    }

    pub(crate) fn unsubscribe(&self, subscriber: u64) {
        let mut sinks = self.sinks.lock().expect("шина событий");
        sinks.retain(|sink| sink.id != subscriber);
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
    fn flagged_events_reach_only_subscribers_that_asked() {
        let bus = EventBus::new();
        let (_, plain) = bus.subscribe();
        let (flagged_id, flagged) = bus.subscribe();
        bus.set_flags(
            flagged_id,
            ghostline_proto::control::CLIENT_FLAG_DOOR_EVENTS,
        );
        let message = ControlMessage::DoorEvent {
            session_id: 1,
            generation: 1,
            revision: 2,
            object_id: 3,
            door_id: 4,
            open: Some(false),
            present: true,
            doors_revision: 0,
        };
        assert_eq!(
            bus.publish_flagged(&message, ghostline_proto::control::CLIENT_FLAG_DOOR_EVENTS),
            1
        );
        assert!(flagged.try_recv().is_ok());
        assert!(plain.try_recv().is_err());

        // События группы также доставляются только подписчикам с флагом.
        let party = ControlMessage::PartyEvent {
            session_id: 1,
            generation: 1,
            revision: 3,
            party_revision: 1,
            change: ghostline_proto::control::PartyChange::Cleared,
            state: ghostline_proto::control::PartyState::None,
            leader_id: 0,
            distribution: 0,
            own_included: false,
            members: Vec::new(),
        };
        assert_eq!(
            bus.publish_flagged(&party, ghostline_proto::control::CLIENT_FLAG_PARTY_EVENTS,),
            0
        );
        assert!(flagged.try_recv().is_err());
        let (party_id, party_sub) = bus.subscribe();
        bus.set_flags(party_id, ghostline_proto::control::CLIENT_FLAG_PARTY_EVENTS);
        assert_eq!(
            bus.publish_flagged(&party, ghostline_proto::control::CLIENT_FLAG_PARTY_EVENTS,),
            1
        );
        assert!(party_sub.try_recv().is_ok());
    }

    #[test]
    fn publishes_to_every_subscriber_and_drops_closed_ones() {
        let bus = EventBus::new();
        let (_, first) = bus.subscribe();
        let (_, second) = bus.subscribe();
        assert_eq!(bus.publish(&ControlMessage::ListSessions), 2);
        assert!(matches!(
            first.try_recv(),
            Ok((0, message)) if matches!(*message, ControlMessage::ListSessions)
        ));
        assert!(matches!(
            second.try_recv(),
            Ok((0, message)) if matches!(*message, ControlMessage::ListSessions)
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
            doors_revision: 0,
        };

        bus.publish(&event(1));
        bus.publish_to(first_id, 7, &snapshot);
        bus.publish(&event(2));

        assert_eq!(first.try_recv().expect("событие до снимка").0, 0);
        let (seq, message) = first.try_recv().expect("снимок");
        assert_eq!(seq, 7);
        assert!(matches!(*message, ControlMessage::WorldSnapshot { .. }));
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
