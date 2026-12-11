//! Привязка отчётов исходящего потока к текущему объекту мира.

use crate::world::World;
use ghostline_l2::{Position, WorldEvent, client};
use ghostline_proto::control::SessionEvent;
use ghostline_proto::{PKT_AUTH_STREAM, PKT_DECRYPTED, PKT_SYNTHETIC, StreamKind};

#[derive(Clone, Copy)]
pub(crate) struct MovementEpoch {
    pub(crate) generation: u32,
    pub(crate) object_id: u32,
    pub(crate) since_tick_ms: u64,
}

/// Последняя позиция для формирования команд в рамках одного объекта и поколения.
/// Снимок мира строится отдельно, только по серверным данным.
#[derive(Default)]
pub(crate) struct CommandOrigin {
    tick_ms: u64,
    client_position: Option<Position>,
}

impl CommandOrigin {
    pub(crate) fn server_position(&mut self, tick_ms: u64) {
        if tick_ms >= self.tick_ms {
            self.tick_ms = tick_ms;
            self.client_position = None;
        }
    }

    pub(crate) fn client_position(&mut self, tick_ms: u64, position: Position) {
        if tick_ms > self.tick_ms {
            self.tick_ms = tick_ms;
            self.client_position = Some(position);
        }
    }

    pub(crate) fn position(&self, server_position: Position) -> Position {
        self.client_position.unwrap_or(server_position)
    }
}

pub(crate) fn confirms_position(event: &WorldEvent, object_id: u32) -> bool {
    match event {
        WorldEvent::UserInfo { actor } | WorldEvent::CharacterInfo { actor } => {
            actor.object_id == object_id
        }
        WorldEvent::Stopped { object_id: id, .. }
        | WorldEvent::PositionValidated { object_id: id, .. }
        | WorldEvent::Teleported { object_id: id, .. } => *id == object_id,
        _ => false,
    }
}

impl MovementEpoch {
    pub(crate) fn matches(self, world: &World) -> bool {
        world.entered_world
            && self.generation == world.generation
            && self.object_id == world.own_id
            && self.object_id != 0
    }

    pub(crate) fn observe(
        self,
        stream: StreamKind,
        flags: u8,
        tick_ms: u64,
        raw: &[u8],
    ) -> Option<SessionEvent> {
        if stream != StreamKind::Game
            || flags & (PKT_DECRYPTED | PKT_AUTH_STREAM) != PKT_DECRYPTED
            || tick_ms <= self.since_tick_ms
        {
            return None;
        }
        let synthetic = flags & PKT_SYNTHETIC != 0;
        if let Some((destination, origin)) = client::observed_move_to(raw) {
            return Some(SessionEvent::MoveToObserved {
                generation: self.generation,
                object_id: self.object_id,
                adapter_tick_ms: tick_ms,
                synthetic,
                destination,
                origin,
            });
        }
        if synthetic {
            return None;
        }
        let (position, heading) = client::observed_validate_position(raw)?;
        Some(SessionEvent::ClientPositionReported {
            generation: self.generation,
            object_id: self.object_id,
            adapter_tick_ms: tick_ms,
            position,
            heading,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghostline_l2::{Actor, ActorKind, Position, WorldEvent};

    #[test]
    fn action_origin_follows_reports_and_prefers_server_on_equal_ticks() {
        let initial = Position::new(28392, 10952, -4232);
        let reported = Position::new(28398, 11061, -4233);
        let corrected = Position::new(28390, 10954, -4232);
        let mut origin = CommandOrigin::default();
        origin.server_position(10);
        origin.client_position(20, reported);
        origin.server_position(15);
        origin.client_position(12, initial);
        assert_eq!(origin.position(initial), reported);
        origin.server_position(20);
        origin.client_position(20, reported);
        assert_eq!(origin.position(corrected), corrected);
        assert!(!confirms_position(
            &WorldEvent::PositionValidated {
                object_id: 8,
                position: corrected,
                heading: 0
            },
            7,
        ));
    }

    #[test]
    fn observed_move_and_native_position_use_the_same_adapter_clock() {
        let epoch = MovementEpoch {
            generation: 3,
            object_id: 274719429,
            since_tick_ms: 40008156,
        };
        let origin = Position::new(28392, 11064, -4232);
        let destination = Position::new(28390, 10954, -4232);
        let move_tick = 40008750;
        let frame = client::move_to(destination, origin, 1).unwrap();
        assert_eq!(
            epoch.observe(
                StreamKind::Game,
                PKT_DECRYPTED | PKT_SYNTHETIC,
                move_tick,
                &frame
            ),
            Some(SessionEvent::MoveToObserved {
                generation: 3,
                object_id: 274719429,
                adapter_tick_ms: move_tick,
                synthetic: true,
                origin,
                destination,
            })
        );
        let reported = Position::new(28401, 10942, -4233);
        let report = client::validate_position(reported, 48157, 0).unwrap();
        assert_eq!(
            epoch.observe(StreamKind::Game, PKT_DECRYPTED, 40014031, &report),
            Some(SessionEvent::ClientPositionReported {
                generation: 3,
                object_id: 274719429,
                adapter_tick_ms: 40014031,
                position: reported,
                heading: 48157,
            })
        );
        // Даже при поздней обработке кадр сохраняет исходный тик.
        let delayed_tick = move_tick - 1;
        assert!(matches!(
            epoch.observe(StreamKind::Game, PKT_DECRYPTED, delayed_tick, &report),
            Some(SessionEvent::ClientPositionReported { adapter_tick_ms, .. }) if adapter_tick_ms < move_tick
        ));
        assert!(
            epoch
                .observe(
                    StreamKind::Game,
                    PKT_DECRYPTED | PKT_SYNTHETIC,
                    40014031,
                    &report
                )
                .is_none()
        );
        assert!(
            epoch
                .observe(StreamKind::Game, PKT_DECRYPTED, 40008156, &report)
                .is_none()
        );
        assert!(
            epoch
                .observe(StreamKind::Game, 0, 40014031, &report)
                .is_none()
        );
        assert!(
            epoch
                .observe(StreamKind::Login, PKT_DECRYPTED, 40014031, &report)
                .is_none()
        );
        assert!(
            epoch
                .observe(
                    StreamKind::Game,
                    PKT_DECRYPTED | PKT_AUTH_STREAM,
                    40014031,
                    &report
                )
                .is_none()
        );
        assert!(
            epoch
                .observe(StreamKind::Game, PKT_DECRYPTED, 40014031, &report[..22])
                .is_none()
        );
    }

    #[test]
    fn client_report_is_bound_to_current_world_without_changing_server_position() {
        let mut world = World::default();
        world.set_own(7, "Pawn");
        let mut actor = Actor::new(7, ActorKind::Player);
        actor.name = "Pawn".to_owned();
        actor.position = Position::new(1, 2, 3);
        let provisional = MovementEpoch {
            generation: world.generation,
            object_id: 7,
            since_tick_ms: 10,
        };
        assert!(!provisional.matches(&world));
        world.apply(WorldEvent::UserInfo { actor }, 11);
        let current = MovementEpoch {
            generation: world.generation,
            since_tick_ms: 11,
            ..provisional
        };
        assert!(current.matches(&world));
        let frame = client::validate_position(Position::new(30, 40, 50), 0, 0).unwrap();
        assert!(
            current
                .observe(StreamKind::Game, PKT_DECRYPTED, 12, &frame)
                .is_some()
        );
        assert_eq!(
            world.snapshot(12).own.unwrap().position,
            Position::new(1, 2, 3)
        );
        world.apply(WorldEvent::Logout, 13);
        assert!(!current.matches(&world));
    }
}

/// Адаптер и агент на Windows читают один и тот же счётчик времени от загрузки ОС.
pub(crate) fn adapter_clock_ms() -> Option<u64> {
    #[cfg(windows)]
    {
        Some(unsafe { winapi::um::sysinfoapi::GetTickCount64() })
    }
    #[cfg(not(windows))]
    {
        None
    }
}
