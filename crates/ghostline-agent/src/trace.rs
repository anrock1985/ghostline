//! Ограниченная диагностическая трасса на границах агента.

use crate::{client::tick_ms, diag};
use ghostline_l2::{Position, WorldEvent};
use ghostline_proto::control::{Command, ControlMessage, SessionEvent, Status};
use ghostline_proto::{PKT_DECRYPTED, StreamKind, packet_opcode};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};

const TRACE_FILE: &str = "ghostline-agent-trace.log";
const TRACE_PREVIOUS: &str = "ghostline-agent-trace.previous.log";
const TRACE_SIZE: u64 = 8 * 1024 * 1024;
const TRACE_QUEUE: usize = 2048;
const WRITE_BATCH: usize = 64;

#[derive(Clone, Debug)]
pub(crate) struct Trace {
    sender: SyncSender<String>,
    dropped: Arc<AtomicU64>,
}

impl Trace {
    pub(crate) fn start(log_dir: &Path) -> Self {
        let (sender, receiver) = mpsc::sync_channel(TRACE_QUEUE);
        let dropped = Arc::new(AtomicU64::new(0));
        let lost = Arc::clone(&dropped);
        let path = log_dir.to_owned();
        let worker = std::thread::Builder::new()
            .name("ghostline-trace".to_owned())
            .spawn(move || {
                if let Err(error) = write_trace(&path, &receiver, &lost) {
                    diag::log_error(
                        &path,
                        0,
                        Status::NotReady,
                        &format!("трасса агента: {error}"),
                    );
                }
            });
        if let Err(error) = worker {
            diag::log_error(
                log_dir,
                0,
                Status::NotReady,
                &format!("трасса агента: {error}"),
            );
        }
        Self { sender, dropped }
    }

    pub(crate) fn record(&self, entry: fmt::Arguments<'_>) {
        let line = format!("t={} pid={} {entry}\n", tick_ms(), std::process::id());
        if let Err(TrySendError::Full(_)) = self.sender.try_send(line) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn write_trace(dir: &Path, receiver: &Receiver<String>, lost: &AtomicU64) -> io::Result<()> {
    let Ok(mut line) = receiver.recv() else {
        return Ok(());
    };
    let current = dir.join(TRACE_FILE);
    let previous = dir.join(TRACE_PREVIOUS);
    let mut log = TraceFile::open(&current, &previous, TRACE_SIZE)?;
    loop {
        let dropped = lost.swap(0, Ordering::Relaxed);
        if dropped != 0 {
            log.write(&format!(
                "t={} event=trace_dropped count={dropped}\n",
                tick_ms()
            ))?;
        }
        log.write(&line)?;
        for line in receiver.try_iter().take(WRITE_BATCH - 1) {
            log.write(&line)?;
        }
        log.flush()?;
        let Ok(next) = receiver.recv() else {
            return Ok(());
        };
        line = next;
    }
}

pub(crate) struct TraceFile<'a> {
    current: &'a Path,
    previous: &'a Path,
    writer: Option<BufWriter<File>>,
    size: u64,
    limit: u64,
}

impl<'a> TraceFile<'a> {
    pub(crate) fn open(current: &'a Path, previous: &'a Path, limit: u64) -> io::Result<Self> {
        if let Some(dir) = current.parent() {
            fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(current)?;
        let size = file.metadata()?.len();
        Ok(Self {
            current,
            previous,
            writer: Some(BufWriter::new(file)),
            size,
            limit,
        })
    }

    pub(crate) fn write(&mut self, line: &str) -> io::Result<()> {
        let line_size = line.len() as u64;
        if self.size != 0 && self.size.saturating_add(line_size) > self.limit {
            self.flush()?;
            drop(self.writer.take());
            fs::rename(self.current, self.previous)?;
            *self = Self::open(self.current, self.previous, self.limit)?;
        }
        self.writer
            .as_mut()
            .expect("файл трассы открыт")
            .write_all(line.as_bytes())?;
        self.size += line_size;
        Ok(())
    }

    pub(crate) fn flush(&mut self) -> io::Result<()> {
        self.writer.as_mut().expect("файл трассы открыт").flush()
    }
}

pub(crate) fn packet_fields(stream: StreamKind, flags: u8, raw: &[u8], incoming: bool) -> String {
    let opcode = (flags & PKT_DECRYPTED != 0)
        .then(|| packet_opcode(raw))
        .flatten();
    let mut fields = format!("stream={stream:?} flags=0x{flags:02x} bytes={}", raw.len());
    if let Some(opcode) = opcode {
        use fmt::Write as _;
        let _ = write!(fields, " opcode=0x{opcode:02x}");
        if stream == StreamKind::Game {
            let _ = write!(fields, "{}", movement_fields(opcode, &raw[3..], incoming));
        }
    }
    fields
}

fn movement_fields(opcode: u8, body: &[u8], incoming: bool) -> String {
    let read_position = |offset: usize| {
        let mut reader = ghostline_l2::Reader::new(body.get(offset..)?);
        Some([reader.i32().ok()?, reader.i32().ok()?, reader.i32().ok()?])
    };
    let read_id = |offset: usize| {
        body.get(offset..)?
            .first_chunk::<4>()
            .copied()
            .map(u32::from_le_bytes)
    };
    match (incoming, opcode) {
        (false, 0x01) => {
            format!(
                " destination={:?} origin={:?}",
                read_position(0),
                read_position(12)
            )
        }
        (true, 0x01) => format!(
            " object={:?} destination={:?} origin={:?}",
            read_id(0),
            read_position(4),
            read_position(16)
        ),
        (true, 0x47 | 0x61 | 0x28) => {
            format!(" object={:?} position={:?}", read_id(0), read_position(4))
        }
        (true, 0x03 | 0x04) => {
            format!(" object={:?} position={:?}", read_id(16), read_position(0))
        }
        (true, 0x16) => format!(" object={:?} position={:?}", read_id(0), read_position(12)),
        (true, 0x60) => format!(
            " object={:?} target={:?} origin={:?}",
            read_id(0),
            read_id(4),
            read_position(12)
        ),
        (false, 0x48) => format!(" position={:?}", read_position(0)),
        (false, 0x04 | 0x0A) => format!(" target={:?} origin={:?}", read_id(0), read_position(4)),
        _ => String::new(),
    }
}

pub(crate) fn world_fields(event: &WorldEvent) -> String {
    use WorldEvent::*;
    match event {
        CharacterInfo { actor } | UserInfo { actor } | NpcInfo { actor } => {
            format!(
                " object={} position={}",
                actor.object_id,
                position(actor.position)
            )
        }
        Moved {
            object_id,
            destination,
        } => {
            format!(" object={object_id} destination={}", position(*destination))
        }
        Stopped {
            object_id,
            position: at,
            heading,
        }
        | PositionValidated {
            object_id,
            position: at,
            heading,
        } => {
            format!(
                " object={object_id} position={} heading={heading}",
                position(*at)
            )
        }
        Teleported {
            object_id,
            position: at,
        } => {
            format!(" object={object_id} position={}", position(*at))
        }
        MovedToPawn {
            object_id,
            target_id,
            distance,
            origin,
        } => {
            format!(
                " object={object_id} target={target_id} distance={distance} origin={}",
                position(*origin)
            )
        }
        TargetSelected {
            object_id,
            target_id,
            ..
        } => format!(" object={object_id} target={target_id}"),
        OwnTargetSelected { target_id, .. } => format!(" target={target_id}"),
        TargetUnselected { object_id, .. }
        | Removed { object_id }
        | Die { object_id }
        | Revive { object_id }
        | SkillCanceled { object_id } => {
            format!(" object={object_id}")
        }
        Attack {
            attacker_id,
            target_id,
            hits,
            ..
        } => {
            format!(
                " object={attacker_id} target={target_id} extra_hits={}",
                hits.len()
            )
        }
        Status {
            object_id,
            attributes,
        } => {
            format!(" object={object_id} attributes={}", attributes.len())
        }
        AskJoinParty {
            name,
            item_distribution,
        } => format!(
            " inviter={} item_distribution={item_distribution}",
            name.len()
        ),
        JoinParty { response } => format!(" response={response}"),
        SystemMessage { message_id, params } => {
            format!(" message_id={message_id} params={}", params.len())
        }
        ItemList { items } => format!(" items={}", items.len()),
        InventoryUpdate { entries } => format!(" entries={}", entries.len()),
        PartyAll {
            leader_id,
            distribution,
            members,
        } => format!(
            " leader={leader_id} distribution={distribution} members={}",
            members.len()
        ),
        PartyAdd {
            member,
            leader_hint,
        } => match leader_hint {
            Some(leader_id) => format!(
                " object={} level={} leader_hint={leader_id}",
                member.object_id, member.level
            ),
            None => format!(" object={} level={}", member.object_id, member.level),
        },
        PartyMemberUpdate { member } => {
            format!(" object={} level={}", member.object_id, member.level)
        }
        PartyDeleted { object_id, .. } => format!(" object={object_id}"),
        PartyCleared => String::new(),
        NpcDialog {
            dialog_id, actions, ..
        } => {
            format!(" dialog_id={dialog_id} actions={}", actions.len())
        }
        QuestList { quests } => format!(" quests={}", quests.len()),
        Interlude(event) => format!(" interlude_kind=0x{:04x}", event.kind()),
        SkillUse {
            object_id,
            skill_id,
            target_id,
            ..
        }
        | SkillLaunched {
            object_id,
            skill_id,
            target_id,
            ..
        } => {
            format!(" object={object_id} skill={skill_id} target={target_id}")
        }
        _ => String::new(),
    }
}

pub(crate) fn world_name(event: &WorldEvent) -> &'static str {
    use WorldEvent::*;
    match event {
        CharacterSelected { .. } => "CharacterSelected",
        CharacterInfo { .. } => "CharacterInfo",
        UserInfo { .. } => "UserInfo",
        NpcInfo { .. } => "NpcInfo",
        ItemAppeared { .. } => "ItemAppeared",
        NpcDialog { .. } => "NpcDialog",
        QuestList { .. } => "QuestList",
        DoorInfo { .. } => "DoorInfo",
        DoorStatus { .. } => "DoorStatus",
        PartyAll { .. } => "PartyAll",
        PartyAdd { .. } => "PartyAdd",
        PartyDeleted { .. } => "PartyDeleted",
        PartyCleared => "PartyCleared",
        PartyMemberUpdate { .. } => "PartyMemberUpdate",
        AskJoinParty { .. } => "AskJoinParty",
        JoinParty { .. } => "JoinParty",
        Interlude(_) => "Interlude",
        Moved { .. } => "Moved",
        MovedToPawn { .. } => "MovedToPawn",
        Stopped { .. } => "Stopped",
        PositionValidated { .. } => "PositionValidated",
        Teleported { .. } => "Teleported",
        Removed { .. } => "Removed",
        Status { .. } => "Status",
        Attack { .. } => "Attack",
        Die { .. } => "Die",
        Revive { .. } => "Revive",
        WaitTypeChanged { .. } => "WaitTypeChanged",
        MoveTypeChanged { .. } => "MoveTypeChanged",
        OwnTargetSelected { .. } => "OwnTargetSelected",
        ActionFailed => "ActionFailed",
        TargetSelected { .. } => "TargetSelected",
        TargetUnselected { .. } => "TargetUnselected",
        SkillUse { .. } => "SkillUse",
        SkillLaunched { .. } => "SkillLaunched",
        SkillLaunchedTargets { .. } => "SkillLaunchedTargets",
        SkillCanceled { .. } => "SkillCanceled",
        Chat { .. } => "Chat",
        SystemMessage { .. } => "SystemMessage",
        InventoryUpdate { .. } => "InventoryUpdate",
        ItemList { .. } => "ItemList",
        Logout => "Logout",
        Unknown { .. } => "Unknown",
    }
}

pub(crate) fn position(at: Position) -> String {
    format!("[{},{},{}]", at.x, at.y, at.z)
}

pub(crate) fn command_fields(command: &Command) -> String {
    match command {
        Command::MoveTo { x, y, z } => format!(" command=MoveTo requested=[{x},{y},{z}]"),
        Command::MoveToFrom {
            origin,
            destination,
        } => format!(
            " command=MoveToFrom origin={} requested={}",
            position(*origin),
            position(*destination)
        ),
        Command::StopMovement {
            generation,
            object_id,
            expected_move_tick_ms,
        } => format!(
            " command=StopMovement generation={generation} object={object_id} expected_move_tick={expected_move_tick_ms}"
        ),
        Command::TargetSelect { object_id } => format!(" command=TargetSelect target={object_id}"),
        Command::Attack { object_id } => format!(" command=Attack target={object_id}"),
        Command::Action {
            object_id,
            action_id,
        } => format!(" command=Action target={object_id} action={action_id}"),
        Command::UseSkill {
            skill_id, expected, ..
        } => match expected {
            Some(target) => format!(
                " command=UseSkill skill={skill_id} expected_generation={} expected_object={} expected_incarnation={}",
                target.generation, target.object_id, target.incarnation
            ),
            None => format!(" command=UseSkill skill={skill_id}"),
        },
        Command::TargetCancel => " command=TargetCancel".to_owned(),
        Command::Say { .. } => " command=Say".to_owned(),
        Command::EnterWorld => " command=EnterWorld".to_owned(),
        Command::Logout => " command=Logout".to_owned(),
        Command::Restart => " command=Restart".to_owned(),
        Command::RestartPoint { point } => format!(" command=RestartPoint point={point}"),
        Command::ValidatePosition { x, y, z, heading } => {
            format!(" command=ValidatePosition position=[{x},{y},{z}] heading={heading}")
        }
        Command::UseItem {
            object_id,
            expected,
            ..
        } => match expected {
            Some(target) => format!(
                " command=UseItem object={object_id} expected_generation={} expected_object={} expected_incarnation={}",
                target.generation, target.object_id, target.incarnation
            ),
            None => format!(" command=UseItem object={object_id}"),
        },
        Command::RequestItemList => " command=RequestItemList".to_owned(),
        Command::Raw { stream, frame } => {
            format!(" command=Raw stream={stream} bytes={}", frame.len())
        }
        Command::CreateCharacter { .. } => " command=CreateCharacter".to_owned(),
        Command::SelectCharacter { slot } => format!(" command=SelectCharacter slot={slot}"),
        Command::SetRunning { running } => format!(" command=SetRunning running={running}"),
        Command::SetStanding { standing } => format!(" command=SetStanding standing={standing}"),
        Command::DropItem {
            object_id, count, ..
        } => format!(" command=DropItem object={object_id} count={count}"),
        Command::DestroyItem { object_id, count } => {
            format!(" command=DestroyItem object={object_id} count={count}")
        }
        Command::ChooseNpcDialogAction {
            dialog_revision,
            action_index,
        } => format!(
            " command=ChooseNpcDialogAction dialog_revision={dialog_revision} action_index={action_index}"
        ),
        Command::RequestQuestList => " command=RequestQuestList".to_owned(),
        Command::AnswerPartyInvite {
            generation,
            offer_id,
            inviter_name,
            response,
        } => format!(
            " command=AnswerPartyInvite generation={generation} offer_id={offer_id} inviter={} response={response}",
            inviter_name.len()
        ),
    }
}

pub(crate) fn control_fields(message: &ControlMessage) -> String {
    match message {
        ControlMessage::SessionEvent {
            revision,
            event:
                SessionEvent::MoveToRequested {
                    command_id,
                    generation,
                    object_id,
                    adapter_tick_ms,
                },
            ..
        } => format!(
            " revision={revision} event_kind=MoveToRequested command_id={command_id} generation={generation} object={object_id} adapter_tick={adapter_tick_ms}"
        ),
        ControlMessage::SessionEvent {
            revision,
            event:
                SessionEvent::MoveToObserved {
                    generation,
                    object_id,
                    adapter_tick_ms,
                    ..
                },
            ..
        } => format!(
            " revision={revision} event_kind=MoveToObserved generation={generation} object={object_id} adapter_tick={adapter_tick_ms}"
        ),
        ControlMessage::SessionEvent {
            revision,
            event:
                SessionEvent::ClientPositionReported {
                    generation,
                    object_id,
                    adapter_tick_ms,
                    position: observed,
                    ..
                },
            ..
        } => format!(
            " revision={revision} event_kind=ClientPositionReported generation={generation} object={object_id} adapter_tick={adapter_tick_ms} position={}",
            position(*observed)
        ),
        ControlMessage::SessionEvent {
            revision,
            event:
                SessionEvent::StopMovementRequested {
                    command_id,
                    generation,
                    object_id,
                    adapter_tick_ms,
                },
            ..
        } => format!(
            " revision={revision} event_kind=StopMovementRequested command_id={command_id} generation={generation} object={object_id} adapter_tick={adapter_tick_ms}"
        ),
        ControlMessage::SessionEvent {
            revision,
            event:
                SessionEvent::StopMovementObserved {
                    generation,
                    object_id,
                    adapter_tick_ms,
                    synthetic,
                    position: observed,
                    ..
                },
            ..
        } => format!(
            " revision={revision} event_kind=StopMovementObserved generation={generation} object={object_id} adapter_tick={adapter_tick_ms} synthetic={synthetic} position={}",
            position(*observed)
        ),
        ControlMessage::SessionEvent {
            revision,
            event: SessionEvent::World(WorldEvent::Interlude(event)),
            ..
        } => format!(
            " revision={revision} world_event=Interlude interlude_kind=0x{:04x}",
            event.kind()
        ),
        ControlMessage::SessionEvent {
            revision,
            event: SessionEvent::World(event),
            ..
        } => {
            format!(" revision={revision} world_event={}", world_name(event))
        }
        ControlMessage::SessionEvent {
            revision,
            event: SessionEvent::PhaseChanged { phase, reason },
            ..
        } => {
            format!(" revision={revision} phase={phase} reason={reason}")
        }
        ControlMessage::SessionEvent {
            revision,
            event: SessionEvent::Error { code, .. },
            ..
        } => {
            format!(" revision={revision} status={code}")
        }
        ControlMessage::SessionEvent { revision, .. } => format!(" revision={revision}"),
        ControlMessage::WorldSnapshot {
            snapshot,
            doors_revision,
            ..
        } => format!(
            " generation={} revision={} phase={} doors_revision={doors_revision}",
            snapshot.generation, snapshot.revision, snapshot.phase
        ),
        ControlMessage::DoorsAck {
            status,
            generation,
            revision,
            doors_revision,
            doors,
            ..
        } => format!(
            " status={status} generation={generation} revision={revision} doors_revision={doors_revision} doors={}",
            doors.len()
        ),
        ControlMessage::DoorEvent {
            generation,
            revision,
            object_id,
            door_id,
            open,
            present,
            doors_revision,
            ..
        } => format!(
            " generation={generation} revision={revision} doors_revision={doors_revision} object={object_id} door={door_id} open={open:?} present={present}"
        ),
        ControlMessage::QueryParty { .. } => String::new(),
        ControlMessage::PartyAck {
            status,
            generation,
            revision,
            party_revision,
            state,
            leader_id,
            distribution,
            own_included,
            members,
            ..
        } => format!(
            " status={status} generation={generation} revision={revision} party_revision={party_revision} state={} leader={leader_id} distribution={distribution} own_included={own_included} members={}",
            *state as u8,
            members.len()
        ),
        ControlMessage::PartyEvent {
            generation,
            revision,
            party_revision,
            change,
            state,
            leader_id,
            distribution,
            own_included,
            members,
            ..
        } => format!(
            " generation={generation} revision={revision} party_revision={party_revision} change={} state={} leader={leader_id} distribution={distribution} own_included={own_included} members={}",
            *change as u8,
            *state as u8,
            members.len()
        ),
        ControlMessage::Command {
            command_id,
            command,
            ..
        } => {
            format!(" command_id={command_id}{}", command_fields(command))
        }
        ControlMessage::CommandAck {
            command_id, status, ..
        } => {
            format!(" command_id={command_id} status={status}")
        }
        ControlMessage::LaunchAck { pid, status, .. }
        | ControlMessage::ReloginAck { pid, status, .. } => {
            format!(" client_pid={pid} status={status}")
        }
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghostline_proto::control::LoginRequest;

    #[test]
    fn movement_ingress_and_control_delivery_share_the_event_identity() {
        let raw = [
            23, 0, 0x61, 0x53, 0x34, 0x0b, 0x10, 0xa8, 0x63, 0, 0, 0x78, 0x25, 0, 0, 0x90, 0xf1,
            0xff, 0xff, 0xff, 0xdf, 0, 0,
        ];
        let fields = packet_fields(StreamKind::Game, PKT_DECRYPTED, &raw, true);
        assert!(
            fields
                .contains("opcode=0x61 object=Some(269169747) position=Some([25512, 9592, -3696])")
        );

        let event = ghostline_l2::server::decode_world(&raw).unwrap();
        assert_eq!(
            world_fields(&event),
            " object=269169747 position=[25512,9592,-3696] heading=57343"
        );
        assert_eq!(
            control_fields(&ControlMessage::SessionEvent {
                session_id: 7,
                revision: 42,
                event: SessionEvent::World(event),
            }),
            " revision=42 world_event=PositionValidated"
        );
    }

    #[test]
    fn trace_excludes_credentials_and_message_contents() {
        let login = ControlMessage::Login {
            session_id: 1,
            request: LoginRequest {
                user: "private user".to_owned(),
                password: "private password".to_owned(),
                ..LoginRequest::default()
            },
        };
        assert!(control_fields(&login).is_empty());
        let chat = Command::Say {
            chat_type: 1,
            text: "private message".to_owned(),
            target: "private recipient".to_owned(),
        };
        assert_eq!(command_fields(&chat), " command=Say");
        let raw = ghostline_l2::frame(0x01, b"private payload").unwrap();
        assert_eq!(
            packet_fields(StreamKind::Login, PKT_DECRYPTED, &raw, false),
            "stream=Login flags=0x01 bytes=18 opcode=0x01"
        );
        assert_eq!(
            packet_fields(StreamKind::Game, 0, &raw, true),
            "stream=Game flags=0x00 bytes=18"
        );
    }

    #[test]
    fn rotates_without_splitting_lines_and_keeps_two_files() {
        let dir = std::env::temp_dir().join(format!(
            "ghostline-trace-{}-{}",
            std::process::id(),
            tick_ms()
        ));
        fs::create_dir(&dir).unwrap();
        let current = dir.join(TRACE_FILE);
        let previous = dir.join(TRACE_PREVIOUS);
        let mut trace = TraceFile::open(&current, &previous, 8).unwrap();
        for line in ["one\n", "two\n", "three\n", "four\n"] {
            trace.write(line).unwrap();
        }
        trace.flush().unwrap();
        drop(trace);
        assert_eq!(fs::read_to_string(dir.join(TRACE_FILE)).unwrap(), "four\n");
        assert_eq!(
            fs::read_to_string(dir.join(TRACE_PREVIOUS)).unwrap(),
            "three\n"
        );
        fs::remove_file(dir.join(TRACE_FILE)).unwrap();
        fs::remove_file(dir.join(TRACE_PREVIOUS)).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
