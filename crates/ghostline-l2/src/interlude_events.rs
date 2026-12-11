//! Дополнительные наблюдения Interlude, не входящие в снимок мира.

use crate::wire::{DecodeError, Reader};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillEntry {
    pub passive: bool,
    pub level: u32,
    pub skill_id: u32,
    pub flags: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectIcon {
    pub skill_id: u32,
    pub level: u16,
    pub duration_seconds: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillReuse {
    pub skill_id: u32,
    pub level: u32,
    pub reuse_seconds: u32,
    pub remaining_seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortcutEntry {
    pub kind: u32,
    pub slot: u32,
    pub reference_id: u32,
    pub level: Option<u32>,
    pub character_type: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroLine {
    pub index: u8,
    pub kind: u8,
    pub reference_id: u32,
    pub shortcut_id: u8,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroEntry {
    pub id: u32,
    pub name: String,
    pub description: String,
    pub acronym: String,
    pub icon: u8,
    pub lines: Vec<MacroLine>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendEntry {
    pub id: u32,
    pub name: String,
    pub online: bool,
    pub object_id: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterludeEvent {
    SocialAction {
        object_id: u32,
        action_id: u32,
    },
    ShortcutList {
        entries: Vec<ShortcutEntry>,
    },
    SkillList {
        skills: Vec<SkillEntry>,
    },
    EffectIcons {
        effects: Vec<EffectIcon>,
    },
    PledgeInfo {
        clan_id: u32,
        clan_name: String,
        alliance_name: String,
    },
    SkillReuseList {
        skills: Vec<SkillReuse>,
    },
    HennaInfo {
        stat_modifiers: [i8; 6],
        slots: u32,
        symbols: Vec<(u32, u32)>,
    },
    MacroUpdate {
        revision: u32,
        total: u8,
        entry: Option<MacroEntry>,
    },
    GameTime {
        game_minutes: u32,
        time_parameter: u32,
    },
    EtcStatus {
        values: [u32; 7],
    },
    SevenSigns {
        state: u16,
    },
    FriendList {
        friends: Vec<FriendEntry>,
    },
    StorageLimits {
        limits: [u32; 7],
    },
    CompassZone {
        code: u32,
    },
}

impl InterludeEvent {
    /// Стабильный подвид управляющего события: `FE` и подопкод объединены в `0xFEnn`.
    pub fn kind(&self) -> u16 {
        match self {
            Self::SocialAction { .. } => 0x2D,
            Self::ShortcutList { .. } => 0x45,
            Self::SkillList { .. } => 0x58,
            Self::EffectIcons { .. } => 0x7F,
            Self::PledgeInfo { .. } => 0x83,
            Self::SkillReuseList { .. } => 0xC1,
            Self::HennaInfo { .. } => 0xE4,
            Self::MacroUpdate { .. } => 0xE7,
            Self::GameTime { .. } => 0xEC,
            Self::EtcStatus { .. } => 0xF3,
            Self::SevenSigns { .. } => 0xF8,
            Self::FriendList { .. } => 0xFA,
            Self::StorageLimits { .. } => 0xFE2E,
            Self::CompassZone { .. } => 0xFE32,
        }
    }
}

pub(crate) fn decode(
    opcode: u8,
    reader: &mut Reader<'_>,
) -> Result<Option<InterludeEvent>, DecodeError> {
    use InterludeEvent::*;
    let event = match opcode {
        0x2D => SocialAction {
            object_id: reader.u32()?,
            action_id: reader.u32()?,
        },
        0x45 => ShortcutList {
            entries: read_list(reader, 16, read_shortcut)?,
        },
        0x58 => SkillList {
            skills: read_list(reader, 13, |reader| {
                Ok(SkillEntry {
                    passive: reader.u32()? != 0,
                    level: reader.u32()?,
                    skill_id: reader.u32()?,
                    flags: reader.u8()?,
                })
            })?,
        },
        0x7F => {
            let count = u32::from(reader.u16()?);
            EffectIcons {
                effects: read_entries(reader, count, 10, |reader| {
                    Ok(EffectIcon {
                        skill_id: reader.u32()?,
                        level: reader.u16()?,
                        duration_seconds: reader.i32()?,
                    })
                })?,
            }
        }
        0x83 => PledgeInfo {
            clan_id: reader.u32()?,
            clan_name: reader.utf16()?,
            alliance_name: reader.utf16()?,
        },
        0xC1 => SkillReuseList {
            skills: read_list(reader, 16, |reader| {
                Ok(SkillReuse {
                    skill_id: reader.u32()?,
                    level: reader.u32()?,
                    reuse_seconds: reader.u32()?,
                    remaining_seconds: reader.u32()?,
                })
            })?,
        },
        0xE4 => {
            let mut stat_modifiers = [0; 6];
            for value in &mut stat_modifiers {
                *value = reader.u8()? as i8;
            }
            let slots = reader.u32()?;
            let symbols = read_list(reader, 8, |reader| Ok((reader.u32()?, reader.u32()?)))?;
            HennaInfo {
                stat_modifiers,
                slots,
                symbols,
            }
        }
        0xE7 => {
            let revision = reader.u32()?;
            reader.skip(1)?;
            let total = reader.u8()?;
            let entry = match reader.u8()? {
                0 => None,
                1 => Some(read_macro(reader)?),
                _ => return Err(DecodeError::new("SendMacroList: неверный признак записи")),
            };
            MacroUpdate {
                revision,
                total,
                entry,
            }
        }
        0xEC => GameTime {
            game_minutes: reader.u32()?,
            time_parameter: reader.u32()?,
        },
        0xF3 => EtcStatus {
            values: read_words(reader)?,
        },
        0xF8 => SevenSigns {
            state: reader.u16()?,
        },
        0xFA => FriendList {
            friends: read_list(reader, 14, |reader| {
                Ok(FriendEntry {
                    id: reader.u32()?,
                    name: reader.utf16()?,
                    online: reader.u32()? != 0,
                    object_id: reader.u32()?,
                })
            })?,
        },
        0xFE => match reader.u16()? {
            0x2E => StorageLimits {
                limits: read_words(reader)?,
            },
            0x32 => CompassZone {
                code: reader.u32()?,
            },
            _ => return Ok(None),
        },
        _ => return Ok(None),
    };
    if !reader.is_empty() {
        return Err(DecodeError::new(format!(
            "Interlude 0x{:04x}: лишние байты: {}",
            event.kind(),
            reader.remaining()
        )));
    }
    Ok(Some(event))
}

fn read_shortcut(reader: &mut Reader<'_>) -> Result<ShortcutEntry, DecodeError> {
    let kind = reader.u32()?;
    let slot = reader.u32()?;
    let reference_id = reader.u32()?;
    let level = match kind {
        2 => {
            let level = reader.u32()?;
            reader.skip(1)?;
            Some(level)
        }
        1 | 3..=6 => None,
        _ => {
            return Err(DecodeError::new(format!(
                "ShortCutInit: неизвестный тип {kind}"
            )));
        }
    };
    let character_type = reader.u32()?;
    if kind == 1 {
        // LS [x10] присылает четыре дополнительных слова для предмета.
        // Их семантика зависит от реализации; не выдаём их за данные инвентаря.
        reader.skip(16)?;
    }
    Ok(ShortcutEntry {
        kind,
        slot,
        reference_id,
        level,
        character_type,
    })
}

fn read_macro(reader: &mut Reader<'_>) -> Result<MacroEntry, DecodeError> {
    let id = reader.u32()?;
    let name = reader.utf16()?;
    let description = reader.utf16()?;
    let acronym = reader.utf16()?;
    let icon = reader.u8()?;
    let count = u32::from(reader.u8()?);
    let lines = read_entries(reader, count, 9, |reader| {
        Ok(MacroLine {
            index: reader.u8()?,
            kind: reader.u8()?,
            reference_id: reader.u32()?,
            shortcut_id: reader.u8()?,
            text: reader.utf16()?,
        })
    })?;
    Ok(MacroEntry {
        id,
        name,
        description,
        acronym,
        icon,
        lines,
    })
}

fn read_words(reader: &mut Reader<'_>) -> Result<[u32; 7], DecodeError> {
    let mut words = [0; 7];
    for word in &mut words {
        *word = reader.u32()?;
    }
    Ok(words)
}

fn read_list<T>(
    reader: &mut Reader<'_>,
    minimum_size: usize,
    read: impl FnMut(&mut Reader<'_>) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    let count = reader.u32()?;
    read_entries(reader, count, minimum_size, read)
}

fn read_entries<T>(
    reader: &mut Reader<'_>,
    count: u32,
    minimum_size: usize,
    mut read: impl FnMut(&mut Reader<'_>) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    if count as usize > reader.remaining() / minimum_size {
        return Err(DecodeError::new(
            "Interlude: список выходит за границы кадра",
        ));
    }
    (0..count).map(|_| read(reader)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{WorldEvent, decode_world};

    #[test]
    fn list_lengths_and_extended_opcodes_are_validated() {
        let truncated_skills = crate::frame(0x58, &1_u32.to_le_bytes()).unwrap();
        assert!(decode_world(&truncated_skills).is_err());
        let invalid_zone = crate::frame(0xFE, &[0x32, 0, 12, 0, 0, 0, 1]).unwrap();
        assert!(decode_world(&invalid_zone).is_err());
        assert!(decode_world(&crate::frame(0xFE, &[0x32]).unwrap()).is_err());
        let other_extended = crate::frame(0xFE, &[0x7A, 0, 1, 2]).unwrap();
        assert!(matches!(
            decode_world(&other_extended).unwrap(),
            WorldEvent::Unknown { opcode: 0xFE, .. }
        ));
    }

    #[test]
    fn known_interlude_fields_keep_their_meaning() {
        let frame = crate::frame(0xFE, &[0x32, 0, 12, 0, 0, 0]).unwrap();
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::Interlude(InterludeEvent::CompassZone { code: 12 })
        );
        let frame = crate::frame(0x2D, &[7, 0, 0, 0, 2, 0, 0, 0]).unwrap();
        assert_eq!(
            decode_world(&frame).unwrap(),
            WorldEvent::Interlude(InterludeEvent::SocialAction {
                object_id: 7,
                action_id: 2,
            })
        );
    }
}
