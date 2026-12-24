//! Клиентские кадры Interlude, которые высокоуровневый слой отправляет вместо
//! человека.
//!
//! Схемы взяты из каталога сообщений целевой хроники и сверены с живыми OUT
//! кадрами (`runs/`): смещения и размеры полей совпадают.

use crate::Position;
use crate::wire::{DecodeError, Reader, body, frame, put_utf16};

fn build(opcode: u8, body: &[u8]) -> Result<Vec<u8>, DecodeError> {
    frame(opcode, body)
}

fn put_position(out: &mut Vec<u8>, position: Position) {
    out.extend_from_slice(&position.x.to_le_bytes());
    out.extend_from_slice(&position.y.to_le_bytes());
    out.extend_from_slice(&position.z.to_le_bytes());
}

/// `MoveBackwardToLocation` (`0x01`): точка назначения, исходная точка и способ
/// движения (1 — мышью).
pub fn move_to(
    destination: Position,
    origin: Position,
    move_by_mouse: u32,
) -> Result<Vec<u8>, DecodeError> {
    let mut body = Vec::with_capacity(28);
    put_position(&mut body, destination);
    put_position(&mut body, origin);
    body.extend_from_slice(&move_by_mouse.to_le_bytes());
    build(0x01, &body)
}

/// Исходящий `MoveBackwardToLocation`: назначение, начальная позиция, режим.
pub fn observed_move_to(raw: &[u8]) -> Option<(Position, Position)> {
    let body = body(raw).ok()?;
    if body.len() != 29 || body[0] != 0x01 {
        return None;
    }
    let mut reader = Reader::new(&body[1..]);
    Some((read_position(&mut reader)?, read_position(&mut reader)?))
}

/// Исходящий `CannotMoveAnymore` (`0x36`): координаты и направление остановки.
pub fn observed_cannot_move_anymore(raw: &[u8]) -> Option<(Position, i32)> {
    let body = body(raw).ok()?;
    if body.len() != 17 || body[0] != 0x36 {
        return None;
    }
    let mut reader = Reader::new(&body[1..]);
    Some((read_position(&mut reader)?, reader.i32().ok()?))
}

/// Исходящий `ValidatePosition`: координаты и направление, сообщённые клиентом.
pub fn observed_validate_position(raw: &[u8]) -> Option<(Position, i32)> {
    let body = body(raw).ok()?;
    if body.len() != 21 || body[0] != 0x48 {
        return None;
    }
    let mut reader = Reader::new(&body[1..]);
    Some((read_position(&mut reader)?, reader.i32().ok()?))
}

fn read_position(reader: &mut Reader<'_>) -> Option<Position> {
    Some(Position::new(
        reader.i32().ok()?,
        reader.i32().ok()?,
        reader.i32().ok()?,
    ))
}

/// `Say2` (`0x38`): текст, тип чата и адресат.
///
/// Наблюдаемый кадр клиента содержит завершающий ноль текста, `i32` типа и
/// завершающий ноль адресата. Адресат пустой для общего чата.
pub fn say(chat_type: i32, text: &str, target: &str) -> Result<Vec<u8>, DecodeError> {
    let mut body = Vec::with_capacity(text.len() * 2 + target.len() * 2 + 8);
    put_utf16(&mut body, text);
    body.extend_from_slice(&chat_type.to_le_bytes());
    // Живой клиент не дописывает завершающий ноль пустого адресата: кадр
    // `Say2` без цели короче на два байта. Непустой адресат пишется строкой.
    if !target.is_empty() {
        put_utf16(&mut body, target);
    }
    build(0x38, &body)
}

/// `Action` (`0x04`): взаимодействие с объектом.
pub fn action(object_id: u32, origin: Position, shift_flag: u8) -> Result<Vec<u8>, DecodeError> {
    let mut body = Vec::with_capacity(17);
    body.extend_from_slice(&object_id.to_le_bytes());
    put_position(&mut body, origin);
    body.push(shift_flag);
    build(0x04, &body)
}

/// Штатный ответ клиента на выбор действия из диалога NPC (`0x21`).
pub fn npc_dialog_action(action: &str) -> Result<Vec<u8>, DecodeError> {
    let mut body = Vec::new();
    put_utf16(&mut body, action);
    build(0x21, &body)
}

/// `RequestQuestList` (`0x63`): обновить журнал заданий.
pub fn request_quest_list() -> Result<Vec<u8>, DecodeError> {
    build(0x63, &[])
}

/// `Attack` (`0x0A`): обычная атака объекта.
pub fn attack(object_id: u32, origin: Position, shift_flag: u8) -> Result<Vec<u8>, DecodeError> {
    let mut body = Vec::with_capacity(17);
    body.extend_from_slice(&object_id.to_le_bytes());
    put_position(&mut body, origin);
    body.push(shift_flag);
    build(0x0A, &body)
}

/// `RequestMagicSkillUse` (`0x2F`): применение навыка по текущей цели.
pub fn use_skill(
    skill_id: u32,
    ctrl_pressed: bool,
    shift_pressed: bool,
) -> Result<Vec<u8>, DecodeError> {
    let mut body = Vec::with_capacity(9);
    body.extend_from_slice(&skill_id.to_le_bytes());
    body.extend_from_slice(&u32::from(ctrl_pressed).to_le_bytes());
    body.push(u8::from(shift_pressed));
    build(0x2F, &body)
}

/// `RequestAnswerJoinParty` (`0x2A`): ответ на входящее приглашение.
///
/// Поле `response` — `u32`; на подтверждённом успешном пути равно `1`.
/// Кадр не содержит ID приглашения или отправителя, поэтому привязку к
/// конкретному предложению обеспечивает агент до передачи кадра.
pub fn answer_party_invite(response: u32) -> Result<Vec<u8>, DecodeError> {
    build(0x2A, &response.to_le_bytes())
}

/// `RequestTargetCancel` (`0x37`): снять цель.
pub fn target_cancel(unselect: u16) -> Result<Vec<u8>, DecodeError> {
    build(0x37, &unselect.to_le_bytes())
}

/// `EnterWorld` (`0x03`) без блока целевой сборки.
///
/// Штатный вход в мир клиент выполняет сам после `CharSelected`; этот кадр —
/// резервный путь, когда клиент не отправил свой.
pub fn enter_world() -> Result<Vec<u8>, DecodeError> {
    build(0x03, &[])
}

/// `LogoutRequest` (`0x09`).
pub fn logout() -> Result<Vec<u8>, DecodeError> {
    build(0x09, &[])
}

/// `RequestRestart` (`0x46`).
pub fn restart() -> Result<Vec<u8>, DecodeError> {
    build(0x46, &[])
}

/// `RequestRestartPoint` (`0x6D`).
pub fn restart_point(point: u32) -> Result<Vec<u8>, DecodeError> {
    build(0x6D, &point.to_le_bytes())
}

/// `CannotMoveAnymore` (`0x36` в Interlude, `0x47` в High Five): текущий
/// клиент сообщает серверу координаты и направление остановки.
///
/// Полей движения, цели или идентификатора команды в кадре нет; сервер
/// останавливает движение по своему состоянию. Агент собирает кадр профиля
/// Interlude.
pub fn cannot_move_anymore(position: Position, heading: i32) -> Result<Vec<u8>, DecodeError> {
    let mut body = Vec::with_capacity(16);
    put_position(&mut body, position);
    body.extend_from_slice(&heading.to_le_bytes());
    build(0x36, &body)
}

/// `ValidatePosition` (`0x48`): подтверждение позиции после движения.
pub fn validate_position(
    position: Position,
    heading: i32,
    data: i32,
) -> Result<Vec<u8>, DecodeError> {
    let mut body = Vec::with_capacity(20);
    put_position(&mut body, position);
    body.extend_from_slice(&heading.to_le_bytes());
    body.extend_from_slice(&data.to_le_bytes());
    build(0x48, &body)
}

/// `UseItem` (`0x14`).
pub fn use_item(object_id: u32) -> Result<Vec<u8>, DecodeError> {
    let mut body = Vec::with_capacity(8);
    body.extend_from_slice(&object_id.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    build(0x14, &body)
}

/// `RequestItemList` (`0x0F`).
pub fn request_item_list() -> Result<Vec<u8>, DecodeError> {
    build(0x0F, &[])
}

/// `RequestDropItem` (`0x12`): выбросить указанное количество в заданную точку.
pub fn drop_item(object_id: u32, count: u32, position: Position) -> Result<Vec<u8>, DecodeError> {
    let mut body = Vec::with_capacity(20);
    body.extend_from_slice(&object_id.to_le_bytes());
    body.extend_from_slice(&count.to_le_bytes());
    put_position(&mut body, position);
    build(0x12, &body)
}

/// `RequestDestroyItem` (`0x59`): уничтожить количество предметов из стопки.
pub fn destroy_item(object_id: u32, count: u32) -> Result<Vec<u8>, DecodeError> {
    let mut body = Vec::with_capacity(8);
    body.extend_from_slice(&object_id.to_le_bytes());
    body.extend_from_slice(&count.to_le_bytes());
    build(0x59, &body)
}

/// `RequestSocialAction` (`0x1B`).
pub fn request_social_action(action: u32) -> Result<Vec<u8>, DecodeError> {
    build(0x1B, &action.to_le_bytes())
}

/// `ChangeWaitType` (`0x1D`): 0 — сидеть, 1 — встать.
pub fn change_wait_type(wait_type: u32) -> Result<Vec<u8>, DecodeError> {
    build(0x1D, &wait_type.to_le_bytes())
}

/// `ChangeMoveType` (`0x1C`): 0 — идти, 1 — бежать.
pub fn change_move_type(move_type: u32) -> Result<Vec<u8>, DecodeError> {
    build(0x1C, &move_type.to_le_bytes())
}

/// `CharSelected` (`0x0D`) для выбора персонажа в слоте.
pub fn char_selected(slot: u32) -> Result<Vec<u8>, DecodeError> {
    let mut body = vec![0u8; 18];
    body[0..4].copy_from_slice(&slot.to_le_bytes());
    build(0x0D, &body)
}

/// `RequestServerList` (`0x05`) или `RequestServerLogin` (`0x02`).
pub fn login_request(opcode: u8, ids: (u32, u32), server_id: u8) -> Result<Vec<u8>, DecodeError> {
    let mut body = Vec::with_capacity(9);
    body.extend_from_slice(&ids.0.to_le_bytes());
    body.extend_from_slice(&ids.1.to_le_bytes());
    body.push(server_id);
    build(opcode, &body)
}

/// `ProtocolVersion` (`0x00`): версия протокола и 256 нулевых байт.
pub fn protocol_version(version: u32) -> Result<Vec<u8>, DecodeError> {
    let mut body = vec![0u8; 260];
    body[0..4].copy_from_slice(&version.to_le_bytes());
    build(0x00, &body)
}

/// `RequestKeyMapping` (`0xD0`, подопкод `0x0008`) целевой сборки.
pub fn request_key_mapping() -> Result<Vec<u8>, DecodeError> {
    build(0xD0, &0x0008u16.to_le_bytes())
}

/// Параметры создания персонажа для `CharCreate` (`0x0B`).
///
/// Порядок и состав полей сверены с живым OUT-кадром целевой сборки (ручное
/// создание персонажа, сборка релиза `0.1.228`): имя, раса, пол, класс, шесть
/// базовых характеристик в порядке `INT`, `STR`, `CON`, `MEN`, `DEX`, `WIT`,
/// затем причёска, цвет волос и лицо. Все числовые поля — `u32`. Живой клиент
/// подставляет сюда базовые характеристики класса из `CharTemplates`
/// (`0x17`); сервер, по спецификации Interlude, берёт их из класса.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CharacterCreation<'a> {
    pub name: &'a str,
    pub race: u32,
    pub sex: u32,
    pub class_id: u32,
    pub int: u32,
    pub str: u32,
    pub con: u32,
    pub men: u32,
    pub dex: u32,
    pub wit: u32,
    pub hair_style: u32,
    pub hair_color: u32,
    pub face: u32,
}

/// `RequestNewCharacter` (`0x0E`): запрос таблицы классов для окна создания.
///
/// Пустой кадр. Живой клиент целевой сборки отправляет его перед `CharCreate`
/// (`0x0B`); сервер отвечает таблицей `CharTemplates` (`0x17`).
pub fn request_new_character() -> Result<Vec<u8>, DecodeError> {
    build(0x0E, &[])
}

/// `CharCreate` (`0x0B`): создание персонажа на стадии выбора.
pub fn create_character(creation: &CharacterCreation<'_>) -> Result<Vec<u8>, DecodeError> {
    let mut body = Vec::with_capacity(creation.name.len() * 2 + 2 + 12 * 4);
    put_utf16(&mut body, creation.name);
    for value in [
        creation.race,
        creation.sex,
        creation.class_id,
        creation.int,
        creation.str,
        creation.con,
        creation.men,
        creation.dex,
        creation.wit,
        creation.hair_style,
        creation.hair_color,
        creation.face,
    ] {
        body.extend_from_slice(&value.to_le_bytes());
    }
    build(0x0B, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn move_matches_live_client_frame_layout() {
        let destination = Position::new(0x6eb0, 0x2abd, -0x10a3);
        let origin = Position::new(0x6ea8, 0x2aa8, -0x1089);
        let frame = move_to(destination, origin, 1).unwrap();
        assert_eq!(frame.len(), 31);
        assert_eq!(&frame[..3], &[31, 0, 0x01]);
        assert_eq!(
            hex(&frame[3..]),
            "b06e0000bd2a00005defffffa86e0000a82a000077efffff01000000"
        );
    }

    #[test]
    fn cannot_move_anymore_uses_interlude_opcode_and_four_fields() {
        let frame = cannot_move_anymore(Position::new(1, -2, 3), 0x1234).unwrap();
        assert_eq!(hex(&frame), "13003601000000feffffff0300000034120000");
        assert_eq!(
            observed_cannot_move_anymore(&frame),
            Some((Position::new(1, -2, 3), 0x1234))
        );
        assert!(observed_cannot_move_anymore(&frame[..frame.len() - 1]).is_none());
    }

    #[test]
    fn say_matches_live_client_frame() {
        let frame = say(0, "ghostline-203=run1", "").unwrap();
        assert_eq!(
            hex(&frame),
            "2d0038670068006f00730074006c0069006e0065002d003200300033003d00720075006e003100000000000000"
        );
    }

    #[test]
    fn action_and_attack_use_one_byte_shift_flag() {
        let origin = Position::new(0x6eb3, 0x2ab3, -0x1089);
        assert_eq!(
            hex(&action(0x100028e1, origin, 0).unwrap()),
            "140004e1280010b36e0000b32a000077efffff00"
        );
        let attack = attack(0x100028e1, origin, 1).unwrap();
        assert_eq!(attack.len(), 20);
        assert_eq!(attack[2], 0x0A);
        assert_eq!(*attack.last().unwrap(), 1);
    }

    #[test]
    fn party_invite_answer_is_response_only() {
        assert_eq!(hex(&answer_party_invite(1).unwrap()), "07002a01000000");
        assert_eq!(hex(&answer_party_invite(0).unwrap()), "07002a00000000");
    }

    #[test]
    fn skill_request_matches_live_client_and_preserves_modifier_widths() {
        assert_eq!(
            hex(&use_skill(1177, false, false).unwrap()),
            "0c002f990400000000000000"
        );
        assert_eq!(
            hex(&use_skill(1177, true, true).unwrap()),
            "0c002f990400000100000001"
        );
    }

    #[test]
    fn item_drop_and_destroy_match_interlude_layouts() {
        assert_eq!(
            hex(&drop_item(7, 2, Position::new(1, -2, 3)).unwrap()),
            "170012070000000200000001000000feffffff03000000"
        );
        assert_eq!(hex(&destroy_item(7, 2).unwrap()), "0b00590700000002000000");
    }

    #[test]
    fn npc_dialog_action_matches_client_selection() {
        assert_eq!(
            hex(&npc_dialog_action("npc_270950249_Quest").unwrap()),
            "2b00216e00700063005f003200370030003900350030003200340039005f00510075006500730074000000"
        );
        assert_eq!(hex(&request_quest_list().unwrap()), "030063");
    }

    #[test]
    fn char_selected_is_slot_plus_padding() {
        let frame = char_selected(0).unwrap();
        assert_eq!(frame.len(), 21);
        assert_eq!(hex(&frame[..7]), "15000d00000000");
    }

    #[test]
    fn login_request_repeats_probe_layout() {
        let frame = login_request(0x05, (0x11223344, 0x55667788), 1).unwrap();
        assert_eq!(hex(&frame), "0c0005443322118877665501");
    }

    #[test]
    fn say_keeps_target_for_whisper() {
        let frame = say(2, "hi", "Pawn").unwrap();
        let text = "hi".encode_utf16().count() * 2 + 2;
        assert_eq!(frame.len(), 3 + text + 4 + "Pawn".len() * 2 + 2);
        assert!(hex(&frame).ends_with("5000610077006e000000"));
    }

    #[test]
    fn overlong_text_is_rejected_not_truncated() {
        let long = "a".repeat(40_000);
        assert!(say(0, &long, "").is_err());
    }

    #[test]
    fn request_new_character_is_an_empty_frame() {
        // Живой OUT-кадр целевой сборки: запрос таблицы классов пуст.
        assert_eq!(hex(&request_new_character().unwrap()), "03000e");
    }

    #[test]
    fn create_character_matches_live_client_frame() {
        // Живой OUT-кадр целевой сборки (сборка релиза `0.1.228`): создание
        // дворфа-женщины. Сервер прислал те же базовые характеристики в
        // `CharTemplates` (класс 53), поэтому кадр воспроизводится байт-в-байт.
        let creation = CharacterCreation {
            name: "ghostline1",
            race: 4,
            sex: 1,
            class_id: 53,
            int: 20,
            str: 39,
            con: 45,
            men: 27,
            dex: 29,
            wit: 10,
            hair_style: 0,
            hair_color: 0,
            face: 0,
        };
        let frame = create_character(&creation).unwrap();
        assert_eq!(
            hex(&frame),
            "49000b670068006f00730074006c0069006e0065003100000004000000010000003500000014000000270000002d0000001b0000001d0000000a000000000000000000000000000000"
        );
    }

    #[test]
    fn create_character_matches_live_frame_with_invalid_name() {
        // Живой OUT-кадр с недопустимым именем (`ghostline-1`): сервер ответил
        // `CharCreateFail` (reason `4`). Отличается только телом,
        // характеристики те же.
        let creation = CharacterCreation {
            name: "ghostline-1",
            race: 4,
            sex: 1,
            class_id: 53,
            int: 20,
            str: 39,
            con: 45,
            men: 27,
            dex: 29,
            wit: 10,
            hair_style: 0,
            hair_color: 0,
            face: 0,
        };
        let frame = create_character(&creation).unwrap();
        assert_eq!(
            hex(&frame),
            "4b000b670068006f00730074006c0069006e0065002d003100000004000000010000003500000014000000270000002d0000001b0000001d0000000a000000000000000000000000000000"
        );
    }
}
