//! Разбор байтового потока `Engine.dll` на пакеты L2 и подготовка кадров
//! `PacketIn`/`PacketOut`.
//!
//! Формат пакета Interlude (`03` §6.1):
//!
//! ```text
//! обычный:    [u16 total_len][u8 opcode][payload...]
//! расширенный:[u16 total_len][0xFE][u16 sub_opcode][payload...]
//! ```
//!
//! `total_len` включает собственные два байта. Один `recv` приносит **кусок
//! TCP-потока** (в замерах — 16 КиБ), а не отдельный пакет, поэтому на границе
//! потока пакеты склеиваются, а последний может оказаться неполным. Задача этого
//! модуля — нарезать поток на целые пакеты и сохранить хвост до следующего
//! вызова. Модуль без `unsafe` и без `cfg(windows)`: тестируется на хосте.

use ghostline_proto::{MAX_FRAME_LEN, Message, PKT_DECRYPTED, StreamKind};

/// Минимальная длина пакета L2: `u16 length` (2) + опкод (1).
pub const MIN_PACKET_LEN: usize = 3;

/// Максимальная длина одного пакета L2. Ограничение сверху берём от `u16`,
/// потому что длина в протоколе двухбайтовая.
pub const MAX_PACKET_LEN: usize = u16::MAX as usize;

/// Накопитель незавершённого пакета: принимает куски потока, отдаёт целые
/// пакеты и хранит неполный хвост до следующего куска.
///
/// Один экземпляр — на одно соединение/направление. `push` возвращает список
/// **целых** пакетов; неполный хвост остаётся внутри и учитывается при
/// следующем вызове.
#[derive(Debug, Default)]
pub struct PacketAssembler {
    pending: Vec<u8>,
}

/// Почему байты потока не удалось продолжить как поток пакетов L2.
#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Объявленная длина меньше минимальной (`< 3`). Дальше продолжать нельзя:
    /// это уже не L2-поток (рассинхронизация, не тот буфер).
    ImplausibleLength(u16),
    /// Внутренний предел копирования превышен (защита от неограниченного роста).
    TooLarge(usize),
}

impl PacketAssembler {
    /// Новый пустой накопитель.
    pub fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

    /// Сколько байт неполного хвоста ждёт следующего куска.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Добавляет кусок потока и возвращает все **целые** пакеты, которые в нём
    /// образовались. Хвост остаётся внутри.
    ///
    /// `Ok` означает, что поток согласован; каждый элемент результата — ровно
    /// один пакет L2 в формате `[u16 length][payload…]` (длина включает первые
    /// два байта, как и требует протокол).
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, FrameError> {
        self.pending.extend_from_slice(chunk);

        let mut packets = Vec::new();
        let mut offset = 0;
        while offset + 2 <= self.pending.len() {
            let declared = u16::from_le_bytes([self.pending[offset], self.pending[offset + 1]]) as usize;
            if declared < MIN_PACKET_LEN {
                // Поток перестал быть согласованным: сбрасываем хвост, чтобы не
                // копить мусор, и сообщаем вызывающему.
                self.pending.clear();
                return Err(FrameError::ImplausibleLength(declared as u16));
            }
            if declared > MAX_FRAME_LEN {
                self.pending.clear();
                return Err(FrameError::TooLarge(declared));
            }
            if offset + declared > self.pending.len() {
                break; // хвост неполный — ждём следующий кусок
            }
            packets.push(self.pending[offset..offset + declared].to_vec());
            offset += declared;
        }

        if offset > 0 {
            self.pending.drain(..offset);
        }
        Ok(packets)
    }
}

/// Готовит кадр `PacketIn` из готового пакета L2.
///
/// `tick_ms` — время фиксации, `flags` обычно `PKT_DECRYPTED` (байты уже без
/// шифрования — это и есть смысл хука на границе plaintext).
pub fn packet_in(tick_ms: u64, packet: Vec<u8>, flags: u8) -> Message {
    packet_in_streamed(tick_ms, packet, flags, StreamKind::Game)
}

/// Готовит кадр `PacketIn` с явным признаком потока.
///
/// `RING_IN` общий для игрового и авторизационного соединений; признак берётся
/// из флагов кадра (`ObservedPacket::stream`), поэтому login/char-select пакеты
/// не выдают себя за игровые.
pub fn packet_in_streamed(
    tick_ms: u64,
    packet: Vec<u8>,
    flags: u8,
    stream: StreamKind,
) -> Message {
    Message::PacketIn {
        tick_ms,
        stream,
        pkt_flags: flags,
        raw: packet,
    }
}

/// Готовит кадр `PacketOut` для пакета, ушедшего в движок из адаптера.
pub fn packet_out(tick_ms: u64, packet: Vec<u8>, flags: u8) -> Message {
    Message::PacketOut {
        tick_ms,
        stream: StreamKind::Game,
        pkt_flags: flags,
        raw: packet,
    }
}

/// Флаг для пакета, который адаптер отправляет синтезированным (не клиент).
pub const SYNTHETIC_FLAG: u8 = PKT_DECRYPTED | ghostline_proto::PKT_SYNTHETIC;

/// Проверяет, что `raw` — корректный одиночный пакет L2, пригодный для отправки:
/// длиной от `MIN_PACKET_LEN` до `MAX_FRAME_LEN` и с совпадающей объявленной
/// длиной. Возвращает объявленную длину.
///
/// Это проверка адаптера перед постановкой исходящего пакета в очередь
/// (`03` §8.1): неверная длина = отказ, а не отправка мусора в движок.
pub fn validate_outgoing(raw: &[u8]) -> Result<usize, FrameError> {
    if raw.len() < MIN_PACKET_LEN {
        return Err(FrameError::TooLarge(raw.len()));
    }
    if raw.len() > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(raw.len()));
    }
    let declared = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    if declared < MIN_PACKET_LEN {
        return Err(FrameError::ImplausibleLength(declared as u16));
    }
    if declared != raw.len() {
        return Err(FrameError::TooLarge(declared));
    }
    Ok(declared)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembles_two_packets_from_one_chunk() {
        let mut asm = PacketAssembler::new();
        // Move 0x01 длиной 5, Say2 0x38 длиной 3.
        let bytes = [0x05, 0x00, 0x01, 0xAA, 0xBB, 0x03, 0x00, 0x38];
        let packets = asm.push(&bytes).unwrap();
        assert_eq!(packets, vec![vec![0x05, 0x00, 0x01, 0xAA, 0xBB], vec![0x03, 0x00, 0x38]]);
        assert_eq!(asm.pending_len(), 0);
    }

    #[test]
    fn stores_partial_tail_until_next_chunk() {
        let mut asm = PacketAssembler::new();
        // Первый кусок обрывает пакет длиной 5 на середине.
        let first = [0x05, 0x00, 0x01, 0xAA];
        assert!(asm.push(&first).unwrap().is_empty());
        assert_eq!(asm.pending_len(), 4);

        // Второй кусок завершает пакет и добавляет целый.
        let second = [0xBB, 0x03, 0x00, 0x38];
        let packets = asm.push(&second).unwrap();
        assert_eq!(packets, vec![vec![0x05, 0x00, 0x01, 0xAA, 0xBB], vec![0x03, 0x00, 0x38]]);
        assert_eq!(asm.pending_len(), 0);
    }

    #[test]
    fn rejects_implausible_length_and_resets() {
        let mut asm = PacketAssembler::new();
        let bad = [0x02, 0x00, 0xFF];
        assert_eq!(asm.push(&bad), Err(FrameError::ImplausibleLength(2)));
        assert_eq!(asm.pending_len(), 0);
    }

    #[test]
    fn extended_packet_with_sub_opcode_is_opaque_to_assembler() {
        let mut asm = PacketAssembler::new();
        // Расширенный пакет: длина 6, 0xFE, sub-opcode 0x1234.
        let bytes = [0x06, 0x00, 0xFE, 0x34, 0x12, 0x99];
        let packets = asm.push(&bytes).unwrap();
        assert_eq!(packets, vec![vec![0x06, 0x00, 0xFE, 0x34, 0x12, 0x99]]);
    }

    #[test]
    fn validate_outgoing_accepts_consistent_length() {
        assert_eq!(validate_outgoing(&[0x04, 0x00, 0x04, 0x00]), Ok(4));
    }

    #[test]
    fn validate_outgoing_rejects_mismatch_and_short() {
        assert!(validate_outgoing(&[0x05, 0x00, 0x04, 0x00]).is_err());
        assert!(validate_outgoing(&[0x04, 0x00, 0x04]).is_err());
        assert!(validate_outgoing(&[0x03, 0x00]).is_err());
        assert!(validate_outgoing(&[0x02, 0x00, 0x01]).is_err());
    }

    #[test]
    fn packet_in_frame_roundtrips() {
        let packet = vec![0x03, 0x00, 0x38];
        let msg = packet_in(1234, packet.clone(), PKT_DECRYPTED);
        let encoded = msg.encode_frame(0, 1).unwrap();
        let (_header, decoded) = Message::decode_frame(&encoded).unwrap();
        assert_eq!(
            decoded,
            Message::PacketIn {
                tick_ms: 1234,
                stream: StreamKind::Game,
                pkt_flags: PKT_DECRYPTED,
                raw: packet,
            }
        );
    }
}
