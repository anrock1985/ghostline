//! Разбор бинарных полей игрового протокола Interlude.
//!
//! Серверные кадры приходят целиком (`u16 length`, опкод, тело), поэтому
//! декодер читает поля последовательно и **не выходит за границы кадра**:
//! обрезанный кадр даёт явную ошибку, а не панику. Это важно для живого мира:
//! неизвестный или новый кадр не должен ронять сессию и клиент.

use std::fmt;

/// Ошибка разбора кадра L2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError {
    pub message: String,
}

impl DecodeError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DecodeError {}

/// Последовательный читатель полей кадра.
pub struct Reader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    pub fn offset(&self) -> usize {
        self.offset
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn take(&mut self, count: usize) -> Result<&'a [u8], DecodeError> {
        let end = self
            .offset
            .checked_add(count)
            .ok_or_else(|| DecodeError::new("поле кадра выходит за границы"))?;
        if end > self.data.len() {
            return Err(DecodeError::new(format!(
                "кадр короче схемы: нужно {count} байт с {}, осталось {}",
                self.offset,
                self.remaining()
            )));
        }
        let slice = &self.data[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    pub fn skip(&mut self, count: usize) -> Result<(), DecodeError> {
        self.take(count).map(|_| ())
    }

    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn i32(&mut self) -> Result<i32, DecodeError> {
        self.u32().map(|value| value as i32)
    }

    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    /// Строка `s(...)`: UTF-16LE с завершающим нулём.
    ///
    /// Некорректные суррогаты заменяются, а не отбрасывают весь кадр: живой
    /// сервер может прислать имя с нестандартными символами, и терять из-за
    /// него событие мира нельзя.
    pub fn utf16(&mut self) -> Result<String, DecodeError> {
        let start = self.offset;
        let mut units = Vec::new();
        loop {
            let value = self.u16()?;
            if value == 0 {
                break;
            }
            units.push(value);
            if units.len() > 8192 {
                return Err(DecodeError::new(format!(
                    "строка с {start} не завершена нулём"
                )));
            }
        }
        Ok(String::from_utf16_lossy(&units))
    }

    /// Остаток кадра как срез.
    pub fn rest(&mut self) -> &'a [u8] {
        let slice = &self.data[self.offset..];
        self.offset = self.data.len();
        slice
    }
}

/// Возвращает тело кадра (`u16 length` + опкод отброшены) для известного опкода.
///
/// Нулевой `length` и несовпадение с фактической длиной — отказ: доверять
/// такому полю нельзя, и сдвиг разбора недопустим.
pub fn body(frame: &[u8]) -> Result<&[u8], DecodeError> {
    if frame.len() < 3 {
        return Err(DecodeError::new("кадр короче заголовка L2"));
    }
    let claimed = usize::from(u16::from_le_bytes([frame[0], frame[1]]));
    if claimed != frame.len() {
        return Err(DecodeError::new(format!(
            "длина кадра {claimed} не совпадает с фактической {}",
            frame.len()
        )));
    }
    Ok(&frame[2..])
}

/// Опкод кадра как есть: одиночный байт целевой сборки Interlude.
pub fn opcode(frame: &[u8]) -> Result<u8, DecodeError> {
    body(frame).map(|body| body[0])
}

/// Строит кадр L2: `u16 length`, опкод, тело.
pub fn frame(opcode: u8, body: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let total = body.len() + 3;
    let length = u16::try_from(total)
        .map_err(|_| DecodeError::new(format!("кадр L2 длиной {total} не помещается в u16")))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&length.to_le_bytes());
    out.push(opcode);
    out.extend_from_slice(body);
    Ok(out)
}

/// Дописывает строку `s(...)`: UTF-16LE и завершающий ноль.
pub fn put_utf16(out: &mut Vec<u8>, text: &str) {
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
}
