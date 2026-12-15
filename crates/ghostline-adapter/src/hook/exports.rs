//! Поиск функций в PE32-образе по **таблице экспортов**.
//!
//! Зачем: хардкоженные RVA и байтовые сигнатуры ломаются при обновлении клиента
//! (пересборка `Engine.dll` меняет адреса и иногда прологи). `Engine.dll`
//! экспортирует методы UE2 по декорированным именам, а имена стабильны между
//! сборками. Поэтому адрес тела надёжнее брать так:
//!
//! 1. найти экспорт по подстроке имени (`SendRawBunch@UNetConnection`);
//! 2. по RVA экспорта прочитать первые байты и, если это thunk (`jmp rel32` /
//!    `jmp rel8`), перейти к **телу** функции;
//! 3. вернуть RVA тела — оно и есть цель хука.
//!
//! Модуль не зависит от Windows: чтение образа передаётся через
//! [`ImageMemory`], поэтому разбор PE32 проверяется на хосте синтетическим
//! образом.

use crate::hook::imports::ImageMemory;

/// Индекс каталога экспорта в DataDirectory PE32.
pub const IMAGE_DIRECTORY_ENTRY_EXPORT: u32 = 0;

const PE_SIGNATURE: u32 = 0x0000_4550;
const PE32_MAGIC: u16 = 0x010B;
const OPTIONAL_HEADER_DATA_DIRECTORIES: u32 = 96;
const EXPORT_DIRECTORY_MIN_SIZE: u32 = 40;
const FIELD_NUMBER_OF_NAMES: u32 = 24;
const FIELD_ADDRESS_OF_FUNCTIONS: u32 = 28;
const FIELD_ADDRESS_OF_NAMES: u32 = 32;
const FIELD_ADDRESS_OF_NAME_ORDINALS: u32 = 36;
const MAX_EXPORT_NAMES: usize = 20000;
const MAX_NAME_BYTES: usize = 256;
/// Сколько последовательных `jmp` допустимо развернуть на пути к телу.
const MAX_THUNK_HOPS: usize = 4;

/// Один именованный экспорт: имя и RVA функции (возможно, thunk).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportEntry {
    pub name: String,
    pub function_rva: u32,
}

/// Разобранные поля каталога экспорта.
struct ExportHeader {
    dir_rva: u32,
    dir_size: u32,
    number_of_names: u32,
    address_of_functions: u32,
    address_of_names: u32,
    address_of_name_ordinals: u32,
}

/// Читает заголовок каталога экспорта PE32.
fn export_header<M: ImageMemory>(memory: &M) -> Option<ExportHeader> {
    let pe_offset = read_u32(memory, 0x3C)?;
    if read_u32(memory, pe_offset) != Some(PE_SIGNATURE) {
        return None;
    }
    let optional_header = pe_offset.checked_add(24)?;
    if read_u16(memory, optional_header) != Some(PE32_MAGIC) {
        return None;
    }
    let directories = optional_header.checked_add(OPTIONAL_HEADER_DATA_DIRECTORIES)?;
    let entry = directories.checked_add(IMAGE_DIRECTORY_ENTRY_EXPORT * 8)?;
    let dir_rva = read_u32(memory, entry)?;
    let dir_size = read_u32(memory, entry + 4)?;
    if dir_rva == 0 || dir_size < EXPORT_DIRECTORY_MIN_SIZE {
        return None;
    }
    Some(ExportHeader {
        dir_rva,
        dir_size,
        number_of_names: read_u32(memory, dir_rva + FIELD_NUMBER_OF_NAMES)?,
        address_of_functions: read_u32(memory, dir_rva + FIELD_ADDRESS_OF_FUNCTIONS)?,
        address_of_names: read_u32(memory, dir_rva + FIELD_ADDRESS_OF_NAMES)?,
        address_of_name_ordinals: read_u32(memory, dir_rva + FIELD_ADDRESS_OF_NAME_ORDINALS)?,
    })
}

/// Один именованный экспорт по индексу в таблице имён.
fn export_entry_at<M: ImageMemory>(
    memory: &M,
    header: &ExportHeader,
    index: usize,
) -> Option<ExportEntry> {
    let (name, function_rva) = export_name_and_rva(memory, header, index)?;
    // Forwarded export: RVA указывает внутрь каталога экспорта.
    if function_rva >= header.dir_rva && function_rva < header.dir_rva + header.dir_size {
        return None;
    }
    Some(ExportEntry { name, function_rva })
}

/// Имя и RVA функции по индексу в таблице имён.
fn export_name_and_rva<M: ImageMemory>(
    memory: &M,
    header: &ExportHeader,
    index: usize,
) -> Option<(String, u32)> {
    let name_rva = read_u32(memory, header.address_of_names + (index as u32) * 4)?;
    let name = read_c_string(memory, name_rva)?;
    let ordinal = read_u16(memory, header.address_of_name_ordinals + (index as u32) * 2)?;
    let function_rva = read_u32(memory, header.address_of_functions + (ordinal as u32) * 4)?;
    Some((name, function_rva))
}

/// Перечисляет именованные экспорты PE32-образа.
///
/// Forwarded-экспорты (чья RVA попадает внутрь самого каталога экспорта) и
/// экспорты по ординалам без имени пропускаются: у них нет тела в этом образе.
pub fn export_entries<M: ImageMemory>(memory: &M) -> Vec<ExportEntry> {
    let Some(header) = export_header(memory) else {
        return Vec::new();
    };
    let count = (header.number_of_names as usize).min(MAX_EXPORT_NAMES);
    let mut entries = Vec::new();
    for index in 0..count {
        if let Some(entry) = export_entry_at(memory, &header, index) {
            entries.push(entry);
        }
    }
    entries
}

/// RVA первого экспорта, чьё имя содержит `needle`.
///
/// Подстрока, а не точное равенство: декорированное C++-имя
/// (`?SendRawBunch@UNetConnection@@QAEHAAVFOutBunch@@H@Z`) содержит стабильную
/// часть `SendRawBunch@UNetConnection`, которая переживает смену соглашений и
/// версии компилятора. Поиск останавливается на первом совпадении, поэтому для
/// больших таблиц (10k+ имён) он дешевле полного перечисления.
pub fn find_export_rva_by_contains<M: ImageMemory>(memory: &M, needle: &str) -> Option<u32> {
    let header = export_header(memory)?;
    let count = (header.number_of_names as usize).min(MAX_EXPORT_NAMES);
    for index in 0..count {
        let Some((name, function_rva)) = export_name_and_rva(memory, &header, index) else {
            continue;
        };
        if name.contains(needle) {
            if function_rva >= header.dir_rva && function_rva < header.dir_rva + header.dir_size {
                continue; // forwarded
            }
            return Some(function_rva);
        }
    }
    None
}

/// Разворачивает цепочку `jmp` (thunk → тело). Ограничено `image_size`.
///
/// Экспорт UE2 обычно указывает на короткий thunk `jmp rel32` до тела. Если по
/// RVA уже лежит пролог функции, возвращается он же.
pub fn follow_export_thunk<M: ImageMemory>(memory: &M, mut rva: u32, image_size: u32) -> u32 {
    for _ in 0..MAX_THUNK_HOPS {
        let mut bytes = [0_u8; 5];
        if !memory.read(rva, &mut bytes) {
            return rva;
        }
        let next = if bytes[0] == 0xE9 {
            let rel = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as i64;
            rva as i64 + 5 + rel
        } else if bytes[0] == 0xEB {
            rva as i64 + 2 + (bytes[1] as i8 as i64)
        } else {
            return rva;
        };
        if next <= 0 || next as u64 >= image_size as u64 {
            return rva;
        }
        rva = next as u32;
    }
    rva
}

/// RVA тела функции по подстроке экспортного имени (после разворота thunk).
pub fn resolve_export_body<M: ImageMemory>(
    memory: &M,
    needle: &str,
    image_size: u32,
) -> Option<u32> {
    let rva = find_export_rva_by_contains(memory, needle)?;
    Some(follow_export_thunk(memory, rva, image_size))
}

fn read_u16<M: ImageMemory>(memory: &M, rva: u32) -> Option<u16> {
    let mut bytes = [0_u8; 2];
    memory
        .read(rva, &mut bytes)
        .then(|| u16::from_le_bytes(bytes))
}

fn read_u32<M: ImageMemory>(memory: &M, rva: u32) -> Option<u32> {
    let mut bytes = [0_u8; 4];
    memory
        .read(rva, &mut bytes)
        .then(|| u32::from_le_bytes(bytes))
}

fn read_c_string<M: ImageMemory>(memory: &M, rva: u32) -> Option<String> {
    const CHUNK: usize = 64;
    let mut name = Vec::with_capacity(32);
    let mut offset = 0_usize;
    while offset < MAX_NAME_BYTES {
        let take = CHUNK.min(MAX_NAME_BYTES - offset);
        let mut buf = [0_u8; CHUNK];
        if !memory.read(rva.checked_add(offset as u32)?, &mut buf[..take]) {
            // Хвост страницы/секции: если уже что-то прочитали — вернём это.
            return if name.is_empty() {
                None
            } else {
                String::from_utf8(name).ok()
            };
        }
        if let Some(pos) = buf[..take].iter().position(|&b| b == 0) {
            name.extend_from_slice(&buf[..pos]);
            return if name.is_empty() {
                None
            } else {
                String::from_utf8(name).ok()
            };
        }
        name.extend_from_slice(&buf[..take]);
        offset += take;
    }
    if name.is_empty() {
        None
    } else {
        String::from_utf8(name).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Синтетический PE32 с одним именованным экспортом и thunk'ом на тело.
    struct SyntheticImage {
        bytes: Vec<u8>,
    }

    impl SyntheticImage {
        fn new(name: &str, thunk_rva: u32, body_rva: u32) -> Self {
            let mut bytes = vec![0_u8; 0x1000];
            let pe_offset = 0x80_u32;
            bytes[0..2].copy_from_slice(b"MZ");
            bytes[0x3C..0x40].copy_from_slice(&pe_offset.to_le_bytes());
            bytes[pe_offset as usize..pe_offset as usize + 4]
                .copy_from_slice(&PE_SIGNATURE.to_le_bytes());
            let optional = pe_offset + 24;
            bytes[optional as usize..optional as usize + 2]
                .copy_from_slice(&PE32_MAGIC.to_le_bytes());
            let directories = optional + OPTIONAL_HEADER_DATA_DIRECTORIES;
            let entry = directories + IMAGE_DIRECTORY_ENTRY_EXPORT * 8;
            let dir_rva = 0x200_u32;
            let dir_size = 0x100_u32;
            bytes[entry as usize..entry as usize + 4].copy_from_slice(&dir_rva.to_le_bytes());
            bytes[entry as usize + 4..entry as usize + 8].copy_from_slice(&dir_size.to_le_bytes());

            // Каталог экспорта.
            bytes[(dir_rva + FIELD_NUMBER_OF_NAMES) as usize
                ..(dir_rva + FIELD_NUMBER_OF_NAMES + 4) as usize]
                .copy_from_slice(&1_u32.to_le_bytes());
            bytes[(dir_rva + FIELD_ADDRESS_OF_FUNCTIONS) as usize
                ..(dir_rva + FIELD_ADDRESS_OF_FUNCTIONS + 4) as usize]
                .copy_from_slice(&0x300_u32.to_le_bytes());
            bytes[(dir_rva + FIELD_ADDRESS_OF_NAMES) as usize
                ..(dir_rva + FIELD_ADDRESS_OF_NAMES + 4) as usize]
                .copy_from_slice(&0x340_u32.to_le_bytes());
            bytes[(dir_rva + FIELD_ADDRESS_OF_NAME_ORDINALS) as usize
                ..(dir_rva + FIELD_ADDRESS_OF_NAME_ORDINALS + 4) as usize]
                .copy_from_slice(&0x360_u32.to_le_bytes());

            // AddressOfFunctions[0] = thunk_rva, AddressOfNames[0] = 0x380,
            // AddressOfNameOrdinals[0] = 0.
            bytes[0x300..0x304].copy_from_slice(&thunk_rva.to_le_bytes());
            bytes[0x340..0x344].copy_from_slice(&0x380_u32.to_le_bytes());
            bytes[0x360..0x362].copy_from_slice(&0_u16.to_le_bytes());
            bytes[0x380..0x380 + name.len()].copy_from_slice(name.as_bytes());

            // Thunk: jmp rel32 на тело.
            let rel = body_rva as i64 - (thunk_rva as i64 + 5);
            bytes[thunk_rva as usize] = 0xE9;
            bytes[thunk_rva as usize + 1..thunk_rva as usize + 5]
                .copy_from_slice(&(rel as i32).to_le_bytes());
            // Тело: стандартный пролог.
            bytes[body_rva as usize..body_rva as usize + 4]
                .copy_from_slice(&[0x55, 0x8B, 0xEC, 0x6A]);
            Self { bytes }
        }
    }

    impl ImageMemory for SyntheticImage {
        fn read(&self, rva: u32, out: &mut [u8]) -> bool {
            let start = rva as usize;
            let Some(end) = start.checked_add(out.len()) else {
                return false;
            };
            if end > self.bytes.len() {
                return false;
            }
            out.copy_from_slice(&self.bytes[start..end]);
            true
        }
    }

    const NAME: &str = "?SendRawBunch@UNetConnection@@QAEHAAVFOutBunch@@H@Z";

    #[test]
    fn finds_export_by_substring() {
        let image = SyntheticImage::new(NAME, 0x400, 0x500);
        assert_eq!(
            find_export_rva_by_contains(&image, "SendRawBunch@UNetConnection"),
            Some(0x400)
        );
        assert_eq!(
            find_export_rva_by_contains(&image, "ReceivedRawPacket"),
            None
        );
    }

    #[test]
    fn follows_thunk_to_body() {
        let image = SyntheticImage::new(NAME, 0x400, 0x500);
        assert_eq!(
            resolve_export_body(&image, "SendRawBunch@UNetConnection", 0x1000),
            Some(0x500)
        );
    }

    #[test]
    fn body_without_thunk_is_returned_as_is() {
        // Если экспорт указывает сразу на тело (нет jmp), RVA не меняется.
        let image = SyntheticImage::new(NAME, 0x600, 0x600);
        assert_eq!(
            resolve_export_body(&image, "SendRawBunch@UNetConnection", 0x1000),
            Some(0x600)
        );
    }

    #[test]
    fn thunk_outside_image_is_clamped_to_thunk() {
        // Цель jmp вне образа — не разворачиваем.
        let image = SyntheticImage::new(NAME, 0x400, 0x9999);
        assert_eq!(
            resolve_export_body(&image, "SendRawBunch@UNetConnection", 0x1000),
            Some(0x400)
        );
    }

    #[test]
    fn no_export_directory_returns_none() {
        let image = SyntheticImage {
            bytes: vec![0_u8; 0x100],
        };
        assert!(export_entries(&image).is_empty());
        assert_eq!(find_export_rva_by_contains(&image, "x"), None);
    }
}
