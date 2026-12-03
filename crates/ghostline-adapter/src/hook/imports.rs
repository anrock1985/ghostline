//! Поиск слота импорта в PE-образе по RVA.
//!
//! Нужен диагностическим хукам: `Engine.dll` импортирует `ws2_32!recv` и
//! `ws2_32!send`, но его IAT недоступна через перечисление модулей — образ
//! скрыт. Зато база `Engine.dll` уже известна, поэтому слоты импорта можно
//! найти по PE-заголовкам в памяти процесса.
//!
//! Модуль не зависит от Windows: чтение образа передаётся через
//! [`ImageMemory`], поэтому разбор PE32 проверяется на хосте синтетическим
//! образом.

/// Индекс каталога импорта в DataDirectory PE32.
pub const IMAGE_DIRECTORY_ENTRY_IMPORT: u32 = 1;

const PE_SIGNATURE: u32 = 0x0000_4550;
const PE32_MAGIC: u16 = 0x010B;
const OPTIONAL_HEADER_DATA_DIRECTORIES: u32 = 96;
const IMPORT_DESCRIPTOR_SIZE: u32 = 20;
const DESCRIPTOR_NAME: u32 = 12;
const DESCRIPTOR_FIRST_THUNK: u32 = 16;
const MAX_DESCRIPTORS: usize = 256;
const MAX_THUNKS: usize = 4096;
const MAX_NAME_BYTES: usize = 256;

/// Чтение образа по RVA. Возвращает `false`, если диапазон недоступен.
pub trait ImageMemory {
    /// Копирует `out.len()` байт по RVA `rva`.
    fn read(&self, rva: u32, out: &mut [u8]) -> bool;
}

/// Один слот импорта PE32-образа: RVA ячейки IAT и имена.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportSlot {
    /// RVA ячейки `FirstThunk` (IAT) относительно базы образа.
    pub slot_rva: u32,
    /// Модуль-источник (`KERNEL32.dll`, `WS2_32.dll`, …).
    pub module: String,
    /// Имя функции либо `None` для импорта по ординалу.
    pub function: Option<String>,
}

/// Один дескриптор импорта PE32-образа с раскрытыми RVA таблиц.
///
/// `original_thunks_rva == 0` означает **bound import**: имена импортов в образе
/// отсутствуют, а `first_thunk_rva` (IAT) содержит уже разрешённые адреса
/// функций. Так устроена `Engine.dll` (`docs/stage1/07-static-results.md` §7.2),
/// поэтому поиск слота по имени для неё невозможен в принципе.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ImportDescriptor {
    module: String,
    original_thunks_rva: u32,
    first_thunk_rva: u32,
}

/// Перебирает дескрипторы импорта PE32-образа.
///
/// Ошибка разбора на любом шаге прекращает обход без паники: неполный список
/// безопаснее падения.
fn import_descriptors<M: ImageMemory>(memory: &M) -> Vec<ImportDescriptor> {
    let mut descriptors = Vec::new();
    let Some(pe_offset) = read_u32(memory, 0x3C) else {
        return descriptors;
    };
    if read_u32(memory, pe_offset) != Some(PE_SIGNATURE) {
        return descriptors;
    }
    let Some(optional_header) = pe_offset.checked_add(4).and_then(|v| v.checked_add(20)) else {
        return descriptors;
    };
    if read_u16(memory, optional_header) != Some(PE32_MAGIC) {
        return descriptors;
    }
    let Some(directories) = optional_header.checked_add(OPTIONAL_HEADER_DATA_DIRECTORIES) else {
        return descriptors;
    };
    let Some(import_rva) =
        read_u32(memory, directories.wrapping_add(IMAGE_DIRECTORY_ENTRY_IMPORT * 8))
    else {
        return descriptors;
    };
    if import_rva == 0 {
        return descriptors;
    }

    for descriptor_index in 0..MAX_DESCRIPTORS {
        let Some(descriptor) = import_rva.checked_add(descriptor_index as u32 * IMPORT_DESCRIPTOR_SIZE)
        else {
            break;
        };
        let Some(original_first_thunk) = read_u32(memory, descriptor) else {
            break;
        };
        let Some(name_rva) = read_u32(memory, descriptor.wrapping_add(DESCRIPTOR_NAME)) else {
            break;
        };
        let Some(first_thunk) = read_u32(memory, descriptor.wrapping_add(DESCRIPTOR_FIRST_THUNK))
        else {
            break;
        };
        if original_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        descriptors.push(ImportDescriptor {
            module: read_c_string(memory, name_rva).unwrap_or_default(),
            original_thunks_rva: original_first_thunk,
            first_thunk_rva: first_thunk,
        });
    }
    descriptors
}

/// Перечисляет слоты импорта PE32-образа, у которых есть таблица имён
/// (`OriginalFirstThunk != 0`).
///
/// Для **bound import** (`OriginalFirstThunk == 0`) список будет пуст: имён в
/// образе нет. В этом случае слот ищется по значению через
/// [`find_import_slot_by_value`].
pub fn import_slots<M: ImageMemory>(memory: &M) -> Vec<ImportSlot> {
    let mut slots = Vec::new();
    for descriptor in import_descriptors(memory) {
        let thunks = descriptor.original_thunks_rva;
        if thunks == 0 {
            continue;
        }
        for entry_index in 0..MAX_THUNKS {
            let Some(thunk_rva) = thunks.checked_add(entry_index as u32 * 4) else {
                break;
            };
            let Some(thunk) = read_u32(memory, thunk_rva) else {
                break;
            };
            if thunk == 0 {
                break;
            }
            let function = if thunk & 0x8000_0000 != 0 {
                // Импорт по ординалу: имени для сверки нет.
                None
            } else {
                read_import_name(memory, thunk & 0x7FFF_FFFF)
            };
            let Some(slot_rva) = descriptor
                .first_thunk_rva
                .checked_add(entry_index as u32 * 4)
            else {
                break;
            };
            slots.push(ImportSlot {
                slot_rva,
                module: descriptor.module.clone(),
                function,
            });
        }
    }
    slots
}

/// RVA слота `FirstThunk` для `module!function` в PE32-образе по имени.
///
/// Возвращает именно адрес ячейки IAT, а не адрес функции: по нему
/// подменяется указатель, и сохраняется исходное значение. Работает только
/// когда в образе есть таблица имён импорта; для bound import используйте
/// [`find_import_slot_by_value`].
pub fn find_import_slot<M: ImageMemory>(memory: &M, module: &str, function: &str) -> Option<u32> {
    import_slots(memory)
        .into_iter()
        .find(|slot| {
            slot.module.eq_ignore_ascii_case(module)
                && slot
                    .function
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(function))
        })
        .map(|slot| slot.slot_rva)
}

/// RVA слота IAT модуля `module`, чьё **разрешённое значение** равно `target`.
///
/// Нужен для **bound import** (`OriginalFirstThunk == 0`), когда имён в образе
/// нет и слот нельзя найти по имени: тогда IAT уже содержит адрес функции, и
/// слот опознаётся по совпадению с адресом, который вернул `GetProcAddress`
/// (`INV-GL-40`). Значение читается как абсолютный адрес в адресном
/// пространстве процесса.
pub fn find_import_slot_by_value<M: ImageMemory>(
    memory: &M,
    module: &str,
    target: u32,
) -> Option<u32> {
    if target == 0 {
        return None;
    }
    for descriptor in import_descriptors(memory) {
        if !descriptor.module.eq_ignore_ascii_case(module) {
            continue;
        }
        for entry_index in 0..MAX_THUNKS {
            let Some(slot_rva) = descriptor
                .first_thunk_rva
                .checked_add(entry_index as u32 * 4)
            else {
                break;
            };
            let Some(value) = read_u32(memory, slot_rva) else {
                break;
            };
            // IAT завершается нулевым указателем.
            if value == 0 {
                break;
            }
            if value == target {
                return Some(slot_rva);
            }
        }
    }
    None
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

/// Читает C-строку по RVA (имя модуля из дескриптора импорта).
fn read_c_string<M: ImageMemory>(memory: &M, rva: u32) -> Option<String> {
    read_c_string_from(memory, rva, 0)
}

/// Читает имя импорта, пропуская `Hint` в `IMAGE_IMPORT_BY_NAME`.
fn read_import_name<M: ImageMemory>(memory: &M, rva: u32) -> Option<String> {
    read_c_string_from(memory, rva, 2)
}

fn read_c_string_from<M: ImageMemory>(memory: &M, rva: u32, skip: u32) -> Option<String> {
    let mut name = Vec::with_capacity(32);
    for offset in 0..MAX_NAME_BYTES {
        let mut byte = [0_u8; 1];
        let address = rva.checked_add(skip + offset as u32)?;
        if !memory.read(address, &mut byte) {
            return None;
        }
        if byte[0] == 0 {
            break;
        }
        name.push(byte[0]);
    }
    if name.is_empty() {
        return None;
    }
    std::str::from_utf8(&name).ok().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Синтетический PE32-образ: DOS-заголовок, каталог импорта `ws2_32.dll`
    /// с функциями `recv` и `send`.
    struct SyntheticImage {
        bytes: Vec<u8>,
    }

    impl SyntheticImage {
        fn new() -> Self {
            let mut bytes = vec![0_u8; 0x400];
            let pe_offset = 0x80_u32;
            bytes[0x3C..0x40].copy_from_slice(&pe_offset.to_le_bytes());
            bytes[pe_offset as usize..pe_offset as usize + 4]
                .copy_from_slice(&PE_SIGNATURE.to_le_bytes());
            let optional = pe_offset + 4 + 20;
            bytes[optional as usize..optional as usize + 2]
                .copy_from_slice(&PE32_MAGIC.to_le_bytes());
            let directories = optional + OPTIONAL_HEADER_DATA_DIRECTORIES;
            let import_rva = 0x200_u32;
            let entry = directories + IMAGE_DIRECTORY_ENTRY_IMPORT * 8;
            bytes[entry as usize..entry as usize + 4].copy_from_slice(&import_rva.to_le_bytes());

            // Один дескриптор импорта: имя 0x300, OFT 0x240, FT 0x260.
            let descriptor = import_rva as usize;
            bytes[descriptor..descriptor + 4].copy_from_slice(&0x240_u32.to_le_bytes());
            bytes[descriptor + 12..descriptor + 16].copy_from_slice(&0x300_u32.to_le_bytes());
            bytes[descriptor + 16..descriptor + 20].copy_from_slice(&0x260_u32.to_le_bytes());

            bytes[0x300..0x300 + 11].copy_from_slice(b"ws2_32.dll\0");
            bytes[0x240..0x244].copy_from_slice(&0x310_u32.to_le_bytes());
            bytes[0x244..0x248].copy_from_slice(&0x320_u32.to_le_bytes());
            // hint=0 + "recv"
            bytes[0x310..0x317].copy_from_slice(b"\0\0recv\0");
            bytes[0x320..0x327].copy_from_slice(b"\0\0send\0");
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

    #[test]
    fn finds_recv_and_send_slots() {
        let image = SyntheticImage::new();
        assert_eq!(find_import_slot(&image, "ws2_32.dll", "recv"), Some(0x260));
        assert_eq!(find_import_slot(&image, "WS2_32.DLL", "send"), Some(0x264));
    }

    #[test]
    fn missing_function_or_module_returns_none() {
        let image = SyntheticImage::new();
        assert_eq!(find_import_slot(&image, "ws2_32.dll", "select"), None);
        assert_eq!(find_import_slot(&image, "kernel32.dll", "recv"), None);
    }

    #[test]
    fn truncated_image_returns_none_without_panic() {
        let bytes = vec![0_u8; 0x10];
        let image = SyntheticImage { bytes };
        assert_eq!(find_import_slot(&image, "ws2_32.dll", "recv"), None);
    }

    /// Синтетический PE32-образ с **bound import**: у дескриптора
    /// `OriginalFirstThunk == 0`, а IAT (`FirstThunk`) содержит уже разрешённые
    /// адреса. Таблица имён отсутствует — так устроена `Engine.dll`.
    struct BoundImportImage {
        bytes: Vec<u8>,
    }

    impl BoundImportImage {
        fn new() -> Self {
            let mut bytes = vec![0_u8; 0x400];
            let pe_offset = 0x80_u32;
            bytes[0x3C..0x40].copy_from_slice(&pe_offset.to_le_bytes());
            bytes[pe_offset as usize..pe_offset as usize + 4]
                .copy_from_slice(&PE_SIGNATURE.to_le_bytes());
            let optional = pe_offset + 4 + 20;
            bytes[optional as usize..optional as usize + 2]
                .copy_from_slice(&PE32_MAGIC.to_le_bytes());
            let directories = optional + OPTIONAL_HEADER_DATA_DIRECTORIES;
            let import_rva = 0x200_u32;
            let entry = directories + IMAGE_DIRECTORY_ENTRY_IMPORT * 8;
            bytes[entry as usize..entry as usize + 4].copy_from_slice(&import_rva.to_le_bytes());

            // Дескриптор: OFT=0 (bound), имя 0x300, FT=0x260.
            let descriptor = import_rva as usize;
            bytes[descriptor..descriptor + 4].copy_from_slice(&0_u32.to_le_bytes());
            bytes[descriptor + 12..descriptor + 16].copy_from_slice(&0x300_u32.to_le_bytes());
            bytes[descriptor + 16..descriptor + 20].copy_from_slice(&0x260_u32.to_le_bytes());

            bytes[0x300..0x300 + 11].copy_from_slice(b"ws2_32.dll\0");
            // Разрешённые адреса прямо в IAT: recv=0x76543210, send=0x76543220.
            bytes[0x260..0x264].copy_from_slice(&0x7654_3210_u32.to_le_bytes());
            bytes[0x264..0x268].copy_from_slice(&0x7654_3220_u32.to_le_bytes());
            Self { bytes }
        }
    }

    impl ImageMemory for BoundImportImage {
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

    #[test]
    fn name_lookup_is_empty_for_bound_import() {
        let image = BoundImportImage::new();
        // Имён в образе нет — по имени слот не находится.
        assert_eq!(find_import_slot(&image, "ws2_32.dll", "recv"), None);
        assert!(import_slots(&image).is_empty());
    }

    #[test]
    fn value_lookup_finds_bound_import_slots() {
        let image = BoundImportImage::new();
        assert_eq!(
            find_import_slot_by_value(&image, "ws2_32.dll", 0x7654_3210),
            Some(0x260)
        );
        assert_eq!(
            find_import_slot_by_value(&image, "ws2_32.dll", 0x7654_3220),
            Some(0x264)
        );
        // Неизвестное значение и чужой модуль — не находятся.
        assert_eq!(
            find_import_slot_by_value(&image, "ws2_32.dll", 0x1111_1111),
            None
        );
        assert_eq!(
            find_import_slot_by_value(&image, "kernel32.dll", 0x7654_3210),
            None
        );
        assert_eq!(find_import_slot_by_value(&image, "ws2_32.dll", 0), None);
    }
}
