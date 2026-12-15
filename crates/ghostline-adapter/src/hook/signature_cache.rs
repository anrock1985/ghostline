//! Signature Cache — персистентное хранилище выученных сигнатур.
//!
//! Позволяет адаптироваться к новым билдам Engine.dll без пересборки адаптера.
//! Кэш валидируется по SHA-256 Engine.dll и версии профиля.

use crate::diag;
use crate::hook::signature_debug::PrologueType;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

/// Путь к файлу кэша сигнатур — в том же каталоге, что и адаптер-лог.
fn cache_path() -> PathBuf {
    // Сначала пробуем каталог, заданный через GhostlineSetLogDir (тот же, что для адаптер-лога)
    if let Some(dir) = get_configured_log_dir() {
        let path = dir.join("signatures.json");
        crate::diag::log_line(&format!(
            "signature_cache: cache_path from log_dir: {}",
            path.display()
        ));
        return path;
    }
    // Fallback: текущая директория
    let path = PathBuf::from("signatures.json");
    crate::diag::log_line(&format!(
        "signature_cache: cache_path FALLBACK to relative: {}",
        path.display()
    ));
    path
}

/// Получает каталог логов, заданный через GhostlineSetLogDir.
fn get_configured_log_dir() -> Option<PathBuf> {
    let path = diag::log_path();
    crate::diag::log_line(&format!(
        "signature_cache: get_configured_log_dir log_path='{}'",
        path
    ));
    if path.is_empty() {
        crate::diag::log_line(
            "signature_cache: get_configured_log_dir log_path is EMPTY, returning None",
        );
        return None;
    }
    let parent = std::path::Path::new(&path)
        .parent()
        .map(|p| p.to_path_buf());
    crate::diag::log_line(&format!(
        "signature_cache: get_configured_log_dir parent={:?}",
        parent
    ));
    parent
}

/// Кэшированная сигнатура, выученная из backward scanner'а.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CachedSignature {
    pub name: String,
    pub pattern: Vec<u8>,
    pub mask: Vec<u8>,
    pub entry_rva: u32,
    pub prologue_type: PrologueType,
    pub engine_sha256: String,
    pub profile_version: String,
    pub learned_at: u64,
    pub confidence: u8, // 0-100
}

impl CachedSignature {
    /// Проверяет, валидна ли сигнатура для текущего окружения.
    pub fn is_valid(&self, engine_sha256: &str, profile_version: &str) -> bool {
        self.engine_sha256 == engine_sha256
            && self.profile_version == profile_version
            && self.confidence >= 30
    }
}

/// Контейнер кэша сигнатур.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct SignatureCache {
    pub engine_sha256: String,
    pub profile_version: String,
    pub signatures: HashMap<String, CachedSignature>,
}

impl SignatureCache {
    /// Загружает кэш из файла.
    pub fn load(engine_sha256: &str, profile_version: &str) -> Self {
        let path = cache_path();
        crate::diag::log_line(&format!(
            "signature_cache: load attempt, path={}, exists={}",
            path.display(),
            path.exists()
        ));
        if !path.exists() {
            crate::diag::log_line(&format!(
                "signature_cache: path does not exist: {}",
                path.display()
            ));
            return Self::default();
        }

        let content = match fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                crate::diag::log_line(&format!(
                    "signature_cache: failed to read {}: {}",
                    path.display(),
                    e
                ));
                return Self::default();
            }
        };

        let mut cache: SignatureCache = match serde_json::from_str(&content) {
            Ok(c) => c,
            Err(e) => {
                crate::diag::log_line(&format!(
                    "signature_cache: failed to parse {}: {}",
                    path.display(),
                    e
                ));
                return Self::default();
            }
        };

        // Фильтруем невалидные записи
        cache
            .signatures
            .retain(|_, sig| sig.is_valid(engine_sha256, profile_version));

        if cache.engine_sha256 != engine_sha256 || cache.profile_version != profile_version {
            crate::diag::log_line(&format!(
                "signature_cache: engine/profile mismatch (cached: {}/{}, current: {}/{}), cache cleared",
                cache.engine_sha256, cache.profile_version, engine_sha256, profile_version
            ));
            return Self {
                engine_sha256: engine_sha256.to_string(),
                profile_version: profile_version.to_string(),
                signatures: HashMap::new(),
            };
        }

        crate::diag::log_line(&format!(
            "signature_cache: loaded {} valid signatures from {}",
            cache.signatures.len(),
            path.display()
        ));
        cache
    }

    /// Сохраняет кэш в файл.
    pub fn save(&self) {
        let path = cache_path();
        let content = match serde_json::to_string_pretty(self) {
            Ok(c) => c,
            Err(e) => {
                crate::diag::log_line(&format!("signature_cache: failed to serialize: {}", e));
                return;
            }
        };

        if let Err(e) = fs::write(&path, content) {
            crate::diag::log_line(&format!(
                "signature_cache: failed to write {}: {}",
                path.display(),
                e
            ));
        } else {
            crate::diag::log_line(&format!(
                "signature_cache: saved {} signatures to {}",
                self.signatures.len(),
                path.display()
            ));
        }
    }

    /// Получает сигнатуру по имени, если она валидна.
    pub fn get(&self, name: &str) -> Option<&CachedSignature> {
        self.signatures
            .get(name)
            .filter(|s| s.is_valid(&self.engine_sha256, &self.profile_version))
    }

    /// Добавляет или обновляет сигнатуру.
    pub fn insert(&mut self, sig: CachedSignature) {
        self.signatures.insert(sig.name.clone(), sig);
    }
}

/// Фактический SHA-256 `Engine.dll` на диске. Задаётся при установке хуков.
///
/// Кэш адресов/сигнатур должен ключеваться по **реальной** сборке клиента:
/// после обновления игры SHA меняется, старый кэш инвалидируется, новый
/// наполняется автоматически — без правки хардкодов разработчиком.
static ACTUAL_ENGINE_SHA256: OnceLock<String> = OnceLock::new();

/// Задаёт фактический SHA-256 `Engine.dll` (вызывается до сканирования/загрузки
/// кэша). Повторные вызовы игнорируются.
pub fn set_current_engine_sha256(sha: &str) {
    let _ = ACTUAL_ENGINE_SHA256.set(sha.to_string());
}

/// Возвращает SHA-256 текущего `Engine.dll` для валидации кэша.
/// Если файл ещё не прочитан — эталонный SHA профиля `ls-x10` как безопасное
/// значение по умолчанию.
pub fn current_engine_sha256() -> String {
    ACTUAL_ENGINE_SHA256
        .get()
        .cloned()
        .unwrap_or_else(|| crate::hook::profile::ENGINE_SHA256_HEX.to_string())
}

/// Версия профиля (идентификатор профиля ls-x10).
/// Используется для валидации кэша: при смене профиля кэш инвалидируется.
pub fn current_profile_version() -> String {
    "ls-x10".to_string()
}

// === Addresses Cache — кэш найденных адресов функций ===
//
// Хранит найденные RVA функций для мгновенного старта без сканирования.
// Валидируется по SHA-256 Engine.dll и проверке прологов при загрузке.

/// Путь к файлу кэша адресов.
fn addresses_cache_path() -> PathBuf {
    if let Some(dir) = get_configured_log_dir() {
        return dir.join("addresses_cache.json");
    }
    PathBuf::from("addresses_cache.json")
}

/// Запись в кэше адресов.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CachedAddress {
    pub name: String,
    pub rva: u32,
    pub engine_sha256: String,
    pub profile_version: String,
    pub found_at: u64,
    /// Байты пролога для верификации без повторного сканирования.
    pub prologue_bytes: Vec<u8>,
}

impl CachedAddress {
    /// Проверяет, валиден ли кэш для текущего окружения.
    pub fn is_valid(&self, engine_sha256: &str, profile_version: &str) -> bool {
        self.engine_sha256 == engine_sha256 && self.profile_version == profile_version
    }
}

/// Кэш найденных адресов функций.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct AddressesCache {
    pub engine_sha256: String,
    pub profile_version: String,
    pub addresses: HashMap<String, CachedAddress>,
}

impl AddressesCache {
    /// Путь к файлу кэша.
    fn path() -> PathBuf {
        addresses_cache_path()
    }

    /// Загружает кэш адресов из файла.
    pub fn load(engine_sha256: &str, profile_version: &str) -> Self {
        let path = Self::path();
        if !path.exists() {
            return Self::default();
        }

        let content = match fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                crate::diag::log_line(&format!(
                    "addresses_cache: failed to read {}: {}",
                    path.display(),
                    e
                ));
                return Self::default();
            }
        };

        let mut cache: AddressesCache = match serde_json::from_str(&content) {
            Ok(c) => c,
            Err(e) => {
                crate::diag::log_line(&format!(
                    "addresses_cache: failed to parse {}: {}",
                    path.display(),
                    e
                ));
                return Self::default();
            }
        };

        // Фильтруем невалидные записи
        cache
            .addresses
            .retain(|_, addr| addr.is_valid(engine_sha256, profile_version));

        if cache.engine_sha256 != engine_sha256 || cache.profile_version != profile_version {
            crate::diag::log_line(&format!(
                "addresses_cache: engine/profile mismatch (cached: {}/{}, current: {}/{}), cache cleared",
                cache.engine_sha256, cache.profile_version, engine_sha256, profile_version
            ));
            return Self {
                engine_sha256: engine_sha256.to_string(),
                profile_version: profile_version.to_string(),
                addresses: HashMap::new(),
            };
        }

        crate::diag::log_line(&format!(
            "addresses_cache: loaded {} addresses from {}",
            cache.addresses.len(),
            path.display()
        ));
        cache
    }

    /// Сохраняет кэш в файл.
    pub fn save(&self) {
        let path = Self::path();
        let content = match serde_json::to_string_pretty(self) {
            Ok(c) => c,
            Err(e) => {
                crate::diag::log_line(&format!("addresses_cache: failed to serialize: {}", e));
                return;
            }
        };

        if let Err(e) = fs::write(&path, content) {
            crate::diag::log_line(&format!(
                "addresses_cache: failed to write {}: {}",
                path.display(),
                e
            ));
        } else {
            crate::diag::log_line(&format!(
                "addresses_cache: saved {} addresses to {}",
                self.addresses.len(),
                path.display()
            ));
        }
    }

    /// Получает адрес по имени, если он валиден.
    pub fn get(&self, name: &str) -> Option<u32> {
        self.addresses.get(name).map(|a| a.rva)
    }

    /// Добавляет или обновляет адрес.
    pub fn insert(
        &mut self,
        name: String,
        rva: u32,
        prologue_bytes: Vec<u8>,
        engine_sha256: &str,
        profile_version: &str,
    ) {
        self.addresses.insert(
            name.clone(),
            CachedAddress {
                name,
                rva,
                engine_sha256: engine_sha256.to_string(),
                profile_version: profile_version.to_string(),
                found_at: crate::hook::debug_logger::now_ms(),
                prologue_bytes,
            },
        );
    }
}

/// Имена тел `Engine.dll`, которые разрешено хранить в кэше адресов.
///
/// Кэш наполняется только результатами реальных сигнатур: placeholder-паттерны
/// (`WSASend`, `SendPacket` и подобные) находили чужие тела, и адреса попадали в
/// `addresses_cache.json` (прогон 0.1.193). Ограничение держит кэш в границах
/// известных функций, даже если в сканер снова добавят сомнительную сигнатуру.
pub const ADDRESS_CACHE_NAMES: [&str; 5] = [
    "ReceivedRawPacket",
    "SendRawBunch",
    "FlushNet",
    "SendBunch",
    "ReadInput",
];

/// Пытается загрузить адреса из кэша и верифицировать прологи.
/// Возвращает вектор (имя, RVA) для тех, что прошли верификацию.
pub fn try_load_cached_addresses(
    layout: &crate::hook::engine::EngineLayout,
    engine_sha256: &str,
    profile_version: &str,
    names: &[&str],
) -> Vec<(String, u32)> {
    let cache = AddressesCache::load(engine_sha256, profile_version);
    let mut verified = Vec::new();

    for name in names {
        let name_str = *name; // &&str -> &str
        if let Some(rva) = cache.get(name_str) {
            let addr = layout.body(rva);
            // Верифицируем пролог по сохранённым байтам (первые 4 байта достаточно,
            // чтобы отличить код функции от случайных данных — полная проверка
            // слишком строгая и приводит к инвалидации кэша при незначительных
            // изменениях Engine.dll между запусками).
            let mut buf = vec![0u8; 4];
            if crate::hook::runtime::read_bytes(addr, &mut buf)
                && let Some(cached) = cache.addresses.get(name_str)
            {
                let verify_len = cached.prologue_bytes.len().min(4);
                if buf[..verify_len] == cached.prologue_bytes[..verify_len] {
                    crate::diag::log_line(&format!(
                        "addresses_cache: {} verified at RVA 0x{:x} (cached)",
                        name_str, rva
                    ));
                    verified.push((name_str.to_string(), rva));
                    continue;
                }
            }
            crate::diag::log_line(&format!(
                "addresses_cache: {} verification failed at RVA 0x{:x} (prologue changed)",
                name_str, rva
            ));
        }
    }

    verified
}

/// Сохраняет найденные адреса в кэш.
pub fn save_addresses_cache(
    scan_results: &crate::hook::scanner::ScanResult,
    layout: &crate::hook::engine::EngineLayout,
    engine_sha256: &str,
    profile_version: &str,
) {
    let mut cache = AddressesCache::load(engine_sha256, profile_version);

    for (name, rva) in scan_results {
        if !ADDRESS_CACHE_NAMES.contains(&name.as_str()) {
            continue;
        }
        let addr = layout.body(*rva);
        let mut buf = vec![0u8; 32];
        if crate::hook::runtime::read_bytes(addr, &mut buf) {
            cache.insert(name.clone(), *rva, buf, engine_sha256, profile_version);
        }
    }

    cache.save();
}
