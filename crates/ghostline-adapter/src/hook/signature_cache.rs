//! Signature Cache — персистентное хранилище выученных сигнатур.
//!
//! Позволяет адаптироваться к новым билдам Engine.dll без пересборки адаптера.
//! Кэш валидируется по SHA-256 Engine.dll и версии профиля.

use crate::diag;
use crate::hook::signature_debug::PrologueType;
use crate::hook::engine::EngineRvas;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Путь к файлу кэша сигнатур — в том же каталоге, что и адаптер-лог.
fn cache_path() -> PathBuf {
    // Сначала пробуем каталог, заданный через GhostlineSetLogDir (тот же, что для адаптер-лога)
    if let Some(dir) = get_configured_log_dir() {
        return dir.join("signatures.json");
    }
    // Fallback: текущая директория
    PathBuf::from("signatures.json")
}

/// Получает каталог логов, заданный через GhostlineSetLogDir.
fn get_configured_log_dir() -> Option<PathBuf> {
    let path = diag::log_path();
    if path.is_empty() {
        return None;
    }
    std::path::Path::new(path).parent().map(|p| p.to_path_buf())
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
        if !path.exists() {
            return Self::default();
        }
        
        let content = match fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                crate::diag::log_line(&format!(
                    "signature_cache: failed to read {}: {}",
                    path.display(), e
                ));
                return Self::default();
            }
        };
        
        let mut cache: SignatureCache = match serde_json::from_str(&content) {
            Ok(c) => c,
            Err(e) => {
                crate::diag::log_line(&format!(
                    "signature_cache: failed to parse {}: {}",
                    path.display(), e
                ));
                return Self::default();
            }
        };
        
        // Фильтруем невалидные записи
        cache.signatures.retain(|_, sig| sig.is_valid(engine_sha256, profile_version));
        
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
            cache.signatures.len(), path.display()
        ));
        cache
    }
    
    /// Сохраняет кэш в файл.
    pub fn save(&self) {
        let path = cache_path();
        let content = match serde_json::to_string_pretty(self) {
            Ok(c) => c,
            Err(e) => {
                crate::diag::log_line(&format!(
                    "signature_cache: failed to serialize: {}", e
                ));
                return;
            }
        };
        
        if let Err(e) = fs::write(&path, content) {
            crate::diag::log_line(&format!(
                "signature_cache: failed to write {}: {}",
                path.display(), e
            ));
        } else {
            crate::diag::log_line(&format!(
                "signature_cache: saved {} signatures to {}",
                self.signatures.len(), path.display()
            ));
        }
    }
    
    /// Получает сигнатуру по имени, если она валидна.
    pub fn get(&self, name: &str) -> Option<&CachedSignature> {
        self.signatures.get(name).filter(|s| s.is_valid(&self.engine_sha256, &self.profile_version))
    }
    
    /// Добавляет или обновляет сигнатуру.
    pub fn insert(&mut self, sig: CachedSignature) {
        self.signatures.insert(sig.name.clone(), sig);
    }
}

/// Возвращает SHA-256 текущего Engine.dll (для валидации кэша).
pub fn current_engine_sha256() -> String {
    // Читаем из BUILD-INFO.txt или вычисляем
    if let Ok(content) = fs::read_to_string("BUILD-INFO.txt") {
        for line in content.lines() {
            if let Some(val) = line.strip_prefix("engine_sha256=") {
                return val.to_string();
            }
        }
    }
    // Fallback: известный SHA из профиля
    "508974c7...".to_string() // TODO: читать из engine.rs или вычислять
}

/// Версия профиля (git rev / timestamp).
pub fn current_profile_version() -> String {
    if let Ok(content) = fs::read_to_string("BUILD-INFO.txt") {
        for line in content.lines() {
            if let Some(val) = line.strip_prefix("git_rev=") {
                return val.to_string();
            }
        }
    }
    "unknown".to_string()
}