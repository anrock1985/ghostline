# Signature Learning & Cache Design

## Проблема

Текущая система использует **hardcoded сигнатуры** в `scanner.rs` (`ENGINE_SIGNATURES`). При каждом обновлении билда игры:
- Функции смещаются (ASLR, перекомпиляция)
- Прологи могут меняться (оптимизации компилятора)
- Хардкодные сигнатуры перестают находить функции
- Нужно вручную обновлять `scanner.rs` и `engine.rs` → пересборка → деплой

## Решение: Signature Learning & Cache

### Архитектура

```
┌─────────────────────────────────────────────────────────────┐
│                    SIGNATURE RESOLUTION                      │
├─────────────────────────────────────────────────────────────┤
│  1. Cache (file/registry)     →  загруженные сигнатуры      │
│       ↓ miss                                                  │
│  2. Hardcoded fallback        →  вшитые в бинарник           │
│       ↓ miss                                                  │
│  3. Backward scanner          →  runtime discovery           │
│       ↓ success                                               │
│  4. Learn & Cache             →  сохраняем для следующего    │
└─────────────────────────────────────────────────────────────┘
```

### Компоненты

#### 1. `SignatureCache` — персистентное хранилище
- **Формат:** JSON файл рядом с адаптером (`signatures.json`)
- **Структура:** `Map<name, CachedSignature>`
- **Версионирование:** привязка к `Engine.dll` SHA-256 + `EngineRvas` профиль

#### 2. `CachedSignature` — кэшированная сигнатура
```rust
struct CachedSignature {
    name: String,
    pattern: Vec<u8>,      // байты сигнатуры
    mask: Vec<u8>,         // маска (0 = wildcard)
    entry_rva: u32,        // RVA точки входа (от backward scanner)
    prologue_type: PrologueType,
    engine_sha256: String, // SHA-256 Engine.dll для валидации
    profile_version: String, // версия профиля (git rev / timestamp)
    learned_at: u64,       // timestamp
    confidence: u8,        // 0-100, повышается при повторных находках
}
```

#### 3. `SignatureLearner` — логика обучения
```rust
fn learn_from_backward_scan(
    name: &str,
    entry_rva: u32,
    entry_bytes: &[u8],
    engine_base: u32,
    engine_sha256: &str,
) -> CachedSignature {
    // 1. Берём первые N байт пролога (до 24 байт)
    // 2. Строим маску: фиксированные байты = 0xFF, переменные (imm8/imm32) = 0x00
    // 3. Создаём CachedSignature с confidence=50
    // 4. Сохраняем в кэш
}
```

#### 4. Интеграция в `scan_engine_bodies`
```rust
fn scan_engine_bodies(layout: &EngineLayout) -> ScanResult {
    // 1. Пытаемся загрузить кэш
    let cache = SignatureCache::load(layout.engine_sha256());
    
    // 2. Для каждой функции:
    //    а) Пробуем кэш
    //    б) Пробуем хардкод
    //    в) Backward scanner (если есть known_rva от сканера)
    //    г) Обучение: если backward scanner нашёл entry point → сохраняем в кэш
}
```

### Алгоритм генерации сигнатуры из пролога

```rust
fn generate_signature_from_prologue(bytes: &[u8], prologue_type: PrologueType) -> (Vec<u8>, Vec<u8>) {
    let mut pattern = Vec::new();
    let mut mask = Vec::new();
    
    match prologue_type {
        PrologueType::Seh => {
            // SEH: 55 8B EC 6A FF 68 XX XX XX XX 64 A1 00 00 00 00 50 64 89 25
            // Фиксированные: 55 8B EC 6A FF 68 .. .. .. .. 64 A1 00 00 00 00 50 64 89 25
            // Переменные: 4 байта после 68 (handler address)
        }
        PrologueType::Standard => {
            // 55 8B EC .. .. .. (push ebp; mov ebp, esp; sub esp, XX)
        }
        PrologueType::StackAlloc => {
            // 83 EC XX / 81 EC XX XX XX XX
            // Фиксированные: 83 EC / 81 EC
            // Переменные: imm8 / imm32
        }
        PrologueType::Unknown => {
            // Берём первые 16 байт как есть, маска = все 0xFF
        }
    }
}
```

### Файлы

| Файл | Назначение |
|------|------------|
| `crates/ghostline-adapter/src/hook/signature_cache.rs` | Основной модуль кэша |
| `crates/ghostline-adapter/src/hook/signature_learner.rs` | Генерация сигнатур из прологов |
| `crates/ghostline-adapter/src/hook/scanner.rs` | Интеграция: загрузка кэша, fallback chain |
| `signatures.json` | Файл кэша (рядом с `ghostline_adapter_x86.dll`) |

### Валидация кэша

Кэш считается **валидным**, если:
1. `engine_sha256` совпадает с текущим `Engine.dll`
2. `profile_version` совпадает с текущим профилем (git rev)
3. `confidence > 30` (минимум для доверия)

Иначе — кэш игнорируется, используется hardcoded fallback.

### Пример `signatures.json`

```json
{
  "engine_sha256": "508974c7...",
  "profile_version": "f5c25df",
  "signatures": {
    "ReadInput": {
      "pattern": [0x83, 0xEC, 0x0C, 0x53, 0x56, 0x57, 0x89, 0x65, 0xF0, ...],
      "mask": [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, ...],
      "entry_rva": 483528,
      "prologue_type": "StackAlloc",
      "engine_sha256": "508974c7...",
      "profile_version": "f5c25df",
      "learned_at": 1733227200,
      "confidence": 80
    }
  }
}
```

### План внедрения

| Этап | Задача | Версия |
|------|--------|--------|
| 1 | `SignatureCache` load/save JSON | 0.1.8 |
| 2 | `SignatureLearner::learn_from_backward_scan` | 0.1.8 |
| 3 | Интеграция в `scan_engine_bodies` (cache → hardcoded → backward) | 0.1.9 |
| 4 | Авто-сохранение кэша при успешном backward scan | 0.1.10 |
| 4 | Удаление hardcoded `ENGINE_SIGNATURES` (оставляем только fallback RVA) | 0.2.0 |

### Безопасность

- Кэш **не исполняется** — только данные для поиска
- Подмена `signatures.json` не даёт RCE (сигнатуры только ищут байты)
- Валидация по SHA-256 Engine.dll предотвращает использование чужого кэша
- `confidence` защищает от случайных находок