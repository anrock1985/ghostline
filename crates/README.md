# Модули Ghostline

Рабочая область Rust разделяет форматы данных, состояние сессии, платформенную интеграцию и приложения. Начните с [архитектуры](../docs/architecture/README.md) и [состава рабочей области](../Cargo.toml).

| Модуль | Назначение |
|---|---|
| [ghostline-agent](ghostline-agent/README.md) | Управление сессиями и наблюдаемое состояние |
| [ghostline-l2](ghostline-l2/README.md) | Игровые типы и преобразования Interlude |
| [ghostline-proto](ghostline-proto/README.md) | Контракты локального обмена · [Исходники](ghostline-proto/src/README.md) |
| [ghostline-adapter](ghostline-adapter/README.md) | Платформенная граница клиента · [Модули](ghostline-adapter/src/README.md) · [Настройки Cargo](ghostline-adapter/.cargo/README.md) |
| [ghostline-launcher](ghostline-launcher/README.md) | Самостоятельная поставка для оператора |
| [ghostline-ctl](ghostline-ctl/README.md) | Служебный интерфейс командной строки · [Программа](ghostline-ctl/src/README.md) · [Тесты](ghostline-ctl/tests/README.md) |
| [ghostline-probe](ghostline-probe/README.md) | Диагностическое наблюдение |
