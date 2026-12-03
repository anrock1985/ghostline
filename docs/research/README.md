# Низкоуровневые исследования клиентского слоя

Материалы, перенесённые из основного репозитория `eidolon` для строгой изоляции платформенного x86/Win32-слоя от прикладного ядра бота:

- [26. От команды в панели IG до подтверждённого действия персонажа](26-ig-command-interface.md) — жизненный цикл DLL в процессе Windows, оконные хуки (`WH_CALLWNDPROC`, `WH_GETMESSAGE`), адаптер внутри клиента и подтверждение действий.
- [27. Локальный канал в IG-ботах Lineage II](27-ig-local-channel.md) — границы виртуального адресного пространства Windows, буферы, Named Pipes и восстановление состояния при разрыве связи.
- [28. Архитектуры существующих ботов MMORPG](28-existing-bots-architecture.md)
- [29. Внедрение DLL и перехват управления в Windows](29-dll-injection-and-hooking.md)
- [30. Механизмы IPC между DLL и внешним процессом](30-ipc-mechanisms-and-patterns.md)
- [31. Реализации ботов Lineage 2 в открытых проектах](31-lineage2-bot-implementations.md)
- [32. Возможности ghostline и требования к IG](32-ghostline-ig-gap-analysis.md)
- [33. Системы защиты Lineage 2](33-lineage2-antibot-protections.md)

## Связанный отчёт

- [Результаты приёмки этапа 0 (`v0.4.9`)](../stage0/04-windows-results.md) — паспорт целевого клиента `l2.exe` (LS [x10]) и сравнение Go и Rust на стенде и живом клиенте (полный план и матрица в [`docs/stage0/`](../stage0/README.md)).
