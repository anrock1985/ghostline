# `ghostline-adapter`

Клиентская DLL-сторона моста `ghostline` (x86/x64, `cdylib`).

- Экспортирует C ABI точку инициализации `GhostlineInit(hwnd)` и `GhostlineVersion()`.
- Поднимает серверный Named Pipe `\\.\pipe\ghostline-<pid>` по протоколу `ghostline` v1 (`magic = 0x2501`).
- Поддерживает базовые возможности этапа 0 (`CAP_WINDOW_EVENTS`, `CAP_VISIBLE_MARKER`: `Hello`, `Ping`, `SetMarker`, `Snapshot`, `WindowEvent`) и возвращает `ERR-GL-010` на `SendPacket` до подключения пакетных перехватчиков этапа 1.
