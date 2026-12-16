//! Высокоуровневый агент `ghostline`: управляет игровыми клиентами от имени
//! внешнего приложения.
//!
//! Агент инкапсулирует запуск `l2.exe`, установку адаптера, автовход, релогин,
//! закрытие, модель мира и перевод команд в кадры. Внешнее приложение видит
//! только управляющий протокол [`ghostline_proto::control`].
//!
//! Переносимое ядро (`world`, `session`) тестируется на хосте. Платформенные
//! части (`server`, `launch`, `tools`) собираются только на Windows, поэтому
//! хостовая сборка остаётся рабочей.

pub mod diag;
pub mod event;
mod event_dump;
pub mod launch;
mod movement;
mod packet_dump;
mod resources;
pub mod session;
pub mod tools;
mod trace;
pub mod world;

pub mod client;
pub mod service;

/// Версия агента для `HelloAck`.
pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Имя управляющего канала по умолчанию.
pub const DEFAULT_CONTROL_PIPE: &str = r"\\.\pipe\ghostline-agent";
