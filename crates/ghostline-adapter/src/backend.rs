//! Выбор бэкенда адаптера и переносимые решения по кадрам.
//!
//! Режим задаётся переменной окружения `GHOSTLINE_BACKEND` (`00-plan.md`,
//! «Key Decisions»): `none` — поведение этапа 0, `engine_packet` — Вариант A
//! (in-process хук `Engine.dll`). Разбор режима не зависит от ОС и тестируется
//! на хосте; установка хуков живёт в `hook::runtime` под `cfg(windows)`.

use ghostline_proto::{
    BACKEND_MODE_ENGINE_PACKET, BACKEND_MODE_NONE, CAP_PACKET_IN, CAP_VISIBLE_MARKER,
    CAP_WINDOW_EVENTS, MAX_FRAME_LEN, backend_mode_code,
};

/// Режим игрового бэкенда.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackendMode {
    /// Этап 0: только окно и IPC, движок не трогаем.
    #[default]
    None,
    /// Вариант A: хук границы plaintext в `Engine.dll`.
    EnginePacket,
}

impl BackendMode {
    /// Разбирает значение `GHOSTLINE_BACKEND`. Неизвестное значение — `None`
    /// (безопасный отказ), чтобы опечатка не включила вмешательство в клиент.
    pub fn from_env_value(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some("engine_packet") => Self::EnginePacket,
            _ => Self::None,
        }
    }

    /// Читает режим из окружения процесса.
    pub fn from_env() -> Self {
        Self::from_env_value(std::env::var("GHOSTLINE_BACKEND").ok().as_deref())
    }

    /// Признак того, что движок перехватывается (есть PacketIn/PacketOut).
    pub fn hooks_engine(self) -> bool {
        matches!(self, Self::EnginePacket)
    }

    /// Числовой код режима для передачи через границу процесса
    /// (`GhostlineSetBackend`, `03` §3.3). Коды — общий контракт в
    /// `ghostline-proto`, чтобы адаптер и лоадер понимали их одинаково.
    pub fn to_code(self) -> u32 {
        match self {
            Self::None => BACKEND_MODE_NONE,
            Self::EnginePacket => BACKEND_MODE_ENGINE_PACKET,
        }
    }

    /// Восстанавливает режим по коду, пришедшему из другого процесса.
    /// Неизвестный код — `None` (безопасный отказ).
    pub fn from_code(code: u32) -> Self {
        match code {
            BACKEND_MODE_ENGINE_PACKET => Self::EnginePacket,
            _ => Self::None,
        }
    }

    /// Разбор строкового имени режима для CLI (`attach --backend <name>`).
    pub fn parse_name(name: &str) -> Option<Self> {
        backend_mode_code(name).map(Self::from_code)
    }

    /// Флаги способностей для `HelloAck` в этом режиме.
    ///
    /// С `0.1.0-dev.20` сокетный слой `Engine.dll` (`ws2_32!recv/send`) отдаёт
    /// кадры в обоих направлениях, поэтому объявляются и `CAP_PACKET_IN`, и
    /// `CAP_PACKET_OUT`. Байты на этом слое ещё зашифрованы (открыт только
    /// двухбайтовый префикс длины), поэтому кадры помечаются без
    /// `PKT_DECRYPTED`. Открытые кадры приходят из хуков движка (обёртка приёма
    /// `+0x74`, подмена ячейки vtable шифра `+0x78`) с `PKT_DECRYPTED`;
    /// потребитель отличает их по флагу кадра, а не по биту способности.
    /// Маска при активном бэкенде — `0x0F`, без бэкенда — `0x03`
    /// (см. `docs/ghostline/04-ipc-v1.md`).
    pub fn capabilities(self) -> u32 {
        if self.hooks_engine() {
            // Намерение режима: оба открытых потока ожидаются. Фактическая
            // маска строится из установленных хуков через
            // [`capabilities_for`] в адаптере.
            capabilities_for(InstalledHooks {
                packet_in: true,
                packet_out: true,
                send_packet: false,
            })
        } else {
            capabilities_for(InstalledHooks::default())
        }
    }
}

/// Фактически установленные пути перехвата.
///
/// Маска способностей в `HelloAck` должна отражать реальность, а не намерение
/// (`INV-GL-09`): режим может быть `engine_packet`, но часть хуков не встала —
/// тогда потребитель не должен ждать события, которых не будет.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InstalledHooks {
    /// Работает хотя бы один путь получения открытых `PacketIn`.
    pub packet_in: bool,
    /// Работает хотя бы один путь получения открытых `PacketOut`.
    pub packet_out: bool,
    /// Готов канал отправки `SendPacket` в движок (проверен эхо-тестом).
    pub send_packet: bool,
}

/// Собирает маску способностей из фактически установленных путей.
///
/// `CAP_WINDOW_EVENTS` и `CAP_VISIBLE_MARKER` есть всегда: они работают на
/// уровне окна и не зависят от хуков движка. Игровые биты добавляются только
/// для действительно установленных путей (`INV-GL-09`).
pub const fn capabilities_for(hooks: InstalledHooks) -> u32 {
    let mut caps = CAP_WINDOW_EVENTS | CAP_VISIBLE_MARKER;
    if hooks.packet_in {
        caps |= CAP_PACKET_IN;
    }
    if hooks.packet_out {
        caps |= ghostline_proto::CAP_PACKET_OUT;
    }
    if hooks.send_packet {
        caps |= ghostline_proto::CAP_SEND_PACKET;
    }
    caps
}

/// Максимальная длина `raw`, влезающая в кадр `PacketIn`/`PacketOut`.
///
/// Кадр `PacketIn`: заголовок (16) + начало `raw` (16) + сами байты. Поэтому
/// предел `raw` = `MAX_FRAME_LEN − HEADER_LEN − 16`. Пакет L2 может быть длиннее
/// (длина двухбайтовая, до 65535), и такой кадр надо пропустить с явным
/// счётчиком, а не пытаться закодировать (`03` §6.4: «копирование ограничено
/// `MAX_FRAME_LEN`; иначе пакет отбрасывается со счётчиком»).
pub fn max_observed_raw_len() -> usize {
    MAX_FRAME_LEN - ghostline_proto::HEADER_LEN - 16
}

/// Проверяет, влезает ли пакет в кадр наблюдения.
pub fn fits_observed_frame(raw_len: usize) -> bool {
    raw_len <= max_observed_raw_len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_from_env_defaults_to_none_and_parses_engine_packet() {
        assert_eq!(BackendMode::from_env_value(None), BackendMode::None);
        assert_eq!(BackendMode::from_env_value(Some("none")), BackendMode::None);
        assert_eq!(BackendMode::from_env_value(Some("typo")), BackendMode::None);
        assert_eq!(
            BackendMode::from_env_value(Some(" engine_packet ")),
            BackendMode::EnginePacket
        );
    }

    #[test]
    fn capabilities_reflect_engine_hook() {
        assert_eq!(
            BackendMode::None.capabilities(),
            CAP_WINDOW_EVENTS | CAP_VISIBLE_MARKER
        );
        let caps = BackendMode::EnginePacket.capabilities();
        assert_eq!(
            caps,
            CAP_WINDOW_EVENTS
                | CAP_VISIBLE_MARKER
                | CAP_PACKET_IN
                | ghostline_proto::CAP_PACKET_OUT
        );
        // Сокетный слой отдаёт кадры обоих направлений (dev.20).
        assert_eq!(
            caps & ghostline_proto::CAP_PACKET_OUT,
            ghostline_proto::CAP_PACKET_OUT
        );
        assert_eq!(caps & CAP_PACKET_IN, CAP_PACKET_IN);
        assert_eq!(caps & CAP_WINDOW_EVENTS, CAP_WINDOW_EVENTS);
    }

    #[test]
    fn capabilities_follow_only_installed_paths() {
        // Частичная установка: объявляем ровно то, что реально работает.
        let in_only = capabilities_for(InstalledHooks {
            packet_in: true,
            ..InstalledHooks::default()
        });
        assert_eq!(
            in_only,
            CAP_WINDOW_EVENTS | CAP_VISIBLE_MARKER | CAP_PACKET_IN
        );
        assert_eq!(in_only & ghostline_proto::CAP_PACKET_OUT, 0);

        let out_only = capabilities_for(InstalledHooks {
            packet_out: true,
            ..InstalledHooks::default()
        });
        assert_eq!(out_only & CAP_PACKET_IN, 0);
        assert_eq!(
            out_only & ghostline_proto::CAP_PACKET_OUT,
            ghostline_proto::CAP_PACKET_OUT
        );

        let send = capabilities_for(InstalledHooks {
            packet_in: true,
            packet_out: true,
            send_packet: true,
        });
        assert_eq!(
            send & ghostline_proto::CAP_SEND_PACKET,
            ghostline_proto::CAP_SEND_PACKET
        );

        // Без хуков остаются только оконные способности.
        assert_eq!(
            capabilities_for(InstalledHooks::default()),
            CAP_WINDOW_EVENTS | CAP_VISIBLE_MARKER
        );
    }

    #[test]
    fn observed_frame_limit_is_sane() {
        assert_eq!(max_observed_raw_len(), MAX_FRAME_LEN - 16 - 16);
        assert!(fits_observed_frame(1024));
        assert!(!fits_observed_frame(max_observed_raw_len() + 1));
    }

    #[test]
    fn mode_code_roundtrips_and_names_match_codes() {
        for mode in [BackendMode::None, BackendMode::EnginePacket] {
            assert_eq!(BackendMode::from_code(mode.to_code()), mode);
        }
        assert_eq!(BackendMode::from_code(0xDEAD), BackendMode::None);
        assert_eq!(
            BackendMode::parse_name("engine_packet"),
            Some(BackendMode::EnginePacket)
        );
        assert_eq!(BackendMode::parse_name("none"), Some(BackendMode::None));
        assert_eq!(BackendMode::parse_name("typo"), None);
    }
}
