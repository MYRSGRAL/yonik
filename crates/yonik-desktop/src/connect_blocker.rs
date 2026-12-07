//! Единственная причина, по которой Connect сейчас недоступен.
//!
//! Один и тот же результат определяет `can_connect` в снимке, guard команды
//! `connect` и автоподключения: GUI и dispatch не могут разойтись в оценке.
//! Набор причин закрыт; новая причина добавляется вариантом, ключом каталога
//! `docs/specs/diagnostic-message-catalog.json` и разделом для перехода.
use serde::Serialize;

/// Раздел GUI, где пользователь устраняет причину.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BlockerTarget {
    Servers,
    RoutingRules,
    RoutingPresets,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnectBlocker {
    // Временные: исчезают сами, перехода нет.
    Initializing,
    /// Активная сессия, импорт или обновление подписки.
    Busy,
    HelperBusy,
    ReviewRequired,
    /// Черновик маршрутизации не прочитан при старте (повреждён, несовместим
    /// после отката пакета или хранилище недоступно). В приложении его не
    /// исправить: сохранение тоже требует ревизии, поэтому перехода нет,
    /// а текст каталога просит перезапуск.
    RoutingStorage,
    // Устранимые пользователем.
    ProfileRequired,
    /// Выбранный профиль исчез из подписки при её обновлении.
    ProfileRemoved,
    ProfileUnavailable,
    FullProfileUnsupported,
    /// Сервер работал только через локальный прокси (устаревший REALITY с
    /// ALPN h2 и отдельным ядром); системное подключение его не поддерживает.
    ServerUnsupportedSystem,
    RoutingPresetUnavailable,
    RoutingInvalid,
    RoutingRuleUnsupported {
        rule_id: u64,
    },
    /// Включённые правила по приложениям требуют атрибуции, а helper не
    /// совмещает её с исключениями LAN и других VPN (ADR-015).
    RoutingExclusionsAppRules,
}

impl ConnectBlocker {
    /// `message_key` каталога диагностики; его же возвращает guard dispatch.
    pub(crate) fn key(self) -> &'static str {
        match self {
            // Инициализация видна в статусе; отказ команды — общий «занято».
            Self::Initializing | Self::Busy => "busy",
            Self::HelperBusy => "helper_busy",
            Self::ReviewRequired => "review_required",
            Self::RoutingStorage => "routing_storage",
            Self::ProfileRequired => "profile_required",
            Self::ProfileRemoved => "profile_removed",
            Self::ProfileUnavailable => "profile_unavailable",
            Self::FullProfileUnsupported => "full_profile_unsupported",
            Self::ServerUnsupportedSystem => "server_unsupported_system",
            Self::RoutingPresetUnavailable => "routing_preset_unavailable",
            Self::RoutingInvalid => "routing_invalid",
            Self::RoutingRuleUnsupported { .. } => "routing_rule_unsupported",
            Self::RoutingExclusionsAppRules => "routing_exclusions_app_rules",
        }
    }

    pub(crate) fn target(self) -> Option<BlockerTarget> {
        match self {
            Self::Initializing
            | Self::Busy
            | Self::HelperBusy
            | Self::ReviewRequired
            | Self::RoutingStorage => None,
            Self::ProfileRequired
            | Self::ProfileRemoved
            | Self::ProfileUnavailable
            | Self::FullProfileUnsupported
            | Self::ServerUnsupportedSystem => Some(BlockerTarget::Servers),
            Self::RoutingPresetUnavailable => Some(BlockerTarget::RoutingPresets),
            Self::RoutingInvalid
            | Self::RoutingRuleUnsupported { .. }
            | Self::RoutingExclusionsAppRules => Some(BlockerTarget::RoutingRules),
        }
    }

    pub(crate) fn dto(self) -> BlockerDto {
        BlockerDto {
            code: self.key(),
            rule_id: match self {
                Self::RoutingRuleUnsupported { rule_id } => Some(rule_id),
                _ => None,
            },
            target: self.target(),
        }
    }
}

/// Поле `connect_blocker` снимка GUI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct BlockerDto {
    code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<BlockerTarget>,
}

#[cfg(test)]
mod tests {
    use super::{BlockerTarget, ConnectBlocker};

    const ALL: [ConnectBlocker; 14] = [
        ConnectBlocker::Initializing,
        ConnectBlocker::Busy,
        ConnectBlocker::HelperBusy,
        ConnectBlocker::ReviewRequired,
        ConnectBlocker::RoutingStorage,
        ConnectBlocker::ProfileRequired,
        ConnectBlocker::ProfileRemoved,
        ConnectBlocker::ProfileUnavailable,
        ConnectBlocker::FullProfileUnsupported,
        ConnectBlocker::ServerUnsupportedSystem,
        ConnectBlocker::RoutingPresetUnavailable,
        ConnectBlocker::RoutingInvalid,
        ConnectBlocker::RoutingRuleUnsupported { rule_id: 7 },
        ConnectBlocker::RoutingExclusionsAppRules,
    ];

    #[test]
    fn каждый_ключ_есть_в_каталоге_и_в_error_text() {
        let catalog: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/specs/diagnostic-message-catalog.json"
        ))
        .expect("каталог");
        let keys: Vec<&str> = catalog["messages"]
            .as_array()
            .expect("messages")
            .iter()
            .filter_map(|item| item["message_key"].as_str())
            .collect();
        let qml = include_str!("../qml/Main.qml");
        let error_text = qml
            .split("function errorText(key)")
            .nth(1)
            .expect("errorText")
            .split("\n    DesktopBridge")
            .next()
            .expect("конец errorText");
        for blocker in ALL {
            let key = blocker.key();
            assert!(keys.contains(&key), "{key} нет в каталоге");
            assert!(
                error_text.contains(&format!("{key}: [")),
                "{key} нет в errorText"
            );
        }
    }

    #[test]
    fn только_устранимые_в_приложении_причины_с_переходом() {
        for blocker in ALL {
            let no_action = matches!(
                blocker,
                ConnectBlocker::Initializing
                    | ConnectBlocker::Busy
                    | ConnectBlocker::HelperBusy
                    | ConnectBlocker::ReviewRequired
                    | ConnectBlocker::RoutingStorage
            );
            assert_eq!(blocker.target().is_none(), no_action, "{blocker:?}");
        }
    }

    #[test]
    fn dto_сериализует_только_известные_поля() {
        assert_eq!(
            serde_json::to_value(ConnectBlocker::RoutingRuleUnsupported { rule_id: 7 }.dto())
                .expect("dto"),
            serde_json::json!({"code": "routing_rule_unsupported", "rule_id": 7, "target": "routing_rules"})
        );
        assert_eq!(
            serde_json::to_value(ConnectBlocker::HelperBusy.dto()).expect("dto"),
            serde_json::json!({"code": "helper_busy"})
        );
        assert_eq!(
            serde_json::to_value(ConnectBlocker::RoutingStorage.dto()).expect("dto"),
            serde_json::json!({"code": "routing_storage"})
        );
        assert_eq!(
            ConnectBlocker::RoutingPresetUnavailable.target(),
            Some(BlockerTarget::RoutingPresets)
        );
        assert_eq!(
            serde_json::to_value(ConnectBlocker::RoutingExclusionsAppRules.dto()).expect("dto"),
            serde_json::json!({"code": "routing_exclusions_app_rules", "target": "routing_rules"})
        );
        assert_eq!(
            serde_json::to_value(ConnectBlocker::ServerUnsupportedSystem.dto()).expect("dto"),
            serde_json::json!({"code": "server_unsupported_system", "target": "servers"})
        );
    }
}
