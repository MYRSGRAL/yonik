//! Отдельный владелец БД и системной сессии helper; UI получает только DTO.
use crate::diagnostics::context::{Cause, Contexts, Slot};

#[path = "backend_startup.rs"]
mod backend_startup;
#[path = "batch_diagnostics.rs"]
mod batch_diagnostics;
#[path = "connect_blocker.rs"]
mod connect_blocker;
#[path = "connectivity.rs"]
mod connectivity;
#[path = "desktop_schedule.rs"]
mod desktop_schedule;
#[path = "logs.rs"]
mod logs;
#[path = "presets.rs"]
mod presets;
#[path = "startup_application.rs"]
mod startup_application;
use crate::maintenance;
use backend_startup::StartupObserver;
pub use backend_startup::StartupPhase;
#[path = "maintenance_job.rs"]
mod maintenance_job;
use crate::preferences::{Preferences, SaveError, SaveOutcome, Store};
use crate::system_session::{ProfileRevision, SystemSession};
use batch_diagnostics::{BatchEvent, BatchPoll, BatchRunning, BatchState};
use connect_blocker::{BlockerDto, ConnectBlocker};
use desktop_schedule::DesktopSchedule;
#[path = "source_failure.rs"]
mod source_failure;
use serde::{Deserialize, Serialize};
use source_failure::{FailureContext, SourceFailure, SourceResult};
use std::{
    fmt,
    fs::{self, DirBuilder, File, OpenOptions},
    num::NonZeroU16,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{mpsc, watch};
use yonik_engine::Engine;
use yonik_import::{Field, IssueCode, ReviewFlag};
use yonik_linux::system_client::{ClientError, State as SystemState, SystemClient};
use yonik_linux::{
    Cancellation, CredentialError, EncryptedSubscriptionRepository, FetchError, FetchRoute,
    HostError, NetworkMonitor, NetworkSnapshot, NetworkStamp, NetworkWatch, PendingRefresh,
    ProfileQuery, RefreshResult, ResolvedProfile, SubscriptionError, SubscriptionIdentity,
    SubscriptionService, SubscriptionSource, TCP_SERIES_SAMPLES, TcpProbeSeriesResult,
    TcpProbeStatus, TcpProbeTarget, check_tcp_series,
};
use zeroize::Zeroizing;

/// Явный ephemeral key предназначен для отдельной тестовой БД; fallback отсутствует.
#[derive(Clone)]
pub struct HostConfig {
    data_dir: PathBuf,
    /// Legacy: каталог ядер снятого локального прокси. Desktop его не читает —
    /// ядро выбирает helper из системного реестра (ADR-011); параметр остаётся
    /// ради совместимости API тестов, примеров и флага `--engine-dir`.
    engine_dir: PathBuf,
    ephemeral_key: Option<Zeroizing<[u8; 32]>>,
    system_subscription_policy: bool,
    background_updates: bool,
    startup_observer: StartupObserver,
    startup_xdg_root: Option<PathBuf>,
    start_hidden: bool,
    startup_custody: Option<yonik_linux::CredentialOwnerGuard>,
    schedule_observer: Option<Arc<dyn Fn(yonik_linux::SubscriptionPolicy, bool) + Send + Sync>>,
    /// Проверка связности активного туннеля (ADR-021).
    connectivity_probe: connectivity::Probe,
    #[cfg(feature = "test-support")]
    catalog_observer: Option<yonik_linux::applications::CatalogObserver>,
    #[cfg(feature = "test-support")]
    scheduler_capacity: Option<usize>,
    #[cfg(feature = "test-support")]
    scheduler_owner_seed: Option<u64>,
    #[cfg(feature = "test-support")]
    scheduler_interval: Option<Duration>,
    #[cfg(feature = "test-support")]
    test_subscription_fetch: Option<Arc<yonik_linux::FetchHost>>,
    #[cfg(feature = "test-support")]
    schedule_trace: Option<(
        std::sync::mpsc::SyncSender<serde_json::Value>,
        Arc<AtomicBool>,
    )>,
}
impl HostConfig {
    pub fn new(data_dir: PathBuf, engine_dir: PathBuf) -> Self {
        Self {
            data_dir,
            engine_dir,
            ephemeral_key: None,
            system_subscription_policy: true,
            background_updates: true,
            schedule_observer: None,
            // Без сети: встроенные цели включает только production-запуск
            // (`with_internet_check`), стенды и тесты не уходят мимо туннеля.
            connectivity_probe: Arc::new(|| Box::pin(std::future::pending())),
            startup_observer: StartupObserver::default(),
            startup_xdg_root: crate::startup_xdg::config_root(),
            start_hidden: false,
            startup_custody: None,
            #[cfg(feature = "test-support")]
            catalog_observer: None,
            #[cfg(feature = "test-support")]
            scheduler_capacity: None,
            #[cfg(feature = "test-support")]
            scheduler_owner_seed: None,
            #[cfg(feature = "test-support")]
            scheduler_interval: None,
            #[cfg(feature = "test-support")]
            test_subscription_fetch: None,
            #[cfg(feature = "test-support")]
            schedule_trace: None,
        }
    }
    /// Только hint окна; не меняет preferences и не разрешает Connect.
    pub fn with_start_hidden(mut self, hidden: bool) -> Self {
        self.start_hidden = hidden;
        self
    }
    /// Только собственный fixture root; normal host использует XDG config root.
    #[cfg(feature = "test-support")]
    pub fn with_startup_fixture_config(mut self, root: PathBuf) -> Self {
        self.startup_xdg_root = Some(root);
        self
    }
    /// Concrete socket transport отдельного subscription fixture; не native authority.
    #[cfg(feature = "test-support")]
    pub fn with_test_subscription_fetch(mut self, fetch: Arc<yonik_linux::FetchHost>) -> Self {
        self.test_subscription_fetch = Some(fetch);
        self
    }
    /// Bounded read-only trace; overflow/disconnect запрещают acceptance fixture.
    #[cfg(feature = "test-support")]
    pub fn with_test_schedule_trace(
        mut self,
        sender: std::sync::mpsc::SyncSender<serde_json::Value>,
        overflow: Arc<AtomicBool>,
    ) -> Self {
        self.schedule_trace = Some((sender, overflow));
        self
    }
    /// Только наблюдение реального producer в отдельном test-support стенде.
    #[cfg(feature = "test-support")]
    pub fn with_catalog_observer(
        mut self,
        observer: yonik_linux::applications::CatalogObserver,
    ) -> Self {
        self.catalog_observer = Some(observer);
        self
    }
    /// Отдельный ephemeral GUI-стенд: только уменьшение capacity, без GUI/env API.
    #[cfg(feature = "test-support")]
    pub fn ephemeral_scheduler_example(
        data_dir: PathBuf,
        engine_dir: PathBuf,
        key: [u8; 32],
        capacity: usize,
    ) -> Result<Self> {
        if !(1..=20_000).contains(&capacity) {
            return Err(DesktopError("invalid_input"));
        }
        let mut config = Self::new(data_dir, engine_dir).with_ephemeral_key(key);
        config.scheduler_capacity = Some(capacity);
        Ok(config)
    }
    /// Локальный allocator отдельного ephemeral стенда; глобальный счётчик не меняется.
    #[cfg(feature = "test-support")]
    pub fn ephemeral_scheduler_owner_example(
        data_dir: PathBuf,
        engine_dir: PathBuf,
        key: [u8; 32],
        seed: u64,
    ) -> Result<Self> {
        if seed == 0 {
            return Err(DesktopError("invalid_input"));
        }
        let mut config = Self::new(data_dir, engine_dir).with_ephemeral_key(key);
        config.scheduler_owner_seed = Some(seed);
        Ok(config)
    }
    /// Только вход validator отдельного ephemeral example; diagnostic state не задаётся.
    #[cfg(feature = "test-support")]
    pub fn ephemeral_scheduler_interval_example(
        data_dir: PathBuf,
        engine_dir: PathBuf,
        key: [u8; 32],
        interval: Duration,
    ) -> Self {
        let mut config = Self::new(data_dir, engine_dir).with_ephemeral_key(key);
        config.scheduler_interval = Some(interval);
        config
    }
    /// Доверенный наблюдатель фаз без пользовательских данных; callback не должен блокировать.
    #[cfg(feature = "startup-diagnostics")]
    pub fn with_startup_observer(
        mut self,
        observer: impl Fn(StartupPhase) + Send + Sync + 'static,
    ) -> Self {
        self.startup_observer = StartupObserver::new(observer);
        self
    }
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
    /// Legacy-значение без потребителей в desktop; см. поле `engine_dir`.
    pub fn engine_dir(&self) -> &Path {
        &self.engine_dir
    }
    pub fn with_ephemeral_key(mut self, key: [u8; 32]) -> Self {
        self.ephemeral_key = Some(Zeroizing::new(key));
        self.system_subscription_policy = false;
        self
    }
    /// Доверенная настройка platform provider; после ephemeral key требуется
    /// явное включение. GUI JSON не имеет доступа к этой настройке.
    pub fn with_system_subscription_policy(mut self, enabled: bool) -> Self {
        self.system_subscription_policy = enabled;
        self
    }
    /// Доверенная настройка стенда: фоновые обновления подписок включены
    /// всегда (ADR-016), выключение нужно только приёмке барьера политики.
    /// GUI JSON не имеет доступа к этой настройке.
    pub fn with_background_updates(mut self, enabled: bool) -> Self {
        self.background_updates = enabled;
        self
    }
    /// Доверенная замена проверки связности туннеля (ADR-021) для стендов и
    /// smoke-test без внешней сети; `true` — доступ в интернет подтверждён.
    /// GUI JSON не имеет доступа к этой настройке.
    pub fn with_connectivity_probe<F, P>(mut self, probe: P) -> Self
    where
        F: std::future::Future<Output = bool> + Send + 'static,
        P: Fn() -> F + Send + Sync + 'static,
    {
        self.connectivity_probe = Arc::new(move || Box::pin(probe()));
        self
    }
    /// Проверка связности встроенными целями `generate_204` через туннель
    /// (ADR-021). Включает только production-запуск: по умолчанию
    /// [`HostConfig::new`] проверка без итога и внешних запросов.
    pub fn with_internet_check(self) -> Self {
        self.with_connectivity_probe(yonik_linux::check_internet)
    }
    /// Read-only наблюдение effective policy после загрузки schedule, вне GUI JSON.
    pub fn with_schedule_observer(
        mut self,
        observer: impl Fn(yonik_linux::SubscriptionPolicy, bool) + Send + Sync + 'static,
    ) -> Self {
        self.schedule_observer = Some(Arc::new(observer));
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DesktopError(&'static str);
impl DesktopError {
    pub fn key(self) -> &'static str {
        self.0
    }
}
impl fmt::Display for DesktopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for DesktopError {}

type Result<T> = std::result::Result<T, DesktopError>;
type Callback = Arc<dyn Fn(String) + Send + Sync>;
/// Предел одной загрузки подписки или списка пресета.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Плановое обновление подписок: фиксированный интервал, фоновые обновления
/// всегда включены; настроек интервала и фона нет (ADR-016, FR-06).
const SUBSCRIPTION_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    PresetUpdate {
        metadata: yonik_linux::presets::Metadata,
        route: Route,
        local_exception: bool,
        request_id: u64,
    },
    PresetCancel {
        request_id: u64,
    },
    PresetActivate {
        enabled: bool,
        #[serde(default)]
        builtin: bool,
        expected_revision: i64,
        request_id: u64,
    },
    PresetStatus,
    PresetRollback {
        #[serde(default)]
        request_id: u64,
    },
    PresetPrepare {
        target: String,
        #[serde(default)]
        request_id: u64,
    },
    MaintenanceStart {
        request_id: u64,
        operation: maintenance::Operation,
        source: Option<PathBuf>,
        destination: PathBuf,
        revision: i64,
    },
    MaintenanceCancel {
        request_id: u64,
    },
    #[cfg(feature = "test-support")]
    #[serde(skip)]
    LogsTest {
        reply: std::sync::mpsc::Sender<Option<yonik_linux::event_log::EventLog>>,
    },
    LogsSave {
        page_request_id: String,
        destination: String,
        request_id: String,
    },
    LogsRead {
        after: String,
        source: logs::Source,
        request_id: String,
    },
    RoutingApply {
        expected_revision: i64,
        request_id: u64,
        source_generation: i64,
        snapshot_revision: i64,
        selected_profile_id: i64,
    },
    RoutingExplain {
        expected_revision: i64,
        request_id: u64,
        target: String,
    },
    RoutingCatalog {
        #[serde(default)]
        request_id: u64,
        processes: bool,
        query: String,
        offset: usize,
    },
    EditRouting {
        expected_revision: i64,
        request_id: u64,
        create: bool,
        rule: crate::editor::RuleInput,
        confirm_broad: bool,
    },
    RoutingOrder {
        expected_revision: i64,
        request_id: u64,
        ids: Vec<u64>,
    },
    RoutingDefault {
        expected_revision: i64,
        request_id: u64,
        action: String,
    },
    /// Полное желаемое состояние простого выбора: одна ревизия на действие.
    RoutingSimple {
        expected_revision: i64,
        request_id: u64,
        mode: crate::editor::RoutingMode,
        lan: bool,
        ru_direct: bool,
        local_vpn: bool,
    },
    RoutingDelete {
        expected_revision: i64,
        request_id: u64,
        id: u64,
    },
    SubscriptionVisibility {
        visible: bool,
    },
    Reload,
    AddSource {
        name: String,
        url: String,
        local_exception: bool,
        route: Route,
        #[serde(default)]
        hwid_enabled: bool,
    },
    ImportText {
        name: String,
        text: String,
    },
    ImportFile {
        name: String,
        path: String,
    },
    CancelLocalImport,
    ImportSource {
        name: String,
        url: String,
        local_exception: bool,
        route: Route,
        #[serde(default)]
        hwid_enabled: bool,
    },
    SourceChange {
        request_id: u64,
        id: i64,
        expected_generation: i64,
        name: String,
        url: String,
        local_exception: bool,
        route: Route,
        #[serde(default)]
        hwid_enabled: bool,
    },
    RenameSource {
        id: i64,
        name: String,
    },
    DeleteSource {
        id: i64,
    },
    CancelRefresh {
        id: i64,
        #[serde(default)]
        token: String,
    },
    SetSourceHwid {
        enabled: bool,
    },
    SelectSource {
        id: i64,
    },
    SourcePage {
        offset: usize,
    },
    Refresh,
    ApproveRefresh,
    DiscardRefresh,
    ReviewPage {
        offset: usize,
    },
    Query {
        search: String,
        favorites_only: bool,
        offset: usize,
    },
    Favorite {
        id: i64,
        value: bool,
    },
    SelectProfile {
        id: i64,
        revision: i64,
    },
    SelectCatalog {
        kind: CatalogKind,
        id: i64,
        page: u64,
    },
    CatalogFavorite {
        kind: CatalogKind,
        id: i64,
        page: u64,
        value: bool,
    },
    StartupPreferencesSet {
        request_id: String,
        expected_revision: String,
        autostart_into_tray: bool,
        autoconnect: bool,
    },
    SetLanguage {
        language: String,
    },
    CheckTcp,
    CheckBatch,
    CancelBatch,
    BatchPage {
        offset: usize,
    },
    CancelTcp,
    SystemState,
    SystemUnlock,
    Connect,
    /// Без `reconnect` — явное «Отключить»: Stop, затем Unlock (ADR-018).
    /// `reconnect: true` — остановка ради нового подключения: блокировка kill
    /// switch остаётся до следующего Connect/`routing_apply`.
    Stop {
        #[serde(default)]
        reconnect: bool,
    },
    Shutdown,
}
impl Command {
    fn requires_server_selection(&self) -> bool {
        matches!(
            self,
            Self::Connect | Self::RoutingApply { .. } | Self::CheckTcp
        )
    }
    fn preset_request_id(&self) -> Option<u64> {
        match self {
            Self::PresetPrepare { request_id, .. }
            | Self::PresetCancel { request_id }
            | Self::PresetRollback { request_id }
            | Self::PresetUpdate { request_id, .. }
            | Self::PresetActivate { request_id, .. } => Some(*request_id),
            _ => None,
        }
    }
    fn routing_request_id(&self) -> Option<u64> {
        match self {
            Self::RoutingApply { request_id, .. }
            | Self::RoutingExplain { request_id, .. }
            | Self::EditRouting { request_id, .. }
            | Self::RoutingOrder { request_id, .. }
            | Self::RoutingDefault { request_id, .. }
            | Self::RoutingSimple { request_id, .. }
            | Self::RoutingDelete { request_id, .. } => Some(*request_id),
            _ => None,
        }
    }
    /// Команда меняет цель или политику подключения либо данные источника:
    /// подключение в полёте отменяется. Избранное ни то, ни другое не меняет.
    fn cancels_policy_connect(&self) -> bool {
        self.disconnects_policy_connect()
            || matches!(
                self,
                Self::Refresh | Self::Reload | Self::ApproveRefresh | Self::SetSourceHwid { .. }
            )
    }
    /// Отмена подключения сменой сервера, источника или маршрутизации — явное
    /// отключение: Stop, затем Unlock (ADR-018). Обновление данных того же
    /// источника (`refresh`, `reload`, `approve_refresh`, `set_source_hwid`)
    /// цель не выбирает и, как фоновое обновление подписки, блокировку
    /// сохраняет.
    fn disconnects_policy_connect(&self) -> bool {
        matches!(
            self,
            Self::EditRouting { .. }
                | Self::RoutingOrder { .. }
                | Self::RoutingDefault { .. }
                | Self::RoutingSimple { .. }
                | Self::RoutingDelete { .. }
                | Self::SelectProfile { .. }
                | Self::SelectCatalog { .. }
                | Self::SelectSource { .. }
                | Self::DeleteSource { .. }
                | Self::SourceChange { .. }
                | Self::PresetActivate { .. }
                | Self::PresetRollback { .. }
        )
    }
    fn is_source_operation(&self) -> bool {
        matches!(
            self,
            Self::Reload
                | Self::AddSource { .. }
                | Self::ImportText { .. }
                | Self::ImportFile { .. }
                | Self::CancelLocalImport
                | Self::ImportSource { .. }
                | Self::SourceChange { .. }
                | Self::RenameSource { .. }
                | Self::DeleteSource { .. }
                | Self::CancelRefresh { .. }
                | Self::SetSourceHwid { .. }
                | Self::SelectSource { .. }
                | Self::SourcePage { .. }
                | Self::Refresh
                | Self::ApproveRefresh
                | Self::DiscardRefresh
                | Self::ReviewPage { .. }
                | Self::Query { .. }
                | Self::Favorite { .. }
                | Self::SelectProfile { .. }
                | Self::SelectCatalog { .. }
                | Self::CatalogFavorite { .. }
        )
    }
}
#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum CatalogKind {
    Server,
    Xray,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Route {
    Direct,
    Proxy,
}
/// Ядро подключения в снимке. Desktop подключается только через Xray (ADR-016);
/// `preferences.engine` прежних версий читается и не влияет на подключение.
#[derive(Clone, Copy, Serialize)]
enum EngineChoice {
    #[serde(rename = "xray")]
    Xray,
}
impl EngineChoice {
    fn engine(self) -> Engine {
        match self {
            Self::Xray => Engine::Xray,
        }
    }
}

#[cfg(test)]
mod connectivity_probe_default_tests {
    use super::*;

    /// Стенд без `with_connectivity_probe` не получает итога и не делает
    /// внешних запросов: встроенные цели включает только `with_internet_check`.
    #[test]
    fn host_config_по_умолчанию_не_проверяет_сеть() {
        let config = HostConfig::new("/unused-data".into(), "/unused-engine".into());
        let mut probe = (config.connectivity_probe)();
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(probe.as_mut().poll(&mut context).is_pending());
    }
}

/// Устаревший REALITY с ALPN h2: собирался только отдельным ядром снятого локального прокси.
#[cfg(test)]
const LEGACY_REALITY_H2: &str = "vless://00112233-4455-6677-8899-aabbccddeeff@secret.example:443?encryption=none&security=reality&sni=verify.example&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ab12&packetEncoding=xudp&type=grpc&mode=gun&serviceName=sample&alpn=h2";

#[cfg(test)]
mod engine_availability_tests {
    use super::*;

    #[test]
    fn подключение_всегда_системное_и_через_xray() {
        let mut snapshot = Snapshot::new(true);
        for kind in [
            None,
            Some("server"),
            Some(crate::full_profile_servers::KIND),
        ] {
            snapshot.selected_kind = kind;
            assert_eq!(snapshot.connection_engine().engine(), Engine::Xray);
        }
        // Проверяется опубликованный снимок: в нём и поля View поверх Snapshot.
        let published = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let output = published.clone();
        let callback: Callback = std::sync::Arc::new(move |raw| {
            *output.lock().expect("снимок") = raw;
        });
        snapshot.emit(&callback);
        let value: serde_json::Value =
            serde_json::from_str(&published.lock().expect("снимок")).expect("JSON");
        assert_eq!(value["engine"], "xray");
        // Поля локального прокси и HTTPS-проверки сняты вместе с его машинерией.
        for removed in [
            "system_fake_dns",
            "system_fake_dns_policy_resolver",
            "system_fake_dns_enabled",
            "connection_mode",
            "port",
            "listen_address",
            "proxy_fetch_dns",
            "probe_custom",
            "probe_persistent",
            "probe_expected_status",
            "probe_result",
            "subscription_interval_seconds",
            "subscription_background",
        ] {
            assert!(value.get(removed).is_none(), "{removed}");
        }
        assert!(value["startup"].get("target").is_none());
    }

    #[test]
    fn снятые_команды_локального_режима_отклоняются_при_разборе() {
        for removed in [
            serde_json::json!({"command":"set_engine","engine":"xray"}),
            serde_json::json!({"command":"set_engine","engine":"sing-box"}),
            serde_json::json!({"command":"set_probe_target","url":"https://example.org/","expected_status":204}),
            serde_json::json!({"command":"reset_probe_target"}),
            serde_json::json!({"command":"set_proxy_fetch_dns","upstream":"192.0.2.53:53"}),
            serde_json::json!({"command":"set_system_fake_dns","suffixes":"example.test"}),
            serde_json::json!({"command":"set_system_fake_dns_resolver","upstream":"192.0.2.53:53"}),
            serde_json::json!({"command":"set_connection_mode","mode":"system"}),
            serde_json::json!({"command":"set_connection_mode","mode":"local"}),
            serde_json::json!({"command":"set_listen_port","port":18889}),
            serde_json::json!({"command":"reset_listen_port"}),
            // Цель автоподключения и расписание подписок больше не настраиваются (ADR-016).
            serde_json::json!({"command":"autoconnect_target_set","request_id":"1","expected_revision":"0"}),
            serde_json::json!({"command":"set_subscription_schedule","interval_seconds":86400,"background":true}),
        ] {
            assert!(
                serde_json::from_value::<Command>(removed.clone()).is_err(),
                "{removed}"
            );
        }
    }

    #[test]
    fn устаревший_reality_h2_распознаётся_только_по_форме_uri() {
        let server = |uri: &str| {
            yonik_import::import_bytes(uri.as_bytes().to_vec())
                .expect("URI")
                .servers
                .remove(0)
        };
        assert!(legacy_reality_h2(&server(LEGACY_REALITY_H2)));
        // Тот же REALITY без ALPN h2 подключается обычным Xray.
        assert!(!legacy_reality_h2(&server(
            &LEGACY_REALITY_H2.replace("&alpn=h2", "")
        )));
        assert!(!legacy_reality_h2(&server(
            "vless://00000000-0000-0000-0000-000000000001@example.org:443?security=tls"
        )));
    }

    #[test]
    fn оба_connect_и_autoconnect_проходят_общий_запрет() {
        let source = include_str!("backend.rs");
        let dispatch = source
            .rsplit("let outcome: SourceResult<()> = match envelope.command {")
            .next()
            .expect("dispatch");
        let guard = dispatch
            .find("Command::Connect if connect_blocker.is_some() => Err(DesktopError(connect_blocker.map_or(\"busy\", ConnectBlocker::key)).into()),")
            .expect("общий запрет");
        let native = dispatch
            .find("Command::Connect if actor.selected_native.is_some() && !actor.full_profile_as_server() => {")
            .expect("Connect полного профиля");
        let system = dispatch
            .find("command @ (Command::Connect | Command::RoutingApply { .. }) => {")
            .expect("System Connect");
        assert!(guard < native && guard < system);
        // Ветки локального прокси нет: Connect сервера — только через helper.
        assert!(!dispatch.contains("Command::Connect => {"));
        // Причина вычисляется заново на каждой команде, а не берётся из снимка.
        assert!(source.contains("let connect_blocker = matches!(&envelope.command, Command::Connect).then(|| actor.connect_blocker()).flatten();"));
        // «Применить к сети» проходит тот же запрет после сверки ревизий запроса.
        let apply = &dispatch[system..];
        let revisions = apply
            .find("actor.check_routing_apply(&command).await")
            .expect("сверка ревизий");
        let blocker = apply
            .find("else if let Some(blocker) = actor.connect_blocker() { Err(DesktopError(blocker.key()).into()) }")
            .expect("запрет Apply");
        let effects = apply.find("Flight::start(").expect("эффект helper");
        assert!(revisions < blocker && blocker < effects);
        let startup = include_str!("startup_application.rs");
        assert!(startup.contains("command: Command::Connect"));
        assert!(!startup.contains("Operation::PolicyConnect"));
        assert!(!startup.contains("yonik_engine::compile"));
        let system = include_str!("system_session.rs");
        for method in ["pub async fn prepare(", "pub async fn prepare_policy("] {
            let body = system.split(method).nth(1).expect("prepare API");
            assert!(
                body.find("ensure_engine_available(engine)")
                    .expect("запрет")
                    < body
                        .find("self.fence(revision)?")
                        .expect("до изменения prepared")
            );
        }
    }
}
/// Намерение исключить LAN и сети других VPN из захвата TUN. Действует в
/// обоих режимах (ADR-014); префиксы helper вычисляет сам (ADR-015).
fn routing_exclusions(draft: &crate::editor::Draft) -> yonik_linux::system_client::LocalExclusions {
    yonik_linux::system_client::LocalExclusions {
        lan: draft.effective_lan(),
        local_vpn: draft.local_vpn_direct,
    }
}

/// Правило, которое системный путь не может исполнить: селектор без
/// поддержки или транспорт вне возможностей helper.
fn unsupported_connect_policy(policy: &yonik_domain::Policy) -> Option<u64> {
    policy
        .unsupported_selector()
        .or_else(|| policy.unsupported_transport())
}

/// Устаревший REALITY с ALPN h2 собирался только для отдельного ядра локального
/// прокси (ADR-011): helper его не поддерживает. Порт нужен лишь для проверки
/// компиляции, конфиг никуда не записывается.
fn legacy_reality_h2(server: &yonik_import::ParsedServer) -> bool {
    const COMPILE_CHECK_PORT: NonZeroU16 = NonZeroU16::MIN;
    yonik_engine::compile(server, Engine::Xray, COMPILE_CHECK_PORT).is_err()
        && yonik_engine::PendingXrayRealityH2::compile(server, COMPILE_CHECK_PORT).is_ok()
}

struct Envelope {
    generation: u64,
    tcp_generation: u64,
    command: Command,
}
#[derive(Clone, Copy, Default)]
struct Priority {
    generation: u64,
    shutdown: bool,
    /// Последний `stop` — переподключение (`reconnect: true`): блокировку kill
    /// switch после Stop не снимать (ADR-018, как reconnect у Mullvad).
    keep_lock: bool,
}
struct Control {
    generation: AtomicU64,
    priority: watch::Sender<Priority>,
    tcp_priority: watch::Sender<u64>,
    subscription_policy: watch::Sender<yonik_linux::SubscriptionPolicy>,
    subscription_override: AtomicBool,
    subscription_visible: watch::Sender<bool>,
    closed: (Mutex<bool>, Condvar),
}
impl Control {
    fn cancel_tcp(&self) {
        // Тот же lock watch сериализует cancel и generation для queued TCP requests.
        self.tcp_priority
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }
    fn interrupt(&self, shutdown: bool, keep_lock: bool) {
        // send_modify сериализует Stop/Shutdown, shutdown остаётся sticky.
        // Выход всегда явное отключение: переподключение его не отменяет.
        self.priority.send_modify(|state| {
            state.generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
            state.shutdown |= shutdown;
            state.keep_lock = keep_lock && !state.shutdown;
        });
    }
    /// Выход не состоялся (Stop или Unlock не подтверждены): sticky shutdown
    /// снимается, чтобы следующий обычный `stop` не завершил приложение.
    /// Снимается только прочитанный циклом выход: более поздний
    /// `shutdown` (другое поколение) остаётся в силе.
    fn rearm_shutdown(&self, seen_generation: u64) {
        self.priority.send_if_modified(|state| {
            if state.generation == seen_generation {
                state.shutdown = false;
            }
            // Без уведомления: это не новая приоритетная команда.
            false
        });
    }
    fn closed(&self) {
        let (lock, condition) = &self.closed;
        if let Ok(mut closed) = lock.lock() {
            *closed = true;
            condition.notify_all();
        }
    }
}

pub struct DesktopHost {
    commands: mpsc::Sender<Envelope>,
    control: Arc<Control>,
}
#[cfg(any(test, feature = "test-support"))]
struct DiskTestInput {
    sink: (
        yonik_linux::event_log::EventLog,
        yonik_linux::event_log::DiskLogGuard,
    ),
    #[cfg(test)]
    tunnel: Option<TunnelFixture>,
}
/// Тестовый туннель, поднятый до первой итерации цикла: снимается только тем же
/// приоритетным Stop, что и настоящая сессия.
#[cfg(test)]
#[derive(Clone)]
struct TunnelFixture {
    observer: std::sync::mpsc::Sender<(watch::Receiver<bool>, Arc<DesktopFetch>)>,
}
impl DesktopHost {
    pub fn start(
        config: HostConfig,
        callback: impl Fn(String) + Send + Sync + 'static,
    ) -> Result<Self> {
        Self::start_inner(
            config,
            callback,
            #[cfg(any(test, feature = "test-support"))]
            None,
        )
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_start_with_disk(
        config: HostConfig,
        fixture: &mut yonik_linux::event_log::DiskFixture,
        callback: impl Fn(String) + Send + Sync + 'static,
    ) -> Result<Self> {
        if config.data_dir != fixture.path() {
            return Err(DesktopError("invalid_input"));
        }
        let sink = fixture.take_sink().ok_or(DesktopError("invalid_input"))?;
        Self::start_inner(
            config,
            callback,
            Some(DiskTestInput {
                sink,
                #[cfg(test)]
                tunnel: None,
            }),
        )
    }
    fn start_inner(
        config: HostConfig,
        callback: impl Fn(String) + Send + Sync + 'static,
        #[cfg(any(test, feature = "test-support"))] disk_fixture: Option<DiskTestInput>,
    ) -> Result<Self> {
        let (commands, receiver) = mpsc::channel(128);
        let (priority, priority_rx) = watch::channel(Priority::default());
        let (tcp_priority, _) = watch::channel(0);
        let control = Arc::new(Control {
            generation: AtomicU64::new(0),
            priority,
            tcp_priority,
            subscription_policy: watch::channel(Default::default()).0,
            subscription_override: std::sync::atomic::AtomicBool::new(false),
            subscription_visible: watch::channel(false).0,
            closed: (Mutex::new(false), Condvar::new()),
        });
        let worker_control = control.clone();
        let callback: Callback = Arc::new(callback);
        let startup_observer = config.startup_observer.clone();
        let startup_callback = Arc::clone(&callback);
        let thread = std::thread::Builder::new()
            .name("yonik-backend".into())
            .spawn(move || {
                config.startup_observer.emit(StartupPhase::RuntimeBuild);
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime.block_on(run(
                        config,
                        receiver,
                        priority_rx,
                        worker_control,
                        callback,
                        #[cfg(any(test, feature = "test-support"))]
                        disk_fixture,
                    )),
                    Err(_) => {
                        let mut snapshot = Snapshot::new(config.ephemeral_key.is_some());
                        snapshot
                            .contextual_error(false, ContextFailure::new(Cause::RuntimePanicked));
                        snapshot.closed = true;
                        snapshot.emit(&callback);
                        worker_control.closed();
                    }
                }
            });
        startup_observer.finish_thread_start(thread, &startup_callback)?;
        Ok(Self { commands, control })
    }
    /// Доверенный platform provider. Unknown/default запрещает автоматические загрузки.
    pub fn set_subscription_policy(&self, policy: yonik_linux::SubscriptionPolicy) -> Result<()> {
        self.control
            .subscription_override
            .store(true, Ordering::Release);
        self.control.subscription_policy.send_replace(policy);
        Ok(())
    }
    #[cfg(feature = "test-support")]
    pub fn test_event_log(
        &self,
        reply: std::sync::mpsc::Sender<Option<yonik_linux::event_log::EventLog>>,
    ) -> Result<()> {
        self.commands
            .try_send(Envelope {
                command: Command::LogsTest { reply },
                generation: self.control.generation.load(Ordering::SeqCst),
                tcp_generation: *self.control.tcp_priority.borrow(),
            })
            .map_err(|_| DesktopError("busy"))
    }
    pub fn dispatch(&self, request: &str) -> Result<()> {
        if request.len() > 6 * yonik_import::MAX_INPUT_BYTES + 4096 {
            return Err(DesktopError("invalid_input"));
        }
        if request.len() > 16 * 1024 {
            #[derive(Deserialize)]
            struct Header<'a> {
                command: &'a str,
            }
            let header: Header<'_> =
                serde_json::from_str(request).map_err(|_| DesktopError("invalid_input"))?;
            if header.command != "import_text" {
                return Err(DesktopError("invalid_input"));
            }
        }
        let command: Command =
            serde_json::from_str(request).map_err(|_| DesktopError("invalid_input"))?;
        if matches!(
            command,
            Command::Reload
                | Command::CancelLocalImport
                | Command::Refresh
                | Command::ApproveRefresh
                | Command::DiscardRefresh
                | Command::SystemState
                | Command::SystemUnlock
                | Command::Connect
                | Command::Shutdown
                | Command::CheckTcp
                | Command::CheckBatch
                | Command::CancelBatch
                | Command::CancelTcp
        ) {
            let object: serde_json::Value =
                serde_json::from_str(request).map_err(|_| DesktopError("invalid_input"))?;
            if object.as_object().is_none_or(|object| object.len() != 1) {
                return Err(DesktopError("invalid_input"));
            }
        }
        validate(&command)?;
        match command {
            Command::SubscriptionVisibility { visible } => {
                self.control.subscription_visible.send_replace(visible);
                Ok(())
            }
            Command::Shutdown => {
                self.shutdown();
                Ok(())
            }
            Command::Stop { reconnect } => {
                self.control.interrupt(false, reconnect);
                Ok(())
            }
            Command::CancelTcp | Command::CancelBatch => {
                self.control.cancel_tcp();
                Ok(())
            }
            command => self
                .commands
                .try_send(Envelope {
                    generation: self.control.generation.load(Ordering::SeqCst),
                    tcp_generation: *self.control.tcp_priority.borrow(),
                    command,
                })
                .map_err(|_| DesktopError("busy")),
        }
    }
    pub fn shutdown(&self) {
        self.control.interrupt(true, false);
    }
    /// Только для тестов/не-UI fallback. Qt ожидает snapshot.closed асинхронно.
    pub fn wait_closed(&self, timeout: Duration) -> bool {
        let (lock, condition) = &self.control.closed;
        let Ok(guard) = lock.lock() else {
            return false;
        };
        condition
            .wait_timeout_while(guard, timeout, |closed| !*closed)
            .is_ok_and(|(closed, _)| *closed)
    }
}
impl Drop for DesktopHost {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn validate(command: &Command) -> Result<()> {
    if command
        .preset_request_id()
        .is_some_and(|request_id| request_id > 9_007_199_254_740_991)
    {
        return Err(DesktopError("invalid_input"));
    }
    let text = |s: &str, max| s.len() <= max && !s.chars().any(char::is_control);
    let valid = match command {
        Command::MaintenanceStart {
            request_id,
            operation,
            source,
            destination,
            revision,
        } => {
            let path = |value: &Path| {
                value.is_absolute() && value.to_str().is_some_and(|value| text(value, 4096))
            };
            *request_id > 0
                && *request_id <= 9_007_199_254_740_991
                && *revision >= 0
                && path(destination)
                && match (operation, source) {
                    (maintenance::Operation::Backup, None) => true,
                    (maintenance::Operation::Restore, Some(source)) => path(source),
                    _ => false,
                }
        }
        Command::PresetUpdate { request_id, .. }
        | Command::PresetActivate { request_id, .. }
        | Command::PresetCancel { request_id }
        | Command::MaintenanceCancel { request_id } => {
            *request_id > 0 && *request_id <= 9_007_199_254_740_991
        }
        Command::ImportText { name, text: input } => {
            !name.trim().is_empty()
                && text(name, 512)
                && !input.is_empty()
                && input.len() <= yonik_import::MAX_INPUT_BYTES
        }
        Command::ImportFile { name, path } => {
            !name.trim().is_empty() && text(name, 512) && !path.is_empty() && text(path, 4096)
        }
        Command::AddSource { name, url, .. } | Command::ImportSource { name, url, .. } => {
            !name.trim().is_empty() && text(name, 512) && text(url, 8192)
        }
        Command::SourceChange {
            request_id,
            id,
            expected_generation,
            name,
            url,
            ..
        } => {
            *request_id > 0
                && *request_id <= 9_007_199_254_740_991
                && *id > 0
                && *expected_generation > 0
                && !name.trim().is_empty()
                && text(name, 512)
                && text(url, 8192)
        }
        Command::RenameSource { id, name } => *id > 0 && !name.trim().is_empty() && text(name, 512),
        Command::LogsSave {
            page_request_id,
            destination,
            request_id,
        } => {
            logs::valid_number(page_request_id)
                && logs::valid_number(request_id)
                && text(destination, 4096)
        }
        Command::LogsRead {
            after, request_id, ..
        } => logs::valid_number(after) && logs::valid_number(request_id),
        Command::Query { search, offset, .. } => text(search, 512) && *offset <= 40_000,
        Command::BatchPage { offset } => *offset <= 10_000,
        Command::SourcePage { offset } => *offset <= 40_000,
        Command::ReviewPage { offset } => *offset <= 160_000,
        Command::SelectSource { id }
        | Command::Favorite { id, .. }
        | Command::DeleteSource { id }
        | Command::CancelRefresh { id, .. } => *id > 0,
        Command::SelectProfile { id, revision } => *id > 0 && *revision > 0,
        Command::SelectCatalog { id, page, .. } | Command::CatalogFavorite { id, page, .. } => {
            *id > 0 && *page > 0 && *page <= 9_007_199_254_740_991
        }
        Command::StartupPreferencesSet {
            request_id,
            expected_revision,
            ..
        } => {
            startup_application::number(request_id).is_some_and(|id| id > 0)
                && startup_application::number(expected_revision).is_some()
        }
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        Err(DesktopError("invalid_input"))
    }
}

#[derive(Serialize)]
struct SourceDto {
    id: i64,
    name: String,
    hwid_enabled: bool,
}
#[derive(Serialize)]
struct ProfileDto {
    id: i64,
    name: String,
    kind: &'static str,
    host: Option<String>,
    port: Option<u16>,
    protocol: String,
    favorite: bool,
    available: bool,
    selectable: bool,
}
fn catalog_profile_dto(profile: yonik_linux::CatalogProfile) -> ProfileDto {
    use yonik_linux::CatalogProfile;
    match profile {
        CatalogProfile::Server(profile) => ProfileDto {
            id: profile.id,
            name: profile.name,
            kind: "server",
            host: Some(profile.host),
            port: Some(profile.port),
            protocol: profile.protocol,
            favorite: profile.favorite,
            available: profile.available,
            selectable: profile.available,
        },
        CatalogProfile::Xray(profile) => ProfileDto {
            id: profile.id,
            name: profile.name,
            kind: "xray",
            host: None,
            port: None,
            protocol: "xray".into(),
            favorite: profile.favorite,
            available: profile.available,
            // Выбор DATA не разрешает запуск native consumer.
            selectable: profile.available,
        },
    }
}
#[derive(Serialize)]
struct PendingDto {
    accepted: usize,
    rejected: usize,
    flagged: usize,
    native_json: bool,
    rows: Vec<ReviewRow>,
    rows_total: usize,
    rows_offset: usize,
}
#[derive(Serialize)]
struct ReviewRow {
    kind: &'static str,
    position: usize,
    code: &'static str,
    field: Option<&'static str>,
}

fn pending_dto(pending: &PendingRefresh, offset: usize) -> Result<PendingDto> {
    report_dto(pending.report(), offset)
}
fn report_dto(report: &yonik_import::ProfileImportReport, offset: usize) -> Result<PendingDto> {
    let servers = || {
        report
            .entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| match entry {
                yonik_import::ProfileEntry::Server(server) => Some((index, server)),
                yonik_import::ProfileEntry::Xray(_) => None,
            })
    };
    let total = report.issues.len()
        + servers()
            .map(|(_, server)| server.review_flags().len())
            .sum::<usize>();
    if offset > total {
        return Err(DesktopError("invalid_input"));
    }
    // Только закрытые enum-коды и позиции: ни URI, ни пользовательские параметры.
    let issues = report.issues.iter().map(|issue| ReviewRow {
        kind: "rejected",
        position: issue.line,
        code: match issue.code {
            IssueCode::MalformedUri => "malformed_uri",
            IssueCode::UnsupportedProtocol => "unsupported_protocol",
            IssueCode::InvalidPort => "invalid_port",
            IssueCode::InvalidHost => "invalid_host",
            IssueCode::InvalidCredentials => "invalid_credentials",
            IssueCode::InvalidEncoding => "invalid_encoding",
            IssueCode::InvalidJson => "invalid_json",
            IssueCode::TooLarge => "too_large",
            IssueCode::DuplicateParameter => "duplicate_parameter",
            IssueCode::ConflictingParameter => "conflicting_parameter",
        },
        field: Some(match issue.field {
            Field::Source => "source",
            Field::Endpoint => "endpoint",
            Field::Credentials => "credentials",
            Field::Parameters => "parameters",
            Field::Payload => "payload",
        }),
    });
    let flags = servers().flat_map(|(index, server)| {
        server.review_flags().iter().map(move |flag| ReviewRow {
            kind: "flagged",
            // Это номер принятого профиля в отчёте, а не строка исходного URI.
            position: index + 1,
            code: match flag {
                ReviewFlag::UnknownParameter => "unknown_parameter",
                ReviewFlag::UnsupportedTransport => "unsupported_transport",
                ReviewFlag::UnsupportedSecurity => "unsupported_security",
                ReviewFlag::UnsupportedCipher => "unsupported_cipher",
                ReviewFlag::UnsupportedOption => "unsupported_option",
                ReviewFlag::UnsafeOption => "unsafe_option",
                ReviewFlag::LegacyOption => "legacy_option",
            },
            field: None,
        })
    });
    Ok(PendingDto {
        accepted: report.entries.len(),
        rejected: report.issues.len(),
        flagged: servers()
            .filter(|(_, server)| !server.review_flags().is_empty())
            .count(),
        native_json: report
            .entries
            .iter()
            .any(|entry| matches!(entry, yonik_import::ProfileEntry::Xray(_))),
        rows: issues.chain(flags).skip(offset).take(100).collect(),
        rows_total: total,
        rows_offset: offset,
    })
}
#[derive(Serialize)]
struct SourceChangeAck {
    request_id: u64,
    id: i64,
    generation: Option<i64>,
    error: Option<&'static str>,
}

// Только DATA affordance: installed image/owner/source authority остаётся prepare.
fn native_subset_plannable(entry: &yonik_import::ProfileEntry) -> bool {
    let yonik_import::ProfileEntry::Xray(profile) = entry else {
        return false;
    };
    let Ok(intent) = yonik_engine::native_profile::ProfileIntent::from_profile(profile) else {
        return false;
    };
    yonik_linux::full_profile_plan_preflight(yonik_linux::FullProfileMode::System, &intent).is_ok()
}

#[cfg(test)]
mod full_profile_review_tests {
    #[test]
    fn native_subset_data_affordance_is_not_generic_codec_availability() {
        let raw = br#"[{"remarks":"fixture","outbounds":[{"tag":"b","protocol":"vless","settings":{"vnext":[{"address":"physical.invalid","port":8443,"users":[{"id":"00000000-0000-0000-0000-000000000001","encryption":"none"}]}]}}]}]"#;
        let report = yonik_import::import_profiles(raw.to_vec()).unwrap();
        assert!(super::native_subset_plannable(&report.entries[0]));
        let report = yonik_import::import_profiles(
            include_bytes!("../../../tests/fixtures/xray-full-profile-seven.json").to_vec(),
        )
        .unwrap();
        assert_eq!(report.entries.len(), 7);
        let plannable = report
            .entries
            .iter()
            .filter_map(|entry| {
                let yonik_import::ProfileEntry::Xray(profile) = entry else {
                    panic!("Ожидался полный профиль Xray");
                };
                super::native_subset_plannable(entry).then_some(profile.name())
            })
            .collect::<Vec<_>>();
        // FranceSS достигает независимой проверки exact image для TCP и UDP.
        assert_eq!(plannable, ["FranceSS"]);
    }
    #[test]
    fn native_catalog_row_preserves_name_and_has_no_fake_endpoint_or_selection() {
        let row = super::catalog_profile_dto(yonik_linux::CatalogProfile::Xray(
            yonik_linux::NativeSummary {
                id: 1,
                source_id: 2,
                ordinal: 0,
                name: "Auto <private>".into(),
                favorite: true,
                available: true,
                requires_reselection: false,
            },
        ));
        let json = serde_json::to_value(&row).expect("JSON row");
        assert_eq!(json["name"], "Auto <private>");
        assert_eq!(json["kind"], "xray");
        assert_eq!(json["protocol"], "xray");
        assert!(json["host"].is_null());
        assert!(json["port"].is_null());
        assert!(row.available);
        assert!(row.favorite);
        assert!(row.selectable);
    }

    #[test]
    fn review_counts_full_roots_without_emitting_sensitive_config() {
        let report = yonik_import::import_profiles(
            include_bytes!("../../../tests/fixtures/xray-full-profile-seven.json").to_vec(),
        )
        .expect("семь полных профилей");
        let dto = super::report_dto(&report, 0).expect("review DTO");
        assert_eq!(dto.accepted, 7);
        assert_eq!(dto.rejected, 0);
        assert!(dto.native_json);
        assert!(dto.rows.is_empty());
        assert_eq!(dto.rows_total, 0);
        assert!(super::report_dto(&report, 1).is_err());
        let json = serde_json::to_string(&dto).expect("JSON DTO");
        assert!(!json.contains("outbounds"));
        assert!(!json.contains("routing"));
    }
}
#[derive(Serialize)]
struct RoutingAck {
    request_id: u64,
    saved_id: Option<u64>,
    error: Option<&'static str>,
}
enum RoutingMutation {
    Put {
        rule: crate::editor::RuleInput,
        confirm_broad: bool,
        create: bool,
    },
    Order(Vec<u64>),
    Delete(u64),
    Default(String),
    Simple {
        mode: crate::editor::RoutingMode,
        lan: bool,
        ru_direct: bool,
        local_vpn: bool,
    },
}
/// Политика черновика с пресетом, разрешённая для snapshot ссылки.
/// `policy: None` фиксирует неудачу, чтобы не повторять разбор на каждом emit.
struct ResolvedPreset {
    snapshot: String,
    policy: Option<Arc<yonik_domain::Policy>>,
    /// Время неудачного разрешения: повтор не чаще `PRESET_RETRY`.
    failed_at: Option<std::time::Instant>,
}

/// Разбор пресета читает и проверяет файл до десятков МиБ, поэтому неудача
/// повторяется не на каждый emit, а не чаще этого интервала.
const PRESET_RETRY: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Serialize)]
struct Snapshot {
    startup: startup_application::View,
    presets: presets::Status,
    maintenance_available: bool,
    maintenance_ack: Option<maintenance::Ack>,
    #[serde(skip)]
    error_contexts: Contexts,
    error_generation: u64,
    helper_generation: Option<u64>,
    scheduler_generation: Option<u64>,
    routing_generation: u64,
    maintenance_generation: u64,
    logs_generation: u64,
    command_generation: u64,
    logs_channel: Option<Slot>,
    logs: logs::Page,
    routing_revision: Option<i64>,
    routing_ack: Option<RoutingAck>,
    source_change_ack: Option<SourceChangeAck>,
    routing_catalog: serde_json::Value,
    routing_diagnostics: serde_json::Value,
    routing_explanation: serde_json::Value,
    routing: crate::editor::Draft,
    /// Действующие значения простого выбора: в `routing` поля режима и LAN
    /// отсутствуют, пока пользователь их явно не выбрал.
    routing_mode: crate::editor::RoutingMode,
    routing_lan_direct: bool,
    routing_local_vpn_direct: bool,
    routing_ru_direct: bool,
    /// Ревизия маршрутизации, с которой подключена текущая сессия; `None` без
    /// сессии и для полного профиля Xray, маршрутизацию которого задаёт профиль.
    active_routing_revision: Option<i64>,
    /// `Draft::effective_fingerprint` черновика, с которым подключена сессия;
    /// живёт вместе с `active_routing_revision`.
    #[serde(skip)]
    active_routing_fingerprint: Option<u64>,
    /// Подключённая сессия исполняет не ту политику, что задаёт текущий
    /// черновик: GUI предлагает «Переподключиться». Смена ревизии без смены
    /// действующей политики (например, правка своих правил в «Всё через VPN»)
    /// переподключения не требует.
    routing_reconnect_needed: bool,
    /// Причина, по которой переподключение с текущим черновиком будет
    /// отклонено, без учёта самой активной сессии. Вычисляется только при
    /// `routing_reconnect_needed`: GUI не разрывает сессию, которую не сможет
    /// восстановить.
    reconnect_blocker: Option<BlockerDto>,
    /// Полная политика черновика с включённым пресетом для System.
    /// `Draft::policy()` пресет не разрешает (нужен store), поэтому её заранее
    /// разрешает Actor; сбрасывается при каждой замене `routing`.
    #[serde(skip)]
    routing_preset: Option<ResolvedPreset>,
    language: String,
    preferences_warning: bool,
    preferences_durability_warning: bool,
    build_id: &'static str,
    source_hwid_enabled: bool,
    source_local: bool,
    source_generation: Option<i64>,
    ready: bool,
    busy: bool,
    error: Option<&'static str>,
    source_error: Option<&'static str>,
    connection_error: Option<&'static str>,
    pending: Option<PendingDto>,
    sources: Vec<SourceDto>,
    sources_total: usize,
    sources_offset: usize,
    source_id: Option<i64>,
    source_name: Option<String>,
    refresh_source_id: Option<i64>,
    refresh_token: Option<String>,
    profiles: Vec<ProfileDto>,
    total: usize,
    offset: usize,
    revision: i64,
    system_state: &'static str,
    can_unlock: bool,
    system_recovery_pending: bool,
    /// Причина последней блокировки сети для карточки «Сеть заблокирована»;
    /// в снимок попадает только через `network_lock()`.
    #[serde(skip)]
    network_lock_reason: Option<&'static str>,
    /// Явное отключение подтвердило Stop и ждёт Unlock (ADR-018): блокировка
    /// ещё снимается, карточку «Сеть заблокирована» не показываем.
    #[serde(skip)]
    disconnecting: bool,
    /// Выход не состоялся: helper не подтвердил Stop. Следующий выход (или
    /// SIGINT/SIGTERM) завершает host без Stop и Unlock — блокировка kill
    /// switch остаётся (ADR-018). Снимается любым `stop` и концом сессии.
    quit_failed: bool,
    system_busy: bool,
    system_tun_available: bool,
    status: &'static str,
    /// Итог проверки связности активного туннеля (ADR-021); `None` без него.
    connectivity: Option<connectivity::Connectivity>,
    selected_profile: Option<i64>,
    selected_kind: Option<&'static str>,
    selected_catalog_page: Option<u64>,
    catalog_page: u64,
    selected_name: Option<String>,
    engine: EngineChoice,
    search: String,
    favorites_only: bool,
    /// Причина недоступности Connect; `can_connect == connect_blocker.is_none()`.
    connect_blocker: Option<BlockerDto>,
    can_connect: bool,
    closed: bool,
    ephemeral: bool,
    can_stop: bool,
    active_name: Option<String>,
    active_engine: Option<EngineChoice>,
    batch: BatchState,
    tcp_busy: bool,
    tcp_name: Option<String>,
    tcp_result: Option<TcpResultDto>,
    network_epoch: Option<String>,
    network_observed: bool,
    network_routes: bool,
    network_resolver: bool,
    network_manager: bool,
    tcp_invalidated: bool,
}
impl Snapshot {
    /// Разрешённая политика действующего пресета; `None`, если пресет выключен
    /// или не применяется в режиме «Всё через VPN».
    fn resolved_preset(&self) -> Option<Result<&yonik_domain::Policy>> {
        let reference = self.routing.active_preset()?;
        Some(
            self.routing_preset
                .as_ref()
                .filter(|resolved| resolved.snapshot == reference.snapshot)
                .and_then(|resolved| resolved.policy.as_deref())
                .ok_or(DesktopError("routing_storage")),
        )
    }

    /// Пресет готов для System: выключен или его политика уже разрешена.
    fn system_preset_ready(&self) -> bool {
        self.resolved_preset().is_none_or(|policy| policy.is_ok())
    }

    /// Действующие значения простого выбора для GUI.
    fn refresh_routing_view(&mut self) {
        self.routing_mode = self.routing.effective_mode();
        self.routing_lan_direct = self.routing.effective_lan();
        self.routing_local_vpn_direct = self.routing.local_vpn_direct;
        self.routing_ru_direct = self.routing.ru_direct_enabled();
    }

    /// Подключение всегда идёт через Xray (ADR-016): sing-box остаётся только
    /// в engine и helper, сохранённый выбор ядра в preferences не читается.
    fn connection_engine(&self) -> EngineChoice {
        EngineChoice::Xray
    }

    fn new(ephemeral: bool) -> Self {
        Self {
            startup: startup_application::View::default(),
            presets: presets::Status::default(),
            maintenance_available: false,
            maintenance_ack: None,
            logs: logs::Page::default(),
            routing_diagnostics: crate::editor::Draft::default().diagnostics(),
            routing_explanation: serde_json::Value::Null,
            routing: crate::editor::Draft::default(),
            routing_mode: crate::editor::Draft::default().effective_mode(),
            routing_lan_direct: crate::editor::Draft::default().effective_lan(),
            routing_local_vpn_direct: false,
            routing_ru_direct: false,
            active_routing_revision: None,
            active_routing_fingerprint: None,
            routing_reconnect_needed: false,
            reconnect_blocker: None,
            routing_preset: None,
            routing_revision: Some(0),
            error_contexts: Contexts::default(),
            error_generation: 0,
            helper_generation: None,
            scheduler_generation: None,
            routing_generation: 0,
            maintenance_generation: 0,
            logs_generation: 0,
            command_generation: 0,
            logs_channel: None,
            routing_ack: None,
            source_change_ack: None,
            routing_catalog: serde_json::json!({"items":[],"total":0,"offset":0,"incomplete":false}),
            language: "ru".into(),
            preferences_warning: false,
            preferences_durability_warning: false,
            build_id: env!("YONIK_BUILD_ID"),
            source_hwid_enabled: false,
            source_local: false,
            source_generation: None,
            ready: false,
            busy: false,
            error: None,
            source_error: None,
            connection_error: None,
            pending: None,
            sources: Vec::new(),
            sources_total: 0,
            sources_offset: 0,
            source_id: None,
            source_name: None,
            refresh_source_id: None,
            refresh_token: None,
            profiles: Vec::new(),
            total: 0,
            offset: 0,
            revision: 0,
            system_state: "Unknown",
            can_unlock: false,
            system_recovery_pending: false,
            network_lock_reason: None,
            disconnecting: false,
            quit_failed: false,
            system_busy: false,
            system_tun_available: false,
            status: "Disconnected",
            connectivity: None,
            selected_profile: None,
            selected_kind: None,
            selected_catalog_page: None,
            catalog_page: 0,
            selected_name: None,
            engine: EngineChoice::Xray,
            search: String::new(),
            favorites_only: false,
            // Снимки до Actor (старт, отказ open()) тоже соблюдают
            // `can_connect == connect_blocker.is_none()`.
            connect_blocker: Some(ConnectBlocker::Initializing.dto()),
            can_connect: false,
            closed: false,
            ephemeral,
            can_stop: false,
            active_name: None,
            active_engine: None,
            batch: BatchState::default(),
            tcp_busy: false,
            tcp_name: None,
            tcp_result: None,
            network_epoch: None,
            network_observed: false,
            network_routes: false,
            network_resolver: false,
            network_manager: false,
            tcp_invalidated: false,
        }
    }
    fn begin_command(&mut self, command: &Command) {
        self.error_contexts.clear(Slot::Error);
        self.error = None;
        if command.is_source_operation() {
            if matches!(
                command,
                Command::AddSource { .. }
                    | Command::ImportText { .. }
                    | Command::ImportFile { .. }
                    | Command::CancelLocalImport
                    | Command::ImportSource { .. }
                    | Command::SetSourceHwid { .. }
                    | Command::SelectSource { .. }
                    | Command::DeleteSource { .. }
                    | Command::Refresh
                    | Command::ApproveRefresh
                    | Command::DiscardRefresh
            ) {
                self.error_contexts
                    .clear(crate::diagnostics::context::Slot::Source);
                self.source_error = None;
            }
        } else {
            self.error_contexts
                .clear(crate::diagnostics::context::Slot::Connection);
            self.connection_error = None;
        }
    }
    fn command_error(&mut self, source: bool, error: &'static str) {
        self.error_contexts.clear(Slot::Error);
        self.error = Some(error);
        if source {
            self.error_contexts
                .clear(crate::diagnostics::context::Slot::Source);
            self.source_error = Some(error);
        } else {
            self.error_contexts
                .clear(crate::diagnostics::context::Slot::Connection);
            self.connection_error = Some(error);
        }
    }
    fn contextual_error(&mut self, source: bool, failure: ContextFailure) {
        self.command_error(source, failure.error.key());
        self.error_contexts.set(Slot::Error, failure.cause, None);
        self.error_contexts.set(
            if source {
                Slot::Source
            } else {
                Slot::Connection
            },
            failure.cause,
            None,
        );
    }
    fn source_failure(&mut self, source: bool, failure: SourceFailure, generation: u64) {
        self.command_error(source, failure.key());
        if let Some(context) = failure.context {
            let (cause, generation) = match context {
                FailureContext::Source(cause) => (cause, generation),
                FailureContext::Scheduler(cause, generation) => {
                    self.scheduler_generation = Some(generation);
                    (cause, generation)
                }
            };
            for slot in [
                Slot::Error,
                if source {
                    Slot::Source
                } else {
                    Slot::Connection
                },
            ] {
                self.error_contexts
                    .set_generation(slot, cause, Some(generation));
            }
        }
    }
    fn schedule_error(
        &mut self,
        failure: desktop_schedule::ScheduleFailure,
        generation: Option<u64>,
    ) {
        self.command_error(true, failure.key());
        self.scheduler_generation = generation;
        if let Some(cause) = failure.cause {
            self.error_contexts
                .set_generation(Slot::Error, cause, generation);
            self.error_contexts
                .set_generation(Slot::Source, cause, generation);
        }
    }
    fn schedule_replacement(
        &mut self,
        replacement: std::result::Result<DesktopSchedule, desktop_schedule::ScheduleFailure>,
        previous_generation: u64,
    ) -> Option<DesktopSchedule> {
        match replacement {
            Ok(schedule) => Some(schedule),
            Err(failure) => {
                // При отказе initialize новое поколение ещё не выделено.
                let generation = failure
                    .cause
                    .filter(|cause| cause.needs_generation())
                    .map(|_| previous_generation);
                self.schedule_error(failure, generation);
                None
            }
        }
    }
    /// Ошибка операции helper: ключ, причина диагностики и поколение операции.
    fn helper_failure(&mut self, error: ClientError, generation: u64) {
        let cause = helper_cause(error);
        self.contextual_error(
            false,
            ContextFailure {
                error: DesktopError(system_error(error)),
                cause,
            },
        );
        self.helper_generation = Some(generation);
        self.error_contexts
            .set_generation(Slot::Error, cause, Some(generation));
        self.error_contexts
            .set_generation(Slot::Connection, cause, Some(generation));
    }
    fn session_error(&mut self, cause: Cause, generation: u64) {
        self.contextual_error(false, ContextFailure::new(cause));
        self.error_contexts
            .set_generation(Slot::Error, cause, Some(generation));
        self.error_contexts
            .set_generation(Slot::Connection, cause, Some(generation));
    }
    fn clear_logs_contexts(&mut self) {
        self.error_contexts.clear(Slot::LogsRead);
        self.error_contexts.clear(Slot::LogsSave);
    }
    fn logs_key(&self) -> Option<&'static str> {
        match self.logs.status {
            "busy" => Some("busy"),
            "refused" => Some("logs_save_failed"),
            "saved_durability_unknown" => Some("logs_save_durability_unknown"),
            "cancelled" => Some("cancelled"),
            _ => None,
        }
    }
    fn set_logs_context(&mut self, slot: Slot, cause: Option<logs::Failure>) {
        self.clear_logs_contexts();
        self.logs_channel = Some(slot);
        if let (Some(cause), Ok(request_id)) = (
            cause.and_then(logs::Failure::context),
            self.logs.request_id.parse::<u64>(),
        ) {
            if request_id.to_string() == self.logs.request_id {
                self.error_contexts
                    .set_ack(slot, cause, request_id, self.logs_generation);
            }
        }
    }
    /// Сеть заблокирована, а останавливать нечего: карточка с причиной,
    /// действиями «Разблокировать сеть» и «Подключить» (ADR-018).
    fn network_lock(&self) -> Option<&'static str> {
        (self.can_unlock && !self.can_stop && !self.disconnecting)
            .then(|| self.network_lock_reason.unwrap_or(NETWORK_LOCKED))
    }
    fn emit(&self, callback: &Callback) {
        #[derive(Serialize)]
        struct View<'a> {
            #[serde(flatten)]
            snapshot: &'a Snapshot,
            network_lock: Option<&'static str>,
            /// Один статус окна и трея (ADR-021).
            display_status: connectivity::DisplayStatus,
            error_contexts: Vec<crate::diagnostics::context::ErrorContext>,
        }
        let network_lock = self.network_lock();
        let view = View {
            snapshot: self,
            network_lock,
            display_status: connectivity::DisplayStatus::resolve(
                self.ready,
                self.status,
                network_lock.is_some(),
                self.connectivity,
                self.connection_error.is_some(),
            ),
            error_contexts: [
                self.error_contexts.matching(Slot::Error, self.error, None),
                self.error_contexts
                    .matching(Slot::Connection, self.connection_error, None),
                self.error_contexts
                    .matching(Slot::Source, self.source_error, None),
                self.error_contexts.matching(
                    Slot::RoutingAck,
                    self.routing_ack.as_ref().and_then(|ack| ack.error),
                    self.routing_ack.as_ref().map(|ack| ack.request_id),
                ),
                self.error_contexts.matching(
                    Slot::MaintenanceAck,
                    self.maintenance_ack.as_ref().and_then(|ack| ack.error),
                    self.maintenance_ack.as_ref().map(|ack| ack.request_id),
                ),
                self.logs_channel
                    .filter(|slot| matches!(slot, Slot::LogsRead | Slot::LogsSave))
                    .and_then(|slot| {
                        self.error_contexts.matching(
                            slot,
                            self.logs_key(),
                            self.logs.request_id.parse::<u64>().ok(),
                        )
                    }),
            ]
            .into_iter()
            .flatten()
            .collect(),
        };
        if let Ok(json) = serde_json::to_string(&view) {
            callback(json);
        }
    }
}

#[derive(Debug)]
struct ContextFailure {
    error: DesktopError,
    cause: Cause,
}
impl ContextFailure {
    fn new(cause: Cause) -> Self {
        let context = crate::diagnostics::context::ErrorContext::new(Slot::Error, cause, None);
        Self {
            error: DesktopError(context.message_key),
            cause,
        }
    }
}

fn private_directory(path: &Path) -> std::result::Result<(PathBuf, File), ContextFailure> {
    if !path.is_absolute() {
        return Err(ContextFailure::new(Cause::DataDirectoryRelative));
    }
    match DirBuilder::new().recursive(true).mode(0o700).create(path) {
        Ok(()) => (),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(ContextFailure::new(Cause::DataDirectoryCreate)),
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| ContextFailure::new(Cause::DataDirectoryMetadata))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(ContextFailure::new(Cause::DataDirectoryType));
    }
    if metadata.uid() != rustix::process::getuid().as_raw() {
        return Err(ContextFailure::new(Cause::DataDirectoryOwner));
    }
    if metadata.mode() & 0o7777 != 0o700 {
        return Err(ContextFailure::new(Cause::DataDirectoryPermissions));
    }
    let canonical = path
        .canonicalize()
        .map_err(|_| ContextFailure::new(Cause::DataDirectoryCanonicalize))?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::DIRECTORY).bits() as i32)
        .open(&canonical)
        .map_err(|_| ContextFailure::new(Cause::DataDirectoryOpen))?;
    rustix::fs::flock(
        &directory,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    )
    .map_err(|_| ContextFailure::new(Cause::DataDirectoryLock))?;
    Ok((canonical, directory))
}

async fn open(
    config: &mut HostConfig,
) -> std::result::Result<(SubscriptionService, File, EncryptedSubscriptionRepository), ContextFailure>
{
    let path = config.data_dir.clone();
    config.startup_observer.emit(StartupPhase::DirectoryQueued);
    let observer = config.startup_observer.clone();
    let (directory, lock) = tokio::task::spawn_blocking(move || {
        observer.emit(StartupPhase::DirectoryLock);
        let result = private_directory(&path);
        observer.emit(StartupPhase::DirectoryReturned);
        result
    })
    .await
    .map_err(|_| ContextFailure::new(Cause::StorageTaskFailed))??;
    let path = directory.join("subscriptions.sqlite");
    config.startup_observer.emit(StartupPhase::Credential);
    let key = match config.ephemeral_key.take() {
        Some(key) => key,
        None => async {
            let (key, owner) =
                yonik_linux::subscription_master_key_with_owner(!path.exists()).await?;
            config.startup_custody = owner;
            Ok::<_, CredentialError>(key)
        }
        .await
        .map_err(|error| {
            ContextFailure::new(match error {
                CredentialError::Missing => Cause::KeyringMissing,
                CredentialError::Locked => Cause::KeyringLocked,
                CredentialError::Unavailable => Cause::KeyringUnavailable,
                CredentialError::Ambiguous => Cause::KeyringAmbiguous,
                CredentialError::InvalidKey => Cause::KeyringInvalidKey,
                CredentialError::Random => Cause::KeyringRandom,
                CredentialError::Timeout => Cause::KeyringTimeout,
                CredentialError::Busy => Cause::KeyringBusy,
            })
        })?,
    };
    config.startup_observer.emit(StartupPhase::RepositoryOpen);
    let repo = EncryptedSubscriptionRepository::open(path, key)
        .await
        .map_err(|error| {
            ContextFailure::new(match error {
                yonik_linux::RepositoryError::InvalidInput => Cause::RepositoryOpenInvalidInput,
                yonik_linux::RepositoryError::UnsafePath => Cause::RepositoryOpenUnsafePath,
                yonik_linux::RepositoryError::UnsupportedVersion => {
                    Cause::RepositoryOpenUnsupportedVersion
                }
                yonik_linux::RepositoryError::Corrupt => Cause::RepositoryOpenCorrupt,
                yonik_linux::RepositoryError::Storage => Cause::RepositoryOpenStorage,
                yonik_linux::RepositoryError::Conflict => Cause::RepositoryOpenConflict,
                yonik_linux::RepositoryError::NotFound => Cause::RepositoryOpenNotFound,
            })
        })?;
    config
        .startup_observer
        .emit(StartupPhase::RepositoryReturned);
    Ok((SubscriptionService::new(repo.clone()), lock, repo))
}

fn catalog_response(request_id: u64, mut page: serde_json::Value) -> serde_json::Value {
    if request_id != 0 {
        page["request_id"] = request_id.into();
    }
    page
}

#[cfg(test)]
mod catalog_correlation_tests {
    #[test]
    fn legacy_shape_and_positive_reply_identity() {
        let page = serde_json::json!({"items":[],"offset":0,"total":0,"incomplete":false});
        assert_eq!(super::catalog_response(0, page.clone()), page);
        let reply = super::catalog_response(9_007_199_254_740_991, page.clone());
        assert_eq!(reply["request_id"], 9_007_199_254_740_991_u64);
        let mut restored = reply;
        restored
            .as_object_mut()
            .expect("catalog object")
            .remove("request_id");
        assert_eq!(restored, page);
    }
    #[test]
    fn missing_id_remains_legacy_and_invalid_ids_are_rejected() {
        let legacy = r#"{"command":"routing_catalog","processes":false,"query":"","offset":0}"#;
        assert!(matches!(
            serde_json::from_str::<super::Command>(legacy),
            Ok(super::Command::RoutingCatalog { request_id: 0, .. })
        ));
        for id in [
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!("text"),
            serde_json::Value::Null,
        ] {
            let mut input: serde_json::Value = serde_json::from_str(legacy).expect("legacy JSON");
            input["request_id"] = id;
            assert!(serde_json::from_value::<super::Command>(input).is_err());
        }
    }
}

struct Actor {
    #[cfg(feature = "test-support")]
    catalog_observer: Option<yonik_linux::applications::CatalogObserver>,
    presets: Option<Arc<presets::Controller>>,
    logs_save: logs::SaveJob,
    event_log: yonik_linux::event_log::EventLog,
    routing_repository: Option<EncryptedSubscriptionRepository>,
    format4_backup: Option<PathBuf>,
    routing_revision: Option<i64>,
    preferences: Preferences,
    preferences_store: Store,
    service: Option<SubscriptionService>,
    state: Snapshot,
    callback: Callback,
    selected: Option<ResolvedProfile>,
    selected_native: Option<yonik_linux::ResolvedCatalogProfile>,
    selected_native_token: Option<yonik_linux::CatalogSelection>,
    catalog_selections: Vec<(CatalogKind, i64, yonik_linux::CatalogSelection)>,
    catalog_coordinates: Option<(i64, i64, i64, i64)>,
    /// Выбранный профиль исчез из подписки при её обновлении: вместо общего
    /// «выберите профиль» Connect называет причину. Снимается любым
    /// следующим сбросом выбора.
    selection_removed: bool,
    pending: Option<Box<PendingRefresh>>,
    network: Option<NetworkWatch>,
}
impl Actor {
    fn invalidate_preset(&mut self) {
        self.state.presets.prepared = false;
        self.state.presets.decision = None;
    }
    /// Политика, которую исполняет подключение; её же используют проверка
    /// черновика при сохранении и «Почему такой маршрут». «Всё через VPN»
    /// отправляет весь трафик в прокси, а сохранённые правила и пресет только
    /// проверяет, но не применяет и не разрешает (ADR-014).
    fn effective_policy(&self, draft: &crate::editor::Draft) -> Result<yonik_domain::Policy> {
        let base = draft.base_policy().map_err(DesktopError)?;
        if draft.effective_mode() == crate::editor::RoutingMode::All {
            return Ok(yonik_domain::Policy {
                default_action: yonik_domain::Action::Proxy,
                ..yonik_domain::Policy::default()
            });
        }
        match draft.active_preset() {
            Some(reference) if reference.snapshot == presets::BUILTIN_SNAPSHOT => {
                presets::builtin_policy(base)
                    .map_err(|error| DesktopError(presets::store_error(error)))
            }
            Some(reference) => self
                .presets
                .as_ref()
                .ok_or(DesktopError("storage"))?
                .resolve(reference, base)
                .map_err(|_| DesktopError("storage")),
            None => Ok(base),
        }
    }
    // Внешний цикл и методы Actor работают только online. Supervisor полностью
    // перехватывает dispatch между take slots и возвратом handles после join.
    fn service(&self) -> &SubscriptionService {
        self.service
            .as_ref()
            .expect("online dispatch требует service slot")
    }
    fn routing_repository(&self) -> &EncryptedSubscriptionRepository {
        self.routing_repository
            .as_ref()
            .expect("online dispatch требует repository slot")
    }

    async fn check_routing_apply(&self, command: &Command) -> Result<()> {
        let Command::RoutingApply {
            expected_revision,
            request_id,
            source_generation,
            snapshot_revision,
            selected_profile_id,
        } = command
        else {
            return Ok(());
        };
        if *request_id == 0 || *request_id > 9_007_199_254_740_991 {
            return Err(DesktopError("invalid_input"));
        }
        if self.routing_revision != Some(*expected_revision)
            || self.state.source_generation != Some(*source_generation)
            || self.state.revision != *snapshot_revision
            || self.state.selected_profile != Some(*selected_profile_id)
        {
            return Err(DesktopError("routing_stale"));
        }
        let source = self
            .state
            .source_id
            .ok_or(DesktopError("profile_required"))?;
        if self
            .service()
            .schedule_generation(source)
            .await
            .map_err(map_subscription)?
            != Some(*source_generation)
        {
            return Err(DesktopError("routing_stale"));
        }
        Ok(())
    }

    /// Черновик маршрутизации при запуске (ADR-014, ADR-017).
    ///
    /// Без строки черновика новая установка получает значения ADR-014 и сразу
    /// их сохраняет: иначе следующий запуск, когда появятся подписки, принял
    /// бы её за обновление. Установка прежней версии (есть файл настроек или
    /// источники) держит в памяти прежний черновик по умолчанию и ничего не
    /// пишет: обновление не включает RU Direct и исключения сетей VPN без
    /// согласия и не мешает откату.
    async fn restore_routing(&mut self, preferences_found: bool) {
        const STORAGE_TIMEOUT: Duration = Duration::from_secs(5);
        let stored =
            tokio::time::timeout(STORAGE_TIMEOUT, self.routing_repository().routing_draft())
                .await
                .unwrap_or(Err(yonik_linux::RepositoryError::Storage));
        let draft = match stored {
            Ok(None) => {
                // Ошибка чтения источников — тоже признак прежней установки:
                // молча менять маршрутизацию хуже, чем не включить умолчания.
                let existing = preferences_found
                    || !matches!(
                        tokio::time::timeout(STORAGE_TIMEOUT, self.routing_repository().list_ids()).await,
                        Ok(Ok(ids)) if ids.is_empty()
                    );
                if existing {
                    crate::editor::Draft::default()
                } else {
                    let draft = crate::editor::Draft::new_install(presets::BUILTIN_SNAPSHOT);
                    // Сбой записи оставляет черновик в памяти: его сохранит
                    // первое изменение маршрутизации.
                    if let Ok(Ok(revision)) = tokio::time::timeout(
                        STORAGE_TIMEOUT,
                        self.routing_repository()
                            .save_routing_draft(0, draft.json().into_bytes()),
                    )
                    .await
                    {
                        self.routing_revision = Some(revision);
                    }
                    draft
                }
            }
            Ok(Some((revision, raw))) => match std::str::from_utf8(&raw)
                .ok()
                .and_then(|s| crate::editor::Draft::parse(s).ok())
            {
                Some(draft) => {
                    self.routing_revision = Some(revision);
                    draft
                }
                None => return self.routing_storage_failed(),
            },
            Err(_) => return self.routing_storage_failed(),
        };
        self.state.routing = draft;
        self.state.routing_preset = None;
        self.refresh_routing_preset();
    }
    fn routing_storage_failed(&mut self) {
        self.routing_revision = None;
        self.state
            .error_contexts
            .clear(crate::diagnostics::context::Slot::Error);
        self.state.error = Some("routing_storage");
    }
    /// Разрешает политику с пресетом один раз на черновик, а не на каждый
    /// emit. Замена `routing` сбрасывает кеш. Неудача повторяется не чаще
    /// `PRESET_RETRY`: временно недоступный пресет не блокирует System до
    /// смены черновика, а постоянная ошибка не разбирается на каждом emit.
    fn refresh_routing_preset(&mut self) {
        let Some(snapshot) = self
            .state
            .routing
            .active_preset()
            .map(|reference| reference.snapshot.clone())
        else {
            self.state.routing_preset = None;
            return;
        };
        if self.state.routing_preset.as_ref().is_some_and(|resolved| {
            resolved.snapshot == snapshot
                && (resolved.policy.is_some()
                    || resolved
                        .failed_at
                        .is_some_and(|at| at.elapsed() < PRESET_RETRY))
        }) {
            return;
        }
        let policy = self
            .effective_policy(&self.state.routing)
            .ok()
            .map(Arc::new);
        let failed_at = policy.is_none().then(std::time::Instant::now);
        self.state.routing_preset = Some(ResolvedPreset {
            snapshot,
            policy,
            failed_at,
        });
    }

    /// Политика черновика с пресетом для helper.
    fn current_inline_policy(&self) -> Result<(yonik_linux::system_policy::InlinePolicy, i64)> {
        let revision = self
            .routing_revision
            .ok_or(DesktopError("routing_storage"))?;
        let policy = self.effective_policy(&self.state.routing)?;
        let inline = inline_policy_conversion::inline_policy(&policy)
            .map_err(|_| DesktopError("routing_rule_unsupported"))?;
        Ok((inline, revision))
    }

    async fn save_routing(
        &mut self,
        candidate: crate::editor::Draft,
        request_id: u64,
    ) -> Result<()> {
        self.invalidate_preset();
        self.effective_policy(&candidate)?;
        let expected = self
            .routing_revision
            .ok_or(DesktopError("routing_storage"))?;
        let revision = if candidate.version == 3 {
            self.routing_repository()
                .save_routing_draft_v3(
                    expected,
                    candidate.json().into_bytes(),
                    self.format4_backup.clone(),
                )
                .await
        } else if candidate.version == 2 {
            self.routing_repository()
                .save_routing_draft_v2(
                    expected,
                    candidate.json().into_bytes(),
                    self.format4_backup.clone(),
                )
                .await
        } else {
            self.routing_repository()
                .save_routing_draft(expected, candidate.json().into_bytes())
                .await
        }
        .map_err(|error| {
            self.state.error_contexts.set_ack(
                Slot::RoutingAck,
                if error == yonik_linux::RepositoryError::Conflict {
                    Cause::RoutingRepositoryConflict
                } else {
                    Cause::RoutingRepositoryFailed
                },
                request_id,
                self.state.routing_generation,
            );
            DesktopError(if error == yonik_linux::RepositoryError::Conflict {
                "routing_stale"
            } else {
                "routing_storage"
            })
        })?;
        self.routing_revision = Some(revision);
        self.state.routing_revision = Some(revision);
        self.state.routing_diagnostics = candidate.diagnostics();
        self.state.routing_explanation = serde_json::Value::Null;
        self.state.routing = candidate;
        self.state.routing_preset = None;
        self.refresh_routing_preset();
        Ok(())
    }

    async fn mutate_routing(
        &mut self,
        expected_revision: i64,
        request_id: u64,
        mutation: RoutingMutation,
    ) -> Result<()> {
        self.invalidate_preset();
        self.state.error_contexts.clear(Slot::RoutingAck);
        let mut routing_cause = None;
        let saved_id = match &mutation {
            RoutingMutation::Put { rule, .. } => Some(rule.id),
            _ => None,
        };
        let result = async {
            if request_id == 0 || request_id > 9_007_199_254_740_991 {
                routing_cause = Some(Cause::RoutingRequestIdentity);
                return Err(DesktopError("invalid_input"));
            }
            let current = self
                .routing_revision
                .ok_or(DesktopError("routing_storage"))?;
            if expected_revision != current {
                routing_cause = Some(Cause::RoutingRevisionStale);
                return Err(DesktopError("routing_stale"));
            }
            let mut candidate = self.state.routing.clone();
            match mutation {
                RoutingMutation::Put {
                    rule,
                    confirm_broad,
                    create,
                } => {
                    let exists = candidate.rules.iter().any(|r| r.id == rule.id);
                    if exists == create {
                        routing_cause = Some(Cause::RoutingRuleIdentity);
                        return Err(DesktopError("id"));
                    }
                    candidate.put(rule, confirm_broad).map_err(DesktopError)?;
                }
                RoutingMutation::Order(ids) => {
                    if ids.len() != candidate.rules.len() {
                        routing_cause = Some(Cause::RoutingRuleIdentity);
                        return Err(DesktopError("id"));
                    }
                    let mut available: std::collections::HashMap<_, _> =
                        candidate.rules.into_iter().map(|r| (r.id, r)).collect();
                    candidate.rules = ids
                        .into_iter()
                        .map(|id| available.remove(&id).ok_or(DesktopError("id")))
                        .collect::<Result<Vec<_>>>()?;
                }
                RoutingMutation::Delete(id) => {
                    let index = candidate
                        .rules
                        .iter()
                        .position(|r| r.id == id)
                        .ok_or(DesktopError("id"))?;
                    candidate.rules.remove(index);
                }
                RoutingMutation::Default(action) => candidate.default_action = action,
                RoutingMutation::Simple {
                    mode,
                    lan,
                    ru_direct,
                    local_vpn,
                } => {
                    candidate.mode = Some(mode);
                    candidate.lan_direct = Some(lan);
                    candidate.local_vpn_direct = local_vpn;
                    // Включение сохраняет уже действующий список, в том числе
                    // свой: смена другого переключателя не подменяет его
                    // встроенным. Выключение оставляет ссылку для «Расширенных».
                    match (&mut candidate.ru_direct, ru_direct) {
                        (Some(reference), true) if reference.enabled => {}
                        (reference, true) => {
                            *reference = Some(crate::editor::PresetReference {
                                snapshot: presets::BUILTIN_SNAPSHOT.to_owned(),
                                enabled: true,
                            });
                        }
                        (Some(reference), false) => reference.enabled = false,
                        (None, false) => {}
                    }
                }
            }
            self.save_routing(candidate, request_id).await
        }
        .await;
        if result
            .as_ref()
            .err()
            .is_some_and(|e| e.key() == "routing_stale")
        {
            self.state.routing_diagnostics =
                serde_json::json!({"incomplete":true,"stale":true,"warnings":[]});
            self.state.routing_explanation = serde_json::Value::Null;
        }
        let pending_context = self.state.error_contexts.matching(
            Slot::RoutingAck,
            result.as_ref().err().map(|error| error.key()),
            Some(request_id),
        );
        self.state
            .error_contexts
            .clear(crate::diagnostics::context::Slot::RoutingAck);
        self.state.routing_ack = Some(RoutingAck {
            request_id,
            saved_id: if result.is_ok() { saved_id } else { None },
            error: result.as_ref().err().map(|e| e.key()),
        });
        if let Some(cause) = routing_cause.or(pending_context.map(|context| context.reason)) {
            self.state.error_contexts.set_ack(
                Slot::RoutingAck,
                cause,
                request_id,
                self.state.routing_generation,
            );
        }
        result
    }

    fn save_preferences(&mut self, preferences: Preferences) -> Result<()> {
        let outcome = match self.preferences_store.save(&preferences) {
            Ok(outcome) => outcome,
            Err(SaveError::Conflict(current)) => {
                self.preferences = *current;
                // Старый apply receipt не подтверждает перечитанную ревизию.
                // Unknown/error не снимаются чтением без нового explicit apply.
                if self.state.startup.xdg == "applied" {
                    self.state.startup.xdg = "unchanged";
                }
                // Read refresh не переключает текущие входы подключения,
                // не перепривязывает target/owner и не повторяет запись/Connect.
                self.state.language = self.preferences.language.clone();
                self.startup_view();
                return Err(DesktopError("preferences_conflict"));
            }
            Err(SaveError::Io(error)) => {
                self.state.preferences_warning |= self.preferences_store.blocked();
                let cause = match error.kind() {
                    std::io::ErrorKind::PermissionDenied => {
                        Some(Cause::PreferencesIoPermissionDenied)
                    }
                    std::io::ErrorKind::AlreadyExists => Some(Cause::PreferencesIoAlreadyExists),
                    std::io::ErrorKind::NotFound => Some(Cause::PreferencesIoNotFound),
                    std::io::ErrorKind::InvalidInput => Some(Cause::PreferencesIoInvalidInput),
                    std::io::ErrorKind::Other => Some(Cause::PreferencesIoOther),
                    _ => None,
                };
                if let Some(cause) = cause {
                    self.state.error_contexts.set_generation(
                        Slot::Error,
                        cause,
                        Some(self.state.command_generation),
                    );
                }
                return Err(DesktopError("preferences_write"));
            }
        };
        self.state.preferences_durability_warning =
            outcome == SaveOutcome::PublishedDurabilityUnknown;
        self.preferences = preferences;
        Ok(())
    }
    async fn refresh(
        &mut self,
        generation: u64,
        scheduler_generation: u64,
        host: Arc<DesktopFetch>,
    ) -> SourceResult<RefreshTask> {
        let id = self
            .state
            .source_id
            .ok_or(DesktopError("source_required"))?;
        static NEXT_REFRESH: AtomicU64 = AtomicU64::new(1);
        let token = NEXT_REFRESH
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
                value.checked_add(1)
            })
            .map_err(|_| DesktopError("refresh_required"))?
            .to_string();
        self.pending = None;
        self.state.pending = None;
        let identity = SubscriptionIdentity {
            id,
            generation: self
                .service()
                .schedule_generation(id)
                .await
                .map_err(SourceFailure::subscription)?
                .ok_or(DesktopError("source_required"))?,
        };
        let service = self.service().clone();
        let (cancel, receiver) = watch::channel(false);
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        service
            .reserve_manual_schedule(identity, wall)
            .await
            .map_err(SourceFailure::subscription)?;
        extend_schedule_interval(&service, identity, SUBSCRIPTION_INTERVAL)
            .await
            .map_err(|failure| SourceFailure::schedule(failure, scheduler_generation))?;
        let task = tokio::spawn(async move {
            service
                .refresh_with_host(
                    identity.id,
                    Some(identity.generation),
                    host.as_ref(),
                    receiver,
                )
                .await
        });
        self.state.busy = true;
        self.state.refresh_source_id = Some(id);
        self.state.refresh_token = Some(token.clone());
        Ok((generation, cancel, task, identity, token))
    }
    fn tcp_key(&self) -> Option<TcpKey> {
        let selected = self.selected.as_ref()?;
        Some(TcpKey {
            source: selected.profile.source_id,
            profile: selected.profile.id,
            revision: selected.snapshot_revision,
        })
    }
    fn emit(&mut self) {
        self.startup_view();
        self.refresh_routing_preset();
        if self.state.presets.stopping
            && matches!(self.state.status, "Disconnected" | "NoManagedPolicy")
        {
            self.state.status = "Stopping";
            self.state.can_stop = true;
        }
        self.state.refresh_routing_view();
        let blocker = self.connect_blocker();
        self.state.connect_blocker = blocker.map(ConnectBlocker::dto);
        self.state.can_connect = blocker.is_none();
        // Отпечаток считается, только пока ревизии расходятся: обычный emit
        // подключённой сессии черновик не сериализует.
        self.state.routing_reconnect_needed = self.state.can_stop
            && self.state.active_routing_revision.is_some()
            && self.state.active_routing_revision != self.routing_revision
            && self
                .state
                .active_routing_fingerprint
                .is_some_and(|active| active != self.state.routing.effective_fingerprint());
        self.state.reconnect_blocker = if self.state.routing_reconnect_needed {
            self.blocker(true).map(ConnectBlocker::dto)
        } else {
            None
        };
        self.state.emit(&self.callback);
    }
    /// Первая причина, по которой Connect сейчас недоступен. Порядок: сначала
    /// то, что пройдёт само, затем выбор профиля и сервера, маршрутизация,
    /// чтобы пользователь не чинил правила, пока идёт импорт.
    fn connect_blocker(&self) -> Option<ConnectBlocker> {
        self.blocker(false)
    }
    /// `after_stop` — оценка для «Переподключиться»: активная сессия будет
    /// остановлена и сама Connect не блокирует, остальные причины те же.
    fn blocker(&self, after_stop: bool) -> Option<ConnectBlocker> {
        let state = &self.state;
        if !state.ready {
            return Some(ConnectBlocker::Initializing);
        }
        // Активная сессия: кнопка работает как Stop, повторный Connect — «занято».
        if (state.can_stop && !after_stop) || state.busy {
            return Some(ConnectBlocker::Busy);
        }
        if state.system_busy {
            return Some(ConnectBlocker::HelperBusy);
        }
        if state.pending.is_some() {
            return Some(ConnectBlocker::ReviewRequired);
        }
        if self.selected.is_none() {
            let Some(profile) = self.selected_native.as_ref() else {
                return Some(if self.selection_removed {
                    ConnectBlocker::ProfileRemoved
                } else {
                    ConnectBlocker::ProfileRequired
                });
            };
            if self.selected_native_token.is_none() || Some(profile.source_id) != state.source_id {
                return Some(ConnectBlocker::ProfileUnavailable);
            }
            if !native_subset_plannable(&profile.entry) {
                return Some(ConnectBlocker::FullProfileUnsupported);
            }
            // Маршрутизацию полного профиля Xray задаёт сам профиль: пресеты и
            // пользовательские правила к нему не применяются и не блокируют.
            return None;
        }
        if self
            .selected
            .as_ref()
            .is_some_and(|profile| legacy_reality_h2(&profile.server))
        {
            return Some(ConnectBlocker::ServerUnsupportedSystem);
        }
        // Черновик не прочитан при старте: Connect требует его ревизию и
        // отказал бы `routing_storage`, а остальные проверки маршрутизации
        // шли бы по черновику по умолчанию.
        if self.routing_revision.is_none() {
            return Some(ConnectBlocker::RoutingStorage);
        }
        // Базовая политика проверяется до пресета: разрешение пресета строится
        // поверх неё, и при сломанных правилах кеш пресета пуст, хотя чинить
        // нужно правила. `invalid_input` у base_policy — только битая ссылка на
        // снимок RU Direct, то есть проблема пресета.
        let policy = match state.routing.base_policy() {
            Ok(policy) => policy,
            Err("invalid_input") => return Some(ConnectBlocker::RoutingPresetUnavailable),
            Err(_) => return Some(ConnectBlocker::RoutingInvalid),
        };
        if !state.system_preset_ready() {
            return Some(ConnectBlocker::RoutingPresetUnavailable);
        }
        // «Всё через VPN» сохранённые правила не применяет и не проверяет.
        if state.routing.effective_mode() == crate::editor::RoutingMode::All {
            return None;
        }
        if let Some(rule_id) = unsupported_connect_policy(&policy) {
            return Some(ConnectBlocker::RoutingRuleUnsupported { rule_id });
        }
        // Helper отказывает в исключениях вместе с атрибуцией приложений:
        // причина называется до Prepare, а не общим `system_policy_unsupported`.
        let attribution = policy
            .user_rules
            .iter()
            .any(|rule| rule.enabled && !rule.conditions.executables.is_empty());
        (attribution && !routing_exclusions(&state.routing).is_empty())
            .then_some(ConnectBlocker::RoutingExclusionsAppRules)
    }
    async fn native_connect_preflight(
        &self,
        command: &Command,
        control: &Control,
        generation: u64,
        busy: bool,
    ) -> SourceResult<yonik_engine::native_profile::ProfileIntent> {
        if !matches!(command, Command::Connect) {
            return Err(DesktopError("invalid_input").into());
        }
        // Блокировка сети после прошлой сессии не запрещает Connect: допустимость
        // решает helper, а снять блокировку можно отдельной командой.
        if busy || self.state.can_stop || self.state.system_busy {
            return Err(DesktopError("busy").into());
        }
        if self.pending.is_some() || self.state.pending.is_some() {
            return Err(DesktopError("review_required").into());
        }
        // Полный профиль не применяет пресеты и правила маршрутизации: его
        // маршрутизацию задаёт сам профиль, поэтому они не блокируют Connect.
        // `profile_unavailable` остаётся только за расхождением выбора и
        // ревизии в `native_connect_intent`: повторный выбор не чинит ни план
        // профиля, ни отсутствующий компонент Xray.
        let intent = self.native_connect_intent(control, generation).await?;
        let mode = yonik_linux::FullProfileMode::System;
        yonik_linux::full_profile_plan_preflight(mode, &intent)
            .map_err(|_| DesktopError("full_profile_unsupported"))?;
        let binary = tokio::task::spawn_blocking(|| {
            yonik_linux::helper::TrustedRegistry::system()
                .and_then(|registry| registry.full_profile_snapshot())
        })
        .await
        .map_err(|_| DesktopError("engine_failed"))?
        .map_err(|_| DesktopError("full_profile_runtime_missing"))?;
        // Новая await boundary: source/revision/selection и generation заново.
        let intent = self.native_connect_intent(control, generation).await?;
        yonik_linux::full_profile_image_preflight(mode, &intent, &binary)
            .map_err(|_| DesktopError("full_profile_runtime_missing"))?;
        if generation != control.generation.load(Ordering::SeqCst) {
            return Err(DesktopError("cancelled").into());
        }
        Ok(intent)
    }
    fn full_profile_as_server(&self) -> bool {
        self.state.selected_kind == Some(crate::full_profile_servers::KIND)
    }

    /// Полный профиль закрыт для команд выбранного сервера. Сервером-кандидатом
    /// он только подключается: TCP-проверка, автоподключение и избранное
    /// работают со строками серверов, id которых пересекаются с id профилей.
    fn native_blocks(&self, command: &Command) -> bool {
        self.selected_native.is_some()
            && command.requires_server_selection()
            && !(self.full_profile_as_server()
                && matches!(command, Command::Connect | Command::RoutingApply { .. }))
    }

    /// Перед подключением заново читает профиль и выбирает самый быстрый сервер.
    async fn refresh_full_profile_server(
        &mut self,
        control: &Control,
        generation: u64,
    ) -> SourceResult<()> {
        if !self.full_profile_as_server() {
            return Ok(());
        }
        let fence = || {
            if generation == control.generation.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(DesktopError("cancelled"))
            }
        };
        let current = self
            .selected_native
            .as_ref()
            .ok_or(DesktopError("profile_required"))?;
        let id = self
            .state
            .selected_profile
            .ok_or(DesktopError("profile_required"))?;
        let token = self
            .selected_native_token
            .clone()
            .ok_or(DesktopError("profile_unavailable"))?;
        let profile = self
            .service()
            .select_catalog_profile(token)
            .await
            .map_err(SourceFailure::subscription)?;
        if (
            profile.source_id,
            profile.source_generation,
            profile.snapshot_generation,
            profile.snapshot_revision,
        ) != (
            current.source_id,
            current.source_generation,
            current.snapshot_generation,
            current.snapshot_revision,
        ) || Some(profile.source_id) != self.state.source_id
            || self
                .service()
                .schedule_generation(profile.source_id)
                .await
                .map_err(SourceFailure::subscription)?
                != Some(profile.source_generation)
        {
            return Err(DesktopError("profile_unavailable").into());
        }
        let name = self.state.selected_name.clone().unwrap_or_default();
        let fastest = crate::full_profile_servers::fastest(&profile, id, &name, true)
            .await
            .ok_or(DesktopError("engine_config"))?;
        fence()?;
        self.selected = Some(fastest);
        Ok(())
    }

    async fn native_connect_intent(
        &self,
        control: &Control,
        generation: u64,
    ) -> SourceResult<yonik_engine::native_profile::ProfileIntent> {
        let current = self
            .selected_native
            .as_ref()
            .ok_or(DesktopError("profile_required"))?;
        let token = self
            .selected_native_token
            .clone()
            .ok_or(DesktopError("profile_unavailable"))?;
        let fence = || {
            if generation != control.generation.load(Ordering::SeqCst) {
                Err(DesktopError("cancelled"))
            } else {
                Ok(())
            }
        };
        fence()?;
        let profile = self
            .service()
            .select_catalog_profile(token)
            .await
            .map_err(SourceFailure::subscription)?;
        fence()?;
        if (
            profile.source_id,
            profile.source_generation,
            profile.snapshot_generation,
            profile.snapshot_revision,
        ) != (
            current.source_id,
            current.source_generation,
            current.snapshot_generation,
            current.snapshot_revision,
        ) || Some(profile.source_id) != self.state.source_id
            || self
                .service()
                .schedule_generation(profile.source_id)
                .await
                .map_err(SourceFailure::subscription)?
                != Some(profile.source_generation)
        {
            return Err(DesktopError("profile_unavailable").into());
        }
        fence()?;
        match profile.entry {
            yonik_import::ProfileEntry::Xray(native) => {
                yonik_engine::native_profile::ProfileIntent::from_profile(&native)
                    .map_err(|_| DesktopError("engine_config").into())
            }
            yonik_import::ProfileEntry::Server(_) => {
                Err(DesktopError("profile_unavailable").into())
            }
        }
    }
    fn catalog_selection(
        &self,
        kind: CatalogKind,
        id: i64,
        page: u64,
    ) -> SourceResult<yonik_linux::CatalogSelection> {
        if page != self.state.catalog_page {
            return Err(DesktopError("profile_unavailable").into());
        }
        self.catalog_selections
            .iter()
            .find(|(k, i, _)| *k == kind && *i == id)
            .map(|(_, _, selection)| selection.clone())
            .ok_or_else(|| DesktopError("profile_unavailable").into())
    }
    fn clear_selection(&mut self) {
        self.selection_removed = false;
        self.selected = None;
        self.selected_native = None;
        self.selected_native_token = None;
        self.state.selected_kind = None;
        self.state.selected_catalog_page = None;
        self.invalidate_preset();
        self.state.selected_profile = None;
        self.state.selected_name = None;
        self.state.tcp_result = None;
    }
    /// Обновление подписки `source` записано: каталог перечитывается, а выбор
    /// сохраняется, пока выбранный профиль остался в подписке. Профиль ищется
    /// по устойчивой идентичности, как цель автоподключения (ADR-016), и
    /// привязывается к новому снимку. Исчезнувший профиль снимает выбор с
    /// явной причиной `profile_removed`. Выбор в другом источнике новый снимок
    /// не затрагивает.
    async fn page_keeping_selection(
        &mut self,
        target: Option<crate::startup_policy::Target>,
        source: i64,
    ) -> SourceResult<()> {
        use crate::startup_policy::ProfileKind;
        self.page().await?;
        let Some(target) = target
            .filter(|target| target.source_id == source && self.state.source_id == Some(source))
        else {
            return Ok(());
        };
        if self.selected_target().as_ref() == Some(&target) {
            return Ok(());
        }
        let found = match target.kind {
            ProfileKind::Server => match self
                .service()
                .select_profile(target.profile_id, self.state.revision)
                .await
            {
                Ok(profile)
                    if profile.profile.source_id == source
                        && profile.snapshot_revision == self.state.revision =>
                {
                    self.clear_selection();
                    self.state.selected_kind = Some("server");
                    self.state.selected_profile = Some(target.profile_id);
                    self.state.selected_name = Some(profile.profile.name.clone());
                    self.selected = Some(profile);
                    true
                }
                Ok(_)
                | Err(
                    SubscriptionError::NotFound
                    | SubscriptionError::Repository(yonik_linux::RepositoryError::NotFound),
                ) => false,
                Err(error) => return Err(SourceFailure::selection(error)),
            },
            ProfileKind::FullProfile => self.reselect_full_profile(target.profile_id).await?,
        };
        if !found {
            self.clear_selection();
            self.selection_removed = true;
        }
        Ok(())
    }
    /// Полный профиль выбирается только через страницу каталога: просматриваются
    /// все страницы без фильтров, затем восстанавливается вид пользователя.
    /// Тот же снимок при восстановлении вида выбор не сбрасывает.
    async fn reselect_full_profile(&mut self, id: i64) -> SourceResult<bool> {
        let view = (
            std::mem::take(&mut self.state.search),
            std::mem::replace(&mut self.state.favorites_only, false),
            std::mem::replace(&mut self.state.offset, 0),
        );
        let mut found = false;
        let mut result = self.page().await;
        while result.is_ok() {
            let page = self.state.catalog_page;
            if self
                .state
                .profiles
                .iter()
                .any(|row| row.kind == "xray" && row.id == id && row.selectable)
            {
                result = self.select_catalog(CatalogKind::Xray, id, page).await;
                found = result.is_ok();
                break;
            }
            let next = self.state.offset + self.state.profiles.len();
            if self.state.profiles.is_empty() || next >= self.state.total {
                break;
            }
            self.state.offset = next;
            result = self.page().await;
        }
        (
            self.state.search,
            self.state.favorites_only,
            self.state.offset,
        ) = view;
        result?;
        self.page().await?;
        Ok(found)
    }
    async fn reload(&mut self) -> SourceResult<()> {
        self.sources().await?;
        if self.state.source_id.is_none() {
            self.state.source_id = self.state.sources.first().map(|source| source.id);
            self.clear_selection();
        }
        self.page().await
    }
    async fn sources(&mut self) -> SourceResult<()> {
        let page = self
            .service()
            .sources_page(self.state.sources_offset)
            .await
            .map_err(SourceFailure::subscription)?;
        self.state.sources_total = page.total;
        self.state.sources_offset = page.offset;
        self.state.sources = page
            .sources
            .into_iter()
            .map(|source| SourceDto {
                id: source.id,
                name: source.name,
                hwid_enabled: source.hwid_enabled,
            })
            .collect();
        Ok(())
    }
    async fn page(&mut self) -> SourceResult<()> {
        self.catalog_selections.clear();
        self.state.catalog_page = self
            .state
            .catalog_page
            .checked_add(1)
            .filter(|v| *v <= 9_007_199_254_740_991)
            .ok_or(DesktopError("profile_unavailable"))?;
        self.state.source_generation = None;
        self.state.profiles.clear();
        self.state.total = 0;
        self.state.revision = 0;
        self.state.source_hwid_enabled = false;
        self.state.source_local = false;
        self.state.source_name = None;
        let Some(id) = self.state.source_id else {
            return Ok(());
        };
        self.state.source_generation = self
            .service()
            .schedule_generation(id)
            .await
            .map_err(SourceFailure::subscription)?;
        let summary = self
            .service()
            .source_summary(id)
            .await
            .map_err(SourceFailure::subscription)?;
        self.state.source_local = self
            .service()
            .source_is_local(id)
            .await
            .map_err(SourceFailure::subscription)?;
        self.state.source_hwid_enabled = summary.hwid_enabled;
        self.state.source_name = Some(summary.name);
        let page = self
            .service()
            .catalog(
                id,
                ProfileQuery {
                    search: self.state.search.clone(),
                    favorites_only: self.state.favorites_only,
                    include_unavailable: true,
                    offset: self.state.offset,
                    limit: 200,
                    ..ProfileQuery::default()
                },
            )
            .await
            .map_err(SourceFailure::subscription)?;
        let coordinates = (
            id,
            page.source_generation,
            page.snapshot_generation,
            page.snapshot_revision,
        );
        if self
            .service()
            .schedule_generation(id)
            .await
            .map_err(SourceFailure::subscription)?
            != Some(page.source_generation)
        {
            self.clear_selection();
            return Err(DesktopError("profile_unavailable").into());
        }
        if self.catalog_coordinates != Some(coordinates) {
            self.clear_selection();
        }
        self.catalog_coordinates = Some(coordinates);
        self.state.total = page.total;
        self.state.revision = page.snapshot_revision;
        for (profile, selection) in page.profiles {
            let row = catalog_profile_dto(profile);
            let kind = if row.kind == "xray" {
                CatalogKind::Xray
            } else {
                CatalogKind::Server
            };
            self.catalog_selections.push((kind, row.id, selection));
            self.state.profiles.push(row);
        }
        // Подтверждение нового snapshot всегда требует повторного выбора.
        if self
            .selected
            .as_ref()
            .is_some_and(|p| p.snapshot_revision != self.state.revision)
        {
            self.clear_selection();
        }
        Ok(())
    }
    /// Выбор профиля каталога: тот же путь у ручного выбора и автоподключения.
    async fn select_catalog(&mut self, kind: CatalogKind, id: i64, page: u64) -> SourceResult<()> {
        let selection = self.catalog_selection(kind, id, page)?;
        self.clear_selection();
        let profile = self
            .service()
            .select_catalog_profile(selection.clone())
            .await
            .map_err(SourceFailure::subscription)?;
        if Some(profile.source_id) != self.state.source_id
            || self.catalog_coordinates
                != Some((
                    profile.source_id,
                    profile.source_generation,
                    profile.snapshot_generation,
                    profile.snapshot_revision,
                ))
            || self
                .service()
                .schedule_generation(profile.source_id)
                .await
                .map_err(SourceFailure::subscription)?
                != Some(profile.source_generation)
        {
            return Err(DesktopError("profile_unavailable").into());
        }
        self.state.selected_catalog_page = Some(page);
        match &profile.entry {
            yonik_import::ProfileEntry::Xray(_) => {
                if kind != CatalogKind::Xray {
                    return Err(DesktopError("profile_unavailable").into());
                }
                self.state.selected_name = self
                    .state
                    .profiles
                    .iter()
                    .find(|row| row.id == id && row.kind == "xray")
                    .map(|row| row.name.clone());
                self.state.selected_kind = Some("xray");
                self.state.selected_profile = Some(id);
                // Профиль вне узкого плана подключается сервером-кандидатом.
                if !native_subset_plannable(&profile.entry) {
                    let name = self.state.selected_name.clone().unwrap_or_default();
                    // Только кандидаты, которые принимает системный helper;
                    // перед подключением выбор повторяется по скорости.
                    self.selected = crate::full_profile_servers::first(&profile, id, &name, true);
                    if self.selected.is_some() {
                        self.state.selected_kind = Some(crate::full_profile_servers::KIND);
                    }
                }
                self.selected_native = Some(profile);
                self.selected_native_token = Some(selection);
            }
            yonik_import::ProfileEntry::Server(_) => {
                if kind != CatalogKind::Server {
                    return Err(DesktopError("profile_unavailable").into());
                }
                let legacy = self
                    .service()
                    .select_profile(id, profile.snapshot_revision)
                    .await
                    .map_err(SourceFailure::selection)?;
                if self
                    .service()
                    .schedule_generation(profile.source_id)
                    .await
                    .map_err(SourceFailure::subscription)?
                    != Some(profile.source_generation)
                {
                    return Err(DesktopError("profile_unavailable").into());
                }
                self.state.selected_name = Some(legacy.profile.name.clone());
                self.state.selected_kind = Some("server");
                self.state.selected_profile = Some(id);
                self.selected = Some(legacy);
            }
        }
        Ok(())
    }
    async fn source_command(&mut self, command: Command) -> SourceResult<()> {
        if self.native_blocks(&command) {
            return Err(DesktopError("profile_unavailable").into());
        }
        match command {
            Command::Reload => self.reload().await,
            Command::SourcePage { offset } => {
                self.state.sources_offset = offset;
                self.sources().await
            }
            Command::AddSource {
                name,
                url,
                local_exception,
                route,
                hwid_enabled,
            } => {
                let source = SubscriptionSource::new(
                    name,
                    url,
                    local_exception,
                    match route {
                        Route::Direct => FetchRoute::Direct,
                        Route::Proxy => FetchRoute::Proxy,
                    },
                )
                .and_then(|source| source.with_hwid(hwid_enabled))
                .map_err(SourceFailure::subscription)?;
                let id = self
                    .service()
                    .add(source)
                    .await
                    .map_err(SourceFailure::subscription)?;
                self.state.source_id = Some(id);
                self.state.offset = 0;
                self.pending = None;
                self.state.pending = None;
                self.clear_selection();
                self.reload().await
            }
            Command::SourceChange {
                request_id,
                id,
                expected_generation,
                name,
                url,
                local_exception,
                route,
                hwid_enabled,
            } => {
                let source = SubscriptionSource::new(
                    name,
                    url,
                    local_exception,
                    match route {
                        Route::Direct => FetchRoute::Direct,
                        Route::Proxy => FetchRoute::Proxy,
                    },
                )
                .and_then(|source| source.with_hwid(hwid_enabled))
                .map_err(SourceFailure::subscription)?;
                let generation = self
                    .service()
                    .change_source(id, expected_generation, source)
                    .await
                    .map_err(SourceFailure::subscription)?;
                self.state.source_change_ack = Some(SourceChangeAck {
                    request_id,
                    id,
                    generation: Some(generation),
                    error: None,
                });
                if self.state.source_id == Some(id) {
                    self.clear_selection();
                    self.reload().await
                } else {
                    self.sources().await
                }
            }
            Command::RenameSource { id, name } => {
                self.service()
                    .rename_source(id, name.clone())
                    .await
                    .map_err(SourceFailure::subscription)?;
                if self.state.source_id == Some(id) {
                    self.state.source_name = Some(name);
                }
                self.sources().await
            }
            Command::DeleteSource { id } => {
                if self.state.can_stop {
                    return Err(DesktopError("source_in_use").into());
                }
                if self.pending.is_some() {
                    return Err(DesktopError("busy").into());
                }
                self.service()
                    .delete_source(id)
                    .await
                    .map_err(SourceFailure::subscription)?;
                self.state.sources_offset = 0;
                self.sources().await?;
                if self.state.source_id == Some(id) {
                    self.state.source_id = self.state.sources.first().map(|source| source.id);
                    self.state.offset = 0;
                    self.clear_selection();
                    self.page().await?;
                }
                Ok(())
            }
            Command::SetSourceHwid { enabled } => {
                let id = self
                    .state
                    .source_id
                    .ok_or(DesktopError("source_required"))?;
                self.service()
                    .set_source_hwid(id, enabled)
                    .await
                    .map_err(SourceFailure::subscription)?;
                self.pending = None;
                self.state.pending = None;
                self.clear_selection();
                self.reload().await
            }
            Command::SelectSource { id } => {
                if !self.state.sources.iter().any(|s| s.id == id) {
                    return Err(DesktopError("source_required").into());
                }
                self.state.source_id = Some(id);
                self.state.offset = 0;
                self.pending = None;
                self.state.pending = None;
                self.clear_selection();
                self.page().await
            }
            Command::ApproveRefresh => {
                let pending = self.pending.take().ok_or(DesktopError("review_required"))?;
                let identity = pending.identity();
                self.state.pending = None;
                self.service()
                    .commit(pending.approve_after_review())
                    .await
                    .map_err(SourceFailure::subscription)?;
                self.persist_refresh_completion(identity, true).await?;
                self.page_keeping_selection(self.selected_target(), identity.id)
                    .await
            }
            Command::DiscardRefresh => {
                if let Some(pending) = self.pending.as_ref() {
                    self.persist_refresh_completion(pending.identity(), true)
                        .await?;
                }
                self.pending = None;
                self.state.pending = None;
                Ok(())
            }
            Command::ReviewPage { offset } => {
                let pending = self
                    .pending
                    .as_ref()
                    .ok_or(DesktopError("review_required"))?;
                self.state.pending = Some(pending_dto(pending, offset)?);
                Ok(())
            }
            Command::Query {
                search,
                favorites_only,
                offset,
            } => {
                self.state.search = search;
                self.state.favorites_only = favorites_only;
                self.state.offset = offset;
                self.page().await
            }
            Command::SelectCatalog { kind, id, page } => self.select_catalog(kind, id, page).await,
            Command::CatalogFavorite {
                kind,
                id,
                page,
                value,
            } => {
                let selection = self.catalog_selection(kind, id, page)?;
                self.service()
                    .set_catalog_favorite(selection, value)
                    .await
                    .map_err(SourceFailure::subscription)?;
                self.page().await
            }
            Command::Favorite { id, value } => {
                self.service()
                    .set_favorite(id, value)
                    .await
                    .map_err(SourceFailure::subscription)?;
                self.page().await
            }
            Command::SelectProfile { id, revision } => {
                let profile = self
                    .service()
                    .select_profile(id, revision)
                    .await
                    .map_err(SourceFailure::selection)?;
                if Some(profile.profile.source_id) != self.state.source_id
                    || profile.snapshot_revision != self.state.revision
                {
                    return Err(DesktopError("profile_unavailable").into());
                }
                self.clear_selection();
                self.state.selected_kind = Some("server");
                self.state.selected_profile = Some(id);
                self.state.selected_name = Some(profile.profile.name.clone());
                self.selected = Some(profile);
                Ok(())
            }
            command => self.command(command).await.map_err(Into::into),
        }
    }
    async fn command(&mut self, command: Command) -> Result<()> {
        match command {
            Command::PresetActivate {
                enabled,
                builtin,
                expected_revision,
                request_id,
            } => {
                self.invalidate_preset();
                let outcome = async {
                    if request_id == 0 || request_id > 9_007_199_254_740_991 {
                        return Err(DesktopError("invalid_input"));
                    }
                    if self.routing_revision != Some(expected_revision) {
                        return Err(DesktopError("routing_stale"));
                    }
                    let mut candidate = self.state.routing.clone();
                    if enabled {
                        let snapshot = if builtin {
                            presets::BUILTIN_SNAPSHOT.to_owned()
                        } else {
                            self.presets
                                .as_ref()
                                .ok_or(DesktopError("storage"))?
                                .reference()
                                .map_err(|_| DesktopError("storage"))?
                        };
                        candidate.ru_direct =
                            Some(crate::editor::PresetReference { snapshot, enabled });
                    } else if let Some(reference) = &mut candidate.ru_direct {
                        if (reference.snapshot == presets::BUILTIN_SNAPSHOT) == builtin {
                            reference.enabled = false;
                        }
                    }
                    self.save_routing(candidate, request_id).await
                }
                .await;
                self.state.presets.ack = Some(presets::Ack {
                    request_id,
                    error: outcome.as_ref().err().map(|e| e.key()),
                });
                outcome
            }
            Command::PresetStatus
            | Command::PresetRollback { .. }
            | Command::PresetPrepare { .. } => {
                let request_id = command.preset_request_id().unwrap_or(0);
                self.invalidate_preset();
                self.state.presets.operation_error = None;
                let Some(controller) = self.presets.as_ref() else {
                    self.state.presets.operation_error = Some("storage");
                    self.state.presets.ack = Some(presets::Ack {
                        request_id,
                        error: Some("storage"),
                    });
                    return if request_id > 0 {
                        Ok(())
                    } else {
                        Err(DesktopError("storage"))
                    };
                };
                let result = match command {
                    Command::PresetRollback { .. } => controller.rollback(),
                    Command::PresetPrepare { target, .. } => {
                        let ip = target.parse::<std::net::IpAddr>();
                        let name = target.parse::<yonik_domain::DomainName>();
                        if ip.is_err() && name.is_err() {
                            self.state.presets.operation_error = Some("invalid_ip");
                            self.state.presets.ack = Some(presets::Ack {
                                request_id,
                                error: Some("invalid_ip"),
                            });
                            return if request_id > 0 {
                                Ok(())
                            } else {
                                Err(DesktopError("invalid_input"))
                            };
                        }
                        let base = self.state.routing.base_policy().map_err(DesktopError)?;
                        let policy = match &self.state.routing.ru_direct {
                            Some(reference) => controller.resolve(reference, base),
                            None => controller.prepare(base),
                        };
                        policy.map(|policy| {
                            let mut status = controller.status();
                            status.prepared = true;
                            if policy
                                .user_rules
                                .iter()
                                .chain(&policy.preset_rules)
                                .any(|rule| rule.enabled && !rule.conditions.executables.is_empty())
                            {
                                status.decision = Some("Application witness required".into());
                                return status;
                            }
                            use yonik_domain::{
                                Destination, DestinationFlow, Evaluation, EvaluationContext,
                                Resolution,
                            };
                            let destination = match (&ip, &name) {
                                (Ok(address), _) => Destination::Ip {
                                    address: *address,
                                    name: None,
                                },
                                (_, Ok(name)) => Destination::Name {
                                    name,
                                    resolution: Resolution::Missing,
                                },
                                _ => return status,
                            };
                            status.decision = Some(
                                match policy.evaluate_destination(
                                    &DestinationFlow {
                                        executable: None,
                                        destination,
                                    },
                                    &EvaluationContext::default(),
                                ) {
                                    Evaluation::Decided { decision, .. } => {
                                        format!("{:?} · {:?}", decision.action, decision.origin)
                                    }
                                    Evaluation::NeedResolution(_) => "DNS witness required".into(),
                                    Evaluation::Rejected(_) => "Evaluation rejected".into(),
                                },
                            );
                            status
                        })
                    }
                    _ => Ok(controller.status()),
                };
                match result {
                    Ok(status) => {
                        self.state.presets = status;
                        if request_id > 0 {
                            self.state.presets.ack = Some(presets::Ack {
                                request_id,
                                error: None,
                            });
                        }
                        Ok(())
                    }
                    Err(error) => {
                        self.state.presets = controller.status();
                        self.state.presets.operation_error = Some(presets::store_error(error));
                        self.state.presets.ack = Some(presets::Ack {
                            request_id,
                            error: Some(presets::store_error(error)),
                        });
                        if request_id > 0 {
                            return Ok(());
                        }
                        Err(DesktopError(match error {
                            yonik_linux::presets::Error::Busy => "busy",
                            _ => "storage",
                        }))
                    }
                }
            }

            Command::MaintenanceStart {
                request_id,
                operation,
                source,
                destination,
                revision,
            } => {
                // Supervisor допускает job; обычный dispatch сохраняет matching refusal ACK.
                let request = maintenance::Request {
                    request_id,
                    operation,
                    source,
                    destination,
                    revision,
                };
                let cause = if request.operation == maintenance::Operation::Backup
                    && request.source.is_some()
                {
                    Cause::MaintenanceAdmissionInvalidInput
                } else {
                    Cause::MaintenanceAdmissionBusy
                };
                let generation = self.state.maintenance_generation;
                maintenance_refusal(&mut self.state, request_id, cause, generation);
                Ok(())
            }
            Command::MaintenanceCancel { request_id } => {
                let generation = self.state.maintenance_generation;
                maintenance_refusal(
                    &mut self.state,
                    request_id,
                    Cause::MaintenanceAdmissionBusy,
                    generation,
                );
                Ok(())
            }
            #[cfg(feature = "test-support")]
            Command::LogsTest { reply } => {
                let _ = reply.send(self.state.ephemeral.then(|| self.event_log.clone()));
                Ok(())
            }
            Command::LogsSave {
                page_request_id,
                destination,
                request_id,
            } => {
                let status = self.logs_save.start(
                    &self.state.logs,
                    &page_request_id,
                    destination,
                    request_id.clone(),
                );
                self.state.clear_logs_contexts();
                self.state.logs = logs::Page {
                    request_id,
                    status,
                    ..Default::default()
                };
                self.state
                    .set_logs_context(Slot::LogsSave, self.logs_save.cause);
                Ok(())
            }
            Command::LogsRead {
                after,
                source,
                request_id,
            } => {
                self.state.clear_logs_contexts();
                self.state.logs = logs::Page::read(
                    &self.event_log,
                    after.parse().map_err(|_| DesktopError("invalid_input"))?,
                    source,
                    request_id,
                );
                self.state
                    .set_logs_context(Slot::LogsRead, self.state.logs.cause);
                Ok(())
            }
            Command::RoutingExplain {
                expected_revision,
                request_id,
                target,
            } => {
                let result = if self.routing_revision == Some(expected_revision) {
                    self.effective_policy(&self.state.routing)
                        .and_then(|policy| {
                            self.state
                                .routing
                                .explain_with_policy(&target, policy)
                                .map_err(DesktopError)
                        })
                } else {
                    Err(DesktopError("routing_stale"))
                };
                self.state.routing_explanation = match &result {
                    Ok(value) => {
                        serde_json::json!({"revision":expected_revision,"request_id":request_id,"result":value})
                    }
                    Err(_) => serde_json::Value::Null,
                };
                self.state
                    .error_contexts
                    .clear(crate::diagnostics::context::Slot::RoutingAck);
                self.state.routing_ack = Some(RoutingAck {
                    request_id,
                    saved_id: None,
                    error: result.as_ref().err().map(|e| e.key()),
                });
                result.map(|_| ())
            }
            Command::RoutingCatalog {
                request_id,
                processes,
                query,
                offset,
            } => {
                #[cfg(feature = "test-support")]
                let observer = self.catalog_observer.clone();
                self.state.routing_catalog = tokio::task::spawn_blocking(move || {
                    crate::editor::catalog(
                        processes,
                        &query,
                        offset,
                        #[cfg(feature = "test-support")]
                        observer,
                    )
                    .map(|page| catalog_response(request_id, page))
                })
                .await
                .map_err(|_| {
                    self.state.error_contexts.set_generation(
                        Slot::Error,
                        Cause::CatalogTaskFailed,
                        Some(self.state.command_generation),
                    );
                    DesktopError("catalog")
                })?
                .map_err(|key| {
                    if key == "catalog" {
                        self.state.error_contexts.set_generation(
                            Slot::Error,
                            Cause::CatalogQueryFailed,
                            Some(self.state.command_generation),
                        );
                    }
                    DesktopError(key)
                })?;
                Ok(())
            }
            Command::EditRouting {
                expected_revision,
                request_id,
                create,
                rule,
                confirm_broad,
            } => {
                self.mutate_routing(
                    expected_revision,
                    request_id,
                    RoutingMutation::Put {
                        rule,
                        confirm_broad,
                        create,
                    },
                )
                .await
            }
            Command::RoutingOrder {
                expected_revision,
                request_id,
                ids,
            } => {
                self.mutate_routing(expected_revision, request_id, RoutingMutation::Order(ids))
                    .await
            }
            Command::RoutingDelete {
                expected_revision,
                request_id,
                id,
            } => {
                self.mutate_routing(expected_revision, request_id, RoutingMutation::Delete(id))
                    .await
            }
            Command::RoutingSimple {
                expected_revision,
                request_id,
                mode,
                lan,
                ru_direct,
                local_vpn,
            } => {
                self.mutate_routing(
                    expected_revision,
                    request_id,
                    RoutingMutation::Simple {
                        mode,
                        lan,
                        ru_direct,
                        local_vpn,
                    },
                )
                .await
            }
            Command::RoutingDefault {
                expected_revision,
                request_id,
                action,
            } => {
                self.mutate_routing(
                    expected_revision,
                    request_id,
                    RoutingMutation::Default(action),
                )
                .await
            }
            Command::SetLanguage { language } => {
                if !matches!(language.as_str(), "ru" | "en") {
                    return Err(DesktopError("invalid_input"));
                }
                let mut preferences = self.preferences.clone();
                preferences.language = language.clone();
                self.save_preferences(preferences)?;
                self.state.language = language;
                Ok(())
            }
            _ => Err(DesktopError("invalid_input")),
        }
    }
    async fn persist_refresh_completion(
        &self,
        identity: SubscriptionIdentity,
        success: bool,
    ) -> SourceResult<()> {
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.service()
            .record_schedule_completion(identity, success, wall)
            .await
            .map_err(SourceFailure::subscription)
    }
    async fn refreshed(
        &mut self,
        identity: SubscriptionIdentity,
        result: std::result::Result<RefreshResult, SubscriptionError>,
    ) -> SourceResult<()> {
        let outcome = match result.map_err(SourceFailure::subscription) {
            Err(error) => Err(error),
            Ok(result) => match result {
                // 304 тоже записывает новую ревизию снимка с прежними профилями.
                RefreshResult::NotModified => {
                    self.page_keeping_selection(self.selected_target(), identity.id)
                        .await
                }
                RefreshResult::Pending(pending) => {
                    let summary = pending.summary();
                    if summary.needs_review() {
                        self.state.pending = Some(pending_dto(&pending, 0)?);
                        self.pending = Some(pending);
                        Ok(())
                    } else {
                        self.service()
                            .commit(
                                pending
                                    .accept_clean()
                                    .map_err(SourceFailure::subscription)?,
                            )
                            .await
                            .map_err(SourceFailure::subscription)?;
                        self.page_keeping_selection(self.selected_target(), identity.id)
                            .await
                    }
                }
            },
        };
        if self.pending.is_none() {
            self.persist_refresh_completion(identity, outcome.is_ok())
                .await?;
        }
        outcome
    }
}

// Всегда дожидается ACK/drain; проверка поколения относится только к публикации.
async fn await_current_schedule<T>(
    operation: impl std::future::Future<Output = T>,
    current: &AtomicU64,
    expected: u64,
) -> Option<T> {
    let outcome = operation.await;
    (current.load(Ordering::SeqCst) == expected).then_some(outcome)
}

fn map_subscription(error: SubscriptionError) -> DesktopError {
    DesktopError(match error {
        SubscriptionError::InvalidSource => "invalid_input",
        SubscriptionError::Fetch(FetchError::HwidRequired) => "hwid_required",
        SubscriptionError::Fetch(FetchError::HwidLimit) => "hwid_limit",
        SubscriptionError::Fetch(FetchError::HwidRejected) => "hwid_rejected",
        SubscriptionError::Fetch(FetchError::HwidRedirect) => "hwid_redirect",
        // Маршрут Proxy без работающего туннеля (ADR-016): загрузка не уходит напрямую.
        SubscriptionError::Fetch(FetchError::UnsupportedPeerVerification) => "source_requires_vpn",
        SubscriptionError::Fetch(_) => "fetch",
        SubscriptionError::Import(_) => "import",
        _ => "storage",
    })
}

fn network_matches(network: Option<NetworkSnapshot>, stamp: Option<NetworkStamp>) -> bool {
    match (network, stamp) {
        (Some(network), Some(stamp)) => network.is_current(stamp),
        (None, None) => true,
        _ => false,
    }
}

/// Смена сети инвалидирует результаты TCP-проверок. Статус системной сессии
/// ведёт helper: подключение в полёте отменяет цикл, а не этот снимок.
fn synchronize_network(state: &mut Snapshot, network: Option<NetworkSnapshot>) {
    let epoch = network.map(|network| network.stamp.to_string());
    let changed = state.network_epoch != epoch || network.is_some_and(|network| network.exhausted);
    state.network_epoch = epoch;
    state.network_observed = network.is_some_and(NetworkSnapshot::fully_observed);
    let coverage = network.map(|network| network.coverage).unwrap_or_default();
    state.network_routes = coverage.routes;
    state.network_resolver = coverage.resolver;
    state.network_manager = coverage.manager;
    if changed {
        state.tcp_invalidated |= state.tcp_result.is_some() || state.tcp_busy;
        state.tcp_result = None;
    }
}

fn apply_network_event(state: &mut Snapshot, network: Option<NetworkSnapshot>, control: &Control) {
    let changed = state.network_epoch != network.map(|network| network.stamp.to_string())
        || network.is_some_and(|network| network.exhausted);
    if changed {
        // Отменяем также CheckTcp, уже принятые UI, но ещё ожидающие в очереди.
        control.cancel_tcp();
    }
    synchronize_network(state, network);
}

async fn network_changed(network: &mut Option<NetworkWatch>) {
    match network {
        Some(watch) => {
            if watch.changed().await.is_err() {
                *network = None;
            }
        }
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod settings_tests {
    use super::{Actor, HostConfig, Snapshot, Store, open};
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        path::PathBuf,
        sync::Arc,
        time::{SystemTime, UNIX_EPOCH},
    };

    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).expect("очистка своего тестового каталога");
        }
    }

    #[test]
    fn hwid_fetch_failures_have_specific_public_codes() {
        for (error, key) in [
            (super::FetchError::HwidRequired, "hwid_required"),
            (super::FetchError::HwidLimit, "hwid_limit"),
            (super::FetchError::HwidRejected, "hwid_rejected"),
            (super::FetchError::HwidRedirect, "hwid_redirect"),
        ] {
            assert_eq!(
                super::map_subscription(super::SubscriptionError::Fetch(error)).key(),
                key
            );
        }
    }

    #[tokio::test]
    async fn delete_source_is_refused_during_session_and_startup_save_is_cas() {
        let path = std::env::temp_dir().join(format!(
            "yonik-desktop-settings-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("часы")
                .as_nanos()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("создание собственного тестового каталога");
        let directory = Directory(path);
        let mut config = HostConfig::new(directory.0.clone(), directory.0.join("engines"))
            .with_ephemeral_key([77; 32]);
        let (service, _lock, routing_repository) = open(&mut config).await.expect("тестовая БД");
        let (preferences_store, preferences, _) = Store::open(&directory.0);
        let mut actor = Actor {
            #[cfg(feature = "test-support")]
            catalog_observer: None,
            presets: crate::backend::presets::Controller::open(&config.data_dir.join("presets"))
                .ok()
                .map(Arc::new),
            event_log: yonik_linux::event_log::EventLog::new(),
            logs_save: crate::backend::logs::SaveJob::default(),
            routing_repository: Some(routing_repository),
            format4_backup: None,
            routing_revision: Some(0),
            preferences_store,
            preferences,
            service: Some(service),
            state: Snapshot::new(true),
            callback: Arc::new(|_| {}),
            selected: None,
            selected_native: None,
            selected_native_token: None,
            catalog_selections: Vec::new(),
            catalog_coordinates: None,
            selection_removed: false,
            pending: None,
            network: None,
        };
        actor.state.can_stop = true;
        for status in ["Preparing", "TunnelStarting", "Unknown"] {
            actor.state.status = status;
            let command =
                serde_json::from_str(r#"{"command":"delete_source","id":1}"#).expect("удаление");
            assert_eq!(
                actor
                    .source_command(command)
                    .await
                    .expect_err("активное ядро")
                    .key(),
                "source_in_use"
            );
            assert!(actor.state.can_stop);
            assert_eq!(actor.state.status, status);
        }
        actor.state.can_stop = false;
        actor.state.startup.xdg_root = Some(directory.0.clone());
        let control = super::Control {
            generation: std::sync::atomic::AtomicU64::new(0),
            priority: tokio::sync::watch::channel(super::Priority::default()).0,
            tcp_priority: tokio::sync::watch::channel(0).0,
            subscription_policy: tokio::sync::watch::channel(Default::default()).0,
            subscription_override: std::sync::atomic::AtomicBool::new(false),
            subscription_visible: tokio::sync::watch::channel(false).0,
            closed: (std::sync::Mutex::new(false), std::sync::Condvar::new()),
        };
        let attempt = actor.state.startup.attempt;
        actor.state.startup.xdg = "applied";
        let (mut external_store, _, _) = Store::open(&directory.0);
        let (mut external, _) = external_store
            .save_startup(0, true, false, None)
            .expect("cooperating writer");
        external.language = "en".into();
        external_store
            .save(&external)
            .expect("mixed external prefs");
        let published = fs::read(directory.0.join("preferences.json")).expect("published");
        let conflict = actor
            .startup_save("1".into(), "0".into(), (false, true), &control, 0)
            .await
            .expect_err("stale writer");
        assert_eq!(conflict.key(), "startup_conflict");
        assert_eq!(actor.state.startup.revision, "1");
        assert_eq!(actor.state.startup.xdg, "unchanged");
        assert!(actor.state.startup.autostart_into_tray && !actor.state.startup.autoconnect);
        assert_eq!(actor.preferences.language, "en");
        assert_eq!(actor.state.startup.attempt, attempt);
        assert!(actor.preferences.repository_identity.is_none());
        assert!(actor.selected.is_none());
        assert!(!actor.state.can_stop);
        assert!(!directory.0.join("autostart").exists());
        assert_eq!(
            fs::read(directory.0.join("preferences.json")).expect("no auto retry"),
            published
        );
        actor
            .startup_save("2".into(), "1".into(), (false, true), &control, 0)
            .await
            .expect("explicit retry");
        assert_eq!(actor.state.startup.revision, "2");
        assert!(!actor.state.startup.autostart_into_tray && actor.state.startup.autoconnect);
        assert_eq!(actor.state.startup.attempt, attempt);
        assert!(!actor.state.can_stop);
        actor.preferences_store.sync_directory =
            |_| Err(std::io::Error::other("инъекция dir fsync"));
        actor
            .command(
                serde_json::from_str(r#"{"command":"set_language","language":"en"}"#)
                    .expect("язык"),
            )
            .await
            .expect("опубликованное изменение применено");
        assert_eq!(actor.state.language, "en");
        assert_eq!(actor.preferences.language, "en");
        assert!(actor.state.preferences_durability_warning);
        assert_eq!(Store::open(&directory.0).1.language, "en");
        actor.state.startup.xdg_root = Some(directory.0.clone());

        actor
            .startup_save("3".into(), "2".into(), (true, true), &control, 0)
            .await
            .expect("published");
        assert_eq!(actor.state.startup.save, "durability_unknown");
        assert_eq!(actor.state.startup.xdg, "not_applied");
        assert!(!directory.0.join("autostart").exists());
        assert!(
            super::startup_application::prepare(&mut actor, &control, 0)
                .await
                .0
                .is_none()
        );
        actor
            .service
            .take()
            .expect("online service перед закрытием")
            .close()
            .await
            .expect("закрытие БД");
    }
}

#[cfg(test)]
mod error_scope_tests {
    use super::{Command, Snapshot};

    #[test]
    fn metadata_query_does_not_clear_download_error() {
        let mut state = Snapshot::new(true);
        state.command_error(true, "hwid_required");
        let command: Command = serde_json::from_str(
            r#"{"command":"query","search":"","favorites_only":false,"offset":0}"#,
        )
        .expect("query");
        state.begin_command(&command);
        assert_eq!(state.source_error, Some("hwid_required"));
    }

    #[test]
    fn session_and_source_commands_keep_independent_errors() {
        let mut state = Snapshot::new(true);
        state.command_error(true, "hwid_required");
        state.status = "TunnelStarting";
        state.command_error(false, "system_unavailable");
        assert_eq!(state.source_error, Some("hwid_required"));
        assert_eq!(state.connection_error, Some("system_unavailable"));
        state.begin_command(&Command::Refresh);
        assert_eq!(state.source_error, None);
        assert_eq!(state.connection_error, Some("system_unavailable"));
        assert_eq!(state.status, "TunnelStarting");
        state.command_error(true, "fetch");
        state.begin_command(&Command::Connect);
        assert_eq!(state.source_error, Some("fetch"));
        assert_eq!(state.connection_error, None);
    }
}

#[cfg(test)]
mod network_tests {
    use super::*;

    #[tokio::test]
    async fn network_change_invalidates_tcp_commands_already_in_queue() {
        let first = NetworkMonitor::start().expect("первый наблюдатель");
        let second = NetworkMonitor::start().expect("второй наблюдатель");
        let (priority, _) = watch::channel(Priority::default());
        let (tcp_priority, _) = watch::channel(0);
        let control = Control {
            generation: AtomicU64::new(0),
            priority,
            tcp_priority,
            subscription_policy: watch::channel(Default::default()).0,
            subscription_override: std::sync::atomic::AtomicBool::new(false),
            subscription_visible: watch::channel(false).0,
            closed: (Mutex::new(false), Condvar::new()),
        };
        let (sender, mut receiver) = mpsc::channel(1);
        sender
            .try_send(Envelope {
                generation: 0,
                tcp_generation: *control.tcp_priority.borrow(),
                command: Command::CheckTcp,
            })
            .expect("проверка уже в очереди");
        let mut state = Snapshot::new(true);
        synchronize_network(&mut state, Some(first.watch().current()));
        apply_network_event(&mut state, Some(second.watch().current()), &control);
        let queued = receiver.recv().await.expect("ожидавшая команда");
        assert_ne!(queued.tcp_generation, *control.tcp_priority.borrow());
        let generation = *control.tcp_priority.borrow();
        apply_network_event(&mut state, Some(second.watch().current()), &control);
        assert_eq!(
            generation,
            *control.tcp_priority.borrow(),
            "повтор snapshot не отменяет новую ручную команду"
        );
        first.shutdown().await;
        second.shutdown().await;
    }

    #[tokio::test]
    async fn new_network_invalidates_tcp_without_touching_session() {
        let first = NetworkMonitor::start().expect("первый наблюдатель");
        let second = NetworkMonitor::start().expect("второй наблюдатель");
        let mut state = Snapshot::new(true);
        state.network_epoch = Some(first.watch().current().stamp.to_string());
        state.status = "TunnelStarting";
        state.can_stop = true;
        state.tcp_busy = true;
        synchronize_network(&mut state, Some(second.watch().current()));
        assert!(state.tcp_invalidated);
        assert!(state.tcp_result.is_none());
        // Статус и Stop принадлежат helper: смена сети их не подменяет.
        assert_eq!(state.status, "TunnelStarting");
        assert!(state.can_stop);
        assert!(state.error.is_none());
        first.shutdown().await;
        second.shutdown().await;
    }
}
#[cfg(test)]
mod tcp_series_tests {
    use super::{TCP_SERIES_SAMPLES, TcpProbeSeriesResult, TcpProbeStatus, TcpResultDto};
    use std::time::Duration;

    #[test]
    fn cancelled_or_incomplete_series_cannot_publish_a_median() {
        let mut dto = TcpResultDto {
            source_id: 1,
            profile_id: 2,
            revision: 3,
            name: "Проверка".into(),
            host: "127.0.0.1".into(),
            port: 443,
            status: "cancelled",
            dns_ms: None,
            connect_ms: None,
            samples_ms: Vec::new(),
            samples_requested: TCP_SERIES_SAMPLES,
            selected_address: None,
            checked_at_ms: 0,
            network_epoch: None,
            network_observed: false,
        };
        for (status, count, expected) in [
            (TcpProbeStatus::Reachable, 3, Some(10)),
            (TcpProbeStatus::Cancelled, 3, None),
            (TcpProbeStatus::ConnectFailure, 1, None),
            (TcpProbeStatus::Reachable, 2, None),
        ] {
            // Поздняя отмена меняет status уже завершённой серии. Сохранённая
            // внутри неё median не должна обойти проверку при публикации DTO.
            dto.finish(TcpProbeSeriesResult {
                status,
                dns_elapsed: None,
                selected_address: Some("127.0.0.1:443".parse().expect("адрес")),
                samples: vec![Duration::from_millis(10); count],
                median: Some(Duration::from_millis(10)),
            });
            assert_eq!(dto.connect_ms, expected);
            assert_eq!(dto.samples_ms.len(), count);
        }
    }
}

/// Сохраняет настроенный интервал поверх legacy reservation/completion, не меняя
/// API ручного refresh. Retry due и новое поколение не перезаписываются.
async fn extend_schedule_interval(
    service: &SubscriptionService,
    identity: SubscriptionIdentity,
    interval: Duration,
) -> std::result::Result<(), desktop_schedule::ScheduleFailure> {
    if interval <= Duration::from_secs(86400) {
        return Ok(());
    }
    let Some(token) = service
        .schedule_metadata(identity.id)
        .await
        .map_err(desktop_schedule::ScheduleFailure::service)?
    else {
        return Err(DesktopError("storage").into());
    };
    if token.generation != identity.generation {
        return Err(DesktopError("storage").into());
    }
    let Some(state) = token
        .state
        .filter(|state| state.due_wall == state.recorded_wall.checked_add(86400))
    else {
        return Ok(());
    };
    service
        .persist_schedule(
            token,
            yonik_linux::ScheduleState {
                due_wall: state.recorded_wall.checked_add(interval.as_secs()),
                ..state
            },
        )
        .await
        .map_err(desktop_schedule::ScheduleFailure::service)
}

/// Completion старого ресурса не отменяет очередь/review нового поколения.
async fn reconcile_manual_schedule(
    scheduled: &mut DesktopSchedule,
    service: &SubscriptionService,
    identity: SubscriptionIdentity,
    clock: impl Fn() -> Duration,
    storage_failed: bool,
) -> std::result::Result<(), desktop_schedule::ScheduleFailure> {
    if service
        .schedule_generation(identity.id)
        .await
        .map_err(desktop_schedule::ScheduleFailure::service)?
        != Some(identity.generation)
    {
        return Ok(());
    }
    scheduled.cancel(identity.id, &clock).await?;
    if !storage_failed {
        extend_schedule_interval(service, identity, scheduled.interval).await?;
        scheduled.reload_id(service, identity.id, clock()).await?;
    }
    Ok(())
}

type RefreshTask = (
    u64,
    watch::Sender<bool>,
    tokio::task::JoinHandle<std::result::Result<RefreshResult, SubscriptionError>>,
    SubscriptionIdentity,
    String,
);

#[cfg(feature = "test-support")]
#[derive(Default)]
struct ScheduleTrace {
    window_origin: Option<Duration>,
    drain_id: u64,
    previous: Option<serde_json::Value>,
}
#[cfg(feature = "test-support")]
impl ScheduleTrace {
    fn emit(
        &mut self,
        config: &HostConfig,
        scheduled: &DesktopSchedule,
        tunnel: bool,
        now: Duration,
        phase: &'static str,
    ) {
        let Some((sender, overflow)) = &config.schedule_trace else {
            return;
        };
        if scheduled.window_until.is_none() {
            self.window_origin = None;
        }
        let row = serde_json::json!({"phase":phase,"window_origin_ns":self.window_origin.map(|d| d.as_nanos()),"window_deadline_ns":scheduled.window_until.map(|d|d.as_nanos()),"scheduled_generation":scheduled.generation,"tunnel":tunnel,"drain_id":self.drain_id,"fetching":scheduled.fetching});
        if self.previous.as_ref() == Some(&row) {
            return;
        }
        self.previous = Some(row.clone());
        let mut event = row;
        event["at_ns"] = serde_json::json!(now.as_nanos());
        if sender.try_send(event).is_err() {
            overflow.store(true, Ordering::Release);
        }
    }
    fn begin_drain(&mut self, config: &HostConfig) {
        match self.drain_id.checked_add(1) {
            Some(id) => self.drain_id = id,
            None => {
                if let Some((_, overflow)) = &config.schedule_trace {
                    overflow.store(true, Ordering::Release);
                }
            }
        }
    }
}

/// Загрузка подписок и списков пресета обычными сокетами GUI. При поднятом
/// системном TUN они попадают в туннель и дальше подчиняются текущим правилам
/// маршрутизации (RU Direct, исключения LAN/VPN и правила приложений могут
/// отправить запрос напрямую). Маршрут Proxy выполняется тем же прямым путём,
/// но только пока туннель работает: без него — отказ, а смена состояния туннеля
/// прерывает загрузку с той же причиной `source_requires_vpn`.
struct DesktopFetch {
    tunnel: watch::Receiver<bool>,
    #[cfg(feature = "test-support")]
    test_fetch: Option<Arc<yonik_linux::FetchHost>>,
}
impl DesktopFetch {
    fn new(tunnel: &watch::Sender<bool>) -> Arc<Self> {
        Self::subscription(
            tunnel,
            #[cfg(feature = "test-support")]
            None,
        )
    }
    fn subscription(
        tunnel: &watch::Sender<bool>,
        #[cfg(feature = "test-support")] test_fetch: Option<Arc<yonik_linux::FetchHost>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            tunnel: tunnel.subscribe(),
            #[cfg(feature = "test-support")]
            test_fetch,
        })
    }
}
impl yonik_linux::SubscriptionFetch for DesktopFetch {
    fn fetch<'a>(
        &'a self,
        source: &'a yonik_linux::Source,
        route: FetchRoute,
        validators: Option<&'a yonik_linux::FetchValidators>,
        cancel: watch::Receiver<bool>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = std::result::Result<yonik_linux::FetchResponse, FetchError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let mut tunnel = self.tunnel.clone();
            // Тот же отказ, что у FetchHost без прокси-пути: desktop показывает его
            // как `source_requires_vpn`.
            if route == FetchRoute::Proxy && !*tunnel.borrow_and_update() {
                return Err(FetchError::UnsupportedPeerVerification);
            }
            #[cfg(feature = "test-support")]
            let owned;
            #[cfg(feature = "test-support")]
            let host = match &self.test_fetch {
                Some(host) => host.as_ref(),
                None => {
                    owned = yonik_linux::FetchHost::new(FETCH_TIMEOUT)?;
                    &owned
                }
            };
            #[cfg(not(feature = "test-support"))]
            let host = &yonik_linux::FetchHost::new(FETCH_TIMEOUT)?;
            let request = host.fetch(source, FetchRoute::Direct, validators, cancel);
            if route == FetchRoute::Direct {
                return request.await;
            }
            // Отзыв туннеля (Stop, ошибка State, RecoveryRequired и др.) — та же
            // причина, что и отказ до запроса: пользователь видит, что нужен VPN.
            // Отмена самой загрузки идёт через `cancel` и остаётся `Cancelled`.
            tokio::select! {
                biased;
                _ = tunnel.changed() => Err(FetchError::UnsupportedPeerVerification),
                result = request => result,
            }
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct TcpKey {
    source: i64,
    profile: i64,
    revision: i64,
}
#[derive(Clone, Serialize)]
struct TcpResultDto {
    source_id: i64,
    profile_id: i64,
    revision: i64,
    name: String,
    host: String,
    port: u16,
    status: &'static str,
    dns_ms: Option<u64>,
    connect_ms: Option<u64>,
    samples_ms: Vec<u64>,
    samples_requested: usize,
    selected_address: Option<String>,
    checked_at_ms: u64,
    network_epoch: Option<String>,
    network_observed: bool,
}
impl TcpResultDto {
    fn key(&self) -> TcpKey {
        TcpKey {
            source: self.source_id,
            profile: self.profile_id,
            revision: self.revision,
        }
    }
    fn finish(&mut self, result: TcpProbeSeriesResult) {
        self.status = match result.status {
            TcpProbeStatus::Reachable => "reachable",
            TcpProbeStatus::NotApplicable => "not_applicable",
            TcpProbeStatus::ResolverUnavailable => "resolver_unavailable",
            TcpProbeStatus::DnsFailure => "dns_failed",
            TcpProbeStatus::ConnectFailure => "connect_failed",
            TcpProbeStatus::DnsTimeout => "dns_timeout",
            TcpProbeStatus::ConnectTimeout => "connect_timeout",
            TcpProbeStatus::Cancelled => "cancelled",
        };
        let millis = |duration: Duration| duration.as_millis().min(u64::MAX as u128) as u64;
        self.dns_ms = result.dns_elapsed.map(millis);
        self.connect_ms = if result.status == TcpProbeStatus::Reachable
            && result.samples.len() == TCP_SERIES_SAMPLES
        {
            result.median.map(millis)
        } else {
            None
        };
        self.samples_ms = result.samples.into_iter().map(millis).collect();
        self.selected_address = result.selected_address.map(|address| address.to_string());
        self.checked_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(millis)
            .unwrap_or_default();
    }
}
struct TcpRunning {
    generation: u64,
    tcp_generation: u64,
    network_stamp: Option<NetworkStamp>,
    result: TcpResultDto,
    cancel: watch::Sender<bool>,
    task: tokio::task::JoinHandle<std::result::Result<TcpProbeSeriesResult, HostError>>,
}

impl maintenance::AdmissionError {
    pub fn context(self) -> crate::diagnostics::context::Cause {
        use crate::diagnostics::context::Cause;
        match self {
            Self::Busy => Cause::MaintenanceAdmissionBusy,
            Self::Revision => Cause::MaintenanceAdmissionRevision,
            Self::Identity => Cause::MaintenanceAdmissionIdentity,
            Self::InvalidInput => Cause::MaintenanceAdmissionInvalidInput,
        }
    }
}

fn accept_maintenance_owner(
    state: &mut Snapshot,
    scheduled: &mut DesktopSchedule,
    owner: DesktopSchedule,
) {
    state.scheduler_generation = Some(owner.generation);
    *scheduled = owner;
}

fn maintenance_refusal(state: &mut Snapshot, request_id: u64, cause: Cause, generation: u64) {
    let context = crate::diagnostics::context::ErrorContext::new(
        Slot::MaintenanceAck,
        cause,
        Some(request_id),
    );
    state.maintenance_generation = generation;
    state
        .error_contexts
        .set_ack(Slot::MaintenanceAck, cause, request_id, generation);
    state.maintenance_ack = Some(maintenance::Ack {
        request_id,
        phase: maintenance::Phase::Failed,
        error: Some(context.message_key),
    });
}

fn reject_unavailable_command(
    state: &mut Snapshot,
    command: &Command,
    error: &'static str,
    cause: Cause,
    generation: u64,
) {
    if let Command::StartupPreferencesSet { request_id, .. } = command {
        state.startup.request_id = Some(request_id.clone());
        state.startup.save = "error";
        state.startup.error = Some(error);
    }

    state.maintenance_available = false;
    if let Some(request_id) = command.preset_request_id() {
        state.presets.ack = Some(presets::Ack {
            request_id,
            error: Some(error),
        });
    }
    if let Command::SourceChange { request_id, id, .. } = command {
        state.source_change_ack = Some(SourceChangeAck {
            request_id: *request_id,
            id: *id,
            generation: None,
            error: Some(error),
        });
    }
    if let Command::MaintenanceStart { request_id, .. }
    | Command::MaintenanceCancel { request_id } = command
    {
        maintenance_refusal(state, *request_id, cause, generation);
    }
    if let Some(request_id) = command.routing_request_id() {
        state
            .error_contexts
            .clear(crate::diagnostics::context::Slot::RoutingAck);
        state.routing_ack = Some(RoutingAck {
            request_id,
            saved_id: None,
            error: Some(error),
        });
    }
    if let Command::LogsRead { request_id, .. } | Command::LogsSave { request_id, .. } = command {
        state.clear_logs_contexts();
        state.logs = logs::Page {
            request_id: request_id.clone(),
            status: if error == "busy" { "busy" } else { "error" },
            ..Default::default()
        };
    }
    #[cfg(feature = "test-support")]
    if let Command::LogsTest { reply } = command {
        let _sent = reply.send(None);
    }
    state.command_error(false, error);
    if matches!(
        command,
        Command::MaintenanceStart { .. } | Command::MaintenanceCancel { .. }
    ) {
        state
            .error_contexts
            .set_generation(Slot::Error, cause, Some(generation));
        state
            .error_contexts
            .set_generation(Slot::Connection, cause, Some(generation));
    }
}

async fn wait_startup_shutdown(
    state: &mut Snapshot,
    commands: &mut mpsc::Receiver<Envelope>,
    priority: &mut watch::Receiver<Priority>,
    callback: &Callback,
) {
    let mut commands_open = true;
    while !priority.borrow_and_update().shutdown {
        tokio::select! {
            changed = priority.changed() => if changed.is_err() { break; },
            command = commands.recv(), if commands_open => {
                if let Some(command) = command {
                    reject_unavailable_command(state, &command.command, "startup", Cause::MaintenanceAdmissionUnsupported, command.generation);
                    state.emit(callback);
                } else { commands_open = false; }
            }
        }
    }
}

async fn run(
    mut config: HostConfig,
    mut commands: mpsc::Receiver<Envelope>,
    mut priority: watch::Receiver<Priority>,
    control: Arc<Control>,
    callback: Callback,
    #[cfg(any(test, feature = "test-support"))] disk_fixture: Option<DiskTestInput>,
) {
    // Host generation начинается с default Priority. Даже Stop до worker закрывает startup.
    let startup_generation = Priority::default().generation;
    let mut state = Snapshot::new(config.ephemeral_key.is_some());
    state.startup.start_hidden = config.start_hidden;
    state.busy = true;
    state.emit(&callback);
    config
        .startup_observer
        .emit(StartupPhase::SignalRegistration);
    // Обработчики регистрируются до любого spawn ядра.
    let signals = match (
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()),
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()),
    ) {
        (Ok(mut interrupt), Ok(mut terminate)) => {
            let control = control.clone();
            Some(tokio::spawn(async move {
                // Каждый сигнал — выход. Если первый не завершил приложение
                // (Unlock не подтверждён), следующий SIGINT/SIGTERM завершает
                // его без нового Unlock: блокировка остаётся (ADR-018).
                loop {
                    let received = tokio::select! {
                        signal = interrupt.recv() => signal,
                        signal = terminate.recv() => signal,
                    };
                    if received.is_none() {
                        break;
                    }
                    control.interrupt(true, false);
                }
            }))
        }
        _ => {
            // Без обработчиков завершения не разрешаем запуск дочернего ядра.
            state.busy = false;
            state.contextual_error(false, ContextFailure::new(Cause::SignalsUnavailable));
            state.emit(&callback);
            wait_startup_shutdown(&mut state, &mut commands, &mut priority, &callback).await;
            state.closed = true;
            state.emit(&callback);
            control.closed();
            return;
        }
    };
    let opened = open(&mut config).await;
    state.busy = false;
    let (service, _lock, routing_repository) = match opened {
        Ok(opened) => opened,
        Err(error) => {
            state.contextual_error(false, error);
            state.emit(&callback);
            wait_startup_shutdown(&mut state, &mut commands, &mut priority, &callback).await;
            state.closed = true;
            state.emit(&callback);
            control.closed();
            if let Some(task) = signals {
                task.abort();
            }
            return;
        }
    };
    config.startup_observer.emit(StartupPhase::Preferences);
    let (preferences_store, preferences, warning) = Store::open(&config.data_dir);
    let preferences_found = preferences_store.found_on_open();
    state.language = preferences.language.clone();
    state.preferences_warning = warning;
    state.maintenance_available = true;
    state.ready = true;
    config
        .startup_observer
        .emit(StartupPhase::NetworkInitialization);
    let network_monitor = NetworkMonitor::start().ok();
    config.startup_observer.emit(StartupPhase::NetworkReturned);
    let mut network = network_monitor.as_ref().map(NetworkMonitor::watch);
    synchronize_network(&mut state, network.as_ref().map(NetworkWatch::current));
    #[cfg(test)]
    let tunnel_fixture = disk_fixture
        .as_ref()
        .and_then(|fixture| fixture.tunnel.clone());
    #[cfg(any(test, feature = "test-support"))]
    let (event_log, disk_log) = disk_fixture
        .map(|fixture| fixture.sink)
        .unwrap_or_else(|| yonik_linux::event_log::EventLog::with_disk(config.data_dir.clone()));
    #[cfg(not(any(test, feature = "test-support")))]
    let (event_log, disk_log) =
        yonik_linux::event_log::EventLog::with_disk(config.data_dir.clone());
    let mut actor = Actor {
        #[cfg(feature = "test-support")]
        catalog_observer: config.catalog_observer.clone(),
        presets: crate::backend::presets::Controller::open(&config.data_dir.join("presets"))
            .ok()
            .map(Arc::new),
        event_log,
        logs_save: crate::backend::logs::SaveJob::default(),
        routing_repository: Some(routing_repository),
        format4_backup: None,
        routing_revision: Some(0),
        preferences_store,
        preferences,
        service: Some(service),
        state,
        callback,
        selected: None,
        selected_native: None,
        selected_native_token: None,
        catalog_selections: Vec::new(),
        catalog_coordinates: None,
        selection_removed: false,
        pending: None,
        network: network.clone(),
    };
    if let Some(controller) = &actor.presets {
        actor.state.presets = controller.status();
    }
    actor.restore_routing(preferences_found).await;
    actor.state.startup.custody = config.startup_custody.take();
    actor.state.startup.xdg_root = config.startup_xdg_root.clone();
    actor.state.startup.owner = tokio::time::timeout(
        Duration::from_secs(5),
        actor.routing_repository().database_identity(),
    )
    .await
    .ok()
    .and_then(|result| result.ok())
    .and_then(|id| crate::startup_identity::Identity::capture(&config.data_dir, id).ok());
    actor.state.routing_diagnostics = actor.state.routing.diagnostics();
    actor.state.routing_revision = actor.routing_revision;
    match tokio::time::timeout(Duration::from_secs(5), actor.reload()).await {
        Ok(Ok(())) => (),
        Ok(Err(error)) => {
            actor.state.startup.initialization_failed = true;
            actor.state.command_error(true, error.key());
        }
        Err(_) => {
            actor.state.startup.initialization_failed = true;
            actor.state.startup.error = Some("startup_timeout");
        }
    }
    // До ответа helper (State запуска или автоподключение) состояние сети
    // неизвестно: «Отключено» было бы непроверенным утверждением (T18R-1).
    actor.state.system_state = "Unknown";
    actor.state.status = "Unknown";
    actor.emit();
    let (mut startup_command, mut system_session) =
        startup_application::prepare(&mut actor, &control, startup_generation).await;
    actor.emit();
    let mut system_flight: Option<Flight> = None;
    let mut system_stop = false;
    let mut system_active = false;
    // ADR-018: явные «Отключить» и выход, а также отмена подключения
    // действием пользователя (смена сервера, источника, маршрутизации) ждут
    // результата своего Stop и при оставшейся блокировке kill switch затем
    // выполняют Unlock. Автоматические остановки (смена сети, ревизии
    // подписки) блокировку сохраняют.
    let mut disconnect_requested = false;
    let mut disconnect_unlock = false;
    // `stop` с `reconnect: true` держит блокировку до нового подключения, и
    // `routing_apply` («Переподключиться») в этом окне допускается.
    let mut reconnect_requested = false;
    let mut reconnect_hold = false;
    // Поколение последней прочитанной приоритетной команды: несостоявшийся
    // выход снимает sticky shutdown только у неё.
    let mut priority_seen = Priority::default().generation;
    // ADR-018: блокировка, оставшаяся от прошлого запуска (сбой Unlock при
    // выходе, аварийное завершение GUI, потеря controller), видна сразу —
    // read-only State при запуске. Сверка считается выполненной, когда ответ
    // helper получил State запуска или любая операция, дошедшая до helper
    // (например, автоподключение). Пока её нет, State запуска повторяется:
    // после `stop`, отменившего его, и после автоподключения, не дошедшего
    // до helper (блокировка, отказ preflight, отмена).
    let mut startup_state_pending = true;
    if startup_command.is_none() {
        system_flight = Some(start_startup_probe(
            &mut actor,
            &mut system_session,
            control.generation.load(Ordering::SeqCst),
        ));
    }
    let mut system_poll = tokio::time::interval(Duration::from_secs(2));
    let mut refreshing: Option<RefreshTask> = None;
    type LocalTask = (
        String,
        watch::Sender<bool>,
        tokio::task::JoinHandle<
            std::result::Result<
                yonik_import::ProfileImportReport,
                crate::local_import::PrepareError,
            >,
        >,
    );
    let mut local_task: Option<LocalTask> = None;
    let mut local_pending: Option<(String, yonik_import::ProfileImportReport)> = None;
    let mut batch_running: Option<BatchRunning> = None;
    let mut tcp_running: Option<TcpRunning> = None;
    let mut preset_job: Option<presets::Job> = None;
    let mut tcp_priority = control.tcp_priority.subscribe();
    let mut quitting = false;
    let (system_policy_sender, mut system_policy) = watch::channel(Default::default());
    let (provider_stop, provider_cancel) = Cancellation::new();
    let provider_enabled = config.system_subscription_policy;
    let provider = async move {
        if provider_enabled {
            yonik_linux::system_subscription_policy_until(system_policy_sender, provider_cancel)
                .await
        } else {
            std::future::pending().await
        }
    };
    let mut provider = Box::pin(provider);
    let mut subscription_policy = control.subscription_policy.subscribe();
    let mut subscription_visible = control.subscription_visible.subscribe();
    let origin = tokio::time::Instant::now();
    #[cfg(feature = "test-support")]
    let owner = match config.scheduler_owner_seed {
        Some(seed) => {
            DesktopSchedule::from_owner_counter(&std::sync::atomic::AtomicU64::new(seed), 20_000)
        }
        None => match config.scheduler_capacity {
            Some(capacity) => DesktopSchedule::bounded(capacity),
            None => DesktopSchedule::new(),
        },
    };
    #[cfg(not(feature = "test-support"))]
    let owner = DesktopSchedule::new();
    let mut scheduled = match owner {
        Ok(owner) => owner,
        Err(error) => {
            actor.state.schedule_error(error, None);
            actor.state.ready = false;
            actor.state.connect_blocker = actor.connect_blocker().map(ConnectBlocker::dto);
            actor.state.can_connect = false;
            actor.state.closed = actor
                .service
                .take()
                .expect("online service перед закрытием")
                .close()
                .await
                .is_ok();
            actor.state.emit(&actor.callback);
            control.closed();
            return;
        }
    };
    scheduled.policy = *subscription_policy.borrow_and_update();
    scheduled.visible = *subscription_visible.borrow_and_update();
    let mut schedule_loaded = false;
    if let Err(error) = scheduled.load(actor.service(), origin.elapsed()).await {
        actor
            .state
            .schedule_error(error, Some(scheduled.generation));
        actor.emit();
    } else {
        schedule_loaded = true;
    }
    // Работает ли системный туннель: разрешает загрузку источников с маршрутом
    // Proxy и отзывает её при Stop или смене состояния helper.
    let (tunnel, _) = watch::channel(false);
    #[cfg(test)]
    if let Some(fixture) = &tunnel_fixture {
        // Тот же канал, который снимает production priority-ветка Stop.
        tunnel.send_replace(true);
        let fetch = DesktopFetch::new(&tunnel);
        let _observed = fixture.observer.send((tunnel.subscribe(), fetch));
    }
    let mut maintenance_controller = maintenance::Controller::default();
    // Проверка связности идёт, только пока туннель работает (ADR-021).
    let mut connectivity = connectivity::Monitor::new(config.connectivity_probe.clone());
    #[cfg(feature = "test-support")]
    let mut schedule_trace = ScheduleTrace::default();
    loop {
        #[cfg(feature = "test-support")]
        schedule_trace.emit(
            &config,
            &scheduled,
            *tunnel.borrow(),
            origin.elapsed(),
            "state",
        );
        // Обслуживание заменяет планировщик новым экземпляром: фон включается
        // на каждом проходе, а не однажды при создании.
        scheduled.background_enabled = config.background_updates;
        #[cfg(not(feature = "test-support"))]
        let interval = SUBSCRIPTION_INTERVAL;
        #[cfg(feature = "test-support")]
        let interval = config.scheduler_interval.unwrap_or(SUBSCRIPTION_INTERVAL);
        if let Err(error) = scheduled.set_interval(interval) {
            actor
                .state
                .schedule_error(error, Some(scheduled.generation));
        }
        let now = origin.elapsed();
        let policy = scheduled.policy();
        if scheduled.window_until.is_some_and(|until| now >= until)
            || (scheduled.window_until.is_some()
                && (!scheduled.background_enabled
                    || !policy.online
                    || policy.metered
                    || policy.battery_saver))
        {
            #[cfg(feature = "test-support")]
            {
                schedule_trace.begin_drain(&config);
                schedule_trace.emit(
                    &config,
                    &scheduled,
                    *tunnel.borrow(),
                    origin.elapsed(),
                    "window_drain_begin",
                );
            }
            let closed = scheduled.close_window(actor.service(), now).await;
            #[cfg(feature = "test-support")]
            schedule_trace.emit(
                &config,
                &scheduled,
                *tunnel.borrow(),
                origin.elapsed(),
                if closed.is_ok() {
                    "window_closed"
                } else {
                    "window_close_failed"
                },
            );
            if let Err(error) = closed {
                actor
                    .state
                    .schedule_error(error, Some(scheduled.generation));
            }
        }
        if let Some(observer) = &config.schedule_observer {
            observer(scheduled.policy(), schedule_loaded);
        }
        let tunnel_up = system_active && actor.state.system_state == "TunnelStarting";
        // Без helper fixture сохраняет туннель до приоритетного Stop.
        #[cfg(test)]
        let tunnel_up = tunnel_up || (tunnel_fixture.is_some() && *tunnel.borrow());
        if tunnel.send_if_modified(|current| std::mem::replace(current, tunnel_up) != tunnel_up) {
            #[cfg(feature = "test-support")]
            schedule_trace.emit(
                &config,
                &scheduled,
                tunnel_up,
                origin.elapsed(),
                "tunnel_changed",
            );
        }
        if connectivity.set_active(tunnel_up && !quitting) {
            actor.state.connectivity = connectivity.view();
            actor.emit();
        }
        let allowed = !quitting
            && local_task.is_none()
            && local_pending.is_none()
            && refreshing.is_none()
            && actor.pending.is_none()
            && scheduled.review.is_none();
        let work_deadline = if allowed { scheduled.deadline() } else { None };
        let deadline = work_deadline
            .into_iter()
            .chain(scheduled.window_until)
            .min();

        tokio::select! {
            biased;
            changed = priority.changed() => {
                startup_command = None;
                if actor.state.startup.attempt == "dispatched" { actor.state.startup.attempt = "cancelled"; }
                if let Some((_, cancel, task)) = local_task.take() { cancel.send_replace(true); let _ = task.await; actor.state.busy = false; }
                if local_pending.take().is_some() { actor.state.pending = None; }

                let action = *priority.borrow_and_update();
                priority_seen = action.generation;
                // Read-only State запуска уступает Stop и выходу без остановки сессии.
                cancel_startup_probe(&mut system_flight);
                if changed.is_err() { quitting = true; }
                // Повторный выход после несостоявшегося (helper не подтвердил
                // Stop) завершает host без Stop и Unlock: блокировка kill switch
                // остаётся, как после потери controller (ADR-018). Любой `stop`
                // возвращает обычный выход.
                let abandon = (action.shutdown || quitting) && actor.state.quit_failed;
                if !abandon { actor.state.quit_failed = false; }
                // Явное отключение уже идёт (Stop или Unlock после «Отключить» или
                // выхода): повторный выход (крестик без трея, кнопка настроек,
                // SIGTERM) или `stop` присоединяется к нему. Отмена и новый Stop
                // заново начинали бы 30-секундный дедлайн при зависшем helper, и
                // выход откладывался бы с каждым нажатием (T20).
                let joins_disconnect = !abandon && !action.keep_lock && system_flight.as_ref().is_some_and(|flight| {
                    (flight.stopping && disconnect_requested) || (flight.unlocking && flight.disconnecting)
                });
                if abandon {
                    if let Some(flight) = &mut system_flight { flight.cancel.send_replace(true); }
                } else if joins_disconnect {
                    // Результат текущего поколения: не stale, Stop не перезапускается.
                    if let Some(flight) = &mut system_flight { flight.generation = control.generation.load(Ordering::SeqCst); }
                } else if system_active || system_flight.is_some() {
                    system_stop |= system_active || system_flight.as_ref().is_some_and(|flight| flight.mutating);
                    // Приоритетный канал получают только Stop и Shutdown пользователя:
                    // явное отключение снимает блокировку, переподключение её держит.
                    disconnect_requested = !action.keep_lock && (disconnect_requested || system_stop);
                    reconnect_requested = action.keep_lock && system_stop;
                    actor.state.system_busy = true;
                    actor.state.system_state = "Unknown";
                    actor.state.status = stop_status(disconnect_requested && system_stop);
                    if let Some(flight) = &mut system_flight { flight.background = false; flight.cancel.send_replace(true); }
                }
                if let Some(job) = &preset_job { actor.state.presets.stopping = true; job.stop(); }
                tunnel.send_replace(false);
                // Отключение прерывает проверку связности сразу, до ответа Stop.
                connectivity.set_active(false);
                actor.state.connectivity = None;
                // Выход в окне «Переподключиться»: нового подключения не будет, и
                // выход — явное отключение, снимающее и эту блокировку (ADR-018).
                // Сбой Unlock обрабатывается как при выходе с сессией.
                if action.shutdown && reconnect_hold && !system_active && !system_stop && !abandon {
                    disconnect_unlock = true;
                    actor.state.system_busy = true;
                    actor.state.status = stop_status(true);
                    actor.state.disconnecting = true;
                }
                if !action.keep_lock { reconnect_hold = false; }
                quitting |= action.shutdown;
                // Сначала все сигналы отмены, затем любые await: spawned TCP не должен
                // получить polling сети во время ожидания scheduler acknowledgement.
                if let Some((_, cancel, _, _, _)) = refreshing.as_ref() { cancel.send_replace(true); }
                if let Some(batch) = batch_running.as_mut() { batch.stop(); actor.state.batch.cancelled = true; actor.emit(); }
                if let Some(tcp) = tcp_running.as_ref() { tcp.cancel.send_replace(true); }
                #[cfg(feature = "test-support")]
                { schedule_trace.begin_drain(&config); schedule_trace.emit(&config, &scheduled, false, origin.elapsed(), "stop_drain_begin"); }
                let shutdown = scheduled.shutdown(origin.elapsed()).await;
                #[cfg(feature = "test-support")]
                schedule_trace.emit(&config, &scheduled, false, origin.elapsed(), if shutdown.is_ok() { "stop_drain_complete" } else { "stop_drain_failed" });
                if let Err(error) = shutdown { actor.state.schedule_error(error, Some(scheduled.generation)); }
                scheduled.fetching = false; scheduled.review = None; scheduled.deferred = None;
                if !quitting { resume_schedule(&mut actor, &mut scheduled, origin).await; }
                actor.state.error_contexts.clear(crate::diagnostics::context::Slot::Connection); actor.state.connection_error = None;
                actor.pending = None; actor.state.pending = None;
                if let Some((_, cancel, _, _, _)) = refreshing.as_ref() { cancel.send_replace(true); }
                if let Some(batch) = batch_running.as_mut() { batch.stop(); actor.state.batch.cancelled = true; actor.emit(); }
                if let Some(tcp) = tcp_running.as_ref() { tcp.cancel.send_replace(true); }
                actor.emit();
            }
            result = async { match system_flight.as_mut() {
                Some(flight) => (&mut flight.task).await,
                None => std::future::pending().await,
            } } => {
                if let Some(probe) = system_flight.take_if(|flight| flight.startup_probe) {
                    startup_state_pending = false;
                    system_poll.reset();
                    system_active = record_startup_probe(&mut actor.state, &mut system_session, result, probe.generation);
                    actor.state.can_stop = system_active || system_stop;
                    actor.emit();
                } else if let Some(flight) = system_flight.take() {
                    // После долгого State recovery-действия получают окно до следующего poll.
                    system_poll.reset();
                    if flight.unlocking { actor.state.disconnecting = false; }
                    if let Some(request_id) = flight.request_id {
                        actor.state.routing_ack = Some(RoutingAck { request_id, saved_id: None, error: Some("cancelled") });
                    }
                    let stale = (flight.connecting && system_stop) || flight.generation != control.generation.load(Ordering::SeqCst)
                        || (flight.connecting && (flight.revision != system_revision(&actor) || flight.source_generation != actor.state.source_generation || flight.routing_revision.is_some_and(|revision| actor.routing_revision != Some(revision))));
                    match result {
                        Ok((session, result)) => {
                            actor.state.system_tun_available = session.as_ref().is_some_and(SystemSession::system_tun_available);
                            // Без сессии Flight не дошёл до helper: Prepare не отправлялся.
                            let reached_helper = session.is_some();
                            if reached_helper { startup_state_pending = false; }
                            system_session = session;
                            if !stale {
                                if let Some(request_id) = flight.request_id {
                                    actor.state.routing_ack = Some(RoutingAck { request_id, saved_id: None, error: result.as_ref().err().map(|e| system_error(*e)) });
                                }
                            }
                            if stale && flight.connecting && !reached_helper {
                                // Отменённое подключение не получило клиента шины: Prepare не
                                // отправлялся, а до него сессии не было (Connect требует
                                // `!can_stop`). Stop без helper оставил бы «возможно
                                // активную» сессию, которую нельзя остановить.
                                system_active = false;
                                system_stop = false;
                                actor.state.system_state = "Unknown";
                                actor.state.status = "Disconnected";
                            } else if stale {
                                system_stop |= flight.mutating || system_active;
                                actor.state.system_state = "Unknown";
                                actor.state.status = stop_status(disconnect_requested && system_stop);
                            } else {
                                let was_active = system_active;
                                let unlocked = matches!(result, Ok(SystemState::NoManagedPolicy));
                                if flight.connecting || (flight.mutating && !flight.unlocking && result.is_err()) { system_active = flight_may_be_active(flight.connecting, reached_helper, &result); }
                                let mut retained_after_stop = false;
                                if flight.stopping {
                                    system_active = !matches!(result, Ok(SystemState::NoManagedPolicy | SystemState::VerifiedRules | SystemState::RecoveryRequired));
                                    system_stop = false;
                                    retained_after_stop = stop_retained_block(&result);
                                    // ADR-018: Unlock только после подтверждённого Stop явного
                                    // отключения; неудачный Stop оставляет «Отключить» доступным.
                                    disconnect_unlock = disconnect_requested && retained_after_stop;
                                    disconnect_requested = false;
                                    reconnect_hold = reconnect_requested && retained_after_stop;
                                    reconnect_requested = false;
                                }
                                match result {
                                    Ok(state) => {
                                        match state {
                                            SystemState::NoManagedPolicy => system_active = false,
                                            SystemState::TunnelStarting | SystemState::Unknown => system_active = true,
                                            // После State остаётся публичная блокировка, а worker
                                            // и ресурсы сессии уже завершены самим helper.
                                            SystemState::RecoveryRequired if !flight.mutating => {
                                                // Непредвиденный обрыв (worker, сеть, helper, сон):
                                                // kill switch держит блокировку, Unlock не выполняется.
                                                if was_active { actor.state.network_lock_reason = Some(NETWORK_LOCK_CONNECTION_LOST); }
                                                system_active = false;
                                            }
                                            _ => {}
                                        }
                                        record_system(&mut actor.state, state);
                                        if flight.connecting && matches!(state, SystemState::TunnelStarting | SystemState::VerifiedRules) {
                                            actor.state.network_lock_reason = None;
                                            if let Some(target) = flight.autoconnect_target.clone() { actor.remember_autoconnect_target(target); }
                                        }
                                        if disconnect_unlock {
                                            // Блокировку снимает следующий Unlock: это ещё отключение.
                                            actor.state.status = "Stopping";
                                            actor.state.disconnecting = true;
                                        } else if retained_after_stop {
                                            // Переподключение держит блокировку до нового Connect;
                                            // автоматическая остановка (подключение отменено сменой
                                            // сети или ревизии подписки) — как обрыв.
                                            actor.state.network_lock_reason = Some(if reconnect_hold { NETWORK_LOCKED } else { NETWORK_LOCK_CONNECTION_LOST });
                                        }
                                    },
                                    Err(error) => {
                                        record_system(&mut actor.state, SystemState::Unknown);
                                        // Состояние helper неизвестно, но это подключение сеть не меняло.
                                        if flight.connecting && !reached_helper { actor.state.status = "Disconnected"; }
                                        actor.state.helper_failure(error, flight.generation);
                                    }
                                }
                                if flight.unlocking && !unlocked {
                                    // Не «Отключено»: сеть заблокирована, доступны
                                    // «Разблокировать сеть» и «Подключить» (ADR-018).
                                    actor.state.network_lock_reason = Some(NETWORK_UNLOCK_FAILED);
                                    // Выход не скрывает оставшуюся блокировку: приложение
                                    // остаётся открытым с карточкой, повторный выход её сохраняет.
                                    // Приложение снова работает как обычно: следующий `stop` —
                                    // не выход, планировщик подписок возобновлён.
                                    if quitting && flight.disconnecting && !system_active {
                                        quitting = false;
                                        control.rearm_shutdown(priority_seen);
                                        resume_schedule(&mut actor, &mut scheduled, origin).await;
                                    }
                                }
                            }
                        }
                        Err(_) => { record_system(&mut actor.state, SystemState::Unknown); system_active = true; }
                    }
                    actor.state.system_busy = disconnect_unlock;
                    actor.state.can_stop = system_active || system_stop;
                    // Сессии больше нет: выход снова обычный.
                    if !actor.state.can_stop { actor.state.quit_failed = false; }
                    if !actor.state.can_stop { actor.state.active_name = None; actor.state.active_engine = None; actor.state.active_routing_revision = None; actor.state.active_routing_fingerprint = None; }
                    actor.emit();
                }
            }
            // Опрос нужен, только пока сессия может быть активна: после Stop или
            // NoManagedPolicy состояние helper меняют лишь действия пользователя
            // (ADR-008). Фоновый State не занимает helper для UI: при активной
            // сессии Connect и так закрыт, а `system_busy` мигал бы каждые 2 с.
            _ = system_poll.tick(), if system_active && system_flight.is_none() && system_session.is_some() && !quitting => {
                if system_session.as_ref().is_some_and(|session| session.snapshot() == SystemState::Unknown) {
                    record_system(&mut actor.state, SystemState::Unknown); actor.emit();
                }
                let generation = control.generation.load(Ordering::SeqCst);
                let mut flight = Flight::start(system_session.take(), Operation::State, system_revision(&actor), generation, actor.event_log.clone());
                flight.background = true;
                system_flight = Some(flight);
            }
            _ = &mut provider => {},
            changed = system_policy.changed(), if provider_enabled => {
                if changed.is_ok() && !control.subscription_override.load(Ordering::Acquire) {
                    scheduled.policy = *system_policy.borrow_and_update();
                }
            }
            _ = subscription_policy.changed() => {
                scheduled.policy = *subscription_policy.borrow_and_update();
            }
            _ = subscription_visible.changed() => {
                scheduled.visible = *subscription_visible.borrow_and_update();
            }
            event = async {
                if let Some(event) = scheduled.deferred.take() { return Ok(Some(event)); }
                scheduled.runtime.next_event(|| origin.elapsed()).await
            }, if scheduled.fetching || scheduled.deferred.is_some() => {
                scheduled.fetching = false;
                match event {
                    Ok(Some(yonik_linux::SubscriptionScheduleEvent::Review { id })) => {
                        scheduled.review = Some(id);
                        // Плановое обновление идёт в фоне и выбор пользователя не
                        // трогает: отчёт хранится в `scheduled.review`, а не в
                        // просматриваемом источнике. Источник отчёта показывается,
                        // только если окно открыто и сервер не выбран.
                        if scheduled.visible && actor.selected_target().is_none() && actor.state.source_id != Some(id) {
                            actor.state.source_id = Some(id);
                            actor.state.offset = 0;
                            actor.clear_selection();
                        }
                        if let Err(error) = actor.reload().await { actor.state.command_error(true, error.key()); }
                        if let Some(pending) = scheduled.runtime.review(id) {
                            match pending_dto(pending, 0) {
                                Ok(dto) => actor.state.pending = Some(dto),
                                Err(error) => actor.state.command_error(true, error.key()),
                            }
                        }
                    }
                    // 304 записал новую ревизию снимка: просматриваемый каталог
                    // перечитывается сразу, выбор привязывается к ней же.
                    Ok(Some(yonik_linux::SubscriptionScheduleEvent::NotModified { id })) if actor.state.source_id == Some(id) => {
                        let target = actor.selected_target();
                        if let Err(error) = actor.page_keeping_selection(target, id).await { actor.state.command_error(true, error.key()); }
                    }
                    Ok(Some(yonik_linux::SubscriptionScheduleEvent::Failed { error, .. })) => actor.state.schedule_error(desktop_schedule::ScheduleFailure::service(error), Some(scheduled.generation)),
                    Ok(_) => {},
                    Err(error) => actor.state.schedule_error(desktop_schedule::ScheduleFailure::runtime(error), Some(scheduled.generation)),
                }
                actor.emit();
            }
            _ = async {
                match deadline {
                    Some(due) => tokio::time::sleep_until(origin + due).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                // На границе окна сначала closing ACK в начале следующей итерации.
                if scheduled.window_until.is_none_or(|until| origin.elapsed() < until) {
                    let host = DesktopFetch::subscription(&tunnel, #[cfg(feature = "test-support")] config.test_subscription_fetch.clone());
                    let window_now = origin.elapsed();
                    #[cfg(feature = "test-support")]
                    let was_closed = scheduled.window_until.is_none();
                    scheduled.open_window(window_now);
                    #[cfg(feature = "test-support")]
                    {
                        if was_closed && scheduled.window_until.is_some() { schedule_trace.window_origin = Some(window_now); }
                        schedule_trace.emit(&config, &scheduled, *tunnel.borrow(), origin.elapsed(), "dispatch");
                    }
                    let policy = scheduled.policy();
                    match scheduled.runtime.dispatch(origin.elapsed(), policy, actor.service(), host) {
                        Ok(()) => scheduled.fetching = true,
                        Err(error) => actor.state.schedule_error(desktop_schedule::ScheduleFailure::runtime(error), Some(scheduled.generation)),
                    }
                }
            }
            online = connectivity.next() => {
                if connectivity.finish(online) {
                    actor.state.connectivity = connectivity.view();
                    actor.emit();
                }
            }
            changed = tcp_priority.changed() => {
                let _ = changed;
                tcp_priority.borrow_and_update();
                if let Some(batch) = batch_running.as_mut() { batch.stop(); actor.state.batch.cancelled = true; actor.emit(); }
                if let Some(tcp) = tcp_running.as_ref() { tcp.cancel.send_replace(true); }
            }
            _ = network_changed(&mut network) => {
                actor.state.system_tun_available = false;
                // После отправки Apply сеть меняет сам helper; итог подключения
                // он сверяет сам, а активную сессию дальше проверяет опрос State.
                if let Some(flight) = system_flight.as_ref().filter(|f| f.cancels_on_network_change()) {
                    flight.cancel.send_replace(true);
                    system_stop = true;
                }
                let current = network.as_ref().map(NetworkWatch::current);
                actor.network = network.clone();
                apply_network_event(&mut actor.state, current, &control);
                // Проверка связности могла застать прежнюю сеть: повторяется.
                connectivity.restart();
                if let Some(batch) = batch_running.as_mut() { batch.stop(); }
                actor.state.batch.invalidate();
                if let Some(tcp) = tcp_running.as_ref() {
                    if !network_matches(current, tcp.network_stamp) { tcp.cancel.send_replace(true); }
                }
                actor.emit();
            }
            result = async { batch_running.as_mut().expect("guard").next().await }, if batch_running.is_some() => {
                match result {
                    BatchPoll::Event(result) => {
                if let Some(result) = result {
                    let valid = batch_running.as_ref().is_some_and(|batch|
                        batch.generation == control.generation.load(Ordering::SeqCst)
                        && batch.tcp_generation == *control.tcp_priority.borrow()
                        && network_matches(network.as_ref().map(NetworkWatch::current), batch.stamp)
                        && actor.state.batch.source_id == actor.state.source_id
                        && actor.state.batch.revision == actor.state.revision);
                    if !valid {
                        let stale = batch_running.as_ref().is_some_and(|batch|
                            !network_matches(network.as_ref().map(NetworkWatch::current), batch.stamp)
                            || actor.state.batch.source_id != actor.state.source_id
                            || actor.state.batch.revision != actor.state.revision);
                        if let Some(batch) = batch_running.as_mut() { batch.stop(); }
                        if stale { actor.state.batch.invalidate(); }
                        else { actor.state.batch.cancelled = true; }
                        actor.emit(); continue;
                    }
                    match result {
                        BatchEvent::Prepared { total } => { actor.state.batch.total = total; actor.emit(); }
                        BatchEvent::Result(row) => {
                            actor.state.batch.accept(row);
                            if actor.state.batch.completed % 32 == 0 { actor.emit(); }
                        }
                    }
                } else if let Some(batch) = batch_running.as_mut() { batch.output_closed = true; }
                    }
                    BatchPoll::Finished(result) => {
                // Producer завершён, включая ACK CPU prepare. Дочитываем bounded очередь.
                let mut batch = batch_running.take().expect("guard");
                let valid = !*batch.cancel.borrow() && !quitting
                    && batch.generation == control.generation.load(Ordering::SeqCst)
                    && batch.tcp_generation == *control.tcp_priority.borrow()
                    && network_matches(network.as_ref().map(NetworkWatch::current),batch.stamp)
                    && actor.state.batch.source_id == actor.state.source_id
                    && actor.state.batch.revision == actor.state.revision;
                if valid {
                    while let Ok(event) = batch.receiver.try_recv() {
                        match event {
                            BatchEvent::Prepared { total } => actor.state.batch.total = total,
                            BatchEvent::Result(row) => actor.state.batch.accept(row),
                        }
                    }
                    match result { Ok(Err(error)) => actor.state.command_error(false,error.key()), Err(_) => actor.state.command_error(false,"tcp_failed"), _ => {} }
                }
                actor.state.batch.busy = false;
                actor.emit();
                    }
                }
            }
            result = async { (&mut tcp_running.as_mut().expect("guard").task).await }, if tcp_running.is_some() => {
                let mut tcp = tcp_running.take().expect("guard");
                actor.state.tcp_busy = false;
                actor.state.tcp_name = None;
                if actor.tcp_key() == Some(tcp.result.key()) && !quitting
                    && network_matches(network.as_ref().map(NetworkWatch::current), tcp.network_stamp) {
                    match result {
                        Ok(Ok(mut result)) => {
                            if tcp.generation != control.generation.load(Ordering::SeqCst)
                                || tcp.tcp_generation != *control.tcp_priority.borrow() {
                                result.status = TcpProbeStatus::Cancelled;
                                result.samples.clear();
                                result.median = None;
                                result.selected_address = None;
                            }
                            tcp.result.finish(result); actor.state.tcp_result = Some(tcp.result);
                        }
                        _ => { actor.state.tcp_result = None; actor.state.command_error(false, "tcp_failed"); }
                    }
                }
                actor.emit();
            }
            result = async { (&mut local_task.as_mut().expect("guard").2).await }, if local_task.is_some() => {
                let (name, cancel, _) = local_task.take().expect("guard");
                actor.state.busy = false;
                if !*cancel.borrow() && !quitting {
                    match result {
                        Ok(Ok(report)) => {
                            match report_dto(&report, 0) {
                                Ok(dto) => { actor.state.pending = Some(dto); local_pending = Some((name, report)); }
                                Err(error) => actor.state.command_error(true, error.key()),
                            }
                        }
                        _ => actor.state.command_error(true, "invalid_input"),
                    }
                }
                actor.emit();
            }
            result = async { (&mut refreshing.as_mut().expect("guard").2).await }, if refreshing.is_some() => {
                let (generation, cancel, _, identity, _) = refreshing.take().expect("guard");
                actor.state.busy = false;
                actor.state.refresh_source_id = None;
                actor.state.refresh_token = None;
                if generation == control.generation.load(Ordering::SeqCst) && !quitting { actor.state.error_contexts.clear(crate::diagnostics::context::Slot::Source); actor.state.source_error = None; }
                if generation == control.generation.load(Ordering::SeqCst) && !quitting && !*cancel.borrow() {
                    let outcome = match result { Ok(result) => actor.refreshed(identity, result).await, Err(_) => Err(DesktopError("fetch").into()) };
                    if generation != control.generation.load(Ordering::SeqCst) { continue; }
                    let storage_failed = matches!(&outcome, Err(error) if error.key() == "storage");
                    if let Err(error) = outcome { actor.state.command_generation = generation; actor.state.source_failure(true, error, generation); }
                    let Some(reconciled) = await_current_schedule(reconcile_manual_schedule(&mut scheduled, actor.service(), identity, || origin.elapsed(), storage_failed), &control.generation, generation).await else { continue; };
                    if let Err(error) = reconciled { actor.state.schedule_error(error, Some(scheduled.generation)); }
                }
                actor.emit();
            }
            ack = async { match preset_job.as_mut() {
                Some(job) => job.complete().await,
                None => std::future::pending().await,
            } } => {
                preset_job = None;
                if actor.state.status == "Stopping" && system_flight.is_none() {
                    actor.state.status = actor.state.system_state;
                    actor.state.can_stop = system_active || system_stop;
                }
                if let Some(controller) = &actor.presets {
                    actor.state.presets = controller.status();
                }
                actor.state.presets.ack = Some(ack);
                actor.emit();
            }
            completion = actor.logs_save.complete(), if actor.logs_save.active() => {
                if let Some((request_id, status)) = completion {
                    if actor.state.logs.request_id == request_id && actor.state.logs.status == "saving" {
                        actor.state.clear_logs_contexts(); actor.state.logs = logs::Page { request_id, status, ..Default::default() };
                        actor.state.set_logs_context(Slot::LogsSave, actor.logs_save.cause);
                        actor.emit();
                    }
                }
            }
            command = async { if let Some(envelope) = startup_command.take() { Some((envelope, true)) } else { commands.recv().await.map(|envelope| (envelope, false)) } }, if !quitting => {
                let Some((envelope, from_startup)) = command else { control.interrupt(true, false); continue; };
                if from_startup {
                    let validation = tokio::time::timeout(Duration::from_secs(5), actor.startup_revalidate(&control, envelope.generation)).await;
                    if !matches!(validation, Ok(Ok(()))) {
                        actor.state.startup.block(match validation { Ok(Err(error)) => error.key(), _ => "startup_timeout" });
                        // Автоподключение не сверило State: вместо него State запуска.
                        if startup_state_pending && system_flight.is_none() && !system_active {
                            system_flight = Some(start_startup_probe(&mut actor, &mut system_session, control.generation.load(Ordering::SeqCst)));
                        }
                        actor.emit(); continue;
                    }
                    actor.state.startup.attempt = "attempted";
                }
                if envelope.generation != control.generation.load(Ordering::SeqCst) {
                    if let Command::StartupPreferencesSet { request_id, .. } = &envelope.command {
                        actor.state.startup.request_id = Some(request_id.clone()); actor.state.startup.save = "error"; actor.state.startup.error = Some("cancelled"); actor.emit();
                    }
                    if let Some(request_id) = envelope.command.preset_request_id() {
                        actor.state.presets.ack = Some(presets::Ack { request_id, error: Some("cancelled") });
                        actor.emit();
                    }
                    if let Command::SourceChange { request_id, id, .. } = &envelope.command {
                        actor.state.source_change_ack = Some(SourceChangeAck { request_id: *request_id, id: *id, generation: None, error: Some("cancelled") });
                        actor.emit();
                    }
                    if let Command::MaintenanceStart { request_id, .. } | Command::MaintenanceCancel { request_id } = &envelope.command {
                        maintenance_refusal(&mut actor.state, *request_id, Cause::MaintenanceAdmissionStale, envelope.generation);
                        actor.emit();
                    }
                    if let Some(request_id) = envelope.command.routing_request_id() {
                        actor.state.error_contexts.clear(crate::diagnostics::context::Slot::RoutingAck); actor.state.routing_ack = Some(RoutingAck { request_id, saved_id: None, error: Some("cancelled") });
                        actor.emit();
                    }
                    if let Command::LogsRead { request_id, .. } | Command::LogsSave { request_id, .. } = envelope.command {
                        actor.state.clear_logs_contexts(); actor.state.logs = logs::Page { request_id, status: "cancelled", ..Default::default() };
                        actor.emit();
                    }
                    continue;
                }
                if let Command::MaintenanceStart { request_id, operation, source, destination, revision } = &envelope.command {
                    let request = maintenance::Request { request_id: *request_id, operation: *operation, source: source.clone(), destination: destination.clone(), revision: *revision };
                    let live = config.data_dir.join("subscriptions.sqlite");
                    if local_task.is_some() || !actor.state.maintenance_available || preset_job.is_some() || system_active || system_flight_busy(&system_flight) || batch_running.is_some() || tcp_running.is_some() || refreshing.is_some() || scheduled.fetching || scheduled.deferred.is_some() || actor.pending.is_some() || scheduled.review.is_some() || actor.logs_save.active() {
                        let cause = if actor.state.maintenance_available { Cause::MaintenanceAdmissionBusy } else { Cause::MaintenanceAdmissionUnavailable }; maintenance_refusal(&mut actor.state, request.request_id, cause, envelope.generation);
                        actor.emit(); continue;
                    }
                    if let Err(error) = maintenance_controller.begin_typed(&request, &live, actor.state.revision) {
                        maintenance_refusal(&mut actor.state, request.request_id, error.context(), envelope.generation);
                        actor.emit(); continue;
                    }
                    let Some(service) = actor.service.take() else { maintenance_controller.drained(request.request_id, Err("busy")); maintenance_refusal(&mut actor.state, request.request_id, Cause::MaintenanceAdmissionUnavailable, envelope.generation); actor.emit(); continue; };
                    let Some(repository) = actor.routing_repository.take() else { actor.service = Some(service); maintenance_controller.drained(request.request_id, Err("busy")); maintenance_refusal(&mut actor.state, request.request_id, Cause::MaintenanceAdmissionUnavailable, envelope.generation); actor.emit(); continue; };
                    let replacement = match DesktopSchedule::new() { Ok(schedule) => schedule, Err(_) => { actor.service = Some(service); actor.routing_repository = Some(repository); maintenance_controller.drained(request.request_id, Err("startup")); maintenance_refusal(&mut actor.state, request.request_id, Cause::MaintenanceAdmissionSchedulerUnavailable, envelope.generation); actor.emit(); continue; } };
                    let owner = std::mem::replace(&mut scheduled, replacement);
                    let request_id = request.request_id;
                    let cancellation = yonik_linux::MaintenanceControl::default();
                    let backup_destination = (request.operation == maintenance::Operation::Backup).then(|| request.destination.clone());
                    let mut job = tokio::spawn(maintenance_job::run(service, repository, owner, refreshing.take(), request, cancellation.clone(), origin.elapsed()));
                    actor.state.ready = false;
                    actor.state.busy = true;
                    actor.state.error_contexts.clear(crate::diagnostics::context::Slot::MaintenanceAck); actor.state.maintenance_ack = Some(maintenance::Ack { request_id, phase: maintenance::Phase::Draining, error: None });
                    actor.emit();
                    let outcome = loop {
                        tokio::select! {
                            biased;
                            changed = priority.changed() => {
                                if changed.is_err() { quitting = true; }
                                let action = *priority.borrow_and_update();
                                quitting |= action.shutdown;
                                cancellation.cancel();
                                if local_pending.take().is_some() { actor.state.pending = None; }
                                maintenance_controller.cancel(request_id);
                                actor.state.error_contexts.clear(crate::diagnostics::context::Slot::MaintenanceAck); actor.state.maintenance_ack = maintenance_controller.ack().cloned();
                                actor.emit();
                            }
                            result = &mut job => break result,
                            command = commands.recv(), if !quitting => {
                                let Some(command) = command else { quitting = true; cancellation.cancel(); continue; };
                                match &command.command {
                                    Command::MaintenanceCancel { request_id: id } if *id == request_id => {
                                        cancellation.cancel();
                                        maintenance_controller.cancel(request_id);
                                        actor.state.error_contexts.clear(crate::diagnostics::context::Slot::MaintenanceAck); actor.state.maintenance_ack = maintenance_controller.ack().cloned();
                                    }
                                    Command::MaintenanceStart { request_id: id, .. } if *id == request_id => {
                                        actor.state.error_contexts.clear(crate::diagnostics::context::Slot::MaintenanceAck); actor.state.maintenance_ack = maintenance_controller.ack().cloned();
                                    }
                                    Command::MaintenanceStart { request_id: id, .. } | Command::MaintenanceCancel { request_id: id } => {
                                        maintenance_refusal(&mut actor.state, *id, Cause::MaintenanceAdmissionDraining, command.generation);
                                    }
                                    _ => reject_unavailable_command(&mut actor.state, &command.command, "busy", Cause::MaintenanceAdmissionReopenUnavailable, command.generation),
                                }
                                actor.emit();
                            }
                        }
                    };
                    let outcome = maintenance_job::joined(outcome);
                    let job_context = outcome.cause.map(maintenance_job::Failure::context);
                    let job_drained = outcome.drained;
                    let result = outcome.result;
                    if let Some((service, repository, owner)) = outcome.handles {
                        actor.service = Some(service); actor.routing_repository = Some(repository); accept_maintenance_owner(&mut actor.state, &mut scheduled, owner);
                    }
                    if result.is_ok() { actor.format4_backup = backup_destination; }
                    let online = actor.service.is_some() && actor.routing_repository.is_some();

                    // Completion принадлежит единственному join handle этого request;
                    // внешние callbacks не могут завершить следующую generation.
                    if job_drained { maintenance_controller.drained(request_id, result); }
                    actor.state.error_contexts.clear(crate::diagnostics::context::Slot::MaintenanceAck); actor.state.maintenance_ack = Some(maintenance::Ack { request_id, phase: if result.is_ok() { maintenance::Phase::Complete } else { maintenance::Phase::Failed }, error: result.err() });
                    actor.state.maintenance_generation = envelope.generation;
                    if let Some(cause) = job_context { actor.state.error_contexts.set_ack(Slot::MaintenanceAck, cause, request_id, envelope.generation); }
                    actor.state.ready = online && !quitting;
                    actor.state.maintenance_available = online && !quitting;
                    actor.state.busy = false;
                    actor.emit();
                    if !online {
                        // Неизвестный drain не разрешает Closed и освобождение lock.
                        // Reopen failure с подтверждённым drain ждёт явный Shutdown.
                        let mut commands_open = true;
                        while !quitting || !job_drained {
                            tokio::select! {
                                changed = priority.changed() => {
                                    quitting = changed.is_err() || priority.borrow_and_update().shutdown;
                                }
                                command = commands.recv(), if commands_open => {
                                    if let Some(command) = command {
                                        reject_unavailable_command(&mut actor.state, &command.command, "busy", Cause::MaintenanceAdmissionReopenUnavailable, command.generation);
                                        actor.emit();
                                    } else { quitting = true; commands_open = false; }
                                }
                            }
                        }
                        break;
                    }
                    if quitting { break; }
                    continue;
                }
                if (local_task.is_some() || local_pending.is_some()) && !matches!(&envelope.command, Command::CancelLocalImport | Command::ApproveRefresh | Command::DiscardRefresh | Command::ReviewPage { .. } | Command::SubscriptionVisibility { .. }) {
                    if envelope.command.is_source_operation() {
                        if let Command::SourceChange { request_id, id, .. } = &envelope.command { actor.state.source_change_ack = Some(SourceChangeAck { request_id: *request_id, id: *id, generation: None, error: Some("busy") }); }
                        actor.state.command_error(true, "busy");
                    } else {
                        let available = actor.state.maintenance_available;
                        if envelope.command.routing_request_id().is_some() { actor.state.routing_generation = envelope.generation; }
                        if matches!(&envelope.command, Command::LogsRead { .. } | Command::LogsSave { .. }) { actor.state.logs_generation = envelope.generation; }
                        reject_unavailable_command(&mut actor.state, &envelope.command, "busy", Cause::MaintenanceAdmissionBusy, envelope.generation);
                        actor.state.maintenance_available = available;
                    }
                    actor.emit(); continue;
                }
                // Запрет до scheduler.cancel/reserve и любого сетевого эффекта.
                let local_forbidden = match &envelope.command {
                    Command::Refresh | Command::SetSourceHwid { .. } => actor.state.source_id,
                    Command::SourceChange { id, .. } => Some(*id),
                    _ => None,
                };
                if let Some(id) = local_forbidden {
                    let error = match actor.service().source_is_local(id).await {
                        Ok(false) => None,
                        Ok(true) => Some(DesktopError("invalid_input").into()),
                        Err(error) => Some(SourceFailure::subscription(error)),
                    };
                    if envelope.generation != control.generation.load(Ordering::SeqCst) { continue; }
                    if let Some(error) = error {
                        if let Command::SourceChange { request_id, .. } = &envelope.command { actor.state.source_change_ack = Some(SourceChangeAck { request_id: *request_id, id, generation: None, error: Some(error.key()) }); }
                        actor.state.command_generation = envelope.generation; actor.state.source_failure(true, error, envelope.generation); actor.emit(); continue;
                    }
                }
                let apply_request = match &envelope.command { Command::RoutingApply { request_id, .. } => Some(*request_id), _ => None };
                // Отмена до первого await редактирования исключает отправку Apply после принятия edit.
                // Смена сервера, источника или маршрутизации — явное отключение:
                // Stop, затем Unlock (ADR-018); обновление данных источника
                // отменяет подключение с блокировкой, как автоматическая отмена.
                if envelope.command.cancels_policy_connect() {
                    if let Some(flight) = system_flight.as_ref().filter(|f| f.connecting) {
                        flight.cancel.send_replace(true);
                        system_stop = true;
                        disconnect_requested |= envelope.command.disconnects_policy_connect();
                    }
                }

                let source_change = match &envelope.command {
                    Command::SourceChange { request_id, id, .. } => Some((*request_id, *id)),
                    _ => None,
                };
                if let Some((request_id, id)) = source_change {
                    actor.state.source_change_ack = Some(SourceChangeAck { request_id, id, generation: None, error: Some("cancelled") });
                    // Все сигналы до первого await; результаты отменённой работы не публикуются.
                    if let Some((_, cancel, _, _, _)) = refreshing.as_ref() { cancel.send_replace(true); }
                    if let Some(tcp) = tcp_running.as_ref() { tcp.cancel.send_replace(true); }
                    if let Some(batch) = batch_running.as_mut() { batch.stop(); }
                    if let Some(flight) = system_flight.as_ref().filter(|flight| flight.connecting) { flight.cancel.send_replace(true); system_stop = true; disconnect_requested = true; }
                    actor.state.batch.invalidate();
                    if scheduled.runtime.cancel(id, origin.elapsed()).is_err() {
                        if let Some(ack) = actor.state.source_change_ack.as_mut() { ack.error = Some("storage"); }
                        actor.state.command_error(true, "storage"); actor.emit(); continue;
                    }
                    // Domain-result отменённой работы не публикуется, panic worker запрещает мутацию.
                    let mut drain_failed = false;
                    if let Some(batch) = batch_running.take() { drain_failed |= batch.task.await.is_err(); }
                    if let Some((_, _, task, _, _)) = refreshing.take() { drain_failed |= task.await.is_err(); actor.state.busy = false; actor.state.refresh_source_id = None; }
                    if let Some(tcp) = tcp_running.take() { drain_failed |= tcp.task.await.is_err(); actor.state.tcp_busy = false; actor.state.tcp_name = None; }
                    if drain_failed {
                        if let Some(ack) = actor.state.source_change_ack.as_mut() { ack.error = Some("storage"); }
                        actor.state.command_error(true, "storage"); actor.emit(); continue;
                    }
                    if actor.pending.as_ref().is_some_and(|pending| pending.identity().id == id) {
                        if let Some(pending) = actor.pending.take() { actor.service().discard_refresh(*pending).await; }
                        actor.state.pending = None;
                    }
                }

                if matches!(&envelope.command, Command::LogsRead { .. } | Command::LogsSave { .. }) { actor.state.logs_generation = envelope.generation; }
                if matches!(&envelope.command, Command::MaintenanceCancel { .. }) { actor.state.maintenance_generation = envelope.generation; }
                let context_request_id = envelope.command.routing_request_id();
                if context_request_id.is_some() { actor.state.routing_generation = envelope.generation; actor.state.error_contexts.clear(Slot::RoutingAck); }


                let source_operation = envelope.command.is_source_operation();
                let reload_schedule = matches!(&envelope.command, Command::AddSource { .. } | Command::ImportSource { .. } | Command::SetSourceHwid { .. });
                if (scheduled.fetching || scheduled.deferred.is_some()) && matches!(&envelope.command, Command::ImportSource { .. } | Command::ApproveRefresh | Command::DiscardRefresh) {
                    actor.state.command_error(true, "busy"); actor.emit(); continue;
                }
                if matches!(&envelope.command, Command::Refresh | Command::SetSourceHwid { .. } | Command::ImportSource { .. }) && (scheduled.review.is_some() || actor.pending.is_some()) {
                    actor.state.command_error(true, "review_required"); actor.emit(); continue;
                }
                if matches!(&envelope.command, Command::Refresh) && (scheduled.fetching || scheduled.deferred.is_some()) {
                    actor.state.command_error(true, "busy"); actor.emit(); continue;
                }
                let cancel_id = match &envelope.command {
                    Command::DeleteSource { id } | Command::SourceChange { id, .. } => Some(*id),
                    Command::SetSourceHwid { .. } | Command::Refresh => actor.state.source_id,
                    _ => None,
                };
                if let Some(id) = cancel_id {
                    let cancelled_review = scheduled.review == Some(id);
                    let Some(cancelled) = await_current_schedule(scheduled.cancel(id, || origin.elapsed()), &control.generation, envelope.generation).await else { continue; };
                    if let Err(error) = cancelled {
                        if source_change.is_some() { if let Some(ack) = actor.state.source_change_ack.as_mut() { ack.error = Some(error.key()); } }
                        actor.state.schedule_error(error, Some(scheduled.generation)); actor.emit(); continue;
                    }
                    if (scheduled.deferred.is_some() || scheduled.fetching) && matches!(&envelope.command, Command::Refresh | Command::SetSourceHwid { .. }) {
                        let Some(reloaded) = await_current_schedule(scheduled.reload_id(actor.service(), id, origin.elapsed()), &control.generation, envelope.generation).await else { continue; };
                        if let Err(error) = reloaded {
                            actor.state.schedule_error(error, Some(scheduled.generation));
                        } else { actor.state.command_error(true, "busy"); }
                        actor.emit(); continue;
                    }
                    if cancelled_review { actor.state.pending = None; }
                }
                if matches!(&envelope.command, Command::RenameSource { .. } | Command::DeleteSource { .. } | Command::SetSourceHwid { .. } | Command::SelectSource { .. } | Command::Refresh | Command::ApproveRefresh | Command::ImportSource { .. } | Command::AddSource { .. }) {
                    if let Some(batch) = batch_running.as_mut() { batch.stop(); }
                    actor.state.batch.invalidate();
                }
                actor.state.command_generation = envelope.generation;
                actor.state.begin_command(&envelope.command);
                let manual_review_completion = if scheduled.review.is_none() && matches!(envelope.command, Command::ApproveRefresh | Command::DiscardRefresh) { actor.pending.as_ref().map(|pending| pending.identity()) } else { None };
                if matches!(envelope.command, Command::SelectProfile { .. } | Command::SelectCatalog { .. } | Command::SelectSource { .. } | Command::Reload | Command::ApproveRefresh) {
                    if let Some(flight) = system_flight.as_ref().filter(|flight| flight.connecting) {
                        flight.cancel.send_replace(true); system_stop = true;
                        disconnect_requested |= envelope.command.disconnects_policy_connect();
                    }
                }
                let local_is_file = matches!(&envelope.command, Command::ImportFile { .. });
                // Общий guard Connect и автоподключения: та же причина, что в
                // `connect_blocker` снимка, до любых эффектов. «Применить к сети»
                // проверяет её в ветке System после сверки ревизий запроса.
                let connect_blocker = matches!(&envelope.command, Command::Connect).then(|| actor.connect_blocker()).flatten();
                let outcome: SourceResult<()> = match envelope.command {
                    Command::Connect if connect_blocker.is_some() => Err(DesktopError(connect_blocker.map_or("busy", ConnectBlocker::key)).into()),
                    Command::Connect if actor.selected_native.is_some() && !actor.full_profile_as_server() => {
                        if actor.state.can_stop || refreshing.is_some() || system_flight_busy(&system_flight) || actor.state.system_busy {
                            Err(DesktopError("busy").into())
                        } else if actor.pending.is_some() || scheduled.review.is_some() {
                            Err(DesktopError("review_required").into())
                        } else {
                            match actor.native_connect_preflight(&Command::Connect, &control, envelope.generation, false).await {
                                Err(error) => Err(error),
                                Ok(intent) => {
                                    if yonik_linux::full_profile_preflight(yonik_linux::FullProfileMode::System).is_err() { Err(DesktopError("full_profile_unsupported").into()) }
                                    else if envelope.generation != control.generation.load(Ordering::SeqCst) { Err(DesktopError("cancelled").into()) }
                                    else {
                                        let mut selection = [0; 32];
                                        match getrandom::getrandom(&mut selection).map_err(|_| DesktopError("engine_failed")).and_then(|()| {
                                            yonik_linux::helper::profile_intent::FullProfileRequest::new(intent, envelope.generation.checked_add(1).ok_or(DesktopError("engine_failed"))?, selection, true).map_err(|_| DesktopError("engine_config"))
                                        }) {
                                            Err(error) => Err(error.into()),
                                            Ok(request) => {
                                                cancel_startup_probe(&mut system_flight);
                                                reconnect_hold = false;
                                                system_flight = Some(Flight::start(system_session.take(), Operation::FullProfile(Box::new(request)), system_revision(&actor), envelope.generation, actor.event_log.clone()));
                                                if let Some(flight) = &mut system_flight { flight.source_generation = actor.state.source_generation; flight.autoconnect_target = actor.selected_target(); }
                                                actor.state.can_stop = true; system_active = true;
                                                actor.state.active_name = actor.state.selected_name.clone(); actor.state.active_engine = Some(EngineChoice::Xray);
                                                actor.state.system_state = "Unknown"; actor.state.status = "Preparing"; Ok(())
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    ref command if actor.native_blocks(command) => Err(DesktopError("profile_unavailable").into()),
                    Command::StartupPreferencesSet { request_id, expected_revision, autostart_into_tray, autoconnect } => actor.startup_save(request_id, expected_revision, (autostart_into_tray, autoconnect), &control, envelope.generation).await.map_err(Into::into),
                    Command::ImportText { name, text } | Command::ImportFile { name, path: text } => {
                        if refreshing.is_some() || scheduled.fetching || scheduled.deferred.is_some() || scheduled.review.is_some() || actor.pending.is_some() || actor.state.can_stop { Err(DesktopError("busy").into()) }
                        else {
                            let is_file = local_is_file;
                            let (cancel, receiver) = watch::channel(false);
                            let task = tokio::spawn(async move {
                                if is_file { crate::local_import::prepare_file(PathBuf::from(text), receiver).await }
                                else { crate::local_import::prepare_text(text.into_bytes(), receiver).await }
                            });
                            local_task = Some((name, cancel, task)); actor.state.busy = true; Ok(())
                        }
                    }
                    Command::CancelLocalImport => {
                        if let Some((_, cancel, _)) = &local_task { cancel.send_replace(true); }
                        if local_pending.take().is_some() { actor.state.pending = None; } Ok(())
                    }
                    Command::DiscardRefresh if local_pending.is_some() => { local_pending = None; actor.state.pending = None; Ok(()) }
                    Command::ReviewPage { offset } if local_pending.is_some() => { match report_dto(&local_pending.as_ref().expect("guard").1, offset) { Ok(dto) => { actor.state.pending = Some(dto); Ok(()) }, Err(error) => Err(error.into()) } }
                    Command::ApproveRefresh if local_pending.is_some() => {
                        let (name, report) = local_pending.as_ref().expect("guard");
                        let result = {
                            let (sender, cancel) = Cancellation::new();
                            let mut interruption = control.priority.subscribe();
                            let operation = actor.service().approve_local_profiles(name.clone(), report, cancel, actor.format4_backup.clone());
                            tokio::pin!(operation);
                            tokio::select! {
                                biased;
                                _ = interruption.changed() => { sender.send_replace(true); let _ = operation.await; Err(DesktopError("cancelled").into()) }
                                result = &mut operation => result.map_err(SourceFailure::subscription),
                            }
                        };
                        match result {
                            Ok(id) if envelope.generation == control.generation.load(Ordering::SeqCst) => { local_pending = None; actor.state.pending = None; actor.state.source_id = Some(id); actor.state.offset = 0; actor.state.search.clear(); actor.state.favorites_only = false; actor.clear_selection(); actor.reload().await }
                            Ok(_) => { local_pending = None; actor.state.pending = None; Err(DesktopError("cancelled").into()) }
                            Err(error) => Err(error)
                        }
                    }
                    Command::SubscriptionVisibility { visible } => { scheduled.visible = visible; Ok(()) }
                    Command::ApproveRefresh | Command::DiscardRefresh if scheduled.review.is_some() => {
                        let approve = matches!(envelope.command, Command::ApproveRefresh);
                        let id = scheduled.review.take().expect("review guard");
                        actor.state.pending = None;
                        let target = actor.selected_target();
                        match scheduled.runtime.finish_review(actor.service(), id, approve, || origin.elapsed()).await {
                            // Отброшенный отчёт ничего не записал: выбор остаётся.
                            Ok(_) if !approve => actor.page().await,
                            Ok(_) => actor.page_keeping_selection(target, id).await,
                            Err(error) => Err(SourceFailure::subscription(error)),
                        }
                    }
                    Command::ReviewPage { offset } if scheduled.review.is_some() => {
                        match scheduled.review.and_then(|id| scheduled.runtime.review(id)) {
                            Some(pending) => pending_dto(pending, offset).map(|dto| actor.state.pending = Some(dto)).map_err(Into::into),
                            None => Err(DesktopError("review_required").into()),
                        }
                    }
                    Command::SelectSource { .. } | Command::ImportSource { .. } | Command::AddSource { .. } if scheduled.review.is_some() => Err(DesktopError("review_required").into()),

                    Command::CancelRefresh { id, token } => {
                        match refreshing.as_ref() {
                            Some((_, cancel, _, source, current_token)) if source.id == id && token == *current_token && !*cancel.borrow() => {
                                cancel.send_replace(true);
                                Ok(())
                            }
                            _ => Err(DesktopError("refresh_required").into()),
                        }
                    }
                    Command::BatchPage { offset } => { actor.state.batch.page(offset); Ok(()) }
                    Command::CheckBatch => {
                        if batch_running.is_some() || actor.state.busy { Err(DesktopError("busy").into()) }
                        else if envelope.generation != control.generation.load(Ordering::SeqCst) || envelope.tcp_generation != *control.tcp_priority.borrow() { Err(DesktopError("cancelled").into()) }
                        else { match actor.start_batch(envelope.generation, envelope.tcp_generation) {
                            Ok(batch) => { batch_running = Some(batch); Ok(()) }, Err(error) => Err(error.into())
                        } }
                    }
                    Command::CheckTcp => {
                        if envelope.tcp_generation != *control.tcp_priority.borrow() {
                            Err(DesktopError("cancelled").into())
                        } else if tcp_running.is_some() || actor.state.busy {
                            Err(DesktopError("busy").into())
                        } else if let Some(profile) = actor.selected.as_ref() {
                            let target = TcpProbeTarget::for_server(&profile.server);
                            let current = network.as_ref().map(NetworkWatch::current);
                            let network_stamp = current.map(|network| network.stamp);
                            let result = TcpResultDto {
                                source_id: profile.profile.source_id, profile_id: profile.profile.id,
                                revision: profile.snapshot_revision, name: profile.profile.name.clone(),
                                host: profile.server.endpoint().host().into(), port: profile.server.endpoint().port(),
                                status: "cancelled", dns_ms: None, connect_ms: None, checked_at_ms: 0,
                                samples_ms: Vec::new(), samples_requested: TCP_SERIES_SAMPLES,
                                selected_address: None,
                                network_epoch: network_stamp.map(|stamp| stamp.to_string()),
                                network_observed: current.is_some_and(NetworkSnapshot::fully_observed),
                            };
                            let (cancel, mut receiver) = Cancellation::new();
                            let task = tokio::spawn(async move { check_tcp_series(target, Duration::from_secs(5), &mut receiver).await });
                            actor.state.tcp_busy = true; actor.state.tcp_name = Some(result.name.clone());
                            actor.state.tcp_result = None;
                            actor.state.tcp_invalidated = false;
                            tcp_running = Some(TcpRunning { generation: envelope.generation,
                                tcp_generation: envelope.tcp_generation, network_stamp, result, cancel, task });
                            Ok(())
                        } else { Err(DesktopError("profile_required").into()) }
                    }
                    Command::ImportSource { name, url, local_exception, route, hwid_enabled } => {
                        if refreshing.is_some() { Err(DesktopError("busy").into()) }
                        else {
                            match actor.source_command(Command::AddSource { name, url, local_exception, route, hwid_enabled }).await {
                                Ok(()) => {
                                    actor.state.search.clear(); actor.state.favorites_only = false;
                                    match actor.refresh(envelope.generation, scheduled.generation, DesktopFetch::subscription(&tunnel, #[cfg(feature = "test-support")] config.test_subscription_fetch.clone())).await {
                                        Ok(task) => { refreshing = Some(task); Ok(()) }
                                        Err(error) => Err(error),
                                    }
                                }
                                Err(error) => Err(error),
                            }
                        }
                    }
                    Command::SetSourceHwid { enabled } => {
                        if refreshing.is_some() { Err(DesktopError("busy").into()) }
                        else {
                            match actor.source_command(Command::SetSourceHwid { enabled }).await {
                                Ok(()) => match actor.refresh(envelope.generation, scheduled.generation, DesktopFetch::subscription(&tunnel, #[cfg(feature = "test-support")] config.test_subscription_fetch.clone())).await {
                                    Ok(task) => { refreshing = Some(task); Ok(()) }
                                    Err(error) => Err(error),
                                },
                                Err(error) => Err(error),
                            }
                        }
                    }
                    Command::PresetUpdate { metadata, route, local_exception, request_id } => {
                        if preset_job.is_some() {
                            actor.state.presets.ack = Some(presets::Ack { request_id, error: Some("busy") });
                            Ok(())
                        } else if let Some(controller) = &actor.presets {
                            match presets::Job::start(controller.clone(), DesktopFetch::new(&tunnel), metadata,
                                match route { Route::Direct => FetchRoute::Direct, Route::Proxy => FetchRoute::Proxy }, local_exception, request_id) {
                                Ok(job) => { actor.invalidate_preset(); preset_job = Some(job); actor.state.presets.busy = true; actor.state.presets.active_request_id = Some(request_id); actor.state.presets.ack = None; Ok(()) },
                                Err(error) => { actor.state.presets.ack = Some(presets::Ack { request_id, error: Some(error) }); Ok(()) },
                            }
                        } else {
                            actor.state.presets.ack = Some(presets::Ack { request_id, error: Some("storage") });
                            actor.state.presets.operation_error = Some("storage");
                            Ok(())
                        }
                    }
                    Command::PresetCancel { request_id } => {
                        if let Some(job) = &preset_job {
                            if job.request_id == request_id { job.stop(); }
                        }
                        Ok(())
                    }
                    Command::Refresh => {
                        if refreshing.is_some() { Err(DesktopError("busy").into()) }
                        else { match actor.refresh(envelope.generation, scheduled.generation, DesktopFetch::subscription(&tunnel, #[cfg(feature = "test-support")] config.test_subscription_fetch.clone())).await {
                            Ok(task) => { refreshing = Some(task); Ok(()) }
                            Err(error) => Err(error),
                        } }
                    }
                    // Ручная проверка состояния присоединяется к уже идущему фоновому State.
                    Command::SystemState if system_flight.as_ref().is_some_and(|flight| flight.background) => {
                        if let Some(flight) = system_flight.as_mut() { flight.background = false; }
                        actor.state.status = "Unknown"; Ok(())
                    }
                    Command::SystemState | Command::SystemUnlock => {
                        if system_flight_busy(&system_flight) || (system_active && matches!(envelope.command, Command::SystemUnlock)) { Err(DesktopError("busy").into()) }
                        else {
                            cancel_startup_probe(&mut system_flight);
                            let operation = if matches!(envelope.command, Command::SystemUnlock) { Operation::Unlock } else { Operation::State };
                            system_flight = Some(Flight::start(system_session.take(), operation, system_revision(&actor), envelope.generation, actor.event_log.clone()));
                            actor.state.status = "Unknown"; Ok(())
                        }
                    }
                    Command::Connect if actor.routing_revision.is_none() => Err(DesktopError("routing_storage").into()),
                    command @ (Command::Connect | Command::RoutingApply { .. }) => {
                        let request_id = if let Command::RoutingApply { request_id, .. } = &command { Some(*request_id) } else { None };
                        if let Err(error) = actor.check_routing_apply(&command).await { Err(error.into()) }
                        else if let Some(blocker) = actor.connect_blocker() { Err(DesktopError(blocker.key()).into()) }
                        // Блокировка прошлой сессии запрещает «Применить к сети», кроме
                        // окна `stop` с `reconnect`: «Переподключиться» держит блокировку.
                        else if actor.state.can_stop || (request_id.is_some() && actor.state.system_recovery_pending && !reconnect_hold) || system_flight_busy(&system_flight) || refreshing.is_some() || system_stop { Err(DesktopError("busy").into()) }
                        else if actor.pending.is_some() || scheduled.review.is_some() { Err(DesktopError("review_required").into()) }
                        else if let Err(error) = actor.refresh_full_profile_server(&control, envelope.generation).await { Err(error) }
                        else if let Some(profile) = actor.selected.as_ref() {
                            match yonik_import::ServerIntent::from_server(&profile.server).map_err(|_| DesktopError("engine_config")).and_then(|server| actor.current_inline_policy().map(|(policy, revision)| (server, policy, revision))) {
                                Ok((server, policy, routing_revision)) => {
                                    cancel_startup_probe(&mut system_flight);
                                    reconnect_hold = false;
                                    system_flight = Some(Flight::start(system_session.take(), Operation::PolicyConnect(Box::new(server), actor.state.connection_engine().engine(), Box::new(policy), routing_exclusions(&actor.state.routing), routing_revision), system_revision(&actor), envelope.generation, actor.event_log.clone()));
                                    if let Some(flight) = &mut system_flight { flight.request_id = request_id; flight.source_generation = actor.state.source_generation; flight.autoconnect_target = actor.selected_target(); }
                                    actor.state.system_tun_available = false;
                                    actor.state.routing_ack = None;
                                    actor.state.can_stop = true; system_active = true;
                                    actor.state.active_name = Some(profile.profile.name.clone());
                                    actor.state.active_engine = Some(actor.state.connection_engine());
                                    actor.state.active_routing_revision = Some(routing_revision);
                                    actor.state.active_routing_fingerprint = Some(actor.state.routing.effective_fingerprint());
                                    actor.state.system_state = "Unknown"; actor.state.status = "Preparing"; Ok(())
                                }
                                Err(error) => Err(error.into()),
                            }
                        } else { Err(DesktopError("profile_required").into()) }
                    }
                    Command::PresetActivate { request_id, .. } | Command::PresetPrepare { request_id, .. } | Command::PresetRollback { request_id } if preset_job.is_some() => {
                        actor.state.presets.ack = Some(presets::Ack { request_id, error: Some("busy") }); Ok(())
                    }
                    Command::PresetStatus if preset_job.is_some() => Err(DesktopError("busy").into()),
                    command => {
                        if refreshing.is_some() && matches!(command, Command::SelectSource { .. } | Command::AddSource { .. } | Command::ApproveRefresh | Command::RenameSource { .. } | Command::DeleteSource { .. }) {
                            Err(DesktopError("busy").into())
                        } else { actor.source_command(command).await }
                    }
                };
                if envelope.generation != control.generation.load(Ordering::SeqCst) { actor.clear_selection(); continue; }
                let command_context = outcome.as_ref().err().and_then(|failure| {
                    context_request_id.and_then(|id| actor.state.error_contexts.matching(Slot::RoutingAck, Some(failure.key()), Some(id)))
                        .or_else(|| actor.state.error_contexts.matching(Slot::Error, Some(failure.key()), None))
                        .filter(|context| matches!(context.stage, crate::diagnostics::context::Stage::RoutingSave | crate::diagnostics::context::Stage::CatalogRead | crate::diagnostics::context::Stage::StorageWrite))
                });
                if let Some(identity) = manual_review_completion {
                    let storage_failed = matches!(&outcome, Err(error) if error.key() == "storage");
                    let Some(reconciled) = await_current_schedule(reconcile_manual_schedule(&mut scheduled, actor.service(), identity, || origin.elapsed(), storage_failed), &control.generation, envelope.generation).await else { continue; };
                    if let Err(error) = reconciled { actor.state.schedule_error(error, Some(scheduled.generation)); }
                }
                let mut schedule_reload_error = None;
                if reload_schedule || cancel_id.is_some() {
                    if let Some(id) = cancel_id.or(actor.state.source_id) {
                        let Some(reloaded) = await_current_schedule(scheduled.reload_id(actor.service(), id, origin.elapsed()), &control.generation, envelope.generation).await else { continue; };
                        if let Err(error) = reloaded {
                            schedule_reload_error = Some(error.key());
                            actor.state.schedule_error(error, Some(scheduled.generation));
                        }
                    }
                }
                if let (Some(request_id), Err(error)) = (apply_request, &outcome) {
                    actor.state.routing_ack = Some(RoutingAck { request_id, saved_id: None, error: Some(error.key()) });
                }

                if source_change.is_some() {
                    if let Some(ack) = actor.state.source_change_ack.as_mut() {
                        ack.error = outcome.as_ref().err().map(|error| error.key()).or(schedule_reload_error);
                    }
                }

                if let Err(error) = outcome {
                    actor.state.source_failure(source_operation, error, envelope.generation);
                    if let Some(context) = command_context {
                        actor.state.error_contexts.set_generation(Slot::Error, context.reason, context.generation);
                        actor.state.error_contexts.set_generation(if source_operation { Slot::Source } else { Slot::Connection }, context.reason, context.generation);
                    }
                }

                actor.state.system_busy = system_flight_shown_busy(&system_flight);
                actor.emit();
            }
        }
        if batch_running.as_ref().is_some_and(|batch| {
            !batch.output_closed
                && (batch.generation != control.generation.load(Ordering::SeqCst)
                    || batch.tcp_generation != *control.tcp_priority.borrow()
                    || !network_matches(network.as_ref().map(NetworkWatch::current), batch.stamp)
                    || actor.state.batch.source_id != actor.state.source_id
                    || actor.state.batch.revision != actor.state.revision)
        }) {
            let stale = batch_running.as_ref().is_some_and(|batch| {
                !network_matches(network.as_ref().map(NetworkWatch::current), batch.stamp)
                    || actor.state.batch.source_id != actor.state.source_id
                    || actor.state.batch.revision != actor.state.revision
            });
            if let Some(batch) = batch_running.as_mut() {
                batch.stop();
            }
            if stale {
                actor.state.batch.invalidate();
            } else {
                actor.state.batch.cancelled = true;
            }
            actor.emit();
        }
        if !actor.state.batch.invalidated
            && actor.state.batch.source_id.is_some()
            && (actor.state.batch.source_id != actor.state.source_id
                || actor.state.batch.revision != actor.state.revision)
        {
            actor.state.batch.invalidate();
            actor.emit();
        }
        if let Some(tcp) = tcp_running.as_ref() {
            if actor.tcp_key() != Some(tcp.result.key()) {
                tcp.cancel.send_replace(true);
            }
        }
        if actor
            .state
            .tcp_result
            .as_ref()
            .is_some_and(|result| actor.tcp_key() != Some(result.key()))
        {
            actor.state.tcp_result = None;
            actor.emit();
        }
        if system_flight.as_ref().is_some_and(|flight| {
            flight.connecting
                && (flight.revision != system_revision(&actor)
                    || flight
                        .routing_revision
                        .is_some_and(|revision| actor.routing_revision != Some(revision)))
        }) {
            if let Some(flight) = &system_flight {
                flight.cancel.send_replace(true);
            }
            system_stop = true;
        }
        if quitting && actor.state.quit_failed {
            // Выход без Stop и Unlock: отменённый State или иной RPC в полёте
            // не возобновляет остановку.
            system_stop = false;
            disconnect_requested = false;
            disconnect_unlock = false;
        }
        if !system_stop {
            // Остановки не будет (например, подключение отменено до клиента
            // шины): намерение не переносится на следующий внутренний Stop.
            disconnect_requested = false;
        }
        if system_stop && system_flight.is_none() {
            let generation = control.generation.load(Ordering::SeqCst);
            system_flight = Some(Flight::start(
                system_session.take(),
                Operation::Stop,
                system_revision(&actor),
                generation,
                actor.event_log.clone(),
            ));
            actor.state.system_busy = true;
            if disconnect_requested {
                actor.state.status = stop_status(true);
            }
            actor.emit();
        } else if disconnect_unlock && system_flight.is_none() {
            disconnect_unlock = false;
            let generation = control.generation.load(Ordering::SeqCst);
            let mut flight = Flight::start(
                system_session.take(),
                Operation::Unlock,
                system_revision(&actor),
                generation,
                actor.event_log.clone(),
            );
            flight.disconnecting = true;
            system_flight = Some(flight);
            actor.state.system_busy = true;
            actor.emit();
        } else if startup_state_pending
            && system_flight.is_none()
            && !system_active
            && !system_stop
            && startup_command.is_none()
            && !quitting
        {
            // State запуска отменён (`stop`) или автоподключение не дошло до
            // helper: блокировка прошлого запуска иначе осталась бы невидимой.
            system_flight = Some(start_startup_probe(
                &mut actor,
                &mut system_session,
                control.generation.load(Ordering::SeqCst),
            ));
            actor.emit();
        }
        if quitting {
            // Выход не ждёт read-only State запуска.
            cancel_startup_probe(&mut system_flight);
        }
        if quitting
            && preset_job.is_none()
            && !actor.logs_save.active()
            && system_flight.is_none()
            && !system_stop
            && !disconnect_unlock
            && batch_running.is_none()
            && refreshing.is_none()
            && tcp_running.is_none()
        {
            if system_active && !actor.state.quit_failed {
                quitting = false;
                // Выход не состоялся: следующий `stop` — не выход, а
                // планировщик, остановленный выходом, работает снова.
                // Следующий выход завершит host без Stop (ADR-018).
                actor.state.quit_failed = true;
                control.rearm_shutdown(priority_seen);
                resume_schedule(&mut actor, &mut scheduled, origin).await;
                let generation = actor.state.error_generation;
                actor.state.session_error(Cause::CleanupFailed, generation);
                actor.emit();
                continue;
            }
            break;
        }
    }
    if let Err(error) = scheduled.shutdown(origin.elapsed()).await {
        actor
            .state
            .schedule_error(error, Some(scheduled.generation));
    }
    // Отмена с acknowledgement: Drop может отложить zbus cleanup до следующего poll.
    provider_stop.send_replace(true);
    let provider_closed = !provider_enabled || provider.as_mut().await.is_ok();
    drop(provider);
    actor.pending = None;
    let network_closed = if let Some(monitor) = network_monitor {
        monitor.shutdown().await
    } else {
        true
    };
    actor.clear_selection();
    let service_closed = if let Some(service) = actor.service.take() {
        service.close().await.is_ok()
    } else {
        true
    };
    let routing_closed = if let Some(repository) = actor.routing_repository.take() {
        repository.close().await.is_ok()
    } else {
        true
    };
    let output_closed = match system_session.as_mut() {
        Some(session) => session.drain_output().await,
        None => true,
    };
    disk_log.request_shutdown();
    // Guard остаётся здесь до Done; actor не выполняет файловые операции и join.
    while !disk_log.wait_closed(Duration::ZERO) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let closed =
        service_closed && routing_closed && provider_closed && network_closed && output_closed;
    drop(_lock);
    actor.state.ready = false;
    actor.state.busy = false;
    // После закрытия ready=false, поэтому причина — инициализация, как при старте.
    actor.state.connect_blocker = actor.connect_blocker().map(ConnectBlocker::dto);
    actor.state.can_connect = false;
    actor.state.closed = closed;
    actor
        .state
        .error_contexts
        .clear(crate::diagnostics::context::Slot::Error);
    actor.state.error = if closed { None } else { Some("cleanup_failed") };
    actor
        .state
        .error_contexts
        .clear(crate::diagnostics::context::Slot::Connection);
    actor.state.connection_error = actor.state.error;
    actor.state.emit(&actor.callback);
    if closed {
        control.closed();
    }
    if let Some(task) = signals {
        task.abort();
    }
}

#[cfg(test)]
mod routing_regressions {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    async fn fixture() -> (Actor, File, PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "yonik-routing-p2-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("часы")
                .as_nanos()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("fixture");
        let mut config =
            HostConfig::new(path.clone(), path.join("engines")).with_ephemeral_key([71; 32]);
        let (service, lock, routing_repository) = open(&mut config).await.expect("БД");
        routing_repository
            .routing_draft()
            .await
            .expect("инициализация");
        let (preferences_store, preferences, _) = Store::open(&path);
        (
            Actor {
                #[cfg(feature = "test-support")]
                catalog_observer: None,
                presets: None,
                event_log: yonik_linux::event_log::EventLog::new(),
                logs_save: crate::backend::logs::SaveJob::default(),
                routing_repository: Some(routing_repository),
                format4_backup: None,
                routing_revision: Some(0),
                preferences_store,
                preferences,
                service: Some(service),
                state: Snapshot::new(true),
                callback: Arc::new(|_| {}),
                selected: None,
                selected_native: None,
                selected_native_token: None,
                catalog_selections: Vec::new(),
                catalog_coordinates: None,
                selection_removed: false,
                pending: None,
                network: None,
            },
            lock,
            path,
        )
    }
    #[tokio::test(flavor = "current_thread")]
    async fn source_actual_missing_table_проходит_через_ручные_команды() {
        let (mut actor, lock, path) = fixture().await;
        actor.state.source_id = Some(1);
        actor.state.sources = vec![SourceDto {
            id: 1,
            name: "Fixture".into(),
            hwid_enabled: false,
        }];
        actor.state.command_generation = 91;
        // Нарушаем только схему собственной fixture: настоящий SQL lookup вернёт Storage.
        let status = std::process::Command::new("python3")
            .arg("-c")
            .arg("import sqlite3,sys; db=sqlite3.connect(sys.argv[1]); db.execute('ALTER TABLE sources RENAME TO unavailable_sources'); db.commit(); db.close()")
            .arg(path.join("subscriptions.sqlite"))
            .status()
            .expect("Python sqlite3 fixture");
        assert!(status.success());
        for value in [
            serde_json::json!({"command":"reload"}),
            serde_json::json!({"command":"source_page", "offset":0}),
            serde_json::json!({"command":"query", "search":"", "favorites_only":false, "offset":0}),
            serde_json::json!({"command":"select_source", "id":1}),
            serde_json::json!({"command":"rename_source", "id":1, "name":"Renamed"}),
            serde_json::json!({"command":"set_source_hwid", "enabled":true}),
            serde_json::json!({"command":"delete_source", "id":1}),
        ] {
            let command: Command = serde_json::from_value(value).expect("команда");
            actor.state.begin_command(&command);
            let failure = actor
                .source_command(command)
                .await
                .expect_err("реальный отказ SQL lookup");
            assert_eq!(failure.key(), "storage");
            actor.state.source_failure(true, failure, 91);
            let context = actor
                .state
                .error_contexts
                .matching(Slot::Source, Some("storage"), None)
                .expect("companion");
            assert_eq!(context.reason, Cause::SourceRepositoryStorage);
            assert_eq!(context.generation, Some(91));
        }
        let (tunnel, _) = watch::channel(false);
        let failure = actor
            .refresh(91, 17, DesktopFetch::new(&tunnel))
            .await
            .map(|_| ())
            .expect_err("refresh admission");
        actor.state.source_failure(true, failure, 91);
        assert_eq!(
            actor
                .state
                .error_contexts
                .matching(Slot::Source, Some("storage"), None)
                .expect("refresh")
                .reason,
            Cause::SourceRepositoryStorage
        );
        // Тот же service preflight используется runtime перед SetSubscriptionSchedule.
        let failure = actor
            .service()
            .source_is_local(1)
            .await
            .expect_err("schedule preflight");
        actor
            .state
            .source_failure(true, SourceFailure::subscription(failure), 91);
        assert_eq!(
            actor
                .state
                .error_contexts
                .matching(Slot::Source, Some("storage"), None)
                .expect("schedule")
                .reason,
            Cause::SourceRepositoryStorage
        );
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("очистка своей fixture");
    }
    #[tokio::test]
    async fn p6_native_data_selection_is_closed_and_revision_bound() {
        let (mut actor, lock, path) = fixture().await;
        let original = include_bytes!("../../../tests/fixtures/xray-full-profile-seven.json");
        actor.source_command(serde_json::from_value(serde_json::json!({"command":"add_source","name":"Полные профили","url":"https://example.org/native","local_exception":false,"route":"direct","hwid_enabled":false})).expect("источник")).await.expect("создать источник без fetch");
        let native_source = actor.state.source_id.expect("источник");
        actor
            .routing_repository()
            .commit_snapshot(
                native_source,
                1,
                0,
                yonik_linux::SnapshotInput {
                    body: original.to_vec(),
                    metadata: b"{}".to_vec(),
                    validators: None,
                },
            )
            .await
            .expect("DATA snapshot");
        actor.reload().await.expect("каталог");
        assert_eq!(actor.state.profiles.len(), 7);
        assert_eq!(actor.catalog_selections.len(), 7);
        let id = actor.state.profiles[0].id;
        let page = actor.state.catalog_page;
        for row in &actor.state.profiles {
            assert_eq!(row.kind, "xray");
            assert!(row.host.is_none() && row.port.is_none() && row.selectable);
        }
        assert!(
            actor
                .catalog_selection(CatalogKind::Server, id, page)
                .is_err()
        );
        assert!(
            actor
                .catalog_selection(CatalogKind::Xray, id, page + 1)
                .is_err()
        );
        let routing = serde_json::to_value(&actor.state.routing).expect("draft");
        actor
            .source_command(Command::SelectCatalog {
                kind: CatalogKind::Xray,
                id,
                page,
            })
            .await
            .expect("выбор DATA");
        // Профиль вне узкого плана подключается сервером-кандидатом, который
        // принимает системный helper. У этого профиля собираются только
        // кандидаты Shadowsocks, а их системный TUN не поддерживает: кандидата
        // нет, и Connect закрыт понятной причиной, а не отказом helper.
        assert_eq!(actor.state.selected_kind, Some("xray"));
        assert!(actor.selected.is_none());
        assert!(actor.selected_native.is_some());
        actor.state.ready = true;
        actor.emit();
        assert_eq!(
            actor.connect_blocker(),
            Some(ConnectBlocker::FullProfileUnsupported)
        );
        // Дальше проверяется закрытый native gate профиля без собираемых кандидатов.
        let control = Control {
            generation: AtomicU64::new(0),
            priority: watch::channel(Priority::default()).0,
            tcp_priority: watch::channel(0).0,
            subscription_policy: watch::channel(Default::default()).0,
            subscription_override: std::sync::atomic::AtomicBool::new(false),
            subscription_visible: watch::channel(false).0,
            closed: (Mutex::new(false), Condvar::new()),
        };
        {
            assert_eq!(
                actor
                    .native_connect_preflight(&Command::Connect, &control, 0, false)
                    .await
                    .map(|_| ())
                    .expect_err("закрытый gate до effects")
                    .key(),
                // План профиля не проходит System: повторный выбор не поможет.
                "full_profile_unsupported"
            );
            assert_eq!(
                actor
                    .native_connect_preflight(&Command::Connect, &control, 0, true)
                    .await
                    .map(|_| ())
                    .expect_err("busy")
                    .key(),
                "busy"
            );
            control.generation.store(1, Ordering::SeqCst);
            assert_eq!(
                actor
                    .native_connect_preflight(&Command::Connect, &control, 0, false)
                    .await
                    .map(|_| ())
                    .expect_err("cancelled")
                    .key(),
                "cancelled"
            );
            control.generation.store(0, Ordering::SeqCst);
            assert!(
                actor.selected.is_none(),
                "закрытый gate не выбирает кандидата"
            );
            assert!(!actor.state.can_stop && !actor.state.system_busy);
        }
        // Сервер-кандидат перед подключением заново сверяет профиль с каталогом.
        actor.state.selected_kind = Some(crate::full_profile_servers::KIND);
        let source = actor.state.source_id.take();
        assert_eq!(
            actor
                .refresh_full_profile_server(&control, 0)
                .await
                .expect_err("смена источника")
                .key(),
            "profile_unavailable"
        );
        actor.state.source_id = source;
        actor.state.selected_kind = Some("xray");
        let source = actor.state.source_id.take();
        assert_eq!(
            actor
                .native_connect_preflight(&Command::Connect, &control, 0, false)
                .await
                .map(|_| ())
                .expect_err("смена источника")
                .key(),
            "profile_unavailable"
        );
        actor.state.source_id = source;
        // Блокировка сети не превращается в «занято»: допустимость решает helper.
        actor.state.system_recovery_pending = true;
        actor.state.can_unlock = true;
        assert_eq!(
            actor
                .native_connect_preflight(&Command::Connect, &control, 0, false)
                .await
                .map(|_| ())
                .expect_err("закрытый gate профиля")
                .key(),
            "full_profile_unsupported"
        );
        actor.state.system_recovery_pending = false;
        actor.state.can_unlock = false;
        // План FranceSS проходит System; без доверенного системного реестра
        // Xray причина — отсутствующий компонент, а не «выберите заново».
        if yonik_linux::helper::TrustedRegistry::system().is_err() {
            let france = actor
                .state
                .profiles
                .iter()
                .find(|row| row.name == "FranceSS")
                .expect("FranceSS")
                .id;
            actor
                .source_command(Command::SelectCatalog {
                    kind: CatalogKind::Xray,
                    id: france,
                    page,
                })
                .await
                .expect("выбор FranceSS");
            assert_eq!(
                actor
                    .native_connect_preflight(&Command::Connect, &control, 0, false)
                    .await
                    .map(|_| ())
                    .expect_err("нет системного реестра")
                    .key(),
                "full_profile_runtime_missing"
            );
            actor
                .source_command(Command::SelectCatalog {
                    kind: CatalogKind::Xray,
                    id,
                    page,
                })
                .await
                .expect("прежний выбор");
        }
        let intent = actor
            .native_connect_intent(&control, 0)
            .await
            .expect("полный intent");
        let request =
            yonik_linux::helper::profile_intent::FullProfileRequest::new(intent, 1, [47; 32], true)
                .expect("request без host proofs");
        let flight = Flight::start(
            None,
            Operation::FullProfile(Box::new(request)),
            system_revision(&actor),
            0,
            actor.event_log.clone(),
        );
        assert!(flight.connecting && flight.mutating && flight.routing_revision.is_none());
        let (retained, outcome) = flight.task.await.expect("preflight task");
        assert!(
            retained.is_none(),
            "SystemClient не создаётся при закрытом gate"
        );
        assert!(matches!(outcome, Err(ClientError::Unsupported(None))));
        actor.emit();
        assert!(!actor.state.can_connect);
        // Полный профиль вне узкого плана без кандидата нельзя подключить, а
        // пресеты и правила маршрутизации к полному профилю не применяются.
        actor.state.ready = true;
        actor.emit();
        assert_eq!(
            actor.connect_blocker(),
            Some(ConnectBlocker::FullProfileUnsupported)
        );
        actor.state.routing.local_vpn_direct = true;
        assert_eq!(
            actor.connect_blocker(),
            Some(ConnectBlocker::FullProfileUnsupported)
        );
        // Непрочитанный черновик маршрутизации полный профиль тоже не касается.
        let revision = actor.routing_revision.take();
        assert_eq!(
            actor.connect_blocker(),
            Some(ConnectBlocker::FullProfileUnsupported)
        );
        actor.routing_revision = revision;
        let token = actor.selected_native_token.take();
        assert_eq!(
            actor.connect_blocker(),
            Some(ConnectBlocker::ProfileUnavailable)
        );
        actor.selected_native_token = token;
        actor.state.routing.local_vpn_direct = false;
        actor.state.ready = false;
        for value in [
            serde_json::json!({"command":"connect"}),
            serde_json::json!({"command":"check_tcp"}),
            serde_json::json!({"command":"routing_apply","expected_revision":1,"request_id":1,"source_generation":1,"snapshot_revision":1,"selected_profile_id":id}),
        ] {
            let failure = actor
                .source_command(serde_json::from_value(value).expect("команда"))
                .await
                .expect_err("native Run закрыт");
            assert_eq!(failure.key(), "profile_unavailable");
        }
        assert_eq!(
            serde_json::to_value(&actor.state.routing).expect("draft"),
            routing
        );
        let dto = serde_json::to_string(&actor.state.profiles).expect("DTO");
        assert!(!dto.contains("outbounds"));
        actor
            .source_command(Command::CatalogFavorite {
                kind: CatalogKind::Xray,
                id,
                page,
                value: true,
            })
            .await
            .expect("CAS favorite");
        assert!(
            actor
                .state
                .profiles
                .iter()
                .any(|row| row.id == id && row.favorite)
        );
        assert!(
            actor
                .catalog_selection(CatalogKind::Xray, id, page)
                .is_err()
        );
        actor.source_command(serde_json::from_value(serde_json::json!({"command":"add_source","name":"URI","url":"https://example.org/uri","local_exception":false,"route":"direct","hwid_enabled":false})).expect("источник")).await.expect("URI source");
        let uri_source = actor.state.source_id.expect("URI");
        actor.routing_repository().commit_snapshot(uri_source, 1, 0, yonik_linux::SnapshotInput { body: b"vless://00000000-0000-0000-0000-000000000001@example.org:443?security=tls#URI".to_vec(), metadata: b"{}".to_vec(), validators: None }).await.expect("URI snapshot");
        actor.sources().await.expect("источники");
        actor.state.source_id = actor
            .state
            .sources
            .iter()
            .find(|source| source.name == "URI")
            .map(|source| source.id);
        actor.page().await.expect("server page");
        assert!(actor.selected_native.is_none());
        let server_id = actor.state.profiles[0].id;
        assert_eq!(server_id, id, "пространства ID независимы");
        let server_page = actor.state.catalog_page;
        actor
            .source_command(Command::SelectCatalog {
                kind: CatalogKind::Server,
                id: server_id,
                page: server_page,
            })
            .await
            .expect("URI selection");
        assert!(actor.selected.is_some() && actor.selected_native.is_none());
        assert_eq!(actor.state.selected_kind, Some("server"));
        actor
            .source_command(Command::CatalogFavorite {
                kind: CatalogKind::Server,
                id: server_id,
                page: server_page,
                value: true,
            })
            .await
            .expect("server favorite CAS");
        assert!(actor.state.profiles[0].favorite);
        let stale_page = actor.state.catalog_page;
        actor.routing_repository().commit_snapshot(uri_source, 1, 1, yonik_linux::SnapshotInput {
            body: b"vless://00000000-0000-0000-0000-000000000002@example.org:443?security=tls#Changed".to_vec(),
            metadata: b"{}".to_vec(), validators: None,
        }).await.expect("новая revision");
        assert!(
            actor
                .source_command(Command::CatalogFavorite {
                    kind: CatalogKind::Server,
                    id: server_id,
                    page: stale_page,
                    value: false
                })
                .await
                .is_err()
        );
        actor.page().await.expect("новый snapshot");
        assert!(actor.selected.is_none() && actor.selected_native.is_none());
        actor.clear_selection();
        assert!(actor.selected_native.is_none() && actor.selected.is_none());
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("своя fixture");
    }
    #[tokio::test]
    async fn startup_сохраняет_server_цель_другого_источника() {
        let (mut actor, lock, path) = fixture().await;
        let mut sources = Vec::new();
        for name in ["Первый", "Целевой"] {
            actor
                .source_command(
                    serde_json::from_value(serde_json::json!({
                        "command": "add_source", "name": name, "url": "https://example.org/uri",
                        "local_exception": false, "route": "direct", "hwid_enabled": false
                    }))
                    .expect("источник"),
                )
                .await
                .expect("добавить без fetch");
            let id = actor.state.source_id.expect("источник");
            actor.routing_repository().commit_snapshot(id, 1, 0, yonik_linux::SnapshotInput {
                body: format!("vless://00000000-0000-0000-0000-000000000001@example.org:443?security=tls#{name}").into_bytes(),
                metadata: b"{}".to_vec(), validators: None,
            }).await.expect("snapshot");
            actor.page().await.expect("проекция");
            sources.push((id, actor.state.profiles[0].id));
        }
        let profile = actor
            .service()
            .select_profile(sources[1].1, actor.state.revision)
            .await
            .expect("проверенная цель");
        actor.state.source_id = Some(sources[0].0);
        actor
            .page()
            .await
            .expect("начальная страница первого источника");
        let expected = (
            profile.profile.source_id,
            profile.source_generation,
            profile.snapshot_generation,
            profile.snapshot_revision,
        );
        actor
            .startup_select_profile(profile)
            .await
            .expect("восстановить цель");
        assert_eq!(actor.catalog_coordinates, Some(expected));
        assert_eq!(actor.state.selected_kind, Some("server"));
        assert_eq!(actor.state.selected_profile, Some(sources[1].1));
        assert_eq!(
            actor.selected.as_ref().map(|p| p.profile.id),
            Some(sources[1].1)
        );
        assert!(actor.selected_native.is_none());
        actor
            .page()
            .await
            .expect("повторная страница тех же координат");
        assert!(actor.selected.is_some());
        let stale = actor
            .service()
            .select_profile(sources[1].1, actor.state.revision)
            .await
            .expect("цель перед обновлением");
        actor.routing_repository().commit_snapshot(sources[1].0, 1, 1, yonik_linux::SnapshotInput {
            body: b"vless://00000000-0000-0000-0000-000000000002@example.org:443?security=tls#Updated".to_vec(),
            metadata: b"{}".to_vec(), validators: None,
        }).await.expect("смена snapshot");
        assert_eq!(
            actor
                .startup_select_profile(stale)
                .await
                .expect_err("устаревшая цель")
                .0,
            "startup_binding"
        );
        assert!(actor.selected.is_none() && actor.state.selected_kind.is_none());
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("своя fixture");
    }
    /// Серверы подписки: идентичность профиля — сам сервер, а не имя.
    fn servers(items: &[(u8, &str)]) -> Vec<u8> {
        items
            .iter()
            .map(|(uuid, name)| {
                format!("vless://00000000-0000-0000-0000-0000000000{uuid:02}@example.org:443?security=tls#{name}")
            })
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes()
    }
    /// Actor с привязкой к собственной БД, как у обычного (не ephemeral) запуска.
    async fn bound(actor: &mut Actor, path: &Path) {
        actor.state.ephemeral = false;
        let database = actor
            .routing_repository()
            .database_identity()
            .await
            .expect("идентичность БД");
        actor.state.startup.owner =
            Some(crate::startup_identity::Identity::capture(path, database).expect("owner"));
    }
    fn stored_target(path: &Path) -> serde_json::Value {
        let stored: serde_json::Value = serde_json::from_slice(
            &std::fs::read(path.join("preferences.json")).expect("настройки"),
        )
        .expect("JSON");
        stored["autoconnect_target"].clone()
    }
    #[tokio::test]
    async fn цель_автоподключения_переживает_обновление_и_снимается_с_сервером() {
        use crate::startup_policy::{ProfileKind, Target};
        let (mut actor, lock, path) = fixture().await;
        bound(&mut actor, &path).await;
        actor.source_command(serde_json::from_value(serde_json::json!({"command":"add_source","name":"URI","url":"https://example.org/uri","local_exception":false,"route":"direct","hwid_enabled":false})).expect("источник")).await.expect("источник без fetch");
        let source = actor.state.source_id.expect("источник");
        let snapshot = |body| yonik_linux::SnapshotInput {
            body,
            metadata: b"{}".to_vec(),
            validators: None,
        };
        actor
            .routing_repository()
            .commit_snapshot(source, 1, 0, snapshot(servers(&[(1, "A"), (2, "B")])))
            .await
            .expect("первый снимок");
        actor.page().await.expect("страница");
        let id = actor
            .state
            .profiles
            .iter()
            .find(|row| row.name == "B")
            .expect("сервер B")
            .id;
        actor
            .select_catalog(CatalogKind::Server, id, actor.state.catalog_page)
            .await
            .expect("выбор B");
        let target = actor.selected_target().expect("цель");
        assert_eq!(target, Target::new(source, id, ProfileKind::Server));

        // Без привязки к БД (ephemeral) цель не записывается.
        actor.state.ephemeral = true;
        actor.remember_autoconnect_target(target.clone());
        assert!(actor.preferences.autoconnect_target.is_none());
        assert!(!path.join("preferences.json").exists());
        actor.state.ephemeral = false;

        // Успешное подключение записывает цель и снимает причину несостоявшегося
        // автоподключения с главного экрана и из раздела «Запуск»; повтор с той
        // же целью файл не трогает.
        actor.state.startup.block("startup_target_missing");
        actor.remember_autoconnect_target(target.clone());
        assert!(actor.state.startup.blocked_reason.is_none());
        assert!(actor.state.startup.error.is_none());
        assert_eq!(actor.state.startup.attempt, "blocked");
        assert_eq!(actor.preferences.autoconnect_target, Some(target.clone()));
        assert_eq!(actor.preferences.revision, 1);
        assert!(actor.state.startup.has_target);
        assert_eq!(actor.state.startup.revision, "1");
        assert_eq!(
            stored_target(&path),
            serde_json::json!({"source_id": source, "profile_id": id, "kind": "server"})
        );
        actor.remember_autoconnect_target(target.clone());
        assert_eq!(actor.preferences.revision, 1);
        let (_, reopened, warning) = Store::open(&path);
        assert!(!warning);
        assert_eq!(reopened.autoconnect_target, Some(target.clone()));
        assert_eq!(reopened.repository_identity, actor.state.startup.owner);

        // Обновление подписки с тем же сервером цель не ломает: id сохраняется.
        actor
            .routing_repository()
            .commit_snapshot(
                source,
                1,
                1,
                snapshot(servers(&[(3, "C"), (2, "B переименован")])),
            )
            .await
            .expect("обновление");
        actor.clear_selection();
        let located = actor.startup_locate(&target).await.expect("та же цель");
        assert_eq!(located.target(), target);
        actor.startup_apply(located).await.expect("выбор цели");
        assert_eq!(actor.selected_target(), Some(target.clone()));
        assert_eq!(actor.state.selected_name.as_deref(), Some("B переименован"));

        // Сервер исчез из подписки: цель не находится и снимается.
        actor
            .routing_repository()
            .commit_snapshot(source, 1, 2, snapshot(servers(&[(3, "C")])))
            .await
            .expect("сервер удалён");
        assert_eq!(
            actor.startup_locate(&target).await.err(),
            Some(startup_application::PROFILE_MISSING)
        );
        actor.forget_autoconnect_target(&target);
        assert!(actor.preferences.autoconnect_target.is_none());
        assert_eq!(actor.preferences.revision, 2);
        assert!(!actor.state.startup.has_target);
        assert!(stored_target(&path).is_null());
        // Удалённый источник — тоже исчезнувший профиль, а не сбой привязки.
        assert_eq!(
            actor
                .startup_locate(&Target::new(source + 100, id, ProfileKind::Server))
                .await
                .err(),
            Some(startup_application::PROFILE_MISSING)
        );
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("своя fixture");
    }
    #[tokio::test]
    async fn цель_полного_профиля_находится_по_идентичности() {
        use crate::startup_policy::{ProfileKind, Target};
        let (mut actor, lock, path) = fixture().await;
        bound(&mut actor, &path).await;
        let original = include_bytes!("../../../tests/fixtures/xray-full-profile-seven.json");
        actor.source_command(serde_json::from_value(serde_json::json!({"command":"add_source","name":"Полные профили","url":"https://example.org/native","local_exception":false,"route":"direct","hwid_enabled":false})).expect("источник")).await.expect("источник без fetch");
        let source = actor.state.source_id.expect("источник");
        actor
            .routing_repository()
            .commit_snapshot(
                source,
                1,
                0,
                yonik_linux::SnapshotInput {
                    body: original.to_vec(),
                    metadata: b"{}".to_vec(),
                    validators: None,
                },
            )
            .await
            .expect("DATA snapshot");
        actor.reload().await.expect("каталог");
        let id = actor.state.profiles[3].id;
        actor
            .select_catalog(CatalogKind::Xray, id, actor.state.catalog_page)
            .await
            .expect("выбор полного профиля");
        let target = actor.selected_target().expect("цель");
        assert_eq!(target, Target::new(source, id, ProfileKind::FullProfile));
        actor.remember_autoconnect_target(target.clone());
        assert_eq!(stored_target(&path)["kind"], "full_profile");

        actor.clear_selection();
        let located = actor.startup_locate(&target).await.expect("профиль");
        assert_eq!(located.target(), target);
        actor.startup_apply(located).await.expect("выбор цели");
        assert_eq!(actor.selected_target(), Some(target.clone()));
        assert!(actor.selected_native.is_some());
        // Тот же id в пространстве серверов — другой профиль.
        assert_eq!(
            actor
                .startup_locate(&Target::new(source, id, ProfileKind::Server))
                .await
                .err(),
            Some(startup_application::PROFILE_MISSING)
        );
        assert_eq!(
            actor
                .startup_locate(&Target::new(source, id + 1000, ProfileKind::FullProfile))
                .await
                .err(),
            Some(startup_application::PROFILE_MISSING)
        );
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("своя fixture");
    }
    #[tokio::test]
    async fn обновление_подписки_сохраняет_выбор_и_называет_исчезнувший_сервер() {
        let (mut actor, lock, path) = fixture().await;
        actor.presets = None;
        actor.source_command(serde_json::from_value(serde_json::json!({"command":"add_source","name":"URI","url":"https://example.org/uri","local_exception":false,"route":"direct","hwid_enabled":false})).expect("источник")).await.expect("источник без fetch");
        let source = actor.state.source_id.expect("источник");
        let snapshot = |body| yonik_linux::SnapshotInput {
            body,
            metadata: b"{}".to_vec(),
            validators: None,
        };
        actor
            .routing_repository()
            .commit_snapshot(source, 1, 0, snapshot(servers(&[(1, "A"), (2, "B")])))
            .await
            .expect("первый снимок");
        actor.page().await.expect("страница");
        let id = actor
            .state
            .profiles
            .iter()
            .find(|row| row.name == "B")
            .expect("сервер B")
            .id;
        actor
            .select_catalog(CatalogKind::Server, id, actor.state.catalog_page)
            .await
            .expect("выбор B");
        actor.state.ready = true;
        actor.emit();
        assert!(actor.state.can_connect);
        let target = actor.selected_target().expect("цель");

        // Новый снимок с тем же сервером: выбор привязан к новой ревизии.
        actor
            .routing_repository()
            .commit_snapshot(
                source,
                1,
                1,
                snapshot(servers(&[(3, "C"), (2, "B переименован")])),
            )
            .await
            .expect("обновление");
        actor
            .page_keeping_selection(Some(target.clone()), source)
            .await
            .expect("каталог");
        actor.emit();
        assert_eq!(actor.selected_target(), Some(target.clone()));
        assert_eq!(actor.state.selected_name.as_deref(), Some("B переименован"));
        assert_eq!(
            actor.selected.as_ref().map(|p| p.snapshot_revision),
            Some(actor.state.revision)
        );
        assert!(actor.state.can_connect);

        // Снимок другого источника выбор не трогает.
        actor
            .page_keeping_selection(Some(target.clone()), source + 100)
            .await
            .expect("каталог");
        assert_eq!(actor.selected_target(), Some(target.clone()));

        // Сервер исчез: выбор снят, причина названа, переход — к серверам.
        actor
            .routing_repository()
            .commit_snapshot(source, 1, 2, snapshot(servers(&[(3, "C")])))
            .await
            .expect("сервер удалён");
        actor
            .page_keeping_selection(Some(target), source)
            .await
            .expect("каталог");
        actor.emit();
        assert!(actor.selected_target().is_none());
        assert!(actor.state.selected_name.is_none());
        assert_eq!(
            actor.connect_blocker(),
            Some(ConnectBlocker::ProfileRemoved)
        );
        assert_eq!(
            serde_json::to_value(actor.state.connect_blocker).expect("dto"),
            serde_json::json!({"code": "profile_removed", "target": "servers"})
        );
        assert!(!actor.state.can_connect);
        // Тот же каталог без нового снимка причину сохраняет, новый выбор снимает.
        actor.page().await.expect("каталог");
        assert_eq!(
            actor.connect_blocker(),
            Some(ConnectBlocker::ProfileRemoved)
        );
        let other = actor.state.profiles[0].id;
        actor
            .select_catalog(CatalogKind::Server, other, actor.state.catalog_page)
            .await
            .expect("выбор C");
        actor.emit();
        assert!(actor.state.can_connect);
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("своя fixture");
    }
    #[tokio::test]
    async fn обновление_подписки_сохраняет_выбранный_полный_профиль_и_вид_списка() {
        use crate::startup_policy::{ProfileKind, Target};
        let (mut actor, lock, path) = fixture().await;
        actor.presets = None;
        let original = include_bytes!("../../../tests/fixtures/xray-full-profile-seven.json");
        actor.source_command(serde_json::from_value(serde_json::json!({"command":"add_source","name":"Полные профили","url":"https://example.org/native","local_exception":false,"route":"direct","hwid_enabled":false})).expect("источник")).await.expect("источник без fetch");
        let source = actor.state.source_id.expect("источник");
        let snapshot = || yonik_linux::SnapshotInput {
            body: original.to_vec(),
            metadata: b"{}".to_vec(),
            validators: None,
        };
        actor
            .routing_repository()
            .commit_snapshot(source, 1, 0, snapshot())
            .await
            .expect("DATA snapshot");
        actor.reload().await.expect("каталог");
        let id = actor.state.profiles[3].id;
        actor
            .select_catalog(CatalogKind::Xray, id, actor.state.catalog_page)
            .await
            .expect("выбор полного профиля");
        let target = actor.selected_target().expect("цель");
        assert_eq!(target, Target::new(source, id, ProfileKind::FullProfile));
        // Поиск скрыл выбранный профиль: повторный выбор его всё равно находит,
        // а поиск пользователя остаётся.
        actor.state.search = "нет такого профиля".into();
        actor.page().await.expect("поиск");
        assert!(actor.state.profiles.is_empty());
        assert_eq!(actor.selected_target(), Some(target.clone()));

        actor
            .routing_repository()
            .commit_snapshot(source, 1, 1, snapshot())
            .await
            .expect("тот же снимок с новой ревизией");
        actor
            .page_keeping_selection(Some(target.clone()), source)
            .await
            .expect("каталог");
        assert_eq!(actor.selected_target(), Some(target));
        assert!(actor.selected_native.is_some());
        assert_eq!(actor.state.search, "нет такого профиля");
        assert!(actor.state.profiles.is_empty());
        actor.state.ready = true;
        actor.emit();
        assert_ne!(
            actor.connect_blocker(),
            Some(ConnectBlocker::ProfileRemoved)
        );
        assert_ne!(
            actor.connect_blocker(),
            Some(ConnectBlocker::ProfileUnavailable)
        );
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("своя fixture");
    }
    #[test]
    fn цель_записывается_только_после_успешного_запуска_туннеля() {
        // Запись цели — в ветке результата Connect без устаревания и только при
        // состояниях запуска туннеля; цель берётся из профиля самого Connect.
        let source = include_str!("backend.rs");
        let success = source
            .split("if flight.connecting && matches!(state, SystemState::TunnelStarting | SystemState::VerifiedRules) {")
            .nth(1)
            .and_then(|rest| rest.split('}').next())
            .expect("ветка успешного Connect");
        assert!(success.contains("actor.remember_autoconnect_target(target)"));
        // Оба пути Connect: полный профиль и политика (включая «Переподключиться»).
        let production = source
            .split("mod routing_regressions {")
            .next()
            .expect("код до тестов");
        assert_eq!(
            production
                .matches("flight.autoconnect_target = actor.selected_target();")
                .count(),
            2
        );
    }
    async fn send(actor: &mut Actor, value: serde_json::Value) -> Result<()> {
        actor
            .command(serde_json::from_value(value).expect("контракт команды редактора"))
            .await
    }
    #[tokio::test]
    async fn сохранённое_ядро_v3_не_читается_и_не_записывается() {
        let (mut actor, lock, path) = fixture().await;
        {
            use std::io::Write as _;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path.join("preferences.json"))
                .expect("настройки v3");
            file.write_all(br#"{"version":3,"engine":"sing-box","port":null,"probe_url":"https://www.gstatic.com/generate_204","probe_status":204,"language":"ru","subscription_interval_seconds":86400,"subscription_background":false}"#)
                .expect("запись fixture");
        }
        let (store, preferences, warning) = Store::open(&path);
        assert!(!warning);
        actor.preferences_store = store;
        actor.preferences = preferences;
        send(
            &mut actor,
            serde_json::json!({"command":"set_language","language":"en"}),
        )
        .await
        .expect("другая настройка");
        // Первая запись переводит файл в v4 без снятых полей (ADR-016).
        let stored: serde_json::Value = serde_json::from_slice(
            &std::fs::read(path.join("preferences.json")).expect("настройки"),
        )
        .expect("JSON");
        assert_eq!(stored["version"], crate::preferences::VERSION);
        assert_eq!(stored["language"], "en");
        for removed in [
            "engine",
            "port",
            "probe_url",
            "probe_status",
            "subscription_interval_seconds",
            "subscription_background",
        ] {
            assert!(stored.get(removed).is_none(), "{removed}");
        }
        actor.state.ready = true;
        actor.emit();
        assert_eq!(actor.state.connection_engine().engine(), Engine::Xray);
        assert_eq!(
            actor.connect_blocker(),
            Some(ConnectBlocker::ProfileRequired)
        );
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("очистка fixture");
    }
    fn put(id: u64, revision: i64, request: u64, create: bool) -> serde_json::Value {
        serde_json::json!({"command":"edit_routing","expected_revision":revision,"request_id":request,"create":create,"confirm_broad":false,"rule":{"id":id,"enabled":true,"executables":[],"domains":["example.org"],"destinations":[],"action":"proxy"}})
    }
    fn seed_preset(actor: &mut Actor, path: &std::path::Path) {
        let directory = path.join("presets");
        let store = yonik_linux::presets::Store::open(&directory).expect("store");
        let resource = |sha256: &str| yonik_linux::presets::Resource {
            url: "https://example.org/list".into(),
            revision: "v1".into(),
            sha256: sha256.into(),
        };
        store
            .install(
                yonik_linux::presets::Metadata {
                    source_id: "fixture".into(),
                    version: "v1".into(),
                    format: "plain-domain-cidr-v1".into(),
                    checked_at_unix: 1,
                    enabled: false,
                    domains: resource(
                        "04e512879df7acb18392404d982a1b179e94c20b53ee03b75538624863d89e96",
                    ),
                    ips: resource(
                        "1056040935d29c506274717d77a7388683810fd7ae430176f81a59de1270c994",
                    ),
                },
                b"example.org\n".to_vec(),
                b"0.0.0.0/0\n".to_vec(),
            )
            .expect("install");
        actor.presets = Some(Arc::new(
            super::presets::Controller::open(&directory).expect("controller"),
        ));
    }
    #[test]
    fn проверка_пресета_в_ядре_снята() {
        // Конфиг проверяет helper при Connect; локальной проверки в ядре нет.
        let command =
            serde_json::json!({"command":"preset_validate","request_id":1,"expected_revision":0});
        assert!(serde_json::from_value::<Command>(command).is_err());
        let status = serde_json::to_value(super::presets::Status::default()).expect("DTO");
        for removed in ["host_validated", "validation_scope", "compiler_error"] {
            assert!(status.get(removed).is_none(), "{removed}");
        }
    }
    #[test]
    fn preset_ack_identifiers_preserve_javascript_integer_precision() {
        for command in [
            serde_json::json!({"command":"preset_prepare","target":"8.8.8.8","request_id":9_007_199_254_740_992_u64}),
            serde_json::json!({"command":"preset_rollback","request_id":9_007_199_254_740_992_u64}),
        ] {
            let command: Command = serde_json::from_value(command).expect("command");
            assert!(super::validate(&command).is_err());
        }
    }
    fn simple(
        mode: &str,
        lan: bool,
        ru: bool,
        vpn: bool,
        revision: i64,
        request: u64,
    ) -> serde_json::Value {
        serde_json::json!({"command":"routing_simple","mode":mode,"lan":lan,"ru_direct":ru,
            "local_vpn":vpn,"expected_revision":revision,"request_id":request})
    }
    async fn stored_draft(actor: &Actor) -> crate::editor::Draft {
        let (_, raw) = actor
            .routing_repository()
            .routing_draft()
            .await
            .expect("хранилище")
            .expect("черновик");
        crate::editor::Draft::parse(std::str::from_utf8(&raw).expect("UTF-8")).expect("черновик")
    }
    #[tokio::test]
    async fn обновление_без_черновика_сохраняет_прежнюю_маршрутизацию() {
        use crate::editor::RoutingMode;
        let (mut actor, lock, path) = fixture().await;
        let previous = |actor: &Actor| {
            let routing = &actor.state.routing;
            assert_eq!(routing.effective_mode(), RoutingMode::All);
            assert!(!routing.ru_direct_enabled() && !routing.local_vpn_direct);
            assert_eq!(
                routing_exclusions(routing),
                yonik_linux::system_client::LocalExclusions {
                    lan: true,
                    local_vpn: false
                }
            );
            // Черновик не записывается: откат читает БД как прежде.
            assert_eq!(actor.routing_revision, Some(0));
        };
        // Настройки v3 прежней версии без строки routing_draft.
        actor.restore_routing(true).await;
        previous(&actor);
        assert!(
            actor
                .routing_repository()
                .routing_draft()
                .await
                .expect("хранилище")
                .is_none()
        );
        // Подписка без файла настроек — тоже установка прежней версии.
        actor
            .routing_repository()
            .create_source(b"fixture".to_vec())
            .await
            .expect("источник");
        actor.state.routing = crate::editor::Draft::new_install(presets::BUILTIN_SNAPSHOT);
        actor.restore_routing(false).await;
        previous(&actor);
        assert!(
            actor
                .routing_repository()
                .routing_draft()
                .await
                .expect("хранилище")
                .is_none()
        );
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("fixture");
    }
    #[tokio::test]
    async fn новая_установка_сохраняет_умолчания_при_первом_запуске() {
        use crate::editor::RoutingMode;
        let (mut actor, lock, path) = fixture().await;
        let defaults = |actor: &Actor| {
            let routing = &actor.state.routing;
            assert_eq!(routing.effective_mode(), RoutingMode::Rules);
            assert!(routing.effective_lan() && routing.local_vpn_direct);
            assert_eq!(
                routing.active_preset().map(|r| r.snapshot.as_str()),
                Some(presets::BUILTIN_SNAPSHOT)
            );
        };
        actor.restore_routing(false).await;
        defaults(&actor);
        assert_eq!(actor.routing_revision, Some(1));
        let stored = stored_draft(&actor).await;
        assert_eq!(stored.json(), actor.state.routing.json());
        assert!(stored.mode.is_none() && stored.lan_direct.is_none());
        // Следующий запуск после добавления подписки не принимает установку
        // за обновление: умолчания уже сохранены.
        actor
            .routing_repository()
            .create_source(b"fixture".to_vec())
            .await
            .expect("источник");
        actor.state.routing = crate::editor::Draft::default();
        actor.routing_revision = Some(0);
        actor.restore_routing(true).await;
        defaults(&actor);
        assert_eq!(actor.routing_revision, Some(1));
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("fixture");
    }
    #[tokio::test]
    async fn routing_simple_сохраняет_выбор_одной_ревизией_и_проверяет_cas() {
        use crate::editor::RoutingMode;
        let (mut actor, lock, path) = fixture().await;
        actor.presets = None;
        // Черновик без явного выбора и без правил отправлял всё в прокси.
        assert_eq!(actor.state.routing.effective_mode(), RoutingMode::All);
        send(&mut actor, simple("rules", false, true, true, 0, 1))
            .await
            .expect("простой выбор");
        assert_eq!(actor.routing_revision, Some(1));
        let ack = actor.state.routing_ack.as_ref().expect("ACK");
        assert_eq!((ack.request_id, ack.error), (1, None));
        let saved = stored_draft(&actor).await;
        assert_eq!(saved.mode, Some(RoutingMode::Rules));
        assert_eq!(saved.lan_direct, Some(false));
        assert!(saved.local_vpn_direct);
        let reference = saved.ru_direct.as_ref().expect("RU Direct");
        assert!(reference.enabled && reference.snapshot == presets::BUILTIN_SNAPSHOT);
        actor.emit();
        assert_eq!(actor.state.routing_mode, RoutingMode::Rules);
        assert!(!actor.state.routing_lan_direct);
        assert!(actor.state.routing_local_vpn_direct && actor.state.routing_ru_direct);
        assert_eq!(
            routing_exclusions(&actor.state.routing),
            yonik_linux::system_client::LocalExclusions {
                lan: false,
                local_vpn: true
            }
        );

        // Чужая ревизия отклоняется без записи.
        assert_eq!(
            send(&mut actor, simple("all", true, true, true, 0, 2))
                .await
                .expect_err("устаревшая ревизия")
                .0,
            "routing_stale"
        );
        assert_eq!(actor.routing_revision, Some(1));
        assert_eq!(actor.state.routing.mode, Some(RoutingMode::Rules));
        let ack = actor.state.routing_ack.as_ref().expect("ACK");
        assert_eq!((ack.request_id, ack.error), (2, Some("routing_stale")));

        // Выключение RU Direct оставляет ссылку, «Всё через VPN» её не трогает.
        send(&mut actor, simple("all", true, false, false, 1, 3))
            .await
            .expect("всё через VPN");
        assert_eq!(actor.routing_revision, Some(2));
        let saved = stored_draft(&actor).await;
        assert_eq!(saved.mode, Some(RoutingMode::All));
        assert!(saved.ru_direct.as_ref().is_some_and(|r| !r.enabled));
        assert_eq!(
            routing_exclusions(&actor.state.routing),
            yonik_linux::system_client::LocalExclusions {
                lan: true,
                local_vpn: false
            }
        );

        // Включение при уже действующем своём списке не подменяет его встроенным.
        let custom = "b".repeat(64);
        actor.state.routing.ru_direct = Some(crate::editor::PresetReference {
            snapshot: custom.clone(),
            enabled: true,
        });
        send(&mut actor, simple("all", false, true, false, 2, 4))
            .await
            .expect("свой список сохраняется");
        let saved = stored_draft(&actor).await;
        assert_eq!(
            saved.ru_direct.as_ref().map(|r| r.snapshot.as_str()),
            Some(custom.as_str())
        );
        // Своего списка без store нет: в «Всё через VPN» он не разрешается и не
        // блокирует, в «По правилам» сохранение отклоняется.
        actor.state.ready = true;
        actor.emit();
        assert!(actor.state.routing_preset.is_none());
        assert_eq!(
            send(&mut actor, simple("rules", false, true, false, 3, 5))
                .await
                .expect_err("пресет недоступен")
                .0,
            "storage"
        );
        assert_eq!(actor.routing_revision, Some(3));
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("fixture");
    }
    #[tokio::test]
    async fn всё_через_vpn_не_применяет_и_не_удаляет_свои_правила() {
        use crate::editor::RoutingMode;
        let (mut actor, lock, path) = fixture().await;
        actor.presets = None;
        send(
            &mut actor,
            serde_json::json!({"command":"edit_routing","expected_revision":0,"request_id":1,
                "create":true,"confirm_broad":false,"rule":{"id":1,"enabled":true,
                "executables":[],"domains":[],"destinations":["192.0.2.0/24"],"action":"direct"}}),
        )
        .await
        .expect("правило");
        assert_eq!(actor.state.routing.effective_mode(), RoutingMode::Rules);
        let explain = |actor: &Actor| {
            actor
                .state
                .routing
                .explain_with_policy(
                    "192.0.2.7",
                    actor
                        .effective_policy(&actor.state.routing)
                        .expect("политика"),
                )
                .expect("объяснение")
        };
        assert_eq!(explain(&actor)["action"], "Direct");
        send(&mut actor, simple("all", false, false, false, 1, 2))
            .await
            .expect("всё через VPN");
        let policy = actor
            .effective_policy(&actor.state.routing)
            .expect("политика");
        assert!(policy.user_rules.is_empty() && policy.preset_rules.is_empty());
        assert_eq!(policy.default_action, yonik_domain::Action::Proxy);
        assert_eq!(explain(&actor)["action"], "Proxy");
        let (inline, revision) = actor.current_inline_policy().expect("политика System");
        assert_eq!(revision, 2);
        assert!(inline.policy().policy().user_rules.is_empty());
        assert_eq!(
            stored_draft(&actor).await.rules.len(),
            1,
            "правило сохранено"
        );
        send(&mut actor, simple("rules", false, false, false, 2, 3))
            .await
            .expect("по правилам");
        assert_eq!(explain(&actor)["action"], "Direct");
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("fixture");
    }
    #[test]
    fn routing_simple_отклоняет_неизвестный_режим() {
        let mut command = simple("rules", true, true, true, 0, 1);
        assert!(serde_json::from_value::<Command>(command.clone()).is_ok());
        command["mode"] = serde_json::json!("global");
        assert!(serde_json::from_value::<Command>(command.clone()).is_err());
        let legacy = serde_json::json!({"command":"routing_local_vpn","enabled":true,
            "expected_revision":0,"request_id":1});
        assert!(serde_json::from_value::<Command>(legacy).is_err());
    }
    #[tokio::test]
    async fn builtin_ru_direct_connects_in_system_mode_with_the_full_policy() {
        let (mut actor, lock, path) = fixture().await;
        actor.presets = None;
        actor
            .source_command(
                serde_json::from_value(serde_json::json!({
                    "command": "add_source", "name": "ru", "url": "https://example.org/uri",
                    "local_exception": false, "route": "direct", "hwid_enabled": false
                }))
                .expect("источник"),
            )
            .await
            .expect("добавить без fetch");
        let source = actor.state.source_id.expect("источник");
        actor.routing_repository().commit_snapshot(source, 1, 0, yonik_linux::SnapshotInput {
            body: b"vless://00000000-0000-0000-0000-000000000001@example.org:443?security=tls&sni=edge.example#ru".to_vec(),
            metadata: b"{}".to_vec(), validators: None,
        }).await.expect("snapshot");
        actor.page().await.expect("проекция");
        let profile = actor
            .service()
            .select_profile(actor.state.profiles[0].id, actor.state.revision)
            .await
            .expect("цель");
        actor.startup_select_profile(profile).await.expect("выбор");
        actor.state.ready = true;
        send(
            &mut actor,
            serde_json::json!({"command":"preset_activate","enabled":true,"builtin":true,
                "expected_revision":0,"request_id":1}),
        )
        .await
        .expect("включение встроенного источника");
        actor.emit();
        assert!(actor.state.system_preset_ready());
        assert!(
            actor.state.can_connect,
            "RU Direct работает в системном подключении"
        );

        // System получает полную политику с пресетом.
        let (inline, _) = actor
            .current_inline_policy()
            .expect("политика System с пресетом");
        let wire = inline.policy();
        assert_eq!(wire.policy().preset_rules.len(), 2);
        // Больше 64 точечных префиксов helper: нужен публичный Direct worker.
        assert!(wire.enabled_direct_prefixes().count() > 64);
        let domain = "api.gosuslugi.ru".parse().expect("домен");
        assert!(wire.policy().preset_rules.iter().any(|rule| {
            rule.action == yonik_domain::Action::Direct
                && rule
                    .conditions
                    .domains
                    .iter()
                    .any(|pattern| pattern.matches(&domain))
        }));

        // Полный запрос Prepare (сервер и политика с пресетом) в лимите D-Bus.
        let server = yonik_import::ServerIntent::from_server(
            &actor.selected.as_ref().expect("выбранный сервер").server,
        )
        .expect("сервер");
        let request = serde_json::json!({"version":1,"mode":"system_profile_policy",
            "engine":"xray","kill_switch":true,"server":server,"policy":wire})
        .to_string();
        assert!(request.len() < 64 * 1024, "{}", request.len());

        // Сети других VPN и LAN исключает helper: подключение доступно, в
        // запрос уходит только намерение, и он остаётся в лимите D-Bus.
        send(&mut actor, simple("rules", true, true, true, 1, 2))
            .await
            .expect("исключения");
        actor.emit();
        assert!(actor.state.can_connect);
        assert!(actor.current_inline_policy().is_ok());
        let exclusions = routing_exclusions(&actor.state.routing);
        assert!(exclusions.lan && exclusions.local_vpn);
        let request = serde_json::json!({"version":1,"mode":"system_profile_policy",
            "engine":"xray","kill_switch":true,"server":server,"policy":wire,
            "exclusions":exclusions})
        .to_string();
        assert!(request.len() < 64 * 1024, "{}", request.len());
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("fixture");
    }
    /// Каждая причина недоступности Connect воспроизводится минимальным
    /// изменением готового состояния; `can_connect` совпадает с её отсутствием.
    #[tokio::test]
    async fn connect_blocker_называет_каждую_причину_и_совпадает_с_can_connect() {
        let (mut actor, lock, path) = fixture().await;
        actor.presets = None;
        actor
            .source_command(
                serde_json::from_value(serde_json::json!({
                    "command": "add_source", "name": "blocker", "url": "https://example.org/uri",
                    "local_exception": false, "route": "direct", "hwid_enabled": false
                }))
                .expect("источник"),
            )
            .await
            .expect("добавить без fetch");
        let source = actor.state.source_id.expect("источник");
        actor.routing_repository().commit_snapshot(source, 1, 0, yonik_linux::SnapshotInput {
            body: b"vless://00000000-0000-0000-0000-000000000001@example.org:443?security=tls&sni=edge.example#blocker".to_vec(),
            metadata: b"{}".to_vec(), validators: None,
        }).await.expect("snapshot");
        actor.page().await.expect("проекция");
        let profile = actor
            .service()
            .select_profile(actor.state.profiles[0].id, actor.state.revision)
            .await
            .expect("цель");
        actor.startup_select_profile(profile).await.expect("выбор");
        actor.state.ready = true;
        let check = |actor: &mut Actor, expected: Option<ConnectBlocker>| {
            actor.emit();
            assert_eq!(actor.connect_blocker(), expected);
            assert_eq!(actor.state.can_connect, expected.is_none());
            assert_eq!(
                actor.state.connect_blocker,
                expected.map(ConnectBlocker::dto)
            );
        };
        check(&mut actor, None);

        // Временные причины идут раньше устранимых.
        let rule = |version: u8, extra: serde_json::Value| {
            let mut rule = serde_json::json!({"id": 3, "enabled": true, "executables": [],
                "domains": [], "destinations": [], "action": "proxy"});
            rule.as_object_mut()
                .expect("правило")
                .extend(extra.as_object().expect("поля").clone());
            serde_json::from_value::<crate::editor::Draft>(serde_json::json!({
                "version": version, "default_action": "proxy", "rules": [rule]
            }))
            .expect("черновик")
        };
        let transport = rule(
            3,
            serde_json::json!({"platform_sources": [], "transport": {"transport_protocols": ["tcp"]}}),
        );
        actor.state.routing = transport.clone();
        actor.state.ready = false;
        check(&mut actor, Some(ConnectBlocker::Initializing));
        actor.state.ready = true;
        actor.state.can_stop = true;
        check(&mut actor, Some(ConnectBlocker::Busy));
        actor.state.can_stop = false;
        actor.state.busy = true;
        check(&mut actor, Some(ConnectBlocker::Busy));
        actor.state.busy = false;
        actor.state.system_busy = true;
        check(&mut actor, Some(ConnectBlocker::HelperBusy));
        actor.state.system_busy = false;
        actor.state.pending = Some(PendingDto {
            accepted: 0,
            rejected: 0,
            flagged: 0,
            native_json: false,
            rows: Vec::new(),
            rows_total: 0,
            rows_offset: 0,
        });
        check(&mut actor, Some(ConnectBlocker::ReviewRequired));
        actor.state.pending = None;

        // Сервер, работавший только через локальный прокси, — раньше
        // причин маршрутизации: правила для него чинить бессмысленно.
        let reality_h2 = yonik_import::import_bytes(LEGACY_REALITY_H2.as_bytes().to_vec())
            .expect("REALITY h2")
            .servers
            .remove(0);
        let supported = std::mem::replace(
            &mut actor.selected.as_mut().expect("выбор").server,
            reality_h2,
        );
        check(&mut actor, Some(ConnectBlocker::ServerUnsupportedSystem));
        assert_eq!(
            serde_json::to_value(actor.state.connect_blocker).expect("dto"),
            serde_json::json!({"code": "server_unsupported_system", "target": "servers"})
        );
        actor.selected.as_mut().expect("выбор").server = supported;

        // Черновик не прочитан при старте: причина раньше остальных причин
        // маршрутизации, без перехода в GUI.
        let revision = actor.routing_revision.take();
        check(&mut actor, Some(ConnectBlocker::RoutingStorage));
        assert_eq!(
            serde_json::to_value(actor.state.connect_blocker).expect("dto"),
            serde_json::json!({"code": "routing_storage"})
        );
        actor.routing_revision = revision;

        // Транспортное условие не поддерживается системным подключением.
        check(
            &mut actor,
            Some(ConnectBlocker::RoutingRuleUnsupported { rule_id: 3 }),
        );
        // «Всё через VPN» сохранённое правило не применяет, поэтому оно не
        // блокирует подключение и не удаляется.
        actor.state.routing.mode = Some(crate::editor::RoutingMode::All);
        check(&mut actor, None);
        assert_eq!(actor.state.routing.rules.len(), 1);
        // Правило по программе поддерживается (атрибуцию проверяет helper), но
        // helper не совмещает атрибуцию с исключениями LAN и других VPN.
        // Черновик прежней версии без выбора LAN подключается как раньше:
        // LAN по умолчанию для него выключена.
        actor.state.routing = rule(1, serde_json::json!({"executables": ["/fixture/app"]}));
        assert_eq!(actor.state.routing.lan_direct, None);
        check(&mut actor, None);
        actor.state.routing.lan_direct = Some(true);
        check(&mut actor, Some(ConnectBlocker::RoutingExclusionsAppRules));
        assert_eq!(
            serde_json::to_value(actor.state.connect_blocker).expect("dto"),
            serde_json::json!({"code": "routing_exclusions_app_rules", "target": "routing_rules"})
        );
        actor.state.routing.lan_direct = Some(false);
        check(&mut actor, None);
        actor.state.routing.local_vpn_direct = true;
        check(&mut actor, Some(ConnectBlocker::RoutingExclusionsAppRules));
        actor.state.routing = crate::editor::Draft::default();
        actor.state.routing.version = 0;
        check(&mut actor, Some(ConnectBlocker::RoutingInvalid));
        // Сети других VPN исключает helper: пункт больше не блокирует Connect.
        actor.state.routing = crate::editor::Draft::default();
        actor.state.routing.local_vpn_direct = true;
        check(&mut actor, None);
        actor.state.routing = crate::editor::Draft {
            ru_direct: Some(crate::editor::PresetReference {
                snapshot: "a".repeat(64),
                enabled: true,
            }),
            ..crate::editor::Draft::default()
        };
        // Без store пресет не разрешается.
        check(&mut actor, Some(ConnectBlocker::RoutingPresetUnavailable));
        // Сломанные правила при включённом встроенном RU Direct — причина в
        // правилах, а не в пресете, хотя кеш пресета из-за них пуст.
        // Кеш сбрасывается, как при замене черновика командой.
        let builtin = crate::editor::Draft {
            ru_direct: Some(crate::editor::PresetReference {
                snapshot: presets::BUILTIN_SNAPSHOT.into(),
                enabled: true,
            }),
            ..crate::editor::Draft::default()
        };
        actor.state.routing = crate::editor::Draft {
            version: 0,
            ..builtin.clone()
        };
        actor.state.routing_preset = None;
        check(&mut actor, Some(ConnectBlocker::RoutingInvalid));
        assert!(
            !actor.state.system_preset_ready(),
            "пресет поверх сломанных правил не разрешается"
        );
        actor.state.routing = builtin;
        actor.state.routing_preset = None;
        check(&mut actor, None);
        // Битая ссылка на снимок RU Direct — причина в пресете.
        actor.state.routing = crate::editor::Draft {
            ru_direct: Some(crate::editor::PresetReference {
                snapshot: "not-a-snapshot".into(),
                enabled: true,
            }),
            ..crate::editor::Draft::default()
        };
        check(&mut actor, Some(ConnectBlocker::RoutingPresetUnavailable));

        // Подключение всегда идёт через Xray; выбор ядра прежних версий
        // при чтении настроек отбрасывается.
        actor.state.routing = crate::editor::Draft::default();
        check(&mut actor, None);
        assert_eq!(actor.state.connection_engine().engine(), Engine::Xray);

        // Без выбранного профиля причина — выбор сервера.
        actor.selected = None;
        check(&mut actor, Some(ConnectBlocker::ProfileRequired));
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("fixture");
    }
    /// «Переподключиться» предлагается только при смене действующей политики
    /// и заранее называет причину, по которой новая сессия будет отклонена:
    /// GUI не разрывает сессию, которую не сможет восстановить.
    #[tokio::test]
    async fn переподключение_следует_действующей_политике_и_называет_блокер() {
        let (mut actor, lock, path) = fixture().await;
        actor.presets = None;
        actor
            .source_command(
                serde_json::from_value(serde_json::json!({
                    "command": "add_source", "name": "reconnect", "url": "https://example.org/uri",
                    "local_exception": false, "route": "direct", "hwid_enabled": false
                }))
                .expect("источник"),
            )
            .await
            .expect("добавить без fetch");
        let source = actor.state.source_id.expect("источник");
        actor.routing_repository().commit_snapshot(source, 1, 0, yonik_linux::SnapshotInput {
            body: b"vless://00000000-0000-0000-0000-000000000001@example.org:443?security=tls&sni=edge.example#reconnect".to_vec(),
            metadata: b"{}".to_vec(), validators: None,
        }).await.expect("snapshot");
        actor.page().await.expect("проекция");
        let profile = actor
            .service()
            .select_profile(actor.state.profiles[0].id, actor.state.revision)
            .await
            .expect("цель");
        actor.startup_select_profile(profile).await.expect("выбор");
        actor.state.ready = true;
        send(&mut actor, simple("all", true, false, false, 0, 1))
            .await
            .expect("всё через VPN");
        // Сессию отмечает так же Connect: ревизия и отпечаток черновика.
        actor.state.can_stop = true;
        actor.state.active_routing_revision = actor.routing_revision;
        actor.state.active_routing_fingerprint = Some(actor.state.routing.effective_fingerprint());
        actor.emit();
        assert!(!actor.state.routing_reconnect_needed);
        assert!(actor.state.reconnect_blocker.is_none());

        // Своё правило в «Всё через VPN» не действует: ревизия новая, а
        // политика сессии прежняя.
        send(
            &mut actor,
            serde_json::json!({"command":"edit_routing","expected_revision":1,"request_id":2,
                "create":true,"confirm_broad":false,"rule":{"id":1,"enabled":true,
                "executables":["/fixture/app"],"domains":[],"destinations":[],"action":"direct"}}),
        )
        .await
        .expect("правило");
        actor.emit();
        assert_ne!(actor.state.active_routing_revision, actor.routing_revision);
        assert!(!actor.state.routing_reconnect_needed);

        // «По правилам» включает правило по приложению вместе с LAN: helper
        // такую сессию отклонит, причина видна до Stop.
        send(&mut actor, simple("rules", true, false, false, 2, 3))
            .await
            .expect("по правилам");
        actor.emit();
        assert!(actor.state.routing_reconnect_needed);
        assert_eq!(
            actor.state.connect_blocker,
            Some(ConnectBlocker::Busy.dto())
        );
        assert_eq!(
            actor.state.reconnect_blocker,
            Some(ConnectBlocker::RoutingExclusionsAppRules.dto())
        );
        let snapshot = serde_json::to_value(&actor.state).expect("снимок");
        assert_eq!(snapshot["routing_reconnect_needed"], true);
        assert_eq!(
            snapshot["reconnect_blocker"]["code"],
            "routing_exclusions_app_rules"
        );

        // Без исключений переподключиться можно.
        send(&mut actor, simple("rules", false, false, false, 3, 4))
            .await
            .expect("без LAN");
        actor.emit();
        assert!(actor.state.routing_reconnect_needed);
        assert!(actor.state.reconnect_blocker.is_none());

        // Возврат к применённой политике снимает предложение, без сессии его нет.
        send(&mut actor, simple("all", true, false, false, 4, 5))
            .await
            .expect("обратно");
        actor.emit();
        assert!(!actor.state.routing_reconnect_needed);
        send(&mut actor, simple("rules", false, false, false, 5, 6))
            .await
            .expect("по правилам");
        actor.state.can_stop = false;
        actor.emit();
        assert!(!actor.state.routing_reconnect_needed);
        assert!(actor.state.reconnect_blocker.is_none());
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("fixture");
    }
    #[tokio::test]
    async fn builtin_ru_direct_activates_without_a_custom_snapshot() {
        let (mut actor, lock, path) = fixture().await;
        actor.presets = None;
        send(
            &mut actor,
            serde_json::json!({"command":"preset_activate","enabled":true,"builtin":true,
                "expected_revision":0,"request_id":1}),
        )
        .await
        .expect("включение встроенного источника");
        let policy = actor
            .effective_policy(&actor.state.routing)
            .expect("политика");
        assert_eq!(policy.preset_rules.len(), 2);
        assert!(inline_policy_conversion::inline_policy(&policy).is_ok());
        let domain = "api.gosuslugi.ru".parse().expect("домен");
        assert!(
            policy.preset_rules[0]
                .conditions
                .domains
                .iter()
                .any(|rule| rule.matches(&domain))
        );
        for (address, expected) in [
            ("5.45.192.1", yonik_domain::Route::Direct),
            ("2001:67c:28bc::1", yonik_domain::Route::Direct),
            ("8.8.8.8", yonik_domain::Route::Proxy),
        ] {
            let decision = policy.evaluate(&yonik_domain::Flow {
                executable: None,
                destination: address.parse().expect("IP-адрес"),
            });
            assert_eq!(decision.action, expected);
        }
        send(
            &mut actor,
            serde_json::json!({"command":"preset_activate","enabled":false,"builtin":true,
                "expected_revision":1,"request_id":2}),
        )
        .await
        .expect("выключение встроенного источника");
        assert!(
            actor
                .effective_policy(&actor.state.routing)
                .expect("политика")
                .preset_rules
                .is_empty()
        );
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("fixture");
    }
    #[tokio::test]
    async fn preset_activation_is_revision_checked_and_preserves_user_rules() {
        let (mut actor, lock, path) = fixture().await;
        seed_preset(&mut actor, &path);
        send(&mut actor, put(1, 0, 1, true))
            .await
            .expect("user rule");
        let rules = serde_json::to_value(&actor.state.routing.rules).expect("rules");
        send(&mut actor, serde_json::json!({"command":"preset_activate", "enabled":true,"expected_revision":1,"request_id":2})).await.expect("activate");
        let reference = actor
            .state
            .routing
            .ru_direct
            .as_ref()
            .expect("reference")
            .snapshot
            .clone();
        assert_eq!(reference.len(), 64);
        let store = yonik_linux::presets::Store::open(&path.join("presets")).expect("catalog");
        let (mut next, _) = store.active().expect("active").expect("metadata");
        next.version = "v2".into();
        next.domains.revision = "v2".into();
        next.ips.revision = "v2".into();
        store
            .install(next, b"example.org\n".to_vec(), b"0.0.0.0/0\n".to_vec())
            .expect("update");
        assert_ne!(store.active_id().expect("current").expect("id"), reference);
        let stored = actor
            .routing_repository()
            .routing_draft()
            .await
            .expect("saved")
            .expect("draft");
        let saved = crate::editor::Draft::parse(std::str::from_utf8(&stored.1).expect("utf8"))
            .expect("draft reference");
        assert_eq!(
            saved.ru_direct.expect("pinned stored reference").snapshot,
            reference
        );
        assert_eq!(
            actor
                .state
                .routing
                .ru_direct
                .as_ref()
                .expect("still pinned")
                .snapshot,
            reference
        );
        assert_eq!(
            serde_json::to_value(&actor.state.routing.rules).expect("rules"),
            rules
        );
        assert!(actor.state.routing.policy().is_err());
        let policy = actor
            .effective_policy(&actor.state.routing)
            .expect("trusted resolve");
        assert_eq!(policy.preset_rules.len(), 2);
        assert_eq!(policy.user_rules[0].id, 1);
        send(&mut actor, serde_json::json!({"command":"routing_explain","target":"8.8.8.8","request_id":91,"expected_revision":2})).await.expect("resolved explanation");
        assert_eq!(
            actor.state.routing_explanation["result"]["action"],
            "Direct"
        );
        assert_eq!(
            actor.state.routing_explanation["result"]["origin"],
            "Preset(2)"
        );
        assert!(send(&mut actor, serde_json::json!({"command":"preset_activate", "enabled":false,"expected_revision":1,"request_id":3})).await.is_err());
        assert!(
            actor
                .state
                .routing
                .ru_direct
                .as_ref()
                .expect("reference")
                .enabled
        );
        assert_eq!(actor.state.presets.ack.as_ref().expect("ack").request_id, 3);
        send(&mut actor, serde_json::json!({"command":"preset_activate", "enabled":false,"expected_revision":2,"request_id":4})).await.expect("disable");
        assert!(
            actor
                .state
                .routing
                .policy()
                .expect("disabled")
                .preset_rules
                .is_empty()
        );
        assert_eq!(
            actor
                .state
                .routing
                .ru_direct
                .as_ref()
                .expect("pinned")
                .snapshot,
            reference
        );
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("fixture");
    }
    #[tokio::test]
    async fn preset_prepare_does_not_invent_application_witness() {
        let (mut actor, lock, path) = fixture().await;
        seed_preset(&mut actor, &path);
        send(&mut actor, serde_json::json!({"command":"edit_routing", "request_id":1,"expected_revision":0,"create":true,"confirm_broad":false,"rule":{"id":1,"enabled":true,"executables":["/usr/bin/browser"],"domains":["example.org"],"destinations":[],"action":"block"}})).await.expect("user application rule");
        send(
            &mut actor,
            serde_json::json!({"command":"preset_prepare","request_id":2,"target":"example.org"}),
        )
        .await
        .expect("model");
        assert_eq!(
            actor.state.presets.decision.as_deref(),
            Some("Application witness required")
        );
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("fixture");
    }
    #[tokio::test]
    async fn preset_closed_catalog_is_storage_and_integrity_is_distinct() {
        let (mut actor, lock, path) = fixture().await;
        seed_preset(&mut actor, &path);
        let catalog = path.join("presets");
        let held = std::fs::File::open(&catalog).expect("directory lock");
        rustix::fs::flock(&held, rustix::fs::FlockOperation::NonBlockingLockExclusive)
            .expect("writer lock");
        assert_eq!(
            send(&mut actor, serde_json::json!({"command":"preset_rollback"}))
                .await
                .expect_err("busy")
                .key(),
            "busy"
        );
        assert_eq!(actor.state.presets.operation_error, Some("busy"));
        drop(held);
        let index: serde_json::Value =
            serde_json::from_slice(&std::fs::read(catalog.join("index")).expect("index"))
                .expect("json");
        std::fs::write(
            catalog.join(index["active"].as_str().expect("id")),
            b"corrupt",
        )
        .expect("fault");
        assert_eq!(
            send(
                &mut actor,
                serde_json::json!({"command":"preset_prepare","target":"8.8.8.8"})
            )
            .await
            .expect_err("integrity")
            .key(),
            "storage"
        );
        assert_eq!(actor.state.presets.operation_error, Some("integrity"));
        std::fs::remove_dir_all(catalog).expect("closed own catalog");
        assert_eq!(
            send(
                &mut actor,
                serde_json::json!({"command":"preset_prepare","target":"8.8.8.8"})
            )
            .await
            .expect_err("closed")
            .key(),
            "storage"
        );
        assert_eq!(actor.state.presets.operation_error, Some("storage"));
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("fixture");
    }
    #[tokio::test]
    async fn preset_preparation_is_invalidated_by_draft_mutation_and_invalid_ip() {
        let (mut actor, lock, path) = fixture().await;
        seed_preset(&mut actor, &path);
        send(
            &mut actor,
            serde_json::json!({"command":"preset_prepare", "target":"example.org"}),
        )
        .await
        .expect("domain evaluator without invented DNS");
        assert_eq!(
            actor.state.presets.decision.as_deref(),
            Some("Direct · Preset(1)")
        );
        send(
            &mut actor,
            serde_json::json!({"command":"preset_prepare", "target":"8.8.8.8"}),
        )
        .await
        .expect("prepare");
        assert!(actor.state.presets.prepared);
        send(&mut actor, serde_json::json!({"command":"routing_default", "action":"block", "expected_revision":0,"request_id":1})).await.expect("Proxy→Block");
        assert!(!actor.state.presets.prepared);
        assert!(actor.state.presets.decision.is_none());
        send(
            &mut actor,
            serde_json::json!({"command":"preset_prepare", "target":"8.8.8.8"}),
        )
        .await
        .expect("prepare again");
        assert!(
            send(
                &mut actor,
                serde_json::json!({"command":"preset_prepare", "target":"invalid IP"})
            )
            .await
            .is_err()
        );
        assert!(!actor.state.presets.prepared);
        assert!(actor.state.presets.decision.is_none());
        send(
            &mut actor,
            serde_json::json!({"command":"preset_prepare", "target":"invalid IP", "request_id":88}),
        )
        .await
        .expect("typed error ACK");
        assert_eq!(
            actor
                .state
                .presets
                .ack
                .as_ref()
                .expect("matching ACK")
                .request_id,
            88
        );
        assert_eq!(
            actor
                .state
                .presets
                .ack
                .as_ref()
                .expect("matching ACK")
                .error,
            Some("invalid_ip")
        );
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("fixture");
    }
    #[tokio::test]
    async fn preset_status_and_failed_preparation_preserve_routing_draft() {
        let (mut actor, lock, path) = fixture().await;
        actor.presets = Some(Arc::new(
            super::presets::Controller::open(&path.join("presets")).expect("store"),
        ));
        send(&mut actor, put(1, 0, 1, true))
            .await
            .expect("user rule");
        let before = actor.state.routing.json();
        send(&mut actor, serde_json::json!({"command":"preset_status"}))
            .await
            .expect("status");
        assert!(actor.state.presets.current.is_none());
        assert!(
            send(
                &mut actor,
                serde_json::json!({"command":"preset_prepare", "target":"8.8.8.8"})
            )
            .await
            .is_err()
        );
        assert_eq!(actor.state.routing.json(), before);
        assert_eq!(actor.state.routing_revision, Some(1));
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("собственная fixture");
    }
    #[tokio::test]
    async fn inline_capture_берёт_текущий_сохранённый_черновик() {
        let (mut actor, lock, path) = fixture().await;
        send(&mut actor, put(17, 0, 1, true))
            .await
            .expect("сохранение");
        let (first, revision) = actor.current_inline_policy().expect("capture");
        assert_eq!(revision, 1);
        assert_eq!(first.policy().policy().user_rules[0].id, 17);
        send(&mut actor, serde_json::json!({"command":"routing_default", "expected_revision":1, "request_id":2, "action":"block"})).await.expect("изменение");
        let (current, revision) = actor.current_inline_policy().expect("capture после edit");
        assert_eq!(revision, 2);
        assert_eq!(
            current.policy().policy().default_action,
            yonik_domain::Action::Block
        );
        assert_eq!(
            first.policy().policy().default_action,
            yonik_domain::Action::Proxy
        );
        let stored = actor
            .routing_repository()
            .routing_draft()
            .await
            .expect("encrypted draft");
        assert_eq!(stored.expect("сохранённый draft").0, revision);
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("собственная fixture");
    }

    #[tokio::test]
    async fn explanation_ack_and_diagnostics_follow_revision() {
        let (mut actor, lock, path) = fixture().await;
        send(&mut actor, put(1, 0, 1, true)).await.expect("первое");
        send(&mut actor, put(2, 1, 2, true)).await.expect("второе");
        assert_eq!(actor.state.routing_diagnostics["warnings"][0]["rule_id"], 2);
        send(&mut actor, serde_json::json!({"command":"routing_explain","expected_revision":2,"request_id":3,"target":"192.0.2.1"})).await.expect("расчёт");
        assert_eq!(actor.state.routing_explanation["revision"], 2);
        assert_eq!(actor.state.routing_ack.as_ref().expect("ACK").request_id, 3);
        assert_eq!(send(&mut actor, serde_json::json!({"command":"routing_explain","expected_revision":1,"request_id":4,"target":"192.0.2.1"})).await.expect_err("stale").key(), "routing_stale");
        assert!(actor.state.routing_explanation.is_null());
        assert_eq!(actor.state.routing_ack.as_ref().expect("ACK").request_id, 4);
        assert_eq!(actor.routing_revision, Some(2));
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("очистка fixture");
    }
    #[tokio::test]
    async fn stale_order_and_partial_order_cannot_delete_queued_add() {
        let (mut actor, lock, path) = fixture().await;
        send(&mut actor, put(1, 0, 1, true)).await.expect("первое");
        send(&mut actor, put(2, 1, 2, true))
            .await
            .expect("queued add");
        assert_eq!(send(&mut actor, serde_json::json!({"command":"routing_order","expected_revision":1,"request_id":3,"ids":[1]})).await.expect_err("stale").key(), "routing_stale");
        assert_eq!(send(&mut actor, serde_json::json!({"command":"routing_order","expected_revision":2,"request_id":4,"ids":[1]})).await.expect_err("неполная перестановка").key(), "id");
        assert_eq!(
            actor
                .state
                .routing
                .rules
                .iter()
                .map(|r| r.id)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        send(&mut actor, serde_json::json!({"command":"routing_order","expected_revision":2,"request_id":5,"ids":[2,1]})).await.expect("перестановка");
        send(&mut actor, serde_json::json!({"command":"routing_delete","expected_revision":3,"request_id":6,"id":1})).await.expect("явное удаление");
        assert_eq!(
            actor
                .state
                .routing
                .rules
                .iter()
                .map(|r| r.id)
                .collect::<Vec<_>>(),
            vec![2]
        );
        let saved = actor
            .routing_repository()
            .routing_draft()
            .await
            .expect("БД")
            .expect("запись");
        assert_eq!(saved.0, 4);
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("очистка");
    }
    #[tokio::test]
    async fn repository_conflict_returns_matching_error_ack_without_accepting_form() {
        let (mut actor, lock, path) = fixture().await;
        actor
            .routing_repository()
            .save_routing_draft(0, actor.state.routing.json().into_bytes())
            .await
            .expect("внешняя запись");
        assert_eq!(
            send(&mut actor, put(1, 0, 9, true))
                .await
                .expect_err("CAS conflict")
                .key(),
            "routing_stale"
        );
        assert!(actor.state.routing.rules.is_empty());
        let snapshot = serde_json::to_value(&actor.state).expect("ACK");
        assert_eq!(snapshot["routing_ack"]["request_id"], 9);
        assert_eq!(snapshot["routing_ack"]["error"], "routing_stale");
        assert!(snapshot["routing_ack"]["saved_id"].is_null());
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("очистка");
    }
    #[tokio::test]
    async fn every_mutation_rejects_stale_snapshot_and_create_is_explicit() {
        let (mut actor, lock, path) = fixture().await;
        send(&mut actor, put(1, 0, 1, true))
            .await
            .expect("добавление");
        for command in [
            put(2, 0, 2, true),
            put(1, 0, 3, false),
            serde_json::json!({"command":"routing_default","expected_revision":0,"request_id":4,"action":"direct"}),
            serde_json::json!({"command":"routing_delete","expected_revision":0,"request_id":5,"id":1}),
        ] {
            assert_eq!(
                send(&mut actor, command)
                    .await
                    .expect_err("старая ревизия")
                    .key(),
                "routing_stale"
            );
        }
        assert_eq!(
            send(&mut actor, put(1, 1, 6, true))
                .await
                .expect_err("ID уже есть")
                .key(),
            "id"
        );
        assert_eq!(
            send(&mut actor, put(2, 1, 7, false))
                .await
                .expect_err("нет ID для update")
                .key(),
            "id"
        );
        assert_eq!(actor.state.routing.rules.len(), 1);
        assert_eq!(actor.routing_revision, Some(1));
        let snapshot = serde_json::to_value(&actor.state).expect("DTO");
        assert_eq!(snapshot["routing_revision"], 1);
        assert_eq!(snapshot["routing_ack"]["request_id"], 7);
        assert_eq!(snapshot["routing_ack"]["error"], "id");
        send(&mut actor, put(1, 1, 8, false)).await.expect("update");
        let snapshot = serde_json::to_value(&actor.state).expect("ACK");
        assert_eq!(snapshot["routing_ack"]["saved_id"], 1);
        assert!(snapshot["routing_ack"]["error"].is_null());
        drop(actor);
        drop(lock);
        std::fs::remove_dir_all(path).expect("очистка");
    }
}

#[cfg(test)]
mod source_requires_vpn_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use yonik_linux::{Source, SubscriptionFetch};

    const BODY: &str = "trojan://synthetic@example.invalid:443#fixture";

    /// Отвечает подпиской на первый запрос и сообщает, что запрос дошёл.
    async fn serve_once(listener: tokio::net::TcpListener) {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut request = Vec::new();
        let mut byte = [0];
        while !request.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.expect("request");
            request.push(byte[0]);
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
            BODY.len()
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("response");
    }

    #[tokio::test]
    async fn proxy_без_туннеля_отказывает_до_сети() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("address");
        let (tunnel, _) = watch::channel(false);
        let host = DesktopFetch::new(&tunnel);
        let (_sender, cancel) = watch::channel(false);
        let source = Source::local(&format!("http://{address}/sub")).expect("source");
        let error = host
            .fetch(&source, FetchRoute::Proxy, None, cancel)
            .await
            .expect_err("без туннеля");
        assert_eq!(error, FetchError::UnsupportedPeerVerification);
        assert_eq!(
            map_subscription(SubscriptionError::Fetch(error)).key(),
            "source_requires_vpn"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "запрос не должен уйти напрямую"
        );
    }

    #[tokio::test]
    async fn proxy_при_туннеле_и_direct_идут_прямым_путём() {
        for (route, up) in [
            (FetchRoute::Proxy, true),
            (FetchRoute::Direct, true),
            (FetchRoute::Direct, false),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("listener");
            let address = listener.local_addr().expect("address");
            let server = tokio::spawn(serve_once(listener));
            let (tunnel, _) = watch::channel(up);
            let host = DesktopFetch::new(&tunnel);
            let (_sender, cancel) = watch::channel(false);
            let source = Source::local(&format!("http://{address}/sub")).expect("source");
            let response = host
                .fetch(&source, route, None, cancel)
                .await
                .expect("прямой путь");
            let yonik_linux::FetchResponse::Modified { body, .. } = response else {
                panic!("ожидалось тело подписки");
            };
            assert_eq!(body.into_bytes(), BODY.as_bytes());
            server.await.expect("fixture");
        }
    }

    #[tokio::test]
    async fn отключение_туннеля_прерывает_загрузку_proxy() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("address");
        let (tunnel, _) = watch::channel(true);
        let host = DesktopFetch::new(&tunnel);
        let (_sender, cancel) = watch::channel(false);
        let source = Source::local(&format!("http://{address}/sub")).expect("source");
        let revoke = async {
            // Запрос принят и ждёт ответа: туннель пропадает посреди загрузки.
            let (_stream, _) = listener.accept().await.expect("accept");
            tunnel.send_replace(false);
            _stream
        };
        let (result, _stream) =
            tokio::join!(host.fetch(&source, FetchRoute::Proxy, None, cancel), revoke);
        let error = result.expect_err("отзыв");
        // Отзыв туннеля не сводится к общему `fetch`: причина та же, что без VPN.
        assert_eq!(error, FetchError::UnsupportedPeerVerification);
        assert_eq!(
            map_subscription(SubscriptionError::Fetch(error)).key(),
            "source_requires_vpn"
        );
    }

    #[tokio::test]
    async fn отмена_загрузки_proxy_при_туннеле_остаётся_отменой() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("address");
        let (tunnel, _) = watch::channel(true);
        let host = DesktopFetch::new(&tunnel);
        let (sender, cancel) = watch::channel(false);
        let source = Source::local(&format!("http://{address}/sub")).expect("source");
        let abort = async {
            let (_stream, _) = listener.accept().await.expect("accept");
            sender.send_replace(true);
            _stream
        };
        let (result, _stream) =
            tokio::join!(host.fetch(&source, FetchRoute::Proxy, None, cancel), abort);
        assert_eq!(result.expect_err("отмена"), FetchError::Cancelled);
        assert!(*tunnel.borrow(), "туннель не менялся");
    }
}

fn system_revision(actor: &Actor) -> ProfileRevision {
    ProfileRevision {
        source: actor.state.source_id.unwrap_or_default() as u64,
        profile: actor.state.selected_profile.unwrap_or_default() as u64,
        generation: actor.state.revision as u64,
    }
}
/// Ключи каталога для карточки «Сеть заблокирована» (ADR-018): причина
/// неизвестна (старт, прежний запуск), непредвиденный обрыв, сбой Unlock.
const NETWORK_LOCKED: &str = "network_locked";
const NETWORK_LOCK_CONNECTION_LOST: &str = "network_lock_connection_lost";
const NETWORK_UNLOCK_FAILED: &str = "network_unlock_failed";

/// Stop подтвердил остановку захвата, а публичная блокировка kill switch
/// осталась: явное отключение продолжает Unlock (ADR-018).
fn stop_retained_block(result: &std::result::Result<SystemState, ClientError>) -> bool {
    matches!(
        result,
        Ok(SystemState::VerifiedRules | SystemState::RecoveryRequired)
    )
}
/// `status` на время Stop: явное отключение (окно, трей, выход, отмена
/// подключения действием пользователя) показывается «Отключение…»
/// (`Stopping`), а не неизвестным состоянием с кнопкой «Отключить»
/// (user-flow-11). Остановка без явного отключения (`stop` с `reconnect`,
/// автоматическая отмена) — `Unknown`: её итог может оставить блокировку.
fn stop_status(disconnect: bool) -> &'static str {
    if disconnect { "Stopping" } else { "Unknown" }
}
/// Занят ли канал helper операцией, которую нельзя прервать ради новой: State
/// запуска не в счёт.
fn system_flight_busy(flight: &Option<Flight>) -> bool {
    flight.as_ref().is_some_and(|flight| !flight.startup_probe)
}
/// `system_busy` для UI: ни State запуска, ни фоновый опрос активной сессии
/// не показываются занятым helper (ADR-008: опрос не мигает каждые 2 с).
fn system_flight_shown_busy(flight: &Option<Flight>) -> bool {
    flight
        .as_ref()
        .is_some_and(|flight| !flight.startup_probe && !flight.background)
}
/// Read-only State запуска уступает операции пользователя (Connect, State,
/// Unlock, Stop, выход): они сами сверяют состояние helper.
fn cancel_startup_probe(flight: &mut Option<Flight>) {
    if let Some(probe) = flight.take_if(|flight| flight.startup_probe) {
        probe.cancel.send_replace(true);
        probe.task.abort();
    }
}
/// Read-only State запуска (ADR-018): уступает любой операции пользователя.
fn start_startup_probe(
    actor: &mut Actor,
    session: &mut Option<SystemSession>,
    generation: u64,
) -> Flight {
    let mut probe = Flight::start(
        session.take(),
        Operation::State,
        system_revision(actor),
        generation,
        actor.event_log.clone(),
    );
    probe.startup_probe = true;
    actor.state.system_state = "Unknown";
    actor.state.status = "Unknown";
    probe
}
type FlightResult = std::result::Result<
    (
        Option<SystemSession>,
        std::result::Result<SystemState, ClientError>,
    ),
    tokio::task::JoinError,
>;
/// Итог State запуска (ADR-018): блокировка прошлого запуска показывается
/// карточкой «Сеть заблокирована», живая сессия — «Отключить». Неустановленный
/// helper (нет системной шины или сервис на ней неизвестен) — не ошибка
/// запуска: helper сеть не менял, `status` — `Disconnected`. Отказ активации
/// установленного helper (unit упал, `start-limit-hit`) и прочие ошибки
/// (таймаут, занятость, протокол, отказ) оставляют `Unknown` с причиной:
/// блокировка kill switch переживает падение helper. Сессия сохраняется для
/// poll только при правилах helper. Возвращает, активна ли сессия.
fn record_startup_probe(
    snapshot: &mut Snapshot,
    session: &mut Option<SystemSession>,
    result: FlightResult,
    generation: u64,
) -> bool {
    let (candidate, state) = match result {
        Ok((candidate, Ok(state))) => (candidate, state),
        Ok((None, Err(ClientError::NotInstalled))) => {
            snapshot.system_state = "Unknown";
            snapshot.status = "Disconnected";
            return false;
        }
        Ok((_, Err(error))) => {
            record_system(snapshot, SystemState::Unknown);
            snapshot.helper_failure(error, generation);
            return false;
        }
        // Паника задачи State: ответа helper нет, состояние неизвестно.
        Err(_) => {
            record_system(snapshot, SystemState::Unknown);
            return false;
        }
    };
    snapshot.system_tun_available = candidate
        .as_ref()
        .is_some_and(SystemSession::system_tun_available);
    record_system(snapshot, state);
    match state {
        SystemState::NoManagedPolicy => false,
        SystemState::VerifiedRules | SystemState::RecoveryRequired => {
            *session = candidate;
            false
        }
        SystemState::TunnelStarting | SystemState::Unknown => {
            *session = candidate;
            true
        }
    }
}
/// Новый планировщик подписок взамен остановленного приоритетной командой.
async fn resume_schedule(
    actor: &mut Actor,
    scheduled: &mut DesktopSchedule,
    origin: tokio::time::Instant,
) {
    if let Some(mut replacement) = actor
        .state
        .schedule_replacement(scheduled.replacement(), scheduled.generation)
    {
        if let Err(error) = replacement.load(actor.service(), origin.elapsed()).await {
            actor
                .state
                .schedule_error(error, Some(replacement.generation));
        }
        actor.state.scheduler_generation = Some(replacement.generation);
        *scheduled = replacement;
    }
}
fn record_system(snapshot: &mut Snapshot, state: SystemState) {
    let label = match state {
        SystemState::Unknown => "Unknown",
        SystemState::NoManagedPolicy => "NoManagedPolicy",
        SystemState::TunnelStarting => "TunnelStarting",
        SystemState::VerifiedRules => "VerifiedRules",
        SystemState::RecoveryRequired => "RecoveryRequired",
    };
    snapshot.system_state = label;
    snapshot.status = label;
    // Unknown — потеря доказательства, а не доказательство отсутствия ресурсов.
    match state {
        SystemState::NoManagedPolicy => {
            snapshot.system_recovery_pending = false;
            snapshot.network_lock_reason = None;
        }
        SystemState::TunnelStarting
        | SystemState::VerifiedRules
        | SystemState::RecoveryRequired => {
            snapshot.system_recovery_pending = true;
        }
        SystemState::Unknown => {}
    }
    snapshot.can_unlock = snapshot.system_recovery_pending;
}
fn helper_cause(error: ClientError) -> Cause {
    use yonik_linux::system_client::UnsupportedReason as Reason;
    match error {
        ClientError::Unsupported(None) => Cause::HelperUnsupported,
        ClientError::Unsupported(Some(reason)) => match reason {
            Reason::Policy => Cause::HelperPolicyUnsupported,
            Reason::AttributionUnavailable => Cause::HelperAttributionUnavailable,
            Reason::ServerEndpoint => Cause::HelperServerUnsupported,
            Reason::ServerNameUnresolved => Cause::HelperServerUnresolved,
            Reason::ResolverLayout => Cause::HelperResolverLayout,
            Reason::ResolverTls => Cause::HelperResolverTls,
            Reason::DnsRoute => Cause::HelperDnsRoute,
            Reason::DnsPublication => Cause::HelperDnsPublication,
            Reason::VpnConflict => Cause::HelperVpnConflict,
            Reason::ProxyRoute => Cause::HelperProxyRoute,
            Reason::EngineConfigRejected => Cause::HelperEngineRejected,
            Reason::LocalExclusionTooBroad => Cause::HelperLocalExclusionTooBroad,
            Reason::LocalExclusionOverlap => Cause::HelperLocalExclusionOverlap,
            Reason::LocalExclusionLimit => Cause::HelperLocalExclusionLimit,
        },
        ClientError::Denied => Cause::HelperDenied,
        ClientError::Cancelled => Cause::HelperCancelled,
        ClientError::Busy => Cause::HelperBusy,
        ClientError::OwnerLost => Cause::HelperOwnerLost,
        ClientError::Deadline => Cause::HelperDeadline,
        ClientError::Timeout => Cause::HelperTimeout,
        ClientError::InvalidRequest => Cause::HelperInvalidRequest,
        ClientError::InvalidHandle => Cause::HelperInvalidHandle,
        ClientError::Stale => Cause::HelperStale,
        // Старый helper отверг поле нового клиента — тот же рассинхрон версий.
        ClientError::Protocol | ClientError::Outdated => Cause::HelperProtocol,
        ClientError::Unavailable | ClientError::NotInstalled => Cause::HelperUnavailable,
    }
}

/// Ключ каталога для отказа helper; совпадает с message_key у helper_cause.
fn system_error(error: ClientError) -> &'static str {
    use yonik_linux::system_client::UnsupportedReason as Reason;
    match error {
        ClientError::Unsupported(None) => "system_unsupported",
        ClientError::Unsupported(Some(reason)) => match reason {
            Reason::Policy => "system_policy_unsupported",
            Reason::AttributionUnavailable => "system_attribution_unavailable",
            Reason::ServerEndpoint => "system_server_unsupported",
            Reason::ServerNameUnresolved => "system_server_unresolved",
            Reason::ResolverLayout | Reason::ResolverTls | Reason::DnsRoute => {
                "system_dns_unsupported"
            }
            // После T06 основная причина — `~.` другого VPN в resolved.
            Reason::DnsPublication => "system_dns_conflict",
            Reason::VpnConflict => "system_vpn_conflict",
            Reason::ProxyRoute => "system_route_unsupported",
            Reason::EngineConfigRejected => "engine_config",
            Reason::LocalExclusionTooBroad => "system_local_exclusion_too_broad",
            Reason::LocalExclusionOverlap => "system_local_exclusion_overlap",
            Reason::LocalExclusionLimit => "system_local_exclusion_limit",
        },
        ClientError::Denied => "system_denied",
        ClientError::Cancelled => "cancelled",
        ClientError::Busy => "busy",
        ClientError::OwnerLost => "system_owner_lost",
        ClientError::Deadline | ClientError::Timeout => "system_timeout",
        ClientError::Protocol | ClientError::Outdated => "system_version_mismatch",
        _ => "system_unavailable",
    }
}

#[cfg(test)]
mod helper_refusal_tests {
    use super::*;
    use yonik_linux::system_client::UnsupportedReason;

    /// Видимый ключ и типизированная причина диагностики не расходятся.
    #[test]
    fn every_refusal_reason_has_matching_key_and_cause() {
        let mut errors = vec![ClientError::Unsupported(None)];
        errors.extend(
            UnsupportedReason::ALL
                .into_iter()
                .map(|reason| ClientError::Unsupported(Some(reason))),
        );
        let mut causes = Vec::new();
        for error in errors {
            let cause = helper_cause(error);
            assert!(!causes.contains(&cause), "{error:?}");
            causes.push(cause);
            let context = crate::diagnostics::context::ErrorContext::new(Slot::Error, cause, None);
            assert_eq!(context.message_key, system_error(error), "{error:?}");
            assert_ne!(system_error(error), "system_unavailable", "{error:?}");
        }
        assert_eq!(
            system_error(ClientError::Unsupported(Some(
                UnsupportedReason::VpnConflict
            ))),
            "system_vpn_conflict"
        );
        assert_eq!(
            system_error(ClientError::Unsupported(Some(
                UnsupportedReason::DnsPublication
            ))),
            "system_dns_conflict"
        );
    }

    /// Рассинхрон версий GUI и helper советует перезапуск, а не проверку сети.
    #[test]
    fn protocol_error_maps_to_version_mismatch() {
        let context = crate::diagnostics::context::ErrorContext::new(
            Slot::Error,
            helper_cause(ClientError::Protocol),
            None,
        );
        assert_eq!(
            system_error(ClientError::Protocol),
            "system_version_mismatch"
        );
        assert_eq!(context.message_key, "system_version_mismatch");
        assert_eq!(context.code, "SYSTEM_VERSION_MISMATCH");
        assert_eq!(system_error(ClientError::Unavailable), "system_unavailable");
        // Неустановленный helper вне State запуска (Connect, Unlock) — та же
        // причина, что и недоступный.
        assert_eq!(
            system_error(ClientError::NotInstalled),
            "system_unavailable"
        );
        assert_eq!(
            helper_cause(ClientError::NotInstalled),
            helper_cause(ClientError::Unavailable)
        );
    }

    /// Helper до исключений отвергает `exclusions` кодом `invalid_request`:
    /// пользователь получает совет перезапустить помощник, а не проверку
    /// службы, которая работает (ADR-017, O-16).
    #[test]
    fn старый_helper_отвергший_исключения_даёт_рассинхрон_версий() {
        let context = crate::diagnostics::context::ErrorContext::new(
            Slot::Error,
            helper_cause(ClientError::Outdated),
            None,
        );
        assert_eq!(
            system_error(ClientError::Outdated),
            "system_version_mismatch"
        );
        assert_eq!(context.message_key, system_error(ClientError::Outdated));
        assert_eq!(context.code, "SYSTEM_VERSION_MISMATCH");
        // Отказ Prepare ничего не установил: сессия не остаётся.
        assert!(!flight_may_be_active(
            true,
            true,
            &Err(ClientError::Outdated)
        ));
        // Прочие отказы запроса остаются прежними.
        assert_eq!(
            system_error(ClientError::InvalidRequest),
            "system_unavailable"
        );
    }
}

/// Может ли после ошибки мутирующей операции остаться сессия helper. Отказы
/// helper окончательны; подключение, не получившее клиента системной шины
/// (helper не установлен или шина недоступна), ничего не отправляло.
fn flight_may_be_active(
    connecting: bool,
    reached_helper: bool,
    result: &std::result::Result<SystemState, ClientError>,
) -> bool {
    if connecting && !reached_helper {
        return false;
    }
    !matches!(
        result,
        Err(ClientError::Unsupported(_)
            | ClientError::Denied
            | ClientError::InvalidRequest
            | ClientError::Outdated
            | ClientError::Busy)
    )
}

/// Одна ограниченная операция. Владение session возвращается даже после отмены RPC.
pub(crate) enum Operation {
    FullProfile(Box<yonik_linux::helper::profile_intent::FullProfileRequest>),
    PolicyConnect(
        Box<yonik_import::ServerIntent>,
        Engine,
        Box<yonik_linux::system_policy::InlinePolicy>,
        yonik_linux::system_client::LocalExclusions,
        i64,
    ),
    Stop,
    Unlock,
    State,
}
/// Окно, в котором смена сети отменяет подключение: только до отправки Apply.
/// В Apply helper сам создаёт TUN, маршруты, RPDB-правила и DNS линка, а
/// NetworkMonitor GUI не отличает эти изменения от внешних. Исходную сеть
/// helper сверяет сам и на внешнюю смену отвечает ошибкой Apply. Окно
/// закрывается до отправки Apply, поэтому собственные изменения helper,
/// наблюдаемые только после неё, уже видят его закрытым.
#[derive(Clone)]
struct NetworkCancelWindow(Arc<AtomicBool>);
impl NetworkCancelWindow {
    fn new(open: bool) -> Self {
        Self(Arc::new(AtomicBool::new(open)))
    }
    fn close(&self) {
        self.0.store(false, Ordering::SeqCst);
    }
    fn is_open(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Граница Apply; тест подменяет IPC фейковой сессией.
trait ApplyStep {
    async fn apply_step(
        &mut self,
        revision: ProfileRevision,
        deadline: tokio::time::Instant,
        cancel: Cancellation,
    ) -> std::result::Result<SystemState, ClientError>;
}
impl ApplyStep for SystemSession {
    async fn apply_step(
        &mut self,
        revision: ProfileRevision,
        deadline: tokio::time::Instant,
        cancel: Cancellation,
    ) -> std::result::Result<SystemState, ClientError> {
        self.apply(revision, deadline, cancel).await
    }
}

/// Apply после успешного Prepare. Окно отмены по сети закрывается до
/// отправки Apply; после ошибки Prepare Apply не отправляется.
async fn apply_after_prepare(
    session: &mut impl ApplyStep,
    prepared: std::result::Result<(), ClientError>,
    window: &NetworkCancelWindow,
    revision: ProfileRevision,
    deadline: tokio::time::Instant,
    cancel: Cancellation,
) -> std::result::Result<SystemState, ClientError> {
    prepared?;
    window.close();
    session.apply_step(revision, deadline, cancel).await
}
pub(crate) struct Flight {
    pub cancel: tokio::sync::watch::Sender<bool>,
    pub task: tokio::task::JoinHandle<(
        Option<SystemSession>,
        std::result::Result<SystemState, ClientError>,
    )>,
    pub generation: u64,
    pub revision: ProfileRevision,
    pub routing_revision: Option<i64>,
    pub request_id: Option<u64>,
    pub source_generation: Option<i64>,
    pub connecting: bool,
    stopping: bool,
    /// Unlock не запускает захват: его сбой не делает сессию активной.
    unlocking: bool,
    /// Unlock — продолжение явного «Отключить» или выхода (ADR-018).
    disconnecting: bool,
    /// Read-only State при запуске: уступает любой операции пользователя и не
    /// публикует ошибку недоступного helper.
    startup_probe: bool,
    pub mutating: bool,
    /// Профиль подключения; после успешного запуска туннеля становится целью
    /// автоподключения (ADR-016).
    pub autoconnect_target: Option<crate::startup_policy::Target>,
    network_cancel: NetworkCancelWindow,
    /// Фоновый опрос State: не показывается как занятый helper (`system_busy`).
    pub background: bool,
}
impl Flight {
    /// Отменять ли этот Flight по событию NetworkMonitor.
    pub fn cancels_on_network_change(&self) -> bool {
        self.connecting && self.network_cancel.is_open()
    }
    pub fn start(
        session: Option<SystemSession>,
        operation: Operation,
        revision: ProfileRevision,
        generation: u64,
        log: yonik_linux::event_log::EventLog,
    ) -> Self {
        let connecting = matches!(
            operation,
            Operation::PolicyConnect(..) | Operation::FullProfile(..)
        );
        let routing_revision = match &operation {
            Operation::PolicyConnect(_, _, _, _, revision) => Some(*revision),
            _ => None,
        };
        let stopping = matches!(operation, Operation::Stop);
        let unlocking = matches!(operation, Operation::Unlock);
        let mutating = !matches!(operation, Operation::State);
        let network_cancel = NetworkCancelWindow::new(connecting);
        let apply_window = network_cancel.clone();
        let (cancel, cancellation) = Cancellation::new();
        let task = tokio::spawn(async move {
            if matches!(&operation, Operation::FullProfile(request) if yonik_linux::full_profile_request_preflight(yonik_linux::FullProfileMode::System, request).is_err())
            {
                return (session, Err(ClientError::Unsupported(None)));
            }
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            let mut session = match session {
                Some(mut session) => {
                    if session.owner_lost() {
                        match SystemClient::system(deadline, cancellation.clone()).await {
                            Ok(client) => session.replace_client(client),
                            Err(error) => return (Some(session), Err(error)),
                        }
                    }
                    session
                }
                None => match SystemClient::system(deadline, cancellation.clone()).await {
                    Ok(client) => SystemSession::new(client, revision, log),
                    Err(error) => return (None, Err(error)),
                },
            };
            session.revise(revision);
            let result = match operation {
                Operation::FullProfile(request) => {
                    let prepared = session
                        .prepare_full_profile(revision, &request, deadline, cancellation.clone())
                        .await;
                    apply_after_prepare(
                        &mut session,
                        prepared,
                        &apply_window,
                        revision,
                        deadline,
                        cancellation,
                    )
                    .await
                }
                // Флаг `system_tun` из Capabilities здесь не проверяется:
                // допустимость политики без атрибуции решает helper.
                Operation::PolicyConnect(server, engine, policy, exclusions, _) => {
                    let prepared = session
                        .prepare_policy(
                            revision,
                            &server,
                            engine,
                            &policy,
                            exclusions,
                            deadline,
                            cancellation.clone(),
                        )
                        .await;
                    apply_after_prepare(
                        &mut session,
                        prepared,
                        &apply_window,
                        revision,
                        deadline,
                        cancellation,
                    )
                    .await
                }
                Operation::Stop => session.stop(deadline, cancellation).await,
                Operation::Unlock => session.unlock(deadline, cancellation).await,
                Operation::State => session.state(deadline, cancellation).await,
            };
            (Some(session), result)
        });
        Self {
            cancel,
            task,
            generation,
            revision,
            routing_revision,
            request_id: None,
            source_generation: None,
            connecting,
            stopping,
            unlocking,
            disconnecting: false,
            startup_probe: false,
            mutating,
            autoconnect_target: None,
            network_cancel,
            background: false,
        }
    }
}

#[cfg(test)]
mod network_cancel_tests {
    use super::*;

    /// Сессия без IPC: запоминает, было ли окно открыто в момент Apply.
    struct RecordingApply<'a> {
        window: &'a NetworkCancelWindow,
        open_at_apply: Option<bool>,
    }
    impl ApplyStep for RecordingApply<'_> {
        async fn apply_step(
            &mut self,
            _revision: ProfileRevision,
            _deadline: tokio::time::Instant,
            _cancel: Cancellation,
        ) -> std::result::Result<SystemState, ClientError> {
            self.open_at_apply = Some(self.window.is_open());
            Ok(SystemState::TunnelStarting)
        }
    }

    fn flight(connecting: bool, window: NetworkCancelWindow) -> Flight {
        Flight {
            cancel: watch::channel(false).0,
            task: tokio::spawn(async { (None, Ok(SystemState::Unknown)) }),
            generation: 0,
            revision: ProfileRevision {
                source: 0,
                profile: 0,
                generation: 0,
            },
            routing_revision: None,
            request_id: None,
            source_generation: None,
            connecting,
            stopping: false,
            mutating: connecting,
            unlocking: false,
            disconnecting: false,
            startup_probe: false,
            autoconnect_target: None,
            network_cancel: window,
            background: !connecting,
        }
    }

    /// Собственные TUN, маршруты, RPDB и DNS линка helper создаёт в Apply:
    /// событие NetworkMonitor после отправки Apply не отменяет подключение.
    #[tokio::test]
    async fn смена_сети_отменяет_подключение_только_до_apply() {
        let revision = ProfileRevision {
            source: 1,
            profile: 1,
            generation: 1,
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let window = NetworkCancelWindow::new(true);
        let connect = flight(true, window.clone());
        assert!(connect.cancels_on_network_change(), "Prepare ещё идёт");
        let mut session = RecordingApply {
            window: &window,
            open_at_apply: None,
        };
        let (_keep, cancel) = Cancellation::new();
        let state = apply_after_prepare(&mut session, Ok(()), &window, revision, deadline, cancel)
            .await
            .expect("Apply");
        assert_eq!(state, SystemState::TunnelStarting);
        assert_eq!(session.open_at_apply, Some(false), "окно закрыто до Apply");
        assert!(!connect.cancels_on_network_change());

        // Ошибка Prepare: Apply не отправляется, отмена по сети остаётся.
        let window = NetworkCancelWindow::new(true);
        let mut session = RecordingApply {
            window: &window,
            open_at_apply: None,
        };
        let (_keep, cancel) = Cancellation::new();
        assert_eq!(
            apply_after_prepare(
                &mut session,
                Err(ClientError::Busy),
                &window,
                revision,
                deadline,
                cancel
            )
            .await,
            Err(ClientError::Busy)
        );
        assert_eq!(session.open_at_apply, None);
        assert!(window.is_open());

        // Фоновый State по сети не отменяется.
        assert!(!flight(false, NetworkCancelWindow::new(false)).cancels_on_network_change());
    }
}

#[cfg(test)]
mod system_recovery_tests {
    use super::*;

    #[test]
    fn подключение_без_клиента_шины_не_оставляет_сессию() {
        for error in [
            ClientError::Unavailable,
            ClientError::Deadline,
            ClientError::Cancelled,
        ] {
            assert!(!flight_may_be_active(true, false, &Err(error)));
            // Клиент был: исход Prepare/Apply неизвестен, нужен Stop.
            assert!(flight_may_be_active(true, true, &Err(error)));
            // Stop без клиента не доказывает, что прежняя сессия снята.
            assert!(flight_may_be_active(false, false, &Err(error)));
        }
        for refusal in [
            ClientError::Unsupported(None),
            ClientError::Denied,
            ClientError::InvalidRequest,
            ClientError::Outdated,
            ClientError::Busy,
        ] {
            assert!(!flight_may_be_active(true, true, &Err(refusal)));
        }
        assert!(flight_may_be_active(
            true,
            true,
            &Ok(SystemState::TunnelStarting)
        ));
    }

    #[test]
    fn неопределённый_state_сохраняет_барьер_и_unlock() {
        for retained in [
            SystemState::VerifiedRules,
            SystemState::RecoveryRequired,
            SystemState::TunnelStarting,
        ] {
            let mut snapshot = Snapshot::new(true);
            record_system(&mut snapshot, retained);
            for error in [
                ClientError::Timeout,
                ClientError::Unavailable,
                ClientError::OwnerLost,
            ] {
                record_system(&mut snapshot, SystemState::Unknown);
                snapshot.command_error(false, system_error(error));
                assert!(snapshot.system_recovery_pending);
                assert!(snapshot.can_unlock);
                assert_eq!(snapshot.system_state, "Unknown");
            }
        }
    }

    /// T18R-1: «Отключено» после State запуска — только когда helper не
    /// установлен (нет шины или сервиса); прочие ошибки, включая отказ
    /// активации установленного helper (T18-1), — `Unknown` с причиной, а не
    /// молчаливое «Отключено».
    #[test]
    fn state_запуска_различает_недоступный_helper_и_ошибку() {
        let mut snapshot = Snapshot::new(true);
        snapshot.status = "Unknown";
        let mut session = None;
        assert!(!record_startup_probe(
            &mut snapshot,
            &mut session,
            Ok((None, Err(ClientError::NotInstalled))),
            3,
        ));
        assert_eq!(snapshot.status, "Disconnected");
        assert_eq!(snapshot.system_state, "Unknown");
        assert_eq!(snapshot.error, None);
        assert_eq!(snapshot.connection_error, None);
        assert!(session.is_none());

        for error in [
            ClientError::Unavailable,
            ClientError::Timeout,
            ClientError::Deadline,
            ClientError::Busy,
            ClientError::Protocol,
            ClientError::Denied,
            ClientError::OwnerLost,
        ] {
            let mut snapshot = Snapshot::new(true);
            assert!(!record_startup_probe(
                &mut snapshot,
                &mut session,
                Ok((None, Err(error))),
                7,
            ));
            assert_eq!(snapshot.status, "Unknown", "{error:?}");
            assert_eq!(snapshot.system_state, "Unknown", "{error:?}");
            assert_eq!(snapshot.error, Some(system_error(error)), "{error:?}");
            assert_eq!(
                snapshot.connection_error,
                Some(system_error(error)),
                "{error:?}"
            );
            assert_eq!(snapshot.helper_generation, Some(7), "{error:?}");
            assert!(!snapshot.can_unlock, "{error:?}");
        }

        let mut snapshot = Snapshot::new(true);
        assert!(!record_startup_probe(
            &mut snapshot,
            &mut session,
            Ok((None, Ok(SystemState::RecoveryRequired))),
            1,
        ));
        assert_eq!(snapshot.status, "RecoveryRequired");
        assert!(snapshot.can_unlock);
        assert_eq!(snapshot.network_lock(), Some(NETWORK_LOCKED));
        assert_eq!(snapshot.error, None);
    }

    #[test]
    fn подтверждённая_очистка_снимает_барьер() {
        let mut snapshot = Snapshot::new(true);
        record_system(&mut snapshot, SystemState::VerifiedRules);
        record_system(&mut snapshot, SystemState::Unknown);
        assert!(snapshot.system_recovery_pending);
        // И State, и Unlock передают сюда только принятый typed ответ helper.
        record_system(&mut snapshot, SystemState::NoManagedPolicy);
        assert!(!snapshot.system_recovery_pending);
        assert!(!snapshot.can_unlock);
        record_system(&mut snapshot, SystemState::Unknown);
        assert!(!snapshot.system_recovery_pending);
    }

    #[test]
    fn unlock_следует_только_за_подтверждённым_stop_с_блокировкой() {
        for retained in [SystemState::VerifiedRules, SystemState::RecoveryRequired] {
            assert!(stop_retained_block(&Ok(retained)));
        }
        // Блокировки нет или остановка не подтверждена: Unlock не нужен либо
        // недопустим, «Отключить» остаётся доступным для повтора.
        for state in [
            SystemState::NoManagedPolicy,
            SystemState::TunnelStarting,
            SystemState::Unknown,
        ] {
            assert!(!stop_retained_block(&Ok(state)));
        }
        for error in [
            ClientError::Timeout,
            ClientError::Unavailable,
            ClientError::OwnerLost,
            ClientError::Denied,
        ] {
            assert!(!stop_retained_block(&Err(error)));
        }
    }

    #[test]
    fn карточка_блокировки_только_без_сессии_и_вне_отключения() {
        let mut snapshot = Snapshot::new(true);
        assert_eq!(snapshot.network_lock(), None);
        record_system(&mut snapshot, SystemState::RecoveryRequired);
        assert_eq!(snapshot.network_lock(), Some(NETWORK_LOCKED));
        // Активная сессия: действие — «Отключить», а не разблокирование.
        snapshot.can_stop = true;
        assert_eq!(snapshot.network_lock(), None);
        snapshot.can_stop = false;
        // Stop подтверждён, Unlock ещё идёт: это «Отключение…».
        snapshot.disconnecting = true;
        assert_eq!(snapshot.network_lock(), None);
        snapshot.disconnecting = false;
        snapshot.network_lock_reason = Some(NETWORK_UNLOCK_FAILED);
        // Неизвестный исход Unlock не выдаётся за «Отключено».
        record_system(&mut snapshot, SystemState::Unknown);
        assert_eq!(snapshot.network_lock(), Some(NETWORK_UNLOCK_FAILED));
        record_system(&mut snapshot, SystemState::NoManagedPolicy);
        assert_eq!(snapshot.network_lock(), None);
        assert_eq!(snapshot.network_lock_reason, None);
    }

    #[test]
    fn stop_с_reconnect_совместим_со_старым_stop() {
        for (request, expected) in [
            (r#"{"command":"stop"}"#, false),
            (r#"{"command":"stop","reconnect":false}"#, false),
            (r#"{"command":"stop","reconnect":true}"#, true),
        ] {
            let command: Command = serde_json::from_str(request).expect(request);
            assert!(
                matches!(command, Command::Stop { reconnect } if reconnect == expected),
                "{request}"
            );
        }
        for request in [
            r#"{"command":"stop","reconnect":"yes"}"#,
            r#"{"command":"stop","reconnect":null}"#,
            r#"{"command":"stop","keep_lock":true}"#,
        ] {
            assert!(
                serde_json::from_str::<Command>(request).is_err(),
                "{request}"
            );
        }
    }

    fn control() -> Control {
        Control {
            generation: AtomicU64::new(0),
            priority: watch::channel(Priority::default()).0,
            tcp_priority: watch::channel(0).0,
            subscription_policy: watch::channel(Default::default()).0,
            subscription_override: std::sync::atomic::AtomicBool::new(false),
            subscription_visible: watch::channel(false).0,
            closed: (Mutex::new(false), Condvar::new()),
        }
    }

    #[test]
    fn переподключение_не_отменяет_выход() {
        let control = control();
        let mut receiver = control.priority.subscribe();
        control.interrupt(false, true);
        assert!(receiver.borrow_and_update().keep_lock);
        // Выход, не прочитанный циклом, — всегда явное отключение.
        control.interrupt(true, false);
        control.interrupt(false, true);
        let action = *receiver.borrow_and_update();
        assert!(action.shutdown && !action.keep_lock);
    }

    #[test]
    fn несостоявшийся_выход_снимает_только_прочитанный_shutdown() {
        let control = control();
        let mut receiver = control.priority.subscribe();
        control.interrupt(true, false);
        let seen = receiver.borrow_and_update().generation;
        control.rearm_shutdown(seen);
        // Снятие не новая команда: цикл не получает лишний Stop.
        assert!(!receiver.has_changed().expect("sender"));
        control.interrupt(false, false);
        assert!(
            !receiver.borrow_and_update().shutdown,
            "обычный stop — не выход"
        );
        // Выход, пришедший после прочитанного, не теряется.
        control.interrupt(true, false);
        control.rearm_shutdown(seen);
        assert!(receiver.borrow_and_update().shutdown);
    }

    #[test]
    fn ключи_карточки_блокировки_есть_в_каталоге_и_error_text() {
        let catalog: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/specs/diagnostic-message-catalog.json"
        ))
        .expect("каталог");
        let qml = include_str!("../qml/Main.qml");
        let error_text = qml
            .split("function errorText(key)")
            .nth(1)
            .and_then(|rest| rest.split("\n    DesktopBridge").next())
            .expect("errorText");
        for key in [
            NETWORK_LOCKED,
            NETWORK_LOCK_CONNECTION_LOST,
            NETWORK_UNLOCK_FAILED,
        ] {
            assert!(
                catalog["messages"]
                    .as_array()
                    .expect("messages")
                    .iter()
                    .any(|item| item["message_key"] == key),
                "{key} нет в каталоге"
            );
            assert!(
                error_text.contains(&format!("{key}: [")),
                "{key} нет в errorText"
            );
        }
    }
}

#[cfg(test)]
#[path = "maintenance_command_tests.rs"]
mod maintenance_command_tests;

mod inline_policy_conversion {
    use yonik_linux::system_client::{ClientError, UnsupportedReason};

    use serde::Serialize;
    use yonik_domain::{Action, DomainPattern, PlatformSource, Policy, Rule};
    use yonik_engine::policy_wire::SystemPolicy;
    use yonik_linux::system_policy::InlinePolicy;
    pub(crate) fn inline_policy(policy: &Policy) -> Result<InlinePolicy, ClientError> {
        if policy.unsupported_selector().is_some() || policy.unsupported_transport().is_some() {
            return Err(ClientError::Unsupported(Some(UnsupportedReason::Policy)));
        }
        let version = if policy
            .user_rules
            .iter()
            .chain(&policy.preset_rules)
            .any(|r| r.conditions.transport.constrained())
        {
            3
        } else if policy
            .user_rules
            .iter()
            .chain(&policy.preset_rules)
            .any(|rule| !rule.conditions.platform_sources.is_empty())
        {
            2
        } else {
            1
        };
        #[derive(Serialize)]
        #[serde(tag = "kind", rename_all = "snake_case")]
        enum WireSource<'a> {
            AndroidPackage { package: &'a str },
        }
        #[derive(Serialize)]
        struct WireRule<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            transport: Option<yonik_engine::transport::TransportInput>,
            id: u64,
            enabled: bool,
            action: &'static str,
            domain: Vec<&'a str>,
            domain_suffix: Vec<&'a str>,
            ip_cidr: Vec<String>,
            executable_paths: &'a [String],
            #[serde(skip_serializing_if = "Option::is_none")]
            platform_sources: Option<Vec<WireSource<'a>>>,
        }
        fn action(value: Action) -> &'static str {
            match value {
                Action::Direct => "direct",
                Action::Proxy => "proxy",
                Action::Block => "block",
            }
        }
        fn rule(value: &Rule, version: u32) -> WireRule<'_> {
            let mut domain = Vec::new();
            let mut domain_suffix = Vec::new();
            for pattern in &value.conditions.domains {
                match pattern {
                    DomainPattern::Exact(name) => domain.push(name.as_str()),
                    DomainPattern::Suffix(name) => domain_suffix.push(name.as_str()),
                }
            }
            WireRule {
                transport: value.conditions.transport.constrained().then(|| {
                    yonik_engine::transport::TransportInput::from_typed(&value.conditions.transport)
                }),
                id: value.id,
                enabled: value.enabled,
                action: action(value.action),
                domain,
                domain_suffix,
                ip_cidr: value
                    .conditions
                    .destinations
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                executable_paths: &value.conditions.executables,
                platform_sources: (version >= 2).then(|| {
                    value
                        .conditions
                        .platform_sources
                        .iter()
                        .map(|source| match source {
                            PlatformSource::AndroidPackage { package } => {
                                WireSource::AndroidPackage {
                                    package: package.as_str(),
                                }
                            }
                        })
                        .collect()
                }),
            }
        }
        #[derive(Serialize)]
        struct Network {
            cidr: String,
            vpn: u64,
            available: bool,
        }
        #[derive(Serialize)]
        struct Domain<'a> {
            suffix: &'a str,
            vpn: u64,
            available: bool,
        }
        #[derive(Serialize)]
        struct Wire<'a> {
            version: u32,
            default_action: &'static str,
            user_rules: Vec<WireRule<'a>>,
            preset_rules: Vec<WireRule<'a>>,
            lan: Vec<String>,
            private_networks: Vec<Network>,
            private_domains: Vec<Domain<'a>>,
        }
        // Закрытый wire умеет только suffix приватного домена: exact нельзя расширять.
        if policy
            .private_domains
            .iter()
            .any(|d| matches!(d.domain, DomainPattern::Exact(_)))
        {
            return Err(ClientError::Unsupported(Some(UnsupportedReason::Policy)));
        }
        let wire = Wire {
            version,
            default_action: action(policy.default_action),
            user_rules: policy
                .user_rules
                .iter()
                .map(|value| rule(value, version))
                .collect(),
            preset_rules: policy
                .preset_rules
                .iter()
                .map(|value| rule(value, version))
                .collect(),
            lan: policy.lan.iter().map(ToString::to_string).collect(),
            private_networks: policy
                .private_networks
                .iter()
                .map(|n| Network {
                    cidr: n.network.to_string(),
                    vpn: n.vpn.get(),
                    available: n.available,
                })
                .collect(),
            private_domains: policy
                .private_domains
                .iter()
                .map(|d| Domain {
                    suffix: d.domain.name().as_str(),
                    vpn: d.vpn.get(),
                    available: d.available,
                })
                .collect(),
        };
        let text = serde_json::to_string(&wire).map_err(|_| ClientError::InvalidRequest)?;
        SystemPolicy::parse(&text)
            .map(InlinePolicy::new)
            .map_err(|_| ClientError::InvalidRequest)
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use yonik_domain::{Conditions, PrivateDomain, VpnId};

        #[test]
        fn сохраняет_порядок_условия_и_действие() {
            let policy = Policy {
                user_rules: vec![Rule {
                    id: 7,
                    enabled: true,
                    action: Action::Block,
                    conditions: Conditions {
                        transport: Default::default(),
                        platform_sources: Vec::new(),
                        executables: vec!["/usr/bin/browser".into()],
                        destinations: vec!["192.0.2.0/24".parse().unwrap()],
                        domains: vec![DomainPattern::Suffix("example.org".parse().unwrap())],
                    },
                }],
                ..Policy::default()
            };
            let wire = inline_policy(&policy).unwrap();
            let json = serde_json::to_value(wire.policy()).unwrap();
            assert_eq!(json["version"], 1);
            assert!(json["user_rules"][0].get("platform_sources").is_none());
            let restored = wire.policy().policy();
            assert_eq!(restored.user_rules[0].id, 7);
            assert_eq!(restored.user_rules[0].action, Action::Block);
            assert_eq!(
                restored.user_rules[0].conditions.executables,
                policy.user_rules[0].conditions.executables
            );
            assert_eq!(
                restored.user_rules[0].conditions.domains,
                policy.user_rules[0].conditions.domains
            );
            assert_eq!(
                restored.user_rules[0].conditions.destinations,
                policy.user_rules[0].conditions.destinations
            );
        }
        #[test]
        fn не_расширяет_exact_приватного_домена() {
            let policy = Policy {
                private_domains: vec![PrivateDomain {
                    domain: DomainPattern::Exact("example.org".parse().unwrap()),
                    vpn: VpnId::new(1).unwrap(),
                    available: true,
                }],
                ..Policy::default()
            };
            assert!(matches!(
                inline_policy(&policy),
                Err(ClientError::Unsupported(Some(UnsupportedReason::Policy)))
            ));
        }
        #[test]
        fn неприменимый_selector_не_теряется_перед_apply() {
            for preset in [false, true] {
                let rule = Rule {
                    id: 41,
                    enabled: true,
                    action: Action::Proxy,
                    conditions: Conditions {
                        platform_sources: vec![yonik_domain::PlatformSource::AndroidPackage {
                            package: yonik_domain::AndroidPackageId::parse("org.example.app")
                                .unwrap(),
                        }],
                        domains: vec![DomainPattern::Suffix("example.org".parse().unwrap())],
                        ..Conditions::default()
                    },
                };
                let mut policy = Policy::default();
                if preset {
                    policy.preset_rules.push(rule);
                } else {
                    policy.user_rules.push(rule);
                }
                assert!(matches!(
                    inline_policy(&policy),
                    Err(ClientError::Unsupported(Some(UnsupportedReason::Policy)))
                ));
            }
        }

        #[test]
        fn disabled_selector_сохраняется_в_inline_v2() {
            for preset in [false, true] {
                let rule = Rule {
                    id: 41,
                    enabled: false,
                    action: Action::Proxy,
                    conditions: Conditions {
                        platform_sources: vec![yonik_domain::PlatformSource::AndroidPackage {
                            package: yonik_domain::AndroidPackageId::parse("org.example.app")
                                .unwrap(),
                        }],
                        ..Conditions::default()
                    },
                };
                let mut policy = Policy::default();
                if preset {
                    policy.preset_rules.push(rule);
                } else {
                    policy.user_rules.push(rule);
                }
                let wire = inline_policy(&policy).unwrap();
                let restored = wire.policy().policy();
                let (before, after) = if preset {
                    (&policy.preset_rules, &restored.preset_rules)
                } else {
                    (&policy.user_rules, &restored.user_rules)
                };
                assert_eq!(
                    after[0].conditions.platform_sources,
                    before[0].conditions.platform_sources
                );
                assert!(!after[0].enabled);
                let json = serde_json::to_value(wire.policy()).unwrap();
                assert_eq!(json["version"], 2);
            }
            let wire = inline_policy(&Policy::default()).unwrap();
            assert_eq!(serde_json::to_value(wire.policy()).unwrap()["version"], 1);
        }

        #[test]
        fn не_обрезает_превышение_бюджета() {
            let mut policy = Policy {
                user_rules: (1..=257)
                    .map(|id| Rule {
                        id,
                        enabled: true,
                        action: Action::Proxy,
                        conditions: Conditions::default(),
                    })
                    .collect(),
                ..Policy::default()
            };
            assert!(matches!(
                inline_policy(&policy),
                Err(ClientError::InvalidRequest)
            ));
            policy.user_rules.pop();
            assert!(inline_policy(&policy).is_ok());
        }
    }
}

#[cfg(test)]
mod error_context_tests {
    use super::*;

    #[test]
    fn replacement_does_not_keep_context() {
        let mut state = Snapshot::new(true);
        state.contextual_error(false, ContextFailure::new(Cause::DataDirectoryPermissions));
        assert!(
            state
                .error_contexts
                .matching(Slot::Connection, Some("storage"), None)
                .is_some()
        );
        state.command_error(false, "storage");
        assert!(
            state
                .error_contexts
                .matching(Slot::Connection, Some("storage"), None)
                .is_none()
        );
        state.contextual_error(false, ContextFailure::new(Cause::RepositoryOpenStorage));
        assert_eq!(
            state
                .error_contexts
                .matching(Slot::Connection, state.connection_error, None)
                .expect("текущий контекст")
                .reason,
            Cause::RepositoryOpenStorage
        );
    }

    #[test]
    fn actual_directory_guard_has_specific_typed_cause() {
        let root = std::env::temp_dir().join(format!("p11-context-{}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o755)
            .create(&root)
            .expect("собственный каталог");
        fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("права");
        let failure = private_directory(&root).expect_err("guard отказал");
        fs::remove_dir(&root).expect("очистка");
        assert_eq!(failure.cause, Cause::DataDirectoryPermissions);
        assert_eq!(failure.error.key(), "storage");
    }
}

#[cfg(test)]
mod maintenance_context_tests {
    use super::*;
    #[test]
    fn actual_backup_conflict_is_bound_to_ack_and_v1_is_unchanged() {
        let root = std::env::temp_dir().join(format!("p11-maint-context-{}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .expect("собственный каталог");
        let destination = root.join("existing.sqlite");
        fs::write(&destination, b"previous").expect("существующий файл");
        let (sender, receiver) = std::sync::mpsc::channel();
        let host = DesktopHost::start(
            HostConfig::new(root.join("data"), root.join("engines")).with_ephemeral_key([19; 32]),
            move |raw| {
                let _ = sender.send(raw);
            },
        )
        .expect("host");
        let wait = |predicate: &dyn Fn(&serde_json::Value) -> bool| -> serde_json::Value {
            let deadline = std::time::Instant::now() + Duration::from_secs(15);
            loop {
                let raw = receiver
                    .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                    .expect("snapshot deadline");
                let value: serde_json::Value = serde_json::from_str(&raw).expect("JSON");
                if predicate(&value) {
                    return value;
                }
            }
        };
        let ready = wait(&|value| value["ready"] == true);
        host.dispatch(&serde_json::json!({"command":"maintenance_start","request_id":77,"operation":"backup","destination":destination,"revision":ready["revision"]}).to_string()).expect("Start");
        let state = wait(&|value| {
            value["maintenance_ack"]["request_id"] == 77
                && value["maintenance_ack"]["phase"] == "failed"
        });
        let export = crate::diagnostics::export_snapshot_v2(&state.to_string()).expect("actual V2");
        let metadata: serde_json::Value = serde_json::from_str(&export).expect("JSON");
        assert_eq!(metadata["errors"][0]["reason"], "maintenance_copy_conflict");
        assert_eq!(metadata["errors"][0]["request_id"], "77");
        let mut sibling = state.clone();
        sibling["maintenance_ack"]["request_id"] = serde_json::json!(78);
        assert!(crate::diagnostics::export_snapshot_v2(&sibling.to_string()).is_none());
        for (id, revision, reason, key) in [
            (
                78,
                ready["revision"].as_i64().expect("revision") + 1,
                "maintenance_admission_revision",
                "busy",
            ),
            (
                77,
                ready["revision"].as_i64().expect("revision"),
                "maintenance_admission_identity",
                "invalid_input",
            ),
        ] {
            host.dispatch(&serde_json::json!({"command":"maintenance_start","request_id":id,"operation":"backup","destination":destination,"revision":revision}).to_string()).expect("admission command");
            let refused = wait(&|value| {
                value["maintenance_ack"]["request_id"] == id
                    && value["maintenance_ack"]["error"] == key
            });
            super::maintenance_job::assert_admission_context(&refused, reason);
        }
        let legacy = crate::diagnostics::export_snapshot(&state.to_string()).expect("V1");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&legacy).expect("JSON"),
            serde_json::json!({"schema_version":1,"platform":"linux","errors":[]})
        );
        host.shutdown();
        assert!(host.wait_closed(Duration::from_secs(10)));
        drop(host);
        assert_eq!(fs::read(&destination).expect("исходник"), b"previous");
        fs::remove_file(destination).expect("очистка");
        fs::remove_dir(root.join("data/presets")).expect("очистка пустого preset fixture");
        for entry in fs::read_dir(root.join("data")).expect("данные") {
            fs::remove_file(entry.expect("файл").path()).expect("очистка данных");
        }
        fs::remove_dir(root.join("data")).expect("очистка data");
        fs::remove_dir(root).expect("очистка root");
    }
}

#[cfg(all(test, feature = "test-support"))]
mod scheduler_example_limits {
    use super::HostConfig;
    use std::path::PathBuf;

    #[test]
    fn interval_example_changes_only_ephemeral_input() {
        use std::time::Duration;
        let default = HostConfig::new(PathBuf::from("data"), PathBuf::from("engines"));
        assert_eq!(default.scheduler_interval, None);
        for interval in [Duration::ZERO, Duration::from_secs(86400)] {
            let config = HostConfig::ephemeral_scheduler_interval_example(
                PathBuf::from("data"),
                PathBuf::from("engines"),
                [7; 32],
                interval,
            );
            assert_eq!(config.scheduler_interval, Some(interval));
            assert_eq!(config.scheduler_capacity, None);
            assert!(config.ephemeral_key.is_some());
            assert!(!config.system_subscription_policy);
        }
    }

    #[test]
    fn capacity_cannot_disable_or_raise_production_limit() {
        for capacity in [0, 20_001, usize::MAX] {
            assert!(
                HostConfig::ephemeral_scheduler_example(
                    PathBuf::from("data"),
                    PathBuf::from("engines"),
                    [7; 32],
                    capacity,
                )
                .is_err()
            );
        }
        for capacity in [1, 20_000] {
            let config = HostConfig::ephemeral_scheduler_example(
                PathBuf::from("data"),
                PathBuf::from("engines"),
                [7; 32],
                capacity,
            )
            .expect("Допустимая ёмкость отдельного стенда");
            assert_eq!(config.scheduler_capacity, Some(capacity));
            assert!(config.ephemeral_key.is_some());
            assert!(!config.system_subscription_policy);
        }
        let config = HostConfig::new(PathBuf::from("data"), PathBuf::from("engines"));
        assert_eq!(config.scheduler_capacity, None);
    }
}

#[cfg(test)]
mod integration_policy_cancel_tests {
    use super::*;

    #[test]
    fn изменения_источника_и_presets_отменяют_inline_apply() {
        for raw in [
            serde_json::json!({"command":"source_change","request_id":1,"id":1,"expected_generation":1,"name":"Источник","url":"https://example.invalid/sub","local_exception":false,"route":"proxy"}),
            serde_json::json!({"command":"preset_activate","request_id":2,"expected_revision":0,"enabled":true}),
            serde_json::json!({"command":"preset_rollback","request_id":3}),
        ] {
            let command: Command = serde_json::from_value(raw).expect("fixture");
            assert!(command.cancels_policy_connect());
            assert!(command.disconnects_policy_connect());
        }
        assert!(!Command::PresetCancel { request_id: 4 }.cancels_policy_connect());
    }

    /// T18-3: избранное не меняет политику подключения и его не отменяет;
    /// обновление данных источника отменяет, но сеть не открывает (ADR-018).
    #[test]
    fn избранное_не_отменяет_а_обновление_источника_не_разблокирует() {
        let favorite: Command = serde_json::from_value(
            serde_json::json!({"command":"catalog_favorite","kind":"server","id":1,"page":1,"value":true}),
        )
        .expect("fixture");
        assert!(!favorite.cancels_policy_connect());
        assert!(!favorite.disconnects_policy_connect());
        for raw in [
            serde_json::json!({"command":"refresh"}),
            serde_json::json!({"command":"reload"}),
            serde_json::json!({"command":"approve_refresh"}),
            serde_json::json!({"command":"set_source_hwid","enabled":true}),
        ] {
            let command: Command = serde_json::from_value(raw).expect("fixture");
            assert!(command.cancels_policy_connect());
            assert!(!command.disconnects_policy_connect());
        }
        for raw in [
            serde_json::json!({"command":"select_profile","id":1,"revision":1}),
            serde_json::json!({"command":"select_source","id":1}),
            serde_json::json!({"command":"delete_source","id":1}),
        ] {
            let command: Command = serde_json::from_value(raw).expect("fixture");
            assert!(command.disconnects_policy_connect());
        }
    }
}

#[cfg(all(test, feature = "test-support"))]
#[path = "disk_host_acceptance.rs"]
mod disk_host_acceptance;

#[cfg(test)]
mod p07_system_transport_tests {
    use super::unsupported_connect_policy;
    use yonik_domain::{Action, Conditions, Policy, Rule, TransportConditions};
    #[test]
    fn connect_gate_отклоняет_транспорт_вне_helper() {
        let mut policy = Policy::default();
        policy.user_rules.push(Rule {
            id: 71,
            enabled: true,
            action: Action::Block,
            conditions: Conditions {
                transport: TransportConditions::parse(Some(&["udp"]), None).unwrap(),
                ..Default::default()
            },
        });
        assert_eq!(unsupported_connect_policy(&policy), Some(71));
        policy.user_rules[0]
            .conditions
            .executables
            .push("/usr/bin/app".into());
        assert!(super::inline_policy_conversion::inline_policy(&policy).is_err());
        policy.user_rules[0].enabled = false;
        assert_eq!(unsupported_connect_policy(&policy), None);
    }
}
