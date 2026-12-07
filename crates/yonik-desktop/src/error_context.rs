//! Закрытый контекст создаётся в точке отказа, без исходного текста ошибки.
use serde::{Deserialize, Serialize, Serializer};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Slot {
    Error,
    Connection,
    Source,
    RoutingAck,
    MaintenanceAck,
    LogsRead,
    LogsSave,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    SourceService,
    SourceFetch,
    SourceSelection,
    SchedulerInitialize,
    SchedulerAdmission,
    SchedulerService,
    SchedulerValidation,
    Startup,
    StorageOpen,
    EngineStart,
    EngineRun,
    Probe,
    Cleanup,
    HelperRpc,
    /// Отказ helper на Prepare с известной причиной.
    HelperPrepare,
    /// Отказ helper на Apply с известной причиной.
    HelperApply,
    RoutingSave,
    MaintenanceAdmission,
    MaintenanceCopy,
    MaintenanceReopen,
    MaintenanceDrain,
    LogsRead,
    LogsSave,
    CatalogRead,
    StorageWrite,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    SourceServiceInvalidSource,
    SourceServiceCorruptSnapshot,
    SourceServiceNotFound,
    SourceServiceNoSnapshot,
    SourceServiceExhausted,
    SourceServiceForeignApproval,
    SourceServiceStaleUpdate,
    SourceServiceWorker,
    SourceRepositoryInvalidInput,
    SourceRepositoryUnsafePath,
    SourceRepositoryUnsupportedVersion,
    SourceRepositoryCorrupt,
    SourceRepositoryStorage,
    SourceRepositoryConflict,
    SourceRepositoryNotFound,
    SourceFetchHwidRequired,
    SourceFetchHwidLimit,
    SourceFetchHwidRejected,
    SourceFetchHwidRedirect,
    SourceFetchUnsupportedPeerVerification,
    SourceFetchFailed,
    SourceSelectionRepositoryFailed,
    SourceServiceImportFailed,

    SchedulerInitializeInvalidLimits,
    SchedulerInitializeExhausted,
    SchedulerInvalidLimits,
    SchedulerFull,
    SchedulerDuplicate,
    SchedulerExhausted,
    SchedulerStale,
    SchedulerIntervalInvalid,
    SchedulerServiceInvalidSource,
    SchedulerServiceCorruptSnapshot,
    SchedulerServiceNotFound,
    SchedulerServiceNoSnapshot,
    SchedulerServiceExhausted,
    SchedulerServiceForeignApproval,
    SchedulerServiceStaleUpdate,
    SchedulerServiceWorker,
    SchedulerServiceHwidRequired,
    SchedulerServiceHwidLimit,
    SchedulerServiceHwidRejected,
    SchedulerServiceHwidRedirect,
    SchedulerServiceUnsupportedProxy,
    SchedulerServiceFetchFailed,
    SchedulerServiceImportFailed,

    SchedulerRepositoryInvalidInput,
    SchedulerRepositoryUnsafePath,
    SchedulerRepositoryUnsupportedVersion,
    SchedulerRepositoryCorrupt,
    SchedulerRepositoryStorage,
    SchedulerRepositoryConflict,
    SchedulerRepositoryNotFound,

    DataDirectoryRelative,
    DataDirectoryCreate,
    DataDirectoryMetadata,
    DataDirectoryType,
    DataDirectoryOwner,
    DataDirectoryPermissions,
    DataDirectoryCanonicalize,
    DataDirectoryOpen,
    DataDirectoryLock,
    StorageTaskFailed,
    KeyringMissing,
    KeyringLocked,

    ListenPortUnavailable,
    EngineStartFailed,
    EngineStartExited,
    EngineExited,
    ProbeHttpStatus,
    ProbeTimeout,
    ProbeTls,
    ProbeTransport,
    ProbeCheckFailed,
    ProbeNetworkChanged,
    CleanupFailed,
    HelperUnsupported,
    HelperPolicyUnsupported,
    HelperAttributionUnavailable,
    HelperServerUnsupported,
    HelperServerUnresolved,
    HelperResolverLayout,
    HelperResolverTls,
    HelperDnsRoute,
    HelperDnsPublication,
    HelperVpnConflict,
    HelperProxyRoute,
    HelperEngineRejected,
    HelperLocalExclusionTooBroad,
    HelperLocalExclusionOverlap,
    HelperLocalExclusionLimit,
    HelperDenied,
    HelperCancelled,
    HelperBusy,
    HelperOwnerLost,
    HelperDeadline,
    HelperTimeout,
    HelperUnavailable,
    HelperInvalidRequest,
    HelperInvalidHandle,
    HelperStale,
    HelperProtocol,
    RoutingRequestIdentity,
    RoutingRevisionStale,
    RoutingRuleIdentity,
    RoutingRepositoryMissing,
    RoutingRepositoryConflict,
    RoutingRepositoryFailed,
    MaintenanceAdmissionBusy,
    MaintenanceAdmissionRevision,
    MaintenanceAdmissionIdentity,
    MaintenanceAdmissionInvalidInput,
    MaintenanceAdmissionUnavailable,
    MaintenanceAdmissionUnsupported,
    MaintenanceAdmissionDraining,
    MaintenanceAdmissionReopenUnavailable,
    MaintenanceAdmissionStale,
    MaintenanceAdmissionSchedulerUnavailable,
    MaintenanceCopyInvalidInput,
    MaintenanceCopyUnsafePath,
    MaintenanceCopyUnsupportedVersion,
    MaintenanceCopyCorrupt,
    MaintenanceCopyStorage,
    MaintenanceCopyConflict,
    MaintenanceCopyNotFound,
    MaintenanceReopenInvalidInput,
    MaintenanceReopenUnsafePath,
    MaintenanceReopenUnsupportedVersion,
    MaintenanceReopenCorrupt,
    MaintenanceReopenStorage,
    MaintenanceReopenConflict,
    MaintenanceReopenNotFound,
    MaintenanceAccessInvalidInput,
    MaintenanceAccessUnsafePath,
    MaintenanceAccessUnsupportedVersion,
    MaintenanceAccessCorrupt,
    MaintenanceAccessStorage,
    MaintenanceAccessConflict,
    MaintenanceAccessNotFound,
    MaintenanceSchedulerDrainFailed,
    MaintenanceSchedulerAdmissionFailed,
    MaintenanceServiceDrainFailed,
    MaintenanceRepositoryDrainFailed,
    MaintenanceScheduleReloadFailed,
    MaintenanceScheduleReplacementFailed,
    MaintenanceTaskFailed,
    MaintenanceCancelled,
    LogsReadBusy,
    LogsSaveBusy,
    LogsPageIdentity,
    LogsPageUnavailable,
    LogsDurabilityUnknown,
    LogsIoPermissionDenied,
    LogsIoAlreadyExists,
    LogsIoNotFound,
    LogsIoInvalidInput,
    LogsIoOther,
    BackendThreadStartFailed,
    RuntimePanicked,
    SignalsUnavailable,
    CatalogTaskFailed,
    CatalogQueryFailed,
    PreferencesIoPermissionDenied,
    PreferencesIoAlreadyExists,
    PreferencesIoNotFound,
    PreferencesIoInvalidInput,
    PreferencesIoOther,
    RepositoryOpenInvalidInput,
    RepositoryOpenUnsafePath,
    RepositoryOpenUnsupportedVersion,
    RepositoryOpenCorrupt,
    RepositoryOpenStorage,
    RepositoryOpenConflict,
    RepositoryOpenNotFound,
    KeyringUnavailable,
    KeyringAmbiguous,
    KeyringInvalidKey,
    KeyringRandom,
    KeyringTimeout,
    KeyringBusy,
}

impl Cause {
    pub fn allows(self, slot: Slot) -> bool {
        if matches!(
            self,
            Self::MaintenanceAdmissionUnsupported | Self::MaintenanceAdmissionReopenUnavailable
        ) {
            return matches!(slot, Slot::MaintenanceAck | Slot::Error | Slot::Connection);
        }
        match self.identity().2 {
            Stage::SourceService => matches!(slot, Slot::Error | Slot::Source | Slot::Connection),
            Stage::SourceFetch | Stage::SourceSelection => {
                matches!(slot, Slot::Error | Slot::Source)
            }
            Stage::MaintenanceAdmission
            | Stage::MaintenanceCopy
            | Stage::MaintenanceDrain
            | Stage::MaintenanceReopen => slot == Slot::MaintenanceAck,
            Stage::LogsRead => slot == Slot::LogsRead,
            Stage::LogsSave => slot == Slot::LogsSave,
            Stage::SchedulerAdmission | Stage::SchedulerService | Stage::SchedulerValidation => {
                matches!(slot, Slot::Error | Slot::Source)
            }
            Stage::SchedulerInitialize => matches!(slot, Slot::Error | Slot::Source),
            Stage::StorageWrite => matches!(slot, Slot::Error | Slot::Connection | Slot::Source),
            Stage::RoutingSave => matches!(slot, Slot::Error | Slot::Connection | Slot::RoutingAck),
            _ => matches!(slot, Slot::Error | Slot::Connection),
        }
    }
    pub fn needs_generation(self) -> bool {
        !matches!(
            self.identity().2,
            Stage::Startup | Stage::StorageOpen | Stage::SchedulerInitialize
        )
    }
    fn identity(self) -> (&'static str, &'static str, Stage) {
        match self {
            Self::SourceServiceInvalidSource => {
                ("INVALID_INPUT", "invalid_input", Stage::SourceService)
            }
            Self::SourceServiceCorruptSnapshot => ("STORAGE", "storage", Stage::SourceService),
            Self::SourceServiceNotFound => ("STORAGE", "storage", Stage::SourceService),
            Self::SourceServiceNoSnapshot => ("STORAGE", "storage", Stage::SourceService),
            Self::SourceServiceExhausted => ("STORAGE", "storage", Stage::SourceService),
            Self::SourceServiceForeignApproval => ("STORAGE", "storage", Stage::SourceService),
            Self::SourceServiceStaleUpdate => ("STORAGE", "storage", Stage::SourceService),
            Self::SourceServiceWorker => ("STORAGE", "storage", Stage::SourceService),
            Self::SourceRepositoryInvalidInput => ("STORAGE", "storage", Stage::SourceService),
            Self::SourceRepositoryUnsafePath => ("STORAGE", "storage", Stage::SourceService),
            Self::SourceRepositoryUnsupportedVersion => {
                ("STORAGE", "storage", Stage::SourceService)
            }
            Self::SourceRepositoryCorrupt => ("STORAGE", "storage", Stage::SourceService),
            Self::SourceRepositoryStorage => ("STORAGE", "storage", Stage::SourceService),
            Self::SourceRepositoryConflict => ("STORAGE", "storage", Stage::SourceService),
            Self::SourceRepositoryNotFound => ("STORAGE", "storage", Stage::SourceService),
            Self::SourceFetchHwidRequired => ("HWID_REQUIRED", "hwid_required", Stage::SourceFetch),
            Self::SourceFetchHwidLimit => ("HWID_LIMIT", "hwid_limit", Stage::SourceFetch),
            Self::SourceFetchHwidRejected => ("HWID_REJECTED", "hwid_rejected", Stage::SourceFetch),
            Self::SourceFetchHwidRedirect => ("HWID_REDIRECT", "hwid_redirect", Stage::SourceFetch),
            Self::SourceFetchUnsupportedPeerVerification => {
                ("UNSUPPORTED_PROXY", "unsupported_proxy", Stage::SourceFetch)
            }
            Self::SourceFetchFailed => ("FETCH", "fetch", Stage::SourceFetch),
            Self::SourceSelectionRepositoryFailed => (
                "PROFILE_UNAVAILABLE",
                "profile_unavailable",
                Stage::SourceSelection,
            ),
            Self::SourceServiceImportFailed => ("IMPORT", "import", Stage::SourceService),
            Self::SchedulerInitializeInvalidLimits | Self::SchedulerInitializeExhausted => {
                ("STARTUP", "startup", Stage::SchedulerInitialize)
            }
            Self::SchedulerInvalidLimits
            | Self::SchedulerFull
            | Self::SchedulerDuplicate
            | Self::SchedulerExhausted
            | Self::SchedulerStale => ("STORAGE", "storage", Stage::SchedulerAdmission),
            Self::SchedulerIntervalInvalid | Self::SchedulerServiceInvalidSource => {
                ("INVALID_INPUT", "invalid_input", Stage::SchedulerValidation)
            }
            Self::SchedulerServiceCorruptSnapshot => {
                ("STORAGE", "storage", Stage::SchedulerService)
            }
            Self::SchedulerServiceNotFound => ("STORAGE", "storage", Stage::SchedulerService),
            Self::SchedulerServiceNoSnapshot => ("STORAGE", "storage", Stage::SchedulerService),
            Self::SchedulerServiceExhausted => ("STORAGE", "storage", Stage::SchedulerService),
            Self::SchedulerServiceForeignApproval => {
                ("STORAGE", "storage", Stage::SchedulerService)
            }
            Self::SchedulerServiceStaleUpdate => ("STORAGE", "storage", Stage::SchedulerService),
            Self::SchedulerServiceHwidRequired => {
                ("HWID_REQUIRED", "hwid_required", Stage::SchedulerService)
            }
            Self::SchedulerServiceHwidLimit => {
                ("HWID_LIMIT", "hwid_limit", Stage::SchedulerService)
            }
            Self::SchedulerServiceHwidRejected => {
                ("HWID_REJECTED", "hwid_rejected", Stage::SchedulerService)
            }
            Self::SchedulerServiceHwidRedirect => {
                ("HWID_REDIRECT", "hwid_redirect", Stage::SchedulerService)
            }
            Self::SchedulerServiceUnsupportedProxy => (
                "UNSUPPORTED_PROXY",
                "unsupported_proxy",
                Stage::SchedulerService,
            ),
            Self::SchedulerServiceFetchFailed => ("FETCH", "fetch", Stage::SchedulerService),
            Self::SchedulerServiceImportFailed => ("IMPORT", "import", Stage::SchedulerService),
            Self::SchedulerServiceWorker => ("STORAGE", "storage", Stage::SchedulerService),
            Self::SchedulerRepositoryInvalidInput => {
                ("STORAGE", "storage", Stage::SchedulerService)
            }
            Self::SchedulerRepositoryUnsafePath => ("STORAGE", "storage", Stage::SchedulerService),
            Self::SchedulerRepositoryUnsupportedVersion => {
                ("STORAGE", "storage", Stage::SchedulerService)
            }
            Self::SchedulerRepositoryCorrupt => ("STORAGE", "storage", Stage::SchedulerService),
            Self::SchedulerRepositoryStorage => ("STORAGE", "storage", Stage::SchedulerService),
            Self::SchedulerRepositoryConflict => ("STORAGE", "storage", Stage::SchedulerService),
            Self::SchedulerRepositoryNotFound => ("STORAGE", "storage", Stage::SchedulerService),
            Self::RepositoryOpenInvalidInput => ("STORAGE", "storage", Stage::StorageOpen),
            Self::RepositoryOpenUnsafePath => ("STORAGE", "storage", Stage::StorageOpen),
            Self::RepositoryOpenUnsupportedVersion => ("STORAGE", "storage", Stage::StorageOpen),
            Self::RepositoryOpenCorrupt => ("STORAGE", "storage", Stage::StorageOpen),
            Self::RepositoryOpenStorage => ("STORAGE", "storage", Stage::StorageOpen),
            Self::RepositoryOpenConflict => ("STORAGE", "storage", Stage::StorageOpen),
            Self::RepositoryOpenNotFound => ("STORAGE", "storage", Stage::StorageOpen),
            Self::KeyringUnavailable => ("KEYRING_LOCKED", "keyring_locked", Stage::StorageOpen),
            Self::KeyringAmbiguous => ("KEYRING_LOCKED", "keyring_locked", Stage::StorageOpen),
            Self::KeyringInvalidKey => ("KEYRING_LOCKED", "keyring_locked", Stage::StorageOpen),
            Self::KeyringRandom => ("KEYRING_LOCKED", "keyring_locked", Stage::StorageOpen),
            Self::KeyringTimeout => ("KEYRING_LOCKED", "keyring_locked", Stage::StorageOpen),
            Self::KeyringBusy => ("KEYRING_LOCKED", "keyring_locked", Stage::StorageOpen),
            Self::BackendThreadStartFailed => ("STARTUP", "startup", Stage::Startup),
            Self::RuntimePanicked => ("STARTUP", "startup", Stage::Startup),
            Self::SignalsUnavailable => ("STARTUP", "startup", Stage::Startup),
            Self::CatalogTaskFailed => ("CATALOG", "catalog", Stage::CatalogRead),
            Self::CatalogQueryFailed => ("CATALOG", "catalog", Stage::CatalogRead),
            Self::PreferencesIoPermissionDenied => (
                "PREFERENCES_WRITE",
                "preferences_write",
                Stage::StorageWrite,
            ),
            Self::PreferencesIoAlreadyExists => (
                "PREFERENCES_WRITE",
                "preferences_write",
                Stage::StorageWrite,
            ),
            Self::PreferencesIoNotFound => (
                "PREFERENCES_WRITE",
                "preferences_write",
                Stage::StorageWrite,
            ),
            Self::PreferencesIoInvalidInput => (
                "PREFERENCES_WRITE",
                "preferences_write",
                Stage::StorageWrite,
            ),
            Self::PreferencesIoOther => (
                "PREFERENCES_WRITE",
                "preferences_write",
                Stage::StorageWrite,
            ),
            Self::MaintenanceAdmissionBusy => ("BUSY", "busy", Stage::MaintenanceAdmission),
            Self::MaintenanceAdmissionRevision => ("BUSY", "busy", Stage::MaintenanceAdmission),
            Self::MaintenanceAdmissionIdentity => (
                "INVALID_INPUT",
                "invalid_input",
                Stage::MaintenanceAdmission,
            ),
            Self::MaintenanceAdmissionInvalidInput => (
                "INVALID_INPUT",
                "invalid_input",
                Stage::MaintenanceAdmission,
            ),
            Self::MaintenanceAdmissionUnavailable => ("BUSY", "busy", Stage::MaintenanceAdmission),
            Self::MaintenanceAdmissionUnsupported => {
                ("STARTUP", "startup", Stage::MaintenanceAdmission)
            }
            Self::MaintenanceAdmissionDraining => ("BUSY", "busy", Stage::MaintenanceAdmission),
            Self::MaintenanceAdmissionReopenUnavailable => {
                ("BUSY", "busy", Stage::MaintenanceAdmission)
            }
            Self::MaintenanceAdmissionStale => {
                ("CANCELLED", "cancelled", Stage::MaintenanceAdmission)
            }
            Self::MaintenanceAdmissionSchedulerUnavailable => {
                ("STARTUP", "startup", Stage::MaintenanceAdmission)
            }
            Self::MaintenanceCopyInvalidInput => {
                ("INVALID_INPUT", "invalid_input", Stage::MaintenanceCopy)
            }
            Self::MaintenanceCopyUnsafePath => {
                ("INVALID_INPUT", "invalid_input", Stage::MaintenanceCopy)
            }
            Self::MaintenanceCopyUnsupportedVersion => {
                ("STORAGE", "storage", Stage::MaintenanceCopy)
            }
            Self::MaintenanceCopyCorrupt => ("STORAGE", "storage", Stage::MaintenanceCopy),
            Self::MaintenanceCopyStorage => ("STORAGE", "storage", Stage::MaintenanceCopy),
            Self::MaintenanceCopyConflict => ("BUSY", "busy", Stage::MaintenanceCopy),
            Self::MaintenanceCopyNotFound => ("STORAGE", "storage", Stage::MaintenanceCopy),
            Self::MaintenanceReopenInvalidInput => ("STORAGE", "storage", Stage::MaintenanceReopen),
            Self::MaintenanceReopenUnsafePath => ("STORAGE", "storage", Stage::MaintenanceReopen),
            Self::MaintenanceReopenUnsupportedVersion => {
                ("STORAGE", "storage", Stage::MaintenanceReopen)
            }
            Self::MaintenanceReopenCorrupt => ("STORAGE", "storage", Stage::MaintenanceReopen),
            Self::MaintenanceReopenStorage => ("STORAGE", "storage", Stage::MaintenanceReopen),
            Self::MaintenanceReopenConflict => ("STORAGE", "storage", Stage::MaintenanceReopen),
            Self::MaintenanceReopenNotFound => ("STORAGE", "storage", Stage::MaintenanceReopen),
            Self::MaintenanceSchedulerDrainFailed => {
                ("CLEANUP_FAILED", "cleanup_failed", Stage::MaintenanceDrain)
            }
            Self::MaintenanceSchedulerAdmissionFailed => {
                ("CLEANUP_FAILED", "cleanup_failed", Stage::MaintenanceDrain)
            }
            Self::MaintenanceServiceDrainFailed => {
                ("CLEANUP_FAILED", "cleanup_failed", Stage::MaintenanceDrain)
            }
            Self::MaintenanceRepositoryDrainFailed => {
                ("CLEANUP_FAILED", "cleanup_failed", Stage::MaintenanceDrain)
            }
            Self::MaintenanceScheduleReloadFailed => {
                ("STORAGE", "storage", Stage::MaintenanceReopen)
            }
            Self::MaintenanceScheduleReplacementFailed => {
                ("STORAGE", "storage", Stage::MaintenanceReopen)
            }
            Self::MaintenanceTaskFailed => {
                ("CLEANUP_FAILED", "cleanup_failed", Stage::MaintenanceDrain)
            }
            Self::MaintenanceAccessInvalidInput => ("STORAGE", "storage", Stage::MaintenanceDrain),
            Self::MaintenanceAccessUnsafePath => ("STORAGE", "storage", Stage::MaintenanceDrain),
            Self::MaintenanceAccessUnsupportedVersion => {
                ("STORAGE", "storage", Stage::MaintenanceDrain)
            }
            Self::MaintenanceAccessCorrupt => ("STORAGE", "storage", Stage::MaintenanceDrain),
            Self::MaintenanceAccessStorage => ("STORAGE", "storage", Stage::MaintenanceDrain),
            Self::MaintenanceAccessConflict => ("STORAGE", "storage", Stage::MaintenanceDrain),
            Self::MaintenanceAccessNotFound => ("STORAGE", "storage", Stage::MaintenanceDrain),
            Self::MaintenanceCancelled => ("CANCELLED", "cancelled", Stage::MaintenanceCopy),
            Self::LogsReadBusy => ("BUSY", "busy", Stage::LogsRead),
            Self::LogsSaveBusy => ("BUSY", "busy", Stage::LogsSave),
            Self::LogsPageIdentity => ("LOGS_SAVE_FAILED", "logs_save_failed", Stage::LogsSave),
            Self::LogsPageUnavailable => ("LOGS_SAVE_FAILED", "logs_save_failed", Stage::LogsSave),
            Self::LogsDurabilityUnknown => (
                "LOGS_SAVE_DURABILITY_UNKNOWN",
                "logs_save_durability_unknown",
                Stage::LogsSave,
            ),
            Self::LogsIoPermissionDenied => {
                ("LOGS_SAVE_FAILED", "logs_save_failed", Stage::LogsSave)
            }
            Self::LogsIoAlreadyExists => ("LOGS_SAVE_FAILED", "logs_save_failed", Stage::LogsSave),
            Self::LogsIoNotFound => ("LOGS_SAVE_FAILED", "logs_save_failed", Stage::LogsSave),
            Self::LogsIoInvalidInput => ("LOGS_SAVE_FAILED", "logs_save_failed", Stage::LogsSave),
            Self::LogsIoOther => ("LOGS_SAVE_FAILED", "logs_save_failed", Stage::LogsSave),
            Self::RoutingRequestIdentity => ("INVALID_INPUT", "invalid_input", Stage::RoutingSave),
            Self::RoutingRevisionStale | Self::RoutingRepositoryConflict => {
                ("ROUTING_STALE", "routing_stale", Stage::RoutingSave)
            }
            Self::RoutingRuleIdentity => ("ID", "id", Stage::RoutingSave),
            Self::RoutingRepositoryMissing | Self::RoutingRepositoryFailed => {
                ("ROUTING_STORAGE", "routing_storage", Stage::RoutingSave)
            }
            Self::DataDirectoryRelative
            | Self::DataDirectoryCreate
            | Self::DataDirectoryMetadata
            | Self::DataDirectoryType
            | Self::DataDirectoryOwner
            | Self::DataDirectoryPermissions
            | Self::DataDirectoryCanonicalize
            | Self::DataDirectoryOpen
            | Self::StorageTaskFailed => ("STORAGE", "storage", Stage::StorageOpen),
            Self::DataDirectoryLock => ("BUSY", "busy", Stage::StorageOpen),
            Self::KeyringMissing => ("KEYRING_MISSING", "keyring_missing", Stage::StorageOpen),
            Self::KeyringLocked => ("KEYRING_LOCKED", "keyring_locked", Stage::StorageOpen),
            Self::ListenPortUnavailable => ("LISTEN_PORT_BUSY", "listen_port_busy", Stage::Startup),
            Self::EngineStartFailed | Self::EngineStartExited => {
                ("ENGINE_FAILED", "engine_failed", Stage::EngineStart)
            }
            Self::ProbeHttpStatus => ("CHECK_HTTP_STATUS", "check_http_status", Stage::Probe),
            Self::ProbeTimeout => ("CHECK_TIMEOUT", "check_timeout", Stage::Probe),
            Self::ProbeTls => ("CHECK_TLS", "check_tls", Stage::Probe),
            Self::ProbeTransport => ("CHECK_TRANSPORT", "check_transport", Stage::Probe),
            Self::ProbeCheckFailed => ("CHECK_FAILED", "check_failed", Stage::Probe),
            Self::ProbeNetworkChanged => ("NETWORK_CHANGED", "network_changed", Stage::Probe),
            Self::EngineExited => ("ENGINE_FAILED", "engine_failed", Stage::EngineRun),
            Self::CleanupFailed => ("CLEANUP_FAILED", "cleanup_failed", Stage::Cleanup),
            Self::HelperUnsupported => {
                ("SYSTEM_UNSUPPORTED", "system_unsupported", Stage::HelperRpc)
            }
            Self::HelperPolicyUnsupported => (
                "SYSTEM_POLICY_UNSUPPORTED",
                "system_policy_unsupported",
                Stage::HelperPrepare,
            ),
            Self::HelperAttributionUnavailable => (
                "SYSTEM_ATTRIBUTION_UNAVAILABLE",
                "system_attribution_unavailable",
                Stage::HelperPrepare,
            ),
            Self::HelperServerUnsupported => (
                "SYSTEM_SERVER_UNSUPPORTED",
                "system_server_unsupported",
                Stage::HelperPrepare,
            ),
            Self::HelperServerUnresolved => (
                "SYSTEM_SERVER_UNRESOLVED",
                "system_server_unresolved",
                Stage::HelperPrepare,
            ),
            Self::HelperResolverLayout | Self::HelperResolverTls | Self::HelperDnsRoute => (
                "SYSTEM_DNS_UNSUPPORTED",
                "system_dns_unsupported",
                Stage::HelperPrepare,
            ),
            Self::HelperDnsPublication => (
                "SYSTEM_DNS_CONFLICT",
                "system_dns_conflict",
                Stage::HelperApply,
            ),
            Self::HelperVpnConflict => (
                "SYSTEM_VPN_CONFLICT",
                "system_vpn_conflict",
                Stage::HelperPrepare,
            ),
            Self::HelperProxyRoute => (
                "SYSTEM_ROUTE_UNSUPPORTED",
                "system_route_unsupported",
                Stage::HelperPrepare,
            ),
            Self::HelperEngineRejected => ("ENGINE_CONFIG", "engine_config", Stage::HelperPrepare),
            Self::HelperLocalExclusionTooBroad => (
                "SYSTEM_LOCAL_EXCLUSION_TOO_BROAD",
                "system_local_exclusion_too_broad",
                Stage::HelperPrepare,
            ),
            Self::HelperLocalExclusionOverlap => (
                "SYSTEM_LOCAL_EXCLUSION_OVERLAP",
                "system_local_exclusion_overlap",
                Stage::HelperPrepare,
            ),
            Self::HelperLocalExclusionLimit => (
                "SYSTEM_LOCAL_EXCLUSION_LIMIT",
                "system_local_exclusion_limit",
                Stage::HelperPrepare,
            ),
            Self::HelperDenied => ("SYSTEM_DENIED", "system_denied", Stage::HelperRpc),
            Self::HelperCancelled => ("CANCELLED", "cancelled", Stage::HelperRpc),
            Self::HelperBusy => ("BUSY", "busy", Stage::HelperRpc),
            Self::HelperOwnerLost => ("SYSTEM_OWNER_LOST", "system_owner_lost", Stage::HelperRpc),
            Self::HelperDeadline | Self::HelperTimeout => {
                ("SYSTEM_TIMEOUT", "system_timeout", Stage::HelperRpc)
            }
            // Пакет ставит GUI и helper вместе, поэтому нарушение закрытого IPC
            // на практике — рассинхрон версий до перезапуска юнита (ADR-017, O-16).
            Self::HelperProtocol => (
                "SYSTEM_VERSION_MISMATCH",
                "system_version_mismatch",
                Stage::HelperRpc,
            ),
            Self::HelperUnavailable
            | Self::HelperInvalidRequest
            | Self::HelperInvalidHandle
            | Self::HelperStale => ("SYSTEM_UNAVAILABLE", "system_unavailable", Stage::HelperRpc),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct SafeParams {}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct ErrorContext {
    pub slot: Slot,
    pub code: &'static str,
    pub message_key: &'static str,
    #[serde(serialize_with = "decimal_id")]
    pub request_id: Option<u64>,
    #[serde(serialize_with = "decimal_id")]
    pub generation: Option<u64>,
    pub stage: Stage,
    pub reason: Cause,
    pub retryable: bool,
    pub params: SafeParams,
}

impl ErrorContext {
    pub fn new(slot: Slot, reason: Cause, request_id: Option<u64>) -> Self {
        let (code, message_key, stage) = reason.identity();
        Self {
            slot,
            code,
            message_key,
            request_id,
            generation: None,
            stage,
            reason,
            retryable: false,
            params: SafeParams {},
        }
    }
}

/// Фиксированная ёмкость; replacement всегда заменяет также причину и request ID.
#[derive(Default)]
pub struct Contexts([Option<ErrorContext>; 7]);
impl Contexts {
    pub fn set(&mut self, slot: Slot, cause: Cause, request_id: Option<u64>) {
        self.0[slot as usize] = Some(ErrorContext::new(slot, cause, request_id));
    }
    pub fn set_ack(&mut self, slot: Slot, cause: Cause, request_id: u64, generation: u64) {
        let mut context = ErrorContext::new(slot, cause, Some(request_id));
        context.generation = Some(generation);
        self.0[slot as usize] = Some(context);
    }
    pub fn set_generation(&mut self, slot: Slot, cause: Cause, generation: Option<u64>) {
        let mut context = ErrorContext::new(slot, cause, None);
        context.generation = generation;
        self.0[slot as usize] = Some(context);
    }
    pub fn clear(&mut self, slot: Slot) {
        self.0[slot as usize] = None;
    }
    pub fn matching(
        &self,
        slot: Slot,
        key: Option<&str>,
        request_id: Option<u64>,
    ) -> Option<ErrorContext> {
        self.0[slot as usize]
            .filter(|context| Some(context.message_key) == key && context.request_id == request_id)
    }
}

fn decimal_id<S: Serializer>(id: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
    id.map(|id| id.to_string()).serialize(serializer)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maintenance_boundaries_require_matching_ack_identity() {
        for cause in [
            Cause::MaintenanceSchedulerDrainFailed,
            Cause::MaintenanceSchedulerAdmissionFailed,
            Cause::MaintenanceServiceDrainFailed,
            Cause::MaintenanceRepositoryDrainFailed,
            Cause::MaintenanceScheduleReloadFailed,
            Cause::MaintenanceScheduleReplacementFailed,
            Cause::MaintenanceTaskFailed,
        ] {
            let mut context = ErrorContext::new(Slot::MaintenanceAck, cause, Some(9));
            context.generation = Some(7);
            let value = serde_json::to_value(context).expect("контекст");
            let mut snapshot = serde_json::json!({"maintenance_ack":{"request_id":9,"error":context.message_key},"maintenance_generation":7,"error_contexts":[value]});
            assert!(
                crate::diagnostics::export_snapshot_v2(&snapshot.to_string()).is_some(),
                "{cause:?}"
            );
            for field in ["request_id", "generation", "slot", "code", "stage"] {
                let previous = snapshot["error_contexts"][0][field].clone();
                snapshot["error_contexts"][0][field] = serde_json::json!("999999");
                assert!(crate::diagnostics::export_snapshot_v2(&snapshot.to_string()).is_none());
                snapshot["error_contexts"][0][field] = previous;
            }
            assert_eq!(value["params"], serde_json::json!({}));
        }
    }
    /// Причины отказа helper привязаны к helper_generation и проходят экспорт V2.
    #[test]
    fn helper_refusal_causes_export_with_helper_generation() {
        for cause in [
            Cause::HelperUnsupported,
            Cause::HelperPolicyUnsupported,
            Cause::HelperAttributionUnavailable,
            Cause::HelperServerUnsupported,
            Cause::HelperServerUnresolved,
            Cause::HelperResolverLayout,
            Cause::HelperResolverTls,
            Cause::HelperDnsRoute,
            Cause::HelperDnsPublication,
            Cause::HelperVpnConflict,
            Cause::HelperProxyRoute,
            Cause::HelperEngineRejected,
            Cause::HelperLocalExclusionTooBroad,
            Cause::HelperLocalExclusionOverlap,
            Cause::HelperLocalExclusionLimit,
            Cause::HelperProtocol,
        ] {
            let (_, key, stage) = cause.identity();
            assert!(matches!(
                stage,
                Stage::HelperRpc | Stage::HelperPrepare | Stage::HelperApply
            ));
            let contexts = [Slot::Error, Slot::Connection].map(|slot| {
                let mut context = ErrorContext::new(slot, cause, None);
                context.generation = Some(5);
                serde_json::to_value(context).expect("контекст")
            });
            let mut snapshot = serde_json::json!({"error":key,"connection_error":key,"helper_generation":5,"error_generation":9,"error_contexts":contexts});
            assert!(
                crate::diagnostics::export_snapshot_v2(&snapshot.to_string()).is_some(),
                "{cause:?}"
            );
            // Поколение берётся из helper_generation, а не из error_generation.
            snapshot["helper_generation"] = serde_json::json!(6);
            snapshot["error_generation"] = serde_json::json!(5);
            assert!(
                crate::diagnostics::export_snapshot_v2(&snapshot.to_string()).is_none(),
                "{cause:?}"
            );
        }
    }
    #[test]
    fn replacement_clear_and_ack_identity() {
        let mut contexts = Contexts::default();
        contexts.set(Slot::RoutingAck, Cause::RepositoryOpenStorage, Some(7));
        assert!(
            contexts
                .matching(Slot::RoutingAck, Some("storage"), Some(8))
                .is_none()
        );
        assert!(
            contexts
                .matching(Slot::RoutingAck, Some("busy"), Some(7))
                .is_none()
        );
        contexts.set(Slot::RoutingAck, Cause::DataDirectoryPermissions, Some(8));
        let current = contexts
            .matching(Slot::RoutingAck, Some("storage"), Some(8))
            .expect("текущий ACK");
        assert_eq!(current.reason, Cause::DataDirectoryPermissions);
        assert!(!current.retryable);
        contexts.clear(Slot::RoutingAck);
        assert!(
            contexts
                .matching(Slot::RoutingAck, Some("storage"), Some(8))
                .is_none()
        );
    }
    #[test]
    fn same_key_does_not_determine_reason() {
        let permissions =
            ErrorContext::new(Slot::Connection, Cause::DataDirectoryPermissions, None);
        let repository = ErrorContext::new(Slot::Connection, Cause::RepositoryOpenStorage, None);
        assert_eq!(permissions.message_key, repository.message_key);
        assert_ne!(permissions.reason, repository.reason);
        assert_eq!(permissions.stage, Stage::StorageOpen);
    }
}
