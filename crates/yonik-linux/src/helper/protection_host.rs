//! Доверенный host public-protection IPC. Файловый I/O и nft работают в отдельной
//! blocking-задаче: private D-Bus dispatcher не ждёт fsync на своём runtime.
use super::service::{ProtectionHost, ProtectionState, ServiceError};
use super::session_fake_dns::FakeDnsState;
use super::{PreparedArtifact, PreparedContext, PreparedError};
use crate::managed_network::{
    Journal, JournalError, Ownership, PrivateDnsJournal,
    firewall::{IpPrefix, LanException, PublicBlockPolicy},
    nft::{NftExecutor, PublicPolicyRecovery},
};
use crate::{Cancellation, NetworkMonitor, NetworkStamp, NetworkWatch, read_topology};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use yonik_application::{ConfigDigest, EnvironmentStamp};

#[path = "session_host.rs"]
pub(super) mod session_host;
use session_host::{ActiveSession, HelperTunCustody, SessionArtifact};

const STATE_PATH: &str = "/run/yonik/network";
const PACKAGE_MAINTENANCE: &str = "/run/yonik-package-maintenance";
const PRIVATE_DNS_STATE_PATH: &str = "/var/lib/yonik";
const MAX_PLAN_BYTES: usize = 64 * 1024;
const RT_SCOPE_LINK: u8 = 253;
const RT_TABLE_MAIN: u32 = 254;
const RTPROT_KERNEL: u8 = 2;
pub(super) const ARPHRD_ETHER: u16 = 1;
pub(super) const IFF_UP: u32 = 1;
const IFF_LOOPBACK: u32 = 8;
/// Маршрут без carrier (DEAD | LINKDOWN) трафик не несёт.
const RTNH_F_UNAVAILABLE: u32 = 1 | 16;
/// Непубличные диапазоны, внутри которых on-link сеть может быть LAN:
/// RFC 1918, IPv4 link-local, ULA и IPv6 link-local. CGNAT 100.64/10 не
/// входит: на uplink это сегмент провайдера, а не домашняя сеть.
const LAN_RANGES: [(IpAddr, u8); 6] = [
    (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
    (IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
    (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
    (IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16),
    (IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
    (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10),
];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardPlan {
    version: u32,
    uid: u32,
    stamp: String,
    policy: PublicBlockPolicy,
}
pub struct GuardArtifact {
    bytes: Vec<u8>,
    stamp: NetworkStamp,
    session: Option<Arc<SessionArtifact>>,
}
impl std::fmt::Debug for GuardArtifact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GuardArtifact(<скрыто>)")
    }
}
impl PreparedArtifact for GuardArtifact {
    fn bundle_digests(&self) -> Option<super::service::BundleDigests> {
        self.session.as_ref().and_then(|session| session.bundle)
    }
    fn current_digest(&self) -> ConfigDigest {
        ConfigDigest::new(Sha256::digest(&self.bytes).into())
    }
    fn byte_len(&self) -> usize {
        self.bytes.len()
            + self
                .session
                .as_ref()
                .map_or(0, |value| value.payload.retained_bytes())
    }
    fn retained_bytes(&self) -> usize {
        self.bytes.capacity()
            + self
                .session
                .as_ref()
                .map_or(0, |value| value.retained_bytes())
    }
}

pub struct SystemProtectionHost {
    backend: Arc<Mutex<Backend>>,
    operations: Arc<tokio::sync::Semaphore>,
    stop_admission: Arc<tokio::sync::Semaphore>,
    _monitor: NetworkMonitor,
    runtime: tokio::runtime::Handle,
    _safety: Option<session_host::SafetyTask>,
    _dhcp_sleep: Option<super::dhcp_sleep::DhcpSleepTask>,
    standalone: bool,
}
const PROFILE_ADMISSION_BOUND: Duration = Duration::from_secs(2);

struct Backend {
    profile_owner: Option<(std::sync::Weak<Mutex<Backend>>, tokio::runtime::Handle)>,
    path: PathBuf,
    journal: Option<Journal>,
    private_dns_zones: Result<PrivateDnsJournal, JournalError>,
    watch: NetworkWatch,
    seed: u64,
    epoch: u64,
    native_eligibility: Option<super::native_profile::VerifiedStaticInstalledImage>,
    native_owner: session_host::native_owner::NativeOwnerState,
    bindings: Option<NetworkStamp>,
    supervisor: Option<super::session_supervisor::SessionSupervisor>,
    worker_uncertain: bool,
    active: Option<ActiveSession>,
    tun_custody: Option<HelperTunCustody>,
    registry: Option<super::TrustedRegistry>,
    fake_dns: FakeDnsState,
    fake_dns_reap: Option<session_host::SafetyTask>,
    dhcp_sleep: Arc<super::dhcp_sleep::DhcpSleep>,
    exited: Arc<tokio::sync::Notify>,
    #[cfg(test)]
    isolated: bool,
}
enum Operation {
    NativeEligibility,
    Prepare(u32, bool),
    PrepareProfile(u32, Box<super::service::SystemProfileRequest>),
    PrepareFullProfile(u32, Box<super::profile_intent::FullProfileRequest>),
    PrepareBundle(u32, Box<super::service::SystemBundleRequest>),
    Apply(u32, Box<GuardPlan>, NetworkStamp),
    ApplyProfile(
        u32,
        Arc<SessionArtifact>,
        NetworkStamp,
        Option<crate::output_transport::ValidatedWriters>,
    ),
    State(u32),
    Stop(u32),
    Unlock(u32),
    #[cfg(test)]
    RuntimeProbe(tokio::sync::oneshot::Sender<()>),
    #[cfg(test)]
    RetentionProbe {
        entered: tokio::sync::oneshot::Sender<()>,
        resume: tokio::sync::oneshot::Receiver<()>,
        finished: tokio::sync::oneshot::Sender<()>,
    },
}
enum Reply {
    NativeEligibility(bool),
    Prepared(GuardArtifact),
    State(ProtectionState),
}
fn unavailable<T>(_: T) -> ServiceError {
    ServiceError::Unavailable
}
fn stale() -> ServiceError {
    ServiceError::Prepared(PreparedError::Stale)
}
fn namespace() -> Result<(u64, u64), ServiceError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::metadata("/proc/thread-self/ns/net").map_err(unavailable)?;
    Ok((metadata.dev(), metadata.ino()))
}
fn open_startup_state(path: &Path) -> Result<(Option<Journal>, FakeDnsState), ServiceError> {
    let journal = Journal::open_existing(path).map_err(unavailable)?;
    if journal
        .as_ref()
        .is_some_and(|j| Some(j.ownership().namespace()) != namespace().ok())
    {
        return Err(ServiceError::Unavailable);
    }
    let fake_dns = FakeDnsState::new(journal.as_ref());
    Ok((journal, fake_dns))
}

impl SystemProtectionHost {
    pub async fn system(mut cancel: Cancellation) -> Result<Self, ServiceError> {
        if rustix::process::geteuid().as_raw() != 0 {
            return Err(ServiceError::Unavailable);
        }
        Self::create(PathBuf::from(STATE_PATH), &mut cancel, false, None).await
    }

    pub async fn system_standalone(mut cancel: Cancellation) -> Result<Self, ServiceError> {
        use super::{
            session_supervisor::SessionSupervisor, standalone_supervisor::StandaloneSupervisor,
        };
        if !rustix::process::geteuid().is_root() {
            return Err(ServiceError::Unavailable);
        }
        let mut supervisor = StandaloneSupervisor::open().map_err(unavailable)?;
        supervisor.recover(&mut cancel).await.map_err(unavailable)?;
        StandaloneSupervisor::ensure_tun_device(&mut cancel)
            .await
            .map_err(unavailable)?;
        super::PeerAuthorizer::system(cancel.clone())
            .await
            .map_err(ServiceError::Authorization)?
            .activate_authority(&mut cancel)
            .await
            .map_err(ServiceError::Authorization)?;
        Self::create(
            PathBuf::from(STATE_PATH),
            &mut cancel,
            false,
            Some(SessionSupervisor::Standalone(Box::new(supervisor))),
        )
        .await
    }

    async fn create(
        path: PathBuf,
        cancel: &mut Cancellation,
        isolated: bool,
        supervisor: Option<super::session_supervisor::SessionSupervisor>,
    ) -> Result<Self, ServiceError> {
        let monitor = NetworkMonitor::start().map_err(unavailable)?;
        let mut watch = monitor.watch();
        tokio::time::timeout(Duration::from_secs(5),async {
            while !watch.current().coverage.routes {
                tokio::select! { biased; _=cancel.cancelled()=>return Err(ServiceError::Cancelled), result=watch.changed()=>{result.map_err(unavailable)?;} }
            }
            Ok::<_,ServiceError>(())
        }).await.map_err(unavailable)??;
        let mut random = [0; 8];
        getrandom::getrandom(&mut random).map_err(unavailable)?;
        let seed = u64::from_le_bytes(random).max(1);
        let exited = Arc::new(tokio::sync::Notify::new());
        let backend_exited = Arc::clone(&exited);
        let standalone = matches!(
            &supervisor,
            Some(super::session_supervisor::SessionSupervisor::Standalone(_))
        );
        let dhcp_sleep = Arc::new(super::dhcp_sleep::DhcpSleep::default());
        let sleep_watch = (!isolated)
            .then(|| super::dhcp_sleep::watch(Arc::clone(&dhcp_sleep), Arc::clone(&exited)));
        let backend = tokio::task::spawn_blocking(move || {
            let (journal, fake_dns) = open_startup_state(&path)?;
            let private_dns_path = if isolated {
                path.join("private-dns")
            } else {
                PathBuf::from(PRIVATE_DNS_STATE_PATH)
            };
            // Повреждение DNS-состояния блокирует Fake DNS. Stop и
            // восстановление ресурсов по сетевому журналу остаются доступны.
            let private_dns_zones = PrivateDnsJournal::open(&private_dns_path, journal.as_ref());
            let _fixture_only = isolated;
            Ok::<_, ServiceError>(Backend {
                profile_owner: None,
                path,
                journal,
                private_dns_zones,
                watch,
                seed,
                epoch: 1,
                native_eligibility: None,
                native_owner: session_host::native_owner::NativeOwnerState::fresh(),
                bindings: None,
                supervisor,
                worker_uncertain: false,
                active: None,
                tun_custody: None,
                registry: None,
                fake_dns,
                fake_dns_reap: None,
                dhcp_sleep,
                exited: backend_exited,
                #[cfg(test)]
                isolated,
            })
        })
        .await
        .map_err(unavailable)??;
        let backend = Arc::new(Mutex::new(backend));
        let runtime = tokio::runtime::Handle::current();
        backend.lock().map_err(unavailable)?.profile_owner =
            Some((Arc::downgrade(&backend), runtime.clone()));
        let operations = Arc::new(tokio::sync::Semaphore::new(1));
        let safety = session_host::spawn_safety(
            session_host::SessionEvents::new(monitor.watch(), exited),
            Arc::downgrade(&backend),
            runtime.clone(),
            Arc::clone(&operations),
            session_host::reconcile_network_event,
        );
        Ok(Self {
            backend,
            operations,
            stop_admission: Arc::new(tokio::sync::Semaphore::new(1)),
            _monitor: monitor,
            runtime,
            _safety: Some(safety),
            _dhcp_sleep: sleep_watch,
            standalone,
        })
    }
    async fn job(&self, operation: Operation, cancel: Cancellation) -> Result<Reply, ServiceError> {
        cancel.check().map_err(|_| ServiceError::Cancelled)?;
        let shared = Arc::clone(&self.backend);
        let runtime = self.runtime.clone();
        if matches!(operation, Operation::Stop(_) | Operation::Unlock(_)) {
            // Допущенная остановка или разблокировка ожидает FIFO gate до spawn_blocking.
            // Drop caller не отменяет уже допущенную задачу и durable cleanup.
            let slot = Arc::clone(&self.stop_admission)
                .try_acquire_owned()
                .map_err(|_| super::service::busy_at("stop_admission_capacity"))?;
            let operations = Arc::clone(&self.operations);
            return tokio::spawn(async move {
                let mut cancel = cancel;
                let permit =
                    wait_for_stop(operations, &mut cancel, super::service::STOP_WAIT_BOUND).await?;
                execute_job(shared, runtime, operation, cancel, (permit, Some(slot))).await
            })
            .await
            .map_err(unavailable)?;
        }
        let operations = Arc::clone(&self.operations);
        let permit = if matches!(operation, Operation::ApplyProfile(..)) {
            let mut admission = cancel.clone();
            wait_for_stop(operations, &mut admission, PROFILE_ADMISSION_BOUND).await?
        } else {
            operations
                .try_acquire_owned()
                .map_err(|_| super::service::busy_at("backend_operation_capacity"))?
        };
        drop(self.backend.try_lock().map_err(|error| match error {
            std::sync::TryLockError::WouldBlock => super::service::busy_at("backend_job_preflight"),
            _ => ServiceError::Unavailable,
        })?);
        execute_job(shared, runtime, operation, cancel, (permit, None)).await
    }
    #[cfg(test)]
    pub(super) async fn fixture(
        path: PathBuf,
        mut cancel: Cancellation,
    ) -> Result<Self, ServiceError> {
        Self::create(path, &mut cancel, true, None).await
    }
}
async fn wait_for_stop(
    operations: Arc<tokio::sync::Semaphore>,
    cancel: &mut Cancellation,
    bound: Duration,
) -> Result<tokio::sync::OwnedSemaphorePermit, ServiceError> {
    tokio::select! {
        biased;
        _=cancel.cancelled()=>Err(ServiceError::Cancelled),
        result=tokio::time::timeout(bound,operations.acquire_owned())=>result.map_err(|_|ServiceError::Prepared(PreparedError::Timeout))?.map_err(unavailable),
    }
}
async fn execute_job(
    shared: Arc<Mutex<Backend>>,
    runtime: tokio::runtime::Handle,
    operation: Operation,
    cancel: Cancellation,
    permits: (
        tokio::sync::OwnedSemaphorePermit,
        Option<tokio::sync::OwnedSemaphorePermit>,
    ),
) -> Result<Reply, ServiceError> {
    tokio::task::spawn_blocking(move || {
        let _permits = permits;
        let mut backend = shared.lock().map_err(unavailable)?;
        runtime.block_on(backend.perform(operation, cancel))
    })
    .await
    .map_err(unavailable)?
}
impl Backend {
    async fn shutdown_standalone(&mut self, cancel: &mut Cancellation) -> Result<(), ServiceError> {
        use super::session_supervisor::SessionSupervisor;
        if self.has_session() {
            let uid = self
                .journal
                .as_ref()
                .ok_or(ServiceError::Unavailable)?
                .ownership()
                .owner_uid();
            return match self.finish_session(uid, false).await? {
                ProtectionState::NoManagedPolicy | ProtectionState::RecoveryRequired => Ok(()),
                _ => Err(ServiceError::Unavailable),
            };
        }
        // Публичная политика и истекающий Fake-IP карантин живут без сессии.
        let Some(SessionSupervisor::Standalone(supervisor)) = &mut self.supervisor else {
            return Err(ServiceError::Unavailable);
        };
        supervisor.recover(cancel).await.map_err(unavailable)
    }

    fn snapshot(&self) -> Result<crate::NetworkSnapshot, ServiceError> {
        let snapshot = self.watch.current();
        if !snapshot.coverage.routes || snapshot.exhausted {
            return Err(ServiceError::Unavailable);
        }
        Ok(snapshot)
    }
    fn owner(&self, uid: u32) -> Result<Ownership, ServiceError> {
        if let Some(journal) = &self.journal {
            if journal.ownership().owner_uid() == uid {
                return Ok(journal.ownership());
            }
            if !journal.records().is_empty()
                || journal.public_policy().is_some()
                || journal.session_recovery().is_some()
            {
                return Err(super::service::busy_at("backend_owner_uid"));
            }
        }
        let ns = namespace()?;
        Ownership::new(uid, (self.seed ^ u64::from(uid)).max(1), 1, ns.0, ns.1).map_err(unavailable)
    }
    fn context(&self, uid: u32) -> Result<PreparedContext, ServiceError> {
        let owner = self.owner(uid)?;
        let stamp = self.snapshot()?.stamp;
        let digest: [u8; 32] = Sha256::digest(stamp.to_string().as_bytes()).into();
        let network = u64::from_le_bytes(digest[..8].try_into().map_err(unavailable)?).max(1);
        PreparedContext::new(
            NonZeroU64::new(owner.session()).ok_or(ServiceError::Unavailable)?,
            NonZeroU64::new(owner.generation()).ok_or(ServiceError::Unavailable)?,
            EnvironmentStamp {
                network,
                applications: 1,
                authorization: self.epoch,
                engine: self.seed,
                authorized: true,
            },
        )
        .map_err(ServiceError::Prepared)
    }
    fn executor(&self, owner: Ownership) -> Result<NftExecutor, ServiceError> {
        #[cfg(test)]
        if self.isolated {
            return NftExecutor::isolated_fixture(owner).map_err(unavailable);
        }
        NftExecutor::open(owner).map_err(unavailable)
    }
    fn invalidate(&mut self) -> Result<(), ServiceError> {
        self.native_owner.revoke();
        self.epoch = self.epoch.checked_add(1).ok_or_else(|| {
            self.native_owner.close();
            ServiceError::Unavailable
        })?;
        Ok(())
    }
    fn ensure_owner(&mut self, uid: u32) -> Result<Ownership, ServiceError> {
        let next = self.owner(uid)?;
        match &mut self.journal {
            Some(journal) if journal.ownership() != next => {
                journal.reassign_empty_owner(next).map_err(unavailable)?
            }
            None => self.journal = Some(Journal::open(&self.path, next).map_err(unavailable)?),
            _ => {}
        }
        Ok(next)
    }
    async fn observe_state(&mut self, uid: u32) -> Result<ProtectionState, ServiceError> {
        let owner = self.owner(uid)?;
        if self.has_session() || self.worker_uncertain {
            return self.observe_session(uid).await;
        }
        // Карантин Fake-IP может пережить сессию и сохранить UID её владельца.
        // Для этого случая State не нужен executor от имени текущего клиента.
        if self.journal.as_ref().is_none_or(|journal| {
            journal.records().is_empty()
                && journal.public_policy().is_none()
                && journal.session_recovery().is_none()
        }) {
            return Ok(ProtectionState::NoManagedPolicy);
        }
        let mut executor = self.executor(owner)?;
        let journal = self.journal.as_mut().ok_or(ServiceError::Unavailable)?;
        match executor.recover_public_policy(journal).await {
            Ok(PublicPolicyRecovery::NoPolicy) => Ok(ProtectionState::NoManagedPolicy),
            Ok(PublicPolicyRecovery::DesiredRules { .. })
                if self
                    .bindings
                    .is_some_and(|s| self.watch.current().is_current(s)) =>
            {
                Ok(ProtectionState::VerifiedRules)
            }
            Ok(_) => Ok(ProtectionState::RecoveryRequired),
            Err(_) => Ok(ProtectionState::Unknown),
        }
    }
    async fn perform(
        &mut self,
        operation: Operation,
        mut cancel: Cancellation,
    ) -> Result<Reply, ServiceError> {
        cancel.check().map_err(|_| ServiceError::Cancelled)?;
        // Проверка выполняется под тем же допуском, что и снимок State.
        // Операция dpkg сначала закрывает Apply, затем запрашивает снимок.
        if matches!(
            operation,
            Operation::Apply(..) | Operation::ApplyProfile(..)
        ) && self.path == Path::new(STATE_PATH)
            && !matches!(
                std::fs::symlink_metadata(PACKAGE_MAINTENANCE),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
            )
        {
            return Err(super::service::busy_at("package_maintenance"));
        }
        match operation {
            Operation::NativeEligibility => {
                cancel.check().map_err(|_| ServiceError::Cancelled)?;
                let now = std::time::Instant::now();
                let cached = self
                    .native_eligibility
                    .as_ref()
                    .is_some_and(|image| now < image.deadline() && image.validate().is_ok());
                if !cached {
                    self.native_eligibility = super::native_bootstrap::load_static_preflight(
                        now + Duration::from_secs(3),
                    )
                    .ok();
                }
                cancel.check().map_err(|_| ServiceError::Cancelled)?;
                Ok(Reply::NativeEligibility(self.native_eligibility.is_some()))
            }

            #[cfg(test)]
            Operation::RuntimeProbe(completed) => {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    let _ = completed.send(());
                });
                Ok(Reply::State(ProtectionState::NoManagedPolicy))
            }
            #[cfg(test)]
            Operation::RetentionProbe {
                entered,
                resume,
                finished,
            } => {
                let _ = entered.send(());
                resume.await.map_err(unavailable)?;
                let _ = finished.send(());
                Ok(Reply::State(ProtectionState::NoManagedPolicy))
            }
            Operation::PrepareBundle(uid, request) => self
                .prepare_bundle_profile(uid, *request, &mut cancel)
                .await
                .map(Reply::Prepared),
            Operation::PrepareProfile(uid, request) => self
                .prepare_profile(uid, *request, &mut cancel)
                .await
                .map(Reply::Prepared),
            Operation::PrepareFullProfile(uid, request) => self
                .prepare_full_profile(uid, *request, &mut cancel)
                .await
                .map(Reply::Prepared),
            Operation::ApplyProfile(uid, artifact, stamp, output) => self
                .apply_profile(uid, artifact, stamp, output, &mut cancel)
                .await
                .map(Reply::State),
            Operation::Prepare(uid, allow_lan) => {
                if self.has_session() || self.worker_uncertain {
                    return Err(super::service::busy_at("backend_prepare_active"));
                }
                // До live-reconciler нельзя сохранять разрешающие LAN bindings
                // после смены topology; RPC явно отказывает, а не ослабляет защиту.
                if allow_lan {
                    return Err(ServiceError::Unsupported);
                }
                let stamp = self.snapshot()?.stamp;
                let owner = self.owner(uid)?;
                let topology = read_topology(&mut cancel, Duration::from_secs(3))
                    .await
                    .map_err(unavailable)?;
                if (topology.namespace.device, topology.namespace.inode) != owner.namespace() {
                    return Err(stale());
                }
                let policy = compile_protection(&topology, allow_lan)?;
                let mut executor = self.executor(owner)?;
                executor
                    .check_public_policy(&policy)
                    .await
                    .map_err(unavailable)?;
                if !self.watch.current().is_current(stamp) {
                    return Err(stale());
                }
                let bytes = serde_json::to_vec(&GuardPlan {
                    version: 1,
                    uid,
                    stamp: stamp.to_string(),
                    policy,
                })
                .map_err(unavailable)?;
                if bytes.len() > MAX_PLAN_BYTES {
                    return Err(ServiceError::Unavailable);
                }
                Ok(Reply::Prepared(GuardArtifact {
                    bytes,
                    stamp,
                    session: None,
                }))
            }
            Operation::Apply(uid, plan, stamp) => {
                if self.has_session() || self.worker_uncertain {
                    return Err(super::service::busy_at("backend_apply_active"));
                }
                if plan.version != 1
                    || plan.uid != uid
                    || plan.stamp != stamp.to_string()
                    || !self.snapshot()?.is_current(stamp)
                {
                    return Err(stale());
                }
                let owner = self.ensure_owner(uid)?;
                self.invalidate()?;
                let table_id = self
                    .journal
                    .as_ref()
                    .and_then(Journal::public_policy)
                    .map(|p| p.table_id())
                    .unwrap_or((self.seed ^ 0xa17e_173b_291c_29ad).max(1));
                let id = self
                    .journal
                    .as_ref()
                    .and_then(Journal::public_policy)
                    .map(|p| p.id())
                    .unwrap_or(1);
                let mut executor = self.executor(owner)?;
                let journal = self.journal.as_mut().ok_or(ServiceError::Unavailable)?;
                executor
                    .apply_durable_public_policy(journal, id, table_id, plan.policy)
                    .await
                    .map_err(unavailable)?;
                self.bindings = Some(stamp);
                Ok(Reply::State(if self.watch.current().is_current(stamp) {
                    ProtectionState::VerifiedRules
                } else {
                    ProtectionState::RecoveryRequired
                }))
            }
            Operation::State(uid) => self.observe_state(uid).await.map(Reply::State),
            Operation::Stop(uid) => {
                self.owner(uid)?;
                self.invalidate()?;
                if self.has_session() || self.worker_uncertain {
                    return self.finish_session(uid, false).await.map(Reply::State);
                }
                self.observe_state(uid).await.map(Reply::State)
            }
            Operation::Unlock(uid) => {
                let owner = self.owner(uid)?;
                self.invalidate()?;
                if self.has_session() || self.worker_uncertain {
                    return self.finish_session(uid, true).await.map(Reply::State);
                }
                self.recover_quarantine().await?;
                if let Some(journal) = &self.journal {
                    let id = journal.public_policy().map(|p| p.id()).unwrap_or(1);
                    let mut executor = self.executor(owner)?;
                    executor
                        .unlock_durable_public_policy(
                            self.journal.as_mut().ok_or(ServiceError::Unavailable)?,
                            id,
                        )
                        .await
                        .map_err(unavailable)?;
                }
                self.bindings = None;
                Ok(Reply::State(ProtectionState::NoManagedPolicy))
            }
        }
    }
}
fn compile_protection(
    topology: &crate::LinuxTopology,
    allow_lan: bool,
) -> Result<PublicBlockPolicy, ServiceError> {
    let loopback = topology
        .links
        .iter()
        .find(|l| l.flags & IFF_LOOPBACK != 0)
        .ok_or(ServiceError::Unavailable)?
        .index;
    let controls: Vec<_> = physical_links(topology).into_iter().collect();
    let mut lan = Vec::new();
    if allow_lan {
        for (address, length, index) in on_link_lan_routes(topology) {
            let prefix = IpPrefix::new(address, length).map_err(unavailable)?;
            lan.push(LanException::new(prefix, index).map_err(unavailable)?);
        }
    }
    PublicBlockPolicy::new(loopback, None, vec![], lan, vec![], vec![])
        .and_then(|p| p.with_link_control(controls))
        .map_err(unavailable)
}
/// UP-линки с Ethernet-заголовком, кроме loopback и туннелей другого VPN:
/// физические uplink, Wi-Fi, мосты и veth.
pub(super) fn physical_links(topology: &crate::LinuxTopology) -> BTreeSet<u32> {
    topology
        .links
        .iter()
        .filter(|l| physical_link(l))
        .map(|l| l.index)
        .collect()
}
fn physical_link(l: &crate::LinuxLink) -> bool {
    l.flags & IFF_UP != 0
        && l.flags & IFF_LOOPBACK == 0
        && l.link_type == ARPHRD_ETHER
        && !matches!(l.kind.as_deref(), Some(b"tun" | b"wireguard"))
}
/// On-link сети LAN `(адрес, длина, ifindex)`: маршруты ядра основной таблицы
/// без шлюза и с carrier через линки из `physical_links`, кроме портов моста
/// или bond (`master`). Blanket RFC1918 сюда не входит.
///
/// Сеть должна целиком лежать в `LAN_RANGES`: иначе DHCP-маска 128.0.0.0,
/// RA с PIO 2000::/3 или публичный сегмент провайдера вывели бы трафик к
/// интернету мимо туннеля (TunnelCrack LocalNet, CVE-2023-36672). Link-local
/// IPv6 есть на каждом линке (в том числе veth контейнеров), поэтому
/// учитывается только на линке с другой LAN-сетью.
pub(super) fn on_link_lan_routes(topology: &crate::LinuxTopology) -> Vec<(IpAddr, u8, u32)> {
    let eligible: BTreeSet<u32> = topology
        .links
        .iter()
        .filter(|link| physical_link(link) && link.master.is_none())
        .map(|link| link.index)
        .collect();
    let routes: BTreeSet<_> = topology
        .routes
        .iter()
        .filter(|route| {
            route.table == RT_TABLE_MAIN
                && route.protocol == RTPROT_KERNEL
                && route.kind == 1
                && route.destination.length > 0
                && route.gateway.is_none()
                && route.multipath.is_empty()
                && route.nexthop_id.is_none()
                && route.flags & RTNH_F_UNAVAILABLE == 0
                && (route.scope == RT_SCOPE_LINK || route.family == 10 && route.scope == 0)
                && lan_range(route.destination.address, route.destination.length)
        })
        .filter_map(|route| {
            let index = route
                .output_interface
                .filter(|index| eligible.contains(index))?;
            Some((route.destination.address, route.destination.length, index))
        })
        .collect();
    let anchored: BTreeSet<u32> = routes
        .iter()
        .filter(|&&(address, _, _)| !ipv6_link_local(address))
        .map(|&(_, _, index)| index)
        .collect();
    routes
        .into_iter()
        .filter(|&(address, _, index)| !ipv6_link_local(address) || anchored.contains(&index))
        .collect()
}
/// Сеть `address/length` целиком лежит в одном из `LAN_RANGES`. Адрес может
/// быть неканоническим: проверяются только биты диапазона.
fn lan_range(address: IpAddr, length: u8) -> bool {
    LAN_RANGES.iter().any(|&(range, range_length)| {
        length >= range_length
            && match (range, address) {
                (IpAddr::V4(range), IpAddr::V4(address)) => {
                    let mask = u32::MAX << (32 - u32::from(range_length));
                    u32::from(address) & mask == u32::from(range)
                }
                (IpAddr::V6(range), IpAddr::V6(address)) => {
                    let mask = u128::MAX << (128 - u32::from(range_length));
                    u128::from(address) & mask == u128::from(range)
                }
                _ => false,
            }
    })
}
pub(super) fn ipv6_link_local(address: IpAddr) -> bool {
    matches!(address, IpAddr::V6(ip) if ip.segments()[0] & 0xffc0 == 0xfe80)
}
impl ProtectionHost for SystemProtectionHost {
    type Artifact = GuardArtifact;

    async fn shutdown(&mut self) -> Result<(), ServiceError> {
        if !self.standalone {
            return Ok(());
        }
        drop(self._safety.take());
        drop(self._dhcp_sleep.take());
        let (owner, mut cancel) = Cancellation::new();
        let permit = wait_for_stop(
            Arc::clone(&self.operations),
            &mut cancel,
            super::service::STOP_WAIT_BOUND,
        )
        .await?;
        let shared = Arc::clone(&self.backend);
        let runtime = self.runtime.clone();
        tokio::task::spawn_blocking(move || {
            let (_owner, _permit) = (owner, permit);
            let mut backend = shared.lock().map_err(unavailable)?;
            runtime.block_on(backend.shutdown_standalone(&mut cancel))
        })
        .await
        .map_err(unavailable)?
    }
    async fn prepare_full_profile(
        &mut self,
        uid: u32,
        request: super::profile_intent::FullProfileRequest,
        cancel: Cancellation,
    ) -> Result<(GuardArtifact, PreparedContext), ServiceError> {
        let Reply::Prepared(artifact) = self
            .job(
                Operation::PrepareFullProfile(uid, Box::new(request)),
                cancel,
            )
            .await?
        else {
            return Err(ServiceError::Unavailable);
        };
        let context = self.context(uid)?;
        if !self._monitor.watch().current().is_current(artifact.stamp) {
            return Err(stale());
        }
        Ok((artifact, context))
    }
    async fn native_prepare_eligibility(
        &mut self,
        cancel: Cancellation,
    ) -> Result<bool, ServiceError> {
        if self.standalone {
            cancel.check().map_err(|_| ServiceError::Cancelled)?;
            return Ok(false);
        }
        match self.job(Operation::NativeEligibility, cancel).await? {
            Reply::NativeEligibility(value) => Ok(value),
            _ => Err(ServiceError::Unavailable),
        }
    }
    fn bundle_transport(&self) -> bool {
        !self.standalone
    }
    fn system_tun(&self) -> bool {
        self.standalone
    }
    async fn prepare_bundle(
        &mut self,
        uid: u32,
        request: super::service::SystemBundleRequest,
        cancel: Cancellation,
    ) -> Result<(GuardArtifact, PreparedContext), ServiceError> {
        let Reply::Prepared(artifact) = self
            .job(Operation::PrepareBundle(uid, Box::new(request)), cancel)
            .await?
        else {
            return Err(ServiceError::Unavailable);
        };
        let context = self.context(uid)?;
        if !self._monitor.watch().current().is_current(artifact.stamp) {
            return Err(stale());
        }
        Ok((artifact, context))
    }
    async fn prepare_profile(
        &mut self,
        uid: u32,
        request: super::service::SystemProfileRequest,
        cancel: Cancellation,
    ) -> Result<(GuardArtifact, PreparedContext), ServiceError> {
        let Reply::Prepared(artifact) = self
            .job(Operation::PrepareProfile(uid, Box::new(request)), cancel)
            .await?
        else {
            return Err(ServiceError::Unavailable);
        };
        let context = artifact
            .session
            .as_ref()
            .ok_or(ServiceError::Unavailable)?
            .prepared_context();
        if !self._monitor.watch().current().is_current(artifact.stamp) {
            return Err(stale());
        }
        Ok((artifact, context))
    }
    async fn prepare(
        &mut self,
        uid: u32,
        allow_lan: bool,
        cancel: Cancellation,
    ) -> Result<(GuardArtifact, PreparedContext), ServiceError> {
        let Reply::Prepared(artifact) =
            self.job(Operation::Prepare(uid, allow_lan), cancel).await?
        else {
            return Err(ServiceError::Unavailable);
        };
        let context = self.context(uid)?;
        if !self._monitor.watch().current().is_current(artifact.stamp) {
            return Err(stale());
        }
        Ok((artifact, context))
    }
    fn context(&self, uid: u32) -> Result<PreparedContext, ServiceError> {
        self.backend
            .try_lock()
            .map_err(|error| match error {
                std::sync::TryLockError::WouldBlock => super::service::busy_at("backend_context"),
                _ => ServiceError::Unavailable,
            })?
            .context(uid)
    }
    async fn context_for_apply(
        &self,
        uid: u32,
        mut cancel: Cancellation,
    ) -> Result<PreparedContext, ServiceError> {
        let _permit = wait_for_stop(
            Arc::clone(&self.operations),
            &mut cancel,
            PROFILE_ADMISSION_BOUND,
        )
        .await?;
        self.context(uid)
    }
    async fn apply(
        &mut self,
        uid: u32,
        artifact: &GuardArtifact,
        cancel: Cancellation,
    ) -> Result<ProtectionState, ServiceError> {
        if let Some(session) = &artifact.session {
            return match self
                .job(
                    Operation::ApplyProfile(uid, Arc::clone(session), artifact.stamp, None),
                    cancel,
                )
                .await?
            {
                Reply::State(state) => Ok(state),
                _ => Err(ServiceError::Unavailable),
            };
        }
        let plan: GuardPlan =
            serde_json::from_slice(&artifact.bytes).map_err(|_| ServiceError::InvalidRequest)?;
        match self
            .job(
                Operation::Apply(uid, Box::new(plan), artifact.stamp),
                cancel,
            )
            .await?
        {
            Reply::State(state) => Ok(state),
            _ => Err(ServiceError::Unavailable),
        }
    }
    async fn apply_output(
        &mut self,
        uid: u32,
        artifact: &GuardArtifact,
        output: crate::output_transport::ValidatedWriters,
        cancel: Cancellation,
    ) -> Result<ProtectionState, ServiceError> {
        let session = artifact.session.as_ref().ok_or(ServiceError::Unsupported)?;
        match self
            .job(
                Operation::ApplyProfile(uid, Arc::clone(session), artifact.stamp, Some(output)),
                cancel,
            )
            .await?
        {
            Reply::State(state) => Ok(state),
            _ => Err(ServiceError::Unavailable),
        }
    }
    async fn stop(
        &mut self,
        uid: u32,
        cancel: Cancellation,
    ) -> Result<ProtectionState, ServiceError> {
        match self.job(Operation::Stop(uid), cancel).await? {
            Reply::State(state) => Ok(state),
            _ => Err(ServiceError::Unavailable),
        }
    }
    async fn unlock(
        &mut self,
        uid: u32,
        cancel: Cancellation,
    ) -> Result<ProtectionState, ServiceError> {
        match self.job(Operation::Unlock(uid), cancel).await? {
            Reply::State(state) => Ok(state),
            _ => Err(ServiceError::Unavailable),
        }
    }
    async fn state(
        &mut self,
        uid: u32,
        cancel: Cancellation,
    ) -> Result<ProtectionState, ServiceError> {
        match self.job(Operation::State(uid), cancel).await? {
            Reply::State(state) => Ok(state),
            _ => Err(ServiceError::Unavailable),
        }
    }
}

#[cfg(test)]
#[path = "protection_host_tests.rs"]
mod tests;
