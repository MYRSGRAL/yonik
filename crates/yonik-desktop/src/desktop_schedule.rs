use super::DesktopError;
use crate::diagnostics::context::Cause;
use yonik_linux::SubscriptionSchedulerError;

#[derive(Debug)]
pub(super) struct ScheduleFailure {
    pub error: DesktopError,
    pub cause: Option<Cause>,
}
impl ScheduleFailure {
    pub fn key(&self) -> &'static str {
        self.error.key()
    }
    pub fn interval(error: SubscriptionSchedulerError) -> Self {
        Self {
            error: DesktopError("invalid_input"),
            cause: match error {
                SubscriptionSchedulerError::InvalidLimits => Some(Cause::SchedulerIntervalInvalid),
                _ => None,
            },
        }
    }
    pub fn service(error: yonik_linux::SubscriptionError) -> Self {
        use yonik_linux::{FetchError as F, RepositoryError as R, SubscriptionError as E};
        let cause = match error {
            E::InvalidSource => Some(Cause::SchedulerServiceInvalidSource),
            E::CorruptSnapshot => Some(Cause::SchedulerServiceCorruptSnapshot),
            E::NotFound => Some(Cause::SchedulerServiceNotFound),
            E::NoSnapshot => Some(Cause::SchedulerServiceNoSnapshot),
            E::Exhausted => Some(Cause::SchedulerServiceExhausted),
            E::ForeignApproval => Some(Cause::SchedulerServiceForeignApproval),
            E::StaleUpdate => Some(Cause::SchedulerServiceStaleUpdate),
            E::Worker => Some(Cause::SchedulerServiceWorker),
            E::Repository(R::InvalidInput) => Some(Cause::SchedulerRepositoryInvalidInput),
            E::Repository(R::UnsafePath) => Some(Cause::SchedulerRepositoryUnsafePath),
            E::Repository(R::UnsupportedVersion) => {
                Some(Cause::SchedulerRepositoryUnsupportedVersion)
            }
            E::Repository(R::Corrupt) => Some(Cause::SchedulerRepositoryCorrupt),
            E::Repository(R::Storage) => Some(Cause::SchedulerRepositoryStorage),
            E::Repository(R::Conflict) => Some(Cause::SchedulerRepositoryConflict),
            E::Repository(R::NotFound) => Some(Cause::SchedulerRepositoryNotFound),
            E::Fetch(F::HwidRequired) => Some(Cause::SchedulerServiceHwidRequired),
            E::Fetch(F::HwidLimit) => Some(Cause::SchedulerServiceHwidLimit),
            E::Fetch(F::HwidRejected) => Some(Cause::SchedulerServiceHwidRejected),
            E::Fetch(F::HwidRedirect) => Some(Cause::SchedulerServiceHwidRedirect),
            // Маршрут Proxy без работающего туннеля (ADR-016).
            E::Fetch(F::UnsupportedPeerVerification) => {
                Some(Cause::SchedulerServiceSourceRequiresVpn)
            }
            E::Fetch(_) => Some(Cause::SchedulerServiceFetchFailed),
            E::Import(_) => Some(Cause::SchedulerServiceImportFailed),
        };
        Self {
            error: super::map_subscription(error),
            cause,
        }
    }
    pub fn runtime(error: SubscriptionSchedulerError) -> Self {
        let cause = match error {
            SubscriptionSchedulerError::InvalidLimits => Cause::SchedulerInvalidLimits,
            SubscriptionSchedulerError::Full => Cause::SchedulerFull,
            SubscriptionSchedulerError::Duplicate => Cause::SchedulerDuplicate,
            SubscriptionSchedulerError::Exhausted => Cause::SchedulerExhausted,
            SubscriptionSchedulerError::Stale => Cause::SchedulerStale,
        };
        Self {
            error: DesktopError("storage"),
            cause: Some(cause),
        }
    }
}
impl From<DesktopError> for ScheduleFailure {
    fn from(error: DesktopError) -> Self {
        Self { error, cause: None }
    }
}
type ScheduleResult<T> = std::result::Result<T, ScheduleFailure>;
use std::{
    collections::BTreeMap,
    num::NonZeroU64,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use yonik_linux::{
    SubscriptionPolicy, SubscriptionScheduleEvent, SubscriptionScheduler, SubscriptionService,
};

const BACKGROUND_WINDOW_DURATION: Duration = Duration::from_secs(60);

/// Один bounded владелец; один fetch/review исключает очередь скрытых отчётов.
pub(super) struct DesktopSchedule {
    pub runtime: SubscriptionScheduler,
    pub generation: u64,
    pub interval: Duration,
    pub background_enabled: bool,
    pub window_until: Option<Duration>,
    next_window: Duration,
    generations: BTreeMap<i64, i64>,
    pub policy: SubscriptionPolicy,
    pub visible: bool,
    pub review: Option<i64>,
    pub fetching: bool,
    pub deferred: Option<SubscriptionScheduleEvent>,
}
impl DesktopSchedule {
    pub fn new() -> ScheduleResult<Self> {
        Self::bounded(20_000)
    }
    pub(super) fn bounded(capacity: usize) -> ScheduleResult<Self> {
        static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);
        Self::from_owner_counter(&NEXT_OWNER, capacity)
    }
    pub(super) fn from_owner_counter(counter: &AtomicU64, capacity: usize) -> ScheduleResult<Self> {
        let identity = counter
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .ok()
            .and_then(NonZeroU64::new)
            .ok_or(ScheduleFailure {
                error: DesktopError("startup"),
                cause: Some(Cause::SchedulerInitializeExhausted),
            })?;
        Self::with_limits(identity, capacity)
    }
    fn with_limits(identity: NonZeroU64, capacity: usize) -> ScheduleResult<Self> {
        Ok(Self {
            generation: identity.get(),
            runtime: SubscriptionScheduler::new(identity, capacity, 1).map_err(|error| {
                ScheduleFailure {
                    error: DesktopError("startup"),
                    cause: match error {
                        SubscriptionSchedulerError::InvalidLimits => {
                            Some(Cause::SchedulerInitializeInvalidLimits)
                        }
                        _ => None,
                    },
                }
            })?,
            generations: BTreeMap::new(),
            interval: Duration::from_secs(86400),
            background_enabled: false,
            window_until: None,
            next_window: Duration::ZERO,
            policy: SubscriptionPolicy::default(),
            visible: false,
            review: None,
            fetching: false,
            deferred: None,
        })
    }
    pub fn replacement(&self) -> ScheduleResult<Self> {
        let mut replacement = Self::new()?;
        replacement.policy = self.policy;
        replacement.visible = self.visible;
        replacement.interval = self.interval;
        replacement
            .runtime
            .set_interval(self.interval)
            .map_err(ScheduleFailure::interval)?;
        replacement.background_enabled = self.background_enabled;
        replacement.window_until = self.window_until;
        replacement.next_window = self.next_window;
        Ok(replacement)
    }
    pub fn set_interval(&mut self, interval: Duration) -> ScheduleResult<()> {
        self.runtime
            .set_interval(interval)
            .map_err(ScheduleFailure::interval)?;
        self.interval = interval;
        Ok(())
    }
    pub fn policy(&self) -> SubscriptionPolicy {
        SubscriptionPolicy {
            ui_visible: self.visible,
            background_window: self.background_enabled && self.window_until.is_some(),
            ..self.policy
        }
    }
    pub fn deadline(&self) -> Option<Duration> {
        let policy = self.policy();
        if self.visible || self.window_until.is_some() {
            return self.runtime.next_deadline(policy);
        }
        if !self.background_enabled {
            return None;
        }
        self.runtime
            .next_deadline(SubscriptionPolicy {
                background_window: true,
                ..policy
            })
            .map(|due| due.max(self.next_window))
    }
    /// Единственное общее окно; повторное событие не продлевает его.
    pub fn open_window(&mut self, now: Duration) {
        if !self.visible
            && self.background_enabled
            && self.window_until.is_none()
            && now >= self.next_window
            && self.deadline().is_some_and(|due| due <= now)
        {
            self.window_until = now.checked_add(BACKGROUND_WINDOW_DURATION);
            self.next_window = now.saturating_add(self.interval);
        }
    }
    pub async fn close_window(
        &mut self,
        service: &SubscriptionService,
        now: Duration,
    ) -> ScheduleResult<()> {
        self.window_until = None;
        // Готовый review не отменяется. Остальные записи возвращаются из persisted
        // due после ACK; резервирование перед fetch предотвращает restart loop.
        let ids: Vec<_> = self.generations.keys().copied().collect();
        for id in ids {
            if self.runtime.review(id).is_none() {
                self.cancel(id, || now).await?;
            }
        }
        self.load(service, now).await
    }
    pub async fn load(
        &mut self,
        service: &SubscriptionService,
        now: Duration,
    ) -> ScheduleResult<()> {
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.load_at(service, now, wall).await
    }
    pub async fn load_at(
        &mut self,
        service: &SubscriptionService,
        now: Duration,
        wall: u64,
    ) -> ScheduleResult<()> {
        let mut offset = 0;
        loop {
            let page = service
                .schedule_metadata_page(offset)
                .await
                .map_err(ScheduleFailure::service)?;
            let count = page.len();
            for token in page {
                if token.is_local() {
                    continue;
                }
                let id = token.id;
                let generation = token.generation;
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    self.generations.entry(id)
                {
                    let state = match token.state {
                        Some(state) if wall < state.recorded_wall => {
                            let remaining = state.due_wall.map(|due| {
                                due.saturating_sub(state.recorded_wall).min(u32::MAX as u64)
                            });
                            let state = yonik_linux::ScheduleState {
                                recorded_wall: wall,
                                due_wall: remaining.and_then(|delay| wall.checked_add(delay)),
                                ..state
                            };
                            service
                                .persist_schedule(token, state)
                                .await
                                .map_err(ScheduleFailure::service)?;
                            Some(state)
                        }
                        Some(state) => Some(state),
                        None => {
                            let state = yonik_linux::ScheduleState {
                                version: 1,
                                recorded_wall: wall,
                                due_wall: wall.checked_add(60 + (id as u64 % 86341)),
                                failures: 0,
                                paused: false,
                            };
                            service
                                .persist_schedule(token, state)
                                .await
                                .map_err(ScheduleFailure::service)?;
                            Some(state)
                        }
                    };
                    let due = state
                        .map(|state| state.deadline(wall, now))
                        .unwrap_or_else(|| {
                            now.saturating_add(Duration::from_secs(60 + (id as u64 % 86341)))
                        });
                    self.runtime
                        .restore(
                            id,
                            generation,
                            yonik_linux::SubscriptionRetryState {
                                due: if state.is_some_and(|state| state.paused) {
                                    None
                                } else {
                                    Some(due)
                                },
                                failures: state.map_or(0, |state| state.failures),
                            },
                        )
                        .map_err(ScheduleFailure::runtime)?;
                    entry.insert(generation);
                }
            }
            if count < 64 {
                break;
            }
            offset += count;
            tokio::task::yield_now().await;
        }
        Ok(())
    }
    pub async fn reload_id(
        &mut self,
        service: &SubscriptionService,
        id: i64,
        now: Duration,
    ) -> ScheduleResult<()> {
        if let Some(token) = service
            .schedule_metadata(id)
            .await
            .map_err(ScheduleFailure::service)?
        {
            if token.is_local() {
                return Ok(());
            }
            let generation = token.generation;
            let wall = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let state = token.state;
            if state.is_none() {
                service
                    .persist_schedule(
                        token,
                        yonik_linux::ScheduleState {
                            version: 1,
                            recorded_wall: wall,
                            due_wall: wall.checked_add(self.interval.as_secs()),
                            failures: 0,
                            paused: false,
                        },
                    )
                    .await
                    .map_err(ScheduleFailure::service)?;
            }
            let due = state.map_or_else(
                || now.saturating_add(self.interval),
                |state| state.deadline(wall, now),
            );
            if let std::collections::btree_map::Entry::Vacant(entry) = self.generations.entry(id) {
                self.runtime
                    .restore(
                        id,
                        generation,
                        yonik_linux::SubscriptionRetryState {
                            due: if state.is_some_and(|state| state.paused) {
                                None
                            } else {
                                Some(due)
                            },
                            failures: state.map_or(0, |state| state.failures),
                        },
                    )
                    .map_err(ScheduleFailure::runtime)?;
                entry.insert(generation);
            }
        }
        Ok(())
    }
    pub async fn shutdown(&mut self, now: Duration) -> ScheduleResult<()> {
        let failures = self
            .runtime
            .shutdown_report(now)
            .await
            .map_err(ScheduleFailure::runtime)?;
        self.fetching = false;
        self.review = None;
        self.deferred = None;
        self.generations.clear();
        match failures.into_iter().next() {
            Some(error) => Err(ScheduleFailure::service(error)),
            None => Ok(()),
        }
    }
    pub async fn cancel(&mut self, id: i64, clock: impl Fn() -> Duration) -> ScheduleResult<()> {
        self.runtime
            .cancel(id, clock())
            .map_err(ScheduleFailure::runtime)?;
        // Queued ID уже удалён: чужой fetch остаётся в общем select, где доступны
        // приоритетные Stop/Shutdown. Только собственная active/review работа ждёт ack.
        let mut failure = None;
        if self.runtime.cancellation_pending(id) {
            if let Some(event) = self
                .runtime
                .next_event(clock)
                .await
                .map_err(ScheduleFailure::runtime)?
            {
                match event {
                    SubscriptionScheduleEvent::AdmissionFailed { id: current, error }
                        if current == id =>
                    {
                        failure = Some(ScheduleFailure::service(error))
                    }
                    SubscriptionScheduleEvent::Cancelled { id: current } if current == id => {}
                    event => self.deferred = Some(event),
                }
            }
            self.fetching = false;
        }
        if self.review == Some(id) {
            self.review = None;
        }
        self.generations.remove(&id);
        failure.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn отклонённый_интервал_сохраняет_настройки_владельца() {
        let mut owner = super::DesktopSchedule::new().expect("scheduler");
        let accepted = owner.interval;
        let failure = owner.set_interval(std::time::Duration::ZERO).unwrap_err();
        assert_eq!(failure.cause, Some(super::Cause::SchedulerIntervalInvalid));
        assert_eq!(owner.interval, accepted);
        let replacement = owner.replacement().expect("после отказа настройки валидны");
        assert_eq!(replacement.interval, accepted);
        assert_ne!(replacement.generation, owner.generation);
        let updated = std::time::Duration::from_secs(172800);
        owner.set_interval(updated).expect("валидное изменение");
        assert_eq!(owner.interval, updated);
        assert_eq!(owner.replacement().expect("замена").interval, updated);
    }

    use super::*;

    #[tokio::test]
    async fn fetch_causes_strict_v2_generation_fence() {
        use std::os::unix::fs::DirBuilderExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use yonik_linux::{FetchError as F, SubscriptionError};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 4096];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
        });
        let path = std::env::temp_dir().join(format!("p11-fetch-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let repo = yonik_linux::EncryptedSubscriptionRepository::open(
            path.join("db"),
            zeroize::Zeroizing::new([7; 32]),
        )
        .await
        .unwrap();
        let service = SubscriptionService::new(repo);
        let id = service
            .add(
                yonik_linux::SubscriptionSource::new(
                    "Проверка Fetch".into(),
                    format!("http://{address}/"),
                    true,
                    yonik_linux::FetchRoute::Direct,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let (_sender, cancel) = tokio::sync::watch::channel(false);
        let actual = match service.refresh(id, Duration::from_secs(5), cancel).await {
            Err(SubscriptionError::Fetch(error)) => error,
            _ => panic!("ожидался настоящий FetchError"),
        };
        assert_eq!(actual, F::HttpStatus);
        server.await.unwrap();
        service.close().await.unwrap();
        std::fs::remove_dir_all(path).unwrap();
        let cases = [
            (actual, "fetch"),
            (F::HwidRequired, "hwid_required"),
            (F::HwidLimit, "hwid_limit"),
            (F::HwidRejected, "hwid_rejected"),
            (F::HwidRedirect, "hwid_redirect"),
            (F::UnsupportedPeerVerification, "source_requires_vpn"),
            (F::InvalidSource, "fetch"),
            (F::InvalidHwid, "fetch"),
            (F::InvalidValidator, "fetch"),
            (F::InvalidTimeout, "fetch"),
            (F::ProxyDnsRequired, "fetch"),
            (F::Cancelled, "fetch"),
            (F::Timeout, "fetch"),
            (F::Dns, "fetch"),
            (F::BlockedAddress, "fetch"),
            (F::PeerMismatch, "fetch"),
            (F::Transport, "fetch"),
            (F::Redirect, "fetch"),
            (F::HttpStatus, "fetch"),
            (F::UnexpectedNotModified, "fetch"),
            (F::UnsupportedEncoding, "fetch"),
            (F::BodyTooLarge, "fetch"),
        ];
        for (error, key) in cases {
            let failure = ScheduleFailure::service(SubscriptionError::Fetch(error));
            assert_eq!(failure.key(), key);
            assert!(failure.cause.is_some(), "{error:?}");
            let mut state = super::super::Snapshot::new(true);
            state.schedule_error(failure, Some(77));
            let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
            let output = captured.clone();
            let callback: super::super::Callback = std::sync::Arc::new(move |raw| {
                *output.lock().unwrap() = raw;
            });
            state.emit(&callback);
            let raw = captured.lock().unwrap().clone();
            let export = crate::diagnostics::export_snapshot_v2(&raw).unwrap();
            let document: serde_json::Value = serde_json::from_str(&export).unwrap();
            assert_eq!(document["errors"].as_array().unwrap().len(), 2);
            for item in document["errors"].as_array().unwrap() {
                assert_eq!(item["message_key"], key);
                assert_eq!(item["code"], key.to_ascii_uppercase());
                assert_eq!(
                    item["reason"],
                    if key == "fetch" {
                        "scheduler_service_fetch_failed".to_owned()
                    } else {
                        format!("scheduler_service_{key}")
                    }
                );
                assert_eq!(item["stage"], "scheduler_service");
                assert_eq!(item["params"], serde_json::json!({}));
            }
            if let Ok(directory) = std::env::var("YONIK_SCHEDULER_EVIDENCE") {
                let directory = std::path::Path::new(&directory);
                std::fs::write(
                    directory.join(format!("fetch-{error:?}-snapshot.json")),
                    &raw,
                )
                .unwrap();
                std::fs::write(
                    directory.join(format!("fetch-{error:?}-export.json")),
                    &export,
                )
                .unwrap();
            }
            let mut bad: serde_json::Value = serde_json::from_str(&raw).unwrap();
            bad["scheduler_generation"] = serde_json::json!(78);
            assert!(crate::diagnostics::export_snapshot_v2(&bad.to_string()).is_none());
            bad["scheduler_generation"] = serde_json::Value::Null;
            assert!(crate::diagnostics::export_snapshot_v2(&bad.to_string()).is_none());
            bad["scheduler_generation"] = serde_json::json!(77);
            bad["error_contexts"][0]["slot"] = serde_json::json!("connection");
            assert!(crate::diagnostics::export_snapshot_v2(&bad.to_string()).is_none());
        }
    }

    #[tokio::test]
    async fn local_v2_is_excluded_on_load_and_reload() {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!("yonik-local-due-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("каталог");
        let repo = yonik_linux::EncryptedSubscriptionRepository::open(
            path.join("db"),
            zeroize::Zeroizing::new([7; 32]),
        )
        .await
        .expect("repo");
        repo.close().await.expect("close for backup");
        let backup = path.join("backup3");
        yonik_linux::EncryptedSubscriptionRepository::backup_closed(
            path.join("db"),
            backup.clone(),
            zeroize::Zeroizing::new([7; 32]),
        )
        .await
        .expect("backup");
        let repo = yonik_linux::EncryptedSubscriptionRepository::open(
            path.join("db"),
            zeroize::Zeroizing::new([7; 32]),
        )
        .await
        .expect("reopen");
        let service = SubscriptionService::new(repo);
        let report = yonik_import::import_bytes(b"trojan://secret@example.com:443".to_vec())
            .expect("report");
        let (_sender, cancel) = yonik_linux::Cancellation::new();
        let id = service
            .approve_local_import("local".into(), &report, cancel, Some(backup))
            .await
            .expect("approve");
        let mut schedule = DesktopSchedule::new().expect("schedule");
        schedule
            .load_at(&service, Duration::ZERO, 1000)
            .await
            .expect("load");
        schedule
            .reload_id(&service, id, Duration::ZERO)
            .await
            .expect("reload");
        assert!(schedule.generations.is_empty());
        assert!(schedule.deadline().is_none());
        assert!(
            service
                .schedule_metadata(id)
                .await
                .expect("metadata")
                .expect("source")
                .state
                .is_none()
        );
        service.close().await.expect("close");
        std::fs::remove_dir_all(path).expect("очистка своего каталога");
    }

    #[tokio::test]
    async fn stale_command_waits_for_admission_ack_without_publishing_failure() {
        use std::os::unix::fs::DirBuilderExt;
        let path =
            std::env::temp_dir().join(format!("p11-stale-command-drain-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let repo = yonik_linux::EncryptedSubscriptionRepository::open(
            path.join("db"),
            zeroize::Zeroizing::new([7; 32]),
        )
        .await
        .unwrap();
        let service = SubscriptionService::new(repo);
        let id = service
            .add(
                yonik_linux::SubscriptionSource::new(
                    "Тест".into(),
                    "http://127.0.0.1:9/sub".into(),
                    true,
                    yonik_linux::FetchRoute::Direct,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let token = service.schedule_metadata(id).await.unwrap().unwrap();
        let mut owner = DesktopSchedule::new().unwrap();
        owner.visible = true;
        owner.policy.online = true;
        owner
            .runtime
            .schedule(id, token.generation, Duration::ZERO)
            .unwrap();
        owner
            .runtime
            .dispatch(
                Duration::ZERO,
                owner.policy(),
                &service,
                std::sync::Arc::new(yonik_linux::FetchHost::new(Duration::from_secs(1)).unwrap()),
            )
            .unwrap();
        let status = std::process::Command::new("python3").args(["-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('UPDATE sources SET payload=zeroblob(40)'); c.commit()"]).arg(path.join("db")).status().unwrap();
        assert!(status.success());
        let current = std::sync::atomic::AtomicU64::new(1);
        let outcome = super::super::await_current_schedule(
            owner.cancel(id, || {
                // Приоритетная команда принята после исходной проверки, до ACK.
                current.store(2, std::sync::atomic::Ordering::SeqCst);
                Duration::ZERO
            }),
            &current,
            1,
        )
        .await;
        assert!(
            outcome.is_none(),
            "Устаревшая команда не публикует admission failure"
        );
        assert!(
            !owner.runtime.cancellation_pending(id),
            "ACK/drain обязателен даже для stale результата"
        );
        service.close().await.unwrap();
        std::fs::remove_dir_all(path).unwrap();
    }

    #[tokio::test]
    async fn actual_cancel_admission_failure_context() {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!("p11-drain-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let repo = yonik_linux::EncryptedSubscriptionRepository::open(
            path.join("db"),
            zeroize::Zeroizing::new([7; 32]),
        )
        .await
        .unwrap();
        let service = SubscriptionService::new(repo);
        let id = service
            .add(
                yonik_linux::SubscriptionSource::new(
                    "Тест".into(),
                    "http://127.0.0.1:9/sub".into(),
                    true,
                    yonik_linux::FetchRoute::Direct,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let token = service.schedule_metadata(id).await.unwrap().unwrap();
        let mut owner = DesktopSchedule::new().unwrap();
        owner.visible = true;
        owner.policy.online = true;
        owner
            .runtime
            .schedule(id, token.generation, Duration::ZERO)
            .unwrap();
        owner
            .runtime
            .dispatch(
                Duration::ZERO,
                owner.policy(),
                &service,
                std::sync::Arc::new(yonik_linux::FetchHost::new(Duration::from_secs(1)).unwrap()),
            )
            .unwrap();
        let status = std::process::Command::new("python3").args(["-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('UPDATE sources SET payload=zeroblob(40)'); c.commit()"]).arg(path.join("db")).status().unwrap();
        assert!(status.success());
        let current = std::sync::atomic::AtomicU64::new(1);
        let failure = tokio::time::timeout(
            Duration::from_secs(2),
            super::super::await_current_schedule(owner.cancel(id, || Duration::ZERO), &current, 1),
        )
        .await
        .unwrap()
        .expect("Текущее поколение сохраняет admission failure")
        .unwrap_err();
        assert_eq!(failure.cause, Some(Cause::SchedulerRepositoryCorrupt));
        assert!(!owner.runtime.cancellation_pending(id));
        let mut state = super::super::Snapshot::new(true);
        state.schedule_error(failure, Some(owner.generation));
        let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let output = captured.clone();
        let callback: super::super::Callback = std::sync::Arc::new(move |raw| {
            *output.lock().unwrap() = raw;
        });
        state.emit(&callback);
        let raw = captured.lock().unwrap().clone();
        let export = crate::diagnostics::export_snapshot_v2(&raw).unwrap();
        assert!(export.contains("scheduler_repository_corrupt"));
        let mut stale: serde_json::Value = serde_json::from_str(&raw).unwrap();
        stale["scheduler_generation"] = serde_json::json!(owner.generation + 1);
        assert!(crate::diagnostics::export_snapshot_v2(&stale.to_string()).is_none());
        service.close().await.unwrap();
        std::fs::remove_dir_all(path).unwrap();
    }

    #[tokio::test]
    async fn actual_shutdown_admission_failure_context() {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!("p11-shutdown-drain-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let repo = yonik_linux::EncryptedSubscriptionRepository::open(
            path.join("db"),
            zeroize::Zeroizing::new([7; 32]),
        )
        .await
        .unwrap();
        let service = SubscriptionService::new(repo);
        let id = service
            .add(
                yonik_linux::SubscriptionSource::new(
                    "Тест".into(),
                    "http://127.0.0.1:9/sub".into(),
                    true,
                    yonik_linux::FetchRoute::Direct,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let token = service.schedule_metadata(id).await.unwrap().unwrap();
        let mut owner = DesktopSchedule::new().unwrap();
        owner.visible = true;
        owner.policy.online = true;
        owner
            .runtime
            .schedule(id, token.generation, Duration::ZERO)
            .unwrap();
        owner
            .runtime
            .dispatch(
                Duration::ZERO,
                owner.policy(),
                &service,
                std::sync::Arc::new(yonik_linux::FetchHost::new(Duration::from_secs(1)).unwrap()),
            )
            .unwrap();
        let status = std::process::Command::new("python3").args(["-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('UPDATE sources SET payload=zeroblob(40)'); c.commit()"]).arg(path.join("db")).status().unwrap();
        assert!(status.success());
        let failure = tokio::time::timeout(Duration::from_secs(2), owner.shutdown(Duration::ZERO))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.cause, Some(Cause::SchedulerRepositoryCorrupt));
        assert!(!owner.runtime.cancellation_pending(id));
        let mut state = super::super::Snapshot::new(true);
        state.schedule_error(failure, Some(owner.generation));
        let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let output = captured.clone();
        let callback: super::super::Callback = std::sync::Arc::new(move |raw| {
            *output.lock().unwrap() = raw;
        });
        state.emit(&callback);
        let raw = captured.lock().unwrap().clone();
        let export = crate::diagnostics::export_snapshot_v2(&raw).unwrap();
        assert!(export.contains("scheduler_repository_corrupt"));
        let mut stale: serde_json::Value = serde_json::from_str(&raw).unwrap();
        stale["scheduler_generation"] = serde_json::json!(owner.generation + 1);
        assert!(crate::diagnostics::export_snapshot_v2(&stale.to_string()).is_none());
        service.close().await.unwrap();
        std::fs::remove_dir_all(path).unwrap();
    }

    #[tokio::test]
    async fn actual_persisted_corrupt_store_and_invalid_interval_context() {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!("p11-service-payload-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let repo = yonik_linux::EncryptedSubscriptionRepository::open(
            path.join("db"),
            zeroize::Zeroizing::new([7; 32]),
        )
        .await
        .unwrap();
        repo.create_source(b"{}".to_vec()).await.unwrap();
        // Повреждаем только encrypted payload собственной persisted fixture.
        let status = std::process::Command::new("python3").args(["-c",
            "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('UPDATE sources SET payload=zeroblob(40)'); c.commit()"])
            .arg(path.join("db")).status().unwrap();
        assert!(status.success());
        let service = SubscriptionService::new(repo);
        let mut owner = DesktopSchedule::with_limits(NonZeroU64::new(77).unwrap(), 1).unwrap();
        let failure = owner
            .load_at(&service, Duration::ZERO, 100)
            .await
            .unwrap_err();
        assert_eq!(
            failure.cause,
            Some(Cause::SchedulerRepositoryCorrupt),
            "typed persisted-store failure lost its context"
        );
        assert!(
            owner
                .reload_id(&service, 1, Duration::ZERO)
                .await
                .unwrap_err()
                .cause
                .is_some()
        );
        let mut failures = vec![("store", failure)];
        owner.interval = Duration::ZERO;
        let invalid = owner.replacement().err().unwrap();
        assert_eq!(invalid.key(), "invalid_input");
        assert!(
            invalid.cause.is_some(),
            "validator failure lost its context"
        );
        failures.push(("interval", invalid));
        for (name, failure) in failures {
            let mut state = super::super::Snapshot::new(true);
            state.schedule_error(failure, Some(77));
            let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
            let output = captured.clone();
            let callback: super::super::Callback = std::sync::Arc::new(move |raw| {
                *output.lock().unwrap() = raw;
            });
            state.emit(&callback);
            let raw = captured.lock().unwrap().clone();
            let export = crate::diagnostics::export_snapshot_v2(&raw).unwrap();
            let document: serde_json::Value = serde_json::from_str(&export).unwrap();
            for item in document["errors"].as_array().unwrap() {
                assert_eq!(
                    item["reason"],
                    if name == "store" {
                        "scheduler_repository_corrupt"
                    } else {
                        "scheduler_interval_invalid"
                    }
                );
                assert_eq!(item["params"], serde_json::json!({}));
            }
            if let Ok(directory) = std::env::var("YONIK_SCHEDULER_EVIDENCE") {
                std::fs::write(
                    std::path::Path::new(&directory).join(format!("actual-{name}-export.json")),
                    &export,
                )
                .unwrap();
                std::fs::write(
                    std::path::Path::new(&directory).join(format!("actual-{name}-snapshot.json")),
                    &raw,
                )
                .unwrap();
            }
            let mut bad: serde_json::Value = serde_json::from_str(&raw).unwrap();
            bad["scheduler_generation"] = serde_json::json!(78);
            assert!(crate::diagnostics::export_snapshot_v2(&bad.to_string()).is_none());
            bad["scheduler_generation"] = serde_json::json!(77);
            bad["error_contexts"][0]["slot"] = serde_json::json!("routing_ack");
            assert!(crate::diagnostics::export_snapshot_v2(&bad.to_string()).is_none());
            bad["error_contexts"] = serde_json::json!([]);
            assert!(crate::diagnostics::export_snapshot_v2(&bad.to_string()).is_none());
        }
        std::fs::remove_dir_all(path).unwrap();
    }

    #[tokio::test]
    async fn actual_restore_full_exports_only_current_generation() {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!("p11-scheduler-full-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let repo = yonik_linux::EncryptedSubscriptionRepository::open(
            path.join("db"),
            zeroize::Zeroizing::new([7; 32]),
        )
        .await
        .unwrap();
        let service = SubscriptionService::new(repo.clone());
        for name in ["Первый", "Второй"] {
            service
                .add(
                    yonik_linux::SubscriptionSource::new(
                        name.into(),
                        "http://127.0.0.1:9/sub".into(),
                        true,
                        yonik_linux::FetchRoute::Direct,
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
        }
        let mut owner = DesktopSchedule::with_limits(NonZeroU64::new(77).unwrap(), 1).unwrap();
        let failure = owner
            .load_at(&service, Duration::ZERO, 100)
            .await
            .unwrap_err();
        assert_eq!(failure.cause, Some(Cause::SchedulerFull));
        assert_eq!(failure.key(), "storage");
        let mut state = super::super::Snapshot::new(true);
        state.schedule_error(failure, Some(owner.generation));
        let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let output = captured.clone();
        let callback: super::super::Callback = std::sync::Arc::new(move |raw| {
            *output.lock().unwrap() = raw;
        });
        state.emit(&callback);
        let raw = captured.lock().unwrap().clone();
        let export = crate::diagnostics::export_snapshot_v2(&raw).expect("actual producer V2");
        let value: serde_json::Value = serde_json::from_str(&export).unwrap();
        for error in value["errors"].as_array().unwrap() {
            assert_eq!(error["reason"], "scheduler_full");
            assert_eq!(error["generation"], "77");
            assert_eq!(error["params"], serde_json::json!({}));
        }
        assert_eq!(value["errors"].as_array().unwrap().len(), 2);
        if let Ok(directory) = std::env::var("YONIK_SCHEDULER_EVIDENCE") {
            std::fs::write(
                std::path::Path::new(&directory).join("actual-scheduler-full.json"),
                &export,
            )
            .unwrap();
            std::fs::write(
                std::path::Path::new(&directory).join("actual-scheduler-snapshot.json"),
                &raw,
            )
            .unwrap();
        }
        let mut sibling: serde_json::Value = serde_json::from_str(&raw).unwrap();
        sibling["scheduler_generation"] = serde_json::json!(78);
        assert!(crate::diagnostics::export_snapshot_v2(&sibling.to_string()).is_none());
        sibling["scheduler_generation"] = serde_json::json!(77);
        sibling["error_contexts"][0]["slot"] = serde_json::json!("routing_ack");
        assert!(crate::diagnostics::export_snapshot_v2(&sibling.to_string()).is_none());
        let catalog: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/specs/diagnostic-message-catalog.json"
        ))
        .unwrap();
        let message = catalog["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["message_key"] == "storage")
            .unwrap();
        assert!(!message["ru"].as_str().unwrap().is_empty());
        assert!(!message["en"].as_str().unwrap().is_empty());
        let outcome = super::super::maintenance_job::run(
            service,
            repo,
            owner,
            None,
            super::super::maintenance::Request {
                request_id: 1,
                operation: super::super::maintenance::Operation::Backup,
                source: None,
                destination: path.join("backup.sqlite"),
                revision: 0,
            },
            yonik_linux::MaintenanceControl::default(),
            Duration::ZERO,
        )
        .await;
        assert_eq!(outcome.result, Ok(()));
        assert!(outcome.drained);
        let (service, repo, replacement) = outcome.handles.expect("успешная замена maintenance B");
        assert_ne!(replacement.generation, 77);
        let mut owner = DesktopSchedule::new().expect("освобождённый placeholder");
        super::super::accept_maintenance_owner(&mut state, &mut owner, replacement);
        state.emit(&callback);
        assert!(
            crate::diagnostics::export_snapshot_v2(&captured.lock().unwrap()).is_none(),
            "контексты A должны отклоняться после принятия maintenance B"
        );
        owner
            .runtime
            .shutdown(Duration::ZERO)
            .await
            .expect("закрытие B");
        drop(owner);
        state.command_error(true, "storage");
        state.emit(&callback);
        assert!(crate::diagnostics::export_snapshot_v2(&captured.lock().unwrap()).is_none());
        service.close().await.unwrap();
        repo.close().await.expect("закрытие repository");
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn actual_initialize_invalid_limits_has_closed_context() {
        let failure = match DesktopSchedule::with_limits(NonZeroU64::new(88).unwrap(), 0) {
            Err(failure) => failure,
            Ok(_) => panic!("нулевой лимит принят"),
        };
        assert_eq!(failure.cause, Some(Cause::SchedulerInitializeInvalidLimits));
        assert_eq!(failure.key(), "startup");
        let mut state = super::super::Snapshot::new(true);
        state.schedule_error(failure, None);
        let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let output = captured.clone();
        let callback: super::super::Callback = std::sync::Arc::new(move |raw| {
            *output.lock().unwrap() = raw;
        });
        state.emit(&callback);
        let export = crate::diagnostics::export_snapshot_v2(&captured.lock().unwrap())
            .expect("initialize V2");
        let value: serde_json::Value = serde_json::from_str(&export).unwrap();
        for error in value["errors"].as_array().unwrap() {
            assert_eq!(error["stage"], "scheduler_initialize");
            assert_eq!(error["reason"], "scheduler_initialize_invalid_limits");
            assert!(error["generation"].is_null());
        }
    }

    #[tokio::test]
    async fn startup_восстанавливает_due_и_нормализует_rollback() {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!("yonik-due-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let repo = yonik_linux::EncryptedSubscriptionRepository::open(
            path.join("db"),
            zeroize::Zeroizing::new([7; 32]),
        )
        .await
        .unwrap();
        let service = SubscriptionService::new(repo);
        let id = service
            .add(
                yonik_linux::SubscriptionSource::new(
                    "Тест".into(),
                    "http://127.0.0.1:9/sub".into(),
                    true,
                    yonik_linux::FetchRoute::Direct,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let mut initial = DesktopSchedule::new().unwrap();
        initial
            .load_at(&service, Duration::ZERO, 100)
            .await
            .unwrap();
        let state = service
            .schedule_metadata(id)
            .await
            .unwrap()
            .unwrap()
            .state
            .unwrap();
        assert!(state.due_wall.unwrap() > 100);
        let token = service.schedule_metadata(id).await.unwrap().unwrap();
        service
            .persist_schedule(
                token,
                yonik_linux::ScheduleState {
                    version: 1,
                    recorded_wall: 100,
                    due_wall: Some(86500),
                    failures: 3,
                    paused: false,
                },
            )
            .await
            .unwrap();
        let mut reopened = DesktopSchedule::new().unwrap();
        reopened
            .load_at(&service, Duration::from_secs(5), 101)
            .await
            .unwrap();
        reopened.visible = true;
        reopened.policy.online = true;
        assert_eq!(reopened.deadline(), Some(Duration::from_secs(86404)));
        let mut rolled = DesktopSchedule::new().unwrap();
        rolled.load_at(&service, Duration::ZERO, 0).await.unwrap();
        let normalized = service
            .schedule_metadata(id)
            .await
            .unwrap()
            .unwrap()
            .state
            .unwrap();
        assert_eq!(normalized.recorded_wall, 0);
        assert_eq!(normalized.due_wall, Some(86400));
        let mut again = DesktopSchedule::new().unwrap();
        again.load_at(&service, Duration::ZERO, 10).await.unwrap();
        again.visible = true;
        again.policy.online = true;
        assert_eq!(again.deadline(), Some(Duration::from_secs(86390)));
        service.close().await.unwrap();
        std::fs::remove_dir_all(path).unwrap();
    }

    #[tokio::test]
    async fn закрытие_окна_подтверждает_cancel_и_сохраняет_review() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let path = std::env::temp_dir().join(format!("yonik-window-{}", std::process::id()));
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let repo = yonik_linux::EncryptedSubscriptionRepository::open(
            path.join("db"),
            zeroize::Zeroizing::new([7; 32]),
        )
        .await
        .unwrap();
        let service = SubscriptionService::new(repo);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let id = service
            .add(
                yonik_linux::SubscriptionSource::new(
                    "Окно".into(),
                    format!("http://{}/sub", listener.local_addr().unwrap()),
                    true,
                    yonik_linux::FetchRoute::Direct,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let mut owner = DesktopSchedule::new().unwrap();
        owner.interval = Duration::from_secs(172800);
        owner.runtime.set_interval(owner.interval).unwrap();
        owner.background_enabled = true;
        owner.policy.online = true;
        let token = service.schedule_metadata(id).await.unwrap().unwrap();
        service
            .persist_schedule(
                token,
                yonik_linux::ScheduleState {
                    version: 1,
                    recorded_wall: 1,
                    due_wall: Some(1),
                    failures: 0,
                    paused: false,
                },
            )
            .await
            .unwrap();
        owner.load_at(&service, Duration::ZERO, 2).await.unwrap();
        owner.open_window(Duration::ZERO);
        let host =
            std::sync::Arc::new(yonik_linux::FetchHost::new(Duration::from_secs(60)).unwrap());
        owner
            .runtime
            .dispatch(Duration::ZERO, owner.policy(), &service, host.clone())
            .unwrap();
        owner.fetching = true;
        let (mut stream, _) = tokio::select! {
            accepted = listener.accept() => accepted.unwrap(),
            event = owner.runtime.next_event(|| Duration::ZERO) => panic!("fetch завершился раньше accept: {event:?}"),
        };
        // Запрос уже реально начат; отсутствие результата не используется как proof.
        let mut request = [0; 4096];
        tokio::select! {
            result = stream.read(&mut request) => { assert!(result.unwrap()>0); },
            event = owner.runtime.next_event(|| Duration::ZERO) => panic!("held fetch: {event:?}"),
        }
        tokio::time::timeout(
            Duration::from_secs(3),
            owner.close_window(&service, Duration::from_secs(60)),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!owner.runtime.cancellation_pending(id));
        assert_eq!(stream.read(&mut request).await.unwrap(), 0);
        let state = service
            .schedule_metadata(id)
            .await
            .unwrap()
            .unwrap()
            .state
            .unwrap();
        assert_eq!(state.due_wall.unwrap() - state.recorded_wall, 172800);
        let mut reopened = DesktopSchedule::new().unwrap();
        reopened
            .load_at(&service, Duration::ZERO, state.recorded_wall)
            .await
            .unwrap();
        reopened.visible = true;
        reopened.policy.online = true;
        assert_eq!(reopened.deadline(), Some(Duration::from_secs(172800)));
        // Следующее окно и завершённый parser: review переживает закрытие.
        owner
            .cancel(id, || Duration::from_secs(172800))
            .await
            .unwrap();
        let token = service.schedule_metadata(id).await.unwrap().unwrap();
        let generation = token.generation;
        owner
            .runtime
            .schedule(id, generation, Duration::ZERO)
            .unwrap();
        owner.generations.insert(id, generation);
        owner.visible = true;
        owner
            .runtime
            .dispatch(Duration::from_secs(172800), owner.policy(), &service, host)
            .unwrap();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert!(stream.read(&mut request).await.unwrap() > 0);
            let body = "socks5://127.0.0.1:1080#Окно";
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        };
        let (_, event) = tokio::join!(
            server,
            owner.runtime.next_event(|| Duration::from_secs(172801))
        );
        assert!(
            matches!(event.unwrap(), Some(SubscriptionScheduleEvent::Review { id: current }) if current == id)
        );
        owner.review = Some(id);
        owner
            .close_window(&service, Duration::from_secs(172860))
            .await
            .unwrap();
        assert!(owner.runtime.review(id).is_some());
        owner
            .runtime
            .finish_review(&service, id, false, || Duration::from_secs(172861))
            .await
            .unwrap();
        service.close().await.unwrap();
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn замена_lease_сохраняет_барьер_следующего_окна() {
        let mut owner = DesktopSchedule::new().expect("scheduler");
        owner.interval = Duration::from_secs(172800);
        owner
            .runtime
            .set_interval(owner.interval)
            .expect("интервал");
        owner.background_enabled = true;
        owner.policy.online = true;
        owner.runtime.schedule(1, 1, Duration::ZERO).expect("due");
        owner.open_window(Duration::ZERO);
        owner.window_until = None;
        let mut replacement = owner.replacement().expect("новый runtime");
        // Следующая итерация actor восстанавливает настройки, но не временной барьер.
        replacement.background_enabled = true;
        replacement.interval = owner.interval;
        replacement
            .runtime
            .set_interval(owner.interval)
            .expect("интервал");
        replacement
            .runtime
            .schedule(2, 1, Duration::ZERO)
            .expect("overdue");
        assert_eq!(replacement.deadline(), Some(Duration::from_secs(172800)));
        replacement.open_window(Duration::from_secs(61));
        assert_eq!(replacement.window_until, None);
    }

    #[test]
    fn замена_lease_сохраняет_настройки_и_не_продлевает_активное_окно() {
        let mut owner = DesktopSchedule::new().expect("scheduler");
        owner.interval = Duration::from_secs(172800);
        owner
            .runtime
            .set_interval(owner.interval)
            .expect("интервал");
        owner.background_enabled = true;
        owner.policy.online = true;
        owner.runtime.schedule(1, 1, Duration::ZERO).expect("due");
        owner.open_window(Duration::ZERO);
        let mut replacement = owner.replacement().expect("новый runtime");
        assert!(replacement.background_enabled);
        assert_eq!(replacement.interval, owner.interval);
        assert_eq!(replacement.window_until, Some(Duration::from_secs(60)));
        replacement
            .runtime
            .schedule(2, 1, Duration::ZERO)
            .expect("due");
        replacement.open_window(Duration::from_secs(30));
        assert_eq!(replacement.window_until, Some(Duration::from_secs(60)));
    }

    #[test]
    fn общее_окно_ограничено_и_не_продлевается() {
        let mut owner = DesktopSchedule::new().unwrap();
        owner.background_enabled = true;
        owner.policy.online = true;
        owner.runtime.schedule(1, 1, Duration::ZERO).unwrap();
        owner.runtime.schedule(2, 1, Duration::ZERO).unwrap();
        assert_eq!(owner.deadline(), Some(Duration::ZERO));
        owner.open_window(Duration::ZERO);
        assert!(owner.policy().background_window);
        assert_eq!(owner.window_until, Some(Duration::from_secs(60)));
        owner.open_window(Duration::from_secs(30));
        assert_eq!(owner.window_until, Some(Duration::from_secs(60)));
        owner.window_until = None;
        assert_eq!(owner.deadline(), Some(Duration::from_secs(86400)));
        owner.policy.metered = true;
        assert_eq!(owner.deadline(), None);
    }

    #[test]
    fn неизвестная_policy_не_даёт_deadline() {
        let mut owner = DesktopSchedule::new().expect("scheduler");
        owner
            .runtime
            .schedule(1, 1, Duration::ZERO)
            .expect("schedule");
        assert_eq!(owner.deadline(), None);
        owner.visible = true;
        assert_eq!(owner.deadline(), None);
        owner.policy = SubscriptionPolicy {
            online: true,
            ..Default::default()
        };
        assert_eq!(owner.deadline(), Some(Duration::ZERO));
        owner.policy.metered = true;
        assert_eq!(owner.deadline(), None);
        owner.policy.metered = false;
        owner.policy.battery_saver = true;
        assert_eq!(owner.deadline(), None);
        owner.policy.battery_saver = false;
        owner.visible = false;
        assert_eq!(owner.deadline(), None);
    }
}

#[cfg(test)]
mod owner_allocator_tests {
    use super::*;

    #[test]
    fn local_counter_exhaustion_preserves_terminal_value() {
        let counter = AtomicU64::new(u64::MAX);
        let failure = DesktopSchedule::from_owner_counter(&counter, 20_000)
            .err()
            .expect("исчерпанный allocator");
        assert_eq!(failure.key(), "startup");
        assert!(matches!(
            failure.cause,
            Some(Cause::SchedulerInitializeExhausted)
        ));
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
    }

    #[test]
    fn replacement_allocator_failure_preserves_typed_initialize_context() {
        let counter = AtomicU64::new(u64::MAX);
        let failure = DesktopSchedule::from_owner_counter(&counter, 20_000);
        let mut state = super::super::Snapshot::new(true);
        assert!(state.schedule_replacement(failure, 77).is_none());
        let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let output = captured.clone();
        let callback: super::super::Callback = std::sync::Arc::new(move |raw| {
            *output.lock().unwrap() = raw;
        });
        state.emit(&callback);
        let export = crate::diagnostics::export_snapshot_v2(&captured.lock().unwrap())
            .expect("отказ replacement публикует V2");
        let value: serde_json::Value = serde_json::from_str(&export).unwrap();
        let errors = value["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 2);
        for error in errors {
            assert_eq!(error["reason"], "scheduler_initialize_exhausted");
            assert_eq!(error["stage"], "scheduler_initialize");
            assert!(error["generation"].is_null());
        }
    }

    #[test]
    fn local_counter_allocates_last_supported_identity() {
        let counter = AtomicU64::new(u64::MAX - 1);
        let owner = DesktopSchedule::from_owner_counter(&counter, 20_000)
            .expect("последний допустимый owner");
        assert_eq!(owner.generation, u64::MAX - 1);
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
        assert!(DesktopSchedule::from_owner_counter(&counter, 20_000).is_err());
        assert!(DesktopSchedule::new().is_ok());
    }
}
