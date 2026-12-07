//! Одна строка журнала helper на отказ Prepare/Apply системной сессии.
//!
//! В строку попадают только идентификаторы из закрытых наборов: операция,
//! стадия, код ошибки и причина. Адреса, имена, пути и конфигурация не
//! выводятся. Частота ограничена, чтобы повторные Connect не засоряли journal.
use std::{
    cell::Cell,
    io::Write,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use super::ServiceError;

/// Окно ограничения частоты записей.
const JOURNAL_WINDOW: Duration = Duration::from_secs(60);
/// Максимум строк в одном окне; остальные отказы только подсчитываются.
const JOURNAL_BURST: u32 = 10;
/// Префикс приоритета sd-daemon: LOG_WARNING.
const SD_WARNING: &str = "<4>";

tokio::task_local! {
    /// Первая (самая глубокая) стадия, вернувшая ошибку внутри операции.
    static FAILED_STAGE: Cell<Option<&'static str>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Operation {
    Prepare,
    /// Prepare с правилами для приложений (PrepareBundle).
    PrepareBundle,
    /// Prepare полного профиля (PrepareFullProfile).
    PrepareFull,
    Apply,
}

impl Operation {
    fn as_str(self) -> &'static str {
        match self {
            Self::Prepare => "prepare",
            Self::PrepareBundle => "prepare_bundle",
            Self::PrepareFull => "prepare_full",
            Self::Apply => "apply",
        }
    }
}

/// Запоминает стадию отказа; вне `journaled` ничего не делает.
pub(super) fn note_failed_stage(stage: &'static str) {
    let _ = FAILED_STAGE.try_with(|cell| {
        if cell.get().is_none() {
            cell.set(Some(stage));
        }
    });
}

/// Выполняет операцию и при ошибке пишет одну строку в stderr (journal).
pub(super) async fn journaled<T>(
    operation: Operation,
    future: impl std::future::Future<Output = Result<T, ServiceError>>,
) -> Result<T, ServiceError> {
    FAILED_STAGE
        .scope(Cell::new(None), async move {
            let result = future.await;
            if let Err(error) = result.as_ref() {
                let stage = FAILED_STAGE.with(Cell::get);
                record(operation, stage, *error, Instant::now());
            }
            result
        })
        .await
}

/// Стадия, которую отметила `future` в области одной операции, без записи.
#[cfg(test)]
pub(super) async fn failed_stage<T>(
    future: impl std::future::Future<Output = T>,
) -> (T, Option<&'static str>) {
    FAILED_STAGE
        .scope(Cell::new(None), async move {
            let output = future.await;
            (output, FAILED_STAGE.with(Cell::get))
        })
        .await
}

fn record(operation: Operation, stage: Option<&'static str>, error: ServiceError, now: Instant) {
    let admitted = LIMITER
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .admit(now);
    if let Some(suppressed) = admitted {
        // Ошибка записи в stderr не должна менять исход операции.
        let _ = writeln!(
            std::io::stderr().lock(),
            "{}",
            line(operation, stage, error, suppressed)
        );
    }
}

fn line(
    operation: Operation,
    stage: Option<&'static str>,
    error: ServiceError,
    suppressed: u32,
) -> String {
    let mut line = format!(
        "{SD_WARNING}yonik-helper: {} failed stage={} error={} reason={}",
        operation.as_str(),
        stage.unwrap_or(operation.as_str()),
        error.code(),
        error.reason().map_or("none", |reason| reason.as_str()),
    );
    if suppressed > 0 {
        line.push_str(&format!(" suppressed={suppressed}"));
    }
    line
}

static LIMITER: Mutex<Limiter> = Mutex::new(Limiter::new());

struct Limiter {
    window: Option<Instant>,
    written: u32,
    suppressed: u32,
}

impl Limiter {
    const fn new() -> Self {
        Self {
            window: None,
            written: 0,
            suppressed: 0,
        }
    }

    /// `Some(n)` разрешает запись и сообщает, сколько строк пропущено до неё.
    fn admit(&mut self, now: Instant) -> Option<u32> {
        if self
            .window
            .is_none_or(|start| now.saturating_duration_since(start) >= JOURNAL_WINDOW)
        {
            self.window = Some(now);
            self.written = 0;
        }
        if self.written >= JOURNAL_BURST {
            self.suppressed = self.suppressed.saturating_add(1);
            return None;
        }
        self.written += 1;
        Some(std::mem::take(&mut self.suppressed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::{PreparedError, UnsupportedReason};

    #[test]
    fn line_contains_only_closed_identifiers() {
        assert_eq!(
            line(
                Operation::Prepare,
                Some("check_profile_worker"),
                ServiceError::Refused(UnsupportedReason::EngineConfigRejected),
                0,
            ),
            "<4>yonik-helper: prepare failed stage=check_profile_worker error=unsupported reason=engine_config_rejected"
        );
        assert_eq!(
            line(Operation::Apply, None, ServiceError::Unavailable, 3),
            "<4>yonik-helper: apply failed stage=apply error=unavailable reason=none suppressed=3"
        );
        assert_eq!(
            line(
                Operation::PrepareBundle,
                None,
                ServiceError::Refused(UnsupportedReason::AttributionUnavailable),
                0,
            ),
            "<4>yonik-helper: prepare_bundle failed stage=prepare_bundle error=unsupported reason=attribution_unavailable"
        );
        assert_eq!(
            line(Operation::PrepareFull, None, ServiceError::Busy, 0),
            "<4>yonik-helper: prepare_full failed stage=prepare_full error=busy reason=none"
        );
        assert_eq!(
            line(
                Operation::Prepare,
                None,
                ServiceError::Prepared(PreparedError::Refused(UnsupportedReason::VpnConflict)),
                0,
            ),
            "<4>yonik-helper: prepare failed stage=prepare error=unsupported reason=vpn_conflict"
        );
    }

    #[test]
    fn limiter_bounds_burst_and_reports_suppressed_lines() {
        let start = Instant::now();
        let mut limiter = Limiter::new();
        for _ in 0..JOURNAL_BURST {
            assert_eq!(limiter.admit(start), Some(0));
        }
        assert_eq!(limiter.admit(start + Duration::from_secs(1)), None);
        assert_eq!(limiter.admit(start + Duration::from_secs(2)), None);
        // Новое окно снова разрешает запись и сообщает о пропусках.
        assert_eq!(limiter.admit(start + JOURNAL_WINDOW), Some(2));
        assert_eq!(limiter.admit(start + JOURNAL_WINDOW), Some(0));
    }

    #[tokio::test]
    async fn first_failed_stage_wins_and_scope_is_per_operation() {
        // Вне операции стадия не запоминается и не паникует.
        note_failed_stage("outside");
        let stage = FAILED_STAGE
            .scope(Cell::new(None), async {
                note_failed_stage("bootstrap_source");
                note_failed_stage("start_profile");
                FAILED_STAGE.with(Cell::get)
            })
            .await;
        assert_eq!(stage, Some("bootstrap_source"));
        let result: Result<(), ServiceError> = journaled(Operation::Prepare, async {
            note_failed_stage("prepare_profile_owner");
            Err(ServiceError::Busy)
        })
        .await;
        assert_eq!(result, Err(ServiceError::Busy));
        assert!(FAILED_STAGE.try_with(Cell::get).is_err());
    }
}
