//! Автоматическая проверка связности активного туннеля и единый статус окна
//! и трея (ADR-021).
//!
//! Helper подтверждает только запуск туннеля (`TunnelStarting`): доступ в
//! интернет через выбранный сервер он не проверяет. Пока сессия активна,
//! backend сам проверяет связность через туннель и публикует итог в
//! `connectivity`; окно и трей показывают один и тот же `display_status`.

use serde::Serialize;
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::{task::JoinHandle, time::Instant};

/// Проверка связности: `true` — доступ в интернет подтверждён. Отмена — drop
/// future (задача проверки прерывается `abort`).
pub(crate) type Probe = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Сроки повторных проверок.
#[derive(Clone, Copy, Debug)]
struct Intervals {
    /// Повтор после неудачной проверки: «сайты не открываются» сменится
    /// «Подключено» без действия пользователя, если сервер ожил.
    offline_retry: Duration,
    /// Повтор после успешной проверки: обнаруживает сервер, переставший
    /// пропускать трафик, без постоянного опроса.
    online_recheck: Duration,
    /// Пауза после смены сети: серия событий маршрутов и DNS (в том числе от
    /// самого helper) даёт одну проверку, а не прерванные подряд.
    network_settle: Duration,
}
const INTERVALS: Intervals = Intervals {
    offline_retry: Duration::from_secs(30),
    online_recheck: Duration::from_secs(5 * 60),
    network_settle: Duration::from_secs(1),
};

/// Ключ каталога для совета при `no_internet`: сменить сервер.
#[cfg(test)]
const CONNECTIVITY_FAILED: &str = "connectivity_failed";

/// Итог проверки для текущей сессии и сети.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Connectivity {
    /// Первая проверка после запуска туннеля ещё идёт.
    Checking,
    Online,
    Offline,
}

/// Проверка связности активной сессии: запускается при появлении туннеля,
/// повторяется по таймеру и при смене сети, прерывается при отключении.
pub(crate) struct Monitor {
    probe: Probe,
    active: bool,
    result: Option<bool>,
    task: Option<JoinHandle<bool>>,
    due: Option<Instant>,
    intervals: Intervals,
}
impl Monitor {
    pub(crate) fn new(probe: Probe) -> Self {
        Self::with_intervals(probe, INTERVALS)
    }
    fn with_intervals(probe: Probe, intervals: Intervals) -> Self {
        Self {
            probe,
            active: false,
            result: None,
            task: None,
            due: None,
            intervals,
        }
    }
    /// Значение `connectivity` в snapshot; `None` без активного туннеля.
    pub(crate) fn view(&self) -> Option<Connectivity> {
        self.active.then_some(match self.result {
            None => Connectivity::Checking,
            Some(true) => Connectivity::Online,
            Some(false) => Connectivity::Offline,
        })
    }
    /// Туннель появился или пропал. Появление запускает проверку сразу,
    /// исчезновение прерывает идущую и забывает итог. Возвращает, изменился ли
    /// `view`.
    pub(crate) fn set_active(&mut self, active: bool) -> bool {
        if self.active == active {
            return false;
        }
        self.cancel();
        self.active = active;
        self.result = None;
        if active {
            self.due = Some(Instant::now());
        }
        true
    }
    /// Смена сети: идущая проверка могла застать прежнюю сеть, поэтому она
    /// прерывается и повторяется после паузы. Прежний итог показывается до
    /// нового, статус не мигает «Проверкой». Без туннеля ничего не делает.
    pub(crate) fn restart(&mut self) {
        if !self.active {
            return;
        }
        self.cancel();
        self.due = Some(Instant::now() + self.intervals.network_settle);
    }
    fn cancel(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        self.due = None;
    }
    /// Ждёт срока следующей проверки и её итога. Безопасна для `select!`:
    /// при отмене срок и запущенная задача сохраняются.
    pub(crate) async fn next(&mut self) -> bool {
        loop {
            if let Some(task) = self.task.as_mut() {
                // Паника проверки — не подтверждённый доступ.
                let online = task.await.unwrap_or(false);
                self.task = None;
                return online;
            }
            match self.due {
                Some(due) => {
                    tokio::time::sleep_until(due).await;
                    self.due = None;
                    self.task = Some(tokio::spawn((self.probe)()));
                }
                None => std::future::pending::<()>().await,
            }
        }
    }
    /// Итог проверки из [`Monitor::next`]: планирует следующую. Возвращает,
    /// изменился ли `view`.
    pub(crate) fn finish(&mut self, online: bool) -> bool {
        if !self.active {
            return false;
        }
        let changed = self.result != Some(online);
        self.result = Some(online);
        self.due = Some(
            Instant::now()
                + if online {
                    self.intervals.online_recheck
                } else {
                    self.intervals.offline_retry
                },
        );
        changed
    }
}
impl Drop for Monitor {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Статус главного экрана и трея: один ключ на оба представления, тексты
/// совпадают в `Main.qml` (`statusText`) и `application.cpp` (`trayState`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DisplayStatus {
    Initializing,
    NetworkBlocked,
    /// Туннель запущен, первая проверка связности ещё идёт.
    Checking,
    /// Туннель запущен и проверка подтвердила доступ в интернет.
    Connected,
    /// Туннель запущен, но проверка не прошла: сервер не пропускает трафик.
    NoInternet,
    RulesVerified,
    RecoveryRequired,
    Preparing,
    Stopping,
    Unknown,
    Error,
    Disconnected,
    Unavailable,
}
impl DisplayStatus {
    #[cfg(test)]
    const ALL: [Self; 13] = [
        Self::Initializing,
        Self::NetworkBlocked,
        Self::Checking,
        Self::Connected,
        Self::NoInternet,
        Self::RulesVerified,
        Self::RecoveryRequired,
        Self::Preparing,
        Self::Stopping,
        Self::Unknown,
        Self::Error,
        Self::Disconnected,
        Self::Unavailable,
    ];

    /// Статус для пользователя из полей snapshot. Порядок проверок важен:
    /// карточка блокировки сети важнее состояния helper, а `TunnelStarting`
    /// становится «Подключено» только после успешной проверки связности.
    pub(crate) fn resolve(
        ready: bool,
        status: &str,
        network_lock: bool,
        connectivity: Option<Connectivity>,
        connection_error: bool,
    ) -> Self {
        if !ready {
            return Self::Initializing;
        }
        if network_lock {
            return Self::NetworkBlocked;
        }
        match status {
            "TunnelStarting" => match connectivity {
                Some(Connectivity::Online) => Self::Connected,
                Some(Connectivity::Offline) => Self::NoInternet,
                Some(Connectivity::Checking) | None => Self::Checking,
            },
            "VerifiedRules" => Self::RulesVerified,
            "RecoveryRequired" => Self::RecoveryRequired,
            "Preparing" => Self::Preparing,
            "Stopping" => Self::Stopping,
            "Unknown" => Self::Unknown,
            // Неудачное подключение возвращает сеть в обычное состояние, но
            // причина видна в статусе.
            "Disconnected" | "NoManagedPolicy" if connection_error => Self::Error,
            "Disconnected" | "NoManagedPolicy" => Self::Disconnected,
            _ => Self::Unavailable,
        }
    }
    #[cfg(test)]
    fn key(self) -> String {
        match serde_json::to_value(self) {
            Ok(serde_json::Value::String(key)) => key,
            _ => unreachable!("unit-вариант сериализуется строкой"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Connectivity, DisplayStatus, Intervals, Monitor, Probe};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::time::Duration;

    /// Проверка с заданными итогами по порядку вызовов и счётчиком вызовов.
    fn scripted(results: &'static [bool]) -> (Probe, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let probe: Probe = Arc::new(move || {
            let index = counter.fetch_add(1, Ordering::SeqCst);
            let online = results[index.min(results.len() - 1)];
            Box::pin(async move { online })
        });
        (probe, calls)
    }

    async fn next(monitor: &mut Monitor) -> bool {
        tokio::time::timeout(Duration::from_secs(5), monitor.next())
            .await
            .expect("проверка завершилась")
    }

    #[tokio::test]
    async fn без_туннеля_проверки_нет() {
        let (probe, calls) = scripted(&[true]);
        let mut monitor = Monitor::new(probe);
        assert_eq!(monitor.view(), None);
        monitor.restart();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), monitor.next())
                .await
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!monitor.finish(true), "итог без туннеля не принимается");
        assert_eq!(monitor.view(), None);
    }

    #[tokio::test]
    async fn успех_и_неуспех_с_повтором() {
        let (probe, calls) = scripted(&[false, true]);
        let mut monitor = Monitor::with_intervals(
            probe,
            Intervals {
                offline_retry: Duration::from_millis(20),
                online_recheck: Duration::from_secs(60),
                network_settle: Duration::from_millis(20),
            },
        );
        assert!(monitor.set_active(true));
        assert_eq!(monitor.view(), Some(Connectivity::Checking));
        let online = next(&mut monitor).await;
        assert!(monitor.finish(online));
        assert_eq!(monitor.view(), Some(Connectivity::Offline));
        // Повтор по таймеру без действия пользователя.
        let online = next(&mut monitor).await;
        assert!(monitor.finish(online));
        assert_eq!(monitor.view(), Some(Connectivity::Online));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // Повторный успех не меняет статус.
        assert!(!monitor.finish(true));
    }

    #[tokio::test]
    async fn смена_сети_проверяет_заново_без_мигания() {
        let (probe, calls) = scripted(&[true, false]);
        let mut monitor = Monitor::with_intervals(
            probe,
            Intervals {
                offline_retry: Duration::from_secs(60),
                online_recheck: Duration::from_secs(60),
                network_settle: Duration::from_millis(20),
            },
        );
        monitor.set_active(true);
        let online = next(&mut monitor).await;
        monitor.finish(online);
        assert_eq!(monitor.view(), Some(Connectivity::Online));
        // Серия событий сети — одна проверка; до её итога статус прежний.
        monitor.restart();
        monitor.restart();
        assert_eq!(monitor.view(), Some(Connectivity::Online));
        let online = next(&mut monitor).await;
        assert!(monitor.finish(online));
        assert_eq!(monitor.view(), Some(Connectivity::Offline));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn отключение_прерывает_проверку() {
        struct Dropped(Arc<AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let started = Arc::new(tokio::sync::Notify::new());
        let dropped = Arc::new(AtomicBool::new(false));
        let (notify, flag) = (started.clone(), dropped.clone());
        let probe: Probe = Arc::new(move || {
            let (notify, guard) = (notify.clone(), Dropped(flag.clone()));
            Box::pin(async move {
                let _guard = guard;
                notify.notify_one();
                std::future::pending::<bool>().await
            })
        });
        let mut monitor = Monitor::new(probe);
        monitor.set_active(true);
        // Проверка запущена; ожидание её итога отменяется, как ветка select!.
        tokio::select! {
            _ = monitor.next() => panic!("проверка не завершается сама"),
            _ = started.notified() => {}
        }
        assert!(monitor.set_active(false));
        assert_eq!(monitor.view(), None);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !dropped.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("задача проверки прервана");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), monitor.next())
                .await
                .is_err(),
            "после отключения новая проверка не планируется"
        );
    }

    #[test]
    fn подключено_только_после_успешной_проверки() {
        use DisplayStatus as D;
        let resolve = |status, connectivity| D::resolve(true, status, false, connectivity, false);
        assert_eq!(resolve("TunnelStarting", None), D::Checking);
        assert_eq!(
            resolve("TunnelStarting", Some(Connectivity::Checking)),
            D::Checking
        );
        assert_eq!(
            resolve("TunnelStarting", Some(Connectivity::Online)),
            D::Connected
        );
        assert_eq!(
            resolve("TunnelStarting", Some(Connectivity::Offline)),
            D::NoInternet
        );
        // Без туннеля итог проверки статус не меняет.
        for status in [
            "VerifiedRules",
            "RecoveryRequired",
            "Preparing",
            "Stopping",
            "Unknown",
            "NoManagedPolicy",
            "Disconnected",
            "Connected",
        ] {
            assert_ne!(
                resolve(status, Some(Connectivity::Online)),
                D::Connected,
                "{status}"
            );
        }
        assert_eq!(
            D::resolve(false, "TunnelStarting", true, None, true),
            D::Initializing
        );
        assert_eq!(
            D::resolve(true, "RecoveryRequired", true, None, false),
            D::NetworkBlocked
        );
        assert_eq!(
            D::resolve(true, "NoManagedPolicy", false, None, true),
            D::Error
        );
        assert_eq!(
            D::resolve(true, "NoManagedPolicy", false, None, false),
            D::Disconnected
        );
        assert_eq!(resolve("Connected", None), D::Unavailable);
    }

    /// Пары RU/EN одного ключа: `key: ["RU", "EN"]` в QML.
    fn qml_texts() -> Vec<(String, String, String)> {
        let qml = include_str!("../qml/Main.qml");
        let table = qml
            .split("function statusText(key) {")
            .nth(1)
            .and_then(|rest| rest.split("\n    }\n").next())
            .expect("statusText в Main.qml");
        table
            .lines()
            .filter_map(|line| {
                let (key, rest) = line.trim().split_once(": [\"")?;
                let (ru, rest) = rest.split_once("\", \"")?;
                let (en, _) = rest.split_once("\"]")?;
                Some((key.to_owned(), ru.to_owned(), en.to_owned()))
            })
            .collect()
    }

    /// Пары RU/EN трея по ключу `display_status`; последний `return` без
    /// условия — `unavailable`.
    fn tray_texts() -> Vec<(String, String, String)> {
        let source = include_str!("application.cpp");
        let body = source
            .split("TrayState trayState(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("trayState в application.cpp");
        let text = |fragment: &str| -> Option<(String, String)> {
            let (_, rest) = fragment.split_once("english ? QStringLiteral(\"")?;
            let (en, rest) = rest.split_once("\") : QStringLiteral(\"")?;
            let (ru, _) = rest.split_once("\")")?;
            Some((ru.to_owned(), en.to_owned()))
        };
        // Без `if (`: ветка `status.isEmpty() || status == ...` тоже должна
        // попасть в перечень.
        let mut parts = body.split("status == QStringLiteral(\"");
        parts.next();
        let mut result: Vec<_> = parts
            .map(|part| {
                let (key, rest) = part.split_once("\"))").expect("ключ трея");
                let (ru, en) = text(rest).expect("пара RU/EN трея");
                (key.to_owned(), ru, en)
            })
            .collect();
        let fallback = body.rsplit("return ").next().expect("последний return");
        let (ru, en) = text(fallback).expect("пара RU/EN fallback трея");
        result.push(("unavailable".to_owned(), ru, en));
        result
    }

    #[test]
    fn совет_при_неуспехе_есть_в_каталоге_и_error_text() {
        let catalog: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/specs/diagnostic-message-catalog.json"
        ))
        .expect("каталог");
        let entry = catalog["messages"]
            .as_array()
            .expect("messages")
            .iter()
            .find(|item| item["message_key"] == super::CONNECTIVITY_FAILED)
            .expect("ключ в каталоге");
        let qml = include_str!("../qml/Main.qml");
        let error_text = qml
            .split("function errorText(key)")
            .nth(1)
            .and_then(|rest| rest.split("\n    DesktopBridge").next())
            .expect("errorText");
        let pair = format!(
            "{}: [{}, {}]",
            super::CONNECTIVITY_FAILED,
            entry["ru"],
            entry["en"]
        );
        assert!(error_text.contains(&pair), "{pair}");
        assert!(
            qml.contains(&format!(
                r#"window.displayStatus === "no_internet" ? window.errorText("{}")"#,
                super::CONNECTIVITY_FAILED
            )),
            "совет показывается под статусом"
        );
    }

    #[test]
    fn окно_и_трей_показывают_одинаковый_статус() {
        let mut expected: Vec<String> = DisplayStatus::ALL
            .iter()
            .map(|status| status.key())
            .collect();
        expected.sort_unstable();
        for (side, texts) in [("Main.qml", qml_texts()), ("application.cpp", tray_texts())] {
            let mut found: Vec<String> = texts.into_iter().map(|(key, _, _)| key).collect();
            found.sort_unstable();
            assert_eq!(found, expected, "{side}: ключи display_status");
        }
        // До первого снимка оба показывают «Инициализация…».
        assert!(
            include_str!("application.cpp")
                .contains(r#"if (status.isEmpty() || status == QStringLiteral("initializing"))"#)
        );
        assert!(
            include_str!("../qml/Main.qml")
                .contains(r#"displayStatus: state.display_status || "initializing""#)
        );
        // Перечень ключей smoke trace (tools/desktop_smoke.py) тот же.
        let smoke = include_str!("../../../tools/desktop_smoke.py");
        let listed = smoke
            .split("DISPLAY_STATUSES = frozenset(")
            .nth(1)
            .and_then(|rest| rest.split(')').next())
            .expect("DISPLAY_STATUSES в desktop_smoke.py");
        let mut smoke_keys: Vec<String> = listed
            .split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect();
        smoke_keys.sort_unstable();
        assert_eq!(
            smoke_keys, expected,
            "desktop_smoke.py: ключи display_status"
        );
        let tray = tray_texts();
        for (key, ru, en) in qml_texts() {
            let (_, tray_ru, tray_en) = tray
                .iter()
                .find(|(tray_key, _, _)| *tray_key == key)
                .expect("ключ в трее");
            assert_eq!((&ru, &en), (tray_ru, tray_en), "{key}: окно и трей");
        }
    }
}
