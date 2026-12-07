#![cfg(target_os = "linux")]
//! ADR-018 в production-цикле desktop: явные «Отключить» (окно, трей),
//! «Выйти и отключиться», SIGTERM и отмена подключения действием пользователя
//! выполняют Stop, а после подтверждённой остановки — Unlock. Непредвиденный
//! обрыв и `stop` с `reconnect` оставляют блокировку kill switch; блокировку
//! прошлого запуска backend находит сам. Helper — fake `Network1` на частной
//! шине с моделью kill switch (Stop оставляет `RecoveryRequired`, снимает её
//! только Unlock).
//!
//! Адрес системной шины читается из окружения процесса, а `set_var` в этом
//! крейте недоступен (`unsafe_code = "deny"`): сценарий выполняется в дочернем
//! процессе того же тестового бинарника с собственным окружением.

use serde_json::{Value, json};
use std::{
    cell::RefCell,
    fs,
    io::BufRead,
    io::BufReader,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use yonik_desktop::{DesktopHost, HostConfig};
use yonik_linux::{helper_test_support::FakeHelper, system_client::State};

/// Адрес частной шины fake helper; задан только родительским тестом.
const HELPER_BUS: &str = "YONIK_TEST_FAKE_HELPER_BUS";
const INNER: &str = "явное_отключение_снимает_блокировку_в_дочернем_процессе";
const DEADLINE: Duration = Duration::from_secs(15);
const KEY: [u8; 32] = [81; 32];

struct Directory(PathBuf);
impl Directory {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "yonik-disconnect-unlock-{tag}-{}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("собственный каталог");
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Bus(Child);
impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn явное_отключение_снимает_блокировку() {
    let mut daemon = Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--print-address=1"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("частная шина");
    let mut address = String::new();
    BufReader::new(daemon.stdout.take().expect("stdout шины"))
        .read_line(&mut address)
        .expect("адрес шины");
    let _bus = Bus(daemon);
    let address = address.trim();
    let output = Command::new(std::env::current_exe().expect("тестовый бинарник"))
        .args([
            "--exact",
            INNER,
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env("DBUS_SYSTEM_BUS_ADDRESS", address)
        .env(HELPER_BUS, address)
        .output()
        .expect("дочерний прогон");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "дочерний прогон: {}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Пункт трея «Отключить» в application.cpp: доступен при `can_stop` или при
/// `network_lock` без `system_busy`, но не во время Stop явного отключения
/// (`Stopping` при `system_busy`); при сессии отправляет `stop`, иначе
/// `system_unlock`. Поведение проверяет сценарий с fake helper через
/// [`tray_disconnect`], а этот тест сверяет, что Qt-обработчик следует тому же
/// правилу.
#[test]
fn трей_отключает_и_разблокирует_по_правилу_backend() {
    let source = include_str!("../src/application.cpp");
    let stop = source
        .split("QObject::connect(stopAction, &QAction::triggered")
        .nth(1)
        .and_then(|rest| rest.split("});").next())
        .expect("обработчик «Отключить» в трее");
    assert!(stop.contains(r#"{\"command\":\"stop\"}"#), "{stop}");
    assert!(
        stop.contains(r#"{\"command\":\"system_unlock\"}"#),
        "{stop}"
    );
    assert!(stop.contains("can_stop"), "{stop}");
    // Явное «Отключить» трея — обычный `stop`, без `reconnect`.
    assert!(!stop.contains("reconnect"), "{stop}");
    let enabled = source
        .split("const bool networkLocked")
        .nth(1)
        .and_then(|rest| rest.split("updateTrayLabels();").next())
        .expect("доступность «Отключить» в трее");
    for key in [
        "can_stop",
        "networkLocked",
        "system_busy",
        "\"Stopping\"",
        "stopAction->setEnabled(!disconnecting",
    ] {
        assert!(enabled.contains(key), "{enabled}");
    }
    let tray = source
        .split("TrayState trayState(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("trayState");
    // Порядок «блокировка раньше «Отключено»» задаёт backend в
    // `display_status` (ADR-021); трей только переводит ключ в текст.
    let locked = tray
        .split("if (status == QStringLiteral(\"network_blocked\"))")
        .nth(1)
        .and_then(|rest| rest.split("if (status ==").next())
        .expect("блокировка в статусе трея");
    assert!(locked.contains("Сеть заблокирована"), "{locked}");
    assert!(locked.contains("TrayIcon::Attention"), "{locked}");
}

/// Без трея (GNOME без AppIndicator) выход доступен из окна: закрытие окна —
/// «Выйти и отключиться», как пункт трея, а не игнорируемое действие; в
/// настройках есть та же кнопка. Временная потеря трея (перезапуск
/// tray-host) выходом не считается. Несостоявшийся выход — сбой Stop
/// (`quit_failed`, шаги 17 и 18 сценария) или сбой Unlock
/// (`network_unlock_failed`) — объясняется на главном экране, куда окно
/// переключается само (T20). Поведение сквозь Qt проверяют сценарии
/// `close-quit`, `stop-failed-*` и `unlock-failed-*` в `system_smoke.py`;
/// этот тест — только сверка порядка веток обработчика.
#[test]
fn выход_доступен_без_трея() {
    let source = include_str!("../src/application.cpp");
    let close = source
        .split("event->type() == QEvent::Close")
        .nth(1)
        .and_then(|rest| rest.split("return true;").next())
        .expect("обработчик закрытия окна");
    let position = |needle: &str| {
        let found: Vec<_> = close.match_indices(needle).map(|(at, _)| at).collect();
        assert_eq!(found.len(), 1, "{needle} ровно один раз: {close}");
        found[0]
    };
    // Трей есть — сворачивание; трей был в сеансе — окно остаётся; трея не
    // было с запуска — выход. Окно без трея не прячется ни в одной ветке.
    let tray = position("QSystemTrayIcon::isSystemTrayAvailable()");
    let hide = position("window_.hide();");
    let seen = position("else if (traySeen_)");
    let keep = position("window_.show();");
    let shutdown = position("bridge_.shutdown();");
    assert!(
        tray < hide && hide < seen && seen < keep && keep < shutdown,
        "{close}"
    );
    for watched in [
        "traySeen = true;",
        "traySeen = traySeen || QSystemTrayIcon::isSystemTrayAvailable();",
    ] {
        assert!(source.contains(watched), "{watched}");
    }
    let quit = source
        .split("QObject::connect(quitAction, &QAction::triggered")
        .nth(1)
        .and_then(|rest| rest.split("});").next())
        .expect("пункт трея «Выйти и отключиться»");
    assert!(quit.contains("bridge->shutdown();"), "{quit}");

    let qml = include_str!("../qml/Main.qml");
    let button = qml
        .split(r#"objectName: "settingsQuitButton""#)
        .nth(1)
        .and_then(|rest| rest.split('}').next())
        .expect("кнопка выхода в настройках");
    assert!(button.contains("backend.shutdown()"), "{button}");
    assert!(
        button.contains(r#"window.tr("Выйти и отключиться", "Quit and Disconnect")"#),
        "{button}"
    );
    let hint = qml
        .split(r#"objectName: "mainQuitFailedLabel""#)
        .nth(1)
        .and_then(|rest| rest.split("SmallLabel {").next())
        .expect("подсказка несостоявшегося выхода");
    assert!(hint.contains("window.state.quit_failed"), "{hint}");
    // Сбой Stop и сбой Unlock при выходе одинаково переводят окно на главный
    // экран, где видны `mainQuitFailedLabel` и карточка блокировки.
    let unlock_failed = qml
        .split("const unlockFailed = ")
        .nth(1)
        .and_then(|rest| rest.split("\n            if (").next())
        .expect("переход сбоя Unlock");
    assert!(
        unlock_failed.contains(r#"next.network_lock === "network_unlock_failed""#)
            && unlock_failed.contains(r#"state.network_lock !== "network_unlock_failed""#),
        "{unlock_failed}"
    );
    let switch = qml
        .split("if (!next.closed && ((next.quit_failed && !state.quit_failed) || unlockFailed)) {")
        .nth(1)
        .and_then(|rest| rest.split('}').next())
        .expect("переход на главный экран при несостоявшемся выходе");
    assert!(switch.contains("page = 0"), "{switch}");
    assert!(switch.contains(r#"settingsSection = """#), "{switch}");
    let lock = qml
        .split(r#"objectName: "mainNetworkLockLabel""#)
        .nth(1)
        .and_then(|rest| rest.split("SmallLabel {").next())
        .expect("карточка блокировки на главном экране");
    assert!(lock.contains("window.state.network_lock"), "{lock}");
}

/// «Переподключиться» останавливает сессию `stop` с `reconnect` (Stop без
/// Unlock): явный `stop` снял бы блокировку kill switch и до новой сессии
/// трафик шёл бы мимо VPN. Сценарий с fake helper — шаг 5 ниже.
#[test]
fn переподключение_останавливает_без_снятия_блокировки() {
    let source = include_str!("../qml/Main.qml");
    let reconnect = source
        .split("function reconnectRouting() {")
        .nth(1)
        .and_then(|rest| rest.split("\n    }\n").next())
        .expect("reconnectRouting");
    assert!(
        reconnect.contains(r#"JSON.stringify({command: "stop", reconnect: true})"#),
        "{reconnect}"
    );
    assert!(!reconnect.contains(r#"command: "stop"}"#), "{reconnect}");
    let continuation = source
        .split("function continueReconnect(next) {")
        .nth(1)
        .and_then(|rest| rest.split("\n    }\n").next())
        .expect("continueReconnect");
    assert!(continuation.contains(r#"command: "routing_apply""#));
    assert!(!continuation.contains("system_unlock"), "{continuation}");
}

/// Главный экран во время Stop явного отключения (`Stopping` при
/// `system_busy`, сценарий 12): кнопка «Отключение…» недоступна, а не
/// «Отключить» рядом с «Состояние сети неизвестно» (user-flow-11).
#[test]
fn главная_кнопка_показывает_отключение_без_повтора() {
    let source = include_str!("../qml/Main.qml");
    assert!(
        source.contains(
            r#"readonly property bool disconnecting: state.can_stop && state.system_busy && state.status === "Stopping""#
        ),
        "признак отключения в Main.qml"
    );
    let action = source
        .split("readonly property string actionText:")
        .nth(1)
        .and_then(|rest| rest.split("property string language").next())
        .expect("actionText");
    assert!(
        action
            .trim_start()
            .starts_with(r#"disconnecting ? tr("Отключение…", "Stopping…")"#),
        "{action}"
    );
    let button = source
        .split(r#"objectName: "mainConnectButton""#)
        .nth(1)
        .and_then(|rest| rest.split("onClicked").next())
        .expect("главная кнопка");
    assert!(button.contains("!window.disconnecting"), "{button}");
}

/// Снимки одного host: ожидание с полным журналом для проверки переходов.
struct Probe {
    host: DesktopHost,
    receiver: mpsc::Receiver<String>,
    seen: RefCell<Vec<Value>>,
}
impl Probe {
    fn start(directory: &Directory) -> Self {
        // Проверка связности туннеля (ADR-021) без внешней сети.
        let config = HostConfig::new(directory.0.clone(), directory.0.join("engines"))
            .with_ephemeral_key(KEY)
            .with_connectivity_probe(|| std::future::ready(true));
        let (sender, receiver) = mpsc::channel();
        let host = DesktopHost::start(config, move |value| {
            let _ = sender.send(value.clone());
        })
        .expect("backend thread");
        Self {
            host,
            receiver,
            seen: RefCell::new(Vec::new()),
        }
    }
    fn last(&self) -> Value {
        self.seen.borrow().last().cloned().unwrap_or(Value::Null)
    }
    /// Индекс следующего снимка: начало окна для `since`.
    fn mark(&self) -> usize {
        self.seen.borrow().len()
    }
    fn since(&self, mark: usize) -> Vec<Value> {
        self.seen.borrow()[mark..].to_vec()
    }
    // Сначала проверяется последний уже полученный снимок: следующего может не быть.
    fn wait(&self, what: &str, predicate: &dyn Fn(&Value) -> bool) -> Value {
        let last = self.last();
        if predicate(&last) {
            return last;
        }
        let deadline = Instant::now() + DEADLINE;
        loop {
            let Ok(snapshot) = self
                .receiver
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            else {
                let last = self.last();
                panic!(
                    "{what}: нет снимка до deadline: status={} system_state={} network_lock={} error={} connection_error={} can_stop={} system_busy={} closed={}",
                    last["status"],
                    last["system_state"],
                    last["network_lock"],
                    last["error"],
                    last["connection_error"],
                    last["can_stop"],
                    last["system_busy"],
                    last["closed"]
                );
            };
            let value: Value = serde_json::from_str(&snapshot).expect("JSON DTO");
            self.seen.borrow_mut().push(value.clone());
            if predicate(&value) {
                return value;
            }
        }
    }
    /// Принимает снимки в течение `period`, не дожидаясь условия.
    fn drain(&self, period: Duration) {
        let deadline = Instant::now() + period;
        while let Ok(snapshot) = self
            .receiver
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            let value: Value = serde_json::from_str(&snapshot).expect("JSON DTO");
            self.seen.borrow_mut().push(value);
        }
    }
    fn send(&self, command: Value) {
        self.host
            .dispatch(&command.to_string())
            .expect("команда принята");
    }
    fn select_saved_profile(&self) {
        let snapshot = self.wait("профиль", &|v| {
            v["profiles"]
                .as_array()
                .is_some_and(|items| !items.is_empty())
                && v["busy"] == false
        });
        self.send(
            json!({"command":"select_profile", "id":snapshot["profiles"][0]["id"], "revision":snapshot["revision"]}),
        );
        self.wait("можно подключиться", &|v| {
            v["can_connect"] == true
        });
    }
    fn connect(&self) {
        self.wait("можно подключиться", &|v| {
            v["can_connect"] == true
        });
        self.send(json!({"command":"connect"}));
        // До итога проверки связности (ADR-021) приходят ещё снимки: сценарии
        // ниже считают переходы уже после «Подключено».
        let active = self.wait("туннель", &|v| {
            v["status"] == "TunnelStarting"
                && v["system_busy"] == false
                && v["display_status"] == "connected"
        });
        assert_eq!(active["can_stop"], true);
        assert!(active["network_lock"].is_null(), "{active}");
    }
}

/// Stop и Unlock среди вызовов helper после `mark`.
fn effects(helper: &FakeHelper, mark: usize) -> Vec<&'static str> {
    helper.calls()[mark..]
        .iter()
        .copied()
        .filter(|method| matches!(*method, "Stop" | "Unlock"))
        .collect()
}

fn disconnected(v: &Value) -> bool {
    v["status"] == "NoManagedPolicy" && v["can_stop"] == false && v["system_busy"] == false
}

/// «Отключить» в трее по правилу application.cpp (см.
/// `трей_отключает_и_разблокирует_по_правилу_backend`).
fn tray_disconnect(probe: &Probe) {
    let snapshot = probe.last();
    let session = snapshot["can_stop"] == true;
    let locked = !snapshot["network_lock"].is_null() && snapshot["system_busy"] == false;
    let disconnecting = snapshot["system_busy"] == true && snapshot["status"] == "Stopping";
    assert!(
        !disconnecting && (session || locked),
        "«Отключить» в трее недоступно: {snapshot}"
    );
    probe.send(if session {
        json!({"command":"stop"})
    } else {
        json!({"command":"system_unlock"})
    });
}

/// Ждёт вызова `method` у fake helper после `mark`.
fn wait_call(helper: &FakeHelper, mark: usize, method: &str) {
    let deadline = Instant::now() + DEADLINE;
    while !helper.calls()[mark..].contains(&method) {
        assert!(Instant::now() < deadline, "нет вызова {method}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// SIGTERM собственному процессу: его ловит обработчик backend.
fn terminate() {
    rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM)
        .expect("SIGTERM себе");
}

#[test]
#[ignore = "запускается только родительским тестом с частной шиной fake helper"]
fn явное_отключение_снимает_блокировку_в_дочернем_процессе() {
    let Some(address) = std::env::var(HELPER_BUS).ok() else {
        return;
    };
    // Fake helper обслуживается собственным runtime до конца сценария.
    let (helper_tx, helper_rx) = mpsc::channel();
    let (stop_helper, helper_stopped) = tokio::sync::oneshot::channel::<()>();
    let helper_thread = thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime fake helper")
            .block_on(async move {
                let helper = FakeHelper::new(&address).await.expect("fake helper");
                helper_tx.send(helper.clone()).expect("handle helper");
                let _ = helper_stopped.await;
                // Дальше сервис на шине неизвестен, как без установленного helper.
                helper.release().await.expect("имя helper освобождено");
            });
    });
    let helper = helper_rx.recv_timeout(DEADLINE).expect("fake helper готов");
    let directory = Directory::new("child");

    let probe = Probe::start(&directory);
    probe.wait("готовность", &|v| v["ready"] == true);
    // State при запуске: блокировки нет — «Отключено» без карточки.
    let initial = probe.wait("State запуска", &|v| {
        v["status"] == "NoManagedPolicy"
    });
    assert!(initial["network_lock"].is_null(), "{initial}");
    assert_eq!(initial["system_busy"], false, "{initial}");
    assert!(helper.calls().contains(&"State"));
    assert!(effects(&helper, 0).is_empty());
    // Локальный импорт фиксируется только после резервной копии хранилища.
    fs::DirBuilder::new()
        .mode(0o700)
        .create(directory.0.join("copies"))
        .expect("каталог копии");
    probe.send(
        json!({"command":"maintenance_start", "request_id":9001, "operation":"backup",
        "destination":directory.0.join("copies/before-local.sqlite"), "revision":0}),
    );
    let backup = probe.wait("резервная копия", &|v| {
        v["maintenance_ack"]["request_id"] == 9001
            && matches!(
                v["maintenance_ack"]["phase"].as_str(),
                Some("complete" | "failed")
            )
    });
    assert_eq!(backup["maintenance_ack"]["error"], Value::Null);
    probe.send(
        json!({"command":"import_text", "name":"Текст", "text":"trojan://fixture@192.0.2.1:443#Первый"}),
    );
    probe.wait("отчёт импорта", &|v| {
        v["pending"]["accepted"] == 1
    });
    probe.send(json!({"command":"approve_refresh"}));
    probe.wait("импорт сохранён", &|v| {
        v["pending"].is_null() && v["total"] == 1
    });
    probe.select_saved_profile();

    // 1. «Отключить» (трей, обычный `stop`): Stop, затем Unlock; блокировка
    // не мелькает карточкой.
    probe.connect();
    let calls = helper.calls().len();
    let snapshots = probe.mark();
    tray_disconnect(&probe);
    let stopped = probe.wait("отключено", &disconnected);
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);
    assert_eq!(stopped["can_unlock"], false, "{stopped}");
    assert!(stopped["network_lock"].is_null(), "{stopped}");
    assert!(stopped["connection_error"].is_null(), "{stopped}");
    for snapshot in probe.since(snapshots) {
        assert!(
            snapshot["network_lock"].is_null(),
            "во время отключения нет карточки блокировки: {snapshot}"
        );
    }

    // 2. Сбой Unlock: не «Отключено», а «Сеть заблокирована» с повтором и Connect.
    probe.connect();
    helper.fail_next_unlock("unavailable");
    let calls = helper.calls().len();
    probe.send(json!({"command":"stop"}));
    let locked = probe.wait("блокировка после сбоя Unlock", &|v| {
        v["network_lock"] == "network_unlock_failed" && v["system_busy"] == false
    });
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);
    assert_eq!(locked["can_stop"], false, "{locked}");
    assert_eq!(locked["can_unlock"], true, "{locked}");
    assert_eq!(
        locked["can_connect"], true,
        "Подключить остаётся доступным: {locked}"
    );
    assert_eq!(locked["connection_error"], "system_unavailable", "{locked}");
    assert!(
        !matches!(
            locked["status"].as_str(),
            Some("NoManagedPolicy" | "Disconnected")
        ),
        "{locked}"
    );
    // Без активной сессии фонового опроса нет (ADR-008): блокировку
    // подтверждает ручной State, причина сохраняется.
    probe.send(json!({"command":"system_state"}));
    let confirmed = probe.wait("State после сбоя", &|v| {
        v["status"] == "RecoveryRequired" && v["system_busy"] == false
    });
    assert_eq!(confirmed["network_lock"], "network_unlock_failed");
    assert_eq!(
        effects(&helper, calls),
        ["Stop", "Unlock"],
        "повтора без действия нет"
    );
    // «Подключить» из заблокированного состояния, затем обычное «Отключить».
    probe.connect();
    let calls = helper.calls().len();
    probe.send(json!({"command":"stop"}));
    probe.wait("отключено после повторного подключения", &disconnected);
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);

    // 3. Непредвиденный обрыв (worker упал): блокировка остаётся, Unlock нет.
    probe.connect();
    let calls = helper.calls().len();
    helper.set_state(Some(State::RecoveryRequired));
    let lost = probe.wait("обрыв", &|v| {
        v["status"] == "RecoveryRequired" && v["system_busy"] == false
    });
    assert_eq!(lost["can_stop"], false, "{lost}");
    assert_eq!(
        lost["network_lock"], "network_lock_connection_lost",
        "{lost}"
    );
    assert_eq!(lost["can_connect"], true, "{lost}");
    // Дольше интервала опроса: блокировку никто не снимает сам, а после
    // обрыва сессии фоновый State не идёт (ADR-008) — её меняют только
    // действия пользователя.
    let polls = helper.calls().len();
    probe.drain(Duration::from_millis(2500));
    assert!(
        !helper.calls()[polls..].contains(&"State"),
        "без активной сессии опроса нет"
    );
    assert!(
        effects(&helper, calls).is_empty(),
        "обрыв не вызывает Stop/Unlock"
    );
    assert_eq!(probe.last()["network_lock"], "network_lock_connection_lost");
    // «Отключить» в трее без сессии — единственный Unlock.
    tray_disconnect(&probe);
    let unlocked = probe.wait("разблокировано", &disconnected);
    assert!(unlocked["network_lock"].is_null(), "{unlocked}");
    assert_eq!(effects(&helper, calls), ["Unlock"]);

    // 4. Смена сервера во время подключения — действие пользователя, а не
    // обрыв: Stop, затем Unlock, без карточки блокировки.
    probe.wait("можно подключиться", &|v| {
        v["can_connect"] == true
    });
    helper.delay_next_prepare(Duration::from_secs(2));
    let calls = helper.calls().len();
    let snapshots = probe.mark();
    probe.send(json!({"command":"connect"}));
    wait_call(&helper, calls, "Prepare");
    let preparing = probe.wait("подключение в полёте", &|v| {
        v["status"] == "Preparing"
    });
    probe.send(
        json!({"command":"select_profile", "id":preparing["selected_profile"], "revision":preparing["revision"]}),
    );
    let switched = probe.wait("отключено после смены сервера", &disconnected);
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);
    assert_eq!(switched["can_unlock"], false, "{switched}");
    assert!(!helper.calls()[calls..].contains(&"Apply"));
    for snapshot in probe.since(snapshots) {
        assert!(
            snapshot["network_lock"].is_null(),
            "смена сервера не выглядит обрывом: {snapshot}"
        );
    }

    // 5. `stop` с `reconnect`: блокировка остаётся до нового подключения, а
    // `routing_apply` («Переподключиться») в этом окне допускается.
    probe.select_saved_profile();
    probe.connect();
    let calls = helper.calls().len();
    let snapshots = probe.mark();
    probe.send(json!({"command":"stop", "reconnect":true}));
    let held = probe.wait(
        "переподключение держит блокировку",
        &|v| {
            v["can_stop"] == false && v["system_busy"] == false && v["status"] == "RecoveryRequired"
        },
    );
    assert_eq!(effects(&helper, calls), ["Stop"], "без Unlock");
    assert_eq!(held["can_unlock"], true, "{held}");
    assert_eq!(held["network_lock"], "network_locked", "{held}");
    assert!(held["connection_error"].is_null(), "не обрыв: {held}");
    for snapshot in probe.since(snapshots) {
        assert!(
            !matches!(snapshot["status"].as_str(), Some("NoManagedPolicy")),
            "блокировка не снималась: {snapshot}"
        );
    }
    probe.send(json!({
        "command":"routing_apply", "request_id":4242,
        "expected_revision":held["routing_revision"],
        "source_generation":held["source_generation"],
        "snapshot_revision":held["revision"],
        "selected_profile_id":held["selected_profile"],
    }));
    let reconnected = probe.wait("переподключено", &|v| {
        v["status"] == "TunnelStarting" && v["system_busy"] == false
    });
    assert_eq!(
        reconnected["routing_ack"]["request_id"], 4242,
        "{reconnected}"
    );
    assert!(
        reconnected["routing_ack"]["error"].is_null(),
        "{reconnected}"
    );
    assert!(reconnected["network_lock"].is_null(), "{reconnected}");
    assert_eq!(effects(&helper, calls), ["Stop"], "сеть не открывалась");
    let calls = helper.calls().len();
    probe.send(json!({"command":"stop"}));
    probe.wait("отключено после переподключения", &disconnected);
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);

    // 6. «Выйти и отключиться» со сбоем Unlock: выход не скрывает блокировку,
    // а приложение снова работает как обычно.
    probe.connect();
    helper.fail_next_unlock("authorization");
    let calls = helper.calls().len();
    let scheduler = probe.last()["scheduler_generation"].clone();
    probe.host.shutdown();
    let kept = probe.wait("выход со сбоем Unlock", &|v| {
        v["network_lock"] == "network_unlock_failed" && v["system_busy"] == false
    });
    assert_eq!(kept["closed"], false, "{kept}");
    assert_eq!(kept["connection_error"], "system_denied", "{kept}");
    // Планировщик подписок, остановленный выходом, работает снова.
    assert!(kept["scheduler_generation"].is_u64(), "{kept}");
    assert_ne!(kept["scheduler_generation"], scheduler, "{kept}");
    probe.drain(Duration::from_millis(500));
    assert_eq!(
        probe.last()["closed"],
        false,
        "приложение остаётся открытым"
    );
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);
    // Несостоявшийся выход не залипает: «Подключить» → «Отключить» не
    // завершает приложение.
    probe.connect();
    let calls = helper.calls().len();
    probe.send(json!({"command":"stop"}));
    probe.wait("отключено после несостоявшегося выхода", &disconnected);
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);
    probe.drain(Duration::from_millis(500));
    assert_eq!(probe.last()["closed"], false, "{}", probe.last());

    // 7. SIGTERM со сбоем Unlock: приложение открыто; следующий SIGTERM
    // завершает его без нового Unlock, блокировка остаётся.
    probe.connect();
    helper.fail_next_unlock("unavailable");
    let calls = helper.calls().len();
    terminate();
    let kept = probe.wait("SIGTERM со сбоем Unlock", &|v| {
        v["network_lock"] == "network_unlock_failed" && v["system_busy"] == false
    });
    assert_eq!(kept["closed"], false, "{kept}");
    probe.drain(Duration::from_millis(500));
    assert_eq!(probe.last()["closed"], false, "{}", probe.last());
    terminate();
    probe.wait("закрыто вторым SIGTERM", &|v| {
        v["closed"] == true
    });
    assert!(probe.host.wait_closed(Duration::from_secs(2)));
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);
    drop(probe);

    // 8. Новый запуск сам видит блокировку прошлого запуска (State при
    // старте, без ручного `system_state`); выход снимает её.
    let calls = helper.calls().len();
    let probe = Probe::start(&directory);
    probe.wait("готовность после перезапуска", &|v| v["ready"] == true);
    let previous = probe.wait(
        "блокировка прошлого запуска",
        &|v| v["status"] == "RecoveryRequired" && v["system_busy"] == false,
    );
    assert_eq!(previous["network_lock"], "network_locked", "{previous}");
    assert_eq!(previous["can_unlock"], true, "{previous}");
    assert_eq!(previous["can_stop"], false, "{previous}");
    assert!(
        effects(&helper, calls).is_empty(),
        "запуск ничего не меняет в сети"
    );
    probe.select_saved_profile();
    probe.connect();
    let calls = helper.calls().len();
    probe.host.shutdown();
    probe.wait("закрыто после выхода", &|v| {
        v["closed"] == true
    });
    assert!(probe.host.wait_closed(Duration::from_secs(2)));
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);
    drop(probe);

    // 9. `stop` (например, «Отключить» в трее) во время State запуска
    // отменяет его без остановки сессии, но сверка не теряется: State
    // повторяется, и блокировка прошлого запуска всё равно видна.
    helper.set_state(Some(State::RecoveryRequired));
    helper.delay_next_state(Duration::from_secs(2));
    let calls = helper.calls().len();
    let probe = Probe::start(&directory);
    probe.wait("готовность при State в полёте", &|v| {
        v["ready"] == true
    });
    wait_call(&helper, calls, "State");
    probe.send(json!({"command":"stop"}));
    let previous = probe.wait(
        "блокировка прошлого запуска после stop",
        &|v| v["status"] == "RecoveryRequired" && v["system_busy"] == false,
    );
    assert_eq!(previous["network_lock"], "network_locked", "{previous}");
    assert_eq!(previous["can_stop"], false, "{previous}");
    let states = helper.calls()[calls..]
        .iter()
        .filter(|method| **method == "State")
        .count();
    assert_eq!(states, 2, "State повторён после отмены");
    assert!(
        effects(&helper, calls).is_empty(),
        "stop без сессии ничего не меняет в сети"
    );
    let calls = helper.calls().len();
    tray_disconnect(&probe);
    probe.wait("разблокировано после повторного State", &disconnected);
    assert_eq!(effects(&helper, calls), ["Unlock"]);
    probe.host.shutdown();
    assert!(probe.host.wait_closed(DEADLINE));
    drop(probe);

    // 10. Пока идёт State запуска, состояние сети неизвестно: не «Отключено».
    helper.delay_next_state(Duration::from_millis(1500));
    let calls = helper.calls().len();
    let probe = Probe::start(&directory);
    let pending = probe.wait("готовность при State в полёте", &|v| {
        v["ready"] == true
    });
    assert_eq!(pending["status"], "Unknown", "{pending}");
    assert_eq!(pending["system_state"], "Unknown", "{pending}");
    assert_eq!(pending["system_busy"], false, "{pending}");
    assert!(pending["error"].is_null(), "{pending}");
    probe.wait("State запуска ответил", &|v| {
        v["status"] == "NoManagedPolicy"
    });
    for snapshot in probe.since(0) {
        assert!(
            snapshot["ready"] == false || snapshot["status"] != "Disconnected",
            "до ответа helper нет «Отключено»: {snapshot}"
        );
    }
    assert!(effects(&helper, calls).is_empty());
    probe.host.shutdown();
    assert!(probe.host.wait_closed(DEADLINE));
    drop(probe);

    // 11. Ошибка State запуска при доступном helper — `Unknown` с причиной,
    // а не молчаливое «Отключено»; ручной State её снимает.
    helper.fail_next_state("busy");
    let calls = helper.calls().len();
    let probe = Probe::start(&directory);
    let failed = probe.wait("ошибка State запуска", &|v| {
        v["ready"] == true && v["connection_error"] == "busy"
    });
    assert_eq!(failed["status"], "Unknown", "{failed}");
    assert_eq!(failed["system_state"], "Unknown", "{failed}");
    assert_eq!(failed["error"], "busy", "{failed}");
    assert_eq!(failed["system_busy"], false, "{failed}");
    assert_eq!(failed["can_stop"], false, "{failed}");
    assert!(failed["network_lock"].is_null(), "{failed}");
    probe.send(json!({"command":"system_state"}));
    probe.wait("State после ошибки запуска", &|v| {
        v["status"] == "NoManagedPolicy" && v["system_busy"] == false
    });
    assert!(effects(&helper, calls).is_empty());
    probe.host.shutdown();
    assert!(probe.host.wait_closed(DEADLINE));
    drop(probe);

    // 12. Пока идёт Stop явного «Отключить», статус — «Отключение…»
    // (`Stopping`), а не неизвестное состояние с кнопкой «Отключить»; трей
    // повтор не предлагает. `stop` с `reconnect` — не отключение: `Unknown`.
    let probe = Probe::start(&directory);
    probe.wait(
        "State запуска перед отключением",
        &|v| v["status"] == "NoManagedPolicy",
    );
    probe.select_saved_profile();
    probe.connect();
    helper.delay_next_stop(Duration::from_millis(1500));
    let calls = helper.calls().len();
    let snapshots = probe.mark();
    tray_disconnect(&probe);
    let stopping = probe.wait(
        "Stop явного отключения в полёте",
        &|v| v["status"] == "Stopping" && v["system_busy"] == true,
    );
    assert_eq!(stopping["can_stop"], true, "{stopping}");
    assert_eq!(stopping["system_state"], "Unknown", "{stopping}");
    assert!(stopping["network_lock"].is_null(), "{stopping}");
    assert!(stopping["connection_error"].is_null(), "{stopping}");
    wait_call(&helper, calls, "Stop");
    assert_eq!(
        probe.last()["status"],
        "Stopping",
        "Stop ещё идёт: {}",
        probe.last()
    );
    probe.wait("отключено после «Отключение…»", &disconnected);
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);
    for snapshot in probe.since(snapshots) {
        if disconnected(&snapshot) {
            break;
        }
        assert_eq!(
            snapshot["status"], "Stopping",
            "до «Отключено» — только «Отключение…»: {snapshot}"
        );
        assert!(snapshot["network_lock"].is_null(), "{snapshot}");
    }
    probe.connect();
    helper.delay_next_stop(Duration::from_millis(500));
    let calls = helper.calls().len();
    let snapshots = probe.mark();
    probe.send(json!({"command":"stop", "reconnect":true}));
    probe.wait(
        "переподключение держит блокировку",
        &|v| v["status"] == "RecoveryRequired" && v["system_busy"] == false,
    );
    assert_eq!(effects(&helper, calls), ["Stop"], "без Unlock");
    assert!(
        probe
            .since(snapshots)
            .iter()
            .all(|snapshot| snapshot["status"] != "Stopping"),
        "переподключение не показывает «Отключение…»"
    );
    // Новое подключение не последовало: блокировку снимает «Отключить» трея.
    let calls = helper.calls().len();
    tray_disconnect(&probe);
    probe.wait("разблокировано после переподключения", &disconnected);
    assert_eq!(effects(&helper, calls), ["Unlock"]);
    probe.host.shutdown();
    assert!(probe.host.wait_closed(DEADLINE));
    drop(probe);

    // 13. Избранное во время подключения не меняет политику (T18-3): подключение
    // не отменяется, ни Stop, ни Unlock.
    let probe = Probe::start(&directory);
    probe.wait("State запуска перед избранным", &|v| {
        v["status"] == "NoManagedPolicy"
    });
    probe.select_saved_profile();
    helper.delay_next_prepare(Duration::from_secs(1));
    let calls = helper.calls().len();
    probe.send(json!({"command":"connect"}));
    wait_call(&helper, calls, "Prepare");
    let preparing = probe.wait("подключение в полёте", &|v| {
        v["status"] == "Preparing"
    });
    let row = &preparing["profiles"][0];
    probe.send(json!({
        "command":"catalog_favorite", "kind":row["kind"], "id":row["id"],
        "page":preparing["catalog_page"], "value":true,
    }));
    let active = probe.wait(
        "подключено вместе с избранным",
        &|v| v["status"] == "TunnelStarting" && v["system_busy"] == false,
    );
    assert_eq!(active["can_stop"], true, "{active}");
    assert!(active["network_lock"].is_null(), "{active}");
    assert!(helper.calls()[calls..].contains(&"Apply"));
    assert!(effects(&helper, calls).is_empty(), "избранное не отключает");
    probe.wait("избранное сохранено", &|v| {
        v["profiles"][0]["favorite"] == true
    });
    let calls = helper.calls().len();
    probe.send(json!({"command":"stop"}));
    probe.wait("отключено после избранного", &disconnected);
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);

    // 14. Отмена подключения не действием отключения (обновление данных
    // источника, как смена ревизии подписки или сети) — Stop без Unlock:
    // блокировка держится (`network_lock_connection_lost`), сеть не открыта.
    probe.wait("можно подключиться", &|v| {
        v["can_connect"] == true
    });
    helper.delay_next_prepare(Duration::from_secs(2));
    let calls = helper.calls().len();
    let snapshots = probe.mark();
    probe.send(json!({"command":"connect"}));
    wait_call(&helper, calls, "Prepare");
    probe.wait("подключение в полёте", &|v| {
        v["status"] == "Preparing"
    });
    probe.send(json!({"command":"reload"}));
    let kept = probe.wait(
        "блокировка после автоматической отмены",
        &|v| v["network_lock"] == "network_lock_connection_lost" && v["system_busy"] == false,
    );
    assert_eq!(effects(&helper, calls), ["Stop"], "без Unlock");
    assert_eq!(kept["can_unlock"], true, "{kept}");
    assert_eq!(kept["can_stop"], false, "{kept}");
    assert!(!helper.calls()[calls..].contains(&"Apply"));
    assert!(
        probe
            .since(snapshots)
            .iter()
            .all(|snapshot| snapshot["status"] != "Stopping"),
        "отмена не показывается отключением"
    );
    let calls = helper.calls().len();
    tray_disconnect(&probe);
    probe.wait("разблокировано после автоматической отмены", &disconnected);
    assert_eq!(effects(&helper, calls), ["Unlock"]);

    // 15. Выход с неудачным Stop: `cleanup_failed`, приложение открыто,
    // планировщик возобновлён, а следующий `stop` — не выход.
    probe.select_saved_profile();
    probe.connect();
    helper.fail_next_stop("unavailable");
    let calls = helper.calls().len();
    let scheduler = probe.last()["scheduler_generation"].clone();
    probe.host.shutdown();
    let failed = probe.wait("выход с неудачным Stop", &|v| {
        v["error"] == "cleanup_failed" && v["system_busy"] == false
    });
    assert_eq!(failed["closed"], false, "{failed}");
    assert_eq!(failed["can_stop"], true, "{failed}");
    assert_eq!(failed["quit_failed"], true, "{failed}");
    assert!(failed["scheduler_generation"].is_u64(), "{failed}");
    assert_ne!(failed["scheduler_generation"], scheduler, "{failed}");
    assert_eq!(effects(&helper, calls), ["Stop"], "Unlock без Stop нет");
    probe.drain(Duration::from_millis(500));
    assert_eq!(probe.last()["closed"], false, "{}", probe.last());
    let calls = helper.calls().len();
    probe.send(json!({"command":"stop"}));
    let stopped = probe.wait("отключено после cleanup_failed", &disconnected);
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);
    // `stop` возвращает обычный выход: шаг 16 выходит со Stop и Unlock.
    assert_eq!(stopped["quit_failed"], false, "{stopped}");
    probe.drain(Duration::from_millis(500));
    assert_eq!(probe.last()["closed"], false, "{}", probe.last());

    // 16. Выход в окне `reconnect` (новое подключение не ушло) — явное
    // отключение (T18-4): Unlock до закрытия.
    probe.connect();
    let calls = helper.calls().len();
    probe.send(json!({"command":"stop", "reconnect":true}));
    let held = probe.wait(
        "переподключение держит блокировку",
        &|v| v["status"] == "RecoveryRequired" && v["system_busy"] == false,
    );
    assert_eq!(held["network_lock"], "network_locked", "{held}");
    probe.host.shutdown();
    probe.wait(
        "закрыто после выхода в окне переподключения",
        &|v| v["closed"] == true,
    );
    assert!(probe.host.wait_closed(Duration::from_secs(2)));
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);
    drop(probe);

    // 17. Выход с неудачным Stop (helper упал или недоступен), затем повторный
    // выход: приложение закрывается без нового Stop и без Unlock — сессия
    // брошена, как при потере controller, блокировка остаётся (ADR-018, T20).
    let probe = Probe::start(&directory);
    probe.wait(
        "State запуска перед выходом со сбоем Stop",
        &|v| v["status"] == "NoManagedPolicy",
    );
    probe.select_saved_profile();
    probe.connect();
    helper.fail_next_stop("unavailable");
    let calls = helper.calls().len();
    probe.host.shutdown();
    let failed = probe.wait("выход с неудачным Stop", &|v| {
        v["error"] == "cleanup_failed" && v["system_busy"] == false
    });
    assert_eq!(failed["quit_failed"], true, "{failed}");
    assert_eq!(failed["closed"], false, "{failed}");
    assert_eq!(failed["can_stop"], true, "{failed}");
    // Дольше интервала опроса: State активной сессии идёт, а выход не залип.
    probe.drain(Duration::from_millis(2500));
    assert_eq!(probe.last()["closed"], false, "{}", probe.last());
    assert_eq!(probe.last()["quit_failed"], true, "{}", probe.last());
    probe.host.shutdown();
    probe.wait("закрыто повторным выходом", &|v| {
        v["closed"] == true
    });
    assert!(probe.host.wait_closed(Duration::from_secs(2)));
    assert_eq!(
        effects(&helper, calls),
        ["Stop"],
        "повторный выход без Stop и Unlock"
    );
    drop(probe);

    // 18. То же для SIGTERM. Helper обнаружил потерю controller: TUN
    // остановлен, блокировка kill switch осталась и видна при запуске.
    helper.set_state(Some(State::RecoveryRequired));
    let probe = Probe::start(&directory);
    let previous = probe.wait(
        "блокировка после брошенной сессии",
        &|v| v["status"] == "RecoveryRequired" && v["system_busy"] == false,
    );
    assert_eq!(previous["network_lock"], "network_locked", "{previous}");
    assert_eq!(previous["quit_failed"], false, "{previous}");
    probe.select_saved_profile();
    probe.connect();
    helper.fail_next_stop("unavailable");
    let calls = helper.calls().len();
    terminate();
    let failed = probe.wait("SIGTERM с неудачным Stop", &|v| {
        v["error"] == "cleanup_failed" && v["system_busy"] == false
    });
    assert_eq!(failed["quit_failed"], true, "{failed}");
    assert_eq!(failed["closed"], false, "{failed}");
    probe.drain(Duration::from_millis(500));
    assert_eq!(probe.last()["closed"], false, "{}", probe.last());
    terminate();
    probe.wait("закрыто вторым SIGTERM", &|v| {
        v["closed"] == true
    });
    assert!(probe.host.wait_closed(Duration::from_secs(2)));
    assert_eq!(
        effects(&helper, calls),
        ["Stop"],
        "второй SIGTERM без Stop и Unlock"
    );
    drop(probe);

    // 19. Повторный выход, пока Stop выхода или «Отключить» ещё в полёте
    // (helper медлит, крестик без трея нажат дважды): идущий Stop не
    // отменяется и не перезапускается с новым дедлайном — один Stop, затем
    // Unlock, приложение закрыто (T20).
    helper.set_state(Some(State::NoManagedPolicy));
    for first in ["shutdown", "stop"] {
        let probe = Probe::start(&directory);
        probe.wait(
            "State запуска перед повторным выходом",
            &|v| v["status"] == "NoManagedPolicy",
        );
        probe.select_saved_profile();
        probe.connect();
        helper.delay_next_stop(Duration::from_millis(1500));
        let calls = helper.calls().len();
        if first == "shutdown" {
            probe.host.shutdown();
        } else {
            probe.send(json!({"command":"stop"}));
        }
        probe.wait("Stop в полёте", &|v| {
            v["status"] == "Stopping" && v["system_busy"] == true
        });
        wait_call(&helper, calls, "Stop");
        probe.host.shutdown();
        let closed = probe.wait("закрыто после одного Stop", &|v| {
            v["closed"] == true
        });
        assert_eq!(closed["quit_failed"], false, "{closed}");
        assert!(probe.host.wait_closed(Duration::from_secs(2)));
        assert_eq!(
            effects(&helper, calls),
            ["Stop", "Unlock"],
            "{first}, затем выход: Stop не перезапускается"
        );
        drop(probe);
    }

    drop(stop_helper);
    helper_thread.join().expect("поток fake helper");

    // 20. Helper не установлен (сервис на шине неизвестен): State запуска —
    // «Отключено» без ошибки и без «Разблокировать сеть» (T18-1, T18-5).
    let probe = Probe::start(&directory);
    let absent = probe.wait("State запуска без helper", &|v| {
        v["ready"] == true && v["status"] == "Disconnected"
    });
    assert_eq!(absent["system_state"], "Unknown", "{absent}");
    assert!(absent["error"].is_null(), "{absent}");
    assert!(absent["connection_error"].is_null(), "{absent}");
    assert_eq!(absent["can_unlock"], false, "{absent}");
    assert!(absent["network_lock"].is_null(), "{absent}");
    probe.host.shutdown();
    assert!(probe.host.wait_closed(DEADLINE));
}
