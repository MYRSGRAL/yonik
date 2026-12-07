#![cfg(target_os = "linux")]
//! ADR-018 в production-цикле desktop: явные «Отключить» (окно, трей) и
//! «Выйти и отключиться» выполняют Stop, а после подтверждённой остановки —
//! Unlock. Непредвиденный обрыв оставляет блокировку kill switch. Helper —
//! fake `Network1` на частной шине с моделью kill switch (Stop оставляет
//! `RecoveryRequired`, снимает её только Unlock).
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

/// Трей использует ту же команду `stop`; без сессии его «Отключить» снимает
/// оставшуюся блокировку, а статус блокировки не выдаётся за «Отключено».
#[test]
fn трей_отключает_и_разблокирует_той_же_командой() {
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
    let tray = source
        .split("TrayState trayState(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("trayState");
    let locked = tray
        .find("network_lock")
        .expect("блокировка в статусе трея");
    let disconnected = tray.find("\"Отключено\"").expect("«Отключено» в трее");
    assert!(
        locked < disconnected,
        "блокировка проверяется раньше «Отключено»"
    );
    assert!(tray.contains("Сеть заблокирована"));
}

/// «Переподключиться» останавливает сессию без Unlock: явный `stop` снял бы
/// блокировку kill switch и до новой сессии трафик шёл бы мимо VPN.
#[test]
fn переподключение_останавливает_без_снятия_блокировки() {
    let source = include_str!("../qml/Main.qml");
    let reconnect = source
        .split("function reconnectRouting() {")
        .nth(1)
        .and_then(|rest| rest.split("\n    }\n").next())
        .expect("reconnectRouting");
    assert!(
        reconnect.contains(r#"JSON.stringify({command: "stop_keep_lock"})"#),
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

/// Снимки одного host: ожидание с полным журналом для проверки переходов.
struct Probe {
    host: DesktopHost,
    receiver: mpsc::Receiver<String>,
    seen: RefCell<Vec<Value>>,
}
impl Probe {
    fn start(directory: &Directory) -> Self {
        let config = HostConfig::new(directory.0.clone(), directory.0.join("engines"))
            .with_ephemeral_key(KEY);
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
        let active = self.wait("туннель", &|v| {
            v["status"] == "TunnelStarting" && v["system_busy"] == false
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
            });
    });
    let helper = helper_rx.recv_timeout(DEADLINE).expect("fake helper готов");
    let directory = Directory::new("child");

    let probe = Probe::start(&directory);
    probe.wait("готовность", &|v| v["ready"] == true);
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

    // 1. «Отключить»: Stop, затем Unlock; блокировка не мелькает карточкой.
    probe.connect();
    let calls = helper.calls().len();
    let snapshots = probe.mark();
    probe.send(json!({"command":"stop"}));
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

    // 1a. «Переподключиться»: Stop без Unlock, блокировка kill switch держится
    // до новой сессии, затем routing_apply подключает из заблокированного
    // состояния. Окна с обычной сетью между сессиями нет.
    probe.connect();
    let calls = helper.calls().len();
    let snapshots = probe.mark();
    probe.send(json!({"command":"stop_keep_lock"}));
    let kept = probe.wait("остановлено без Unlock", &|v| {
        v["can_stop"] == false && v["system_busy"] == false && v["can_unlock"] == true
    });
    assert_eq!(effects(&helper, calls), ["Stop"], "Unlock не вызывается");
    assert_eq!(kept["network_lock"], "network_locked", "{kept}");
    assert!(kept["connection_error"].is_null(), "{kept}");
    for snapshot in probe.since(snapshots) {
        assert!(
            !matches!(snapshot["status"].as_str(), Some("NoManagedPolicy")),
            "блокировка не снималась: {snapshot}"
        );
    }
    probe.send(json!({
        "command": "routing_apply",
        "expected_revision": kept["routing_revision"],
        "request_id": 7001,
        "source_generation": kept["source_generation"],
        "snapshot_revision": kept["revision"],
        "selected_profile_id": kept["selected_profile"],
    }));
    let reconnected = probe.wait("переподключено", &|v| {
        v["status"] == "TunnelStarting" && v["system_busy"] == false
    });
    assert_eq!(reconnected["can_stop"], true, "{reconnected}");
    assert!(reconnected["network_lock"].is_null(), "{reconnected}");
    assert!(
        reconnected["routing_ack"]["error"].is_null(),
        "{reconnected}"
    );
    assert_eq!(effects(&helper, calls), ["Stop"], "Unlock не вызывается");
    let calls = helper.calls().len();
    probe.send(json!({"command":"stop"}));
    probe.wait("отключено после переподключения", &disconnected);
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);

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
    // «Разблокировать сеть» — единственный Unlock.
    probe.send(json!({"command":"system_unlock"}));
    let unlocked = probe.wait("разблокировано", &disconnected);
    assert!(unlocked["network_lock"].is_null(), "{unlocked}");
    assert_eq!(effects(&helper, calls), ["Unlock"]);

    // 4. «Выйти и отключиться» со сбоем Unlock: выход не скрывает блокировку.
    probe.connect();
    helper.fail_next_unlock("authorization");
    let calls = helper.calls().len();
    probe.host.shutdown();
    let kept = probe.wait("выход со сбоем Unlock", &|v| {
        v["network_lock"] == "network_unlock_failed" && v["system_busy"] == false
    });
    assert_eq!(kept["closed"], false, "{kept}");
    assert_eq!(kept["connection_error"], "system_denied", "{kept}");
    probe.drain(Duration::from_millis(500));
    assert_eq!(
        probe.last()["closed"],
        false,
        "приложение остаётся открытым"
    );
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);
    // Повторный выход завершает приложение; сессии нет, блокировка остаётся.
    probe.host.shutdown();
    probe.wait("закрыто", &|v| v["closed"] == true);
    assert!(probe.host.wait_closed(Duration::from_secs(2)));
    assert_eq!(effects(&helper, calls), ["Stop", "Unlock"]);
    drop(probe);

    // 5. Новый запуск видит блокировку прошлого запуска; выход снимает её.
    let probe = Probe::start(&directory);
    probe.wait("готовность после перезапуска", &|v| v["ready"] == true);
    probe.send(json!({"command":"system_state"}));
    let previous = probe.wait(
        "блокировка прошлого запуска",
        &|v| v["status"] == "RecoveryRequired" && v["system_busy"] == false,
    );
    assert_eq!(previous["network_lock"], "network_locked", "{previous}");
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

    drop(stop_helper);
    helper_thread.join().expect("поток fake helper");
}
