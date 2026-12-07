#![cfg(target_os = "linux")]
//! Отмена подключения, пока клиент системной шины ещё не получен.
//!
//! Адрес шины читается из окружения процесса, а `set_var` в этом крейте
//! недоступен (`unsafe_code = "deny"`): сценарий выполняется в дочернем
//! процессе того же тестового бинарника с собственным окружением.

use serde_json::{Value, json};
use std::{
    fs,
    os::unix::{fs::DirBuilderExt, net::UnixListener},
    path::{Path, PathBuf},
    process::Command,
    sync::mpsc,
    time::{Duration, Instant},
};
use yonik_desktop::{DesktopHost, HostConfig};

/// Путь сокета «молчащей» шины; задан только родительским тестом.
const SILENT_BUS: &str = "YONIK_TEST_SILENT_SYSTEM_BUS";
const INNER: &str = "отмена_до_клиента_шины_в_дочернем_процессе";
const DEADLINE: Duration = Duration::from_secs(10);

struct Directory(PathBuf);
impl Directory {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "yonik-system-bus-cancel-{tag}-{}",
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

#[test]
fn stop_до_клиента_шины_не_оставляет_сессию_без_helper() {
    let directory = Directory::new("parent");
    let socket = directory.0.join("system-bus");
    let output = Command::new(std::env::current_exe().expect("тестовый бинарник"))
        .args([
            "--exact",
            INNER,
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(
            "DBUS_SYSTEM_BUS_ADDRESS",
            format!("unix:path={}", socket.display()),
        )
        .env(SILENT_BUS, &socket)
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

#[test]
#[ignore = "запускается только родительским тестом с молчащей системной шиной"]
fn отмена_до_клиента_шины_в_дочернем_процессе() {
    let Some(socket) = std::env::var_os(SILENT_BUS) else {
        return;
    };
    // Шина принимает соединение, но не отвечает на аутентификацию: Flight
    // подключения ждёт клиента до отмены, Prepare не отправляется.
    let _bus = UnixListener::bind(Path::new(&socket)).expect("молчащая шина");
    let directory = Directory::new("child");
    let config = HostConfig::new(directory.0.clone(), directory.0.join("engines"))
        .with_ephemeral_key([77; 32]);
    let (sender, receiver) = mpsc::channel();
    let host = DesktopHost::start(config, move |value| {
        let _ = sender.send(value.clone());
    })
    .expect("backend thread");
    let last = std::cell::RefCell::new(Value::Null);
    let wait = |predicate: &dyn Fn(&Value) -> bool| -> Value {
        let deadline = Instant::now() + DEADLINE;
        loop {
            let Ok(snapshot) =
                receiver.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            else {
                let last = last.borrow();
                panic!(
                    "нет снимка до deadline: status={} error={} connection_error={} can_connect={} connect_blocker={} pending={} total={}",
                    last["status"],
                    last["error"],
                    last["connection_error"],
                    last["can_connect"],
                    last["connect_blocker"],
                    last["pending"],
                    last["total"]
                );
            };
            let value: Value = serde_json::from_str(&snapshot).expect("JSON DTO");
            *last.borrow_mut() = value.clone();
            if predicate(&value) {
                return value;
            }
        }
    };
    let send = |command: Value| host.dispatch(&command.to_string()).expect("команда");

    wait(&|v| v["ready"] == true);
    // Локальный импорт фиксируется только после резервной копии хранилища.
    fs::DirBuilder::new()
        .mode(0o700)
        .create(directory.0.join("copies"))
        .expect("каталог копии");
    send(
        json!({"command":"maintenance_start", "request_id":9001, "operation":"backup",
        "destination":directory.0.join("copies/before-local.sqlite"), "revision":0}),
    );
    let backup = wait(&|v| {
        v["maintenance_ack"]["request_id"] == 9001
            && matches!(
                v["maintenance_ack"]["phase"].as_str(),
                Some("complete" | "failed")
            )
    });
    assert_eq!(backup["maintenance_ack"]["error"], Value::Null);
    send(
        json!({"command":"import_text", "name":"Текст", "text":"trojan://fixture@example.com:443#Первый"}),
    );
    wait(&|v| v["pending"]["accepted"] == 1);
    send(json!({"command":"approve_refresh"}));
    let saved = wait(&|v| v["pending"].is_null() && v["total"] == 1);
    send(
        json!({"command":"select_profile", "id":saved["profiles"][0]["id"], "revision":saved["revision"]}),
    );
    wait(&|v| v["can_connect"] == true);
    send(json!({"command":"connect"}));
    let preparing = wait(&|v| v["status"] == "Preparing");
    assert_eq!(preparing["can_stop"], true);
    send(json!({"command":"stop"}));
    // Без исправления после отмены запускался Stop без клиента: он ждал
    // шину до своего deadline и оставлял `can_stop`.
    let stopped = wait(&|v| v["system_busy"] == false && v["status"] != "Preparing");
    assert_eq!(stopped["can_stop"], false, "{stopped}");
    assert_eq!(stopped["status"], "Disconnected");
    assert!(stopped["active_name"].is_null());
    host.shutdown();
    wait(&|v| v["closed"] == true);
    assert!(host.wait_closed(Duration::from_secs(2)));
}
