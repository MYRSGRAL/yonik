#![cfg(target_os = "linux")]
//! ADR-021 в production-цикле desktop: после `TunnelStarting` backend сам
//! проверяет связность через туннель. Успех — «Подключено» (`connected`),
//! неуспех — «Подключено, но сайты не открываются» (`no_internet`), до итога —
//! «Проверка соединения…» (`checking`). Отключение прерывает идущую проверку,
//! а без активной сессии проверка не запускается. Helper — fake `Network1` на
//! частной шине, проверка связности — управляемая замена без внешней сети.
//!
//! Адрес системной шины читается из окружения процесса, а `set_var` в этом
//! крейте недоступен (`unsafe_code = "deny"`): сценарий выполняется в дочернем
//! процессе того же тестового бинарника с собственным окружением.

use serde_json::{Value, json};
use std::{
    cell::RefCell,
    fs,
    io::{BufRead, BufReader},
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use yonik_desktop::{DesktopHost, HostConfig};
use yonik_linux::helper_test_support::FakeHelper;

/// Адрес частной шины fake helper; задан только родительским тестом.
const HELPER_BUS: &str = "YONIK_TEST_FAKE_HELPER_BUS";
const INNER: &str = "проверка_связности_в_дочернем_процессе";
const DEADLINE: Duration = Duration::from_secs(15);
const KEY: [u8; 32] = [83; 32];

/// Итог следующих проверок связности.
const ONLINE: u8 = 0;
const OFFLINE: u8 = 1;
/// Проверка не завершается сама: её может только прервать backend.
const HANG: u8 = 2;

struct Directory(PathBuf);
impl Directory {
    fn new(tag: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("yonik-connectivity-{tag}-{}", std::process::id()));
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
fn проверка_связности() {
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

/// Управляемая проверка связности: итог, число запусков и прерываний.
#[derive(Clone, Default)]
struct Connectivity {
    mode: Arc<AtomicU8>,
    calls: Arc<AtomicUsize>,
    cancelled: Arc<AtomicUsize>,
}
/// Прерванная проверка `HANG`: drop future до итога.
struct Cancelled(Arc<AtomicUsize>);
impl Drop for Cancelled {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
impl Connectivity {
    fn set(&self, mode: u8) {
        self.mode.store(mode, Ordering::SeqCst);
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
    fn cancelled(&self) -> usize {
        self.cancelled.load(Ordering::SeqCst)
    }
    fn config(&self, config: HostConfig) -> HostConfig {
        let probe = self.clone();
        config.with_connectivity_probe(move || {
            probe.calls.fetch_add(1, Ordering::SeqCst);
            let mode = probe.mode.load(Ordering::SeqCst);
            let cancelled = probe.cancelled.clone();
            async move {
                match mode {
                    ONLINE => true,
                    OFFLINE => false,
                    _ => {
                        let _guard = Cancelled(cancelled);
                        std::future::pending::<bool>().await
                    }
                }
            }
        })
    }
}

/// Снимки одного host с журналом для проверки переходов.
struct Host {
    host: DesktopHost,
    receiver: mpsc::Receiver<String>,
    seen: RefCell<Vec<Value>>,
}
impl Host {
    fn start(directory: &Directory, connectivity: &Connectivity) -> Self {
        let config = connectivity.config(
            HostConfig::new(directory.0.clone(), directory.0.join("engines"))
                .with_ephemeral_key(KEY),
        );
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
    fn mark(&self) -> usize {
        self.seen.borrow().len()
    }
    fn since(&self, mark: usize) -> Vec<Value> {
        self.seen.borrow()[mark..].to_vec()
    }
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
                    "{what}: нет снимка до deadline: status={} display_status={} connectivity={} error={} can_stop={}",
                    last["status"],
                    last["display_status"],
                    last["connectivity"],
                    last["error"],
                    last["can_stop"]
                );
            };
            let value: Value = serde_json::from_str(&snapshot).expect("JSON DTO");
            self.seen.borrow_mut().push(value.clone());
            if predicate(&value) {
                return value;
            }
        }
    }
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
    fn connect(&self) -> Value {
        self.wait("можно подключиться", &|v| {
            v["can_connect"] == true
        });
        self.send(json!({"command":"connect"}));
        self.wait("туннель", &|v| {
            v["status"] == "TunnelStarting" && v["system_busy"] == false
        })
    }
    fn disconnect(&self) {
        self.send(json!({"command":"stop"}));
        self.wait("отключено", &|v| {
            v["status"] == "NoManagedPolicy" && v["can_stop"] == false && v["system_busy"] == false
        });
    }
}

/// Ждёт, пока счётчик проверки дойдёт до `expected`.
fn wait_count(what: &str, count: &dyn Fn() -> usize, expected: usize) {
    let deadline = Instant::now() + DEADLINE;
    while count() < expected {
        assert!(
            Instant::now() < deadline,
            "{what}: {} < {expected}",
            count()
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
#[ignore = "запускается только родительским тестом с частной шиной fake helper"]
fn проверка_связности_в_дочернем_процессе() {
    let Some(address) = std::env::var(HELPER_BUS).ok() else {
        return;
    };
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
    let _helper = helper_rx.recv_timeout(DEADLINE).expect("fake helper готов");
    let directory = Directory::new("child");
    let connectivity = Connectivity::default();
    let host = Host::start(&directory, &connectivity);

    // 1. Без активной сессии проверки нет: State запуска — «Отключено».
    let initial = host.wait("State запуска", &|v| {
        v["status"] == "NoManagedPolicy"
    });
    assert_eq!(initial["display_status"], "disconnected", "{initial}");
    assert!(initial["connectivity"].is_null(), "{initial}");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(directory.0.join("copies"))
        .expect("каталог копии");
    host.send(
        json!({"command":"maintenance_start", "request_id":9101, "operation":"backup",
        "destination":directory.0.join("copies/before-local.sqlite"), "revision":0}),
    );
    let backup = host.wait("резервная копия", &|v| {
        v["maintenance_ack"]["request_id"] == 9101
            && matches!(
                v["maintenance_ack"]["phase"].as_str(),
                Some("complete" | "failed")
            )
    });
    assert_eq!(backup["maintenance_ack"]["error"], Value::Null);
    host.send(
        json!({"command":"import_text", "name":"Текст", "text":"trojan://fixture@192.0.2.1:443#Первый"}),
    );
    host.wait("отчёт импорта", &|v| {
        v["pending"]["accepted"] == 1
    });
    host.send(json!({"command":"approve_refresh"}));
    let saved = host.wait("импорт сохранён", &|v| {
        v["pending"].is_null() && v["total"] == 1 && v["busy"] == false
    });
    host.send(
        json!({"command":"select_profile", "id":saved["profiles"][0]["id"], "revision":saved["revision"]}),
    );
    host.drain(Duration::from_millis(300));
    assert_eq!(connectivity.calls(), 0, "без сессии проверки нет");

    // 2. Успех: «Проверка соединения…», затем «Подключено» в окне и трее.
    let mark = host.mark();
    let tunnel = host.connect();
    assert_ne!(tunnel["display_status"], "connected", "{tunnel}");
    let online = host.wait("связность подтверждена", &|v| {
        v["display_status"] == "connected"
    });
    assert_eq!(online["connectivity"], "online", "{online}");
    assert_eq!(online["status"], "TunnelStarting", "{online}");
    let shown: Vec<_> = host
        .since(mark)
        .into_iter()
        .filter(|v| v["status"] == "TunnelStarting")
        .map(|v| v["display_status"].clone())
        .collect();
    assert_eq!(
        shown.first(),
        Some(&json!("checking")),
        "до итога — проверка: {shown:?}"
    );
    assert_eq!(connectivity.calls(), 1);
    host.disconnect();
    let stopped = host.last();
    assert!(stopped["connectivity"].is_null(), "{stopped}");
    assert_eq!(stopped["display_status"], "disconnected", "{stopped}");
    host.drain(Duration::from_millis(300));
    assert_eq!(connectivity.calls(), 1, "после отключения проверок нет");

    // 3. Неуспех: туннель работает, но сайты не открываются.
    connectivity.set(OFFLINE);
    host.connect();
    let offline = host.wait("сайты не открываются", &|v| {
        v["display_status"] == "no_internet"
    });
    assert_eq!(offline["connectivity"], "offline", "{offline}");
    assert_eq!(offline["can_stop"], true, "{offline}");
    host.disconnect();

    // 4. Отключение прерывает идущую проверку.
    connectivity.set(HANG);
    let calls = connectivity.calls();
    host.connect();
    wait_count("проверка запущена", &|| connectivity.calls(), calls + 1);
    let checking = host.wait("проверка идёт", &|v| {
        v["connectivity"] == "checking"
    });
    assert_eq!(checking["display_status"], "checking", "{checking}");
    assert_eq!(connectivity.cancelled(), 0);
    host.disconnect();
    wait_count("проверка прервана", &|| connectivity.cancelled(), 1);
    assert!(host.last()["connectivity"].is_null());

    host.host.shutdown();
    assert!(host.host.wait_closed(DEADLINE), "host закрыт");
    let _ = stop_helper.send(());
    helper_thread.join().expect("поток fake helper");
}
