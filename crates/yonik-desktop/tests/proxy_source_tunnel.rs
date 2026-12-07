#![cfg(target_os = "linux")]
//! Допуск загрузки источника с маршрутом Proxy в production-цикле desktop:
//! туннель определяется состоянием сессии helper (`TunnelStarting`), а не
//! test-fixture канала. Helper — fake `Network1` на частной шине.
//!
//! Адрес системной шины читается из окружения процесса, а `set_var` в этом
//! крейте недоступен (`unsafe_code = "deny"`): сценарий выполняется в дочернем
//! процессе того же тестового бинарника с собственным окружением.

use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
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
const INNER: &str = "proxy_источник_следует_за_сессией_helper_в_дочернем_процессе";
const DEADLINE: Duration = Duration::from_secs(15);

struct Directory(PathBuf);
impl Directory {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "yonik-proxy-source-tunnel-{tag}-{}",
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
fn proxy_источник_следует_за_сессией_helper() {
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

/// Запрос к fixture: путь и, для `/hold`, канал освобождения ответа.
enum Request {
    Served(String),
    Held(mpsc::Sender<()>),
}

fn respond(mut stream: TcpStream, body: &str) {
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    // Отозванная загрузка уже закрыла соединение: ошибка записи ожидаема.
    let _ = stream.write_all(response.as_bytes());
}

/// HTTP fixture подписок: `/direct` и `/proxy` отвечают сразу, `/hold` ждёт
/// освобождения из теста. Каждый запрос сообщается в канал.
fn serve(listener: TcpListener, events: mpsc::Sender<Request>) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { return };
        let _ = stream.set_read_timeout(Some(DEADLINE));
        let mut head = Vec::new();
        let mut byte = [0];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read_exact(&mut byte).is_err() {
                break;
            }
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head);
        let path = head
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .to_owned();
        let body = match path.as_str() {
            "/direct" => "trojan://fixture@192.0.2.1:443#Direct",
            "/stop" => return,
            _ => "trojan://fixture@192.0.2.2:443#Proxy",
        };
        if path == "/hold" {
            let (release, released) = mpsc::channel();
            if events.send(Request::Held(release)).is_err() {
                return;
            }
            let _ = released.recv_timeout(DEADLINE);
        } else if events.send(Request::Served(path)).is_err() {
            return;
        }
        respond(stream, body);
    }
}

#[test]
#[ignore = "запускается только родительским тестом с частной шиной fake helper"]
fn proxy_источник_следует_за_сессией_helper_в_дочернем_процессе() {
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

    let listener = TcpListener::bind("127.0.0.1:0").expect("HTTP fixture");
    let http = listener.local_addr().expect("адрес fixture");
    let (events_tx, events) = mpsc::channel();
    let http_thread = thread::spawn(move || serve(listener, events_tx));
    let url = |path: &str| format!("http://{http}{path}");

    let directory = Directory::new("child");
    // Проверка связности туннеля (ADR-021) без внешней сети.
    let config = HostConfig::new(directory.0.clone(), directory.0.join("engines"))
        .with_ephemeral_key([79; 32])
        .with_connectivity_probe(|| std::future::ready(true));
    let (sender, receiver) = mpsc::channel();
    let host = DesktopHost::start(config, move |value| {
        let _ = sender.send(value.clone());
    })
    .expect("backend thread");
    let last = std::cell::RefCell::new(Value::Null);
    // Сначала проверяется последний уже полученный снимок: следующего может не быть.
    let wait = |what: &str, predicate: &dyn Fn(&Value) -> bool| -> Value {
        if predicate(&last.borrow()) {
            return last.borrow().clone();
        }
        let deadline = Instant::now() + DEADLINE;
        loop {
            let Ok(snapshot) =
                receiver.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            else {
                let last = last.borrow();
                panic!(
                    "{what}: нет снимка до deadline: status={} error={} source_error={} connection_error={} can_stop={} busy={}",
                    last["status"],
                    last["error"],
                    last["source_error"],
                    last["connection_error"],
                    last["can_stop"],
                    last["busy"]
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
    // Ручная загрузка выбранного источника до её завершения.
    let refresh = || -> Value {
        let before = last.borrow()["refresh_token"].clone();
        send(json!({"command":"refresh"}));
        let started = wait("refresh начат", &|v| {
            !v["refresh_token"].is_null() && v["refresh_token"] != before
        });
        let token = started["refresh_token"].clone();
        wait("refresh завершён", &|v| v["refresh_token"] != token)
    };
    let no_request = |what: &str| {
        assert!(
            events.recv_timeout(Duration::from_millis(100)).is_err(),
            "{what}: запрос не должен уйти в сеть"
        );
    };
    let connect = || {
        let snapshot = wait("профиль", &|v| {
            v["profiles"]
                .as_array()
                .is_some_and(|items| !items.is_empty())
                && v["busy"] == false
        });
        send(
            json!({"command":"select_profile", "id":snapshot["profiles"][0]["id"], "revision":snapshot["revision"]}),
        );
        wait("можно подключиться", &|v| {
            v["can_connect"] == true
        });
        send(json!({"command":"connect"}));
        let active = wait("туннель", &|v| {
            v["status"] == "TunnelStarting" && v["system_busy"] == false
        });
        assert_eq!(active["can_stop"], true);
    };

    wait("готовность", &|v| v["ready"] == true);
    send(
        json!({"command":"import_source", "name":"Прямой", "url":url("/direct"),
        "local_exception":true, "route":"direct"}),
    );
    match events
        .recv_timeout(DEADLINE)
        .expect("загрузка прямого источника")
    {
        Request::Served(path) => assert_eq!(path, "/direct"),
        Request::Held(_) => panic!("прямой источник не удерживается"),
    }
    let direct = wait("прямой источник", &|v| {
        v["total"] == 1 && v["busy"] == false
    });
    let direct_id = direct["source_id"].clone();

    // С активной сессией (TunnelStarting) Proxy-источник идёт прямым путём.
    connect();
    send(
        json!({"command":"add_source", "name":"Через VPN", "url":url("/proxy"),
        "local_exception":true, "route":"proxy"}),
    );
    wait("Proxy-источник выбран", &|v| {
        v["source_id"] != direct_id && !v["source_id"].is_null()
    });
    let loaded = refresh();
    assert!(loaded["source_error"].is_null(), "{loaded}");
    match events
        .recv_timeout(DEADLINE)
        .expect("загрузка Proxy при туннеле")
    {
        Request::Served(path) => assert_eq!(path, "/proxy"),
        Request::Held(_) => panic!("Proxy-источник не удерживается"),
    }

    // Stop снимает туннель: тот же источник отклоняется до сети.
    send(json!({"command":"stop"}));
    wait("остановлено", &|v| {
        v["status"] == "NoManagedPolicy" && v["can_stop"] == false && v["system_busy"] == false
    });
    let refused = refresh();
    assert_eq!(refused["source_error"], "source_requires_vpn", "{refused}");
    no_request("после Stop");

    // Новая сессия; загрузка висит, а State-poll теряет helper (Unknown).
    send(json!({"command":"select_source", "id":direct_id}));
    wait("прямой источник выбран", &|v| {
        v["source_id"] == direct_id
    });
    connect();
    send(
        json!({"command":"add_source", "name":"Удерживаемый", "url":url("/hold"),
        "local_exception":true, "route":"proxy"}),
    );
    wait(
        "удерживаемый источник выбран",
        &|v| !v["source_id"].is_null() && v["source_id"] != direct_id && v["busy"] == false,
    );
    let before = last.borrow()["refresh_token"].clone();
    send(json!({"command":"refresh"}));
    let release = match events.recv_timeout(DEADLINE).expect("удерживаемый запрос")
    {
        Request::Held(release) => release,
        Request::Served(path) => panic!("ожидался /hold, получен {path}"),
    };
    let started = wait("удерживаемая загрузка", &|v| {
        !v["refresh_token"].is_null() && v["refresh_token"] != before
    });
    helper.set_state(None);
    let token = started["refresh_token"].clone();
    let revoked = wait("отзыв загрузки", &|v| {
        v["refresh_token"] != token
    });
    let _ = release.send(());
    assert_eq!(revoked["source_error"], "source_requires_vpn", "{revoked}");
    let unknown = wait("Unknown", &|v| {
        v["status"] == "Unknown" && v["system_busy"] == false
    });
    assert_eq!(
        unknown["can_stop"], true,
        "Unknown не считается отключением"
    );
    let refused = refresh();
    assert_eq!(refused["source_error"], "source_requires_vpn", "{refused}");
    no_request("при Unknown");

    // Helper сообщает об отсутствии управляемых правил: туннеля нет.
    helper.set_state(Some(State::NoManagedPolicy));
    wait("NoManagedPolicy", &|v| {
        v["status"] == "NoManagedPolicy" && v["system_busy"] == false
    });
    let refused = refresh();
    assert_eq!(refused["source_error"], "source_requires_vpn", "{refused}");
    no_request("при NoManagedPolicy");

    host.shutdown();
    wait("закрыто", &|v| v["closed"] == true);
    assert!(host.wait_closed(Duration::from_secs(2)));
    drop(stop_helper);
    helper_thread.join().expect("поток fake helper");
    // Служебный запрос завершает цикл HTTP fixture.
    if let Ok(mut stream) = TcpStream::connect(http) {
        let _ = stream.write_all(b"GET /stop HTTP/1.1\r\n\r\n");
    }
    http_thread.join().expect("поток HTTP fixture");
}
