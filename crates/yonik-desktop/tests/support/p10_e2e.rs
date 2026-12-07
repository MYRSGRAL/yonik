use crate::backend::{Directory, Harness, сделать_overdue};
use rustix::process::{self, Pid, Signal, WaitId, WaitIdOptions, WaitOptions};
use serde_json::json;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    os::unix::{fs::DirBuilderExt, process::CommandExt},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use yonik_linux::{SubscriptionPolicy, policy_test_support::PolicyBus};

/// Владеет только собственной group; отдельный harness — subreaper, без
/// изменения process-wide атрибутов обычного параллельного Rust test binary.
struct Group {
    child: Child,
    pgid: Pid,
    stopped: bool,
}
impl Group {
    fn stop(&mut self) {
        if self.stopped {
            return;
        }
        if process::waitid(
            WaitId::Pid(self.pgid),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        )
        .is_err()
        {
            self.stopped = true;
            panic!("leader должен удерживать PID до последнего group signal");
        }
        // Unreaped leader закрепляет PID/PGID до последнего group signal,
        // даже если TERM уже завершил его и всех остальных членов группы.
        let _ = process::kill_process_group(self.pgid, Signal::TERM);
        thread::sleep(Duration::from_millis(300));
        let _ = process::kill_process_group(self.pgid, Signal::KILL);
        // После первого reap сигнализация запрещена и при unwind из проверки.
        self.stopped = true;
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match process::waitpgid(self.pgid, WaitOptions::NOHANG) {
                Ok(Some(_)) => continue,
                Err(rustix::io::Errno::CHILD) => {
                    self.stopped = true;
                    return;
                }
                Ok(None) => {}
                Err(e) => panic!("reap собственной group: {e}"),
            }
            assert!(Instant::now() < deadline, "reap deadline");
            thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for Group {
    fn drop(&mut self) {
        self.stop();
    }
}

fn supervised(mode: &str, timeout: Duration) -> (bool, std::path::PathBuf, Pid) {
    let dir = Directory::new();
    let path = dir.0.clone();
    let tools = path.join("tools");
    fs::create_dir(&tools).unwrap();
    for name in ["dbus-daemon", "sh", "sleep"] {
        std::os::unix::fs::symlink(format!("/usr/bin/{name}"), tools.join(name)).unwrap();
    }
    let child = Command::new(std::env::current_exe().unwrap())
        .arg(mode)
        .current_dir(&path)
        .env("PATH", &tools)
        .process_group(0)
        .env(
            "DBUS_SYSTEM_BUS_ADDRESS",
            format!("unix:path={}/bus", path.display()),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let pgid = Pid::from_raw(child.id() as i32).unwrap();
    let mut group = Group {
        child,
        pgid,
        stopped: false,
    };
    let output = group.child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        for line in BufReader::new(output).lines() {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + timeout;
    let mut created = false;
    let completed = loop {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Ok(line)) if line == "done" => break true,
            Ok(Ok(line)) => {
                created |= line == "fixture-created";
            }
            _ => break false,
        }
    };
    // Даже normal worker обязан завершиться до общего deadline.
    let success = if completed {
        loop {
            if let Some(status) = process::waitid(
                WaitId::Pid(pgid),
                WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
            )
            .unwrap()
            {
                break status.exit_status() == Some(0);
            }
            if Instant::now() >= deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(10));
        }
    } else {
        false
    };
    group.stop();
    if mode == "--hang-before-ready" {
        assert!(created, "регрессия реально создала daemon и DB");
    }
    reader.join().unwrap(); // EOF гарантирован после уничтожения всех writers group.
    assert_eq!(
        process::test_kill_process_group(pgid),
        Err(rustix::io::Errno::SRCH)
    );
    drop(group);
    drop(dir); // Только parent удаляет своё дерево, включая DB/WAL и socket.
    (success, path, pgid)
}

fn daemon() -> Child {
    let mut child = Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--print-address=1", "--address"])
        .arg(std::env::var("DBUS_SYSTEM_BUS_ADDRESS").unwrap())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let output = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(output).read_line(&mut line);
        let _ = tx.send((result, line));
    });
    let (result, line) = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("bounded daemon ready");
    result.unwrap();
    assert!(line.starts_with("unix:"));
    child
}

pub fn run() {
    match std::env::args().nth(1).as_deref() {
        Some("--exit-leader") => println!("done"),
        Some("--worker") => {
            worker();
            println!("done");
        }
        Some("--hang-before-ready") => {
            // Реальная DB и daemon остаются живы до parent timeout.
            let mut bus = daemon();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let _repo = yonik_linux::EncryptedSubscriptionRepository::open(
                    std::env::current_dir().unwrap().join("own.sqlite"),
                    zeroize::Zeroizing::new([77; 32]),
                )
                .await
                .unwrap();
            });
            let mut stubborn = Command::new("sh")
                .args(["-c", "trap '' TERM; exec sleep 300"])
                .spawn()
                .unwrap();
            println!("fixture-created");
            // Worker ожидает собственного ребёнка; при timeout parent становится
            // его subreaper и завершает/reaps всю group, включая daemon.
            stubborn.wait().unwrap();
            bus.wait().unwrap();
        }
        None => {
            process::set_child_subreaper(Some(process::getpid())).unwrap();
            let (success, path, _) = supervised("--exit-leader", Duration::from_secs(2));
            assert!(success);
            assert!(!path.exists());
            println!("P2 unreaped leader: GREEN");
            let (success, path, pgid) = supervised("--hang-before-ready", Duration::from_secs(2));
            assert!(!success, "ready не пришёл — timeout обязателен");
            assert!(!path.exists(), "parent удалил own DB/tree");
            assert_eq!(
                process::test_kill_process_group(pgid),
                Err(rustix::io::Errno::SRCH)
            );
            println!("P2 orphan timeout: GREEN");
            let (success, path, _) = supervised("--worker", Duration::from_secs(120));
            assert!(success, "сквозная приёмка");
            assert!(!path.exists());
            println!("P2 barrier и dependency-free Rust provider: GREEN");
        }
        _ => panic!("неизвестный режим собственного harness"),
    }
}

struct Observations(mpsc::Receiver<(SubscriptionPolicy, bool)>);
impl Observations {
    fn wait(&self, expected: SubscriptionPolicy) {
        self.wait_for(expected, Duration::from_secs(8));
    }
    fn wait_for(&self, expected: SubscriptionPolicy, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            let (policy, loaded) = self
                .0
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("effective policy barrier");
            if loaded && policy_fields(policy) == policy_fields(expected) {
                break;
            }
        }
    }
}
fn policy_fields(p: SubscriptionPolicy) -> (bool, bool, bool, bool, bool) {
    (
        p.online,
        p.metered,
        p.battery_saver,
        p.ui_visible,
        p.background_window,
    )
}
fn expected(online: bool, metered: bool, saver: bool, visible: bool) -> SubscriptionPolicy {
    SubscriptionPolicy {
        online,
        metered,
        battery_saver: saver,
        ui_visible: visible,
        ..Default::default()
    }
}
fn start(dir: &Directory) -> (Harness, Observations) {
    start_with_hook(dir, |_| {})
}
/// Барьер политики проверяется без фонового окна: иначе скрытое окно в
/// здоровой сети законно начинает загрузку. Фон проверяет `start_background`.
fn start_with_hook(
    dir: &Directory,
    hook: impl Fn(&str) + Send + Sync + 'static,
) -> (Harness, Observations) {
    start_configured(dir, false, hook)
}
/// Фоновые обновления включены, как в продукте (ADR-016).
fn start_background(dir: &Directory) -> (Harness, Observations) {
    start_configured(dir, true, |_| {})
}
fn start_configured(
    dir: &Directory,
    background: bool,
    hook: impl Fn(&str) + Send + Sync + 'static,
) -> (Harness, Observations) {
    let (tx, rx) = mpsc::channel();
    let config = dir
        .config()
        .with_system_subscription_policy(true)
        .with_background_updates(background)
        .with_schedule_observer(move |policy, loaded| {
            let _ = tx.send((policy, loaded));
        });
    let mut app = Harness::with_hook(config, hook);
    app.wait(|v| v["ready"] == true);
    (app, Observations(rx))
}
fn bounded<F: std::future::Future>(runtime: &tokio::runtime::Handle, future: F) -> F::Output {
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(3), future)
            .await
            .expect("bounded provider operation")
    })
}
fn clients_closed(runtime: &tokio::runtime::Handle, provider: &PolicyBus) -> bool {
    runtime.block_on(async {
        // daemon наблюдает закрытие сокетов асинхронно; успех только по ListNames.
        tokio::time::timeout(Duration::from_secs(3), async {
            while provider.clients().await.unwrap() != 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok()
    })
}
fn worker() {
    for name in ["python", "python3"] {
        assert_eq!(
            Command::new(name).spawn().unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }
    let mut bus = daemon();
    let driver = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let runtime = driver.handle().clone();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let driver_thread = thread::spawn(move || {
        driver.block_on(async {
            let _ = stopped.await;
        })
    });
    let address = std::env::var("DBUS_SYSTEM_BUS_ADDRESS").unwrap();
    let mut provider = bounded(&runtime, PolicyBus::new(&address)).unwrap();
    let app_path = std::env::current_dir().unwrap().join("app");
    fs::DirBuilder::new().mode(0o700).create(&app_path).unwrap();
    // У child нет права удалять cwd или путь из inherited env; cleanup у parent.
    let dir = std::mem::ManuallyDrop::new(Directory(app_path));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}/sub", listener.local_addr().unwrap());
    let mut seed = Harness::new(dir.config());
    seed.wait(|v| v["ready"] == true);
    seed.send(json!({"command":"add_source","name":"Приёмка","url":url,"local_exception":true,"route":"direct"}));
    seed.wait(|v| v["source_id"].is_i64());
    seed.close();
    сделать_overdue(&dir);
    let (entered, closed_callback) = mpsc::channel();
    let (resume, resumed) = mpsc::channel();
    let resumed = std::sync::Mutex::new(resumed);
    let (mut app, mut obs) = start_with_hook(&dir, move |snapshot| {
        let value: serde_json::Value = serde_json::from_str(snapshot).unwrap();
        if value["closed"] == true {
            entered.send(()).unwrap();
            resumed
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
        }
    });
    obs.wait(expected(true, false, false, false)); // healthy + schedule loaded
    let blocked = || {
        thread::sleep(Duration::from_millis(150)); // Окно наблюдения после реального barrier.
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    };
    blocked();
    for (metered, saver, policy) in [
        (0, false, expected(false, true, false, true)),
        (1, false, expected(false, true, false, true)),
        (2, true, expected(true, false, true, true)),
    ] {
        // Перед каждой новой проверкой вернуться в наблюдённый healthy hidden.
        app.send(json!({"command":"subscription_visibility","visible":false}));
        bounded(&runtime, provider.set(2, false)).unwrap();
        obs.wait(expected(true, false, false, false));
        if metered == 0 {
            provider.hold_next_snapshot();
        }
        bounded(&runtime, provider.set(metered, saver)).unwrap();
        if metered == 0 {
            bounded(&runtime, provider.snapshot_entered());
            let target = expected(policy.online, policy.metered, policy.battery_saver, false);
            let (applied, observed) = mpsc::channel();
            let barrier = thread::spawn(move || {
                obs.wait(target);
                applied.send(()).unwrap();
                obs
            });
            assert!(
                matches!(
                    observed.recv_timeout(Duration::from_millis(600)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ),
                "negative не засчитывается до delayed GetAll"
            );
            provider.release_snapshot();
            observed.recv_timeout(Duration::from_secs(8)).unwrap();
            obs = barrier.join().unwrap();
        } else {
            obs.wait(expected(
                policy.online,
                policy.metered,
                policy.battery_saver,
                false,
            ));
        }
        app.send(json!({"command":"subscription_visibility","visible":true}));
        obs.wait(policy);
        blocked();
    }
    bounded(&runtime, provider.owner(false)).unwrap();
    obs.wait(expected(false, false, false, true));
    blocked();
    app.send(json!({"command":"subscription_visibility","visible":false}));
    obs.wait(expected(false, false, false, false));
    bounded(&runtime, provider.set(2, false)).unwrap();
    bounded(&runtime, provider.owner(true)).unwrap();
    obs.wait(expected(true, false, false, false));
    blocked();
    app.send(json!({"command":"subscription_visibility","visible":true}));
    obs.wait(expected(true, false, false, true));
    accept_review(&listener, &mut app, 0);
    // Удерживаем closed callback до возврата run: старый код в этот момент
    // ещё владеет provider future и его соединением.
    app.host.shutdown();
    closed_callback
        .recv_timeout(Duration::from_secs(3))
        .unwrap();
    let disconnected = clients_closed(&runtime, &provider);
    resume.send(()).unwrap();
    app.close();
    assert!(disconnected, "provider закрыт до публикации closed");
    сделать_overdue(&dir);
    let (next, next_obs) = start(&dir);
    app = next;
    next_obs.wait(expected(true, false, false, false));
    drop(provider);
    bus.kill().unwrap();
    bus.wait().unwrap();
    next_obs.wait(expected(false, false, false, false));
    app.send(json!({"command":"subscription_visibility","visible":true}));
    next_obs.wait(expected(false, false, false, true));
    blocked();
    thread::sleep(Duration::from_millis(1400));
    blocked();
    app.send(json!({"command":"subscription_visibility","visible":false}));
    next_obs.wait(expected(false, false, false, false));
    bus = daemon();
    provider = bounded(&runtime, PolicyBus::new(&address)).unwrap();
    next_obs.wait(expected(true, false, false, false));
    blocked();
    app.send(json!({"command":"subscription_visibility","visible":true}));
    next_obs.wait(expected(true, false, false, true));
    accept_review(&listener, &mut app, 1);
    app.close();
    assert!(clients_closed(&runtime, &provider));
    // Deliberate delayed GetAll > старого окна 350 мс. Reopen не имеет права
    // засчитать absence до healthy+visible+loadschedule.
    provider.hold_next_snapshot();
    let (mut reopened, reopen_obs) = start(&dir);
    bounded(&runtime, async {
        tokio::time::timeout(Duration::from_secs(3), provider.snapshot_entered())
            .await
            .unwrap();
    });
    reopened.send(json!({"command":"subscription_visibility","visible":true}));
    let (applied, observed) = mpsc::channel();
    let barrier = thread::spawn(move || {
        reopen_obs.wait(expected(true, false, false, true));
        applied.send(()).unwrap();
    });
    assert!(
        matches!(
            observed.recv_timeout(Duration::from_millis(600)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ),
        "barrier не может принять initial unknown за healthy"
    );
    provider.release_snapshot();
    observed.recv_timeout(Duration::from_secs(8)).unwrap();
    barrier.join().unwrap();
    blocked();
    reopened.close();
    assert!(clients_closed(&runtime, &provider));
    сделать_overdue(&dir);
    let (mut background, background_obs) = start_background(&dir);
    let mut window = expected(true, false, false, false);
    window.background_window = true;
    background_obs.wait(window); // Применённая policy, schedule loaded, реальный DesktopHost.
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut held = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("{e}"),
        }
    };
    held.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut request = [0; 4096];
    assert!(held.read(&mut request).unwrap() > 0);
    // Выключателя фона нет: окно закрывает выход, held-соединение закрыто к closed.
    background.close();
    assert_eq!(
        held.read(&mut request).unwrap(),
        0,
        "held socket закрыт к closed"
    );
    bounded(&runtime, async {
        let repo = yonik_linux::EncryptedSubscriptionRepository::open(
            dir.0.join("subscriptions.sqlite"),
            zeroize::Zeroizing::new([77; 32]),
        )
        .await
        .unwrap();
        let service = yonik_linux::SubscriptionService::new(repo);
        let state = service
            .schedule_metadata_page(0)
            .await
            .unwrap()
            .remove(0)
            .state
            .unwrap();
        // Интервал фиксирован (ADR-016): 24 часа.
        assert_eq!(state.due_wall.unwrap() - state.recorded_wall, 86400);
        service.close().await.unwrap();
    });
    let (mut restart, restart_obs) = start(&dir);
    restart_obs.wait(expected(true, false, false, false));
    restart.close();
    сделать_overdue(&dir);
    // Окно открывается сразу при запуске: фон включён всегда (ADR-016).
    let opened = Instant::now();
    let (mut expiry, expiry_obs) = start_background(&dir);
    expiry_obs.wait(window);
    let review = serve_review(&listener, &mut expiry, 1);
    expiry_obs.wait_for(expected(true, false, false, false), Duration::from_secs(70)); // Реальное истечение 60 секунд при удержанном review.
    assert!(opened.elapsed() >= Duration::from_secs(60));
    assert!(opened.elapsed() < Duration::from_secs(70));
    expiry.send(json!({"command":"review_page", "offset":0}));
    let retained = expiry.wait(|v| !v["pending"].is_null());
    assert_eq!(retained["pending"], review["pending"]);
    expiry.send(json!({"command":"discard_refresh"}));
    expiry.wait(|v| v["pending"].is_null());
    expiry.close();
    println!("Фоновое окно: hidden fetch, policy barrier, закрытие при выходе, 24h/restart: GREEN");
    drop(provider);
    bus.kill().unwrap();
    bus.wait().unwrap();
    stop.send(()).unwrap();
    driver_thread.join().unwrap();
}
fn serve_review(
    listener: &TcpListener,
    app: &mut Harness,
    previous_total: u64,
) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "provider recovery fetch");
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("{e}"),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut request = [0; 4096];
    assert!(stream.read(&mut request).unwrap() > 0);
    let body = "socks5://127.0.0.1:1080#Приёмка";
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .unwrap();
    drop(stream);
    let review = app.wait(|v| !v["pending"].is_null());
    assert_eq!(review["total"], previous_total);
    review
}
fn accept_review(listener: &TcpListener, app: &mut Harness, previous_total: u64) {
    serve_review(listener, app, previous_total);
    app.send(json!({"command":"approve_refresh"}));
    app.wait(|v| v["pending"].is_null() && v["total"] == 1);
}
