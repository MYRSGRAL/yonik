use super::{
    DirectEgress, RecoveryFailure, RecoveryHost, ServiceError, UnsupportedReason, checked_route,
    endpoint, keep_after_stop, parse_worker_uid, recover_ordered, route_refusal,
    same_link_contract, worker_check_error,
};

struct StartupJournal(std::path::PathBuf);

impl StartupJournal {
    fn new(case: &str) -> Self {
        let mut random = [0; 8];
        getrandom::getrandom(&mut random).unwrap();
        Self(std::env::temp_dir().join(format!(
            "yonik-startup-{case}-{:x}",
            u64::from_le_bytes(random)
        )))
    }

    fn owner() -> crate::managed_network::Ownership {
        let (dev, ino) = super::super::namespace().unwrap();
        crate::managed_network::Ownership::new(rustix::process::getuid().as_raw(), 77, 1, dev, ino)
            .unwrap()
    }
}

impl Drop for StartupJournal {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0.join("journal.json"));
        let _ = std::fs::remove_dir(&self.0);
    }
}

#[tokio::test]
#[ignore = "Одноразовая QEMU VM в отдельном сетевом namespace"]
async fn throw_routes_resume_cleanup_after_reopen() {
    use crate::{
        Cancellation,
        helper::SessionNetworkPlan,
        managed_network::{Journal, Resource, tun::TunExecutor},
    };
    use std::{fs, process::Command, time::Duration};

    assert_eq!(
        std::env::var("YONIK_PRODUCTION_HELPER_VM").as_deref(),
        Ok("1")
    );
    assert_eq!(
        fs::read_to_string("/sys/class/dmi/id/sys_vendor")
            .unwrap()
            .trim(),
        "QEMU"
    );
    assert_eq!(
        fs::read_to_string("/etc/yonik-production-helper-vm").unwrap(),
        "yonik-production-helper-disposable-v1\n"
    );
    assert_ne!(
        fs::read_link("/proc/thread-self/ns/net").unwrap(),
        fs::read_link("/proc/1/ns/net").unwrap()
    );
    let ip = |arguments: &[&str]| {
        let output = Command::new("/usr/bin/ip")
            .args(arguments)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    ip(&["link", "set", "lo", "up"]);
    ip(&["link", "add", "throw-outer", "type", "dummy"]);
    ip(&["link", "set", "throw-outer", "up"]);
    ip(&["-4", "addr", "add", "192.0.2.1/24", "dev", "throw-outer"]);
    ip(&[
        "-6",
        "addr",
        "add",
        "2001:db8:42::1/64",
        "dev",
        "throw-outer",
        "nodad",
    ]);

    let journal_path = StartupJournal::new("throw-routes");
    let owner = StartupJournal::owner();
    let (_keep, mut cancel) = Cancellation::new();
    let read_topology = |mut cancel| async move {
        crate::read_topology(&mut cancel, Duration::from_secs(3))
            .await
            .unwrap()
    };
    let baseline = read_topology(cancel.clone()).await;
    let plan = SessionNetworkPlan::reserve(owner, &baseline)
        .unwrap()
        .with_throw_routes(&[
            ("192.0.2.0".parse().unwrap(), 24),
            ("2001:db8:42::".parse().unwrap(), 64),
        ])
        .unwrap();
    let mut journal = Journal::open(&journal_path.0, owner).unwrap();
    let mut executor = TunExecutor::open(owner).unwrap();
    let index = plan.configure(&mut executor, &mut journal).await.unwrap();
    plan.capture(&mut executor, &mut journal, index)
        .await
        .unwrap();
    let current = read_topology(cancel.clone()).await;
    let tun_name = std::str::from_utf8(
        &current
            .links
            .iter()
            .find(|link| link.index == index)
            .unwrap()
            .name,
    )
    .unwrap()
    .to_owned();
    plan.verify_external(&baseline, current, &journal, index)
        .unwrap();
    for (family, destination) in [("-4", "192.0.2.2"), ("-6", "2001:db8:42::2")] {
        let result: serde_json::Value =
            serde_json::from_slice(&ip(&[family, "-j", "route", "get", destination])).unwrap();
        assert_eq!(result[0]["dev"], "throw-outer");
    }
    assert_eq!(
        journal
            .records()
            .iter()
            .filter(|record| matches!(record.resource(), Resource::ThrowRoute { .. }))
            .count(),
        2
    );

    let table = plan.routing_table().to_string();
    drop(executor);
    drop(journal);
    drop(plan);
    let mut journal = Journal::open(&journal_path.0, owner).unwrap();
    let foreign = [
        "throw",
        "203.0.113.0/24",
        "table",
        &table,
        "proto",
        "253",
        "metric",
        "77",
    ];
    for operation in ["add", "del"] {
        let mut arguments = vec!["-4", "route", operation];
        arguments.extend(foreign);
        ip(&arguments);
        if operation == "add" {
            let before = ip(&["-4", "-j", "route", "show", "table", &table]);
            assert!(super::cleanup_records(owner, &mut journal).await.is_err());
            let after = ip(&["-4", "-j", "route", "show", "table", &table]);
            assert_eq!(before, after);
        }
    }
    let anchor = [
        "default", "dev", &tun_name, "table", &table, "proto", "253", "scope", "link", "metric",
        "100",
    ];
    for operation in ["del", "add"] {
        let mut arguments = vec!["-4", "route", operation];
        arguments.extend(anchor);
        ip(&arguments);
        if operation == "del" {
            assert!(super::cleanup_records(owner, &mut journal).await.is_err());
            assert!(journal.records().iter().any(|record| matches!(
                record.resource(), Resource::ThrowRoute { destination, .. } if destination.is_ipv4()
            )));
            let routes: serde_json::Value =
                serde_json::from_slice(&ip(&["-4", "-j", "route", "show", "table", &table]))
                    .unwrap();
            assert_eq!(routes[0]["type"], "throw");
            assert_eq!(routes[0]["dst"], "192.0.2.0/24");
        }
    }
    super::cleanup_records(owner, &mut journal).await.unwrap();
    assert!(journal.records().is_empty());
    let after = crate::read_topology(&mut cancel, Duration::from_secs(3))
        .await
        .unwrap();
    assert!(crate::network::same_external_topology(&baseline, &after));
    eprintln!("Оба маршрута throw удалены после переоткрытия журнала. Чужая запись не изменилась");
}

#[test]
fn fake_dns_startup_issues_immediately_without_previous_quarantine() {
    use yonik_engine::fake_dns::{DnsEpoch, FakeDnsQuestion};

    let path = StartupJournal::new("empty");
    let epoch = DnsEpoch {
        network: 1,
        engine: 1,
        resolver: 1,
    };
    let question = FakeDnsQuestion::parse(
        b"\x01\x23\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x04test\x00\x00\x01\x00\x01",
    )
    .unwrap();
    for journal_exists in [false, true] {
        if journal_exists {
            drop(crate::managed_network::Journal::open(&path.0, StartupJournal::owner()).unwrap());
        }
        let (journal, mut fake_dns) = super::super::open_startup_state(&path.0).unwrap();
        assert_eq!(journal.is_some(), journal_exists);
        assert!(fake_dns.check_cold_start().is_ok());
        let leases = fake_dns.leases().unwrap();
        leases.advance_epoch(epoch).unwrap();
        let response = leases.synthesize(&question, epoch);
        assert_eq!(response[3] & 15, 0);
        assert_eq!(&response[6..8], &[0, 1]);
        let tail: [u8; 10] = response[response.len() - 10..].try_into().unwrap();
        let ttl = u32::from_be_bytes(tail[..4].try_into().unwrap());
        assert!((1..=30).contains(&ttl));
        assert_eq!(&tail[4..6], &[0, 4]);
        let address = std::net::Ipv4Addr::new(tail[6], tail[7], tail[8], tail[9]);
        assert_eq!(
            leases.lookup(address.into(), epoch).unwrap().name.as_str(),
            "example.test"
        );
    }
}

#[test]
fn fake_dns_startup_waits_when_journal_contains_quarantine_intent() {
    use crate::managed_network::{Journal, QuarantineIntent};

    let path = StartupJournal::new("quarantine");
    let owner = StartupJournal::owner();
    let mut journal = Journal::open(&path.0, owner).unwrap();
    journal
        .begin_fake_quarantine(
            owner,
            42,
            QuarantineIntent {
                tun: None,
                horizon_ms: 90_000,
            },
        )
        .unwrap();
    drop(journal);

    let (_, mut fake_dns) = super::super::open_startup_state(&path.0).unwrap();
    assert!(matches!(
        fake_dns.check_cold_start(),
        Err(ServiceError::Busy)
    ));
    assert!(matches!(fake_dns.leases(), Err(ServiceError::Busy)));
}

#[test]
fn fake_dns_startup_fails_closed_when_journal_is_corrupt() {
    let path = StartupJournal::new("corrupt");
    drop(crate::managed_network::Journal::open(&path.0, StartupJournal::owner()).unwrap());
    std::fs::write(path.0.join("journal.json"), b"{").unwrap();
    assert!(matches!(
        super::super::open_startup_state(&path.0),
        Err(ServiceError::Unavailable)
    ));
}

#[test]
fn dns_proxy_static_route_facts_are_exact_and_never_uid_only() {
    let facts = crate::helper::native_profile_channel::dns_transport::fake_facts(
        "192.0.2.10:40001".parse().unwrap(),
        "203.0.113.11:8443".parse().unwrap(),
        6,
        (4, 5),
    );
    let peer = "203.0.113.11".parse().unwrap();
    let source = Some("192.0.2.10".parse().unwrap());
    let check = |ip, port, protocol, source, uid, mark| {
        crate::helper::native_profile_channel::dns_route_socket_matches(
            ip, port, protocol, source, uid, mark, &facts,
        )
    };
    assert!(check(
        peer,
        8443,
        crate::TransportProtocol::Tcp,
        source,
        997,
        42
    ));
    for (ip, port, protocol, source, uid, mark) in [
        (
            "192.0.2.53".parse().unwrap(),
            8443,
            crate::TransportProtocol::Tcp,
            source,
            997,
            42,
        ),
        (peer, 53, crate::TransportProtocol::Tcp, source, 997, 42),
        (peer, 8443, crate::TransportProtocol::Udp, source, 997, 42),
        (peer, 8443, crate::TransportProtocol::Tcp, None, 997, 42),
        (
            peer,
            8443,
            crate::TransportProtocol::Tcp,
            Some("192.0.2.11".parse().unwrap()),
            997,
            42,
        ),
        (peer, 8443, crate::TransportProtocol::Tcp, source, 998, 42),
        (peer, 8443, crate::TransportProtocol::Tcp, source, 997, 0),
    ] {
        assert!(!check(ip, port, protocol, source, uid, mark));
    }
}

fn actor_fixture() -> super::super::SystemProtectionHost {
    let monitor = crate::NetworkMonitor::start().unwrap();
    super::super::SystemProtectionHost {
        operations: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        stop_admission: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        backend: std::sync::Arc::new(std::sync::Mutex::new(super::Backend {
            profile_owner: None,
            path: "/run/yonik/unused-actor-test".into(),
            journal: None,
            private_dns_zones: Err(crate::managed_network::JournalError::Missing),
            watch: monitor.watch(),
            seed: 1,
            epoch: 1,
            native_eligibility: None,
            native_owner: super::native_owner::NativeOwnerState::fresh(),
            bindings: None,
            supervisor: None,
            worker_uncertain: false,
            active: None,
            tun_custody: None,
            registry: None,
            fake_dns: super::session_fake_dns::FakeDnsState::new(None),
            fake_dns_reap: None,
            dhcp_sleep: Default::default(),
            exited: std::sync::Arc::new(tokio::sync::Notify::new()),
            isolated: true,
        })),
        _monitor: monitor,
        runtime: tokio::runtime::Handle::current(),
        _safety: None,
        _dhcp_sleep: None,
        standalone: false,
    }
}

struct TestEvents(tokio::sync::watch::Receiver<u64>);
impl super::SafetyEvents for TestEvents {
    async fn next_event(&mut self) -> bool {
        self.0.changed().await.is_ok()
    }
}
struct CleanupOnEvent {
    active: bool,
    calls: usize,
    cleanups: usize,
    reports: tokio::sync::watch::Sender<(usize, usize)>,
}
fn cleanup_on_event(state: &mut CleanupOnEvent, _: &tokio::runtime::Handle) {
    state.calls += 1;
    if state.active {
        state.active = false;
        state.cleanups += 1;
    }
    state.reports.send_replace((state.calls, state.cleanups));
}

#[tokio::test]
async fn network_event_cleans_session_without_rpc_and_waits_for_inflight_operation() {
    let (events, receiver) = tokio::sync::watch::channel(0);
    let (reports, mut observed) = tokio::sync::watch::channel((0, 0));
    let backend = std::sync::Arc::new(std::sync::Mutex::new(CleanupOnEvent {
        active: false,
        calls: 0,
        cleanups: 0,
        reports,
    }));
    let mut safety = super::spawn_safety(
        TestEvents(receiver),
        std::sync::Arc::downgrade(&backend),
        tokio::runtime::Handle::current(),
        std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        cleanup_on_event,
    );
    observed.changed().await.unwrap(); // startup sweep
    let (locked, lock_ready) = tokio::sync::oneshot::channel();
    let (release, wait_release) = std::sync::mpsc::channel();
    let shared = std::sync::Arc::clone(&backend);
    let inflight = tokio::task::spawn_blocking(move || {
        let mut inflight = shared.lock().unwrap();
        inflight.active = true;
        locked.send(()).unwrap();
        wait_release.recv().unwrap();
        assert_eq!(inflight.cleanups, 0);
    });
    lock_ready.await.unwrap();
    events.send_replace(1);
    // Событие приходит внутри Apply. Actor обязан дождаться mutex, а не
    // проигнорировать его через try_lock и ждать нового RPC State.
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(25), observed.changed())
            .await
            .is_err()
    );
    release.send(()).unwrap();
    inflight.await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), observed.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*observed.borrow(), (2, 1));
    drop(events);
    tokio::time::timeout(std::time::Duration::from_secs(1), &mut safety.0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*observed.borrow(), (3, 1)); // закрытие источника тоже проверено
}

#[tokio::test]
async fn safety_startup_sweep_recovers_prior_session_and_does_not_own_backend_cycle() {
    let (events, receiver) = tokio::sync::watch::channel(0);
    let (reports, mut observed) = tokio::sync::watch::channel((0, 0));
    let backend = std::sync::Arc::new(std::sync::Mutex::new(CleanupOnEvent {
        active: true,
        calls: 0,
        cleanups: 0,
        reports,
    }));
    let weak = std::sync::Arc::downgrade(&backend);
    let mut safety = super::spawn_safety(
        TestEvents(receiver),
        weak.clone(),
        tokio::runtime::Handle::current(),
        std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        cleanup_on_event,
    );
    observed.changed().await.unwrap();
    assert_eq!(*observed.borrow(), (1, 1));
    drop(backend);
    drop(events);
    tokio::time::timeout(std::time::Duration::from_secs(1), &mut safety.0)
        .await
        .unwrap()
        .unwrap();
    assert!(weak.upgrade().is_none());
}

fn process_status() -> Vec<u8> {
    b"Name:\ttrusted-core\nUid:\t969\t969\t969\t969\nNoNewPrivs:\t1\nCapInh:\t0000000000001000\nCapPrm:\t0000000000001000\nCapEff:\t0000000000001000\nCapBnd:\t0000000000001000\nCapAmb:\t0000000000001000\n".to_vec()
}
#[test]
fn worker_status_pins_all_uids_no_new_privileges_and_exact_capability_sets() {
    let status = process_status();
    assert!(super::verify_worker_status(&status, 969).is_ok());
    for (from, to) in [
        ("969\t969\t969\t969", "969\t1000\t969\t969"),
        ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
        ("CapEff:\t0000000000001000", "CapEff:\t0000000000003000"),
        ("CapAmb:\t0000000000001000", "CapAmb:\t0000000000000000"),
        ("CapPrm:\t0000000000001000", "CapPrm:\tinvalid"),
        ("CapInh:\t0000000000001000", "CapInh:\t0000000000000000"),
        ("Uid:\t969\t969\t969\t969", "Uid:\t969\t969\t969"),
        (
            "CapBnd:\t0000000000001000",
            "CapBnd:\t0000000000001000\nCapBnd:\t0000000000001000",
        ),
    ] {
        let changed = std::str::from_utf8(&status).unwrap().replace(from, to);
        assert_eq!(
            super::verify_worker_status(changed.as_bytes(), 969),
            Err(ServiceError::Unavailable)
        );
    }
    assert_eq!(
        super::verify_worker_status(&status, 1000),
        Err(ServiceError::Unavailable)
    );
    let mut oversized = status.clone();
    oversized.resize(16 * 1024 + 1, b' ');
    assert_eq!(
        super::verify_worker_status(&oversized, 969),
        Err(ServiceError::Unavailable)
    );
}

#[tokio::test]
async fn background_tasks_keep_running_after_blocking_job_returns() {
    let host = actor_fixture();
    let (_keep, cancel) = crate::Cancellation::new();
    let (completed, receiver) = tokio::sync::oneshot::channel();
    host.job(super::super::Operation::RuntimeProbe(completed), cancel)
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), receiver)
        .await
        .unwrap()
        .unwrap();
    host._monitor.shutdown().await;
}

#[tokio::test]
async fn state_reports_no_managed_policy_with_another_users_quarantine() {
    use crate::helper::service::{ProtectionHost, ProtectionState};
    use crate::managed_network::{Journal, Ownership, QuarantineIntent};

    let path = StartupJournal::new("state-quarantine-owner");
    let (dev, ino) = super::super::namespace().unwrap();
    let owner = Ownership::new(1000, 77, 1, dev, ino).unwrap();
    let mut journal = Journal::open(&path.0, owner).unwrap();
    journal
        .begin_fake_quarantine(
            owner,
            42,
            QuarantineIntent {
                tun: None,
                horizon_ms: 90_000,
            },
        )
        .unwrap();

    let mut host = actor_fixture();
    host.backend.lock().unwrap().journal = Some(journal);
    let (_keep, cancel) = crate::Cancellation::new();
    assert_eq!(
        host.state(0, cancel).await,
        Ok(ProtectionState::NoManagedPolicy)
    );
    let backend = host.backend.lock().unwrap();
    let journal = backend.journal.as_ref().unwrap();
    assert_eq!(journal.ownership(), owner);
    assert!(journal.fake_quarantine().is_some());
}

#[tokio::test]
async fn dropping_caller_does_not_release_backend_before_effect_finishes() {
    let host = std::sync::Arc::new(actor_fixture());
    let (_keep, cancel) = crate::Cancellation::new();
    let (entered, started) = tokio::sync::oneshot::channel();
    let (resume, resume_wait) = tokio::sync::oneshot::channel();
    let (finished, completed) = tokio::sync::oneshot::channel();
    let shared = std::sync::Arc::clone(&host);
    let caller = tokio::spawn(async move {
        shared
            .job(
                super::super::Operation::RetentionProbe {
                    entered,
                    resume: resume_wait,
                    finished,
                },
                cancel,
            )
            .await
    });
    started.await.unwrap();
    caller.abort();
    assert!(matches!(
        host.backend.try_lock(),
        Err(std::sync::TryLockError::WouldBlock)
    ));
    resume.send(()).unwrap();
    completed.await.unwrap();
    // blocking job ещё может завершать Reply, но обе стороны больше не держат
    // зависимых эффектов; runtime остаётся живым до выхода из теста.
}

#[test]
fn worker_uid_is_dedicated_and_unambiguous() {
    assert_eq!(
        parse_worker_uid(
            b"root:x:0:0::/:/bin/sh\nyonik-worker:x:969:969::/nonexistent:/usr/bin/nologin\n"
        ),
        Ok(969)
    );
    for bytes in [
        b"yonik-worker:x:0:0::/:/bin/sh\n".as_slice(),
        b"yonik-worker:x:969:969::/:/bin/sh\nyonik-worker:x:970:970::/:/bin/sh\n",
        b"yonik-worker:x:969\n",
        b"root:x:0:0::/:/bin/sh\n",
    ] {
        assert_eq!(parse_worker_uid(bytes), Err(ServiceError::Unavailable));
    }
}

#[test]
fn only_a_literal_address_can_skip_bootstrap() {
    use crate::TransportProtocol::Tcp;
    for (value, expected) in [
        (
            "vless://11111111-1111-1111-1111-111111111111@192.0.2.5:443",
            Ok((Some("192.0.2.5".parse().unwrap()), Tcp)),
        ),
        (
            "vless://11111111-1111-1111-1111-111111111111@example.org:443",
            Ok((None, Tcp)),
        ),
        (
            "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443",
            Err(ServiceError::Refused(UnsupportedReason::ServerEndpoint)),
        ),
        (
            "vless://11111111-1111-1111-1111-111111111111@[fe80::1]:443",
            Err(ServiceError::Refused(UnsupportedReason::ServerEndpoint)),
        ),
        (
            "vless://11111111-1111-1111-1111-111111111111@169.254.1.1:443",
            Err(ServiceError::Refused(UnsupportedReason::ServerEndpoint)),
        ),
    ] {
        let mut report = yonik_import::import_bytes(value.as_bytes().to_vec()).unwrap();
        let server = report.servers.remove(0);
        assert_eq!(endpoint(&server), expected);
    }
}

#[tokio::test]
async fn actual_backend_rejects_hostname_without_private_zone_state() {
    let monitor = crate::NetworkMonitor::start().unwrap();
    let mut backend = super::Backend {
        profile_owner: None,
        path: "/run/yonik/unused-denied-session-test".into(),
        journal: None,
        private_dns_zones: Err(crate::managed_network::JournalError::Missing),
        watch: monitor.watch(),
        seed: 1,
        epoch: 1,
        native_eligibility: None,
        native_owner: super::native_owner::NativeOwnerState::fresh(),
        bindings: None,
        supervisor: None,
        worker_uncertain: false,
        active: None,
        tun_custody: None,
        registry: None,
        fake_dns: super::session_fake_dns::FakeDnsState::new(None),
        fake_dns_reap: None,
        dhcp_sleep: Default::default(),
        exited: std::sync::Arc::new(tokio::sync::Notify::new()),
        isolated: true,
    };
    let report = yonik_import::import_bytes(
        b"vless://11111111-1111-1111-1111-111111111111@example.org:443".to_vec(),
    )
    .unwrap();
    let request = crate::helper::service::SystemProfileRequest {
        policy: None,
        fake_dns_domains: None,
        fake_dns_policy_resolver: None,
        exclusions: Default::default(),
        peer: None,
        server: yonik_import::ServerIntent::from_server(&report.servers[0]).unwrap(),
        engine: yonik_engine::Engine::Xray,
        kill_switch: false,
    };
    let (_keep, mut cancel) = crate::Cancellation::new();
    assert_eq!(
        backend
            .prepare_profile(1000, request, &mut cancel)
            .await
            .err(),
        Some(ServiceError::Unsupported)
    );
    assert!(backend.journal.is_none());
    assert!(backend.supervisor.is_none());
    assert!(backend.registry.is_none());
    assert!(!backend.worker_uncertain);
    monitor.shutdown().await;
}

#[test]
fn supported_tcp_underlays_share_endpoint_but_unbound_udp_is_rejected() {
    for transport in ["tcp", "ws", "grpc", "xhttp"] {
        let value =
            format!("vless://11111111-1111-1111-1111-111111111111@192.0.2.5:443?type={transport}");
        let report = yonik_import::import_bytes(value.into_bytes()).unwrap();
        assert!(endpoint(&report.servers[0]).is_ok());
    }
    let report = yonik_import::import_bytes(b"socks5://192.0.2.5:1080".to_vec()).unwrap();
    assert_eq!(
        endpoint(&report.servers[0]),
        Err(ServiceError::Refused(UnsupportedReason::ServerEndpoint))
    );
}

fn proxy_kernel_route(owner: crate::managed_network::Ownership) -> crate::KernelRoute {
    let (device, inode) = owner.namespace();
    crate::KernelRoute {
        namespace: crate::NetworkNamespace { device, inode },
        query: crate::RouteQuery::new("192.0.2.5".parse().unwrap(), 969),
        table: Some(254),
        output_interface: std::num::NonZeroU32::new(2),
        gateway: Some("192.0.2.1".parse().unwrap()),
        preferred_source: None,
        kind: crate::RouteKind::Unicast,
        flags: 0,
        nexthop_id: None,
        attributes: vec![],
        incomplete: vec![],
    }
}

#[test]
fn proxy_route_refusals_carry_proxy_route_reason() {
    let owner = crate::managed_network::Ownership::new(1000, 77, 1, 1, 2).unwrap();
    let route = proxy_kernel_route(owner);
    assert_eq!(checked_route(&route, owner, 987), Ok(2));
    let refused = Err(ServiceError::Refused(UnsupportedReason::ProxyRoute));
    // nexthop-объект (типично для маршрутов другого VPN) нельзя закрепить.
    let mut nexthop = route.clone();
    nexthop.nexthop_id = Some(7);
    assert_eq!(checked_route(&nexthop, owner, 987), refused);
    let mut no_oif = route.clone();
    no_oif.output_interface = None;
    assert_eq!(checked_route(&no_oif, owner, 987), refused);
    // Маршрут в собственной таблице сессии означает петлю через TUN.
    assert_eq!(checked_route(&route, owner, 254), refused);
    let mut foreign = route;
    foreign.namespace.inode = 3;
    assert_eq!(checked_route(&foreign, owner, 987), refused);
    // Та же проверка для маршрута к DNS-серверу сообщает dns_route.
    let error = checked_route(&nexthop, owner, 987).unwrap_err();
    assert_eq!(
        route_refusal(error, true),
        ServiceError::Refused(UnsupportedReason::DnsRoute)
    );
    assert_eq!(route_refusal(error, false), error);
    assert_eq!(
        route_refusal(ServiceError::Unavailable, true),
        ServiceError::Unavailable
    );
}

#[test]
fn bootstrap_answer_only_through_another_vpn_is_a_vpn_conflict() {
    use super::ProxyRouteSelection;
    let owner = crate::managed_network::Ownership::new(1000, 77, 1, 1, 2).unwrap();
    let topology = egress_topology(false);
    let uplink = proxy_kernel_route(owner);
    let mut wireguard = uplink.clone();
    wireguard.output_interface = std::num::NonZeroU32::new(4);
    let mut unpinned = uplink.clone();
    unpinned.nexthop_id = Some(7);
    let proxy_route = ServiceError::Refused(UnsupportedReason::ProxyRoute);
    let vpn_conflict = ServiceError::Refused(UnsupportedReason::VpnConflict);

    // Единственный ответ bootstrap ведёт в WireGuard: перебор не прерывается,
    // итог — vpn_conflict, а не proxy_route.
    let mut selection = ProxyRouteSelection::new(owner, 987, Some(&topology));
    assert_eq!(selection.accept(Ok(&wireguard)), Ok(false));
    assert_eq!(selection.refusal(), vpn_conflict);
    // Следующий ответ через uplink выбирается.
    assert_eq!(selection.accept(Ok(&uplink)), Ok(true));

    // Без маршрута через другой VPN остаётся общий отказ маршрута.
    let mut selection = ProxyRouteSelection::new(owner, 987, Some(&topology));
    assert_eq!(selection.accept(Ok(&unpinned)), Ok(false));
    assert_eq!(selection.accept(Err(ServiceError::Unavailable)), Ok(false));
    assert_eq!(selection.refusal(), proxy_route);
    // Причина vpn_conflict не теряется после следующего неудачного ответа.
    assert_eq!(selection.accept(Ok(&wireguard)), Ok(false));
    assert_eq!(selection.accept(Ok(&unpinned)), Ok(false));
    assert_eq!(selection.refusal(), vpn_conflict);

    // Литеральный адрес: маршрут через WireGuard выбран пользователем явно,
    // а ошибка маршрута сразу завершает Prepare.
    let mut selection = ProxyRouteSelection::new(owner, 987, None);
    assert_eq!(selection.accept(Ok(&wireguard)), Ok(true));
    assert_eq!(selection.accept(Ok(&unpinned)), Err(proxy_route));
    assert_eq!(
        selection.accept(Err(ServiceError::Unavailable)),
        Err(ServiceError::Unavailable)
    );
}

#[test]
fn refusal_reason_refinement_keeps_other_errors() {
    use crate::helper::PreparedError;
    let dns = UnsupportedReason::DnsRoute;
    assert_eq!(
        ServiceError::Unsupported.or_reason(dns),
        ServiceError::Refused(dns)
    );
    // Уже известная причина важнее общей причины подсистемы.
    let tls = ServiceError::Refused(UnsupportedReason::ResolverTls);
    assert_eq!(tls.or_reason(dns), tls);
    assert_eq!(tls.with_reason(dns), ServiceError::Refused(dns));
    assert_eq!(
        ServiceError::Prepared(PreparedError::Unsupported).or_reason(dns),
        ServiceError::Prepared(PreparedError::Refused(dns))
    );
    for other in [
        ServiceError::Unavailable,
        ServiceError::Busy,
        ServiceError::Cancelled,
        ServiceError::InvalidRequest,
        ServiceError::Prepared(PreparedError::Stale),
    ] {
        assert_eq!(other.or_reason(dns), other);
        assert_eq!(other.with_reason(dns), other);
    }
}

#[test]
fn worker_check_separates_engine_rejection_from_infrastructure() {
    use crate::helper::WorkerSupervisorError as E;
    assert_eq!(
        worker_check_error(E::ConfigRejected),
        ServiceError::Refused(UnsupportedReason::EngineConfigRejected)
    );
    assert_eq!(worker_check_error(E::Cancelled), ServiceError::Cancelled);
    for infrastructure in [
        E::Busy,
        E::Unavailable,
        E::Untrusted,
        E::Timeout,
        E::Protocol,
        E::Stale,
        E::NotEmpty,
        E::RecoveryRequired,
        E::UnitProofGap,
    ] {
        assert_eq!(
            worker_check_error(infrastructure),
            ServiceError::Unavailable,
            "{infrastructure:?}"
        );
    }
}

// WireGuard сам по себе больше не отказ: решают маршруты к DNS и к ответам
// (`session_bootstrap::tests`), а приватное имя отклоняется до любого DNS.
#[tokio::test]
async fn bootstrap_refuses_private_names_before_any_dns() {
    let owner = crate::managed_network::Ownership::new(1000, 77, 1, 1, 2).unwrap();
    let (_keep, mut cancel) = crate::Cancellation::new();
    let private = std::collections::BTreeSet::new();
    let topology = egress_topology(false);
    let result = super::BootstrapAddress::resolve(
        &"proxy.local".parse().unwrap(),
        &private,
        &topology,
        owner,
        987,
        &mut cancel,
    )
    .await;
    assert_eq!(
        result.err(),
        Some(ServiceError::Refused(UnsupportedReason::ServerEndpoint))
    );
}

#[test]
fn hysteria2_endpoint_is_bound_udp() {
    let report = yonik_import::import_bytes(
        b"hysteria2://synthetic-auth@192.0.2.5:443?sni=example.org".to_vec(),
    )
    .unwrap();
    assert_eq!(
        endpoint(&report.servers[0]),
        Ok((
            Some("192.0.2.5".parse().unwrap()),
            crate::TransportProtocol::Udp
        ))
    );
}

#[test]
fn link_binding_keeps_devconf_token_and_gso_exact() {
    let mut expected = super::super::tests::link(16, Some(b"tun"), false);
    expected.unknown.push(crate::NetworkAttribute {
        kind: 23,
        value: vec![0; 200],
    });
    let mut actual = expected.clone();
    actual.flags |= 0x10000 | 0x40;
    actual.operational_state = Some(0);
    assert!(same_link_contract(&expected, &actual));
    for kind in [26, 40, 41, 63, 64] {
        let mut changed = actual.clone();
        changed.unknown.push(crate::NetworkAttribute {
            kind,
            value: vec![1, 2, 3, 4],
        });
        assert!(!same_link_contract(&expected, &changed));
    }
    actual.unknown[0].value.fill(99);
    assert!(same_link_contract(&expected, &actual));
}

#[test]
fn link_binding_ignores_only_dynamic_ipv6_fields_and_pins_nested_conf_and_token() {
    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&u16::try_from(value.len() + 4).unwrap().to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(value);
        bytes.resize((bytes.len() + 3) & !3, 0);
        bytes
    }
    fn af(conf: u8, token: u8, stats: u8) -> Vec<u8> {
        let mut fields = attr(2, &[conf; 4]);
        fields.extend(attr(7, &[token; 16]));
        fields.extend(attr(3, &[1u64.to_ne_bytes(), [stats; 8]].concat()));
        attr(10, &fields)
    }
    let mut expected = super::super::tests::link(16, Some(b"tun"), false);
    expected.unknown.push(crate::NetworkAttribute {
        kind: 26,
        value: af(1, 2, 3),
    });
    let mut actual = expected.clone();
    actual.unknown[0].value = af(1, 2, 4);
    assert!(same_link_contract(&expected, &actual));
    actual.unknown[0].value = af(9, 2, 4);
    assert!(!same_link_contract(&expected, &actual));
    actual.unknown[0].value = af(1, 9, 4);
    assert!(!same_link_contract(&expected, &actual));
}

#[derive(Default)]
struct FakeRecovery {
    events: Vec<&'static str>,
    unknown_worker: bool,
    cancelled_network: bool,
    failed_unlock: bool,
}
impl RecoveryHost for FakeRecovery {
    async fn stop_worker(&mut self) -> Result<(), ServiceError> {
        self.events
            .push("activation-off/services-off/cgroups-empty");
        if self.unknown_worker {
            Err(ServiceError::Unavailable)
        } else {
            Ok(())
        }
    }
    async fn restrict(&mut self) -> Result<(), ServiceError> {
        self.events.push("public-block-without-exceptions");
        Ok(())
    }
    async fn cleanup_network(&mut self) -> Result<(), ServiceError> {
        self.events.push("rules/routes/addresses/tun");
        if self.cancelled_network {
            Err(ServiceError::Cancelled)
        } else {
            Ok(())
        }
    }
    async fn unlock(&mut self) -> Result<(), ServiceError> {
        self.events.push("unlock-public-block");
        if self.failed_unlock {
            Err(ServiceError::Unavailable)
        } else {
            Ok(())
        }
    }
    async fn clear_intent(&mut self) -> Result<(), ServiceError> {
        self.events.push("clear-durable-disposition");
        Ok(())
    }
}

#[tokio::test]
async fn kill_switch_false_unlocks_only_after_worker_and_network_cleanup() {
    let mut host = FakeRecovery::default();
    assert!(recover_ordered(&mut host, true, false).await.is_ok());
    assert_eq!(
        host.events,
        [
            "activation-off/services-off/cgroups-empty",
            "public-block-without-exceptions",
            "rules/routes/addresses/tun",
            "unlock-public-block",
            "clear-durable-disposition"
        ]
    );
    // Тот же recovery protocol применяется при повторном Stop; stale ticket
    // завершённой invocation не участвует в авторизации cleanup.
    host.events.clear();
    assert!(recover_ordered(&mut host, true, false).await.is_ok());
    assert_eq!(host.events.last(), Some(&"clear-durable-disposition"));
}

#[tokio::test]
async fn kill_switch_true_keeps_restrictive_policy_and_unknown_worker_blocks_cleanup() {
    let mut host = FakeRecovery::default();
    assert!(recover_ordered(&mut host, true, true).await.is_ok());
    assert!(!host.events.contains(&"unlock-public-block"));
    assert_eq!(host.events.last(), Some(&"clear-durable-disposition"));
    host.events.clear();
    host.unknown_worker = true;
    assert!(matches!(
        recover_ordered(&mut host, true, false).await,
        Err(RecoveryFailure::WorkerUnknown)
    ));
    assert_eq!(host.events, ["activation-off/services-off/cgroups-empty"]);
}

#[tokio::test]
async fn partial_cleanup_cancellation_and_unlock_failure_retain_disposition() {
    let mut host = FakeRecovery {
        cancelled_network: true,
        ..FakeRecovery::default()
    };
    assert!(matches!(
        recover_ordered(&mut host, true, false).await,
        Err(RecoveryFailure::Network(ServiceError::Cancelled))
    ));
    assert!(!host.events.contains(&"unlock-public-block"));
    assert!(!host.events.contains(&"clear-durable-disposition"));
    host.events.clear();
    host.cancelled_network = false;
    host.failed_unlock = true;
    assert!(matches!(
        recover_ordered(&mut host, true, false).await,
        Err(RecoveryFailure::Network(ServiceError::Unavailable))
    ));
    assert!(!host.events.contains(&"clear-durable-disposition"));
}

#[test]
fn durable_choice_survives_restart_and_missing_legacy_choice_is_restrictive() {
    assert!(keep_after_stop(false, Some(true)));
    assert!(!keep_after_stop(false, Some(false)));
    assert!(keep_after_stop(false, None));
    assert!(!keep_after_stop(true, Some(true)));
}

#[tokio::test]
async fn pidfd_exit_wakes_safety_without_network_event_or_rpc() {
    let (network, receiver) = tokio::sync::watch::channel(0);
    let signal = std::sync::Arc::new(tokio::sync::Notify::new());
    let (reports, mut observed) = tokio::sync::watch::channel((0, 0));
    let backend = std::sync::Arc::new(std::sync::Mutex::new(CleanupOnEvent {
        active: false,
        calls: 0,
        cleanups: 0,
        reports,
    }));
    let _safety = super::spawn_safety(
        super::SessionEvents::new(TestEvents(receiver), signal.clone()),
        std::sync::Arc::downgrade(&backend),
        tokio::runtime::Handle::current(),
        std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        cleanup_on_event,
    );
    observed.changed().await.unwrap();
    backend.lock().unwrap().active = true;
    let mut child = tokio::process::Command::new("/usr/bin/sleep")
        .arg("60")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let _watch = super::watch_worker_exit(child.id().unwrap(), signal).unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(25), observed.changed())
            .await
            .is_err()
    );
    child.kill().await.unwrap();
    child.wait().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), observed.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*observed.borrow(), (2, 1));
    assert_eq!(*network.borrow(), 0);
}

#[tokio::test]
#[ignore = "Диагностическая регрессия: только отдельные namespaces через safe runner"]
async fn real_namespace_persistent_tun_queue_contract() {
    use crate::managed_network::{Journal, Ownership, tun::TunExecutor};
    use std::os::unix::fs::MetadataExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let ns = std::fs::metadata("/proc/thread-self/ns/net").unwrap();
    let owner = Ownership::new(
        rustix::process::getuid().as_raw(),
        77,
        99,
        ns.dev(),
        ns.ino(),
    )
    .unwrap();
    // До эффектов fixture требует отличный от host namespace и явный marker.
    let mut executor = TunExecutor::isolated_fixture(owner).unwrap();
    let (_keep, mut cancel) = crate::Cancellation::new();
    let baseline = crate::read_topology(&mut cancel, super::DEADLINE)
        .await
        .unwrap();
    let sing_box = std::env::var_os("YONIK_TUN_ATTACH_ENGINE").as_deref()
        == Some(std::ffi::OsStr::new("sing-box"));
    let engine = if sing_box {
        yonik_engine::Engine::SingBox
    } else {
        yonik_engine::Engine::Xray
    };
    let plan =
        crate::helper::SessionNetworkPlan::reserve_for_engine(owner, &baseline, engine).unwrap();
    let mut journal =
        Journal::open(std::path::Path::new("/tmp/yonik-attach-diagnostic"), owner).unwrap();
    let index = plan.configure(&mut executor, &mut journal).await.unwrap();
    plan.capture(&mut executor, &mut journal, index)
        .await
        .unwrap();
    // Отдельный causal control только в уже проверенном собственном namespace.
    // Production configure и fencing этим экспериментом не меняются.
    if std::env::var_os("YONIK_TUN_DIAGNOSTIC_ADDRGEN_NONE").as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        let current = crate::read_topology(&mut cancel, super::DEADLINE)
            .await
            .unwrap();
        let link = current
            .links
            .iter()
            .find(|link| link.index == index)
            .unwrap();
        assert!(
            tokio::process::Command::new("/usr/bin/ip")
                .args([
                    "link",
                    "set",
                    "dev",
                    std::str::from_utf8(&link.name).unwrap(),
                    "addrgenmode",
                    "none"
                ])
                .status()
                .await
                .unwrap()
                .success()
        );
    }
    let before = crate::read_topology(&mut cancel, super::DEADLINE)
        .await
        .unwrap();
    let before = before.links.into_iter().find(|l| l.index == index).unwrap();
    let script = "import sys,fcntl,struct\nf=open('/dev/net/tun','r+b',buffering=0)\nfcntl.ioctl(f,0x400454ca,struct.pack('16sH',sys.argv[1].encode(),int(sys.argv[2]))+bytes(22))\nif int(sys.argv[2]) & 0x4000:\n h=bytearray(4)\n fcntl.ioctl(f,0x800454d7,h,True)\n assert struct.unpack('I',h)[0]==10\nprint('READY',flush=True)\nsys.stdin.buffer.read(1)\n";
    let mut child = tokio::process::Command::new("/usr/bin/python3")
        .args([
            "-c",
            script,
            std::str::from_utf8(&before.name).unwrap(),
            if sing_box { "4097" } else { "20481" },
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut output = tokio::io::BufReader::new(child.stdout.take().unwrap());
    let mut ready = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        output.read_line(&mut ready),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ready, "READY\n");
    let after = crate::read_topology(&mut cancel, super::DEADLINE)
        .await
        .unwrap();
    plan.verify_external(&baseline, after.clone(), &journal, index)
        .unwrap();
    for alteration in 0..3 {
        let mut foreign = after.clone();
        let link = foreign.links.iter_mut().find(|l| l.index == index).unwrap();
        match alteration {
            0 => link.unknown.push(crate::NetworkAttribute {
                kind: 9999,
                value: vec![1],
            }),
            1 => link.alias = Some(b"foreign".to_vec()),
            _ => link.index += 100,
        }
        assert!(
            plan.verify_external(&baseline, foreign, &journal, index)
                .is_err()
        );
    }
    let after = after.links.into_iter().find(|l| l.index == index).unwrap();
    super::diagnostic_link("raw", &before, &after);
    let same = same_link_contract(&before, &after);
    child.stdin.take().unwrap().write_all(b"x").await.unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    plan.cleanup_after_worker(&mut executor, &mut journal, index)
        .await
        .unwrap();
    // Оба framing режима заранее установлены; неизвестные поля не маскируются.
    assert!(
        same,
        "Контракт persistent TUN изменился при открытии очереди"
    );
}

#[test]
fn link_binding_pins_vnet_header_for_both_engine_modes() {
    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&u16::try_from(value.len() + 4).unwrap().to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(value);
        bytes.resize((bytes.len() + 3) & !3, 0);
        bytes
    }
    for expected in [0, 1] {
        let mut before = super::super::tests::link(16, Some(b"tun"), false);
        before.unknown.push(crate::NetworkAttribute {
            kind: 18,
            value: attr(2, &attr(5, &[expected])),
        });
        let mut after = before.clone();
        assert!(same_link_contract(&before, &after));
        after.unknown[0].value = attr(2, &attr(5, &[1 - expected]));
        assert!(!same_link_contract(&before, &after));
    }
}

#[tokio::test]
async fn authorized_stop_waits_for_exact_backend_guard_used_by_safety() {
    type Hold = (
        tokio::sync::oneshot::Sender<()>,
        std::sync::mpsc::Receiver<()>,
    );
    static HOLD: std::sync::Mutex<Option<Hold>> = std::sync::Mutex::new(None);
    fn held_sweep(_: &mut super::Backend, _: &tokio::runtime::Handle) {
        if let Some((entered, release)) = HOLD.lock().unwrap().take() {
            entered.send(()).unwrap();
            release.recv().unwrap();
        }
    }
    let host = actor_fixture();
    let (entered, ready) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    *HOLD.lock().unwrap() = Some((entered, wait));
    let (events, receiver) = tokio::sync::watch::channel(0);
    let mut sweep = super::spawn_safety(
        TestEvents(receiver),
        std::sync::Arc::downgrade(&host.backend),
        tokio::runtime::Handle::current(),
        std::sync::Arc::clone(&host.operations),
        held_sweep,
    );
    ready.await.unwrap();
    let (_keep, cancel) = crate::Cancellation::new();
    let stop = host.job(super::super::Operation::Stop(1000), cancel);
    tokio::pin!(stop);
    let early = tokio::time::timeout(std::time::Duration::from_millis(25), &mut stop).await;
    release.send(()).unwrap();
    assert!(
        early.is_err(),
        "Stop отклонён до освобождения настоящего safety/backend guard"
    );
    assert!(matches!(
        stop.await.unwrap(),
        super::super::Reply::State(crate::helper::ProtectionState::NoManagedPolicy)
    ));
    assert_eq!(host.backend.lock().unwrap().epoch, 2);
    drop(events);
    tokio::time::timeout(std::time::Duration::from_secs(2), &mut sweep.0)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn prepared_context_waits_for_the_safety_operation() {
    use crate::helper::ProtectionHost;

    let host = actor_fixture();
    let safety = std::sync::Arc::clone(&host.operations)
        .acquire_owned()
        .await
        .unwrap();
    let (_keep, cancel) = crate::Cancellation::new();
    let context = host.context_for_apply(1000, cancel);
    tokio::pin!(context);
    assert!(futures_util::poll!(context.as_mut()).is_pending());
    drop(safety);
    // Начальная топология тестового хоста может ещё не иметь покрытия маршрутов.
    assert!(matches!(
        context.await,
        Ok(_) | Err(ServiceError::Unavailable)
    ));
}

#[tokio::test]
async fn dropped_authorized_stop_caller_keeps_bounded_slot_until_cleanup_ack() {
    let host = actor_fixture();
    let sweep = std::sync::Arc::clone(&host.operations)
        .acquire_owned()
        .await
        .unwrap();
    let (_keep, cancel) = crate::Cancellation::new();
    let mut stop = Box::pin(host.job(super::super::Operation::Stop(1000), cancel));
    assert!(futures_util::poll!(stop.as_mut()).is_pending());
    assert_eq!(host.stop_admission.available_permits(), 0);
    drop(stop); // Уже допущенный Stop остаётся владельцем отдельной задачи.
    let (_keep2, cancel2) = crate::Cancellation::new();
    assert!(matches!(
        host.job(super::super::Operation::Stop(1000), cancel2).await,
        Err(ServiceError::Busy)
    ));
    let waiter = std::sync::Arc::clone(&host.stop_admission).acquire_owned();
    tokio::pin!(waiter);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(25), &mut waiter)
            .await
            .is_err()
    );
    assert_eq!(host.backend.lock().unwrap().epoch, 1);
    drop(sweep);
    let _ack = tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(host.backend.lock().unwrap().epoch, 2);
}
#[tokio::test]
async fn stop_wait_preserves_timeout_cancellation_and_no_effect_before_admission() {
    let operations = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let (_keep, mut cancel) = crate::Cancellation::new();
    let timeout = super::super::wait_for_stop(
        operations.clone(),
        &mut cancel,
        std::time::Duration::from_millis(1),
    )
    .await
    .expect_err("permit удерживается");
    assert_eq!(timeout.to_string(), "timeout");
    assert!(matches!(
        super::super::wait_for_stop(
            operations.clone(),
            &mut cancel,
            std::time::Duration::from_millis(1)
        )
        .await,
        Err(ServiceError::Prepared(
            crate::helper::PreparedError::Timeout
        ))
    ));
    let (signal, mut cancel) = crate::Cancellation::new();
    signal.send_replace(true);
    assert!(matches!(
        super::super::wait_for_stop(operations, &mut cancel, std::time::Duration::from_secs(1))
            .await,
        Err(ServiceError::Cancelled)
    ));
    let host = actor_fixture();
    assert!(matches!(
        host.job(super::super::Operation::Stop(1000), cancel).await,
        Err(ServiceError::Cancelled)
    ));
    assert_eq!(host.backend.lock().unwrap().epoch, 1);
    assert_eq!(host.stop_admission.available_permits(), 1);
}

#[tokio::test]
async fn app_policy_denied_before_backend_resources() {
    let host = actor_fixture();
    let mut backend = std::sync::Arc::try_unwrap(host.backend)
        .ok()
        .unwrap()
        .into_inner()
        .ok()
        .unwrap();
    let report = yonik_import::import_bytes(
        b"vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443".to_vec(),
    )
    .unwrap();
    let policy = yonik_engine::policy_wire::SystemPolicy::parse(r#"{"version":1,"default_action":"proxy","user_rules":[{"id":1,"enabled":true,"action":"block","domain":[],"domain_suffix":[],"ip_cidr":[],"executable_paths":["/usr/bin/client"]}],"preset_rules":[],"lan":[],"private_networks":[],"private_domains":[]}"#).unwrap();
    let request = crate::helper::service::SystemProfileRequest {
        server: yonik_import::ServerIntent::from_server(&report.servers[0]).unwrap(),
        engine: yonik_engine::Engine::Xray,
        kill_switch: false,
        policy: Some(policy),
        fake_dns_domains: None,
        fake_dns_policy_resolver: None,
        exclusions: Default::default(),
        peer: None,
    };
    let (_keep, mut cancel) = crate::Cancellation::new();
    assert_eq!(
        backend
            .prepare_profile(1000, request, &mut cancel)
            .await
            .err(),
        Some(ServiceError::Refused(
            UnsupportedReason::AttributionUnavailable
        ))
    );
    assert!(backend.journal.is_none());
    assert!(backend.registry.is_none());
    assert!(backend.supervisor.is_none());
    assert!(!backend.worker_uncertain);
    assert!(backend.active.is_none());
}

#[tokio::test]
async fn исключения_вне_основного_пути_отказывают_до_ресурсов() {
    let host = actor_fixture();
    let mut backend = std::sync::Arc::try_unwrap(host.backend)
        .ok()
        .unwrap()
        .into_inner()
        .ok()
        .unwrap();
    let report = yonik_import::import_bytes(
        b"vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443".to_vec(),
    )
    .unwrap();
    let proxy = r#"{"version":1,"default_action":"proxy","user_rules":[],"preset_rules":[],"lan":[],"private_networks":[],"private_domains":[]}"#;
    let app = r#"{"version":1,"default_action":"proxy","user_rules":[{"id":1,"enabled":true,"action":"block","domain":[],"domain_suffix":[],"ip_cidr":[],"executable_paths":["/usr/bin/client"]}],"preset_rules":[],"lan":[],"private_networks":[],"private_domains":[]}"#;
    for (policy, fake_dns) in [(proxy, true), (app, false)] {
        let request = crate::helper::service::SystemProfileRequest {
            server: yonik_import::ServerIntent::from_server(&report.servers[0]).unwrap(),
            engine: yonik_engine::Engine::Xray,
            kill_switch: true,
            policy: Some(yonik_engine::policy_wire::SystemPolicy::parse(policy).unwrap()),
            fake_dns_domains: fake_dns.then(|| vec!["example.test".to_owned()]),
            fake_dns_policy_resolver: None,
            exclusions: crate::helper::LocalExclusions {
                lan: true,
                local_vpn: false,
            },
            peer: None,
        };
        let (_keep, mut cancel) = crate::Cancellation::new();
        assert_eq!(
            backend
                .prepare_profile(1000, request, &mut cancel)
                .await
                .err(),
            Some(ServiceError::Refused(UnsupportedReason::Policy)),
            "fake_dns={fake_dns}"
        );
        assert!(backend.journal.is_none());
        assert!(backend.registry.is_none());
        assert!(backend.supervisor.is_none());
        assert!(!backend.worker_uncertain);
        assert!(backend.active.is_none());
    }
}

#[tokio::test]
#[ignore = "Одноразовая QEMU VM в отдельном сетевом namespace"]
async fn local_exclusions_resume_cleanup_after_reopen() {
    use crate::{
        Cancellation,
        helper::SessionNetworkPlan,
        managed_network::{Journal, Resource, tun::TunExecutor},
    };
    use std::{fs, process::Command, time::Duration};

    assert_eq!(
        std::env::var("YONIK_PRODUCTION_HELPER_VM").as_deref(),
        Ok("1")
    );
    assert_eq!(
        fs::read_to_string("/sys/class/dmi/id/sys_vendor")
            .unwrap()
            .trim(),
        "QEMU"
    );
    assert_eq!(
        fs::read_to_string("/etc/yonik-production-helper-vm").unwrap(),
        "yonik-production-helper-disposable-v1\n"
    );
    assert_ne!(
        fs::read_link("/proc/thread-self/ns/net").unwrap(),
        fs::read_link("/proc/1/ns/net").unwrap()
    );
    let ip = |arguments: &[&str]| {
        let output = Command::new("/usr/bin/ip")
            .args(arguments)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    ip(&["link", "set", "lo", "up"]);
    ip(&["link", "add", "exclusion-lan", "type", "dummy"]);
    ip(&["link", "set", "exclusion-lan", "up"]);
    ip(&[
        "-4",
        "addr",
        "add",
        "192.168.66.1/24",
        "dev",
        "exclusion-lan",
    ]);
    // L3 TUN другого VPN с подключённой очередью: без неё маршрут был бы linkdown.
    ip(&["tuntap", "add", "dev", "exclusionvpn", "mode", "tun"]);
    let _vpn_queue =
        yonik_nsfs::tun::Queue::open("exclusionvpn", yonik_nsfs::tun::Framing::Plain).unwrap();
    ip(&["link", "set", "exclusionvpn", "up"]);
    ip(&["-4", "addr", "add", "10.66.0.1/16", "dev", "exclusionvpn"]);

    let journal_path = StartupJournal::new("local-exclusions");
    let owner = StartupJournal::owner();
    let (_keep, cancel) = Cancellation::new();
    let read_topology = |mut cancel| async move {
        crate::read_topology(&mut cancel, Duration::from_secs(3))
            .await
            .unwrap()
    };
    let baseline = read_topology(cancel.clone()).await;
    let plan = SessionNetworkPlan::reserve(owner, &baseline).unwrap();
    let networks: Vec<_> = plan.tun_prefixes().collect();
    let exclusions = super::LocalExclusionPlan::compute(
        &baseline,
        crate::helper::LocalExclusions {
            lan: true,
            local_vpn: true,
        },
        &super::session_exclusions::Reserved {
            networks: &networks,
            endpoints: &[],
        },
    )
    .unwrap();
    let plan = plan
        .with_throw_routes(&exclusions.throw_prefixes())
        .unwrap()
        .with_lan_dns(&baseline, &exclusions.lan_dns_prefixes())
        .unwrap();
    let mut journal = Journal::open(&journal_path.0, owner).unwrap();
    let mut executor = TunExecutor::open(owner).unwrap();
    let index = plan.configure(&mut executor, &mut journal).await.unwrap();
    plan.capture(&mut executor, &mut journal, index)
        .await
        .unwrap();
    let dns_rules = journal
        .records()
        .iter()
        .filter(|record| matches!(record.resource(), Resource::TunRule { dns: Some(_), .. }))
        .count();
    assert_eq!(dns_rules, 2);
    // Аварийное завершение: живой план потерян, остался только журнал.
    drop(executor);
    drop(journal);
    drop(plan);
    let mut journal = Journal::open(&journal_path.0, owner).unwrap();
    super::cleanup_records(owner, &mut journal).await.unwrap();
    assert!(journal.records().is_empty());
    let after = read_topology(cancel.clone()).await;
    assert!(crate::network::same_external_topology(&baseline, &after));
    eprintln!("Исключения LAN и VPN сняты по журналу после переоткрытия");
}

#[tokio::test]
#[ignore = "Только отдельный user/net namespace с YONIK_NFT_TEST_HOST_NETNS"]
async fn real_backend_custody_unknown_stop_revoke_and_cleanup() {
    use crate::managed_network::{Journal, Ownership, tun::TunExecutor};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let ns = std::fs::metadata("/proc/thread-self/ns/net").unwrap();
    let owner = Ownership::new(
        rustix::process::getuid().as_raw(),
        77,
        99,
        ns.dev(),
        ns.ino(),
    )
    .unwrap();
    let mut executor = TunExecutor::isolated_fixture(owner).unwrap();
    let (_keep, mut cancel) = crate::Cancellation::new();
    let (baseline, baseline_capture) =
        crate::network::read_topology_captured(&mut cancel, super::DEADLINE)
            .await
            .unwrap();
    let plan = crate::helper::SessionNetworkPlan::reserve_for_engine(
        owner,
        &baseline,
        yonik_engine::Engine::SingBox,
    )
    .unwrap();
    let path = std::env::temp_dir().join(format!("yonik-backend-custody-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut journal = Journal::open(&path, owner).unwrap();
    let index = plan.configure(&mut executor, &mut journal).await.unwrap();
    plan.capture(&mut executor, &mut journal, index)
        .await
        .unwrap();
    let super::super::SystemProtectionHost {
        backend, _monitor, ..
    } = actor_fixture();
    let mut backend = match std::sync::Arc::try_unwrap(backend) {
        Ok(mutex) => mutex.into_inner().unwrap(),
        Err(_) => panic!("Fixture не должен разделять Backend"),
    };
    backend.journal = Some(journal);
    backend
        .retain_canonical_queue(&plan, &executor, &mut cancel)
        .await
        .unwrap();
    let plan = super::native_owner::check_actual_boundaries_with_synthetic_inputs(
        &mut backend,
        index,
        &mut cancel,
        plan,
        baseline,
        baseline_capture,
    )
    .await;
    assert!(backend.active.is_none());
    assert!(backend.has_session());
    #[cfg(feature = "test-support")]
    let queue_fd = std::os::fd::AsRawFd::as_raw_fd(
        &backend
            .tun_custody
            .as_ref()
            .unwrap()
            .bound
            .queue_fd_for_test(),
    );
    backend.worker_uncertain = true;
    let mut recovery = super::BackendRecovery {
        backend: &mut backend,
        owner,
    };
    assert!(matches!(
        recovery.cleanup_network().await,
        Err(ServiceError::Busy)
    ));
    assert!(recovery.backend.tun_custody.is_some());
    // Systemd stop здесь не запускается. Проверяется реальный revoke endpoint,
    // который production вызывает только после подтверждения supervisor.recover.
    recovery.backend.worker_uncertain = false;
    recovery.backend.release_stopped_resources();
    assert!(recovery.backend.tun_custody.is_none());
    #[cfg(feature = "test-support")]
    assert!(!std::path::Path::new(&format!("/proc/self/fd/{queue_fd}")).exists());
    // В userns host-root /usr не отображён как uid0: production open правильно
    // отказывает. Cleanup проверяется реальным существующим isolated executor.
    plan.cleanup_after_worker(
        &mut executor,
        recovery.backend.journal.as_mut().unwrap(),
        index,
    )
    .await
    .unwrap();
    assert!(
        recovery
            .backend
            .journal
            .as_ref()
            .unwrap()
            .records()
            .iter()
            .all(|r| r.scope() != crate::managed_network::Scope::Session)
    );
    backend.journal = None;
    drop(backend);
    std::fs::remove_file(path.join("journal.json")).unwrap();
    std::fs::remove_dir(path).unwrap();
}

#[tokio::test]
async fn native_epoch_overflow_permanently_closes_reservation() {
    let host = actor_fixture();
    let mut backend = host.backend.lock().unwrap();
    assert!(backend.native_owner.reserve().is_ok());
    backend.epoch = u64::MAX;
    assert!(backend.invalidate().is_err());
    assert!(backend.native_owner.reserve().is_err());
    assert!(backend.invalidate().is_err());
    assert!(backend.native_owner.reserve().is_err());
}

fn ru_direct_wire(domains_enabled: bool) -> String {
    let lines = |text: &'static str| {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
    };
    let domains = lines(include_str!(
        "../../../yonik-desktop/assets/ru-direct/ru-standard.domains.txt"
    ));
    let mut cidrs = lines(include_str!(
        "../../../yonik-desktop/assets/ru-direct/ru-standard.ipv4.txt"
    ));
    cidrs.extend(lines(include_str!(
        "../../../yonik-desktop/assets/ru-direct/ru-standard.ipv6.txt"
    )));
    assert_eq!((domains.len(), cidrs.len()), (1683, 709));
    serde_json::json!({"version":1,"default_action":"proxy","user_rules":[],
        "preset_rules":[
            {"id":1,"enabled":domains_enabled,"action":"direct","domain":[],"domain_suffix":domains,
                "ip_cidr":[],"executable_paths":[]},
            {"id":2,"enabled":true,"action":"direct","domain":[],"domain_suffix":[],
                "ip_cidr":cidrs,"executable_paths":[]}],
        "lan":[],"private_networks":[],"private_domains":[]})
    .to_string()
}

fn egress_topology(default_routes: bool) -> crate::LinuxTopology {
    let link = |index: u32, name: &str, kind: Option<&[u8]>, loopback: bool| crate::LinuxLink {
        index,
        link_type: if loopback { 772 } else { super::ARPHRD_ETHER },
        flags: super::IFF_UP | if loopback { super::IFF_LOOPBACK } else { 0 },
        name: name.as_bytes().to_vec(),
        alias: None,
        mtu: Some(1500),
        master: None,
        parent: None,
        kind: kind.map(Vec::from),
        operational_state: Some(6),
        unknown: vec![],
    };
    let route = |destination: &str, length: u8, gateway: Option<&str>, index: u32| {
        let address: std::net::IpAddr = destination.parse().unwrap();
        let unspecified: std::net::IpAddr = if address.is_ipv4() {
            "0.0.0.0".parse().unwrap()
        } else {
            "::".parse().unwrap()
        };
        crate::LinuxRoute {
            family: if address.is_ipv4() { 2 } else { 10 },
            destination: crate::IpPrefix { address, length },
            source: crate::IpPrefix {
                address: unspecified,
                length: 0,
            },
            table: 254,
            preferred_source: None,
            gateway: gateway.map(|gateway| gateway.parse().unwrap()),
            output_interface: Some(index),
            input_interface: None,
            priority: None,
            protocol: 3,
            kind: 1,
            scope: 0,
            tos: 0,
            flags: 0,
            multipath: vec![],
            nexthop_id: None,
            unknown: vec![],
        }
    };
    let mut routes = vec![
        route("192.0.2.0", 24, None, 2),
        route("10.8.0.0", 24, None, 4),
        route("45.0.0.0", 24, None, 4),
    ];
    if default_routes {
        routes.extend([
            route("0.0.0.0", 0, Some("192.0.2.1"), 2),
            route("::", 0, Some("fe80::1"), 2),
            // Маршрут по умолчанию без uplink не даёт выхода публичному Direct.
            route("0.0.0.0", 0, Some("10.8.0.1"), 4),
        ]);
    }
    crate::LinuxTopology {
        namespace: crate::NetworkNamespace {
            device: 1,
            inode: 2,
        },
        links: vec![
            link(1, "lo", None, true),
            link(2, "enp1s0", None, false),
            link(4, "wg0", Some(b"wireguard"), false),
        ],
        addresses: vec![],
        routes,
        rules: vec![],
        nexthops: vec![],
    }
}

fn expected_public_direct() -> crate::managed_network::firewall::PublicDirect {
    use crate::managed_network::firewall::{DirectExit, PublicDirect};
    PublicDirect::new(
        987,
        11,
        vec![
            DirectExit::new(2, "enp1s0", "192.0.2.1".parse().unwrap()).unwrap(),
            DirectExit::new(2, "enp1s0", "fe80::1".parse().unwrap()).unwrap(),
        ],
        // Префиксы WireGuard: приватный покрыт общим списком, публичный нет.
        [
            crate::managed_network::firewall::IpPrefix::new("45.0.0.0".parse().unwrap(), 24)
                .unwrap(),
        ],
    )
    .unwrap()
}

#[test]
fn full_ru_direct_preset_fits_wire_compiles_for_tun_and_selects_public_direct_egress() {
    let wire = ru_direct_wire(true);
    // Запрос Prepare и ответ helper ограничены 64 KiB вместе с профилем сервера.
    assert!(wire.len() < 56 * 1024, "{}", wire.len());
    let policy = yonik_engine::policy_wire::SystemPolicy::parse(&wire).unwrap();
    let report = yonik_import::import_bytes(
        b"vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443?security=tls&sni=edge.example"
            .to_vec(),
    )
    .unwrap();
    let tun =
        yonik_engine::SystemTun::new(1, 1500, 99, vec!["198.18.0.1/30".parse().unwrap()]).unwrap();
    for engine in [yonik_engine::Engine::Xray, yonik_engine::Engine::SingBox] {
        let config = yonik_engine::compile_system_policy(
            &report.servers[0],
            engine,
            std::num::NonZeroU16::new(10808).unwrap(),
            std::num::NonZeroU16::new(10809).unwrap(),
            policy.policy(),
            &tun,
        )
        .unwrap();
        let mut bytes = Vec::new();
        config.write_sensitive(&mut bytes).unwrap();
        assert!(String::from_utf8(bytes).unwrap().contains("sniff"));
    }
    assert!(super::has_named_direct(&policy));
    let topology = egress_topology(true);
    // Direct по имени ведёт к произвольному IP: worker получает публичный
    // выход через шлюз uplink в обоих режимах DNS.
    for fake_dns in [false, true] {
        assert_eq!(
            super::direct_egress(&policy, &topology, 987, 11, fake_dns).unwrap(),
            DirectEgress::Public(expected_public_direct())
        );
    }
    // Чистый CIDR-Direct сверх лимита точечных префиксов уходит в тот же режим.
    let cidr_only = yonik_engine::policy_wire::SystemPolicy::parse(&ru_direct_wire(false)).unwrap();
    assert!(!super::has_named_direct(&cidr_only));
    assert!(
        cidr_only.enabled_direct_prefixes().count()
            > crate::managed_network::firewall::MAX_BOUND_DIRECT
    );
    assert_eq!(
        super::direct_egress(&cidr_only, &topology, 987, 11, false).unwrap(),
        DirectEgress::Public(expected_public_direct())
    );
    // Без маршрута по умолчанию через uplink Direct был бы молча сброшен.
    assert_eq!(
        super::direct_egress(&policy, &egress_topology(false), 987, 11, false),
        Err(ServiceError::Unsupported)
    );
    // Полная политика сессии с публичным Direct укладывается в лимит правил.
    let session = crate::managed_network::firewall::PublicBlockPolicy::new(
        1,
        Some(9),
        vec![],
        vec![],
        vec![],
        vec![],
    )
    .and_then(|block| block.with_link_control(vec![2]))
    .and_then(|block| block.with_public_direct(Some(expected_public_direct())))
    .and_then(|block| block.with_isolated_loopback("127.0.0.53".parse().unwrap(), 987))
    .and_then(|block| block.with_dhcp_renewal_anchor(true));
    assert!(session.is_ok(), "{session:?}");
}

#[test]
fn system_config_without_fake_dns_resolves_application_dns_in_the_tunnel() {
    use yonik_engine::Engine;
    let json = |config: yonik_engine::CompiledConfig| {
        let mut bytes = Vec::new();
        config.write_sensitive(&mut bytes).unwrap();
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
    };
    let report = yonik_import::import_bytes(
        b"vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443?security=tls&sni=edge.example"
            .to_vec(),
    )
    .unwrap();
    let server = &report.servers[0];
    let tun =
        yonik_engine::SystemTun::new(1, 1500, 99, vec!["198.18.0.1/30".parse().unwrap()]).unwrap();
    let port = std::num::NonZeroU16::new(10808).unwrap();
    let probe = std::num::NonZeroU16::new(10809).unwrap();
    // RU Direct с LAN и сохранённой сетью отключённого VPN (его resolver
    // 10.8.0.1): перехват обязан встать ниже её Block и выше любого Direct.
    const VPN_NETWORK: &str = "10.8.0.0/24";
    const LAN_NETWORK: &str = "192.168.1.0/24";
    let mut wire: serde_json::Value = serde_json::from_str(&ru_direct_wire(true)).unwrap();
    wire["lan"] = serde_json::json!([LAN_NETWORK]);
    wire["private_networks"] =
        serde_json::json!([{"cidr": VPN_NETWORK, "vpn": 1, "available": false}]);
    let policy = yonik_engine::policy_wire::SystemPolicy::parse(&wire.to_string()).unwrap();
    for engine in [Engine::Xray, Engine::SingBox] {
        let routing = match engine {
            Engine::Xray => "routing",
            Engine::SingBox => "route",
        };
        let cidrs = |rule: &serde_json::Value| match engine {
            Engine::Xray => rule["ip"].clone(),
            Engine::SingBox => rule["ip_cidr"].clone(),
        };
        let is_direct = |rule: &serde_json::Value| match engine {
            Engine::Xray => rule["outboundTag"] == "direct",
            Engine::SingBox => rule["outbound"] == "direct",
        };
        let is_block = |rule: &serde_json::Value| match engine {
            Engine::Xray => rule["outboundTag"] == "block",
            Engine::SingBox => rule["action"] == "reject",
        };
        let is_hijack = |rule: &serde_json::Value| match engine {
            Engine::Xray => {
                rule["inboundTag"] == serde_json::json!(["system-tun"])
                    && rule["port"] == "53"
                    && rule["outboundTag"] == "dns-out"
            }
            Engine::SingBox => {
                rule["inbound"] == serde_json::json!(["system-tun"])
                    && rule["action"] == "hijack-dns"
            }
        };
        let policy_config = || {
            yonik_engine::compile_system_policy(server, engine, port, probe, policy.policy(), &tun)
                .unwrap()
        };
        let public = || DirectEgress::Public(expected_public_direct());
        // Та же функция собирает конфиг в Prepare для всех веток без Fake DNS.
        // Публичный Direct бывает только у политики.
        for (name, policy, egress) in [
            (
                "policy",
                Some((policy.policy(), probe)),
                DirectEgress::default(),
            ),
            ("policy public", Some((policy.policy(), probe)), public()),
            ("plain", None, DirectEgress::default()),
        ] {
            let compile = super::SystemCompile {
                server,
                endpoint: "192.0.2.1".parse().unwrap(),
                engine,
                port,
                tun: &tun,
            };
            let value = json(
                super::compile_without_fake_dns(compile, policy, None, &egress)
                    .unwrap_or_else(|error| panic!("{engine:?} {name}: {error:?}")),
            );
            let rules = value[routing]["rules"].as_array().unwrap();
            let hijacks: Vec<usize> = rules
                .iter()
                .enumerate()
                .filter(|(_, rule)| is_hijack(rule))
                .map(|(index, _)| index)
                .collect();
            assert_eq!(hijacks.len(), 1, "{engine:?} {name}: {rules:?}");
            let hijack = hijacks[0];
            // Блок перехвата: у Xray за ним выход DNS-модуля в proxy, у
            // sing-box перед ним sniffing DNS на порту 53.
            let (start, end) = match engine {
                Engine::Xray => {
                    assert_eq!(
                        rules[hijack + 1],
                        serde_json::json!({"type":"field","inboundTag":["tunnel-dns"],
                            "outboundTag":"proxy"}),
                        "{name}"
                    );
                    assert_eq!(value["dns"]["queryStrategy"], "UseIPv4");
                    (hijack, hijack + 1)
                }
                Engine::SingBox => {
                    let sniff = &rules[hijack - 1];
                    assert_eq!(sniff["inbound"], serde_json::json!(["system-tun"]));
                    assert_eq!(sniff["action"], "sniff", "{name}");
                    assert_eq!(value["dns"]["servers"][0]["detour"], "proxy");
                    (hijack - 1, hijack)
                }
            };
            // Ни один Direct (LAN, RU Direct, действие по умолчанию) не стоит
            // выше перехвата, иначе DNS приложений ушёл бы мимо туннеля.
            assert!(
                rules[..start].iter().all(|rule| !is_direct(rule)),
                "{engine:?} {name}: {rules:?}"
            );
            if policy.is_none() {
                // Без политики приватных Block нет: перехват встаёт первым.
                assert_eq!(start, 0, "{engine:?} {name}");
                continue;
            }
            let position = |matches: &dyn Fn(&serde_json::Value) -> bool| {
                rules
                    .iter()
                    .position(matches)
                    .unwrap_or_else(|| panic!("{engine:?} {name}: {rules:?}"))
            };
            // Запрос к resolver отключённого VPN блокируется (fail-closed), а
            // не уходит публичному резолверу через перехват.
            let private_block =
                position(&|rule| is_block(rule) && cidrs(rule) == serde_json::json!([VPN_NETWORK]));
            assert!(private_block < start, "{engine:?} {name}: {rules:?}");
            let lan = position(&|rule| {
                is_direct(rule)
                    && cidrs(rule)
                        .as_array()
                        .is_some_and(|cidrs| cidrs.iter().any(|cidr| cidr == LAN_NETWORK))
            });
            let ru_direct = position(&|rule| is_direct(rule) && *rule != rules[lan]);
            assert!(end < lan, "{engine:?} {name}: {rules:?}");
            assert!(lan < ru_direct, "{engine:?} {name}: {rules:?}");
        }
        // Конфиг bundle закреплён дайджестами клиента и не меняется.
        for egress in [DirectEgress::default(), public()] {
            let bundle = json(super::system_dns(policy_config(), &egress, true).unwrap());
            assert!(bundle.get("dns").is_none());
        }
    }
}

#[test]
fn policies_without_named_direct_keep_bound_direct_egress() {
    let parse = |rules: &str| {
        yonik_engine::policy_wire::SystemPolicy::parse(&format!(
            r#"{{"version":1,"default_action":"proxy","user_rules":[{rules}],"preset_rules":[],"lan":[],"private_networks":[],"private_domains":[]}}"#
        ))
        .unwrap()
    };
    let topology = egress_topology(true);
    let proxy_names = parse(
        r#"{"id":1,"enabled":true,"action":"proxy","domain":[],"domain_suffix":["example.test"],"ip_cidr":[],"executable_paths":[]}"#,
    );
    assert!(!super::has_named_direct(&proxy_names));
    assert_eq!(
        super::direct_egress(&proxy_names, &topology, 987, 11, false).unwrap(),
        DirectEgress::Bound(vec![])
    );
    let disabled_names = parse(
        r#"{"id":1,"enabled":false,"action":"direct","domain":[],"domain_suffix":["example.test"],"ip_cidr":[],"executable_paths":[]}"#,
    );
    assert!(!super::has_named_direct(&disabled_names));
    let literal = parse(
        r#"{"id":1,"enabled":true,"action":"direct","domain":[],"domain_suffix":[],"ip_cidr":["93.184.216.0/24","2606:2800:220::/48"],"executable_paths":[]}"#,
    );
    let DirectEgress::Bound(bound) =
        super::direct_egress(&literal, &topology, 987, 11, false).unwrap()
    else {
        panic!("Явные CIDR в пределах лимита остаются точечными");
    };
    let expected: Vec<_> = [
        ("2606:2800:220::", 48, "fe80::1"),
        ("93.184.216.0", 24, "192.0.2.1"),
    ]
    .into_iter()
    .map(|(prefix, length, gateway)| {
        crate::managed_network::firewall::BoundDirect::new(
            crate::managed_network::firewall::IpPrefix::new(prefix.parse().unwrap(), length)
                .unwrap(),
            2,
            "enp1s0",
            987,
            11,
            gateway.parse().unwrap(),
        )
        .unwrap()
    })
    .collect();
    let mut sorted = expected.clone();
    sorted.sort_unstable();
    assert_eq!(bound, sorted);
    // Точечный режим по-прежнему отказывает при пересечении с WireGuard.
    let private = parse(
        r#"{"id":1,"enabled":true,"action":"direct","domain":[],"domain_suffix":[],"ip_cidr":["45.0.0.0/16"],"executable_paths":[]}"#,
    );
    assert_eq!(
        super::direct_egress(&private, &topology, 987, 11, false),
        Err(ServiceError::Unsupported)
    );
    // Имя вместе с CIDR в одном правиле: sing-box объединяет условия через ИЛИ.
    let mixed = parse(
        r#"{"id":1,"enabled":true,"action":"direct","domain":[],"domain_suffix":["example.test"],"ip_cidr":["93.184.216.0/24"],"executable_paths":[]}"#,
    );
    assert!(super::has_named_direct(&mixed));
    assert!(matches!(
        super::direct_egress(&mixed, &topology, 987, 11, false).unwrap(),
        DirectEgress::Public(_)
    ));
}

#[test]
fn system_transport_rejects_h3_xhttp_and_unroutable_literal_proxy() {
    let vmess_h3 = yonik_import::import_bytes(b"vmess://eyJ2IjogIjIiLCAicHMiOiAidCIsICJhZGQiOiAiMTkyLjAuMi41IiwgInBvcnQiOiAiNDQzIiwgImlkIjogIjExMTExMTExLTExMTEtNDExMS04MTExLTExMTExMTExMTExMSIsICJuZXQiOiAieGh0dHAiLCAidGxzIjogInRscyIsICJwYXRoIjogIi94IiwgImFscG4iOiAiaDMifQ==".to_vec()).unwrap();
    assert!(vmess_h3.servers[0].alpn_is_only_h3());
    assert_eq!(crate::system_proxy_transport(&vmess_h3.servers[0]), None);
    for (value, expected) in [
        (
            "vless://11111111-1111-4111-8111-111111111111@192.0.2.5:443?security=tls&type=xhttp&path=%2Fx&%61lpn=h3",
            None,
        ),
        (
            "vless://11111111-1111-4111-8111-111111111111@192.0.2.5:443?security=tls&type=xhttp&path=%2Fx&alpn=h2",
            Some(crate::TransportProtocol::Tcp),
        ),
        (
            "vless://11111111-1111-4111-8111-111111111111@127.0.0.1:443?security=tls",
            None,
        ),
        (
            "vless://11111111-1111-4111-8111-111111111111@169.254.1.1:443?security=tls",
            None,
        ),
    ] {
        let report = yonik_import::import_bytes(value.as_bytes().to_vec()).unwrap();
        assert_eq!(
            crate::system_proxy_transport(&report.servers[0]),
            expected,
            "{value}"
        );
    }
}

#[tokio::test]
async fn swallowed_probe_does_not_mask_the_failing_stage() {
    let (result, stage) = super::session_journal::failed_stage(async {
        // Проглатываемый сбой (лизинг DHCP, nft preflight) не отмечает стадию.
        let _ = super::diagnostic_probe(
            "dhcp_capture_lease",
            Err::<(), _>(ServiceError::Unavailable),
        );
        super::diagnostic_result("profile_routes", Err::<(), _>(ServiceError::Unavailable))?;
        Ok::<(), ServiceError>(())
    })
    .await;
    assert_eq!(result, Err(ServiceError::Unavailable));
    assert_eq!(stage, Some("profile_routes"));
    // Стадия, полученная из spawn_blocking, отмечается после возврата в задачу.
    let (_, stage) = super::session_journal::failed_stage(async {
        let result = tokio::task::spawn_blocking(|| Err::<(), _>(ServiceError::Unavailable))
            .await
            .unwrap();
        super::diagnostic_result("bootstrap_stub_peer", result)
    })
    .await;
    assert_eq!(stage, Some("bootstrap_stub_peer"));
}
