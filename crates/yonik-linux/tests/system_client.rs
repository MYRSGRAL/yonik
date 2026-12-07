#![cfg(target_os = "linux")]
use std::{
    io::BufRead,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{sync::Mutex, time::Instant};
use yonik_linux::Cancellation;
use yonik_linux::system_client::{ClientError, SystemClient};
const SERVICE_NAME: &str = "cloud.highpriority.yonik.Network1";
const SERVICE_PATH: &str = "/cloud/highpriority/yonik/Network";
use yonik_linux::system_client::State;
struct Bus(std::process::Child, String);
impl Bus {
    fn new() -> Self {
        let mut child = std::process::Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut address = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        Self(child, address.trim().into())
    }
    async fn connect(&self) -> zbus::Connection {
        zbus::connection::Builder::address(self.1.as_str())
            .unwrap()
            .build()
            .await
            .unwrap()
    }
}
impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[derive(zbus::DBusError, Debug)]
#[zbus(prefix = "cloud.highpriority.yonik.Network1")]
enum WireError {
    Error(String),
}
struct Server {
    system_tun: bool,
    response: Arc<Mutex<String>>,
    effects: Arc<AtomicUsize>,
}
#[zbus::interface(name = "cloud.highpriority.yonik.Network1")]
impl Server {
    async fn state(&self, request: &str) -> Result<String, WireError> {
        assert_eq!(request, "{\"version\":1}");
        let response = self.response.lock().await.clone();
        if let Some(error) = response.strip_prefix("error:") {
            return Err(WireError::Error(error.into()));
        }
        Ok(response)
    }
    async fn capabilities(&self, _request: &str) -> String {
        serde_json::json!({"version":1,"public_protection":true,"system_tun":self.system_tun,"allow_lan":false}).to_string()
    }
    async fn prepare(&self, request: &str) -> String {
        let value: serde_json::Value = serde_json::from_str(request).unwrap();
        if value["mode"] == "system_profile" {
            assert_eq!(value.as_object().unwrap().len(), 5);
            assert_eq!(value["version"], 1);
            assert!(matches!(
                value["engine"].as_str(),
                Some("xray" | "sing-box")
            ));
            assert!(value["kill_switch"].is_boolean());
            yonik_import::ServerIntent::parse_json(&value["server"].to_string()).unwrap();
        } else if value["mode"] == "system_profile_policy" {
            // Исключения — необязательное поле: без включённых оно не уходит.
            let exclusions = value.get("exclusions");
            assert_eq!(
                value.as_object().unwrap().len(),
                6 + usize::from(exclusions.is_some())
            );
            if let Some(exclusions) = exclusions {
                assert_eq!(
                    exclusions,
                    &serde_json::json!({"lan": true, "local_vpn": false})
                );
            }
            let policy =
                yonik_engine::policy_wire::SystemPolicy::parse(&value["policy"].to_string())
                    .unwrap();
            assert_eq!(policy.policy().user_rules[0].id, 77);
            assert_eq!(
                policy.policy().user_rules[0].conditions.destinations[0].to_string(),
                "192.0.2.0/24"
            );
        } else {
            assert_eq!(value["mode"], "public_protection");
        }
        serde_json::json!({"version":1,"handle":vec![42;32]}).to_string()
    }
    #[zbus(name = "BundleCapabilitiesV1")]
    async fn bundle_capabilities_v1(&self, _request: &str) -> String {
        serde_json::json!({"version":1,"canonical_fd_transport":self.system_tun}).to_string()
    }
    #[zbus(name = "PrepareBundleV1")]
    async fn prepare_bundle_v1(
        &self,
        request: &str,
        resources: Vec<zbus::zvariant::OwnedFd>,
    ) -> String {
        let request =
            yonik_linux::bundle_request::BundleRequest::parse(request, resources.len()).unwrap();
        self.effects.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(150)).await;
        let response = self.response.lock().await.clone();
        if response == "bundle_ok" {
            serde_json::json!({"version":1,"handle":vec![42;32],"intent_digest":request.intent_digest,"runtime_config_digest":vec![7;32],"runtime_bundle_digest":vec![8;32]}).to_string()
        } else {
            response
        }
    }
    async fn apply(&self, request: &str) -> String {
        let value: serde_json::Value = serde_json::from_str(request).unwrap();
        assert_eq!(value["handle"].as_array().unwrap().len(), 32);
        "{\"version\":1,\"state\":\"verified_rules\"}".into()
    }
    #[zbus(name = "ApplyOutputV1")]
    async fn apply_output(&self, request: &str, output: Vec<zbus::zvariant::OwnedFd>) -> String {
        assert_eq!(output.len(), 2);
        let value: serde_json::Value = serde_json::from_str(request).unwrap();
        assert_eq!(value["version"], 1);
        self.effects.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(150)).await;
        self.apply(request).await
    }
    async fn stop(&self, _request: &str) -> String {
        self.effects.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(150)).await;
        "{\"version\":1,\"state\":\"verified_rules\"}".into()
    }
    async fn unlock(&self, _request: &str) -> String {
        "{\"version\":1,\"state\":\"no_managed_policy\"}".into()
    }
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(3)
}

#[tokio::test]
async fn fake_dns_prepare_retries_two_stale_replies() {
    use futures_util::StreamExt;

    let bus = Bus::new();
    let server = bus.connect().await;
    server.request_name(SERVICE_NAME).await.unwrap();
    let mut calls = zbus::MessageStream::from(&server);
    let reply_server = server.clone();
    let respond = tokio::spawn(async move {
        let mut replies = 0;
        while let Some(Ok(message)) = calls.next().await {
            let header = message.header();
            if header.member().map(|member| member.as_str()) != Some("Prepare") {
                continue;
            }
            let request: String = message.body().deserialize().unwrap();
            let request: serde_json::Value = serde_json::from_str(&request).unwrap();
            assert_eq!(request["mode"], "system_profile_fake_dns");
            replies += 1;
            if replies == 3 {
                let reply = serde_json::json!({"version":1,"handle":vec![42;32]}).to_string();
                reply_server.reply(&message, &reply).await.unwrap();
            } else {
                let error = if replies <= 2 {
                    "stale"
                } else {
                    "authorization"
                };
                let reply = serde_json::json!({"version":1,"error":error}).to_string();
                reply_server
                    .reply_error(&message, "cloud.highpriority.yonik.Network1.Error", &reply)
                    .await
                    .unwrap();
                if replies == 4 {
                    break;
                }
            }
        }
    });
    let input = yonik_import::import_bytes(
        b"vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443".to_vec(),
    )
    .unwrap();
    let intent = yonik_import::ServerIntent::from_server(&input.servers[0]).unwrap();
    let policy = yonik_engine::policy_wire::SystemPolicy::parse(
        r#"{"version":1,"default_action":"proxy","user_rules":[],"preset_rules":[],"lan":[],"private_networks":[],"private_domains":[]}"#,
    )
    .unwrap();
    let (_keep, cancel) = Cancellation::new();
    let mut client = SystemClient::on_connection(bus.connect().await, deadline(), cancel.clone())
        .await
        .unwrap();
    for expected in [None, Some(ClientError::Denied)] {
        let result = client
            .prepare_fake_dns_policy_profile(
                &intent,
                yonik_engine::Engine::Xray,
                false,
                &["example.test".to_owned()],
                &policy,
                deadline(),
                cancel.clone(),
            )
            .await;
        assert_eq!(result.err(), expected);
    }
    respond.await.unwrap();
}

#[tokio::test]
async fn real_bus_contract_errors_cancellation_and_owner_fence() {
    let bus = Bus::new();
    let server = bus.connect().await;
    let response = Arc::new(Mutex::new(
        "{\"version\":1,\"state\":\"verified_rules\"}".into(),
    ));
    let effects = Arc::new(AtomicUsize::new(0));
    server
        .object_server()
        .at(
            SERVICE_PATH,
            Server {
                system_tun: false,
                response: response.clone(),
                effects: effects.clone(),
            },
        )
        .await
        .unwrap();
    server.request_name(SERVICE_NAME).await.unwrap();
    let (keep, cancel) = Cancellation::new();
    let mut client = SystemClient::on_connection(bus.connect().await, deadline(), cancel.clone())
        .await
        .unwrap();
    assert_eq!(
        client.state(deadline(), cancel.clone()).await.unwrap(),
        State::VerifiedRules
    );
    assert!(
        !client
            .native_prepare_eligibility(deadline(), cancel.clone())
            .await
            .unwrap()
            .can_prepare_attribution
    );
    let caps = client
        .capabilities(deadline(), cancel.clone())
        .await
        .unwrap();
    assert!(caps.public_protection && !caps.system_tun && !caps.allow_lan);
    let prepared = client.prepare(deadline(), cancel.clone()).await.unwrap();
    assert_eq!(
        client
            .apply(prepared, deadline(), cancel.clone())
            .await
            .unwrap(),
        State::VerifiedRules
    );
    assert_eq!(
        client.unlock(deadline(), cancel.clone()).await.unwrap(),
        State::NoManagedPolicy
    );
    for json in [
        "{\"version\":2,\"state\":\"unknown\"}".into(),
        "{\"version\":1,\"state\":\"future\"}".into(),
        "{\"version\":1,\"state\":42}".into(),
        "{\"version\":1,\"state\":\"unknown\",\"extra\":true}".into(),
        "x".repeat(65537),
    ] {
        *response.lock().await = json;
        assert_eq!(
            client.state(deadline(), cancel.clone()).await,
            Err(ClientError::Protocol)
        );
    }
    for (code, expected) in [
        ("busy", ClientError::Busy),
        ("timeout", ClientError::Timeout),
        ("authorization", ClientError::Denied),
        ("future", ClientError::Protocol),
    ] {
        *response.lock().await = format!("error:{{\"version\":1,\"error\":\"{code}\"}}");
        assert_eq!(
            client.state(deadline(), cancel.clone()).await,
            Err(expected)
        );
    }
    // Поле reason необязательно: прежний helper без него и будущая причина
    // дают общий отказ, а не ошибку протокола.
    use yonik_linux::system_client::UnsupportedReason;
    let mut reasons = vec![
        (
            "{\"version\":1,\"error\":\"unsupported\"}".to_owned(),
            ClientError::Unsupported(None),
        ),
        (
            "{\"version\":1,\"error\":\"unsupported\",\"reason\":\"future_reason\"}".to_owned(),
            ClientError::Unsupported(None),
        ),
        (
            "{\"version\":1,\"error\":\"unsupported\",\"reason\":null}".to_owned(),
            ClientError::Unsupported(None),
        ),
        (
            "{\"version\":1,\"error\":\"busy\",\"reason\":\"vpn_conflict\"}".to_owned(),
            ClientError::Busy,
        ),
        (
            "{\"version\":1,\"error\":\"unsupported\",\"reason\":42}".to_owned(),
            ClientError::Protocol,
        ),
    ];
    for reason in UnsupportedReason::ALL {
        reasons.push((
            format!(
                "{{\"version\":1,\"error\":\"unsupported\",\"reason\":\"{}\"}}",
                reason.as_str()
            ),
            ClientError::Unsupported(Some(reason)),
        ));
    }
    for (json, expected) in reasons {
        *response.lock().await = format!("error:{json}");
        assert_eq!(
            client.state(deadline(), cancel.clone()).await,
            Err(expected),
            "{json}"
        );
    }
    assert_eq!(
        client
            .stop(Instant::now() + Duration::from_millis(30), cancel.clone())
            .await,
        Err(ClientError::Deadline)
    );
    tokio::time::sleep(Duration::from_millis(180)).await;
    assert_eq!(effects.load(Ordering::SeqCst), 1);
    let (stop, cancelled) = Cancellation::new();
    let operation = client.stop(deadline(), cancelled);
    let trigger = async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        stop.send(true).unwrap();
    };
    let (result, _) = tokio::join!(operation, trigger);
    assert_eq!(result, Err(ClientError::Cancelled));
    tokio::time::sleep(Duration::from_millis(180)).await;
    assert_eq!(effects.load(Ordering::SeqCst), 2);
    let (already_stop, already_cancelled) = Cancellation::new();
    already_stop.send(true).unwrap();
    assert_eq!(
        client.stop(deadline(), already_cancelled).await,
        Err(ClientError::Cancelled)
    );
    assert_eq!(effects.load(Ordering::SeqCst), 2);
    let loss = async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        server.release_name(SERVICE_NAME).await.unwrap();
        server.request_name(SERVICE_NAME).await.unwrap();
    };
    let (result, _) = tokio::join!(client.stop(deadline(), cancel.clone()), loss);
    assert_eq!(result, Err(ClientError::OwnerLost));
    tokio::time::sleep(Duration::from_millis(180)).await;
    assert_eq!(effects.load(Ordering::SeqCst), 3);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        client
            .capabilities(deadline(), cancel.clone())
            .await
            .unwrap_err(),
        ClientError::OwnerLost
    );
    let mut fresh = SystemClient::on_connection(bus.connect().await, deadline(), cancel.clone())
        .await
        .unwrap();
    assert!(
        fresh
            .capabilities(deadline(), cancel)
            .await
            .unwrap()
            .public_protection
    );
    drop(keep);
}

#[tokio::test]
async fn wrong_dbus_type_is_protocol_error() {
    use futures_util::StreamExt;
    let bus = Bus::new();
    let server = bus.connect().await;
    server.request_name(SERVICE_NAME).await.unwrap();
    let mut calls = zbus::MessageStream::from(&server);
    let (keep, cancel) = Cancellation::new();
    let mut client = SystemClient::on_connection(bus.connect().await, deadline(), cancel.clone())
        .await
        .unwrap();
    let respond = async {
        while let Some(Ok(message)) = calls.next().await {
            if message.header().message_type() == zbus::message::Type::MethodCall {
                server.reply(&message, &(true,)).await.unwrap();
                break;
            }
        }
    };
    let (result, _) = tokio::join!(client.state(deadline(), cancel), respond);
    assert_eq!(result, Err(ClientError::Protocol));
    drop(keep);
}

#[tokio::test]
async fn malformed_helper_error_is_protocol_error() {
    use futures_util::StreamExt;
    let bus = Bus::new();
    let server = bus.connect().await;
    server.request_name(SERVICE_NAME).await.unwrap();
    let mut calls = zbus::MessageStream::from(&server);
    let (keep, cancel) = Cancellation::new();
    let mut client = SystemClient::on_connection(bus.connect().await, deadline(), cancel.clone())
        .await
        .unwrap();
    let respond = async {
        while let Some(Ok(message)) = calls.next().await {
            if message.header().message_type() == zbus::message::Type::MethodCall {
                server
                    .reply_error(
                        &message,
                        "cloud.highpriority.yonik.Network1.Error",
                        &("{\"version\":1,\"error\":\"busy\"}", "лишнее"),
                    )
                    .await
                    .unwrap();
                break;
            }
        }
    };
    let (result, _) = tokio::join!(client.state(deadline(), cancel), respond);
    assert_eq!(result, Err(ClientError::Protocol));
    drop(keep);
}

#[tokio::test]
async fn closed_json_replies_require_objects_and_pinned_error_sender() {
    use futures_util::StreamExt;
    let bus = Bus::new();
    let server = bus.connect().await;
    let foreign = bus.connect().await;
    server.request_name(SERVICE_NAME).await.unwrap();
    let mut calls = zbus::MessageStream::from(&server);
    let (_keep, cancel) = Cancellation::new();
    let mut client = SystemClient::on_connection(bus.connect().await, deadline(), cancel.clone())
        .await
        .unwrap();
    let mut outcomes = Vec::new();
    for (capabilities, error, foreign_sender, body) in [
        (false, false, false, "[1,\"verified_rules\"]"),
        (true, false, false, "[1,true,false,false]"),
        (false, true, false, "[1,\"busy\"]"),
        (false, true, true, "{\"version\":1,\"error\":\"busy\"}"),
    ] {
        let respond = async {
            while let Some(Ok(message)) = calls.next().await {
                if message.header().message_type() == zbus::message::Type::MethodCall {
                    let sender = if foreign_sender { &foreign } else { &server };
                    if error {
                        sender
                            .reply_error(
                                &message,
                                "cloud.highpriority.yonik.Network1.Error",
                                &(body,),
                            )
                            .await
                            .unwrap();
                    } else {
                        sender.reply(&message, &(body,)).await.unwrap();
                    }
                    break;
                }
            }
        };
        let request = async {
            if capabilities {
                client
                    .capabilities(deadline(), cancel.clone())
                    .await
                    .map(|_| ())
            } else {
                client.state(deadline(), cancel.clone()).await.map(|_| ())
            }
        };
        let (result, _) = tokio::join!(request, respond);
        outcomes.push(result);
    }
    assert_eq!(outcomes, vec![Err(ClientError::Protocol); 4]);
}

#[tokio::test]
async fn typed_profile_private_bus_pipeline() {
    let bus = Bus::new();
    let server = bus.connect().await;
    server
        .object_server()
        .at(
            SERVICE_PATH,
            Server {
                system_tun: false,
                response: Arc::new(Mutex::new("{\"version\":1,\"state\":\"unknown\"}".into())),
                effects: Arc::new(AtomicUsize::new(0)),
            },
        )
        .await
        .unwrap();
    server.request_name(SERVICE_NAME).await.unwrap();
    let (_keep, cancel) = Cancellation::new();
    let mut client = SystemClient::on_connection(bus.connect().await, deadline(), cancel.clone())
        .await
        .unwrap();
    let report = yonik_import::import_bytes(
        b"vless://11111111-1111-1111-1111-111111111111@example.org:443?security=tls".to_vec(),
    )
    .unwrap();
    let intent = yonik_import::ServerIntent::from_server(&report.servers[0]).unwrap();
    for engine in [yonik_engine::Engine::Xray, yonik_engine::Engine::SingBox] {
        let prepared = client
            .prepare_profile(&intent, engine, true, deadline(), cancel.clone())
            .await
            .unwrap();
        assert_eq!(
            client.apply(prepared, deadline(), cancel.clone()).await,
            Ok(State::VerifiedRules)
        );
    }
    let mut invalid = serde_json::to_value(&intent).unwrap();
    invalid["credentials"]["password"] = serde_json::json!("synthetic-unexpected");
    assert!(yonik_import::ServerIntent::parse_json(&invalid.to_string()).is_err());
    assert!(yonik_import::ServerIntent::parse_json("{malformed").is_err());
}

#[path = "../../yonik-desktop/src/system_session.rs"]
#[allow(dead_code)]
mod system_session;

// `system_tun=false` сообщает helper под systemd: клиент больше не отказывает
// сам, а отправляет Prepare; без атрибуции арбитр — только helper.
#[tokio::test]
async fn adapter_gate_revision_and_unknown_cleanup() {
    use system_session::{ProfileRevision, SystemSession};
    use yonik_engine::policy_wire::SystemPolicy;
    use yonik_linux::system_client::LocalExclusions;
    use yonik_linux::system_client::UnsupportedReason;
    use yonik_linux::system_policy::InlinePolicy;
    let policy = |executables: &str| {
        InlinePolicy::new(
            SystemPolicy::parse(&format!(
                r#"{{"version":1,"default_action":"proxy","user_rules":[{{"id":77,"enabled":true,"action":"block","domain":[],"domain_suffix":[],"ip_cidr":["192.0.2.0/24"],"executable_paths":[{executables}]}}],"preset_rules":[],"lan":[],"private_networks":[],"private_domains":[]}}"#
            ))
            .unwrap(),
        )
    };
    let plain = policy("");
    let attributed = policy(r#""/usr/bin/curl""#);
    assert!(!plain.policy().requires_attribution());
    assert!(attributed.policy().requires_attribution());
    for system_tun in [false, true] {
        let bus = Bus::new();
        let server = bus.connect().await;
        let effects = Arc::new(AtomicUsize::new(0));
        server
            .object_server()
            .at(
                SERVICE_PATH,
                Server {
                    system_tun,
                    response: Arc::new(Mutex::new(
                        "{\"version\":1,\"state\":\"tunnel_starting\"}".into(),
                    )),
                    effects: effects.clone(),
                },
            )
            .await
            .unwrap();
        server.request_name(SERVICE_NAME).await.unwrap();
        let (_keep, cancel) = Cancellation::new();
        let client = SystemClient::on_connection(bus.connect().await, deadline(), cancel.clone())
            .await
            .unwrap();
        let revision = ProfileRevision {
            source: 1,
            profile: 1,
            generation: 1,
        };
        let mut adapter =
            SystemSession::new(client, revision, yonik_linux::event_log::EventLog::new());
        let report = yonik_import::import_bytes(
            b"vless://11111111-1111-1111-1111-111111111111@example.org:443?security=tls".to_vec(),
        )
        .unwrap();
        let intent = yonik_import::ServerIntent::from_server(&report.servers[0]).unwrap();
        // Политика без атрибуции доходит до Prepare при любом system_tun.
        assert_eq!(
            adapter
                .prepare_policy(
                    revision,
                    &intent,
                    yonik_engine::Engine::Xray,
                    &plain,
                    LocalExclusions::default(),
                    deadline(),
                    cancel.clone()
                )
                .await,
            Ok(())
        );
        // Гейт атрибуции остаётся: без NativePrepareEligibility (fixture его
        // не реализует) systemd helper не получает такой запрос.
        assert_eq!(
            adapter
                .prepare_policy(
                    revision,
                    &intent,
                    yonik_engine::Engine::Xray,
                    &attributed,
                    LocalExclusions::default(),
                    deadline(),
                    cancel.clone()
                )
                .await,
            if system_tun {
                Ok(())
            } else {
                Err(ClientError::Unsupported(Some(
                    UnsupportedReason::AttributionUnavailable,
                )))
            }
        );
        adapter
            .prepare(
                revision,
                &intent,
                yonik_engine::Engine::Xray,
                true,
                deadline(),
                cancel.clone(),
            )
            .await
            .unwrap();
        let (stop, cancelled) = Cancellation::new();
        stop.send(true).unwrap();
        assert_eq!(
            adapter.apply(revision, deadline(), cancelled).await,
            Err(ClientError::Cancelled)
        );
        assert_eq!(adapter.snapshot(), State::Unknown);
        adapter
            .prepare(
                revision,
                &intent,
                yonik_engine::Engine::Xray,
                true,
                deadline(),
                cancel.clone(),
            )
            .await
            .unwrap();
        assert_eq!(
            adapter.apply(revision, deadline(), cancel.clone()).await,
            Ok(State::VerifiedRules)
        );
        assert_eq!(
            adapter.apply(revision, deadline(), cancel.clone()).await,
            Err(ClientError::InvalidHandle)
        );
        assert_eq!(
            adapter.state(deadline(), cancel.clone()).await,
            Ok(State::TunnelStarting)
        );
        adapter.revise(ProfileRevision {
            generation: 2,
            ..revision
        });
        assert_eq!(
            adapter.apply(revision, deadline(), cancel.clone()).await,
            Err(ClientError::Stale)
        );
        assert_eq!(
            adapter
                .stop(Instant::now() + Duration::from_millis(20), cancel.clone())
                .await,
            Err(ClientError::Deadline)
        );
        assert_eq!(adapter.snapshot(), State::Unknown);
        server.release_name(SERVICE_NAME).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            adapter.state(deadline(), cancel).await,
            Err(ClientError::OwnerLost)
        );
        assert_eq!(adapter.snapshot(), State::Unknown);
    }
}

#[tokio::test]
async fn adapter_retained_policy_can_prepare_without_unlock() {
    use system_session::{ProfileRevision, SystemSession};
    let bus = Bus::new();
    let server = bus.connect().await;
    let response = Arc::new(Mutex::new(String::new()));
    let effects = Arc::new(AtomicUsize::new(0));
    server
        .object_server()
        .at(
            SERVICE_PATH,
            Server {
                system_tun: true,
                response: response.clone(),
                effects: effects.clone(),
            },
        )
        .await
        .unwrap();
    server.request_name(SERVICE_NAME).await.unwrap();
    let (_keep, cancel) = Cancellation::new();
    let client = SystemClient::on_connection(bus.connect().await, deadline(), cancel.clone())
        .await
        .unwrap();
    let revision = ProfileRevision {
        source: 1,
        profile: 1,
        generation: 1,
    };
    let mut adapter = SystemSession::new(client, revision, yonik_linux::event_log::EventLog::new());
    let report = yonik_import::import_bytes(
        b"vless://11111111-1111-1111-1111-111111111111@example.org:443?security=tls".to_vec(),
    )
    .unwrap();
    let intent = yonik_import::ServerIntent::from_server(&report.servers[0]).unwrap();
    for (wire, state) in [
        ("verified_rules", State::VerifiedRules),
        ("recovery_required", State::RecoveryRequired),
    ] {
        *response.lock().await = serde_json::json!({"version":1,"state":wire}).to_string();
        assert_eq!(adapter.state(deadline(), cancel.clone()).await, Ok(state));
        assert_eq!(
            adapter
                .prepare(
                    revision,
                    &intent,
                    yonik_engine::Engine::Xray,
                    true,
                    deadline(),
                    cancel.clone()
                )
                .await,
            Ok(())
        );
    }
    assert_eq!(
        adapter.stop(deadline(), cancel.clone()).await,
        Ok(State::VerifiedRules)
    );
    assert_eq!(effects.load(Ordering::SeqCst), 1);
    assert_eq!(
        adapter
            .prepare(
                revision,
                &intent,
                yonik_engine::Engine::Xray,
                true,
                deadline(),
                cancel.clone()
            )
            .await,
        Ok(())
    );
    assert_eq!(
        adapter.unlock(deadline(), cancel).await,
        Ok(State::NoManagedPolicy)
    );
}

// COMPONENT: реальный client/adapter на private bus; fixture не доказывает production helper/TUN.
#[tokio::test]
async fn inline_policy_prepare_apply_одноразовый_и_инвалидируется_ревизией() {
    use system_session::{ProfileRevision, SystemSession};
    use yonik_linux::system_client::LocalExclusions;
    use yonik_linux::system_policy::InlinePolicy;
    let bus = Bus::new();
    let server = bus.connect().await;
    server
        .object_server()
        .at(
            SERVICE_PATH,
            Server {
                system_tun: true,
                response: Arc::new(Mutex::new(String::new())),
                effects: Arc::new(AtomicUsize::new(0)),
            },
        )
        .await
        .unwrap();
    server.request_name(SERVICE_NAME).await.unwrap();
    let (_keep, cancel) = Cancellation::new();
    let client = SystemClient::on_connection(bus.connect().await, deadline(), cancel.clone())
        .await
        .unwrap();
    let revision = ProfileRevision {
        source: 1,
        profile: 1,
        generation: 1,
    };
    let mut session = SystemSession::new(client, revision, yonik_linux::event_log::EventLog::new());
    let report = yonik_import::import_bytes(
        b"vless://11111111-1111-1111-1111-111111111111@example.org:443?security=tls".to_vec(),
    )
    .unwrap();
    let intent = yonik_import::ServerIntent::from_server(&report.servers[0]).unwrap();
    let policy = InlinePolicy::new(yonik_engine::policy_wire::SystemPolicy::parse(r#"{"version":1,"default_action":"proxy","user_rules":[{"id":77,"enabled":true,"action":"block","domain":[],"domain_suffix":[],"ip_cidr":["192.0.2.0/24"],"executable_paths":[]}],"preset_rules":[],"lan":[],"private_networks":[],"private_domains":[]}"#).unwrap());
    session
        .prepare_policy(
            revision,
            &intent,
            yonik_engine::Engine::Xray,
            &policy,
            LocalExclusions::default(),
            deadline(),
            cancel.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        session.apply(revision, deadline(), cancel.clone()).await,
        Ok(State::VerifiedRules)
    );
    assert_eq!(
        session.apply(revision, deadline(), cancel.clone()).await,
        Err(ClientError::InvalidHandle)
    );
    // Намерение исключений доходит до helper полем `exclusions`.
    session
        .prepare_policy(
            revision,
            &intent,
            yonik_engine::Engine::Xray,
            &policy,
            LocalExclusions {
                lan: true,
                local_vpn: false,
            },
            deadline(),
            cancel.clone(),
        )
        .await
        .unwrap();
    let next = ProfileRevision {
        generation: 2,
        ..revision
    };
    session.revise(next);
    assert_eq!(
        session.apply(revision, deadline(), cancel.clone()).await,
        Err(ClientError::Stale)
    );
    assert_eq!(
        session.apply(next, deadline(), cancel.clone()).await,
        Err(ClientError::InvalidHandle)
    );
}

/// Helper до исключений: закрытый DTO `system_profile_policy` без поля
/// `exclusions` (`deny_unknown_fields`), отказ — `invalid_request`.
struct LegacyPolicyHelper;
#[zbus::interface(name = "cloud.highpriority.yonik.Network1")]
impl LegacyPolicyHelper {
    async fn prepare(&self, request: &str) -> Result<String, WireError> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct Request {
            version: u32,
            mode: String,
            engine: String,
            kill_switch: bool,
            server: serde_json::Value,
            policy: serde_json::Value,
        }
        serde_json::from_str::<Request>(request)
            .map_err(|_| WireError::Error(r#"{"version":1,"error":"invalid_request"}"#.into()))?;
        Ok(serde_json::json!({"version":1,"handle":vec![42;32]}).to_string())
    }
}

#[tokio::test]
async fn старый_helper_отвергший_исключения_даёт_outdated() {
    use yonik_linux::system_client::LocalExclusions;
    let bus = Bus::new();
    let server = bus.connect().await;
    server
        .object_server()
        .at(SERVICE_PATH, LegacyPolicyHelper)
        .await
        .unwrap();
    server.request_name(SERVICE_NAME).await.unwrap();
    let (_keep, cancel) = Cancellation::new();
    let mut client = SystemClient::on_connection(bus.connect().await, deadline(), cancel.clone())
        .await
        .unwrap();
    let report = yonik_import::import_bytes(
        b"vless://11111111-1111-1111-1111-111111111111@example.org:443?security=tls".to_vec(),
    )
    .unwrap();
    let intent = yonik_import::ServerIntent::from_server(&report.servers[0]).unwrap();
    let policy = yonik_engine::policy_wire::SystemPolicy::parse(r#"{"version":1,"default_action":"proxy","user_rules":[],"preset_rules":[],"lan":[],"private_networks":[],"private_domains":[]}"#).unwrap();
    async fn prepare(
        client: &mut SystemClient,
        intent: &yonik_import::ServerIntent,
        policy: &yonik_engine::policy_wire::SystemPolicy,
        exclusions: LocalExclusions,
        cancel: yonik_linux::Cancellation,
    ) -> Result<(), ClientError> {
        client
            .prepare_profile_policy_with_exclusions(
                intent,
                yonik_engine::Engine::Xray,
                true,
                policy,
                exclusions,
                deadline(),
                cancel,
            )
            .await
            .map(|_| ())
    }
    // Запрос без исключений прежний helper принимает.
    let plain = LocalExclusions::default();
    assert_eq!(
        prepare(&mut client, &intent, &policy, plain, cancel.clone()).await,
        Ok(())
    );
    // LAN по умолчанию включена: отказ старого helper — рассинхрон версий,
    // а не неверный запрос клиента.
    for exclusions in [
        LocalExclusions {
            lan: true,
            local_vpn: false,
        },
        LocalExclusions {
            lan: false,
            local_vpn: true,
        },
    ] {
        assert_eq!(
            prepare(&mut client, &intent, &policy, exclusions, cancel.clone()).await,
            Err(ClientError::Outdated)
        );
    }
}

#[tokio::test]
async fn bundle_fd_transport_echo_closed_reply_and_no_mutation_retry() {
    use yonik_engine::{
        Engine,
        resource_bundle::{ExternalRef, ResourceBinding, ResourceKind, ResourceRule},
    };
    use yonik_linux::{
        bundle_identity::CompileRequirements, bundle_request::BundleRequest,
        resource_fd_receiver::CanonicalDescriptor,
    };
    let report = yonik_import::import_bytes(
        b"vless://11111111-1111-1111-1111-111111111111@example.org:443?security=tls".to_vec(),
    )
    .unwrap();
    let policy=yonik_engine::policy_wire::SystemPolicy::parse(r#"{"version":1,"default_action":"direct","user_rules":[{"id":1,"enabled":true,"action":"block","domain":[],"domain_suffix":[],"ip_cidr":[],"executable_paths":[]}],"preset_rules":[],"lan":[],"private_networks":[],"private_domains":[]}"#).unwrap();
    let mut request = BundleRequest {
        server: yonik_import::ServerIntent::from_server(&report.servers[0]).unwrap(),
        policy,
        engine: Engine::Xray,
        native_pin: [27; 32],
        revision: 1,
        intent_digest: [0; 32],
        requirements: CompileRequirements {
            kill_switch: true,
            system_tun: true,
        },
        bindings: vec![ResourceBinding {
            rule: ResourceRule::User(1),
            resource: 0,
        }],
        canonical: vec![CanonicalDescriptor {
            digest: [1; 32],
            bytes: 10,
            records: 1,
            kind: ResourceKind::Cidrs,
            format_version: 1,
        }],
        expected_native: vec![ExternalRef {
            engine: Engine::Xray,
            digest: [2; 32],
            bytes: 20,
            records: 1,
            kind: ResourceKind::Cidrs,
            format_version: 1,
        }],
    };
    request.intent_digest = request.digest().unwrap();
    let bus = Bus::new();
    let server = bus.connect().await;
    let response = Arc::new(Mutex::new("bundle_ok".to_string()));
    let effects = Arc::new(AtomicUsize::new(0));
    server
        .object_server()
        .at(
            SERVICE_PATH,
            Server {
                system_tun: true,
                response: response.clone(),
                effects: effects.clone(),
            },
        )
        .await
        .unwrap();
    server.request_name(SERVICE_NAME).await.unwrap();
    let (_keep, cancel) = Cancellation::new();
    let mut client = SystemClient::on_connection(bus.connect().await, deadline(), cancel.clone())
        .await
        .unwrap();
    // Это mock transport test: FD contents не являются production Prepare proof.
    let files = [std::fs::File::open("/dev/null").unwrap()];
    let prepared = client
        .prepare_bundle(&request, &files, deadline(), cancel.clone())
        .await
        .unwrap();
    assert_eq!(prepared.intent_digest, request.intent_digest);
    assert_eq!(prepared.runtime_config_digest, [7; 32]);
    assert_eq!(
        client
            .apply_bundle(prepared, deadline(), cancel.clone())
            .await
            .unwrap(),
        State::VerifiedRules
    );
    *response.lock().await=serde_json::json!({"version":1,"handle":vec![42;32],"intent_digest":vec![0;32],"runtime_config_digest":vec![7;32],"runtime_bundle_digest":vec![8;32]}).to_string();
    assert!(matches!(
        client
            .prepare_bundle(&request, &files, deadline(), cancel.clone())
            .await,
        Err(ClientError::Protocol)
    ));
    *response.lock().await = "bundle_ok".to_string();
    let before = effects.load(Ordering::SeqCst);
    assert!(matches!(
        client
            .prepare_bundle(
                &request,
                &files,
                Instant::now() + Duration::from_millis(30),
                cancel.clone()
            )
            .await,
        Err(ClientError::Deadline)
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(effects.load(Ordering::SeqCst), before + 1);
}

#[tokio::test]
async fn output_cancel_after_send_is_one_shot_and_foreign_prepared_is_stale() {
    use yonik_linux::{event_log::EventLog, system_client::PreparedOutput};
    let bus = Bus::new();
    let server = bus.connect().await;
    let effects = Arc::new(AtomicUsize::new(0));
    server
        .object_server()
        .at(
            SERVICE_PATH,
            Server {
                system_tun: false,
                response: Arc::new(Mutex::new(String::new())),
                effects: effects.clone(),
            },
        )
        .await
        .unwrap();
    server.request_name(SERVICE_NAME).await.unwrap();
    let (_keep, cancel) = Cancellation::new();
    let mut client = SystemClient::on_connection(bus.connect().await, deadline(), cancel.clone())
        .await
        .unwrap();
    let prepared = client.prepare(deadline(), cancel.clone()).await.unwrap();
    let output =
        PreparedOutput::bind(prepared, yonik_engine::Engine::Xray, &EventLog::new(), 1).unwrap();
    let (stop, cancellation) = Cancellation::new();
    let observed = effects.clone();
    let signal = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(2), async {
            while observed.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        stop.send_replace(true);
    });
    let (result, drain) = client.apply_output(output, deadline(), cancellation).await;
    assert_eq!(result, Err(ClientError::Cancelled));
    signal.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), drain.unwrap().drained())
            .await
            .unwrap()
    );
    assert_eq!(effects.load(Ordering::SeqCst), 1);
    let prepared = client.prepare(deadline(), cancel.clone()).await.unwrap();
    let output =
        PreparedOutput::bind(prepared, yonik_engine::Engine::Xray, &EventLog::new(), 2).unwrap();
    let mut foreign = SystemClient::on_connection(bus.connect().await, deadline(), cancel.clone())
        .await
        .unwrap();
    let (result, drain) = foreign.apply_output(output, deadline(), cancel).await;
    assert_eq!(result, Err(ClientError::Stale));
    assert!(drain.is_none());
    assert_eq!(effects.load(Ordering::SeqCst), 1);
}

/// Что приватная шина запускает по `.service` для имени helper.
enum Activation {
    /// Нет `.service`: шина отвечает `ServiceUnknown`.
    Absent,
    /// Повторный запуск этого тестового бинарника как fake helper.
    FakeHelper,
    /// Произвольная команда, которая имя не занимает.
    Exec(&'static str),
}

/// Приватная шина с собственным `servicedir`, как system bus с activation-файлом.
struct ActivationBus {
    bus: Bus,
    dir: std::path::PathBuf,
}
impl ActivationBus {
    fn new(activation: Activation) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "yonik-activation-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let services = dir.join("services");
        std::fs::create_dir_all(&services).unwrap();
        let exec = match activation {
            Activation::Absent => None,
            Activation::FakeHelper => Some(format!(
                "/usr/bin/env YONIK_FAKE_HELPER={} {} activated_fake_helper --exact --ignored --nocapture",
                dir.display(),
                std::env::current_exe().unwrap().display()
            )),
            Activation::Exec(command) => Some(command.to_owned()),
        };
        if let Some(exec) = exec {
            // dbus-daemon разбирает Exec как shell-строку; пути без спецсимволов.
            assert!(
                !exec.contains(['"', '\'', '\\', '\n', '$', '%']),
                "Exec без кавычек и экранирования: {exec}"
            );
            std::fs::write(
                services.join(format!("{SERVICE_NAME}.service")),
                format!("[D-BUS Service]\nName={SERVICE_NAME}\nExec={exec}\n"),
            )
            .unwrap();
        }
        let config = dir.join("bus.conf");
        std::fs::write(
            &config,
            format!(
                r#"<busconfig><type>session</type><listen>unix:tmpdir=/tmp</listen><auth>EXTERNAL</auth><servicedir>{}</servicedir><policy context="default"><allow send_destination="*"/><allow receive_sender="*"/><allow own="*"/></policy></busconfig>"#,
                services.display()
            ),
        )
        .unwrap();
        let mut child = std::process::Command::new("dbus-daemon")
            .arg("--config-file")
            .arg(&config)
            .args(["--nofork", "--nopidfile", "--print-address=1"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut address = String::new();
        stdout.read_line(&mut address).unwrap();
        // Активированные процессы наследуют stdout шины: закрытый pipe уронил бы
        // их на первой записи, поэтому вывод дочитывается до закрытия шины.
        std::thread::spawn(move || std::io::copy(&mut stdout, &mut std::io::sink()));
        Self {
            bus: Bus(child, address.trim().into()),
            dir,
        }
    }
    /// Появление файла завершает активированный fake helper.
    fn exit_marker(&self) -> std::path::PathBuf {
        self.dir.join("exit")
    }
    async fn owner(&self, connection: &zbus::Connection) -> String {
        zbus::fdo::DBusProxy::new(connection)
            .await
            .unwrap()
            .get_name_owner(zbus::names::BusName::try_from(SERVICE_NAME).unwrap())
            .await
            .unwrap()
            .to_string()
    }
}
impl Drop for ActivationBus {
    fn drop(&mut self) {
        // Шина останавливается раньше удаления каталога с её конфигом;
        // удалённый каталог завершает и fake helper.
        let _ = self.bus.0.kill();
        let _ = self.bus.0.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Бюджет с запасом на запуск процесса: холодная активация в CI не мгновенна.
fn activation_deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

/// Fake helper для тестов активации: его запускает dbus-daemon по `.service`.
#[tokio::test]
#[ignore = "запускается только D-Bus-активацией из тестов этого файла"]
async fn activated_fake_helper() {
    let Some(dir) = std::env::var_os("YONIK_FAKE_HELPER") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let address = std::env::var("DBUS_STARTER_ADDRESS").unwrap();
    let connection = zbus::connection::Builder::address(address.as_str())
        .unwrap()
        .serve_at(
            SERVICE_PATH,
            Server {
                system_tun: true,
                response: Arc::new(Mutex::new(
                    "{\"version\":1,\"state\":\"verified_rules\"}".into(),
                )),
                effects: Arc::new(AtomicUsize::new(0)),
            },
        )
        .unwrap()
        .name(SERVICE_NAME)
        .unwrap()
        .build()
        .await
        .unwrap();
    let exit = dir.join("exit");
    // Ограниченное время жизни: упавший тест не оставляет процесс надолго.
    let limit = Instant::now() + Duration::from_secs(30);
    while dir.exists() && !exit.exists() && Instant::now() < limit {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(connection);
}

#[tokio::test]
async fn cold_start_activates_helper_and_keeps_owner_fence() {
    let bus = ActivationBus::new(Activation::FakeHelper);
    let observer = bus.bus.connect().await;
    let (_keep, cancel) = Cancellation::new();
    let mut client = SystemClient::on_connection(
        bus.bus.connect().await,
        activation_deadline(),
        cancel.clone(),
    )
    .await
    .unwrap();
    // Сигнал захвата имени при активации не должен закрыть fence.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!client.owner_lost());
    assert_eq!(
        client.state(deadline(), cancel.clone()).await.unwrap(),
        State::VerifiedRules
    );
    let first = bus.owner(&observer).await;

    std::fs::write(bus.exit_marker(), b"").unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !client.owner_lost() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        client.state(deadline(), cancel.clone()).await,
        Err(ClientError::OwnerLost)
    );

    std::fs::remove_file(bus.exit_marker()).unwrap();
    let mut fresh = SystemClient::on_connection(
        bus.bus.connect().await,
        activation_deadline(),
        cancel.clone(),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!fresh.owner_lost());
    assert_eq!(
        fresh.state(deadline(), cancel).await.unwrap(),
        State::VerifiedRules
    );
    assert_ne!(bus.owner(&observer).await, first);
}

/// Нет service-файла и владельца: helper не установлен (`ServiceUnknown`), а
/// не упал — desktop показывает «Отключено», а не неизвестное состояние.
#[tokio::test]
async fn no_owner_without_service_file_is_not_installed_before_deadline() {
    let bus = ActivationBus::new(Activation::Absent);
    let (_keep, cancel) = Cancellation::new();
    let started = Instant::now();
    let result =
        SystemClient::on_connection(bus.bus.connect().await, activation_deadline(), cancel).await;
    assert_eq!(result.err(), Some(ClientError::NotInstalled));
    assert!(started.elapsed() < Duration::from_secs(2));
}

/// Отказ активации установленного helper (`Spawn.*`, упавший unit) — не
/// «не установлен»: блокировка kill switch переживает падение helper.
#[tokio::test]
async fn activation_failure_is_unavailable() {
    let bus = ActivationBus::new(Activation::Exec("/bin/false"));
    let (_keep, cancel) = Cancellation::new();
    let started = Instant::now();
    let result =
        SystemClient::on_connection(bus.bus.connect().await, activation_deadline(), cancel).await;
    assert_eq!(result.err(), Some(ClientError::Unavailable));
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn activation_respects_deadline_and_cancel() {
    let bus = ActivationBus::new(Activation::Exec("/bin/sleep 10"));
    let (_keep, cancel) = Cancellation::new();
    let started = Instant::now();
    let result = SystemClient::on_connection(
        bus.bus.connect().await,
        Instant::now() + Duration::from_millis(300),
        cancel,
    )
    .await;
    assert_eq!(result.err(), Some(ClientError::Deadline));
    assert!(started.elapsed() < Duration::from_secs(2));

    let (stop, cancelled) = Cancellation::new();
    let connection = bus.bus.connect().await;
    let started = Instant::now();
    let trigger = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.send(true).unwrap();
    };
    let (result, _) = tokio::join!(
        SystemClient::on_connection(connection, activation_deadline(), cancelled),
        trigger
    );
    assert_eq!(result.err(), Some(ClientError::Cancelled));
    assert!(started.elapsed() < Duration::from_secs(2));
}
