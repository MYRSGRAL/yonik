//! Сквозной путь `fm`/`pinSHA256`: URI → ParsedServer → конфиги Local/TUN/Fake DNS.
//!
//! Тесты требуют, чтобы yonik-import пропускал `fm` (и `pinSHA256`) в query VLESS
//! и `fp`/`alpn`/`pinSHA256`/`fm` в hysteria2 без ReviewFlag::UnknownParameter.
//! Снять `ignore` после слияния этой поддержки импорта.

use std::num::NonZeroU16;

use serde_json::{Value, json};
use yonik_domain::Policy;
use yonik_engine::{
    CompileError, CompiledConfig, Engine, PolicyMode, SystemFakeDnsBridge, SystemTun, compile,
    compile_policy, compile_system, compile_system_fake_dns_bridge, compile_system_policy,
};

const IMPORT_FM: &str = "нужна поддержка fm/pinSHA256 в yonik-import";
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const FRAGMENT: &str = r#"{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20","interval":"10-20"}}]}"#;
const QUIC: &str = r#"{"quicParams":{"congestion":"bbr","keepAlivePeriod":5,"maxIdleTimeout":60}}"#;

fn port(value: u16) -> NonZeroU16 {
    NonZeroU16::new(value).unwrap()
}
fn query(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}
fn server(uri: &str) -> yonik_import::ParsedServer {
    let mut report = yonik_import::import_bytes(uri.as_bytes().to_vec()).unwrap();
    assert!(report.issues.is_empty());
    let server = report.servers.remove(0);
    assert!(server.review_flags().is_empty(), "{IMPORT_FM}");
    server
}
fn value(config: CompiledConfig) -> Value {
    let mut bytes = Vec::new();
    config.write_sensitive(&mut bytes).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}
fn reality(transport: &str, host: &str) -> String {
    format!(
        "vless://{UUID}@{host}:443?encryption=none&security=reality&sni=verify.example&fp=chrome&pbk={KEY}&sid=ab12&{transport}&fm={}",
        query(FRAGMENT)
    )
}
fn expected_fragment() -> Value {
    json!({"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20"}}]})
}

#[test]
#[ignore = "нужна поддержка fm/pinSHA256 в yonik-import"]
fn reality_fragment_reaches_xray_and_is_refused_by_sing_box() {
    for transport in [
        "type=tcp",
        "type=xhttp&path=/x",
        "type=grpc&serviceName=svc",
    ] {
        let server = server(&reality(transport, "secret.example"));
        let config = value(compile(&server, Engine::Xray, port(10808)).unwrap());
        assert_eq!(
            config["outbounds"][0]["streamSettings"]["finalmask"],
            expected_fragment()
        );
        // XHTTP и REALITY gRPC sing-box отвергает раньше, по транспорту/защите.
        assert!(compile(&server, Engine::SingBox, port(10808)).is_err());
    }
    let server = server(&reality("type=tcp", "secret.example"));
    assert_eq!(
        compile(&server, Engine::SingBox, port(10808)).map(|_| ()),
        Err(CompileError::UnsupportedOption)
    );
}

#[test]
#[ignore = "нужна поддержка fm/pinSHA256 в yonik-import"]
fn hysteria2_keeps_tls_options_pin_and_quic_params() {
    let pin = "ab".repeat(32);
    let uri = format!(
        "hysteria2://auth@secret.example:443?sni=verify.example&fp=chrome&alpn=h3&pinSHA256={pin}&fm={}",
        query(QUIC)
    );
    let config = value(compile(&server(&uri), Engine::Xray, port(10808)).unwrap());
    let stream = &config["outbounds"][0]["streamSettings"];
    assert_eq!(
        stream["tlsSettings"],
        json!({"serverName":"verify.example","allowInsecure":false,"useSystemCA":true,
            "fingerprint":"chrome","alpn":["h3"],"pinnedPeerCertSha256":pin})
    );
    assert_eq!(
        stream["finalmask"],
        serde_json::from_str::<Value>(QUIC).unwrap()
    );
    let without_pin = "hysteria2://auth@secret.example:443?sni=verify.example&fp=chrome&alpn=h3";
    let config = value(compile(&server(without_pin), Engine::Xray, port(10808)).unwrap());
    let stream = &config["outbounds"][0]["streamSettings"];
    assert_eq!(stream["tlsSettings"]["alpn"], json!(["h3"]));
    assert!(stream.get("finalmask").is_none());
}

#[test]
#[ignore = "нужна поддержка fm/pinSHA256 в yonik-import"]
fn mask_transport_mismatch_and_bad_pin_are_errors() {
    let cases = [
        (
            format!(
                "hysteria2://auth@secret.example:443?sni=verify.example&fm={}",
                query(FRAGMENT)
            ),
            CompileError::UnsupportedOption,
        ),
        (
            format!(
                "vless://{UUID}@secret.example:443?security=tls&fm={}",
                query(QUIC)
            ),
            CompileError::UnsupportedOption,
        ),
        (
            "hysteria2://auth@secret.example:443?sni=verify.example&pinSHA256=abcd".to_owned(),
            CompileError::InvalidParameter,
        ),
        (
            format!(
                "vless://{UUID}@secret.example:443?security=tls&fm={}",
                query("{}")
            ),
            CompileError::InvalidParameter,
        ),
    ];
    for (uri, error) in cases {
        assert_eq!(
            compile(&server(&uri), Engine::Xray, port(10808)).map(|_| ()),
            Err(error),
            "{uri}"
        );
    }
}

#[test]
#[ignore = "нужна поддержка fm/pinSHA256 в yonik-import"]
fn finalmask_survives_policy_tun_and_fake_dns_wrappers() {
    let server = server(&reality("type=tcp", "192.0.2.10"));
    let tun = SystemTun::new(1, 1500, 99, vec!["198.18.0.1/30".parse().unwrap()]).unwrap();
    let bridge = SystemFakeDnsBridge::new(
        "198.18.0.2".parse().unwrap(),
        vec!["198.18.4.0/24".parse().unwrap()],
        port(12553),
        port(12554),
        port(12555),
    )
    .unwrap();
    let policy = Policy::default();
    let configs = [
        compile_policy(
            &server,
            Engine::Xray,
            port(10808),
            port(10809),
            &policy,
            PolicyMode::IpOnly,
        )
        .unwrap(),
        compile_system(&server, Engine::Xray, port(10808), &tun).unwrap(),
        compile_system_policy(
            &server,
            Engine::Xray,
            port(10808),
            port(10809),
            &policy,
            &tun,
        )
        .unwrap(),
        compile_system_fake_dns_bridge(&server, Engine::Xray, port(12556), &tun, &bridge).unwrap(),
    ];
    for config in configs {
        let config = value(config);
        let proxy = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|outbound| outbound["tag"] == "proxy")
            .unwrap();
        assert_eq!(proxy["streamSettings"]["finalmask"], expected_fragment());
    }
}
