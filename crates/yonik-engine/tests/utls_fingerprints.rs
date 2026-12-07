//! Все потребители uTLS-отпечатков принимают одно и то же множество:
//! импорт URI (`ServerIntent`), компилятор ядра и валидатор полного Xray-профиля.
//!
//! Каждый потребитель проверяется отдельно: отказ одного не должен маскировать
//! ослабленную проверку другого.

use serde_json::{Value, json};
use std::{collections::BTreeSet, num::NonZeroU16};
use yonik_engine::{Engine, native_profile::validate_profile};
use yonik_import::{
    ParsedServer, ProfileEntry, ServerIntent, UTLS_FINGERPRINTS, import_bytes, import_profiles,
};

const UUID: &str = "11111111-1111-4111-8111-111111111111";
const PUBLIC_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const PORT: NonZeroU16 = NonZeroU16::MIN;
/// Значения, которых нет ни у Xray, ни у sing-box.
const REJECTED: &[&str] = &["unknown", "chrome_pq", "CHROME", " chrome"];

#[derive(Clone, Copy, Debug)]
enum Security {
    Tls,
    Reality,
}

const SECURITIES: [Security; 2] = [Security::Tls, Security::Reality];
const ENGINES: [Engine; 2] = [Engine::Xray, Engine::SingBox];

/// Импорт URI без `ServerIntent`, чтобы компилятор проверял отпечаток сам.
fn uri_server(fp: &str, security: Security) -> ParsedServer {
    let fp = fp.replace(' ', "%20");
    let uri = match security {
        Security::Tls => format!("vless://{UUID}@192.0.2.1:443?security=tls&sni=a.test&fp={fp}"),
        Security::Reality => format!(
            "vless://{UUID}@192.0.2.1:443?security=reality&sni=a.test&fp={fp}&pbk={PUBLIC_KEY}&sid=ab"
        ),
    };
    let mut report = import_bytes(uri.into_bytes()).expect("импорт URI");
    let server = report.servers.pop().expect("сервер из URI");
    assert!(report.servers.is_empty(), "ожидался один сервер");
    server
}

fn intent_accepts(fp: &str, security: Security) -> bool {
    ServerIntent::from_server(&uri_server(fp, security)).is_ok()
}

fn compile_accepts(fp: &str, engine: Engine, security: Security) -> bool {
    yonik_engine::compile(&uri_server(fp, security), engine, PORT).is_ok()
}

fn native_accepts(fp: &str, security: Security) -> bool {
    let stream = match security {
        Security::Tls => json!({"network":"tcp","security":"tls",
            "tlsSettings":{"serverName":"a.test","fingerprint":fp}}),
        Security::Reality => json!({"network":"tcp","security":"reality",
            "realitySettings":{"serverName":"a.test","publicKey":PUBLIC_KEY,"shortId":"ab","fingerprint":fp}}),
    };
    native_profile_accepts(stream)
}

fn native_profile_accepts(stream: Value) -> bool {
    let body = json!([{"remarks":"P","outbounds":[{"tag":"proxy","protocol":"vless",
        "settings":{"vnext":[{"address":"192.0.2.1","port":443,
            "users":[{"id":UUID,"encryption":"none"}]}]},
        "streamSettings":stream}]}]);
    let mut report = import_profiles(body.to_string().into_bytes()).expect("импорт профиля");
    match report.entries.remove(0) {
        ProfileEntry::Xray(profile) => validate_profile(&profile).is_ok(),
        ProfileEntry::Server(_) => panic!("нужен полный Xray-профиль"),
    }
}

/// Утверждает вердикт каждого потребителя URI по отдельности.
fn assert_uri_consumers(fp: &str, securities: &[Security], expected: bool) {
    for &security in securities {
        assert_eq!(
            intent_accepts(fp, security),
            expected,
            "ServerIntent {security:?}: {fp:?}"
        );
        for engine in ENGINES {
            assert_eq!(
                compile_accepts(fp, engine, security),
                expected,
                "compile {engine:?} {security:?}: {fp:?}"
            );
        }
    }
}

/// Утверждает вердикт валидатора полного профиля для TLS и REALITY по отдельности.
fn assert_native_consumers(fp: &str, expected: bool) {
    for security in SECURITIES {
        assert_eq!(
            native_accepts(fp, security),
            expected,
            "полный профиль {security:?}: {fp:?}"
        );
    }
}

#[test]
fn список_совпадает_с_закреплёнными_ядрами() {
    let unique: BTreeSet<_> = UTLS_FINGERPRINTS.iter().copied().collect();
    assert_eq!(unique.len(), UTLS_FINGERPRINTS.len(), "дубликаты в списке");
    assert_eq!(
        unique,
        BTreeSet::from([
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            "random",
            "randomized",
        ])
    );
}

#[test]
fn все_потребители_принимают_одно_множество() {
    for fp in UTLS_FINGERPRINTS {
        assert_uri_consumers(fp, &SECURITIES, true);
        assert_native_consumers(fp, true);
    }
    for fp in REJECTED {
        assert_uri_consumers(fp, &SECURITIES, false);
        assert_native_consumers(fp, false);
    }
}

/// REALITY в URI требует непустой `fp`, поэтому отсутствие отпечатка
/// допустимо только для TLS.
#[test]
fn пустой_отпечаток_только_как_отсутствие_в_uri() {
    assert_uri_consumers("", &[Security::Tls], true);
    assert_native_consumers("", false);
}
