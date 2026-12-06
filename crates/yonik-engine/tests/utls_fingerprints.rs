//! Все потребители uTLS-отпечатков принимают одно и то же множество:
//! импорт URI (`ServerIntent`), компилятор ядра и валидатор полного Xray-профиля.

use serde_json::{Value, json};
use std::{collections::BTreeSet, num::NonZeroU16};
use yonik_engine::{Engine, native_profile::validate_profile};
use yonik_import::{ProfileEntry, ServerIntent, UTLS_FINGERPRINTS, import_bytes, import_profiles};

const UUID: &str = "11111111-1111-4111-8111-111111111111";
const PUBLIC_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const PORT: NonZeroU16 = NonZeroU16::MIN;
/// Значения, которых нет ни у Xray, ни у sing-box, и пустой отпечаток.
const REJECTED: &[&str] = &["unknown", "chrome_pq", "CHROME", " chrome"];

fn uri_accepts(fp: &str) -> bool {
    [
        format!("vless://{UUID}@192.0.2.1:443?security=tls&sni=a.test&fp={fp}"),
        format!(
            "vless://{UUID}@192.0.2.1:443?security=reality&sni=a.test&fp={fp}&pbk={PUBLIC_KEY}&sid=ab"
        ),
    ]
    .iter()
    .all(|uri| {
        let encoded = uri.replace(' ', "%20");
        let Ok(mut report) = import_bytes(encoded.into_bytes()) else {
            return false;
        };
        let Some(server) = report.servers.pop() else {
            return false;
        };
        ServerIntent::from_server(&server).is_ok()
            && [Engine::Xray, Engine::SingBox]
                .into_iter()
                .all(|engine| yonik_engine::compile(&server, engine, PORT).is_ok())
    })
}

fn native_accepts(fp: &str) -> bool {
    let tls = json!({"network":"tcp","security":"tls",
        "tlsSettings":{"serverName":"a.test","fingerprint":fp}});
    let reality = json!({"network":"tcp","security":"reality",
        "realitySettings":{"serverName":"a.test","publicKey":PUBLIC_KEY,"shortId":"ab","fingerprint":fp}});
    [tls, reality].into_iter().all(native_profile_accepts)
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
        assert!(uri_accepts(fp), "URI отклоняет {fp}");
        assert!(native_accepts(fp), "полный профиль отклоняет {fp}");
    }
    for fp in REJECTED {
        assert!(!uri_accepts(fp), "URI принимает {fp:?}");
        assert!(!native_accepts(fp), "полный профиль принимает {fp:?}");
    }
}

#[test]
fn пустой_отпечаток_только_как_отсутствие_в_uri() {
    let tls = format!("vless://{UUID}@192.0.2.1:443?security=tls&sni=a.test&fp=");
    let server = import_bytes(tls.into_bytes())
        .unwrap()
        .servers
        .pop()
        .unwrap();
    assert!(ServerIntent::from_server(&server).is_ok());
    assert!(yonik_engine::compile(&server, Engine::Xray, PORT).is_ok());
    assert!(!native_accepts(""), "в JSON пустой fingerprint невалиден");
}
