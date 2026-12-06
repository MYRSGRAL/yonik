//! Серверы-кандидаты из полного Xray-профиля для серверного пути подключения.
use serde_json::{Value, json};
use yonik_import::{ProfileEntry, Protocol, ReviewFlag, Security, Transport, import_profiles};

const PIN: &str = "2a14ca953707fd5a64d3a129bed3b69a28ba43eb746ba794c9608ae21b597343";

fn fragment() -> Value {
    json!({"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20","interval":"10-20"}}]})
}

fn reality(tag: &str, network: &str, transport: Value) -> Value {
    let mut stream = json!({"network":network,"security":"reality",
        "realitySettings":{"serverName":"sni.test","publicKey":"FAKE_PUBLIC_KEY","shortId":"ab","fingerprint":"chrome"},
        "finalmask":fragment()});
    if let Value::Object(extra) = transport {
        stream.as_object_mut().unwrap().extend(extra);
    }
    json!({"tag":tag,"protocol":"vless","settings":{"vnext":[{"address":"node.test","port":443,
        "users":[{"id":"11111111-1111-4111-8111-111111111111","encryption":"none","flow":""}]}]},
        "streamSettings":stream})
}

fn hysteria(pin: &str) -> Value {
    json!({"tag":"proxy-h","protocol":"hysteria","settings":{"address":"hy.test","port":443,"version":2},
        "streamSettings":{"network":"hysteria","security":"tls",
            "hysteriaSettings":{"version":2,"auth":"FAKE_AUTH"},
            "tlsSettings":{"serverName":"hy.test","fingerprint":"chrome","alpn":["h3"],"pinnedPeerCertSha256":pin},
            "finalmask":{"quicParams":{"congestion":"bbr","maxIdleTimeout":60,"keepAlivePeriod":5}}}})
}

fn candidates(outbounds: Vec<Value>) -> Vec<yonik_import::ParsedServer> {
    let profile = json!([{"remarks":"Профиль","outbounds":outbounds,
        "burstObservatory":{"subjectSelector":["proxy"]},"routing":{"rules":[]}}]);
    let report = import_profiles(profile.to_string().into_bytes()).unwrap();
    let [ProfileEntry::Xray(profile)] = report.entries.as_slice() else {
        panic!("ожидался один полный профиль");
    };
    profile.candidate_servers()
}

fn query(server: &yonik_import::ParsedServer) -> Vec<(String, String)> {
    url::form_urlencoded::parse(server.parameters().expose().as_bytes())
        .into_owned()
        .collect()
}

#[test]
fn извлекает_reality_транспорты_и_finalmask_без_служебных_outbound() {
    let servers = candidates(vec![
        reality(
            "proxy",
            "tcp",
            json!({"tcpSettings":{"header":{"type":"none"}}}),
        ),
        reality(
            "proxy-x",
            "xhttp",
            json!({"xhttpSettings":{"mode":"packet-up","host":"","path":"/api"}}),
        ),
        reality(
            "proxy-g",
            "grpc",
            json!({"grpcSettings":{"serviceName":"grpc","authority":"","mode":false}}),
        ),
        json!({"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIP"}}),
        json!({"tag":"block","protocol":"blackhole"}),
        json!({"tag":"dns-out","protocol":"dns"}),
    ]);
    let transports: Vec<_> = servers.iter().map(|s| s.transport()).collect();
    assert_eq!(
        transports,
        [Transport::Tcp, Transport::Xhttp, Transport::Grpc]
    );
    for server in &servers {
        assert_eq!(server.security(), Security::Reality);
        assert!(
            server.review_flags().is_empty(),
            "{:?}",
            server.review_flags()
        );
        let fm = query(server)
            .into_iter()
            .find(|(k, _)| k == "fm")
            .expect("finalmask перенесён");
        assert_eq!(serde_json::from_str::<Value>(&fm.1).unwrap(), fragment());
    }
    let grpc = query(&servers[2]);
    assert!(
        grpc.iter().all(|(k, _)| k != "mode"),
        "mode=false означает gun"
    );
    assert!(!format!("{servers:?}").contains("FAKE_PUBLIC_KEY"));
}

#[test]
fn hysteria_v2_становится_сервером_hysteria2() {
    let servers = candidates(vec![hysteria(PIN)]);
    let [server] = servers.as_slice() else {
        panic!("ожидался один кандидат");
    };
    assert_eq!(server.protocol(), Protocol::Hysteria2);
    assert_eq!(server.transport(), Transport::Quic);
    assert!(
        server.review_flags().is_empty(),
        "{:?}",
        server.review_flags()
    );
    let pairs = query(server);
    for (key, value) in [
        ("sni", "hy.test"),
        ("fp", "chrome"),
        ("alpn", "h3"),
        ("pinSHA256", PIN),
    ] {
        assert!(pairs.contains(&(key.into(), value.into())), "{key}");
    }
    assert!(pairs.iter().any(|(k, _)| k == "fm"));
    assert!(!format!("{servers:?}").contains("FAKE_AUTH"));
}

#[test]
fn сомнительные_поля_блокируют_только_свой_кандидат() {
    let mut mux = reality("proxy-m", "tcp", json!({}));
    mux["mux"] = json!({"enabled":true,"concurrency":8});
    let mut grpc_multi = reality(
        "proxy-g",
        "grpc",
        json!({"grpcSettings":{"serviceName":"g","mode":true}}),
    );
    grpc_multi["streamSettings"]
        .as_object_mut()
        .unwrap()
        .remove("finalmask");
    let servers = candidates(vec![
        mux,
        grpc_multi,
        hysteria("not-hex"),
        reality("proxy", "tcp", json!({})),
        json!({"tag":"wg","protocol":"wireguard","settings":{}}),
    ]);
    let flagged: Vec<_> = servers
        .iter()
        .map(|s| s.review_flags().contains(&ReviewFlag::UnsupportedOption))
        .collect();
    assert_eq!(flagged, [true, true, true, false]);
}

#[test]
fn битый_outbound_пропускается() {
    let mut broken = reality("proxy-b", "tcp", json!({}));
    broken["settings"]["vnext"][0]["port"] = json!(0);
    let servers = candidates(vec![broken, reality("proxy", "tcp", json!({}))]);
    assert_eq!(servers.len(), 1);
}
