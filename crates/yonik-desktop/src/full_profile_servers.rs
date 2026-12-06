//! Подключение полного Xray-профиля через серверный путь.
//!
//! Узкий план полного профиля принимает только один raw VLESS TCP. Профили
//! провайдеров с балансировщиком, observatory и finalmask раскладываются на
//! серверы-кандидаты; маршрутизация и DNS берутся из политики yonik.

use std::{num::NonZeroU16, time::Duration};

use tokio::{net::TcpStream, task::JoinSet, time::Instant};
use yonik_engine::Engine;
use yonik_import::{ParsedServer, ProfileEntry, ServerIntent, Transport};
use yonik_linux::{ResolvedCatalogProfile, ResolvedProfile, ServerProfile};

/// Вид выбора в снимке GUI: полный профиль, подключаемый как сервер.
pub(crate) const KIND: &str = "xray_servers";

/// Конфиги провайдеров рассчитаны на Xray: finalmask и XHTTP есть только у него.
const ENGINE: Engine = Engine::Xray;
/// Порт только для проверки компиляции; конфиг никуда не записывается.
const COMPILE_CHECK_PORT: NonZeroU16 = NonZeroU16::MIN;
/// Верхняя граница одновременных TCP-проверок одного профиля.
const MAX_PROBED: usize = 32;
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

fn candidates(entry: &ProfileEntry) -> Vec<ParsedServer> {
    match entry {
        ProfileEntry::Xray(profile) => profile.candidate_servers(),
        ProfileEntry::Server(_) => Vec::new(),
    }
}

/// Кандидат собирается ядром, а для System ещё и проходит в helper:
/// закрытый ServerIntent и поддерживаемый helper транспорт к прокси.
fn usable(server: &ParsedServer, system: bool) -> bool {
    yonik_engine::compile(server, ENGINE, COMPILE_CHECK_PORT).is_ok()
        && (!system
            || ServerIntent::from_server(server).is_ok()
                && yonik_linux::system_proxy_transport(server).is_some())
}

fn usable_candidates(entry: &ProfileEntry, system: bool) -> Vec<(usize, ParsedServer)> {
    candidates(entry)
        .into_iter()
        .enumerate()
        .filter(|(_, server)| usable(server, system))
        .collect()
}

/// Первый пригодный кандидат в порядке профиля, без сетевых проверок.
pub(crate) fn first(
    resolved: &ResolvedCatalogProfile,
    id: i64,
    name: &str,
    system: bool,
) -> Option<ResolvedProfile> {
    usable_candidates(&resolved.entry, system)
        .into_iter()
        .next()
        .map(|(ordinal, server)| synthesize(resolved, id, name, ordinal, server))
}

/// Пригодный кандидат с минимальным временем TCP-соединения.
pub(crate) async fn fastest(
    resolved: &ResolvedCatalogProfile,
    id: i64,
    name: &str,
    system: bool,
) -> Option<ResolvedProfile> {
    let servers = usable_candidates(&resolved.entry, system);
    let mut probes = JoinSet::new();
    for (position, (_, server)) in servers.iter().enumerate().take(MAX_PROBED) {
        if server.transport() == Transport::Quic {
            continue;
        }
        let target = (
            server.endpoint().host().to_owned(),
            server.endpoint().port(),
        );
        probes.spawn(async move {
            let started = Instant::now();
            let connected = tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(target)).await;
            matches!(connected, Ok(Ok(_))).then(|| (started.elapsed(), position))
        });
    }
    let mut samples = Vec::new();
    while let Some(result) = probes.join_next().await {
        if let Ok(Some(sample)) = result {
            samples.push(sample);
        }
    }
    let position = choose(&samples, &servers)?;
    let (ordinal, server) = servers.into_iter().nth(position)?;
    Some(synthesize(resolved, id, name, ordinal, server))
}

/// Самый быстрый ответивший TCP-кандидат, при равенстве — ранний в профиле.
/// Если TCP не ответил никто, TCP может быть заблокирован, а QUIC нельзя
/// проверить TCP-соединением: берётся первый QUIC, иначе первый кандидат.
fn choose(samples: &[(Duration, usize)], servers: &[(usize, ParsedServer)]) -> Option<usize> {
    samples
        .iter()
        .min()
        .map(|(_, position)| *position)
        .or_else(|| {
            servers
                .iter()
                .position(|(_, server)| server.transport() == Transport::Quic)
        })
        .or((!servers.is_empty()).then_some(0))
}

fn synthesize(
    resolved: &ResolvedCatalogProfile,
    id: i64,
    name: &str,
    ordinal: usize,
    server: ParsedServer,
) -> ResolvedProfile {
    ResolvedProfile {
        profile: ServerProfile {
            id,
            source_id: resolved.source_id,
            ordinal,
            name: name.to_owned(),
            host: server.endpoint().host().to_owned(),
            port: server.endpoint().port(),
            protocol: format!("{:?}", server.protocol()).to_ascii_lowercase(),
            favorite: false,
            available: true,
        },
        server,
        snapshot_revision: resolved.snapshot_revision,
        snapshot_generation: resolved.snapshot_generation,
        source_generation: resolved.source_generation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "11111111-1111-4111-8111-111111111111";
    const REALITY: &str =
        "security=reality&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ab";

    fn profile(outbounds: serde_json::Value) -> ProfileEntry {
        let body = serde_json::json!([{"remarks":"Провайдер","outbounds":outbounds}]);
        let mut report = yonik_import::import_profiles(body.to_string().into_bytes()).unwrap();
        report.entries.remove(0)
    }

    fn server(uri: &str) -> ParsedServer {
        yonik_import::import_bytes(uri.as_bytes().to_vec())
            .unwrap()
            .servers
            .remove(0)
    }

    #[test]
    fn system_отбрасывает_то_что_helper_не_примет() {
        let entry = profile(serde_json::json!([
            {"tag":"ss","protocol":"shadowsocks","settings":{"servers":[{"address":"192.0.2.1","port":8388,
                "method":"chacha20-ietf-poly1305","password":"synthetic"}]}},
            {"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"192.0.2.2","port":443,
                "users":[{"id":UUID,"encryption":"none"}]}]},
             "streamSettings":{"network":"tcp","security":"reality","realitySettings":{
                "serverName":"sni.test","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "shortId":"ab","fingerprint":"qq"}}}
        ]));
        let local: Vec<_> = usable_candidates(&entry, false)
            .into_iter()
            .map(|(ordinal, _)| ordinal)
            .collect();
        let system: Vec<_> = usable_candidates(&entry, true)
            .into_iter()
            .map(|(ordinal, _)| ordinal)
            .collect();
        assert_eq!(local, [0, 1]);
        assert_eq!(system, [1], "Shadowsocks helper в System не принимает");
    }

    #[test]
    fn xhttp_с_h3_не_считается_tcp_в_system() {
        let h3 = server(&format!(
            "vless://{UUID}@192.0.2.3:443?security=tls&type=xhttp&path=%2Fx&alpn=h3"
        ));
        let h2 = server(&format!(
            "vless://{UUID}@192.0.2.3:443?security=tls&type=xhttp&path=%2Fx&alpn=h2"
        ));
        assert!(!usable(&h3, true));
        assert!(usable(&h2, true));
    }

    #[test]
    fn выбор_по_rtt_и_fallback() {
        let tcp = |host: &str| {
            server(&format!(
                "vless://{UUID}@{host}:443?{REALITY}&flow=xtls-rprx-vision"
            ))
        };
        let quic = server("hysteria2://synthetic@192.0.2.9:443?sni=hy.test");
        let servers = vec![(0, tcp("192.0.2.1")), (1, quic), (2, tcp("192.0.2.2"))];
        let ms = Duration::from_millis;
        assert_eq!(choose(&[(ms(40), 0), (ms(20), 2)], &servers), Some(2));
        assert_eq!(choose(&[(ms(20), 2), (ms(20), 0)], &servers), Some(0));
        assert_eq!(choose(&[], &servers), Some(1), "без ответов TCP — QUIC");
        let tcp_only = vec![(0, tcp("192.0.2.1")), (2, tcp("192.0.2.2"))];
        assert_eq!(choose(&[], &tcp_only), Some(0));
        assert_eq!(choose(&[], &[]), None);
    }

    #[tokio::test]
    async fn fastest_выбирает_отвечающий_сервер() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap().port();
        // Порт закрытого сокета отвечает отказом сразу, без таймаута.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let outbound = |tag: &str, port: u16| {
            serde_json::json!({"tag":tag,"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1",
                "port":port,"users":[{"id":UUID,"encryption":"none"}]}]},
             "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"sni.test"}}})
        };
        let entry = profile(serde_json::json!([
            outbound("closed", closed),
            outbound("open", open)
        ]));
        let resolved = ResolvedCatalogProfile {
            entry,
            source_id: 1,
            source_generation: 1,
            snapshot_generation: 1,
            snapshot_revision: 1,
        };
        let chosen = fastest(&resolved, 7, "Провайдер", false).await.unwrap();
        assert_eq!(chosen.profile.id, 7);
        assert_eq!(chosen.profile.ordinal, 1);
        assert_eq!(chosen.server.endpoint().port(), open);
    }
}
