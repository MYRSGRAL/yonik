//! Подключение полного Xray-профиля через серверный путь.
//!
//! Узкий план полного профиля принимает только один raw VLESS TCP. Профили
//! провайдеров с балансировщиком, observatory и finalmask раскладываются на
//! серверы-кандидаты; маршрутизация и DNS берутся из политики yonik.

use std::{num::NonZeroU16, time::Duration};

use tokio::{net::TcpStream, task::JoinSet, time::Instant};
use yonik_engine::Engine;
use yonik_import::{ParsedServer, ProfileEntry, Transport};
use yonik_linux::{ResolvedCatalogProfile, ResolvedProfile, ServerProfile};

/// Вид выбора в снимке GUI: полный профиль, подключаемый как сервер.
pub(crate) const KIND: &str = "xray_servers";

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

fn compilable(server: &ParsedServer, engine: Engine) -> bool {
    yonik_engine::compile(server, engine, COMPILE_CHECK_PORT).is_ok()
}

/// Первый собираемый кандидат в порядке профиля, без сетевых проверок.
pub(crate) fn first(
    resolved: &ResolvedCatalogProfile,
    id: i64,
    name: &str,
    engine: Engine,
) -> Option<ResolvedProfile> {
    candidates(&resolved.entry)
        .into_iter()
        .enumerate()
        .find(|(_, server)| compilable(server, engine))
        .map(|(ordinal, server)| synthesize(resolved, id, name, ordinal, server))
}

/// Кандидат с минимальным временем TCP-соединения.
///
/// QUIC-кандидаты нельзя проверить TCP-соединением, поэтому они идут после
/// ответивших TCP-кандидатов. Если не ответил никто, берётся первый собираемый.
pub(crate) async fn fastest(
    resolved: &ResolvedCatalogProfile,
    id: i64,
    name: &str,
    engine: Engine,
) -> Option<ResolvedProfile> {
    let servers: Vec<(usize, ParsedServer)> = candidates(&resolved.entry)
        .into_iter()
        .enumerate()
        .filter(|(_, server)| compilable(server, engine))
        .collect();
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
    let mut best: Option<(Duration, usize)> = None;
    while let Some(result) = probes.join_next().await {
        if let Ok(Some(sample)) = result {
            best = Some(best.map_or(sample, |current| current.min(sample)));
        }
    }
    let position = best.map(|(_, position)| position).or_else(|| {
        servers
            .iter()
            .position(|(_, server)| server.transport() == Transport::Quic)
            .or((!servers.is_empty()).then_some(0))
    })?;
    let (ordinal, server) = servers.into_iter().nth(position)?;
    Some(synthesize(resolved, id, name, ordinal, server))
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
