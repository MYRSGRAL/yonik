//! DNS собственного TUN в systemd-resolved для системной сессии без Fake DNS.
//!
//! Ядро перехватывает порт 53 только у пакетов, которые входят в TUN.
//! systemd-resolved шлёт запросы к DNS линка с привязкой к нему
//! (IP_UNICAST_IF), и при поиске маршрута с oif ядро пропускает маршрут
//! таблицы TUN: запрос уходит в uplink мимо перехвата. Поэтому на хостах с
//! resolved Yonik публикует на своём TUN-линке встроенные резолверы, `~.` и
//! DefaultRoute=yes, как VPN-клиенты (Mullvad). Публикацию снимает удаление
//! TUN при cleanup: resolved забывает настройки исчезнувшего линка.
use super::{ServiceError, UnsupportedReason, unavailable};
use crate::resolver::{
    ResolvConfLayout, inspect_host_resolv_conf, read_host_resolv_conf,
    resolve1::{Resolve1Prepared, apply_link_dns, prepare_tunnel_link_dns},
};
use std::{net::SocketAddr, time::Duration};

const LIMIT: Duration = Duration::from_secs(3);

/// Нужна ли публикация DNS на TUN-линке: DNS приложений отдаёт
/// systemd-resolved, если `/etc/resolv.conf` — его stub или uplink-файл
/// (через uplink-файл resolved обслуживает nss-resolve), либо файл
/// менеджера с единственным `127.0.0.53`.
pub(super) async fn required() -> Result<bool, ServiceError> {
    tokio::task::spawn_blocking(|| {
        let layout = inspect_host_resolv_conf();
        required_for(layout, || {
            read_host_resolv_conf(layout).is_ok_and(|plain| plain.is_resolved_stub())
        })
    })
    .await
    .map_err(unavailable)
}

/// `resolved_stub` читает файл только для раскладок обычного файла.
fn required_for(layout: ResolvConfLayout, resolved_stub: impl FnOnce() -> bool) -> bool {
    match layout {
        ResolvConfLayout::ResolvedStub
        | ResolvConfLayout::ResolvedStaticStub
        | ResolvConfLayout::ResolvedUplink => true,
        ResolvConfLayout::RegularFile
        | ResolvConfLayout::NetworkManager
        | ResolvConfLayout::Resolvconf => resolved_stub(),
        // Прочие раскладки запросы к resolved не привязывают к uplink:
        // glibc и локальные демоны отправляют их по таблице маршрутов в TUN.
        _ => false,
    }
}

/// Действующая публикация DNS на TUN-линке.
pub(super) struct TunnelLinkDns(Resolve1Prepared);

impl TunnelLinkDns {
    /// Вызывается после запуска worker: перехват порта 53 уже действует.
    pub(super) async fn publish(ifindex: u32) -> Result<Self, ServiceError> {
        let servers = yonik_engine::TunnelDns::builtin()
            .resolvers()
            .iter()
            .map(|&resolver| SocketAddr::V4(resolver))
            .collect::<Vec<_>>();
        // Чужой `~.` или занятый линк — отказ с причиной, а не сессия с
        // DNS мимо туннеля.
        let prepared = prepare_tunnel_link_dns(ifindex, &servers, LIMIT)
            .await
            .map_err(|_| ServiceError::Refused(UnsupportedReason::DnsPublication))?;
        // Частичную запись снимает удаление TUN в cleanup сессии.
        apply_link_dns(&prepared, LIMIT)
            .await
            .map_err(|_| ServiceError::Unavailable)?;
        Ok(Self(prepared))
    }

    pub(super) async fn verify(&self) -> Result<(), ServiceError> {
        tokio::time::timeout(LIMIT, self.0.verify_active())
            .await
            .map_err(unavailable)?
            .map_err(|_| ServiceError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolved_layouts_need_dns_on_the_tunnel_link() {
        for layout in [
            ResolvConfLayout::ResolvedStub,
            ResolvConfLayout::ResolvedStaticStub,
            ResolvConfLayout::ResolvedUplink,
        ] {
            assert!(
                required_for(layout, || panic!("файл resolved не читается")),
                "{layout:?}"
            );
        }
        // NetworkManager с dns=systemd-resolved пишет stub в свой файл.
        for layout in [
            ResolvConfLayout::RegularFile,
            ResolvConfLayout::NetworkManager,
            ResolvConfLayout::Resolvconf,
        ] {
            assert!(required_for(layout, || true), "{layout:?}");
            // Обычный сервер, blocky/dnsmasq или нечитаемый файл: запросы
            // идут по таблице маршрутов в TUN.
            assert!(!required_for(layout, || false), "{layout:?}");
        }
        for layout in [
            ResolvConfLayout::UnknownSymlink,
            ResolvConfLayout::BrokenSymlink,
            ResolvConfLayout::Missing,
            ResolvConfLayout::Other,
            ResolvConfLayout::Unreadable,
        ] {
            assert!(!required_for(layout, || panic!("файл не читается")));
        }
    }
}
