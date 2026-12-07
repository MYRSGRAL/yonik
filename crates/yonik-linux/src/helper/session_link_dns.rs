//! DNS собственного TUN в systemd-resolved для системной сессии без Fake DNS.
//!
//! Ядро перехватывает порт 53 только у пакетов, которые входят в TUN.
//! systemd-resolved шлёт запросы к DNS линка с привязкой к нему
//! (IP_UNICAST_IF), и при поиске маршрута с oif ядро пропускает маршрут
//! таблицы TUN: запрос уходит в uplink мимо перехвата. Поэтому на хостах с
//! resolved Yonik публикует на своём TUN-линке встроенные резолверы, `~.` и
//! DefaultRoute=yes, как VPN-клиенты (Mullvad). Публикацию снимает удаление
//! TUN при cleanup: resolved забывает настройки исчезнувшего линка.
//!
//! Возможность публикации проверяется read-only ещё в Prepare (`plan`): отказ
//! из-за чужого `~.` повторялся бы при каждой попытке, а в Apply он пришёлся
//! бы на запущенную сессию с блокировкой сети. Apply перепроверяет то же
//! состояние при записи (изменение между Prepare и Apply).
use super::{ServiceError, UnsupportedReason, unavailable};
use crate::resolver::{
    ResolvConfLayout, ResolverError, inspect_host_resolv_conf, read_host_resolv_conf,
    resolve1::{
        Resolve1Prepared, TunnelLinkDnsPreflight, apply_link_dns, preflight_tunnel_link_dns,
        prepare_tunnel_link_dns,
    },
};
use std::{
    io::{ErrorKind, Read},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

const LIMIT: Duration = Duration::from_secs(3);
const RESOLVED_STUB: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53));
/// glibc читает `/usr/etc/nsswitch.conf` (openSUSE), только если нет `/etc`.
const NSSWITCH_PATHS: [&str; 2] = ["/etc/nsswitch.conf", "/usr/etc/nsswitch.conf"];
/// PID-файл dnsmasq, которого запускает NetworkManager с `dns=dnsmasq`.
const NETWORK_MANAGER_DNSMASQ_PID: &str = "/run/NetworkManager/dnsmasq.pid";
const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Как DNS приложений доходит до systemd-resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResolvedUse {
    /// resolved не участвует: glibc и локальные демоны отправляют запросы по
    /// таблице маршрутов, и они попадают в TUN.
    None,
    /// resolved — единственный резолвер приложений (stub): без него DNS нет.
    Required,
    /// resolved обслуживает часть запросов, если запущен: nss-resolve из
    /// `/etc/nsswitch.conf`, файл с `127.0.0.53` среди серверов или
    /// uplink-файл resolved. Без resolved nss-resolve возвращает UNAVAIL и
    /// glibc переходит к `dns`.
    IfRunning,
}

/// Нужна ли публикация DNS на TUN-линке. Read-only: читает
/// `/etc/resolv.conf`, `/etc/nsswitch.conf` и состояние resolve1.
pub(super) async fn plan() -> Result<bool, ServiceError> {
    let usage = tokio::task::spawn_blocking(host_resolved_use)
        .await
        .map_err(unavailable)??;
    if usage == ResolvedUse::None {
        return Ok(false);
    }
    decide(usage, preflight_tunnel_link_dns(LIMIT).await)
}

fn host_resolved_use() -> Result<ResolvedUse, ServiceError> {
    let layout = inspect_host_resolv_conf();
    classify(
        layout,
        || {
            read_host_resolv_conf(layout)
                .ok()
                .map(|plain| plain.nameservers().to_vec())
        },
        nss_hosts_use_resolve,
        network_manager_dnsmasq_running,
    )
}

/// `nameservers` читает файл только для раскладок обычного файла; `None` —
/// файл не разобран, в том числе смешанный файл с `127.0.0.53` и другим
/// сервером (снимок хоста его отклоняет).
fn classify(
    layout: ResolvConfLayout,
    nameservers: impl FnOnce() -> Option<Vec<IpAddr>>,
    nss_resolve: impl FnOnce() -> bool,
    network_manager_dnsmasq: impl FnOnce() -> bool,
) -> Result<ResolvedUse, ServiceError> {
    match layout {
        ResolvConfLayout::ResolvedStub | ResolvConfLayout::ResolvedStaticStub => {
            return Ok(ResolvedUse::Required);
        }
        ResolvConfLayout::ResolvedUplink => return Ok(ResolvedUse::IfRunning),
        ResolvConfLayout::RegularFile
        | ResolvConfLayout::NetworkManager
        | ResolvConfLayout::Resolvconf => {
            // glibc может дойти до 127.0.0.53: при работающем resolved
            // публикация безопасна, а пропуск оставил бы DNS мимо туннеля.
            let Some(servers) = nameservers() else {
                return Ok(ResolvedUse::IfRunning);
            };
            // NetworkManager с dns=systemd-resolved пишет stub в свой файл.
            if servers == [RESOLVED_STUB] {
                return Ok(ResolvedUse::Required);
            }
            // dnsmasq от NetworkManager получает upstream как `IP@iface` и
            // привязывает к uplink сокет (SO_BINDTODEVICE): запросы минуют
            // TUN, а resolve1 их не перенаправит.
            if servers.iter().any(IpAddr::is_loopback) && network_manager_dnsmasq() {
                return Err(ServiceError::Refused(UnsupportedReason::ResolverLayout));
            }
        }
        _ => {}
    }
    Ok(if nss_resolve() {
        ResolvedUse::IfRunning
    } else {
        ResolvedUse::None
    })
}

fn decide(
    usage: ResolvedUse,
    preflight: Result<TunnelLinkDnsPreflight, ResolverError>,
) -> Result<bool, ServiceError> {
    match preflight {
        Ok(TunnelLinkDnsPreflight::Publish) => Ok(true),
        Ok(TunnelLinkDnsPreflight::GlobalRoute) => Ok(false),
        // resolved не запущен: nss-resolve отвечает UNAVAIL, и glibc идёт
        // в `dns` по таблице маршрутов.
        Err(ResolverError::Unavailable) if usage == ResolvedUse::IfRunning => Ok(false),
        Err(error) => Err(publication_error(error)),
    }
}

/// Отказ с причиной — только для повторяющихся препятствий. Временные
/// ошибки resolve1 (таймаут, недоступность, смена состояния) — Unavailable.
fn publication_error(error: ResolverError) -> ServiceError {
    match error {
        // `~.` занят глобально или линком другого VPN.
        ResolverError::Untrusted => ServiceError::Refused(UnsupportedReason::DnsPublication),
        // DNSSEC=yes при открытом DNS: ответы перехвата без подписей.
        ResolverError::Unsupported => ServiceError::Refused(UnsupportedReason::ResolverLayout),
        _ => ServiceError::Unavailable,
    }
}

/// Использует ли строка `hosts:` модуль nss-resolve. Нечитаемый или
/// слишком большой файл считается использующим: публикация при работающем
/// resolved безопасна, а пропуск оставил бы DNS мимо туннеля.
fn nss_hosts_use_resolve() -> bool {
    for path in NSSWITCH_PATHS {
        match read_bounded(path) {
            Ok(Some(text)) => return hosts_use_resolve(&text),
            Ok(None) => return true,
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return true,
        }
    }
    // Умолчание glibc без файла: `dns [!UNAVAIL=return] files`.
    false
}

/// `None` — файл больше лимита.
fn read_bounded(path: &str) -> std::io::Result<Option<String>> {
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut text)?;
    Ok((text.len() as u64 <= MAX_CONFIG_BYTES).then_some(text))
}

fn hosts_use_resolve(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.split('#').next().unwrap_or_default();
        let Some((database, services)) = line.split_once(':') else {
            return false;
        };
        if database.trim() != "hosts" {
            return false;
        }
        // Действия `[!UNAVAIL=return]` не названия модулей.
        let mut depth = 0_usize;
        let services = services
            .chars()
            .map(|ch| match ch {
                '[' => {
                    depth += 1;
                    ' '
                }
                ']' => {
                    depth = depth.saturating_sub(1);
                    ' '
                }
                _ if depth > 0 => ' ',
                _ => ch,
            })
            .collect::<String>();
        services
            .split_whitespace()
            .any(|service| service == "resolve")
    })
}

/// dnsmasq от NetworkManager жив: PID-файл указывает на процесс dnsmasq.
fn network_manager_dnsmasq_running() -> bool {
    let Ok(Some(pid)) = read_bounded(NETWORK_MANAGER_DNSMASQ_PID) else {
        return false;
    };
    let Ok(pid) = pid.trim().parse::<u32>() else {
        return false;
    };
    pid != 0
        && read_bounded(&format!("/proc/{pid}/comm"))
            .is_ok_and(|comm| comm.is_some_and(|comm| comm.trim_end() == "dnsmasq"))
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
        // Prepare уже проверил то же состояние; здесь отказ означает, что
        // `~.` заняли между Prepare и Apply.
        let prepared = prepare_tunnel_link_dns(ifindex, &servers, LIMIT)
            .await
            .map_err(publication_error)?;
        // Частичную запись снимает удаление TUN в cleanup сессии.
        apply_link_dns(&prepared, LIMIT)
            .await
            .map_err(|_| ServiceError::Unavailable)?;
        Ok(Self(prepared))
    }

    /// Перезапуск resolved (обновление пакета systemd) сессию не обрывает:
    /// настройки линка сверяются у нового владельца или публикуются заново.
    pub(super) async fn verify(&mut self) -> Result<(), ServiceError> {
        tokio::time::timeout(LIMIT, self.0.verify_tunnel_active())
            .await
            .map_err(unavailable)?
            .map_err(|_| ServiceError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const FILE_LAYOUTS: [ResolvConfLayout; 3] = [
        ResolvConfLayout::RegularFile,
        ResolvConfLayout::NetworkManager,
        ResolvConfLayout::Resolvconf,
    ];

    fn file(
        layout: ResolvConfLayout,
        servers: &[IpAddr],
        nss_resolve: bool,
        dnsmasq: bool,
    ) -> Result<ResolvedUse, ServiceError> {
        classify(
            layout,
            || Some(servers.to_vec()),
            || nss_resolve,
            || dnsmasq,
        )
    }

    #[test]
    fn resolved_layouts_need_dns_on_the_tunnel_link() {
        for layout in [
            ResolvConfLayout::ResolvedStub,
            ResolvConfLayout::ResolvedStaticStub,
        ] {
            assert_eq!(
                classify(
                    layout,
                    || panic!("файл resolved не читается"),
                    || panic!("stub не зависит от nsswitch"),
                    || panic!("stub не зависит от dnsmasq"),
                ),
                Ok(ResolvedUse::Required),
                "{layout:?}"
            );
        }
        assert_eq!(
            classify(
                ResolvConfLayout::ResolvedUplink,
                || panic!("файл resolved не читается"),
                || panic!("uplink не зависит от nsswitch"),
                || panic!("uplink не зависит от dnsmasq"),
            ),
            Ok(ResolvedUse::IfRunning)
        );
        for layout in FILE_LAYOUTS {
            // NetworkManager с dns=systemd-resolved пишет stub в свой файл.
            assert_eq!(
                file(layout, &[RESOLVED_STUB], false, false),
                Ok(ResolvedUse::Required)
            );
            // Неразобранный файл, в том числе смешанный `127.0.0.53` +
            // `192.168.1.1`: glibc может дойти до resolved.
            assert_eq!(
                classify(layout, || None, || false, || panic!("не проверяется")),
                Ok(ResolvedUse::IfRunning),
                "{layout:?}"
            );
            // Arch/CachyOS: обычный файл NM и `hosts: ... resolve ... dns`.
            assert_eq!(
                file(layout, &[ROUTER], true, false),
                Ok(ResolvedUse::IfRunning)
            );
            // Обычный сервер без nss-resolve: запросы идут по таблице
            // маршрутов в TUN.
            assert_eq!(file(layout, &[ROUTER], false, false), Ok(ResolvedUse::None));
            // blocky или unbound: по таблице маршрутов.
            assert_eq!(
                file(layout, &[LOOPBACK], false, false),
                Ok(ResolvedUse::None)
            );
            // dnsmasq от NetworkManager привязан к uplink.
            for nss_resolve in [false, true] {
                assert_eq!(
                    file(layout, &[LOOPBACK], nss_resolve, true),
                    Err(ServiceError::Refused(UnsupportedReason::ResolverLayout))
                );
            }
            // Без loopback-сервера dnsmasq NM в пути приложений не участвует.
            assert_eq!(file(layout, &[ROUTER], false, true), Ok(ResolvedUse::None));
        }
        for layout in [
            ResolvConfLayout::UnknownSymlink,
            ResolvConfLayout::BrokenSymlink,
            ResolvConfLayout::Missing,
            ResolvConfLayout::Other,
            ResolvConfLayout::Unreadable,
        ] {
            for (nss_resolve, expected) in
                [(false, ResolvedUse::None), (true, ResolvedUse::IfRunning)]
            {
                assert_eq!(
                    classify(
                        layout,
                        || panic!("файл не читается"),
                        || nss_resolve,
                        || panic!("не проверяется"),
                    ),
                    Ok(expected),
                    "{layout:?}"
                );
            }
        }
    }

    #[test]
    fn preflight_decides_publication_before_apply() {
        use TunnelLinkDnsPreflight::{GlobalRoute, Publish};
        for usage in [ResolvedUse::Required, ResolvedUse::IfRunning] {
            // RegularFile + nss-resolve + работающий resolved — публикация.
            assert_eq!(decide(usage, Ok(Publish)), Ok(true));
            // Глобальный `~.` с глобальными серверами: публикация не нужна.
            assert_eq!(decide(usage, Ok(GlobalRoute)), Ok(false));
            // Чужой `~.` — отказ в Prepare, до блокировки сети.
            assert_eq!(
                decide(usage, Err(ResolverError::Untrusted)),
                Err(ServiceError::Refused(UnsupportedReason::DnsPublication))
            );
            assert_eq!(
                decide(usage, Err(ResolverError::Unsupported)),
                Err(ServiceError::Refused(UnsupportedReason::ResolverLayout))
            );
            for transient in [
                ResolverError::Timeout,
                ResolverError::NetworkChanged,
                ResolverError::Malformed,
            ] {
                assert_eq!(
                    decide(usage, Err(transient)),
                    Err(ServiceError::Unavailable)
                );
            }
        }
        // nss-resolve без resolved откатывается на `dns`.
        assert_eq!(
            decide(ResolvedUse::IfRunning, Err(ResolverError::Unavailable)),
            Ok(false)
        );
        // stub без resolved: временная недоступность, не «не поддерживается».
        assert_eq!(
            decide(ResolvedUse::Required, Err(ResolverError::Unavailable)),
            Err(ServiceError::Unavailable)
        );
    }

    #[test]
    fn nsswitch_hosts_line_detects_nss_resolve() {
        // Умолчание Arch/CachyOS.
        assert!(hosts_use_resolve(
            "passwd: files systemd\nhosts: mymachines resolve [!UNAVAIL=return] files myhostname dns\n"
        ));
        // Fedora (authselect).
        assert!(hosts_use_resolve(
            "hosts:      files myhostname resolve [!UNAVAIL=return] dns\n"
        ));
        assert!(!hosts_use_resolve(
            "hosts: files mdns4_minimal [NOTFOUND=return] dns\n"
        ));
        // Закомментированная строка, другая база и текст действия.
        assert!(!hosts_use_resolve(
            "#hosts: files resolve dns\nnetworks: files resolve\nhosts: files [ resolve=return ] dns # resolve\n"
        ));
        assert!(!hosts_use_resolve("hosts: files resolved dns\n"));
    }
}
