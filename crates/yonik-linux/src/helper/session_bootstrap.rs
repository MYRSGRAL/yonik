//! Подтверждение числового адреса прокси по штатному DNS до запуска TUN.
use super::{DEADLINE, checked_route, diagnostic_result, stale, unavailable};
use crate::host::valid_proxy_ip;
use crate::{
    Cancellation, KernelRoute, LinuxLink, LinuxTopology, RouteQuery, TransportProtocol,
    attribution::broker::kernel::{Listener, tcp_server_socket},
    helper::{
        ServiceError, UnsupportedReason, memory::ByteBudget, resolver_stub::CaptureCredits,
        systemd_network_service::Daemon,
    },
    managed_network::Ownership,
    network::{RouteCapture, reread_changed_route, same_captured_kernel_route},
    resolver::{
        PlainResolverSnapshot, ResolvConfLayout, ResolverError,
        forward::{
            ForwardResponse, PolicyRrset, boottime_now, dns_question, forward_tcp, forward_udp,
            is_reserved_fake,
        },
        inspect_host_resolv_conf, read_host_resolv_conf,
        resolve1::{Resolve1TunSnapshot, read_bootstrap_resolve1_snapshot},
    },
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    num::NonZeroU32,
    os::{fd::AsFd, unix::fs::MetadataExt},
    sync::{LazyLock, atomic::AtomicBool},
    time::{Duration, Instant},
};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use yonik_engine::fake_dns::DomainName;
use yonik_nsfs::socket_namespace::bind_unconnected_private_dns_socket;

pub(super) struct BootstrapAddress {
    source: ResolverSource,
    answers: PolicyRrset,
    routes: Vec<BoundRoute>,
}

#[derive(PartialEq, Eq)]
enum ResolverSource {
    Plain(ResolvConfLayout, PlainResolverSnapshot),
    Resolved(ResolvConfLayout, Box<Resolve1TunSnapshot>),
}

const DNS_PORT: u16 = 53;
const RESOLVED_STUB: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 53), DNS_PORT);
static STUB_CAPTURE_BUDGET: LazyLock<(ByteBudget, ByteBudget, ByteBudget)> = LazyLock::new(|| {
    (
        ByteBudget::new(16),
        ByteBudget::new(4),
        ByteBudget::new(4 * 65536),
    )
});

impl BootstrapAddress {
    pub(super) async fn resolve(
        name: &DomainName,
        private: &BTreeSet<String>,
        baseline: &LinuxTopology,
        owner: Ownership,
        table: u32,
        cancel: &mut Cancellation,
    ) -> Result<Self, ServiceError> {
        // Локальное или приватное имя нельзя подтверждать штатным DNS.
        if !permits_name(name, private) {
            return Err(ServiceError::Refused(UnsupportedReason::ServerEndpoint));
        }
        // Ответ не должен прийти через туннель другого VPN (WireGuard,
        // AmneziaWG, L3 TUN): маршрут к DNS-серверу проверяет BoundRoute,
        // маршрут к каждому ответу — Prepare (`answer_route`).
        Self::resolve_with_host_dns(name, baseline, owner, table, cancel).await
    }

    async fn resolve_with_host_dns(
        name: &DomainName,
        baseline: &LinuxTopology,
        owner: Ownership,
        table: u32,
        cancel: &mut Cancellation,
    ) -> Result<Self, ServiceError> {
        let mut stop = cancel.clone();
        tokio::select! {
            biased;
            _ = stop.cancelled() => Err(ServiceError::Cancelled),
            result = tokio::time::timeout(DEADLINE, async {
                // ResolverLayout — только схема резолвера; отказ самого ответа
                // DNS классифицируется в lookup по RCODE.
                let layout = ServiceError::Refused(UnsupportedReason::ResolverLayout);
                let source = diagnostic_result("bootstrap_source", read_source(cancel).await)
                    .map_err(|error| error.or_reason(UnsupportedReason::ResolverLayout))?;
                let (answers, routes) = match &source {
                    ResolverSource::Plain(_, plain) => {
                        let &address = plain.nameservers().first().ok_or(layout)?;
                        let peer = SocketAddr::new(address, DNS_PORT);
                        if address.is_loopback() {
                            // Локальный резолвер (blocky, dnsmasq, unbound) сам
                            // выбирает upstream: запрос идёт по lo без метки и
                            // без проверки uplink. Ответы по-прежнему проходят
                            // valid_proxy_ip и проверку маршрута в Prepare.
                            require_observable_dns_path(baseline)?;
                            lookup(name, peer, plain, None, cancel).await?
                        } else {
                            if !valid_proxy_ip(address) || is_reserved_fake(address) {
                                return Err(layout);
                            }
                            let scope = RouteScope { baseline, owner, table };
                            lookup(name, peer, plain, Some(scope), cancel).await?
                        }
                    }
                    ResolverSource::Resolved(_, snapshot) => {
                        require_observable_dns_path(baseline)?;
                        let daemon = snapshot.daemon.as_ref().ok_or(layout)?;
                        (lookup_resolved(name, owner.namespace(), daemon, cancel).await?, Vec::new())
                    }
                };
                let proof = Self { source, answers, routes };
                proof.verify(cancel).await?;
                Ok(proof)
            }) => result.map_err(unavailable)?,
        }
    }

    pub(super) fn addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.answers
            .addresses()
            .iter()
            .copied()
            .filter(|&ip| valid_proxy_ip(ip))
    }

    /// Адреса DNS-серверов `resolv.conf`, к которым helper обращался по uplink.
    pub(super) fn resolver_peers(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.routes.iter().map(|route| route.peer)
    }

    pub(super) fn check_fresh(&self) -> Result<(), ServiceError> {
        if fresh(
            self.answers.valid_until(),
            self.answers.boot_valid_until(),
            Instant::now(),
            boottime_now().ok_or_else(stale)?,
        ) {
            Ok(())
        } else {
            Err(stale())
        }
    }

    pub(super) async fn verify(&self, cancel: &mut Cancellation) -> Result<(), ServiceError> {
        self.check_fresh()?;
        if read_source(cancel)
            .await
            .map_err(|error| error.or_reason(UnsupportedReason::ResolverLayout))?
            != self.source
        {
            return Err(stale());
        }
        for route in &self.routes {
            route.verify(cancel).await?;
        }
        self.check_fresh()
    }
}

fn fresh(valid_until: Instant, boot_valid_until: Duration, now: Instant, boot: Duration) -> bool {
    now < valid_until && boot < boot_valid_until
}

/// `link_type` L3-туннеля без канального заголовка (TUN, WireGuard).
const ARPHRD_NONE: u16 = 0xfffe;

/// Туннель другого VPN: ядерный WireGuard или AmneziaWG либо L3 TUN
/// (wireguard-go, amneziawg-go, OpenVPN, Tailscale). Собственного TUN Yonik
/// в снимке Prepare ещё нет. TAP (kind `tun`, Ethernet), модем (wwan) и ppp
/// туннелем другого VPN не считаются: их решает обычная проверка маршрута.
fn is_foreign_vpn_tunnel(link: &LinuxLink) -> bool {
    match link.kind.as_deref() {
        Some(b"wireguard" | b"amneziawg") => true,
        Some(b"tun") => link.link_type == ARPHRD_NONE,
        _ => false,
    }
}

fn is_foreign_vpn_link(baseline: &LinuxTopology, index: u32) -> bool {
    baseline
        .links
        .iter()
        .any(|link| link.index == index && is_foreign_vpn_tunnel(link))
}

/// Резолвер, который сам выбирает upstream (systemd-resolved, локальный
/// демон), может переслать запрос через туннель другого VPN, и helper этого
/// не видит. Поэтому при таком туннеле имя подтверждает только сервер из
/// `resolv.conf`, маршрут к которому проверен.
fn require_observable_dns_path(baseline: &LinuxTopology) -> Result<(), ServiceError> {
    if baseline.links.iter().any(is_foreign_vpn_tunnel) {
        Err(ServiceError::Refused(UnsupportedReason::VpnConflict))
    } else {
        Ok(())
    }
}

/// Линк маршрута к DNS-серверу: запрос привязывается к физическому uplink,
/// маршрут через туннель другого VPN — конфликт с ним.
fn resolver_link(baseline: &LinuxTopology, index: u32) -> Result<NonZeroU32, ServiceError> {
    let refused = ServiceError::Refused(UnsupportedReason::DnsRoute);
    if is_foreign_vpn_link(baseline, index) {
        return Err(ServiceError::Refused(UnsupportedReason::VpnConflict));
    }
    if !super::session_fake_dns::usable_resolver_link(baseline, index) {
        return Err(refused);
    }
    NonZeroU32::new(index).ok_or(refused)
}

/// Адрес прокси из DNS не уходит в туннель другого VPN: иначе имя,
/// проверенное через физическую сеть, вело бы в сеть этого VPN.
pub(super) fn answer_route(baseline: &LinuxTopology, index: u32) -> Result<(), ServiceError> {
    if is_foreign_vpn_link(baseline, index) {
        Err(ServiceError::Refused(UnsupportedReason::VpnConflict))
    } else {
        Ok(())
    }
}

fn permits_name(name: &DomainName, private: &BTreeSet<String>) -> bool {
    let name = name.as_str();
    name.contains('.')
        && std::iter::once(name)
            .chain(name.match_indices('.').map(|(index, _)| &name[index + 1..]))
            .all(|suffix| {
                !matches!(suffix, "local" | "localhost" | "home.arpa" | "onion")
                    && !private.contains(suffix)
            })
}

async fn read_source(cancel: &mut Cancellation) -> Result<ResolverSource, ServiceError> {
    let (layout, plain) = tokio::task::spawn_blocking(|| {
        let layout = inspect_host_resolv_conf();
        let plain = match layout {
            // Снимок хоста по семантике glibc: fe80::%iface и серверы сверх
            // трёх у NetworkManager не делают файл непригодным.
            ResolvConfLayout::RegularFile
            | ResolvConfLayout::NetworkManager
            | ResolvConfLayout::Resolvconf => Some(read_host_resolv_conf(layout)),
            _ => None,
        }
        .transpose()
        .map_err(host_resolv_conf_error)?;
        Ok::<_, ServiceError>((layout, plain))
    })
    .await
    .map_err(unavailable)??;
    if let Some(plain) = plain {
        if !plain.is_resolved_stub() {
            return Ok(ResolverSource::Plain(layout, plain));
        }
    } else if !matches!(
        layout,
        ResolvConfLayout::ResolvedStub
            | ResolvConfLayout::ResolvedStaticStub
            | ResolvConfLayout::ResolvedUplink
    ) {
        return Err(ServiceError::Unsupported);
    }
    let snapshot = diagnostic_result(
        "bootstrap_resolve1_snapshot",
        read_bootstrap_resolve1_snapshot(cancel, DEADLINE).await,
    )
    .map_err(resolver_error)?;
    Ok(ResolverSource::Resolved(layout, Box::new(snapshot)))
}

async fn lookup_resolved(
    name: &DomainName,
    namespace: (u64, u64),
    daemon: &Daemon,
    cancel: &mut Cancellation,
) -> Result<PolicyRrset, ServiceError> {
    let peer = SocketAddr::V4(RESOLVED_STUB);
    let mut stream = diagnostic_result("bootstrap_stub_connect", TcpStream::connect(peer).await)
        .map_err(unavailable)?;
    let SocketAddr::V4(client) = stream.local_addr().map_err(unavailable)? else {
        return Err(ServiceError::Unsupported);
    };
    if !client.ip().is_loopback() || stream.peer_addr().map_err(unavailable)? != peer {
        return Err(ServiceError::Unsupported);
    }
    let start = Instant::now();
    let first = loop {
        if let Some(socket) = capture_stub_peer(client, namespace).await? {
            check_stub_peer(socket, daemon)?;
            break socket;
        }
        if start.elapsed() >= Duration::from_millis(150) {
            return Err(ServiceError::Unavailable);
        }
        cancel.check().map_err(|_| ServiceError::Cancelled)?;
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let a = forward_tcp(&mut stream, peer, &dns_question(name, 1), DEADLINE, cancel)
        .await
        .map_err(resolver_error)?;
    let aaaa = forward_tcp(&mut stream, peer, &dns_question(name, 28), DEADLINE, cancel)
        .await
        .map_err(resolver_error)?;
    let last = capture_stub_peer(client, namespace)
        .await?
        .ok_or_else(stale)?;
    check_stub_peer(last, daemon)?;
    if (first.inode, first.cookie) != (last.inode, last.cookie) {
        return Err(stale());
    }
    answer_status(a.rcode())?;
    answer_status(aaaa.rcode())?;
    a.reject_addresses(is_reserved_fake)
        .map_err(resolver_error)?;
    aaaa.reject_addresses(is_reserved_fake)
        .map_err(resolver_error)?;
    a.policy_address_pair(&aaaa).map_err(resolver_error)
}

fn check_stub_peer(socket: Listener, daemon: &Daemon) -> Result<(), ServiceError> {
    // Стаб 127.0.0.53 обслуживает не systemd-resolved: схема резолвера не та.
    if socket.uid != daemon.uid || socket.cgroup != daemon.group.1.get() || socket.inode == 0 {
        return Err(ServiceError::Refused(UnsupportedReason::ResolverLayout));
    }
    Ok(())
}

async fn capture_stub_peer(
    client: SocketAddrV4,
    namespace: (u64, u64),
) -> Result<Option<Listener>, ServiceError> {
    let (fds, pending, bytes) = &*STUB_CAPTURE_BUDGET;
    let credits = CaptureCredits::reserve_shared(fds, pending, bytes).map_err(unavailable)?;
    let result = tokio::task::spawn_blocking(move || {
        tcp_server_socket(
            RESOLVED_STUB,
            client,
            namespace,
            Instant::now() + DEADLINE,
            &AtomicBool::new(false),
            &credits,
        )
    })
    .await
    .map_err(unavailable)?;
    // Стадия отмечается вне spawn_blocking: task_local операции там недоступен.
    diagnostic_result("bootstrap_stub_peer", result).map_err(unavailable)
}

struct BoundRoute {
    peer: IpAddr,
    kernel: KernelRoute,
    capture: RouteCapture,
    index: NonZeroU32,
}

impl BoundRoute {
    async fn capture(
        peer: SocketAddr,
        protocol: TransportProtocol,
        baseline: &LinuxTopology,
        owner: Ownership,
        table: u32,
        cancel: &mut Cancellation,
    ) -> Result<Self, ServiceError> {
        let query = RouteQuery::new(peer.ip(), 0).with_transport(protocol, None, Some(peer.port()));
        let (kernel, capture) = reread_changed_route(query, cancel, DEADLINE)
            .await
            .map_err(unavailable)?;
        let index = checked_route(&kernel, owner, table)
            .map_err(|error| error.with_reason(UnsupportedReason::DnsRoute))?;
        let index = resolver_link(baseline, index)?;
        Ok(Self {
            peer: peer.ip(),
            kernel,
            capture,
            index,
        })
    }

    fn bind(&self, socket: &impl AsFd) -> Result<(), ServiceError> {
        let namespace = std::fs::metadata("/proc/thread-self/ns/net").map_err(unavailable)?;
        if (namespace.dev(), namespace.ino())
            != (self.kernel.namespace.device, self.kernel.namespace.inode)
            || rustix::fs::fstat(socket).map_err(unavailable)?.st_uid != 0
        {
            return Err(ServiceError::Refused(UnsupportedReason::DnsRoute));
        }
        bind_unconnected_private_dns_socket(socket, self.index, 0).map_err(unavailable)
    }

    async fn verify(&self, cancel: &mut Cancellation) -> Result<(), ServiceError> {
        let (current, capture) = reread_changed_route(self.kernel.query.clone(), cancel, DEADLINE)
            .await
            .map_err(unavailable)?;
        if !same_captured_kernel_route(&self.kernel, &current, Some((self.capture, capture))) {
            return Err(stale());
        }
        Ok(())
    }
}

/// Где искать маршрут к DNS-серверу из `resolv.conf`.
#[derive(Clone, Copy)]
struct RouteScope<'a> {
    baseline: &'a LinuxTopology,
    owner: Ownership,
    table: u32,
}

/// `scope: None` — loopback-резолвер: сокет не привязывается к линку.
async fn lookup(
    name: &DomainName,
    peer: SocketAddr,
    source: &PlainResolverSnapshot,
    scope: Option<RouteScope<'_>>,
    cancel: &mut Cancellation,
) -> Result<(PolicyRrset, Vec<BoundRoute>), ServiceError> {
    let mut routes = Vec::with_capacity(2);
    for protocol in [TransportProtocol::Udp, TransportProtocol::Tcp] {
        if source.bootstrap_tcp_only() && protocol == TransportProtocol::Udp {
            continue;
        }
        let route = match scope {
            Some(scope) => Some(
                BoundRoute::capture(
                    peer,
                    protocol,
                    scope.baseline,
                    scope.owner,
                    scope.table,
                    cancel,
                )
                .await?,
            ),
            None => None,
        };
        let first = query(name, 1, peer, protocol, route.as_ref(), cancel).await?;
        if first.truncated() {
            routes.extend(route);
            continue;
        }
        let second = if source.bootstrap_ipv6_enabled() {
            Some(query(name, 28, peer, protocol, route.as_ref(), cancel).await?)
        } else {
            None
        };
        routes.extend(route);
        if second.as_ref().is_some_and(ForwardResponse::truncated) {
            continue;
        }
        answer_status(first.rcode())?;
        if let Some(second) = &second {
            answer_status(second.rcode())?;
        }
        let answers = match second {
            Some(second) => first.policy_address_pair(&second),
            None => first.policy_rrset(),
        }
        .map_err(resolver_error)?;
        return Ok((answers, routes));
    }
    Err(ServiceError::Unsupported)
}

async fn query(
    name: &DomainName,
    kind: u16,
    peer: SocketAddr,
    protocol: TransportProtocol,
    route: Option<&BoundRoute>,
    cancel: &mut Cancellation,
) -> Result<ForwardResponse, ServiceError> {
    let question = dns_question(name, kind);
    let response = match protocol {
        TransportProtocol::Udp => {
            let local = if peer.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = std::net::UdpSocket::bind(local).map_err(unavailable)?;
            if let Some(route) = route {
                route.bind(&socket)?;
            }
            socket.set_nonblocking(true).map_err(unavailable)?;
            let socket = UdpSocket::from_std(socket).map_err(unavailable)?;
            socket.connect(peer).await.map_err(unavailable)?;
            if let Some(route) = route {
                route.verify(cancel).await?;
            }
            forward_udp(&socket, peer, &question, DEADLINE, cancel).await
        }
        TransportProtocol::Tcp => {
            let socket = if peer.is_ipv4() {
                TcpSocket::new_v4()
            } else {
                TcpSocket::new_v6()
            }
            .map_err(unavailable)?;
            if let Some(route) = route {
                route.bind(&socket)?;
            }
            let mut stream = socket.connect(peer).await.map_err(unavailable)?;
            if let Some(route) = route {
                route.verify(cancel).await?;
            }
            forward_tcp(&mut stream, peer, &question, DEADLINE, cancel).await
        }
    }
    .map_err(resolver_error)?;
    response
        .reject_addresses(is_reserved_fake)
        .map_err(resolver_error)?;
    Ok(response)
}

const RCODE_NO_ERROR: u8 = 0;
const RCODE_SERVER_FAILURE: u8 = 2;
const RCODE_NAME_ERROR: u8 = 3;
const RCODE_REFUSED: u8 = 5;

/// Отделяет отказ DNS по имени сервера от формально неверного ответа:
/// policy_rrset отвергает любой ненулевой RCODE как `Untrusted`.
fn answer_status(rcode: u8) -> Result<(), ServiceError> {
    match rcode {
        RCODE_NO_ERROR => Ok(()),
        // Временный сбой апстрима: повтор может пройти.
        RCODE_SERVER_FAILURE => Err(ServiceError::Unavailable),
        RCODE_NAME_ERROR | RCODE_REFUSED => Err(ServiceError::Refused(
            UnsupportedReason::ServerNameUnresolved,
        )),
        // FORMERR, NOTIMP и прочие: резолвер не обслуживает такой вопрос.
        _ => Err(ServiceError::Unsupported),
    }
}

/// Файл хоста, который не разобран даже по правилам glibc (строка длиннее
/// предела, файл больше предела), — свойство схемы резолвера, а не временный
/// сбой helper. Мусорные строки `nameserver` разбор уже пропускает.
fn host_resolv_conf_error(error: ResolverError) -> ServiceError {
    match error {
        ResolverError::Malformed | ResolverError::Limit => {
            ServiceError::Refused(UnsupportedReason::ResolverLayout)
        }
        error => resolver_error(error),
    }
}

fn resolver_error(error: ResolverError) -> ServiceError {
    match error {
        ResolverError::Cancelled => ServiceError::Cancelled,
        ResolverError::NetworkChanged => stale(),
        ResolverError::Unsupported | ResolverError::Untrusted => ServiceError::Unsupported,
        _ => ServiceError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_expires_if_either_clock_reaches_the_deadline() {
        let now = Instant::now();
        let boot = Duration::from_secs(100);
        let expires = Duration::from_secs(20);
        let until = now + expires;
        let boot_until = boot + expires;
        assert!(fresh(until, boot_until, now, boot));
        assert!(!fresh(until, boot_until, until, boot));
        assert!(!fresh(until, boot_until, now, boot_until));
    }

    #[test]
    fn bootstrap_protects_private_suffixes_and_locally_resolved_names() {
        let private = BTreeSet::from(["corp.example".to_owned()]);
        for name in [
            "host",
            "host.local",
            "host.home.arpa",
            "corp.example",
            "a.corp.example",
        ] {
            assert!(!permits_name(&name.parse().unwrap(), &private));
        }
        for name in ["proxy.example", "a.notcorp.example"] {
            assert!(permits_name(&name.parse().unwrap(), &private));
        }
    }

    const UPLINK: u32 = 2;
    const WIREGUARD: u32 = 4;
    const MODEM: u32 = 5;

    fn host_links(with_wireguard: bool) -> LinuxTopology {
        host_links_with(with_wireguard.then_some((ARPHRD_NONE, &b"wireguard"[..])))
    }

    /// Uplink, модем и необязательный туннель с индексом `WIREGUARD`.
    fn host_links_with(tunnel: Option<(u16, &[u8])>) -> LinuxTopology {
        use super::super::{ARPHRD_ETHER, IFF_UP};
        let link = |index: u32, name: &str, link_type: u16, kind: Option<&[u8]>| crate::LinuxLink {
            index,
            link_type,
            flags: IFF_UP,
            name: name.as_bytes().to_vec(),
            alias: None,
            mtu: Some(1500),
            master: None,
            parent: None,
            kind: kind.map(Vec::from),
            operational_state: Some(6),
            unknown: vec![],
        };
        let mut links = vec![
            link(UPLINK, "wlan0", ARPHRD_ETHER, None),
            link(MODEM, "wwan0", ARPHRD_NONE, None),
        ];
        if let Some((link_type, kind)) = tunnel {
            links.push(link(WIREGUARD, "vpn0", link_type, Some(kind)));
        }
        LinuxTopology {
            namespace: crate::NetworkNamespace {
                device: 1,
                inode: 2,
            },
            links,
            addresses: vec![],
            routes: vec![],
            rules: vec![],
            nexthops: vec![],
        }
    }

    #[test]
    fn wireguard_without_route_through_it_keeps_bootstrap_available() {
        let topology = host_links(true);
        // DNS-сервер и ответ за физическим uplink: WireGuard не мешает.
        assert_eq!(
            resolver_link(&topology, UPLINK).map(NonZeroU32::get),
            Ok(UPLINK)
        );
        assert_eq!(answer_route(&topology, UPLINK), Ok(()));
        // Ответ через модем — не другой VPN, решает обычная проверка маршрута.
        assert_eq!(answer_route(&topology, MODEM), Ok(()));
        // Без WireGuard прежние источники DNS не ограничены.
        assert_eq!(require_observable_dns_path(&host_links(false)), Ok(()));
    }

    #[test]
    fn route_through_wireguard_is_a_vpn_conflict() {
        let topology = host_links(true);
        let conflict = ServiceError::Refused(UnsupportedReason::VpnConflict);
        assert_eq!(resolver_link(&topology, WIREGUARD), Err(conflict));
        assert_eq!(answer_route(&topology, WIREGUARD), Err(conflict));
        // resolved и loopback-демон сами выбирают upstream: путь не виден.
        assert_eq!(require_observable_dns_path(&topology), Err(conflict));
        // Не-Ethernet линк без WireGuard по-прежнему неверный маршрут DNS.
        assert_eq!(
            resolver_link(&topology, MODEM).map(NonZeroU32::get),
            Err(ServiceError::Refused(UnsupportedReason::DnsRoute))
        );
    }

    #[test]
    fn amneziawg_and_userspace_tunnels_are_other_vpns() {
        use super::super::ARPHRD_ETHER;
        let conflict = ServiceError::Refused(UnsupportedReason::VpnConflict);
        // Ядро AmneziaWG и wireguard-go/amneziawg-go/OpenVPN (L3 TUN).
        for tunnel in [(ARPHRD_NONE, &b"amneziawg"[..]), (ARPHRD_NONE, b"tun")] {
            let topology = host_links_with(Some(tunnel));
            assert_eq!(
                resolver_link(&topology, WIREGUARD).map(NonZeroU32::get),
                Err(conflict),
                "{tunnel:?}"
            );
            assert_eq!(
                answer_route(&topology, WIREGUARD),
                Err(conflict),
                "{tunnel:?}"
            );
            assert_eq!(require_observable_dns_path(&topology), Err(conflict));
            // Маршрут через физический uplink по-прежнему допустим.
            assert_eq!(answer_route(&topology, UPLINK), Ok(()));
            assert_eq!(answer_route(&topology, MODEM), Ok(()));
        }
        // TAP (kind tun, Ethernet) — не туннель другого VPN.
        let tap = host_links_with(Some((ARPHRD_ETHER, b"tun")));
        assert_eq!(answer_route(&tap, WIREGUARD), Ok(()));
        assert_eq!(require_observable_dns_path(&tap), Ok(()));
    }

    #[test]
    fn unparsable_host_resolv_conf_is_a_resolver_layout_refusal() {
        let layout = ServiceError::Refused(UnsupportedReason::ResolverLayout);
        for error in [ResolverError::Malformed, ResolverError::Limit] {
            assert_eq!(host_resolv_conf_error(error), layout, "{error:?}");
        }
        // Нет серверов: Unsupported уточняется до resolver_layout у вызывающего.
        assert_eq!(
            host_resolv_conf_error(ResolverError::Unsupported)
                .or_reason(UnsupportedReason::ResolverLayout),
            ServiceError::Refused(UnsupportedReason::ResolverLayout)
        );
        // Гонка с заменой файла и сбой чтения остаются прежними.
        assert_eq!(
            host_resolv_conf_error(ResolverError::NetworkChanged),
            stale()
        );
        assert_eq!(
            host_resolv_conf_error(ResolverError::PermissionDenied),
            ServiceError::Unavailable
        );
    }

    #[test]
    fn dns_rcode_is_not_reported_as_resolver_layout() {
        assert_eq!(answer_status(RCODE_NO_ERROR), Ok(()));
        assert_eq!(
            answer_status(RCODE_SERVER_FAILURE),
            Err(ServiceError::Unavailable)
        );
        for rcode in [RCODE_NAME_ERROR, RCODE_REFUSED] {
            assert_eq!(
                answer_status(rcode),
                Err(ServiceError::Refused(
                    UnsupportedReason::ServerNameUnresolved
                ))
            );
        }
        // FORMERR/NOTIMP остаются отказом без уточнения, не ResolverLayout.
        for rcode in [1, 4] {
            assert_eq!(answer_status(rcode), Err(ServiceError::Unsupported));
        }
    }
}
