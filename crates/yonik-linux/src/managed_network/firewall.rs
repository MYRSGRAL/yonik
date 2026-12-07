//! Типизированная публичная блокировка. Проверка принадлежности интерфейсов — задача адаптера.
use crate::helper::dhcp_networkd::{NETWORKD_DSCPS, dhcpcd_instance_cgroup};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::{NonZeroU16, NonZeroU32, NonZeroU64},
};

const MAX_EXCEPTIONS: usize = 128;
pub(crate) const MAX_BOUND_DIRECT: usize = MAX_EXCEPTIONS / 2;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
pub(super) const CT_DIRECTION_REPLY: u8 = 1;
const OUTPUT_CHAIN: &str = "output";
pub(super) const DHCP_RENEWAL_CHAIN: &str = "dhcp_renewal";
pub(super) const DHCP_RENEWAL_SET: &str = "dhcp_renewal_leases";
pub(super) const DHCP_CGROUP_PATH: &str = "system.slice/systemd-networkd.service";
pub(super) const NM_DHCP_CGROUP_PATH: &str = "system.slice/NetworkManager.service";
pub(super) const DHCPCD_CGROUP_PATH: &str = "system.slice/dhcpcd.service";
pub(super) const DHCPCD_ROUTE_CHAIN: &str = "dhcpcd_route";
pub(super) const DHCPCD_EGRESS_CHAIN: &str = "dhcpcd_egress";
pub(crate) const MAX_DHCP_RENEWALS: usize = 8;
pub(super) const RESOLVED_CGROUP_PATH: &str = "system.slice/systemd-resolved.service";
const MAX_RESOLVER_TLS_ENDPOINTS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    Prefix,
    Interface,
    Port,
    Mark,
    Limit,
    ConflictingPrivateRoute,
    PrivateTransport,
    LoopbackAddress,
    Gateway,
    DirectMode,
}
impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Prefix => "Нужен канонический CIDR с ненулевой длиной префикса",
            Self::Interface => "Индекс интерфейса должен быть ненулевым",
            Self::Port => "Порт должен быть ненулевым",
            Self::Mark => "Метка сокета должна быть ненулевой",
            Self::Limit => "Превышен лимит 128 исключений",
            Self::PrivateTransport => "Служебное назначение пересекает защищённую приватную сеть",
            Self::ConflictingPrivateRoute => "Один приватный префикс связан с разными VPN",
            Self::LoopbackAddress => "Нужен выделенный IPv4 loopback адрес для службы",
            Self::Gateway => "Шлюз должен быть заданного семейства и не быть специальным адресом",
            Self::DirectMode => "Точечный и публичный Direct не совмещаются",
        })
    }
}
impl std::error::Error for PolicyError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "IpPrefixDto")]
pub struct IpPrefix {
    address: IpAddr,
    length: u8,
}
impl IpPrefix {
    pub fn new(address: IpAddr, length: u8) -> Result<Self, PolicyError> {
        let canonical = match address {
            IpAddr::V4(address) if (1..=32).contains(&length) => {
                length == 32 || u32::from(address) & (u32::MAX >> length) == 0
            }
            IpAddr::V6(address) if (1..=128).contains(&length) => {
                // Сдвиг на полную ширину запрещён даже для host-префиксов.
                length == 128 || u128::from(address) & (u128::MAX >> length) == 0
            }
            _ => false,
        };
        if !canonical {
            return Err(PolicyError::Prefix);
        }
        Ok(Self { address, length })
    }
    pub(crate) fn contains(self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(prefix), IpAddr::V4(address)) => {
                u32::from(prefix) == u32::from(address) & (u32::MAX << (32 - self.length))
            }
            (IpAddr::V6(prefix), IpAddr::V6(address)) => {
                u128::from(prefix) == u128::from(address) & (u128::MAX << (128 - self.length))
            }
            _ => false,
        }
    }
    fn expression(self) -> Value {
        json!({"prefix": {"addr": self.address.to_string(), "len": self.length}})
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "PrivateRouteDto")]
pub struct PrivateRoute {
    prefix: IpPrefix,
    vpn_ifindex: Option<NonZeroU32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vpn_ifname: Option<InterfaceName>,
}
impl PrivateRoute {
    pub fn new(prefix: IpPrefix, vpn_ifindex: Option<u32>) -> Result<Self, PolicyError> {
        Ok(Self {
            prefix,
            vpn_ifindex: vpn_ifindex.map(interface).transpose()?,
            vpn_ifname: None,
        })
    }
    /// Только имя из проверенного link snapshot; само имя не доказывает владение.
    pub fn bound(
        prefix: IpPrefix,
        ifindex: u32,
        verified_ifname: &str,
    ) -> Result<Self, PolicyError> {
        Ok(Self {
            prefix,
            vpn_ifindex: Some(interface(ifindex)?),
            vpn_ifname: Some(InterfaceName::try_from(verified_ifname.to_owned())?),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
struct InterfaceName([u8; 16]);
impl TryFrom<String> for InterfaceName {
    type Error = PolicyError;
    fn try_from(name: String) -> Result<Self, Self::Error> {
        if name.is_empty()
            || name.len() > 15
            || matches!(name.as_str(), "." | "..")
            || name
                .bytes()
                .any(|b| b == 0 || b == b'/' || b == b':' || b.is_ascii_whitespace())
        {
            return Err(PolicyError::Interface);
        }
        let mut bytes = [0; 16];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        Ok(Self(bytes))
    }
}
impl From<InterfaceName> for String {
    fn from(name: InterfaceName) -> String {
        let end = name.0.iter().position(|b| *b == 0).unwrap_or(16);
        // Конструктор принимает только UTF-8 строку и не изменяет её байты.
        String::from_utf8(name.0[..end].to_vec()).expect("Проверенное имя link")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "LanExceptionDto")]
pub struct LanException {
    prefix: IpPrefix,
    ifindex: NonZeroU32,
}
impl LanException {
    pub fn new(prefix: IpPrefix, ifindex: u32) -> Result<Self, PolicyError> {
        Ok(Self {
            prefix,
            ifindex: interface(ifindex)?,
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TransportProtocol {
    #[default]
    Tcp,
    Udp,
}
impl TransportProtocol {
    fn is_tcp(&self) -> bool {
        *self == Self::Tcp
    }

    fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "BoundTransportDto")]
pub struct BoundTransport {
    destination: IpAddr,
    protocol: TransportProtocol,
    port: NonZeroU16,
    ifindex: NonZeroU32,
    uid: u32,
    mark: NonZeroU32,
}

/// Выход worker через проверенный физический интерфейс к заданной сети.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "BoundDirectDto")]
pub(crate) struct BoundDirect {
    prefix: IpPrefix,
    gateway: IpAddr,
    ifindex: NonZeroU32,
    ifname: InterfaceName,
    uid: NonZeroU32,
    mark: NonZeroU32,
}
impl BoundDirect {
    pub(crate) fn new(
        prefix: IpPrefix,
        ifindex: u32,
        ifname: &str,
        uid: u32,
        mark: u32,
        gateway: IpAddr,
    ) -> Result<Self, PolicyError> {
        if prefix.address.is_ipv4() != gateway.is_ipv4()
            || gateway.is_unspecified()
            || gateway.is_loopback()
            || gateway.is_multicast()
        {
            return Err(PolicyError::Gateway);
        }
        if ifname.ends_with('*') {
            return Err(PolicyError::Interface);
        }
        Ok(Self {
            prefix,
            gateway,
            ifindex: interface(ifindex)?,
            ifname: InterfaceName::try_from(ifname.to_owned())?,
            uid: interface(uid)?,
            mark: NonZeroU32::new(mark).ok_or(PolicyError::Mark)?,
        })
    }
}
/// Не публичные назначения: локальные, приватные, CGNAT, link-local,
/// документационные, benchmark (включая fake-пулы), multicast и reserved.
/// Публичный Direct worker сбрасывает их раньше разрешения на любой адрес.
const NON_PUBLIC_PREFIXES: [IpPrefix; 25] = [
    v4_prefix([0, 0, 0, 0], 8),
    v4_prefix([10, 0, 0, 0], 8),
    v4_prefix([100, 64, 0, 0], 10),
    v4_prefix([127, 0, 0, 0], 8),
    v4_prefix([169, 254, 0, 0], 16),
    v4_prefix([172, 16, 0, 0], 12),
    v4_prefix([192, 0, 0, 0], 24),
    v4_prefix([192, 0, 2, 0], 24),
    v4_prefix([192, 168, 0, 0], 16),
    v4_prefix([198, 18, 0, 0], 15),
    v4_prefix([198, 51, 100, 0], 24),
    v4_prefix([203, 0, 113, 0], 24),
    // Multicast 224/4, reserved 240/4 и limited broadcast.
    v4_prefix([224, 0, 0, 0], 3),
    // NAT64 и 6to4 встраивают IPv4, в том числе приватный: транслятор на
    // CPE мог бы вывести worker в LAN. На IPv6-only сети с NAT64 Direct к
    // IPv4-сайтам поэтому не работает (fail-closed).
    v6_prefix([0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96),
    v6_prefix([0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48),
    v6_prefix([0x2002, 0, 0, 0, 0, 0, 0, 0], 16),
    v6_prefix([0x100, 0, 0, 0, 0, 0, 0, 0], 64),
    // IETF protocol assignments, включая Teredo и benchmark 2001:2::/48.
    v6_prefix([0x2001, 0, 0, 0, 0, 0, 0, 0], 23),
    v6_prefix([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32),
    v6_prefix([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20),
    v6_prefix([0x5f00, 0, 0, 0, 0, 0, 0, 0], 16),
    v6_prefix([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),
    v6_prefix([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
    v6_prefix([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10),
    v6_prefix([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),
];
/// DNS и DoT worker к произвольному resolver закрыты: DNS ядра идёт только
/// через явно разрешённые bootstrap/relay/DoT назначения.
const PUBLIC_DIRECT_DENIED_PORTS: [u16; 2] = [53, 853];
/// Исключение LAN не открывает DNS и DoT мимо TUN: запрос к роутеру ушёл бы
/// провайдеру в обход перехвата. Порт 53 к LAN возвращают в TUN правила RPDB
/// сессии; всё, что всё же идёт в LAN (сокет привязан к uplink, DoT), сбрасывается.
const LAN_DENIED_DNS_PORTS: [u16; 2] = [53, 853];
const LAN_DNS_GUARD_RULES: usize = LAN_DENIED_DNS_PORTS.len() * 2;

const fn v4_prefix(octets: [u8; 4], length: u8) -> IpPrefix {
    IpPrefix {
        address: IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3])),
        length,
    }
}
const fn v6_prefix(segments: [u16; 8], length: u8) -> IpPrefix {
    IpPrefix {
        address: IpAddr::V6(std::net::Ipv6Addr::new(
            segments[0],
            segments[1],
            segments[2],
            segments[3],
            segments[4],
            segments[5],
            segments[6],
            segments[7],
        )),
        length,
    }
}

/// Физический выход публичного Direct: uplink и шлюз его маршрута по умолчанию.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "DirectExitDto")]
pub(crate) struct DirectExit {
    gateway: IpAddr,
    ifindex: NonZeroU32,
    ifname: InterfaceName,
}
impl DirectExit {
    pub(crate) fn new(ifindex: u32, ifname: &str, gateway: IpAddr) -> Result<Self, PolicyError> {
        if gateway.is_unspecified() || gateway.is_loopback() || gateway.is_multicast() {
            return Err(PolicyError::Gateway);
        }
        if ifname.ends_with('*') {
            return Err(PolicyError::Interface);
        }
        Ok(Self {
            gateway,
            ifindex: interface(ifindex)?,
            ifname: InterfaceName::try_from(ifname.to_owned())?,
        })
    }
}

/// Публичный Direct worker: любой глобальный адрес, но только через шлюз
/// uplink, только сокетами worker (uid и метка) и без DNS/DoT. Применяется,
/// когда Direct ведёт к адресам, неизвестным заранее (правило по имени), или
/// явных префиксов больше, чем вмещает точечный `BoundDirect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PublicDirectDto")]
pub(crate) struct PublicDirect {
    uid: NonZeroU32,
    mark: NonZeroU32,
    exits: Vec<DirectExit>,
    /// Дополнительные закрытые префиксы сессии (WireGuard, приватные сети
    /// политики), не покрытые `NON_PUBLIC_PREFIXES`.
    protected: Vec<IpPrefix>,
}
impl PublicDirect {
    pub(crate) fn new(
        uid: u32,
        mark: u32,
        mut exits: Vec<DirectExit>,
        protected: impl IntoIterator<Item = IpPrefix>,
    ) -> Result<Self, PolicyError> {
        if exits.is_empty() || exits.len() > MAX_BOUND_DIRECT {
            return Err(PolicyError::Limit);
        }
        exits.sort_unstable();
        exits.dedup();
        let candidates: std::collections::BTreeSet<_> = protected.into_iter().collect();
        // Канонический список не зависит от порядка и вложенных префиксов.
        let protected: Vec<_> = candidates
            .iter()
            .copied()
            .filter(|prefix| {
                !NON_PUBLIC_PREFIXES
                    .iter()
                    .chain(candidates.iter().filter(|other| *other != prefix))
                    .any(|cover| cover.length <= prefix.length && cover.contains(prefix.address))
            })
            .collect();
        let public = Self {
            uid: interface(uid)?,
            mark: NonZeroU32::new(mark).ok_or(PolicyError::Mark)?,
            exits,
            protected,
        };
        if public.rule_count() > MAX_BOUND_DIRECT {
            return Err(PolicyError::Limit);
        }
        Ok(public)
    }

    fn has_family(&self, ipv4: bool) -> bool {
        self.exits.iter().any(|exit| exit.gateway.is_ipv4() == ipv4)
    }

    /// Закрытые префиксы только для семейств, у которых есть выход.
    fn denied_prefixes(&self) -> impl Iterator<Item = IpPrefix> + '_ {
        NON_PUBLIC_PREFIXES
            .iter()
            .chain(&self.protected)
            .copied()
            .filter(|prefix| self.has_family(prefix.address.is_ipv4()))
    }

    fn rule_count(&self) -> usize {
        self.denied_prefixes().count() + PUBLIC_DIRECT_DENIED_PORTS.len() * 2 + self.exits.len() * 2
    }

    fn commands(&self, table: &str, commands: &mut Vec<Value>) {
        let owner = [
            meta("skuid", json!(self.uid.get())),
            meta("mark", json!(self.mark.get())),
        ];
        // Порядок важен: drop не публичных назначений и DNS стоит раньше
        // разрешения на любой адрес через шлюз.
        for prefix in self.denied_prefixes() {
            let mut expr = vec![destination(prefix.address, prefix.expression())];
            expr.extend(owner.iter().cloned());
            expr.push(json!({"drop": null}));
            commands.push(rule(table, expr));
        }
        for protocol in [TransportProtocol::Tcp, TransportProtocol::Udp] {
            let name = protocol.name();
            for port in PUBLIC_DIRECT_DENIED_PORTS {
                let mut expr = vec![
                    meta("l4proto", json!(name)),
                    compare(
                        json!({"payload": {"protocol": name, "field": "dport"}}),
                        json!(port),
                    ),
                ];
                expr.extend(owner.iter().cloned());
                expr.push(json!({"drop": null}));
                commands.push(rule(table, expr));
            }
        }
        for exit in &self.exits {
            // Номер протокола, как у `BoundDirect`: так его выводит `nft -n -j list`.
            for protocol in [IPPROTO_TCP, IPPROTO_UDP] {
                let mut expr = vec![
                    destination_not_equal(exit.gateway, exit.gateway),
                    compare(
                        json!({"rt":{"key":"nexthop","family":if exit.gateway.is_ipv4() {"ip"} else {"ip6"}}}),
                        json!(exit.gateway.to_string()),
                    ),
                    meta("oif", json!(exit.ifindex.get())),
                    meta("oifname", json!(String::from(exit.ifname))),
                    meta("l4proto", json!(protocol)),
                ];
                expr.extend(owner.iter().cloned());
                expr.push(json!({"accept": null}));
                commands.push(rule(table, expr));
            }
        }
    }
}

impl BoundTransport {
    pub fn new(
        destination: IpAddr,
        protocol: TransportProtocol,
        port: u16,
        ifindex: u32,
        uid: u32,
        mark: u32,
    ) -> Result<Self, PolicyError> {
        Ok(Self {
            destination,
            protocol,
            port: NonZeroU16::new(port).ok_or(PolicyError::Port)?,
            ifindex: interface(ifindex)?,
            uid,
            mark: NonZeroU32::new(mark).ok_or(PolicyError::Mark)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DhcpRule {
    ifindex: NonZeroU32,
    ifname: InterfaceName,
    address: Ipv4Addr,
    server: Ipv4Addr,
    uid: u32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    network_manager: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    dhcpcd: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    dhcpcd_instance: bool,
    cgroup_id: NonZeroU64,
    dscp: u8,
    mark: u32,
    namespace_device: u64,
    namespace_inode: NonZeroU64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    additional_dscps: Option<NonZeroU64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DhcpcdRoute {
    source: Ipv4Addr,
    mark: NonZeroU32,
}

impl DhcpcdRoute {
    pub(crate) fn new(source: Ipv4Addr, mark: u32) -> Result<Self, PolicyError> {
        if !matches!(source.octets(), [198, 18 | 19, _, 1]) {
            return Err(PolicyError::Interface);
        }
        Ok(Self {
            source,
            mark: NonZeroU32::new(mark).ok_or(PolicyError::Mark)?,
        })
    }
}

pub(super) struct DhcpRenewalKey {
    pub(super) address: Ipv4Addr,
    pub(super) server: Ipv4Addr,
    pub(super) ifindex: NonZeroU32,
    pub(super) ifname: String,
}

impl DhcpRule {
    fn from_lease(
        lease: &crate::helper::dhcp_networkd::DhcpNetworkdLease,
    ) -> Result<Self, PolicyError> {
        let path = lease.path().ok_or(PolicyError::Interface)?;
        let mask = NonZeroU64::new(path.route_dscps).ok_or(PolicyError::Interface)?;
        Ok(Self {
            ifindex: interface(path.interface)?,
            ifname: InterfaceName::try_from(path.ifname.to_owned())?,
            address: path.address,
            server: path.server,
            uid: path.uid,
            network_manager: path.network_manager,
            dhcpcd: path.dhcpcd,
            dhcpcd_instance: path.dhcpcd_instance,
            cgroup_id: path.cgroup_id,
            dscp: mask.trailing_zeros() as u8,
            mark: path.route_mark,
            namespace_device: path.namespace.device,
            namespace_inode: NonZeroU64::new(path.namespace.inode).ok_or(PolicyError::Interface)?,
            additional_dscps: NonZeroU64::new(mask.get() & (mask.get() - 1)),
        })
    }

    fn dscp_mask(&self) -> u64 {
        (1 << self.dscp) | self.additional_dscps.map_or(0, NonZeroU64::get)
    }

    fn cgroup_path(&self) -> Cow<'static, str> {
        if self.dhcpcd_instance {
            return Cow::Owned(
                dhcpcd_instance_cgroup(&String::from(self.ifname))
                    .expect("Имя экземпляра проверено при построении политики"),
            );
        }
        Cow::Borrowed(if self.network_manager {
            NM_DHCP_CGROUP_PATH
        } else if self.dhcpcd {
            DHCPCD_CGROUP_PATH
        } else {
            DHCP_CGROUP_PATH
        })
    }

    fn cgroup_selector(&self) -> Value {
        compare(
            json!({"socket":{"key":"cgroupv2","level":self.cgroup_level()}}),
            json!(self.cgroup_path()),
        )
    }

    fn cgroup_level(&self) -> u8 {
        if self.dhcpcd_instance { 3 } else { 2 }
    }

    fn requires_root(&self) -> bool {
        self.network_manager || self.dhcpcd
    }

    fn command(&self, table: &str, dscp: u8) -> Value {
        let payload = |protocol, field| json!({"payload":{"protocol":protocol,"field":field}});
        let addresses_and_link = json!({"concat":[
            payload("ip", "saddr"), payload("ip", "daddr"),
            {"meta":{"key":"oif"}}, {"meta":{"key":"oifname"}}
        ]});
        rule_in(
            table,
            DHCP_RENEWAL_CHAIN,
            vec![
                compare(payload("ip", "saddr"), json!(self.address)),
                compare(payload("ip", "daddr"), json!(self.server)),
                meta("oif", json!(self.ifindex.get())),
                meta("oifname", json!(String::from(self.ifname))),
                meta("skuid", json!(self.uid)),
                compare(payload("udp", "sport"), json!(68)),
                compare(payload("udp", "dport"), json!(67)),
                compare(payload("ip", "dscp"), json!(dscp)),
                meta("mark", json!(self.mark)),
                self.cgroup_selector(),
                compare(addresses_and_link, json!(format!("@{DHCP_RENEWAL_SET}"))),
                json!({"accept":null}),
            ],
        )
    }

    fn route_command(&self, table: &str, tun: NonZeroU32, route: DhcpcdRoute) -> Value {
        let payload = |protocol, field| json!({"payload":{"protocol":protocol,"field":field}});
        // ciaddr находится в BOOTP payload после 8 байт UDP и 12 байт BOOTP.
        // У dhcpcd один raw-сокет на службу, поэтому адрес из заголовка IP
        // после первого поиска маршрута не позволяет различить лизинги.
        rule_in(
            table,
            DHCPCD_ROUTE_CHAIN,
            vec![
                meta("nfproto", json!("ipv4")),
                meta("oif", json!(tun.get())),
                compare(payload("ip", "saddr"), json!(route.source)),
                compare(payload("ip", "daddr"), json!(self.server)),
                meta("skuid", json!(self.uid)),
                compare(payload("udp", "sport"), json!(68)),
                compare(payload("udp", "dport"), json!(67)),
                compare(
                    json!({"payload":{"base":"th","offset":160,"len":32}}),
                    json!(u32::from(self.address)),
                ),
                compare(payload("ip", "dscp"), json!(self.dscp)),
                meta("mark", json!(self.mark)),
                self.cgroup_selector(),
                compare(
                    json!({"concat":[self.address,payload("ip","daddr"),self.ifindex,self.ifname]}),
                    json!(format!("@{DHCP_RENEWAL_SET}")),
                ),
                json!({"mangle":{"key":payload("ip","saddr"),"value":self.address}}),
                json!({"mangle":{"key":{"meta":{"key":"mark"}},"value":route.mark}}),
            ],
        )
    }

    fn egress_commands(&self, table: &str, route: DhcpcdRoute) -> [Value; 2] {
        let payload = |protocol, field| json!({"payload":{"protocol":protocol,"field":field}});
        let mut drop = vec![
            meta("nfproto", json!("ipv4")),
            compare(payload("ip", "saddr"), json!(self.address)),
            compare(payload("ip", "daddr"), json!(self.server)),
            compare(payload("udp", "sport"), json!(68)),
            compare(payload("udp", "dport"), json!(67)),
            meta("mark", json!(route.mark)),
        ];
        let mut accept = drop.clone();
        accept.extend([
            compare(payload("ip", "dscp"), json!(self.dscp)),
            meta("oif", json!(self.ifindex.get())),
            meta("oifname", json!(String::from(self.ifname))),
            compare(
                json!({"concat":[payload("ip","saddr"),payload("ip","daddr"),{"meta":{"key":"oif"}},{"meta":{"key":"oifname"}}]}),
                json!(format!("@{DHCP_RENEWAL_SET}")),
            ),
            json!({"accept":null}),
        ]);
        drop.push(json!({"drop":null}));
        [
            rule_in(table, DHCPCD_EGRESS_CHAIN, accept),
            rule_in(table, DHCPCD_EGRESS_CHAIN, drop),
        ]
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DhcpRulesDto {
    Single(DhcpRule),
    Multiple(Vec<DhcpRule>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DhcpRules(Vec<DhcpRule>);

impl Serialize for DhcpRules {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0.as_slice() {
            [rule] => rule.serialize(serializer),
            rules => rules.serialize(serializer),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PublicBlockPolicyDto")]
pub struct PublicBlockPolicy {
    loopback_ifindex: NonZeroU32,
    tun_ifindex: Option<NonZeroU32>,
    private_routes: Vec<PrivateRoute>,
    lan: Vec<LanException>,
    transport: Vec<BoundTransport>,
    bootstrap_dns: Vec<BoundTransport>,
    // Срез вместо Vec компенсирует место `public_direct` в PublicPolicyPhase.
    #[serde(default, skip_serializing_if = "<[BoundDirect]>::is_empty")]
    bound_direct: Box<[BoundDirect]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_direct: Option<Box<PublicDirect>>,
    link_control: Vec<NonZeroU32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    isolated_loopback: Option<IsolatedLoopback>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    dhcp_renewal_anchor: bool,
    #[serde(rename = "dhcp_renewal_rule", skip_serializing_if = "Option::is_none")]
    dhcp_renewal_rules: Option<Box<DhcpRules>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dhcpcd_route: Option<DhcpcdRoute>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resolver_tls: Option<Box<ResolverTls>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resolver_relay: Option<Box<ResolverRelay>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResolverRelay {
    uid: NonZeroU32,
    peers: Vec<SocketAddr>,
}

impl ResolverRelay {
    pub(crate) fn new(uid: u32, mut peers: Vec<SocketAddr>) -> Result<Self, PolicyError> {
        if peers.is_empty() || peers.len() > MAX_RESOLVER_TLS_ENDPOINTS {
            return Err(PolicyError::Limit);
        }
        if uid == u32::MAX || peers.iter().any(|peer| {
            peer.port() == 0
                || peer.ip().is_loopback()
                || peer.ip().is_unspecified()
                || peer.ip().is_multicast()
                || matches!(peer, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0)
        }) {
            return Err(PolicyError::Interface);
        }
        peers.sort_unstable();
        peers.dedup();
        Ok(Self {
            uid: interface(uid)?,
            peers,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResolverTls {
    uid: NonZeroU32,
    cgroup_id: NonZeroU64,
    namespace_device: u64,
    namespace_inode: NonZeroU64,
    endpoints: Vec<ResolverTlsEndpoint>,
}

impl ResolverTls {
    pub(crate) fn new(
        uid: u32,
        cgroup_id: NonZeroU64,
        (namespace_device, namespace_inode): (u64, u64),
        endpoints: impl IntoIterator<Item = (SocketAddr, crate::TransportProtocol, u32, String)>,
    ) -> Result<Self, PolicyError> {
        Ok(Self {
            uid: interface(uid)?,
            cgroup_id,
            namespace_device,
            namespace_inode: NonZeroU64::new(namespace_inode).ok_or(PolicyError::Interface)?,
            endpoints: endpoints
                .into_iter()
                .map(|(peer, protocol, ifindex, ifname)| {
                    Ok(ResolverTlsEndpoint {
                        peer,
                        protocol: match protocol {
                            crate::TransportProtocol::Tcp => TransportProtocol::Tcp,
                            crate::TransportProtocol::Udp => TransportProtocol::Udp,
                        },
                        ifindex: interface(ifindex)?,
                        ifname: InterfaceName::try_from(ifname)?,
                    })
                })
                .collect::<Result<_, PolicyError>>()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolverTlsEndpoint {
    peer: SocketAddr,
    ifindex: NonZeroU32,
    ifname: InterfaceName,
    #[serde(default, skip_serializing_if = "TransportProtocol::is_tcp")]
    protocol: TransportProtocol,
}

impl ResolverTlsEndpoint {
    fn selectors(self) -> Vec<Value> {
        let ip = self.peer.ip();
        let protocol = self.protocol.name();
        vec![
            destination(ip, json!(ip.to_string())),
            meta("oif", json!(self.ifindex.get())),
            meta("oifname", json!(String::from(self.ifname))),
            meta("l4proto", json!(protocol)),
            compare(
                json!({"payload":{"protocol":protocol,"field":"dport"}}),
                json!(self.peer.port()),
            ),
        ]
    }
}

/// Выделенный 127/8 адрес, доступный через loopback helper UID 0 и одному worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "IsolatedLoopbackDto")]
pub struct IsolatedLoopback {
    address: std::net::Ipv4Addr,
    worker_uid: NonZeroU32,
}

impl IsolatedLoopback {
    fn new(address: std::net::Ipv4Addr, worker_uid: u32) -> Result<Self, PolicyError> {
        if !address.is_loopback()
            || address == std::net::Ipv4Addr::LOCALHOST
            || address == std::net::Ipv4Addr::new(127, 255, 255, 255)
        {
            return Err(PolicyError::LoopbackAddress);
        }
        Ok(Self {
            address,
            worker_uid: interface(worker_uid)?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IsolatedLoopbackDto {
    address: std::net::Ipv4Addr,
    worker_uid: u32,
}

impl TryFrom<IsolatedLoopbackDto> for IsolatedLoopback {
    type Error = PolicyError;

    fn try_from(value: IsolatedLoopbackDto) -> Result<Self, Self::Error> {
        Self::new(value.address, value.worker_uid)
    }
}

impl PublicBlockPolicy {
    fn exception_count(&self) -> usize {
        self.private_routes.len()
            + self.lan.len()
            + if self.lan.is_empty() {
                0
            } else {
                LAN_DNS_GUARD_RULES
            }
            + self.transport.len()
            + self.bootstrap_dns.len()
            + self.link_control.len() * 3
            + self.isolated_loopback.map_or(0, |_| 6)
            + self.bound_direct.len() * 2
            + self
                .public_direct
                .as_ref()
                .map_or(0, |public| public.rule_count())
            + self
                .resolver_tls
                .as_ref()
                .map_or(0, |tls| tls.endpoints.len() * 2)
            + self
                .resolver_relay
                .as_ref()
                .map_or(0, |relay| relay.peers.len() * 2 + 2)
            + usize::from(self.dhcp_renewal_anchor)
            + self
                .dhcp_rules()
                .iter()
                .map(|rule| rule.dscp_mask().count_ones() as usize)
                .sum::<usize>()
            + self.dhcpcd_route.map_or(0, |_| {
                self.dhcp_rules().iter().filter(|rule| rule.dhcpcd).count() * 3
            })
    }

    pub(crate) fn with_bound_direct(
        mut self,
        mut entries: Vec<BoundDirect>,
    ) -> Result<Self, PolicyError> {
        if entries.len() > MAX_BOUND_DIRECT {
            return Err(PolicyError::Limit);
        }
        if !entries.is_empty() && self.tun_ifindex.is_none() {
            return Err(PolicyError::Interface);
        }
        if !entries.is_empty() && self.public_direct.is_some() {
            return Err(PolicyError::DirectMode);
        }
        let loopback = InterfaceName::try_from("lo".to_owned())?;
        if entries.iter().any(|entry| {
            entry.ifindex == self.loopback_ifindex
                || entry.ifname == loopback
                || self.tun_ifindex == Some(entry.ifindex)
        }) {
            return Err(PolicyError::Interface);
        }
        if entries.iter().any(|entry| {
            self.private_routes
                .iter()
                .any(|route| prefixes_overlap(entry.prefix, route.prefix))
        }) {
            return Err(PolicyError::PrivateTransport);
        }
        let used = self.exception_count() - self.bound_direct.len() * 2 + entries.len() * 2;
        if used > MAX_EXCEPTIONS {
            return Err(PolicyError::Limit);
        }
        entries.sort_unstable();
        entries.dedup();
        self.bound_direct = entries.into_boxed_slice();
        Ok(self)
    }

    /// Публичный Direct заменяет точечные префиксы. Пересечение с приватными
    /// маршрутами не проверяется: их drop стоит раньше в цепочке, а сам режим
    /// дополнительно сбрасывает не публичные назначения worker.
    pub(crate) fn with_public_direct(
        mut self,
        public: Option<PublicDirect>,
    ) -> Result<Self, PolicyError> {
        let Some(public) = public else {
            self.public_direct = None;
            return Ok(self);
        };
        if self.tun_ifindex.is_none() {
            return Err(PolicyError::Interface);
        }
        if !self.bound_direct.is_empty() {
            return Err(PolicyError::DirectMode);
        }
        let loopback = InterfaceName::try_from("lo".to_owned())?;
        if public.exits.iter().any(|exit| {
            exit.ifindex == self.loopback_ifindex
                || exit.ifname == loopback
                || self.tun_ifindex == Some(exit.ifindex)
        }) {
            return Err(PolicyError::Interface);
        }
        let used = self.exception_count()
            - self
                .public_direct
                .as_ref()
                .map_or(0, |current| current.rule_count())
            + public.rule_count();
        if used > MAX_EXCEPTIONS {
            return Err(PolicyError::Limit);
        }
        self.public_direct = Some(Box::new(public));
        Ok(self)
    }

    pub(crate) fn permits_lan_endpoint(&self, destination: IpAddr, ifindex: u32) -> bool {
        self.lan
            .iter()
            .any(|entry| entry.ifindex.get() == ifindex && entry.prefix.contains(destination))
    }
    /// Замена сохраняет все прежние ограничения и общий предел исключений.
    pub(crate) fn with_additional_transport(
        &self,
        extra: &[BoundTransport],
    ) -> Result<Self, PolicyError> {
        let used = self.exception_count();
        if extra.len() > MAX_EXCEPTIONS.saturating_sub(used) {
            return Err(PolicyError::Limit);
        }
        let mut transport = self.transport.clone();
        transport.extend_from_slice(extra);
        Self::new(
            self.loopback_ifindex.get(),
            self.tun_ifindex.map(NonZeroU32::get),
            self.private_routes.clone(),
            self.lan.clone(),
            transport,
            self.bootstrap_dns.clone(),
        )?
        .with_link_control(self.link_control.iter().map(|i| i.get()).collect())?
        .with_isolated_loopback_config(self.isolated_loopback)?
        .with_bound_direct(self.bound_direct.to_vec())?
        .with_public_direct(self.public_direct.as_deref().cloned())?
        .with_dhcp_renewal_anchor(self.dhcp_renewal_anchor)?
        .with_dhcp_rule_config(self.dhcp_rules().to_vec())?
        .with_dhcpcd_route(self.dhcpcd_route)?
        .with_resolver_tls(self.resolver_tls.as_deref().cloned())?
        .with_resolver_relay(self.resolver_relay.as_deref().cloned())
    }
    pub fn new(
        loopback_ifindex: u32,
        tun_ifindex: Option<u32>,
        mut private_routes: Vec<PrivateRoute>,
        mut lan: Vec<LanException>,
        mut transport: Vec<BoundTransport>,
        mut bootstrap_dns: Vec<BoundTransport>,
    ) -> Result<Self, PolicyError> {
        // Проверяем до dedup: дубликаты не обходят ограничение входных данных.
        let lan_guard = if lan.is_empty() {
            0
        } else {
            LAN_DNS_GUARD_RULES
        };
        if private_routes
            .len()
            .saturating_add(lan.len())
            .saturating_add(lan_guard)
            .saturating_add(transport.len())
            .saturating_add(bootstrap_dns.len())
            > MAX_EXCEPTIONS
        {
            return Err(PolicyError::Limit);
        }
        if transport.iter().chain(&bootstrap_dns).any(|endpoint| {
            private_routes
                .iter()
                .any(|route| route.prefix.contains(endpoint.destination))
        }) {
            return Err(PolicyError::PrivateTransport);
        }
        private_routes.sort_unstable();
        if private_routes.windows(2).any(|pair| {
            pair[0].prefix == pair[1].prefix
                && (pair[0].vpn_ifindex != pair[1].vpn_ifindex
                    || pair[0].vpn_ifname != pair[1].vpn_ifname)
        }) {
            return Err(PolicyError::ConflictingPrivateRoute);
        }
        private_routes.dedup();
        // Более специфичная приватная сеть определяет свой VPN раньше широкой.
        private_routes
            .sort_unstable_by_key(|route| (std::cmp::Reverse(route.prefix.length), *route));
        lan.sort_unstable();
        lan.dedup();
        transport.sort_unstable();
        transport.dedup();
        bootstrap_dns.sort_unstable();
        bootstrap_dns.dedup();
        Ok(Self {
            loopback_ifindex: interface(loopback_ifindex)?,
            tun_ifindex: tun_ifindex.map(interface).transpose()?,
            private_routes,
            lan,
            transport,
            bootstrap_dns,
            bound_direct: Box::default(),
            public_direct: None,
            link_control: Vec::new(),
            isolated_loopback: None,
            dhcp_renewal_anchor: false,
            dhcp_renewal_rules: None,
            dhcpcd_route: None,
            resolver_tls: None,
            resolver_relay: None,
        })
    }

    /// Разрешает только служебные IPv6 RS/NS/NA с hoplimit=255 и code=0
    /// на явно выбранных интерфейсах; это не широкое разрешение ICMPv6.
    pub fn with_link_control(mut self, interfaces: Vec<u32>) -> Result<Self, PolicyError> {
        let used = self.exception_count() - self.link_control.len() * 3;
        if interfaces.len() > MAX_EXCEPTIONS.saturating_sub(used) / 3 {
            return Err(PolicyError::Limit);
        }
        self.link_control = interfaces
            .into_iter()
            .map(interface)
            .collect::<Result<_, _>>()?;
        self.link_control.sort_unstable();
        self.link_control.dedup();
        Ok(self)
    }

    /// Разрешает выделенный loopback адрес только helper и системному worker.
    pub fn with_isolated_loopback(
        self,
        address: std::net::Ipv4Addr,
        worker_uid: u32,
    ) -> Result<Self, PolicyError> {
        self.with_isolated_loopback_config(Some(IsolatedLoopback::new(address, worker_uid)?))
    }

    fn with_isolated_loopback_config(
        mut self,
        guard: Option<IsolatedLoopback>,
    ) -> Result<Self, PolicyError> {
        let used = self.exception_count() - self.isolated_loopback.map_or(0, |_| 6);
        if guard.is_some() && used.saturating_add(6) > MAX_EXCEPTIONS {
            return Err(PolicyError::Limit);
        }
        self.isolated_loopback = guard;
        Ok(self)
    }

    /// Резервирует пустую цепочку продления DHCP в активной политике TUN.
    pub(crate) fn with_dhcp_renewal_anchor(mut self, enabled: bool) -> Result<Self, PolicyError> {
        if (enabled && self.tun_ifindex.is_none())
            || (!enabled && self.dhcp_renewal_rules.is_some())
        {
            return Err(PolicyError::Interface);
        }
        self.dhcp_renewal_anchor = enabled;
        if self.exception_count() > MAX_EXCEPTIONS {
            return Err(PolicyError::Limit);
        }
        Ok(self)
    }

    pub(super) fn has_dhcp_renewal_anchor(&self) -> bool {
        self.dhcp_renewal_anchor
    }

    pub(crate) fn with_dhcpcd_route(
        mut self,
        route: Option<DhcpcdRoute>,
    ) -> Result<Self, PolicyError> {
        self.dhcpcd_route = route;
        if let Some(route) = route {
            DhcpcdRoute::new(route.source, route.mark.get())?;
            let mut tuples = std::collections::BTreeSet::new();
            for rule in self.dhcp_rules().iter().filter(|rule| rule.dhcpcd) {
                if rule.address == route.source
                    || rule.mark == route.mark.get()
                    || !tuples.insert((rule.address, rule.server))
                {
                    return Err(PolicyError::Interface);
                }
            }
            if tuples.is_empty() || self.tun_ifindex.is_none() {
                return Err(PolicyError::Interface);
            }
        }
        if self.exception_count() > MAX_EXCEPTIONS {
            return Err(PolicyError::Limit);
        }
        Ok(self)
    }

    pub(super) fn dhcp_instance_cgroups(&self) -> impl Iterator<Item = (String, NonZeroU64)> + '_ {
        self.dhcp_rules()
            .iter()
            .filter(|rule| rule.dhcpcd_instance)
            .map(|rule| (rule.cgroup_path().into_owned(), rule.cgroup_id))
    }

    /// Добавляет правило для проверенного сокета. Набор разрешённых лизингов пуст.
    pub fn with_dhcp_renewal_rule(
        mut self,
        lease: &crate::helper::dhcp_networkd::DhcpNetworkdLease,
    ) -> Result<Self, PolicyError> {
        let mut rules = self
            .dhcp_renewal_rules
            .take()
            .map_or_else(Vec::new, |rules| rules.0);
        rules.push(DhcpRule::from_lease(lease)?);
        self.with_dhcp_renewal_anchor(true)?
            .with_dhcp_rule_config(rules)
    }

    fn with_dhcp_rule_config(mut self, mut rules: Vec<DhcpRule>) -> Result<Self, PolicyError> {
        if rules.len() > MAX_DHCP_RENEWALS {
            return Err(PolicyError::Limit);
        }
        rules.sort_unstable_by_key(|rule| rule.ifindex);
        if rules.windows(2).any(|pair| {
            pair[0].ifindex == pair[1].ifindex
                || pair[0].namespace_device != pair[1].namespace_device
                || pair[0].namespace_inode != pair[1].namespace_inode
        }) {
            return Err(PolicyError::Interface);
        }
        let mut group_identities = std::collections::BTreeMap::new();
        let mut instance_ids = std::collections::BTreeSet::new();
        for rule in &rules {
            let name = String::from(rule.ifname);
            if !self.dhcp_renewal_anchor
                || rule.ifindex == self.loopback_ifindex
                || Some(rule.ifindex) == self.tun_ifindex
                || rule.dscp > 63
                || (rule.network_manager && rule.dhcpcd)
                || (rule.dhcpcd_instance
                    && (!rule.dhcpcd
                        || dhcpcd_instance_cgroup(&name).is_none()
                        || !instance_ids.insert(rule.cgroup_id)))
                || (rule.uid == 0) != rule.requires_root()
                || rule.uid == u32::MAX
                || (rule.requires_root() && rule.additional_dscps.is_some())
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            {
                return Err(PolicyError::Interface);
            }
            let identity = (rule.cgroup_id, rule.uid);
            if group_identities
                .insert(rule.cgroup_path(), identity)
                .is_some_and(|previous| previous != identity || rule.dhcpcd_instance)
            {
                return Err(PolicyError::Interface);
            }
            if let Some(additional) = rule.additional_dscps {
                let supported = NETWORKD_DSCPS
                    .into_iter()
                    .fold(0, |mask, dscp| mask | (1 << dscp));
                if rule.mark != 0
                    || additional.get().trailing_zeros() <= u32::from(rule.dscp)
                    || rule.dscp_mask() & !supported != 0
                {
                    return Err(PolicyError::Interface);
                }
            }
            if rule.address == rule.server
                || [rule.address, rule.server].into_iter().any(|address| {
                    address.is_unspecified()
                        || address.is_broadcast()
                        || address.is_loopback()
                        || address.is_multicast()
                        || self
                            .private_routes
                            .iter()
                            .any(|route| route.prefix.contains(address.into()))
                })
            {
                return Err(PolicyError::PrivateTransport);
            }
        }
        self.dhcp_renewal_rules = (!rules.is_empty()).then(|| Box::new(DhcpRules(rules)));
        let route = self.dhcpcd_route;
        self.with_dhcpcd_route(route)
    }

    pub(super) fn dhcp_rule_identity(&self) -> Option<((u64, u64), NonZeroU64)> {
        let rule = self.dhcp_rules().first()?;
        Some((
            (rule.namespace_device, rule.namespace_inode.get()),
            rule.cgroup_id,
        ))
    }

    pub(super) fn dhcp_cgroup_for_interface(
        &self,
        index: NonZeroU32,
    ) -> Option<(Cow<'static, str>, NonZeroU64, u8)> {
        let rule = self.dhcp_rule(index)?;
        Some((rule.cgroup_path(), rule.cgroup_id, rule.cgroup_level()))
    }

    fn dhcp_rule(&self, index: NonZeroU32) -> Option<&DhcpRule> {
        let position = self
            .dhcp_rules()
            .binary_search_by_key(&index, |rule| rule.ifindex)
            .ok()?;
        self.dhcp_rules().get(position)
    }

    pub(crate) fn has_dhcp_rule_for_address(&self, index: u32, address: Ipv4Addr) -> bool {
        NonZeroU32::new(index)
            .and_then(|index| self.dhcp_rule(index))
            .is_some_and(|rule| rule.address == address)
    }

    pub(super) fn dhcp_renewal_key(&self, index: NonZeroU32) -> Option<DhcpRenewalKey> {
        let rule = self.dhcp_rule(index)?;
        Some(DhcpRenewalKey {
            address: rule.address,
            server: rule.server,
            ifindex: rule.ifindex,
            ifname: String::from(rule.ifname),
        })
    }

    fn dhcp_rules(&self) -> &[DhcpRule] {
        self.dhcp_renewal_rules
            .as_deref()
            .map_or(&[], |rules| &rules.0)
    }

    pub(crate) fn dhcp_rule_count(&self) -> usize {
        self.dhcp_rules().len()
    }

    pub(crate) fn matches_dhcp_lease(
        &self,
        lease: &crate::helper::dhcp_networkd::DhcpNetworkdLease,
    ) -> Option<NonZeroU32> {
        let observed = DhcpRule::from_lease(lease).ok()?;
        let rule = self.dhcp_rule(observed.ifindex)?;
        (rule.dscp_mask() & !observed.dscp_mask() == 0
            && *rule
                == DhcpRule {
                    dscp: rule.dscp,
                    additional_dscps: rule.additional_dscps,
                    ..observed
                })
        .then_some(rule.ifindex)
    }

    pub(crate) fn with_resolver_tls(
        mut self,
        mut tls: Option<ResolverTls>,
    ) -> Result<Self, PolicyError> {
        if let Some(tls) = &mut tls {
            if self.resolver_relay.is_some() {
                return Err(PolicyError::Interface);
            }
            if tls.endpoints.is_empty() || tls.endpoints.len() > MAX_RESOLVER_TLS_ENDPOINTS {
                return Err(PolicyError::Limit);
            }
            if self.tun_ifindex.is_none() || tls.uid.get() == u32::MAX {
                return Err(PolicyError::Interface);
            }
            tls.endpoints.sort_unstable();
            tls.endpoints.dedup();
            for endpoint in &tls.endpoints {
                let name = String::from(endpoint.ifname);
                if endpoint.ifindex == self.loopback_ifindex
                    || Some(endpoint.ifindex) == self.tun_ifindex
                    || name == "lo"
                    || !name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
                {
                    return Err(PolicyError::Interface);
                }
                let address = endpoint.peer.ip();
                if endpoint.peer.port() == 0 {
                    return Err(PolicyError::Port);
                }
                if address.is_unspecified()
                    || address.is_loopback()
                    || address.is_multicast()
                    || match endpoint.peer {
                        SocketAddr::V4(addr) => {
                            addr.ip().is_broadcast() || addr.ip().is_link_local()
                        }
                        SocketAddr::V6(addr) => {
                            addr.scope_id() != 0
                                || addr.flowinfo() != 0
                                || addr.ip().is_unicast_link_local()
                                || addr.ip().to_ipv4().is_some()
                        }
                    }
                    || self
                        .private_routes
                        .iter()
                        .any(|route| route.prefix.contains(address))
                    || super::FAKE_POOLS.iter().any(|&(network, length)| {
                        IpPrefix::new(network, length).is_ok_and(|pool| pool.contains(address))
                    })
                {
                    return Err(PolicyError::PrivateTransport);
                }
            }
        }
        self.resolver_tls = tls.map(Box::new);
        if self.exception_count() > MAX_EXCEPTIONS {
            return Err(PolicyError::Limit);
        }
        Ok(self)
    }

    pub(crate) fn with_resolver_relay(
        mut self,
        relay: Option<ResolverRelay>,
    ) -> Result<Self, PolicyError> {
        if relay.is_some() && (self.tun_ifindex.is_none() || self.resolver_tls.is_some()) {
            return Err(PolicyError::Interface);
        }
        self.resolver_relay = relay
            .map(|relay| ResolverRelay::new(relay.uid.get(), relay.peers).map(Box::new))
            .transpose()?;
        if self.exception_count() > MAX_EXCEPTIONS {
            return Err(PolicyError::Limit);
        }
        Ok(self)
    }

    pub(super) fn resolver_tls_identity(&self) -> Option<((u64, u64), NonZeroU64)> {
        self.resolver_tls.as_ref().map(|tls| {
            (
                (tls.namespace_device, tls.namespace_inode.get()),
                tls.cgroup_id,
            )
        })
    }

    /// Отпечаток канонических правил не зависит от имени таблицы helper.
    pub fn digest(&self) -> [u8; 32] {
        // Value сериализуется однозначно; здесь не бывает пользовательских map/чисел float.
        let mut hash = Sha256::new();
        hash.update(Value::Array(self.commands("policy")).to_string().as_bytes());
        if let Some(((device, inode), cgroup)) = self.dhcp_rule_identity() {
            hash.update(device.to_le_bytes());
            hash.update(inode.to_le_bytes());
            hash.update(cgroup.get().to_le_bytes());
            if self.dhcp_rules().iter().any(DhcpRule::requires_root) {
                hash.update(b"dhcp-cgroups\0");
                for rule in self.dhcp_rules() {
                    hash.update(rule.ifindex.get().to_le_bytes());
                    hash.update(rule.cgroup_id.get().to_le_bytes());
                }
            }
        }
        if let Some(((device, inode), cgroup)) = self.resolver_tls_identity() {
            hash.update(b"resolver-tls\0");
            hash.update(device.to_le_bytes());
            hash.update(inode.to_le_bytes());
            hash.update(cgroup.get().to_le_bytes());
        }
        hash.finalize().into()
    }

    /// Таблицу и её owner-comment создаёт executor.
    pub(super) fn commands(&self, table_name: &str) -> Vec<Value> {
        let mut commands = Vec::new();
        if self.dhcp_renewal_anchor {
            commands.push(json!({"add":{"set":{
                "family":"inet", "table":table_name,"name":DHCP_RENEWAL_SET,
                "type":["ipv4_addr","ipv4_addr","iface_index","ifname"],
                "flags":["timeout"], "size":16
            }}}));
            commands.push(json!({"add":{"chain":{
                "family":"inet","table":table_name,"name":DHCP_RENEWAL_CHAIN
            }}}));
            for rule in self.dhcp_rules() {
                for dscp in (rule.dscp..64).filter(|dscp| rule.dscp_mask() & (1 << dscp) != 0) {
                    commands.push(rule.command(table_name, dscp));
                }
            }
        }
        if let (Some(route), Some(tun)) = (self.dhcpcd_route, self.tun_ifindex) {
            commands.push(json!({"add":{"chain":{
                "family":"inet","table":table_name,"name":DHCPCD_ROUTE_CHAIN,
                "type":"route","hook":"output","prio":-300,"policy":"accept"
            }}}));
            commands.push(json!({"add":{"chain":{
                "family":"inet","table":table_name,"name":DHCPCD_EGRESS_CHAIN,
                "type":"filter","hook":"postrouting","prio":110,"policy":"accept"
            }}}));
            for rule in self.dhcp_rules().iter().filter(|rule| rule.dhcpcd) {
                commands.push(rule.route_command(table_name, tun, route));
                commands.extend(rule.egress_commands(table_name, route));
            }
        }
        commands.push(
            // Фильтруем после обычного DNAT (-100): LAN-адрес не должен
            // превратиться в разрешённый публичный выход после нашего accept.
            json!({"add": {"chain": {"family": "inet", "table": table_name, "name": OUTPUT_CHAIN, "type": "filter", "hook": "output", "prio": 0, "policy": "drop"}}}),
        );
        if let Some(guard) = self.isolated_loopback {
            for field in ["saddr", "daddr"] {
                let address = compare(
                    json!({"payload":{"protocol":"ip","field":field}}),
                    json!(guard.address.to_string()),
                );
                for uid in [0, guard.worker_uid.get()] {
                    commands.push(rule(
                        table_name,
                        vec![
                            meta("nfproto", json!("ipv4")),
                            meta("oif", json!(self.loopback_ifindex.get())),
                            address.clone(),
                            meta("skuid", json!(uid)),
                            json!({"accept":null}),
                        ],
                    ));
                }
                commands.push(rule(
                    table_name,
                    vec![
                        meta("nfproto", json!("ipv4")),
                        meta("oif", json!(self.loopback_ifindex.get())),
                        address,
                        json!({"drop":null}),
                    ],
                ));
            }
        }
        if let (Some(relay), Some(tun)) = (&self.resolver_relay, self.tun_ifindex) {
            let uid = meta("skuid", json!(relay.uid));
            commands.push(rule(
                table_name,
                vec![
                    uid.clone(),
                    meta("oif", json!(self.loopback_ifindex)),
                    compare(json!({"ct":{"key":"direction"}}), json!(CT_DIRECTION_REPLY)),
                    json!({"accept":null}),
                ],
            ));
            for peer in &relay.peers {
                for protocol in ["tcp", "udp"] {
                    commands.push(rule(
                        table_name,
                        vec![
                            uid.clone(),
                            meta("oif", json!(tun)),
                            destination(peer.ip(), json!(peer.ip().to_string())),
                            meta("l4proto", json!(protocol)),
                            compare(
                                json!({"payload":{"protocol":protocol,"field":"dport"}}),
                                json!(peer.port()),
                            ),
                            json!({"accept":null}),
                        ],
                    ));
                }
            }
            commands.push(rule(table_name, vec![uid, json!({"drop":null})]));
        }
        commands.push(rule(
            table_name,
            vec![
                meta("oif", json!(self.loopback_ifindex.get())),
                json!({"accept": null}),
            ],
        ));
        for ifindex in &self.link_control {
            for kind in [133, 135, 136] {
                commands.push(rule(
                    table_name,
                    vec![
                        meta("oif", json!(ifindex.get())),
                        compare(
                            json!({"payload":{"protocol":"ip6","field":"hoplimit"}}),
                            json!(255),
                        ),
                        compare(
                            json!({"payload":{"protocol":"icmpv6","field":"type"}}),
                            json!(kind),
                        ),
                        compare(
                            json!({"payload":{"protocol":"icmpv6","field":"code"}}),
                            json!(0),
                        ),
                        json!({"accept":null}),
                    ],
                ));
            }
        }
        for endpoint in self.transport.iter().chain(&self.bootstrap_dns) {
            let protocol = endpoint.protocol.name();
            commands.push(rule(
                table_name,
                vec![
                    destination(
                        endpoint.destination,
                        json!(endpoint.destination.to_string()),
                    ),
                    meta("oif", json!(endpoint.ifindex.get())),
                    meta("l4proto", json!(protocol)),
                    compare(
                        json!({"payload": {"protocol": protocol, "field": "dport"}}),
                        json!(endpoint.port.get()),
                    ),
                    meta("skuid", json!(endpoint.uid)),
                    meta("mark", json!(endpoint.mark.get())),
                    json!({"accept": null}),
                ],
            ));
        }
        if let Some(tls) = &self.resolver_tls {
            for endpoint in &tls.endpoints {
                let selectors = endpoint.selectors();
                let mut allow = selectors.clone();
                allow.extend([
                    meta("skuid", json!(tls.uid)),
                    meta("mark", json!(0)),
                    compare(
                        json!({"socket":{"key":"cgroupv2","level":2}}),
                        json!(tls.cgroup_id),
                    ),
                    json!({"accept":null}),
                ]);
                commands.push(rule(table_name, allow));
                let mut deny = selectors;
                deny.push(json!({"drop":null}));
                commands.push(rule(table_name, deny));
            }
        }
        for route in &self.private_routes {
            if let Some(ifindex) = route.vpn_ifindex {
                let mut expr = vec![
                    destination(route.prefix.address, route.prefix.expression()),
                    meta("oif", json!(ifindex.get())),
                ];
                if let Some(name) = route.vpn_ifname {
                    expr.push(meta("oifname", json!(String::from(name))));
                }
                expr.push(json!({"accept": null}));
                commands.push(rule(table_name, expr));
            }
            // Терминальная блокировка не даёт широкой LAN/TUN обойти назначенный VPN.
            commands.push(rule(
                table_name,
                vec![
                    destination(route.prefix.address, route.prefix.expression()),
                    json!({"drop": null}),
                ],
            ));
        }
        if self.dhcp_renewal_anchor {
            commands.push(rule(
                table_name,
                vec![json!({"jump":{"target":DHCP_RENEWAL_CHAIN}})],
            ));
        }
        for direct in &self.bound_direct {
            for protocol in [IPPROTO_TCP, IPPROTO_UDP] {
                commands.push(rule(
                    table_name,
                    vec![
                        destination(direct.prefix.address, direct.prefix.expression()),
                        destination_not_equal(direct.prefix.address, direct.gateway),
                        compare(
                            json!({"rt":{"key":"nexthop","family":if direct.gateway.is_ipv4() {"ip"} else {"ip6"}}}),
                            json!(direct.gateway.to_string()),
                        ),
                        meta("oif", json!(direct.ifindex.get())),
                        meta("oifname", json!(String::from(direct.ifname))),
                        meta("l4proto", json!(protocol)),
                        meta("skuid", json!(direct.uid.get())),
                        meta("mark", json!(direct.mark.get())),
                        json!({"accept": null}),
                    ],
                ));
            }
        }
        if let Some(public) = &self.public_direct {
            public.commands(table_name, &mut commands);
        }
        if !self.lan.is_empty() {
            for protocol in [TransportProtocol::Tcp, TransportProtocol::Udp] {
                let protocol = protocol.name();
                for port in LAN_DENIED_DNS_PORTS {
                    let mut expr = Vec::with_capacity(4);
                    if let Some(tun) = self.tun_ifindex {
                        expr.push(json!({"match": {
                            "op": "!=",
                            "left": {"meta": {"key": "oif"}},
                            "right": tun.get()
                        }}));
                    }
                    expr.extend([
                        meta("l4proto", json!(protocol)),
                        compare(
                            json!({"payload": {"protocol": protocol, "field": "dport"}}),
                            json!(port),
                        ),
                        json!({"drop": null}),
                    ]);
                    commands.push(rule(table_name, expr));
                }
            }
        }
        for exception in &self.lan {
            let family = if exception.prefix.address.is_ipv4() {
                "ip"
            } else {
                "ip6"
            };
            commands.push(rule(
                table_name,
                vec![
                    destination(exception.prefix.address, exception.prefix.expression()),
                    // У on-link маршрута следующий узел — сам адрес назначения.
                    // Без этой привязки устаревшее исключение после смены сети
                    // на том же линке выпускало бы старую LAN через чужой шлюз.
                    compare(
                        json!({"rt":{"key":"nexthop","family":family}}),
                        exception.prefix.expression(),
                    ),
                    meta("oif", json!(exception.ifindex.get())),
                    json!({"accept": null}),
                ],
            ));
        }
        if let Some(ifindex) = self.tun_ifindex {
            commands.push(rule(
                table_name,
                vec![meta("oif", json!(ifindex.get())), json!({"accept": null})],
            ));
        }
        commands
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IpPrefixDto {
    address: IpAddr,
    length: u8,
}
impl TryFrom<IpPrefixDto> for IpPrefix {
    type Error = PolicyError;
    fn try_from(value: IpPrefixDto) -> Result<Self, Self::Error> {
        Self::new(value.address, value.length)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateRouteDto {
    prefix: IpPrefix,
    vpn_ifindex: Option<u32>,
    #[serde(default)]
    vpn_ifname: Option<InterfaceName>,
}
impl TryFrom<PrivateRouteDto> for PrivateRoute {
    type Error = PolicyError;
    fn try_from(value: PrivateRouteDto) -> Result<Self, Self::Error> {
        match value.vpn_ifname {
            Some(name) => Self::bound(
                value.prefix,
                value.vpn_ifindex.ok_or(PolicyError::Interface)?,
                &String::from(name),
            ),
            None => Self::new(value.prefix, value.vpn_ifindex),
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LanExceptionDto {
    prefix: IpPrefix,
    ifindex: u32,
}
impl TryFrom<LanExceptionDto> for LanException {
    type Error = PolicyError;
    fn try_from(value: LanExceptionDto) -> Result<Self, Self::Error> {
        Self::new(value.prefix, value.ifindex)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundTransportDto {
    destination: IpAddr,
    protocol: TransportProtocol,
    port: u16,
    ifindex: u32,
    uid: u32,
    mark: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundDirectDto {
    prefix: IpPrefix,
    gateway: IpAddr,
    ifindex: u32,
    ifname: String,
    uid: u32,
    mark: u32,
}
impl TryFrom<BoundDirectDto> for BoundDirect {
    type Error = PolicyError;

    fn try_from(value: BoundDirectDto) -> Result<Self, Self::Error> {
        Self::new(
            value.prefix,
            value.ifindex,
            &value.ifname,
            value.uid,
            value.mark,
            value.gateway,
        )
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectExitDto {
    gateway: IpAddr,
    ifindex: u32,
    ifname: String,
}
impl TryFrom<DirectExitDto> for DirectExit {
    type Error = PolicyError;

    fn try_from(value: DirectExitDto) -> Result<Self, Self::Error> {
        Self::new(value.ifindex, &value.ifname, value.gateway)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicDirectDto {
    uid: u32,
    mark: u32,
    exits: Vec<DirectExit>,
    protected: Vec<IpPrefix>,
}
impl TryFrom<PublicDirectDto> for PublicDirect {
    type Error = PolicyError;

    fn try_from(value: PublicDirectDto) -> Result<Self, Self::Error> {
        Self::new(value.uid, value.mark, value.exits, value.protected)
    }
}
impl TryFrom<BoundTransportDto> for BoundTransport {
    type Error = PolicyError;
    fn try_from(value: BoundTransportDto) -> Result<Self, Self::Error> {
        Self::new(
            value.destination,
            value.protocol,
            value.port,
            value.ifindex,
            value.uid,
            value.mark,
        )
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicBlockPolicyDto {
    loopback_ifindex: u32,
    tun_ifindex: Option<u32>,
    private_routes: Vec<PrivateRoute>,
    lan: Vec<LanException>,
    transport: Vec<BoundTransport>,
    bootstrap_dns: Vec<BoundTransport>,
    #[serde(default)]
    bound_direct: Vec<BoundDirect>,
    #[serde(default)]
    public_direct: Option<PublicDirect>,
    link_control: Vec<u32>,
    #[serde(default)]
    isolated_loopback: Option<IsolatedLoopback>,
    #[serde(default)]
    dhcp_renewal_anchor: bool,
    #[serde(default)]
    dhcp_renewal_rule: Option<DhcpRulesDto>,
    #[serde(default)]
    dhcpcd_route: Option<DhcpcdRoute>,
    #[serde(default)]
    resolver_tls: Option<ResolverTls>,
    #[serde(default)]
    resolver_relay: Option<ResolverRelay>,
}
impl TryFrom<PublicBlockPolicyDto> for PublicBlockPolicy {
    type Error = PolicyError;
    fn try_from(value: PublicBlockPolicyDto) -> Result<Self, Self::Error> {
        Self::new(
            value.loopback_ifindex,
            value.tun_ifindex,
            value.private_routes,
            value.lan,
            value.transport,
            value.bootstrap_dns,
        )?
        .with_link_control(value.link_control)?
        .with_isolated_loopback_config(value.isolated_loopback)?
        .with_bound_direct(value.bound_direct)?
        .with_public_direct(value.public_direct)?
        .with_dhcp_renewal_anchor(value.dhcp_renewal_anchor)?
        .with_dhcp_rule_config(match value.dhcp_renewal_rule {
            None => Vec::new(),
            Some(DhcpRulesDto::Single(rule)) => vec![rule],
            Some(DhcpRulesDto::Multiple(rules)) => rules,
        })?
        .with_dhcpcd_route(value.dhcpcd_route)?
        .with_resolver_tls(value.resolver_tls)?
        .with_resolver_relay(value.resolver_relay)
    }
}

fn interface(value: u32) -> Result<NonZeroU32, PolicyError> {
    NonZeroU32::new(value).ok_or(PolicyError::Interface)
}
pub(crate) fn prefixes_overlap(first: IpPrefix, second: IpPrefix) -> bool {
    first.contains(second.address) || second.contains(first.address)
}
fn compare(left: Value, right: Value) -> Value {
    json!({"match": {"op": "==", "left": left, "right": right}})
}
fn meta(key: &str, right: Value) -> Value {
    compare(json!({"meta": {"key": key}}), right)
}
fn destination(address: IpAddr, right: Value) -> Value {
    compare(
        json!({"payload": {"protocol": if address.is_ipv4() { "ip" } else { "ip6" }, "field": "daddr"}}),
        right,
    )
}
fn destination_not_equal(address: IpAddr, gateway: IpAddr) -> Value {
    json!({"match": {
        "op": "!=",
        "left": {"payload": {"protocol": if address.is_ipv4() {"ip"} else {"ip6"}, "field": "daddr"}},
        "right": gateway.to_string()
    }})
}
fn rule(table: &str, expr: Vec<Value>) -> Value {
    rule_in(table, OUTPUT_CHAIN, expr)
}

fn rule_in(table: &str, chain: &str, mut expr: Vec<Value>) -> Value {
    let family = match expr
        .first()
        .and_then(|value| value.pointer("/match/left/payload/protocol"))
        .and_then(Value::as_str)
    {
        Some("ip") => Some("ipv4"),
        Some("ip6") => Some("ipv6"),
        _ => None,
    };
    if let Some(family) = family {
        expr.insert(0, meta("nfproto", json!(family)));
    }
    json!({"add": {"rule": {"family": "inet", "table": table, "chain": chain, "expr": expr}}})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(address: &str, length: u8) -> IpPrefix {
        IpPrefix::new(address.parse().expect("Тестовый IP"), length).expect("Тестовый CIDR")
    }
    fn policy(
        private: Vec<PrivateRoute>,
        lan: Vec<LanException>,
        transport: Vec<BoundTransport>,
    ) -> PublicBlockPolicy {
        PublicBlockPolicy::new(1, Some(8), private, lan, transport, vec![])
            .expect("Тестовая политика")
    }
    fn endpoint(address: &str) -> BoundTransport {
        BoundTransport::new(
            address.parse().expect("Тестовый IP"),
            TransportProtocol::Tcp,
            443,
            2,
            987,
            11,
        )
        .expect("Тестовый endpoint")
    }

    #[test]
    fn dhcp_owners_share_policy_without_sharing_cgroups_or_uids() {
        let raw = json!({
            "ifindex": 2, "ifname": "eth0", "address": "192.0.2.10",
            "server": "192.0.2.1", "uid": 987, "cgroup_id": 30,
            "dscp": 32, "mark": 0, "namespace_device": 4, "namespace_inode": 5
        });
        let networkd: DhcpRule = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(serde_json::to_value(&networkd).unwrap(), raw);
        let mut nm = networkd.clone();
        nm.ifindex = NonZeroU32::new(3).unwrap();
        nm.ifname = InterfaceName::try_from("eth1".to_owned()).unwrap();
        nm.cgroup_id = NonZeroU64::new(25).unwrap();
        nm.uid = 0;
        let base = policy(vec![], vec![], vec![])
            .with_dhcp_renewal_anchor(true)
            .unwrap();
        let legacy = base
            .clone()
            .with_dhcp_rule_config(vec![networkd.clone()])
            .unwrap();
        let legacy_json = serde_json::to_value(&legacy).unwrap();
        assert_eq!(legacy_json["dhcp_renewal_rule"], raw);
        let restored_legacy: PublicBlockPolicy = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(
            restored_legacy.digest(),
            [
                0x87, 0xf7, 0x68, 0xc5, 0x78, 0xd0, 0x32, 0x03, 0x4f, 0x8d, 0xe1, 0x0a, 0x85, 0x80,
                0x4f, 0xd4, 0xe9, 0x7f, 0xdb, 0x8b, 0x55, 0x2b, 0x71, 0x36, 0x67, 0x0b, 0x11, 0x31,
                0xf5, 0xe7, 0x30, 0xbd
            ]
        );
        assert!(
            base.clone()
                .with_dhcp_rule_config(vec![nm.clone()])
                .is_err()
        );
        nm.network_manager = true;
        let mixed = base
            .clone()
            .with_dhcp_rule_config(vec![networkd.clone(), nm.clone()])
            .unwrap();
        assert_eq!(
            mixed.dhcp_cgroup_for_interface(networkd.ifindex),
            Some((Cow::Borrowed(DHCP_CGROUP_PATH), networkd.cgroup_id, 2))
        );
        assert_eq!(
            mixed.dhcp_cgroup_for_interface(nm.ifindex),
            Some((Cow::Borrowed(NM_DHCP_CGROUP_PATH), nm.cgroup_id, 2))
        );
        let persisted = serde_json::to_value(&mixed).unwrap();
        assert_eq!(
            persisted["dhcp_renewal_rule"],
            json!([
                raw,
                {
                    "ifindex": 3, "ifname": "eth1", "address": "192.0.2.10",
                    "server": "192.0.2.1", "uid": 0, "cgroup_id": 25,
                    "dscp": 32, "mark": 0, "namespace_device": 4, "namespace_inode": 5,
                    "network_manager": true
                }
            ])
        );
        let restored: PublicBlockPolicy = serde_json::from_value(persisted).unwrap();
        assert_eq!(
            restored.digest(),
            [
                0x9f, 0x85, 0x70, 0x49, 0x06, 0xd8, 0x7c, 0xaf, 0x05, 0x4d, 0x20, 0x82, 0x77, 0xf3,
                0xfa, 0x10, 0xac, 0xee, 0x91, 0x13, 0x6c, 0xd4, 0x6d, 0x30, 0x07, 0x65, 0x63, 0xbc,
                0xa0, 0xac, 0x35, 0x25
            ]
        );
        nm.cgroup_id = NonZeroU64::new(26).unwrap();
        let changed = base.with_dhcp_rule_config(vec![networkd, nm]).unwrap();
        assert_eq!(mixed.commands("fixture"), changed.commands("fixture"));
        assert_ne!(mixed.digest(), changed.digest());
    }

    #[test]
    fn persisted_dhcpcd_rule_distinguishes_owners_and_checks_cgroup_identity() {
        let networkd = json!({
            "ifindex": 2, "ifname": "eth0", "address": "192.0.2.10",
            "server": "192.0.2.1", "uid": 987, "cgroup_id": 30,
            "dscp": 32, "mark": 0, "namespace_device": 4, "namespace_inode": 5
        });
        let mut dhcpcd = networkd.clone();
        dhcpcd["ifindex"] = json!(3);
        dhcpcd["ifname"] = json!("eth1");
        dhcpcd["uid"] = json!(0);
        dhcpcd["cgroup_id"] = json!(31);
        dhcpcd["dhcpcd"] = json!(true);
        let mut persisted = serde_json::to_value(
            policy(vec![], vec![], vec![])
                .with_dhcp_renewal_anchor(true)
                .unwrap(),
        )
        .unwrap();
        persisted["dhcp_renewal_rule"] = json!([networkd, dhcpcd]);

        let restored: PublicBlockPolicy = serde_json::from_value(persisted.clone()).unwrap();
        assert_eq!(serde_json::to_value(&restored).unwrap(), persisted);
        assert_eq!(
            restored.dhcp_cgroup_for_interface(NonZeroU32::new(3).unwrap()),
            Some((
                Cow::Borrowed(DHCPCD_CGROUP_PATH),
                NonZeroU64::new(31).unwrap(),
                2
            ))
        );

        let mut changed = persisted.clone();
        changed["dhcp_renewal_rule"][1]["cgroup_id"] = json!(32);
        let changed: PublicBlockPolicy = serde_json::from_value(changed).unwrap();
        assert_eq!(restored.commands("fixture"), changed.commands("fixture"));
        assert_ne!(restored.digest(), changed.digest());

        for (key, value) in [
            ("network_manager", json!(true)),
            ("uid", json!(998)),
            ("additional_dscps", json!(1_u64 << 48)),
        ] {
            let mut invalid = persisted.clone();
            invalid["dhcp_renewal_rule"][1][key] = value;
            assert!(serde_json::from_value::<PublicBlockPolicy>(invalid).is_err());
        }

        let mut conflicting = dhcpcd;
        conflicting["ifindex"] = json!(4);
        conflicting["ifname"] = json!("eth2");
        persisted["dhcp_renewal_rule"]
            .as_array_mut()
            .unwrap()
            .push(conflicting);
        assert!(serde_json::from_value::<PublicBlockPolicy>(persisted.clone()).is_ok());
        persisted["dhcp_renewal_rule"][2]["cgroup_id"] = json!(32);
        assert!(serde_json::from_value::<PublicBlockPolicy>(persisted).is_err());
    }

    #[test]
    fn dhcpcd_instance_requires_a_unique_group_for_its_interface() {
        let first = json!({
            "ifindex": 3, "ifname": "test-wifi", "address": "192.0.2.10",
            "server": "192.0.2.1", "uid": 0, "cgroup_id": 31,
            "dscp": 0, "mark": 0, "namespace_device": 4, "namespace_inode": 5,
            "dhcpcd": true, "dhcpcd_instance": true
        });
        let mut second = first.clone();
        second["ifindex"] = json!(4);
        second["ifname"] = json!("eth0.100");
        second["address"] = json!("192.0.2.11");
        second["cgroup_id"] = json!(32);
        let mut persisted = serde_json::to_value(
            policy(vec![], vec![], vec![])
                .with_dhcp_renewal_anchor(true)
                .unwrap(),
        )
        .unwrap();
        persisted["dhcp_renewal_rule"] = json!([first, second]);
        let restored: PublicBlockPolicy = serde_json::from_value(persisted.clone()).unwrap();
        assert_eq!(serde_json::to_value(&restored).unwrap(), persisted);
        assert_eq!(
            restored.dhcp_cgroup_for_interface(NonZeroU32::new(3).unwrap()),
            Some((
                Cow::Borrowed("system.slice/system-dhcpcd.slice/dhcpcd@test\\x2dwifi.service"),
                NonZeroU64::new(31).unwrap(),
                3,
            ))
        );
        assert_eq!(restored.dhcp_instance_cgroups().count(), 2);
        for (field, value) in [
            ("ifname", json!("test-wifi")),
            ("cgroup_id", json!(31)),
            ("dhcpcd", json!(false)),
        ] {
            let mut invalid = persisted.clone();
            invalid["dhcp_renewal_rule"][1][field] = value;
            assert!(serde_json::from_value::<PublicBlockPolicy>(invalid).is_err());
        }
    }

    #[test]
    fn dhcpcd_route_carries_the_timed_lease_and_checks_real_egress() {
        let base = policy(vec![], vec![], vec![])
            .with_dhcp_renewal_anchor(true)
            .unwrap();
        let mut stored = serde_json::to_value(&base).unwrap();
        let lease = json!({
            "ifindex": 3, "ifname": "eth1", "address": "192.0.2.10",
            "server": "192.0.2.1", "uid": 0, "cgroup_id": 31, "dhcpcd": true,
            "dscp": 0, "mark": 0, "namespace_device": 4, "namespace_inode": 5
        });
        stored["dhcp_renewal_rule"] = json!([lease]);
        stored["dhcpcd_route"] = json!({"source":"198.18.10.1","mark":355});
        let configured: PublicBlockPolicy = serde_json::from_value(stored.clone()).unwrap();
        let restored: PublicBlockPolicy =
            serde_json::from_value(serde_json::to_value(&configured).unwrap()).unwrap();
        assert_eq!(configured.digest(), restored.digest());
        assert_eq!(
            configured
                .with_additional_transport(&[])
                .unwrap()
                .commands("fixture"),
            restored.commands("fixture")
        );
        let commands = restored.commands("fixture");
        let in_chain = |name| {
            commands.iter().filter(move |command| {
                command.pointer("/add/rule/chain").and_then(Value::as_str) == Some(name)
            })
        };
        let route = in_chain(DHCPCD_ROUTE_CHAIN).next().unwrap();
        assert_eq!(
            route["add"]["rule"]["expr"][7]["match"]["right"],
            json!(u32::from(Ipv4Addr::new(192, 0, 2, 10)))
        );
        assert_eq!(
            route["add"]["rule"]["expr"][11]["match"]["right"],
            json!("@dhcp_renewal_leases")
        );
        let egress: Vec<_> = in_chain(DHCPCD_EGRESS_CHAIN).collect();
        assert_eq!(egress.len(), 2);
        assert_eq!(egress[0]["add"]["rule"]["expr"][7]["match"]["right"], 3);
        assert_eq!(egress[1]["add"]["rule"]["expr"][6], json!({"drop":null}));

        let mut other_link = lease;
        other_link["ifindex"] = json!(4);
        other_link["ifname"] = json!("eth2");
        stored["dhcp_renewal_rule"]
            .as_array_mut()
            .unwrap()
            .push(other_link);
        assert!(serde_json::from_value::<PublicBlockPolicy>(stored).is_err());
    }

    fn direct(prefix: IpPrefix, ifindex: u32, ifname: &str) -> BoundDirect {
        let gateway: IpAddr = if prefix.address.is_ipv4() {
            "192.0.2.1".parse().unwrap()
        } else {
            "2001:db8::1".parse().unwrap()
        };
        BoundDirect::new(prefix, ifindex, ifname, 987, 11, gateway).expect("Тестовый Direct")
    }
    #[test]
    fn bound_direct_is_scoped_ordered_serialized_and_preserved() {
        let network = prefix("192.0.2.0", 24);
        let first = direct(network, 2, "enp1s0");
        let base = policy(vec![], vec![], vec![])
            .with_bound_direct(vec![first])
            .unwrap();
        let rules = base.commands("fixture");
        assert_eq!(rules.len(), 5);
        for (rule, protocol) in rules[2..4].iter().zip([IPPROTO_TCP, IPPROTO_UDP]) {
            let expressions = rule["add"]["rule"]["expr"].as_array().unwrap();
            assert_eq!(expressions[0], meta("nfproto", json!("ipv4")));
            assert_eq!(
                expressions[1],
                destination("192.0.2.0".parse().unwrap(), network.expression())
            );
            assert_eq!(
                expressions[2],
                json!({"match":{"op":"!=","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"192.0.2.1"}})
            );
            assert_eq!(
                expressions[3],
                compare(
                    json!({"rt":{"key":"nexthop","family":"ip"}}),
                    json!("192.0.2.1")
                )
            );
            assert_eq!(expressions[4], meta("oif", json!(2)));
            assert_eq!(expressions[5], meta("oifname", json!("enp1s0")));
            assert_eq!(expressions[6], meta("l4proto", json!(protocol)));
            assert_eq!(expressions[7], meta("skuid", json!(987)));
            assert_eq!(expressions[8], meta("mark", json!(11)));
            assert_eq!(expressions[9], json!({"accept":null}));
        }
        assert_eq!(
            BoundDirect::new(network, 2, "enp1s0*", 987, 11, "192.0.2.1".parse().unwrap()),
            Err(PolicyError::Interface)
        );
        assert_eq!(
            BoundDirect::new(network, 2, "enp1s0", 0, 11, "192.0.2.1".parse().unwrap()),
            Err(PolicyError::Interface)
        );
        assert_eq!(
            BoundDirect::new(network, 2, "enp1s0", 987, 0, "192.0.2.1".parse().unwrap()),
            Err(PolicyError::Mark)
        );
        let encoded = serde_json::to_value(&base).unwrap();
        assert!(
            serde_json::to_value(policy(vec![], vec![], vec![]))
                .unwrap()
                .get("bound_direct")
                .is_none()
        );
        let mut invalid = encoded.clone();
        invalid["bound_direct"][0]["unknown"] = json!(true);
        assert!(serde_json::from_value::<PublicBlockPolicy>(invalid).is_err());
        let mut missing_gateway = encoded.clone();
        missing_gateway["bound_direct"][0]
            .as_object_mut()
            .unwrap()
            .remove("gateway");
        assert!(serde_json::from_value::<PublicBlockPolicy>(missing_gateway).is_err());
        let restored: PublicBlockPolicy = serde_json::from_value(encoded).unwrap();
        assert_eq!(restored, base);
        assert_eq!(restored.digest(), base.digest());
        let updated = base
            .with_additional_transport(&[endpoint("203.0.113.4")])
            .unwrap();
        assert_ne!(updated.digest(), base.digest());
        let direct_rules = |commands: &[Value]| {
            commands
                .iter()
                .filter(|command| {
                    command.pointer("/add/rule/expr").is_some_and(|expr| {
                        expr.as_array().is_some_and(|items| {
                            items.iter().any(|item| {
                                item.pointer("/match/left/meta/key").and_then(Value::as_str)
                                    == Some("oifname")
                                    && item.pointer("/match/right").and_then(Value::as_str)
                                        == Some("enp1s0")
                            })
                        })
                    })
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            direct_rules(&updated.commands("fixture")),
            direct_rules(&base.commands("fixture"))
        );

        let duplicate = base.clone().with_bound_direct(vec![first, first]).unwrap();
        assert_eq!(duplicate.digest(), base.digest());
        assert_eq!(duplicate.commands("fixture"), base.commands("fixture"));
        let second = direct(prefix("198.51.100.0", 24), 3, "enp2s0");
        let ordered = policy(vec![], vec![], vec![])
            .with_bound_direct(vec![first, second])
            .unwrap();
        let reversed = policy(vec![], vec![], vec![])
            .with_bound_direct(vec![second, first])
            .unwrap();
        assert_eq!(ordered.digest(), reversed.digest());
        assert_ne!(
            base.digest(),
            policy(vec![], vec![], vec![])
                .with_bound_direct(vec![direct(network, 3, "enp1s0")])
                .unwrap()
                .digest()
        );
        assert_ne!(
            base.digest(),
            policy(vec![], vec![], vec![])
                .with_bound_direct(vec![
                    BoundDirect::new(network, 2, "enp1s0", 987, 11, "192.0.2.2".parse().unwrap(),)
                        .unwrap()
                ])
                .unwrap()
                .digest()
        );
    }

    #[test]
    fn bound_direct_requires_a_distinct_physical_link_and_respects_limits_and_private_routes() {
        let route = prefix("10.0.0.0", 8);
        let private = PrivateRoute::bound(route, 7, "wg0").unwrap();
        let base = policy(vec![private], vec![], vec![]);
        let make = |prefix| direct(prefix, 2, "enp1s0");
        assert_eq!(
            base.clone().with_bound_direct(vec![make(route)]),
            Err(PolicyError::PrivateTransport)
        );
        assert_eq!(
            PublicBlockPolicy::new(1, None, vec![], vec![], vec![], vec![])
                .unwrap()
                .with_bound_direct(vec![make(prefix("192.0.2.0", 24))]),
            Err(PolicyError::Interface)
        );
        assert_eq!(
            policy(vec![], vec![], vec![]).with_bound_direct(vec![direct(
                prefix("192.0.2.0", 24),
                1,
                "lo"
            )]),
            Err(PolicyError::Interface)
        );
        assert_eq!(
            policy(vec![], vec![], vec![]).with_bound_direct(vec![direct(
                prefix("192.0.2.0", 24),
                8,
                "tofu"
            )]),
            Err(PolicyError::Interface)
        );
        let bounded = policy(vec![], vec![], vec![])
            .with_link_control(vec![2])
            .unwrap();
        assert_eq!(
            bounded
                .clone()
                .with_bound_direct(vec![make(prefix("192.0.2.0", 24)); MAX_BOUND_DIRECT + 1]),
            Err(PolicyError::Limit)
        );
        let maximum = (1..=MAX_BOUND_DIRECT)
            .map(|last| direct(prefix(&format!("198.18.{}.0", last), 24), 2, "enp1s0"))
            .collect();
        assert_eq!(bounded.with_bound_direct(maximum), Err(PolicyError::Limit));
    }

    #[test]
    fn bound_direct_gateway_is_family_checked_and_encoded_for_both_families() {
        let network = prefix("2001:db8:5::", 64);
        let gateway: IpAddr = "fe80::1".parse().unwrap();
        let entry = BoundDirect::new(network, 2, "enp1s0", 987, 11, gateway).unwrap();
        let policy_with_gateway = policy(vec![], vec![], vec![])
            .with_bound_direct(vec![entry])
            .unwrap();
        let encoded = policy_with_gateway.commands("fixture");
        let expressions = encoded[2]["add"]["rule"]["expr"].as_array().unwrap();
        assert_eq!(expressions[0], meta("nfproto", json!("ipv6")));
        assert_eq!(
            expressions[2],
            json!({"match":{"op":"!=","left":{"payload":{"protocol":"ip6","field":"daddr"}},"right":"fe80::1"}})
        );
        assert_eq!(
            expressions[3],
            compare(
                json!({"rt":{"key":"nexthop","family":"ip6"}}),
                json!("fe80::1")
            )
        );
        assert_eq!(
            serde_json::from_value::<PublicBlockPolicy>(
                serde_json::to_value(&policy_with_gateway).unwrap()
            )
            .unwrap(),
            policy_with_gateway
        );
        assert_ne!(
            policy_with_gateway.digest(),
            policy(vec![], vec![], vec![]).digest()
        );

        for invalid in ["::", "::1", "ff02::1", "192.0.2.1"] {
            assert!(
                BoundDirect::new(network, 2, "enp1s0", 987, 11, invalid.parse().unwrap()).is_err()
            );
        }
        let v4 = prefix("192.0.2.0", 24);
        for invalid in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "2001:db8::1"] {
            assert!(BoundDirect::new(v4, 2, "enp1s0", 987, 11, invalid.parse().unwrap()).is_err());
        }
    }
    fn public_direct(exits: &[(&str, u32, &str)], protected: &[(&str, u8)]) -> PublicDirect {
        PublicDirect::new(
            987,
            11,
            exits
                .iter()
                .map(|(gateway, index, name)| {
                    DirectExit::new(*index, name, gateway.parse().unwrap()).unwrap()
                })
                .collect(),
            protected
                .iter()
                .map(|(address, length)| prefix(address, *length)),
        )
        .expect("Тестовый публичный Direct")
    }

    fn verdict(command: &Value) -> &str {
        let expr = command["add"]["rule"]["expr"].as_array().unwrap();
        expr.last()
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap()
    }

    fn owned_by_worker(command: &Value) -> bool {
        let expr = command["add"]["rule"]["expr"].as_array().unwrap();
        expr.contains(&meta("skuid", json!(987))) && expr.contains(&meta("mark", json!(11)))
    }

    #[test]
    fn non_public_prefixes_are_canonical() {
        for entry in NON_PUBLIC_PREFIXES {
            assert_eq!(IpPrefix::new(entry.address, entry.length), Ok(entry));
        }
        for (pool, length) in crate::managed_network::FAKE_POOLS {
            assert!(
                NON_PUBLIC_PREFIXES
                    .iter()
                    .any(|cover| cover.length <= length && cover.contains(pool)),
                "Fake-пул {pool}/{length} должен быть закрыт"
            );
        }
    }

    #[test]
    fn public_direct_drops_non_public_and_dns_before_gateway_accept() {
        let vpn = PrivateRoute::bound(prefix("10.42.1.0", 24), 7, "wg0").unwrap();
        let public = public_direct(
            &[("192.0.2.1", 2, "enp1s0"), ("fe80::1", 2, "enp1s0")],
            &[("45.0.0.0", 24), ("10.8.0.0", 24), ("45.0.0.0", 16)],
        );
        // Вложенные и уже закрытые префиксы не дублируются.
        assert_eq!(public.protected, vec![prefix("45.0.0.0", 16)]);
        let block = policy(vec![vpn], vec![], vec![])
            .with_public_direct(Some(public.clone()))
            .unwrap();
        let commands = block.commands("fixture");
        let rules: Vec<_> = commands
            .iter()
            .filter(|command| command.pointer("/add/rule").is_some())
            .collect();
        let private_drop = rules
            .iter()
            .position(|rule| {
                verdict(rule) == "drop"
                    && rule["add"]["rule"]["expr"][1]
                        == destination(
                            "10.42.1.0".parse().unwrap(),
                            prefix("10.42.1.0", 24).expression(),
                        )
            })
            .unwrap();
        let worker: Vec<_> = rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| owned_by_worker(rule))
            .collect();
        let denied = NON_PUBLIC_PREFIXES.len() + 1;
        assert_eq!(worker.len(), denied + 4 + 4);
        assert_eq!(public.rule_count(), worker.len());
        // Приватные маршруты VPN стоят раньше всего публичного режима.
        assert!(private_drop < worker[0].0);
        // Сначала все drop, затем только accept через шлюз; затем TUN.
        assert!(
            worker[..denied + 4]
                .iter()
                .all(|(_, rule)| verdict(rule) == "drop")
        );
        assert!(
            worker[denied + 4..]
                .iter()
                .all(|(_, rule)| verdict(rule) == "accept")
        );
        let last_worker = worker.last().unwrap().0;
        assert_eq!(rules.len(), last_worker + 2);
        assert_eq!(
            rules[last_worker + 1]["add"]["rule"]["expr"],
            json!([meta("oif", json!(8)), {"accept": null}])
        );
        // Последовательные индексы: между drop и accept нет чужих правил.
        assert!(worker.windows(2).all(|pair| pair[1].0 == pair[0].0 + 1));
        let expr = |index: usize| worker[index].1["add"]["rule"]["expr"].as_array().unwrap();
        assert_eq!(
            expr(0),
            &vec![
                meta("nfproto", json!("ipv4")),
                destination(
                    "0.0.0.0".parse().unwrap(),
                    prefix("0.0.0.0", 8).expression()
                ),
                meta("skuid", json!(987)),
                meta("mark", json!(11)),
                json!({"drop": null}),
            ]
        );
        assert!(worker[..denied].iter().any(|(_, rule)| {
            rule["add"]["rule"]["expr"][1]
                == destination(
                    "45.0.0.0".parse().unwrap(),
                    prefix("45.0.0.0", 16).expression(),
                )
        }));
        assert_eq!(
            expr(denied),
            &vec![
                meta("l4proto", json!("tcp")),
                compare(
                    json!({"payload": {"protocol": "tcp", "field": "dport"}}),
                    json!(53)
                ),
                meta("skuid", json!(987)),
                meta("mark", json!(11)),
                json!({"drop": null}),
            ]
        );
        assert_eq!(
            expr(denied + 3)[1],
            compare(
                json!({"payload": {"protocol": "udp", "field": "dport"}}),
                json!(853)
            )
        );
        assert_eq!(
            expr(denied + 4),
            &vec![
                meta("nfproto", json!("ipv4")),
                json!({"match":{"op":"!=","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"192.0.2.1"}}),
                compare(
                    json!({"rt":{"key":"nexthop","family":"ip"}}),
                    json!("192.0.2.1")
                ),
                meta("oif", json!(2)),
                meta("oifname", json!("enp1s0")),
                meta("l4proto", json!(IPPROTO_TCP)),
                meta("skuid", json!(987)),
                meta("mark", json!(11)),
                json!({"accept": null}),
            ]
        );
        assert_eq!(expr(denied + 7)[0], meta("nfproto", json!("ipv6")));
        assert_eq!(
            expr(denied + 7)[2],
            compare(
                json!({"rt":{"key":"nexthop","family":"ip6"}}),
                json!("fe80::1")
            )
        );
        // Ни одного правила с адресом назначения 0.0.0.0/0 или ::/0.
        assert!(!commands.iter().any(|command| {
            command
                .pointer("/add/rule/expr")
                .and_then(Value::as_array)
                .is_some_and(|expr| {
                    expr.iter()
                        .any(|item| item.pointer("/match/right/prefix/len") == Some(&json!(0)))
                })
        }));

        // Без IPv6 выхода IPv6 drop не нужны: нет и разрешения.
        let ipv4_only = public_direct(&[("192.0.2.1", 2, "enp1s0")], &[]);
        let v4_denied = NON_PUBLIC_PREFIXES
            .iter()
            .filter(|prefix| prefix.address.is_ipv4())
            .count();
        assert_eq!(ipv4_only.rule_count(), v4_denied + 4 + 2);
    }

    #[test]
    fn public_direct_is_serialized_preserved_and_exclusive_with_bound_direct() {
        let public = public_direct(&[("192.0.2.1", 2, "enp1s0")], &[("45.0.0.0", 24)]);
        let base = policy(vec![], vec![], vec![]);
        let block = base
            .clone()
            .with_public_direct(Some(public.clone()))
            .unwrap();
        assert_ne!(block.digest(), base.digest());
        // Без публичного режима поле не сериализуется и не меняет digest.
        assert!(
            serde_json::to_value(&base)
                .unwrap()
                .get("public_direct")
                .is_none()
        );
        let encoded = serde_json::to_value(&block).unwrap();
        assert_eq!(
            encoded["public_direct"],
            json!({"uid":987,"mark":11,
                "exits":[{"gateway":"192.0.2.1","ifindex":2,"ifname":"enp1s0"}],
                "protected":[{"address":"45.0.0.0","length":24}]})
        );
        let restored: PublicBlockPolicy = serde_json::from_value(encoded.clone()).unwrap();
        assert_eq!(restored, block);
        assert_eq!(restored.digest(), block.digest());
        for (field, value) in [
            ("uid", json!(0)),
            ("mark", json!(0)),
            ("exits", json!([])),
            ("unknown", json!(true)),
        ] {
            let mut invalid = encoded.clone();
            invalid["public_direct"][field] = value;
            assert!(serde_json::from_value::<PublicBlockPolicy>(invalid).is_err());
        }
        let updated = block
            .with_additional_transport(&[endpoint("203.0.113.4")])
            .unwrap();
        assert_eq!(updated.public_direct, block.public_direct);

        let bound = direct(prefix("192.0.2.0", 24), 2, "enp1s0");
        assert_eq!(
            block.clone().with_bound_direct(vec![bound]),
            Err(PolicyError::DirectMode)
        );
        assert_eq!(
            base.clone()
                .with_bound_direct(vec![bound])
                .unwrap()
                .with_public_direct(Some(public.clone())),
            Err(PolicyError::DirectMode)
        );
        let mut both = encoded;
        both["bound_direct"] = serde_json::to_value(vec![bound]).unwrap();
        assert!(serde_json::from_value::<PublicBlockPolicy>(both).is_err());
        assert_eq!(block.with_public_direct(None).unwrap(), base);
    }

    #[test]
    fn public_direct_requires_tun_and_physical_exit() {
        let public = |index, name| public_direct(&[("192.0.2.1", index, name)], &[]);
        assert_eq!(
            PublicBlockPolicy::new(1, None, vec![], vec![], vec![], vec![])
                .unwrap()
                .with_public_direct(Some(public(2, "enp1s0"))),
            Err(PolicyError::Interface)
        );
        for (index, name) in [(1, "enp1s0"), (3, "lo"), (8, "tun0")] {
            assert_eq!(
                policy(vec![], vec![], vec![]).with_public_direct(Some(public(index, name))),
                Err(PolicyError::Interface)
            );
        }
        assert_eq!(
            PublicDirect::new(987, 11, vec![], []),
            Err(PolicyError::Limit)
        );
        let exit = DirectExit::new(2, "enp1s0", "192.0.2.1".parse().unwrap()).unwrap();
        assert_eq!(
            PublicDirect::new(0, 11, vec![exit], []),
            Err(PolicyError::Interface)
        );
        assert_eq!(
            PublicDirect::new(987, 0, vec![exit], []),
            Err(PolicyError::Mark)
        );
        for gateway in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "::", "::1", "ff02::1"] {
            assert_eq!(
                DirectExit::new(2, "enp1s0", gateway.parse().unwrap()),
                Err(PolicyError::Gateway)
            );
        }
        assert_eq!(
            DirectExit::new(2, "enp1s0*", "192.0.2.1".parse().unwrap()),
            Err(PolicyError::Interface)
        );
        let too_many: Vec<_> = (0..MAX_BOUND_DIRECT)
            .map(|index| (format!("45.{index}.0.0"), 16))
            .collect();
        assert_eq!(
            PublicDirect::new(
                987,
                11,
                vec![exit],
                too_many
                    .iter()
                    .map(|(address, length)| prefix(address, *length))
            ),
            Err(PolicyError::Limit)
        );
    }

    #[test]
    fn bound_identity_is_additive_and_legacy_codec_stays_canonical() {
        let legacy = PrivateRoute::new(prefix("10.42.1.0", 24), Some(27)).unwrap();
        let old = json!({"prefix":{"address":"10.42.1.0","length":24},"vpn_ifindex":27});
        assert_eq!(serde_json::to_value(legacy).unwrap(), old);
        assert_eq!(
            serde_json::from_value::<PrivateRoute>(old.clone()).unwrap(),
            legacy
        );
        let bound = PrivateRoute::bound(prefix("10.42.1.0", 24), 27, "vpn").unwrap();
        let rules = policy(vec![bound], vec![], vec![]).commands("owned");
        assert_eq!(
            rules[2]["add"]["rule"]["expr"][3],
            meta("oifname", json!("vpn"))
        );
        assert_eq!(
            serde_json::from_value::<PrivateRoute>(serde_json::to_value(bound).unwrap()).unwrap(),
            bound
        );
        for invalid in [
            "",
            ".",
            "..",
            "has space",
            "has:colon",
            "has/slash",
            "0123456789012345",
            "nul\0name",
        ] {
            assert!(PrivateRoute::bound(prefix("10.42.1.0", 24), 27, invalid).is_err());
        }
        let quoted = PrivateRoute::bound(prefix("10.42.1.0", 24), 27, "v\"pn").unwrap();
        assert_eq!(
            serde_json::to_value(quoted).unwrap()["vpn_ifname"],
            json!("v\"pn")
        );
        let mut invalid = old;
        invalid["vpn_ifname"] = json!("vpn");
        invalid["vpn_ifindex"] = Value::Null;
        assert!(serde_json::from_value::<PrivateRoute>(invalid).is_err());
        let legacy_policy = policy(vec![legacy], vec![], vec![]);
        let restored: PublicBlockPolicy =
            serde_json::from_value(serde_json::to_value(&legacy_policy).unwrap()).unwrap();
        assert_eq!(restored.digest(), legacy_policy.digest());
        assert_eq!(
            legacy_policy.digest(),
            [
                55, 195, 79, 50, 98, 85, 84, 40, 210, 111, 52, 177, 3, 169, 43, 98, 57, 147, 117,
                53, 153, 22, 234, 163, 239, 221, 207, 250, 172, 213, 186, 176
            ]
        );
        assert_ne!(
            legacy_policy.digest(),
            policy(vec![bound], vec![], vec![]).digest()
        );
    }
    #[test]
    fn policy_codec_validates_every_nested_constructor_and_unknown_field() {
        let original = policy(
            vec![PrivateRoute::new(prefix("10.0.0.0", 8), Some(7)).unwrap()],
            vec![LanException::new(prefix("192.168.0.0", 16), 2).unwrap()],
            vec![endpoint("192.0.2.1")],
        )
        .with_link_control(vec![2])
        .unwrap();
        let value = serde_json::to_value(&original).unwrap();
        assert_eq!(
            serde_json::from_value::<PublicBlockPolicy>(value.clone()).unwrap(),
            original
        );
        for pointer in [
            "/loopback_ifindex",
            "/tun_ifindex",
            "/private_routes/0/vpn_ifindex",
            "/lan/0/ifindex",
            "/transport/0/port",
            "/transport/0/ifindex",
            "/transport/0/mark",
            "/link_control/0",
        ] {
            let mut invalid = value.clone();
            *invalid.pointer_mut(pointer).unwrap() = 0.into();
            assert!(
                serde_json::from_value::<PublicBlockPolicy>(invalid).is_err(),
                "{pointer}"
            );
        }
        for pointer in [
            "",
            "/private_routes/0",
            "/private_routes/0/prefix",
            "/lan/0",
            "/transport/0",
        ] {
            let mut invalid = value.clone();
            invalid
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("unknown".into(), true.into());
            assert!(
                serde_json::from_value::<PublicBlockPolicy>(invalid).is_err(),
                "{pointer}"
            );
        }
        let mut invalid = value.clone();
        invalid["private_routes"][0]["prefix"]["address"] = "10.0.0.1".into();
        assert!(serde_json::from_value::<PublicBlockPolicy>(invalid).is_err());
        let mut invalid = value.clone();
        invalid["transport"][0]["destination"] = "10.1.2.3".into();
        assert!(serde_json::from_value::<PublicBlockPolicy>(invalid).is_err());
        let mut invalid = value;
        invalid["transport"] = serde_json::Value::Array(vec![invalid["transport"][0].clone(); 129]);
        assert!(serde_json::from_value::<PublicBlockPolicy>(invalid).is_err());
    }
    #[test]
    fn rejects_noncanonical_and_default_prefixes_and_accepts_host_prefixes() {
        for (address, length) in [
            ("10.0.0.1", 24),
            ("10.0.0.0", 0),
            ("10.0.0.0", 33),
            ("fd00::1", 64),
            ("::", 0),
            ("::", 129),
        ] {
            assert_eq!(
                IpPrefix::new(address.parse().expect("Тестовый IP"), length),
                Err(PolicyError::Prefix)
            );
        }
        assert!(IpPrefix::new("192.0.2.1".parse().expect("IP"), 32).is_ok());
        assert!(IpPrefix::new("2001:db8::1".parse().expect("IP"), 128).is_ok());
    }
    #[test]
    fn rejects_zero_interface_port_mark_and_excessive_exceptions() {
        assert_eq!(
            LanException::new(prefix("10.0.0.0", 24), 0),
            Err(PolicyError::Interface)
        );
        assert_eq!(
            PrivateRoute::new(prefix("fd00::", 64), Some(0)),
            Err(PolicyError::Interface)
        );
        assert_eq!(
            PublicBlockPolicy::new(0, None, vec![], vec![], vec![], vec![]),
            Err(PolicyError::Interface)
        );
        assert_eq!(
            PublicBlockPolicy::new(1, Some(0), vec![], vec![], vec![], vec![]),
            Err(PolicyError::Interface)
        );
        let address = "192.0.2.1".parse().expect("IP");
        assert_eq!(
            BoundTransport::new(address, TransportProtocol::Udp, 0, 2, 5, 1),
            Err(PolicyError::Port)
        );
        assert_eq!(
            BoundTransport::new(address, TransportProtocol::Udp, 53, 2, 5, 0),
            Err(PolicyError::Mark)
        );
        assert_eq!(
            PublicBlockPolicy::new(
                1,
                None,
                vec![],
                vec![],
                vec![endpoint("192.0.2.1"); 129],
                vec![]
            ),
            Err(PolicyError::Limit)
        );
    }
    #[test]
    fn private_destinations_cannot_bypass_vpn_through_service_exception() {
        for (cidr, length, destination) in [("10.0.0.0", 8, "10.2.3.4"), ("fd00::", 8, "fd12::1")] {
            let private = vec![PrivateRoute::new(prefix(cidr, length), Some(7)).expect("VPN")];
            assert_eq!(
                PublicBlockPolicy::new(
                    1,
                    None,
                    private.clone(),
                    vec![],
                    vec![endpoint(destination)],
                    vec![]
                ),
                Err(PolicyError::PrivateTransport)
            );
            assert_eq!(
                PublicBlockPolicy::new(
                    1,
                    None,
                    private,
                    vec![],
                    vec![],
                    vec![endpoint(destination)]
                ),
                Err(PolicyError::PrivateTransport)
            );
        }
    }
    #[test]
    fn private_guard_precedes_lan_and_tun_and_uses_longest_prefix() {
        let rules = policy(
            vec![
                PrivateRoute::new(prefix("10.0.0.0", 8), Some(7)).expect("VPN"),
                PrivateRoute::new(prefix("10.1.0.0", 16), None).expect("VPN"),
            ],
            vec![LanException::new(prefix("10.0.0.0", 8), 2).expect("LAN")],
            vec![],
        )
        .commands("owned");
        assert_eq!(rules[0]["add"]["chain"]["policy"], "drop");
        assert_eq!(rules[0]["add"]["chain"]["family"], "inet");
        assert_eq!(rules[0]["add"]["chain"]["prio"], 0);
        assert_eq!(
            rules[2]["add"]["rule"]["expr"][1]["match"]["right"],
            json!({"prefix": {"addr":"10.1.0.0", "len":16}})
        );
        assert_eq!(rules[2]["add"]["rule"]["expr"][2], json!({"drop":null}));
        assert_eq!(rules[3]["add"]["rule"]["expr"][2]["match"]["right"], 7);
        assert_eq!(rules[4]["add"]["rule"]["expr"][2], json!({"drop":null}));
        // DNS и DoT мимо TUN закрыты раньше разрешения LAN.
        let mut guarded = Vec::new();
        for rule in &rules[5..9] {
            let expr = &rule["add"]["rule"]["expr"];
            assert_eq!(
                expr[0],
                json!({"match":{"op":"!=","left":{"meta":{"key":"oif"}},"right":8}})
            );
            assert_eq!(expr[1]["match"]["left"]["meta"]["key"], "l4proto");
            assert_eq!(expr[2]["match"]["left"]["payload"]["field"], "dport");
            assert_eq!(expr[3], json!({"drop":null}));
            guarded.push((
                expr[1]["match"]["right"].as_str().unwrap().to_owned(),
                expr[2]["match"]["right"].as_u64().unwrap(),
            ));
        }
        guarded.sort_unstable();
        assert_eq!(
            guarded,
            [
                ("tcp".to_owned(), 53),
                ("tcp".to_owned(), 853),
                ("udp".to_owned(), 53),
                ("udp".to_owned(), 853)
            ]
        );
        let lan = &rules[9]["add"]["rule"]["expr"];
        assert_eq!(
            lan[2],
            json!({"match":{"op":"==","left":{"rt":{"key":"nexthop","family":"ip"}},"right":{"prefix":{"addr":"10.0.0.0","len":8}}}})
        );
        assert_eq!(lan[3]["match"]["right"], 2);
        assert_eq!(lan[4], json!({"accept":null}));
        assert_eq!(rules[10]["add"]["rule"]["expr"][0]["match"]["right"], 8);
        assert_eq!(rules.len(), 11);
    }
    #[test]
    fn dns_guard_exists_only_with_lan_and_counts_toward_budget() {
        let without = policy(vec![], vec![], vec![]).commands("owned");
        assert!(without.iter().all(|rule| {
            rule["add"]["rule"]["expr"]
                .as_array()
                .is_none_or(|expr| !expr.contains(&json!({"drop":null})))
        }));
        let lan = vec![LanException::new(prefix("192.168.1.0", 24), 2).unwrap()];
        // 1 LAN + 4 правила DNS + 123 транспорта = 128.
        let fits = (0..123u32)
            .map(|offset| endpoint(&std::net::Ipv4Addr::from(0xc000_0200 + offset).to_string()))
            .collect::<Vec<_>>();
        assert!(
            PublicBlockPolicy::new(1, Some(8), vec![], lan.clone(), fits.clone(), vec![]).is_ok()
        );
        let mut over = fits;
        over.push(endpoint("198.51.100.1"));
        assert_eq!(
            PublicBlockPolicy::new(1, Some(8), vec![], lan.clone(), over, vec![]),
            Err(PolicyError::Limit)
        );
        // Без TUN (standalone) DNS к LAN закрыт целиком.
        let standalone = PublicBlockPolicy::new(1, None, vec![], lan, vec![], vec![])
            .unwrap()
            .commands("owned");
        let guard = standalone
            .iter()
            .filter(|rule| {
                rule["add"]["rule"]["expr"].as_array().is_some_and(|expr| {
                    expr.last() == Some(&json!({"drop":null})) && expr.len() == 3
                })
            })
            .count();
        assert_eq!(guard, 4);
    }
    #[test]
    fn endpoint_has_complete_identity_and_ipv6_destination() {
        let rules = policy(vec![], vec![], vec![endpoint("2001:db8::1")]).commands("owned");
        let expr = &rules[2]["add"]["rule"]["expr"];
        assert_eq!(expr[0]["match"]["right"], "ipv6");
        assert_eq!(expr[1]["match"]["left"]["payload"]["protocol"], "ip6");
        assert_eq!(expr[2]["match"]["right"], 2);
        assert_eq!(expr[3]["match"]["right"], "tcp");
        assert_eq!(expr[4]["match"]["right"], 443);
        assert_eq!(expr[5]["match"]["left"]["meta"]["key"], "skuid");
        assert_eq!(expr[5]["match"]["right"], 987);
        assert_eq!(expr[6]["match"]["left"]["meta"]["key"], "mark");
        assert_eq!(expr[6]["match"]["right"], 11);
        assert_eq!(expr[7], json!({"accept":null}));
    }
    #[test]
    fn canonical_order_and_digest_ignore_duplicate_input_and_bind_identity() {
        let a = endpoint("192.0.2.1");
        let b = endpoint("192.0.2.2");
        let first = policy(vec![], vec![], vec![a, b]);
        let second = policy(vec![], vec![], vec![b, a, a]);
        assert_eq!(first.digest(), second.digest());
        assert_eq!(first.commands("a"), second.commands("a"));
        assert_ne!(first.digest(), policy(vec![], vec![], vec![a]).digest());
        assert_ne!(
            first.digest(),
            PublicBlockPolicy::new(1, Some(9), vec![], vec![], vec![a, b], vec![])
                .expect("Policy")
                .digest()
        );
        assert_ne!(first.commands("a"), first.commands("b"));
    }
    #[test]
    fn rejects_ambiguous_private_prefix_binding() {
        let cidr = prefix("fd00::", 8);
        assert_eq!(
            PublicBlockPolicy::new(
                1,
                None,
                vec![
                    PrivateRoute::new(cidr, Some(7)).expect("VPN"),
                    PrivateRoute::new(cidr, None).expect("VPN")
                ],
                vec![],
                vec![],
                vec![]
            ),
            Err(PolicyError::ConflictingPrivateRoute)
        );
    }
    #[test]
    fn link_control_is_explicit_bounded_and_not_generic_icmp() {
        let base = PublicBlockPolicy::new(1, None, vec![], vec![], vec![], vec![]).unwrap();
        let nd = base.clone().with_link_control(vec![3, 2, 3]).unwrap();
        assert_ne!(nd.digest(), base.digest());
        assert_eq!(
            nd.digest(),
            base.clone().with_link_control(vec![2, 3]).unwrap().digest()
        );
        assert_eq!(
            base.clone().with_link_control(vec![0]),
            Err(PolicyError::Interface)
        );
        assert_eq!(base.with_link_control(vec![2; 43]), Err(PolicyError::Limit));
        let rules = nd.commands("fixture");
        assert_eq!(rules.len(), 8);
        for command in &rules[2..] {
            let expr = command["add"]["rule"]["expr"].as_array().unwrap();
            assert_eq!(expr[1]["match"]["right"], 255);
            assert!([133, 135, 136].contains(&expr[2]["match"]["right"].as_u64().unwrap()));
            assert_eq!(expr[3]["match"]["right"], 0);
        }
    }

    #[test]
    fn isolated_loopback_guards_both_addresses_before_general_loopback_accept() {
        let base = PublicBlockPolicy::new(1, Some(8), vec![], vec![], vec![], vec![]).unwrap();
        let legacy = serde_json::to_value(&base).unwrap();
        assert!(legacy.get("isolated_loopback").is_none());
        assert_eq!(
            serde_json::from_value::<PublicBlockPolicy>(legacy).unwrap(),
            base
        );
        let address = std::net::Ipv4Addr::new(127, 42, 7, 9);
        let guarded = base.clone().with_isolated_loopback(address, 987).unwrap();
        let commands = guarded.commands("fixture");
        assert_eq!(commands.len(), 9);
        assert_eq!(
            commands[1]["add"]["rule"]["expr"][2]["match"]["left"]["payload"]["field"],
            "saddr"
        );
        assert_eq!(
            commands[1]["add"]["rule"]["expr"][2]["match"]["right"],
            address.to_string()
        );
        assert_eq!(
            commands[1]["add"]["rule"]["expr"][3],
            meta("skuid", json!(0))
        );
        assert_eq!(
            commands[1]["add"]["rule"]["expr"][4],
            json!({"accept":null})
        );
        assert_eq!(
            commands[2]["add"]["rule"]["expr"][3],
            meta("skuid", json!(987))
        );
        assert_eq!(commands[3]["add"]["rule"]["expr"][3], json!({"drop":null}));
        assert_eq!(
            commands[4]["add"]["rule"]["expr"][2]["match"]["left"]["payload"]["field"],
            "daddr"
        );
        assert_eq!(commands[6]["add"]["rule"]["expr"][3], json!({"drop":null}));
        assert_eq!(commands[7]["add"]["rule"]["expr"][0], meta("oif", json!(1)));

        let encoded = serde_json::to_value(&guarded).unwrap();
        assert_eq!(encoded["isolated_loopback"]["address"], address.to_string());
        assert_eq!(encoded["isolated_loopback"]["worker_uid"], 987);
        let restored: PublicBlockPolicy = serde_json::from_value(encoded).unwrap();
        assert_eq!(restored, guarded);
        let replaced = guarded
            .with_additional_transport(&[endpoint("203.0.113.9")])
            .unwrap();
        assert_eq!(replaced.isolated_loopback, guarded.isolated_loopback);
        assert_eq!(
            replaced.commands("fixture")[1..7],
            guarded.commands("fixture")[1..7]
        );
        assert_ne!(guarded.digest(), base.digest());
    }

    #[test]
    fn isolated_loopback_requires_a_dedicated_address_and_non_root_worker() {
        let base = PublicBlockPolicy::new(1, None, vec![], vec![], vec![], vec![]).unwrap();
        for address in [
            std::net::Ipv4Addr::UNSPECIFIED,
            std::net::Ipv4Addr::LOCALHOST,
            std::net::Ipv4Addr::new(126, 1, 2, 3),
            std::net::Ipv4Addr::new(127, 255, 255, 255),
        ] {
            assert_eq!(
                base.clone().with_isolated_loopback(address, 987),
                Err(PolicyError::LoopbackAddress)
            );
        }
        assert_eq!(
            base.clone()
                .with_isolated_loopback(std::net::Ipv4Addr::new(127, 42, 7, 9), 0),
            Err(PolicyError::Interface)
        );
        assert_eq!(
            base.with_isolated_loopback(std::net::Ipv4Addr::new(127, 42, 7, 9), u32::MAX)
                .unwrap()
                .isolated_loopback
                .unwrap()
                .worker_uid
                .get(),
            u32::MAX
        );
    }
    #[test]
    fn dynamic_replacement_preserves_private_lan_dns_controls_and_aggregate_cap() {
        let base = PublicBlockPolicy::new(
            1,
            Some(8),
            vec![PrivateRoute::new(prefix("10.0.0.0", 8), Some(7)).unwrap()],
            vec![LanException::new(prefix("192.168.0.0", 16), 2).unwrap()],
            vec![endpoint("192.0.2.1")],
            vec![endpoint("192.0.2.53")],
        )
        .unwrap()
        .with_link_control(vec![2])
        .unwrap();
        assert!(base.permits_lan_endpoint("192.168.1.2".parse().unwrap(), 2));
        assert!(!base.permits_lan_endpoint("192.168.1.2".parse().unwrap(), 3));
        let extra = endpoint("203.0.113.9");
        let replaced = base.with_additional_transport(&[extra]).unwrap();
        assert_eq!(replaced.private_routes, base.private_routes);
        assert_eq!(replaced.lan, base.lan);
        assert_eq!(replaced.bootstrap_dns, base.bootstrap_dns);
        assert_eq!(replaced.link_control, base.link_control);
        // 1 приватная сеть + 1 LAN + 4 правила DNS к LAN + 2 транспорта + 3 link control.
        assert_eq!(
            base.with_additional_transport(&vec![extra; 118]),
            Err(PolicyError::Limit)
        );
        assert!(base.with_additional_transport(&vec![extra; 117]).is_ok());
        assert_eq!(
            base.with_additional_transport(&[endpoint("10.1.2.3")]),
            Err(PolicyError::PrivateTransport)
        );
    }
}
