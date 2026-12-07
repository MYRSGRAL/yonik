//! Исключения LAN и подсетей других VPN из захвата TUN (ADR-015).
//!
//! Клиент передаёт только намерение, префиксы helper берёт из своего снимка
//! сети. Исключённый трафик не входит в TUN (throw-маршруты в таблице сессии),
//! а nftables ограничивает его выход: подсеть VPN — только через интерфейс
//! этого VPN (при его падении трафик сбрасывается), LAN — только через свой
//! uplink и без DNS/DoT. В политику ядра прокси префиксы не попадают.
use super::super::{ipv6_link_local, on_link_lan_routes};
use crate::{
    LinuxTopology,
    helper::{LocalExclusions, ServiceError, UnsupportedReason},
    managed_network::firewall::{IpPrefix, LanException, PolicyError, PrivateRoute},
    network::local_vpn_split_routes,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

/// Подсетей других VPN; вместе с LAN укладывается в 64 throw-маршрута.
pub(super) const MAX_VPN_PREFIXES: usize = 32;
/// Различных префиксов LAN: на каждый по два правила DNS в RPDB.
pub(super) const MAX_LAN_PREFIXES: usize = crate::helper::session_network::MAX_LAN_DNS_PREFIXES;
/// Пар «префикс, линк» LAN: один префикс (например, fe80::/64) есть на каждом uplink.
pub(super) const MAX_LAN_ENTRIES: usize = 32;
/// Самая широкая подсеть VPN внутри `VPN_PRIVATE_RANGES`.
const MIN_VPN_IPV4_PREFIX: u8 = 8;
const MIN_VPN_IPV6_PREFIX: u8 = 16;
/// Самая широкая подсеть VPN с публичными адресами: маршруты другого VPN может
/// поднять и пользователь (NetworkManager без пароля), а /8 вывел бы из
/// туннеля заметную часть интернета.
const MIN_PUBLIC_VPN_IPV4_PREFIX: u8 = 16;
const MIN_PUBLIC_VPN_IPV6_PREFIX: u8 = 32;
/// Непубличные адреса, обычные для VPN: RFC 1918, CGNAT и ULA.
const VPN_PRIVATE_RANGES: [Prefix; 5] = [
    (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
    (IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
    (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
    (IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10),
    (IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
];
/// Группы mDNS: обнаружение принтеров и устройств в LAN.
const MDNS_IPV4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_IPV6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);

type Prefix = (IpAddr, u8);

#[derive(Clone, PartialEq, Eq)]
struct VpnExclusion {
    prefix: Prefix,
    ifindex: u32,
    ifname: String,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct LanEntry {
    prefix: Prefix,
    ifindex: u32,
}

/// Неизменяемый результат Prepare: из него собираются throw-маршруты, правила
/// LAN DNS и исключения nftables одной сессии.
#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct LocalExclusionPlan {
    vpn: Vec<VpnExclusion>,
    lan: Vec<LanEntry>,
}
impl std::fmt::Debug for LocalExclusionPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalExclusionPlan(<скрыто>)")
    }
}

/// Адреса, которые подсеть другого VPN не может забрать у сессии.
pub(super) struct Reserved<'a> {
    /// Собственные адреса TUN и fake-пулы.
    pub(super) networks: &'a [Prefix],
    /// Адрес прокси и DNS-серверы bootstrap.
    pub(super) endpoints: &'a [IpAddr],
}

impl LocalExclusionPlan {
    pub(super) fn compute(
        baseline: &LinuxTopology,
        request: LocalExclusions,
        reserved: &Reserved<'_>,
    ) -> Result<Self, ServiceError> {
        let mut plan = Self::default();
        if request.local_vpn {
            plan.vpn = vpn_exclusions(baseline, reserved)?;
        }
        if request.lan {
            plan.lan = lan_entries(baseline)?;
        }
        Ok(plan)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.vpn.is_empty() && self.lan.is_empty()
    }

    /// Все исключённые префиксы для throw-маршрутов таблицы TUN.
    pub(super) fn throw_prefixes(&self) -> Vec<Prefix> {
        let prefixes: BTreeSet<_> = self
            .vpn
            .iter()
            .map(|vpn| vpn.prefix)
            .chain(self.lan.iter().map(|lan| lan.prefix))
            .collect();
        prefixes.into_iter().collect()
    }

    /// Префиксы LAN, DNS к которым возвращается в TUN. Link-local IPv6
    /// пропускается: сокет к нему всегда привязан к линку, и таблица TUN для
    /// него не подходит; такой DNS закрыт в nftables.
    pub(super) fn lan_dns_prefixes(&self) -> Vec<Prefix> {
        let prefixes: BTreeSet<_> = self
            .lan
            .iter()
            .map(|lan| lan.prefix)
            .filter(|&(address, _)| !ipv6_link_local(address))
            .collect();
        prefixes.into_iter().collect()
    }

    /// Подсети VPN: accept только через интерфейс VPN, затем drop.
    pub(super) fn private_routes(&self) -> Result<Vec<PrivateRoute>, PolicyError> {
        self.vpn
            .iter()
            .map(|vpn| {
                let (address, length) = vpn.prefix;
                PrivateRoute::bound(IpPrefix::new(address, length)?, vpn.ifindex, &vpn.ifname)
            })
            .collect()
    }

    /// On-link сети LAN и группы mDNS на тех же линках.
    pub(super) fn lan_exceptions(&self) -> Result<Vec<LanException>, PolicyError> {
        let mut groups = BTreeSet::new();
        for entry in &self.lan {
            let group = match entry.prefix.0 {
                IpAddr::V4(_) => (IpAddr::V4(MDNS_IPV4), 32),
                IpAddr::V6(_) => (IpAddr::V6(MDNS_IPV6), 128),
            };
            groups.insert(LanEntry {
                prefix: group,
                ifindex: entry.ifindex,
            });
        }
        self.lan
            .iter()
            .chain(&groups)
            .map(|entry| {
                let (address, length) = entry.prefix;
                LanException::new(IpPrefix::new(address, length)?, entry.ifindex)
            })
            .collect()
    }
}

fn vpn_exclusions(
    baseline: &LinuxTopology,
    reserved: &Reserved<'_>,
) -> Result<Vec<VpnExclusion>, ServiceError> {
    let routes = local_vpn_split_routes(&baseline.links, &baseline.routes)
        .map_err(|_| ServiceError::Refused(UnsupportedReason::LocalExclusionLimit))?;
    let mut result = Vec::new();
    for (prefix, ifindex) in routes {
        let prefix = (prefix.address, prefix.length);
        // Link-local относится к самому линку и подсетью VPN не является.
        if ipv6_link_local(prefix.0) || matches!(prefix.0, IpAddr::V4(ip) if ip.is_link_local()) {
            continue;
        }
        let private = VPN_PRIVATE_RANGES
            .iter()
            .any(|&range| prefix.1 >= range.1 && overlaps(range, prefix));
        let minimum = match (prefix.0.is_ipv4(), private) {
            (true, true) => MIN_VPN_IPV4_PREFIX,
            (true, false) => MIN_PUBLIC_VPN_IPV4_PREFIX,
            (false, true) => MIN_VPN_IPV6_PREFIX,
            (false, false) => MIN_PUBLIC_VPN_IPV6_PREFIX,
        };
        if prefix.1 < minimum {
            return Err(ServiceError::Refused(
                UnsupportedReason::LocalExclusionTooBroad,
            ));
        }
        if reserved
            .networks
            .iter()
            .any(|&network| overlaps(network, prefix))
            || reserved
                .endpoints
                .iter()
                .any(|&address| overlaps(prefix, host(address)))
        {
            return Err(ServiceError::Refused(
                UnsupportedReason::LocalExclusionOverlap,
            ));
        }
        let link = baseline
            .links
            .iter()
            .find(|link| link.index == ifindex)
            .ok_or(ServiceError::Unavailable)?;
        let ifname = String::from_utf8(link.name.clone()).map_err(|_| ServiceError::Unavailable)?;
        result.push(VpnExclusion {
            prefix,
            ifindex,
            ifname,
        });
    }
    if result.len() > MAX_VPN_PREFIXES {
        return Err(ServiceError::Refused(
            UnsupportedReason::LocalExclusionLimit,
        ));
    }
    Ok(result)
}

fn lan_entries(baseline: &LinuxTopology) -> Result<Vec<LanEntry>, ServiceError> {
    let entries: BTreeSet<_> = on_link_lan_routes(baseline)
        .into_iter()
        .map(|(address, length, ifindex)| LanEntry {
            prefix: (address, length),
            ifindex,
        })
        .collect();
    let prefixes: BTreeSet<_> = entries.iter().map(|entry| entry.prefix).collect();
    if prefixes.len() > MAX_LAN_PREFIXES || entries.len() > MAX_LAN_ENTRIES {
        return Err(ServiceError::Refused(
            UnsupportedReason::LocalExclusionLimit,
        ));
    }
    Ok(entries.into_iter().collect())
}

fn host(address: IpAddr) -> Prefix {
    (address, if address.is_ipv4() { 32 } else { 128 })
}

fn overlaps((left, left_len): Prefix, (right, right_len): Prefix) -> bool {
    let length = left_len.min(right_len);
    match (left, right) {
        (IpAddr::V4(left), IpAddr::V4(right)) if length <= 32 => {
            length == 0 || u32::from(left) >> (32 - length) == u32::from(right) >> (32 - length)
        }
        (IpAddr::V6(left), IpAddr::V6(right)) if length <= 128 => {
            length == 0 || u128::from(left) >> (128 - length) == u128::from(right) >> (128 - length)
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "session_exclusions_tests.rs"]
mod tests;
