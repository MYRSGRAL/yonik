use super::super::super::physical_links;
use super::*;
use crate::{IpPrefix as NetworkPrefix, LinuxLink, LinuxRoute, NetworkNamespace};

const IFF_UP: u32 = 1;
const IFF_LOOPBACK: u32 = 8;
const ARPHRD_ETHER: u16 = 1;
const ARPHRD_NONE: u16 = 0xfffe;
const RTPROT_KERNEL: u8 = 2;
const RTPROT_STATIC: u8 = 4;
const RT_SCOPE_LINK: u8 = 253;

const LOOPBACK: u32 = 1;
const ETH: u32 = 2;
const WLAN: u32 = 3;
const WG: u32 = 4;
const OWN_TUN: u32 = 5;
const DOCKER: u32 = 6;
const OVPN: u32 = 7;

fn link(index: u32, name: &str, link_type: u16, kind: Option<&[u8]>, flags: u32) -> LinuxLink {
    LinuxLink {
        index,
        link_type,
        flags,
        name: name.as_bytes().to_vec(),
        alias: None,
        mtu: Some(1500),
        master: None,
        parent: None,
        kind: kind.map(Vec::from),
        operational_state: Some(6),
        unknown: vec![],
    }
}

fn route(cidr: &str, index: u32) -> LinuxRoute {
    let (address, length) = cidr.split_once('/').unwrap();
    let address: IpAddr = address.parse().unwrap();
    let unspecified = if address.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    LinuxRoute {
        family: if address.is_ipv4() { 2 } else { 10 },
        destination: NetworkPrefix {
            address,
            length: length.parse().unwrap(),
        },
        source: NetworkPrefix {
            address: unspecified,
            length: 0,
        },
        table: 254,
        preferred_source: None,
        gateway: None,
        output_interface: Some(index),
        input_interface: None,
        priority: None,
        protocol: RTPROT_KERNEL,
        kind: 1,
        scope: if address.is_ipv4() { RT_SCOPE_LINK } else { 0 },
        tos: 0,
        flags: 0,
        multipath: vec![],
        nexthop_id: None,
        unknown: vec![],
    }
}

fn topology(routes: Vec<LinuxRoute>) -> LinuxTopology {
    LinuxTopology {
        namespace: NetworkNamespace {
            device: 1,
            inode: 2,
        },
        links: vec![
            link(LOOPBACK, "lo", 772, None, IFF_UP | IFF_LOOPBACK),
            link(ETH, "eth0", ARPHRD_ETHER, None, IFF_UP),
            link(WLAN, "wlan0", ARPHRD_ETHER, None, IFF_UP),
            link(WG, "wg0", ARPHRD_NONE, Some(b"wireguard"), IFF_UP),
            link(OWN_TUN, "tofu0123abcd", ARPHRD_NONE, Some(b"tun"), IFF_UP),
            link(DOCKER, "docker0", ARPHRD_ETHER, Some(b"bridge"), IFF_UP),
            link(OVPN, "tun0", ARPHRD_NONE, Some(b"tun"), IFF_UP),
        ],
        addresses: vec![],
        routes,
        rules: vec![],
        nexthops: vec![],
    }
}

fn prefix(cidr: &str) -> Prefix {
    let (address, length) = cidr.split_once('/').unwrap();
    (address.parse().unwrap(), length.parse().unwrap())
}

const NO_RESERVED: Reserved<'static> = Reserved {
    networks: &[],
    endpoints: &[],
};
const BOTH: LocalExclusions = LocalExclusions {
    lan: true,
    local_vpn: true,
};

fn refusal(reason: UnsupportedReason) -> Result<LocalExclusionPlan, ServiceError> {
    Err(ServiceError::Refused(reason))
}

#[test]
fn lan_только_on_link_маршруты_физических_линков_с_carrier() {
    let mut via_gateway = route("10.1.0.0/16", ETH);
    via_gateway.gateway = Some("192.168.1.1".parse().unwrap());
    let mut static_route = route("10.2.0.0/16", ETH);
    static_route.protocol = RTPROT_STATIC;
    let mut linkdown = route("172.17.0.0/16", DOCKER);
    linkdown.flags = 16;
    let mut other_table = route("10.3.0.0/16", ETH);
    other_table.table = 100;
    let baseline = topology(vec![
        route("192.168.1.0/24", ETH),
        route("192.168.1.0/24", WLAN),
        route("fd00:1::/64", ETH),
        // Глобальный /64 публичен: LocalNet не должен выводить его из TUN.
        route("2001:db8:1::/64", ETH),
        route("fe80::/64", ETH),
        route("fe80::/64", WLAN),
        via_gateway,
        static_route,
        linkdown,
        other_table,
        route("10.8.0.0/24", WG),
        route("198.18.4.0/30", OWN_TUN),
        route("0.0.0.0/0", ETH),
    ]);
    let plan = LocalExclusionPlan::compute(
        &baseline,
        LocalExclusions {
            lan: true,
            local_vpn: false,
        },
        &NO_RESERVED,
    )
    .unwrap();
    assert_eq!(
        plan.throw_prefixes(),
        [
            prefix("192.168.1.0/24"),
            prefix("fd00:1::/64"),
            prefix("fe80::/64")
        ]
    );
    // Link-local IPv6 привязан к линку: правила DNS для него не работают.
    assert_eq!(
        plan.lan_dns_prefixes(),
        [prefix("192.168.1.0/24"), prefix("fd00:1::/64")]
    );
    assert!(plan.private_routes().unwrap().is_empty());
    let exceptions = plan.lan_exceptions().unwrap();
    let expected = [
        ("192.168.1.0/24", ETH),
        ("192.168.1.0/24", WLAN),
        ("fd00:1::/64", ETH),
        ("fe80::/64", ETH),
        ("fe80::/64", WLAN),
        ("224.0.0.251/32", ETH),
        ("224.0.0.251/32", WLAN),
        ("ff02::fb/128", ETH),
        ("ff02::fb/128", WLAN),
    ]
    .map(|(cidr, index)| {
        let (address, length) = prefix(cidr);
        LanException::new(IpPrefix::new(address, length).unwrap(), index).unwrap()
    });
    let mut exceptions = exceptions;
    exceptions.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(exceptions, expected);
}

fn lan_only(baseline: &LinuxTopology) -> Result<LocalExclusionPlan, ServiceError> {
    LocalExclusionPlan::compute(
        baseline,
        LocalExclusions {
            lan: true,
            local_vpn: false,
        },
        &NO_RESERVED,
    )
}

#[test]
fn публичная_или_широкая_on_link_сеть_не_выходит_из_tun() {
    // TunnelCrack LocalNet: DHCP-маска 128.0.0.0, точечная /20 на чужой
    // сервис, публичный сегмент IPoE, rogue RA с PIO 2000::/3.
    for cidr in [
        "0.0.0.0/1",
        "10.0.0.0/1",
        "1.0.0.0/8",
        "8.0.0.0/7",
        "95.0.0.0/22",
        "149.154.160.0/20",
        "100.64.0.0/10",
        "172.0.0.0/8",
        "192.168.0.0/15",
        "2000::/3",
        "2001:db8:1::/64",
        "fc00::/6",
    ] {
        let baseline = topology(vec![route(cidr, ETH), route("fe80::/64", ETH)]);
        let plan = lan_only(&baseline).unwrap();
        assert!(plan.is_empty(), "{cidr}");
        assert!(plan.lan_exceptions().unwrap().is_empty(), "{cidr}");
    }
    let baseline = topology(vec![
        route("192.168.1.0/24", ETH),
        route("10.0.0.0/8", WLAN),
        route("169.254.0.0/16", WLAN),
        route("fd12:3456::/64", ETH),
        route("fe80::/64", ETH),
        route("95.0.0.0/22", ETH),
        route("2000::/3", ETH),
    ]);
    assert_eq!(
        lan_only(&baseline).unwrap().throw_prefixes(),
        [
            prefix("10.0.0.0/8"),
            prefix("169.254.0.0/16"),
            prefix("192.168.1.0/24"),
            prefix("fd12:3456::/64"),
            prefix("fe80::/64"),
        ]
    );
}

#[test]
fn порты_моста_и_link_local_контейнеров_не_расходуют_бюджет() {
    const VETH_FIRST: u32 = 100;
    let host = |veths: u32| {
        let mut routes = vec![
            route("192.168.1.0/24", WLAN),
            route("fe80::/64", WLAN),
            route("172.17.0.0/16", DOCKER),
            route("fe80::/64", DOCKER),
        ];
        let mut baseline = topology(Vec::new());
        for index in VETH_FIRST..VETH_FIRST + veths {
            let mut veth = link(
                index,
                &format!("veth{index}"),
                ARPHRD_ETHER,
                Some(b"veth"),
                IFF_UP,
            );
            veth.master = Some(DOCKER);
            baseline.links.push(veth);
            routes.push(route("fe80::/64", index));
        }
        // veth без моста только с link-local тоже не LAN.
        baseline.links.push(link(
            VETH_FIRST - 1,
            "vethlone",
            ARPHRD_ETHER,
            Some(b"veth"),
            IFF_UP,
        ));
        routes.push(route("fe80::/64", VETH_FIRST - 1));
        baseline.routes = routes;
        baseline
    };
    let single = lan_only(&host(1)).unwrap().lan_exceptions().unwrap();
    let baseline = host(25);
    let plan = lan_only(&baseline).unwrap();
    let exceptions = plan.lan_exceptions().unwrap();
    assert_eq!(exceptions.len(), single.len());
    // wlan0 и docker0: две сети, fe80 и две группы mDNS на каждом.
    assert_eq!(exceptions.len(), 8);
    // Пробная сборка из Prepare укладывается в лимит nftables.
    super::super::session_block_policy(
        LOOPBACK,
        VETH_FIRST + 100,
        physical_links(&baseline).into_iter().collect(),
        plan.private_routes().unwrap(),
        exceptions,
        vec![],
        vec![],
        &super::super::DirectEgress::default(),
    )
    .unwrap();
}

#[test]
fn vpn_подсети_привязаны_к_своему_интерфейсу_и_не_берут_свой_tun() {
    let baseline = topology(vec![
        route("10.8.0.0/24", WG),
        route("fd00:8::/64", WG),
        route("10.9.0.0/16", OVPN),
        // Link-local и маршруты по умолчанию не являются подсетью VPN.
        route("fe80::/64", OVPN),
        route("169.254.0.0/16", OVPN),
        route("0.0.0.0/1", OVPN),
        route("128.0.0.0/1", OVPN),
        route("198.18.4.0/30", OWN_TUN),
        route("192.168.1.0/24", ETH),
    ]);
    let plan = LocalExclusionPlan::compute(
        &baseline,
        LocalExclusions {
            lan: false,
            local_vpn: true,
        },
        &NO_RESERVED,
    )
    .unwrap();
    assert_eq!(
        plan.throw_prefixes(),
        [
            prefix("10.8.0.0/24"),
            prefix("10.9.0.0/16"),
            prefix("fd00:8::/64")
        ]
    );
    assert!(plan.lan_dns_prefixes().is_empty());
    assert!(plan.lan_exceptions().unwrap().is_empty());
    let mut routes = plan.private_routes().unwrap();
    routes.sort_unstable();
    let mut expected = [
        ("10.8.0.0/24", WG, "wg0"),
        ("10.9.0.0/16", OVPN, "tun0"),
        ("fd00:8::/64", WG, "wg0"),
    ]
    .map(|(cidr, index, name)| {
        let (address, length) = prefix(cidr);
        PrivateRoute::bound(IpPrefix::new(address, length).unwrap(), index, name).unwrap()
    })
    .to_vec();
    expected.sort_unstable();
    assert_eq!(routes, expected);
}

#[test]
fn широкая_подсеть_vpn_отклоняется_с_причиной() {
    for cidr in [
        "10.0.0.0/7",
        "64.0.0.0/2",
        "2000::/3",
        "fc00::/15",
        // Публичные подсети VPN — только узкие (/16 и /32).
        "1.0.0.0/8",
        "8.8.0.0/15",
        "2a02::/16",
        "2001:db8::/31",
    ] {
        let baseline = topology(vec![route(cidr, WG)]);
        assert_eq!(
            LocalExclusionPlan::compute(&baseline, BOTH, &NO_RESERVED),
            refusal(UnsupportedReason::LocalExclusionTooBroad),
            "{cidr}"
        );
    }
    for cidr in [
        "10.0.0.0/8",
        "100.64.0.0/10",
        "fc00::/16",
        "8.8.0.0/16",
        "2001:db8::/32",
    ] {
        let baseline = topology(vec![route(cidr, WG)]);
        assert!(
            LocalExclusionPlan::compute(&baseline, BOTH, &NO_RESERVED).is_ok(),
            "{cidr}"
        );
    }
    // Без запроса local_vpn широкий маршрут другого VPN ни на что не влияет.
    let baseline = topology(vec![route("10.0.0.0/7", WG)]);
    assert!(
        LocalExclusionPlan::compute(
            &baseline,
            LocalExclusions {
                lan: true,
                local_vpn: false
            },
            &NO_RESERVED
        )
        .is_ok()
    );
}

#[test]
fn подсеть_vpn_не_пересекает_туннель_прокси_и_dns() {
    let baseline = topology(vec![route("10.8.0.0/16", WG)]);
    let tun = [prefix("10.8.4.0/30")];
    let pools = [prefix("10.0.0.0/8")];
    let proxy = ["10.8.0.5".parse().unwrap()];
    let resolver = ["10.8.255.53".parse().unwrap()];
    for reserved in [
        Reserved {
            networks: &tun,
            endpoints: &[],
        },
        Reserved {
            networks: &pools,
            endpoints: &[],
        },
        Reserved {
            networks: &[],
            endpoints: &proxy,
        },
        Reserved {
            networks: &[],
            endpoints: &resolver,
        },
    ] {
        assert_eq!(
            LocalExclusionPlan::compute(&baseline, BOTH, &reserved),
            refusal(UnsupportedReason::LocalExclusionOverlap)
        );
    }
    // Адрес прокси вне подсети и LAN с прокси внутри не отклоняются (ADR-015).
    let baseline = topology(vec![route("10.8.0.0/16", WG), route("192.168.1.0/24", ETH)]);
    let outside = ["192.168.1.10".parse().unwrap()];
    assert!(
        LocalExclusionPlan::compute(
            &baseline,
            BOTH,
            &Reserved {
                networks: &[],
                endpoints: &outside,
            }
        )
        .is_ok()
    );
}

#[test]
fn лимиты_исключений_отказывают_причиной() {
    let vpn = (0..=MAX_VPN_PREFIXES as u8)
        .map(|octet| route(&format!("10.{octet}.0.0/16"), WG))
        .collect();
    assert_eq!(
        LocalExclusionPlan::compute(&topology(vpn), BOTH, &NO_RESERVED),
        refusal(UnsupportedReason::LocalExclusionLimit)
    );
    let fits = (0..MAX_VPN_PREFIXES as u8)
        .map(|octet| route(&format!("10.{octet}.0.0/16"), WG))
        .collect();
    assert!(LocalExclusionPlan::compute(&topology(fits), BOTH, &NO_RESERVED).is_ok());
    let lan = (0..=MAX_LAN_PREFIXES as u8)
        .map(|octet| route(&format!("192.168.{octet}.0/24"), ETH))
        .collect();
    assert_eq!(
        LocalExclusionPlan::compute(&topology(lan), BOTH, &NO_RESERVED),
        refusal(UnsupportedReason::LocalExclusionLimit)
    );
}

#[test]
fn без_намерения_исключений_нет() {
    let baseline = topology(vec![route("10.8.0.0/24", WG), route("192.168.1.0/24", ETH)]);
    let plan =
        LocalExclusionPlan::compute(&baseline, LocalExclusions::default(), &NO_RESERVED).unwrap();
    assert!(plan.is_empty());
    assert!(plan.throw_prefixes().is_empty());
}

/// Namespace-смоук (`tools/managed_network_smoke.py --case local-exclusions`):
/// настоящие throw, правила LAN DNS и nftables сессии на LAN и VPN.
#[tokio::test]
#[ignore = "Требует отдельную user/net namespace и YONIK_NFT_TEST_HOST_NETNS"]
async fn real_namespace_local_exclusions_capture_and_guard() {
    use crate::{
        helper::SessionNetworkPlan,
        managed_network::{Journal, Ownership, nft::NftExecutor, tun::TunExecutor},
    };
    use std::{
        fs,
        net::{SocketAddr, UdpSocket},
        num::NonZeroU32,
        os::unix::fs::PermissionsExt,
        process::Command,
        time::Duration,
    };

    let ip = |arguments: &[&str]| {
        let output = Command::new("/usr/bin/ip")
            .args(arguments)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    let route_device = |arguments: &[&str]| -> String {
        let mut command = vec!["-j", "route", "get"];
        command.extend_from_slice(arguments);
        let value: serde_json::Value = serde_json::from_slice(&ip(&command)).unwrap();
        value[0]["dev"].as_str().unwrap().to_owned()
    };
    ip(&["link", "set", "lo", "up"]);
    ip(&["link", "add", "lan0", "type", "dummy"]);
    ip(&["link", "set", "lan0", "up"]);
    ip(&["-4", "addr", "add", "192.168.77.1/24", "dev", "lan0"]);
    ip(&["-6", "addr", "add", "fd00:77::1/64", "dev", "lan0", "nodad"]);
    ip(&[
        "-4",
        "route",
        "add",
        "default",
        "via",
        "192.168.77.254",
        "dev",
        "lan0",
    ]);
    // VPN — L3 TUN с подключённой очередью: пакеты в подсеть видны тесту.
    ip(&["tuntap", "add", "dev", "vpn0", "mode", "tun"]);
    let vpn_queue = yonik_nsfs::tun::Queue::open("vpn0", yonik_nsfs::tun::Framing::Plain).unwrap();
    ip(&["link", "set", "vpn0", "up"]);
    ip(&["-4", "addr", "add", "10.77.0.1/16", "dev", "vpn0"]);

    let (_operation, cancel) = crate::Cancellation::new();
    let snapshot = || {
        let mut cancel = cancel.clone();
        async move {
            crate::read_topology(&mut cancel, Duration::from_secs(3))
                .await
                .unwrap()
        }
    };
    let baseline = snapshot().await;
    let owner = Ownership::new(
        rustix::process::getuid().as_raw(),
        77,
        99,
        baseline.namespace.device,
        baseline.namespace.inode,
    )
    .unwrap();
    let mut tun = TunExecutor::isolated_fixture(owner).unwrap();
    let mut nft = NftExecutor::isolated_fixture(owner).unwrap();
    let index_of = |name: &str| {
        baseline
            .links
            .iter()
            .find(|link| link.name == name.as_bytes())
            .unwrap()
            .index
    };
    let lan0 = index_of("lan0");

    let plan = SessionNetworkPlan::reserve(owner, &baseline).unwrap();
    let networks: Vec<_> = plan.tun_prefixes().collect();
    let exclusions = LocalExclusionPlan::compute(
        &baseline,
        BOTH,
        &Reserved {
            networks: &networks,
            endpoints: &["192.0.2.10".parse().unwrap()],
        },
    )
    .unwrap();
    let throw = exclusions.throw_prefixes();
    for expected in ["10.77.0.0/16", "192.168.77.0/24", "fd00:77::/64"] {
        assert!(throw.contains(&prefix(expected)), "{expected}: {throw:?}");
    }
    let plan = plan
        .with_throw_routes(&throw)
        .unwrap()
        .with_lan_dns(&baseline, &exclusions.lan_dns_prefixes())
        .unwrap();
    let path = std::env::temp_dir().join(format!("yonik-local-exclusions-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let mut journal = Journal::open(&path, owner).unwrap();
    let index = plan.configure(&mut tun, &mut journal).await.unwrap();
    plan.capture(&mut tun, &mut journal, index).await.unwrap();
    plan.verify_external(&baseline, snapshot().await, &journal, index)
        .unwrap();
    let current = snapshot().await;
    let tun_name = String::from_utf8(
        current
            .links
            .iter()
            .find(|link| link.index == index)
            .unwrap()
            .name
            .clone(),
    )
    .unwrap();
    let mark = format!("{:#x}", plan.socket_mark());

    // Маршрутизация: исключения мимо TUN, DNS к LAN и остальное — в TUN.
    assert_eq!(route_device(&["192.168.77.5"]), "lan0");
    assert_eq!(
        route_device(&["192.168.77.5", "ipproto", "tcp", "dport", "443"]),
        "lan0"
    );
    assert_eq!(route_device(&["10.77.0.5"]), "vpn0");
    assert_eq!(
        route_device(&["10.77.0.5", "ipproto", "udp", "dport", "53"]),
        "vpn0"
    );
    for protocol in ["udp", "tcp"] {
        assert_eq!(
            route_device(&["192.168.77.5", "ipproto", protocol, "dport", "53"]),
            tun_name
        );
        assert_eq!(
            route_device(&["fd00:77::5", "ipproto", protocol, "dport", "53"]),
            tun_name
        );
        // Сокеты worker не возвращаются в собственный TUN.
        assert_eq!(
            route_device(&[
                "192.168.77.5",
                "ipproto",
                protocol,
                "dport",
                "53",
                "mark",
                &mark
            ]),
            "lan0"
        );
    }
    assert_eq!(route_device(&["fd00:77::5"]), "lan0");
    assert_eq!(route_device(&["198.51.100.7"]), tun_name);
    assert_eq!(route_device(&["198.51.100.7", "mark", &mark]), "lan0");

    // Kill switch сессии с исключениями.
    let policy = super::super::session_block_policy(
        super::super::baseline_loopback(&baseline).unwrap(),
        index,
        physical_links(&baseline).into_iter().collect(),
        exclusions.private_routes().unwrap(),
        exclusions.lan_exceptions().unwrap(),
        vec![],
        vec![],
        &super::super::DirectEgress::default(),
    )
    .unwrap();
    nft.apply_durable_public_policy(&mut journal, 1, 0x51, policy)
        .await
        .unwrap();
    let send = |destination: &str, port: u16, bound: Option<u32>| {
        let destination: SocketAddr = (destination.parse::<IpAddr>().unwrap(), port).into();
        let socket = UdpSocket::bind(if destination.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .unwrap();
        if let Some(index) = bound {
            yonik_nsfs::socket_namespace::bind_unconnected_private_dns_socket(
                &socket,
                NonZeroU32::new(index).unwrap(),
                0,
            )
            .unwrap();
        }
        socket.send_to(b"yonik", destination).map(|_| ())
    };
    let denied = |result: std::io::Result<()>| {
        result.is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
    };
    // LAN открыт, но не DNS мимо TUN (сокет, привязанный к uplink).
    send("192.168.77.5", 9, None).unwrap();
    send("fd00:77::5", 9, None).unwrap();
    assert!(denied(send("192.168.77.5", 53, Some(lan0))));
    assert!(denied(send("192.168.77.5", 853, Some(lan0))));
    send("192.168.77.5", 9, Some(lan0)).unwrap();
    // Подсеть VPN доступна через свой интерфейс: пакет доходит до очереди VPN.
    send("10.77.0.5", 9, None).unwrap();
    let mut received = false;
    let mut buffer = [0; 2048];
    for _ in 0..50 {
        match rustix::io::read(vpn_queue.as_fd(), &mut buffer) {
            Ok(length)
                if length >= 20 && buffer[0] >> 4 == 4 && buffer[16..20] == [10, 77, 0, 5] =>
            {
                received = true;
                break;
            }
            Ok(_) => continue,
            Err(rustix::io::Errno::AGAIN) => tokio::time::sleep(Duration::from_millis(20)).await,
            Err(error) => panic!("Чтение очереди VPN: {error}"),
        }
    }
    assert!(received, "Пакет в подсеть VPN не дошёл до её интерфейса");
    // VPN упал: маршрут к подсети ведёт в uplink, nft сбрасывает трафик.
    ip(&["link", "set", "vpn0", "down"]);
    assert_eq!(route_device(&["10.77.0.5"]), "lan0");
    assert!(denied(send("10.77.0.5", 9, None)));
    assert!(denied(send("10.77.0.5", 9, Some(lan0))));

    nft.unlock_durable_public_policy(&mut journal, 1)
        .await
        .unwrap();
    plan.cleanup_after_worker(&mut tun, &mut journal, index)
        .await
        .unwrap();
    assert!(journal.records().is_empty());
    let after = snapshot().await;
    assert!(
        after
            .rules
            .iter()
            .all(|rule| rule.table != plan.routing_table() && rule.protocol != Some(253))
    );
    assert!(after.routes.iter().all(|route| route.protocol != 253));
    drop(journal);
    drop(vpn_queue);
    fs::remove_file(path.join("journal.json")).unwrap();
    fs::remove_dir(path).unwrap();
}
