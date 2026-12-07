use super::*;
use crate::managed_network::firewall::{
    BoundTransport, DHCPCD_CGROUP_PATH, DirectExit, IpPrefix, LanException, PrivateRoute,
    PublicDirect, TransportProtocol,
};

fn policy() -> PublicBlockPolicy {
    PublicBlockPolicy::new(1, None, vec![], vec![], vec![], vec![]).unwrap()
}
fn owner() -> Ownership {
    Ownership::new(1000, 7, 9, 3, 11).unwrap()
}
fn listing(table: &Table, policy: &PublicBlockPolicy) -> Value {
    let mut items = vec![
        json!({"metainfo":{}}),
        json!({"table":{"family":table.family,"name":table.name,"comment":table.comment,"handle":1}}),
    ];
    for (index, command) in policy.commands(&table.name).into_iter().enumerate() {
        let mut item = command["add"].clone();
        let object = item.as_object_mut().unwrap().values_mut().next().unwrap();
        object["handle"] = json!(index + 2);
        items.push(item);
    }
    json!({"nftables":items})
}
fn check(value: &Value, table: &Table, policy: &PublicBlockPolicy) -> Result<(), NftError> {
    verify_rules(
        &serde_json::to_vec(value).unwrap(),
        table,
        policy,
        |name| match name {
            "lo" => Ok(1),
            "test-dhcp" => Ok(7),
            "другой-интерфейс" => Ok(8),
            _ => Err(NftError::Evidence),
        },
    )
    .map(|_| ())
}

#[test]
fn правило_dot_проверяет_cgroup_и_защищает_физический_сокет() {
    let base = PublicBlockPolicy::new(1, Some(8), vec![], vec![], vec![], vec![]).unwrap();
    let mut wire = serde_json::to_value(&base).unwrap();
    wire["resolver_tls"] = json!({
        "uid": 991, "cgroup_id": 2500, "namespace_device": 3, "namespace_inode": 11,
        "endpoints": [
            {"peer": "192.0.2.53:1853", "ifindex": 7, "ifname": "test-dhcp"},
            {"peer": "192.0.2.53:1853", "ifindex": 7, "ifname": "test-dhcp", "protocol": "Udp"},
        ],
    });
    let active: PublicBlockPolicy = serde_json::from_value(wire.clone()).unwrap();
    assert_ne!(base.digest(), active.digest());
    assert_eq!(active.with_additional_transport(&[]).unwrap(), active);
    let table = block_table(owner(), 2, 5, &active);
    let request = request(Action::InstallBlock(&table, &active));
    let commands = request["nftables"].as_array().unwrap();
    assert_eq!(text::render(commands, None), Err(NftError::Evidence));
    let script = String::from_utf8(text::render(commands, Some((2500, 9))).unwrap()).unwrap();
    assert!(script.contains(
        "meta skuid 991 meta mark 0 socket cgroupv2 level 2 \"../../../proc/self/fd/9\" accept"
    ));
    assert!(script.contains("meta l4proto udp udp dport 1853 meta skuid 991"));
    let mut observed = listing(&table, &active);
    assert_eq!(check(&observed, &table, &active), Ok(()));
    let rules = observed["nftables"].as_array_mut().unwrap();
    let position = rules
        .iter()
        .position(|rule| {
            rule["rule"]["expr"].as_array().is_some_and(|expr| {
                expr.iter()
                    .any(|entry| entry.pointer("/match/left/socket").is_some())
            })
        })
        .unwrap();
    let guard = &rules[position + 1]["rule"]["expr"];
    assert_eq!(
        guard.as_array().unwrap().last(),
        Some(&json!({"drop":null}))
    );
    let expr = rules[position]["rule"]["expr"].as_array_mut().unwrap();
    let socket = expr
        .iter_mut()
        .find(|entry| entry.pointer("/match/left/socket").is_some())
        .unwrap();
    socket["match"]["right"] = json!(2501);
    assert_eq!(check(&observed, &table, &active), Err(NftError::Evidence));
    let mut fake_pool = wire.clone();
    fake_pool["resolver_tls"]["endpoints"][0]["peer"] = json!("198.19.224.1:1853");
    assert!(serde_json::from_value::<PublicBlockPolicy>(fake_pool).is_err());
    wire["resolver_tls"]["endpoints"][0]["ifindex"] = json!(8);
    assert!(serde_json::from_value::<PublicBlockPolicy>(wire).is_err());
}

#[tokio::test]
#[ignore = "Требует изолированную network namespace и cgroup службы resolved"]
async fn ядро_nft_подтверждает_точную_cgroup_dot() {
    use std::os::unix::fs::MetadataExt;

    let netns = File::open("/proc/thread-self/ns/net").unwrap();
    let (device, inode) = namespace(&netns).unwrap();
    let host = std::env::var("YONIK_NFT_TEST_HOST_NETNS").unwrap();
    assert_ne!(host, format!("{device}:{inode}"));
    let owner = Ownership::new(1000, 7, 9, device, inode).unwrap();
    let mut executor = NftExecutor::open(owner).unwrap();
    let socket = rustix::net::socket(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::DGRAM,
        None,
    )
    .unwrap();
    let index = |name| rustix::net::netdevice::name_to_index(&socket, name).unwrap();
    let id = std::fs::metadata(format!("/sys/fs/cgroup/{RESOLVED_CGROUP_PATH}"))
        .unwrap()
        .ino();
    let mut wire = serde_json::to_value(
        PublicBlockPolicy::new(
            index("lo"),
            Some(index("dottun0")),
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .unwrap(),
    )
    .unwrap();
    wire["resolver_tls"] = json!({
        "uid": 991, "cgroup_id": id, "namespace_device": device, "namespace_inode": inode,
        "endpoints": [
            {"peer": "192.0.2.53:1853", "ifindex": index("dottest0"), "ifname": "dottest0"},
            {"peer": "[2001:db8::53]:853", "ifindex": index("dottest0"), "ifname": "dottest0"}
        ],
    });
    let policy: PublicBlockPolicy = serde_json::from_value(wire.clone()).unwrap();
    let path = std::env::temp_dir().join(format!("yonik-dot-nft-{}", std::process::id()));
    let mut journal = Journal::open(&path, owner).unwrap();
    executor
        .ensure_public_block(&mut journal, 2, 5, &policy)
        .await
        .unwrap();
    let table = block_table(owner, 2, 5, &policy);
    let (_operation, mut cancel) = crate::Cancellation::new();
    let (_, observed) =
        crate::read_nft_socket_cgroup_matches(&table.name, "output", &mut cancel, DEADLINE)
            .await
            .unwrap();
    assert_eq!(observed.len(), 2);
    assert!(
        observed
            .iter()
            .all(|entry| entry.cgroup_id.get() == id && entry.level == 2)
    );
    wire["resolver_tls"]["cgroup_id"] = json!(id ^ 1);
    let wrong = serde_json::from_value(wire).unwrap();
    assert_eq!(
        executor.verify_public_block(&table, &wrong).await,
        Err(NftError::Evidence)
    );
    executor
        .remove_public_block(&mut journal, 2, &policy)
        .await
        .unwrap();
    drop(journal);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn dhcp_anchor_is_inert_and_rejects_unexpected_kernel_contents() {
    let prefix = IpPrefix::new("192.0.2.0".parse().expect("Префикс"), 24).expect("CIDR");
    let route = PrivateRoute::new(prefix, None).expect("Защита приватной сети");
    let active = PublicBlockPolicy::new(1, Some(8), vec![route], vec![], vec![], vec![])
        .expect("Активная политика");
    let mut wire = serde_json::to_value(&active).expect("Запись политики");
    assert!(wire.get("dhcp_renewal_anchor").is_none());
    wire["dhcp_renewal_anchor"] = json!(true);
    let reserved = serde_json::from_value::<PublicBlockPolicy>(wire.clone())
        .expect("Политика с пустой DHCP-цепочкой");
    assert_ne!(active.digest(), reserved.digest());
    assert_eq!(
        reserved
            .with_additional_transport(&[])
            .expect("Пересобранная политика"),
        reserved
    );
    let table = block_table(owner(), 2, 5, &reserved);
    let original = listing(&table, &reserved);
    assert_eq!(check(&original, &table, &reserved), Ok(()));
    let data = original["nftables"].as_array().expect("Список nftables");
    let set = data
        .iter()
        .position(|object| object.get("set").is_some())
        .expect("Пустой набор DHCP");
    let position = |verdict: &str| {
        data.iter()
            .position(|entry| {
                entry
                    .pointer("/rule/expr")
                    .and_then(Value::as_array)
                    .is_some_and(|expr| expr.iter().any(|item| item.get(verdict).is_some()))
            })
            .expect("Вердикт output")
    };
    assert!(position("drop") < position("jump"));
    let mut populated = original.clone();
    populated["nftables"][set]["set"]["elem"] = json!(["192.0.2.10"]);
    assert_eq!(
        check(&populated, &table, &reserved),
        Err(NftError::Evidence)
    );
    let mut unexpected_rule = original;
    unexpected_rule["nftables"].as_array_mut().expect("Список nftables").push(json!({
        "rule":{"family":"inet","table":table.name,"chain":"dhcp_renewal","handle":200,"expr":[{"accept":null}]}
    }));
    assert_eq!(
        check(&unexpected_rule, &table, &reserved),
        Err(NftError::Evidence)
    );
    wire["tun_ifindex"] = Value::Null;
    assert!(serde_json::from_value::<PublicBlockPolicy>(wire).is_err());
}

#[test]
fn dhcp_rule_keeps_cgroup_inode_in_durable_identity() {
    let mut policy = serde_json::to_value(
        PublicBlockPolicy::new(1, Some(8), vec![], vec![], vec![], vec![])
            .expect("Активная политика"),
    )
    .expect("Запись политики");
    policy["dhcp_renewal_anchor"] = json!(true);
    policy["dhcp_renewal_rule"] = json!({
        "ifindex": 7, "ifname": "test-dhcp", "address": "192.0.2.10", "server": "192.0.2.1",
        "uid": 999, "cgroup_id": 2500, "dscp": 32, "mark": 0,
        "namespace_device":3,"namespace_inode":11
    });
    let first = serde_json::from_value::<PublicBlockPolicy>(policy.clone()).expect("Политика DHCP");
    policy["dhcp_renewal_rule"]["cgroup_id"] = json!(2501);
    let second =
        serde_json::from_value::<PublicBlockPolicy>(policy.clone()).expect("Другая cgroup");
    assert_ne!(first.digest(), second.digest());
    policy["dhcp_renewal_rule"]["ifname"] = json!("bad*");
    assert!(serde_json::from_value::<PublicBlockPolicy>(policy).is_err());
}

#[test]
fn dhcp_rules_accept_independent_keys_and_keep_the_legacy_single_rule() {
    let mut wire = serde_json::to_value(
        PublicBlockPolicy::new(1, Some(8), vec![], vec![], vec![], vec![]).unwrap(),
    )
    .unwrap();
    wire["dhcp_renewal_anchor"] = json!(true);
    let first = json!({
        "ifindex":7,"ifname":"test-dhcp","address":"192.0.2.10","server":"192.0.2.1",
        "uid":999,"cgroup_id":2500,"dscp":32,"mark":0,"namespace_device":3,"namespace_inode":11
    });
    let mut second = first.clone();
    second["ifindex"] = json!(9);
    second["ifname"] = json!("second-dhcp");
    second["address"] = json!("192.0.2.20");
    wire["dhcp_renewal_rule"] = first.clone();
    let single: PublicBlockPolicy = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(single).unwrap(), wire);
    wire["dhcp_renewal_rule"] = json!([second, first]);
    let policy: PublicBlockPolicy = serde_json::from_value(wire.clone()).unwrap();
    let table = block_table(owner(), 2, 5, &policy);
    let mut active = listing(&table, &policy);
    assert_eq!(check(&active, &table, &policy), Ok(()));
    let set = active["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|item| item.get("set").is_some())
        .unwrap();
    let first_element = json!({"elem":{"val":{"concat":["192.0.2.10","192.0.2.1",7,"test-dhcp"]},"timeout":0,"expires":0}});
    let second_element = json!({"elem":{"val":{"concat":["192.0.2.20","192.0.2.1",9,"second-dhcp"]},"timeout":0,"expires":0}});
    for elements in [
        json!([second_element, first_element]),
        json!([second_element]),
        json!([]),
    ] {
        active["nftables"][set]["set"]["elem"] = elements;
        assert_eq!(check(&active, &table, &policy), Ok(()));
    }
    let mut cross_link = first_element.clone();
    cross_link["elem"]["val"]["concat"][2] = json!(9);
    for elements in [
        json!([second_element, first_element, second_element]),
        json!([second_element, cross_link]),
    ] {
        active["nftables"][set]["set"]["elem"] = elements;
        assert_eq!(check(&active, &table, &policy), Err(NftError::Evidence));
    }

    for (field, invalid) in [
        ("ifindex", json!(7)),
        ("cgroup_id", json!(2501)),
        ("namespace_device", json!(4)),
    ] {
        let mut bad = wire.clone();
        bad["dhcp_renewal_rule"][0][field] = invalid;
        assert!(serde_json::from_value::<PublicBlockPolicy>(bad).is_err());
    }
}

#[test]
fn dhcp_dscps_share_one_timed_key_and_require_each_exact_rule() {
    let mut wire = serde_json::to_value(
        PublicBlockPolicy::new(1, Some(8), vec![], vec![], vec![], vec![]).unwrap(),
    )
    .unwrap();
    wire["dhcp_renewal_anchor"] = json!(true);
    wire["dhcp_renewal_rule"] = json!({
        "ifindex":7,"ifname":"test-dhcp","address":"192.0.2.10","server":"192.0.2.1",
        "uid":999,"cgroup_id":2500,"dscp":0,"mark":0,"namespace_device":3,"namespace_inode":11
    });
    let legacy: PublicBlockPolicy = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(&legacy).unwrap(), wire);
    wire["dhcp_renewal_rule"]["additional_dscps"] = json!((1u64 << 32) | (1u64 << 48));
    let policy: PublicBlockPolicy = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(&policy).unwrap(), wire);
    assert_eq!(policy.dhcp_rule_count(), 1);
    assert_ne!(legacy.digest(), policy.digest());
    let table = block_table(owner(), 2, 5, &policy);
    let mut state = listing(&table, &policy);
    let entries = state["nftables"].as_array_mut().unwrap();
    let set = entries
        .iter_mut()
        .find_map(|entry| entry.get_mut("set"))
        .unwrap();
    set["elem"] = json!([{"elem":{"val":{"concat":["192.0.2.10","192.0.2.1",7,"test-dhcp"]},"timeout":0,"expires":0}}]);
    let rules: Vec<_> = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry["rule"]["chain"] == DHCP_RENEWAL_CHAIN)
        .map(|(index, _)| index)
        .collect();
    assert_eq!(rules.len(), 3);
    for (&index, expected) in rules.iter().zip([0, 32, 48]) {
        let comparison = entries[index]["rule"]["expr"]
            .as_array()
            .unwrap()
            .iter()
            .find(|expr| expr.pointer("/match/left/payload/field") == Some(&json!("dscp")))
            .unwrap();
        assert_eq!(comparison["match"]["right"], expected);
    }
    assert_eq!(check(&state, &table, &policy), Ok(()));
    state["nftables"].as_array_mut().unwrap().remove(rules[1]);
    assert_eq!(check(&state, &table, &policy), Err(NftError::Evidence));
    for invalid in [1u64, 1 << 1, 1 << 63] {
        wire["dhcp_renewal_rule"]["additional_dscps"] = json!(invalid);
        assert!(serde_json::from_value::<PublicBlockPolicy>(wire.clone()).is_err());
    }
}

#[test]
fn dhcp_rule_only_accepts_the_exact_short_lived_element() {
    let mut wire = serde_json::to_value(
        PublicBlockPolicy::new(1, Some(8), vec![], vec![], vec![], vec![])
            .expect("Активная политика"),
    )
    .expect("Запись политики");
    wire["dhcp_renewal_anchor"] = json!(true);
    wire["dhcp_renewal_rule"] = json!({
        "ifindex": 7, "ifname": "test-dhcp", "address": "192.0.2.10", "server": "192.0.2.1",
        "uid": 999, "cgroup_id": 2500, "dscp": 32, "mark": 0,
        "namespace_device":3,"namespace_inode":11
    });
    let policy = serde_json::from_value::<PublicBlockPolicy>(wire).expect("Политика DHCP");
    let table = block_table(owner(), 2, 5, &policy);
    let mut live = listing(&table, &policy);
    let set_index = live["nftables"]
        .as_array()
        .expect("Список nftables")
        .iter()
        .position(|object| object.get("set").is_some())
        .expect("Набор DHCP");
    let value = json!({"concat":["192.0.2.10","192.0.2.1",7,"test-dhcp"]});
    let allowed = json!({"elem":{"val":value,"timeout":0,"expires":0}});
    live["nftables"][set_index]["set"]["elem"] = json!([allowed]);
    let read = |listing: &Value| check(listing, &table, &policy);
    assert_eq!(read(&live), Ok(()));
    let mut counted = live.clone();
    counted["nftables"][set_index]["set"]["count"] = json!("2");
    assert_eq!(read(&counted), Err(NftError::Evidence));
    counted["nftables"][set_index]["set"]["count"] = json!(2);
    assert_eq!(read(&counted), Ok(()));

    let with_elements = |elements: Value| {
        let mut modified = counted.clone();
        modified["nftables"][set_index]["set"]["elem"] = elements;
        modified
    };
    for index in ["7", "test-dhcp"] {
        let element = json!({"elem":{"val":{"concat":["192.0.2.10","192.0.2.1",index,"test-dhcp"]},"timeout":0,"expires":0}});
        assert_eq!(read(&with_elements(json!([element]))), Ok(()));
    }

    for forbidden in [
        json!([value]),
        json!([{"elem":{"val":value,"timeout":0}}]),
        json!([{"elem":{"val":value,"timeout":1,"expires":0}}]),
        json!([{"elem":{"val":value,"timeout":0,"expires":1}}]),
        json!([{"elem":{"val":value,"timeout":0,"expires":0,"comment":"изменено"}}]),
        json!([{"elem":{"val":{"concat":["192.0.2.10","192.0.2.2",7,"test-dhcp"]},"timeout":0,"expires":0}}]),
        json!([{"elem":{"val":{"concat":["192.0.2.10","192.0.2.1","другой-интерфейс","test-dhcp"]},"timeout":0,"expires":0}}]),
        json!([allowed, allowed]),
    ] {
        assert_eq!(read(&with_elements(forbidden)), Err(NftError::Evidence));
    }
}

fn политика_dhcpcd() -> (PublicBlockPolicy, PublicBlockPolicy) {
    let mut wire = serde_json::to_value(
        PublicBlockPolicy::new(1, Some(8), vec![], vec![], vec![], vec![]).unwrap(),
    )
    .unwrap();
    wire["dhcp_renewal_anchor"] = json!(true);
    wire["dhcp_renewal_rule"] = json!({
        "ifindex":7,"ifname":"test-dhcp","address":"192.0.2.10","server":"192.0.2.1",
        "uid":0,"dhcpcd":true,"cgroup_id":2500,"dscp":0,"mark":0,
        "namespace_device":3,"namespace_inode":11
    });
    let legacy = serde_json::from_value(wire.clone()).unwrap();
    wire["dhcpcd_route"] = json!({"source":"198.19.7.1","mark":1000});
    (legacy, serde_json::from_value(wire).unwrap())
}

#[test]
fn dhcpcd_сериализует_только_точное_исправление_маршрута() {
    let (legacy, policy) = политика_dhcpcd();
    let table = block_table(owner(), 2, 5, &policy);
    assert_ne!(policy.digest(), legacy.digest());
    assert_eq!(
        policy.clone().with_dhcpcd_route(None).unwrap().digest(),
        legacy.digest()
    );
    let mut commands = policy.commands(&table.name);
    let script = String::from_utf8(text::render(&commands, None).unwrap()).unwrap();
    assert!(
        script.contains("dhcpcd_route { type route hook output priority -300; policy accept; }")
    );
    assert!(
        script.contains(
            "dhcpcd_egress { type filter hook postrouting priority 110; policy accept; }"
        )
    );
    assert!(script.contains(concat!(
        "dhcpcd_route meta nfproto ipv4 meta oif 8 ip saddr 198.19.7.1 ip daddr 192.0.2.1 ",
        "meta skuid 0 udp sport 68 udp dport 67 @th,160,32 3221225994 ip dscp 0 meta mark 0 ",
        "socket cgroupv2 level 2 \"system.slice/dhcpcd.service\" 192.0.2.10 . ip daddr . 7 . ",
        "\"test-dhcp\" @dhcp_renewal_leases ip saddr set 192.0.2.10 meta mark set 1000\n"
    )));
    assert!(script.contains(concat!(
        "dhcpcd_egress meta nfproto ipv4 ip saddr 192.0.2.10 ip daddr 192.0.2.1 ",
        "udp sport 68 udp dport 67 meta mark 1000 ip dscp 0 meta oif 7 meta oifname \"test-dhcp\" ",
        "ip saddr . ip daddr . meta oif . meta oifname @dhcp_renewal_leases accept\n"
    )));
    assert!(script.contains(concat!(
        "dhcpcd_egress meta nfproto ipv4 ip saddr 192.0.2.10 ip daddr 192.0.2.1 ",
        "udp sport 68 udp dport 67 meta mark 1000 drop\n"
    )));
    let route = commands
        .iter_mut()
        .find(|command| command["add"]["rule"]["chain"] == DHCPCD_ROUTE_CHAIN)
        .unwrap();
    for (path, altered) in [
        ("/add/rule/expr/4/match/right", json!(991)),
        ("/add/rule/expr/7/match/left/payload/offset", json!(128)),
        ("/add/rule/expr/7/match/right", json!(1)),
        ("/add/rule/expr/10/match/left/socket/level", json!(1)),
        (
            "/add/rule/expr/11/match/left/concat/3",
            json!("test-dhcp\" accept"),
        ),
        ("/add/rule/expr/12/mangle/value", json!("192.0.2.12")),
        ("/add/rule/expr/13/mangle/value", json!(0)),
    ] {
        let mut invalid = route.clone();
        *invalid.pointer_mut(path).unwrap() = altered;
        assert_eq!(text::render(&[invalid], None), Err(NftError::Invalid));
    }
}

#[test]
fn dhcpcd_сверяет_форму_правил_ядра_и_порядок_выходной_цепочки() {
    let (_, policy) = политика_dhcpcd();
    let table = block_table(owner(), 2, 5, &policy);
    let mut live = listing(&table, &policy);
    let items = live["nftables"].as_array_mut().unwrap();
    items.sort_by_key(
        |item| match item.pointer("/rule/chain").and_then(Value::as_str) {
            Some("output") => 1,
            Some(DHCPCD_EGRESS_CHAIN) => 2,
            Some(DHCPCD_ROUTE_CHAIN) => 3,
            _ => 0,
        },
    );
    let route = items
        .iter()
        .position(|item| item["rule"]["chain"] == DHCPCD_ROUTE_CHAIN)
        .unwrap();
    let accept = items
        .iter()
        .position(|item| item["rule"]["chain"] == DHCPCD_EGRESS_CHAIN)
        .unwrap();
    let route_handle = NonZeroU64::new(items[route]["rule"]["handle"].as_u64().unwrap()).unwrap();
    let expr = &mut items[route]["rule"]["expr"];
    expr[1]["match"]["right"] = json!("8");
    expr[8]["match"]["right"] = json!("cs0");
    expr[10]["match"]["left"]["socket"]
        .as_object_mut()
        .unwrap()
        .remove("level");
    expr[11]["match"]["left"]["concat"][2] = json!("test-dhcp");
    items[accept]["rule"]["expr"][6]["match"]["right"] = json!("cs0");

    let handles = verify_rules(
        &serde_json::to_vec(&live).unwrap(),
        &table,
        &policy,
        |name| {
            if name == "test-dhcp" {
                Ok(7)
            } else {
                Err(NftError::Evidence)
            }
        },
    )
    .unwrap();
    assert_eq!(
        handles.dhcpcd_route,
        BTreeMap::from([(route_handle, (NonZeroU64::new(2500).unwrap(), 2))])
    );
    assert_eq!(check(&live, &table, &policy), Ok(()));
    for (path, altered) in [
        ("/7/match/right", json!(1)),
        ("/8/match/right", json!("cs1")),
        (
            "/10/match/right",
            json!("system.slice/systemd-networkd.service"),
        ),
        ("/11/match/left/concat/2", json!("другой-интерфейс")),
        ("/13/mangle/value", json!(1001)),
    ] {
        let mut invalid = live.clone();
        *invalid["nftables"][route]["rule"]["expr"]
            .pointer_mut(path)
            .unwrap() = altered;
        assert_eq!(check(&invalid, &table, &policy), Err(NftError::Evidence));
    }
    live["nftables"]
        .as_array_mut()
        .unwrap()
        .swap(accept, accept + 1);
    assert_eq!(check(&live, &table, &policy), Err(NftError::Evidence));
}

#[test]
fn dhcpcd_instance_требует_уровень_и_точную_cgroup_по_ifname() {
    let mut wire = serde_json::to_value(
        PublicBlockPolicy::new(1, Some(8), vec![], vec![], vec![], vec![]).unwrap(),
    )
    .unwrap();
    wire["dhcp_renewal_anchor"] = json!(true);
    wire["dhcp_renewal_rule"] = json!({
        "ifindex":7,"ifname":"test-dhcp","address":"192.0.2.10","server":"192.0.2.1",
        "uid":0,"dhcpcd":true,"dhcpcd_instance":true,"cgroup_id":2500,"dscp":0,"mark":0,
        "namespace_device":3,"namespace_inode":11
    });
    wire["dhcpcd_route"] = json!({"source":"198.19.7.1","mark":1000});
    let policy: PublicBlockPolicy = serde_json::from_value(wire).unwrap();
    let instance = crate::helper::dhcp_networkd::dhcpcd_instance_cgroup("test-dhcp").unwrap();
    let table = block_table(owner(), 2, 5, &policy);
    let mut live = listing(&table, &policy);
    assert_eq!(check(&live, &table, &policy), Ok(()));

    let mut instances = BTreeMap::new();
    instances.insert(instance.clone(), (2500, 9));
    let script = String::from_utf8(
        text::render_with_instances(&policy.commands(&table.name), None, &instances).unwrap(),
    )
    .unwrap();
    assert!(script.contains("socket cgroupv2 level 3 \"../../../proc/self/fd/9\""));

    let route_index = live["nftables"]
        .as_array_mut()
        .unwrap()
        .iter()
        .position(|item| {
            item.pointer("/rule/chain").and_then(Value::as_str) == Some(DHCPCD_ROUTE_CHAIN)
        })
        .unwrap();
    live["nftables"][route_index]["rule"]["expr"][10]["match"]["left"]["socket"]
        .as_object_mut()
        .unwrap()
        .remove("level");
    assert_eq!(check(&live, &table, &policy), Ok(()));
    live["nftables"][route_index]["rule"]["expr"][10]["match"]["left"]["socket"]["level"] =
        json!(2);
    assert_eq!(check(&live, &table, &policy), Err(NftError::Evidence));
    live["nftables"][route_index]["rule"]["expr"][10]["match"]["left"]["socket"]["level"] =
        json!(3);
    live["nftables"][route_index]["rule"]["expr"][10]["match"]["right"] = json!(DHCPCD_CGROUP_PATH);
    assert_eq!(check(&live, &table, &policy), Err(NftError::Evidence));
    live["nftables"][route_index]["rule"]["expr"][10]["match"]["right"] = json!(instance);
    live["nftables"][route_index]["rule"]["expr"][11]["match"]["left"]["concat"][3] =
        json!("other-iface");
    assert_eq!(check(&live, &table, &policy), Err(NftError::Evidence));
}

#[test]
fn applied_requires_exact_rules_not_only_ownership_comment() {
    let policy = policy();
    let table = block_table(owner(), 2, 5, &policy);
    let original = listing(&table, &policy);
    assert_eq!(check(&original, &table, &policy), Ok(()));
    for changed in 0..5 {
        let mut value = original.clone();
        match changed {
            0 => value["nftables"][2]["chain"]["policy"] = json!("accept"),
            1 => value["nftables"][3]["rule"]["expr"][1] = json!({"drop":null}),
            2 => {
                value["nftables"].as_array_mut().unwrap().pop();
            }
            3 => {
                let duplicate = value["nftables"][3].clone();
                value["nftables"].as_array_mut().unwrap().push(duplicate);
            }
            _ => value["nftables"][1]["table"]["comment"] = json!("foreign"),
        }
        assert!(check(&value, &table, &policy).is_err());
    }
    let mut named = original;
    named["nftables"][3]["rule"]["expr"][0]["match"]["right"] = json!("lo");
    assert_eq!(check(&named, &table, &policy), Ok(()));
}

#[test]
fn marker_binds_policy_and_every_resource_identity_field() {
    let policy = policy();
    let original = block_table(owner(), 2, 5, &policy);
    assert!(original.comment.len() <= 128);
    for changed in [
        block_table(Ownership::new(1001, 7, 9, 3, 11).unwrap(), 2, 5, &policy),
        block_table(Ownership::new(1000, 8, 9, 3, 11).unwrap(), 2, 5, &policy),
        block_table(Ownership::new(1000, 7, 10, 3, 11).unwrap(), 2, 5, &policy),
        block_table(Ownership::new(1000, 7, 9, 4, 11).unwrap(), 2, 5, &policy),
        block_table(Ownership::new(1000, 7, 9, 3, 12).unwrap(), 2, 5, &policy),
        block_table(owner(), 3, 5, &policy),
        block_table(owner(), 2, 6, &policy),
        block_table(
            owner(),
            2,
            5,
            &PublicBlockPolicy::new(1, Some(2), vec![], vec![], vec![], vec![]).unwrap(),
        ),
    ] {
        assert_ne!(original.comment, changed.comment);
    }
}

#[test]
fn normalization_preserves_opposite_protocol_and_extra_predicates() {
    let policy = PublicBlockPolicy::new(
        1,
        None,
        vec![],
        vec![
            LanException::new(IpPrefix::new("10.0.0.2".parse().unwrap(), 32).unwrap(), 2).unwrap(),
        ],
        vec![],
        vec![],
    )
    .unwrap();
    let table = block_table(owner(), 2, 5, &policy);
    let mut value = listing(&table, &policy);
    assert_eq!(check(&value, &table, &policy), Ok(()));
    value["nftables"][4]["rule"]["expr"][0]["match"]["right"] = json!("ipv6");
    assert_eq!(check(&value, &table, &policy), Err(NftError::Evidence));
}

fn fixture_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/public_block_fixture.py")
}
pub(crate) fn fixture(arguments: &[&str]) -> Value {
    let output = std::process::Command::new("/usr/bin/python3")
        .arg(fixture_path())
        .args(arguments)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "Fixture: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
pub(crate) fn probe(address: &str, protocol: &str, mark: Option<&str>, port: &str) -> bool {
    let mut args = vec![
        "probe",
        "--address",
        address,
        "--protocol",
        protocol,
        "--port",
        port,
    ];
    if let Some(mark) = mark {
        args.extend(["--mark", mark]);
    }
    fixture(&args)["reachable"].as_bool().unwrap()
}
fn probe_as(address: &str, protocol: &str, uid: u32, mark: u32, port: u16) -> bool {
    let (uid, mark, port) = (uid.to_string(), mark.to_string(), port.to_string());
    fixture(&[
        "probe",
        "--address",
        address,
        "--protocol",
        protocol,
        "--port",
        &port,
        "--mark",
        &mark,
        "--uid",
        &uid,
    ])["reachable"]
        .as_bool()
        .unwrap()
}
pub(crate) struct Peer(std::process::Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _kill = self.0.kill();
        let _wait = self.0.wait();
    }
}
pub(crate) fn peer() -> Peer {
    use std::io::BufRead;
    let mut peer = Peer(
        std::process::Command::new("/usr/bin/ip")
            .args(["netns", "exec", "yonik-peer", "/usr/bin/python3"])
            .arg(fixture_path())
            .arg("peer")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let stdout = peer.0.stdout.take().unwrap();
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut line = String::new();
        let result = std::io::BufReader::new(stdout)
            .read_line(&mut line)
            .map(|_| line);
        let _send = send.send(result);
    });
    let ready = receive.recv_timeout(Duration::from_secs(5));
    if ready.is_err() {
        let _kill = peer.0.kill();
        let _wait = peer.0.wait();
    }
    reader.join().unwrap();
    assert_eq!(ready.unwrap().unwrap().trim(), "READY");
    peer
}

#[tokio::test]
#[ignore = "Требует isolated user/net/mount/pid namespace с приватными /tmp, /run, proc и sysfs"]
async fn real_public_block_tcp_udp_dual_stack_and_lifetime() {
    let host = std::env::var("YONIK_NFT_TEST_HOST_NETNS").expect("Передайте host netns до unshare");
    let netns = File::open("/proc/thread-self/ns/net").unwrap();
    let current = namespace(&netns).unwrap();
    assert_ne!(host, format!("{}:{}", current.0, current.1));
    let topology = fixture(&["setup"]);
    let uplink = topology["uplink"].as_u64().unwrap() as u32;
    let vpn = topology["vpn"].as_u64().unwrap() as u32;
    let loopback = topology["loopback"].as_u64().unwrap() as u32;
    let _peer = peer();
    let public = ["198.18.1.2", "2001:db8:1::2"];
    let lan = ["10.42.0.2", "fd42::2"];
    let private = ["10.42.1.2", "fd42:1::2"];
    for address in public.iter().chain(&lan).chain(&private) {
        for protocol in ["tcp", "udp"] {
            assert!(
                probe(address, protocol, None, "24081"),
                "Baseline {address}/{protocol}"
            );
        }
    }
    let prefix = |address: &str, length| IpPrefix::new(address.parse().unwrap(), length).unwrap();
    let policy = PublicBlockPolicy::new(
        loopback,
        None,
        vec![
            PrivateRoute::new(prefix("10.42.1.0", 24), Some(vpn)).unwrap(),
            PrivateRoute::new(prefix("fd42:1::", 64), Some(vpn)).unwrap(),
        ],
        vec![
            LanException::new(prefix("10.42.0.0", 16), uplink).unwrap(),
            LanException::new(prefix("fd42::", 16), uplink).unwrap(),
            LanException::new(prefix("ff02::", 16), uplink).unwrap(),
            LanException::new(prefix("ff02::", 16), vpn).unwrap(),
        ],
        vec![
            BoundTransport::new(
                public[0].parse().unwrap(),
                TransportProtocol::Tcp,
                24081,
                uplink,
                0,
                42,
            )
            .unwrap(),
        ],
        vec![
            BoundTransport::new(
                public[1].parse().unwrap(),
                TransportProtocol::Udp,
                24081,
                uplink,
                0,
                42,
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let without_control = policy.clone();
    fixture(&["nat-redirect"]);
    for address in lan {
        assert!(
            probe(address, "tcp", None, "24082"),
            "Foreign DNAT baseline"
        );
    }
    let policy = policy.with_link_control(vec![uplink, vpn]).unwrap();
    let owner = Ownership::new(1000, 7, 9, current.0, current.1).unwrap();
    let make_executor = || NftExecutor {
        executable: File::open("/usr/bin/nft").unwrap(),
        netns: File::open("/proc/thread-self/ns/net").unwrap(),
        owner,
        gate: Arc::new(Semaphore::new(1)),
    };
    let mut executor = make_executor();
    let path = std::path::PathBuf::from(format!("/tmp/yonik-public-block-{}", std::process::id()));
    let mut journal = Journal::open(&path, owner).unwrap();
    assert_eq!(
        fixture(&["neighbor-control"])["resolved"],
        true,
        "NDP baseline without firewall"
    );
    let expected = block_table(owner, 8, 8, &policy);
    let foreign = Table {
        family: expected.family,
        name: expected.name.clone(),
        comment: "foreign-fixture".into(),
    };
    executor.run(Action::Create(&foreign)).await.unwrap();
    assert_eq!(
        executor.run(Action::InstallBlock(&expected, &policy)).await,
        Err(NftError::Rejected)
    );
    let foreign_listing = executor.run(Action::ListTable(&foreign)).await.unwrap();
    // Ошибка exclusive create откатывает и последующие chain/rules batch.
    assert!(matches!(
        observe_json(&foreign_listing, &foreign).unwrap(),
        Observation::Owned(_)
    ));
    executor
        .ensure_public_block(&mut journal, 2, 5, &without_control)
        .await
        .unwrap();
    assert_eq!(
        fixture(&["neighbor-control"])["resolved"],
        false,
        "Negative control without explicit ND rules"
    );
    executor
        .replace_public_block(&mut journal, 2, &without_control, &policy)
        .await
        .unwrap();
    let neighbor = fixture(&["neighbor-control"]);
    assert_eq!(
        neighbor["resolved"], true,
        "NDP/NA must work without a warm neighbour cache: {neighbor}"
    );
    fixture(&["cold-neighbors"]);
    executor
        .ensure_public_block(&mut journal, 2, 5, &policy)
        .await
        .unwrap();
    let binary = std::mem::replace(&mut executor.executable, File::open("/dev/null").unwrap());
    assert_eq!(
        executor
            .ensure_public_block(&mut journal, 2, 5, &policy)
            .await,
        Err(NftError::Io)
    );
    assert!(journal.needs_reconciliation(2));
    executor.executable = binary;
    executor
        .ensure_public_block(&mut journal, 2, 5, &policy)
        .await
        .unwrap();
    for address in public {
        for protocol in ["tcp", "udp"] {
            assert!(
                !probe(address, protocol, None, "24081"),
                "Public must drop {address}/{protocol}"
            );
        }
    }
    for address in lan.iter().chain(&private) {
        for protocol in ["tcp", "udp"] {
            assert!(
                probe(address, protocol, None, "24081"),
                "Bound exception {address}/{protocol}"
            );
        }
    }
    for address in lan {
        assert!(
            !probe(address, "tcp", None, "24082"),
            "DNAT must not turn a LAN exemption into public egress"
        );
    }
    assert!(probe(public[0], "tcp", Some("42"), "24081"));
    assert!(probe(public[1], "udp", Some("42"), "24081"));
    for (address, protocol) in [(public[0], "tcp"), (public[1], "udp")] {
        assert!(!probe(address, protocol, Some("43"), "24081"));
        assert!(!probe(address, protocol, Some("42"), "24082"));
    }
    assert!(!probe("198.18.1.3", "tcp", Some("42"), "24081"));
    assert!(!probe("2001:db8:1::3", "udp", Some("42"), "24081"));
    executor
        .ensure_table(&mut journal, Scope::Session, 3, 6, NftFamily::Inet)
        .await
        .unwrap();
    executor
        .remove_table(&mut journal, Scope::Session, 3)
        .await
        .unwrap();
    drop(executor);
    drop(journal);
    let mut executor = make_executor();
    let mut journal = Journal::open(&path, owner).unwrap();
    executor
        .ensure_public_block(&mut journal, 2, 5, &policy)
        .await
        .unwrap();
    for address in public {
        for protocol in ["tcp", "udp"] {
            assert!(!probe(address, protocol, None, "24081"));
        }
    }
    fixture(&["reroute-private"]);
    for address in private {
        for protocol in ["tcp", "udp"] {
            assert!(
                !probe(address, protocol, None, "24081"),
                "Private must not fall back to LAN {address}"
            );
        }
    }
    let stopped = PublicBlockPolicy::new(
        loopback,
        None,
        vec![],
        vec![
            LanException::new(prefix("10.42.0.0", 16), uplink).unwrap(),
            LanException::new(prefix("fd42::", 16), uplink).unwrap(),
            LanException::new(prefix("ff02::", 16), uplink).unwrap(),
        ],
        vec![],
        vec![],
    )
    .unwrap()
    .with_link_control(vec![uplink])
    .unwrap();
    executor
        .replace_public_block(&mut journal, 2, &policy, &stopped)
        .await
        .unwrap();
    assert_eq!(
        executor
            .ensure_public_block(&mut journal, 2, 5, &policy)
            .await,
        Err(NftError::Foreign)
    );
    // Полная остановка снимает сессионные private guards, но сохраняет
    // публичный kill switch. Теперь приватные назначения обслуживает ОС/LAN.
    for address in private {
        for protocol in ["tcp", "udp"] {
            assert!(probe(address, protocol, None, "24081"));
        }
    }
    for address in public {
        for protocol in ["tcp", "udp"] {
            assert!(!probe(address, protocol, None, "24081"));
        }
    }
    drop(executor);
    drop(journal);
    let mut executor = make_executor();
    let mut journal = Journal::open(&path, owner).unwrap();
    executor
        .ensure_public_block(&mut journal, 2, 5, &stopped)
        .await
        .unwrap();
    executor
        .remove_public_block(&mut journal, 2, &stopped)
        .await
        .unwrap();
    for address in public {
        for protocol in ["tcp", "udp"] {
            assert!(
                probe(address, protocol, None, "24081"),
                "Unlock restores normal network {address}"
            );
        }
    }
    assert!(journal.records().is_empty());
    for address in lan {
        assert!(
            probe(address, "tcp", None, "24082"),
            "Foreign DNAT preserved after Unlock"
        );
    }
    let Observation::Owned(handle) = executor.observe(&foreign).await.unwrap() else {
        panic!("Чужая таблица сохранена после Unlock");
    };
    executor
        .run(Action::Delete(&foreign, handle))
        .await
        .unwrap();
    drop(journal);
    std::fs::remove_dir_all(path).unwrap();
}

fn public_direct_policy(loopback: u32, uplink: u32, tun: u32, uid: u32) -> PublicBlockPolicy {
    let exits = [("198.18.1.2", "uplink"), ("fe80::2", "uplink")]
        .into_iter()
        .map(|(gateway, name)| DirectExit::new(uplink, name, gateway.parse().unwrap()).unwrap())
        .collect();
    PublicBlockPolicy::new(loopback, Some(tun), vec![], vec![], vec![], vec![])
        .and_then(|policy| policy.with_link_control(vec![uplink]))
        .and_then(|policy| policy.with_public_direct(Some(PublicDirect::new(uid, 42, exits, [])?)))
        .unwrap()
}

#[test]
fn public_direct_renders_as_text_and_matches_normalized_listing() {
    let policy = public_direct_policy(1, 7, 8, 991);
    let table = block_table(owner(), 2, 5, &policy);
    assert_eq!(check(&listing(&table, &policy), &table, &policy), Ok(()));
    let commands = policy.commands(&table.name);
    let script = String::from_utf8(text::render(&commands, None).unwrap()).unwrap();
    for line in [
        "meta nfproto ipv4 ip daddr 10.0.0.0/8 meta skuid 991 meta mark 42 drop",
        "meta nfproto ipv6 ip6 daddr fc00::/7 meta skuid 991 meta mark 42 drop",
        "meta l4proto udp udp dport 53 meta skuid 991 meta mark 42 drop",
        "meta l4proto tcp tcp dport 853 meta skuid 991 meta mark 42 drop",
        "meta nfproto ipv4 ip daddr != 198.18.1.2 rt ip nexthop 198.18.1.2 meta oif 7 meta oifname \"uplink\" meta l4proto tcp meta skuid 991 meta mark 42 accept",
        "meta nfproto ipv6 ip6 daddr != fe80::2 rt ip6 nexthop fe80::2 meta oif 7 meta oifname \"uplink\" meta l4proto udp meta skuid 991 meta mark 42 accept",
    ] {
        assert!(script.contains(line), "{line}\n{script}");
    }
    // Точечный Direct тоже задаёт протокол номером и проходит текстовую форму.
    let bound = PublicBlockPolicy::new(1, Some(8), vec![], vec![], vec![], vec![])
        .and_then(|policy| {
            policy.with_bound_direct(vec![
                crate::managed_network::firewall::BoundDirect::new(
                    IpPrefix::new("93.184.216.0".parse().unwrap(), 24).unwrap(),
                    7,
                    "uplink",
                    991,
                    42,
                    "198.18.1.2".parse().unwrap(),
                )
                .unwrap(),
            ])
        })
        .unwrap();
    let bound_script =
        String::from_utf8(text::render(&bound.commands(&table.name), None).unwrap()).unwrap();
    assert!(bound_script.contains(
        "ip daddr 93.184.216.0/24 ip daddr != 198.18.1.2 rt ip nexthop 198.18.1.2 meta oif 7 meta oifname \"uplink\" meta l4proto udp meta skuid 991 meta mark 42 accept"
    ));
    // Ядро опускает зависимости nfproto/l4proto: проверка сверяет и такую форму.
    let mut kernel = listing(&table, &policy);
    for item in kernel["nftables"].as_array_mut().unwrap() {
        if let Some(expr) = item.pointer_mut("/rule/expr").and_then(Value::as_array_mut) {
            let payloads: Vec<Value> = expr
                .iter()
                .filter_map(|entry| entry.pointer("/match/left/payload/protocol").cloned())
                .collect();
            expr.retain(|entry| {
                let dependency = match (
                    entry
                        .pointer("/match/left/meta/key")
                        .and_then(Value::as_str),
                    entry.pointer("/match/right").and_then(Value::as_str),
                ) {
                    (Some("nfproto"), Some("ipv4")) => "ip",
                    (Some("nfproto"), Some("ipv6")) => "ip6",
                    (Some("l4proto"), Some(protocol @ ("tcp" | "udp"))) => protocol,
                    _ => return true,
                };
                !payloads.contains(&json!(dependency))
            });
        }
    }
    assert_eq!(check(&kernel, &table, &policy), Ok(()));
}

/// Исключение LAN выпускает только on-link трафик: следующий узел обязан лежать
/// в том же префиксе, иначе устаревшее исключение после смены сети на том же
/// линке отдало бы старую LAN чужому шлюзу мимо TUN.
#[test]
fn lan_exception_requires_on_link_nexthop_in_text_and_listing() {
    let prefix = |address: &str, length| IpPrefix::new(address.parse().unwrap(), length).unwrap();
    // Без TUN: охрану DNS вида `meta oif != TUN` текстовый рендер не принимает.
    let policy = PublicBlockPolicy::new(
        1,
        None,
        vec![],
        vec![
            LanException::new(prefix("192.168.1.0", 24), 7).unwrap(),
            LanException::new(prefix("fd00:1::", 64), 7).unwrap(),
            LanException::new(prefix("224.0.0.251", 32), 7).unwrap(),
            LanException::new(prefix("ff02::fb", 128), 7).unwrap(),
        ],
        vec![],
        vec![],
    )
    .unwrap();
    let table = block_table(owner(), 2, 5, &policy);
    assert_eq!(check(&listing(&table, &policy), &table, &policy), Ok(()));
    let script =
        String::from_utf8(text::render(&policy.commands(&table.name), None).unwrap()).unwrap();
    for line in [
        "meta nfproto ipv4 ip daddr 192.168.1.0/24 rt ip nexthop 192.168.1.0/24 meta oif 7 accept",
        "meta nfproto ipv6 ip6 daddr fd00:1::/64 rt ip6 nexthop fd00:1::/64 meta oif 7 accept",
        "meta nfproto ipv4 ip daddr 224.0.0.251/32 rt ip nexthop 224.0.0.251/32 meta oif 7 accept",
        "meta nfproto ipv6 ip6 daddr ff02::fb/128 rt ip6 nexthop ff02::fb/128 meta oif 7 accept",
    ] {
        assert!(script.contains(line), "{line}\n{script}");
    }
    // Форма `nft -j list` (проверено на nft 1.0.9): без nfproto, oif именем,
    // полная длина префикса — одиночным адресом.
    let mut kernel = listing(&table, &policy);
    for item in kernel["nftables"].as_array_mut().unwrap() {
        let Some(expr) = item.pointer_mut("/rule/expr").and_then(Value::as_array_mut) else {
            continue;
        };
        if !expr
            .iter()
            .any(|entry| entry.pointer("/match/left/rt").is_some())
        {
            continue;
        }
        expr.retain(|entry| entry.pointer("/match/left/meta/key") != Some(&json!("nfproto")));
        for entry in expr.iter_mut() {
            if entry.pointer("/match/left/meta/key") == Some(&json!("oif")) {
                entry["match"]["right"] = json!("test-dhcp");
            }
            if let Some(full) = entry
                .pointer("/match/right/prefix")
                .filter(|prefix| matches!(prefix["len"].as_u64(), Some(32 | 128)))
                .map(|prefix| prefix["addr"].clone())
            {
                entry["match"]["right"] = full;
            }
        }
    }
    assert_eq!(check(&kernel, &table, &policy), Ok(()));
    // Исключение без привязки к next hop (прежняя форма) не принимается.
    let mut stale = listing(&table, &policy);
    for item in stale["nftables"].as_array_mut().unwrap() {
        if let Some(expr) = item.pointer_mut("/rule/expr").and_then(Value::as_array_mut) {
            expr.retain(|entry| entry.pointer("/match/left/rt").is_none());
        }
    }
    assert!(check(&stale, &table, &policy).is_err());
}

/// Публичный Direct: worker выходит к публичным адресам только через шлюз
/// маршрута по умолчанию; не публичные назначения, connected-сети, другой
/// шлюз, DNS/DoT, чужой uid или метка сбрасываются.
#[tokio::test]
#[ignore = "Требует isolated user/net/mount/pid namespace с отображёнными uid 0 и 1"]
async fn real_public_direct_releases_worker_only_through_gateway() {
    const WORKER: u32 = 1;
    const MARK: u32 = 42;
    let host = std::env::var("YONIK_NFT_TEST_HOST_NETNS").expect("Передайте host netns до unshare");
    let netns = File::open("/proc/thread-self/ns/net").unwrap();
    let current = namespace(&netns).unwrap();
    assert_ne!(host, format!("{}:{}", current.0, current.1));
    let topology = fixture(&["setup"]);
    let uplink = topology["uplink"].as_u64().unwrap() as u32;
    let vpn = topology["vpn"].as_u64().unwrap() as u32;
    let loopback = topology["loopback"].as_u64().unwrap() as u32;
    let _peer = peer();
    let routes = fixture(&["public-gateway"]);
    let public = ["11.0.0.2", "2a00:1::2"];
    for address in public {
        for protocol in ["tcp", "udp"] {
            for port in ["24081", "53", "853"] {
                assert!(
                    probe(address, protocol, Some("42"), port),
                    "Baseline {address}/{protocol}/{port}: {routes}"
                );
            }
        }
    }
    for address in ["12.0.0.2", "13.0.0.2", "10.99.0.2", "fd99::2"] {
        assert!(probe(address, "tcp", None, "24081"), "Baseline {address}");
    }
    let policy = public_direct_policy(loopback, uplink, vpn, WORKER);
    let owner = Ownership::new(1000, 7, 9, current.0, current.1).unwrap();
    let mut executor = NftExecutor {
        executable: File::open("/usr/bin/nft").unwrap(),
        netns: File::open("/proc/thread-self/ns/net").unwrap(),
        owner,
        gate: Arc::new(Semaphore::new(1)),
    };
    let path = std::path::PathBuf::from(format!("/tmp/yonik-public-direct-{}", std::process::id()));
    let mut journal = Journal::open(&path, owner).unwrap();
    // Установка сверяет правила с листингом ядра (verify_public_block).
    executor
        .ensure_public_block(&mut journal, 2, 5, &policy)
        .await
        .unwrap();
    fixture(&["cold-neighbors"]);
    for address in public {
        for protocol in ["tcp", "udp"] {
            assert!(
                probe_as(address, protocol, WORKER, MARK, 24081),
                "Worker public Direct {address}/{protocol}"
            );
            for port in [53, 853] {
                assert!(
                    !probe_as(address, protocol, WORKER, MARK, port),
                    "DNS/DoT must stay closed {address}/{protocol}/{port}"
                );
            }
            assert!(
                !probe_as(address, protocol, WORKER, MARK + 1, 24081),
                "Foreign mark {address}/{protocol}"
            );
            assert!(
                !probe_as(address, protocol, 0, MARK, 24081),
                "Foreign uid {address}/{protocol}"
            );
            assert!(
                !probe(address, protocol, None, "24081"),
                "Unmarked public {address}/{protocol}"
            );
        }
    }
    for address in [
        // Сам шлюз, его connected-сеть и LAN за uplink.
        "198.18.1.2",
        "198.18.1.3",
        "10.42.0.2",
        "2001:db8:1::2",
        "fd42::2",
        // Публичная connected-сеть и публичная сеть за другим шлюзом.
        "12.0.0.2",
        "13.0.0.2",
        // Приватные адреса за шлюзом по умолчанию.
        "10.99.0.2",
        "fd99::2",
    ] {
        for protocol in ["tcp", "udp"] {
            assert!(
                !probe_as(address, protocol, WORKER, MARK, 24081),
                "Non-public or off-gateway {address}/{protocol}"
            );
        }
    }
    executor
        .remove_public_block(&mut journal, 2, &policy)
        .await
        .unwrap();
    assert!(journal.records().is_empty());
    for address in ["12.0.0.2", "10.99.0.2"] {
        assert!(
            probe_as(address, "tcp", WORKER, MARK, 24081),
            "Unlock restores {address}"
        );
    }
    drop(journal);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn cancellation_of_recheck_invalidates_previous_evidence() {
    use futures_util::FutureExt;
    let netns = File::open("/proc/thread-self/ns/net").unwrap();
    let ns = namespace(&netns).unwrap();
    let owner = Ownership::new(1000, 7, 9, ns.0, ns.1).unwrap();
    let gate = Arc::new(Semaphore::new(1));
    let mut executor = NftExecutor {
        executable: File::open("/dev/null").unwrap(),
        netns,
        owner,
        gate: Arc::clone(&gate),
    };
    let path = std::env::temp_dir().join(format!("yonik-block-recheck-{}", std::process::id()));
    let mut journal = Journal::open(&path, owner).unwrap();
    journal
        .intent(
            owner,
            Scope::PublicBlock,
            2,
            Resource::NftTable {
                table_id: 5,
                family: NftFamily::Inet,
            },
        )
        .unwrap();
    journal.reconcile(owner, 2, Reconciled::Owned).unwrap();
    assert!(!journal.needs_reconciliation(2));
    let _busy = gate.acquire().await.unwrap();
    assert!(
        executor
            .ensure_public_block(&mut journal, 2, 5, &policy())
            .now_or_never()
            .is_none()
    );
    assert!(journal.needs_reconciliation(2));
    drop(journal);
    std::fs::remove_dir_all(path).unwrap();
}
