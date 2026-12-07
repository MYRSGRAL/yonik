use std::num::NonZeroU16;
use yonik_domain::{Action, Conditions, DomainPattern, Policy, Rule};
use yonik_engine::{
    CompileError, Engine, SystemTun, SystemTunAddress, TunnelDns, compile_system,
    compile_system_policy,
};

fn settings() -> SystemTun {
    SystemTun::new(
        1,
        1500,
        99,
        vec![
            "198.18.0.1/30".parse().unwrap(),
            "2001:db8:746f::1/126".parse().unwrap(),
        ],
    )
    .unwrap()
}
fn source() -> yonik_import::ImportReport {
    yonik_import::import_bytes(b"vless://00112233-4455-6677-8899-aabbccddeeff@127.0.0.1:24443?security=tls&sni=secret.example".to_vec()).unwrap()
}
fn value(config: yonik_engine::CompiledConfig) -> serde_json::Value {
    assert!(!format!("{config:?}").contains("00112233"));
    let mut bytes = Vec::new();
    config.write_sensitive(&mut bytes).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn system_proxy_dials_pinned_ip_and_preserves_tls_and_websocket_names() {
    let report = yonik_import::import_bytes(
        b"vless://00112233-4455-6677-8899-aabbccddeeff@edge.example:24443?security=tls&type=ws&host=front.example\ntrojan://fixture@edge.example:24443?security=tls&sni=tls.example"
            .to_vec(),
    )
    .unwrap();
    assert_eq!(report.servers.len(), 2);
    for engine in [Engine::Xray, Engine::SingBox] {
        for (index, server) in report.servers.iter().enumerate() {
            let (address, sni) = [
                ("192.0.2.10", "edge.example"),
                ("2001:db8::10", "tls.example"),
            ][index];
            let config = value(
                compile_system(server, engine, NonZeroU16::new(10808).unwrap(), &settings())
                    .unwrap()
                    .bind_system_proxy_address(server, address.parse().unwrap())
                    .unwrap(),
            );
            let proxy = &config["outbounds"][0];
            match engine {
                Engine::Xray => {
                    let field = ["vnext", "servers"][index];
                    assert_eq!(proxy["settings"][field][0]["address"], address);
                    assert_eq!(proxy["settings"][field][0]["port"], 24443);
                    assert_eq!(proxy["streamSettings"]["tlsSettings"]["serverName"], sni);
                    if index == 0 {
                        assert_eq!(
                            proxy["streamSettings"]["wsSettings"]["host"],
                            "front.example"
                        );
                    }
                }
                Engine::SingBox => {
                    assert_eq!(proxy["server"], address);
                    assert_eq!(proxy["server_port"], 24443);
                    assert_eq!(proxy["tls"]["server_name"], sni);
                    if index == 0 {
                        assert_eq!(proxy["transport"]["headers"]["Host"], "front.example");
                    }
                }
            }
        }
    }
}

#[test]
fn hysteria2_system_proxy_dials_pinned_ip_and_keeps_tls_name() {
    let report = yonik_import::import_bytes(
        b"hysteria2://fixture-auth@edge.example:8443?sni=tls.example&alpn=h3".to_vec(),
    )
    .unwrap();
    let server = &report.servers[0];
    let config = value(
        compile_system(
            server,
            Engine::Xray,
            NonZeroU16::new(10808).unwrap(),
            &settings(),
        )
        .unwrap()
        .bind_system_proxy_address(server, "192.0.2.10".parse().unwrap())
        .unwrap(),
    );
    let proxy = &config["outbounds"][0];
    assert_eq!(proxy["protocol"], "hysteria");
    assert_eq!(proxy["settings"]["address"], "192.0.2.10");
    assert_eq!(proxy["settings"]["port"], 8443);
    assert_eq!(
        proxy["streamSettings"]["tlsSettings"]["serverName"],
        "tls.example"
    );
    let other = yonik_import::import_bytes(
        b"hysteria2://fixture-auth@edge.example:8444?sni=tls.example".to_vec(),
    )
    .unwrap();
    assert!(matches!(
        compile_system(
            server,
            Engine::Xray,
            NonZeroU16::new(10808).unwrap(),
            &settings()
        )
        .unwrap()
        .bind_system_proxy_address(&other.servers[0], "192.0.2.10".parse().unwrap()),
        Err(CompileError::InvalidParameter)
    ));
}

#[test]
fn system_proxy_binding_rejects_a_different_port_or_host() {
    let report = source();
    let other = yonik_import::import_bytes(
        b"vless://00112233-4455-6677-8899-aabbccddeeff@127.0.0.1:24444?security=tls\nvless://00112233-4455-6677-8899-aabbccddeeff@127.0.0.2:24443?security=tls"
            .to_vec(),
    )
    .unwrap();
    assert_eq!(other.servers.len(), 2);
    for engine in [Engine::Xray, Engine::SingBox] {
        for server in &other.servers {
            let config = compile_system(
                &report.servers[0],
                engine,
                NonZeroU16::new(10808).unwrap(),
                &settings(),
            )
            .unwrap();
            assert!(matches!(
                config.bind_system_proxy_address(server, server.endpoint().host().parse().unwrap()),
                Err(CompileError::InvalidParameter)
            ));
        }
    }
}

#[test]
fn system_inbound_retains_profile_and_never_enables_automatic_network_control() {
    let report = source();
    for engine in [Engine::Xray, Engine::SingBox] {
        let config = value(
            compile_system(
                &report.servers[0],
                engine,
                NonZeroU16::new(10808).unwrap(),
                &settings(),
            )
            .unwrap(),
        );
        assert_eq!(config["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(config["inbounds"][1]["tag"], "system-tun");
        match engine {
            Engine::Xray => {
                assert_eq!(config["inbounds"][1]["settings"]["name"], "tofu00000001");
                assert_eq!(
                    config["inbounds"][1]["settings"]["autoSystemRoutingTable"],
                    serde_json::json!([])
                );
                assert_eq!(
                    config["inbounds"][1]["settings"]["autoSystemDnsToGateway"],
                    false
                );
                assert!(config["inbounds"][1]["settings"].get("gateway").is_none());
                assert_eq!(
                    config["outbounds"][0]["streamSettings"]["sockopt"]["mark"],
                    99
                );
                assert_eq!(
                    config["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"],
                    "secret.example"
                );
            }
            Engine::SingBox => {
                assert_eq!(config["inbounds"][1]["interface_name"], "tofu00000001");
                assert_eq!(config["inbounds"][1]["auto_route"], false);
                assert_eq!(config["inbounds"][1]["auto_redirect"], false);
                assert_eq!(config["inbounds"][1]["dns_mode"], "disabled");
                assert_eq!(config["inbounds"][1]["external_configuration"], true);
                assert_eq!(
                    config["inbounds"][1]["address"].as_array().unwrap().len(),
                    2
                );
                assert_eq!(config["outbounds"][0]["routing_mark"], 99);
                assert_eq!(
                    config["outbounds"][0]["tls"]["server_name"],
                    "secret.example"
                );
            }
        }
    }
}
#[test]
fn system_policy_preserves_authenticated_probe_and_sniffs_domain_input() {
    let report = source();
    let mut policy = Policy::default();
    for engine in [Engine::Xray, Engine::SingBox] {
        let config = compile_system_policy(
            &report.servers[0],
            engine,
            NonZeroU16::new(10808).unwrap(),
            NonZeroU16::new(10809).unwrap(),
            &policy,
            &settings(),
        )
        .unwrap();
        assert!(config.probe_auth().is_some());
        assert_eq!(config.probe_port().get(), 10809);
    }
    policy.user_rules.push(Rule {
        id: 1,
        enabled: true,
        conditions: Conditions {
            domains: vec![DomainPattern::Suffix("secret.example".parse().unwrap())],
            ..Default::default()
        },
        action: Action::Direct,
    });
    for engine in [Engine::Xray, Engine::SingBox] {
        let config = compile_system_policy(
            &report.servers[0],
            engine,
            NonZeroU16::new(10808).unwrap(),
            NonZeroU16::new(10809).unwrap(),
            &policy,
            &settings(),
        )
        .unwrap();
        assert!(config.probe_auth().is_some());
        assert_eq!(config.probe_port().get(), 10809);
    }
    // Приватная зона по имени требует гарантии, которую sniffing не даёт.
    policy.private_domains.push(yonik_domain::PrivateDomain {
        domain: DomainPattern::Suffix("corp.example".parse().unwrap()),
        vpn: yonik_domain::VpnId::new(1).unwrap(),
        available: false,
    });
    for engine in [Engine::Xray, Engine::SingBox] {
        assert!(
            compile_system_policy(
                &report.servers[0],
                engine,
                NonZeroU16::new(10808).unwrap(),
                NonZeroU16::new(10809).unwrap(),
                &policy,
                &settings()
            )
            .is_err()
        );
    }
}

fn ru_direct_like_policy() -> Policy {
    Policy {
        user_rules: vec![Rule {
            id: 7,
            enabled: true,
            action: Action::Block,
            conditions: Conditions {
                destinations: vec!["203.0.113.7/32".parse().unwrap()],
                ..Default::default()
            },
        }],
        preset_rules: vec![
            Rule {
                id: 1,
                enabled: true,
                action: Action::Direct,
                conditions: Conditions {
                    domains: vec![
                        DomainPattern::Suffix("example.ru".parse().unwrap()),
                        DomainPattern::Exact("exact.example.su".parse().unwrap()),
                    ],
                    ..Default::default()
                },
            },
            Rule {
                id: 2,
                enabled: true,
                action: Action::Direct,
                conditions: Conditions {
                    destinations: vec![
                        "192.0.2.0/24".parse().unwrap(),
                        "2001:db8:52::/48".parse().unwrap(),
                    ],
                    ..Default::default()
                },
            },
        ],
        ..Policy::default()
    }
}

fn system_policy_value(engine: Engine, policy: &Policy) -> serde_json::Value {
    value(
        compile_system_policy(
            &source().servers[0],
            engine,
            NonZeroU16::new(10808).unwrap(),
            NonZeroU16::new(10809).unwrap(),
            policy,
            &settings(),
        )
        .unwrap(),
    )
}

#[test]
fn system_policy_with_domain_rules_sniffs_tun_names_without_changing_destination() {
    let policy = ru_direct_like_policy();
    for engine in [Engine::Xray, Engine::SingBox] {
        let config = system_policy_value(engine, &policy);
        let tun = config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|inbound| inbound["tag"] == "system-tun")
            .unwrap();
        match engine {
            Engine::Xray => {
                assert_eq!(
                    tun["sniffing"],
                    serde_json::json!({"enabled":true,"destOverride":["http","tls","quic"],
                        "routeOnly":true})
                );
                let rules = config["routing"]["rules"].as_array().unwrap();
                assert_eq!(config["routing"]["domainStrategy"], "AsIs");
                assert_eq!(
                    rules[0],
                    serde_json::json!({"type":"field","inboundTag":["probe"],"outboundTag":"proxy"})
                );
                // Локальный SOCKS сохраняет IP-only guard, system-tun его не получает.
                assert_eq!(
                    rules[1],
                    serde_json::json!({"type":"field","inboundTag":["local","probe"],
                        "domain":["regexp:."],"outboundTag":"block"})
                );
                assert_eq!(rules[2]["ip"], serde_json::json!(["203.0.113.7/32"]));
                assert_eq!(rules[2]["outboundTag"], "block");
                assert_eq!(
                    rules[3]["domain"],
                    serde_json::json!(["domain:example.ru", "full:exact.example.su"])
                );
                assert_eq!(rules[3]["outboundTag"], "direct");
                assert_eq!(
                    rules[4]["ip"],
                    serde_json::json!(["192.0.2.0/24", "2001:db8:52::/48"])
                );
                assert_eq!(rules[4]["outboundTag"], "direct");
                assert_eq!(rules[5]["outboundTag"], "proxy");
                assert_eq!(rules.len(), 6);
            }
            Engine::SingBox => {
                assert!(tun.get("sniff").is_none());
                let rules = config["route"]["rules"].as_array().unwrap();
                assert_eq!(
                    rules[0],
                    serde_json::json!({"inbound":["system-tun"],"action":"sniff",
                        "sniffer":["http","tls","quic"]})
                );
                assert_eq!(
                    rules[1],
                    serde_json::json!({"inbound":["probe"],"action":"route","outbound":"proxy"})
                );
                assert_eq!(
                    rules[2],
                    serde_json::json!({"inbound":["local","probe"],"domain_regex":["."],
                        "action":"reject"})
                );
                assert_eq!(rules[3]["ip_cidr"], serde_json::json!(["203.0.113.7/32"]));
                assert_eq!(rules[3]["action"], "reject");
                assert_eq!(rules[4]["domain_suffix"], serde_json::json!(["example.ru"]));
                assert_eq!(rules[4]["domain"], serde_json::json!(["exact.example.su"]));
                assert_eq!(rules[4]["outbound"], "direct");
                assert_eq!(
                    rules[5]["ip_cidr"],
                    serde_json::json!(["192.0.2.0/24", "2001:db8:52::/48"])
                );
                assert_eq!(rules[5]["outbound"], "direct");
                assert_eq!(rules[6]["outbound"], "proxy");
                assert_eq!(rules.len(), 7);
                assert!(
                    rules
                        .iter()
                        .all(|rule| rule.get("override_address").is_none())
                );
            }
        }
        // Маршрут прокси и метка выхода не зависят от sniffing.
        let proxy = &config["outbounds"][0];
        match engine {
            Engine::Xray => assert_eq!(proxy["streamSettings"]["sockopt"]["mark"], 99),
            Engine::SingBox => assert_eq!(proxy["routing_mark"], 99),
        }
    }
}

#[test]
fn sniffed_policy_rejects_rule_with_both_name_and_cidr() {
    // sing-box объединил бы имя и CIDR через OR и расширил Direct.
    let mut policy = ru_direct_like_policy();
    policy.preset_rules[0].conditions.destinations = vec!["198.51.100.0/24".parse().unwrap()];
    for engine in [Engine::Xray, Engine::SingBox] {
        assert!(
            compile_system_policy(
                &source().servers[0],
                engine,
                NonZeroU16::new(10808).unwrap(),
                NonZeroU16::new(10809).unwrap(),
                &policy,
                &settings(),
            )
            .is_err(),
            "{engine:?}"
        );
    }
}

#[test]
fn tun_dns_proxy_shadows_only_direct_rules() {
    // Block на resolver, LAN и allowlist-политика не расширяются до Proxy.
    let mut policy = ru_direct_like_policy();
    policy.user_rules.push(Rule {
        id: 8,
        enabled: true,
        action: Action::Block,
        conditions: Conditions {
            destinations: vec!["192.0.2.53/32".parse().unwrap()],
            ..Default::default()
        },
    });
    policy.lan = vec!["192.168.0.0/16".parse().unwrap()];
    policy.default_action = Action::Block;
    for engine in [Engine::Xray, Engine::SingBox] {
        let config = value(
            compile_system_policy(
                &source().servers[0],
                engine,
                NonZeroU16::new(10808).unwrap(),
                NonZeroU16::new(10809).unwrap(),
                &policy,
                &settings(),
            )
            .unwrap()
            .route_tun_dns_via_proxy()
            .unwrap(),
        );
        let (rules, out, dns_port) = match engine {
            Engine::Xray => (
                config["routing"]["rules"].as_array().unwrap().clone(),
                "outboundTag",
                serde_json::json!("53,853"),
            ),
            Engine::SingBox => (
                config["route"]["rules"].as_array().unwrap().clone(),
                "outbound",
                serde_json::json!([53, 853]),
            ),
        };
        let dns: Vec<usize> = rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| rule["port"] == dns_port)
            .map(|(index, _)| index)
            .collect();
        // Копии только перед двумя Direct-правилами пресета (по имени и CIDR).
        assert_eq!(dns.len(), 2, "{engine:?}");
        for index in dns {
            assert_eq!(rules[index][out], "proxy");
            let next = &rules[index + 1];
            assert_eq!(next[out], "direct");
            let mut shadow = rules[index].clone();
            shadow.as_object_mut().unwrap().remove("port");
            shadow[out] = serde_json::json!("direct");
            if engine == Engine::SingBox {
                shadow.as_object_mut().unwrap().remove("network");
            } else {
                shadow.as_object_mut().unwrap().remove("network");
                if next.get("network").is_some() {
                    shadow["network"] = next["network"].clone();
                }
            }
            assert_eq!(&shadow, next, "копия совпадает с Direct-правилом");
        }
        // Правило LAN (Direct на приватную сеть) не получает DNS-копию.
        let lan = rules
            .iter()
            .position(|rule| {
                rule[match engine {
                    Engine::Xray => "ip",
                    Engine::SingBox => "ip_cidr",
                }] == serde_json::json!(["192.168.0.0/16"])
            })
            .unwrap();
        assert_ne!(rules[lan - 1]["port"], dns_port);
    }
}

#[test]
fn system_policy_without_domain_rules_keeps_ip_only_output() {
    let mut policy = ru_direct_like_policy();
    policy.preset_rules[0].enabled = false;
    for engine in [Engine::Xray, Engine::SingBox] {
        let config = system_policy_value(engine, &policy);
        let text = config.to_string();
        assert!(!text.contains("sniff"));
        let rules = match engine {
            Engine::Xray => config["routing"]["rules"].as_array().unwrap().clone(),
            Engine::SingBox => config["route"]["rules"].as_array().unwrap().clone(),
        };
        // Прежний guard IP-only действует на все входы и не сужается.
        assert_eq!(
            rules[1],
            match engine {
                Engine::Xray => serde_json::json!({"type":"field","domain":["regexp:."],
                    "outboundTag":"block"}),
                Engine::SingBox => serde_json::json!({"domain_regex":["."],"action":"reject"}),
            }
        );
        assert!(
            rules[2..]
                .iter()
                .all(|rule| rule.get("domain").is_none() && rule.get("domain_suffix").is_none())
        );
    }
}
#[test]
fn malformed_runtime_settings_are_rejected_before_configuration() {
    for text in [
        "0.0.0.0/24",
        "127.0.0.1/8",
        "ff02::1/64",
        "fe80::1/64",
        "198.18.0.1/0",
        "198.18.0.1/33",
        "::1/128",
        "::ffff:127.0.0.1/128",
        "::192.0.2.1/128",
    ] {
        assert!(text.parse::<SystemTunAddress>().is_err());
    }
    for (id, mtu, mark) in [
        (0, 1500, 1),
        (1, 1279, 1),
        (1, 9001, 1),
        (1, 1500, 0),
        (1, 1500, u32::MAX),
    ] {
        assert!(matches!(
            SystemTun::new(id, mtu, mark, vec!["198.18.0.1/30".parse().unwrap()]),
            Err(CompileError::InvalidParameter)
        ));
    }
    assert!(SystemTun::new(1, 1500, 1, vec![]).is_err());
    assert!(
        SystemTun::new(
            1,
            1500,
            1,
            vec![
                "198.18.0.1/30".parse().unwrap(),
                "198.18.1.1/30".parse().unwrap()
            ]
        )
        .is_err()
    );
    assert_eq!(format!("{:?}", settings()), "SystemTun(<скрыто>)");
}

fn tunnel_dns_policies() -> Vec<(&'static str, Policy)> {
    let lan_direct = Policy {
        user_rules: vec![Rule {
            id: 9,
            enabled: true,
            action: Action::Direct,
            conditions: Conditions {
                destinations: vec!["192.168.0.0/16".parse().unwrap()],
                ..Default::default()
            },
        }],
        lan: vec!["10.0.0.0/8".parse().unwrap()],
        private_networks: vec![yonik_domain::PrivateNetwork {
            network: "172.16.0.0/12".parse().unwrap(),
            vpn: yonik_domain::VpnId::new(1).unwrap(),
            available: false,
        }],
        ..Policy::default()
    };
    vec![
        ("без правил", Policy::default()),
        ("RU Direct", ru_direct_like_policy()),
        ("Direct 192.168.0.0/16", lan_direct),
        ("VPN, LAN, пользователь и пресет", vpn_lan_policy()),
    ]
}

const VPN_NETWORK: &str = "10.8.0.0/24";
const LAN_NETWORK: &str = "192.168.1.0/24";
const USER_DIRECT: &str = "198.51.100.0/24";
const USER_BLOCK: &str = "203.0.113.0/24";
const PRESET_DIRECT: &str = "192.0.2.0/24";
const PRESET_BLOCK: &str = "100.64.0.0/10";

fn cidr_rule(id: u64, action: Action, cidr: &str) -> Rule {
    Rule {
        id,
        enabled: true,
        action,
        conditions: Conditions {
            destinations: vec![cidr.parse().unwrap()],
            ..Default::default()
        },
    }
}

/// Сохранённая сеть WireGuard (её resolver 10.8.0.1) отключена, LAN
/// подключена; у пользователя и пресета есть и Direct, и Block.
fn vpn_lan_policy() -> Policy {
    Policy {
        private_networks: vec![yonik_domain::PrivateNetwork {
            network: VPN_NETWORK.parse().unwrap(),
            vpn: yonik_domain::VpnId::new(1).unwrap(),
            available: false,
        }],
        lan: vec![LAN_NETWORK.parse().unwrap()],
        user_rules: vec![
            cidr_rule(1, Action::Direct, USER_DIRECT),
            cidr_rule(2, Action::Block, USER_BLOCK),
        ],
        preset_rules: vec![
            cidr_rule(3, Action::Direct, PRESET_DIRECT),
            cidr_rule(4, Action::Block, PRESET_BLOCK),
        ],
        ..Policy::default()
    }
}

fn compile_tunnel_policy(engine: Engine, policy: &Policy) -> yonik_engine::CompiledConfig {
    compile_system_policy(
        &source().servers[0],
        engine,
        NonZeroU16::new(10808).unwrap(),
        NonZeroU16::new(10809).unwrap(),
        policy,
        &settings(),
    )
    .unwrap()
}

fn routing_rules(engine: Engine, config: &serde_json::Value) -> Vec<serde_json::Value> {
    match engine {
        Engine::Xray => config["routing"]["rules"].as_array().unwrap().clone(),
        Engine::SingBox => config["route"]["rules"].as_array().unwrap().clone(),
    }
}

/// Правило отправляет трафик в Direct или блокирует его (LAN, приватные
/// сети, guard, правила пользователя и пресета, действие по умолчанию).
fn is_direct_or_block(engine: Engine, rule: &serde_json::Value) -> bool {
    match engine {
        Engine::Xray => rule["outboundTag"] == "direct" || rule["outboundTag"] == "block",
        Engine::SingBox => rule["action"] == "reject" || rule["outbound"] == "direct",
    }
}

fn hijack_rule(engine: Engine) -> serde_json::Value {
    match engine {
        Engine::Xray => serde_json::json!({"type":"field","inboundTag":["system-tun"],"port":"53",
            "network":"tcp,udp","outboundTag":"dns-out"}),
        Engine::SingBox => serde_json::json!({"inbound":["system-tun"],"port":[53],
            "protocol":["dns"],"action":"hijack-dns"}),
    }
}

/// sing-box: sniffing DNS на порту 53 непосредственно перед перехватом.
fn sing_box_dns_sniff_rule() -> serde_json::Value {
    serde_json::json!({"inbound":["system-tun"],"port":[53],"action":"sniff","sniffer":["dns"]})
}

/// Индекс первого из правил, которые вставляет `with_tunnel_dns`, и их число.
fn tunnel_dns_block(engine: Engine, rules: &[serde_json::Value]) -> (usize, usize) {
    let hijack = hijack_position(engine, rules);
    match engine {
        Engine::Xray => (hijack, 2),
        Engine::SingBox => {
            assert_eq!(rules[hijack - 1], sing_box_dns_sniff_rule());
            (hijack - 1, 2)
        }
    }
}

/// Индекс единственного правила перехвата.
fn hijack_position(engine: Engine, rules: &[serde_json::Value]) -> usize {
    let positions: Vec<usize> = rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| **rule == hijack_rule(engine))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(positions.len(), 1, "{engine:?}");
    positions[0]
}

/// Служебные правила probe, guard имён и sniff.
fn is_service_rule(engine: Engine, rule: &serde_json::Value) -> bool {
    let probe = serde_json::json!(["probe"]);
    match engine {
        Engine::Xray => {
            rule["inboundTag"] == probe
                || rule["outboundTag"] == "block"
                    && rule["domain"].as_array().is_some_and(|domains| {
                        domains
                            .iter()
                            .all(|domain| domain.as_str().is_some_and(|d| d.starts_with("regexp:")))
                    })
        }
        Engine::SingBox => {
            rule["inbound"] == probe
                || rule["action"] == "sniff"
                || rule["action"] == "reject" && rule.get("domain_regex").is_some()
        }
    }
}

fn rule_cidrs(engine: Engine, rule: &serde_json::Value) -> &serde_json::Value {
    match engine {
        Engine::Xray => &rule["ip"],
        Engine::SingBox => &rule["ip_cidr"],
    }
}

fn is_block(engine: Engine, rule: &serde_json::Value) -> bool {
    match engine {
        Engine::Xray => rule["outboundTag"] == "block",
        Engine::SingBox => rule["action"] == "reject",
    }
}

/// Индекс единственного правила с назначением `cidr`, кроме копий 53/853.
fn cidr_position(engine: Engine, rules: &[serde_json::Value], cidr: &str) -> usize {
    let positions: Vec<usize> = rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| {
            rule.get("port").is_none() && *rule_cidrs(engine, rule) == serde_json::json!([cidr])
        })
        .map(|(index, _)| index)
        .collect();
    assert_eq!(positions.len(), 1, "{cidr} {engine:?}");
    positions[0]
}

/// Probe credentials случайны: сравниваем конфиги без входа probe.
fn without_probe(mut config: serde_json::Value) -> serde_json::Value {
    config["inbounds"]
        .as_array_mut()
        .unwrap()
        .retain(|inbound| inbound["tag"] != "probe");
    config
}

#[test]
fn tunnel_dns_resolvers_are_builtin_public_ipv4() {
    let dns = TunnelDns::builtin();
    assert_eq!(
        dns.resolvers(),
        [
            "1.1.1.1:53".parse::<std::net::SocketAddrV4>().unwrap(),
            "8.8.8.8:53".parse().unwrap()
        ]
    );
}

#[test]
fn tunnel_dns_intercepts_below_private_blocks_and_above_lan_and_policy() {
    for (name, policy) in tunnel_dns_policies() {
        for engine in [Engine::Xray, Engine::SingBox] {
            let config = value(
                compile_tunnel_policy(engine, &policy)
                    .with_tunnel_dns(&TunnelDns::builtin())
                    .unwrap(),
            );
            let rules = routing_rules(engine, &config);
            let hijack = hijack_position(engine, &rules);
            let (start, inserted) = tunnel_dns_block(engine, &rules);
            // Выше перехвата — только служебные правила и Block приватных
            // сетей: запрос к resolver отключённого VPN блокируется.
            for rule in &rules[..start] {
                assert!(
                    is_service_rule(engine, rule)
                        || is_block(engine, rule)
                            && policy.private_networks.iter().any(|private| {
                                *rule_cidrs(engine, rule)
                                    == serde_json::json!([private.network.to_string()])
                            }),
                    "{name} {engine:?}: {rule}"
                );
            }
            for private in &policy.private_networks {
                let index = cidr_position(engine, &rules, &private.network.to_string());
                assert!(index < start, "{name} {engine:?}");
            }
            // Ниже перехвата — LAN, все правила пользователя и пресета и
            // действие по умолчанию, ни одного служебного или приватного.
            let below = &rules[start + inserted..];
            assert_eq!(
                below.len(),
                usize::from(!policy.lan.is_empty())
                    + policy.user_rules.len()
                    + policy.preset_rules.len()
                    + 1,
                "{name} {engine:?}"
            );
            assert!(
                below.iter().all(|rule| !is_service_rule(engine, rule)),
                "{name} {engine:?}"
            );
            match engine {
                Engine::Xray => {
                    // DNS-модуль ходит к резолверам только через proxy, и это
                    // правило выше любых Block/Direct пользователя и пресета
                    // на их адреса.
                    assert_eq!(
                        rules[hijack + 1],
                        serde_json::json!({"type":"field","inboundTag":["tunnel-dns"],
                            "outboundTag":"proxy"}),
                        "{name}"
                    );
                    assert_eq!(
                        config["dns"],
                        serde_json::json!({"servers":["tcp://1.1.1.1:53","tcp://8.8.8.8:53"],
                            "queryStrategy":"UseIPv4","tag":"tunnel-dns"})
                    );
                    let outbounds = config["outbounds"].as_array().unwrap();
                    assert_eq!(outbounds[0]["tag"], "proxy", "proxy остаётся первым");
                    let dns_out: Vec<_> = outbounds
                        .iter()
                        .filter(|outbound| outbound["tag"] == "dns-out")
                        .collect();
                    // Не-A/AAAA пересылаются основному резолверу по TCP через proxy.
                    assert_eq!(
                        dns_out,
                        [&serde_json::json!({"tag":"dns-out","protocol":"dns",
                            "settings":{"rewriteNetwork":"tcp","rewriteAddress":"1.1.1.1",
                                "rewritePort":53,"rules":[{"action":"hijack","qType":"1,28"},
                                {"action":"direct"}]},
                            "streamSettings":{"sockopt":{"dialerProxy":"proxy"}}})],
                        "{name}"
                    );
                }
                Engine::SingBox => {
                    assert_eq!(
                        config["dns"],
                        serde_json::json!({"servers":[{"type":"tcp","tag":"tunnel-dns",
                            "server":"1.1.1.1","server_port":53,"detour":"proxy"}],
                            "final":"tunnel-dns","strategy":"ipv4_only"})
                    );
                    let tun = config["inbounds"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|inbound| inbound["tag"] == "system-tun")
                        .unwrap();
                    assert_eq!(tun["dns_mode"], "disabled", "сетью владеет helper");
                }
            }
        }
    }
}

/// Не-DNS трафик на порт 53 (WireGuard/OpenVPN с endpoint на :53): sing-box
/// перехватывает только распознанный sniffing DNS, остальное идёт по
/// политике. У Xray нет DNS sniffer, перехват по порту, и такой трафик
/// сбрасывает `dns-out`; ограничение описано в docs/specs/networking.md.
#[test]
fn tunnel_dns_leaves_non_dns_port_53_to_policy_only_on_sing_box() {
    for (name, policy) in tunnel_dns_policies() {
        for engine in [Engine::Xray, Engine::SingBox] {
            let rules = routing_rules(
                engine,
                &value(
                    compile_tunnel_policy(engine, &policy)
                        .with_tunnel_dns(&TunnelDns::builtin())
                        .unwrap(),
                ),
            );
            let (start, _) = tunnel_dns_block(engine, &rules);
            match engine {
                Engine::SingBox => {
                    // Единственный hijack-dns требует распознанный DNS, а
                    // sniffer DNS стоит до него; без совпадения запрос идёт
                    // дальше по правилам политики.
                    let hijacks: Vec<_> = rules
                        .iter()
                        .filter(|rule| rule["action"] == "hijack-dns")
                        .collect();
                    assert_eq!(hijacks, [&hijack_rule(engine)], "{name}");
                    assert_eq!(hijacks[0]["protocol"], serde_json::json!(["dns"]));
                    assert_eq!(rules[start], sing_box_dns_sniff_rule(), "{name}");
                }
                Engine::Xray => {
                    // Перехват по порту без условия протокола.
                    assert!(rules[start].get("protocol").is_none(), "{name}");
                    assert_eq!(rules[start]["port"], "53", "{name}");
                }
            }
        }
    }
}

#[test]
fn tunnel_dns_keeps_private_block_first_and_lan_and_policy_below() {
    let policy = vpn_lan_policy();
    for engine in [Engine::Xray, Engine::SingBox] {
        let config = value(
            compile_tunnel_policy(engine, &policy)
                .with_tunnel_dns(&TunnelDns::builtin())
                .unwrap(),
        );
        let rules = routing_rules(engine, &config);
        let (start, inserted) = tunnel_dns_block(engine, &rules);
        let private = cidr_position(engine, &rules, VPN_NETWORK);
        assert!(is_block(engine, &rules[private]));
        let lan = cidr_position(engine, &rules, LAN_NETWORK);
        assert!(is_direct_or_block(engine, &rules[lan]) && !is_block(engine, &rules[lan]));
        let order = [
            private,
            start,
            start + inserted - 1,
            lan,
            cidr_position(engine, &rules, USER_DIRECT),
            cidr_position(engine, &rules, USER_BLOCK),
            cidr_position(engine, &rules, PRESET_DIRECT),
            cidr_position(engine, &rules, PRESET_BLOCK),
            rules.len() - 1,
        ];
        assert!(
            order.windows(2).all(|pair| pair[0] < pair[1]),
            "{engine:?}: {order:?}"
        );
        // Перехват не меняет порядок остальных правил.
        let mut expected = routing_rules(engine, &value(compile_tunnel_policy(engine, &policy)));
        expected.splice(start..start, rules[start..start + inserted].iter().cloned());
        assert_eq!(rules, expected, "{engine:?}");
    }
}

#[test]
fn tunnel_dns_is_idempotent_and_independent_of_dns_copy_order() {
    let dns = TunnelDns::builtin();
    for (name, policy) in tunnel_dns_policies() {
        for engine in [Engine::Xray, Engine::SingBox] {
            let once = compile_tunnel_policy(engine, &policy)
                .with_tunnel_dns(&dns)
                .unwrap();
            let once_value = value(
                compile_tunnel_policy(engine, &policy)
                    .with_tunnel_dns(&dns)
                    .unwrap(),
            );
            let twice = value(once.with_tunnel_dns(&dns).unwrap());
            assert_eq!(
                without_probe(twice),
                without_probe(once_value.clone()),
                "{name} {engine:?}"
            );
            let dns_first = value(
                compile_tunnel_policy(engine, &policy)
                    .with_tunnel_dns(&dns)
                    .unwrap()
                    .route_tun_dns_via_proxy()
                    .unwrap(),
            );
            let copies_first = value(
                compile_tunnel_policy(engine, &policy)
                    .route_tun_dns_via_proxy()
                    .unwrap()
                    .with_tunnel_dns(&dns)
                    .unwrap(),
            );
            assert_eq!(
                without_probe(dns_first.clone()),
                without_probe(copies_first),
                "{name} {engine:?}"
            );
            // Копии 53/853 остаются перед каждым Direct-правилом политики
            // (не LAN), перехват стоит выше них.
            let rules = routing_rules(engine, &dns_first);
            let (out, dns_port) = match engine {
                Engine::Xray => ("outboundTag", serde_json::json!("53,853")),
                Engine::SingBox => ("outbound", serde_json::json!([53, 853])),
            };
            let policy_directs = routing_rules(engine, &once_value)
                .iter()
                .filter(|rule| rule[out] == "direct")
                .count()
                - usize::from(!policy.lan.is_empty());
            let copies: Vec<usize> = rules
                .iter()
                .enumerate()
                .filter(|(_, rule)| rule["port"] == dns_port)
                .map(|(index, _)| index)
                .collect();
            assert_eq!(copies.len(), policy_directs, "{name} {engine:?}");
            // Копии относятся к хвосту политики и стоят ниже перехвата.
            let hijack = hijack_position(engine, &rules);
            for index in copies {
                assert!(index > hijack, "{name} {engine:?}");
                assert_eq!(rules[index][out], "proxy");
                assert_eq!(rules[index + 1][out], "direct");
            }
        }
    }
}

#[test]
fn tunnel_dns_without_policy_creates_routing() {
    for engine in [Engine::Xray, Engine::SingBox] {
        let config = value(
            compile_system(
                &source().servers[0],
                engine,
                NonZeroU16::new(10808).unwrap(),
                &settings(),
            )
            .unwrap()
            .with_tunnel_dns(&TunnelDns::builtin())
            .unwrap(),
        );
        let rules = routing_rules(engine, &config);
        assert_eq!(tunnel_dns_block(engine, &rules), (0, 2));
        assert_eq!(rules.len(), 2);
        if engine == Engine::SingBox {
            assert_eq!(config["route"]["final"], "proxy");
        }
    }
}

#[test]
fn tunnel_dns_rejects_config_without_system_tun_or_with_own_dns() {
    let bridge = yonik_engine::SystemFakeDnsBridge::new(
        "198.18.0.2".parse().unwrap(),
        vec!["198.18.4.0/24".parse().unwrap()],
        NonZeroU16::new(12553).unwrap(),
        NonZeroU16::new(12554).unwrap(),
        NonZeroU16::new(12555).unwrap(),
    )
    .unwrap();
    let tun = SystemTun::new(1, 1500, 99, vec!["198.18.0.1/30".parse().unwrap()]).unwrap();
    let remote = yonik_import::import_bytes(
        b"vless://00112233-4455-6677-8899-aabbccddeeff@192.0.2.10:24443?security=tls&sni=secret.example"
            .to_vec(),
    )
    .unwrap();
    for engine in [Engine::Xray, Engine::SingBox] {
        // В Fake DNS запросы принимает собственный stub helper.
        assert!(matches!(
            yonik_engine::compile_system_fake_dns_bridge(
                &remote.servers[0],
                engine,
                NonZeroU16::new(12556).unwrap(),
                &tun,
                &bridge,
            )
            .unwrap()
            .with_tunnel_dns(&TunnelDns::builtin()),
            Err(CompileError::InvalidParameter)
        ));
        assert!(matches!(
            yonik_engine::compile(
                &source().servers[0],
                engine,
                NonZeroU16::new(10808).unwrap()
            )
            .unwrap()
            .with_tunnel_dns(&TunnelDns::builtin()),
            Err(CompileError::InvalidParameter)
        ));
    }
}
