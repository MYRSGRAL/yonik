//! Системный TUN inbound; сетью и проверкой применённого состояния владеет host.
use crate::{CompileError, CompiledConfig, Engine, PolicyCompileError, compile};
use serde_json::{Value, json};
use std::{fmt, net::IpAddr, num::NonZeroU16, str::FromStr};
use yonik_domain::Policy;
use yonik_import::{ParsedServer, Protocol};

mod fake_bridge;
pub use fake_bridge::{
    SystemFakeDnsBridge, compile_system_fake_dns_bridge, compile_system_fake_dns_bridge_at,
    compile_system_fake_dns_policy, compile_system_fake_dns_policy_at,
    validate_scoped_fake_dns_policy,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SystemTunAddress {
    address: IpAddr,
    prefix: u8,
}
impl SystemTunAddress {
    pub fn new(address: IpAddr, prefix: u8) -> Result<Self, CompileError> {
        let allowed = match address {
            IpAddr::V4(ip) => {
                prefix > 0 && prefix <= 32 && !ip.is_broadcast() && !ip.is_link_local()
            }
            IpAddr::V6(ip) => {
                prefix > 0 && prefix <= 128 && !ip.is_unicast_link_local() && ip.to_ipv4().is_none()
            }
        };
        if !allowed || address.is_unspecified() || address.is_loopback() || address.is_multicast() {
            return Err(CompileError::InvalidParameter);
        }
        Ok(Self { address, prefix })
    }
}
impl FromStr for SystemTunAddress {
    type Err = CompileError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = value
            .split_once('/')
            .ok_or(CompileError::InvalidParameter)?;
        Self::new(
            address
                .parse()
                .map_err(|_| CompileError::InvalidParameter)?,
            prefix.parse().map_err(|_| CompileError::InvalidParameter)?,
        )
    }
}
impl fmt::Debug for SystemTunAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SystemTunAddress(<скрыто>)")
    }
}

pub struct SystemTun {
    name_id: u32,
    mtu: u16,
    mark: u32,
    addresses: Vec<SystemTunAddress>,
}
impl SystemTun {
    pub fn new(
        name_id: u32,
        mtu: u16,
        mark: u32,
        addresses: Vec<SystemTunAddress>,
    ) -> Result<Self, CompileError> {
        if name_id == 0
            || !(1280..=9000).contains(&mtu)
            || mark == 0
            || mark > i32::MAX as u32
            || addresses.is_empty()
            || addresses.len() > 2
            || addresses.len() == 2
                && addresses[0].address.is_ipv4() == addresses[1].address.is_ipv4()
        {
            return Err(CompileError::InvalidParameter);
        }
        Ok(Self {
            name_id,
            mtu,
            mark,
            addresses,
        })
    }
    pub fn interface_name(&self) -> String {
        format!("tofu{:08x}", self.name_id)
    }
}
impl fmt::Debug for SystemTun {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SystemTun(<скрыто>)")
    }
}

impl CompiledConfig {
    /// DNS приложений (53, а также DoT/DoQ на 853), который политика отправила
    /// бы в Direct, идёт через прокси. Нужно при публичном Direct worker:
    /// прямой выход на эти порты закрыт nft, и запрос к resolver из
    /// Direct-CIDR иначе пропадает. Перед каждым Direct-правилом пользователя,
    /// пресета и действия по умолчанию ставится его копия с портами DNS и
    /// выходом proxy; Block, LAN и приватные сети не затрагиваются.
    /// Только для конфигов без Fake DNS: там DNS принимает собственный stub.
    pub fn route_tun_dns_via_proxy(mut self) -> Result<Self, CompileError> {
        let (key, port, network, proxy) = match self.engine {
            Engine::Xray => (
                "routing",
                json!("53,853"),
                json!("tcp,udp"),
                ("outboundTag", "proxy"),
            ),
            Engine::SingBox => (
                "route",
                json!([53, 853]),
                json!(["tcp", "udp"]),
                ("outbound", "proxy"),
            ),
        };
        let engine = self.engine;
        let rules = self.value[key]["rules"]
            .as_array_mut()
            .ok_or(CompileError::InvalidParameter)?;
        let mut index = rules
            .len()
            .checked_sub(self.policy_rules)
            .ok_or(CompileError::InvalidParameter)?;
        while index < rules.len() {
            let direct = match engine {
                Engine::Xray => rules[index]["outboundTag"] == "direct",
                Engine::SingBox => {
                    rules[index]["action"] == "route" && rules[index]["outbound"] == "direct"
                }
            };
            // Правило со своим портом нельзя сузить без пересечения диапазонов.
            if direct && rules[index].get("port").is_none() {
                let mut dns = rules[index].clone();
                dns["port"] = port.clone();
                dns["network"] = network.clone();
                dns[proxy.0] = json!(proxy.1);
                rules.insert(index, dns);
                index += 1;
            }
            index += 1;
        }
        Ok(self)
    }

    /// Закрепляет проверенный helper адрес подключения. TLS и транспортные
    /// параметры уже сформированы из исходного профиля.
    pub fn bind_system_proxy_address(
        mut self,
        server: &ParsedServer,
        address: IpAddr,
    ) -> Result<Self, CompileError> {
        let invalid = CompileError::InvalidParameter;
        let endpoint = server.endpoint();
        if endpoint
            .host()
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip != address)
            || !self.value["inbounds"].as_array().is_some_and(|inbounds| {
                inbounds
                    .iter()
                    .any(|inbound| inbound["tag"] == "system-tun")
            })
        {
            return Err(invalid);
        }
        let mut proxies = self.value["outbounds"]
            .as_array_mut()
            .ok_or(invalid)?
            .iter_mut()
            .filter(|outbound| outbound["tag"] == "proxy");
        let proxy = proxies.next().ok_or(invalid)?;
        if proxies.next().is_some() {
            return Err(invalid);
        }
        let (target, host, port) = match self.engine {
            // Xray hysteria держит адрес прямо в settings, без массива серверов.
            Engine::Xray if server.protocol() == Protocol::Hysteria2 => {
                (&mut proxy["settings"], "address", "port")
            }
            Engine::Xray => {
                let field = match server.protocol() {
                    Protocol::Vless | Protocol::Vmess => "vnext",
                    _ => "servers",
                };
                let Some([target]) = proxy["settings"][field]
                    .as_array_mut()
                    .map(Vec::as_mut_slice)
                else {
                    return Err(invalid);
                };
                (target, "address", "port")
            }
            Engine::SingBox => (proxy, "server", "server_port"),
        };
        if target[host] != endpoint.host() || target[port] != endpoint.port() {
            return Err(invalid);
        }
        target[host] = json!(address.to_string());
        Ok(self)
    }
}

/// Для SingBox нужен закреплённый адаптер external_tun_configuration.
/// Генерация не подтверждает TUN/DNS capabilities или владение интерфейсом.
/// Host обязан закрепить транспорт/маршрут и разрешение endpoint до Apply.
pub fn compile_system(
    server: &ParsedServer,
    engine: Engine,
    port: NonZeroU16,
    tun: &SystemTun,
) -> Result<CompiledConfig, CompileError> {
    attach(compile(server, engine, port)?, tun)
}

/// Пакетный IP-вход не выдаётся за доменный вход. Без правил по имени
/// политика остаётся IP-only. С правилами по имени system-tun получает
/// sniffing с `routeOnly`: назначение остаётся исходным IP, а имя из TLS SNI,
/// HTTP Host или QUIC только участвует в общем порядке правил. Соединение
/// без распознанного имени решается по IP.
pub fn compile_system_policy(
    server: &ParsedServer,
    engine: Engine,
    port: NonZeroU16,
    probe_port: NonZeroU16,
    policy: &Policy,
    tun: &SystemTun,
) -> Result<CompiledConfig, PolicyCompileError> {
    if !crate::routing::has_name_rules(policy) {
        return attach(
            crate::routing::compile_tun_policy(server, engine, port, probe_port, policy)?,
            tun,
        )
        .map_err(PolicyCompileError::Server);
    }
    let mut config = attach(
        crate::routing::compile_tun_sniffed_policy(server, engine, port, probe_port, policy)?,
        tun,
    )
    .map_err(PolicyCompileError::Server)?;
    // Локальный SOCKS передаёт имя без IP: CIDR-правила для него не
    // вычислимы, поэтому там сохраняется прежний IP-only guard.
    enable_tun_sniffing(&mut config, Some((crate::routing::INVALID_WIRE_NAME, ".")))
        .map_err(PolicyCompileError::Server)?;
    Ok(config)
}

/// Протоколы, из которых берётся имя для маршрутизации пакетного входа.
const SNIFFED_PROTOCOLS: [&str; 3] = ["http", "tls", "quic"];

/// Включает sniffing имени на system-tun и выводит этот вход из-под guard
/// имён. Guard защищает входы, где имя задаёт фактическое назначение; на
/// system-tun назначение всегда IP, а нераспознанное или некорректное имя
/// равносильно отсутствию имени и не должно блокировать IP-соединение.
/// `guard` — (шаблон общего guard, шаблон для остальных входов); `None`,
/// если guard уже ограничен входами, отличными от system-tun.
pub(crate) fn enable_tun_sniffing(
    config: &mut CompiledConfig,
    guard: Option<(&str, &str)>,
) -> Result<(), CompileError> {
    let invalid = CompileError::InvalidParameter;
    let engine = config.engine;
    let routing = match engine {
        Engine::Xray => "routing",
        Engine::SingBox => "route",
    };
    let other_inbounds: Vec<Value> = config.value["inbounds"]
        .as_array()
        .ok_or(invalid)?
        .iter()
        .map(|inbound| inbound["tag"].clone())
        .filter(|tag| tag != "system-tun")
        .collect();
    if other_inbounds.iter().any(|tag| !tag.is_string()) {
        return Err(invalid);
    }
    let rules = config.value[routing]["rules"]
        .as_array_mut()
        .ok_or(invalid)?;
    if let Some((guard, other_inbounds_guard)) = guard {
        let expected = match engine {
            Engine::Xray => {
                json!({"type":"field","outboundTag":"block","domain":[format!("regexp:{guard}")]})
            }
            Engine::SingBox => json!({"action":"reject","domain_regex":[guard]}),
        };
        let mut guards = rules.iter_mut().filter(|rule| **rule == expected);
        let target = guards.next().ok_or(invalid)?;
        if guards.next().is_some() {
            return Err(invalid);
        }
        *target = match engine {
            Engine::Xray => json!({"type":"field","inboundTag":other_inbounds,
                "domain":[format!("regexp:{other_inbounds_guard}")],"outboundTag":"block"}),
            Engine::SingBox => json!({"inbound":other_inbounds,
                "domain_regex":[other_inbounds_guard],"action":"reject"}),
        };
    }
    match engine {
        Engine::Xray => {
            let mut inbounds = config.value["inbounds"]
                .as_array_mut()
                .ok_or(invalid)?
                .iter_mut()
                .filter(|inbound| inbound["tag"] == "system-tun");
            let inbound = inbounds.next().ok_or(invalid)?;
            if inbounds.next().is_some() {
                return Err(invalid);
            }
            inbound["sniffing"] = json!({"enabled":true,"destOverride":SNIFFED_PROTOCOLS,
                "routeOnly":true});
        }
        Engine::SingBox => rules.insert(
            0,
            json!({"inbound":["system-tun"],"action":"sniff","sniffer":SNIFFED_PROTOCOLS}),
        ),
    }
    Ok(())
}
/// SystemTUN bound resources сохраняют IP-only gates и существующий native routing.
#[allow(clippy::too_many_arguments)]
pub fn compile_system_bound_policy<C: crate::resource_bundle::VerifiedCatalog>(
    server: &ParsedServer,
    engine: Engine,
    port: NonZeroU16,
    probe_port: NonZeroU16,
    bound: &crate::resource_bundle::BoundPolicy<'_, C>,
    revision: u64,
    identity: &[u8],
    tun: &SystemTun,
) -> Result<CompiledConfig, PolicyCompileError> {
    bound
        .validate_revision(revision, identity)
        .map_err(|_| PolicyCompileError::InvalidPolicy)?;
    if bound.manifest().iter().any(|r| r.engine != engine) {
        return Err(PolicyCompileError::InvalidPolicy);
    }
    attach(
        crate::routing::compile_tun_policy_resources(server, engine, port, probe_port, bound)?,
        tun,
    )
    .map_err(PolicyCompileError::Server)
}

pub(crate) fn attach(
    mut config: CompiledConfig,
    tun: &SystemTun,
) -> Result<CompiledConfig, CompileError> {
    let addresses: Vec<_> = tun
        .addresses
        .iter()
        .map(|a| format!("{}/{}", a.address, a.prefix))
        .collect();
    let inbound = match config.engine {
        Engine::Xray => {
            json!({"tag":"system-tun","protocol":"tun","settings":{"name":tun.interface_name(),"mtu":tun.mtu,"autoSystemRoutingTable":[],"autoSystemDnsToGateway":false}})
        }
        Engine::SingBox => {
            json!({"tag":"system-tun","type":"tun","interface_name":tun.interface_name(),"mtu":tun.mtu,"address":addresses,"auto_route":false,"auto_redirect":false,"dns_mode":"disabled","external_configuration":true})
        }
    };
    config.value["inbounds"]
        .as_array_mut()
        .ok_or(CompileError::InvalidParameter)?
        .push(inbound);
    for outbound in config.value["outbounds"]
        .as_array_mut()
        .ok_or(CompileError::InvalidParameter)?
    {
        match config.engine {
            Engine::Xray if outbound["protocol"] != "blackhole" => {
                outbound["streamSettings"]["sockopt"]["mark"] = json!(tun.mark)
            }
            Engine::SingBox => outbound["routing_mark"] = json!(tun.mark),
            _ => {}
        }
    }
    Ok(config)
}
