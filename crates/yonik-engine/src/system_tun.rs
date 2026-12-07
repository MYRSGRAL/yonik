//! Системный TUN inbound; сетью и проверкой применённого состояния владеет host.
use crate::{CompileError, CompiledConfig, Engine, PolicyCompileError, compile};
use serde_json::{Value, json};
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    str::FromStr,
};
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

/// Встроенные резолверы DNS внутри туннеля в порядке опроса.
const TUNNEL_DNS_PRIMARY: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const TUNNEL_DNS_FALLBACK: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
const DNS_PORT: u16 = 53;
/// Тег DNS-модуля Xray (по нему правило отправляет запросы модуля к
/// резолверам в proxy) и DNS-сервера sing-box.
const TUNNEL_DNS_TAG: &str = "tunnel-dns";
const XRAY_DNS_OUTBOUND_TAG: &str = "dns-out";
/// Входы и выходы, с которыми перехват DNS несовместим: собственные теги и
/// stub/reinject Fake DNS, где DNS приложений принимает stub helper.
const TUNNEL_DNS_CONFLICTING_TAGS: [&str; 4] = [
    TUNNEL_DNS_TAG,
    XRAY_DNS_OUTBOUND_TAG,
    "fake-dns-stub",
    "fake-ip-reinject",
];
/// Типы записей A и AAAA (RFC 1035, RFC 3596) в формате списка Xray.
const XRAY_ADDRESS_QUERY_TYPES: &str = "1,28";
/// Имя sniffer и протокола DNS в правилах sing-box.
const SING_BOX_DNS_PROTOCOL: &str = "dns";

/// DNS приложений внутри системного TUN: встроенные публичные резолверы,
/// запросы к ним идут по TCP через proxy (работает и при прокси без UDP),
/// ответы только IPv4. Прямой DNS к провайдеру в РФ подменяется, поэтому
/// достоверен только DNS, выходящий в интернет на стороне прокси-сервера.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelDns {
    resolvers: [SocketAddrV4; 2],
}
impl TunnelDns {
    /// Cloudflare, затем Google; порт 53, транспорт TCP, стратегия IPv4-only.
    pub const fn builtin() -> Self {
        Self {
            resolvers: [
                SocketAddrV4::new(TUNNEL_DNS_PRIMARY, DNS_PORT),
                SocketAddrV4::new(TUNNEL_DNS_FALLBACK, DNS_PORT),
            ],
        }
    }
    /// Резолверы в порядке опроса.
    pub fn resolvers(&self) -> &[SocketAddrV4] {
        &self.resolvers
    }
    fn primary(&self) -> SocketAddrV4 {
        self.resolvers[0]
    }
}

/// Что `with_tunnel_dns` добавляет в конфиг выбранного ядра.
struct TunnelDnsParts {
    /// Секция `dns` верхнего уровня.
    dns: Value,
    /// Отдельный DNS outbound (только Xray).
    outbound: Option<Value>,
    /// Правила перехвата; место в списке задаёт `with_tunnel_dns`.
    rules: Vec<Value>,
}
impl TunnelDnsParts {
    fn new(engine: Engine, dns: &TunnelDns) -> Self {
        let primary = dns.primary();
        match engine {
            // A/AAAA отвечает DNS-модуль (queryStrategy отдаёт на AAAA пустой
            // ответ), остальные типы пересылаются основному резолверу как
            // есть: по умолчанию Xray отвечал бы на них пустым NOERROR.
            // Пересылка идёт через dialerProxy, а не напрямую провайдеру.
            Engine::Xray => Self {
                dns: json!({
                    "servers": dns.resolvers.iter().map(|r| format!("tcp://{r}")).collect::<Vec<_>>(),
                    "queryStrategy": "UseIPv4",
                    "tag": TUNNEL_DNS_TAG,
                }),
                outbound: Some(json!({
                    "tag": XRAY_DNS_OUTBOUND_TAG,
                    "protocol": "dns",
                    "settings": {
                        "rewriteNetwork": "tcp",
                        "rewriteAddress": primary.ip().to_string(),
                        "rewritePort": primary.port(),
                        "rules": [
                            {"action": "hijack", "qType": XRAY_ADDRESS_QUERY_TYPES},
                            {"action": "direct"},
                        ],
                    },
                    "streamSettings": {"sockopt": {"dialerProxy": "proxy"}},
                })),
                rules: vec![
                    json!({"type":"field","inboundTag":["system-tun"],"port":DNS_PORT.to_string(),
                        "network":"tcp,udp","outboundTag":XRAY_DNS_OUTBOUND_TAG}),
                    json!({"type":"field","inboundTag":[TUNNEL_DNS_TAG],"outboundTag":"proxy"}),
                ],
            },
            // DNS-модуль sing-box пересылает любые типы запросов сам; на AAAA
            // при ipv4_only отвечает пустым ответом. Неявного перехода на
            // следующий сервер у sing-box нет, поэтому задан только основной
            // резолвер; продуктовое ядро — Xray.
            //
            // Перехватывается только распознанный sniffing DNS-запрос: иной
            // трафик на порт 53 (VPN с endpoint на :53) DNS-модуль сбросил
            // бы, а так он идёт по политике. Xray DNS не распознаёт, у него
            // перехват по порту (ограничение описано в networking.md).
            Engine::SingBox => Self {
                dns: json!({
                    "servers": [{"type":"tcp","tag":TUNNEL_DNS_TAG,"server":primary.ip().to_string(),
                        "server_port":primary.port(),"detour":"proxy"}],
                    "final": TUNNEL_DNS_TAG,
                    "strategy": "ipv4_only",
                }),
                outbound: None,
                rules: vec![
                    json!({"inbound":["system-tun"],"port":[DNS_PORT],"action":"sniff",
                        "sniffer":[SING_BOX_DNS_PROTOCOL]}),
                    json!({"inbound":["system-tun"],"port":[DNS_PORT],
                        "protocol":[SING_BOX_DNS_PROTOCOL],"action":"hijack-dns"}),
                ],
            },
        }
    }
}

/// Число элементов `section` (inbounds/outbounds) с тегом `tag`.
fn tagged(value: &Value, section: &str, tag: &str) -> Result<usize, CompileError> {
    Ok(value[section]
        .as_array()
        .ok_or(CompileError::InvalidParameter)?
        .iter()
        .filter(|item| item["tag"] == tag)
        .count())
}

impl CompiledConfig {
    /// DNS приложений из system-tun обслуживает ядро: порт 53 (TCP и UDP) с
    /// входа system-tun уходит в DNS-модуль ядра, а тот обращается к
    /// встроенным резолверам по TCP через proxy. Хост (`resolv.conf`,
    /// resolved) не меняется, поэтому способ не зависит от менеджера DNS.
    ///
    /// sing-box перехватывает только то, что sniffing распознал как DNS;
    /// остальной трафик на порт 53 идёт по политике. Xray DNS не
    /// распознаёт: весь порт 53 с system-tun уходит в `dns-out`, а
    /// не-DNS полезная нагрузка (VPN с endpoint на :53) там сбрасывается.
    ///
    /// Правила перехвата встают ниже служебных правил (probe, guard, sniff)
    /// и Block приватных сетей и зон политики, но выше LAN Direct, правил
    /// пользователя, пресета и действия по умолчанию. Запрос к resolver VPN
    /// из сохранённой приватной сети после отключения VPN блокируется, а не
    /// уходит публичному резолверу (fail-closed). Место определяется
    /// счётчиками хвостовых правил `policy_rules` и `lan_rules`, а не
    /// содержимым правил; сами счётчики не меняются. Без политики
    /// (`policy_rules == 0`) Block приватных сетей нет, и перехват встаёт
    /// первым.
    ///
    /// Повторный вызов с теми же резолверами не меняет конфиг; сочетается с
    /// `route_tun_dns_via_proxy` в любом порядке. Конфиг Fake DNS или с
    /// собственной секцией DNS отклоняется: там DNS принимает другой модуль.
    /// Адаптер TUN sing-box остаётся с `dns_mode: disabled`:
    /// сетью владеет helper.
    pub fn with_tunnel_dns(mut self, dns: &TunnelDns) -> Result<Self, CompileError> {
        let invalid = CompileError::InvalidParameter;
        let parts = TunnelDnsParts::new(self.engine, dns);
        let routing = match self.engine {
            Engine::Xray => "routing",
            Engine::SingBox => "route",
        };
        if let Some(existing) = self.value.get("dns") {
            let outbound_applied = parts.outbound.as_ref().is_none_or(|outbound| {
                self.value["outbounds"]
                    .as_array()
                    .is_some_and(|outbounds| outbounds.contains(outbound))
            });
            let rules_applied = self.value[routing]["rules"]
                .as_array()
                .is_some_and(|rules| parts.rules.iter().all(|rule| rules.contains(rule)));
            return if *existing == parts.dns && outbound_applied && rules_applied {
                Ok(self)
            } else {
                Err(invalid)
            };
        }
        if tagged(&self.value, "inbounds", "system-tun")? != 1
            || tagged(&self.value, "outbounds", "proxy")? != 1
            || self.value.get("fakedns").is_some()
        {
            return Err(invalid);
        }
        for section in ["inbounds", "outbounds"] {
            for tag in TUNNEL_DNS_CONFLICTING_TAGS {
                if tagged(&self.value, section, tag)? != 0 {
                    return Err(invalid);
                }
            }
        }
        let root = self.value.as_object_mut().ok_or(invalid)?;
        let rules = root
            .entry(routing)
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or(invalid)?
            .entry("rules")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or(invalid)?;
        let index = if self.policy_rules == 0 {
            0
        } else {
            rules
                .len()
                .checked_sub(self.policy_rules + self.lan_rules)
                .ok_or(invalid)?
        };
        rules.splice(index..index, parts.rules);
        if let Some(outbound) = parts.outbound {
            root.get_mut("outbounds")
                .and_then(Value::as_array_mut)
                .ok_or(invalid)?
                .push(outbound);
        }
        root.insert("dns".into(), parts.dns);
        Ok(self)
    }

    /// DNS приложений (53, а также DoT/DoQ на 853), который политика отправила
    /// бы в Direct, идёт через прокси. Нужно при публичном Direct worker:
    /// прямой выход на эти порты закрыт nft, и запрос к resolver из
    /// Direct-CIDR иначе пропадает. Перед каждым Direct-правилом пользователя,
    /// пресета и действия по умолчанию ставится его копия с портами DNS и
    /// выходом proxy; Block, LAN и приватные сети не затрагиваются. Копии
    /// входят в `policy_rules`, чтобы позиция перехвата `with_tunnel_dns`
    /// не зависела от порядка вызовов.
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
        let mut copies = 0;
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
                copies += 1;
            }
            index += 1;
        }
        self.policy_rules += copies;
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

#[cfg(test)]
mod tests {
    use super::*;
    use yonik_domain::{Action, Conditions, DomainPattern, PrivateDomain, Rule, VpnId};

    fn port(value: u16) -> NonZeroU16 {
        NonZeroU16::new(value).unwrap()
    }

    fn rules(config: &CompiledConfig) -> &Vec<Value> {
        let routing = match config.engine {
            Engine::Xray => "routing",
            Engine::SingBox => "route",
        };
        config.value[routing]["rules"].as_array().unwrap()
    }

    fn domain_rule(id: u64, action: Action, domain: &str) -> Rule {
        Rule {
            id,
            enabled: true,
            action,
            conditions: Conditions {
                domains: vec![DomainPattern::Suffix(domain.parse().unwrap())],
                ..Default::default()
            },
        }
    }

    /// Правило с единственным доменным суффиксом `domain`.
    fn matches_domain(engine: Engine, rule: &Value, domain: &str) -> bool {
        match engine {
            Engine::Xray => rule["domain"] == json!([format!("domain:{domain}")]),
            Engine::SingBox => rule["domain_suffix"] == json!([domain]),
        }
    }

    /// Публичный компилятор system-tun не принимает приватные зоны (имя
    /// без гарантии sniffing), поэтому конфиг с Block зоны собирается из
    /// Names-политики и system-tun вручную: порядок задаёт общий emit.
    #[test]
    fn tunnel_dns_stays_below_private_zone_block() {
        let imported = yonik_import::import_bytes(
            b"vless://00112233-4455-6677-8899-aabbccddeeff@127.0.0.1:24443?security=tls&sni=secret.example"
                .to_vec(),
        )
        .unwrap();
        let tun = SystemTun::new(1, 1500, 99, vec!["198.18.0.1/30".parse().unwrap()]).unwrap();
        let policy = Policy {
            private_domains: vec![PrivateDomain {
                domain: DomainPattern::Suffix("corp.internal".parse().unwrap()),
                vpn: VpnId::new(1).unwrap(),
                available: false,
            }],
            user_rules: vec![
                domain_rule(1, Action::Direct, "user-direct.example"),
                domain_rule(2, Action::Block, "user-block.example"),
            ],
            preset_rules: vec![
                domain_rule(3, Action::Direct, "preset-direct.example"),
                domain_rule(4, Action::Block, "preset-block.example"),
            ],
            ..Policy::default()
        };
        for engine in [Engine::Xray, Engine::SingBox] {
            let base = crate::routing::compile_policy_resources(
                &imported.servers[0],
                engine,
                port(10808),
                port(10809),
                &policy,
                crate::PolicyMode::Names,
                None,
            )
            .unwrap();
            let config = attach(base, &tun)
                .unwrap()
                .with_tunnel_dns(&TunnelDns::builtin())
                .unwrap();
            let parts = TunnelDnsParts::new(engine, &TunnelDns::builtin());
            let rules = rules(&config);
            let hijack = rules
                .iter()
                .position(|rule| *rule == parts.rules[0])
                .unwrap();
            let position = |domain: &str| {
                rules
                    .iter()
                    .position(|rule| matches_domain(engine, rule, domain))
                    .unwrap()
            };
            let order = [
                position("corp.internal"),
                hijack,
                position("user-direct.example"),
                position("user-block.example"),
                position("preset-direct.example"),
                position("preset-block.example"),
                rules.len() - 1,
            ];
            assert!(
                order.windows(2).all(|pair| pair[0] < pair[1]),
                "{engine:?}: {order:?}"
            );
            let zone = &rules[order[0]];
            match engine {
                Engine::Xray => assert_eq!(zone["outboundTag"], "block"),
                Engine::SingBox => assert_eq!(zone["action"], "reject"),
            }
        }
    }

    #[test]
    fn dns_copies_join_policy_tail() {
        let imported = yonik_import::import_bytes(
            b"vless://00112233-4455-6677-8899-aabbccddeeff@127.0.0.1:24443?security=tls&sni=secret.example"
                .to_vec(),
        )
        .unwrap();
        let tun = SystemTun::new(1, 1500, 99, vec!["198.18.0.1/30".parse().unwrap()]).unwrap();
        let direct = |id, cidr: &str| Rule {
            id,
            enabled: true,
            action: Action::Direct,
            conditions: Conditions {
                destinations: vec![cidr.parse().unwrap()],
                ..Default::default()
            },
        };
        let policy = Policy {
            lan: vec!["192.168.1.0/24".parse().unwrap()],
            user_rules: vec![direct(1, "198.51.100.0/24")],
            default_action: Action::Direct,
            ..Policy::default()
        };
        for engine in [Engine::Xray, Engine::SingBox] {
            let base = attach(
                crate::routing::compile_tun_policy(
                    &imported.servers[0],
                    engine,
                    port(10808),
                    port(10809),
                    &policy,
                )
                .unwrap(),
                &tun,
            )
            .unwrap();
            assert_eq!((base.policy_rules, base.lan_rules), (2, 1), "{engine:?}");
            let copied = base.route_tun_dns_via_proxy().unwrap();
            // Оба Direct-правила политики получили копию, LAN — нет.
            assert_eq!(
                (copied.policy_rules, copied.lan_rules),
                (4, 1),
                "{engine:?}"
            );
            let tail = rules(&copied).len() - copied.policy_rules - copied.lan_rules;
            let lan = &rules(&copied)[tail];
            assert!(lan.get("port").is_none(), "{engine:?}");
            match engine {
                Engine::Xray => assert_eq!(lan["ip"], json!(["192.168.1.0/24"])),
                Engine::SingBox => assert_eq!(lan["ip_cidr"], json!(["192.168.1.0/24"])),
            }
        }
    }

    #[test]
    fn tunnel_dns_rejects_counters_beyond_rules() {
        let imported = yonik_import::import_bytes(
            b"vless://00112233-4455-6677-8899-aabbccddeeff@127.0.0.1:24443?security=tls&sni=secret.example"
                .to_vec(),
        )
        .unwrap();
        let tun = SystemTun::new(1, 1500, 99, vec!["198.18.0.1/30".parse().unwrap()]).unwrap();
        for engine in [Engine::Xray, Engine::SingBox] {
            let mut config =
                compile_system(&imported.servers[0], engine, port(10808), &tun).unwrap();
            config.policy_rules = 1;
            assert!(matches!(
                config.with_tunnel_dns(&TunnelDns::builtin()),
                Err(CompileError::InvalidParameter)
            ));
        }
    }
}
