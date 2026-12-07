//! DTO редактора преобразуется в общую Policy; сетевых побочных эффектов нет.
use serde::{Deserialize, Serialize};
use yonik_domain::{Action, Conditions, DomainName, DomainPattern, Policy, Rule};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<yonik_engine::transport::TransportInput>,
    pub id: u64,
    pub enabled: bool,
    pub executables: Vec<String>,
    pub domains: Vec<String>,
    pub destinations: Vec<String>,
    pub action: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "yonik_engine::platform_source::deserialize_sources"
    )]
    pub platform_sources: Option<Vec<yonik_engine::platform_source::PlatformSourceInput>>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresetReference {
    pub snapshot: String,
    pub enabled: bool,
}
/// Простой выбор маршрутизации (ADR-014).
///
/// «Всё через VPN» не применяет свои правила и RU Direct, но не удаляет их:
/// возврат к «По правилам» восстанавливает прежнюю политику.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    All,
    Rules,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub version: u8,
    pub rules: Vec<RuleInput>,
    pub default_action: String,
    #[serde(default)]
    pub ru_direct: Option<PresetReference>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_vpn_direct: bool,
    /// `None` — черновик до простого выбора; режим выводит `effective_mode`.
    /// Поля режима и LAN пишутся только после явного выбора, поэтому
    /// нетронутый черновик остаётся читаемым прежними сборками.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<RoutingMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_direct: Option<bool>,
}
impl Default for Draft {
    fn default() -> Self {
        Self {
            version: 1,
            rules: vec![],
            default_action: "proxy".into(),
            ru_direct: None,
            local_vpn_direct: false,
            mode: None,
            lan_direct: None,
        }
    }
}
/// Адрес из диапазонов, внутри которых helper ищет LAN (ADR-015): RFC 1918,
/// link-local и ULA. CGNAT не входит: на uplink это сегмент провайдера.
/// Точный набор префиксов helper вычисляет из маршрутов хоста.
fn in_lan_ranges(address: std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        std::net::IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
        }
    }
}
/// Непубличный адрес, обычный для подсетей других VPN: RFC 1918, CGNAT и ULA.
fn in_vpn_private_ranges(address: std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(v4) => {
            let [first, second, ..] = v4.octets();
            v4.is_private() || (first == 100 && second & 0xc0 == 64)
        }
        std::net::IpAddr::V6(v6) => v6.segments()[0] & 0xfe00 == 0xfc00,
    }
}
/// Link-local относится к самому линку: helper не берёт его подсетью VPN.
fn is_link_local(address: std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(v4) => v4.is_link_local(),
        std::net::IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    }
}
fn action(value: &str) -> Result<Action, &'static str> {
    match value {
        "proxy" => Ok(Action::Proxy),
        "direct" => Ok(Action::Direct),
        "block" => Ok(Action::Block),
        _ => Err("action"),
    }
}
impl Draft {
    /// Черновик новой установки (ADR-014): «По правилам», встроенный список
    /// RU Direct, локальная сеть и сети других VPN напрямую. Режим и LAN
    /// выводятся (`effective_mode`, `effective_lan`), а не записываются:
    /// сохранённый при первом запуске черновик читают и прежние сборки.
    pub fn new_install(builtin_snapshot: &str) -> Self {
        Self {
            ru_direct: Some(PresetReference {
                snapshot: builtin_snapshot.to_owned(),
                enabled: true,
            }),
            local_vpn_direct: true,
            ..Self::default()
        }
    }
    /// Режим черновика. Без явного выбора «Всё через VPN» получает только
    /// черновик, который и так отправлял весь трафик в прокси, поэтому
    /// обновление не меняет поведение существующих пользователей.
    pub fn effective_mode(&self) -> RoutingMode {
        self.mode.unwrap_or_else(|| {
            let everything_proxied = self.default_action == "proxy"
                && self.rules.iter().all(|rule| !rule.enabled)
                && !self.ru_direct_enabled()
                && !self.local_vpn_direct;
            if everything_proxied {
                RoutingMode::All
            } else {
                RoutingMode::Rules
            }
        })
    }
    /// Без явного выбора локальная сеть идёт напрямую: в системном
    /// подключении она раньше не работала вовсе (ADR-014). Исключение —
    /// черновик с включённым правилом по программе: helper не совмещает
    /// атрибуцию с исключениями, и LAN по умолчанию закрыла бы подключение,
    /// которое до обновления работало.
    pub fn effective_lan(&self) -> bool {
        self.lan_direct.unwrap_or_else(|| !self.has_app_rules())
    }
    /// Есть ли включённое правило по программе (нужна атрибуция helper).
    pub fn has_app_rules(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.enabled && !rule.executables.is_empty())
    }
    /// Включён ли RU Direct (встроенный или свой список) в черновике.
    pub fn ru_direct_enabled(&self) -> bool {
        self.ru_direct
            .as_ref()
            .is_some_and(|reference| reference.enabled)
    }
    /// Ссылка на список RU Direct, который действует в текущем режиме.
    pub fn active_preset(&self) -> Option<&PresetReference> {
        self.ru_direct
            .as_ref()
            .filter(|reference| reference.enabled)
            .filter(|_| self.effective_mode() == RoutingMode::Rules)
    }
    /// Отпечаток того, что подключение реально исполняет: действующие правила,
    /// «Остальной трафик», RU Direct и исключения. Сохранённые, но не
    /// действующие части (выключенные правила, правила и RU Direct в «Всё через
    /// VPN») в него не входят: их правка не требует переподключения.
    pub fn effective_fingerprint(&self) -> u64 {
        #[derive(Serialize)]
        struct Effective<'a> {
            lan: bool,
            local_vpn: bool,
            rules: Option<Rules<'a>>,
        }
        #[derive(Serialize)]
        struct Rules<'a> {
            default_action: &'a str,
            preset: Option<&'a str>,
            rules: Vec<&'a RuleInput>,
        }
        struct Hashing(std::hash::DefaultHasher);
        impl std::io::Write for Hashing {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                std::hash::Hasher::write(&mut self.0, bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let effective = Effective {
            lan: self.effective_lan(),
            local_vpn: self.local_vpn_direct,
            rules: (self.effective_mode() == RoutingMode::Rules).then(|| Rules {
                default_action: &self.default_action,
                preset: self
                    .active_preset()
                    .map(|reference| reference.snapshot.as_str()),
                rules: self.rules.iter().filter(|rule| rule.enabled).collect(),
            }),
        };
        let mut hashing = Hashing(std::hash::DefaultHasher::new());
        serde_json::to_writer(&mut hashing, &effective).expect("DTO без fallible полей");
        std::hash::Hasher::finish(&hashing.0)
    }
    /// Ограниченный отчёт без исходных селекторов и персональных данных.
    pub fn diagnostics(&self) -> serde_json::Value {
        if let Ok(policy) = self.policy() {
            if let Some(id) = policy.unsupported_selector() {
                return serde_json::json!({"incomplete":true,"warnings":[],"error":"unsupported_selector","rule_id":id});
            }
        }
        if self.rules.iter().any(|rule| {
            rule.enabled
                && rule
                    .executables
                    .iter()
                    .any(|value| yonik_domain::process_name_selector(value).is_some())
        }) {
            return serde_json::json!({"incomplete":true,"warnings":[]});
        }
        use yonik_domain::policy_diagnostics::{Limits, WarningKind, diagnose};
        match self
            .base_policy()
            .ok()
            .and_then(|p| diagnose(&p, Limits::default()).ok())
        {
            Some(report) => {
                serde_json::json!({"incomplete": report.truncated || self.ru_direct_enabled(),
                "warnings": report.warnings.iter().map(|w| serde_json::json!({
                    "rule_id": w.rule_id, "earlier": format!("{:?}", w.earlier),
                    "kind": match w.kind { WarningKind::Shadowed => "shadowed", WarningKind::PotentialOverlap => "potential_overlap" }
                })).collect::<Vec<_>>()})
            }
            None => {
                serde_json::json!({"incomplete": true, "warnings": [], "error": "diagnostics_input"})
            }
        }
    }
    /// Синтетический ввод, не наблюдение потока. DNS и приложение не выдумываются.
    pub fn explain(&self, target: &str) -> Result<serde_json::Value, &'static str> {
        self.explain_with_policy(target, self.policy()?)
    }
    pub fn explain_with_policy(
        &self,
        target: &str,
        policy: Policy,
    ) -> Result<serde_json::Value, &'static str> {
        use yonik_domain::{
            Destination, DestinationFlow, Evaluation, EvaluationContext, Resolution,
        };
        if target.len() > 253 {
            return Err("limit");
        }
        if let Some(id) = policy.unsupported_selector() {
            return Ok(
                serde_json::json!({"status":"unsupported", "reason":"unsupported_selector", "rule_id":id}),
            );
        }
        if policy
            .user_rules
            .iter()
            .any(|r| r.enabled && !r.conditions.executables.is_empty())
        {
            return Ok(
                serde_json::json!({"status":"unknown", "reason":"application_witness_missing"}),
            );
        }
        // Исключения LAN и других VPN применяет helper по своему снимку сети,
        // а не политика: для адреса из их диапазонов решение здесь не доказано.
        let address = target.parse::<std::net::IpAddr>().ok();
        if address.is_some_and(|address| {
            (self.effective_lan() && in_lan_ranges(address))
                || (self.local_vpn_direct && in_vpn_private_ranges(address))
        }) {
            return Ok(serde_json::json!({"status":"unknown", "reason":"helper_exclusion"}));
        }
        // Подсеть другого VPN бывает и публичной: решение политики верно, только
        // если эту подсеть не маршрутизирует другой VPN.
        let vpn_caveat =
            self.local_vpn_direct && address.is_some_and(|address| !is_link_local(address));
        let name;
        let destination = match address {
            Some(address) => Destination::Ip {
                address,
                name: None,
            },
            None => {
                name = target.parse::<DomainName>().map_err(|_| "domain")?;
                Destination::Name {
                    name: &name,
                    resolution: Resolution::Missing,
                }
            }
        };
        Ok(
            match policy.evaluate_destination(
                &DestinationFlow {
                    executable: None,
                    destination,
                },
                &EvaluationContext::default(),
            ) {
                Evaluation::Decided { .. } if address.is_none() => {
                    serde_json::json!({"status":"unknown", "reason":"dns_witness_missing"})
                }
                Evaluation::Decided { decision, .. } => {
                    let mut value = serde_json::json!({"status":"fixture", "action":format!("{:?}", decision.action), "origin":format!("{:?}", decision.origin)});
                    if vpn_caveat {
                        value["caveat"] = "local_vpn_exclusion".into();
                    }
                    value
                }
                Evaluation::NeedResolution(_) => {
                    serde_json::json!({"status":"unknown", "reason":"dns_missing"})
                }
                Evaluation::Rejected(_) => {
                    serde_json::json!({"status":"unknown", "reason":"evaluation_rejected"})
                }
            },
        )
    }
    pub fn json(&self) -> String {
        serde_json::to_string(self).expect("DTO без fallible полей")
    }
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        if raw.len() > 262144 {
            return Err("limit");
        }
        let draft: Self = serde_json::from_str(raw).map_err(|_| "format")?;
        draft.base_policy()?;
        Ok(draft)
    }
    /// Enabled reference требует trusted resolver; пропуск preset запрещён.
    pub fn policy(&self) -> Result<Policy, &'static str> {
        if self
            .ru_direct
            .as_ref()
            .is_some_and(|reference| reference.enabled)
        {
            return Err("routing_storage");
        }
        self.base_policy()
    }
    pub fn base_policy(&self) -> Result<Policy, &'static str> {
        if self.ru_direct.as_ref().is_some_and(|reference| {
            reference.snapshot.len() != 64
                || !reference.snapshot.bytes().all(|b| b.is_ascii_hexdigit())
        }) {
            return Err("invalid_input");
        }
        if ![1, 2, 3].contains(&self.version) || self.rules.len() > 256 {
            return Err("limit");
        }
        let bytes: usize = self
            .rules
            .iter()
            .flat_map(|r| {
                r.executables
                    .iter()
                    .chain(&r.domains)
                    .chain(&r.destinations)
            })
            .map(String::len)
            .sum();
        let bytes = bytes
            + self
                .rules
                .iter()
                .flat_map(|r| r.platform_sources.iter().flatten())
                .map(|s| s.bytes())
                .sum::<usize>();
        if bytes > 200_000 {
            return Err("limit");
        }
        if self
            .rules
            .iter()
            .filter_map(|r| r.transport.as_ref())
            .filter_map(|t| t.destination_ports.as_ref())
            .map(Vec::len)
            .sum::<usize>()
            > 4096
        {
            return Err("limit");
        }
        let mut ids = std::collections::HashSet::new();
        let mut rules = Vec::with_capacity(self.rules.len());
        for input in &self.rules {
            if self.version < 3 && input.transport.is_some() {
                return Err("format");
            }
            if (self.version >= 2) != input.platform_sources.is_some() {
                return Err("format");
            }
            let sources = input.platform_sources.as_deref().unwrap_or_default();
            if sources.len() > 16 {
                return Err("limit");
            }
            let platform_sources = sources
                .iter()
                .map(|s| s.typed())
                .collect::<Result<Vec<_>, _>>()?;
            if platform_sources
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != platform_sources.len()
            {
                return Err("duplicate_parameter");
            }

            if input.id == 0 || input.id > 9_007_199_254_740_991 || !ids.insert(input.id) {
                return Err("id");
            }
            if [&input.executables, &input.domains, &input.destinations]
                .iter()
                .any(|v| v.len() > 64 || v.iter().any(|s| s.len() > 4096))
            {
                return Err("limit");
            }
            if input.executables.iter().any(|s| {
                yonik_domain::process_name_selector(s).is_none()
                    && (!s.starts_with('/')
                        || s.contains(['\0', '\n'])
                        || s.split('/').any(|c| c == ".." || c == "."))
            }) {
                return Err("executable");
            }
            let domains = input
                .domains
                .iter()
                .map(|s| {
                    let (suffix, name) = s
                        .strip_prefix("*.")
                        .map_or((false, s.as_str()), |s| (true, s));
                    let name: DomainName = name.parse().map_err(|_| "domain")?;
                    Ok(if suffix {
                        DomainPattern::Suffix(name)
                    } else {
                        DomainPattern::Exact(name)
                    })
                })
                .collect::<Result<Vec<_>, &'static str>>()?;
            let destinations = input
                .destinations
                .iter()
                .map(|s| {
                    let value = match s.parse::<std::net::IpAddr>() {
                        Ok(ip) => format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }),
                        Err(_) => s.clone(),
                    };
                    value.parse().map_err(|_| "cidr")
                })
                .collect::<Result<Vec<_>, _>>()?;
            rules.push(Rule {
                id: input.id,
                enabled: input.enabled,
                action: action(&input.action)?,
                conditions: Conditions {
                    transport: input
                        .transport
                        .as_ref()
                        .map(|v| v.typed())
                        .transpose()?
                        .unwrap_or_default(),
                    platform_sources,
                    executables: input.executables.clone(),
                    domains,
                    destinations,
                },
            });
        }
        if self.json().len() > 262144 {
            return Err("limit");
        }
        Ok(Policy {
            user_rules: rules,
            default_action: action(&self.default_action)?,
            ..Policy::default()
        })
    }
    pub fn put(&mut self, input: RuleInput, confirm_broad: bool) -> Result<(), &'static str> {
        let mut candidate = self.clone();
        if input.transport.is_some() {
            candidate.version = 3;
            for rule in &mut candidate.rules {
                if rule.platform_sources.is_none() {
                    rule.platform_sources = Some(vec![]);
                }
            }
        }
        if input
            .platform_sources
            .as_ref()
            .is_some_and(|s| !s.is_empty())
            && candidate.version == 1
        {
            candidate.version = 2;
            for rule in &mut candidate.rules {
                rule.platform_sources = Some(vec![]);
            }
        }
        let mut input = input;
        if input.transport.is_none() {
            input.transport = candidate
                .rules
                .iter()
                .find(|r| r.id == input.id)
                .and_then(|r| r.transport.clone());
        }

        if candidate.version == 1 && input.platform_sources.as_ref().is_some_and(Vec::is_empty) {
            input.platform_sources = None;
        }
        if candidate.version >= 2 && input.platform_sources.is_none() {
            input.platform_sources = Some(
                candidate
                    .rules
                    .iter()
                    .find(|r| r.id == input.id)
                    .and_then(|r| r.platform_sources.clone())
                    .unwrap_or_default(),
            );
        }

        if input.executables.is_empty()
            && input.domains.is_empty()
            && input.destinations.is_empty()
            && input.platform_sources.as_ref().is_none_or(Vec::is_empty)
            && !input
                .transport
                .as_ref()
                .is_some_and(|t| t.typed().is_ok_and(|t| t.constrained()))
            && !confirm_broad
        {
            return Err("broad");
        }
        if let Some(rule) = candidate.rules.iter_mut().find(|r| r.id == input.id) {
            *rule = input;
        } else {
            candidate.rules.push(input);
        }
        candidate.base_policy()?;
        *self = candidate;
        Ok(())
    }
}

/// Только запрос пользователя; PID остаётся диагностикой и не входит в RuleInput.
#[cfg(target_os = "linux")]
pub fn catalog(
    processes: bool,
    query: &str,
    offset: usize,
    #[cfg(feature = "test-support")] observer: Option<yonik_linux::applications::CatalogObserver>,
) -> Result<serde_json::Value, &'static str> {
    use yonik_linux::applications::{Catalog, Limits};
    if query.len() > 256 || offset > 4096 {
        return Err("limit");
    }
    let mut roots = vec![
        std::path::PathBuf::from("/usr/local/share/applications"),
        std::path::PathBuf::from("/usr/share/applications"),
    ];
    if let Some(home) = std::env::var_os("XDG_DATA_HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        roots.insert(0, home.join("applications"));
    } else if let Some(home) = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        roots.insert(0, home.join(".local/share/applications"));
    }
    let catalog = Catalog::new(roots, "/proc".into(), "ru".into(), Limits::default())
        .map_err(|_| "catalog")?;
    #[cfg(feature = "test-support")]
    let catalog = catalog.with_observer(observer);
    let (items, incomplete) = if processes {
        let snapshot = catalog.process_snapshot().map_err(|_| "catalog")?;
        (snapshot.items.into_iter().map(|p| serde_json::json!({"name":p.name,"pid":p.pid,"executable":p.exe.and_then(|p| p.to_str().map(str::to_owned)), "unsupported":""})).collect::<Vec<_>>(), snapshot.incomplete)
    } else {
        let snapshot = catalog.desktop_snapshot().map_err(|_| "catalog")?;
        (
            snapshot
                .items
                .into_iter()
                .map(|p| {
                    let (path, unsupported) = match p.executable {
                        Ok(path) => (path.to_str().map(str::to_owned), String::new()),
                        Err(reason) => (None, format!("{reason:?}")),
                    };
                    serde_json::json!({"name":p.name,"executable":path,"unsupported":unsupported})
                })
                .collect::<Vec<_>>(),
            snapshot.incomplete,
        )
    };
    let query = query.to_lowercase();
    let filtered: Vec<_> = items
        .into_iter()
        .filter(|p| {
            p["name"]
                .as_str()
                .is_some_and(|name| name.to_lowercase().contains(&query))
        })
        .collect();
    Ok(
        serde_json::json!({"total":filtered.len(),"offset":offset,"incomplete":incomplete,"items":filtered.into_iter().skip(offset).take(32).collect::<Vec<_>>()}),
    )
}

#[cfg(test)]
mod preset_reference_tests {
    #[test]
    fn preset_reference_roundtrips_separately_from_user_rules() {
        let json = format!(
            r#"{{"version":1,"rules":[],"default_action":"proxy","ru_direct":{{"snapshot":"{}","enabled":true}}}}"#,
            "a".repeat(64)
        );
        let draft = super::Draft::parse(&json).expect("отдельная preset reference");
        assert!(draft.rules.is_empty());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&draft.json()).expect("json")["ru_direct"]["snapshot"],
            "a".repeat(64)
        );
    }
}
