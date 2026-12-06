//! Извлечение управляемых серверов; маршрутизация исходного конфига не исполняется.
use crate::{
    FatalError, Field, Issue, IssueCode, MAX_ENTRY_BYTES, MAX_RECORDS, ParsedServer, ReviewFlag,
    model::RecordError, uri,
};
use serde::de::{DeserializeSeed, Deserializer, Error, SeqAccess, Visitor};
use serde_json::{Value, value::RawValue};
use std::{collections::BTreeMap, fmt};

type RawObject<'a> = BTreeMap<String, &'a RawValue>;
type Parameters = Vec<(&'static str, String)>;
struct Records<'a>(Vec<&'a RawValue>);
struct RecordsSeed<'a>(&'a crate::Checkpoint<'a>);
impl<'de> DeserializeSeed<'de> for RecordsSeed<'_> {
    type Value = Records<'de>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        struct RecordsVisitor<'a>(&'a crate::Checkpoint<'a>);
        impl<'de> Visitor<'de> for RecordsVisitor<'_> {
            type Value = Records<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("Ограниченный массив JSON")
            }
            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
                let mut records = Vec::new();
                while let Some(raw) = seq.next_element::<&'de RawValue>()? {
                    self.0
                        .check()
                        .map_err(|_| S::Error::custom("Отмена импорта"))?;
                    if records.len() == MAX_RECORDS {
                        return Err(S::Error::custom("Лимит записей"));
                    }
                    records.push(raw);
                }
                Ok(Records(records))
            }
        }
        d.deserialize_seq(RecordsVisitor(self.0))
    }
}
fn records<'a>(
    text: &'a str,
    checkpoint: &crate::Checkpoint<'_>,
) -> Result<Records<'a>, FatalError> {
    RecordsSeed(checkpoint)
        .deserialize(&mut serde_json::Deserializer::from_str(text))
        .map_err(|_| FatalError::TooManyRecords)
}
fn issue(issues: &mut Vec<Issue>, index: usize, error: RecordError) {
    issues.push(Issue {
        line: index,
        code: error.0,
        field: error.1,
    });
}

pub(crate) fn extract(
    content: &str,
    servers: &mut Vec<ParsedServer>,
    issues: &mut Vec<Issue>,
    checkpoint: &crate::Checkpoint<'_>,
) -> Result<(), FatalError> {
    let roots = if content.trim_start().starts_with('[') {
        records(content, checkpoint)?.0
    } else {
        vec![serde_json::from_str::<&RawValue>(content).map_err(|_| FatalError::InvalidJson)?]
    };
    let mut count = 0usize;
    for root in roots {
        checkpoint.check()?;
        let Ok(config) = serde_json::from_str::<RawObject<'_>>(root.get()) else {
            continue;
        };
        let Some(outbounds) = config.get("outbounds") else {
            continue;
        };
        if !outbounds.get().trim_start().starts_with('[') {
            continue;
        }
        let name = config
            .get("remarks")
            .or_else(|| config.get("tag"))
            .and_then(|r| serde_json::from_str::<String>(r.get()).ok())
            .unwrap_or_default();
        let name: String = name.chars().filter(|c| !c.is_control()).take(160).collect();
        for raw in records(outbounds.get(), checkpoint)?.0 {
            checkpoint.check()?;
            count += 1;
            if count > MAX_RECORDS {
                return Err(FatalError::TooManyRecords);
            }
            if raw.get().len() > MAX_ENTRY_BYTES {
                issue(issues, count, (IssueCode::TooLarge, Field::Payload));
                continue;
            }
            // Каждое дерево ограничено MAX_ENTRY_BYTES; глубина проверена до extract.
            let node: Value =
                serde_json::from_str(raw.get()).map_err(|_| FatalError::InvalidJson)?;
            if node.get("type").is_some() {
                let result = crate::singbox::normalize(&node);
                match result {
                    Ok(mut server) => {
                        server.source = crate::SecretText::new(raw.get().to_owned());
                        if node.get("protocol").is_some()
                            || config
                                .keys()
                                .any(|k| !matches!(k.as_str(), "outbounds" | "tag" | "remarks"))
                        {
                            server.review_flags.push(ReviewFlag::UnsupportedOption);
                        }
                        servers.push(server);
                    }
                    Err(error) => issue(issues, count, error),
                }
                continue;
            }
            let Some(protocol) = node.get("protocol") else {
                continue;
            };
            match protocol.as_str() {
                Some("freedom" | "blackhole" | "dns") => continue,
                Some("vless" | "shadowsocks" | "vmess" | "trojan") => {}
                _ => {
                    issue(
                        issues,
                        count,
                        (IssueCode::UnsupportedProtocol, Field::Source),
                    );
                    continue;
                }
            }
            let normalized = if matches!(protocol.as_str(), Some("shadowsocks" | "trojan")) {
                normalize_shadowsocks(&node, &name, count, servers)
            } else {
                normalize(&node, &name, count, servers)
            };
            match normalized {
                Ok(()) => {}
                Err(error) => issue(issues, count, error),
            }
            if servers.len() > MAX_RECORDS {
                return Err(FatalError::TooManyRecords);
            }
        }
    }
    Ok(())
}
fn invalid() -> RecordError {
    (IssueCode::InvalidJson, Field::Parameters)
}
fn text<'a>(node: &'a Value, key: &str, default: &'a str) -> Result<&'a str, RecordError> {
    node.get(key)
        .map_or(Ok(default), |v| v.as_str().ok_or_else(invalid))
}
fn unknown(node: &Value, allowed: &[&str]) -> bool {
    node.as_object()
        .is_some_and(|object| object.keys().any(|key| !allowed.contains(&key.as_str())))
}
fn normalize(
    node: &Value,
    name: &str,
    index: usize,
    servers: &mut Vec<ParsedServer>,
) -> Result<(), RecordError> {
    let vmess = node["protocol"] == "vmess";
    let settings = node
        .get("settings")
        .filter(|v| v.is_object())
        .ok_or_else(invalid)?;
    let endpoints = settings
        .get("vnext")
        .and_then(Value::as_array)
        .filter(|v| !v.is_empty())
        .ok_or_else(invalid)?;
    if vmess && endpoints.len() != 1 {
        return Err(invalid());
    }
    let (parameters, mut unsupported) = stream_parameters(node)?;
    unsupported |= unknown(settings, &["vnext"]);
    let label = if name.is_empty() {
        text(node, "tag", "Xray")?
    } else {
        name
    };
    let label: String = label
        .chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect();
    let mut pending = Vec::new();
    for endpoint in endpoints {
        unsupported |= unknown(endpoint, &["address", "port", "users"]);
        let host = text(endpoint, "address", "")?;
        // Запрещаем URI-инъекцию до передачи канонической проверки endpoint в uri::parse.
        if host.is_empty()
            || host
                .chars()
                .any(|c| c.is_control() || matches!(c, '/' | '?' | '#' | '@' | '%' | '[' | ']'))
        {
            return Err((IssueCode::InvalidHost, Field::Endpoint));
        }
        let port = endpoint
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|p| *p != 0)
            .ok_or((IssueCode::InvalidPort, Field::Endpoint))?;
        let users = endpoint
            .get("users")
            .and_then(Value::as_array)
            .filter(|v| !v.is_empty())
            .ok_or((IssueCode::InvalidCredentials, Field::Credentials))?;
        if vmess && users.len() != 1 {
            return Err(invalid());
        }
        for user in users {
            if servers.len() + pending.len() >= MAX_RECORDS {
                return Err((IssueCode::TooLarge, Field::Payload));
            }
            let id = text(user, "id", "")?;
            let mut server = if vmess {
                normalize_vmess(host, port, user, &parameters, &label)?
            } else {
                let mut pairs = parameters.clone();
                for key in ["encryption", "flow"] {
                    if user.get(key).is_some() {
                        pairs.push((key, text(user, key, "")?.to_owned()));
                    }
                }
                let query = url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(pairs)
                    .finish();
                let auth =
                    percent_encoding::utf8_percent_encode(id, percent_encoding::NON_ALPHANUMERIC);
                let address = if host.contains(':') {
                    format!("[{host}]")
                } else {
                    host.to_owned()
                };
                let mut source =
                    url::Url::parse(&format!("vless://{auth}@{address}:{port}?{query}"))
                        .map_err(|_| (IssueCode::InvalidHost, Field::Endpoint))?;
                source.set_fragment(Some(&format!("{label} [{index}.{}]", pending.len() + 1)));
                uri::parse(source.as_str())?
            };
            let allowed: &[&str] = if vmess {
                &["id", "security", "alterId", "email", "level"]
            } else {
                &["id", "encryption", "flow", "email", "level"]
            };
            if unsupported
                || unknown(user, allowed)
                || user.get("level").is_some_and(|v| v.as_u64() != Some(0))
            {
                server.review_flags.push(ReviewFlag::UnsupportedOption);
            }
            pending.push(server);
        }
    }
    servers.extend(pending);
    Ok(())
}

fn stream_parameters(node: &Value) -> Result<(Parameters, bool), RecordError> {
    let stream = node.get("streamSettings");
    if stream.is_some_and(|v| !v.is_object()) {
        return Err(invalid());
    }
    let empty = serde_json::json!({});
    let stream = stream.unwrap_or(&empty);
    let network = text(stream, "network", "tcp")?;
    let security = text(stream, "security", "none")?;
    let mut parameters = vec![
        ("type", network.to_owned()),
        ("security", security.to_owned()),
    ];
    let mut unsupported = unknown(
        node,
        &["tag", "protocol", "settings", "streamSettings", "mux"],
    ) || unknown(
        stream,
        &[
            "network",
            "security",
            "tlsSettings",
            "realitySettings",
            "wsSettings",
            "grpcSettings",
            "xhttpSettings",
            "tcpSettings",
            "finalmask",
        ],
    );
    // Структуру маски проверяет компилятор; импорт только переносит объект.
    if let Some(mask) = stream.get("finalmask") {
        if !mask.is_object() {
            return Err(invalid());
        }
        parameters.push(("fm", mask.to_string()));
    }
    if let Some(mux) = node.get("mux") {
        unsupported |= !mux.is_object()
            || unknown(mux, &["enabled"])
            || mux.get("enabled").and_then(Value::as_bool) != Some(false);
    }
    let security_key = match security {
        "tls" => Some("tlsSettings"),
        "reality" => Some("realitySettings"),
        _ => None,
    };
    for key in ["tlsSettings", "realitySettings"] {
        if let Some(options) = stream.get(key) {
            if !options.is_object() {
                return Err(invalid());
            }
            if Some(key) != security_key {
                unsupported = true;
            }
            let allowed: &[&str] = if key == "tlsSettings" {
                &[
                    "serverName",
                    "fingerprint",
                    "alpn",
                    "allowInsecure",
                    "enableSessionResumption",
                ]
            } else {
                &[
                    "serverName",
                    "fingerprint",
                    "publicKey",
                    "shortId",
                    "spiderX",
                ]
            };
            unsupported |= unknown(options, allowed);
            if let Some(resumption) = options.get("enableSessionResumption") {
                unsupported |= resumption.as_bool() != Some(false);
            }
            for (from, to) in [
                ("serverName", "sni"),
                ("fingerprint", "fp"),
                ("publicKey", "pbk"),
                ("shortId", "sid"),
                ("spiderX", "spx"),
            ] {
                if options.get(from).is_some() {
                    parameters.push((to, text(options, from, "")?.to_owned()));
                }
            }
            if let Some(alpn) = options.get("alpn") {
                let parts = alpn
                    .as_array()
                    .ok_or_else(invalid)?
                    .iter()
                    .map(|v| {
                        let token = v.as_str().ok_or_else(invalid)?;
                        // URI-модель разделяет ALPN запятыми и не может сохранить
                        // такую запятую внутри одного native-токена.
                        if token.contains(',') {
                            return Err(invalid());
                        }
                        Ok(token)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                parameters.push(("alpn", parts.join(",")));
            }
            if let Some(insecure) = options.get("allowInsecure") {
                parameters.push((
                    "allowInsecure",
                    insecure.as_bool().ok_or_else(invalid)?.to_string(),
                ));
            }
        }
    }
    for (key, expected, allowed, mapping) in [
        (
            "wsSettings",
            "ws",
            &["path", "headers", "host"][..],
            &[("path", "path"), ("host", "host")][..],
        ),
        (
            "grpcSettings",
            "grpc",
            &["serviceName", "authority", "mode"][..],
            &[
                ("serviceName", "serviceName"),
                ("authority", "authority"),
                ("mode", "mode"),
            ][..],
        ),
        (
            "xhttpSettings",
            "xhttp",
            &["path", "host", "mode"][..],
            &[("path", "path"), ("host", "host"), ("mode", "mode")][..],
        ),
    ] {
        if let Some(options) = stream.get(key) {
            if !options.is_object() {
                return Err(invalid());
            }
            unsupported |= network != expected || unknown(options, allowed);
            // Некоторые источники используют bool mode как расширение клиента.
            // false совпадает с обычным gun; семантика true не доказана,
            // такой профиль сохраняем, но активацию блокируем.
            let grpc_bool_mode =
                key == "grpcSettings" && options.get("mode").is_some_and(Value::is_boolean);
            let opaque_grpc_mode =
                grpc_bool_mode && options.get("mode").and_then(Value::as_bool) != Some(false);
            unsupported |= opaque_grpc_mode;
            for (from, to) in mapping {
                if grpc_bool_mode && *from == "mode" {
                    continue;
                }
                if options.get(from).is_some() {
                    parameters.push((*to, text(options, from, "")?.to_owned()));
                }
            }
            if key == "grpcSettings" && !grpc_bool_mode && options.get("mode").is_some() {
                unsupported |= text(options, "mode", "")? != "gun";
            }
            if key == "wsSettings" {
                if let Some(headers) = options.get("headers") {
                    if !headers.is_object() {
                        return Err(invalid());
                    }
                    unsupported |= unknown(headers, &["Host"]);
                    if headers.get("Host").is_some() {
                        let host = text(headers, "Host", "")?;
                        let field = text(options, "host", "")?;
                        // Два разных Host нельзя выразить одним URI-параметром.
                        if field.is_empty() {
                            parameters.push(("host", host.to_owned()));
                        } else {
                            unsupported |= field != host;
                        }
                    }
                }
            }
        }
    }
    if let Some(tcp) = stream.get("tcpSettings") {
        if !tcp.is_object() {
            return Err(invalid());
        }
        // Даже header.type=none проверяется явно, HTTP camouflage не теряется.
        unsupported |= unknown(tcp, &["header"]);
        if let Some(header) = tcp.get("header") {
            unsupported |= !header.is_object()
                || unknown(header, &["type"])
                || text(header, "type", "none")? != "none";
        }
    }
    Ok((parameters, unsupported))
}

fn normalize_shadowsocks(
    node: &Value,
    name: &str,
    index: usize,
    servers: &mut Vec<ParsedServer>,
) -> Result<(), RecordError> {
    let trojan = node["protocol"] == "trojan";
    let settings = node
        .get("settings")
        .filter(|v| v.is_object())
        .ok_or_else(invalid)?;
    let endpoints = settings
        .get("servers")
        .and_then(Value::as_array)
        .filter(|v| !v.is_empty())
        .ok_or_else(invalid)?;
    if trojan && endpoints.len() != 1 {
        return Err(invalid());
    }
    let (parameters, unsupported) = stream_parameters(node)?;
    let unsupported = unsupported || unknown(settings, &["servers"]);
    let label = if name.is_empty() {
        text(node, "tag", "Shadowsocks")?
    } else {
        name
    };
    let label: String = label
        .chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect();
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(parameters)
        .finish();
    let mut pending = Vec::new();
    for endpoint in endpoints {
        if servers.len() + pending.len() >= MAX_RECORDS {
            return Err((IssueCode::TooLarge, Field::Payload));
        }
        let host = text(endpoint, "address", "")?;
        if host.is_empty()
            || host
                .chars()
                .any(|c| c.is_control() || matches!(c, '/' | '?' | '#' | '@' | '%' | '[' | ']'))
        {
            return Err((IssueCode::InvalidHost, Field::Endpoint));
        }
        let port = endpoint
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|p| *p != 0)
            .ok_or((IssueCode::InvalidPort, Field::Endpoint))?;
        let method = if trojan {
            "trojan"
        } else {
            text(endpoint, "method", "")?
        };
        let password = text(endpoint, "password", "")?;
        if method.is_empty() || password.is_empty() {
            return Err((IssueCode::InvalidCredentials, Field::Credentials));
        }
        let method =
            percent_encoding::utf8_percent_encode(method, percent_encoding::NON_ALPHANUMERIC);
        let password =
            percent_encoding::utf8_percent_encode(password, percent_encoding::NON_ALPHANUMERIC);
        let address = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        let uri = if trojan {
            format!("trojan://{password}@{address}:{port}?{query}")
        } else {
            format!("ss://{method}:{password}@{address}:{port}?{query}")
        };
        let mut source =
            url::Url::parse(&uri).map_err(|_| (IssueCode::InvalidHost, Field::Endpoint))?;
        source.set_fragment(Some(&format!("{label} [{index}.{}]", pending.len() + 1)));
        let mut server = uri::parse(source.as_str())?;
        let allowed: &[&str] = if trojan {
            &["address", "port", "password", "email", "level"]
        } else {
            &["address", "port", "method", "password", "email", "level"]
        };
        if unsupported
            || unknown(endpoint, allowed)
            || endpoint.get("level").is_some_and(|v| v.as_u64() != Some(0))
        {
            server.review_flags.push(ReviewFlag::UnsupportedOption);
        }
        pending.push(server);
    }
    servers.extend(pending);
    Ok(())
}

/// Envelope использует тот же путь проверки, что и импорт VMess URI.
fn normalize_vmess(
    host: &str,
    port: u16,
    user: &Value,
    parameters: &Parameters,
    label: &str,
) -> Result<ParsedServer, RecordError> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let mut envelope = serde_json::json!({
        "v":"2", "ps":label, "add":host, "port":port,
        "id":text(user, "id", "")?, "scy":text(user, "security", "auto")?,
        "aid":0
    });
    if let Some(aid) = user.get("alterId") {
        let aid = aid
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .ok_or((IssueCode::InvalidCredentials, Field::Credentials))?;
        envelope["aid"] = Value::from(aid);
    }
    let mut unsupported = false;
    for (key, value) in parameters {
        let mapped = match *key {
            "type" => "net",
            "security" => "tls",
            "serviceName" => "path",
            "host" | "path" | "sni" | "fp" | "alpn" => key,
            // Не представимые в существующем VMess envelope поля остаются в native JSON.
            _ => {
                unsupported = true;
                continue;
            }
        };
        envelope[mapped] = Value::String(value.clone());
    }
    let source = format!("vmess://{}", STANDARD.encode(envelope.to_string()));
    let mut server = uri::parse(&source)?;
    if unsupported {
        server.review_flags.push(ReviewFlag::UnsupportedOption);
    }
    Ok(server)
}

/// Длина hex-записи SHA-256 закреплённого сертификата.
pub(crate) const PINNED_CERT_HEX_LEN: usize = 64;

/// Прокси-outbound'ы полного профиля как самостоятельные серверы.
/// Маршрутизация, DNS и балансировщик исходного конфига не переносятся.
/// Outbound'ы, которые нельзя выразить сервером, пропускаются.
pub(crate) fn candidate_servers(root: &str, name: &str) -> Vec<ParsedServer> {
    let Ok(root) = serde_json::from_str::<Value>(root) else {
        return Vec::new();
    };
    let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut servers = Vec::new();
    for (index, node) in outbounds.iter().enumerate() {
        if servers.len() >= MAX_RECORDS {
            break;
        }
        let tag = node.get("tag").and_then(Value::as_str).unwrap_or_default();
        let label = match (name.is_empty(), tag.is_empty()) {
            (false, false) => format!("{name} · {tag}"),
            (false, true) => name.to_owned(),
            (true, _) => tag.to_owned(),
        };
        let index = index + 1;
        // Ошибка одного outbound'а не мешает остальным кандидатам.
        let _skipped = match node.get("protocol").and_then(Value::as_str) {
            Some("vless" | "vmess") => normalize(node, &label, index, &mut servers),
            Some("shadowsocks" | "trojan") => {
                normalize_shadowsocks(node, &label, index, &mut servers)
            }
            Some("hysteria") => normalize_hysteria(node, &label, index, &mut servers),
            _ => Ok(()),
        };
    }
    servers
}

/// Xray `hysteria` v2 через тот же путь проверки, что и URI `hysteria2://`.
fn normalize_hysteria(
    node: &Value,
    name: &str,
    index: usize,
    servers: &mut Vec<ParsedServer>,
) -> Result<(), RecordError> {
    let settings = node
        .get("settings")
        .filter(|v| v.is_object())
        .ok_or_else(invalid)?;
    let stream = node
        .get("streamSettings")
        .filter(|v| v.is_object())
        .ok_or_else(invalid)?;
    let hysteria = stream
        .get("hysteriaSettings")
        .filter(|v| v.is_object())
        .ok_or_else(invalid)?;
    let version_two = |v: &Value| v.get("version").and_then(Value::as_u64) == Some(2);
    if !version_two(settings)
        || !version_two(hysteria)
        || text(stream, "network", "")? != "hysteria"
        || text(stream, "security", "")? != "tls"
    {
        return Err((IssueCode::UnsupportedProtocol, Field::Source));
    }
    let mut unsupported = unknown(node, &["tag", "protocol", "settings", "streamSettings"])
        || unknown(settings, &["address", "port", "version"])
        || unknown(hysteria, &["version", "auth"])
        || unknown(
            stream,
            &[
                "network",
                "security",
                "tlsSettings",
                "hysteriaSettings",
                "finalmask",
            ],
        );
    let host = text(settings, "address", "")?;
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '?' | '#' | '@' | '%' | '[' | ']'))
    {
        return Err((IssueCode::InvalidHost, Field::Endpoint));
    }
    let port = settings
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|p| *p != 0)
        .ok_or((IssueCode::InvalidPort, Field::Endpoint))?;
    let auth = text(hysteria, "auth", "")?;
    if auth.is_empty() {
        return Err((IssueCode::InvalidCredentials, Field::Credentials));
    }
    let mut parameters: Parameters = Vec::new();
    if let Some(tls) = stream.get("tlsSettings") {
        if !tls.is_object() {
            return Err(invalid());
        }
        unsupported |= unknown(
            tls,
            &[
                "serverName",
                "fingerprint",
                "alpn",
                "pinnedPeerCertSha256",
                "allowInsecure",
            ],
        );
        if let Some(insecure) = tls.get("allowInsecure") {
            unsupported |= insecure.as_bool() != Some(false);
        }
        for (from, to) in [
            ("serverName", "sni"),
            ("fingerprint", "fp"),
            ("pinnedPeerCertSha256", "pinSHA256"),
        ] {
            let value = text(tls, from, "")?;
            if !value.is_empty() {
                parameters.push((to, value.to_owned()));
            }
        }
        let pin = text(tls, "pinnedPeerCertSha256", "")?;
        unsupported |= !pin.is_empty()
            && (pin.len() != PINNED_CERT_HEX_LEN || !pin.bytes().all(|b| b.is_ascii_hexdigit()));
        if let Some(alpn) = tls.get("alpn") {
            let parts = alpn
                .as_array()
                .ok_or_else(invalid)?
                .iter()
                .map(|v| {
                    v.as_str()
                        .filter(|token| !token.contains(','))
                        .ok_or_else(invalid)
                })
                .collect::<Result<Vec<_>, _>>()?;
            if !parts.is_empty() {
                parameters.push(("alpn", parts.join(",")));
            }
        }
    }
    if let Some(mask) = stream.get("finalmask") {
        if !mask.is_object() {
            return Err(invalid());
        }
        parameters.push(("fm", mask.to_string()));
    }
    if servers.len() >= MAX_RECORDS {
        return Err((IssueCode::TooLarge, Field::Payload));
    }
    let auth = percent_encoding::utf8_percent_encode(auth, percent_encoding::NON_ALPHANUMERIC);
    let address = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(parameters)
        .finish();
    let label: String = name.chars().filter(|c| !c.is_control()).take(160).collect();
    let mut source = url::Url::parse(&format!("hysteria2://{auth}@{address}:{port}?{query}"))
        .map_err(|_| (IssueCode::InvalidHost, Field::Endpoint))?;
    source.set_fragment(Some(&format!("{label} [{index}.1]")));
    let mut server = uri::parse(source.as_str())?;
    if unsupported {
        server.review_flags.push(ReviewFlag::UnsupportedOption);
    }
    servers.push(server);
    Ok(())
}
