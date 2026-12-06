use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;
use yonik_import::{ParsedServer, Protocol, ReviewFlag, Security, Transport};

use crate::{
    CompileError, Engine,
    finalmask::{self, MaskError},
};

#[derive(Default)]
pub(crate) struct Options {
    pub sni: String,
    pub fingerprint: String,
    pub alpn: Vec<String>,
    pub public_key: String,
    pub short_id: String,
    pub flow: String,
    pub host: String,
    pub path: String,
    pub mode: String,
    pub service: String,
    pub authority: String,
    pub spider_path: String,
    pub cipher: String,
    pub xudp_mux: bool,
    pub reality_h2: bool,
    /// Проверенный объект `streamSettings.finalmask` (только Xray).
    pub finalmask: Option<Value>,
    /// SHA-256 сертификата пира в hex для `tlsSettings.pinnedPeerCertSha256`.
    pub pinned_peer_cert_sha256: String,
}

type Parameters = BTreeMap<String, String>;

fn take(parameters: &mut Parameters, key: &str) -> String {
    parameters.remove(key).unwrap_or_default()
}

const SHA256_HEX_LEN: usize = 64;

/// `fm` — компактный JSON `streamSettings.finalmask`. TCP-маски применяются
/// к TCP-соединениям транспорта, quicParams — только к Hysteria2.
fn finalmask_option(
    text: &str,
    protocol: Protocol,
    transport: Transport,
    engine: Engine,
    alpn: &[String],
) -> Result<Value, CompileError> {
    // У sing-box нет эквивалента: отброшенная маска молча сняла бы защиту от DPI.
    if engine != Engine::Xray {
        return Err(CompileError::UnsupportedOption);
    }
    let (mask, shape) = finalmask::parse_server_parameter(text).map_err(|error| match error {
        MaskError::Schema => CompileError::InvalidParameter,
        MaskError::UnsupportedField
        | MaskError::UnsupportedMask
        | MaskError::UnsupportedCongestion => CompileError::UnsupportedOption,
    })?;
    let quic = protocol == Protocol::Hysteria2 && transport == Transport::Quic;
    // XHTTP с ALPN ровно h3 идёт поверх QUIC, TCP-маска к нему не применится.
    let xhttp_h3 = transport == Transport::Xhttp && alpn.len() == 1 && alpn[0] == "h3";
    let tcp = !quic
        && !xhttp_h3
        && matches!(
            transport,
            Transport::Tcp | Transport::WebSocket | Transport::Grpc | Transport::Xhttp
        );
    if (shape.tcp && !tcp) || (shape.quic_params && !quic) {
        return Err(CompileError::UnsupportedOption);
    }
    Ok(mask)
}

/// `pinSHA256` закрепляет сертификат пира: Xray принимает leaf с этим
/// SHA-256 без проверки цепочки, поэтому значение проверяется строго.
fn pinned_certificate(
    pin: String,
    security: Security,
    engine: Engine,
) -> Result<String, CompileError> {
    if engine != Engine::Xray || security != Security::Tls {
        return Err(CompileError::UnsupportedOption);
    }
    if pin.len() != SHA256_HEX_LEN || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CompileError::InvalidParameter);
    }
    Ok(pin)
}

fn vmess_parameters(server: &ParsedServer) -> Result<Parameters, CompileError> {
    let value: Value = serde_json::from_str(server.parameters().expose())
        .map_err(|_| CompileError::InvalidParameter)?;
    let Value::Object(mut object) = value else {
        return Err(CompileError::InvalidParameter);
    };
    // Эти поля уже проверены импортом и представлены типизированными значениями.
    for key in ["ps", "add", "port", "id"] {
        object.remove(key);
    }
    if let Some(version) = object.remove("v") {
        if version != "2" && version != 2 {
            return Err(CompileError::UnsupportedOption);
        }
    }
    if let Some(aid) = object.remove("aid") {
        if aid != "0" && aid != 0 {
            return Err(CompileError::UnsupportedOption);
        }
    }
    let mut parameters = Parameters::new();
    for (key, value) in object {
        let text = value.as_str().ok_or(CompileError::InvalidParameter)?;
        let key = match key.as_str() {
            "net" => "type",
            "tls" => "security",
            "type" => "headerType",
            other => other,
        };
        if text.is_empty() {
            continue;
        }
        let key = if key == "path" && server.transport() == Transport::Grpc {
            "serviceName"
        } else {
            key
        };
        parameters.insert(key.to_owned(), text.to_owned());
    }
    Ok(parameters)
}

pub(crate) fn validate(
    server: &ParsedServer,
    engine: Engine,
    require_reality_h2: bool,
) -> Result<Options, CompileError> {
    if server.review_flags().iter().any(|flag| {
        matches!(
            flag,
            ReviewFlag::UnknownParameter
                | ReviewFlag::UnsafeOption
                | ReviewFlag::UnsupportedOption
                | ReviewFlag::UnsupportedCipher
                | ReviewFlag::LegacyOption
        )
    }) {
        return Err(CompileError::UnsupportedOption);
    }
    let protocol = server.protocol();
    let transport = server.transport();
    let security = server.security();
    match (protocol, transport, engine) {
        (Protocol::Hysteria2, Transport::Quic, Engine::Xray) => {}
        (Protocol::Hysteria2, _, _) => return Err(CompileError::UnsupportedTransport),
        (_, Transport::Tcp | Transport::WebSocket | Transport::Grpc, _)
        | (_, Transport::Xhttp, Engine::Xray) => {}
        _ => return Err(CompileError::UnsupportedTransport),
    }
    if security == Security::Unsupported {
        return Err(CompileError::UnsupportedSecurity);
    }
    if !matches!(
        protocol,
        Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::Hysteria2
    ) && transport != Transport::Tcp
    {
        return Err(CompileError::UnsupportedTransport);
    }
    if matches!(protocol, Protocol::Shadowsocks | Protocol::Socks5) && security != Security::None {
        return Err(CompileError::UnsupportedSecurity);
    }
    if matches!(protocol, Protocol::Trojan | Protocol::Hysteria2) && security != Security::Tls {
        return Err(CompileError::UnsupportedSecurity);
    }
    // Xray 26.10.31 разрешает REALITY для RAW, gRPC и XHTTP.
    if security == Security::Reality
        && !(protocol == Protocol::Vless
            && (transport == Transport::Tcp
                || engine == Engine::Xray
                    && matches!(transport, Transport::Grpc | Transport::Xhttp)))
    {
        return Err(CompileError::UnsupportedSecurity);
    }
    // Xray 26.10.31 не допускает plaintext VLESS к публичному серверу.
    // Имена без TLS пока консервативно отклоняем: DNS не входит в компилятор.
    if engine == Engine::Xray && protocol == Protocol::Vless && security == Security::None {
        let private = server
            .endpoint()
            .host()
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| match ip.to_canonical() {
                std::net::IpAddr::V4(ip) => {
                    ip.is_loopback() || ip.is_private() || ip.is_link_local()
                }
                std::net::IpAddr::V6(ip) => {
                    ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()
                }
            });
        if !private {
            return Err(CompileError::UnsupportedSecurity);
        }
    }
    let mut parameters = if protocol == Protocol::Vmess {
        vmess_parameters(server)?
    } else {
        url::form_urlencoded::parse(server.parameters().expose().as_bytes())
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect()
    };
    // Значения этих двух полей уже определили enum в импорте.
    parameters.remove("type");
    parameters.remove("security");
    if let Some(insecure) = parameters.remove("allowInsecure") {
        if !matches!(insecure.as_str(), "false" | "0") {
            return Err(CompileError::UnsupportedOption);
        }
    }
    let encryption = take(&mut parameters, "encryption");
    if !encryption.is_empty() && (protocol != Protocol::Vless || encryption != "none") {
        return Err(CompileError::UnsupportedOption);
    }
    let header = take(&mut parameters, "headerType");
    if !matches!(header.as_str(), "" | "none") {
        return Err(CompileError::UnsupportedOption);
    }
    let mut options = Options {
        flow: take(&mut parameters, "flow"),
        ..Options::default()
    };
    if !options.flow.is_empty()
        && (options.flow != "xtls-rprx-vision"
            || protocol != Protocol::Vless
            || transport != Transport::Tcp
            || security == Security::None)
    {
        return Err(CompileError::UnsupportedOption);
    }
    if let Some(packet_encoding) = parameters.remove("packetEncoding") {
        if packet_encoding != "xudp"
            || protocol != Protocol::Vless
            || engine != Engine::Xray
            || security != Security::Reality
        {
            return Err(CompileError::UnsupportedOption);
        }
        match transport {
            // VLESS outbound сам кодирует UDP как XUDP при Vision.
            Transport::Tcp if options.flow == "xtls-rprx-vision" => {}
            Transport::Grpc | Transport::Xhttp => options.xudp_mux = true,
            _ => return Err(CompileError::UnsupportedOption),
        }
    }
    if security != Security::None {
        options.sni = take(&mut parameters, "sni");
        if options.sni.is_empty() {
            options.sni = server.endpoint().host().to_owned();
        }
        if options.sni.len() > 253
            || options
                .sni
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
            || options.sni.contains(['/', '\\', '@', '#', '?'])
        {
            return Err(CompileError::InvalidParameter);
        }
        options.fingerprint = take(&mut parameters, "fp");
        if !matches!(
            options.fingerprint.as_str(),
            "" | "chrome"
                | "firefox"
                | "safari"
                | "ios"
                | "android"
                | "edge"
                | "360"
                | "qq"
                | "random"
                | "randomized"
        ) {
            return Err(CompileError::UnsupportedOption);
        }
        if security == Security::Tls {
            let alpn = take(&mut parameters, "alpn");
            if !alpn.is_empty() {
                for item in alpn.split(',') {
                    if item.is_empty()
                        || item.len() > 255
                        || !item.bytes().all(|b| b.is_ascii_graphic())
                    {
                        return Err(CompileError::InvalidParameter);
                    }
                    options.alpn.push(item.to_owned());
                }
            }
        } else {
            // Пустой ALPN оставляет fingerprint по умолчанию. Явный h2
            // остаётся в отложенном конфиге до проверки отдельного ELF.
            if engine == Engine::Xray {
                match parameters.remove("alpn").as_deref() {
                    None | Some("") => {}
                    Some("h2")
                        if require_reality_h2
                            && options.xudp_mux
                            && options.fingerprint == "chrome" =>
                    {
                        options.reality_h2 = true;
                    }
                    _ => return Err(CompileError::UnsupportedOption),
                }
            }
            options.public_key = take(&mut parameters, "pbk");
            if URL_SAFE_NO_PAD
                .decode(&options.public_key)
                .map_or(true, |key| key.len() != 32)
                || options.fingerprint.is_empty()
            {
                return Err(CompileError::InvalidParameter);
            }
            options.spider_path = take(&mut parameters, "spx");
            if !options.spider_path.is_empty() && options.spider_path != "/" {
                if !options.spider_path.starts_with('/')
                    || options.spider_path.starts_with("//")
                    || options.spider_path.contains(['\\', '#'])
                    || options
                        .spider_path
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(CompileError::InvalidParameter);
                }
                if engine == Engine::SingBox {
                    return Err(CompileError::UnsupportedOption);
                }
            }
            options.short_id = take(&mut parameters, "sid");
            if options.short_id.len() > 16
                || options.short_id.len() % 2 != 0
                || !options.short_id.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(CompileError::InvalidParameter);
            }
        }
    }
    match transport {
        Transport::WebSocket | Transport::Xhttp => {
            options.host = take(&mut parameters, "host");
            options.path = take(&mut parameters, "path");
            if options.path.is_empty() {
                options.path = "/".into();
            }
            if !options.path.starts_with('/')
                || options.path.chars().any(char::is_control)
                || options
                    .host
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(CompileError::InvalidParameter);
            }
            // sing-box трактует ?ed как ранний payload, Xray — как часть URI.
            if transport == Transport::WebSocket && options.path.contains('?') {
                return Err(CompileError::UnsupportedOption);
            }
            if transport == Transport::Xhttp {
                options.mode = take(&mut parameters, "mode");
                if options.mode.is_empty() {
                    options.mode = "auto".into();
                }
                if !matches!(
                    options.mode.as_str(),
                    "auto" | "packet-up" | "stream-up" | "stream-one"
                ) {
                    return Err(CompileError::UnsupportedOption);
                }
            }
        }
        Transport::Grpc => {
            // gun соответствует обычному gRPC обоих ядер; multiMode не подменяется.
            if parameters.remove("mode").is_some_and(|mode| mode != "gun") {
                return Err(CompileError::UnsupportedOption);
            }
            options.authority = take(&mut parameters, "authority");
            if !options.authority.is_empty() {
                if options.authority.contains(['/', '\\', '@', '#', '?', '%'])
                    || !options.authority.bytes().all(|b| b.is_ascii_graphic())
                    || url::Url::parse(&format!("https://{}/", options.authority))
                        .map_or(true, |url| url.host_str().is_none())
                {
                    return Err(CompileError::InvalidParameter);
                }
                if engine == Engine::SingBox {
                    return Err(CompileError::UnsupportedOption);
                }
            }
            options.service = take(&mut parameters, "serviceName");
            if options.service.chars().any(char::is_control) {
                return Err(CompileError::InvalidParameter);
            }
        }
        _ => {}
    }
    if let Some(mask) = parameters.remove("fm") {
        options.finalmask = Some(finalmask_option(
            &mask,
            protocol,
            transport,
            engine,
            &options.alpn,
        )?);
    }
    if let Some(pin) = parameters.remove("pinSHA256") {
        options.pinned_peer_cert_sha256 = pinned_certificate(pin, security, engine)?;
    }
    if protocol == Protocol::Vmess {
        options.cipher = take(&mut parameters, "scy");
        if options.cipher.is_empty() {
            options.cipher = "auto".into();
        }
        if !matches!(
            options.cipher.as_str(),
            "auto" | "aes-128-gcm" | "chacha20-poly1305"
        ) {
            return Err(CompileError::UnsupportedOption);
        }
    }
    if !parameters.is_empty() || require_reality_h2 != options.reality_h2 {
        return Err(CompileError::UnsupportedOption);
    }
    Ok(options)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const FRAGMENT: &str = r#"{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20","interval":"10-20"}}]}"#;
    const QUIC: &str =
        r#"{"quicParams":{"congestion":"bbr","keepAlivePeriod":5,"maxIdleTimeout":60}}"#;
    const PIN: &str = "0123456789abcdefABCDEF0123456789abcdef0123456789abcdef0123456789";

    fn mask(
        text: &str,
        protocol: Protocol,
        transport: Transport,
        alpn: &[&str],
    ) -> Result<Value, CompileError> {
        let alpn: Vec<String> = alpn.iter().map(|item| (*item).to_owned()).collect();
        finalmask_option(text, protocol, transport, Engine::Xray, &alpn)
    }

    #[test]
    fn fm_tcp_mask_requires_tcp_carrier() {
        let expected =
            json!({"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20"}}]});
        for transport in [
            Transport::Tcp,
            Transport::WebSocket,
            Transport::Grpc,
            Transport::Xhttp,
        ] {
            assert_eq!(
                mask(FRAGMENT, Protocol::Vless, transport, &[]),
                Ok(expected.clone())
            );
        }
        assert_eq!(
            mask(FRAGMENT, Protocol::Vless, Transport::Xhttp, &["h2", "h3"]),
            Ok(expected)
        );
        for (protocol, transport, alpn) in [
            (Protocol::Vless, Transport::Xhttp, &["h3"][..]),
            (Protocol::Hysteria2, Transport::Quic, &[][..]),
            (Protocol::Vless, Transport::Http2, &[][..]),
        ] {
            assert_eq!(
                mask(FRAGMENT, protocol, transport, alpn),
                Err(CompileError::UnsupportedOption)
            );
        }
    }

    #[test]
    fn fm_quic_params_only_for_hysteria2() {
        assert_eq!(
            mask(QUIC, Protocol::Hysteria2, Transport::Quic, &["h3"]),
            Ok(serde_json::from_str(QUIC).unwrap())
        );
        for (protocol, transport, alpn) in [
            (Protocol::Vless, Transport::Tcp, &[][..]),
            (Protocol::Vless, Transport::Xhttp, &["h3"][..]),
            (Protocol::Trojan, Transport::Grpc, &[][..]),
        ] {
            assert_eq!(
                mask(QUIC, protocol, transport, alpn),
                Err(CompileError::UnsupportedOption)
            );
        }
        let both = r#"{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20"}}],"quicParams":{"congestion":"bbr"}}"#;
        for (protocol, transport) in [
            (Protocol::Hysteria2, Transport::Quic),
            (Protocol::Vless, Transport::Tcp),
        ] {
            assert_eq!(
                mask(both, protocol, transport, &[]),
                Err(CompileError::UnsupportedOption)
            );
        }
    }

    #[test]
    fn fm_errors_are_typed() {
        for (text, error) in [
            ("not json", CompileError::InvalidParameter),
            ("{}", CompileError::InvalidParameter),
            (r#"{"tcp":[],"tcp":[]}"#, CompileError::InvalidParameter),
            (
                r#"{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"0"}}]}"#,
                CompileError::InvalidParameter,
            ),
            (
                r#"{"tcp":[{"type":"noise","settings":{}}]}"#,
                CompileError::UnsupportedOption,
            ),
            (
                r#"{"udp":[{"type":"salamander","settings":{}}]}"#,
                CompileError::UnsupportedOption,
            ),
            (
                r#"{"quicParams":{"congestion":"brutal"}}"#,
                CompileError::UnsupportedOption,
            ),
        ] {
            assert_eq!(
                mask(text, Protocol::Hysteria2, Transport::Quic, &[]),
                Err(error),
                "{text}"
            );
        }
    }

    #[test]
    fn fm_is_not_silently_dropped_for_sing_box() {
        for text in [FRAGMENT, QUIC, "not json"] {
            assert_eq!(
                finalmask_option(text, Protocol::Vless, Transport::Tcp, Engine::SingBox, &[]),
                Err(CompileError::UnsupportedOption)
            );
        }
    }

    #[test]
    fn pin_sha256_is_strict_hex_for_xray_tls() {
        assert_eq!(
            pinned_certificate(PIN.into(), Security::Tls, Engine::Xray),
            Ok(PIN.to_owned())
        );
        for pin in [
            "",
            &PIN[1..],
            &format!("{PIN}0"),
            &PIN.replace('a', "g"),
            "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab",
        ] {
            assert_eq!(
                pinned_certificate(pin.to_owned(), Security::Tls, Engine::Xray),
                Err(CompileError::InvalidParameter),
                "{pin}"
            );
        }
        for (security, engine) in [
            (Security::Reality, Engine::Xray),
            (Security::None, Engine::Xray),
            (Security::Tls, Engine::SingBox),
        ] {
            assert_eq!(
                pinned_certificate(PIN.into(), security, engine),
                Err(CompileError::UnsupportedOption)
            );
        }
    }
}
