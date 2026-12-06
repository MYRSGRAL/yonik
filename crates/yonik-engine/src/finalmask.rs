//! Положительная схема `streamSettings.finalmask` Xray 26.10.31.
//!
//! Общий валидатор для полного профиля и параметра `fm` одиночного сервера.
//! Неизвестное поле не проходит: после upgrade ядра оно может получить эффект.
//! Политика `NativeProfile` сохраняет прежний набор правил полного профиля.

use serde::de::{Deserialize, DeserializeSeed, Deserializer, Error as _, MapAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

/// Компактный JSON внутри query; header-custom с максимальным `rand`
/// умещается с большим запасом.
const MAX_PARAMETER_BYTES: usize = 16 * 1024;
const MAX_HEADER_RAND: u64 = 4096;
/// Номера пакетов и длины фрагментов ограничены размером TCP-записи.
const MAX_FRAGMENT_UNIT: u64 = u16::MAX as u64;
/// Пауза между фрагментами блокирует запись соединения.
const MAX_FRAGMENT_DELAY_MS: u64 = 1000;
/// Границы Xray `QuicParamsConfig.Build`; 0 означает значение ядра по умолчанию.
const KEEP_ALIVE_SECONDS: (u64, u64) = (2, 60);
const MAX_IDLE_SECONDS: (u64, u64) = (4, 120);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MaskPolicy {
    /// Полный профиль: TCP `header-custom`, базовые quicParams.
    NativeProfile,
    /// Параметр `fm`: дополнительно `fragment` и таймеры QUIC.
    ServerParameter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MaskError {
    Schema,
    UnsupportedField,
    UnsupportedMask,
    UnsupportedCongestion,
}

/// Какие части маски заданы: от этого зависит совместимость с транспортом.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MaskShape {
    pub tcp: bool,
    pub quic_params: bool,
}

type Result<T> = std::result::Result<T, MaskError>;

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Bool,
    Unsigned,
    Array,
    Object,
    /// Xray `Int32Range`: целое или строка `"a-b"`.
    Range,
}

fn object<'a>(v: &'a Value, fields: &[(&str, Kind)]) -> Result<&'a Map<String, Value>> {
    let o = v.as_object().ok_or(MaskError::Schema)?;
    for (k, v) in o {
        let kind = fields
            .iter()
            .find(|(name, _)| *name == k)
            .ok_or(MaskError::UnsupportedField)?
            .1;
        let valid = match kind {
            Kind::Text => v.is_string(),
            Kind::Bool => v.is_boolean(),
            Kind::Unsigned => v.as_u64().is_some(),
            Kind::Array => v.is_array(),
            Kind::Object => v.is_object(),
            Kind::Range => v.is_string() || v.as_u64().is_some(),
        };
        if !valid {
            return Err(MaskError::Schema);
        }
    }
    Ok(o)
}
fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key).and_then(Value::as_str).ok_or(MaskError::Schema)
}
fn array<'a>(v: &'a Value, key: &str) -> Result<&'a [Value]> {
    match v.get(key) {
        None => Ok(&[]),
        Some(Value::Array(a)) => Ok(a),
        _ => Err(MaskError::Schema),
    }
}
fn choice(v: &Value, key: &str, allowed: &[&str]) -> Result<()> {
    if let Some(x) = v.get(key) {
        if !allowed.contains(&x.as_str().ok_or(MaskError::Schema)?) {
            return Err(MaskError::Schema);
        }
    }
    Ok(())
}

/// Строгий вариант Xray `Int32Range`: без знака, без перестановки границ.
fn range_text(s: &str, min: u64, max: u64) -> Result<()> {
    let number = |part: &str| {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(MaskError::Schema);
        }
        part.parse::<u64>().map_err(|_| MaskError::Schema)
    };
    let (from, to) = match s.split_once('-') {
        Some((from, to)) => (number(from)?, number(to)?),
        None => {
            let n = number(s)?;
            (n, n)
        }
    };
    bounds(from, to, min, max)
}
fn range(v: &Value, min: u64, max: u64) -> Result<()> {
    match v {
        Value::String(s) => range_text(s, min, max),
        _ => {
            let n = v.as_u64().ok_or(MaskError::Schema)?;
            bounds(n, n, min, max)
        }
    }
}
fn bounds(from: u64, to: u64, min: u64, max: u64) -> Result<()> {
    if from < min || from > to || to > max {
        return Err(MaskError::Schema);
    }
    Ok(())
}
fn optional_bounded(v: &Value, key: &str, (min, max): (u64, u64)) -> Result<()> {
    match v.get(key).map(|n| n.as_u64().ok_or(MaskError::Schema)) {
        None | Some(Ok(0)) => Ok(()),
        Some(Ok(n)) if (min..=max).contains(&n) => Ok(()),
        Some(_) => Err(MaskError::Schema),
    }
}

fn header_custom(settings: &Value) -> Result<()> {
    object(
        settings,
        &[("clients", Kind::Array), ("servers", Kind::Array)],
    )?;
    for key in ["clients", "servers"] {
        for sequence in array(settings, key)? {
            for item in sequence.as_array().ok_or(MaskError::Schema)? {
                object(
                    item,
                    &[
                        ("type", Kind::Text),
                        ("packet", Kind::Text),
                        ("rand", Kind::Unsigned),
                    ],
                )?;
                if let Some(rand) = item.get("rand") {
                    if rand.as_u64().is_none_or(|n| n > MAX_HEADER_RAND)
                        || item.get("packet").is_some()
                    {
                        return Err(MaskError::UnsupportedMask);
                    }
                } else {
                    choice(item, "type", &["str", "hex", "base64"])?;
                    let packet = text(item, "packet")?;
                    match text(item, "type")? {
                        "hex"
                            if packet.len() % 2 != 0
                                || !packet.bytes().all(|b| b.is_ascii_hexdigit()) =>
                        {
                            return Err(MaskError::UnsupportedMask);
                        }
                        "base64" => {
                            use base64::Engine;
                            base64::engine::general_purpose::STANDARD
                                .decode(packet)
                                .map_err(|_| MaskError::UnsupportedMask)?;
                        }
                        _ => (),
                    }
                }
            }
        }
    }
    Ok(())
}

/// Подмножество Xray `FragmentMask`: packets, length, delay.
/// `interval` — имя `delay` из старого freedom fragment; Xray 26.10.31 его
/// не читает, поэтому оно проверяется и удаляется в `parse_server_parameter`.
fn fragment(settings: &Value) -> Result<()> {
    object(
        settings,
        &[
            ("packets", Kind::Text),
            ("length", Kind::Range),
            ("delay", Kind::Range),
            ("interval", Kind::Range),
        ],
    )?;
    let packets = text(settings, "packets")?;
    if packets != "tlshello" {
        range_text(packets, 1, MAX_FRAGMENT_UNIT)?;
    }
    range(
        settings.get("length").ok_or(MaskError::Schema)?,
        1,
        MAX_FRAGMENT_UNIT,
    )?;
    for key in ["delay", "interval"] {
        if let Some(delay) = settings.get(key) {
            range(delay, 0, MAX_FRAGMENT_DELAY_MS)?;
        }
    }
    Ok(())
}

pub(crate) fn validate(v: &Value, policy: MaskPolicy) -> Result<MaskShape> {
    let server = policy == MaskPolicy::ServerParameter;
    object(v, &[("tcp", Kind::Array), ("quicParams", Kind::Object)])
        .map_err(|_| MaskError::UnsupportedMask)?;
    let masks = array(v, "tcp")?;
    for mask in masks {
        object(mask, &[("type", Kind::Text), ("settings", Kind::Object)])?;
        let settings = &mask["settings"];
        match text(mask, "type")? {
            "header-custom" => header_custom(settings)?,
            "fragment" if server => fragment(settings)?,
            _ => return Err(MaskError::UnsupportedMask),
        }
    }
    let quic = v.get("quicParams");
    if let Some(q) = quic {
        let mut fields = vec![
            ("congestion", Kind::Text),
            ("bbrProfile", Kind::Text),
            ("disablePathMTUDiscovery", Kind::Bool),
        ];
        if server {
            fields.extend([
                ("keepAlivePeriod", Kind::Unsigned),
                ("maxIdleTimeout", Kind::Unsigned),
            ]);
        }
        object(q, &fields)?;
        choice(q, "congestion", &["", "bbr", "reno"])
            .map_err(|_| MaskError::UnsupportedCongestion)?;
        choice(
            q,
            "bbrProfile",
            &["", "conservative", "standard", "aggressive"],
        )
        .map_err(|_| MaskError::UnsupportedCongestion)?;
        optional_bounded(q, "keepAlivePeriod", KEEP_ALIVE_SECONDS)?;
        optional_bounded(q, "maxIdleTimeout", MAX_IDLE_SECONDS)?;
    }
    let shape = MaskShape {
        tcp: !masks.is_empty(),
        quic_params: quic.is_some_and(|q| q.as_object().is_some_and(|q| !q.is_empty())),
    };
    // Пустая маска одиночного сервера не выражает намерения и скорее
    // означает потерю данных при импорте.
    if server && !(shape.tcp || shape.quic_params) {
        return Err(MaskError::Schema);
    }
    Ok(shape)
}

/// Разбирает значение `fm`: JSON-объект без повторяющихся ключей.
/// Возвращает объект, готовый к вставке в `streamSettings.finalmask`.
pub(crate) fn parse_server_parameter(text: &str) -> Result<(Value, MaskShape)> {
    if text.len() > MAX_PARAMETER_BYTES {
        return Err(MaskError::Schema);
    }
    let mut value = UniqueValue::parse(text)?;
    let shape = validate(&value, MaskPolicy::ServerParameter)?;
    if let Some(masks) = value.get_mut("tcp").and_then(Value::as_array_mut) {
        for mask in masks.iter_mut().filter(|mask| mask["type"] == "fragment") {
            if let Some(settings) = mask["settings"].as_object_mut() {
                settings.remove("interval");
            }
        }
    }
    Ok((value, shape))
}

/// serde_json::Value молча оставляет последнее из повторяющихся полей;
/// для маски это неоднозначность, поэтому дубликаты отвергаются.
struct UniqueValue(Value);
impl UniqueValue {
    fn parse(text: &str) -> Result<Value> {
        serde_json::from_str::<Self>(text)
            .map(|v| v.0)
            .map_err(|_| MaskError::Schema)
    }
}
impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueVisitor).map(Self)
    }
}
struct UniqueVisitor;
impl<'de> DeserializeSeed<'de> for UniqueVisitor {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> std::result::Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON с уникальными ключами")
    }
    fn visit_bool<E>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> std::result::Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> std::result::Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E>(self, v: f64) -> std::result::Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_str<E>(self, v: &str) -> std::result::Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> std::result::Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(UniqueVisitor)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> std::result::Result<Value, M::Error> {
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(M::Error::custom("Повторяющееся поле JSON"));
            }
            let value = map.next_value_seed(UniqueVisitor)?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const FRAGMENT: &str = r#"{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20","interval":"10-20"}}]}"#;
    const QUIC: &str =
        r#"{"quicParams":{"congestion":"bbr","keepAlivePeriod":5,"maxIdleTimeout":60}}"#;

    fn server(v: Value) -> Result<MaskShape> {
        validate(&v, MaskPolicy::ServerParameter)
    }

    #[test]
    fn provider_masks_parse_and_drop_inert_interval() {
        let (value, shape) = parse_server_parameter(FRAGMENT).unwrap();
        assert_eq!(
            value,
            json!({"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20"}}]})
        );
        assert_eq!(
            shape,
            MaskShape {
                tcp: true,
                quic_params: false
            }
        );
        let (value, shape) = parse_server_parameter(QUIC).unwrap();
        assert_eq!(value, serde_json::from_str::<Value>(QUIC).unwrap());
        assert_eq!(
            shape,
            MaskShape {
                tcp: false,
                quic_params: true
            }
        );
    }

    #[test]
    fn native_policy_keeps_previous_rules() {
        let native = |v: Value| validate(&v, MaskPolicy::NativeProfile);
        assert_eq!(
            native(serde_json::from_str(FRAGMENT).unwrap()),
            Err(MaskError::UnsupportedMask)
        );
        assert_eq!(
            native(serde_json::from_str(QUIC).unwrap()),
            Err(MaskError::UnsupportedField)
        );
        // Пустая маска полного профиля по-прежнему допустима.
        assert_eq!(native(json!({})), Ok(MaskShape::default()));
        assert!(
            native(json!({"quicParams":{"congestion":"bbr","bbrProfile":"standard","disablePathMTUDiscovery":false}}))
                .is_ok()
        );
    }

    #[test]
    fn server_policy_accepts_fragment_variants() {
        for settings in [
            json!({"packets":"tlshello","length":"10-20"}),
            json!({"packets":"1-3","length":100,"delay":"0-5"}),
            json!({"packets":"2","length":"1-65535","delay":1000}),
            json!({"packets":"tlshello","length":"7","interval":0}),
        ] {
            assert!(
                server(json!({"tcp":[{"type":"fragment","settings":settings}]})).is_ok(),
                "{settings}"
            );
        }
    }

    #[test]
    fn server_policy_rejects_bad_fragment() {
        for (settings, error) in [
            (json!({"length":"10-20"}), MaskError::Schema),
            (json!({"packets":"","length":"10-20"}), MaskError::Schema),
            (json!({"packets":"0-1","length":"10-20"}), MaskError::Schema),
            (
                json!({"packets":"TLSHELLO","length":"10-20"}),
                MaskError::Schema,
            ),
            (json!({"packets":"tlshello"}), MaskError::Schema),
            (
                json!({"packets":"tlshello","length":"0-20"}),
                MaskError::Schema,
            ),
            (
                json!({"packets":"tlshello","length":"20-10"}),
                MaskError::Schema,
            ),
            (
                json!({"packets":"tlshello","length":"-5-10"}),
                MaskError::Schema,
            ),
            (
                json!({"packets":"tlshello","length":"10-"}),
                MaskError::Schema,
            ),
            (
                json!({"packets":"tlshello","length":"1-65536"}),
                MaskError::Schema,
            ),
            (json!({"packets":"tlshello","length":-1}), MaskError::Schema),
            (
                json!({"packets":"tlshello","length":1.5}),
                MaskError::Schema,
            ),
            (
                json!({"packets":"tlshello","length":"10","delay":"0-1001"}),
                MaskError::Schema,
            ),
            (
                json!({"packets":"tlshello","length":"10","interval":"x"}),
                MaskError::Schema,
            ),
            (
                json!({"packets":"tlshello","length":"10","maxSplit":"1-2"}),
                MaskError::UnsupportedField,
            ),
            (
                json!({"packets":"tlshello","length":"10","lengths":[]}),
                MaskError::UnsupportedField,
            ),
        ] {
            assert_eq!(
                server(json!({"tcp":[{"type":"fragment","settings":settings}]})),
                Err(error),
                "{settings}"
            );
        }
        assert_eq!(
            server(json!({"tcp":[{"type":"fragment"}]})),
            Err(MaskError::Schema)
        );
    }

    #[test]
    fn server_policy_rejects_unknown_masks_and_shapes() {
        for (value, error) in [
            (json!({}), MaskError::Schema),
            (json!({"tcp":[]}), MaskError::Schema),
            (json!({"quicParams":{}}), MaskError::Schema),
            (json!([]), MaskError::UnsupportedMask),
            (
                json!({"udp":[{"type":"noise","settings":{}}]}),
                MaskError::UnsupportedMask,
            ),
            (
                json!({"tcp":[{"type":"sudoku","settings":{}}]}),
                MaskError::UnsupportedMask,
            ),
            (json!({"tcp":{}}), MaskError::UnsupportedMask),
            (
                json!({"tcp":[{"type":"fragment","settings":{},"extra":1}]}),
                MaskError::UnsupportedField,
            ),
            (
                json!({"quicParams":{"congestion":"brutal"}}),
                MaskError::UnsupportedCongestion,
            ),
            (
                json!({"quicParams":{"bbrProfile":"turbo"}}),
                MaskError::UnsupportedCongestion,
            ),
            (
                json!({"quicParams":{"keepAlivePeriod":1}}),
                MaskError::Schema,
            ),
            (
                json!({"quicParams":{"keepAlivePeriod":61}}),
                MaskError::Schema,
            ),
            (
                json!({"quicParams":{"maxIdleTimeout":3}}),
                MaskError::Schema,
            ),
            (
                json!({"quicParams":{"maxIdleTimeout":121}}),
                MaskError::Schema,
            ),
            (
                json!({"quicParams":{"maxIdleTimeout":"60"}}),
                MaskError::Schema,
            ),
            (
                json!({"quicParams":{"brutalUp":"100 mbps"}}),
                MaskError::UnsupportedField,
            ),
        ] {
            assert_eq!(server(value.clone()), Err(error), "{value}");
        }
        assert!(server(json!({"quicParams":{"keepAlivePeriod":0,"maxIdleTimeout":0}})).is_ok());
        assert!(
            server(
                json!({"quicParams":{"congestion":"reno","keepAlivePeriod":2,"maxIdleTimeout":120}})
            )
            .is_ok()
        );
    }

    #[test]
    fn server_parameter_rejects_ambiguous_json() {
        for text in [
            "",
            "null",
            "\"x\"",
            "{",
            r#"{"tcp":[],"tcp":[]}"#,
            r#"{"quicParams":{"congestion":"bbr","congestion":"reno"}}"#,
        ] {
            assert!(parse_server_parameter(text).is_err(), "{text}");
        }
        let oversized = format!(
            r#"{{"quicParams":{{"congestion":"bbr"}}}}{}"#,
            " ".repeat(MAX_PARAMETER_BYTES)
        );
        assert_eq!(parse_server_parameter(&oversized), Err(MaskError::Schema));
    }
}
