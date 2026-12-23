//! Operator settings kept in `runtime_config`, with the validation of the
//! retired Python runtime: capture resource limits, the packet pipeline and
//! the detection exclusion filters. Capture (phase 3) reads them; this
//! process only stores them.

use std::net::IpAddr;

use wsbuilder::{arr, obj, Json};

use crate::error::{bounded_int, invalid, py_int, py_str, ApiError};
use crate::store::Store;

/// Stored integer setting: empty or unparsable is the default, otherwise
/// clamped to the bounds (Python `_int_config`).
fn int_config(
    store: &Store,
    key: &str,
    default: i64,
    low: i64,
    high: i64,
) -> Result<i64, ApiError> {
    let stored = store.config(key, "")?;
    if stored.is_empty() {
        return Ok(default);
    }
    Ok(match stored.trim().parse::<i64>() {
        Ok(value) => value.clamp(low, high),
        Err(_) => default,
    })
}

fn object<'a>(values: &'a Json, what: &str) -> Result<&'a Vec<(String, Json)>, ApiError> {
    match values {
        Json::Object(pairs) => Ok(pairs),
        _ => Err(invalid(format!("{what} must be an object"))),
    }
}

// ------------------------------------------------------------------ limits

/// (field, default, low, high): CPU/RAM/storage limits of the capture process.
const LIMITS: &[(&str, i64, i64, i64)] = &[
    ("cpu_percent", 0, 0, 100),
    ("ram_mb", 0, 0, 262_144),
    ("storage_mb", 0, 0, 10_485_760),
    ("resume_percent", 80, 10, 99),
    ("sample_seconds", 5, 1, 300),
    ("cooldown_seconds", 300, 0, 3600),
];

pub fn limit_config(store: &Store) -> Result<Json, ApiError> {
    let mut out = Json::object();
    for (field, default, low, high) in LIMITS {
        out.set(
            field,
            int_config(store, &format!("limit_{field}"), *default, *low, *high)?,
        );
    }
    Ok(out)
}

pub fn set_limit_config(store: &Store, values: &Json) -> Result<Json, ApiError> {
    object(values, "limit config")?;
    let mut clean = Vec::new();
    for (field, _, low, high) in LIMITS {
        match values.get(field) {
            None => {}
            Some(Json::Null) => return Err(invalid(format!("{field} must be a number"))),
            Some(raw) => clean.push((field, bounded_int(raw, field, *low, *high)?)),
        }
    }
    for (field, value) in clean {
        store.set_config(&format!("limit_{field}"), &value.to_string())?;
    }
    limit_config(store)
}

/// What the capture side last wrote about the limits (paused, reason, counters).
pub fn limit_state(store: &Store) -> Result<Json, ApiError> {
    let raw = store.config("limit_state", "")?;
    Ok(Json::parse(&raw)
        .ok()
        .filter(|v| matches!(v, Json::Object(_)))
        .unwrap_or_else(Json::object))
}

pub fn limits_response(store: &Store) -> Result<Json, ApiError> {
    Ok(obj! { "config" => limit_config(store)?, "state" => limit_state(store)? })
}

/// `POST /api/limits/reset`: zeroes the trip and paused-time counters.
pub fn reset_limit_counters(store: &Store) -> Result<Json, ApiError> {
    let mut state = limit_state(store)?;
    state.set(
        "counters",
        obj! {
            "trips" => 0,
            "by_kind" => obj! { "cpu" => 0, "ram" => 0, "storage" => 0 },
            "paused_seconds" => 0.0,
        },
    );
    store.set_config("limit_state", &state.dump())?;
    Ok(obj! { "config" => limit_config(store)?, "state" => state })
}

// ---------------------------------------------------------------- pipeline

const CACHE_LIMIT: (i64, i64, i64) = (20_000, 1_000, 1_000_000);
const JOBS: (i64, i64, i64) = (2, 1, 16);
const PERSIST_MODES: &[&str] = &["alerts", "all"];

pub fn pipeline_config(store: &Store) -> Result<Json, ApiError> {
    let mode = store.config("packet_persist_mode", "")?;
    let mode = if PERSIST_MODES.contains(&mode.as_str()) {
        mode
    } else {
        "alerts".into()
    };
    Ok(obj! {
        "cache_limit" => int_config(store, "packet_cache_limit", CACHE_LIMIT.0, CACHE_LIMIT.1, CACHE_LIMIT.2)?,
        "jobs" => int_config(store, "packet_jobs", JOBS.0, JOBS.1, JOBS.2)?,
        "persist_mode" => mode,
    })
}

pub fn set_pipeline_config(store: &Store, values: &Json) -> Result<Json, ApiError> {
    object(values, "pipeline config")?;
    let cache = values
        .get("cache_limit")
        .map(|v| bounded_int(v, "cache_limit", CACHE_LIMIT.1, CACHE_LIMIT.2))
        .transpose()?;
    let jobs = values
        .get("jobs")
        .map(|v| bounded_int(v, "jobs", JOBS.1, JOBS.2))
        .transpose()?;
    let mode = match values.get("persist_mode") {
        None => None,
        Some(_) => {
            let mode = crate::error::text_field(values, "persist_mode")
                .trim()
                .to_lowercase();
            if !PERSIST_MODES.contains(&mode.as_str()) {
                return Err(invalid(format!(
                    "persist_mode must be one of: {}",
                    PERSIST_MODES.join(", ")
                )));
            }
            Some(mode)
        }
    };
    if let Some(cache) = cache {
        store.set_config("packet_cache_limit", &cache.to_string())?;
    }
    if let Some(jobs) = jobs {
        store.set_config("packet_jobs", &jobs.to_string())?;
    }
    if let Some(mode) = mode {
        store.set_config("packet_persist_mode", &mode)?;
    }
    pipeline_config(store)
}

// -------------------------------------------------------------- exclusions

/// Key kept from the Python runtime (it began as an AI-only filter), so an
/// operator's configured filters survive the upgrade.
const EXCLUSIONS_KEY: &str = "ai_exclusion_filters";
pub const EXCLUSION_IP_TYPES: &[&str] = &["loopback", "private", "public", "multicast"];

fn push_unique<T: PartialEq>(list: &mut Vec<T>, item: T) {
    if !list.contains(&item) {
        list.push(item);
    }
}

fn protocol_name(value: &Json) -> String {
    let name = py_str(value).trim().to_lowercase();
    if name.is_empty() {
        "unknown".into()
    } else {
        name
    }
}

/// Python `safe_int(value, -1)`.
fn port_number(value: &Json) -> i64 {
    py_int(value).unwrap_or(-1)
}

/// Python `ipaddress.ip_network(text, strict=False)` for `addr[/prefix]`.
pub fn is_network(text: &str) -> bool {
    let (addr, prefix) = match text.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (text, None),
    };
    let Ok(ip) = addr.parse::<IpAddr>() else {
        return false;
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    match prefix {
        None => true,
        Some(p) => {
            p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u32>().is_ok_and(|n| n <= max)
        }
    }
}

fn exclusions_json(
    ip_types: Vec<String>,
    cidrs: Vec<String>,
    protocols: Vec<String>,
    ports: Vec<i64>,
) -> Json {
    let list = |items: Vec<String>| {
        let mut out = arr![];
        for item in items {
            out.push(item);
        }
        out
    };
    let mut port_list = arr![];
    for port in ports {
        port_list.push(port);
    }
    obj! {
        "ip_types" => list(ip_types),
        "cidrs" => list(cidrs),
        "protocols" => list(protocols),
        "ports" => port_list,
    }
}

fn items<'a>(data: &'a Json, key: &str) -> &'a [Json] {
    data.get(key)
        .and_then(Json::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

pub fn exclusion_filters(store: &Store) -> Result<Json, ApiError> {
    let data = Json::parse(&store.config(EXCLUSIONS_KEY, "")?).unwrap_or_else(|_| Json::object());
    let (mut ip_types, mut cidrs, mut protocols, mut ports) = (vec![], vec![], vec![], vec![]);
    for v in items(&data, "ip_types") {
        let v = py_str(v);
        if EXCLUSION_IP_TYPES.contains(&v.as_str()) {
            push_unique(&mut ip_types, v);
        }
    }
    for v in items(&data, "cidrs") {
        let v = py_str(v).trim().to_string();
        if !v.is_empty() {
            push_unique(&mut cidrs, v);
        }
    }
    for v in items(&data, "protocols") {
        if !py_str(v).trim().is_empty() {
            push_unique(&mut protocols, protocol_name(v));
        }
    }
    for v in items(&data, "ports") {
        let port = port_number(v);
        if (0..=65535).contains(&port) {
            push_unique(&mut ports, port);
        }
    }
    Ok(exclusions_json(ip_types, cidrs, protocols, ports))
}

fn list_field<'a>(data: &'a Json, key: &str) -> Result<&'a [Json], ApiError> {
    match data.get(key) {
        None => Ok(&[]),
        Some(Json::Array(items)) => Ok(items),
        Some(_) => Err(invalid(format!("{key} debe ser una lista."))),
    }
}

pub fn set_exclusion_filters(store: &Store, filters: Option<&Json>) -> Result<Json, ApiError> {
    let empty = Json::object();
    let data = match filters {
        Some(value @ Json::Object(_)) => value,
        _ => &empty,
    };
    let ip_types_raw = list_field(data, "ip_types")?;
    let mut bad = Vec::new();
    for v in ip_types_raw {
        let v = py_str(v);
        if !EXCLUSION_IP_TYPES.contains(&v.as_str()) {
            push_unique(&mut bad, v);
        }
    }
    if !bad.is_empty() {
        return Err(invalid(format!("Tipo de IP inválido: {}", bad.join(", "))));
    }
    let mut cidrs = Vec::new();
    for item in list_field(data, "cidrs")? {
        let text = py_str(item).trim().to_string();
        if text.is_empty() {
            continue;
        }
        if !is_network(&text) {
            return Err(invalid(format!("IP o bloque CIDR inválido: {text}")));
        }
        push_unique(&mut cidrs, text);
    }
    let mut protocols = Vec::new();
    for item in list_field(data, "protocols")? {
        if !py_str(item).trim().is_empty() {
            push_unique(&mut protocols, protocol_name(item));
        }
    }
    let mut ports = Vec::new();
    for item in list_field(data, "ports")? {
        let port = port_number(item);
        if !(0..=65535).contains(&port) {
            return Err(invalid(format!("Puerto inválido: {}", py_str(item))));
        }
        push_unique(&mut ports, port);
    }
    let mut ip_types = Vec::new();
    for v in ip_types_raw {
        push_unique(&mut ip_types, py_str(v));
    }
    let normalized = exclusions_json(ip_types, cidrs, protocols, ports);
    store.set_config(EXCLUSIONS_KEY, &normalized.dump())?;
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Json {
        Json::parse(text).unwrap()
    }

    #[test]
    fn limits_validate_and_reset_counters() {
        let store = Store::memory();
        assert_eq!(
            limit_config(&store)
                .unwrap()
                .get("resume_percent")
                .and_then(Json::as_i64),
            Some(80)
        );
        assert!(set_limit_config(&store, &parse(r#"{"cpu_percent":null}"#)).is_err());
        assert!(set_limit_config(&store, &parse(r#"{"cpu_percent":101}"#)).is_err());
        let out = set_limit_config(&store, &parse(r#"{"cpu_percent":"50","ram_mb":512}"#)).unwrap();
        assert_eq!(out.get("cpu_percent").and_then(Json::as_i64), Some(50));
        store
            .set_config("limit_state", r#"{"paused":true,"counters":{"trips":4}}"#)
            .unwrap();
        let reset = reset_limit_counters(&store).unwrap();
        let state = reset.get("state").unwrap();
        assert_eq!(state.get("paused").and_then(Json::as_bool), Some(true));
        assert_eq!(
            state
                .get("counters")
                .and_then(|c| c.get("trips"))
                .and_then(Json::as_i64),
            Some(0)
        );
    }

    #[test]
    fn pipeline_rejects_bad_values_before_writing() {
        let store = Store::memory();
        assert!(
            set_pipeline_config(&store, &parse(r#"{"jobs":4,"persist_mode":"some"}"#)).is_err()
        );
        assert_eq!(
            pipeline_config(&store)
                .unwrap()
                .get("jobs")
                .and_then(Json::as_i64),
            Some(2)
        );
        let out =
            set_pipeline_config(&store, &parse(r#"{"jobs":4,"persist_mode":"ALL"}"#)).unwrap();
        assert_eq!(out.get("persist_mode").and_then(Json::as_str), Some("all"));
        store.set_config("packet_cache_limit", "5").unwrap();
        assert_eq!(
            pipeline_config(&store)
                .unwrap()
                .get("cache_limit")
                .and_then(Json::as_i64),
            Some(1000)
        );
    }

    #[test]
    fn exclusions_normalize_and_validate() {
        let store = Store::memory();
        let set = |body: &str| set_exclusion_filters(&store, Some(&parse(body)));
        assert!(set(r#"{"ip_types":["lan"]}"#).is_err());
        assert!(set(r#"{"cidrs":["10.0.0.0/33"]}"#).is_err());
        assert!(set(r#"{"ports":[70000]}"#).is_err());
        assert!(set(r#"{"ports":"80"}"#).is_err());
        let out = set(r#"{"ip_types":["private","private"],"cidrs":[" 10.0.0.1/8 ","fe80::/10"],"protocols":["DNS",""],"ports":["53",53.0]}"#).unwrap();
        assert_eq!(
            out.dump(),
            r#"{"ip_types":["private"],"cidrs":["10.0.0.1/8","fe80::/10"],"protocols":["dns"],"ports":[53]}"#
        );
        assert_eq!(exclusion_filters(&store).unwrap().dump(), out.dump());
        assert_eq!(
            set_exclusion_filters(&store, None)
                .unwrap()
                .get("ports")
                .and_then(Json::as_array)
                .map(Vec::len),
            Some(0)
        );
    }
}
