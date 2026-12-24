//! Detection monitors (Python `monitors.py` and the monitor half of
//! `store.py`): the bundled catalog, its seeding into `monitors`, the
//! operator's CRUD and the monitor settings in `runtime_config`.
//!
//! The catalog is `data/default_monitors.json` (generated, ~29 000 entries)
//! merged with the hand-tuned set of `data/builtin_monitors.json`, exactly as
//! Python built it, so a database seeded by Python is left unchanged. The
//! seeding sync runs only when the catalog digest stored in
//! `runtime_config` differs from the bundled one: an unchanged catalog costs
//! a hash at startup, not a full comparison of every row.

use std::collections::{HashMap, HashSet};

use wsbuilder::sqlite::{DbError, Row, Value};
use wsbuilder::{obj, params, Json};

use crate::error::{invalid, py_str, ApiError, ApiResult};
use crate::rules::{
    self, normalize_action, normalize_header, normalize_match, safe_int, source_of, SEVERITIES,
};
use crate::store::{utc_now, Store};

pub const CATALOG_JSON: &str = include_str!("../data/default_monitors.json");
pub const BUILTIN_JSON: &str = include_str!("../data/builtin_monitors.json");
pub const RULESETS_JSON: &str = include_str!("../data/default_rulesets.json");
/// Bump when the Rust normalization changes what a row looks like.
const CATALOG_FORMAT: &str = "rust-catalog-v1";
const DIGEST_KEY: &str = "builtin_monitor_catalog_digest";
const DEFAULTS_RESET_KEY: &str = "builtin_monitor_defaults_reset_v2";
pub const GENERATED_SIGNAL_PREFIX: &str = "builtin-signal-";
/// Python `_validate_match_not_empty`'s criteria keys.
const CRITERIA_KEYS: [&str; 19] = [
    "protocols",
    "ip_versions",
    "eth_types",
    "ports",
    "src_ports",
    "dst_ports",
    "port_regex",
    "ips",
    "ip_regex",
    "protocol_regex",
    "payload_contains",
    "payload_prefix_hex",
    "payload_regex",
    "tcp_flags",
    "tcp_flags_any",
    "tcp_flags_all",
    "icmp_types",
    "icmp_codes",
    "arp_opcodes",
];
const REGEX_KEYS: [&str; 8] = [
    "payload_regex",
    "payload_regex_exclude",
    "ip_regex",
    "port_regex",
    "protocol_regex",
    "exclude_ip_regex",
    "exclude_port_regex",
    "exclude_protocol_regex",
];

fn truthy(value: Option<&Json>) -> bool {
    value.is_some_and(Json::truthy)
}

fn children<'a>(node: &'a Json, keys: &[&str]) -> Vec<&'a Json> {
    keys.iter()
        .filter_map(|k| node.get(k).and_then(Json::as_array))
        .flatten()
        .filter(|c| matches!(c, Json::Object(_)))
        .collect()
}

/// Python `_iter_match_tree` (`all`, `any`, `none`) or, with `positive`,
/// `_iter_positive_match_nodes` (`all`, `any`).
fn match_nodes(m: &Json, positive: bool) -> Vec<&Json> {
    let keys: &[&str] = if positive {
        &["all", "any"]
    } else {
        &["all", "any", "none"]
    };
    let mut out = vec![m];
    let mut i = 0;
    while i < out.len() {
        let next = children(out[i], keys);
        out.extend(next);
        i += 1;
    }
    out
}

fn validate_match_not_empty(m: &Json) -> Result<(), ApiError> {
    let nodes = match_nodes(m, true);
    let listed = nodes
        .iter()
        .any(|n| CRITERIA_KEYS.iter().any(|k| truthy(n.get(k))));
    let sized = nodes.iter().any(|n| {
        truthy(n.get("min_length"))
            || truthy(n.get("max_length"))
            || truthy(n.get("min_payload_text_length"))
    });
    let counted = nodes
        .iter()
        .any(|n| truthy(n.get("count_threshold")) && truthy(n.get("window_seconds")));
    if listed || sized || counted {
        Ok(())
    } else {
        Err(invalid("Monitor match must include at least one condition"))
    }
}

fn validate_regex_patterns(m: &Json) -> Result<(), ApiError> {
    let mut patterns = Vec::new();
    for node in match_nodes(m, false) {
        for key in REGEX_KEYS {
            if let Some(items) = node.get(key).and_then(Json::as_array) {
                patterns.extend(items.iter().map(py_str).filter(|p| !p.trim().is_empty()));
            }
        }
    }
    if patterns.len() > rules::MAX_REGEX_PATTERNS {
        return Err(invalid(format!(
            "Too many regex patterns (max {})",
            rules::MAX_REGEX_PATTERNS
        )));
    }
    for pattern in patterns {
        rules::validate_regex_pattern(&pattern)?;
    }
    Ok(())
}

/// Python `normalize_monitor`.
pub fn normalize_monitor(item: &Json, allow_source: bool, validate_regex: bool) -> ApiResult {
    let empty = Json::object();
    let data = if matches!(item, Json::Object(_)) {
        item
    } else {
        &empty
    };
    let section = |key: &str| {
        data.get(key)
            .filter(|v| matches!(v, Json::Object(_)))
            .cloned()
            .unwrap_or_else(Json::object)
    };
    let mut out = normalize_header(data, "custom-monitor")?;
    let m = normalize_match(&section("match"))?;
    let mut mode = data
        .get("mode")
        .filter(|v| v.truthy())
        .map(|v| py_str(v).trim().to_lowercase())
        .unwrap_or_default();
    if !["rule", "regex", "stateful"].contains(&mode.as_str()) {
        let header_keys = [
            "protocols",
            "ip_versions",
            "eth_types",
            "ports",
            "src_ports",
            "dst_ports",
            "payload_contains",
            "payload_prefix_hex",
        ];
        mode = if truthy(m.get("payload_regex")) && !header_keys.iter().any(|k| truthy(m.get(k))) {
            "regex".into()
        } else {
            "rule".into()
        };
    }
    validate_match_not_empty(&m)?;
    if validate_regex {
        validate_regex_patterns(&m)?;
    }
    out.set("mode", mode);
    out.set("match", m);
    out.set("action", normalize_action(&section("action")));
    if allow_source {
        out.set("source", source_of(data));
    }
    Ok(out)
}

// ------------------------------------------------------------------ catalog

struct Tuning {
    overrides: Json,
    noisy: HashSet<String>,
    markers: Vec<String>,
    encrypted: Vec<String>,
}

fn string_list(value: Option<&Json>) -> Vec<String> {
    value
        .and_then(Json::as_array)
        .map(|a| a.iter().map(py_str).collect())
        .unwrap_or_default()
}

impl Tuning {
    fn new(builtin: &Json) -> Tuning {
        Tuning {
            overrides: builtin
                .get("BUILTIN_MONITOR_QUALITY_OVERRIDES")
                .cloned()
                .unwrap_or_else(Json::object),
            noisy: string_list(builtin.get("NOISY_GENERATED_SIGNAL_LITERALS"))
                .into_iter()
                .collect(),
            markers: string_list(builtin.get("COMMON_WEB_LITERAL_MARKERS")),
            encrypted: string_list(builtin.get("ENCRYPTED_TRANSPORT_PROTOCOLS")),
        }
    }

    fn common_web_literal(&self, value: &str) -> bool {
        self.markers.iter().any(|m| value.contains(m.as_str()))
    }

    /// Python `_is_noisy_generated_signal_monitor`.
    fn noisy(&self, monitor: &Json) -> bool {
        let id = monitor.get("id").and_then(Json::as_str).unwrap_or("");
        if !id.starts_with(GENERATED_SIGNAL_PREFIX) {
            return false;
        }
        let empty = Json::object();
        let m = monitor.get("match").unwrap_or(&empty);
        let lowered = |key: &str| -> Vec<String> {
            string_list(m.get(key))
                .iter()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        };
        let contains = lowered("payload_contains");
        if contains
            .iter()
            .any(|v| self.noisy.contains(v) || self.common_web_literal(v))
        {
            return true;
        }
        let regexes = lowered("payload_regex");
        !regexes.is_empty()
            && contains.is_empty()
            && regexes
                .iter()
                .any(|v| self.common_web_literal(v) || v.contains("wp-"))
    }

    /// Python `_apply_builtin_monitor_quality_overrides`.
    fn apply(&self, mut monitor: Json) -> Json {
        let id = monitor
            .get("id")
            .map(|v| py_str(v).trim().to_string())
            .unwrap_or_default();
        let mut overrides = self
            .overrides
            .get(&id)
            .filter(|v| matches!(v, Json::Object(_)))
            .cloned()
            .unwrap_or_else(Json::object);
        if id.starts_with(GENERATED_SIGNAL_PREFIX) {
            let mut match_overrides = overrides
                .get("match")
                .filter(|v| matches!(v, Json::Object(_)))
                .cloned()
                .unwrap_or_else(Json::object);
            let mut excluded: Vec<Json> = match_overrides
                .get("exclude_protocols")
                .and_then(Json::as_array)
                .cloned()
                .unwrap_or_default();
            for protocol in &self.encrypted {
                if !excluded
                    .iter()
                    .any(|e| e.as_str() == Some(protocol.as_str()))
                {
                    excluded.push(Json::from(protocol.as_str()));
                }
            }
            match_overrides.set("exclude_protocols", Json::Array(excluded));
            overrides.set("match", match_overrides);
        }
        if !overrides.truthy() {
            return monitor;
        }
        if let Some(severity) = overrides.get("severity") {
            let mut action = monitor.get("action").cloned().unwrap_or_else(Json::object);
            action.set("severity", py_str(severity).trim().to_lowercase());
            monitor.set("action", action);
        }
        if let Some(Json::Object(changes)) = overrides.get("match") {
            let mut m = monitor.get("match").cloned().unwrap_or_else(Json::object);
            for (key, value) in changes {
                m.set(key, value.clone());
            }
            monitor.set("match", m);
        }
        monitor
    }
}

fn parse_bundled(text: &str) -> Json {
    Json::parse(text).unwrap_or(Json::Null)
}

/// Python `_load_builtin_monitors_cached`: the normalized, tuned catalog.
pub fn builtin_monitors() -> Vec<Json> {
    let builtin = parse_bundled(BUILTIN_JSON);
    let tuning = Tuning::new(&builtin);
    let defaults: Vec<Json> = builtin
        .get("DEFAULT_MONITORS")
        .and_then(Json::as_array)
        .cloned()
        .unwrap_or_default();
    let normalized_default = |item: &Json| {
        // The hand-written set always normalized in Python; a failure here
        // would have stopped the Python runtime, so it is skipped instead.
        normalize_monitor(item, true, false)
            .ok()
            .map(|m| tuning.apply(m))
    };
    let generated = match parse_bundled(CATALOG_JSON) {
        Json::Array(items) => items
            .iter()
            .filter(|i| matches!(i, Json::Object(_)))
            .map(|i| normalize_monitor(i, true, false).map(|m| tuning.apply(m)))
            .collect::<Result<Vec<_>, _>>()
            // Python dropped the whole file on any bad entry.
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let mut catalog: Vec<Json> = generated.into_iter().filter(|m| !tuning.noisy(m)).collect();
    if catalog.is_empty() {
        return defaults.iter().filter_map(normalized_default).collect();
    }
    let mut positions: HashMap<String, usize> = catalog
        .iter()
        .enumerate()
        .map(|(i, m)| (m.get("id").map(py_str).unwrap_or_default(), i))
        .collect();
    for item in &defaults {
        let id = item
            .get("id")
            .filter(|v| v.truthy())
            .map(|v| py_str(v).trim().to_string())
            .unwrap_or_default();
        if id.is_empty() {
            continue;
        }
        let Some(normalized) = normalized_default(item) else {
            continue;
        };
        match positions.get(&id) {
            Some(&i) => catalog[i] = normalized,
            None => {
                positions.insert(id, catalog.len());
                catalog.push(normalized);
            }
        }
    }
    catalog
}

/// One row of the `monitors` table as the catalog defines it.
#[derive(Clone, Debug, PartialEq)]
pub struct SeedRow {
    pub id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub priority: i64,
    pub source: String,
    pub mode: String,
    pub match_json: String,
    pub action_json: String,
}

impl SeedRow {
    /// The tab-joined `str()` of the Python seed tuple (parity tests).
    pub fn python_line(&self) -> String {
        [
            self.id.clone(),
            self.name.clone(),
            self.description.clone(),
            (self.enabled as i64).to_string(),
            self.priority.to_string(),
            self.source.clone(),
            self.mode.clone(),
            self.match_json.clone(),
            self.action_json.clone(),
        ]
        .join("\t")
    }
}

fn text_or(value: Option<&Json>, default: &str) -> String {
    match value {
        Some(v) if v.truthy() => py_str(v),
        _ => default.to_string(),
    }
}

/// Python `builtin_monitor_seed_fields`.
pub fn builtin_seed_rows() -> Vec<SeedRow> {
    builtin_monitors()
        .iter()
        .filter_map(|m| {
            let id = text_or(m.get("id"), "").trim().to_string();
            if id.is_empty() {
                return None;
            }
            let empty = Json::object();
            Some(SeedRow {
                name: text_or(m.get("name"), &id),
                description: text_or(m.get("description"), ""),
                enabled: m.get("enabled").map_or(true, Json::truthy),
                priority: safe_int(m.get("priority"), 100),
                source: text_or(m.get("source"), "builtin"),
                mode: text_or(m.get("mode"), "rule"),
                match_json: m.get("match").unwrap_or(&empty).dump(),
                action_json: m.get("action").unwrap_or(&empty).dump(),
                id,
            })
        })
        .collect()
}

/// Python `load_builtin_rulesets`.
pub fn builtin_rulesets() -> Vec<Json> {
    match parse_bundled(RULESETS_JSON) {
        Json::Array(items) => items
            .iter()
            .filter(|i| matches!(i, Json::Object(_)))
            .map(|i| rules::normalize_ruleset(i, true))
            .collect::<Result<Vec<_>, _>>()
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Hex SHA-256 of what decides the builtin rows.
pub fn catalog_digest() -> String {
    let mut data =
        Vec::with_capacity(CATALOG_JSON.len() + BUILTIN_JSON.len() + CATALOG_FORMAT.len() + 2);
    data.extend_from_slice(CATALOG_JSON.as_bytes());
    data.push(0);
    data.extend_from_slice(BUILTIN_JSON.as_bytes());
    data.push(0);
    data.extend_from_slice(CATALOG_FORMAT.as_bytes());
    wsbuilder::crypto::sha256(&data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What a seeding pass changed.
#[derive(Debug, Default, PartialEq)]
pub struct SeedReport {
    pub rulesets: usize,
    pub inserted: usize,
    pub updated: usize,
    pub pruned: usize,
    pub skipped: bool,
}

fn seed_values(row: &SeedRow, now: &str) -> Vec<Value> {
    params![
        row.id.as_str(),
        row.name.as_str(),
        row.description.as_str(),
        row.enabled as i64,
        row.priority,
        row.source.as_str(),
        row.mode.as_str(),
        row.match_json.as_str(),
        row.action_json.as_str(),
        now,
        now
    ]
    .to_vec()
}

/// Python `_seed_baseline` for rulesets and monitors: fills empty tables,
/// then adds, syncs and prunes builtin monitors (never their `enabled`),
/// and once per database resets builtin `enabled` to the catalog default.
pub fn seed(store: &Store) -> Result<SeedReport, DbError> {
    let mut report = SeedReport::default();
    let db = store.db();
    if store.count("rulesets")? == 0 {
        let now = utc_now();
        db.transaction(|db| -> Result<(), DbError> {
            for rule in builtin_rulesets() {
                let field = |k: &str| rule.get(k).map(py_str).unwrap_or_default();
                let empty = Json::object();
                db.execute(
                    "INSERT OR REPLACE INTO rulesets
                     (id, name, description, enabled, priority, source, match_json, action_json, created_at, updated_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    &params![
                        field("id"),
                        field("name"),
                        field("description"),
                        rule.get("enabled").map_or(true, Json::truthy) as i64,
                        safe_int(rule.get("priority"), 100),
                        text_or(rule.get("source"), "builtin"),
                        rule.get("match").unwrap_or(&empty).dump(),
                        rule.get("action").unwrap_or(&empty).dump(),
                        now.as_str(),
                        now.as_str()
                    ],
                )?;
                report.rulesets += 1;
            }
            Ok(())
        })?;
    }
    let digest = catalog_digest();
    let empty = store.count("monitors")? == 0;
    let reset_done = store.config(DEFAULTS_RESET_KEY, "")? == "1";
    if !empty && reset_done && store.config(DIGEST_KEY, "")? == digest {
        report.skipped = true;
        return Ok(report);
    }
    let catalog = builtin_seed_rows();
    let now = utc_now();
    db.transaction(|db| -> Result<(), DbError> {
        let existing: HashMap<String, Row> = db
            .fetchall(
                "SELECT id, source, name, description, priority, mode, match_json, action_json FROM monitors",
                &[],
            )?
            .into_iter()
            .map(|r| (r.get("id").and_then(Value::as_str).unwrap_or("").to_string(), r))
            .collect();
        let text = |r: &Row, k: &str| r.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let mut inserts = Vec::new();
        let mut updates = Vec::new();
        for row in &catalog {
            let Some(current) = existing.get(&row.id) else {
                inserts.push(seed_values(row, &now));
                continue;
            };
            if text(current, "source") != "builtin" {
                continue;
            }
            let same = text(current, "name") == row.name
                && text(current, "description") == row.description
                && current.get("priority").and_then(Value::as_i64).unwrap_or(100) == row.priority
                && text(current, "mode") == row.mode
                && text(current, "match_json") == row.match_json
                && text(current, "action_json") == row.action_json;
            if !same {
                updates.push(
                    params![
                        row.name.as_str(),
                        row.description.as_str(),
                        row.priority,
                        row.mode.as_str(),
                        row.match_json.as_str(),
                        row.action_json.as_str(),
                        now.as_str(),
                        row.id.as_str()
                    ]
                    .to_vec(),
                );
            }
        }
        if !inserts.is_empty() {
            db.executemany(
                "INSERT OR IGNORE INTO monitors
                 (id, name, description, enabled, priority, source, mode, match_json, action_json, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                &inserts,
            )?;
        }
        if !updates.is_empty() {
            db.executemany(
                "UPDATE monitors SET name = ?, description = ?, priority = ?, mode = ?, match_json = ?,
                   action_json = ?, updated_at = ?
                 WHERE id = ? AND source = 'builtin'",
                &updates,
            )?;
        }
        let ids: HashSet<&str> = catalog.iter().map(|r| r.id.as_str()).collect();
        let stale: Vec<Vec<Value>> = existing
            .iter()
            .filter(|(id, r)| text(r, "source") == "builtin" && !ids.contains(id.as_str()))
            .map(|(id, _)| params![id.as_str()].to_vec())
            .collect();
        if !stale.is_empty() {
            db.executemany(
                "DELETE FROM monitors WHERE source = 'builtin' AND id = ?",
                &stale,
            )?;
        }
        report.inserted = inserts.len();
        report.updated = updates.len();
        report.pruned = stale.len();
        Ok(())
    })?;
    if !reset_done {
        let rows: Vec<Vec<Value>> = catalog
            .iter()
            .map(|r| params![r.enabled as i64, r.id.as_str()].to_vec())
            .collect();
        db.transaction(|db| -> Result<(), DbError> {
            db.executemany(
                "UPDATE monitors SET enabled = ? WHERE id = ? AND source = 'builtin'",
                &rows,
            )?;
            Ok(())
        })?;
        store.set_config(DEFAULTS_RESET_KEY, "1")?;
    }
    store.set_config(DIGEST_KEY, &digest)?;
    Ok(report)
}

// --------------------------------------------------------------- settings

/// Default of a boolean setting from the environment, Python `_as_bool`.
fn env_flag(names: &[&str], default: bool) -> bool {
    for name in names {
        if let Ok(value) = std::env::var(name) {
            let v = value.trim().to_lowercase();
            if ["1", "true", "yes", "on"].contains(&v.as_str()) {
                return true;
            }
            if ["0", "false", "no", "off"].contains(&v.as_str()) {
                return false;
            }
            return default;
        }
    }
    default
}

fn flag(store: &Store, key: &str, default: bool) -> Result<bool, DbError> {
    let value = store.config(key, if default { "1" } else { "0" })?;
    Ok(["1", "true", "yes", "on"].contains(&value.trim().to_lowercase().as_str()))
}

fn default_min_severity() -> String {
    let value = std::env::var("SNIFF4HOUND_MONITOR_MIN_SEVERITY")
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    if SEVERITIES.contains(&value.as_str()) {
        value
    } else {
        "info".into()
    }
}

/// The monitor settings the sniffer applies to every packet.
#[derive(Clone, Debug, PartialEq)]
pub struct MonitorConfig {
    pub filter_enabled: bool,
    pub min_severity: String,
    pub suppress_generated_info: bool,
}

pub fn monitor_config(store: &Store) -> Result<MonitorConfig, DbError> {
    let min = store
        .config("monitor_min_severity", &default_min_severity())?
        .trim()
        .to_lowercase();
    Ok(MonitorConfig {
        filter_enabled: flag(
            store,
            "monitor_filter_enabled",
            env_flag(&["SNIFF4HOUND_MONITOR_FILTER_DEFAULT"], true),
        )?,
        min_severity: if SEVERITIES.contains(&min.as_str()) {
            min
        } else {
            default_min_severity()
        },
        suppress_generated_info: flag(
            store,
            "monitor_suppress_generated_info",
            env_flag(&["SNIFF4HOUND_MONITOR_SUPPRESS_GENERATED_INFO"], true),
        )?,
    })
}

/// Body of `GET /api/monitors/config`.
pub fn monitor_config_json(store: &Store) -> ApiResult {
    let c = monitor_config(store)?;
    Ok(obj! {
        "filter_enabled" => c.filter_enabled,
        "min_severity" => c.min_severity,
        "suppress_generated_info" => c.suppress_generated_info,
        "severity_options" => Json::Array(SEVERITIES.iter().map(|s| Json::from(*s)).collect()),
    })
}

/// `POST /api/monitors/config`.
pub fn set_monitor_config(store: &Store, payload: &Json) -> ApiResult {
    let keys = ["filter_enabled", "min_severity", "suppress_generated_info"];
    if !keys.iter().any(|k| payload.get(k).is_some()) {
        return Err(invalid(
            "filter_enabled, min_severity, or suppress_generated_info is required",
        ));
    }
    if let Some(v) = payload.get("filter_enabled") {
        let on = crate::error::coerce_bool(v, "filter_enabled")?;
        store.set_config("monitor_filter_enabled", if on { "1" } else { "0" })?;
    }
    if let Some(v) = payload.get("min_severity") {
        let value = match v {
            Json::Null => String::new(),
            other => py_str(other),
        }
        .trim()
        .to_lowercase();
        if !SEVERITIES.contains(&value.as_str()) {
            return Err(invalid(format!(
                "unknown severity '{value}'; expected one of {}",
                SEVERITIES.join(", ")
            )));
        }
        store.set_config("monitor_min_severity", &value)?;
    }
    if let Some(v) = payload.get("suppress_generated_info") {
        let on = crate::error::coerce_bool(v, "suppress_generated_info")?;
        store.set_config(
            "monitor_suppress_generated_info",
            if on { "1" } else { "0" },
        )?;
    }
    monitor_config_json(store)
}

/// Python `get_raw_retention_enabled`: keep raw bytes of alerting packets.
pub fn raw_retention_enabled(store: &Store) -> Result<bool, DbError> {
    let stored = store.config("raw_retention_enabled", "")?;
    if stored.is_empty() {
        return Ok(env_flag(
            &[
                "SNIFF4HOUND_STORE_RAW_PACKET_BYTES",
                "SNIFF4HOUND_STORE_RAW_PACKET",
            ],
            true,
        ));
    }
    Ok(stored == "1")
}

// --------------------------------------------------------------------- CRUD

fn value_text(row: &Row, key: &str) -> String {
    match row.get(key) {
        Some(Value::Text(s)) => s.clone(),
        Some(Value::Integer(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn decoded(row: &Row, key: &str) -> Json {
    Json::parse(&value_text(row, key))
        .ok()
        .filter(|v| matches!(v, Json::Object(_)))
        .unwrap_or_else(Json::object)
}

fn int_of(row: &Row, key: &str) -> i64 {
    row.get(key).and_then(Value::as_i64).unwrap_or(0)
}

/// Python `_monitor_row`.
pub fn monitor_row(row: &Row, match_count: i64) -> Json {
    let now = utc_now();
    let created = value_text(row, "created_at");
    let updated = value_text(row, "updated_at");
    obj! {
        "id" => value_text(row, "id"),
        "name" => value_text(row, "name"),
        "description" => value_text(row, "description"),
        "enabled" => int_of(row, "enabled") != 0,
        "priority" => int_of(row, "priority"),
        "source" => text_or(Some(&Json::from(value_text(row, "source"))), "custom"),
        "mode" => text_or(Some(&Json::from(value_text(row, "mode"))), "rule"),
        "match" => decoded(row, "match_json"),
        "action" => decoded(row, "action_json"),
        "match_count" => match_count,
        "created_at" => if created.is_empty() { now.clone() } else { created.clone() },
        "updated_at" => if !updated.is_empty() { updated } else if !created.is_empty() { created } else { now },
    }
}

/// Python `_ruleset_row`.
pub fn ruleset_row(row: &Row) -> Json {
    let mut out = monitor_row(row, 0);
    if let Json::Object(entries) = &mut out {
        entries.retain(|(k, _)| k != "mode" && k != "match_count");
    }
    out
}

pub fn get_monitor(store: &Store, id: &str) -> Result<Option<Row>, DbError> {
    store
        .db()
        .fetchone("SELECT * FROM monitors WHERE id = ?", &params![id])
}

/// Matched-packet count of one monitor, or of every monitor.
pub fn match_counts(store: &Store, id: Option<&str>) -> Result<HashMap<String, i64>, DbError> {
    let (sql, args) = match id {
        Some(id) => (
            "SELECT value AS monitor_id, COUNT(DISTINCT packet_id) AS count FROM tags
             WHERE key = 'monitor_id' AND value = ? GROUP BY value",
            params![id].to_vec(),
        ),
        None => (
            "SELECT value AS monitor_id, COUNT(DISTINCT packet_id) AS count FROM tags
             WHERE key = 'monitor_id' GROUP BY value",
            Vec::new(),
        ),
    };
    Ok(store
        .db()
        .fetchall(sql, &args)?
        .iter()
        .map(|r| (value_text(r, "monitor_id"), int_of(r, "count")))
        .collect())
}

/// Python `monitor_page`.
pub fn monitor_page(
    store: &Store,
    limit: i64,
    offset: i64,
    q: &str,
    enabled: Option<bool>,
) -> Result<(Vec<Json>, i64), DbError> {
    let mut clauses = Vec::new();
    let mut args: Vec<Value> = Vec::new();
    if !q.is_empty() {
        clauses.push("(name LIKE ? OR description LIKE ? OR id LIKE ?)");
        let like = format!("%{q}%");
        for _ in 0..3 {
            args.push(Value::Text(like.clone()));
        }
    }
    if let Some(on) = enabled {
        clauses.push("enabled = ?");
        args.push(Value::Integer(on as i64));
    }
    let filter = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    let total = store
        .db()
        .scalar(&format!("SELECT COUNT(*) FROM monitors {filter}"), &args)?
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let mut page_args = args.clone();
    page_args.push(Value::Integer(limit));
    page_args.push(Value::Integer(offset));
    let rows = store.db().fetchall(
        &format!(
            "SELECT id, name, description, enabled, priority, source, mode, action_json, created_at, updated_at
             FROM monitors {filter} ORDER BY priority ASC, name ASC, id ASC LIMIT ? OFFSET ?"
        ),
        &page_args,
    )?;
    let counts = match_counts(store, None)?;
    let items = rows
        .iter()
        .map(|r| {
            let id = value_text(r, "id");
            obj! {
                "id" => id.as_str(),
                "name" => value_text(r, "name"),
                "description" => value_text(r, "description"),
                "enabled" => int_of(r, "enabled") != 0,
                "priority" => int_of(r, "priority"),
                "source" => value_text(r, "source"),
                "mode" => value_text(r, "mode"),
                "created_at" => value_text(r, "created_at"),
                "updated_at" => value_text(r, "updated_at"),
                "action" => decoded(r, "action_json"),
                "match_count" => counts.get(&id).copied().unwrap_or(0),
            }
        })
        .collect();
    Ok((items, total))
}

/// Python `monitor_catalog_stats`.
pub fn catalog_stats(store: &Store) -> ApiResult {
    let row = store.db().fetchone(
        "SELECT COUNT(*) AS total,
               COALESCE(SUM(CASE WHEN enabled != 0 THEN 1 ELSE 0 END), 0) AS enabled,
               COALESCE(SUM(CASE WHEN source = 'builtin' THEN 1 ELSE 0 END), 0) AS builtin,
               COALESCE(SUM(CASE WHEN source != 'builtin' THEN 1 ELSE 0 END), 0) AS custom
             FROM monitors",
        &[],
    )?;
    let n = |k: &str| row.as_ref().map(|r| int_of(r, k)).unwrap_or(0);
    Ok(obj! {
        "total" => n("total"),
        "enabled" => n("enabled"),
        "builtin" => n("builtin"),
        "custom" => n("custom"),
    })
}

/// Python `list_monitors_with_traffic`.
pub fn monitors_with_traffic(store: &Store) -> Result<Vec<Json>, DbError> {
    Ok(store
        .db()
        .fetchall(
            "SELECT monitors.*, COUNT(DISTINCT tags.packet_id) AS match_count
             FROM monitors
             JOIN tags ON tags.key = 'monitor_id' AND tags.value = monitors.id
             GROUP BY monitors.id
             ORDER BY match_count DESC, monitors.priority ASC, monitors.name ASC",
            &[],
        )?
        .iter()
        .map(|r| monitor_row(r, int_of(r, "match_count")))
        .collect())
}

fn guard_editable(existing: Option<&Row>, verb: &str) -> Result<(), ApiError> {
    match existing.map(|r| value_text(r, "source")).as_deref() {
        Some("builtin") => Err(invalid("Builtin monitors are read-only")),
        Some("blacklist") => Err(invalid(format!(
            "Blacklist-derived monitors can only be {verb} from the Blacklist settings tab"
        ))),
        _ => Ok(()),
    }
}

/// Python `save_monitor` (POST and PUT).
pub fn save_monitor(store: &Store, payload: &Json) -> ApiResult {
    let m = normalize_monitor(payload, true, true)?;
    let id = m.get("id").map(py_str).unwrap_or_default();
    guard_editable(get_monitor(store, &id)?.as_ref(), "edited")?;
    let now = utc_now();
    let field = |k: &str| m.get(k).map(py_str).unwrap_or_default();
    let empty = Json::object();
    store.db().execute(
        "INSERT INTO monitors (id, name, description, enabled, priority, source, mode, match_json, action_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           name = excluded.name, description = excluded.description, enabled = excluded.enabled,
           priority = excluded.priority, source = excluded.source, mode = excluded.mode,
           match_json = excluded.match_json, action_json = excluded.action_json,
           updated_at = excluded.updated_at",
        &params![
            id.as_str(),
            field("name"),
            field("description"),
            m.get("enabled").map_or(true, Json::truthy) as i64,
            safe_int(m.get("priority"), 100),
            text_or(m.get("source"), "custom"),
            text_or(m.get("mode"), "rule"),
            m.get("match").unwrap_or(&empty).dump(),
            m.get("action").unwrap_or(&empty).dump(),
            now.as_str(),
            now.as_str()
        ],
    )?;
    let row = get_monitor(store, &id)?.ok_or_else(|| ApiError::Internal("monitor lost".into()))?;
    Ok(monitor_row(&row, 0))
}

pub fn delete_monitor(store: &Store, id: &str) -> Result<(), ApiError> {
    guard_editable(get_monitor(store, id)?.as_ref(), "removed")?;
    store
        .db()
        .execute("DELETE FROM monitors WHERE id = ?", &params![id])?;
    Ok(())
}

/// Python `set_monitor_enabled`: allowed for builtins, not for blacklist rows.
pub fn set_monitor_enabled(store: &Store, id: &str, enabled: bool) -> ApiResult {
    let Some(existing) = get_monitor(store, id)? else {
        return Err(invalid(format!("Unknown monitor id: {id}")));
    };
    if value_text(&existing, "source") == "blacklist" {
        return Err(invalid(
            "Blacklist-derived monitors can only be toggled from the Blacklist settings tab",
        ));
    }
    store.db().execute(
        "UPDATE monitors SET enabled = ?, updated_at = ? WHERE id = ?",
        &params![enabled as i64, utc_now(), id],
    )?;
    let row = get_monitor(store, id)?.ok_or_else(|| ApiError::Internal("monitor lost".into()))?;
    Ok(monitor_row(&row, 0))
}

// ------------------------------------------------------------------ rulesets

pub fn list_rulesets(store: &Store) -> Result<Vec<Row>, DbError> {
    store.db().fetchall(
        "SELECT * FROM rulesets ORDER BY priority ASC, name ASC",
        &[],
    )
}

fn get_ruleset(store: &Store, id: &str) -> Result<Option<Row>, DbError> {
    store
        .db()
        .fetchone("SELECT * FROM rulesets WHERE id = ?", &params![id])
}

/// Python `save_ruleset`.
pub fn save_ruleset(store: &Store, payload: &Json) -> ApiResult {
    let r = rules::normalize_ruleset(payload, true)?;
    let id = r.get("id").map(py_str).unwrap_or_default();
    if get_ruleset(store, &id)?.is_some_and(|row| value_text(&row, "source") == "builtin") {
        return Err(invalid("Builtin rulesets are read-only"));
    }
    let now = utc_now();
    let field = |k: &str| r.get(k).map(py_str).unwrap_or_default();
    let empty = Json::object();
    store.db().execute(
        "INSERT INTO rulesets (id, name, description, enabled, priority, source, match_json, action_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           name = excluded.name, description = excluded.description, enabled = excluded.enabled,
           priority = excluded.priority, source = excluded.source, match_json = excluded.match_json,
           action_json = excluded.action_json, updated_at = excluded.updated_at",
        &params![
            id.as_str(),
            field("name"),
            field("description"),
            r.get("enabled").map_or(true, Json::truthy) as i64,
            safe_int(r.get("priority"), 100),
            text_or(r.get("source"), "custom"),
            r.get("match").unwrap_or(&empty).dump(),
            r.get("action").unwrap_or(&empty).dump(),
            now.as_str(),
            now.as_str()
        ],
    )?;
    let row = get_ruleset(store, &id)?.ok_or_else(|| ApiError::Internal("ruleset lost".into()))?;
    Ok(ruleset_row(&row))
}

pub fn delete_ruleset(store: &Store, id: &str) -> Result<(), ApiError> {
    if get_ruleset(store, id)?.is_some_and(|row| value_text(&row, "source") == "builtin") {
        return Err(invalid("Builtin rulesets are read-only"));
    }
    store
        .db()
        .execute("DELETE FROM rulesets WHERE id = ?", &params![id])?;
    Ok(())
}

/// The enabled rulesets, compiled, in (priority, name) order.
pub fn compiled_rulesets(store: &Store) -> Result<Vec<rules::CompiledRule>, DbError> {
    Ok(list_rulesets(store)?
        .iter()
        .filter_map(|r| {
            rules::CompiledRule::new(
                &value_text(r, "id"),
                &value_text(r, "name"),
                int_of(r, "priority"),
                int_of(r, "enabled") != 0,
                &decoded(r, "match_json"),
                &decoded(r, "action_json"),
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Row count and SHA-256 of the Python `builtin_monitor_seed_fields()`
    /// lines (`"\t".join(str(field))` + `"\n"`), taken from the Python
    /// runtime at `5b40f96` over the same data files.
    const PYTHON_SEED_ROWS: usize = 29465;
    const PYTHON_SEED_SHA256: &str =
        "2992da26a6215f95ad05943ff758e5549ccb387433d65d4ae5f15427ed328576";
    const PYTHON_RULESETS_SHA256: &str =
        "733eea42290660555cc935385e7b104a665eec4d2d9d30bb7ff79813d02fff86";

    fn hex(bytes: [u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    const UNSUPPORTED_PATTERNS: usize = 82;
    const UNSUPPORTED_BACKREFS: usize = 76;

    #[test]
    fn seed_rows_match_the_python_catalog() {
        let rows = builtin_seed_rows();
        assert_eq!(rows.len(), PYTHON_SEED_ROWS);
        let mut text = String::new();
        for row in &rows {
            text.push_str(&row.python_line());
            text.push('\n');
        }
        let digest = hex(wsbuilder::crypto::sha256(text.as_bytes()));
        if digest != PYTHON_SEED_SHA256 {
            let path = std::env::temp_dir().join("s4h-rust-seed-rows.tsv");
            let _ = std::fs::write(&path, &text);
            panic!(
                "seed rows differ from Python; Rust output in {}",
                path.display()
            );
        }
    }

    /// Patterns wsbuilder's linear-time engine rejects (backreferences such
    /// as `(?P=q)`, possessive repeats, counts over 1000): they never match.
    /// Pinned so a catalog or engine change that moves it is noticed.
    #[test]
    fn unsupported_catalog_regexes_are_known() {
        let mut unsupported = std::collections::BTreeSet::new();
        let (mut monitors, mut enabled) = (0, 0);
        for row in builtin_seed_rows() {
            let m = Json::parse(&row.match_json).unwrap();
            let mut hit = false;
            for node in match_nodes(&m, false) {
                for p in node
                    .get("payload_regex")
                    .and_then(Json::as_array)
                    .into_iter()
                    .flatten()
                {
                    if matches!(rules::compiled(&py_str(p)), rules::Pattern::Never) {
                        unsupported.insert(py_str(p));
                        hit = true;
                    }
                }
            }
            monitors += hit as usize;
            enabled += (hit && row.enabled) as usize;
        }
        let backrefs = unsupported.iter().filter(|p| p.contains("(?P=")).count();
        eprintln!(
            "unsupported: {} patterns in {monitors} monitors ({enabled} enabled), {backrefs} with backreferences",
            unsupported.len()
        );
        assert_eq!(
            (unsupported.len(), backrefs),
            (UNSUPPORTED_PATTERNS, UNSUPPORTED_BACKREFS)
        );
    }

    #[test]
    fn rulesets_match_the_python_catalog() {
        let mut text = String::new();
        for r in builtin_rulesets() {
            let f = |k: &str| r.get(k).map(py_str).unwrap_or_default();
            let line = [
                f("id"),
                f("name"),
                f("description"),
                (r.get("enabled").map_or(true, Json::truthy) as i64).to_string(),
                safe_int(r.get("priority"), 100).to_string(),
                text_or(r.get("source"), "builtin"),
                r.get("match").unwrap().dump(),
                r.get("action").unwrap().dump(),
            ]
            .join("\t");
            text.push_str(&line);
            text.push('\n');
        }
        assert_eq!(
            hex(wsbuilder::crypto::sha256(text.as_bytes())),
            PYTHON_RULESETS_SHA256
        );
    }

    #[test]
    fn seeding_is_idempotent_and_keeps_operator_choices() {
        let store = Store::memory();
        let first = seed(&store).unwrap();
        assert_eq!(first.inserted, PYTHON_SEED_ROWS);
        assert_eq!(first.rulesets, 6);
        assert!(seed(&store).unwrap().skipped, "same digest: nothing to do");
        // A toggle survives a resync; an edited definition is restored; a
        // stale builtin goes away; a custom monitor is never touched.
        let id = "builtin-credentials";
        set_monitor_enabled(&store, id, false).unwrap();
        store
            .db()
            .execute("UPDATE monitors SET name = 'x' WHERE id = ?", &params![id])
            .unwrap();
        store
            .db()
            .execute(
                "INSERT INTO monitors (id, name, source, created_at, updated_at) VALUES ('builtin-gone', 'g', 'builtin', 't', 't'),
                 ('mine', 'm', 'custom', 't', 't')",
                &[],
            )
            .unwrap();
        store.set_config(DIGEST_KEY, "old").unwrap();
        let again = seed(&store).unwrap();
        assert_eq!((again.inserted, again.updated, again.pruned), (0, 1, 1));
        let row = get_monitor(&store, id).unwrap().unwrap();
        assert_eq!(value_text(&row, "name"), "Cleartext credentials");
        assert_eq!(int_of(&row, "enabled"), 0);
        assert!(get_monitor(&store, "mine").unwrap().is_some());
    }

    #[test]
    fn monitor_validation_and_read_only_sources() {
        let store = Store::memory();
        let err = save_monitor(
            &store,
            &Json::parse(r#"{"id": "m1", "match": {}}"#).unwrap(),
        );
        assert_eq!(
            err,
            Err(invalid("Monitor match must include at least one condition"))
        );
        let bad = save_monitor(
            &store,
            &Json::parse(r#"{"id": "m1", "match": {"payload_regex": ["(?P<a>x)(?P=a)"]}}"#)
                .unwrap(),
        );
        assert!(matches!(bad, Err(ApiError::Invalid(m)) if m.starts_with("Invalid regex pattern")));
        let saved = save_monitor(
            &store,
            &Json::parse(r#"{"id": "m1", "match": {"payload_regex": ["evil"]}, "action": {"severity": "HIGH"}}"#)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(saved.get("mode").and_then(Json::as_str), Some("regex"));
        assert_eq!(saved.get("source").and_then(Json::as_str), Some("custom"));
        assert_eq!(
            saved
                .get("action")
                .and_then(|a| a.get("severity"))
                .and_then(Json::as_str),
            Some("high")
        );
        store
            .db()
            .execute(
                "INSERT INTO monitors (id, name, source, created_at, updated_at) VALUES ('b', 'b', 'builtin', 't', 't'), ('bl', 'bl', 'blacklist', 't', 't')",
                &[],
            )
            .unwrap();
        assert!(delete_monitor(&store, "b").is_err());
        assert!(delete_monitor(&store, "bl").is_err());
        assert!(set_monitor_enabled(&store, "b", false).is_ok());
        assert!(set_monitor_enabled(&store, "bl", false).is_err());
        assert!(set_monitor_enabled(&store, "nope", false).is_err());
        delete_monitor(&store, "m1").unwrap();
        assert!(get_monitor(&store, "m1").unwrap().is_none());
    }

    #[test]
    fn monitor_config_round_trip() {
        let store = Store::memory();
        let c = monitor_config(&store).unwrap();
        assert!(c.filter_enabled && c.suppress_generated_info);
        assert_eq!(c.min_severity, "info");
        assert!(set_monitor_config(&store, &Json::object()).is_err());
        assert!(
            set_monitor_config(&store, &Json::parse(r#"{"min_severity": "loud"}"#).unwrap())
                .is_err()
        );
        let out = set_monitor_config(
            &store,
            &Json::parse(r#"{"min_severity": "High", "filter_enabled": "off"}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(out.get("min_severity").and_then(Json::as_str), Some("high"));
        assert_eq!(
            out.get("filter_enabled").and_then(Json::as_bool),
            Some(false)
        );
    }
}
