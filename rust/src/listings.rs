//! Read side of the capture tables, ported from the Python `store.py`
//! listings and the row shapers of `app.py`: packets (`/ports/`), payloads
//! (`/banners/`), tags, sessions (`/targets/`), domains, HTTP paths, the IP
//! catalog and the per-protocol snapshot of the Protocols view.
//!
//! Every filter is bound as a parameter. The only SQL built from names is
//! the facet expressions, which [`crate::facets`] whitelists.

use std::net::IpAddr;

use wsbuilder::sqlite::{DbError, Value};
use wsbuilder::{obj, Json};

use crate::appdecode::DETAIL_KEYS;
use crate::error::ApiError;
use crate::facets;
use crate::netutil;
use crate::packets::row_json;
use crate::store::{utc_now, Store};
use crate::text::{normalize_text, redact_sensitive_text, PAYLOAD_TEXT_MAX_CHARS};

/// Python `settings.API_MAX_LIMIT`.
pub const API_MAX_LIMIT: i64 = 20000;
/// Distinct addresses the IP catalog classifies per request.
pub const IP_CATALOG_SCAN_LIMIT: i64 = 50000;
pub const IP_SCOPES: &[&str] = &[
    "local",
    "private",
    "public",
    "multicast",
    "reserved",
    "unknown",
];

/// Columns of a packet listing: everything but the raw frame.
const PACKET_LIST_COLUMNS: &str =
    "id, session_id, flow_key, interface, direction, eth_src, eth_dst, \
    eth_type, ip_version, src_ip, dst_ip, proto, transport, src_port, dst_port, ttl, hop_limit, \
    length, payload_len, state, scan_state, tcp_flags, icmp_type, icmp_code, arp_opcode, summary, \
    payload_text, payload_hex, banner_text, domain, domain_source, http_method, http_path, \
    http_host, details_json, tags_json, rule_hits_json, created_at, updated_at";

/// Filters shared by the listings; `since` is already an absolute cutoff.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Filter {
    pub proto: String,
    pub mode: String,
    pub interface: String,
    pub search: String,
    pub since: String,
    pub scope: String,
    pub ip: String,
    pub limit: i64,
    pub offset: i64,
}

/// Python `normalize_protocol_name`.
pub fn normalize_protocol_name(value: &str) -> String {
    let name = value.trim().to_lowercase();
    if name.is_empty() {
        "unknown".into()
    } else {
        name
    }
}

/// `proto` as a filter: absent or `all` means none, never "unknown".
pub fn proto_filter(raw: &str) -> String {
    let raw = raw.trim().to_lowercase();
    if raw.is_empty() || raw == "all" {
        String::new()
    } else {
        normalize_protocol_name(&raw)
    }
}

/// Python `_normalize_limit`: absent → default, junk or < 1 → 400, clamped.
pub fn parse_limit(raw: Option<&str>, default: i64, maximum: i64) -> Result<i64, ApiError> {
    let raw = raw.unwrap_or("").trim();
    if raw.is_empty() {
        return Ok(default);
    }
    match raw.parse::<i64>() {
        Ok(n) if n >= 1 => Ok(n.min(maximum)),
        _ => Err(crate::error::invalid(format!(
            "limit must be an integer between 1 and {maximum}"
        ))),
    }
}

/// Python `_normalize_offset`.
pub fn parse_offset(raw: Option<&str>) -> Result<i64, ApiError> {
    let raw = raw.unwrap_or("").trim();
    if raw.is_empty() {
        return Ok(0);
    }
    match raw.parse::<i64>() {
        Ok(n) if n >= 0 => Ok(n.min(100_000_000)),
        _ => Err(crate::error::invalid(
            "offset must be an integer of 0 or more",
        )),
    }
}

/// Python `parse_since_window`: `15m`, `1h`, `7d`... into the ISO cutoff.
pub fn parse_since_window(raw: &str) -> Result<String, ApiError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(String::new());
    }
    let bad = || {
        crate::error::invalid(
            "since must be a relative window like '15m', '1h', '6h', '24h' or '7d'",
        )
    };
    let unit = raw.chars().last().ok_or_else(bad)?;
    let seconds_per = match unit.to_ascii_lowercase() {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        'w' => 604800,
        _ => return Err(bad()),
    };
    let digits = raw[..raw.len() - 1].trim_end();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let amount: i64 = digits.parse().map_err(|_| bad())?;
    if amount <= 0 {
        return Err(crate::error::invalid(
            "since window must be greater than zero",
        ));
    }
    Ok(crate::retention::utc_since(
        amount.saturating_mul(seconds_per),
    ))
}

#[derive(Default)]
struct Where {
    clauses: Vec<String>,
    params: Vec<Value>,
}

impl Where {
    fn add(&mut self, clause: &str, params: impl IntoIterator<Item = Value>) {
        self.clauses.push(clause.to_string());
        self.params.extend(params);
    }

    fn sql(&self) -> String {
        if self.clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", self.clauses.join(" AND "))
        }
    }

    /// `where` plus one more condition.
    fn and(&self, clause: &str) -> String {
        if self.clauses.is_empty() {
            format!("WHERE {clause}")
        } else {
            format!("{} AND {clause}", self.sql())
        }
    }

    fn with(&self, extra: impl IntoIterator<Item = Value>) -> Vec<Value> {
        let mut params = self.params.clone();
        params.extend(extra);
        params
    }
}

fn needle(search: &str) -> Value {
    Value::from(format!("%{}%", search.trim().to_lowercase()))
}

fn repeat(value: Value, n: usize) -> Vec<Value> {
    vec![value; n]
}

/// Interface and honeypot/sniffer mode, over `column` (a fixed name).
fn interface_and_mode(w: &mut Where, column: &str, f: &Filter) {
    let interface = f.interface.trim().to_lowercase();
    if let Some(prefix) = interface.strip_suffix('*') {
        w.add(
            &format!("LOWER({column}) LIKE ?"),
            [Value::from(format!("{prefix}%"))],
        );
    } else if !interface.is_empty() {
        w.add(&format!("LOWER({column}) = ?"), [Value::from(interface)]);
    }
    let c = column;
    match f.mode.trim().to_lowercase().as_str() {
        "honeypot" => w.add(
            &format!(
                "(LOWER({c}) = 'honeypot' OR LOWER({c}) LIKE 'honeypot:%' OR \
                 LOWER({c}) = 'service' OR LOWER({c}) LIKE 'service:%')"
            ),
            [],
        ),
        "sniffer" => w.add(
            &format!(
                "(LOWER({c}) != 'honeypot' AND LOWER({c}) NOT LIKE 'honeypot:%' AND \
                 LOWER({c}) != 'service' AND LOWER({c}) NOT LIKE 'service:%')"
            ),
            [],
        ),
        _ => {}
    }
}

fn packet_filter(f: &Filter) -> Where {
    let mut w = Where::default();
    if !f.since.is_empty() {
        w.add("created_at >= ?", [Value::from(f.since.as_str())]);
    }
    if !f.proto.is_empty() {
        w.add(
            "LOWER(proto) = ?",
            [Value::from(normalize_protocol_name(&f.proto))],
        );
    }
    interface_and_mode(&mut w, "interface", f);
    if !f.search.trim().is_empty() {
        w.add(
            "(LOWER(src_ip) LIKE ? OR LOWER(dst_ip) LIKE ? OR LOWER(summary) LIKE ? OR \
             LOWER(payload_text) LIKE ? OR LOWER(banner_text) LIKE ? OR LOWER(tags_json) LIKE ? OR \
             LOWER(interface) LIKE ? OR LOWER(direction) LIKE ? OR CAST(src_port AS TEXT) LIKE ? OR \
             CAST(dst_port AS TEXT) LIKE ?)",
            repeat(needle(&f.search), 10),
        );
    }
    w
}

pub(crate) fn rows(store: &Store, sql: &str, params: &[Value]) -> Result<Vec<Json>, DbError> {
    Ok(store
        .db()
        .fetchall(sql, params)?
        .iter()
        .map(row_json)
        .collect())
}

fn count(store: &Store, sql: &str, params: &[Value]) -> Result<i64, DbError> {
    Ok(store
        .db()
        .scalar(sql, params)?
        .and_then(|v| v.as_i64())
        .unwrap_or(0))
}

fn page(f: &Filter) -> [Value; 2] {
    [Value::from(f.limit.max(0)), Value::from(f.offset.max(0))]
}

fn str_of<'a>(row: &'a Json, key: &str) -> &'a str {
    row.get(key).and_then(Json::as_str).unwrap_or("")
}

fn placeholders(n: usize) -> String {
    vec!["?"; n].join(",")
}

/// Operator benign/malign review, kept in `tags` (key `review_label`).
pub(crate) fn attach_review_labels(store: &Store, rows: &mut [Json]) -> Result<(), DbError> {
    let ids: Vec<Value> = rows
        .iter()
        .filter_map(|r| r.get("id").and_then(Json::as_i64))
        .map(Value::from)
        .collect();
    let mut labels = std::collections::HashMap::new();
    for chunk in ids.chunks(500) {
        let sql = format!(
            "SELECT packet_id, value FROM tags WHERE key = 'review_label' AND packet_id IN ({})",
            placeholders(chunk.len())
        );
        for row in store.db().fetchall(&sql, chunk)? {
            if let (Some(id), Some(value)) = (
                row.get("packet_id").and_then(Value::as_i64),
                row.get("value").and_then(Value::as_str),
            ) {
                labels.insert(id, value.to_string());
            }
        }
    }
    for row in rows.iter_mut() {
        let id = row.get("id").and_then(Json::as_i64).unwrap_or(0);
        let label = labels.get(&id).cloned().unwrap_or_default();
        row.set("review_label", label);
    }
    Ok(())
}

/// The stable flow id beside each row that names a flow.
pub(crate) fn attach_flow_ids(store: &Store, rows: &mut [Json]) -> Result<(), DbError> {
    let mut keys: Vec<String> = rows
        .iter()
        .map(|r| str_of(r, "flow_key").to_string())
        .filter(|k| !k.is_empty())
        .collect();
    keys.sort();
    keys.dedup();
    let mut ids = std::collections::HashMap::new();
    for chunk in keys.chunks(500) {
        let params: Vec<Value> = chunk.iter().map(Value::from).collect();
        let sql = format!(
            "SELECT id, flow_key FROM flows WHERE flow_key IN ({})",
            placeholders(params.len())
        );
        for row in store.db().fetchall(&sql, &params)? {
            if let (Some(id), Some(key)) = (
                row.get("id").and_then(Value::as_i64),
                row.get("flow_key").and_then(Value::as_str),
            ) {
                ids.insert(key.to_string(), id);
            }
        }
    }
    for row in rows.iter_mut() {
        if let Some(id) = ids.get(str_of(row, "flow_key")) {
            row.set("flow_id", *id);
        }
    }
    Ok(())
}

/// Python `_sanitize_packet_forensic_fields`: with raw retention off,
/// rows stored while it was on show no hex either.
pub(crate) fn scrub_packet(row: &mut Json, raw_retention: bool) {
    if !raw_retention && row.get("payload_hex").is_some() {
        row.set("payload_hex", "");
    }
}

pub fn list_packets(store: &Store, f: &Filter) -> Result<Vec<Json>, DbError> {
    let w = packet_filter(f);
    let sql = format!(
        "SELECT {PACKET_LIST_COLUMNS} FROM packets {} ORDER BY id DESC LIMIT ? OFFSET ?",
        w.sql()
    );
    let mut out = rows(store, &sql, &w.with(page(f)))?;
    let raw = crate::monitors::raw_retention_enabled(store)?;
    out.iter_mut().for_each(|row| scrub_packet(row, raw));
    attach_review_labels(store, &mut out)?;
    attach_flow_ids(store, &mut out)?;
    Ok(out)
}

pub fn count_packets(store: &Store, f: &Filter) -> Result<i64, DbError> {
    let w = packet_filter(f);
    count(
        store,
        &format!("SELECT COUNT(*) FROM packets {}", w.sql()),
        &w.params,
    )
}

fn payload_filter(f: &Filter) -> Where {
    let mut w = Where::default();
    if !f.since.is_empty() {
        w.add("payloads.created_at >= ?", [Value::from(f.since.as_str())]);
    }
    if !f.proto.is_empty() {
        w.add(
            "LOWER(payloads.proto) = ?",
            [Value::from(normalize_protocol_name(&f.proto))],
        );
    }
    interface_and_mode(&mut w, "COALESCE(p.interface, '')", f);
    if !f.search.trim().is_empty() {
        w.add(
            "(LOWER(payloads.response_plain) LIKE ? OR LOWER(payloads.ip) LIKE ? OR \
             LOWER(payloads.proto) LIKE ? OR LOWER(COALESCE(p.interface, '')) LIKE ? OR \
             LOWER(COALESCE(p.src_ip, '')) LIKE ? OR LOWER(COALESCE(p.dst_ip, '')) LIKE ? OR \
             CAST(payloads.port AS TEXT) LIKE ? OR CAST(COALESCE(p.src_port, 0) AS TEXT) LIKE ? OR \
             CAST(COALESCE(p.dst_port, 0) AS TEXT) LIKE ?)",
            repeat(needle(&f.search), 9),
        );
    }
    w
}

pub fn list_payloads(store: &Store, f: &Filter) -> Result<Vec<Json>, DbError> {
    let w = payload_filter(f);
    let sql = format!(
        "SELECT payloads.*, p.session_id AS session_id, p.interface AS interface,
                p.direction AS direction, p.src_ip AS src_ip, p.dst_ip AS dst_ip,
                p.src_port AS src_port, p.dst_port AS dst_port, p.summary AS summary,
                p.payload_hex AS payload_hex, p.http_path AS http_path,
                p.http_host AS http_host, p.tags_json AS tags_json
         FROM payloads LEFT JOIN packets AS p ON p.id = payloads.packet_id
         {} ORDER BY payloads.id DESC LIMIT ? OFFSET ?",
        w.sql()
    );
    let mut out = rows(store, &sql, &w.with(page(f)))?;
    let raw = crate::monitors::raw_retention_enabled(store)?;
    for row in out.iter_mut() {
        if let Some(plain) = row.get("response_plain").and_then(Json::as_str) {
            let clean = redact_sensitive_text(&normalize_text(plain, PAYLOAD_TEXT_MAX_CHARS));
            row.set("response_plain", clean);
        }
        scrub_packet(row, raw);
    }
    attach_flow_ids(store, &mut out)?;
    Ok(out)
}

pub fn count_payloads(store: &Store, f: &Filter) -> Result<i64, DbError> {
    let w = payload_filter(f);
    count(
        store,
        &format!(
            "SELECT COUNT(*) FROM payloads LEFT JOIN packets AS p ON p.id = payloads.packet_id {}",
            w.sql()
        ),
        &w.params,
    )
}

fn tag_filter(f: &Filter) -> Where {
    let mut w = Where::default();
    if !f.since.is_empty() {
        w.add("created_at >= ?", [Value::from(f.since.as_str())]);
    }
    if !f.proto.is_empty() {
        w.add(
            "LOWER(proto) = ?",
            [Value::from(normalize_protocol_name(&f.proto))],
        );
    }
    if !f.search.trim().is_empty() {
        w.add(
            "(LOWER(ip) LIKE ? OR LOWER(key) LIKE ? OR LOWER(value) LIKE ? OR LOWER(flow_key) LIKE ?)",
            repeat(needle(&f.search), 4),
        );
    }
    w
}

pub fn list_tags(store: &Store, f: &Filter) -> Result<Vec<Json>, DbError> {
    let w = tag_filter(f);
    rows(
        store,
        &format!(
            "SELECT * FROM tags {} ORDER BY id DESC LIMIT ? OFFSET ?",
            w.sql()
        ),
        &w.with(page(f)),
    )
}

pub fn count_tags(store: &Store, f: &Filter) -> Result<i64, DbError> {
    let w = tag_filter(f);
    count(
        store,
        &format!("SELECT COUNT(*) FROM tags {}", w.sql()),
        &w.params,
    )
}

fn session_filter(f: &Filter) -> Where {
    let mut w = Where::default();
    if !f.since.is_empty() {
        w.add("created_at >= ?", [Value::from(f.since.as_str())]);
    }
    if !f.proto.is_empty() {
        w.add(
            "LOWER(proto) = ?",
            [Value::from(normalize_protocol_name(&f.proto))],
        );
    }
    if !f.search.trim().is_empty() {
        w.add(
            "(LOWER(network) LIKE ? OR LOWER(type) LIKE ? OR LOWER(proto) LIKE ? OR \
             LOWER(status) LIKE ? OR LOWER(interface) LIKE ? OR LOWER(filter_text) LIKE ?)",
            repeat(needle(&f.search), 6),
        );
    }
    w
}

pub fn list_sessions(store: &Store, f: &Filter) -> Result<Vec<Json>, DbError> {
    let w = session_filter(f);
    rows(
        store,
        &format!(
            "SELECT * FROM sessions {} ORDER BY id DESC LIMIT ? OFFSET ?",
            w.sql()
        ),
        &w.with(page(f)),
    )
}

pub fn count_sessions(store: &Store, f: &Filter) -> Result<i64, DbError> {
    let w = session_filter(f);
    count(
        store,
        &format!("SELECT COUNT(*) FROM sessions {}", w.sql()),
        &w.params,
    )
}

/// Domains and paths: `since` and `ip` filter `last_seen`/`ip`.
fn catalog_filter(f: &Filter, searched: &[&str]) -> Where {
    let mut w = Where::default();
    if !f.since.is_empty() {
        w.add("last_seen >= ?", [Value::from(f.since.as_str())]);
    }
    if !f.ip.trim().is_empty() {
        w.add("ip = ?", [Value::from(f.ip.trim())]);
    }
    if !f.search.trim().is_empty() {
        let clause = searched
            .iter()
            .map(|c| format!("LOWER({c}) LIKE ?"))
            .collect::<Vec<_>>()
            .join(" OR ");
        w.add(
            &format!("({clause})"),
            repeat(needle(&f.search), searched.len()),
        );
    }
    w
}

const DOMAIN_SEARCH: &[&str] = &["name", "source", "ip"];
const PATH_SEARCH: &[&str] = &["path", "host", "method", "ip"];

pub fn list_domains(store: &Store, f: &Filter) -> Result<Vec<Json>, DbError> {
    let w = catalog_filter(f, DOMAIN_SEARCH);
    rows(
        store,
        &format!(
            "SELECT * FROM domains {} ORDER BY last_seen DESC LIMIT ? OFFSET ?",
            w.sql()
        ),
        &w.with(page(f)),
    )
}

pub fn count_domains(store: &Store, f: &Filter) -> Result<i64, DbError> {
    let w = catalog_filter(f, DOMAIN_SEARCH);
    count(
        store,
        &format!("SELECT COUNT(*) FROM domains {}", w.sql()),
        &w.params,
    )
}

pub fn list_paths(store: &Store, f: &Filter) -> Result<Vec<Json>, DbError> {
    let w = catalog_filter(f, PATH_SEARCH);
    rows(
        store,
        &format!(
            "SELECT * FROM paths {} ORDER BY last_seen DESC LIMIT ? OFFSET ?",
            w.sql()
        ),
        &w.with(page(f)),
    )
}

pub fn count_paths(store: &Store, f: &Filter) -> Result<i64, DbError> {
    let w = catalog_filter(f, PATH_SEARCH);
    count(
        store,
        &format!("SELECT COUNT(*) FROM paths {}", w.sql()),
        &w.params,
    )
}

// ------------------------------------------------------------ IP catalog

/// Python `IPv6Address.is_reserved` (the IETF-reserved prefixes).
/// Python `_flow_filter`.
fn flow_filter(f: &Filter) -> Where {
    let mut w = Where::default();
    if !f.since.is_empty() {
        w.add("last_seen >= ?", [Value::from(f.since.as_str())]);
    }
    if !f.proto.trim().is_empty() {
        w.add(
            "LOWER(proto) = ?",
            [Value::from(normalize_protocol_name(&f.proto))],
        );
    }
    if !f.search.trim().is_empty() {
        w.add(
            "(LOWER(src_ip) LIKE ? OR LOWER(dst_ip) LIKE ? OR LOWER(flow_key) LIKE ? OR \
              LOWER(banner_text) LIKE ? OR LOWER(tags_json) LIKE ?)",
            repeat(needle(&f.search), 5),
        );
    }
    w
}

/// Python `list_flows`: busiest conversations first.
pub fn list_flows(store: &Store, f: &Filter) -> Result<Vec<Json>, DbError> {
    let w = flow_filter(f);
    rows(
        store,
        &format!(
            "SELECT * FROM flows {} ORDER BY packet_count DESC, id DESC LIMIT ? OFFSET ?",
            w.sql()
        ),
        &w.with(page(f)),
    )
}

pub fn count_flows(store: &Store, f: &Filter) -> Result<i64, DbError> {
    let w = flow_filter(f);
    count(
        store,
        &format!("SELECT COUNT(*) FROM flows {}", w.sql()),
        &w.params,
    )
}

fn v6_reserved(ip: std::net::Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    const NETS: &[(u16, u32)] = &[
        (0x0000, 8),
        (0x0100, 8),
        (0x0200, 7),
        (0x0400, 6),
        (0x0800, 5),
        (0x1000, 4),
        (0x4000, 3),
        (0x6000, 3),
        (0x8000, 3),
        (0xA000, 3),
        (0xC000, 3),
        (0xE000, 4),
        (0xF000, 5),
        (0xF800, 6),
        (0xFE00, 9),
    ];
    NETS.iter()
        .any(|(net, prefix)| (first ^ net) >> (16 - prefix) == 0)
}

/// Python `store._ip_scope`: local, multicast, private, reserved, public.
pub fn ip_scope(text: &str) -> &'static str {
    let Ok(ip) = text.trim().parse::<IpAddr>() else {
        return "unknown";
    };
    if netutil::is_loopback(ip) {
        return "local";
    }
    if ip.is_multicast() {
        return "multicast";
    }
    if netutil::is_private(ip) {
        return "private";
    }
    let reserved = match ip {
        IpAddr::V4(v4) => v4.octets()[0] >= 240 || v4.is_unspecified(),
        IpAddr::V6(v6) => v6_reserved(v6) || v6.is_unspecified(),
    };
    if reserved {
        return "reserved";
    }
    if netutil::is_global(ip) {
        return "public";
    }
    "private"
}

/// Python `normalize_ip_scope_filter`: known scopes only; all of them = none.
pub fn scope_filter(raw: &str) -> Vec<&'static str> {
    let mut selected: Vec<&'static str> = Vec::new();
    for part in raw.replace(' ', "").split(',') {
        let part = part.trim().to_lowercase();
        if let Some(scope) = IP_SCOPES.iter().find(|s| **s == part) {
            if !selected.contains(scope) {
                selected.push(scope);
            }
        }
    }
    if selected.len() == IP_SCOPES.len() {
        Vec::new()
    } else {
        selected
    }
}

fn ip_catalog_source(f: &Filter) -> (String, Where) {
    let mut w = Where::default();
    if !f.since.is_empty() {
        w.add("created_at >= ?", [Value::from(f.since.as_str())]);
    }
    if !f.search.trim().is_empty() {
        w.add("LOWER(ip) LIKE ?", [needle(&f.search)]);
    }
    let source = "FROM (SELECT src_ip AS ip, created_at FROM packets WHERE src_ip != '' \
                  UNION ALL SELECT dst_ip AS ip, created_at FROM packets WHERE dst_ip != '')"
        .to_string();
    (source, w)
}

fn classify(mut row: Json) -> Json {
    let ip = str_of(&row, "ip").to_string();
    row.set("scope", ip_scope(&ip));
    let private = ip
        .parse::<IpAddr>()
        .map(netutil::is_private)
        .unwrap_or(false);
    row.set("private", private);
    row
}

fn grouped_ip_catalog(store: &Store, f: &Filter, scope: &[&str]) -> Result<Vec<Json>, DbError> {
    let (source, w) = ip_catalog_source(f);
    let sql = format!(
        "SELECT ip, COUNT(*) AS hit_count, MIN(created_at) AS first_seen, MAX(created_at) AS last_seen
         {source} {} GROUP BY ip ORDER BY last_seen DESC LIMIT ?",
        w.sql()
    );
    Ok(
        rows(store, &sql, &w.with([Value::from(IP_CATALOG_SCAN_LIMIT)]))?
            .into_iter()
            .map(classify)
            .filter(|row| scope.is_empty() || scope.contains(&str_of(row, "scope")))
            .collect(),
    )
}

/// Distinct addresses (one row each) with their hits and scope. Device
/// profiles (`device_type`...) are not attached yet.
pub fn list_ip_catalog(store: &Store, f: &Filter) -> Result<Vec<Json>, DbError> {
    let wanted = scope_filter(&f.scope);
    if !wanted.is_empty() {
        // Scope is decided in Rust, so the page is cut after classifying.
        let all = grouped_ip_catalog(store, f, &wanted)?;
        let start = f.offset.max(0) as usize;
        return Ok(all
            .into_iter()
            .skip(start)
            .take(f.limit.max(0) as usize)
            .collect());
    }
    let (source, w) = ip_catalog_source(f);
    let sql = format!(
        "SELECT ip, COUNT(*) AS hit_count, MIN(created_at) AS first_seen, MAX(created_at) AS last_seen
         {source} {} GROUP BY ip ORDER BY last_seen DESC LIMIT ? OFFSET ?",
        w.sql()
    );
    Ok(rows(store, &sql, &w.with(page(f)))?
        .into_iter()
        .map(classify)
        .collect())
}

pub fn count_ip_catalog(store: &Store, f: &Filter) -> Result<i64, DbError> {
    let wanted = scope_filter(&f.scope);
    if !wanted.is_empty() {
        return Ok(grouped_ip_catalog(store, f, &wanted)?.len() as i64);
    }
    let (source, w) = ip_catalog_source(f);
    count(
        store,
        &format!(
            "SELECT COUNT(*) FROM (SELECT ip {source} {} GROUP BY ip)",
            w.sql()
        ),
        &w.params,
    )
}

/// Addresses and hits per scope, every scope present (unfiltered by scope).
pub fn ip_catalog_scope_counts(store: &Store, f: &Filter) -> Result<Json, DbError> {
    let mut counts: Vec<(&str, i64, i64)> = IP_SCOPES.iter().map(|s| (*s, 0, 0)).collect();
    for row in grouped_ip_catalog(store, f, &[])? {
        let scope = str_of(&row, "scope");
        if let Some(slot) = counts.iter_mut().find(|(s, _, _)| *s == scope) {
            slot.1 += 1;
            slot.2 += row.get("hit_count").and_then(Json::as_i64).unwrap_or(0);
        }
    }
    let mut out = Json::object();
    for (scope, addresses, hits) in counts {
        out.set(scope, obj! { "addresses" => addresses, "hits" => hits });
    }
    Ok(out)
}

// --------------------------------------------------------- row shapers

fn truthy(value: Option<&Json>) -> bool {
    value.map(Json::truthy).unwrap_or(false)
}

/// `row.get(a) or row.get(b) or ... or default`, Python style.
fn first_of(row: &Json, keys: &[&str], default: Json) -> Json {
    keys.iter()
        .map(|k| row.get(k))
        .find(|v| truthy(*v))
        .flatten()
        .cloned()
        .unwrap_or(default)
}

fn or_str(row: &Json, key: &str, default: &str) -> Json {
    first_of(row, &[key], Json::from(default))
}

fn or_int(row: &Json, key: &str) -> Json {
    first_of(row, &[key], Json::Int(0))
}

/// Python `_decode_json_items`: a JSON list or object, else `[]`.
fn json_items(value: Option<&Json>) -> Json {
    match value {
        Some(Json::Array(_)) | Some(Json::Object(_)) => value.cloned().unwrap_or(Json::Null),
        Some(Json::Str(text)) if !text.trim().is_empty() => match Json::parse(text.trim()) {
            Ok(parsed @ (Json::Array(_) | Json::Object(_))) => parsed,
            _ => Json::array(),
        },
        _ => Json::array(),
    }
}

/// Python `_packet_row_to_port`: a packet row as the Ports/IPs tables read it.
pub fn port_row(p: &Json) -> Json {
    let created = first_of(p, &["created_at"], Json::from(utc_now()));
    let updated = first_of(p, &["updated_at"], created.clone());
    let payload_text = str_of(p, "payload_text").trim().to_string();
    let banner = match first_of(p, &["banner_text", "summary"], Json::Null) {
        Json::Str(s) => s.trim().to_string(),
        _ => payload_text.clone(),
    };
    let tags = json_items(p.get("tags_json"));
    let rule_hits = json_items(p.get("rule_hits_json"));
    let tags_text = tags
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter(|t| matches!(t, Json::Object(_)))
                .map(|t| {
                    let label = first_of(t, &["value", "key"], Json::from(""));
                    match label {
                        Json::Str(s) => s.trim().to_string(),
                        other => other.dump(),
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let mut out = obj! {
        "id" => p.get("id").cloned().unwrap_or(Json::Null),
        "ip" => first_of(p, &["dst_ip", "src_ip"], Json::from("")),
        "port" => first_of(p, &["dst_port", "src_port"], Json::Int(0)),
        "proto" => or_str(p, "proto", "unknown"),
        "state" => or_str(p, "state", "open"),
        "scan_state" => or_str(p, "scan_state", "active"),
        "progress" => if banner.is_empty() { 0.0 } else { 100.0 },
        "banner" => banner.as_str(),
        "tags_text" => tags_text,
        "favicon_id" => or_int(p, "id"),
        "created_at" => created,
        "updated_at" => updated,
        "length" => or_int(p, "length"),
        "payload_len" => or_int(p, "payload_len"),
        "summary" => or_str(p, "summary", ""),
        "session_id" => or_int(p, "session_id"),
        "flow_key" => or_str(p, "flow_key", ""),
        "interface" => or_str(p, "interface", ""),
        "direction" => or_str(p, "direction", "unknown"),
        "eth_src" => or_str(p, "eth_src", ""),
        "eth_dst" => or_str(p, "eth_dst", ""),
        "ip_version" => or_int(p, "ip_version"),
        "src_ip" => or_str(p, "src_ip", ""),
        "dst_ip" => or_str(p, "dst_ip", ""),
        "src_port" => or_int(p, "src_port"),
        "dst_port" => or_int(p, "dst_port"),
        "ttl" => or_int(p, "ttl"),
        "hop_limit" => or_int(p, "hop_limit"),
        "tcp_flags" => or_str(p, "tcp_flags", ""),
        "icmp_type" => or_int(p, "icmp_type"),
        "icmp_code" => or_int(p, "icmp_code"),
        "arp_opcode" => or_int(p, "arp_opcode"),
        "payload_text" => payload_text,
        "payload_hex" => or_str(p, "payload_hex", ""),
        "banner_text" => banner.as_str(),
        "tags" => tags,
        "rule_hits" => rule_hits,
        "review_label" => or_str(p, "review_label", ""),
    };
    if let Some(flow_id) = p.get("flow_id") {
        out.set("flow_id", flow_id.clone());
    }
    out
}

/// Python `_packet_row_to_banner`: a payload row for the Banners table.
pub fn banner_row(p: &Json) -> Json {
    let created = first_of(p, &["created_at"], Json::from(utc_now()));
    let updated = first_of(p, &["updated_at"], created.clone());
    let plain = str_of(p, "response_plain").to_string();
    let size = match p.get("response_size") {
        Some(v) if v.truthy() => v.clone(),
        _ => Json::Int(plain.len() as i64),
    };
    let mut out = obj! {
        "id" => p.get("id").cloned().unwrap_or(Json::Null),
        "ip" => first_of(p, &["ip", "dst_ip", "src_ip"], Json::from("")),
        "port" => first_of(p, &["port", "dst_port", "src_port"], Json::Int(0)),
        "proto" => or_str(p, "proto", "unknown"),
        "response_plain" => plain,
        "response_size" => size,
        "scan_state" => or_str(p, "scan_state", "active"),
        "port_id" => first_of(p, &["port_id", "packet_id"], Json::Int(0)),
        "favicon_id" => first_of(p, &["favicon_id", "id"], Json::Int(0)),
        "state" => or_str(p, "state", "open"),
        "created_at" => created,
        "updated_at" => updated,
        "packet_id" => first_of(p, &["packet_id", "port_id"], Json::Int(0)),
        "session_id" => or_int(p, "session_id"),
        "flow_key" => or_str(p, "flow_key", ""),
        "interface" => or_str(p, "interface", ""),
        "direction" => or_str(p, "direction", "unknown"),
        "src_ip" => or_str(p, "src_ip", ""),
        "dst_ip" => or_str(p, "dst_ip", ""),
        "src_port" => or_int(p, "src_port"),
        "dst_port" => or_int(p, "dst_port"),
        "summary" => or_str(p, "summary", ""),
        "tags" => json_items(p.get("tags_json")),
    };
    if let Some(flow_id) = p.get("flow_id") {
        out.set("flow_id", flow_id.clone());
    }
    out
}

/// Python `_packet_row_to_tag`.
pub fn tag_row(p: &Json) -> Json {
    let created = first_of(p, &["created_at"], Json::from(utc_now()));
    obj! {
        "id" => p.get("id").cloned().unwrap_or(Json::Null),
        "ip" => first_of(p, &["ip", "dst_ip", "src_ip"], Json::from("")),
        "port" => first_of(p, &["port", "dst_port", "src_port"], Json::Int(0)),
        "proto" => or_str(p, "proto", "unknown"),
        "key" => or_str(p, "key", ""),
        "value" => or_str(p, "value", ""),
        "created_at" => created.clone(),
        "updated_at" => first_of(p, &["updated_at"], created),
    }
}

/// Python `_session_row`.
pub fn session_row(r: &Json) -> Json {
    let created = first_of(r, &["created_at"], Json::from(utc_now()));
    obj! {
        "id" => r.get("id").cloned().unwrap_or(Json::Null),
        "network" => or_str(r, "network", ""),
        "type" => or_str(r, "type", ""),
        "proto" => or_str(r, "proto", ""),
        "port_mode" => or_str(r, "port_mode", "preset"),
        "port_start" => or_int(r, "port_start"),
        "port_end" => or_int(r, "port_end"),
        "status" => or_str(r, "status", "stopped"),
        "timesleep" => first_of(r, &["timesleep"], Json::Float(0.0)),
        "progress" => first_of(r, &["progress"], Json::Float(0.0)),
        "interface" => or_str(r, "interface", ""),
        "filter_text" => or_str(r, "filter_text", ""),
        "created_at" => created.clone(),
        "updated_at" => first_of(r, &["updated_at"], created),
    }
}

/// A packet row with its `details_json` extras lifted to top-level keys
/// (whitelisted), as the Protocols table reads it.
pub fn flatten_packet_details(row: &Json) -> Json {
    let mut out = row.clone();
    if let Some(Json::Str(text)) = row.get("details_json") {
        if let Ok(Json::Object(fields)) = Json::parse(text) {
            for (key, value) in fields {
                if DETAIL_KEYS.contains(&key.as_str()) {
                    out.set(&key, value);
                }
            }
        }
    }
    out
}

// ---------------------------------------------------- protocol snapshot

/// Every protocol in the slice with its frame count; the ones this build
/// can name are listed at zero too.
pub fn protocol_catalog(store: &Store, f: &Filter) -> Result<Json, DbError> {
    let scope = Filter {
        mode: f.mode.clone(),
        interface: f.interface.clone(),
        since: f.since.clone(),
        ..Filter::default()
    };
    let w = packet_filter(&scope);
    let mut observed: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
    for row in rows(
        store,
        &format!(
            "SELECT proto, COUNT(*) AS count FROM packets {} GROUP BY proto ORDER BY count DESC",
            w.sql()
        ),
        &w.params,
    )? {
        let proto = str_of(&row, "proto");
        if !proto.is_empty() {
            *observed.entry(normalize_protocol_name(proto)).or_default() +=
                row.get("count").and_then(Json::as_i64).unwrap_or(0);
        }
    }
    for proto in facets::known_protocols() {
        observed.entry(proto.clone()).or_insert(0);
    }
    let mut out = Json::array();
    for (proto, n) in observed {
        out.push(obj! { "protocol" => proto, "count" => n });
    }
    Ok(out)
}

fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

/// Python `protocol_snapshot`: totals, per-protocol facets aggregated over
/// the whole slice, an hourly timeline and the rows of one protocol.
pub fn protocol_snapshot(store: &Store, f: &Filter) -> Result<Json, DbError> {
    let proto = if f.proto.is_empty() {
        String::new()
    } else {
        normalize_protocol_name(&f.proto)
    };
    let f = Filter {
        proto: proto.clone(),
        ..f.clone()
    };
    let w = packet_filter(&f);
    let where_sql = w.sql();
    let totals = store
        .db()
        .fetchone(
            &format!(
                "SELECT COUNT(*) AS frames, COALESCE(SUM(length), 0) AS bytes_total,
                        COALESCE(AVG(length), 0) AS bytes_avg,
                        COUNT(DISTINCT src_ip) AS unique_sources,
                        COUNT(DISTINCT dst_ip) AS unique_destinations,
                        COUNT(DISTINCT flow_key) AS unique_flows,
                        MIN(created_at) AS first_seen, MAX(created_at) AS last_seen
                 FROM packets {where_sql}"
            ),
            &w.params,
        )?
        .map(|r| row_json(&r))
        .unwrap_or_else(Json::object);
    let int = |key: &str| totals.get(key).and_then(Json::as_i64).unwrap_or(0);
    let text = |key: &str| str_of(&totals, key).to_string();

    let mut facet_list = Json::array();
    for facet in facets::resolve_facets(&proto) {
        let (Some(expression), Some(present)) = (
            facets::facet_expression(&facet.key),
            facets::facet_present_predicate(&facet.key),
        ) else {
            continue;
        };
        let missing = count(
            store,
            &format!(
                "SELECT COUNT(*) FROM packets {}",
                w.and(&format!("NOT ({present})"))
            ),
            &w.params,
        )?;
        let mut series = Json::array();
        for row in rows(
            store,
            &format!(
                "SELECT {expression} AS value, COUNT(*) AS count FROM packets {}
                 GROUP BY {expression} ORDER BY count DESC, value ASC LIMIT 8",
                w.and(&present)
            ),
            &w.params,
        )? {
            let value = row.get("value").cloned().unwrap_or(Json::Null);
            series.push(obj! {
                "label" => facets::label_value(&facet.key, &value),
                "raw" => value,
                "count" => row.get("count").and_then(Json::as_i64).unwrap_or(0),
            });
        }
        facet_list.push(obj! {
            "key" => facet.key.as_str(),
            "title" => facet.title.as_str(),
            "subtitle" => facet.subtitle.as_str(),
            "missing" => missing,
            "series" => series,
        });
    }

    let mut timeline = Json::array();
    for row in rows(
        store,
        &format!(
            "SELECT substr(created_at, 1, 13) AS bucket, COUNT(*) AS count FROM packets {where_sql}
             GROUP BY bucket ORDER BY bucket ASC LIMIT 168"
        ),
        &w.params,
    )? {
        timeline.push(obj! {
            "label" => str_of(&row, "bucket"),
            "count" => row.get("count").and_then(Json::as_i64).unwrap_or(0),
        });
    }

    let mut columns = Json::array();
    for (key, label) in facets::resolve_row_columns(&proto) {
        columns.push(obj! { "key" => key, "label" => label });
    }
    let listing = Filter {
        offset: 0,
        ..f.clone()
    };
    let mut packets = Json::array();
    for row in list_packets(store, &listing)? {
        packets.push(flatten_packet_details(&row));
    }
    let mut banners = Json::array();
    for row in list_payloads(store, &listing)? {
        banners.push(row);
    }
    let mut tags = Json::array();
    for row in rows(
        store,
        &format!(
            "SELECT tags.* FROM tags WHERE tags.packet_id IN (SELECT id FROM packets {where_sql})
             ORDER BY tags.id DESC LIMIT ?"
        ),
        &w.with([Value::from(f.limit.max(0))]),
    )? {
        tags.push(row);
    }
    let bytes_avg = totals
        .get("bytes_avg")
        .and_then(Json::as_f64)
        .unwrap_or(0.0);
    Ok(obj! {
        "protocol" => if proto.is_empty() { "all" } else { proto.as_str() },
        "totals" => obj! {
            "frames" => int("frames"),
            "bytes_total" => int("bytes_total"),
            "bytes_avg" => round1(bytes_avg),
            "unique_sources" => int("unique_sources"),
            "unique_destinations" => int("unique_destinations"),
            "unique_flows" => int("unique_flows"),
            "first_seen" => text("first_seen"),
            "last_seen" => text("last_seen"),
        },
        "facets" => facet_list,
        "timeline" => timeline,
        "columns" => columns,
        "packets" => packets,
        "banners" => banners,
        "tags" => tags,
        "catalog" => protocol_catalog(store, &f)?,
        "generated_at" => utc_now(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn since_windows_follow_python() {
        assert_eq!(parse_since_window("").unwrap(), "");
        assert!(parse_since_window("15m").unwrap() < utc_now());
        assert!(parse_since_window("2 h").is_ok());
        for bad in ["0m", "m", "15", "1y", "-1h", "1.5h"] {
            assert!(parse_since_window(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_limit(None, 250, API_MAX_LIMIT).unwrap(), 250);
        assert_eq!(
            parse_limit(Some("999999"), 250, API_MAX_LIMIT).unwrap(),
            API_MAX_LIMIT
        );
        assert!(parse_limit(Some("0"), 250, API_MAX_LIMIT).is_err());
        assert!(parse_offset(Some("-1")).is_err());
        assert_eq!(proto_filter(" ALL "), "");
        assert_eq!(proto_filter("TCP"), "tcp");
    }

    #[test]
    fn scopes_follow_python() {
        assert_eq!(ip_scope("127.0.0.1"), "local");
        assert_eq!(ip_scope("::1"), "local");
        assert_eq!(ip_scope("224.0.0.251"), "multicast");
        assert_eq!(ip_scope("192.168.1.2"), "private");
        assert_eq!(ip_scope("100.64.0.1"), "private");
        assert_eq!(ip_scope("8.8.8.8"), "public");
        assert_eq!(ip_scope("2606:4700::1111"), "public");
        assert_eq!(ip_scope("nope"), "unknown");
        assert_eq!(
            scope_filter("public, private,bogus"),
            vec!["public", "private"]
        );
        assert!(scope_filter("local,private,public,multicast,reserved,unknown").is_empty());
    }

    #[test]
    fn port_row_follows_python_falsy_defaults() {
        let row = obj! {
            "id" => 7,
            "dst_ip" => "",
            "src_ip" => "10.0.0.2",
            "dst_port" => 0,
            "src_port" => 51000,
            "proto" => "",
            "summary" => "hello",
            "banner_text" => "",
            "tags_json" => "[{\"key\":\"service\",\"value\":\"http\"}]",
            "rule_hits_json" => "not json",
            "created_at" => "2026-12-24T00:00:00+00:00",
        };
        let out = port_row(&row);
        assert_eq!(out.get("ip").and_then(Json::as_str), Some("10.0.0.2"));
        assert_eq!(out.get("port").and_then(Json::as_i64), Some(51000));
        assert_eq!(out.get("proto").and_then(Json::as_str), Some("unknown"));
        assert_eq!(out.get("banner").and_then(Json::as_str), Some("hello"));
        assert_eq!(out.get("tags_text").and_then(Json::as_str), Some("http"));
        assert_eq!(out.get("rule_hits").map(|v| v.dump()), Some("[]".into()));
        assert_eq!(
            out.get("updated_at").and_then(Json::as_str),
            Some("2026-12-24T00:00:00+00:00")
        );
    }

    #[test]
    fn details_are_lifted_only_when_whitelisted() {
        let row = obj! { "details_json" => "{\"dhcp_hostname\":\"pc\",\"evil\":\"x\"}" };
        let out = flatten_packet_details(&row);
        assert_eq!(out.get("dhcp_hostname").and_then(Json::as_str), Some("pc"));
        assert!(out.get("evil").is_none());
    }
}
