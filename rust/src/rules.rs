//! Declarative packet rules (Python `rulesets.py` and `regex_safety.py`):
//! the normalized `match`/`action` shape shared by rulesets and monitors,
//! and a compiled matcher that evaluates it against one packet.
//!
//! Normalization reproduces the Python output key by key, because the
//! serialized `match_json` of every builtin monitor is compared with the
//! stored row to decide whether it changed. Matching runs on a [`Matcher`]
//! compiled once per catalog load, not on the JSON for every packet.
//!
//! Regexes run on `wsbuilder::regex`, which is linear-time, so Python's
//! "backtracking risk" heuristic and its 25 ms search timeout are not
//! needed. A pattern it cannot compile (named back-references, possessive
//! repeats, more than 1000 repetitions) never matches, as an invalid
//! pattern never matched in Python. The lookaround literal that blacklist
//! entries store is recognized and matched by [`literal_in`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use wsbuilder::regex::Regex;
use wsbuilder::{obj, Json};

use crate::decode::Packet;
use crate::error::{invalid, py_int, py_str, ApiError};
use crate::sniffer::literal_in;
use crate::text::PAYLOAD_TEXT_MAX_CHARS;

/// Python `settings.MONITOR_MAX_REGEX_PATTERNS` and `MONITOR_MAX_REGEX_LENGTH`.
pub const MAX_REGEX_PATTERNS: usize = 8;
pub const MAX_REGEX_LENGTH: usize = 2048;
pub const SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical"];
const HTTP_SERVER_PORTS: &[i64] = &[80, 8000, 8008, 8080, 8081, 8888];
const GROUP_BY_CHOICES: &[&str] = &[
    "src_ip",
    "dst_ip",
    "src_ip+dst_port",
    "dst_ip+dst_port",
    "src_ip+dst_ip",
];
const LITERAL_BEFORE: &str = "(?<![A-Za-z0-9_.-])";
const LITERAL_AFTER: &str = "(?![A-Za-z0-9_.-])";

/// Rank of a severity name; unknown names rank as `info`.
pub fn severity_rank(severity: &str) -> usize {
    SEVERITIES.iter().position(|s| *s == severity).unwrap_or(0)
}

// ----------------------------------------------------------- Python helpers

fn truthy(value: Option<&Json>) -> bool {
    value.is_some_and(Json::truthy)
}

/// `str(value or "")`.
fn text_or_empty(value: Option<&Json>) -> String {
    match value {
        Some(v) if v.truthy() => py_str(v),
        _ => String::new(),
    }
}

/// Python `safe_int(value, default)`.
pub fn safe_int(value: Option<&Json>, default: i64) -> i64 {
    value.and_then(py_int).unwrap_or(default)
}

/// Python `coerce_bool`.
pub fn coerce_bool(value: &Json, field: &str) -> Result<bool, ApiError> {
    match value {
        Json::Bool(b) => Ok(*b),
        Json::Int(0) => Ok(false),
        Json::Int(1) => Ok(true),
        Json::Str(s) => match s.trim().to_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err(invalid(format!("{field} must be a boolean"))),
        },
        _ => Err(invalid(format!("{field} must be a boolean"))),
    }
}

/// Python equality for list de-duplication: numbers compare by value.
fn py_eq(a: &Json, b: &Json) -> bool {
    let num = |j: &Json| match j {
        Json::Int(n) => Some(*n as f64),
        Json::Float(f) => Some(*f),
        Json::Bool(b) => Some(*b as i64 as f64),
        _ => None,
    };
    match (num(a), num(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

fn unique_ordered(values: Vec<Json>) -> Vec<Json> {
    let mut out: Vec<Json> = Vec::new();
    for v in values {
        if !out.iter().any(|o| py_eq(o, &v)) {
            out.push(v);
        }
    }
    out
}

pub fn normalize_protocol_name(value: &Json) -> String {
    let name = py_str(value).trim().to_lowercase();
    if name.is_empty() {
        "unknown".into()
    } else {
        name
    }
}

// --------------------------------------------------------------- TCP flags

const FLAG_NAMES: [&str; 8] = ["ACK", "CWR", "ECE", "FIN", "PSH", "RST", "SYN", "URG"];

fn flag_bit(name: &str) -> Option<u8> {
    let canonical = match name {
        "F" | "FIN" => "FIN",
        "S" | "SYN" => "SYN",
        "R" | "RST" => "RST",
        "P" | "PSH" => "PSH",
        "A" | "ACK" => "ACK",
        "U" | "URG" => "URG",
        "E" | "ECE" => "ECE",
        "C" | "CWR" => "CWR",
        _ => return None,
    };
    FLAG_NAMES
        .iter()
        .position(|n| *n == canonical)
        .map(|i| 1u8 << i)
}

/// `ACK` is the first of [`FLAG_NAMES`].
const ACK_BIT: u8 = 1;

/// Python `parse_tcp_flags`, as a bit set over [`FLAG_NAMES`].
pub fn parse_tcp_flags(value: &Json) -> u8 {
    match value {
        Json::Null => 0,
        Json::Array(items) => items.iter().fold(0, |acc, i| acc | parse_tcp_flags(i)),
        other => parse_flag_text(&py_str(other)),
    }
}

fn parse_flag_text(text: &str) -> u8 {
    let mut text = text.trim().to_uppercase();
    if text.is_empty() || text == "NONE" {
        return 0;
    }
    for sep in ['+', '|', '/', ' '] {
        text = text.replace(sep, ",");
    }
    let mut flags = 0u8;
    for part in text.split(',').filter(|p| !p.is_empty()) {
        if let Some(bit) = flag_bit(part) {
            flags |= bit;
        } else if part.chars().all(|c| flag_bit(&c.to_string()).is_some()) {
            for c in part.chars() {
                flags |= flag_bit(&c.to_string()).unwrap_or(0);
            }
        }
    }
    flags
}

fn flag_names(flags: u8) -> Vec<&'static str> {
    FLAG_NAMES
        .iter()
        .enumerate()
        .filter(|(i, _)| flags & (1 << i) != 0)
        .map(|(_, n)| *n)
        .collect()
}

/// Python `_tcp_flag_spec`.
fn tcp_flag_spec(value: &Json) -> String {
    let flags = parse_tcp_flags(value);
    if flags == 0 {
        "NONE".into()
    } else {
        flag_names(flags).join(",")
    }
}

// ---------------------------------------------------------- normalization

fn raw_list(data: &Json, key: &str) -> Vec<Json> {
    match data.get(key) {
        Some(Json::Array(items)) => items.clone(),
        None | Some(Json::Null) => Vec::new(),
        Some(Json::Str(s)) if s.is_empty() => Vec::new(),
        Some(other) => vec![other.clone()],
    }
}

/// Python `normalize_match._list`.
fn clean_list(data: &Json, key: &str) -> Vec<Json> {
    let protocol = key == "protocols" || key == "exclude_protocols";
    let cleaned = raw_list(data, key)
        .into_iter()
        .filter(|item| !matches!(item, Json::Null))
        .filter(|item| !matches!(item, Json::Str(s) if s.trim().is_empty()))
        .map(|item| {
            if protocol {
                Json::from(normalize_protocol_name(&item))
            } else {
                item
            }
        })
        .collect();
    unique_ordered(cleaned)
}

/// Python `normalize_match._int_list`.
fn int_list(data: &Json, key: &str) -> Json {
    let raw = match data.get(key) {
        Some(Json::Array(items)) => items.clone(),
        None => Vec::new(),
        Some(other) => vec![other.clone()],
    };
    let ints = raw
        .iter()
        .filter_map(|v| match v {
            Json::Null | Json::Array(_) | Json::Object(_) => None,
            other => py_int(other),
        })
        .map(Json::from)
        .collect();
    Json::Array(unique_ordered(ints))
}

fn stripped(data: &Json, key: &str, lower: bool) -> Json {
    Json::Array(
        clean_list(data, key)
            .iter()
            .map(|i| py_str(i).trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| Json::from(if lower { s.to_lowercase() } else { s }))
            .collect(),
    )
}

fn hex_prefixes(data: &Json, key: &str) -> Json {
    Json::Array(
        clean_list(data, key)
            .iter()
            .map(py_str)
            .filter(|s| !s.trim().is_empty())
            .map(|s| Json::from(s.trim().to_lowercase().replace("0x", "")))
            .collect(),
    )
}

fn group_by_spec(value: Option<&Json>) -> String {
    let text = text_or_empty(value).trim().to_lowercase();
    if GROUP_BY_CHOICES.contains(&text.as_str()) {
        text
    } else {
        "src_ip".into()
    }
}

fn condition_list(data: &Json, key: &str, depth: usize) -> Result<Json, ApiError> {
    let mut raw = data.get(key).cloned().unwrap_or_else(Json::array);
    if !raw.truthy() {
        if let Some(conditions @ Json::Object(_)) = data.get("conditions") {
            raw = conditions.get(key).cloned().unwrap_or_else(Json::array);
        }
    }
    let items = match raw {
        obj @ Json::Object(_) => vec![obj],
        Json::Array(items) => items,
        _ => return Ok(Json::array()),
    };
    if depth >= 4 {
        return Ok(Json::array());
    }
    let mut out = Json::array();
    for item in items.iter().filter(|i| matches!(i, Json::Object(_))) {
        out.push(normalize_match_at(item, depth + 1)?);
    }
    Ok(out)
}

/// Python `normalize_match`: every key, in the Python order.
pub fn normalize_match(data: &Json) -> Result<Json, ApiError> {
    normalize_match_at(data, 0)
}

fn normalize_match_at(data: &Json, depth: usize) -> Result<Json, ApiError> {
    let empty = Json::object();
    let data = if matches!(data, Json::Object(_)) {
        data
    } else {
        &empty
    };
    let list = |key: &str| Json::Array(clean_list(data, key));
    let request_only = match data.get("request_only") {
        Some(v) => coerce_bool(v, "request_only")?,
        None => false,
    };
    let flag_set = |key: &str| {
        let flags = parse_tcp_flags(&Json::Array(clean_list(data, key)));
        Json::Array(flag_names(flags).into_iter().map(Json::from).collect())
    };
    let mut m = Json::object();
    m.set("protocols", list("protocols"));
    m.set("exclude_protocols", list("exclude_protocols"));
    for key in [
        "ip_versions",
        "exclude_ip_versions",
        "eth_types",
        "exclude_eth_types",
        "ports",
        "exclude_ports",
        "src_ports",
        "exclude_src_ports",
        "dst_ports",
        "exclude_dst_ports",
    ] {
        m.set(key, int_list(data, key));
    }
    m.set("port_regex", stripped(data, "port_regex", false));
    m.set(
        "exclude_port_regex",
        stripped(data, "exclude_port_regex", false),
    );
    m.set("ips", stripped(data, "ips", true));
    m.set("exclude_ips", stripped(data, "exclude_ips", true));
    for key in [
        "ip_regex",
        "exclude_ip_regex",
        "protocol_regex",
        "exclude_protocol_regex",
    ] {
        m.set(key, stripped(data, key, false));
    }
    for key in ["payload_contains", "exclude_payload_contains"] {
        m.set(
            key,
            Json::Array(
                clean_list(data, key)
                    .iter()
                    .map(py_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(Json::from)
                    .collect(),
            ),
        );
    }
    m.set(
        "payload_prefix_hex",
        hex_prefixes(data, "payload_prefix_hex"),
    );
    m.set(
        "exclude_payload_prefix_hex",
        hex_prefixes(data, "exclude_payload_prefix_hex"),
    );
    m.set("payload_regex", stripped(data, "payload_regex", false));
    m.set(
        "payload_regex_exclude",
        stripped(data, "payload_regex_exclude", false),
    );
    m.set("request_only", request_only);
    m.set(
        "tcp_flags",
        Json::Array(
            clean_list(data, "tcp_flags")
                .iter()
                .map(|i| Json::from(tcp_flag_spec(i)))
                .collect(),
        ),
    );
    m.set("tcp_flags_any", flag_set("tcp_flags_any"));
    m.set("tcp_flags_all", flag_set("tcp_flags_all"));
    m.set("icmp_types", int_list(data, "icmp_types"));
    m.set("icmp_codes", int_list(data, "icmp_codes"));
    m.set("arp_opcodes", int_list(data, "arp_opcodes"));
    for key in ["min_length", "max_length", "min_payload_text_length"] {
        m.set(key, safe_int(data.get(key), 0));
    }
    m.set(
        "count_threshold",
        safe_int(data.get("count_threshold"), 0).max(0),
    );
    m.set(
        "window_seconds",
        safe_int(data.get("window_seconds"), 0).max(0),
    );
    m.set("group_by", group_by_spec(data.get("group_by")));
    m.set("all", condition_list(data, "all", depth)?);
    m.set("any", condition_list(data, "any", depth)?);
    m.set("none", condition_list(data, "none", depth)?);
    Ok(m)
}

/// Python `normalize_action`.
pub fn normalize_action(data: &Json) -> Json {
    let severity = text_or_empty(data.get("severity")).trim().to_lowercase();
    obj! {
        "tag" => text_or_empty(data.get("tag")).trim(),
        "label" => text_or_empty(data.get("label")).trim(),
        "severity" => if severity.is_empty() { "info".to_string() } else { severity },
    }
}

/// The id, name, description, enabled and priority every rule shares.
pub(crate) fn normalize_header(data: &Json, default_id: &str) -> Result<Json, ApiError> {
    let id = ["id", "slug", "name"]
        .iter()
        .find_map(|k| data.get(k).filter(|v| v.truthy()))
        .map(|v| py_str(v).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_id.to_string());
    let name = match data.get("name").filter(|v| v.truthy()) {
        Some(v) => py_str(v).trim().to_string(),
        None => id.clone(),
    };
    let name = if name.is_empty() { id.clone() } else { name };
    let enabled = match data.get("enabled") {
        Some(v) => coerce_bool(v, "enabled")?,
        None => true,
    };
    Ok(obj! {
        "id" => id,
        "name" => name,
        "description" => text_or_empty(data.get("description")).trim(),
        "enabled" => enabled,
        "priority" => safe_int(data.get("priority"), 100),
    })
}

pub(crate) fn source_of(data: &Json) -> String {
    let source = text_or_empty(data.get("source")).trim().to_string();
    if source.is_empty() {
        "custom".into()
    } else {
        source
    }
}

/// Python `normalize_ruleset`.
pub fn normalize_ruleset(data: &Json, allow_source: bool) -> Result<Json, ApiError> {
    let empty = Json::object();
    let data = if matches!(data, Json::Object(_)) {
        data
    } else {
        &empty
    };
    let mut out = normalize_header(data, "custom-rule")?;
    let section = |key: &str| {
        data.get(key)
            .filter(|v| matches!(v, Json::Object(_)))
            .cloned()
            .unwrap_or_else(Json::object)
    };
    out.set("match", normalize_match(&section("match"))?);
    out.set("action", normalize_action(&section("action")));
    if allow_source {
        out.set("source", source_of(data));
    }
    Ok(out)
}

// ---------------------------------------------------------------- patterns

/// A compiled regex criterion.
#[derive(Clone)]
pub enum Pattern {
    Regex(Arc<Regex>),
    /// Python `literal_packet_text_pattern`: an exact IOC, lower-cased.
    Literal(String),
    /// Did not compile: never matches.
    Never,
}

impl Pattern {
    pub fn is_match(&self, text: &str) -> bool {
        match self {
            Pattern::Regex(re) => re.is_match(limit_subject(text)),
            Pattern::Literal(needle) => literal_in(&limit_subject(text).to_lowercase(), needle),
            Pattern::Never => false,
        }
    }
}

/// The literal of a `literal_packet_text_pattern`, unescaped.
fn boundary_literal(pattern: &str) -> Option<String> {
    let inner = pattern
        .strip_prefix(LITERAL_BEFORE)?
        .strip_suffix(LITERAL_AFTER)?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            out.push(chars.next()?);
        } else if "()[]{}*+?|^$.".contains(c) {
            return None;
        } else {
            out.push(c);
        }
    }
    Some(out.to_lowercase())
}

fn compile_case_insensitive(pattern: &str) -> Result<Regex, String> {
    let body = pattern.strip_prefix("(?i)").unwrap_or(pattern);
    Regex::case_insensitive(body).map_err(|e| e.to_string())
}

/// The case-insensitive pattern for `text`, cached across catalog loads.
pub fn compiled(pattern: &str) -> Pattern {
    static CACHE: OnceLock<Mutex<HashMap<String, Pattern>>> = OnceLock::new();
    let text = pattern.trim();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(found) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(text) {
        return found.clone();
    }
    let built = if let Some(literal) = boundary_literal(text) {
        Pattern::Literal(literal)
    } else {
        match compile_case_insensitive(text) {
            Ok(re) => Pattern::Regex(Arc::new(re)),
            Err(_) => Pattern::Never,
        }
    };
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() > 50_000 {
        guard.clear();
    }
    guard.insert(text.to_string(), built.clone());
    built
}

/// Python `validate_regex_pattern`, for patterns submitted through the API.
pub fn validate_regex_pattern(pattern: &str) -> Result<String, ApiError> {
    let text = pattern.trim();
    if text.is_empty() {
        return Err(invalid("Regex pattern is required"));
    }
    if text.chars().count() > MAX_REGEX_LENGTH {
        return Err(invalid(format!(
            "Regex pattern is too long (max {MAX_REGEX_LENGTH} characters)"
        )));
    }
    if boundary_literal(text).is_none() {
        compile_case_insensitive(text)
            .map_err(|e| invalid(format!("Invalid regex pattern '{text}': {e}")))?;
    }
    Ok(text.to_string())
}

/// Python `limit_regex_subject`: at most `PAYLOAD_TEXT_MAX_CHARS` characters.
fn limit_subject(text: &str) -> &str {
    match text.char_indices().nth(PAYLOAD_TEXT_MAX_CHARS) {
        Some((at, _)) => &text[..at],
        None => text,
    }
}

// ------------------------------------------------------------------ packets

/// Python `build_packet_text`: the text content criteria may inspect, without
/// endpoint addresses, lower-cased and bounded.
pub fn build_packet_text(packet: &Packet) -> String {
    build_packet_text_parts(&[
        packet.summary.as_str(),
        packet.payload_text.as_str(),
        packet.domain.as_str(),
        packet.http_host.as_str(),
        packet.http_path.as_str(),
        packet.http_method.as_str(),
    ])
}

/// [`build_packet_text`] over the fields of a stored row.
pub fn build_packet_text_parts(parts: &[&str]) -> String {
    let joined = parts
        .iter()
        .filter(|p| !p.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    limit_subject(&joined).to_string()
}

const HTTP_REQUEST_METHODS: &[&str] = &[
    "GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ",
];

/// Python `_is_http_response_packet`: a status line, or a segment from an
/// HTTP server port to a client port. Unlike Python, a payload that starts
/// with a request method is never a response, whatever its source port, so
/// a request sent from port 80 still meets the generated signatures.
pub fn is_http_response(packet: &Packet) -> bool {
    let text = packet.payload_text.trim_start();
    let starts = |prefix: &str| {
        text.len() >= prefix.len()
            && text.is_char_boundary(prefix.len())
            && text[..prefix.len()].eq_ignore_ascii_case(prefix)
    };
    if starts("HTTP/") {
        return true;
    }
    if HTTP_REQUEST_METHODS.iter().any(|m| starts(m)) {
        return false;
    }
    HTTP_SERVER_PORTS.contains(&packet.src_port) && !HTTP_SERVER_PORTS.contains(&packet.dst_port)
}

/// The fields a rule reads, computed once per packet.
pub struct PacketView<'a> {
    pub packet: &'a Packet,
    pub proto: String,
    pub transport: String,
    pub src_ip: String,
    pub dst_ip: String,
    /// None when the packet has no decoded TCP flags at all.
    pub tcp_flags: Option<u8>,
    pub payload_hex: String,
    pub text: String,
    pub response: bool,
}

impl<'a> PacketView<'a> {
    pub fn new(packet: &'a Packet) -> PacketView<'a> {
        let raw_flags = packet.tcp_flags.trim();
        PacketView {
            packet,
            proto: normalize_protocol_name(&Json::from(packet.proto.as_str())),
            transport: packet.transport.trim().to_lowercase(),
            src_ip: packet.src_ip.trim().to_lowercase(),
            dst_ip: packet.dst_ip.trim().to_lowercase(),
            tcp_flags: (!raw_flags.is_empty()).then(|| parse_flag_text(raw_flags)),
            payload_hex: packet.payload_hex.to_lowercase(),
            text: build_packet_text(packet),
            response: is_http_response(packet),
        }
    }
}

// ----------------------------------------------------------------- matcher

/// A normalized `match`, compiled.
#[derive(Clone, Default)]
pub struct Matcher {
    request_only: bool,
    protocols: Vec<String>,
    exclude_protocols: Vec<String>,
    ip_versions: Vec<i64>,
    exclude_ip_versions: Vec<i64>,
    eth_types: Vec<i64>,
    exclude_eth_types: Vec<i64>,
    ports: Vec<i64>,
    exclude_ports: Vec<i64>,
    src_ports: Vec<i64>,
    exclude_src_ports: Vec<i64>,
    dst_ports: Vec<i64>,
    exclude_dst_ports: Vec<i64>,
    port_regex: Vec<Pattern>,
    exclude_port_regex: Vec<Pattern>,
    ips: Vec<String>,
    exclude_ips: Vec<String>,
    ip_regex: Vec<Pattern>,
    exclude_ip_regex: Vec<Pattern>,
    protocol_regex: Vec<Pattern>,
    exclude_protocol_regex: Vec<Pattern>,
    flag_specs: Vec<u8>,
    flags_any: u8,
    flags_all: u8,
    icmp_types: Vec<i64>,
    icmp_codes: Vec<i64>,
    arp_opcodes: Vec<i64>,
    pub needles: Vec<String>,
    excluded_needles: Vec<String>,
    prefix_hex: Vec<String>,
    excluded_prefix_hex: Vec<String>,
    regexes: Vec<Pattern>,
    exclude_regexes: Vec<Pattern>,
    min_length: i64,
    max_length: i64,
    min_payload_text_length: i64,
    pub count_threshold: i64,
    pub window_seconds: i64,
    pub group_by: String,
    all: Vec<Matcher>,
    any: Vec<Matcher>,
    none: Vec<Matcher>,
    /// Python's "no criteria at all" check, precomputed.
    empty: bool,
}

fn texts(m: &Json, key: &str) -> Vec<String> {
    m.get(key)
        .and_then(Json::as_array)
        .map(|a| a.iter().map(py_str).collect())
        .unwrap_or_default()
}

fn ints(m: &Json, key: &str, keep: impl Fn(i64) -> bool, default: i64) -> Vec<i64> {
    m.get(key)
        .and_then(Json::as_array)
        .map(|a| {
            a.iter()
                .map(|v| py_int(v).unwrap_or(default))
                .filter(|n| keep(*n))
                .collect()
        })
        .unwrap_or_default()
}

fn patterns(m: &Json, key: &str) -> Vec<Pattern> {
    texts(m, key)
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(compiled)
        .collect()
}

impl Matcher {
    /// Compiles a stored (normalized) `match`; missing keys mean "any".
    pub fn compile(m: &Json) -> Matcher {
        let nonzero = |key: &str| ints(m, key, |n| n != 0, 0);
        let protocols = |key: &str| {
            texts(m, key)
                .iter()
                .filter(|s| !s.trim().is_empty())
                .map(|s| normalize_protocol_name(&Json::from(s.as_str())))
                .collect::<Vec<_>>()
        };
        let lowered = |key: &str| {
            texts(m, key)
                .iter()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        };
        let needles = |key: &str| {
            texts(m, key)
                .iter()
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.to_lowercase())
                .collect::<Vec<_>>()
        };
        let hex = |key: &str| {
            texts(m, key)
                .iter()
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.to_lowercase().replace("0x", ""))
                .collect::<Vec<_>>()
        };
        let conditions = |key: &str| {
            m.get(key)
                .and_then(Json::as_array)
                .map(|a| {
                    a.iter()
                        .filter(|i| matches!(i, Json::Object(_)))
                        .map(Matcher::compile)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        let flags = |key: &str| parse_tcp_flags(m.get(key).unwrap_or(&Json::Null));
        let mut out = Matcher {
            request_only: m.get("request_only").is_some_and(Json::truthy),
            protocols: protocols("protocols"),
            exclude_protocols: protocols("exclude_protocols"),
            ip_versions: nonzero("ip_versions"),
            exclude_ip_versions: nonzero("exclude_ip_versions"),
            eth_types: nonzero("eth_types"),
            exclude_eth_types: nonzero("exclude_eth_types"),
            ports: nonzero("ports"),
            exclude_ports: nonzero("exclude_ports"),
            src_ports: nonzero("src_ports"),
            exclude_src_ports: nonzero("exclude_src_ports"),
            dst_ports: nonzero("dst_ports"),
            exclude_dst_ports: nonzero("exclude_dst_ports"),
            port_regex: patterns(m, "port_regex"),
            exclude_port_regex: patterns(m, "exclude_port_regex"),
            ips: lowered("ips"),
            exclude_ips: lowered("exclude_ips"),
            ip_regex: patterns(m, "ip_regex"),
            exclude_ip_regex: patterns(m, "exclude_ip_regex"),
            protocol_regex: patterns(m, "protocol_regex"),
            exclude_protocol_regex: patterns(m, "exclude_protocol_regex"),
            flag_specs: texts(m, "tcp_flags")
                .iter()
                .filter(|s| !s.trim().is_empty())
                .map(|s| parse_flag_text(s))
                .collect(),
            flags_any: flags("tcp_flags_any"),
            flags_all: flags("tcp_flags_all"),
            icmp_types: ints(m, "icmp_types", |n| n >= 0, -1),
            icmp_codes: ints(m, "icmp_codes", |n| n >= 0, -1),
            arp_opcodes: nonzero("arp_opcodes"),
            needles: needles("payload_contains"),
            excluded_needles: needles("exclude_payload_contains"),
            prefix_hex: hex("payload_prefix_hex"),
            excluded_prefix_hex: hex("exclude_payload_prefix_hex"),
            regexes: patterns(m, "payload_regex"),
            exclude_regexes: patterns(m, "payload_regex_exclude"),
            min_length: safe_int(m.get("min_length"), 0),
            max_length: safe_int(m.get("max_length"), 0),
            min_payload_text_length: safe_int(m.get("min_payload_text_length"), 0),
            count_threshold: safe_int(m.get("count_threshold"), 0),
            window_seconds: safe_int(m.get("window_seconds"), 0),
            group_by: text_or_empty(m.get("group_by")),
            all: conditions("all"),
            any: conditions("any"),
            none: conditions("none"),
            empty: false,
        };
        let positive = !out.protocols.is_empty()
            || !out.ip_versions.is_empty()
            || !out.eth_types.is_empty()
            || !out.ports.is_empty()
            || !out.src_ports.is_empty()
            || !out.dst_ports.is_empty()
            || !out.port_regex.is_empty()
            || !out.ips.is_empty()
            || !out.ip_regex.is_empty()
            || !out.protocol_regex.is_empty()
            || !out.needles.is_empty()
            || !out.prefix_hex.is_empty()
            || !out.regexes.is_empty()
            || !out.flag_specs.is_empty()
            || out.flags_any != 0
            || out.flags_all != 0
            || !out.icmp_types.is_empty()
            || !out.icmp_codes.is_empty()
            || !out.arp_opcodes.is_empty()
            || truthy(m.get("all"))
            || truthy(m.get("any"));
        let sized = out.min_length != 0 || out.max_length != 0 || out.min_payload_text_length != 0;
        let counted = out.count_threshold != 0 && out.window_seconds != 0;
        out.empty = !positive && !sized && !counted;
        out
    }

    /// Python `rule_matches_packet` for an enabled rule.
    pub fn matches(&self, v: &PacketView) -> bool {
        let p = v.packet;
        if self.request_only && v.response {
            return false;
        }
        let transport_in = |list: &[String]| !v.transport.is_empty() && list.contains(&v.transport);
        if !self.exclude_protocols.is_empty()
            && (self.exclude_protocols.contains(&v.proto) || transport_in(&self.exclude_protocols))
        {
            return false;
        }
        if !self.protocols.is_empty()
            && !self.protocols.contains(&v.proto)
            && !transport_in(&self.protocols)
        {
            return false;
        }
        let within = |list: &[i64], value: i64| list.contains(&value);
        if !self.ip_versions.is_empty() && !within(&self.ip_versions, p.ip_version) {
            return false;
        }
        if within(&self.exclude_ip_versions, p.ip_version) {
            return false;
        }
        if !self.eth_types.is_empty() && !within(&self.eth_types, p.eth_type) {
            return false;
        }
        if within(&self.exclude_eth_types, p.eth_type) {
            return false;
        }
        let (sp, dp) = (p.src_port, p.dst_port);
        if !self.ports.is_empty() && !within(&self.ports, sp) && !within(&self.ports, dp) {
            return false;
        }
        if within(&self.exclude_ports, sp) || within(&self.exclude_ports, dp) {
            return false;
        }
        if !self.src_ports.is_empty() && !within(&self.src_ports, sp) {
            return false;
        }
        if within(&self.exclude_src_ports, sp) {
            return false;
        }
        if !self.dst_ports.is_empty() && !within(&self.dst_ports, dp) {
            return false;
        }
        if within(&self.exclude_dst_ports, dp) {
            return false;
        }
        let any_of = |list: &[Pattern], values: &[&str]| {
            list.iter().any(|pat| {
                values
                    .iter()
                    .any(|value| !value.is_empty() && pat.is_match(value))
            })
        };
        let (sps, dps) = (sp.to_string(), dp.to_string());
        if !self.port_regex.is_empty() && !any_of(&self.port_regex, &[&sps, &dps]) {
            return false;
        }
        if any_of(&self.exclude_port_regex, &[&sps, &dps]) {
            return false;
        }
        if !self.ips.is_empty() && !self.ips.contains(&v.src_ip) && !self.ips.contains(&v.dst_ip) {
            return false;
        }
        if self.exclude_ips.contains(&v.src_ip) || self.exclude_ips.contains(&v.dst_ip) {
            return false;
        }
        if !self.ip_regex.is_empty() && !any_of(&self.ip_regex, &[&v.src_ip, &v.dst_ip]) {
            return false;
        }
        if any_of(&self.exclude_ip_regex, &[&v.src_ip, &v.dst_ip]) {
            return false;
        }
        if !self.protocol_regex.is_empty()
            && !any_of(&self.protocol_regex, &[&v.proto, &v.transport])
        {
            return false;
        }
        if any_of(&self.exclude_protocol_regex, &[&v.proto, &v.transport]) {
            return false;
        }
        if !self.flag_specs.is_empty() || self.flags_any != 0 || self.flags_all != 0 {
            // Only TCP carries flags, and an undecoded header is not "no flags".
            // Python looked at `proto`, so on a named port (22 is "ssh") no
            // flag criterion ever matched, and NULL/FIN/XMAS scans of the
            // ports that matter went unseen. Without ACK a segment is
            // abnormal on any port, so those criteria look at the transport.
            // With ACK it is ordinary established traffic, and counting every
            // FIN+ACK or RST+ACK of web browsing would make the threshold
            // monitors (Maimon scan, RST sweep) fire on normal use, so those
            // keep Python's unnamed-port scope.
            let tcp = if self.flags_need_ack() {
                v.proto == "tcp"
            } else {
                v.transport == "tcp" || v.proto == "tcp"
            };
            if !tcp {
                return false;
            }
            let Some(flags) = v.tcp_flags else {
                return false;
            };
            if !self.flag_specs.is_empty() && !self.flag_specs.contains(&flags) {
                return false;
            }
            if self.flags_any != 0 && flags & self.flags_any == 0 {
                return false;
            }
            if self.flags_all != 0 && flags & self.flags_all != self.flags_all {
                return false;
            }
        }
        let icmp = v.proto == "icmp" || v.proto == "icmpv6";
        if !self.icmp_types.is_empty() && (!icmp || !within(&self.icmp_types, p.icmp_type)) {
            return false;
        }
        if !self.icmp_codes.is_empty() && (!icmp || !within(&self.icmp_codes, p.icmp_code)) {
            return false;
        }
        if !self.arp_opcodes.is_empty() && !within(&self.arp_opcodes, p.arp_opcode) {
            return false;
        }
        if self.empty {
            return false;
        }
        let text = v.text.as_str();
        if !self.needles.is_empty() && !self.needles.iter().any(|n| text.contains(n.as_str())) {
            return false;
        }
        if self
            .excluded_needles
            .iter()
            .any(|n| text.contains(n.as_str()))
        {
            return false;
        }
        if !self.prefix_hex.is_empty()
            && !self
                .prefix_hex
                .iter()
                .any(|h| v.payload_hex.starts_with(h.as_str()))
        {
            return false;
        }
        if self
            .excluded_prefix_hex
            .iter()
            .any(|h| v.payload_hex.starts_with(h.as_str()))
        {
            return false;
        }
        if !self.regexes.is_empty() && !self.regexes.iter().any(|r| r.is_match(text)) {
            return false;
        }
        if self.exclude_regexes.iter().any(|r| r.is_match(text)) {
            return false;
        }
        if self.min_length != 0 && p.length < self.min_length {
            return false;
        }
        if self.max_length != 0 && p.length > self.max_length {
            return false;
        }
        if self.min_payload_text_length != 0
            && (p.payload_text.chars().count() as i64) < self.min_payload_text_length
        {
            return false;
        }
        if !self.all.iter().all(|c| c.matches(v)) {
            return false;
        }
        if !self.any.is_empty() && !self.any.iter().any(|c| c.matches(v)) {
            return false;
        }
        if self.none.iter().any(|c| c.matches(v)) {
            return false;
        }
        true
    }

    /// Whether this match has an exact enough port constraint to be found
    /// through the port index (Python `_port_indexable`).
    /// Whether every segment the flag criteria accept carries ACK.
    fn flags_need_ack(&self) -> bool {
        let specs = !self.flag_specs.is_empty() && self.flag_specs.iter().all(|f| f & ACK_BIT != 0);
        specs || self.flags_all & ACK_BIT != 0
    }

    pub fn port_numbers(&self) -> Option<Vec<i64>> {
        if !self.port_regex.is_empty()
            || !self.all.is_empty()
            || !self.any.is_empty()
            || !self.none.is_empty()
        {
            return None;
        }
        let mut ports: Vec<i64> = self
            .ports
            .iter()
            .chain(&self.src_ports)
            .chain(&self.dst_ports)
            .copied()
            .collect();
        ports.sort_unstable();
        ports.dedup();
        (!ports.is_empty()).then_some(ports)
    }
}

// --------------------------------------------------------------- rulesets

/// One enabled ruleset, ready to match.
pub struct CompiledRule {
    pub id: String,
    pub name: String,
    pub priority: i64,
    pub tag: String,
    pub label: String,
    pub severity: String,
    pub matcher: Matcher,
}

impl CompiledRule {
    /// From a stored row's fields; None when disabled.
    pub fn new(
        id: &str,
        name: &str,
        priority: i64,
        enabled: bool,
        m: &Json,
        action: &Json,
    ) -> Option<CompiledRule> {
        if !enabled {
            return None;
        }
        let field = |key: &str| {
            action
                .get(key)
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string()
        };
        Some(CompiledRule {
            id: id.to_string(),
            name: name.to_string(),
            priority,
            tag: field("tag"),
            label: field("label"),
            severity: field("severity"),
            matcher: Matcher::compile(m),
        })
    }
}

/// Python `classify_packet`: the rule hits of one packet, in priority order.
/// `rules` must already be sorted by (priority, name).
pub fn classify_packet(view: &PacketView, rules: &[CompiledRule]) -> Vec<Json> {
    rules
        .iter()
        .filter(|r| r.matcher.matches(view))
        .map(|r| {
            obj! {
                "rule_id" => r.id.as_str(),
                "rule_name" => r.name.as_str(),
                "tag" => if r.tag.is_empty() { r.id.as_str() } else { r.tag.as_str() },
                "label" => if r.label.is_empty() { r.name.as_str() } else { r.label.as_str() },
                "severity" => if r.severity.is_empty() { "info" } else { r.severity.as_str() },
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::tests::{tcp_frame, udp_frame};
    use crate::decode::{Decoder, LinkType};

    fn parse(frame: &[u8]) -> Packet {
        Decoder::new(Default::default())
            .parse(frame, LinkType::Ethernet, "eth0", "t")
            .unwrap()
    }

    fn matcher(json: &str) -> Matcher {
        Matcher::compile(&normalize_match(&Json::parse(json).unwrap()).unwrap())
    }

    #[test]
    fn tcp_flag_spellings() {
        let names = |v: &str| flag_names(parse_tcp_flags(&Json::parse(v).unwrap())).join(",");
        assert_eq!(names(r#""SYN,ACK""#), "ACK,SYN");
        assert_eq!(names(r#""syn ack""#), "ACK,SYN");
        assert_eq!(names(r#""SA""#), "ACK,SYN");
        assert_eq!(names(r#""FPU""#), "FIN,PSH,URG");
        assert_eq!(names(r#"["S", "A"]"#), "ACK,SYN");
        assert_eq!(names(r#""NONE""#), "");
        assert_eq!(tcp_flag_spec(&Json::from("")), "NONE");
    }

    #[test]
    fn normalize_match_matches_python_shape() {
        let m = normalize_match(
            &Json::parse(
                r#"{"protocols": ["TCP", " ", "tcp", 5], "ports": ["80", 80, "x", 8.0],
                    "payload_prefix_hex": ["0x16"], "tcp_flags": ["sa", ""], "group_by": "bogus",
                    "conditions": {"any": {"ports": [1]}}, "min_length": "12"}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(m.get("protocols").unwrap().dump(), r#"["tcp","5"]"#);
        assert_eq!(m.get("ports").unwrap().dump(), "[80,8]");
        assert_eq!(m.get("payload_prefix_hex").unwrap().dump(), r#"["16"]"#);
        assert_eq!(m.get("tcp_flags").unwrap().dump(), r#"["ACK,SYN"]"#);
        assert_eq!(m.get("group_by").and_then(Json::as_str), Some("src_ip"));
        assert_eq!(m.get("min_length").and_then(Json::as_i64), Some(12));
        assert_eq!(
            m.get("any")
                .and_then(|a| a.at(0))
                .and_then(|c| c.get("ports"))
                .unwrap()
                .dump(),
            "[1]"
        );
        let keys: Vec<&str> = match &m {
            Json::Object(e) => e.iter().map(|(k, _)| k.as_str()).collect(),
            _ => vec![],
        };
        assert_eq!(keys.first(), Some(&"protocols"));
        assert_eq!(keys.last(), Some(&"none"));
        assert_eq!(keys.len(), 42);
        assert!(normalize_match(&Json::parse(r#"{"request_only": null}"#).unwrap()).is_err());
    }

    #[test]
    fn a_request_from_port_80_is_not_a_response() {
        let request = parse(&tcp_frame(
            80,
            51000,
            0x18,
            b"GET /admin HTTP/1.1\r\nHost: a\r\n\r\n",
        ));
        assert!(!is_http_response(&request));
        let status = parse(&tcp_frame(51000, 4444, 0x18, b"HTTP/1.1 200 OK\r\n\r\n"));
        assert!(is_http_response(&status));
        let body = parse(&tcp_frame(80, 51000, 0x18, b"<html>body</html>"));
        assert!(is_http_response(&body));
    }

    #[test]
    fn rules_match_header_and_content() {
        let http = parse(&tcp_frame(
            51000,
            80,
            0x18,
            b"GET /etc/passwd HTTP/1.1\r\nHost: a\r\n\r\n",
        ));
        let view = PacketView::new(&http);
        assert!(matcher(r#"{"protocols": ["tcp"], "ports": [80]}"#).matches(&view));
        assert!(matcher(r#"{"payload_contains": ["/ETC/PASSWD"]}"#).matches(&view));
        assert!(!matcher(r#"{"payload_contains": ["/etc/shadow"]}"#).matches(&view));
        assert!(matcher(r#"{"payload_regex": ["get\\s+/etc"]}"#).matches(&view));
        assert!(!matcher(r#"{"payload_regex": ["(?P<a>x)(?P=a)"]}"#).matches(&view));
        assert!(!matcher(r#"{"exclude_protocols": ["http"], "ports": [80]}"#).matches(&view));
        // Criteria with ACK keep Python's scope (proto "tcp"), so ordinary
        // established HTTP does not feed them; without ACK they see every
        // TCP segment, so a FIN scan of port 80 is caught.
        assert!(!matcher(r#"{"tcp_flags_all": ["PSH", "ACK"]}"#).matches(&view));
        let fin_scan = parse(&tcp_frame(51000, 80, 0x01, b""));
        let fin_view = PacketView::new(&fin_scan);
        assert_ne!(fin_view.proto, "tcp");
        assert!(matcher(r#"{"tcp_flags": ["FIN"]}"#).matches(&fin_view));
        assert!(!matcher(r#"{"tcp_flags": ["FIN,ACK"]}"#).matches(&fin_view));
        let fin_ack = parse(&tcp_frame(51000, 80, 0x11, b""));
        assert!(!matcher(r#"{"tcp_flags": ["FIN,ACK"]}"#).matches(&PacketView::new(&fin_ack)));
        let udp = parse(&udp_frame(40000, 53, b"x"));
        assert!(!matcher(r#"{"tcp_flags_any": ["FIN"]}"#).matches(&PacketView::new(&udp)));
        let raw = parse(&tcp_frame(51000, 4444, 0x18, b"x"));
        let raw_view = PacketView::new(&raw);
        assert_eq!(raw_view.proto, "tcp");
        assert!(matcher(r#"{"tcp_flags_all": ["PSH", "ACK"]}"#).matches(&raw_view));
        assert!(matcher(r#"{"tcp_flags": ["PA"]}"#).matches(&raw_view));
        assert!(!matcher(r#"{"tcp_flags": ["S"]}"#).matches(&raw_view));
        assert!(!matcher(r#"{"min_length": 100000}"#).matches(&view));
        assert!(!matcher("{}").matches(&view), "no criteria never matches");
        assert!(matcher(r#"{"count_threshold": 3, "window_seconds": 5}"#).matches(&view));
        assert!(matcher(
            r#"{"any": [{"ports": [1]}, {"ports": [80]}], "none": [{"ports": [443]}]}"#
        )
        .matches(&view));
        assert!(!matcher(r#"{"all": [{"ports": [80]}, {"ports": [1]}]}"#).matches(&view));
        let literal = format!(
            r#"{{"payload_regex": ["{}"]}}"#,
            r"(?<![A-Za-z0-9_.-])/etc/passwd(?![A-Za-z0-9_.-])".replace('\\', "\\\\")
        );
        assert!(matcher(&literal).matches(&view));

        let dns = parse(&udp_frame(
            40000,
            53,
            &crate::decode::tests::dns_query("evil.example"),
        ));
        let view = PacketView::new(&dns);
        assert!(
            matcher(r#"{"protocols": ["udp"], "ports": [53]}"#).matches(&view),
            "transport still matches"
        );
        assert!(
            !matcher(r#"{"tcp_flags": ["NONE"]}"#).matches(&view),
            "flags need TCP"
        );
        assert!(!matcher(r#"{"payload_contains": ["notevil.example"]}"#).matches(&view));
    }

    #[test]
    fn response_scope_and_classification() {
        let response = parse(&tcp_frame(
            80,
            51000,
            0x18,
            b"HTTP/1.1 200 OK\r\n\r\n<script>",
        ));
        let view = PacketView::new(&response);
        assert!(view.response);
        assert!(
            !matcher(r#"{"payload_contains": ["<script"], "request_only": true}"#).matches(&view)
        );
        assert!(matcher(r#"{"payload_contains": ["<script"]}"#).matches(&view));
        let rules = vec![CompiledRule::new(
            "builtin-http",
            "HTTP traffic",
            40,
            true,
            &normalize_match(&Json::parse(r#"{"protocols": ["tcp"], "ports": [80]}"#).unwrap())
                .unwrap(),
            &normalize_action(&Json::parse(r#"{"label": "HTTP", "severity": "Medium"}"#).unwrap()),
        )
        .unwrap()];
        let hits = classify_packet(&view, &rules);
        assert_eq!(
            hits[0].dump(),
            r#"{"rule_id":"builtin-http","rule_name":"HTTP traffic","tag":"builtin-http","label":"HTTP","severity":"medium"}"#
        );
    }

    #[test]
    fn regex_validation() {
        assert!(validate_regex_pattern("pass(word)?\\s*[:=]").is_ok());
        assert!(validate_regex_pattern("  ").is_err());
        assert!(validate_regex_pattern("(?P<a>x)(?P=a)").is_err());
        assert!(validate_regex_pattern(&"a".repeat(MAX_REGEX_LENGTH + 1)).is_err());
        assert!(validate_regex_pattern(r"(?<![A-Za-z0-9_.-])evil\.com(?![A-Za-z0-9_.-])").is_ok());
    }
}
