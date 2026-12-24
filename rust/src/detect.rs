//! Monitor evaluation (Python `monitors.evaluate_packet` and its content
//! index): the enabled monitors compiled once per catalog change, and the
//! hits of one packet.
//!
//! Python only narrowed candidates with its index once a background thread
//! had built it; here the index is built with the catalog, so it is always
//! there. Candidates are the monitors whose `payload_contains` literal the
//! Aho-Corasick automaton finds in the packet text, those indexed by one of
//! the packet's ports, and the rest (no literal, no exact port). Each one is
//! still checked in full, so the index never changes a verdict.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use wsbuilder::sqlite::{DbError, Value};
use wsbuilder::Json;

use crate::ahocorasick::AhoCorasick;
use crate::anomaly::{AnomalyEngine, Settings as AnomalySettings};
use crate::error::py_str;
use crate::monitors::{self, MonitorConfig, GENERATED_SIGNAL_PREFIX};
use crate::rules::{
    build_packet_text_parts, normalize_protocol_name, safe_int, Matcher, PacketView, Pattern,
};
use crate::rules::{classify_packet, severity_rank, CompiledRule};
use crate::store::Store;

/// One monitor hit, shaped like Python's (`detail` only for anomalies).
#[derive(Clone, Debug, PartialEq)]
pub struct Hit {
    pub monitor_id: String,
    pub monitor_name: String,
    pub tag: String,
    pub label: String,
    pub severity: String,
    pub detail: String,
}

pub struct CompiledMonitor {
    pub id: String,
    pub name: String,
    pub stateful: bool,
    pub generated_signal: bool,
    pub tag: String,
    pub label: String,
    pub severity: String,
    pub matcher: Matcher,
}

impl CompiledMonitor {
    pub fn hit(&self, detail: String) -> Hit {
        let or = |value: &str, fallback: &str| {
            if value.is_empty() {
                fallback.to_string()
            } else {
                value.to_string()
            }
        };
        Hit {
            monitor_id: self.id.clone(),
            monitor_name: self.name.clone(),
            tag: or(&self.tag, &self.id),
            label: or(&self.label, &self.name),
            severity: or(&self.severity, "info"),
            detail,
        }
    }
}

/// `(rows, max updated_at, enabled rows)`: changes on any add, edit,
/// delete or toggle (Python `monitor_catalog_stamp`).
pub type Stamp = (i64, String, i64);

pub fn catalog_stamp(store: &Store) -> Result<Stamp, DbError> {
    let row = store.db().fetchone(
        "SELECT COUNT(*) AS n, COALESCE(MAX(updated_at), '') AS u,
           COALESCE(SUM(CASE WHEN enabled != 0 THEN 1 ELSE 0 END), 0) AS e FROM monitors",
        &[],
    )?;
    let int = |k: &str| {
        row.as_ref()
            .and_then(|r| r.get(k))
            .and_then(Value::as_i64)
            .unwrap_or(0)
    };
    let updated = row
        .as_ref()
        .and_then(|r| r.get("u"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    Ok((int("n"), updated, int("e")))
}

/// The enabled monitors, compiled and indexed.
#[derive(Default)]
pub struct Catalog {
    pub monitors: Vec<CompiledMonitor>,
    automaton: Option<AhoCorasick>,
    /// Monitors of each automaton pattern.
    by_literal: Vec<Vec<u32>>,
    by_port: HashMap<i64, Vec<u32>>,
    port_indexed: Vec<u32>,
    always: Vec<u32>,
    by_id: HashMap<String, u32>,
}

fn text_of(row: &wsbuilder::sqlite::Row, key: &str) -> String {
    row.get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn object(text: &str) -> Json {
    Json::parse(text)
        .ok()
        .filter(|v| matches!(v, Json::Object(_)))
        .unwrap_or_else(Json::object)
}

impl Catalog {
    pub fn load(store: &Store) -> Result<Catalog, DbError> {
        let rows = store.db().fetchall(
            "SELECT id, name, mode, match_json, action_json FROM monitors
             WHERE enabled != 0 ORDER BY priority ASC, name ASC",
            &[],
        )?;
        let monitors = rows
            .iter()
            .map(|r| {
                let id = text_of(r, "id");
                let action = object(&text_of(r, "action_json"));
                let field = |k: &str| {
                    action
                        .get(k)
                        .filter(|v| v.truthy())
                        .map(py_str)
                        .unwrap_or_default()
                };
                CompiledMonitor {
                    generated_signal: id.starts_with(GENERATED_SIGNAL_PREFIX),
                    stateful: text_of(r, "mode").trim().eq_ignore_ascii_case("stateful"),
                    name: text_of(r, "name"),
                    tag: field("tag"),
                    label: field("label"),
                    severity: field("severity"),
                    matcher: Matcher::compile(&object(&text_of(r, "match_json"))),
                    id,
                }
            })
            .collect();
        Ok(Catalog::new(monitors))
    }

    pub fn new(monitors: Vec<CompiledMonitor>) -> Catalog {
        let mut literals: Vec<String> = Vec::new();
        let mut literal_index: HashMap<String, usize> = HashMap::new();
        let mut by_literal: Vec<Vec<u32>> = Vec::new();
        let mut by_port: HashMap<i64, Vec<u32>> = HashMap::new();
        let (mut port_indexed, mut always) = (Vec::new(), Vec::new());
        let mut by_id = HashMap::new();
        for (i, m) in monitors.iter().enumerate() {
            let i = i as u32;
            by_id.insert(m.id.clone(), i);
            if m.matcher.needles.is_empty() {
                match m.matcher.port_numbers() {
                    Some(ports) => {
                        port_indexed.push(i);
                        for port in ports {
                            by_port.entry(port).or_default().push(i);
                        }
                    }
                    None => always.push(i),
                }
                continue;
            }
            for needle in &m.matcher.needles {
                let slot = *literal_index.entry(needle.clone()).or_insert_with(|| {
                    literals.push(needle.clone());
                    by_literal.push(Vec::new());
                    literals.len() - 1
                });
                by_literal[slot].push(i);
            }
        }
        Catalog {
            automaton: (!literals.is_empty()).then(|| AhoCorasick::new(&literals)),
            monitors,
            by_literal,
            by_port,
            port_indexed,
            always,
            by_id,
        }
    }

    pub fn get(&self, id: &str) -> Option<&CompiledMonitor> {
        self.by_id.get(id).map(|&i| &self.monitors[i as usize])
    }

    fn candidates(&self, view: &PacketView) -> Vec<u32> {
        let mut out = self.always.clone();
        if let Some(ac) = &self.automaton {
            for pattern in ac.search(&view.text) {
                out.extend(&self.by_literal[pattern as usize]);
            }
        }
        let (sp, dp) = (view.packet.src_port, view.packet.dst_port);
        if sp != 0 || dp != 0 {
            for port in [sp, dp] {
                if let Some(ids) = self.by_port.get(&port) {
                    out.extend(ids);
                }
            }
        } else {
            // No ports to narrow by (ICMP, ARP): every port monitor decides.
            out.extend(&self.port_indexed);
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Python `evaluate_packet`: hits in catalog (priority, name) order.
    pub fn evaluate(&self, view: &PacketView) -> Vec<Hit> {
        self.candidates(view)
            .into_iter()
            .map(|i| &self.monitors[i as usize])
            // Generated literals inside an HTTP response match page bodies.
            .filter(|m| !(view.response && m.generated_signal))
            // Stateful monitors are the anomaly engine's.
            .filter(|m| !m.stateful)
            .filter(|m| m.matcher.matches(view))
            .map(|m| m.hit(String::new()))
            .collect()
    }
}

// --------------------------------------------------------------- detector

/// How often the catalog stamp is checked (Python `MONITOR_CACHE_TTL`).
const CATALOG_TTL: Duration = Duration::from_secs(5);
/// How long compiled rulesets are reused (Python `_get_rulesets`).
const RULESET_TTL: Duration = Duration::from_secs(2);

struct CatalogSlot {
    checked: Instant,
    stamp: Stamp,
    catalog: Arc<Catalog>,
}

/// What detection said about one packet.
#[derive(Default)]
pub struct Verdict {
    /// Ruleset matches (Python `rule_hits`), stored with the packet.
    pub rule_hits: Vec<Json>,
    /// Monitor and anomaly hits: any makes the packet an alert.
    pub hits: Vec<Hit>,
}

impl Verdict {
    pub fn is_alert(&self) -> bool {
        !self.hits.is_empty()
    }
}

/// Python `_filter_monitor_hits`: below the minimum severity, or generated
/// info/low signals when those are suppressed, a hit is dropped.
pub fn filter_hits(hits: Vec<Hit>, config: &MonitorConfig) -> Vec<Hit> {
    let min = severity_rank(&config.min_severity);
    hits.into_iter()
        .filter(|h| {
            let severity = h.severity.trim().to_lowercase();
            let severity = if severity.is_empty() {
                "info".to_string()
            } else {
                severity
            };
            if severity_rank(&severity) < min {
                return false;
            }
            !(config.suppress_generated_info
                && h.monitor_id.trim().starts_with(GENERATED_SIGNAL_PREFIX)
                && matches!(severity.as_str(), "info" | "low"))
        })
        .collect()
}

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The sniffer's detection stage: the compiled catalog (rebuilt when its
/// stamp changes, in the background once a first one exists), the
/// rulesets and the anomaly engine.
pub struct Detector {
    store: Store,
    catalog: Arc<Mutex<Option<CatalogSlot>>>,
    loading: Arc<AtomicBool>,
    rules: Mutex<Option<(Instant, Arc<Vec<CompiledRule>>)>>,
    anomaly: AnomalyEngine,
}

fn load_slot(store: &Store, stamp: Stamp) -> CatalogSlot {
    let started = Instant::now();
    let catalog = Catalog::load(store).unwrap_or_else(|err| {
        eprintln!("[sniff4hound] no se pudo cargar el catálogo de monitores: {err}");
        Catalog::default()
    });
    eprintln!(
        "[sniff4hound] catálogo de monitores: {} activos, compilado en {} ms",
        catalog.monitors.len(),
        started.elapsed().as_millis()
    );
    CatalogSlot {
        checked: Instant::now(),
        stamp,
        catalog: Arc::new(catalog),
    }
}

impl Detector {
    pub fn new(store: Store) -> Detector {
        Detector {
            store,
            catalog: Arc::new(Mutex::new(None)),
            loading: Arc::new(AtomicBool::new(false)),
            rules: Mutex::new(None),
            anomaly: AnomalyEngine::new(AnomalySettings::from_env()),
        }
    }

    /// How many times anomaly state was dropped to stay bounded.
    pub fn anomaly_resets(&self) -> u64 {
        self.anomaly.resets()
    }

    /// The current catalog. The first one is compiled here; later changes
    /// are compiled on a thread while packets keep using the old one.
    pub fn catalog(&self) -> Arc<Catalog> {
        let mut slot = guard(&self.catalog);
        if let Some(current) = slot.as_mut() {
            if current.checked.elapsed() < CATALOG_TTL {
                return Arc::clone(&current.catalog);
            }
            current.checked = Instant::now();
            let stamp = catalog_stamp(&self.store).unwrap_or_else(|_| current.stamp.clone());
            if stamp != current.stamp && !self.loading.swap(true, Ordering::SeqCst) {
                let (store, target, loading) = (
                    self.store.clone(),
                    Arc::clone(&self.catalog),
                    Arc::clone(&self.loading),
                );
                let spawned = std::thread::Builder::new()
                    .name("monitor-catalog".into())
                    .spawn(move || {
                        let fresh = load_slot(&store, stamp);
                        *guard(&target) = Some(fresh);
                        loading.store(false, Ordering::SeqCst);
                    });
                if spawned.is_err() {
                    self.loading.store(false, Ordering::SeqCst);
                }
            }
            return Arc::clone(&current.catalog);
        }
        let stamp = catalog_stamp(&self.store).unwrap_or_default();
        let fresh = load_slot(&self.store, stamp);
        let catalog = Arc::clone(&fresh.catalog);
        *slot = Some(fresh);
        catalog
    }

    fn rulesets(&self) -> Arc<Vec<CompiledRule>> {
        let mut cached = guard(&self.rules);
        match cached.as_ref() {
            Some((at, rules)) if at.elapsed() < RULESET_TTL => Arc::clone(rules),
            _ => {
                let rules = Arc::new(monitors::compiled_rulesets(&self.store).unwrap_or_default());
                *cached = Some((Instant::now(), Arc::clone(&rules)));
                rules
            }
        }
    }

    /// Python `_store_packet` from rulesets to `is_alert`: catalog hits
    /// only with the filter on, and anomaly hits always.
    pub fn inspect(&self, view: &PacketView, config: &MonitorConfig) -> Verdict {
        let rule_hits = classify_packet(view, &self.rulesets());
        let catalog = self.catalog();
        let mut hits = if config.filter_enabled {
            filter_hits(catalog.evaluate(view), config)
        } else {
            Vec::new()
        };
        hits.extend(self.anomaly.evaluate(view, &catalog));
        Verdict { rule_hits, hits }
    }
}

// ------------------------------------------------------------ describe_match

fn row_text(row: &Json, key: &str) -> String {
    row.get(key).map(py_str).unwrap_or_default()
}

/// The span of a match of `pattern` in `text`: the earliest-ending one,
/// then grown while it still matches, as a stand-in for Python's
/// `re.search(...).group(0)` (wsbuilder's regex reports no positions).
fn matched_span(pattern: &Pattern, text: &str) -> Option<String> {
    match pattern {
        Pattern::Never => None,
        Pattern::Literal(needle) => pattern.is_match(text).then(|| needle.clone()),
        Pattern::Regex(re) => {
            if !re.is_match(text) {
                return None;
            }
            let bounds: Vec<usize> = text
                .char_indices()
                .map(|(i, _)| i)
                .chain(std::iter::once(text.len()))
                .collect();
            // Earliest end E: the shortest prefix that contains a match.
            let (mut lo, mut hi) = (0usize, bounds.len() - 1);
            while lo < hi {
                let mid = (lo + hi) / 2;
                if re.is_match(&text[..bounds[mid]]) {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
            let end = lo;
            let start = (end.saturating_sub(512)..=end)
                .rev()
                .find(|&s| re.is_full_match(&text[bounds[s]..bounds[end]]))?;
            let longest = (end..bounds.len().min(end + 120))
                .rev()
                .find(|&e| re.is_full_match(&text[bounds[start]..bounds[e]]))
                .unwrap_or(end);
            Some(text[bounds[start]..bounds[longest]].to_string())
        }
    }
}

/// Python `describe_match`: the value that made a stored packet match.
pub fn describe_match(m: &Json, row: &Json) -> String {
    let list = |key: &str| -> Vec<String> {
        m.get(key)
            .and_then(Json::as_array)
            .map(|a| {
                a.iter()
                    .map(py_str)
                    .filter(|s| !s.trim().is_empty())
                    .collect()
            })
            .unwrap_or_default()
    };
    let ints = |key: &str| -> Vec<i64> {
        m.get(key)
            .and_then(Json::as_array)
            .map(|a| {
                a.iter()
                    .map(|v| safe_int(Some(v), 0))
                    .filter(|n| *n != 0)
                    .collect()
            })
            .unwrap_or_default()
    };
    let text = || {
        build_packet_text_parts(&[
            &row_text(row, "summary"),
            &row_text(row, "payload_text"),
            &row_text(row, "domain"),
            &row_text(row, "http_host"),
            &row_text(row, "http_path"),
            &row_text(row, "http_method"),
        ])
    };
    let domain = row_text(row, "domain").trim().to_string();
    let domain_source = row_text(row, "domain_source").trim().to_string();
    let regexes = list("payload_regex");
    if !regexes.is_empty() {
        let packet_text = text();
        for pattern in &regexes {
            if let Some(found) = matched_span(&crate::rules::compiled(pattern), &packet_text) {
                let value = found.trim();
                if !value.is_empty() {
                    return value.chars().take(120).collect();
                }
            }
        }
        if !domain.is_empty() {
            return domain;
        }
    }
    if !domain.is_empty() && !domain_source.is_empty() {
        return domain;
    }
    let http_path = row_text(row, "http_path").trim().to_string();
    let needles = list("payload_contains");
    if !http_path.is_empty() && !needles.is_empty() {
        return http_path;
    }
    if !needles.is_empty() {
        let packet_text = text();
        if let Some(n) = needles
            .iter()
            .find(|n| packet_text.contains(&n.to_lowercase()))
        {
            return n.trim().to_string();
        }
    }
    if let Some(prefix) = list("payload_prefix_hex").first() {
        return format!("payload starts 0x{prefix}");
    }
    let port = |key: &str| safe_int(row.get(key), 0);
    let ports = ints("ports");
    if !ports.is_empty() {
        if ports.contains(&port("dst_port")) {
            return format!("port {}", port("dst_port"));
        }
        if ports.contains(&port("src_port")) {
            return format!("port {}", port("src_port"));
        }
    }
    if !ints("eth_types").is_empty() {
        return format!("eth 0x{:04x}", port("eth_type"));
    }
    if !list("protocols").is_empty() {
        return normalize_protocol_name(row.get("proto").unwrap_or(&Json::Null));
    }
    if safe_int(m.get("min_length"), 0) != 0 {
        return format!("length {}B", port("length"));
    }
    if m.get("min_payload_text_length").is_some_and(Json::truthy) {
        let payload = row_text(row, "payload_text");
        let payload = payload.trim();
        if !payload.is_empty() {
            return payload.chars().take(120).collect();
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::tests::{tcp_frame, udp_frame};
    use crate::decode::{Decoder, LinkType, Packet};
    use crate::rules::normalize_match;

    fn parse(frame: &[u8]) -> Packet {
        Decoder::new(Default::default())
            .parse(frame, LinkType::Ethernet, "eth0", "t")
            .unwrap()
    }

    fn monitor(id: &str, m: &str, stateful: bool) -> CompiledMonitor {
        CompiledMonitor {
            id: id.into(),
            name: format!("{id} name"),
            stateful,
            generated_signal: id.starts_with(GENERATED_SIGNAL_PREFIX),
            tag: String::new(),
            label: String::new(),
            severity: "high".into(),
            matcher: Matcher::compile(&normalize_match(&Json::parse(m).unwrap()).unwrap()),
        }
    }

    #[test]
    fn index_finds_the_same_hits_as_a_full_scan() {
        let catalog = Catalog::new(vec![
            monitor("lit", r#"{"payload_contains": ["/ETC/passwd"]}"#, false),
            monitor("port", r#"{"ports": [8080]}"#, false),
            monitor("other-port", r#"{"ports": [9999]}"#, false),
            monitor("regex", r#"{"payload_regex": ["get\\s+/etc"]}"#, false),
            monitor(
                "state",
                r#"{"ports": [8080], "count_threshold": 2, "window_seconds": 5}"#,
                true,
            ),
            monitor(
                "builtin-signal-x",
                r#"{"payload_contains": ["<script"]}"#,
                false,
            ),
        ]);
        let request = parse(&tcp_frame(
            51000,
            8080,
            0x18,
            b"GET /etc/passwd HTTP/1.1\r\n\r\n",
        ));
        let view = PacketView::new(&request);
        let ids: Vec<String> = catalog
            .evaluate(&view)
            .into_iter()
            .map(|h| h.monitor_id)
            .collect();
        let full: Vec<String> = catalog
            .monitors
            .iter()
            .filter(|m| !m.stateful && m.matcher.matches(&view))
            .map(|m| m.id.clone())
            .collect();
        assert_eq!(ids, vec!["lit", "port", "regex"]);
        assert_eq!(ids, full);
        let response = parse(&tcp_frame(
            80,
            51000,
            0x18,
            b"HTTP/1.1 200 OK\r\n\r\n<script>",
        ));
        assert!(
            catalog.evaluate(&PacketView::new(&response)).is_empty(),
            "signals skip responses"
        );
        let hit = &catalog.evaluate(&view)[0];
        assert_eq!(
            (hit.tag.as_str(), hit.label.as_str(), hit.severity.as_str()),
            ("lit", "lit name", "high")
        );
        let dns = parse(&udp_frame(
            40000,
            53,
            &crate::decode::tests::dns_query("x.example"),
        ));
        assert!(catalog.evaluate(&PacketView::new(&dns)).is_empty());
    }

    #[test]
    fn describes_the_matching_value() {
        let row = Json::parse(
            r#"{"summary": "", "payload_text": "POST /login password=hunter2&x=1", "domain": "",
                "http_path": "/login", "http_method": "POST", "dst_port": 80, "src_port": 5000,
                "proto": "HTTP", "eth_type": 2048, "length": 99}"#,
        )
        .unwrap();
        let d = |m: &str| describe_match(&Json::parse(m).unwrap(), &row);
        assert_eq!(d(r#"{"payload_regex": ["pass(word)?\\s*="]}"#), "password=");
        assert_eq!(d(r#"{"payload_regex": ["\\d+"]}"#), "2");
        assert_eq!(d(r#"{"payload_contains": ["hunter"]}"#), "/login");
        assert_eq!(d(r#"{"ports": [80]}"#), "port 80");
        assert_eq!(d(r#"{"eth_types": [2048]}"#), "eth 0x0800");
        assert_eq!(d(r#"{"protocols": ["http"]}"#), "http");
        assert_eq!(d(r#"{"min_length": 10}"#), "length 99B");
        assert_eq!(
            d(r#"{"payload_prefix_hex": ["16"]}"#),
            "payload starts 0x16"
        );
    }
}
