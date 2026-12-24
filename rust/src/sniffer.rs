//! The sniffer engine, ported from the Python `Sniffer`: one capture
//! thread per interface feeds a bounded packet cache, and a few processing
//! jobs take packets off it, filter them and persist the ones that matter.
//!
//! Every packet that is not muted goes through detection (rulesets, the
//! monitor catalog and the anomaly detectors, see `detect`). With
//! `persist_mode=alerts` (the default) alerts and muted packets are stored,
//! as in Python; `persist_mode=all` stores every packet. Only alerts keep
//! their raw bytes, and only with raw retention on.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use wsbuilder::regex::Regex;
use wsbuilder::sqlite::Value;
use wsbuilder::{obj, Json};

use crate::capture::{CaptureSocket, Options as CaptureOptions};
use crate::decode::{frame_endpoints, Decoder, LinkType, Packet};
use crate::detect::{Detector, Verdict};
use crate::error::py_str;
use crate::history::HistoryRecorder;
use crate::monitors::{self, MonitorConfig};
use crate::netutil::{self, Network};
use crate::packets::{self, Pending};
use crate::realtime::Hub;
use crate::rules::PacketView;
use crate::store::{self, utc_now, Store};

const BATCH_MAX: usize = 64;
const FILTER_TTL: Duration = Duration::from_secs(5);
const STATS_MIN_INTERVAL: Duration = Duration::from_secs(1);
const REOPEN_BACKOFF_STEP: Duration = Duration::from_millis(500);
const REOPEN_BACKOFF_MAX: Duration = Duration::from_secs(5);
const LINK_LAYER_PROTOCOLS: &[&str] = &[
    "arp", "rarp", "stp", "llc", "llc-snap", "lldp", "cdp", "eapol", "loop", "wol",
];

fn env_int(name: &str, default: i64) -> i64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

fn env_float(name: &str, default: f64) -> f64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .unwrap_or(default)
}

pub fn env_bool(name: &str, default: bool) -> bool {
    match std::env::var(name) {
        Ok(v) => match v.trim().to_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => default,
        },
        Err(_) => default,
    }
}

/// Capture settings (the Python `SNIFF4HOUND_*` capture variables).
#[derive(Clone)]
pub struct SnifferOptions {
    /// `SNIFF4HOUND_CAPTURE_INTERFACES`: the only interfaces offered.
    pub allowed_interfaces: Vec<String>,
    /// The console's own port: its traffic is never captured.
    pub dashboard_port: u16,
    pub capture: CaptureOptions,
    pub socket_error_limit: u32,
    pub reopen_attempts: u32,
}

impl SnifferOptions {
    pub fn from_env(dashboard_port: u16) -> SnifferOptions {
        let allowed = std::env::var("SNIFF4HOUND_CAPTURE_INTERFACES").unwrap_or_default();
        let mut allowed_interfaces: Vec<String> = Vec::new();
        for name in allowed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if !allowed_interfaces.iter().any(|n| n == name) {
                allowed_interfaces.push(name.to_string());
            }
        }
        SnifferOptions {
            allowed_interfaces,
            dashboard_port,
            capture: CaptureOptions {
                buffer_bytes: env_int("SNIFF4HOUND_CAPTURE_BUFFER_BYTES", 524_288)
                    .clamp(65_536, 64 << 20) as usize,
                poll_timeout: Duration::from_secs_f64(
                    env_float("SNIFF4HOUND_POLL_TIMEOUT", 0.5).clamp(0.05, 5.0),
                ),
                promiscuous: env_bool("SNIFF4HOUND_PROMISCUOUS", true),
            },
            socket_error_limit: env_int("SNIFF4HOUND_CAPTURE_SOCKET_ERROR_LIMIT", 5).max(1) as u32,
            reopen_attempts: env_int("SNIFF4HOUND_CAPTURE_REOPEN_ATTEMPTS", 24).max(1) as u32,
        }
    }
}

// ---------------------------------------------------------- packet cache

struct CacheInner {
    items: VecDeque<Packet>,
    limit: usize,
    closed: bool,
    accepted: i64,
    dropped: i64,
    peak: i64,
}

/// Bounded FIFO between capture and processing: when full, the oldest
/// waiting packet is dropped (and counted), so the newest traffic survives.
pub struct PacketCache {
    inner: Mutex<CacheInner>,
    ready: Condvar,
}

impl PacketCache {
    pub fn new(limit: usize) -> PacketCache {
        PacketCache {
            inner: Mutex::new(CacheInner {
                items: VecDeque::new(),
                limit: limit.max(1),
                closed: false,
                accepted: 0,
                dropped: 0,
                peak: 0,
            }),
            ready: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, CacheInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn put(&self, packet: Packet) -> bool {
        let mut c = self.lock();
        if c.closed {
            return false;
        }
        while c.items.len() >= c.limit {
            c.items.pop_front();
            c.dropped += 1;
        }
        c.items.push_back(packet);
        c.accepted += 1;
        c.peak = c.peak.max(c.items.len() as i64);
        self.ready.notify_one();
        true
    }

    /// The oldest packet plus up to `max - 1` more; empty after `timeout`.
    pub fn take(&self, max: usize, timeout: Duration) -> Vec<Packet> {
        let mut c = self.lock();
        if c.items.is_empty() && !c.closed {
            c = self
                .ready
                .wait_timeout(c, timeout)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        let n = c.items.len().min(max);
        c.items.drain(..n).collect()
    }

    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }

    pub fn close(&self) {
        let mut c = self.lock();
        c.closed = true;
        c.items.clear();
        self.ready.notify_all();
    }

    fn reset_counters(&self) {
        let mut c = self.lock();
        c.accepted = 0;
        c.dropped = 0;
        c.peak = c.items.len() as i64;
    }

    fn stats(&self) -> (i64, i64, i64, i64, i64) {
        let c = self.lock();
        (
            c.limit as i64,
            c.items.len() as i64,
            c.accepted,
            c.dropped,
            c.peak,
        )
    }
}

// --------------------------------------------------------------- filters

enum Matcher {
    Exact(String),
    Regex(Regex),
}

struct WhitelistEntry {
    category: String,
    matcher: Matcher,
}

#[derive(Default)]
struct Exclusions {
    ip_types: Vec<String>,
    networks: Vec<Network>,
    protocols: Vec<String>,
    ports: Vec<i64>,
}

/// Operator settings that decide a packet's fate, reread every few seconds.
struct Filters {
    loaded: Instant,
    whitelist: Vec<WhitelistEntry>,
    scopes: Vec<String>,
    exclusions: Exclusions,
    monitor: MonitorConfig,
    raw_retention: bool,
}

fn strings(value: Option<&Json>) -> Vec<String> {
    value
        .and_then(Json::as_array)
        .map(|items| items.iter().map(py_str).collect())
        .unwrap_or_default()
}

impl Filters {
    fn load(store: &Store) -> Filters {
        let mut whitelist = Vec::new();
        let rows = store
            .db()
            .fetchall(
                "SELECT category, match_type, value FROM whitelist_entries WHERE enabled = 1",
                &[],
            )
            .unwrap_or_default();
        for row in rows {
            let text = |k: &str| {
                row.get(k)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string()
            };
            let (category, value) = (text("category").to_lowercase(), text("value"));
            if category.is_empty() || value.is_empty() {
                continue;
            }
            let matcher = if text("match_type").to_lowercase() == "regex" {
                let compiled = if matches!(category.as_str(), "ip" | "port") {
                    Regex::new(&value)
                } else {
                    Regex::case_insensitive(&value)
                };
                match compiled {
                    Ok(regex) => Matcher::Regex(regex),
                    Err(_) => continue,
                }
            } else {
                Matcher::Exact(value)
            };
            whitelist.push(WhitelistEntry { category, matcher });
        }
        let scopes = store::detection_exclude_scopes(store).unwrap_or_default();
        let filters = crate::settings::exclusion_filters(store).unwrap_or_else(|_| Json::object());
        let exclusions = Exclusions {
            ip_types: strings(filters.get("ip_types")),
            networks: strings(filters.get("cidrs"))
                .iter()
                .filter_map(|c| Network::parse(c))
                .collect(),
            protocols: strings(filters.get("protocols")),
            ports: filters
                .get("ports")
                .and_then(Json::as_array)
                .map(|p| p.iter().filter_map(Json::as_i64).collect())
                .unwrap_or_default(),
        };
        Filters {
            loaded: Instant::now(),
            whitelist,
            scopes,
            exclusions,
            monitor: monitors::monitor_config(store).unwrap_or(MonitorConfig {
                filter_enabled: true,
                min_severity: "info".into(),
                suppress_generated_info: true,
            }),
            raw_retention: monitors::raw_retention_enabled(store).unwrap_or(false),
        }
    }

    fn whitelisted(&self, p: &Packet) -> bool {
        let mut text: Option<String> = None;
        self.whitelist
            .iter()
            .any(|entry| match (entry.category.as_str(), &entry.matcher) {
                ("ip", Matcher::Exact(v)) => {
                    let v = v.to_lowercase();
                    p.src_ip.to_lowercase() == v || p.dst_ip.to_lowercase() == v
                }
                ("ip", Matcher::Regex(r)) => r.is_match(&p.src_ip) || r.is_match(&p.dst_ip),
                ("port", Matcher::Exact(v)) => {
                    p.src_port.to_string() == *v || p.dst_port.to_string() == *v
                }
                ("port", Matcher::Regex(r)) => {
                    r.is_match(&p.src_port.to_string()) || r.is_match(&p.dst_port.to_string())
                }
                ("protocol", Matcher::Exact(v)) => {
                    let v = v.to_lowercase();
                    p.proto.to_lowercase() == v || p.transport.to_lowercase() == v
                }
                ("protocol", Matcher::Regex(r)) => {
                    r.is_match(&p.proto.to_lowercase())
                        || (!p.transport.is_empty() && r.is_match(&p.transport))
                }
                ("domain" | "path", matcher) => {
                    let text = text.get_or_insert_with(|| p.packet_text());
                    match matcher {
                        Matcher::Exact(v) => literal_in(text, &v.to_lowercase()),
                        Matcher::Regex(r) => r.is_match(text),
                    }
                }
                _ => false,
            })
    }

    /// Both ends inside a muted IP scope (Python `_detection_muted`);
    /// link-layer protocols are never muted by an IP scope.
    fn scope_muted(&self, p: &Packet) -> bool {
        if self.scopes.is_empty() {
            return false;
        }
        let proto = p.proto.to_lowercase();
        if LINK_LAYER_PROTOCOLS.contains(&proto.as_str()) || proto.starts_with("llc-") {
            return false;
        }
        let (src, dst) = (
            netutil::detection_scope(&p.src_ip),
            netutil::detection_scope(&p.dst_ip),
        );
        if src == "unknown" || dst == "unknown" {
            return false;
        }
        self.scopes.iter().any(|s| s == src) && self.scopes.iter().any(|s| s == dst)
    }

    /// Python `packet_matches_exclusion_filter`.
    fn excluded(&self, p: &Packet) -> bool {
        let e = &self.exclusions;
        if !e.protocols.is_empty() {
            let proto = if p.proto.trim().is_empty() {
                "unknown".to_string()
            } else {
                p.proto.to_lowercase()
            };
            if e.protocols.contains(&proto)
                || (!p.transport.is_empty() && e.protocols.contains(&p.transport.to_lowercase()))
            {
                return true;
            }
        }
        if !e.ports.is_empty() && (e.ports.contains(&p.src_port) || e.ports.contains(&p.dst_port)) {
            return true;
        }
        if e.ip_types.is_empty() && e.networks.is_empty() {
            return false;
        }
        [&p.src_ip, &p.dst_ip]
            .iter()
            .filter(|ip| !ip.is_empty())
            .any(|ip| {
                let kind = netutil::exclusion_ip_type(ip);
                if e.ip_types.iter().any(|t| t == kind) {
                    return true;
                }
                ip.parse::<IpAddr>()
                    .is_ok_and(|addr| e.networks.iter().any(|n| n.contains(addr)))
            })
    }
}

/// `needle` in `text` not touching another host/path character on either
/// side (Python `literal_packet_text_pattern`, without lookaround).
pub fn literal_in(text: &str, needle: &str) -> bool {
    let needle = needle.trim();
    if needle.is_empty() {
        return false;
    }
    let token = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-');
    let bytes = text.as_bytes();
    text.match_indices(needle).any(|(i, m)| {
        let before = i.checked_sub(1).map(|j| bytes[j]);
        let after = bytes.get(i + m.len()).copied();
        !before.is_some_and(token) && !after.is_some_and(token)
    })
}

// ----------------------------------------------------------------- state

#[derive(Default)]
struct CaptureState {
    running: bool,
    interfaces: Vec<String>,
    errors: BTreeMap<String, String>,
    startup_errors: BTreeMap<String, String>,
    ready: BTreeMap<String, u64>,
    packets_seen: i64,
    packets_total_bytes: i64,
    packets_stored: i64,
    evaluated: i64,
    alerts: i64,
    clean: i64,
    muted: i64,
    whitelisted: i64,
    unparseable: i64,
    unparseable_by_interface: BTreeMap<String, i64>,
    last_unparseable_at: String,
    started_at: String,
    last_packet_at: String,
}

#[derive(Default)]
struct PipelineCounters {
    processed: i64,
    persisted: i64,
    errors: i64,
    write_errors: i64,
    since: String,
}

struct Run {
    stop: Arc<AtomicBool>,
    capture: Vec<JoinHandle<()>>,
    jobs: Vec<JoinHandle<()>>,
    session_id: i64,
}

pub struct Sniffer {
    store: Store,
    hub: Arc<Hub>,
    /// DNS and ARP history, fed every packet before detection looks at it.
    history: Arc<HistoryRecorder>,
    decoder: Decoder,
    options: SnifferOptions,
    state: Mutex<CaptureState>,
    selected: Mutex<Vec<String>>,
    run: Mutex<Option<Run>>,
    generation: AtomicUsize,
    cache: Mutex<Option<Arc<PacketCache>>>,
    jobs: AtomicUsize,
    alive: Mutex<Option<Arc<AtomicUsize>>>,
    session_id: Mutex<i64>,
    persist_all: AtomicBool,
    pipeline: Mutex<PipelineCounters>,
    filters: Mutex<Option<Arc<Filters>>>,
    detector: Detector,
    last_stats: Mutex<Option<Instant>>,
    /// Frames of the console's own connections, never decoded.
    own_skipped: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn map_json<V: Clone + Into<Json>>(map: &BTreeMap<String, V>) -> Json {
    let mut out = Json::object();
    for (k, v) in map {
        out.set(k, v.clone());
    }
    out
}

fn list_json(items: &[String]) -> Json {
    Json::Array(items.iter().map(|s| Json::from(s.as_str())).collect())
}

/// Sleeps `total`, returning early (true) when `stop` is set.
fn sleep_unless(stop: &AtomicBool, total: Duration) -> bool {
    let deadline = Instant::now() + total;
    while Instant::now() < deadline {
        if stop.load(Ordering::SeqCst) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50).min(deadline - Instant::now()));
    }
    stop.load(Ordering::SeqCst)
}

impl Sniffer {
    pub fn new(store: Store, hub: Arc<Hub>, options: SnifferOptions) -> Sniffer {
        Sniffer {
            history: Arc::new(HistoryRecorder::new(store.clone())),
            detector: Detector::new(store.clone()),
            store,
            hub,
            decoder: Decoder::new(netutil::local_addresses()),
            options,
            state: Mutex::new(CaptureState::default()),
            selected: Mutex::new(Vec::new()),
            run: Mutex::new(None),
            generation: AtomicUsize::new(0),
            cache: Mutex::new(None),
            jobs: AtomicUsize::new(0),
            alive: Mutex::new(None),
            session_id: Mutex::new(0),
            persist_all: AtomicBool::new(false),
            pipeline: Mutex::new(PipelineCounters::default()),
            filters: Mutex::new(None),
            last_stats: Mutex::new(None),
            own_skipped: AtomicU64::new(0),
        }
    }

    pub fn history(&self) -> &Arc<HistoryRecorder> {
        &self.history
    }

    pub fn decoder(&self) -> &Decoder {
        &self.decoder
    }

    pub fn available_interfaces(&self) -> Vec<String> {
        if self.options.allowed_interfaces.is_empty() {
            netutil::interfaces()
        } else {
            self.options.allowed_interfaces.clone()
        }
    }

    pub fn selected_interfaces(&self) -> Vec<String> {
        lock(&self.selected).clone()
    }

    fn capture_interfaces(&self) -> Vec<String> {
        let selected = self.selected_interfaces();
        if selected.is_empty() {
            self.available_interfaces()
        } else {
            selected
        }
    }

    /// Python `set_interfaces`: every name must be an available interface.
    pub fn set_interfaces(&self, names: &[String]) -> Result<(), String> {
        let available = self.available_interfaces();
        let mut normalized: Vec<String> = Vec::new();
        for name in names.iter().map(|n| n.trim()).filter(|n| !n.is_empty()) {
            if normalized.iter().any(|n| n == name) {
                continue;
            }
            if !available.iter().any(|a| a == name) {
                return Err(format!("Unknown interface: {name}"));
            }
            normalized.push(name.to_string());
        }
        *lock(&self.selected) = normalized;
        Ok(())
    }

    pub fn is_running(&self) -> bool {
        lock(&self.state).running
    }

    fn pipeline_snapshot(&self) -> Json {
        let cache = lock(&self.cache).clone();
        let p = lock(&self.pipeline);
        let (limit, depth, accepted, dropped, peak) =
            cache.map(|c| c.stats()).unwrap_or((0, 0, 0, 0, 0));
        let has_cache = lock(&self.cache).is_some();
        obj! {
            "cache_limit" => if has_cache { Json::Int(limit) } else { Json::Null },
            "cache_depth" => depth,
            "cache_accepted" => accepted,
            "cache_dropped" => dropped,
            "cache_peak" => peak,
            "jobs" => self.jobs.load(Ordering::SeqCst),
            "processed" => p.processed,
            "persisted" => p.persisted,
            "skipped" => (p.processed - p.persisted).max(0),
            "errors" => p.errors,
            "write_errors" => p.write_errors,
            "persist_mode" => if self.persist_all.load(Ordering::SeqCst) { "all" } else { "alerts" },
            "since" => p.since.as_str(),
        }
    }

    fn detection_metrics(s: &CaptureState) -> Json {
        obj! {
            "evaluated" => s.evaluated,
            "alerts" => s.alerts,
            "clean" => s.clean,
            "muted" => s.muted,
            "whitelisted" => s.whitelisted,
        }
    }

    /// Python `Sniffer.snapshot()`.
    pub fn snapshot(&self) -> Json {
        let selected = self.selected_interfaces();
        let available = self.available_interfaces();
        let active = lock(&self.alive)
            .as_ref()
            .map_or(0, |a| a.load(Ordering::SeqCst));
        let pipeline = self.pipeline_snapshot();
        let s = lock(&self.state);
        let capture_state = if s.running && active > 0 {
            "running"
        } else if !s.errors.is_empty() {
            "blocked"
        } else {
            "idle"
        };
        let ready: Vec<String> = s.ready.keys().cloned().collect();
        obj! {
            "running" => s.running,
            "capture_state" => capture_state,
            "interfaces" => list_json(&s.interfaces),
            "available_interfaces" => list_json(&available),
            "selected_interfaces" => list_json(&selected),
            "selected_interface" => if selected.len() == 1 { selected[0].clone() } else { String::new() },
            "errors" => map_json(&s.errors),
            "packets_seen" => s.packets_seen,
            "packets_total_bytes" => s.packets_total_bytes,
            "packets_stored" => s.packets_stored,
            "detection_metrics" => Self::detection_metrics(&s),
            "packets_unparseable" => s.unparseable,
            "own_traffic_skipped" => self.own_skipped.load(Ordering::Relaxed),
            "unparseable_by_interface" => map_json(&s.unparseable_by_interface),
            "last_unparseable_at" => s.last_unparseable_at.as_str(),
            "started_at" => s.started_at.as_str(),
            "last_packet_at" => s.last_packet_at.as_str(),
            "active_threads" => active,
            "ready_interfaces" => list_json(&ready),
            "startup_errors" => map_json(&s.startup_errors),
            "packet_pipeline" => pipeline,
        }
    }

    fn stats_event(&self) -> Json {
        let s = lock(&self.state);
        obj! {
            "type" => "stats_update",
            "stats" => obj! {
                "packets_seen" => s.packets_seen,
                "packets_total_bytes" => s.packets_total_bytes,
                "packets_stored" => s.packets_stored,
                "detection_metrics" => Self::detection_metrics(&s),
                "packets_unparseable" => s.unparseable,
                "unparseable_by_interface" => map_json(&s.unparseable_by_interface),
            },
            "generated_at" => utc_now(),
        }
    }

    fn broadcast_stats_throttled(&self) {
        {
            let mut last = lock(&self.last_stats);
            if last.is_some_and(|t| t.elapsed() < STATS_MIN_INTERVAL) {
                return;
            }
            *last = Some(Instant::now());
        }
        let event = self.stats_event();
        self.hub.broadcast(&event);
    }

    fn reset_pipeline_locked(&self) {
        *lock(&self.pipeline) = PipelineCounters {
            since: utc_now(),
            ..PipelineCounters::default()
        };
        if let Some(cache) = lock(&self.cache).as_ref() {
            cache.reset_counters();
        }
    }

    /// Zeroes the pipeline counters (`POST /api/pipeline/reset`).
    pub fn reset_pipeline_counters(&self) -> Json {
        self.reset_pipeline_locked();
        self.pipeline_snapshot()
    }

    /// Starts capture on the selected (or every) interface.
    pub fn start(self: &Arc<Self>) -> Json {
        let mut run = lock(&self.run);
        if self.is_running() {
            drop(run);
            return self.snapshot();
        }
        if let Some(old) = run.take() {
            self.teardown(old);
        }
        let interfaces = self.capture_interfaces();
        {
            let mut s = lock(&self.state);
            *s = CaptureState {
                running: true,
                interfaces: interfaces.clone(),
                started_at: utc_now(),
                ..CaptureState::default()
            };
        }
        let config =
            crate::settings::pipeline_config(&self.store).unwrap_or_else(|_| Json::object());
        let cache_limit = config
            .get("cache_limit")
            .and_then(Json::as_i64)
            .unwrap_or(20_000) as usize;
        let jobs = config
            .get("jobs")
            .and_then(Json::as_i64)
            .unwrap_or(2)
            .clamp(1, 16) as usize;
        self.persist_all.store(
            config.get("persist_mode").and_then(Json::as_str) == Some("all"),
            Ordering::SeqCst,
        );
        let cache = Arc::new(PacketCache::new(cache_limit));
        *lock(&self.cache) = Some(Arc::clone(&cache));
        self.reset_pipeline_locked();
        *lock(&self.filters) = None;
        let session_id = packets::open_session(&self.store, &interfaces.join(",")).unwrap_or(0);
        *lock(&self.session_id) = session_id;
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) as u64 + 1;
        let stop = Arc::new(AtomicBool::new(false));
        let alive = Arc::new(AtomicUsize::new(interfaces.len()));
        *lock(&self.alive) = Some(Arc::clone(&alive));
        self.jobs.store(jobs, Ordering::SeqCst);
        let job_handles = (0..jobs)
            .map(|i| {
                let me = Arc::clone(self);
                let cache = Arc::clone(&cache);
                std::thread::Builder::new()
                    .name(format!("s4h-pipeline-{i}"))
                    .spawn(move || me.pipeline_worker(&cache))
                    .expect("spawn pipeline job")
            })
            .collect();
        let capture_handles = interfaces
            .iter()
            .map(|iface| {
                let me = Arc::clone(self);
                let (iface, stop, alive, cache) = (
                    iface.clone(),
                    Arc::clone(&stop),
                    Arc::clone(&alive),
                    Arc::clone(&cache),
                );
                std::thread::Builder::new()
                    .name(format!("s4h-capture-{iface}"))
                    .spawn(move || me.capture_worker(&iface, generation, &stop, &alive, &cache))
                    .expect("spawn capture worker")
            })
            .collect();
        *run = Some(Run {
            stop,
            capture: capture_handles,
            jobs: job_handles,
            session_id,
        });
        drop(run);
        self.snapshot()
    }

    fn teardown(&self, run: Run) {
        run.stop.store(true, Ordering::SeqCst);
        for handle in run.capture {
            let _ = handle.join();
        }
        if let Some(cache) = lock(&self.cache).as_ref() {
            cache.close();
        }
        for handle in run.jobs {
            let _ = handle.join();
        }
        self.jobs.store(0, Ordering::SeqCst);
        if run.session_id > 0 {
            let _ = packets::close_session(&self.store, run.session_id);
        }
    }

    pub fn stop(&self) -> Json {
        let mut run = lock(&self.run);
        {
            let mut s = lock(&self.state);
            s.running = false;
            s.ready.clear();
        }
        if let Some(old) = run.take() {
            self.teardown(old);
        }
        drop(run);
        self.history.flush();
        self.snapshot()
    }

    pub fn restart(self: &Arc<Self>) -> Json {
        self.stop();
        self.start()
    }

    fn set_error(&self, interface: &str, message: String) {
        lock(&self.state)
            .errors
            .insert(interface.to_string(), message);
    }

    fn worker_exited(
        &self,
        interface: &str,
        generation: u64,
        stop: &AtomicBool,
        alive: &AtomicUsize,
    ) {
        let remaining = alive.fetch_sub(1, Ordering::SeqCst).saturating_sub(1);
        let mut s = lock(&self.state);
        if s.ready.get(interface) == Some(&generation) {
            s.ready.remove(interface);
        }
        if stop.load(Ordering::SeqCst) || !s.running {
            return;
        }
        if remaining == 0 {
            s.running = false;
            s.errors
                .entry(interface.to_string())
                .or_insert_with(|| "capture worker exited".into());
        }
    }

    fn capture_worker(
        &self,
        interface: &str,
        generation: u64,
        stop: &AtomicBool,
        alive: &AtomicUsize,
        cache: &PacketCache,
    ) {
        let opened = CaptureSocket::open(interface, &self.options.capture);
        let mut socket = match opened {
            Ok((socket, warning)) => {
                if let Some(warning) = warning {
                    self.set_error(interface, warning);
                }
                socket
            }
            Err(err) => {
                let message = err.to_string();
                let mut s = lock(&self.state);
                s.startup_errors
                    .insert(interface.to_string(), message.clone());
                s.errors.insert(interface.to_string(), message);
                drop(s);
                self.worker_exited(interface, generation, stop, alive);
                return;
            }
        };
        lock(&self.state)
            .ready
            .insert(interface.to_string(), generation);
        let link = LinkType::of_interface(interface);
        let mut buf = vec![0u8; self.options.capture.buffer_bytes.max(65_536)];
        let mut consecutive = 0u32;
        'capture: while !stop.load(Ordering::SeqCst) {
            match socket.recv(&mut buf) {
                Ok(None) => consecutive = 0,
                Ok(Some(n)) => {
                    consecutive = 0;
                    self.handle_frame(&buf[..n], link, interface, cache);
                }
                Err(err) => {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    consecutive += 1;
                    self.set_error(interface, err.to_string());
                    if consecutive < self.options.socket_error_limit {
                        sleep_unless(stop, Duration::from_millis(250));
                        continue;
                    }
                    // A dropped link usually comes back: reopen with backoff.
                    let attempts = self.options.reopen_attempts;
                    for attempt in 1..=attempts {
                        self.set_error(
                            interface,
                            format!("link lost, reopening ({attempt}/{attempts}): {err}"),
                        );
                        let wait = (REOPEN_BACKOFF_STEP * attempt).min(REOPEN_BACKOFF_MAX);
                        if sleep_unless(stop, wait) {
                            break 'capture;
                        }
                        if let Ok((fresh, _)) =
                            CaptureSocket::open(interface, &self.options.capture)
                        {
                            socket = fresh;
                            consecutive = 0;
                            continue 'capture;
                        }
                    }
                    self.set_error(
                        interface,
                        format!("socket receive failed repeatedly: {err}"),
                    );
                    break;
                }
            }
        }
        drop(socket);
        self.worker_exited(interface, generation, stop, alive);
    }

    /// The console's own traffic: TCP where the endpoint on the dashboard
    /// port is this host. A remote peer that merely uses that port number
    /// is still captured, so it cannot hide behind it.
    fn is_own_dashboard(&self, tcp: bool, src: (&str, i64), dst: (&str, i64)) -> bool {
        let port = self.options.dashboard_port as i64;
        port != 0
            && tcp
            && ((src.1 == port && self.decoder.is_local(src.0))
                || (dst.1 == port && self.decoder.is_local(dst.0)))
    }

    /// Decodes one frame and queues it; the console's own traffic is
    /// skipped before decoding.
    pub fn handle_frame(&self, data: &[u8], link: LinkType, interface: &str, cache: &PacketCache) {
        if data.is_empty() {
            return;
        }
        if let Some(e) = frame_endpoints(data, link) {
            let src = (e.src.as_str(), e.src_port as i64);
            let dst = (e.dst.as_str(), e.dst_port as i64);
            if self.is_own_dashboard(e.tcp, src, dst) {
                self.own_skipped.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        let now = utc_now();
        let parsed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.decoder.parse(data, link, interface, &now)
        }));
        let packet = match parsed {
            Ok(Some(packet)) => packet,
            Ok(None) => self.unparseable(data, interface, &now, "frame too short to parse"),
            Err(_) => self.unparseable(data, interface, &now, "decoder failure"),
        };
        if self.is_own_dashboard(
            packet.transport == "tcp",
            (&packet.src_ip, packet.src_port),
            (&packet.dst_ip, packet.dst_port),
        ) {
            self.own_skipped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if cache.is_closed() {
            self.process(vec![packet]);
        } else {
            cache.put(packet);
        }
    }

    fn unparseable(&self, data: &[u8], interface: &str, now: &str, reason: &str) -> Packet {
        let name = if interface.trim().is_empty() {
            "unknown"
        } else {
            interface.trim()
        };
        {
            let mut s = lock(&self.state);
            s.unparseable += 1;
            *s.unparseable_by_interface
                .entry(name.to_string())
                .or_insert(0) += 1;
            s.last_unparseable_at = utc_now();
        }
        self.decoder.unparseable(data, interface, now, reason)
    }

    fn pipeline_worker(&self, cache: &PacketCache) {
        loop {
            let batch = cache.take(BATCH_MAX, Duration::from_millis(500));
            if batch.is_empty() {
                if cache.is_closed() {
                    return;
                }
                continue;
            }
            self.process(batch);
        }
    }

    fn filters(&self) -> Arc<Filters> {
        let mut cached = lock(&self.filters);
        match cached.as_ref() {
            Some(f) if f.loaded.elapsed() < FILTER_TTL => Arc::clone(f),
            _ => {
                let fresh = Arc::new(Filters::load(&self.store));
                *cached = Some(Arc::clone(&fresh));
                fresh
            }
        }
    }

    fn touch(&self, packet: &Packet, stored: bool) {
        let mut s = lock(&self.state);
        s.packets_seen += 1;
        s.packets_total_bytes += packet.length.max(packet.payload_len);
        if stored {
            s.packets_stored += 1;
        }
        s.last_packet_at = utc_now();
    }

    /// Filters a batch and stores what should be kept, in one transaction
    /// (Python `_process_batch` + `_store_packet`).
    pub fn process(&self, batch: Vec<Packet>) {
        let filters = self.filters();
        let persist_all = self.persist_all.load(Ordering::SeqCst);
        let mut keep: Vec<Pending> = Vec::new();
        let processed = batch.len() as i64;
        for packet in batch {
            if filters.whitelisted(&packet) {
                lock(&self.state).whitelisted += 1;
                self.touch(&packet, false);
                continue;
            }
            // History is kept for everything that gets this far: before
            // detection, muting, exclusions or the decision to persist.
            self.history.observe(&packet);
            let muted = filters.scope_muted(&packet) || filters.excluded(&packet);
            let verdict = if muted {
                Verdict::default()
            } else {
                self.detector
                    .inspect(&PacketView::new(&packet), &filters.monitor)
            };
            let alert = verdict.is_alert();
            {
                let mut s = lock(&self.state);
                if muted {
                    s.muted += 1;
                } else {
                    s.evaluated += 1;
                }
                if alert {
                    s.alerts += 1;
                } else {
                    s.clean += 1;
                }
            }
            if muted || alert || persist_all {
                let tags = packets::detection_tags(&packet, &verdict.rule_hits, &verdict.hits);
                keep.push(Pending {
                    packet,
                    tags,
                    rule_hits: verdict.rule_hits,
                    raw: alert && filters.raw_retention,
                });
            } else {
                self.touch(&packet, false);
            }
        }
        let (mut persisted, mut write_errors) = (0i64, 0i64);
        if !keep.is_empty() {
            let session_id = *lock(&self.session_id);
            match packets::register_packets(&self.store, session_id, &keep) {
                Ok(outcomes) => {
                    for (Pending { packet, .. }, outcome) in keep.iter().zip(outcomes) {
                        match outcome {
                            Ok(row) => {
                                persisted += 1;
                                self.touch(packet, true);
                                let mut row = row;
                                if let Some(records) = &packet.dns_records {
                                    row.set("dns_records", records.clone());
                                }
                                self.hub.broadcast(&obj! {
                                    "type" => "packet",
                                    "packet" => row,
                                    "persisted" => true,
                                    "generated_at" => utc_now(),
                                });
                                let _ = packets::record_intel(&self.store, packet);
                            }
                            Err(err) => {
                                write_errors += 1;
                                eprintln!("[sniff4hound] no se pudo guardar un paquete: {err}");
                            }
                        }
                    }
                }
                Err(err) => {
                    write_errors += keep.len() as i64;
                    eprintln!(
                        "[sniff4hound] lote de {} paquetes sin guardar: {err}",
                        keep.len()
                    );
                }
            }
        }
        {
            let mut p = lock(&self.pipeline);
            p.processed += processed;
            p.persisted += persisted;
            p.write_errors += write_errors;
        }
        self.broadcast_stats_throttled();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::tests::{dns_query, tcp_frame, tcp_frame_between, udp_frame};

    fn sniffer(store: &Store) -> Arc<Sniffer> {
        let mut options = SnifferOptions::from_env(45678);
        options.allowed_interfaces = vec!["lo".into()];
        Arc::new(Sniffer::new(store.clone(), Arc::new(Hub::new()), options))
    }

    fn packet(s: &Sniffer, frame: &[u8]) -> Packet {
        s.decoder
            .parse(frame, LinkType::Ethernet, "lo", "now")
            .unwrap()
    }

    #[test]
    fn literal_boundaries() {
        assert!(literal_in("get evil.com now", "evil.com"));
        assert!(!literal_in("get notevil.com now", "evil.com"));
        assert!(!literal_in("evil.com.au", "evil.com"));
        assert!(literal_in("get /admin http", "/admin"));
        assert!(!literal_in("x", ""));
    }

    #[test]
    fn alerts_mode_keeps_only_muted_packets() {
        let store = Store::memory();
        let s = sniffer(&store);
        s.process(vec![packet(
            &s,
            &udp_frame(40000, 53, &dns_query("a.example")),
        )]);
        assert_eq!(store.count("packets").unwrap(), 0);
        // Not stored, yet the lookup is in the history.
        s.history().flush();
        assert_eq!(store.count("dns_history").unwrap(), 1);
        store::set_detection_exclude_scopes(&store, &wsbuilder::arr!["private", "public"]).unwrap();
        *lock(&s.filters) = None;
        s.process(vec![packet(
            &s,
            &udp_frame(40000, 53, &dns_query("b.example")),
        )]);
        assert_eq!(store.count("packets").unwrap(), 1);
        assert_eq!(store.count("domains").unwrap(), 1);
        let snap = s.snapshot();
        let metrics = snap.get("detection_metrics").unwrap();
        assert_eq!(metrics.get("muted").and_then(Json::as_i64), Some(1));
        assert_eq!(metrics.get("evaluated").and_then(Json::as_i64), Some(1));
        assert_eq!(snap.get("packets_seen").and_then(Json::as_i64), Some(2));
        assert_eq!(snap.get("packets_stored").and_then(Json::as_i64), Some(1));
        let pipeline = snap.get("packet_pipeline").unwrap();
        assert_eq!(pipeline.get("processed").and_then(Json::as_i64), Some(2));
        assert_eq!(pipeline.get("persisted").and_then(Json::as_i64), Some(1));
        assert_eq!(pipeline.get("skipped").and_then(Json::as_i64), Some(1));
    }

    #[test]
    fn all_mode_whitelist_and_exclusions() {
        let store = Store::memory();
        store.set_config("packet_persist_mode", "all").unwrap();
        let s = sniffer(&store);
        s.persist_all.store(true, Ordering::SeqCst);
        crate::lists::create(
            &store,
            crate::lists::ListKind::Whitelist,
            "domain",
            "exact",
            "safe.example",
            "",
        )
        .unwrap();
        crate::settings::set_exclusion_filters(
            &store,
            Some(&obj! { "ports" => wsbuilder::arr![8080] }),
        )
        .unwrap();
        let web = |host: &str, port: u16| {
            tcp_frame(
                51000,
                port,
                0x18,
                format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
            )
        };
        s.process(vec![
            packet(&s, &web("safe.example", 80)),
            packet(&s, &web("other.example", 80)),
            packet(&s, &web("other.example", 8080)),
        ]);
        assert_eq!(store.count("packets").unwrap(), 2);
        let metrics = s.snapshot().get("detection_metrics").unwrap().clone();
        assert_eq!(metrics.get("whitelisted").and_then(Json::as_i64), Some(1));
        assert_eq!(metrics.get("muted").and_then(Json::as_i64), Some(1));
    }

    #[test]
    fn alerts_are_stored_with_their_hits_and_raw_bytes() {
        let store = Store::memory();
        crate::monitors::save_monitor(
            &store,
            &obj! {
                "id" => "custom-evil",
                "name" => "Evil marker",
                "match" => obj! { "payload_contains" => wsbuilder::arr!["evilmarker"] },
                "action" => obj! { "severity" => "high", "label" => "Evil" },
            },
        )
        .unwrap();
        crate::monitors::save_ruleset(
            &store,
            &obj! {
                "id" => "rule-evil",
                "name" => "Evil rule",
                "match" => obj! { "payload_contains" => wsbuilder::arr!["evilmarker"] },
                "action" => obj! { "severity" => "medium" },
            },
        )
        .unwrap();
        let s = sniffer(&store);
        s.process(vec![
            packet(&s, &tcp_frame(51000, 4444, 0x18, b"hello evilmarker here")),
            packet(&s, &tcp_frame(51001, 4444, 0x18, b"nothing to see")),
        ]);
        assert_eq!(store.count("packets").unwrap(), 1);
        let row = store
            .db()
            .fetchone(
                "SELECT payload_hex, length(raw_packet) AS raw, rule_hits_json FROM packets",
                &[],
            )
            .unwrap()
            .unwrap();
        assert!(!row
            .get("payload_hex")
            .and_then(Value::as_str)
            .unwrap()
            .is_empty());
        assert!(row.get("raw").and_then(Value::as_i64).unwrap() > 0);
        assert!(row
            .get("rule_hits_json")
            .and_then(Value::as_str)
            .unwrap()
            .contains("rule-evil"));
        let (alerts, total) = crate::alerts::recent_alerts(&store, 10, 0, "", "").unwrap();
        assert_eq!(total, 1);
        assert_eq!(
            alerts[0].get("monitor").and_then(Json::as_str),
            Some("Evil")
        );
        assert_eq!(
            alerts[0].get("monitor_id").and_then(Json::as_str),
            Some("custom-evil")
        );
        assert_eq!(
            alerts[0].get("severity").and_then(Json::as_str),
            Some("high")
        );
        let metrics = s.snapshot().get("detection_metrics").unwrap().clone();
        assert_eq!(metrics.get("alerts").and_then(Json::as_i64), Some(1));
        assert_eq!(metrics.get("clean").and_then(Json::as_i64), Some(1));

        // Raw retention off: the alert is stored without its bytes. Below the
        // minimum severity, the same packet is clean and dropped.
        store.set_config("raw_retention_enabled", "0").unwrap();
        *lock(&s.filters) = None;
        s.process(vec![packet(
            &s,
            &tcp_frame(51002, 4444, 0x18, b"evilmarker"),
        )]);
        let raw = store
            .db()
            .fetchone(
                "SELECT payload_hex, raw_packet FROM packets ORDER BY id DESC",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(raw.get("payload_hex").and_then(Value::as_str), Some(""));
        assert_eq!(raw.get("raw_packet"), Some(&Value::Null));
        store
            .set_config("monitor_min_severity", "critical")
            .unwrap();
        *lock(&s.filters) = None;
        s.process(vec![packet(
            &s,
            &tcp_frame(51003, 4444, 0x18, b"evilmarker"),
        )]);
        assert_eq!(store.count("packets").unwrap(), 2);
    }

    #[test]
    fn dashboard_traffic_is_skipped() {
        let store = Store::memory();
        let s = sniffer(&store);
        let cache = PacketCache::new(10);
        let get = b"GET / HTTP/1.1\r\n\r\n";
        let eth = LinkType::Ethernet;
        // Console traffic, both directions: this host owns the port.
        let (local, peer) = ([127, 0, 0, 1], [10, 9, 9, 9]);
        let inbound = tcp_frame_between(peer, local, 51000, 45678, 0x18, get);
        let outbound = tcp_frame_between(local, peer, 45678, 51000, 0x18, get);
        s.handle_frame(&inbound, eth, "lo", &cache);
        s.handle_frame(&outbound, eth, "lo", &cache);
        assert_eq!(cache.stats().2, 0);
        let skipped = s
            .snapshot()
            .get("own_traffic_skipped")
            .and_then(Json::as_i64);
        assert_eq!(skipped, Some(2));
        // A remote peer using the dashboard port number is still captured.
        s.handle_frame(&tcp_frame(45678, 80, 0x18, get), eth, "lo", &cache);
        s.handle_frame(&tcp_frame(51000, 45678, 0x18, get), eth, "lo", &cache);
        assert_eq!(cache.stats().2, 2);
        s.handle_frame(&tcp_frame(51000, 80, 0x18, get), eth, "lo", &cache);
        s.handle_frame(&[1, 2, 3], eth, "lo", &cache);
        assert_eq!(cache.stats().2, 4);
        assert_eq!(
            s.snapshot()
                .get("packets_unparseable")
                .and_then(Json::as_i64),
            Some(1)
        );
    }

    #[test]
    fn cache_drops_oldest() {
        let cache = PacketCache::new(2);
        for i in 0..3 {
            cache.put(Packet {
                src_port: i,
                ..Packet::default()
            });
        }
        let (_, depth, accepted, dropped, peak) = cache.stats();
        assert_eq!((depth, accepted, dropped, peak), (2, 3, 1, 2));
        let taken = cache.take(10, Duration::from_millis(1));
        assert_eq!(taken[0].src_port, 1);
        cache.close();
        assert!(!cache.put(Packet::default()));
    }

    #[test]
    fn start_without_privileges_reports_blocked() {
        let store = Store::memory();
        let s = sniffer(&store);
        s.start();
        let deadline = Instant::now() + Duration::from_secs(5);
        while s.is_running()
            && !lock(&s.state).errors.contains_key("lo")
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        let snap = s.snapshot();
        if crate::config::is_root() {
            assert_eq!(
                snap.get("capture_state").and_then(Json::as_str),
                Some("running")
            );
        } else {
            assert_eq!(snap.get("running"), Some(&Json::Bool(false)));
            assert_eq!(
                snap.get("capture_state").and_then(Json::as_str),
                Some("blocked")
            );
        }
        s.stop();
        assert_eq!(s.snapshot().get("running"), Some(&Json::Bool(false)));
        assert_eq!(store.count("sessions").unwrap(), 1);
    }
}
