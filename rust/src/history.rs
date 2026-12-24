//! DNS and ARP history (Python `history.py`, `history_recorder.py` and
//! `history_store.py`).
//!
//! The history records what the network *said*, alert or not: a quiet
//! resolver lookup or a new ARP binding is exactly what an investigator wants
//! to look back at. The sniffer hands every packet to
//! [`HistoryRecorder::observe`] before detection, muting or persistence look
//! at it; only the operator's whitelist is honoured upstream.
//!
//! Rows are aggregates, not packets: a lookup repeated a thousand times is
//! one pending row whose counter reads a thousand, and a background thread
//! merges what accumulated every couple of seconds, in one transaction.
//! Memory is bounded too: past `max_pending` distinct keys between flushes,
//! new keys are counted as dropped.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use wsbuilder::orm::Database;
use wsbuilder::sqlite::{DbError, Value};
use wsbuilder::{obj, params, Json};

use crate::decode::Packet;
use crate::domains;
use crate::macvendor;
use crate::packets::row_json;
use crate::retention;
use crate::store::{self, utc_now, Store};

/// Ceilings that keep one hostile packet from becoming a huge row.
pub const MAX_DOMAIN_LENGTH: usize = 253;
pub const MAX_ANSWER_LENGTH: usize = 255;
pub const MAX_RECORDS_PER_PACKET: usize = 32;
/// Distinct clients/resolvers remembered per DNS row.
pub const MAX_REMEMBERED_PEERS: usize = 20;
pub const ARP_EVENT_KINDS: &[&str] =
    &["new_device", "ip_mac_changed", "mac_new_ip", "mac_mismatch"];

/// One mismatch event per (ip, mac) per hour: a proxy-ARP device disagrees
/// on every frame.
const MISMATCH_EVENT_INTERVAL: Duration = Duration::from_secs(3600);
const CONFIG_REFRESH: Duration = Duration::from_secs(5);
const FLUSH_INTERVAL: Duration = Duration::from_secs(2);
const PRUNE_INTERVAL: Duration = Duration::from_secs(3600);
const MAX_PENDING: usize = 5000;
const ARP_STATE_LIMIT: i64 = 100_000;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn truncate_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

// ------------------------------------------------------------ observations

/// One thing a DNS packet said: a question, or a record handed back.
#[derive(Debug, Clone, PartialEq)]
pub struct DnsObservation {
    pub domain: String,
    pub record_type: String,
    /// "" for a question, or for an answer-less response.
    pub answer: String,
    pub is_response: bool,
    pub rcode: String,
    pub ttl: Option<i64>,
    pub source: String,
    pub transport: String,
    pub client: String,
    pub resolver: String,
}

pub fn normalize_domain(name: &str) -> String {
    let text = name.trim().trim_matches('.').to_lowercase();
    let n = text.chars().count();
    if n > 0 && n <= MAX_DOMAIN_LENGTH {
        text
    } else {
        String::new()
    }
}

fn lower_or(value: &str, default: &str) -> String {
    let text = value.trim().to_lowercase();
    if text.is_empty() {
        default.to_string()
    } else {
        text
    }
}

/// What a decoded DNS/mDNS/LLMNR packet adds to the history (Python
/// `dns_observations`).
pub fn dns_observations(packet: &Packet) -> Vec<DnsObservation> {
    let Some(records) = packet
        .dns_records
        .as_ref()
        .filter(|r| matches!(r, Json::Object(_)))
    else {
        return Vec::new();
    };
    let is_response = records
        .get("is_response")
        .map(Json::truthy)
        .unwrap_or(false);
    let rcode = records
        .get("rcode")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("NOERROR")
        .to_string();
    let source = lower_or(&packet.domain_source, "dns");
    let transport = lower_or(&packet.transport, "udp");
    let src = packet.src_ip.trim().to_string();
    let dst = packet.dst_ip.trim().to_string();
    let (client, resolver) = if is_response { (dst, src) } else { (src, dst) };
    let build =
        |domain: String, record_type: String, answer: String, ttl: Option<i64>| DnsObservation {
            domain,
            record_type,
            answer,
            is_response,
            rcode: rcode.clone(),
            ttl,
            source: source.clone(),
            transport: transport.clone(),
            client: client.clone(),
            resolver: resolver.clone(),
        };
    let items = |key: &str| -> Vec<&Json> {
        records
            .get(key)
            .and_then(Json::as_array)
            .map(|a| a.iter().filter(|i| matches!(i, Json::Object(_))).collect())
            .unwrap_or_default()
    };
    let text = |item: &Json, key: &str| -> String {
        match item.get(key) {
            Some(Json::Str(s)) => s.clone(),
            Some(Json::Null) | None => String::new(),
            Some(other) => other.dump(),
        }
    };
    let mut found = Vec::new();
    for item in items("answers").into_iter().take(MAX_RECORDS_PER_PACKET) {
        let domain = normalize_domain(&text(item, "name"));
        let data = truncate_chars(text(item, "data").trim(), MAX_ANSWER_LENGTH);
        if domain.is_empty() || data.is_empty() {
            continue;
        }
        let record_type = Some(text(item, "type"))
            .filter(|s| !s.is_empty())
            .unwrap_or("?".into());
        let ttl = match item.get("ttl") {
            Some(Json::Int(n)) if *n >= 0 => Some(*n),
            _ => None,
        };
        found.push(build(domain, record_type, data, ttl));
    }
    // A successful response with records is fully described by them; the
    // question is recorded otherwise, so an unanswered or failed lookup
    // still leaves a trace.
    if is_response && rcode == "NOERROR" && !found.is_empty() {
        return found;
    }
    for item in items("questions").into_iter().take(MAX_RECORDS_PER_PACKET) {
        let domain = normalize_domain(&text(item, "name"));
        let record_type = Some(text(item, "type"))
            .filter(|s| !s.is_empty())
            .unwrap_or("?".into());
        if !domain.is_empty() {
            found.push(build(domain, record_type, String::new(), None));
        }
    }
    found
}

/// The IP-to-MAC claim an ARP packet makes.
#[derive(Debug, Clone, PartialEq)]
pub struct ArpObservation {
    pub ip: String,
    pub mac: String,
    /// request | reply | other
    pub operation: &'static str,
    pub interface: String,
    /// The sender announces its own address.
    pub gratuitous: bool,
    /// "" or "<ethernet source> announces <arp sender>".
    pub mismatch: String,
}

pub fn normalize_mac(value: &str) -> String {
    let text = value.trim().to_lowercase().replace('-', ":");
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() != 6
        || parts
            .iter()
            .any(|p| p.len() != 2 || !p.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return String::new();
    }
    if text == "00:00:00:00:00:00" || text == "ff:ff:ff:ff:ff:ff" {
        return String::new();
    }
    text
}

/// The sender pair of an ARP packet, or None when it claims nothing (a
/// probe from 0.0.0.0, a multicast sender, no usable MAC).
pub fn arp_observation(packet: &Packet) -> Option<ArpObservation> {
    if !packet.proto.eq_ignore_ascii_case("arp") {
        return None;
    }
    let mac = normalize_mac(packet.detail("arp_sender_mac").unwrap_or(""));
    if mac.is_empty() {
        return None;
    }
    let sender: Ipv4Addr = packet.src_ip.trim().parse().ok()?;
    if sender.is_unspecified() || sender.is_multicast() {
        return None;
    }
    let ip = sender.to_string();
    Some(ArpObservation {
        gratuitous: packet.dst_ip.trim() == ip,
        ip,
        mac,
        operation: match packet.arp_opcode {
            1 => "request",
            2 => "reply",
            _ => "other",
        },
        interface: packet.interface.trim().to_string(),
        mismatch: packet
            .detail("arp_mac_mismatch")
            .unwrap_or("")
            .trim()
            .to_string(),
    })
}

// ------------------------------------------------------------- aggregates

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DnsRow {
    pub domain: String,
    pub record_type: String,
    pub answer: String,
    pub source: String,
    pub transport: String,
    pub query_count: i64,
    pub response_count: i64,
    pub error_count: i64,
    pub last_rcode: String,
    pub ttl_min: Option<i64>,
    pub ttl_max: Option<i64>,
    pub ttl_last: Option<i64>,
    pub last_client: String,
    pub last_resolver: String,
    pub clients: Vec<String>,
    pub resolvers: Vec<String>,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ArpRow {
    pub ip: String,
    pub mac: String,
    pub interface: String,
    pub packet_count: i64,
    pub request_count: i64,
    pub reply_count: i64,
    pub gratuitous_count: i64,
    pub mismatch_count: i64,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ArpEvent {
    pub kind: String,
    pub ip: String,
    pub mac: String,
    pub previous_ip: String,
    pub previous_mac: String,
    pub interface: String,
    pub detail: String,
    pub occurred_at: String,
}

/// Insertion-ordered map, so rows are written in the order first seen.
#[derive(Default)]
struct Ordered<K, V> {
    index: HashMap<K, usize>,
    rows: Vec<V>,
}

impl<K: std::hash::Hash + Eq, V> Ordered<K, V> {
    fn len(&self) -> usize {
        self.rows.len()
    }
    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.index.get(key).map(|&i| &mut self.rows[i])
    }
    fn insert(&mut self, key: K, value: V) -> &mut V {
        self.index.insert(key, self.rows.len());
        self.rows.push(value);
        self.rows.last_mut().expect("just pushed")
    }
    fn take(&mut self) -> Vec<V> {
        self.index.clear();
        std::mem::take(&mut self.rows)
    }
}

#[derive(Default)]
struct Pending {
    dns: Ordered<(String, String, String), DnsRow>,
    arp: Ordered<(String, String), ArpRow>,
    events: Vec<ArpEvent>,
    arp_ready: bool,
    mem: ArpMemory,
    mismatch_at: HashMap<(String, String), Instant>,
    counters: Counters,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Counters {
    pub dns: i64,
    pub arp: i64,
    pub dropped: i64,
    pub flushes: i64,
    pub write_errors: i64,
    /// Times the ARP memory hit its limit and started over.
    pub arp_state_resets: i64,
}

type Batch = (Vec<DnsRow>, Vec<ArpRow>, Vec<ArpEvent>);

/// What each address last claimed, to notice changes.
#[derive(Default)]
struct ArpMemory {
    ip_mac: HashMap<String, String>,
    mac_ips: HashMap<String, HashSet<String>>,
    mac_last_ip: HashMap<String, String>,
    /// Distinct (ip, mac) pairs held: the bound applies to these.
    pairs: usize,
    /// The memory does not hold every binding on record (it was reset, or
    /// the store had more than the load limit), so an address missing from
    /// it is looked up in the store before anything is called new.
    partial: bool,
}

impl ArpMemory {
    fn remember_pair(&mut self, ip: &str, mac: &str) {
        if self
            .mac_ips
            .entry(mac.to_string())
            .or_default()
            .insert(ip.to_string())
        {
            self.pairs += 1;
        }
    }

    /// The claim just seen: it is now the latest for both addresses.
    fn learn(&mut self, ip: &str, mac: &str) {
        self.ip_mac.insert(ip.to_string(), mac.to_string());
        self.remember_pair(ip, mac);
        self.mac_last_ip.insert(mac.to_string(), ip.to_string());
    }

    fn reset(&mut self) {
        self.ip_mac.clear();
        self.mac_ips.clear();
        self.mac_last_ip.clear();
        self.pairs = 0;
        self.partial = true;
    }
}

fn first_text(store: &Store, sql: &str, params: &[Value]) -> Option<String> {
    store
        .db()
        .scalar(sql, params)
        .ok()
        .flatten()
        .and_then(|v| v.as_str().map(str::to_string))
}

/// Aggregates history between flushes and writes it from its own thread.
pub struct HistoryRecorder {
    store: Store,
    max_pending: usize,
    arp_state_limit: usize,
    flush_interval: Duration,
    start_thread: bool,
    pending: Mutex<Pending>,
    /// One flush at a time; holds the batch that failed to write.
    retry: Mutex<Batch>,
    config: Mutex<Option<(Json, Instant)>>,
    wake: (Mutex<bool>, Condvar),
    closed: AtomicBool,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl HistoryRecorder {
    pub fn new(store: Store) -> HistoryRecorder {
        HistoryRecorder::with_options(store, MAX_PENDING, FLUSH_INTERVAL, true)
    }

    pub fn with_options(
        store: Store,
        max_pending: usize,
        flush_interval: Duration,
        start_thread: bool,
    ) -> HistoryRecorder {
        HistoryRecorder {
            store,
            max_pending: max_pending.max(1),
            arp_state_limit: ARP_STATE_LIMIT as usize,
            flush_interval,
            start_thread,
            pending: Mutex::new(Pending::default()),
            retry: Mutex::new(Default::default()),
            config: Mutex::new(None),
            wake: (Mutex::new(false), Condvar::new()),
            closed: AtomicBool::new(false),
            thread: Mutex::new(None),
        }
    }

    pub fn counters(&self) -> Counters {
        lock(&self.pending).counters
    }

    fn current_config(&self) -> (bool, bool) {
        let mut slot = lock(&self.config);
        let stale = slot
            .as_ref()
            .map(|(_, at)| at.elapsed() >= CONFIG_REFRESH)
            .unwrap_or(true);
        if stale {
            let fresh = match store::history_config(&self.store) {
                Ok(config) => config,
                // Keep the last known settings; defaults when there are none.
                Err(_) => slot
                    .as_ref()
                    .map(|(c, _)| c.clone())
                    .unwrap_or_else(|| obj! { "dns_enabled" => true, "arp_enabled" => true }),
            };
            *slot = Some((fresh, Instant::now()));
        }
        let config = &slot.as_ref().expect("just set").0;
        let flag = |key: &str| config.get(key).and_then(Json::as_bool).unwrap_or(true);
        (flag("dns_enabled"), flag("arp_enabled"))
    }

    /// Takes what this packet adds to the history. Never fails and never
    /// writes: the caller is the packet pipeline.
    pub fn observe(self: &Arc<Self>, packet: &Packet) {
        let (dns_enabled, arp_enabled) = self.current_config();
        let observations = if dns_enabled {
            dns_observations(packet)
        } else {
            Vec::new()
        };
        let arp = if arp_enabled {
            arp_observation(packet)
        } else {
            None
        };
        if observations.is_empty() && arp.is_none() {
            return;
        }
        let observed_at = if packet.created_at.is_empty() {
            utc_now()
        } else {
            packet.created_at.clone()
        };
        let backlog = {
            let mut p = lock(&self.pending);
            for obs in &observations {
                self.add_dns(&mut p, obs, &observed_at);
            }
            if let Some(obs) = &arp {
                self.add_arp(&mut p, obs, &observed_at);
            }
            p.dns.len() + p.arp.len() + p.events.len()
        };
        if backlog >= self.max_pending / 2 {
            self.wake();
        }
        self.ensure_thread();
    }

    fn add_dns(&self, p: &mut Pending, obs: &DnsObservation, observed_at: &str) {
        let key = (
            obs.domain.clone(),
            obs.record_type.clone(),
            obs.answer.clone(),
        );
        if p.dns.get_mut(&key).is_none() {
            if p.dns.len() >= self.max_pending {
                p.counters.dropped += 1;
                return;
            }
            p.dns.insert(
                key.clone(),
                DnsRow {
                    domain: obs.domain.clone(),
                    record_type: obs.record_type.clone(),
                    answer: obs.answer.clone(),
                    first_seen: observed_at.to_string(),
                    last_seen: observed_at.to_string(),
                    ..DnsRow::default()
                },
            );
        }
        p.counters.dns += 1;
        let row = p.dns.get_mut(&key).expect("present");
        if obs.is_response {
            row.response_count += 1;
            row.last_rcode = obs.rcode.clone();
            if obs.rcode != "NOERROR" {
                row.error_count += 1;
            }
        } else {
            row.query_count += 1;
        }
        row.source = obs.source.clone();
        row.transport = obs.transport.clone();
        if let Some(ttl) = obs.ttl {
            row.ttl_last = Some(ttl);
            row.ttl_min = Some(row.ttl_min.map_or(ttl, |m| m.min(ttl)));
            row.ttl_max = Some(row.ttl_max.map_or(ttl, |m| m.max(ttl)));
        }
        if !obs.client.is_empty() {
            row.last_client = obs.client.clone();
            if !row.clients.contains(&obs.client) && row.clients.len() < MAX_REMEMBERED_PEERS {
                row.clients.push(obs.client.clone());
            }
        }
        if !obs.resolver.is_empty() {
            row.last_resolver = obs.resolver.clone();
            if !row.resolvers.contains(&obs.resolver) && row.resolvers.len() < MAX_REMEMBERED_PEERS
            {
                row.resolvers.push(obs.resolver.clone());
            }
        }
        if observed_at < row.first_seen.as_str() {
            row.first_seen = observed_at.to_string();
        }
        if observed_at > row.last_seen.as_str() {
            row.last_seen = observed_at.to_string();
        }
    }

    fn add_arp(&self, p: &mut Pending, obs: &ArpObservation, observed_at: &str) {
        self.load_arp_state(p);
        // A flood of forged senders must not grow this memory without end
        // (Python had no bound). Past the limit it starts over from what is
        // still unwritten, and from then on falls back to the store, so the
        // reset hides no change of a binding already on record.
        if p.mem.pairs >= self.arp_state_limit {
            p.mem.reset();
            // The newest unwritten claims, at most half the limit, so the
            // rebuilt memory is not at the limit again straight away.
            let keep = p.arp.rows.len().min(self.arp_state_limit / 2);
            let unwritten: Vec<(String, String)> = p.arp.rows[p.arp.rows.len() - keep..]
                .iter()
                .map(|r| (r.ip.clone(), r.mac.clone()))
                .collect();
            for (ip, mac) in unwritten {
                p.mem.learn(&ip, &mac);
            }
            p.counters.arp_state_resets += 1;
            eprintln!(
                "[sniff4hound] memoria ARP del historial al límite ({} pares): se reinicia y consulta la base",
                self.arp_state_limit
            );
        }
        let key = (obs.ip.clone(), obs.mac.clone());
        if p.arp.get_mut(&key).is_none() {
            if p.arp.len() >= self.max_pending {
                p.counters.dropped += 1;
                return;
            }
            p.arp.insert(
                key.clone(),
                ArpRow {
                    ip: obs.ip.clone(),
                    mac: obs.mac.clone(),
                    interface: obs.interface.clone(),
                    first_seen: observed_at.to_string(),
                    last_seen: observed_at.to_string(),
                    ..ArpRow::default()
                },
            );
        }
        p.counters.arp += 1;
        let row = p.arp.get_mut(&key).expect("present");
        row.packet_count += 1;
        match obs.operation {
            "request" => row.request_count += 1,
            "reply" => row.reply_count += 1,
            _ => {}
        }
        if obs.gratuitous {
            row.gratuitous_count += 1;
        }
        if !obs.mismatch.is_empty() {
            row.mismatch_count += 1;
        }
        if !obs.interface.is_empty() {
            row.interface = obs.interface.clone();
        }
        if observed_at < row.first_seen.as_str() {
            row.first_seen = observed_at.to_string();
        }
        if observed_at > row.last_seen.as_str() {
            row.last_seen = observed_at.to_string();
        }

        let event = |kind: &str, previous_ip: &str, previous_mac: &str, detail: String| ArpEvent {
            kind: kind.into(),
            ip: obs.ip.clone(),
            mac: obs.mac.clone(),
            previous_ip: previous_ip.into(),
            previous_mac: previous_mac.into(),
            interface: obs.interface.clone(),
            detail,
            occurred_at: observed_at.to_string(),
        };
        if p.mem.partial {
            self.recall(&mut p.mem, obs);
        }
        let mut new_events = Vec::new();
        let previous_mac = p.mem.ip_mac.get(&obs.ip).cloned().unwrap_or_default();
        match p.mem.mac_ips.get(&obs.mac) {
            None => new_events.push(event(
                "new_device",
                "",
                "",
                format!("first seen claiming {}", obs.ip),
            )),
            Some(ips) if !ips.contains(&obs.ip) => {
                let previous_ip = p.mem.mac_last_ip.get(&obs.mac).cloned().unwrap_or_default();
                new_events.push(event(
                    "mac_new_ip",
                    &previous_ip,
                    "",
                    format!("{} now also uses {}", obs.mac, obs.ip),
                ));
            }
            Some(_) => {}
        }
        if !previous_mac.is_empty() && previous_mac != obs.mac {
            new_events.push(event(
                "ip_mac_changed",
                "",
                &previous_mac,
                format!("{} moved from {previous_mac} to {}", obs.ip, obs.mac),
            ));
        }
        if !obs.mismatch.is_empty() {
            let key = (obs.ip.clone(), obs.mac.clone());
            let due = p
                .mismatch_at
                .get(&key)
                .map(|at| at.elapsed() >= MISMATCH_EVENT_INTERVAL)
                .unwrap_or(true);
            if due {
                p.mismatch_at.insert(key, Instant::now());
                new_events.push(event("mac_mismatch", "", "", obs.mismatch.clone()));
                if p.mismatch_at.len() > self.max_pending {
                    p.mismatch_at.clear();
                }
            }
        }
        for e in new_events {
            if p.events.len() >= self.max_pending {
                p.counters.dropped += 1;
            } else {
                p.events.push(e);
            }
        }
        p.mem.learn(&obs.ip, &obs.mac);
    }

    /// Brings what the store knows about this claim's addresses into a
    /// partial memory: the IP's latest MAC, the MAC's latest IP and whether
    /// the pair itself is on record. Store errors count as "not on record".
    fn recall(&self, mem: &mut ArpMemory, obs: &ArpObservation) {
        if !mem.ip_mac.contains_key(&obs.ip) {
            if let Some(mac) = first_text(
                &self.store,
                "SELECT mac FROM arp_bindings WHERE ip = ? ORDER BY last_seen DESC, id DESC LIMIT 1",
                &params![&obs.ip],
            ) {
                mem.ip_mac.insert(obs.ip.clone(), mac.clone());
                mem.remember_pair(&obs.ip, &mac);
                mem.mac_last_ip.entry(mac).or_insert_with(|| obs.ip.clone());
            }
        }
        if !mem.mac_ips.contains_key(&obs.mac) {
            if let Some(ip) = first_text(
                &self.store,
                "SELECT ip FROM arp_bindings WHERE mac = ? ORDER BY last_seen DESC, id DESC LIMIT 1",
                &params![&obs.mac],
            ) {
                mem.remember_pair(&ip, &obs.mac);
                mem.mac_last_ip.entry(obs.mac.clone()).or_insert(ip);
            }
        }
        let known_pair = mem
            .mac_ips
            .get(&obs.mac)
            .is_some_and(|ips| ips.contains(&obs.ip));
        if !known_pair
            && mem.mac_ips.contains_key(&obs.mac)
            && first_text(
                &self.store,
                "SELECT ip FROM arp_bindings WHERE ip = ? AND mac = ? LIMIT 1",
                &params![&obs.ip, &obs.mac],
            )
            .is_some()
        {
            mem.remember_pair(&obs.ip, &obs.mac);
        }
    }

    /// Learns the bindings recorded before this process started, once, so a
    /// restart does not report every known device as new.
    fn load_arp_state(&self, p: &mut Pending) {
        if p.arp_ready {
            return;
        }
        p.arp_ready = true;
        let limit = (self.arp_state_limit as i64).min(ARP_STATE_LIMIT);
        let Ok(pairs) = arp_known_pairs(&self.store, limit) else {
            p.mem.partial = true;
            return;
        };
        // A full load may have left older bindings out.
        p.mem.partial = pairs.len() as i64 >= limit;
        for (ip, mac) in pairs {
            p.mem.learn(&ip, &mac);
        }
    }

    /// Writes what has accumulated. Safe from any thread.
    pub fn flush(&self) -> Json {
        let mut retry = lock(&self.retry);
        let (mut dns, mut arp, mut events) = std::mem::take(&mut *retry);
        {
            let mut p = lock(&self.pending);
            dns.extend(p.dns.take());
            arp.extend(p.arp.take());
            events.append(&mut p.events);
        }
        if dns.is_empty() && arp.is_empty() && events.is_empty() {
            return obj! { "dns" => 0, "arp" => 0, "events" => 0 };
        }
        match write_history(&self.store, &dns, &arp, &events) {
            Ok(written) => {
                lock(&self.pending).counters.flushes += 1;
                written
            }
            Err(err) => {
                lock(&self.pending).counters.write_errors += 1;
                eprintln!(
                    "[sniff4hound] no se pudo guardar el historial DNS/ARP; se reintenta: {err}"
                );
                let keep = self.max_pending * 4;
                tail(&mut dns, keep);
                tail(&mut arp, keep);
                tail(&mut events, keep);
                *retry = (dns, arp, events);
                obj! { "dns" => 0, "arp" => 0, "events" => 0, "error" => true }
            }
        }
    }

    fn wake(&self) {
        let (flag, cv) = &self.wake;
        *lock(flag) = true;
        cv.notify_all();
    }

    fn ensure_thread(self: &Arc<Self>) {
        if !self.start_thread || self.closed.load(Ordering::SeqCst) {
            return;
        }
        let mut slot = lock(&self.thread);
        if slot.is_some() {
            return;
        }
        let weak = Arc::downgrade(self);
        *slot = std::thread::Builder::new()
            .name("sniff4hound-history".into())
            .spawn(move || run(weak))
            .ok();
    }

    /// Writes what is pending and stops the background thread.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.wake();
        let handle = lock(&self.thread).take();
        if let Some(handle) = handle {
            if handle.thread().id() != std::thread::current().id() {
                let _ = handle.join();
            }
        }
        self.flush();
    }
}

/// Keeps the newest `keep` items.
fn tail<T>(items: &mut Vec<T>, keep: usize) {
    if items.len() > keep {
        items.drain(..items.len() - keep);
    }
}

fn run(weak: Weak<HistoryRecorder>) {
    let mut last_prune = Instant::now();
    loop {
        let Some(me) = weak.upgrade() else { return };
        if me.closed.load(Ordering::SeqCst) {
            return;
        }
        {
            let (flag, cv) = &me.wake;
            let guard = lock(flag);
            let (mut guard, _) = cv
                .wait_timeout_while(guard, me.flush_interval, |woken| !*woken)
                .unwrap_or_else(|e| e.into_inner());
            *guard = false;
        }
        me.flush();
        if last_prune.elapsed() >= PRUNE_INTERVAL {
            last_prune = Instant::now();
            if let Err(err) = retention::prune_history(&me.store) {
                eprintln!("[sniff4hound] no se pudo podar el historial DNS/ARP: {err:?}");
            }
        }
    }
}

// ------------------------------------------------------------------ writing

fn opt(value: Option<i64>) -> Value {
    value.map(Value::Integer).unwrap_or(Value::Null)
}

fn peers_json(peers: &[String]) -> String {
    let mut out = Json::array();
    for peer in peers {
        out.push(peer.as_str());
    }
    out.dump()
}

/// Remembered peers with the new ones appended, newest last, capped.
fn merge_peers(existing: &str, new: &[String]) -> Vec<String> {
    let mut merged: Vec<String> = Json::parse(existing)
        .ok()
        .and_then(|j| {
            j.as_array().map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
        })
        .unwrap_or_default();
    for peer in new {
        if !peer.is_empty() && !merged.contains(peer) {
            merged.push(peer.clone());
        }
    }
    let skip = merged.len().saturating_sub(MAX_REMEMBERED_PEERS);
    merged.split_off(skip)
}

fn merge_dns_row(db: &Database, row: &DnsRow) -> Result<(), DbError> {
    let existing = db.fetchone(
        "SELECT id, ttl_min, ttl_max, clients_json, resolvers_json FROM dns_history \
         WHERE domain = ? AND record_type = ? AND answer = ?",
        &params![&row.domain, &row.record_type, &row.answer],
    )?;
    let Some(existing) = existing else {
        db.execute(
            "INSERT INTO dns_history
             (domain, record_type, answer, source, transport, query_count, response_count, error_count,
              last_rcode, ttl_min, ttl_max, ttl_last, last_client, last_resolver, clients_json,
              resolvers_json, first_seen, last_seen)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                Value::from(&row.domain),
                Value::from(&row.record_type),
                Value::from(&row.answer),
                Value::from(&row.source),
                Value::from(&row.transport),
                Value::from(row.query_count),
                Value::from(row.response_count),
                Value::from(row.error_count),
                Value::from(&row.last_rcode),
                opt(row.ttl_min),
                opt(row.ttl_max),
                opt(row.ttl_last),
                Value::from(&row.last_client),
                Value::from(&row.last_resolver),
                Value::from(peers_json(&merge_peers("[]", &row.clients))),
                Value::from(peers_json(&merge_peers("[]", &row.resolvers))),
                Value::from(&row.first_seen),
                Value::from(&row.last_seen),
            ],
        )?;
        return Ok(());
    };
    let int = |key: &str| existing.get(key).and_then(Value::as_i64);
    let text = |key: &str| {
        existing
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("[]")
            .to_string()
    };
    let merged_min = match (int("ttl_min"), row.ttl_min) {
        (None, new) => new,
        (Some(old), None) => Some(old),
        (Some(old), Some(new)) => Some(old.min(new)),
    };
    let merged_max = match (int("ttl_max"), row.ttl_max) {
        (None, new) => new,
        (Some(old), None) => Some(old),
        (Some(old), Some(new)) => Some(old.max(new)),
    };
    db.execute(
        "UPDATE dns_history SET
           source = ?, transport = ?,
           query_count = query_count + ?, response_count = response_count + ?, error_count = error_count + ?,
           last_rcode = CASE WHEN ? != '' THEN ? ELSE last_rcode END,
           ttl_min = ?, ttl_max = ?, ttl_last = COALESCE(?, ttl_last),
           last_client = CASE WHEN ? != '' THEN ? ELSE last_client END,
           last_resolver = CASE WHEN ? != '' THEN ? ELSE last_resolver END,
           clients_json = ?, resolvers_json = ?,
           first_seen = MIN(first_seen, ?), last_seen = MAX(last_seen, ?)
         WHERE id = ?",
        &[
            Value::from(&row.source),
            Value::from(&row.transport),
            Value::from(row.query_count),
            Value::from(row.response_count),
            Value::from(row.error_count),
            Value::from(&row.last_rcode),
            Value::from(&row.last_rcode),
            opt(merged_min),
            opt(merged_max),
            opt(row.ttl_last),
            Value::from(&row.last_client),
            Value::from(&row.last_client),
            Value::from(&row.last_resolver),
            Value::from(&row.last_resolver),
            Value::from(peers_json(&merge_peers(&text("clients_json"), &row.clients))),
            Value::from(peers_json(&merge_peers(&text("resolvers_json"), &row.resolvers))),
            Value::from(&row.first_seen),
            Value::from(&row.last_seen),
            opt(int("id")),
        ],
    )?;
    Ok(())
}

fn merge_arp_row(db: &Database, row: &ArpRow) -> Result<(), DbError> {
    db.execute(
        "INSERT INTO arp_bindings
         (ip, mac, interface, packet_count, request_count, reply_count, gratuitous_count, mismatch_count,
          first_seen, last_seen)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(ip, mac) DO UPDATE SET
           interface = CASE WHEN excluded.interface != '' THEN excluded.interface ELSE interface END,
           packet_count = packet_count + excluded.packet_count,
           request_count = request_count + excluded.request_count,
           reply_count = reply_count + excluded.reply_count,
           gratuitous_count = gratuitous_count + excluded.gratuitous_count,
           mismatch_count = mismatch_count + excluded.mismatch_count,
           first_seen = MIN(first_seen, excluded.first_seen),
           last_seen = MAX(last_seen, excluded.last_seen)",
        &params![
            &row.ip,
            &row.mac,
            &row.interface,
            row.packet_count,
            row.request_count,
            row.reply_count,
            row.gratuitous_count,
            row.mismatch_count,
            &row.first_seen,
            &row.last_seen,
        ],
    )?;
    Ok(())
}

fn insert_arp_event(db: &Database, event: &ArpEvent) -> Result<(), DbError> {
    if !ARP_EVENT_KINDS.contains(&event.kind.as_str()) {
        return Err(DbError::value(format!(
            "unknown ARP event kind: {}",
            event.kind
        )));
    }
    let occurred_at = if event.occurred_at.is_empty() {
        utc_now()
    } else {
        event.occurred_at.clone()
    };
    db.execute(
        "INSERT INTO arp_events (kind, ip, mac, previous_ip, previous_mac, interface, detail, occurred_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        &params![
            &event.kind,
            &event.ip,
            &event.mac,
            &event.previous_ip,
            &event.previous_mac,
            &event.interface,
            truncate_chars(&event.detail, 500),
            occurred_at,
        ],
    )?;
    Ok(())
}

/// Merges aggregated observations into the history tables in one
/// transaction (Python `write_history`).
pub fn write_history(
    store: &Store,
    dns: &[DnsRow],
    arp: &[ArpRow],
    events: &[ArpEvent],
) -> Result<Json, DbError> {
    if dns.is_empty() && arp.is_empty() && events.is_empty() {
        return Ok(obj! { "dns" => 0, "arp" => 0, "events" => 0 });
    }
    store.db().transaction(|db| -> Result<(), DbError> {
        for row in dns {
            merge_dns_row(db, row)?;
        }
        for row in arp {
            merge_arp_row(db, row)?;
        }
        for event in events {
            insert_arp_event(db, event)?;
        }
        Ok(())
    })?;
    Ok(obj! {
        "dns" => dns.len() as i64,
        "arp" => arp.len() as i64,
        "events" => events.len() as i64,
    })
}

/// The newest `limit` (ip, mac) pairs on record, oldest first, so the
/// latest claim of each address is applied last. Python took the oldest
/// `limit`, which only differs once the table outgrows the limit.
pub fn arp_known_pairs(store: &Store, limit: i64) -> Result<Vec<(String, String)>, DbError> {
    Ok(store
        .db()
        .fetchall(
            "SELECT ip, mac FROM (SELECT id, ip, mac, last_seen FROM arp_bindings \
             ORDER BY last_seen DESC, id DESC LIMIT ?) ORDER BY last_seen ASC, id ASC",
            &params![limit],
        )?
        .iter()
        .map(|row| {
            let text = |k: &str| row.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            (text("ip"), text("mac"))
        })
        .collect())
}

// ------------------------------------------------------------------ reading

/// Filters of the `/api/history/*` listings; empty means "any".
#[derive(Debug, Clone, Default)]
pub struct HistoryFilter {
    pub search: String,
    pub record_type: String,
    pub rcode: String,
    pub since: String,
    pub ip: String,
    pub mac: String,
    pub kind: String,
    pub domain: String,
    pub parent: String,
    pub limit: i64,
    pub offset: i64,
}

struct Where {
    clauses: Vec<String>,
    params: Vec<Value>,
}

impl Where {
    fn new() -> Where {
        Where {
            clauses: Vec::new(),
            params: Vec::new(),
        }
    }
    fn add(&mut self, clause: impl Into<String>, params: Vec<Value>) {
        self.clauses.push(clause.into());
        self.params.extend(params);
    }
    fn sql(&self) -> String {
        if self.clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", self.clauses.join(" AND "))
        }
    }
    fn page(&self, limit: i64, offset: i64) -> Vec<Value> {
        let mut out = self.params.clone();
        out.push(Value::from(limit));
        out.push(Value::from(offset));
        out
    }
}

fn like(text: &str) -> String {
    format!("%{}%", text.trim().to_lowercase())
}

fn vendor_clause(column: &str, search: &str) -> (String, Vec<Value>) {
    let (sql, params) = macvendor::vendor_predicate(column, search);
    (sql, params.into_iter().map(Value::from).collect())
}

fn dns_where(f: &HistoryFilter) -> Where {
    let mut w = Where::new();
    if !f.since.is_empty() {
        w.add("last_seen >= ?", params![&f.since]);
    }
    if !f.record_type.is_empty() {
        w.add(
            "UPPER(record_type) = ?",
            params![f.record_type.trim().to_uppercase()],
        );
    }
    if !f.rcode.is_empty() {
        w.add(
            "UPPER(last_rcode) = ?",
            params![f.rcode.trim().to_uppercase()],
        );
    }
    if !f.domain.is_empty() {
        w.add("domain = ?", params![f.domain.trim().to_lowercase()]);
    }
    if !f.parent.is_empty() {
        // The parent and every label below it, with a dot boundary, and no
        // LIKE so wildcard characters stay literal.
        let scope = normalize_domain(&f.parent);
        if scope.is_empty() {
            w.add("0", Vec::new());
        } else {
            w.add(
                "(domain = ? OR substr(domain, -(length(?) + 1)) = '.' || ?)",
                params![&scope, &scope, &scope],
            );
        }
    }
    if !f.ip.is_empty() {
        let value = f.ip.trim().to_string();
        w.add(
            "(answer = ? OR last_client = ? OR last_resolver = ? OR clients_json LIKE ?)",
            params![&value, &value, &value, format!("%\"{value}\"%")],
        );
    }
    if !f.search.is_empty() {
        let needle = like(&f.search);
        w.add(
            "(LOWER(domain) LIKE ? OR LOWER(answer) LIKE ? OR LOWER(record_type) LIKE ? \
             OR LOWER(last_client) LIKE ? OR LOWER(last_resolver) LIKE ?)",
            vec![Value::from(&needle); 5],
        );
    }
    w
}

/// Removes `key` from an object row and returns its value.
fn take_key(row: &mut Json, key: &str) -> Option<Json> {
    if let Json::Object(entries) = row {
        let index = entries.iter().position(|(k, _)| k == key)?;
        return Some(entries.remove(index).1);
    }
    None
}

fn json_list(value: Option<Json>) -> Json {
    value
        .and_then(|v| v.as_str().and_then(|s| Json::parse(s).ok()))
        .filter(|v| v.as_array().is_some())
        .unwrap_or_else(Json::array)
}

fn count(store: &Store, sql: &str, params: &[Value]) -> Result<i64, DbError> {
    Ok(store
        .db()
        .scalar(sql, params)?
        .and_then(|v| v.as_i64())
        .unwrap_or(0))
}

pub fn list_dns_history(store: &Store, f: &HistoryFilter) -> Result<Vec<Json>, DbError> {
    let w = dns_where(f);
    let rows = store.db().fetchall(
        &format!(
            "SELECT * FROM dns_history {} ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?",
            w.sql()
        ),
        &w.page(f.limit, f.offset),
    )?;
    Ok(rows
        .iter()
        .map(|row| {
            let mut out = row_json(row);
            let clients = json_list(take_key(&mut out, "clients_json"));
            let resolvers = json_list(take_key(&mut out, "resolvers_json"));
            out.set("clients", clients);
            out.set("resolvers", resolvers);
            domains::enrich(&mut out, "domain");
            out
        })
        .collect())
}

pub fn count_dns_history(store: &Store, f: &HistoryFilter) -> Result<i64, DbError> {
    let w = dns_where(f);
    count(
        store,
        &format!("SELECT COUNT(*) FROM dns_history {}", w.sql()),
        &w.params,
    )
}

fn binding_where(f: &HistoryFilter, with_addresses: bool) -> Where {
    let mut w = Where::new();
    if !f.since.is_empty() {
        w.add("last_seen >= ?", params![&f.since]);
    }
    if with_addresses && !f.ip.is_empty() {
        w.add("ip = ?", params![f.ip.trim()]);
    }
    if with_addresses && !f.mac.is_empty() {
        w.add("mac = ?", params![f.mac.trim().to_lowercase()]);
    }
    if !f.search.is_empty() {
        let needle = like(&f.search);
        let (vendor, mut vendor_params) = vendor_clause("mac", &f.search);
        let mut params = vec![Value::from(&needle); 3];
        params.append(&mut vendor_params);
        w.add(
            format!(
                "(LOWER(ip) LIKE ? OR LOWER(mac) LIKE ? OR LOWER(interface) LIKE ? OR {vendor})"
            ),
            params,
        );
    }
    w
}

pub fn list_arp_bindings(store: &Store, f: &HistoryFilter) -> Result<Vec<Json>, DbError> {
    let w = binding_where(f, true);
    let rows = store.db().fetchall(
        &format!(
            "SELECT * FROM arp_bindings {} ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?",
            w.sql()
        ),
        &w.page(f.limit, f.offset),
    )?;
    Ok(rows
        .iter()
        .map(|row| {
            let mut out = row_json(row);
            macvendor::enrich(&mut out, "mac", "mac_");
            out
        })
        .collect())
}

pub fn count_arp_bindings(store: &Store, f: &HistoryFilter) -> Result<i64, DbError> {
    let w = binding_where(f, true);
    count(
        store,
        &format!("SELECT COUNT(*) FROM arp_bindings {}", w.sql()),
        &w.params,
    )
}

/// One row per MAC: every IP it has claimed, and when.
pub fn list_arp_devices(store: &Store, f: &HistoryFilter) -> Result<Vec<Json>, DbError> {
    let w = binding_where(f, false);
    let rows = store.db().fetchall(
        &format!(
            "SELECT mac,
                    COUNT(*) AS ip_count,
                    GROUP_CONCAT(ip, ',') AS ips,
                    (SELECT b2.ip FROM arp_bindings b2 WHERE b2.mac = b.mac
                     ORDER BY b2.last_seen DESC, b2.id DESC LIMIT 1) AS current_ip,
                    MAX(interface) AS interface,
                    SUM(packet_count) AS packet_count,
                    SUM(mismatch_count) AS mismatch_count,
                    MIN(first_seen) AS first_seen,
                    MAX(last_seen) AS last_seen
             FROM arp_bindings b {}
             GROUP BY mac
             ORDER BY last_seen DESC, mac
             LIMIT ? OFFSET ?",
            w.sql()
        ),
        &w.page(f.limit, f.offset),
    )?;
    Ok(rows
        .iter()
        .map(|row| {
            let mut out = row_json(row);
            let joined = out
                .get("ips")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string();
            let mut ips = Json::array();
            for ip in joined.split(',').filter(|s| !s.is_empty()) {
                ips.push(ip);
            }
            out.set("ips", ips);
            macvendor::enrich(&mut out, "mac", "mac_");
            out
        })
        .collect())
}

pub fn count_arp_devices(store: &Store, f: &HistoryFilter) -> Result<i64, DbError> {
    let w = binding_where(f, false);
    count(
        store,
        &format!("SELECT COUNT(DISTINCT mac) FROM arp_bindings {}", w.sql()),
        &w.params,
    )
}

fn event_where(f: &HistoryFilter) -> Where {
    let mut w = Where::new();
    if !f.since.is_empty() {
        w.add("occurred_at >= ?", params![&f.since]);
    }
    if !f.kind.is_empty() {
        w.add("kind = ?", params![f.kind.trim().to_lowercase()]);
    }
    if !f.ip.is_empty() {
        let ip = f.ip.trim().to_string();
        w.add("(ip = ? OR previous_ip = ?)", params![&ip, &ip]);
    }
    if !f.mac.is_empty() {
        let mac = f.mac.trim().to_lowercase();
        w.add("(mac = ? OR previous_mac = ?)", params![&mac, &mac]);
    }
    if !f.search.is_empty() {
        let needle = like(&f.search);
        let (vendor, mut vendor_params) = vendor_clause("mac", &f.search);
        let (previous, mut previous_params) = vendor_clause("previous_mac", &f.search);
        let mut params = vec![Value::from(&needle); 5];
        params.append(&mut vendor_params);
        params.append(&mut previous_params);
        w.add(
            format!(
                "(LOWER(ip) LIKE ? OR LOWER(mac) LIKE ? OR LOWER(previous_ip) LIKE ? \
                 OR LOWER(previous_mac) LIKE ? OR LOWER(detail) LIKE ? OR {vendor} OR {previous})"
            ),
            params,
        );
    }
    w
}

pub fn list_arp_events(store: &Store, f: &HistoryFilter) -> Result<Vec<Json>, DbError> {
    let w = event_where(f);
    let rows = store.db().fetchall(
        &format!(
            "SELECT * FROM arp_events {} ORDER BY occurred_at DESC, id DESC LIMIT ? OFFSET ?",
            w.sql()
        ),
        &w.page(f.limit, f.offset),
    )?;
    Ok(rows
        .iter()
        .map(|row| {
            let mut out = row_json(row);
            macvendor::enrich(&mut out, "mac", "mac_");
            macvendor::enrich(&mut out, "previous_mac", "previous_mac_");
            out
        })
        .collect())
}

pub fn count_arp_events(store: &Store, f: &HistoryFilter) -> Result<i64, DbError> {
    let w = event_where(f);
    count(
        store,
        &format!("SELECT COUNT(*) FROM arp_events {}", w.sql()),
        &w.params,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::tests::{dns_query, udp_frame};
    use crate::decode::{Decoder, LinkType};

    fn recorder(store: &Store) -> Arc<HistoryRecorder> {
        Arc::new(HistoryRecorder::with_options(
            store.clone(),
            100,
            Duration::from_secs(60),
            false,
        ))
    }

    fn arp_frame(
        opcode: u16,
        sender_mac: [u8; 6],
        sender_ip: [u8; 4],
        target_ip: [u8; 4],
    ) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&sender_mac);
        f.extend_from_slice(&[0x08, 0x06]);
        f.extend_from_slice(&[0, 1, 8, 0, 6, 4]);
        f.extend_from_slice(&opcode.to_be_bytes());
        f.extend_from_slice(&sender_mac);
        f.extend_from_slice(&sender_ip);
        f.extend_from_slice(&[0; 6]);
        f.extend_from_slice(&target_ip);
        f
    }

    fn parse(frame: &[u8], at: &str) -> Packet {
        Decoder::new(Default::default())
            .parse(frame, LinkType::Ethernet, "eth0", at)
            .expect("frame decodes")
    }

    #[test]
    fn dns_questions_and_answers_are_observed() {
        let packet = parse(
            &udp_frame(40000, 53, &dns_query("Example.COM.")),
            "2026-12-24T10:00:00Z",
        );
        let found = dns_observations(&packet);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].domain, "example.com");
        assert_eq!(found[0].answer, "");
        assert!(!found[0].is_response);

        let mut response = packet.clone();
        response.dns_records = Some(obj! {
            "is_response" => true,
            "rcode" => "NOERROR",
            "questions" => wsbuilder::arr![obj! { "name" => "example.com", "type" => "A" }],
            "answers" => wsbuilder::arr![
                obj! { "name" => "example.com", "type" => "A", "ttl" => 60, "data" => "93.184.216.34" },
                obj! { "name" => "", "type" => "A", "ttl" => 60, "data" => "1.1.1.1" },
            ],
        });
        let found = dns_observations(&response);
        assert_eq!(found.len(), 1, "a full answer does not repeat the question");
        assert_eq!(found[0].answer, "93.184.216.34");
        assert_eq!(found[0].ttl, Some(60));
        // The response travels resolver -> client.
        assert_eq!(found[0].client, response.dst_ip);

        response.dns_records = Some(obj! {
            "is_response" => true, "rcode" => "NXDOMAIN",
            "questions" => wsbuilder::arr![obj! { "name" => "nope.example", "type" => "AAAA" }],
            "answers" => Json::array(),
        });
        let found = dns_observations(&response);
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].record_type.as_str(), found[0].rcode.as_str()),
            ("AAAA", "NXDOMAIN")
        );
    }

    #[test]
    fn arp_claims_are_normalized() {
        assert_eq!(normalize_mac("AA-BB-CC-00-11-22"), "aa:bb:cc:00:11:22");
        assert_eq!(normalize_mac("ff:ff:ff:ff:ff:ff"), "");
        assert_eq!(normalize_mac("aa:bb:cc:00:11"), "");
        let mac = [0x00, 0x00, 0x0c, 1, 2, 3];
        let packet = parse(&arp_frame(2, mac, [10, 0, 0, 5], [10, 0, 0, 5]), "t");
        let obs = arp_observation(&packet).expect("claim");
        assert_eq!(obs.ip, "10.0.0.5");
        assert_eq!(obs.mac, "00:00:0c:01:02:03");
        assert_eq!(obs.operation, "reply");
        assert!(obs.gratuitous);
        // A probe claims nothing.
        let probe = parse(&arp_frame(1, mac, [0, 0, 0, 0], [10, 0, 0, 9]), "t");
        assert!(arp_observation(&probe).is_none());
    }

    #[test]
    fn recorder_aggregates_and_merges() {
        let store = Store::memory();
        let rec = recorder(&store);
        let query = parse(
            &udp_frame(40000, 53, &dns_query("example.com")),
            "2026-12-24T10:00:00Z",
        );
        for _ in 0..3 {
            rec.observe(&query);
        }
        let written = rec.flush();
        assert_eq!(written.get("dns").and_then(Json::as_i64), Some(1));
        rec.observe(&parse(
            &udp_frame(40000, 53, &dns_query("example.com")),
            "2026-12-24T11:00:00Z",
        ));
        rec.flush();
        let f = HistoryFilter {
            limit: 50,
            ..Default::default()
        };
        let rows = list_dns_history(&store, &f).unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.get("query_count").and_then(Json::as_i64), Some(4));
        assert_eq!(
            row.get("first_seen").and_then(Json::as_str),
            Some("2026-12-24T10:00:00Z")
        );
        assert_eq!(
            row.get("last_seen").and_then(Json::as_str),
            Some("2026-12-24T11:00:00Z")
        );
        assert_eq!(
            row.get("base_domain").and_then(Json::as_str),
            Some("example.com")
        );
        assert_eq!(
            row.get("clients").and_then(Json::as_array).map(Vec::len),
            Some(1)
        );
        assert!(row.get("clients_json").is_none());
        assert_eq!(count_dns_history(&store, &f).unwrap(), 1);

        let scoped = |parent: &str| HistoryFilter {
            parent: parent.into(),
            limit: 50,
            ..Default::default()
        };
        assert_eq!(
            count_dns_history(&store, &scoped("example.com")).unwrap(),
            1
        );
        assert_eq!(count_dns_history(&store, &scoped("ample.com")).unwrap(), 0);
        assert_eq!(count_dns_history(&store, &scoped("com")).unwrap(), 1);
    }

    #[test]
    fn arp_changes_become_events() {
        let store = Store::memory();
        let rec = recorder(&store);
        let xerox = [0x00, 0x00, 0x00, 1, 2, 3];
        let other = [0x00, 0x00, 0x0c, 9, 9, 9];
        rec.observe(&parse(
            &arp_frame(1, xerox, [10, 0, 0, 5], [10, 0, 0, 1]),
            "2026-12-24T10:00:00Z",
        ));
        rec.observe(&parse(
            &arp_frame(1, xerox, [10, 0, 0, 5], [10, 0, 0, 1]),
            "2026-12-24T10:00:01Z",
        ));
        rec.observe(&parse(
            &arp_frame(1, xerox, [10, 0, 0, 6], [10, 0, 0, 1]),
            "2026-12-24T10:00:02Z",
        ));
        rec.observe(&parse(
            &arp_frame(2, other, [10, 0, 0, 5], [10, 0, 0, 1]),
            "2026-12-24T10:00:03Z",
        ));
        let written = rec.flush();
        assert_eq!(written.get("events").and_then(Json::as_i64), Some(4));
        let f = HistoryFilter {
            limit: 50,
            ..Default::default()
        };
        let kinds: Vec<String> = list_arp_events(&store, &f)
            .unwrap()
            .iter()
            .map(|e| {
                e.get("kind")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_string()
            })
            .collect();
        assert_eq!(
            kinds,
            ["ip_mac_changed", "new_device", "mac_new_ip", "new_device"]
        );
        assert_eq!(count_arp_bindings(&store, &f).unwrap(), 3);
        assert_eq!(count_arp_devices(&store, &f).unwrap(), 2);
        let devices = list_arp_devices(&store, &f).unwrap();
        let first = devices
            .iter()
            .find(|d| d.get("mac").and_then(Json::as_str) == Some("00:00:00:01:02:03"))
            .unwrap();
        assert_eq!(first.get("ip_count").and_then(Json::as_i64), Some(2));
        assert_eq!(
            first.get("current_ip").and_then(Json::as_str),
            Some("10.0.0.6")
        );
        assert_eq!(
            first.get("mac_vendor").and_then(Json::as_str),
            Some("XEROX CORPORATION")
        );

        // Vendor search goes through the bundled registry.
        let search = |text: &str| HistoryFilter {
            search: text.into(),
            limit: 50,
            ..Default::default()
        };
        assert_eq!(count_arp_devices(&store, &search("xerox")).unwrap(), 1);
        assert_eq!(count_arp_bindings(&store, &search("xerox")).unwrap(), 2);
        assert_eq!(
            count_arp_devices(&store, &search("no such vendor zz")).unwrap(),
            0
        );
        assert!(count_arp_events(&store, &search("xerox")).unwrap() >= 3);

        // A restart learns the known bindings and reports nothing new.
        let again = recorder(&store);
        again.observe(&parse(
            &arp_frame(1, other, [10, 0, 0, 5], [10, 0, 0, 1]),
            "2026-12-24T10:00:04Z",
        ));
        assert_eq!(again.flush().get("events").and_then(Json::as_i64), Some(0));
    }

    #[test]
    fn arp_memory_is_bounded_and_reloads_the_newest() {
        let store = Store::memory();
        let mut rec =
            HistoryRecorder::with_options(store.clone(), 100, Duration::from_secs(60), false);
        rec.arp_state_limit = 2;
        let rec = Arc::new(rec);
        for last in 1..=4u8 {
            let mac = [0x00, 0x00, 0x0c, 0, 0, last];
            rec.observe(&parse(
                &arp_frame(1, mac, [10, 0, 0, last], [10, 0, 0, 1]),
                "2025-12-01T00:00:00Z",
            ));
        }
        assert!(rec.counters().arp_state_resets >= 1);
        assert!(lock(&rec.pending).mem.pairs <= rec.arp_state_limit + 3);
        rec.flush();

        // 10.0.0.9 moved from an old MAC to a new one: the reload must end
        // on the newest claim even when only the newest rows fit.
        store
            .db()
            .execute(
                "INSERT INTO arp_bindings (ip, mac, first_seen, last_seen) VALUES \
                 ('10.0.0.9', 'aa:aa:aa:00:00:01', '2026-01-01', '2026-01-01'), \
                 ('10.0.0.9', 'aa:aa:aa:00:00:02', '2026-02-01', '2026-02-01')",
                &[],
            )
            .unwrap();
        let pairs = arp_known_pairs(&store, 1).unwrap();
        assert_eq!(
            pairs,
            [("10.0.0.9".to_string(), "aa:aa:aa:00:00:02".to_string())]
        );
        let pairs = arp_known_pairs(&store, 100).unwrap();
        assert_eq!(
            pairs.last().map(|p| p.1.as_str()),
            Some("aa:aa:aa:00:00:02")
        );
    }

    #[test]
    fn a_reset_still_sees_the_bindings_on_record() {
        let store = Store::memory();
        let mut rec =
            HistoryRecorder::with_options(store.clone(), 100, Duration::from_secs(60), false);
        rec.arp_state_limit = 2;
        let rec = Arc::new(rec);
        let mac = |n: u8| [0x00, 0x00, 0x0c, 0, 0, n];
        let at = |second: u8| format!("2026-12-24T10:00:{second:02}Z");
        let claim = |m: u8, ip: u8, second: u8| {
            parse(
                &arp_frame(1, mac(m), [10, 0, 0, ip], [10, 0, 0, 254]),
                &at(second),
            )
        };
        rec.observe(&claim(1, 1, 0));
        rec.observe(&claim(2, 2, 1));
        assert_eq!(rec.flush().get("events").and_then(Json::as_i64), Some(2));

        // The limit is reached: the memory starts over, but the store still
        // knows 10.0.0.1 belongs to MAC 1, so a forged claim is a change.
        rec.observe(&claim(3, 3, 2));
        rec.observe(&claim(9, 1, 3));
        // A device on record is not new after a reset.
        rec.observe(&claim(2, 2, 4));
        assert!(rec.counters().arp_state_resets >= 1);
        rec.flush();
        let f = HistoryFilter {
            limit: 50,
            ..Default::default()
        };
        let mut kinds: Vec<String> = list_arp_events(&store, &f)
            .unwrap()
            .iter()
            .map(|e| {
                e.get("kind")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_string()
            })
            .collect();
        kinds.sort();
        assert_eq!(
            kinds,
            [
                "ip_mac_changed",
                "new_device",
                "new_device",
                "new_device",
                "new_device"
            ]
        );
        let changed = list_arp_events(
            &store,
            &HistoryFilter {
                kind: "ip_mac_changed".into(),
                limit: 5,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            changed[0].get("previous_mac").and_then(Json::as_str),
            Some("00:00:0c:00:00:01")
        );

        // One MAC claiming many addresses is bounded too.
        for ip in 10..20u8 {
            rec.observe(&claim(7, ip, 5));
        }
        assert!(lock(&rec.pending).mem.pairs <= 2);
    }

    #[test]
    fn disabled_history_records_nothing() {
        let store = Store::memory();
        store::set_history_config(&store, &obj! { "dns_enabled" => false }).unwrap();
        let rec = recorder(&store);
        rec.observe(&parse(
            &udp_frame(40000, 53, &dns_query("example.com")),
            "t",
        ));
        assert_eq!(rec.flush().get("dns").and_then(Json::as_i64), Some(0));
        assert_eq!(rec.counters().dns, 0);
    }

    #[test]
    fn pending_keys_are_bounded() {
        let store = Store::memory();
        let rec = Arc::new(HistoryRecorder::with_options(
            store.clone(),
            2,
            Duration::from_secs(60),
            false,
        ));
        for name in ["a.example", "b.example", "c.example"] {
            rec.observe(&parse(&udp_frame(40000, 53, &dns_query(name)), "t"));
        }
        assert_eq!(rec.counters().dropped, 1);
        assert_eq!(rec.flush().get("dns").and_then(Json::as_i64), Some(2));
    }
}
