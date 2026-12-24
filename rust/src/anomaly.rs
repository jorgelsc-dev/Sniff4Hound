//! Stateful, multi-packet detectors (Python `anomaly.py`): what a single
//! packet's rule cannot see, such as N events from one source within T
//! seconds or an IP whose MAC changes. Each one fires only while its
//! `mode: stateful` monitor exists and is enabled, and its hit is shaped like
//! a monitor hit plus a `detail`.
//!
//! Python kept every key it ever saw. Here each detector holds at most
//! [`MAX_KEYS`] keys: past that, keys with nothing inside their window are
//! dropped, and if that is not enough the detector starts over (counted in
//! [`AnomalyEngine::resets`]). A flood of spoofed sources therefore costs
//! bounded memory, at worst forgetting partial counts.
//!
//! Python checked `proto == "tcp"`/`"udp"`, but the decoder names a packet
//! after its service (a bare SYN to port 22 is `ssh`, a DNS query `dns`), so
//! the port scan, SYN flood, brute force and DNS flood detectors missed every
//! well-known port; they check the transport here. The rogue DHCP check
//! compared the message type with numbers, but it is decoded as a name
//! (`OFFER`, `ACK`), so it never fired either.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::decode::Packet;
use crate::detect::{Catalog, Hit};
use crate::rules::PacketView;

pub const MAX_KEYS: usize = 50_000;
const LOGIN_PORTS: [i64; 13] = [
    21, 22, 23, 25, 110, 143, 993, 995, 1433, 3306, 3389, 5432, 5900,
];
/// Python `AnomalyEngine._detectors`, in its order.
pub const FIXED_DETECTORS: [&str; 7] = [
    "builtin-arp-spoof",
    "builtin-icmp-flood",
    "builtin-port-scan",
    "builtin-syn-flood",
    "builtin-brute-force-login",
    "builtin-dns-query-flood",
    "builtin-dhcp-rogue-server",
];

fn env_secs(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default)
        .max(1)
}

/// Windows and thresholds (Python `settings.*`, same variables).
#[derive(Clone, Debug)]
pub struct Settings {
    pub icmp_window: u64,
    pub icmp_threshold: usize,
    pub arp_cooldown: u64,
    pub scan_window: u64,
    pub scan_ports: usize,
    pub syn_window: u64,
    pub syn_threshold: usize,
    pub brute_window: u64,
    pub brute_threshold: usize,
    pub dns_window: u64,
    pub dns_threshold: usize,
    pub dhcp_cooldown: u64,
}

impl Settings {
    pub fn from_env() -> Settings {
        let n = |name: &str, default: u64| env_secs(name, default);
        Settings {
            icmp_window: n("SNIFF4HOUND_ICMP_FLOOD_WINDOW_SECONDS", 5),
            icmp_threshold: n("SNIFF4HOUND_ICMP_FLOOD_THRESHOLD", 30) as usize,
            arp_cooldown: n("SNIFF4HOUND_ARP_SPOOF_COOLDOWN_SECONDS", 30),
            scan_window: n("SNIFF4HOUND_PORT_SCAN_WINDOW_SECONDS", 10),
            scan_ports: n("SNIFF4HOUND_PORT_SCAN_DISTINCT_PORTS_THRESHOLD", 15) as usize,
            syn_window: n("SNIFF4HOUND_SYN_FLOOD_WINDOW_SECONDS", 5),
            syn_threshold: n("SNIFF4HOUND_SYN_FLOOD_THRESHOLD", 50) as usize,
            brute_window: n("SNIFF4HOUND_BRUTE_FORCE_WINDOW_SECONDS", 30),
            brute_threshold: n("SNIFF4HOUND_BRUTE_FORCE_THRESHOLD", 8) as usize,
            dns_window: n("SNIFF4HOUND_DNS_QUERY_FLOOD_WINDOW_SECONDS", 10),
            dns_threshold: n("SNIFF4HOUND_DNS_QUERY_FLOOD_THRESHOLD", 60) as usize,
            dhcp_cooldown: n("SNIFF4HOUND_DHCP_ROGUE_SERVER_COOLDOWN_SECONDS", 60),
        }
    }
}

/// Per-key event times inside a window, with the bound described above.
#[derive(Default)]
struct Windows<T> {
    events: HashMap<String, VecDeque<(Instant, T)>>,
    last_alert: HashMap<String, Instant>,
    resets: u64,
}

impl<T> Windows<T> {
    /// Adds an event and returns the key's events still inside `window`.
    fn record(
        &mut self,
        key: &str,
        now: Instant,
        window: Duration,
        value: T,
    ) -> &mut VecDeque<(Instant, T)> {
        if !self.events.contains_key(key) && self.events.len() >= MAX_KEYS {
            self.events.retain(|_, e| {
                e.back()
                    .is_some_and(|(t, _)| now.duration_since(*t) < window)
            });
            self.last_alert
                .retain(|_, t| now.duration_since(*t) < window);
            if self.events.len() >= MAX_KEYS {
                self.events.clear();
                self.last_alert.clear();
                self.resets += 1;
            }
        }
        let events = self.events.entry(key.to_string()).or_default();
        events.push_back((now, value));
        while events
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) > window)
        {
            events.pop_front();
        }
        events
    }

    /// Python's per-key cooldown: false while the last alert is recent.
    fn cooled(&mut self, key: &str, now: Instant, cooldown: Duration) -> bool {
        if self
            .last_alert
            .get(key)
            .is_some_and(|t| now.duration_since(*t) < cooldown)
        {
            return false;
        }
        self.last_alert.insert(key.to_string(), now);
        true
    }
}

fn bare_syn(p: &Packet) -> bool {
    p.tcp_flags.contains("SYN") && !p.tcp_flags.contains("ACK")
}

#[derive(Default)]
struct State {
    arp_bindings: HashMap<String, String>,
    arp_alerts: HashMap<String, Instant>,
    icmp: Windows<()>,
    scan: Windows<i64>,
    syn: Windows<()>,
    brute: Windows<()>,
    dns: Windows<()>,
    dhcp_servers: HashSet<String>,
    dhcp_alert: Option<Instant>,
    generic: HashMap<String, Windows<()>>,
    resets: u64,
}

pub struct AnomalyEngine {
    settings: Settings,
    state: Mutex<State>,
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

impl State {
    fn arp_spoof(&mut self, p: &Packet, now: Instant, s: &Settings) -> Option<String> {
        if p.proto != "arp" || p.arp_opcode != 2 {
            return None;
        }
        let ip = p.src_ip.trim().to_string();
        let mac = p.eth_src.trim().to_lowercase();
        if ip.is_empty() || mac.is_empty() || ip == "0.0.0.0" {
            return None;
        }
        if mac == "ff:ff:ff:ff:ff:ff" || mac == "00:00:00:00:00:00" {
            return None;
        }
        let Some(known) = self.arp_bindings.get(&ip).cloned() else {
            if self.arp_bindings.len() >= MAX_KEYS {
                self.arp_bindings.clear();
                self.arp_alerts.clear();
                self.resets += 1;
            }
            self.arp_bindings.insert(ip, mac);
            return None;
        };
        if known == mac {
            return None;
        }
        self.arp_bindings.insert(ip.clone(), mac.clone());
        if self
            .arp_alerts
            .get(&ip)
            .is_some_and(|t| now.duration_since(*t) < secs(s.arp_cooldown))
        {
            return None;
        }
        self.arp_alerts.insert(ip.clone(), now);
        Some(format!("{ip} now claimed by {mac}, previously {known}"))
    }

    /// Python `_SlidingWindowFloodDetector._record`: fires and re-arms.
    fn flood(w: &mut Windows<()>, key: &str, now: Instant, window: u64, threshold: usize) -> bool {
        let events = w.record(key, now, secs(window), ());
        if events.len() >= threshold {
            events.clear();
            return true;
        }
        false
    }

    fn icmp(&mut self, p: &Packet, now: Instant, s: &Settings) -> Option<String> {
        if p.proto != "icmp" && p.proto != "icmpv6" {
            return None;
        }
        let key = p.src_ip.trim();
        if key.is_empty() {
            return None;
        }
        Self::flood(&mut self.icmp, key, now, s.icmp_window, s.icmp_threshold).then(|| {
            format!(
                "{key} sent {}+ ICMP packets within {}s",
                s.icmp_threshold, s.icmp_window
            )
        })
    }

    fn port_scan(&mut self, p: &Packet, now: Instant, s: &Settings) -> Option<String> {
        if p.transport != "tcp" && p.transport != "udp" {
            return None;
        }
        if p.transport == "tcp" && !bare_syn(p) {
            return None;
        }
        let src = p.src_ip.trim();
        if src.is_empty() || p.dst_port == 0 {
            return None;
        }
        let window = secs(s.scan_window);
        let events = self.scan.record(src, now, window, p.dst_port);
        let distinct: HashSet<i64> = events.iter().map(|(_, port)| *port).collect();
        if distinct.len() < s.scan_ports || !self.scan.cooled(src, now, window) {
            return None;
        }
        Some(format!(
            "{src} touched {} distinct ports within {}s",
            distinct.len(),
            s.scan_window
        ))
    }

    fn syn_flood(&mut self, p: &Packet, now: Instant, s: &Settings) -> Option<String> {
        if p.transport != "tcp" || !bare_syn(p) {
            return None;
        }
        let key = p.src_ip.trim();
        if key.is_empty() {
            return None;
        }
        Self::flood(&mut self.syn, key, now, s.syn_window, s.syn_threshold).then(|| {
            format!(
                "{key} sent {}+ bare TCP SYN packets within {}s",
                s.syn_threshold, s.syn_window
            )
        })
    }

    fn brute_force(&mut self, p: &Packet, now: Instant, s: &Settings) -> Option<String> {
        if p.transport != "tcp" || !bare_syn(p) || !LOGIN_PORTS.contains(&p.dst_port) {
            return None;
        }
        let (src, dst) = (p.src_ip.trim(), p.dst_ip.trim());
        if src.is_empty() || dst.is_empty() {
            return None;
        }
        let key = format!("{src}->{dst}:{}", p.dst_port);
        let window = secs(s.brute_window);
        let count = self.brute.record(&key, now, window, ()).len();
        if count < s.brute_threshold || !self.brute.cooled(&key, now, window) {
            return None;
        }
        Some(format!(
            "{src} attempted {count}+ connections to {dst}:{} within {}s",
            p.dst_port, s.brute_window
        ))
    }

    fn dns_flood(&mut self, p: &Packet, now: Instant, s: &Settings) -> Option<String> {
        if !["tcp", "udp"].contains(&p.transport.as_str()) || p.dst_port != 53 {
            return None;
        }
        let key = p.src_ip.trim();
        if key.is_empty() {
            return None;
        }
        Self::flood(&mut self.dns, key, now, s.dns_window, s.dns_threshold).then(|| {
            format!(
                "{key} sent {}+ DNS queries within {}s",
                s.dns_threshold, s.dns_window
            )
        })
    }

    fn dhcp_rogue(&mut self, p: &Packet, now: Instant, s: &Settings) -> Option<String> {
        let kind = p
            .detail("dhcp_msg_type")
            .unwrap_or("")
            .trim()
            .to_uppercase();
        if p.proto != "dhcp" || !["OFFER", "ACK"].contains(&kind.as_str()) {
            return None;
        }
        let src = p.src_ip.trim();
        if src.is_empty() {
            return None;
        }
        if self.dhcp_servers.len() < MAX_KEYS {
            self.dhcp_servers.insert(src.to_string());
        }
        if self.dhcp_servers.len() <= 1 {
            return None;
        }
        if self
            .dhcp_alert
            .is_some_and(|t| now.duration_since(t) < secs(s.dhcp_cooldown))
        {
            return None;
        }
        self.dhcp_alert = Some(now);
        let mut servers: Vec<&String> = self.dhcp_servers.iter().collect();
        servers.sort();
        let listed: Vec<&str> = servers.iter().map(|s| s.as_str()).collect();
        Some(format!(
            "{} distinct DHCP servers observed: {}",
            servers.len(),
            listed.join(", ")
        ))
    }
}

/// Python `_group_key`.
fn group_key(p: &Packet, spec: &str) -> String {
    let (src, dst, port) = (p.src_ip.trim(), p.dst_ip.trim(), p.dst_port);
    match spec {
        "dst_ip" => dst.to_string(),
        "src_ip+dst_port" if !src.is_empty() && port != 0 => format!("{src}:{port}"),
        "dst_ip+dst_port" if !dst.is_empty() && port != 0 => format!("{dst}:{port}"),
        "src_ip+dst_ip" if !src.is_empty() && !dst.is_empty() => format!("{src}->{dst}"),
        "src_ip+dst_port" | "dst_ip+dst_port" | "src_ip+dst_ip" => String::new(),
        _ => src.to_string(),
    }
}

impl AnomalyEngine {
    pub fn new(settings: Settings) -> AnomalyEngine {
        AnomalyEngine {
            settings,
            state: Mutex::new(State::default()),
        }
    }

    /// How many times a detector's state was dropped to stay bounded.
    pub fn resets(&self) -> u64 {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.resets
            + s.icmp.resets
            + s.scan.resets
            + s.syn.resets
            + s.brute.resets
            + s.dns.resets
            + s.generic.values().map(|w| w.resets).sum::<u64>()
    }

    /// Python `AnomalyEngine.evaluate`.
    pub fn evaluate(&self, view: &PacketView, catalog: &Catalog) -> Vec<Hit> {
        self.evaluate_at(view, catalog, Instant::now())
    }

    fn evaluate_at(&self, view: &PacketView, catalog: &Catalog, now: Instant) -> Vec<Hit> {
        let p = view.packet;
        let s = &self.settings;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut hits = Vec::new();
        for id in FIXED_DETECTORS {
            let Some(monitor) = catalog.get(id).filter(|m| m.stateful) else {
                continue;
            };
            let detail = match id {
                "builtin-arp-spoof" => state.arp_spoof(p, now, s),
                "builtin-icmp-flood" => state.icmp(p, now, s),
                "builtin-port-scan" => state.port_scan(p, now, s),
                "builtin-syn-flood" => state.syn_flood(p, now, s),
                "builtin-brute-force-login" => state.brute_force(p, now, s),
                "builtin-dns-query-flood" => state.dns_flood(p, now, s),
                _ => state.dhcp_rogue(p, now, s),
            };
            if let Some(detail) = detail {
                hits.push(monitor.hit(detail));
            }
        }
        for monitor in catalog.monitors.iter().filter(|m| {
            m.stateful && m.matcher.count_threshold > 0 && !FIXED_DETECTORS.contains(&m.id.as_str())
        }) {
            let (threshold, window) = (
                monitor.matcher.count_threshold,
                monitor.matcher.window_seconds,
            );
            if threshold <= 0 || window <= 0 || !monitor.matcher.matches(view) {
                continue;
            }
            let key = group_key(p, &monitor.matcher.group_by);
            if key.is_empty() {
                continue;
            }
            let windows = state.generic.entry(monitor.id.clone()).or_default();
            let window = secs(window as u64);
            let count = windows.record(&key, now, window, ()).len();
            if (count as i64) < threshold || !windows.cooled(&key, now, window) {
                continue;
            }
            hits.push(monitor.hit(format!(
                "{key}: {count}+ matches within {}s",
                window.as_secs()
            )));
        }
        // Monitors that left the catalog take their state with them.
        if state.generic.len() > catalog.monitors.len() {
            state.generic.retain(|id, _| catalog.get(id).is_some());
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::tests::{tcp_frame_between, udp_frame};
    use crate::decode::{Decoder, LinkType};
    use crate::detect::CompiledMonitor;
    use crate::rules::{normalize_match, Matcher};
    use wsbuilder::Json;

    fn parse(frame: &[u8]) -> Packet {
        Decoder::new(Default::default())
            .parse(frame, LinkType::Ethernet, "eth0", "t")
            .unwrap()
    }

    fn stateful(id: &str, m: &str) -> CompiledMonitor {
        CompiledMonitor {
            id: id.into(),
            name: id.into(),
            stateful: true,
            generated_signal: false,
            tag: String::new(),
            label: String::new(),
            severity: "high".into(),
            matcher: Matcher::compile(&normalize_match(&Json::parse(m).unwrap()).unwrap()),
        }
    }

    fn catalog() -> Catalog {
        Catalog::new(
            FIXED_DETECTORS
                .iter()
                .map(|id| stateful(id, r#"{"ports": [1]}"#))
                .chain([stateful(
                    "custom-burst",
                    r#"{"ports": [8443], "count_threshold": 3, "window_seconds": 10, "group_by": "src_ip+dst_port"}"#,
                )])
                .collect(),
        )
    }

    fn syn(src: &str, port: u16) -> Packet {
        let ip: std::net::Ipv4Addr = src.parse().unwrap();
        parse(&tcp_frame_between(
            ip.octets(),
            [10, 0, 0, 2],
            40000,
            port,
            0x02,
            b"",
        ))
    }

    #[test]
    fn port_scan_brute_force_and_syn_flood() {
        let engine = AnomalyEngine::new(Settings::from_env());
        let cat = catalog();
        let now = Instant::now();
        let ids = |p: &Packet| -> Vec<String> {
            engine
                .evaluate_at(&PacketView::new(p), &cat, now)
                .into_iter()
                .map(|h| h.monitor_id)
                .collect()
        };
        assert_eq!(syn("10.0.0.7", 22).proto, "ssh", "named after the port");
        let mut fired = Vec::new();
        for port in 1000..1015 {
            fired.extend(ids(&syn("10.0.0.9", port)));
        }
        assert_eq!(fired, vec!["builtin-port-scan"], "15 distinct ports once");
        let mut brute = Vec::new();
        for _ in 0..8 {
            brute.extend(ids(&syn("10.0.0.7", 22)));
        }
        assert_eq!(brute, vec!["builtin-brute-force-login"]);
        let hit = engine
            .evaluate_at(&PacketView::new(&syn("10.0.0.7", 22)), &cat, now)
            .len();
        assert_eq!(hit, 0, "brute force is in cooldown");
        let mut generic = Vec::new();
        for _ in 0..3 {
            generic.extend(engine.evaluate_at(&PacketView::new(&syn("10.0.0.5", 8443)), &cat, now));
        }
        assert_eq!(generic.len(), 1);
        assert_eq!(generic[0].monitor_id, "custom-burst");
        assert_eq!(generic[0].detail, "10.0.0.5:8443: 3+ matches within 10s");
    }

    #[test]
    fn dns_flood_counts_decoded_queries() {
        let engine = AnomalyEngine::new(Settings::from_env());
        let cat = catalog();
        let now = Instant::now();
        let query = parse(&udp_frame(
            40000,
            53,
            &crate::decode::tests::dns_query("a.example"),
        ));
        assert_eq!(query.proto, "dns");
        let hits: Vec<Hit> = (0..60)
            .flat_map(|_| engine.evaluate_at(&PacketView::new(&query), &cat, now))
            .collect();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].monitor_id, "builtin-dns-query-flood");
    }

    #[test]
    fn disabled_or_absent_detectors_stay_quiet_and_state_is_bounded() {
        let engine = AnomalyEngine::new(Settings::from_env());
        let empty = Catalog::new(Vec::new());
        let now = Instant::now();
        for port in 1000..1100 {
            assert!(engine
                .evaluate_at(&PacketView::new(&syn("10.0.0.9", port)), &empty, now)
                .is_empty());
        }
        let cat = catalog();
        for i in 0..(MAX_KEYS + 10) {
            let src = format!("10.{}.{}.{}", (i >> 16) & 255, (i >> 8) & 255, i & 255);
            engine.evaluate_at(&PacketView::new(&syn(&src, 80)), &cat, now);
        }
        let state = engine.state.lock().unwrap();
        assert!(state.scan.events.len() <= MAX_KEYS && state.syn.events.len() <= MAX_KEYS);
        assert!(state.scan.resets >= 1);
    }
}
