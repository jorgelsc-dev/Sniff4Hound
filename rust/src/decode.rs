//! Frame decoder ported from the Python `sniffer.py`: Ethernet (VLAN, LLC,
//! SNAP), raw IPv4/IPv6, ARP, STP, TCP, UDP, SCTP, ICMP, IGMP, GRE, ESP and
//! AH, plus the cleartext the analyst cares about: DNS, the HTTP request
//! line and Host, and the TLS SNI. A packet keeps the field names of the
//! `packets` table so it is persisted and broadcast unchanged.
//!
//! Application payloads are decoded by [`crate::appdecode`]: the parsers
//! that claim a packet by port (DHCP, NBNS, SNMP, Syslog, TFTP, RADIUS,
//! Modbus, DNP3, MQTT) and, for whatever `classify_tcp`/`classify_udp`
//! names, the content decoders (TLS, SSH, HTTP, NTP, SMB, LDAP, LLDP...).

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use wsbuilder::{obj, Json};

use crate::appdecode::{self, Fields, DETAIL_KEYS};
use crate::text::{
    bytes_to_text_preview, hex_preview, is_printable_payload, HEX_PREVIEW_BYTES,
    PAYLOAD_TEXT_MAX_CHARS,
};

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_VLAN: [u16; 3] = [0x8100, 0x88A8, 0x9100];
const ETHERNET_MAX_PAYLOAD_LENGTH: u16 = 1500;
const STP_MULTICAST_MAC: &str = "01:80:c2:00:00:00";
const TLS_FLOW_MEMORY_CAP: usize = 20000;

/// One decoded frame, with the column names of the `packets` table.
#[derive(Clone, Debug, Default)]
pub struct Packet {
    pub interface: String,
    pub eth_src: String,
    pub eth_dst: String,
    pub eth_type: i64,
    pub ip_version: i64,
    pub src_ip: String,
    pub dst_ip: String,
    pub proto: String,
    pub transport: String,
    pub src_port: i64,
    pub dst_port: i64,
    pub ttl: i64,
    pub hop_limit: i64,
    pub length: i64,
    pub payload_len: i64,
    pub state: String,
    pub scan_state: String,
    pub tcp_flags: String,
    pub icmp_type: i64,
    pub icmp_code: i64,
    pub arp_opcode: i64,
    pub summary: String,
    pub payload_text: String,
    pub payload_hex: String,
    pub banner_text: String,
    pub direction: String,
    pub domain: String,
    pub domain_source: String,
    pub http_method: String,
    pub http_path: String,
    pub http_host: String,
    pub flow_key: String,
    pub raw_packet: Vec<u8>,
    pub created_at: String,
    /// Decoder extras persisted in `details_json` (Python `DETAIL_KEYS`).
    pub details: Vec<(&'static str, String)>,
    /// Parsed DNS message, sent to the console but not stored as a column.
    pub dns_records: Option<Json>,
    pub parse_error: String,
}

impl Packet {
    fn new(now: &str, interface: &str, data: &[u8], payload: &[u8]) -> Packet {
        Packet {
            interface: interface.trim().to_string(),
            proto: "unknown".into(),
            length: data.len() as i64,
            state: "unknown".into(),
            scan_state: "active".into(),
            payload_hex: hex_preview(payload, HEX_PREVIEW_BYTES),
            direction: "unknown".into(),
            raw_packet: data.to_vec(),
            created_at: now.to_string(),
            ..Packet::default()
        }
    }

    pub fn detail(&self, key: &str) -> Option<&str> {
        self.details
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.as_str())
    }

    fn set_detail(&mut self, key: &'static str, value: impl Into<String>) {
        let value: String = value.into();
        if value.is_empty() {
            return;
        }
        let value: String = value.chars().take(200).collect();
        match self.details.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 = value,
            None => self.details.push((key, value)),
        }
    }

    /// Merge a decoder's fields (Python `_apply_app_decoder`): columns are
    /// overwritten, `DETAIL_KEYS` extras stored, empty values skipped.
    fn apply_fields(&mut self, fields: Fields) {
        for (key, value) in fields {
            if value.is_empty() {
                continue;
            }
            match key {
                "proto" => self.proto = value,
                "summary" => self.summary = value,
                "banner_text" => self.banner_text = value,
                "payload_text" => self.payload_text = value,
                "http_method" => self.http_method = value,
                "http_path" => self.http_path = value,
                "http_host" => self.http_host = value,
                _ if DETAIL_KEYS.contains(&key) => self.set_detail(key, value),
                _ => {}
            }
        }
    }

    pub fn details_json(&self) -> Json {
        let mut out = Json::object();
        for (key, value) in &self.details {
            out.set(key, value.as_str());
        }
        out
    }

    /// Text the whitelist's domain/path entries look into (Python
    /// `build_packet_text`): never the addresses.
    pub fn packet_text(&self) -> String {
        [
            &self.summary,
            &self.payload_text,
            &self.domain,
            &self.http_host,
            &self.http_path,
            &self.http_method,
        ]
        .iter()
        .filter(|v| !v.is_empty())
        .map(|v| v.as_str())
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
    }

    /// The packet as the console's live feed expects it (no raw bytes).
    pub fn to_json(&self) -> Json {
        let mut out = obj! {
            "session_id" => 0,
            "flow_key" => self.flow_key.as_str(),
            "interface" => self.interface.as_str(),
            "direction" => self.direction.as_str(),
            "eth_src" => self.eth_src.as_str(),
            "eth_dst" => self.eth_dst.as_str(),
            "eth_type" => self.eth_type,
            "ip_version" => self.ip_version,
            "src_ip" => self.src_ip.as_str(),
            "dst_ip" => self.dst_ip.as_str(),
            "proto" => self.proto.as_str(),
            "transport" => self.transport.as_str(),
            "src_port" => self.src_port,
            "dst_port" => self.dst_port,
            "ttl" => self.ttl,
            "hop_limit" => self.hop_limit,
            "length" => self.length,
            "payload_len" => self.payload_len,
            "state" => self.state.as_str(),
            "scan_state" => self.scan_state.as_str(),
            "tcp_flags" => self.tcp_flags.as_str(),
            "icmp_type" => self.icmp_type,
            "icmp_code" => self.icmp_code,
            "arp_opcode" => self.arp_opcode,
            "summary" => self.summary.as_str(),
            "payload_text" => self.payload_text.as_str(),
            "banner_text" => self.banner_text.as_str(),
            "domain" => self.domain.as_str(),
            "domain_source" => self.domain_source.as_str(),
            "http_method" => self.http_method.as_str(),
            "http_path" => self.http_path.as_str(),
            "http_host" => self.http_host.as_str(),
            "created_at" => self.created_at.as_str(),
        };
        for (key, value) in &self.details {
            out.set(key, value.as_str());
        }
        if let Some(records) = &self.dns_records {
            out.set("dns_records", records.clone());
        }
        out
    }
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub fn format_mac(raw: &[u8]) -> String {
    raw.iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn ipv4(b: &[u8]) -> String {
    Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string()
}

fn ipv6(b: &[u8]) -> String {
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&b[..16]);
    Ipv6Addr::from(octets).to_string()
}

/// Python `stable_flow_key`: both directions of a conversation share it.
pub fn stable_flow_key(
    proto: &str,
    src_ip: &str,
    src_port: i64,
    dst_ip: &str,
    dst_port: i64,
) -> String {
    let left = format!("{src_ip}:{src_port}");
    let right = format!("{dst_ip}:{dst_port}");
    let (a, b) = if left <= right {
        (left, right)
    } else {
        (right, left)
    };
    let proto = proto.trim().to_lowercase();
    let proto = if proto.is_empty() {
        "unknown".to_string()
    } else {
        proto
    };
    format!("{proto}|{a}|{b}")
}

// ------------------------------------------------------- protocol tables

fn ip_protocol_name(number: u8) -> &'static str {
    match number {
        4 => "ipip",
        8 => "egp",
        33 => "dccp",
        46 => "rsvp",
        88 => "eigrp",
        89 => "ospf",
        103 => "pim",
        112 => "vrrp",
        115 => "l2tp",
        136 => "udplite",
        _ => "",
    }
}

fn ether_protocol_name(eth_type: u16) -> &'static str {
    match eth_type {
        0x88CC => "lldp",
        0x888E => "eapol",
        0x8863 | 0x8864 => "pppoe",
        0x8847 => "mpls",
        0x8892 => "profinet",
        0x88A4 => "ethercat",
        0x9000 => "loop",
        0x0842 => "wol",
        _ => "",
    }
}

fn snap_protocol_name(oui: &[u8], id: u16) -> &'static str {
    match (oui, id) {
        ([0, 0, 0x0c], 0x2000) => "cdp",
        ([0, 0, 0x0c], 0x2004) => "dtp",
        ([0, 0, 0x0c], 0x010B) => "pvstp",
        _ => "",
    }
}

fn llc_sap_name(sap: u8) -> &'static str {
    match sap {
        0x00 => "null",
        0x02 => "llc-sublayer-mgmt",
        0x06 => "ip",
        0x0E => "proway-nm",
        0x42 => "stp",
        0x4E => "mms",
        0x7E => "x25",
        0x80 => "xns",
        0x86 => "nestar",
        0x8E => "proway",
        0x98 => "arp",
        0xAA => "snap",
        0xBC => "vines",
        0xE0 => "ipx",
        0xF0 => "netbios",
        0xF4 => "lan-mgmt",
        0xFE => "osi",
        0xFF => "ipx-raw",
        _ => "",
    }
}

pub fn tcp_port_protocol(port: i64) -> &'static str {
    match port {
        21 | 2121 => "ftp",
        20 => "ftp-data",
        22 | 2222 | 8022 => "ssh",
        23 | 2323 => "telnet",
        25 | 587 | 2525 => "smtp",
        465 => "smtps",
        43 => "whois",
        79 => "finger",
        80 | 8000 | 8008 | 8080 | 8081 | 8888 => "http",
        88 => "kerberos",
        110 => "pop3",
        995 => "pop3s",
        111 => "rpcbind",
        119 => "nntp",
        135 => "msrpc",
        139 | 445 => "smb",
        143 => "imap",
        993 => "imaps",
        179 => "bgp",
        389 | 3268 => "ldap",
        443 | 8443 | 9443 => "tls",
        636 | 3269 => "ldaps",
        873 => "rsync",
        1080 => "socks",
        1433 => "mssql",
        1521 => "oracle",
        1723 => "pptp",
        3128 => "http-proxy",
        3306 | 3307 => "mysql",
        3389 | 3390 => "rdp",
        5060 | 5061 => "sip",
        5222 | 5269 => "xmpp",
        5432 | 5433 => "postgres",
        5672 => "amqp",
        5900..=5903 => "vnc",
        6379 | 6380 => "redis",
        6667 | 6697 => "irc",
        9200 => "elasticsearch",
        9418 => "git",
        11211 => "memcached",
        27017 => "mongodb",
        1883 | 8883 => "mqtt",
        502 => "modbus",
        20000 => "dnp3",
        47808 => "bacnet",
        102 => "s7comm",
        _ => "",
    }
}

pub fn udp_port_protocol(port: i64) -> &'static str {
    match port {
        53 => "dns",
        67 | 68 => "dhcp",
        546 | 547 => "dhcpv6",
        69 => "tftp",
        88 => "kerberos",
        123 => "ntp",
        137 => "nbns",
        138 => "nbdgm",
        161 | 162 => "snmp",
        177 => "xdmcp",
        500 | 4500 => "isakmp",
        514 => "syslog",
        520 | 521 => "rip",
        623 => "ipmi",
        1194 => "openvpn",
        1701 => "l2tp",
        1812 | 1813 => "radius",
        1900 => "ssdp",
        3478 | 3479 => "stun",
        4789 => "vxlan",
        5060 | 5061 => "sip",
        5353 => "mdns",
        5355 => "llmnr",
        6081 => "geneve",
        5683 | 5684 => "coap",
        51820 => "wireguard",
        47808 => "bacnet",
        443 => "quic",
        _ => "",
    }
}

/// Destination first: it names the service being addressed.
fn port_protocol(table: fn(i64) -> &'static str, src: i64, dst: i64) -> &'static str {
    [dst, src]
        .into_iter()
        .map(table)
        .find(|n| !n.is_empty())
        .unwrap_or("")
}

fn starts_with_any(data: &[u8], prefixes: &[&[u8]]) -> bool {
    prefixes.iter().any(|p| data.starts_with(p))
}

const HTTP_PREFIXES: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"TRACE ",
    b"CONNECT ",
    b"HTTP/",
];
const SSDP_PREFIXES: &[&[u8]] = &[
    b"M-SEARCH ",
    b"NOTIFY ",
    b"HTTP/1.1 200 OK\r\nCACHE-CONTROL",
];
const SIP_PREFIXES: &[&[u8]] = &[
    b"INVITE ",
    b"REGISTER ",
    b"SUBSCRIBE ",
    b"BYE ",
    b"CANCEL ",
    b"ACK ",
    b"OPTIONS sip:",
    b"SIP/2.0",
];

/// TLS record header (handshake, data, alert, change-cipher-spec).
pub fn looks_like_tls_record(p: &[u8]) -> bool {
    p.len() >= 3 && (0x14..=0x17).contains(&p[0]) && p[1] == 0x03 && p[2] <= 0x04
}

fn looks_like_quic(p: &[u8]) -> bool {
    if p.len() < 5 || p[0] & 0x80 == 0 || p[0] & 0x40 == 0 {
        return false;
    }
    let version = be32(p, 1);
    version == 0 || [0x0000, 0x0001, 0xFF00, 0xFACE].contains(&(version >> 16))
}

pub fn classify_tcp(src: i64, dst: i64, data: &[u8]) -> &'static str {
    if !data.is_empty() {
        if looks_like_tls_record(data) {
            return "tls";
        }
        if data.starts_with(b"SSH-") {
            return "ssh";
        }
        if starts_with_any(data, SIP_PREFIXES) {
            return "sip";
        }
        if starts_with_any(data, HTTP_PREFIXES) {
            return "http";
        }
        if data.starts_with(b"RFB ") {
            return "vnc";
        }
        if data.len() >= 2 && data[0] == 0xff && (0xFB..=0xFE).contains(&data[1]) {
            return "telnet";
        }
        let head = &data[..data.len().min(8)];
        if head.windows(4).any(|w| w == b"\xfeSMB" || w == b"\xffSMB") {
            return "smb";
        }
    }
    port_protocol(tcp_port_protocol, src, dst)
}

pub fn classify_udp(src: i64, dst: i64, data: &[u8]) -> &'static str {
    if !data.is_empty() {
        if starts_with_any(data, SSDP_PREFIXES) {
            return "ssdp";
        }
        if starts_with_any(data, SIP_PREFIXES) {
            return "sip";
        }
        if looks_like_quic(data) {
            return "quic";
        }
    }
    port_protocol(udp_port_protocol, src, dst)
}

// ---------------------------------------------------------- app payloads

/// Python `extract_http_request`: method, path and Host of a request line.
pub fn extract_http_request(text: &str) -> (String, String, String) {
    const METHODS: &[&str] = &[
        "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE",
    ];
    let line = text.trim();
    let Some((method, rest)) = line.split_once(|c: char| c.is_whitespace()) else {
        return Default::default();
    };
    let upper = method.to_ascii_uppercase();
    if !METHODS.contains(&upper.as_str()) {
        return Default::default();
    }
    let rest = rest.trim_start();
    let Some((path, after)) = rest.split_once(|c: char| c.is_whitespace()) else {
        return Default::default();
    };
    let after = after.trim_start();
    let version = after.as_bytes();
    let ok = version.len() >= 8
        && version[..5].eq_ignore_ascii_case(b"HTTP/")
        && version[5].is_ascii_digit()
        && version[6] == b'.'
        && version[7].is_ascii_digit();
    if !ok {
        return Default::default();
    }
    (upper, path.trim().to_string(), http_host_header(text))
}

/// `Host:` preceded by start, CR, LF or a space (the text is flattened).
fn http_host_header(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 5 <= bytes.len() {
        let boundary = i == 0 || matches!(bytes[i - 1], b'\r' | b'\n' | b' ');
        if boundary && bytes[i..i + 5].eq_ignore_ascii_case(b"host:") {
            let mut j = i + 5;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            let end = bytes[j..]
                .iter()
                .position(|b| matches!(b, b'\r' | b'\n' | b' '))
                .map_or(bytes.len(), |p| j + p);
            if end > j {
                return text[j..end].trim().to_string();
            }
        }
        i += 1;
    }
    String::new()
}

/// Python `extract_tls_sni`: server name of a ClientHello.
pub fn extract_tls_sni(p: &[u8]) -> String {
    if p.len() < 44 || p[0] != 0x16 || p[5] != 0x01 {
        return String::new();
    }
    let mut pos = 9 + 2 + 32;
    if pos >= p.len() {
        return String::new();
    }
    pos += 1 + p[pos] as usize;
    if pos + 2 > p.len() {
        return String::new();
    }
    pos += 2 + be16(p, pos) as usize;
    if pos >= p.len() {
        return String::new();
    }
    pos += 1 + p[pos] as usize;
    if pos + 2 > p.len() {
        return String::new();
    }
    let total = be16(p, pos) as usize;
    pos += 2;
    let end = (pos + total).min(p.len());
    while pos + 4 <= end {
        let ext_type = be16(p, pos);
        let ext_len = be16(p, pos + 2) as usize;
        let start = pos + 4;
        if ext_type == 0 && start + 2 <= end {
            let q = start + 2;
            if q + 3 <= end {
                let name_type = p[q];
                let name_len = be16(p, q + 1) as usize;
                let q = q + 3;
                if name_type == 0 && q + name_len <= end {
                    let name = &p[q..q + name_len];
                    if name.is_ascii() {
                        return String::from_utf8_lossy(name).trim().to_lowercase();
                    }
                }
            }
            return String::new();
        }
        pos = start + ext_len;
    }
    String::new()
}

fn dns_qtype_name(qtype: u16) -> String {
    match qtype {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        255 => "ANY".into(),
        other => other.to_string(),
    }
}

fn dns_rcode_name(rcode: u16) -> String {
    match rcode {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        other => other.to_string(),
    }
}

/// A (possibly compressed) name at `offset`, and where the caller resumes.
fn read_dns_name(p: &[u8], offset: usize) -> (String, usize) {
    let mut labels: Vec<String> = Vec::new();
    let mut jumps = 0;
    let mut resume: Option<usize> = None;
    let mut pos = offset;
    loop {
        if pos >= p.len() {
            break;
        }
        let len = p[pos] as usize;
        if len == 0 {
            pos += 1;
            resume.get_or_insert(pos);
            break;
        }
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= p.len() {
                break;
            }
            let pointer = ((len & 0x3F) << 8) | p[pos + 1] as usize;
            resume.get_or_insert(pos + 2);
            jumps += 1;
            if jumps > 20 || pointer >= p.len() || pointer == pos {
                break;
            }
            pos = pointer;
            continue;
        }
        pos += 1;
        if pos + len > p.len() {
            break;
        }
        // latin-1 for non-ASCII labels, like the Python fallback.
        labels.push(p[pos..pos + len].iter().map(|b| *b as char).collect());
        pos += len;
        if labels.len() > 128 {
            break;
        }
    }
    let name = labels.join(".").trim_matches('.').to_lowercase();
    (name, resume.unwrap_or(pos))
}

fn dns_rdata_preview(rtype: u16, rdata: &[u8], full: &[u8], offset: usize) -> String {
    match rtype {
        1 if rdata.len() == 4 => ipv4(rdata),
        28 if rdata.len() == 16 => ipv6(rdata),
        2 | 5 | 12 => read_dns_name(full, offset).0,
        16 => {
            let mut texts = Vec::new();
            let mut pos = 0;
            while pos < rdata.len() {
                let len = rdata[pos] as usize;
                pos += 1;
                let end = (pos + len).min(rdata.len());
                texts.push(
                    rdata[pos..end]
                        .iter()
                        .map(|b| if b.is_ascii() { *b as char } else { '\u{FFFD}' })
                        .collect::<String>(),
                );
                pos += len;
            }
            texts.join(" ")
        }
        _ => hex_preview(rdata, 32),
    }
}

struct DnsQuestion {
    name: String,
    qtype: u16,
}

struct DnsAnswer {
    name: String,
    qtype: u16,
    ttl: u32,
    rdata: String,
}

#[derive(Default)]
struct DnsMessage {
    is_response: bool,
    rcode: u16,
    questions: Vec<DnsQuestion>,
    answers: Vec<DnsAnswer>,
}

/// Python `parse_dns_message`: questions and answers, queries and replies.
fn parse_dns_message(p: &[u8]) -> DnsMessage {
    let mut msg = DnsMessage::default();
    if p.len() < 12 {
        return msg;
    }
    let flags = be16(p, 2);
    msg.is_response = flags & 0x8000 != 0;
    msg.rcode = flags & 0x000F;
    let qdcount = be16(p, 4).min(32);
    let ancount = be16(p, 6).min(32);
    let mut offset = 12;
    for _ in 0..qdcount {
        if offset >= p.len() {
            break;
        }
        let (name, next) = read_dns_name(p, offset);
        offset = next;
        if offset + 4 > p.len() {
            break;
        }
        let qtype = be16(p, offset);
        offset += 4;
        msg.questions.push(DnsQuestion { name, qtype });
    }
    for _ in 0..ancount {
        if offset >= p.len() {
            break;
        }
        let (name, next) = read_dns_name(p, offset);
        offset = next;
        if offset + 10 > p.len() {
            break;
        }
        let rtype = be16(p, offset);
        let ttl = be32(p, offset + 4);
        let rdlength = be16(p, offset + 8) as usize;
        offset += 10;
        let rdata: &[u8] = if offset + rdlength <= p.len() {
            &p[offset..offset + rdlength]
        } else {
            &[]
        };
        let preview = dns_rdata_preview(rtype, rdata, p, offset);
        offset += rdlength;
        msg.answers.push(DnsAnswer {
            name,
            qtype: rtype,
            ttl,
            rdata: preview,
        });
    }
    msg
}

fn dns_summary(prefix: &str, msg: &DnsMessage) -> String {
    let mut base = match msg.questions.first() {
        Some(q) => format!(
            "{prefix} {} {} {}",
            if msg.is_response { "response" } else { "query" },
            q.name,
            dns_qtype_name(q.qtype)
        ),
        None => format!("{prefix} message"),
    };
    if msg.is_response {
        if let Some(answer) = msg.answers.first() {
            base.push_str(&format!(" -> {}", answer.rdata));
        }
        if msg.rcode != 0 {
            base.push_str(&format!(" [{}]", dns_rcode_name(msg.rcode)));
        }
    }
    base
}

// ---------------------------------------------------------------- decoder

/// What the capture socket puts in front of the IP header. It is read from
/// the interface (`/sys/class/net/<name>/type`), never guessed from the
/// frame bytes, so a crafted Ethernet frame cannot pass as raw IP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkType {
    /// Ethernet header (`ARPHRD_ETHER`, and `ARPHRD_LOOPBACK` on Linux).
    Ethernet,
    /// No link layer: tun, PPP, IP-in-IP and SIT tunnels, `rawip`.
    RawIp,
    /// Interface type unknown: decide from the frame, strictly.
    Unknown,
}

impl LinkType {
    pub fn from_arphrd(kind: u32) -> LinkType {
        match kind {
            1 | 772 => LinkType::Ethernet,
            512 | 519 | 768 | 769 | 776 | 65534 => LinkType::RawIp,
            _ => LinkType::Unknown,
        }
    }

    pub fn of_interface(name: &str) -> LinkType {
        if name.is_empty() || name.contains('/') || name.starts_with('.') {
            return LinkType::Unknown;
        }
        std::fs::read_to_string(format!("/sys/class/net/{name}/type"))
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok())
            .map_or(LinkType::Unknown, LinkType::from_arphrd)
    }

    /// The IP version of a frame with no link layer, or `None` to decode
    /// it as Ethernet.
    fn raw_ip_version(self, d: &[u8]) -> Option<u8> {
        match self {
            LinkType::Ethernet => None,
            LinkType::RawIp => match d.first().map(|b| b >> 4) {
                Some(6) => Some(6),
                Some(_) => Some(4),
                None => None,
            },
            LinkType::Unknown if looks_like_raw_ipv4(d) => Some(4),
            LinkType::Unknown if looks_like_raw_ipv6(d) => Some(6),
            LinkType::Unknown => None,
        }
    }
}

/// The transport endpoints of a frame, read from the headers alone.
#[derive(Debug, PartialEq, Eq)]
pub struct Endpoints {
    pub tcp: bool,
    pub src: String,
    pub src_port: u16,
    pub dst: String,
    pub dst_port: u16,
}

/// Shared by every capture thread: the host's addresses (for direction)
/// and the TCP flows already seen carrying TLS.
pub struct Decoder {
    local_ips: HashSet<String>,
    tls_flows: Mutex<HashSet<String>>,
}

impl Decoder {
    /// Whether `ip` is one of this host's addresses.
    pub fn is_local(&self, ip: &str) -> bool {
        self.local_ips.contains(ip)
    }

    pub fn new(local_ips: HashSet<String>) -> Decoder {
        Decoder {
            local_ips,
            tls_flows: Mutex::new(HashSet::new()),
        }
    }

    /// Python `parse_packet`; `None` only for an empty or sub-Ethernet frame.
    pub fn parse(&self, data: &[u8], link: LinkType, interface: &str, now: &str) -> Option<Packet> {
        if data.is_empty() {
            return None;
        }
        match link.raw_ip_version(data) {
            Some(6) => {
                let mut packet = Packet::new(now, interface, data, data);
                packet.eth_type = ETHERTYPE_IPV6 as i64;
                self.parse_ipv6(&mut packet, data);
                return Some(self.finalize(packet));
            }
            Some(_) => {
                let mut packet = Packet::new(now, interface, data, data);
                packet.eth_type = ETHERTYPE_IPV4 as i64;
                self.parse_ipv4(&mut packet, data);
                return Some(self.finalize(packet));
            }
            None => {}
        }
        if data.len() < 14 {
            return None;
        }
        let mut eth_type = be16(data, 12);
        let mut offset = 14;
        while ETHERTYPE_VLAN.contains(&eth_type) && data.len() >= offset + 4 {
            eth_type = be16(data, offset + 2);
            offset += 4;
        }
        let payload = &data[offset..];
        let mut packet = Packet::new(now, interface, data, payload);
        packet.eth_dst = format_mac(&data[0..6]);
        packet.eth_src = format_mac(&data[6..12]);
        packet.eth_type = eth_type as i64;
        match eth_type {
            ETHERTYPE_IPV4 => self.parse_ipv4(&mut packet, payload),
            ETHERTYPE_IPV6 => self.parse_ipv6(&mut packet, payload),
            ETHERTYPE_ARP => self.parse_arp(&mut packet, payload),
            _ if packet.eth_dst == STP_MULTICAST_MAC && payload.starts_with(b"\x42\x42\x03") => {
                packet.proto = "stp".into();
                packet.summary = "STP BPDU".into();
                packet.payload_text = self.interpret(&mut packet, payload);
                packet.banner_text = or(&packet.payload_text, &packet.summary);
            }
            _ if eth_type <= ETHERNET_MAX_PAYLOAD_LENGTH => {
                self.parse_llc(&mut packet, payload, eth_type)
            }
            _ => {
                let named = ether_protocol_name(eth_type);
                if named.is_empty() {
                    packet.summary =
                        format!("EtherType 0x{eth_type:04x} payload {} bytes", payload.len());
                } else {
                    packet.proto = named.into();
                    packet.summary = format!(
                        "{} frame from {} ({} bytes)",
                        named.to_uppercase(),
                        packet.eth_src,
                        payload.len()
                    );
                    if let Some(fields) = appdecode::decode(named, payload) {
                        packet.apply_fields(fields);
                    }
                }
                packet.payload_text = self.interpret(&mut packet, payload);
                packet.banner_text = packet.payload_text.clone();
            }
        }
        Some(self.finalize(packet))
    }

    /// A frame the parser rejected, still recorded (Python
    /// `_build_unparseable_packet`).
    pub fn unparseable(&self, data: &[u8], interface: &str, now: &str, reason: &str) -> Packet {
        let mut packet = Packet::new(now, interface, data, data);
        packet.proto = "unparseable".into();
        packet.parse_error = reason.to_string();
        packet.summary = format!("Unparseable frame ({}B): {reason}", data.len());
        packet.banner_text = packet.summary.clone();
        self.finalize(packet)
    }

    fn finalize(&self, mut packet: Packet) -> Packet {
        let src = if packet.src_ip.is_empty() {
            &packet.eth_src
        } else {
            &packet.src_ip
        };
        let dst = if packet.dst_ip.is_empty() {
            &packet.eth_dst
        } else {
            &packet.dst_ip
        };
        let src = if src.is_empty() {
            "unknown"
        } else {
            src.as_str()
        };
        let dst = if dst.is_empty() {
            "unknown"
        } else {
            dst.as_str()
        };
        packet.flow_key =
            stable_flow_key(&packet.proto, src, packet.src_port, dst, packet.dst_port);
        packet.direction = self.direction(&packet.src_ip, &packet.dst_ip).into();
        if packet.banner_text.is_empty() {
            packet.banner_text = packet.payload_text.clone();
        }
        if packet.state.is_empty() {
            packet.state = "unknown".into();
        }
        if packet.summary.is_empty() {
            packet.summary = fallback_summary(&packet);
        }
        packet
    }

    fn direction(&self, src: &str, dst: &str) -> &'static str {
        let local = |ip: &str| self.local_ips.contains(ip);
        if local(src) && !dst.is_empty() && !local(dst) {
            "outbound"
        } else if local(dst) && !src.is_empty() && !local(src) {
            "inbound"
        } else if local(src) && local(dst) {
            "local"
        } else {
            "unknown"
        }
    }

    fn tcp_flow(packet: &Packet) -> String {
        stable_flow_key(
            "tcp",
            &packet.src_ip,
            packet.src_port,
            &packet.dst_ip,
            packet.dst_port,
        )
    }

    /// TLS record, or a continuation segment of a TCP flow known to carry
    /// TLS: ciphertext never becomes payload text.
    fn is_tls_payload(&self, packet: &Packet, payload: &[u8]) -> bool {
        let mut flows = self.tls_flows.lock().unwrap_or_else(|e| e.into_inner());
        if looks_like_tls_record(payload) {
            if packet.proto == "tcp" {
                if flows.len() >= TLS_FLOW_MEMORY_CAP {
                    flows.clear();
                }
                flows.insert(Self::tcp_flow(packet));
            }
            return true;
        }
        packet.proto == "tcp" && flows.contains(&Self::tcp_flow(packet))
    }

    /// Python `_interpret_payload`: readable text, or "" for binary/TLS.
    fn interpret(&self, packet: &mut Packet, payload: &[u8]) -> String {
        if payload.is_empty()
            || self.is_tls_payload(packet, payload)
            || !is_printable_payload(payload)
        {
            return String::new();
        }
        let text = bytes_to_text_preview(payload, PAYLOAD_TEXT_MAX_CHARS);
        if !text.is_empty() {
            packet.state = "open".into();
        }
        text
    }

    fn short(&self, packet: &mut Packet, proto: &str, transport: &str, summary: &str, body: &[u8]) {
        packet.proto = proto.into();
        if !transport.is_empty() {
            packet.transport = transport.into();
        }
        packet.summary = summary.into();
        packet.payload_text = self.interpret(packet, body);
        packet.banner_text = packet.payload_text.clone();
    }

    fn parse_ipv4(&self, packet: &mut Packet, p: &[u8]) {
        if p.len() < 20 {
            self.short(packet, &packet.proto.clone(), "", "IPv4 packet", p);
            return;
        }
        let ihl = ((p[0] & 0x0F) as usize) * 4;
        let total = be16(p, 2) as usize;
        packet.ip_version = 4;
        packet.ttl = p[8] as i64;
        let proto = p[9];
        packet.src_ip = ipv4(&p[12..16]);
        packet.dst_ip = ipv4(&p[16..20]);
        let ihl = ihl.min(p.len());
        let body = if total > ihl {
            &p[ihl..total.min(p.len())]
        } else {
            &p[ihl..]
        };
        self.dispatch_ip(packet, proto, body, 4, &format!("IPv4 protocol {proto}"));
    }

    fn dispatch_ip(
        &self,
        packet: &mut Packet,
        proto: u8,
        body: &[u8],
        version: u8,
        unknown_label: &str,
    ) {
        match proto {
            6 => self.parse_tcp(packet, body, version),
            17 => self.parse_udp(packet, body, version),
            132 => self.parse_sctp(packet, body, version),
            1 if version == 4 => self.parse_icmp(packet, body, false),
            58 if version == 6 => self.parse_icmp(packet, body, true),
            2 if version == 4 => self.parse_igmp(packet, body),
            47 if version == 4 => self.parse_gre(packet, body),
            50 => self.parse_esp(packet, body),
            51 => self.parse_ah(packet, body, version),
            _ => {
                let named = ip_protocol_name(proto);
                packet.proto = if named.is_empty() {
                    "unknown".into()
                } else {
                    named.into()
                };
                let label = if named.is_empty() {
                    unknown_label.to_string()
                } else {
                    named.to_uppercase()
                };
                packet.summary = if version == 6 {
                    format!("IPv6 {label} {} → {}", packet.src_ip, packet.dst_ip)
                } else {
                    format!("{label} {} → {}", packet.src_ip, packet.dst_ip)
                };
                packet.payload_text = self.interpret(packet, body);
                packet.banner_text = packet.payload_text.clone();
            }
        }
        if packet.summary.is_empty() {
            packet.summary = fallback_summary(packet);
        }
    }

    fn parse_ipv6(&self, packet: &mut Packet, p: &[u8]) {
        if p.len() < 40 {
            self.short(packet, &packet.proto.clone(), "", "IPv6 packet", p);
            return;
        }
        packet.ip_version = 6;
        packet.hop_limit = p[7] as i64;
        packet.src_ip = ipv6(&p[8..24]);
        packet.dst_ip = ipv6(&p[24..40]);
        let (next, body, detail) = unwrap_ipv6(p);
        match next {
            Some(proto) => self.dispatch_ip(packet, proto, body, 6, &detail),
            None => {
                packet.proto = "unknown".into();
                packet.summary = format!("IPv6 {detail} {} → {}", packet.src_ip, packet.dst_ip);
                packet.payload_text = self.interpret(packet, body);
                packet.banner_text = packet.payload_text.clone();
            }
        }
    }

    fn parse_arp(&self, packet: &mut Packet, p: &[u8]) {
        packet.proto = "arp".into();
        if p.len() < 28 {
            packet.summary = "ARP packet".into();
            packet.payload_text = self.interpret(packet, p);
            packet.banner_text = packet.payload_text.clone();
            return;
        }
        let opcode = be16(p, 6);
        packet.arp_opcode = opcode as i64;
        let sender = format_mac(&p[8..14]);
        let target = format_mac(&p[18..24]);
        packet.src_ip = ipv4(&p[14..18]);
        packet.dst_ip = ipv4(&p[24..28]);
        let operation = match opcode {
            1 => "request".to_string(),
            2 => "reply".into(),
            3 => "RARP request".into(),
            4 => "RARP reply".into(),
            8 => "InARP request".into(),
            9 => "InARP reply".into(),
            other => format!("opcode {other}"),
        };
        let hw = be16(p, 0);
        let hw_name = match hw {
            1 => "Ethernet".to_string(),
            6 => "IEEE 802".into(),
            15 => "Frame Relay".into(),
            16 => "ATM".into(),
            17 => "HDLC".into(),
            other => other.to_string(),
        };
        packet.set_detail("arp_operation", operation.clone());
        packet.set_detail("arp_sender_mac", sender.clone());
        packet.set_detail("arp_target_mac", target);
        packet.set_detail("arp_hardware_type", hw_name);
        if !packet.eth_src.is_empty() && !sender.is_empty() && sender != packet.eth_src {
            let mismatch = format!("{} announces {sender}", packet.eth_src);
            packet.set_detail("arp_mac_mismatch", mismatch);
        }
        packet.summary = format!(
            "ARP {operation} {} ({sender}) -> {}",
            packet.src_ip, packet.dst_ip
        );
        packet.payload_text = self.interpret(packet, p);
        packet.banner_text = or(&packet.payload_text, &packet.summary);
    }

    fn parse_llc(&self, packet: &mut Packet, p: &[u8], declared: u16) {
        packet.set_detail("llc_length", declared.to_string());
        if p.len() < 3 {
            packet.proto = "llc".into();
            packet.summary = format!("IEEE 802.3 LLC (truncated, {} bytes)", p.len());
            packet.payload_text = self.interpret(packet, p);
            packet.banner_text = packet.payload_text.clone();
            return;
        }
        let (dsap, ssap, control) = (p[0], p[1], p[2]);
        packet.set_detail("llc_dsap", dsap.to_string());
        packet.set_detail("llc_ssap", ssap.to_string());
        packet.set_detail("llc_control", control.to_string());
        if dsap == 0xAA && ssap == 0xAA && control == 0x03 && p.len() >= 8 {
            let oui = &p[3..6];
            let snap_type = be16(p, 6);
            let body = &p[8..];
            let oui_text = oui
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":");
            packet.set_detail("llc_snap_oui", oui_text.clone());
            packet.set_detail("llc_snap_ethertype", snap_type.to_string());
            packet.eth_type = snap_type as i64;
            match snap_type {
                ETHERTYPE_IPV4 => return self.parse_ipv4(packet, body),
                ETHERTYPE_IPV6 => return self.parse_ipv6(packet, body),
                ETHERTYPE_ARP => return self.parse_arp(packet, body),
                _ => {}
            }
            let named = snap_protocol_name(oui, snap_type);
            if named.is_empty() {
                packet.proto = "llc-snap".into();
                packet.summary = format!(
                    "IEEE 802.3 SNAP OUI {oui_text} EtherType 0x{snap_type:04x} payload {} bytes",
                    body.len()
                );
            } else {
                packet.proto = named.into();
                packet.summary = format!(
                    "{} frame from {} ({} bytes)",
                    named.to_uppercase(),
                    packet.eth_src,
                    body.len()
                );
                if let Some(fields) = appdecode::decode(named, body) {
                    packet.apply_fields(fields);
                }
            }
            packet.payload_text = self.interpret(packet, body);
            packet.banner_text = packet.payload_text.clone();
            return;
        }
        let name = llc_sap_name(dsap & 0xFE);
        packet.proto = if name.is_empty() {
            "llc".into()
        } else {
            format!("llc-{name}")
        };
        let label = if name.is_empty() {
            format!("0x{dsap:02x}")
        } else {
            name.to_string()
        };
        packet.summary = format!(
            "IEEE 802.3 LLC {label} DSAP 0x{dsap:02x} SSAP 0x{ssap:02x} control 0x{control:02x} payload {} bytes",
            p.len() - 3
        );
        packet.payload_text = self.interpret(packet, &p[3..]);
        packet.banner_text = packet.summary.clone();
    }

    fn parse_tcp(&self, packet: &mut Packet, body: &[u8], version: u8) {
        if body.len() < 20 {
            self.short(packet, "tcp", "tcp", "TCP packet", body);
            return;
        }
        packet.proto = "tcp".into();
        packet.transport = "tcp".into();
        packet.src_port = be16(body, 0) as i64;
        packet.dst_port = be16(body, 2) as i64;
        let data_offset = ((body[12] >> 4) as usize) * 4;
        let flags = body[13];
        let names = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"];
        let set: Vec<&str> = names
            .iter()
            .enumerate()
            .filter(|(i, _)| flags & (1 << i) != 0)
            .map(|(_, n)| *n)
            .collect();
        packet.tcp_flags = if set.is_empty() {
            "NONE".into()
        } else {
            set.join(",")
        };
        let payload = if data_offset > 0 && body.len() >= data_offset {
            &body[data_offset..]
        } else {
            &body[20..]
        };
        packet.payload_len = payload.len() as i64;
        packet.payload_hex = hex_preview(payload, HEX_PREVIEW_BYTES);
        packet.state = if flags & 0x04 != 0 {
            "closed"
        } else if flags & 0x12 == 0x12 {
            "open"
        } else if flags & 0x02 != 0 {
            "filtered"
        } else {
            "unknown"
        }
        .into();
        if version == 6 && packet.hop_limit == 0 {
            packet.hop_limit = 64;
        }
        if (packet.src_port == 53 || packet.dst_port == 53) && payload.len() > 2 {
            let prefix = be16(payload, 0) as usize;
            let dns = if prefix > 0 && prefix <= payload.len() - 2 {
                &payload[2..2 + prefix]
            } else {
                &payload[2..]
            };
            let msg = parse_dns_message(dns);
            if !msg.questions.is_empty() || !msg.answers.is_empty() {
                packet.proto = "dns".into();
                self.apply_dns(packet, &msg, "DNS", "dns");
                return;
            }
        }
        let either = |port: i64| packet.src_port == port || packet.dst_port == port;
        let claimed = if either(502) && payload.len() >= 8 {
            Some(appdecode::parse_modbus(payload))
        } else if either(20000) && payload.starts_with(appdecode::DNP3_START) {
            Some(appdecode::parse_dnp3(payload))
        } else if either(1883) && !payload.is_empty() {
            Some(appdecode::parse_mqtt(payload))
        } else {
            None
        };
        if let Some(fields) = claimed {
            packet.apply_fields(fields);
            return;
        }
        packet.payload_text = self.interpret(packet, payload);
        packet.banner_text = if packet.payload_text.is_empty() {
            self.tcp_banner(packet, payload)
        } else {
            packet.payload_text.clone()
        };
        packet.summary = if packet.banner_text.is_empty() {
            format!(
                "TCP {}:{} → {}:{}",
                packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port
            )
        } else {
            packet.banner_text.clone()
        };
        if payload.first() == Some(&0x16) {
            if packet.banner_text.is_empty() {
                packet.banner_text = "TLS handshake".into();
            }
            let sni = extract_tls_sni(payload);
            if !sni.is_empty() {
                packet.domain = sni;
                packet.domain_source = "tls_sni".into();
            }
        }
        let app = classify_tcp(packet.src_port, packet.dst_port, payload);
        if !app.is_empty() {
            packet.proto = app.into();
            if let Some(fields) = appdecode::decode(app, payload) {
                packet.apply_fields(fields);
            }
        }
        let (method, path, host) = extract_http_request(&packet.payload_text);
        if !method.is_empty() {
            packet.http_method = method;
            packet.http_path = path;
            if !host.is_empty() {
                packet.domain = host.clone();
                packet.domain_source = "http_host".into();
            }
            packet.http_host = host;
        }
    }

    fn tcp_banner(&self, packet: &Packet, payload: &[u8]) -> String {
        if payload.is_empty() {
            return String::new();
        }
        if payload.starts_with(b"\x16\x03") {
            return "TLS handshake".into();
        }
        if self.is_tls_payload(packet, payload) {
            return "TLS application data".into();
        }
        let text = bytes_to_text_preview(payload, PAYLOAD_TEXT_MAX_CHARS);
        if text.starts_with("HTTP/1.") {
            return "HTTP response".into();
        }
        if text.starts_with("GET ") || text.starts_with("POST ") || text.starts_with("HEAD ") {
            return "HTTP request".into();
        }
        let either = |port: i64| packet.src_port == port || packet.dst_port == port;
        for (port, label) in [
            (22, "SSH session"),
            (25, "SMTP session"),
            (445, "SMB session"),
            (3389, "RDP session"),
        ] {
            if either(port) {
                return label.into();
            }
        }
        text
    }

    fn parse_udp(&self, packet: &mut Packet, body: &[u8], version: u8) {
        if body.len() < 8 {
            self.short(packet, "udp", "udp", "UDP packet", body);
            return;
        }
        packet.proto = "udp".into();
        packet.transport = "udp".into();
        packet.src_port = be16(body, 0) as i64;
        packet.dst_port = be16(body, 2) as i64;
        let length = be16(body, 4) as usize;
        let payload = if (8..=body.len()).contains(&length) {
            &body[8..length]
        } else {
            &body[8..]
        };
        packet.payload_len = payload.len() as i64;
        packet.payload_hex = hex_preview(payload, HEX_PREVIEW_BYTES);
        if !payload.is_empty() && udp_server_is_source(packet.src_port, packet.dst_port) {
            packet.state = "open".into();
        }
        packet.payload_text = self.interpret(packet, payload);
        packet.banner_text = if packet.payload_text.is_empty() {
            udp_banner(packet, payload)
        } else {
            packet.payload_text.clone()
        };
        packet.summary = if packet.banner_text.is_empty() {
            format!(
                "UDP {}:{} → {}:{}",
                packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port
            )
        } else {
            packet.banner_text.clone()
        };
        if version == 6 && packet.hop_limit == 0 {
            packet.hop_limit = 64;
        }
        let either = |port: i64| packet.src_port == port || packet.dst_port == port;
        // Same order as the Python `_parse_udp` chain: the first port wins.
        let dns = |packet: &mut Packet, proto: &str, prefix: &str| {
            packet.proto = proto.into();
            let msg = parse_dns_message(payload);
            self.apply_dns(packet, &msg, prefix, proto);
        };
        let claimed: Option<Fields> = if either(53) {
            dns(packet, "dns", "DNS");
            return;
        } else if either(67) || either(68) {
            Some(appdecode::parse_dhcp(payload))
        } else if either(5353) {
            dns(packet, "mdns", "mDNS");
            return;
        } else if either(5355) {
            dns(packet, "llmnr", "LLMNR");
            return;
        } else if either(137) {
            Some(appdecode::parse_nbns(payload))
        } else if either(161) || either(162) {
            Some(appdecode::parse_snmp(payload))
        } else if either(514) {
            Some(appdecode::parse_syslog(payload))
        } else if either(69) {
            Some(appdecode::parse_tftp(payload))
        } else if either(1812) || either(1813) {
            Some(appdecode::parse_radius(payload))
        } else if either(20000) && payload.starts_with(appdecode::DNP3_START) {
            Some(appdecode::parse_dnp3(payload))
        } else {
            None
        };
        if let Some(fields) = claimed {
            packet.apply_fields(fields);
            return;
        }
        let app = classify_udp(packet.src_port, packet.dst_port, payload);
        if !app.is_empty() {
            packet.proto = app.into();
            if let Some(fields) = appdecode::decode(app, payload) {
                packet.apply_fields(fields);
            }
        }
    }

    fn apply_dns(&self, packet: &mut Packet, msg: &DnsMessage, prefix: &str, source: &str) {
        if let Some(q) = msg.questions.first() {
            packet.domain = q.name.clone();
            packet.domain_source = source.into();
            packet.set_detail("dns_qtype", dns_qtype_name(q.qtype));
        }
        packet.set_detail(
            "dns_kind",
            if msg.is_response { "response" } else { "query" },
        );
        let rcode = dns_rcode_name(msg.rcode);
        packet.set_detail("dns_rcode", rcode.clone());
        let mut questions = Json::array();
        for q in &msg.questions {
            questions.push(obj! { "name" => q.name.as_str(), "type" => dns_qtype_name(q.qtype) });
        }
        let mut answers = Json::array();
        for a in &msg.answers {
            answers.push(obj! {
                "name" => a.name.as_str(),
                "type" => dns_qtype_name(a.qtype),
                "ttl" => a.ttl,
                "data" => a.rdata.as_str(),
            });
        }
        packet.dns_records = Some(obj! {
            "is_response" => msg.is_response,
            "rcode" => rcode,
            "questions" => questions,
            "answers" => answers,
        });
        if let Some(first) = msg.answers.first() {
            let value = first.rdata.trim().to_string();
            if !value.is_empty() {
                let name = if first.name.trim().is_empty() {
                    packet.domain.trim().to_string()
                } else {
                    first.name.trim().to_string()
                };
                packet.set_detail("dns_answer", value.clone());
                let mapping = if name.is_empty() {
                    value
                } else {
                    format!("{name} -> {value}")
                };
                packet.set_detail("dns_mapping", mapping);
                packet.set_detail("dns_answer_type", dns_qtype_name(first.qtype));
            }
        }
        let summary = dns_summary(prefix, msg);
        packet.summary = summary.clone();
        packet.banner_text = summary.clone();
        if packet.payload_text.is_empty() {
            packet.payload_text = summary;
        }
    }

    fn parse_sctp(&self, packet: &mut Packet, body: &[u8], version: u8) {
        if body.len() < 12 {
            self.short(packet, "sctp", "sctp", "SCTP packet", body);
            return;
        }
        packet.proto = "sctp".into();
        packet.src_port = be16(body, 0) as i64;
        packet.dst_port = be16(body, 2) as i64;
        packet.payload_text = self.interpret(packet, &body[12..]);
        packet.banner_text = packet.payload_text.clone();
        packet.summary = if packet.banner_text.is_empty() {
            format!(
                "SCTP {}:{} → {}:{}",
                packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port
            )
        } else {
            packet.banner_text.clone()
        };
        if version == 6 && packet.hop_limit == 0 {
            packet.hop_limit = 64;
        }
    }

    fn parse_icmp(&self, packet: &mut Packet, body: &[u8], v6: bool) {
        let proto = if v6 { "icmpv6" } else { "icmp" };
        if body.len() < 4 {
            self.short(packet, proto, "", "ICMP packet", body);
            return;
        }
        packet.proto = proto.into();
        packet.icmp_type = body[0] as i64;
        packet.icmp_code = body[1] as i64;
        packet.payload_text = self.interpret(packet, &body[4..]);
        packet.banner_text = if !packet.payload_text.is_empty() {
            packet.payload_text.clone()
        } else {
            match (packet.icmp_type, packet.icmp_code) {
                (8, 0) => "ICMP echo request".into(),
                (0, 0) => "ICMP echo reply".into(),
                _ => String::new(),
            }
        };
        packet.summary = if packet.banner_text.is_empty() {
            format!(
                "{} type {} code {}",
                proto.to_uppercase(),
                packet.icmp_type,
                packet.icmp_code
            )
        } else {
            packet.banner_text.clone()
        };
    }

    fn parse_igmp(&self, packet: &mut Packet, body: &[u8]) {
        packet.proto = "igmp".into();
        if body.len() < 8 {
            packet.summary = "IGMP packet".into();
            packet.banner_text = packet.summary.clone();
            packet.payload_text = self.interpret(packet, body);
            return;
        }
        let kind = match body[0] {
            0x11 => "membership query".to_string(),
            0x12 => "v1 membership report".into(),
            0x16 => "v2 membership report".into(),
            0x17 => "leave group".into(),
            0x22 => "v3 membership report".into(),
            other => format!("type 0x{other:02x}"),
        };
        let group = ipv4(&body[4..8]);
        let mut summary = format!("IGMP {kind}");
        if group != "0.0.0.0" {
            summary.push_str(&format!(" group={group}"));
            packet.set_detail("igmp_group", group);
        }
        packet.summary = summary.clone();
        packet.banner_text = summary.clone();
        packet.payload_text = summary;
    }

    fn parse_gre(&self, packet: &mut Packet, body: &[u8]) {
        packet.proto = "gre".into();
        if body.len() < 4 {
            packet.summary = "GRE packet".into();
            packet.banner_text = packet.summary.clone();
            return;
        }
        let flags = be16(body, 0);
        let inner = be16(body, 2);
        let mut offset = 4;
        if flags & 0x8000 != 0 && body.len() >= offset + 4 {
            offset += 4;
        }
        let mut summary = format!("GRE tunnel inner-proto 0x{inner:04x}");
        if flags & 0x2000 != 0 && body.len() >= offset + 4 {
            summary.push_str(&format!(" key=0x{:08x}", be32(body, offset)));
        }
        packet.summary = summary.clone();
        packet.banner_text = summary.clone();
        packet.payload_text = summary;
    }

    fn parse_esp(&self, packet: &mut Packet, body: &[u8]) {
        packet.proto = "esp".into();
        packet.summary = if body.len() < 8 {
            "ESP packet".into()
        } else {
            format!(
                "ESP SPI=0x{:08x} seq={} (encrypted payload)",
                be32(body, 0),
                be32(body, 4)
            )
        };
        packet.banner_text = packet.summary.clone();
    }

    fn parse_ah(&self, packet: &mut Packet, body: &[u8], version: u8) {
        if body.len() < 12 {
            packet.proto = "ah".into();
            packet.summary = "AH packet".into();
            packet.banner_text = packet.summary.clone();
            return;
        }
        let next = body[0];
        let header = (body[1] as usize + 2) * 4;
        let (spi, seq) = (be32(body, 4), be32(body, 8));
        let inner: &[u8] = if header > 0 && header <= body.len() {
            &body[header..]
        } else {
            &[]
        };
        let icmp = if version == 6 { 58 } else { 1 };
        match next {
            6 => self.parse_tcp(packet, inner, version),
            17 => self.parse_udp(packet, inner, version),
            n if n == icmp => self.parse_icmp(packet, inner, version == 6),
            _ => {
                packet.proto = "ah".into();
                packet.summary = format!("AH protocol {next}");
            }
        }
        packet.summary = format!("AH SPI=0x{spi:08x} seq={seq} | {}", packet.summary);
        packet.banner_text = packet.summary.clone();
    }
}

fn or(a: &str, b: &str) -> String {
    if a.is_empty() {
        b.to_string()
    } else {
        a.to_string()
    }
}

fn udp_banner(packet: &Packet, payload: &[u8]) -> String {
    let either = |port: i64| packet.src_port == port || packet.dst_port == port;
    if either(53) {
        "DNS message".into()
    } else if either(67) || either(68) {
        "DHCP message".into()
    } else if either(123) {
        "NTP message".into()
    } else if either(5353) {
        "mDNS message".into()
    } else {
        bytes_to_text_preview(payload, PAYLOAD_TEXT_MAX_CHARS)
    }
}

/// Python `service_endpoint` for UDP: is the source the server side?
fn udp_server_is_source(src: i64, dst: i64) -> bool {
    if src == 0 || dst == 0 {
        return false;
    }
    let known = |p: i64| !udp_port_protocol(p).is_empty();
    if known(src) != known(dst) {
        known(src)
    } else {
        src < dst
    }
}

fn fallback_summary(packet: &Packet) -> String {
    let proto = if packet.proto.trim().is_empty() {
        "unknown".to_string()
    } else {
        packet.proto.to_lowercase()
    };
    let pick = |a: &str, b: &str| {
        if !a.is_empty() {
            a.to_string()
        } else if !b.is_empty() {
            b.to_string()
        } else {
            "?".into()
        }
    };
    let src = pick(&packet.src_ip, &packet.eth_src);
    let dst = pick(&packet.dst_ip, &packet.eth_dst);
    let ports = if packet.src_port != 0 || packet.dst_port != 0 {
        format!(" {}->{}", packet.src_port, packet.dst_port)
    } else {
        String::new()
    };
    format!("{} {src}{ports} → {dst}", proto.to_uppercase())
}

/// Walks IPv6 extension headers to the transport (Python
/// `_unwrap_ipv6_transport`); `None` when it cannot be reached.
fn unwrap_ipv6(p: &[u8]) -> (Option<u8>, &[u8], String) {
    let mut next = p[6];
    let mut offset = 40;
    loop {
        match next {
            0 | 43 | 60 | 135 | 139 | 140 => {
                if p.len() < offset + 2 {
                    return (
                        None,
                        &p[offset.min(p.len())..],
                        "truncated IPv6 extension".into(),
                    );
                }
                let len = (p[offset + 1] as usize + 1) * 8;
                if p.len() < offset + len {
                    return (None, &p[offset..], "truncated IPv6 extension".into());
                }
                next = p[offset];
                offset += len;
            }
            44 => {
                if p.len() < offset + 8 {
                    return (
                        None,
                        &p[offset.min(p.len())..],
                        "truncated IPv6 fragment".into(),
                    );
                }
                let fragment_offset = (be16(p, offset + 2) >> 3) & 0x1FFF;
                next = p[offset];
                offset += 8;
                if fragment_offset != 0 {
                    return (None, &p[offset..], "non-initial IPv6 fragment".into());
                }
            }
            _ => break,
        }
    }
    (
        Some(next),
        &p[offset.min(p.len())..],
        format!("protocol {next}"),
    )
}

fn ipv4_checksum_ok(header: &[u8]) -> bool {
    if header.len() < 20 || header.len() % 2 != 0 {
        return false;
    }
    let mut total: u32 = header
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
        .sum();
    while total > 0xFFFF {
        total = (total & 0xFFFF) + (total >> 16);
    }
    total == 0xFFFF
}

/// A frame with no link layer (tun devices, `any`): an IPv4 header whose
/// checksum holds.
fn looks_like_raw_ipv4(d: &[u8]) -> bool {
    if d.len() < 20 || d[0] >> 4 != 4 {
        return false;
    }
    let ihl = ((d[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ihl > d.len() {
        return false;
    }
    let total = be16(d, 2) as usize;
    if total != 0 && total < ihl {
        return false;
    }
    ipv4_checksum_ok(&d[..ihl])
}

/// A raw IPv6 header whose payload length is exactly what follows it: an
/// Ethernet frame only matches by chance in its MAC and EtherType bytes.
fn looks_like_raw_ipv6(d: &[u8]) -> bool {
    d.len() >= 40 && d[0] >> 4 == 6 && be16(d, 4) as usize == d.len() - 40
}

/// The transport endpoints of a frame, read from the headers alone, so the
/// console's own traffic is skipped before it is decoded (Python
/// `_is_own_dashboard_frame`).
pub fn frame_endpoints(d: &[u8], link: LinkType) -> Option<Endpoints> {
    let payload = if link.raw_ip_version(d).is_some() {
        d
    } else {
        if d.len() < 14 {
            return None;
        }
        let mut eth_type = be16(d, 12);
        let mut offset = 14;
        while ETHERTYPE_VLAN.contains(&eth_type) && d.len() >= offset + 4 {
            eth_type = be16(d, offset + 2);
            offset += 4;
        }
        if eth_type != ETHERTYPE_IPV4 && eth_type != ETHERTYPE_IPV6 {
            return None;
        }
        &d[offset..]
    };
    let (proto, body, src, dst) = if payload.len() >= 20 && payload[0] >> 4 == 4 {
        let ihl = ((payload[0] & 15) as usize) * 4;
        if ihl < 20 || ihl > payload.len() || be16(payload, 6) & 0x1FFF != 0 {
            return None;
        }
        (
            payload[9],
            &payload[ihl..],
            ipv4(&payload[12..16]),
            ipv4(&payload[16..20]),
        )
    } else if payload.len() >= 40 && payload[0] >> 4 == 6 {
        let (next, body, _) = unwrap_ipv6(payload);
        (next?, body, ipv6(&payload[8..24]), ipv6(&payload[24..40]))
    } else {
        return None;
    };
    ((proto == 6 || proto == 17) && body.len() >= 4).then(|| Endpoints {
        tcp: proto == 6,
        src,
        src_port: be16(body, 0),
        dst,
        dst_port: be16(body, 2),
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn ipv4_header(proto: u8, src: [u8; 4], dst: [u8; 4], body_len: usize) -> Vec<u8> {
        let total = (20 + body_len) as u16;
        let mut h = vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, proto, 0, 0];
        h[2..4].copy_from_slice(&total.to_be_bytes());
        h.extend_from_slice(&src);
        h.extend_from_slice(&dst);
        let mut sum: u32 = h
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
            .sum();
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        let check = !(sum as u16);
        h[10..12].copy_from_slice(&check.to_be_bytes());
        h
    }

    pub fn ethernet(eth_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        f.extend_from_slice(&eth_type.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    pub fn tcp_frame(src_port: u16, dst_port: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        tcp_frame_between(
            [10, 0, 0, 2],
            [93, 184, 216, 34],
            src_port,
            dst_port,
            flags,
            payload,
        )
    }

    pub fn tcp_frame_between(
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        tcp.extend_from_slice(payload);
        let mut ip = ipv4_header(6, src, dst, tcp.len());
        ip.extend_from_slice(&tcp);
        ethernet(ETHERTYPE_IPV4, &ip)
    }

    pub fn udp_frame(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&src_port.to_be_bytes());
        udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        udp[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp.extend_from_slice(payload);
        let mut ip = ipv4_header(17, [10, 0, 0, 2], [8, 8, 8, 8], udp.len());
        ip.extend_from_slice(&udp);
        ethernet(ETHERTYPE_IPV4, &ip)
    }

    pub fn dns_query(name: &str) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        q
    }

    fn decoder() -> Decoder {
        Decoder::new(["10.0.0.2".to_string()].into_iter().collect())
    }

    #[test]
    fn http_request_over_tcp() {
        let frame = tcp_frame(
            51000,
            80,
            0x18,
            b"GET /admin?x=1 HTTP/1.1\r\nHost: Example.COM\r\nUser-Agent: t\r\n\r\n",
        );
        let p = decoder()
            .parse(&frame, LinkType::Ethernet, "eth0", "now")
            .unwrap();
        assert_eq!(p.proto, "http");
        assert_eq!(p.transport, "tcp");
        assert_eq!(
            (p.src_ip.as_str(), p.dst_ip.as_str()),
            ("10.0.0.2", "93.184.216.34")
        );
        assert_eq!((p.src_port, p.dst_port), (51000, 80));
        assert_eq!(p.tcp_flags, "PSH,ACK");
        assert_eq!(p.http_method, "GET");
        assert_eq!(p.http_path, "/admin?x=1");
        assert_eq!(p.http_host, "Example.COM");
        assert_eq!(p.domain, "Example.COM");
        assert_eq!(p.domain_source, "http_host");
        assert_eq!(p.direction, "outbound");
        assert_eq!(p.state, "open");
        assert_eq!(p.eth_src, "aa:bb:cc:dd:ee:ff");
        assert_eq!(p.flow_key, "http|10.0.0.2:51000|93.184.216.34:80");
        // The HTTP decoder names the request line (Python `decode_http`).
        assert!(p.summary.starts_with("HTTP GET /admin"), "{}", p.summary);
        assert_eq!(p.detail("http_user_agent"), Some("t"));
    }

    #[test]
    fn tls_sni_and_ciphertext_continuation() {
        let mut hello = vec![0x16, 0x03, 0x01, 0, 0, 0x01, 0, 0, 0, 0x03, 0x03];
        hello.extend_from_slice(&[0u8; 32]);
        hello.push(0); // session id
        hello.extend_from_slice(&[0, 2, 0x13, 0x01]); // ciphers
        hello.extend_from_slice(&[1, 0]); // compression
        let name = b"secure.example.org";
        let mut ext = vec![0, 0];
        let list_len = (name.len() + 3) as u16;
        ext.extend_from_slice(&(list_len + 2).to_be_bytes());
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        ext.extend_from_slice(name);
        hello.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hello.extend_from_slice(&ext);
        let d = decoder();
        let p = d
            .parse(
                &tcp_frame(51001, 443, 0x18, &hello),
                LinkType::Ethernet,
                "eth0",
                "now",
            )
            .unwrap();
        assert_eq!(p.proto, "tls");
        assert_eq!(p.domain, "secure.example.org");
        assert_eq!(p.domain_source, "tls_sni");
        assert_eq!(p.payload_text, "");
        // Next segment of the same flow: printable-looking ciphertext stays out.
        let p2 = d
            .parse(
                &tcp_frame(51001, 443, 0x10, b"this looks printable enough to pass"),
                LinkType::Ethernet,
                "eth0",
                "now",
            )
            .unwrap();
        assert_eq!(p2.payload_text, "");
        assert_eq!(p2.banner_text, "TLS application data");
    }

    #[test]
    fn dns_query_and_response() {
        let p = decoder()
            .parse(
                &udp_frame(40000, 53, &dns_query("www.Example.com")),
                LinkType::Ethernet,
                "eth0",
                "now",
            )
            .unwrap();
        assert_eq!(p.proto, "dns");
        assert_eq!(p.domain, "www.example.com");
        assert_eq!(p.domain_source, "dns");
        assert_eq!(p.detail("dns_qtype"), Some("A"));
        assert_eq!(p.detail("dns_kind"), Some("query"));
        assert_eq!(p.summary, "DNS query www.example.com A");

        let mut reply = dns_query("a.io");
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[7] = 1; // ancount
        reply.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        let p = decoder()
            .parse(
                &udp_frame(53, 40000, &reply),
                LinkType::Ethernet,
                "eth0",
                "now",
            )
            .unwrap();
        assert_eq!(p.detail("dns_answer"), Some("1.2.3.4"));
        assert_eq!(p.detail("dns_mapping"), Some("a.io -> 1.2.3.4"));
        assert_eq!(p.summary, "DNS response a.io A -> 1.2.3.4");
        assert_eq!(p.state, "open");
    }

    #[test]
    fn arp_and_vlan_and_unknown() {
        let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1];
        arp.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01, 192, 168, 1, 1]);
        arp.extend_from_slice(&[0, 0, 0, 0, 0, 0, 192, 168, 1, 9]);
        let p = decoder()
            .parse(
                &ethernet(ETHERTYPE_ARP, &arp),
                LinkType::Ethernet,
                "eth0",
                "now",
            )
            .unwrap();
        assert_eq!(p.proto, "arp");
        assert_eq!(p.arp_opcode, 1);
        assert_eq!(
            p.summary,
            "ARP request 192.168.1.1 (aa:bb:cc:dd:ee:01) -> 192.168.1.9"
        );
        assert_eq!(
            p.detail("arp_mac_mismatch"),
            Some("aa:bb:cc:dd:ee:ff announces aa:bb:cc:dd:ee:01")
        );

        let inner = udp_frame(40000, 53, &dns_query("v.lan"));
        let mut tagged = inner[..12].to_vec();
        tagged.extend_from_slice(&[0x81, 0x00, 0x00, 0x0a]);
        tagged.extend_from_slice(&inner[12..]);
        let p = decoder()
            .parse(&tagged, LinkType::Ethernet, "eth0", "now")
            .unwrap();
        assert_eq!(p.domain, "v.lan");

        let p = decoder()
            .parse(
                &ethernet(0x88CC, &[1, 2, 3]),
                LinkType::Ethernet,
                "eth0",
                "now",
            )
            .unwrap();
        assert_eq!(p.proto, "lldp");
        assert!(decoder()
            .parse(&[1, 2, 3], LinkType::Ethernet, "eth0", "now")
            .is_none());
    }

    #[test]
    fn raw_ip_and_icmp() {
        let mut icmp = vec![8, 0, 0, 0, 0, 1, 0, 1];
        let mut ip = ipv4_header(1, [10, 0, 0, 9], [10, 0, 0, 2], icmp.len());
        ip.append(&mut icmp);
        let p = decoder()
            .parse(&ip, LinkType::RawIp, "tun0", "now")
            .unwrap();
        assert_eq!(p.proto, "icmp");
        assert_eq!(p.summary, "ICMP echo request");
        assert_eq!(p.direction, "inbound");
    }

    #[test]
    fn dashboard_ports_from_headers() {
        assert_eq!(
            frame_endpoints(&tcp_frame(51000, 45678, 0x10, b""), LinkType::Ethernet),
            Some(Endpoints {
                tcp: true,
                src: "10.0.0.2".into(),
                src_port: 51000,
                dst: "93.184.216.34".into(),
                dst_port: 45678,
            })
        );
        assert_eq!(
            frame_endpoints(&ethernet(ETHERTYPE_ARP, &[0; 28]), LinkType::Ethernet),
            None
        );
    }

    #[test]
    fn link_type_decides_raw_ip() {
        assert_eq!(LinkType::from_arphrd(1), LinkType::Ethernet);
        assert_eq!(LinkType::from_arphrd(772), LinkType::Ethernet);
        assert_eq!(LinkType::from_arphrd(65534), LinkType::RawIp);
        assert_eq!(LinkType::from_arphrd(9999), LinkType::Unknown);
        assert_eq!(LinkType::of_interface("../etc"), LinkType::Unknown);
        // An Ethernet frame whose destination MAC starts with 0x6_ is still
        // Ethernet: on an Ethernet link it is never read as raw IPv6.
        let mut frame = tcp_frame(51000, 80, 0x18, b"GET / HTTP/1.1\r\n\r\n");
        frame[0] = 0x60;
        let p = decoder()
            .parse(&frame, LinkType::Ethernet, "eth0", "now")
            .unwrap();
        assert_eq!(p.src_ip, "10.0.0.2");
        assert_eq!(p.dst_port, 80);
        let p = decoder()
            .parse(&frame, LinkType::Unknown, "eth0", "now")
            .unwrap();
        assert_eq!(p.dst_port, 80);
    }

    #[test]
    fn http_parsing_edges() {
        assert_eq!(
            extract_http_request("post /x HTTP/1.0 X-Forwarded-Host: a Host: b").2,
            "b"
        );
        assert_eq!(extract_http_request("GET /x HTTP/2").0, "");
        assert_eq!(extract_http_request("hello world").0, "");
    }

    #[test]
    fn application_parsers_claim_their_ports() {
        let d = decoder();
        let mut dhcp = vec![0u8; 236];
        dhcp.extend([0x63, 0x82, 0x53, 0x63, 53, 1, 3, 12, 2, b'p', b'c', 0xff]);
        let p = d
            .parse(&udp_frame(68, 67, &dhcp), LinkType::Ethernet, "eth0", "now")
            .unwrap();
        assert_eq!(p.proto, "dhcp");
        assert_eq!(p.transport, "udp");
        assert_eq!(p.summary, "DHCP REQUEST host=pc");
        assert_eq!(p.detail("dhcp_hostname"), Some("pc"));
        assert_eq!(
            p.details_json()
                .get("dhcp_msg_type")
                .and_then(|v| v.as_str()),
            Some("REQUEST")
        );

        let modbus = [0, 1, 0, 0, 0, 6, 1, 6, 0, 1, 0, 3];
        let p = d
            .parse(
                &tcp_frame(51000, 502, 0x18, &modbus),
                LinkType::Ethernet,
                "eth0",
                "now",
            )
            .unwrap();
        assert_eq!(p.proto, "modbus");
        assert_eq!(p.detail("modbus_is_write"), Some("yes"));
        assert_eq!(p.payload_text, p.summary);

        let ntp = [0x17, 0, 3, 0x2a, 0, 0, 0, 0];
        let p = d
            .parse(
                &udp_frame(51000, 123, &ntp),
                LinkType::Ethernet,
                "eth0",
                "now",
            )
            .unwrap();
        assert_eq!(p.proto, "ntp");
        assert_eq!(
            p.summary,
            "NTP private/monlist request (amplification vector)"
        );
        assert_eq!(p.detail("ntp_amplification_candidate"), Some("yes"));
    }

    #[test]
    fn ssh_banner_is_decoded_on_any_port() {
        let p = decoder()
            .parse(
                &tcp_frame(2222, 51000, 0x18, b"SSH-2.0-OpenSSH_9.6\r\n"),
                LinkType::Ethernet,
                "eth0",
                "now",
            )
            .unwrap();
        assert_eq!(p.proto, "ssh");
        assert_eq!(p.summary, "SSH SSH-2.0-OpenSSH_9.6");
        assert_eq!(p.detail("ssh_software"), Some("OpenSSH_9.6"));
    }
}
