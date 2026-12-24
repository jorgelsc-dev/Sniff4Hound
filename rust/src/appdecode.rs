//! Application-layer decoders ported from the Python `app_decoders.py` and
//! the protocol parsers of `sniffer.py` (DHCP, NBNS, SNMP, Syslog, TFTP,
//! RADIUS, Modbus, DNP3, MQTT).
//!
//! Every decoder reads attacker-supplied bytes, so each read is bounds
//! checked and a payload that does not look like the protocol yields
//! `None` rather than a guess. A decoder returns [`Fields`]: the packet
//! columns it fills (`summary`, `banner_text`, `payload_text`, `proto` and
//! the HTTP request columns) and the extras of [`DETAIL_KEYS`], which are the
//! only extras persisted in `details_json`. Keys outside that list are not
//! produced at all.

use std::net::Ipv4Addr;

use crate::text::bytes_to_text_preview;

const MAX_LINE: usize = 200;

/// Python `protocol_facets.DETAIL_KEYS`: the decoder extras stored in
/// `details_json` and offered as facets.
pub const DETAIL_KEYS: &[&str] = &[
    "http_status",
    "http_server",
    "http_user_agent",
    "tls_version",
    "tls_record",
    "tls_handshake",
    "ssh_version",
    "ssh_software",
    "sip_method",
    "sip_from",
    "sip_to",
    "smb_command",
    "smb_version",
    "ssdp_method",
    "ssdp_target",
    "ntp_mode",
    "ntp_stratum",
    "ntp_version",
    "ntp_amplification_candidate",
    "quic_version",
    "quic_packet",
    "ldap_operation",
    "kerberos_message",
    "bgp_message",
    "redis_command",
    "stun_method",
    "isakmp_exchange",
    "isakmp_version",
    "wireguard_message",
    "vxlan_vni",
    "lldp_port_id",
    "cdp_device_id",
    "cdp_port_id",
    "cdp_software",
    "eapol_type",
    "dns_kind",
    "dns_qtype",
    "dns_rcode",
    "dns_answer",
    "dns_answer_type",
    "dns_mapping",
    "arp_operation",
    "arp_sender_mac",
    "arp_target_mac",
    "arp_hardware_type",
    "arp_mac_mismatch",
    "dhcp_msg_type",
    "dhcp_hostname",
    "dhcp_requested_ip",
    "dhcp_vendor_class",
    "snmp_community",
    "snmp_version",
    "radius_username",
    "radius_nas_ip",
    "tftp_filename",
    "tftp_mode",
    "mqtt_username",
    "mqtt_client_id",
    "modbus_function_code",
    "modbus_unit_id",
    "modbus_is_write",
    "dnp3_function_code",
    "dnp3_src",
    "dnp3_dest",
    "syslog_facility",
    "syslog_severity",
    "llc_dsap",
    "llc_ssap",
    "llc_control",
    "llc_length",
    "llc_snap_oui",
    "llc_snap_ethertype",
    "igmp_group",
];

/// Packet columns a decoder may fill, besides the [`DETAIL_KEYS`] extras.
pub const COLUMN_KEYS: &[&str] = &[
    "proto",
    "summary",
    "banner_text",
    "payload_text",
    "http_method",
    "http_path",
    "http_host",
];

/// Ordered `(key, value)` pairs; an empty value means "not seen".
pub type Fields = Vec<(&'static str, String)>;

fn yes_no(flag: bool) -> String {
    if flag { "yes" } else { "no" }.to_string()
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > haystack.len() || needle.is_empty() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

/// Python `bytes.decode("ascii", errors="replace")`.
fn ascii_replace(raw: &[u8]) -> String {
    raw.iter()
        .map(|&b| if b < 0x80 { b as char } else { '\u{FFFD}' })
        .collect()
}

/// First CR/LF-terminated line, as printable ASCII.
fn ascii_line(payload: &[u8]) -> String {
    let end = find(payload, b"\n", 0)
        .map(|i| {
            if i > 0 && payload[i - 1] == b'\r' {
                i - 1
            } else {
                i
            }
        })
        .unwrap_or(payload.len());
    bytes_to_text_preview(&payload[..end], MAX_LINE)
        .trim()
        .to_string()
}

/// Value of one header of an HTTP-shaped message, case-insensitively.
fn header_value(payload: &[u8], name: &str) -> String {
    const LIMIT: usize = 120;
    let lowered = payload[..payload.len().min(2048)].to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    let needle = format!("\r\n{name}:");
    let start = match find(&lowered, needle.as_bytes(), 0) {
        Some(i) => i + needle.len(),
        None if lowered.starts_with(format!("{name}:").as_bytes()) => name.len() + 1,
        None => return String::new(),
    };
    let end = find(payload, b"\r\n", start).unwrap_or(payload.len().min(start + LIMIT));
    bytes_to_text_preview(&payload[start..end.max(start)], LIMIT)
        .trim()
        .to_string()
}

/// `str.split(sep, n)` keeping Python's shape: always at least one part.
fn split_n(text: &str, sep: char, parts: usize) -> Vec<&str> {
    text.splitn(parts, sep).collect()
}

// ---------------------------------------------------------------- TLS

fn tls_record_name(kind: u8) -> &'static str {
    match kind {
        0x14 => "change-cipher-spec",
        0x15 => "alert",
        0x16 => "handshake",
        0x17 => "application-data",
        _ => "",
    }
}

fn tls_handshake_name(kind: u8) -> String {
    match kind {
        1 => "client-hello",
        2 => "server-hello",
        4 => "new-session-ticket",
        11 => "certificate",
        12 => "server-key-exchange",
        13 => "certificate-request",
        14 => "server-hello-done",
        15 => "certificate-verify",
        16 => "client-key-exchange",
        20 => "finished",
        _ => return format!("type-{kind}"),
    }
    .to_string()
}

fn tls_version_name(version: u16) -> &'static str {
    match version {
        0x0300 => "SSL 3.0",
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => "",
    }
}

fn decode_tls(p: &[u8]) -> Option<Fields> {
    if p.len() < 5 || tls_record_name(p[0]).is_empty() || p[1] != 0x03 {
        return None;
    }
    let record = tls_record_name(p[0]);
    let version = tls_version_name(be16(p, 1));
    let mut f: Fields = vec![
        ("tls_record", record.into()),
        ("tls_version", version.into()),
    ];
    let summary = if p[0] == 0x16 && p.len() >= 6 {
        let handshake = tls_handshake_name(p[5]);
        f.push(("tls_handshake", handshake.clone()));
        // A ClientHello pins the record version low for compatibility; the
        // real one is negotiated in an extension, so it is not "the" version.
        if !version.is_empty() && p[5] != 1 {
            format!("{version} {handshake}")
        } else {
            format!("TLS {handshake}")
        }
    } else {
        let label = if version.is_empty() { "TLS" } else { version };
        format!("{label} {record}")
    };
    f.push(("summary", summary));
    Some(f)
}

// ---------------------------------------------------------------- SSH

fn decode_ssh(p: &[u8]) -> Option<Fields> {
    if !p.starts_with(b"SSH-") {
        return None;
    }
    let banner = ascii_line(p);
    let parts = split_n(&banner, '-', 3);
    Some(vec![
        ("ssh_version", parts.get(1).unwrap_or(&"").to_string()),
        ("ssh_software", parts.get(2).unwrap_or(&"").to_string()),
        ("summary", format!("SSH {banner}")),
        ("banner_text", banner.clone()),
    ])
}

// ---------------------------------------------------------------- HTTP

const HTTP_METHODS: &[&str] = &[
    "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "CONNECT",
];

fn decode_http(p: &[u8]) -> Option<Fields> {
    if p.starts_with(b"HTTP/") {
        let line = ascii_line(p);
        let parts = split_n(&line, ' ', 3);
        let status = parts
            .get(1)
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .map(|s| s.to_string())
            .unwrap_or_default();
        return Some(vec![
            ("http_status", status),
            ("http_server", header_value(p, "Server")),
            ("summary", format!("HTTP response {line}")),
        ]);
    }
    if !HTTP_METHODS
        .iter()
        .any(|m| p.starts_with(m.as_bytes()) && p.get(m.len()) == Some(&b' '))
    {
        return None;
    }
    let line = ascii_line(p);
    let parts = split_n(&line, ' ', 3);
    Some(vec![
        ("http_method", parts[0].to_string()),
        ("http_path", parts.get(1).unwrap_or(&"").to_string()),
        ("http_host", header_value(p, "Host")),
        ("http_user_agent", header_value(p, "User-Agent")),
        ("summary", format!("HTTP {line}")),
    ])
}

// ---------------------------------------------------------------- NTP

fn decode_ntp(p: &[u8]) -> Option<Fields> {
    if p.len() < 4 {
        return None;
    }
    let mode_bits = p[0] & 0x07;
    let mode = [
        "reserved",
        "symmetric-active",
        "symmetric-passive",
        "client",
        "server",
        "broadcast",
        "control",
        "private",
    ][mode_bits as usize];
    let version = (p[0] >> 3) & 0x07;
    let stratum = p[1];
    let mut f: Fields = vec![
        ("ntp_mode", mode.into()),
        ("ntp_version", version.to_string()),
        ("ntp_stratum", stratum.to_string()),
    ];
    // Mode 7 carries monlist, the request behind the NTP amplification attack.
    if mode_bits == 7 {
        f.push((
            "summary",
            "NTP private/monlist request (amplification vector)".into(),
        ));
        f.push(("ntp_amplification_candidate", yes_no(true)));
    } else {
        f.push((
            "summary",
            format!("NTP v{version} {mode} stratum {stratum}"),
        ));
    }
    Some(f)
}

// ------------------------------------------------- line-oriented protocols

/// FTP, SMTP, POP3, IMAP, IRC and NNTP: the first line is the summary. The
/// Python `<label>_status`/`<label>_command` keys are not in DETAIL_KEYS,
/// so they were never stored and are not produced here.
fn decode_line_protocol(p: &[u8], label: &str) -> Option<Fields> {
    let line = ascii_line(p);
    if line.is_empty() {
        return None;
    }
    Some(vec![
        ("summary", format!("{label} {line}")),
        ("banner_text", line),
    ])
}

fn decode_redis(p: &[u8]) -> Option<Fields> {
    if !matches!(p.first(), Some(b'*' | b'+' | b'-' | b'$' | b':')) {
        return None;
    }
    let text = bytes_to_text_preview(&p[..p.len().min(160)], 160);
    let command = text
        .split_whitespace()
        .find(|c| c.len() > 2 && c.chars().all(|ch| ch.is_ascii_alphabetic()))
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or_default();
    let label = if command.is_empty() {
        "command"
    } else {
        &command
    };
    let summary = format!("Redis {label}");
    Some(vec![
        ("redis_command", command.clone()),
        ("summary", summary),
    ])
}

// ---------------------------------------------------------- SIP / SSDP

fn decode_sip(p: &[u8]) -> Option<Fields> {
    let line = ascii_line(p);
    if line.is_empty() {
        return None;
    }
    Some(vec![
        ("sip_method", split_n(&line, ' ', 2)[0].to_string()),
        ("sip_from", header_value(p, "From")),
        ("sip_to", header_value(p, "To")),
        ("summary", format!("SIP {line}")),
    ])
}

fn decode_ssdp(p: &[u8]) -> Option<Fields> {
    let line = ascii_line(p);
    if line.is_empty() {
        return None;
    }
    let mut target = header_value(p, "ST");
    if target.is_empty() {
        target = header_value(p, "NT");
    }
    let method = split_n(&line, ' ', 2)[0].to_string();
    let mut summary = format!("SSDP {method}");
    if !target.is_empty() {
        summary.push_str(&format!(" for {target}"));
    }
    Some(vec![
        ("ssdp_method", method),
        ("ssdp_target", target),
        ("summary", summary),
    ])
}

// ------------------------------------------- binary infrastructure protocols

fn decode_bgp(p: &[u8]) -> Option<Fields> {
    // A BGP message opens with a 16-byte all-ones marker, then length+type.
    if p.len() < 19 || p[..16].iter().any(|&b| b != 0xff) {
        return None;
    }
    let kind = match p[18] {
        1 => "OPEN".to_string(),
        2 => "UPDATE".into(),
        3 => "NOTIFICATION".into(),
        4 => "KEEPALIVE".into(),
        5 => "ROUTE-REFRESH".into(),
        other => format!("type-{other}"),
    };
    Some(vec![
        ("bgp_message", kind.clone()),
        ("summary", format!("BGP {kind}")),
    ])
}

fn decode_kerberos(p: &[u8]) -> Option<Fields> {
    // Application-tagged ASN.1: 0x6a = AS-REQ (application 10), etc.
    let tag = *p.first()?;
    if tag & 0xE0 != 0x60 {
        return None;
    }
    let kind = match tag & 0x1F {
        10 => "AS-REQ",
        11 => "AS-REP",
        12 => "TGS-REQ",
        13 => "TGS-REP",
        14 => "AP-REQ",
        15 => "AP-REP",
        30 => "KRB-ERROR",
        _ => return None,
    };
    Some(vec![
        ("kerberos_message", kind.into()),
        ("summary", format!("Kerberos {kind}")),
    ])
}

fn decode_ldap(p: &[u8]) -> Option<Fields> {
    // SEQUENCE { messageID INTEGER, protocolOp [APPLICATION n] ... }
    if p.len() < 7 || p[0] != 0x30 {
        return None;
    }
    let mut offset = 2usize;
    if p[1] & 0x80 != 0 {
        offset = 2 + (p[1] & 0x7F) as usize;
    }
    if offset + 2 > p.len() || p[offset] != 0x02 {
        return None;
    }
    offset += 2 + p[offset + 1] as usize;
    let op = match p.get(offset)? & 0x1F {
        0 => "bind-request",
        1 => "bind-response",
        2 => "unbind-request",
        3 => "search-request",
        4 => "search-entry",
        5 => "search-done",
        6 => "modify-request",
        8 => "add-request",
        10 => "delete-request",
        16 => "abandon-request",
        23 => "extended-request",
        _ => return None,
    };
    Some(vec![
        ("ldap_operation", op.into()),
        ("summary", format!("LDAP {op}")),
    ])
}

fn decode_smb(p: &[u8]) -> Option<Fields> {
    // NetBIOS session framing puts 4 bytes in front of the SMB header.
    for start in [0usize, 4] {
        let Some(magic) = p.get(start..start + 4) else {
            continue;
        };
        if magic == b"\xfeSMB" && p.len() >= start + 16 {
            let command = le16(p, start + 12);
            let name = match command {
                0 => "NEGOTIATE".to_string(),
                1 => "SESSION_SETUP".into(),
                2 => "LOGOFF".into(),
                3 => "TREE_CONNECT".into(),
                4 => "TREE_DISCONNECT".into(),
                5 => "CREATE".into(),
                6 => "CLOSE".into(),
                8 => "READ".into(),
                9 => "WRITE".into(),
                14 => "QUERY_DIRECTORY".into(),
                16 => "QUERY_INFO".into(),
                other => format!("command-{other}"),
            };
            return Some(vec![
                ("smb_version", "SMB2".into()),
                ("smb_command", name.clone()),
                ("summary", format!("SMB2 {name}")),
            ]);
        }
        if magic == b"\xffSMB" {
            return Some(vec![
                ("smb_version", "SMB1".into()),
                ("summary", "SMB1 (legacy dialect)".into()),
            ]);
        }
    }
    None
}

fn decode_quic(p: &[u8]) -> Option<Fields> {
    if p.len() < 5 || p[0] & 0x80 == 0 {
        return None;
    }
    let version = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
    if version == 0 {
        return Some(vec![
            ("quic_version", "negotiation".into()),
            ("summary", "QUIC version negotiation".into()),
        ]);
    }
    let kind = ["initial", "0-RTT", "handshake", "retry"][((p[0] & 0x30) >> 4) as usize];
    Some(vec![
        ("quic_version", format!("0x{version:08x}")),
        ("quic_packet", kind.into()),
        ("summary", format!("QUIC {kind}")),
    ])
}

fn decode_stun(p: &[u8]) -> Option<Fields> {
    if p.len() < 20 || p[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        return None;
    }
    let method = match be16(p, 0) {
        0x0001 => "binding-request",
        0x0101 => "binding-response",
        0x0111 => "binding-error",
        _ => "message",
    };
    Some(vec![
        ("stun_method", method.into()),
        ("summary", format!("STUN {method}")),
    ])
}

fn decode_isakmp(p: &[u8]) -> Option<Fields> {
    if p.len() < 28 {
        return None;
    }
    let exchange = match p[18] {
        2 => "identity-protection".to_string(),
        4 => "aggressive".into(),
        5 => "informational".into(),
        34 => "IKE_SA_INIT".into(),
        35 => "IKE_AUTH".into(),
        36 => "CREATE_CHILD_SA".into(),
        37 => "INFORMATIONAL".into(),
        other => format!("exchange-{other}"),
    };
    let version = p[17];
    Some(vec![
        ("isakmp_exchange", exchange.clone()),
        (
            "isakmp_version",
            format!("{}.{}", version >> 4, version & 0x0F),
        ),
        ("summary", format!("ISAKMP/IKEv{} {exchange}", version >> 4)),
    ])
}

fn decode_wireguard(p: &[u8]) -> Option<Fields> {
    if p.len() < 4 || p[1..4] != [0, 0, 0] {
        return None;
    }
    let kind = match p[0] {
        1 => "handshake-initiation",
        2 => "handshake-response",
        3 => "cookie-reply",
        4 => "transport-data",
        _ => return None,
    };
    Some(vec![
        ("wireguard_message", kind.into()),
        ("summary", format!("WireGuard {kind}")),
    ])
}

fn decode_vxlan(p: &[u8]) -> Option<Fields> {
    if p.len() < 8 || p[0] & 0x08 == 0 {
        return None;
    }
    let vni = u32::from_be_bytes([0, p[4], p[5], p[6]]);
    Some(vec![
        ("vxlan_vni", vni.to_string()),
        ("summary", format!("VXLAN VNI {vni}")),
    ])
}

// ------------------------------------------------- link-layer discovery

/// LLDP TLVs: the system name and port id say which switch port a host is
/// plugged into.
fn decode_lldp(p: &[u8]) -> Option<Fields> {
    let (mut seen, mut system_name, mut port_id, mut port_desc) =
        (false, String::new(), String::new(), String::new());
    let mut offset = 0usize;
    while offset + 2 <= p.len() {
        let header = be16(p, offset);
        let (kind, length) = (header >> 9, (header & 0x01FF) as usize);
        offset += 2;
        if kind == 0 || offset + length > p.len() {
            break;
        }
        let value = &p[offset..offset + length];
        match kind {
            5 => {
                system_name = bytes_to_text_preview(value, 80);
                seen = true;
            }
            4 => {
                port_desc = bytes_to_text_preview(value, 80);
                seen = true;
            }
            2 if value.len() > 1 => {
                port_id = bytes_to_text_preview(&value[1..], 60);
                seen = true;
            }
            _ => {}
        }
        offset += length;
    }
    if !seen {
        return None;
    }
    let _ = port_desc; // not a stored facet; read only to mirror the walk
    let label = if system_name.is_empty() {
        "neighbour"
    } else {
        &system_name
    };
    let mut summary = format!("LLDP {label}");
    if !port_id.is_empty() {
        summary.push_str(&format!(" port {port_id}"));
    }
    Some(vec![
        ("lldp_port_id", port_id.clone()),
        ("summary", summary),
    ])
}

fn decode_eapol(p: &[u8]) -> Option<Fields> {
    if p.len() < 4 {
        return None;
    }
    let kind = match p[1] {
        0 => "EAP-packet".to_string(),
        1 => "start".into(),
        2 => "logoff".into(),
        3 => "key".into(),
        4 => "encapsulated-ASF-alert".into(),
        other => format!("type-{other}"),
    };
    Some(vec![
        ("eapol_type", kind.clone()),
        ("summary", format!("802.1X EAPOL {kind}")),
    ])
}

/// CDP TLVs, for the device id a Cisco neighbour announces.
fn decode_cdp(p: &[u8]) -> Option<Fields> {
    if p.len() < 4 {
        return None;
    }
    let mut offset = 4usize;
    let mut f: Fields = Vec::new();
    let mut device = String::new();
    while offset + 4 <= p.len() {
        let kind = be16(p, offset);
        let length = be16(p, offset + 2) as usize;
        if length < 4 || offset + length > p.len() {
            break;
        }
        let value = &p[offset + 4..offset + length];
        match kind {
            0x0001 => {
                device = bytes_to_text_preview(value, 80);
                f.retain(|(k, _)| *k != "cdp_device_id");
                f.push(("cdp_device_id", device.clone()));
            }
            0x0003 => {
                f.retain(|(k, _)| *k != "cdp_port_id");
                f.push(("cdp_port_id", bytes_to_text_preview(value, 60)));
            }
            0x0005 => {
                f.retain(|(k, _)| *k != "cdp_software");
                f.push(("cdp_software", bytes_to_text_preview(value, 100)));
            }
            _ => {}
        }
        offset += length;
    }
    if f.is_empty() {
        return None;
    }
    let label = if device.is_empty() {
        "advertisement"
    } else {
        &device
    };
    f.push(("summary", format!("CDP {label}")));
    Some(f)
}

/// Python `app_decoders.decode`: fields for a payload already named
/// `proto`, or `None` when the bytes do not look like that protocol.
pub fn decode(proto: &str, payload: &[u8]) -> Option<Fields> {
    if payload.is_empty() {
        return None;
    }
    match proto.trim().to_ascii_lowercase().as_str() {
        "tls" => decode_tls(payload),
        "ssh" => decode_ssh(payload),
        "http" | "http-proxy" => decode_http(payload),
        "ntp" => decode_ntp(payload),
        "ftp" => decode_line_protocol(payload, "FTP"),
        "smtp" => decode_line_protocol(payload, "SMTP"),
        "pop3" => decode_line_protocol(payload, "POP3"),
        "imap" => decode_line_protocol(payload, "IMAP"),
        "irc" => decode_line_protocol(payload, "IRC"),
        "nntp" => decode_line_protocol(payload, "NNTP"),
        "redis" => decode_redis(payload),
        "sip" => decode_sip(payload),
        "ssdp" => decode_ssdp(payload),
        "bgp" => decode_bgp(payload),
        "kerberos" => decode_kerberos(payload),
        "ldap" => decode_ldap(payload),
        "smb" => decode_smb(payload),
        "quic" => decode_quic(payload),
        "stun" => decode_stun(payload),
        "isakmp" => decode_isakmp(payload),
        "wireguard" => decode_wireguard(payload),
        "vxlan" => decode_vxlan(payload),
        "lldp" => decode_lldp(payload),
        "eapol" => decode_eapol(payload),
        "cdp" => decode_cdp(payload),
        _ => None,
    }
}

// ===================================== protocol parsers of sniffer.py
//
// Unlike `decode`, these claim the packet by port and always return fields
// (their own `proto` and at least a summary), like the Python parsers.

fn summary_only(proto: &'static str, summary: &str) -> Fields {
    vec![
        ("proto", proto.into()),
        ("summary", summary.into()),
        ("banner_text", summary.into()),
    ]
}

fn with_summary(proto: &'static str, mut f: Fields, summary: String) -> Fields {
    f.insert(0, ("proto", proto.into()));
    f.push(("summary", summary.clone()));
    f.push(("banner_text", summary.clone()));
    f.push(("payload_text", summary));
    f
}

pub fn parse_dhcp(p: &[u8]) -> Fields {
    if p.len() < 240 || p[236..240] != [0x63, 0x82, 0x53, 0x63] {
        return summary_only("dhcp", "DHCP/BOOTP packet");
    }
    let (mut msg_type, mut requested, mut hostname, mut vendor) =
        (None, String::new(), String::new(), String::new());
    let mut offset = 240usize;
    while offset < p.len() {
        let code = p[offset];
        offset += 1;
        if code == 0xFF {
            break;
        }
        if code == 0x00 {
            continue;
        }
        if offset >= p.len() {
            break;
        }
        let length = p[offset] as usize;
        offset += 1;
        if offset + length > p.len() {
            break;
        }
        let value = &p[offset..offset + length];
        offset += length;
        match code {
            53 if length == 1 => msg_type = Some(value[0]),
            50 if length == 4 => {
                requested = Ipv4Addr::new(value[0], value[1], value[2], value[3]).to_string()
            }
            12 => hostname = ascii_replace(value),
            60 => vendor = ascii_replace(value),
            _ => {}
        }
    }
    let type_name = match msg_type {
        Some(1) => "DISCOVER".to_string(),
        Some(2) => "OFFER".into(),
        Some(3) => "REQUEST".into(),
        Some(4) => "DECLINE".into(),
        Some(5) => "ACK".into(),
        Some(6) => "NAK".into(),
        Some(7) => "RELEASE".into(),
        Some(8) => "INFORM".into(),
        Some(other) => format!("type {other}"),
        None => "message".into(),
    };
    let mut parts = vec![format!("DHCP {type_name}")];
    if !hostname.is_empty() {
        parts.push(format!("host={hostname}"));
    }
    if !requested.is_empty() {
        parts.push(format!("requested={requested}"));
    }
    if !vendor.is_empty() {
        parts.push(format!("vendor={vendor}"));
    }
    let f: Fields = vec![
        (
            "dhcp_msg_type",
            if msg_type.is_some() {
                type_name
            } else {
                String::new()
            },
        ),
        ("dhcp_hostname", hostname),
        ("dhcp_requested_ip", requested),
        ("dhcp_vendor_class", vendor),
    ];
    with_summary("dhcp", f, parts.join(" "))
}

/// RFC 1002 §4.1 first-level encoded NetBIOS name (32 half-ASCII bytes).
pub fn decode_nbns_name(encoded: &[u8]) -> String {
    if encoded.len() != 32 {
        return String::new();
    }
    let mut out = String::new();
    for pair in encoded.chunks(2) {
        let (hi, lo) = (pair[0].wrapping_sub(0x41), pair[1].wrapping_sub(0x41));
        if hi > 15 || lo > 15 {
            return String::new();
        }
        out.push(char::from((hi << 4) | lo));
    }
    out.trim_end_matches('\0').trim_end().to_string()
}

pub fn parse_nbns(p: &[u8]) -> Fields {
    if p.len() < 12 {
        return summary_only("nbns", "NBNS packet");
    }
    let is_response = be16(p, 2) & 0x8000 != 0;
    let qdcount = be16(p, 4);
    let mut name = String::new();
    if qdcount >= 1 && p.len() >= 13 && p[12] == 32 && p.len() >= 45 {
        name = decode_nbns_name(&p[13..45]);
    }
    let mut summary = format!("NBNS {}", if is_response { "response" } else { "query" });
    if !name.is_empty() {
        summary.push_str(&format!(" for {name}"));
    }
    with_summary("nbns", Vec::new(), summary)
}

fn modbus_function_name(code: u8) -> String {
    match code {
        1 => "read-coils",
        2 => "read-discrete-inputs",
        3 => "read-holding-registers",
        4 => "read-input-registers",
        5 => "write-single-coil",
        6 => "write-single-register",
        7 => "read-exception-status",
        8 => "diagnostics",
        11 => "get-comm-event-counter",
        15 => "write-multiple-coils",
        16 => "write-multiple-registers",
        17 => "report-server-id",
        20 => "read-file-record",
        21 => "write-file-record",
        22 => "mask-write-register",
        23 => "read-write-multiple-registers",
        24 => "read-fifo-queue",
        43 => "encapsulated-interface-transport",
        _ => return format!("fc-{code}"),
    }
    .to_string()
}

/// MBAP header (transaction, protocol, length, unit) then the function code;
/// an exception response sets the code's top bit.
pub fn parse_modbus(p: &[u8]) -> Fields {
    if p.len() < 8 {
        return summary_only("modbus", "Modbus packet");
    }
    let unit = p[6];
    let code = p[7];
    let base = code & 0x7F;
    let name = modbus_function_name(base);
    let is_write = [5, 6, 15, 16, 21, 22, 23].contains(&base);
    let summary = if code & 0x80 != 0 {
        let exception = p
            .get(8)
            .map(|c| c.to_string())
            .unwrap_or_else(|| "None".into());
        format!("Modbus EXCEPTION {name} unit={unit} code={exception}")
    } else {
        let kind = if is_write { "write" } else { "read/other" };
        format!("Modbus {name} ({kind}) unit={unit}")
    };
    let f: Fields = vec![
        ("modbus_unit_id", unit.to_string()),
        ("modbus_function_code", base.to_string()),
        ("modbus_is_write", yes_no(is_write)),
    ];
    with_summary("modbus", f, summary)
}

pub const DNP3_START: &[u8] = b"\x05\x64";

fn dnp3_function_name(code: u8) -> String {
    match code {
        0 => "confirm",
        1 => "read",
        2 => "write",
        3 => "select",
        4 => "operate",
        5 => "direct-operate",
        6 => "direct-operate-noack",
        7 => "immediate-freeze",
        8 => "immediate-freeze-noack",
        9 => "freeze-clear",
        10 => "freeze-clear-noack",
        11 => "freeze-at-time",
        12 => "freeze-at-time-noack",
        13 => "cold-restart",
        14 => "warm-restart",
        15 => "initialize-data",
        16 => "initialize-application",
        17 => "start-application",
        18 => "stop-application",
        19 => "save-configuration",
        20 => "enable-unsolicited",
        21 => "disable-unsolicited",
        22 => "assign-class",
        23 => "delay-measure",
        24 => "record-current-time",
        129 => "response",
        130 => "unsolicited-response",
        _ => return format!("fc-{code}"),
    }
    .to_string()
}

/// Best effort: the fixed data-link header and, for a short single-block
/// frame, the application function code after the link CRC (offset 12).
pub fn parse_dnp3(p: &[u8]) -> Fields {
    if p.len() < 10 || !p.starts_with(DNP3_START) {
        return summary_only("dnp3", "DNP3 packet");
    }
    let dest = le16(p, 4);
    let src = le16(p, 6);
    let code = p.get(12).copied();
    let name = code
        .map(dnp3_function_name)
        .unwrap_or_else(|| "unknown".into());
    let f: Fields = vec![
        ("dnp3_dest", dest.to_string()),
        ("dnp3_src", src.to_string()),
        (
            "dnp3_function_code",
            code.map(|c| c.to_string()).unwrap_or_default(),
        ),
    ];
    with_summary("dnp3", f, format!("DNP3 {name} src={src} dest={dest}"))
}

/// Minimal BER length octets (short and long form).
fn read_ber_length(data: &[u8], offset: usize) -> (Option<usize>, usize) {
    let Some(&first) = data.get(offset) else {
        return (None, offset);
    };
    let offset = offset + 1;
    if first < 0x80 {
        return (Some(first as usize), offset);
    }
    let count = (first & 0x7F) as usize;
    if count == 0 || offset + count > data.len() || count > 8 {
        return (None, offset);
    }
    let length = data[offset..offset + count].iter().fold(0usize, |acc, &b| {
        acc.saturating_mul(256).saturating_add(b as usize)
    });
    (Some(length), offset + count)
}

/// SNMPv1/v2c: SEQUENCE { INTEGER version, OCTET STRING community, PDU }.
/// The community is the protocol's whole access control, in cleartext.
pub fn parse_snmp(p: &[u8]) -> Fields {
    if p.len() < 2 || p[0] != 0x30 {
        return summary_only("snmp", "SNMP packet");
    }
    let (_, mut pos) = read_ber_length(p, 1);
    let mut version: Option<u64> = None;
    let mut community = String::new();
    if p.get(pos) == Some(&0x02) {
        let (length, next) = read_ber_length(p, pos + 1);
        pos = next;
        if let Some(length) = length.filter(|&l| l > 0 && pos + l <= p.len()) {
            if length <= 8 {
                version = Some(
                    p[pos..pos + length]
                        .iter()
                        .fold(0u64, |acc, &b| (acc << 8) | b as u64),
                );
            }
            pos += length;
        }
    }
    if p.get(pos) == Some(&0x04) {
        let (length, next) = read_ber_length(p, pos + 1);
        pos = next;
        if let Some(length) = length.filter(|&l| l > 0 && pos + l <= p.len()) {
            community = String::from_utf8_lossy(&p[pos..pos + length]).into_owned();
        }
    }
    let version_name = match version {
        Some(0) => "v1".to_string(),
        Some(1) => "v2c".into(),
        Some(v) => format!("v{v}"),
        None => "?".into(),
    };
    let mut summary = format!("SNMP {version_name}");
    if !community.is_empty() {
        summary.push_str(&format!(" community='{community}'"));
    }
    let f: Fields = vec![
        ("snmp_version", version_name),
        ("snmp_community", community),
    ];
    with_summary("snmp", f, summary)
}

fn take_chars(text: &str, n: usize) -> String {
    text.chars().take(n).collect()
}

pub fn parse_syslog(p: &[u8]) -> Fields {
    let text = bytes_to_text_preview(p, 400);
    let mut message = text.as_str();
    let mut pri: Option<u32> = None;
    if let Some(rest) = text.strip_prefix('<') {
        if let Some(end) = rest.find('>') {
            let digits = &rest[..end];
            if (1..=3).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) {
                pri = digits.parse().ok();
                message = &rest[end + 1..];
            }
        }
    }
    let message = message.trim();
    let mut f: Fields = Vec::new();
    let summary = match pri {
        Some(pri) => {
            let severity = [
                "emergency",
                "alert",
                "critical",
                "error",
                "warning",
                "notice",
                "info",
                "debug",
            ][(pri % 8) as usize];
            let facility = pri / 8;
            f.push(("syslog_severity", severity.into()));
            f.push(("syslog_facility", facility.to_string()));
            let mut s = format!("Syslog facility={facility} severity={severity}");
            if !message.is_empty() {
                s.push_str(&format!(": {}", take_chars(message, 120)));
            }
            s
        }
        None if !message.is_empty() => format!("Syslog: {}", take_chars(message, 120)),
        None => "Syslog message".into(),
    };
    let payload_text = if message.is_empty() {
        summary.clone()
    } else {
        message.to_string()
    };
    f.insert(0, ("proto", "syslog".into()));
    f.push(("summary", summary.clone()));
    f.push(("banner_text", summary));
    f.push(("payload_text", payload_text));
    f
}

pub fn parse_tftp(p: &[u8]) -> Fields {
    if p.len() < 2 {
        return summary_only("tftp", "TFTP packet");
    }
    let opcode = be16(p, 0);
    let name = match opcode {
        1 => "RRQ".to_string(),
        2 => "WRQ".into(),
        3 => "DATA".into(),
        4 => "ACK".into(),
        5 => "ERROR".into(),
        6 => "OACK".into(),
        other => format!("opcode-{other}"),
    };
    let mut summary = format!("TFTP {name}");
    let mut f: Fields = Vec::new();
    if (opcode == 1 || opcode == 2) && p.len() > 2 {
        let mut parts = p[2..].split(|&b| b == 0);
        let filename = parts.next().map(ascii_replace).unwrap_or_default();
        let mode = parts.next().map(ascii_replace).unwrap_or_default();
        if !filename.is_empty() {
            summary.push_str(&format!(" file='{filename}'"));
        }
        if !mode.is_empty() {
            summary.push_str(&format!(" mode={mode}"));
        }
        f.push(("tftp_filename", filename));
        f.push(("tftp_mode", mode));
    }
    with_summary("tftp", f, summary)
}

pub fn parse_radius(p: &[u8]) -> Fields {
    if p.len() < 20 {
        return summary_only("radius", "RADIUS packet");
    }
    let code_name = match p[0] {
        1 => "Access-Request".to_string(),
        2 => "Access-Accept".into(),
        3 => "Access-Reject".into(),
        4 => "Accounting-Request".into(),
        5 => "Accounting-Response".into(),
        11 => "Access-Challenge".into(),
        12 => "Status-Server".into(),
        13 => "Status-Client".into(),
        other => format!("code-{other}"),
    };
    let (mut username, mut nas_ip) = (String::new(), String::new());
    let mut offset = 20usize;
    while offset + 2 <= p.len() {
        let kind = p[offset];
        let length = p[offset + 1] as usize;
        if length < 2 || offset + length > p.len() {
            break;
        }
        let value = &p[offset + 2..offset + length];
        match kind {
            1 => username = String::from_utf8_lossy(value).into_owned(),
            4 if value.len() == 4 => {
                nas_ip = Ipv4Addr::new(value[0], value[1], value[2], value[3]).to_string()
            }
            _ => {}
        }
        offset += length;
    }
    let mut summary = format!("RADIUS {code_name}");
    if !username.is_empty() {
        summary.push_str(&format!(" user='{username}'"));
    }
    if !nas_ip.is_empty() {
        summary.push_str(&format!(" nas={nas_ip}"));
    }
    let f: Fields = vec![("radius_username", username), ("radius_nas_ip", nas_ip)];
    with_summary("radius", f, summary)
}

fn read_mqtt_remaining_length(p: &[u8], mut offset: usize) -> usize {
    let start = offset;
    while offset < p.len() && offset - start < 4 {
        let byte = p[offset];
        offset += 1;
        if byte & 0x80 == 0 {
            break;
        }
    }
    offset
}

fn read_mqtt_string(p: &[u8], offset: usize) -> (String, usize) {
    if offset + 2 > p.len() {
        return (String::new(), offset);
    }
    let length = be16(p, offset) as usize;
    let offset = offset + 2;
    if length == 0 || offset + length > p.len() {
        return (String::new(), offset);
    }
    (
        String::from_utf8_lossy(&p[offset..offset + length]).into_owned(),
        offset + length,
    )
}

/// MQTT: the packet type, and for CONNECT the client id and user name. The
/// password is never read: only whether one is present.
pub fn parse_mqtt(p: &[u8]) -> Fields {
    let Some(&first) = p.first() else {
        return summary_only("mqtt", "MQTT packet");
    };
    let kind = first >> 4;
    let name = match kind {
        1 => "CONNECT".to_string(),
        2 => "CONNACK".into(),
        3 => "PUBLISH".into(),
        4 => "PUBACK".into(),
        5 => "PUBREC".into(),
        6 => "PUBREL".into(),
        7 => "PUBCOMP".into(),
        8 => "SUBSCRIBE".into(),
        9 => "SUBACK".into(),
        10 => "UNSUBSCRIBE".into(),
        11 => "UNSUBACK".into(),
        12 => "PINGREQ".into(),
        13 => "PINGRESP".into(),
        14 => "DISCONNECT".into(),
        other => format!("type-{other}"),
    };
    let mut summary = format!("MQTT {name}");
    let mut f: Fields = Vec::new();
    if kind == 1 && p.len() > 1 {
        let offset = read_mqtt_remaining_length(p, 1);
        let (_, offset) = read_mqtt_string(p, offset);
        let offset = offset + 1; // protocol level
        let flags = p.get(offset).copied().unwrap_or(0);
        let offset = offset + 1 + 2; // flags, keep alive
        let (client_id, mut offset) = read_mqtt_string(p, offset);
        if flags & 0x04 != 0 {
            // will topic and will message
            offset = read_mqtt_string(p, offset).1;
            offset = read_mqtt_string(p, offset).1;
        }
        let mut username = String::new();
        if flags & 0x80 != 0 {
            username = read_mqtt_string(p, offset).0;
        }
        if !client_id.is_empty() {
            summary.push_str(&format!(" client='{client_id}'"));
        }
        if !username.is_empty() {
            summary.push_str(&format!(" user='{username}'"));
        }
        if flags & 0x40 != 0 {
            summary.push_str(" password=<present>");
        }
        f.push(("mqtt_client_id", client_id));
        f.push(("mqtt_username", username));
    }
    with_summary("mqtt", f, summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get<'a>(f: &'a Fields, key: &str) -> &'a str {
        f.iter()
            .rev()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    }

    #[test]
    fn every_produced_key_is_a_column_or_a_detail() {
        let samples: Vec<(&str, Vec<u8>)> = vec![
            ("tls", b"\x16\x03\x03\x00\x10\x02".to_vec()),
            ("ssh", b"SSH-2.0-OpenSSH_9.6\r\n".to_vec()),
            ("http", b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n".to_vec()),
            ("ntp", vec![0x17, 0, 0, 0]),
            ("ftp", b"220 hi\r\n".to_vec()),
            ("redis", b"*1\r\n$4\r\nPING\r\n".to_vec()),
            (
                "sip",
                b"INVITE sip:a SIP/2.0\r\nFrom: a\r\nTo: b\r\n".to_vec(),
            ),
            ("ssdp", b"M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n".to_vec()),
        ];
        for (proto, payload) in samples {
            let f = decode(proto, &payload).unwrap_or_else(|| panic!("{proto}"));
            for (k, _) in &f {
                assert!(
                    DETAIL_KEYS.contains(k) || COLUMN_KEYS.contains(k),
                    "{proto}: {k}"
                );
            }
        }
    }

    #[test]
    fn tls_names_the_handshake_but_not_the_client_hello_version() {
        let hello = decode("tls", b"\x16\x03\x01\x00\x10\x01").unwrap();
        assert_eq!(get(&hello, "summary"), "TLS client-hello");
        assert_eq!(get(&hello, "tls_version"), "TLS 1.0");
        let server = decode("tls", b"\x16\x03\x03\x00\x10\x02").unwrap();
        assert_eq!(get(&server, "summary"), "TLS 1.2 server-hello");
        let data = decode("tls", b"\x17\x03\x03\x00\x10").unwrap();
        assert_eq!(get(&data, "summary"), "TLS 1.2 application-data");
        assert!(decode("tls", b"\x16\x02\x03\x00\x10").is_none());
    }

    #[test]
    fn ssh_and_http_banners() {
        let ssh = decode("ssh", b"SSH-2.0-OpenSSH_9.6 Debian\r\nrest").unwrap();
        assert_eq!(get(&ssh, "ssh_version"), "2.0");
        assert_eq!(get(&ssh, "ssh_software"), "OpenSSH_9.6 Debian");
        assert_eq!(get(&ssh, "banner_text"), "SSH-2.0-OpenSSH_9.6 Debian");
        let resp = decode("http", b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\n\r\n").unwrap();
        assert_eq!(get(&resp, "http_status"), "404");
        assert_eq!(get(&resp, "http_server"), "nginx");
        let req = decode(
            "http-proxy",
            b"POST /login HTTP/1.1\r\nhost: a.example\r\nUser-Agent: curl/8\r\n\r\n",
        )
        .unwrap();
        assert_eq!(get(&req, "http_method"), "POST");
        assert_eq!(get(&req, "http_path"), "/login");
        assert_eq!(get(&req, "http_host"), "a.example");
        assert_eq!(get(&req, "http_user_agent"), "curl/8");
        assert!(decode("http", b"GETX / HTTP/1.1").is_none());
    }

    #[test]
    fn ntp_flags_monlist() {
        let f = decode("ntp", &[0x17, 0x00, 0x03, 0x2a]).unwrap();
        assert_eq!(get(&f, "ntp_mode"), "private");
        assert_eq!(get(&f, "ntp_amplification_candidate"), "yes");
        let client = decode("ntp", &[0x23, 0x02, 0, 0]).unwrap();
        assert_eq!(get(&client, "summary"), "NTP v4 client stratum 2");
    }

    #[test]
    fn binary_protocols() {
        let mut bgp = vec![0xff; 16];
        bgp.extend([0, 19, 4]);
        assert_eq!(
            get(&decode("bgp", &bgp).unwrap(), "bgp_message"),
            "KEEPALIVE"
        );
        assert_eq!(
            get(
                &decode("kerberos", &[0x6a, 0x81]).unwrap(),
                "kerberos_message"
            ),
            "AS-REQ"
        );
        assert!(decode("kerberos", &[0x30]).is_none());
        let ldap = [0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02];
        assert_eq!(
            get(&decode("ldap", &ldap).unwrap(), "ldap_operation"),
            "bind-request"
        );
        let mut smb = vec![0, 0, 0, 0x40];
        smb.extend(b"\xfeSMB");
        smb.extend([0u8; 8]);
        smb.extend([5, 0]);
        smb.extend([0u8; 2]);
        assert_eq!(get(&decode("smb", &smb).unwrap(), "summary"), "SMB2 CREATE");
        assert_eq!(
            get(&decode("smb", b"\xffSMBr").unwrap(), "smb_version"),
            "SMB1"
        );
        let quic = [0xc3, 0, 0, 0, 1, 8];
        assert_eq!(
            get(&decode("quic", &quic).unwrap(), "quic_packet"),
            "initial"
        );
        let mut stun = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
        stun.extend([0u8; 12]);
        assert_eq!(
            get(&decode("stun", &stun).unwrap(), "stun_method"),
            "binding-request"
        );
        let mut ike = vec![0u8; 28];
        ike[17] = 0x20;
        ike[18] = 34;
        let f = decode("isakmp", &ike).unwrap();
        assert_eq!(get(&f, "summary"), "ISAKMP/IKEv2 IKE_SA_INIT");
        assert_eq!(get(&f, "isakmp_version"), "2.0");
        assert_eq!(
            get(
                &decode("wireguard", &[1, 0, 0, 0]).unwrap(),
                "wireguard_message"
            ),
            "handshake-initiation"
        );
        let vx = [0x08, 0, 0, 0, 0, 0x12, 0x34, 0];
        assert_eq!(get(&decode("vxlan", &vx).unwrap(), "vxlan_vni"), "4660");
    }

    #[test]
    fn discovery_protocols() {
        let mut lldp = Vec::new();
        let tlv = |kind: u16, value: &[u8], out: &mut Vec<u8>| {
            out.extend(((kind << 9) | value.len() as u16).to_be_bytes());
            out.extend(value);
        };
        tlv(2, b"\x05gi0/1", &mut lldp);
        tlv(5, b"core-sw", &mut lldp);
        lldp.extend([0, 0]);
        let f = decode("lldp", &lldp).unwrap();
        assert_eq!(get(&f, "summary"), "LLDP core-sw port gi0/1");
        assert_eq!(get(&f, "lldp_port_id"), "gi0/1");
        let mut cdp = vec![2, 180, 0, 0];
        cdp.extend([0, 1, 0, 8]);
        cdp.extend(b"rtr1");
        let f = decode("cdp", &cdp).unwrap();
        assert_eq!(get(&f, "summary"), "CDP rtr1");
        assert_eq!(
            get(&decode("eapol", &[2, 1, 0, 0]).unwrap(), "eapol_type"),
            "start"
        );
    }

    #[test]
    fn text_protocols() {
        let f = decode("smtp", b"250-mail.example.com\r\n250 OK\r\n").unwrap();
        assert_eq!(get(&f, "summary"), "SMTP 250-mail.example.com");
        let r = decode("redis", b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n").unwrap();
        assert_eq!(get(&r, "redis_command"), "GET");
        let s = decode("ssdp", b"NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\n\r\n").unwrap();
        assert_eq!(get(&s, "summary"), "SSDP NOTIFY for upnp:rootdevice");
        let sip = decode(
            "sip",
            b"REGISTER sip:x SIP/2.0\r\nFrom: <sip:a@x>\r\nTo: <sip:b@x>\r\n",
        )
        .unwrap();
        assert_eq!(get(&sip, "sip_from"), "<sip:a@x>");
        assert_eq!(get(&sip, "sip_to"), "<sip:b@x>");
    }

    #[test]
    fn decoders_survive_every_truncation() {
        let samples: Vec<Vec<u8>> = vec![
            b"\x16\x03\x03\x00\x10\x02".to_vec(),
            b"\x30\x84\x02\x01\x01\x60".to_vec(),
            [vec![0xff; 16], vec![0, 19, 4]].concat(),
            b"\x00\x00\x00\x40\xfeSMB\x00\x00\x00\x00\x05\x00".to_vec(),
            vec![0x02, 0x06, 0x05, b'g', b'i', 0x0a, 0x07],
        ];
        let protos = [
            "tls",
            "ssh",
            "http",
            "ntp",
            "redis",
            "sip",
            "ssdp",
            "bgp",
            "kerberos",
            "ldap",
            "smb",
            "quic",
            "stun",
            "isakmp",
            "wireguard",
            "vxlan",
            "lldp",
            "eapol",
            "cdp",
        ];
        for sample in &samples {
            for n in 0..=sample.len() {
                for proto in protos {
                    let _ = decode(proto, &sample[..n]);
                }
                let _ = parse_dhcp(&sample[..n]);
                let _ = parse_nbns(&sample[..n]);
                let _ = parse_modbus(&sample[..n]);
                let _ = parse_dnp3(&sample[..n]);
                let _ = parse_snmp(&sample[..n]);
                let _ = parse_syslog(&sample[..n]);
                let _ = parse_tftp(&sample[..n]);
                let _ = parse_radius(&sample[..n]);
                let _ = parse_mqtt(&sample[..n]);
            }
        }
    }

    #[test]
    fn dhcp_reports_the_lease_conversation() {
        let mut p = vec![0u8; 236];
        p.extend([0x63, 0x82, 0x53, 0x63]);
        p.extend([53, 1, 1]);
        p.extend([12, 6]);
        p.extend(b"laptop");
        p.extend([50, 4, 192, 168, 1, 20]);
        p.extend([60, 4]);
        p.extend(b"MSFT");
        p.push(0xff);
        let f = parse_dhcp(&p);
        assert_eq!(
            get(&f, "summary"),
            "DHCP DISCOVER host=laptop requested=192.168.1.20 vendor=MSFT"
        );
        assert_eq!(get(&f, "dhcp_msg_type"), "DISCOVER");
        assert_eq!(get(&f, "dhcp_hostname"), "laptop");
        assert_eq!(get(&parse_dhcp(&[1, 2, 3]), "summary"), "DHCP/BOOTP packet");
    }

    #[test]
    fn nbns_decodes_the_first_level_name() {
        let mut p = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32];
        let name = b"WPAD            ";
        for &b in name {
            p.push(b'A' + (b >> 4));
            p.push(b'A' + (b & 0x0f));
        }
        p.push(0);
        assert_eq!(get(&parse_nbns(&p), "summary"), "NBNS query for WPAD");
    }

    #[test]
    fn industrial_protocols() {
        let f = parse_modbus(&[0, 1, 0, 0, 0, 6, 17, 16, 0, 0]);
        assert_eq!(
            get(&f, "summary"),
            "Modbus write-multiple-registers (write) unit=17"
        );
        assert_eq!(get(&f, "modbus_is_write"), "yes");
        let e = parse_modbus(&[0, 1, 0, 0, 0, 3, 1, 0x83, 2]);
        assert_eq!(
            get(&e, "summary"),
            "Modbus EXCEPTION read-holding-registers unit=1 code=2"
        );
        let d = parse_dnp3(&[0x05, 0x64, 5, 0xc4, 1, 0, 2, 0, 0, 0, 0xc0, 0xc1, 13]);
        assert_eq!(get(&d, "summary"), "DNP3 cold-restart src=2 dest=1");
        assert_eq!(get(&d, "dnp3_function_code"), "13");
    }

    #[test]
    fn snmp_syslog_tftp_radius() {
        let snmp = [
            0x30, 0x10, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0,
        ];
        let f = parse_snmp(&snmp);
        assert_eq!(get(&f, "summary"), "SNMP v2c community='public'");
        let s = parse_syslog(b"<34>Oct 11 22:14:15 host su: failed");
        assert_eq!(get(&s, "syslog_facility"), "4");
        assert_eq!(get(&s, "syslog_severity"), "critical");
        assert_eq!(get(&s, "payload_text"), "Oct 11 22:14:15 host su: failed");
        let t = parse_tftp(b"\x00\x01boot.cfg\x00octet\x00");
        assert_eq!(get(&t, "summary"), "TFTP RRQ file='boot.cfg' mode=octet");
        let mut r = vec![1u8, 7, 0, 40];
        r.extend([0u8; 16]);
        r.extend([1, 7]);
        r.extend(b"alice");
        r.extend([4, 6, 10, 0, 0, 1]);
        let f = parse_radius(&r);
        assert_eq!(
            get(&f, "summary"),
            "RADIUS Access-Request user='alice' nas=10.0.0.1"
        );
    }

    #[test]
    fn mqtt_connect_never_reads_the_password() {
        let mut p = vec![0x10, 0];
        p.extend([0, 4]);
        p.extend(b"MQTT");
        p.extend([4, 0xc2, 0, 60]);
        p.extend([0, 3]);
        p.extend(b"dev");
        p.extend([0, 3]);
        p.extend(b"bob");
        p.extend([0, 6]);
        p.extend(b"secret");
        p[1] = (p.len() - 2) as u8;
        let f = parse_mqtt(&p);
        assert_eq!(
            get(&f, "summary"),
            "MQTT CONNECT client='dev' user='bob' password=<present>"
        );
        assert!(f.iter().all(|(_, v)| !v.contains("secret")));
        assert_eq!(get(&parse_mqtt(&[0xc0, 0]), "summary"), "MQTT PINGREQ");
    }
}
