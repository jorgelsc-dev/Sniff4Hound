//! Packet persistence, ported from the Python `register_packet`: one row
//! in `packets`, its flow upserted, its tags and payload preview, the
//! capture session's counters, and the domain/path catalogs.
//!
//! Raw bytes and the hex preview are only kept for alerting packets with
//! raw retention on: the caller decides (`Pending::raw`).

use wsbuilder::sqlite::{DbError, Row, Value};
use wsbuilder::{obj, params, Json};

use crate::decode::{tcp_port_protocol, udp_port_protocol, Packet};
use crate::detect::Hit;
use crate::store::{utc_now, Store};
use crate::text::{normalize_text, redact_sensitive_text, PAYLOAD_TEXT_MAX_CHARS};

/// A `tags` row: what the console filters packets by.
#[derive(Clone, Debug, PartialEq)]
pub struct Tag {
    pub key: String,
    pub value: String,
    pub severity: String,
}

/// A packet on its way to storage, with what detection said about it.
pub struct Pending {
    pub packet: Packet,
    pub tags: Vec<Tag>,
    /// Python `rule_hits`: the ruleset matches, stored as `rule_hits_json`.
    pub rule_hits: Vec<Json>,
    /// Keep `payload_hex` and `raw_packet` (an alert, with raw retention on).
    pub raw: bool,
}

impl Pending {
    pub fn plain(packet: Packet) -> Pending {
        let tags = base_tags(&packet);
        Pending {
            packet,
            tags,
            rule_hits: Vec::new(),
            raw: false,
        }
    }
}

/// Python `_build_packet_tags` without rule or monitor hits.
pub fn base_tags(packet: &Packet) -> Vec<Tag> {
    let tag = |key: &str, value: String| Tag {
        key: key.into(),
        value,
        severity: String::new(),
    };
    let lower_or = |value: &str, default: &str| {
        let v = value.trim().to_lowercase();
        if v.is_empty() {
            default.to_string()
        } else {
            v
        }
    };
    let mut tags = vec![
        tag("proto", lower_or(&packet.proto, "unknown")),
        tag("state", lower_or(&packet.state, "open")),
        tag("direction", lower_or(&packet.direction, "unknown")),
    ];
    if packet.src_port != 0 {
        tags.push(tag("src_port", packet.src_port.to_string()));
    }
    if packet.dst_port != 0 {
        tags.push(tag("dst_port", packet.dst_port.to_string()));
    }
    tags
}

/// Python `_build_packet_tags`: the base tags, then one `rule` tag per
/// ruleset match and `monitor`/`monitor_id`/`detail` per monitor hit.
pub fn detection_tags(packet: &Packet, rule_hits: &[Json], hits: &[Hit]) -> Vec<Tag> {
    let mut tags = base_tags(packet);
    let push = |tags: &mut Vec<Tag>, key: &str, value: &str, severity: &str| {
        let value = value.trim();
        if !value.is_empty() {
            tags.push(Tag {
                key: key.into(),
                value: value.into(),
                severity: severity.into(),
            });
        }
    };
    for m in rule_hits {
        let text = |k: &str| m.get(k).and_then(Json::as_str).unwrap_or("").to_string();
        let label = [text("label"), text("tag"), text("rule_name")]
            .into_iter()
            .find(|v| !v.is_empty())
            .unwrap_or_default();
        let severity = Some(text("severity")).filter(|s| !s.is_empty());
        push(
            &mut tags,
            "rule",
            &label,
            severity.as_deref().unwrap_or("info"),
        );
    }
    for hit in hits {
        let severity = if hit.severity.is_empty() {
            "info"
        } else {
            hit.severity.as_str()
        };
        let label = [&hit.label, &hit.tag, &hit.monitor_name]
            .into_iter()
            .find(|v| !v.is_empty())
            .map(String::as_str)
            .unwrap_or("");
        push(&mut tags, "monitor", label, severity);
        push(&mut tags, "monitor_id", &hit.monitor_id, severity);
        push(&mut tags, "detail", &hit.detail, severity);
    }
    tags
}

fn tags_json(tags: &[Tag]) -> Json {
    let mut out = Json::array();
    for t in tags {
        let mut item = obj! { "key" => t.key.as_str(), "value" => t.value.as_str() };
        if !t.severity.is_empty() {
            item.set("severity", t.severity.as_str());
        }
        out.push(item);
    }
    out
}

fn proto_name(value: &str) -> String {
    let v = value.trim().to_lowercase();
    if v.is_empty() {
        "unknown".into()
    } else {
        v
    }
}

/// Port of the service side of a conversation (Python `service_endpoint`),
/// never the client's ephemeral port.
pub fn service_port(packet: &Packet) -> i64 {
    let transport = if packet.transport.is_empty() {
        packet.proto.to_lowercase()
    } else {
        packet.transport.to_lowercase()
    };
    let (src, dst) = (packet.src_port, packet.dst_port);
    if !["tcp", "udp", "sctp"].contains(&transport.as_str()) || src == 0 || dst == 0 {
        return 0;
    }
    let flags = packet.tcp_flags.to_uppercase();
    let server_src = if transport == "tcp" && flags.contains("SYN") {
        flags.contains("ACK")
    } else {
        let known = |p: i64| {
            if transport == "tcp" {
                !tcp_port_protocol(p).is_empty()
            } else {
                !udp_port_protocol(p).is_empty()
            }
        };
        if known(src) != known(dst) {
            known(src)
        } else {
            src < dst
        }
    };
    if server_src {
        src
    } else {
        dst
    }
}

/// The capture session packets of one sniffer run belong to.
///
/// The Python runtime created one `sessions` row per stored packet (its
/// `session_id` was always 0); one row per run keeps the same columns
/// without that growth.
pub fn open_session(store: &Store, interfaces: &str) -> Result<i64, DbError> {
    let now = utc_now();
    let rows = store.db().execute(
        "INSERT INTO sessions (network, type, proto, port_mode, port_start, port_end, status,
           timesleep, progress, interface, filter_text, packets_seen, bytes_seen, rules_seen,
           created_at, updated_at)
         VALUES ('0.0.0.0/0', 'all', 'all', 'preset', 0, 0, 'active', 0.5, 0.0, ?, '', 0, 0, 0, ?, ?)",
        &params![interfaces, now.as_str(), now.as_str()],
    )?;
    Ok(rows.lastrowid.unwrap_or(0))
}

pub fn close_session(store: &Store, session_id: i64) -> Result<(), DbError> {
    store.db().execute(
        "UPDATE sessions SET status = 'stopped', updated_at = ? WHERE id = ?",
        &params![utc_now().as_str(), session_id],
    )?;
    Ok(())
}

fn ensure_session(store: &Store, session_id: i64) -> Result<i64, DbError> {
    if session_id > 0
        && store
            .db()
            .fetchone("SELECT id FROM sessions WHERE id = ?", &params![session_id])?
            .is_some()
    {
        return Ok(session_id);
    }
    open_session(store, "")
}

fn normalized_host(host: &str) -> String {
    let mut host = host.trim().to_lowercase();
    let mut port = String::new();
    if host.matches(':').count() == 1 {
        if let Some((name, maybe_port)) = host.rsplit_once(':') {
            if !maybe_port.is_empty() && maybe_port.bytes().all(|b| b.is_ascii_digit()) {
                port = format!(":{maybe_port}");
                host = name.to_string();
            }
        }
    }
    let host = host.trim_end_matches('.');
    format!("{}{port}", crate::lists::normalize_domain(host))
}

fn clean(text: &str) -> String {
    redact_sensitive_text(&normalize_text(text, PAYLOAD_TEXT_MAX_CHARS))
}

/// JSON of a stored row, as the console's live feed reads it.
pub fn row_json(row: &Row) -> Json {
    let mut out = Json::object();
    for (name, value) in row.columns().iter().zip(row.values()) {
        let v = match value {
            Value::Null => Json::Null,
            Value::Integer(i) => Json::Int(*i),
            Value::Real(f) => Json::Float(*f),
            Value::Text(t) => Json::Str(t.clone()),
            Value::Blob(_) => Json::Null,
        };
        out.set(name, v);
    }
    out
}

/// Stores one packet (Python `register_packet`) and returns its row.
pub fn register_packet(store: &Store, session_id: i64, item: &Pending) -> Result<Json, DbError> {
    let (packet, tags) = (&item.packet, item.tags.as_slice());
    let payload_hex = if item.raw {
        packet.payload_hex.as_str()
    } else {
        ""
    };
    let raw_packet = if item.raw && !packet.raw_packet.is_empty() {
        Value::Blob(packet.raw_packet.clone())
    } else {
        Value::Null
    };
    let rule_hits = Json::Array(item.rule_hits.clone()).dump();
    let now = utc_now();
    let payload_text = clean(&packet.payload_text);
    let summary = clean(&packet.summary);
    let banner = clean(if packet.banner_text.is_empty() {
        &payload_text
    } else {
        &packet.banner_text
    });
    let state = {
        let s = packet.state.trim().to_lowercase();
        if !s.is_empty() {
            s
        } else if packet.payload_len > 0 {
            "open".into()
        } else {
            "filtered".into()
        }
    };
    let scan_state = {
        let s = packet.scan_state.trim().to_lowercase();
        if s.is_empty() {
            "active".into()
        } else {
            s
        }
    };
    let domain = crate::lists::normalize_domain(packet.domain.trim().trim_end_matches('.'));
    let http_host = normalized_host(&packet.http_host);
    let proto = proto_name(&packet.proto);
    let tags_text = tags_json(tags).dump();
    let flow_key = packet.flow_key.trim().to_string();
    store.db().transaction(|db| -> Result<Json, DbError> {
        let session_id = ensure_session(store, session_id)?;
        let packet_id = db
            .execute(
                "INSERT INTO packets
                 (session_id, flow_key, interface, direction, eth_src, eth_dst, eth_type, ip_version,
                  src_ip, dst_ip, proto, transport, src_port, dst_port, ttl, hop_limit, length, payload_len,
                  state, scan_state, tcp_flags, icmp_type, icmp_code, arp_opcode, summary,
                  payload_text, payload_hex, banner_text, domain, domain_source, http_method,
                  http_path, http_host, details_json, tags_json, rule_hits_json, raw_packet,
                  created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                         ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                &params![
                    session_id,
                    flow_key.as_str(),
                    packet.interface.trim(),
                    packet.direction.trim(),
                    packet.eth_src.trim(),
                    packet.eth_dst.trim(),
                    packet.eth_type,
                    packet.ip_version,
                    packet.src_ip.trim(),
                    packet.dst_ip.trim(),
                    proto.as_str(),
                    packet.transport.trim().to_lowercase(),
                    packet.src_port,
                    packet.dst_port,
                    packet.ttl,
                    packet.hop_limit,
                    packet.length,
                    packet.payload_len,
                    state.as_str(),
                    scan_state.as_str(),
                    packet.tcp_flags.trim(),
                    packet.icmp_type,
                    packet.icmp_code,
                    packet.arp_opcode,
                    summary.as_str(),
                    payload_text.as_str(),
                    payload_hex,
                    banner.as_str(),
                    domain.as_str(),
                    packet.domain_source.trim(),
                    packet.http_method.trim().to_uppercase(),
                    redact_sensitive_text(packet.http_path.trim()),
                    http_host.as_str(),
                    packet.details_json().dump(),
                    tags_text.as_str(),
                    rule_hits.as_str(),
                    raw_packet,
                    now.as_str(),
                    now.as_str()
                ],
            )?
            .lastrowid
            .unwrap_or(0);
        let tag_keys: Vec<Json> = tags.iter().map(|t| Json::from(t.key.as_str())).collect();
        db.execute(
            "INSERT INTO flows (flow_key, proto, src_ip, dst_ip, src_port, dst_port, packet_count,
               byte_count, state, scan_state, banner_text, tags_json, first_seen, last_seen,
               created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(flow_key) DO UPDATE SET
               packet_count = packet_count + 1,
               byte_count = byte_count + excluded.byte_count,
               state = excluded.state,
               scan_state = excluded.scan_state,
               banner_text = CASE WHEN excluded.banner_text != '' THEN excluded.banner_text ELSE banner_text END,
               tags_json = excluded.tags_json,
               last_seen = excluded.last_seen,
               updated_at = excluded.updated_at",
            &params![
                flow_key.as_str(),
                proto.as_str(),
                packet.src_ip.trim(),
                packet.dst_ip.trim(),
                packet.src_port,
                packet.dst_port,
                packet.length,
                state.as_str(),
                scan_state.as_str(),
                banner.as_str(),
                Json::Array(tag_keys).dump(),
                now.as_str(),
                now.as_str(),
                now.as_str(),
                now.as_str()
            ],
        )?;
        let endpoint_ip = if packet.dst_ip.trim().is_empty() {
            packet.src_ip.trim()
        } else {
            packet.dst_ip.trim()
        };
        let endpoint_port = if packet.dst_port != 0 {
            packet.dst_port
        } else {
            packet.src_port
        };
        for tag in tags.iter().filter(|t| !t.key.trim().is_empty()) {
            db.execute(
                "INSERT INTO tags (packet_id, flow_key, ip, port, proto, key, value, severity, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                &params![
                    packet_id,
                    flow_key.as_str(),
                    endpoint_ip,
                    endpoint_port,
                    proto.as_str(),
                    tag.key.trim(),
                    tag.value.trim(),
                    tag.severity.trim().to_lowercase(),
                    now.as_str(),
                    now.as_str()
                ],
            )?;
        }
        if !payload_text.is_empty() || !banner.is_empty() {
            let plain = if banner.is_empty() { &payload_text } else { &banner };
            db.execute(
                "INSERT INTO payloads (packet_id, flow_key, ip, port, proto, response_plain, response_size,
                   scan_state, port_id, favicon_id, state, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                &params![
                    packet_id,
                    flow_key.as_str(),
                    endpoint_ip,
                    endpoint_port,
                    proto.as_str(),
                    plain.as_str(),
                    plain.len() as i64,
                    scan_state.as_str(),
                    packet_id,
                    packet_id,
                    state.as_str(),
                    now.as_str(),
                    now.as_str()
                ],
            )?;
        }
        db.execute(
            "UPDATE sessions SET packets_seen = packets_seen + 1, bytes_seen = bytes_seen + ?,
               rules_seen = rules_seen + ?, progress = MIN(100.0, progress + 0.25), updated_at = ?
             WHERE id = ?",
            &params![
                if packet.length != 0 { packet.length } else { packet.payload_len },
                item.rule_hits.len() as i64,
                now.as_str(),
                session_id
            ],
        )?;
        let row = db.fetchone("SELECT * FROM packets WHERE id = ?", &params![packet_id])?;
        Ok(row.map(|r| row_json(&r)).unwrap_or(Json::Null))
    })
}

/// Stores a batch in one transaction; a packet that fails is rolled back
/// alone (its savepoint) and reported as `Err`.
pub fn register_packets(
    store: &Store,
    session_id: i64,
    items: &[Pending],
) -> Result<Vec<Result<Json, DbError>>, DbError> {
    store.db().transaction(|_db| -> Result<_, DbError> {
        Ok(items
            .iter()
            .map(|item| register_packet(store, session_id, item))
            .collect())
    })
}

/// Python `record_domain`.
pub fn record_domain(
    store: &Store,
    name: &str,
    source: &str,
    ip: &str,
    port: i64,
    proto: &str,
) -> Result<(), DbError> {
    let name = name.trim().to_lowercase();
    if name.is_empty() {
        return Ok(());
    }
    let now = utc_now();
    store.db().execute(
        "INSERT INTO domains (name, source, ip, port, proto, hit_count, first_seen, last_seen, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
         ON CONFLICT(name) DO UPDATE SET source = excluded.source, ip = excluded.ip,
           port = excluded.port, proto = excluded.proto, hit_count = hit_count + 1,
           last_seen = excluded.last_seen, updated_at = excluded.updated_at",
        &params![
            name.as_str(),
            source,
            ip,
            port,
            proto_name(proto),
            now.as_str(),
            now.as_str(),
            now.as_str(),
            now.as_str()
        ],
    )?;
    Ok(())
}

/// Python `record_path`.
pub fn record_path(
    store: &Store,
    path: &str,
    method: &str,
    host: &str,
    ip: &str,
    port: i64,
) -> Result<(), DbError> {
    // Query strings carry credentials too (`?password=...`).
    let path = redact_sensitive_text(path.trim());
    let path = path.as_str();
    if path.is_empty() {
        return Ok(());
    }
    let method = match method.trim().to_uppercase() {
        m if m.is_empty() => "GET".to_string(),
        m => m,
    };
    let now = utc_now();
    store.db().execute(
        "INSERT INTO paths (path, method, host, ip, port, hit_count, first_seen, last_seen, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
         ON CONFLICT(method, path, host) DO UPDATE SET ip = excluded.ip, port = excluded.port,
           hit_count = hit_count + 1, last_seen = excluded.last_seen, updated_at = excluded.updated_at",
        &params![
            path,
            method.as_str(),
            host.trim().to_lowercase(),
            ip,
            port,
            now.as_str(),
            now.as_str(),
            now.as_str(),
            now.as_str()
        ],
    )?;
    Ok(())
}

/// The domain and path catalogs a stored packet feeds (Python `_record_intel`).
pub fn record_intel(store: &Store, packet: &Packet) -> Result<(), DbError> {
    let ip = if packet.dst_ip.trim().is_empty() {
        packet.src_ip.trim()
    } else {
        packet.dst_ip.trim()
    };
    if !packet.domain.trim().is_empty() {
        record_domain(
            store,
            &packet.domain,
            packet.domain_source.trim(),
            ip,
            service_port(packet),
            &packet.proto,
        )?;
    }
    if !packet.http_path.trim().is_empty() {
        let port = if packet.dst_port != 0 {
            packet.dst_port
        } else {
            packet.src_port
        };
        record_path(
            store,
            &packet.http_path,
            &packet.http_method,
            &packet.http_host,
            ip,
            port,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::tests::{dns_query, tcp_frame, udp_frame};
    use crate::decode::{Decoder, LinkType};

    fn count(store: &Store, table: &str) -> i64 {
        store.count(table).unwrap()
    }

    #[test]
    fn register_writes_every_table() {
        let store = Store::memory();
        let decoder = Decoder::new(Default::default());
        let frame = tcp_frame(
            51000,
            80,
            0x18,
            b"GET /login?token=s3cr3t HTTP/1.1\r\nHost: shop.example\r\nCookie: password=hunter2\r\n\r\n",
        );
        let packet = decoder
            .parse(&frame, LinkType::Ethernet, "eth0", "now")
            .unwrap();
        let session = open_session(&store, "eth0").unwrap();
        let item = Pending::plain(packet.clone());
        let row = register_packet(&store, session, &item).unwrap();
        assert_eq!(row.get("proto").and_then(Json::as_str), Some("http"));
        assert_eq!(
            row.get("http_host").and_then(Json::as_str),
            Some("shop.example")
        );
        assert_eq!(row.get("payload_hex").and_then(Json::as_str), Some(""));
        assert_eq!(row.get("raw_packet"), Some(&Json::Null));
        let text = row.get("payload_text").and_then(Json::as_str).unwrap();
        assert!(text.contains("password=[REDACTED]"), "{text}");
        assert!(!text.contains("hunter2"));
        assert_eq!(
            row.get("http_path").and_then(Json::as_str),
            Some("/login?token=[REDACTED]")
        );
        record_intel(&store, &packet).unwrap();
        // Second packet of the same flow.
        register_packet(&store, session, &item).unwrap();
        assert_eq!(count(&store, "packets"), 2);
        assert_eq!(count(&store, "flows"), 1);
        assert_eq!(count(&store, "tags"), 10);
        assert_eq!(count(&store, "payloads"), 2);
        assert_eq!(count(&store, "sessions"), 1);
        assert_eq!(count(&store, "paths"), 1);
        assert_eq!(count(&store, "domains"), 1);
        let path = store
            .db()
            .fetchone("SELECT path FROM paths", &[])
            .unwrap()
            .unwrap();
        assert_eq!(
            path.get("path").and_then(Value::as_str),
            Some("/login?token=[REDACTED]")
        );
        let flow = store
            .db()
            .fetchone("SELECT packet_count FROM flows", &[])
            .unwrap()
            .unwrap();
        assert_eq!(flow.get("packet_count").and_then(Value::as_i64), Some(2));
        let s = store
            .db()
            .fetchone("SELECT packets_seen FROM sessions", &[])
            .unwrap()
            .unwrap();
        assert_eq!(s.get("packets_seen").and_then(Value::as_i64), Some(2));
    }

    #[test]
    fn batch_and_domain_port() {
        let store = Store::memory();
        let decoder = Decoder::new(Default::default());
        let packet = decoder
            .parse(
                &udp_frame(40000, 53, &dns_query("x.example")),
                LinkType::Ethernet,
                "eth0",
                "now",
            )
            .unwrap();
        assert_eq!(service_port(&packet), 53);
        let mut bare = Pending::plain(packet.clone());
        bare.tags.clear();
        let items = vec![Pending::plain(packet.clone()), bare];
        let out = register_packets(&store, 0, &items).unwrap();
        assert!(out.iter().all(Result::is_ok));
        assert_eq!(count(&store, "packets"), 2);
        record_intel(&store, &packet).unwrap();
        let d = store
            .db()
            .fetchone("SELECT port, source FROM domains", &[])
            .unwrap()
            .unwrap();
        assert_eq!(d.get("port").and_then(Value::as_i64), Some(53));
        assert_eq!(d.get("source").and_then(Value::as_str), Some("dns"));
    }

    #[test]
    fn alerts_keep_raw_bytes_rule_hits_and_detection_tags() {
        let store = Store::memory();
        let decoder = Decoder::new(Default::default());
        let packet = decoder
            .parse(
                &tcp_frame(51000, 4444, 0x18, b"hello"),
                LinkType::Ethernet,
                "eth0",
                "now",
            )
            .unwrap();
        let rule_hits = vec![obj! {
            "rule_id" => "r1", "rule_name" => "Rule one", "tag" => "r1",
            "label" => "", "severity" => "high",
        }];
        let hits = vec![Hit {
            monitor_id: "m1".into(),
            monitor_name: "Monitor".into(),
            tag: "m1".into(),
            label: "Label".into(),
            severity: "critical".into(),
            detail: "10 ports".into(),
        }];
        let tags = detection_tags(&packet, &rule_hits, &hits);
        let extra: Vec<(&str, &str, &str)> = tags[5..]
            .iter()
            .map(|t| (t.key.as_str(), t.value.as_str(), t.severity.as_str()))
            .collect();
        assert_eq!(
            extra,
            [
                ("rule", "r1", "high"),
                ("monitor", "Label", "critical"),
                ("monitor_id", "m1", "critical"),
                ("detail", "10 ports", "critical"),
            ]
        );
        let session = open_session(&store, "eth0").unwrap();
        let alert = Pending {
            packet: packet.clone(),
            tags,
            rule_hits,
            raw: true,
        };
        let row = register_packet(&store, session, &alert).unwrap();
        assert_eq!(
            row.get("payload_hex").and_then(Json::as_str),
            Some(packet.payload_hex.as_str())
        );
        assert!(!packet.payload_hex.is_empty());
        let hits_json = row.get("rule_hits_json").and_then(Json::as_str).unwrap();
        assert!(hits_json.contains("\"rule_id\":\"r1\""), "{hits_json}");
        let stored = store
            .db()
            .fetchone("SELECT length(raw_packet) AS n FROM packets", &[])
            .unwrap()
            .unwrap();
        assert_eq!(
            stored.get("n").and_then(Value::as_i64),
            Some(packet.raw_packet.len() as i64)
        );
        let s = store
            .db()
            .fetchone("SELECT rules_seen FROM sessions", &[])
            .unwrap()
            .unwrap();
        assert_eq!(s.get("rules_seen").and_then(Value::as_i64), Some(1));
    }
}
