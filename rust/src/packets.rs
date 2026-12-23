//! Packet persistence, ported from the Python `register_packet`: one row
//! in `packets`, its flow upserted, its tags and payload preview, the
//! capture session's counters, and the domain/path catalogs.
//!
//! Raw bytes and the hex preview are only kept for alerting packets with
//! raw retention on; detection is not ported yet, so they are never stored.

use wsbuilder::sqlite::{DbError, Row, Value};
use wsbuilder::{obj, params, Json};

use crate::decode::{tcp_port_protocol, udp_port_protocol, Packet};
use crate::store::{utc_now, Store};
use crate::text::{normalize_text, redact_sensitive_text, PAYLOAD_TEXT_MAX_CHARS};

/// A `tags` row: what the console filters packets by.
#[derive(Clone, Debug, PartialEq)]
pub struct Tag {
    pub key: String,
    pub value: String,
    pub severity: String,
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
pub fn register_packet(
    store: &Store,
    session_id: i64,
    packet: &Packet,
    tags: &[Tag],
) -> Result<Json, DbError> {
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
                         ?, '', ?, ?, ?, ?, ?, ?, ?, ?, '[]', NULL, ?, ?)",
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
                    banner.as_str(),
                    domain.as_str(),
                    packet.domain_source.trim(),
                    packet.http_method.trim().to_uppercase(),
                    redact_sensitive_text(packet.http_path.trim()),
                    http_host.as_str(),
                    packet.details_json().dump(),
                    tags_text.as_str(),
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
               progress = MIN(100.0, progress + 0.25), updated_at = ? WHERE id = ?",
            &params![
                if packet.length != 0 { packet.length } else { packet.payload_len },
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
    items: &[(Packet, Vec<Tag>)],
) -> Result<Vec<Result<Json, DbError>>, DbError> {
    store.db().transaction(|_db| -> Result<_, DbError> {
        Ok(items
            .iter()
            .map(|(packet, tags)| register_packet(store, session_id, packet, tags))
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
        let tags = base_tags(&packet);
        let row = register_packet(&store, session, &packet, &tags).unwrap();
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
        register_packet(&store, session, &packet, &tags).unwrap();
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
        let items = vec![
            (packet.clone(), base_tags(&packet)),
            (packet.clone(), vec![]),
        ];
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
}
