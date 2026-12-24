//! Stored detections: the recent-alert feed (Python `list_recent_alerts`)
//! and the packets one monitor matched (Python `list_packets_by_monitor`).

use wsbuilder::sqlite::{DbError, Value};
use wsbuilder::Json;

use crate::detect::describe_match;
use crate::error::{invalid, ApiError};
use crate::listings::{attach_flow_ids, attach_review_labels, rows, scrub_packet};
use crate::monitors;
use crate::store::Store;

fn count(store: &Store, sql: &str, args: &[Value]) -> Result<i64, DbError> {
    Ok(store
        .db()
        .scalar(sql, args)?
        .and_then(|v| v.as_i64())
        .unwrap_or(0))
}

/// Python `_normalize_domain_query`: lower case, no root dot, IDNA, and
/// only valid DNS labels (underscores allowed, for DNS-SD names).
pub fn normalize_domain_query(value: &str) -> Result<String, ApiError> {
    let text = value.trim().to_lowercase();
    let text = text.trim_end_matches('.');
    if text.is_empty() {
        return Err(invalid("domain is required"));
    }
    let labels: Vec<String> = text
        .split('.')
        .map(wsbuilder::dns::to_ascii_label)
        .collect::<Result<_, _>>()
        .map_err(|_| invalid("Dominio no válido"))?;
    let name = labels.join(".");
    let bad_label = |l: &String| {
        l.is_empty()
            || l.len() > 63
            || l.starts_with('-')
            || l.ends_with('-')
            || !l
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    if name.len() > 253 || labels.iter().any(bad_label) {
        return Err(invalid("Dominio no válido"));
    }
    Ok(name)
}

/// Python's exact-entity search: an address matches `src_ip`/`dst_ip` in any
/// of its spellings, anything else the structured domain and HTTP host. Never
/// a substring, so "alerts about 203.0.113.250" cannot return another host.
fn entity_clause(search: &str) -> Result<(String, Vec<Value>), ApiError> {
    if let Ok(ip) = search.parse::<std::net::IpAddr>() {
        let mut variants = vec![search.to_string()];
        let canonical = ip.to_string();
        if canonical != search {
            variants.push(canonical);
        }
        let marks = vec!["?"; variants.len()].join(",");
        let mut args: Vec<Value> = variants.iter().cloned().map(Value::Text).collect();
        args.extend(variants.into_iter().map(Value::Text));
        return Ok((
            format!("(packets.src_ip IN ({marks}) OR packets.dst_ip IN ({marks}))"),
            args,
        ));
    }
    let name = normalize_domain_query(search)?;
    Ok((
        "(RTRIM(LOWER(packets.domain), '.') = ? OR \
          RTRIM(LOWER(SUBSTR(packets.http_host, 1, INSTR(packets.http_host || ':', ':') - 1)), '.') = ?)"
            .into(),
        vec![Value::Text(name.clone()), Value::Text(name)],
    ))
}

fn alert_filter(
    since: &str,
    severity: &str,
    search: &str,
) -> Result<(String, Vec<Value>), ApiError> {
    let mut clauses = vec![
        "tags.key = 'monitor'".to_string(),
        "tags.severity != ''".to_string(),
    ];
    let mut args = Vec::new();
    if !since.is_empty() {
        clauses.push("packets.created_at >= ?".into());
        args.push(Value::Text(since.into()));
    }
    let wanted: Vec<String> = severity
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if !wanted.is_empty() {
        clauses.push(format!(
            "LOWER(tags.severity) IN ({})",
            vec!["?"; wanted.len()].join(",")
        ));
        args.extend(wanted.into_iter().map(Value::Text));
    }
    let search = search.trim();
    if !search.is_empty() {
        let (clause, extra) = entity_clause(search)?;
        clauses.push(clause);
        args.extend(extra);
    }
    Ok((format!("WHERE {}", clauses.join(" AND ")), args))
}

/// A hit's `monitor_id`/`detail` tags sit between its `monitor` tag and the
/// next one (see `packets::detection_tags`): correlating on that window keeps
/// a packet with several hits from fanning out into N x M rows.
const NEXT_MONITOR: &str = "COALESCE((SELECT MIN(nxt.id) FROM tags AS nxt \
     WHERE nxt.packet_id = tags.packet_id AND nxt.key = 'monitor' AND nxt.id > tags.id), \
     9223372036854775807)";

/// Python `list_recent_alerts` and `count_recent_alerts`: one row per hit,
/// newest packet first, without packet bodies.
pub fn recent_alerts(
    store: &Store,
    limit: i64,
    offset: i64,
    since: &str,
    severity: &str,
    search: &str,
) -> Result<(Vec<Json>, i64), ApiError> {
    let (filter, args) = alert_filter(since, severity, search)?;
    let sibling = |key: &str| {
        format!(
            "(SELECT sibling.value FROM tags AS sibling
               WHERE sibling.packet_id = tags.packet_id AND sibling.key = '{key}'
                 AND sibling.id > tags.id AND sibling.id < {NEXT_MONITOR}
               ORDER BY sibling.id ASC LIMIT 1) AS {key}"
        )
    };
    let sql = format!(
        "SELECT packets.id AS packet_id, packets.src_ip AS src_ip, packets.dst_ip AS dst_ip,
                packets.src_port AS src_port, packets.dst_port AS dst_port, packets.proto AS proto,
                packets.interface AS interface, packets.direction AS direction,
                packets.domain AS domain, packets.http_host AS http_host,
                tags.value AS monitor, tags.severity AS severity, packets.created_at AS created_at,
                {}, {}
         FROM tags JOIN packets ON packets.id = tags.packet_id
         {filter}
         ORDER BY packets.id DESC
         LIMIT ? OFFSET ?",
        sibling("monitor_id"),
        sibling("detail"),
    );
    let mut page = args.clone();
    page.push(Value::Integer(limit.max(0)));
    page.push(Value::Integer(offset.max(0)));
    let mut out = rows(store, &sql, &page)?;
    for row in out.iter_mut() {
        for key in ["monitor_id", "detail"] {
            if !matches!(row.get(key), Some(Json::Str(_))) {
                row.set(key, "");
            }
        }
    }
    let total = count(
        store,
        &format!("SELECT COUNT(*) FROM tags JOIN packets ON packets.id = tags.packet_id {filter}"),
        &args,
    )?;
    Ok((out, total))
}

/// Python `list_packets_by_monitor` and `count_packets_by_monitor`. The
/// total ignores `search`, as in Python. Rows never carry `raw_packet`.
pub fn monitor_packets(
    store: &Store,
    monitor_id: &str,
    search: &str,
    limit: i64,
    offset: i64,
    since: &str,
) -> Result<(Vec<Json>, i64), DbError> {
    let mut clauses = vec!["tags.key = 'monitor_id'", "tags.value = ?"];
    let mut args = vec![Value::Text(monitor_id.into())];
    if !since.is_empty() {
        clauses.push("packets.created_at >= ?");
        args.push(Value::Text(since.into()));
    }
    let count_where = clauses.join(" AND ");
    let count_args = args.clone();
    let search = search.trim().to_lowercase();
    if !search.is_empty() {
        clauses.push(
            "(LOWER(packets.src_ip) LIKE ? OR LOWER(packets.dst_ip) LIKE ? OR LOWER(packets.summary) LIKE ? OR \
              LOWER(packets.payload_text) LIKE ? OR LOWER(packets.banner_text) LIKE ? OR \
              CAST(packets.src_port AS TEXT) LIKE ? OR CAST(packets.dst_port AS TEXT) LIKE ?)",
        );
        let needle = format!("%{search}%");
        args.extend(std::iter::repeat(Value::Text(needle)).take(7));
    }
    args.push(Value::Integer(limit.max(0)));
    args.push(Value::Integer(offset.max(0)));
    let sql = format!(
        "SELECT DISTINCT packets.* FROM packets JOIN tags ON tags.packet_id = packets.id
         WHERE {} ORDER BY packets.id DESC LIMIT ? OFFSET ?",
        clauses.join(" AND ")
    );
    let mut out = rows(store, &sql, &args)?;
    let matcher = monitors::get_monitor(store, monitor_id)?
        .and_then(|row| match row.get("match_json") {
            Some(Value::Text(text)) => Json::parse(text).ok(),
            _ => None,
        })
        .filter(|m| matches!(m, Json::Object(_)));
    let raw = monitors::raw_retention_enabled(store)?;
    for row in out.iter_mut() {
        let value = matcher
            .as_ref()
            .map(|m| describe_match(m, row))
            .unwrap_or_default();
        row.set("matched_value", value);
        if let Json::Object(entries) = row {
            entries.retain(|(k, _)| k != "raw_packet");
        }
        scrub_packet(row, raw);
    }
    attach_review_labels(store, &mut out)?;
    attach_flow_ids(store, &mut out)?;
    let total = count(
        store,
        &format!(
            "SELECT COUNT(DISTINCT packets.id) FROM packets JOIN tags ON tags.packet_id = packets.id
             WHERE {count_where}"
        ),
        &count_args,
    )?;
    Ok((out, total))
}
