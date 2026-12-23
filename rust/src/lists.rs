//! Blacklist and whitelist entries (Python `SniffStore.*_blacklist_*` and
//! `*_whitelist_*`). A blacklist entry is mirrored into `monitors` as a
//! critical rule (`source = 'blacklist'`); a whitelist entry is not.

use std::net::IpAddr;

use wsbuilder::crypto::random_bytes;
use wsbuilder::sqlite::{Row, Value};
use wsbuilder::{arr, obj, params, Json};

use crate::error::{invalid, ApiError};
use crate::store::{utc_now, Store};

pub const CATEGORIES: &[&str] = &["ip", "domain", "path", "port", "protocol"];
pub const MAX_REGEX_LENGTH: usize = 2048;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ListKind {
    Blacklist,
    Whitelist,
}

impl ListKind {
    fn name(self) -> &'static str {
        match self {
            ListKind::Blacklist => "blacklist",
            ListKind::Whitelist => "whitelist",
        }
    }

    fn table(self) -> &'static str {
        match self {
            ListKind::Blacklist => "blacklist_entries",
            ListKind::Whitelist => "whitelist_entries",
        }
    }
}

fn categories_tuple() -> String {
    let quoted: Vec<String> = CATEGORIES.iter().map(|c| format!("'{c}'")).collect();
    format!("({})", quoted.join(", "))
}

fn hex_id() -> String {
    let mut bytes = [0u8; 6];
    random_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn validate_regex(pattern: &str) -> Result<String, ApiError> {
    let text = pattern.trim();
    if text.is_empty() {
        return Err(invalid("Regex pattern is required"));
    }
    if text.chars().count() > MAX_REGEX_LENGTH {
        return Err(invalid(format!(
            "Regex pattern is too long (max {MAX_REGEX_LENGTH} characters)"
        )));
    }
    wsbuilder::regex::Regex::new(text)
        .map_err(|e| invalid(format!("Invalid regex pattern '{text}': {e}")))?;
    Ok(text.to_string())
}

/// Python `re.escape` (3.7+): escapes only regex metacharacters and whitespace.
fn re_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if "()[]{}?*+-|^$\\.&~# \t\n\r\x0b\x0c".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Regex for an exact IOC inside the packet text (Python
/// `literal_packet_text_pattern`): "evil.com" must not match "notevil.com".
pub fn literal_packet_text_pattern(value: &str) -> String {
    format!(
        "(?<![A-Za-z0-9_.-]){}(?![A-Za-z0-9_.-])",
        re_escape(value.trim())
    )
}

pub(crate) fn normalize_domain(value: &str) -> String {
    let lowered = value.trim_end_matches('.').to_lowercase();
    let labels: Result<Vec<String>, _> = lowered
        .split('.')
        .map(wsbuilder::dns::to_ascii_label)
        .collect();
    labels.map(|l| l.join(".")).unwrap_or(lowered)
}

/// Canonical spelling of an exact value, so the unique index sees
/// equivalent values as the same entry.
pub fn normalize_exact_value(category: &str, value: &str) -> Result<String, ApiError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(invalid("value is required"));
    }
    Ok(match category {
        "ip" => value
            .parse::<IpAddr>()
            .map(|ip| ip.to_string().to_lowercase())
            .unwrap_or_else(|_| value.to_string()),
        "domain" => normalize_domain(value),
        "port" => match value.parse::<u32>() {
            Ok(port) if (1..=65535).contains(&port) && port.to_string() == value => {
                port.to_string()
            }
            _ => return Err(invalid("port must be an integer between 1 and 65535")),
        },
        "protocol" => value.to_lowercase(),
        _ => value.to_string(),
    })
}

fn row_json(row: &Row) -> Json {
    let text = |name: &str| {
        row.get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    obj! {
        "id" => text("id"),
        "category" => text("category"),
        "match_type" => text("match_type"),
        "value" => text("value"),
        "label" => text("label"),
        "enabled" => row.get("enabled").and_then(Value::as_i64).unwrap_or(0) != 0,
        "created_at" => text("created_at"),
        "updated_at" => text("updated_at"),
    }
}

pub fn list(store: &Store, kind: ListKind, category: &str) -> Result<Json, ApiError> {
    let category = category.trim().to_lowercase();
    let table = kind.table();
    let rows = if category.is_empty() {
        store.db().fetchall(
            &format!("SELECT * FROM {table} ORDER BY created_at DESC"),
            &[],
        )?
    } else {
        store.db().fetchall(
            &format!("SELECT * FROM {table} WHERE category = ? ORDER BY created_at DESC"),
            &params![category],
        )?
    };
    let mut out = arr![];
    for row in &rows {
        out.push(row_json(row));
    }
    Ok(out)
}

fn get(store: &Store, kind: ListKind, id: &str) -> Result<Option<Row>, ApiError> {
    Ok(store.db().fetchone(
        &format!("SELECT * FROM {} WHERE id = ?", kind.table()),
        &params![id],
    )?)
}

fn require(store: &Store, kind: ListKind, id: &str) -> Result<Row, ApiError> {
    get(store, kind, id)?.ok_or_else(|| invalid(format!("Unknown {} entry id: {id}", kind.name())))
}

pub fn create(
    store: &Store,
    kind: ListKind,
    category: &str,
    match_type: &str,
    value: &str,
    label: &str,
) -> Result<Json, ApiError> {
    let category = category.trim().to_lowercase();
    if !CATEGORIES.contains(&category.as_str()) {
        return Err(invalid(format!(
            "category must be one of {}",
            categories_tuple()
        )));
    }
    let match_type = match match_type.trim().to_lowercase() {
        t if t.is_empty() => "exact".to_string(),
        t => t,
    };
    if match_type != "exact" && match_type != "regex" {
        return Err(invalid("match_type must be 'exact' or 'regex'"));
    }
    if value.trim().is_empty() {
        return Err(invalid("value is required"));
    }
    let value = if match_type == "regex" {
        validate_regex(value)?
    } else {
        normalize_exact_value(&category, value)?
    };
    let duplicate = || {
        invalid(format!(
            "Ya existe una entrada de {} para {category}/{match_type}: {value}",
            kind.name()
        ))
    };
    let table = kind.table();
    let id = format!("{}-{category}-{}", kind.name(), hex_id());
    let now = utc_now();
    store.db().transaction(|db| -> Result<(), ApiError> {
        let exists = db.fetchone(
            &format!("SELECT id FROM {table} WHERE category = ? AND match_type = ? AND value = ?"),
            &params![category.as_str(), match_type.as_str(), value.as_str()],
        )?;
        if exists.is_some() {
            return Err(duplicate());
        }
        db.execute(
            &format!(
                "INSERT INTO {table} (id, category, match_type, value, label, enabled, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, 1, ?, ?)"
            ),
            &params![id.as_str(), category.as_str(), match_type.as_str(), value.as_str(), label.trim(), now.as_str(), now.as_str()],
        )
        .map_err(|e| if e.is_integrity() { duplicate() } else { e.into() })?;
        Ok(())
    })?;
    let row = require(store, kind, &id)?;
    if kind == ListKind::Blacklist {
        sync_monitor(store, &row)?;
    }
    Ok(row_json(&row))
}

pub fn set_enabled(
    store: &Store,
    kind: ListKind,
    id: &str,
    enabled: bool,
) -> Result<Json, ApiError> {
    require(store, kind, id)?;
    store.db().execute(
        &format!(
            "UPDATE {} SET enabled = ?, updated_at = ? WHERE id = ?",
            kind.table()
        ),
        &params![enabled as i64, utc_now(), id],
    )?;
    let row = require(store, kind, id)?;
    if kind == ListKind::Blacklist {
        sync_monitor(store, &row)?;
    }
    Ok(row_json(&row))
}

pub fn delete(store: &Store, kind: ListKind, id: &str) -> Result<(), ApiError> {
    require(store, kind, id)?;
    store.db().transaction(|db| -> Result<(), ApiError> {
        db.execute(
            &format!("DELETE FROM {} WHERE id = ?", kind.table()),
            &params![id],
        )?;
        if kind == ListKind::Blacklist {
            db.execute(
                "DELETE FROM monitors WHERE id = ? AND source = 'blacklist'",
                &params![id],
            )?;
        }
        Ok(())
    })
}

/// Mirrors one blacklist entry into `monitors` (Python `_sync_blacklist_monitor`).
fn sync_monitor(store: &Store, row: &Row) -> Result<(), ApiError> {
    let text = |name: &str| {
        row.get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let (id, category, match_type, value) = (
        text("id"),
        text("category"),
        text("match_type"),
        text("value"),
    );
    let is_regex = match_type == "regex";
    let single = |key: &str, item: Json| {
        let mut list = arr![];
        list.push(item);
        let mut m = Json::object();
        m.set(key, list);
        m
    };
    let matcher = match (category.as_str(), is_regex) {
        ("ip", true) => single("ip_regex", value.clone().into()),
        ("ip", false) => single("ips", value.trim().to_lowercase().into()),
        ("port", true) => single("port_regex", value.clone().into()),
        ("port", false) => single("ports", value.trim().parse::<i64>().unwrap_or(0).into()),
        ("protocol", true) => single("protocol_regex", value.clone().into()),
        ("protocol", false) => {
            let name = value.trim().to_lowercase();
            single(
                "protocols",
                if name.is_empty() {
                    "unknown".into()
                } else {
                    name
                }
                .into(),
            )
        }
        (_, true) => single("payload_regex", value.clone().into()),
        (_, false) => single("payload_regex", literal_packet_text_pattern(&value).into()),
    };
    let label = match text("label").trim() {
        "" => format!("Blacklisted {category}: {value}"),
        other => other.to_string(),
    };
    let action = obj! {
        "tag" => format!("blacklist-{category}"),
        "label" => label.as_str(),
        "severity" => "critical",
    };
    let enabled = row.get("enabled").and_then(Value::as_i64).unwrap_or(1) != 0;
    let now = utc_now();
    store.db().execute(
        "INSERT INTO monitors (id, name, description, enabled, priority, source, mode, match_json, action_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, 1, 'blacklist', ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           name = excluded.name, description = excluded.description, enabled = excluded.enabled,
           mode = excluded.mode, match_json = excluded.match_json, action_json = excluded.action_json,
           updated_at = excluded.updated_at",
        &params![
            id,
            label.as_str(),
            format!("Blacklist entry ({category}, {match_type}): {value}"),
            enabled as i64,
            if is_regex { "regex" } else { "rule" },
            matcher.dump(),
            action.dump(),
            now.as_str(),
            now.as_str()
        ],
    )?;
    Ok(())
}

pub fn count_ip_packets(store: &Store, ip: &str) -> Result<i64, ApiError> {
    let ip = ip.trim();
    if ip.is_empty() {
        return Ok(0);
    }
    Ok(store
        .db()
        .scalar(
            "SELECT COUNT(*) FROM packets WHERE src_ip = ? OR dst_ip = ?",
            &params![ip, ip],
        )?
        .and_then(|v| v.as_i64())
        .unwrap_or(0))
}

/// Deletes everything captured about one IP (Python `purge_ip_data`).
pub fn purge_ip_data(store: &Store, ip: &str) -> Result<Json, ApiError> {
    let ip = ip.trim();
    let statements: [(&str, &str); 6] = [
        ("tags", "DELETE FROM tags WHERE packet_id IN (SELECT id FROM packets WHERE src_ip = ?1 OR dst_ip = ?1)"),
        ("payloads", "DELETE FROM payloads WHERE packet_id IN (SELECT id FROM packets WHERE src_ip = ?1 OR dst_ip = ?1)"),
        ("packets", "DELETE FROM packets WHERE src_ip = ?1 OR dst_ip = ?1"),
        ("flows", "DELETE FROM flows WHERE src_ip = ?1 OR dst_ip = ?1"),
        ("domains", "DELETE FROM domains WHERE ip = ?1"),
        ("paths", "DELETE FROM paths WHERE ip = ?1"),
    ];
    let mut out = Json::object();
    if ip.is_empty() {
        for (name, _) in statements {
            out.set(name, 0);
        }
        return Ok(out);
    }
    store.db().transaction(|db| -> Result<(), ApiError> {
        for (name, sql) in statements {
            let deleted = db.execute(sql, &params![ip])?.rowcount.max(0);
            out.set(name, deleted);
        }
        Ok(())
    })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_values_are_canonical() {
        assert_eq!(
            normalize_exact_value("ip", "2001:DB8:0:0::1").unwrap(),
            "2001:db8::1"
        );
        assert_eq!(
            normalize_exact_value("domain", "Bücher.Example.").unwrap(),
            "xn--bcher-kva.example"
        );
        assert_eq!(normalize_exact_value("protocol", " TLS ").unwrap(), "tls");
        assert!(normalize_exact_value("port", "080").is_err());
        assert!(normalize_exact_value("port", "70000").is_err());
        assert_eq!(normalize_exact_value("port", "443").unwrap(), "443");
    }

    #[test]
    fn literal_pattern_matches_python() {
        assert_eq!(
            literal_packet_text_pattern("evil.com"),
            r"(?<![A-Za-z0-9_.-])evil\.com(?![A-Za-z0-9_.-])"
        );
    }

    #[test]
    fn blacklist_entry_lifecycle_mirrors_monitor() {
        let store = Store::memory();
        let entry = create(&store, ListKind::Blacklist, "IP", "", "10.0.0.1", "").unwrap();
        let id = entry.get("id").and_then(Json::as_str).unwrap().to_string();
        assert!(id.starts_with("blacklist-ip-") && id.len() == "blacklist-ip-".len() + 12);
        let dup = create(&store, ListKind::Blacklist, "ip", "exact", "10.0.0.1", "x");
        assert!(
            matches!(dup, Err(ApiError::Invalid(m)) if m.starts_with("Ya existe una entrada de blacklist"))
        );
        let monitor = store
            .db()
            .fetchone("SELECT * FROM monitors WHERE id = ?", &params![id.as_str()])
            .unwrap()
            .unwrap();
        assert_eq!(
            monitor.get("match_json").and_then(Value::as_str),
            Some(r#"{"ips":["10.0.0.1"]}"#)
        );
        let off = set_enabled(&store, ListKind::Blacklist, &id, false).unwrap();
        assert_eq!(off.get("enabled").and_then(Json::as_bool), Some(false));
        delete(&store, ListKind::Blacklist, &id).unwrap();
        assert_eq!(store.count("monitors").unwrap(), 0);
        assert!(delete(&store, ListKind::Blacklist, &id).is_err());
    }

    #[test]
    fn whitelist_is_not_mirrored_and_validates() {
        let store = Store::memory();
        assert!(create(&store, ListKind::Whitelist, "mac", "exact", "x", "").is_err());
        assert!(create(&store, ListKind::Whitelist, "ip", "glob", "x", "").is_err());
        assert!(create(&store, ListKind::Whitelist, "path", "regex", "([a-", "").is_err());
        create(
            &store,
            ListKind::Whitelist,
            "domain",
            "exact",
            "Example.com",
            "",
        )
        .unwrap();
        assert_eq!(store.count("monitors").unwrap(), 0);
        let listed = list(&store, ListKind::Whitelist, "domain").unwrap();
        assert_eq!(listed.as_array().map(Vec::len), Some(1));
    }

    #[test]
    fn purge_removes_rows_of_one_ip() {
        let store = Store::memory();
        let now = utc_now();
        store
            .db()
            .execute(
                "INSERT INTO packets (src_ip, dst_ip, created_at, updated_at) VALUES ('1.1.1.1', '2.2.2.2', ?, ?)",
                &params![now.as_str(), now.as_str()],
            )
            .unwrap();
        assert_eq!(count_ip_packets(&store, "2.2.2.2").unwrap(), 1);
        let purged = purge_ip_data(&store, "2.2.2.2").unwrap();
        assert_eq!(purged.get("packets").and_then(Json::as_i64), Some(1));
        assert_eq!(store.count("packets").unwrap(), 0);
    }
}
