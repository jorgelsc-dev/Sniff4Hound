//! Per-protocol facets and table columns of the Protocols view (Python
//! `protocol_facets.py`).
//!
//! The tables live in `data/protocol_facets.json`, generated from the Python
//! module, so this file holds only the rules. Facet keys are interpolated
//! into SQL, so every key is checked against [`PACKET_COLUMNS`] or
//! [`DETAIL_KEYS`] before it is used: nothing that comes from a request is
//! ever part of a statement.

use std::collections::HashMap;
use std::sync::OnceLock;

use wsbuilder::Json;

use crate::appdecode::DETAIL_KEYS;

const TABLES: &str = include_str!("../data/protocol_facets.json");

/// Real columns of `packets` a facet may group by.
pub const PACKET_COLUMNS: &[&str] = &[
    "interface",
    "direction",
    "eth_src",
    "eth_dst",
    "eth_type",
    "ip_version",
    "src_ip",
    "dst_ip",
    "proto",
    "src_port",
    "dst_port",
    "ttl",
    "hop_limit",
    "length",
    "payload_len",
    "state",
    "scan_state",
    "tcp_flags",
    "icmp_type",
    "icmp_code",
    "arp_opcode",
    "domain",
    "domain_source",
    "http_method",
    "http_path",
    "http_host",
    "summary",
];

/// Columns whose zero means "does not apply" rather than a reading.
const ZERO_MEANS_ABSENT: &[&str] = &[
    "src_port",
    "dst_port",
    "arp_opcode",
    "eth_type",
    "ip_version",
    "ttl",
    "hop_limit",
];

pub struct Facet {
    pub key: String,
    pub title: String,
    pub subtitle: String,
}

struct Tables {
    known_protocols: Vec<String>,
    default_facets: Vec<Facet>,
    facets: HashMap<String, Vec<Facet>>,
    default_row_columns: Vec<(String, String)>,
    row_columns: HashMap<String, Vec<(String, String)>>,
    labels: HashMap<&'static str, HashMap<i64, String>>,
}

fn strings(item: &Json) -> Vec<String> {
    item.as_array()
        .map(|a| {
            a.iter()
                .map(|v| v.as_str().unwrap_or("").to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn facet_list(value: Option<&Json>) -> Vec<Facet> {
    value
        .and_then(Json::as_array)
        .map(|items| {
            items
                .iter()
                .map(strings)
                .filter(|f| f.len() == 3)
                .map(|f| Facet {
                    key: f[0].clone(),
                    title: f[1].clone(),
                    subtitle: f[2].clone(),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn column_list(value: Option<&Json>) -> Vec<(String, String)> {
    value
        .and_then(Json::as_array)
        .map(|items| {
            items
                .iter()
                .map(strings)
                .filter(|c| c.len() == 2)
                .map(|c| (c[0].clone(), c[1].clone()))
                .collect()
        })
        .unwrap_or_default()
}

fn map_of<T>(value: Option<&Json>, each: impl Fn(Option<&Json>) -> T) -> HashMap<String, T> {
    match value {
        Some(Json::Object(fields)) => fields
            .iter()
            .map(|(k, v)| (k.clone(), each(Some(v))))
            .collect(),
        _ => HashMap::new(),
    }
}

fn tables() -> &'static Tables {
    static TABLES_CELL: OnceLock<Tables> = OnceLock::new();
    TABLES_CELL.get_or_init(|| {
        let root = Json::parse(TABLES).expect("data/protocol_facets.json is valid JSON");
        let mut labels = HashMap::new();
        for name in ["icmp_types", "icmpv6_types", "arp_opcodes", "igmp_types"] {
            let names = map_of(root.get(name), |v| {
                v.and_then(Json::as_str).unwrap_or("").to_string()
            })
            .into_iter()
            .filter_map(|(k, v)| k.parse::<i64>().ok().map(|k| (k, v)))
            .collect();
            labels.insert(name, names);
        }
        Tables {
            known_protocols: root.get("known_protocols").map(strings).unwrap_or_default(),
            default_facets: facet_list(root.get("default_facets")),
            facets: map_of(root.get("facets"), facet_list),
            default_row_columns: column_list(root.get("default_row_columns")),
            row_columns: map_of(root.get("row_columns"), column_list),
            labels,
        }
    })
}

fn declared(key: &str) -> bool {
    PACKET_COLUMNS.contains(&key) || DETAIL_KEYS.contains(&key)
}

/// Every protocol this build can name, for the Protocols rail.
pub fn known_protocols() -> &'static [String] {
    &tables().known_protocols
}

/// Facets for a protocol (the defaults for an unknown one), declared keys only.
pub fn resolve_facets(proto: &str) -> Vec<&'static Facet> {
    let t = tables();
    t.facets
        .get(proto.trim().to_lowercase().as_str())
        .unwrap_or(&t.default_facets)
        .iter()
        .filter(|f| declared(&f.key))
        .collect()
}

/// Columns of the packet table for one protocol.
pub fn resolve_row_columns(proto: &str) -> Vec<(&'static str, &'static str)> {
    let t = tables();
    t.row_columns
        .get(proto.trim().to_lowercase().as_str())
        .unwrap_or(&t.default_row_columns)
        .iter()
        .filter(|(key, _)| declared(key) || key == "updated_at")
        .map(|(k, l)| (k.as_str(), l.as_str()))
        .collect()
}

/// SQL yielding a facet's value, or `None` for an undeclared key.
pub fn facet_expression(key: &str) -> Option<String> {
    let key = key.trim();
    if PACKET_COLUMNS.contains(&key) {
        return Some(key.to_string());
    }
    // A literal JSON path: SQLite binds no parameter there, and the key can
    // only be a member of DETAIL_KEYS.
    DETAIL_KEYS
        .contains(&key)
        .then(|| format!("json_extract(details_json, '$.{key}')"))
}

/// SQL selecting the rows where the facet has a real value.
pub fn facet_present_predicate(key: &str) -> Option<String> {
    let expression = facet_expression(key)?;
    if expression != key.trim() {
        return Some(format!("{expression} IS NOT NULL AND {expression} != ''"));
    }
    if ZERO_MEANS_ABSENT.contains(&key.trim()) {
        return Some(format!("{expression} != 0"));
    }
    Some(format!("{expression} IS NOT NULL AND {expression} != ''"))
}

fn int_of(value: &Json) -> i64 {
    match value {
        Json::Int(i) => *i,
        Json::Float(f) => *f as i64,
        Json::Str(s) => s.trim().parse().unwrap_or(0),
        Json::Bool(b) => *b as i64,
        _ => 0,
    }
}

fn named(table: &str, code: i64) -> Option<&'static String> {
    tables().labels.get(table).and_then(|m| m.get(&code))
}

/// Human label for a grouped value (Python `label_value`).
pub fn label_value(column: &str, value: &Json) -> String {
    match column {
        "icmp_type" | "icmpv6_type" => {
            let table = if column == "icmp_type" {
                "icmp_types"
            } else {
                "icmpv6_types"
            };
            let code = int_of(value);
            match named(table, code) {
                Some(name) => format!("{code} · {name}"),
                None => format!("Type {code}"),
            }
        }
        "arp_opcode" => {
            let code = int_of(value);
            named("arp_opcodes", code)
                .cloned()
                .unwrap_or_else(|| format!("Opcode {code}"))
        }
        "igmp_type" => {
            let code = int_of(value);
            named("igmp_types", code)
                .cloned()
                .unwrap_or_else(|| format!("Type {code}"))
        }
        "src_port" | "dst_port" => match int_of(value) {
            0 => "none".into(),
            port => port.to_string(),
        },
        "ip_version" => match int_of(value) {
            4 => "IPv4".into(),
            6 => "IPv6".into(),
            _ => "unknown".into(),
        },
        _ => {
            let text = match value {
                Json::Null => String::new(),
                Json::Str(s) => s.trim().to_string(),
                Json::Int(i) => i.to_string(),
                Json::Float(f) => f.to_string(),
                Json::Bool(b) => if *b { "True" } else { "False" }.to_string(),
                other => other.dump(),
            };
            if text.is_empty() {
                "none".into()
            } else {
                text
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_load_and_match_the_decoders() {
        let root = Json::parse(TABLES).unwrap();
        let mut expected = strings(root.get("detail_keys").unwrap());
        expected.sort();
        let mut ours: Vec<String> = DETAIL_KEYS.iter().map(|k| k.to_string()).collect();
        ours.sort();
        assert_eq!(
            ours, expected,
            "DETAIL_KEYS drifted from protocol_facets.py"
        );
        let mut columns = strings(root.get("packet_columns").unwrap());
        columns.sort();
        let mut ours: Vec<String> = PACKET_COLUMNS.iter().map(|k| k.to_string()).collect();
        ours.sort();
        assert_eq!(ours, columns);
        assert!(known_protocols().iter().any(|p| p == "modbus"));
        assert!(known_protocols().len() > 100);
    }

    #[test]
    fn facets_are_whitelisted() {
        let arp = resolve_facets("ARP");
        assert!(!arp.is_empty());
        for proto in ["dhcp", "tcp", "unknown-proto", "'; DROP TABLE packets; --"] {
            for facet in resolve_facets(proto) {
                assert!(declared(&facet.key), "{proto}: {}", facet.key);
            }
        }
        assert_eq!(facet_expression("src_ip").as_deref(), Some("src_ip"));
        assert_eq!(
            facet_expression("dhcp_hostname").as_deref(),
            Some("json_extract(details_json, '$.dhcp_hostname')")
        );
        assert_eq!(facet_expression("raw_packet"), None);
        assert_eq!(
            facet_present_predicate("dst_port").as_deref(),
            Some("dst_port != 0")
        );
        let dhcp = resolve_row_columns("dhcp");
        assert!(dhcp.iter().any(|(k, _)| *k == "dhcp_hostname"));
        assert_eq!(resolve_row_columns("nope")[0].0, "updated_at");
    }

    #[test]
    fn labels_follow_python() {
        assert_eq!(
            label_value("arp_opcode", &Json::Int(1)),
            "Request (who-has)"
        );
        assert_eq!(label_value("icmp_type", &Json::Int(8)), "8 · Echo request");
        assert_eq!(label_value("dst_port", &Json::Int(0)), "none");
        assert_eq!(label_value("ip_version", &Json::Int(6)), "IPv6");
        assert_eq!(label_value("domain", &Json::Null), "none");
        assert_eq!(label_value("domain", &Json::Str(" a.b ".into())), "a.b");
    }
}
