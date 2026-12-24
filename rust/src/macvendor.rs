//! Offline MAC-address vendor lookup from IEEE's public registries (Python
//! `mac_vendor.py`).
//!
//! The catalog is bundled from `data/mac_vendors.json` and parsed once, on
//! first use. A lookup takes the longest assignment that applies (MA-S,
//! then MA-M, then MA-L), so a block delegated by a parent OUI keeps its own
//! owner. No address leaves the machine.

use std::collections::HashMap;
use std::sync::OnceLock;

use wsbuilder::{obj, Json};

const CATALOG: &str = include_str!("../data/mac_vendors.json");
const BITS: [usize; 3] = [36, 28, 24];

/// Owner and registry of one assignment.
type Assignment = (String, String);

struct Catalog {
    /// Keyed by prefix bits (36, 28, 24): upper-case hex prefix -> owner.
    tables: HashMap<usize, HashMap<String, Assignment>>,
}

fn catalog() -> &'static Catalog {
    static CELL: OnceLock<Catalog> = OnceLock::new();
    CELL.get_or_init(|| {
        let parsed = Json::parse(CATALOG).unwrap_or(Json::Null);
        let mut tables = HashMap::new();
        for bits in BITS {
            let mut table = HashMap::new();
            if let Some(Json::Object(entries)) = parsed
                .get("prefixes")
                .and_then(|p| p.get(&bits.to_string()))
            {
                for (prefix, value) in entries {
                    let vendor = value.at(0).and_then(Json::as_str).unwrap_or("");
                    if vendor.is_empty() {
                        continue;
                    }
                    let registry = value.at(1).and_then(Json::as_str).unwrap_or("");
                    table.insert(
                        prefix.to_uppercase(),
                        (vendor.to_string(), registry.to_string()),
                    );
                }
            }
            tables.insert(bits, table);
        }
        Catalog { tables }
    })
}

/// The twelve upper-case hex digits of an EUI-48, or "" when it is not one.
fn mac_hex(value: &str) -> String {
    let compact: String = value
        .trim()
        .to_uppercase()
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.' | ' '))
        .collect();
    if compact.len() == 12 && compact.chars().all(|c| c.is_ascii_hexdigit()) {
        compact
    } else {
        String::new()
    }
}

/// What an address is (Python `lookup`): `kind`, `vendor`, `registry`,
/// `prefix` and `prefix_bits`. Never fails.
pub struct Lookup {
    pub kind: &'static str,
    pub vendor: String,
    pub registry: String,
    pub prefix: String,
    pub prefix_bits: i64,
}

impl Lookup {
    fn bare(kind: &'static str) -> Lookup {
        Lookup {
            kind,
            vendor: String::new(),
            registry: String::new(),
            prefix: String::new(),
            prefix_bits: 0,
        }
    }
}

pub fn lookup(mac: &str) -> Lookup {
    let compact = mac_hex(mac);
    if compact.is_empty() {
        return Lookup::bare("invalid");
    }
    if compact == "FFFFFFFFFFFF" {
        return Lookup::bare("broadcast");
    }
    let first = u8::from_str_radix(&compact[..2], 16).unwrap_or(0);
    if first & 0x01 != 0 {
        return Lookup::bare("multicast");
    }
    if first & 0x02 != 0 {
        return Lookup::bare("local");
    }
    let catalog = catalog();
    for bits in BITS {
        let prefix = &compact[..bits / 4];
        if let Some((vendor, registry)) = catalog.tables.get(&bits).and_then(|t| t.get(prefix)) {
            return Lookup {
                kind: "global",
                vendor: vendor.clone(),
                registry: registry.clone(),
                prefix: prefix.to_string(),
                prefix_bits: bits as i64,
            };
        }
    }
    Lookup::bare("unknown")
}

/// Adds the lookup of `row[field]` to an API row (Python `enrich`).
pub fn enrich(row: &mut Json, field: &str, prefix: &str) {
    let mac = row
        .get(field)
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    let found = lookup(&mac);
    row.set(&format!("{prefix}vendor"), found.vendor);
    row.set(&format!("{prefix}vendor_registry"), found.registry);
    row.set(&format!("{prefix}vendor_prefix"), found.prefix);
    row.set(&format!("{prefix}vendor_prefix_bits"), found.prefix_bits);
    row.set(&format!("{prefix}address_kind"), found.kind);
}

/// SQL `LIKE '%needle%'` over already lower-cased text: `%` and `_` stay
/// wildcards, as they are in the Python query.
pub fn like_contains(haystack: &str, needle: &str) -> bool {
    let pattern: Vec<char> = format!("%{needle}%").chars().collect();
    let text: Vec<char> = haystack.chars().collect();
    // Classic wildcard match with backtracking on the last `%`.
    let (mut t, mut p) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '_' || pattern[p] == text[t]) {
            t += 1;
            p += 1;
        } else if p < pattern.len() && pattern[p] == '%' {
            star = Some(p);
            mark = t;
            p += 1;
        } else if let Some(s) = star {
            p = s + 1;
            mark += 1;
            t = mark;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '%' {
        p += 1;
    }
    p == pattern.len()
}

/// A predicate true when the vendor of the MAC in `column` matches
/// `LIKE '%needle%'`, with its parameters: the Python query calls a SQLite
/// function for this, which wsbuilder cannot register, so the matching
/// prefixes are worked out here and bound as JSON arrays.
///
/// Longest-match semantics are kept: a block delegated out of a matching
/// OUI to an owner that does not match is excluded.
pub fn vendor_predicate(column: &str, needle: &str) -> (String, Vec<String>) {
    let needle = needle.trim().to_lowercase();
    let catalog = catalog();
    let matching = |bits: usize| -> Vec<&String> {
        catalog
            .tables
            .get(&bits)
            .map(|t| {
                t.iter()
                    .filter(|(_, (vendor, _))| like_contains(&vendor.to_lowercase(), &needle))
                    .map(|(prefix, _)| prefix)
                    .collect()
            })
            .unwrap_or_default()
    };
    let m36 = matching(36);
    let m28 = matching(28);
    let m24 = matching(24);
    if m36.is_empty() && m28.is_empty() && m24.is_empty() {
        return ("0".into(), Vec::new());
    }
    let m28_set: std::collections::HashSet<&str> = m28.iter().map(|s| s.as_str()).collect();
    let m24_set: std::collections::HashSet<&str> = m24.iter().map(|s| s.as_str()).collect();
    let m36_set: std::collections::HashSet<&str> = m36.iter().map(|s| s.as_str()).collect();
    // Delegated blocks below a matching parent whose own owner does not match.
    let x36: Vec<&String> = catalog.tables[&36]
        .keys()
        .filter(|p| {
            !m36_set.contains(p.as_str())
                && (m28_set.contains(&p[..7]) || m24_set.contains(&p[..6]))
        })
        .collect();
    let x28: Vec<&String> = catalog.tables[&28]
        .keys()
        .filter(|p| !m28_set.contains(p.as_str()) && m24_set.contains(&p[..6]))
        .collect();
    let array = |items: &[&String]| {
        let mut out = Json::array();
        for item in items {
            out.push(item.as_str());
        }
        out.dump()
    };
    let hex = format!("UPPER(REPLACE({column}, ':', ''))");
    let set = "(SELECT value FROM json_each(?))";
    let sql = format!(
        "(substr({hex}, 1, 9) IN {set} \
         OR (substr({hex}, 1, 7) IN {set} AND substr({hex}, 1, 9) NOT IN {set}) \
         OR (substr({hex}, 1, 6) IN {set} AND substr({hex}, 1, 7) NOT IN {set} \
             AND substr({hex}, 1, 9) NOT IN {set}))"
    );
    let (m36, m28, m24, x36, x28) = (
        array(&m36),
        array(&m28),
        array(&m24),
        array(&x36),
        array(&x28),
    );
    (sql, vec![m36, m28, x36.clone(), m24, x28, x36])
}

/// Size of the bundled catalog, for diagnostics.
pub fn assignment_counts() -> Json {
    let c = catalog();
    let n = |bits: usize| c.tables.get(&bits).map(|t| t.len() as i64).unwrap_or(0);
    obj! { "24" => n(24), "28" => n(28), "36" => n(36) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_assignment_wins() {
        let xerox = lookup("00:00:00:12:34:56");
        assert_eq!(xerox.kind, "global");
        assert_eq!(xerox.vendor, "XEROX CORPORATION");
        assert_eq!(xerox.prefix_bits, 24);
        let delegated = lookup("00-1B-C5-00-01-02");
        assert_eq!(delegated.vendor, "Converging Systems Inc.");
        assert_eq!(delegated.prefix_bits, 36);
        assert_eq!(lookup("ff:ff:ff:ff:ff:ff").kind, "broadcast");
        assert_eq!(lookup("01:00:5e:00:00:01").kind, "multicast");
        assert_eq!(lookup("02:00:00:00:00:01").kind, "local");
        assert_eq!(lookup("nope").kind, "invalid");
        let counts = assignment_counts();
        assert!(counts.get("24").and_then(Json::as_i64).unwrap_or(0) > 30000);
    }

    #[test]
    fn like_keeps_wildcards() {
        assert!(like_contains("xerox corporation", "rox"));
        assert!(like_contains("xerox corporation", "x_r"));
        assert!(like_contains("xerox corporation", "x%ion"));
        assert!(!like_contains("xerox corporation", "intel"));
        assert!(like_contains("anything", ""));
    }
}
