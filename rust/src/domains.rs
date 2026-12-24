//! Domain hierarchy backed by the bundled Public Suffix List (Python
//! `domain_names.py`).
//!
//! Grouping names by their last two labels is wrong for
//! `service.example.co.uk`, whose registrable domain is `example.co.uk`. The
//! list's exact, wildcard and exception rules find that boundary without
//! sending any observed name anywhere.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::OnceLock;

use wsbuilder::Json;

const PUBLIC_SUFFIX_LIST: &str = include_str!("../data/public_suffix_list.dat");

struct Rules {
    exact: HashSet<String>,
    wildcard: HashSet<String>,
    exception: HashSet<String>,
}

fn rules() -> &'static Rules {
    static CELL: OnceLock<Rules> = OnceLock::new();
    CELL.get_or_init(|| {
        let mut rules = Rules {
            exact: HashSet::new(),
            wildcard: HashSet::new(),
            exception: HashSet::new(),
        };
        for raw in PUBLIC_SUFFIX_LIST.lines() {
            let rule = raw.trim();
            if rule.is_empty() || rule.starts_with("//") {
                continue;
            }
            let (target, rule) = if let Some(rest) = rule.strip_prefix('!') {
                (&mut rules.exception, rest)
            } else if let Some(rest) = rule.strip_prefix("*.") {
                (&mut rules.wildcard, rest)
            } else {
                (&mut rules.exact, rule)
            };
            let normalized = ascii_name(rule);
            if !normalized.is_empty() {
                target.insert(normalized);
            }
        }
        rules
    })
}

/// RFC 3492 Punycode of one label.
fn punycode(label: &str) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    fn adapt(mut delta: u32, points: u32, first: bool) -> u32 {
        delta /= if first { DAMP } else { 2 };
        delta += delta / points;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (BASE - TMIN + 1) * delta / (delta + SKEW)
    }
    fn digit(d: u32) -> char {
        (if d < 26 {
            b'a' + d as u8
        } else {
            b'0' + (d - 26) as u8
        }) as char
    }
    let input: Vec<u32> = label.chars().map(|c| c as u32).collect();
    let mut output: String = label.chars().filter(char::is_ascii).collect();
    let basic = output.len() as u32;
    let mut handled = basic;
    if basic > 0 {
        output.push('-');
    }
    let (mut n, mut delta, mut bias) = (128u32, 0u32, 72u32);
    while (handled as usize) < input.len() {
        let m = input.iter().copied().filter(|&c| c >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(handled + 1)?)?;
        n = m;
        for &c in &input {
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    output.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                output.push(digit(q));
                bias = adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    Some(output)
}

/// Lower-case ASCII form of a DNS name, or "" when it is not one. A label
/// that cannot be encoded is kept as is, as Python does for the underscore
/// labels of DNS-SD.
fn ascii_name(value: &str) -> String {
    let text = value.trim().trim_matches('.').to_lowercase();
    if text.is_empty() || text.chars().count() > 253 {
        return String::new();
    }
    let mut labels = Vec::new();
    for label in text.split('.') {
        if label.is_empty() {
            return String::new();
        }
        if label.is_ascii() {
            labels.push(label.to_string());
        } else {
            match punycode(label) {
                Some(code) => labels.push(format!("xn--{code}")),
                None => labels.push(label.to_string()),
            }
        }
    }
    labels.join(".")
}

/// The registrable (base) domain of a DNS name. IP literals and one-label
/// names come back unchanged.
pub fn registrable_domain(value: &str) -> String {
    let name = ascii_name(value);
    if name.is_empty() || name.parse::<IpAddr>().is_ok() {
        return name;
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() == 1 {
        return name;
    }
    let rules = rules();
    let (mut exception, mut exact, mut wildcard) = (0usize, 0usize, 0usize);
    for index in 0..labels.len() {
        let suffix = labels[index..].join(".");
        let count = labels.len() - index;
        if rules.exception.contains(&suffix) {
            exception = exception.max(count);
        }
        if rules.exact.contains(&suffix) {
            exact = exact.max(count);
        }
        if index > 0 && rules.wildcard.contains(&suffix) {
            wildcard = wildcard.max(count + 1);
        }
    }
    let public = if exception > 0 {
        exception - 1
    } else {
        1.max(exact).max(wildcard)
    };
    if labels.len() <= public {
        return name;
    }
    labels[labels.len() - (public + 1)..].join(".")
}

/// Adds `base_domain`, `subdomain` and `is_subdomain` for `row[field]`
/// (Python `enrich`).
pub fn enrich(row: &mut Json, field: &str) {
    let raw = row
        .get(field)
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    let name = ascii_name(&raw);
    let base = registrable_domain(&name);
    let mut subdomain = String::new();
    if !name.is_empty() && !base.is_empty() && name != base {
        if let Some(head) = name.strip_suffix(&format!(".{base}")) {
            subdomain = head.to_string();
        }
    }
    row.set("base_domain", base);
    row.set("is_subdomain", !subdomain.is_empty());
    row.set("subdomain", subdomain);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_suffix_boundaries() {
        assert_eq!(registrable_domain("service.example.co.uk"), "example.co.uk");
        assert_eq!(registrable_domain("a.b.example.com."), "example.com");
        assert_eq!(registrable_domain("example.com"), "example.com");
        assert_eq!(registrable_domain("co.uk"), "co.uk");
        assert_eq!(registrable_domain("printer"), "printer");
        assert_eq!(registrable_domain("192.168.1.1"), "192.168.1.1");
        assert_eq!(registrable_domain("_ipp._tcp.local"), "_tcp.local");
        // Wildcard (*.ck) and its exception (!www.ck).
        assert_eq!(registrable_domain("a.b.foo.ck"), "b.foo.ck");
        assert_eq!(registrable_domain("x.www.ck"), "www.ck");
        assert_eq!(registrable_domain(""), "");
    }

    #[test]
    fn punycode_matches_python_idna() {
        // "bücher".encode("idna") == b"xn--bcher-kva"
        assert_eq!(ascii_name("Bücher.example"), "xn--bcher-kva.example");
        // "例え".encode("idna") == b"xn--r8jz45g"
        assert_eq!(ascii_name("例え.jp"), "xn--r8jz45g.jp");
    }

    #[test]
    fn enrich_splits_the_name() {
        let mut row = wsbuilder::obj! { "domain" => "api.example.co.uk" };
        enrich(&mut row, "domain");
        assert_eq!(
            row.get("base_domain").and_then(Json::as_str),
            Some("example.co.uk")
        );
        assert_eq!(row.get("subdomain").and_then(Json::as_str), Some("api"));
        assert_eq!(row.get("is_subdomain").and_then(Json::as_bool), Some(true));
    }
}
