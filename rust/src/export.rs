//! IOC / evidence export (Python `export.py`): four listings as flat,
//! indicator-shaped rows, in JSON or CSV.
//!
//! - `alerts`: monitor hits grouped per (rule, source, destination, port,
//!   protocol), with the worst severity, a count and first/last seen.
//! - `endpoints`: every observed address with its hits, alerts, worst
//!   severity and the rules that flagged it.
//! - `flows`: conversations with packet/byte counts and banners.
//! - `domains`: names seen in DNS/TLS-SNI/HTTP, with address and port.

use std::collections::{BTreeSet, HashMap};

use wsbuilder::{obj, Json, Response};

use crate::alerts;
use crate::error::{invalid, ApiError};
use crate::listings::{self, Filter};
use crate::store::{utc_now, Store};

pub const FORMATS: [&str; 2] = ["json", "csv"];
const SEVERITY_ORDER: [&str; 5] = ["info", "low", "medium", "high", "critical"];

const ALERT_FIELDS: &[&str] = &[
    "rule_id",
    "rule",
    "severity",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "proto",
    "domain",
    "interface",
    "direction",
    "detail",
    "hit_count",
    "first_seen",
    "last_seen",
];
const ENDPOINT_FIELDS: &[&str] = &[
    "ip",
    "private",
    "hit_count",
    "alert_count",
    "max_severity",
    "rules",
    "first_seen",
    "last_seen",
];
const FLOW_FIELDS: &[&str] = &[
    "flow_key",
    "proto",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "packet_count",
    "byte_count",
    "state",
    "scan_state",
    "banner_text",
    "tags",
    "first_seen",
    "last_seen",
];
const DOMAIN_FIELDS: &[&str] = &[
    "domain",
    "source",
    "ip",
    "port",
    "proto",
    "hit_count",
    "first_seen",
    "last_seen",
];

/// Python `EXPORT_FIELDS`, in its order.
pub const DATASETS: [(&str, &[&str]); 4] = [
    ("alerts", ALERT_FIELDS),
    ("endpoints", ENDPOINT_FIELDS),
    ("flows", FLOW_FIELDS),
    ("domains", DOMAIN_FIELDS),
];

fn fields_of(dataset: &str) -> Option<&'static [&'static str]> {
    DATASETS
        .iter()
        .find(|(name, _)| *name == dataset)
        .map(|(_, f)| *f)
}

/// Python `normalize_format`.
pub fn normalize_format(value: &str) -> Result<&'static str, ApiError> {
    let fmt = value.trim().to_lowercase();
    let fmt = if fmt.is_empty() {
        "json".to_string()
    } else {
        fmt
    };
    FORMATS
        .iter()
        .find(|f| **f == fmt)
        .copied()
        .ok_or_else(|| invalid(format!("format must be one of: {}", FORMATS.join(", "))))
}

/// Body of `GET /api/export/`.
pub fn index() -> Json {
    let mut fields = Json::object();
    for (name, list) in DATASETS {
        fields.set(
            name,
            Json::Array(list.iter().map(|f| Json::from(*f)).collect()),
        );
    }
    obj! {
        "datasets" => Json::Array(DATASETS.iter().map(|(n, _)| Json::from(*n)).collect()),
        "formats" => Json::Array(FORMATS.iter().map(|f| Json::from(*f)).collect()),
        "fields" => fields,
        "generated_at" => utc_now(),
    }
}

fn severity_rank(value: &str) -> i64 {
    let name = value.trim().to_lowercase();
    SEVERITY_ORDER
        .iter()
        .position(|s| *s == name)
        .map_or(-1, |i| i as i64)
}

/// Python `_text`: `str(value or "")` stripped (None is "").
fn text(row: &Json, key: &str) -> String {
    match row.get(key) {
        None | Some(Json::Null) => String::new(),
        Some(Json::Str(s)) => s.trim().to_string(),
        Some(v) => crate::error::py_str(v).trim().to_string(),
    }
}

/// Python `_int`: `int(value)`, 0 when it is not a number.
fn int(row: &Json, key: &str) -> i64 {
    match row.get(key) {
        Some(Json::Int(n)) => *n,
        Some(Json::Float(f)) if f.is_finite() => f.trunc() as i64,
        Some(Json::Bool(b)) => *b as i64,
        Some(Json::Str(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

/// What one export is asked for (the query of `/api/export/<dataset>`).
#[derive(Clone, Debug, Default)]
pub struct Query {
    pub limit: i64,
    pub offset: i64,
    pub since: String,
    pub severity: String,
    pub search: String,
    pub proto: String,
}

fn all_alerts(store: &Store, q: &Query, severity: &str) -> Result<Vec<Json>, ApiError> {
    let (_, total) = alerts::recent_alerts(store, 0, 0, &q.since, severity, &q.search)?;
    if total == 0 {
        return Ok(Vec::new());
    }
    Ok(alerts::recent_alerts(store, total, 0, &q.since, severity, &q.search)?.0)
}

/// Python `_alert_rows`: the whole filtered event set grouped before the
/// page is cut, so a group never splits at a page boundary.
fn alert_rows(store: &Store, q: &Query) -> Result<Vec<Json>, ApiError> {
    let raw = all_alerts(store, q, &q.severity)?;
    let mut order: Vec<(String, String, String, String, i64, String)> = Vec::new();
    let mut grouped: HashMap<(String, String, String, String, i64, String), Json> = HashMap::new();
    for row in &raw {
        let key = (
            text(row, "monitor_id"),
            text(row, "monitor"),
            text(row, "src_ip"),
            text(row, "dst_ip"),
            int(row, "dst_port"),
            text(row, "proto"),
        );
        let created = text(row, "created_at");
        let domain_of = |row: &Json| {
            let d = text(row, "domain");
            if d.is_empty() {
                text(row, "http_host")
            } else {
                d
            }
        };
        let entry = grouped.entry(key.clone()).or_insert_with(|| {
            order.push(key.clone());
            obj! {
                "rule_id" => key.0.as_str(),
                "rule" => key.1.as_str(),
                "severity" => text(row, "severity"),
                "src_ip" => key.2.as_str(),
                "src_port" => int(row, "src_port"),
                "dst_ip" => key.3.as_str(),
                "dst_port" => key.4,
                "proto" => key.5.as_str(),
                "domain" => domain_of(row),
                "interface" => text(row, "interface"),
                "direction" => text(row, "direction"),
                "detail" => text(row, "detail"),
                "hit_count" => 0i64,
                "first_seen" => created.as_str(),
                "last_seen" => created.as_str(),
            }
        });
        entry.set("hit_count", int(entry, "hit_count") + 1);
        let severity = text(row, "severity");
        if severity_rank(&severity) > severity_rank(&text(entry, "severity")) {
            entry.set("severity", severity);
        }
        if text(entry, "detail").is_empty() {
            entry.set("detail", text(row, "detail"));
        }
        if text(entry, "domain").is_empty() {
            entry.set("domain", domain_of(row));
        }
        if !created.is_empty() {
            let first = text(entry, "first_seen");
            if first.is_empty() || created < first {
                entry.set("first_seen", created.as_str());
            }
            if created > text(entry, "last_seen") {
                entry.set("last_seen", created.as_str());
            }
        }
    }
    let mut rows: Vec<Json> = order
        .into_iter()
        .filter_map(|k| grouped.remove(&k))
        .collect();
    // Worst first, then most recent: the order an analyst triages in. A
    // stable sort with the comparison reversed, as Python's `reverse=True`.
    let sort_key = |r: &Json| {
        (
            severity_rank(&text(r, "severity")),
            text(r, "last_seen"),
            text(r, "rule_id"),
            text(r, "src_ip"),
            text(r, "dst_ip"),
            int(r, "dst_port"),
            text(r, "proto"),
        )
    };
    rows.sort_by_key(|r| std::cmp::Reverse(sort_key(r)));
    Ok(rows)
}

/// Per address: alert count, worst severity and the rules that fired.
type AlertIndex = HashMap<String, (i64, String, BTreeSet<String>)>;

/// Python `_alert_index`: per address, its alerts, worst severity and rules.
/// `None` when the read failed, so the export says it is partial.
fn alert_index(store: &Store, since: &str) -> Option<AlertIndex> {
    let q = Query {
        since: since.to_string(),
        ..Query::default()
    };
    let rows = all_alerts(store, &q, "").ok()?;
    let mut index = AlertIndex::new();
    for row in &rows {
        let severity = text(row, "severity");
        let rule = text(row, "monitor");
        for ip in [text(row, "src_ip"), text(row, "dst_ip")] {
            if ip.is_empty() {
                continue;
            }
            let entry = index.entry(ip).or_default();
            entry.0 += 1;
            if severity_rank(&severity) > severity_rank(&entry.1) {
                entry.1 = severity.clone();
            }
            if !rule.is_empty() {
                entry.2.insert(rule.clone());
            }
        }
    }
    Some(index)
}

fn filter(q: &Query, proto: &str) -> Filter {
    Filter {
        search: q.search.clone(),
        since: q.since.clone(),
        proto: proto.to_string(),
        limit: q.limit,
        offset: q.offset,
        ..Filter::default()
    }
}

/// Python `build_export`.
pub fn build(store: &Store, dataset: &str, q: &Query) -> Result<Json, ApiError> {
    let fields = fields_of(dataset)
        .ok_or_else(|| invalid("dataset must be one of: alerts, endpoints, flows, domains"))?;
    let mut partial = false;
    let (rows, total) = match dataset {
        "alerts" => {
            let grouped = alert_rows(store, q)?;
            let total = grouped.len() as i64;
            let rows: Vec<Json> = grouped
                .into_iter()
                .skip(q.offset.max(0) as usize)
                .take(q.limit.max(0) as usize)
                .collect();
            (rows, total)
        }
        "endpoints" => {
            let f = filter(q, "");
            let catalog = listings::list_ip_catalog(store, &f)?;
            let index = alert_index(store, &q.since);
            partial = index.is_none();
            let index = index.unwrap_or_default();
            let rows = catalog
                .iter()
                .map(|row| {
                    let ip = text(row, "ip");
                    let (alerts, worst, rules) = index.get(&ip).cloned().unwrap_or_default();
                    obj! {
                        "ip" => ip.as_str(),
                        "private" => row.get("private").is_some_and(Json::truthy),
                        "hit_count" => int(row, "hit_count"),
                        "alert_count" => alerts,
                        "max_severity" => worst,
                        "rules" => rules.into_iter().collect::<Vec<_>>().join("; "),
                        "first_seen" => text(row, "first_seen"),
                        "last_seen" => text(row, "last_seen"),
                    }
                })
                .collect();
            (rows, listings::count_ip_catalog(store, &f)?)
        }
        "flows" => {
            let f = filter(q, &q.proto);
            let rows = listings::list_flows(store, &f)?
                .iter()
                .map(|row| {
                    obj! {
                        "flow_key" => text(row, "flow_key"),
                        "proto" => text(row, "proto"),
                        "src_ip" => text(row, "src_ip"),
                        "src_port" => int(row, "src_port"),
                        "dst_ip" => text(row, "dst_ip"),
                        "dst_port" => int(row, "dst_port"),
                        "packet_count" => int(row, "packet_count"),
                        "byte_count" => int(row, "byte_count"),
                        "state" => text(row, "state"),
                        "scan_state" => text(row, "scan_state"),
                        "banner_text" => text(row, "banner_text"),
                        "tags" => text(row, "tags_json"),
                        "first_seen" => text(row, "first_seen"),
                        "last_seen" => text(row, "last_seen"),
                    }
                })
                .collect();
            (rows, listings::count_flows(store, &f)?)
        }
        _ => {
            let f = filter(q, "");
            let rows = listings::list_domains(store, &f)?
                .iter()
                .map(|row| {
                    obj! {
                        "domain" => text(row, "name"),
                        "source" => text(row, "source"),
                        "ip" => text(row, "ip"),
                        "port" => int(row, "port"),
                        "proto" => text(row, "proto"),
                        "hit_count" => int(row, "hit_count"),
                        "first_seen" => text(row, "first_seen"),
                        "last_seen" => text(row, "last_seen"),
                    }
                })
                .collect();
            (rows, listings::count_domains(store, &f)?)
        }
    };
    let count = rows.len() as i64;
    Ok(obj! {
        "dataset" => dataset,
        "generated_at" => utc_now(),
        "since" => q.since.as_str(),
        "limit" => q.limit,
        "offset" => q.offset,
        "counter_scope" => if dataset == "flows" {
            "lifetime totals for flows active since cutoff"
        } else {
            "retained evidence"
        },
        "fields" => Json::Array(fields.iter().map(|f| Json::from(*f)).collect()),
        "count" => count,
        "total_available" => total,
        "truncated" => total > q.offset + count,
        "partial" => partial,
        "rows" => Json::Array(rows),
    })
}

/// Python's `str()` of a cell, after `_csv_safe_cell`: a text that a
/// spreadsheet would read as a formula gets a leading `'`.
fn cell(value: Option<&Json>) -> String {
    match value {
        None | Some(Json::Null) => String::new(),
        Some(Json::Bool(b)) => if *b { "True" } else { "False" }.into(),
        Some(Json::Str(s)) => {
            let formula = s.trim_start_matches(skippable).starts_with(FORMULA);
            let inner = guard_after_separators(s);
            if formula || s.starts_with(['\t', '\r', '\n']) {
                format!("'{inner}")
            } else {
                inner
            }
        }
        Some(v) => crate::error::py_str(v),
    }
}

const FORMULA: [char; 4] = ['=', '+', '-', '@'];

/// What a reader may drop before a cell's first character: blanks, control
/// characters and the quote that opens a quoted field.
fn skippable(ch: char) -> bool {
    ch == '"' || ch.is_whitespace() || ch.is_control()
}

/// A spreadsheet that splits on `;` or tab (the default in many locales),
/// or a reader that ignores quotes, starts a new cell after a separator or
/// line break inside the value; a formula there would run. Python only
/// guarded the start of the value: here a `'` also goes right after one of
/// those when a formula character follows, past blanks and quotes, so the
/// apostrophe is the first character of that cell.
fn guard_after_separators(text: &str) -> String {
    const SEPARATORS: [char; 6] = [',', ';', '\t', '|', '\r', '\n'];
    let mut out = String::with_capacity(text.len());
    let mut after_separator = false;
    let mut pending = String::new();
    for ch in text.chars() {
        if SEPARATORS.contains(&ch) {
            out.push_str(&pending);
            pending.clear();
            out.push(ch);
            after_separator = true;
            continue;
        }
        if after_separator && skippable(ch) {
            pending.push(ch);
            continue;
        }
        if after_separator && FORMULA.contains(&ch) {
            out.push('\'');
        }
        out.push_str(&pending);
        pending.clear();
        out.push(ch);
        after_separator = false;
    }
    out.push_str(&pending);
    out
}

/// Python `csv` with `QUOTE_MINIMAL`: quoted only when it holds a comma, a
/// quote or a line break, so no value can break out of its column.
fn quote(text: &str) -> String {
    if text.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.to_string()
    }
}

/// Python `rows_to_csv`: RFC 4180, `\r\n` line endings, header first.
pub fn rows_to_csv(fields: &[Json], rows: &[Json]) -> String {
    let names: Vec<String> = fields.iter().map(crate::error::py_str).collect();
    let mut out = names.iter().map(|n| quote(n)).collect::<Vec<_>>().join(",");
    out.push_str("\r\n");
    for row in rows {
        let line: Vec<String> = names.iter().map(|n| quote(&cell(row.get(n)))).collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

/// Python `export_filename`.
pub fn filename(dataset: &str, fmt: &str) -> String {
    let stamp = utc_now().replace([':', '-'], "");
    format!("sniff4hound-{dataset}-{stamp}.{fmt}")
}

/// The download: JSON or CSV, with its file name.
pub fn response(payload: &Json, dataset: &str, fmt: &str) -> Response {
    let disposition = format!("attachment; filename=\"{}\"", filename(dataset, fmt));
    let response = if fmt == "csv" {
        let empty = Vec::new();
        let fields = payload
            .get("fields")
            .and_then(Json::as_array)
            .unwrap_or(&empty);
        let rows = payload
            .get("rows")
            .and_then(Json::as_array)
            .unwrap_or(&empty);
        Response::bytes(200, rows_to_csv(fields, rows), "text/csv; charset=utf-8")
    } else {
        Response::json(payload)
    };
    response
        .header("Content-Disposition", &disposition)
        .header("Access-Control-Expose-Headers", "Content-Disposition")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_is_rfc4180_and_formula_safe() {
        let fields = vec![
            Json::from("a"),
            Json::from("b"),
            Json::from("c"),
            Json::from("d"),
        ];
        let rows = vec![
            obj! {
                "a" => "=SUM(A1)",
                "b" => "x,\"y\"\nz",
                "c" => true,
                "d" => 42i64,
            },
            obj! { "a" => " -1", "b" => "\tlead" },
            obj! { "a" => "x;=1+1", "b" => "y\t @SUM(1)", "c" => "a, -b|+c", "d" => "z\n=x" },
            obj! { "a" => "a-b;c=d", "b" => "1;2" },
            obj! { "a" => "x;\"=1+1;", "b" => "x;\"\"=1+1", "c" => "\"=1", "d" => "q;\u{a0}-1" },
        ];
        assert_eq!(
            rows_to_csv(&fields, &rows),
            concat!(
                "a,b,c,d\r\n'=SUM(A1),\"x,\"\"y\"\"\nz\",True,42\r\n' -1,'\tlead,,\r\n",
                "x;'=1+1,y\t' @SUM(1),\"a,' -b|'+c\",\"z\n'=x\"\r\n",
                "a-b;c=d,1;2,,\r\n",
                "\"x;'\"\"=1+1;\",\"x;'\"\"\"\"=1+1\",\"'\"\"=1\",q;'\u{a0}-1\r\n"
            )
        );
    }

    #[test]
    fn formats_and_filenames() {
        assert_eq!(normalize_format("").unwrap(), "json");
        assert_eq!(normalize_format(" CSV ").unwrap(), "csv");
        assert!(normalize_format("xml")
            .map(|_| String::new())
            .unwrap_or_else(|e| format!("{e:?}"))
            .contains("format must be one of: json, csv"));
        let name = filename("alerts", "csv");
        assert!(
            name.starts_with("sniff4hound-alerts-") && name.ends_with("+0000.csv"),
            "{name}"
        );
        assert!(!name.contains(':'));
    }
}
