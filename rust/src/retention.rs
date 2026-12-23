//! Data lifecycle, ported from the retired Python `SniffStore`: retention
//! policy and its periodic sweep, clearing captured data, reclaiming free
//! pages and the one-off conversion to `auto_vacuum=INCREMENTAL`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use wsbuilder::orm::{Database, DatabaseOptions};
use wsbuilder::sqlite::{DbError, Value};
use wsbuilder::{obj, params, Json};

use crate::error::{bounded_int, invalid, ApiError};
use crate::store::{self, Store, CAPTURE_DATA_TABLES};

/// Honeypot event-detail database, next to the main one (Python
/// `HONEYPOT_EVENT_DB_FILE`).
pub const HONEYPOT_EVENTS_FILE: &str = "service_events.db";
const HONEYPOT_EVENT_TABLES: &[&str] = &["connection_events", "tls_sessions", "dns_queries"];

pub const RETENTION_TABLE_KEYS: &[&str] = &[
    "packets", "payloads", "flows", "tags", "domains", "paths", "sessions",
];
const TABLE_LIMIT_MIN: i64 = 100;
const TABLE_LIMIT_MAX: i64 = 5_000_000;
const MAX_PACKETS_MIN: i64 = 1_000;
const DAYS_MAX: i64 = 3650;
const INTERVAL_MIN: i64 = 5;
const INTERVAL_MAX: i64 = 86_400;
/// The startup conversion rewrites the file; past this much live data it is
/// left to the operator's compact action so startup cannot stall.
const AUTOVACUUM_MIGRATION_MAX_LIVE_BYTES: i64 = 512 * 1024 * 1024;

/// ISO-8601 instant `seconds` ago, in the format of every `created_at`.
pub fn utc_since(seconds: i64) -> String {
    wsbuilder::pki::isoformat(wsbuilder::timeutil::now_unix() as i64 - seconds)
}

fn env_int(name: &str, default: i64, min: i64) -> i64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(default)
        .max(min)
}

/// Environment defaults (`SNIFF4HOUND_RETENTION_*`), overridable at runtime.
struct Defaults {
    days: i64,
    alert_days: i64,
    max_packets: i64,
    interval: i64,
}

fn defaults() -> Defaults {
    Defaults {
        days: env_int("SNIFF4HOUND_RETENTION_DAYS", 7, 0),
        alert_days: env_int("SNIFF4HOUND_RETENTION_ALERT_DAYS", 30, 0),
        max_packets: env_int(
            "SNIFF4HOUND_RETENTION_MAX_PACKETS",
            200_000,
            MAX_PACKETS_MIN,
        ),
        interval: env_int("SNIFF4HOUND_RETENTION_INTERVAL_SECONDS", 60, INTERVAL_MIN),
    }
}

fn is_override_set(store: &Store, key: &str) -> Result<bool, DbError> {
    Ok(!store
        .config(&format!("retention_override_{key}"), "")?
        .is_empty())
}

fn override_value(
    store: &Store,
    key: &str,
    default: i64,
    low: i64,
    high: i64,
) -> Result<i64, DbError> {
    let stored = store.config(&format!("retention_override_{key}"), "")?;
    if stored.is_empty() {
        return Ok(default);
    }
    Ok(stored
        .trim()
        .parse::<i64>()
        .map(|v| v.clamp(low, high))
        .unwrap_or(default))
}

/// Effective policy (Python `get_retention_config`). Table limits without an
/// override follow the packet base: packets, payloads and flows = base,
/// tags = twice the base.
pub fn retention_config(store: &Store) -> Result<Json, ApiError> {
    let d = defaults();
    let days = override_value(store, "retention_days", d.days, 0, DAYS_MAX)?;
    let alert_days = override_value(store, "retention_alert_days", d.alert_days, 0, DAYS_MAX)?;
    let interval = override_value(
        store,
        "retention_interval_seconds",
        d.interval,
        INTERVAL_MIN,
        INTERVAL_MAX,
    )?;
    let max_packets = override_value(
        store,
        "retention_max_packets",
        d.max_packets,
        MAX_PACKETS_MIN,
        TABLE_LIMIT_MAX,
    )?;
    let derived = |table: &str| match table {
        "tags" => max_packets * 2,
        "domains" | "paths" => 50_000,
        "sessions" => 20_000,
        _ => max_packets,
    };
    let mut limits = Json::object();
    for table in RETENTION_TABLE_KEYS {
        let key = format!("limit_{table}");
        limits.set(
            table,
            override_value(
                store,
                &key,
                derived(table),
                TABLE_LIMIT_MIN,
                TABLE_LIMIT_MAX,
            )?,
        );
    }
    let mut overridden: Vec<String> = Vec::new();
    for key in [
        "retention_alert_days",
        "retention_days",
        "retention_interval_seconds",
        "retention_max_packets",
    ] {
        if is_override_set(store, key)? {
            overridden.push(key.into());
        }
    }
    for table in RETENTION_TABLE_KEYS
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>()
    {
        let key = format!("limit_{table}");
        if is_override_set(store, &key)? {
            overridden.push(key);
        }
    }
    Ok(obj! {
        "retention_days" => days,
        "retention_alert_days" => alert_days,
        "retention_max_packets" => max_packets,
        "retention_interval_seconds" => interval,
        "table_limits" => limits,
        "defaults" => obj! {
            "retention_days" => d.days,
            "retention_alert_days" => d.alert_days,
            "retention_max_packets" => d.max_packets,
            "retention_interval_seconds" => d.interval,
        },
        "overridden" => overridden,
    })
}

/// Partial update; `null` clears an override. Everything is validated before
/// anything is written (Python `coerce_retention_settings`).
pub fn set_retention_config(store: &Store, values: &Json) -> Result<Json, ApiError> {
    if !matches!(values, Json::Object(_)) {
        return Err(invalid("retention config must be an object"));
    }
    let bounds: [(&str, i64, i64); 4] = [
        ("retention_days", 0, DAYS_MAX),
        ("retention_alert_days", 0, DAYS_MAX),
        ("retention_interval_seconds", INTERVAL_MIN, INTERVAL_MAX),
        ("retention_max_packets", MAX_PACKETS_MIN, TABLE_LIMIT_MAX),
    ];
    let mut updates: Vec<(String, String)> = Vec::new();
    for (field, low, high) in bounds {
        match values.get(field) {
            None => {}
            Some(Json::Null) => {
                updates.push((format!("retention_override_{field}"), String::new()))
            }
            Some(raw) => updates.push((
                format!("retention_override_{field}"),
                bounded_int(raw, field, low, high)?.to_string(),
            )),
        }
    }
    match values.get("table_limits") {
        None | Some(Json::Null) => {}
        Some(Json::Object(tables)) => {
            for (table, raw) in tables {
                if !RETENTION_TABLE_KEYS.contains(&table.as_str()) {
                    return Err(invalid(format!("unknown table: {table}")));
                }
                let value = match raw {
                    Json::Null => String::new(),
                    raw => bounded_int(
                        raw,
                        &format!("table_limits.{table}"),
                        TABLE_LIMIT_MIN,
                        TABLE_LIMIT_MAX,
                    )?
                    .to_string(),
                };
                updates.push((format!("retention_override_limit_{table}"), value));
            }
        }
        Some(_) => return Err(invalid("table_limits must be an object")),
    }
    for (key, value) in updates {
        store.set_config(&key, &value)?;
    }
    retention_config(store)
}

fn rowcount(db: &Database, sql: &str, args: &[Value]) -> Result<i64, DbError> {
    Ok(db.execute(sql, args)?.rowcount.max(0))
}

fn trim_table(store: &Store, table: &str, limit: i64) -> Result<i64, DbError> {
    let overflow = store.count(table)? - limit;
    if overflow <= 0 {
        return Ok(0);
    }
    rowcount(
        store.db(),
        &format!(
            "DELETE FROM {table} WHERE id IN (SELECT id FROM {table} ORDER BY id ASC LIMIT ?)"
        ),
        &params![overflow],
    )
}

/// Hands back up to `max_pages` free pages; 0 on an `auto_vacuum=NONE` file.
pub fn reclaim_free_pages(store: &Store, max_pages: i64) -> i64 {
    let before = store.pragma_int("freelist_count");
    if before == 0 {
        return 0;
    }
    if store
        .db()
        .execute(
            &format!("PRAGMA incremental_vacuum({})", max_pages.max(1)),
            &[],
        )
        .is_err()
    {
        return 0;
    }
    (before - store.pragma_int("freelist_count")).max(0)
}

/// Opens the honeypot event database if it exists (it is created by the
/// honeypot, phase 5), with the same file checks as the main one.
fn open_honeypot_events(path: &Path) -> Option<Database> {
    if !path.exists() {
        return None;
    }
    let path = store::prepare_private(path).ok()?;
    Database::open_with(path.to_str()?, DatabaseOptions::default()).ok()
}

fn honeypot_counts(path: &Path, sql: impl Fn(&str) -> String, args: &[Value]) -> Json {
    let mut counts = Json::object();
    for table in HONEYPOT_EVENT_TABLES {
        counts.set(table, 0);
    }
    if let Some(db) = open_honeypot_events(path) {
        for table in HONEYPOT_EVENT_TABLES {
            // A table missing means that part of the honeypot never ran.
            if let Ok(n) = rowcount(&db, &sql(table), args) {
                counts.set(table, n);
            }
        }
        let _ = db.checkpoint("TRUNCATE");
    }
    counts
}

pub fn clear_honeypot_events(path: &Path) -> Json {
    honeypot_counts(path, |t| format!("DELETE FROM {t}"), &[])
}

fn purge_honeypot_events_before(path: &Path, cutoff: &str) -> i64 {
    let counts = honeypot_counts(
        path,
        |t| format!("DELETE FROM {t} WHERE event_time < ?"),
        &params![cutoff],
    );
    HONEYPOT_EVENT_TABLES
        .iter()
        .filter_map(|t| counts.get(t).and_then(Json::as_i64))
        .sum()
}

/// One retention sweep (Python `enforce_retention` + `prune_history`):
/// packets older than the window go, except high/critical ones, which get
/// the alert window; orphaned tags and payloads follow; then the row caps,
/// and a bounded reclaim of the freed pages.
pub fn enforce_retention(store: &Store, honeypot_events: &Path) -> Result<Json, ApiError> {
    let policy = retention_config(store)?;
    let int = |key: &str| policy.get(key).and_then(Json::as_i64).unwrap_or(0);
    let days = int("retention_days");
    let alert_days = int("retention_alert_days");
    let db = store.db();
    let (mut packets, mut tags, mut payloads, mut flows, mut sessions) = (0, 0, 0, 0, 0);
    let mut out = Json::object();
    if days > 0 {
        let cutoff = utc_since(days * 86_400);
        let alert_cutoff = utc_since(days.max(alert_days) * 86_400);
        db.transaction(|db| -> Result<(), DbError> {
            packets += rowcount(
                db,
                "DELETE FROM packets WHERE created_at < ? AND (created_at < ? OR id NOT IN (
                   SELECT packet_id FROM tags WHERE severity IN ('high', 'critical')))",
                &params![cutoff.as_str(), alert_cutoff.as_str()],
            )?;
            flows += rowcount(
                db,
                "DELETE FROM flows WHERE last_seen < ?",
                &params![cutoff.as_str()],
            )?;
            Ok(())
        })?;
        out.set(
            "honeypot_events",
            purge_honeypot_events_before(honeypot_events, &cutoff),
        );
    }
    db.transaction(|db| -> Result<(), DbError> {
        tags += rowcount(
            db,
            "DELETE FROM tags WHERE packet_id NOT IN (SELECT id FROM packets)",
            &[],
        )?;
        payloads += rowcount(
            db,
            "DELETE FROM payloads WHERE packet_id NOT IN (SELECT id FROM packets)",
            &[],
        )?;
        Ok(())
    })?;
    let limits = policy
        .get("table_limits")
        .cloned()
        .unwrap_or_else(Json::object);
    let limit = |table: &str| {
        limits
            .get(table)
            .and_then(Json::as_i64)
            .unwrap_or(TABLE_LIMIT_MAX)
    };
    packets += trim_table(store, "packets", limit("packets"))?;
    payloads += trim_table(store, "payloads", limit("payloads"))?;
    flows += trim_table(store, "flows", limit("flows"))?;
    tags += trim_table(store, "tags", limit("tags"))?;
    sessions += trim_table(store, "sessions", limit("sessions"))?;
    trim_table(store, "domains", limit("domains"))?;
    trim_table(store, "paths", limit("paths"))?;
    out.set("packets", packets);
    out.set("tags", tags);
    out.set("payloads", payloads);
    out.set("flows", flows);
    out.set("sessions", sessions);
    out.set("history", prune_history(store)?);
    out.set("pages_reclaimed", reclaim_free_pages(store, 256));
    Ok(out)
}

/// History retention: rows not seen within the window go, then the oldest
/// over each table's cap. Both use last_seen, so what keeps appearing stays.
pub fn prune_history(store: &Store) -> Result<Json, ApiError> {
    let config = store::history_config(store)?;
    let int = |key: &str| config.get(key).and_then(Json::as_i64).unwrap_or(0);
    let caps = [
        ("dns_history", "last_seen", int("max_dns_rows")),
        ("arp_bindings", "last_seen", int("max_arp_bindings")),
        ("arp_events", "occurred_at", int("max_arp_events")),
    ];
    let days = int("retention_days");
    let mut deleted = Json::object();
    store.db().transaction(|db| -> Result<(), DbError> {
        for (table, column, cap) in caps {
            let mut n = 0;
            if days > 0 {
                let cutoff = utc_since(days * 86_400);
                n += rowcount(db, &format!("DELETE FROM {table} WHERE {column} < ?"), &params![cutoff])?;
            }
            let count = db
                .scalar(&format!("SELECT COUNT(*) FROM {table}"), &[])?
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            if count > cap {
                n += rowcount(
                    db,
                    &format!(
                        "DELETE FROM {table} WHERE id IN (SELECT id FROM {table} ORDER BY {column} ASC, id ASC LIMIT ?)"
                    ),
                    &params![count - cap],
                )?;
            }
            deleted.set(table, n);
        }
        Ok(())
    })?;
    Ok(deleted)
}

/// `POST /api/history/clear` with `confirm: true`.
pub fn clear_history(store: &Store, scope: &str) -> Result<Json, ApiError> {
    let tables: &[&str] = match scope {
        "dns" => &["dns_history"],
        "arp" => &["arp_bindings", "arp_events"],
        _ => store::HISTORY_TABLES,
    };
    let mut deleted = Json::object();
    store.db().transaction(|db| -> Result<(), DbError> {
        for table in tables {
            deleted.set(table, rowcount(db, &format!("DELETE FROM {table}"), &[])?);
        }
        Ok(())
    })?;
    Ok(deleted)
}

/// Deletes the per-packet detection history (packets, tags, payloads) for
/// one side, keeping the running catalogs (Python `clear_detections`).
pub fn clear_detections(store: &Store, scope: &str) -> Result<Json, ApiError> {
    let (filter, args): (&str, Vec<Value>) = match scope {
        "all" => ("", vec![]),
        "honeypot" => (
            "WHERE interface LIKE ? OR interface = ? OR interface LIKE ? OR interface = ?",
            params!["honeypot%", "honeypot", "service:%", "service"],
        ),
        "sniffer" => (
            "WHERE interface NOT LIKE ? AND interface != ? AND interface NOT LIKE ? AND interface != ?",
            params!["honeypot%", "honeypot", "service:%", "service"],
        ),
        other => {
            return Err(invalid(format!(
                "Unknown scope: '{other}' (expected 'all', 'honeypot', or 'sniffer')"
            )))
        }
    };
    let (mut tags, mut payloads, mut packets) = (0, 0, 0);
    store.db().transaction(|db| -> Result<(), DbError> {
        tags = rowcount(
            db,
            &format!("DELETE FROM tags WHERE packet_id IN (SELECT id FROM packets {filter})"),
            &args,
        )?;
        payloads = rowcount(
            db,
            &format!("DELETE FROM payloads WHERE packet_id IN (SELECT id FROM packets {filter})"),
            &args,
        )?;
        packets = rowcount(db, &format!("DELETE FROM packets {filter}"), &args)?;
        Ok(())
    })?;
    Ok(obj! { "scope" => scope, "packets" => packets, "tags" => tags, "payloads" => payloads })
}

/// Deletes every row produced by capture, then gives the pages back in
/// bounded bites (never a whole-file VACUUM, which would hold the write
/// lock for the whole rewrite). Python `purge_capture_data`.
pub fn purge_capture_data(store: &Store) -> Result<Json, ApiError> {
    purge_capture_data_with(store, &|_| {})
}

/// [`purge_capture_data`], reporting each step to `progress` (the console's
/// `data_clear_progress` bar): `deleting` per table, `compacting` while the
/// free pages are reclaimed, then `done`.
pub fn purge_capture_data_with(store: &Store, progress: &dyn Fn(Json)) -> Result<Json, ApiError> {
    let mut rows_total = 0i64;
    for table in CAPTURE_DATA_TABLES {
        rows_total += store.count(table).unwrap_or(0);
    }
    let mut rows_done = 0i64;
    progress(
        obj! { "phase" => "deleting", "table" => Json::Null, "rows_done" => 0, "rows_total" => rows_total },
    );
    let mut deleted = Json::object();
    store.db().transaction(|db| -> Result<(), DbError> {
        for table in CAPTURE_DATA_TABLES {
            let count = rowcount(db, &format!("DELETE FROM {table}"), &[]).unwrap_or(0);
            deleted.set(table, count);
            rows_done += count;
            progress(obj! { "phase" => "deleting", "table" => *table, "rows_done" => rows_done, "rows_total" => rows_total });
        }
        let _ = db.execute("DELETE FROM sqlite_sequence", &[]);
        Ok(())
    })?;
    let pages_total = store.pragma_int("freelist_count");
    if pages_total > 0 {
        progress(obj! { "phase" => "compacting", "pages_done" => 0, "pages_total" => pages_total });
        let deadline = Instant::now() + Duration::from_secs(30);
        while store.pragma_int("freelist_count") > 0 && Instant::now() < deadline {
            let reclaimed = reclaim_free_pages(store, 2000);
            let remaining = store.pragma_int("freelist_count");
            progress(obj! {
                "phase" => "compacting",
                "pages_done" => (pages_total - remaining).max(0),
                "pages_total" => pages_total,
            });
            if reclaimed == 0 {
                break;
            }
        }
    }
    let _ = store.db().checkpoint("TRUNCATE");
    progress(obj! { "phase" => "done", "rows_done" => rows_done, "rows_total" => rows_total });
    Ok(deleted)
}

/// Whole-file VACUUM that also switches the file to INCREMENTAL.
fn vacuum_to_incremental(store: &Store) -> Result<Json, DbError> {
    let size = |s: &Store| s.pragma_int("page_size") * s.pragma_int("page_count");
    let before = size(store);
    let started = Instant::now();
    store.db().execute("PRAGMA auto_vacuum=INCREMENTAL", &[])?;
    store.db().vacuum()?;
    let _ = store.db().checkpoint("TRUNCATE");
    let after = size(store);
    Ok(obj! {
        "state" => "compacted",
        "auto_vacuum" => store.pragma_int("auto_vacuum"),
        "before_bytes" => before,
        "after_bytes" => after,
        "reclaimed_bytes" => (before - after).max(0),
        "elapsed_seconds" => (started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
    })
}

/// `POST /api/data/compact/`: the operator-triggered rewrite.
pub fn compact_database(store: &Store) -> Json {
    let before = store.storage_stats();
    let mut result = match vacuum_to_incremental(store) {
        Ok(result) => result,
        Err(err) => obj! {
            "state" => "failed",
            "error" => err.to_string(),
            "auto_vacuum" => store.pragma_int("auto_vacuum"),
        },
    };
    result.set("before", before);
    result.set("after", store.storage_stats());
    result
}

#[repr(C)]
struct StatVfs {
    f_bsize: u64,
    f_frsize: u64,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_favail: u64,
    f_fsid: u64,
    f_flag: u64,
    f_namemax: u64,
    spare: [i32; 6],
}

/// Free bytes for an unprivileged writer on the filesystem holding `path`.
fn free_disk_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    extern "C" {
        fn statvfs(path: *const std::ffi::c_char, buf: *mut StatVfs) -> i32;
    }
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut buf = std::mem::MaybeUninit::<StatVfs>::zeroed();
    // SAFETY: c_path is NUL-terminated and buf is a writable statvfs-sized
    // buffer (glibc 64-bit layout: eleven unsigned longs and six ints).
    let rc = unsafe { statvfs(c_path.as_ptr(), buf.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: statvfs returned 0, so it filled the buffer.
    let buf = unsafe { buf.assume_init() };
    Some(buf.f_bavail.saturating_mul(buf.f_frsize))
}

/// Converts a database still at `auto_vacuum=NONE` (one from an old Python
/// install) once at startup, unless it is too large or the disk cannot hold
/// a second copy; then `/api/data/compact/` is the way. Never fails startup.
pub fn ensure_incremental_autovacuum(store: &Store) -> Json {
    if store.pragma_int("auto_vacuum") == 2 {
        return obj! { "state" => "enabled" };
    }
    let page_size = store.pragma_int("page_size");
    let live =
        (store.pragma_int("page_count") - store.pragma_int("freelist_count")).max(0) * page_size;
    if live > AUTOVACUUM_MIGRATION_MAX_LIVE_BYTES {
        eprintln!(
            "[sniff4hound] {}: auto_vacuum=NONE con {} MiB de datos; ejecuta /api/data/compact/ para convertirla",
            store.path().display(),
            live / 1_048_576
        );
        return obj! { "state" => "deferred", "reason" => "live_data_over_cap", "live_bytes" => live };
    }
    let dir = store
        .path()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let free = free_disk_bytes(&dir).unwrap_or(0) as i64;
    if free != 0 && free < live * 2 + 32 * 1024 * 1024 {
        return obj! { "state" => "deferred", "reason" => "insufficient_disk", "live_bytes" => live };
    }
    match vacuum_to_incremental(store) {
        Ok(result) => result,
        Err(err) => {
            obj! { "state" => "deferred", "reason" => "vacuum_failed", "error" => err.to_string() }
        }
    }
}

/// Runs the retention sweep every `retention_interval_seconds` until `stop`.
pub fn spawn_sweeper(
    store: Store,
    honeypot_events: PathBuf,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("retention".into())
        .spawn(move || {
            let mut next = Instant::now();
            while !stop.load(Ordering::Relaxed) {
                if Instant::now() >= next {
                    if let Err(err) = enforce_retention(&store, &honeypot_events) {
                        eprintln!("[sniff4hound] barrido de retención fallido: {err:?}");
                    }
                    let interval = retention_config(&store)
                        .ok()
                        .and_then(|c| c.get("retention_interval_seconds").and_then(Json::as_i64))
                        .unwrap_or(60);
                    next = Instant::now() + Duration::from_secs(interval.max(INTERVAL_MIN) as u64);
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        })
        .expect("retention thread")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Json {
        Json::parse(text).unwrap()
    }

    fn insert_packet(store: &Store, iface: &str, created_at: &str, severity: Option<&str>) {
        let db = store.db();
        let id = db
            .execute(
                "INSERT INTO packets (interface, src_ip, created_at, updated_at) VALUES (?, '10.0.0.1', ?, ?)",
                &params![iface, created_at, created_at],
            )
            .unwrap()
            .lastrowid
            .unwrap();
        db.execute(
            "INSERT INTO payloads (packet_id, created_at, updated_at) VALUES (?, ?, ?)",
            &params![id, created_at, created_at],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tags (packet_id, severity, created_at, updated_at) VALUES (?, ?, ?, ?)",
            &params![id, severity.unwrap_or(""), created_at, created_at],
        )
        .unwrap();
    }

    #[test]
    fn retention_config_overrides_and_clears() {
        let store = Store::memory();
        let base = retention_config(&store).unwrap();
        assert_eq!(
            base.get("table_limits")
                .and_then(|t| t.get("tags"))
                .and_then(Json::as_i64),
            Some(400_000)
        );
        assert!(set_retention_config(&store, &parse(r#"{"retention_days":4000}"#)).is_err());
        assert!(set_retention_config(&store, &parse(r#"{"table_limits":{"nope":1000}}"#)).is_err());
        let out = set_retention_config(
            &store,
            &parse(r#"{"retention_max_packets":5000,"table_limits":{"paths":200}}"#),
        )
        .unwrap();
        assert_eq!(
            out.get("table_limits")
                .and_then(|t| t.get("tags"))
                .and_then(Json::as_i64),
            Some(10_000)
        );
        assert_eq!(
            out.get("overridden").unwrap().dump(),
            r#"["retention_max_packets","limit_paths"]"#
        );
        let cleared =
            set_retention_config(&store, &parse(r#"{"retention_max_packets":null}"#)).unwrap();
        assert_eq!(
            cleared.get("retention_max_packets").and_then(Json::as_i64),
            Some(200_000)
        );
    }

    #[test]
    fn sweep_keeps_recent_and_alerted_packets() {
        let store = Store::memory();
        let now = store::utc_now();
        insert_packet(&store, "eth0", &utc_since(10 * 86_400), None);
        insert_packet(&store, "eth0", &utc_since(10 * 86_400), Some("critical"));
        insert_packet(&store, "eth0", &utc_since(40 * 86_400), Some("critical"));
        insert_packet(&store, "eth0", &now, None);
        let result = enforce_retention(&store, Path::new("/nonexistent/s4h-events.db")).unwrap();
        assert_eq!(result.get("packets").and_then(Json::as_i64), Some(2));
        assert_eq!(result.get("tags").and_then(Json::as_i64), Some(2));
        assert_eq!(store.count("packets").unwrap(), 2);
        assert_eq!(store.count("payloads").unwrap(), 2);
    }

    #[test]
    fn clear_detections_respects_scope() {
        let store = Store::memory();
        let now = store::utc_now();
        insert_packet(&store, "eth0", &now, None);
        insert_packet(&store, "service:22", &now, None);
        let out = clear_detections(&store, "honeypot").unwrap();
        assert_eq!(out.get("packets").and_then(Json::as_i64), Some(1));
        assert!(clear_detections(&store, "bogus").is_err());
        let out = clear_detections(&store, "sniffer").unwrap();
        assert_eq!(out.get("payloads").and_then(Json::as_i64), Some(1));
        assert_eq!(store.count("packets").unwrap(), 0);
    }

    #[test]
    fn purge_and_history_clear() {
        let store = Store::memory();
        let now = store::utc_now();
        insert_packet(&store, "eth0", &now, None);
        store
            .db()
            .execute(
                "INSERT INTO arp_events (kind, occurred_at) VALUES ('new_device', ?)",
                &params![now.as_str()],
            )
            .unwrap();
        let phases = std::sync::Mutex::new(Vec::new());
        let out = purge_capture_data_with(&store, &|status: Json| {
            phases.lock().unwrap().push(status);
        })
        .unwrap();
        let phases = phases.into_inner().unwrap();
        let first = &phases[0];
        assert_eq!(first.get("phase").and_then(Json::as_str), Some("deleting"));
        let total = first.get("rows_total").and_then(Json::as_i64).unwrap();
        assert!(total >= 2, "{total}");
        let last = phases.last().unwrap();
        assert_eq!(last.get("phase").and_then(Json::as_str), Some("done"));
        assert_eq!(last.get("rows_done").and_then(Json::as_i64), Some(total));
        assert_eq!(
            phases.len(),
            CAPTURE_DATA_TABLES.len()
                + 2
                + phases
                    .iter()
                    .filter(|p| p.get("phase").and_then(Json::as_str) == Some("compacting"))
                    .count()
        );
        assert_eq!(out.get("packets").and_then(Json::as_i64), Some(1));
        assert_eq!(out.get("arp_events").and_then(Json::as_i64), Some(1));
        assert_eq!(
            clear_history(&store, "arp")
                .unwrap()
                .get("arp_events")
                .and_then(Json::as_i64),
            Some(0)
        );
    }

    #[test]
    fn free_disk_is_reported() {
        assert!(free_disk_bytes(Path::new("/")).is_some_and(|b| b > 0));
    }
}
