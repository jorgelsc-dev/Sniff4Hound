//! SQLite persistence on the `wsbuilder` ORM, with the schema of the retired
//! Python `SniffStore` so an existing `Sniff4Hound.db` keeps working.

use std::path::{Path, PathBuf};
use std::time::Duration;

use wsbuilder::orm::{Database, DatabaseOptions, PragmaValue};
use wsbuilder::sqlite::{DbError, Value};
use wsbuilder::{obj, params, Json};

use crate::error::{invalid, ApiError};

pub const DB_FILE_NAME: &str = "Sniff4Hound.db";

/// Tables written by capture (packets and everything derived from them).
pub const CAPTURE_DATA_TABLES: &[&str] = &[
    "tags",
    "payloads",
    "packets",
    "flows",
    "domains",
    "paths",
    "sessions",
    "dns_history",
    "arp_bindings",
    "arp_events",
];
pub const HISTORY_TABLES: &[&str] = &["dns_history", "arp_bindings", "arp_events"];

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network TEXT NOT NULL,
    type TEXT NOT NULL,
    proto TEXT NOT NULL,
    port_mode TEXT NOT NULL,
    port_start INTEGER NOT NULL DEFAULT 0,
    port_end INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'stopped',
    timesleep REAL NOT NULL DEFAULT 0.5,
    progress REAL NOT NULL DEFAULT 0.0,
    interface TEXT NOT NULL DEFAULT '',
    filter_text TEXT NOT NULL DEFAULT '',
    packets_seen INTEGER NOT NULL DEFAULT 0,
    bytes_seen INTEGER NOT NULL DEFAULT 0,
    rules_seen INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_key TEXT NOT NULL UNIQUE,
    proto TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL DEFAULT 0,
    dst_port INTEGER NOT NULL DEFAULT 0,
    packet_count INTEGER NOT NULL DEFAULT 0,
    byte_count INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'open',
    scan_state TEXT NOT NULL DEFAULT 'active',
    banner_text TEXT NOT NULL DEFAULT '',
    tags_json TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL DEFAULT 0,
    flow_key TEXT NOT NULL DEFAULT '',
    interface TEXT NOT NULL DEFAULT '',
    direction TEXT NOT NULL DEFAULT 'unknown',
    eth_src TEXT NOT NULL DEFAULT '',
    eth_dst TEXT NOT NULL DEFAULT '',
    eth_type INTEGER NOT NULL DEFAULT 0,
    ip_version INTEGER NOT NULL DEFAULT 0,
    src_ip TEXT NOT NULL DEFAULT '',
    dst_ip TEXT NOT NULL DEFAULT '',
    proto TEXT NOT NULL DEFAULT 'unknown',
    transport TEXT NOT NULL DEFAULT '',
    src_port INTEGER NOT NULL DEFAULT 0,
    dst_port INTEGER NOT NULL DEFAULT 0,
    ttl INTEGER NOT NULL DEFAULT 0,
    hop_limit INTEGER NOT NULL DEFAULT 0,
    length INTEGER NOT NULL DEFAULT 0,
    payload_len INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'open',
    scan_state TEXT NOT NULL DEFAULT 'active',
    tcp_flags TEXT NOT NULL DEFAULT '',
    icmp_type INTEGER NOT NULL DEFAULT 0,
    icmp_code INTEGER NOT NULL DEFAULT 0,
    arp_opcode INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL DEFAULT '',
    payload_text TEXT NOT NULL DEFAULT '',
    payload_hex TEXT NOT NULL DEFAULT '',
    banner_text TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL DEFAULT '',
    domain_source TEXT NOT NULL DEFAULT '',
    http_method TEXT NOT NULL DEFAULT '',
    http_path TEXT NOT NULL DEFAULT '',
    http_host TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}',
    tags_json TEXT NOT NULL DEFAULT '[]',
    rule_hits_json TEXT NOT NULL DEFAULT '[]',
    raw_packet BLOB,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS payloads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    packet_id INTEGER NOT NULL,
    flow_key TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0,
    proto TEXT NOT NULL DEFAULT 'unknown',
    response_plain TEXT NOT NULL DEFAULT '',
    response_size INTEGER NOT NULL DEFAULT 0,
    scan_state TEXT NOT NULL DEFAULT 'active',
    port_id INTEGER NOT NULL DEFAULT 0,
    favicon_id INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tags (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    packet_id INTEGER NOT NULL,
    flow_key TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0,
    proto TEXT NOT NULL DEFAULT 'unknown',
    key TEXT NOT NULL DEFAULT '',
    value TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rulesets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    priority INTEGER NOT NULL DEFAULT 100,
    source TEXT NOT NULL DEFAULT 'custom',
    match_json TEXT NOT NULL DEFAULT '{}',
    action_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runtime_config (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0,
    proto TEXT NOT NULL DEFAULT '',
    hit_count INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS paths (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'GET',
    host TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0,
    hit_count INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(method, path, host)
);
CREATE TABLE IF NOT EXISTS monitors (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    priority INTEGER NOT NULL DEFAULT 100,
    source TEXT NOT NULL DEFAULT 'custom',
    mode TEXT NOT NULL DEFAULT 'rule',
    match_json TEXT NOT NULL DEFAULT '{}',
    action_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS honeypot_listeners (
    id TEXT PRIMARY KEY,
    proto TEXT NOT NULL,
    port INTEGER NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL DEFAULT 'builtin',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS blacklist_entries (
    id TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    match_type TEXT NOT NULL DEFAULT 'exact',
    value TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS whitelist_entries (
    id TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    match_type TEXT NOT NULL DEFAULT 'exact',
    value TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'queued',
    result_json TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    error_type TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    finished_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS dns_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    record_type TEXT NOT NULL,
    answer TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'dns',
    transport TEXT NOT NULL DEFAULT 'udp',
    query_count INTEGER NOT NULL DEFAULT 0,
    response_count INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    last_rcode TEXT NOT NULL DEFAULT '',
    ttl_min INTEGER,
    ttl_max INTEGER,
    ttl_last INTEGER,
    last_client TEXT NOT NULL DEFAULT '',
    last_resolver TEXT NOT NULL DEFAULT '',
    clients_json TEXT NOT NULL DEFAULT '[]',
    resolvers_json TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(domain, record_type, answer)
);
CREATE TABLE IF NOT EXISTS arp_bindings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    mac TEXT NOT NULL,
    interface TEXT NOT NULL DEFAULT '',
    packet_count INTEGER NOT NULL DEFAULT 0,
    request_count INTEGER NOT NULL DEFAULT 0,
    reply_count INTEGER NOT NULL DEFAULT 0,
    gratuitous_count INTEGER NOT NULL DEFAULT 0,
    mismatch_count INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(ip, mac)
);
CREATE TABLE IF NOT EXISTS arp_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    mac TEXT NOT NULL DEFAULT '',
    previous_ip TEXT NOT NULL DEFAULT '',
    previous_mac TEXT NOT NULL DEFAULT '',
    interface TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    occurred_at TEXT NOT NULL
);
"#;

/// Columns added after the first release; older databases get them here.
const COLUMN_MIGRATIONS: &[(&str, &str, &str)] = &[
    ("packets", "domain", "TEXT NOT NULL DEFAULT ''"),
    ("packets", "domain_source", "TEXT NOT NULL DEFAULT ''"),
    ("packets", "http_method", "TEXT NOT NULL DEFAULT ''"),
    ("packets", "http_path", "TEXT NOT NULL DEFAULT ''"),
    ("packets", "http_host", "TEXT NOT NULL DEFAULT ''"),
    ("packets", "transport", "TEXT NOT NULL DEFAULT ''"),
    ("packets", "details_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("tags", "severity", "TEXT NOT NULL DEFAULT ''"),
];

const INDEXES: &str = r#"
CREATE INDEX IF NOT EXISTS idx_dns_history_domain ON dns_history(domain);
CREATE INDEX IF NOT EXISTS idx_dns_history_answer ON dns_history(answer);
CREATE INDEX IF NOT EXISTS idx_dns_history_last_seen ON dns_history(last_seen);
CREATE INDEX IF NOT EXISTS idx_arp_bindings_mac ON arp_bindings(mac);
CREATE INDEX IF NOT EXISTS idx_arp_bindings_ip ON arp_bindings(ip);
CREATE INDEX IF NOT EXISTS idx_arp_bindings_last_seen ON arp_bindings(last_seen);
CREATE INDEX IF NOT EXISTS idx_arp_events_at ON arp_events(occurred_at);
CREATE INDEX IF NOT EXISTS idx_arp_events_kind ON arp_events(kind, occurred_at);
CREATE INDEX IF NOT EXISTS idx_arp_events_ip ON arp_events(ip);
CREATE INDEX IF NOT EXISTS idx_arp_events_mac ON arp_events(mac);
CREATE INDEX IF NOT EXISTS idx_tags_key_packet ON tags(key, packet_id);
CREATE INDEX IF NOT EXISTS idx_packets_created ON packets(created_at);
CREATE INDEX IF NOT EXISTS idx_packets_src ON packets(src_ip, created_at);
CREATE INDEX IF NOT EXISTS idx_packets_dst ON packets(dst_ip, created_at);
CREATE INDEX IF NOT EXISTS idx_packets_flow ON packets(flow_key);
CREATE INDEX IF NOT EXISTS idx_packets_iface ON packets(interface, created_at);
CREATE INDEX IF NOT EXISTS idx_packets_proto_dp ON packets(proto, dst_port);
CREATE INDEX IF NOT EXISTS idx_packets_domain ON packets(domain);
CREATE INDEX IF NOT EXISTS idx_tags_severity ON tags(severity, packet_id);
CREATE INDEX IF NOT EXISTS idx_tags_packet ON tags(packet_id);
CREATE INDEX IF NOT EXISTS idx_payloads_packet ON payloads(packet_id);
CREATE INDEX IF NOT EXISTS idx_flows_last_seen ON flows(last_seen);
CREATE INDEX IF NOT EXISTS idx_domains_ip ON domains(ip);
CREATE INDEX IF NOT EXISTS idx_blacklist_category ON blacklist_entries(category, enabled);
CREATE INDEX IF NOT EXISTS idx_whitelist_category ON whitelist_entries(category, enabled);
CREATE UNIQUE INDEX IF NOT EXISTS idx_whitelist_unique_entry ON whitelist_entries(category, match_type, value);
CREATE UNIQUE INDEX IF NOT EXISTS idx_blacklist_unique_entry ON blacklist_entries(category, match_type, value);
"#;

/// `2026-12-23T10:30:00+00:00`, like Python `utc_now()`.
pub fn utc_now() -> String {
    wsbuilder::pki::isoformat(wsbuilder::timeutil::now_unix() as i64)
}

/// `O_NOFOLLOW` (it differs between architectures; std has no constant).
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
pub(crate) const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
pub(crate) const O_NOFOLLOW: i32 = 0o400000;
const O_NONBLOCK: i32 = 0o4000;

fn refuse(file: &Path, why: &str) -> std::io::Error {
    std::io::Error::other(format!("{}: {why}", file.display()))
}

/// Every directory from `/` down to `dir` must belong to root or this user,
/// and only a sticky directory (like `/tmp`) may be writable by others,
/// provided what comes below it is ours or root's. Otherwise someone else
/// could swap a file between these checks and SQLite opening it by path.
fn check_directory_chain(dir: &Path, uid: u32) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let ancestors: Vec<&Path> = dir.ancestors().collect();
    for (index, current) in ancestors.iter().enumerate() {
        let meta = std::fs::symlink_metadata(current)?;
        if !meta.is_dir() {
            return Err(refuse(current, "no es un directorio"));
        }
        if meta.uid() != uid && meta.uid() != 0 {
            return Err(refuse(current, "pertenece a otro usuario"));
        }
        let writable = meta.mode() & 0o022 != 0;
        let sticky = meta.mode() & 0o1000 != 0;
        // index 0 is `dir` itself: it holds the files, so no exception.
        if writable && (index == 0 || !sticky) {
            return Err(refuse(
                current,
                "admite escritura de grupo u otros; quítala (chmod go-w)",
            ));
        }
    }
    Ok(())
}

/// Makes sure the database and its side files (`-wal`, `-shm`, `-journal`)
/// are private before SQLite opens them: they hold captured payloads.
/// Returns the path to open, under the canonical directory.
///
/// Missing directories are created 0755, and the whole chain is checked
/// (see [`check_directory_chain`]). Each file is opened once with
/// `O_NOFOLLOW`, and the checks (regular file, owned by this user, a single
/// link) and the `chmod 0600` act on that descriptor. A new database is
/// created 0600, and SQLite gives its side files the same mode. An existing
/// one, such as a 0644 database left by the Python runtime, is tightened to
/// 0600.
pub(crate) fn prepare_private(path: &Path) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let parent = match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => parent.to_path_buf(),
        None => PathBuf::from("."),
    };
    let name = path
        .file_name()
        .ok_or_else(|| refuse(path, "falta el nombre del archivo"))?;
    crate::fsutil::create_dirs(&parent)?;
    let parent = std::fs::canonicalize(&parent)?;
    let uid = crate::config::effective_uid();
    check_directory_chain(&parent, uid)?;
    let path = parent.join(name);
    let mut files = vec![(path.clone(), true)];
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut side = path.as_os_str().to_owned();
        side.push(suffix);
        files.push((PathBuf::from(side), false));
    }
    for (file, create) in files {
        let handle = std::fs::OpenOptions::new()
            .read(true)
            .write(create)
            .create(create)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(&file);
        let handle = match handle {
            Ok(handle) => handle,
            Err(e) if !create && e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(refuse(&file, &format!("{e} (¿enlace simbólico?)"))),
        };
        let meta = handle.metadata()?;
        if !meta.file_type().is_file() {
            return Err(refuse(&file, "no es un archivo normal"));
        }
        if meta.uid() != uid {
            return Err(refuse(&file, "pertenece a otro usuario"));
        }
        if meta.nlink() != 1 {
            return Err(refuse(&file, "tiene más de un enlace duro"));
        }
        if meta.mode() & 0o077 != 0 {
            handle.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(path)
}

/// Shared handle on the database (cloning is cheap).
#[derive(Clone)]
pub struct Store {
    db: Database,
    path: PathBuf,
}

impl Store {
    pub fn open(path: &Path) -> Result<Store, String> {
        let path = prepare_private(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let text = path
            .to_str()
            .ok_or_else(|| format!("{}: ruta no UTF-8", path.display()))?;
        // auto_vacuum only takes effect before the file has a header, and
        // switching to WAL writes one: so it goes first and WAL is enabled
        // here instead of by `enable_wal`. The retention sweep's incremental
        // reclaim depends on it.
        let options = DatabaseOptions {
            timeout: Duration::from_secs(15),
            enable_wal: false,
            pragmas: vec![
                ("auto_vacuum".into(), PragmaValue::from("INCREMENTAL")),
                ("journal_mode".into(), PragmaValue::from("WAL")),
                ("wal_autocheckpoint".into(), PragmaValue::Int(1000)),
            ],
            ..DatabaseOptions::default()
        };
        let db = Database::open_with(text, options).map_err(|e| format!("{text}: {e}"))?;
        let store = Store {
            db,
            path: path.clone(),
        };
        store.migrate().map_err(|e| format!("{text}: {e}"))?;
        Ok(store)
    }

    /// In-memory database, for tests.
    pub fn memory() -> Store {
        let db = Database::memory().expect("in-memory SQLite");
        let store = Store {
            db,
            path: PathBuf::from(":memory:"),
        };
        store.migrate().expect("schema");
        store
    }

    pub fn db(&self) -> &Database {
        &self.db
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn migrate(&self) -> Result<(), DbError> {
        self.db.execute_script(SCHEMA)?;
        for (table, column, definition) in COLUMN_MIGRATIONS {
            let exists = self
                .db
                .fetchall(&format!("PRAGMA table_info({table})"), &[])?
                .iter()
                .any(|row| row.get("name").and_then(Value::as_str) == Some(column));
            if !exists {
                self.db.execute(
                    &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
                    &[],
                )?;
            }
        }
        self.collapse_duplicate_list_entries()?;
        self.db.execute_script(INDEXES)
    }

    /// Databases from before the unique (category, match_type, value) index
    /// may hold duplicates; keep the oldest row of each group so the index
    /// can be created (Python `_migrate_list_entry_duplicates`).
    fn collapse_duplicate_list_entries(&self) -> Result<(), DbError> {
        for table in ["whitelist_entries", "blacklist_entries"] {
            self.db.execute(
                &format!(
                    "DELETE FROM {table} WHERE rowid NOT IN (
                       SELECT rowid FROM (
                         SELECT rowid, ROW_NUMBER() OVER (
                           PARTITION BY category, match_type, value
                           ORDER BY created_at ASC, id ASC) AS n
                         FROM {table}) WHERE n = 1)"
                ),
                &[],
            )?;
        }
        Ok(())
    }

    pub fn config(&self, key: &str, default: &str) -> Result<String, DbError> {
        let value = self.db.scalar(
            "SELECT value FROM runtime_config WHERE key = ?",
            &params![key],
        )?;
        Ok(match value {
            Some(Value::Text(text)) => text,
            Some(Value::Integer(n)) => n.to_string(),
            Some(Value::Real(f)) => f.to_string(),
            _ => default.to_string(),
        })
    }

    pub fn set_config(&self, key: &str, value: &str) -> Result<(), DbError> {
        self.db.execute(
            "INSERT INTO runtime_config (key, value, updated_at) VALUES (?, ?, ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            &params![key, value, utc_now()],
        )?;
        Ok(())
    }

    pub fn count(&self, table: &str) -> Result<i64, DbError> {
        Ok(self
            .db
            .scalar(&format!("SELECT COUNT(*) FROM {table}"), &[])?
            .and_then(|v| v.as_i64())
            .unwrap_or(0))
    }

    pub fn pragma_int(&self, name: &str) -> i64 {
        self.db
            .get_pragma(name)
            .ok()
            .flatten()
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
    }

    /// `GET /api/data/storage`.
    pub fn storage_stats(&self) -> Json {
        let page_size = self.pragma_int("page_size");
        let page_count = self.pragma_int("page_count");
        let free_pages = self.pragma_int("freelist_count");
        let mode = self.pragma_int("auto_vacuum");
        let file_bytes = page_size * page_count;
        let free_bytes = page_size * free_pages;
        let ratio = if file_bytes > 0 {
            (free_bytes as f64 / file_bytes as f64 * 10_000.0).round() / 10_000.0
        } else {
            0.0
        };
        obj! {
            "path" => self.path.display().to_string(),
            "page_size" => page_size,
            "page_count" => page_count,
            "freelist_count" => free_pages,
            "file_bytes" => file_bytes,
            "free_bytes" => free_bytes,
            "live_bytes" => (file_bytes - free_bytes).max(0),
            "free_ratio" => ratio,
            "auto_vacuum" => mode,
            "incremental_reclaim" => mode == 2,
        }
    }
}

// ------------------------------------------------------- declared location

/// `GET /api/settings/location`: where the operator says this sensor sits.
pub fn declared_location(store: &Store) -> Result<Json, ApiError> {
    let parse = |raw: String| raw.trim().parse::<f64>().ok().filter(|f| f.is_finite());
    let mut lat = parse(store.config("declared_latitude", "")?);
    let mut lon = parse(store.config("declared_longitude", "")?);
    let label = store.config("declared_location_label", "")?;
    let valid = matches!((lat, lon), (Some(a), Some(o)) if (-90.0..=90.0).contains(&a) && (-180.0..=180.0).contains(&o));
    if !valid {
        lat = None;
        lon = None;
    }
    Ok(obj! {
        "lat" => lat,
        "lon" => lon,
        "label" => label.trim(),
        "configured" => valid,
    })
}

fn coordinate(value: Option<&Json>) -> Option<f64> {
    match value? {
        Json::Int(n) => Some(*n as f64),
        Json::Float(f) => Some(*f),
        Json::Str(s) => s.trim().parse::<f64>().ok(),
        Json::Bool(b) => Some(*b as i64 as f64),
        _ => None,
    }
    .filter(|f| f.is_finite())
}

/// `POST /api/settings/location`.
pub fn set_declared_location(store: &Store, payload: &Json) -> Result<Json, ApiError> {
    let label = crate::error::text_field(payload, "label");
    if crate::error::optional_bool(payload, "clear", false)? {
        store.set_config("declared_latitude", "")?;
        store.set_config("declared_longitude", "")?;
        store.set_config("declared_location_label", label.trim())?;
        return declared_location(store);
    }
    if payload.get("lat").is_none() || payload.get("lon").is_none() {
        return Err(invalid("lat and lon are required (or pass clear: true)"));
    }
    let (Some(lat), Some(lon)) = (
        coordinate(payload.get("lat")),
        coordinate(payload.get("lon")),
    ) else {
        return Err(invalid(
            "lat and lon must both be numbers, or both omitted to clear",
        ));
    };
    if !(-90.0..=90.0).contains(&lat) {
        return Err(invalid("lat must be between -90 and 90"));
    }
    if !(-180.0..=180.0).contains(&lon) {
        return Err(invalid("lon must be between -180 and 180"));
    }
    store.set_config("declared_latitude", &format!("{lat:.6}"))?;
    store.set_config("declared_longitude", &format!("{lon:.6}"))?;
    let label: String = label.trim().chars().take(120).collect();
    store.set_config("declared_location_label", &label)?;
    declared_location(store)
}

// -------------------------------------------------------- detection scopes

pub const DETECTION_IP_SCOPES: &[&str] = &["loopback", "private", "public"];

pub fn detection_exclude_scopes(store: &Store) -> Result<Vec<String>, ApiError> {
    let raw = store.config("detection_exclude_scopes", "")?;
    let mut scopes: Vec<String> = raw
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| DETECTION_IP_SCOPES.contains(&s.as_str()))
        .collect();
    scopes.sort();
    scopes.dedup();
    Ok(scopes)
}

pub fn set_detection_exclude_scopes(store: &Store, value: &Json) -> Result<Vec<String>, ApiError> {
    let items: Vec<String> = match value {
        Json::Null => Vec::new(),
        Json::Str(s) => s.split(',').map(str::to_string).collect(),
        Json::Array(items) => items
            .iter()
            .map(|item| match item {
                Json::Str(s) => s.clone(),
                other => other.dump(),
            })
            .collect(),
        _ => return Err(invalid("exclude_scopes must be a list of scope names")),
    };
    let mut wanted: Vec<String> = items
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    wanted.sort();
    wanted.dedup();
    let unknown: Vec<&str> = wanted
        .iter()
        .map(String::as_str)
        .filter(|s| !DETECTION_IP_SCOPES.contains(s))
        .collect();
    if !unknown.is_empty() {
        return Err(invalid(format!(
            "unknown scope(s) {}; expected any of {}",
            unknown.join(", "),
            DETECTION_IP_SCOPES.join(", ")
        )));
    }
    store.set_config("detection_exclude_scopes", &wanted.join(","))?;
    detection_exclude_scopes(store)
}

// ----------------------------------------------------------------- history

const HISTORY_CONFIG_KEY: &str = "history_config";
const HISTORY_BOOLS: &[&str] = &["dns_enabled", "arp_enabled"];
const HISTORY_INTS: &[(&str, i64, i64, i64)] = &[
    ("retention_days", 90, 0, 3650),
    ("max_dns_rows", 200_000, 1_000, 5_000_000),
    ("max_arp_bindings", 50_000, 100, 1_000_000),
    ("max_arp_events", 100_000, 100, 2_000_000),
];

fn history_bool(value: &Json, field: &str) -> Result<bool, ApiError> {
    let text = match value {
        Json::Bool(b) => return Ok(*b),
        Json::Int(n) if *n == 0 || *n == 1 => return Ok(*n == 1),
        Json::Float(f) if *f == 0.0 || *f == 1.0 => return Ok(*f == 1.0),
        Json::Str(s) => s.trim().to_lowercase(),
        Json::Null => "none".into(),
        other => other.dump(),
    };
    match text.as_str() {
        "1" | "true" | "yes" | "on" | "y" => Ok(true),
        "" | "0" | "false" | "no" | "off" | "n" => Ok(false),
        _ => Err(invalid(format!("{field} must be true or false"))),
    }
}

fn history_int(value: &Json, field: &str, low: i64, high: i64) -> Result<i64, ApiError> {
    let shape = || {
        invalid(format!(
            "{field} must be a whole number between {low} and {high}"
        ))
    };
    let number = match value {
        Json::Int(n) => *n,
        Json::Str(s) => s.trim().parse::<i64>().map_err(|_| shape())?,
        _ => return Err(shape()),
    };
    if !(low..=high).contains(&number) {
        return Err(invalid(format!("{field} must be between {low} and {high}")));
    }
    Ok(number)
}

/// Full history configuration after applying `values` over `current`
/// (Python `coerce_history_config`): unknown fields are an error.
fn coerce_history_config(values: &Json, current: Option<&Json>) -> Result<Json, ApiError> {
    let Json::Object(pairs) = values else {
        return Err(invalid("history config must be an object"));
    };
    let mut unknown: Vec<&str> = pairs
        .iter()
        .map(|(k, _)| k.as_str())
        .filter(|k| !HISTORY_BOOLS.contains(k) && !HISTORY_INTS.iter().any(|(n, ..)| n == k))
        .collect();
    unknown.sort();
    if !unknown.is_empty() {
        return Err(invalid(format!(
            "unknown history setting: {}",
            unknown.join(", ")
        )));
    }
    let mut out = Json::object();
    for field in HISTORY_BOOLS {
        let value = match values.get(field) {
            Some(v) => history_bool(v, field)?,
            None => current
                .and_then(|c| c.get(field))
                .and_then(Json::as_bool)
                .unwrap_or(true),
        };
        out.set(field, value);
    }
    for (field, default, low, high) in HISTORY_INTS {
        let value = match values.get(field) {
            Some(v) => history_int(v, field, *low, *high)?,
            None => current
                .and_then(|c| c.get(field))
                .and_then(Json::as_i64)
                .unwrap_or(*default),
        };
        out.set(field, value);
    }
    Ok(out)
}

pub fn history_config(store: &Store) -> Result<Json, ApiError> {
    let raw = store.config(HISTORY_CONFIG_KEY, "")?;
    let stored = Json::parse(&raw)
        .ok()
        .filter(|v| matches!(v, Json::Object(_)))
        .unwrap_or_else(Json::object);
    // A stored value that no longer validates must not stop recording.
    Ok(coerce_history_config(&stored, None)
        .unwrap_or_else(|_| coerce_history_config(&Json::object(), None).expect("defaults")))
}

pub fn set_history_config(store: &Store, values: &Json) -> Result<Json, ApiError> {
    let current = history_config(store)?;
    let config = coerce_history_config(values, Some(&current))?;
    store.set_config(HISTORY_CONFIG_KEY, &config.dump())?;
    Ok(config)
}

pub fn history_totals(store: &Store) -> Result<Json, ApiError> {
    let mut out = Json::object();
    for table in HISTORY_TABLES {
        out.set(table, store.count(table)?);
    }
    let devices = store
        .db()
        .scalar("SELECT COUNT(DISTINCT mac) FROM arp_bindings", &[])?
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    out.set("arp_devices", devices);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_tightens_existing_files_and_refuses_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("s4h-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::fsutil::create_dirs(&dir).unwrap();
        let db = dir.join(DB_FILE_NAME);
        std::fs::write(&db, b"").unwrap();
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
        Store::open(&db).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&db), 0o600);

        let link = dir.join("link.db");
        std::os::unix::fs::symlink(&db, &link).unwrap();
        assert!(Store::open(&link).is_err());
        let hard = dir.join("hard.db");
        std::fs::hard_link(&db, &hard).unwrap();
        assert!(Store::open(&hard).is_err());
        // A group-writable directory is refused, not repaired.
        let shared = dir.join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(Store::open(&shared.join(DB_FILE_NAME)).is_err());
        // A rollback journal that is a symlink stops the startup too.
        let journal = dir.join("Sniff4Hound.db-journal");
        std::os::unix::fs::symlink("/etc/passwd", &journal).unwrap();
        assert!(Store::open(&db).is_err());
        std::fs::remove_file(&journal).unwrap();
        // Missing directories are created 0755 whatever the umask.
        let fresh = dir.join("a/b");
        Store::open(&fresh.join(DB_FILE_NAME)).unwrap();
        assert_eq!(mode(&fresh), 0o755);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn runtime_config_round_trips() {
        let store = Store::memory();
        assert_eq!(store.config("x", "d").unwrap(), "d");
        store.set_config("x", "1").unwrap();
        store.set_config("x", "2").unwrap();
        assert_eq!(store.config("x", "d").unwrap(), "2");
    }

    #[test]
    fn location_validates_and_formats() {
        let store = Store::memory();
        let set = |body: &str| set_declared_location(&store, &Json::parse(body).unwrap());
        assert!(set(r#"{"lat": 1}"#).is_err());
        assert!(set(r#"{"lat": 91, "lon": 0}"#).is_err());
        let out = set(r#"{"lat": "40.4168", "lon": -3.7038, "label": " Madrid "}"#).unwrap();
        assert_eq!(out.get("configured").and_then(Json::as_bool), Some(true));
        assert_eq!(out.get("label").and_then(Json::as_str), Some("Madrid"));
        assert_eq!(store.config("declared_latitude", "").unwrap(), "40.416800");
        let cleared = set(r#"{"clear": true}"#).unwrap();
        assert!(cleared.get("lat").unwrap().is_null());
    }

    #[test]
    fn scopes_reject_unknown_names() {
        let store = Store::memory();
        let err = set_detection_exclude_scopes(&store, &Json::parse(r#"["lan"]"#).unwrap());
        assert!(matches!(err, Err(ApiError::Invalid(m)) if m.starts_with("unknown scope(s) lan")));
        let ok =
            set_detection_exclude_scopes(&store, &Json::Str("public, Loopback".into())).unwrap();
        assert_eq!(ok, vec!["loopback".to_string(), "public".to_string()]);
    }

    #[test]
    fn history_config_merges_and_rejects_unknown() {
        let store = Store::memory();
        let defaults = history_config(&store).unwrap();
        assert_eq!(
            defaults.get("retention_days").and_then(Json::as_i64),
            Some(90)
        );
        assert!(set_history_config(&store, &Json::parse(r#"{"nope":1}"#).unwrap()).is_err());
        assert!(
            set_history_config(&store, &Json::parse(r#"{"max_dns_rows":5}"#).unwrap()).is_err()
        );
        set_history_config(&store, &Json::parse(r#"{"dns_enabled":"off"}"#).unwrap()).unwrap();
        let after =
            set_history_config(&store, &Json::parse(r#"{"retention_days":"7"}"#).unwrap()).unwrap();
        assert_eq!(
            after.get("dns_enabled").and_then(Json::as_bool),
            Some(false)
        );
        assert_eq!(after.get("retention_days").and_then(Json::as_i64), Some(7));
    }
}
