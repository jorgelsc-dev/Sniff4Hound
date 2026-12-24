//! The runtime's own log (Python `log_setup.py`): NDJSON records, one file
//! per source in `<data>/logs/` (`SNIFF4HOUND_LOG_DIR` overrides it), size
//! rotation, retention by count and age, and a level that applies at once.
//!
//! Python ran two processes and each wrote its file. The Rust runtime is
//! one process, so a record goes to `capture.ndjson` when it comes from the
//! capture side (capture, decoding, detection, history, persistence) and to
//! `web.ndjson` otherwise, and `/api/logs/tail?source=` keeps its meaning.
//! Records also go to stderr, as plain `[sniff4hound] message` lines, so the
//! journal reads as before. Before [`init`] (the CLI, tests) only stderr is
//! written.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wsbuilder::{obj, Json};

use crate::error::{invalid, py_str, ApiError, ApiResult};
use crate::store::Store;

pub const LEVELS: [&str; 4] = ["DEBUG", "INFO", "WARNING", "ERROR"];
const DEFAULT_LEVEL: &str = "INFO";
/// `(field, default, low, high)`, in Python's `LOG_DEFAULTS` order.
const BOUNDS: [(&str, i64, i64, i64); 4] = [
    ("max_mb", 20, 1, 1024),
    ("backups", 5, 0, 100),
    ("retention_days", 14, 0, 3650),
    ("slow_ms", 200, 10, 60000),
];
const SOURCES: [&str; 2] = ["web", "capture"];
/// Modules whose records belong to the capture side.
const CAPTURE_MODULES: [&str; 8] = [
    "sniffer",
    "capture",
    "decode",
    "appdecode",
    "history",
    "detect",
    "anomaly",
    "packets",
];
const MAINTAIN_EVERY: Duration = Duration::from_secs(3600);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug = 0,
    Info = 1,
    Warning = 2,
    Error = 3,
}

impl Level {
    pub fn name(self) -> &'static str {
        LEVELS[self as usize]
    }

    fn parse(text: &str) -> Option<Level> {
        match text.trim().to_uppercase().as_str() {
            "DEBUG" => Some(Level::Debug),
            "INFO" => Some(Level::Info),
            "WARNING" => Some(Level::Warning),
            "ERROR" => Some(Level::Error),
            _ => None,
        }
    }
}

/// Python `get_log_config`.
#[derive(Clone, Debug, PartialEq)]
pub struct LogConfig {
    pub level: String,
    pub max_mb: i64,
    pub backups: i64,
    pub retention_days: i64,
    pub slow_ms: i64,
}

impl Default for LogConfig {
    fn default() -> LogConfig {
        LogConfig {
            level: DEFAULT_LEVEL.into(),
            max_mb: BOUNDS[0].1,
            backups: BOUNDS[1].1,
            retention_days: BOUNDS[2].1,
            slow_ms: BOUNDS[3].1,
        }
    }
}

impl LogConfig {
    pub fn to_json(&self) -> Json {
        obj! {
            "level" => self.level.as_str(),
            "max_mb" => self.max_mb,
            "backups" => self.backups,
            "retention_days" => self.retention_days,
            "slow_ms" => self.slow_ms,
        }
    }

    fn field_mut(&mut self, name: &str) -> &mut i64 {
        match name {
            "max_mb" => &mut self.max_mb,
            "backups" => &mut self.backups,
            "retention_days" => &mut self.retention_days,
            _ => &mut self.slow_ms,
        }
    }
}

/// Python `get_log_config`: `runtime_config` overrides, defaults otherwise.
pub fn config(store: &Store) -> Result<LogConfig, wsbuilder::sqlite::DbError> {
    let mut c = LogConfig::default();
    let level = store
        .config("log_level", DEFAULT_LEVEL)?
        .trim()
        .to_uppercase();
    if !level.is_empty() {
        c.level = level;
    }
    for (field, default, _, _) in BOUNDS {
        let stored = store.config(&format!("log_{field}"), "")?;
        *c.field_mut(field) = if stored.is_empty() {
            default
        } else {
            stored.trim().parse().unwrap_or(default)
        };
    }
    Ok(c)
}

/// Python `int(raw)` for a JSON value: integers, floats (truncated) and
/// numeric strings; never booleans.
fn python_int(value: &Json) -> Option<i64> {
    match value {
        Json::Int(n) => Some(*n),
        Json::Float(f) if f.is_finite() => Some(f.trunc() as i64),
        Json::Str(s) => s
            .trim()
            .replace('_', "")
            .parse()
            .ok()
            .filter(|_| !s.trim().is_empty()),
        _ => None,
    }
}

/// Python `coerce_log_settings` + `set_log_config`: validates everything
/// before storing anything, then applies the result to the running log.
pub fn set_config(store: &Store, payload: &Json) -> ApiResult {
    let mut clean: Vec<(String, String)> = Vec::new();
    if let Some(value) = payload.get("level") {
        let level = if value.truthy() {
            py_str(value).trim().to_uppercase()
        } else {
            String::new()
        };
        if Level::parse(&level).is_none() {
            return Err(invalid(format!(
                "level must be one of: {}",
                LEVELS.join(", ")
            )));
        }
        clean.push(("log_level".into(), level));
    }
    for (field, _, low, high) in BOUNDS {
        let Some(raw) = payload.get(field) else {
            continue;
        };
        let number =
            python_int(raw).ok_or_else(|| invalid(format!("{field} must be an integer")))?;
        if number < low || number > high {
            return Err(invalid(format!("{field} must be between {low} and {high}")));
        }
        clean.push((format!("log_{field}"), number.to_string()));
    }
    for (key, value) in &clean {
        store.set_config(key, value)?;
    }
    let current = config(store)?;
    apply(&current);
    Ok(current.to_json())
}

// ------------------------------------------------------------------ sinks

struct Sink {
    path: PathBuf,
    file: Option<File>,
    size: u64,
}

impl Sink {
    fn new(path: PathBuf) -> Sink {
        Sink {
            path,
            file: None,
            size: 0,
        }
    }

    fn rotated(&self, index: i64) -> PathBuf {
        let mut name = self.path.file_name().unwrap_or_default().to_os_string();
        name.push(format!(".{index}"));
        self.path.with_file_name(name)
    }

    fn open(&mut self) -> std::io::Result<&mut File> {
        if self.file.is_none() {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o640)
                .custom_flags(crate::store::O_NOFOLLOW)
                .open(&self.path)?;
            self.size = file.metadata().map(|m| m.len()).unwrap_or(0);
            self.file = Some(file);
        }
        Ok(self.file.as_mut().expect("opened above"))
    }

    fn rotate(&mut self, settings: &LogConfig) {
        self.file = None;
        if settings.backups == 0 {
            let _ = fs::remove_file(&self.path);
        } else {
            for index in (1..=settings.backups).rev() {
                let source = if index == 1 {
                    self.path.clone()
                } else {
                    self.rotated(index - 1)
                };
                if source.exists() {
                    let _ = fs::rename(&source, self.rotated(index));
                }
            }
        }
        self.size = 0;
        self.prune(settings);
    }

    /// Python `_prune_locked`: rotated files past the count or the age.
    fn prune(&self, settings: &LogConfig) -> usize {
        let Some(dir) = self.path.parent() else {
            return 0;
        };
        let prefix = format!(
            "{}.",
            self.path.file_name().unwrap_or_default().to_string_lossy()
        );
        let cutoff = (settings.retention_days > 0).then(|| {
            SystemTime::now() - Duration::from_secs(settings.retention_days as u64 * 86_400)
        });
        let mut removed = 0;
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let Some(index) = name
                .strip_prefix(&prefix)
                .and_then(|n| n.parse::<i64>().ok())
            else {
                continue;
            };
            let too_old = cutoff.is_some_and(|cut| {
                entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .is_ok_and(|t| t < cut)
            });
            if (index > settings.backups || too_old) && fs::remove_file(entry.path()).is_ok() {
                removed += 1;
            }
        }
        removed
    }

    fn write(&mut self, line: &[u8], settings: &LogConfig) -> std::io::Result<()> {
        self.open()?;
        if self.size >= (settings.max_mb as u64) << 20 {
            self.rotate(settings);
        }
        let file = self.open()?;
        file.write_all(line)?;
        self.size += line.len() as u64;
        Ok(())
    }
}

struct Logger {
    dir: PathBuf,
    settings: LogConfig,
    level: Level,
    sinks: HashMap<&'static str, Sink>,
    maintained: Instant,
}

static LOGGER: Mutex<Option<Logger>> = Mutex::new(None);

fn guard() -> MutexGuard<'static, Option<Logger>> {
    LOGGER.lock().unwrap_or_else(|e| e.into_inner())
}

/// Python `default_log_dir`.
pub fn default_dir(data_dir: &Path) -> PathBuf {
    match std::env::var("SNIFF4HOUND_LOG_DIR") {
        Ok(dir) if !dir.trim().is_empty() => PathBuf::from(dir.trim()),
        _ => data_dir.join("logs"),
    }
}

/// Starts writing the log files in `dir` (0750, files 0640).
pub fn init(dir: &Path, settings: &LogConfig) -> std::io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(dir)?;
    let sinks = SOURCES
        .iter()
        .map(|s| (*s, Sink::new(dir.join(format!("{s}.ndjson")))))
        .collect();
    let logger = Logger {
        dir: dir.to_path_buf(),
        level: Level::parse(&settings.level).unwrap_or(Level::Info),
        settings: settings.clone(),
        sinks,
        maintained: Instant::now(),
    };
    for sink in logger.sinks.values() {
        sink.prune(settings);
    }
    *guard() = Some(logger);
    Ok(())
}

/// Python `apply_config`: level, rotation and retention, in place.
pub fn apply(settings: &LogConfig) {
    if let Some(logger) = guard().as_mut() {
        logger.level = Level::parse(&settings.level).unwrap_or(Level::Info);
        logger.settings = settings.clone();
        for sink in logger.sinks.values() {
            sink.prune(settings);
        }
    }
}

/// The level records must reach; `Info` before [`init`].
pub fn level() -> Level {
    guard().as_ref().map(|l| l.level).unwrap_or(Level::Info)
}

pub fn directory() -> Option<PathBuf> {
    guard().as_ref().map(|l| l.dir.clone())
}

/// `2026-12-24T21:20:45.123456+00:00`, Python's `isoformat()` of a record.
fn timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let base = wsbuilder::pki::isoformat(now.as_secs() as i64);
    match base.strip_suffix("+00:00") {
        Some(head) => format!("{head}.{:06}+00:00", now.subsec_micros()),
        None => base,
    }
}

fn source_of(module: &str) -> &'static str {
    let name = module.split("::").nth(1).unwrap_or("");
    if CAPTURE_MODULES.contains(&name) {
        "capture"
    } else {
        "web"
    }
}

/// Writes one record (use the `log_*!` macros).
pub fn emit(level: Level, module: &str, line: u32, message: String, extras: Vec<(String, Json)>) {
    let mut slot = guard();
    let threshold = slot.as_ref().map(|l| l.level).unwrap_or(Level::Info);
    if level < threshold {
        return;
    }
    eprintln!("[sniff4hound] {message}");
    let Some(logger) = slot.as_mut() else {
        return;
    };
    let short = module.rsplit("::").next().unwrap_or(module);
    let mut record = obj! {
        "timestamp" => timestamp(),
        "level" => level.name(),
        "logger" => module.replace("::", "."),
        "message" => message,
        "module" => short,
        "function" => "",
        "line" => line as i64,
    };
    for (key, value) in extras {
        record.set(&key, value);
    }
    let mut text = record.dump();
    text.push('\n');
    let settings = logger.settings.clone();
    if logger.maintained.elapsed() >= MAINTAIN_EVERY {
        logger.maintained = Instant::now();
        for sink in logger.sinks.values() {
            sink.prune(&settings);
        }
    }
    if let Some(sink) = logger.sinks.get_mut(source_of(module)) {
        if let Err(err) = sink.write(text.as_bytes(), &settings) {
            // Logging must never take the runtime down.
            eprintln!("[sniff4hound] no se pudo escribir el log: {err}");
            sink.file = None;
        }
    }
}

/// Python `RotatingNDJSONSink.tail`: the last `lines` records at or above
/// `min_level`, newest last, from the current file of `source`.
pub fn tail(source: &str, lines: usize, min_level: Option<&str>) -> Vec<Json> {
    let Some(dir) = directory() else {
        return Vec::new();
    };
    let wanted = lines.clamp(1, 2000);
    let path = dir.join(format!("{source}.ndjson"));
    let Ok(mut file) = File::open(&path) else {
        return Vec::new();
    };
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let span = size.min(wanted as u64 * 8192);
    let mut data = Vec::new();
    if file.seek(SeekFrom::Start(size - span)).is_err() || file.read_to_end(&mut data).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&data);
    let floor = min_level.and_then(Level::parse).unwrap_or(Level::Debug);
    let mut rows: Vec<Json> = text
        .lines()
        .skip(usize::from(span < size))
        .filter_map(|raw| Json::parse(raw).ok())
        .filter(|row| {
            let level = row.get("level").map(py_str).unwrap_or_default();
            Level::parse(&level).unwrap_or(Level::Debug) >= floor
        })
        .collect();
    let excess = rows.len().saturating_sub(wanted);
    rows.drain(..excess);
    rows
}

/// Body of `GET /api/logs/tail`.
pub fn tail_json(source: &str, lines: Option<&str>, level: &str) -> Result<Json, ApiError> {
    let source = source.trim().to_lowercase();
    let source = if source.is_empty() {
        "web".to_string()
    } else {
        source
    };
    if !SOURCES.contains(&source.as_str()) {
        return Err(invalid("source must be web or capture"));
    }
    let lines = crate::listings::parse_limit(lines, 200, 2000)?;
    let level = level.trim().to_uppercase();
    if !level.is_empty() && Level::parse(&level).is_none() {
        return Err(invalid(format!(
            "level must be one of: {}",
            LEVELS.join(", ")
        )));
    }
    let rows = tail(
        &source,
        lines.max(1) as usize,
        (!level.is_empty()).then_some(level.as_str()),
    );
    let returned = rows.len() as i64;
    Ok(obj! {
        "source" => source,
        "rows" => Json::Array(rows),
        "returned" => returned,
    })
}

#[macro_export]
macro_rules! log_at {
    ($level:expr, $($arg:tt)+) => {
        $crate::logs::emit($level, module_path!(), line!(), format!($($arg)+), Vec::new())
    };
}

#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)+) => { $crate::log_at!($crate::logs::Level::Debug, $($arg)+) };
}

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)+) => { $crate::log_at!($crate::logs::Level::Info, $($arg)+) };
}

#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)+) => { $crate::log_at!($crate::logs::Level::Warning, $($arg)+) };
}

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)+) => { $crate::log_at!($crate::logs::Level::Error, $($arg)+) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_matches_python() {
        let store = Store::memory();
        assert_eq!(config(&store).unwrap(), LogConfig::default());
        let bad = |body: &str| {
            set_config(&store, &Json::parse(body).unwrap())
                .map(|_| String::new())
                .unwrap_or_else(|e| format!("{e:?}"))
        };
        assert!(bad(r#"{"level":"TRACE"}"#)
            .contains("level must be one of: DEBUG, INFO, WARNING, ERROR"));
        assert!(bad(r#"{"max_mb":true}"#).contains("max_mb must be an integer"));
        assert!(bad(r#"{"max_mb":"x"}"#).contains("max_mb must be an integer"));
        assert!(bad(r#"{"backups":101}"#).contains("backups must be between 0 and 100"));
        // Nothing was stored by the rejected calls.
        assert_eq!(config(&store).unwrap(), LogConfig::default());
        let ok = set_config(
            &store,
            &Json::parse(r#"{"level":"debug","max_mb":"3","slow_ms":250.9}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(
            ok.dump(),
            r#"{"level":"DEBUG","max_mb":3,"backups":5,"retention_days":14,"slow_ms":250}"#
        );
    }

    #[test]
    fn sink_rotates_and_prunes_by_count() {
        let dir = std::env::temp_dir().join(format!("s4h-logs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let settings = LogConfig {
            max_mb: 1,
            backups: 2,
            ..LogConfig::default()
        };
        let mut sink = Sink::new(dir.join("web.ndjson"));
        let line = vec![b'x'; 600 * 1024];
        for _ in 0..8 {
            sink.write(&line, &settings).unwrap();
        }
        let mut names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        assert_eq!(names, ["web.ndjson", "web.ndjson.1", "web.ndjson.2"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn records_split_by_source() {
        assert_eq!(source_of("sniff4hound::sniffer"), "capture");
        assert_eq!(source_of("sniff4hound::anomaly"), "capture");
        assert_eq!(source_of("sniff4hound::api"), "web");
        assert_eq!(source_of("sniff4hound"), "web");
        assert!(timestamp().ends_with("+00:00") && timestamp().len() == 32);
    }
}
