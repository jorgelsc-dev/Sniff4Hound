//! Runtime controller, ported from the Python `RuntimeController`: the
//! focused mode, which engines run, and the sniffer's interface selection,
//! with every change pushed to the console as a `runtime_mode` event.
//!
//! The honeypot engine is not ported yet: it reports itself stopped and
//! refuses to start with `501 not_implemented`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use wsbuilder::{arr, obj, Json};

use crate::error::{invalid, ApiError};
use crate::realtime::Hub;
use crate::sniffer::Sniffer;
use crate::store::{utc_now, Store};

/// `runtime_config` key: capture was running when the service stopped.
pub const CAPTURE_RESUME_KEY: &str = "capture_resume";

pub const ENGINES: [&str; 2] = ["sniffer", "honeypot"];
const VERIFY_POLL: Duration = Duration::from_millis(50);
const HONEYPOT_NOT_PORTED: &str = "El honeypot aún no se ha migrado al runtime Rust";

pub fn normalize_mode(value: &str) -> &'static str {
    if value.trim().eq_ignore_ascii_case("honeypot") {
        "honeypot"
    } else {
        "sniffer"
    }
}

/// Python `normalize_interface_selection`: names, trimmed and deduplicated.
pub fn interface_selection(raw: Option<&Json>) -> Vec<String> {
    let items: Vec<String> = match raw {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::Array(items)) => items.iter().map(crate::error::py_str).collect(),
        Some(other) => vec![crate::error::py_str(other)],
    };
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let item = item.trim().to_string();
        if !item.is_empty() && !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

fn honeypot_snapshot() -> Json {
    obj! {
        "running" => false,
        "status" => "not_ported",
        "mode" => "honeypot",
        "errors" => obj! { "honeypot" => HONEYPOT_NOT_PORTED },
        "listeners" => arr![],
        "listener_count" => 0,
        "enabled_listener_count" => 0,
        "custom_listener_count" => 0,
        "running_listener_count" => 0,
        "packets_seen" => 0,
        "packets_total_bytes" => 0,
        "started_at" => "",
        "last_event_at" => "",
        "session_id" => 0,
        "active_threads" => 0,
        "tls_ready" => false,
    }
}

fn not_ported() -> ApiError {
    ApiError::NotImplemented(HONEYPOT_NOT_PORTED.into())
}

pub struct Runtime {
    store: Store,
    hub: Arc<Hub>,
    sniffer: Arc<Sniffer>,
    auto_start: bool,
    verify: Duration,
    mode: Mutex<&'static str>,
    interface_update: Mutex<Option<Json>>,
    lock: Mutex<()>,
    /// The stored interface selection when it could not be applied at
    /// start (an interface not up yet). Automatic starts wait for it
    /// instead of capturing on every interface.
    pending_interfaces: Mutex<Option<Vec<String>>>,
    shutting_down: AtomicBool,
    /// Bumped by every operator action on the engines or interfaces; an
    /// automatic start that began before one is cancelled.
    operator_actions: AtomicU64,
}

/// Outcome of one automatic start attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum AutoStart {
    Started,
    /// A selected interface is missing; try again later.
    Waiting(String),
    /// Nothing to start, the operator acted meanwhile, or shutting down.
    Cancelled,
}

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Runtime {
    pub fn new(
        store: Store,
        hub: Arc<Hub>,
        sniffer: Arc<Sniffer>,
        mode: &str,
        auto_start: bool,
    ) -> Runtime {
        let mode = normalize_mode(mode);
        let _ = store.set_config("runtime_mode", mode);
        let stored = read_stored_interfaces(&store);
        // A selection that names a missing interface is kept as stored and
        // left pending, never widened to "every interface".
        let pending = sniffer.set_interfaces(&stored).is_err().then_some(stored);
        let verify = std::env::var("SNIFF4HOUND_INTERFACE_VERIFY_SECONDS")
            .ok()
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite())
            .map_or(0.5, |v| v.clamp(0.0, 5.0));
        Runtime {
            store,
            hub,
            sniffer,
            auto_start,
            verify: Duration::from_secs_f64(verify),
            mode: Mutex::new(mode),
            interface_update: Mutex::new(None),
            lock: Mutex::new(()),
            pending_interfaces: Mutex::new(pending),
            shutting_down: AtomicBool::new(false),
            operator_actions: AtomicU64::new(0),
        }
    }

    pub fn sniffer(&self) -> &Arc<Sniffer> {
        &self.sniffer
    }

    pub fn auto_start(&self) -> bool {
        self.auto_start
    }

    pub fn mode(&self) -> &'static str {
        *guard(&self.mode)
    }

    /// Python `RuntimeController.snapshot()`.
    pub fn snapshot(&self) -> Json {
        let mut sniffer = self.sniffer.snapshot();
        if let Some(update) = guard(&self.interface_update).clone() {
            sniffer.set("interface_update", update);
        }
        let honeypot = honeypot_snapshot();
        let mode = self.mode();
        let mut running = Json::array();
        let mut count = 0;
        if sniffer.get("running").is_some_and(Json::truthy) {
            running.push("sniffer");
            count += 1;
        }
        let pending = guard(&self.pending_interfaces).clone();
        obj! {
            "mode" => mode,
            "supported_modes" => arr!["sniffer", "honeypot"],
            "auto_start" => self.auto_start,
            "pending_interfaces" => pending.map_or(Json::Null, |names| {
                Json::Array(names.into_iter().map(Json::from).collect())
            }),
            "active" => if mode == "honeypot" { honeypot.clone() } else { sniffer.clone() },
            "sniffer" => sniffer,
            "honeypot" => honeypot,
            "running_engines" => running,
            "concurrent" => count > 1,
        }
    }

    fn broadcast(&self, snapshot: &Json) {
        self.hub.broadcast(&obj! {
            "type" => "runtime_mode",
            "runtime" => snapshot.clone(),
            "generated_at" => utc_now(),
        });
    }

    fn finish(&self) -> Json {
        let snapshot = self.snapshot();
        self.broadcast(&snapshot);
        snapshot
    }

    fn start_engine(&self, name: &str) -> Result<(), ApiError> {
        if name == "honeypot" {
            return Err(not_ported());
        }
        if self.shutting_down.load(Ordering::SeqCst) {
            return Ok(());
        }
        // Fail closed: a stored selection that cannot be applied is never
        // read as "every interface".
        self.apply_pending().map_err(|missing| {
            invalid(format!(
                "Interfaz elegida no disponible ({missing}); elige las interfaces antes de iniciar"
            ))
        })?;
        self.sniffer.start();
        self.remember_capture(true);
        Ok(())
    }

    fn stop_engine(&self, name: &str) {
        if name == "sniffer" {
            self.sniffer.stop();
            self.remember_capture(false);
        }
    }

    /// Records whether the operator wants capture on, so a service restart
    /// (`apt upgrade`, reboot) resumes it. `shutdown` leaves it untouched.
    fn remember_capture(&self, on: bool) {
        let _ = self
            .store
            .set_config(CAPTURE_RESUME_KEY, if on { "1" } else { "0" });
    }

    /// Applies the stored selection that was missing at start (caller holds
    /// `self.lock`). `Err` names what is still missing; nothing is widened.
    fn apply_pending(&self) -> Result<(), String> {
        let mut pending = guard(&self.pending_interfaces);
        let Some(names) = pending.as_ref() else {
            return Ok(());
        };
        self.sniffer.set_interfaces(names)?;
        *pending = None;
        Ok(())
    }

    fn operator_acted(&self) {
        self.operator_actions.fetch_add(1, Ordering::SeqCst);
    }

    /// Token for [`Runtime::try_auto_start`]: taken before the first
    /// attempt, it goes stale as soon as the operator acts.
    pub fn operator_generation(&self) -> u64 {
        self.operator_actions.load(Ordering::SeqCst)
    }

    /// One automatic start (`SNIFF4HOUND_CAPTURE_AUTO_START`, or resuming
    /// the capture the operator left on). The checks, the interface restore
    /// and the start happen under one lock, so a stop, a new selection or a
    /// shutdown in between always wins.
    pub fn try_auto_start(&self, generation: u64) -> AutoStart {
        let _g = guard(&self.lock);
        if self.shutting_down.load(Ordering::SeqCst) || self.operator_generation() != generation {
            return AutoStart::Cancelled;
        }
        let engines = if self.auto_start {
            vec![self.mode()]
        } else if self.resume_requested() {
            vec!["sniffer"]
        } else {
            return AutoStart::Cancelled;
        };
        if let Err(missing) = self.apply_pending() {
            return AutoStart::Waiting(missing);
        }
        if !self.auto_start {
            eprintln!("[sniff4hound] reanudando la captura que estaba activa");
        }
        for name in engines {
            if let Err(err) = self.start_engine(name) {
                eprintln!("[sniff4hound] arranque automático: {err:?}");
            }
        }
        self.finish();
        AutoStart::Started
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Whether capture was on when the service last stopped.
    pub fn resume_requested(&self) -> bool {
        self.store
            .config(CAPTURE_RESUME_KEY, "")
            .map(|v| v.trim() == "1")
            .unwrap_or(false)
    }

    /// Which engines a start/stop names: none means the focused mode.
    pub fn resolve_engines(&self, engine: Option<&Json>) -> Vec<&'static str> {
        match engine {
            None | Some(Json::Null) => vec![self.mode()],
            Some(Json::Str(s)) if s.trim().is_empty() => vec![self.mode()],
            Some(Json::Str(s))
                if ["all", "both", "*"].contains(&s.trim().to_lowercase().as_str()) =>
            {
                ENGINES.to_vec()
            }
            Some(Json::Array(items)) => {
                let mut out = Vec::new();
                for item in items {
                    let name = normalize_mode(&crate::error::py_str(item));
                    if !out.contains(&name) {
                        out.push(name);
                    }
                }
                out
            }
            Some(other) => vec![normalize_mode(&crate::error::py_str(other))],
        }
    }

    pub fn start(&self, engine: Option<&Json>) -> Result<Json, ApiError> {
        let _g = guard(&self.lock);
        self.operator_acted();
        for name in self.resolve_engines(engine) {
            self.start_engine(name)?;
        }
        Ok(self.finish())
    }

    pub fn stop(&self, engine: Option<&Json>) -> Json {
        let _g = guard(&self.lock);
        self.operator_acted();
        for name in self.resolve_engines(engine) {
            self.stop_engine(name);
        }
        self.finish()
    }

    /// Brings the running set to exactly `wanted` (engine → should run).
    pub fn set_engines(&self, wanted: &[(&'static str, bool)]) -> Result<Json, ApiError> {
        let _g = guard(&self.lock);
        self.operator_acted();
        for (name, should_run) in wanted {
            let running = *name == "sniffer" && self.sniffer.is_running();
            if *should_run && !running {
                self.start_engine(name)?;
            } else if !*should_run && running {
                self.stop_engine(name);
            }
        }
        Ok(self.finish())
    }

    pub fn set_mode(&self, mode: &str) -> Result<Json, ApiError> {
        let _g = guard(&self.lock);
        self.operator_acted();
        let mode = normalize_mode(mode);
        *guard(&self.mode) = mode;
        let _ = self.store.set_config("runtime_mode", mode);
        if self.auto_start && !(mode == "sniffer" && self.sniffer.is_running()) {
            self.start_engine(mode)?;
        }
        Ok(self.finish())
    }

    /// Why the sniffer is not capturing, or `None`.
    fn sniffer_failure(snapshot: &Json) -> Option<String> {
        let errors = snapshot
            .get("startup_errors")
            .filter(|e| matches!(e, Json::Object(o) if !o.is_empty()));
        if let Some(Json::Object(errors)) = errors {
            let mut parts: Vec<String> = errors
                .iter()
                .map(|(k, v)| format!("{k}: {}", crate::error::py_str(v)))
                .collect();
            parts.sort();
            return Some(parts.join("; "));
        }
        if !snapshot.get("running").is_some_and(Json::truthy) {
            return Some("sniffer is not running".into());
        }
        if snapshot
            .get("active_threads")
            .and_then(Json::as_i64)
            .unwrap_or(1)
            < 1
        {
            return Some("sniffer has no live capture worker".into());
        }
        match snapshot.get("capture_state").and_then(Json::as_str) {
            Some(state) if state != "running" => Some(format!("sniffer capture is {state}")),
            _ => None,
        }
    }

    /// Restarts the sniffer and watches it for a short window.
    fn restart_verified(&self) -> Result<(), String> {
        self.sniffer.restart();
        let deadline = Instant::now() + self.verify;
        loop {
            let snapshot = self.sniffer.snapshot();
            if let Some(failure) = Self::sniffer_failure(&snapshot) {
                return Err(format!("sniffer interface restart failed: {failure}"));
            }
            if Instant::now() >= deadline {
                let names = |key: &str| {
                    let mut v: Vec<String> = snapshot
                        .get(key)
                        .and_then(Json::as_array)
                        .map(|a| a.iter().map(crate::error::py_str).collect())
                        .unwrap_or_default();
                    v.sort();
                    v
                };
                let ready = names("ready_interfaces");
                if ready.is_empty() || ready != names("interfaces") {
                    return Err(
                        "sniffer interface startup did not finish before the deadline".into(),
                    );
                }
                return Ok(());
            }
            std::thread::sleep(VERIFY_POLL.min(deadline.saturating_duration_since(Instant::now())));
        }
    }

    /// Python `set_sniffer_interfaces`: saved, and applied (with rollback)
    /// when the sniffer is running.
    pub fn set_sniffer_interfaces(&self, raw: Option<&Json>) -> Result<Json, ApiError> {
        let _g = guard(&self.lock);
        self.operator_acted();
        let selected = interface_selection(raw);
        let previous = self.sniffer.selected_interfaces();
        let was_running = self.sniffer.is_running();
        self.sniffer.set_interfaces(&selected).map_err(invalid)?;
        // The operator chose again: the stored selection no longer waits.
        *guard(&self.pending_interfaces) = None;
        let changed = selected != previous;
        let list = |v: &[String]| Json::Array(v.iter().map(|s| Json::from(s.as_str())).collect());
        if was_running && changed {
            if let Err(error) = self.restart_verified() {
                let mut update = obj! {
                    "status" => "rolled_back",
                    "requested_interfaces" => list(&selected),
                    "previous_interfaces" => list(&previous),
                    "restored_interfaces" => arr![],
                    "error" => error.as_str(),
                    "rollback_error" => "",
                };
                let rollback = self.sniffer.set_interfaces(&previous).and_then(|_| {
                    update.set("restored_interfaces", list(&previous));
                    self.restart_verified()
                });
                if let Err(rollback_error) = rollback {
                    update.set("status", "rollback_failed");
                    update.set("rollback_error", rollback_error);
                }
                *guard(&self.interface_update) = Some(update);
                self.finish();
                return Err(invalid(error));
            }
        }
        let _ = self
            .store
            .set_config("sniffer_interfaces", &list(&selected).dump());
        let single = if selected.len() == 1 {
            selected[0].as_str()
        } else {
            ""
        };
        let _ = self.store.set_config("sniffer_interface", single);
        let mut update = guard(&self.interface_update);
        if changed || update.is_none() {
            *update = Some(obj! {
                "status" => if was_running { "applied" } else { "saved" },
                "requested_interfaces" => list(&selected),
                "error" => "",
            });
        }
        drop(update);
        Ok(self.finish())
    }

    pub fn reset_pipeline(&self) -> Json {
        self.sniffer.reset_pipeline_counters()
    }

    /// Stops every engine (server shutdown). The operator's choice
    /// (`capture_resume`) is kept for the next start.
    pub fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let _g = guard(&self.lock);
        self.sniffer.stop();
    }
}

fn read_stored_interfaces(store: &Store) -> Vec<String> {
    let stored = store.config("sniffer_interfaces", "").unwrap_or_default();
    let stored = stored.trim();
    if !stored.is_empty() {
        let parsed = Json::parse(stored).unwrap_or_else(|_| {
            Json::Array(stored.split(',').map(|s| Json::from(s.trim())).collect())
        });
        let names = interface_selection(Some(&parsed));
        if !names.is_empty() || stored == "[]" {
            return names;
        }
    }
    let legacy = store.config("sniffer_interface", "").unwrap_or_default();
    interface_selection(Some(&Json::from(legacy.trim())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sniffer::SnifferOptions;

    fn runtime(store: &Store) -> Runtime {
        let mut options = SnifferOptions::from_env(45678);
        options.allowed_interfaces = vec!["lo".into(), "eth9".into()];
        let hub = Arc::new(Hub::new());
        let sniffer = Arc::new(Sniffer::new(store.clone(), Arc::clone(&hub), options));
        Runtime::new(store.clone(), hub, sniffer, "sniffer", false)
    }

    #[test]
    fn snapshot_shape_and_interfaces() {
        let store = Store::memory();
        let rt = runtime(&store);
        let snap = rt.snapshot();
        assert_eq!(snap.get("mode").and_then(Json::as_str), Some("sniffer"));
        assert_eq!(snap.get("concurrent"), Some(&Json::Bool(false)));
        assert_eq!(
            snap.get("running_engines")
                .and_then(Json::as_array)
                .map(Vec::len),
            Some(0)
        );
        let snap = rt
            .set_sniffer_interfaces(Some(&arr!["lo", "lo", " "]))
            .unwrap();
        let sniffer = snap.get("sniffer").unwrap();
        assert_eq!(
            sniffer.get("selected_interface").and_then(Json::as_str),
            Some("lo")
        );
        assert_eq!(
            sniffer
                .get("interface_update")
                .and_then(|u| u.get("status"))
                .and_then(Json::as_str),
            Some("saved")
        );
        assert_eq!(store.config("sniffer_interfaces", "").unwrap(), "[\"lo\"]");
        assert!(rt
            .set_sniffer_interfaces(Some(&Json::from("nope0")))
            .is_err());
        // A fresh runtime reads the stored selection back.
        let again = runtime(&store);
        assert_eq!(again.sniffer.selected_interfaces(), vec!["lo".to_string()]);
    }

    #[test]
    fn capture_choice_survives_shutdown() {
        let store = Store::memory();
        let rt = runtime(&store);
        assert!(!rt.resume_requested());
        rt.start(None).unwrap();
        assert!(rt.resume_requested());
        rt.shutdown();
        assert!(rt.resume_requested(), "a restart resumes capture");
        rt.stop(None);
        assert!(!rt.resume_requested());
        assert_eq!(store.config(CAPTURE_RESUME_KEY, "").unwrap(), "0");
    }

    #[test]
    fn missing_interface_is_never_widened() {
        let store = Store::memory();
        store
            .set_config("sniffer_interfaces", "[\"wlan7\"]")
            .unwrap();
        store.set_config(CAPTURE_RESUME_KEY, "1").unwrap();
        let rt = runtime(&store);
        // Not applied, not replaced by [] in the store, and shown as pending.
        assert!(rt.sniffer().selected_interfaces().is_empty());
        assert_eq!(
            store.config("sniffer_interfaces", "").unwrap(),
            "[\"wlan7\"]"
        );
        let pending = rt.snapshot().get("pending_interfaces").cloned();
        assert_eq!(pending, Some(Json::Array(vec![Json::from("wlan7")])));
        // The automatic start waits; a manual start fails closed.
        let generation = rt.operator_generation();
        assert!(
            matches!(rt.try_auto_start(generation), AutoStart::Waiting(m) if m.contains("wlan7"))
        );
        assert!(rt.start(None).is_err());
        assert!(!rt.sniffer().is_running());
        // That manual start was an operator action: the old attempt is void.
        assert_eq!(rt.try_auto_start(generation), AutoStart::Cancelled);
        // An explicit choice clears the wait.
        rt.set_sniffer_interfaces(Some(&Json::from("lo"))).unwrap();
        assert_eq!(rt.snapshot().get("pending_interfaces"), Some(&Json::Null));
        // A stop during the wait cancels the resume, and shutdown blocks all.
        let generation = rt.operator_generation();
        rt.stop(None);
        assert_eq!(rt.try_auto_start(generation), AutoStart::Cancelled);
        rt.shutdown();
        assert_eq!(
            rt.try_auto_start(rt.operator_generation()),
            AutoStart::Cancelled
        );
        rt.start(None).unwrap();
        assert!(!rt.sniffer().is_running());
    }

    #[test]
    fn honeypot_is_refused() {
        let store = Store::memory();
        let rt = runtime(&store);
        assert_eq!(rt.start(Some(&Json::from("honeypot"))), Err(not_ported()));
        assert!(rt.set_mode("honeypot").is_ok());
        assert_eq!(rt.mode(), "honeypot");
        assert_eq!(store.config("runtime_mode", "").unwrap(), "honeypot");
        assert_eq!(
            rt.resolve_engines(Some(&Json::from("all"))),
            vec!["sniffer", "honeypot"]
        );
        assert_eq!(
            interface_selection(Some(&Json::from("eth0"))),
            vec!["eth0".to_string()]
        );
    }
}
