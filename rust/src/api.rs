//! HTTP routes. Each one ported from the retired Python `app.py` keeps its
//! response shape; `/api/*` paths not ported yet answer `501` (after auth)
//! so the console shows a clear error instead of a silent 404.

use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use wsbuilder::sqlite::DbError;
use wsbuilder::{arr, obj, App, Json, Request, Response};

use crate::auth::{self, request_token, Auth, Decision};
use crate::error::{
    coerce_bool, error_response, invalid, read_json_body, required_bool, text_field, ApiResult,
};
use crate::history::{self, HistoryFilter};
use crate::listings::{self, Filter};
use crate::lists::{self, ListKind};
use crate::realtime::{self, Hub, Session};
use crate::runtime::{Runtime, ENGINES};
use crate::store::{self, utc_now, Store, DETECTION_IP_SCOPES};
use crate::web::{secure, WebRoot};
use crate::{alerts, export, feeds, logs, monitors, retention, settings};

/// Package version: the Debian version when built by packaging/deb/build.sh.
pub const VERSION: &str = match option_env!("SNIFF4HOUND_BUILD_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
pub const PUBLIC_CA_PATH: &str = "/publicca";

/// Routes served by this runtime, in the format of the Python `ENDPOINTS`.
pub const PORTED_ENDPOINTS: &[(&str, &str, &str)] = &[
    (
        "GET",
        PUBLIC_CA_PATH,
        "Public runtime CA certificate for desktop TLS bootstrap.",
    ),
    (
        "GET",
        "/api/auth/session",
        "Whether a security code is required and whether the sent one is valid.",
    ),
    ("GET", "/api/health", "Liveness probe (no auth)."),
    ("GET", "/api/hello", "Runtime greeting and version."),
    ("POST", "/api/echo", "Echo the request body."),
    (
        "GET",
        "/api/endpoints/",
        "Endpoints served by this runtime.",
    ),
    (
        "GET",
        "/api/migration/status",
        "Rust migration progress: ported routes.",
    ),
    (
        "GET/POST",
        "/api/settings/location",
        "Declared sensor location, used to plot private/loopback hosts.",
    ),
    (
        "GET/POST",
        "/api/detection/scopes",
        "IP scopes muted for detection (loopback, private, public).",
    ),
    (
        "GET/POST/DELETE",
        "/api/blacklist/",
        "Blacklist entries (mirrored into monitors as critical rules).",
    ),
    (
        "POST",
        "/api/blacklist/toggle",
        "Enable or disable a blacklist entry.",
    ),
    ("GET/POST/DELETE", "/api/whitelist/", "Whitelist entries."),
    (
        "POST",
        "/api/whitelist/toggle",
        "Enable or disable a whitelist entry.",
    ),
    (
        "POST",
        "/api/whitelist/ip",
        "Whitelist one IP and purge its captured data (confirm required).",
    ),
    (
        "GET",
        "/api/history/dns/",
        "DNS history: one row per (domain, record type, answer), with its base domain.",
    ),
    (
        "GET",
        "/api/history/arp/",
        "ARP history: one row per IP-to-MAC binding, with its IEEE manufacturer.",
    ),
    (
        "GET",
        "/api/history/arp/devices/",
        "ARP devices: one row per MAC with every IP it has claimed.",
    ),
    (
        "GET",
        "/api/history/arp/events/",
        "ARP changes: new_device, mac_new_ip, ip_mac_changed, mac_mismatch.",
    ),
    (
        "GET/POST",
        "/api/history/config",
        "DNS/ARP history settings and row counts.",
    ),
    (
        "GET",
        "/api/data/storage",
        "Database size and reclaimable space.",
    ),
    (
        "GET/POST",
        "/api/data/retention",
        "Effective retention policy; POST overrides any part (null resets).",
    ),
    (
        "POST",
        "/api/data/clear/",
        "Clear captured data: scope monitors, honeypot, all or everything.",
    ),
    (
        "POST",
        "/api/data/compact/",
        "Rewrite the database, reclaiming every free page.",
    ),
    (
        "POST",
        "/api/history/clear",
        "Delete the DNS/ARP history (confirm required).",
    ),
    (
        "GET/POST",
        "/api/limits",
        "CPU, RAM and storage limits of capture, and their live state.",
    ),
    ("POST", "/api/limits/reset", "Zero the limit trip counters."),
    (
        "GET/POST",
        "/api/pipeline/config",
        "Packet cache limit, processing jobs and persist mode.",
    ),
    (
        "GET/POST",
        "/api/detection/exclusions",
        "Exclusion filter (IP type, CIDR, protocol, port) that mutes detection.",
    ),
    (
        "GET/POST",
        "/api/runtime/",
        "Runtime mode and engine state; POST starts/stops engines or sets interfaces.",
    ),
    (
        "POST",
        "/api/pipeline/reset",
        "Zero the packet cache and processing job counters.",
    ),
    (
        "POST",
        "/api/ws/ticket",
        "Single-use ticket (15 s, bound to the client) to open the realtime stream.",
    ),
    (
        "GET",
        "/realtime/stream",
        "Server-sent events: packets, stats and runtime changes; ?feed=<name> streams one data feed.",
    ),
    (
        "GET",
        "/ports/",
        "Captured packets as port rows (?proto, mode, interface, search, since, limit, offset).",
    ),
    (
        "GET",
        "/banners/",
        "Captured application payloads (banners) with their packet context.",
    ),
    ("GET", "/tags/", "Tags harvested from captured packets."),
    ("GET", "/targets/", "Capture sessions."),
    ("GET", "/api/domains/", "Observed domain names."),
    ("GET", "/api/paths/", "Observed HTTP request paths."),
    (
        "GET",
        "/api/intel/ips/",
        "Observed addresses by scope; X-Scope-Counts carries the breakdown.",
    ),
    (
        "GET",
        "/api/protocols/snapshot/",
        "One protocol slice: totals, per-protocol facets, timeline and rows.",
    ),
    (
        "POST",
        "/api/realtime/command",
        "Client action for a realtime session; the answer arrives on its stream.",
    ),
    (
        "GET/POST/PUT/DELETE",
        "/api/monitors/",
        "Detection monitors: ?id= one, else a page (q, enabled, limit, offset, metadata=1); writes custom ones.",
    ),
    (
        "GET",
        "/api/monitors/stats",
        "Monitor catalog counts only: total, enabled, builtin and custom. Cached for five seconds.",
    ),
    (
        "GET",
        "/api/monitors/traffic/",
        "Summary counts plus monitors that have matched traffic.",
    ),
    (
        "POST",
        "/api/monitors/toggle",
        "Enable/disable any monitor, including builtins, without editing or deleting it.",
    ),
    (
        "GET/POST",
        "/api/monitors/config",
        "Monitor filter: persist only detections, minimum severity, generated info/low signals.",
    ),
    (
        "GET",
        "/api/monitors/packets/",
        "Packets that matched a given monitor (?monitor_id, search, since, limit, offset).",
    ),
    (
        "GET",
        "/api/alerts/recent",
        "Lean recent monitor-hit feed (5-tuple, severity, monitor_id, detail; no packet bodies).",
    ),
    (
        "GET/POST/PUT/DELETE",
        "/api/catalog/banner-rules/",
        "Rulesets: list, create, update or delete custom ones.",
    ),
    (
        "GET",
        "/api/export/",
        "Available IOC export datasets, formats and column sets.",
    ),
    (
        "GET",
        "/api/export/alerts",
        "Monitor hits as indicators (rule, severity, 5-tuple, first/last seen). ?format=csv|json",
    ),
    (
        "GET",
        "/api/export/endpoints",
        "Observed IPs with hit counts, worst severity and the rules that flagged them. ?format=csv|json",
    ),
    (
        "GET",
        "/api/export/flows",
        "Conversations (5-tuple) with packet/byte counts and observed banners. ?format=csv|json",
    ),
    (
        "GET",
        "/api/export/domains",
        "Domains seen in DNS/TLS-SNI/HTTP traffic, with address and port. ?format=csv|json",
    ),
    (
        "GET/POST",
        "/api/logs/config",
        "Log level, rotation size and backups, retention days and slow-statement threshold.",
    ),
    (
        "GET",
        "/api/logs/tail",
        "Last records of the web or capture log. ?source=web|capture&lines=200&level=WARNING.",
    ),
];

pub struct State {
    pub auth: Auth,
    pub store: Store,
    pub honeypot_events: std::path::PathBuf,
    pub ca_pem: String,
    pub web: Option<WebRoot>,
    pub runtime: Arc<Runtime>,
    pub hub: Arc<Hub>,
    /// The finished app, so a realtime `get` can run an API route.
    pub app: OnceLock<Weak<App>>,
}

fn guarded<F>(
    state: &Arc<State>,
    handler: F,
) -> impl Fn(&Request) -> Response + Send + Sync + 'static
where
    F: Fn(&State, &Request) -> Response + Send + Sync + 'static,
{
    let state = Arc::clone(state);
    move |request: &Request| {
        let response = match state.auth.guard(request) {
            Some(denied) => denied,
            None => match auth::guard_origin(request) {
                Some(denied) => denied,
                None => handler(&state, request),
            },
        };
        secure(response.header("Cache-Control", "no-store"))
    }
}

fn public<F>(
    state: &Arc<State>,
    handler: F,
) -> impl Fn(&Request) -> Response + Send + Sync + 'static
where
    F: Fn(&State, &Request) -> Response + Send + Sync + 'static,
{
    let state = Arc::clone(state);
    move |request: &Request| secure(handler(&state, request).header("Cache-Control", "no-store"))
}

/// Authenticated JSON route: `Err` becomes the Python error contract.
fn json_route<F>(
    state: &Arc<State>,
    handler: F,
) -> impl Fn(&Request) -> Response + Send + Sync + 'static
where
    F: Fn(&State, &Request) -> ApiResult + Send + Sync + 'static,
{
    guarded(state, move |s, r| match handler(s, r) {
        Ok(body) => Response::json(&body),
        Err(err) => err.into_response(),
    })
}

fn is_post(request: &Request) -> bool {
    request.method.eq_ignore_ascii_case("POST")
}

fn list_collection(kind: ListKind) -> impl Fn(&State, &Request) -> ApiResult + Send + Sync {
    move |s, r| {
        if r.method.eq_ignore_ascii_case("GET") {
            let category = r.query_param("category").unwrap_or("");
            return lists::list(&s.store, kind, category);
        }
        let payload = read_json_body(r)?;
        if is_post(r) {
            return lists::create(
                &s.store,
                kind,
                &text_field(&payload, "category"),
                &text_field(&payload, "match_type"),
                &text_field(&payload, "value"),
                &text_field(&payload, "label"),
            );
        }
        let id = text_field(&payload, "id");
        let id = id.trim();
        if id.is_empty() {
            return Err(invalid("id is required"));
        }
        lists::delete(&s.store, kind, id)?;
        Ok(obj! { "status" => "ok" })
    }
}

fn list_toggle(kind: ListKind) -> impl Fn(&State, &Request) -> ApiResult + Send + Sync {
    move |s, r| {
        let payload = read_json_body(r)?;
        let id = text_field(&payload, "id");
        let id = id.trim();
        if id.is_empty() {
            return Err(invalid("id is required"));
        }
        let enabled = required_bool(&payload, "enabled")?;
        lists::set_enabled(&s.store, kind, id, enabled)
    }
}

fn scopes_json(scopes: Vec<String>) -> Json {
    let mut available = arr![];
    for scope in DETECTION_IP_SCOPES {
        available.push(*scope);
    }
    obj! { "available_scopes" => available, "exclude_scopes" => scopes }
}

fn register_store_routes(app: &mut App, state: &Arc<State>) {
    app.api_methods(
        "/api/settings/location",
        &["GET", "POST"],
        json_route(state, |s, r| {
            if !is_post(r) {
                return store::declared_location(&s.store);
            }
            store::set_declared_location(&s.store, &read_json_body(r)?)
        }),
    );
    app.api_methods(
        "/api/detection/scopes",
        &["GET", "POST"],
        json_route(state, |s, r| {
            if !is_post(r) {
                return Ok(scopes_json(store::detection_exclude_scopes(&s.store)?));
            }
            let payload = read_json_body(r)?;
            let Some(scopes) = payload.get("exclude_scopes") else {
                return Err(invalid("exclude_scopes is required"));
            };
            Ok(scopes_json(store::set_detection_exclude_scopes(
                &s.store, scopes,
            )?))
        }),
    );
    for (kind, base) in [
        (ListKind::Blacklist, "/api/blacklist"),
        (ListKind::Whitelist, "/api/whitelist"),
    ] {
        app.api_methods(
            &format!("{base}/"),
            &["GET", "POST", "DELETE"],
            json_route(state, list_collection(kind)),
        );
        app.api_methods(
            &format!("{base}/toggle"),
            &["POST"],
            json_route(state, list_toggle(kind)),
        );
    }
    app.api_methods(
        "/api/whitelist/ip",
        &["POST"],
        json_route(state, |s, r| {
            let payload = read_json_body(r)?;
            let ip = text_field(&payload, "ip");
            let ip = ip.trim();
            if ip.is_empty() {
                return Err(invalid("ip is required"));
            }
            let confirmed = payload.get("confirm").is_some_and(Json::truthy)
                || r.query_param("confirm") == Some("1");
            if !confirmed {
                return Ok(obj! {
                    "status" => "confirm_required",
                    "ip" => ip,
                    "packets" => lists::count_ip_packets(&s.store, ip)?,
                });
            }
            let entry = lists::create(&s.store, ListKind::Whitelist, "ip", "exact", ip, "")?;
            let purged = lists::purge_ip_data(&s.store, ip)?;
            Ok(obj! { "status" => "ok", "entry" => entry, "purged" => purged })
        }),
    );
    app.api_methods(
        "/api/history/config",
        &["GET", "POST"],
        json_route(state, |s, r| {
            if is_post(r) {
                store::set_history_config(&s.store, &read_json_body(r)?)?;
            }
            Ok(obj! {
                "config" => store::history_config(&s.store)?,
                "totals" => store::history_totals(&s.store)?,
            })
        }),
    );
    app.api(
        "/api/data/storage",
        json_route(state, |s, _r| Ok(s.store.storage_stats())),
    );
    register_lifecycle_routes(app, state);
    register_settings_routes(app, state);
    register_runtime_routes(app, state);
}

fn register_lifecycle_routes(app: &mut App, state: &Arc<State>) {
    app.api_methods(
        "/api/data/retention",
        &["GET", "POST"],
        json_route(state, |s, r| {
            if is_post(r) {
                return retention::set_retention_config(&s.store, &read_json_body(r)?);
            }
            retention::retention_config(&s.store)
        }),
    );
    app.api_methods(
        "/api/data/clear/",
        &["POST"],
        json_route(state, |s, r| {
            let payload = read_json_body(r)?;
            let scope = match text_field(&payload, "scope").trim().to_lowercase() {
                empty if empty.is_empty() => "all".to_string(),
                scope => scope,
            };
            if scope == "everything" {
                let progress = |status: Json| {
                    let mut event = obj! { "type" => "data_clear_progress" };
                    if let Json::Object(fields) = status {
                        for (k, v) in fields {
                            event.set(&k, v);
                        }
                    }
                    event.set("generated_at", utc_now());
                    s.hub.broadcast(&event);
                };
                let mut result = retention::purge_capture_data_with(&s.store, &progress)?;
                result.set(
                    "honeypot_events",
                    retention::clear_honeypot_events(&s.honeypot_events),
                );
                return Ok(result);
            }
            // The console calls the sniffer half "monitors".
            let scope = if scope == "monitors" {
                "sniffer".to_string()
            } else {
                scope
            };
            if !["all", "honeypot", "sniffer"].contains(&scope.as_str()) {
                return Err(invalid(
                    "scope must be 'monitors', 'honeypot', 'all', or 'everything'",
                ));
            }
            let mut result = retention::clear_detections(&s.store, &scope)?;
            if scope != "sniffer" {
                result.set(
                    "honeypot_events",
                    retention::clear_honeypot_events(&s.honeypot_events),
                );
            }
            Ok(result)
        }),
    );
    app.api_methods(
        "/api/data/compact/",
        &["POST"],
        json_route(state, |s, _r| Ok(retention::compact_database(&s.store))),
    );
    app.api_methods(
        "/api/history/clear",
        &["POST"],
        json_route(state, |s, r| {
            let payload = read_json_body(r)?;
            let scope = match payload.get("scope") {
                None => "all".to_string(),
                Some(Json::Str(scope)) => scope.trim().to_lowercase(),
                Some(_) => String::new(),
            };
            if !["dns", "arp", "all"].contains(&scope.as_str()) {
                return Err(invalid("scope must be dns, arp or all"));
            }
            let confirm = match payload.get("confirm") {
                None => false,
                Some(Json::Bool(b)) => *b,
                Some(_) => return Err(invalid("confirm must be a boolean")),
            };
            if !confirm {
                let totals = store::history_totals(&s.store)?;
                let n = |k: &str| totals.get(k).and_then(Json::as_i64).unwrap_or(0);
                let rows = match scope.as_str() {
                    "dns" => n("dns_history"),
                    "arp" => n("arp_bindings") + n("arp_events"),
                    _ => n("dns_history") + n("arp_bindings") + n("arp_events"),
                };
                return Ok(obj! { "status" => "confirm_required", "scope" => scope.as_str(), "rows" => rows });
            }
            let deleted = retention::clear_history(&s.store, &scope)?;
            Ok(obj! { "status" => "ok", "scope" => scope.as_str(), "deleted" => deleted })
        }),
    );
}

fn register_settings_routes(app: &mut App, state: &Arc<State>) {
    app.api_methods(
        "/api/limits",
        &["GET", "POST"],
        json_route(state, |s, r| {
            if is_post(r) {
                settings::set_limit_config(&s.store, &read_json_body(r)?)?;
            }
            settings::limits_response(&s.store)
        }),
    );
    app.api_methods(
        "/api/limits/reset",
        &["POST"],
        json_route(state, |s, _r| settings::reset_limit_counters(&s.store)),
    );
    app.api_methods(
        "/api/pipeline/config",
        &["GET", "POST"],
        json_route(state, |s, r| {
            if is_post(r) {
                return settings::set_pipeline_config(&s.store, &read_json_body(r)?);
            }
            settings::pipeline_config(&s.store)
        }),
    );
    app.api_methods(
        "/api/detection/exclusions",
        &["GET", "POST"],
        json_route(state, |s, r| {
            let filters = if is_post(r) {
                let payload = read_json_body(r)?;
                settings::set_exclusion_filters(&s.store, payload.get("exclusion_filters"))?
            } else {
                settings::exclusion_filters(&s.store)?
            };
            Ok(obj! { "exclusion_filters" => filters })
        }),
    );
}

fn runtime_post(s: &State, payload: &Json) -> ApiResult {
    let runtime = &s.runtime;
    let field = |keys: &[&str]| keys.iter().find_map(|k| payload.get(k));
    let mode = text_field(payload, "mode");
    let mode = if mode.trim().is_empty() {
        text_field(payload, "runtime")
    } else {
        mode
    };
    let mode = mode.trim().to_lowercase();
    if !mode.is_empty() && !ENGINES.contains(&mode.as_str()) {
        return Err(invalid(format!("Unsupported mode: {mode}")));
    }
    let action = text_field(payload, "action").trim().to_lowercase();
    let mut engine = field(&["engine", "engines"]).cloned();
    if let Some(Json::Str(name)) = &engine {
        if !["", "sniffer", "honeypot", "all", "both"]
            .contains(&name.trim().to_lowercase().as_str())
        {
            return Err(invalid(format!("Unsupported engine: {name}")));
        }
    }
    let mut snapshot = None;
    if let Some(interfaces) = field(&[
        "interfaces",
        "sniffer_interfaces",
        "interface",
        "sniffer_interface",
    ]) {
        snapshot = Some(runtime.set_sniffer_interfaces(Some(interfaces))?);
    }
    match &engine {
        Some(Json::Object(selection)) => {
            let mut wanted = Vec::new();
            for name in ENGINES {
                if let Some((_, value)) = selection.iter().find(|(k, _)| k == name) {
                    wanted.push((name, coerce_bool(value, &format!("engines.{name}"))?));
                }
            }
            snapshot = Some(runtime.set_engines(&wanted)?);
            engine = None;
        }
        Some(Json::Array(items)) if action.is_empty() => {
            let names = runtime.resolve_engines(Some(&Json::Array(items.clone())));
            let wanted: Vec<_> = ENGINES.iter().map(|n| (*n, names.contains(n))).collect();
            snapshot = Some(runtime.set_engines(&wanted)?);
            engine = None;
        }
        _ => {}
    }
    let engine = engine.filter(|e| e.truthy());
    if action == "start" {
        if !mode.is_empty() {
            runtime.set_mode(&mode)?;
        }
        let target = engine
            .clone()
            .or_else(|| (!mode.is_empty()).then(|| Json::from(mode.as_str())));
        snapshot = Some(runtime.start(target.as_ref())?);
    } else if action == "stop" {
        let target = engine
            .clone()
            .or_else(|| (!mode.is_empty()).then(|| Json::from(mode.as_str())));
        snapshot = Some(runtime.stop(target.as_ref()));
    }
    if !mode.is_empty() && action.is_empty() {
        snapshot = Some(runtime.set_mode(&mode)?);
    }
    snapshot.ok_or_else(|| invalid("mode, engine or interface is required"))
}

fn client_session(s: &State, r: &Request) -> Option<Arc<Session>> {
    let id = r
        .query_param("session")
        .map(str::to_string)
        .or_else(|| r.header("x-realtime-session").map(str::to_string))
        .unwrap_or_default();
    s.hub.session(id.trim(), r.client.ip())
}

fn get_result(s: &State, r: &Request, data: &Json) -> Json {
    let path = text_field(data, "path").trim().to_string();
    let fail = |status: i64, error: &str| obj! { "status" => status, "error" => error };
    if !path.starts_with('/') {
        return fail(400, "path must be absolute");
    }
    if path.starts_with("/api/export") {
        return fail(400, "this endpoint is a download; use HTTP");
    }
    let Some(app) = s.app.get().and_then(Weak::upgrade) else {
        return fail(503, "runtime is starting");
    };
    match app.router.find(&path, "GET") {
        Some((route, _)) if route.kind == wsbuilder::RouteKind::Api => {}
        Some(_) => return fail(405, "route does not answer GET as an API"),
        // Same answer as the HTTP fallback, so the console tells a route
        // not migrated yet apart from a wrong path.
        None if is_api_path(&path) => {
            return fail(501, "Este endpoint aún no se ha migrado al runtime Rust")
        }
        None => return fail(404, "no such route"),
    }
    let mut query = Vec::new();
    if let Some(Json::Object(params)) = data.get("params") {
        for (key, value) in params {
            if !value.is_null() {
                query.push(format!(
                    "{}={}",
                    url_encode(key),
                    url_encode(&crate::error::py_str(value))
                ));
            }
        }
    }
    let target = if query.is_empty() {
        path.clone()
    } else {
        format!("{path}?{}", query.join("&"))
    };
    let mut request = Request::new("GET", &target).with_client(r.client);
    if let Some(token) = request_token(r) {
        request = request.with_header("Authorization", &format!("Bearer {token}"));
    }
    let response = app.dispatch(&mut request, false);
    let status = response.status as i64;
    match Json::parse(&response.body_text()) {
        Ok(body) => obj! { "status" => status, "data" => body, "headers" => Json::object() },
        Err(_) => fail(status, "response is not JSON"),
    }
}

fn url_encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// One client action, answered on the session's stream (Python
/// `_realtime_dispatch`). Feeds and protocol snapshots are not ported yet.
fn dispatch_action(s: &State, r: &Request, session: &Session, data: &Json) {
    let action = text_field(data, "action").trim().to_lowercase();
    let reply = match action.as_str() {
        "ping" => obj! { "type" => "pong", "generated_at" => utc_now() },
        "runtime_snapshot" | "runtime_mode" => obj! {
            "type" => "runtime_mode",
            "runtime" => s.runtime.snapshot(),
            "generated_at" => utc_now(),
        },
        "get" => {
            let mut reply = obj! {
                "type" => "get_result",
                "id" => text_field(data, "id"),
                "path" => text_field(data, "path"),
            };
            if let Json::Object(fields) = get_result(s, r, data) {
                for (k, v) in fields {
                    reply.set(&k, v);
                }
            }
            reply.set("generated_at", utc_now());
            reply
        }
        "subscribe_protocol_snapshot" => {
            subscribe_protocol_snapshot(s, session, data);
            return;
        }
        "unsubscribe_protocol_snapshot" => {
            session.unsubscribe();
            obj! { "type" => "protocol_snapshot_unsubscribed", "generated_at" => utc_now() }
        }
        "" => return,
        other => obj! {
            "type" => "unsupported_action",
            "action" => other,
            "message" => "Esta acción aún no se ha migrado al runtime Rust",
            "generated_at" => utc_now(),
        },
    };
    session.send(&reply);
}

/// Starts the shared pusher thread (once) on this runtime's store.
fn ensure_pusher(s: &State) {
    let store = s.store.clone();
    s.hub
        .ensure_pusher(move |subscription| feeds::payload(&store, subscription));
}

/// The legacy `subscribe_protocol_snapshot` action of the main channel.
/// The reply goes out before the first snapshot can.
fn subscribe_protocol_snapshot(s: &State, session: &Session, data: &Json) {
    let fields: Vec<(&str, String)> = ["proto", "mode", "interface", "search", "since", "limit"]
        .iter()
        .map(|key| (*key, text_field(data, key)))
        .collect();
    let params = feeds::params_from(|key| {
        fields
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.as_str())
    });
    let params = match params {
        Ok(params) => params,
        Err(err) => {
            session.send(&obj! {
                "type" => "protocol_snapshot_error",
                "feed" => "protocols",
                "message" => match err {
                    crate::error::ApiError::Invalid(m) => m,
                    _ => "invalid subscription".into(),
                },
                "generated_at" => utc_now(),
            });
            return;
        }
    };
    let seconds = data
        .get("interval")
        .and_then(|v| {
            v.as_f64()
                .or_else(|| v.as_str().and_then(|t| t.trim().parse().ok()))
        })
        .filter(|v| v.is_finite())
        .unwrap_or(feeds::DEFAULT_INTERVAL.as_secs_f64())
        .clamp(
            feeds::MIN_INTERVAL.as_secs_f64(),
            feeds::MAX_INTERVAL.as_secs_f64(),
        );
    let proto = params
        .get("proto")
        .and_then(Json::as_str)
        .filter(|p| !p.is_empty())
        .unwrap_or("all")
        .to_string();
    let limit = params.get("limit").and_then(Json::as_i64).unwrap_or(250);
    session.send(&obj! {
        "type" => "protocol_snapshot_subscribed",
        "protocol" => proto,
        "interval" => seconds,
        "limit" => limit,
        "generated_at" => utc_now(),
    });
    session.subscribe(realtime::Subscription {
        feed: "protocols".into(),
        params,
        interval: std::time::Duration::from_secs_f64(seconds),
        legacy: true,
    });
    ensure_pusher(s);
}

fn stream_headers(response: Response) -> Response {
    response
        .header("Cache-Control", "no-cache")
        .header("X-Accel-Buffering", "no")
}

fn realtime_stream(s: &State, r: &Request) -> Response {
    // Only the console reads the stream: a page on another origin is
    // refused before its ticket is spent.
    if !auth::same_origin(r) {
        return stream_headers(auth::bad_origin());
    }
    let ip = r.client.ip();
    let token = r
        .query_param("ws_ticket")
        .or_else(|| r.query_param("ticket"))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .and_then(|ticket| s.hub.consume_ticket(ticket, ip))
        .or_else(|| request_token(r));
    let status = match s.auth.check_token(ip, token.as_deref()) {
        Decision::Allowed => 0,
        Decision::RateLimited(_) => 429,
        Decision::Missing | Decision::Invalid => 401,
    };
    if status != 0 {
        return stream_headers(Response::bytes(
            200,
            realtime::auth_refused_body(status),
            "text/event-stream",
        ));
    }
    let feed = r.query_param("feed").unwrap_or("").trim().trim_matches('/');
    if !feed.is_empty() {
        return feed_stream(s, r, ip, feed);
    }
    let session = s.hub.register(ip);
    session.send(&obj! {
        "type" => "welcome",
        "message" => "Sniff4Hound websocket connected",
        "generated_at" => utc_now(),
    });
    let stream = realtime::Stream::new(Arc::clone(&s.hub), session);
    stream_headers(Response::stream(stream, "text/event-stream"))
}

/// `?feed=<name>`: a stream that carries only that feed, at its interval.
fn feed_stream(s: &State, r: &Request, ip: std::net::IpAddr, feed: &str) -> Response {
    if feeds::DEFERRED_FEEDS.contains(&feed) {
        return error_response(
            501,
            "not_implemented",
            &format!("El feed '{feed}' aún no se ha migrado al runtime Rust"),
        );
    }
    if !feeds::FEEDS.contains(&feed) {
        return Response::json(&obj! { "error" => format!("unknown feed '{feed}'") }).status(404);
    }
    let params = match feeds::params_from(|key| r.query_param(key)) {
        Ok(params) => params,
        Err(err) => return err.into_response(),
    };
    let interval = feeds::refresh(r.query_param("refresh"));
    let session = s.hub.register(ip);
    session.set_feed_only();
    // Echoes what was accepted: refresh and limit are clamped, and a client
    // asking for refresh=1 has to see it will be served at the floor.
    session.send(&obj! {
        "type" => "feed_subscribed",
        "feed" => feed,
        "params" => params.clone(),
        "refresh_ms" => interval.as_millis() as i64,
        "generated_at" => utc_now(),
    });
    session.subscribe(realtime::Subscription {
        feed: feed.to_string(),
        params,
        interval,
        legacy: false,
    });
    ensure_pusher(s);
    let stream = realtime::Stream::new(Arc::clone(&s.hub), session);
    stream_headers(Response::stream(stream, "text/event-stream"))
}

/// Bare-array listing with its pagination facts in headers (Python
/// `_listing_response`): clients index into the array.
fn listing_response(rows: Vec<Json>, total: i64, offset: i64) -> Response {
    let returned = rows.len() as i64;
    let total = total.max(offset + returned);
    let mut body = Json::array();
    for row in rows {
        body.push(row);
    }
    Response::json(&body)
        .header("X-Total-Available", &total.to_string())
        .header("X-Returned", &returned.to_string())
        .header(
            "X-Truncated",
            if offset + returned < total {
                "true"
            } else {
                "false"
            },
        )
}

/// The listing filter of a request; `fixed_proto` for `/ports/tcp/` and kin.
fn request_filter(
    r: &Request,
    default_limit: i64,
    fixed_proto: Option<&str>,
) -> Result<Filter, crate::error::ApiError> {
    let text = |key: &str| r.query_param(key).unwrap_or("").trim().to_string();
    Ok(Filter {
        proto: match fixed_proto {
            Some(proto) => proto.to_string(),
            None => listings::proto_filter(&text("proto")),
        },
        mode: text("mode").to_lowercase(),
        interface: text("interface"),
        search: text("search"),
        since: listings::parse_since_window(&text("since"))?,
        scope: text("scope"),
        ip: text("ip"),
        limit: listings::parse_limit(
            r.query_param("limit"),
            default_limit,
            listings::API_MAX_LIMIT,
        )?,
        offset: listings::parse_offset(r.query_param("offset"))?,
    })
}

fn listing_route<F>(
    state: &Arc<State>,
    handler: F,
) -> impl Fn(&Request) -> Response + Send + Sync + 'static
where
    F: Fn(&State, &Request) -> Result<Response, crate::error::ApiError> + Send + Sync + 'static,
{
    guarded(state, move |s, r| match handler(s, r) {
        Ok(response) => response,
        Err(err) => err.into_response(),
    })
}

type StatsCache = Arc<Mutex<Option<(Instant, Json)>>>;

fn forget(cache: &StatsCache) {
    *cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn required_id(payload: &Json) -> Result<String, crate::error::ApiError> {
    let id = text_field(payload, "id").trim().to_string();
    if id.is_empty() {
        return Err(invalid("id is required"));
    }
    Ok(id)
}

/// Monitors, rulesets and stored alerts (Python `app.py` monitor routes).
fn register_detection_routes(app: &mut App, state: &Arc<State>) {
    let stats: StatsCache = Arc::new(Mutex::new(None));
    let cache = Arc::clone(&stats);
    app.api_methods(
        "/api/monitors/stats",
        &["GET"],
        json_route(state, move |s, _| {
            let mut slot = cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((at, value)) = slot.as_ref() {
                if at.elapsed() <= Duration::from_secs(5) {
                    return Ok(value.clone());
                }
            }
            let value = monitors::catalog_stats(&s.store)?;
            *slot = Some((Instant::now(), value.clone()));
            Ok(value)
        }),
    );
    let cache = Arc::clone(&stats);
    app.api_methods(
        "/api/monitors/",
        &["GET", "POST", "PUT", "DELETE"],
        listing_route(state, move |s, r| {
            if r.method.eq_ignore_ascii_case("GET") {
                let id = r.query_param("id").unwrap_or("").trim().to_string();
                if !id.is_empty() {
                    let Some(row) = monitors::get_monitor(&s.store, &id)? else {
                        return Err(crate::error::ApiError::NotFound(
                            "Monitor no encontrado".into(),
                        ));
                    };
                    let counts = monitors::match_counts(&s.store, Some(&id))?;
                    let n = counts.get(&id).copied().unwrap_or(0);
                    return Ok(Response::json(&monitors::monitor_row(&row, n)));
                }
                let enabled = match r
                    .query_param("enabled")
                    .unwrap_or("")
                    .trim()
                    .to_lowercase()
                    .as_str()
                {
                    "" => None,
                    "1" | "true" => Some(true),
                    "0" | "false" => Some(false),
                    _ => return Err(invalid("enabled debe ser true o false")),
                };
                let limit = listings::parse_limit(r.query_param("limit"), 100, 500)?;
                let offset = listings::parse_offset(r.query_param("offset"))?;
                let q = r.query_param("q").unwrap_or("").trim().to_string();
                let (items, total) = monitors::monitor_page(&s.store, limit, offset, &q, enabled)?;
                if r.query_param("metadata") == Some("1") {
                    return Ok(Response::json(&obj! {
                        "items" => Json::Array(items),
                        "total_available" => total,
                        "limit" => limit,
                        "offset" => offset,
                    }));
                }
                return Ok(listing_response(items, total, offset));
            }
            let payload = read_json_body(r)?;
            let result = if r.method.eq_ignore_ascii_case("DELETE") {
                required_id(&payload).and_then(|id| {
                    monitors::delete_monitor(&s.store, &id).map(|_| obj! { "status" => "ok" })
                })
            } else {
                monitors::save_monitor(&s.store, &payload)
            };
            forget(&cache);
            Ok(Response::json(&result?))
        }),
    );
    app.api_methods(
        "/api/monitors/traffic/",
        &["GET"],
        json_route(state, |s, _| {
            Ok(obj! {
                "stats" => monitors::catalog_stats(&s.store)?,
                "monitors" => Json::Array(monitors::monitors_with_traffic(&s.store)?),
            })
        }),
    );
    let cache = Arc::clone(&stats);
    app.api_methods(
        "/api/monitors/toggle",
        &["POST"],
        json_route(state, move |s, r| {
            let payload = read_json_body(r)?;
            let id = required_id(&payload)?;
            let enabled = required_bool(&payload, "enabled")?;
            let result = monitors::set_monitor_enabled(&s.store, &id, enabled);
            forget(&cache);
            result
        }),
    );
    app.api_methods(
        "/api/monitors/config",
        &["GET", "POST"],
        json_route(state, |s, r| {
            if is_post(r) {
                monitors::set_monitor_config(&s.store, &read_json_body(r)?)
            } else {
                monitors::monitor_config_json(&s.store)
            }
        }),
    );
    app.api_methods(
        "/api/monitors/packets/",
        &["GET"],
        listing_route(state, |s, r| {
            let id = r.query_param("monitor_id").unwrap_or("").trim().to_string();
            if id.is_empty() {
                return Err(invalid("monitor_id is required"));
            }
            if monitors::get_monitor(&s.store, &id)?.is_none() {
                return Err(invalid("monitor_id no corresponde a un monitor"));
            }
            let search = r.query_param("search").unwrap_or("").trim().to_string();
            let limit =
                listings::parse_limit(r.query_param("limit"), 200, listings::API_MAX_LIMIT)?;
            let offset = listings::parse_offset(r.query_param("offset"))?;
            let since = listings::parse_since_window(r.query_param("since").unwrap_or(""))?;
            let (rows, total) =
                alerts::monitor_packets(&s.store, &id, &search, limit, offset, &since)?;
            Ok(listing_response(rows, total, offset))
        }),
    );
    app.api_methods(
        "/api/alerts/recent",
        &["GET"],
        listing_route(state, |s, r| {
            let limit =
                listings::parse_limit(r.query_param("limit"), 500, listings::API_MAX_LIMIT)?;
            let offset = listings::parse_offset(r.query_param("offset"))?;
            let since = listings::parse_since_window(r.query_param("since").unwrap_or(""))?;
            let severity = r.query_param("severity").unwrap_or("").trim().to_string();
            let (rows, total) =
                alerts::recent_alerts(&s.store, limit, offset, &since, &severity, "")?;
            Ok(listing_response(rows, total, offset))
        }),
    );
    app.api_methods(
        "/api/catalog/banner-rules/",
        &["GET", "POST", "PUT", "DELETE"],
        json_route(state, |s, r| {
            if r.method.eq_ignore_ascii_case("GET") {
                let rows = monitors::list_rulesets(&s.store)?;
                return Ok(Json::Array(
                    rows.iter().map(monitors::ruleset_row).collect(),
                ));
            }
            let payload = read_json_body(r)?;
            if r.method.eq_ignore_ascii_case("DELETE") {
                let id = required_id(&payload)?;
                monitors::delete_ruleset(&s.store, &id)?;
                return Ok(obj! { "status" => "ok" });
            }
            monitors::save_ruleset(&s.store, &payload)
        }),
    );
}

/// IOC export and the runtime log (Python `export.py`, `log_setup.py`).
fn register_export_and_log_routes(app: &mut App, state: &Arc<State>) {
    app.api_methods(
        "/api/export/",
        &["GET"],
        json_route(state, |_, _| Ok(export::index())),
    );
    for (dataset, _) in export::DATASETS {
        app.api_methods(
            &format!("/api/export/{dataset}"),
            &["GET"],
            listing_route(state, move |s, r| {
                let fmt = export::normalize_format(r.query_param("format").unwrap_or(""))?;
                let query = export::Query {
                    limit: listings::parse_limit(
                        r.query_param("limit"),
                        5000,
                        listings::API_MAX_LIMIT,
                    )?,
                    offset: listings::parse_offset(r.query_param("offset"))?,
                    since: listings::parse_since_window(r.query_param("since").unwrap_or(""))?,
                    severity: r.query_param("severity").unwrap_or("").trim().to_string(),
                    search: r.query_param("search").unwrap_or("").trim().to_string(),
                    proto: r.query_param("proto").unwrap_or("").trim().to_string(),
                };
                let payload = export::build(&s.store, dataset, &query)?;
                Ok(export::response(&payload, dataset, fmt))
            }),
        );
    }
    app.api_methods(
        "/api/logs/config",
        &["GET", "POST"],
        json_route(state, |s, r| {
            if is_post(r) {
                logs::set_config(&s.store, &read_json_body(r)?)
            } else {
                Ok(logs::config(&s.store)?.to_json())
            }
        }),
    );
    app.api_methods(
        "/api/logs/tail",
        &["GET"],
        json_route(state, |_, r| {
            logs::tail_json(
                r.query_param("source").unwrap_or(""),
                r.query_param("lines"),
                r.query_param("level").unwrap_or(""),
            )
        }),
    );
}

fn register_listing_routes(app: &mut App, state: &Arc<State>) {
    for (path, proto) in [
        ("/ports/", None),
        ("/ports/tcp/", Some("tcp")),
        ("/ports/udp/", Some("udp")),
        ("/ports/icmp/", Some("icmp")),
        ("/ports/sctp/", Some("sctp")),
    ] {
        app.api_methods(
            path,
            &["GET"],
            listing_route(state, move |s, r| {
                let f = request_filter(r, 250, proto)?;
                let rows = listings::list_packets(&s.store, &f)?;
                let total = listings::count_packets(&s.store, &f)?;
                Ok(listing_response(
                    rows.iter().map(listings::port_row).collect(),
                    total,
                    f.offset,
                ))
            }),
        );
    }
    app.api_methods(
        "/banners/",
        &["GET"],
        listing_route(state, |s, r| {
            let f = request_filter(r, 250, None)?;
            let rows = listings::list_payloads(&s.store, &f)?;
            let total = listings::count_payloads(&s.store, &f)?;
            Ok(listing_response(
                rows.iter().map(listings::banner_row).collect(),
                total,
                f.offset,
            ))
        }),
    );
    for (path, proto) in [
        ("/tags/", None),
        ("/tags/tcp/", Some("tcp")),
        ("/tags/udp/", Some("udp")),
        ("/tags/icmp/", Some("icmp")),
        ("/tags/sctp/", Some("sctp")),
    ] {
        app.api_methods(
            path,
            &["GET"],
            listing_route(state, move |s, r| {
                let f = request_filter(r, 400, proto)?;
                let rows = listings::list_tags(&s.store, &f)?;
                let total = listings::count_tags(&s.store, &f)?;
                Ok(listing_response(
                    rows.iter().map(listings::tag_row).collect(),
                    total,
                    f.offset,
                ))
            }),
        );
    }
    app.api_methods(
        "/targets/",
        &["GET"],
        listing_route(state, |s, r| {
            let f = request_filter(r, 200, None)?;
            let rows = listings::list_sessions(&s.store, &f)?;
            let total = listings::count_sessions(&s.store, &f)?;
            Ok(listing_response(
                rows.iter().map(listings::session_row).collect(),
                total,
                f.offset,
            ))
        }),
    );
    app.api_methods(
        "/api/domains/",
        &["GET"],
        listing_route(state, |s, r| {
            let f = request_filter(r, 200, None)?;
            let rows = listings::list_domains(&s.store, &f)?;
            Ok(listing_response(
                rows,
                listings::count_domains(&s.store, &f)?,
                f.offset,
            ))
        }),
    );
    app.api_methods(
        "/api/paths/",
        &["GET"],
        listing_route(state, |s, r| {
            let f = request_filter(r, 200, None)?;
            let rows = listings::list_paths(&s.store, &f)?;
            Ok(listing_response(
                rows,
                listings::count_paths(&s.store, &f)?,
                f.offset,
            ))
        }),
    );
    app.api_methods(
        "/api/intel/ips/",
        &["GET"],
        listing_route(state, |s, r| {
            let f = request_filter(r, 200, None)?;
            let rows = listings::list_ip_catalog(&s.store, &f)?;
            let total = listings::count_ip_catalog(&s.store, &f)?;
            // Always the breakdown without the scope filter: the chips must
            // keep showing what the other scopes hold.
            let counts = listings::ip_catalog_scope_counts(&s.store, &f)?;
            Ok(listing_response(rows, total, f.offset).header("X-Scope-Counts", &counts.dump()))
        }),
    );
    app.api_methods(
        "/api/protocols/snapshot/",
        &["GET"],
        listing_route(state, |s, r| {
            let f = Filter {
                offset: 0,
                ..request_filter(r, 250, None)?
            };
            Ok(Response::json(&listings::protocol_snapshot(&s.store, &f)?))
        }),
    );
    register_history_routes(app, state);
}

/// The filter of a `/api/history/*` request (Python `_history_listing`).
fn history_filter(r: &Request) -> Result<HistoryFilter, crate::error::ApiError> {
    let text = |key: &str| r.query_param(key).unwrap_or("").trim().to_string();
    Ok(HistoryFilter {
        search: text("search"),
        record_type: text("type"),
        rcode: text("rcode"),
        since: listings::parse_since_window(&text("since"))?,
        ip: text("ip"),
        mac: text("mac"),
        kind: text("kind"),
        domain: text("domain"),
        parent: text("parent"),
        limit: listings::parse_limit(r.query_param("limit"), 200, listings::API_MAX_LIMIT)?,
        offset: listings::parse_offset(r.query_param("offset"))?,
    })
}

type HistoryList = fn(&Store, &HistoryFilter) -> Result<Vec<Json>, DbError>;
type HistoryCount = fn(&Store, &HistoryFilter) -> Result<i64, DbError>;

fn register_history_routes(app: &mut App, state: &Arc<State>) {
    // Each listing reads only its own filters from HistoryFilter.
    let routes: [(&str, HistoryList, HistoryCount); 4] = [
        (
            "/api/history/dns/",
            history::list_dns_history,
            history::count_dns_history,
        ),
        (
            "/api/history/arp/",
            history::list_arp_bindings,
            history::count_arp_bindings,
        ),
        (
            "/api/history/arp/devices/",
            history::list_arp_devices,
            history::count_arp_devices,
        ),
        (
            "/api/history/arp/events/",
            history::list_arp_events,
            history::count_arp_events,
        ),
    ];
    for (path, list, count) in routes {
        app.api_methods(
            path,
            &["GET"],
            listing_route(state, move |s, r| {
                let f = history_filter(r)?;
                let rows = list(&s.store, &f)?;
                let total = count(&s.store, &f)?;
                Ok(listing_response(rows, total, f.offset))
            }),
        );
    }
}

fn register_runtime_routes(app: &mut App, state: &Arc<State>) {
    app.api_methods(
        "/api/runtime/",
        &["GET", "POST"],
        json_route(state, |s, r| {
            if !is_post(r) {
                return Ok(s.runtime.snapshot());
            }
            runtime_post(s, &read_json_body(r)?)
        }),
    );
    app.api_methods(
        "/api/pipeline/reset",
        &["POST"],
        json_route(state, |s, _r| Ok(s.runtime.reset_pipeline())),
    );
    app.api_methods(
        "/api/ws/ticket",
        &["POST"],
        json_route(state, |s, r| {
            let Some(token) = request_token(r) else {
                return Err(invalid("Authenticated request required"));
            };
            let ticket = s.hub.issue_ticket(&token, r.client.ip());
            Ok(obj! { "ticket" => ticket, "expires_in" => realtime::TICKET_TTL.as_secs() })
        }),
    );
    app.api_methods(
        "/api/realtime/command",
        &["POST"],
        guarded(state, |s, r| {
            let Some(session) = client_session(s, r) else {
                return Response::json(&obj! { "error" => "unknown or closed realtime session" })
                    .status(410);
            };
            let data = match Json::parse(r.text().trim()) {
                Ok(data @ Json::Object(_)) => data,
                Ok(_) => {
                    return Response::json(&obj! { "error" => "body must be a JSON object" })
                        .status(400)
                }
                Err(_) => {
                    return Response::json(&obj! { "error" => "body must be JSON" }).status(400)
                }
            };
            dispatch_action(s, r, &session, &data);
            Response::json(&obj! { "status" => "accepted" }).status(202)
        }),
    );
    let stream_state = Arc::clone(state);
    app.view("/realtime/stream", move |r: &Request| {
        realtime_stream(&stream_state, r)
    });
}

fn endpoints_json() -> Json {
    let mut list = arr![];
    for (method, path, desc) in PORTED_ENDPOINTS {
        list.push(obj! { "method" => *method, "path" => *path, "desc" => *desc });
    }
    list
}

pub fn is_api_path(path: &str) -> bool {
    path == "/ws"
        || ["/api/", "/ws/", "/docs", "/protocols/", "/count/"]
            .iter()
            .any(|p| path.starts_with(p))
}

pub fn register(app: &mut App, state: &Arc<State>) {
    app.view(
        PUBLIC_CA_PATH,
        public(state, |s, _r| {
            Response::bytes(200, s.ca_pem.clone().into_bytes(), "application/x-pem-file").header(
                "Content-Disposition",
                "inline; filename=\"sniff4hound-ca.pem\"",
            )
        }),
    );
    app.api("/api/auth/session", public(state, |s, r| s.auth.session(r)));
    app.api(
        "/api/health",
        public(state, |_s, _r| {
            Response::json(&obj! { "status" => "ok", "runtime" => "rust", "version" => VERSION })
        }),
    );
    app.api(
        "/api/hello",
        guarded(state, |s, _r| {
            Response::json(&obj! {
                "status" => "ok",
                "message" => format!("Sniff4Hound is running in {} mode", s.runtime.mode()),
                "version" => VERSION,
            })
        }),
    );
    app.api_methods(
        "/api/echo",
        &["POST"],
        guarded(state, |_s, r| {
            Response::json(&obj! { "status" => "ok", "body" => r.text() })
        }),
    );
    app.api(
        "/api/endpoints/",
        guarded(state, |_s, _r| Response::json(&endpoints_json())),
    );
    app.api(
        "/api/migration/status",
        guarded(state, |_s, _r| {
            Response::json(&obj! {
                "runtime" => "rust",
                "version" => VERSION,
                "ported" => endpoints_json(),
                "ported_count" => PORTED_ENDPOINTS.len() as i64,
            })
        }),
    );

    register_store_routes(app, state);
    register_listing_routes(app, state);
    register_detection_routes(app, state);
    register_export_and_log_routes(app, state);

    let fallback_state = Arc::clone(state);
    app.fallback(move |request: &Request| {
        if is_api_path(&request.path) {
            let response = fallback_state.auth.guard(request).unwrap_or_else(|| {
                error_response(
                    501,
                    "not_implemented",
                    "Este endpoint aún no se ha migrado al runtime Rust",
                )
            });
            return secure(response.header("Cache-Control", "no-store"));
        }
        match &fallback_state.web {
            Some(web) => web.serve(request),
            None => secure(
                Response::html(
                    "<!doctype html><meta charset=utf-8><title>Sniff4Hound</title>\
                     <h1>Sniff4Hound</h1><p>La consola web no está instalada \
                     (SNIFF4HOUND_WEB_DIR).</p>",
                )
                .status(503),
            ),
        }
    });
}
