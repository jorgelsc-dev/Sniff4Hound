//! HTTP routes. Each one ported from the retired Python `app.py` keeps its
//! response shape; `/api/*` paths not ported yet answer `501` (after auth)
//! so the console shows a clear error instead of a silent 404.

use std::sync::{Arc, OnceLock, Weak};

use wsbuilder::{arr, obj, App, Json, Request, Response};

use crate::auth::{self, request_token, Auth, Decision};
use crate::error::{
    coerce_bool, error_response, invalid, read_json_body, required_bool, text_field, ApiResult,
};
use crate::lists::{self, ListKind};
use crate::realtime::{self, Hub, Session};
use crate::runtime::{Runtime, ENGINES};
use crate::store::{self, utc_now, Store, DETECTION_IP_SCOPES};
use crate::web::{secure, WebRoot};
use crate::{retention, settings};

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
        "Server-sent events: packets, stats and runtime changes.",
    ),
    (
        "POST",
        "/api/realtime/command",
        "Client action for a realtime session; the answer arrives on its stream.",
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
    let feed = r.query_param("feed").unwrap_or("").trim();
    if !feed.is_empty() {
        return Response::json(&obj! { "error" => format!("unknown feed '{feed}'") }).status(404);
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
