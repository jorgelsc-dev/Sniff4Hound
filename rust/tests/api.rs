use std::path::PathBuf;
use std::sync::Arc;

use sniff4hound::config::Config;
use sniff4hound::{build_app, build_runtime, open_store, Services};
use wsbuilder::{App, Json, Request};

const CODE: &str = "Ab3dEf7h";

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("s4h-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    sniff4hound::fsutil::create_dirs(&dir).unwrap();
    dir
}

fn app(name: &str, require_auth: bool) -> (Arc<App>, PathBuf) {
    build(temp_dir(name), require_auth)
}

fn reopen(data: &std::path::Path) -> (Arc<App>, PathBuf) {
    build(data.to_path_buf(), true)
}

fn build(data: PathBuf, require_auth: bool) -> (Arc<App>, PathBuf) {
    let web = data.join("web");
    std::fs::create_dir_all(web.join("assets")).unwrap();
    std::fs::write(web.join("index.html"), "<!doctype html><div id=app></div>").unwrap();
    std::fs::write(web.join("assets/index-abc.js"), "console.log(1)").unwrap();
    let config = Config {
        host: "127.0.0.1".parse().unwrap(),
        port: 0,
        data_dir: data.clone(),
        web_dir: Some(web),
        require_auth,
        security_code: Some(CODE.into()),
        db_path: None,
    };
    (build_app(&config, CODE.into()).unwrap().finalize(), data)
}

fn get(app: &App, path: &str, token: Option<&str>) -> (u16, String, wsbuilder::Headers) {
    let mut request = Request::new("GET", path).with_client("127.0.0.1:50000".parse().unwrap());
    if let Some(token) = token {
        request = request.with_header("Authorization", &format!("Bearer {token}"));
    }
    let response = app.dispatch(&mut request, false);
    (response.status, response.body_text(), response.headers)
}

fn send(app: &App, method: &str, path: &str, body: &str) -> (u16, Json) {
    let mut request = Request::new(method, path)
        .with_client("127.0.0.1:50000".parse().unwrap())
        .with_header("Authorization", &format!("Bearer {CODE}"))
        .with_body(body.as_bytes().to_vec());
    let response = app.dispatch(&mut request, false);
    (response.status, json(&response.body_text()))
}

fn json(text: &str) -> Json {
    Json::parse(text).unwrap()
}

#[test]
fn auth_session_matches_python_contract() {
    let (app, data) = app("session", true);
    let (status, body, _) = get(&app, "/api/auth/session", None);
    assert_eq!(status, 200);
    let body = json(&body);
    assert_eq!(body.get("require_auth").and_then(Json::as_bool), Some(true));
    assert_eq!(
        body.get("authenticated").and_then(Json::as_bool),
        Some(false)
    );
    assert_eq!(
        body.get("security_code_length").and_then(Json::as_i64),
        Some(8)
    );
    assert_eq!(
        body.get("ws_auth_close_code").and_then(Json::as_i64),
        Some(4401)
    );

    let (_, body, _) = get(&app, "/api/auth/session", Some(CODE));
    assert_eq!(
        json(&body).get("authenticated").and_then(Json::as_bool),
        Some(true)
    );
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn protected_routes_need_the_code() {
    let (app, data) = app("guard", true);
    assert_eq!(get(&app, "/api/hello", None).0, 401);
    assert_eq!(get(&app, "/api/hello", Some("wrong000")).0, 401);
    let (status, body, headers) = get(&app, "/api/hello", Some(CODE));
    assert_eq!(status, 200);
    assert_eq!(json(&body).get("status").and_then(Json::as_str), Some("ok"));
    assert_eq!(headers.get("cache-control"), Some("no-store"));
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn unported_api_is_501_only_after_auth() {
    let (app, data) = app("unported", true);
    assert_eq!(get(&app, "/api/dashboard/", None).0, 401);
    let (status, body, _) = get(&app, "/api/dashboard/", Some(CODE));
    assert_eq!(status, 501);
    assert_eq!(
        json(&body).get("code").and_then(Json::as_str),
        Some("not_implemented")
    );
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn serves_console_and_public_ca() {
    let (app, data) = app("web", true);
    let (status, body, headers) = get(&app, "/", None);
    assert_eq!(status, 200);
    assert!(body.contains("id=app"));
    assert!(headers.get("content-security-policy").is_some());
    let (status, _, headers) = get(&app, "/assets/index-abc.js", None);
    assert_eq!(status, 200);
    assert!(headers.get("cache-control").unwrap().contains("immutable"));
    assert_eq!(get(&app, "/../Cargo.toml", None).0, 404);
    let (status, pem, _) = get(&app, "/publicca", None);
    assert_eq!(status, 200);
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn auth_can_be_disabled() {
    let (app, data) = app("noauth", false);
    assert_eq!(get(&app, "/api/hello", None).0, 200);
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn auth_errors_follow_python_contract() {
    let (app, data) = app("autherr", true);
    let (status, body, headers) = get(&app, "/api/hello", Some("wrong000"));
    assert_eq!(status, 401);
    let body = json(&body);
    assert_eq!(
        body.get("code").and_then(Json::as_str),
        Some("auth_required")
    );
    assert_eq!(
        body.get("authenticated").and_then(Json::as_bool),
        Some(false)
    );
    assert_eq!(
        headers.get("www-authenticate"),
        Some("Bearer realm=\"Sniff4Hound\"")
    );
    for _ in 0..5 {
        get(&app, "/api/hello", Some("wrong000"));
    }
    let (status, body, headers) = get(&app, "/api/hello", Some(CODE));
    assert_eq!(status, 429);
    let body = json(&body);
    assert_eq!(
        body.get("code").and_then(Json::as_str),
        Some("auth_rate_limited")
    );
    assert!(body.get("retry_after").and_then(Json::as_i64).unwrap() >= 1);
    assert!(headers.get("retry-after").is_some());
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn blacklist_and_whitelist_over_http() {
    let (app, data) = app("lists", true);
    let (status, entry) = send(
        &app,
        "POST",
        "/api/blacklist/",
        r#"{"category":"domain","value":"Evil.COM."}"#,
    );
    assert_eq!(status, 200);
    assert_eq!(entry.get("value").and_then(Json::as_str), Some("evil.com"));
    let id = entry.get("id").and_then(Json::as_str).unwrap().to_string();
    let (status, dup) = send(
        &app,
        "POST",
        "/api/blacklist/",
        r#"{"category":"domain","value":"evil.com"}"#,
    );
    assert_eq!(status, 400);
    assert_eq!(
        dup.get("code").and_then(Json::as_str),
        Some("invalid_request")
    );
    let (_, listed) = send(&app, "GET", "/api/blacklist/?category=domain", "");
    assert_eq!(listed.as_array().map(Vec::len), Some(1));
    let (status, toggled) = send(
        &app,
        "POST",
        "/api/blacklist/toggle",
        &format!(r#"{{"id":"{id}","enabled":"false"}}"#),
    );
    assert_eq!(status, 200);
    assert_eq!(toggled.get("enabled").and_then(Json::as_bool), Some(false));
    let (status, missing) = send(
        &app,
        "POST",
        "/api/blacklist/toggle",
        &format!(r#"{{"id":"{id}"}}"#),
    );
    assert_eq!(status, 400);
    assert_eq!(
        missing.get("message").and_then(Json::as_str),
        Some("enabled is required")
    );
    let (status, deleted) = send(
        &app,
        "DELETE",
        "/api/blacklist/",
        &format!(r#"{{"id":"{id}"}}"#),
    );
    assert_eq!(
        (status, deleted.get("status").and_then(Json::as_str)),
        (200, Some("ok"))
    );
    let (status, bad) = send(&app, "POST", "/api/whitelist/", "[1]");
    assert_eq!(status, 400);
    assert_eq!(bad.get("code").and_then(Json::as_str), Some("invalid_json"));

    let (_, preview) = send(&app, "POST", "/api/whitelist/ip", r#"{"ip":"10.0.0.9"}"#);
    assert_eq!(
        preview.get("status").and_then(Json::as_str),
        Some("confirm_required")
    );
    assert_eq!(preview.get("packets").and_then(Json::as_i64), Some(0));
    let (status, done) = send(
        &app,
        "POST",
        "/api/whitelist/ip?confirm=1",
        r#"{"ip":"10.0.0.9"}"#,
    );
    assert_eq!(status, 200);
    assert_eq!(
        done.get("entry")
            .and_then(|e| e.get("category"))
            .and_then(Json::as_str),
        Some("ip")
    );
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn settings_persist_in_the_database() {
    use std::os::unix::fs::PermissionsExt;
    let (app, data) = app("settings", true);
    let (status, location) = send(
        &app,
        "POST",
        "/api/settings/location",
        r#"{"lat":40.5,"lon":-3.25,"label":"Lab"}"#,
    );
    assert_eq!(status, 200);
    assert_eq!(
        location.get("configured").and_then(Json::as_bool),
        Some(true)
    );
    let (status, _) = send(&app, "POST", "/api/settings/location", r#"{"lat":40.5}"#);
    assert_eq!(status, 400);
    let (_, scopes) = send(
        &app,
        "POST",
        "/api/detection/scopes",
        r#"{"exclude_scopes":["private"]}"#,
    );
    assert_eq!(
        scopes
            .get("exclude_scopes")
            .and_then(Json::as_array)
            .map(Vec::len),
        Some(1)
    );
    let (_, history) = send(
        &app,
        "POST",
        "/api/history/config",
        r#"{"retention_days":30}"#,
    );
    assert_eq!(
        history
            .get("config")
            .and_then(|c| c.get("retention_days"))
            .and_then(Json::as_i64),
        Some(30)
    );
    assert_eq!(
        history
            .get("totals")
            .and_then(|t| t.get("arp_devices"))
            .and_then(Json::as_i64),
        Some(0)
    );
    let (_, storage) = send(&app, "GET", "/api/data/storage", "");
    assert_eq!(storage.get("auto_vacuum").and_then(Json::as_i64), Some(2));

    let db = data.join("Sniff4Hound.db");
    assert_eq!(
        std::fs::metadata(&db).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // A second runtime on the same data dir sees what the first one stored.
    drop(app);
    let (app, _) = reopen(&data);
    let (_, location) = send(&app, "GET", "/api/settings/location", "");
    assert_eq!(location.get("label").and_then(Json::as_str), Some("Lab"));
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn data_lifecycle_routes() {
    let (app, data) = app("lifecycle", true);
    let (status, retention) = send(
        &app,
        "POST",
        "/api/data/retention",
        r#"{"retention_days":3}"#,
    );
    assert_eq!(status, 200);
    assert_eq!(
        retention.get("retention_days").and_then(Json::as_i64),
        Some(3)
    );
    let (status, bad) = send(
        &app,
        "POST",
        "/api/data/retention",
        r#"{"retention_days":true}"#,
    );
    assert_eq!(
        (status, bad.get("message").and_then(Json::as_str)),
        (400, Some("retention_days must be an integer"))
    );

    let (status, cleared) = send(&app, "POST", "/api/data/clear/", r#"{"scope":"monitors"}"#);
    assert_eq!(status, 200);
    assert_eq!(cleared.get("scope").and_then(Json::as_str), Some("sniffer"));
    assert!(cleared.get("honeypot_events").is_none());
    let (_, everything) = send(
        &app,
        "POST",
        "/api/data/clear/",
        r#"{"scope":"everything"}"#,
    );
    assert_eq!(everything.get("packets").and_then(Json::as_i64), Some(0));
    assert_eq!(
        everything
            .get("honeypot_events")
            .and_then(|h| h.get("dns_queries"))
            .and_then(Json::as_i64),
        Some(0)
    );
    let (status, _) = send(&app, "POST", "/api/data/clear/", r#"{"scope":"nope"}"#);
    assert_eq!(status, 400);

    let (status, compact) = send(&app, "POST", "/api/data/compact/", "");
    assert_eq!(status, 200);
    assert_eq!(
        compact.get("state").and_then(Json::as_str),
        Some("compacted")
    );
    assert_eq!(
        compact
            .get("after")
            .and_then(|a| a.get("auto_vacuum"))
            .and_then(Json::as_i64),
        Some(2)
    );

    let (_, preview) = send(&app, "POST", "/api/history/clear", r#"{"scope":"dns"}"#);
    assert_eq!(
        preview.get("status").and_then(Json::as_str),
        Some("confirm_required")
    );
    let (status, _) = send(&app, "POST", "/api/history/clear", r#"{"confirm":"yes"}"#);
    assert_eq!(status, 400);
    let (_, done) = send(
        &app,
        "POST",
        "/api/history/clear",
        r#"{"scope":"all","confirm":true}"#,
    );
    assert_eq!(done.get("status").and_then(Json::as_str), Some("ok"));
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn capture_settings_routes() {
    let (app, data) = app("capturesettings", true);
    let (_, limits) = send(&app, "POST", "/api/limits", r#"{"cpu_percent":40}"#);
    assert_eq!(
        limits
            .get("config")
            .and_then(|c| c.get("cpu_percent"))
            .and_then(Json::as_i64),
        Some(40)
    );
    let (_, reset) = send(&app, "POST", "/api/limits/reset", "");
    assert_eq!(
        reset
            .get("state")
            .and_then(|s| s.get("counters"))
            .and_then(|c| c.get("trips"))
            .and_then(Json::as_i64),
        Some(0)
    );
    let (status, pipeline) = send(
        &app,
        "POST",
        "/api/pipeline/config",
        r#"{"cache_limit":50000}"#,
    );
    assert_eq!(status, 200);
    assert_eq!(
        pipeline.get("cache_limit").and_then(Json::as_i64),
        Some(50000)
    );
    let (status, excl) = send(
        &app,
        "POST",
        "/api/detection/exclusions",
        r#"{"exclusion_filters":{"ip_types":["multicast"],"ports":[5353]}}"#,
    );
    assert_eq!(status, 200);
    let (_, excl_get) = send(&app, "GET", "/api/detection/exclusions", "");
    assert_eq!(excl_get.dump(), excl.dump());
    let (status, _) = send(
        &app,
        "POST",
        "/api/detection/exclusions",
        r#"{"exclusion_filters":{"cidrs":["x"]}}"#,
    );
    assert_eq!(status, 400);
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn old_databases_are_converted_to_incremental_vacuum() {
    let data = temp_dir("autovacuum");
    let path = data.join("Sniff4Hound.db");
    {
        let db = wsbuilder::orm::Database::open(path.to_str().unwrap()).unwrap();
        db.execute("CREATE TABLE legacy (x INTEGER)", &[]).unwrap();
        let mode = db
            .get_pragma("auto_vacuum")
            .unwrap()
            .and_then(|v| v.as_i64());
        assert_eq!(mode, Some(0));
    }
    let (app, _) = reopen(&data);
    let (_, storage) = send(&app, "GET", "/api/data/storage", "");
    assert_eq!(storage.get("auto_vacuum").and_then(Json::as_i64), Some(2));
    std::fs::remove_dir_all(data).unwrap();
}

fn runtime_app(name: &str) -> (Arc<App>, Services, PathBuf) {
    let data = temp_dir(name);
    let config = Config {
        host: "127.0.0.1".parse().unwrap(),
        port: 0,
        data_dir: data.clone(),
        web_dir: None,
        require_auth: true,
        security_code: Some(CODE.into()),
        db_path: None,
    };
    let store = open_store(&config).unwrap();
    let (app, services) = build_runtime(&config, CODE.into(), store).unwrap();
    let app = app.finalize();
    services.attach(&app);
    (app, services, data)
}

/// Opens `/realtime/stream` and returns its status, headers and chunks.
fn open_stream(
    app: &App,
    query: &str,
) -> (
    u16,
    wsbuilder::Headers,
    Box<dyn Iterator<Item = Vec<u8>> + Send>,
) {
    let mut request = Request::new("GET", &format!("/realtime/stream{query}"))
        .with_client("127.0.0.1:50000".parse().unwrap());
    let response = app.dispatch(&mut request, false);
    let chunks: Box<dyn Iterator<Item = Vec<u8>> + Send> = match response.body {
        wsbuilder::Body::Stream(stream) => stream,
        wsbuilder::Body::Full(bytes) => Box::new(std::iter::once(bytes)),
    };
    (response.status, response.headers, chunks)
}

fn event(chunk: Vec<u8>) -> Json {
    let text = String::from_utf8(chunk).unwrap();
    json(text.trim_start_matches("data: ").trim())
}

#[test]
fn runtime_snapshot_and_validation() {
    let (app, data) = app("runtime", true);
    let (status, snap) = send(&app, "GET", "/api/runtime/", "");
    assert_eq!(status, 200);
    assert_eq!(snap.get("mode").and_then(Json::as_str), Some("sniffer"));
    let sniffer = snap.get("sniffer").unwrap();
    assert_eq!(sniffer.get("running"), Some(&Json::Bool(false)));
    assert!(sniffer.get("packet_pipeline").is_some());
    assert!(sniffer
        .get("available_interfaces")
        .and_then(Json::as_array)
        .is_some_and(|a| !a.is_empty()));
    let (status, err) = send(&app, "POST", "/api/runtime/", r#"{"mode":"router"}"#);
    assert_eq!(status, 400);
    assert_eq!(
        err.get("message").and_then(Json::as_str),
        Some("Unsupported mode: router")
    );
    let (status, _) = send(&app, "POST", "/api/runtime/", "{}");
    assert_eq!(status, 400);
    let (status, err) = send(
        &app,
        "POST",
        "/api/runtime/",
        r#"{"action":"start","engine":"honeypot"}"#,
    );
    assert_eq!(status, 501);
    assert_eq!(
        err.get("code").and_then(Json::as_str),
        Some("not_implemented")
    );
    let (status, _) = send(
        &app,
        "POST",
        "/api/runtime/",
        r#"{"interfaces":["no-such-iface0"]}"#,
    );
    assert_eq!(status, 400);
    let (status, reset) = send(&app, "POST", "/api/pipeline/reset", "");
    assert_eq!(status, 200);
    assert_eq!(reset.get("processed").and_then(Json::as_i64), Some(0));
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn realtime_stream_needs_a_ticket() {
    let (app, services, data) = runtime_app("realtime-auth");
    let (status, headers, mut chunks) = open_stream(&app, "");
    assert_eq!(status, 200);
    assert_eq!(headers.get("content-type"), Some("text/event-stream"));
    let body = String::from_utf8(chunks.next().unwrap()).unwrap();
    assert!(body.contains("\"type\":\"auth_required\""), "{body}");
    assert!(
        body.contains("event: close\ndata: {\"code\":4401"),
        "{body}"
    );

    let (status, ticket) = send(&app, "POST", "/api/ws/ticket", "");
    assert_eq!(status, 200);
    assert_eq!(ticket.get("expires_in").and_then(Json::as_i64), Some(15));
    let ticket = ticket
        .get("ticket")
        .and_then(Json::as_str)
        .unwrap()
        .to_string();
    let (status, _, _) = open_stream(&app, &format!("?ws_ticket={ticket}&feed=nope"));
    assert_eq!(status, 404);
    // The ticket was spent by the refused feed request.
    let (_, _, mut chunks) = open_stream(&app, &format!("?ws_ticket={ticket}"));
    let body = String::from_utf8(chunks.next().unwrap()).unwrap();
    assert!(body.contains("auth_required"), "{body}");
    services.shutdown();
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn realtime_commands_answer_on_the_stream() {
    let (app, services, data) = runtime_app("realtime-cmd");
    let (_, ticket) = send(&app, "POST", "/api/ws/ticket", "");
    let ticket = ticket
        .get("ticket")
        .and_then(Json::as_str)
        .unwrap()
        .to_string();
    let (status, _, mut chunks) = open_stream(&app, &format!("?ws_ticket={ticket}"));
    assert_eq!(status, 200);
    let session = event(chunks.next().unwrap());
    assert_eq!(session.get("type").and_then(Json::as_str), Some("session"));
    let id = session
        .get("session")
        .and_then(Json::as_str)
        .unwrap()
        .to_string();
    let welcome = event(chunks.next().unwrap());
    assert_eq!(welcome.get("type").and_then(Json::as_str), Some("welcome"));

    let (status, _) = send(
        &app,
        "POST",
        "/api/realtime/command?session=nope",
        r#"{"action":"ping"}"#,
    );
    assert_eq!(status, 410);
    let path = format!("/api/realtime/command?session={id}");
    let (status, _) = send(&app, "POST", &path, "[1]");
    assert_eq!(status, 400);
    let (status, accepted) = send(&app, "POST", &path, r#"{"action":"ping"}"#);
    assert_eq!(status, 202);
    assert_eq!(
        accepted.get("status").and_then(Json::as_str),
        Some("accepted")
    );
    let pong = event(chunks.next().unwrap());
    assert_eq!(pong.get("type").and_then(Json::as_str), Some("pong"));

    send(&app, "POST", &path, r#"{"action":"runtime_snapshot"}"#);
    let runtime = event(chunks.next().unwrap());
    assert_eq!(
        runtime.get("type").and_then(Json::as_str),
        Some("runtime_mode")
    );
    assert!(runtime
        .get("runtime")
        .and_then(|r| r.get("sniffer"))
        .is_some());

    send(
        &app,
        "POST",
        &path,
        r#"{"action":"get","id":"7","path":"/api/pipeline/config"}"#,
    );
    let got = event(chunks.next().unwrap());
    assert_eq!(got.get("type").and_then(Json::as_str), Some("get_result"));
    assert_eq!(got.get("id").and_then(Json::as_str), Some("7"));
    assert_eq!(got.get("status").and_then(Json::as_i64), Some(200));
    assert_eq!(
        got.get("data")
            .and_then(|d| d.get("persist_mode"))
            .and_then(Json::as_str),
        Some("alerts")
    );
    for (id, route, status) in [("8", "/api/charts/analytics", 501), ("9", "/nope", 404)] {
        let body = format!(r#"{{"action":"get","id":"{id}","path":"{route}"}}"#);
        send(&app, "POST", &path, &body);
        let got = event(chunks.next().unwrap());
        assert_eq!(
            got.get("status").and_then(Json::as_i64),
            Some(status),
            "{route}"
        );
    }

    // A runtime change is broadcast to the stream.
    send(&app, "POST", "/api/runtime/", r#"{"action":"stop"}"#);
    let change = event(chunks.next().unwrap());
    assert_eq!(
        change.get("type").and_then(Json::as_str),
        Some("runtime_mode")
    );

    services.shutdown();
    let close = String::from_utf8(chunks.next().unwrap()).unwrap();
    assert!(
        close.starts_with("event: close\ndata: {\"code\":1001"),
        "{close}"
    );
    assert!(chunks.next().is_none());
    drop(chunks);
    assert_eq!(services.hub().client_count(), 0);
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn foreign_origins_are_refused() {
    let (app, services, data) = runtime_app("origin");
    let request = |method: &str, path: &str, origin: Option<&str>| {
        let mut r = Request::new(method, path)
            .with_client("127.0.0.1:50000".parse().unwrap())
            .with_header("Host", "127.0.0.1:9443")
            .with_header("Authorization", &format!("Bearer {CODE}"))
            .with_body(b"{\"action\":\"stop\"}".to_vec());
        if let Some(origin) = origin {
            r = r.with_header("Origin", origin);
        }
        r
    };
    // A state change from another origin is refused, even with the code.
    let response = app.dispatch(
        &mut request("POST", "/api/runtime/", Some("https://evil.example")),
        false,
    );
    assert_eq!(response.status, 403);
    let body = json(&response.body_text());
    assert_eq!(body.get("code").and_then(Json::as_str), Some("bad_origin"));
    // The console's own origin, or no Origin at all, passes.
    for origin in [Some("https://127.0.0.1:9443"), None] {
        let response = app.dispatch(&mut request("POST", "/api/runtime/", origin), false);
        assert_eq!(response.status, 200, "{origin:?}");
    }
    // Reads stay allowed from anywhere, as in Python.
    let response = app.dispatch(
        &mut request("GET", "/api/runtime/", Some("https://evil.example")),
        false,
    );
    assert_eq!(response.status, 200);
    // The stream refuses another origin before spending the ticket, and
    // never grants cross-origin reads.
    let (_, ticket) = send(&app, "POST", "/api/ws/ticket", "");
    let ticket = ticket
        .get("ticket")
        .and_then(Json::as_str)
        .unwrap()
        .to_string();
    let path = format!("/realtime/stream?ws_ticket={ticket}");
    let response = app.dispatch(
        &mut request("GET", &path, Some("https://evil.example")),
        false,
    );
    assert_eq!(response.status, 403);
    let (status, headers, mut chunks) = open_stream(&app, &format!("?ws_ticket={ticket}"));
    assert_eq!(status, 200);
    assert!(headers.get("access-control-allow-origin").is_none());
    assert!(event(chunks.next().unwrap()).get("session").is_some());
    drop(chunks);
    services.shutdown();
    std::fs::remove_dir_all(data).unwrap();
}

/// Ethernet + IPv4 + UDP/TCP around `payload` (checksums are not checked).
fn ipv4_frame(proto: u8, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut l4 = Vec::new();
    l4.extend(src_port.to_be_bytes());
    l4.extend(dst_port.to_be_bytes());
    if proto == 17 {
        l4.extend(((8 + payload.len()) as u16).to_be_bytes());
        l4.extend([0, 0]);
    } else {
        l4.extend([0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    }
    l4.extend(payload);
    let mut frame = vec![
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 8, 0,
    ];
    frame.extend([0x45, 0]);
    frame.extend(((20 + l4.len()) as u16).to_be_bytes());
    frame.extend([0, 0, 0, 0, 64, proto, 0, 0, 10, 0, 0, 2, 93, 184, 216, 34]);
    frame.extend(l4);
    frame
}

fn seed_capture(data: &std::path::Path) {
    use sniff4hound::decode::{Decoder, LinkType};
    use sniff4hound::packets;
    let config = Config {
        host: "127.0.0.1".parse().unwrap(),
        port: 0,
        data_dir: data.to_path_buf(),
        web_dir: None,
        require_auth: true,
        security_code: Some(CODE.into()),
        db_path: None,
    };
    let store = open_store(&config).unwrap();
    let decoder = Decoder::new(["10.0.0.2".to_string()].into_iter().collect());
    let mut dhcp = vec![0u8; 236];
    dhcp.extend([0x63, 0x82, 0x53, 0x63, 53, 1, 1, 12, 2, b'p', b'c', 0xff]);
    let frames = [
        ipv4_frame(17, 68, 67, &dhcp),
        ipv4_frame(
            6,
            51000,
            80,
            b"GET /login HTTP/1.1\r\nHost: a.example\r\n\r\n",
        ),
    ];
    for frame in frames {
        let packet = decoder
            .parse(
                &frame,
                LinkType::Ethernet,
                "eth0",
                &sniff4hound::store::utc_now(),
            )
            .unwrap();
        packets::register_packet(&store, 1, &packets::Pending::plain(packet.clone())).unwrap();
        packets::record_intel(&store, &packet).unwrap();
    }
}

#[test]
fn history_listings_over_http() {
    use sniff4hound::history::{write_history, ArpEvent, ArpRow, DnsRow};
    let (app, _services, data) = runtime_app("history");
    {
        let config = Config {
            host: "127.0.0.1".parse().unwrap(),
            port: 0,
            data_dir: data.clone(),
            web_dir: None,
            require_auth: true,
            security_code: Some(CODE.into()),
            db_path: None,
        };
        let store = open_store(&config).unwrap();
        let now = sniff4hound::store::utc_now();
        let dns = DnsRow {
            domain: "api.example.co.uk".into(),
            record_type: "A".into(),
            answer: "192.0.2.7".into(),
            source: "dns".into(),
            transport: "udp".into(),
            response_count: 1,
            last_rcode: "NOERROR".into(),
            ttl_min: Some(30),
            ttl_max: Some(30),
            ttl_last: Some(30),
            last_client: "10.0.0.2".into(),
            clients: vec!["10.0.0.2".into()],
            first_seen: now.clone(),
            last_seen: now.clone(),
            ..Default::default()
        };
        let arp = ArpRow {
            ip: "10.0.0.9".into(),
            mac: "00:00:00:aa:bb:cc".into(),
            interface: "eth0".into(),
            packet_count: 2,
            first_seen: now.clone(),
            last_seen: now.clone(),
            ..Default::default()
        };
        let event = ArpEvent {
            kind: "new_device".into(),
            ip: "10.0.0.9".into(),
            mac: "00:00:00:aa:bb:cc".into(),
            detail: "first seen claiming 10.0.0.9".into(),
            occurred_at: now,
            ..Default::default()
        };
        write_history(&store, &[dns], &[arp], &[event]).unwrap();
    }
    let (status, body, headers) = get(&app, "/api/history/dns/?parent=example.co.uk", Some(CODE));
    assert_eq!(status, 200, "{body}");
    assert_eq!(header(&headers, "x-total-available"), "1");
    let row = json(&body).at(0).cloned().unwrap();
    assert_eq!(
        row.get("base_domain").and_then(Json::as_str),
        Some("example.co.uk")
    );
    assert_eq!(row.get("subdomain").and_then(Json::as_str), Some("api"));
    assert_eq!(
        row.get("clients")
            .and_then(|c| c.at(0))
            .and_then(Json::as_str),
        Some("10.0.0.2")
    );
    let (_, body, _) = get(&app, "/api/history/dns/?ip=10.0.0.2&type=a", Some(CODE));
    assert_eq!(json(&body).as_array().map(Vec::len), Some(1));
    let (_, body, _) = get(&app, "/api/history/dns/?rcode=NXDOMAIN", Some(CODE));
    assert_eq!(json(&body).as_array().map(Vec::len), Some(0));

    let (status, body, _) = get(&app, "/api/history/arp/?search=xerox", Some(CODE));
    assert_eq!(status, 200, "{body}");
    let row = json(&body).at(0).cloned().unwrap();
    assert_eq!(
        row.get("mac_vendor").and_then(Json::as_str),
        Some("XEROX CORPORATION")
    );
    assert_eq!(
        row.get("mac_address_kind").and_then(Json::as_str),
        Some("global")
    );
    let (_, body, _) = get(&app, "/api/history/arp/devices/", Some(CODE));
    let device = json(&body).at(0).cloned().unwrap();
    assert_eq!(
        device.get("current_ip").and_then(Json::as_str),
        Some("10.0.0.9")
    );
    let (_, body, _) = get(&app, "/api/history/arp/events/?kind=new_device", Some(CODE));
    let event = json(&body).at(0).cloned().unwrap();
    assert_eq!(
        event
            .get("previous_mac_address_kind")
            .and_then(Json::as_str),
        Some("invalid")
    );
    let (status, _, _) = get(&app, "/api/history/arp/events/?limit=0", Some(CODE));
    assert_eq!(status, 400);
    let (status, _, _) = get(&app, "/api/history/dns/", None);
    assert_eq!(status, 401);
}

fn header<'a>(headers: &'a wsbuilder::Headers, name: &str) -> &'a str {
    headers.get(name).unwrap_or("")
}

#[test]
fn listings_follow_the_python_contract() {
    let (app, services, data) = runtime_app("listings");
    seed_capture(&data);
    let (status, body, headers) = get(&app, "/ports/?limit=1", Some(CODE));
    assert_eq!(status, 200, "{body}");
    let rows = json(&body);
    assert_eq!(rows.as_array().map(Vec::len), Some(1));
    assert_eq!(header(&headers, "x-total-available"), "2");
    assert_eq!(header(&headers, "x-truncated"), "true");
    let first = rows.at(0).unwrap();
    assert_eq!(first.get("proto").and_then(Json::as_str), Some("http"));
    assert_eq!(
        first.get("ip").and_then(Json::as_str),
        Some("93.184.216.34")
    );
    assert!(first.get("raw_packet").is_none());

    let (status, body, _) = get(&app, "/ports/?limit=0", Some(CODE));
    assert_eq!(status, 400, "{body}");
    let (status, _, _) = get(&app, "/ports/?since=forever", Some(CODE));
    assert_eq!(status, 400);
    let (status, _, _) = get(&app, "/ports/", None);
    assert_eq!(status, 401);

    let (_, body, _) = get(&app, "/api/protocols/snapshot/?proto=dhcp", Some(CODE));
    let snap = json(&body);
    assert_eq!(snap.get("protocol").and_then(Json::as_str), Some("dhcp"));
    let totals = snap.get("totals").unwrap();
    assert_eq!(totals.get("frames").and_then(Json::as_i64), Some(1));
    let packet = snap.get("packets").and_then(|p| p.at(0)).unwrap();
    assert_eq!(
        packet.get("dhcp_hostname").and_then(Json::as_str),
        Some("pc")
    );
    let facets = snap.get("facets").and_then(Json::as_array).unwrap();
    assert!(!facets.is_empty());
    let catalog = snap.get("catalog").and_then(Json::as_array).unwrap();
    assert!(catalog.iter().any(|c| {
        c.get("protocol").and_then(Json::as_str) == Some("dhcp")
            && c.get("count").and_then(Json::as_i64) == Some(1)
    }));

    let (status, body, headers) = get(&app, "/api/intel/ips/?scope=public", Some(CODE));
    assert_eq!(status, 200, "{body}");
    let ips = json(&body);
    assert_eq!(ips.as_array().map(Vec::len), Some(1));
    let counts = json(header(&headers, "x-scope-counts"));
    assert_eq!(
        counts
            .get("private")
            .and_then(|c| c.get("addresses"))
            .and_then(Json::as_i64),
        Some(1)
    );
    let (_, body, _) = get(&app, "/api/paths/", Some(CODE));
    assert!(body.contains("/login"), "{body}");
    let (_, body, _) = get(&app, "/api/domains/?search=example", Some(CODE));
    assert!(body.contains("a.example"), "{body}");
    for path in [
        "/banners/",
        "/tags/",
        "/tags/udp/",
        "/targets/",
        "/ports/tcp/",
    ] {
        let (status, body, _) = get(&app, path, Some(CODE));
        assert_eq!(status, 200, "{path}: {body}");
        assert!(json(&body).as_array().is_some(), "{path}");
    }
    services.shutdown();
    std::fs::remove_dir_all(data).unwrap();
}

fn ticket(app: &App) -> String {
    let (_, ticket) = send(app, "POST", "/api/ws/ticket", "");
    ticket
        .get("ticket")
        .and_then(Json::as_str)
        .unwrap()
        .to_string()
}

#[test]
fn feeds_push_their_listing() {
    let (app, services, data) = runtime_app("feeds");
    seed_capture(&data);
    let (status, _, mut chunks) = open_stream(
        &app,
        &format!(
            "?ws_ticket={}&feed=ports&refresh=1&limit=5&proto=all",
            ticket(&app)
        ),
    );
    assert_eq!(status, 200);
    assert_eq!(
        event(chunks.next().unwrap())
            .get("type")
            .and_then(Json::as_str),
        Some("session")
    );
    let subscribed = event(chunks.next().unwrap());
    assert_eq!(
        subscribed.get("type").and_then(Json::as_str),
        Some("feed_subscribed")
    );
    assert_eq!(
        subscribed.get("refresh_ms").and_then(Json::as_i64),
        Some(1000)
    );
    assert_eq!(
        subscribed
            .get("params")
            .and_then(|p| p.get("proto"))
            .and_then(Json::as_str),
        Some("")
    );
    let pushed = event(chunks.next().unwrap());
    assert_eq!(pushed.get("type").and_then(Json::as_str), Some("feed_data"));
    assert_eq!(pushed.get("feed").and_then(Json::as_str), Some("ports"));
    assert_eq!(pushed.get("protocol").and_then(Json::as_str), Some("all"));
    assert_eq!(
        pushed.get("data").and_then(Json::as_array).map(Vec::len),
        Some(2)
    );
    // Packets broadcast to the console do not reach a feed stream.
    services
        .hub()
        .broadcast(&wsbuilder::obj! { "type" => "packet" });
    let again = event(chunks.next().unwrap());
    assert_eq!(again.get("type").and_then(Json::as_str), Some("feed_data"));

    let (_, _, mut ipcat) =
        open_stream(&app, &format!("?ws_ticket={}&feed=ipcatalog", ticket(&app)));
    ipcat.next();
    ipcat.next();
    let frame = event(ipcat.next().unwrap());
    let data_obj = frame.get("data").unwrap();
    assert!(data_obj.get("rows").and_then(Json::as_array).is_some());
    assert!(data_obj
        .get("scope_counts")
        .and_then(|c| c.get("public"))
        .is_some());

    for (query, expected) in [
        ("feed=dashboard", 501),
        ("feed=nope", 404),
        ("feed=ports&since=1y", 400),
    ] {
        let (status, _, _) = open_stream(&app, &format!("?ws_ticket={}&{query}", ticket(&app)));
        assert_eq!(status, expected, "{query}");
    }

    // The main channel's legacy protocol subscription.
    let (_, _, mut main) = open_stream(&app, &format!("?ws_ticket={}", ticket(&app)));
    let id = event(main.next().unwrap())
        .get("session")
        .and_then(Json::as_str)
        .unwrap()
        .to_string();
    main.next(); // welcome
    let path = format!("/api/realtime/command?session={id}");
    send(
        &app,
        "POST",
        &path,
        r#"{"action":"subscribe_protocol_snapshot","proto":"DHCP","interval":0}"#,
    );
    let ack = event(main.next().unwrap());
    assert_eq!(
        ack.get("type").and_then(Json::as_str),
        Some("protocol_snapshot_subscribed")
    );
    assert_eq!(ack.get("protocol").and_then(Json::as_str), Some("dhcp"));
    assert_eq!(ack.get("interval").and_then(Json::as_f64), Some(1.0));
    let snap = event(main.next().unwrap());
    assert_eq!(
        snap.get("type").and_then(Json::as_str),
        Some("protocol_snapshot")
    );
    assert_eq!(
        snap.get("snapshot")
            .and_then(|s| s.get("totals"))
            .and_then(|t| t.get("frames"))
            .and_then(Json::as_i64),
        Some(1)
    );
    send(
        &app,
        "POST",
        &path,
        r#"{"action":"unsubscribe_protocol_snapshot"}"#,
    );
    let mut kinds = Vec::new();
    for _ in 0..3 {
        let kind = event(main.next().unwrap())
            .get("type")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        let done = kind == "protocol_snapshot_unsubscribed";
        kinds.push(kind);
        if done {
            break;
        }
    }
    assert!(
        kinds.contains(&"protocol_snapshot_unsubscribed".to_string()),
        "{kinds:?}"
    );
    services.shutdown();
    std::fs::remove_dir_all(data).unwrap();
}

#[test]
fn local_socket_pairs_a_browser_without_the_code() {
    let data = temp_dir("pairing");
    let config = Config {
        host: "127.0.0.1".parse().unwrap(),
        port: 0,
        data_dir: data.clone(),
        web_dir: None,
        require_auth: true,
        security_code: Some(CODE.into()),
        db_path: None,
    };
    let (app, services) =
        build_runtime(&config, CODE.into(), open_store(&config).unwrap()).unwrap();
    let app = app.finalize();
    services.attach(&app);
    let socket = services.serve_local(&config).expect("local socket");
    // The desktop shell gets the code from the socket instead of the file.
    let code = sniff4hound::local::request(&socket, "code").unwrap();
    assert_eq!(code.get("code").and_then(Json::as_str), Some(CODE));
    let status = sniff4hound::local::request(&socket, "status").unwrap();
    assert_eq!(status.get("exposed").and_then(Json::as_bool), Some(false));
    let pair = sniff4hound::local::request(&socket, "pair").unwrap();
    let pairing = pair
        .get("pairing_code")
        .and_then(Json::as_str)
        .unwrap()
        .to_string();
    assert_ne!(pairing, CODE);
    // On its own the pairing code opens nothing...
    assert_eq!(get(&app, "/api/runtime/", Some(&pairing)).0, 401);
    // ...it is spent once for a session token.
    let (status, body, _) = get(&app, "/api/auth/session", Some(&pairing));
    assert_eq!(status, 200);
    let body = json(&body);
    assert_eq!(
        body.get("authenticated").and_then(Json::as_bool),
        Some(true)
    );
    let session = body
        .get("session_token")
        .and_then(Json::as_str)
        .unwrap()
        .to_string();
    assert_eq!(get(&app, "/api/runtime/", Some(&session)).0, 200);
    let again = json(&get(&app, "/api/auth/session", Some(&pairing)).1);
    assert_eq!(
        again.get("authenticated").and_then(Json::as_bool),
        Some(false)
    );
    services.shutdown();
    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn monitors_rulesets_and_alerts_over_http() {
    use sniff4hound::decode::{Decoder, LinkType};
    use sniff4hound::detect::Hit;
    use sniff4hound::packets;
    let (app, data) = app("monitors", true);
    let body = r#"{"id":"custom-evil","name":"Evil marker","match":{"payload_contains":["evilmarker"]},"action":{"severity":"high","label":"Evil"}}"#;
    let (status, saved) = send(&app, "POST", "/api/monitors/", body);
    assert_eq!(status, 200, "{}", saved.dump());
    assert_eq!(saved.get("source").and_then(Json::as_str), Some("custom"));
    let (status, bad) = send(
        &app,
        "POST",
        "/api/monitors/",
        r#"{"name":"empty","match":{}}"#,
    );
    assert_eq!(status, 400, "{}", bad.dump());

    let (status, text, headers) = get(&app, "/api/monitors/?q=evil", Some(CODE));
    assert_eq!(status, 200);
    assert_eq!(json(&text).as_array().unwrap().len(), 1);
    assert_eq!(headers.get("X-Total-Available"), Some("1"));
    let (_, text, _) = get(&app, "/api/monitors/?metadata=1&enabled=true", Some(CODE));
    assert_eq!(
        json(&text).get("total_available").and_then(Json::as_i64),
        Some(1)
    );
    let (status, _, _) = get(&app, "/api/monitors/?enabled=maybe", Some(CODE));
    assert_eq!(status, 400);
    let (status, _, _) = get(&app, "/api/monitors/?id=nope", Some(CODE));
    assert_eq!(status, 404);

    let (status, off) = send(
        &app,
        "POST",
        "/api/monitors/toggle",
        r#"{"id":"custom-evil","enabled":false}"#,
    );
    assert_eq!(status, 200);
    assert_eq!(off.get("enabled"), Some(&Json::Bool(false)));
    let (status, _) = send(
        &app,
        "POST",
        "/api/monitors/toggle",
        r#"{"id":"custom-evil"}"#,
    );
    assert_eq!(status, 400);
    send(
        &app,
        "POST",
        "/api/monitors/toggle",
        r#"{"id":"custom-evil","enabled":true}"#,
    );

    let (status, config) = send(
        &app,
        "POST",
        "/api/monitors/config",
        r#"{"min_severity":"medium"}"#,
    );
    assert_eq!(status, 200, "{}", config.dump());
    assert_eq!(
        config.get("min_severity").and_then(Json::as_str),
        Some("medium")
    );
    let (status, _) = send(&app, "POST", "/api/monitors/config", "{}");
    assert_eq!(status, 400);

    let rule =
        r#"{"id":"rule-evil","name":"Evil rule","match":{"payload_contains":["evilmarker"]}}"#;
    assert_eq!(
        send(&app, "POST", "/api/catalog/banner-rules/", rule).0,
        200
    );
    let (_, text, _) = get(&app, "/api/catalog/banner-rules/", Some(CODE));
    assert!(text.contains("rule-evil"));
    assert_eq!(
        send(
            &app,
            "DELETE",
            "/api/catalog/banner-rules/",
            r#"{"id":"rule-evil"}"#
        )
        .0,
        200
    );
    assert_eq!(
        send(&app, "DELETE", "/api/catalog/banner-rules/", "{}").0,
        400
    );

    // A stored alert, tagged as the sniffer tags one.
    {
        let config = Config {
            host: "127.0.0.1".parse().unwrap(),
            port: 0,
            data_dir: data.clone(),
            web_dir: None,
            require_auth: true,
            security_code: Some(CODE.into()),
            db_path: None,
        };
        let store = open_store(&config).unwrap();
        let decoder = Decoder::new(Default::default());
        let packet = decoder
            .parse(
                &ipv4_frame(6, 51000, 4444, b"hello evilmarker here"),
                LinkType::Ethernet,
                "eth0",
                &sniff4hound::store::utc_now(),
            )
            .unwrap();
        let hit = Hit {
            monitor_id: "custom-evil".into(),
            monitor_name: "Evil marker".into(),
            tag: "custom-evil".into(),
            label: "Evil".into(),
            severity: "high".into(),
            detail: String::new(),
        };
        let tags = packets::detection_tags(&packet, &[], &[hit]);
        let item = packets::Pending {
            packet,
            tags,
            rule_hits: vec![],
            raw: true,
        };
        packets::register_packet(&store, 1, &item).unwrap();
    }
    let (status, text, headers) = get(
        &app,
        "/api/alerts/recent?severity=high,critical",
        Some(CODE),
    );
    assert_eq!(status, 200);
    let alerts = json(&text);
    assert_eq!(alerts.as_array().unwrap().len(), 1, "{text}");
    assert_eq!(
        alerts
            .at(0)
            .unwrap()
            .get("monitor_id")
            .and_then(Json::as_str),
        Some("custom-evil")
    );
    assert_eq!(
        alerts.at(0).unwrap().get("detail").and_then(Json::as_str),
        Some("")
    );
    assert_eq!(headers.get("X-Total-Available"), Some("1"));
    let (_, text, _) = get(&app, "/api/alerts/recent?severity=low", Some(CODE));
    assert_eq!(json(&text).as_array().unwrap().len(), 0);

    let (status, text, _) = get(
        &app,
        "/api/monitors/packets/?monitor_id=custom-evil",
        Some(CODE),
    );
    assert_eq!(status, 200, "{text}");
    let rows = json(&text);
    let row = rows.at(0).unwrap();
    assert_eq!(
        row.get("matched_value").and_then(Json::as_str),
        Some("evilmarker")
    );
    assert!(row.get("raw_packet").is_none());
    assert!(!row
        .get("payload_hex")
        .and_then(Json::as_str)
        .unwrap()
        .is_empty());
    assert_eq!(get(&app, "/api/monitors/packets/", Some(CODE)).0, 400);
    assert_eq!(
        get(&app, "/api/monitors/packets/?monitor_id=nope", Some(CODE)).0,
        400
    );

    let (_, text, _) = get(&app, "/api/monitors/traffic/", Some(CODE));
    let traffic = json(&text);
    assert_eq!(
        traffic
            .get("stats")
            .unwrap()
            .get("custom")
            .and_then(Json::as_i64),
        Some(1)
    );
    let monitors = traffic.get("monitors").unwrap();
    assert_eq!(
        monitors
            .at(0)
            .unwrap()
            .get("match_count")
            .and_then(Json::as_i64),
        Some(1)
    );
    let (_, text, _) = get(&app, "/api/monitors/?id=custom-evil", Some(CODE));
    assert_eq!(
        json(&text).get("match_count").and_then(Json::as_i64),
        Some(1)
    );
    let (_, text, _) = get(&app, "/api/monitors/stats", Some(CODE));
    assert_eq!(json(&text).get("total").and_then(Json::as_i64), Some(1));

    // Exports: the alert grouped once, found by its exact address.
    let (status, text, _) = get(&app, "/api/export/", Some(CODE));
    assert_eq!(status, 200, "{text}");
    let index = json(&text);
    assert!(index.get("fields").unwrap().get("flows").is_some());
    let (status, text, headers) = get(
        &app,
        "/api/export/alerts?format=csv&search=93.184.216.34",
        Some(CODE),
    );
    assert_eq!(status, 200, "{text}");
    assert_eq!(headers.get("Content-Type"), Some("text/csv; charset=utf-8"));
    assert!(headers
        .get("Content-Disposition")
        .unwrap()
        .starts_with("attachment; filename=\"sniff4hound-alerts-"));
    assert_eq!(text.lines().count(), 2, "{text}");
    assert!(text.contains("custom-evil"), "{text}");
    let (_, text, _) = get(&app, "/api/export/alerts?search=93.184.216.3", Some(CODE));
    assert_eq!(json(&text).get("count").and_then(Json::as_i64), Some(0));
    let (status, _, _) = get(&app, "/api/export/alerts?search=bad..domain", Some(CODE));
    assert_eq!(status, 400);
    assert_eq!(
        get(&app, "/api/export/alerts?format=xml", Some(CODE)).0,
        400
    );
    for dataset in ["endpoints", "flows", "domains"] {
        let (status, text, _) = get(&app, &format!("/api/export/{dataset}"), Some(CODE));
        assert_eq!(status, 200, "{dataset}: {text}");
        let body = json(&text);
        assert_eq!(body.get("dataset").and_then(Json::as_str), Some(dataset));
        assert_eq!(body.get("partial").and_then(Json::as_bool), Some(false));
        assert!(body.get("rows").and_then(Json::as_array).is_some());
    }
    let (_, text, _) = get(&app, "/api/export/endpoints", Some(CODE));
    let endpoints = json(&text);
    let rows = endpoints.get("rows").and_then(Json::as_array).unwrap();
    let remote = rows
        .iter()
        .find(|r| r.get("ip").and_then(Json::as_str) == Some("93.184.216.34"))
        .expect("endpoint row");
    assert_eq!(remote.get("alert_count").and_then(Json::as_i64), Some(1));
    assert_eq!(
        remote.get("max_severity").and_then(Json::as_str),
        Some("high")
    );

    assert_eq!(
        send(&app, "DELETE", "/api/monitors/", r#"{"id":"custom-evil"}"#).0,
        200
    );
    assert_eq!(send(&app, "DELETE", "/api/monitors/", "{}").0, 400);
}

#[test]
fn log_settings_and_tail() {
    let (app, data) = app("logs", true);
    let (status, text, _) = get(&app, "/api/logs/config", Some(CODE));
    assert_eq!(status, 200);
    assert_eq!(
        text,
        r#"{"level":"INFO","max_mb":20,"backups":5,"retention_days":14,"slow_ms":200}"#
    );
    let (status, body) = send(
        &app,
        "POST",
        "/api/logs/config",
        r#"{"level":"debug","backups":"3"}"#,
    );
    assert_eq!(status, 200, "{}", body.dump());
    assert_eq!(body.get("level").and_then(Json::as_str), Some("DEBUG"));
    assert_eq!(body.get("backups").and_then(Json::as_i64), Some(3));
    let (_, text, _) = get(&app, "/api/logs/config", Some(CODE));
    assert!(text.contains(r#""backups":3"#), "{text}");
    for bad in [
        r#"{"level":"TRACE"}"#,
        r#"{"max_mb":0}"#,
        r#"{"slow_ms":true}"#,
        r#"{"backups":"x"}"#,
    ] {
        assert_eq!(send(&app, "POST", "/api/logs/config", bad).0, 400, "{bad}");
    }

    sniff4hound::logs::init(&data.join("logs"), &Default::default()).unwrap();
    sniff4hound::logs::emit(
        sniff4hound::logs::Level::Warning,
        "sniff4hound::sniffer",
        1,
        "capture marker".into(),
        Vec::new(),
    );
    sniff4hound::log_info!("web marker");
    let (status, text, _) = get(&app, "/api/logs/tail?source=capture&lines=50", Some(CODE));
    assert_eq!(status, 200, "{text}");
    assert!(text.contains("capture marker"), "{text}");
    assert!(!text.contains("web marker"), "{text}");
    let (_, text, _) = get(&app, "/api/logs/tail?source=web&level=WARNING", Some(CODE));
    assert!(!text.contains("web marker"), "{text}");
    let (_, text, _) = get(&app, "/api/logs/tail", Some(CODE));
    let tail = json(&text);
    assert_eq!(tail.get("source").and_then(Json::as_str), Some("web"));
    assert!(text.contains("web marker"), "{text}");
    assert_eq!(get(&app, "/api/logs/tail?source=bad", Some(CODE)).0, 400);
    assert_eq!(get(&app, "/api/logs/tail?level=TRACE", Some(CODE)).0, 400);
    assert!(data.join("logs/web.ndjson").exists());
}
