use std::path::PathBuf;
use std::sync::Arc;

use sniff4hound::build_app;
use sniff4hound::config::Config;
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
