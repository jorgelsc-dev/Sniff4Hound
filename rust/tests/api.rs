use std::path::PathBuf;
use std::sync::Arc;

use sniff4hound::build_app;
use sniff4hound::config::Config;
use wsbuilder::{App, Json, Request};

const CODE: &str = "Ab3dEf7h";

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("s4h-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn app(name: &str, require_auth: bool) -> (Arc<App>, PathBuf) {
    let data = temp_dir(name);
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
        json(&body).get("error").and_then(Json::as_str),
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
