//! HTTP routes. Each one ported from the retired Python `app.py` keeps its
//! response shape; `/api/*` paths not ported yet answer `501` (after auth)
//! so the console shows a clear error instead of a silent 404.

use std::sync::Arc;

use wsbuilder::{arr, obj, App, Json, Request, Response};

use crate::auth::{error, Auth};
use crate::web::{secure, WebRoot};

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
];

pub struct State {
    pub auth: Auth,
    pub ca_pem: String,
    pub web: Option<WebRoot>,
    pub mode: String,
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
            None => handler(&state, request),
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
                "message" => format!("Sniff4Hound is running in {} mode", s.mode),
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

    let fallback_state = Arc::clone(state);
    app.fallback(move |request: &Request| {
        if is_api_path(&request.path) {
            let response = fallback_state.auth.guard(request).unwrap_or_else(|| {
                error(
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
