//! Sniff4Hound runtime in Rust, built only on `wsbuilder`.
//!
//! It replaces the retired Python runtime and keeps its HTTP contract and
//! SQLite schema, so the Vue console and an existing database keep working;
//! see `docs/rust-migration.md` for progress.

pub mod api;
pub mod auth;
pub mod config;
pub mod error;
pub mod fsutil;
pub mod lists;
pub mod retention;
pub mod settings;
pub mod store;
pub mod tls_store;
pub mod web;

use std::sync::Arc;

use wsbuilder::App;

use crate::api::State;
use crate::auth::Auth;
use crate::config::{Config, OPERATOR_GROUP};
use crate::web::WebRoot;

/// Security code for this run: the configured one, or a fresh one written
/// to `<data>/security-code` (0640, group `sniff4hound`) for the desktop shell.
pub fn prepare_security_code(config: &Config) -> Result<String, String> {
    if let Some(code) = &config.security_code {
        return Ok(code.clone());
    }
    let code = auth::generate_code();
    let path = config.security_code_path();
    fsutil::write_with_mode(&path, format!("{code}\n").as_bytes(), 0o640)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    fsutil::share_with_group(&path, OPERATOR_GROUP);
    Ok(code)
}

/// Opens the database and, once, converts an old `auto_vacuum=NONE` file.
pub fn open_store(config: &Config) -> Result<store::Store, String> {
    let store = store::Store::open(&config.database_path())?;
    let migration = retention::ensure_incremental_autovacuum(&store);
    if migration.get("state").and_then(wsbuilder::Json::as_str) == Some("compacted") {
        eprintln!(
            "[sniff4hound] base convertida a auto_vacuum=INCREMENTAL: {}",
            migration.dump()
        );
    }
    Ok(store)
}

/// Builds the app (routes + TLS) without binding a socket.
pub fn build_app(config: &Config, code: String) -> Result<App, String> {
    build_app_with(config, code, open_store(config)?)
}

/// [`build_app`] on an already open store (shared with the retention sweep).
pub fn build_app_with(config: &Config, code: String, store: store::Store) -> Result<App, String> {
    let ca = tls_store::load_or_create_ca(&config.tls_dir())?;
    let ca_pem = ca.certificate_pem().to_string();
    let web = match &config.web_dir {
        Some(dir) => match WebRoot::new(dir) {
            Ok(web) => Some(web),
            Err(err) => {
                eprintln!("[sniff4hound] consola web desactivada: {err}");
                None
            }
        },
        None => None,
    };
    let state = Arc::new(State {
        auth: Auth::new(code, config.require_auth),
        store,
        honeypot_events: config.honeypot_events_path(),
        ca_pem,
        web,
        mode: "sniffer".into(),
    });
    let mut app = App::new();
    app.enable_tls_with(tls_store::manager_options(config, ca))?;
    api::register(&mut app, &state);
    Ok(app)
}
