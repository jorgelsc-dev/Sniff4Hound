//! Sniff4Hound runtime in Rust, built only on `wsbuilder`.
//!
//! It replaces the retired Python runtime and keeps its HTTP contract and
//! SQLite schema, so the Vue console and an existing database keep working;
//! see `docs/rust-migration.md` for progress.

pub mod ahocorasick;
pub mod alerts;
pub mod anomaly;
pub mod api;
pub mod appdecode;
pub mod auth;
pub mod capture;
pub mod config;
pub mod decode;
pub mod detect;
pub mod domains;
pub mod error;
pub mod facets;
pub mod feeds;
pub mod fsutil;
pub mod history;
pub mod listings;
pub mod lists;
pub mod local;
pub mod macvendor;
pub mod monitors;
pub mod netutil;
pub mod packets;
pub mod realtime;
pub mod retention;
pub mod rules;
pub mod runtime;
pub mod settings;
pub mod sniffer;
pub mod store;
pub mod text;
pub mod tls_store;
pub mod web;

use std::sync::{Arc, OnceLock};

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
    build_runtime(config, code, store).map(|(app, _)| app)
}

/// What runs beside the HTTP server: capture engines and realtime clients.
pub struct Services {
    state: Arc<State>,
}

impl Services {
    /// Lets realtime `get` actions run API routes on the finished app.
    pub fn attach(&self, app: &Arc<App>) {
        let _ = self.state.app.set(Arc::downgrade(app));
    }

    pub fn runtime(&self) -> &Arc<runtime::Runtime> {
        &self.state.runtime
    }

    pub fn hub(&self) -> &Arc<realtime::Hub> {
        &self.state.hub
    }

    /// Starts the focused engine when `SNIFF4HOUND_CAPTURE_AUTO_START` is
    /// on, and resumes capture if it was running when the service last
    /// stopped, so `apt upgrade` or a reboot does not leave the sensor idle.
    /// If a selected interface is not up yet, it waits for it (up to
    /// [`RESUME_WAIT`]) instead of capturing on every interface; any
    /// operator action meanwhile cancels the wait.
    pub fn auto_start(&self) {
        let runtime = Arc::clone(&self.state.runtime);
        let generation = runtime.operator_generation();
        if !matches!(
            runtime.try_auto_start(generation),
            runtime::AutoStart::Waiting(_)
        ) {
            return;
        }
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + RESUME_WAIT;
            loop {
                for _ in 0..50 {
                    if runtime.is_shutting_down() {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                match runtime.try_auto_start(generation) {
                    runtime::AutoStart::Waiting(missing)
                        if std::time::Instant::now() >= deadline =>
                    {
                        eprintln!(
                            "[sniff4hound] no se inicia la captura: {missing}; elige las interfaces en la consola"
                        );
                        return;
                    }
                    runtime::AutoStart::Waiting(_) => {}
                    _ => return,
                }
            }
        });
    }

    /// Opens the local control socket ([`local`]) for the desktop shell and
    /// the CLI. A failure is reported, not fatal: the console still works
    /// with the code typed in.
    pub fn serve_local(&self, config: &Config) -> Option<std::path::PathBuf> {
        let path = local::server_socket_path(&config.data_dir);
        let state = Arc::clone(&self.state);
        let urls = console_urls(config);
        let exposed = !config.host.is_loopback();
        let handler: Arc<local::Handler> = Arc::new(move |command: &str| {
            let auth = &state.auth;
            let urls = || wsbuilder::Json::Array(urls.iter().map(|u| u.as_str().into()).collect());
            Some(match command {
                "code" => wsbuilder::obj! {
                    "status" => "ok",
                    "require_auth" => auth.require_auth(),
                    "code" => auth.code(),
                },
                "pair" => match auth.issue_pairing_code() {
                    Some(code) => wsbuilder::obj! {
                        "status" => "ok",
                        "pairing_code" => code,
                        "expires_in" => auth::PAIRING_TTL.as_secs() as i64,
                        "exposed" => exposed,
                        "urls" => urls(),
                        "ca_path" => api::PUBLIC_CA_PATH,
                    },
                    None => wsbuilder::obj! {
                        "status" => "error",
                        "code" => "auth_disabled",
                        "message" => "La autenticación está desactivada (SNIFF4HOUND_REQUIRE_AUTH=0): no hace falta código.",
                    },
                },
                "status" => wsbuilder::obj! {
                    "status" => "ok",
                    "version" => api::VERSION,
                    "require_auth" => auth.require_auth(),
                    "exposed" => exposed,
                    "urls" => urls(),
                },
                _ => return None,
            })
        });
        match local::serve(&path, handler) {
            Ok(()) => Some(path),
            Err(err) => {
                eprintln!(
                    "[sniff4hound] socket local desactivado ({}): {err}",
                    path.display()
                );
                None
            }
        }
    }

    /// Stops capture and ends every realtime stream.
    pub fn shutdown(&self) {
        self.state.hub.close_all();
        self.state.runtime.shutdown();
    }
}

/// Addresses another machine can open the console at: the bound one, or
/// every routable local address for a wildcard bind.
pub fn console_urls(config: &Config) -> Vec<String> {
    if !config.host.is_unspecified() {
        return vec![format!("{}/", config.base_url())];
    }
    let mut addrs: Vec<std::net::IpAddr> = netutil::local_addresses()
        .iter()
        .filter_map(|a| a.parse().ok())
        .filter(|ip: &std::net::IpAddr| match ip {
            std::net::IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local(),
            std::net::IpAddr::V6(v6) => {
                config.host.is_ipv6() && !v6.is_loopback() && (v6.segments()[0] & 0xffc0) != 0xfe80
            }
        })
        .collect();
    addrs.sort_by_key(|ip| (ip.is_ipv6(), *ip));
    let urls: Vec<String> = addrs
        .into_iter()
        .map(|ip| {
            let mut c = config.clone();
            c.host = ip;
            format!("{}/", c.base_url())
        })
        .collect();
    if urls.is_empty() {
        vec![format!("{}/", config.base_url())]
    } else {
        urls
    }
}

/// How long an automatic start waits for a selected interface to appear.
pub const RESUME_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Mode from `SNIFF4HOUND_RUNTIME_MODE` (or `SNIFF4HOUND_MODE`).
fn configured_mode() -> String {
    std::env::var("SNIFF4HOUND_RUNTIME_MODE")
        .or_else(|_| std::env::var("SNIFF4HOUND_MODE"))
        .unwrap_or_else(|_| "sniffer".into())
}

/// [`build_app_with`], also returning the [`Services`] to run and stop.
pub fn build_runtime(
    config: &Config,
    code: String,
    store: store::Store,
) -> Result<(App, Services), String> {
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
    let hub = Arc::new(realtime::Hub::new());
    let sniffer = Arc::new(sniffer::Sniffer::new(
        store.clone(),
        Arc::clone(&hub),
        sniffer::SnifferOptions::from_env(config.port),
    ));
    let runtime = Arc::new(runtime::Runtime::new(
        store.clone(),
        Arc::clone(&hub),
        sniffer,
        &configured_mode(),
        sniffer::env_bool("SNIFF4HOUND_CAPTURE_AUTO_START", false),
    ));
    let state = Arc::new(State {
        auth: Auth::new(code, config.require_auth),
        store,
        honeypot_events: config.honeypot_events_path(),
        ca_pem,
        web,
        runtime,
        hub,
        app: OnceLock::new(),
    });
    let mut app = App::new();
    app.enable_tls_with(tls_store::manager_options(config, ca))?;
    api::register(&mut app, &state);
    Ok((app, Services { state }))
}
