use std::process::ExitCode;

use sniff4hound::config::Config;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use sniff4hound::{api, build_app_with, open_store, prepare_security_code, retention, tls_store};

const USAGE: &str = "Uso: sniff4hound [serve|ca-path|url|version|help]

  serve     Inicia el runtime HTTPS (por defecto).
  ca-path   Muestra la ruta de la CA local que firma el certificado.
  url       Muestra la URL de la consola.
  version   Muestra la versión.

Variables: SNIFF4HOUND_HOST, SNIFF4HOUND_PORT, SNIFF4HOUND_DATA_DIR,
SNIFF4HOUND_WEB_DIR, SNIFF4HOUND_REQUIRE_AUTH, SNIFF4HOUND_SECURITY_CODE,
SNIFF4HOUND_DB_PATH, SNIFF4HOUND_RETENTION_DAYS, SNIFF4HOUND_RETENTION_ALERT_DAYS,
SNIFF4HOUND_RETENTION_MAX_PACKETS, SNIFF4HOUND_RETENTION_INTERVAL_SECONDS.";

fn serve(config: Config) -> Result<(), String> {
    let code = prepare_security_code(&config)?;
    let store = open_store(&config)?;
    let stop = Arc::new(AtomicBool::new(false));
    let sweeper = retention::spawn_sweeper(
        store.clone(),
        config.honeypot_events_path(),
        Arc::clone(&stop),
    );
    let app = build_app_with(&config, code, store)?;
    let addr = std::net::SocketAddr::new(config.host, config.port);
    eprintln!(
        "[sniff4hound] runtime Rust {} en {}",
        api::VERSION,
        config.base_url()
    );
    eprintln!(
        "[sniff4hound] CA local: {}",
        tls_store::ca_files(&config.tls_dir()).cert.display()
    );
    if config.require_auth && config.security_code.is_none() {
        eprintln!(
            "[sniff4hound] código de seguridad en {}",
            config.security_code_path().display()
        );
    }
    let result = app
        .run(addr)
        .map_err(|e| format!("no se pudo escuchar en {addr}: {e}"));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = sweeper.join();
    result
}

fn main() -> ExitCode {
    let command = std::env::args().nth(1).unwrap_or_else(|| "serve".into());
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(err) => {
            eprintln!("sniff4hound: {err}");
            return ExitCode::from(2);
        }
    };
    let result = match command.as_str() {
        "serve" => serve(config),
        "ca-path" => {
            println!("{}", tls_store::ca_files(&config.tls_dir()).cert.display());
            Ok(())
        }
        "url" => {
            println!("{}/", config.base_url());
            Ok(())
        }
        "version" | "--version" | "-V" => {
            println!("sniff4hound {}", api::VERSION);
            Ok(())
        }
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(format!("comando desconocido: {other}\n\n{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("sniff4hound: {err}");
            ExitCode::FAILURE
        }
    }
}
