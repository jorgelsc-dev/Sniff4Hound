use std::process::ExitCode;

use sniff4hound::config::Config;
use sniff4hound::{api, build_app, prepare_security_code, tls_store};

const USAGE: &str = "Uso: sniff4hound [serve|ca-path|url|version|help]

  serve     Inicia el runtime HTTPS (por defecto).
  ca-path   Muestra la ruta de la CA local que firma el certificado.
  url       Muestra la URL de la consola.
  version   Muestra la versión.

Variables: SNIFF4HOUND_HOST, SNIFF4HOUND_PORT, SNIFF4HOUND_DATA_DIR,
SNIFF4HOUND_WEB_DIR, SNIFF4HOUND_REQUIRE_AUTH, SNIFF4HOUND_SECURITY_CODE.";

fn serve(config: Config) -> Result<(), String> {
    let code = prepare_security_code(&config)?;
    let app = build_app(&config, code)?;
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
    app.run(addr)
        .map_err(|e| format!("no se pudo escuchar en {addr}: {e}"))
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
