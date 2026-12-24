use std::io::{IsTerminal, Write};
use std::process::ExitCode;

use sniff4hound::config::{self, Config};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use sniff4hound::{
    api, build_runtime, local, open_store, prepare_security_code, retention, tls_store,
};
use wsbuilder::{Json, Server, ServerConfig};

const USAGE: &str = "Uso: sniff4hound [comando]

Sin comando, en una terminal, muestra un menú con estas opciones.

  pair      Código temporal (10 min, un solo uso) para vincular otro navegador o equipo.
  code      Muestra el código de seguridad actual del servicio.
  status    Estado del servicio: versión, URL y si está expuesto a la red.
  open      Abre la aplicación de escritorio.
  url       Muestra la URL de la consola.
  ca-path   Muestra la ruta de la CA local que firma el certificado.
  version   Muestra la versión.
  serve     Inicia el runtime HTTPS (lo usa el servicio sniff4hound).

pair, code y status hablan con el servicio por su socket local: tu usuario
debe estar en el grupo sniff4hound (no hace falta volver a iniciar sesión).

Variables: SNIFF4HOUND_HOST, SNIFF4HOUND_PORT, SNIFF4HOUND_DATA_DIR,
SNIFF4HOUND_WEB_DIR, SNIFF4HOUND_REQUIRE_AUTH, SNIFF4HOUND_SECURITY_CODE,
SNIFF4HOUND_LOCAL_SOCKET, SNIFF4HOUND_DB_PATH, SNIFF4HOUND_RETENTION_DAYS,
SNIFF4HOUND_RETENTION_ALERT_DAYS, SNIFF4HOUND_RETENTION_MAX_PACKETS,
SNIFF4HOUND_RETENTION_INTERVAL_SECONDS, SNIFF4HOUND_RUNTIME_MODE,
SNIFF4HOUND_CAPTURE_AUTO_START, SNIFF4HOUND_CAPTURE_INTERFACES,
SNIFF4HOUND_PROMISCUOUS, SNIFF4HOUND_CAPTURE_BUFFER_BYTES, SNIFF4HOUND_POLL_TIMEOUT.";

const MENU: [(&str, &str); 6] = [
    (
        "pair",
        "Obtener un código temporal para vincular otro equipo",
    ),
    ("code", "Ver el código de seguridad actual"),
    ("status", "Ver el estado del servicio"),
    ("open", "Abrir la aplicación de escritorio"),
    ("url", "Ver la URL de la consola"),
    ("help", "Ayuda y comandos"),
];

/// Python `seed_default_monitors`: the built-in catalog and rulesets,
/// a no-op once this binary's catalog is in the database.
fn seed_catalog(store: &sniff4hound::store::Store) {
    let started = std::time::Instant::now();
    match sniff4hound::monitors::seed(store) {
        Ok(r) if r.skipped => {}
        Ok(r) => sniff4hound::log_info!(
            "catálogo integrado: {} nuevos, {} actualizados, {} retirados, {} reglas ({} ms)",
            r.inserted,
            r.updated,
            r.pruned,
            r.rulesets,
            started.elapsed().as_millis()
        ),
        Err(err) => sniff4hound::log_error!("no se pudo sembrar el catálogo de monitores: {err}"),
    }
    release_freed_memory();
}

/// Parsing the bundled catalog peaks at a few hundred MB; glibc keeps that
/// heap after it is freed unless asked to hand it back.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn release_freed_memory() {
    extern "C" {
        fn malloc_trim(pad: usize) -> i32;
    }
    // SAFETY: glibc's malloc_trim only returns free heap pages to the OS.
    unsafe {
        malloc_trim(0);
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn release_freed_memory() {}

/// The runtime's NDJSON log (`/api/logs/*`); stderr alone if it cannot start.
fn start_log(config: &Config, store: &sniff4hound::store::Store) {
    let dir = sniff4hound::logs::default_dir(&config.data_dir);
    let settings = sniff4hound::logs::config(store).unwrap_or_default();
    if let Err(err) = sniff4hound::logs::init(&dir, &settings) {
        eprintln!("[sniff4hound] log en {} desactivado: {err}", dir.display());
    }
}

fn serve(config: Config) -> Result<(), String> {
    let code = prepare_security_code(&config)?;
    let store = open_store(&config)?;
    start_log(&config, &store);
    seed_catalog(&store);
    let stop = Arc::new(AtomicBool::new(false));
    let sweeper = retention::spawn_sweeper(
        store.clone(),
        config.honeypot_events_path(),
        Arc::clone(&stop),
    );
    let (app, services) = build_runtime(&config, code, store)?;
    let addr = std::net::SocketAddr::new(config.host, config.port);
    let app = app.finalize();
    services.attach(&app);
    let server = Server::bind(app, addr, ServerConfig::default())
        .map_err(|e| format!("no se pudo escuchar en {addr}: {e}"))?;
    server.install_signal_handlers();
    sniff4hound::log_info!("runtime Rust {} en {}", api::VERSION, config.base_url());
    // The CA and security-code locations go only to stderr (the journal):
    // the file log is readable through /api/logs/tail.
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
    let socket = services.serve_local(&config);
    services.auto_start();
    // On a stop signal, end the realtime streams and capture first: the
    // server waits for open connections before it returns.
    let handle = server.stop_handle();
    let services = Arc::new(services);
    let watcher = {
        let services = Arc::clone(&services);
        std::thread::spawn(move || {
            while !handle.is_stopped() {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            services.shutdown();
        })
    };
    let result = server
        .serve_forever()
        .map_err(|e| format!("el servidor falló: {e}"));
    let _ = watcher.join();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = sweeper.join();
    if let Some(path) = socket {
        let _ = std::fs::remove_file(path);
    }
    result
}

/// Asks the running service; the error is ready to print.
fn ask(config: &Config, command: &str) -> Result<Json, String> {
    let path = local::client_socket_path(&config.data_dir);
    let reply = local::request(&path, command)?;
    if reply.get("status").and_then(Json::as_str) == Some("ok") {
        Ok(reply)
    } else {
        Err(reply
            .get("message")
            .and_then(Json::as_str)
            .unwrap_or("el servicio rechazó la petición")
            .to_string())
    }
}

fn urls_of(reply: &Json) -> Vec<String> {
    reply
        .get("urls")
        .and_then(Json::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Json::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

const EXPOSE_HINT: &str =
    "Solo escucha en este equipo. Para vincular otro, cambia SNIFF4HOUND_HOST en
/etc/default/sniff4hound (por ejemplo 0.0.0.0) y reinicia: sudo systemctl restart sniff4hound";

fn pair(config: &Config) -> Result<(), String> {
    let reply = ask(config, "pair")?;
    let code = reply
        .get("pairing_code")
        .and_then(Json::as_str)
        .unwrap_or("");
    let minutes = reply
        .get("expires_in")
        .and_then(Json::as_i64)
        .unwrap_or(600)
        / 60;
    println!("Código temporal para vincular: {code}");
    println!("Caduca en {minutes} min y sirve una sola vez. La pestaña que lo use queda vinculada");
    println!("mientras siga abierta y el servicio no se reinicie.\n");
    let urls = urls_of(&reply);
    if let Some(first) = urls.first() {
        println!("Escríbelo en la consola, o abre directamente:");
        for url in &urls {
            println!("  {url}?code={code}");
        }
        let ca = reply
            .get("ca_path")
            .and_then(Json::as_str)
            .unwrap_or("/publicca");
        println!(
            "\nCA para confiar en el certificado: {}{}",
            first.trim_end_matches('/'),
            ca
        );
    }
    if reply.get("exposed").and_then(Json::as_bool) == Some(false) {
        println!("\n{EXPOSE_HINT}");
    }
    Ok(())
}

fn code(config: &Config) -> Result<(), String> {
    let reply = match ask(config, "code") {
        Ok(reply) => reply,
        // Older service without the socket: the file, if this user may read it.
        Err(err) => {
            let paths = [
                std::path::PathBuf::from(config::SYSTEM_DATA_DIR).join("security-code"),
                config.security_code_path(),
            ];
            return match paths.iter().find_map(|p| std::fs::read_to_string(p).ok()) {
                Some(text) => {
                    println!("{}", text.trim());
                    Ok(())
                }
                None => Err(err),
            };
        }
    };
    if reply.get("require_auth").and_then(Json::as_bool) == Some(false) {
        println!("La autenticación está desactivada: la consola no pide código.");
    } else {
        println!("{}", reply.get("code").and_then(Json::as_str).unwrap_or(""));
    }
    Ok(())
}

fn status(config: &Config) -> Result<(), String> {
    let reply = ask(config, "status")?;
    println!(
        "Servicio: activo (sniff4hound {})",
        reply.get("version").and_then(Json::as_str).unwrap_or("?")
    );
    for url in urls_of(&reply) {
        println!("Consola:  {url}");
    }
    let auth = reply.get("require_auth").and_then(Json::as_bool) != Some(false);
    println!(
        "Código:   {}",
        if auth {
            "requerido fuera de la app de escritorio"
        } else {
            "desactivado"
        }
    );
    if reply.get("exposed").and_then(Json::as_bool) == Some(true) {
        println!("Red:      expuesto a otros equipos");
    } else {
        println!("Red:      solo este equipo");
    }
    Ok(())
}

fn url(config: &Config) -> Result<(), String> {
    match ask(config, "status").map(|r| urls_of(&r)) {
        Ok(urls) if !urls.is_empty() => urls.iter().for_each(|u| println!("{u}")),
        _ => println!("{}/", config.base_url()),
    }
    Ok(())
}

fn open() -> Result<(), String> {
    std::process::Command::new("sniff4hound-desktop")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|_| {
            "la aplicación de escritorio no está instalada (paquete sniff4hound-desktop); usa sniff4hound url".to_string()
        })
}

fn menu(config: &Config) -> Result<(), String> {
    println!("Sniff4Hound {}\n", api::VERSION);
    for (i, (_, label)) in MENU.iter().enumerate() {
        println!("  {}) {label}", i + 1);
    }
    println!("  0) Salir\n");
    print!("Elige una opción: ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    let choice = line.trim();
    if choice.is_empty() || choice == "0" {
        return Ok(());
    }
    let command = choice
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|i| MENU.get(i))
        .map(|(c, _)| *c)
        .unwrap_or(choice);
    println!();
    run(command, config)
}

fn run(command: &str, config: &Config) -> Result<(), String> {
    match command {
        "pair" | "vincular" => pair(config),
        "code" | "codigo" | "código" => code(config),
        "status" | "estado" => status(config),
        "open" | "abrir" => open(),
        "url" => url(config),
        "ca-path" => {
            println!("{}", tls_store::ca_files(&config.tls_dir()).cert.display());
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
    }
}

fn main() -> ExitCode {
    let command = std::env::args().nth(1);
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(err) => {
            eprintln!("sniff4hound: {err}");
            return ExitCode::from(2);
        }
    };
    let result = match command.as_deref() {
        Some("serve") => serve(config),
        Some(other) => run(other, &config),
        None if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() => menu(&config),
        None => {
            println!("{USAGE}");
            Ok(())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("sniff4hound: {err}");
            ExitCode::FAILURE
        }
    }
}
