//! Runtime configuration from `SNIFF4HOUND_*` environment variables.

use std::net::IpAddr;
use std::path::PathBuf;

pub const DEFAULT_PORT: u16 = 45678;
pub const DEFAULT_HOST: &str = "127.0.0.1";
pub const SYSTEM_DATA_DIR: &str = "/var/lib/sniff4hound";
pub const SYSTEM_WEB_DIR: &str = "/usr/share/sniff4hound/web";
/// Group allowed to read the security code (the desktop shell's operator).
pub const OPERATOR_GROUP: &str = "sniff4hound";

#[derive(Clone, Debug)]
pub struct Config {
    pub host: IpAddr,
    pub port: u16,
    pub data_dir: PathBuf,
    pub web_dir: Option<PathBuf>,
    pub require_auth: bool,
    /// Fixed security code from the environment; `None` generates one per start.
    pub security_code: Option<String>,
    /// `SNIFF4HOUND_DB_PATH`; see [`Config::database_path`].
    pub db_path: Option<PathBuf>,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn env_bool(name: &str, default: bool) -> bool {
    match env(name).map(|v| v.to_ascii_lowercase()) {
        Some(v) if ["0", "false", "off", "no"].contains(&v.as_str()) => false,
        Some(v) if ["1", "true", "on", "yes"].contains(&v.as_str()) => true,
        _ => default,
    }
}

pub fn effective_uid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { geteuid() }
}

pub fn is_root() -> bool {
    effective_uid() == 0
}

fn default_data_dir() -> PathBuf {
    if is_root() {
        return PathBuf::from(SYSTEM_DATA_DIR);
    }
    if let Some(xdg) = env("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("sniff4hound");
    }
    match env("HOME") {
        Some(home) => PathBuf::from(home).join(".local/share/sniff4hound"),
        None => PathBuf::from(".sniff4hound"),
    }
}

fn default_web_dir() -> Option<PathBuf> {
    let candidates = [
        PathBuf::from(SYSTEM_WEB_DIR),
        PathBuf::from("web/dist"),
        PathBuf::from("../web/dist"),
    ];
    candidates
        .into_iter()
        .find(|p| p.join("index.html").is_file())
}

impl Config {
    pub fn from_env() -> Result<Config, String> {
        let host = match env("SNIFF4HOUND_HOST") {
            Some(h) if h == "localhost" => IpAddr::from([127, 0, 0, 1]),
            Some(h) => h
                .parse()
                .map_err(|_| format!("SNIFF4HOUND_HOST no es una IP válida: {h}"))?,
            None => DEFAULT_HOST.parse().expect("default host"),
        };
        let port = match env("SNIFF4HOUND_PORT") {
            Some(p) => p
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| format!("SNIFF4HOUND_PORT no es un puerto válido: {p}"))?,
            None => DEFAULT_PORT,
        };
        let security_code = match env("SNIFF4HOUND_SECURITY_CODE") {
            Some(code) if crate::auth::is_valid_code(&code) => Some(code),
            Some(_) => {
                return Err(
                    "SNIFF4HOUND_SECURITY_CODE debe tener 8 caracteres alfanuméricos".into(),
                )
            }
            None => None,
        };
        Ok(Config {
            host,
            port,
            data_dir: env("SNIFF4HOUND_DATA_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(default_data_dir),
            web_dir: env("SNIFF4HOUND_WEB_DIR")
                .map(PathBuf::from)
                .or_else(default_web_dir),
            require_auth: env_bool("SNIFF4HOUND_REQUIRE_AUTH", true),
            security_code,
            db_path: env("SNIFF4HOUND_DB_PATH").map(PathBuf::from),
        })
    }

    pub fn tls_dir(&self) -> PathBuf {
        self.data_dir.join("tls")
    }

    /// `SNIFF4HOUND_DB_PATH` (relative to the data dir), or
    /// `<data>/Sniff4Hound.db`, the file the Python runtime used.
    pub fn database_path(&self) -> PathBuf {
        match &self.db_path {
            Some(path) if path.is_absolute() => path.clone(),
            Some(path) => self.data_dir.join(path),
            None => self.data_dir.join(crate::store::DB_FILE_NAME),
        }
    }

    /// Honeypot event-detail database (`<data>/service_events.db`).
    pub fn honeypot_events_path(&self) -> PathBuf {
        self.data_dir.join(crate::retention::HONEYPOT_EVENTS_FILE)
    }

    pub fn security_code_path(&self) -> PathBuf {
        self.data_dir.join("security-code")
    }

    pub fn base_url(&self) -> String {
        match self.host {
            IpAddr::V6(ip) => format!("https://[{ip}]:{}", self.port),
            IpAddr::V4(ip) => format!("https://{ip}:{}", self.port),
        }
    }
}
