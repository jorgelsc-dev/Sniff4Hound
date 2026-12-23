//! Persistent local CA: created once under `<data>/tls/`, reused on every
//! start so the desktop shell and browsers can trust it. Leaf certificates
//! are issued from it and rotated in memory by wsbuilder.

use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use wsbuilder::pki::{CaOptions, CertificateAuthority, ManagerOptions};

use crate::config::Config;
use crate::fsutil::write_with_mode;

pub const CA_COMMON_NAME: &str = "Sniff4Hound Local CA";
const CA_VALID_DAYS: f64 = 3650.0;

pub struct CaFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
}

pub fn ca_files(dir: &Path) -> CaFiles {
    CaFiles {
        cert: dir.join("ca.pem"),
        key: dir.join("ca.key"),
    }
}

/// Loads the CA from `dir`, or creates and stores a new one.
pub fn load_or_create_ca(dir: &Path) -> Result<CertificateAuthority, String> {
    let files = ca_files(dir);
    if files.cert.is_file() && files.key.is_file() {
        let cert = fs::read_to_string(&files.cert)
            .map_err(|e| format!("{}: {e}", files.cert.display()))?;
        let key =
            fs::read_to_string(&files.key).map_err(|e| format!("{}: {e}", files.key.display()))?;
        let ca = CertificateAuthority::load(&cert, &key)
            .map_err(|e| format!("CA local inválida: {}", e.0))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if ca.not_valid_after() > now + 86_400 {
            return Ok(ca);
        }
        eprintln!("[sniff4hound] la CA local caduca; se genera una nueva");
    }
    let ca = CertificateAuthority::create_with(
        CA_COMMON_NAME,
        &CaOptions {
            organization: Some("Sniff4Hound".into()),
            valid_days: CA_VALID_DAYS,
            ..CaOptions::default()
        },
    )
    .map_err(|e| format!("no se pudo crear la CA local: {}", e.0))?;
    crate::fsutil::create_dirs(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    write_with_mode(&files.key, ca.private_key_pem().as_bytes(), 0o600)
        .map_err(|e| e.to_string())?;
    write_with_mode(&files.cert, ca.certificate_pem().as_bytes(), 0o644)
        .map_err(|e| e.to_string())?;
    Ok(ca)
}

/// TLS options for the server: leaf for localhost, loopback and the bind IP.
pub fn manager_options(config: &Config, ca: CertificateAuthority) -> ManagerOptions {
    let mut ips: Vec<IpAddr> = vec![
        IpAddr::from([127, 0, 0, 1]),
        "::1".parse().expect("ipv6 loopback"),
    ];
    if !config.host.is_unspecified() && !ips.contains(&config.host) {
        ips.push(config.host);
    }
    ManagerOptions {
        ca: Some(ca),
        common_name: "localhost".into(),
        dns_names: vec!["localhost".into()],
        ip_addresses: ips,
        rotate: true,
        ..ManagerOptions::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_is_created_once_and_reused() {
        let dir = std::env::temp_dir().join(format!("s4h-tls-{}", std::process::id()));
        let first = load_or_create_ca(&dir).unwrap();
        let second = load_or_create_ca(&dir).unwrap();
        assert_eq!(first.certificate_pem(), second.certificate_pem());
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(ca_files(&dir).key)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        fs::remove_dir_all(dir).unwrap();
    }
}
