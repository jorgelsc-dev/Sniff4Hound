//! Small filesystem helpers: private writes and group lookup.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Creates `dir` and any missing parent as 0755 whatever the umask (a 002
/// umask would leave them group-writable, which the database refuses).
pub fn create_dirs(dir: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(dir)
}

/// Writes `data` atomically (temp file + rename) with `mode` permissions.
pub fn write_with_mode(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    create_dirs(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp);
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
    }
    // The umask may have narrowed `mode`; set it explicitly.
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)
}

/// Gid of a group from `/etc/group`, if it exists.
pub fn group_gid(name: &str) -> Option<u32> {
    let text = fs::read_to_string("/etc/group").ok()?;
    parse_group_gid(&text, name)
}

pub fn parse_group_gid(text: &str, name: &str) -> Option<u32> {
    text.lines().find_map(|line| {
        let mut fields = line.split(':');
        let group = fields.next()?;
        let _password = fields.next()?;
        let gid = fields.next()?;
        (group == name).then(|| gid.parse().ok()).flatten()
    })
}

/// Hands `path` to group `name` when running as root (best effort).
pub fn share_with_group(path: &Path, name: &str) {
    if !crate::config::is_root() {
        return;
    }
    if let Some(gid) = group_gid(name) {
        if let Err(err) = std::os::unix::fs::chown(path, Some(0), Some(gid)) {
            eprintln!(
                "[sniff4hound] no se pudo asignar {} al grupo {name}: {err}",
                path.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gid() {
        let text = "root:x:0:\nsniff4hound:x:997:ana,luis\n";
        assert_eq!(parse_group_gid(text, "sniff4hound"), Some(997));
        assert_eq!(parse_group_gid(text, "missing"), None);
    }

    #[test]
    fn writes_private_file() {
        let dir = std::env::temp_dir().join(format!("s4h-fsutil-{}", std::process::id()));
        let path = dir.join("secret");
        write_with_mode(&path, b"abc", 0o600).unwrap();
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&path).unwrap(), b"abc");
        fs::remove_dir_all(dir).unwrap();
    }
}
