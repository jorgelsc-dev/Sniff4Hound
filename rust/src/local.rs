//! Local control socket: how the desktop shell and the `sniff4hound` CLI
//! reach the runtime on this machine without typing the security code.
//!
//! The socket is world-connectable (0666) and every connection is checked
//! with `SO_PEERCRED`: root, the runtime's own user and members of the
//! operator group get answers; anyone else is refused. Membership is read
//! from `/etc/passwd` and `/etc/group` on each connection, not from the
//! caller's process groups, so a user added to the group by `install.sh`
//! works at once, without logging out of the desktop first.
//!
//! The protocol is one command line in, one JSON line out:
//! `code`, `pair` and `status`.

use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use wsbuilder::{obj, Json};

use crate::config::OPERATOR_GROUP;

pub const SOCKET_NAME: &str = "local.sock";
/// Where the packaged service listens (`RuntimeDirectory=sniff4hound`).
pub const SYSTEM_SOCKET: &str = "/run/sniff4hound/local.sock";
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_COMMAND_BYTES: usize = 64;
const MAX_REPLY_BYTES: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 8;

#[repr(C)]
struct UCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
const SOCKOPT: (i32, i32) = (1, 21);
#[cfg(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "mips32r6",
    target_arch = "mips64r6"
))]
const SOCKOPT: (i32, i32) = (0xffff, 18);
#[cfg(any(target_arch = "sparc", target_arch = "sparc64"))]
const SOCKOPT: (i32, i32) = (0xffff, 0x40);
/// `(SOL_SOCKET, SO_PEERCRED)` on x86, arm, riscv, loongarch and s390x.
#[cfg(not(any(
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "mips32r6",
    target_arch = "mips64r6",
    target_arch = "sparc",
    target_arch = "sparc64"
)))]
const SOCKOPT: (i32, i32) = (1, 17);

extern "C" {
    fn getsockopt(fd: i32, level: i32, name: i32, value: *mut UCred, len: *mut u32) -> i32;
}

/// Uid of the process on the other end of `stream`, as the kernel saw it
/// when it connected.
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut cred = UCred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<UCred>() as u32;
    // SAFETY: `cred` is a properly sized, writable ucred and `len` says so;
    // the kernel writes at most `len` bytes and the fd stays open for the
    // call.
    let rc = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOCKOPT.0,
            SOCKOPT.1,
            &mut cred,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<UCred>() {
        return Err(io::Error::other("SO_PEERCRED incompleto"));
    }
    Ok(cred.uid)
}

/// Whether `uid` may use the socket, given the account databases' text:
/// root, `own_uid`, or a user whose primary group is `group` or who is
/// listed among its members.
pub fn is_operator(uid: u32, own_uid: u32, passwd: &str, groups: &str, group: &str) -> bool {
    if uid == 0 || uid == own_uid {
        return true;
    }
    let Some((name, primary_gid)) = passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        (f.len() >= 4 && f[2].parse::<u32>().ok() == Some(uid))
            .then(|| (f[0].to_string(), f[3].parse::<u32>().ok()))
    }) else {
        return false;
    };
    groups.lines().any(|line| {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 4 || f[0] != group {
            return false;
        }
        let gid = f[2].parse::<u32>().ok();
        (gid.is_some() && gid == primary_gid) || f[3].split(',').any(|m| m.trim() == name)
    })
}

fn system_is_operator(uid: u32) -> bool {
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let groups = std::fs::read_to_string("/etc/group").unwrap_or_default();
    is_operator(
        uid,
        crate::config::effective_uid(),
        &passwd,
        &groups,
        OPERATOR_GROUP,
    )
}

/// Answers one command; `None` for an unknown one.
pub type Handler = dyn Fn(&str) -> Option<Json> + Send + Sync;

fn refused(code: &str, message: &str) -> Json {
    obj! { "status" => "error", "code" => code, "message" => message }
}

/// Binds `path` (replacing a stale socket, never another kind of file),
/// opens it to every local user and serves it on a background thread.
pub fn serve(path: &Path, handler: Arc<Handler>) -> io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} existe y no es un socket", path.display()),
            ));
        }
        std::fs::remove_file(path)?;
    }
    if let Some(dir) = path.parent() {
        crate::fsutil::create_dirs(dir)?;
    }
    let listener = UnixListener::bind(path)?;
    // Access is decided per connection by the peer's uid.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    let active = Arc::new(AtomicUsize::new(0));
    std::thread::Builder::new()
        .name("sniff4hound-local".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    active.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let handler = Arc::clone(&handler);
                let slot = Arc::clone(&active);
                let spawned = std::thread::Builder::new().spawn(move || {
                    let _ = answer(stream, &*handler);
                    slot.fetch_sub(1, Ordering::SeqCst);
                });
                if spawned.is_err() {
                    active.fetch_sub(1, Ordering::SeqCst);
                }
            }
        })?;
    Ok(())
}

fn answer(mut stream: UnixStream, handler: &Handler) -> io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let reply = match peer_uid(&stream) {
        Ok(uid) if system_is_operator(uid) => match read_command(&mut stream) {
            Some(command) => handler(&command).unwrap_or_else(|| {
                refused("unknown_command", "Comando desconocido; usa code, pair o status.")
            }),
            None => refused("bad_request", "Petición vacía o demasiado larga."),
        },
        _ => refused(
            "forbidden",
            &format!(
                "Tu usuario no está en el grupo {OPERATOR_GROUP}. Añádelo con: sudo usermod -aG {OPERATOR_GROUP} \"$USER\""
            ),
        ),
    };
    stream.write_all(format!("{}\n", reply.dump()).as_bytes())?;
    stream.flush()
}

fn read_command(stream: &mut UnixStream) -> Option<String> {
    let mut buf = Vec::with_capacity(MAX_COMMAND_BYTES);
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) => {
                if buf.len() >= MAX_COMMAND_BYTES {
                    return None;
                }
                buf.push(byte[0]);
            }
            Err(_) => return None,
        }
    }
    let command = String::from_utf8(buf).ok()?.trim().to_ascii_lowercase();
    (!command.is_empty()).then_some(command)
}

/// Sends `command` to the socket at `path` and returns its JSON reply.
pub fn request(path: &Path, command: &str) -> Result<Json, String> {
    let mut stream = UnixStream::connect(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => format!(
            "el servicio no está en marcha ({} no responde). Inícialo con: sudo systemctl start sniff4hound",
            path.display()
        ),
        _ => format!("{}: {e}", path.display()),
    })?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(format!("{command}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let mut reply = Vec::new();
    stream
        .take(MAX_REPLY_BYTES as u64)
        .read_to_end(&mut reply)
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8(reply).map_err(|_| "respuesta no válida".to_string())?;
    Json::parse(text.trim()).map_err(|_| "respuesta no válida".to_string())
}

/// Socket the CLI talks to: `SNIFF4HOUND_LOCAL_SOCKET`, the packaged
/// service's when it exists, else the one a development runtime run by
/// this user would open in `data_dir`.
pub fn client_socket_path(data_dir: &Path) -> PathBuf {
    if let Some(path) = env_path("SNIFF4HOUND_LOCAL_SOCKET") {
        return path;
    }
    let system = PathBuf::from(SYSTEM_SOCKET);
    if system.exists() {
        return system;
    }
    data_dir.join(SOCKET_NAME)
}

/// Socket the runtime opens: `SNIFF4HOUND_LOCAL_SOCKET`, systemd's
/// `RUNTIME_DIRECTORY`, else `data_dir`.
pub fn server_socket_path(data_dir: &Path) -> PathBuf {
    if let Some(path) = env_path("SNIFF4HOUND_LOCAL_SOCKET") {
        return path;
    }
    match std::env::var("RUNTIME_DIRECTORY")
        .ok()
        .and_then(|v| v.split(':').next().map(str::to_string))
        .filter(|v| !v.trim().is_empty())
    {
        Some(dir) => PathBuf::from(dir).join(SOCKET_NAME),
        None => data_dir.join(SOCKET_NAME),
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0::/root:/bin/sh\nana:x:1000:1000::/home/ana:/bin/sh\n\
luis:x:1001:1001::/home/luis:/bin/sh\nops:x:1002:114::/home/ops:/bin/sh\n";
    const GROUP: &str = "root:x:0:\nana:x:1000:\nsniff4hound:x:114:ana,bob\n";

    #[test]
    fn operators_come_from_the_account_files() {
        let check = |uid| is_operator(uid, 999, PASSWD, GROUP, "sniff4hound");
        assert!(check(0));
        assert!(check(999), "the runtime's own user");
        assert!(check(1000), "listed member");
        assert!(check(1002), "primary group");
        assert!(!check(1001), "not a member");
        assert!(!check(4242), "unknown uid");
        assert!(!is_operator(1000, 999, PASSWD, GROUP, "other"));
    }

    #[test]
    fn serves_commands_to_the_same_user() {
        let dir = std::env::temp_dir().join(format!("s4h-local-{}", std::process::id()));
        let path = dir.join(SOCKET_NAME);
        let handler: Arc<Handler> = Arc::new(|command: &str| {
            (command == "code").then(|| obj! { "status" => "ok", "code" => "Ab3dEf7h" })
        });
        serve(&path, Arc::clone(&handler)).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o666);
        let reply = request(&path, "CODE").unwrap();
        assert_eq!(reply.get("code").and_then(Json::as_str), Some("Ab3dEf7h"));
        let unknown = request(&path, "nope").unwrap();
        assert_eq!(
            unknown.get("code").and_then(Json::as_str),
            Some("unknown_command")
        );
        // A second runtime replaces the stale socket but never a plain file.
        serve(&path, handler).unwrap();
        let file = dir.join("plain");
        std::fs::write(&file, b"x").unwrap();
        assert!(serve(&file, Arc::new(|_: &str| None)).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"x");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
