//! Raw capture socket: `AF_PACKET`/`SOCK_RAW` bound to one interface, with
//! a receive timeout so the worker can notice a stop request. Linux only;
//! it needs `CAP_NET_RAW`, which the Debian service unit grants.

use std::ffi::{c_char, c_int, c_long, c_void, CString};
use std::io;

const AF_PACKET: c_int = 17;
const SOCK_RAW: c_int = 3;
const SOCK_CLOEXEC: c_int = 0o2000000;
const ETH_P_ALL: u16 = 0x0003;
const SOL_SOCKET: c_int = 1;
const SO_RCVBUF: c_int = 8;
const SO_RCVTIMEO: c_int = 20;
const SOL_PACKET: c_int = 263;
const PACKET_ADD_MEMBERSHIP: c_int = 1;
const PACKET_MR_PROMISC: u16 = 1;

#[repr(C)]
struct SockaddrLl {
    family: u16,
    protocol: u16,
    ifindex: c_int,
    hatype: u16,
    pkttype: u8,
    halen: u8,
    addr: [u8; 8],
}

#[repr(C)]
struct PacketMreq {
    ifindex: c_int,
    kind: u16,
    alen: u16,
    address: [u8; 8],
}

#[repr(C)]
struct Timeval {
    sec: c_long,
    usec: c_long,
}

extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const SockaddrLl, len: u32) -> c_int;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, value: *const c_void, len: u32) -> c_int;
    fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn close(fd: c_int) -> c_int;
    fn if_nametoindex(name: *const c_char) -> u32;
}

/// Kernel index of an interface, if it exists.
pub fn interface_index(name: &str) -> Option<u32> {
    let name = CString::new(name).ok()?;
    // SAFETY: `name` is a valid NUL-terminated string for the call.
    let index = unsafe { if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

fn check(rc: c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn set_option<T>(fd: c_int, level: c_int, name: c_int, value: &T) -> io::Result<()> {
    // SAFETY: `value` points at a live `T` of the size passed.
    check(unsafe {
        setsockopt(
            fd,
            level,
            name,
            value as *const T as *const c_void,
            std::mem::size_of::<T>() as u32,
        )
    })
}

/// What a failed open means for the operator.
#[derive(Debug)]
pub enum OpenError {
    Permission(io::Error),
    Bind(io::Error),
    Unavailable(io::Error),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Permission(e) => write!(f, "permission denied: {e}"),
            OpenError::Bind(e) => write!(f, "bind failed: {e}"),
            OpenError::Unavailable(e) => write!(f, "socket unavailable: {e}"),
        }
    }
}

/// An open capture socket; closed on drop.
pub struct CaptureSocket {
    fd: c_int,
}

#[derive(Clone, Debug)]
pub struct Options {
    pub buffer_bytes: usize,
    pub poll_timeout: std::time::Duration,
    pub promiscuous: bool,
}

impl CaptureSocket {
    /// Opens and binds a socket on `interface`. A failure to enter
    /// promiscuous mode is reported but does not stop capture.
    pub fn open(
        interface: &str,
        options: &Options,
    ) -> Result<(CaptureSocket, Option<String>), OpenError> {
        // SAFETY: plain syscall; the descriptor is owned by the returned value.
        let fd = unsafe {
            socket(
                AF_PACKET,
                SOCK_RAW | SOCK_CLOEXEC,
                ETH_P_ALL.to_be() as c_int,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            return Err(if err.kind() == io::ErrorKind::PermissionDenied {
                OpenError::Permission(err)
            } else {
                OpenError::Unavailable(err)
            });
        }
        let socket = CaptureSocket { fd };
        let buffer = options.buffer_bytes.min(i32::MAX as usize) as c_int;
        set_option(fd, SOL_SOCKET, SO_RCVBUF, &buffer).map_err(OpenError::Unavailable)?;
        let timeout = Timeval {
            sec: options.poll_timeout.as_secs() as c_long,
            usec: options.poll_timeout.subsec_micros() as c_long,
        };
        set_option(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout).map_err(OpenError::Unavailable)?;
        let index = interface_index(interface).ok_or_else(|| {
            OpenError::Bind(io::Error::new(io::ErrorKind::NotFound, "no such device"))
        })?;
        let addr = SockaddrLl {
            family: AF_PACKET as u16,
            protocol: ETH_P_ALL.to_be(),
            ifindex: index as c_int,
            hatype: 0,
            pkttype: 0,
            halen: 0,
            addr: [0; 8],
        };
        // SAFETY: `addr` is a valid sockaddr_ll of the size passed.
        check(unsafe { bind(fd, &addr, std::mem::size_of::<SockaddrLl>() as u32) })
            .map_err(OpenError::Bind)?;
        let mut warning = None;
        if options.promiscuous {
            let request = PacketMreq {
                ifindex: index as c_int,
                kind: PACKET_MR_PROMISC,
                alen: 0,
                address: [0; 8],
            };
            if let Err(e) = set_option(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &request) {
                warning = Some(format!("promiscuous mode unavailable: {e}"));
            }
        }
        Ok((socket, warning))
    }

    /// One frame into `buf`: `Ok(None)` when the poll timeout expired.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        // SAFETY: `buf` is writable for its whole length.
        let n = unsafe { recv(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
        if n >= 0 {
            return Ok(Some(n as usize));
        }
        let err = io::Error::last_os_error();
        match err.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted => {
                Ok(None)
            }
            _ => Err(err),
        }
    }
}

impl Drop for CaptureSocket {
    fn drop(&mut self) {
        // SAFETY: we own the descriptor and close it once.
        unsafe {
            close(self.fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_has_an_index() {
        assert!(interface_index("lo").is_some());
        assert!(interface_index("definitely-not-an-iface").is_none());
    }

    #[test]
    fn open_reports_a_reason() {
        let options = Options {
            buffer_bytes: 65536,
            poll_timeout: std::time::Duration::from_millis(50),
            promiscuous: false,
        };
        // Without CAP_NET_RAW this is a permission error; as root it opens.
        match CaptureSocket::open("lo", &options) {
            Ok((socket, _)) => {
                let mut buf = vec![0u8; 65536];
                assert!(socket.recv(&mut buf).is_ok());
            }
            Err(e) => assert!(e.to_string().starts_with("permission denied")),
        }
        assert!(CaptureSocket::open("definitely-not-an-iface", &options).is_err());
    }
}
