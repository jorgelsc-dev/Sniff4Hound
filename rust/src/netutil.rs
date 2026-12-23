//! Address helpers shared by capture and detection filters: the Python
//! `ipaddress` predicates the old runtime relied on, CIDR matching, and the
//! host's own addresses and interfaces.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn v4_in(ip: Ipv4Addr, net: [u8; 4], prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    u32::from(ip) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

fn v6_in(ip: Ipv6Addr, net: Ipv6Addr, prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    u128::from(ip) & mask == u128::from(net) & mask
}

/// Python `IPv4Address.is_private` (the IANA special-purpose table).
fn v4_private(ip: Ipv4Addr) -> bool {
    const NETS: &[([u8; 4], u32)] = &[
        ([0, 0, 0, 0], 8),
        ([10, 0, 0, 0], 8),
        ([127, 0, 0, 0], 8),
        ([169, 254, 0, 0], 16),
        ([172, 16, 0, 0], 12),
        ([192, 0, 0, 0], 29),
        ([192, 0, 0, 170], 31),
        ([192, 0, 2, 0], 24),
        ([192, 168, 0, 0], 16),
        ([198, 18, 0, 0], 15),
        ([198, 51, 100, 0], 24),
        ([203, 0, 113, 0], 24),
        ([240, 0, 0, 0], 4),
        ([255, 255, 255, 255], 32),
    ];
    NETS.iter().any(|(net, prefix)| v4_in(ip, *net, *prefix))
}

/// Python `IPv6Address.is_private`.
fn v6_private(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return v4_private(v4);
    }
    let nets: [(Ipv6Addr, u32); 9] = [
        (Ipv6Addr::LOCALHOST, 128),
        (Ipv6Addr::UNSPECIFIED, 128),
        (Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
        (Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64),
        (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
        (Ipv6Addr::new(0x2001, 0x10, 0, 0, 0, 0, 0, 0), 28),
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    ];
    nets.iter().any(|(net, prefix)| v6_in(ip, *net, *prefix))
}

pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_private(v4),
        IpAddr::V6(v6) => v6_private(v6),
    }
}

/// Python `is_global`: not private and, for IPv4, not CGNAT (100.64/10).
pub fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4_in(v4, [100, 64, 0, 0], 10) && !v4_private(v4),
        IpAddr::V6(v6) => !v6_private(v6),
    }
}

pub fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

/// Python `detection_ip_scope`: loopback / private / public / unknown.
pub fn detection_scope(text: &str) -> &'static str {
    match text.trim().parse::<IpAddr>() {
        Err(_) => "unknown",
        Ok(ip) if is_loopback(ip) => "loopback",
        Ok(ip) if is_global(ip) => "public",
        Ok(_) => "private",
    }
}

/// Python `_exclusion_ip_type`: loopback / multicast / private / public.
pub fn exclusion_ip_type(text: &str) -> &'static str {
    let Ok(ip) = text.trim().parse::<IpAddr>() else {
        return "unknown";
    };
    if is_loopback(ip) {
        return "loopback";
    }
    if ip.is_multicast() {
        return "multicast";
    }
    let link_local = match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    };
    let reserved = matches!(ip, IpAddr::V4(v4) if v4.octets()[0] >= 240);
    if is_private(ip) || link_local || reserved {
        return "private";
    }
    if is_global(ip) {
        return "public";
    }
    "unknown"
}

/// A parsed `addr[/prefix]` (Python `ip_network(text, strict=False)`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Network {
    addr: IpAddr,
    prefix: u32,
}

impl Network {
    pub fn parse(text: &str) -> Option<Network> {
        let (addr, prefix) = match text.trim().split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (text.trim(), None),
        };
        let addr: IpAddr = addr.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse::<u32>().ok().filter(|n| *n <= max)?
            }
            Some(_) => return None,
        };
        Some(Network { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => v4_in(ip, net.octets(), self.prefix),
            (IpAddr::V6(net), IpAddr::V6(ip)) => v6_in(ip, net, self.prefix),
            _ => false,
        }
    }
}

// ------------------------------------------------------------- host state

#[repr(C)]
struct IfAddrs {
    next: *mut IfAddrs,
    name: *mut std::ffi::c_char,
    flags: std::ffi::c_uint,
    addr: *mut SockAddr,
    netmask: *mut SockAddr,
    ifu: *mut SockAddr,
    data: *mut std::ffi::c_void,
}

#[repr(C)]
struct SockAddr {
    family: u16,
    data: [u8; 14],
}

extern "C" {
    fn getifaddrs(out: *mut *mut IfAddrs) -> i32;
    fn freeifaddrs(list: *mut IfAddrs);
}

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// Every address configured on this host, plus the loopbacks: what decides
/// a packet's direction (inbound, outbound, local).
pub fn local_addresses() -> HashSet<String> {
    let mut out: HashSet<String> = ["127.0.0.1", "::1"].iter().map(|s| s.to_string()).collect();
    let mut slot = std::mem::MaybeUninit::<*mut IfAddrs>::uninit();
    // SAFETY: getifaddrs fills `slot` with a linked list we only read and
    // then release with freeifaddrs; it is read only once the call
    // succeeds. Each `addr` points at a sockaddr whose family says how long
    // it is.
    unsafe {
        if getifaddrs(slot.as_mut_ptr()) != 0 {
            return out;
        }
        let list = slot.assume_init();
        let mut cursor = list;
        while !cursor.is_null() {
            let entry = &*cursor;
            if !entry.addr.is_null() {
                let family = (*entry.addr).family;
                if family == AF_INET {
                    let raw = entry.addr as *const u8;
                    let mut octets = [0u8; 4];
                    std::ptr::copy_nonoverlapping(raw.add(4), octets.as_mut_ptr(), 4);
                    out.insert(Ipv4Addr::from(octets).to_string());
                } else if family == AF_INET6 {
                    let raw = entry.addr as *const u8;
                    let mut octets = [0u8; 16];
                    std::ptr::copy_nonoverlapping(raw.add(8), octets.as_mut_ptr(), 16);
                    out.insert(Ipv6Addr::from(octets).to_string());
                }
            }
            cursor = entry.next;
        }
        if !list.is_null() {
            freeifaddrs(list);
        }
    }
    out
}

/// Network interfaces of this host (`/sys/class/net`), sorted; `lo` when
/// none can be read, like the Python fallback.
pub fn interfaces() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/net")
        .map(|dir| {
            dir.filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    if names.is_empty() {
        names.push("lo".into());
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_match_python() {
        assert_eq!(detection_scope("127.0.0.1"), "loopback");
        assert_eq!(detection_scope("::1"), "loopback");
        assert_eq!(detection_scope("192.168.1.10"), "private");
        assert_eq!(detection_scope("100.64.0.1"), "private");
        assert_eq!(detection_scope("fe80::1"), "private");
        assert_eq!(detection_scope("8.8.8.8"), "public");
        assert_eq!(detection_scope("2606:4700::1111"), "public");
        assert_eq!(detection_scope("nope"), "unknown");
        assert_eq!(exclusion_ip_type("224.0.0.251"), "multicast");
        assert_eq!(exclusion_ip_type("ff02::1"), "multicast");
        assert_eq!(exclusion_ip_type("10.1.2.3"), "private");
        assert_eq!(exclusion_ip_type("1.1.1.1"), "public");
        assert_eq!(exclusion_ip_type("100.64.0.1"), "unknown");
    }

    #[test]
    fn networks_contain() {
        let net = Network::parse("10.0.0.0/8").unwrap();
        assert!(net.contains("10.2.3.4".parse().unwrap()));
        assert!(!net.contains("11.0.0.1".parse().unwrap()));
        let host = Network::parse("10.0.0.5").unwrap();
        assert!(host.contains("10.0.0.5".parse().unwrap()));
        // strict=False: host bits set are fine.
        assert!(Network::parse("192.168.1.7/24")
            .unwrap()
            .contains("192.168.1.200".parse().unwrap()));
        let v6 = Network::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8::9".parse().unwrap()));
        assert!(!v6.contains("10.0.0.1".parse().unwrap()));
        assert!(Network::parse("10.0.0.0/33").is_none());
        assert!(Network::parse("10.0.0.0/").is_none());
    }

    #[test]
    fn host_has_loopback() {
        assert!(local_addresses().contains("127.0.0.1"));
        assert!(!interfaces().is_empty());
    }
}
