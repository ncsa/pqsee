//! Address parsing with the semantics of Python's `ipaddress` module and of `inet_pton`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Python `ipaddress.ip_address(text)`. IPv6 scope IDs (`fe80::1%en0`) are
/// accepted and dropped, as Python 3.9+ does.
pub fn py_ip_address(text: &str) -> Option<IpAddr> {
    if let Ok(v4) = text.parse::<Ipv4Addr>() {
        return Some(IpAddr::V4(v4));
    }
    let address = match text.split_once('%') {
        Some((address, scope)) if !scope.is_empty() && !scope.contains('%') => address,
        Some(_) => return None,
        None => text,
    };
    address.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
}

/// `inet_pton(AF_INET, ...)`: strict dotted quad.
pub fn inet_pton4(text: &str) -> Option<u32> {
    text.parse::<Ipv4Addr>().ok().map(u32::from)
}

/// `inet_pton(AF_INET, ...) || inet_pton(AF_INET6, ...)`.
pub fn inet_pton_any(text: &str) -> bool {
    text.parse::<IpAddr>().is_ok()
}

fn in_v4(ip: u32, net: [u8; 4], prefix: u32) -> bool {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    ip & mask == u32::from_be_bytes(net) & mask
}

fn in_v6(ip: u128, net: Ipv6Addr, prefix: u32) -> bool {
    let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
    ip & mask == u128::from(net) & mask
}

/// Python 3.13+ `IPv4Address.is_private` (the post-CVE-2024-4032 table).
pub fn py_is_private_v4(ip: Ipv4Addr) -> bool {
    const PRIVATE: [([u8; 4], u32); 14] = [
        ([0, 0, 0, 0], 8),
        ([10, 0, 0, 0], 8),
        ([127, 0, 0, 0], 8),
        ([169, 254, 0, 0], 16),
        ([172, 16, 0, 0], 12),
        ([192, 0, 0, 0], 24),
        ([192, 0, 0, 170], 31),
        ([192, 0, 2, 0], 24),
        ([192, 168, 0, 0], 16),
        ([198, 18, 0, 0], 15),
        ([198, 51, 100, 0], 24),
        ([203, 0, 113, 0], 24),
        ([240, 0, 0, 0], 4),
        ([255, 255, 255, 255], 32),
    ];
    const EXCEPTIONS: [([u8; 4], u32); 2] = [([192, 0, 0, 9], 32), ([192, 0, 0, 10], 32)];
    let ip = u32::from(ip);
    PRIVATE.iter().any(|(net, p)| in_v4(ip, *net, *p)) && !EXCEPTIONS.iter().any(|(net, p)| in_v4(ip, *net, *p))
}

/// Python 3.13+ `IPv6Address.is_private`.
pub fn py_is_private_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return py_is_private_v4(v4);
    }
    let private: [(Ipv6Addr, u32); 11] = [
        (Ipv6Addr::LOCALHOST, 128),
        (Ipv6Addr::UNSPECIFIED, 128),
        (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
        (Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
        (Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64),
        (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
        (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
        (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    ];
    let exceptions: [(Ipv6Addr, u32); 6] = [
        (Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 1), 128),
        (Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 2), 128),
        (Ipv6Addr::new(0x2001, 3, 0, 0, 0, 0, 0, 0), 32),
        (Ipv6Addr::new(0x2001, 4, 0x112, 0, 0, 0, 0, 0), 48),
        (Ipv6Addr::new(0x2001, 0x20, 0, 0, 0, 0, 0, 0), 28),
        (Ipv6Addr::new(0x2001, 0x30, 0, 0, 0, 0, 0, 0), 28),
    ];
    let ip = u128::from(ip);
    private.iter().any(|(net, p)| in_v6(ip, *net, *p)) && !exceptions.iter().any(|(net, p)| in_v6(ip, *net, *p))
}

pub fn py_is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => py_is_private_v4(v4),
        IpAddr::V6(v6) => py_is_private_v6(v6),
    }
}

/// The private-address rule of the C++ loader: RFC 1918, loopback and link-local only.
pub fn cpp_is_private_v4(ip: u32) -> bool {
    let o1 = ip >> 24;
    let o2 = (ip >> 16) & 0xff;
    o1 == 10 || (o1 == 172 && (16..=31).contains(&o2)) || (o1 == 192 && o2 == 168) || o1 == 127 || (o1 == 169 && o2 == 254)
}

pub fn prefix16(ip: u32) -> String {
    format!("{}.{}.0.0/16", ip >> 24, (ip >> 16) & 0xff)
}

/// Whether an IPv4 address or prefix is internal: RFC 1918, or the shared
/// address space of carriers and VPNs, 100.64.0.0/10.
pub fn has_internal_prefix(text: &str) -> bool {
    let mut octets = text.split('.').map(|part| part.parse::<u8>().ok());
    match (octets.next().flatten(), octets.next().flatten()) {
        (Some(10), Some(_)) | (Some(192), Some(168)) => true,
        (Some(172), Some(second)) => (16..=31).contains(&second),
        (Some(100), Some(second)) => (64..=127).contains(&second),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_address_rules() {
        assert!(py_ip_address("01.2.3.4").is_none());
        assert_eq!(py_ip_address("fe80::1%en0"), Some("fe80::1".parse().unwrap()));
        assert!(py_ip_address("fe80::1%").is_none());
        assert!(py_ip_address("fe80::1%a%b").is_none());
        assert!(py_ip_address("1.2.3.4%en0").is_none());
    }

    #[test]
    fn internal_prefixes() {
        for text in ["10.1.0.0/16", "172.31.0.0/16", "192.168.1.1", "100.64.0.0/16", "100.127.3.4"] {
            assert!(has_internal_prefix(text), "{text}");
        }
        for text in ["172.32.0.0/16", "192.169.0.0/16", "100.128.0.0/16", "8.8.8.8", "IPv6", "2001:db8::/48"] {
            assert!(!has_internal_prefix(text), "{text}");
        }
    }

    #[test]
    fn python_private_table() {
        let private = |s: &str| py_is_private(py_ip_address(s).unwrap());
        assert!(private("192.0.2.1"));
        assert!(!private("192.0.0.9"));
        assert!(!private("100.64.0.1"));
        assert!(private("::ffff:10.0.0.1"));
        assert!(!private("::ffff:8.8.8.8"));
        assert!(private("2001:db8::1"));
        assert!(!private("2001:20::1"));
        assert!(!private("2606:4700::1"));
    }
}
