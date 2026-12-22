//! Resolve the default route once, before either live command starts.
//! No probe packets, DNS queries, or arbitrary first-adapter fallback.

/// Prefer the IPv4 default, then try IPv6 on IPv6-only networks.
pub fn default_interface() -> Option<String> {
    [false, true].into_iter().find_map(route)
}

#[cfg(windows)]
fn route(v6: bool) -> Option<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let family = if v6 { AF_INET6 } else { AF_INET };
    let mut table = std::ptr::null_mut();
    // SAFETY: on success IP Helper returns an allocated variable-length
    // table with NumEntries rows. Copy the chosen alias before freeing it.
    unsafe {
        if GetIpForwardTable2(family, &mut table) != 0 {
            return None;
        }
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        );
        let best = rows
            .iter()
            .filter(|r| {
                r.DestinationPrefix.PrefixLength == 0 && !r.Loopback && r.ValidLifetime != 0
            })
            .filter_map(|r| {
                let mut adapter = MIB_IPINTERFACE_ROW {
                    Family: family,
                    InterfaceLuid: r.InterfaceLuid,
                    ..Default::default()
                };
                if GetIpInterfaceEntry(&mut adapter) != 0 || !adapter.Connected {
                    return None;
                }
                let mut alias = [0; 257];
                if ConvertInterfaceLuidToAlias(&r.InterfaceLuid, alias.as_mut_ptr(), alias.len())
                    != 0
                {
                    return None;
                }
                let end = alias.iter().position(|&c| c == 0)?;
                let metric = u64::from(r.Metric) + u64::from(adapter.Metric);
                Some((
                    metric,
                    r.InterfaceIndex,
                    String::from_utf16(&alias[..end]).ok()?,
                ))
            })
            .min();
        FreeMibTable(table.cast());
        best.map(|(_, _, name)| name)
    }
}

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
fn route(v6: bool) -> Option<String> {
    let family = if v6 { "-inet6" } else { "-inet" };
    let out = std::process::Command::new("/sbin/route")
        .args(["-n", "get", family, "default"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&out.stdout).ok()?;
    text.lines()
        .find_map(|line| line.trim().strip_prefix("interface:").map(str::trim))
        .filter(|name| !name.is_empty() && *name != "lo0")
        .map(str::to_owned)
}

#[cfg(target_os = "linux")]
fn route(v6: bool) -> Option<String> {
    let path = if v6 {
        "/proc/net/ipv6_route"
    } else {
        "/proc/net/route"
    };
    linux_default(&std::fs::read_to_string(path).ok()?, v6).map(str::to_owned)
}

#[cfg(any(target_os = "linux", test))]
fn linux_default(routes: &str, v6: bool) -> Option<&str> {
    routes
        .lines()
        .filter_map(|line| {
            let f: Vec<_> = line.split_whitespace().collect();
            // IPv6 metrics are hexadecimal. IPv4 metrics are decimal.
            let (name, metric, flags) = if v6 {
                if f.len() < 10
                    || f[0] != "00000000000000000000000000000000"
                    || f[1] != "00"
                    || f[3] != "00"
                {
                    return None;
                }
                (f[9], u32::from_str_radix(f[5], 16).ok()?, f[8])
            } else {
                if f.len() < 8 || f[1] != "00000000" || f[7] != "00000000" {
                    return None;
                }
                (f[0], f[6].parse::<u32>().ok()?, f[3])
            };
            let flags = u32::from_str_radix(flags, 16).ok()?;
            // RTF_UP, excluding RTF_REJECT and the loopback device.
            (name != "lo" && flags & 0x201 == 1).then_some((metric, name))
        })
        .min()
        .map(|(_, name)| name)
}

#[cfg(not(any(windows, target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "linux")))]
fn route(_: bool) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lowest_active_default_wins() {
        let routes = "eth0 00000000 0 0003 0 0 500 00000000
down 00000000 0 0000 0 0 1 00000000
reject 00000000 0 0201 0 0 2 00000000
lan 00000000 0 0001 0 0 3 000000FF
wlan0 00000000 0 0003 0 0 100 00000000";
        assert_eq!(linux_default(routes, false), Some("wlan0"));
        assert_eq!(
            linux_default("lo 00000000 0 0001 0 0 0 00000000", false),
            None
        );
    }
    #[test]
    fn ipv6_default_skips_reject_route() {
        let routes = "00000000000000000000000000000000 00 0 00 0 00000001 0 0 00200200 lo
00000000000000000000000000000000 00 0 00 0 000000ff 0 0 00000003 eth0";
        assert_eq!(linux_default(routes, true), Some("eth0"));
    }
}
