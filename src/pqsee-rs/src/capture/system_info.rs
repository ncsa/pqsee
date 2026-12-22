//! Local, opt-in information about the machine running the analysis.
//! Collect once per run. Never query hostnames, addresses, or remote services.
//! The OS version and link speed also feed the opt-in community report.

#[derive(Clone, Debug)]
pub struct SystemInfo {
    os: String,
    kernel: String,
    cpu: String,
    /// The CPU model alone, such as "Apple M4 Pro"; blank when unknown.
    model: String,
    network: String,
    /// What a community report will say about the machine and its network,
    /// when the run writes one.
    report: Option<ReportedHost>,
}

/// What a community report says about the machine and its network, as the
/// report writes each field. A blank field is one the report leaves blank.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportedHost {
    pub os: String,
    pub kernel: String,
    pub asn: String,
    /// "City, region, country".
    pub location: String,
    pub cpu: String,
    /// "1000 Mbit/s".
    pub link: String,
}

/// The machine row of the live view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    /// The kernel and CPU model, without a community report.
    Local { kernel: String, model: String },
    /// The fields of the community report that the run will send, with the
    /// CPU model in place of its CPU field.
    Reported { report: ReportedHost, model: String },
}

/// The CPU model without trademarks, clock speed and generic words, for the
/// live view: "Intel(R) Core(TM) i5-3470 CPU @ 3.20GHz" is "Intel Core
/// i5-3470", and "AMD EPYC 7763 64-Core Processor" is "AMD EPYC 7763".
pub(super) fn short_model(model: &str) -> String {
    let mut text = ["(R)", "(r)", "(TM)", "(tm)"].iter().fold(model.to_string(), |text, mark| text.replace(mark, ""));
    if let Some(at) = text.find(" @ ") {
        text.truncate(at);
    }
    text.split_whitespace().filter(|word| !matches!(*word, "CPU" | "Processor") && !word.ends_with("-Core")).collect::<Vec<_>>().join(" ")
}

fn clean(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect()
}

impl SystemInfo {
    /// A replay describes the analysis machine, not the original capture host.
    pub fn collect(interface: Option<&str>) -> Self {
        let (os, kernel, model) = platform();
        let mut cpu = std::env::consts::ARCH.to_string();
        if let Ok(count) = std::thread::available_parallelism() {
            cpu.push_str(&format!(
                ", {count} logical CPU{}",
                if count.get() == 1 { "" } else { "s" }
            ));
        }
        if !model.is_empty() {
            cpu.push_str(&format!(", {}", clean(&model)));
        }
        Self {
            os: clean(&os),
            kernel: clean(&kernel),
            cpu,
            model: short_model(&clean(&model)),
            network: interface.map(clean).unwrap_or_else(|| "file replay".into()),
            report: None,
        }
    }

    /// The same machine, with the host fields of the community report that
    /// the run will write, so the live view shows what the report says.
    pub fn with_report(mut self, fields: ReportedHost) -> Self {
        self.report = Some(fields);
        self
    }

    /// The machine row of the live view.
    pub(super) fn host(&self) -> Host {
        match &self.report {
            Some(report) => Host::Reported { report: report.clone(), model: self.model.clone() },
            None => Host::Local { kernel: self.kernel.clone(), model: self.model.clone() },
        }
    }

    /// A machine with these details, for tests of the views.
    #[cfg(test)]
    pub(crate) fn fixed(kernel: &str, model: &str) -> Self {
        let mut info = Self::collect(Some("test0"));
        info.kernel = kernel.to_string();
        info.model = model.to_string();
        info
    }

    pub fn kernel(&self) -> &str {
        &self.kernel
    }

    pub fn cpu(&self) -> &str {
        &self.cpu
    }

    pub(super) fn rows(&self, tcp: u64, udp: u64) -> Vec<(&'static str, String)> {
        let mut rows = vec![
            ("System", format!("{} | Kernel {} | CPU {}", self.os, self.kernel, self.cpu)),
            (
                "Network",
                format!(
                    "{} | TCP {tcp} segments | UDP {udp} datagrams",
                    self.network
                ),
            ),
        ];
        if let Some(report) = &self.report {
            let fields = [&report.os, &report.kernel, &report.asn, &report.location, &report.cpu, &report.link];
            rows.push(("Report", fields.into_iter().filter(|field| !field.is_empty()).map(String::as_str).collect::<Vec<_>>().join(" | ")));
        }
        rows
    }

    /// The same footer below the final plain-text report.
    pub fn report(&self, summary: &super::Summary) -> String {
        self.rows(summary.tcp_segments, summary.udp_datagrams)
            .into_iter()
            .map(|(label, value)| format!("{label:<10}{value}"))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// The OS name and version for the community report, such as "macOS 26.7.3",
/// "Ubuntu 24.04.1 LTS" or "Windows NT 10.0.26100".
pub fn os_version() -> String {
    let (os, kernel, _) = platform();
    let version = if cfg!(windows) { format!("{os} {kernel}") } else { os };
    clean(&version)
}

/// The negotiated link speed of `interface` in Mbit/s, when the system reports one.
pub fn link_speed_mbps(interface: &str) -> Option<u64> {
    let bits = link_speed(interface)?;
    (bits >= 1_000_000).then_some(bits / 1_000_000)
}

#[cfg(target_os = "linux")]
fn link_speed(interface: &str) -> Option<u64> {
    // The kernel reports Mbit/s, or -1 when the link is down or unknown.
    if interface.contains('/') || interface.starts_with('.') {
        return None;
    }
    let mbps: i64 = std::fs::read_to_string(format!("/sys/class/net/{interface}/speed")).ok()?.trim().parse().ok()?;
    u64::try_from(mbps).ok()?.checked_mul(1_000_000)
}

#[cfg(target_os = "macos")]
fn link_speed(interface: &str) -> Option<u64> {
    // The if_data of getifaddrs has a 32-bit ifi_baudrate, which stops at
    // 4.29 Gbit/s; the if_data64 of the NET_RT_IFLIST2 sysctl does not.
    let name = std::ffi::CString::new(interface).ok()?;
    // SAFETY: the name is NUL terminated.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return None;
    }
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_IFLIST2, libc::c_int::try_from(index).ok()?];
    let mut length = 0usize;
    // SAFETY: the first call writes only the length the second call needs.
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 6, std::ptr::null_mut(), &mut length, std::ptr::null_mut(), 0) } != 0 {
        return None;
    }
    let mut buffer = vec![0u8; length];
    // SAFETY: the buffer holds `length` bytes, and the call writes at most that many.
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 6, buffer.as_mut_ptr().cast(), &mut length, std::ptr::null_mut(), 0) } != 0 {
        return None;
    }
    buffer.truncate(length);
    let mut offset = 0;
    while offset + std::mem::size_of::<libc::if_msghdr>() <= buffer.len() {
        // SAFETY: the bytes are a routing message header; read_unaligned needs no alignment.
        let header = unsafe { std::ptr::read_unaligned(buffer.as_ptr().add(offset).cast::<libc::if_msghdr>()) };
        let size = usize::from(header.ifm_msglen);
            if size == 0 {
            break;
        }
        if i32::from(header.ifm_type) == libc::RTM_IFINFO2 && offset + std::mem::size_of::<libc::if_msghdr2>() <= buffer.len()
            {
            // SAFETY: an RTM_IFINFO2 message is an if_msghdr2, within the buffer.
            let info = unsafe { std::ptr::read_unaligned(buffer.as_ptr().add(offset).cast::<libc::if_msghdr2>()) };
            if u32::from(info.ifm_index) == index {
                return Some(info.ifm_data.ifi_baudrate).filter(|&bits| bits > 0);
            }
        }
        offset += size;
    }
    None
}

#[cfg(windows)]
fn link_speed(interface: &str) -> Option<u64> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2};
    // An empty alias resolves to LUID 0, which GetIfEntry2 reads as the first interface.
    if interface.is_empty() {
        return None;
    }
    let alias: Vec<u16> = interface.encode_utf16().chain([0]).collect();
    // SAFETY: MIB_IF_ROW2 is plain data; the alias is NUL terminated and the
    // row is writable, keyed by the LUID that the alias names.
    unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        if ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut row.InterfaceLuid) != 0 || GetIfEntry2(&mut row) != 0 {
            return None;
        }
        // Windows reports u64::MAX when the speed is unknown.
        Some(row.ReceiveLinkSpeed).filter(|&bits| bits > 0 && bits != u64::MAX)
    }
}

#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
fn link_speed(interface: &str) -> Option<u64> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills the pointer it is given.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return None;
    }
    let (mut at, mut bits) = (list, None);
    // SAFETY: the list and what it points to live until freeifaddrs; the
    // ifa_data of an AF_LINK entry is an if_data.
    unsafe {
        while let Some(entry) = at.as_ref() {
            let link = entry.ifa_addr.as_ref().is_some_and(|address| i32::from(address.sa_family) == libc::AF_LINK);
            if link && !entry.ifa_data.is_null() && std::ffi::CStr::from_ptr(entry.ifa_name).to_bytes() == interface.as_bytes() {
                bits = Some((*entry.ifa_data.cast::<libc::if_data>()).ifi_baudrate).filter(|&bits| bits > 0);
                break;
            }
            at = entry.ifa_next;
        }
        libc::freeifaddrs(list);
    }
    bits
}

#[cfg(not(any(windows, target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "linux")))]
fn link_speed(_: &str) -> Option<u64> {
    None
}

/// The kind of network a capture interface is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Medium {
    WiFi,
    Ethernet,
}

impl Medium {
    pub fn name(self) -> &'static str {
        match self {
            Medium::WiFi => "Wi-Fi",
            Medium::Ethernet => "Ethernet",
        }
    }
}

/// What the system says about a capture interface: Wi-Fi or Ethernet, and
/// the negotiated (maximum) link speed in bit/s.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Link {
    pub medium: Option<Medium>,
    pub bits: Option<u64>,
}

impl Link {
    pub fn of(interface: &str) -> Link {
        Link { medium: medium(interface), bits: link_speed(interface) }
    }
}

#[cfg(target_os = "linux")]
fn medium(interface: &str) -> Option<Medium> {
    if interface.is_empty() || interface.contains('/') || interface.starts_with('.') {
        return None;
    }
    let device = std::path::Path::new("/sys/class/net").join(interface);
    if device.join("wireless").exists() || device.join("phy80211").exists() {
        return Some(Medium::WiFi);
    }
    // ARPHRD_ETHER; a bridge, bond or virtual interface also says 1, so
    // only a device with hardware behind it counts as Ethernet.
    let ether = std::fs::read_to_string(device.join("type")).is_ok_and(|kind| kind.trim() == "1");
    (ether && device.join("device").exists()).then_some(Medium::Ethernet)
}

#[cfg(target_os = "macos")]
fn medium(interface: &str) -> Option<Medium> {
    // struct ifreq with ifru_functional_type; SIOCGIFFUNCTIONALTYPE is
    // _IOWR('i', 173, struct ifreq), as `ifconfig -v` uses for its "type:" line.
    #[repr(C)]
    struct Request {
        name: [libc::c_char; libc::IFNAMSIZ],
        functional_type: u32,
        _rest: [u8; 12],
    }
    const SIOCGIFFUNCTIONALTYPE: libc::c_ulong = 0xc020_69ad;
    const WIRED: u32 = 2;
    const WIFI_INFRA: u32 = 3;
    const _: () = assert!(std::mem::size_of::<Request>() == 32);
    let bytes = interface.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ || bytes.contains(&0) {
        return None;
    }
    // SAFETY: the request is plain data with a NUL-terminated name; the socket
    // is closed below.
    unsafe {
        let socket = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if socket < 0 {
            return None;
        }
        let mut request: Request = std::mem::zeroed();
        for (slot, &byte) in request.name.iter_mut().zip(bytes) {
            *slot = byte as libc::c_char;
        }
        let ok = libc::ioctl(socket, SIOCGIFFUNCTIONALTYPE, &mut request) == 0;
        libc::close(socket);
        match (ok, request.functional_type) {
            (true, WIFI_INFRA) => Some(Medium::WiFi),
            (true, WIRED) => Some(Medium::Ethernet),
            _ => None,
        }
    }
}

#[cfg(windows)]
fn medium(interface: &str) -> Option<Medium> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2};
    // IANA ifType values: ethernetCsmacd and ieee80211.
    const ETHERNET: u32 = 6;
    const IEEE80211: u32 = 71;
    // An empty alias resolves to LUID 0, which GetIfEntry2 reads as the first interface.
    if interface.is_empty() {
        return None;
    }
    let alias: Vec<u16> = interface.encode_utf16().chain([0]).collect();
    // SAFETY: as in link_speed.
    unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        if ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut row.InterfaceLuid) != 0 || GetIfEntry2(&mut row) != 0 {
            return None;
        }
        match row.Type {
            IEEE80211 => Some(Medium::WiFi),
            ETHERNET => Some(Medium::Ethernet),
            _ => None,
        }
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn medium(_: &str) -> Option<Medium> {
    None
}

#[cfg(target_os = "linux")]
fn platform() -> (String, String, String) {
    fn read(path: &str) -> String {
        std::fs::read_to_string(path).unwrap_or_default()
    }
    let os = read("/etc/os-release")
        .lines()
        .find_map(|line| line.strip_prefix("PRETTY_NAME="))
        .unwrap_or("Linux")
        .trim_matches(['"', '\''])
        .to_owned();
    let kernel = read("/proc/sys/kernel/osrelease");
    let cpu = read("/proc/cpuinfo")
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            matches!(name.trim(), "model name" | "Hardware").then(|| value.trim().to_owned())
        })
        .unwrap_or_default();
    (
        os,
        if kernel.is_empty() {
            "unknown".into()
        } else {
            kernel
        },
        cpu,
    )
}

#[cfg(target_os = "macos")]
fn platform() -> (String, String, String) {
    fn query(command: &str, args: &[&str]) -> String {
        std::process::Command::new(command)
            .args(args)
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
            .unwrap_or_default()
    }
    let version = query("/usr/bin/sw_vers", &["-productVersion"]);
    let kernel = query("/usr/bin/uname", &["-r"]);
    let cpu = query("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"]);
    (format!("macOS {version}"), format!("Darwin {kernel}"), cpu)
}

#[cfg(windows)]
fn platform() -> (String, String, String) {
    use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
    use windows_sys::Win32::System::{Registry::*, SystemInformation::OSVERSIONINFOW};
    use windows_sys::core::w;

    let mut info = OSVERSIONINFOW::default();
    info.dwOSVersionInfoSize = std::mem::size_of_val(&info) as u32;
    // SAFETY: the size field identifies the live, writable version buffer.
    let kernel = if unsafe { RtlGetVersion(&mut info) } == 0 {
        format!(
            "NT {}.{}.{}",
            info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber
        )
    } else {
        "NT".to_owned()
    };

    let mut buf = [0u16; 256];
    let mut bytes = std::mem::size_of_val(&buf) as u32;
    // SAFETY: both names are NUL terminated and bytes bounds the UTF-16 buffer.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0"),
            w!("ProcessorNameString"),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    let cpu = if result == 0 {
        String::from_utf16_lossy(&buf[..buf.iter().position(|&x| x == 0).unwrap_or(buf.len())])
    } else {
        String::new()
    };
    ("Windows".into(), kernel, cpu)
}

#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
fn platform() -> (String, String, String) {
    let query = |name: &str| {
        let out = std::process::Command::new("/sbin/sysctl").args(["-n", name]).output().ok().filter(|out| out.status.success());
        out.map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned()).unwrap_or_default()
    };
    let system = format!("{} {}", query("kern.ostype"), query("kern.osrelease"));
    // NetBSD's hw.model names the machine, not the processor.
    let cpu = query(if cfg!(target_os = "netbsd") { "machdep.cpu_brand" } else { "hw.model" });
    (system.clone(), system, cpu)
}

#[cfg(not(any(windows, target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "linux")))]
fn platform() -> (String, String, String) {
    (std::env::consts::OS.into(), "unknown".into(), String::new())
}

#[test]
fn os_version_and_link_speed_are_plain() {
    let version = os_version();
    assert!(!version.is_empty() && !version.contains(','), "{version}");
    assert_eq!(link_speed_mbps("no-such-interface0"), None);
    assert_eq!(Link::of("no-such-interface0"), Link::default());
    assert_eq!(Link::of("../etc").medium, None);
    assert_eq!(Link::of("").medium, None);
    assert_eq!(link_speed_mbps("../etc"), None);
    assert_eq!(link_speed_mbps(""), None);
}
