//! Local, opt-in information about the machine running the analysis.
//! Collect once per run. Never query hostnames, addresses, or remote services.

#[derive(Clone, Debug)]
pub struct SystemInfo {
    os: String,
    kernel: String,
    cpu: String,
    network: String,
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
            network: interface.map(clean).unwrap_or_else(|| "file replay".into()),
        }
    }

    pub(super) fn rows(&self, tcp: u64, udp: u64) -> [(&'static str, String); 3] {
        [
            ("System", format!("{} | Kernel {}", self.os, self.kernel)),
            ("CPU", self.cpu.clone()),
            (
                "Network",
                format!(
                    "{} | TCP {tcp} segments | UDP {udp} datagrams",
                    self.network
                ),
            ),
        ]
    }

    /// The same footer below the final plain-text report.
    pub fn report(&self, summary: &super::Summary) -> String {
        self.rows(summary.tcp_segments, summary.udp_datagrams)
            .map(|(label, value)| format!("{label:<10}{value}"))
            .join("\n")
    }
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

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn platform() -> (String, String, String) {
    (std::env::consts::OS.into(), "unknown".into(), String::new())
}
