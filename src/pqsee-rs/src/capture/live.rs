//! Live capture from a network interface, as `tcpdump -i` does it, without
//! libpcap: a packet socket on Linux, BPF on macOS, and Packet Monitor ETW on Windows.
//!
//! [`open`] returns a reader that yields a pcap stream (a file header, then
//! one record per packet), so a live interface goes through the same code as
//! a capture file. The stream ends when the packet or time limit is reached,
//! or at the first SIGINT or SIGTERM; a second signal ends the program.
#![cfg_attr(not(any(windows, target_os = "linux", target_os = "macos")), allow(dead_code))]

use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

mod auto;
pub use auto::default_interface;

/// What to capture and when to stop.
#[derive(Clone, Debug)]
pub struct Config {
    pub interface: String,
    /// Stop after this many seconds.
    pub seconds: Option<f64>,
    /// Stop after this many packets.
    pub packets: Option<u64>,
    /// Ask the interface for frames addressed to other hosts too.
    pub promiscuous: bool,
    /// Print live statistics at this interval, in seconds.
    pub stats: Option<f64>,
    /// The output directory as the user gave it, for the live statistics.
    pub output: String,
    /// Show the interactive full-screen view instead of the printed one.
    pub tui: bool,
    /// The identifier catalog that names algorithms in the live view.
    pub catalog: &'static crate::identifiers::Catalog,
}

/// Set by the first SIGINT or SIGTERM.
static STOP: AtomicBool = AtomicBool::new(false);

/// pcap link types of the interfaces a live capture reads.
const LINKTYPE_NULL: u32 = 0;
const LINKTYPE_ETHERNET: u32 = 1;
#[cfg(not(windows))]
const LINKTYPE_RAW: u32 = 101;

/// The longest frame kept. Segmentation offload hands over frames far longer than the MTU.
const SNAPLEN: usize = 262_144;

/// How long a read waits for a packet before it looks at the limits again.
const POLL: Duration = Duration::from_millis(250);

fn pcap_header(linktype: u32) -> Vec<u8> {
    let mut header = Vec::with_capacity(24);
    header.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    header.extend_from_slice(&2u16.to_le_bytes());
    header.extend_from_slice(&4u16.to_le_bytes());
    header.extend_from_slice(&[0; 8]);
    header.extend_from_slice(&(SNAPLEN as u32).to_le_bytes());
    header.extend_from_slice(&linktype.to_le_bytes());
    header
}

fn pcap_record(out: &mut Vec<u8>, seconds: u64, micros: u32, wire_len: usize, data: &[u8]) {
    out.extend_from_slice(&(seconds as u32).to_le_bytes());
    out.extend_from_slice(&micros.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(wire_len.max(data.len()) as u32).to_le_bytes());
    out.extend_from_slice(data);
}

/// What a platform's packet source gives the stream.
trait Source {
    fn linktype(&self) -> u32;
    /// Appends at most `max` packets that arrive within [`POLL`] to `out` as pcap
    /// records and returns how many there were. Zero means none arrived.
    fn receive(&mut self, out: &mut Vec<u8>, max: u64) -> io::Result<u64>;
    /// Packets the kernel dropped because the program read too slowly, if it says.
    fn dropped(&mut self) -> Option<u64>;
}

struct Stream<S: Source> {
    source: S,
    interface: String,
    pending: Vec<u8>,
    position: usize,
    packets: u64,
    packet_limit: Option<u64>,
    deadline: Option<Instant>,
    finished: bool,
}

impl<S: Source> Stream<S> {
    fn finish(&mut self) {
        if !self.finished {
            self.finished = true;
            let dropped = match self.source.dropped() {
                Some(0) | None => String::new(),
                Some(n) => format!("; capture dropped {n} packets that arrived faster than they were read"),
            };
            super::livestats::message(&format!("Captured {} packets on {}{dropped}.", self.packets, self.interface));
        }
    }
}

impl<S: Source> Read for Stream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.position == self.pending.len() {
            self.pending.clear();
            self.position = 0;
            let over = STOP.load(Ordering::Relaxed)
                || self.packet_limit.is_some_and(|limit| self.packets >= limit)
                || self.deadline.is_some_and(|deadline| Instant::now() >= deadline);
            if over {
                self.finish();
                return Ok(0);
            }
            let room = self.packet_limit.map_or(u64::MAX, |limit| limit - self.packets);
            match self.source.receive(&mut self.pending, room) {
                Ok(count) => self.packets += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        let count = buf.len().min(self.pending.len() - self.position);
        buf[..count].copy_from_slice(&self.pending[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

/// Opens `config.interface` and returns its packets as a pcap stream.
pub fn open(config: &Config) -> io::Result<Box<dyn Read>> {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        let source = platform::Capture::open(&config.interface, config.promiscuous).map_err(|error| explain(&config.interface, error))?;
        #[cfg(unix)]
        platform::stop_on_signals();
        let linktype = source.linktype();
        let name = match linktype {
            LINKTYPE_ETHERNET if cfg!(windows) => "Packet Monitor ETW",
            LINKTYPE_ETHERNET => "Ethernet",
            LINKTYPE_NULL => "loopback",
            _ => "raw IP",
        };
        eprintln!("Listening on {} ({name}). Stop with Ctrl-C.", config.interface);
        Ok(Box::new(Stream {
            source,
            interface: config.interface.clone(),
            pending: pcap_header(linktype),
            position: 0,
            packets: 0,
            packet_limit: config.packets,
            // A limit too far away to represent means no limit.
            deadline: config.seconds.and_then(|seconds| Instant::now().checked_add(Duration::try_from_secs_f64(seconds.max(0.0)).ok()?)),
            finished: false,
        }))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = config;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "live capture works on Windows, Linux and macOS; on this system, record a capture file with another tool and give it to pqsee analyze",
        ))
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn explain(interface: &str, error: io::Error) -> io::Error {
    let message = match error.kind() {
        io::ErrorKind::PermissionDenied if cfg!(windows) => {
            format!("no permission to capture on {interface}: run Command Prompt as Administrator")
        }
        io::ErrorKind::PermissionDenied if cfg!(target_os = "linux") => {
            format!("no permission to capture on {interface}: run as root, or give pqsee the capability with `setcap cap_net_raw+ep`")
        }
        io::ErrorKind::PermissionDenied => format!("no permission to capture on {interface}: run as root, or get read access to /dev/bpf*"),
        _ => format!("cannot capture on {interface}: {error}"),
    };
    io::Error::new(error.kind(), message)
}

#[cfg(any(windows, test))]
mod pktmon;

#[cfg(windows)]
#[path = "live/windows.rs"]
mod platform;

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::ffi::CString;
    use std::mem;

    const ETH_P_ALL: u16 = 0x0003;
    const PACKET_OUTGOING: u8 = 4;
    const ARPHRD_ETHER: u16 = 1;
    const ARPHRD_LOOPBACK: u16 = 772;
    const ARPHRD_NONE: u16 = 0xFFFE;

    fn now() -> (u64, u32) {
        let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        (since.as_secs(), since.subsec_micros())
    }

    pub struct Capture {
        fd: libc::c_int,
        linktype: u32,
        loopback: bool,
        buffer: Vec<u8>,
    }

    fn check(result: libc::c_int) -> io::Result<libc::c_int> {
        if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
    }

    fn set<T>(fd: libc::c_int, level: libc::c_int, name: libc::c_int, value: &T) -> io::Result<()> {
        // SAFETY: `value` points to a live `T` of the size given.
        check(unsafe { libc::setsockopt(fd, level, name, (value as *const T).cast(), mem::size_of::<T>() as libc::socklen_t) }).map(|_| ())
    }

    impl Capture {
        pub fn open(interface: &str, promiscuous: bool) -> io::Result<Self> {
            let name = CString::new(interface).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name"))?;
            if name.as_bytes().len() >= libc::IFNAMSIZ {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no such interface"));
            }
            // SAFETY: `name` is a NUL-terminated string.
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            if index == 0 {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no such interface"));
            }
            // SAFETY: plain system call.
            let fd = check(unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, i32::from(ETH_P_ALL.to_be())) })?;
            let capture = Capture { fd, linktype: LINKTYPE_ETHERNET, loopback: false, buffer: vec![0; SNAPLEN] };
            capture.configure(&name, index as libc::c_int, promiscuous)
        }

        fn configure(mut self, name: &CString, index: libc::c_int, promiscuous: bool) -> io::Result<Self> {
            // The hardware type says which link header the frames carry.
            // SAFETY: an all-zero ifreq is valid, and the name fits (checked by the caller).
            let mut request: libc::ifreq = unsafe { mem::zeroed() };
            for (to, from) in request.ifr_name.iter_mut().zip(name.as_bytes()) {
                *to = *from as libc::c_char;
            }
            // SAFETY: SIOCGIFHWADDR fills the ifreq it is given.
            check(unsafe { libc::ioctl(self.fd, libc::SIOCGIFHWADDR as _, &mut request) })?;
            // SAFETY: SIOCGIFHWADDR set the hardware address member of the union.
            let hardware = unsafe { request.ifr_ifru.ifru_hwaddr.sa_family };
            (self.linktype, self.loopback) = match hardware {
                ARPHRD_ETHER => (LINKTYPE_ETHERNET, false),
                ARPHRD_LOOPBACK => (LINKTYPE_ETHERNET, true),
                ARPHRD_NONE => (LINKTYPE_RAW, false),
                other => return Err(io::Error::new(io::ErrorKind::Unsupported, format!("link type {other} is not supported"))),
            };
            // SAFETY: an all-zero sockaddr_ll is valid.
            let mut address: libc::sockaddr_ll = unsafe { mem::zeroed() };
            address.sll_family = libc::AF_PACKET as libc::c_ushort;
            address.sll_protocol = ETH_P_ALL.to_be();
            address.sll_ifindex = index;
            // SAFETY: `address` is a sockaddr_ll of the size given.
            check(unsafe { libc::bind(self.fd, (&address as *const libc::sockaddr_ll).cast(), mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t) })?;
            if promiscuous {
                // SAFETY: an all-zero packet_mreq is valid.
                let mut membership: libc::packet_mreq = unsafe { mem::zeroed() };
                membership.mr_ifindex = index;
                membership.mr_type = libc::PACKET_MR_PROMISC as libc::c_ushort;
                // Not every interface can be promiscuous; its own traffic is still captured.
                let _ = set(self.fd, libc::SOL_PACKET, libc::PACKET_ADD_MEMBERSHIP, &membership);
            }
            // A larger receive queue rides out bursts; the kernel caps it at its own limit.
            let _ = set(self.fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &(32 * 1024 * 1024 as libc::c_int));
            let wait = libc::timeval { tv_sec: 0, tv_usec: POLL.as_micros() as _ };
            set(self.fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &wait)?;
            Ok(self)
        }
    }

    impl Source for Capture {
        fn linktype(&self) -> u32 {
            self.linktype
        }

        fn receive(&mut self, out: &mut Vec<u8>, max: u64) -> io::Result<u64> {
            let mut count = 0;
            let mut flags = libc::MSG_TRUNC;
            // After the first packet, take what is already queued without waiting.
            while count < max.min(256) {
                // SAFETY: an all-zero sockaddr_ll is valid.
                let mut from: libc::sockaddr_ll = unsafe { mem::zeroed() };
                let mut from_len = mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                // SAFETY: the buffer and the address are live and as long as stated.
                let length = unsafe {
                    libc::recvfrom(self.fd, self.buffer.as_mut_ptr().cast(), self.buffer.len(), flags, (&mut from as *mut libc::sockaddr_ll).cast(), &mut from_len)
                };
                if length < 0 {
                    let error = io::Error::last_os_error();
                    return match error.kind() {
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Ok(count),
                        _ if count > 0 => Ok(count),
                        _ => Err(error),
                    };
                }
                flags = libc::MSG_TRUNC | libc::MSG_DONTWAIT;
                // The loopback interface shows every packet twice: going out and coming in.
                if self.loopback && from.sll_pkttype == PACKET_OUTGOING {
                    continue;
                }
                let wire = length as usize;
                let (seconds, micros) = now();
                pcap_record(out, seconds, micros, wire, &self.buffer[..wire.min(self.buffer.len())]);
                count += 1;
            }
            Ok(count)
        }

        fn dropped(&mut self) -> Option<u64> {
            // SAFETY: an all-zero tpacket_stats is valid, and getsockopt fills at most its size.
            let mut stats: libc::tpacket_stats = unsafe { mem::zeroed() };
            let mut length = mem::size_of::<libc::tpacket_stats>() as libc::socklen_t;
            let result = unsafe { libc::getsockopt(self.fd, libc::SOL_PACKET, libc::PACKET_STATISTICS, (&mut stats as *mut libc::tpacket_stats).cast(), &mut length) };
            (result == 0).then_some(u64::from(stats.tp_drops))
        }
    }

    impl Drop for Capture {
        fn drop(&mut self) {
            // SAFETY: the descriptor is ours and is closed once.
            unsafe { libc::close(self.fd) };
        }
    }

    pub fn stop_on_signals() {
        super::install_handlers();
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use std::ffi::CString;

    // ioctl requests of <net/bpf.h>.
    const BIOCSBLEN: libc::c_ulong = 0xC004_4266;
    const BIOCGBLEN: libc::c_ulong = 0x4004_4266;
    const BIOCPROMISC: libc::c_ulong = 0x2000_4269;
    const BIOCGDLT: libc::c_ulong = 0x4004_426A;
    const BIOCSETIF: libc::c_ulong = 0x8020_426C;
    const BIOCSRTIMEOUT: libc::c_ulong = 0x8010_426D;
    const BIOCGSTATS: libc::c_ulong = 0x4008_426F;
    const BIOCIMMEDIATE: libc::c_ulong = 0x8004_4270;
    const DLT_NULL: u32 = 0;
    const DLT_EN10MB: u32 = 1;
    const DLT_RAW: u32 = 12;

    pub struct Capture {
        fd: libc::c_int,
        linktype: u32,
        buffer: Vec<u8>,
    }

    fn check(result: libc::c_int) -> io::Result<libc::c_int> {
        if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
    }

    impl Capture {
        pub fn open(interface: &str, promiscuous: bool) -> io::Result<Self> {
            let name = CString::new(interface).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name"))?;
            if name.as_bytes().len() >= 16 {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no such interface"));
            }
            let mut fd = -1;
            let mut last = io::Error::new(io::ErrorKind::NotFound, "no free /dev/bpf device");
            for unit in 0..256 {
                let path = CString::new(format!("/dev/bpf{unit}")).expect("path");
                // SAFETY: `path` is a NUL-terminated string.
                fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
                if fd >= 0 {
                    break;
                }
                last = io::Error::last_os_error();
                // A busy device is in use by another capture; the next one may be free.
                if last.raw_os_error() != Some(libc::EBUSY) {
                    break;
                }
            }
            if fd < 0 {
                return Err(last);
            }
            let mut capture = Capture { fd, linktype: LINKTYPE_ETHERNET, buffer: Vec::new() };
            // struct ifreq: a 16-byte name and a 16-byte union.
            let mut request = [0u8; 32];
            request[..name.as_bytes().len()].copy_from_slice(name.as_bytes());
            let mut size: libc::c_uint = 1 << 20;
            let on: libc::c_uint = 1;
            let wait = libc::timeval { tv_sec: 0, tv_usec: POLL.as_micros() as _ };
            let mut dlt: libc::c_uint = 0;
            // SAFETY: each request gets a live value of the type <net/bpf.h> gives it.
            unsafe {
                // The buffer size can only be set before the interface; a refusal leaves the default.
                libc::ioctl(fd, BIOCSBLEN, &mut size);
                check(libc::ioctl(fd, BIOCSETIF, request.as_mut_ptr())).map_err(|error| match error.raw_os_error() {
                    Some(libc::ENXIO) => io::Error::new(io::ErrorKind::NotFound, "no such interface"),
                    _ => error,
                })?;
                check(libc::ioctl(fd, BIOCIMMEDIATE, &on))?;
                check(libc::ioctl(fd, BIOCSRTIMEOUT, &wait))?;
                check(libc::ioctl(fd, BIOCGBLEN, &mut size))?;
                check(libc::ioctl(fd, BIOCGDLT, &mut dlt))?;
                if promiscuous {
                    // Not every interface can be promiscuous; its own traffic is still captured.
                    libc::ioctl(fd, BIOCPROMISC);
                }
            }
            capture.linktype = match dlt {
                DLT_EN10MB => LINKTYPE_ETHERNET,
                DLT_NULL => LINKTYPE_NULL,
                DLT_RAW => LINKTYPE_RAW,
                other => return Err(io::Error::new(io::ErrorKind::Unsupported, format!("link type {other} is not supported"))),
            };
            capture.buffer = vec![0; size as usize];
            Ok(capture)
        }
    }

    impl Source for Capture {
        fn linktype(&self) -> u32 {
            self.linktype
        }

        fn receive(&mut self, out: &mut Vec<u8>, max: u64) -> io::Result<u64> {
            // SAFETY: the buffer is live and as long as stated. A BPF read returns whole packets.
            let length = unsafe { libc::read(self.fd, self.buffer.as_mut_ptr().cast(), self.buffer.len()) };
            if length < 0 {
                let error = io::Error::last_os_error();
                return if error.kind() == io::ErrorKind::WouldBlock { Ok(0) } else { Err(error) };
            }
            let data = &self.buffer[..length as usize];
            let (mut at, mut count) = (0, 0);
            // Each packet has a bpf_hdr: a 32-bit timeval, the captured and the
            // original length, and the header's own length. Packets are padded to 4 bytes.
            while at + 18 <= data.len() && count < max {
                let word = |offset: usize| u32::from_ne_bytes(data[at + offset..at + offset + 4].try_into().expect("4 bytes"));
                let (seconds, micros, captured, wire) = (word(0), word(4), word(8) as usize, word(12) as usize);
                let header = usize::from(u16::from_ne_bytes([data[at + 16], data[at + 17]]));
                let Some(packet) = data.get(at + header..at + header + captured) else { break };
                pcap_record(out, u64::from(seconds), micros, wire, packet);
                count += 1;
                at += (header + captured + 3) & !3;
            }
            Ok(count)
        }

        fn dropped(&mut self) -> Option<u64> {
            // struct bpf_stat: packets received and packets dropped.
            let mut stats = [0 as libc::c_uint; 2];
            // SAFETY: BIOCGSTATS fills a bpf_stat, which is two unsigned ints.
            let result = unsafe { libc::ioctl(self.fd, BIOCGSTATS, stats.as_mut_ptr()) };
            (result == 0).then_some(u64::from(stats[1]))
        }
    }

    impl Drop for Capture {
        fn drop(&mut self) {
            // SAFETY: the descriptor is ours and is closed once.
            unsafe { libc::close(self.fd) };
        }
    }

    pub fn stop_on_signals() {
        super::install_handlers();
    }
}

/// For a replay of capture files: the first SIGINT or SIGTERM ends the replay
/// so that the report is still written. Other systems keep their default.
pub fn stop_on_signals() {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    install_handlers();
}

/// True after the first SIGINT or SIGTERM.
pub fn stopped() -> bool {
    STOP.load(Ordering::Relaxed)
}

/// Asks the capture or replay to end so the report is still written.
/// The TUI quit key uses it; a signal handler sets the same flag.
pub fn request_stop() {
    STOP.store(true, Ordering::Relaxed);
}

/// The first SIGINT or SIGTERM ends the capture so that the report is still
/// written; the handler then removes itself, so a second signal ends the program.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn install_handlers() {
    extern "C" fn stop(_signal: libc::c_int) {
        STOP.store(true, Ordering::Relaxed);
    }
    for signal in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: an all-zero sigaction is valid; the handler only stores to an atomic.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = stop as extern "C" fn(libc::c_int) as libc::sighandler_t;
            // No SA_RESTART: a waiting read returns, and the loop sees the flag.
            action.sa_flags = libc::SA_RESETHAND;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(signal, &action, std::ptr::null_mut());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(Vec<Vec<u8>>);

    impl Source for Fixed {
        fn linktype(&self) -> u32 {
            LINKTYPE_ETHERNET
        }
        fn receive(&mut self, out: &mut Vec<u8>, _max: u64) -> io::Result<u64> {
            match self.0.pop() {
                Some(frame) => {
                    pcap_record(out, 1_700_000_000, 250_000, frame.len(), &frame);
                    Ok(1)
                }
                None => Ok(0),
            }
        }
        fn dropped(&mut self) -> Option<u64> {
            None
        }
    }

    #[test]
    fn packets_become_a_pcap_stream_that_ends_at_the_limit() {
        let source = Fixed(vec![vec![3; 60], vec![2; 60], vec![1; 60]]);
        let mut stream = Stream {
            source,
            interface: "test0".into(),
            pending: pcap_header(LINKTYPE_ETHERNET),
            position: 0,
            packets: 0,
            packet_limit: Some(2),
            deadline: None,
            finished: false,
        };
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes.len(), 24 + 2 * (16 + 60));
        assert_eq!(&bytes[..4], &[0xd4, 0xc3, 0xb2, 0xa1]);
        assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), LINKTYPE_ETHERNET);
        assert_eq!(u32::from_le_bytes(bytes[24..28].try_into().unwrap()), 1_700_000_000);
        assert_eq!(u32::from_le_bytes(bytes[32..36].try_into().unwrap()), 60);
        assert_eq!(bytes[40], 1);
        assert_eq!(bytes[24 + 76 + 16], 2);
    }
}
