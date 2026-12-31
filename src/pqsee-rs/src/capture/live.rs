//! Live capture from a network interface, as `tcpdump -i` does it, without
//! libpcap: a packet socket on Linux, BPF on macOS and the BSDs, and Packet Monitor ETW on Windows.
//!
//! [`open`] returns a reader that yields a pcap stream (a file header, then
//! one record per packet), so a live interface goes through the same code as
//! a capture file. The stream ends when the packet or time limit is reached,
//! or at the first SIGINT or SIGTERM; a second signal ends the program.
#![cfg_attr(not(any(windows, target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")), allow(dead_code))]

use std::io::{self, Read};
use super::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

mod auto;
pub use auto::default_interface;

/// What to capture and when to stop.
pub struct Config {
    pub interface: String,
    /// Stop after this many seconds.
    pub seconds: Option<f64>,
    /// Stop after this many packets.
    pub packets: Option<u64>,
    /// Ask the interface for frames addressed to other hosts too.
    pub promiscuous: bool,
    /// `--lite`: on Linux, read a small socket queue and no packet ring.
    pub lite: bool,
    /// Print live statistics at this interval, in seconds.
    pub stats: Option<f64>,
    /// The output directory as the user gave it, for the live statistics.
    pub output: String,
    /// Show the interactive full-screen view instead of the printed one.
    pub tui: bool,
    /// The identifier catalog that names algorithms in the live view.
    pub catalog: &'static crate::identifiers::Catalog,
    /// The interface, when [`Config::open`] opened it before the capture runs.
    pub opened: Opened,
}

/// A stream opened ahead of the capture that reads it.
#[derive(Default)]
pub struct Opened(std::cell::RefCell<Option<Box<dyn Read>>>);

impl Config {
    /// Opens the interface now, so that a missing permission shows before
    /// anything else happens. The time limit starts when the capture reads it.
    pub fn open(&self) -> io::Result<()> {
        let stream = open(self)?;
        *self.opened.0.borrow_mut() = Some(stream);
        Ok(())
    }

    /// The stream of [`Config::open`], or a new one.
    pub(super) fn stream(&self) -> io::Result<Box<dyn Read>> {
        match self.opened.0.borrow_mut().take() {
            Some(stream) => Ok(stream),
            None => open(self),
        }
    }
}

/// Set by the first SIGINT or SIGTERM.
static STOP: AtomicBool = AtomicBool::new(false);

/// Packets the kernel dropped so far in the live capture, refreshed every second.
static DROPPED: AtomicU64 = AtomicU64::new(0);

/// The message of a live capture that ended.
static ENDING: Mutex<Option<String>> = Mutex::new(None);

/// The message of the live capture that ended, once. It ends the live view, so it waits
/// until the connections that were still open have their records.
pub fn ending() -> Option<String> {
    ENDING.lock().unwrap_or_else(|error| error.into_inner()).take()
}

/// How often the drop count is asked of the kernel.
const DROP_CHECK: Duration = Duration::from_secs(1);

/// Packets the kernel dropped so far because they arrived faster than PQSee
/// read them. Zero for a capture file.
pub fn dropped() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

/// The share of packets dropped from which the live view warns and the
/// counts may miss handshakes.
pub const DROP_WARNING: f64 = 0.01;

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

/// Removes the leading pcap records older than `since`, in microseconds since
/// 1970, and returns how many. Queued packets are in the order of their times.
fn leave_out_before(records: &mut Vec<u8>, since: u64) -> u64 {
    let word = |at: usize| records[at..at + 4].try_into().map(u32::from_le_bytes).expect("four bytes");
    let (mut at, mut count) = (0, 0);
    while at + 16 <= records.len() && u64::from(word(at)) * 1_000_000 + u64::from(word(at + 4)) < since {
        at += 16 + word(at + 8) as usize;
        count += 1;
    }
    records.drain(..at.min(records.len()));
    count
}

/// What a platform's packet source gives the stream.
trait Source {
    fn linktype(&self) -> u32;
    /// Appends at most `max` packets that arrive within [`POLL`] to `out` as pcap
    /// records and returns how many there were. Zero means none arrived.
    fn receive(&mut self, out: &mut Vec<u8>, max: u64) -> io::Result<u64>;
    /// Packets the kernel dropped since the capture began because the program
    /// read too slowly, if it says.
    fn dropped(&mut self) -> Option<u64>;
}

struct Stream<S: Source> {
    source: S,
    interface: String,
    pending: Vec<u8>,
    position: usize,
    packets: u64,
    packet_limit: Option<u64>,
    /// The time limit, and when it ends: it starts with the first read.
    seconds: Option<f64>,
    deadline: Option<Instant>,
    /// When the first read came, in microseconds since 1970. The kernel queues
    /// packets from the moment the interface opens; those before this are left out,
    /// such as the location lookup of a community report.
    since: Option<u64>,
    finished: bool,
    /// When the drop count was last asked of the kernel.
    drops_checked: Instant,
}

impl<S: Source> Stream<S> {
    fn check_drops(&mut self) -> u64 {
        self.drops_checked = Instant::now();
        let dropped = self.source.dropped().unwrap_or(0);
        DROPPED.store(dropped, Ordering::Relaxed);
        dropped
    }

    fn finish(&mut self) {
        if !self.finished {
            self.finished = true;
            let n = self.check_drops();
            let dropped = match super::livestats::drop_share(n, self.packets) {
                None => String::new(),
                Some((share, warn)) => format!(
                    "; capture dropped {} packets ({share}) that arrived faster than they were read{}",
                    super::livestats::grouped(n),
                    if warn { ", so the counts may miss handshakes" } else { "" }
                ),
            };
            *ENDING.lock().unwrap_or_else(|error| error.into_inner()) =
                Some(format!("Captured {} packets on {}{dropped}.", self.packets, self.interface));
        }
    }
}

impl<S: Source> Read for Stream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let since = *self.since.get_or_insert_with(|| {
            let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
            since.as_micros() as u64
        });
        // A limit too far away to represent means no limit.
        if let Some(seconds) = self.seconds.take() {
            self.deadline = Duration::try_from_secs_f64(seconds.max(0.0)).ok().and_then(|limit| Instant::now().checked_add(limit));
        }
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
                Ok(count) => {
                    self.packets += count - leave_out_before(&mut self.pending, since);
                    if !self.pending.is_empty() {
                        self.since = Some(0);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
            if self.drops_checked.elapsed() >= DROP_CHECK {
                self.check_drops();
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
    #[cfg(any(windows, target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    {
        DROPPED.store(0, Ordering::Relaxed);
        let source = platform::Capture::open(&config.interface, config.promiscuous, config.lite).map_err(|error| explain(&config.interface, error))?;
        #[cfg(unix)]
        platform::stop_on_signals();
        let linktype = source.linktype();
        let name = match linktype {
            LINKTYPE_ETHERNET if cfg!(windows) => "Packet Monitor ETW",
            LINKTYPE_ETHERNET => "Ethernet",
            LINKTYPE_NULL => "loopback",
            _ => "raw IP",
        };
        // Wi-Fi or Ethernet as the system reports it, with the negotiated speed.
        let link = super::Link::of(&config.interface);
        let kind = match link.medium {
            Some(medium) if cfg!(windows) => format!("{} via {name}", medium.name()),
            Some(medium) if linktype == LINKTYPE_ETHERNET => medium.name().to_string(),
            _ => name.to_string(),
        };
        let speed = link.bits.map_or(String::new(), |bits| format!(", {} link", super::livestats::rate_text(bits as f64)));
        eprintln!("Listening on {} ({kind}{speed}). Stop with Ctrl-C.", config.interface);
        Ok(Box::new(Stream {
            source,
            interface: config.interface.clone(),
            pending: pcap_header(linktype),
            position: 0,
            packets: 0,
            packet_limit: config.packets,
            seconds: config.seconds,
            deadline: None,
            since: None,
            finished: false,
            drops_checked: Instant::now(),
        }))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
    {
        let _ = config;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "live capture works on Windows, Linux, macOS, FreeBSD, OpenBSD and NetBSD; on this system, record a capture file with another tool and give it to pqsee analyze",
        ))
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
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

/// Where the TPACKET_V3 block header (`tpacket_hdr_v1`) starts in a block.
#[cfg(any(target_os = "linux", test))]
const BLOCK_HEADER: usize = 8;
/// A packet's `tpacket3_hdr`, aligned to 16 bytes; its `sockaddr_ll` follows.
#[cfg(any(target_os = "linux", test))]
const PACKET_HEADER: usize = 48;
/// Where `sll_pkttype` is in a `sockaddr_ll`.
#[cfg(any(target_os = "linux", test))]
const SLL_PKTTYPE: usize = 10;
/// `sll_pkttype` of a packet the host sent.
#[cfg(any(target_os = "linux", test))]
const PACKET_OUTGOING: u8 = 4;

/// Appends at most `max` packets of a TPACKET_V3 block to `out` as pcap
/// records and returns how many there were. On loopback, only the incoming
/// copy of each packet is kept. A packet that does not fit the block is skipped.
#[cfg(any(target_os = "linux", test))]
fn ring_block(block: &[u8], out: &mut Vec<u8>, max: u64, loopback: bool) -> u64 {
    let word = |at: usize| block.get(at..at + 4).map_or(0, |b| u32::from_ne_bytes(b.try_into().expect("4 bytes")) as usize);
    // tpacket_hdr_v1: status, packets, offset of the first packet.
    let (packets, first) = (word(BLOCK_HEADER + 4), word(BLOCK_HEADER + 8));
    let (mut at, mut count) = (first, 0);
    for _ in 0..packets {
        if at == 0 || at + PACKET_HEADER + SLL_PKTTYPE >= block.len() || count >= max {
            break;
        }
        // tpacket3_hdr: next offset, seconds, nanoseconds, captured and wire length, status, MAC offset.
        let (next, seconds, nanos, captured, wire) = (word(at), word(at + 4), word(at + 8), word(at + 12), word(at + 16));
        let mac = usize::from(u16::from_ne_bytes([block[at + 24], block[at + 25]]));
        let outgoing = block[at + PACKET_HEADER + SLL_PKTTYPE] == PACKET_OUTGOING;
        // The loopback interface shows every packet twice: going out and coming in.
        if let Some(packet) = block.get(at + mac..at + mac + captured).filter(|_| !(loopback && outgoing)) {
            pcap_record(out, seconds as u64, (nanos / 1000) as u32, wire, packet);
            count += 1;
        }
        if next == 0 {
            break;
        }
        at += next;
    }
    count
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
    const PACKET_OUTGOING: u8 = libc::PACKET_OUTGOING;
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
        /// Drops counted so far: each PACKET_STATISTICS read resets the kernel's count.
        drops: u64,
        /// The shared packet ring; without one, each packet is a recvfrom call.
        ring: Option<Ring>,
    }

    /// A TPACKET_V3 receive ring: the kernel fills blocks of packets in memory
    /// it shares with PQSee, so a busy link costs no system call and no copy
    /// per packet, and a burst waits in the ring instead of being dropped.
    struct Ring {
        map: *mut u8,
        block_size: usize,
        blocks: usize,
        /// The next block to read, in the order the kernel fills them.
        current: usize,
    }

    /// One block holds the longest frame that segmentation offload hands over.
    const BLOCK_SIZE: u32 = 4 << 20;
    /// 128 MiB, about 0.1 s of a full 10 Gbit/s link; fewer blocks if the kernel refuses that.
    const BLOCK_COUNTS: [u32; 3] = [32, 8, 2];
    /// The socket queue of --lite; the kernel doubles it for its own overhead.
    const LITE_QUEUE: libc::c_int = 1 << 20;
    /// The kernel hands over a block that is not full after this many milliseconds.
    const BLOCK_TIMEOUT_MS: u32 = 50;

    impl Ring {
        fn new(fd: libc::c_int) -> io::Result<Ring> {
            let version = libc::tpacket_versions::TPACKET_V3 as libc::c_int;
            set(fd, libc::SOL_PACKET, libc::PACKET_VERSION, &version)?;
            let mut last = io::Error::from(io::ErrorKind::OutOfMemory);
            for blocks in BLOCK_COUNTS {
                let request = libc::tpacket_req3 {
                    tp_block_size: BLOCK_SIZE,
                    tp_block_nr: blocks,
                    tp_frame_size: 2048,
                    tp_frame_nr: BLOCK_SIZE / 2048 * blocks,
                    tp_retire_blk_tov: BLOCK_TIMEOUT_MS,
                    tp_sizeof_priv: 0,
                    tp_feature_req_word: 0,
                };
                if let Err(error) = set(fd, libc::SOL_PACKET, libc::PACKET_RX_RING, &request) {
                    last = error;
                    continue;
                }
                let size = BLOCK_SIZE as usize * blocks as usize;
                // SAFETY: maps the ring the kernel just made for this socket.
                let map = unsafe { libc::mmap(std::ptr::null_mut(), size, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd, 0) };
                if map == libc::MAP_FAILED {
                    last = io::Error::last_os_error();
                    // Release the ring, or the kernel keeps filling it and recvfrom sees nothing.
                    // SAFETY: an all-zero tpacket_req3 is valid and asks for no ring.
                    let none: libc::tpacket_req3 = unsafe { mem::zeroed() };
                    set(fd, libc::SOL_PACKET, libc::PACKET_RX_RING, &none)?;
                    continue;
                }
                return Ok(Ring { map: map.cast(), block_size: BLOCK_SIZE as usize, blocks: blocks as usize, current: 0 });
            }
            Err(last)
        }

        /// The status word of the current block, which the kernel and PQSee hand back and forth.
        fn status(&self) -> &std::sync::atomic::AtomicU32 {
            // SAFETY: the block lies in the mapping, and its status word, the
            // first of the header after two 32-bit fields, is 4-byte aligned.
            unsafe { &*(self.map.add(self.current * self.block_size + mem::offset_of!(libc::tpacket_block_desc, hdr)) as *const std::sync::atomic::AtomicU32) }
        }

        /// Appends the packets of the current block, if the kernel handed it
        /// over, to `out` and gives the block back.
        fn read_block(&mut self, out: &mut Vec<u8>, max: u64, loopback: bool) -> u64 {
            if self.status().load(Ordering::Acquire) & libc::TP_STATUS_USER == 0 {
                return 0;
            }
            // SAFETY: the kernel handed the block to PQSee, and it stays put
            // until the status word gives it back.
            let block = unsafe { std::slice::from_raw_parts(self.map.add(self.current * self.block_size), self.block_size) };
            let count = super::ring_block(block, out, max, loopback);
            self.status().store(libc::TP_STATUS_KERNEL, Ordering::Release);
            self.current = (self.current + 1) % self.blocks;
            count
        }
    }

    // The layouts ring_block reads, as <linux/if_packet.h> gives them.
    const _: () = {
        assert!(mem::offset_of!(libc::tpacket_block_desc, hdr) == super::BLOCK_HEADER);
        assert!((mem::size_of::<libc::tpacket3_hdr>() + 15) & !15 == super::PACKET_HEADER);
        assert!(mem::offset_of!(libc::tpacket3_hdr, tp_mac) == 24);
        assert!(mem::offset_of!(libc::sockaddr_ll, sll_pkttype) == super::SLL_PKTTYPE);
        assert!(PACKET_OUTGOING == super::PACKET_OUTGOING);
    };

    impl Drop for Ring {
        fn drop(&mut self) {
            // SAFETY: the mapping is ours and is unmapped once.
            unsafe { libc::munmap(self.map.cast(), self.block_size * self.blocks) };
        }
    }

    fn check(result: libc::c_int) -> io::Result<libc::c_int> {
        if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
    }

    fn set<T>(fd: libc::c_int, level: libc::c_int, name: libc::c_int, value: &T) -> io::Result<()> {
        // SAFETY: `value` points to a live `T` of the size given.
        check(unsafe { libc::setsockopt(fd, level, name, (value as *const T).cast(), mem::size_of::<T>() as libc::socklen_t) }).map(|_| ())
    }

    impl Capture {
        pub fn open(interface: &str, promiscuous: bool, lite: bool) -> io::Result<Self> {
            let name = CString::new(interface).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name"))?;
            if name.as_bytes().len() >= libc::IFNAMSIZ {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no such interface"));
            }
            // SAFETY: `name` is a NUL-terminated string.
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            if index == 0 {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no such interface"));
            }
            // Protocol 0 receives nothing until the bind picks the interface
            // and ETH_P_ALL; otherwise frames of every interface would arrive
            // while the ring is set up, as libpcap also avoids.
            // SAFETY: plain system call.
            let fd = check(unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) })?;
            let capture = Capture { fd, linktype: LINKTYPE_ETHERNET, loopback: false, buffer: Vec::new(), drops: 0, ring: None };
            capture.configure(&name, index as libc::c_int, promiscuous, lite)
        }

        fn configure(mut self, name: &CString, index: libc::c_int, promiscuous: bool, lite: bool) -> io::Result<Self> {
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
            // The ring comes before the bind, so that no packet waits outside it.
            // A kernel without TPACKET_V3, or without the memory, leaves recvfrom.
            self.ring = if lite { None } else { Ring::new(self.fd).ok() };
            if self.ring.is_none() {
                self.buffer = vec![0; SNAPLEN];
            }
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
            // With --lite the queue is all there is, and root may pass that limit for it.
            let queue: libc::c_int = if lite { LITE_QUEUE } else { 32 << 20 };
            if !lite || set(self.fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &queue).is_err() {
                let _ = set(self.fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &queue);
            }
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
            if let Some(ring) = &mut self.ring {
                let count = ring.read_block(out, max, self.loopback);
                if count > 0 || ring.status().load(Ordering::Acquire) & libc::TP_STATUS_USER != 0 {
                    return Ok(count);
                }
                // Wait for the kernel to hand over the next block.
                let mut wait = libc::pollfd { fd: self.fd, events: libc::POLLIN | libc::POLLERR, revents: 0 };
                // SAFETY: one live pollfd.
                if unsafe { libc::poll(&mut wait, 1, POLL.as_millis() as libc::c_int) } < 0 {
                    let error = io::Error::last_os_error();
                    return if error.kind() == io::ErrorKind::Interrupted { Ok(0) } else { Err(error) };
                }
                // The interface went down: recvfrom would fail, and poll would return at once forever.
                if wait.revents & libc::POLLERR != 0 {
                    let mut code: libc::c_int = 0;
                    let mut size = mem::size_of::<libc::c_int>() as libc::socklen_t;
                    // SAFETY: SO_ERROR fills one int of the size given.
                    check(unsafe { libc::getsockopt(self.fd, libc::SOL_SOCKET, libc::SO_ERROR, (&mut code as *mut libc::c_int).cast(), &mut size) })?;
                    if code != 0 {
                        return Err(io::Error::from_raw_os_error(code));
                    }
                }
                return Ok(ring.read_block(out, max, self.loopback));
            }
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
            // The kernel counts from the last read, so the total adds up here.
            self.drops += u64::from(stats.tp_drops);
            (result == 0).then_some(self.drops)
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

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
mod platform {
    use super::*;
    use std::ffi::CString;

    // ioctl requests of <net/bpf.h>.
    const BIOCSBLEN: libc::c_ulong = 0xC004_4266;
    const BIOCGBLEN: libc::c_ulong = 0x4004_4266;
    const BIOCPROMISC: libc::c_ulong = 0x2000_4269;
    const BIOCGDLT: libc::c_ulong = 0x4004_426A;
    const BIOCIMMEDIATE: libc::c_ulong = 0x8004_4270;
    // These carry the size of their structure: NetBSD has a larger ifreq and
    // bpf_stat, and gave BIOCSRTIMEOUT a new number.
    const NETBSD: bool = cfg!(target_os = "netbsd");
    const IFREQ: usize = if NETBSD { 144 } else { 32 };
    const BIOCSETIF: libc::c_ulong = 0x8000_426C | (IFREQ as libc::c_ulong) << 16;
    const BIOCSRTIMEOUT: libc::c_ulong = if NETBSD { 0x8010_427A } else { 0x8010_426D };
    const BIOCGSTATS: libc::c_ulong = if NETBSD { 0x4080_426F } else { 0x4008_426F };
    // A bpf_hdr starts with a timeval, of two 32-bit fields on macOS and OpenBSD and two
    // 64-bit fields on 64-bit FreeBSD and NetBSD, and packets are padded to this many bytes.
    const WIDE: bool = cfg!(any(target_os = "freebsd", target_os = "netbsd"));
    const TIMEVAL: usize = if WIDE { 16 } else { 8 };
    const ALIGNMENT: usize = if WIDE { 8 } else { 4 };
    #[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
    const _: () = assert!(std::mem::size_of::<libc::timeval>() == TIMEVAL && cfg!(target_endian = "little"));
    const DLT_NULL: u32 = 0;
    const DLT_EN10MB: u32 = 1;
    // OpenBSD uses 12 for its loopback, whose header is as long as that of DLT_NULL.
    const OPENBSD: bool = cfg!(target_os = "openbsd");
    const DLT_LOOP: u32 = if OPENBSD { 12 } else { 108 };
    const DLT_RAW: u32 = if OPENBSD { 14 } else { 12 };

    pub struct Capture {
        fd: libc::c_int,
        linktype: u32,
        buffer: Vec<u8>,
    }

    fn check(result: libc::c_int) -> io::Result<libc::c_int> {
        if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
    }

    impl Capture {
        pub fn open(interface: &str, promiscuous: bool, lite: bool) -> io::Result<Self> {
            let name = CString::new(interface).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name"))?;
            if name.as_bytes().len() >= 16 {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no such interface"));
            }
            let mut fd = -1;
            let mut last = io::Error::new(io::ErrorKind::NotFound, "no free /dev/bpf device");
            for unit in 0..256 {
                // The BSDs have one device, which gives each capture its own.
                let path = if cfg!(not(target_os = "macos")) { "/dev/bpf".to_string() } else { format!("/dev/bpf{unit}") };
                let path = CString::new(path).expect("path");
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
            // struct ifreq: a 16-byte name and a union.
            let mut request = [0u8; IFREQ];
            request[..name.as_bytes().len()].copy_from_slice(name.as_bytes());
            let mut size: libc::c_uint = if lite { 1 << 18 } else { 1 << 20 };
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
                DLT_NULL | DLT_LOOP => LINKTYPE_NULL,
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
            // Each packet has a bpf_hdr: a timeval, the captured and the original
            // length, and the header's own length.
            while at + TIMEVAL + 10 <= data.len() && count < max {
                let word = |offset: usize| u32::from_ne_bytes(data[at + offset..at + offset + 4].try_into().expect("4 bytes"));
                // Both systems are little-endian here, so the low half of a 64-bit field comes first.
                let (seconds, micros) = (word(0), word(TIMEVAL / 2));
                let (captured, wire) = (word(TIMEVAL) as usize, word(TIMEVAL + 4) as usize);
                let header = usize::from(u16::from_ne_bytes([data[at + TIMEVAL + 8], data[at + TIMEVAL + 9]]));
                let Some(packet) = data.get(at + header..at + header + captured) else { break };
                pcap_record(out, u64::from(seconds), micros, wire, packet);
                count += 1;
                at += (header + captured + ALIGNMENT - 1) & !(ALIGNMENT - 1);
            }
            Ok(count)
        }

        fn dropped(&mut self) -> Option<u64> {
            // struct bpf_stat: packets received and packets dropped, as two unsigned
            // ints, or on NetBSD as the first two of 16 64-bit numbers.
            #[cfg(not(target_os = "netbsd"))]
            let mut stats = [0 as libc::c_uint; 2];
            #[cfg(target_os = "netbsd")]
            let mut stats = [0u64; 16];
            // SAFETY: BIOCGSTATS fills a bpf_stat, which has the size of `stats`.
            let result = unsafe { libc::ioctl(self.fd, BIOCGSTATS, stats.as_mut_ptr()) };
            #[allow(clippy::useless_conversion)]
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
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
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
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
fn install_handlers() {
    extern "C" fn stop(_signal: libc::c_int) {
        STOP.store(true, Ordering::Relaxed);
    }
    // An earlier capture in this process may have ended by them.
    STOP.store(false, Ordering::Relaxed);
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

    /// An interface that goes away after some packets.
    struct Lost(std::io::Cursor<Vec<u8>>);

    impl Read for Lost {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.0.read(buf)? {
                0 => Err(io::Error::other("the interface went away")),
                n => Ok(n),
            }
        }
    }

    #[test]
    fn a_lost_interface_is_a_failure_that_keeps_the_packets_before_it() {
        let mut stream = pcap_header(LINKTYPE_ETHERNET);
        pcap_record(&mut stream, 1_700_000_000, 0, 60, &[0; 60]);
        let config = Config {
            interface: "test0".into(),
            seconds: None,
            packets: None,
            promiscuous: false,
            lite: false,
            stats: None,
            output: String::new(),
            tui: false,
            catalog: crate::identifiers::Catalog::builtin(),
            opened: Opened(std::cell::RefCell::new(Some(Box::new(Lost(std::io::Cursor::new(stream)))))),
        };
        let folder = tempfile::tempdir().unwrap();
        let options = crate::capture::Options {
            zeek: crate::capture::ZeekVersion::Native,
            local_networks: Vec::new(),
            only: Vec::new(),
            features: Default::default(),
            max_connections: 10,
            lite: false,
        };
        let summary = crate::capture::run_live(&config, folder.path(), &options).unwrap();
        assert_eq!(summary.packets, 1);
        assert!(summary.live_failure.unwrap().contains("went away") && summary.damaged.is_empty());
    }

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

    /// A TPACKET_V3 block as the kernel fills it: (seconds, nanoseconds, wire length, data, outgoing).
    fn block(packets: &[(u32, u32, u32, &[u8], bool)]) -> Vec<u8> {
        let mut block = vec![0u8; 4096];
        let put = |block: &mut Vec<u8>, at: usize, value: u32| block[at..at + 4].copy_from_slice(&value.to_ne_bytes());
        put(&mut block, BLOCK_HEADER, 1); // TP_STATUS_USER
        put(&mut block, BLOCK_HEADER + 4, packets.len() as u32);
        put(&mut block, BLOCK_HEADER + 8, 48);
        let mut at = 48;
        for (i, &(seconds, nanos, wire, data, outgoing)) in packets.iter().enumerate() {
            let mac = PACKET_HEADER + 32; // the sockaddr_ll, then padding
            let next = (mac + data.len() + 15) & !15;
            put(&mut block, at, if i + 1 == packets.len() { 0 } else { next as u32 });
            put(&mut block, at + 4, seconds);
            put(&mut block, at + 8, nanos);
            put(&mut block, at + 12, data.len() as u32);
            put(&mut block, at + 16, wire);
            block[at + 24..at + 26].copy_from_slice(&(mac as u16).to_ne_bytes());
            block[at + PACKET_HEADER + SLL_PKTTYPE] = if outgoing { PACKET_OUTGOING } else { 0 };
            block[at + mac..at + mac + data.len()].copy_from_slice(data);
            at += next;
        }
        block
    }

    #[test]
    fn a_ring_block_becomes_pcap_records_with_kernel_timestamps() {
        let block = block(&[(1_700_000_000, 123_456_789, 60, &[7; 60], false), (1_700_000_001, 5_000, 9000, &[8; 100], true), (1_700_000_002, 0, 40, &[9; 40], false)]);
        let mut out = Vec::new();
        assert_eq!(ring_block(&block, &mut out, u64::MAX, false), 3);
        let field = |at: usize| u32::from_le_bytes(out[at..at + 4].try_into().unwrap());
        assert_eq!((field(0), field(4), field(8), field(12)), (1_700_000_000, 123_456, 60, 60));
        assert_eq!(out[16..76], [7; 60]);
        // Captured 100 of 9,000 bytes on the wire.
        assert_eq!((field(76), field(80), field(84), field(88)), (1_700_000_001, 5, 100, 9000));
        assert_eq!(out.len(), 3 * 16 + 60 + 100 + 40);
        // On loopback the outgoing copy is skipped, and the limit ends the block early.
        out.clear();
        assert_eq!(ring_block(&block, &mut out, u64::MAX, true), 2);
        assert_eq!(out.len(), 2 * 16 + 60 + 40);
        out.clear();
        assert_eq!(ring_block(&block, &mut out, 1, false), 1);
        // A packet that claims more than the block holds is skipped; a cut-off block yields nothing.
        let mut broken = block.clone();
        broken[48 + 12..48 + 16].copy_from_slice(&100_000u32.to_ne_bytes());
        out.clear();
        assert_eq!(ring_block(&broken, &mut out, u64::MAX, false), 2);
        assert_eq!(ring_block(&broken[..60], &mut out, u64::MAX, false), 0);
    }

    #[test]
    fn the_time_limit_starts_with_the_first_read() {
        let mut stream = Stream {
            source: Fixed(vec![vec![1; 60]]),
            interface: "test0".into(),
            pending: pcap_header(LINKTYPE_ETHERNET),
            position: 0,
            packets: 0,
            packet_limit: Some(1),
            seconds: Some(3600.0),
            deadline: None,
            since: Some(0),
            finished: false,
            drops_checked: Instant::now(),
        };
        std::thread::sleep(Duration::from_millis(20));
        let before = Instant::now();
        stream.read_exact(&mut [0; 24]).unwrap();
        assert!(stream.deadline.unwrap() >= before + Duration::from_secs(3600));
    }

    #[test]
    fn packets_queued_before_the_first_read_are_left_out() {
        let mut records = Vec::new();
        for (seconds, micros) in [(10, 0), (10, 999_999), (11, 0), (10, 5)] {
            pcap_record(&mut records, seconds, micros, 60, &[1; 60]);
        }
        assert_eq!(leave_out_before(&mut records, 11_000_000), 2);
        // Only the queue at the start counts: a clock set back later loses nothing.
        assert_eq!((records.len(), records[0]), (2 * 76, 11));
        records.clear();
        assert_eq!(leave_out_before(&mut records, 11_000_000), 0);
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
            seconds: None,
            deadline: None,
            since: Some(0),
            finished: false,
            drops_checked: Instant::now(),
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
