//! Streaming reader for classic pcap and pcapng files, optionally gzip-compressed.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use flate2::read::MultiGzDecoder;

use super::dated::DatedTime;

/// One captured frame.
pub struct Packet<'a> {
    /// Seconds since the Unix epoch, at the microsecond precision libpcap
    /// hands to Zeek: `tv_sec + tv_usec / 1e6`. `None` for a pcapng Simple Packet Block, which has no time.
    pub ts: Option<f64>,
    pub linktype: u32,
    pub data: &'a [u8],
}

/// A frame whose bytes are still in the reader ([`Reader::data`]).
pub(crate) struct Frame {
    pub ts: Option<f64>,
    pub linktype: u32,
    start: usize,
    end: usize,
}

enum Format {
    Pcap { big_endian: bool, nanos: bool, linktype: u32 },
    PcapNg { big_endian: bool, interfaces: Vec<Interface> },
}

pub struct Reader {
    input: Box<dyn BufRead>,
    format: Format,
    buffer: Vec<u8>,
}

#[derive(Clone, Copy)]
struct Interface {
    linktype: u32,
    ticks_per_second: u64,
    offset: i64,
}

/// libpcap's timeval conversion: truncate to microseconds.
fn timeval(seconds: i64, micros: u64) -> f64 {
    seconds as f64 + micros as f64 / 1e6
}

impl Interface {
    fn ts(&self, ticks: u64) -> f64 {
        let tps = self.ticks_per_second.max(1);
        let micros = (u128::from(ticks % tps) * 1_000_000 / u128::from(tps)) as u64;
        timeval(i64::try_from(ticks / tps).unwrap_or(i64::MAX).saturating_add(self.offset), micros)
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

fn u16_at(b: &[u8], at: usize, big: bool) -> u16 {
    let raw = [b[at], b[at + 1]];
    if big { u16::from_be_bytes(raw) } else { u16::from_le_bytes(raw) }
}

fn u32_at(b: &[u8], at: usize, big: bool) -> u32 {
    let raw = [b[at], b[at + 1], b[at + 2], b[at + 3]];
    if big { u32::from_be_bytes(raw) } else { u32::from_le_bytes(raw) }
}

/// Reads exactly `buf.len()` bytes, or returns `Ok(false)` at a clean end of file.
fn read_exact_or_eof(input: &mut dyn BufRead, buf: &mut [u8]) -> io::Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        let count = match input.read(&mut buf[filled..]) {
            // Ctrl-C while standard input waits ends the capture; the file is not damaged.
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                if super::live::stopped() {
                    return Ok(false);
                }
                continue;
            }
            count => count?,
        };
        match count {
            0 if filled == 0 => return Ok(false),
            0 => return Err(invalid("truncated capture file")),
            n => filled += n,
        }
    }
    Ok(true)
}

/// The longest record or block read, 64 MiB.
const MAX_BLOCK: usize = 0x0400_0000;
const PCAPNG_SHB: u32 = 0x0A0D_0D0A;

/// What `Reader::probe` finds in a file.
#[derive(Debug)]
pub enum Probe {
    /// A capture, with the time of its first packet that has a date, or `INFINITY` without such a packet.
    Capture(f64),
    /// It starts as a capture, but its header is damaged or cut off.
    Damaged(io::Error),
    /// Not a capture, or a file that cannot be read.
    Other(io::Error),
}

impl Reader {
    /// Opens a capture file, or standard input for the path `-`.
    pub fn open(path: &Path) -> io::Result<Self> {
        let source: Box<dyn Read> =
            if path.as_os_str() == "-" { Box::new(io::stdin().lock()) } else { Box::new(File::open(path)?) };
        Reader::from_read(source)
    }

    /// Reads a capture from any byte stream, for example a live interface.
    pub fn from_read(source: Box<dyn Read>) -> io::Result<Self> {
        let (input, magic) = Reader::start(source)?;
        Reader::header(input, magic)
    }

    /// Unpacks gzip and reads the first four bytes, which tell the format.
    fn start(mut source: Box<dyn Read>) -> io::Result<(Box<dyn BufRead>, [u8; 4])> {
        // A pipe can deliver the first byte alone.
        let mut head = Vec::with_capacity(2);
        source.by_ref().take(2).read_to_end(&mut head)?;
        let gzip = head == [0x1f, 0x8b];
        let file = BufReader::with_capacity(1 << 18, io::Cursor::new(head).chain(source));
        let mut input: Box<dyn BufRead> = if gzip {
            Box::new(BufReader::with_capacity(1 << 18, MultiGzDecoder::new(file)))
        } else {
            Box::new(file)
        };
        let mut magic = [0u8; 4];
        if !read_exact_or_eof(input.as_mut(), &mut magic)? {
            return Err(invalid("empty capture file"));
        }
        Ok((input, magic))
    }

    /// The byte order and the use of nanoseconds that the first bytes of a pcap file stand for.
    fn pcap_magic(magic: [u8; 4]) -> Option<(bool, bool)> {
        match magic {
            [0xd4, 0xc3, 0xb2, 0xa1] => Some((false, false)),
            [0xa1, 0xb2, 0xc3, 0xd4] => Some((true, false)),
            [0x4d, 0x3c, 0xb2, 0xa1] => Some((false, true)),
            [0xa1, 0xb2, 0x3c, 0x4d] => Some((true, true)),
            _ => None,
        }
    }

    /// Reads the rest of the file header.
    fn header(mut input: Box<dyn BufRead>, magic: [u8; 4]) -> io::Result<Self> {
        let format = match Reader::pcap_magic(magic) {
            Some((big_endian, nanos)) => {
                let mut header = [0u8; 20];
                if !read_exact_or_eof(input.as_mut(), &mut header)? {
                    return Err(invalid("truncated pcap header"));
                }
                // The link type is the lower 16 bits. The upper ones say whether frames end with an FCS, and how long it is.
                let linktype = u32_at(&header, 16, big_endian) & 0xFFFF;
                Format::Pcap { big_endian, nanos, linktype }
            }
            None if u32::from_le_bytes(magic) == PCAPNG_SHB => {
                let mut reader = Reader { input, format: Format::PcapNg { big_endian: false, interfaces: vec![] }, buffer: vec![] };
                reader.read_section_header(magic)?;
                return Ok(reader);
            }
            None => return Err(invalid("not a pcap or pcapng file")),
        };
        Ok(Reader { input, format, buffer: Vec::with_capacity(65536) })
    }

    /// Whether a file is a capture, and when its packets start.
    pub fn probe(path: &Path) -> Probe {
        let start = File::open(path).and_then(|file| Reader::start(Box::new(file)));
        let (input, magic) = match start {
            Ok(start) => start,
            Err(error) => return Probe::Other(error),
        };
        let known = Reader::pcap_magic(magic).is_some() || u32::from_le_bytes(magic) == PCAPNG_SHB;
        let mut reader = match Reader::header(input, magic) {
            Ok(reader) => reader,
            Err(error) if known => return Probe::Damaged(error),
            Err(error) => return Probe::Other(error),
        };
        while let Ok(Some(frame)) = reader.next_frame() {
            if let Some(ts) = frame.ts.filter(|ts| DatedTime::of(*ts).is_some()) {
                return Probe::Capture(ts);
            }
        }
        Probe::Capture(f64::INFINITY)
    }

    /// Reads the rest of a section header block whose type field was already consumed.
    fn read_section_header(&mut self, _block_type: [u8; 4]) -> io::Result<()> {
        let mut head = [0u8; 8];
        if !read_exact_or_eof(self.input.as_mut(), &mut head)? {
            return Err(invalid("truncated pcapng section header"));
        }
        let big_endian = match &head[4..8] {
            [0x1a, 0x2b, 0x3c, 0x4d] => true,
            [0x4d, 0x3c, 0x2b, 0x1a] => false,
            _ => return Err(invalid("bad pcapng byte-order magic")),
        };
        let total = u32_at(&head, 0, big_endian) as usize;
        if total < 28 || !total.is_multiple_of(4) || total > MAX_BLOCK {
            return Err(invalid("bad pcapng section header length"));
        }
        let mut rest = vec![0u8; total - 12];
        if !read_exact_or_eof(self.input.as_mut(), &mut rest)? {
            return Err(invalid("truncated pcapng section header"));
        }
        self.format = Format::PcapNg { big_endian, interfaces: Vec::new() };
        Ok(())
    }

    pub fn next_packet(&mut self) -> io::Result<Option<Packet<'_>>> {
        let Some(frame) = self.next_frame()? else { return Ok(None) };
        Ok(Some(Packet { ts: frame.ts, linktype: frame.linktype, data: self.data(&frame) }))
    }

    /// The bytes of the last frame read.
    pub(crate) fn data(&self, frame: &Frame) -> &[u8] {
        &self.buffer[frame.start..frame.end]
    }

    /// Reads the next frame into the buffer, over the one before.
    pub(crate) fn next_frame(&mut self) -> io::Result<Option<Frame>> {
        match self.format {
            Format::Pcap { big_endian, nanos, linktype } => {
                let mut header = [0u8; 16];
                if !read_exact_or_eof(self.input.as_mut(), &mut header)? {
                    return Ok(None);
                }
                let seconds = u32_at(&header, 0, big_endian);
                let fraction = u32_at(&header, 4, big_endian);
                let captured = u32_at(&header, 8, big_endian) as usize;
                if captured > MAX_BLOCK {
                    return Err(invalid("implausible pcap record length"));
                }
                self.buffer.resize(captured, 0);
                if !read_exact_or_eof(self.input.as_mut(), &mut self.buffer)? && captured > 0 {
                    return Err(invalid("truncated pcap record"));
                }
                let micros = if nanos { fraction / 1000 } else { fraction };
                let ts = timeval(i64::from(seconds), u64::from(micros));
                Ok(Some(Frame { ts: Some(ts), linktype, start: 0, end: captured }))
            }
            Format::PcapNg { .. } => self.next_pcapng_frame(),
        }
    }

    fn next_pcapng_frame(&mut self) -> io::Result<Option<Frame>> {
        loop {
            let Format::PcapNg { big_endian, .. } = self.format else { unreachable!() };
            let mut head = [0u8; 8];
            if !read_exact_or_eof(self.input.as_mut(), &mut head)? {
                return Ok(None);
            }
            if u32::from_le_bytes([head[0], head[1], head[2], head[3]]) == PCAPNG_SHB {
                // A new section may switch byte order; reread its length with the new order.
                let mut magic = [0u8; 4];
                if !read_exact_or_eof(self.input.as_mut(), &mut magic)? {
                    return Err(invalid("truncated pcapng section header"));
                }
                let big = match magic {
                    [0x1a, 0x2b, 0x3c, 0x4d] => true,
                    [0x4d, 0x3c, 0x2b, 0x1a] => false,
                    _ => return Err(invalid("bad pcapng byte-order magic")),
                };
                let total = u32_at(&head, 4, big) as usize;
                if total < 28 || !total.is_multiple_of(4) || total > MAX_BLOCK {
                    return Err(invalid("bad pcapng section header length"));
                }
                let mut rest = vec![0u8; total - 12];
                if !read_exact_or_eof(self.input.as_mut(), &mut rest)? {
                    return Err(invalid("truncated pcapng section header"));
                }
                self.format = Format::PcapNg { big_endian: big, interfaces: Vec::new() };
                continue;
            }
            let block_type = u32_at(&head, 0, big_endian);
            let total = u32_at(&head, 4, big_endian) as usize;
            if total < 12 || !total.is_multiple_of(4) || total > MAX_BLOCK {
                return Err(invalid("bad pcapng block length"));
            }
            self.buffer.resize(total - 8, 0);
            if !read_exact_or_eof(self.input.as_mut(), &mut self.buffer)? {
                return Err(invalid("truncated pcapng block"));
            }
            let body_len = total - 12;
            let Format::PcapNg { interfaces, .. } = &mut self.format else { unreachable!() };
            match block_type {
                // Interface description: link type and timestamp resolution.
                1 if body_len >= 8 => {
                    let linktype = u32::from(u16_at(&self.buffer, 0, big_endian));
                    let mut ticks_per_second = 1_000_000u64;
                    let mut offset = 0i64;
                    let mut at = 8;
                    while at + 4 <= body_len {
                        let code = u16_at(&self.buffer, at, big_endian);
                        let len = usize::from(u16_at(&self.buffer, at + 2, big_endian));
                        if code == 0 || at + 4 + len > body_len {
                            break;
                        }
                        if code == 9 && len >= 1 {
                            let v = self.buffer[at + 4];
                            let exponent = u32::from(v & 0x7f);
                            let base: u64 = if v & 0x80 == 0 { 10 } else { 2 };
                            ticks_per_second = base.checked_pow(exponent).unwrap_or(u64::MAX);
                        }
                        if code == 14 && len >= 8 {
                            let raw: [u8; 8] = self.buffer[at + 4..at + 12].try_into().unwrap();
                            offset = if big_endian { i64::from_be_bytes(raw) } else { i64::from_le_bytes(raw) };
                        }
                        at += 4 + len.div_ceil(4) * 4;
                    }
                    interfaces.push(Interface { linktype, ticks_per_second, offset });
                }
                // Enhanced packet block.
                6 if body_len >= 20 => {
                    let interface = u32_at(&self.buffer, 0, big_endian) as usize;
                    let high = u64::from(u32_at(&self.buffer, 4, big_endian));
                    let low = u64::from(u32_at(&self.buffer, 8, big_endian));
                    let captured = (u32_at(&self.buffer, 12, big_endian) as usize).min(body_len - 20);
                    let Some(&face) = interfaces.get(interface) else { continue };
                    let ts = face.ts((high << 32) | low);
                    return Ok(Some(Frame { ts: Some(ts), linktype: face.linktype, start: 20, end: 20 + captured }));
                }
                // Simple packet block: no timestamp, first interface.
                3 if body_len >= 4 => {
                    let Some(&Interface { linktype, .. }) = interfaces.first() else { continue };
                    let original = u32_at(&self.buffer, 0, big_endian) as usize;
                    let captured = original.min(body_len - 4);
                    return Ok(Some(Frame { ts: None, linktype, start: 4, end: 4 + captured }));
                }
                // Obsolete packet block.
                2 if body_len >= 20 => {
                    let interface = usize::from(u16_at(&self.buffer, 0, big_endian));
                    let high = u64::from(u32_at(&self.buffer, 4, big_endian));
                    let low = u64::from(u32_at(&self.buffer, 8, big_endian));
                    let captured = (u32_at(&self.buffer, 12, big_endian) as usize).min(body_len - 20);
                    let Some(&face) = interfaces.get(interface) else { continue };
                    let ts = face.ts((high << 32) | low);
                    return Ok(Some(Frame { ts: Some(ts), linktype: face.linktype, start: 20, end: 20 + captured }));
                }
                _ => continue,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_far_future_time_does_not_wrap_to_the_past() {
        let whole_seconds = Interface { linktype: 1, ticks_per_second: 1, offset: 0 };
        assert!(whole_seconds.ts(1 << 63) > 9e18 && whole_seconds.ts(u64::MAX) > 9e18);
        assert_eq!(whole_seconds.ts(1_700_000_000), 1_700_000_000.0);
    }

    #[test]
    fn frame_check_sequence_bits_leave_the_link_type_alone() {
        for flags in [0u32, 0x0400_0000, 0x2400_0000, 0xF400_0000] {
            let mut file = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
            file.extend([0u8; 8]);
            file.extend(65535u32.to_le_bytes());
            file.extend((flags | 1).to_le_bytes());
            file.extend([1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0, 7, 9]);
            let mut reader = Reader::from_read(Box::new(io::Cursor::new(file))).unwrap();
            let packet = reader.next_packet().unwrap().unwrap();
            assert_eq!((packet.linktype, packet.data), (1, &[7, 9][..]), "{flags:#x}");
        }
    }

    #[test]
    fn a_compressed_stream_may_arrive_byte_by_byte() {
        struct Slow(io::Cursor<Vec<u8>>);
        impl Read for Slow {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = buf.len().min(1);
                self.0.read(&mut buf[..n])
            }
        }
        let mut file = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        file.extend([0u8; 8]);
        file.extend(65535u32.to_le_bytes());
        file.extend([1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0, 7, 9]);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        io::Write::write_all(&mut gz, &file).unwrap();
        for bytes in [file, gz.finish().unwrap()] {
            let mut reader = Reader::from_read(Box::new(Slow(io::Cursor::new(bytes)))).unwrap();
            assert_eq!(reader.next_packet().unwrap().unwrap().data, [7, 9]);
        }
        assert!(Reader::from_read(Box::new(io::empty())).is_err());
    }

    #[test]
    fn hostile_pcapng_values_neither_panic_nor_allocate() {
        let face = Interface { linktype: 1, ticks_per_second: 1, offset: i64::MAX };
        assert!(face.ts(u64::MAX >> 1).is_finite());
        // A section header that claims 4 GiB.
        let mut file = PCAPNG_SHB.to_le_bytes().to_vec();
        file.extend(0xffff_fffcu32.to_le_bytes());
        file.extend([0x4d, 0x3c, 0x2b, 0x1a]);
        assert!(Reader::from_read(Box::new(io::Cursor::new(file))).is_err());
    }
}
