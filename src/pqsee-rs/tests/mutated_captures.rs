//! Damages the sample captures at random and parses them: no input may make
//! the parser panic, overflow or hang.
//!
//! By default a fixed number of runs with a fixed seed, so that a failure
//! repeats. PQSEE_FUZZ_SECONDS runs for that long instead, and
//! PQSEE_FUZZ_SEED chooses other damage.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pqsee::capture::{self, Features, Options, ZeekVersion};

const RUNS: u64 = 600;
const FILE_HEADER: usize = 24;
const RECORD_HEADER: usize = 16;

/// SplitMix64.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn captures(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            captures(&path, found);
        } else if path.extension().is_some_and(|e| e == "pcap") && path.metadata().unwrap().len() < 1 << 20 {
            found.push(path);
        }
    }
}

/// The packets of a little-endian pcap file, each with its record header.
fn packets(file: &[u8]) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    let mut at = FILE_HEADER;
    while let Some(length) = file.get(at + 8..at + 12) {
        let end = at + RECORD_HEADER + u32::from_le_bytes(length.try_into().unwrap()) as usize;
        let Some(packet) = file.get(at..end) else { break };
        packets.push(packet.to_vec());
        at = end;
    }
    packets
}

/// The packets as a pcapng file, with some damage to its own blocks.
fn pcapng(random: &mut Random, linktype: [u8; 4], packets: &[Vec<u8>]) -> Vec<u8> {
    let mut file = Vec::new();
    let mut block = |kind: u32, body: &[u8]| {
        let total = (12 + body.len().next_multiple_of(4)) as u32;
        file.extend(kind.to_le_bytes());
        file.extend(total.to_le_bytes());
        file.extend(body);
        file.resize(file.len().next_multiple_of(4), 0);
        file.extend(total.to_le_bytes());
    };
    block(0x0A0D_0D0A, &[&0x1A2B_3C4Du32.to_le_bytes()[..], &[1, 0, 0, 0], &[0xff; 8]].concat());
    // The interface, with a time resolution and an offset from the edges of their ranges.
    let resolution = [6u8, 9, 0, 0x7f, 0xff][random.below(5)];
    let offset = [0i64, 1, -1, i64::MAX, i64::MIN][random.below(5)];
    let options = [&[9, 0, 1, 0, resolution, 0, 0, 0, 14, 0, 8, 0][..], &offset.to_le_bytes(), &[0; 4]].concat();
    block(1, &[&linktype[..2], &[0; 6], &options].concat());
    for packet in packets {
        let ticks = random.next() >> random.below(64);
        let head = [0, (ticks >> 32) as u32, ticks as u32].map(u32::to_le_bytes).concat();
        block(6, &[&head[..], &packet[8..16], &packet[RECORD_HEADER..]].concat());
    }
    for _ in 0..random.below(3) {
        let at = random.below(file.len());
        file[at] = random.next() as u8;
    }
    file
}

fn damage(random: &mut Random, packets: &mut Vec<Vec<u8>>) {
    for _ in 0..1 + random.below(8) {
        if packets.is_empty() {
            return;
        }
        let at = random.below(packets.len());
        let size = packets[at].len() - RECORD_HEADER;
        match random.below(8) {
            0 => drop(packets.remove(at)),
            1 => packets.insert(random.below(at + 1), packets[at].clone()),
            2 => {
                let other = random.below(packets.len());
                packets.swap(at, other);
            }
            // Cut the packet short, with a record header that agrees.
            3 => {
                let kept = random.below(size + 1);
                packets[at].truncate(RECORD_HEADER + kept);
                packets[at][8..12].copy_from_slice(&(kept as u32).to_le_bytes());
            }
            // A value from the edge of its range, where lengths go wrong.
            4 if size >= 2 => {
                let to = RECORD_HEADER + random.below(size - 1);
                let value = [0u16, 1, 0x7fff, 0x8000, 0xfffe, 0xffff][random.below(6)];
                packets[at][to..to + 2].copy_from_slice(&value.to_be_bytes());
            }
            // Any byte, the record header included.
            5 => {
                let to = random.below(RECORD_HEADER + size);
                packets[at][to] = random.next() as u8;
            }
            _ if size > 0 => {
                let to = RECORD_HEADER + random.below(size);
                packets[at][to] ^= 1 << random.below(8);
            }
            _ => {}
        }
    }
}

#[test]
fn damaged_captures_never_break_the_parser() {
    let number = |name: &str| std::env::var(name).ok().map(|text| text.parse::<u64>().expect("a number"));
    let limit = number("PQSEE_FUZZ_SECONDS").map(Duration::from_secs);
    let seed = number("PQSEE_FUZZ_SEED").unwrap_or(1);

    let mut seeds = Vec::new();
    for folder in ["pqc-pcaps", "ikev2-pcaps", "wireguard-pcaps", "demo"] {
        captures(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data").join(folder), &mut seeds);
    }
    seeds.sort();
    seeds.retain(|path| std::fs::read(path).unwrap().starts_with(&[0xd4, 0xc3, 0xb2, 0xa1]));
    assert!(seeds.len() > 100, "found {} sample captures", seeds.len());

    let started = Instant::now();
    let mut run = 0;
    while limit.map_or(run < RUNS, |limit| started.elapsed() < limit) {
        // Each run has its own seed, so one run can be repeated by itself.
        let mut random = Random(seed.wrapping_add(run));
        let path = &seeds[random.below(seeds.len())];
        let file = std::fs::read(path).unwrap();
        let mut packets = packets(&file);
        damage(&mut random, &mut packets);
        let scratch = tempfile::tempdir().unwrap();
        let input = scratch.path().join("damaged.pcap");
        let damaged = if run % 4 == 3 {
            pcapng(&mut random, file[20..24].try_into().unwrap(), &packets)
        } else {
            [&file[..FILE_HEADER], &packets.concat()].concat()
        };
        std::fs::write(&input, damaged).unwrap();
        let (zeek, features) = match run % 3 {
            0 => (ZeekVersion::Native, Features::extended()),
            1 => (ZeekVersion::Native, Features::default()),
            _ => (ZeekVersion::V9, Features::default()),
        };
        let options = Options { zeek, local_networks: Vec::new(), only: Vec::new(), features, max_connections: capture::MAX_CONNECTIONS, lite: run % 5 == 4 };
        let case = format!("PQSEE_FUZZ_SEED={} on {}", seed.wrapping_add(run), path.display());
        let began = Instant::now();
        // An error is a fine answer to a damaged capture; a panic is not.
        let result = std::panic::catch_unwind(|| capture::run(&[input], &scratch.path().join("logs"), &options).map(drop));
        assert!(result.is_ok(), "panic with {case}");
        assert!(began.elapsed() < Duration::from_secs(20), "took {:?} with {case}", began.elapsed());
        run += 1;
    }
    println!("{run} damaged captures from {} samples, seed {seed}", seeds.len());
}
