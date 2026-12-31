//! Several captures in one run: independent ones keep their own connections, and rotated files
//! are read as the one capture that they were cut from.

use std::path::{Path, PathBuf};

use pqsee::capture::{self, Features, Options, ZeekVersion};

/// The records of `inputs` without the connection identifiers, sorted.
fn records(inputs: &[PathBuf], zeek: ZeekVersion) -> Vec<String> {
    let out = tempfile::tempdir().unwrap();
    let features = Features::extended();
    let options = Options { zeek, local_networks: vec![], only: vec![], features, max_connections: 1000, lite: false };
    capture::run(inputs, out.path(), &options).unwrap();
    let mut found = Vec::new();
    for day in std::fs::read_dir(out.path()).unwrap() {
        for log in std::fs::read_dir(day.unwrap().path()).unwrap() {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut flate2::read::MultiGzDecoder::new(std::fs::File::open(log.unwrap().path()).unwrap()), &mut text).unwrap();
            for line in text.lines() {
                let mut row: serde_json::Value = serde_json::from_str(line).unwrap();
                row.as_object_mut().unwrap().retain(|name, _| name != "uid");
                found.push(row.to_string());
            }
        }
    }
    found.sort();
    found
}

fn folder(name: &str) -> Vec<PathBuf> {
    capture::find_captures(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/pqc-pcaps").join(name)).unwrap()
}

/// The captures of these folders use the same addresses, ports and times.
#[test]
fn a_folder_has_the_records_of_its_captures() {
    for name in ["ssh-key-exchange", "tls13-key-exchange", "dnssec", "encapsulation", "profiles"] {
        let captures = folder(name);
        assert!(captures.len() > 3);
        let mut single: Vec<String> = captures.iter().flat_map(|path| records(std::slice::from_ref(path), ZeekVersion::Native)).collect();
        let mut together = records(&captures, ZeekVersion::Native);
        // A certificate is logged once a day, so a run over all captures can have fewer.
        let certificate = |line: &String| line.contains("\"certificate.");
        single.retain(|line| !certificate(line));
        together.retain(|line| !certificate(line));
        single.sort();
        assert!(!single.is_empty());
        assert_eq!(together, single, "{name}");
    }
}

/// Cuts a capture into files, as `tcpdump -C` does, also within handshakes.
#[test]
fn rotated_files_are_one_capture() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/pqc-pcaps/real/real-handshakes.pcap");
    let whole = records(std::slice::from_ref(&path), ZeekVersion::Native);
    let bytes = std::fs::read(&path).unwrap();
    let (header, mut rest) = bytes.split_at(24);
    let mut packets = Vec::new();
    while rest.len() >= 16 {
        let (packet, after) = rest.split_at(16 + u32::from_le_bytes(rest[8..12].try_into().unwrap()) as usize);
        packets.push(packet);
        rest = after;
    }
    for size in [7, 100, 1000] {
        let dir = tempfile::tempdir().unwrap();
        let files: Vec<PathBuf> = packets.chunks(size).enumerate().map(|(at, part)| {
            let file = dir.path().join(format!("trace.pcap{at}"));
            std::fs::write(&file, [header, &part.concat()].concat()).unwrap();
            file
        }).collect();
        assert_eq!(records(&files, ZeekVersion::Native), whole, "{size} packets per file");
    }
}

/// Two sensors can see the same short exchange a moment apart. Each counts it, whatever the offset.
#[test]
fn two_sensors_count_the_same_tunnel_twice() {
    let bytes = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/ikev2-pcaps/ppk.pcap")).unwrap();
    let (header, mut rest) = bytes.split_at(24);
    let mut packets = Vec::new();
    while rest.len() >= 16 {
        let (packet, next) = rest.split_at(16 + u32::from_le_bytes(rest[8..12].try_into().unwrap()) as usize);
        packets.push(packet.to_vec());
        rest = next;
    }
    for micros in [0, 1, 1000] {
        let dir = tempfile::tempdir().unwrap();
        let mut late = header.to_vec();
        for packet in &packets {
            let number = |at: usize| u32::from_le_bytes(packet[at..at + 4].try_into().unwrap());
            let time = number(4) + micros;
            late.extend((number(0) + time / 1_000_000).to_le_bytes());
            late.extend((time % 1_000_000).to_le_bytes());
            late.extend(&packet[8..]);
        }
        let paths = ["campus.pcap", "border.pcap"].map(|name| dir.path().join(name));
        std::fs::write(&paths[0], &bytes).unwrap();
        std::fs::write(&paths[1], late).unwrap();
        assert_eq!(records(&paths, ZeekVersion::Native).len(), 2, "{micros} microseconds apart");
    }
}

/// Connections that are open at the end come in one order, also when they have the same time.
#[test]
fn open_connections_are_logged_in_order() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/pqc-pcaps/tls13-key-exchange/0x11EC-x25519mlkem768.pcap");
    let bytes = std::fs::read(data).unwrap();
    let (header, mut rest) = bytes.split_at(24);
    let mut out = header.to_vec();
    // The handshake up to the ClientHello, from 16 ports and all at one time.
    for _ in 0..4 {
        let (packet, tail) = rest.split_at(16 + u32::from_le_bytes(rest[8..12].try_into().unwrap()) as usize);
        rest = tail;
        for port in (50001..=50016u16).rev() {
            let mut copy = packet.to_vec();
            copy[..8].copy_from_slice(&bytes[24..32]);
            // After the headers of the record, the loopback link and IPv4.
            let ports = 16 + 4 + 20;
            let client = if copy[ports..ports + 2] == 40001u16.to_be_bytes() { ports } else { ports + 2 };
            copy[client..client + 2].copy_from_slice(&port.to_be_bytes());
            out.extend(copy);
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let capture = dir.path().join("tied.pcap");
    std::fs::write(&capture, out).unwrap();
    let options = Options { zeek: ZeekVersion::Native, local_networks: vec![], only: vec![], features: Features::extended(), max_connections: 1000, lite: false };
    capture::run(&[capture], &dir.path().join("logs"), &options).unwrap();
    let day = std::fs::read_dir(dir.path().join("logs")).unwrap().next().unwrap().unwrap().path();
    let log = std::fs::read_dir(day).unwrap().map(|file| file.unwrap().path()).find(|path| path.file_name().unwrap().to_string_lossy().starts_with("ssl.")).unwrap();
    let mut text = String::new();
    std::io::Read::read_to_string(&mut flate2::read::MultiGzDecoder::new(std::fs::File::open(log).unwrap()), &mut text).unwrap();
    let ports: Vec<u64> = text.lines().map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["id.orig_p"].as_u64().unwrap()).collect();
    assert_eq!(ports, (50001..=50016).collect::<Vec<u64>>());
}
