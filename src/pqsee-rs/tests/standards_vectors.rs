//! Runs the parsers on test vectors that others wrote for the standards that
//! PQSee reads: TLS 1.3 (RFC 9846), its hybrid groups (RFC 10024), QUIC
//! packet protection (RFC 9001), and ML-DSA, SLH-DSA and ML-KEM keys in X.509
//! (RFC 9881, RFC 9909, RFC 9935).
//!
//! The vectors are from note 000014 of crypto-notes
//! (<https://github.com/anthropics/crypto-notes>). `crypto-notes/README.md`
//! gives the origin and license of each file.

use std::io::Read;
use std::path::Path;

use pqsee::capture::x509;
use pqsee::capture::{self, Features, Options, ZeekVersion};
use serde_json::Value;

const TCP: u8 = 6;
const UDP: u8 = 17;

fn unhex(text: &str) -> Vec<u8> {
    let text = text.strip_prefix('x').unwrap_or(text);
    assert!(text.len().is_multiple_of(2), "odd number of digits");
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes.chunks(2).map(|c| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0))).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// A capture file under construction. Connection `n` has the client 10.1.0.n.
struct Capture {
    file: Vec<u8>,
    packets: u32,
}

impl Capture {
    fn new() -> Self {
        let mut file = 0xa1b2_c3d4u32.to_le_bytes().to_vec();
        file.extend([2, 0, 4, 0]);
        for field in [0u32, 0, 262_144, 1] {
            file.extend(field.to_le_bytes());
        }
        Self { file, packets: 0 }
    }

    fn packet(&mut self, n: u8, from_client: bool, protocol: u8, mut segment: Vec<u8>) {
        let (client, server) = ([10, 1, 0, n], [192, 0, 2, 1]);
        let (from, to) = if from_client { (client, server) } else { (server, client) };
        let mut pseudo = [from, to].concat();
        pseudo.extend([0, protocol]);
        pseudo.extend((segment.len() as u16).to_be_bytes());
        pseudo.extend(&segment);
        let at = if protocol == TCP { 16 } else { 6 };
        segment[at..at + 2].copy_from_slice(&checksum(&pseudo).to_be_bytes());

        let mut ip = vec![0x45, 0];
        ip.extend((20 + segment.len() as u16).to_be_bytes());
        ip.extend([0, 0, 0, 0, 64, protocol, 0, 0]);
        ip.extend([from, to].concat());
        let sum = checksum(&ip).to_be_bytes();
        ip[10..12].copy_from_slice(&sum);

        let frame = [&[2; 6][..], &[4; 6], &[8, 0], &ip, &segment].concat();
        self.packets += 1;
        for field in [1_700_000_000, self.packets * 1000, frame.len() as u32, frame.len() as u32] {
            self.file.extend(field.to_le_bytes());
        }
        self.file.extend(frame);
    }

    fn datagram(&mut self, n: u8, from_client: bool, data: &[u8]) {
        let mut segment = ports(from_client);
        segment.extend((8 + data.len() as u16).to_be_bytes());
        segment.extend([0, 0]);
        segment.extend(data);
        self.packet(n, from_client, UDP, segment);
    }

    /// A TCP connection that carries each message as a TLS handshake record.
    fn tls(&mut self, n: u8, messages: &[(bool, Vec<u8>)]) {
        let mut next = [1000u32, 5000];
        let mut send = |capture: &mut Self, from_client: bool, flags: u8, data: &[u8]| {
            let (me, peer) = if from_client { (0, 1) } else { (1, 0) };
            let mut segment = ports(from_client);
            segment.extend(next[me].to_be_bytes());
            segment.extend(if flags & 0x10 != 0 { next[peer] } else { 0 }.to_be_bytes());
            segment.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
            segment.extend(data);
            next[me] += data.len() as u32 + u32::from(flags & 3 != 0);
            capture.packet(n, from_client, TCP, segment);
        };
        send(self, true, 0x02, &[]);
        send(self, false, 0x12, &[]);
        send(self, true, 0x10, &[]);
        for (from_client, message) in messages {
            let mut record = vec![22, 3, 3];
            record.extend((message.len() as u16).to_be_bytes());
            record.extend(message);
            for part in record.chunks(1400) {
                send(self, *from_client, 0x18, part);
            }
        }
        send(self, true, 0x11, &[]);
        send(self, false, 0x11, &[]);
        send(self, true, 0x10, &[]);
    }

    /// The ssl.log records, by the number of the connection.
    fn ssl_log(self) -> impl Fn(u8) -> Value {
        let scratch = tempfile::tempdir().unwrap();
        let (input, output) = (scratch.path().join("vectors.pcap"), scratch.path().join("logs"));
        std::fs::write(&input, &self.file).unwrap();
        let options = Options {
            zeek: ZeekVersion::Native,
            local_networks: Vec::new(),
            only: Vec::new(),
            features: Features::extended(),
            max_connections: capture::MAX_CONNECTIONS,
            lite: false,
        };
        capture::run(&[input], &output, &options).unwrap();
        let mut records = Vec::new();
        for day in std::fs::read_dir(&output).unwrap() {
            for file in std::fs::read_dir(day.unwrap().path()).unwrap() {
                let path = file.unwrap().path();
                if path.file_name().unwrap().to_str().unwrap().starts_with("ssl.") {
                    let mut text = String::new();
                    flate2::read::MultiGzDecoder::new(std::fs::File::open(path).unwrap()).read_to_string(&mut text).unwrap();
                    records.extend(text.lines().map(|line| serde_json::from_str::<Value>(line).unwrap()));
                }
            }
        }
        move |n| {
            let client = format!("10.1.0.{n}");
            records.iter().find(|r| r["id.orig_h"] == client.as_str()).cloned().unwrap_or(Value::Null)
        }
    }
}

fn ports(from_client: bool) -> Vec<u8> {
    let (from, to) = if from_client { (40000u16, 443u16) } else { (443, 40000) };
    [from.to_be_bytes(), to.to_be_bytes()].concat()
}

fn vectors(name: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/crypto-notes").join(name)).unwrap().replace('\r', "")
}

fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
    [&[kind][..], &(body.len() as u32).to_be_bytes()[1..], body].concat()
}

/// A ClientHello or ServerHello body with one cipher suite.
fn hello(server: bool, cipher: [u8; 2], extensions: &[u8]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([0x11; 32]);
    body.push(0);
    if server {
        body.extend(cipher);
        body.push(0);
    } else {
        body.extend([0, 2, cipher[0], cipher[1], 1, 0]);
    }
    if !extensions.is_empty() {
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
    }
    body
}

/// The connections of a file of QUIC datagrams.
fn quic(name: &str) -> impl Fn(u8) -> Value {
    let (mut capture, mut n) = (Capture::new(), 0);
    for line in vectors(name).lines() {
        match line.split_whitespace().collect::<Vec<_>>()[..] {
            ["connection"] => n += 1,
            [side @ ("client" | "server"), data] => capture.datagram(n, side == "client", &unhex(data)),
            _ => {}
        }
    }
    capture.ssl_log()
}

#[test]
fn quic_initial_packets_of_real_clients() {
    let log = quic("quic-zeek.txt");
    // quic-go after a Retry, quic-go with 0-RTT, Chromium, curl, Firefox.
    let names = ["server4:443", "server4:443", "api.cirrus-ci.com", "www.google.de", "blog.cloudflare.com"];
    for (n, name) in (1..).zip(names) {
        let record = log(n);
        assert_eq!(record["server_name"], name, "connection {n}");
        assert_eq!(record["pqsee.transport"], "quic");
        assert_eq!(record["pqsee.client_key_share_bytes"], serde_json::json!([32]));
    }
    // The server's first packet is in the file for three of the five.
    for n in [1, 3, 4] {
        assert_eq!(log(n)["curve"], "x25519", "connection {n}");
        assert_eq!(log(n)["cipher"], "TLS_AES_128_GCM_SHA256", "connection {n}");
    }

    let record = quic("quic-illustrated.txt")(1);
    assert_eq!(record["server_name"], "example.ulfheim.net");
    assert_eq!(record["curve"], "x25519");
}

/// The cases of a Botan file: its fields, by name.
fn botan(name: &str) -> Vec<std::collections::HashMap<String, String>> {
    let text = vectors(name);
    let case = |block: &str| {
        let fields = block.lines().filter(|l| !l.starts_with('#')).filter_map(|l| l.split_once('='));
        fields.map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect::<std::collections::HashMap<_, _>>()
    };
    text.split("\n\n").map(case).filter(|c| c.contains_key("Buffer")).collect()
}

/// The 16-bit numbers of a field, sorted. The log keeps the first 100 of a
/// list, as Zeek 9 does.
fn numbers(hex: &str) -> Vec<u64> {
    let mut list: Vec<u64> = unhex(hex).chunks(2).take(100).map(|c| u64::from(c[0]) << 8 | u64::from(c[1])).collect();
    list.sort_unstable();
    list
}

fn logged(record: &Value, field: &str) -> Vec<u64> {
    let mut list: Vec<u64> = record[field].as_array().into_iter().flatten().map(|v| v.as_u64().unwrap()).collect();
    list.sort_unstable();
    list
}

#[test]
fn hello_messages() {
    for (file, server) in [("client_hello.txt", false), ("server_hello.txt", true)] {
        let cases = botan(file);
        let mut capture = Capture::new();
        for (n, case) in (1..).zip(&cases) {
            let message = unhex(&case["Buffer"]);
            if server {
                let cipher = unhex(&case["Ciphersuite"]);
                let client = handshake(1, &hello(false, [cipher[0], cipher[1]], &[]));
                capture.tls(n, &[(true, client), (false, handshake(2, &message))]);
            } else {
                capture.tls(n, &[(true, handshake(1, &message))]);
            }
        }
        let log = capture.ssl_log();
        let (mut valid, mut malformed) = (0, 0);
        for (n, case) in (1..).zip(&cases) {
            let record = log(n);
            let extensions = if server { "ssl_server_exts" } else { "ssl_client_exts" };
            // An unusual version or compression method still parses.
            let error = &case["Exception"];
            if error.is_empty() || error.contains("legacy_version") || error.contains("NULL compression") {
                assert_eq!(logged(&record, extensions), numbers(&case["AdditionalData"]), "{file} case {n}");
                if !server {
                    assert_eq!(logged(&record, "client_ciphers"), numbers(&case["Ciphersuite"]), "{file} case {n}");
                }
                valid += 1;
            } else {
                // No version, suite or group comes out of a message that does not parse.
                let field = if server { "cipher" } else { "client_ciphers" };
                assert!(record.get(field).is_none(), "{file} case {n}: {record}");
                assert!(record.get("curve").is_none(), "{file} case {n}: {record}");
                malformed += 1;
            }
        }
        assert!(valid >= 4 && malformed >= 4, "{file}: {valid} valid, {malformed} malformed");
    }
}

#[test]
fn hybrid_groups() {
    // Group, name, and the sizes of the client's and the server's share (RFC 10024, section 4).
    const GROUPS: [(u16, &str, u64, u64); 3] =
        [(4587, "SecP256r1MLKEM768", 1249, 1153), (4588, "X25519MLKEM768", 1216, 1120), (4589, "SecP384r1MLKEM1024", 1665, 1665)];
    let mut capture = Capture::new();
    let mut servers = Vec::new();
    let mut n = 0;
    for line in vectors("hybrid-groups.txt").lines() {
        n += 1;
        match line.split(' ').collect::<Vec<_>>()[..] {
            ["hello", message] => {
                servers.push(None);
                capture.tls(n, &[(true, unhex(message))]);
            }
            ["server-share", group, share] => {
                let (group, share) = (group.parse::<u16>().unwrap(), unhex(share));
                let mut extensions = vec![0, 43, 0, 2, 3, 4, 0, 51];
                extensions.extend((share.len() as u16 + 4).to_be_bytes());
                extensions.extend(group.to_be_bytes());
                extensions.extend((share.len() as u16).to_be_bytes());
                extensions.extend(share);
                servers.push(Some(group));
                let suite = [0x13, 1];
                capture.tls(n, &[(true, handshake(1, &hello(false, suite, &[]))), (false, handshake(2, &hello(true, suite, &extensions)))]);
            }
            _ => panic!("unknown line"),
        }
    }
    let log = capture.ssl_log();
    let mut seen = [[0; 2]; 3];
    for (n, server) in (1..).zip(servers) {
        let record = log(n);
        let group = server.map_or_else(|| record["client_key_share_groups"][0].as_u64().unwrap(), u64::from);
        let index = GROUPS.iter().position(|g| u64::from(g.0) == group).unwrap();
        let (_, name, client_bytes, server_bytes) = GROUPS[index];
        if server.is_some() {
            assert_eq!(record["curve"], name);
            assert_eq!(record["pqsee.server_key_share_bytes"], server_bytes, "{name}");
        } else {
            assert_eq!(record["pqsee.client_key_share_bytes"], serde_json::json!([client_bytes]), "{name}");
        }
        seen[index][usize::from(server.is_some())] += 1;
    }
    assert!(seen.iter().flatten().all(|count| *count > 0), "{seen:?}");
}

/// A DER element.
fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let length = body.len() as u32;
    let bytes = length.to_be_bytes();
    let header = if length < 128 {
        vec![tag, length as u8]
    } else {
        let digits = &bytes[length.leading_zeros() as usize / 8..];
        [&[tag, 0x80 | digits.len() as u8], digits].concat()
    };
    [header, body.to_vec()].concat()
}

/// A certificate that carries `key`, a SubjectPublicKeyInfo.
fn certificate(key: &[u8]) -> Vec<u8> {
    let algorithm = der(0x30, &der(6, &unhex("608648016503040312")));
    let date = der(0x17, b"260101000000Z");
    let tbs = [
        der(0xa0, &der(2, &[2])),
        der(2, &[1]),
        algorithm.clone(),
        der(0x30, &[]),
        der(0x30, &[date.clone(), date].concat()),
        der(0x30, &[]),
        key.to_vec(),
    ];
    der(0x30, &[der(0x30, &tbs.concat()), algorithm, der(3, &[0; 3310])].concat())
}

#[test]
fn post_quantum_public_keys() {
    let fields = |key: &[u8]| -> Option<Value> {
        // A malformed key must not stop the parser in any mode.
        for zeek in [ZeekVersion::V8, ZeekVersion::V9] {
            let _ = x509::parse(&certificate(key), zeek, false);
        }
        let parsed = x509::parse(&certificate(key), ZeekVersion::Native, true)?;
        Some(serde_json::from_str(&parsed.fields.finish()).unwrap())
    };
    let sizes = [
        ("2.16.840.1.101.3.4.3.20", 32),
        ("2.16.840.1.101.3.4.4.1", 800),
        ("2.16.840.1.101.3.4.4.2", 1184),
        ("2.16.840.1.101.3.4.4.3", 1568),
    ];
    let (mut good, mut bad) = (0, 0);
    for line in vectors("public-keys.txt").lines() {
        let (verdict, key) = line.split_once(' ').unwrap();
        let record = fields(&unhex(key));
        if verdict == "good" {
            let record = record.expect("a valid key parses");
            let oid = record["pqsee.key_alg_oid"].as_str().unwrap();
            let (_, bytes) = sizes.iter().find(|(o, _)| *o == oid).unwrap_or_else(|| panic!("no size for {oid}"));
            assert_eq!(record["pqsee.key_bytes"], *bytes, "{oid}");
            good += 1;
        } else {
            bad += 1;
        }
    }
    assert!(good >= 4 && bad >= 15, "{good} good and {bad} malformed keys");
}
