//! WireGuard tunnels between two containers: the Linux kernel's own, with and without a preshared
//! key, Tailscale's and NetBird's. The expected handshakes are those that the sizes in `tcpdump` show.

use std::path::{Path, PathBuf};
use std::process::Command;

use pqsee::capture::{self, Features, Options, ZeekVersion};

fn path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/wireguard-pcaps").join(name).with_extension("pcap")
}

fn records(name: &str, features: Features) -> Vec<serde_json::Value> {
    let out = tempfile::tempdir().unwrap();
    let options = Options { zeek: ZeekVersion::Native, local_networks: vec![], only: vec![], features, max_connections: 1000, lite: false };
    capture::run(&[path(name)], out.path(), &options).unwrap();
    let mut text = String::new();
    for day in std::fs::read_dir(out.path()).unwrap() {
        for log in std::fs::read_dir(day.unwrap().path()).unwrap() {
            let path = log.unwrap().path();
            assert!(path.file_name().unwrap().to_str().unwrap().starts_with("wireguard."), "{path:?}");
            std::io::Read::read_to_string(&mut flate2::read::MultiGzDecoder::new(std::fs::File::open(path).unwrap()), &mut text).unwrap();
        }
    }
    text.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}

#[test]
fn the_log_has_each_answered_handshake() {
    const CLASSICAL: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
    const HYBRID: &str = "Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s";
    // Name, handshakes, initiator, port, cipher suite, key exchange, product, discovery.
    type Row = (&'static str, usize, &'static str, u16, &'static str, &'static str, Option<&'static str>, Option<&'static str>);
    let expected: [Row; 5] = [
        ("wireguard", 1, "10.89.78.2", 51820, CLASSICAL, "x25519", None, None),
        // No message tells that both sides have a preshared key.
        ("wireguard-psk", 1, "10.89.78.2", 51820, CLASSICAL, "x25519", None, None),
        // Each has one more initiation, whose answer went through a relay.
        ("tailscale-hybrid", 2, "10.89.79.2", 41641, HYBRID, "X25519MLKEM768", Some("Tailscale"), Some("disco")),
        ("tailscale-classic", 2, "10.89.79.2", 41641, CLASSICAL, "x25519", Some("Tailscale"), Some("disco")),
        // The first handshake went through NetBird's relay.
        ("netbird", 1, "10.89.80.3", 51820, CLASSICAL, "x25519", None, Some("ICE")),
    ];
    for (name, handshakes, from, port, suite, method, product, discovery) in expected {
        let found = records(name, Features::extended());
        assert_eq!(found.len(), handshakes, "{name}");
        for row in &found {
            assert_eq!((&row["id.orig_h"], &row["id.resp_p"]), (&from.into(), &port.into()), "{name}");
            assert_eq!((&row["cipher_suite"], &row["key_exchange"]), (&suite.into(), &method.into()), "{name}");
            assert_eq!((&row["cipher"], &row["hash"], &row["version"]), (&"ChaCha20-Poly1305".into(), &"BLAKE2s".into(), &1.into()), "{name}");
            let text = |field: &str| row.get(field).and_then(|value| value.as_str());
            assert_eq!((text("product"), text("peer_discovery")), (product, discovery), "{name}");
        }
    }
}

#[test]
fn only_the_extended_logs_have_wireguard() {
    assert!(records("tailscale-hybrid", Features::default()).is_empty());
}

/// From the captures, and from the logs of an earlier `pqsee capture --extended`.
#[test]
fn the_report_has_the_key_exchange_and_its_priority() {
    let folder = tempfile::tempdir().unwrap();
    let pqsee = |arguments: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_pqsee")).args(arguments).current_dir(folder.path()).output().unwrap();
        (output.status.success(), String::from_utf8(output.stdout).unwrap(), String::from_utf8(output.stderr).unwrap())
    };
    let captures = path("");
    let captures = captures.with_extension("");
    let table = |results: &str| std::fs::read_to_string(folder.path().join(results).join("extended-wireguard.csv")).unwrap().replace('\r', "");
    let (good, text, error) = pqsee(&["analyze", "--extended", captures.to_str().unwrap(), "results"]);
    assert!(good, "{error}");
    assert!(text.contains("X25519MLKEM768                       2 handshakes, Tailscale"), "{text}");
    let expected = table("results");
    assert!(expected.starts_with("product,peer_discovery,cipher_suite,key_exchange,handshakes,transition\n"), "{expected}");
    for line in [
        "Tailscale,disco,Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s,X25519MLKEM768,2,post-quantum\n",
        "Tailscale,disco,Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s,x25519,2,transition-quickly\n",
        ",ICE,Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s,x25519,1,transition-quickly\n",
        ",,Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s,x25519,2,transition-quickly\n",
    ] {
        assert!(expected.contains(line), "{expected}");
    }
    let (good, _, error) = pqsee(&["capture", "--extended", captures.join("wireguard.pcap").to_str().unwrap(), captures.join("wireguard-psk.pcap").to_str().unwrap(),
        captures.join("tailscale-hybrid.pcap").to_str().unwrap(), captures.join("tailscale-classic.pcap").to_str().unwrap(),
        captures.join("netbird.pcap").to_str().unwrap(), "--output", "logs"]);
    assert!(good, "{error}");
    assert!(pqsee(&["analyze", "--extended", "logs", "again"]).0);
    assert_eq!(table("again"), expected);
    let (good, _, error) = pqsee(&["analyze", "logs", "default"]);
    assert!(!good && error.contains("WireGuard"), "{error}");
    // Without the option, the message tells what was not looked for.
    let (good, _, error) = pqsee(&["analyze", captures.join("wireguard.pcap").to_str().unwrap(), "none"]);
    assert!(!good && error.contains("Found no SSH, TLS or X.509 records in 1 capture") && error.contains("Add --extended to look for DNSSEC, IKEv2 and WireGuard"), "{error}");
}
