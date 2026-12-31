//! The capture of the demonstration, replayed in the live view, shows each protocol that it holds.

use std::path::Path;
use std::process::Command;

#[test]
fn the_demo_shows_each_protocol() {
    let capture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/demo/demo-30s.pcap");
    let out = tempfile::tempdir().unwrap();
    let run = Command::new(env!("CARGO_BIN_EXE_pqsee"))
        .args(["analyze", "--live", "--speed", "0", "--extended"])
        .args([&capture, &out.path().join("results")])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&run.stdout) + String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{text}");
    for (measure, share) in [
        ("TLS key exchange", "34/96"),
        ("SSH key exchange", "4/7"),
        ("DNSSEC RRSIG", "3/12"),
        ("IKEv2 KEX", "3/5"),
        ("WireGuard KEX", "1/4"),
        // Eight servers refuse the hybrid offer with a HelloRetryRequest. They count, too.
        ("QUIC key exchange", "8/16"),
    ] {
        let row = text.lines().find(|line| line.contains(measure) && line.contains('/') && line.contains('%') && !line.contains(" of "));
        assert!(row.is_some_and(|row| row.contains(&format!(" {share} "))), "{measure} {share}: {row:?}\n{text}");
    }
    let origins = std::fs::read_to_string(out.path().join("results/extended-algorithms.csv")).unwrap();
    assert!(origins.lines().any(|row| row.contains("smaug_t5") && row.contains(",in_use,")), "{origins}");
}
