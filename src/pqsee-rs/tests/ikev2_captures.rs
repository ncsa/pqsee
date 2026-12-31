//! IKEv2 tunnels that strongSwan 6.1.0 set up between two containers. The expected values are the
//! lines `selected proposal` and `parsed IKE_SA_INIT response` that strongSwan printed for each.

use std::path::{Path, PathBuf};

use pqsee::capture::{self, Features, Options, ZeekVersion};

fn records(name: &str, features: Features) -> Vec<serde_json::Value> {
    let out = tempfile::tempdir().unwrap();
    let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/ikev2-pcaps").join(name).with_extension("pcap");
    let options = Options { zeek: ZeekVersion::Native, local_networks: vec![], only: vec![], features, max_connections: 1000, lite: false };
    capture::run(&[path], out.path(), &options).unwrap();
    let mut text = String::new();
    for day in std::fs::read_dir(out.path()).unwrap() {
        for log in std::fs::read_dir(day.unwrap().path()).unwrap() {
            let path = log.unwrap().path();
            assert!(path.file_name().unwrap().to_str().unwrap().starts_with("ike."), "{path:?}");
            std::io::Read::read_to_string(&mut flate2::read::MultiGzDecoder::new(std::fs::File::open(path).unwrap()), &mut text).unwrap();
        }
    }
    text.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}

#[test]
fn the_log_has_what_strongswan_selected() {
    // Name, cipher, key bits, PRF, integrity, key exchange, additional ones, both sides support a preshared key.
    type Row = (&'static str, u64, u64, u64, Option<u64>, &'static str, &'static [&'static str], bool);
    let expected: [Row; 8] = [
        ("hybrid-768", 20, 256, 6, None, "ecp384", &["mlkem768"], false),
        ("hybrid-1024", 20, 256, 6, None, "curve25519", &["mlkem1024"], false),
        ("classical", 12, 256, 5, Some(12), "modp2048", &[], false),
        ("ppk", 20, 256, 5, None, "ecp256", &[], true),
        ("ppk-one-side", 20, 256, 5, None, "ecp256", &[], false),
        ("mlkem-only", 20, 256, 5, None, "mlkem768", &[], false),
        ("fallback", 12, 256, 5, Some(12), "modp2048", &[], false),
        ("other-group", 20, 256, 5, None, "ecp384", &[], false),
    ];
    for (name, cipher, bits, prf, integrity, method, additional, ppk) in expected {
        let found = records(name, Features::extended());
        assert_eq!(found.len(), 1, "{name}");
        let row = &found[0];
        assert_eq!((&row["id.orig_h"], &row["id.resp_h"]), (&"10.89.77.2".into(), &"10.89.77.3".into()), "{name}");
        assert_eq!((&row["encryption"], &row["encryption_key_bits"], &row["prf"]), (&cipher.into(), &bits.into(), &prf.into()), "{name}");
        assert_eq!(row.get("integrity").and_then(|value| value.as_u64()), integrity, "{name}");
        assert_eq!(row["key_exchange_name"], method, "{name}");
        assert_eq!(row["additional_key_exchanges_names"], serde_json::json!(additional), "{name}");
        assert_eq!(row["initiator_ppk"] == true && row["responder_ppk"] == true, ppk, "{name}");
    }
}

/// strongSwan ended this one with NO_PROPOSAL_CHOSEN.
#[test]
fn a_refused_tunnel_has_no_record() {
    assert!(records("refused", Features::extended()).is_empty());
}

#[test]
fn only_the_extended_logs_have_ike() {
    assert!(records("hybrid-768", Features::default()).is_empty());
}
