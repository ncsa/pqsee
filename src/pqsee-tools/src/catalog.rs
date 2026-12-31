//! The catalog page (`CATALOG.md`) and the catalog figure (`pqc-catalog.tex`,
//! `.pdf` and `.png`), both generated from `src/pqsee-rs/data/pqc-identifiers.csv`.
//!
//! The page lists every post-quantum signature identifier by protocol, says what
//! the Rust parser reads of it, and ends with the sovereign PQC tables. The
//! figure is a table with one row for each algorithm family and three groups
//! of columns: the protocol field of the identifier (each cell split by
//! status), its form (one algorithm, hybrid or composite) and its origin.
//! Every number in it counts catalog rows.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const PAGE_COMMAND: &str = "cargo run -q --manifest-path src/pqsee-tools/Cargo.toml -- catalog-page";
pub const FIGURE: &str = "pqc-catalog";
/// Where the figure's PDF goes, with the other PDFs.
pub const PDF_DIR: &str = "docs/pdf";
const CATALOG: &str = "src/pqsee-rs/data/pqc-identifiers.csv";
const SIZES: &str = "src/pqsee-rs/data/pqc-sizes.csv";
const OID_NAMES: &str = "src/pqsee-rs/src/capture/oid_names.rs";

type Row = HashMap<String, String>;

/// One CSV line with optional double quotes, as the catalog files use.
fn csv_fields(line: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                fields.last_mut().expect("field").push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => fields.push(String::new()),
            _ => fields.last_mut().expect("field").push(c),
        }
    }
    fields
}

fn csv_records(text: &str) -> Vec<Row> {
    let mut rows = text.lines().filter(|line| !line.starts_with('#') && !line.trim().is_empty());
    let Some(header) = rows.next() else { return Vec::new() };
    let names = csv_fields(header.trim_end_matches('\r'));
    rows.map(|line| names.iter().cloned().zip(csv_fields(line.trim_end_matches('\r'))).collect()).collect()
}

fn read(root: &Path, path: &str) -> Result<String, String> {
    std::fs::read_to_string(root.join(path)).map_err(|error| format!("{path}: {error}"))
}

fn get<'a>(row: &'a Row, column: &str) -> &'a str {
    row.get(column).map_or("", String::as_str)
}

// ---------------------------------------------------------------- the page

// The world map of national algorithms.
const SOVEREIGN_MAP: &str = "assets/sovereign-map.svg";
// National programs outside NIST, by the catalog's `origin`.
const SOVEREIGN: [&str; 4] = ["China", "Korea", "Japan", "Russia"];
// Conservative KEMs outside the NIST selection that European agencies approve.
const EUROPE: [(&str, &str); 2] = [
    ("FrodoKEM", "Europe (BSI, ANSSI, NLNCSA, NÚKIB)"),
    ("Classic McEliece", "Europe (BSI, NLNCSA, NÚKIB)"),
];
const SIGNATURE_KINDS: [(&str, &str); 4] = [
    ("signature", "pure"),
    ("composite-signature", "composite"),
    ("hybrid-signature", "hybrid"),
    ("stateful-signature", "stateful hash-based"),
];
const SSL_LOG_EXT: &str = "`policy/protocols/ssl/ssl-log-ext`";
const START: &str = "<!-- pqc-signatures:start -->";
const END: &str = "<!-- pqc-signatures:end -->";
const GENERATED: &str = "<!-- Generated from the PQSee identifier catalog. Do not edit by hand. -->";

// Country or bloc, body, algorithms or profiles, approach, what PQSee searches for.
const PROGRAMS: [[&str; 5]; 9] = [
    [
        "China",
        "[ICCS][cn-iccs] [NGCC program][cn-ngcc]; earlier [CACR competition][cn-cacr] ([results][cn-competition])",
        "[Aigis-enc][cn-aigis-enc], [Aigis-sig][cn-aigis-sig], [LAC][cn-lac], [SCloud+][cn-scloud], [HuFu][cn-hufu] and [84 NGCC public-key candidates][cn-candidates]",
        "China evaluates domestic candidates separately from the earlier CACR competition. ICCS expects to [complete the first NGCC round by June 2027][cn-candidates]. Independently, [Tongsuo implements hybrid SM2 and ML-KEM key exchange][cn-hybrids].",
        "[`curveSM2MLKEM768`][cn-tls], the [SCloud+ SSH key exchange names][cn-ssh] (levels 192 and 256), and fork/library OIDs in [Tongsuo][cn-tongsuo] and `tlcp-pqc` ([ML-DSA/ML-KEM][cn-tlcp], [Aigis][cn-tlcp-aigis]) under [`1.2.156`][cn-oid] (and unlisted OIDs below `1.2.156` and `2.16.156`, which do not prove the algorithm or origin). PQSee also checks the sizes of [Aigis][cn-aigis], [LAC][cn-lac], [PolarLAC][cn-polarlac], [SCloud+][cn-scloud] and [HuFu][cn-hufu]. It reports [SM2][cn-sm2], [SM3][cn-sm3] and [SM4][cn-sm4] as national classical algorithms.",
    ],
    [
        "South Korea",
        "[KpqC](https://www.kpqc.or.kr/contents/03_exhibit/sub_03.html)",
        "SMAUG-T, NTRU+ (KEMs); HAETAE, AIMer (signatures)",
        "Domestic algorithms next to NIST; selected in January 2025 with specifications published in January 2026. As of [22 April 2026][kr-update], KS proposals were submitted for NTRU+ and SMAUG-T; AIMer and HAETAE remain under review for future proposals.",
        "the Bouncy Castle OIDs, the non-colliding code points and OIDs of the KpqC oqs-provider forks, the sizes of all four algorithms, and unlisted OIDs below `1.2.410` and `2.16.410`",
    ],
    [
        "Japan",
        "[CRYPTREC](https://www.cryptrec.go.jp/en/method.html); academic and telecom R&D, hybrid QKD-PQC",
        "QR-UOV (signature); NEC-IBM QKD-PQC TLS proxy",
        "Aligned with NIST (CRYPTREC's published list includes ML-KEM and does not list QR-UOV as a recommended signature). QR-UOV is in [NIST's additional signatures round 3][us-r3]. [NEC and IBM Japan reported a hybrid QKD-PQC TLS proxy demonstration on 17 November 2026][jp-demo].",
        "the QR-UOV code points of oqs-provider, the Bouncy Castle QR-UOV OIDs (reused by oqs-provider for SHAKE variants; round-2 `.1.2`-`.12.2` fall under the `.*` arc) and oqs-provider's hybrid OIDs, the QR-UOV sizes, and unlisted OIDs below `1.2.392` and `2.16.392`. The QKD-PQC proxy has no identifier in the catalog",
    ],
    [
        "Russia",
        "[Rosstandart TC 26, Working Group 2.5](https://tc26.ru/about/structure/) (GOST R 34)",
        "Hypericum, Shipovnik (paired with the Streebog hash; [Fireblocks published a forgery attack on Shipovnik][ru-forgery] on 28 September 2026)",
        "Domestic PQC candidates under consideration on a GOST standard track outside NIST",
        "the sizes of Hypericum and Shipovnik, which have no identifier in the catalog; unlisted OIDs below `1.2.643` and `2.16.643`; GOST R 34.10-2012 is named as a national classical algorithm",
    ],
    [
        "Germany",
        "BSI ([TR-02102-1][de-tr], version 2026-01)",
        "ML-KEM, FrodoKEM-976/-1344, and selected Classic McEliece variants (hybrid key agreement)",
        "TR-02102-1 §2.4 recommends hybrid key agreement with a classical component within its scope. On [29 September 2026][de-cmce], BSI advised against Classic McEliece for new designs following new cryptanalysis.",
        "the FrodoKEM and Classic McEliece identifiers and sizes (Classic McEliece retained for legacy deployments), alone and as hybrids; unlisted OIDs below the German arcs (`1.2.276`, `2.16.276` and BSI's `0.4.0.127.0.7`)",
    ],
    [
        "France",
        "ANSSI",
        "FrodoKEM (in conditional hybrid examples), with hybrid recommendations for KEMs and signatures (SLH-DSA, XMSS and LMS are [exempt][fr-faq])",
        "A conservative backup outside NIST; ANSSI's [qualification timetable][fr-news] introduces quantum-risk requirements in 2027 for the most critical products and 2028 for other products",
        "the FrodoKEM identifiers and sizes, composite and hybrid signatures, and unlisted OIDs below `1.2.250` and `2.16.250`",
    ],
    [
        "Netherlands and Czechia",
        "NLNCSA, NÚKIB",
        "FrodoKEM, Classic McEliece, and the NIST suite (each agency specifies its own hybrid profiles and parameter sets)",
        "Hedging across assumptions with conservative KEMs outside NIST; national requirements are not identical and do not approve every listed size",
        "the FrodoKEM and Classic McEliece identifiers and sizes",
    ],
    [
        "India",
        "DST (NQM), TEC, [RBI Q-SAFE][in-rbi] (financial-sector committee)",
        "Indigenous PQC hardware and PKI development plans",
        "Aligned with NIST for interoperability while evaluating domestic stacks",
        "no India-specific PQC identifiers are in PQSee, so NIST identifiers apply; unlisted OIDs below India's arcs are flagged (without identifying which NIST algorithm, if any, was used)",
    ],
    [
        "United Arab Emirates",
        "UAE Cyber Security Council and National Cryptography Centre",
        "Sovereign and risk-based migration pathways; TII [international submissions][ae-tii]",
        "A dual-track framework separating sovereign critical infrastructure from other sectors",
        "no UAE-specific PQC identifiers are in PQSee, so NIST identifiers apply; unlisted OIDs below the UAE's arcs are flagged (without identifying which NIST algorithm, if any, was used)",
    ],
];

// Reference links of the program table.
const PROGRAM_LINKS: [&str; 32] = [
    "[cn-iccs]: https://www.niccs.org.cn/en/",
    "[cn-ngcc]: https://www.niccs.org.cn/niccs/Round1Additional/pc/list.html",
    "[cn-cacr]: https://www.cacrnet.org.cn/site/content/838.html",
    "[cn-competition]: https://news.sjtu.edu.cn/zhxw/20200210/119793.html",
    "[cn-aigis-enc]: https://github.com/pqcrypto-cn/PQMagic/tree/main/kem/aigis-enc",
    "[cn-aigis-sig]: https://github.com/pqcrypto-cn/PQMagic/tree/main/sig/aigis-sig",
    "[cn-lac]: https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/round-2/submissions/LAC-Round2.zip",
    "[cn-scloud]: https://github.com/scloudplus/scloudplus",
    "[cn-hufu]: https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-1/spec-files/HuFu-spec-web.pdf",
    "[cn-candidates]: https://www.niccs.org.cn/niccs/Notice/pc/content/content_2100875480644800512.html",
    "[cn-hybrids]: https://www.tongsuo.net/en/docs/features/pqc/",
    "[cn-tls]: https://datatracker.ietf.org/doc/html/draft-yang-tls-hybrid-sm2-mlkem-04#section-3",
    "[cn-ssh]: https://www.ietf.org/archive/id/draft-prabel-ssh-scloudplus-kex-00.html#section-3.3",
    "[cn-tongsuo]: https://github.com/Tongsuo-Project/Tongsuo/blob/OSPP2025/crypto/objects/objects.txt#L382-L383",
    "[cn-tlcp]: https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413",
    "[cn-tlcp-aigis]: https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/aigis-provider/include/aigis_cert.h",
    "[cn-oid]: https://std.samr.gov.cn/dcpspTools/gbPlan/download?path=%2Fzxd%2F2024005092%2F20_%E6%A0%87%E5%87%86%E8%B5%B7%E8%8D%89%2F20_WD_2024005092_%E7%BD%91%E7%BB%9C%E5%AE%89%E5%85%A8%E6%8A%80%E6%9C%AF+%E5%AF%86%E7%A0%81%E5%BA%94%E7%94%A8%E6%A0%87%E8%AF%86.pdf#page=23",
    "[cn-aigis]: https://pqcrypto.cn/algorithm/",
    "[cn-polarlac]: https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/PolarLAC.zip",
    "[cn-sm2]: https://openstd.samr.gov.cn/bzgk/std/newGbInfo?hcno=3EE2FD47B962578070541ED468497C5B",
    "[cn-sm3]: https://openstd.samr.gov.cn/bzgk/std/newGbInfo?hcno=45B1A67F20F3BF339211C391E9278F5E",
    "[cn-sm4]: https://openstd.samr.gov.cn/bzgk/std/newGbInfo?hcno=7803DE42D3BC5E80B0C3E5D8E873D56A",
    "[kr-update]: https://www.kpqc.or.kr/contents/03_exhibit/board.html?board_id=board_competition&mode=view&no=12",
    "[us-r3]: https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures",
    "[jp-demo]: https://www.nec.com/en/press/202611/global_20261117_01.html",
    "[ru-forgery]: https://www.fireblocks.com/blog/shipovnik-signature-forgery-discovered",
    "[de-tr]: https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile#page=37",
    "[de-cmce]: https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Krypto/Hinweis_Classic_McEliece.pdf?__blob=publicationFile&v=2",
    "[fr-news]: https://cyber.gouv.fr/actualites/avis-de-lanssi-sur-avancees-permises-par-lia-et-leur-impact-sur-la-cryptographie/",
    "[fr-faq]: https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/faq-pqc/",
    "[in-rbi]: https://www.rbi.org.in/SCRIPTs/BS_PressReleaseDisplay.aspx?prid=64154",
    "[ae-tii]: https://pqcnist.tii.ae/candidate.html",
];

fn text(value: &str) -> String {
    value.replace('<', "&lt;").replace('>', "&gt;").replace('|', "\\|")
}

fn code(row: &Row) -> String {
    format!("[`{}`]({})", get(row, "value"), get(row, "source"))
}

fn kind_label(kind: &str) -> &'static str {
    SIGNATURE_KINDS.iter().find(|(k, _)| *k == kind).map_or("", |(_, label)| label)
}

fn is_mixed_range(rows: &[Row], row: &Row) -> bool {
    let protocol = get(row, "protocol");
    let value = get(row, "value");
    let mut kinds: HashSet<&str> = HashSet::new();
    if let Some(arc) = value.strip_suffix(".*") {
        let prefix = format!("{arc}.");
        for other in rows {
            let ov = get(other, "value");
            if get(other, "protocol") == protocol && ov != value && ov.starts_with(&prefix) {
                kinds.insert(get(other, "kind"));
            }
        }
    } else if matches!(protocol, "tls-group" | "tls-sigscheme" | "tls-cipher" | "dnssec-alg")
        && let Some((lo, hi)) = value.split_once('-')
    {
        let parse = |s: &str| {
            if protocol == "dnssec-alg" {
                s.parse::<u32>().ok()
            } else {
                s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).and_then(|h| u32::from_str_radix(h, 16).ok())
            }
        };
        if let (Some(lo), Some(hi)) = (parse(lo), parse(hi)) {
            for other in rows {
                let ov = get(other, "value");
                if get(other, "protocol") == protocol && !ov.contains('-') && parse(ov).is_some_and(|n| (lo..=hi).contains(&n)) {
                    kinds.insert(get(other, "kind"));
                }
            }
        }
    }
    kinds.len() > 1
}

fn sig_type(rows: &[Row], row: &Row) -> &'static str {
    if is_mixed_range(rows, row) { "mixed" } else { kind_label(get(row, "kind")) }
}

fn kem_type(rows: &[Row], row: &Row) -> &'static str {
    if is_mixed_range(rows, row) {
        "mixed"
    } else if get(row, "kind") == "hybrid-kem" {
        "hybrid"
    } else {
        "pure"
    }
}

fn has_label(row: &Row, label: &str) -> bool {
    get(row, "label").split(';').any(|l| l == label)
}

/// The status with the labels of the row: `**old** (obsolete)`, `experimental, **unsure**`.
fn status(row: &Row) -> String {
    let status = get(row, "status");
    let mut out = if has_label(row, "old") { format!("**old** ({status})") } else { status.to_string() };
    if has_label(row, "iana-pending") {
        out.push_str(", **iana-pending**");
    }
    if has_label(row, "unsure") {
        out.push_str(", **unsure**");
    }
    out
}

fn common(rows: &[Row], row: &Row) -> Vec<String> {
    vec![
        text(get(row, "family")),
        sig_type(rows, row).to_string(),
        text(get(row, "origin")),
        status(row),
    ]
}

/// A Markdown table. The public page has no Zeek column.
fn table(header: &[&str], body: impl IntoIterator<Item = Vec<String>>) -> String {
    let keep: Vec<usize> = (0..header.len()).filter(|&i| header[i] != "Zeek").collect();
    let mut out = vec![
        format!("| {} |", keep.iter().map(|&i| header[i]).collect::<Vec<_>>().join(" | ")),
        format!("|{}", " --- |".repeat(keep.len())),
    ];
    for cells in body {
        out.push(format!("| {} |", keep.iter().map(|&i| cells[i].as_str()).collect::<Vec<_>>().join(" | ")));
    }
    out.join("\n")
}

fn strings<const N: usize>(cells: [&str; N]) -> Vec<String> {
    cells.iter().map(|cell| cell.to_string()).collect()
}

struct Catalog {
    all: Vec<Row>,
    sizes: Vec<Row>,
    openssl: String,
    named: HashSet<String>,
}

impl Catalog {
    fn load(root: &Path) -> Result<Catalog, String> {
        let source = read(root, OID_NAMES)?;
        let openssl = regex::Regex::new(r"from OpenSSL (\d+\.\d+)")
            .expect("regex")
            .captures(&source)
            .map(|c| c[1].to_string())
            .ok_or(format!("{OID_NAMES} names no OpenSSL release"))?;
        let named = regex::Regex::new(r#"(?m)^\s*\("([0-9.]+)", ""#)
            .expect("regex")
            .captures_iter(&source)
            .map(|c| c[1].to_string())
            .collect();
        Ok(Catalog { all: csv_records(&read(root, CATALOG)?), sizes: csv_records(&read(root, SIZES)?), openssl, named })
    }

    /// The signature rows of one protocol.
    fn signatures(&self, protocol: &str) -> Vec<&Row> {
        self.all.iter().filter(|r| get(r, "protocol") == protocol && !kind_label(get(r, "kind")).is_empty()).collect()
    }
}

fn nation(row: &Row) -> Option<String> {
    let origin = get(row, "origin");
    if SOVEREIGN.contains(&origin) {
        return Some(origin.to_string());
    }
    EUROPE.iter().find(|(family, _)| *family == get(row, "family")).map(|(_, bloc)| bloc.to_string())
}

fn protocol_label(protocol: &str) -> Option<&'static str> {
    match protocol {
        "tls-sigscheme" | "tls-group" => Some("TLS"),
        "x509-oid" => Some("X.509"),
        "ssh-hostkey" | "ssh-kex" => Some("SSH"),
        "dnssec-alg" => Some("DNSSEC"),
        _ => None,
    }
}

/// The section on national algorithms: the programs, the identifiers the
/// catalog has, and the size table that names what no registry lists.
fn sovereign(catalog: &Catalog, tables: &[(&str, Vec<&Row>)]) -> Vec<String> {
    let signatures: Vec<(&str, &Row)> = tables
        .iter()
        .flat_map(|(protocol, rows)| rows.iter().map(move |r| (*protocol, *r)))
        .filter(|(_, r)| nation(r).is_some())
        .collect();
    let exchanges: Vec<&Row> = catalog
        .all
        .iter()
        .filter(|r| {
            nation(r).is_some()
                && ["kem", "hybrid-kem"].contains(&get(r, "kind"))
                && protocol_label(get(r, "protocol")).is_some()
        })
        .collect();
    let families: HashSet<String> = catalog.all.iter().map(|r| get(r, "family").to_lowercase()).collect();
    let sized: Vec<&Row> = catalog
        .sizes
        .iter()
        .filter(|r| SOVEREIGN.contains(&get(r, "origin")) || EUROPE.iter().any(|(f, _)| *f == get(r, "algorithm")))
        .collect();
    let unlisted = "`extended-unlisted.csv`";
    let zeek = |protocol: &str, row: &Row| match protocol {
        "tls-sigscheme" => "offers only".to_string(),
        "ssh-hostkey" => "yes".to_string(),
        "dnssec-alg" => "DNSKEY and DS only".to_string(),
        _ => if catalog.named.contains(get(row, "value")) { "yes" } else { "key only" }.to_string(),
    };
    let mut parts = vec![
        "### Sovereign PQC signatures".to_string(),
        String::new(),
        sovereign_map(),
        String::new(),
        "*Countries with national post-quantum algorithms or guidance. Bright blue marks identifiers that PQSee labels \
         sovereign. The U.S. count covers the entries credited to NIST; many entries from open-source projects also use \
         NIST algorithms. Country outlines: [Natural Earth](https://www.naturalearthdata.com/).*"
            .to_string(),
        String::new(),
        "These tables cover national programs, research proposals and algorithms that national agencies recommend. \
         Some have registered identifiers: IANA assigned TLS group `4590` (`0x11EE`) to `curveSM2MLKEM768` (combining \
         classical SM2 with NIST ML-KEM-768; IANA cites expired revision `-03` with `Recommended=N` and `DTLS-OK=N`, \
         while active revision `-04`, dated 21 December 2026, requests `DTLS-OK=Y`), and ISO/IEC 18033-2:2006/Amd \
         2:2026 assigns `1.0.18033.2.2.7.*` to FrodoKEM. None of the other non-NIST primitives listed here has an \
         IANA-assigned TLS code point; they use draft names, library-specific OIDs, private-use TLS values that \
         implementations can reuse, or no identifier in this catalog. At runtime, `pqsee` treats `China`, `Japan`, \
         `Korea` and `Russia` as sovereign origins; this documentation section also groups FrodoKEM and Classic \
         McEliece under European agency recommendations. Keep algorithm origin, library assignment, agency \
         recommendation and observed network location separate. Zeek 9.0.2 names group `4590` (`curveSM2MLKEM768`), \
         logs an unfamiliar selected TLS group as `unknown-<number>`, logs unknown client signature offers as numbers \
         with `policy/protocols/ssl/ssl-log-ext`, and logs unknown certificate signature OIDs as empty strings."
            .to_string(),
        String::new(),
        table(
            &["Country or bloc", "Body or program", "Algorithms or profiles", "Approach", "What PQSee searches for"],
            PROGRAMS.iter().map(|program| program.iter().map(|cell| text(cell)).collect()),
        ),
        String::new(),
        PROGRAM_LINKS.join("\n"),
        String::new(),
        "The Rust parser finds sovereign algorithms in two ways, both from the raw capture and without Zeek:".to_string(),
        String::new(),
        "1. **By identifier**, for the identifiers that exist. They are listed below.".to_string(),
        format!(
            "2. **By size**, for everything else. `pqsee capture --extended` records key, signature and key-share \
             sizes where visible and parsed (TLS 1.3 encrypts server certificates and CertificateVerify, ECH can hide \
             inner offers, and TLS 1.3's 16-bit `key_exchange` length limit of 65,535 bytes cannot carry even the \
             smallest Classic McEliece public key of 261,120 bytes in one share). `pqsee analyze --extended` then \
             writes {unlisted}: every identifier that is in no catalog and is not a known classical algorithm, with a \
             verdict. The verdict says whether it is a private-use code point (TLS SignatureScheme `0xFE00-0xFFFF`, \
             TLS group `0x01FC-0x01FF` and `0xFE00-0xFEFF`, DNSSEC 253 and 254), whether its OID is below a national \
             arc (`1.2.<n>` or `2.16.<n>` for China 156, Korea 410, Japan 392, Russia 643, Germany 276, France 250, \
             the Netherlands 528, Czechia 203, India 356 and the UAE 784, or Germany's BSI arc `0.4.0.127.0.7.*`), \
             and whether it is *post-quantum sized* (above the P-521 cutoffs: 133-byte key/share, 141-byte DER \
             signature — a heuristic, not an upper bound for every curve, since RFC 5480 also includes 571-bit curves \
             with 145-byte uncompressed keys). It also names the parameter sets of the PQSee size table whose key and \
             signature sizes match."
        ),
        String::new(),
        "Identifiers named *fork* come from research forks that use private-use code points or implementation-specific \
         OIDs. Other software can reuse the same value or OID for another algorithm, so check the sizes too."
            .to_string(),
        String::new(),
    ];
    if !signatures.is_empty() {
        parts.push("Sovereign signature identifiers that PQSee names:".to_string());
        parts.push(String::new());
        parts.push(table(
            &["Nation", "Protocol", "Identifier", "Algorithm", "Type", "Status", "Zeek", "Rust parser"],
            signatures.iter().map(|(protocol, r)| {
                vec![
                    text(&nation(r).unwrap_or_default()),
                    protocol_label(protocol).unwrap_or_default().to_string(),
                    code(r),
                    text(get(r, "name")),
                    sig_type(&catalog.all, r).to_string(),
                    status(r),
                    zeek(protocol, r),
                    "yes".to_string(),
                ]
            }),
        ));
        parts.push(String::new());
    }
    if !exchanges.is_empty() {
        parts.push(
            "Sovereign key exchange (KEM) identifiers that PQSee names. Zeek logs the selected TLS group and the \
             negotiated SSH key exchange, by name or as `unknown-<number>`; the Rust parser also reads what each \
             side offers and the sizes of the key shares."
                .to_string(),
        );
        parts.push(String::new());
        parts.push(table(
            &["Nation", "Protocol", "Identifier", "Algorithm", "Type", "Status"],
            exchanges.iter().map(|r| {
                vec![
                    text(&nation(r).unwrap_or_default()),
                    protocol_label(get(r, "protocol")).unwrap_or_default().to_string(),
                    code(r),
                    text(get(r, "name")),
                    kem_type(&catalog.all, r).to_string(),
                    status(r),
                ]
            }),
        ));
        parts.push(String::new());
        parts.push(
            "Notes on colliding and shared identifiers (the catalog keeps one row per value): in `oqs-provider`, \
             `0xFE30`-`0xFE32` (`p521_frodo1344aes`, `frodo1344shake`, `p521_frodo1344shake`) share rows with \
             Cloudflare's Kyber drafts; in `oqs-provider` <= 0.6, `0x0200`-`0x0202` collided with IANA's later \
             ML-KEM assignments; in `minjoo97/oqs-provider_KpqC`, `0xFE45` (`smaug_t1`) collides with upstream OQS \
             `p521_hqc5`, and `1.3.9999.11.*` (AIMer), `1.3.9999.13.*` (SMAUG-T) and `1.3.9999.14.*` (HAETAE) \
             collide with upstream OQS MQOM, SDitH and SQIsign OIDs. In `NorthAdb/tlcp-pqc`, the fork-assigned \
             `1.2.156.10197.1.303.1`, `.304.1` and `.505`-`.508` OIDs carry NIST ML-KEM/ML-DSA (alone or paired with \
             SM2/SM3), and `.505`, `.506` and `.507` collide with GM/T OIDs (`SM2Sign-with-SHA224`, \
             `SM2Sign-with-SHA384` and `SM2Sign-with-RMD160`). Several referenced Internet-Drafts have expired \
             (`draft-yang-tls-hybrid-sm2-mlkem-03`, May 2026 — superseded by active revision `-04`, 21 December 2026; \
             `draft-josefsson-ssh-frodokem-00`, September 2025; `draft-josefsson-ssh-mceliece-02`, April 2026)."
                .to_string(),
        );
        parts.push(String::new());
    }
    if !sized.is_empty() {
        parts.push(
            "Sovereign algorithms that PQSee recognizes by size. *Family in catalog* checks whether the catalog has \
             any identifier for that algorithm family, not for every individual parameter set (for example, \
             `tlcp-pqc` defines `Aigis-sig1` only, and `draft-prabel-ssh-scloudplus-kex-00` names `SCloud+` levels \
             192 and 256 only); where it says *none cataloged*, the size match is the only way to name it. KEM rows \
             match the key shares of TLS and SSH key exchanges, alone or next to an X25519, X448, P-256, P-384 or \
             P-521 share. *Largest* marks a reference implementation buffer bound; shorter signatures down to 80% of \
             it also match as a tolerance (exact matches displace looser candidates), though a buffer bound alone \
             does not establish variable-length encoding."
                .to_string(),
        );
        parts.push(String::new());
        parts.push(table(
            &[
                "Nation",
                "Algorithm",
                "Parameter set",
                "Type",
                "Public key (bytes)",
                "Signature or ciphertext (bytes)",
                "Family in catalog",
                "Zeek",
                "Rust parser",
            ],
            sized.iter().map(|r| {
                let origin = get(r, "origin");
                let place = if SOVEREIGN.contains(&origin) {
                    origin.to_string()
                } else {
                    EUROPE.iter().find(|(f, _)| *f == get(r, "algorithm")).map(|(_, b)| b.to_string()).unwrap_or_default()
                };
                let largest = if get(r, "size") == "max" { " (largest)" } else { "" };
                vec![
                    text(&place),
                    text(get(r, "algorithm")),
                    format!("[{}]({})", text(get(r, "parameter_set")), get(r, "source")),
                    get(r, "kind").to_string(),
                    get(r, "public_key_bytes").to_string(),
                    format!("{}{largest}", get(r, "signature_or_ciphertext_bytes")),
                    if families.contains(&get(r, "algorithm").to_lowercase()) { "yes" } else { "none cataloged" }.to_string(),
                    "not named".to_string(),
                    format!("by size, in {unlisted}"),
                ]
            }),
        ));
        parts.push(String::new());
    }
    parts.push("### Limitations and assumptions".to_string());
    parts.push(String::new());
    parts.push(
        "- **TLS 1.3.** It encrypts the server's certificate and CertificateVerify, so only the client's offers and \
         the key shares are visible.\n\
         - **Size matches.** A size match is evidence, not proof: two algorithms can share a size (ML-DSA-44 and \
         Aigis-sig-2 both have 1312-byte keys).\n\
         - **France and Japan.** The ANSSI and CRYPTREC pages could not be read during the check of 22 December 2026. \
         The statements about ANSSI's recommendations and timetable, and about CRYPTREC's list, were not confirmed \
         in that check. Consult the linked pages before relying on them.\n\
         - **Shipovnik.** The forgery is [reported by Fireblocks][ru-forgery], which says that both published \
         implementations accept it. The PQSee project has not reproduced the attack. PQSee names algorithms; it does not \
         check signatures.\n\
         - **Classic McEliece.** BSI [states][de-cmce] that ISO/IEC standardized Classic McEliece in June 2026. The \
         catalog takes the ISO object identifiers `1.0.18033.2.2.6.1` to `.16` from the [table of the IETF \
         Hackathon](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md), which \
         cites the ISO standard. The project has not read the standard itself.\n\
         - **Generic composites.** Some test certificates of 2022 and 2023 use one identifier for any combination of \
         algorithms (`2.16.840.1.114027.80.4.1` for keys, `1.3.6.1.4.1.18227.2.1` for signatures). The catalog leaves \
         them out, because the identifier does not say whether a post-quantum algorithm is inside."
            .to_string(),
    );
    parts
}

/// The generated block of the page: the signature tables by protocol.
fn section(catalog: &Catalog) -> String {
    let tls = catalog.signatures("tls-sigscheme");
    let x509 = catalog.signatures("x509-oid");
    let ssh = catalog.signatures("ssh-hostkey");
    let dns = catalog.signatures("dnssec-alg");
    let total = tls.len() + x509.len() + ssh.len() + dns.len();
    let zeek_blind = x509.iter().filter(|r| !catalog.named.contains(get(r, "value"))).count();
    let mut parts = vec![
        START.to_string(),
        GENERATED.to_string(),
        "## PQC signatures supported".to_string(),
        String::new(),
        format!(
            "PQSee recognizes {total} post-quantum signature identifiers (single values, code ranges and OID arcs). \
             They are listed below by protocol. The list comes from the PQSee identifier catalog; each identifier \
             links to the document that assigns it."
        ),
        String::new(),
        "The tables have a column for the parser:".to_string(),
        String::new(),
        "- **Rust parser**: what the PQSee Rust parser (`pqsee`) reads from a raw packet capture, without Zeek. \
         `pqsee capture --extended` writes Zeek-style logs with extra `pqsee.*` fields and a `dnssec` log. \
         Its source is in [`src/pqsee-rs`](src/pqsee-rs/README.md)."
            .to_string(),
        String::new(),
        "The other columns:".to_string(),
        String::new(),
        "- **Type**: *pure* is a post-quantum signature on its own. *Composite* and *hybrid* combine it with RSA, \
         ECDSA or EdDSA. *Mixed* marks a code range or OID arc that covers both pure and hybrid entries. *Stateful \
         hash-based* is XMSS or LMS."
            .to_string(),
        "- **Status**: *standard*, *draft* (IETF draft or provisional registration), *vendor*, *experimental* \
         (Open Quantum Safe and other test code points) or *obsolete* (superseded names that old software still sends). \
         [**Old**, **iana-pending** and **unsure**](#old-pending-unsure-and-unknown-identifiers) mark identifiers to read with care."
            .to_string(),
        String::new(),
        "### TLS".to_string(),
        String::new(),
        format!(
            "TLS signature schemes come from the \
             [IANA TLS SignatureScheme registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme) \
             and from the Open Quantum Safe provider. Zeek's `ssl.log` has no signature scheme field. The optional \
             {SSL_LOG_EXT} script adds the schemes that a client offers, as numbers. Every other use of a scheme must \
             be parsed from the capture. The default analysis does not count TLS signature schemes."
        ),
        String::new(),
        table(
            &["What the handshake shows", "Zeek", "Rust parser"],
            [
                vec![
                    "Schemes that a client offers (`signature_algorithms`)".to_string(),
                    format!("only with {SSL_LOG_EXT}: `sigalgs` and `hashalgs`, the low and high byte of each code point"),
                    "yes".to_string(),
                ],
                strings([
                    "Schemes that a client accepts in certificates (`signature_algorithms_cert`)",
                    "not logged",
                    "yes: `pqsee.client_signature_algorithms_cert`",
                ]),
                strings([
                    "Scheme that signs a TLS 1.2 ServerKeyExchange",
                    "not logged",
                    "yes: `pqsee.server_signature`, and its size `pqsee.server_signature_bytes`",
                ]),
                strings([
                    "Schemes that a TLS 1.2 server accepts from the client (CertificateRequest)",
                    "not logged",
                    "yes: `pqsee.certificate_request_signature_algorithms`",
                ]),
                strings([
                    "Scheme of a TLS 1.2 client CertificateVerify",
                    "not logged",
                    "yes: `pqsee.client_signature`, and its size `pqsee.client_signature_bytes`",
                ]),
                strings([
                    "Schemes that a client accepts in a delegated credential",
                    "not logged",
                    "yes: `pqsee.client_delegated_credential_algorithms`",
                ]),
                strings([
                    "Signature algorithm of a stapled OCSP response (TLS 1.2)",
                    "not logged",
                    "yes: `pqsee.ocsp_sig_alg_oid`",
                ]),
                strings([
                    "TLS after STARTTLS (SMTP, IMAP, POP3, FTP, XMPP, LDAP, PostgreSQL, MySQL) on any port",
                    "only the protocols and ports that Zeek hands off",
                    "yes: `pqsee.starttls` names the protocol",
                ]),
                strings(["Connections captured without their SYN", "not analyzed", "yes"]),
                strings(["Scheme of a TLS 1.3 CertificateVerify", "encrypted", "encrypted"]),
            ],
        ),
        String::new(),
        table(
            &["Code point", "Signature scheme", "Family", "Type", "Origin", "Status", "Zeek", "Rust parser"],
            tls.iter().map(|r| {
                let mut cells = vec![code(r), text(get(r, "name"))];
                cells.extend(common(&catalog.all, r));
                cells.extend(["offers only".to_string(), "yes".to_string()]);
                cells
            }),
        ),
        String::new(),
        "### X.509 certificates".to_string(),
        String::new(),
        "Certificates are identified by the OIDs of their public key (`certificate.key_alg` in Zeek's `x509.log`) and \
         of the issuer's signature (`certificate.sig_alg`). A trailing `.*` matches every OID below the arc. \
         Certificates are visible in TLS 1.2 and earlier handshakes only, because TLS 1.3 encrypts them."
            .to_string(),
        String::new(),
        format!(
            "Zeek prints OpenSSL's name for an algorithm. When OpenSSL does not know the OID, Zeek logs the dotted OID as \
             the key algorithm and an empty signature algorithm (checked with Zeek 8.0.6 and 9.0.2). A certificate that \
             is signed with such an algorithm therefore cannot be recognized in `x509.log`. This is the case for \
             {zeek_blind} of the {} identifiers below. The Rust parser \
             always records both OIDs, as `pqsee.key_alg_oid` and `pqsee.sig_alg_oid`, with the key and signature \
             sizes (`pqsee.key_bytes`, `pqsee.sig_bytes`).",
            x509.len()
        ),
        String::new(),
        "A certificate can also carry a second, post-quantum key and signature in extensions while its own \
         algorithms are classical. Zeek does not log these. The Rust parser records the alternative key and \
         signature of X.509 (2019) (`pqsee.alt_key_alg_oid`, `pqsee.alt_sig_alg_oid`), the algorithms of a \
         chameleon delta certificate (`pqsee.delta_key_alg_oid`, `pqsee.delta_sig_alg_oid`), and whether the \
         certificate names a related certificate (`pqsee.related_certificate`, RFC 9763)."
            .to_string(),
        String::new(),
        format!(
            "This count is for a Zeek built with OpenSSL {}. ML-DSA and SLH-DSA names need OpenSSL 3.5 or newer.",
            catalog.openssl
        ),
        String::new(),
        table(
            &["OID", "Algorithm", "Family", "Type", "Origin", "Status", "Zeek", "Rust parser"],
            x509.iter().map(|r| {
                let mut cells = vec![code(r), text(get(r, "name"))];
                cells.extend(common(&catalog.all, r));
                let zeek = if catalog.named.contains(get(r, "value")) { "yes" } else { "key only" };
                cells.extend([zeek.to_string(), "yes".to_string()]);
                cells
            }),
        ),
        String::new(),
        "### SSH".to_string(),
        String::new(),
        "SSH signatures are the server host key algorithms. Zeek logs the negotiated algorithm by name, whatever the \
         name is, so every identifier below can appear in `ssh.log`. The algorithms that each side offers and the \
         host key that the server actually sends must be parsed from the capture. `*` matches any text."
            .to_string(),
        String::new(),
        table(
            &["What the key exchange shows", "Zeek", "Rust parser"],
            [
                strings(["Negotiated host key algorithm", "yes: `host_key_alg`", "yes: `host_key_alg`"]),
                strings([
                    "Host key algorithms that the client and the server offer",
                    "not logged",
                    "yes: `pqsee.client_host_key_algorithms`, `pqsee.server_host_key_algorithms`",
                ]),
                strings([
                    "Type of the host key that the server sends, and the algorithm of its signature",
                    "not logged",
                    "yes: `pqsee.host_key_type`, `pqsee.host_key_signature`, and their sizes `pqsee.host_key_bytes`, \
                     `pqsee.host_key_signature_bytes`",
                ]),
            ],
        ),
        String::new(),
        table(
            &["Host key algorithm", "Family", "Type", "Origin", "Status", "Zeek", "Rust parser"],
            ssh.iter().map(|r| {
                let mut cells = vec![code(r)];
                cells.extend(common(&catalog.all, r));
                cells.extend(["yes".to_string(), "yes".to_string()]);
                cells
            }),
        ),
        String::new(),
        "### DNSSEC".to_string(),
        String::new(),
        "DNSSEC signatures are identified by the algorithm number of DNSKEY, DS and RRSIG records, from the \
         [IANA DNSSEC algorithm registry](https://www.iana.org/assignments/dns-sec-alg-numbers/). Zeek writes the \
         number of DNSKEY and DS records into the `answers` field of `dns.log`, as text such as `DNSKEY 13` and \
         `DS 13 2`. It does not log the algorithm of an RRSIG record, which is the signature itself. \
         `pqsee capture --extended` reads DNS answers on UDP and TCP ports 53 and 5353 and writes a `dnssec` log: one record \
         per DNSKEY, CDNSKEY, DS, CDS and RRSIG algorithm in an answer, with the zone, the key and signature sizes, \
         and the domain name or OID of a private algorithm (numbers 253 and 254), which is where test deployments \
         of unregistered algorithms appear. A test deployment can also reuse the number of a classical algorithm: the \
         [deSEC proof of concept](https://github.com/desec-io/pqc-dnssec) signs with Falcon-512 under number 17, which the registry \
         assigns to SM2SM3. `pqsee analyze --extended` reports such records as unlisted and names the algorithms whose key and \
         signature sizes match. The [`dnssec/`](data/pqc-pcaps/dnssec) folder of the capture dataset simulates the resolution of \
         zones signed with each of these."
            .to_string(),
        String::new(),
        table(
            &["Algorithm number", "Mnemonic", "Family", "Type", "Origin", "Status", "Zeek", "Rust parser"],
            dns.iter().map(|r| {
                let mut cells = vec![code(r), text(get(r, "name"))];
                cells.extend(common(&catalog.all, r));
                cells.extend(["DNSKEY and DS only".to_string(), "yes: DNSKEY, DS and RRSIG".to_string()]);
                cells
            }),
        ),
        String::new(),
    ];
    let tables = [("tls-sigscheme", tls), ("x509-oid", x509), ("ssh-hostkey", ssh), ("dnssec-alg", dns)];
    parts.extend(sovereign(catalog, &tables));
    parts.push(END.to_string());
    parts.join("\n")
}

/// What the labels mean, every unsure identifier, and the old ones that the
/// signature tables do not list.
fn labels(catalog: &Catalog) -> String {
    let with = |label: &str| catalog.all.iter().filter(|r| has_label(r, label)).collect::<Vec<_>>();
    let (old, pending, unsure) = (with("old"), with("iana-pending"), with("unsure"));
    let protocol = |r: &Row| {
        let name = get(r, "protocol");
        PROTOCOLS.iter().find(|(p, _)| *p == name).map_or(name, |(_, label)| label).to_string()
    };
    let unlisted: Vec<&&Row> = old.iter().filter(|r| kind_label(get(r, "kind")).is_empty()).collect();
    [
        "## Old, pending, unsure and unknown identifiers".to_string(),
        String::new(),
        format!(
            "- **Old** ({} identifiers): obsolete. A newer identifier replaced it, or the algorithm was dropped. Only old software \
             still uses it.",
            old.len()
        ),
        format!(
            "- **IANA pending** ({} identifiers): an active IETF draft asks IANA to register the identifier, and IANA has not done so \
             yet. The number or name can still change.",
            pending.len()
        ),
        format!(
            "- **Unsure** ({} identifiers): different projects or releases gave the same identifier to different algorithms. PQSee \
             prints the name in this catalog, but the identifier alone does not prove which algorithm is in use. Check the key and \
             signature sizes. We label only the conflicts that we found; other private-use identifiers can conflict too.",
            unsure.len()
        ),
        "- **Unknown**: seen in traffic, but no document that we know assigns it. Unknown identifiers have no row in this catalog. \
         Reports show them as `unknown-<number>`, `(unlisted)` or a bare OID, and `pqsee analyze --extended` lists them in \
         `extended-unlisted.csv`."
            .to_string(),
        String::new(),
        "The columns `label` and `note` of the CSV file hold the same labels.".to_string(),
        String::new(),
        "**Unsure identifiers**".to_string(),
        String::new(),
        table(
            &["Protocol", "Identifier", "Name in this catalog", "Status", "Conflict"],
            unsure.iter().map(|r| vec![protocol(r), code(r), text(get(r, "name")), status(r), text(get(r, "note"))]),
        ),
        String::new(),
        "**Identifiers pending at IANA**".to_string(),
        String::new(),
        table(
            &["Protocol", "Identifier", "Name", "Family"],
            pending.iter().map(|r| vec![protocol(r), code(r), text(get(r, "name")), text(get(r, "family"))]),
        ),
        String::new(),
        format!(
            "<details>\n<summary><strong>Old key exchange identifiers and cipher suites ({})</strong></summary>\n",
            unlisted.len()
        ),
        table(
            &["Protocol", "Identifier", "Name", "Family", "Origin", "Status"],
            unlisted
                .iter()
                .map(|r| vec![protocol(r), code(r), text(get(r, "name")), text(get(r, "family")), text(get(r, "origin")), status(r)]),
        ),
        "\n</details>\n\nThe tables below label the old signature identifiers.\n\n".to_string(),
    ]
    .join("\n")
}

/// The world map, which the page shows at the top and in the section on national algorithms.
fn sovereign_map() -> String {
    format!(
        "![World map of national post-quantum algorithms. The catalog marks identifiers as sovereign for Japan, South \
         Korea and China. The United States has the entries credited to NIST. Russia has candidates without \
         identifiers. Germany, France, the Netherlands and Czechia include FrodoKEM in national guidance.]({SOVEREIGN_MAP})"
    )
}

/// The whole page. `preface` is the hand-written text between the title and
/// the generated part of the current page, which the page keeps.
fn page(catalog: &Catalog, preface: &str, figure: bool) -> String {
    let families: HashSet<&str> = catalog.all.iter().map(|r| get(r, "family")).filter(|f| !f.is_empty()).collect();
    let classical: Vec<&Row> = catalog.all.iter().filter(|r| get(r, "kind") == "classical").collect();
    let mut national: Vec<&str> = classical.iter().map(|r| get(r, "family")).collect::<HashSet<_>>().into_iter().collect();
    national.sort_unstable();
    let mut out = format!(
        "# PQSee PQC catalog\n\n{preface}{GENERATED}\n\n[{}](#sovereign-pqc-signatures)\n\n",
        sovereign_map()
    );
    let _ = write!(
        out,
        "The PQSee catalog names {} identifiers of {} algorithm families: TLS groups, signature schemes and \
         cipher suites, X.509 object identifiers, SSH key exchange and host key names, and DNSSEC algorithm numbers. \
         Of these, {} identifiers of {} families ({}) are classical \
         algorithms of national programs, which `pqsee` reports apart from PQC. `pqsee` \
         matches what it reads from packets and logs against this catalog. The catalog is the file \
         [`pqc-identifiers.csv`](src/pqsee-rs/data/pqc-identifiers.csv), with a link in each row to the \
         document that assigns the identifier. The counts are catalog rows. Most rows are one identifier; some cover a range of codes or \
         an arc of object identifiers, and some of these also contain identifiers that have their own row. Each row of a sovereign \
         algorithm is one identifier.\n\n",
        catalog.all.len(),
        families.len(),
        classical.len(),
        national.len(),
        national.join(", ")
    );
    if figure {
        let _ = write!(
            out,
            "[![The PQSee catalog by protocol, type, algorithm family, origin and status]({FIGURE}.png)]({PDF_DIR}/{FIGURE}.pdf)\n\n\
             *Each row is an algorithm family, and each number counts identifiers of the catalog. The color of a protocol cell is the status \
             of its identifiers. [`{FIGURE}.pdf`]({PDF_DIR}/{FIGURE}.pdf) is the same figure as a PDF.*\n"
        );
    }
    out + "\n" + &labels(catalog) + &section(catalog) + "\n"
}

/// The hand-written text between the title and the generated comment.
fn preface(current: &str) -> String {
    let Some(body) = current.strip_prefix("# PQSee PQC catalog\n\n") else { return String::new() };
    body.find(GENERATED).map_or(String::new(), |end| body[..end].to_string())
}

/// Writes CATALOG.md, or with `check` reports whether it is stale.
pub fn write_page(root: &Path, check: bool) -> Result<bool, String> {
    let catalog = Catalog::load(root)?;
    let target = root.join("CATALOG.md");
    let current = std::fs::read_to_string(&target).unwrap_or_default();
    let updated = page(&catalog, &preface(&current), root.join(format!("{FIGURE}.png")).exists());
    if check {
        return Ok(updated == current);
    }
    std::fs::write(&target, updated).map_err(|error| format!("{}: {error}", target.display()))?;
    Ok(true)
}

// -------------------------------------------------------------- the figure

const PROTOCOLS: [(&str, &str); 9] = [
    ("tls-group", "TLS key exchange group"),
    ("tls-sigscheme", "TLS signature scheme"),
    ("tls-cipher", "TLS cipher suite"),
    ("tls-version", "TLS version"),
    ("hpke-kem", "HPKE KEM (ECH)"),
    ("x509-oid", "X.509 OID"),
    ("ssh-kex", "SSH key exchange"),
    ("ssh-hostkey", "SSH host key"),
    ("dnssec-alg", "DNSSEC algorithm"),
];
const FORMS: [(&str, &str); 3] = [("single", "one algorithm"), ("hybrid", "hybrid"), ("composite", "composite")];
const ORIGINS: [&str; 15] = [
    "NIST",
    "ISO",
    "IETF",
    "OpenSSH",
    "OQS",
    "Google",
    "Cloudflare",
    "Amazon",
    "Bouncy Castle",
    "OpenCA",
    "China",
    "Korea",
    "Japan",
    "Russia",
    "Belarus",
];
const STATUSES: [(&str, &str); 5] = [
    ("standard", "5BB98C"),
    ("draft", "8EC1EE"),
    ("experimental", "F5C26B"),
    ("vendor", "CDB0EC"),
    ("obsolete", "C3C8D0"),
];
const GROUPS: [(&str, &str); 4] = [
    ("kem", "Key exchange (KEM)"),
    ("signature", "Signatures"),
    ("stateful", "Stateful hash-based signatures"),
    ("classical", "Classical national algorithms (not post-quantum)"),
];

fn form_of(kind: &str) -> Option<&'static str> {
    match kind {
        "kem" | "signature" | "stateful-signature" | "classical" => Some("single"),
        "hybrid-kem" | "hybrid-signature" => Some("hybrid"),
        "composite-signature" => Some("composite"),
        _ => None,
    }
}

fn group_of(kind: &str) -> &'static str {
    match kind {
        "kem" | "hybrid-kem" => "kem",
        "stateful-signature" => "stateful",
        "classical" => "classical",
        _ => "signature",
    }
}

// Sizes in centimetres.
const ROW: f64 = 0.46;
const W_PROTOCOL: f64 = 0.98;
const W_FORM: f64 = 0.98;
const W_ORIGIN: f64 = 0.80;
const W_TOTAL: f64 = 1.0;
const GAP: f64 = 0.5;
const PAD: f64 = 0.035;

fn tex(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if "&%#_".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Rounds half to even, as the shading always has.
fn round_even(value: f64) -> i64 {
    let floor = value.floor();
    let diff = value - floor;
    let base = floor as i64;
    if diff > 0.5 || (diff == 0.5 && base % 2 != 0) { base + 1 } else { base }
}

fn shade(n: usize, largest: usize) -> f64 {
    14.0 + 66.0 * (1.0 + n as f64).ln() / (1.0 + largest as f64).ln()
}

/// Every value of the catalog that the figure has a place for.
fn check_placed(rows: &[Row]) -> Result<(), String> {
    let mut unknown: Vec<String> = Vec::new();
    for row in rows {
        let protocol = get(row, "protocol");
        let kind = get(row, "kind");
        let origin = get(row, "origin");
        let status = get(row, "status");
        if !PROTOCOLS.iter().any(|(p, _)| *p == protocol) {
            unknown.push(protocol.to_string());
        }
        if form_of(kind).is_none() {
            unknown.push(kind.to_string());
        }
        if !ORIGINS.contains(&origin) {
            unknown.push(origin.to_string());
        }
        if !STATUSES.iter().any(|(s, _)| *s == status) {
            unknown.push(status.to_string());
        }
    }
    unknown.sort();
    unknown.dedup();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(format!("the catalog has values that the figure does not place: {unknown:?}"))
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Panel {
    Protocol,
    Form,
    Origin,
    Total,
}

struct Column {
    panel: Panel,
    key: &'static str,
    label: &'static str,
    left: f64,
    width: f64,
}

/// The TikZ source of the figure.
pub fn figure(rows: &[Row]) -> Result<String, String> {
    check_placed(rows)?;
    let mut families: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    let mut order: Vec<&str> = Vec::new();
    for row in rows {
        let family = get(row, "family");
        if !families.contains_key(family) {
            order.push(family);
        }
        families.entry(family).or_default().push(row);
    }
    // Each family goes to the group of most of its rows; ties go to the group seen first.
    let mut grouped: HashMap<&str, Vec<&str>> = HashMap::new();
    for family in &order {
        let mut votes: Vec<(&str, usize)> = Vec::new();
        for member in &families[family] {
            let group = group_of(get(member, "kind"));
            match votes.iter_mut().find(|(g, _)| *g == group) {
                Some((_, n)) => *n += 1,
                None => votes.push((group, 1)),
            }
        }
        let best = votes.iter().map(|(_, n)| *n).max().unwrap_or(0);
        let group = votes.iter().find(|(_, n)| *n == best).map_or("signature", |(g, _)| *g);
        grouped.entry(group).or_default().push(family);
    }
    for names in grouped.values_mut() {
        names.sort_by(|a, b| families[b].len().cmp(&families[a].len()).then_with(|| a.to_lowercase().cmp(&b.to_lowercase())));
    }

    let mut columns = Vec::new();
    let mut x = 0.0;
    for (key, label) in PROTOCOLS {
        columns.push(Column { panel: Panel::Protocol, key, label, left: x, width: W_PROTOCOL });
        x += W_PROTOCOL;
    }
    x += GAP;
    for (key, label) in FORMS {
        columns.push(Column { panel: Panel::Form, key, label, left: x, width: W_FORM });
        x += W_FORM;
    }
    x += GAP;
    for key in ORIGINS {
        columns.push(Column { panel: Panel::Origin, key, label: key, left: x, width: W_ORIGIN });
        x += W_ORIGIN;
    }
    x += GAP;
    columns.push(Column { panel: Panel::Total, key: "total", label: "All", left: x, width: W_TOTAL });
    x += W_TOTAL;
    let right = x;
    let largest = families.values().map(Vec::len).max().unwrap_or(1);

    let mut out: Vec<String> = Vec::new();
    let cell = |out: &mut Vec<String>, column: &Column, y: f64, members: &[&Row], bold: bool| {
        let inside: Vec<&&Row> = members
            .iter()
            .filter(|m| match column.panel {
                Panel::Protocol => get(m, "protocol") == column.key,
                Panel::Form => form_of(get(m, "kind")) == Some(column.key),
                Panel::Origin => get(m, "origin") == column.key,
                Panel::Total => true,
            })
            .collect();
        let (left, width) = (column.left, column.width);
        let (x0, x1, y0, y1) = (left + PAD, left + width - PAD, y - ROW + PAD, y - PAD);
        let n = inside.len();
        if n == 0 {
            out.push(format!("\\fill[empty] ({x0:.3},{y0:.3}) rectangle ({x1:.3},{y1:.3});"));
            return;
        }
        let style = if bold { "\\bfseries" } else { "" };
        let (cx, cy) = (left + width / 2.0, y - ROW / 2.0);
        match column.panel {
            Panel::Protocol => {
                let mut at = x0;
                for (status, _) in STATUSES {
                    let share = inside.iter().filter(|m| get(m, "status") == status).count();
                    if share > 0 {
                        let end = at + (x1 - x0) * share as f64 / n as f64;
                        out.push(format!("\\fill[{status}] ({at:.3},{y0:.3}) rectangle ({end:.3},{y1:.3});"));
                        at = end;
                    }
                }
                out.push(format!("\\node[num] at ({cx:.3},{cy:.3}) {{{style}{n}}};"));
            }
            Panel::Total => out.push(format!("\\node[num] at ({cx:.3},{cy:.3}) {{\\bfseries {n}}};")),
            Panel::Form | Panel::Origin => {
                // One hue; the shade grows with the logarithm of the count.
                let level = shade(n, if bold { rows.len() } else { largest });
                let ink = if level > 52.0 { "white" } else { "ink" };
                out.push(format!(
                    "\\fill[heat!{}!white] ({x0:.3},{y0:.3}) rectangle ({x1:.3},{y1:.3});",
                    round_even(level)
                ));
                out.push(format!("\\node[num,text={ink}] at ({cx:.3},{cy:.3}) {{{style}{n}}};"));
            }
        }
    };

    // Column headings.
    for column in &columns {
        out.push(format!("\\node[head] at ({:.3},0.12) {{{}}};", column.left + column.width / 2.0 - 0.08, tex(column.label)));
    }
    let top = 3.75;
    let titles = [
        (Panel::Protocol, "Protocol field", "the color of a cell is the status of its identifiers"),
        (Panel::Form, "Form", "alone or combined"),
        (Panel::Origin, "Origin", "who assigned the identifier"),
    ];
    for (panel, title, note) in titles {
        let first = columns.iter().filter(|c| c.panel == panel).map(|c| c.left).fold(f64::INFINITY, f64::min);
        let last = columns.iter().filter(|c| c.panel == panel).map(|c| c.left + c.width).fold(f64::NEG_INFINITY, f64::max);
        out.push(format!("\\draw[rule] ({:.3},{:.3}) -- ({:.3},{:.3});", first + PAD, top - 0.72, last - PAD, top - 0.72));
        out.push(format!("\\node[panel] at ({:.3},{:.3}) {{{title}}};", first + PAD, top - 0.02));
        out.push(format!("\\node[note] at ({:.3},{:.3}) {{{note}}};", first + PAD, top - 0.44));
    }

    // Rows.
    let mut y = 0.0;
    let label_x = -0.18;
    for (group, title) in GROUPS {
        let Some(names) = grouped.get(group).filter(|names| !names.is_empty()) else { continue };
        let members: usize = names.iter().map(|family| families[family].len()).sum();
        y -= 0.16;
        out.push(format!("\\node[group] at ({:.3},{:.3}) {{{}}};", -4.3, y - ROW / 2.0, tex(title)));
        out.push(format!(
            "\\node[groupnote] at ({right:.3},{:.3}) {{{} {}, {members} identifiers}};",
            y - ROW / 2.0,
            names.len(),
            if names.len() == 1 { "family" } else { "families" }
        ));
        out.push(format!("\\draw[rule] ({:.3},{:.3}) -- ({right:.3},{:.3});", -4.3, y - ROW + 0.03, y - ROW + 0.03));
        y -= ROW;
        for family in names {
            out.push(format!("\\node[family] at ({label_x:.3},{:.3}) {{{}}};", y - ROW / 2.0, tex(family)));
            for column in &columns {
                cell(&mut out, column, y, &families[family], false);
            }
            y -= ROW;
        }
    }
    y -= 0.16;
    out.push(format!("\\draw[rule] ({:.3},{:.3}) -- ({right:.3},{:.3});", -4.3, y + 0.06, y + 0.06));
    out.push(format!(
        "\\node[family] at ({label_x:.3},{:.3}) {{\\bfseries All {} families}};",
        y - ROW / 2.0,
        families.len()
    ));
    let all: Vec<&Row> = rows.iter().collect();
    for column in &columns {
        cell(&mut out, column, y, &all, true);
    }
    y -= ROW;

    // Legend.
    y -= 0.55;
    let mut at = -4.3;
    out.push(format!("\\node[legend] at ({at:.3},{y:.3}) {{\\bfseries Status}};"));
    at += 1.25;
    for (status, _) in STATUSES {
        let count = rows.iter().filter(|r| get(r, "status") == status).count();
        out.push(format!("\\fill[{status}] ({at:.3},{:.3}) rectangle ({:.3},{:.3});", y - 0.16, at + 0.5, y + 0.16));
        out.push(format!("\\node[legend] at ({:.3},{y:.3}) {{{status} ({count})}};", at + 0.6));
        at += 0.6 + 0.135 * format!("{status} ({count})").len() as f64 + 0.5;
    }
    out.push(format!("\\node[legend] at ({:.3},{y:.3}) {{\\bfseries Form and origin}};", at + 0.3));
    at += 2.75;
    for n in [1, 5, 20, 60] {
        let level = shade(n, largest);
        out.push(format!(
            "\\fill[heat!{}!white] ({at:.3},{:.3}) rectangle ({:.3},{:.3});",
            round_even(level),
            y - 0.16,
            at + 0.62,
            y + 0.16
        ));
        out.push(format!(
            "\\node[num,text={}] at ({:.3},{y:.3}) {{{n}}};",
            if level > 52.0 { "white" } else { "ink" },
            at + 0.31
        ));
        at += 0.66;
    }
    out.push(format!("\\node[legend] at ({:.3},{y:.3}) {{a darker cell holds more identifiers}};", at + 0.1));
    y -= 0.5;
    out.push(format!(
        "\\node[legend,text=muted] at (-4.3,{y:.3}) {{Each number counts identifiers of the catalog: code points, object identifiers, \
         algorithm names and algorithm numbers. An empty cell means that the catalog has none.}};"
    ));

    // Title.
    let protocols = rows.iter().map(|r| get(r, "protocol")).collect::<HashSet<_>>().len();
    let origins = rows.iter().map(|r| get(r, "origin")).collect::<HashSet<_>>().len();
    out.push(format!("\\node[title] at (-4.3,{:.3}) {{PQSee PQC catalog}};", top + 1.25));
    out.push(format!(
        "\\node[subtitle] at (-4.3,{:.3}) {{{} identifiers of {} algorithm families in {protocols} protocol fields, from {origins} origins}};",
        top + 0.62,
        rows.len(),
        families.len()
    ));

    let colors: String = STATUSES.iter().map(|(name, hex)| format!("\\definecolor{{{name}}}{{HTML}}{{{hex}}}\n")).collect();
    Ok(format!(
        "% Generated by `pqsee-tools catalog-figure` from pqc-identifiers.csv. Do not edit by hand.
\\documentclass[tikz,border=10pt]{{standalone}}
\\usepackage[T1]{{fontenc}}
\\usepackage{{helvet}}
\\renewcommand{{\\familydefault}}{{\\sfdefault}}
{colors}\\definecolor{{heat}}{{HTML}}{{1F4E79}}
\\definecolor{{ink}}{{HTML}}{{1B1F24}}
\\definecolor{{muted}}{{HTML}}{{5B6470}}
\\definecolor{{empty}}{{HTML}}{{F3F4F6}}
\\definecolor{{line}}{{HTML}}{{9AA3AE}}
\\begin{{document}}
\\begin{{tikzpicture}}[x=1cm,y=1cm,
  empty/.style={{fill=empty}},
  rule/.style={{draw=line,line width=0.4pt}},
  num/.style={{font=\\scriptsize,text=ink,inner sep=0pt}},
  head/.style={{font=\\footnotesize,text=ink,anchor=west,rotate=52,inner sep=1pt}},
  family/.style={{font=\\footnotesize,text=ink,anchor=east,inner sep=0pt}},
  group/.style={{font=\\footnotesize\\bfseries,text=ink,anchor=west,inner sep=0pt}},
  groupnote/.style={{font=\\scriptsize,text=muted,anchor=east,inner sep=0pt}},
  panel/.style={{font=\\small\\bfseries,text=ink,anchor=north west,inner sep=0pt}},
  note/.style={{font=\\scriptsize,text=muted,anchor=north west,inner sep=0pt}},
  legend/.style={{font=\\scriptsize,text=ink,anchor=west,inner sep=0pt}},
  title/.style={{font=\\LARGE\\bfseries,text=ink,anchor=west,inner sep=0pt}},
  subtitle/.style={{font=\\normalsize,text=muted,anchor=west,inner sep=0pt}}]
{}
\\end{{tikzpicture}}
\\end{{document}}
",
        out.join("\n")
    ))
}

/// A tool on PATH, or in the usual TeX and Homebrew folders.
fn tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain([PathBuf::from("/Library/TeX/texbin"), PathBuf::from("/opt/homebrew/bin")])
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// Writes pqc-catalog.tex and, unless `tex_only`, the PDF (pdflatex) and the
/// PNG (ImageMagick). Returns the files it wrote.
pub fn write_figure(root: &Path, tex_only: bool) -> Result<Vec<PathBuf>, String> {
    let rows = csv_records(&read(root, CATALOG)?);
    let target = root.join(format!("{FIGURE}.tex"));
    std::fs::write(&target, figure(&rows)?).map_err(|error| format!("{}: {error}", target.display()))?;
    let mut written = vec![target.clone()];
    if tex_only {
        return Ok(written);
    }
    let pdflatex = tool("pdflatex").ok_or("pdflatex not found; install TeX Live or pass --tex-only")?;
    let work = std::env::temp_dir().join(format!("pqsee-figure-{}", std::process::id()));
    std::fs::create_dir_all(&work).map_err(|error| format!("{}: {error}", work.display()))?;
    let run = Command::new(&pdflatex)
        .args(["-interaction=nonstopmode", "-halt-on-error", "-output-directory"])
        .arg(&work)
        .arg(&target)
        .output()
        .map_err(|error| format!("{}: {error}", pdflatex.display()))?;
    if !run.status.success() {
        let log = String::from_utf8_lossy(&run.stdout);
        let tail: String = log.chars().rev().take(3000).collect::<Vec<_>>().into_iter().rev().collect();
        return Err(format!("pdflatex failed:\n{tail}"));
    }
    let pdf = root.join(PDF_DIR).join(format!("{FIGURE}.pdf"));
    std::fs::copy(work.join(format!("{FIGURE}.pdf")), &pdf).map_err(|error| format!("{}: {error}", pdf.display()))?;
    let _ = std::fs::remove_dir_all(&work);
    written.push(pdf.clone());
    let Some(magick) = tool("magick") else {
        eprintln!("magick not found: {FIGURE}.png not written");
        return Ok(written);
    };
    let png = root.join(format!("{FIGURE}.png"));
    let status = Command::new(&magick)
        .args(["-density", "200"])
        .arg(&pdf)
        .args(["-background", "white", "-alpha", "remove", "-alpha", "off", "-strip"])
        .arg(&png)
        .status()
        .map_err(|error| format!("{}: {error}", magick.display()))?;
    if !status.success() {
        return Err(format!("magick failed with {status}"));
    }
    written.push(png);
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn every_catalog_value_has_a_place_in_the_figure() {
        let rows = csv_records(include_str!("../../pqsee-rs/data/pqc-identifiers.csv"));
        let tex = figure(&rows).expect("figure");
        assert!(tex.contains(&format!("{} identifiers of", rows.len())));
    }

    #[test]
    fn unplaced_values_fail() {
        let rows = csv_records(
            "protocol,value,name,aliases,family,kind,origin,status,endorsed_by,source\n\
             tls-group,0x1,X,,F,kem,Atlantis,draft,,https://x\n",
        );
        assert!(figure(&rows).unwrap_err().contains("Atlantis"));
    }

    #[test]
    fn rounding_and_escaping_match_the_figure() {
        assert_eq!((round_even(2.5), round_even(3.5), round_even(2.6), round_even(2.4)), (2, 4, 3, 2));
        assert_eq!(tex("a_b & 5% #1"), "a\\_b \\& 5\\% \\#1");
    }

    #[test]
    fn the_page_keeps_the_preface_and_is_current() {
        let current = std::fs::read_to_string(root().join("CATALOG.md")).expect("CATALOG.md");
        assert!(preface(&current).starts_with("The [**sovereign PQC** tables]"));
        assert!(write_page(&root(), true).expect("page"), "CATALOG.md is stale; run {PAGE_COMMAND}");
    }

    #[test]
    fn the_sovereign_map_has_the_catalog_counts() {
        let map = std::fs::read_to_string(root().join(SOVEREIGN_MAP)).expect("sovereign map");
        let rows = csv_records(include_str!("../../pqsee-rs/data/pqc-identifiers.csv"));
        for (origin, label) in [("Japan", "Japan"), ("Korea", "South Korea"), ("China", "China"), ("NIST", "United States (NIST)")] {
            let count = rows.iter().filter(|r| get(r, "origin") == origin && get(r, "kind") != "classical").count();
            assert!(map.contains(&format!(">{label}, {count} identifiers<")), "{SOVEREIGN_MAP}: {label} is not {count}");
        }
    }

    #[test]
    fn labels_match_the_status_and_explain_conflicts() {
        for row in csv_records(include_str!("../../pqsee-rs/data/pqc-identifiers.csv")) {
            let id = format!("{} {}", get(&row, "protocol"), get(&row, "value"));
            let known = get(&row, "label").split(';').all(|l| ["", "old", "unsure", "iana-pending"].contains(&l));
            assert!(known, "{id}: label {:?}", get(&row, "label"));
            assert_eq!(has_label(&row, "old"), get(&row, "status") == "obsolete", "{id}: old means obsolete");
            assert_eq!(has_label(&row, "unsure"), !get(&row, "note").is_empty(), "{id}: unsure needs a note");
            assert!(!has_label(&row, "iana-pending") || get(&row, "status") == "draft", "{id}: only a draft can be pending");
        }
    }

    #[test]
    fn each_sovereign_row_is_one_identifier() {
        for row in csv_records(include_str!("../../pqsee-rs/data/pqc-identifiers.csv")) {
            let value = get(&row, "value");
            let single = !value.contains('*') && !(value.starts_with("0x") && value.contains('-'));
            let sovereign = ["China", "Japan", "Korea", "Russia"].contains(&get(&row, "origin")) && get(&row, "kind") != "classical";
            assert!(single || !sovereign, "{value} covers several identifiers");
        }
    }

    #[test]
    fn mixed_ranges_are_labeled_mixed() {
        let rows = csv_records(include_str!("../../pqsee-rs/data/pqc-identifiers.csv"));
        let find = |proto: &str, val: &str| rows.iter().find(|r| get(r, "protocol") == proto && get(r, "value") == val).unwrap();
        assert_eq!(sig_type(&rows, find("tls-sigscheme", "0xFE15-0xFE1A")), "mixed");
        assert_eq!(sig_type(&rows, find("x509-oid", "1.3.9999.8.*")), "mixed");
        assert_eq!(kem_type(&rows, find("tls-group", "0xFE00-0xFE0F")), "mixed");
        assert_eq!(kem_type(&rows, find("tls-group", "0xFE23-0xFE2F")), "mixed");
        assert_eq!(sig_type(&rows, find("tls-sigscheme", "0xFE1B")), "pure");
        assert_eq!(sig_type(&rows, find("tls-sigscheme", "0xFE1C")), "hybrid");
    }

    #[test]
    fn tables_hide_the_zeek_column_and_escape_cells() {
        let out = table(&["A", "Zeek", "B"], [vec!["x|y".to_string(), "z".to_string(), "<w>".to_string()]]);
        assert_eq!(out, "| A | B |\n| --- | --- |\n| x|y | <w> |");
        assert_eq!(text("<w>|"), "&lt;w&gt;\\|");
    }
}
