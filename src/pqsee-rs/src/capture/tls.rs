//! Zeek's SSL analyzer and `base/protocols/ssl` scripts, for ssl.log and x509.log.
//!
//! Three layers, as in Zeek:
//! * The record layer (ssl-protocol.pac, ssl-dtls-protocol.pac): the first
//!   record must carry version 3.0–3.3 and a content type of 20–30. A record
//!   of type 23 counts as encrypted once the negotiated version is not
//!   SSLv2–TLS 1.2. A ChangeCipherSpec starts encryption only before TLS 1.3.
//!   The connection is established at the first ciphertext record once both
//!   sides are encrypted.
//! * The handshake grammar (tls-handshake-protocol.pac): hello messages,
//!   extensions, certificates and the server key exchange.
//! * The script layer (main.zeek, files.zeek, x509/main.zeek): the fields of
//!   the ssl.log record, its history string, resumption, logging when the
//!   connection is established or ends, and X.509 deduplication.
//!
//! Events are handled in the order Zeek queues them. An analyzer violation
//! logs the record as it stands and stops the analyzer, as Zeek's DPD does.
//!
//! With `Features::ssl_log_ext` the record also carries the fields of Zeek's
//! optional `policy/protocols/ssl/ssl-log-ext.zeek` (the client's offered
//! ciphers, groups, key shares and signature algorithms). Extended mode adds
//! `pqsee.*` fields Zeek does not log: the negotiated group's code point, the
//! TLS 1.2 ServerKeyExchange signature scheme, signature_algorithms_cert,
//! and the transport (TCP, STARTTLS or QUIC).
//!
//! `tests/standards_vectors.rs` checks it against the vectors for RFC 9846 and RFC 10024 in
//! note 000014 of crypto-notes (<https://github.com/anthropics/crypto-notes>).

use std::io;

use super::json::JsonLine;
use super::tcp::Analyzer;
use super::x509::{self, Certificate};
use super::zeek_names::{
    ALERTS, CIPHERS, DHE_CIPHERS, DH_ANON_CIPHERS, ECDHE_CIPHERS, ECDH_ANON_CIPHERS, GROUPS, VERSIONS, ZEEK8_UNNAMED,
};
use super::livestats::{Server, Source, Wire};
use super::{Ctx, Features, Kind, ZeekVersion};
use crate::extended::Named;

const SSLV2: u16 = 0x0002;
const SSLV3: u16 = 0x0300;
const TLSV10: u16 = 0x0301;
const TLSV11: u16 = 0x0302;
const TLSV12: u16 = 0x0303;
const TLSV13: u16 = 0x0304;
const DTLSV10: u16 = 0xFEFF;
const DTLSV12: u16 = 0xFEFD;
const DTLSV13: u16 = 0xFEFC;
const NO_CHOSEN_CIPHER: u32 = 0xFF_FFFF;
const MAX_HISTORY: usize = 100;
const MAX_ALERTS_PER_RECORD: usize = 10;
const MAX_CERTIFICATES: u64 = 100;
/// DPD::ignore_violations_after.
const IGNORE_VIOLATIONS_AFTER: u64 = 10 * 1024;
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11,
    0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// A binpac parse error: Zeek reports an analyzer violation.
#[derive(Debug)]
struct Malformed;
type Parse<T> = Result<T, Malformed>;

struct Cursor<'a> {
    data: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Cursor { data }
    }
    fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
    fn len(&self) -> usize {
        self.data.len()
    }
    fn take(&mut self, n: usize) -> Parse<&'a [u8]> {
        if n > self.data.len() {
            return Err(Malformed);
        }
        let (head, tail) = self.data.split_at(n);
        self.data = tail;
        Ok(head)
    }
    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.data)
    }
    fn u8(&mut self) -> Parse<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Parse<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u24(&mut self) -> Parse<u32> {
        let b = self.take(3)?;
        Ok(u32::from_be_bytes([0, b[0], b[1], b[2]]))
    }
    fn u32(&mut self) -> Parse<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    /// A `uint16[] &until($element == 0 || $element != 0)`: one value if present.
    fn optional_u16(&mut self) -> Parse<Option<u16>> {
        if self.is_empty() { Ok(None) } else { self.u16().map(Some) }
    }
}

/// The name of a TLS group in the log of the native mode.
pub(crate) fn group_name(code: u32) -> String {
    zeek_name(ZeekVersion::Native, "GROUPS", code)
}

/// The name Zeek logs for a code, with each table's `&default`.
fn zeek_name(zeek: ZeekVersion, table: &'static str, code: u32) -> String {
    let rows: &[(u32, &str)] = match table {
        "VERSIONS" => &VERSIONS,
        "CIPHERS" => &CIPHERS,
        "GROUPS" => &GROUPS,
        _ => &ALERTS,
    };
    let unnamed = zeek == ZeekVersion::V8 && ZEEK8_UNNAMED.iter().any(|(t, c)| *t == table && *c == code);
    if !unnamed {
        if let Ok(i) = rows.binary_search_by_key(&code, |(k, _)| *k) {
            return rows[i].1.to_string();
        }
    }
    if table == "VERSIONS" && code / 0xFF == 0x7F {
        return format!("TLSv13-draft{}", code % 0x7F);
    }
    format!("unknown-{code}")
}

fn version_ok(version: u16) -> bool {
    version >> 8 == 0x7F
        || matches!(version, SSLV2 | SSLV3 | TLSV10 | TLSV11 | TLSV12 | TLSV13 | DTLSV10 | DTLSV12 | DTLSV13)
}

fn u16_list(bytes: &[u8]) -> Vec<u16> {
    bytes.chunks_exact(2).map(|p| u16::from_be_bytes([p[0], p[1]])).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The fields `policy/protocols/ssl/ssl-log-ext.zeek` adds to SSL::Info.
#[derive(Default)]
struct LogExt {
    server_version: Option<u16>,
    client_version: Option<u16>,
    client_ciphers: Option<Vec<u32>>,
    ssl_client_exts: Option<Vec<u16>>,
    ssl_server_exts: Option<Vec<u16>>,
    ticket_lifetime_hint: Option<u32>,
    dh_param_size: Option<usize>,
    point_formats: Option<Vec<u8>>,
    client_curves: Option<Vec<u16>>,
    orig_alpn: Option<Vec<Vec<u8>>>,
    client_supported_versions: Option<Vec<u16>>,
    server_supported_version: Option<u16>,
    psk_key_exchange_modes: Option<Vec<u8>>,
    client_key_share_groups: Option<Vec<u16>>,
    server_key_share_group: Option<u16>,
    client_comp_methods: Option<Vec<u8>>,
    sigalgs: Option<Vec<u8>>,
    hashalgs: Option<Vec<u8>>,
    ech_kdf_id: Option<u16>,
    ech_aead_id: Option<u16>,
}

impl LogExt {
    /// Writes the fields in declaration order; Zeek 9 logs at most `limit`
    /// elements of a container.
    fn write(&self, line: &mut JsonLine, limit: usize) {
        fn cap<T>(items: &[T], limit: usize) -> &[T] {
            &items[..items.len().min(limit)]
        }
        let int = |line: &mut JsonLine, key: &str, value: Option<u64>| {
            if let Some(v) = value {
                line.int(key, i128::from(v));
            }
        };
        int(line, "server_version", self.server_version.map(u64::from));
        int(line, "client_version", self.client_version.map(u64::from));
        if let Some(v) = &self.client_ciphers {
            line.counts("client_ciphers", cap(v, limit));
        }
        if let Some(v) = &self.ssl_client_exts {
            line.counts("ssl_client_exts", cap(v, limit));
        }
        if let Some(v) = &self.ssl_server_exts {
            line.counts("ssl_server_exts", cap(v, limit));
        }
        int(line, "ticket_lifetime_hint", self.ticket_lifetime_hint.map(u64::from));
        int(line, "dh_param_size", self.dh_param_size.map(|v| v as u64));
        if let Some(v) = &self.point_formats {
            line.counts("point_formats", cap(v, limit));
        }
        if let Some(v) = &self.client_curves {
            line.counts("client_curves", cap(v, limit));
        }
        if let Some(v) = &self.orig_alpn {
            line.list("orig_alpn", cap(v, limit));
        }
        if let Some(v) = &self.client_supported_versions {
            line.counts("client_supported_versions", cap(v, limit));
        }
        int(line, "server_supported_version", self.server_supported_version.map(u64::from));
        if let Some(v) = &self.psk_key_exchange_modes {
            line.counts("psk_key_exchange_modes", cap(v, limit));
        }
        if let Some(v) = &self.client_key_share_groups {
            line.counts("client_key_share_groups", cap(v, limit));
        }
        int(line, "server_key_share_group", self.server_key_share_group.map(u64::from));
        if let Some(v) = &self.client_comp_methods {
            line.counts("client_comp_methods", cap(v, limit));
        }
        if let Some(v) = &self.sigalgs {
            line.counts("sigalgs", cap(v, limit));
        }
        if let Some(v) = &self.hashalgs {
            line.counts("hashalgs", cap(v, limit));
        }
        int(line, "ech_kdf_id", self.ech_kdf_id.map(u64::from));
        int(line, "ech_aead_id", self.ech_aead_id.map(u64::from));
    }
}

/// pqsee's extended-mode fields.
#[derive(Default)]
struct Extra {
    /// The negotiated group: the TLS 1.3 server key share or the TLS 1.2
    /// ServerKeyExchange named curve.
    group: Option<u16>,
    /// The signature scheme of a TLS 1.2 ServerKeyExchange.
    server_signature: Option<u16>,
    client_signature_algorithms_cert: Option<Vec<u16>>,
    /// The schemes a client accepts in a delegated credential (RFC 9345).
    client_delegated_credential_algorithms: Option<Vec<u16>>,
    /// The schemes a TLS 1.2 server accepts for the client's certificate.
    certificate_request_signature_algorithms: Option<Vec<u16>>,
    /// The scheme of a TLS 1.2 client CertificateVerify.
    client_signature: Option<u16>,
    /// The signature algorithm of a stapled OCSP response.
    ocsp_sig_alg_oid: Option<String>,
    /// Key share sizes in bytes, in the order of `client_key_share_groups`.
    /// A size tells a post-quantum group from a classical one even when no
    /// catalog knows the code point.
    client_key_share_bytes: Option<Vec<u16>>,
    server_key_share_bytes: Option<u16>,
    /// Signature sizes of the TLS 1.2 ServerKeyExchange and client CertificateVerify.
    server_signature_bytes: Option<u16>,
    client_signature_bytes: Option<u16>,
}

/// A certificate in the connection's chain: Zeek's `fa_file` with its x509 info.
struct ChainEntry {
    certificate: Option<Certificate>,
}

/// SSL::Info, the ssl.log record and the script state around it.
#[derive(Default)]
struct Info {
    ts: f64,
    version_num: Option<u16>,
    version: Option<String>,
    cipher: Option<String>,
    curve: Option<String>,
    server_name: Option<Vec<u8>>,
    resumed: bool,
    last_alert: Option<String>,
    next_protocol: Option<Vec<u8>>,
    established: bool,
    history: String,
    cert_chain: Option<(Vec<ChainEntry>, Vec<ChainEntry>)>,
    cert_chain_fps: Option<Vec<String>>,
    client_cert_chain_fps: Option<Vec<String>>,
    sni_matches_cert: Option<bool>,
    session_id: Option<String>,
    client_ticket_empty_session_seen: bool,
    client_key_exchange_seen: bool,
    client_psk_seen: bool,
    hrr_seen: bool,
    logged: bool,
    ext: LogExt,
    extra: Extra,
}

pub(crate) struct Tls {
    zeek: ZeekVersion,
    features: Features,
    /// How the handshake was carried, for extended mode: "tcp" or "quic".
    transport: &'static str,
    /// The plaintext protocol that upgraded to TLS, for extended mode.
    starttls: Option<&'static str>,
    quic_version: Option<u32>,
    /// Analyzer violation or SetSkip: no more data.
    stopped: bool,
    buffers: [Vec<u8>; 2],
    record_layer_version: u16,
    encrypted: [bool; 2],
    established: bool,
    v2_server_hello_seen: bool,
    // The handshake interpreter.
    handshake: [Vec<u8>; 2],
    chosen_version: u16,
    chosen_cipher: u32,
    flipped: bool,
    /// The first group of the ClientHello's key shares and the header of its entry, for the live view.
    offered_share: Option<(u16, Vec<u8>)>,
    record_version: u16,
    certificates_seen: u64,
    confirmed: bool,
    info: Option<Info>,
}

impl Tls {
    pub fn new(zeek: ZeekVersion, features: Features) -> Self {
        Tls {
            zeek,
            features,
            transport: "tcp",
            starttls: None,
            quic_version: None,
            stopped: false,
            buffers: [Vec::new(), Vec::new()],
            record_layer_version: 0,
            encrypted: [false; 2],
            established: false,
            v2_server_hello_seen: false,
            handshake: [Vec::new(), Vec::new()],
            chosen_version: 0,
            chosen_cipher: NO_CHOSEN_CIPHER,
            flipped: false,
            offered_share: None,
            record_version: 0,
            certificates_seen: 0,
            confirmed: false,
            info: None,
        }
    }

    /// The SSL analyzer Zeek's QUIC analyzer attaches; it receives the
    /// first handshake message of each direction as one TLS record.
    pub fn quic(zeek: ZeekVersion, features: Features) -> Self {
        Tls { transport: "quic", ..Tls::new(zeek, features) }
    }

    /// Extended mode: the SSL analyzer for a connection that upgraded to TLS
    /// after a plaintext exchange in `protocol`.
    pub fn starttls(zeek: ZeekVersion, features: Features, protocol: &'static str) -> Self {
        Tls { starttls: Some(protocol), ..Tls::new(zeek, features) }
    }

    /// Extended mode logs the QUIC version of the long-header packets.
    pub fn set_quic_version(&mut self, version: u32) {
        self.quic_version.get_or_insert(version);
    }

    /// A new analyzer instance, as after a QUIC Retry closes the old one;
    /// the connection's ssl.log record carries over.
    pub fn restart(&mut self) {
        let info = self.info.take();
        let (transport, starttls, quic_version) = (self.transport, self.starttls, self.quic_version);
        *self = Tls { transport, starttls, quic_version, info, ..Tls::new(self.zeek, self.features) };
    }

    // ----- Script layer (main.zeek, files.zeek) -----

    fn set_session(&mut self, ctx: &Ctx) -> &mut Info {
        self.info.get_or_insert_with(|| Info { ts: ctx.now, ..Info::default() })
    }

    fn add_to_history(&mut self, ctx: &Ctx, is_client: bool, letter: char) {
        let info = self.set_session(ctx);
        if info.history.len() >= MAX_HISTORY {
            return;
        }
        info.history.push(if is_client { letter.to_ascii_uppercase() } else { letter });
    }

    /// The server of the connection for the live view: the name the
    /// ClientHello asked for, else the address, and the port.
    fn server<'a>(&'a self, ctx: &'a Ctx) -> Option<Server<'a>> {
        let info = self.info.as_ref()?;
        Some(Server {
            uid: &ctx.conn.uid,
            name: info.server_name.as_deref(),
            address: ctx.conn.resp_h,
            port: ctx.conn.resp_p,
            time: ctx.now,
        })
    }

    /// hook ssl_finishing (files.zeek).
    fn finishing(&mut self) {
        let Some(info) = self.info.as_mut() else { return };
        if let Some((server, client)) = &info.cert_chain {
            let fps = |chain: &[ChainEntry]| -> Vec<String> {
                chain.iter().filter_map(|e| e.certificate.as_ref().map(|c| c.fingerprint.clone())).collect()
            };
            info.cert_chain_fps.get_or_insert_with(Vec::new).extend(fps(server));
            info.client_cert_chain_fps.get_or_insert_with(Vec::new).extend(fps(client));
            if let Some(first) = server.first().and_then(|e| e.certificate.as_ref()) {
                if let Some(name) = &info.server_name {
                    info.sni_matches_cert = Some(first.matches_hostname(name));
                }
            }
        }
    }

    fn log(&mut self, ctx: &mut Ctx) -> io::Result<()> {
        let Some(info) = self.info.as_mut() else { return Ok(()) };
        if info.logged {
            return Ok(());
        }
        info.logged = true;
        let mut line = JsonLine::new();
        ctx.conn.header(&mut line, info.ts);
        if let Some(v) = &info.version {
            line.str("version", v);
        }
        if let Some(v) = &info.cipher {
            line.str("cipher", v);
        }
        if let Some(v) = &info.curve {
            line.str("curve", v);
        }
        if let Some(v) = &info.server_name {
            line.bytes("server_name", v);
        }
        line.bool("resumed", info.resumed);
        if let Some(v) = &info.last_alert {
            line.str("last_alert", v);
        }
        if let Some(v) = &info.next_protocol {
            line.bytes("next_protocol", v);
        }
        line.bool("established", info.established);
        line.str("ssl_history", &info.history);
        let cap = |fps: &[String]| -> Vec<String> {
            // Log::default_max_field_container_elements in Zeek 9.
            fps.iter().take(if self.zeek != ZeekVersion::V8 { 100 } else { usize::MAX }).cloned().collect()
        };
        if let Some(v) = &info.cert_chain_fps {
            line.list("cert_chain_fps", &cap(v));
        }
        if let Some(v) = &info.client_cert_chain_fps {
            line.list("client_cert_chain_fps", &cap(v));
        }
        if let Some(v) = info.sni_matches_cert {
            line.bool("sni_matches_cert", v);
        }
        if self.features.ssl_log_ext || self.features.extended {
            info.ext.write(&mut line, if self.zeek != ZeekVersion::V8 { 100 } else { usize::MAX });
        }
        if self.features.extended {
            line.str("pqsee.transport", self.transport);
            if let Some(v) = self.starttls {
                line.str("pqsee.starttls", v);
            }
            if let Some(v) = self.quic_version {
                line.int("pqsee.quic_version", i128::from(v));
            }
            if let Some(v) = info.extra.group {
                line.int("pqsee.group", i128::from(v));
            }
            if let Some(v) = info.extra.server_signature {
                line.int("pqsee.server_signature", i128::from(v));
            }
            if let Some(v) = &info.extra.client_signature_algorithms_cert {
                line.counts("pqsee.client_signature_algorithms_cert", v);
            }
            if let Some(v) = &info.extra.client_delegated_credential_algorithms {
                line.counts("pqsee.client_delegated_credential_algorithms", v);
            }
            if let Some(v) = &info.extra.certificate_request_signature_algorithms {
                line.counts("pqsee.certificate_request_signature_algorithms", v);
            }
            if let Some(v) = info.extra.client_signature {
                line.int("pqsee.client_signature", i128::from(v));
            }
            if let Some(v) = &info.extra.ocsp_sig_alg_oid {
                line.str("pqsee.ocsp_sig_alg_oid", v);
            }
            if let Some(v) = &info.extra.client_key_share_bytes {
                line.counts("pqsee.client_key_share_bytes", v);
            }
            if let Some(v) = info.extra.server_key_share_bytes {
                line.int("pqsee.server_key_share_bytes", i128::from(v));
            }
            if let Some(v) = info.extra.server_signature_bytes {
                line.int("pqsee.server_signature_bytes", i128::from(v));
            }
            if let Some(v) = info.extra.client_signature_bytes {
                line.int("pqsee.client_signature_bytes", i128::from(v));
            }
        }
        // The record no longer needs the parsed chain.
        info.cert_chain = info.cert_chain.take().map(|(s, c)| {
            let strip = |chain: Vec<ChainEntry>| chain.into_iter().map(|_| ChainEntry { certificate: None }).collect();
            (strip(s), strip(c))
        });
        if self.transport == "quic" && !self.features.extended && ctx.sink.live_view() {
            ctx.sink.write_plain_quic(ctx.now, line)
        } else {
            ctx.sink.write(Kind::Ssl, ctx.now, &line)
        }
    }

    /// analyzer_violation_info: log the record as it stands; DPD then
    /// disables the analyzer unless the connection is already large.
    fn violation(&mut self, ctx: &mut Ctx, skip: bool) -> io::Result<()> {
        if self.info.as_ref().is_some_and(|i| !i.logged) {
            self.finishing();
            self.log(ctx)?;
        }
        if skip || ctx.size <= IGNORE_VIOLATIONS_AFTER {
            self.stopped = true;
        }
        Ok(())
    }

    fn established_event(&mut self, ctx: &mut Ctx) -> io::Result<()> {
        self.set_session(ctx);
        self.finishing();
        self.set_session(ctx).established = true;
        self.log(ctx)?;
        // disable_analyzer_after_detection
        self.stopped = true;
        Ok(())
    }

    fn confirmation(&mut self, ctx: &Ctx) {
        if !self.confirmed {
            self.confirmed = true;
            self.set_session(ctx);
        }
    }

    fn client_hello_event(&mut self, ctx: &Ctx, record_version: u16, session_id: &[u8]) {
        let info = self.set_session(ctx);
        if !session_id.is_empty() && !(session_id.len() == 32 && session_id.iter().all(|b| *b == 0)) {
            info.session_id = Some(hex(session_id));
            info.client_ticket_empty_session_seen = false;
        }
        if record_version == 0 {
            self.add_to_history(ctx, true, 'c');
        }
    }

    fn server_hello_event(&mut self, ctx: &Ctx, version: u16, random: &[u8], session_id: &[u8], cipher: u32) {
        let zeek = self.zeek;
        let log_ext = self.log_ext();
        let info = self.set_session(ctx);
        if log_ext {
            info.ext.server_version = Some(version);
        }
        if info.version_num.is_none() {
            info.version_num = Some(version);
            info.version = Some(zeek_name(zeek, "VERSIONS", u32::from(version)));
        }
        info.cipher = Some(zeek_name(zeek, "CIPHERS", cipher));
        if random == HRR_RANDOM {
            info.hrr_seen = true;
        }
        let num = info.version_num.unwrap_or(0);
        if info.session_id.as_deref() == Some(hex(session_id).as_str()) && num / 0xFF != 0x7F && num != TLSV13 {
            info.resumed = true;
        }
        if version == SSLV2 {
            self.add_to_history(ctx, false, 's');
        }
    }

    fn handshake_message_event(&mut self, ctx: &Ctx, is_client: bool, msg_type: u8) {
        let info = self.set_session(ctx);
        if is_client && msg_type == 16 {
            info.client_key_exchange_seen = true;
        }
        let letter = match msg_type {
            0 => 'h',
            1 => 'c',
            2 => {
                if info.hrr_seen {
                    info.hrr_seen = false;
                    'j'
                } else {
                    's'
                }
            }
            3 => 'v',
            4 => 't',
            5 => 'e',
            6 => 'j',
            8 => 'o',
            11 => 'x',
            12 => 'k',
            13 => 'r',
            14 => 'n',
            15 => 'y',
            16 => 'g',
            20 => 'f',
            21 => 'w',
            22 => 'u',
            23 => 'a',
            24 => 'p',
            254 => 'm',
            _ => 'z',
        };
        self.add_to_history(ctx, is_client, letter);
    }

    fn extension_event(&mut self, ctx: &Ctx, is_client: bool, code: u16, value: &[u8]) {
        let log_ext = self.log_ext();
        let info = self.set_session(ctx);
        if log_ext {
            let list = if is_client { &mut info.ext.ssl_client_exts } else { &mut info.ext.ssl_server_exts };
            list.get_or_insert_with(Vec::new).push(code);
        }
        if is_client && code == 35 && !value.is_empty() {
            info.client_ticket_empty_session_seen = true;
        } else if is_client && code == 41 {
            info.client_psk_seen = true;
        } else if !is_client && code == 41 && info.client_psk_seen {
            info.resumed = true;
        }
    }

    fn log_ext(&self) -> bool {
        self.features.ssl_log_ext || self.features.extended
    }

    /// Sets an ssl-log-ext field when those fields are logged.
    fn ext(&mut self, ctx: &Ctx) -> Option<&mut LogExt> {
        if self.log_ext() {
            Some(&mut self.set_session(ctx).ext)
        } else {
            None
        }
    }

    /// Sets a pqsee field in extended mode.
    fn extra(&mut self, ctx: &Ctx) -> Option<&mut Extra> {
        if self.features.extended {
            Some(&mut self.set_session(ctx).extra)
        } else {
            None
        }
    }

    fn flipped_event(&mut self, ctx: &Ctx) {
        let info = self.set_session(ctx);
        if info.history.len() < MAX_HISTORY {
            info.history.push('^');
        }
    }

    fn ccs_event(&mut self, ctx: &Ctx, is_client: bool) {
        self.add_to_history(ctx, is_client, 'i');
        let info = self.set_session(ctx);
        if is_client && info.client_ticket_empty_session_seen && !info.client_key_exchange_seen {
            info.resumed = true;
        }
    }

    fn alert_event(&mut self, ctx: &Ctx, is_client: bool, description: u32) {
        self.add_to_history(ctx, is_client, 'l');
        let zeek = self.zeek;
        self.set_session(ctx).last_alert = Some(zeek_name(zeek, "ALERTS", description));
    }

    /// file_sniff, x509_certificate and file_state_remove for one certificate.
    fn certificate_file(&mut self, ctx: &mut Ctx, is_client: bool, host_cert: bool, der: &[u8]) -> io::Result<()> {
        let certificate = x509::parse(der, self.zeek, self.features.extended);
        if let Some(cert) = &certificate {
            if ctx.sink.first_sighting(&cert.fingerprint, host_cert, is_client, ctx.now) {
                let mut line = JsonLine::new();
                line.time("ts", ctx.now);
                line.extend(&cert.fields);
                line.bool("host_cert", host_cert);
                line.bool("client_cert", is_client);
                ctx.sink.write(Kind::X509, ctx.now, &line)?;
                let name = if cert.signature_name.is_empty() { cert.signature_oid.as_str() } else { cert.signature_name };
                ctx.sink.wire(Wire {
                    source: Source::CertSignature,
                    client: is_client,
                    algorithm: Named::Oid(&cert.signature_oid),
                    name,
                    bytes: &cert.signature_algorithm,
                });
            }
        }
        if let Some(info) = self.info.as_mut() {
            let (server, client) = info.cert_chain.get_or_insert_with(Default::default);
            info.cert_chain_fps.get_or_insert_with(Vec::new);
            info.client_cert_chain_fps.get_or_insert_with(Vec::new);
            let entry = ChainEntry { certificate: if info.logged { None } else { certificate } };
            if is_client { client.push(entry) } else { server.push(entry) }
        }
        Ok(())
    }

    // ----- Record layer -----

    fn negotiated_tls13(&self) -> bool {
        self.chosen_version == TLSV13 || self.chosen_version / 0xFF == 0x7F
    }

    /// determine_ssl_record_layer; `None` on a violation.
    fn record_layer(&mut self, ctx: &mut Ctx, head: &[u8], is_orig: bool) -> io::Result<Option<u16>> {
        let version = u16::from_be_bytes([head[1], head[2]]);
        let tls = |v: u16| matches!(v, SSLV3 | TLSV10 | TLSV11 | TLSV12);
        if self.record_layer_version != 0 && self.record_layer_version != SSLV2 && !tls(version) {
            self.violation(ctx, true)?;
            return Ok(None);
        }
        if self.record_layer_version != 0 {
            return Ok(Some(self.record_layer_version));
        }
        if head[0] & 0x80 != 0 {
            if head[2] == 0x01 && is_orig {
                let client = u16::from_be_bytes([head[3], head[4]]);
                if client == SSLV2 || tls(client) {
                    return Ok(Some(SSLV2));
                }
            } else if head[2] == 0x04 && head[4] < 2 && !is_orig {
                self.record_layer_version = SSLV2;
                return Ok(Some(SSLV2));
            }
            self.violation(ctx, true)?;
            return Ok(None);
        }
        if !tls(version) || !(20..=30).contains(&head[0]) {
            self.violation(ctx, true)?;
            return Ok(None);
        }
        self.record_layer_version = version;
        Ok(Some(version))
    }

    fn start_encryption(&mut self, is_orig: bool) {
        self.encrypted[usize::from(is_orig)] = true;
    }

    fn plaintext_event(&mut self, ctx: &Ctx) {
        self.set_session(ctx);
    }

    fn records(&mut self, ctx: &mut Ctx, is_orig: bool) -> io::Result<()> {
        let side = usize::from(is_orig);
        let mut at = 0;
        while !self.stopped {
            let available = self.buffers[side].len() - at;
            if available < 5 {
                break;
            }
            let head: [u8; 5] = self.buffers[side][at..at + 5].try_into().expect("header");
            let Some(layer) = self.record_layer(ctx, &head, is_orig)? else { break };
            let (content_type, length) = if layer == SSLV2 {
                let length = ((usize::from(head[0] & 0x7f) << 8) | usize::from(head[1])) as i64 - 3;
                if length < 0 {
                    self.violation(ctx, true)?;
                    break;
                }
                (u16::from(head[2]) + 300, length as usize)
            } else {
                (u16::from(head[0]), super::record::body_length(&head).expect("5-byte head"))
            };
            if available < 5 + length {
                break;
            }
            let body = self.buffers[side][at + 5..at + 5 + length].to_vec();
            at += 5 + length;
            let raw_version = if layer == SSLV2 { 0 } else { u16::from_be_bytes([head[1], head[2]]) };
            self.record(ctx, is_orig, &head, content_type, raw_version, &body)?;
        }
        if self.stopped {
            self.buffers[side] = Vec::new();
        } else {
            self.buffers[side].drain(..at);
        }
        Ok(())
    }

    /// One SSLRecord: `RecordText[] &length=length`.
    fn record(&mut self, ctx: &mut Ctx, is_orig: bool, head: &[u8; 5], content_type: u16, raw_version: u16, body: &[u8]) -> io::Result<()> {
        // An SSLv2 error is all header, so its body is empty. Zeek reads no event from it.
        if content_type == 300 && body.is_empty() && !self.zeek.is_compat() && !self.encrypted[usize::from(is_orig)] {
            self.alert_event(ctx, is_orig ^ self.flipped, u32::from(u16::from_be_bytes([head[3], head[4]])));
        }
        let mut rest = body;
        while !rest.is_empty() && !self.stopped {
            // determine_state
            let side = usize::from(is_orig);
            if !self.encrypted[side] && content_type == 23 && !matches!(self.chosen_version, SSLV2 | SSLV3 | TLSV10 | TLSV11 | TLSV12) {
                self.start_encryption(is_orig);
            }
            if self.encrypted[side] {
                rest = &[];
                if self.encrypted == [true, true] && !self.established {
                    self.established = true;
                    self.established_event(ctx)?;
                }
                continue;
            }
            let is_client = is_orig ^ self.flipped;
            match content_type {
                20 => {
                    rest = &rest[1..];
                    if !self.negotiated_tls13() {
                        self.start_encryption(is_orig);
                    }
                    self.ccs_event(ctx, is_client);
                }
                21 => {
                    let mut length = rest.len();
                    let max = if self.negotiated_tls13() { 2 } else { MAX_ALERTS_PER_RECORD * 2 };
                    length = length.min(max);
                    for pair in rest[..length - length % 2].chunks(2) {
                        self.alert_event(ctx, is_client, u32::from(pair[1]));
                    }
                    rest = &[];
                    if length % 2 == 1 {
                        self.violation(ctx, false)?;
                        self.stopped = true;
                        return Ok(());
                    }
                }
                22 => {
                    let data = rest;
                    rest = &[];
                    self.record_version = raw_version;
                    self.handshake_data(ctx, is_orig, data)?;
                }
                23 => rest = &[],
                24 => {
                    if rest.len() < 3 {
                        self.violation(ctx, false)?;
                        self.stopped = true;
                        return Ok(());
                    }
                    rest = &[];
                    self.add_to_history(ctx, is_client, 'b');
                }
                300 => {
                    rest = &[];
                    let code = u32::from(u16::from_be_bytes([head[3], head[4]]));
                    self.alert_event(ctx, is_client, code);
                }
                301 => {
                    let data = rest;
                    rest = &[];
                    if self.v2_client_hello(ctx, head, data).is_err() {
                        self.violation(ctx, false)?;
                        self.stopped = true;
                        return Ok(());
                    }
                }
                302 => {
                    rest = &[];
                    self.start_encryption(true);
                    self.start_encryption(false);
                    self.established_event(ctx)?;
                }
                304 => {
                    let data = rest;
                    rest = &[];
                    if self.v2_server_hello(ctx, is_orig, data).is_err() {
                        self.violation(ctx, false)?;
                        self.stopped = true;
                        return Ok(());
                    }
                }
                _ => {
                    rest = &[];
                    // proc_unknown_record
                    self.violation(ctx, false)?;
                }
            }
            // proc_plaintext_record
            self.plaintext_event(ctx);
        }
        Ok(())
    }

    fn v2_client_hello(&mut self, ctx: &mut Ctx, head: &[u8; 5], data: &[u8]) -> Parse<()> {
        let mut c = Cursor::new(data);
        let (cipher_len, session_len, challenge_len) = (c.u16()?, c.u16()?, c.u16()?);
        let ciphers = c.take(usize::from(cipher_len) / 3 * 3)?;
        let session_id = c.take(usize::from(session_len))?;
        c.take(usize::from(challenge_len))?;
        let version = u16::from_be_bytes([head[3], head[4]]);
        if version_ok(version) {
            self.confirmation(ctx);
        } else {
            let _ = self.violation(ctx, true);
        }
        self.client_hello_event(ctx, 0, session_id);
        if let Some(ext) = self.ext(ctx) {
            ext.client_version = Some(version);
            ext.client_ciphers = Some(ciphers.chunks_exact(3).map(|c| u32::from_be_bytes([0, c[0], c[1], c[2]])).collect());
            ext.client_comp_methods = Some(Vec::new());
        }
        Ok(())
    }

    fn v2_server_hello(&mut self, ctx: &mut Ctx, is_orig: bool, data: &[u8]) -> Parse<()> {
        let mut c = Cursor::new(data);
        let version = c.u16()?;
        let (cert_len, ciphers_len, conn_id_len) = (c.u16()?, c.u16()?, c.u16()?);
        let cert = c.take(usize::from(cert_len))?;
        let ciphers = c.take(usize::from(ciphers_len) / 3 * 3)?;
        let conn_id = c.take(usize::from(conn_id_len))?;
        if version != SSLV2 || self.v2_server_hello_seen {
            let _ = self.violation(ctx, true);
            return Ok(());
        }
        self.v2_server_hello_seen = true;
        let first = ciphers.get(..3).map_or(0, |c| u32::from_be_bytes([0, c[0], c[1], c[2]]));
        self.server_hello_event(ctx, version, conn_id, &[], first);
        if !cert.is_empty() {
            let is_client = is_orig ^ self.flipped;
            let _ = self.certificate_file(ctx, is_client, true, cert);
        }
        Ok(())
    }

    // ----- Handshake interpreter -----

    fn handshake_data(&mut self, ctx: &mut Ctx, is_orig: bool, data: &[u8]) -> io::Result<()> {
        let side = usize::from(is_orig);
        self.handshake[side].extend_from_slice(data);
        // Verified drain point: the whole messages this call will process.
        let whole = super::handshake::consumed(&self.handshake[side]);
        let mut at = 0;
        loop {
            let buffer = &self.handshake[side][at..];
            let Some((msg_type, end)) = super::handshake::first_message(buffer) else {
                break;
            };
            let body = buffer[4..end].to_vec();
            at += end;
            match self.handshake_message(ctx, is_orig, msg_type, &body) {
                Ok(()) => {}
                Err(HandshakeError::Io(e)) => return Err(e),
                Err(HandshakeError::Malformed) => {
                    self.violation(ctx, false)?;
                    self.stopped = true;
                    self.handshake = [Vec::new(), Vec::new()];
                    return Ok(());
                }
            }
            // proc_handshake
            let is_client = is_orig ^ self.flipped;
            self.handshake_message_event(ctx, is_client, msg_type);
            if self.stopped {
                break;
            }
        }
        if self.stopped {
            self.handshake[side] = Vec::new();
        } else {
            self.handshake[side].drain(..whole);
        }
        Ok(())
    }

    fn check_flipped(&mut self, ctx: &Ctx, desired: bool, is_orig: bool) {
        if self.flipped == (desired == is_orig) {
            self.flipped = !self.flipped;
            self.flipped_event(ctx);
        }
    }

    fn set_version(&mut self, version: u16) {
        if self.chosen_version == 0 {
            self.chosen_version = version;
        }
    }

    fn handshake_message(&mut self, ctx: &mut Ctx, is_orig: bool, msg_type: u8, body: &[u8]) -> Result<(), HandshakeError> {
        let mut c = Cursor::new(body);
        match msg_type {
            0 => self.check_flipped(ctx, false, is_orig),
            1 => self.client_hello(ctx, is_orig, &mut c)?,
            2 => self.server_hello(ctx, is_orig, &mut c)?,
            3 => {
                c.u16()?;
                let n = c.u8()?;
                c.take(usize::from(n))?;
            }
            4 => {
                let hint = c.u32()?;
                let n = c.u16()?;
                c.take(usize::from(n))?;
                if let Some(ext) = self.ext(ctx) {
                    ext.ticket_lifetime_hint = Some(hint);
                }
            }
            11 => self.certificate(ctx, is_orig, &mut c)?,
            12 => self.server_key_exchange(ctx, &mut c)?,
            13 => {
                let n = c.u8()?;
                c.take(usize::from(n))?;
                if self.uses_signature_algorithm() {
                    let schemes = signature_algorithms(&mut c)?;
                    if let Some(extra) = self.extra(ctx) {
                        extra.certificate_request_signature_algorithms = Some(schemes);
                    }
                }
                let n = c.u16()?;
                let mut authorities = Cursor::new(c.take(usize::from(n))?);
                while !authorities.is_empty() {
                    let n = authorities.u16()?;
                    authorities.take(usize::from(n))?;
                }
            }
            15 => {
                // Extended mode: a TLS 1.2 client's CertificateVerify names
                // its signature scheme in the clear. Zeek does not parse it.
                let is_client = is_orig ^ self.flipped;
                if is_client && self.uses_signature_algorithm() && body.len() >= 4 {
                    let scheme = u16::from_be_bytes([body[0], body[1]]);
                    if let Some(extra) = self.extra(ctx) {
                        extra.client_signature = Some(scheme);
                        extra.client_signature_bytes = Some(u16::from_be_bytes([body[2], body[3]]));
                    }
                }
            }
            14 | 16 | 20 | 21 => {}
            22 => {
                let status_type = c.u8()?;
                let length = c.u24()?;
                // Extended mode: the signature algorithm of a stapled OCSP response.
                if status_type == 1 && self.features.extended {
                    let oid = c.take(length as usize).ok().and_then(x509::ocsp_signature_oid);
                    if let Some(extra) = self.extra(ctx).filter(|_| oid.is_some()) {
                        extra.ocsp_sig_alg_oid = oid;
                    }
                }
            }
            _ => {
                // proc_unknown_handshake
                self.violation(ctx, false)?;
            }
        }
        Ok(())
    }

    fn uses_signature_algorithm(&self) -> bool {
        self.chosen_version > TLSV11 && self.chosen_version != DTLSV10
    }

    fn client_hello(&mut self, ctx: &mut Ctx, is_orig: bool, c: &mut Cursor) -> Result<(), HandshakeError> {
        self.check_flipped(ctx, true, is_orig);
        let body = c.data;
        let Some((version, ss, se, cs, ce, ms, me, rest)) = super::tlsbody::client_hello_prefix(body) else {
            return Err(Malformed.into());
        };
        let session_id = &body[ss..se];
        let ciphers = &body[cs..ce];
        let methods = &body[ms..me];
        let mut rest_cursor = Cursor::new(&body[rest..]);
        self.extensions(ctx, is_orig, 1, &mut rest_cursor)?;
        if version_ok(version) {
            self.confirmation(ctx);
        } else {
            self.violation(ctx, true)?;
        }
        let record_version = self.record_version;
        self.client_hello_event(ctx, record_version, session_id);
        // The server name can come after the key shares, so the live view gets them here.
        if let Some((group, header)) = self.offered_share.take() {
            let name = zeek_name(self.zeek, "GROUPS", u32::from(group));
            let source = Source::TlsKeyShare { quic: self.transport == "quic" };
            let wire = Wire { source, client: true, algorithm: Named::TlsGroup(u32::from(group)), name: &name, bytes: &header };
            ctx.sink.wire_to(wire, self.server(ctx));
        }
        if let Some(ext) = self.ext(ctx) {
            ext.client_version = Some(version);
            ext.client_ciphers = Some(u16_list(ciphers).into_iter().map(u32::from).collect());
            ext.client_comp_methods = Some(methods.to_vec());
        }
        Ok(())
    }

    fn server_hello(&mut self, ctx: &mut Ctx, is_orig: bool, c: &mut Cursor) -> Result<(), HandshakeError> {
        self.check_flipped(ctx, false, is_orig);
        let body = c.data;
        let Some((version, ss, se, cipher, rest)) = super::tlsbody::server_hello_prefix(body) else {
            return Err(Malformed.into());
        };
        let random = &body[2..34];
        let session_id = &body[ss..se];
        let mut rest_cursor = Cursor::new(&body[rest..]);
        self.extensions(ctx, is_orig, 2, &mut rest_cursor)?;
        self.chosen_cipher = u32::from(cipher);
        if !version_ok(version) {
            self.violation(ctx, true)?;
        }
        self.server_hello_event(ctx, version, random, session_id, u32::from(cipher));
        self.set_version(version);
        Ok(())
    }

    /// `ext_len` and the extension list, bounded by `ext_len` in Zeek 9 and
    /// by the end of the message in Zeek 8.
    fn extensions(&mut self, ctx: &mut Ctx, is_orig: bool, msg_type: u8, c: &mut Cursor) -> Result<(), HandshakeError> {
        let ext_len = c.optional_u16()?;
        let mut list = if self.zeek != ZeekVersion::V8 {
            Cursor::new(c.take(usize::from(ext_len.unwrap_or(0)))?)
        } else {
            Cursor::new(c.rest())
        };
        while !list.is_empty() {
            let Some((code, data_start, after)) = super::tlsbody::next_extension(list.data) else {
                return Err(Malformed.into());
            };
            let full = list.take(after)?;
            let data = &full[data_start..];
            self.extension(ctx, is_orig, msg_type, code, data)?;
            let is_client = is_orig ^ self.flipped;
            self.extension_event(ctx, is_client, code, data);
        }
        Ok(())
    }

    fn extension(&mut self, ctx: &mut Ctx, is_orig: bool, msg_type: u8, code: u16, data: &[u8]) -> Parse<()> {
        let is_client = is_orig ^ self.flipped;
        let mut c = Cursor::new(data);
        if c.is_empty() {
            // `X[] &until(...)` over no input parses no element.
            return Ok(());
        }
        match code {
            0 => {
                let n = c.u16()?;
                let mut names = Cursor::new(c.take(usize::from(n))?);
                let mut hosts = Vec::new();
                while !names.is_empty() {
                    if names.u8()? == 0 {
                        let n = names.u16()?;
                        hosts.push(names.take(usize::from(n))?.to_vec());
                    } else {
                        names.rest();
                    }
                }
                let info = self.set_session(ctx);
                if is_client {
                    if let Some(first) = hosts.into_iter().next() {
                        info.server_name = Some(first);
                    }
                }
            }
            10 => {
                let n = c.u16()?;
                let curves = u16_list(c.take(usize::from(n) / 2 * 2)?);
                if let Some(ext) = self.ext(ctx).filter(|_| is_client) {
                    ext.client_curves = Some(curves);
                }
            }
            11 => {
                let n = c.u8()?;
                let formats = c.take(usize::from(n))?;
                if let Some(ext) = self.ext(ctx).filter(|_| is_client) {
                    ext.point_formats = Some(formats.to_vec());
                }
            }
            13 => {
                let schemes = signature_algorithms(&mut c)?;
                if let Some(ext) = self.ext(ctx).filter(|_| is_client) {
                    ext.sigalgs = Some(schemes.iter().map(|s| (s & 0xFF) as u8).collect());
                    ext.hashalgs = Some(schemes.iter().map(|s| (s >> 8) as u8).collect());
                }
            }
            50 if self.zeek != ZeekVersion::V8 || self.features.extended => {
                // Zeek 8 does not parse signature_algorithms_cert; extended
                // mode reads it without letting a parse error stop Zeek 8's
                // analyzer.
                let schemes = match signature_algorithms(&mut c) {
                    Ok(schemes) => schemes,
                    Err(e) if self.zeek != ZeekVersion::V8 => return Err(e),
                    Err(_) => return Ok(()),
                };
                if let Some(extra) = self.extra(ctx).filter(|_| is_client) {
                    extra.client_signature_algorithms_cert = Some(schemes);
                }
            }
            34 if self.features.extended && is_client => {
                // delegated_credential (RFC 9345): never a parse error, as
                // Zeek does not read it.
                if let Ok(schemes) = signature_algorithms(&mut c) {
                    if let Some(extra) = self.extra(ctx) {
                        extra.client_delegated_credential_algorithms = Some(schemes);
                    }
                }
            }
            16 => {
                let n = c.u16()?;
                let mut list = Cursor::new(c.take(usize::from(n))?);
                let mut protocols = Vec::new();
                while !list.is_empty() {
                    let n = list.u8()?;
                    protocols.push(list.take(usize::from(n))?.to_vec());
                }
                let log_ext = self.log_ext();
                let info = self.set_session(ctx);
                if !is_client {
                    if let Some(first) = protocols.into_iter().next() {
                        info.next_protocol = Some(first);
                    }
                } else if log_ext {
                    info.ext.orig_alpn = Some(protocols);
                }
            }
            40 | 51 => match msg_type {
                1 => {
                    let n = c.u16()?;
                    let entries = c.take(usize::from(n))?;
                    let mut list = Cursor::new(entries);
                    let mut groups = Vec::new();
                    let mut sizes = Vec::new();
                    while !list.is_empty() {
                        groups.push(list.u16()?);
                        let n = list.u16()?;
                        list.take(usize::from(n))?;
                        sizes.push(n);
                    }
                    // The first group that is not a GREASE value is the one the client prefers.
                    let grease = |group: &&u16| **group & 0x0f0f == 0x0a0a && **group >> 8 == **group & 0xff;
                    if let Some((index, first)) =
                        groups.iter().enumerate().find(|(_, group)| !grease(group)).filter(|_| is_client && ctx.sink.live_view())
                    {
                        // Only the entry header (group and key length) goes to
                        // the live view; the share itself is key material.
                        let offset: usize = sizes[..index].iter().map(|n| 4 + usize::from(*n)).sum();
                        self.offered_share = Some((*first, entries[offset..(offset + 4).min(entries.len())].to_vec()));
                    }
                    if let Some(extra) = self.extra(ctx).filter(|_| is_client) {
                        extra.client_key_share_bytes = Some(sizes);
                    }
                    if let Some(ext) = self.ext(ctx) {
                        if is_client {
                            ext.client_key_share_groups = Some(groups);
                        } else if let Some(first) = groups.first() {
                            ext.server_key_share_group = Some(*first);
                        }
                    }
                }
                2 => {
                    let group = c.u16()?;
                    if data.len() != 2 {
                        let n = c.u16()?;
                        c.take(usize::from(n))?;
                        if let Some(extra) = self.extra(ctx).filter(|_| !is_client) {
                            extra.server_key_share_bytes = Some(n);
                        }
                    }
                    if let Some(ext) = self.ext(ctx).filter(|_| !is_client) {
                        ext.server_key_share_group = Some(group);
                    }
                    if !is_client {
                        let zeek = self.zeek;
                        // The live view takes the server from the session.
                        self.set_session(ctx).curve = Some(zeek_name(zeek, "GROUPS", u32::from(group)));
                        // A HelloRetryRequest names a group and carries no key.
                        if data.len() != 2 && ctx.sink.live_view() {
                            let name = zeek_name(zeek, "GROUPS", u32::from(group));
                            let source = Source::TlsKeyShare { quic: self.transport == "quic" };
                            // Only the entry header (group and key length); the
                            // share itself is key material and stays unshown.
                            let header = &data[..data.len().min(4)];
                            let wire = Wire { source, client: false, algorithm: Named::TlsGroup(u32::from(group)), name: &name, bytes: header };
                            ctx.sink.wire_to(wire, self.server(ctx));
                        }
                        if let Some(extra) = self.extra(ctx) {
                            extra.group = Some(group);
                        }
                    }
                }
                _ => {}
            },
            43 => {
                if is_client {
                    let n = c.u8()?;
                    let mut list = Cursor::new(c.take(usize::from(n))?);
                    let mut versions = Vec::new();
                    while !list.is_empty() {
                        versions.push(list.u16()?);
                    }
                    if let Some(ext) = self.ext(ctx) {
                        ext.client_supported_versions = Some(versions);
                    }
                } else {
                    let version = c.u16()?;
                    self.set_version(version);
                    let zeek = self.zeek;
                    let info = self.set_session(ctx);
                    info.version_num = Some(version);
                    info.version = Some(zeek_name(zeek, "VERSIONS", u32::from(version)));
                    if let Some(ext) = self.ext(ctx) {
                        ext.server_supported_version = Some(version);
                    }
                }
            }
            45 => {
                let n = c.u8()?;
                let modes = c.take(usize::from(n))?;
                if let Some(ext) = self.ext(ctx).filter(|_| is_client) {
                    ext.psk_key_exchange_modes = Some(modes.to_vec());
                }
            }
            41 => match msg_type {
                1 => {
                    let n = c.u16()?;
                    let mut identities = Cursor::new(c.take(usize::from(n))?);
                    while !identities.is_empty() {
                        let n = identities.u16()?;
                        identities.take(usize::from(n))?;
                        identities.u32()?;
                    }
                    let n = c.u16()?;
                    let mut binders = Cursor::new(c.take(usize::from(n))?);
                    while !binders.is_empty() {
                        let n = binders.u8()?;
                        binders.take(usize::from(n))?;
                    }
                }
                2 => {
                    c.u16()?;
                }
                _ => {}
            },
            54 => {
                let n = c.u8()?;
                c.take(usize::from(n))?;
            }
            65037 if self.zeek != ZeekVersion::V8 => {
                if c.u8()? == 0 {
                    let (kdf, aead) = (c.u16()?, c.u16()?);
                    c.u8()?;
                    let n = c.u16()?;
                    c.take(usize::from(n))?;
                    let n = c.u16()?;
                    c.take(usize::from(n))?;
                    if let Some(ext) = self.ext(ctx).filter(|_| is_client) {
                        ext.ech_kdf_id = Some(kdf);
                        ext.ech_aead_id = Some(aead);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn certificate(&mut self, ctx: &mut Ctx, is_orig: bool, c: &mut Cursor) -> Result<(), HandshakeError> {
        let length = c.u24()?;
        let mut list = Cursor::new(c.take(length as usize)?);
        let mut certificates = Vec::new();
        while !list.is_empty() {
            if self.zeek != ZeekVersion::V8 && self.certificates_seen >= MAX_CERTIFICATES {
                break;
            }
            let Some((_, after)) = super::tlsbody::next_certificate(list.data) else {
                return Err(Malformed.into());
            };
            let full = list.take(after)?;
            certificates.push(full[3..].to_vec());
            if self.zeek != ZeekVersion::V8 {
                self.certificates_seen += 1;
                if self.certificates_seen >= MAX_CERTIFICATES {
                    break;
                }
            }
        }
        // proc_certificate
        let is_client = is_orig ^ self.flipped;
        for (i, der) in certificates.iter().enumerate() {
            if der.is_empty() {
                continue;
            }
            self.certificate_file(ctx, is_client, i == 0, der)?;
        }
        Ok(())
    }

    /// The ServerKeyExchange arm Zeek picks by the chosen cipher suite.
    fn server_key_exchange(&mut self, ctx: &mut Ctx, c: &mut Cursor) -> Parse<()> {
        let uses = |list: &[u32]| list.binary_search(&self.chosen_cipher).is_ok();
        let (ecdhe, ecdh_anon, dhe, dh_anon) =
            (uses(&ECDHE_CIPHERS), uses(&ECDH_ANON_CIPHERS), uses(&DHE_CIPHERS), uses(&DH_ANON_CIPHERS));
        if ecdhe || ecdh_anon {
            if c.u8()? != 3 {
                return Ok(());
            }
            let curve = c.u16()?;
            let n = c.u8()?;
            c.take(usize::from(n))?;
            let (signature, signature_bytes) = if ecdhe { self.key_exchange_signature(c)? } else { (None, None) };
            let zeek = self.zeek;
            self.set_session(ctx).curve = Some(zeek_name(zeek, "GROUPS", u32::from(curve)));
            if let Some(extra) = self.extra(ctx) {
                extra.group = Some(curve);
                extra.server_signature = signature;
                extra.server_signature_bytes = signature_bytes;
            }
        } else if dhe || dh_anon {
            for _ in 0..2 {
                let n = c.u16()?;
                c.take(usize::from(n))?;
            }
            let n = c.u16()?;
            let ys = c.take(usize::from(n))?;
            let (signature, signature_bytes) = if dhe { self.key_exchange_signature(c)? } else { (None, None) };
            if let Some(ext) = self.ext(ctx) {
                ext.dh_param_size = Some(ys.len() * 8);
            }
            if let Some(extra) = self.extra(ctx) {
                extra.server_signature = signature;
                extra.server_signature_bytes = signature_bytes;
            }
        }
        Ok(())
    }

    /// ServerKeyExchangeSignature: the scheme (TLS 1.2 and later) and the signature.
    fn key_exchange_signature(&self, c: &mut Cursor) -> Parse<(Option<u16>, Option<u16>)> {
        let scheme = if self.uses_signature_algorithm() { Some(c.u16()?) } else { None };
        let n = c.u16()?;
        c.take(usize::from(n))?;
        Ok((scheme, Some(n)))
    }
}

/// SignatureAlgorithm: a u16 length and a list of u16 values.
fn signature_algorithms(c: &mut Cursor) -> Parse<Vec<u16>> {
    let n = c.u16()?;
    let mut list = Cursor::new(c.take(usize::from(n))?);
    let mut schemes = Vec::new();
    while !list.is_empty() {
        schemes.push(list.u16()?);
    }
    Ok(schemes)
}

enum HandshakeError {
    Malformed,
    Io(io::Error),
}

impl From<Malformed> for HandshakeError {
    fn from(_: Malformed) -> Self {
        HandshakeError::Malformed
    }
}

impl From<io::Error> for HandshakeError {
    fn from(e: io::Error) -> Self {
        HandshakeError::Io(e)
    }
}

impl Analyzer for Tls {
    fn deliver(&mut self, ctx: &mut Ctx, is_orig: bool, data: &[u8]) -> io::Result<()> {
        if self.stopped {
            return Ok(());
        }
        self.buffers[usize::from(is_orig)].extend_from_slice(data);
        self.records(ctx, is_orig)
    }

    fn finish(&mut self, ctx: &mut Ctx) -> io::Result<()> {
        if self.info.as_ref().is_some_and(|i| !i.logged) {
            self.finishing();
            self.log(ctx)?;
        }
        Ok(())
    }

    fn active(&self) -> bool {
        !self.stopped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_sslv2_error_is_an_alert_except_as_zeek() {
        let alert = |zeek| {
            let dir = tempfile::tempdir().unwrap();
            let mut sink = super::super::Sink {
                local: Vec::new(),
                writer: super::super::writer::HourlyWriter::new(dir.path()),
                known_certs: Default::default(),
                summary: Default::default(),
                live: None,
            };
            let conn = super::super::ConnInfo { uid: "C1".into(), orig_h: [10, 0, 0, 1].into(), orig_p: 5000, resp_h: [10, 0, 0, 2].into(), resp_p: 443 };
            let mut ctx = Ctx { now: 1.0, conn: &conn, sink: &mut sink, size: 0 };
            let mut tls = Tls::new(zeek, Features::default());
            tls.record_layer_version = SSLV2;
            tls.deliver(&mut ctx, false, &[0x80, 3, 0, 0, 1]).unwrap();
            assert!(tls.buffers[0].is_empty());
            tls.info.and_then(|info| info.last_alert)
        };
        assert!(alert(ZeekVersion::Native).is_some());
        assert_eq!(alert(ZeekVersion::V9), None);
    }

    #[test]
    fn the_history_stays_within_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = super::super::Sink {
            local: Vec::new(),
            writer: super::super::writer::HourlyWriter::new(dir.path()),
            known_certs: Default::default(),
            summary: Default::default(),
            live: None,
        };
        let conn = super::super::ConnInfo { uid: "C1".into(), orig_h: [10, 0, 0, 1].into(), orig_p: 5000, resp_h: [10, 0, 0, 2].into(), resp_p: 443 };
        let ctx = Ctx { now: 1.0, conn: &conn, sink: &mut sink, size: 0 };
        let mut tls = Tls::new(ZeekVersion::Native, Features::default());
        for _ in 0..MAX_HISTORY {
            tls.add_to_history(&ctx, true, 'c');
            tls.flipped_event(&ctx);
        }
        assert_eq!(tls.info.unwrap().history.len(), MAX_HISTORY);
    }

    #[test]
    fn names_follow_zeek_defaults() {
        assert_eq!(zeek_name(ZeekVersion::V9, "VERSIONS", 0x0304), "TLSv13");
        assert_eq!(zeek_name(ZeekVersion::V9, "VERSIONS", 0x7F12), "TLSv13-draft18");
        assert_eq!(zeek_name(ZeekVersion::V9, "VERSIONS", 0x7FFF), "unknown-32767");
        assert_eq!(zeek_name(ZeekVersion::V9, "GROUPS", 4588), "X25519MLKEM768");
        assert_eq!(zeek_name(ZeekVersion::V9, "GROUPS", 4590), "curveSM2MLKEM768");
        assert_eq!(zeek_name(ZeekVersion::V8, "GROUPS", 4590), "unknown-4590");
        assert_eq!(zeek_name(ZeekVersion::V8, "ALERTS", 117), "unknown-117");
        assert_eq!(zeek_name(ZeekVersion::V9, "CIPHERS", 0x1301), "TLS_AES_128_GCM_SHA256");
    }
}
