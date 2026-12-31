//! Zeek's SSH analyzer (ssh-protocol.pac, ssh-analyzer.pac, SSH.cc) and
//! `base/protocols/ssh/main.zeek`, for ssh.log.
//!
//! * Version lines end at CR or LF; the server may send other lines first.
//! * KEXINIT messages from both sides pick the key exchange, which decides
//!   how Zeek parses the following messages and where it finds the host key.
//!   Zeek takes the first client algorithm the server also offers and gives
//!   up on one it does not know, so Zeek 8, which does not know `mlkem*`,
//!   logs no host key or authentication for ML-KEM sessions.
//! * After NEWKEYS, Zeek infers the authentication outcome from the sizes of
//!   the server's encrypted segments (SSH.cc `ProcessEncrypted`).
//! * The record is logged on successful authentication, else when the
//!   connection ends.
//!
//! Extended mode also logs both sides' offered key exchange and host key
//! algorithms, the host key's type and the signature algorithm in the key
//! exchange reply (`pqsee.*` fields), and parses the reply of key exchanges
//! Zeek does not know, such as ML-KEM under Zeek 8.

use std::io;

use md5::Md5;
use sha2::{Digest, Sha256};

use super::json::JsonLine;
use super::tcp::Analyzer;
use super::livestats::{Source, Wire};
use super::{Ctx, Features, Kind, ZeekVersion};
use crate::extended::Named;

const MAX_PACKET_LENGTH: u32 = 8 * 1024 * 1024;
/// The longest version or banner line kept while its end is missing. RFC 4253
/// allows 255 bytes; a stream past this is not SSH.
const MAX_VERSION_LINE: usize = 64 * 1024;
/// What a side can send before the other side's version line comes.
const MAX_EARLY_BYTES: usize = 64 * 1024;
const MAX_KEXINIT_ALGORITHMS: usize = 100;
const IGNORE_VIOLATIONS_AFTER: u64 = 10 * 1024;
const MSG_NEWKEYS: u8 = 21;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    VersionExchange,
    KexInit,
    KexDhGex,
    KexDh,
    KexEcc,
    KexGss,
    KexRsa,
    Encrypted,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Version {
    Unknown,
    Ssh1,
    Ssh199,
    Ssh2,
}

#[derive(Debug)]
struct Malformed;
type Parse<T> = Result<T, Malformed>;

struct Cursor<'a> {
    data: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Parse<&'a [u8]> {
        if n > self.data.len() {
            return Err(Malformed);
        }
        let (head, tail) = self.data.split_at(n);
        self.data = tail;
        Ok(head)
    }
    fn u8(&mut self) -> Parse<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Parse<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn string(&mut self) -> Parse<&'a [u8]> {
        let n = self.u32()?;
        self.take(n as usize)
    }
}

/// SSH::Capabilities, as far as ssh.log needs it.
struct Capabilities {
    is_server: bool,
    kex: Vec<Vec<u8>>,
    host_key: Vec<Vec<u8>>,
    encryption: [Vec<Vec<u8>>; 2],
    mac: [Vec<Vec<u8>>; 2],
    compression: [Vec<Vec<u8>>; 2],
}

/// Name lists of (key exchange, host key) algorithms.
type AlgorithmLists = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// SSH::Info, the ssh.log record.
#[derive(Default)]
struct Info {
    ts: f64,
    version: Option<u8>,
    auth_success: Option<bool>,
    auth_attempts: u64,
    direction: Option<&'static str>,
    client: Option<Vec<u8>>,
    server: Option<Vec<u8>>,
    cipher_alg: Option<Vec<u8>>,
    mac_alg: Option<Vec<u8>>,
    compression_alg: Option<Vec<u8>>,
    kex_alg: Option<Vec<u8>>,
    host_key_alg: Option<Vec<u8>>,
    host_key: Option<String>,
    capabilities: Option<Capabilities>,
    /// Extended mode: (key exchange, host key) algorithms offered by the client and the server.
    offers: [Option<AlgorithmLists>; 2],
    host_key_type: Option<Vec<u8>>,
    host_key_signature: Option<Vec<u8>>,
    /// Extended mode: the largest field of the host key and of its signature
    /// after the type name, and the client and server key exchange values.
    /// Sizes tell a post-quantum algorithm from a classical one even when
    /// no catalog knows its name.
    host_key_bytes: Option<usize>,
    host_key_signature_bytes: Option<usize>,
    kex_bytes: [Option<usize>; 2],
    logged: bool,
}

pub(crate) struct Ssh {
    zeek: ZeekVersion,
    features: Features,
    stopped: bool,
    buffers: [Vec<u8>; 2],
    /// binpac's CR_OR_LF_1: a CR ended the last line and an LF may follow.
    after_cr: [bool; 2],
    /// Bytes of an unfinished version line already searched for its end.
    scanned: [usize; 2],
    state: [State; 2],
    version: Version,
    version_client: Version,
    version_server: Version,
    kex_seen: bool,
    kex_orig: bool,
    kex_cache: Vec<u8>,
    /// The negotiated key exchange is one this Zeek release's binpac
    /// knows. Compatibility mode logs no host key and infers no
    /// authentication outcome for unknown exchanges (FrodoKEM under
    /// Zeek 9.0.2, ML-KEM under Zeek 8); Native mode does both.
    kex_known: bool,
    // SSH.cc
    saw_encrypted_client_data: bool,
    service_accept_size: i64,
    userauth_failure_size: i64,
    skipped_banner: bool,
    auth_decision_made: bool,
    info: Option<Info>,
}

/// name_list_to_vector: Zeek 9 keeps empty names and caps the list at 100;
/// Zeek 8 drops empty names.
fn name_list(zeek: ZeekVersion, list: &[u8]) -> Vec<Vec<u8>> {
    if list.is_empty() {
        return Vec::new();
    }
    let mut names = Vec::new();
    let mut rest = list;
    loop {
        let (end, next) = super::kexinit::next_name(rest);
        let name = &rest[..end];
        if zeek != ZeekVersion::V8 || !name.is_empty() {
            names.push(name.to_vec());
        }
        if zeek != ZeekVersion::V8 && names.len() >= MAX_KEXINIT_ALGORITHMS {
            break;
        }
        match next {
            Some(at) => rest = &rest[at..],
            None => break,
        }
    }
    names
}

/// find_alg in main.zeek.
fn find_alg(client: &[Vec<u8>], server: &[Vec<u8>]) -> Vec<u8> {
    client.iter().find(|c| server.contains(c)).cloned().unwrap_or_else(|| b"Algorithm negotiation failed".to_vec())
}

fn find_bidirectional_alg(client: &[Vec<Vec<u8>>; 2], server: &[Vec<Vec<u8>>; 2]) -> Vec<u8> {
    let c_to_s = find_alg(&client[0], &server[0]);
    let s_to_c = find_alg(&client[1], &server[1]);
    if c_to_s == s_to_c {
        return c_to_s;
    }
    let mut text = b"To server: ".to_vec();
    text.extend_from_slice(&c_to_s);
    text.extend_from_slice(b", to client: ");
    text.extend_from_slice(&s_to_c);
    text
}

/// The parsing state a negotiated key exchange selects, if Zeek knows it.
fn kex_state(zeek: ZeekVersion, algorithm: &[u8]) -> Option<State> {
    let starts = |prefix: &[u8]| algorithm.starts_with(prefix);
    match algorithm {
        b"rsa1024-sha1" | b"rsa2048-sha256" => Some(State::KexRsa),
        b"diffie-hellman-group1-sha1"
        | b"diffie-hellman-group14-sha1"
        | b"diffie-hellman-group14-sha256"
        | b"diffie-hellman-group16-sha512" => Some(State::KexDh),
        b"diffie-hellman-group18-sha512" if zeek != ZeekVersion::V8 => Some(State::KexDh),
        b"diffie-hellman-group-exchange-sha1" | b"diffie-hellman-group-exchange-sha256" => Some(State::KexDhGex),
        _ if starts(b"gss-") => Some(State::KexGss),
        b"ecmqv-sha2" => Some(State::KexEcc),
        _ if starts(b"ecdh-sha2-") || starts(b"curve25519-sha256") || starts(b"sntrup761x25519-sha512") => {
            Some(State::KexEcc)
        }
        _ if starts(b"mlkem") && zeek != ZeekVersion::V8 => Some(State::KexEcc),
        _ => None,
    }
}

/// Extended mode's guess for a key exchange Zeek does not know: the
/// post-quantum and hybrid methods (ML-KEM, NTRU Prime, Kyber, FrodoKEM,
/// BIKE, OQS hybrids) and curve448 all use the ECDH message pair.
fn extended_kex_state(algorithm: &[u8]) -> State {
    if algorithm.starts_with(b"diffie-hellman-group-exchange-") {
        State::KexDhGex
    } else if algorithm.starts_with(b"diffie-hellman-group") {
        State::KexDh
    } else {
        State::KexEcc
    }
}

fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The host key digest Zeek logs: Zeek 9's `SHA256:` fingerprint, which it
/// cuts to 32 base64 characters, or Zeek 8's MD5 in colon-separated hex.
fn host_key_digest(zeek: ZeekVersion, key: &[u8]) -> String {
    match zeek {
        ZeekVersion::V8 => Md5::digest(key).iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"),
        _ => format!("SHA256:{}", &base64(&Sha256::digest(key))[..32]),
    }
}

impl Ssh {
    pub fn new(zeek: ZeekVersion, features: Features) -> Self {
        Ssh {
            zeek,
            features,
            stopped: false,
            buffers: [Vec::new(), Vec::new()],
            after_cr: [false; 2],
            scanned: [0; 2],
            state: [State::VersionExchange; 2],
            version: Version::Unknown,
            version_client: Version::Unknown,
            version_server: Version::Unknown,
            kex_seen: false,
            kex_orig: false,
            kex_cache: Vec::new(),
            kex_known: false,
            saw_encrypted_client_data: false,
            service_accept_size: 0,
            userauth_failure_size: 0,
            skipped_banner: false,
            auth_decision_made: false,
            info: None,
        }
    }

    // ----- Script layer -----

    fn set_session(&mut self, ctx: &Ctx) -> &mut Info {
        if self.info.is_none() {
            let (orig, resp) = (ctx.sink.is_local(ctx.conn.orig_h), ctx.sink.is_local(ctx.conn.resp_h));
            let direction = (orig != resp).then_some(if orig { "OUTBOUND" } else { "INBOUND" });
            self.info = Some(Info { ts: ctx.now, direction, ..Info::default() });
        }
        self.info.as_mut().expect("ssh info")
    }

    fn set_version(info: &mut Info) {
        info.version = None;
        let (Some(client), Some(server)) = (&info.client, &info.server) else { return };
        if client.is_empty() || server.is_empty() || client.len() <= 4 || server.len() <= 4 {
            return;
        }
        let ninety_nine = |v: &[u8]| v.len() > 7 && v[6] == b'9' && v[7] == b'9';
        info.version = match (client[4], server[4]) {
            (b'1', b'2') => ninety_nine(client).then_some(2),
            (b'2', b'1') => ninety_nine(server).then_some(2),
            (b'1', b'1') => Some(if ninety_nine(server) && ninety_nine(client) { 2 } else { 1 }),
            (b'2', b'2') => Some(2),
            _ => None,
        };
    }

    fn version_event(&mut self, ctx: &Ctx, is_client: bool, line: &[u8]) {
        let info = self.set_session(ctx);
        if is_client {
            info.client = Some(line.to_vec());
        } else {
            info.server = Some(line.to_vec());
        }
        Self::set_version(info);
    }

    fn capabilities_event(&mut self, ctx: &Ctx, caps: Capabilities) {
        let extended = self.features.extended;
        let Some(info) = self.info.as_mut() else { return };
        let _ = ctx;
        if extended {
            info.offers[usize::from(caps.is_server)] = Some((caps.kex.clone(), caps.host_key.clone()));
        }
        let Some(first) = &info.capabilities else {
            info.capabilities = Some(caps);
            return;
        };
        if first.is_server == caps.is_server {
            return;
        }
        let (client, server) = if caps.is_server { (first, &caps) } else { (&caps, first) };
        info.cipher_alg = Some(find_bidirectional_alg(&client.encryption, &server.encryption));
        info.mac_alg = Some(find_bidirectional_alg(&client.mac, &server.mac));
        info.compression_alg = Some(find_bidirectional_alg(&client.compression, &server.compression));
        info.kex_alg = Some(find_alg(&client.kex, &server.kex));
        info.host_key_alg = Some(find_alg(&client.host_key, &server.host_key));
    }

    /// Extended mode: the size of a side's key exchange value (Q_C or Q_S).
    fn kex_size(&mut self, side: usize, bytes: usize) {
        if self.features.extended
            && let Some(info) = self.info.as_mut() {
                info.kex_bytes[side] = Some(bytes);
            }
    }

    /// ssh_server_host_key; in extended mode also the key's type and the
    /// algorithm of the exchange-hash signature, when the message has one.
    fn host_key_event(&mut self, key: &[u8], signature: Option<&[u8]>) {
        let digest = host_key_digest(self.zeek, key);
        let extended = self.features.extended;
        if let Some(info) = self.info.as_mut() {
            // Compatibility mode logs no host key for key exchanges the
            // Zeek release does not know, even when extended mode parses
            // the reply for pqsee.* fields.
            if !self.zeek.is_compat() || self.kex_known {
                info.host_key = Some(digest);
            }
            if extended {
                fn first_string(blob: &[u8]) -> Option<Vec<u8>> {
                    Cursor { data: blob }.string().ok().map(<[u8]>::to_vec)
                }
                info.host_key_type = first_string(key);
                info.host_key_signature = signature.and_then(first_string);
                fn largest_field(blob: &[u8]) -> Option<usize> {
                    let mut fields = Cursor { data: blob };
                    fields.string().ok()?;
                    let mut largest = None;
                    while let Ok(field) = fields.string() {
                        largest = largest.max(Some(field.len()));
                    }
                    largest
                }
                info.host_key_bytes = largest_field(key);
                info.host_key_signature_bytes = signature.and_then(largest_field);
            }
        }
    }

    fn auth_attempted(&mut self, ctx: &mut Ctx, authenticated: bool) -> io::Result<()> {
        let Some(info) = self.info.as_mut() else { return Ok(()) };
        if info.auth_success == Some(true) {
            return Ok(());
        }
        if matches!(info.compression_alg.as_deref(), Some(b"zlib" | b"zlib@openssh.com")) {
            return Ok(());
        }
        info.auth_success = Some(authenticated);
        info.auth_attempts += 1;
        if authenticated {
            // disable_analyzer_after_detection
            self.stopped = true;
            if !self.info.as_ref().is_some_and(|i| i.logged) {
                self.log(ctx)?;
            }
        }
        Ok(())
    }

    fn log(&mut self, ctx: &mut Ctx) -> io::Result<()> {
        let Some(info) = self.info.as_mut() else { return Ok(()) };
        info.logged = true;
        let mut line = JsonLine::new();
        ctx.conn.header(&mut line, info.ts);
        if let Some(v) = info.version {
            line.int("version", i128::from(v));
        }
        if let Some(v) = info.auth_success {
            line.bool("auth_success", v);
        }
        line.int("auth_attempts", i128::from(info.auth_attempts));
        if let Some(v) = info.direction {
            line.str("direction", v);
        }
        for (key, value) in [
            ("client", &info.client),
            ("server", &info.server),
            ("cipher_alg", &info.cipher_alg),
            ("mac_alg", &info.mac_alg),
            ("compression_alg", &info.compression_alg),
            ("kex_alg", &info.kex_alg),
            ("host_key_alg", &info.host_key_alg),
        ] {
            if let Some(v) = value {
                line.bytes(key, v);
            }
        }
        if let Some(v) = &info.host_key {
            line.str(if self.zeek != ZeekVersion::V8 { "host_key_fingerprint" } else { "host_key" }, v);
        }
        if self.features.extended {
            for (side, name) in [(0, "client"), (1, "server")] {
                if let Some((kex, host_key)) = &info.offers[side] {
                    line.list(&format!("pqsee.{name}_kex_algorithms"), kex);
                    line.list(&format!("pqsee.{name}_host_key_algorithms"), host_key);
                }
            }
            if let Some(v) = &info.host_key_type {
                line.bytes("pqsee.host_key_type", v);
            }
            if let Some(v) = &info.host_key_signature {
                line.bytes("pqsee.host_key_signature", v);
            }
            for (name, value) in [
                ("pqsee.host_key_bytes", info.host_key_bytes),
                ("pqsee.host_key_signature_bytes", info.host_key_signature_bytes),
                ("pqsee.kex_client_bytes", info.kex_bytes[0]),
                ("pqsee.kex_server_bytes", info.kex_bytes[1]),
            ] {
                if let Some(n) = value {
                    line.int(name, n as i128);
                }
            }
        }
        ctx.sink.write(Kind::Ssh, ctx.now, &line)
    }

    fn violation(&mut self, ctx: &Ctx) {
        if ctx.size <= IGNORE_VIOLATIONS_AFTER {
            self.stopped = true;
        }
    }

    // ----- Protocol layer -----

    fn update_version(&mut self, line: &[u8], is_orig: bool) {
        if line.len() >= 5 {
            let parsed = match line[4] {
                b'2' => Some(Version::Ssh2),
                b'1' if line.len() >= 8 && line[6] == b'9' && line[7] == b'9' => Some(Version::Ssh199),
                b'1' => Some(Version::Ssh1),
                _ => None,
            };
            if let Some(v) = parsed {
                if is_orig { self.version_client = v } else { self.version_server = v }
            }
        }
        use Version::*;
        self.version = match (self.version_client, self.version_server) {
            (c, s) if c == s => if s == Ssh199 { Ssh2 } else { s },
            (Ssh1, Ssh2) | (Ssh2, Ssh1) => Unknown,
            (Ssh199, Ssh2) | (Ssh2, Ssh199) => Ssh2,
            (Ssh1, Ssh199) | (Ssh199, Ssh1) => Ssh1,
            _ => self.version,
        };
    }

    /// update_kex: picks the key exchange once both KEXINITs are in.
    fn update_kex(&mut self, algorithms: &[u8], is_orig: bool) {
        if !self.kex_seen {
            self.kex_seen = true;
            self.kex_orig = is_orig;
            self.kex_cache = algorithms.to_vec();
            return;
        }
        if self.kex_orig == is_orig {
            return;
        }
        let (client, server) =
            if is_orig { (algorithms, self.kex_cache.as_slice()) } else { (self.kex_cache.as_slice(), algorithms) };
        let split = |list: &[u8]| -> Vec<Vec<u8>> {
            if list.is_empty() {
                return Vec::new();
            }
            let names = list.split(|b| *b == b',').map(<[u8]>::to_vec);
            match self.zeek {
                ZeekVersion::V8 => names.filter(|n| !n.is_empty()).collect(),
                _ => names.take(MAX_KEXINIT_ALGORITHMS).collect(),
            }
        };
        let (client, server) = (split(client), split(server));
        // Both versions stop at the first common algorithm, known or not.
        let Some(algorithm) = client.iter().find(|c| server.contains(c)) else { return };
        self.kex_known = kex_state(self.zeek, algorithm).is_some();
        let state = match kex_state(self.zeek, algorithm) {
            Some(state) => Some(state),
            None if self.features.extended || !self.zeek.is_compat() => Some(extended_kex_state(algorithm)),
            None => None,
        };
        if let Some(state) = state {
            self.state = [state; 2];
        }
    }

    /// Reads what the side sent before the version line of the other side came.
    fn deliver_held(&mut self, ctx: &mut Ctx, is_orig: bool) -> io::Result<()> {
        if self.version == Version::Unknown || self.stopped || self.buffers[usize::from(is_orig)].is_empty() {
            return Ok(());
        }
        let encrypted = self.deliver_inner(ctx, is_orig)?;
        if encrypted > 0 { self.encrypted_segment(ctx, encrypted, is_orig) } else { Ok(()) }
    }

    fn deliver_inner(&mut self, ctx: &mut Ctx, is_orig: bool) -> io::Result<i64> {
        let side = usize::from(is_orig);
        let mut encrypted = 0i64;
        let mut at = 0usize;
        loop {
            let state = self.state[side];
            let buffer = &self.buffers[side][at..];
            if buffer.is_empty() {
                break;
            }
            if state == State::Encrypted {
                encrypted += buffer.len() as i64;
                at += buffer.len();
                break;
            }
            // binpac skips an LF that follows a line-ending CR, also when other bytes of the next
            // line came between them. Only the Zeek modes copy that.
            let mut skip = 0;
            if self.after_cr[side] && buffer[0] == b'\n' {
                skip = 1;
                self.after_cr[side] = false;
            } else if state != State::VersionExchange || !self.zeek.is_compat() {
                self.after_cr[side] = false;
            }
            let buffer = &buffer[skip..];
            if state == State::VersionExchange {
                let searched = std::mem::take(&mut self.scanned[side]).min(buffer.len());
                let Some(end) = buffer[searched..].iter().position(|b| *b == b'\r' || *b == b'\n').map(|i| searched + i) else {
                    if buffer.len() > MAX_VERSION_LINE {
                        self.stopped = true;
                        break;
                    }
                    self.scanned[side] = buffer.len();
                    at += skip;
                    break;
                };
                let line = buffer[..end].to_vec();
                if buffer[end] == b'\r' {
                    self.after_cr[side] = true;
                }
                at += skip + end + 1;
                if is_orig {
                    if !line.starts_with(b"SSH-") {
                        // RE/SSH-.*/ does not match: a binpac exception.
                        self.violation(ctx);
                        if self.stopped {
                            break;
                        }
                        continue;
                    }
                    self.state[side] = State::KexInit;
                    self.update_version(&line, true);
                    self.version_event(ctx, true, &line);
                    self.deliver_held(ctx, false)?;
                } else if line.starts_with(b"SSH-") {
                    self.state[side] = State::KexInit;
                    self.update_version(&line, false);
                    self.version_event(ctx, false, &line);
                    self.deliver_held(ctx, true)?;
                }
                if self.stopped {
                    break;
                }
                continue;
            }
            if buffer.len() < 4 {
                at += skip;
                break;
            }
            let total = match self.version {
                // Zeek 9 clamps the declared length; Zeek 8 does not.
                Version::Ssh2 => {
                    let cap = (self.zeek != ZeekVersion::V8).then_some(MAX_PACKET_LENGTH);
                    let Some(total) = super::sshpacket::declared_total(buffer, cap) else {
                        at += skip;
                        break;
                    };
                    total
                }
                Version::Ssh1 => {
                    // The Zeek 9 clamp applied to both versions in main.
                    let mut length = u32::from_be_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as u64;
                    if self.zeek != ZeekVersion::V8 {
                        length = length.min(MAX_PACKET_LENGTH as u64);
                    }
                    length + 4 + 8 - (length % 8)
                }
                // RFC 4253 lets a side send its KEXINIT before the other side's version line comes.
                // Zeek ends its analyzer there, so only the native mode waits.
                _ if !self.zeek.is_compat() && self.state[1 - side] == State::VersionExchange && buffer.len() <= MAX_EARLY_BYTES => {
                    at += skip;
                    break;
                }
                _ => {
                    self.violation(ctx);
                    self.stopped = true;
                    break;
                }
            };
            if (buffer.len() as u64) < total {
                at += skip;
                break;
            }
            let packet = buffer[4..total as usize].to_vec();
            at += skip + total as usize;
            if self.version == Version::Ssh1 {
                // SSH1 key exchange: Zeek parses it, but nothing reaches ssh.log
                // except through the version strings. Stop here.
                self.stopped = true;
                break;
            }
            if self.packet(ctx, is_orig, &packet).is_err() {
                self.violation(ctx);
                if self.stopped {
                    break;
                }
            }
        }
        if self.stopped {
            self.buffers[side] = Vec::new();
        } else {
            self.buffers[side].drain(..at);
        }
        Ok(encrypted)
    }

    /// One SSH2 binary packet (without the length field).
    fn packet(&mut self, ctx: &mut Ctx, is_orig: bool, packet: &[u8]) -> Parse<()> {
        let side = usize::from(is_orig);
        // NEWKEYS switches the state even when the padding then fails to
        // validate, as the wrapping subtraction it replaces did.
        if packet.len() >= 2 && packet[1] == MSG_NEWKEYS {
            self.state[side] = State::Encrypted;
        }
        let Some((_, msg_type, payload_length)) = super::sshpacket::layout(packet) else {
            return Err(Malformed);
        };
        let payload = &packet[2..2 + payload_length];
        let mut p = Cursor { data: payload };
        match self.state[side] {
            State::KexInit => {
                let Some((kex_r, host_r, e0, e1, m0, m1, c0, c1)) = super::kexinit::kexinit_ranges(payload) else {
                    return Err(Malformed);
                };
                let kex = &payload[kex_r.0..kex_r.1];
                let host_key = &payload[host_r.0..host_r.1];
                let enc = [&payload[e0.0..e0.1], &payload[e1.0..e1.1]];
                let mac = [&payload[m0.0..m0.1], &payload[m1.0..m1.1]];
                let comp = [&payload[c0.0..c0.1], &payload[c1.0..c1.1]];
                self.update_kex(kex, is_orig);
                if ctx.sink.live_view() {
                    // The first name is the algorithm that the sender prefers.
                    let first = String::from_utf8_lossy(kex.split(|b| *b == b',').next().unwrap_or_default());
                    ctx.sink.wire(Wire { source: Source::SshKexInit, client: is_orig, algorithm: Named::SshKex(&first), name: &first, bytes: kex });
                }
                let zeek = self.zeek;
                let caps = Capabilities {
                    is_server: !is_orig,
                    kex: name_list(zeek, kex),
                    host_key: name_list(zeek, host_key),
                    encryption: enc.map(|l| name_list(zeek, l)),
                    mac: mac.map(|l| name_list(zeek, l)),
                    compression: comp.map(|l| name_list(zeek, l)),
                };
                self.capabilities_event(ctx, caps);
            }
            State::KexDh => match msg_type {
                30 => {
                    p.string()?;
                }
                31 => self.dh_reply(&mut p)?,
                _ => {}
            },
            State::KexDhGex => match msg_type {
                30 => {
                    p.u32()?;
                }
                34 => {
                    p.take(12)?;
                }
                31 => {
                    p.string()?;
                    p.string()?;
                }
                32 => {
                    p.string()?;
                }
                33 => self.dh_reply(&mut p)?,
                _ => {}
            },
            State::KexEcc => match msg_type {
                30 => {
                    let value = p.string()?;
                    self.kex_size(0, value.len());
                }
                31 => {
                    let key = p.string()?;
                    let value = p.string()?;
                    let signature = p.string()?;
                    self.host_key_event(key, Some(signature));
                    self.kex_size(1, value.len());
                }
                _ => return Err(Malformed),
            },
            State::KexGss => match msg_type {
                30 => {
                    p.string()?;
                    p.string()?;
                }
                31 => {
                    p.string()?;
                }
                32 => {
                    p.string()?;
                    p.string()?;
                    if p.u8()? != 0 {
                        p.string()?;
                    }
                }
                33 => {
                    let key = p.string()?;
                    self.host_key_event(key, None);
                }
                34 => {
                    p.u32()?;
                    p.u32()?;
                    p.string()?;
                    p.string()?;
                }
                40 => {
                    p.take(12)?;
                }
                41 => {
                    p.string()?;
                    p.string()?;
                }
                _ => return Err(Malformed),
            },
            State::KexRsa => match msg_type {
                30 => {
                    p.string()?;
                    p.string()?;
                }
                31 | 32 => {
                    p.string()?;
                }
                _ => return Err(Malformed),
            },
            State::Encrypted | State::VersionExchange => {}
        }
        Ok(())
    }

    fn dh_reply(&mut self, p: &mut Cursor) -> Parse<()> {
        let key = p.string()?;
        p.string()?;
        let signature = p.string()?;
        self.host_key_event(key, Some(signature));
        Ok(())
    }

    /// SSH.cc ProcessEncrypted: guess the authentication outcome from the
    /// sizes of the server's encrypted segments.
    fn encrypted_segment(&mut self, ctx: &mut Ctx, len: i64, is_orig: bool) -> io::Result<()> {
        if self.auth_decision_made || self.version != Version::Ssh2 {
            return Ok(());
        }
        // Zeek's binpac stops at key exchanges it does not know
        // (ssh_unknown_kex_algorithm), so it never reaches the encrypted
        // state or infers an authentication outcome for them.
        if self.zeek.is_compat() && !self.kex_known {
            return Ok(());
        }
        if is_orig {
            self.saw_encrypted_client_data = true;
            return Ok(());
        }
        if !self.saw_encrypted_client_data {
            return Ok(());
        }
        if self.service_accept_size == 0 {
            self.service_accept_size = len;
            return Ok(());
        }
        if self.userauth_failure_size == 0 && len + 16 == self.service_accept_size {
            self.auth_decision_made = true;
            return self.auth_attempted(ctx, true);
        }
        if self.userauth_failure_size == 0 {
            if !self.skipped_banner && len - self.service_accept_size > 256 {
                self.skipped_banner = true;
                return Ok(());
            }
            self.userauth_failure_size = len;
            return Ok(());
        }
        if len == self.userauth_failure_size {
            return self.auth_attempted(ctx, false);
        }
        if len - self.service_accept_size == -16 {
            self.auth_decision_made = true;
            return self.auth_attempted(ctx, true);
        }
        Ok(())
    }
}

impl Analyzer for Ssh {
    fn deliver(&mut self, ctx: &mut Ctx, is_orig: bool, data: &[u8]) -> io::Result<()> {
        if self.stopped {
            return Ok(());
        }
        let side = usize::from(is_orig);
        if self.state[side] == State::Encrypted {
            return self.encrypted_segment(ctx, data.len() as i64, is_orig);
        }
        self.buffers[side].extend_from_slice(data);
        let encrypted = self.deliver_inner(ctx, is_orig)?;
        if encrypted > 0 {
            self.encrypted_segment(ctx, encrypted, is_orig)?;
        }
        Ok(())
    }

    /// hook finalize_ssh.
    fn finish(&mut self, ctx: &mut Ctx) -> io::Result<()> {
        let Some(info) = self.info.as_ref() else { return Ok(()) };
        if info.logged {
            return Ok(());
        }
        if info.client.is_some() && info.server.is_some() && info.auth_success == Some(true) {
            return Ok(());
        }
        self.log(ctx)
    }

    fn active(&self) -> bool {
        !self.stopped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_parsing_defaults_to_native() {
        assert_eq!(ZeekVersion::parse("native").unwrap(), ZeekVersion::Native);
        assert_eq!(ZeekVersion::parse("9").unwrap(), ZeekVersion::V9);
        assert_eq!(ZeekVersion::parse("v8").unwrap(), ZeekVersion::V8);
        assert!(ZeekVersion::parse("7").is_err());
        assert_eq!(ZeekVersion::default(), ZeekVersion::Native);
    }

    #[test]
    fn fingerprints_match_zeek() {
        assert_eq!(base64(b"any carnal pleas"), "YW55IGNhcm5hbCBwbGVhcw==");
        assert_eq!(base64(b"any carnal pleasu"), "YW55IGNhcm5hbCBwbGVhc3U=");
        let v9 = host_key_digest(ZeekVersion::V9, b"key");
        assert!(v9.starts_with("SHA256:") && v9.len() == 39);
        assert_eq!(host_key_digest(ZeekVersion::V8, b""), "d4:1d:8c:d9:8f:00:b2:04:e9:80:09:98:ec:f8:42:7e");
    }

    #[test]
    fn key_exchange_states() {
        assert_eq!(kex_state(ZeekVersion::V9, b"mlkem768x25519-sha256"), Some(State::KexEcc));
        // Native follows the newer release's knowledge.
        assert_eq!(kex_state(ZeekVersion::Native, b"mlkem768x25519-sha256"), Some(State::KexEcc));
        assert_eq!(kex_state(ZeekVersion::V8, b"mlkem768x25519-sha256"), None);
        assert_eq!(kex_state(ZeekVersion::V8, b"sntrup761x25519-sha512@openssh.com"), Some(State::KexEcc));
        assert_eq!(kex_state(ZeekVersion::V9, b"x25519-kyber-512r3-sha256-d00@amazon.com"), None);
    }

    #[test]
    fn an_endless_version_line_ends_the_analyzer() {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = super::super::Sink {
            local: Vec::new(),
            writer: super::super::writer::HourlyWriter::new(dir.path()),
            known_certs: Default::default(),
            summary: Default::default(),
            live: None,
        };
        let conn = super::super::ConnInfo { uid: "C1".into(), orig_h: [10, 0, 0, 1].into(), orig_p: 5000, resp_h: [10, 0, 0, 2].into(), resp_p: 22 };
        let mut ctx = Ctx { now: 1.0, conn: &conn, sink: &mut sink, size: 0 };
        let mut ssh = Ssh::new(ZeekVersion::Native, Features::default());
        // A line in many pieces still parses.
        for piece in [&b"SSH-2.0-"[..], b"Open", b"SSH_10.0\r", b"\n"] {
            ssh.deliver(&mut ctx, true, piece).unwrap();
        }
        assert!(ssh.active() && ssh.state[1] == State::KexInit && ssh.buffers[1].is_empty());
        for _ in 0..100 {
            ssh.deliver(&mut ctx, false, &[b'A'; 1400]).unwrap();
            assert!(ssh.buffers[0].len() <= MAX_VERSION_LINE);
        }
        assert!(!ssh.active() && ssh.buffers[0].is_empty());
    }

    #[test]
    fn only_the_byte_after_a_cr_is_part_of_the_line_end() {
        for (zeek, after) in [(ZeekVersion::Native, false), (ZeekVersion::V9, true)] {
            let dir = tempfile::tempdir().unwrap();
            let mut sink = super::super::Sink {
                local: Vec::new(),
                writer: super::super::writer::HourlyWriter::new(dir.path()),
                known_certs: Default::default(),
                summary: Default::default(),
                live: None,
            };
            let conn = super::super::ConnInfo { uid: "C1".into(), orig_h: [10, 0, 0, 1].into(), orig_p: 5000, resp_h: [10, 0, 0, 2].into(), resp_p: 22 };
            let mut ctx = Ctx { now: 1.0, conn: &conn, sink: &mut sink, size: 0 };
            let mut ssh = Ssh::new(zeek, Features::default());
            // A banner line that ends with a CR alone, then the version line that ends with an LF.
            ssh.deliver(&mut ctx, false, b"Welcome\rSSH-2.0-x\n").unwrap();
            assert!(ssh.state[0] == State::KexInit);
            assert_eq!(ssh.after_cr[0], after, "{zeek}");
        }
    }

    #[test]
    fn a_kexinit_can_come_before_the_other_version_line() {
        let packet = |body: &[u8]| {
            let padding = 8 - (body.len() + 5) % 8 + 4;
            [&((body.len() + 1 + padding) as u32).to_be_bytes()[..], &[padding as u8], body, &vec![0; padding]].concat()
        };
        let mut kexinit = [&[20][..], &[9; 16]].concat();
        for list in ["mlkem768x25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""] {
            kexinit.extend_from_slice(&(list.len() as u32).to_be_bytes());
            kexinit.extend_from_slice(list.as_bytes());
        }
        kexinit.extend_from_slice(&[0; 5]);
        let early = [&b"SSH-2.0-early\r\n"[..], &packet(&kexinit)].concat();
        for (zeek, first) in [(ZeekVersion::Native, true), (ZeekVersion::Native, false), (ZeekVersion::V9, true)] {
            let dir = tempfile::tempdir().unwrap();
            let mut sink = super::super::Sink {
                local: Vec::new(),
                writer: super::super::writer::HourlyWriter::new(dir.path()),
                known_certs: Default::default(),
                summary: Default::default(),
                live: None,
            };
            let conn = super::super::ConnInfo { uid: "C1".into(), orig_h: [10, 0, 0, 1].into(), orig_p: 5000, resp_h: [10, 0, 0, 2].into(), resp_p: 22 };
            let mut ctx = Ctx { now: 1.0, conn: &conn, sink: &mut sink, size: 0 };
            let mut ssh = Ssh::new(zeek, Features::default());
            ssh.deliver(&mut ctx, first, &early).unwrap();
            // Zeek ends its analyzer here.
            assert_eq!(ssh.active(), zeek == ZeekVersion::Native);
            ssh.deliver(&mut ctx, !first, &early).unwrap();
            let kex = ssh.info.as_ref().and_then(|info| info.kex_alg.clone());
            assert_eq!(kex.is_some(), zeek == ZeekVersion::Native, "{zeek} {first}");
            // What waits for a version line that never comes stays small.
            let mut ssh = Ssh::new(ZeekVersion::Native, Features::default());
            ssh.deliver(&mut ctx, first, &early).unwrap();
            for _ in 0..100 {
                ssh.deliver(&mut ctx, first, &[0; 1400]).unwrap();
            }
            assert!(!ssh.active() && ssh.buffers.iter().all(Vec::is_empty));
        }
    }

    #[test]
    fn algorithm_choice() {
        let client = name_list(ZeekVersion::V9, b"a,b,c");
        let server = name_list(ZeekVersion::V9, b"c,b");
        assert_eq!(find_alg(&client, &server), b"b");
        assert_eq!(find_alg(&client, &[]), b"Algorithm negotiation failed");
        assert_eq!(name_list(ZeekVersion::V8, b",a,,b"), vec![b"a".to_vec(), b"b".to_vec()]);
    }
}
