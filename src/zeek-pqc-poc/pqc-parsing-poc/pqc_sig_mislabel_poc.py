#!/usr/bin/env python3
"""
PoC: Zeek PQC Signature Algorithm Mislabeling (Issue 2)
=======================================================
CVE Candidate: Zeek incorrectly labels ML-DSA TLS signature algorithms as RSA-PSS

Root cause:
  scripts/base/protocols/ssl/consts.zeek line 94-110
  The signature_algorithms table indexes by the LOW BYTE of the 2-byte codepoint only:
    [4] = "rsa_pss_sha256"   -> ML-DSA-44 = 0x0904 has low byte 0x04 -> "rsa_pss_sha256"
    [5] = "rsa_pss_sha384"   -> ML-DSA-65 = 0x0905 has low byte 0x05 -> "rsa_pss_sha384"
    [6] = "rsa_pss_sha512"   -> ML-DSA-87 = 0x0906 has low byte 0x06 -> "rsa_pss_sha512"

Attack impact:
  An attacker using post-quantum ML-DSA authentication will appear in Zeek's ssl.log
  as using RSA-PSS. PQC-specific detection rules will not fire. RSA audit rules may
  falsely trigger, masking the true algorithm in use.

Also demonstrates:
  - X25519MLKEM768 key share (group 4588) is present but Falcon/SLH-DSA groups missing
  - Large ML-KEM key share (1216 bytes) is correctly handled by KeyShareEntry (uint16 length)

Usage:
  python3 pqc_sig_mislabel_poc.py
  zeek -C -r pqc_mislabel.pcap base/protocols/ssl
  cat ssl.log | zeek-cut client_hello_ciphers signature_algorithms

Expected WRONG output in ssl.log:
  signature_algorithms: rsa_pss_sha256,rsa_pss_sha384,rsa_pss_sha512

Expected CORRECT output (after fix):
  signature_algorithms: ML-DSA-44,ML-DSA-65,ML-DSA-87
"""

import struct
import random
import sys

# ── PQC TLS signature algorithm codepoints ────────────────────────────────────
# IANA assigned (draft-ietf-tls-mldsa):
MLDSA44     = 0x0904   # ML-DSA-44  (NIST FIPS 204 Level 2)
MLDSA65     = 0x0905   # ML-DSA-65  (NIST FIPS 204 Level 3)
MLDSA87     = 0x0906   # ML-DSA-87  (NIST FIPS 204 Level 5)
# Draft values (draft-ietf-tls-westerbaan-falconsha2):
FALCON512   = 0xFE61   # Falcon-512
FALCON1024  = 0xFE62   # Falcon-1024
# Classic (for comparison):
ECDSA_SHA256   = 0x0403
ECDSA_SHA384   = 0x0503
RSA_PSS_SHA256 = 0x0804  # This is the REAL rsa_pss_sha256 codepoint
ED25519        = 0x0807

# ── Named groups (supported_groups extension) ─────────────────────────────────
X25519MLKEM768 = 4588   # draft-ietf-tls-ecdhe-mlkem (hybrid)
X25519         = 29
SECP256R1      = 23


def u8(v):  return struct.pack('!B', v)
def u16(v): return struct.pack('!H', v)
def u24(v): return struct.pack('!I', v)[1:]
def u32(v): return struct.pack('!I', v)
def ext(typ, data): return u16(typ) + u16(len(data)) + data


def build_client_hello():
    # ── signature_algorithms extension ────────────────────────────────────────
    # PQC algorithms listed first, then classic for fallback
    sig_algs = [MLDSA44, MLDSA65, MLDSA87, FALCON512, FALCON1024,
                RSA_PSS_SHA256, ECDSA_SHA256, ECDSA_SHA384, ED25519]
    sa_list = b''.join(u16(a) for a in sig_algs)
    sa_ext = u16(len(sa_list)) + sa_list   # algorithms_length + algorithms

    # ── supported_groups extension ────────────────────────────────────────────
    groups = [X25519MLKEM768, X25519, SECP256R1]
    groups_data = b''.join(u16(g) for g in groups)
    groups_ext = u16(len(groups_data)) + groups_data

    # ── key_share extension ────────────────────────────────────────────────────
    # X25519MLKEM768: 32 (X25519) + 1184 (ML-KEM-768 pubkey) = 1216 bytes
    mlkem_pubkey = bytes(random.randbytes(1216))
    ks_entry = u16(X25519MLKEM768) + u16(len(mlkem_pubkey)) + mlkem_pubkey
    ks_ext = u16(len(ks_entry)) + ks_entry   # key_shares_length + entry

    # ── supported_versions extension ─────────────────────────────────────────
    sv_ext = u8(2) + u16(0x0304)   # length=2, TLSv1.3=0x0304

    # ── assemble all extensions ───────────────────────────────────────────────
    extensions = (
        ext(13, sa_ext)       +  # signature_algorithms
        ext(10, groups_ext)   +  # supported_groups
        ext(51, ks_ext)       +  # key_share
        ext(43, sv_ext)       +  # supported_versions
        # server_name (SNI) for realism
        ext(0, u16(len(b'\x00\x0epqc.example.com') + 0) +
               u8(0) + u16(14) + b'pqc.example.com')
    )

    # ── ClientHello body ──────────────────────────────────────────────────────
    ciphers = u16(0x1301) + u16(0x1302)  # TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384
    session_id = b'\x00'                  # empty session ID
    ch = (
        u16(0x0303)                        +  # legacy_version = TLS 1.2
        bytes(4) + bytes(random.randbytes(28)) +  # gmt_unix_time + random
        session_id                         +
        u16(len(ciphers)) + ciphers        +
        b'\x01\x00'                        +  # compression_methods = [null]
        u16(len(extensions)) + extensions
    )

    # ── Handshake message ─────────────────────────────────────────────────────
    handshake = u8(0x01) + u24(len(ch)) + ch   # type=client_hello + length

    # ── TLS record ────────────────────────────────────────────────────────────
    return u8(0x16) + u16(0x0301) + u16(len(handshake)) + handshake


def build_server_hello_tls13():
    """Minimal TLS 1.3 ServerHello (triggering version negotiation in Zeek log)."""
    random_bytes = bytes(random.randbytes(32))
    session_id = bytes(32)  # echo client session ID (fake)

    cipher = u16(0x1301)

    sv_ext = u8(2) + u16(0x0304)  # supported_versions: TLS 1.3
    ks_ext = u16(X25519) + u16(32) + bytes(32)  # key_share: x25519 pubkey

    extensions = ext(43, sv_ext) + ext(51, ks_ext)
    sh = (
        u16(0x0303)                            +   # legacy_version
        random_bytes                           +
        u8(len(session_id)) + session_id       +
        cipher                                 +
        u8(0x00)                               +   # compression = null
        u16(len(extensions)) + extensions
    )

    handshake = u8(0x02) + u24(len(sh)) + sh
    return u8(0x16) + u16(0x0303) + u16(len(handshake)) + handshake


def write_pcap(filename, packets):
    """Write a minimal pcap file (linktype=228 = raw IPv4/IPv6, no Ethernet needed).
    Using linktype=101 (RAW) so we skip Ethernet framing.
    """
    PCAP_MAGIC   = 0xa1b2c3d4
    PCAP_VERSION = (2, 4)
    SNAPLEN      = 65535
    LINKTYPE_RAW = 101  # Raw IP

    with open(filename, 'wb') as f:
        # Global header
        f.write(struct.pack('!IHHiIII',
            PCAP_MAGIC, PCAP_VERSION[0], PCAP_VERSION[1],
            0, 0, SNAPLEN, LINKTYPE_RAW))

        for (src_ip, dst_ip, sport, dport, seq, ack_seq, tcp_flags, payload) in packets:
            ip_proto = 6  # TCP
            tcp_hdr = struct.pack('!HHIIBBHHH',
                sport, dport, seq, ack_seq,
                0x50,       # data offset = 5 (20 bytes), reserved=0
                tcp_flags,  # flags
                65535, 0, 0)  # window, checksum=0, urgent

            ip_hdr = struct.pack('!BBHHHBBH4s4s',
                0x45, 0,      # version+IHL, DSCP
                20 + 20 + len(payload),  # total length
                random.randint(1, 65535), 0,  # id, flags+frag
                64, ip_proto, 0,   # TTL, proto, checksum=0
                struct.pack('!4B', *[int(x) for x in src_ip.split('.')]),
                struct.pack('!4B', *[int(x) for x in dst_ip.split('.')]))

            frame = ip_hdr + tcp_hdr + payload
            ts_sec = 1700000000
            ts_usec = len(packets) * 100
            f.write(struct.pack('!IIII', ts_sec, ts_usec, len(frame), len(frame)))
            f.write(frame)


def main():
    output = 'pqc_mislabel.pcap'

    client_hello = build_client_hello()
    server_hello = build_server_hello_tls13()

    # Packet list: (src_ip, dst_ip, sport, dport, seq, ack, flags, payload)
    SYN     = 0x02
    SYNACK  = 0x12
    ACK     = 0x10
    PSHACK  = 0x18

    pkts = [
        # TCP 3-way handshake
        ('192.0.2.100', '192.0.2.1', 54321, 443, 1000, 0,    SYN,    b''),
        ('192.0.2.1',   '192.0.2.100', 443, 54321, 9000, 1001, SYNACK, b''),
        ('192.0.2.100', '192.0.2.1', 54321, 443, 1001, 9001, ACK,    b''),
        # TLS ClientHello
        ('192.0.2.100', '192.0.2.1', 54321, 443, 1001, 9001, PSHACK, client_hello),
        # TLS ServerHello
        ('192.0.2.1', '192.0.2.100', 443, 54321, 9001, 1001+len(client_hello), PSHACK, server_hello),
    ]

    write_pcap(output, pkts)
    print(f"[+] Written: {output} ({len(pkts)} packets)")
    print(f"[+] TLS ClientHello contains these PQC signature algorithm IDs:")
    print(f"    0x0904 (ML-DSA-44)  -> Zeek labels as: rsa_pss_sha256  [WRONG]")
    print(f"    0x0905 (ML-DSA-65)  -> Zeek labels as: rsa_pss_sha384  [WRONG]")
    print(f"    0x0906 (ML-DSA-87)  -> Zeek labels as: rsa_pss_sha512  [WRONG]")
    print(f"    0xFE61 (Falcon-512) -> Zeek labels as: unknown-254     [just unknown, not wrong]")
    print(f"    0x0804 (RSA-PSS-SHA256) -> Zeek labels as: rsa_pss_sha256 [correct]")
    print()
    print(f"[*] Run: zeek -C -r {output} base/protocols/ssl && cat ssl.log")
    print(f"[*] Look for 'signature_algorithms' column in ssl.log")


if __name__ == '__main__':
    main()
