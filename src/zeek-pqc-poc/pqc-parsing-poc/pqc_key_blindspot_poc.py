#!/usr/bin/env python3
"""
PoC: Zeek PQC Key Type / Key Length Blind Spot (Issue 1)
=========================================================
CVE Candidate: Zeek fails to log key_type and key_length for ML-DSA X.509 certificates

Root cause:
  src/file_analysis/analyzer/x509/X509.cc:192-237
  ParseCertificate() only handles EVP_PKEY_RSA / EVP_PKEY_DSA / EVP_PKEY_EC.
  For ML-DSA, Falcon, SLH-DSA keys, EVP_PKEY_base_id() returns a type not listed,
  so key_type (field 9) and key_length (field 10) are NEVER set.

  Additionally X509.cc:462 KeyLength() hits 'default: return 0' for PQC keys.

Requirements:
  - OpenSSL 3.5+ (ML-DSA native support added in 3.5.0)
  - zeek/zeek:8.0 container (or compiled Zeek with OpenSSL 3.5+)
  - python3, scapy optional (uses raw struct)

Usage:
  # Step 1: Generate ML-DSA certificate (requires OpenSSL 3.5+)
  openssl req -x509 -newkey mldsa44 -keyout mldsa44_key.pem \\
    -out mldsa44_cert.pem -days 365 -nodes \\
    -subj "/C=US/O=PQC-Test/CN=ml-dsa.example.com"

  # Step 2: Run this script with the generated cert
  python3 pqc_key_blindspot_poc.py mldsa44_cert.pem

  # Step 3: Analyze with Zeek
  zeek -C -r pqc_key_blindspot.pcap base/protocols/ssl base/files/x509

  # Step 4: Check x509.log - key_type and key_length will be EMPTY
  cat x509.log | zeek-cut key_type key_length sig_alg subject

Expected WRONG output (x509.log):
  key_type: -     (empty)
  key_length: -   (empty)
  sig_alg: id-ml-dsa-44  (OID name is logged correctly via i2t_ASN1_OBJECT)

Expected CORRECT output (after fix):
  key_type: mldsa44
  key_length: 1312  (ML-DSA-44 public key size in bytes * 8 = key bits)
"""

import struct
import sys
import os
import base64
import random


def load_cert_der(pem_path):
    """Load PEM cert and return raw DER bytes."""
    with open(pem_path, 'r') as f:
        pem = f.read()
    b64 = ''
    in_cert = False
    for line in pem.splitlines():
        if '-----BEGIN CERTIFICATE-----' in line:
            in_cert = True
            continue
        if '-----END CERTIFICATE-----' in line:
            break
        if in_cert:
            b64 += line.strip()
    return base64.b64decode(b64)


def build_tls_certificate(cert_der_bytes):
    """
    Build a TLS 1.2-style Certificate handshake message containing one cert.
    Format: cert_list_len(3) + [cert_len(3) + cert_data]
    """
    # SingleCertificate: length(3) + cert_data
    cert_entry = struct.pack('!I', len(cert_der_bytes))[1:] + cert_der_bytes  # 3-byte len

    # Certificate message: list_length(3) + entries
    cert_list = struct.pack('!I', len(cert_entry))[1:] + cert_entry  # 3-byte len

    # Handshake header: type(1) + length(3)
    handshake = b'\x0b' + struct.pack('!I', len(cert_list))[1:] + cert_list

    # TLS record: content_type(1) + version(2) + length(2)
    record = b'\x16' + b'\x03\x03' + struct.pack('!H', len(handshake)) + handshake
    return record


def build_minimal_tls12_handshake(cert_der_bytes):
    """
    Build a minimal TLS 1.2 handshake sequence:
      ServerHello -> Certificate
    This is enough for Zeek to trigger x509 file analysis on the cert.
    """
    # ServerHello (minimal TLS 1.2)
    server_random = bytes(32)
    session_id = b'\x00'
    cipher = b'\x00\x2f'   # TLS_RSA_WITH_AES_128_CBC_SHA (doesn't matter for our test)
    compression = b'\x00'
    sh_body = b'\x03\x03' + server_random + session_id + cipher + compression
    sh_hs = b'\x02' + struct.pack('!I', len(sh_body))[1:] + sh_body
    sh_record = b'\x16\x03\x03' + struct.pack('!H', len(sh_hs)) + sh_hs

    # Certificate message
    cert_record = build_tls_certificate(cert_der_bytes)

    return sh_record + cert_record


def build_client_hello_tls12():
    """Build a TLS 1.2 ClientHello so Zeek establishes the session."""
    random_bytes = bytes(32)
    session_id = b'\x00'
    ciphers = b'\x00\x2f'   # TLS_RSA_WITH_AES_128_CBC_SHA
    ciphers_len = struct.pack('!H', len(ciphers))
    compression = b'\x01\x00'
    # no extensions for simplicity
    ch = b'\x03\x03' + random_bytes + session_id + ciphers_len + ciphers + compression
    hs = b'\x01' + struct.pack('!I', len(ch))[1:] + ch
    return b'\x16\x03\x01' + struct.pack('!H', len(hs)) + hs


def write_pcap(filename, packets):
    """Write pcap with LINKTYPE_RAW (101)."""
    with open(filename, 'wb') as f:
        f.write(struct.pack('!IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for (src_ip, dst_ip, sport, dport, seq, ack_seq, flags, payload) in packets:
            ip_hdr = struct.pack('!BBHHHBBH4s4s',
                0x45, 0, 20 + 20 + len(payload),
                random.randint(1, 65535), 0, 64, 6, 0,
                bytes(int(x) for x in src_ip.split('.')),
                bytes(int(x) for x in dst_ip.split('.')))
            tcp_hdr = struct.pack('!HHIIBBHHH',
                sport, dport, seq, ack_seq, 0x50, flags, 65535, 0, 0)
            frame = ip_hdr + tcp_hdr + payload
            f.write(struct.pack('!IIII', 1700000000, 0, len(frame), len(frame)))
            f.write(frame)


def main():
    SYN = 0x02; SYNACK = 0x12; ACK = 0x10; PSHACK = 0x18

    if len(sys.argv) < 2:
        print("Usage: python3 pqc_key_blindspot_poc.py <mldsa_cert.pem>")
        print()
        print("Generate cert with:")
        print("  openssl req -x509 -newkey mldsa44 -keyout mldsa44_key.pem \\")
        print("    -out mldsa44_cert.pem -days 365 -nodes \\")
        print("    -subj '/CN=ml-dsa.example.com'")
        print()
        print("Requires OpenSSL >= 3.5.0")
        print("Generating synthetic placeholder PCAP without real cert...")
        # Generate a fake cert placeholder so script can still demo the structure
        cert_der = _make_fake_der_cert()
        output = 'pqc_key_blindspot_synthetic.pcap'
    else:
        pem_path = sys.argv[1]
        if not os.path.exists(pem_path):
            print(f"Error: {pem_path} not found")
            sys.exit(1)
        cert_der = load_cert_der(pem_path)
        output = 'pqc_key_blindspot.pcap'
        alg_name = 'unknown'
        try:
            # Try to get algorithm name from openssl
            import subprocess
            r = subprocess.run(['openssl', 'x509', '-in', pem_path, '-text', '-noout'],
                             capture_output=True, text=True)
            for line in r.stdout.splitlines():
                if 'Public Key Algorithm' in line or 'Signature Algorithm' in line:
                    alg_name = line.strip()
                    break
            print(f"[+] Certificate: {pem_path}")
            print(f"    {alg_name}")
            print(f"    DER size: {len(cert_der)} bytes")
        except Exception:
            pass

    client_hello = build_client_hello_tls12()
    server_payload = build_minimal_tls12_handshake(cert_der)

    pkts = [
        ('10.0.0.1', '10.0.0.2', 55001, 443, 1000, 0,    SYN,    b''),
        ('10.0.0.2', '10.0.0.1', 443, 55001, 8000, 1001, SYNACK, b''),
        ('10.0.0.1', '10.0.0.2', 55001, 443, 1001, 8001, ACK,    b''),
        ('10.0.0.1', '10.0.0.2', 55001, 443, 1001, 8001, PSHACK, client_hello),
        ('10.0.0.2', '10.0.0.1', 443, 55001, 8001, 1001+len(client_hello), PSHACK, server_payload),
    ]

    write_pcap(output, pkts)
    print(f"[+] Written: {output}")
    print()
    print("[!] Expected BUGS in Zeek x509.log:")
    print("    key_type:    -    (empty — should be 'mldsa44' or 'mldsa65' etc.)")
    print("    key_length:  -    (empty — should be 1312 / 1952 / 2592 bits)")
    print("    sig_alg:     id-ml-dsa-44   (OID name IS logged correctly)")
    print()
    print("[*] Run commands:")
    print(f"    zeek -C -r {output} base/protocols/ssl base/files/x509")
    print(f"    cat x509.log | zeek-cut subject key_type key_length sig_alg")


def _make_fake_der_cert():
    """
    Minimal fake DER-encoded X.509 cert with a PQC-looking structure.
    Not cryptographically valid — only for demonstrating the parsing path.
    For a real demo, use a genuine ML-DSA cert from OpenSSL 3.5+.
    """
    # OID for ML-DSA-44: 2.16.840.1.101.3.4.3.17 = 60 86 48 01 65 03 04 03 11
    # This is a minimal stub — OpenSSL's d2i_X509 will reject it.
    # Use the script with a real PEM for a valid demo.
    return b'\x30\x82\x01\x00' + b'\x00' * 256  # placeholder


if __name__ == '__main__':
    main()
