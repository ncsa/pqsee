# CVE Report: Zeek Post-Quantum Cryptography Parsing Vulnerabilities

**Product:** Zeek Network Security Monitor  
**Versions Affected:** ≤ 8.0.6 (current release)  
**Confirmed On:** Zeek 8.0.6 / zeek/zeek:8.0 Docker image  
**Researcher:** Security Research  
**Date:** 2026-04-03  
**Disclosure Type:** Responsible disclosure candidate  

---

## Summary

Zeek's TLS and X.509 analyzers contain two exploitable logic errors that cause **incorrect or missing logging** of Post-Quantum Cryptography (PQC) algorithms in TLS traffic. An attacker using NIST-standardized PQC signature algorithms (ML-DSA per FIPS 204) will appear in Zeek's logs as using classical RSA-PSS, defeating any PQC-specific security monitoring rules and masquerading as a different algorithm entirely.

Both vulnerabilities are remotely triggerable via a standard TLS handshake with no authentication or special privileges required.

---

## Vulnerability 1 — ML-DSA Signature Algorithms Mislabeled as RSA-PSS

### CVE ID
*Pending assignment*

### CVSS 3.1 Score

**6.5 MEDIUM**

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:H/A:N
```

| Metric | Value | Rationale |
|--------|-------|-----------|
| Attack Vector | Network (AV:N) | Triggered via any TLS handshake |
| Attack Complexity | Low (AC:L) | Just include PQC alg IDs in ClientHello |
| Privileges Required | None (PR:N) | No authentication needed |
| User Interaction | None (UI:N) | Passive — affects passive monitor |
| Scope | Changed (S:C) | Corrupts downstream SIEM/IDS that read Zeek logs |
| Confidentiality | None (C:N) | No data disclosed |
| Integrity | High (I:H) | Logs actively lie: ML-DSA appears as RSA-PSS |
| Availability | None (A:N) | No service disruption |

### Description

Zeek maps TLS signature algorithm codepoints to human-readable names using a single-byte lookup table that only considers the **low byte** of the 2-byte codepoint. IANA-assigned ML-DSA codepoints (draft-ietf-tls-mldsa) share their low byte with legacy RSA-PSS codepoints:

| PQC Codepoint | Low Byte | Zeek Label (WRONG) | Correct Label |
|--------------|----------|--------------------|---------------|
| 0x0904 (ML-DSA-44) | 0x04 | `rsa_pss_sha256` | `ML-DSA-44` |
| 0x0905 (ML-DSA-65) | 0x05 | `rsa_pss_sha384` | `ML-DSA-65` |
| 0x0906 (ML-DSA-87) | 0x06 | `rsa_pss_sha512` | `ML-DSA-87` |

### Vulnerable Code

**File:** `scripts/base/protocols/ssl/consts.zeek`, lines 94–110

```zeek
# VULNERABLE: indexes by SignatureAlgorithm byte only (low byte of 2-byte codepoint)
const signature_algorithms: table[count] of string = {
    [0] = "anonymous",
    [1] = "rsa",
    [2] = "dsa",
    [3] = "ecdsa",
    [4] = "rsa_pss_sha256",   # ← LOW BYTE 0x04 — SHARED WITH ML-DSA-44 (0x0904)
    [5] = "rsa_pss_sha384",   # ← LOW BYTE 0x05 — SHARED WITH ML-DSA-65 (0x0905)
    [6] = "rsa_pss_sha512",   # ← LOW BYTE 0x06 — SHARED WITH ML-DSA-87 (0x0906)
    [7] = "ed25519",
    [8] = "ed448",
    ...
} &default=function(i: count):string { return fmt("unknown-%d", i); };
```

**Root cause:** `SSL::SignatureAndHashAlgorithm` splits the 2-byte TLS codepoint into separate `HashAlgorithm` (high byte) and `SignatureAlgorithm` (low byte) fields. The lookup table only uses `SignatureAlgorithm` (low byte). For TLS 1.3+ PQC algorithms, both bytes together form an opaque identifier — the decomposition is semantically incorrect.

### Impact

A threat actor who uses ML-DSA-authenticated TLS connections will appear in Zeek's `ssl.log` as using `rsa_pss_sha256`, `rsa_pss_sha384`, or `rsa_pss_sha512`:
1. **Security rules tuned for PQC detection** (e.g., "alert on unknown quantum-safe ciphersuites") will not fire
2. **RSA-PSS audit rules** may generate false positives unrelated to actual RSA traffic
3. **Post-incident forensics** will show incorrect algorithm data, obscuring the attacker's true capabilities

### PoC: `pqc_sig_mislabel_poc.py`

```
python3 pqc_sig_mislabel_poc.py
zeek -C -r pqc_mislabel.pcap base/protocols/ssl log_sigalgs.zeek
```

**Actual Zeek output (confirmed on Zeek 8.0.6):**

```
[PQC-PoC] TLS ClientHello signature_algorithms from 192.0.2.100:54321/tcp
  Codepoint   Hash      Sig (Zeek lookup)               Correct Label                   MISMATCH?
  ----------  --------  ------------------------------  ------------------------------  ---------
  0x0904      h=0x09   rsa_pss_sha256                  ML-DSA-44                       *** BUG ***
  0x0905      h=0x09   rsa_pss_sha384                  ML-DSA-65                       *** BUG ***
  0x0906      h=0x09   rsa_pss_sha512                  ML-DSA-87                       *** BUG ***
  0xfe61      h=0xfe   unknown-97                      Falcon-512                      ok (unknown)
  0x0804      h=0x08   rsa_pss_sha256                  rsa_pss_sha256                  ok
  0x0807      h=0x08   ed25519                         ed25519                         ok
```

### Suggested Fix

Replace the low-byte-only lookup with a full 2-byte codepoint lookup:

```zeek
# scripts/base/protocols/ssl/consts.zeek

# Map full 16-bit TLS SignatureScheme codepoints (RFC 8446 Table 4, IANA TLS)
const signature_schemes: table[count] of string = {
    # TLS 1.2 legacy (hash byte = 0x00-0x06)
    [0x0201] = "rsa_pkcs1_sha1",
    [0x0401] = "rsa_pkcs1_sha256",
    [0x0501] = "rsa_pkcs1_sha384",
    [0x0601] = "rsa_pkcs1_sha512",
    [0x0203] = "ecdsa_sha1",
    [0x0403] = "ecdsa_secp256r1_sha256",
    [0x0503] = "ecdsa_secp384r1_sha384",
    [0x0603] = "ecdsa_secp521r1_sha512",
    # TLS 1.3 defined schemes (RFC 8446)
    [0x0804] = "rsa_pss_rsae_sha256",
    [0x0805] = "rsa_pss_rsae_sha384",
    [0x0806] = "rsa_pss_rsae_sha512",
    [0x0807] = "ed25519",
    [0x0808] = "ed448",
    [0x0809] = "rsa_pss_pss_sha256",
    [0x080a] = "rsa_pss_pss_sha384",
    [0x080b] = "rsa_pss_pss_sha512",
    # PQC: ML-DSA (NIST FIPS 204 / draft-ietf-tls-mldsa)
    [0x0904] = "ML-DSA-44",
    [0x0905] = "ML-DSA-65",
    [0x0906] = "ML-DSA-87",
    # PQC: Falcon (draft-ietf-tls-westerbaan-falconsha2)
    [0xFE61] = "Falcon-512",
    [0xFE62] = "Falcon-1024",
    # PQC: SLH-DSA / SPHINCS+ (draft-ietf-tls-slhdsa)
    [0x0B01] = "SLH-DSA-SHA2-128s",
    [0x0B02] = "SLH-DSA-SHA2-128f",
    [0x0B03] = "SLH-DSA-SHA2-192s",
    [0x0B04] = "SLH-DSA-SHA2-256s",
} &default=function(i: count):string { return fmt("unknown-0x%04x", i); };
```

The `ssl_extension_signature_algorithm` event handler and the `SignatureAndHashAlgorithm` record should also be updated to pass the full 16-bit scheme value to the lookup.

---

## Vulnerability 2 — ML-DSA / PQC Key Type and Key Length Not Logged in X.509

### CVE ID
*Pending assignment*

### CVSS 3.1 Score

**5.3 MEDIUM**

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N
```

| Metric | Value | Rationale |
|--------|-------|-----------|
| Attack Vector | Network (AV:N) | Triggered by any TLS connection presenting a PQC cert |
| Attack Complexity | Low (AC:L) | Any valid ML-DSA/Falcon cert is sufficient |
| Privileges Required | None (PR:N) | No authentication needed |
| User Interaction | None (UI:N) | Passive monitor |
| Scope | Unchanged (S:U) | Affects x509.log of same Zeek instance |
| Confidentiality | None (C:N) | No data disclosed |
| Integrity | Low (I:L) | Log fields silently missing (empty vs wrong) |
| Availability | None (A:N) | No service disruption |

### Description

`X509::ParseCertificate()` in `X509.cc` determines the key type and key length of an X.509 certificate's public key by checking `EVP_PKEY_base_id()` against three known types: `EVP_PKEY_RSA`, `EVP_PKEY_DSA`, `EVP_PKEY_EC`. For any other key type — including the ML-DSA, Falcon, and SLH-DSA algorithms natively supported by OpenSSL ≥ 3.5 — the code falls through without setting either field.

OpenSSL 3.5.0 (released 2025) added native support for ML-DSA-44/65/87. Zeek containers built against OpenSSL 3.5+ (e.g., zeek/zeek:8.0 on RHEL 10) will successfully parse ML-DSA X.509 certificates, yet silently omit the key metadata.

### Vulnerable Code

**File:** `src/file_analysis/analyzer/x509/X509.cc`, lines 192–237

```cpp
// VULNERABLE: key_type (field 9) and key_length (field 10) never set for PQC keys
EVP_PKEY* pkey = X509_extract_key(ssl_cert);
if ( pkey != nullptr ) {
    if ( EVP_PKEY_base_id(pkey) == EVP_PKEY_DSA )
        pX509Cert->Assign(9, "dsa");
    else if ( EVP_PKEY_base_id(pkey) == EVP_PKEY_RSA ) {
        pX509Cert->Assign(9, "rsa");
        // ... RSA-specific handling
    }
#ifndef OPENSSL_NO_EC
    else if ( EVP_PKEY_base_id(pkey) == EVP_PKEY_EC ) {
        pX509Cert->Assign(9, "ecdsa");
        pX509Cert->Assign(12, KeyCurve(pkey));
    }
#endif
    // ↑ Falls through here for ML-DSA, Falcon, SLH-DSA, etc.
    // Fields 9 (key_type) and 10 (key_length) are NEVER set.
    EVP_PKEY_free(pkey);
}
```

**File:** `src/file_analysis/analyzer/x509/X509.cc`, lines 462–530

```cpp
unsigned int X509::KeyLength(EVP_PKEY* key) {
    switch ( EVP_PKEY_base_id(key) ) {
        case EVP_PKEY_RSA:   { /* ... */ }
        case EVP_PKEY_DSA:   { /* ... */ }
        case EVP_PKEY_EC:    { /* ... */ }
        default: return 0;   // ← SILENT FAILURE for all PQC key types
    }
}
```

### Impact

When Zeek processes a TLS connection where the server presents an ML-DSA, Falcon, or SLH-DSA X.509 certificate:

1. `x509.log` fields `certificate.key_type` and `certificate.key_length` will be **empty** (`-`)
2. Security policies relying on `certificate.key_type` (e.g., "enforce minimum RSA key length") will silently fail to evaluate — they see no key type, not a violation
3. The correct algorithm name is logged in `certificate.key_alg` (via OpenSSL's `i2t_ASN1_OBJECT`), but without `key_type` and `key_length`, Zeek's cert chain validation scripts are partially blind

### PoC: `pqc_key_blindspot_poc.py`

Requirements: OpenSSL 3.5+ (available on zeekdev, in zeek/zeek:8.0 container on RHEL 10)

```bash
# Generate ML-DSA-44 certificate
openssl req -x509 -newkey mldsa44 -keyout mldsa44_key.pem \
    -out mldsa44_cert.pem -days 365 -nodes \
    -subj '/C=US/O=PQC-Test/CN=ml-dsa.example.com'

# Build PCAP with TLS Certificate message
python3 pqc_key_blindspot_poc.py mldsa44_cert.pem

# Analyze with Zeek
zeek -C -r pqc_key_blindspot.pcap base/protocols/ssl base/files/x509
```

**Actual Zeek x509.log output (confirmed on Zeek 8.0.6 / OpenSSL 3.5.1):**

```
certificate.subject:    CN=ml-dsa.example.com,O=PQC-Test,C=US
certificate.key_alg:    ML-DSA-44     ← CORRECT (OpenSSL knows the OID)
certificate.sig_alg:    ML-DSA-44     ← CORRECT
certificate.key_type:   -             ← EMPTY (bug — should be "mldsa44")
certificate.key_length: -             ← EMPTY (bug — should be 1312)
```

The ML-DSA-44 public key is 1312 bytes (10,496 bits). Zeek logs neither the type nor the size.

### Suggested Fix

**`src/file_analysis/analyzer/x509/X509.cc` — ParseCertificate() addition:**

```cpp
// Add after the EC branch, before EVP_PKEY_free():
#if OPENSSL_VERSION_NUMBER >= 0x30500000L  // OpenSSL 3.5+
else {
    // Generic PQC / unknown key type: use OpenSSL algorithm name
    const char* algo_name = OBJ_nid2sn(EVP_PKEY_get_base_id(pkey));
    if ( algo_name )
        pX509Cert->Assign(9, algo_name);
    // Report raw key size in bytes * 8 as key_length
    size_t raw_pub_len = 0;
    if ( EVP_PKEY_get_raw_public_key(pkey, nullptr, &raw_pub_len) == 1 && raw_pub_len > 0 )
        pX509Cert->Assign(10, static_cast<uint32_t>(raw_pub_len * 8));
}
#endif
```

**`src/file_analysis/analyzer/x509/X509.cc` — KeyLength() addition:**

```cpp
default: {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    // PQC keys: report raw public key size in bits
    size_t raw_len = 0;
    if ( EVP_PKEY_get_raw_public_key(key, nullptr, &raw_len) == 1 )
        return static_cast<unsigned int>(raw_len * 8);
#endif
    return 0;
}
```

---

## Additional Findings (Lower Severity)

### Finding 3 — TLS 1.3 Per-Certificate Extensions Not Parsed (Latent)

**Severity:** Low (CVSS 3.1: 3.7)  
**File:** `src/analyzer/protocol/ssl/spicy/SSL.spicy:1830–1835`

RFC 8446 §4.4.2 defines `CertificateEntry` as:
```
cert_data_length(3) + cert_data + extensions_length(2) + extensions
```
Zeek's `SingleCertificate` only parses `length(3) + cert(length)`, missing the trailing extensions. TLS 1.3 Certificate messages are normally encrypted (making this moot for passive monitoring), but if session keys are available (e.g., via NSS key log), Zeek will misparse TLS 1.3 cert chains that include per-cert extensions. RFC 8879 certificate compression — proposed for PQC to reduce 50KB SLH-DSA cert sizes — uses exactly this extension mechanism.

### Finding 4 — Missing PQC Named Groups in supported_groups Table

**Severity:** Informational  
**File:** `scripts/base/protocols/ssl/consts.zeek` (supported_groups table)

Only `X25519MLKEM768` (4588) is named. Missing: `SecP384r1MLKEM1024` (4590, draft-ietf-tls-ecdhe-mlkem), pure ML-KEM groups, and future hybrid groups. These appear as `unknown-NNNN` in ssl.log.

---

## Environment

| Component | Version |
|-----------|---------|
| Zeek | 8.0.6 |
| Container | zeek/zeek:8.0 |
| Host OS | RHEL 10 (Linux 6.12) |
| OpenSSL (in container) | 3.5.1 (ML-DSA native) |
| OpenSSL (researcher local) | 3.6.1 |

---

## Timeline

| Date | Event |
|------|-------|
| 2026-04-03 | Vulnerabilities discovered and verified |
| 2026-04-03 | PoC scripts developed and confirmed |
| TBD | Reported to security@zeek.org |
| TBD | CVE ID assigned |
| TBD | Fix released |

---

## Proof of Concept Files

| File | Purpose |
|------|---------|
| `pqc_sig_mislabel_poc.py` | Generates TLS ClientHello PCAP with ML-DSA signature algorithm IDs |
| `pqc_key_blindspot_poc.py` | Generates TLS Certificate PCAP with real ML-DSA-44 cert |
| `log_sigalgs.zeek` | Zeek script showing the mislabeling side-by-side |
| `pqc_mislabel.pcap` | Pre-generated PCAP for Issue 1 |
| `pqc_key_blindspot.pcap` | Pre-generated PCAP for Issue 2 (requires running gen step) |

---

## References

- NIST FIPS 204 — Module-Lattice-Based Digital Signature Standard (ML-DSA): https://doi.org/10.6028/NIST.FIPS.204
- draft-ietf-tls-mldsa — TLS 1.3 ML-DSA: https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/
- draft-ietf-tls-ecdhe-mlkem — X25519MLKEM768 hybrid KEM: https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/
- RFC 8879 — TLS Certificate Compression: https://www.rfc-editor.org/rfc/rfc8879
- OpenSSL 3.5 release notes (ML-DSA support): https://www.openssl.org/news/openssl-3.5-notes.html
- Zeek source, X509.cc: `src/file_analysis/analyzer/x509/X509.cc`
- Zeek source, SSL consts: `scripts/base/protocols/ssl/consts.zeek`
