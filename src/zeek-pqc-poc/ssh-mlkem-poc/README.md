# CVE Report: Zeek SSH ML-KEM Ciphertext Misidentification

**Type:** Logic Error / Semantic Mislabeling  
**Affected Component:** SSH Protocol Analyzer  
**Versions Affected:** Zeek 8.2.0-dev only (master branch as of March 2026)  
**Impact:** Log Integrity / Forensic Inaccuracy  
**Severity:** **Medium (CVSS 3.1: 4.3)**  
**Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N`

---

## 1. Description
In recent development versions of Zeek (8.2.0-dev), support for Post-Quantum Cryptography (PQC) key exchange algorithms (ML-KEM/Kyber) was added by mapping them to the legacy Elliptic Curve Cryptography (ECC) state machine (`KEX_ECC`).

While this mapping allows the packets to be parsed, it introduces a semantic error in the internal data handling and event generation. In a standard ECDH exchange, the server sends an ephemeral **public key**. In an ML-KEM (KEM-based) exchange, the server sends an encapsulated **ciphertext**. Zeek's parser continues to treat this server reply as a public key (`q_s`), logging it as such in internal structures and script-level events.

This mislabeling provides incorrect data to forensic analysts and security tools, which may attempt to process the ML-KEM ciphertext as if it were a geometric point on an elliptic curve.

## 2. Code Line Location
The mislabeling occurs in `src/analyzer/protocol/ssh/ssh-protocol.pac` where ML-KEM is assigned to the `KEX_ECC` state, and the subsequent message structure is used.

**File:** `src/analyzer/protocol/ssh/ssh-protocol.pac`
```pac
// ML-KEM is mapped to KEX_ECC
529:  if ( update_kex_state_if_startswith("mlkem", KEX_ECC) )

// The KEX_ECC state uses SSH2_ECC_REPLY
257:  SSH_MSG_KEX_ECDH_REPLY -> reply : SSH2_ECC_REPLY(length, is_orig);

// SSH2_ECC_REPLY labels the second field as q_s (public key)
268:  type SSH2_ECC_REPLY(length: uint32, is_orig: bool) = record {
269:  	k_s       : ssh_string;
270:  	q_s       : ssh_string;  // <--- [BUG] This is Ciphertext for ML-KEM
271:  	signature : ssh_string;
272:  };
```

## 3. Proof of Concept (PoC)
To reproduce the issue, run the provided `verify_mlkem_mismatch.sh` script.

### Result Analysis
When processing an ML-KEM handshake, the `ssh2_ecc_key` event is triggered. In a correct implementation, a new event (e.g., `ssh2_kem_ciphertext`) should be used, or the existing event should distinguish between key types.

**Observed behavior:**
*   `is_orig = F` (Server reply)
*   `q` (the data) contains a ~1088 byte blob (ML-KEM-768 ciphertext).
*   The data is labeled as an "ECC Public Key".

## 4. Remediation Recommendation
The SSH analyzer state machine should be updated to include a distinct `KEX_KEM` state for Post-Quantum algorithms. The corresponding reply structure should correctly label the server's contribution as `ciphertext` rather than `q_s` to maintain forensic integrity.
