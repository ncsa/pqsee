# PQSee Overview: Find out how much of your network traffic uses post-quantum cryptography (PQC)

PQSee provides a set of scripts to measure PQC adoption across key network protocols: TLS, SSH, and DNSSEC. PQSee comes from research at the National Center for Supercomputing Applications (NCSA) and the FABRIC testbed. PQSee uses input from Zeek logs or raw packet capture. It tells you which algorithms are observed and how often they appeared. This allows organizations to build cryptographic inventories and establish baseline adoption metrics showing how and where quantum-safe algorithms are currently deployed.

Run our synthetic sample for practice, then try it on your network data. Once done, you can make comparisons with published adoption rates.

**New to PQSee? Start with the [Getting Started guide](src/getting-started/README.md).** It takes you from installation to your first adoption report. To see what you will end up with, look at the [example adoption report](src/getting-started/example-report.md).




# PQC Terms
These are the algorithm names you will see in the logs and in PQSee's output:

- **ML-KEM**, for key exchange. NIST standard FIPS 203. Appears in hybrids such as `X25519MLKEM768` (TLS) and `mlkem768x25519-sha256` (SSH). Early deployments used a pre-standard version, `X25519Kyber768Draft00`.
- **sntrup761**, for key exchange. Not a NIST standard. OpenSSH used it by default before switching to ML-KEM. Appears as `sntrup761x25519-sha512`.
- **ML-DSA (formerly Dilithium)**, for signatures. NIST standard FIPS 204.
- **SLH-DSA (formerly SPHINCS+)**, for signatures. NIST standard FIPS 205. 
- **Falcon**, for signatures. NIST's name for it is FN-DSA.

# What PQSee Looks For
PQSee checks these fields in Zeek logs against lists of known PQC algorithm names:

- **TLS key exchange:** the `curve` field in `ssl.log`. Examples: `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519Kyber768Draft00`
- **TLS certificate:** the `certificate.key_alg` and `certificate.sig_alg` fields in `x509.log`. Examples: `2.16.840.1.101.3.4.3.17` (ML-DSA-44), `ML-DSA-65`, `falcon512`
- **SSH key exchange:** the `kex_alg` field in `ssh.log`. Examples: `mlkem768x25519-sha256`, `sntrup761x25519-sha512`
- **SSH server host key:** the `host_key_alg` field in `ssh.log`. Examples: `ssh-mldsa44`, `mldsa-44-ecdsa-p256-sha256` (hybrid), `ssh-falcon512`, `ssh-sphincs-sha256-128f-robust`

The full lists are in [`src/campus_analysis/algorithms.py`](src/campus_analysis/algorithms.py). To recognize a new algorithm, add it there.

## Get started

The [Getting Started guide](src/getting-started/README.md) walks you through:

1. Installing PQSee and the tools it needs
2. Running it on a synthetic sample and reading the results
3. Running it on your own Zeek logs or a packet capture
4. Creating an adoption report and comparing it with published rates

## Known Limitations
- **DNSSEC is not measured.** PQSee covers TLS and SSH. Older DNS scripts (see [Older shell scripts](#older-shell-scripts)) match text patterns, so check their results against the DNSKEY or RRSIG records before you use them in an adoption estimate. See the [IANA DNSSEC algorithm registry](https://www.iana.org/assignments/dns-sec-alg-numbers/).
- **TLS 1.3 hides certificates.** TLS 1.3 encrypts the server's certificate, so Zeek cannot log it. `x509.log` mostly reflects TLS 1.2 and earlier traffic.
- **Older Zeek versions log PQC incorrectly.** Versions before 8.2.0 label the ML-DSA TLS signature codes (`0x0904`, `0x0905` and `0x0906`) as RSA-PSS, and do not log the key type or length of PQC certificates. These issues were reported to Zeek and have since been fixed, so use Zeek 8.2.0 or newer. Write-ups and synthetic packet captures that reproduce them are in [`src/zeek-pqc-poc`](src/zeek-pqc-poc). The write-ups were drafted with help from Gemini.


# PQC Signature Identifiers for Zeek

The keyword list of current PQC signatures in Zeek logs is provided below.

### 1. Transport Layer Security (TLS) / X.509 Certificates
TLS signature schemes and X.509 algorithm identifiers use separate registries. In TLS, ML-DSA-44, ML-DSA-65, and ML-DSA-87 use `0x0904`, `0x0905`, and `0x0906`, respectively. The field-based certificate report reads the public key and signature OIDs recorded by Zeek. [IANA TLS SignatureScheme registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme)

* **ASN.1 OIDs (for X.509 certificate validation fields):**
  * `2.16.840.1.101.3.4.3.17` (id-ml-dsa-44)
  * `2.16.840.1.101.3.4.3.18` (id-ml-dsa-65)
  * `2.16.840.1.101.3.4.3.19` (id-ml-dsa-87)
  * `1.3.9999.3.1` (Common academic/test identifier for Falcon-512)
  * `1.3.9999.3.4` (Common academic/test identifier for Falcon-1024)

### 2. Secure Shell (SSH)
Zeek records the selected key exchange in `kex_alg`, encryption in `cipher_alg`, and the server host key algorithm in `host_key_alg`.

* **Keywords for `ssh.log`:**
  * `mldsa-44-ecdsa-p256-sha256` (Hybrid ML-DSA)
  * `mldsa-65-ecdsa-p256-sha256`
  * `mldsa-87-ecdsa-p384-sha384`
  * `ssh-mldsa44` (Pure ML-DSA)
  * `ssh-mldsa65` (Pure ML-DSA)
  * `ssh-mldsa87` (Pure ML-DSA)
  * `ssh-falcon512` (Pure Falcon)
  * `ssh-falcon1024` (Pure Falcon)
  * `ssh-sphincs-shake256-128f-robust` (State-free hash-based signatures)
  * `ssh-sphincs-sha256-128f-robust` (State-free hash-based signatures)

### DNSSEC

The getting-started report measures TLS and SSH. The older DNS scripts search for text patterns and require independent validation against DNSKEY or RRSIG fields before use in an adoption estimate. [IANA DNSSEC algorithm registry](https://www.iana.org/assignments/dns-sec-alg-numbers/)

A detailed description of how Zeek parsed these PQC signatures can be found in the sub-directory [src/zeek-pqc-poc](src/zeek-pqc-poc). (Note, descriptions of these "bugs" were created with the help of Gemini and have since been reported to Zeek and fixed.)


## Sample data

A sample of processed data and statistics can be found in [data](data)

A sample of synthetic pcap data (containing PQC signatures) to test Zeek can be found in [src/zeek-pqc-poc](src/zeek-pqc-poc)

## Scripts structure

The analysis scripts are located in the [src/separated_scripts/](src/separated_scripts) directory:

### TLS / X.509
* [count_tls_pqc_signatures.sh](src/separated_scripts/count_tls_pqc_signatures.sh): Counts occurrences of TLS/X.509 PQC signatures.

### SSH
* [extract_ssh_pqc_signatures.sh](src/separated_scripts/extract_ssh_pqc_signatures.sh): Extracts SSH log entries containing PQC signature algorithms to `~/ssh-pqc-signatures.tsv`.
* [count_ssh_pqc_signatures.sh](src/separated_scripts/count_ssh_pqc_signatures.sh): Counts total SSH PQC signatures in the extracted TSV.
* [count_unique_host_key_alg.sh](src/separated_scripts/count_unique_host_key_alg.sh): Counts occurrences of each unique host key algorithm in the TSV.
* [count_unique_client_ip_prefix.sh](src/separated_scripts/count_unique_client_ip_prefix.sh): Summarizes client IP prefixes at the `/16` level.
* [print_host_key_alg.sh](src/separated_scripts/print_host_key_alg.sh): Prints host key algorithms for the SSH PQC connections.

### DNS
* [extract_dns_pqc_signatures.sh](src/separated_scripts/extract_dns_pqc_signatures.sh): Extracts DNS log entries containing DNSSEC PQC signatures or algorithm codes to `~/dns-pqc-signatures.tsv`.
* [count_dns_pqc_signatures.sh](src/separated_scripts/count_dns_pqc_signatures.sh): Counts total DNSSEC PQC signatures in the extracted TSV.

### Utility
* [count_non_comment.sh](src/separated_scripts/count_non_comment.sh): Counts the total number of non-comment records in any Zeek compressed logs.

# Project Background and Data Pipeline


![PQSee Pipeline](pipeline_v2.png)

# Publications

Please cite when refering to statistics of state of PQC adoption:

Sowa, Jakub, Bach Hoang, Advaith Yeluru, Steven Qie, Anita Nikolich, Ravishankar
Iyer, and Phuong Cao. "Post-quantum cryptography (pqc) network instrument:
Measuring pqc adoption rates and identifying migration pathways." In 2024 IEEE
International Conference on Quantum Computing and Engineering (QCE), vol. 1, pp.
1835-1846. IEEE, 2024. DOI
[10.1109/QCE60285.2024.00213](https://ieeexplore.ieee.org/abstract/document/10821264)

## BibTeX and citations

```
@inproceedings{sowa2024post,
  title={Post-quantum cryptography (pqc) network instrument: Measuring pqc adoption rates and identifying migration pathways},
  author={Sowa, Jakub and Hoang, Bach and Yeluru, Advaith and Qie, Steven and Nikolich, Anita and Iyer, Ravishankar and Cao, Phuong},
  booktitle={2024 IEEE International Conference on Quantum Computing and Engineering (QCE)},
  volume={1},
  pages={1835--1846},
  year={2024},
  organization={IEEE}
}
```

# Acknowledgements

This material is based upon work supported by the National Science Foundation
under Grant No. 2402940

Any opinions, findings, and conclusions or recommendations expressed in this
material are those of the author(s) and do not necessarily reflect the views of
the National Science Foundation.

![NSF Logo](https://nsf-gov-resources.nsf.gov/unified-nav/logo-desktop.png "NSF Logo")
