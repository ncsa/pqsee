# PQSee adoption report

The archives cover 2025-01-01.
This run uses the checkout's example directory (`data/sample`).

Adoption uses records with a recorded key exchange. Network counts use each record with observed PQC evidence once, even when several fields match.

## TLS

Hybrid key exchange among selected groups is **66.67% (2 of 3)**.
Among established sessions with a recorded group, the share is **50.00% (1 of 2)**.

### Most frequent negotiated cipher suites

| Cipher suite | Selected | Established |
|---|---:|---:|
| `TLS_AES_128_GCM_SHA256` | 3 | 2 |

### PQC observations by client network

| Client network | Records | PQC records | Established PQC records |
|---|---:|---:|---:|
| `192.0.0.0/16` | 2 | 1 | 1 |
| `198.51.0.0/16` | 1 | 1 | 0 |

## SSH

The hybrid key-exchange rate is **50.00% (2 of 4)**.
The share of PQC server host keys is **25.00% (1 of 4)**.

### Most frequent negotiated encryption algorithms

| Encryption | Records |
|---|---:|
| `aes256-ctr` | 2 |
| `aes128-ctr` | 1 |
| `chacha20-poly1305@openssh.com` | 1 |

### PQC observations by client network

| Client network | Records | PQC records |
|---|---:|---:|
| `192.0.0.0/16` | 4 | 2 |

## DNS

| Measure | Result |
|---|---|
| PQC adoption | Not measured |
| Cipher suites | Not applicable to DNSSEC, which uses signature algorithms |
| PQC records by client network | Not measured |

## Comparison with published baselines

| Sector and protocol | Published baseline | This input |
|---|---|---|
| Research and education · NCSA SSH | 0.029% (6,044 of 20,556,816 OpenSSH connections, 2023–24 study) | 50.00% (2 of 4) of all local SSH records used a recognized hybrid exchange |
| Industry · Cloudflare TLS | About 70% of visitor-to-Cloudflare browser HTTPS requests (September 2026) | 50.00% (1 of 2) of established local TLS sessions with a recorded group used a hybrid exchange |

NCSA observed sntrup761/X25519. The local SSH numerator also includes ML-KEM/X25519. Cloudflare weights HTTPS requests. PQSee counts TLS sessions, which can carry multiple requests. Compare like protocols and keep the dates, populations and units with each rate. [NCSA study, Fig. 2](https://arxiv.org/pdf/2408.00054) · [Cloudflare measurement](https://blog.cloudflare.com/post-quantum-visibility/) · [Cloudflare Radar](https://radar.cloudflare.com/post-quantum)
