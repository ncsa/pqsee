# PQSee PQC catalog

The [**sovereign PQC** tables](#sovereign-pqc-signatures) list key exchange and signature algorithms by country and program. In the [sample analysis](src/getting-started/DETAILS.md#3-algorithms-and-fields-that-zeek-does-not-log), `pqsee analyze --extended` identifies SMAUG-T and HAETAE by their TLS code points. For an unlisted identifier, a matching key or signature size suggests a candidate but cannot confirm the algorithm.

<!-- Generated from the PQSee identifier catalog. Do not edit by hand. -->

[![World map of national post-quantum algorithms. The catalog marks identifiers as sovereign for Japan, South Korea and China. The United States has the entries credited to NIST. Russia has candidates without identifiers. Germany, France, the Netherlands and Czechia include FrodoKEM in national guidance.](assets/sovereign-map.svg)](#sovereign-pqc-signatures)

The PQSee catalog names 1331 identifiers of 50 algorithm families: TLS groups, signature schemes and cipher suites, X.509 object identifiers, SSH key exchange and host key names, and DNSSEC algorithm numbers. Of these, 35 identifiers of 5 families (GOST, SM2, SM3, SM4, bign) are classical algorithms of national programs, which `pqsee` reports apart from PQC. `pqsee` matches what it reads from packets and logs against this catalog. The catalog is the file [`pqc-identifiers.csv`](src/pqsee-rs/data/pqc-identifiers.csv), with a link in each row to the document that assigns the identifier. The counts are catalog rows. Most rows are one identifier; some cover a range of codes or an arc of object identifiers, and some of these also contain identifiers that have their own row. Each row of a sovereign algorithm is one identifier.

[![The PQSee catalog by protocol, type, algorithm family, origin and status](pqc-catalog.png)](docs/pdf/pqc-catalog.pdf)

*Each row is an algorithm family, and each number counts identifiers of the catalog. The color of a protocol cell is the status of its identifiers. [`pqc-catalog.pdf`](docs/pdf/pqc-catalog.pdf) is the same figure as a PDF.*

## Old, pending, unsure and unknown identifiers

- **Old** (369 identifiers): obsolete. A newer identifier replaced it, or the algorithm was dropped. Only old software still uses it.
- **IANA pending** (31 identifiers): an active IETF draft asks IANA to register the identifier, and IANA has not done so yet. The number or name can still change.
- **Unsure** (72 identifiers): different projects or releases gave the same identifier to different algorithms. PQSee prints the name in this catalog, but the identifier alone does not prove which algorithm is in use. Check the key and signature sizes. We label only the conflicts that we found; other private-use identifiers can conflict too.
- **Unknown**: seen in traffic, but no document that we know assigns it. Unknown identifiers have no row in this catalog. Reports show them as `unknown-<number>`, `(unlisted)` or a bare OID, and `pqsee analyze --extended` lists them in `extended-unlisted.csv`.

The columns `label` and `note` of the CSV file hold the same labels.

**Unsure identifiers**

| Protocol | Identifier | Name in this catalog | Status | Conflict |
| --- | --- | --- | --- | --- |
| TLS key exchange group | [`0xFE30`](https://github.com/cloudflare/go/blob/cf/src/crypto/tls/cfkem.go) | X25519Kyber512Draft00 (Cloudflare) / p521_frodo1344aes (OQS) | experimental, **unsure** | Two algorithms share this number |
| TLS key exchange group | [`0xFE31`](https://github.com/cloudflare/go/blob/cf/src/crypto/tls/cfkem.go) | X25519Kyber768Draft00Old (Cloudflare) / frodo1344shake (OQS) | experimental, **unsure** | Two algorithms share this number |
| TLS key exchange group | [`0xFE32`](https://github.com/cloudflare/go/blob/cf/src/crypto/tls/cfkem.go) | P256Kyber768Draft00 (Cloudflare) / p521_frodo1344shake (OQS) / CECPQ2b (BoringSSL 2019) | experimental, **unsure** | Three algorithms share this number |
| TLS key exchange group | [`0xFE45`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_hqc5 (OQS) | experimental, **unsure** | Also smaug_t1 (SMAUG-T) in the KpqC oqs-provider fork |
| TLS key exchange group | [`0x0206`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | bike1l1cpa (OQS NIST round 2) | **old** (obsolete), **unsure** | Also frodo976aes (FrodoKEM) in OQS-OpenSSL 1.1.1 of 2018-11 |
| TLS key exchange group | [`0x0207`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | bike1l3cpa (OQS NIST round 2) | **old** (obsolete), **unsure** | Also frodo976cshake (FrodoKEM) in OQS-OpenSSL 1.1.1 of 2018-11 |
| TLS key exchange group | [`0x020F`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber512 (OQS NIST round 2) | **old** (obsolete), **unsure** | Also bike3l3 (BIKE) in OQS-OpenSSL 1.1.1 of 2018-11 |
| TLS key exchange group | [`0x0210`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber768 (OQS NIST round 2) | **old** (obsolete), **unsure** | Also bike3l5 (BIKE) in OQS-OpenSSL 1.1.1 of 2018-11 |
| TLS key exchange group | [`0x0211`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber1024 (OQS NIST round 2) | **old** (obsolete), **unsure** | Also newhope512cca (NewHope) in OQS-OpenSSL 1.1.1 of 2018-11 |
| TLS key exchange group | [`0x0229`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber90s512 (OQS NIST round 2) | **old** (obsolete), **unsure** | Also saber_saber (SABER) in OQS-OpenSSL 1.1.1 of 2018-11 |
| TLS key exchange group | [`0x022A`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber90s768 (OQS NIST round 2) | **old** (obsolete), **unsure** | Also saber_fire_saber (SABER) in OQS-OpenSSL 1.1.1 of 2018-11 |
| TLS key exchange group | [`0x2F37`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | x25519_bikel1 (OQS NIST round 3) | **old** (obsolete), **unsure** | Also hqc256_3_cca2 hybrid (HQC) in OQS-OpenSSL 1.1.1 of 2020-08 |
| TLS key exchange group | [`0x0216`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | ntru_hps4096821 (OQS 2022-08) / kyber512 (OQS 2018-11) | **old** (obsolete), **unsure** | Also kyber512 (Kyber) in OQS 2018-11 |
| TLS key exchange group | [`0x0217`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | ntru_hrss701 (OQS 2022-08) / kyber768 (OQS 2018-11) | **old** (obsolete), **unsure** | Also kyber768 (Kyber) in OQS 2018-11 |
| TLS key exchange group | [`0x0218`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | lightsaber (OQS 2022-08) / kyber1024 (OQS 2018-11) | **old** (obsolete), **unsure** | Also kyber1024 (Kyber) in OQS 2018-11 |
| TLS key exchange group | [`0x0219`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | saber (OQS 2022-08) / ledakem_C1_N02 (OQS 2018-11) | **old** (obsolete), **unsure** | Also ledakem_C1_N02 (LEDAcrypt) in OQS 2018-11 |
| TLS key exchange group | [`0x021A`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | firesaber (OQS 2022-08) / ledakem_C1_N03 (OQS 2018-11) | **old** (obsolete), **unsure** | Also ledakem_C1_N03 (LEDAcrypt) in OQS 2018-11 |
| TLS key exchange group | [`0x021B`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | sidhp434 (OQS 2022-01) / ledakem_C1_N04 (OQS 2018-11) | **old** (obsolete), **unsure** | Also ledakem_C1_N04 (LEDAcrypt) in OQS 2018-11 |
| TLS key exchange group | [`0x021C`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | sidhp503 (OQS 2022-01) / ledakem_C3_N02 (OQS 2018-11) | **old** (obsolete), **unsure** | Also ledakem_C3_N02 (LEDAcrypt) in OQS 2018-11 |
| TLS key exchange group | [`0x021D`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | sidhp610 (OQS 2022-01) / ledakem_C3_N03 (OQS 2018-11) | **old** (obsolete), **unsure** | Also ledakem_C3_N03 (LEDAcrypt) in OQS 2018-11 |
| TLS key exchange group | [`0x021E`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | sidhp751 (OQS 2022-01) / ledakem_C3_N04 (OQS 2018-11) | **old** (obsolete), **unsure** | Also ledakem_C3_N04 (LEDAcrypt) in OQS 2018-11 |
| TLS key exchange group | [`0x021F`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | sikep434 (OQS 2022-01) / ledakem_C5_N02 (OQS 2018-11) | **old** (obsolete), **unsure** | Also ledakem_C5_N02 (LEDAcrypt) in OQS 2018-11 |
| TLS key exchange group | [`0x0222`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | sikep751 (OQS 2022-01) / lima_2p_1024_cca (OQS 2018-11) | **old** (obsolete), **unsure** | Also lima_2p_1024_cca (LIMA) in OQS 2018-11 |
| TLS key exchange group | [`0x0232`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | sntrup653 (OQS 2022-08) / hqc128_1_cca2 (OQS 2020-08) | **old** (obsolete), **unsure** | Also hqc128_1_cca2 (HQC) in OQS 2020-08 |
| TLS key exchange group | [`0x0233`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | sntrup761 (OQS 2022-08) / hqc192_1_cca2 (OQS 2020-08) | **old** (obsolete), **unsure** | Also hqc192_1_cca2 (HQC) in OQS 2020-08 |
| TLS key exchange group | [`0x0234`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | sntrup857 (OQS 2022-08) / hqc192_2_cca2 (OQS 2020-08) | **old** (obsolete), **unsure** | Also hqc192_2_cca2 (HQC) in OQS 2020-08 |
| TLS key exchange group | [`0x0241`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | bikel1 (OQS 0.8) / ntrulpr1277 (OQS 2022-08) | **old** (obsolete), **unsure** | Also ntrulpr1277 (NTRU Prime) in OQS 2022-08 |
| TLS key exchange group | [`0x0242`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | bikel3 (OQS 0.8) / sntrup1277 (OQS 2022-08) | **old** (obsolete), **unsure** | Also sntrup1277 (NTRU Prime) in OQS 2022-08 |
| TLS key exchange group | [`0x0245`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | hqc192 (OQS 0.8) / ntru_hps40961229 (OQS 2022-08) | **old** (obsolete), **unsure** | Also ntru_hps40961229 (NTRU) in OQS 2022-08 |
| TLS key exchange group | [`0x0246`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | hqc256 (OQS 0.8) / ntru_hrss1373 (OQS 2022-08) | **old** (obsolete), **unsure** | Also ntru_hrss1373 (NTRU-HRSS) in OQS 2022-08 |
| TLS key exchange group | [`0x0300`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo640aes (OQS 2019-10) / p256_sike503 (OQS 2018-11) | **old** (obsolete), **unsure** | Also p256_sike503 (SIKE) in OQS 2018-11 |
| TLS key exchange group | [`0x0301`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo640shake (OQS 2019-10) / p256_sidh503 (OQS 2018-11) | **old** (obsolete), **unsure** | Also p256_sidh503 (SIDH) in OQS 2018-11 |
| TLS key exchange group | [`0x0304`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo1344aes (OQS 2019-10) / p256_bike1l1 (OQS 2018-11) | **old** (obsolete), **unsure** | Also p256_bike1l1 (BIKE) in OQS 2018-11 |
| TLS key exchange group | [`0x0305`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo1344shake (OQS 2019-10) / p256_bike2l1 (OQS 2018-11) | **old** (obsolete), **unsure** | Also p256_bike2l1 (BIKE) in OQS 2018-11 |
| TLS key exchange group | [`0x0307`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_bike1l3 (OQS 2019-10) / p256_newhope512cca (OQS 2018-11) | **old** (obsolete), **unsure** | Also p256_newhope512cca (NewHope) in OQS 2018-11 |
| TLS key exchange group | [`0x0309`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_bike2l1 (OQS 2019-10) / p256_kyber512 (OQS 2018-11) | **old** (obsolete), **unsure** | Also p256_kyber512 (Kyber) in OQS 2018-11 |
| TLS key exchange group | [`0x030A`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_bike2l3 (OQS 2019-10) / p256_ledakem_C1_N02 (OQS 2018-11) | **old** (obsolete), **unsure** | Also p256_ledakem_C1_N02 (LEDAcrypt) in OQS 2018-11 |
| TLS key exchange group | [`0x030B`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_bike2l5 (OQS 2019-10) / p256_ledakem_C1_N03 (OQS 2018-11) | **old** (obsolete), **unsure** | Also p256_ledakem_C1_N03 (LEDAcrypt) in OQS 2018-11 |
| TLS key exchange group | [`0x030C`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_bike3l1 (OQS 2019-10) / p256_ledakem_C1_N04 (OQS 2018-11) | **old** (obsolete), **unsure** | Also p256_ledakem_C1_N04 (LEDAcrypt) in OQS 2018-11 |
| TLS key exchange group | [`0x2F2F`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | p256_ntrulpr653 (OQS 2022-08) / p256_babybearephem (OQS 2020-08) | **old** (obsolete), **unsure** | Also p256_babybearephem (ThreeBears) in OQS 2020-08 |
| TLS key exchange group | [`0x2F30`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2021-08/ssl/t1_lib.c) | p384_ntrulpr761 (OQS 2021-08) / p384_mamabearephem (OQS 2020-08) | **old** (obsolete), **unsure** | Also p384_mamabearephem (ThreeBears) in OQS 2020-08 |
| TLS key exchange group | [`0x2F31`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | p384_ntrulpr857 (OQS 2022-08) / p521_papabearephem (OQS 2020-08) | **old** (obsolete), **unsure** | Also p521_papabearephem (ThreeBears) in OQS 2020-08 |
| TLS key exchange group | [`0x2F32`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | p256_sntrup653 (OQS 2022-08) / p256_hqc128_1_cca2 (OQS 2020-08) | **old** (obsolete), **unsure** | Also p256_hqc128_1_cca2 (HQC) in OQS 2020-08 |
| TLS key exchange group | [`0x2F33`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2021-08/ssl/t1_lib.c) | p384_sntrup761 (OQS 2021-08) / p384_hqc192_1_cca2 (OQS 2020-08) | **old** (obsolete), **unsure** | Also p384_hqc192_1_cca2 (HQC) in OQS 2020-08 |
| TLS key exchange group | [`0x2F34`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | p384_sntrup857 (OQS 2022-08) / p384_hqc192_2_cca2 (OQS 2020-08) | **old** (obsolete), **unsure** | Also p384_hqc192_2_cca2 (HQC) in OQS 2020-08 |
| TLS key exchange group | [`0x2F41`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p256_bikel1 (OQS 0.8) / p521_ntrulpr1277 (OQS 2022-08) | **old** (obsolete), **unsure** | Also p521_ntrulpr1277 (NTRU Prime) in OQS 2022-08 |
| TLS key exchange group | [`0x2F42`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p384_bikel3 (OQS 0.8) / p521_sntrup1277 (OQS 2022-08) | **old** (obsolete), **unsure** | Also p521_sntrup1277 (NTRU Prime) in OQS 2022-08 |
| TLS key exchange group | [`0x2F43`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p521_bikel5 (OQS 0.8) / p256_ntrulpr761 (OQS 2022-08) | **old** (obsolete), **unsure** | Also p256_ntrulpr761 (NTRU Prime) in OQS 2022-08 |
| TLS key exchange group | [`0x2F44`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p256_hqc128 (OQS 0.8) / p256_sntrup761 (OQS 2022-08) | **old** (obsolete), **unsure** | Also p256_sntrup761 (NTRU Prime) in OQS 2022-08 |
| TLS key exchange group | [`0x2F45`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p384_hqc192 (OQS 0.8) / p521_ntru_hps40961229 (OQS 2022-08) | **old** (obsolete), **unsure** | Also p521_ntru_hps40961229 (NTRU) in OQS 2022-08 |
| TLS key exchange group | [`0x2F46`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p521_hqc256 (OQS 0.8) / p521_ntru_hrss1373 (OQS 2022-08) | **old** (obsolete), **unsure** | Also p521_ntru_hrss1373 (NTRU-HRSS) in OQS 2022-08 |
| TLS signature scheme | [`0x0A0A`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa65_ed25519_sha512 | draft, **iana-pending**, **unsure** | also a GREASE value (RFC 8701): clients offer it at random |
| TLS signature scheme | [`0xFE00`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_ip_pkc (OQS) | experimental, **unsure** | Also picnicL1FS (Picnic) in OQS-OpenSSL 1.1.1 of 2018-11 |
| TLS signature scheme | [`0xFE01`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_ov_ip_pkc (OQS) | experimental, **unsure** | Also qteslaI (qTESLA) in OQS-OpenSSL 1.1.1 of 2018-11 |
| TLS signature scheme | [`0xFE02`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_ip_pkc_skc (OQS) | experimental, **unsure** | Also qteslaIIIsize (qTESLA) in OQS-OpenSSL 1.1.1 of 2018-11 |
| TLS signature scheme | [`0xFE03`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_ov_ip_pkc_skc (OQS) | experimental, **unsure** | Also qteslaIIIspeed (qTESLA) in OQS-OpenSSL 1.1.1 of 2018-11; dilithium2 (Dilithium/ML-DSA) in OQS-OpenSSL 1.1.1 of 2020-08 |
| TLS signature scheme | [`0xFE04`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faest128f (OQS) | experimental, **unsure** | Also p256_dilithium2 (Dilithium/ML-DSA) in OQS-OpenSSL 1.1.1 of 2020-08 |
| TLS signature scheme | [`0xFE05`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_faest128f (OQS) | experimental, **unsure** | Also rsa3072_dilithium2 (Dilithium/ML-DSA) in OQS-OpenSSL 1.1.1 of 2020-08 |
| TLS signature scheme | [`0xFE06`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faest192f (OQS) | experimental, **unsure** | Also dilithium3 (Dilithium/ML-DSA) in OQS-OpenSSL 1.1.1 of 2020-08 |
| TLS signature scheme | [`0xFE07`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_faest192f (OQS) | experimental, **unsure** | Also p256_dilithium3 (Dilithium/ML-DSA) in OQS-OpenSSL 1.1.1 of 2020-08 |
| TLS signature scheme | [`0xFE08`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faest256f (OQS) | experimental, **unsure** | Also rsa3072_dilithium3 (Dilithium/ML-DSA) in OQS-OpenSSL 1.1.1 of 2020-08 |
| TLS signature scheme | [`0xFE09`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_faest256f (OQS) | experimental, **unsure** | Also dilithium4 (Dilithium/ML-DSA) in OQS-OpenSSL 1.1.1 of 2020-08 |
| TLS signature scheme | [`0xFE0A`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l1gf2fast (OQS) | experimental, **unsure** | Also p384_dilithium4 (Dilithium/ML-DSA) in OQS-OpenSSL 1.1.1 of 2020-08 |
| TLS signature scheme | [`0xFE15`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sqisignp3243 (OQS) | experimental, **unsure** | Also picnicl1fs (Picnic) in OQS-OpenSSL 1.1.1 of 2020-07 |
| TLS signature scheme | [`0xFE16`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_sqisignp3243 (OQS) | experimental, **unsure** | Also p256_picnicl1fs (Picnic) in OQS-OpenSSL 1.1.1 of 2020-07 |
| TLS signature scheme | [`0xFE17`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sqisignp50027 (OQS) | experimental, **unsure** | Also rsa3072_picnicl1fs (Picnic) in OQS-OpenSSL 1.1.1 of 2020-07 |
| TLS signature scheme | [`0xFE1B`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q31l10shake (OQS) | experimental, **unsure** | Also picnic3l1 (Picnic) in OQS-OpenSSL 1.1.1 of 2022-08 |
| TLS signature scheme | [`0xFE1C`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q31l10shake (OQS) | experimental, **unsure** | Also p256_picnic3l1 (Picnic) in OQS-OpenSSL 1.1.1 of 2022-08 |
| TLS signature scheme | [`0xFE1D`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q31l10shake (OQS) | experimental, **unsure** | Also rsa3072_picnic3l1 (Picnic) in OQS-OpenSSL 1.1.1 of 2022-08 |
| X.509 OID | [`1.3.9999.11.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM and hybrids (OQS) | experimental, **unsure** | Also AIMer in the KpqC oqs-provider fork |
| X.509 OID | [`1.3.9999.13.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SDitH hybrids (OQS) | experimental, **unsure** | Also SMAUG-T in the KpqC oqs-provider fork |
| X.509 OID | [`1.3.9999.14.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SQIsign hybrids (OQS) | experimental, **unsure** | Also HAETAE in the KpqC oqs-provider fork |

**Identifiers pending at IANA**

| Protocol | Identifier | Name | Family |
| --- | --- | --- | --- |
| TLS key exchange group | [`0x647A`](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) | X-Wing | ML-KEM |
| TLS signature scheme | [`0x0A04`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa44_ecdsa_secp256r1_sha256 | ML-DSA |
| TLS signature scheme | [`0x0A05`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa65_ecdsa_secp256r1_sha512 | ML-DSA |
| TLS signature scheme | [`0x0A06`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa65_ecdsa_secp384r1_sha512 | ML-DSA |
| TLS signature scheme | [`0x0A07`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa87_ecdsa_secp384r1_sha512 | ML-DSA |
| TLS signature scheme | [`0x0A08`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa87_ecdsa_secp521r1_sha512 | ML-DSA |
| TLS signature scheme | [`0x0A09`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa44_ed25519_sha512 | ML-DSA |
| TLS signature scheme | [`0x0A0A`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa65_ed25519_sha512 | ML-DSA |
| TLS signature scheme | [`0x0A0B`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa87_ed448_shake256 | ML-DSA |
| TLS signature scheme | [`0x0A0C`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa44_rsa2048_pkcs15_sha256 | ML-DSA |
| TLS signature scheme | [`0x0A0D`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa65_rsa3072_pkcs15_sha512 | ML-DSA |
| TLS signature scheme | [`0x0A0E`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa65_rsa4096_pkcs15_sha512 | ML-DSA |
| TLS signature scheme | [`0x0A0F`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa44_rsa2048_pss_sha256 | ML-DSA |
| TLS signature scheme | [`0x0A10`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa65_rsa3072_pss_sha512 | ML-DSA |
| TLS signature scheme | [`0x0A11`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa87_rsa3072_pss_sha512 | ML-DSA |
| TLS signature scheme | [`0x0A12`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa65_rsa4096_pss_sha512 | ML-DSA |
| TLS signature scheme | [`0x0A13`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa87_rsa4096_pss_sha512 | ML-DSA |
| SSH host key | [`x509v3-mldsa-44`](https://datatracker.ietf.org/doc/draft-rpe-ssh-x509-mldsa/) | x509v3-mldsa-44 | ML-DSA |
| SSH host key | [`x509v3-mldsa-65`](https://datatracker.ietf.org/doc/draft-rpe-ssh-x509-mldsa/) | x509v3-mldsa-65 | ML-DSA |
| SSH host key | [`x509v3-mldsa-87`](https://datatracker.ietf.org/doc/draft-rpe-ssh-x509-mldsa/) | x509v3-mldsa-87 | ML-DSA |
| SSH host key | [`ssh-mldsa44-ed25519-cert`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/) | ssh-mldsa44-ed25519-cert | ML-DSA |
| SSH host key | [`ssh-mldsa87-p384-cert`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/) | ssh-mldsa87-p384-cert | ML-DSA |
| SSH host key | [`ssh-mldsa44-es256`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ssh-mldsa44-es256 | ML-DSA |
| SSH host key | [`ssh-mldsa65-es256`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ssh-mldsa65-es256 | ML-DSA |
| SSH host key | [`ssh-mldsa65-ed25519`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ssh-mldsa65-ed25519 | ML-DSA |
| SSH host key | [`ssh-mldsa87-es384`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ssh-mldsa87-es384 | ML-DSA |
| SSH host key | [`ssh-mldsa87-ed448`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ssh-mldsa87-ed448 | ML-DSA |
| SSH key exchange | [`scloudp192aesnistp384-sha384`](https://www.ietf.org/archive/id/draft-prabel-ssh-scloudplus-kex-00.txt) | scloudp192aesnistp384-sha384 | SCloud+ |
| SSH key exchange | [`scloudp192shakenistp384-sha384`](https://www.ietf.org/archive/id/draft-prabel-ssh-scloudplus-kex-00.txt) | scloudp192shakenistp384-sha384 | SCloud+ |
| SSH key exchange | [`scloudp256aesnistp521-sha512`](https://www.ietf.org/archive/id/draft-prabel-ssh-scloudplus-kex-00.txt) | scloudp256aesnistp521-sha512 | SCloud+ |
| SSH key exchange | [`scloudp256shakenistp521-sha512`](https://www.ietf.org/archive/id/draft-prabel-ssh-scloudplus-kex-00.txt) | scloudp256shakenistp521-sha512 | SCloud+ |

<details>
<summary><strong>Old key exchange identifiers and cipher suites (221)</strong></summary>

| Protocol | Identifier | Name | Family | Origin | Status |
| --- | --- | --- | --- | --- | --- |
| TLS key exchange group | [`0x6399`](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml) | X25519Kyber768Draft00 | Kyber | NIST | **old** (obsolete) |
| TLS key exchange group | [`0x639A`](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml) | SecP256r1Kyber768Draft00 | Kyber | NIST | **old** (obsolete) |
| TLS key exchange group | [`0x4138`](https://github.com/zeek/zeek/blob/v9.0.2/scripts/base/protocols/ssl/consts.zeek) | CECPQ2 | NTRU-HRSS | Google | **old** (obsolete) |
| TLS key exchange group | [`0x0203-0x0205`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.0/oqs-template/generate.yml) | FrodoKEM (OQS &lt;= 0.6) | FrodoKEM | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F00-0x2F05`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.0/oqs-template/generate.yml) | FrodoKEM P-hybrids (OQS &lt;= 0.6) | FrodoKEM | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F80-0x2F83`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.0/oqs-template/generate.yml) | FrodoKEM X-hybrids (OQS &lt;= 0.6) | FrodoKEM | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x023A`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.0/oqs-template/generate.yml) | kyber512 (OQS &lt;= 0.6) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x023C-0x023D`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.0/oqs-template/generate.yml) | kyber768/kyber1024 (OQS &lt;= 0.6) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x023C`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber768 (OQS NIST round 3) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x023D`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber1024 (OQS NIST round 3) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0247-0x0249`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.0/oqs-template/generate.yml) | ML-KEM ipd (OQS &lt;= 0.6) | ML-KEM | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F39-0x2F3A`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.0/oqs-template/generate.yml) | Kyber hybrids (OQS &lt;= 0.6) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F39`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | x25519_kyber512 (OQS NIST round 3) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F3A`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p256_kyber512 (OQS NIST round 3) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F3C-0x2F3D`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.0/oqs-template/generate.yml) | Kyber hybrids (OQS &lt;= 0.6) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F3C`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p384_kyber768 (OQS NIST round 3) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F3D`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p521_kyber1024 (OQS NIST round 3) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F90`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.0/oqs-template/generate.yml) | x448_kyber768 (OQS &lt;= 0.6) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F47-0x2F49`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.0/oqs-template/generate.yml) | ML-KEM ipd hybrids (OQS &lt;= 0.6) | ML-KEM | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2FB3-0x2FB5`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.0/oqs-template/generate.yml) | ML-KEM ipd hybrids (OQS &lt;= 0.6) | ML-KEM | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0206`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | bike1l1cpa (OQS NIST round 2) | BIKE | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0207`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | bike1l3cpa (OQS NIST round 2) | BIKE | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x020F`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber512 (OQS NIST round 2) | Kyber | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0210`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber768 (OQS NIST round 2) | Kyber | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0211`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber1024 (OQS NIST round 2) | Kyber | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0223`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | bike1l1fo (OQS NIST round 2) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0224`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | bike1l3fo (OQS NIST round 2) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0229`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber90s512 (OQS NIST round 2) | Kyber | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x022A`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber90s768 (OQS NIST round 2) | Kyber | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x022B`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber90s1024 (OQS NIST round 2) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x022C`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | hqc1 (OQS NIST round 3) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x022D`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | hqc3 (OQS NIST round 3) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x022E`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | hqc5 (OQS NIST round 3) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0238`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | bikel1 (OQS NIST round 3) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x023B`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | bikel3 (OQS NIST round 3) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x023E`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber90s512 (OQS NIST round 3) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x023F`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber90s768 (OQS NIST round 3) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0240`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | kyber90s1024 (OQS NIST round 3) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F06`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p256_bike1l1cpa (OQS NIST round 2) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F07`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p384_bike1l3cpa (OQS NIST round 2) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F0F`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p256_kyber512 (OQS NIST round 2) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F10`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p384_kyber768 (OQS NIST round 2) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F11`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p521_kyber1024 (OQS NIST round 2) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F23`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p256_bike1l1fo (OQS NIST round 2) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F24`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p384_bike1l3fo (OQS NIST round 2) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F26`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | x25519_kyber512 (OQS NIST round 2) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F28`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | x25519_bike1l1fo (OQS NIST round 2) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F1F`](https://github.com/aws/s2n-tls/blob/v1.3.10/tls/s2n_tls_parameters.h) | secp256r1_sikep434 (s2n-tls) | SIKE | Amazon | **old** (obsolete) |
| TLS key exchange group | [`0x2F27`](https://github.com/aws/s2n-tls/blob/v1.3.10/tls/s2n_tls_parameters.h) | x25519_sikep434 (s2n-tls) | SIKE | Amazon | **old** (obsolete) |
| TLS key exchange group | [`0x2F29`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p256_kyber90s512 (OQS NIST round 2) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F2A`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p384_kyber90s768 (OQS NIST round 2) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F2B`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p521_kyber90s1024 (OQS NIST round 2) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F2C`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p256_hqc1 (OQS NIST round 3) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F2D`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p384_hqc3 (OQS NIST round 3) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F2E`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p521_hqc5 (OQS NIST round 3) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F37`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | x25519_bikel1 (OQS NIST round 3) | BIKE | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x2F38`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p256_bikel1 (OQS NIST round 3) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F3B`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p384_bikel3 (OQS NIST round 3) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F3E`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p256_kyber90s512 (OQS NIST round 3) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F3F`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p384_kyber90s768 (OQS NIST round 3) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F40`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p521_kyber90s1024 (OQS NIST round 3) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2FA9`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | x25519_kyber90s512 (OQS NIST round 3) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2FAA`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | x448_kyber90s768 (OQS NIST round 3) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2FAC`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | x25519_hqc1 (OQS NIST round 3) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2FAD`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | x448_hqc3 (OQS NIST round 3) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0xFE18`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | hqc1 (OQS NIST round 4) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0xFE19`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p256_hqc1 (OQS NIST round 4) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0xFE1A`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | x25519_hqc1 (OQS NIST round 4) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0xFE1B`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | hqc3 (OQS NIST round 4) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0xFE1C`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p384_hqc3 (OQS NIST round 4) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0xFE1D`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | x448_hqc3 (OQS NIST round 4) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0xFE1E`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | hqc5 (OQS NIST round 4) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0xFE1F`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/oqs-template/generate.yml) | p521_hqc5 (OQS NIST round 4) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0208`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | bike1l5 (OQS 2019-10) / bike1l1 (OQS 2018-11) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0209`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | bike2l1 (OQS 2019-10) / bike1l3 (OQS 2018-11) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x020A`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | bike2l3 (OQS 2019-10) / bike1l5 (OQS 2018-11) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x020B`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | bike2l5 (OQS 2019-10) / bike2l1 (OQS 2018-11) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x020C`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | bike3l1 (OQS 2019-10) / bike2l3 (OQS 2018-11) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x020D`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | bike3l3 (OQS 2019-10) / bike2l5 (OQS 2018-11) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x020E`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | bike3l5 (OQS 2019-10) / bike3l1 (OQS 2018-11) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0212`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2020-08/ssl/t1_lib.c) | newhope512cca (OQS 2020-08) / newhope1024cca (OQS 2018-11) | NewHope | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0213`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2020-08/ssl/t1_lib.c) | newhope1024cca (OQS 2020-08) | NewHope | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0214`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | ntru_hps2048509 (OQS 2022-08) | NTRU | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0215`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | ntru_hps2048677 (OQS 2022-08) | NTRU | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0216`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | ntru_hps4096821 (OQS 2022-08) / kyber512 (OQS 2018-11) | NTRU | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0217`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | ntru_hrss701 (OQS 2022-08) / kyber768 (OQS 2018-11) | NTRU-HRSS | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0218`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | lightsaber (OQS 2022-08) / kyber1024 (OQS 2018-11) | SABER | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0219`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | saber (OQS 2022-08) / ledakem_C1_N02 (OQS 2018-11) | SABER | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x021A`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | firesaber (OQS 2022-08) / ledakem_C1_N03 (OQS 2018-11) | SABER | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x021B`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | sidhp434 (OQS 2022-01) / ledakem_C1_N04 (OQS 2018-11) | SIDH | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x021C`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | sidhp503 (OQS 2022-01) / ledakem_C3_N02 (OQS 2018-11) | SIDH | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x021D`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | sidhp610 (OQS 2022-01) / ledakem_C3_N03 (OQS 2018-11) | SIDH | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x021E`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | sidhp751 (OQS 2022-01) / ledakem_C3_N04 (OQS 2018-11) | SIDH | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x021F`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | sikep434 (OQS 2022-01) / ledakem_C5_N02 (OQS 2018-11) | SIKE | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0220`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | sikep503 (OQS 2022-01) | SIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0221`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | sikep610 (OQS 2022-01) | SIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0222`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | sikep751 (OQS 2022-01) / lima_2p_1024_cca (OQS 2018-11) | SIKE | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0225`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2018-11/ssl/t1_lib.c) | lima_sp_1306_cca (OQS 2018-11) | LIMA | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0226`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2018-11/ssl/t1_lib.c) | lima_sp_1822_cca (OQS 2018-11) | LIMA | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0227`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2018-11/ssl/t1_lib.c) | lima_sp_2062_cca (OQS 2018-11) | LIMA | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0228`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2018-11/ssl/t1_lib.c) | saber_light_saber (OQS 2018-11) | SABER | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x022F`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | ntrulpr653 (OQS 2022-08) | NTRU Prime | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0230`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | ntrulpr761 (OQS 2022-08) | NTRU Prime | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0231`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | ntrulpr857 (OQS 2022-08) | NTRU Prime | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0232`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | sntrup653 (OQS 2022-08) / hqc128_1_cca2 (OQS 2020-08) | NTRU Prime | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0233`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | sntrup761 (OQS 2022-08) / hqc192_1_cca2 (OQS 2020-08) | NTRU Prime | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0234`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | sntrup857 (OQS 2022-08) / hqc192_2_cca2 (OQS 2020-08) | NTRU Prime | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0235`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2020-08/ssl/t1_lib.c) | hqc256_1_cca2 (OQS 2020-08) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0236`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2020-08/ssl/t1_lib.c) | hqc256_2_cca2 (OQS 2020-08) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0237`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2020-08/ssl/t1_lib.c) | hqc256_3_cca2 (OQS 2020-08) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0241`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | bikel1 (OQS 0.8) / ntrulpr1277 (OQS 2022-08) | BIKE | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0242`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | bikel3 (OQS 0.8) / sntrup1277 (OQS 2022-08) | BIKE | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0243`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | bikel5 (OQS 0.8) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0244`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | hqc128 (OQS 0.8) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0245`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | hqc192 (OQS 0.8) / ntru_hps40961229 (OQS 2022-08) | HQC | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0246`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | hqc256 (OQS 0.8) / ntru_hrss1373 (OQS 2022-08) | HQC | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x024A`](https://github.com/open-quantum-safe/oqs-provider/blob/0.7.0/ALGORITHMS.md) | mlkem512 (OQS 0.7) | ML-KEM | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0300`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo640aes (OQS 2019-10) / p256_sike503 (OQS 2018-11) | FrodoKEM | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0301`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo640shake (OQS 2019-10) / p256_sidh503 (OQS 2018-11) | FrodoKEM | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0302`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo976aes (OQS 2019-10) / p256_frodo640aes (OQS 2018-11) | FrodoKEM | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0303`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo976shake (OQS 2019-10) / p256_frodo640cshake (OQS 2018-11) | FrodoKEM | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0304`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo1344aes (OQS 2019-10) / p256_bike1l1 (OQS 2018-11) | FrodoKEM | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0305`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo1344shake (OQS 2019-10) / p256_bike2l1 (OQS 2018-11) | FrodoKEM | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0306`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_bike1l1 (OQS 2019-10) / p256_bike3l1 (OQS 2018-11) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0307`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_bike1l3 (OQS 2019-10) / p256_newhope512cca (OQS 2018-11) | BIKE | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x0308`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_bike1l5 (OQS 2019-10) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0309`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_bike2l1 (OQS 2019-10) / p256_kyber512 (OQS 2018-11) | BIKE | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x030A`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_bike2l3 (OQS 2019-10) / p256_ledakem_C1_N02 (OQS 2018-11) | BIKE | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x030B`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_bike2l5 (OQS 2019-10) / p256_ledakem_C1_N03 (OQS 2018-11) | BIKE | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x030C`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_bike3l1 (OQS 2019-10) / p256_ledakem_C1_N04 (OQS 2018-11) | BIKE | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x030D`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_bike3l3 (OQS 2019-10) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x030E`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_bike3l5 (OQS 2019-10) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x030F`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_kyber512 (OQS 2019-10) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0310`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_kyber768 (OQS 2019-10) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0311`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_kyber1024 (OQS 2019-10) | Kyber | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0312`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_newhope512cca (OQS 2019-10) | NewHope | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0313`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_newhope1024cca (OQS 2019-10) | NewHope | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0314`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_ntru_hps2048509 (OQS 2019-10) | NTRU | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0315`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_ntru_hps2048677 (OQS 2019-10) | NTRU | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0316`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_ntru_hps4096821 (OQS 2019-10) | NTRU | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0317`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_ntru_hrss701 (OQS 2019-10) | NTRU-HRSS | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0318`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_lightsaber (OQS 2019-10) | SABER | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0319`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_saber (OQS 2019-10) | SABER | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x031A`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_firesaber (OQS 2019-10) | SABER | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x031B`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_sidhp434 (OQS 2019-10) | SIDH | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x031C`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_sidhp503 (OQS 2019-10) | SIDH | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x031D`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_sidhp610 (OQS 2019-10) | SIDH | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x031E`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_sidhp751 (OQS 2019-10) | SIDH | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x031F`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_sikep434 (OQS 2019-10) | SIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0320`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_sikep503 (OQS 2019-10) | SIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0321`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_sikep610 (OQS 2019-10) | SIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0322`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_sikep751 (OQS 2019-10) | SIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x0768`](https://github.com/open-quantum-safe/oqs-provider/blob/0.7.0/ALGORITHMS.md) | mlkem768 (OQS 0.7) | ML-KEM | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x1024`](https://github.com/open-quantum-safe/oqs-provider/blob/0.7.0/ALGORITHMS.md) | mlkem1024 (OQS 0.7) | ML-KEM | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F12`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2020-08/ssl/t1_lib.c) | p256_newhope512cca (OQS 2020-08) | NewHope | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F13`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2020-08/ssl/t1_lib.c) | p521_newhope1024cca (OQS 2020-08) | NewHope | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F14`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | p256_ntru_hps2048509 (OQS 2022-08) | NTRU | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F15`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | p384_ntru_hps2048677 (OQS 2022-08) | NTRU | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F16`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | p521_ntru_hps4096821 (OQS 2022-08) | NTRU | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F17`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | p384_ntru_hrss701 (OQS 2022-08) | NTRU-HRSS | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F18`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | p256_lightsaber (OQS 2022-08) | SABER | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F19`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | p384_saber (OQS 2022-08) | SABER | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F1A`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | p521_firesaber (OQS 2022-08) | SABER | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F1B`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | p256_sidhp434 (OQS 2022-01) | SIDH | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F1C`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | p256_sidhp503 (OQS 2022-01) | SIDH | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F1D`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | p384_sidhp610 (OQS 2022-01) | SIDH | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F1E`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | p521_sidhp751 (OQS 2022-01) | SIDH | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F20`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | p256_sikep503 (OQS 2022-01) | SIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F21`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | p384_sikep610 (OQS 2022-01) | SIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F22`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/t1_lib.c) | p521_sikep751 (OQS 2022-01) | SIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F2F`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | p256_ntrulpr653 (OQS 2022-08) / p256_babybearephem (OQS 2020-08) | NTRU Prime | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x2F30`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2021-08/ssl/t1_lib.c) | p384_ntrulpr761 (OQS 2021-08) / p384_mamabearephem (OQS 2020-08) | NTRU Prime | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x2F31`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | p384_ntrulpr857 (OQS 2022-08) / p521_papabearephem (OQS 2020-08) | NTRU Prime | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x2F32`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | p256_sntrup653 (OQS 2022-08) / p256_hqc128_1_cca2 (OQS 2020-08) | NTRU Prime | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x2F33`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2021-08/ssl/t1_lib.c) | p384_sntrup761 (OQS 2021-08) / p384_hqc192_1_cca2 (OQS 2020-08) | NTRU Prime | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x2F34`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/t1_lib.c) | p384_sntrup857 (OQS 2022-08) / p384_hqc192_2_cca2 (OQS 2020-08) | NTRU Prime | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x2F35`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2020-08/ssl/t1_lib.c) | p521_hqc256_1_cca2 (OQS 2020-08) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F36`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2020-08/ssl/t1_lib.c) | p521_hqc256_2_cca2 (OQS 2020-08) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F41`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p256_bikel1 (OQS 0.8) / p521_ntrulpr1277 (OQS 2022-08) | BIKE | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x2F42`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p384_bikel3 (OQS 0.8) / p521_sntrup1277 (OQS 2022-08) | BIKE | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x2F43`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p521_bikel5 (OQS 0.8) / p256_ntrulpr761 (OQS 2022-08) | BIKE | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x2F44`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p256_hqc128 (OQS 0.8) / p256_sntrup761 (OQS 2022-08) | HQC | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x2F45`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p384_hqc192 (OQS 0.8) / p521_ntru_hps40961229 (OQS 2022-08) | HQC | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x2F46`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p521_hqc256 (OQS 0.8) / p521_ntru_hrss1373 (OQS 2022-08) | HQC | OQS | **old** (obsolete), **unsure** |
| TLS key exchange group | [`0x2F4A`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.1/ALGORITHMS.md) | p384_mlkem1024 (OQS 0.6.1) | ML-KEM | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F4B`](https://github.com/open-quantum-safe/oqs-provider/blob/0.11.0/ALGORITHMS.md) | p256_mlkem512 (OQS 0.11) | ML-KEM | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2F4E`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p384_mlkem1024 (OQS 0.8) | ML-KEM | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2FAE`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | x25519_bikel1 (OQS 0.8) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2FAF`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | x448_bikel3 (OQS 0.8) | BIKE | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2FB0`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | x25519_hqc128 (OQS 0.8) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2FB1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | x448_hqc192 (OQS 0.8) | HQC | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2FB2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.1/ALGORITHMS.md) | x25519_mlkem512 (OQS 0.6.1) | ML-KEM | OQS | **old** (obsolete) |
| TLS key exchange group | [`0x2FB6`](https://github.com/open-quantum-safe/oqs-provider/blob/0.11.0/ALGORITHMS.md) | x25519_mlkem512 (OQS 0.11) | ML-KEM | OQS | **old** (obsolete) |
| TLS cipher suite | [`0x16B7-0x16BA`](https://github.com/zeek/zeek/blob/v9.0.2/scripts/base/protocols/ssl/consts.zeek) | TLS_CECPQ1_* | NewHope | Google | **old** (obsolete) |
| TLS cipher suite | [`0xFF04`](https://github.com/aws/s2n-tls/blob/v1.3.10/tls/s2n_tls_parameters.h) | TLS_ECDHE_BIKE_RSA_WITH_AES_256_GCM_SHA384 (s2n-tls) | BIKE | Amazon | **old** (obsolete) |
| TLS cipher suite | [`0xFF08`](https://github.com/aws/s2n-tls/blob/v1.3.10/tls/s2n_tls_parameters.h) | TLS_ECDHE_SIKE_RSA_WITH_AES_256_GCM_SHA384 (s2n-tls) | SIKE | Amazon | **old** (obsolete) |
| TLS cipher suite | [`0xFF0C`](https://github.com/aws/s2n-tls/blob/v1.3.10/tls/s2n_tls_parameters.h) | TLS_ECDHE_KYBER_RSA_WITH_AES_256_GCM_SHA384 (s2n-tls) | Kyber | Amazon | **old** (obsolete) |
| SSH key exchange | [`sntrup4591761x25519-sha512@tinyssh.org`](https://www.openssh.com/releasenotes.html) | sntrup4591761x25519-sha512@tinyssh.org | NTRU Prime | OpenSSH | **old** (obsolete) |
| X.509 OID | [`2.16.840.1.114027.80.5.2.*`](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/) | Composite ML-KEM prototype | ML-KEM | IETF | **old** (obsolete) |
| HPKE KEM (ECH) | [`0x0030`](https://www.iana.org/assignments/hpke/hpke.xhtml) | X25519Kyber768Draft00 | Kyber | Cloudflare | **old** (obsolete) |
| X.509 OID | [`1.3.6.1.4.1.22554.3.1.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | NewHope (Bouncy Castle) | NewHope | Bouncy Castle | **old** (obsolete) |
| X.509 OID | [`1.3.6.1.4.1.22554.5.3.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | SABER (Bouncy Castle) | SABER | Bouncy Castle | **old** (obsolete) |
| X.509 OID | [`1.3.6.1.4.1.22554.5.4.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | SIKE (Bouncy Castle) | SIKE | Bouncy Castle | **old** (obsolete) |
| X.509 OID | [`1.3.6.1.4.1.22554.5.6.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | Kyber (Bouncy Castle) | Kyber | Bouncy Castle | **old** (obsolete) |
| TLS cipher suite | [`0xFF01`](https://www.ietf.org/archive/id/draft-campagna-tls-bike-sike-hybrid-07.txt) | TLS_ECDHE_BIKE_ECDSA_WITH_AES_128_GCM_SHA256 | BIKE | Amazon | **old** (obsolete) |
| TLS cipher suite | [`0xFF02`](https://www.ietf.org/archive/id/draft-campagna-tls-bike-sike-hybrid-07.txt) | TLS_ECDHE_BIKE_ECDSA_WITH_AES_256_GCM_SHA384 | BIKE | Amazon | **old** (obsolete) |
| TLS cipher suite | [`0xFF03`](https://www.ietf.org/archive/id/draft-campagna-tls-bike-sike-hybrid-07.txt) | TLS_ECDHE_BIKE_RSA_WITH_AES_128_GCM_SHA256 | BIKE | Amazon | **old** (obsolete) |
| TLS cipher suite | [`0xFF05`](https://www.ietf.org/archive/id/draft-campagna-tls-bike-sike-hybrid-07.txt) | TLS_ECDHE_SIKE_ECDSA_WITH_AES_128_GCM_SHA256 | SIKE | Amazon | **old** (obsolete) |
| TLS cipher suite | [`0xFF06`](https://www.ietf.org/archive/id/draft-campagna-tls-bike-sike-hybrid-07.txt) | TLS_ECDHE_SIKE_ECDSA_WITH_AES_256_GCM_SHA384 | SIKE | Amazon | **old** (obsolete) |
| TLS cipher suite | [`0xFF07`](https://www.ietf.org/archive/id/draft-campagna-tls-bike-sike-hybrid-07.txt) | TLS_ECDHE_SIKE_RSA_WITH_AES_128_GCM_SHA256 | SIKE | Amazon | **old** (obsolete) |
| TLS cipher suite | [`0xFF09`](https://www.ietf.org/archive/id/draft-campagna-tls-bike-sike-hybrid-07.txt) | TLS_ECDHE_KYBER_ECDSA_WITH_AES_128_GCM_SHA256 | Kyber | Amazon | **old** (obsolete) |
| TLS cipher suite | [`0xFF0A`](https://www.ietf.org/archive/id/draft-campagna-tls-bike-sike-hybrid-07.txt) | TLS_ECDHE_KYBER_ECDSA_WITH_AES_256_GCM_SHA384 | Kyber | Amazon | **old** (obsolete) |
| TLS cipher suite | [`0xFF0B`](https://www.ietf.org/archive/id/draft-campagna-tls-bike-sike-hybrid-07.txt) | TLS_ECDHE_KYBER_RSA_WITH_AES_128_GCM_SHA256 | Kyber | Amazon | **old** (obsolete) |
| TLS key exchange group | [`0x0512`](https://www.ietf.org/archive/id/draft-connolly-tls-mlkem-key-agreement-03.txt) | mlkem512 (draft 2024) | ML-KEM | NIST | **old** (obsolete) |
| TLS key exchange group | [`0x0105`](https://www.ietf.org/archive/id/draft-kiefer-tls-ecdhe-sidh-00.txt) | x25519sidh503 (draft 2018) | SIDH | IETF | **old** (obsolete) |
| TLS key exchange group | [`0x0106`](https://www.ietf.org/archive/id/draft-kiefer-tls-ecdhe-sidh-00.txt) | x448sidh751 (draft 2018) | SIDH | IETF | **old** (obsolete) |
| SSH key exchange | [`ml-kem-512-sha256`](https://www.ietf.org/archive/id/draft-harrison-mlkem-ssh-01.txt) | ml-kem-512-sha256 | ML-KEM | NIST | **old** (obsolete) |
| SSH key exchange | [`ml-kem-768-sha256`](https://www.ietf.org/archive/id/draft-harrison-mlkem-ssh-01.txt) | ml-kem-768-sha256 | ML-KEM | NIST | **old** (obsolete) |
| SSH key exchange | [`ml-kem-1024-sha384`](https://www.ietf.org/archive/id/draft-harrison-mlkem-ssh-01.txt) | ml-kem-1024-sha384 | ML-KEM | NIST | **old** (obsolete) |
| SSH key exchange | [`x25519-kyber512-sha512@amazon.com`](https://www.ietf.org/archive/id/draft-kampanakis-curdle-ssh-pq-ke-00.txt) | x25519-kyber512-sha512@amazon.com | Kyber | Amazon | **old** (obsolete) |
| SSH key exchange | [`ecdh-nistp256-kyber-512-sha256`](https://www.ietf.org/archive/id/draft-kampanakis-curdle-ssh-pq-ke-00.txt) | ecdh-nistp256-kyber-512-sha256 | Kyber | IETF | **old** (obsolete) |

</details>

The tables below label the old signature identifiers.

<!-- pqc-signatures:start -->
<!-- Generated from the PQSee identifier catalog. Do not edit by hand. -->
## PQC signatures supported

PQSee recognizes 891 post-quantum signature identifiers (single values, code ranges and OID arcs). They are listed below by protocol. The list comes from the PQSee identifier catalog; each identifier links to the document that assigns it.

The tables have a column for the parser:

- **Rust parser**: what the PQSee Rust parser (`pqsee`) reads from a raw packet capture, without Zeek. `pqsee capture --extended` writes Zeek-style logs with extra `pqsee.*` fields and a `dnssec` log. Its source is in [`src/pqsee-rs`](src/pqsee-rs/README.md).

The other columns:

- **Type**: *pure* is a post-quantum signature on its own. *Composite* and *hybrid* combine it with RSA, ECDSA or EdDSA. *Mixed* marks a code range or OID arc that covers both pure and hybrid entries. *Stateful hash-based* is XMSS or LMS.
- **Status**: *standard*, *draft* (IETF draft or provisional registration), *vendor*, *experimental* (Open Quantum Safe and other test code points) or *obsolete* (superseded names that old software still sends). [**Old**, **iana-pending** and **unsure**](#old-pending-unsure-and-unknown-identifiers) mark identifiers to read with care.

### TLS

TLS signature schemes come from the [IANA TLS SignatureScheme registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme) and from the Open Quantum Safe provider. Zeek's `ssl.log` has no signature scheme field. The optional `policy/protocols/ssl/ssl-log-ext` script adds the schemes that a client offers, as numbers. Every other use of a scheme must be parsed from the capture. The default analysis does not count TLS signature schemes.

| What the handshake shows | Rust parser |
| --- | --- |
| Schemes that a client offers (`signature_algorithms`) | yes |
| Schemes that a client accepts in certificates (`signature_algorithms_cert`) | yes: `pqsee.client_signature_algorithms_cert` |
| Scheme that signs a TLS 1.2 ServerKeyExchange | yes: `pqsee.server_signature`, and its size `pqsee.server_signature_bytes` |
| Schemes that a TLS 1.2 server accepts from the client (CertificateRequest) | yes: `pqsee.certificate_request_signature_algorithms` |
| Scheme of a TLS 1.2 client CertificateVerify | yes: `pqsee.client_signature`, and its size `pqsee.client_signature_bytes` |
| Schemes that a client accepts in a delegated credential | yes: `pqsee.client_delegated_credential_algorithms` |
| Signature algorithm of a stapled OCSP response (TLS 1.2) | yes: `pqsee.ocsp_sig_alg_oid` |
| TLS after STARTTLS (SMTP, IMAP, POP3, FTP, XMPP, LDAP, PostgreSQL, MySQL) on any port | yes: `pqsee.starttls` names the protocol |
| Connections captured without their SYN | yes |
| Scheme of a TLS 1.3 CertificateVerify | encrypted |

| Code point | Signature scheme | Family | Type | Origin | Status | Rust parser |
| --- | --- | --- | --- | --- | --- | --- |
| [`0x0904`](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) | mldsa44 | ML-DSA | pure | NIST | draft | yes |
| [`0x0905`](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) | mldsa65 | ML-DSA | pure | NIST | draft | yes |
| [`0x0906`](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) | mldsa87 | ML-DSA | pure | NIST | draft | yes |
| [`0x0911`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_128s | SLH-DSA | pure | NIST | draft | yes |
| [`0x0912`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_128f | SLH-DSA | pure | NIST | draft | yes |
| [`0x0913`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_192s | SLH-DSA | pure | NIST | draft | yes |
| [`0x0914`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_192f | SLH-DSA | pure | NIST | draft | yes |
| [`0x0915`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_256s | SLH-DSA | pure | NIST | draft | yes |
| [`0x0916`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_sha2_256f | SLH-DSA | pure | NIST | draft | yes |
| [`0x0917`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_128s | SLH-DSA | pure | NIST | draft | yes |
| [`0x0918`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_128f | SLH-DSA | pure | NIST | draft | yes |
| [`0x0919`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_192s | SLH-DSA | pure | NIST | draft | yes |
| [`0x091A`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_192f | SLH-DSA | pure | NIST | draft | yes |
| [`0x091B`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_256s | SLH-DSA | pure | NIST | draft | yes |
| [`0x091C`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) | slhdsa_shake_256f | SLH-DSA | pure | NIST | draft | yes |
| [`0x0A04`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa44_ecdsa_secp256r1_sha256 | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`0x0A05`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa65_ecdsa_secp256r1_sha512 | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`0x0A06`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa65_ecdsa_secp384r1_sha512 | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`0x0A07`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa87_ecdsa_secp384r1_sha512 | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`0x0A08`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa87_ecdsa_secp521r1_sha512 | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`0x0A09`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa44_ed25519_sha512 | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`0x0A0A`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa65_ed25519_sha512 | ML-DSA | composite | IETF | draft, **iana-pending**, **unsure** | yes |
| [`0x0A0B`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa87_ed448_shake256 | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`0x0A0C`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa44_rsa2048_pkcs15_sha256 | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`0x0A0D`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa65_rsa3072_pkcs15_sha512 | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`0x0A0E`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa65_rsa4096_pkcs15_sha512 | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`0x0A0F`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa44_rsa2048_pss_sha256 | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`0x0A10`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa65_rsa3072_pss_sha512 | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`0x0A11`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa87_rsa3072_pss_sha512 | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`0x0A12`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa65_rsa4096_pss_sha512 | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`0x0A13`](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/) | mldsa87_rsa4096_pss_sha512 | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`0xFF06-0xFF09`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | ML-DSA hybrids (OQS) | ML-DSA | hybrid | OQS | experimental | yes |
| [`0xFF06`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_mldsa44 (OQS) | ML-DSA | hybrid | OQS | experimental | yes |
| [`0xFF07`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | rsa3072_mldsa44 (OQS) | ML-DSA | hybrid | OQS | experimental | yes |
| [`0xFF08`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_mldsa65 (OQS) | ML-DSA | hybrid | OQS | experimental | yes |
| [`0xFF09`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_mldsa87 (OQS) | ML-DSA | hybrid | OQS | experimental | yes |
| [`0xFED7-0xFEE0`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | Falcon and hybrids (OQS) | FN-DSA | mixed | OQS | experimental | yes |
| [`0xFED7`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | falcon512 (OQS) | FN-DSA | pure | OQS | experimental | yes |
| [`0xFED8`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_falcon512 (OQS) | FN-DSA | hybrid | OQS | experimental | yes |
| [`0xFED9`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | rsa3072_falcon512 (OQS) | FN-DSA | hybrid | OQS | experimental | yes |
| [`0xFEDA`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | falcon1024 (OQS) | FN-DSA | pure | OQS | experimental | yes |
| [`0xFEDB`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_falcon1024 (OQS) | FN-DSA | hybrid | OQS | experimental | yes |
| [`0xFEDC`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | falconpadded512 (OQS) | FN-DSA | pure | OQS | experimental | yes |
| [`0xFEDD`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_falconpadded512 (OQS) | FN-DSA | hybrid | OQS | experimental | yes |
| [`0xFEDE`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | rsa3072_falconpadded512 (OQS) | FN-DSA | hybrid | OQS | experimental | yes |
| [`0xFEDF`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | falconpadded1024 (OQS) | FN-DSA | pure | OQS | experimental | yes |
| [`0xFEE0`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_falconpadded1024 (OQS) | FN-DSA | hybrid | OQS | experimental | yes |
| [`0xFF7B-0xFF82`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MAYO and hybrids (OQS) | MAYO | mixed | OQS | experimental | yes |
| [`0xFF7B`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mayo1 (OQS) | MAYO | pure | OQS | experimental | yes |
| [`0xFF7C`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mayo2 (OQS) | MAYO | pure | OQS | experimental | yes |
| [`0xFF7D`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mayo3 (OQS) | MAYO | pure | OQS | experimental | yes |
| [`0xFF7E`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mayo5 (OQS) | MAYO | pure | OQS | experimental | yes |
| [`0xFF7F`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_mayo1 (OQS) | MAYO | hybrid | OQS | experimental | yes |
| [`0xFF80`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_mayo2 (OQS) | MAYO | hybrid | OQS | experimental | yes |
| [`0xFF81`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_mayo3 (OQS) | MAYO | hybrid | OQS | experimental | yes |
| [`0xFF82`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_mayo5 (OQS) | MAYO | hybrid | OQS | experimental | yes |
| [`0xFF83-0xFF94`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SNOVA and hybrids (OQS) | SNOVA | mixed | OQS | experimental | yes |
| [`0xFF83`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova1k (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF84`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_snova1k (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF85`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova1b (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF86`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_snova1b (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF87`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova1s (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF88`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_snova1s (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF89`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova3k (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF8A`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_snova3k (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF8B`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova3b (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF8C`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_snova3b (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF8D`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova3s (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF8E`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_snova3s (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF8F`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova5k (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF90`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_snova5k (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF91`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova5b (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF92`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_snova5b (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF93`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova5s (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF94`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_snova5s (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFE00-0xFE03`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | UOV (OQS) | UOV | mixed | OQS | experimental | yes |
| [`0xFE00`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_ip_pkc (OQS) | UOV | pure | OQS | experimental, **unsure** | yes |
| [`0xFE01`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_ov_ip_pkc (OQS) | UOV | hybrid | OQS | experimental, **unsure** | yes |
| [`0xFE02`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_ip_pkc_skc (OQS) | UOV | pure | OQS | experimental, **unsure** | yes |
| [`0xFE03`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_ov_ip_pkc_skc (OQS) | UOV | hybrid | OQS | experimental, **unsure** | yes |
| [`0xFF0A-0xFF21`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | UOV and hybrids (OQS 0.12) | UOV | mixed | OQS | experimental | yes |
| [`0xFF0A`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_Is (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`0xFF0B`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_Ip (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`0xFF0C`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_III (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`0xFF0D`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_V (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`0xFF0E`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_Is_pkc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`0xFF0F`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_Ip_pkc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`0xFF10`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_III_pkc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`0xFF11`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_V_pkc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`0xFF12`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_Is_pkc_skc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`0xFF13`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_Ip_pkc_skc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`0xFF14`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_III_pkc_skc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`0xFF15`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_V_pkc_skc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`0xFF16`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_OV_Is (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`0xFF17`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_OV_Ip (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`0xFF18`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_OV_III (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`0xFF19`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_OV_V (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`0xFF1A`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_OV_Is_pkc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`0xFF1B`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_OV_Ip_pkc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`0xFF1C`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_OV_III_pkc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`0xFF1D`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_OV_V_pkc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`0xFF1E`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_OV_Is_pkc_skc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`0xFF1F`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_OV_Ip_pkc_skc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`0xFF20`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_OV_III_pkc_skc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`0xFF21`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_OV_V_pkc_skc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`0xFE04-0xFE09`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | FAEST (OQS) | FAEST | mixed | OQS | experimental | yes |
| [`0xFE04`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faest128f (OQS) | FAEST | pure | OQS | experimental, **unsure** | yes |
| [`0xFE05`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_faest128f (OQS) | FAEST | hybrid | OQS | experimental, **unsure** | yes |
| [`0xFE06`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faest192f (OQS) | FAEST | pure | OQS | experimental, **unsure** | yes |
| [`0xFE07`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_faest192f (OQS) | FAEST | hybrid | OQS | experimental, **unsure** | yes |
| [`0xFE08`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faest256f (OQS) | FAEST | pure | OQS | experimental, **unsure** | yes |
| [`0xFE09`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_faest256f (OQS) | FAEST | hybrid | OQS | experimental, **unsure** | yes |
| [`0xFE0A`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l1gf2fast (OQS) | SDitH | pure | OQS | experimental, **unsure** | yes |
| [`0xFE10-0xFE14`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SDitH (OQS) | SDitH | mixed | OQS | experimental | yes |
| [`0xFE10`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_sdith3l1gf2fast (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`0xFE11`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l3gf2fast (OQS) | SDitH | pure | OQS | experimental | yes |
| [`0xFE12`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_sdith3l3gf2fast (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`0xFE13`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l5gf2fast (OQS) | SDitH | pure | OQS | experimental | yes |
| [`0xFE14`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_sdith3l5gf2fast (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`0xFE15-0xFE1A`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SQIsign (OQS) | SQIsign | mixed | OQS | experimental | yes |
| [`0xFE15`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sqisignp3243 (OQS) | SQIsign | pure | OQS | experimental, **unsure** | yes |
| [`0xFE16`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_sqisignp3243 (OQS) | SQIsign | hybrid | OQS | experimental, **unsure** | yes |
| [`0xFE17`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sqisignp50027 (OQS) | SQIsign | pure | OQS | experimental, **unsure** | yes |
| [`0xFE18`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_sqisignp50027 (OQS) | SQIsign | hybrid | OQS | experimental | yes |
| [`0xFE19`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sqisignp66417 (OQS) | SQIsign | pure | OQS | experimental | yes |
| [`0xFE1A`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_sqisignp66417 (OQS) | SQIsign | hybrid | OQS | experimental | yes |
| [`0xFE1B`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q31l10shake (OQS) | QR-UOV | pure | Japan | experimental, **unsure** | yes |
| [`0xFE1C`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q31l10shake (OQS) | QR-UOV | hybrid | Japan | experimental, **unsure** | yes |
| [`0xFE1D`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q31l10shake (OQS) | QR-UOV | pure | Japan | experimental, **unsure** | yes |
| [`0xFE1E`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q31l10shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`0xFE1F`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q31l10shake (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`0xFE20`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q31l10shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`0xFF53`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdp128balanced (OQS) | CROSS | pure | OQS | experimental | yes |
| [`0xFF99`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat1gf16fastct (OQS) | MQOM | pure | OQS | experimental | yes |
| [`0xFF9A`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_mqom3cat1gf16fastct (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`0xFFA5`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat3gf16fastct (OQS) | MQOM | pure | OQS | experimental | yes |
| [`0xFFA6`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_mqom3cat3gf16fastct (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`0xFFB1`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat5gf16fastct (OQS) | MQOM | pure | OQS | experimental | yes |
| [`0xFFB2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_mqom3cat5gf16fastct (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`0xFF32-0xFF7A`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | MAYO/SNOVA/UOV/CROSS/MQOM (OQS 0.12) | NIST on-ramp | mixed | OQS | experimental | yes |
| [`0xFF32`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mayo1 (OQS 0.12) | MAYO | pure | OQS | experimental | yes |
| [`0xFF33`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mayo2 (OQS 0.12) | MAYO | pure | OQS | experimental | yes |
| [`0xFF34`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mayo3 (OQS 0.12) | MAYO | pure | OQS | experimental | yes |
| [`0xFF35`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mayo5 (OQS 0.12) | MAYO | pure | OQS | experimental | yes |
| [`0xFF36`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_mayo1 (OQS 0.12) | MAYO | hybrid | OQS | experimental | yes |
| [`0xFF37`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_mayo2 (OQS 0.12) | MAYO | hybrid | OQS | experimental | yes |
| [`0xFF38`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_mayo3 (OQS 0.12) | MAYO | hybrid | OQS | experimental | yes |
| [`0xFF39`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_mayo5 (OQS 0.12) | MAYO | hybrid | OQS | experimental | yes |
| [`0xFF3A`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova2454 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF3B`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_snova2454 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF3C`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova2454shake (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF3D`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_snova2454shake (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF3E`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova2454esk (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF3F`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_snova2454esk (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF40`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova2454shakeesk (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF41`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_snova2454shakeesk (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF42`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova37172 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF43`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_snova37172 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF44`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova2583 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF45`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_snova2583 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF46`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova56252 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF47`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_snova56252 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF48`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova49113 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF49`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_snova49113 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF4A`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova3784 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF4B`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_snova3784 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF4C`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova2455 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF4D`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_snova2455 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF4E`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova60104 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF4F`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_snova60104 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF51`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova2965 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`0xFF52`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_snova2965 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`0xFF54`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | CROSSrsdp128fast (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`0xFF55`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | CROSSrsdp128small (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`0xFF56`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | CROSSrsdp192balanced (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`0xFF57`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | CROSSrsdp192fast (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`0xFF58`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | CROSSrsdp192small (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`0xFF59`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | CROSSrsdp256small (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`0xFF5A`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | CROSSrsdpg128balanced (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`0xFF5B`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | CROSSrsdpg128fast (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`0xFF5C`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | CROSSrsdpg128small (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`0xFF5D`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | CROSSrsdpg192balanced (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`0xFF5E`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | CROSSrsdpg192fast (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`0xFF5F`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | CROSSrsdpg192small (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`0xFF60`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | CROSSrsdpg256balanced (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`0xFF61`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | CROSSrsdpg256fast (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`0xFF62`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | CROSSrsdpg256small (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`0xFF63`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat1gf16fastr5 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`0xFF64`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_mqom2cat1gf16fastr5 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`0xFF65`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat1gf16fastr3 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`0xFF66`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_mqom2cat1gf16fastr3 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`0xFF67`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat1gf16shortr5 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`0xFF68`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_mqom2cat1gf16shortr5 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`0xFF69`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat1gf16shortr3 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`0xFF6A`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_mqom2cat1gf16shortr3 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`0xFF6B`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat3gf16fastr5 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`0xFF6C`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_mqom2cat3gf16fastr5 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`0xFF6D`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat3gf16fastr3 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`0xFF6E`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_mqom2cat3gf16fastr3 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`0xFF6F`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat3gf16shortr5 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`0xFF70`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_mqom2cat3gf16shortr5 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`0xFF71`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat3gf16shortr3 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`0xFF72`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_mqom2cat3gf16shortr3 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`0xFF73`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat5gf16fastr5 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`0xFF74`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_mqom2cat5gf16fastr5 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`0xFF75`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat5gf16fastr3 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`0xFF76`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_mqom2cat5gf16fastr3 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`0xFF77`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat5gf16shortr5 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`0xFF78`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_mqom2cat5gf16shortr5 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`0xFF79`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat5gf16shortr3 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`0xFF7A`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_mqom2cat5gf16shortr3 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`0x0907`](https://github.com/open-quantum-safe/oqs-provider/blob/0.9.0/ALGORITHMS.md) | mldsa44_p256 (OQS 0.9) | ML-DSA | composite | OQS | **old** (obsolete) | yes |
| [`0x0908`](https://github.com/open-quantum-safe/oqs-provider/blob/0.9.0/ALGORITHMS.md) | mldsa65_p256 (OQS 0.9) | ML-DSA | composite | OQS | **old** (obsolete) | yes |
| [`0x0909`](https://github.com/open-quantum-safe/oqs-provider/blob/0.9.0/ALGORITHMS.md) | mldsa87_p384 (OQS 0.9) | ML-DSA | composite | OQS | **old** (obsolete) | yes |
| [`0x090A`](https://github.com/open-quantum-safe/oqs-provider/blob/0.9.0/ALGORITHMS.md) | mldsa44_ed25519 (OQS 0.9) | ML-DSA | composite | OQS | **old** (obsolete) | yes |
| [`0x090B`](https://github.com/open-quantum-safe/oqs-provider/blob/0.9.0/ALGORITHMS.md) | mldsa65_ed25519 (OQS 0.9) | ML-DSA | composite | OQS | **old** (obsolete) | yes |
| [`0x090C`](https://github.com/open-quantum-safe/oqs-provider/blob/0.9.0/ALGORITHMS.md) | mldsa44_rsa2048 (OQS 0.9) | ML-DSA | composite | OQS | **old** (obsolete) | yes |
| [`0x090D`](https://github.com/open-quantum-safe/oqs-provider/blob/0.9.0/ALGORITHMS.md) | mldsa65_rsa3072 (OQS 0.9) | ML-DSA | composite | OQS | **old** (obsolete) | yes |
| [`0x090F`](https://github.com/open-quantum-safe/oqs-provider/blob/0.9.0/ALGORITHMS.md) | mldsa44_pss2048 (OQS 0.9) | ML-DSA | composite | OQS | **old** (obsolete) | yes |
| [`0x0910`](https://github.com/open-quantum-safe/oqs-provider/blob/0.9.0/ALGORITHMS.md) | mldsa65_pss3072 (OQS 0.9) | ML-DSA | composite | OQS | **old** (obsolete) | yes |
| [`0xFE0B`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/ssl_local.h) | falcon512 (OQS 2022-08) | FN-DSA | pure | OQS | **old** (obsolete) | yes |
| [`0xFE0C`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/ssl_local.h) | p256_falcon512 (OQS 2022-08) | FN-DSA | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE0D`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/ssl_local.h) | rsa3072_falcon512 (OQS 2022-08) | FN-DSA | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE0E`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/ssl_local.h) | falcon1024 (OQS 2022-08) | FN-DSA | pure | OQS | **old** (obsolete) | yes |
| [`0xFE0F`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/ssl_local.h) | p521_falcon1024 (OQS 2022-08) | FN-DSA | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE22`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2020-08/ssl/ssl_local.h) | qteslapi (OQS 2020-08) | qTESLA | pure | OQS | **old** (obsolete) | yes |
| [`0xFE23`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2020-08/ssl/ssl_local.h) | p256_qteslapi (OQS 2020-08) | qTESLA | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE24`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2020-08/ssl/ssl_local.h) | rsa3072_qteslapi (OQS 2020-08) | qTESLA | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE25`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2020-08/ssl/ssl_local.h) | qteslapiii (OQS 2020-08) | qTESLA | pure | OQS | **old** (obsolete) | yes |
| [`0xFE26`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2020-08/ssl/ssl_local.h) | p384_qteslapiii (OQS 2020-08) | qTESLA | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE27`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/ssl_local.h) | rainbowIclassic (OQS 2022-01) / rainbowIaclassic (OQS 2020-08) | Rainbow | pure | OQS | **old** (obsolete) | yes |
| [`0xFE28`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/ssl_local.h) | p256_rainbowIclassic (OQS 2022-01) / p256_rainbowIaclassic (OQS 2020-08) | Rainbow | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE29`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-01/ssl/ssl_local.h) | rsa3072_rainbowIclassic (OQS 2022-01) / rsa3072_rainbowIaclassic (OQS 2020-08) | Rainbow | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE3C`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/ssl_local.h) | rainbowVclassic (OQS 2022-08) / rainbowVcclassic (OQS 2020-08) | Rainbow | pure | OQS | **old** (obsolete) | yes |
| [`0xFE3D`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/ssl_local.h) | p521_rainbowVclassic (OQS 2022-08) / p521_rainbowVcclassic (OQS 2020-08) | Rainbow | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE42`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | sphincsharaka128frobust (OQS 2023-03) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`0xFE43`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | p256_sphincsharaka128frobust (OQS 2023-03) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE44`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | rsa3072_sphincsharaka128frobust (OQS 2023-03) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE45`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | sphincsharaka128fsimple (OQS 2023-03) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`0xFE46`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | p256_sphincsharaka128fsimple (OQS 2023-03) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE47`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | rsa3072_sphincsharaka128fsimple (OQS 2023-03) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE5E`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | sphincssha256128frobust (OQS 2023-03) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`0xFE5F`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | p256_sphincssha256128frobust (OQS 2023-03) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE60`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | rsa3072_sphincssha256128frobust (OQS 2023-03) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE67`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | sphincssha256128ssimple (OQS 2023-03) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`0xFE68`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | p256_sphincssha256128ssimple (OQS 2023-03) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE69`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | rsa3072_sphincssha256128ssimple (OQS 2023-03) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE7A`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/ssl_local.h) | sphincsshake256128frobust (OQS 2022-08) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`0xFE7B`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/ssl_local.h) | p256_sphincsshake256128frobust (OQS 2022-08) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE7C`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/ssl_local.h) | rsa3072_sphincsshake256128frobust (OQS 2022-08) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE7D`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | sphincsshake256128fsimple (OQS 2023-03) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`0xFE7E`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | p256_sphincsshake256128fsimple (OQS 2023-03) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE7F`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | rsa3072_sphincsshake256128fsimple (OQS 2023-03) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE96`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/ssl_local.h) | picnicl1full (OQS 2022-08) | Picnic | pure | OQS | **old** (obsolete) | yes |
| [`0xFE97`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/ssl_local.h) | p256_picnicl1full (OQS 2022-08) | Picnic | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFE98`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL-1_1_1-stable-snapshot-2022-08/ssl/ssl_local.h) | rsa3072_picnicl1full (OQS 2022-08) | Picnic | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEA0`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | dilithium2 (OQS 0.8) | Dilithium | pure | OQS | **old** (obsolete) | yes |
| [`0xFEA1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p256_dilithium2 (OQS 0.8) | Dilithium | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEA2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | rsa3072_dilithium2 (OQS 0.8) | Dilithium | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEA3`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | dilithium3 (OQS 0.8) | Dilithium | pure | OQS | **old** (obsolete) | yes |
| [`0xFEA4`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p384_dilithium3 (OQS 0.8) | Dilithium | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEA5`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | dilithium5 (OQS 0.8) | Dilithium | pure | OQS | **old** (obsolete) | yes |
| [`0xFEA6`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p521_dilithium5 (OQS 0.8) | Dilithium | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEA7`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | dilithium2_aes (OQS 2023-03) | Dilithium | pure | OQS | **old** (obsolete) | yes |
| [`0xFEA8`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | p256_dilithium2_aes (OQS 2023-03) | Dilithium | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEA9`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | rsa3072_dilithium2_aes (OQS 2023-03) | Dilithium | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEAA`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | dilithium3_aes (OQS 2023-03) | Dilithium | pure | OQS | **old** (obsolete) | yes |
| [`0xFEAB`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | p384_dilithium3_aes (OQS 2023-03) | Dilithium | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEAC`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | dilithium5_aes (OQS 2023-03) | Dilithium | pure | OQS | **old** (obsolete) | yes |
| [`0xFEAD`](https://github.com/open-quantum-safe/oqs-provider/blob/ietf116/ALGORITHMS.md) | p521_dilithium5_aes (OQS 2023-03) | Dilithium | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEAE`](https://github.com/open-quantum-safe/oqs-provider/blob/0.5.3/ALGORITHMS.md) | falcon512 (OQS 0.5.3) | FN-DSA | pure | OQS | **old** (obsolete) | yes |
| [`0xFEAF`](https://github.com/open-quantum-safe/oqs-provider/blob/0.5.3/ALGORITHMS.md) | p256_falcon512 (OQS 0.5.3) | FN-DSA | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEB0`](https://github.com/open-quantum-safe/oqs-provider/blob/0.5.3/ALGORITHMS.md) | rsa3072_falcon512 (OQS 0.5.3) | FN-DSA | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEB1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.5.3/ALGORITHMS.md) | falcon1024 (OQS 0.5.3) | FN-DSA | pure | OQS | **old** (obsolete) | yes |
| [`0xFEB2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.5.3/ALGORITHMS.md) | p521_falcon1024 (OQS 0.5.3) | FN-DSA | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEB3`](https://github.com/open-quantum-safe/oqs-provider/blob/0.11.0/ALGORITHMS.md) | sphincssha2128fsimple (OQS 0.11) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`0xFEB4`](https://github.com/open-quantum-safe/oqs-provider/blob/0.11.0/ALGORITHMS.md) | p256_sphincssha2128fsimple (OQS 0.11) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEB5`](https://github.com/open-quantum-safe/oqs-provider/blob/0.11.0/ALGORITHMS.md) | rsa3072_sphincssha2128fsimple (OQS 0.11) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEB6`](https://github.com/open-quantum-safe/oqs-provider/blob/0.11.0/ALGORITHMS.md) | sphincssha2128ssimple (OQS 0.11) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`0xFEB7`](https://github.com/open-quantum-safe/oqs-provider/blob/0.11.0/ALGORITHMS.md) | p256_sphincssha2128ssimple (OQS 0.11) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEB8`](https://github.com/open-quantum-safe/oqs-provider/blob/0.11.0/ALGORITHMS.md) | rsa3072_sphincssha2128ssimple (OQS 0.11) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEB9`](https://github.com/open-quantum-safe/oqs-provider/blob/0.11.0/ALGORITHMS.md) | sphincssha2192fsimple (OQS 0.11) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`0xFEBA`](https://github.com/open-quantum-safe/oqs-provider/blob/0.11.0/ALGORITHMS.md) | p384_sphincssha2192fsimple (OQS 0.11) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEC2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.11.0/ALGORITHMS.md) | sphincsshake128fsimple (OQS 0.11) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`0xFEC3`](https://github.com/open-quantum-safe/oqs-provider/blob/0.11.0/ALGORITHMS.md) | p256_sphincsshake128fsimple (OQS 0.11) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEC4`](https://github.com/open-quantum-safe/oqs-provider/blob/0.11.0/ALGORITHMS.md) | rsa3072_sphincsshake128fsimple (OQS 0.11) | SPHINCS+ | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFED0`](https://github.com/open-quantum-safe/oqs-provider/blob/0.7.0/ALGORITHMS.md) | mldsa44 (OQS 0.7) | ML-DSA | pure | OQS | **old** (obsolete) | yes |
| [`0xFED1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.7.0/ALGORITHMS.md) | mldsa65 (OQS 0.7) | ML-DSA | pure | OQS | **old** (obsolete) | yes |
| [`0xFED2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.7.0/ALGORITHMS.md) | mldsa87 (OQS 0.7) | ML-DSA | pure | OQS | **old** (obsolete) | yes |
| [`0xFED3`](https://github.com/open-quantum-safe/oqs-provider/blob/0.7.0/ALGORITHMS.md) | p256_mldsa44 (OQS 0.7) | ML-DSA | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFED4`](https://github.com/open-quantum-safe/oqs-provider/blob/0.7.0/ALGORITHMS.md) | rsa3072_mldsa44 (OQS 0.7) | ML-DSA | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFED5`](https://github.com/open-quantum-safe/oqs-provider/blob/0.7.0/ALGORITHMS.md) | p384_mldsa65 (OQS 0.7) | ML-DSA | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFED6`](https://github.com/open-quantum-safe/oqs-provider/blob/0.7.0/ALGORITHMS.md) | p521_mldsa87 (OQS 0.7) | ML-DSA | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEE5`](https://github.com/open-quantum-safe/oqs-provider/blob/0.9.0/ALGORITHMS.md) | mldsa44_bp256 (OQS 0.9) | ML-DSA | composite | OQS | **old** (obsolete) | yes |
| [`0xFEE9`](https://github.com/open-quantum-safe/oqs-provider/blob/0.9.0/ALGORITHMS.md) | mldsa65_bp256 (OQS 0.9) | ML-DSA | composite | OQS | **old** (obsolete) | yes |
| [`0xFEEC`](https://github.com/open-quantum-safe/oqs-provider/blob/0.9.0/ALGORITHMS.md) | mldsa87_bp384 (OQS 0.9) | ML-DSA | composite | OQS | **old** (obsolete) | yes |
| [`0xFEEE`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | mayo1 (OQS 0.8) | MAYO | pure | OQS | **old** (obsolete) | yes |
| [`0xFEEF`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | mayo2 (OQS 0.8) | MAYO | pure | OQS | **old** (obsolete) | yes |
| [`0xFEF0`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | mayo3 (OQS 0.8) | MAYO | pure | OQS | **old** (obsolete) | yes |
| [`0xFEF1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | mayo5 (OQS 0.8) | MAYO | pure | OQS | **old** (obsolete) | yes |
| [`0xFEF2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p256_mayo1 (OQS 0.8) | MAYO | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEF3`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p256_mayo2 (OQS 0.8) | MAYO | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEF4`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p384_mayo3 (OQS 0.8) | MAYO | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEF5`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | p521_mayo5 (OQS 0.8) | MAYO | hybrid | OQS | **old** (obsolete) | yes |
| [`0xFEF6`](https://github.com/open-quantum-safe/oqs-provider/blob/0.8.0/ALGORITHMS.md) | CROSSrsdp128balanced (OQS 0.8) | CROSS | pure | OQS | **old** (obsolete) | yes |
| [`0xFF22`](https://github.com/open-quantum-safe/oqs-provider/blob/0.10.0/ALGORITHMS.md) | CROSSrsdp128balanced (OQS 0.10) | CROSS | pure | OQS | **old** (obsolete) | yes |
| [`0xFE4D`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | haetae2 (KpqC oqs-provider fork) | HAETAE | pure | Korea | experimental | yes |
| [`0xFE50`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | haetae3 (KpqC oqs-provider fork) | HAETAE | pure | Korea | experimental | yes |
| [`0xFE53`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | haetae5 (KpqC oqs-provider fork) | HAETAE | pure | Korea | experimental | yes |
| [`0xFE4F`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p256_haetae2 (KpqC oqs-provider fork) | HAETAE | hybrid | Korea | experimental | yes |
| [`0xFE52`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p384_haetae3 (KpqC oqs-provider fork) | HAETAE | hybrid | Korea | experimental | yes |
| [`0xFE55`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p521_haetae5 (KpqC oqs-provider fork) | HAETAE | hybrid | Korea | experimental | yes |
| [`0xFE31`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer128s (KpqC oqs-provider fork) | AIMer | pure | Korea | experimental | yes |
| [`0xFE56`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer128f (KpqC oqs-provider fork) | AIMer | pure | Korea | experimental | yes |
| [`0xFE34`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer192s (KpqC oqs-provider fork) | AIMer | pure | Korea | experimental | yes |
| [`0xFE58`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer192f (KpqC oqs-provider fork) | AIMer | pure | Korea | experimental | yes |
| [`0xFE37`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer256s (KpqC oqs-provider fork) | AIMer | pure | Korea | experimental | yes |
| [`0xFE5A`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer256f (KpqC oqs-provider fork) | AIMer | pure | Korea | experimental | yes |
| [`0xFE33`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p256_aimer128s (KpqC oqs-provider fork) | AIMer | hybrid | Korea | experimental | yes |
| [`0xFE57`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p256_aimer128f (KpqC oqs-provider fork) | AIMer | hybrid | Korea | experimental | yes |
| [`0xFE36`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p384_aimer192s (KpqC oqs-provider fork) | AIMer | hybrid | Korea | experimental | yes |
| [`0xFE59`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p384_aimer192f (KpqC oqs-provider fork) | AIMer | hybrid | Korea | experimental | yes |
| [`0xFE39`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p521_aimer256s (KpqC oqs-provider fork) | AIMer | hybrid | Korea | experimental | yes |
| [`0xFE5B`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p521_aimer256f (KpqC oqs-provider fork) | AIMer | hybrid | Korea | experimental | yes |
| [`0x090E`](https://www.ietf.org/archive/id/draft-reddy-tls-composite-mldsa-05.txt) | mldsa65_rsa4096_pkcs1_sha384 (draft 2025) / mldsa44_rsa_pss_pss_sha256 (draft 2024) | ML-DSA | composite | IETF | **old** (obsolete) | yes |

### X.509 certificates

Certificates are identified by the OIDs of their public key (`certificate.key_alg` in Zeek's `x509.log`) and of the issuer's signature (`certificate.sig_alg`). A trailing `.*` matches every OID below the arc. Certificates are visible in TLS 1.2 and earlier handshakes only, because TLS 1.3 encrypts them.

Zeek prints OpenSSL's name for an algorithm. When OpenSSL does not know the OID, Zeek logs the dotted OID as the key algorithm and an empty signature algorithm (checked with Zeek 8.0.6 and 9.0.2). A certificate that is signed with such an algorithm therefore cannot be recognized in `x509.log`. This is the case for 459 of the 490 identifiers below. The Rust parser always records both OIDs, as `pqsee.key_alg_oid` and `pqsee.sig_alg_oid`, with the key and signature sizes (`pqsee.key_bytes`, `pqsee.sig_bytes`).

A certificate can also carry a second, post-quantum key and signature in extensions while its own algorithms are classical. Zeek does not log these. The Rust parser records the alternative key and signature of X.509 (2019) (`pqsee.alt_key_alg_oid`, `pqsee.alt_sig_alg_oid`), the algorithms of a chameleon delta certificate (`pqsee.delta_key_alg_oid`, `pqsee.delta_sig_alg_oid`), and whether the certificate names a related certificate (`pqsee.related_certificate`, RFC 9763).

This count is for a Zeek built with OpenSSL 4.1. ML-DSA and SLH-DSA names need OpenSSL 3.5 or newer.

| OID | Algorithm | Family | Type | Origin | Status | Rust parser |
| --- | --- | --- | --- | --- | --- | --- |
| [`2.16.840.1.101.3.4.3.17`](https://www.rfc-editor.org/rfc/rfc9881) | ML-DSA-44 | ML-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.18`](https://www.rfc-editor.org/rfc/rfc9881) | ML-DSA-65 | ML-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.19`](https://www.rfc-editor.org/rfc/rfc9881) | ML-DSA-87 | ML-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.20`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-128s | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.21`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-128f | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.22`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-192s | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.23`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-192f | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.24`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-256s | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.25`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-256f | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.26`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-128s | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.27`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-128f | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.28`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-192s | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.29`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-192f | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.30`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-256s | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.31`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-256f | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.32`](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration) | HASH-ML-DSA-44-WITH-SHA512 | ML-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.33`](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration) | HASH-ML-DSA-65-WITH-SHA512 | ML-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.34`](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration) | HASH-ML-DSA-87-WITH-SHA512 | ML-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.35`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-128s-WITH-SHA256 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.36`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-128f-WITH-SHA256 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.37`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-192s-WITH-SHA512 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.38`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-192f-WITH-SHA512 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.39`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-256s-WITH-SHA512 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.40`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHA2-256f-WITH-SHA512 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.41`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-128s-WITH-SHAKE128 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.42`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-128f-WITH-SHAKE128 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.43`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-192s-WITH-SHAKE256 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.44`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-192f-WITH-SHAKE256 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.45`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-256s-WITH-SHAKE256 | SLH-DSA | pure | NIST | standard | yes |
| [`2.16.840.1.101.3.4.3.46`](https://www.rfc-editor.org/rfc/rfc9909) | SLH-DSA-SHAKE-256f-WITH-SHAKE256 | SLH-DSA | pure | NIST | standard | yes |
| [`1.3.6.1.5.5.7.6.37`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA44-RSA2048-PSS-SHA256 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.38`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA44-RSA2048-PKCS15-SHA256 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.39`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA44-Ed25519-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.40`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA44-ECDSA-P256-SHA256 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.41`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-RSA3072-PSS-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.42`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-RSA3072-PKCS15-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.43`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-RSA4096-PSS-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.44`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-RSA4096-PKCS15-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.45`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-ECDSA-P256-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.46`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-ECDSA-P384-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.47`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-ECDSA-brainpoolP256r1-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.48`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA65-Ed25519-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.49`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-ECDSA-P384-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.50`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-ECDSA-brainpoolP384r1-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.51`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-Ed448-SHAKE256 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.52`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-RSA3072-PSS-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.53`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-RSA4096-PSS-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`1.3.6.1.5.5.7.6.54`](https://www.rfc-editor.org/rfc/rfc10073) | id-MLDSA87-ECDSA-P521-SHA512 | ML-DSA | composite | IETF | standard | yes |
| [`2.16.840.1.114027.80.8.1.*`](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/) | Composite ML-DSA prototype | ML-DSA | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.9.1.*`](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/) | Composite ML-DSA prototype | ML-DSA | composite | IETF | **old** (obsolete) | yes |
| [`1.3.6.1.5.5.7.6.34`](https://www.rfc-editor.org/rfc/rfc9802) | XMSS | XMSS | stateful hash-based | NIST | standard | yes |
| [`1.3.6.1.5.5.7.6.35`](https://www.rfc-editor.org/rfc/rfc9802) | XMSS^MT | XMSS | stateful hash-based | NIST | standard | yes |
| [`1.2.840.113549.1.9.16.3.17`](https://www.rfc-editor.org/rfc/rfc9708) | id-alg-hss-lms-hashsig | LMS | stateful hash-based | NIST | standard | yes |
| [`1.2.840.113549.1.9.16.3.17.1`](https://github.com/guanzhi/GmSSL/blob/master/src/x509_alg.c) | LMS (GmSSL) | LMS | stateful hash-based | NIST | experimental | yes |
| [`1.3.9999.3.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | Falcon and hybrids (OQS) | FN-DSA | mixed | OQS | experimental | yes |
| [`1.3.9999.3.11`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | falcon512 (OQS) | FN-DSA | pure | OQS | experimental | yes |
| [`1.3.9999.3.12`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_falcon512 (OQS) | FN-DSA | hybrid | OQS | experimental | yes |
| [`1.3.9999.3.13`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | rsa3072_falcon512 (OQS) | FN-DSA | hybrid | OQS | experimental | yes |
| [`1.3.9999.3.14`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | falcon1024 (OQS) | FN-DSA | pure | OQS | experimental | yes |
| [`1.3.9999.3.15`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_falcon1024 (OQS) | FN-DSA | hybrid | OQS | experimental | yes |
| [`1.3.9999.3.16`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | falconpadded512 (OQS) | FN-DSA | pure | OQS | experimental | yes |
| [`1.3.9999.3.17`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_falconpadded512 (OQS) | FN-DSA | hybrid | OQS | experimental | yes |
| [`1.3.9999.3.18`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | rsa3072_falconpadded512 (OQS) | FN-DSA | hybrid | OQS | experimental | yes |
| [`1.3.9999.3.19`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | falconpadded1024 (OQS) | FN-DSA | pure | OQS | experimental | yes |
| [`1.3.9999.3.20`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_falconpadded1024 (OQS) | FN-DSA | hybrid | OQS | experimental | yes |
| [`1.3.9999.7.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | ML-DSA hybrids (OQS) | ML-DSA | hybrid | OQS | experimental | yes |
| [`1.3.9999.7.5`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_mldsa44 (OQS) | ML-DSA | hybrid | OQS | experimental | yes |
| [`1.3.9999.7.6`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | rsa3072_mldsa44 (OQS) | ML-DSA | hybrid | OQS | experimental | yes |
| [`1.3.9999.7.7`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_mldsa65 (OQS) | ML-DSA | hybrid | OQS | experimental | yes |
| [`1.3.9999.7.8`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_mldsa87 (OQS) | ML-DSA | hybrid | OQS | experimental | yes |
| [`1.3.9999.8.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MAYO and hybrids (OQS) | MAYO | mixed | OQS | experimental | yes |
| [`1.3.9999.8.1.3`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mayo1 (OQS 0.12) | MAYO | pure | OQS | experimental | yes |
| [`1.3.9999.8.1.4`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_mayo1 (OQS 0.12) | MAYO | hybrid | OQS | experimental | yes |
| [`1.3.9999.8.1.5`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mayo1 (OQS) | MAYO | pure | OQS | experimental | yes |
| [`1.3.9999.8.1.6`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_mayo1 (OQS) | MAYO | hybrid | OQS | experimental | yes |
| [`1.3.9999.8.2.3`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mayo2 (OQS 0.12) | MAYO | pure | OQS | experimental | yes |
| [`1.3.9999.8.2.4`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_mayo2 (OQS 0.12) | MAYO | hybrid | OQS | experimental | yes |
| [`1.3.9999.8.2.5`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mayo2 (OQS) | MAYO | pure | OQS | experimental | yes |
| [`1.3.9999.8.2.6`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_mayo2 (OQS) | MAYO | hybrid | OQS | experimental | yes |
| [`1.3.9999.8.3.3`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mayo3 (OQS 0.12) | MAYO | pure | OQS | experimental | yes |
| [`1.3.9999.8.3.4`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_mayo3 (OQS 0.12) | MAYO | hybrid | OQS | experimental | yes |
| [`1.3.9999.8.3.5`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mayo3 (OQS) | MAYO | pure | OQS | experimental | yes |
| [`1.3.9999.8.3.6`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_mayo3 (OQS) | MAYO | hybrid | OQS | experimental | yes |
| [`1.3.9999.8.5.3`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mayo5 (OQS 0.12) | MAYO | pure | OQS | experimental | yes |
| [`1.3.9999.8.5.4`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_mayo5 (OQS 0.12) | MAYO | hybrid | OQS | experimental | yes |
| [`1.3.9999.8.5.5`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mayo5 (OQS) | MAYO | pure | OQS | experimental | yes |
| [`1.3.9999.8.5.6`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_mayo5 (OQS) | MAYO | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SNOVA and hybrids (OQS) | SNOVA | mixed | OQS | experimental | yes |
| [`1.3.9999.10.1.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova2454 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.1.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_snova2454 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.1.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova1k (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.1.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_snova1k (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.10.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova2455 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.10.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_snova2455 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.10.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_snova1ka (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.11.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova60104 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.11.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_snova60104 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.11.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_snova1ba (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.12.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova2965 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.12.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_snova2965 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.12.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_snova1sa (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.13.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_snova3ka (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.14.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_snova3ba (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.15.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_snova3sa (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.16.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_snova5ka (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.17.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_snova5ba (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.18.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_snova5sa (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.2.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova2454shake (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_snova2454shake (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.2.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova1b (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.2.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_snova1b (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.3.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova2454esk (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.3.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_snova2454esk (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.3.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova1s (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.3.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_snova1s (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.4.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova2454shakeesk (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.4.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_snova2454shakeesk (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.4.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova3k (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.4.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_snova3k (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.5.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova37172 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.5.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_snova37172 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.5.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova3b (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.5.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_snova3b (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.6.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova2583 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.6.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_snova2583 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.6.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova3s (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.6.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_snova3s (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.7.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova56252 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.7.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_snova56252 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.7.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova5k (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.7.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_snova5k (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.8.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova49113 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.8.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_snova49113 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.8.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova5b (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.8.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_snova5b (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.9.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | snova3784 (OQS 0.12) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.9.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_snova3784 (OQS 0.12) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.10.9.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova5s (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.9999.10.9.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_snova5s (OQS) | SNOVA | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | MQOM and hybrids (OQS) | MQOM | mixed | OQS | experimental, **unsure** | yes |
| [`1.3.9999.11.1.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat1gf16fastr5 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.1.10`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_mqom3cat1gf16fastct (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.1.11`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat1gf16fastot (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.1.12`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_mqom3cat1gf16fastot (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.1.13`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat1gf16shortct (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.1.14`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_mqom3cat1gf16shortct (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.1.15`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat1gf16shortot (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.1.16`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_mqom3cat1gf16shortot (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.1.17`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat1gf2shorterct (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.1.18`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_mqom3cat1gf2shorterct (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.1.19`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat1gf2shorterot (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.1.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_mqom2cat1gf16fastr5 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.1.20`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_mqom3cat1gf2shorterot (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.1.3`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat1gf16fastr3 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.1.4`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_mqom2cat1gf16fastr3 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.1.5`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat1gf16shortr5 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.1.6`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_mqom2cat1gf16shortr5 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.1.7`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat1gf16shortr3 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.1.8`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_mqom2cat1gf16shortr3 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.1.9`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat1gf16fastct (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.3.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat3gf16fastr5 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.3.10`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_mqom3cat3gf16fastct (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.3.11`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat3gf16fastot (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.3.12`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_mqom3cat3gf16fastot (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.3.13`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat3gf16shortct (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.3.14`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_mqom3cat3gf16shortct (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.3.15`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat3gf16shortot (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.3.16`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_mqom3cat3gf16shortot (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.3.17`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat3gf2shorterct (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.3.18`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_mqom3cat3gf2shorterct (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.3.19`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat3gf2shorterot (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.3.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_mqom2cat3gf16fastr5 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.3.20`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_mqom3cat3gf2shorterot (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.3.3`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat3gf16fastr3 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.3.4`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_mqom2cat3gf16fastr3 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.3.5`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat3gf16shortr5 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.3.6`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_mqom2cat3gf16shortr5 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.3.7`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat3gf16shortr3 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.3.8`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_mqom2cat3gf16shortr3 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.3.9`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat3gf16fastct (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.5.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat5gf16fastr5 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.5.10`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_mqom3cat5gf16fastct (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.5.11`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat5gf16fastot (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.5.12`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_mqom3cat5gf16fastot (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.5.13`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat5gf16shortct (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.5.14`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_mqom3cat5gf16shortct (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.5.15`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat5gf16shortot (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.5.16`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_mqom3cat5gf16shortot (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.5.17`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat5gf2shorterct (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.5.18`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_mqom3cat5gf2shorterct (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.5.19`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat5gf2shorterot (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.5.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_mqom2cat5gf16fastr5 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.5.20`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_mqom3cat5gf2shorterot (OQS) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.5.3`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat5gf16fastr3 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.5.4`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_mqom2cat5gf16fastr3 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.5.5`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat5gf16shortr5 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.5.6`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_mqom2cat5gf16shortr5 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.5.7`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | mqom2cat5gf16shortr3 (OQS 0.12) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.11.5.8`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_mqom2cat5gf16shortr3 (OQS 0.12) | MQOM | hybrid | OQS | experimental | yes |
| [`1.3.9999.11.5.9`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | mqom3cat5gf16fastct (OQS) | MQOM | pure | OQS | experimental | yes |
| [`1.3.9999.9.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | UOV hybrids (OQS) | UOV | mixed | OQS | experimental | yes |
| [`1.3.9999.9.1.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_Is (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`1.3.9999.9.1.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_OV_Is (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.1.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_ov_is (OQS) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.10.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_Ip_pkc_skc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`1.3.9999.9.10.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_OV_Ip_pkc_skc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.10.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_ov_ip_pkc_skc (OQS) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.11.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_III_pkc_skc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`1.3.9999.9.11.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_OV_III_pkc_skc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.11.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_ov_iii_pkc_skc (OQS) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.12.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_V_pkc_skc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`1.3.9999.9.12.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_OV_V_pkc_skc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.12.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_ov_v_pkc_skc (OQS) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.2.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_Ip (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`1.3.9999.9.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_OV_Ip (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.2.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_ov_ip (OQS) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.3.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_III (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`1.3.9999.9.3.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_OV_III (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.3.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_ov_iii (OQS) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.4.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_V (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`1.3.9999.9.4.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_OV_V (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.4.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_ov_v (OQS) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.5.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_Is_pkc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`1.3.9999.9.5.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_OV_Is_pkc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.5.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_ov_is_pkc (OQS) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.6.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_Ip_pkc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`1.3.9999.9.6.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_OV_Ip_pkc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.6.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_ov_ip_pkc (OQS) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.7.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_III_pkc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`1.3.9999.9.7.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p384_OV_III_pkc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.7.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_ov_iii_pkc (OQS) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.8.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_V_pkc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`1.3.9999.9.8.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p521_OV_V_pkc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.8.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_ov_v_pkc (OQS) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.9.1`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | OV_Is_pkc_skc (OQS 0.12) | UOV | pure | OQS | experimental | yes |
| [`1.3.9999.9.9.2`](https://github.com/open-quantum-safe/oqs-provider/blob/0.12.0/ALGORITHMS.md) | p256_OV_Is_pkc_skc (OQS 0.12) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.9.9.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_ov_is_pkc_skc (OQS) | UOV | hybrid | OQS | experimental | yes |
| [`1.3.9999.12.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | FAEST hybrids (OQS) | FAEST | hybrid | OQS | experimental | yes |
| [`1.3.9999.12.1.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_faest128s (OQS) | FAEST | hybrid | OQS | experimental | yes |
| [`1.3.9999.12.10.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_faestem192f (OQS) | FAEST | hybrid | OQS | experimental | yes |
| [`1.3.9999.12.11.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_faestem256s (OQS) | FAEST | hybrid | OQS | experimental | yes |
| [`1.3.9999.12.12.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_faestem256f (OQS) | FAEST | hybrid | OQS | experimental | yes |
| [`1.3.9999.12.2.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_faest128f (OQS) | FAEST | hybrid | OQS | experimental | yes |
| [`1.3.9999.12.3.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_faest192s (OQS) | FAEST | hybrid | OQS | experimental | yes |
| [`1.3.9999.12.4.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_faest192f (OQS) | FAEST | hybrid | OQS | experimental | yes |
| [`1.3.9999.12.5.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_faest256s (OQS) | FAEST | hybrid | OQS | experimental | yes |
| [`1.3.9999.12.6.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_faest256f (OQS) | FAEST | hybrid | OQS | experimental | yes |
| [`1.3.9999.12.7.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_faestem128s (OQS) | FAEST | hybrid | OQS | experimental | yes |
| [`1.3.9999.12.8.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_faestem128f (OQS) | FAEST | hybrid | OQS | experimental | yes |
| [`1.3.9999.12.9.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_faestem192s (OQS) | FAEST | hybrid | OQS | experimental | yes |
| [`1.3.9999.13.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SDitH hybrids (OQS) | SDitH | hybrid | OQS | experimental, **unsure** | yes |
| [`1.3.9999.13.13.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_sdith3l1gf2short (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`1.3.9999.13.14.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_sdith3l1gf2fast (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`1.3.9999.13.15.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_sdith3l3gf2short (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`1.3.9999.13.16.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_sdith3l3gf2fast (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`1.3.9999.13.17.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_sdith3l5gf2short (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`1.3.9999.13.18.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_sdith3l5gf2fast (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`1.3.9999.13.19.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_sdith3l1gf2shortcipherpow (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`1.3.9999.13.20.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_sdith3l1gf2fastcipherpow (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`1.3.9999.13.21.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_sdith3l3gf2shortcipherpow (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`1.3.9999.13.22.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_sdith3l3gf2fastcipherpow (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`1.3.9999.13.23.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_sdith3l5gf2shortcipherpow (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`1.3.9999.13.24.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_sdith3l5gf2fastcipherpow (OQS) | SDitH | hybrid | OQS | experimental | yes |
| [`1.3.9999.14.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SQIsign hybrids (OQS) | SQIsign | hybrid | OQS | experimental, **unsure** | yes |
| [`1.3.9999.14.1.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_sqisignp3243 (OQS) | SQIsign | hybrid | OQS | experimental | yes |
| [`1.3.9999.14.2.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_sqisignp50027 (OQS) | SQIsign | hybrid | OQS | experimental | yes |
| [`1.3.9999.14.3.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_sqisignp66417 (OQS) | SQIsign | hybrid | OQS | experimental | yes |
| [`1.3.9999.15.1.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q127l3shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.10.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q31l3shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.11.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q31l10shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.12.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q7l10shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.13.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q127l10shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.14.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q127l10shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.15.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q127l10shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.16.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q127l3aes (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.9999.15.16.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q127l3aes (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.17.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q31l3aes (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.9999.15.17.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q31l3aes (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.18.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q31l10aes (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.9999.15.18.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q31l10aes (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.19.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q7l10aes (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.9999.15.19.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q7l10aes (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.2.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q31l3shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.20.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q127l3aes (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.9999.15.20.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q127l3aes (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.21.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q31l3aes (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.9999.15.21.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q31l3aes (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.22.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q31l10aes (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.9999.15.22.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q31l10aes (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.23.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q7l10aes (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.9999.15.23.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q7l10aes (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.24.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q127l3aes (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.9999.15.24.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q127l3aes (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.25.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q31l3aes (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.9999.15.25.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q31l3aes (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.26.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q31l10aes (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.9999.15.26.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q31l10aes (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.27.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q7l10aes (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.9999.15.27.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q7l10aes (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.28.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q127l10aes (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.9999.15.28.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q127l10aes (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.29.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q127l10aes (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.9999.15.29.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q127l10aes (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.3.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q31l10shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.30.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q127l10aes (OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.9999.15.30.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q127l10aes (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.4.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q7l10shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.5.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q127l3shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.6.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q31l3shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.7.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q31l10shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.8.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q7l10shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.15.9.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q127l3shake (OQS) | QR-UOV | hybrid | Japan | experimental | yes |
| [`1.3.9999.6.*`](https://github.com/open-quantum-safe/oqs-provider/blob/0.5.3/oqs-template/generate.yml) | SPHINCS+ (OQS legacy) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`1.3.9999.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | Other OQS experimental | OQS | mixed | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.14.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | UOV (OQS) | UOV | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.14.1.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_is (OQS) | UOV | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.14.10.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_v (OQS) | UOV | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.14.11.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_v_pkc (OQS) | UOV | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.14.12.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_v_pkc_skc (OQS) | UOV | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.14.2.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_is_pkc (OQS) | UOV | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.14.3.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_is_pkc_skc (OQS) | UOV | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.14.4.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_ip (OQS) | UOV | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.14.5.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_ip_pkc (OQS) | UOV | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.14.6.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_ip_pkc_skc (OQS) | UOV | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.14.7.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_iii (OQS) | UOV | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.14.8.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_iii_pkc (OQS) | UOV | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.14.9.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | ov_iii_pkc_skc (OQS) | UOV | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.11.*`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | SNOVA (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.11.45.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova1ka (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.11.46.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova1ba (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.11.47.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova1sa (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.11.48.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova3ka (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.11.49.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova3ba (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.11.50.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova3sa (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.11.51.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova5ka (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.11.52.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova5ba (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.11.53.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | snova5sa (OQS) | SNOVA | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.12.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | FAEST (OQS) | FAEST | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.12.1.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faest128s (OQS) | FAEST | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.12.10.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faestem192f (OQS) | FAEST | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.12.11.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faestem256s (OQS) | FAEST | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.12.12.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faestem256f (OQS) | FAEST | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.12.2.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faest128f (OQS) | FAEST | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.12.3.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faest192s (OQS) | FAEST | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.12.4.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faest192f (OQS) | FAEST | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.12.5.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faest256s (OQS) | FAEST | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.12.6.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faest256f (OQS) | FAEST | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.12.7.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faestem128s (OQS) | FAEST | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.12.8.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faestem128f (OQS) | FAEST | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.12.9.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | faestem192s (OQS) | FAEST | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.16.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SDitH (OQS) | SDitH | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.16.13.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l1gf2short (OQS) | SDitH | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.16.14.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l1gf2fast (OQS) | SDitH | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.16.15.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l3gf2short (OQS) | SDitH | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.16.16.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l3gf2fast (OQS) | SDitH | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.16.17.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l5gf2short (OQS) | SDitH | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.16.18.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l5gf2fast (OQS) | SDitH | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.16.19.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l1gf2shortcipherpow (OQS) | SDitH | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.16.20.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l1gf2fastcipherpow (OQS) | SDitH | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.16.21.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l3gf2shortcipherpow (OQS) | SDitH | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.16.22.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l3gf2fastcipherpow (OQS) | SDitH | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.16.23.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l5gf2shortcipherpow (OQS) | SDitH | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.16.24.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sdith3l5gf2fastcipherpow (OQS) | SDitH | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.19.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | SQIsign (OQS) | SQIsign | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.19.1.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sqisignp3243 (OQS) | SQIsign | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.19.2.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sqisignp50027 (OQS) | SQIsign | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.19.3.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | sqisignp66417 (OQS) | SQIsign | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.1`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q127L3v156m54 (Bouncy Castle 1.85-1.87) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q31L3v165m60 (Bouncy Castle 1.85-1.87) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.3`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q31L10v600m70 (Bouncy Castle 1.85-1.87) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.4`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q7L10v740m100 (Bouncy Castle 1.85-1.87) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.5`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q127L3v228m78 (Bouncy Castle 1.85-1.87) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.6`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q31L3v246m87 (Bouncy Castle 1.85-1.87) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.7`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q31L10v890m100 (Bouncy Castle 1.85-1.87) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.8`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q7L10v1100m140 (Bouncy Castle 1.85-1.87) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.9`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q127L3v306m105 (Bouncy Castle 1.85-1.87) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.10`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q31L3v324m114 (Bouncy Castle 1.85-1.87) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.11`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q31L10v1120m120 (Bouncy Castle 1.85-1.87) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.12`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q7L10v1490m190 (Bouncy Castle 1.85-1.87) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.1.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q127L3v156m54 (Bouncy Castle; NIST round 2) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.2.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q31L3v165m60 (Bouncy Castle; NIST round 2) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.3.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q31L10v600m70 (Bouncy Castle; NIST round 2) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.4.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q7L10v740m100 (Bouncy Castle; NIST round 2) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.5.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q127L3v228m78 (Bouncy Castle; NIST round 2) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.6.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q31L3v246m87 (Bouncy Castle; NIST round 2) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.7.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q31L10v890m100 (Bouncy Castle; NIST round 2) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.8.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q7L10v1100m140 (Bouncy Castle; NIST round 2) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.9.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q127L3v306m105 (Bouncy Castle; NIST round 2) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.10.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q31L3v324m114 (Bouncy Castle; NIST round 2) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.11.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q31L10v1120m120 (Bouncy Castle; NIST round 2) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.12.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q7L10v1490m190 (Bouncy Castle; NIST round 2) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.1.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q127l3shake (Bouncy Castle; OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.10.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q31l3shake (Bouncy Castle; OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.11.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q31l10shake (Bouncy Castle; OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.12.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q7l10shake (Bouncy Castle; OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.13.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q127l10shake (Bouncy Castle; OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.14.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q127l10shake (Bouncy Castle; OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.15.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q127l10shake (Bouncy Castle; OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.2.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q31l3shake (Bouncy Castle; OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.3.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q31l10shake (Bouncy Castle; OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.4.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q7l10shake (Bouncy Castle; OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.5.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q127l3shake (Bouncy Castle; OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.6.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q31l3shake (Bouncy Castle; OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.7.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q31l10shake (Bouncy Castle; OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.8.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q7l10shake (Bouncy Castle; OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.22554.2.17.9.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q127l3shake (Bouncy Castle; OQS) | QR-UOV | pure | Japan | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.*`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | CROSS (OQS) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.1.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdp128balanced (OQS) / CROSSrsdp128balanced (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.10.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdpg128balanced (OQS) / CROSSrsdpg128balanced (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.11.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdpg128fast (OQS) / CROSSrsdpg128fast (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.12.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdpg128small (OQS) / CROSSrsdpg128small (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.13.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdpg192balanced (OQS) / CROSSrsdpg192balanced (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.14.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdpg192fast (OQS) / CROSSrsdpg192fast (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.15.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdpg192small (OQS) / CROSSrsdpg192small (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.16.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdpg256balanced (OQS) / CROSSrsdpg256balanced (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.17.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdpg256fast (OQS) / CROSSrsdpg256fast (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.18.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdpg256small (OQS) / CROSSrsdpg256small (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.2.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdp128fast (OQS) / CROSSrsdp128fast (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.3.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdp128small (OQS) / CROSSrsdp128small (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.4.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdp192balanced (OQS) / CROSSrsdp192balanced (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.5.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdp192fast (OQS) / CROSSrsdp192fast (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.6.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdp192small (OQS) / CROSSrsdp192small (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.62245.2.1.9.2.2`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | crossrsdp256small (OQS) / CROSSrsdp256small (OQS 0.12) | CROSS | pure | OQS | experimental | yes |
| [`1.3.6.1.4.1.2.267.*`](https://github.com/open-quantum-safe/oqs-provider/blob/0.5.3/oqs-template/generate.yml) | Dilithium/Kyber round 3 (legacy) | Dilithium | pure | OQS | **old** (obsolete) | yes |
| [`1.3.6.1.4.1.22554.2.18.1`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | haetae2 (Bouncy Castle) | HAETAE | pure | Korea | experimental | yes |
| [`1.3.6.1.4.1.22554.2.18.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | haetae3 (Bouncy Castle) | HAETAE | pure | Korea | experimental | yes |
| [`1.3.6.1.4.1.22554.2.18.3`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | haetae5 (Bouncy Castle) | HAETAE | pure | Korea | experimental | yes |
| [`1.3.6.1.4.1.22554.2.20.1`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | aimer128f (Bouncy Castle) | AIMer | pure | Korea | experimental | yes |
| [`1.3.6.1.4.1.22554.2.20.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | aimer128s (Bouncy Castle) | AIMer | pure | Korea | experimental | yes |
| [`1.3.6.1.4.1.22554.2.20.3`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | aimer192f (Bouncy Castle) | AIMer | pure | Korea | experimental | yes |
| [`1.3.6.1.4.1.22554.2.20.4`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | aimer192s (Bouncy Castle) | AIMer | pure | Korea | experimental | yes |
| [`1.3.6.1.4.1.22554.2.20.5`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | aimer256f (Bouncy Castle) | AIMer | pure | Korea | experimental | yes |
| [`1.3.6.1.4.1.22554.2.20.6`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | aimer256s (Bouncy Castle) | AIMer | pure | Korea | experimental | yes |
| [`1.3.9999.100.1`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | haetae2 (oqs-provider-with-kpqc) | HAETAE | pure | Korea | experimental | yes |
| [`1.3.9999.100.2`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | haetae3 (oqs-provider-with-kpqc) | HAETAE | pure | Korea | experimental | yes |
| [`1.3.9999.100.3`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | haetae5 (oqs-provider-with-kpqc) | HAETAE | pure | Korea | experimental | yes |
| [`1.3.9999.100.4`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer128f (oqs-provider-with-kpqc) | AIMer | pure | Korea | experimental | yes |
| [`1.3.9999.100.5`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer128s (oqs-provider-with-kpqc) | AIMer | pure | Korea | experimental | yes |
| [`1.3.9999.100.6`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer192f (oqs-provider-with-kpqc) | AIMer | pure | Korea | experimental | yes |
| [`1.3.9999.100.7`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer192s (oqs-provider-with-kpqc) | AIMer | pure | Korea | experimental | yes |
| [`1.3.9999.100.8`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer256f (oqs-provider-with-kpqc) | AIMer | pure | Korea | experimental | yes |
| [`1.3.9999.100.9`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer256s (oqs-provider-with-kpqc) | AIMer | pure | Korea | experimental | yes |
| [`1.2.156.10197.1.304.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-44 (tlcp-pqc fork) | ML-DSA | pure | China | experimental | yes |
| [`1.2.156.10197.1.306.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/aigis-provider/include/aigis_cert.h) | Aigis-sig1 (tlcp-pqc fork) | Aigis-sig | pure | China | experimental | yes |
| [`1.2.156.10197.1.505.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-44 with SM3 (tlcp-pqc fork) | ML-DSA | pure | China | experimental | yes |
| [`1.2.156.10197.1.505.2`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-65 with SM3 (tlcp-pqc fork) | ML-DSA | pure | China | experimental | yes |
| [`1.2.156.10197.1.505.3`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-87 with SM3 (tlcp-pqc fork) | ML-DSA | pure | China | experimental | yes |
| [`1.2.156.10197.1.506.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-44 + SM2 with SM3 (tlcp-pqc fork) | ML-DSA | composite | China | experimental | yes |
| [`1.2.156.10197.1.506.2`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-65 + SM2 with SM3 (tlcp-pqc fork) | ML-DSA | composite | China | experimental | yes |
| [`1.2.156.10197.1.506.3`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-87 + SM2 with SM3 (tlcp-pqc fork) | ML-DSA | composite | China | experimental | yes |
| [`1.2.156.10197.1.508.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-44 + SM2 key (tlcp-pqc fork) | ML-DSA | composite | China | experimental | yes |
| [`1.2.156.10197.1.508.2`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-65 + SM2 key (tlcp-pqc fork) | ML-DSA | composite | China | experimental | yes |
| [`1.2.156.10197.1.508.3`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-87 + SM2 key (tlcp-pqc fork) | ML-DSA | composite | China | experimental | yes |
| [`1.2.156.10197.1.509.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/aigis-provider/include/aigis_cert.h) | Aigis-sig1 with SM3 (tlcp-pqc fork) | Aigis-sig | pure | China | experimental | yes |
| [`1.2.156.10197.1.510.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/aigis-provider/include/aigis_cert.h) | Aigis-sig1 + SM2 with SM3 (tlcp-pqc fork) | Aigis-sig | composite | China | experimental | yes |
| [`1.2.156.10197.1.512.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/aigis-provider/include/aigis_cert.h) | Aigis-sig1 + SM2 key (tlcp-pqc fork) | Aigis-sig | composite | China | experimental | yes |
| [`1.3.6.1.4.1.22554.2.1.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | SPHINCS-256 (Bouncy Castle) | SPHINCS | pure | Bouncy Castle | **old** (obsolete) | yes |
| [`1.3.6.1.4.1.22554.2.2.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | XMSS (Bouncy Castle) | XMSS | stateful hash-based | Bouncy Castle | experimental | yes |
| [`1.3.6.1.4.1.22554.2.3.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | XMSS^MT (Bouncy Castle) | XMSS | stateful hash-based | Bouncy Castle | experimental | yes |
| [`1.3.6.1.4.1.22554.2.4.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qTESLA (Bouncy Castle) | qTESLA | pure | Bouncy Castle | **old** (obsolete) | yes |
| [`1.3.6.1.4.1.22554.2.5.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | SPHINCS+ (Bouncy Castle) | SPHINCS+ | pure | Bouncy Castle | **old** (obsolete) | yes |
| [`1.3.6.1.4.1.22554.2.6.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | Picnic (Bouncy Castle) | Picnic | pure | Bouncy Castle | **old** (obsolete) | yes |
| [`1.3.6.1.4.1.22554.2.7.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | Falcon (Bouncy Castle) | FN-DSA | pure | Bouncy Castle | experimental | yes |
| [`1.3.6.1.4.1.22554.2.8.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | Dilithium (Bouncy Castle) | Dilithium | pure | Bouncy Castle | **old** (obsolete) | yes |
| [`1.3.6.1.4.1.22554.2.9.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | Rainbow (Bouncy Castle) | Rainbow | pure | Bouncy Castle | **old** (obsolete) | yes |
| [`1.3.6.1.4.1.22554.2.10.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | MAYO (Bouncy Castle) | MAYO | pure | Bouncy Castle | experimental | yes |
| [`1.3.6.1.4.1.22554.2.13.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | MQOM (Bouncy Castle) | MQOM | pure | Bouncy Castle | experimental | yes |
| [`1.3.6.1.4.1.22554.2.15.*`](https://github.com/bcgit/bc-java/blob/91ac102e76db7a7dfbdfb61d1e67847774288253/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | HAWK (Bouncy Castle) | HAWK | pure | Bouncy Castle | experimental | yes |
| [`2.16.840.1.114027.80.5.1.1`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Dilithium3-RSA-PKCS15-SHA256 | Dilithium | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.2`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Dilithium3-ECDSA-P256-SHA256 | Dilithium | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.3`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Dilithium3-ECDSA-brainpoolP256r1-SHA256 | Dilithium | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.4`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Dilithium3-Ed25519 | Dilithium | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.5`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Dilithium5-ECDSA-P384-SHA384 | Dilithium | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.6`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Dilithium5-ECDSA-brainpoolP384r1-SHA384 | Dilithium | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.7`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Dilithium5-Ed448 | Dilithium | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.8`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Falcon512-ECDSA-P256-SHA256 | FN-DSA | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.9`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Falcon512-ECDSA-brainpoolP256r1-SHA256 | FN-DSA | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.10`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Falcon512-Ed25519 | FN-DSA | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.8.1`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Falcon512-ECDSA-P256-SHA256 (2023) | FN-DSA | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.9.1`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Falcon512-ECDSA-brainpoolP256r1-SHA256 (2023) | FN-DSA | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.10.1`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Falcon512-Ed25519 (2023) | FN-DSA | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.11`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | SPHINCSplusSHA256128sSimple-ECDSA-P256-SHA256 | SPHINCS+ | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.12`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | SPHINCSplusSHA256128sSimple-ECDSA-brainpoolP256r1-SHA256 | SPHINCS+ | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.13`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | SPHINCSplusSHA256128sSimple-Ed25519 | SPHINCS+ | composite | IETF | **old** (obsolete) | yes |
| [`2.16.840.1.114027.80.5.1.14`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Dilithium3-RSA-PSS-SHA256 | Dilithium | composite | IETF | **old** (obsolete) | yes |
| [`1.3.6.1.4.1.18227.999.1.1.*`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Dilithium2 (OpenCA) | Dilithium | pure | OpenCA | **old** (obsolete) | yes |
| [`1.3.6.1.4.1.18227.999.1.2.*`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Dilithium3 (OpenCA) | Dilithium | pure | OpenCA | **old** (obsolete) | yes |
| [`1.3.6.1.4.1.18227.999.2.1.*`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Falcon-512 (OpenCA) | FN-DSA | pure | OpenCA | **old** (obsolete) | yes |
| [`1.3.6.1.4.1.18227.999.2.2.*`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Falcon-1024 (OpenCA) | FN-DSA | pure | OpenCA | **old** (obsolete) | yes |
| [`1.3.6.1.4.1.18227.999.2.3.*`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping_historical.md) | Falcon-512 (OpenCA 2023) | FN-DSA | pure | OpenCA | **old** (obsolete) | yes |

### SSH

SSH signatures are the server host key algorithms. Zeek logs the negotiated algorithm by name, whatever the name is, so every identifier below can appear in `ssh.log`. The algorithms that each side offers and the host key that the server actually sends must be parsed from the capture. `*` matches any text.

| What the key exchange shows | Rust parser |
| --- | --- |
| Negotiated host key algorithm | yes: `host_key_alg` |
| Host key algorithms that the client and the server offer | yes: `pqsee.client_host_key_algorithms`, `pqsee.server_host_key_algorithms` |
| Type of the host key that the server sends, and the algorithm of its signature | yes: `pqsee.host_key_type`, `pqsee.host_key_signature`, and their sizes `pqsee.host_key_bytes`, `pqsee.host_key_signature_bytes` |

| Host key algorithm | Family | Type | Origin | Status | Rust parser |
| --- | --- | --- | --- | --- | --- |
| [`ssh-mldsa-44`](https://datatracker.ietf.org/doc/draft-sfluhrer-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes |
| [`ssh-ml-dsa-44`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | **old** (obsolete) | yes |
| [`ssh-mldsa44`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | **old** (obsolete) | yes |
| [`mldsa-44`](https://datatracker.ietf.org/doc/draft-rpe-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes |
| [`x509v3-mldsa-44`](https://datatracker.ietf.org/doc/draft-rpe-ssh-x509-mldsa/) | ML-DSA | pure | NIST | draft, **iana-pending** | yes |
| [`ssh-mldsa-65`](https://datatracker.ietf.org/doc/draft-sfluhrer-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes |
| [`ssh-ml-dsa-65`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | **old** (obsolete) | yes |
| [`ssh-mldsa65`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | **old** (obsolete) | yes |
| [`mldsa-65`](https://datatracker.ietf.org/doc/draft-rpe-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes |
| [`x509v3-mldsa-65`](https://datatracker.ietf.org/doc/draft-rpe-ssh-x509-mldsa/) | ML-DSA | pure | NIST | draft, **iana-pending** | yes |
| [`ssh-mldsa-87`](https://datatracker.ietf.org/doc/draft-sfluhrer-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes |
| [`ssh-ml-dsa-87`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | **old** (obsolete) | yes |
| [`ssh-mldsa87`](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-00.txt) | ML-DSA | pure | NIST | **old** (obsolete) | yes |
| [`mldsa-87`](https://datatracker.ietf.org/doc/draft-rpe-ssh-mldsa/) | ML-DSA | pure | NIST | draft | yes |
| [`x509v3-mldsa-87`](https://datatracker.ietf.org/doc/draft-rpe-ssh-x509-mldsa/) | ML-DSA | pure | NIST | draft, **iana-pending** | yes |
| [`ssh-mldsa44-ed25519`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/) | ML-DSA | composite | IETF | draft | yes |
| [`ssh-mldsa87-p384`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/) | ML-DSA | composite | IETF | draft | yes |
| [`ssh-mldsa44-ed25519-cert`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/) | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`ssh-mldsa87-p384-cert`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/) | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`ssh-mldsa44-ed25519@openssh.com`](https://github.com/openssh/openssh-portable/blob/V_10_4_P1/ssh-mldsa-eddsa.c) | ML-DSA | composite | OpenSSH | **old** (obsolete) | yes |
| [`ssh-mldsa44-ed25519-cert-v01@openssh.com`](https://github.com/openssh/openssh-portable/blob/V_10_4_P1/ssh-mldsa-eddsa.c) | ML-DSA | composite | OpenSSH | **old** (obsolete) | yes |
| [`ssh-mldsa65-ed25519@openssh.com`](https://datatracker.ietf.org/doc/draft-miller-sshm-mldsa65-ed25519-composite-sigs/) | ML-DSA | composite | OpenSSH | draft | yes |
| [`ssh-mldsa44-es256`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`ssh-mldsa65-es256`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`ssh-mldsa65-ed25519`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`ssh-mldsa87-es384`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`ssh-mldsa87-ed448`](https://datatracker.ietf.org/doc/draft-sun-ssh-composite-sigs/) | ML-DSA | composite | IETF | draft, **iana-pending** | yes |
| [`ssh-ed25519-ml-dsa-65`](https://datatracker.ietf.org/doc/draft-josefsson-ssh-ed25519mldsa65/) | ML-DSA | composite | IETF | draft | yes |
| [`ssh-xmss@openssh.com`](https://github.com/openssh/openssh-portable/blob/V_10_0_P2/ssh-xmss.c) | XMSS | stateful hash-based | OpenSSH | **old** (obsolete) | yes |
| [`ssh-xmss-cert-v01@openssh.com`](https://github.com/openssh/openssh-portable/blob/V_10_0_P2/ssh-xmss.c) | XMSS | stateful hash-based | OpenSSH | **old** (obsolete) | yes |
| [`ssh-falcon512`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | FN-DSA | pure | OQS | experimental | yes |
| [`ssh-falcon1024`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | FN-DSA | pure | OQS | experimental | yes |
| [`ssh-mayo2`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | MAYO | pure | OQS | experimental | yes |
| [`ssh-mayo3`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | MAYO | pure | OQS | experimental | yes |
| [`ssh-mayo5`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | MAYO | pure | OQS | experimental | yes |
| [`ssh-slhdsapuresha2128f`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | SLH-DSA | pure | OQS | experimental | yes |
| [`ssh-slhdsapuresha2256f`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | SLH-DSA | pure | OQS | experimental | yes |
| [`ssh-rsa3072-*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | OQS hybrid | hybrid | OQS | experimental | yes |
| [`ssh-ecdsa-nistp256-*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | OQS hybrid | hybrid | OQS | experimental | yes |
| [`ssh-ecdsa-nistp384-*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | OQS hybrid | hybrid | OQS | experimental | yes |
| [`ssh-ecdsa-nistp521-*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | OQS hybrid | hybrid | OQS | experimental | yes |
| [`ssh-p256-*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/ssh-oqs.c) | OQS hybrid | hybrid | OQS | experimental | yes |
| [`ssh-sphincssha2128fsimple`](https://github.com/open-quantum-safe/openssh/blob/OQS-v9/ssh-oqs.c) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`ssh-sphincssha2256fsimple`](https://github.com/open-quantum-safe/openssh/blob/OQS-v9/ssh-oqs.c) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`ssh-sphincssha256128frobust`](https://github.com/open-quantum-safe/openssh/blob/OQS-v9/ssh-oqs.c) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`ssh-sphincsshake256128frobust`](https://github.com/open-quantum-safe/openssh/blob/OQS-v9/ssh-oqs.c) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`ssh-sphincsharaka128frobust`](https://github.com/open-quantum-safe/openssh/blob/OQS-v9/ssh-oqs.c) | SPHINCS+ | pure | OQS | **old** (obsolete) | yes |
| [`ssh-dilithium2`](https://github.com/open-quantum-safe/openssh/blob/OQS-v8/ssh-oqs.c) | Dilithium | pure | OQS | **old** (obsolete) | yes |
| [`ssh-dilithium3`](https://github.com/open-quantum-safe/openssh/blob/OQS-v8/ssh-oqs.c) | Dilithium | pure | OQS | **old** (obsolete) | yes |
| [`ssh-dilithium5`](https://github.com/open-quantum-safe/openssh/blob/OQS-v8/ssh-oqs.c) | Dilithium | pure | OQS | **old** (obsolete) | yes |
| [`ssh-picnic*`](https://github.com/open-quantum-safe/openssh/blob/OQS-v7.9/ssh-oqs.c) | Picnic | pure | OQS | **old** (obsolete) | yes |
| [`ssh-slh-dsa-sha2-128s`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | pure | NIST | draft | yes |
| [`ssh-slh-dsa-sha2-128f`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | pure | NIST | draft | yes |
| [`ssh-slh-dsa-sha2-256s`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | pure | NIST | draft | yes |
| [`ssh-slh-dsa-sha2-256f`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | pure | NIST | draft | yes |
| [`ssh-slh-dsa-sha2-128-24`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | pure | NIST | draft | yes |
| [`ssh-slh-dsa-sha2-192-24`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | pure | NIST | draft | yes |
| [`ssh-slh-dsa-sha2-256-24`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | pure | NIST | draft | yes |
| [`ssh-slh-dsa-shake-128s`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | pure | NIST | draft | yes |
| [`ssh-slh-dsa-shake-128f`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | pure | NIST | draft | yes |
| [`ssh-slh-dsa-shake-256s`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | pure | NIST | draft | yes |
| [`ssh-slh-dsa-shake-256f`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | pure | NIST | draft | yes |
| [`ssh-slh-dsa-shake-128-24`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | pure | NIST | draft | yes |
| [`ssh-slh-dsa-shake-192-24`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | pure | NIST | draft | yes |
| [`ssh-slh-dsa-shake-256-24`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | pure | NIST | draft | yes |
| [`ssh-ed25519-slh-dsa-shake-128s`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | composite | IETF | draft | yes |
| [`ssh-ed25519-slh-dsa-shake-128f`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | composite | IETF | draft | yes |
| [`ssh-ed448-slh-dsa-shake-256s`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | composite | IETF | draft | yes |
| [`ssh-ed448-slh-dsa-shake-256f`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | composite | IETF | draft | yes |
| [`ssh-ed25519-slh-dsa-sha2-128-24`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | composite | IETF | draft | yes |
| [`ssh-ed25519-slh-dsa-shake-128-24`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | composite | IETF | draft | yes |
| [`ssh-ed448-slh-dsa-sha2-256-24`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | composite | IETF | draft | yes |
| [`ssh-ed448-slh-dsa-shake-256-24`](https://www.ietf.org/archive/id/draft-josefsson-ssh-sphincs-02.txt) | SLH-DSA | composite | IETF | draft | yes |
| [`ssh-xmss`](https://www.ietf.org/archive/id/draft-mu-curdle-ssh-xmss-00.txt) | XMSS | stateful hash-based | IETF | **old** (obsolete) | yes |

### DNSSEC

DNSSEC signatures are identified by the algorithm number of DNSKEY, DS and RRSIG records, from the [IANA DNSSEC algorithm registry](https://www.iana.org/assignments/dns-sec-alg-numbers/). Zeek writes the number of DNSKEY and DS records into the `answers` field of `dns.log`, as text such as `DNSKEY 13` and `DS 13 2`. It does not log the algorithm of an RRSIG record, which is the signature itself. `pqsee capture --extended` reads DNS answers on UDP and TCP ports 53 and 5353 and writes a `dnssec` log: one record per DNSKEY, CDNSKEY, DS, CDS and RRSIG algorithm in an answer, with the zone, the key and signature sizes, and the domain name or OID of a private algorithm (numbers 253 and 254), which is where test deployments of unregistered algorithms appear. A test deployment can also reuse the number of a classical algorithm: the [deSEC proof of concept](https://github.com/desec-io/pqc-dnssec) signs with Falcon-512 under number 17, which the registry assigns to SM2SM3. `pqsee analyze --extended` reports such records as unlisted and names the algorithms whose key and signature sizes match. The [`dnssec/`](data/pqc-pcaps/dnssec) folder of the capture dataset simulates the resolution of zones signed with each of these.

| Algorithm number | Mnemonic | Family | Type | Origin | Status | Rust parser |
| --- | --- | --- | --- | --- | --- | --- |
| [`18`](https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml) | MLDSA44 | ML-DSA | pure | NIST | draft | yes: DNSKEY, DS and RRSIG |
| [`19`](https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml) | MTLMLDSA44 | ML-DSA | pure | NIST | draft | yes: DNSKEY, DS and RRSIG |

### Sovereign PQC signatures

![World map of national post-quantum algorithms. The catalog marks identifiers as sovereign for Japan, South Korea and China. The United States has the entries credited to NIST. Russia has candidates without identifiers. Germany, France, the Netherlands and Czechia include FrodoKEM in national guidance.](assets/sovereign-map.svg)

*Countries with national post-quantum algorithms or guidance. Bright blue marks identifiers that PQSee labels sovereign. The U.S. count covers the entries credited to NIST; many entries from open-source projects also use NIST algorithms. Country outlines: [Natural Earth](https://www.naturalearthdata.com/).*

These tables cover national programs, research proposals and algorithms that national agencies recommend. Some have registered identifiers: IANA assigned TLS group `4590` (`0x11EE`) to `curveSM2MLKEM768` (combining classical SM2 with NIST ML-KEM-768; IANA cites expired revision `-03` with `Recommended=N` and `DTLS-OK=N`, while active revision `-04`, dated 21 December 2026, requests `DTLS-OK=Y`), and ISO/IEC 18033-2:2006/Amd 2:2026 assigns `1.0.18033.2.2.7.*` to FrodoKEM. None of the other non-NIST primitives listed here has an IANA-assigned TLS code point; they use draft names, library-specific OIDs, private-use TLS values that implementations can reuse, or no identifier in this catalog. At runtime, `pqsee` treats `China`, `Japan`, `Korea` and `Russia` as sovereign origins; this documentation section also groups FrodoKEM and Classic McEliece under European agency recommendations. Keep algorithm origin, library assignment, agency recommendation and observed network location separate. Zeek 9.0.2 names group `4590` (`curveSM2MLKEM768`), logs an unfamiliar selected TLS group as `unknown-<number>`, logs unknown client signature offers as numbers with `policy/protocols/ssl/ssl-log-ext`, and logs unknown certificate signature OIDs as empty strings.

| Country or bloc | Body or program | Algorithms or profiles | Approach | What PQSee searches for |
| --- | --- | --- | --- | --- |
| China | [ICCS][cn-iccs] [NGCC program][cn-ngcc]; earlier [CACR competition][cn-cacr] ([results][cn-competition]) | [Aigis-enc][cn-aigis-enc], [Aigis-sig][cn-aigis-sig], [LAC][cn-lac], [SCloud+][cn-scloud], [HuFu][cn-hufu] and [84 NGCC public-key candidates][cn-candidates] | China evaluates domestic candidates separately from the earlier CACR competition. ICCS expects to [complete the first NGCC round by June 2027][cn-candidates]. Independently, [Tongsuo implements hybrid SM2 and ML-KEM key exchange][cn-hybrids]. | [`curveSM2MLKEM768`][cn-tls], the [SCloud+ SSH key exchange names][cn-ssh] (levels 192 and 256), and fork/library OIDs in [Tongsuo][cn-tongsuo] and `tlcp-pqc` ([ML-DSA/ML-KEM][cn-tlcp], [Aigis][cn-tlcp-aigis]) under [`1.2.156`][cn-oid] (and unlisted OIDs below `1.2.156` and `2.16.156`, which do not prove the algorithm or origin). PQSee also checks the sizes of [Aigis][cn-aigis], [LAC][cn-lac], [PolarLAC][cn-polarlac], [SCloud+][cn-scloud] and [HuFu][cn-hufu]. It reports [SM2][cn-sm2], [SM3][cn-sm3] and [SM4][cn-sm4] as national classical algorithms. |
| South Korea | [KpqC](https://www.kpqc.or.kr/contents/03_exhibit/sub_03.html) | SMAUG-T, NTRU+ (KEMs); HAETAE, AIMer (signatures) | Domestic algorithms next to NIST; selected in January 2025 with specifications published in January 2026. As of [22 April 2026][kr-update], KS proposals were submitted for NTRU+ and SMAUG-T; AIMer and HAETAE remain under review for future proposals. | the Bouncy Castle OIDs, the non-colliding code points and OIDs of the KpqC oqs-provider forks, the sizes of all four algorithms, and unlisted OIDs below `1.2.410` and `2.16.410` |
| Japan | [CRYPTREC](https://www.cryptrec.go.jp/en/method.html); academic and telecom R&D, hybrid QKD-PQC | QR-UOV (signature); NEC-IBM QKD-PQC TLS proxy | Aligned with NIST (CRYPTREC's published list includes ML-KEM and does not list QR-UOV as a recommended signature). QR-UOV is in [NIST's additional signatures round 3][us-r3]. [NEC and IBM Japan reported a hybrid QKD-PQC TLS proxy demonstration on 17 November 2026][jp-demo]. | the QR-UOV code points of oqs-provider, the Bouncy Castle QR-UOV OIDs (reused by oqs-provider for SHAKE variants; round-2 `.1.2`-`.12.2` fall under the `.*` arc) and oqs-provider's hybrid OIDs, the QR-UOV sizes, and unlisted OIDs below `1.2.392` and `2.16.392`. The QKD-PQC proxy has no identifier in the catalog |
| Russia | [Rosstandart TC 26, Working Group 2.5](https://tc26.ru/about/structure/) (GOST R 34) | Hypericum, Shipovnik (paired with the Streebog hash; [Fireblocks published a forgery attack on Shipovnik][ru-forgery] on 28 September 2026) | Domestic PQC candidates under consideration on a GOST standard track outside NIST | the sizes of Hypericum and Shipovnik, which have no identifier in the catalog; unlisted OIDs below `1.2.643` and `2.16.643`; GOST R 34.10-2012 is named as a national classical algorithm |
| Germany | BSI ([TR-02102-1][de-tr], version 2026-01) | ML-KEM, FrodoKEM-976/-1344, and selected Classic McEliece variants (hybrid key agreement) | TR-02102-1 §2.4 recommends hybrid key agreement with a classical component within its scope. On [29 September 2026][de-cmce], BSI advised against Classic McEliece for new designs following new cryptanalysis. | the FrodoKEM and Classic McEliece identifiers and sizes (Classic McEliece retained for legacy deployments), alone and as hybrids; unlisted OIDs below the German arcs (`1.2.276`, `2.16.276` and BSI's `0.4.0.127.0.7`) |
| France | ANSSI | FrodoKEM (in conditional hybrid examples), with hybrid recommendations for KEMs and signatures (SLH-DSA, XMSS and LMS are [exempt][fr-faq]) | A conservative backup outside NIST; ANSSI's [qualification timetable][fr-news] introduces quantum-risk requirements in 2027 for the most critical products and 2028 for other products | the FrodoKEM identifiers and sizes, composite and hybrid signatures, and unlisted OIDs below `1.2.250` and `2.16.250` |
| Netherlands and Czechia | NLNCSA, NÚKIB | FrodoKEM, Classic McEliece, and the NIST suite (each agency specifies its own hybrid profiles and parameter sets) | Hedging across assumptions with conservative KEMs outside NIST; national requirements are not identical and do not approve every listed size | the FrodoKEM and Classic McEliece identifiers and sizes |
| India | DST (NQM), TEC, [RBI Q-SAFE][in-rbi] (financial-sector committee) | Indigenous PQC hardware and PKI development plans | Aligned with NIST for interoperability while evaluating domestic stacks | no India-specific PQC identifiers are in PQSee, so NIST identifiers apply; unlisted OIDs below India's arcs are flagged (without identifying which NIST algorithm, if any, was used) |
| United Arab Emirates | UAE Cyber Security Council and National Cryptography Centre | Sovereign and risk-based migration pathways; TII [international submissions][ae-tii] | A dual-track framework separating sovereign critical infrastructure from other sectors | no UAE-specific PQC identifiers are in PQSee, so NIST identifiers apply; unlisted OIDs below the UAE's arcs are flagged (without identifying which NIST algorithm, if any, was used) |

[cn-iccs]: https://www.niccs.org.cn/en/
[cn-ngcc]: https://www.niccs.org.cn/niccs/Round1Additional/pc/list.html
[cn-cacr]: https://www.cacrnet.org.cn/site/content/838.html
[cn-competition]: https://news.sjtu.edu.cn/zhxw/20200210/119793.html
[cn-aigis-enc]: https://github.com/pqcrypto-cn/PQMagic/tree/main/kem/aigis-enc
[cn-aigis-sig]: https://github.com/pqcrypto-cn/PQMagic/tree/main/sig/aigis-sig
[cn-lac]: https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/round-2/submissions/LAC-Round2.zip
[cn-scloud]: https://github.com/scloudplus/scloudplus
[cn-hufu]: https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-1/spec-files/HuFu-spec-web.pdf
[cn-candidates]: https://www.niccs.org.cn/niccs/Notice/pc/content/content_2100875480644800512.html
[cn-hybrids]: https://www.tongsuo.net/en/docs/features/pqc/
[cn-tls]: https://datatracker.ietf.org/doc/html/draft-yang-tls-hybrid-sm2-mlkem-04#section-3
[cn-ssh]: https://www.ietf.org/archive/id/draft-prabel-ssh-scloudplus-kex-00.html#section-3.3
[cn-tongsuo]: https://github.com/Tongsuo-Project/Tongsuo/blob/OSPP2025/crypto/objects/objects.txt#L382-L383
[cn-tlcp]: https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413
[cn-tlcp-aigis]: https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/aigis-provider/include/aigis_cert.h
[cn-oid]: https://std.samr.gov.cn/dcpspTools/gbPlan/download?path=%2Fzxd%2F2024005092%2F20_%E6%A0%87%E5%87%86%E8%B5%B7%E8%8D%89%2F20_WD_2024005092_%E7%BD%91%E7%BB%9C%E5%AE%89%E5%85%A8%E6%8A%80%E6%9C%AF+%E5%AF%86%E7%A0%81%E5%BA%94%E7%94%A8%E6%A0%87%E8%AF%86.pdf#page=23
[cn-aigis]: https://pqcrypto.cn/algorithm/
[cn-polarlac]: https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/PolarLAC.zip
[cn-sm2]: https://openstd.samr.gov.cn/bzgk/std/newGbInfo?hcno=3EE2FD47B962578070541ED468497C5B
[cn-sm3]: https://openstd.samr.gov.cn/bzgk/std/newGbInfo?hcno=45B1A67F20F3BF339211C391E9278F5E
[cn-sm4]: https://openstd.samr.gov.cn/bzgk/std/newGbInfo?hcno=7803DE42D3BC5E80B0C3E5D8E873D56A
[kr-update]: https://www.kpqc.or.kr/contents/03_exhibit/board.html?board_id=board_competition&mode=view&no=12
[us-r3]: https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures
[jp-demo]: https://www.nec.com/en/press/202611/global_20261117_01.html
[ru-forgery]: https://www.fireblocks.com/blog/shipovnik-signature-forgery-discovered
[de-tr]: https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile#page=37
[de-cmce]: https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Krypto/Hinweis_Classic_McEliece.pdf?__blob=publicationFile&v=2
[fr-news]: https://cyber.gouv.fr/actualites/avis-de-lanssi-sur-avancees-permises-par-lia-et-leur-impact-sur-la-cryptographie/
[fr-faq]: https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/faq-pqc/
[in-rbi]: https://www.rbi.org.in/SCRIPTs/BS_PressReleaseDisplay.aspx?prid=64154
[ae-tii]: https://pqcnist.tii.ae/candidate.html

The Rust parser finds sovereign algorithms in two ways, both from the raw capture and without Zeek:

1. **By identifier**, for the identifiers that exist. They are listed below.
2. **By size**, for everything else. `pqsee capture --extended` records key, signature and key-share sizes where visible and parsed (TLS 1.3 encrypts server certificates and CertificateVerify, ECH can hide inner offers, and TLS 1.3's 16-bit `key_exchange` length limit of 65,535 bytes cannot carry even the smallest Classic McEliece public key of 261,120 bytes in one share). `pqsee analyze --extended` then writes `extended-unlisted.csv`: every identifier that is in no catalog and is not a known classical algorithm, with a verdict. The verdict says whether it is a private-use code point (TLS SignatureScheme `0xFE00-0xFFFF`, TLS group `0x01FC-0x01FF` and `0xFE00-0xFEFF`, DNSSEC 253 and 254), whether its OID is below a national arc (`1.2.<n>` or `2.16.<n>` for China 156, Korea 410, Japan 392, Russia 643, Germany 276, France 250, the Netherlands 528, Czechia 203, India 356 and the UAE 784, or Germany's BSI arc `0.4.0.127.0.7.*`), and whether it is *post-quantum sized* (above the P-521 cutoffs: 133-byte key/share, 141-byte DER signature — a heuristic, not an upper bound for every curve, since RFC 5480 also includes 571-bit curves with 145-byte uncompressed keys). It also names the parameter sets of the PQSee size table whose key and signature sizes match.

Identifiers named *fork* come from research forks that use private-use code points or implementation-specific OIDs. Other software can reuse the same value or OID for another algorithm, so check the sizes too.

Sovereign signature identifiers that PQSee names:

| Nation | Protocol | Identifier | Algorithm | Type | Status | Rust parser |
| --- | --- | --- | --- | --- | --- | --- |
| Japan | TLS | [`0xFE1B`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q31l10shake (OQS) | pure | experimental, **unsure** | yes |
| Japan | TLS | [`0xFE1C`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q31l10shake (OQS) | hybrid | experimental, **unsure** | yes |
| Japan | TLS | [`0xFE1D`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q31l10shake (OQS) | pure | experimental, **unsure** | yes |
| Japan | TLS | [`0xFE1E`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q31l10shake (OQS) | hybrid | experimental | yes |
| Japan | TLS | [`0xFE1F`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q31l10shake (OQS) | pure | experimental | yes |
| Japan | TLS | [`0xFE20`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q31l10shake (OQS) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE4D`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | haetae2 (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE50`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | haetae3 (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE53`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | haetae5 (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE4F`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p256_haetae2 (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE52`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p384_haetae3 (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE55`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p521_haetae5 (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE31`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer128s (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE56`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer128f (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE34`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer192s (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE58`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer192f (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE37`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer256s (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE5A`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | aimer256f (KpqC oqs-provider fork) | pure | experimental | yes |
| Korea | TLS | [`0xFE33`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p256_aimer128s (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE57`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p256_aimer128f (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE36`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p384_aimer192s (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE59`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p384_aimer192f (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE39`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p521_aimer256s (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Korea | TLS | [`0xFE5B`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p521_aimer256f (KpqC oqs-provider fork) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.1.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q127l3shake (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.10.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q31l3shake (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.11.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q31l10shake (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.12.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q7l10shake (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.13.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q127l10shake (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.14.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q127l10shake (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.15.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q127l10shake (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.16.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q127l3aes (OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.16.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q127l3aes (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.17.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q31l3aes (OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.17.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q31l3aes (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.18.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q31l10aes (OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.18.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q31l10aes (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.19.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q7l10aes (OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.19.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q7l10aes (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.2.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q31l3shake (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.20.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q127l3aes (OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.20.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q127l3aes (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.21.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q31l3aes (OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.21.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q31l3aes (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.22.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q31l10aes (OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.22.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q31l10aes (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.23.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q7l10aes (OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.23.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q7l10aes (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.24.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q127l3aes (OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.24.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q127l3aes (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.25.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q31l3aes (OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.25.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q31l3aes (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.26.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q31l10aes (OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.26.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q31l10aes (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.27.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q7l10aes (OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.27.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q7l10aes (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.28.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q127l10aes (OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.28.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q127l10aes (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.29.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q127l10aes (OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.29.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q127l10aes (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.3.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q31l10shake (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.30.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q127l10aes (OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.30.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q127l10aes (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.4.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_qruov1q7l10shake (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.5.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q127l3shake (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.6.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q31l3shake (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.7.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q31l10shake (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.8.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_qruov3q7l10shake (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.9999.15.9.4`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_qruov5q127l3shake (OQS) | hybrid | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.1`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q127L3v156m54 (Bouncy Castle 1.85-1.87) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q31L3v165m60 (Bouncy Castle 1.85-1.87) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.3`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q31L10v600m70 (Bouncy Castle 1.85-1.87) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.4`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q7L10v740m100 (Bouncy Castle 1.85-1.87) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.5`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q127L3v228m78 (Bouncy Castle 1.85-1.87) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.6`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q31L3v246m87 (Bouncy Castle 1.85-1.87) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.7`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q31L10v890m100 (Bouncy Castle 1.85-1.87) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.8`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q7L10v1100m140 (Bouncy Castle 1.85-1.87) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.9`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q127L3v306m105 (Bouncy Castle 1.85-1.87) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.10`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q31L3v324m114 (Bouncy Castle 1.85-1.87) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.11`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q31L10v1120m120 (Bouncy Castle 1.85-1.87) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.12`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q7L10v1490m190 (Bouncy Castle 1.85-1.87) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.1.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q127L3v156m54 (Bouncy Castle; NIST round 2) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.2.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q31L3v165m60 (Bouncy Castle; NIST round 2) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.3.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q31L10v600m70 (Bouncy Castle; NIST round 2) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.4.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov1q7L10v740m100 (Bouncy Castle; NIST round 2) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.5.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q127L3v228m78 (Bouncy Castle; NIST round 2) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.6.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q31L3v246m87 (Bouncy Castle; NIST round 2) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.7.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q31L10v890m100 (Bouncy Castle; NIST round 2) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.8.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov3q7L10v1100m140 (Bouncy Castle; NIST round 2) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.9.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q127L3v306m105 (Bouncy Castle; NIST round 2) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.10.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q31L3v324m114 (Bouncy Castle; NIST round 2) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.11.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q31L10v1120m120 (Bouncy Castle; NIST round 2) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.12.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | qruov5q7L10v1490m190 (Bouncy Castle; NIST round 2) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.1.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q127l3shake (Bouncy Castle; OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.10.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q31l3shake (Bouncy Castle; OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.11.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q31l10shake (Bouncy Castle; OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.12.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q7l10shake (Bouncy Castle; OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.13.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q127l10shake (Bouncy Castle; OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.14.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q127l10shake (Bouncy Castle; OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.15.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q127l10shake (Bouncy Castle; OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.2.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q31l3shake (Bouncy Castle; OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.3.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q31l10shake (Bouncy Castle; OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.4.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov1q7l10shake (Bouncy Castle; OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.5.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q127l3shake (Bouncy Castle; OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.6.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q31l3shake (Bouncy Castle; OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.7.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q31l10shake (Bouncy Castle; OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.8.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov3q7l10shake (Bouncy Castle; OQS) | pure | experimental | yes |
| Japan | X.509 | [`1.3.6.1.4.1.22554.2.17.9.3`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | qruov5q127l3shake (Bouncy Castle; OQS) | pure | experimental | yes |
| Korea | X.509 | [`1.3.6.1.4.1.22554.2.18.1`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | haetae2 (Bouncy Castle) | pure | experimental | yes |
| Korea | X.509 | [`1.3.6.1.4.1.22554.2.18.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | haetae3 (Bouncy Castle) | pure | experimental | yes |
| Korea | X.509 | [`1.3.6.1.4.1.22554.2.18.3`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | haetae5 (Bouncy Castle) | pure | experimental | yes |
| Korea | X.509 | [`1.3.6.1.4.1.22554.2.20.1`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | aimer128f (Bouncy Castle) | pure | experimental | yes |
| Korea | X.509 | [`1.3.6.1.4.1.22554.2.20.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | aimer128s (Bouncy Castle) | pure | experimental | yes |
| Korea | X.509 | [`1.3.6.1.4.1.22554.2.20.3`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | aimer192f (Bouncy Castle) | pure | experimental | yes |
| Korea | X.509 | [`1.3.6.1.4.1.22554.2.20.4`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | aimer192s (Bouncy Castle) | pure | experimental | yes |
| Korea | X.509 | [`1.3.6.1.4.1.22554.2.20.5`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | aimer256f (Bouncy Castle) | pure | experimental | yes |
| Korea | X.509 | [`1.3.6.1.4.1.22554.2.20.6`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | aimer256s (Bouncy Castle) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.1`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | haetae2 (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.2`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | haetae3 (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.3`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | haetae5 (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.4`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer128f (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.5`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer128s (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.6`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer192f (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.7`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer192s (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.8`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer256f (oqs-provider-with-kpqc) | pure | experimental | yes |
| Korea | X.509 | [`1.3.9999.100.9`](https://github.com/17seetwice/oqs-provider-with-kpqc/blob/4016191bbf8d53e4122fe6bd408e04530180b59c/oqsprov/oqsprov_capabilities.c) | aimer256s (oqs-provider-with-kpqc) | pure | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.304.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-44 (tlcp-pqc fork) | pure | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.306.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/aigis-provider/include/aigis_cert.h) | Aigis-sig1 (tlcp-pqc fork) | pure | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.505.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-44 with SM3 (tlcp-pqc fork) | pure | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.505.2`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-65 with SM3 (tlcp-pqc fork) | pure | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.505.3`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-87 with SM3 (tlcp-pqc fork) | pure | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.506.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-44 + SM2 with SM3 (tlcp-pqc fork) | composite | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.506.2`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-65 + SM2 with SM3 (tlcp-pqc fork) | composite | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.506.3`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-87 + SM2 with SM3 (tlcp-pqc fork) | composite | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.508.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-44 + SM2 key (tlcp-pqc fork) | composite | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.508.2`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-65 + SM2 key (tlcp-pqc fork) | composite | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.508.3`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-DSA-87 + SM2 key (tlcp-pqc fork) | composite | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.509.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/aigis-provider/include/aigis_cert.h) | Aigis-sig1 with SM3 (tlcp-pqc fork) | pure | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.510.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/aigis-provider/include/aigis_cert.h) | Aigis-sig1 + SM2 with SM3 (tlcp-pqc fork) | composite | experimental | yes |
| China | X.509 | [`1.2.156.10197.1.512.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/aigis-provider/include/aigis_cert.h) | Aigis-sig1 + SM2 key (tlcp-pqc fork) | composite | experimental | yes |

Sovereign key exchange (KEM) identifiers that PQSee names. Zeek logs the selected TLS group and the negotiated SSH key exchange, by name or as `unknown-<number>`; the Rust parser also reads what each side offers and the sizes of the key shares.

| Nation | Protocol | Identifier | Algorithm | Type | Status |
| --- | --- | --- | --- | --- | --- |
| China | TLS | [`0x11EE`](https://datatracker.ietf.org/doc/draft-yang-tls-hybrid-sm2-mlkem/) | curveSM2MLKEM768 | hybrid | draft |
| China | TLS | [`0xFEFE`](https://www.ietf.org/archive/id/draft-yang-tls-hybrid-sm2-mlkem-02.txt) | curveSM2MLKEM768 (draft test value) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE00-0xFE0F`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | eFrodoKEM and hybrids (OQS) | mixed | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE00`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | efrodo640aes (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE01`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_efrodo640aes (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE02`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | x25519_efrodo640aes (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE03`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | efrodo640shake (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE04`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_efrodo640shake (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE05`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | x25519_efrodo640shake (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE06`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | efrodo976aes (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE07`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_efrodo976aes (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE08`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | x448_efrodo976aes (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE09`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | efrodo976shake (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE0A`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_efrodo976shake (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE0B`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | x448_efrodo976shake (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE0C`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | efrodo1344aes (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE0D`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_efrodo1344aes (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE0E`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | efrodo1344shake (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE0F`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p521_efrodo1344shake (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE23-0xFE2F`](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md) | FrodoKEM and hybrids (OQS) | mixed | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE23`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | frodo640aes (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE24`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_frodo640aes (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE25`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | x25519_frodo640aes (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE26`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | frodo640shake (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE27`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p256_frodo640shake (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE28`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | x25519_frodo640shake (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE29`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | frodo976aes (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE2A`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_frodo976aes (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE2B`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | x448_frodo976aes (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE2C`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | frodo976shake (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE2D`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | p384_frodo976shake (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE2E`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | x448_frodo976shake (OQS) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0xFE2F`](https://github.com/open-quantum-safe/oqs-provider/blob/d0c1d540361ba3919ba0480c0b1f7f455d80eff7/ALGORITHMS.md) | frodo1344aes (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0x0203-0x0205`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.0/oqs-template/generate.yml) | FrodoKEM (OQS &lt;= 0.6) | pure | **old** (obsolete) |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0x2F00-0x2F05`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.0/oqs-template/generate.yml) | FrodoKEM P-hybrids (OQS &lt;= 0.6) | hybrid | **old** (obsolete) |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0x2F80-0x2F83`](https://github.com/open-quantum-safe/oqs-provider/blob/0.6.0/oqs-template/generate.yml) | FrodoKEM X-hybrids (OQS &lt;= 0.6) | hybrid | **old** (obsolete) |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0x0300`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo640aes (OQS 2019-10) / p256_sike503 (OQS 2018-11) | hybrid | **old** (obsolete), **unsure** |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0x0301`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo640shake (OQS 2019-10) / p256_sidh503 (OQS 2018-11) | hybrid | **old** (obsolete), **unsure** |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0x0302`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo976aes (OQS 2019-10) / p256_frodo640aes (OQS 2018-11) | hybrid | **old** (obsolete) |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0x0303`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo976shake (OQS 2019-10) / p256_frodo640cshake (OQS 2018-11) | hybrid | **old** (obsolete) |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0x0304`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo1344aes (OQS 2019-10) / p256_bike1l1 (OQS 2018-11) | hybrid | **old** (obsolete), **unsure** |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | TLS | [`0x0305`](https://github.com/open-quantum-safe/openssl/blob/OQS-OpenSSL_1_1_1-stable-snapshot-2019-10/ssl/t1_lib.c) | p256_frodo1344shake (OQS 2019-10) / p256_bike2l1 (OQS 2018-11) | hybrid | **old** (obsolete), **unsure** |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | SSH | [`frodokem-640-aes-sha256`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/README.md) | frodokem-640-aes-sha256 (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | SSH | [`frodokem-640-shake-sha256`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/README.md) | frodokem-640-shake-sha256 (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | SSH | [`frodokem-976-aes-sha384`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/README.md) | frodokem-976-aes-sha384 (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | SSH | [`frodokem-976-shake-sha384`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/README.md) | frodokem-976-shake-sha384 (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | SSH | [`frodokem-1344-aes-sha512`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/README.md) | frodokem-1344-aes-sha512 (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | SSH | [`frodokem-1344-shake-sha512`](https://github.com/open-quantum-safe/openssh/blob/OQS-v10/README.md) | frodokem-1344-shake-sha512 (OQS) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | X.509 | [`1.3.6.1.4.1.22554.5.12.*`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | Composite FrodoKEM test OIDs (Bouncy Castle) | hybrid | experimental |
| Korea | X.509 | [`1.3.6.1.4.1.22554.5.10.1`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | ntruplus768 (Bouncy Castle) | pure | experimental |
| Korea | X.509 | [`1.3.6.1.4.1.22554.5.10.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | ntruplus864 (Bouncy Castle) | pure | experimental |
| Korea | X.509 | [`1.3.6.1.4.1.22554.5.10.3`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | ntruplus1152 (Bouncy Castle) | pure | experimental |
| Korea | X.509 | [`1.3.6.1.4.1.22554.5.11.1`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | smaug_t1 (Bouncy Castle) | pure | experimental |
| Korea | X.509 | [`1.3.6.1.4.1.22554.5.11.2`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | smaug_t3 (Bouncy Castle) | pure | experimental |
| Korea | X.509 | [`1.3.6.1.4.1.22554.5.11.3`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | smaug_t5 (Bouncy Castle) | pure | experimental |
| Korea | X.509 | [`1.3.6.1.4.1.22554.5.11.4`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | smaug_tt (Bouncy Castle) | pure | experimental |
| Korea | TLS | [`0xFE46`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p256_smaug_t1 (KpqC oqs-provider fork) | hybrid | experimental |
| Korea | TLS | [`0xFE47`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | x25519_smaug_t1 (KpqC oqs-provider fork) | hybrid | experimental |
| Korea | TLS | [`0xFE48`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | smaug_t3 (KpqC oqs-provider fork) | pure | experimental |
| Korea | TLS | [`0xFE49`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p384_smaug_t3 (KpqC oqs-provider fork) | hybrid | experimental |
| Korea | TLS | [`0xFE4A`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | x448_smaug_t3 (KpqC oqs-provider fork) | hybrid | experimental |
| Korea | TLS | [`0xFE4B`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | smaug_t5 (KpqC oqs-provider fork) | pure | experimental |
| Korea | TLS | [`0xFE4C`](https://github.com/minjoo97/oqs-provider_KpqC/blob/6d2b22616029648901a191b24f65d9ffaaf961fe/ALGORITHMS.md) | p521_smaug_t5 (KpqC oqs-provider fork) | hybrid | experimental |
| China | SSH | [`scloudp192aesnistp384-sha384`](https://www.ietf.org/archive/id/draft-prabel-ssh-scloudplus-kex-00.txt) | scloudp192aesnistp384-sha384 | hybrid | draft, **iana-pending** |
| China | SSH | [`scloudp192shakenistp384-sha384`](https://www.ietf.org/archive/id/draft-prabel-ssh-scloudplus-kex-00.txt) | scloudp192shakenistp384-sha384 | hybrid | draft, **iana-pending** |
| China | SSH | [`scloudp256aesnistp521-sha512`](https://www.ietf.org/archive/id/draft-prabel-ssh-scloudplus-kex-00.txt) | scloudp256aesnistp521-sha512 | hybrid | draft, **iana-pending** |
| China | SSH | [`scloudp256shakenistp521-sha512`](https://www.ietf.org/archive/id/draft-prabel-ssh-scloudplus-kex-00.txt) | scloudp256shakenistp521-sha512 | hybrid | draft, **iana-pending** |
| China | X.509 | [`1.2.156.10197.1.1001`](https://github.com/Tongsuo-Project/Tongsuo/blob/OSPP2025/crypto/objects/objects.txt) | SM2DH-MLKEM768-HYBRID (Tongsuo) | hybrid | experimental |
| China | X.509 | [`1.2.156.10197.1.303.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-KEM-512 (tlcp-pqc fork) | pure | experimental |
| China | X.509 | [`1.2.156.10197.1.305.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/aigis-provider/include/aigis_cert.h) | Aigis-enc1 (tlcp-pqc fork) | pure | experimental |
| China | X.509 | [`1.2.156.10197.1.507.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-KEM-512 + SM2 (tlcp-pqc fork) | hybrid | experimental |
| China | X.509 | [`1.2.156.10197.1.507.2`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-KEM-768 + SM2 (tlcp-pqc fork) | hybrid | experimental |
| China | X.509 | [`1.2.156.10197.1.507.3`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/Tongsuo/crypto/objects/objects.txt#L390-L413) | ML-KEM-1024 + SM2 (tlcp-pqc fork) | hybrid | experimental |
| China | X.509 | [`1.2.156.10197.1.511.1`](https://github.com/NorthAdb/tlcp-pqc/blob/633bdb6970459eb304c97e2b12c1a1da13388f37/aigis-provider/include/aigis_cert.h) | Aigis-enc1 + SM2 (tlcp-pqc fork) | hybrid | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.7.*`](https://www.ietf.org/archive/id/draft-ietf-lamps-frodokem-certificates-00.txt) | FrodoKEM (ISO/IEC 18033-2 Amd 2 arc; IETF draft) | pure | draft |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | SSH | [`frodokem976x25519-sha512`](https://www.ietf.org/archive/id/draft-josefsson-ssh-frodokem-00.txt) | frodokem976x25519-sha512 | hybrid | draft |
| Europe (BSI, NLNCSA, NÚKIB) | SSH | [`mceliece6688128x25519-sha512`](https://www.ietf.org/archive/id/draft-josefsson-ssh-mceliece-02.txt) | mceliece6688128x25519-sha512 | hybrid | draft |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.3.6.1.4.1.22554.5.1.*`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | Classic McEliece (Bouncy Castle) | pure | experimental |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | X.509 | [`1.3.6.1.4.1.22554.5.2.*`](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java) | FrodoKEM (Bouncy Castle) | pure | experimental |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.1`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece460896 (ISO/IEC 18033-2) | pure | standard |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.2`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece460896f (ISO/IEC 18033-2) | pure | standard |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.3`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece460896pc (ISO/IEC 18033-2) | pure | standard |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.4`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece460896pcf (ISO/IEC 18033-2) | pure | standard |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.5`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece6688128 (ISO/IEC 18033-2) | pure | standard |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.6`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece6688128f (ISO/IEC 18033-2) | pure | standard |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.7`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece6688128pc (ISO/IEC 18033-2) | pure | standard |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.8`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece6688128pcf (ISO/IEC 18033-2) | pure | standard |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.9`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece6960119 (ISO/IEC 18033-2) | pure | standard |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.10`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece6960119f (ISO/IEC 18033-2) | pure | standard |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.11`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece6960119pc (ISO/IEC 18033-2) | pure | standard |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.12`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece6960119pcf (ISO/IEC 18033-2) | pure | standard |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.13`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece8192128 (ISO/IEC 18033-2) | pure | standard |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.14`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece8192128f (ISO/IEC 18033-2) | pure | standard |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.15`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece8192128pc (ISO/IEC 18033-2) | pure | standard |
| Europe (BSI, NLNCSA, NÚKIB) | X.509 | [`1.0.18033.2.2.6.16`](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md) | mceliece8192128pcf (ISO/IEC 18033-2) | pure | standard |

Notes on colliding and shared identifiers (the catalog keeps one row per value): in `oqs-provider`, `0xFE30`-`0xFE32` (`p521_frodo1344aes`, `frodo1344shake`, `p521_frodo1344shake`) share rows with Cloudflare's Kyber drafts; in `oqs-provider` <= 0.6, `0x0200`-`0x0202` collided with IANA's later ML-KEM assignments; in `minjoo97/oqs-provider_KpqC`, `0xFE45` (`smaug_t1`) collides with upstream OQS `p521_hqc5`, and `1.3.9999.11.*` (AIMer), `1.3.9999.13.*` (SMAUG-T) and `1.3.9999.14.*` (HAETAE) collide with upstream OQS MQOM, SDitH and SQIsign OIDs. In `NorthAdb/tlcp-pqc`, the fork-assigned `1.2.156.10197.1.303.1`, `.304.1` and `.505`-`.508` OIDs carry NIST ML-KEM/ML-DSA (alone or paired with SM2/SM3), and `.505`, `.506` and `.507` collide with GM/T OIDs (`SM2Sign-with-SHA224`, `SM2Sign-with-SHA384` and `SM2Sign-with-RMD160`). Several referenced Internet-Drafts have expired (`draft-yang-tls-hybrid-sm2-mlkem-03`, May 2026 — superseded by active revision `-04`, 21 December 2026; `draft-josefsson-ssh-frodokem-00`, September 2025; `draft-josefsson-ssh-mceliece-02`, April 2026).

Sovereign algorithms that PQSee recognizes by size. *Family in catalog* checks whether the catalog has any identifier for that algorithm family, not for every individual parameter set (for example, `tlcp-pqc` defines `Aigis-sig1` only, and `draft-prabel-ssh-scloudplus-kex-00` names `SCloud+` levels 192 and 256 only); where it says *none cataloged*, the size match is the only way to name it. KEM rows match the key shares of TLS and SSH key exchanges, alone or next to an X25519, X448, P-256, P-384 or P-521 share. *Largest* marks a reference implementation buffer bound; shorter signatures down to 80% of it also match as a tolerance (exact matches displace looser candidates), though a buffer bound alone does not establish variable-length encoding.

| Nation | Algorithm | Parameter set | Type | Public key (bytes) | Signature or ciphertext (bytes) | Family in catalog | Rust parser |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Korea | HAETAE | [HAETAE-2](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 992 | 1474 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | HAETAE | [HAETAE-3](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 1472 | 2349 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | HAETAE | [HAETAE-5](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 2080 | 2948 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | AIMer | [AIMer-128f](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 32 | 5888 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | AIMer | [AIMer-128s](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 32 | 4160 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | AIMer | [AIMer-192f](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 48 | 13056 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | AIMer | [AIMer-192s](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 48 | 9120 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | AIMer | [AIMer-256f](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 64 | 25120 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | AIMer | [AIMer-256s](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | signature | 64 | 17056 (largest) | yes | by size, in `extended-unlisted.csv` |
| Korea | SMAUG-T | [SMAUG-T1](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | kem | 672 | 672 | yes | by size, in `extended-unlisted.csv` |
| Korea | SMAUG-T | [SMAUG-T3](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | kem | 1088 | 992 | yes | by size, in `extended-unlisted.csv` |
| Korea | SMAUG-T | [SMAUG-T5](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | kem | 1440 | 1376 | yes | by size, in `extended-unlisted.csv` |
| Korea | NTRU+ | [NTRU+KEM768](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | kem | 1152 | 1152 | yes | by size, in `extended-unlisted.csv` |
| Korea | NTRU+ | [NTRU+KEM864](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | kem | 1296 | 1296 | yes | by size, in `extended-unlisted.csv` |
| Korea | NTRU+ | [NTRU+KEM1152](https://github.com/kpqc-cryptocraft/KpqClean_ver2/tree/c20b422b715c6e12edb04cfe0ceb659d8ac7b7a9) | kem | 1728 | 1728 | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-sig | [Aigis-sig-1](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | signature | 1056 | 1852 (largest) | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-sig | [Aigis-sig-2](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | signature | 1312 | 2445 (largest) | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-sig | [Aigis-sig-3](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | signature | 1568 | 3046 (largest) | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-sig+ | [Aigis-sig+-1](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | signature | 928 | 2015 (largest) | none cataloged | by size, in `extended-unlisted.csv` |
| China | Aigis-sig+ | [Aigis-sig+-2](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | signature | 1824 | 4533 (largest) | none cataloged | by size, in `extended-unlisted.csv` |
| China | Aigis-sig+ | [Aigis-sig+-3](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | signature | 4672 | 9134 (largest) | none cataloged | by size, in `extended-unlisted.csv` |
| China | HuFu | [HuFu-1](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-1/submission-pkg/HuFu-submission-noKATs.zip) | signature | 1083424 | 2495 (largest) | none cataloged | by size, in `extended-unlisted.csv` |
| China | HuFu | [HuFu-3](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-1/submission-pkg/HuFu-submission-noKATs.zip) | signature | 2228256 | 3580 (largest) | none cataloged | by size, in `extended-unlisted.csv` |
| China | HuFu | [HuFu-5](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-1/submission-pkg/HuFu-submission-noKATs.zip) | signature | 3657888 | 4560 (largest) | none cataloged | by size, in `extended-unlisted.csv` |
| China | Aigis-enc | [Aigis-enc-1](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | kem | 672 | 736 | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-enc | [Aigis-enc-2](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | kem | 896 | 992 | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-enc | [Aigis-enc-3](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | kem | 992 | 1056 | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-enc | [Aigis-enc-4](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | kem | 1440 | 1568 | yes | by size, in `extended-unlisted.csv` |
| China | Aigis-enc+ | [Aigis-enc+-1](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | kem | 656 | 896 | none cataloged | by size, in `extended-unlisted.csv` |
| China | Aigis-enc+ | [Aigis-enc+-2](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | kem | 1312 | 1664 | none cataloged | by size, in `extended-unlisted.csv` |
| China | Aigis-enc+ | [Aigis-enc+-3](https://github.com/pqcrypto-cn/PQMagic/blob/826e7bb71e4a6a5a64c69615324241cc5f3366fa/include/pqmagic_api.h) | kem | 2624 | 3584 | none cataloged | by size, in `extended-unlisted.csv` |
| China | LAC | [LAC-128](https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/round-2/submissions/LAC-Round2.zip) | kem | 544 | 712 | none cataloged | by size, in `extended-unlisted.csv` |
| China | LAC | [LAC-192](https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/round-2/submissions/LAC-Round2.zip) | kem | 1056 | 1188 | none cataloged | by size, in `extended-unlisted.csv` |
| China | LAC | [LAC-256](https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/round-2/submissions/LAC-Round2.zip) | kem | 1056 | 1424 | none cataloged | by size, in `extended-unlisted.csv` |
| China | PolarLAC | [PolarLAC-Light](https://github.com/openHiTLS/PQCP/blob/168d5a940350b77bdd906591c1f276a842c1a406/src/polarlac/src/polarlac.c) | kem | 544 | 576 | none cataloged | by size, in `extended-unlisted.csv` |
| China | PolarLAC | [PolarLAC-128](https://github.com/openHiTLS/PQCP/blob/168d5a940350b77bdd906591c1f276a842c1a406/src/polarlac/src/polarlac.c) | kem | 544 | 640 | none cataloged | by size, in `extended-unlisted.csv` |
| China | PolarLAC | [PolarLAC-256](https://github.com/openHiTLS/PQCP/blob/168d5a940350b77bdd906591c1f276a842c1a406/src/polarlac/src/polarlac.c) | kem | 1056 | 1280 | none cataloged | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-128](https://github.com/scloudplus/scloudplus/tree/088920a10bb5bb8e8270c6fc26ca2ea28cb5d609/Implementations/Reference_Implementation) | kem | 6096 | 6160 | yes | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-192](https://github.com/scloudplus/scloudplus/tree/088920a10bb5bb8e8270c6fc26ca2ea28cb5d609/Implementations/Reference_Implementation) | kem | 11456 | 12645 | yes | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-256](https://github.com/scloudplus/scloudplus/tree/088920a10bb5bb8e8270c6fc26ca2ea28cb5d609/Implementations/Reference_Implementation) | kem | 16296 | 17925 | yes | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-384](https://github.com/scloudplus/scloudplus/tree/088920a10bb5bb8e8270c6fc26ca2ea28cb5d609/Implementations/Reference_Implementation) | kem | 33296 | 33600 | yes | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-512](https://github.com/scloudplus/scloudplus/tree/088920a10bb5bb8e8270c6fc26ca2ea28cb5d609/Implementations/Reference_Implementation) | kem | 48016 | 48320 | yes | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-128 (TLS draft 02)](https://www.ietf.org/archive/id/draft-wang-tls-hybrid-ecdh-scloud-02.txt) | kem | 7200 | 5456 | yes | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-192 (TLS draft 02)](https://www.ietf.org/archive/id/draft-wang-tls-hybrid-ecdh-scloud-02.txt) | kem | 11136 | 10832 | yes | by size, in `extended-unlisted.csv` |
| China | SCloud+ | [SCloud+-256 (TLS draft 02)](https://www.ietf.org/archive/id/draft-wang-tls-hybrid-ecdh-scloud-02.txt) | kem | 18744 | 16916 | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-1q7L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 20641 | 331 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-1q31L3](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 23641 | 157 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-1q31L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 12266 | 435 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-1q127L3](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 24256 | 200 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-1q127L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 11041 | 541 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-3q7L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 55141 | 489 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-3q31L3](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 70976 | 233 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-3q31L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 34391 | 643 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-3q127L3](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 71884 | 292 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-3q127L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 35454 | 821 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-5q7L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 135391 | 662 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-5q31L3](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 158405 | 306 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-5q31L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 58516 | 807 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-5q127L3](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 173660 | 392 (largest) | yes | by size, in `extended-unlisted.csv` |
| Japan | QR-UOV | [QR-UOV-5q127L10](https://github.com/open-quantum-safe/liboqs/blob/b1cbbb105ca2e1822ccbf8e981cd7a966ec23244/src/sig/qruov/sig_qruov.h) | signature | 63541 | 1039 (largest) | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | FrodoKEM | [FrodoKEM-640](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/frodokem.md) | kem | 9616 | 9752 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | FrodoKEM | [FrodoKEM-976](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/frodokem.md) | kem | 15632 | 15792 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | FrodoKEM | [FrodoKEM-1344](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/frodokem.md) | kem | 21520 | 21696 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | FrodoKEM | [eFrodoKEM-640](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/frodokem.md) | kem | 9616 | 9720 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | FrodoKEM | [eFrodoKEM-976](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/frodokem.md) | kem | 15632 | 15744 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, ANSSI, NLNCSA, NÚKIB) | FrodoKEM | [eFrodoKEM-1344](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/frodokem.md) | kem | 21520 | 21632 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, NLNCSA, NÚKIB) | Classic McEliece | [mceliece348864](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/classic_mceliece.md) | kem | 261120 | 96 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, NLNCSA, NÚKIB) | Classic McEliece | [mceliece460896](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/classic_mceliece.md) | kem | 524160 | 156 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, NLNCSA, NÚKIB) | Classic McEliece | [mceliece6688128](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/classic_mceliece.md) | kem | 1044992 | 208 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, NLNCSA, NÚKIB) | Classic McEliece | [mceliece6960119](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/classic_mceliece.md) | kem | 1047319 | 194 | yes | by size, in `extended-unlisted.csv` |
| Europe (BSI, NLNCSA, NÚKIB) | Classic McEliece | [mceliece8192128](https://raw.githubusercontent.com/open-quantum-safe/liboqs/main/docs/algorithms/kem/classic_mceliece.md) | kem | 1357824 | 208 | yes | by size, in `extended-unlisted.csv` |
| Russia | Hypericum | [Hypericum_b_128_20](https://github.com/QAPP-tech/hypericum_tc26/blob/main/include/params.h) | signature | 64 | 16376 (largest) | none cataloged | by size, in `extended-unlisted.csv` |
| Russia | Hypericum | [Hypericum_m_128_20](https://github.com/QAPP-tech/hypericum_tc26/blob/main/include/params.h) | signature | 64 | 9772 (largest) | none cataloged | by size, in `extended-unlisted.csv` |
| Russia | Hypericum | [Hypericum_b_256_20](https://github.com/QAPP-tech/hypericum_tc26/blob/main/include/params.h) | signature | 64 | 27392 (largest) | none cataloged | by size, in `extended-unlisted.csv` |
| Russia | Hypericum | [Hypericum_m_256_20](https://github.com/QAPP-tech/hypericum_tc26/blob/main/include/params.h) | signature | 64 | 13484 (largest) | none cataloged | by size, in `extended-unlisted.csv` |
| Russia | Hypericum | [Hypericum_b_256_64](https://github.com/QAPP-tech/hypericum_tc26/blob/main/include/params.h) | signature | 64 | 59132 (largest) | none cataloged | by size, in `extended-unlisted.csv` |
| Russia | Hypericum | [Hypericum_m_256_64](https://github.com/QAPP-tech/hypericum_tc26/blob/main/include/params.h) | signature | 64 | 18932 (largest) | none cataloged | by size, in `extended-unlisted.csv` |
| Russia | Shipovnik | [Shipovnik](https://github.com/QAPP-tech/shipovnik_tc26/blob/master/include/shipovnik/params.h) | signature | 181 | 1072662 (largest) | none cataloged | by size, in `extended-unlisted.csv` |

### Limitations and assumptions

- **TLS 1.3.** It encrypts the server's certificate and CertificateVerify, so only the client's offers and the key shares are visible.
- **Size matches.** A size match is evidence, not proof: two algorithms can share a size (ML-DSA-44 and Aigis-sig-2 both have 1312-byte keys).
- **France and Japan.** The ANSSI and CRYPTREC pages could not be read during the check of 22 December 2026. The statements about ANSSI's recommendations and timetable, and about CRYPTREC's list, were not confirmed in that check. Consult the linked pages before relying on them.
- **Shipovnik.** The forgery is [reported by Fireblocks][ru-forgery], which says that both published implementations accept it. The PQSee project has not reproduced the attack. PQSee names algorithms; it does not check signatures.
- **Classic McEliece.** BSI [states][de-cmce] that ISO/IEC standardized Classic McEliece in June 2026. The catalog takes the ISO object identifiers `1.0.18033.2.2.6.1` to `.16` from the [table of the IETF Hackathon](https://github.com/IETF-Hackathon/pqc-certificates/blob/950431193399/docs/oid_mapping.md), which cites the ISO standard. The project has not read the standard itself.
- **Generic composites.** Some test certificates of 2022 and 2023 use one identifier for any combination of algorithms (`2.16.840.1.114027.80.4.1` for keys, `1.3.6.1.4.1.18227.2.1` for signatures). The catalog leaves them out, because the identifier does not say whether a post-quantum algorithm is inside.
<!-- pqc-signatures:end -->
