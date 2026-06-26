#!/usr/bin/env bash
# Extract DNSSEC PQC signatures (keywords and algorithm codes 17, 18, 19, 15) and save to ~/dns-pqc-signatures.tsv

zgrep -E 'ML-DSA-44|ML-DSA-65|ML-DSA-87|ED25519|([[:space:]]|^)(17|18|19|15)([[:space:]]|$)' $(find . -name '*.gz') | tee ~/dns-pqc-signatures.tsv
