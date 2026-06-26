#!/usr/bin/env bash
# Extract SSH log entries containing PQC signatures and save them to ~/ssh-pqc-signatures.tsv

zgrep -E 'mldsa-44-ecdsa-p256-sha256|mldsa-65-ecdsa-p256-sha256|mldsa-87-ecdsa-p384-sha384|ssh-mldsa44|ssh-mldsa65|ssh-mldsa87|ssh-falcon512|ssh-falcon1024|ssh-sphincs-shake256-128f-robust|ssh-sphincs-sha256-128f-robust' $(find . -name '*.gz') | tee ~/ssh-pqc-signatures.tsv
