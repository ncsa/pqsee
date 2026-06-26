#!/usr/bin/env bash
# Count TLS/X.509 PQC signatures (keywords, hex identifiers, and ASN.1 OIDs)

zgrep -E 'mldsa44|mldsa65|mldsa87|falcon512|falcon1024|0x0807|0x0808|0x0809|0x080a|0x080b|2\.16\.840\.1\.101\.3\.4\.3\.1[7-9]|1\.3\.9999\.3\.[14]' $(find . -name '*.gz') | wc -l
