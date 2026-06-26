#!/usr/bin/env bash
# Count total DNSSEC PQC signatures in the extracted TSV file

FILE="dns-pqc-signatures.tsv"
if [ ! -f "$FILE" ] && [ -f "$HOME/$FILE" ]; then
    FILE="$HOME/$FILE"
fi

if [ ! -f "$FILE" ]; then
    echo "Error: $FILE not found." >&2
    exit 1
fi

wc -l < "$FILE"
