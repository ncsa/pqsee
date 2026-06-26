#!/usr/bin/env bash
# Count total SSH PQC signatures in the extracted TSV file

FILE="ssh-pqc-signatures.tsv"
if [ ! -f "$FILE" ] && [ -f "$HOME/$FILE" ]; then
    FILE="$HOME/$FILE"
fi

if [ ! -f "$FILE" ]; then
    echo "Error: $FILE not found." >&2
    exit 1
fi

awk -v FS='\t' 'BEGIN {count=0;} {if ($17 ~ /mldsa|falcon|sphincs/) count+=1} END {print count}' "$FILE"
