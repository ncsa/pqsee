#!/usr/bin/env bash
# Count unique SSH PQC host key algorithms in the extracted TSV file

FILE="ssh-pqc-signatures.tsv"
if [ ! -f "$FILE" ] && [ -f "$HOME/$FILE" ]; then
    FILE="$HOME/$FILE"
fi

if [ ! -f "$FILE" ]; then
    echo "Error: $FILE not found." >&2
    exit 1
fi

awk -v FS='\t' '{print $17}' "$FILE" | sort | uniq -c
