#!/usr/bin/env bash
# Print the host key algorithm (column 17) for all records in the extracted TSV file

FILE="ssh-pqc-signatures.tsv"
if [ ! -f "$FILE" ] && [ -f "$HOME/$FILE" ]; then
    FILE="$HOME/$FILE"
fi

if [ ! -f "$FILE" ]; then
    echo "Error: $FILE not found." >&2
    exit 1
fi

awk -v FS='\t' '{print $17}' "$FILE"
