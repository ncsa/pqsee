#!/usr/bin/env bash
# Count unique client IP prefixes (/16 level) in the extracted TSV file and write to ssh-as-count.csv

FILE="ssh-pqc-signatures.tsv"
if [ ! -f "$FILE" ] && [ -f "$HOME/$FILE" ]; then
    FILE="$HOME/$FILE"
fi

if [ ! -f "$FILE" ]; then
    echo "Error: $FILE not found." >&2
    exit 1
fi

awk -v FS='\t' '{print $3}' "$FILE" | cut -d'.' -f1,2 | sort | uniq -c | sort -nr | awk '{ print $2 "," $1}' | tee ssh-as-count.csv
