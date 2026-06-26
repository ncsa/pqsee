#!/bin/bash
# Move to the directory where the script is located
cd "$(dirname "$0")"

MLKEM_PCAP="./ssh_kex_mlkem.pcap"

if [ ! -f "$MLKEM_PCAP" ]; then
    echo "Error: ML-KEM trace file not found at $MLKEM_PCAP"
    exit 1
fi

# Run Zeek
zeek -r "$MLKEM_PCAP" -C pqc_mlkem_test.zeek
