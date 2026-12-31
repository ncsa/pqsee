#!/bin/sh
# Verify every Verus-specified parser module. Usage: ./verify-verus.sh [path-to-verus]
set -eu
cd "$(dirname "$0")"
verus=${1:-verus}
for module in handshake record varint sshpacket dnsheader der tlsbody kexinit expandlabel quicpn quicsalt dnsname bounded fragments dated dnsside connection ikewire negotiation; do
    echo "== $module =="
    "$verus" --crate-type lib "src/capture/$module.rs"
done
