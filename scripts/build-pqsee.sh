#!/bin/sh
# Build a release executable of this checkout and print the path that Cargo
# reports, wherever its configuration puts the target directory.
#
#   bin=$(scripts/build-pqsee.sh)               # pqsee
#   tools=$(scripts/build-pqsee.sh pqsee-tools) # the repository tools
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
name=${1:-pqsee}
case "$name" in
    pqsee) crate=$repo/src/pqsee-rs ;;
    pqsee-tools) crate=$repo/src/pqsee-tools ;;
    *) echo "usage: scripts/build-pqsee.sh [pqsee|pqsee-tools]" >&2; exit 2 ;;
esac

# Diagnostics go to stderr; stdout carries one JSON message per artifact.
bin=$(cargo build --locked --release --quiet --bin "$name" --manifest-path "$crate/Cargo.toml" \
        --message-format=json-render-diagnostics |
    grep '"reason":"compiler-artifact"' | grep '"kind":\["bin"\]' | grep "\"name\":\"$name\"" |
    sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -n 1)
if [ -z "$bin" ]; then
    echo "Cargo did not report a $name executable" >&2
    exit 1
fi
echo "$bin"
