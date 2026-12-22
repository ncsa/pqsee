#!/usr/bin/env bash
# Build the .deb, .rpm and .apk packages from the static Linux release binaries.
#
#   scripts/build-packages.sh VERSION DIR
#
# DIR holds pqsee-VERSION-Linux-x86_64 and pqsee-VERSION-Linux-aarch64, and
# receives the packages. Needs nfpm (https://nfpm.goreleaser.com) on the PATH,
# or its path in NFPM.
# build-repos.sh signs the packages.
set -euo pipefail

version=${1:?usage: build-packages.sh VERSION DIR}
dir=$(cd "${2:?usage: build-packages.sh VERSION DIR}" && pwd)
cd "$(dirname "$0")/.."

export PQSEE_VERSION=$version PQSEE_ARCH PQSEE_BINARY
for pair in amd64:x86_64 arm64:aarch64; do
    PQSEE_ARCH=${pair%:*}
    machine=${pair#*:}
    PQSEE_BINARY=$dir/pqsee-$version-Linux-$machine
    test -s "$PQSEE_BINARY"
    package() { "${NFPM:-nfpm}" package -f packaging/nfpm.yaml -p "$1" -t "$dir/$2"; }
    package deb "pqsee_${version}_$PQSEE_ARCH.deb"
    package rpm "pqsee-$version-1.$machine.rpm"
    package apk "pqsee-$version-Alpine-$machine.apk"
done
