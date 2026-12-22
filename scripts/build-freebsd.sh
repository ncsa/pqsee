#!/usr/bin/env bash
# Cross-build PQSee for 64-bit x86 FreeBSD 14 and later, and make its package.
#
#   scripts/build-freebsd.sh VERSION DIR
#
# Writes DIR/pqsee-VERSION-FreeBSD-x86_64 and DIR/pqsee-VERSION-FreeBSD-x86_64.pkg.
# Needs rustup, clang, lld, zstd and GNU tar. Downloads the FreeBSD base system for
# its headers and libraries, or takes the archive that FREEBSD_BASE names.
set -euo pipefail

version=${1:?usage: build-freebsd.sh VERSION DIR}
mkdir -p "${2:?usage: build-freebsd.sh VERSION DIR}"
dir=$(cd "$2" && pwd)
cd "$(dirname "$0")/../src/pqsee-rs"
release=14.4-RELEASE
sum=769f60a6eea2938ad6b7943cfbcc17dfaf7d1f7ba59a32b869a00349302df853
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unset RUSTFLAGS
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$PWD/target}

base=${FREEBSD_BASE:-$work/base.txz}
[[ -f $base ]] || curl -fsSLo "$base" "https://download.freebsd.org/releases/amd64/$release/base.txz"
echo "$sum  $base" | sha256sum -c -
mkdir "$work/root"
tar -xJf "$base" -C "$work/root" ./lib ./usr/lib ./usr/include

cat > "$work/linker" <<LINKER
#!/bin/sh
exec clang --target=x86_64-unknown-freebsd14 --sysroot="$work/root" -fuse-ld=lld "\$@"
LINKER
chmod +x "$work/linker"
export CARGO_TARGET_X86_64_UNKNOWN_FREEBSD_LINKER=$work/linker
cargo build --locked --release --target x86_64-unknown-freebsd
binary=$dir/pqsee-$version-FreeBSD-x86_64
install -m 0755 "$CARGO_TARGET_DIR/x86_64-unknown-freebsd/release/pqsee" "$binary"

# A FreeBSD package is a tar archive that starts with its two manifests.
root=$work/pkg
install -D -m 0755 "$binary" "$root/usr/local/bin/pqsee"
install -D -m 0644 LICENSE "$root/usr/local/share/licenses/pqsee-$version/LICENSE"
hash() { sha256sum "$1" | cut -d' ' -f1; }
size=$(($(stat -c %s "$root/usr/local/bin/pqsee") + $(stat -c %s "$root/usr/local/share/licenses/pqsee-$version/LICENSE")))
fields="\"name\":\"pqsee\",\"origin\":\"security/pqsee\",\"version\":\"$version\",\
\"comment\":\"Measure post-quantum cryptography in network traffic\",\
\"maintainer\":\"https://github.com/ncsa/pqsee\",\"www\":\"https://github.com/ncsa/pqsee\",\
\"abi\":\"FreeBSD:*:amd64\",\"arch\":\"freebsd:*:x86:64\",\"prefix\":\"/usr/local\",\"flatsize\":$size,\
\"licenselogic\":\"single\",\"licenses\":[\"APACHE20\"],\
\"desc\":\"Finds post-quantum and hybrid algorithms in TLS, QUIC, X.509, SSH and DNSSEC. Only pqsee contribute needs curl.\",\
\"categories\":[\"security\",\"net\"]"
echo "{$fields}" > "$root/+COMPACT_MANIFEST"
echo "{$fields,\"files\":{\"/usr/local/bin/pqsee\":\"1\$$(hash "$root/usr/local/bin/pqsee")\",\
\"/usr/local/share/licenses/pqsee-$version/LICENSE\":\"1\$$(hash "$root/usr/local/share/licenses/pqsee-$version/LICENSE")\"}}" > "$root/+MANIFEST"
tar -C "$root" --owner=root:0 --group=wheel:0 --format=ustar -P --transform='s,^usr/,/usr/,' -cf - \
    +COMPACT_MANIFEST +MANIFEST usr/local/bin/pqsee "usr/local/share/licenses/pqsee-$version/LICENSE" |
    zstd -q -19 -f -o "$binary.pkg"
