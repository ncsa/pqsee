#!/bin/sh
# PQSee installer for routers: OpenWrt, Ubiquiti UniFi gateways and EdgeRouters.
#
#   sh install-router.sh [DIR]
#
# Downloads the binary for this router's processor, checks its SHA-256 checksum
# and puts it in DIR. By default that is the folder a firmware update keeps,
# /data/pqsee on UniFi and /config/pqsee on EdgeRouter, and /usr/bin on others.
# It takes about 4 MB; with little flash, use /tmp, which a restart empties.
set -eu

base=https://github.com/ncsa/pqsee/releases/download/v0.3.16
version=${base##*/v}

if [ -n "${1:-}" ]; then
    dir=$1
elif command -v ubnt-device-info >/dev/null && [ -d /data ]; then
    dir=/data/pqsee
elif [ -d /config/scripts ]; then
    dir=/config/pqsee
else
    dir=/usr/bin
fi

machine=$(uname -m)
case $machine in
    x86_64 | aarch64) name=$machine ;;
    armv7*)
        grep -q vfp /proc/cpuinfo || { echo "This ARM processor has no floating point unit; PQSee has no binary for it." >&2; exit 1; }
        name=armv7 ;;
    mips*)
        # uname does not give the byte order, but the sixth byte of a program does.
        if [ "$(dd if=/bin/sh bs=1 skip=5 count=1 2>/dev/null)" = "$(printf '\001')" ]; then name=mipsel; else name=mips; fi ;;
    *) echo "PQSee has no router binary for $machine." >&2; exit 1 ;;
esac

file=pqsee-$version-Router-$name
work=$(mktemp -d /tmp/pqsee-install.XXXXXX)
trap 'rm -rf "$work"' EXIT
fetch() {
    if command -v curl >/dev/null; then curl -fsSLo "$work/$1" "$base/$1"
    elif command -v uclient-fetch >/dev/null; then uclient-fetch -q -O "$work/$1" "$base/$1"
    else wget -q -O "$work/$1" "$base/$1"; fi
}
fetch SHA256SUMS
fetch "$file"
(cd "$work" && grep "  $file\$" SHA256SUMS > sum && sha256sum -c sum >/dev/null) || { echo "SHA-256 verification failed for $file" >&2; exit 1; }
chmod 755 "$work/$file"
"$work/$file" --version || { echo "This router cannot run $file." >&2; exit 1; }
mkdir -p "$dir"
cp "$work/$file" "$dir/pqsee.new" && mv "$dir/pqsee.new" "$dir/pqsee"
echo "Run: $dir/pqsee live --lite"
