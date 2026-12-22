#!/usr/bin/env bash
# Cross-build PQSee for more systems: OpenBSD, NetBSD, and Linux on RISC-V,
# IBM Power (little-endian) and IBM Z.
#
#   scripts/build-platforms.sh VERSION DIR [PLATFORM...]
#
# Writes DIR/pqsee-VERSION-PLATFORM. Needs rustup, zig (or its path in ZIG),
# clang and lld. The Linux programs are static. An OpenBSD program runs on the
# release it was built for, because each release changes the system libraries.
# Downloads the OpenBSD and NetBSD base systems for their libraries, or takes
# them from the folder that BSD_SETS names. Rust ships no standard library for
# OpenBSD and for IBM Z with musl, so those two build it, with nightly Rust.
set -euo pipefail

version=${1:?usage: build-platforms.sh VERSION DIR [PLATFORM...]}
mkdir -p "${2:?usage: build-platforms.sh VERSION DIR [PLATFORM...]}"
dir=$(cd "$2" && pwd)
shift 2
[ $# -gt 0 ] || set -- OpenBSD-8.0-x86_64 NetBSD-x86_64 Linux-riscv64 Linux-ppc64le Linux-s390x
zig=${ZIG:-zig}
nightly=${PQSEE_NIGHTLY:-nightly}
cd "$(dirname "$0")/../src/pqsee-rs"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sets=${BSD_SETS:-$work}
unset RUSTFLAGS
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$PWD/target}

fetch() { # FILE URL SHA256
    [ -f "$sets/$1" ] || curl -fsSL --retry 3 -o "$sets/$1" "$2"
    echo "$3  $sets/$1" | sha256sum -c - >&2
}

# A linker for a BSD: clang and lld with that system's own libraries.
bsd_linker() { # NAME TRIPLE [ARGS]
    printf '#!/bin/sh\nexec clang --target=%s --sysroot="%s" -fuse-ld=lld %s "$@"\n' "$2" "$work/$1" "${3:-}" > "$work/$1-linker"
    chmod +x "$work/$1-linker"
}

build() { # TARGET PLATFORM [CARGO ARGS]
    local target=$1 platform=$2
    shift 2
    cargo "$@" --locked --release --target "$target"
    install -m 0755 "$CARGO_TARGET_DIR/$target/release/pqsee" "$dir/pqsee-$version-$platform"
}

lld=$(find "$(rustc --print sysroot)" -name rust-lld | head -1)
for platform in "$@"; do
    case $platform in
        OpenBSD-8.0-x86_64)
            url=https://cdn.openbsd.org/pub/OpenBSD/8.0/amd64
            fetch base80.tgz $url/base80.tgz ec4957f6fd81756412265a6d2f394268d61927c953ef0677a8a2b7dc1cd6afd2
            fetch comp80.tgz $url/comp80.tgz 96b7bc6fbc1343383e643601a9a6bb25753cd3207add4e9a124f27dd44565b8f
            mkdir "$work/openbsd"
            tar -xzf "$sets/base80.tgz" -C "$work/openbsd" ./usr/lib
            tar -xzf "$sets/comp80.tgz" -C "$work/openbsd" ./usr/lib
            # lld does not find OpenBSD's versioned names, such as libc.so.104.0. It
            # would take libc.a, and OpenBSD aborts a program that is linked that way.
            for library in "$work"/openbsd/usr/lib/lib*.so.*; do
                ln -sf "$(basename "$library")" "${library%%.so.*}.so"
            done
            # OpenBSD stops a program that jumps to an unmarked address, on
            # processors that check it, so the compiler adds the marks.
            bsd_linker openbsd x86_64-unknown-openbsd8.0
            CARGO_TARGET_X86_64_UNKNOWN_OPENBSD_LINKER=$work/openbsd-linker \
                CARGO_TARGET_X86_64_UNKNOWN_OPENBSD_RUSTFLAGS="-Zcf-protection=branch" \
                build x86_64-unknown-openbsd "$platform" "+$nightly" build -Zbuild-std=std,panic_unwind
            ;;
        NetBSD-x86_64)
            url=https://cdn.netbsd.org/pub/NetBSD/NetBSD-11.1/amd64/binary/sets
            fetch base.tar.xz $url/base.tar.xz db3d6a3724f500ff5bdac04e0fcec4e674ed1f6a823c34e7382a7b9811501010
            fetch comp.tar.xz $url/comp.tar.xz fb71a373072618f897fd9ace719a568f419c7917934d210f4a1b799d5efaa688
            mkdir "$work/netbsd"
            tar -xJf "$sets/base.tar.xz" -C "$work/netbsd" ./lib ./usr/lib
            tar -xJf "$sets/comp.tar.xz" -C "$work/netbsd" ./usr/lib
            bsd_linker netbsd x86_64-unknown-netbsd11
            CARGO_TARGET_X86_64_UNKNOWN_NETBSD_LINKER=$work/netbsd-linker build x86_64-unknown-netbsd "$platform" build
            ;;
        Linux-riscv64)
            CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_LINKER=$lld \
                CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-Clinker-flavor=ld.lld -Ctarget-feature=+crt-static" \
                build riscv64gc-unknown-linux-musl "$platform" build
            ;;
        Linux-ppc64le)
            CARGO_TARGET_POWERPC64LE_UNKNOWN_LINUX_MUSL_LINKER=$lld \
                CARGO_TARGET_POWERPC64LE_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-Clinker-flavor=ld.lld -Ctarget-feature=+crt-static" \
                build powerpc64le-unknown-linux-musl "$platform" build
            ;;
        Linux-s390x)
            # zig links, with its own unwinder in place of gcc's.
            cat > "$work/s390x" <<LINKER
#!/usr/bin/env bash
args=()
for arg in "\$@"; do
    case \$arg in -lgcc | -lgcc_s | -lgcc_eh) args+=(-lunwind) ;; *) args+=("\$arg") ;; esac
done
exec "$zig" cc -target s390x-linux-musl "\${args[@]}"
LINKER
            chmod +x "$work/s390x"
            CARGO_TARGET_S390X_UNKNOWN_LINUX_MUSL_LINKER=$work/s390x \
                CARGO_TARGET_S390X_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-Ctarget-feature=+crt-static -Clink-self-contained=no" \
                build s390x-unknown-linux-musl "$platform" "+$nightly" build -Zbuild-std=std,panic_unwind
            ;;
        *) echo "Unknown platform: $platform" >&2; exit 2 ;;
    esac
done
