#!/usr/bin/env bash
# Build the small static binaries for routers, such as OpenWrt and Ubiquiti.
#
#   scripts/build-router.sh VERSION DIR
#
# Writes DIR/pqsee-VERSION-Router-ARCH for five processor families. Needs
# rustup and zig (https://ziglang.org) on the PATH, or its path in ZIG. Rust
# ships no standard library for MIPS, so those two build it, with nightly Rust.
set -euo pipefail

version=${1:?usage: build-router.sh VERSION DIR}
mkdir -p "${2:?usage: build-router.sh VERSION DIR}"
dir=$(cd "$2" && pwd)
zig=${ZIG:-zig}
nightly=${PQSEE_NIGHTLY:-nightly}
cd "$(dirname "$0")/../src/pqsee-rs"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unset RUSTFLAGS
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$PWD/target}

# A linker for mips and mipsel: zig, with its own unwinder in place of gcc's.
for arch in mips mipsel; do
    cat > "$work/$arch" <<LINKER
#!/usr/bin/env bash
args=()
for arg in "\$@"; do
    case \$arg in -lgcc | -lgcc_s | -lgcc_eh) args+=(-lunwind) ;; *) args+=("\$arg") ;; esac
done
exec "$zig" cc -target $arch-linux-musleabi -mcpu=mips32r2+soft_float "\${args[@]}"
LINKER
    chmod +x "$work/$arch"
done
export CARGO_TARGET_MIPS_UNKNOWN_LINUX_MUSL_LINKER=$work/mips
export CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_LINKER=$work/mipsel
export CARGO_TARGET_MIPS_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-Ctarget-feature=+crt-static -Clink-self-contained=no"
export CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_RUSTFLAGS=$CARGO_TARGET_MIPS_UNKNOWN_LINUX_MUSL_RUSTFLAGS
# The others link with the linker and C library that come with Rust.
lld=$(find "$(rustc --print sysroot)" -name rust-lld | head -1)
for target in X86_64_UNKNOWN_LINUX_MUSL AARCH64_UNKNOWN_LINUX_MUSL ARMV7_UNKNOWN_LINUX_MUSLEABIHF; do
    export "CARGO_TARGET_${target}_LINKER=$lld" "CARGO_TARGET_${target}_RUSTFLAGS=-Clinker-flavor=ld.lld"
done

cargo build --locked --profile small \
    --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl --target armv7-unknown-linux-musleabihf
cargo "+$nightly" build --locked --profile small -Zbuild-std=std,panic_abort \
    --target mips-unknown-linux-musl --target mipsel-unknown-linux-musl

for pair in x86_64:x86_64-unknown-linux-musl aarch64:aarch64-unknown-linux-musl armv7:armv7-unknown-linux-musleabihf \
    mips:mips-unknown-linux-musl mipsel:mipsel-unknown-linux-musl; do
    install -m 0755 "$CARGO_TARGET_DIR/${pair#*:}/small/pqsee" "$dir/pqsee-$version-Router-${pair%%:*}"
done
