#!/usr/bin/env bash
# PQSee installer for macOS, Linux and WSL 2. Run it in a writable folder:
#
#   bash install.sh [MODE] [ARGS...]
#
# MODE
#   install            download ./pqsee and verify its SHA-256 checksum (default)
#   sample             install, then analyze the bundled synthetic Zeek logs
#   analyze PATH ...   install, then analyze Zeek logs or a capture at PATH
#   live ...           install, then open the live dashboard on the default
#                      interface for 300 seconds (needs sudo)
#   community ...      run `pqsee contribute`: measure for 300 seconds, then send
#                      a community report to the PQSee intake service (needs sudo)
#
# When the folder already has a folder named pqsee, the program goes inside it, as
# ./pqsee/pqsee.
#
# Extra ARGS go to pqsee, for example `live --duration 120`.
# Everything runs inside main, so a partial download runs nothing.
set -euo pipefail

usage() {
    echo "Usage: install.sh [install|sample|analyze PATH|live|community] [pqsee options]" >&2
    exit 2
}

# Fetch a release asset into the staging folder and check it against SHA256SUMS.
download() {
    local asset=$1 sum
    curl -fsSL "$base/$asset?refresh=$stamp" -o "$stage/$asset"
    sum=$(checksum "$stage/$asset")
    if ! grep -Fqx "$sum  $asset" "$stage/SHA256SUMS"; then
        echo "SHA-256 verification failed for $asset" >&2
        exit 1
    fi
}

checksum() {
    local line
    if command -v sha256sum >/dev/null; then
        line=$(sha256sum "$1")
    else
        line=$(shasum -a 256 "$1")
    fi
    echo "${line%% *}"
}

# Keep the program when it matches this release, otherwise replace it. Sets program.
ensure_binary() {
    local os arch asset
    os=$(uname -s)
    arch=$(uname -m)
    case "$os-$arch" in
        Darwin-arm64 | Darwin-x86_64 | Linux-x86_64 | Linux-aarch64 | Linux-riscv64 | Linux-ppc64le | Linux-s390x) ;;
        Linux-arm64) arch=aarch64 ;;
        *) echo "No PQSee binary for $os $arch; see the build-from-source steps in the README." >&2; exit 1 ;;
    esac
    asset=pqsee-$os-$arch
    program=./pqsee
    if [[ -d $program ]]; then
        program=./pqsee/pqsee
        if [[ -d $program ]]; then
            echo "Folders named pqsee and pqsee/pqsee are in the way. Run the installer in another folder." >&2
            exit 1
        fi
        echo "This folder has a folder named pqsee, so the program is $program"
    fi
    if [[ -x $program ]] && grep -Fqx "$(checksum "$program")  $asset" "$stage/SHA256SUMS"; then
        "$program" --version
        return
    fi
    download "$asset"
    chmod +x "$stage/$asset"
    mv -f "$stage/$asset" "$program"
    "$program" --version
}

# Live capture needs root. The dashboard reads the terminal, not the pipe
# that carried this script.
capture() {
    local view=$1 runner=()
    shift
    if [[ $(id -u) -ne 0 ]]; then
        if ! command -v sudo >/dev/null; then
            echo "Live capture needs root; rerun as root or install sudo." >&2
            exit 1
        fi
        runner=(sudo)
    fi
    if { : </dev/tty; } 2>/dev/null; then
        if [[ $view == tui && " $* " != *" --tui "* ]]; then
            set -- "$@" --tui
        fi
        ${runner[@]+"${runner[@]}"} "$program" "$@" </dev/tty
    else
        ${runner[@]+"${runner[@]}"} "$program" "$@" </dev/null
    fi
}

# The default options of a mode, minus any the caller passes: pqsee
# rejects a repeated option.
# Usage: default_options "FLAG ..." [CALLER ARGS...]
default_options() {
    local wanted=$1 given flag
    shift
    given=" $* "
    options=()
    for flag in $wanted; do
        case "$given" in
            *" $flag "*) ;;
            *) options+=("$flag") ;;
        esac
    done
}

# Live modes also capture on the default interface for 300 seconds, unless
# the caller picks an interface or a limit (--packets replaces the time limit).
# Usage: live_options "FLAG ..." [CALLER ARGS...]
live_options() {
    local given
    default_options "$@"
    shift
    given=" $* "
    case "$given" in
        *" -i"* | *" --interface"*) ;;
        *) options+=(-i auto) ;;
    esac
    case "$given" in
        *" --duration"* | *" --packets"*) ;;
        *) options+=(--duration 300) ;;
    esac
}

# `live` runs `pqsee analyze --live`, which has all the options. Two of `pqsee live`
# have another form there: --plain (no --tui) and --output DIR (the last argument).
# Sets view, given (the other options) and results (the output folder, if any).
analyze_options() {
    view=tui given=() results=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --plain) view=printed ;;
            -o | --output)
                [[ $# -gt 1 ]] || usage
                results=("$2")
                shift
                ;;
            --output=*) results=("${1#--output=}") ;;
            -o?*) results=("${1#-o}") ;;
            *) given+=("$1") ;;
        esac
        shift
    done
}

# Write the synthetic sample logs, the same files as data/sample in the source.
sample_logs() {
    mkdir "$1"
    cat >"$1/ssh.log" <<'EOF'
{"ts":1735690200.0,"id.orig_h":"192.0.2.10","id.resp_h":"198.51.100.20","id.resp_p":22,"kex_alg":"mlkem768x25519-sha256","cipher_alg":"aes256-ctr","host_key_alg":"ssh-mldsa44"}
{"ts":1735690260.0,"id.orig_h":"192.0.2.11","id.resp_h":"198.51.100.20","id.resp_p":22,"kex_alg":"curve25519-sha256","cipher_alg":"aes256-ctr","host_key_alg":"ssh-ed25519"}
{"ts":1735690320.0,"id.orig_h":"192.0.2.12","id.resp_h":"203.0.113.30","id.resp_p":22,"kex_alg":"sntrup761x25519-sha512@openssh.com","cipher_alg":"chacha20-poly1305@openssh.com","host_key_alg":"ssh-ed25519"}
{"ts":1735690380.0,"id.orig_h":"192.0.2.13","id.resp_h":"203.0.113.30","id.resp_p":22,"kex_alg":"diffie-hellman-group14-sha256","cipher_alg":"aes128-ctr","host_key_alg":"ssh-ed25519"}
EOF
    cat >"$1/ssl.log" <<'EOF'
{"ts":1735689600.0,"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","id.orig_h":"192.0.2.10","curve":"X25519MLKEM768","established":true}
{"ts":1735689660.0,"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","id.orig_h":"198.51.100.10","curve":"X25519MLKEM768","established":false}
{"ts":1735689720.0,"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","id.orig_h":"192.0.2.11","curve":"x25519","established":true}
EOF
    cat >"$1/x509.log" <<'EOF'
{"ts":1735690800.0,"certificate.key_alg":"rsaEncryption","certificate.sig_alg":"sha256WithRSAEncryption"}
{"ts":1735690860.0,"certificate.key_alg":"2.16.840.1.101.3.4.3.17","certificate.sig_alg":"ecdsa-with-SHA256"}
{"ts":1735690920.0,"certificate.key_alg":"2.16.840.1.101.3.4.3.17","certificate.sig_alg":"2.16.840.1.101.3.4.3.17"}
{"ts":1735690980.0,"certificate.sig_alg":"ecdsa-with-SHA256"}
EOF
}

main() {
    local mode=${1-install}
    [[ $# -gt 0 ]] && shift
    case "$mode" in
        install | sample | live | community) ;;
        analyze) [[ $# -gt 0 ]] || usage ;;
        -h | --help | help) usage ;;
        *) usage ;;
    esac
    base=https://github.com/ncsa/pqsee/releases/download/v1.1.0
    stamp=$(date +%s)
    stage=$(mktemp -d ./.pqsee.XXXXXXXX)
    trap 'rm -rf "$stage"' EXIT
    curl -fsSL "$base/SHA256SUMS?refresh=$stamp" -o "$stage/SHA256SUMS"
    ensure_binary

    case "$mode" in
        install)
            echo "Installed $program. Next: $program analyze PATH --summary, or sudo $program live"
            ;;
        sample)
            sample_logs "$stage/sample"
            # Never write into a folder that is already there.
            local logs=sample
            if [[ -e sample || -L sample ]]; then
                logs=$stage/sample
                echo "Kept your folder named sample; reading a temporary copy of the sample logs."
            else
                mv "$stage/sample" sample
            fi
            default_options "--summary" ${1+"$@"}
            "$program" analyze "$logs" ${options[@]+"${options[@]}"} ${1+"$@"}
            ;;
        analyze)
            default_options "--summary" "$@"
            "$program" analyze "$@" ${options[@]+"${options[@]}"}
            ;;
        live)
            analyze_options ${1+"$@"}
            set -- ${given[@]+"${given[@]}"}
            live_options "--live --extended --system-info" ${1+"$@"}
            capture "$view" analyze ${options[@]+"${options[@]}"} ${1+"$@"} ${results[@]+"${results[@]}"}
            ;;
        community)
            capture printed contribute ${1+"$@"}
            ;;
    esac
}

main "$@"
