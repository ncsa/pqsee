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

# Keep ./pqsee when it matches this release, otherwise replace it.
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
    if [[ -x ./pqsee ]] && grep -Fqx "$(checksum ./pqsee)  $asset" "$stage/SHA256SUMS"; then
        ./pqsee --version
        return
    fi
    if [[ -d ./pqsee ]]; then
        echo "A folder named pqsee is in the way. Run the installer in another folder." >&2
        exit 1
    fi
    download "$asset"
    chmod +x "$stage/$asset"
    mv -f "$stage/$asset" ./pqsee
    ./pqsee --version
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
        ${runner[@]+"${runner[@]}"} ./pqsee "$@" </dev/tty
    else
        ${runner[@]+"${runner[@]}"} ./pqsee "$@" </dev/null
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
            echo "Installed ./pqsee. Next: ./pqsee analyze PATH --summary, or sudo ./pqsee live"
            ;;
        sample)
            download pqsee-sample.zip
            unzip -q "$stage/pqsee-sample.zip" -d "$stage"
            # Never write into a folder that is already there.
            local logs=sample
            if [[ -e sample || -L sample ]]; then
                logs=$stage/sample
                echo "Kept your folder named sample; reading a temporary copy of the sample logs."
            else
                mv "$stage/sample" sample
            fi
            default_options "--summary" ${1+"$@"}
            ./pqsee analyze "$logs" ${options[@]+"${options[@]}"} ${1+"$@"}
            ;;
        analyze)
            default_options "--summary" "$@"
            ./pqsee analyze "$@" ${options[@]+"${options[@]}"}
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
