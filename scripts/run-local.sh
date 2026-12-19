#!/usr/bin/env bash
# Build PQSee from this checkout and run it: the local counterpart of
# install.sh, for trying changes before a release publishes them.
#
#   scripts/run-local.sh [MODE] [ARGS...]
#
# MODE
#   sample (default)     analyze the synthetic Zeek logs in data/sample
#   analyze PATH [OUT]   analyze Zeek logs or a capture at PATH
#   replay [PCAP]        replay a capture in the live dashboard, no root
#                        needed (default: data/pqc-pcaps/real/real-handshakes.pcap)
#   live                 live dashboard on the default interface for 300 s (sudo)
#   test                 cargo test and clippy, for pqsee and the repository tools
#   verify [VERUS]       Verus proofs (default: $VERUS or ~/.local/verus)
#
# Extra ARGS go to pqsee and replace its defaults, for example
# `live --duration 120`. Each run writes a new local-MODE-TIME-results
# folder in the repository root, which .gitignore already covers;
# `analyze PATH OUT` writes to OUT instead.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
crate=$repo/src/pqsee-rs

usage() {
    sed -n '2,20s/^# \{0,1\}//p' "$0" >&2
    exit 2
}

build() {
    bin=$("$repo/scripts/build-pqsee.sh")
    "$bin" --version
}

# The default options, minus any the caller passes: pqsee rejects a repeated
# option, and --packets replaces the time limit.
# Usage: with_defaults "FLAG ..." SECONDS [CALLER ARGS...]
with_defaults() {
    local wanted=$1 seconds=$2 given flag
    shift 2
    given=" $* "
    options=()
    for flag in $wanted; do
        case "$given" in
            *" $flag "*) ;;
            *) options+=("$flag") ;;
        esac
    done
    case "$given" in
        *" --duration"* | *" --packets"* | *" --speed"*) ;;
        *) [[ $seconds == - ]] || options+=(--duration "$seconds") ;;
    esac
}

main() {
    local mode=${1-sample} out
    [[ $# -gt 0 ]] && shift
    out=$repo/local-$mode-$(date +%Y%m%d-%H%M%S)-results
    case "$mode" in
        sample)
            build
            with_defaults "--summary" - ${1+"$@"}
            "$bin" analyze "$repo/data/sample" "$out" ${options[@]+"${options[@]}"} ${1+"$@"}
            ;;
        analyze)
            [[ $# -gt 0 ]] || usage
            local input=$1
            shift
            if [[ $# -gt 0 && $1 != -* ]]; then
                out=$1
                shift
            fi
            build
            with_defaults "--summary" - ${1+"$@"}
            "$bin" analyze "$input" "$out" ${options[@]+"${options[@]}"} ${1+"$@"}
            ;;
        replay)
            local pcap=$repo/data/pqc-pcaps/real/real-handshakes.pcap
            if [[ $# -gt 0 && $1 != -* ]]; then
                pcap=$1
                shift
            fi
            build
            with_defaults "--live --tui --extended" - ${1+"$@"}
            "$bin" analyze "$pcap" "$out" ${options[@]+"${options[@]}"} ${1+"$@"}
            ;;
        live)
            build
            with_defaults "--live --tui --extended --system-info" 300 ${1+"$@"}
            case " $* " in
                *" -i"* | *" --interface"*) ;;
                *) options+=(-i auto) ;;
            esac
            if [[ $(id -u) -eq 0 ]]; then
                "$bin" analyze "$out" ${options[@]+"${options[@]}"} ${1+"$@"}
            else
                sudo "$bin" analyze "$out" ${options[@]+"${options[@]}"} ${1+"$@"}
            fi
            ;;
        test)
            for manifest in "$crate/Cargo.toml" "$repo/src/pqsee-tools/Cargo.toml"; do
                cargo test --locked --manifest-path "$manifest" ${1+"$@"}
                cargo clippy --locked --quiet --all-targets --manifest-path "$manifest"
            done
            ;;
        verify)
            local verus=${1:-${VERUS:-$HOME/.local/verus/verus-arm64-macos/verus}}
            if [[ ! -x $verus ]]; then
                echo "No Verus at $verus. Download the release named in src/pqsee-rs/VERUS.md," >&2
                echo "then run: scripts/run-local.sh verify /path/to/verus" >&2
                exit 1
            fi
            "$crate/verify-verus.sh" "$verus"
            ;;
        -h | --help | help) usage ;;
        *) usage ;;
    esac
}

main "$@"
