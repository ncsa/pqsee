#!/bin/sh
# 1:1 matching test: PQSee capture mode vs Zeek 9, per capture file.
#
# Usage:
#   run.sh smoke            # representative subset (fast)
#   run.sh full             # every capture under data/pqc-pcaps (slow)
#   run.sh <pcap> [<pcap>...]
#   run.sh --profile extended <tier|pcap...>
#
# Environment:
#   PQSEE_BIN   existing pqsee binary (defaults to Cargo's release build)
#   TOOLS_BIN   existing pqsee-tools binary, the comparator (defaults to
#               Cargo's release build of src/pqsee-tools)
#   ZEEK_BIN    zeek binary (default: zeek from PATH)
#   WORKDIR     scratch root (default: mktemp -d, removed on success
#               only when KEEP_WORKDIR is unset; reports always kept
#               under zeek-match/results/<profile>-<tier>-<timestamp>/)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
CORPUS="$ROOT/data/pqc-pcaps"
PROFILE=default
TIER=smoke
FILES=""

while [ $# -gt 0 ]; do
    case "$1" in
        --profile) PROFILE=$2; shift 2 ;;
        smoke|full) TIER=$1; shift ;;
        /*) FILES="$FILES $1"; shift ;;
        *) FILES="$FILES $PWD/$1"; shift ;;
    esac
done

ZEEK_BIN=${ZEEK_BIN:-zeek}
command -v "$ZEEK_BIN" >/dev/null || { echo "zeek not found (ZEEK_BIN=$ZEEK_BIN)" >&2; exit 2; }
ZEEK_VERSION=$("$ZEEK_BIN" --version 2>&1 | head -1)
case "$ZEEK_VERSION" in
    *"version 9."*) ;;
    *) echo "warning: reference must be Zeek 9.x, got: $ZEEK_VERSION" >&2 ;;
esac

if [ -z "${PQSEE_BIN:-}" ]; then
    PQSEE_BIN=$("$ROOT/scripts/build-pqsee.sh")
fi
if [ -z "${TOOLS_BIN:-}" ]; then
    TOOLS_BIN=$("$ROOT/scripts/build-pqsee.sh" pqsee-tools)
fi

if [ -z "$FILES" ]; then
    if [ "$TIER" = smoke ]; then
        FILES=$(cat "$HERE/smoke.txt" | tr '\n' ' ')
    else
        FILES=$( (cd "$CORPUS" && find . -name '*.pcap' -o -name '*.pcapng' | sed 's|^\./||' | sort) )
    fi
    PREFIX="$CORPUS/"
else
    PREFIX=""
    TIER=custom
fi

STAMP=$(date +%Y%m%dT%H%M%S)
RESULTS="$HERE/results/${PROFILE}-${TIER}-${STAMP}"
mkdir -p "$RESULTS"
{
    echo "zeek: $ZEEK_VERSION"
    echo "openssl-cli: $(openssl version 2>/dev/null || echo none)"
    echo "pqsee: $("$PQSEE_BIN" --version 2>&1 | head -1)"
    echo "pqsee-tools: $(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/src/pqsee-tools/Cargo.toml" | head -1), commit $(git -C "$ROOT" describe --always --dirty 2>/dev/null || echo unknown)"
    echo "profile: $PROFILE tier: $TIER"
} > "$RESULTS/versions.txt"

EXTENDED=""
ZEEK_EXTRA=""
if [ "$PROFILE" = extended ]; then
    EXTENDED="--extended"
    # Zeek's ssl-log-ext policy script populates the same legacy fields
    # pqsee --extended fills; without it the extended profile would diff
    # on ~20 fields Zeek leaves unset by default.
    ZEEK_EXTRA_SCRIPT=${ZEEK_SSL_LOG_EXT:-}
    if [ -z "$ZEEK_EXTRA_SCRIPT" ]; then
        for cand in /opt/homebrew/Cellar/zeek/*/share/zeek/policy/protocols/ssl/ssl-log-ext.zeek \
                    /usr/local/zeek/share/zeek/policy/protocols/ssl/ssl-log-ext.zeek \
                    /opt/zeek/share/zeek/policy/protocols/ssl/ssl-log-ext.zeek; do
            [ -f "$cand" ] && ZEEK_EXTRA_SCRIPT=$cand && break
        done
    fi
    if [ -z "$ZEEK_EXTRA_SCRIPT" ] || [ ! -f "$ZEEK_EXTRA_SCRIPT" ]; then
        echo "extended profile needs Zeek's ssl-log-ext.zeek (set ZEEK_SSL_LOG_EXT)" >&2
        exit 2
    fi
    ZEEK_EXTRA="$ZEEK_EXTRA_SCRIPT"
fi

fail=0
passed=0
total=0
for rel in $FILES; do
    f="$PREFIX$rel"
    [ -f "$f" ] || { echo "MISSING $rel" >&2; fail=1; continue; }
    total=$((total + 1))
    work=$(mktemp -d)
    mkdir -p "$work/zeek" "$work/pqsee"
    # Parser exit codes are not the verdict (both may warn on odd
    # captures); the comparator judges the logs they produced.
    zeek_ok=1
    pqsee_ok=1
    (cd "$work/zeek" && timeout 600 "$ZEEK_BIN" -C -r "$f" LogAscii::use_json=T $ZEEK_EXTRA >/dev/null 2>&1) \
        || { zeek_ok=0; echo "warning: zeek exited nonzero for $rel" >&2; }
    timeout 600 "$PQSEE_BIN" capture --zeek 9 $EXTENDED -o "$work/pqsee" "$f" >/dev/null 2>&1 \
        || { pqsee_ok=0; echo "warning: pqsee exited nonzero for $rel" >&2; }
    # Two parsers that both failed write equal, empty logs.
    if [ "$zeek_ok$pqsee_ok" = 00 ]; then
        echo "FAIL $rel (neither parser read it)"
        fail=1
        rm -rf "$work"
        continue
    fi
    name=$(echo "$rel" | tr '/' '_')
    if "$TOOLS_BIN" zeek-compare --zeek-dir "$work/zeek" --pqsee-dir "$work/pqsee" \
            --register "$HERE/known-differences.json" --profile "$PROFILE" \
            --report "$RESULTS/$name.json" > "$work/out.txt" 2>&1; then
        echo "PASS $rel"
        passed=$((passed + 1))
    else
        echo "FAIL $rel (see $RESULTS/$name.json)"
        cat "$work/out.txt"
        fail=1
    fi
    if [ -z "${KEEP_WORKDIR:-}" ]; then rm -rf "$work"; else echo "  workdir: $work"; fi
done

echo "---"
echo "$PROFILE/$TIER: $passed/$total captures passed; reports in $RESULTS"

# Tier-level register hygiene: every profile-applicable entry must have
# suppressed at least one diff somewhere in this tier, else it is stale.
STALE=$("$TOOLS_BIN" zeek-stale "$RESULTS" "$HERE/known-differences.json" "$PROFILE" "$TIER")
if [ -n "$STALE" ] && [ "$TIER" = custom ]; then
    # A few files need not show every known difference.
    echo "note: register entries these files do not use: $STALE"
elif [ -n "$STALE" ]; then
    echo "FAIL: stale register entries (used nowhere in tier): $STALE" >&2
    fail=1
fi
exit $fail
