#!/usr/bin/env bash
# Build PQSee from this checkout and open the live dashboard on the default
# interface, while a few HTTPS, HTTP/3 and SSH requests run in the background
# so that the dashboard and its upgrade targets (press t) have traffic to show.
#
#   scripts/live.sh [--classic | --neon | --matrix] [--no-traffic] [PQSEE OPTIONS...]
#
# Examples
#   scripts/live.sh                      300 seconds on the default interface
#   scripts/live.sh --classic            the same in the classic theme (v cycles themes)
#   scripts/live.sh --matrix             green on black, with digital rain
#   scripts/live.sh --duration 120 -i en0
#   scripts/live.sh --no-traffic         only your own browsing
#
# Capture needs root, so pqsee runs with sudo. Under `sudo scripts/live.sh`,
# the build still runs as you and uses your Cargo configuration.
# PQSEE_SITES, PQSEE_QUIC_SITES and PQSEE_SSH_HOSTS replace the default
# targets (space-separated). Each run writes a new local-live-TIME-results
# folder in the repository root, which .gitignore covers.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)

sites=${PQSEE_SITES:-"https://www.cloudflare.com https://www.google.com https://github.com https://www.wikipedia.org https://www.apple.com https://www.amazon.com https://www.microsoft.com"}
quic_sites=${PQSEE_QUIC_SITES:-"https://www.cloudflare.com https://www.google.com https://www.youtube.com"}
ssh_hosts=${PQSEE_SSH_HOSTS:-"github.com gitlab.com"}

traffic=1
theme=${PQSEE_THEME-}
args=()
for arg in ${1+"$@"}; do
    case "$arg" in
        --no-traffic) traffic=0 ;;
        --classic) theme=classic ;;
        --neon) theme=neon ;;
        --matrix) theme=matrix ;;
        -h | --help) sed -n '2,19s/^# \{0,1\}//p' "$0"; exit 0 ;;
        *) args+=("$arg") ;;
    esac
done

# Defaults that the caller's options replace; pqsee rejects a repeated option.
given=" ${args[*]-} "
options=(--live --tui --extended --system-info)
case "$given" in *" -i"* | *" --interface"*) ;; *) options=(-i auto "${options[@]}") ;; esac
case "$given" in *" --duration"* | *" --packets"*) ;; *) options+=(--duration 300) ;; esac
for flag in --live --tui --extended --system-info; do
    case "$given" in *" $flag "*) options=("${options[@]/$flag}") ;; esac
done

# Build with the invoking user's home directory and Cargo configuration.
if [[ $(id -u) -eq 0 && -n ${SUDO_USER-} && $SUDO_USER != root ]]; then
    bin=$(sudo -H -u "$SUDO_USER" env "PATH=$PATH" "$repo/scripts/build-pqsee.sh")
else
    bin=$("$repo/scripts/build-pqsee.sh")
fi
"$bin" --version
out=$repo/local-live-$(date +%Y%m%d-%H%M%S)-results

# Ask for the sudo password before the dashboard takes over the terminal.
[[ $(id -u) -eq 0 ]] || sudo -v

generate() {
    sleep 3 # let the capture start
    while :; do
        for site in $sites; do
            curl -fsS -o /dev/null --max-time 5 "$site" || true
        done
        for site in $quic_sites; do
            curl -fsS -o /dev/null --max-time 5 --http3-only "$site" || true
        done
        for host in $ssh_hosts; do
            ssh-keyscan -T 5 "$host" || true
        done
        sleep 5
    done
}

pid=
if [[ $traffic -eq 1 ]]; then
    generate >/dev/null 2>&1 </dev/null &
    pid=$!
    trap 'kill "$pid" 2>/dev/null || true' EXIT
fi

run=(analyze "$out")
for option in "${options[@]}"; do
    [[ -n $option ]] && run+=("$option")
done
run+=(${args[@]+"${args[@]}"})
# sudo drops the environment, so pass the theme explicitly.
if [[ $(id -u) -eq 0 ]]; then
    PQSEE_THEME=$theme "$bin" "${run[@]}"
else
    sudo env "PQSEE_THEME=$theme" "$bin" "${run[@]}"
fi
