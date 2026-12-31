#!/usr/bin/env bash
# PQSee node agent: every INTERVAL_SECONDS, run `pqsee contribute` for
# DURATION_SECONDS. pqsee captures, writes the community report and its
# metadata, and sends both to the PQSee intake service itself. With
# DRY_RUN=true (daemonset-local.yaml) the agent runs `pqsee live` instead, which sends nothing.
set -uo pipefail

# Configuration from the environment (the ConfigMap in daemonset.yaml).
INTERFACE="${INTERFACE:-auto}"
DURATION_SECONDS="${DURATION_SECONDS:-300}"
INTERVAL_SECONDS="${INTERVAL_SECONDS:-3600}"
# An empty label means no note.
CLUSTER_LABEL="${CLUSTER_LABEL-k8s}"
NOTE="${COMMUNITY_NOTE:-${CLUSTER_LABEL}}"
CIDR="${CIDR:-}"
# Connections tracked at once, TCP and QUIC each; bounds memory (see daemonset.yaml).
MAX_CONNECTIONS="${MAX_CONNECTIONS:-50000}"
# The first capture waits a random time up to this, so that the nodes of a
# cluster do not all capture and upload in the same moment.
START_DELAY_SECONDS="${START_DELAY_SECONDS:-0}"
DRY_RUN="${DRY_RUN-false}"
RUN_ONCE="${RUN_ONCE-false}"

# Print true or false for the value $2 of the setting $1. An unknown or empty value
# is an error: read as false, a misspelled or blank DRY_RUN would send reports.
switch() {
  case "$2" in
    true | True | TRUE | 1) echo true ;;
    false | False | FALSE | 0) echo false ;;
    *)
      echo "[pqsee-agent] $1 must be true or false, not '$2'" >&2
      return 1
      ;;
  esac
}
DRY_RUN="$(switch DRY_RUN "${DRY_RUN}")" || exit 2
RUN_ONCE="$(switch RUN_ONCE "${RUN_ONCE}")" || exit 2

stopping=0
child=0
# The first SIGTERM goes on to pqsee, which ends the capture and still writes
# (and with contribute, sends) the report of the traffic so far.
stop() {
  stopping=1
  echo "[pqsee-agent] received shutdown signal"
  if [[ "${child}" -ne 0 ]]; then
    kill -TERM "${child}" 2>/dev/null || true
  fi
}
trap stop TERM INT

# Run "$@" in the background so that the trap runs during the wait, and wait
# until it has exited, even when a signal interrupts the wait.
run() {
  "$@" </dev/null &
  child=$!
  local status=0
  wait "${child}" || status=$?
  while kill -0 "${child}" 2>/dev/null; do
    status=0
    wait "${child}" || status=$?
  done
  child=0
  return "${status}"
}

if [[ "${DRY_RUN}" == "true" ]]; then
  command=(live)
else
  command=(contribute)
fi
mode="${command[0]}"
echo "[pqsee-agent] starting ($(pqsee --version), mode=${mode}, interface=${INTERFACE}, duration=${DURATION_SECONDS}s, interval=${INTERVAL_SECONDS}s, cidr=${CIDR:-all})"

# One capture. Returns the exit status of pqsee.
cycle() {
  local workdir
  workdir="$(mktemp -d /tmp/pqsee-run.XXXXXX)" || return 1
  local args=("${command[@]}" --plain -i "${INTERFACE}" --duration "${DURATION_SECONDS}" --max-connections "${MAX_CONNECTIONS}" --output "${workdir}/results")
  if [[ "${mode}" == "contribute" && -n "${NOTE}" ]]; then
    args+=(--note "${NOTE}")
  fi
  if [[ -n "${CIDR}" ]]; then
    args+=(--cidr "${CIDR}")
  fi
  echo "[pqsee-agent] pqsee ${args[*]}"
  local status=0
  run pqsee "${args[@]}" || status=$?
  # Status 3: pqsee captured, but every upload failed or there was nothing to report.
  if [[ "${status}" -eq 3 ]]; then
    echo "[pqsee-agent] the report was not sent; the log above says why and holds its CSVs, if any" >&2
  elif [[ "${status}" -ne 0 ]]; then
    echo "[pqsee-agent] pqsee exited with status ${status}" >&2
  fi
  # Nothing stays on the node between cycles.
  rm -rf "${workdir}"
  return "${status}"
}

# Sleep that the trap can end.
pause() {
  sleep "$1" &
  child=$!
  wait "${child}" || true
  kill "${child}" 2>/dev/null || true
  child=0
}

if [[ "${START_DELAY_SECONDS}" -gt 0 ]]; then
  delay=$(( (RANDOM * 32768 + RANDOM) % (START_DELAY_SECONDS + 1) ))
  echo "[pqsee-agent] waiting ${delay}s before the first capture"
  pause "${delay}"
fi

# The status of a one-shot run: that of pqsee, or 143 (SIGTERM) when it was stopped before the capture.
result=143
while [[ "${stopping}" -eq 0 ]]; do
  result=0
  cycle || result=$?
  if [[ "${RUN_ONCE}" == "true" || "${stopping}" -eq 1 ]]; then
    break
  fi
  echo "[pqsee-agent] sleeping ${INTERVAL_SECONDS}s until the next capture"
  pause "${INTERVAL_SECONDS}"
done

echo "[pqsee-agent] exited"
# The loop tries again after a failure, so only a one-shot run reports it.
if [[ "${RUN_ONCE}" == "true" ]]; then
  exit "${result}"
fi
