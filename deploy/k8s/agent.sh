#!/usr/bin/env bash
# PQSee node agent: every INTERVAL_SECONDS, run `pqsee contribute` for
# DURATION_SECONDS. pqsee captures, writes the community report and its
# metadata, and sends both to the PQSee intake service itself. With
# DRY_RUN=true the agent runs `pqsee live` instead, which sends nothing.
set -uo pipefail

# Configuration from the environment (the ConfigMap in daemonset.yaml).
INTERFACE="${INTERFACE:-auto}"
DURATION_SECONDS="${DURATION_SECONDS:-300}"
INTERVAL_SECONDS="${INTERVAL_SECONDS:-3600}"
CLUSTER_LABEL="${CLUSTER_LABEL:-k8s}"
NOTE="${COMMUNITY_NOTE:-${CLUSTER_LABEL}}"
CIDR="${CIDR:-}"
DRY_RUN="${DRY_RUN:-false}"
RUN_ONCE="${RUN_ONCE:-false}"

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

cycle() {
  local workdir
  workdir="$(mktemp -d /tmp/pqsee-run.XXXXXX)"
  local args=("${command[@]}" --plain -i "${INTERFACE}" --duration "${DURATION_SECONDS}" --output "${workdir}/results")
  if [[ "${mode}" == "contribute" && -n "${NOTE}" ]]; then
    args+=(--note "${NOTE}")
  fi
  if [[ -n "${CIDR}" ]]; then
    args+=(--cidr "${CIDR}")
  fi
  echo "[pqsee-agent] pqsee ${args[*]}"
  local status=0
  run pqsee "${args[@]}" || status=$?
  if [[ "${status}" -ne 0 ]]; then
    echo "[pqsee-agent] pqsee exited with status ${status}" >&2
  fi
  # Nothing stays on the node between cycles.
  rm -rf "${workdir}"
}

while [[ "${stopping}" -eq 0 ]]; do
  cycle
  if [[ "${RUN_ONCE}" == "true" || "${stopping}" -eq 1 ]]; then
    break
  fi
  echo "[pqsee-agent] sleeping ${INTERVAL_SECONDS}s until the next capture"
  sleep "${INTERVAL_SECONDS}" &
  child=$!
  wait "${child}" || true
  kill "${child}" 2>/dev/null || true
  child=0
done

echo "[pqsee-agent] exited"
