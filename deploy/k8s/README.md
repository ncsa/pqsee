# PQSee Kubernetes Node Agent (Prototype)

A node agent that runs beside your Kubernetes workloads in its own namespace
(`pqsee-system`) without changing application pods. On each node it captures on
the node's interface for a few minutes every hour. Nothing stays on the node
between captures. There are two versions, with the same image:

| Version | Manifest | Runs | Results |
|---|---|---|---|
| Community report | `daemonset.yaml` | `pqsee contribute` | sent to the PQSee intake service over outbound HTTPS (`443`), after looking up the approximate location through IPinfo |
| No report | `daemonset-local.yaml` | `pqsee live` | printed to the pod log; nothing is sent |

## Files
- `Dockerfile`: Debian slim with the static `pqsee` release binary (`amd64` / `arm64`), checked against the release's `SHA256SUMS`, and `agent.sh`.
- `agent.sh`: the loop that runs `pqsee contribute` or `pqsee live`, deletes the results, and sleeps.
- `daemonset.yaml` and `daemonset-local.yaml`: the two versions, each with the `pqsee-system` Namespace, a `ConfigMap`, and the `DaemonSet` (capabilities `NET_RAW` and `NET_ADMIN` only, read-only root filesystem, no Kubernetes API token).

## 1. Get the image

Each published PQSee release triggers `.github/workflows/node-agent-image.yml`,
which pushes `ghcr.io/ncsa/pqsee-node-agent:<version>` and `:latest` for
`amd64` and `arm64`. Before the draft release, `.github/workflows/release.yml`
builds the image with the new Linux binary and runs it the way the DaemonSet
does. `bump-version` keeps the image tag in both manifests and the release in
the `Dockerfile` at the current version.

To build it yourself:
```sh
cd deploy/k8s
docker buildx build --platform linux/amd64,linux/arm64 \
  -t ghcr.io/ncsa/pqsee-node-agent:1.0.0 \
  --push .
```

To test a Linux `pqsee` you built, copy it to `deploy/k8s/pqsee`. Build a local
image and run one cycle without sending anything:
```sh
docker build --build-arg PQSEE_SOURCE=local -t pqsee-node-agent:dev .
docker run --rm --network host --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN \
  --read-only --tmpfs /tmp -v /etc/os-release:/etc/os-release:ro \
  -e RUN_ONCE=true -e DRY_RUN=true -e DURATION_SECONDS=30 pqsee-node-agent:dev
```

## 2. Deploy (EKS, GKE, AKS, k3s, kind)

Run these commands in `deploy/k8s`. Apply one of the two versions.

**Community report**

```sh
kubectl apply -f daemonset.yaml
```

**No report**

```sh
kubectl apply -f daemonset-local.yaml
```

Then watch the agents. Without a report, this log is where the results are.

```sh
kubectl -n pqsee-system get pods -o wide
kubectl -n pqsee-system logs -l app.kubernetes.io/name=pqsee-node-agent -f --max-log-requests 100 --tail=-1
```

To change versions, apply the other file; it replaces the first and restarts the
agents. A capture that is running then ends early, and the community version
still sends its report.

## 3. Configuration (`ConfigMap/pqsee-agent-config`)
| Key | Default | Purpose |
|---|---|---|
| `INTERFACE` | `auto` | Interface name, or `auto` for the interface of the default route |
| `DURATION_SECONDS` | `300` | Capture length per cycle |
| `INTERVAL_SECONDS` | `3600` | Sleep between captures |
| `CLUSTER_LABEL` | `k8s-prototype` | The `--note` in the metadata (community report only); empty for no note |
| `COMMUNITY_NOTE` | (unset) | A note to use instead of `CLUSTER_LABEL` |
| `CIDR` | (empty) | Parse only these networks, comma separated (`--cidr`) |
| `MAX_CONNECTIONS` | `50000` | Connections tracked at once, TCP and QUIC each (`--max-connections`); raise the memory limit with it |
| `START_DELAY_SECONDS` | `600` | Each node waits a random time up to this before its first capture, so that a cluster does not upload all at once; `0`, the default without a report, starts right away |
| `DRY_RUN` | `false` | Run `pqsee live` instead, which sends nothing. `daemonset-local.yaml` sets it to `true` in the pod, which overrides the `ConfigMap` |
| `RUN_ONCE` | `false` | Exit after one cycle, with the exit status of `pqsee` |

`MAX_CONNECTIONS` and `START_DELAY_SECONDS` need agent image 0.3.13 or
later; the 0.3.12 image ignores them.

The agent reads the configuration when it starts. After a change, restart it:
```sh
kubectl -n pqsee-system rollout restart daemonset/pqsee-node-agent
```

## 4. Remove
This removes either version, with its namespace.

```sh
kubectl delete -f daemonset.yaml
```

## Notes
- Application pods are untouched. The agent runs in `pqsee-system` with `automountServiceAccountToken: false` and no inbound ports.
- The community report holds algorithm counts, the approximate location and network from IPinfo, and the node's OS, kernel and CPU; it never holds addresses, host names or packets. See [what the CSV contains](../../community-pqc-adoption/README.md#what-the-csv-contains). The DaemonSet mounts the node's `/etc/os-release` so the report names the node's OS rather than the image's Debian.
- The note goes into the metadata as written. Node names such as `ip-10-0-1-23.ec2.internal` carry internal addresses, so keep them out of `CLUSTER_LABEL` and `COMMUNITY_NOTE`.
- When a pod stops, pqsee ends the capture and still sends the report of the traffic so far, as `pqsee contribute` does after Ctrl-C, or prints the results in the version without a report. The grace period is 120 seconds with a report, enough for three upload attempts, and 60 seconds without.
- If all upload attempts fail, or the capture held nothing to report, pqsee exits with status 3 and the agent logs `the report was not sent`. The report and its metadata are in the pod log above that line; the agent does not send them again. (Agent image 0.3.13 or later.)
- The memory limit is 768Mi because pqsee may hold up to 256 MiB of out-of-order TCP data, and 50,000 TCP and 50,000 QUIC connections of up to about 130 MiB each. On a busy node the 250m CPU limit throttles pqsee and the kernel drops packets; raise it there. See [docs/LIMITS.md](../../docs/LIMITS.md).
- **Load balancers:** when TLS ends at an Ingress, ALB or cloud load balancer, the nodes see only the traffic behind it. Run the agent on nodes whose outbound traffic you want to measure.

## Single-node K3s test

A client pod in `pqsee-traffic` makes four TLS 1.3 connections to
`www.cloudflare.com`, alternating between X25519 and X25519MLKEM768.
The agent in `pqsee-system` captures traffic on the node's default
interface. Its `/32` filter selects the Cloudflare address and excludes
a fifth request to `github.com`. PQSee should count **2 hybrid exchanges
out of 4**. With `DRY_RUN=true`, the agent runs `pqsee live` and uploads
no report.

The first capture runs for 25 seconds. The script checks that the agent
removed its temporary files, then deletes the agent pod during the second
capture. A full pass requires both summaries to show `2/4`, the original
container to exit with code 0, and a replacement pod to become ready.
The script removes both test namespaces and saves the logs in a new
`run-*` directory beside `test.sh`.

### Run the test

Use a dedicated Ubuntu VM with K3s, Bash, Python 3, outbound DNS and HTTPS,
and passwordless `sudo` for `k3s`, `kubectl` and `timeout`. The script checks
that the hostname and sole node name are both `pqsee-k3s` and that neither
test namespace exists.

Save the script below as `test.sh` in the root of a PQSee v0.3.13 checkout
on the VM. It checks the SHA-256 digest of [`deploy/k8s/daemonset.yaml`](https://github.com/ncsa/pqsee/blob/v0.3.13/deploy/k8s/daemonset.yaml)
and applies a temporary copy with the test settings.

```sh
chmod +x test.sh
./test.sh
```

<details>
<summary><strong>Full script (test.sh)</strong></summary>

```bash
#!/usr/bin/env bash
# Run inside the dedicated single-node pqsee-k3s guest.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
kube() { sudo -n kubectl "$@"; }
agent() { kube -n pqsee-system "$@"; }
test "$(hostname -s)" = pqsee-k3s
test "$(kube get nodes -o name)" = node/pqsee-k3s
test -z "$(kube get namespace pqsee-system pqsee-traffic --ignore-not-found -o name)"
echo 'd2f185fba1e8531b8f114d2ec092e5f9c483799d1dbfd923add2adf86064465d  deploy/k8s/daemonset.yaml' | sha256sum -c -
run=$(mktemp -d "$PWD/run-$(date -u +%Y%m%dT%H%M%SZ)-XXXX")
echo "Logs in $run"
exec > >(tee "$run/test.log") 2>&1
date -u
sudo -n k3s --version
kube get nodes -o wide
kube get pods -A
dest=$(getent ahostsv4 www.cloudflare.com | awk 'NR==1 {print $1}')
python3 -c 'import ipaddress, sys; assert ipaddress.IPv4Address(sys.argv[1]).is_global' "$dest"
echo "Filter for www.cloudflare.com at $dest/32"
sed -e "s|^  CIDR: \"\"$|  CIDR: \"$dest/32\"|" \
    -e 's/^  DRY_RUN: "false"$/  DRY_RUN: "true"/' \
    -e 's/^  DURATION_SECONDS: "300"$/  DURATION_SECONDS: "25"/' \
    -e 's/^  INTERVAL_SECONDS: "3600"$/  INTERVAL_SECONDS: "8"/' \
    -e 's/^  START_DELAY_SECONDS: "600"$/  START_DELAY_SECONDS: "0"/' \
    deploy/k8s/daemonset.yaml > "$run/dry-run.yaml"
grep -Fx '  DRY_RUN: "true"' "$run/dry-run.yaml"
cleanup() {
  if [[ -n "$logpid" ]]; then kill "$logpid" 2>/dev/null || true; fi
  if [[ -n "$watchpid" ]]; then kill "$watchpid" 2>/dev/null || true; fi
  if [[ "$created_agent" = yes ]]; then kube delete namespace pqsee-system --timeout=120s || true; fi
  if [[ "$created_client" = yes ]]; then kube delete namespace pqsee-traffic --timeout=120s || true; fi
}
logpid= watchpid= created_agent=no created_client=no
trap cleanup EXIT
kube create namespace pqsee-traffic
created_client=yes
kube -n pqsee-traffic create -f - <<'POD'
apiVersion: v1
kind: Pod
metadata:
  name: https-client
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  activeDeadlineSeconds: 300
  terminationGracePeriodSeconds: 1
  containers:
    - name: client
      image: docker.io/curlimages/curl:8.18.0
      command: ["/bin/sleep", "300"]
      securityContext:
        runAsNonRoot: true
        runAsUser: 65534
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
POD
kube -n pqsee-traffic wait pod/https-client --for=condition=Ready --timeout=90s
kube -n pqsee-traffic get pod -o wide
traffic() {
  kube -n pqsee-traffic exec https-client -- sh -ec '
    for group in X25519 X25519MLKEM768 X25519 X25519MLKEM768; do
      if ! result=$(curl -4 -fsSv --tlsv1.3 --curves "$group" --connect-timeout 3 --max-time 5 \
              --resolve "www.cloudflare.com:443:$1" \
              -o /dev/null -w "HTTP %{http_code} from %{local_ip} to %{remote_ip}\n" \
              https://www.cloudflare.com/robots.txt 2>&1); then
        printf "%s\n" "$result" | grep "^curl:" || true
        exit 1
      fi
      printf "%s\n" "$result" | grep "SSL connection using" | grep -iF " / $group / "
      printf "%s\n" "$result" | grep "^HTTP 200 "
    done
    curl -fsS --connect-timeout 3 --max-time 5 -o /dev/null \
      -w "Outside filter, github.com HTTP %{http_code}\n" https://github.com/robots.txt' sh "$dest"
}
kube create namespace pqsee-system --save-config
created_agent=yes
kube apply -f "$run/dry-run.yaml"
agent rollout status daemonset/pqsee-node-agent --timeout=120s
agent get ds,pods -o wide
pod=$(agent get pods -l app.kubernetes.io/name=pqsee-node-agent -o jsonpath='{.items[0].metadata.name}')
agent wait --for=condition=Ready "pod/$pod" --timeout=60s
agent get pod "$pod" -o jsonpath='{.status.containerStatuses[0].imageID}{"\n"}'
agent logs -f "$pod" > "$run/agent.log" 2>&1 &
logpid=$!
agent exec "$pod" -- sh -ec '
  test "$DRY_RUN" = true
  test ! -e /var/run/secrets/kubernetes.io/serviceaccount/token
  grep -E "^(CapEff|NoNewPrivs):" /proc/1/status
  grep -Eq "^CapEff:[[:space:]]+0+3000$" /proc/1/status
  grep -Eq "^NoNewPrivs:[[:space:]]+1$" /proc/1/status
  grep -q " / [^ ]* ro," /proc/mounts
  grep "^PRETTY_NAME=" /etc/os-release
  pqsee --version'
sleep 2
traffic
for attempt in {1..50}; do
  if grep -q 'sleeping 8s' "$run/agent.log"; then break; fi
  sleep 1
done
grep -q 'sleeping 8s' "$run/agent.log" || { cat "$run/agent.log"; exit 1; }
agent exec "$pod" -- sh -ec 'test -z "$(find /tmp -name "pqsee-run.*" -print -quit)"'
echo "First cycle cleaned its temporary files"
for attempt in {1..20}; do
  if [[ $(grep -c '^\[pqsee-agent\] pqsee live ' "$run/agent.log") -eq 2 ]]; then break; fi
  sleep 1
done
test "$(grep -c '^\[pqsee-agent\] pqsee live ' "$run/agent.log")" -eq 2
sudo -n timeout 14s kubectl -n pqsee-system get pod "$pod" --watch -o 'jsonpath={.status.phase}{" "}{.status.containerStatuses[0].state.terminated.exitCode}{"\n"}' > "$run/exit.log" &
watchpid=$!
sleep 2
traffic
start=$SECONDS
agent delete pod "$pod" --wait=false
agent wait --for=delete "pod/$pod" --timeout=65s
echo "Pod deletion took $((SECONDS - start)) seconds"
wait "$logpid" || true
logpid=
wait "$watchpid" || true
watchpid=
cat "$run/exit.log"
grep -E '^PQSee live session summary|^\| TLS key exchange|^\[pqsee-agent\]|^System |^Network ' "$run/agent.log"
grep -q '^Succeeded 0$' "$run/exit.log"
test "$(grep -c 'outside --cidr and skipped, 4 connections' "$run/agent.log")" -eq 2
test "$(grep -Ec '^\| TLS key exchange +\| +2/4 +\| +50(\.0)?% +\| .+X25519MLKEM768 2' "$run/agent.log")" -eq 2
grep -q 'received shutdown signal' "$run/agent.log"
grep -q '^\[pqsee-agent\] exited' "$run/agent.log"
test "$(grep -c '^PQSee live session summary:' "$run/agent.log")" -eq 2
grep -q '^System .*Ubuntu' "$run/agent.log"
if grep -E 'pqsee exited with status|mode=contribute|Sent the report' "$run/agent.log"; then exit 1; fi
agent rollout status daemonset/pqsee-node-agent --timeout=90s
agent get ds,pods -o wide
newpod=$(agent get pods -l app.kubernetes.io/name=pqsee-node-agent -o jsonpath='{.items[0].metadata.name}')
test "$newpod" != "$pod"
agent wait --for=condition=Ready "pod/$newpod" --timeout=60s
agent logs "$newpod" | grep 'mode=live'
trap - EXIT
cleanup
test -z "$(kube get namespace pqsee-system pqsee-traffic --ignore-not-found -o name)"
echo 'PASS — 2 of 4 hybrid TLS exchanges in both cycles, CIDR filter, cleanup, graceful shutdown with exit 0, pod replacement and namespace removal'
date -u

```

</details>

### First capture on K3s v1.37.4+k3s1

The client pod used `10.42.0.13`. The agent shared the node address
`192.168.122.95` and observed the client's outbound connections on `enp1s0`.
These lines from `agent.log` show the result for the first capture. We
recorded this run with the 0.3.12 image.

```text
PQSee live session summary: enp1s0, 00:00:25, 206 packets, 88.9 kB, 4 TCP and 0 QUIC connections
| TLS key exchange |     2/4 | 50.0% | [pqc] X25519MLKEM768 2  |
```

<details>
<summary><strong>Terminal trace through the first capture, 21 December 2026</strong></summary>

```console
phuong@pqsee-k3s:~/pqsee-test$ ./test.sh
deploy/k8s/daemonset.yaml: OK
Logs in /home/phuong/pqsee-test/run-20261221T063224Z-MrdO
Mon Dec 21 06:32:24 AM UTC 2026
k3s version v1.37.4+k3s1 (75430119)
go version go1.26.12
NAME        STATUS   ROLES           AGE   VERSION        INTERNAL-IP      EXTERNAL-IP   OS-IMAGE             KERNEL-VERSION              CONTAINER-RUNTIME
pqsee-k3s   Ready    control-plane   30m   v1.37.4+k3s1   192.168.122.95   <none>        Ubuntu 24.04.5 LTS   6.8.0-155-generic (amd64)   containerd://2.3.8-k3s1
NAMESPACE     NAME                                     READY   STATUS      RESTARTS      AGE
kube-system   coredns-b665f9f77-n9jn6                  1/1     Running     1 (29m ago)   30m
kube-system   helm-install-gateway-api-crd-hdrhc       0/1     Completed   0             30m
kube-system   local-path-provisioner-6bdf7ff66-pm2fj   1/1     Running     1 (29m ago)   30m
kube-system   metrics-server-7ff696777f-r8bcb          1/1     Running     1 (29m ago)   30m
Filter for www.cloudflare.com at 104.16.124.96/32
  DRY_RUN: "true"
namespace/pqsee-traffic created
pod/https-client created
pod/https-client condition met
NAME           READY   STATUS    RESTARTS   AGE   IP           NODE        NOMINATED NODE   READINESS GATES
https-client   1/1     Running   0          1s    10.42.0.13   pqsee-k3s   <none>           <none>
namespace/pqsee-system created
namespace/pqsee-system configured
configmap/pqsee-agent-config created
daemonset.apps/pqsee-node-agent created
Waiting for daemon set "pqsee-node-agent" rollout to finish: 0 of 1 updated pods are available...
daemon set "pqsee-node-agent" successfully rolled out
NAME                              DESIRED   CURRENT   READY   UP-TO-DATE   AVAILABLE   NODE SELECTOR   AGE   CONTAINERS    IMAGES                                 SELECTOR
daemonset.apps/pqsee-node-agent   1         1         1       1            1           <none>          1s    pqsee-agent   ghcr.io/ncsa/pqsee-node-agent:0.3.12   app.kubernetes.io/name=pqsee-node-agent

NAME                         READY   STATUS    RESTARTS   AGE   IP               NODE        NOMINATED NODE   READINESS GATES
pod/pqsee-node-agent-vcdf4   1/1     Running   0          1s    192.168.122.95   pqsee-k3s   <none>           <none>
pod/pqsee-node-agent-vcdf4 condition met
ghcr.io/ncsa/pqsee-node-agent@sha256:f406f58a7d5bace9829e504da2e4599990f43498ee2cea22701ecfdd7b57ca8a
CapEff: 0000000000003000
NoNewPrivs:     1
PRETTY_NAME="Ubuntu 24.04.5 LTS"
pqsee 0.3.12
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / x25519 / id-ecPublicKey
HTTP 200 from 10.42.0.13 to 104.16.124.96
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / id-ecPublicKey
HTTP 200 from 10.42.0.13 to 104.16.124.96
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / x25519 / id-ecPublicKey
HTTP 200 from 10.42.0.13 to 104.16.124.96
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / id-ecPublicKey
HTTP 200 from 10.42.0.13 to 104.16.124.96
Outside filter, github.com HTTP 200
First cycle cleaned its temporary files
```

</details>
