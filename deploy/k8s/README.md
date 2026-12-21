# PQSee Kubernetes Node Agent (Prototype)

A node agent that runs beside your Kubernetes workloads in its own namespace
(`pqsee-system`) without changing application pods. On each node it runs
`pqsee contribute` for a few minutes every hour. pqsee captures on the node's
interface, writes the community report and its metadata, and sends both to the
PQSee intake service over outbound HTTPS (`443`). Nothing stays on the node
between captures.

## Files
- `Dockerfile`: Debian slim with the static `pqsee` release binary (`amd64` / `arm64`), checked against the release's `SHA256SUMS`, and `agent.sh`.
- `agent.sh`: the loop that runs `pqsee contribute`, deletes the results, and sleeps.
- `daemonset.yaml`: the `pqsee-system` Namespace, a `ConfigMap`, and the `DaemonSet` (capabilities `NET_RAW` and `NET_ADMIN` only, read-only root filesystem, no Kubernetes API token).

## 1. Get the image

Each published PQSee release triggers `.github/workflows/node-agent-image.yml`,
which pushes `ghcr.io/ncsa/pqsee-node-agent:<version>` and `:latest` for
`amd64` and `arm64`. Before the draft release, `.github/workflows/release.yml`
builds the image with the new Linux binary and runs it the way the DaemonSet
does. `bump-version` keeps the image tag in `daemonset.yaml` and the release in
the `Dockerfile` at the current version.

To build it yourself:
```sh
cd deploy/k8s
docker buildx build --platform linux/amd64,linux/arm64 \
  -t ghcr.io/ncsa/pqsee-node-agent:0.3.12 \
  --push .
```

To test a Linux `pqsee` you built, copy it to `deploy/k8s/pqsee` and add
`--build-arg PQSEE_SOURCE=local`. Run one cycle without sending anything:
```sh
docker run --rm --network host --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN \
  --read-only --tmpfs /tmp -v /etc/os-release:/etc/os-release:ro \
  -e RUN_ONCE=true -e DRY_RUN=true -e DURATION_SECONDS=30 pqsee-node-agent:dev
```

## 2. Deploy (EKS, GKE, AKS, k3s, kind)
```sh
kubectl apply -f daemonset.yaml
kubectl -n pqsee-system get pods -o wide
kubectl -n pqsee-system logs -l app.kubernetes.io/name=pqsee-node-agent -f
```

## 3. Configuration (`ConfigMap/pqsee-agent-config`)
| Key | Default | Purpose |
|---|---|---|
| `INTERFACE` | `auto` | Interface name, or `auto` for the interface of the default route |
| `DURATION_SECONDS` | `300` | Capture length per cycle |
| `INTERVAL_SECONDS` | `3600` | Sleep between captures |
| `CLUSTER_LABEL` | `k8s-prototype` | The `--note` in the metadata |
| `COMMUNITY_NOTE` | (unset) | A note to use instead of `CLUSTER_LABEL` |
| `CIDR` | (empty) | Parse only these networks, comma separated (`--cidr`) |
| `DRY_RUN` | `false` | Run `pqsee live` instead, which sends nothing |
| `RUN_ONCE` | `false` | Exit after one cycle |

## 4. Remove
```sh
kubectl delete -f daemonset.yaml
```

## Notes
- Application pods are untouched. The agent runs in `pqsee-system` with `automountServiceAccountToken: false` and no inbound ports.
- The report holds algorithm counts, the approximate location and network from IPinfo, and the node's OS, kernel and CPU; it never holds addresses, host names or packets. See [what the CSV contains](../../community-pqc-adoption/README.md#what-the-csv-contains). The DaemonSet mounts the node's `/etc/os-release` so the report names the node's OS rather than the image's Debian.
- The note goes into the metadata as written. Node names such as `ip-10-0-1-23.ec2.internal` carry internal addresses, so keep them out of `CLUSTER_LABEL` and `COMMUNITY_NOTE`.
- When a pod stops, pqsee ends the capture and still sends the report of the traffic so far, as `pqsee contribute` does after Ctrl-C. The grace period is 60 seconds.
- The memory limit is 512Mi because pqsee may hold up to 256 MiB of out-of-order TCP data. On a busy node the 250m CPU limit throttles pqsee and the kernel drops packets; raise it there. See [docs/LIMITS.md](../../docs/LIMITS.md).
- **Load balancers:** when TLS ends at an Ingress, ALB or cloud load balancer, the nodes see only the traffic behind it. Run the agent on nodes whose outbound traffic you want to measure.
