# PQSee on more platforms

This guide covers containers, firewalls, network switches, storage devices,
cloud networks, and less common processors. The [README](../README.md#distributions)
lists the packages for common systems, and [PQSee on routers](ROUTERS.md) covers
OpenWrt and Ubiquiti. Measure only networks that you own or have permission to
monitor.

| Platform | Use | Tested |
|---|---|---|
| [Docker, Podman, Synology, QNAP](#containers) | container image | capture files and live capture on x86-64 Linux; not on Synology or QNAP |
| [Apptainer](#apptainer-on-hpc-clusters) | the same image | capture files, without root, with Apptainer 1.6.0 |
| [Kubernetes and OpenShift](#helm-chart) | Helm chart | live capture on K3s 1.37; not on OpenShift |
| [MikroTik](#mikrotik) | the same image | live capture on a virtual RouterOS 7.25.3 (x86-64); not on MikroTik hardware |
| [OPNsense and pfSense](#opnsense-and-pfsense) | FreeBSD package | live capture on OPNsense 26.7; not on pfSense |
| [VyOS](#vyos) | Debian package | live capture on the VyOS rolling release of December 22, 2026 |
| [OpenBSD 8.0](#openbsd-and-netbsd) | program | live capture |
| [NetBSD 11](#openbsd-and-netbsd) | program | live capture on NetBSD 11.1 |
| [Raspberry Pi](#raspberry-pi) | Debian package or router program | not on a Raspberry Pi; both programs run on other ARM devices or emulators |
| [Windows on ARM](#windows-on-arm) | program | capture files on GitHub's Windows 11 ARM machine; not live capture |
| [Linux on RISC-V, IBM Power and IBM Z](#linux-on-risc-v-ibm-power-and-ibm-z) | programs | capture files in an emulator; not live capture |
| [SONiC, Arista EOS](#network-switches) | Linux program | not tested |
| [AWS, Google Cloud, Azure](#cloud-traffic-mirroring) | Linux program on a virtual machine | VXLAN and Geneve capture files; not in a cloud |

We ran the virtual machine tests on December 22, 2026.

## Containers

The image `ghcr.io/ncsa/pqsee` runs on x86-64, ARM64, ARMv7, RISC-V, IBM Power
and IBM Z. To analyze a capture file in the current folder:

```sh
docker run --rm -v "$PWD:/data" ghcr.io/ncsa/pqsee analyze capture.pcap results
```

To watch the network of the host:

```sh
docker run --rm -it --network host --cap-add NET_RAW --cap-add NET_ADMIN ghcr.io/ncsa/pqsee live
```

Live capture needs a Linux host. Docker Desktop on macOS and Windows runs
containers in a virtual machine, so the container sees only that machine's
traffic. The container's files disappear with it; to keep the reports, add
`-v "$PWD:/data"`.

On **Synology** and **QNAP** devices, run the same command as root over SSH.
The device sees its own traffic, and that of a mirror port if you connect one to
a spare network port.

## Apptainer on HPC clusters

Analyzing capture files and Zeek logs needs no root:

```sh
apptainer run docker://ghcr.io/ncsa/pqsee analyze capture.pcap results
```

Live capture needs root on the node. Ask the system administrators.

## Helm chart

```sh
helm install pqsee oci://ghcr.io/ncsa/charts/pqsee --namespace pqsee-system --create-namespace
kubectl -n pqsee-system logs -l app.kubernetes.io/name=pqsee-node-agent -f
```

Each node captures for five minutes every hour and prints the results to the pod
log. Nothing is sent. To send [community reports](../community-pqc-adoption/README.md),
add `--set communityReport=true`. On OpenShift, add `--set openshift.enabled=true`:
the chart then creates a security context constraint that lets its own service
account use the host network and the two capture capabilities. The
[values](../deploy/helm/pqsee/values.yaml) explain the other settings, and the
[node agent guide](../deploy/k8s/README.md) explains the agent. Install the chart
or the manifests of that guide, not both.

## MikroTik

A container on RouterOS sees only its own link, so the router streams a copy of
its traffic to the container. PQSee unpacks this stream, which RouterOS calls
TZSP. You need RouterOS 7 on ARM, ARM64 or x86, and the
[container package](https://manual.mikrotik.com/docs/containers/) with container
mode turned on.

```
/interface/veth/add name=pqsee address=172.17.0.2/24 gateway=172.17.0.1
/ip/address/add address=172.17.0.1/24 interface=pqsee
/container/config/set registry-url=https://ghcr.io
/container/add remote-image=ncsa/pqsee:latest interface=pqsee root-dir=pqsee logging=yes cmd="live --lite --plain --duration 300"
/tool/sniffer/set streaming-enabled=yes streaming-server=172.17.0.2:37008 filter-stream=yes filter-port=https
/container/start [find where interface=pqsee]
/tool/sniffer/start
```

After five minutes, `/tool/sniffer/stop` ends the stream and
`/log/print where topics~"container"` shows the results. Our test loaded the
image from a file instead of the registry.

- The filter keeps the load low and selects HTTPS. Without it, all traffic is
  copied.
- RouterOS cuts each copied packet at about 1,950 bytes. When the router merges
  packets before it copies them, PQSee can lose the server's answer and count
  only what the client offered. We saw this on the virtual router with large
  certificates.
- Any Linux machine can take the container's place: set `streaming-server` to its
  address and run `pqsee live` there.

## OPNsense and pfSense

Both are FreeBSD. Log in as root, open the shell (option 8), then:

```sh
pkg add https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-FreeBSD-x86_64.pkg
pqsee live --lite -i vtnet0
```

Replace `vtnet0` with your LAN interface; the console menu lists it. The package
needs FreeBSD 14 or later. A firmware update may remove it.

## VyOS

```sh
curl -fsSLO https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee_0.3.17_amd64.deb
sudo dpkg -i pqsee_0.3.17_amd64.deb
sudo pqsee live --lite -i eth0
```

An image update removes the package. To keep PQSee, copy the
[Linux program](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Linux-x86_64)
to `/config`.

## OpenBSD and NetBSD

The programs are for x86-64. Run these commands as root.

**OpenBSD 8.0**

```sh
ftp -o /usr/local/bin/pqsee https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-OpenBSD-8.0-x86_64
chmod 755 /usr/local/bin/pqsee
pqsee live
```

Each OpenBSD release changes the system libraries, so this program runs only on
OpenBSD 8.0.

**NetBSD 11**

```sh
ftp -o /usr/pkg/bin/pqsee https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-NetBSD-x86_64
chmod 755 /usr/pkg/bin/pqsee
pqsee live
```

Compare the output of `sha256` with [SHA256SUMS](https://github.com/ncsa/pqsee/releases/download/v0.3.17/SHA256SUMS).
`pqsee contribute` also needs `curl`: `pkg_add curl` on OpenBSD, `pkgin install curl`
on NetBSD.

## Raspberry Pi

With a 64-bit system, follow the [Ubuntu and Debian](../README.md#ubuntu-deb)
steps. With a 32-bit system on a Raspberry Pi 2 or later, use the router program:

```sh
curl -fsSLO https://github.com/ncsa/pqsee/releases/download/v0.3.17/install-router.sh
sudo sh install-router.sh /usr/local/bin
```

A Raspberry Pi sees only its own traffic unless you connect it to a
[mirror port](LIMITS.md#span-and-mirror-ports).

## Windows on ARM

The [Windows installer](../README.md#getting-started) picks the ARM64 program.
PQSee captures through Packet Monitor, as on other Windows machines, but we have
not tried live capture on an ARM device.

## Linux on RISC-V, IBM Power and IBM Z

`install.sh` picks the program for `riscv64`, `ppc64le` or `s390x`. The programs
are static, so they run on any distribution. The commands are the same as on
[other Linux machines](../README.md#getting-started).

## Network switches

Switches that run Linux, such as SONiC and Arista EOS, can run the static
[Linux program](https://github.com/ncsa/pqsee/releases/download/v0.3.17/pqsee-0.3.17-Linux-x86_64)
from their shell. PQSee then sees only packets that reach the switch's own
processor: management traffic, not the traffic that the switch chip forwards. To
measure that traffic, configure a [mirror port](LIMITS.md#span-and-mirror-ports)
and run PQSee on a server behind it.

## Cloud traffic mirroring

A virtual machine sees only its own traffic. To measure a whole cloud network,
let the provider mirror it to a Linux virtual machine that runs PQSee:

```sh
sudo pqsee live
```

| Cloud | Service | Setup for the PQSee machine |
|---|---|---|
| AWS | [Traffic Mirroring](https://docs.aws.amazon.com/vpc/latest/mirroring/what-is-traffic-mirroring.html) | Make its network interface the mirror target. Its security group must allow UDP port 4789 from the sources |
| Google Cloud | [Packet Mirroring](https://docs.cloud.google.com/vpc/docs/packet-mirroring) | Put it in an instance group behind an internal load balancer that is set up for packet mirroring |
| Azure | [Virtual network TAP](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-network-tap-overview), a public preview in some regions | Make its network interface the TAP destination |

PQSee unpacks VXLAN, which AWS uses, and Geneve, and reports how many packets
came through a tunnel. Mirror both directions; with one, PQSee cannot see which
algorithm the server chose. The providers charge for mirrored traffic.
