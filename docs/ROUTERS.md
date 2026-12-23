# PQSee on routers

A router sees the traffic of every device behind it. PQSee has small static
binaries for OpenWrt and Ubiquiti routers, about 4 MB each, that need no other
software. Measure only networks that you own or have permission to monitor.

| Router | Binary | Tested |
|---|---|---|
| OpenWrt on x86-64 | `Router-x86_64` | live capture on OpenWrt 25.12 in a virtual machine with 128 MB |
| OpenWrt on ARM64 | `Router-aarch64` | live capture on a Linksys MX4300 with OpenWrt 25.12.2, and on emulated OpenWrt |
| OpenWrt on ARMv7 with a floating point unit | `Router-armv7` | live capture on emulated OpenWrt |
| OpenWrt on 32-bit MIPS (24Kc, 74Kc, 1004Kc) | `Router-mips` (big-endian), `Router-mipsel` (little-endian) | live capture on emulated OpenWrt |
| UniFi gateways with UniFi OS (ARM64) | `Router-aarch64` | not on the device |
| EdgeRouter X | `Router-mipsel` | not on the device |
| EdgeRouter Lite, 4, 6P, 12 and Pro, and USG | `Router-mips` | not on the device; capture works on an emulated 64-bit MIPS Linux 4.9 |

On December 22, 2026, we ran PQSee 0.3.16 on a Linksys MX4300 (Qualcomm IPQ807x,
4 processor cores, 2 GB of memory). With `--lite`, it captured on `wan` and on
`br-lan` at the same time for 45 seconds and read TLS, QUIC and SSH handshakes.
Each capture took at most 5.5 MB of memory and under 1% of one processor core on
this quiet network. We copied the binary by hand, so this run did not test the
installer.

We have not run PQSee on Ubiquiti hardware. The installer runs the binary once
before it installs it, and stops if the router cannot run it. OpenWrt builds
for 64-bit MIPS cannot: their kernel does not run 32-bit programs.

## Install

Log in to the router with SSH as root. On a UniFi gateway, turn on SSH in the
console settings first. On an EdgeRouter, log in and run `sudo -i`.

**OpenWrt**

```sh
wget -O /tmp/install-router.sh https://github.com/ncsa/pqsee/releases/download/v0.3.18/install-router.sh && sh /tmp/install-router.sh
```

**UniFi gateway or EdgeRouter**

```sh
curl -fsSLo /tmp/install-router.sh https://github.com/ncsa/pqsee/releases/download/v0.3.18/install-router.sh && sh /tmp/install-router.sh
```

The script picks the binary for the processor, checks its SHA-256 checksum and
prints the command to run.

| Router | Folder | After a firmware update |
|---|---|---|
| UniFi gateway | `/data/pqsee` | stays |
| EdgeRouter, USG | `/config/pqsee` | stays |
| OpenWrt | `/usr/bin` | install it again |

To choose another folder, add it: `sh /tmp/install-router.sh /tmp`. On a router
with little flash, `/tmp` keeps the binary in memory until the next restart.

If the router cannot download the files, get the binary and `SHA256SUMS` from
the [release page](https://github.com/ncsa/pqsee/releases/tag/v0.3.18) on a
computer, compare the checksum, and copy the binary with
`scp -O FILE root@ROUTER:/tmp/pqsee`.

## Watch the traffic

Always use `--lite` on a router. It captures straight from the interface with a
1 MiB queue in place of the 128 MiB buffer, and tracks up to 5,000 TCP and 5,000
QUIC connections. PQSee then takes about 5 MB of memory on a quiet network.

```sh
pqsee live --lite -i br-lan
```

Use the full path that the installer printed, such as `/data/pqsee/pqsee`, if
the folder is not on the `PATH`. Press `q` to stop.

| Router | Interface toward your devices |
|---|---|
| OpenWrt | `br-lan` |
| UniFi gateway | `br0` for the default network, `br` and the VLAN number for others |
| EdgeRouter X | `switch0`, or the port in use |
| Other EdgeRouters, USG | the LAN port, such as `eth1` |

`ip link` lists the interfaces. Without `-i`, PQSee takes the interface of the
default route, which on a router is the one toward the internet. Capture on one
side only: the same connection passes both. Results go to the current folder, so
start PQSee in `/tmp` to spare the flash.

To write the reports without the dashboard, for example from a scheduled job:

```sh
pqsee analyze -i br-lan --lite --duration 300 /tmp/pqsee-results
```

## What a router can hide

- **Hardware offloading.** Many routers forward established connections in a
  switch chip or network processor. PQSee sees only packets that reach the
  processor, so it can miss handshakes. If the report shows far fewer
  connections than you expect, turn offloading off for the measurement and
  compare. It is under Network > Firewall on OpenWrt and `system offload` on
  EdgeOS. The router then forwards more slowly.
- **Traffic between local devices.** Devices on the same switch or access point
  talk to each other without passing the router's processor.
- **Load.** PQSee shares the processor with routing. Watch the drop count in the
  dashboard's top border; [PQSee limits](LIMITS.md#dropped-packets) explains it.

## Send a community report

`pqsee contribute --lite -i br-lan` measures for five minutes, then sends the
[community report](../community-pqc-adoption/README.md). The report covers every
device behind the router, so send it only with permission to share a summary of
that network. This command needs `curl`: `apk add curl` on OpenWrt 25.12 and
later, `opkg update && opkg install curl` before that.

## Remove

Delete the file `pqsee` in the folder the installer used.
