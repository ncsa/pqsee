# PQSee limits on busy links

This page covers what happens when PQSee watches a link carrying gigabits per
second: a 10 or 100 Gbit/s data center link, or a switch SPAN (mirror) port
carrying the traffic of many hosts. PQSee was built for the traffic of one
machine. At these rates the capture path matters more than the display. The
limits below are what the code does today. The one measurement, under
[Measured on loopback](#measured-on-loopback), is a loopback test on one
machine, not a benchmark of a network card.

## Display

The live view keeps its columns at data center rates.

| Field | Range |
|---|---|
| Rate | kbit/s to Tbit/s, one decimal: `100.0 Gbit/s`, `1.6 Tbit/s` |
| Bytes | B to EB, at most 8 characters: `12.3 TB`, `18.4 EB` |
| Frames | exact up to 99,999,999, then one decimal: `123.5M frames`, `12.3G frames` |
| Link speed | the negotiated speed, such as `of 100.0 Gbit/s link` |

A value just under a unit boundary rounds into the next unit, so the view
shows `1.0 MB`, never `1000.0 kB`. On macOS the link speed comes from the
64-bit interface data, so a 10 or 100 Gbit/s Mac adapter reports its full
speed. The older 32-bit field stops at about 4.29 Gbit/s.

## Capture

| System | How PQSee reads packets | Buffer |
|---|---|---|
| Linux | a TPACKET_V3 ring shared with the kernel | 128 MiB (32 blocks of 4 MiB) |
| macOS | BPF device | 1 MiB asked; `debug.bpf_maxbufsize` caps it, 512 KiB by default |
| FreeBSD | BPF device | 1 MiB asked; `net.bpf.maxbufsize` caps it, 512 KiB by default |
| OpenBSD and NetBSD | BPF device | 1 MiB asked; `net.bpf.maxbufsize` caps it |
| Windows | Packet Monitor (ETW) | set by Packet Monitor |

[`--lite`](#small-machines-and-routers) uses much smaller buffers.

On Linux the kernel writes packets straight into memory it shares with PQSee,
the TPACKET_V3 ring that Zeek's AF_PACKET plugin and libpcap also use. This
costs no system call or copy per packet, and the kernel timestamps each
packet. If the kernel refuses 128 MiB, PQSee asks for 32 MiB, then 8 MiB. A
kernel without TPACKET_V3 falls back to one `recvfrom` call per packet, with a
32 MiB socket buffer that `net.core.rmem_max` may lower; Rocky Linux 9 sets
that limit to 208 KiB.

One thread decodes packets, reassembles TCP streams and parses TLS, SSH and
QUIC handshakes. PQSee does not spread work across cores (no `PACKET_FANOUT`),
filter in the kernel, or use AF_XDP, PF_RING or DPDK. For scale, a 10 Gbit/s
link at line rate carries 0.8 million packets per second with 1,500-byte
frames, and 14.9 million with 64-byte frames. Expect drops on a busy
multi-gigabit link.

The snapshot length is 256 KiB. That is large because segmentation offload
(GRO, TSO) can hand over frames far longer than the MTU, and one of those
frames can carry a whole certificate chain. A shorter snapshot would not speed
up an ordinary mirror port: the kernel copies only a packet's real length.

### Measured on loopback

On a 4-core Intel Core i5-3470 with Rocky Linux 9.9 (kernel 5.14), four
processes flooded the loopback interface with 18-byte UDP datagrams for 10
seconds, about 440,000 packets per second, while `curl` made 20 TLS
handshakes with X25519MLKEM768. Each capture ran for 14 seconds.

| Capture | Packets read | Dropped | PQC handshakes counted |
|---|---|---|---|
| TPACKET_V3 ring | 4,458,364 | 0 | 20 of 20 |
| `recvfrom`, 208 KiB buffer | 1,243,278 | 83.6% | 9 of 20 |

With the ring, PQSee kept up and the drop counter stayed at zero. A 3-second
pause of PQSee during the flood filled the ring; the kernel then dropped
packets, PQSee reported them, and the capture recovered. On loopback the
kernel's drop count includes the outgoing copy of each packet, which PQSee
skips, so the share overstates drops there.

## Dropped packets

When packets arrive faster than PQSee reads them, the kernel drops them and
counts the drops. PQSee asks for the count every second and shows it three
ways:

- The live view's top border shows `DROPPED 1,234 (0.4%)`, or `DROP 0.4%` in
  a narrow window. It is dim below 1% and a warning from 1%.
- The `--plain` view adds `dropped 1,234 (0.4%)` to the interface row.
- The final message gives the total. From 1% it adds that the counts may miss
  handshakes.

On Windows the count covers only the packets that PQSee's own queue gave up.
Packet Monitor's losses are not counted, so no drops shown there does not mean none.

The share is the drops among all packets the kernel had: dropped plus read.
A dropped handshake packet means a missing ClientHello, ServerHello or
certificate. That handshake then drops out of both the PQC count and the
total, so the PQC share can move either way. Treat results from a capture with
more than 1% drops as a sample of unknown bias.

## Memory

PQSee bounds what it keeps per connection and in total.

| What | Limit | When it is reached |
|---|---|---|
| TCP connections tracked at once | 1,000,000, or `--max-connections` | the least recently active connection ends early |
| QUIC connections tracked at once | 1,000,000, or `--max-connections` | the least recently active connection ends early |
| Out-of-order bytes per TCP direction | 4 MiB | that direction counts as lost |
| Out-of-order bytes across all connections | 256 MiB | the connection that goes over gives up the streams it holds back |
| Unfinished TLS handshake message per direction | 16 MiB | the message must end within its declared length, which has 24 bits |
| Unfinished SSH packet per direction | 8 MiB | the length is cut to the limit, as in Zeek 9 |
| Unfinished SSH version line per direction | 64 KiB | the connection is not SSH; PQSee stops reading it |
| SSH data before the other side's version line | 64 KiB | PQSee stops reading the connection |
| Unfinished QUIC CRYPTO data per direction | 16.6 KiB | PQSee stops reading the connection |
| IP fragments per datagram | 512 fragments, 128 KiB | later fragments of that datagram are ignored |
| IP datagrams waiting for fragments | 4,096 datagrams, 64 MiB, 60 seconds | the oldest datagram is given up |

Out-of-order bytes include 96 bytes for each held segment, and fragments 64
bytes each, so that tiny packets count for the memory they use.

A connection that has sent no data, such as one from a port scan, takes about
0.9 KB. One in the middle of a TLS ClientHello takes about 2.5 KB. A million
bare SYNs to port 443 took 909 MB on an Apple silicon Mac, and 54 MB with
`--max-connections 50000`. On a machine with little memory, or in a container,
set `--max-connections` to fit. With several captures of the same time in one
run, these limits hold for each of them.

A TCP connection ends 5 seconds after a RST or both FINs, or after 5 minutes
without packets. A QUIC connection ends after 60 seconds without packets. A
connection ended early is logged as one that timed out, so a handshake still
going on in it is cut short.

Out-of-order bytes pile up behind a hole, a missing packet that holds back
every later byte of the stream. On a capture that drops packets, holes are
common. TLS analysis stops at the end of the handshake, and PQSee stops
reassembling a connection once no analyzer wants its data. Only connections
still in their handshake, or in the first bytes PQSee inspects to find one,
hold data back.

The unfinished messages and packets in the table arrive in order, so they have no
common budget: many connections that each send a huge one could still use much
memory. Ordinary handshakes take a few kilobytes.

At the end of a run PQSee prints a note if it ended connections early or gave
up streams.

## Small machines and routers

`--lite` is for machines with little memory, such as routers. It works with
`live`, `contribute`, `analyze` and `capture`.

| What | Default | With `--lite` |
|---|---|---|
| Linux capture | 128 MiB ring | no ring: one `recvfrom` per packet, from a 1 MiB socket queue |
| macOS, FreeBSD, OpenBSD and NetBSD capture | 1 MiB BPF buffer asked | 256 KiB asked |
| TCP and QUIC connections tracked at once | 1,000,000 each | 5,000 each, or `--max-connections` |
| Out-of-order bytes across all connections | 256 MiB | 8 MiB |
| IP datagrams waiting for fragments | 64 MiB | 2 MiB |

In an OpenWrt virtual machine with 128 MB of memory, `pqsee live --lite` used
about 5.5 MB on light traffic; without the option the kernel stopped PQSee for
lack of memory. The price is speed: without the ring, PQSee
drops packets at a much lower rate, as [the loopback test](#measured-on-loopback)
shows for `recvfrom`. With packets of more than 5,000 connections between two
packets of a handshake, PQSee also misses that handshake; the
[comparison](../src/getting-started/DETAILS.md#memory-and-the-connection-limit) has a
test. The [router guide](ROUTERS.md) has the installation.

## SPAN and mirror ports

- **Oversubscription.** Mirroring both directions of a busy 10 Gbit/s link can
  exceed what the mirror port can send, so the switch drops packets before
  PQSee sees them. The kernel's drop count does not include these.
- **One direction.** A mirror of one direction shows the ClientHello but not
  the ServerHello, so PQSee cannot tell which key exchange group the server
  chose.
- **Duplicates.** Mirroring the same traffic at two ports sends each packet
  twice. TCP reassembly ignores the repeated bytes, but the frame and byte
  counts double.
- **Encapsulation.** PQSee decodes 802.1Q and QinQ VLAN tags, MPLS, PPPoE,
  GRE (including ERSPAN types I to III), VXLAN, Geneve, GTP-U, Teredo and MikroTik's TZSP. A
  network card that strips VLAN tags in hardware hides them from PQSee, which
  makes no difference to the counts.
- **Promiscuous mode.** On every system but Windows, PQSee asks the interface for
  frames addressed to other hosts, which a mirror port needs;
  `--no-promiscuous` turns this off. On Windows, PQSee captures through Packet
  Monitor without promiscuous mode, so a Windows machine cannot watch a
  mirror port.

## Parsing only some networks

`--cidr` limits parsing to packets to or from the networks it lists, for
example the campus networks on a mirror port:

```sh
sudo pqsee live -i eth1 --cidr 141.142.0.0/16,192.17.0.0/16
```

The list takes IPv4 and IPv6 networks, separated by commas, or repeated
`--cidr` options. A packet is kept when its source or its destination is in
one of the networks. In a tunnel, the addresses of the innermost packet
count. The other packets are counted and dropped right after their headers
are read. They never reach TCP reassembly, the connection tables or the
parsers. The run's summary line, the CIDR FILTER row of the live view, and
the settings line of the printed view show how many were skipped.

The filter runs in PQSee, not in the kernel. The kernel still copies every
packet into the ring, and PQSee still reads each packet's headers, so
`--cidr` does not lower the packet rate that the ring must keep up with. It
lowers the work after the headers, which is most of the cost: reassembly,
memory for connections, and parsing. The frame, byte and rate counts of the
live view still cover every packet on the interface.

`--cidr` works on captures and live interfaces, not on Zeek logs.

### Filtering in the kernel on a high-volume interface

When the interface carries more than PQSee can read, filter in the kernel
with tcpdump and pipe the capture into PQSee. tcpdump hands its filter to
the kernel, so packets outside the networks are never copied to user
space:

```sh
sudo tcpdump -i eth1 -B 131072 -U -w - \
  '(net 141.142.0.0/16 or net 192.17.0.0/16) or (vlan and (net 141.142.0.0/16 or net 192.17.0.0/16))' \
  | pqsee analyze - --live --speed 0 --extended
```

- `-B 131072` asks for a 128 MiB kernel buffer, in KiB.
- `-U` writes each packet to the pipe as soon as it arrives.
- The `vlan and` half matches mirrored traffic that keeps its VLAN tags.
- Ctrl-C stops both programs. PQSee then writes its report of the packets
  so far, and tcpdump prints how many packets the kernel dropped.

Tested on Rocky Linux 9 with traffic to two servers and a filter for one:
PQSee parsed only the connections of the filtered server, and tcpdump
reported no kernel drops.

The kernel filter differs from `--cidr` in three ways:

- In GRE, ERSPAN, VXLAN and other tunnels it matches the outer addresses,
  the tunnel's endpoints. `--cidr` matches the inner ones. Add `--cidr` with
  the same networks to filter tunneled traffic on its inner addresses.
- Standard input carries the capture, so the full-screen view falls back
  to printed updates. The view shows no link speed and no PQSee drop count.
- `pqsee contribute` reads an interface itself and cannot read the pipe.

PQSee does not set kernel filters itself.

## Contributing from a mirror port

`pqsee -c` sends a community report describing the traffic PQSee saw, along
with the operating system, kernel, CPU, link speed, network (ASN) and city
of the machine running it. On a mirror port, that traffic belongs to many hosts. The report
then mixes a whole network's traffic with one capture machine's details.
Contribute from a mirror port only with permission to share a summary of that
network's traffic. With `--cidr`, the report covers only the listed networks,
but its `packets` and `bytes` still count everything the interface carried.

## Input files

PQSee expects a self-contained folder or a mounted directory with the files
themselves, each one once, and with small letters in the file names. It does not
support symbolic links, hard links or capital letters in names: such files can be
skipped or counted more than once, and PQSee does not check for them. Preparing
the folder is up to you. [Prepare the input files](../src/getting-started/DETAILS.md#prepare-the-input-files)
shows how.

## Protocols that PQSee does not read

PQSee reads TLS, QUIC, SSH and, with `--extended`, DNSSEC, IKEv2 and WireGuard.
It does not read OpenVPN or IKEv1, and it does not detect pairing-based
cryptography.

## IKEv2 (IPsec VPNs)

With `--extended`, PQSee reads the first exchange of an IKEv2 tunnel,
IKE_SA_INIT, on UDP ports 500 and 4500. That sets these limits:

- A tunnel that was set up before the capture started does not appear. Tunnels
  can stay up for days, and the exchanges that renew their keys are encrypted.
- The log shows the key exchanges that both sides agreed on. An additional key
  exchange, usually ML-KEM, then runs encrypted (IKE_INTERMEDIATE), so PQSee
  does not see whether it succeeded or whether the tunnel came up.
- For a post-quantum preshared key (RFC 8784 and RFC 9867), the log shows
  whether both sides support it. Whether they used one is encrypted, so these
  tunnels do not count as PQC.
- When the capture has only the answer of an exchange, or cut-off packets, the
  log leaves out what it did not see. `extended-ike.csv` then says `unknown` for
  the preshared key. A request without all of its proposals does not count
  toward the share of tunnels that offer PQC.
- An answer waits up to one second for a request that comes after it in the
  capture, and for a better copy when a message was cut off. What comes later
  adds nothing to the record.
- After a refusal, the initiator asks again. The record has the request that the
  answer fits, out of the last eight different ones.
- Certificates, signatures and the settings of the IPsec tunnel itself (the
  child SAs) are encrypted.
- Key exchange numbers 1024 and above are private: each vendor gives them its
  own meaning. Products with ML-KEM under such a number, from before IANA
  assigned 35 to 37, appear as `private-N` among the unlisted identifiers.
- IKE over TCP (RFC 9329) and IKE on other ports are not read.
- Community reports do not include IKEv2, because the intake service does not
  accept it yet.

## WireGuard, Tailscale and NetBird

With `--extended`, PQSee reads the two messages of a WireGuard handshake on any
UDP port. The messages name no algorithm, so PQSee tells the cipher suite from
their type and size. That sets these limits:

- A preshared key is not visible. NetBird's ML-KEM exchange, Rosenpass and other
  products put a post-quantum secret there, so a tunnel with `x25519` can still
  be protected. PQSee counts it as classical, because the handshake is.
- NetBird uses WireGuard without changes. The log shows only that the peers
  found each other with ICE, which other products use too. NetBird's own ML-KEM
  exchange runs inside encrypted connections and is not read.
- Tailscale's name is in the log only if the capture has its larger messages, its
  mark for a repeated handshake, or its discovery messages from the five minutes
  before the handshake. Without them, a classical tunnel of Tailscale looks like
  any other.
- Both messages have to be in the capture, whole, within 30 seconds of each other
  and between the same addresses and ports. With one direction, as on some mirror
  ports, or with packets cut off by a small snapshot length, there is no record.
- Traffic through a relay is not read. Tailscale's DERP servers and NetBird's
  relay carry WireGuard inside another connection, mostly TLS or QUIC. Tailscale's
  peer relays put it in Geneve packets of their own kind. The first handshake of
  a tunnel often goes this way before the peers have a direct path.
- A tunnel in use makes a new handshake about every two minutes, and each one is
  a record. The counts are of handshakes, so a long tunnel weighs more than a
  short one. A tunnel that is older than the capture appears at its next
  handshake.
- The public keys of the peers are encrypted or not logged, so the log does not
  tell which peer is behind an address.
- Another change of WireGuard with other message sizes, among them a future
  version 2, gives no record. Version 2 has no published specification yet.
- Community reports do not include WireGuard, because the intake service does not
  accept it yet.

## Not done

- Spreading packet analysis across cores.
- A setting for the ring size.
- A kernel filter that skips connections already classified.
- Putting stripped VLAN tags back into the capture.
- Parsers for IKEv1, IKE over TCP, WireGuard version 2, and WireGuard inside Tailscale's peer relays.
- An open question: which records count in the percentage of a client offer. The rows `client_*` of the extended report count a record as soon as its list is in the log, also when the list is empty or holds only random GREASE values. Such a record is in `records_with_value`, although it names no algorithm, so the PQC share can be slightly too low. Leaving these records out would change the share against earlier versions.
