"""Writes a capture with random IKEv2 negotiations, for compare.py: generate.py OUT.pcap [COUNT] [SEED] [cut]

They have what the captures in data/ikev2-pcaps lack: several proposals, unknown numbers, payloads in any
order, repeated requests, refusals, responses alone, NAT, IPv6, late copies of refused requests, and packets
in another order. With `cut`, the capture also has only the first part of many packets.
"""
import random, struct, sys
from ipaddress import ip_address

out, count, seed = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 2000, int(sys.argv[3]) if len(sys.argv) > 3 else 1
CUT = sys.argv[4:] == ['cut']
R = random.Random(seed)
METHODS = [1, 2, 5, 14, 15, 16, 19, 20, 21, 31, 32, 35, 36, 37, 38, 1023, 1024, 65535]


def transform(kind, number, bits, last):
    attribute = struct.pack('>HH', 0x800E, bits) if bits else b''
    return struct.pack('>BBHBBH', 0 if last else 3, 0, 8 + len(attribute), kind, 0, number) + attribute


def proposal(number, last, methods, more):
    wanted = [(1, R.choice([3, 12, 13, 20, 28, 1025]), R.choice([0, 128, 192, 256])) for _ in range(R.randint(1, 2))]
    wanted += [(2, R.choice([2, 5, 6, 7, 9]), 0) for _ in range(R.randint(0, 2))]
    wanted += [(3, R.choice([0, 2, 12, 14]), 0) for _ in range(R.randint(0, 2))]
    wanted += [(4, m, 0) for m in methods] + [(kind, m, 0) for kind, m in more]
    R.shuffle(wanted)
    body = b''.join(transform(*t, i == len(wanted) - 1) for i, t in enumerate(wanted))
    return struct.pack('>BBHBBBB', 0 if last else 2, 0, 8 + len(body), number, 1, 0, len(wanted)) + body


def extras():
    return [(R.randint(6, 12), R.choice([0, 35, 36, 37, 1030])) for _ in range(R.randint(0, 4))]


def message(spi, response, association, share, notifies):
    parts = [(33, association)] if association else []
    if share:
        parts.append((34, struct.pack('>HH', share[0], 0) + R.randbytes(share[1])))
    parts.append((40, R.randbytes(R.choice([16, 32, 64]))))
    parts += [(41, struct.pack('>BBH', 0, 0, n) + R.randbytes(R.choice([0, 0, 20]))) for n in notifies]
    parts += [(43, R.randbytes(R.choice([4, 16])))] * R.randint(0, 2)
    R.shuffle(parts)
    body = b''.join(struct.pack('>BBH', parts[i + 1][0] if i + 1 < len(parts) else 0, 0, 4 + len(b)) + b for i, (_, b) in enumerate(parts))
    return spi + (R.randbytes(8) if response else bytes(8)) + struct.pack('>BBBBII', parts[0][0], 0x20, 34, 0x20 if response else 0x08, 0, 28 + len(body)) + body


def notifies():
    return R.sample([16388, 16389, 16430, 16431, 16435, 16438, 16445, 40000], R.randint(0, 5))


def packet(a, b, payload):
    if 4500 in (a[1], b[1]):
        payload = bytes(4) + payload
    udp = struct.pack('>HHHH', a[1], b[1], 8 + len(payload), 0) + payload
    src, dst = ip_address(a[0]).packed, ip_address(b[0]).packed
    if len(src) == 4:
        return bytes(12) + b'\x08\0' + struct.pack('>BBHHHBBH', 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0) + src + dst + udp
    return bytes(12) + b'\x86\xdd' + struct.pack('>IHBB', 6 << 28, len(udp), 17, 64) + src + dst + udp


rows, now = [], 1_790_000_000.0
for n in range(count):
    now += 1.5
    host = (n >> 8 & 255, n & 255)
    client, server = ('fd00::%x:%x' % host, 'fd00::1') if R.random() < 0.2 else ('10.1.%d.%d' % host, '10.2.0.1')
    ports = R.choice([(500, 500), (500, 500), (4500, 4500), (40000 + R.randint(0, 999), 4500), (40000, 500)])
    a, b, spi = (client, ports[0]), (server, ports[1]), R.choice([R.randbytes(8), bytes(4) + R.randbytes(4)])
    if spi == bytes(8):
        continue
    offers = [(R.sample(METHODS, R.randint(1, 4)), extras()) for _ in range(R.randint(1, 3))]
    offered = lambda method: message(spi, False, b''.join(proposal(i + 1, i == len(offers) - 1, *o) for i, o in enumerate(offers)), method and (method, R.randint(1, 1200)), notifies())
    methods, more = R.choice(offers)
    chosen = R.choice(methods)
    accepted = message(spi, True, proposal(1, True, [chosen], more[:2]), R.random() < 0.95 and (chosen, R.randint(1, 1200)), notifies())
    steps, kind = [], R.random()
    if kind < 0.2:
        # Refused first: no proposal, and another key asked for.
        steps += [(a, b, offered(R.choice([m for o in offers for m in o[0]]))), (b, a, message(spi, True, b'', None, [17]))]
    ask = offered(chosen if R.random() < 0.95 else None)
    steps += [(a, b, ask)] * R.choice([1, 1, 2]) if kind < 0.9 else []
    steps += [(b, a, accepted)] * R.choice([1, 1, 2]) if kind < 0.95 else [(b, a, message(spi, True, b'', None, [14]))]
    if kind < 0.2 and R.random() < 0.3:
        # A copy of the refused request, on another path, just before the response.
        steps.insert(next(i for i, step in enumerate(steps) if step[2] is accepted), steps[0])
    if R.random() < 0.1:
        i = R.randrange(len(steps))
        steps[i:i + 2] = steps[i:i + 2][::-1]
    if CUT:
        steps = [step for step in steps for _ in range(R.choice([1, 1, 2]))]
    for i, step in enumerate(steps):
        data = packet(*step)
        # At least the header of the message stays.
        least = len(data) - len(step[2]) + 28
        rows.append((now + i / 100, data, R.randint(least, len(data)) if CUT and R.random() < 0.5 else len(data)))
with open(out, 'wb') as f:
    f.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for ts, data, size in rows:
        f.write(struct.pack('<IIII', int(ts), round(ts % 1 * 1e6), size, len(data)) + data[:size])
