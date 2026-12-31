"""Turn public PQSee packet samples into recordings for replay.rs."""
import collections, itertools, pathlib, struct


def packets(path):
    """Yield (protocol, source address and port, destination address and port, sequence, SYN, payload) of a loopback or Ethernet capture."""
    data = pathlib.Path(path).read_bytes()
    order = '<' if data[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    header = {0: 4, 1: 14}[struct.unpack(order + 'I', data[20:24])[0]]
    at = 24
    while at < len(data):
        size = struct.unpack(order + 'I', data[at + 8:at + 12])[0]
        ip, at = data[at + 16 + header:at + 16 + size], at + 16 + size
        assert ip[0] >> 4 == 4
        ip, body = ip[:struct.unpack('>H', ip[2:4])[0]], (ip[0] & 15) * 4
        ports = struct.unpack('>HH', ip[body:body + 4])
        source, target = (ip[12:16], ports[0]), (ip[16:20], ports[1])
        if ip[9] == 17:
            yield 'udp', source, target, 0, False, ip[body + 8:]
        elif ip[9] == 6:
            start = body + (ip[body + 12] >> 4) * 4
            yield 'tcp', source, target, struct.unpack('>I', ip[body + 4:body + 8])[0], bool(ip[body + 13] & 2), ip[start:]


def conversations(path, port, most=None):
    """The messages of each connection to `port`, in order, without repeated TCP bytes.

    `most`: only so many packets. Both sides of a VPN can use the same port, so there the first sender is the client.
    """
    found, expected = collections.OrderedDict(), {}
    for kind, source, target, seq, syn, payload in itertools.islice(packets(path), most):
        if port not in (source[1], target[1]):
            continue
        if source[1] == target[1]:
            side, client = (b's', target) if (kind, target) in found else (b'c', source)
        else:
            side, client = (b's', target) if source[1] == port else (b'c', source)
        talk = found.setdefault((kind, client), [])
        if kind == 'tcp':
            key = (client, side)
            if syn:
                expected[key] = seq + 1
                continue
            skip = (expected.get(key, seq) - seq) & 0xffffffff
            if skip:
                if skip >= len(payload):
                    continue
                payload = payload[skip:]
                seq += skip
            expected[key] = (seq + len(payload)) & 0xffffffff
        if payload:
            if kind == 'tcp' and talk and talk[-1][0] == side:
                talk[-1] = (side, talk[-1][1] + payload)
            else:
                talk.append((side, payload))
    return [(kind, talk) for (kind, _), talk in found.items() if talk]


def write(path, out, sample_port, port=None, most=None):
    """Write each conversation of a sample; return the file names."""
    names = []
    for i, (kind, talk) in enumerate(conversations(path, sample_port, most)):
        name = pathlib.Path(f'{out}-{i + 1}')
        name.write_bytes(f'{kind} {port or sample_port}\n'.encode() + b''.join(side + struct.pack('>I', len(p)) + p for side, p in talk))
        names.append(name.name)
    return names
