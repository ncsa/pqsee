"""Turn public PQSee packet samples into recordings for replay.rs."""
import collections, pathlib, struct


def packets(path):
    """Yield (protocol, source port, destination port, sequence, SYN, payload) of a loopback capture."""
    data = pathlib.Path(path).read_bytes()
    order = '<' if data[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    assert struct.unpack(order + 'I', data[20:24])[0] == 0, 'expected the loopback link type'
    at = 24
    while at < len(data):
        size = struct.unpack(order + 'I', data[at + 8:at + 12])[0]
        ip, at = data[at + 20:at + 16 + size], at + 16 + size
        assert ip[0] >> 4 == 4
        ip, body = ip[:struct.unpack('>H', ip[2:4])[0]], (ip[0] & 15) * 4
        source, target = struct.unpack('>HH', ip[body:body + 4])
        if ip[9] == 17:
            yield 'udp', source, target, 0, False, ip[body + 8:]
        elif ip[9] == 6:
            start = body + (ip[body + 12] >> 4) * 4
            yield 'tcp', source, target, struct.unpack('>I', ip[body + 4:body + 8])[0], bool(ip[body + 13] & 2), ip[start:]


def conversations(path, port):
    """The messages of each connection to `port`, in order, without repeated TCP bytes."""
    found, expected = collections.OrderedDict(), {}
    for kind, source, target, seq, syn, payload in packets(path):
        if port not in (source, target):
            continue
        side, client = (b's', target) if source == port else (b'c', source)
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


def write(path, out, sample_port, port=None):
    """Write each conversation of a sample; return the file names."""
    names = []
    for i, (kind, talk) in enumerate(conversations(path, sample_port)):
        name = pathlib.Path(f'{out}-{i + 1}')
        name.write_bytes(f'{kind} {port or sample_port}\n'.encode() + b''.join(side + struct.pack('>I', len(p)) + p for side, p in talk))
        names.append(name.name)
    return names
