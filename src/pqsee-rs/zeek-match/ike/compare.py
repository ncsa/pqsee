"""Compares PQSee's `ike` records with what Zeek and tshark read from the same captures.

usage: compare.py PQSEE ZEEK_PACKAGE HLTO CAPTURE...

Zeek 9 has no parser for IKE. ZEEK_PACKAGE is a copy of https://github.com/corelight/zeek-spicy-ipsec,
and HLTO its analyzer, compiled with

    spicyz -o ipsec.hlto analyzer/analyzer.spicy analyzer/zeek_analyzer.spicy analyzer/analyzer.evt

Both references give messages. Neither pairs a request with its response, so this script does, by the
rules of RFC 7296 and without code of PQSee. A response answers the request that has a key for the method
that it takes. A message that the capture cut off is left out here. If a side has no whole message, its
fields are not compared. PQSee waits one second for the rest of an exchange and forgets
it after a minute, so the script does too. The exit status is 1 if a record differs from tshark, or from Zeek
where Zeek read the messages that tshark read. It is not 0 either if a program fails or a file is missing.
"""
import bisect, calendar, glob, gzip, json, math, os, subprocess, sys, tempfile, time
from decimal import Decimal

HERE = os.path.dirname(os.path.abspath(__file__))
SA_INIT, PPK, INTERMEDIATE = 34, {16435, 16445}, 16438
# Times are whole microseconds. PQSee waits this long for the rest of an exchange after a response, and
# forgets a negotiation this long after its last message, or after the end of that wait. Both end at the limit.
WAIT, FORGET = 1_000_000, 60_000_000


def run(*command, **options):
    """A program that fails has read nothing, which must not pass for a capture without IKE."""
    result = subprocess.run(command, capture_output=True, text=True, errors='replace', **options)
    if result.returncode:
        sys.exit(f'{command[0]} failed with exit status {result.returncode}: {result.stderr.strip()[-500:]}')
    return result


def message(ts, src, sport, dst, dport, spi, response, proposals, share, notifies):
    """`proposals`: for each one its protocol and its (type, number, key bits)."""
    ike = [transforms for protocol, transforms in proposals if protocol == 1]
    every = [t for transforms in ike for t in transforms]
    first = lambda kind: next((t for t in every if t[0] == kind), None)
    unique = lambda kinds: list(dict.fromkeys(t[1] for t in every if t[0] in kinds))
    return dict(ts=ts, src=src, sport=sport, dst=dst, dport=dport, spi=spi, response=response, proposals=len(ike),
                methods=unique({4}), more=[n for n in unique(range(6, 13)) if n], cipher=first(1), prf=first(2), integrity=first(3),
                share=share, ppk=bool(PPK & set(notifies)), intermediate=INTERMEDIATE in notifies, cut=False)


def zeek(capture, package, hlto):
    with tempfile.TemporaryDirectory() as work:
        out = run('zeek', '-C', '-r', capture, hlto, os.path.join(package, 'analyzer/__load__.zeek'), os.path.join(HERE, 'ike.zeek'), cwd=work).stdout
    found = []
    for line in out.splitlines():
        if not line.startswith('{'):
            continue
        row = json.loads(line)
        if row['initiator'] == row['response']:
            continue
        proposals, transforms, bits = [], [], None
        for step in row['transforms']:
            words = step.split()
            if words[0] == 'attribute':
                bits = int(words[2], 16) if words[1] == '14' and len(words) > 2 else bits
            elif words[0] == 'transform':
                transforms.append((int(words[1]), int(words[2]), bits))
                bits = None
            else:
                proposals.append((row['proposals'][len(proposals)], transforms))
                transforms = []
        share = tuple(map(int, row['share'].split())) or None
        found.append(message(None, row['src'], row['sport'], row['dst'], row['dport'], row['spi'], row['response'], proposals, share, row['notifies']))
    return found


def tshark(capture):
    out = run('tshark', '-r', capture, '-Y', 'udp', '-T', 'json').stdout
    found = []
    for packet in json.loads(out, object_pairs_hook=list) if out.strip() else []:
        layers = dict(dict(dict(packet)['_source'])['layers'])
        # The protocol is `ike` since Wireshark 5, and `isakmp` before.
        name = next((n for n in ('ike', 'isakmp') if n in layers), None)
        if not name or not isinstance(layers[name], list):
            continue
        plain = lambda tree: [(k.removeprefix(name + '.'), v) for k, v in tree]
        fields = plain(layers[name])
        head = dict(fields)
        flags = dict(plain(head.get('flags_tree', [])))
        frame = dict(layers['frame'])
        if not frame.get('frame.time_epoch'):
            # PQSee leaves out a packet without a time, with a warning.
            continue
        # tshark can also show the first part of such a message without a word about the rest.
        cut = 'length' not in head or int(frame['frame.cap_len']) < int(frame['frame.len'])
        if head.get('version') != '0x20' or int(head.get('exchangetype', 0)) != SA_INIT or int(head.get('messageid', '0'), 16) or flags['flag_i'] == flags['flag_r']:
            continue
        proposals, share, notifies = [], None, []
        for key, tree in fields:
            if key != 'typepayload_tree' or not isinstance(tree, list):
                continue
            body = plain(tree)
            values = dict(body)
            if 'key_exchange.method' in values:
                share = int(values['key_exchange.method']), len(values.get('key_exchange.data', '').split(':'))
            if 'notify.msgtype' in values:
                notifies.append(int(values['notify.msgtype']))
            for inner, proposal in body:
                if inner != 'typepayload_tree' or not isinstance(proposal, list) or 'prop.protoid' not in dict(plain(proposal)):
                    continue
                transforms = []
                for part, transform in plain(proposal):
                    if part == 'typepayload_tree':
                        t = dict(plain(transform))
                        number = next((int(v) for k, v in t.items() if k.startswith('tf.id.')), None)
                        bits = dict(plain(t.get('ike2.attr', []))).get('ike2.attr.key_length')
                        transforms.append((int(t['tf.type']), number, bits and int(bits)))
                proposals.append((int(dict(plain(proposal))['prop.protoid']), transforms))
        ip, udp = dict(layers.get('ip') or layers['ipv6']), dict(layers['udp'])
        kind = 'ip' if 'ip' in layers else 'ipv6'
        found.append(message(when(frame['frame.time_epoch']),
                             ip[kind + '.src'], int(udp['udp.srcport']), ip[kind + '.dst'], int(udp['udp.dstport']),
                             head['ispi'].replace(':', ''), flags['flag_r'] in ('1', True), proposals, share, notifies))
        found[-1] |= {'cut': cut, 'size': int(udp['udp.length']), 'frame': int(frame['frame.number'])}
    return found


def when(text):
    """Whole microseconds without the rest, as in PQSee, or `None` for a packet without a time.
    `frame.time_epoch` is a date in UTC in the JSON of some versions."""
    if not text:
        return None
    if '-' in text[1:]:
        whole, _, rest = text.rstrip('Z').partition('.')
        seconds = calendar.timegm(time.strptime(whole.replace(' ', 'T'), '%Y-%m-%dT%H:%M:%S')) + Decimal(f'0.{rest or 0}')
    else:
        seconds = Decimal(text)
    return math.floor(seconds * 1_000_000)


def clock(capture):
    """The latest time up to each packet of the capture. Any packet with a time moves the clock, but not back."""
    out = run('tshark', '-r', capture, '-T', 'fields', '-e', 'frame.time_epoch').stdout
    times = [when(line.strip()) for line in out.splitlines()]
    latest, now = [], min((t for t in times if t is not None), default=0)
    for t in times:
        now = now if t is None else max(now, t)
        latest.append(now)
    return latest


def answered(requests, method):
    """The last different request with a key for this method, else the last one without a key. A request
    counts from its first copy, also when that one was cut off. Copies have the same size."""
    first = {}
    for i, m in enumerate(requests):
        first.setdefault(m['size'], i)
    whole = sorted((m for m in requests if not m['cut']), key=lambda m: first[m['size']])
    for fits in (lambda m: m['share'] and m['share'][0] == method, lambda m: not m['share']):
        found = [m for m in whole if fits(m)]
        if found:
            return found[-1]
    return None


def separate(messages, clock):
    """The negotiations: messages between the same ends with the same SPI, until PQSee has forgotten them."""
    now = lambda m: clock[m['frame'] - 1]
    accepts = lambda m: m['response'] and m['proposals'] == 1 and len(m['methods']) == 1 and not m['cut']
    open_, done = {}, []
    for m in messages:
        ends = frozenset([(m['src'], m['sport']), (m['dst'], m['dport'])]), m['spi']
        g = open_.get(ends)
        if g and g['wait'] is not None and g['wait'] <= now(m):
            # The first packet at or after the end of the wait ended it.
            g['due'], g['wait'] = clock[bisect.bisect_left(clock, g['wait'])] + FORGET, None
        if g is None or g['wait'] is None and g['due'] <= now(m):
            g = open_[ends] = {'messages': [], 'wait': None, 'due': 0, 'response': None}
            done.append((ends, g['messages']))
        g['messages'].append(m)
        started = g['response'] is None and accepts(m)
        if started:
            g['response'] = m
        if (started or g['wait'] is not None) and not answered([q for q in g['messages'] if not q['response']], g['response']['methods'][0]):
            g['wait'] = now(m) + WAIT if started else g['wait']
        else:
            g['wait'], g['due'] = None, now(m) + FORGET
    return done


def negotiations(messages, clock):
    """The records, and what is unknown: for a record, the times that the first copy of its response can have,
    and whether a request was only seen in part. Without a record, the times that it can have, and whether there
    has to be one, for a negotiation whose response was cut off."""
    now, rows = lambda m: clock[m['frame'] - 1], []
    for ends, group in separate(messages, clock):
        accepts = lambda m: m['response'] and not m['cut'] and m['proposals'] == 1 and len(m['methods']) == 1
        at = next((i for i, m in enumerate(group) if accepts(m)), None)
        if at is None:
            rows.append((ends, None, [m['ts'] for m in group if m['response'] and m['cut']], False))
            continue
        m = group[at]
        parts = [c for c in group[:at] if c['response'] and c['cut']]
        if any(now(c) + WAIT <= now(m) for c in parts):
            # The wait for a better copy of the response may have ended before this one.
            rows.append((ends, None, [c['ts'] for c in [*parts, m]], True))
            continue
        asked = lambda part: [q for q in part if not q['response']]
        # The request can come after its response, when two processors or sensors recorded them.
        requests = asked(group[:at])
        for later in group[at + 1:]:
            if answered(requests, m['methods'][0]) or now(later) >= now(m) + WAIT:
                break
            requests += asked([later])
        q = answered(requests, m['methods'][0])
        row = {'ts': m['ts'], 'orig': (m['dst'], m['dport']), 'resp': (m['src'], m['sport']), 'key_exchange': m['methods'][0], 'additional': m['more'],
               'encryption': m['cipher'] and m['cipher'][1], 'bits': m['cipher'] and m['cipher'][2], 'prf': m['prf'] and m['prf'][1],
               'integrity': m['integrity'] and m['integrity'][1], 'resp_bytes': m['share'] and m['share'][1], 'resp_ppk': m['ppk'], 'resp_intermediate': m['intermediate']}
        if q:
            row |= {'offers': q['methods'], 'more_offers': q['more'], 'orig_bytes': q['share'] and q['share'][1], 'orig_ppk': q['ppk'], 'orig_intermediate': q['intermediate']}
        elif any(not c['cut'] for c in requests):
            # Refused. RFC 7296, 1.2: the initiator then has to offer the same again.
            last = [c for c in requests if not c['cut']][-1]
            row |= {'offers': last['methods'], 'more_offers': last['more']}
        # A request that was cut off, and is no copy of a whole one by its size, may be the one that was answered.
        sizes = {c['size'] for c in requests if not c['cut']}
        rows.append((ends, row, [c['ts'] for c in parts], any(c['cut'] and not c['response'] and c['size'] not in sizes for c in group)))
    return rows


NAMES = {'key_exchange': 'key_exchange', 'additional': 'additional_key_exchanges', 'encryption': 'encryption', 'bits': 'encryption_key_bits', 'prf': 'prf',
         'integrity': 'integrity', 'resp_bytes': 'responder_key_bytes', 'resp_ppk': 'responder_ppk', 'resp_intermediate': 'responder_intermediate',
         'offers': 'initiator_key_exchanges', 'more_offers': 'initiator_additional_key_exchanges', 'orig_bytes': 'initiator_key_bytes',
         'orig_ppk': 'initiator_ppk', 'orig_intermediate': 'initiator_intermediate'}


def placed(by_zeek, by_tshark):
    """The messages of Zeek between those that were cut off, which only tshark reports. `None` if they are not
    the same messages. Zeek's clock does not run backwards, so the times are those of tshark."""
    left, rows = list(by_zeek), []
    for other in by_tshark:
        if not other['cut']:
            if not left or any(left[0][k] != other[k] for k in ('src', 'sport', 'dst', 'dport', 'spi', 'response')):
                return None
            rows.append(left.pop(0) | {k: other[k] for k in ('ts', 'size', 'frame')})
        else:
            rows.append(other)
    return None if left else rows


def pqsee(program, capture):
    with tempfile.TemporaryDirectory() as work:
        run(program, 'capture', '--extended', '-o', work + '/logs', capture)
        rows = []
        for path in glob.glob(work + '/logs/*/ike.*.gz'):
            for line in gzip.open(path, 'rt'):
                r = json.loads(line)
                row = {'ts': round(r['ts'] * 1_000_000), 'orig': (r['id.orig_h'], r['id.orig_p']), 'resp': (r['id.resp_h'], r['id.resp_p'])}
                row |= {short: r.get(name) for short, name in NAMES.items()}
                rows.append(row)
    return rows


def same(ours, theirs):
    """Whether the records agree, apart from what the reference does not know."""
    clean = lambda row, drop=(): sorted((k, repr(v)) for k, v in row.items() if v is not None and k not in drop)
    left = list(ours)
    # First the negotiations of which the most is known.
    for ends, row, times, half in sorted(theirs, key=lambda t: (t[1] is None, t[3])):
        if row is None:
            fits = lambda r: r['ts'] in times and frozenset([r['orig'], r['resp']]) == ends[0]
        else:
            drop = ('offers', 'more_offers', 'orig_bytes', 'orig_ppk', 'orig_intermediate') if half else ()
            fits = lambda r: any(clean(r, drop) == clean(row | {'ts': ts}, drop) for ts in [row['ts'], *times])
        found = next((r for r in left if fits(r)), None)
        if found is not None:
            left.remove(found)
        elif row is not None or half:
            return False
    return not left


def main():
    if len(sys.argv) < 5:
        sys.exit(__doc__)
    program, package, hlto, captures = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), os.path.abspath(sys.argv[3]), sys.argv[4:]
    for path in [program, package, hlto, *captures]:
        if not os.path.exists(path):
            sys.exit(f'{path}: no such file')
    failed = total = 0
    for capture in map(os.path.abspath, captures):
        by_tshark, by_zeek, times = tshark(capture), zeek(capture, package, hlto), clock(capture)
        ours, reference = pqsee(program, capture), negotiations(by_tshark, times)
        verdicts = {'tshark': same(ours, reference)}
        # The analyzer gives no event for a message that it cannot read to the end.
        rows = placed(by_zeek, by_tshark)
        verdicts['zeek'] = None if rows is None else same(ours, negotiations(rows, times))
        total += len(ours)
        bad = False in verdicts.values()
        failed += bad
        words = {True: 'same', False: 'DIFFERS', None: f'read {len(by_zeek)} of {len(by_tshark)} messages'}
        print('FAIL' if bad else 'PASS', os.path.basename(capture), len(ours), 'records;', '; '.join(f'{k}: {words[v]}' for k, v in verdicts.items()))
        if bad:
            print('  pqsee ', ours, '\n  tshark', reference, '\n  zeek  ', rows is not None and negotiations(rows, times))
    print(f'{len(captures)} captures, {total} records, {failed} failed')
    return failed > 0


sys.exit(main())
