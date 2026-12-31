#!/usr/bin/env python3
"""Build website/demo/vm, the files that the browser demonstration downloads.

Needs: Node 24 or newer, npm, gh, and rustup's aarch64-unknown-linux-musl target. It downloads the released
PQSee program, unkernel (Linux as WebAssembly), xterm.js and Alpine Linux packages. demo/vm is not in git.
Run it again for a new PQSee release, then test the page before publishing.
"""
import gzip, hashlib, os, pathlib, shutil, subprocess, sys, tempfile
sys.dont_write_bytecode = True
import samples

# The page needs 1.1.0 for IKEv2, WireGuard and Tailscale. Take the checksum of Linux-aarch64 from the release's SHA256SUMS.
PQSEE = '1.1.0'
PQSEE_SHA256 = None
# Before a release, PQSEE_PROGRAM=FILE builds the page with another program for Linux on ARM. publish.sh refuses such a build.
PROGRAM = os.environ.get('PQSEE_PROGRAM')
if not PROGRAM and not PQSEE_SHA256:
    sys.exit(f'PQSee {PQSEE} has no checksum here yet. After its release, set PQSEE_SHA256. To test before it, set PQSEE_PROGRAM.')
UNKERNEL = '0.3.0-261211-8c60aa6'
UNKERNEL_INTEGRITY = 'sha512-jT9F0JIsmmdXmi2217tgIWDaE5HtquEUkrlj8mhFLBdKhTqlXebkZUqVgoavG6YUThvKMOQB9dnZreEOrpn+8g=='
XTERM = '6.0.0'

HERE = pathlib.Path(__file__).resolve().parent
SITE = HERE.parent.parent
DATA = SITE.parent / 'data'
OUT = SITE / 'demo' / 'vm'


def run(*args, **more):
    return subprocess.run([str(a) for a in args], check=True, **more)


with tempfile.TemporaryDirectory() as temporary:
    work = pathlib.Path(temporary)
    stage, new = work / 'stage', work / 'out'
    shutil.copytree(HERE / 'guest', stage)
    recorded = stage / 'share' / 'recorded'
    recorded.mkdir()
    new.mkdir()

    if PROGRAM:
        shutil.copy(PROGRAM, stage / 'bin' / 'pqsee')
        (new / 'TEST-BUILD').write_text('Not a released PQSee program.\n')
    else:
        run('gh', 'release', 'download', f'v{PQSEE}', '--repo', 'ncsa/pqsee', '-p', f'pqsee-{PQSEE}-Linux-aarch64', '-O', stage / 'bin' / 'pqsee')
        assert hashlib.sha256((stage / 'bin' / 'pqsee').read_bytes()).hexdigest() == PQSEE_SHA256, 'the PQSee program changed'
    for name in ('replay', 'fiber'):
        run('rustc', '--edition', '2021', '-O', '-C', 'strip=symbols', '-C', 'panic=abort', '--target', 'aarch64-unknown-linux-musl',
            '-C', 'linker=rust-lld', '-C', 'link-self-contained=yes', HERE / f'{name}.rs', '-o', stage / 'bin' / name)

    samples.write(DATA / 'tutorial/dns.pcap', recorded / 'dnssec', 53)
    for name, port in (('ssh', 2222), ('smtp', 2525), ('ftp', 2121)):
        samples.write(DATA / 'tutorial/lab.pcap', recorded / name, port)
    samples.write(DATA / 'pqc-pcaps/tls13-key-exchange/0xFE4B-smaug-t5-kpqc-oqs-provider-fork.pcap', recorded / 'smaug', 443)
    samples.write(DATA / 'ikev2-pcaps/hybrid-768.pcap', recorded / 'ikev2', 500)
    # WireGuard of the Linux kernel, then Tailscale: its first packets hold the discovery and a handshake with ML-KEM.
    samples.write(DATA / 'wireguard-pcaps/wireguard.pcap', recorded / 'wireguard', 51820)
    samples.write(DATA / 'wireguard-pcaps/tailscale-hybrid.pcap', recorded / 'tailscale', 41641, most=17)

    shutil.copy(DATA / 'tutorial/lab.pcap', stage / 'examples')
    shutil.copytree(DATA / 'zeek-logs/zeek-9.0.2', stage / 'examples' / 'zeek-logs')

    (work / 'package.json').write_text('{"private": true}')
    run('npm', 'install', '--ignore-scripts', '--no-fund', '--no-audit', '--silent', f'unkernel@{UNKERNEL}', f'@xterm/xterm@{XTERM}', cwd=work)
    assert UNKERNEL_INTEGRITY in (work / 'package-lock.json').read_text(), 'the unkernel package changed'
    shutil.copy(HERE / 'image.mjs', work)
    run('node', 'image.mjs', stage, new, cwd=work)

    kit, term = work / 'node_modules/unkernel', work / 'node_modules/@xterm/xterm'
    # The version is in the folder's name because the web server lets browsers keep files for months.
    chunks = f'_chunks-{UNKERNEL}'
    (new / chunks).mkdir()
    (new / 'web.js').write_text((kit / 'dist/web.mjs').read_text().replace('./_chunks/', f'./{chunks}/'))
    for name in ('core', 'client', 'rolldown-runtime', 'vk-host', 'vk-shader'):
        shutil.copy(kit / f'dist/_chunks/{name}.mjs', new / chunks)
    # .bin: the web server labels .gz files in a way that makes browsers unpack them early.
    (new / 'kernel.bin').write_bytes(gzip.compress((kit / 'dist/unkernel.wasm').read_bytes(), 9, mtime=0))
    shutil.copy(term / 'lib/xterm.mjs', new / 'xterm.js')
    shutil.copy(term / 'css/xterm.css', new / 'xterm.css')
    packages = (new / 'packages.txt').read_text()
    (new / 'packages.txt').unlink()
    (new / 'LICENSES.txt').write_text(f'''Software in the PQSee browser demonstration
===========================================

The page runs these programs in a virtual machine. They are separate programs under their own licenses.

PQSee {PQSEE}: https://github.com/ncsa/pqsee/tree/v{PQSEE}
unkernel {UNKERNEL} (the Linux kernel, BusyBox and the machine), GPL-2.0; its JavaScript files, MIT:
  https://github.com/pithings/unkernel/tree/v{UNKERNEL}
xterm.js {XTERM}, MIT: https://github.com/xtermjs/xterm.js/tree/{XTERM}
The map of the FABRIC testbed on the page: sites, links and colors from the FABRIC portal, MIT:
  https://github.com/fabric-testbed/fabric-portal. Outlines from Natural Earth, public domain: https://www.naturalearthdata.com/
Alpine Linux 3.24 base image, from the unkernel release above: https://gitlab.alpinelinux.org/alpine/aports/-/tree/3.24-stable

Alpine Linux packages added to the base image (package | license | build files and source addresses)
{packages}
''' + '\n\n'.join(f'{"=" * 78}\n{title}\n{"=" * 78}\n\n{path.read_text()}' for title, path in (
        ('unkernel: third-party software', kit / 'THIRD-PARTY.md'),
        ('GNU General Public License, version 2 (Linux, BusyBox, unkernel)', kit / 'LICENSE'),
        ('MIT License (unkernel JavaScript files)', kit / 'LICENSE-MIT'),
        ('MIT License (xterm.js)', term / 'LICENSE'), ('MIT License (FABRIC portal)', HERE / 'fabric-LICENSE.txt'))))
    shutil.rmtree(OUT, ignore_errors=True)
    shutil.copytree(new, OUT)

for path in sorted(OUT.rglob('*')):
    if path.is_file():
        print(f'{path.stat().st_size:>10,}  {path.relative_to(OUT)}')
