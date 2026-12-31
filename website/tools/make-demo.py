#!/usr/bin/env python3
"""Build demo/index.html: the page shell comes from index.html, the text from this file.

tools/publish.sh runs this before each upload. tools/demo/build.py makes the files in demo/vm.
"""
import pathlib, re

ROOT = pathlib.Path(__file__).resolve().parent.parent
HOME = (ROOT / 'index.html').read_text()
URL = 'https://postquantum.web.illinois.edu/'
BLOB = 'https://github.com/ncsa/pqsee/blob/main'
size = sum(p.stat().st_size for p in (ROOT / 'demo/vm').rglob('*') if p.is_file())
assert size, 'run tools/demo/build.py first'
MB = round(size / 1e6)

TITLE = 'Try PQSee in your browser'
ABOUT = 'Start a Linux virtual machine in your browser, send messages between two programs, and watch PQSee measure their cryptography.'


def swap(text, old, new):
    assert text.count(old) == 1, (text.count(old), old)
    return text.replace(old, new)


head = HOME[:HOME.index('<header class="site-header">')]
head = re.sub(r'<title>.*?</title>', f'<title>{TITLE}</title>', head)
head = re.sub(r'(<meta property="og:title" content=")[^"]*', rf'\g<1>{TITLE}', head)
head = re.sub(r'(<meta (?:name="description"|property="og:description") content=")[^"]*', rf'\g<1>{ABOUT}', head)
head = head.replace(f'href="{URL}"', f'href="{URL}demo/"').replace(f'content="{URL}"', f'content="{URL}demo/"')
head = swap(head, '</head>', '<link rel="stylesheet" href="demo.css">\n</head>')

header = HOME[HOME.index('<header class="site-header">'):HOME.index('</header>') + 9]
header = swap(header, 'class="topnav-name" href="#top"', 'class="topnav-name" href="../"')
header = re.sub(r'(id="topnavMenu">).*?(</div>)', r'''\1
          <a class="topnav-link" href="#machine">Demonstration</a>
          <a class="topnav-link" href="#fabric">Map</a>
          <a class="topnav-link" href="#files">Example Files</a>
          <a class="topnav-link" href="#inside">How It Works</a>
          <a class="topnav-link" href="../is-pqc/">Your Connection</a>
          <a class="topnav-link" href="../#try">Install</a>
          <a class="topnav-link" href="../">About PQSee</a>
        \2''', header, count=1, flags=re.S)

foot = HOME[HOME.index('<div class="nsf-footer-meta">'):]
foot = re.sub(r'(<h3>On this page</h3>\s*<ul>).*?(</ul>)', r'''\1
        <li><a href="#machine">Demonstration</a></li>
        <li><a href="#files">Example files</a></li>
        <li><a href="#inside">Programs in the machine</a></li>
        <li><a href="#distance-notes">Simulated distance</a></li>
        <li><a href="#notes">Limits</a></li>
        <li><a href="#download">Download PQSee</a></li>
      \2''', foot, count=1, flags=re.S)
foot = re.sub(r'<time datetime=.*?</time>', '<time datetime="2026-12-30">December 30, 2026</time>', foot, count=1)
foot = swap(foot, '<script src="assets/pqsee.js"></script>', '<script type="application/json" id="vm-files">{}</script>\n<script type="module" src="demo.js"></script>')

fabric = (ROOT / 'tools/demo/fabric-map.svg').read_text()  # drawn by tools/make-fabric.py
route = {name: (ms, f'{int(km):,}') for name, ms, km in re.findall(r'id="route-(\w+)" data-ms="(\d+)" data-km="(\d+)"', fabric)}
size = lambda *names: round(sum(p.stat().st_size for n in names for p in (ROOT / 'demo/vm').glob(n)) / 1e6)
person = lambda name, other: f'''<form class="sender" data-from="{name.lower()}">
          <label for="{name.lower()}Text">{name} writes to {other}</label>
          <div><input id="{name.lower()}Text" type="text" maxlength="200" autocomplete="off" value="Hello {other}" disabled><button class="ctl" type="submit" disabled>Send</button></div>
        </form>'''

body = f'''<div class="page demo-page" id="top">
  <main>
    <h1>Try PQSee in your browser</h1>
    <p class="lead">This page starts a Linux virtual machine in your browser. Send messages between two programs in it. PQSee reads the traffic between them and counts the connections that use post-quantum cryptography. Nothing is installed, and your messages stay in your browser.</p>

    <section class="machine" id="machine" aria-label="Virtual machine">
      <div class="lane-left">
      <div class="screen float">
        <div class="bar"><h2>PQSee dashboard</h2><span id="state" role="status">Starting</span></div>
        <div class="glass">
          <div class="term" id="dash"></div>
          <div class="cover" id="cover">
            <img class="preview" src="preview-dashboard.webp" alt="" width="1868" height="1440">
            <button type="button" class="start-btn" id="boot" hidden>Try again</button>
            <p id="coverNote"><span id="step">Starting a WebAssembly Linux virtual machine, about {MB} MB</span> <small>Linux kernel {size("kernel.bin")} MB, Alpine Linux {size("alpine.erofs")} MB, PQSee with OpenSSL, OpenSSH and nginx {size("guest.bin")} MB, JavaScript {size("*.js", "_chunks*/*")} MB. The first start takes about 11 seconds on a laptop with a 20 Mbps connection. Later starts take about 4 seconds, because the browser keeps the files.</small></p>
            <progress id="load" max="1" value="0" aria-label="Start of the virtual machine"></progress>
            <p id="eta"></p>
          </div>
        </div>
        <p class="keys">Click the dashboard, then press <kbd>j</kbd> or <kbd>k</kbd> to select a row, <kbd>d</kbd> for details, <kbd>t</kbd> for upgrade targets, <kbd>c</kbd> for the chart or <kbd>?</kbd> for help. <button type="button" class="link" id="again" disabled>Restart the dashboard</button></p>
      </div>
      </div>
      <div class="beside">
      <div class="talk">
        <div class="fabric" id="fabric">
        <div class="map">
          <h2>New York to Los Angeles on the FABRIC testbed</h2>
          {fabric}
          <p class="fine"><span class="key super-key"></span>Super core <span class="key link-key"></span>Other links <span class="key route-key"></span>Path of the message. Sites, links and map style from the <a href="https://portal.fabric-testbed.net/resources/overview">FABRIC portal</a>.</p>
        </div>
        </div>
        <div>
        <h2>Messages between two programs</h2>
        <div class="pair"><div>
        <label for="method">Connection</label>
        <select id="method" disabled>
          <option value="pq">TLS 1.3, post-quantum key and certificate</option>
          <option value="hybrid">TLS 1.3, post-quantum key, classical certificate</option>
          <option value="classical">TLS 1.3, classical</option>
          <option value="tls12">TLS 1.2, classical</option>
          <option value="pqca">TLS 1.2, certificate from a post-quantum CA</option>
          <option value="ssh">SSH, post-quantum key</option>
          <option value="ssh-classical">SSH, classical</option>
        </select>
        </div><div>
        <label for="distance">New York to Los Angeles</label>
        <select id="distance" disabled>
          <option value="north">Through Chicago, {route['north'][0]} ms each way</option>
          <option value="south">Through Dallas, {route['south'][0]} ms each way</option>
          <option value="">Same computer, no delay</option>
        </select>
        </div></div>
        <div class="pair">
        {person('Alice', 'Bob')}
        {person('Bob', 'Alice')}
        </div>
        </div>
        <div>
          <h2>Path of the last message</h2>
          <p id="pathNote">Send a message to see its trips between Alice and Bob.</p>
          <ol id="trips" aria-label="Trips between Alice and Bob"></ol>
          <button type="button" class="ctl" id="replay" hidden>Replay</button>
          <p class="fine"><b>The delay is simulated in your browser.</b> The messages do not cross FABRIC, and the times are not FABRIC measurements. See <a href="#distance-notes">how we estimated the delay</a>.</p>
        </div>
        <div>
        <h2>Messages received</h2>
        <ol id="log" aria-live="polite" aria-label="Messages received"><li class="empty">Received messages appear here.</li></ol>
        </div>
        <div>
        <h2>Demonstration</h2>
        <button type="button" class="start-btn" id="play" disabled>Play the 30-second demonstration</button>
        <p class="fine">Restarts the dashboard and makes about 100 connections, similar to the <a href="../#dashboard">recording on the PQSee page</a>.</p>
        <p class="fine">Before and after it, a loop of post-quantum and classical connections runs in the background. <button type="button" class="link" id="loop" disabled>Pause background traffic</button></p>
        <h3>Other traffic</h3>
        <div class="seg">
          <button type="button" data-run="quic pq www.youtube.com" data-name="QUIC handshake" disabled>QUIC</button>
          <button type="button" data-run="recorded smaug" data-name="Recorded SMAUG-T5 handshake" disabled>SMAUG-T5</button>
          <button type="button" data-run="recorded ssh" data-name="Recorded SSH session with an ML-DSA host key" disabled>ML-DSA host key</button>
          <button type="button" data-run="recorded dnssec" data-name="Recorded DNSSEC answers" disabled>DNSSEC</button>
          <button type="button" data-run="recorded ikev2" data-name="Recorded IKEv2 negotiation with ML-KEM-768" disabled>IKEv2</button>
          <button type="button" data-run="recorded wireguard" data-name="Recorded WireGuard handshake" disabled>WireGuard</button>
          <button type="button" data-run="recorded tailscale" data-name="Recorded Tailscale handshake with ML-KEM-768" disabled>Tailscale</button>
        </div>
        </div>
      </div>
      <div class="screen">
        <div class="bar"><h2>A <a href="https://github.com/pithings/unkernel">real Linux kernel</a>, compiled to WebAssembly. It runs pre-installed PQSee and traces.</h2></div>
        <div class="glass"><div class="term" id="shell"></div><div class="cover" id="shellCover"><img class="preview" src="preview-shell.webp" alt="" width="1374" height="1440"></div></div>
        <div class="keys">
          <div class="seg">
            <button type="button" data-type="cd; pqsee analyze examples/lab.pcap" disabled>Analyze a packet capture</button>
            <button type="button" data-type="cd; pqsee analyze examples/zeek-logs --summary" disabled>Analyze Zeek logs</button>
            <button type="button" data-type="cd; cat examples/README" disabled>More commands</button>
          </div>
          <p>These buttons type a command in the shell. You can also click the shell and type your own. See the <a href="#files">example files</a>.</p>
        </div>
      </div>
      </div>
      <p class="safe"><b>Isolated from your computer.</b> <a href="https://github.com/pithings/unkernel">unkernel</a> is Linux 7.x built as a single wasm module with a real MMU. It runs on your device, inside the browser’s sandbox. This machine has no network connection and cannot read the files on your computer. Closing the page erases it. The kernel and PQSee are open source.</p>
    </section>

    <div class="under">
    <h2 id="files">Example files for PQSee</h2>
    <p>PQSee also reads saved traffic: packet captures (PCAP files) and logs from the <a href="https://zeek.org/">Zeek</a> network monitor. The folder <code>examples</code> in the machine has a packet capture and three Zeek logs. Type these commands in the Linux shell.</p>
    <ol>
      <li>Analyze a packet capture from a test network. It holds 103 connections.
        <pre><code>pqsee analyze examples/lab.pcap</code></pre>
        PQSee finds a post-quantum key exchange in 25.8% (17/66) of the TLS connections and 57.1% (4/7) of the SSH connections.</li>
      <li>Analyze three Zeek logs: <code>ssl.log</code>, <code>ssh.log</code> and <code>x509.log</code>.
        <pre><code>pqsee analyze examples/zeek-logs --summary</code></pre>
        The result is 54.5% (6/11) for TLS and 50.0% (3/6) for SSH.</li>
      <li>Read the results as a table of comma-separated values. The first analysis writes to <code>pqsee-results</code>, the second to <code>pqsee-results-2</code>.
        <pre><code>cat pqsee-results/daily-adoption.csv</code></pre></li>
    </ol>
    <p>The option <code>--extended</code> prints more tables, and <code>cat examples/README</code> lists more commands. The same files are on GitHub: <a href="{BLOB}/data/tutorial/lab.pcap">lab.pcap</a> and the <a href="{BLOB.replace('/blob/','/tree/')}/data/zeek-logs/zeek-9.0.2">Zeek logs</a>. To analyze your own files, <a href="../#try">install PQSee</a>.</p>

    <h2 id="inside">Programs in the virtual machine</h2>
    <p>The machine runs Alpine Linux on <a href="https://github.com/pithings/unkernel">unkernel</a>, a real Linux 7.x kernel compiled to WebAssembly. The system calls, scheduler, memory management and TCP/IP are Linux’s own compiled code. The kernel runs unmodified 64-bit ARM programs on an emulated processor. PQSee 0.3.18 in the machine is the same file that we release for 64-bit ARM computers. It captures packets on the loopback interface, <code>lo</code>, where programs on one computer talk to each other. The clock uses the time zone of your browser.</p>
    <p>Each message starts a new client program for the sender. The client connects to a server program that belongs to the other person, and the two agree on their cryptography in a handshake. The list shows the text that the server received. It leaves out the background traffic.</p>
    <div class="compare-wrap">
      <table class="compare-tbl small">
        <thead><tr><th>Traffic</th><th>Source</th></tr></thead>
        <tbody>
          <tr><td>TLS messages</td><td>OpenSSL 3.5.10 clients and servers. The keys are made in your browser each time.</td></tr>
          <tr><td>SSH messages</td><td>OpenSSH 10.3 clients and servers</td></tr>
          <tr><td>QUIC handshakes</td><td>OpenSSL clients and an nginx server</td></tr>
          <tr><td>SMAUG-T5, DNSSEC, ML-DSA host key, IKEv2, WireGuard, Tailscale, SMTP and FTP</td><td>Recorded or constructed messages from the <a href="{BLOB}/data/pqc-pcaps/README.md">PQSee samples</a>, sent again by two programs</td></tr>
        </tbody>
      </table>
    </div>
    <p>The Linux shell has the same tools. For example, <code>say alice pq "hello"</code> sends a message, <code>say alice pq "hello" 30</code> adds a delay of 30 ms each way, and <code>openssl</code> and <code>ssh</code> accept their usual options.</p>

    <h2 id="distance-notes">Simulated distance</h2>
    <p><a href="https://fabric-testbed.net/">FABRIC</a> is a testbed for network research with sites across the United States. The map places Alice at its New York site and Bob at its Los Angeles site. In the virtual machine, the receiving server runs in a second Linux network. A small relay program connects the two networks and delays the data in each direction.</p>
    <p>We estimated the delay from the map. The path through StarLight in Chicago and Salt Lake City is {route['north'][1]} km in straight lines between sites. We multiplied it by 1.5 because cables take longer routes, and divided it by 204 km per ms, the speed of light in glass fiber. The result is {route['north'][0]} ms each way, or {2 * int(route['north'][0])} ms for a round trip. The path through Washington, Atlanta and Dallas is {route['south'][1]} km, which gives {route['south'][0]} ms. For comparison, other networks report round trips of about <a href="https://hatsnet.io/docs/network/latency/nyc-new-york">58 ms</a> and <a href="https://wondernetwork.com/pings/New%20York/Los%20Angeles">66 ms</a> between the two cities.</p>
    <p>Distance makes the number of trips visible. A message over classical TLS 1.3 arrives on the fifth trip, after {5 * int(route['north'][0])} ms on the path. A post-quantum key exchange keeps the five trips. With post-quantum certificates, a TLS 1.3 message arrives on the seventh trip, after {7 * int(route['north'][0])} ms, because the certificates are larger than the 14,480 bytes that TCP sends at first. The server waits for an acknowledgment before it sends the rest.</p>

    <h2 id="notes">Limits</h2>
    <ul>
      <li>We chose the mix of algorithms. The percentages describe this demonstration, and they do not measure the internet.</li>
      <li>The simulated distance has no packet loss, queues or bandwidth limit. The times on the path leave out computing time. The background traffic and the 30-second demonstration have no added delay.</li>
      <li>The machine has no network connection, so it cannot see the traffic of your computer. To measure your own network, <a href="../#try">install PQSee</a>.</li>
      <li>The machine keeps its files in memory. Reloading or closing the page erases them.</li>
      <li>The page needs Chrome or Edge 137, Firefox 153, Safari 27, or a later version.</li>
    </ul>
    <h2 id="download">Run PQSee on your own computer</h2>
    <p>PQSee is free and open source. The GitHub page has the downloads for Linux, macOS, Windows, FreeBSD and routers, and the commands to run them.</p>
    <p class="download"><a class="start-btn" href="https://github.com/ncsa/pqsee#getting-started">Download PQSee from GitHub</a></p>
    <p class="fine">The machine contains free software from other projects. See the <a href="vm/LICENSES.txt">licenses and sources</a>.</p>
    </div>
  </main>
</div>

'''

page = head + header + '\n\n' + body + foot
page = re.sub(r'((?:src|href)=")(assets|fonts)/', r'\1../\2/', page)
ids = set(re.findall(r'\bid="([^"]+)"', page))
missing = set(re.findall(r'href="#([^"]+)"', page)) - ids
missing |= set(re.findall(r'href="\.\./#([^"]+)"', page)) - set(re.findall(r'\bid="([^"]+)"', HOME))
assert not missing, missing
page = page.replace('<!doctype html>\n', '<!doctype html>\n<!-- Built by tools/make-demo.py. Edit that file or the home page. -->\n', 1)
out = ROOT / 'demo' / 'index.html'
out.write_text(page)
print('wrote', out)
