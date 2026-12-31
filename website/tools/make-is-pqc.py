#!/usr/bin/env python3
"""Build is-pqc/index.html from index.html and the text below.

Shared blocks (cover, connection note, charts, footer) come from index.html, so edit them there.
tools/publish.sh runs this before each upload.
"""
import pathlib, re

ROOT = pathlib.Path(__file__).resolve().parent.parent
HOME = (ROOT / 'index.html').read_text()
URL = 'https://postquantum.web.illinois.edu/'


def cut(start, end, keep_end=True):
    """The text of index.html from `start` to the next `end`."""
    a = HOME.index(start)
    b = HOME.index(end, a + len(start))
    return HOME[a:b + (len(end) if keep_end else 0)].strip()


def section(name):
    """A section of the technical part, from its heading to the next one."""
    a = HOME.index(f'<h2 id="{name}">')
    return HOME[a:re.compile(r'<h2 id=|<div class="group"|<section class="boilerplate"').search(HOME, a + 5).start()].strip()


def swap(text, old, new):
    assert text.count(old) == 1, (text.count(old), old)
    return text.replace(old, new)


conn = cut('<section class="conn"', '</section>')
handshake = section('handshake').replace(conn, '').strip()
try_it = re.sub(r'<!-- Hidden on request.*?</figure>', '', section('try'), flags=re.S).strip()
pipeline = swap(section('pipeline'), 'recording in the overview', 'recording below')
dashboard = cut('<figure class="demo" id="dashboard">', '</figure>').replace('href="demo/"', 'href="../demo/"')
demo_box = cut('<div class="try">', '</div>').replace('href="demo/"', 'href="../demo/"')

TITLE = 'Post-quantum connection check | PQSee'
ABOUT = 'See whether your browser reached this page with post-quantum cryptography, and how PQSee measures it on a network.'
head = HOME[:HOME.index('<header class="site-header">')]
head = re.sub(r'<title>.*?</title>', f'<title>{TITLE}</title>', head)
head = re.sub(r'(<meta property="og:title" content=")[^"]*', rf'\g<1>{TITLE}', head)
head = re.sub(r'(<meta (?:name="description"|property="og:description") content=")[^"]*', rf'\g<1>{ABOUT}', head)
head = head.replace(f'href="{URL}"', f'href="{URL}is-pqc/"').replace(f'content="{URL}"', f'content="{URL}is-pqc/"')

header = cut('<header class="site-header">', '</header>')
header = swap(header, 'class="topnav-name" href="#top"', 'class="topnav-name" href="../"')
header = re.sub(r'(id="topnavMenu">).*?(</div>)', r'''\1
          <a class="topnav-link" href="#conn">Your Connection</a>
          <a class="topnav-link" href="#handshake">How It Works</a>
          <a class="topnav-link" href="#try">Run PQSee</a>
          <a class="topnav-link" href="#limits">Limits</a>
          <a class="topnav-link" href="../">About PQSee</a>
          <a class="topnav-link try-link" href="../demo/">Try PQSee in your browser</a>
        \2''', header, count=1, flags=re.S)

foot = HOME[HOME.index('<div class="nsf-footer-meta">'):]
foot = re.sub(r'(<h3>On this page</h3>\s*<ul>).*?(</ul>)', r'''\1
        <li><a href="#conn">Your connection</a></li>
        <li><a href="#handshake">Handshake fields</a></li>
        <li><a href="#counting">Counting rules</a></li>
        <li><a href="#own">Your own network</a></li>
        <li><a href="#limits">Limits</a></li>
      \2''', foot, count=1, flags=re.S)

foot = re.sub(r'<time datetime=.*?</time>', '<time datetime="2026-12-31">December 31, 2026</time>', foot, count=1)

cover = cut('<figure class="pq-cover"', '</figure>')
cover = re.sub(r'<figcaption>.*?</figcaption>', '<figcaption><div>The animation shows only your connection to this website. <span>A large enough quantum computer (gold) could break classical methods.</span></div></figcaption>', cover, flags=re.S)
# Only the visitor's connection is drawn here, so drop the simulated percentages and the tag for other websites.
cover = re.sub(r'\s*<b class="share".*?</b>', '', cover)
cover = swap(cover, '<span class="flow-in websites" aria-hidden="true">Websites</span>', '')
cover = swap(cover, 'aria-hidden="true">Browsers<', 'aria-hidden="true">Browser<')
cover = re.sub(r'(id="flowCanvas" role="img" aria-label=")[^"]*', r'\1Animation. Your connection to this website passes through a glowing sphere labeled PQSee, which marks it as post-quantum or classical. The result is in the text below.', cover)
head = swap(head, '<body>', '<body class="check">')

BLOB = 'https://github.com/ncsa/pqsee/blob/main'
body = f'''{cover}

<div class="page">
  <main>
  <div class="story">
    <h1>Post-quantum check of your connection</h1>
    {conn}
    <div class="start">
      {demo_box}
    </div>
  </div>

  <div class="cols">
  <div>
  <div class="part"><h2 id="technical">Technical detail</h2><p>How PQSee measures connections on a network. <a href="../">About the project</a></p></div>
  <article aria-labelledby="technical">
<p>The check above asks this web server about one connection. <a href="https://github.com/ncsa/pqsee">PQSee</a>, a free tool from the University of Illinois, reads handshakes from network traffic. One computer that runs it can measure connections to many servers, without access to those servers.</p>

{handshake}

<h3 id="wire">Bytes that identify the method</h3>
<p>In TLS 1.3, the server’s answer includes a key share. We recorded one with PQSee and OpenSSL 4.1.1. It starts with these four bytes:</p>
<div class="compare-wrap">
  <table class="compare-tbl small">
    <thead><tr><th>Bytes</th><th>Meaning</th></tr></thead>
    <tbody>
      <tr><td><code>11 ec</code></td><td>The group <code>X25519MLKEM768</code>, number <code>0x11EC</code></td></tr>
      <tr><td><code>04 60</code></td><td>The length of the key that follows, 1,120 bytes</td></tr>
    </tbody>
  </table>
</div>
<p>PQSee looks up the number in its <a href="{BLOB}/CATALOG.md">catalog of 1,299 post-quantum identifiers</a> and records the connection as post-quantum. The classical group X25519 has the number <code>0x001D</code>.</p>

{pipeline}

<h2 id="counting">Rules for counting connections</h2>
<p>PQSee divides the records that use a post-quantum algorithm by all records that name an algorithm. A record with several post-quantum algorithms counts once. An offer from a client does not count as use, because the server may choose a classical method.</p>
<p>The dashboard lists the servers it saw and the side that needs an upgrade:</p>
<div class="compare-wrap">
  <table class="compare-tbl small">
    <thead><tr><th>Upgrade</th><th>What PQSee saw</th><th>What to do</th></tr></thead>
    <tbody>
      <tr><td>Server</td><td>The client offered a post-quantum method and the server chose a classical one</td><td>Update the server’s TLS library or OpenSSH, or turn on its hybrid groups</td></tr>
      <tr><td>Client</td><td>The client did not offer a post-quantum method</td><td>Update the browser, library or SSH client</td></tr>
      <tr><td>Unknown</td><td>The client’s offer was not visible</td><td>Check both sides</td></tr>
      <tr><td>None</td><td>The connection already uses a post-quantum method</td><td>Nothing</td></tr>
    </tbody>
  </table>
</div>
{dashboard}

{try_it}

<h2 id="own">Measuring your own network</h2>
<p>After the sample run, use the same program on your own traffic. On Windows, type <code>.\\pqsee.exe</code> in place of <code>./pqsee</code>.</p>
<h3>Live traffic</h3>
<p>This command opens the dashboard for five minutes. It needs administrator rights. Open a website while it runs, because PQSee measures connections that start during the capture.</p>
<div class="cmd"><pre id="cmd-live" tabindex="0">sudo ./pqsee live --duration 300</pre><button type="button" class="copy-btn" data-copy="#cmd-live">Copy</button></div>
<h3>Packet captures</h3>
<p>The <code>--extended</code> option adds DNSSEC, the first exchange of IKEv2 VPN tunnels, WireGuard handshakes, the offers from clients and QUIC on unusual ports.</p>
<div class="cmd"><pre id="cmd-pcap" tabindex="0">./pqsee analyze capture.pcap --extended</pre><button type="button" class="copy-btn" data-copy="#cmd-pcap">Copy</button></div>
<h3>Zeek logs</h3>
<p>PQSee reads a folder of <code>ssl.log</code>, <code>ssh.log</code> and <code>x509.log</code> files in JSON format.</p>
<div class="cmd"><pre id="cmd-zeek" tabindex="0">./pqsee analyze /path/to/zeek-logs --summary</pre><button type="button" class="copy-btn" data-copy="#cmd-zeek">Copy</button></div>
<p>To measure more than one computer, run PQSee on a machine that receives a copy of the network’s traffic from a mirror port or tap. Results stay on your computer. Only <code>pqsee contribute</code> <a href="#privacy">sends a report</a>. The <a href="{BLOB}/src/getting-started/DETAILS.md">detailed guide</a> explains the output files.</p>

{section('capture')}

{section('limits')}

<p>The <a href="../#technical">PQSee page</a> covers the catalog, the verification of the parsers, published adoption rates and the effect of certificate size on delay.</p>
  </article>
  </div>

  {cut('<aside>', '</aside>')}
  </div>
  </main>
</div>

'''

page = head + header + '\n\n' + body + foot
# The table of contents of the right column lists the headings of this page.
names = re.findall(r'<h2 id="([^"]+)">(.*?)</h2>', body)
rows = ''.join(f'        <li><a href="#{i}">{text}</a></li>\n' for i, text in names if i != 'technical')
page, n = re.subn(r'(<nav class="side-toc".*?<h2>On this page</h2>\s*<ul>\n).*?( *</ul>\s*</nav>)',
                  lambda m: f'{m[1]}        <li><a href="#conn">Your connection</a></li>\n{rows}{m[2]}', page, count=1, flags=re.S)
assert n == 1
ids = set(re.findall(r'\bid="([^"]+)"', page))
page = re.sub(r'href="#([^"]+)"', lambda m: m[0] if m[1] in ids else f'href="../#{m[1]}"', page)
missing = set(re.findall(r'href="\.\./#([^"]+)"', page)) - set(re.findall(r'\bid="([^"]+)"', HOME))
assert not missing, missing
page = re.sub(r'((?:src|href)=")(assets|fonts)/', r'\1../\2/', page)
page = page.replace('<!doctype html>\n', '<!doctype html>\n<!-- Built by tools/make-is-pqc.py. Edit that file or the home page. -->\n', 1)
out = ROOT / 'is-pqc' / 'index.html'
out.parent.mkdir(exist_ok=True)
out.write_text(page)
print('wrote', out)
