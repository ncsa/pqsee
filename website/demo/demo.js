/* Boots the virtual machine and connects the page to it. The machine gets no network device. */
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];

/* Page furniture, as in assets/pqsee.js */
const tog = $('#topnavToggle'), menu = $('#topnavMenu');
tog.addEventListener('click', () => tog.setAttribute('aria-expanded', String(menu.classList.toggle('open'))));
$$('a', menu).forEach(a => a.addEventListener('click', () => { menu.classList.remove('open'); tog.setAttribute('aria-expanded', 'false'); }));
$$('[data-scroll-top]').forEach(b => b.addEventListener('click', () => scrollTo({ top: 0 })));

const COLS = 103, ROWS = 37;
// Browsers keep the machine's files. The publish script lists a fingerprint of each file, so a changed file gets a new address.
const VM = new URL('vm/', import.meta.url), TAGS = JSON.parse($('#vm-files').textContent);
const file = name => new URL(name + (TAGS[name] ? '?v=' + TAGS[name] : ''), VM).href;
const state = (t, live = false) => { $('#state').textContent = t; $('#state').classList.toggle('live', live); }; // live: a green dot
const ENV = { TERM: 'xterm-256color', COLORTERM: 'truecolor', LANG: 'C.UTF-8' };
let vm, dash, busy = Promise.resolve();

const NEEDS = 'This demonstration needs Chrome or Edge 137, Firefox 153, Safari 27, or a later version.';
const supported = () => typeof WebAssembly === 'object' && typeof WebAssembly.Suspending === 'function' && typeof DecompressionStream === 'function';
const RECORDING = ' <a href="../#dashboard">Watch a recording of the dashboard</a> instead.';
if (!supported()) { $('#load').hidden = true; $('#coverNote').innerHTML = NEEDS + RECORDING; state('Not started'); }

/* One progress bar and one estimate for the whole start: the download, then the three steps after it.
   The seconds were measured on a laptop. The time to unpack the programs corrects the last step for a slower computer. */
const SECONDS = { linux: .1, programs: 1, servers: 3.1 };
const progress = {
  begin() { got.clear(); this.first = this.since = performance.now(); this.stage = 'download'; this.most = 0; this.pace = 1; this.samples = []; this.timer = setInterval(() => this.draw(), 100); this.draw(); },
  enter(stage) {
    const now = performance.now();
    if (this.stage === 'programs') this.pace = Math.min(8, Math.max(.7, (now - this.since) / 1000 / SECONDS.programs));
    this.stage = stage; this.since = now; this.draw();
  },
  end() { clearInterval(this.timer); $('#eta').textContent = ''; },
  // Seconds left, or nothing while the download speed is unknown
  left() {
    const spent = (performance.now() - this.since) / 1000, names = Object.keys(SECONDS), at = names.indexOf(this.stage);
    const later = names.slice(at + 1).reduce((sum, name) => sum + SECONDS[name] * this.pace, 0);
    if (at < 0) {
      const files = [...got.values()], now = files.reduce((sum, f) => sum + f.now, 0), all = files.reduce((sum, f) => sum + f.all, 0);
      if (files.length < 2 || !now || !all) return;
      if (now >= all) return later;
      this.samples.push([spent, now]);
      while (spent - this.samples[0][0] > 3) this.samples.shift(); // the speed of the last three seconds
      const [then, had] = this.samples[0];
      return spent - then < .8 || now === had ? undefined : (all - now) * (spent - then) / (now - had) + later;
    }
    const usual = SECONDS[this.stage] * this.pace, knee = usual * .8;
    this.late = spent > usual * 2 + 1;
    return later + (spent < knee ? usual - spent : usual * .2 * Math.exp((knee - spent) / (usual * .2))); // a late step slows the bar and does not fill it
  },
  draw() {
    this.late = false;
    const left = this.left(), spent = (performance.now() - this.first) / 1000;
    if (left !== undefined) this.most = Math.max(this.most, spent / (spent + left));
    $('#load').value = this.most;
    const n = Math.ceil(left);
    $('#eta').textContent = left === undefined ? 'Estimating the time left' : this.late ? 'This step takes longer than usual on this computer'
      : n > 90 ? `About ${Math.round(n / 60)} minutes left` : `About ${Math.max(1, n)} second${n > 1 ? 's' : ''} left`;
  }
};
const got = new Map();
async function download(name) {
  const r = await fetch(file(name));
  if (!r.ok) throw new Error(`${name}: HTTP ${r.status}`);
  const entry = { now: 0, all: +r.headers.get('content-length') || 0 };
  got.set(name, entry);
  return r.body.pipeThrough(new TransformStream({
    transform(chunk, out) {
      entry.now += chunk.length; out.enqueue(chunk);
    }
  }));
}

function terminal(box, rows, size) {
  const room = box.parentElement.clientWidth - 18;
  const term = new Terminal({
    cols: COLS, rows, fontSize: size || 12, lineHeight: 1.12, scrollback: 2000, cursorBlink: true,
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', 'DejaVu Sans Mono', monospace",
    theme: { background: '#0d1117', foreground: '#c9d1d9', cursor: '#c9d1d9', selectionBackground: '#264f78' }
  });
  term.open(box);
  const width = () => $('.xterm-screen', box).offsetWidth;
  if (size) term.resize(Math.max(40, Math.min(COLS, Math.floor(room / (width() / COLS)))), rows); // the shell: as many columns as fit
  else if (room >= 600) { // the dashboard: the largest text that fits
    term.options.fontSize = Math.min(16, Math.floor(12 * room / width() * 4) / 4);
    while (width() > room && term.options.fontSize > 9) term.options.fontSize -= .25;
  }
  return term;
}
let Terminal;

/* Show a program on a terminal until the program ends */
async function attach(term, program) {
  const input = term.onData(text => Promise.resolve(program.write(text)).catch(() => {}));
  try { for await (const bytes of program.output) await new Promise(done => term.write(bytes, done)); } catch { /* the program was closed */ }
  input.dispose();
}

const sh = (file, args, opts = {}) => vm.exec(file, args, { user: 'root', cwd: '/root', ...opts });

async function dashboard(...more) {
  const old = dash;
  dash = undefined;
  if (old) { old.program.kill('SIGKILL'); await Promise.race([old.done, new Promise(done => setTimeout(done, 2000))]); }
  screenDash.reset();
  const program = await vm.spawn('sh', ['-c', 'exec pqsee live -i lo --output "/tmp/results-$$" "$@"', 'pqsee', ...more],
    { user: 'root', cols: COLS, rows: ROWS, env: ENV });
  const mine = dash = { program, done: null };
  mine.done = attach(screenDash, program).then(() => { if (dash === mine) state('Dashboard ended. Restart it below.'); });
  state('Running', true);
  return program;
}
let screenDash, screenShell, login;

async function boot() {
  $('#boot').hidden = true; $('#load').hidden = false;
  const step = (t, stage) => { state(t); $('#step').textContent = t; progress.enter(stage); };
  state('Downloading');
  progress.begin();
  const css = Object.assign(document.createElement('link'), { rel: 'stylesheet', href: file('xterm.css') });
  document.head.append(css);
  const [sdk, xterm, kernel, extra] = await Promise.all([
    import(file('web.js')), import(file('xterm.js')),
    download('kernel.bin'), download('guest.bin').then(body => new Response(body).arrayBuffer())
      .then(b => new Uint8Array(b)),
    new Promise(done => { css.onload = css.onerror = done; })
  ].map((p, i) => i === 2 ? p.then(body => new Response(body.pipeThrough(new DecompressionStream('gzip')), { headers: { 'Content-Type': 'application/wasm' } })).then(r => r.arrayBuffer()).then(b => new Uint8Array(b)) : p));
  Terminal = xterm.Terminal;
  step('Starting Linux', 'linux');
  vm = await sdk.createKernel({ kernel, distro: file('alpine.erofs'), worker: true, memoryMiB: 512, memoryFallbackMiB: [384, 256], log: () => {} });
  vm.exited.then(() => { state('The machine stopped. Reload the page to start again.'); looping = false; enable(false); });
  step('Adding PQSee, OpenSSL and OpenSSH', 'programs');
  const done = async p => { const r = await p; if (r.exitCode) throw new Error(r.stderr || `exit ${r.exitCode}`); };
  await done(sh('tar', ['-xzf', '-', '-C', '/'], { input: extra, timeout: 60000 }));
  step('Making keys and starting servers', 'servers');
  await done(sh('demo-setup', [Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'], { timeout: 60000 }));

  screenDash = terminal($('#dash'), ROWS); screenShell = terminal($('#shell'), innerWidth > 1180 ? ROWS : 14, screenDash.options.fontSize);
  await dashboard();
  const shell = async () => {
    login = await vm.spawn('sh', ['-c', 'cat /usr/share/pqsee-demo/welcome; exec sh -l'],
      { user: 'root', cwd: '/root', cols: screenShell.cols, rows: screenShell.rows, env: ENV });
    attach(screenShell, login).then(shell).catch(() => {});
  };
  await shell();
  progress.end();
  $('#cover').hidden = $('#shellCover').hidden = true;
  enable(true);
  background(true);
  watchMap();
}

const enable = on => $$('.machine button, .machine input, .machine select').forEach(e => { e.disabled = !on; });

/* One message at a time, so that each one gets its own answer */
const queue = job => (busy = busy.then(job).catch(e => add('Failed', String(e.message || e).slice(0, 200))));

function add(text, detail, kind) {
  const li = document.createElement('li'), small = document.createElement('small');
  if (kind) { li.className = kind; const b = document.createElement('b'); b.textContent = kind === 'pqc' ? 'Post-quantum key' : 'Classical key'; small.append(b, ', ' + detail); }
  else small.textContent = detail;
  li.append(text, small);
  $('#log .empty')?.remove();
  $('#log').append(li);
  $('#log').scrollTop = 1e6;
}

let sent = false;
const send = (from, text) => queue(async () => {
  sent = true;
  const route = $('#route-' + ($('#distance').value || 'none')), ms = route ? +route.dataset.ms : 0;
  const r = await sh('say', [from, $('#method').value, text, ...(ms ? [String(ms)] : [])], { timeout: 20000 });
  if (r.exitCode) throw new Error(r.stderr || 'The message did not arrive.');
  const f = Object.fromEntries(r.stdout.split('\n').map(l => /^(port|protocol|key exchange|signature|start|arrived|received) (.*)$/.exec(l)).filter(Boolean).map(m => [m[1], m[2]]));
  const kind = /mlkem|sntrup/i.test(f['key exchange']) ? 'pqc' : 'classical', names = from === 'alice' ? 'Alice to Bob' : 'Bob to Alice';
  const trips = ms ? tripsOf(r.stdout, f.arrived - f.start) : [];
  add(`${names}: ${f.received}`, `${f['key exchange']}, signature ${f.signature}` + (ms ? `, ${trips.length * ms} ms on the path` : ''), kind);
  show({ from, names, kind, route, ms, trips });
});
$$('.sender').forEach(form => form.addEventListener('submit', e => {
  e.preventDefault();
  const text = $('input', form).value.trim();
  if (text) send(form.dataset.from, text);
}));

/* The map. "flight SIDE TRIP BYTES SENT ARRIVED" is one piece of data; the client (c) sends on odd trips, the server on even ones.
   Trips 1 and 2 open the TCP connection. The message is in the client's last data, or for SSH the last data before it was received. */
function tripsOf(output, received) {
  const flights = [...output.matchAll(/^flight (\w) (\d+) (\d+) \S+ (\S+)$/gm)].map(m => ({ side: m[1], trip: +m[2], bytes: +m[3], at: +m[4] }));
  const last = Math.max(2, ...flights.filter(f => f.side === 'c' && !(f.at > received + 2)).map(f => f.trip));
  return Array.from({ length: last }, (_, i) => {
    const bytes = flights.filter(f => f.trip === i + 1).reduce((sum, f) => sum + f.bytes, 0), size = `${bytes.toLocaleString('en-US')} bytes`;
    const text = i === 0 ? 'Open the TCP connection' : i === 1 ? 'TCP connection accepted' + (bytes ? `, ${size}` : '') : !bytes ? 'Acknowledgment' : i === last - 1 ? `${size}, with the message` : size;
    return { client: i % 2 === 0, text, size: bytes ? size : '' };
  });
}
const SLOW = 20, still = matchMedia('(prefers-reduced-motion: reduce)');
let shown, frame;
const markRoute = () => $$('.route').forEach(r => r.classList.toggle('on', r.id === 'route-' + $('#distance').value));
$('#distance').addEventListener('change', markRoute); markRoute();
function show(message) {
  const { from, names, route, ms, trips } = shown = message;
  $('#replay').hidden = !route || still.matches;
  $('#pathNote').textContent = route ? `${names}: ${trips.length} trips × ${ms} ms = ${trips.length * ms} ms on the path.` : `${names}: both programs are on the same computer, so there is no delay.`;
  $('#trips').replaceChildren(...trips.map(t => {
    const li = document.createElement('li'), way = document.createElement('b');
    way.textContent = t.client === (from === 'alice') ? 'Alice → Bob ' : 'Bob → Alice ';
    li.append(way, t.text);
    return li;
  }));
  play();
}
function play() {
  cancelAnimationFrame(frame);
  const { from, kind, route, ms, trips } = shown, packet = $('#packet'), label = $('text', packet), rows = $$('#trips li');
  const stop = () => { packet.setAttribute('hidden', ''); rows.forEach(r => r.classList.remove('now', 'next')); };
  stop();
  if (!route || still.matches) return;
  packet.setAttribute('class', kind);
  const length = route.getTotalLength(), start = performance.now();
  const step = now => {
    const at = Math.max(0, now - start) / (ms * SLOW), i = Math.floor(at), t = trips[i];
    if (!t) return stop();
    const along = t.client === (from === 'alice') ? at - i : 1 - at + i, p = route.getPointAtLength(length * along);
    packet.setAttribute('transform', `translate(${p.x} ${p.y})`); packet.removeAttribute('hidden');
    label.textContent = t.size;
    rows.forEach((r, n) => { r.classList.toggle('now', n === i); r.classList.toggle('next', n > i); });
    const list = $('#trips'), row = rows[i]; // a long list follows the packet
    if (row.offsetTop + row.offsetHeight > list.scrollTop + list.clientHeight || row.offsetTop < list.scrollTop) list.scrollTop = row.offsetTop;
    frame = requestAnimationFrame(step);
  };
  frame = requestAnimationFrame(step);
}
$('#replay').addEventListener('click', play);
/* The first time the map is on the screen, Alice says hello */
const watchMap = () => new IntersectionObserver((seen, watch) => {
  if (!seen.some(e => e.isIntersecting)) return;
  watch.disconnect();
  if (!sent) send('alice', 'Hello Bob');
}, { threshold: .5 }).observe($('#fabricMap'));
$$('[data-run]').forEach(b => b.addEventListener('click', () => queue(async () => {
  const [command, ...args] = b.dataset.run.split(' ');
  const r = await sh(command, args, { timeout: 20000 });
  if (r.exitCode) throw new Error('The handshake did not finish.');
  add(b.dataset.name, 'Two programs finished the exchange.');
})));

/* Background traffic: a loop of post-quantum and classical connections, through the same queue as the messages */
const LOOP = ['say alice pq', 'say bob classical', 'recorded dnssec', 'say alice tls12', 'say bob hybrid', 'quic classical www.example.com',
  'say alice classical', 'say bob ssh', 'recorded smaug', 'say bob tls12', 'quic pq www.youtube.com', 'say alice pqca',
  'say alice hybrid', 'say bob ssh-classical', 'recorded ssh', 'say alice classical', 'say bob pq', 'say bob pqca'];
let looping = false, playing = false, turn = 0, run = 0;
async function loop() {
  const mine = ++run; // a quick pause and resume must not leave two loops
  while (looping && mine === run) {
    if (!playing && !document.hidden) {
      const [command, ...args] = LOOP[turn++ % LOOP.length].split(' ');
      if (command === 'say') args.push('background message');
      await (busy = busy.then(() => looping && !playing ? sh(command, args, { timeout: 20000 }) : null).catch(() => {}));
    }
    await new Promise(done => setTimeout(done, 1200));
  }
}
function background(on) {
  $('#loop').textContent = on ? 'Pause background traffic' : 'Resume background traffic';
  if (on && !looping) { looping = true; loop(); }
  looping = on;
}
$('#loop').addEventListener('click', () => background(!looping));

/* Buttons that type a command in the shell. Ctrl-U first removes a half-typed line. */
$$('[data-type]').forEach(b => b.addEventListener('click', () => {
  Promise.resolve(login.write('\x15' + b.dataset.type + '\n')).catch(() => {});
  screenShell.scrollToBottom(); screenShell.focus();
}));

$('#again').addEventListener('click', () => dashboard());

/* The demonstration sends traffic and presses the dashboard's keys, as in the recording */
const KEYS = [[6, '4'], [6.3, 'd'], [12, 'd'], [13, '3'], [13.3, 'd'], [17, 'd'], [18, 'h'], [21, 'h'], [22, 't'], [28, 't']];
$('#play').addEventListener('click', async () => {
  $('#play').disabled = $('#again').disabled = playing = true;
  try {
    await busy;
    const program = await dashboard();
    state('Playing the demonstration', true);
    const keys = KEYS.map(([at, key]) => new Promise(done => setTimeout(async () => {
      if (dash?.program === program) try { await program.write(key); } catch { /* the dashboard was closed */ }
      done();
    }, at * 1000)));
    await Promise.all([sh('traffic', [], { timeout: 120000 }), ...keys]);
    if (dash?.program === program) state('Demonstration finished. The dashboard is still running.', true);
  } catch (e) { state(String(e.message || e).slice(0, 120)); }
  $('#play').disabled = $('#again').disabled = playing = false;
});

/* The machine starts with the page. The button appears only after a failed start. */
const start = () => boot().catch(e => {
  console.error(e);
  progress.end();
  $('#load').hidden = true; $('#boot').hidden = false;
  state('Could not start');
  $('#step').textContent = 'The machine did not start. ' + String(e.message || e).slice(0, 200);
});
$('#boot').addEventListener('click', start);
if (supported()) start();
