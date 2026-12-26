(() => {
  'use strict';
  const NS = 'http://www.w3.org/2000/svg';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  function el(parent, name, attrs = {}, text) {
    const n = document.createElementNS(NS, name);
    for (const k in attrs) n.setAttribute(k, attrs[k]);
    if (text != null) n.textContent = text;
    parent.appendChild(n);
    return n;
  }
  function tooltip(chart) {
    const tip = document.createElement('div');
    tip.className = 'tip';
    tip.setAttribute('role', 'status');
    chart.appendChild(tip);
    return (target, title, lines) => {
      const show = () => {
        tip.textContent = '';
        const b = document.createElement('b');
        b.textContent = title;
        tip.append(b, ...lines.flatMap((l, i) => (i ? [document.createElement('br'), l] : [l])));
        const c = chart.getBoundingClientRect(), r = target.getBoundingClientRect();
        const half = tip.offsetWidth / 2, x = r.left + r.width / 2 - c.left;
        tip.style.left = Math.max(half, Math.min(c.width - half, x)) + 'px';
        tip.style.top = r.top - c.top + 'px';
        tip.classList.add('on');
      };
      const hide = () => tip.classList.remove('on');
      target.setAttribute('tabindex', '0');
      target.setAttribute('role', 'img');
      target.setAttribute('aria-label', [title, ...lines].join('. '));
      target.addEventListener('pointerenter', show);
      target.addEventListener('pointerleave', hide);
      target.addEventListener('focus', show);
      target.addEventListener('blur', hide);
    };
  }

  /* Handshake viewer. Sizes were read from data/pqc-pcaps/real/real-handshakes.pcap with tshark. */
  const HYB = b => ['X25519MLKEM768', b, true], CLA = ['X25519', 32, false];
  const CASES = {
    both: { cname: 'Chrome 159', sname: 'OpenSSL 4.1.1', c: [HYB(1216), CLA], s: [HYB(1120)], pq: true, verdict: 'Post-quantum',
      why: 'The server chose the hybrid key, so PQSee counts the connection as post-quantum.' },
    server: { cname: 'Chrome 159', sname: 'OpenSSL 1.1.1w', c: [HYB(1216), CLA], s: [CLA], pq: false, verdict: 'Classical',
      why: 'The server does not support the hybrid key that the browser offered. PQSee records the unused offer, so an operator can find this server.' },
    client: { cname: 'OpenSSL 1.1.1w', sname: 'OpenSSL 4.1.1', c: [CLA], s: [CLA], pq: false, verdict: 'Classical',
      why: 'The server supports the hybrid key, but this client did not offer it.' }
  };
  const shake = $('#shake'), f = k => $(`[data-f=${k}]`, shake);
  const keys = (box, list) => {
    box.textContent = '';
    list.forEach(([name, bytes, pq]) => {
      const d = document.createElement('div'), bar = document.createElement('i'), code = document.createElement('code');
      d.className = 'key' + (pq ? ' pq' : '');
      bar.style.width = bytes / 1216 * 100 + '%';
      code.textContent = name;
      d.append(bar, code, ` · ${bytes.toLocaleString('en-US')} bytes`);
      box.append(d);
    });
  };
  const pick = id => {
    const c = CASES[id];
    for (const k of ['cname', 'sname', 'verdict', 'why']) f(k).textContent = c[k];
    keys(f('ckeys'), c.c); keys(f('skeys'), c.s);
    $('.verdict', shake).classList.toggle('pq', c.pq);
    $$('[data-case]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.case === id)));
  };
  $$('[data-case]').forEach(b => b.addEventListener('click', () => pick(b.dataset.case)));
  if (shake) pick('both');

  /* Install commands */
  const CMD = {
    unix: $('#cmd').textContent,
    win: 'cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v0.3.18/install.cmd && call .\\install.cmd sample"',
    brew: 'brew tap ncsa/pqsee https://github.com/ncsa/pqsee\nbrew install ncsa/pqsee/pqsee\nsudo pqsee live'
  };
  const cmdNote = $('.cmd').previousElementSibling.previousElementSibling, NOTE = cmdNote.textContent;
  $$('[data-os]').forEach(b => b.addEventListener('click', () => {
    $('#cmd').textContent = CMD[b.dataset.os];
    cmdNote.textContent = b.dataset.os === 'brew' ? 'These commands install PQSee on a Mac and watch your own traffic. The last one asks for your administrator password.' : NOTE;
    $$('[data-os]').forEach(o => o.setAttribute('aria-pressed', String(o === b)));
  }));

  /* Charts read the tables below them, so the two cannot disagree */
  const table = fig => $$('tbody tr', fig).map(tr => [...tr.cells].map(c => c.textContent.trim()));
  const width = fig => Math.max(320, Math.min(760, $('.scroll', fig).clientWidth || 760));
  function bars(fig, rows, max, label, lines) {
    const W = width(fig), L = W < 650 ? 172 : 210, R = W < 600 ? (max === 100 ? 104 : 44) : 120, row = 38, H = rows.length * row + 6;
    const svg = el($('.scroll', fig), 'svg', { viewBox: `0 0 ${W} ${H}` }), tip = tooltip(fig);
    el(svg, 'line', { class: 'grid', x1: L, x2: L, y1: 0, y2: H });
    rows.forEach((r, i) => {
      const y = i * row + 6, w = r.v / max * (W - L - R), g = el(svg, 'g');
      el(svg, 'text', { x: L - 12, y: y + 17, 'text-anchor': 'end' }, r.name);
      if (max === 100) el(g, 'rect', { x: L, y, width: W - L - R, height: 24, fill: '#edf0f4' });
      el(g, 'rect', { x: L, y, width: Math.max(2, w), height: 24, rx: 2, fill: '#0b5cad' });
      el(svg, 'text', { class: 'strong', x: L + (max === 100 ? W - L - R : w) + 9, y: y + 17 }, label(r));
      el(g, 'rect', { class: 'hit', x: L, y: y - 6, width: W - L - R, height: 36 });
      tip(g, r.name, lines(r));
    });
  }
  const cap = $('#capture-chart');
  bars(cap, table(cap).map(r => ({ name: r[0], n: +r[1], of: +r[2], alg: r[3], v: r[1] / r[2] * 100 })), 100,
    r => `${r.v.toFixed(1)}%  (${r.n}/${r.of})`, r => [`${r.n} of ${r.of} post-quantum`, `Most common: ${r.alg}`]);
  const cat = $('#catalog-chart');
  if (cat) bars(cat, table(cat).map(r => ({ name: r[0], v: +r[1] })), 511, r => String(r.v), r => [`${r.v} of 975 identifiers`]);

  const tt = $('#ttfb-chart');
  if (tt) {
    const W = width(tt), H = 320, L = 38, R = 4, T = 22, B = 46, data = table(tt), names = ['ECDSA', 'ML-DSA', 'SLH-DSA'], fill = ['#8a94a3', '#0b5cad', '#d1480b'];
    const svg = el($('.scroll', tt), 'svg', { viewBox: `0 0 ${W} ${H}` }), tip = tooltip(tt);
    const y = v => H - B - v / 650 * (H - T - B), band = (W - L - R) / data.length, bw = Math.min(42, band / 3.4);
    for (let v = 0; v <= 600; v += 200) { el(svg, 'line', { class: 'grid', x1: L, x2: W - R, y1: y(v), y2: y(v) }); el(svg, 'text', { x: L - 9, y: y(v) + 4, 'text-anchor': 'end' }, v); }
    data.forEach((r, i) => {
      const x0 = L + i * band + (band - 3 * bw) / 2;
      el(svg, 'text', { x: L + (i + .5) * band, y: H - B + 20, 'text-anchor': 'middle' }, r[0]);
      names.forEach((n, k) => {
        const v = parseFloat(r[k + 1]), g = el(svg, 'g');
        el(g, 'rect', { x: x0 + k * bw + 1, y: y(v), width: bw - 2, height: H - B - y(v), rx: 2, fill: fill[k] });
        el(svg, 'text', { x: x0 + (k + .5) * bw, y: y(v) - 6, 'text-anchor': 'middle' }, Math.round(v));
        tip(g, `${n}, ${r[0]} round trip`, [`${r[k + 1]} ms to first byte`]);
      });
    });
    el(svg, 'text', { x: (L + W - R) / 2, y: H - 4, 'text-anchor': 'middle' }, 'Network round-trip time');
  }

  const tr = $('#trend-chart');
  if (tr) {
    const W = width(tr), H = 270, L = 46, R = 4, T = 22, B = 30, data = table(tr).map(r => [r[0], +r[1].replace(',', '')]);
    const svg = el($('.scroll', tr), 'svg', { viewBox: `0 0 ${W} ${H}` }), tip = tooltip(tr), band = (W - L - R) / data.length;
    const y = v => H - B - v / 1600 * (H - T - B);
    for (let v = 0; v <= 1500; v += 500) { el(svg, 'line', { class: 'grid', x1: L, x2: W - R, y1: y(v), y2: y(v) }); el(svg, 'text', { x: L - 9, y: y(v) + 4, 'text-anchor': 'end' }, v.toLocaleString('en-US')); }
    data.forEach(([m, v], i) => {
      const g = el(svg, 'g'), x = L + i * band, end = i === 0 || i === data.length - 1;
      el(g, 'rect', { x: x + 2, y: y(v), width: band - 4, height: H - B - y(v), rx: 2, fill: '#0b5cad' });
      el(g, 'rect', { class: 'hit', x, y: T, width: band, height: H - T - B });
      if (end) el(svg, 'text', { class: 'strong', x: i ? Math.min(x + band / 2, W - 18) : x + band / 2, y: y(v) - 6, 'text-anchor': 'middle' }, v.toLocaleString('en-US'));
      if (i % 3 === 0) el(svg, 'text', { x: x + band / 2, y: H - 9, 'text-anchor': W < 600 || (i && i < data.length - 1) ? 'middle' : i ? 'end' : 'start' }, m.slice(0, 3) + (i === 0 || m.startsWith('Jan') || (i === data.length - 1 && W > 600) ? ' ' + m.slice(-4) : ''));
      tip(g, m, [`${v.toLocaleString('en-US')} connections`]);
    });
  }

  /* Page furniture */
  const tog = $('#topnavToggle'), menu = $('#topnavMenu');
  tog.addEventListener('click', () => tog.setAttribute('aria-expanded', String(menu.classList.toggle('open'))));
  $$('a', menu).forEach(a => a.addEventListener('click', () => { menu.classList.remove('open'); tog.setAttribute('aria-expanded', 'false'); }));
  $$('[data-scroll-top]').forEach(b => b.addEventListener('click', () => scrollTo({ top: 0 })));
  $$('[data-copy]').forEach(b => {
    const label = b.textContent, src = $(b.dataset.copy);
    b.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(src.textContent.trim()); b.textContent = 'Copied'; }
      catch { getSelection().selectAllChildren(src); b.textContent = 'Press copy'; }
      setTimeout(() => { b.textContent = label; }, 2200);
    });
  });
})();

/* Cover animation: browsers and websites reach PQSee, which marks each connection. */
(() => {
  'use strict';
  const fig = document.getElementById('flow'), cv = document.getElementById('flowCanvas'), ctx = cv.getContext('2d');
  const RATE = 16, SPEED = 0.21, SLOW = 0.45; // streaks per second, share of the path per second, pace after the sphere
  const MIX = 0.5, WINDOW = 80; // simulated chance that a connection is post-quantum; the percentages cover this many recent connections
  const outPq = document.getElementById('sharePq'), outCl = document.getElementById('shareCl');
  // Example labels: TLS and certificate identifiers that PQSee recognizes (CATALOG.md and community-classical.csv).
  const NAMES = {
    pq: ['X25519MLKEM768', 'mldsa65', 'SecP256r1MLKEM768', 'mldsa44', 'SecP384r1MLKEM1024', 'slhdsa_sha2_128s', 'MLKEM1024', 'mldsa87'],
    cl: ['x25519', 'ecdsa-with-SHA256', 'secp256r1', 'rsaEncryption', 'secp384r1', 'ffdhe2048', 'x448'],
  };
  const IMG = { h: 560, x: 1398, y: 270.5, r: 200 }, sphere = document.getElementById('flowSphere'); // the sphere, in image pixels
  const PQ = '92,200,255', CL = '255,143,69', RAW = '205,214,230';
  let W = 0, H = 0, tags = [], seen = [], tick = 0, parts = [], named = { pq: 0, cl: 0, web: 0, browser: 0 }, n = 0, due = 0, last = 0, paused = false, visible = true, raf = 0, rings = [];
  // Windows reports reduced motion when "Animation effects" is off. Play anyway, at half speed; the Pause button stops it.
  const PACE = matchMedia('(prefers-reduced-motion: reduce)').matches ? 0.5 : 1;
  const mix = (a, b, t) => a + (b - a) * t, ease = t => t * t * (3 - 2 * t);
  let L = { x: 0, y: 0, r: 1 };

  // The connection check page shows no simulated traffic, only one highlighted streak with the key exchange of the visitor's own connection.
  // It moves slowly, stops in the sphere and again after it, and pulses about once a second while it waits.
  const YOU = { speed: 0.13, stops: [[0.55, 3], [0.86, 3]], gap: 1.5, beat: 1.1 };
  const SOLO = document.body.classList.contains('check');
  let you = null;
  document.addEventListener('pq-connection', e => {
    if (!SOLO) return;
    you = { pq: e.detail.pq, name: e.detail.name, a: 0.32, b: 0.5, t: 0, stop: 0, wait: 0, clock: 0 };
    draw();
  });
  function stepYou(dt) {
    you.clock += dt;
    if (you.wait > 0) {
      const beat = Math.floor(you.clock * YOU.beat);
      if (you.t < 1 && beat !== you.beat) { you.beat = beat; const [x, y] = pos(you, you.t); rings.push({ x, y, t: 0, pq: you.pq, big: 2.4 }); }
      you.wait -= dt;
      if (you.wait <= 0 && you.t >= 1) { you.t = 0; you.stop = 0; }
      return;
    }
    you.t += dt * YOU.speed;
    const next = YOU.stops[you.stop];
    if (next && you.t >= next[0]) { you.t = next[0]; you.wait = next[1]; you.stop++; you.clock = 0; you.beat = -1; }
    else if (you.t >= 1) { you.t = 1; you.wait = YOU.gap; }
  }
  // Where the label of the highlighted streak goes: center, width, height.
  function youBox() {
    // Phones get two lines, to the right of the "Browsers" and "Websites" tags.
    const small = W < 680, lines = small ? ['Your connection', you.name] : [`Your connection: ${you.name}`], lh = small ? 14 : 19, h = lines.length * lh + 6;
    const [x, y] = pos(you, you.t), left = small ? 92 : 8;
    ctx.font = `700 ${small ? 11 : 14}px "SF Mono", Menlo, Consolas, monospace`;
    const w = Math.max(...lines.map(l => ctx.measureText(l).width)) + (small ? 12 : 18);
    const below = you.pq && H * 0.17 < h + 20; // no room above the post-quantum exit on a short cover
    return { x: Math.max(left + w / 2, Math.min(W * (small ? 0.64 : 0.68) - w / 2, x)), y: below ? y + h / 2 + 15 : Math.max(h / 2 + 3, y - h / 2 - 15), w, h, lh, lines };
  }
  function drawYou() {
    const c = you.t >= 0.55 ? (you.pq ? PQ : CL) : '255,255,255', fade = Math.min(1, you.t * 10, (1 - you.t) * 10);
    if (fade <= 0) return;
    const pulse = you.wait > 0 ? 0.5 + 0.5 * Math.cos(you.clock * YOU.beat * 2 * Math.PI) : 1, [x, y] = pos(you, you.t), q = youBox();
    for (let k = 0; k < 16; k++) {
      const t1 = you.t - k * 0.009, t2 = t1 - 0.009;
      if (t2 < 0) break;
      ctx.strokeStyle = `rgba(${c},${fade * (0.9 - k * 0.055)})`; ctx.lineWidth = 6 - k * 0.3;
      ctx.beginPath(); ctx.moveTo(...pos(you, t1)); ctx.lineTo(...pos(you, t2)); ctx.stroke();
    }
    ctx.fillStyle = `rgba(${c},${fade * (0.15 + 0.3 * pulse)})`; ctx.beginPath(); ctx.arc(x, y, 12 + 5 * pulse, 0, 7); ctx.fill();
    ctx.fillStyle = `rgba(255,255,255,${fade})`; ctx.beginPath(); ctx.arc(x, y, 7, 0, 7); ctx.fill();
    ctx.fillStyle = `rgba(${c},${fade})`; ctx.beginPath(); ctx.arc(x, y, 4.5, 0, 7); ctx.fill();
    ctx.globalAlpha = fade * (0.45 + 0.55 * pulse);
    ctx.fillStyle = '#fff'; ctx.strokeStyle = `rgb(${you.pq ? PQ : CL})`; ctx.lineWidth = 2.5;
    ctx.beginPath(); ctx.roundRect(q.x - q.w / 2, q.y - q.h / 2, q.w, q.h, 4); ctx.fill(); ctx.stroke();
    ctx.globalAlpha = fade;
    ctx.fillStyle = '#13294b'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle'; q.lines.forEach((l, i) => ctx.fillText(l, q.x, q.y + 1 + (i - (q.lines.length - 1) / 2) * q.lh));
    ctx.textBaseline = 'alphabetic'; ctx.globalAlpha = 1;
  }

  function spawn(t = 0) {
    n++;
    // Take turns between the two groups.
    const web = n % 2, k = n >> 1, a = (k * 0.7548776662) % 1;
    const p = { t, pq: Math.random() < MIX, a: web ? 0.56 + 0.44 * a : 0.44 * a, b: (n * 0.5698402910) % 1, v: 0.92 + 0.16 * ((n * 0.3247) % 1) };
    // Label a few streaks. Each label gets its own lane and the same speed, so labels do not overlap.
    const small = W < 680, lanes = web ? (small ? [0.7, 0.97] : [0.69, 0.83, 0.97]) : (small ? [0.02] : [0.04, 0.2, 0.36]);
    if (n % (small ? 15 : 7) === 0) {
      const kind = p.pq ? 'pq' : 'cl';
      p.b = ((named[kind] * 2) % 5) / 4; p.show = 1;
      p.name = NAMES[kind][named[kind]++ % NAMES[kind].length];
      p.a = lanes[named[web ? 'web' : 'browser']++ % lanes.length]; p.v = 1;
    }
    parts.push(p);
  }
  function pos(p, t) {
    const mid = 0.55, yL = L.y + (p.a - 0.5) * L.r * 1.25;
    if (t < mid) { const u = t / mid; return [L.x * u, mix(H * (0.15 + 0.72 * p.a), yL, ease(u))]; }
    const u = (t - mid) / (1 - mid), y1 = H * ((p.pq ? 0.17 : 0.82) + (p.b - 0.5) * 0.25);
    return [mix(L.x, W * (W < 680 ? 0.62 : 0.66), u), mix(yL, y1, ease(u))];
  }
  function draw() {
    ctx.clearRect(0, 0, W, H);
    ctx.lineCap = 'round';
    ctx.lineWidth = 1;
    const path = p => {
      ctx.strokeStyle = `rgba(${p.pq ? PQ : CL},${SOLO ? 0.35 : 0.13})`;
      ctx.beginPath();
      for (let t = 0; t <= 1.001; t += 0.04) { const q = pos(p, t); t ? ctx.lineTo(...q) : ctx.moveTo(...q); }
      ctx.stroke();
    };
    if (SOLO) { if (you) path(you); }
    else for (let i = 0; i < 9; i++) for (const pq of [true, false]) path({ pq, a: i < 4 ? i * 0.147 : 0.56 + (i - 4) * 0.11, b: i / 8 });
    const g = ctx.createRadialGradient(L.x, L.y, L.r * 0.2, L.x, L.y, L.r * 1.5);
    g.addColorStop(0, 'rgba(92,200,255,.20)'); g.addColorStop(1, 'rgba(92,200,255,0)');
    ctx.fillStyle = g; ctx.fillRect(L.x - L.r * 1.5, L.y - L.r * 1.5, L.r * 3, L.r * 3);
    for (const p of parts) {
      const seen = p.t > 0.55, c = seen ? (p.pq ? PQ : CL) : RAW, fade = Math.min(1, p.t * 9, (1 - p.t) * 9);
      const [x, y] = pos(p, p.t);
      for (let k = 0; k < 6; k++) {
        const t1 = p.t - k * 0.009, t2 = p.t - (k + 1) * 0.009;
        if (t2 < 0) break;
        ctx.strokeStyle = `rgba(${c},${fade * (0.75 - k * 0.12)})`; ctx.lineWidth = 3 - k * 0.3;
        ctx.beginPath(); ctx.moveTo(...pos(p, t1)); ctx.lineTo(...pos(p, t2)); ctx.stroke();
      }
      ctx.fillStyle = `rgba(${c},${fade * 0.22})`; ctx.beginPath(); ctx.arc(x, y, 7, 0, 7); ctx.fill();
      ctx.fillStyle = `rgba(${c},${fade})`; ctx.beginPath(); ctx.arc(x, y, 3.2, 0, 7); ctx.fill();
    }
    // Labels stay with their streaks through the sphere. Where two would overlap, the newer one fades out for a moment.
    const small = W < 680, size = small ? 11 : H < 340 ? 12.5 : 14.5, edge = L.x - L.r * 0.707 - 41;
    const taken = [...tags, W > 980 ? [edge - 74, edge, L.y - L.r * 0.707 - 13] : [L.x - 30, L.x + 30, L.y - L.r * 1.31]];
    ctx.font = `600 ${size}px "SF Mono", Menlo, Consolas, monospace`; ctx.textAlign = 'left'; ctx.lineJoin = 'round';
    for (const p of parts) {
      if (!p.name) continue;
      const [x, y0] = pos(p, p.t), y = y0 - 10, w = ctx.measureText(p.name).width, lx = Math.max(8, x - w);
      const hit = taken.some(q => lx < q[1] + 6 && lx + w > q[0] - 6 && Math.abs(y - q[2]) < size + 3);
      p.show = Math.max(0, Math.min(1, p.show + (hit ? -0.12 : 0.06)));
      if (!hit) taken.push([lx, lx + w, y]);
      const fade = p.show * Math.min(1, p.t * 12, (1 - p.t) * 12);
      if (!fade) continue;
      ctx.strokeStyle = `rgba(6,10,32,${fade * 0.9})`; ctx.lineWidth = 5; ctx.strokeText(p.name, lx, y);
      ctx.fillStyle = `rgba(${p.pq ? '140,216,255' : '255,176,120'},${fade})`; ctx.fillText(p.name, lx, y);
    }
    ctx.globalAlpha = 1;
    for (const r of rings) {
      ctx.strokeStyle = `rgba(${r.pq ? PQ : CL},${0.7 * (1 - r.t)})`; ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.arc(r.x, r.y, 4 + 13 * r.t * (r.big || 1), 0, 7); ctx.stroke();
    }
    ctx.fillStyle = '#fff'; ctx.font = `700 ${W > 980 ? 22 : 16}px "TeX Gyre Heros", Helvetica, Arial, sans-serif`;
    if (W > 980) {
      const d = L.r * 0.707, x = L.x - d, y = L.y - d;
      ctx.strokeStyle = '#6cc4f5'; ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.moveTo(x, y); ctx.lineTo(x - 18, y - 18); ctx.lineTo(x - 34, y - 18); ctx.stroke();
      ctx.textAlign = 'right'; ctx.fillText('PQSee', x - 41, y - 10);
    } else { ctx.textAlign = 'center'; ctx.fillText('PQSee', L.x, L.y - L.r * 1.31); }
    if (you) drawYou();
  }
  function step(dt) {
    if (!SOLO) due += dt * RATE;
    while (due >= 1) { due--; spawn(); }
    for (const p of parts) {
      const was = p.t; p.t += dt * SPEED * p.v * (was < 0.55 ? 1 : SLOW);
      if (was < 0.55 && p.t >= 0.55) { const [x, y] = pos(p, 0.55); rings.push({ x, y, t: 0, pq: p.pq }); seen.push(p.pq); }
    }
    seen = seen.slice(-WINDOW); tick += dt;
    if (tick > 0.4 && seen.length) {
      tick = 0;
      const share = Math.round(100 * seen.filter(Boolean).length / seen.length);
      outPq.textContent = `${share}%`; outCl.textContent = `${100 - share}%`;
    }
    if (you) stepYou(dt);
    for (const r of rings) r.t += dt * (r.big ? 1.1 : 1.9);
    parts = parts.filter(p => p.t < 1); rings = rings.filter(r => r.t < 1);
  }
  function frame(now) {
    const dt = Math.min(0.05, (now - last) / 1000 || 0); last = now;
    step(dt * PACE); draw(); raf = requestAnimationFrame(frame);
  }
  function run() {
    cancelAnimationFrame(raf);
    if (!paused && visible) { last = performance.now(); raf = requestAnimationFrame(frame); }
  }
  function reset() { parts = []; rings = []; seen = []; named = { pq: 0, cl: 0, web: 0, browser: 0 }; n = 0; due = 0; for (let i = 0; i < 340; i++) step(1 / 40); draw(); }
  function size() {
    const r = cv.getBoundingClientRect(), d = Math.min(2, devicePixelRatio || 1);
    W = r.width; H = r.height; cv.width = W * d; cv.height = H * d; ctx.setTransform(d, 0, 0, d, 0, 0); rings = [];
    // Text on the cover that labels must not cover: left, right, baseline.
    tags = [...fig.querySelectorAll('.flow-in, .flow-pause')].map(e => { const q = e.getBoundingClientRect(); return [q.left - r.left, q.right - r.left, (q.top + q.bottom) / 2 - r.top + 5]; });
    const k = sphere.offsetHeight / IMG.h;
    L = { x: sphere.offsetLeft + IMG.x * k, y: sphere.offsetTop + IMG.y * k, r: IMG.r * k };
    draw();
  }
  const btn = document.getElementById('flowPause');
  const setPaused = v => { paused = v; btn.textContent = v ? 'Play' : 'Pause'; fig.classList.toggle('paused', v); run(); };
  btn.addEventListener('click', () => setPaused(!paused));
  new ResizeObserver(size).observe(cv);
  new IntersectionObserver(e => { visible = e[0].isIntersecting; run(); }).observe(cv);
  size(); reset(); setPaused(false);
})();

/* Sovereign lookup */
(() => {
  'use strict';
  const box = document.getElementById('sovFind'), out = document.getElementById('sovCount');
  if (!box) return;
  const rows = [...document.querySelectorAll('#sovTable tbody tr')].map(tr => [tr, tr.textContent.toLowerCase()]);
  box.addEventListener('input', () => {
    const words = box.value.toLowerCase().split(/\s+/).filter(Boolean);
    let n = 0;
    for (const [tr, text] of rows) { const hit = words.every(w => text.includes(w)); tr.hidden = !hit; n += hit; }
    out.textContent = `${n} of ${rows.length}`;
  });
})();

/* Visitor's own connection, read from connection.php on this server */
(() => {
  'use strict';
  const box = document.getElementById('conn'), title = document.getElementById('connTitle'), text = document.getElementById('connText');
  const SOURCE = new URL('../connection.php', document.currentScript.src); // the same file for all pages
  const HERE = 'Your connection to this page (illinois.edu)';
  // Strings and nodes; a one-item array becomes code.
  const show = (state, head, parts) => {
    box.classList.toggle('pqc', state === 'pqc'); box.classList.toggle('classical', state === 'classical');
    title.textContent = head;
    text.replaceChildren(...parts.map(p => { if (!Array.isArray(p)) return p; const c = document.createElement('code'); c.textContent = p[0]; return c; }));
  };
  // The drawing: browser and server exchange messages under the agreed algorithm.
  const wire = (kind, algo, suite) => {
    document.getElementById('wireKind').textContent = kind;
    document.getElementById('wireAlgo').textContent = algo;
    document.getElementById('wireSuite').textContent = suite;
    document.getElementById('connWire').hidden = false;
  };
  show('', 'Checking your connection to this page (illinois.edu)', ['This takes a moment.']);
  const unknown = () => show('', `${HERE} could not be checked`, ['The server did not report which key exchange the connection uses.']);
  fetch(SOURCE, { cache: 'no-store', credentials: 'omit' })
    .then(r => (r.ok ? r.json() : Promise.reject(new Error(r.status))))
    .then(d => {
      const tls = String(d.protocol || '').replace(/^TLSv/, 'TLS ');
      // The TLS 1.3 suite covers only encryption and hashing; TLS 1.2 names start with the key exchange.
      const curve = tls === 'TLS 1.3' || /^ECDHE/.test(d.cipher), sigPq = /ml-?dsa|slh-?dsa|falcon/i.test(d.cert_sig);
      const rest = [
        ...(tls ? [` over ${tls}`] : []),
        ...(d.cipher ? [', with the cipher suite ', [d.cipher]] : []), '.',
        ...(d.cert_sig ? [` The certificate has a ${sigPq ? 'post-quantum' : 'classical'} signature, `, [d.cert_sig], '.'] : [])
      ];
      if (d.kex === 'pqc') show('pqc', `${HERE} uses post-quantum key exchange`, ['Your browser and this server agreed on ', [d.group], ...rest]);
      else if (d.kex === 'classical') show('classical', `${HERE} uses classical cryptography`, [
        'Your browser and this server agreed on ', ...(d.group ? [[d.group], ', a classical key exchange,'] : [curve ? 'elliptic-curve Diffie-Hellman (ECDHE) key exchange' : 'a classical key exchange']), ...rest,
        ...(d.server_pqc === false ? [' The server does not support post-quantum key exchange yet, so all visitors get this result. It does not tell you whether your browser supports it.'] : [])]);
      else unknown();
      if (d.kex === 'pqc' || d.kex === 'classical') {
        document.dispatchEvent(new CustomEvent('pq-connection', { detail: { pq: d.kex === 'pqc', name: d.group || (curve ? 'ECDHE' : d.cipher.split('-')[0]) } }));
        wire(d.kex === 'pqc' ? 'Post-quantum key exchange' : 'Classical key exchange', d.group || (curve ? 'ECDHE' : d.cipher.split('-')[0]), d.cipher);
      }
    })
    .catch(unknown);
})();

/* On narrow screens the map scrolls sideways. Start at East Asia. */
(() => {
  const box = document.querySelector('#sovereign-map .scroll');
  if (box) box.scrollLeft = (box.scrollWidth - box.clientWidth) * 0.53;
})();
