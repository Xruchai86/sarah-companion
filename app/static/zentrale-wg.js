/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The central: one more device for a WireGuard tunnel. Its key is made here, in this browser, and stays here: the firewall and the SC Manager only ever
   get the public half. What the device needs is shown once, as a file and as a picture for its camera. The entry itself goes the way of every change:
   draft, check, release, trial, way back. ZentraleWg holds the thinking without a page: X25519 (RFC 7748), the QR code (ISO 18004, bytes, level L), the
   next free address. companion/tests/test_wgdevice.py, e2e_bereiche.py */
window.ZentraleWg = (Z, H) => {
  'use strict';
  const {S, esc, b} = Z, T = window.ZentraleWg, NEW = () => ({fw: '', tun: '', name: '', at: '', addr: '', dns: '', nets: 'all', own: '', bad: {}, err: '', done: null, typed: {}, fits: {}, keys: {}});      /* what was shown before is asked for again */
  const V = Object.assign(NEW(), {tm: 0}), page = () => H.cur(), able = () => H.able(page()).filter(f => !H.live(f.id));
  const rows = () => ((V.fits[V.fw] || {things: {}}).things.wg_server || {rows: {}}).rows, srv = () => rows()[V.tun], ready = () => !!(V.fits[V.fw] && T.THINGS.every(t => V.fits[V.fw].things[t]));

  async function load() {
    clearTimeout(V.tm); if (!page() || !S.r || V.done) return; if (H.dev) { V.fw = H.dev.fw; V.tun = H.dev.tun; H.dev = null; }      /* from the page of tunnels */
    const A = able(); if (!A.some(f => f.id === V.fw)) { V.fw = A.some(f => f.id === H.first()) ? H.first() : (A[0] || {}).id || ''; V.tun = ''; }
    if (!V.fw) return;
    const x = H.one(V.fw); let more = false;
    if (x.look) more = true;
    else if (!x.err) {
      if (T.THINGS.some(t => !(x.have || {})[t])) { await H.quiet('ask', {fw: [V.fw], things: T.THINGS}); more = true; }
      else { const k = JSON.stringify([T.THINGS.map(t => x.have[t]), x.rev]); if (V.keys[V.fw] !== k) { const j = await H.quiet('get', {fw: V.fw, things: T.THINGS}); if (j && j.fit) { V.fits[V.fw] = j.fit; V.keys[V.fw] = k; fill(); } } }
    }
    Z.draw(); if (more) V.tm = setTimeout(Z.load, 600);
  }
  function fill() {
    const L = Object.keys(rows()); if (!L.includes(V.tun)) V.tun = L[0] || '';
    const s = srv(); if (!s) return;
    if (!V.typed.addr) V.addr = T.free(s, V.tun, V.fits[V.fw].things.wg_client.rows, drafted());
    if (!V.typed.at) V.at = s.endpoint || '';
    if (!V.typed.dns) V.dns = s.peer_dns || '';
    if (!V.typed.nets) V.nets = !s.allowed_ips || /(^|,)\s*0\.0\.0\.0\/0/.test(s.allowed_ips) ? 'all' : 'some';
  }
  /* devices that wait in the draft have their address already */
  const drafted = () => Object.values(V.fits[V.fw].things.wg_client.draft || {}).map(d => (d.data || {}).tunneladdress || '');

  const inp = (k, label, v, say, hold) => `<label class="fld"><span>${label}</span><input id="w-${k}" data-w="${k}" value="${esc(v)}" placeholder="${hold || ''}" maxlength="200" autocomplete="off" autocapitalize="off" spellcheck="false">${say ? `<small>${say}</small>` : ''}${V.bad[k] ? `<small class="err" role="alert">${esc(V.bad[k])}</small>` : ''}</label>`;
  function done() {
    const d = V.done;
    return `<section class="card"><h2>${esc(d.name)} ist vorbereitet</h2><p>Scanne das Bild mit der WireGuard-App auf dem Gerät, oder lade die Datei und öffne sie dort. Beides gibt es nur jetzt: Der private Schlüssel ist in diesem Browser entstanden und wird nirgends gespeichert.</p>
      <div class="wgq">${d.qr}<pre class="wgc" tabindex="0" aria-label="Einstellungen für das Gerät">${esc(d.text)}</pre></div>
      <div class="tools foot">${b('wgfile', 'Datei laden', '')}${b('wgout', 'Zum Entwurf', 'main')}</div><p class="small">Verbinden kann sich das Gerät erst, wenn du die Änderung im Entwurf freigegeben hast.</p></section>`;
  }
  function body() {
    if (V.done) return done();
    const A = able(), L = Object.entries(rows());
    if (!A.length) return '<p class="note">Dort wird gerade etwas übertragen. Danach geht es hier weiter.</p>';
    const pick = A.length > 1 ? H.chips('wgfw', H.list(), i => V.fw === i, f => H.live(f.id) ? 'Wird gerade übertragen' : '', page()) : '';
    if (!ready()) return pick + `<section class="card mt">${H.one(V.fw).err ? `<p class="err" role="alert">Die Firewall konnte das nicht liefern.</p><div class="tools">${b('breload', 'Noch einmal', 'main', V.fw)}</div>` : '<p role="status">Die Firewall zeigt gerade ihren Stand.</p>'}</section>`;
    if (!L.length) return pick + '<section class="card mt"><h2>Dort gibt es noch keinen Tunnel</h2><p>Lege zuerst unter WireGuard einen an.</p></section>';
    return `${pick}<section class="card mt"><h2>Welches Gerät?</h2>${inp('name', 'Name', V.name, '', 'Handy')}
      ${L.length > 1 ? `<label class="fld"><span>Tunnel</span><select id="w-tun" data-w="tun">${L.map(([i, r]) => `<option value="${esc(i)}"${i === V.tun ? ' selected' : ''}>${esc(r.name)}</option>`).join('')}</select></label>` : ''}
      ${inp('at', 'Unter welcher Adresse ist die Firewall von außen erreichbar?', V.at, `Ein Name oder eine IP-Adresse. Der Port ${esc(srv().port || '')} kommt von selbst dazu`, 'vpn.example.de')}
      ${inp('addr', 'Adresse des Geräts im Tunnel', V.addr, 'Die nächste freie ist schon eingetragen')}
      ${inp('dns', 'DNS-Server für das Gerät', V.dns, 'Leer heißt: Es behält seinen eigenen')}</section>
      <section class="card mt"><h2>Was geht durch den Tunnel?</h2><div class="mc" role="group" aria-label="Was geht durch den Tunnel?"><button data-a="wgnets" data-v="all" aria-pressed="${V.nets === 'all'}"><b>Alles</b><small>Auch das Internet, geschützt durch diese Firewall</small></button><button data-a="wgnets" data-v="some" aria-pressed="${V.nets === 'some'}"><b>Nur bestimmte Netze</b><small>Der Rest geht direkt ins Internet</small></button></div>
      ${V.nets === 'some' ? inp('own', 'Netze', V.own || (srv().allowed_ips || ''), 'Mit Komma getrennt', '192.168.1.0/24') : ''}
      ${V.err ? `<p class="err" role="alert">${esc(V.err)}</p>` : ''}<div class="tools foot">${b('wgmake', 'Gerät anlegen', 'main')}</div></section>`;
  }

  const A = {
    wgfw: v => { V.fw = v; V.tun = ''; V.typed = {}; V.bad = {}; return load(); }, wgnets: v => { V.nets = v; V.typed.nets = true; },
    async wgmake() {
      if (!ready() || !srv()) return;
      const s = srv(), o = Object.assign({}, V, {name: V.name.trim(), own: V.own || s.allowed_ips || ''}), C = V.fits[V.fw].things.wg_client; V.err = '';
      V.bad = T.check(o, s, Object.assign({}, C.rows, Object.fromEntries(Object.entries(C.draft || {}).filter(x => x[1].op === 'add').map(([i, d]) => [i, d.data]))));      /* those that still wait count too */
      if (Object.keys(V.bad).length) { V.err = 'Prüfe die markierten Felder.'; return; }
      const key = T.make(), text = T.config(o, s, key), e = await H.many({[V.fw]: [{thing: 'wg_client', id: '', v: {enabled: '1', name: o.name, pubkey: key.pub, tunneladdress: o.addr.replace(/\s+/g, ''), servers: V.tun}}]});
      if (e) { V.err = e; return; }
      V.done = {name: o.name, text, qr: T.svg(T.qr(text))};
    },
    wgfile: () => { const a = document.createElement('a'), u = URL.createObjectURL(new Blob([V.done.text], {type: 'application/octet-stream'})); a.href = u; a.download = (V.done.name.replace(/[^A-Za-z0-9_=+.-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 15) || 'wg') + '.conf'; a.click(); setTimeout(() => URL.revokeObjectURL(u), 2000); },
    wgout: () => { Object.assign(V, NEW()); H.out(); }
  };
  document.addEventListener('input', ev => {
    const k = ev.target.dataset && ev.target.dataset.w; if (!k) return;
    V[k] = ev.target.value; V.typed[k] = ev.target.value !== ''; delete V.bad[k]; V.err = ''; if (k === 'tun') { V.typed = {}; fill(); Z.draw(); }
  });
  return {A, body, load, enter: () => { Object.assign(V, NEW()); }};
};

/* the thinking, without a page: node can run it */
(() => {
  'use strict';
  const T = window.ZentraleWg, P = (1n << 255n) - 19n, mod = x => ((x % P) + P) % P, pow = (x, e) => { let r = 1n; for (x = mod(x); e; e >>= 1n) { if (e & 1n) r = r * x % P; x = x * x % P; } return r; };
  const num = B => B.reduceRight((n, x) => (n << 8n) | BigInt(x), 0n), B64 = B => btoa(String.fromCharCode(...B)), list = v => (v || '').split(',').map(x => x.trim()).filter(Boolean);
  const V4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
  /* an address -> [bits of its family, its number] or null */
  function ip(s) {
    if (V4.test(s)) return [32, s.split('.').reduce((n, x) => n * 256n + BigInt(x), 0n)];
    if (!/^[0-9a-f:]+$/i.test(s) || s.split('::').length > 2 || !s.includes(':') || /:::/.test(s)) return null;
    const [a, z] = s.split('::').map(x => x ? x.split(':') : []), n = a.length + (z || []).length; if (z ? n > 7 : n !== 8) return null;
    const W = z ? [...a, ...Array(8 - n).fill('0'), ...z] : a; return W.every(w => /^[0-9a-f]{1,4}$/i.test(w)) ? [128, W.reduce((r, w) => (r << 16n) | BigInt('0x' + w), 0n)] : null;
  }
  const net = s => { const [a, m, x] = s.split('/'), i = ip(a || ''); if (!i || x !== undefined || (m !== undefined && !/^\d{1,3}$/.test(m))) return null; const b = m === undefined ? i[0] : Number(m); return b <= i[0] ? {fam: i[0], n: i[1], bits: b} : null; };
  const say = (fam, n) => fam === 32 ? [24n, 16n, 8n, 0n].map(s => String((n >> s) & 255n)).join('.') : Array.from({length: 8}, (_, k) => ((n >> BigInt(112 - 16 * k)) & 65535n).toString(16)).join(':').replace(/(^|:)0(:0)+(:|$)/, '::');
  Object.assign(T, {
    THINGS: ['wg_server', 'wg_client'],
    /* k times the point u (32 bytes, little end first) */
    mult(k, u) {
      const K = Uint8Array.from(k); K[0] &= 248; K[31] = (K[31] & 127) | 64; const n = num(K), x = mod(num(u) & ((1n << 255n) - 1n)); let a = 1n, c = 0n, d = x, e = 1n, sw = 0n;
      for (let t = 254n; t >= 0n; t--) {
        const bit = (n >> t) & 1n; if (sw ^ bit) { [a, d] = [d, a]; [c, e] = [e, c]; } sw = bit;
        const A = mod(a + c), AA = A * A % P, B = mod(a - c), BB = B * B % P, E = mod(AA - BB), DA = mod(d - e) * A % P, CB = mod(d + e) * B % P;
        d = pow(DA + CB, 2n); e = x * pow(DA - CB, 2n) % P; a = AA * BB % P; c = E * mod(AA + 121665n * E) % P;
      }
      if (sw) { [a, d] = [d, a]; [c, e] = [e, c]; }
      let r = a * pow(c, P - 2n) % P; return Uint8Array.from({length: 32}, () => { const y = Number(r & 255n); r >>= 8n; return y; });
    },
    make() { const k = crypto.getRandomValues(new Uint8Array(32)); k[0] &= 248; k[31] = (k[31] & 127) | 64; return {priv: B64(k), pub: B64(T.mult(k, Uint8Array.from({length: 32}, (_, i) => i ? 0 : 9)))}; },
    /* in every net of the tunnel the first address nobody has */
    free(s, id, clients, more) {
      const used = new Set(), put = v => list(v).forEach(x => { const n = net(x); if (n) used.add(n.fam + ' ' + n.n); }); put(s.tunneladdress); Object.values(clients).forEach(c => put(c.tunneladdress)); (more || []).forEach(put);
      const fams = new Set(), out = [];
      list(s.tunneladdress).forEach(x => { const n = net(x); if (!n || fams.has(n.fam) || n.bits > n.fam - 2) return; const h = BigInt(n.fam - n.bits), lo = (n.n >> h) << h, hi = lo + (1n << h) - 1n; for (let a = lo + 1n, k = 0; a < hi && k < 70000; a++, k++) if (!used.has(n.fam + ' ' + a)) { fams.add(n.fam); out.push(say(n.fam, a) + '/' + n.fam); return; } });
      return out.join(',');
    },
    check(o, s, clients) {
      const e = {}, A = list(o.addr).map(net), host = o.at.trim().replace(/^\[(.*)\]$/, '$1');
      if (!/^[A-Za-z0-9._-]{1,64}$/.test(o.name)) e.name = 'Buchstaben, Ziffern, Punkt, Strich und Unterstrich, keine Leerzeichen'; else if (Object.values(clients).some(c => c.name === o.name)) e.name = 'Diesen Namen gibt es dort schon';
      if (!ip(host) && !(/^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(host) && !/^[\d.]+$/.test(host))) e.at = 'Ein Name oder eine IP-Adresse, ohne Port';
      if (!A.length || A.some(n => !n || n.bits !== n.fam)) e.addr = 'Eine einzelne Adresse, zum Beispiel 10.10.10.2/32';
      else if (A.some(n => [s, ...Object.values(clients)].some(c => list(c.tunneladdress).some(x => { const m = net(x); return m && m.fam === n.fam && m.n === n.n; })))) e.addr = 'Diese Adresse ist schon vergeben';
      else if (A.some(n => !list(s.tunneladdress).some(x => { const m = net(x), h = m && BigInt(m.fam - m.bits); return m && m.fam === n.fam && m.n >> h === n.n >> h; }))) e.addr = 'Liegt nicht im Netz des Tunnels';
      if (list(o.dns).some(x => !ip(x))) e.dns = 'Eine oder mehrere IP-Adressen';
      if (o.nets === 'some' && (!list(o.own).length || list(o.own).some(x => !net(x)))) e.own = 'Zum Beispiel 192.168.1.0/24';
      if (!s.pubkey || !s.port) e.at = 'Dieser Tunnel hat noch keinen Port oder Schlüssel';
      return e;
    },
    config(o, s, key) {
      const host = o.at.trim().replace(/^\[(.*)\]$/, '$1'), nets = o.nets === 'all' ? '0.0.0.0/0, ::/0' : list(o.own).join(', ');
      return ['[Interface]', 'PrivateKey = ' + key.priv, 'Address = ' + list(o.addr).join(', '), ...(list(o.dns).length ? ['DNS = ' + list(o.dns).join(', ')] : []), ...(/^\d+$/.test(s.mtu || '') ? ['MTU = ' + s.mtu] : []), '',
        '[Peer]', 'PublicKey = ' + s.pubkey, 'AllowedIPs = ' + nets, `Endpoint = ${host.includes(':') ? `[${host}]` : host}:${s.port}`, 'PersistentKeepalive = 25', ''].join('\n');
    },
    /* text -> rows of 0 and 1, versions 1 to 20 */
    qr(text) {
      const D = [...new TextEncoder().encode(text)], EC = [7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28], BL = [1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8];
      const raw = v => { let n = (16 * v + 128) * v + 64; if (v > 1) { const a = Math.floor(v / 7) + 2; n -= (25 * a - 10) * a - 55; if (v > 6) n -= 36; } return Math.floor(n / 8); }, room = v => raw(v) - EC[v - 1] * BL[v - 1];
      let v = 1; while (v < 21 && room(v) < D.length + (v < 10 ? 2 : 3)) v++; if (v > 20) return null;
      const bits = [], add = (x, n) => { for (let i = n - 1; i >= 0; i--) bits.push((x >> i) & 1); }; add(4, 4); add(D.length, v < 10 ? 8 : 16); D.forEach(x => add(x, 8)); add(0, Math.min(4, room(v) * 8 - bits.length)); while (bits.length % 8) bits.push(0);
      const C = []; for (let i = 0; i < bits.length; i += 8) C.push(parseInt(bits.slice(i, i + 8).join(''), 2)); for (let p = 236; C.length < room(v); p ^= 253) C.push(p);
      const mul = (x, y) => { let z = 0; for (let i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >> 7) * 285); z ^= ((y >> i) & 1) * x; } return z; }, ec = EC[v - 1], nb = BL[v - 1];
      let G = Array(ec).fill(0), root = 1; G[ec - 1] = 1; for (let i = 0; i < ec; i++) { for (let j = 0; j < ec; j++) { G[j] = mul(G[j], root); if (j + 1 < ec) G[j] ^= G[j + 1]; } root = mul(root, 2); }
      const short = nb - raw(v) % nb, len = Math.floor(raw(v) / nb), B = []; let at = 0;
      for (let i = 0; i < nb; i++) { const d = C.slice(at, at += len - ec + (i < short ? 0 : 1)); let r = Array(ec).fill(0); d.forEach(x => { const f = x ^ r.shift(); r.push(0); r = r.map((y, k) => y ^ mul(G[k], f)); }); B.push([d, r]); }
      const all = []; for (let i = 0; i <= len - ec; i++) B.forEach(([d]) => { if (i < d.length) all.push(d[i]); }); for (let i = 0; i < ec; i++) B.forEach(([, r]) => all.push(r[i]));
      const n = 17 + 4 * v, M = Array.from({length: n}, () => Array(n).fill(0)), F = Array.from({length: n}, () => Array(n).fill(false)), put = (x, y, k) => { M[y][x] = k ? 1 : 0; F[y][x] = true; };
      for (let i = 0; i < n; i++) { put(6, i, i % 2 === 0); put(i, 6, i % 2 === 0); }
      [[3, 3], [n - 4, 3], [3, n - 4]].forEach(([cx, cy]) => { for (let y = -4; y < 5; y++) for (let x = -4; x < 5; x++) { const d = Math.max(Math.abs(x), Math.abs(y)); if (cx + x >= 0 && cx + x < n && cy + y >= 0 && cy + y < n) put(cx + x, cy + y, d !== 2 && d !== 4); } });
      const na = v === 1 ? 0 : Math.floor(v / 7) + 2, step = na ? Math.floor((v * 8 + na * 3 + 5) / (na * 4 - 4)) * 2 : 0, AP = na ? [6, ...Array.from({length: na - 1}, (_, i) => n - 7 - (na - 2 - i) * step)] : [];
      AP.forEach((cx, i) => AP.forEach((cy, j) => { if ((i === 0 && j === 0) || (i === 0 && j === na - 1) || (i === na - 1 && j === 0)) return; for (let y = -2; y < 3; y++) for (let x = -2; x < 3; x++) put(cx + x, cy + y, Math.max(Math.abs(x), Math.abs(y)) !== 1); }));
      const form = m => { let r = 8 | m; for (let i = 0; i < 10; i++) r = (r << 1) ^ ((r >> 9) * 1335); const w = ((8 | m) << 10 | r) ^ 21522, g = i => (w >> i) & 1;
        for (let i = 0; i < 6; i++) put(8, i, g(i)); put(8, 7, g(6)); put(8, 8, g(7)); put(7, 8, g(8)); for (let i = 9; i < 15; i++) put(14 - i, 8, g(i)); for (let i = 0; i < 8; i++) put(n - 1 - i, 8, g(i)); for (let i = 8; i < 15; i++) put(8, n - 15 + i, g(i)); put(8, n - 8, 1); };
      form(0); if (v > 6) { let r = v; for (let i = 0; i < 12; i++) r = (r << 1) ^ ((r >> 11) * 7973); const w = v << 12 | r; for (let i = 0; i < 18; i++) { const a = n - 11 + i % 3, c = Math.floor(i / 3); put(a, c, (w >> i) & 1); put(c, a, (w >> i) & 1); } }
      let k = 0; for (let r = n - 1; r > 0; r -= 2) { if (r === 6) r = 5; for (let q = 0; q < n; q++) for (let j = 0; j < 2; j++) { const x = r - j, y = ((r + 1) & 2) === 0 ? n - 1 - q : q; if (!F[y][x] && k < all.length * 8) { M[y][x] = (all[k >> 3] >> (7 - (k & 7))) & 1; k++; } } }
      const masks = [(x, y) => (x + y) % 2, (x, y) => y % 2, x => x % 3, (x, y) => (x + y) % 3, (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2, (x, y) => x * y % 2 + x * y % 3, (x, y) => (x * y % 2 + x * y % 3) % 2, (x, y) => ((x + y) % 2 + x * y % 3) % 2];
      const flip = m => { for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (!F[y][x] && masks[m](x, y) === 0) M[y][x] ^= 1; };
      const bad = () => { let p = 0, dark = 0; const L = [...M, ...M.map((_, x) => M.map(r => r[x]))].map(r => r.join('')); L.forEach(s => { (s.match(/0{5,}|1{5,}/g) || []).forEach(x => { p += x.length - 2; }); for (let i = 0; i < n - 10; i++) { const w = s.substr(i, 11); if (w === '10111010000' || w === '00001011101') p += 40; } });
        for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) { dark += M[y][x]; if (y < n - 1 && x < n - 1 && M[y][x] === M[y][x + 1] && M[y][x] === M[y + 1][x] && M[y][x] === M[y + 1][x + 1]) p += 3; } return p + Math.floor(Math.abs(dark * 20 / (n * n) - 10)) * 10; };
      let best = 0, low = Infinity; for (let m = 0; m < 8; m++) { flip(m); form(m); const p = bad(); if (p < low) { low = p; best = m; } flip(m); }
      flip(best); form(best); return M;
    },
    svg: M => !M ? '' : `<svg class="wgp" viewBox="0 0 ${M.length + 8} ${M.length + 8}" role="img" aria-label="Bild für die Kamera des Geräts" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/><path fill="#000" d="${M.flatMap((r, y) => r.map((x, i) => x ? `M${i + 4} ${y + 4}h1v1h-1z` : '')).join('')}"/></svg>`
  });
  window.ZentraleSeiten = window.ZentraleSeiten || [];
  window.ZentraleSeiten.push({id: 'wgdev', area: 'vpn', name: 'Gerät für WireGuard', say: 'Ein Handy oder einen Rechner in den Tunnel aufnehmen, mit Bild zum Scannen. Der private Schlüssel bleibt auf dem Gerät.', flow: true, things: T.THINGS});
})();
