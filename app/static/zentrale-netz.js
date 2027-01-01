/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The central: a new network in one go, for one firewall or several. VLAN, interface with its address, DHCP, zone and rules go into the draft together
   (app/areas.py many) and from there the way of every change: check, release, trial, way back. Where the owner of a firewall has not agreed to one of the
   areas, that part is left out and the page says so. ZentraleNetz.plan() is what goes out; test/t_centralbridge.py part d gives it to a real OPNsense.
   tests/e2e_bereiche.py */
window.ZentraleNetz = (Z, H) => {
  'use strict';
  const {S, esc, b, fw} = Z, T = window.ZentraleNetz, NEW = () => ({fw: [], per: {}, name: '', kind: 'vlan', tag: '', dhcp: true, inet: true, dns: true, zones: [], err: '', bad: {}});
  const V = Object.assign(NEW(), {fits: {}, keys: {}, tm: 0}), $ = i => document.getElementById(i), name = i => esc((fw(i) || {}).name || '');
  const page = () => H.cur(), able = () => H.able(page()).filter(f => !H.live(f.id)), F = () => V.fw.filter(i => able().some(f => f.id === i));
  const may = i => { const A = H.one(i).allow || []; return {dhcp: A.includes('dns'), zone: A.includes('deck_net'), rules: A.includes('edit'), fw: A.includes('fw')}; };
  const need = i => { const m = may(i), C = H.one(i).cat || []; return ['vlan', 'interface'].concat(m.dhcp ? T.DHCP : [], m.zone ? ['deck.zones'] : [], m.zone && m.rules ? ['deck.rule'] : [], m.fw ? ['filter'] : []).filter(t => !C.length || C.some(c => c[0] === t)); };

  async function load() {
    clearTimeout(V.tm); if (page() == null || !page().flow || !S.r) return;
    const A = able(); if (!F().length && A.length) V.fw = [A.some(f => f.id === H.first()) ? H.first() : A[0].id];
    let more = false;
    for (const i of F()) {
      const x = H.one(i), N = need(i);
      if (x.look) { more = true; continue; }
      if (x.err) continue;
      if (N.some(t => !(x.have || {})[t])) { await H.quiet('ask', {fw: [i], things: N}); more = true; continue; }
      const k = JSON.stringify([N.map(t => x.have[t]), x.rev]);
      if (V.keys[i] !== k) { const j = await H.quiet('get', {fw: i, things: N}); if (j && j.fit) { V.fits[i] = j.fit; V.keys[i] = k; first(i); } }
    }
    Z.draw(); if (more) V.tm = setTimeout(Z.load, 600);
  }
  const ready = i => !!V.fits[i] && need(i).every(t => V.fits[i].things[t]), per = i => V.per[i] || (V.per[i] = {nic: '', ip: '', from: '', to: ''});
  /* the card the home network hangs on is the usual one for a VLAN; the address is one no interface there has yet */
  function first(i) {
    const f = V.fits[i].things, p = per(i), lan = (f.interface.rows.lan || {}).if, O = nics(i).map(o => o[0]);
    if (!O.includes(p.nic)) p.nic = O.includes(lan) && V.kind === 'vlan' ? lan : O.length === 1 ? O[0] : '';
    if (!p.typed) { p.ip = T.free(f.interface.rows, Number(V.tag)); range(p); }
  }
  const nics = i => { const f = V.fits[i].things, used = Object.values(f.interface.rows).map(r => r.if); return (V.kind === 'vlan' ? f.vlan.options.if || [] : (f.interface.options.if || []).filter(o => !used.includes(o[0]) && o[0][0] !== '{')).filter(o => o[0]); };
  const range = p => { const r = T.range(p.ip); p.from = r ? r[0] : ''; p.to = r ? r[1] : ''; };
  const again = () => F().filter(ready).forEach(first);

  // ---------------------------------------------------------------- what it looks like
  const inp = (k, i, label, v, o = {}) => `<label class="fld"><span>${label}</span><input id="n-${k}${i}" data-n="${k}" data-i="${i}" value="${esc(v)}" ${o.num ? 'inputmode="numeric" ' : ''}placeholder="${o.hold || ''}" maxlength="60" autocomplete="off" autocapitalize="off" spellcheck="false">${o.say ? `<small>${o.say}</small>` : ''}${V.bad[k + i] ? `<small class="err" role="alert">${esc(V.bad[k + i])}</small>` : ''}</label>`;
  const yes = (k, on, t, say) => `<button class="opt" data-a="nyes" data-v="${k}" aria-pressed="${on}"><b>${t}</b><span>${say}</span></button>`;
  function one(i) {
    if (!ready(i)) return `<section class="card mt"><h2>${name(i)}</h2>${H.one(i).err ? `<p class="err" role="alert">Die Firewall konnte das nicht liefern.</p><div class="tools">${b('breload', 'Noch einmal', 'main', i)}</div>` : '<p role="status">Die Firewall zeigt gerade ihren Stand.</p>'}</section>`;
    const p = per(i), O = nics(i), m = may(i), f = V.fits[i].things, w = T.way(f), hint = [];
    if (V.dhcp && !m.dhcp) hint.push('Dort ist „DNS und DHCP“ nicht erlaubt. Geräte bekommen keine Adresse von selbst.');
    if (V.dhcp && m.dhcp) hint.push(T.dhcpSays(f));
    if (w === 'none') hint.push(!m.zone && !m.fw ? 'Dort sind weder „Zonen und Netze“ noch „Firewall“ erlaubt. Ohne Regeln kommt aus dem neuen Netz niemand heraus.' : 'Dort ist „Regeln“ nicht erlaubt. Ohne Regeln kommt aus dem neuen Netz niemand heraus.');
    if (w === 'opn') hint.push('SC Deck führt dort noch keine Zonen. Die Regeln kommen in die Firewall von OPNsense.');
    return `<section class="card mt"><h2>${name(i)}</h2>
      <label class="fld"><span>${V.kind === 'vlan' ? 'Karte, über die das VLAN läuft' : 'Freie Karte'}</span><select id="n-nic${i}" data-n="nic" data-i="${i}">${O.some(o => o[0] === p.nic) ? '' : `<option value="">${O.length ? 'Bitte wählen' : 'Keine da'}</option>`}${O.map(o => `<option value="${esc(o[0])}"${o[0] === p.nic ? ' selected' : ''}>${esc(o[1] || o[0])}</option>`).join('')}</select>${V.bad['nic' + i] ? `<small class="err" role="alert">${esc(V.bad['nic' + i])}</small>` : ''}</label>
      ${inp('ip', i, 'Adresse der Firewall in diesem Netz', p.ip, {hold: '192.168.30.1/24', say: 'Mit der Größe des Netzes, zum Beispiel /24 für 254 Adressen'})}
      ${V.dhcp && m.dhcp ? `<div class="anf">${inp('from', i, 'Geräte bekommen Adressen von', p.from)}${inp('to', i, 'bis', p.to)}</div>` : ''}
      ${hint.map(h => `<p class="small">${esc(h)}</p>`).join('')}</section>`;
  }
  function body() {
    const L = H.list(), A = H.able(page()), I = F();
    if (!A.filter(f => !H.live(f.id)).length) return '<p class="note">Dort wird gerade etwas übertragen. Danach geht es hier weiter.</p>';
    const zones = {}; I.filter(ready).forEach(i => { if (T.way(V.fits[i].things) === 'deck') T.zones(V.fits[i].things).forEach(z => { if (z.kind === 'internal') (zones[z.name] = zones[z.name] || []).push(i); }); });
    return `<section class="card"><h2>Was für ein Netz?</h2>${inp('name', '', 'Name', V.name, {hold: 'Gäste'})}
      <div class="mc" role="group" aria-label="Anschluss"><button data-a="nkind" data-v="vlan" aria-pressed="${V.kind === 'vlan'}"><b>VLAN</b><small>Auf einem vorhandenen Kabel, mit eigener Nummer</small></button><button data-a="nkind" data-v="nic" aria-pressed="${V.kind === 'nic'}"><b>Eigene Karte</b><small>Ein freier Anschluss an der Firewall</small></button></div>
      ${V.kind === 'vlan' ? inp('tag', '', 'VLAN-Nummer', V.tag, {num: true, hold: '30', say: '1 bis 4094. Dieselbe Nummer muss am Switch und am Access Point stehen'}) : ''}
      ${L.length > 1 ? `<h3>Auf welchen Firewalls?</h3>${H.chips('nfw', L, i => V.fw.includes(i), f => H.live(f.id) ? 'Wird gerade übertragen' : '', page())}` : ''}</section>
      ${I.map(one).join('')}
      <section class="card mt"><h2>Was dürfen die Geräte darin?</h2>
      ${yes('dhcp', V.dhcp, 'Adressen von selbst bekommen', 'Die Firewall verteilt sie (DHCP). Ohne das trägst du bei jedem Gerät eine Adresse ein.')}
      ${yes('dns', V.dns, 'Die Firewall nach Namen und Uhrzeit fragen', 'Ohne DNS lassen sich keine Webseiten öffnen.')}
      ${yes('inet', V.inet, 'Ins Internet', 'Alles, was nach außen geht. Einschränken kannst du es danach unter Regeln.')}
      ${Object.keys(zones).length ? `<div class="fld"><span>Auch in diese Zonen</span><div class="mc">${Object.keys(zones).sort().map(z => `<button data-a="nzone" data-v="${esc(z)}" aria-pressed="${V.zones.includes(z)}"><b>${esc(z)}</b>${I.length > 1 && zones[z].length < I.length ? `<small>${zones[z].map(name).join(', ')}</small>` : ''}</button>`).join('')}</div></div>` : ''}
      <p class="small">Alles andere ist gesperrt, auch der Weg in deine übrigen Netze.</p>
      ${V.err ? `<p class="err" role="alert">${esc(V.err)}</p>` : ''}${!I.length ? '<p class="note">Wähle mindestens eine Firewall.</p>' : !I.every(ready) ? '<p class="note" role="status">Weiter geht es, sobald jede gewählte Firewall ihren Stand gezeigt hat.</p>' : `<div class="tools foot">${b('nsave', 'In den Entwurf', 'main')}</div><p class="small">Danach siehst du jede Änderung einzeln. Übertragen wird erst, wenn du es freigibst.</p>`}</section>`;
  }

  // ---------------------------------------------------------------- what the buttons do
  const A = {
    nyes: v => { V[v] = !V[v]; }, nkind: v => { V.kind = v; V.bad = {}; F().forEach(i => { per(i).nic = ''; }); again(); },
    nzone: v => { V.zones = V.zones.includes(v) ? V.zones.filter(z => z !== v) : V.zones.concat(v); },
    nfw: v => { V.fw = V.fw.includes(v) ? V.fw.filter(i => i !== v) : V.fw.concat(v); return load(); },
    async nsave() {
      const I = F(), plan = {}; V.bad = {}; V.err = '';
      if (!I.length || !I.every(ready)) return;
      Object.assign(V.bad, T.check(V)); I.forEach(i => Object.entries(T.checkOne(V, per(i), V.fits[i].things, may(i).dhcp)).forEach(([k, w]) => { V.bad[k + i] = w; }));
      if (Object.keys(V.bad).length) { V.err = 'Prüfe die markierten Felder.'; return; }
      I.forEach(i => { plan[i] = T.plan(V, per(i), V.fits[i].things); });
      const e = await H.many(plan); if (e) { V.err = e; return; }
      Object.assign(V, NEW()); H.out(); Z.toast('Im Entwurf gespeichert');
    }
  };
  document.addEventListener('input', ev => {
    const x = ev.target, k = x.dataset && x.dataset.n; if (!k) return;
    if (x.dataset.i) { const p = per(x.dataset.i); p[k] = x.value.trim(); if (k === 'ip') { p.typed = !!p.ip; range(p); } } else V[k] = k === 'name' ? x.value : x.value.trim();
    delete V.bad[k + (x.dataset.i || '')]; V.err = ''; if (k === 'tag') again(); if (['ip', 'tag', 'nic'].includes(k)) Z.draw();
  });
  return {A, body, load, enter: () => { Object.assign(V, NEW()); }};
};

/* the thinking, without a page: node can run it */
(() => {
  'use strict';
  const T = window.ZentraleNetz, num = ip => ip.split('.').reduce((n, x) => n * 256 + Number(x), 0), ip = n => [24, 16, 8, 0].map(s => Math.floor(n / 2 ** s) % 256).join('.');
  const IP = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
  const net = v => { const m = /^([\d.]+)\/(\d{1,2})$/.exec(v || ''); if (!m || !IP.test(m[1]) || m[2] < 8 || m[2] > 30) return null; const size = 2 ** (32 - m[2]), a = num(m[1]), lo = Math.floor(a / size) * size; return {a, lo, hi: lo + size - 1, size, bits: Number(m[2])}; };
  const nets = rows => Object.entries(rows).map(([k, r]) => [k, net(r.ipaddr)]).filter(x => x[1]), hits = (rows, n) => nets(rows).find(([, m]) => m.lo <= n.hi && n.lo <= m.hi), on = r => r === '1', words = v => (v || '').split(',').filter(Boolean);
  const page = (f, t) => ((f[t] || {}).rows || {})[''] || null, plus = (v, x) => words(v).concat(x).join(',');
  const PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']      /* OPNsense takes one net per rule */;
  Object.assign(T, {
    THINGS: ['vlan', 'interface', 'dhcp_range', 'dnsmasq', 'kea4', 'kea4_subnet', 'unbound', 'deck.zones', 'deck.rule', 'filter'],
    DHCP: ['dhcp_range', 'dnsmasq', 'kea4', 'kea4_subnet', 'unbound'],
    /* an address nobody there has: 192.168.<tag>.1, else the next free one */
    free: (rows, tag) => { const L = [...(tag > 0 && tag < 255 ? [tag] : []), ...Array.from({length: 225}, (_, n) => n + 30)]; const k = L.find(n => !hits(rows, net(`192.168.${n}.1/24`))); return k ? `192.168.${k}.1/24` : ''; },
    /* the upper part of the net, so that fixed addresses below stay free */
    range: v => { const n = net(v); if (!n) return null; let lo = n.lo + (n.size >= 256 ? 100 : Math.ceil(n.size / 3)), hi = n.size >= 256 ? n.lo + 200 : n.hi - 1; if (n.a >= lo && n.a <= hi) { if (n.a - lo > hi - n.a) hi = n.a - 1; else lo = n.a + 1; } return [ip(lo), ip(hi)]; },
    zones: f => Object.entries(((f['deck.zones'] || {}).rows) || {}).map(([id, z]) => ({id, name: z.name, kind: z.kind})),
    /* who decides over the new network there: SC Deck when it has zones, else OPNsense's own rules, or nobody we may change */
    way: f => T.zones(f).length && f['deck.rule'] ? 'deck' : f.filter && !T.zones(f).length ? 'opn' : 'none',
    dhcp: f => { const d = page(f, 'dnsmasq'), k = page(f, 'kea4'); return k && f.kea4_subnet && on(k['general.enabled']) && !(d && on(d.enable) && Object.keys(f.dhcp_range.rows).length) ? 'kea' : d ? 'dnsmasq' : ''; },
    dhcpSays: f => { const w = T.dhcp(f), d = page(f, 'dnsmasq'); return !w ? 'Dort gibt es keinen DHCP-Dienst, den der SC Manager kennt.' : w === 'kea' ? 'Die Adressen vergibt Kea.' : on(d.enable) ? 'Die Adressen vergibt Dnsmasq.' : 'Dnsmasq ist dort aus und wird dafür eingeschaltet, nur für dieses Netz.'; },
    check: o => Object.assign({}, /^[^\n]{1,30}$/.test(o.name.trim()) ? {} : {name: 'Bitte einen Namen, höchstens 30 Zeichen'}, o.kind !== 'vlan' || (/^\d{1,4}$/.test(o.tag) && Number(o.tag) > 0 && Number(o.tag) < 4095) ? {} : {tag: 'Eine Zahl von 1 bis 4094'}),
    checkOne(o, p, f, dhcp) {
      const e = {}, n = net(p.ip), h = n && hits(f.interface.rows, n);
      if (!p.nic) e.nic = 'Bitte wählen';
      if (o.kind === 'vlan' && Object.values(f.vlan.rows).some(r => r.if === p.nic && r.tag === o.tag)) e.nic = 'Diese Nummer gibt es auf dieser Karte schon';
      if (!n) e.ip = 'Zum Beispiel 192.168.30.1/24'; else if (n.a === n.lo || n.a === n.hi) e.ip = 'Das ist keine Adresse für ein Gerät. Die erste freie ist ' + ip(n.lo + 1); else if (h) e.ip = 'Das überschneidet sich mit ' + (f.interface.rows[h[0]].descr || h[0].toUpperCase());
      if (n && dhcp && o.dhcp) { const a = IP.test(p.from) ? num(p.from) : 0, z = IP.test(p.to) ? num(p.to) : 0; if (a <= n.lo || a >= n.hi) e.from = 'Muss in diesem Netz liegen'; else if (z <= n.lo || z >= n.hi) e.to = 'Muss in diesem Netz liegen'; else if (z < a) e.to = 'Liegt vor dem Anfang'; else if (n.a >= a && n.a <= z) e.from = 'Die Adresse der Firewall darf nicht darin liegen'; }
      return e;
    },
    /* -> [{thing, id, v}], {#1} = what the first of them becomes */
    plan(o, p, f) {
      const L = [], add = (thing, v, id = '') => { L.push({thing, id, v}); return `{#${L.length}}`; }, nm = o.name.trim(), n = net(p.ip), Zs = T.zones(f), way = T.way(f);
      const nic = o.kind === 'vlan' ? add('vlan', Object.assign({if: p.nic, tag: o.tag, descr: nm}, {})) : p.nic;
      const key = nm.replace(/ä/g, 'ae').replace(/ö/g, 'oe').replace(/ü/g, 'ue').replace(/Ä/g, 'Ae').replace(/Ö/g, 'Oe').replace(/Ü/g, 'Ue').replace(/ß/g, 'ss').replace(/[^A-Za-z0-9_-]+/g, '_').replace(/^_+|_+$/g, '') || 'Netz';
      const i = add('interface', {if: nic, descr: key, enable: '1', type4: 'staticv4', ipaddr: p.ip});
      const kind = o.dhcp ? T.dhcp(f) : '', ub = page(f, 'unbound');
      if (kind === 'kea') {
        add('kea4', {'general.interfaces': plus(page(f, 'kea4')['general.interfaces'], i)}, '');
        add('kea4_subnet', {subnet: `${ip(n.lo)}/${n.bits}`, pools: `${p.from}-${p.to}`, description: nm, option_data_autocollect: '1'});
      } else if (kind === 'dnsmasq') {
        const d = page(f, 'dnsmasq'), v = {};
        /* OPNsense opens its firewall for DHCP only on interfaces that are named. An empty list there means all: then those that have a range are named too */
        v.interface = on(d.enable) ? plus(words(d.interface).length ? d.interface : [...new Set(Object.values(f.dhcp_range.rows).map(r => r.interface).filter(Boolean))].join(','), i) : i;
        if (!on(d.enable)) { v.enable = '1'; if (ub && on(ub['general.enabled']) && ['', '53'].includes(d.port) && ['', '53'].includes(ub['general.port'] || '')) v.port = '0'; }      /* the port belongs to Unbound */
        add('dhcp_range', {interface: i, start_addr: p.from, end_addr: p.to, description: nm});
        add('dnsmasq', v, '');
      }
      if (o.dns && ub && on(ub['general.enabled']) && words(ub['general.active_interface']).length) add('unbound', {'general.active_interface': plus(ub['general.active_interface'], i)}, '');
      if (way === 'deck') {
        const z = add('deck.zones', {name: nm, kind: 'internal', members: i, managed: '1'}), out = Zs.filter(x => x.kind === 'external').map(x => x.id), to = Zs.filter(x => x.kind === 'internal' && o.zones.includes(x.name)).map(x => x.id);
        if (o.dns) add('deck.rule', {name: nm + ': DNS und Uhrzeit', src: z, dst: 'self', services: 'tcpudp:53\nudp:123', action: 'allow'});
        if (to.length) add('deck.rule', {name: `${nm} zu ${o.zones.join(', ')}`.slice(0, 80), src: z, dst: to.join(','), services: '', action: 'allow'});
        if (o.inet && out.length) add('deck.rule', {name: nm + ' ins Internet', src: z, dst: out.join(','), services: '', action: 'allow'});
      } else if (way === 'opn') {
        const r = v => add('filter', Object.assign({enabled: '1', action: 'pass', quick: '1', interface: i, direction: 'in', ipprotocol: 'inet', source_net: i}, v));
        if (o.dns) { r({protocol: 'TCP/UDP', destination_net: '(self)', destination_port: '53', description: nm + ': DNS'}); r({protocol: 'UDP', destination_net: '(self)', destination_port: '123', description: nm + ': Uhrzeit'}); }
        if (o.inet) { r({action: 'block', protocol: 'any', destination_net: '(self)', description: nm + ': nicht auf die Firewall'}); PRIVATE.forEach(x => r({action: 'block', protocol: 'any', destination_net: x, description: `${nm}: nicht in andere Netze (${x})`})); r({protocol: 'any', destination_net: 'any', description: nm + ' ins Internet'}); }
      }
      return L;
    }
  });
  window.ZentraleSeiten = window.ZentraleSeiten || [];
  window.ZentraleSeiten.unshift({id: 'netz', area: 'net', name: 'Neues Netz', say: 'VLAN, Adresse, DHCP, Zone und Regeln in einem Gang, auf einer oder mehreren Firewalls.', flow: true, things: T.THINGS, titles: {'deck.rule': 'Richtlinie'}});
})();
