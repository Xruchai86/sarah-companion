/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The central: VPN tunnels with WireGuard, each of them from one place: a way in for phones and laptops to one site, a tunnel between two firewalls of this
   SC Manager, or one to somebody else. Instance, interface, zone, rules and the port at the WAN go into the draft together (app/areas.py many) and from
   there the way of every change: check, release, trial, way back.
     keys      made on the firewall and stay there. Between two sites that takes two steps: first both get their keys, then each learns the other's public half
     the port  only ever opened on one side, and last: app/areas.py keeps the order, so a second step that fails or never comes leaves nothing open
     truth     what there is comes from the firewalls every time (T.parts). Kept here is only which ends belong together and what was chosen
   ZentraleTunnel holds the thinking without a page: tests/test_tunnel.py, test/t_centralbridge.py part d, tests/e2e_tunnel.py */
window.ZentraleTunnel = (Z, H) => {
  'use strict';
  const {S, esc, b, tag, fw} = Z, T = window.ZentraleTunnel, NEW = () => ({mode: '', id: '', o: null, bad: {}, err: '', sure: '', busy: false, fits: {}, keys: {}});
  const V = Object.assign(NEW(), {now: {}, seen: {}, asked: {}, tm: 0, n: 0, err1: {}}), name = i => (fw(i) || {}).name || 'Entfernte Firewall', page = () => H.cur();
  const able = () => H.able(page()).map(f => f.id), spare = i => ((fw(i) || {}).report || {}).ha === 'backup', idle = i => able().includes(i) && !H.live(i) && !spare(i), notes = () => Object.entries(((S.r || {}).areas_ || {}).tunnels || {});
  const allow = i => H.one(i).allow || [], need = (i, all) => { const A = allow(i), C = H.one(i).cat || []; return ['wg_server', 'wg_client'].concat(A.includes('net') ? ['interface'] : [], all ? ['wg'] : [], all && A.includes('deck_net') ? ['deck.zones'] : [], all && A.includes('edit') ? ['deck.rule'] : [], all && A.includes('fw') ? ['filter'] : [], all && A.includes('dns') ? ['unbound'] : []).filter(t => !C.length || C.some(c => c[0] === t)); };
  const mine = () => V.mode === '' ? able() : (V.o.fw || []).filter(i => able().includes(i)), ready = (i, all = V.mode !== '') => !!V.fits[i] && need(i, all).every(t => V.fits[i].things[t]);
  const hub = i => (((fw(i) || {}).report || {}).ways || {}).wireguard || {}, ctx = i => ({f: V.fits[i].things, now: V.now[i] || {}, hub: hub(i), name: name(i)}), parts = (i, o = V.o) => T.parts(ctx(i).f, o.name);

  async function load() {
    clearTimeout(V.tm); if (!page() || page().id !== 'tunnel' || !S.r) return;
    let more = false; const all = V.mode !== '', F = V.fits;
    /* another step was opened while an answer was on its way: that answer belongs to the old step and must not replace the new one's data */
    const old = () => { if (V.fits === F) return false; clearTimeout(V.tm); V.tm = setTimeout(load, 300); return true; };
    for (const i of mine()) {
      const x = H.one(i), N = need(i, all); if (H.live(i)) continue;
      if (x.look) { more = true; continue; } if (x.err) continue;
      if (N.some(t => !(x.have || {})[t])) { await H.quiet('ask', {fw: [i], things: N}); if (old()) return; more = true; continue; }
      const k = JSON.stringify([N.map(t => [t, x.have[t]]), x.rev]);
      if (V.keys[i] !== k) { const j = await H.quiet('get', {fw: i, things: N}); if (old()) return; if (j && j.fit) { V.fits[i] = j.fit; V.keys[i] = k; } }
      if (ready(i) && allow(i).includes('net') && all && !V.asked[i]) { V.asked[i] = 1; look(i, 'if_now', r => { V.now[i] = Object.fromEntries(r.map(y => [y[1].identifier, (y[1].addr4 || '').split(',')[0].trim()]).filter(y => y[0] && y[1])); fill(); }); }
      if (ready(i) && !all && !V.seen[i] && Object.keys(V.fits[i].things.wg_server.rows).length) { V.seen[i] = []; look(i, 'wg_now', r => { V.seen[i] = r.map(y => y[1]); }); }
    }
    if (!all) notes().filter(([, t]) => over(t)).forEach(([i]) => H.quiet('forget', {id: i}));
    fill(); if (!typing()) Z.draw(); if (more) V.tm = setTimeout(Z.load, 600);
  }
  const typing = () => { const x = document.activeElement; return !!(x && x.dataset && x.dataset.u); };
  /* something only the firewall can say right now. Not by H.quiet: this answer is no state of the SC Manager */
  const post = async (what, o) => { try { return await Z.api('/api/areas/' + what, o); } catch (e) { return {bad: e.message}; } };
  async function look(i, thing, got) {
    const n = V.n, nap = ms => new Promise(r => setTimeout(r, ms)); let a = {bad: '-'};
    for (let k = 0; k < 15 && a.bad && n === V.n; k++) { a = await post('look', {fw: i, thing, q: {}, page: 1}); if (a.bad) await nap(800); }
    for (let k = 0; a.id && !a.rows && n === V.n && k < 60; k++) { await nap(k < 8 ? 300 : 800); const r = await post('seen', {fw: i, id: a.id}); if (r.bad) return; if (!r.wait) a = r; }
    if (a.rows && n === V.n) { got(a.rows); if (!typing()) Z.draw(); }
  }
  /* nothing of it on any firewall, and nothing on its way: it is not listed. The note goes when the deletion cannot be taken back any more */
  const gone = t => t.fw.every(i => !fw(i) || (ready(i, false) && !H.live(i) && !H.one(i).n && !T.parts(V.fits[i].things, t.name).s)), over = t => gone(t) && t.fw.every(i => !H.one(i).undo);

  // ---------------------------------------------------------------- what is chosen
  const blank = kind => ({kind, name: '', fw: [], tun: '', port: '', ip: '', peerIp: '', accept: '', at: {}, wan: {}, nets: {}, reach: 'site', dns: true, inet: false, here: true, there: true, pub: '', host: '', hport: '51820', far: '', typed: {}});
  const two = () => V.o.kind === 'site', full = () => V.o.fw.length === (two() ? 2 : 1) && V.o.fw.every(i => idle(i) && ready(i));
  /* what nobody has typed yet gets what fits there */
  function fill() {
    const o = V.o; if (!o || !V.mode || !full()) return; const C = o.fw.map(ctx);
    if (!o.tun) o.tun = T.freeNet(C); if (!o.typed.ip && V.mode === 'new') o.ip = o.tun + '.1/24'; if (!o.typed.peerIp && V.mode === 'new') o.peerIp = o.tun + '.2';
    o.fw.forEach((i, n) => { const c = C[n], L = T.sites(c), W = T.wans(c); if (!W.includes(o.wan[i])) o.wan[i] = W[0] || ''; o.nets[i] = (o.nets[i] || L.filter(x => x.k === 'lan').concat(L).slice(0, 1).map(x => x.k)).filter(k => L.some(x => x.k === k));
      const r = T.reach(c, o.wan[i]); if (!o.typed['at' + i] && !o.at[i] && r.how === 'public') o.at[i] = r.ip; });
    if (two() && !o.fw.includes(o.accept)) o.accept = o.fw.find((i, n) => T.reach(C[n], o.wan[i]).how === 'public') || o.fw[0];
    if (o.kind === 'dial') o.accept = o.fw[0]; else if (o.kind === 'peer' && !o.typed.accept && V.mode === 'new') o.accept = T.reach(C[0], o.wan[o.fw[0]]).how === 'public' ? o.fw[0] : '';
    if (!o.port && o.accept) o.port = T.freePort(C[o.fw.indexOf(o.accept)]);
  }
  const keys = () => V.o.fw.map(i => (parts(i).s || {}).pubkey || ''), key = i => two() ? keys()[1 - V.o.fw.indexOf(i)] : V.o.pub.trim();
  const save = () => { const o = {}; ['kind', 'tun', 'port', 'ip', 'peerIp', 'accept', 'at', 'wan', 'nets', 'reach', 'dns', 'inet', 'here', 'there', 'pub', 'host', 'hport', 'far'].forEach(k => { o[k] = V.o[k]; }); return o; };
  const open = (id, mode) => { const t = notes().find(x => x[0] === id)[1]; Object.assign(V, NEW(), {mode, id, o: Object.assign(blank(t.o.kind), JSON.parse(JSON.stringify(t.o)), {name: t.name, fw: t.fw.slice(), typed: {ip: true, peerIp: true}})}); V.asked = {}; V.n++; Z.draw(true); return load(); };

  // ---------------------------------------------------------------- what it looks like
  const inp = (k, label, v, say, o = {}) => `<label class="fld"><span>${label}</span><input id="u-${k}" data-u="${k}" value="${esc(v)}" ${o.num ? 'inputmode="numeric" ' : ''}placeholder="${o.hold || ''}" maxlength="200" autocomplete="off" autocapitalize="off" spellcheck="false">${say ? `<small>${say}</small>` : ''}${bad(k)}</label>`;
  const bad = k => V.bad[k] ? `<small class="err" role="alert">${esc(V.bad[k])}</small>` : '', pick = (a, v, on, t, say, off) => `<button data-a="${a}" data-v="${esc(v)}" aria-pressed="${on}"${off ? ' disabled' : ''}><b>${esc(t)}</b>${say ? `<small>${esc(say)}</small>` : ''}</button>`, group = (label, x) => `<div class="mc" role="group" aria-label="${label}">${x}</div>`;
  const yes = (k, on, t, say) => `<button class="opt" data-a="tuyes" data-v="${k}" aria-pressed="${on}"><b>${t}</b><span>${say}</span></button>`;
  const KIND = {dial: ['Mobile Geräte', 'Handy und Laptop von unterwegs in einen Standort'], site: ['Zwei Standorte', 'Beide Firewalls sind hier im SC Manager'], peer: ['Andere Gegenstelle', 'Eine Firewall oder ein Dienst, den der SC Manager nicht verwaltet']};
  const nets = (i, label) => { const c = ctx(i), L = T.sites(c), no = T.zoneless(c); return `<div class="fld"><span>${label}</span>${group(label, L.map(x => pick('tunet', i + ' ' + x.k, (V.o.nets[i] || []).includes(x.k), x.name, x.cidr)).join('')) || ''}${L.length ? '' : '<small>Dort gibt es kein eigenes Netz mit fester Adresse.</small>'}${no.length ? `<small>${esc(no.join(', '))}: in keiner Zone, deshalb nicht wählbar.</small>` : ''}${bad('nets' + i)}</div>`; };
  function wan(i) {
    const o = V.o, c = ctx(i), W = T.wans(c), r = T.reach(c, o.wan[i]), say = T.reachSays(r, o.port, c.name);
    return `${W.length > 1 ? `<div class="fld"><span>Internetanschluss</span>${group('Internetanschluss', W.map(k => pick('tuwan', i + ' ' + k, o.wan[i] === k, (c.f.interface.rows[k] || {}).descr || k.toUpperCase(), c.now[k] || '')).join(''))}</div>` : ''}
      ${inp('at' + i, 'Unter welcher Adresse ist diese Firewall von außen erreichbar?', o.at[i] || '', 'Ein Name oder eine IP-Adresse, ohne Port', {hold: 'vpn.example.de'})}${say ? `<p class="note">${esc(say)}</p>` : ''}${V.now[i] || V.asked[i] !== 1 ? '' : '<p class="small" role="status">Die Firewall nennt gleich ihre Adresse im Internet.</p>'}
      ${inp('port', 'Port', o.port, 'UDP. Nur dieser eine Port wird am Internetanschluss geöffnet', {num: true})}`;
  }
  function dial(i) {
    const o = V.o, c = ctx(i), dns = T.dns(c.f);
    return `<section class="card mt"><h2>Wie kommen die Geräte herein?</h2>${wan(i)}</section>
      <section class="card mt"><h2>Was dürfen sie erreichen?</h2>${group('Ziele', pick('tureach', 'site', o.reach === 'site', 'Diesen Standort', 'Alle Netze hier') + pick('tureach', 'some', o.reach === 'some', 'Einzelne Netze', 'Du wählst sie aus'))}${o.reach === 'some' ? nets(i, 'Netze') : bad('nets' + i)}
      ${yes('inet', o.inet, 'Auch das Internet', 'Alles geht durch den Tunnel, geschützt durch diese Firewall. Ohne das nimmt das Gerät dafür seinen eigenen Weg.')}${dns ? yes('dns', o.dns, 'Die Firewall nach Namen fragen', 'DNS. Damit gehen auch die Namen deiner Geräte und deine Sperrlisten.') : ''}
      <p class="small">Alles andere ist gesperrt. Feinere Regeln, auch für ein einzelnes Gerät, legst du danach unter Regeln an.</p>${T.common(T.picked(c, o, i)) ? `<p class="note">${esc(T.common(T.picked(c, o, i)))}</p>` : ''}</section>`;
  }
  function site() {
    const o = V.o, C = o.fw.map(ctx), R = C.map((c, n) => T.reach(c, o.wan[o.fw[n]])), A = o.accept, n = o.fw.indexOf(A), q = o.fw.map(name);
    return `<section class="card mt"><h2>Welche Netze verbindet er?</h2>${o.fw.map(i => nets(i, 'In ' + esc(name(i)))).join('')}<h3>Wer darf zu wem?</h3>${yes('here', o.here, `${esc(q[0])} darf zu ${esc(q[1])}`, 'Nur aus den gewählten Netzen in die gewählten Netze.')}${yes('there', o.there, `${esc(q[1])} darf zu ${esc(q[0])}`, 'Nur aus den gewählten Netzen in die gewählten Netze.')}${bad('dir')}</section>
      <section class="card mt"><h2>Wer nimmt die Verbindung an?</h2><p>Eine Seite genügt. Nur dort wird ein Port geöffnet, die andere baut die Verbindung auf.</p>${group('Wer nimmt an?', o.fw.map((i, k) => pick('tuacc', i, A === i, q[k], T.HOW[R[k].how])).join(''))}${R.every(r => r.how !== 'public') && o.fw.every(i => V.now[i]) ? '<p class="note">Keine der beiden hat eine öffentliche Adresse direkt an der Firewall. Es geht nur, wenn eine davon einen Port vom Router davor weitergeleitet bekommt.</p>' : ''}${bad('accept')}${n < 0 ? '' : wan(A)}</section>`;
  }
  function peer(i) {
    const o = V.o;
    return `<section class="card mt"><h2>Die Gegenstelle</h2>${inp('pub', 'Ihr öffentlicher Schlüssel', o.pub, 'Hast du ihn noch nicht, lass das Feld leer. Nach dem ersten Schritt steht hier deiner zum Weitergeben')}${inp('far', 'Netze dort', o.far, 'Mit Komma getrennt', {hold: '192.168.50.0/24'})}
      <div class="anf">${inp('host', 'Adresse im Internet', o.host, 'Leer, wenn nur sie die Verbindung aufbaut', {hold: 'vpn.example.de'})}${inp('hport', 'Port dort', o.hport, '', {num: true})}</div><div class="anf">${inp('ip', 'Adresse dieser Firewall im Tunnel', o.ip, 'Gibt die Gegenstelle eine vor, trage sie ein')}${inp('peerIp', 'Adresse der Gegenstelle im Tunnel', o.peerIp, '')}</div></section>
      <section class="card mt"><h2>Welche Netze von hier?</h2>${nets(i, 'In ' + esc(name(i)))}${yes('here', o.here, 'Von hier zur Gegenstelle', 'Nur aus den gewählten Netzen in ihre Netze.')}${yes('there', o.there, 'Von der Gegenstelle hierher', 'Nur aus ihren Netzen in die gewählten Netze.')}${bad('dir')}</section>
      <section class="card mt"><h2>Wer baut die Verbindung auf?</h2>${yes('accept', !!o.accept, `${esc(name(i))} nimmt Verbindungen an`, 'Öffnet einen Port am Internetanschluss. Ohne das baut nur diese Firewall die Verbindung auf.')}${bad('accept')}${o.accept ? wan(i) : ''}</section>`;
  }
  const lacks = () => V.o.fw.filter(i => ready(i)).flatMap(i => T.lacks(ctx(i), V.o.accept === i).map(w => `${name(i)}: ${w}`));
  function form() {
    const o = V.o, fresh = V.mode === 'new', L = H.list(), F = o.fw, miss = lacks(), sub = f => !able().includes(f.id) ? '' : H.live(f.id) ? 'Wird gerade übertragen' : spare(f.id) ? 'Reserve im Cluster' : '', wait = F.filter(i => able().includes(i) && !H.live(i) && !ready(i)), linked = !fresh && full() && F.every(i => parts(i).c.length || o.kind === 'dial');
    const head = fresh ? `<section class="card"><h2>Neuer Tunnel</h2>${group('Wofür?', Object.keys(KIND).map(k => pick('tukind', k, o.kind === k, ...KIND[k], k === 'site' && able().length < 2)).join(''))}${inp('name', 'Name', o.name, 'Buchstaben, Ziffern, Punkt, Strich und Unterstrich', {hold: {dial: 'Unterwegs', site: 'Buero', peer: 'Partner'}[o.kind]})}
        ${L.length > 1 ? `<h3>${two() ? 'Zwischen welchen Firewalls?' : 'Auf welcher Firewall?'}</h3>${H.chips('tufw', L, i => F.includes(i), sub, page())}${bad('fw')}` : ''}</section>`
      : `<section class="card"><h2>${esc(o.name)} ${linked ? 'ändern' : 'verbinden'}</h2><p>${esc(KIND[o.kind][0])}: ${F.map(i => esc(name(i))).join(' und ')}. ${linked ? 'Übertragen wird erst, wenn du es freigibst.' : two() ? 'Beide Firewalls haben jetzt ihren Schlüssel. Nun lernt jede den öffentlichen der anderen.' : 'Trage ein, was dir die Gegenstelle gegeben hat.'}</p>${o.kind === 'peer' && full() ? hand() : ''}</section>`;
    const rest = F.some(spare) ? `<p class="note mt">${F.filter(spare).map(i => esc(name(i))).join(', ')} ist im Cluster gerade die Reserve und nimmt keine Änderungen an. Nimm die führende Firewall.</p>` : !full() ? (wait.length || F.some(i => H.live(i)) ? `<section class="card mt">${wait.some(i => H.one(i).err) ? `<p class="err" role="alert">Eine Firewall konnte das nicht liefern.</p><div class="tools">${b('tuagain', 'Noch einmal', 'main')}</div>` : '<p role="status">Die Firewalls zeigen gerade ihren Stand.</p>'}</section>` : '') : miss.length ? `<section class="card mt"><h2>Dort fehlt eine Zustimmung</h2>${miss.map(m => `<p>${esc(m)}</p>`).join('')}<p class="small">Das geht mit Absicht nur an der Firewall selbst, unter System › SC Manager.</p></section>`
      : (o.kind === 'dial' ? dial(F[0]) : two() ? site() : peer(F[0])) + (two() && fresh ? '<p class="note mt">Das geht in zwei Schritten. Zuerst machen beide Firewalls ihren Schlüssel, dabei wird nichts nach außen geöffnet. Danach gibst du hier das Verbinden frei.</p>' : '');
    return head + rest + `<section class="card mt">${V.err ? `<p class="err" role="alert">${esc(V.err)}</p>` : ''}<div class="tools">${full() && !miss.length ? b('tusave', 'In den Entwurf', 'main') : ''}${b('tuend', 'Abbrechen')}</div></section>`;
  }
  /* for whoever looks after the other end: only what may be known */
  const hand = () => { const o = V.o, p = parts(o.fw[0]); return p.s ? `<h3>Das gibst du der Gegenstelle</h3><pre class="wgc" tabindex="0" aria-label="Angaben für die Gegenstelle">${esc(T.hand(ctx(o.fw[0]), p, o, o.fw[0]))}</pre>` : ''; };

  function dev(i, t, [c, r]) {
    const f = V.fits[i], d = (f.things.wg_client.draft || {})[c], x = (V.seen[i] || []).find(y => y.type === 'peer' && y.if === T.parts(f.things, t.name).dev && y.name === r.name), on = r.enabled !== '0', v = `${i} ${c}`, sure = V.sure === v;
    return `<div class="le mw rr"><span><span class="ln">${esc(r.name)}${d ? `<em>${d.op === 'del' ? 'Wird gelöscht' : 'Änderung wartet'}</em>` : ''}</span><small>${esc(r.tunneladdress)}${x ? ', ' + esc(T.heard(x)) : ''}</small></span>${tag(!on ? ['off', 'Gesperrt'] : x && T.up(x) ? ['ok', 'Verbunden'] : ['off', 'Nicht verbunden'])}<div class="tools">${H.live(i) || d ? '' : sure ? b('tudel1', 'Wirklich löschen', 'sm main', v) + b('tuno', 'Behalten', 'sm') : b('tulock', on ? 'Sperren' : 'Wieder erlauben', 'sm', `${v} ${on ? 0 : 1}`) + b('tusure', 'Löschen', 'sm', v)}</div></div>`;
  }
  function card([id, t]) {
    const F = t.fw, P = Object.fromEntries(F.filter(i => ready(i, false)).map(i => [i, T.parts(V.fits[i].things, t.name)])), k = KIND[t.o.kind] || KIND.peer, run = F.some(i => H.live(i)), wait = F.some(i => H.one(i).n), st = T.state(t, P, F.map(i => V.seen[i] || [])), i = F[0], sure = V.sure === id;
    const lost = F.filter(x => !fw(x));
    return `<section class="card mt"><div class="lh"><h2>${esc(t.name)}</h2>${Object.keys(P).length + lost.length < F.length ? '' : tag(run ? ['ask', 'Wird übertragen'] : st.tag)}</div><p>${esc(k[0])}: ${F.map(x => esc(name(x))).join(' und ')}${st.say ? '. ' + esc(run || wait ? '' : st.say) : ''}</p>${wait && !run ? '<p class="note">Dort wartet noch ein Entwurf.</p>' : ''}
      ${t.o.kind === 'dial' && P[i] && P[i].s ? `<div class="les">${P[i].c.map(c => dev(i, t, c)).join('') || '<p class="small">Noch kein Gerät.</p>'}</div>` : ''}${V.err && V.at === id ? `<p class="err" role="alert">${esc(V.err)}</p>` : ''}
      ${run || Object.keys(P).length + lost.length < F.length ? '' : `<div class="tools">${sure ? `<p>Der Tunnel verschwindet samt Regeln, Zone, Schnittstelle und Schlüssel von ${F.filter(fw).map(x => esc(name(x))).join(' und ')}.</p>` + b('tudrop', 'In den Entwurf', 'main', id) + b('tuno', 'Behalten') : (st.s === 'on' && t.o.kind === 'dial' ? b('tudev', 'Gerät hinzufügen', 'main', `${i} ${P[i].id}`) : '') + (lost.length || !['on', 'ready'].includes(st.s) ? '' : b('tuedit', st.s === 'ready' ? 'Verbinden' : 'Ändern', st.s === 'ready' ? 'main' : '', id)) + (st.s === 'none' ? '' : b('tusure', 'Löschen', '', id))}</div>`}</section>`;
  }
  function body() {
    if (V.mode) return form();
    const N = notes().filter(([, t]) => V.mode || !gone(t)), A = able(), known = new Set(N.flatMap(([, t]) => t.fw.map(i => i + ' ' + t.name))), other = A.filter(i => ready(i, false)).flatMap(i => Object.values(V.fits[i].things.wg_server.rows).filter(r => !known.has(i + ' ' + r.name)).map(r => [i, r]));
    return `<div class="tools">${b('tunew', 'Neuer Tunnel', 'main')}</div>${N.map(card).join('') || '<div class="empty"><h2>Noch kein Tunnel</h2><p>Für Handy und Laptop von unterwegs, zwischen zwei Standorten oder zu einer anderen Gegenstelle.</p></div>'}
      ${other.length ? `<section class="card mt"><h2>Nicht hier angelegt</h2><div class="les">${other.map(([i, r]) => `<div class="le mw"><span>${esc(r.name)}<small>${esc(name(i))}${r.tunneladdress ? ', ' + esc(r.tunneladdress) : ''}</small></span><button class="btn sm" data-a="go" data-v="a_wg">Unter WireGuard ansehen</button></div>`).join('')}</div></section>` : ''}${A.some(i => !ready(i, false) && !H.live(i)) ? '<p class="small mt" role="status">Die Firewalls zeigen gerade ihren Stand.</p>' : ''}`;
  }

  // ---------------------------------------------------------------- what the buttons do
  const home = () => { Object.assign(V, NEW()); V.seen = {}; V.n++; Z.draw(true); return load(); };
  async function send(plan, tunnel, at) { V.busy = true; const e = await H.many(plan, tunnel); V.busy = false; if (e) { V.err = e; V.at = at; return false; } Object.assign(V, NEW()); V.n++; V.seen = {}; H.out(); Z.toast('Im Entwurf gespeichert'); return true; }
  const A = {
    tunew: () => { Object.assign(V, NEW(), {mode: 'new', o: blank('dial')}); V.asked = {}; V.n++; const F = able().filter(idle); V.o.fw = F.slice(0, 1); Z.draw(true); return load(); }, tuend: home, tuedit: id => open(id, 'edit'),
    tukind: k => { const o = V.o, F = o.fw; V.o = Object.assign(blank(k), {name: o.name, fw: k === 'site' ? F.concat(able().filter(i => idle(i) && !F.includes(i))).slice(0, 2) : F.slice(0, 1)}); V.bad = {}; V.err = ''; return load(); },
    tufw: i => { const o = V.o; o.fw = two() ? (o.fw.includes(i) ? o.fw.filter(x => x !== i) : o.fw.concat(i).slice(-2)) : [i]; o.tun = o.port = o.accept = ''; V.bad = {}; V.err = ''; return load(); },
    tunet: v => { V.err = ''; const [i, k] = v.split(' '), L = V.o.nets[i] || []; V.o.nets[i] = L.includes(k) ? L.filter(x => x !== k) : L.concat(k); delete V.bad['nets' + i]; }, tureach: v => { V.err = ''; V.o.reach = v; delete V.bad['nets' + V.o.fw[0]]; },
    tuwan: v => { V.err = ''; const [i, k] = v.split(' '); V.o.wan[i] = k; if (!V.o.typed['at' + i]) V.o.at[i] = ''; fill(); }, tuacc: i => { V.err = ''; V.o.accept = i; V.o.port = ''; delete V.bad.accept; fill(); }, tuyes: k => { V.err = ''; const o = V.o; if (k === 'accept') { o.accept = o.accept ? '' : o.fw[0]; o.typed.accept = true; fill(); } else o[k] = !o[k]; delete V.bad.dir; },
    tuagain: async () => { for (const i of V.o.fw) { V.keys[i] = ''; await H.quiet('ask', {fw: [i], things: need(i, true)}); } return load(); },
    tusave: () => {
      const o = V.o, F = o.fw; if (V.busy || !full()) return; V.err = '';
      const C = F.map(ctx), P = F.map(i => parts(i)), K0 = F.map(key), K = two() && !K0.every(Boolean) ? ['', ''] : K0; V.bad = T.check(o, F, C, P, V.mode === 'new');
      if (Object.keys(V.bad).length) { V.err = 'Prüfe die markierten Felder.'; return; }
      const plan = {}; F.forEach((i, n) => { const L = T.plan(C[n], P[n], T.side(o, F, n, C, K[n])); if (L.length) plan[i] = L; });
      if (!Object.keys(plan).length) { V.err = 'Es ist nichts geändert.'; return; }
      /* the side that opens nothing goes first, and only then the other may open its port */
      return send(plan, {id: V.id, name: o.name, fw: F, o: save(), first: Object.keys(plan).length === 2 && K.every(Boolean) ? F.find(i => i !== o.accept) : ''});
    },
    tusure: v => { V.sure = v; V.err = ''; }, tuno: () => { V.sure = ''; V.err = ''; },
    async tudrop(id) {
      const t = notes().find(x => x[0] === id)[1], I = t.fw.filter(i => fw(i)), plan = {}; V.at = id; V.err = '';
      if (I.some(i => !idle(i))) { V.err = I.some(spare) ? 'Die Reserve im Cluster nimmt keine Änderungen an. Das geht, sobald sie wieder führt.' : 'Dort wird gerade etwas übertragen.'; return; }
      Object.assign(V, {mode: 'drop', fits: {}, keys: {}, o: Object.assign(blank(t.o.kind), {name: t.name, fw: I})}); await load();
      for (let k = 0; k < 120 && !I.every(i => ready(i)); k++) { if (I.some(i => H.one(i).err)) break; await new Promise(r => setTimeout(r, 500)); await Z.load(); await load(); }
      const ok = I.every(i => ready(i)), why = ok ? I.flatMap(i => { const c = ctx(i), L = T.lacks(c, t.o.accept === i); if (L.length) return [`${c.name}: ${L[0]}`]; const d = T.drop(c, T.parts(c.f, t.name)); if (d.plan.length) plan[i] = d.plan; return d.why.map(w => `${c.name}: ${w}`); }) : ['Eine Firewall hat gerade nicht geantwortet. Versuche es noch einmal.'];
      V.mode = ''; V.o = null; if (why.length) { V.err = why.join(' '); return; }
      if (!Object.keys(plan).length) { V.err = 'Dort ist nichts mehr davon.'; return; }
      return send(plan, {id, name: t.name, fw: t.fw, o: t.o, first: Object.keys(plan).length === 2 ? t.o.accept : ''}, id);
    },
    tulock: async v => { const [i, c, on] = v.split(' '); await send({[i]: [{thing: 'wg_client', id: c, v: {enabled: on}}]}); }, tudel1: async v => { const [i, c] = v.split(' '); await send({[i]: [{thing: 'wg_client', id: c, v: null}]}); },
    tudev: v => { const [i, s] = v.split(' '); H.dev = {fw: i, tun: s}; Z.go('a_wgdev'); }
  };
  document.addEventListener('input', ev => {
    const k = ev.target.dataset && ev.target.dataset.u; if (!k || !V.o) return; const o = V.o, v = ev.target.value;
    if (k.startsWith('at')) o.at[k.slice(2)] = v.trim(); else o[k] = k === 'far' ? v : v.trim(); o.typed[k] = v !== ''; delete V.bad[k]; V.err = '';
  });
  document.addEventListener('change', ev => { if (ev.target.dataset && ev.target.dataset.u && V.o) setTimeout(() => { if (!typing()) Z.draw(); }, 150); });
  return {A, body, load, enter: () => { Object.assign(V, NEW()); V.seen = {}; V.now = {}; V.asked = {}; V.n++; }};
};

/* the thinking, without a page: node can run it. c = {f: what the firewall showed, now: {interface: address right now}, hub: {q, n}: the SC Manager's own tunnel there, name} */
(() => {
  'use strict';
  const T = window.ZentraleTunnel, num = s => s.split('.').reduce((n, x) => n * 256 + Number(x), 0), str = n => [24, 16, 8, 0].map(s => Math.floor(n / 2 ** s) % 256).join('.');
  const IP = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/, list = v => String(v || '').split(/[,\n]+/).map(x => x.trim()).filter(Boolean), rows = (f, t) => (f[t] || {}).rows || {}, all = (f, t) => Object.entries(rows(f, t)), on = v => v === '1';
  const net = v => { const m = /^([\d.]+)(?:\/(\d{1,2}))?$/.exec(v || ''); if (!m || !IP.test(m[1]) || m[2] > 32) return null; const bits = m[2] === undefined ? 32 : Number(m[2]), size = 2 ** (32 - bits), a = num(m[1]), lo = Math.floor(a / size) * size; return {a, lo, hi: lo + size - 1, bits, cidr: `${str(lo)}/${bits}`}; };
  const hit = (a, b) => { const x = net(a), y = net(b); return !!x && !!y && x.lo <= y.hi && y.lo <= x.hi; }, within = (ip, a, bits) => hit(ip, `${a}/${bits}`), same = (a, b) => list(a).sort().join() === list(b).sort().join();
  const HOST = h => IP.test(h) || (/^[0-9a-f:]+$/i.test(h) && h.includes(':')) || (/^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(h)), PORT = p => /^\d{1,5}$/.test(p) && p > 0 && p < 65536;
  const PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'];
  Object.assign(T, {
    THINGS: ['wg', 'wg_server', 'wg_client', 'interface', 'deck.zones', 'unbound', 'deck.rule', 'filter'], net, hit,
    HOW: {public: 'Von außen erreichbar', private: 'Hinter einem Router', shared: 'Von außen nicht erreichbar', none: 'Adresse unbekannt'},
    pre: name => `Tunnel ${name}: `,
    zones: f => all(f, 'deck.zones').map(([id, z]) => ({id, name: z.name, kind: z.kind, members: list(z.members), managed: on(z.managed)})),
    /* who decides over the tunnel there: SC Deck when it has zones, else OPNsense's own rules, or nobody we may change */
    way: f => T.zones(f).length ? (f['deck.rule'] ? 'deck' : 'none') : f.filter ? 'opn' : 'none',
    lacks: (c, wan) => [!c.f.interface && 'Netzwerk', T.way(c.f) === 'none' && (T.zones(c.f).length ? 'Einzelne Regeln' : 'Firewall'), wan && !c.f.filter && 'Firewall'].filter((x, n, L) => x && L.indexOf(x) === n).map(x => `„${x}“ ist dort noch nicht erlaubt`),
    wans: c => { const Z = T.zones(c.f).filter(z => z.kind === 'external').flatMap(z => z.members), R = rows(c.f, 'interface'), L = Z.length ? Z : Object.keys(R).filter(k => k === 'wan' || ['dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp'].includes(R[k].type4)); return L.filter(k => R[k]); },
    /* every address the firewall has, fixed or not */
    nets: c => all(c.f, 'interface').map(([k, r]) => ({k, dev: r.if || '', name: r.descr || k.toUpperCase(), cidr: (net(r.ipaddr || '') || net(c.now[k] || '') || {}).cidr || ''})),
    _own: c => { const W = T.wans(c); return T.nets(c).filter(x => x.cidr && !W.includes(x.k) && !/^(wg|ovpn|tailscale|lo)\d/.test(x.dev) && net(x.cidr).bits < 32); },
    /* the networks a tunnel can lead to. Where SC Deck decides, they need a zone */
    sites: c => T._own(c).map(x => Object.assign(x, {zone: T.zones(c.f).find(z => z.kind === 'internal' && z.members.includes(x.k))})).filter(x => T.way(c.f) !== 'deck' || x.zone),
    zoneless: c => T.way(c.f) !== 'deck' ? [] : T._own(c).filter(x => !T.zones(c.f).some(z => z.members.includes(x.k))).map(x => x.name),
    picked: (c, o, i) => T.sites(c).filter(x => (o.kind === 'dial' && o.reach === 'site') || (o.nets[i] || []).includes(x.k)),
    dns: f => { const u = rows(f, 'unbound')['']; return !!u && on(u['general.enabled']) && ['', '53'].includes(u['general.port'] || ''); },
    common: L => L.some(x => ['192.168.0.0/24', '192.168.1.0/24', '192.168.2.0/24', '192.168.178.0/24'].some(y => hit(x.cidr, y))) ? 'Dein Netz gibt es in vielen Haushalten und Hotels auch. Dort kann ein Gerät deins dann nicht erreichen.' : '',
    reach: (c, k) => { const n = net(c.now[k] || (rows(c.f, 'interface')[k] || {}).ipaddr || ''), ip = n ? str(n.a) : ''; return {ip, how: !n ? 'none' : within(ip, '100.64.0.0', 10) ? 'shared' : PRIVATE.concat('169.254.0.0/16').some(p => hit(ip, p)) ? 'private' : 'public'}; },
    reachSays: (r, port, name) => r.how === 'private' ? `Vor ${name} steht noch ein Router. Leite dort UDP-Port ${port || 'des Tunnels'} an ${r.ip} weiter, sonst kommt niemand an. Trage oben die Adresse des Routers im Internet ein.` : r.how === 'shared' ? `Der Anbieter von ${name} teilt die Adresse im Internet mit anderen Kunden. So kommt von außen niemand an. Es geht nur über IPv6 oder mit einer eigenen Adresse vom Anbieter.` : '',
    /* 10.99.x that nobody there has, neither as a network nor behind another tunnel */
    _used: (c, P) => T.nets(c).filter(x => !P || x.k !== P.k).map(x => [x.cidr, x.name]).concat(all(c.f, 'wg_server').filter(([i]) => !P || i !== P.id).flatMap(([, r]) => list(r.tunneladdress).map(x => [x, 'Tunnel ' + r.name])), all(c.f, 'wg_client').filter(([i]) => !P || !P.c.some(y => y[0] === i)).flatMap(([, r]) => list(r.tunneladdress).filter(x => !/\/0$/.test(x)).map(x => [x, 'Gegenstelle ' + r.name])),
      all(c.f, 'deck.zones').filter(([i]) => !P || i !== P.z).flatMap(([, z]) => list(z.networks).map(x => [x, 'Zone ' + z.name])), c.hub.n ? [[c.hub.n + '.0/24', 'Tunnel des SC Managers']] : []).filter(x => net(x[0])),
    freeNet: C => { for (let n = 1; n < 255; n++) if (!C.some(c => T._used(c).some(x => hit(x[0], `10.99.${n}.0/24`)))) return '10.99.' + n; return ''; },
    freePort: c => { const L = all(c.f, 'wg_server').map(x => x[1].port).concat(String(c.hub.q || '')); let p = 51820; while (L.includes(String(p))) p++; return String(p); },
    /* what belongs to the tunnel of that name on one firewall. s = its instance, k = its interface, z = its zone, c = who may come in, out = the rule at the WAN */
    parts(f, name) {
      const [id, s] = all(f, 'wg_server').find(x => x[1].name === name) || ['', null]; if (!s) return {id: '', s: null, dev: '', k: '', z: '', c: [], rules: [], own: [], out: []};
      const dev = 'wg' + s.instance, k = (all(f, 'interface').find(x => x[1].if === dev) || [''])[0], z = k ? (all(f, 'deck.zones').find(x => list(x[1].members).includes(k)) || [''])[0] : '', pre = T.pre(name);
      const R = all(f, 'deck.rule').filter(([, r]) => z && list(r.src).concat(list(r.dst)).includes(z)).map(x => ['deck.rule', ...x]), Q = all(f, 'filter').filter(([, r]) => (k && [r.interface, r.source_net, r.destination_net].some(v => list(v).includes(k))) || ((r.description || '').startsWith(pre) && r.protocol !== 'UDP')).map(x => ['filter', ...x]);
      const out = all(f, 'filter').filter(([, r]) => !list(r.interface).includes(k || '-') && r.protocol === 'UDP' && r.action === 'pass' && ((r.description || '').startsWith(pre) || (s.port && r.destination_port === s.port && r.destination_net === '(self)')));
      return {id, s, dev, k, z, c: all(f, 'wg_client').filter(x => list(x[1].servers).includes(id)), rules: R.concat(Q.filter(x => !out.some(y => y[0] === x[1]))), own: [], out};
    },
    /* networks of one side that the other one has as well: the tunnel could not tell them apart */
    clash(C, P, L) {
      const say = (x, c, y) => `${x.cidr} gibt es auf beiden Seiten, auch in ${c.name} (${y[1]}). Ändere das Netz auf einer Seite. Für ein einzelnes Gerät geht es ohne Umbau unter „Zwischen Standorten“.`;
      return L.map((M, n) => { const c = C[1 - n]; if (!c) return ''; for (const x of M) { const y = T._used(c, P[1 - n]).find(u => hit(u[0], x.cidr)); if (y) return say(x, c, y); } return ''; });
    },
    check(o, F, C, P, fresh) {
      const e = {}, L = F.map((i, n) => T.picked(C[n], o, i)), far = list(o.far), two = o.kind === 'site';
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,29}$/.test(o.name)) e.name = 'Buchstaben, Ziffern, Punkt, Strich und Unterstrich, keine Leerzeichen, höchstens 30 Zeichen'; else if (fresh && C.some(c => all(c.f, 'wg_server').concat(all(c.f, 'wg_client')).some(x => x[1].name === o.name) || T.zones(c.f).some(z => z.name === o.name))) e.name = 'Diesen Namen gibt es dort schon';
      if (F.length !== (two ? 2 : 1) || new Set(F).size !== F.length) e.fw = two ? 'Wähle zwei Firewalls' : 'Wähle eine Firewall';
      F.forEach((i, n) => { if (!L[n].length && !(o.kind === 'dial' && o.inet)) e['nets' + i] = 'Wähle mindestens ein Netz'; if (T.way(C[n].f) === 'opn' && L[n].length * (two ? L[1 - n].length : far.length || 1) > 40) e['nets' + i] = 'Das werden zu viele einzelne Regeln. Wähle weniger Netze'; });
      if (!o.tun && o.kind !== 'peer') e.fw = 'Es ist kein freies Netz für den Tunnel da';
      if (o.kind !== 'dial' && !o.here && !o.there) e.dir = 'Wähle mindestens eine Richtung';
      if (two) { T.clash(C, P, L).forEach((w, n) => { if (w) e['nets' + F[n]] = w; }); if (!F.includes(o.accept)) e.accept = 'Wähle, wer annimmt'; }
      if (o.kind === 'peer') {
        const me = net(o.ip), you = net(o.peerIp), used = T._used(C[0], P[0]);
        if (o.pub && !/^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/.test(o.pub)) e.pub = 'Das ist kein Schlüssel von WireGuard'; else if (!o.pub && P[0].s && P[0].c.length) e.pub = 'Ohne ihn gibt es keine Verbindung'; else if (o.pub && P[0].s && o.pub === P[0].s.pubkey) e.pub = 'Das ist der Schlüssel dieser Firewall';
        const wrong = far.find(x => !net(x) || net(x).cidr !== (x.includes('/') ? x : x + '/32') || net(x).bits < 8), dup = far.map(x => [x, used.find(u => hit(u[0], x))]).find(x => x[1]);
        if (!far.length) e.far = 'Zum Beispiel 192.168.50.0/24'; else if (wrong) e.far = `So geht das nicht: ${wrong}. Richtig ist zum Beispiel 192.168.50.0/24`; else if (dup) e.far = `${dup[0]} gibt es auf beiden Seiten, hier als ${dup[1][1]}. Das Netz muss auf einer Seite anders heißen.`;
        if (!me || !/\/\d+$/.test(o.ip) || me.bits < 16) e.ip = 'Zum Beispiel 10.99.1.1/24'; else if (used.some(u => hit(u[0], o.ip))) e.ip = 'Das überschneidet sich mit ' + used.find(u => hit(u[0], o.ip))[1]; if (!you || o.peerIp.includes('/') || (me && you.a === me.a)) e.peerIp = 'Zum Beispiel 10.99.1.2';
        if (o.host && !HOST(o.host)) e.host = 'Ein Name oder eine IP-Adresse, ohne Port'; if (o.host && !PORT(o.hport)) e.hport = 'Eine Zahl von 1 bis 65535'; if (!o.host && !o.accept) e.accept = 'Eine Seite muss annehmen: Trage die Adresse der Gegenstelle ein oder lass diese Firewall annehmen';
      }
      const a = F.indexOf(o.accept);
      if (a >= 0) {
        const c = C[a], r = T.reach(c, o.wan[o.accept]), at = (o.at[o.accept] || '').trim(), k = 'at' + o.accept;
        if (!o.wan[o.accept]) e[two || o.kind === 'peer' ? 'accept' : k] = 'Dort ist kein Internetanschluss zu erkennen';
        if (o.kind === 'peer' && !at) { /* they know it themselves */ } else if (!HOST(at)) e[k] = 'Ein Name oder eine IP-Adresse, ohne Port'; else if (IP.test(at) && PRIVATE.concat('127.0.0.0/8', '169.254.0.0/16').some(p => hit(at, p))) e[k] = 'Diese Adresse gilt nur im eigenen Netz. Von außen ist es eine andere'; else if (r.how === 'shared' && IP.test(at) && within(at, '100.64.0.0', 10)) e[k] = 'Diese Adresse teilt sich der Anbieter mit anderen. Von außen kommt dort niemand an';
        if (!PORT(o.port)) e.port = 'Eine Zahl von 1 bis 65535'; else if (String(c.hub.q || '') === o.port) e.port = 'Diesen Port nimmt dort schon der Tunnel des SC Managers'; else if (all(c.f, 'wg_server').some(([i, x]) => i !== P[a].id && x.port === o.port)) e.port = 'Diesen Port nimmt dort schon ein anderer Tunnel';
      }
      return e;
    },
    /* what one firewall should have. pub: the key of the other end, '' = the second step has to wait for it */
    side(o, F, n, C, pub) {
      const i = F[n], c = C[n], mine = T.picked(c, o, i), two = o.kind === 'site', acc = o.accept === i, other = F[1 - n], far = two ? T.picked(C[1 - n], o, other).map(x => x.cidr) : list(o.far).map(x => net(x).cidr), me = o.kind === 'peer' ? o.ip : `${o.tun}.${n + 1}/24`, base = net(me).cidr;
      const you = two ? `${o.tun}.${2 - n}` : o.peerIp, call = two ? (acc ? null : {host: o.at[other], port: o.port}) : o.host ? {host: o.host, port: o.hport} : null, out = two ? (n ? o.there : o.here) : o.here, into = two ? (n ? o.here : o.there) : o.there, dns = o.kind === 'dial' && o.dns && T.dns(c.f);
      return {kind: o.kind, name: o.name, ip: me, net: base, port: acc ? o.port : '', wan: acc ? o.wan[i] : '', mine, far, dns, inet: o.kind === 'dial' && o.inet, out, into, go: o.kind === 'dial' || !!pub, peer: o.kind === 'dial' ? null : {pub, nets: [you + '/32', ...far], call},
        srv: o.kind !== 'dial' ? {} : {endpoint: o.at[i] || '', peer_dns: dns ? me.split('/')[0] : '', allowed_ips: o.inet ? '0.0.0.0/0,::/0' : [base, ...mine.map(x => x.cidr)].join(',')}};
    },
    /* the rules of the tunnel. z, i = its zone and interface */
    rules(c, d, z, i) {
      const pre = T.pre(d.name), L = [], M = d.mine.map(x => x.cidr), Zs = T.zones(c.f);
      if (T.way(c.f) === 'deck') {
        const r = (name, src, dst, v) => { if (src && dst) L.push({thing: 'deck.rule', v: Object.assign({name: (pre + name).slice(0, 80), src, dst, services: '', action: 'allow', src_net: '', dst_net: ''}, v)}); }, zs = A => [...new Set(A.map(x => x.zone.id))].join(','), led = d.mine.filter(x => x.zone.managed);
        if (d.kind === 'dial') { if (d.dns) r('DNS', z, 'self', {services: 'tcpudp:53'}); if (M.length) r('zu den Netzen hier', z, zs(d.mine), {dst_net: M.join('\n')}); if (d.inet) r('ins Internet', z, Zs.filter(x => x.kind === 'external').map(x => x.id).join(',')); }
        else { if (d.into) r('von der Gegenseite', z, zs(d.mine), {src_net: d.far.join('\n'), dst_net: M.join('\n')}); if (d.out) r('zur Gegenseite', zs(led), z, {src_net: led.map(x => x.cidr).join('\n'), dst_net: d.far.join('\n')}); }
        return L;
      }
      const r = (name, v) => L.push({thing: 'filter', v: Object.assign({enabled: '1', action: 'pass', quick: '1', interface: i, direction: 'in', ipprotocol: 'inet', protocol: 'any', source_net: d.net, description: pre + name}, v)});
      if (d.kind === 'dial') {
        if (d.dns) r('DNS', {protocol: 'TCP/UDP', destination_net: '(self)', destination_port: '53'}); d.mine.forEach(x => r('zu ' + x.name, {destination_net: x.cidr}));
        if (d.inet) { r('nicht auf die Firewall', {action: 'block', destination_net: '(self)'}); PRIVATE.forEach(x => r(`nicht in andere Netze (${x})`, {action: 'block', destination_net: x})); r('ins Internet', {destination_net: 'any'}); }
      } else { if (d.into) d.far.forEach(f => d.mine.forEach(x => r('zu ' + x.name, {source_net: f, destination_net: x.cidr}))); if (d.out) d.mine.forEach(x => d.far.forEach(f => r('von ' + x.name, {interface: x.k, source_net: x.cidr, destination_net: f}))); }
      return L;
    },
    /* from what is there to what should be -> [{thing, id, v}]. Done twice it does nothing the second time; after half of it, the other half */
    plan(c, P, d) {
      const L = [], add = (thing, v, id = '') => { L.push({thing, id, v}); return L.length; }, diff = (thing, id, r, v) => { const n = Object.fromEntries(Object.entries(v).filter(([k, x]) => ['networks', 'tunneladdress', 'servers', 'allowed_ips'].includes(k) ? !same(r[k], x) : (r[k] || '') !== x)); if (Object.keys(n).length) add(thing, n, id); };
      const f = c.f, w = rows(f, 'wg')[''], key = d.name.replace(/[^A-Za-z0-9_]+/g, '_'), N = [d.net, ...d.far].join('\n'), deck = T.way(f) === 'deck';
      if (w && !on(w.enabled)) add('wg', {enabled: '1'});
      const V = Object.assign({tunneladdress: d.ip, port: d.port}, d.srv); let s = P.id, i = P.k, z = P.z;
      if (P.s) diff('wg_server', s, P.s, V); else { const n = add('wg_server', Object.assign({enabled: '1', name: d.name}, Object.fromEntries(Object.entries(V).filter(x => x[1] !== '')))); s = `{#${n}}`; i = `{#${add('interface', {if: `{#${n}.device}`, descr: key, enable: '1', lock: '0'})}}`; }
      if (P.s && !i) i = `{#${add('interface', {if: P.dev, descr: key, enable: '1', lock: '0'})}}`;
      if (deck) { if (z) { if (rows(f, 'deck.zones')[z].members === i) diff('deck.zones', z, rows(f, 'deck.zones')[z], {networks: N}); } else z = `{#${add('deck.zones', {name: d.name, kind: 'internal', members: i, managed: '1', networks: N})}}`; }
      const u = rows(f, 'unbound')[''], A = u ? list(u['general.active_interface']) : []; if (d.dns && A.length && !A.includes(i)) add('unbound', {'general.active_interface': A.concat(i).join(',')});
      if (!d.go) return L;
      if (d.peer) {
        const v = {pubkey: d.peer.pub, tunneladdress: d.peer.nets.join(','), serveraddress: d.peer.call ? d.peer.call.host : '', serverport: d.peer.call ? d.peer.call.port : '', keepalive: d.peer.call ? '25' : ''};
        if (P.c.length) diff('wg_client', P.c[0][0], P.c[0][1], v); else add('wg_client', Object.assign({enabled: '1', name: d.name, servers: s}, Object.fromEntries(Object.entries(v).filter(x => x[1] !== ''))));
      }
      const R = T.rules(c, d, z, i), pre = T.pre(d.name), now = P.rules.filter(([t, , r]) => (t === 'filter' ? r.description || '' : r.name || '').startsWith(pre)), like = ([t, , r], x) => t === x.thing && Object.entries(x.v).every(([k, v]) => ['src', 'dst', 'src_net', 'dst_net', 'services'].includes(k) ? same(r[k], v) : (r[k] || '') === v);
      if (now.length !== R.length || !R.every(x => now.some(y => like(y, x)))) { now.forEach(([t, id]) => add(t, null, id)); R.forEach(x => add(x.thing, x.v)); }      /* what somebody added to it by hand stays */
      const W = {interface: d.wan, destination_port: d.port};
      if (d.wan && P.out.length) { diff('filter', P.out[0][0], P.out[0][1], W); P.out.slice(1).forEach(x => add('filter', null, x[0])); } else if (d.wan) add('filter', Object.assign({enabled: '1', action: 'pass', quick: '1', direction: 'in', ipprotocol: 'inet46', protocol: 'UDP', source_net: 'any', destination_net: '(self)', description: pre + 'Zugang von außen'}, W));
      else P.out.forEach(x => add('filter', null, x[0]));
      return L;
    },
    /* everything of it goes, and nothing that is somebody else's: then it says so instead */
    drop(c, P) {
      const L = [], why = [], f = c.f, out = (thing, id) => L.push({thing, id, v: null}), zone = P.z ? rows(f, 'deck.zones')[P.z] : null, alone = zone && zone.members === P.k; if (!P.s) return {plan: L, why};
      P.rules.forEach(([t, id, r]) => {
        if (t === 'filter') { if (r.interface !== P.k && list(r.interface).length > 1) why.push(`Die Regel „${r.description || 'ohne Namen'}“ gilt auch für andere Schnittstellen. Nimm den Tunnel dort zuerst heraus.`); else out(t, id); return; }
        const more = [r.src, r.dst].some(v => list(v).includes(P.z) && list(v).length > 1);
        if (!alone) { if ((r.name || '').startsWith(T.pre(P.s.name))) out(t, id); } else if (more) why.push(`Die Regel „${r.name}“ gilt auch für andere Zonen. Nimm den Tunnel dort zuerst heraus.`); else out(t, id);
      });
      P.out.forEach(x => out('filter', x[0]));
      const u = rows(f, 'unbound')[''], A = u ? list(u['general.active_interface']) : []; if (P.k && A.includes(P.k)) L.push({thing: 'unbound', id: '', v: {'general.active_interface': A.filter(x => x !== P.k).join(',')}});
      if (zone) { if (alone) out('deck.zones', P.z); else L.push({thing: 'deck.zones', id: P.z, v: {members: list(zone.members).filter(x => x !== P.k).join(',')}}); }
      if (P.k) { if (on(rows(f, 'interface')[P.k].lock)) why.push('Die Schnittstelle des Tunnels ist dort gegen Löschen geschützt. Nimm den Schutz unter Schnittstellen heraus.'); out('interface', P.k); }
      P.c.forEach(([id, r]) => { const S = list(r.servers); if (S.length > 1) L.push({thing: 'wg_client', id, v: {servers: S.filter(x => x !== P.id).join(',')}}); else out('wg_client', id); });
      out('wg_server', P.id); return {plan: why.length ? [] : L, why};
    },
    /* tunnels made by hand: what lies behind them has to be known to their zone, or SC Deck blocks the way there without a word. With the draft on it */
    behind(f) {
      const now = t => Object.fromEntries(all(f, t).map(([i, r]) => [i, Object.assign({}, r, ((((f[t] || {}).draft || {})[i] || {}).op === 'set' && f[t].draft[i].data) || {})])), Z = Object.values(now('deck.zones')).filter(z => z.kind === 'internal' && on(z.managed)), I = all(f, 'interface'), C = Object.values(now('wg_client')).filter(c => c.enabled !== '0');
      return all(f, 'wg_server').flatMap(([id, s]) => {
        const k = (I.find(x => x[1].if === 'wg' + s.instance) || [''])[0], z = k && Z.find(y => list(y.members).includes(k)); if (!z) return [];
        const have = list(z.networks).concat(list(s.tunneladdress), I.filter(x => list(z.members).includes(x[0])).map(x => x[1].ipaddr)).map(x => net(x || '')).filter(Boolean), L = C.filter(c => list(c.servers).includes(id)).flatMap(c => list(c.tunneladdress)).filter(x => { const n = net(x); return n && n.bits && !have.some(h => h.lo <= n.lo && n.hi <= h.hi); });
        return L.length ? [`Zone ${z.name}: Hinter dem Tunnel ${s.name} liegt auch ${[...new Set(L)].join(', ')}. Das kennt die Zone nicht, deshalb ist der Weg dorthin gesperrt. Trage es bei der Zone unter „Weitere Netze“ ein.`] : [];
      });
    },
    up: x => x['peer-status'] === 'online',
    heard: x => { const s = Number(x['latest-handshake-age']); return !x['latest-handshake-age'] ? 'noch nie gesehen' : s < 120 ? 'gerade eben gesehen' : s < 7200 ? `vor ${Math.round(s / 60)} Minuten gesehen` : s < 172800 ? `vor ${Math.round(s / 3600)} Stunden gesehen` : `vor ${Math.round(s / 86400)} Tagen gesehen`; },
    /* P: {firewall: parts} of those that have shown it, W: what WireGuard says there */
    state(t, P, W) {
      const I = Object.keys(P), have = I.filter(i => P[i].s);
      if (!have.length) return {s: 'none', tag: ['off', 'Nicht da'], say: 'Auf den Firewalls ist davon noch nichts oder nichts mehr'};
      if (have.length < t.fw.length) return {s: 'half', tag: ['warn', 'Unvollständig'], say: 'Es gibt ihn nur noch auf einer Seite. Lösche ihn und lege ihn neu an'};
      if (t.o.kind === 'dial') return {s: 'on', tag: have.every(i => P[i].s.enabled !== '0') ? ['ok', 'Bereit'] : ['off', 'Aus'], say: ''};
      if (!I.every(i => P[i].c.length) || (t.o.accept && t.fw.length === 2 && !T.met(t, P))) return {s: 'ready', tag: ['ask', 'Noch nicht verbunden'], say: t.o.kind === 'site' ? 'Die Schlüssel sind da. Von außen ist noch nichts offen' : 'Es fehlt der Schlüssel der Gegenstelle'};
      const x = t.fw.flatMap((i, n) => (W[n] || []).filter(y => y.type === 'peer' && y.if === (P[i] || {}).dev)), up = x.some(T.up), best = x.filter(y => y['latest-handshake-age']).sort((a, b) => a['latest-handshake-age'] - b['latest-handshake-age'])[0];
      return {s: 'on', tag: up ? ['ok', 'Verbunden'] : x.length ? ['warn', 'Keine Verbindung'] : ['off', 'Eingerichtet'], say: best ? 'Zuletzt ' + T.heard(best).replace(/ gesehen$/, '') : ''};
    },
    /* does each of them know the key the other one really has? */
    met: (t, P) => t.fw.every((i, n) => { const q = P[t.fw[1 - n]]; return !q || P[i].c.some(x => x[1].pubkey === q.s.pubkey); }),
    hand: (c, P, o, i) => { const at = o.at[i] || ''; return [`Öffentlicher Schlüssel: ${P.s.pubkey}`, o.accept ? `Adresse im Internet: ${at ? (at.includes(':') ? `[${at}]` : at) + ':' : 'Port '}${o.port}` : 'Diese Seite baut die Verbindung auf', `Eigene Adresse im Tunnel dort: ${o.peerIp}/${net(o.ip) ? net(o.ip).bits : 24}`, `Erlaubte Netze dort (AllowedIPs): ${[o.ip.split('/')[0] + '/32', ...T.picked(c, o, i).map(x => x.cidr)].join(', ')}`].join('\n'); }
  });
  window.ZentraleSeiten = window.ZentraleSeiten || [];
  const L = window.ZentraleSeiten, at = L.findIndex(x => x.area === 'vpn');
  L.splice(at < 0 ? L.length : at, 0, {id: 'tunnel', area: 'vpn', name: 'VPN-Tunnel', say: 'Zugang für mobile Geräte, Tunnel zwischen Standorten oder zu einer anderen Gegenstelle, samt Zone und Regeln.', flow: true, things: T.THINGS, titles: {'deck.rule': 'Richtlinie'}});
})();
