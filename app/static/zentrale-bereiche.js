/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The central (app/areas.py): every other area of the firewalls, OPNsense's own and SC Deck's. One page draws them all: a table with a form for each
   entry, or a page of settings. The fields come from the firewall, in the words OPNsense itself uses there; what is known here is only where a page
   stands and what it is good for. Those lists are files of their own, so two people can add pages without touching the same one:
     zentrale-bereiche-opn.js    OPNsense          zentrale-bereiche-deck.js    SC Deck
     window.ZentraleSeiten.push({id, area, name, say, things: [..], short: {thing: [fields shown in the table]}, when: {thing: {field: [other field, values]}}, words: {field: label}})
   Draft, check, release, first one then the others, the way back: as for single rules (zentrale-einzeln.js), buttons with "b" in front.
   Everything a firewall says is untrusted text and only enters the page through esc(). A secret is never shown, only that there is one. tests/e2e_bereiche.py */
window.ZentraleSeiten = window.ZentraleSeiten || [];
window.ZentraleBereiche = Z => {
  'use strict';
  const {S, esc, b, tag, opt, ago, fw} = Z, {STATE, WHY, MAY} = Z.words, $ = i => document.getElementById(i), n1 = (n, a, z) => n === 1 ? '1 ' + a : n.toLocaleString('de-DE') + ' ' + z;
  const AREA = {edit: 'Einzelne Regeln', net: 'Netzwerk', wan: 'Internetanschluss', routes: 'Routen', dns: 'DNS und DHCP', fw: 'Firewall', vpn: 'VPN', services: 'Dienste', system: 'System', users: 'Benutzer und Zertifikate', update: 'Updates und Sicherungen',
    deck_guards: 'Wächter', deck_profiles: 'Schutzprofile', deck_nat: 'NAT', deck_tls: 'Entschlüsselung', deck_net: 'Zonen und Netze', deck_logs: 'Logs und Auswertungen', deck_system: 'SC Deck'};
  window.ZentraleSeiten.forEach(p => { if (p.show) p.things = [p.show]; });      /* what is going on there: drawn by zentrale-anzeige.js */
  const PAGES = window.ZentraleSeiten, page = i => PAGES.find(p => p.id === i), of = n => PAGES.find(p => !p.flow && p.things.includes(n)) || PAGES.find(p => p.things.includes(n)), LIVE = ['queued', 'trial', 'asked'];
  const V = {id: '', pick: '', fits: {}, keys: {}, e: null, out: false, q: '', all: false, adv: false, err: '', at: '', off: {}, first: '', undo: false, tm: 0, tries: 0, also: [], miss: {}};
  const D = () => (S.r && S.r.areas_) || {fw: {}}, one = i => D().fw[i] || {}, name = i => esc((fw(i) || {}).name || ''), tools = t => `<div class="tools foot">${t}</div>`, cur = () => S.page.startsWith('a_') ? page(S.page.slice(2)) : null, on = () => !S.add && (S.page === 'areas' || !!cur());
  const NOT = Object.assign({}, MAY, {plugin: 'SC Deck ist dort zu alt', area: 'Dort noch nicht erlaubt'}), mine = f => f.state === 'active' && f.may > 1, list = () => ((S.d && S.d.fw) || []).filter(mine);
  const why = (f, p) => { const x = one(f.id); return x.may ? NOT[x.may] : p && !(x.allow || []).includes(p.area) ? NOT.area : p && x.cat && x.cat.length && !p.things.some(t => x.cat.some(c => c[0] === t)) ? 'Gibt es dort nicht' : ''; }, able = p => list().filter(f => !why(f, p));
  const err = at => (V.err && V.at === at ? `<p class="err" role="alert">${esc(V.err)}</p>` : ''), pw = id => `<label class="fld"><span>Freigabe-Passwort</span><input id="${id}" type="password" autocomplete="off"></label>`;
  const live = i => { const j = one(i).job; return !!j && (LIVE.includes(j.s) || j.s === 'held'); }, waits = () => list().filter(f => one(f.id).n), total = () => waits().reduce((n, f) => n + one(f.id).n, 0);
  const HOW = {run: 'Aktion wartet', add: 'Neu', set: 'Geändert', del: 'Wird gelöscht'}, STALE = {changed: 'Dort inzwischen geändert', gone: 'Dort inzwischen gelöscht'}, CODE = {off: 'Der Dienst ist dort ausgeschaltet. Schalte ihn zuerst ein', dead: 'Der Dienst läuft danach nicht', note_off: 'Der Dienst dafür ist dort ausgeschaltet. Bis du ihn einschaltest, bewirkt das nichts', note_deaf: 'Dnsmasq vergibt auf diesem Netz keine Adressen. Nimm es bei Dnsmasq unter „Schnittstelle“ dazu', note_key: 'Der hinterlegte Abo-Schlüssel wird dabei gelöscht, diese Ausgabe braucht keinen. Für eine Ausgabe mit Abo gibst du ihn später neu ein', note_rules: 'Bei Dnsmasq ist keine Schnittstelle ausgewählt. Dann öffnet OPNsense die Firewall nicht für DHCP. Wähle dort die Netze aus', changed: 'Dort hat sich gerade etwas geändert', area: 'Diesem Bereich wurde dort nicht zugestimmt', order: 'Ein Eintrag, der dafür nötig ist, fehlt', timeout: 'Die Firewall hat zu lange gebraucht', failed: 'Die Firewall konnte das nicht ausprobieren', dns: 'Die Firewall findet ihre Update-Quelle nicht, weil ihr DNS keine Antwort gibt', missing: 'Das gibt es in dieser Version von OPNsense nicht'};

  // ---------------------------------------------------------------- the server
  async function send(at, what, o = {}) {
    V.err = ''; V.at = at;
    const j = await Z.roll(what, o, '/api/areas/');
    if (typeof j === 'string') { V.err = j; return null; }
    return j;
  }
  const quiet = async (what, o) => { const own = !S.busy; if (own) S.calm = true; try { const j = await Z.roll(what, o, '/api/areas/'); return typeof j === 'string' ? null : j; } finally { if (own) S.calm = false; } };      /* reading along in the background: a click waits for it (zentrale.js) */
  const own = (...o) => Object.assign(Object.create(null), ...o);      /* names of fields come from the firewall: dnsmasq has one called constructor */
  const keep = (i, f) => { Object.values(f.things).forEach(t => { t.options = own(t.options); }); V.fits[i] = f; V.keys[i] = key(i, Object.keys(f.things)); };
  const want = (i, p) => [...new Set([...(p && !p.show ? p.things.filter(t => !(one(i).cat || []).length || one(i).cat.some(c => c[0] === t)) : []), ...(p && p.beside ? p.beside.filter(t => (one(i).cat || []).some(c => c[0] === t)) : []), ...(V.out || p ? one(i).things || [] : [])])];
  const key = (i, T) => JSON.stringify([T.slice().sort().map(t => [t, (one(i).have || {})[t]]), one(i).rev]);
  /* with every look at the server: what the page needs is fetched, or asked for when the firewall has not shown it yet */
  async function load() {
    clearTimeout(V.tm); if (!on() || !S.r) return;
    if (cur() && cur().show) N.load();
    if (cur() && cur().flow && !V.out) return X().load();
    const p = cur() && !cur().flow ? cur() : null, A = able(p).map(f => f.id); if (!V.e) V.id = A.includes(V.pick) ? V.pick : A.includes(V.id) ? V.id : A[0] || '';
    const I = [...new Set((p && V.id ? [V.id] : []).concat(V.also, V.out ? waits().map(f => f.id) : []))]; let more = false;
    for (const i of I) {
      const x = one(i); if (x.look || x.err || live(i)) { more = more || !!x.look; continue; }
      let T = want(i, V.also.includes(i) || i === V.id ? p : null); if (V.e && V.e.need && i === V.id) T = [...new Set(T.concat(V.e.need))];
      const lack = T.filter(t => !(x.have || {})[t]);
      if (!T.length) continue;
      if (lack.length) { if (await quiet('ask', {fw: [i], things: T})) more = true; continue; }
      if (V.keys[i] !== key(i, T) && !(V.e && i === V.id && V.fits[i])) { const j = await quiet('get', {fw: i, things: T}); if (j && j.fit) keep(i, j.fit); }
    }
    if (more) { if (V.tries++ < 60) V.tm = setTimeout(Z.load, 600); } else V.tries = 0;
  }
  const settled = async (I, n = 0) => { await Z.load(); if (!I.some(i => one(i).look)) return true; if (n > 120) return false; await new Promise(r => setTimeout(r, 500)); return settled(I, n + 1); };

  const N = window.ZentraleAnzeige(Z, {cur, able: p => able(p), list, live: i => live(i), chips: (...a) => chips(...a), err: () => V.err, first: () => V.pick || V.id,
    act: async (i, n, id, act, v) => { const j = await send('show', 'put', {fw: i, thing: n, id, v: v || null, act, also: [], things: []}); if (j) delete V.keys[i]; return !!j; }});
  const FH = {cur, able: p => able(p), list, one, live: i => live(i), quiet, chips: (...a) => chips(...a), first: () => V.pick || V.id,
    many: async (plan, tunnel) => (await send('flow', 'many', tunnel ? {plan, tunnel} : {plan})) ? (Object.keys(plan).forEach(i => { delete V.keys[i]; }), '') : V.err, out: () => { V.out = true; V.err = ''; Z.draw(true); Z.load(); }};
  const W = window.ZentraleNetz(Z, FH), G = window.ZentraleWg(Z, FH), U = window.ZentraleTunnel(Z, FH), X = () => ({wgdev: G, tunnel: U})[cur().id] || W;      /* the pages with a way of their own */
  // ---------------------------------------------------------------- pieces
  const chips = (a, F, now, sub, p) => `<div class="mc" role="group" aria-label="Firewall">${F.map(f => `<button data-a="${a}" data-v="${f.id}" aria-pressed="${now(f.id)}"${why(f, p) ? ' disabled' : ''}><b>${esc(f.name)}</b>${why(f, p) || sub(f) ? `<small>${why(f, p) || sub(f)}</small>` : ''}</button>`).join('')}</div>`;
  const which = p => list().length < 2 ? '' : chips('bfw', list(), i => i === V.id, f => one(f.id).n ? n1(one(f.id).n, 'Änderung wartet', 'Änderungen warten') : '', p);
  const waiting = () => { const n = total(), run = list().some(f => live(f.id)), last = !n && !run && list().some(f => one(f.id).undo);
    return n || run ? `<section class="card wt2"><div class="lh"><h2>${run ? 'Wird gerade übertragen' : n1(n, 'Änderung wartet', 'Änderungen warten')}</h2></div><p>${run ? 'Neues lässt sich dort erst danach vorbereiten.' : 'Auf den Firewalls gilt noch nichts davon.'}</p><div class="tools">${b('bout', run ? 'Ansehen' : 'Prüfen und übertragen', 'main')}</div></section>` : last ? `<div class="tools">${b('bout', 'Zuletzt übertragen', 'sm')}</div>` : ''; };
  const field = (t, k) => t.form.find(f => f[0] === k) || [k, k, 'text', '', false, false], WORDS = window.ZentraleFelder || {}, label = (p, t, k) => (p && p.words && p.words[k]) || WORDS[field(t, k)[1]] || field(t, k)[1] || k;
  const BOOL = ['checkbox', 'boolean'];
  /* a value the way a person reads it: the names of the choices, yes and no, never a secret */
  function word(t, k, v) {
    const f = field(t, k), O = t.options[k] || [];
    if (f[5]) return v ? 'hinterlegt' : 'keiner';
    if (BOOL.includes(f[2]) || (f[2] === 'fixed' && /^[01]$/.test(v))) return v === '1' ? 'An' : 'Aus';
    if (v === '' || v == null) return 'leer';
    if (O.length) return v.split(',').map(x => { const o = O.find(y => y[0] === x); return o ? o[1] || o[0] : x; }).join(', ');
    if (f[2] === 'list') return v.split(',').join(', ');
    return v.length > 120 ? v.slice(0, 120) + ' …' : v;
  }
  /* what an entry is called: one of the usual fields, else the first of its form, in the words of its choice */
  const titleOf = (t, r) => ['descr', 'description', 'name', 'hostname', 'host', 'network', 'target', 'ident', 'interface', 'tag', 'if'].map(k => r[k]).find(v => typeof v === 'string' && v && v[0] !== '{') || t.form.slice(0, 1).filter(f => !f[5] && !BOOL.includes(f[2]) && typeof r[f[0]] === 'string' && r[f[0]] && r[f[0]][0] !== '{').map(f => word(t, f[0], r[f[0]]))[0] || '';
  const merged = (t, i) => { const d = t.draft[i]; return own(i.startsWith('new:') ? t.new : t.rows[i], d && !['del', 'run'].includes(d.op) ? d.data : {}); };
  const press = (t, n, i, d) => (t.acts || []).filter(() => !d && !live(V.id)).map(a => b('bact', esc(a[1]), 'sm', `${a[0]} ${n} ${i}`)).join(''), actOf = (t, d) => esc(((t.acts || []).find(a => a[0] === d.data.act) || [])[1] || d.data.act);
  const said = ([code, k, text], p, t) => `${k && t ? esc(label(p, t, k)) + ': ' : ''}${esc(text || CODE[code] || 'Das nimmt die Firewall so nicht an')}`;
  const noted = (d, p, t) => (d.note || []).map(x => `<small class="nt">Hinweis: ${said(x, p, t)}</small>`).join('');
  const search = () => `<label class="fld"><span>Suchen</span><input id="b-q" data-b="q" value="${esc(V.q)}" autocomplete="off" autocapitalize="off" spellcheck="false"></label>`;

  function hold(p) {
    const L = list(), x = one(V.id), f = V.fits[V.id];
    if (!S.r) return '<p class="none">Wird geladen …</p>';
    if (!L.length) return '<div class="empty"><h2>Noch keine Firewall</h2><p>Verbinde zuerst eine Firewall. Danach verwaltest du sie von hier aus.</p></div>';
    if (!able(p).length) return `${which(p) || `<p class="note">${name(L[0].id)}: ${why(L[0], p)}.</p>`}<p class="note mt">Erlaube auf der Firewall unter <b>System › SC Manager</b> den Bereich <b>${AREA[p.area]}</b>. Erst dann zeigt sie, was dort eingestellt ist. Das geht mit Absicht nur dort.</p>`;
    if (f && want(V.id, p).every(t => f.things[t])) return '';
    return `${which(p)}<section class="card mt"><h2>${name(V.id)}</h2>${x.err ? `<p class="err" role="alert">${x.err === 'big' ? 'Das ist zu viel für eine Übertragung.' : 'Die Firewall konnte das nicht liefern.'}</p>${tools(b('breload', 'Noch einmal', 'main', V.id))}` : `<p role="status">Die Firewall zeigt gerade ihren Stand.${V.tries > 15 ? ' Das dauert länger als sonst.' : ''}</p>`}</section>`;
  }

  // ---------------------------------------------------------------- "Alle Bereiche"
  function areas() {
    if (V.out) return overview();
    const q = V.q.trim().toLowerCase(), H = PAGES.filter(p => !q || [p.name, p.say, AREA[p.area]].join(' ').toLowerCase().includes(q));
    return `${waiting()}<section class="card">${search()}${Object.keys(AREA).filter(a => H.some(p => p.area === a)).map(a => { const n = able({area: a, things: []}).length, L = list().length; return `<div class="lh"><h3>${AREA[a]}</h3><span>${!L ? '' : n === L ? (L === 1 ? 'erlaubt' : 'überall erlaubt') : n ? `auf ${n} von ${L} erlaubt` : 'noch nicht erlaubt'}</span></div><div class="les ar">${H.filter(p => p.area === a).map(p => `<div class="le"><span>${p.name}<small>${p.say}</small></span><button class="btn sm" data-a="go" data-v="a_${p.id}" aria-label="${p.name} öffnen">Öffnen</button></div>`).join('')}</div>`; }).join('') || '<p class="small">Nichts gefunden.</p>'}</section>`;
  }

  // ---------------------------------------------------------------- one page
  /* which fields a line shows, and the columns of a whole list: what stands in at least one line. With room they stand below each other, else in a row (.co in zentrale-kern.css) */
  const told = (p, n, t, r) => ((p.short || {})[n] || t.form.filter(f => !f[4] && !f[5]).map(f => f[0]).slice(0, 5)).filter(k => k in r && r[k] !== '' && word(t, k, r[k]) !== titleOf(t, r));
  const cols = (p, n, t, L) => { const H = new Set(L.flatMap(i => told(p, n, t, merged(t, i)))); return ((p.short || {})[n] || t.form.map(f => f[0])).filter(k => H.has(k)); };
  function row(p, n, t, i, C) {
    const d = t.draft[i], r = merged(t, i), st = t.stale[i], v = `${n} ${i}`, nm = esc(titleOf(t, r) || (d && d.name) || 'Ohne Namen'), F = told(p, n, t, r);
    return `<div class="le mw rr${d && d.op === 'del' ? ' del' : ''}"><span><span class="ln">${nm}${d ? `<em>${d.op === 'run' ? actOf(t, d) + ' wartet' : HOW[d.op]}</em>` : ''}</span><small class="rv">${C.map(k => F.includes(k) ? `<span><i>${esc(label(p, t, k))}: </i>${esc(word(t, k, r[k]))}</span>` : '<span class="no"></span>').join('')}</small>${d ? d.open.map(k => `<small class="err">${esc(label(p, t, k))}: hier noch auswählen</small>`).join('') + d.bad.map(x => `<small class="err">${said(x, p, t)}</small>`).join('') + noted(d, p, t) : ''}${st ? `<small class="err">${STALE[st]}</small>` : ''}</span>
      <div class="tools">${st ? decide(V.id, n, i, st) : live(V.id) ? '' : d && d.op === 'del' ? b('bdrop', 'Behalten', 'sm', v) : d && d.op === 'run' ? b('bdrop', 'Verwerfen', 'sm', v) : press(t, n, i, d) + (t.ops.includes('set') || i.startsWith('new:') ? b('bedit', 'Ändern', 'sm', v) : '') + (d ? b('bdrop', 'Verwerfen', 'sm', v) : t.ops.includes('del') ? b('bdel', 'Löschen', 'sm', v) : '')}</div></div>`;
  }
  const decide = (fid, n, i, st) => (st === 'gone' ? '' : `<button class="btn sm" data-a="bset" data-f="${fid}" data-v="mine ${esc(n)} ${esc(i)}">Meine Änderung behalten</button>`) + `<button class="btn sm" data-a="bset" data-f="${fid}" data-v="there ${esc(n)} ${esc(i)}">Den Stand dort nehmen</button>`;
  function table(p, n, t) {
    const q = V.q.trim().toLowerCase(), I = Object.keys(t.rows).concat(Object.keys(t.draft).filter(i => i.startsWith('new:'))), H = I.filter(i => !q || Object.entries(merged(t, i)).map(([k, v]) => word(t, k, v)).join(' ').toLowerCase().includes(q)), L = V.all || q ? H : H.slice(0, 60), C = cols(p, n, t, L);
    return `<div class="lh"><h3>${esc((p.titles || {})[n] || p.name)}</h3>${t.ops.includes('add') && !live(V.id) ? b('bnew', 'Hinzufügen', 'sm', n) : ''}</div>${I.length > 8 ? search() : ''}<div class="les co" style="--n:${C.length || 1}">${C.length && L.length ? `<div class="lc" aria-hidden="true"><span></span>${C.map(k => `<span>${esc(label(p, t, k))}</span>`).join('')}<span></span></div>` : ''}${L.map(i => row(p, n, t, i, C)).join('') || `<p class="small">${q ? 'Nichts gefunden.' : 'Noch nichts da.'}</p>`}</div>${H.length > L.length ? b('ball', `Alle ${H.length.toLocaleString('de-DE')} zeigen`, 'sm') : ''}`;
  }
  function sheet(p, n, t) {
    const r = merged(t, ''), d = t.draft[''], st = t.stale[''], run = d && d.op === 'run', F = t.form.filter(f => shows(p, n, r, f[0]) && (!f[4] || (d && f[0] in d.data)));
    return `<div class="lh"><h3>${esc((p.titles || {})[n] || p.name)}</h3>${live(V.id) || !t.ops.includes('set') || st || run ? '' : b('bedit', 'Ändern', 'sm', n + ' ')}</div>${st ? `<p class="err">${STALE[st]}</p><div class="tools">${decide(V.id, n, '', st)}</div>` : ''}${d ? d.bad.map(x => `<p class="err">${said(x, p, t)}</p>`).join('') + d.open.map(k => `<p class="err">${esc(label(p, t, k))}: hier noch auswählen</p>`).join('') : ''}
      ${F.map(f => `<div class="kv"><span>${esc(label(p, t, f[0]))}${d && f[0] in d.data ? ' <em>geändert</em>' : ''}</span><b>${esc(word(t, f[0], r[f[0]]))}</b></div>`).join('')}${run ? `<p class="note mt">${actOf(t, d)} wartet auf die Freigabe.</p>` : ''}${d && !live(V.id) ? `<div class="tools">${b('bdrop', run ? 'Verwerfen' : 'Meine Änderung verwerfen', 'sm', n + ' ')}</div>` : press(t, n, '', d) ? `<div class="tools">${press(t, n, '', d)}</div>${(t.acts || []).filter(a => a[2]).map(a => `<p class="small">${esc(a[1])}: ${esc(a[2])}</p>`).join('')}` : ''}`;
  }
  function body(p) {
    if (V.e) return form(p); if (V.out) return overview();
    if (p.flow) return waiting() + (able(p).length ? X().body() : hold(p));
    if (p.show) return waiting() + (able(p).length ? N.body(p) || '<p class="none">Wird geladen …</p>' : hold(p));
    const h = hold(p); if (h) return waiting() + h;
    const f = V.fits[V.id], T = p.things.filter(t => f.things[t]);
    return `${waiting()}${which(p)}${err('list')}${p.hint ? p.hint(f.things).map(x => `<p class="note">${esc(x)}</p>`).join('') : ''}${T.map(n => `<section class="card mt">${(f.things[n].kind === 'page' ? sheet : table)(p, n, f.things[n])}</section>`).join('')}<p class="small mt">Stand von ${name(V.id)}: ${ago(Math.min(...T.map(n => f.things[n].t)))}. Alles bleibt ein Entwurf, bis du es freigibst.</p>`;
  }

  // ---------------------------------------------------------------- the form of one entry
  const shows = (p, n, v, k) => { const c = (p.when || {})[n], w = own(c)[k]; return !w || w[1].includes(v[w[0]] || ''); };
  function control(t, f, k, v) {
    const id = 'bf-' + f, O = t.options[k[0]] || [], at = `id="${id}" data-bf="${esc(k[0])}"`, many = k[2] === 'select_multiple';
    if (k[2] === 'fixed') return `<b id="${id}">${esc(word(t, k[0], v))}</b>`;      /* only shown: set on the firewall itself */
    if (BOOL.includes(k[2])) return `<select ${at}><option value="1"${v === '1' ? ' selected' : ''}>An</option><option value="0"${v === '1' ? '' : ' selected'}>Aus</option></select>`;
    if (many) { const H = v ? v.split(',') : []; return `<div class="mc" id="${id}">${O.map(([x, w]) => `<button type="button" data-a="btick" data-k="${esc(k[0])}" data-v="${esc(x)}" aria-pressed="${H.includes(x)}"><b>${esc(w || x)}</b></button>`).join('') || '<span class="small">Dort gibt es nichts zur Auswahl.</span>'}</div>`; }
    if (k[2] === 'list') { const H = v ? v.split(',') : [], more = O.filter(o => o[0] && !H.includes(o[0])); return `<textarea ${at} rows="4" aria-label="${esc(k[1])}" autocapitalize="off" spellcheck="false">${esc(H.join('\n'))}</textarea><small>Ein Eintrag je Zeile</small>${more.length ? `<select data-bl="${esc(k[0])}" aria-label="${esc(k[1])}: vorhandenes hinzufügen"><option value="">Vorhandenes hinzufügen</option>${more.map(([x, w]) => `<option value="${esc(x)}">${esc(w || x)}</option>`).join('')}</select>` : ''}`; }
    if (O.length) { const has = O.some(o => o[0] === v); return `<select ${at}>${has ? '' : `<option value="${esc(v)}" selected>${v ? esc(v) : 'Bitte wählen'}</option>`}${O.map(([x, w]) => `<option value="${esc(x)}"${x === v ? ' selected' : ''}>${esc(w || x || 'Nichts')}</option>`).join('')}</select>`; }
    if (k[5]) return `<input ${at} type="password" autocomplete="new-password" placeholder="${v === true ? 'Hinterlegt. Leer lassen, um ihn zu behalten' : ''}">`;
    if (k[2] === 'textbox') return `<textarea ${at} rows="4" autocapitalize="off" spellcheck="false">${esc(v)}</textarea>`;
    return `<input ${at} value="${esc(v)}" autocomplete="off" autocapitalize="off" spellcheck="false">`;
  }
  const short = h => { const t = String(h || '').replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim(); return t.length > 260 ? t.slice(0, 257) + ' …' : t; };
  function form(p) {
    const e = V.e, t = V.fits[V.id].things[e.n], F = t.form.filter(f => shows(p, e.n, e.v, f[0])), base = F.filter(f => !f[4]), adv = F.filter(f => f[4]), one_ = f => `<${['select_multiple', 'list'].includes(f[2]) ? 'div role="group"' : 'label'} class="fld"><span>${esc(label(p, t, f[0]))}</span>${control(t, t.form.indexOf(f), f, e.v[f[0]] == null ? '' : e.v[f[0]])}${short(f[3]) ? `<small>${esc(short(f[3]))}</small>` : ''}${e.bad.filter(x => x[1] === f[0]).map(x => `<small class="err" role="alert">${said([x[0], '', x[2]])}</small>`).join('')}</${['select_multiple', 'list'].includes(f[2]) ? 'div' : 'label'}>`;
    const O = able(p).filter(f => f.id !== V.id && !live(f.id));
    return `<section class="card set wide rf"><h2>${e.fresh ? 'Hinzufügen' : t.kind === 'page' ? esc(p.name) + ' ändern' : esc(titleOf(t, t.rows[e.i] || e.v) || 'Eintrag') + ' ändern'}</h2><p>${esc((p.titles || {})[e.n] || p.name)}, für ${name(V.id)}. Übertragen wird erst, wenn du es freigibst.</p>${e.bad.filter(x => !F.some(f => f[0] === x[1])).map(x => `<p class="err" role="alert">${said(x, p, t)}</p>`).join('')}
      ${base.map(one_).join('')}${adv.length ? `<div class="tools mt">${b('badv', V.adv ? 'Weniger zeigen' : `Alle Einstellungen zeigen (${adv.length} weitere)`, 'sm')}</div>${V.adv ? adv.map(one_).join('') : ''}` : ''}
      ${O.length ? `<h3>Auch auf anderen Firewalls?</h3>${chips('balso', O, i => V.also.includes(i), f => !V.also.includes(f.id) ? '' : (one(f.id).have || {})[e.n] ? 'Bekommt es auch' : 'Zeigt gerade ihren Stand', p)}${V.also.length ? '<p class="small mt">Karten und andere Auswahlen werden dort nach ihrem Namen gesucht. Was dort anders heißt, wählst du danach aus.</p>' : ''}` : ''}
      ${err('form')}${tools(b('bsave', 'In den Entwurf', 'main') + b('bend', 'Abbrechen'))}</section>`;
  }

  // ---------------------------------------------------------------- every change of every firewall
  const inc = () => waits().filter(f => !V.off[f.id] && !live(f.id)).map(f => f.id), good = i => { const f = V.fits[i], c = one(i).check; return !!f && !!c && c.sha === f.sha && !c.bad && f.ready; }, there = i => V.fits[i] && (one(i).things || []).every(t => V.fits[i].things[t]);
  const FLOW = [...new Set(['wg', 'wg_server', 'wg_client', ...PAGES.filter(p => p.flow).flatMap(p => p.things)])], rank = n => FLOW.indexOf(n) + 1 || 99;      /* in the order it is built: the VLAN before its interface */
  /* what goes out, in words: field by field, before and after */
  function line(i, n, t, id) {
    const d = t.draft[id], p = of(n), st = t.stale[id], was = d.was || {};
    const at = Object.fromEntries(t.form.map((f, x) => [f[0], x])), K = Object.keys(d.data).sort((a, b) => (at[a] ?? 999) - (at[b] ?? 999));
    const say = d.op === 'run' ? [actOf(t, d), ...(t.acts || []).filter(a => a[0] === d.data.act && a[2]).map(a => esc(a[2])), ...(d.said || []).map(x => `${esc(x[0])}: ${esc(x[1])}`), 'Eine Aktion lässt sich nicht zurücknehmen.'] : d.op === 'del' ? Object.keys(was).slice(0, 8).map(k => `<i>${esc(label(p, t, k))}:</i> ${esc(word(t, k, was[k]))}`) : K.filter(k => d.op === 'set' || (d.data[k] !== '' && d.data[k] !== (t.new || {})[k]) || d.data[k] === '1').map(k => `<i>${esc(label(p, t, k))}:</i> ${d.op === 'set' ? (field(t, k)[5] ? 'wird neu gesetzt' : esc(word(t, k, was[k])) + ' → ' + esc(word(t, k, d.data[k]))) : esc(word(t, k, d.data[k]))}`);
    return `<div class="le mw rr${d.op === 'del' ? ' del' : ''}"><span>${esc(t.kind === 'page' && p ? p.name : d.name || (p && p.name) || n)}<small>${esc(p ? (p.titles || {})[n] || p.name : n)}${d.op === 'run' ? say.map(x => '<br>' + x).join('') : `<span class="wv">${say.map(x => `<span>${x}</span>`).join(' ')}</span>`}</small>${d.open.map(k => `<small class="err">${esc(label(p, t, k))}: hier noch auswählen</small>`).join('')}${d.bad.map(x => `<small class="err">${said(x, p, t)}</small>`).join('')}${noted(d, p, t)}${st ? `<small class="err">${STALE[st]}</small>` : ''}</span>${tag(d.op === 'del' ? ['off', 'Löschen'] : d.op === 'add' ? ['ok', 'Neu'] : d.op === 'run' ? ['ask', 'Aktion'] : ['ask', 'Geändert'])}
      <div class="tools">${st ? decide(i, n, id, st) : live(i) ? '' : (d.op === 'del' || d.op === 'run' || !p || p.flow ? '' : b('bopen', d.open.length || d.bad.length ? 'Öffnen und entscheiden' : 'Öffnen', 'sm' + (d.open.length || d.bad.length ? ' main' : ''), `${i} ${n} ${id}`)) + b('boff', 'Verwerfen', 'sm', `${i} ${n} ${id}`)}</div></div>`;
  }
  const last = () => { const J = list().map(f => [f.id, one(f.id).job]).filter(([, j]) => j), run = J.find(([, j]) => LIVE.includes(j.s) || j.s === 'held'), t = run || J.sort((x, y) => y[1].t - x[1].t)[0]; return t ? J.filter(([, j]) => j.r === t[1].r) : []; };
  function round() {
    const J = last(); if (!J.length) return '';
    const st = s => J.filter(([, j]) => s.includes(j.s)), held = st(['held']), run = st(LIVE), bad = st(['back', 'refused', 'late']), back = J[0][1].kind === 'undo', r = J[0][1].r, may = J.every(([i]) => fw(i).may > 2), U = J.filter(([i]) => one(i).undo).map(([i]) => i), code = j => (j.why || '').split(' ')[0], told = j => (/^apply refused: (\S.*)/.exec(j.why || '') || [])[1];
    const say = j => j.s === 'trial' ? 'Gilt erst, wenn sie sich danach neu gemeldet hat. Sonst geht sie nach 5 Minuten von selbst zurück.' : j.s === 'asked' ? 'Dort muss jemand zustimmen, unter System › SC Manager.' : j.s === 'back' ? `Dort gilt wieder der Stand davor. ${told(j) ? esc(told(j)) : code(j) === 'apply' ? 'Die Firewall hat die Änderung nicht angenommen.' : WHY[code(j)] || ''}` : j.s === 'ok' && code(j) === 'left' ? WHY.left : ['refused', 'late'].includes(j.s) ? WHY[code(j)] || (j.s === 'late' ? WHY.late : 'Dort ist nichts geändert.') : '';
    return `<section class="card"><h2>${run.length ? (back ? 'Wird zurückgenommen' : 'Wird übertragen') : held.length ? (bad.length ? 'Angehalten' : 'Die erste hat es übernommen') : back ? 'Zuletzt zurückgenommen' : 'Zuletzt übertragen'}</h2><div class="les">${J.map(([i, j]) => `<div class="le mw rr"><span>${name(i)}<small>${n1(j.n || 0, 'Änderung', 'Änderungen')}${j.at ? ', ' + ago(j.at) : ''}${say(j) ? '<br>' + say(j) : ''}</small></span>${tag(j.kind === 'undo' && j.s === 'ok' ? ['off', 'Zurückgenommen'] : STATE[j.s])}</div>`).join('')}</div>
      ${err('round')}${!may ? '' : held.some(([, j]) => j.pair) && bad.length ? '<p class="note">Der Tunnel geht nur auf beiden Seiten. Auf der anderen wurde nichts geöffnet. Brich ab und übertrage beide noch einmal.</p>' + tools(b('bcancel', 'Abbrechen', 'main', r)) : held.length && !run.length ? tools(b('brest', 'Auf die übrigen übertragen', 'main', r) + b('bcancel', 'Abbrechen', '', r)) : held.length || run.some(([, j]) => j.s === 'asked' || !j.sent) ? tools(b('bcancel', 'Abbrechen', '', r)) : !run.length && U.length ? (V.undo ? `${pw('bu-pw')}${err('undo')}${tools(b('bundo', 'Zurücknehmen', 'main') + b('bunask', 'Doch nicht'))}` : tools(b('baskundo', 'Zurücknehmen')) + '<p class="small">Das geht einen Tag lang.</p>') : ''}</section>`;
  }
  function give(I) {
    if (!I.length) return '';
    const wait = I.filter(i => one(i).look), first = I.includes(V.first) ? V.first : I[0];
    if (wait.length || !I.every(there)) return `<p class="note" role="status">${wait.length ? wait.map(name).join(', ') : 'Die Firewall'} prüft gerade, ob alles dort geht.</p>`;
    if (I.some(i => !V.fits[i].ready)) return '<p class="note">Weiter geht es, wenn die rot markierten Einträge entschieden sind.</p>';
    if (!I.every(good)) return `<section class="card set"><h2>${I.some(i => one(i).check && one(i).check.sha === V.fits[i].sha && one(i).check.bad) ? 'Noch geht nicht alles' : 'Zuerst prüfen'}</h2><p>${I.length === 1 ? 'Die Firewall probiert' : 'Jede Firewall probiert'} die Änderungen an einer Kopie aus und sagt, was dort nicht geht.</p>${err('go')}${tools(b('bcheck', 'Prüfen', 'main'))}</section>`;
    if (!I.every(i => fw(i).may > 2)) return '<p class="note">Alles ist vorbereitet und geprüft. Freigeben kann es jemand mit dem Recht dazu.</p>';
    return `<section class="card set"><h2>${I.length > 1 ? 'Zuerst auf einer, dann auf den übrigen' : 'Übertragen'}</h2><p>Erreicht die Firewall danach den SC Manager nicht mehr oder steht ein Dienst, nimmt sie alles nach 5 Minuten von selbst zurück.${I.length > 1 ? ' Die übrigen bekommen es erst, wenn du es dann sagst.' : ''}</p>${I.length > 1 ? `<div class="fld"><span>Zuerst auf</span>${I.map(i => opt('bfirst', i, first, name(i), n1(one(i).n, 'Änderung', 'Änderungen'))).join('')}</div>` : ''}${pw('b-pw')}${err('go')}${tools(b('bgo', `Auf ${name(first)} übertragen`, 'main', first))}</section>`;
  }
  function overview() {
    const W = waits().filter(f => !live(f.id)), I = inc(), run = last().some(([, j]) => LIVE.includes(j.s) || j.s === 'held');
    return `<div class="tools">${b('bback', 'Zurück')}</div>${run ? round() : ''}${W.length || run ? '' : '<section class="card"><h2>Nichts wartet</h2><p>Alle Änderungen sind übertragen oder verworfen.</p></section>'}
      ${W.map(f => { const x = one(f.id), F = V.fits[f.id]; return `<section class="card"><div class="lh"><h2>${esc(f.name)}</h2><span>${n1(x.n, 'Änderung', 'Änderungen')}</span></div>${err('set ' + f.id)}${!there(f.id) ? (x.err ? `<p class="err">Die Firewall konnte das nicht liefern.</p>${tools(b('breload', 'Noch einmal', '', f.id))}` : '<p class="small" role="status">Zeigt gerade ihren Stand.</p>') : `<div class="les">${Object.entries(F.things).sort((a, b) => rank(a[0]) - rank(b[0])).map(([n, t]) => Object.keys(t.draft).map(i => line(f.id, n, t, i)).join('')).join('')}</div>${F.bad.map(y => `<p class="err">${said(y)}</p>`).join('')}`}
        <div class="tools">${W.length > 1 ? b('binc', V.off[f.id] ? 'Mit übertragen' : 'Diesmal auslassen', 'sm', f.id) : ''}${b('bclear', 'Alles verwerfen', 'sm', f.id)}</div></section>`; }).join('')}
      ${give(I)}${run ? '' : round()}`;
  }

  // ---------------------------------------------------------------- what the buttons do
  const cut = v => { const [a, ...r] = v.split(' '); return [a, r.join(' ')]; }, top = () => Z.draw(true), val = i => ($(i) || {}).value || '';
  function openIt(n, i, fresh) {
    const t = V.fits[V.id].things[n], d = t.draft[i];
    V.e = {n, i, fresh, seen: t.t, v: own(fresh ? t.new : merged(t, i)), bad: d ? d.bad : [], touched: {}}; V.adv = !!d && d.bad.some(x => (field(t, x[1]) || [])[4]); V.also = []; V.err = ''; top();
  }
  const A = {...N.A, ...W.A, ...G.A, ...U.A,
    bfw: v => { V.id = V.pick = v; V.q = ''; V.all = false; V.err = ''; return load(); }, ball: () => { V.all = true; }, badv: () => { V.adv = !V.adv; },
    bnew: n => openIt(n, '', true), bedit: v => openIt(...cut(v), false), bend: () => { V.e = null; V.also = []; top(); },
    btick: (v, x) => { const k = x.dataset.k, H = V.e.v[k] ? V.e.v[k].split(',') : []; V.e.v[k] = (H.includes(v) ? H.filter(y => y !== v) : H.concat(v)).join(','); V.e.touched[k] = 1; },
    balso: v => { V.also = V.also.includes(v) ? V.also.filter(i => i !== v) : V.also.concat(v); return load(); },
    async bsave() {
      const e = V.e, t = V.fits[V.id].things[e.n], v = {}, p = cur();
      t.form.forEach(f => { const k = f[0], x = e.v[k]; if (f[5]) { if (e.touched[k] && x) v[k] = x; } else if (e.fresh ? x !== '' && x != null : e.touched[k]) v[k] = x; });
      if (!Object.keys(v).length) { V.at = 'form'; V.err = 'Es ist nichts geändert.'; return; }
      if (V.also.some(i => !(one(i).have || {})[e.n]) && !await settled(V.also)) { V.at = 'form'; V.err = 'Eine der anderen Firewalls antwortet gerade nicht. Nimm sie heraus oder versuche es noch einmal.'; return; }
      const j = await send('form', 'put', {fw: V.id, thing: e.n, id: e.i, v, also: V.also, t: e.seen, things: want(V.id, p)});
      if (!j) return;
      V.also.forEach(i => { delete V.keys[i]; }); V.also = []; V.e = null; keep(V.id, j.fit); top(); Z.toast('Im Entwurf gespeichert');
    },
    async bdel(v) { const [n, i] = cut(v), j = await send('list', 'put', {fw: V.id, thing: n, id: i, v: null, also: [], t: V.fits[V.id].things[n].t, things: want(V.id, cur())}); if (j) keep(V.id, j.fit); },
    async bact(v) { const [act, r] = cut(v), [n, i] = cut(r), j = await send('list', 'put', {fw: V.id, thing: n, id: i, v: null, act, also: [], t: V.fits[V.id].things[n].t, things: want(V.id, cur())}); if (j) { keep(V.id, j.fit); Z.toast('Wartet im Entwurf auf die Freigabe'); } },
    async bdrop(v) { const [n, i] = cut(v), j = await send('list', 'drop', {fw: V.id, thing: n, id: i, things: want(V.id, cur())}); if (j) keep(V.id, j.fit); },
    async boff(v) { const [f, r] = cut(v), [n, i] = cut(r); if (await send('set ' + f, 'drop', {fw: f, thing: n, id: i, things: []})) { delete V.keys[f]; await load(); } },
    async bset(v, x) { const f = x.dataset.f, [w, r] = cut(v), [n, i] = cut(r); if (await send(V.out ? 'set ' + f : 'list', 'settle', {fw: f, thing: n, id: i, what: w, things: []})) { delete V.keys[f]; await load(); } },
    bopen: v => { const [f, r] = cut(v), [n, i] = cut(r), p = of(n); V.id = V.pick = f; if (cur() !== p) Z.go('a_' + p.id); V.out = true; openIt(n, i, false); },
    async breload(v) { V.keys[v] = ''; await send('list', 'ask', {fw: [v], things: want(v, cur())}); return load(); },
    bout: () => { V.out = true; V.e = null; V.err = ''; top(); return load(); }, bback: () => { V.out = false; V.err = ''; top(); return load(); }, binc: v => { V.off[v] = !V.off[v]; }, bfirst: v => { V.first = v; },
    async bclear(v) { if (await send('set ' + v, 'clear', {fw: v, things: []})) { delete V.keys[v]; await load(); } },
    async bcheck() { const I = inc(); if (await send('go', 'check', {fw: I})) { await settled(I); if (I.some(i => one(i).err)) { V.err = 'Eine Firewall hat gerade nicht geantwortet. Versuche es noch einmal.'; V.at = 'go'; } } },
    async bgo(first) { if (!val('b-pw')) return $('b-pw').focus(); const I = inc(); if (await send('go', 'release', {fw: I, first, shas: Object.fromEntries(I.map(i => [i, V.fits[i].sha])), password: val('b-pw')})) { top(); Z.load(); } },
    async brest(r) { await send('round', 'rest', {r}); Z.load(); }, async bcancel(r) { await send('round', 'cancel', {r}); Z.load(); }, baskundo: () => { V.undo = true; V.err = ''; }, bunask: () => { V.undo = false; V.err = ''; },
    async bundo() { if (!val('bu-pw')) return $('bu-pw').focus(); if (await send('undo', 'undo', {fw: last().filter(([i]) => one(i).undo).map(([i]) => i), password: val('bu-pw')})) { V.undo = false; Z.load(); } }
  };
  document.addEventListener('input', ev => { const x = ev.target, k = x.dataset && x.dataset.bf; if (!on()) return; if (x.dataset && x.dataset.b === 'q') { V.q = x.value; Z.draw(); return; } if (V.e && x.dataset && x.dataset.bl && x.value) { const l = x.dataset.bl; V.e.v[l] = (V.e.v[l] ? V.e.v[l].split(',') : []).concat(x.value).join(','); V.e.touched[l] = 1; Z.draw(); return; } if (!k || !V.e) return;
    const f = V.fits[V.id].things[V.e.n].form.find(y => y[0] === k); V.e.v[k] = f[2] === 'list' ? x.value.split(/[\n,]+/).map(y => y.trim()).filter(Boolean).join(',') : x.value; V.e.touched[k] = 1; if (x.tagName === 'SELECT') Z.draw(); });

  const P = {areas}; PAGES.forEach(p => { P['a_' + p.id] = () => body(p); });
  const busy = () => Object.values(D().fw).some(x => x.look || (x.job && LIVE.includes(x.job.s))), sub = () => V.out && !V.e ? 'Prüfen und übertragen' : cur() && cur().mon ? 'Live von den Firewalls, hier wird nichts davon gespeichert' : cur() ? AREA[cur().area] + (list().length && V.id && cur().id !== 'tunnel' ? ', ' + (fw(V.id) || {}).name : '') : 'Alles, was du auf den Firewalls verwaltest';
  return {P, A, load, enter: () => { N.enter(); W.enter(); G.enter(); U.enter(); V.out = false; V.undo = false; V.e = null; V.q = ''; V.also = []; V.err = ''; }, open: total, busy, sub, AREA, PAGES, near: i => { const p = i && i.startsWith('a_') && page(i.slice(2)); return p ? PAGES.filter(x => x.area === p.area && !x.mon) : []; }};
};
