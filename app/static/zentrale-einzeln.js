/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The central (app/edits.py): "Regeln" and "Objekte" of one firewall, as they are there now, with the changes that wait. A change goes into the draft
   of this firewall, if wanted into that of others too; the app fits it to each of them. The overview names every change of every firewall; nothing goes
   out before the firewall has tried it, somebody has given it free with the release password, and first one firewall, then the others.
   The form for a rule is that of the Main profile (zentrale-regeln.js), its buttons with "e_" in front. tests/e2e_regeln.py */
window.ZentraleEinzeln = Z => {
  'use strict';
  const {S, esc, b, tag, opt, ago, fw} = Z, {STATE, WHY, MAY} = Z.words, $ = i => document.getElementById(i), n1 = (n, a, z) => n === 1 ? '1 ' + a : n.toLocaleString('de-DE') + ' ' + z;
  const V = {id: '', f: null, fits: {}, keys: {}, e: null, o: null, out: false, q: '', all: {}, err: '', at: '', off: {}, first: '', undo: false, tm: 0, tries: 0, also: [], pick: null}, LIVE = ['queued', 'trial', 'asked'], PAGES = ['rules', 'objs'];
  const D = () => (S.r && S.r.rules) || {fw: {}}, one = i => D().fw[i] || {}, name = i => esc((fw(i) || {}).name || ''), tools = t => `<div class="tools foot">${t}</div>`, on = () => PAGES.includes(S.page) && !S.add;
  const err = at => (V.err && V.at === at ? `<p class="err" role="alert">${esc(V.err)}</p>` : ''), pw = id => `<label class="fld"><span>Freigabe-Passwort</span><input id="${id}" type="password" autocomplete="off"></label>`;
  const mine = f => f.state === 'active' && f.may > 1, why = f => { const x = one(f.id); return x.may === 'plugin' ? 'SC Deck ist dort zu alt' : x.may ? MAY[x.may] : ''; }, list = () => ((S.d && S.d.fw) || []).filter(mine).sort((x, y) => !!one(x.id).may - !!one(y.id).may), able = () => list().filter(f => !one(f.id).may);
  const live = i => { const j = one(i).job; return !!j && (LIVE.includes(j.s) || j.s === 'held'); }, waits = () => able().filter(f => one(f.id).n), total = () => waits().reduce((n, f) => n + one(f.id).n, 0);
  const HOW = {new: 'Neu', edit: 'Geändert', move: 'Verschoben', gone: 'Wird gelöscht'}, KIND = {aliases: ['Aliase', 'Alias'], addresses: ['Adressen', 'Adressobjekt'], services: ['Dienste', 'Dienstobjekt'], rule: ['Regeln', 'Regel'], order: ['Kategorien', 'Reihenfolge der Kategorien']};
  const OPEN = {zone: 'Die Zone {d} gibt es hier nicht', local: '{d} gehört zum Netz der anderen Firewall', device: 'Dieses Gerät gibt es nur dort: {d}', alias: 'Der Alias {d} passt nur zur anderen Firewall', alias_other: 'Diesen Alias gibt es hier schon, mit anderem Inhalt', if: 'Das Interface {d} gibt es hier nicht', prof: 'Das Schutzprofil {d} gibt es hier nicht', obj: 'Das Adressobjekt {d} passt nur zur anderen Firewall'};
  const CHECK = {unknown_app: 'Die Anwendung {d} kennt diese Firewall nicht', unknown_category: 'Die Kategorie {d} kennt diese Firewall nicht', unknown_zone: 'Die Zone {d} gibt es dort nicht', alias_missing: 'Der Alias {d} fehlt dort', alias_used: 'Der Alias {d} wird dort noch gebraucht', alias_left: 'Der Alias {d} lässt sich nur dort ändern', invalid_ndpi_policies: 'Die Erkennung dieser Anwendung läuft dort nicht', ips_not_available: 'Der Angriffsschutz ist dort nicht verfügbar', no_av: 'Dort ist die Virenprüfung nicht eingerichtet. Richte sie zuerst auf dieser Firewall ein', no_url: 'Dort fehlt die Datenbank des URL-Filters. Lade sie zuerst auf dieser Firewall', changed: 'Dort hat sich gerade etwas geändert'};
  const LEFT = {secret: 'Enthält Zugangsdaten, nur dort zu ändern', big: 'Ist zu lang, nur dort zu ändern', type: 'Diese Art lässt sich nur dort ändern', group: 'Gruppe, nur dort zu ändern'}, STALE = {changed: 'Dort inzwischen geändert', gone: 'Dort inzwischen gelöscht', there: 'Dort inzwischen auch angelegt'};
  const fill = (t, d) => esc(t.replace('{d}', d || '')), {word, path} = window.ZentraleWorte(V, esc);

  // ---------------------------------------------------------------- the server
  async function send(at, what, o = {}) {
    V.err = ''; V.at = at;
    const j = await Z.roll(what, o, '/api/rules/');
    if (typeof j === 'string') { V.err = j; return null; }
    return j;
  }
  /* the form of zentrale-regeln.js reads the firewall under these names */
  const shape = f => Object.assign(f, {there: f.ifs, items: [], bad_alias: [], c: {draft: {aliases: []}}});
  const keep = (i, f) => { V.fits[i] = shape(f); V.keys[i] = key(i); if (i === V.id) V.f = V.fits[i]; };
  const key = i => [one(i).have, one(i).rev, able().filter(f => f.id !== i && one(f.id).have).length].join('|');
  /* with every look at the server: what is on the page is fetched, or asked for again when it has changed there */
  async function load() {
    clearTimeout(V.tm); if (!on() || !S.r) return;
    const A = able().map(f => f.id); if (!A.includes(V.id) && !(V.e || V.o)) { V.id = A[0] || ''; V.f = V.fits[V.id] || null; }
    const I = [...new Set([V.id].concat(V.out ? waits().map(f => f.id) : [], V.also))].filter(i => A.includes(i)), edit = V.e || V.o, ask = I.filter(i => (!one(i).have || one(i).old) && !one(i).look && !one(i).err && !live(i) && !(edit && i === V.id));
    if (ask.length) await quiet('ask', {fw: ask});
    for (const i of I) if (one(i).have && V.keys[i] !== key(i)) { const j = await quiet('get', {fw: i}); if (j && j.fit && (!edit || i !== V.id || j.fit.t === V.f.t)) keep(i, j.fit); }
    if (I.some(i => one(i).look) || waits().some(f => one(f.id).look)) { if (V.tries++ < 40) V.tm = setTimeout(Z.load, 600); } else V.tries = 0;
  }
  const quiet = async (what, o) => { const j = await Z.roll(what, o, '/api/rules/'); return typeof j === 'string' ? null : j; };
  /* waits until every one of them has answered */
  const settled = async (I, n = 0) => { await Z.load(); if (!I.some(i => one(i).look)) return true; if (n > 60) return false; await new Promise(r => setTimeout(r, 500)); return settled(I, n + 1); };

  // ---------------------------------------------------------------- pieces
  const chips = (a, F, cur, sub) => `<div class="mc" role="group" aria-label="Firewall">${F.map(f => `<button data-a="${a}" data-v="${f.id}" aria-pressed="${cur(f.id)}"${why(f) ? ' disabled' : ''}><b>${esc(f.name)}</b>${why(f) || sub(f) ? `<small>${why(f) || sub(f)}</small>` : ''}</button>`).join('')}</div>`;
  const which = () => list().length < 2 ? '' : chips('xfw', list(), i => i === V.id, f => one(f.id).n ? n1(one(f.id).n, 'Änderung wartet', 'Änderungen warten') : '');
  const waiting = () => { const n = total(), run = list().some(f => live(f.id)), last = !n && !run && list().some(f => one(f.id).undo), todo = waits().reduce((s, f) => { const x = V.fits[f.id]; return s + (x ? x.stale.length + x.open.length + x.bad.length : 0); }, 0);
    return n || run ? `<section class="card wt2"><div class="lh"><h2>${run ? 'Wird gerade übertragen' : n1(n, 'Änderung wartet', 'Änderungen warten')}</h2></div><p>${run ? 'Neues lässt sich dort erst danach vorbereiten.' : 'Auf den Firewalls gilt noch nichts davon.'}${todo ? ` <b>${n1(todo, 'Punkt braucht', 'Punkte brauchen')} deine Entscheidung.</b>` : ''}</p><div class="tools">${b('xout', run ? 'Ansehen' : 'Prüfen und übertragen', 'main')}</div></section>` : last ? `<div class="tools">${b('xout', 'Zuletzt übertragen', 'sm')}</div>` : ''; };
  const em = t => `<em>${t}</em>`, mark = how => how ? em(HOW[how]) : '', bads = L => L.map(t => `<small class="err">${t}</small>`).join('');
  const staleOf = (f, k, i) => f.stale.find(s => s.k === k && s.id === i), decide = s => `<small class="err">${STALE[s.how]}</small>`, asks = s => b('xset', 'Meine Änderung behalten', 'sm', `mine ${s.k} ${s.id}`) + b('xset', s.how === 'gone' ? 'Auch löschen' : 'Den Stand dort nehmen', 'sm', `there ${s.k} ${s.id}`);
  const search = ph => `<label class="fld"><span>Suchen</span><input id="x-q" data-x="q" value="${esc(V.q)}" placeholder="${ph}" autocomplete="off" autocapitalize="off" spellcheck="false"></label>`;
  const fresh = () => `<p class="small mt">Stand von ${name(V.id)}: ${ago(V.f.t)}. Ändert dort jemand etwas, siehst du es hier.</p>`;

  /* no firewall, or the chosen one has nothing to show yet; '' = go on */
  function hold() {
    const L = list(), x = one(V.id);
    if (!S.r) return '<p class="none">Wird geladen …</p>';
    if (!L.length) return '<div class="empty"><h2>Noch keine Firewall</h2><p>Verbinde zuerst eine Firewall. Danach siehst und änderst du hier ihre Regeln und Objekte.</p></div>';
    if (!able().length) return `${which() || `<p class="note">${name(L[0].id)}: ${why(L[0])}.</p>`}<p class="note mt">Erlaube auf der Firewall unter <b>System › SC Manager</b>, dass der SC Manager Änderungen vorschlagen oder übernehmen darf. Erst dann zeigt sie ihre Regeln.</p>`;
    if (V.f) return '';
    return `${which()}<section class="card mt"><h2>${name(V.id)}</h2>${x.err ? `<p class="err" role="alert">${x.err === 'big' ? 'Die Regeln dieser Firewall sind zu groß für eine Übertragung.' : 'Die Firewall konnte ihre Regeln nicht liefern.'}</p>${tools(b('xreload', 'Noch einmal', 'main', V.id))}` : `<p role="status">Die Firewall zeigt gerade ihre Regeln.${V.tries > 15 ? ' Das dauert länger als sonst.' : ''}</p>`}</section>`;
  }

  // ---------------------------------------------------------------- rules as a table: the firewall writes and reads it (k2csv.py there), here it becomes the draft
  const CSV = {csv_unreadable: 'Die Datei lässt sich nicht als CSV lesen', csv_too_large: 'Die Datei ist zu groß. Höchstens 1,5 MB', csv_encoding: 'Die Zeichenkodierung der Datei ist kaputt', csv_empty: 'Die Datei ist leer', csv_unknown_column: 'Diese Spalte gibt es nicht. Nimm die Spalten der ausgegebenen Datei', csv_duplicate_column: 'Eine Spalte steht zweimal in der Kopfzeile',
    csv_no_id_column: 'Die Kopfzeile hat keine Spalte „id“', csv_too_many_cells: 'Die Zeile hat mehr Zellen als die Kopfzeile', csv_too_many_rows: 'Das sind zu viele Zeilen', csv_bad_yesno: 'Hier geht nur „ja“ oder „nein“', csv_bad_until: 'Schreibe das Datum als 2026-12-31 18:00 oder 31.12.2026 18:00. Leer heißt unbefristet', csv_bad_times: 'Schreibe die Zeiten als „Mo-Fr 08:00-20:00; Sa,So 10:00-12:00“',
    csv_list_twice: 'Ein Eintrag steht zweimal in der Liste', csv_bad_prof: 'Schreibe Profile als „group=NAME“ oder „url=NAME; av=NAME; ips=NAME“', csv_derived_with_prof: 'Mit einem Schutzprofil bleibt diese Spalte leer', csv_bad_id: 'Diese Kennung geht nicht. Erlaubt sind Kleinbuchstaben und Ziffern, höchstens 16', csv_name_too_long: 'Der Name ist zu lang. Höchstens 80 Zeichen', name_long: 'Der Name ist zu lang. Höchstens 80 Zeichen',
    csv_unknown_zone: 'Diese Zone gibt es dort nicht', csv_any_not_alone: '„any“ steht immer allein', csv_bad_address: 'Das ist weder ein Netz noch ein Adressobjekt, alias:NAME, dev:MAC, ifaddr:NAME oder ifnet:NAME', csv_bad_service: 'Diesen Dienst gibt es so nicht. Richtig ist zum Beispiel tcp:443', csv_unknown_profile: 'Dieses Schutzprofil gibt es dort nicht', csv_bad_pos: '„pos“ muss eine Zahl sein',
    csv_duplicate_id: 'Diese Kennung steht schon in einer anderen Zeile', bad_section_order: 'Regeln einer Kategorie müssen direkt untereinander stehen', since: 'Die Regeln dort haben sich gerade geändert. Lies die Datei noch einmal ein', not_here: 'Diese Regel nutzt etwas, das der SC Manager nicht ändern kann. Ändere sie auf der Firewall'};
  const csvErr = e => `<p class="err">${[e.line ? 'Zeile ' + esc(e.line) : '', e.col ? 'Spalte ' + esc(e.col) : ''].filter(Boolean).join(', ')}${e.line || e.col ? ': ' : ''}${CSV[e.code] || 'Das geht so nicht (' + esc(e.code) + ')'}${e.value ? ` (${esc(e.value)})` : ''}${e.other_line ? `, Zeile ${esc(e.other_line)}` : ''}</p>`;
  function sheet() {
    const c = V.csv, n = c.res && c.res.errors ? c.res.errors.length + (c.res.more || 0) : 0;
    return `<section class="card set wide"><h2>Regeln als Tabelle</h2><p>Für ${name(V.id)}. Gib die Regeln aus, ändere sie in Excel oder LibreOffice und lies die Datei wieder ein. Was sich dadurch ändert, kommt in den Entwurf.</p>
      ${c.busy ? `<p class="note" role="status">${c.busy}</p>` : `<h3>Ausgeben</h3>${tools(b('xcsvout', 'CSV-Datei speichern'))}
      <h3>Einlesen</h3>${one(V.id).n ? '<p class="note">Für diese Firewall warten schon Änderungen. Übertrage oder verwirf sie zuerst.</p>' : `<label class="fld"><span>CSV-Datei</span><input id="x-csv" type="file" accept=".csv,text/csv">${c.file ? `<small>Gewählt: ${esc(c.file.name)}</small>` : ''}</label>
      <button class="opt ck" data-a="xcsvdel" role="checkbox" aria-checked="${!!c.del}"><b>Regeln löschen, die in der Datei fehlen</b><span>Sonst bleiben sie, wo sie sind</span></button>
      ${n ? `<div role="alert"><p class="err"><b>Nichts übernommen. ${n1(n, 'Stelle geht', 'Stellen gehen')} so nicht:</b></p>${c.res.errors.slice(0, 40).map(csvErr).join('')}${n > 40 ? `<p class="small">Und ${n - 40} weitere.</p>` : ''}</div>` : ''}${c.same ? '<p class="note" role="status">Die Datei ändert nichts.</p>' : ''}
      ${tools(b('xcsvin', 'Einlesen', 'main'))}`}`}${err('csv')}${tools(b('xcsvend', 'Zurück zu den Regeln'))}</section>`;
  }
  /* asks, waits for the firewall, -> its answer or null */
  async function csvAsk(o, busy) {
    const i = V.id; V.csv.busy = busy; V.csv.res = null; V.csv.same = false; Z.draw();
    let j = await send('csv', 'csv', Object.assign({fw: i}, o)); if (j) { const back = await settled([i]); j = await send('csv', 'table', {fw: i}); j = j && (j.fit || {}); if (j && !j.t) { V.err = back && one(i).err === 'big' ? 'Die Tabelle ist zu groß für eine Übertragung.' : 'Die Firewall hat nicht geantwortet. Versuche es noch einmal.'; V.at = 'csv'; j = null; } }
    if (V.csv) V.csv.busy = ''; return V.csv && V.id === i ? j : null;
  }

  // ---------------------------------------------------------------- "Regeln"
  function row(r, n, L) {
    const p = r.p, nm = esc(p.name || r.id), x = R.extra(p), s = staleOf(V.f, 'rule', r.id), still = r.how === 'gone' || live(V.id);
    return `<div class="le mw rr${r.how === 'gone' ? ' del' : ''}"><span>${nm}${mark(r.how)}${p.enabled === false ? em('Aus') : ''}${r.main ? em('Aus dem Main-Profil') : ''}<small>${path(p, 'now')}${x ? `<br>${esc(x)}` : ''}</small>${bads(r.open.map(([c, d]) => fill(OPEN[c] || c, d)).concat(r.bad.map(e => R.said(e))))}${r.behind ? `<small class="err">Wird nie erreicht: „${esc(r.behind)}“ steht davor und passt immer</small>` : ''}${s ? decide(s) : ''}</span>${tag(R.ACT[p.action] || R.ACT.allow)}
      <div class="tools">${s ? asks(s) : r.how === 'gone' ? b('xdrop', 'Behalten', 'sm', 'rule ' + r.id) : still ? '' : V.q ? b('xedit', 'Ändern', 'sm', r.id) : `<button class="btn sm ic" data-a="xup" data-v="${esc(r.id)}" aria-label="${nm} nach oben"${n ? '' : ' disabled'}>↑</button><button class="btn sm ic" data-a="xdown" data-v="${esc(r.id)}" aria-label="${nm} nach unten"${n < L.length - 1 ? '' : ' disabled'}>↓</button>${b('xedit', 'Ändern', 'sm', r.id)}`}</div></div>`;
  }
  function rules() {
    const h = hold(); if (V.e) return R.form().replace(/data-a="(?!x)(\w+)"/g, 'data-a="e_$1"'); if (V.out) return overview(); if (h) return waiting() + h; if (V.csv) return sheet();
    const f = V.f, q = V.q.trim().toLowerCase(), hit = r => !q || [r.p.name, r.p.section, path(r.p, 'now'), R.extra(r.p)].join(' ').toLowerCase().includes(q), L = f.list.filter(hit), G = []; let left = V.all.rules || q ? 1e9 : 60;
    L.forEach(r => { const g = G[G.length - 1], s = r.p.section || ''; if (g && g[0] === s) g[1].push(r); else G.push([s, [r]]); });
    const lost = f.stale.filter(s => s.k === 'rule' && !f.list.some(r => r.id === s.id));
    return `${waiting()}${which()}<div class="tools mt">${live(V.id) ? '' : b('xnew', 'Regel hinzufügen', 'main') + b('xcsv', 'Als Tabelle (CSV)')}</div>${err('list')}<section class="card">${f.list.length > 4 ? search('Name, Zone, Adresse oder Anwendung') : ''}
      ${lost.length ? `<div class="les">${lost.map(s => `<div class="le mw rr"><span>${esc(s.name)}${decide(s)}</span><div class="tools">${asks(s)}</div></div>`).join('')}</div>` : ''}
      <div class="lh"><h3>Regeln</h3><span>Es gilt die erste, die passt</span></div>${G.map(([s, X]) => { if (left <= 0) return ''; const t = X.slice(0, left); left -= t.length; const M = X.filter(r => r.how !== 'gone'); return `${G.length > 1 || s ? `<div class="lh"><h4>${esc(s || 'Ohne Kategorie')}</h4>${s && !q && !live(V.id) && f.sections.length > 1 ? `<div class="tools">${[[-1, '↑', 'nach oben'], [1, '↓', 'nach unten']].map(([d, z, w]) => { const n = f.sections.indexOf(s) + d; return `<button class="btn sm ic" data-a="xsec" data-d="${d}" data-v="${esc(s)}" aria-label="Kategorie ${esc(s)} ${w}"${n < 0 || n >= f.sections.length ? ' disabled' : ''}>${z}</button>`; }).join('')}</div>` : ''}</div>` : ''}<div class="les">${t.map(r => row(r, M.indexOf(r), M)).join('')}</div>`; }).join('') || `<p class="small">${q ? 'Nichts gefunden.' : 'Noch keine Regel.'}</p>`}
      ${L.length > 60 && !V.all.rules && !q ? b('xall', `Alle ${L.length.toLocaleString('de-DE')} zeigen`, 'sm', 'rules') : ''}${fresh()}</section>`;
  }

  // ---------------------------------------------------------------- "Objekte"
  const body = (k, x) => k === 'aliases' ? (x.content || '').split('\n').filter(Boolean) : k === 'addresses' ? (x.members ? x.members.map(m => word(m, 'now')) : x.value || []) : (x.items || []).map(R.ports);
  const users = (k, x) => { const L = k === 'aliases' ? (x.used || []).map(u => u.split(': ').slice(1).join(': ')) : V.f.list.filter(r => r.how !== 'gone' && ['src', 'dst', 'services'].some(y => (r.p[y] || []).includes(x.id))).map(r => r.p.name || r.id); return [...new Set(L)]; };
  function orow(k, x) {
    const B = body(k, x), U = users(k, x), s = staleOf(V.f, k, x.id), id = `${k} ${x.id}`;
    return `<div class="le mw rr${x.how === 'gone' ? ' del' : ''}"><span>${esc(x.name)}${mark(x.how)}${x.main ? em('Aus dem Main-Profil') : ''}<small>${k === 'aliases' ? esc(R.TYPE[x.type] || x.type) + (B.length ? ': ' : '') : ''}${esc(B.slice(0, 5).join(', '))}${B.length > 5 ? ` und ${(B.length - 5).toLocaleString('de-DE')} weitere` : ''}${x.description ? `<br>${esc(x.description)}` : ''}${U.length ? `<br>Gebraucht von ${esc(U.slice(0, 3).join(', '))}${U.length > 3 ? ` und ${U.length - 3} weiteren` : ''}` : ''}${x.left ? `<br>${LEFT[x.left] || LEFT.type}` : ''}</small>${bads(x.open.map(([c, d]) => fill(OPEN[c] || c, d)).concat(x.bad.map(e => R.said(e))))}${s ? decide(s) : ''}</span>
      <div class="tools">${s ? asks(s) : x.how === 'gone' ? b('xdrop', 'Behalten', 'sm', id) : x.left || live(V.id) ? '' : b('xoedit', 'Ändern', 'sm', id)}</div></div>`;
  }
  function objs() {
    const h = hold(); if (V.o) return oform(); if (V.out) return overview(); if (h) return waiting() + h;
    const f = V.f, q = V.q.trim().toLowerCase(), K = ['aliases', 'addresses', 'services'], hit = (k, x) => !q || [x.name, x.description, body(k, x).join(' ')].join(' ').toLowerCase().includes(q);
    return `${waiting()}${which()}<section class="card mt">${K.reduce((n, k) => n + f.objs[k].length, 0) > 8 ? search('Name oder Inhalt') : ''}${err('list')}${K.map(k => { const L = f.objs[k].filter(x => hit(k, x)), lost = f.stale.filter(s => s.k === k && !f.objs[k].some(x => x.id === s.id)), all = V.all[k] || q;
      return `<div class="lh"><h3>${KIND[k][0]}</h3>${live(V.id) ? '' : b('xonew', `${KIND[k][1]} hinzufügen`, 'sm', k)}</div><div class="les">${lost.map(s => `<div class="le mw rr"><span>${esc(s.name)}${decide(s)}</span><div class="tools">${asks(s)}</div></div>`).join('')}${L.slice(0, all ? 1e9 : 20).map(x => orow(k, x)).join('') || (lost.length ? '' : `<p class="small">${q ? 'Nichts gefunden.' : 'Noch nichts da.'}</p>`)}</div>${L.length > 20 && !all ? b('xall', `Alle ${L.length.toLocaleString('de-DE')} zeigen`, 'sm', k) : ''}`; }).join('')}${fresh()}</section>`;
  }
  const HINT = {addresses: 'Eine Adresse oder ein Netz je Zeile, zum Beispiel 10.0.5.20 oder 10.0.6.0/24', services: 'Ein Dienst je Zeile, zum Beispiel tcp:443, udp:5000-5010 oder icmp'};
  function oform() {
    const o = V.o, k = o.k;
    return `<section class="card set wide rf"><h2>${o.fresh ? (k === 'aliases' ? 'Neuer Alias' : 'Neues ' + KIND[k][1]) : KIND[k][1] + ' ändern'}</h2><p>Für ${name(V.id)}. Übertragen wird erst, wenn du es freigibst.</p>
      ${o.fresh || k !== 'aliases' ? `<label class="fld"><span>Name</span><input id="x-name" data-x="name" value="${esc(o.name)}" maxlength="${k === 'aliases' ? 31 : 60}" autocomplete="off" autocapitalize="off" spellcheck="false"></label>` : `<p class="mt"><b>${esc(o.name)}</b></p><p class="small">Der Name bleibt, weil Regeln ihn nennen.</p>`}
      ${k === 'aliases' ? `<h3>Inhalt</h3><div class="mc">${Object.entries(R.ALIAS).map(([t, v]) => `<button data-a="xtype" data-v="${t}" aria-pressed="${t === o.type}"><b>${v[0]}</b></button>`).join('')}</div>` : ''}
      <label class="fld"><span>${k === 'aliases' ? R.ALIAS[o.type][1] : HINT[k]}</span><textarea id="x-body" data-x="body" rows="6" autocapitalize="off" spellcheck="false">${esc(o.body)}</textarea></label>
      ${k === 'aliases' ? `<label class="fld"><span>Beschreibung</span><input id="x-desc" data-x="desc" value="${esc(o.desc)}" maxlength="200" autocomplete="off"></label>${o.type === 'geoip' && !V.f.geoip ? '<p class="note">Für Länder braucht diese Firewall ihre eigene Adresse der GeoIP-Datenbank, dort unter Firewall › Aliase. Bis dahin ist der Alias leer.</p>' : ''}` : ''}
      ${also(k, o.id)}${o.err.map(x => `<p class="err" role="alert">${x}</p>`).join('')}${tools(b('xosave', 'In den Entwurf', 'main') + b('xoend', 'Abbrechen') + (o.fresh ? '' : b('xokill', 'Löschen')))}</section>`;
  }

  // ---------------------------------------------------------------- the same on other firewalls
  function also(k, id) {
    const O = able().filter(f => f.id !== V.id && !live(f.id)); if (!O.length) return '';
    const there = id ? ((k === 'aliases' ? V.f.same[id] : k === 'rule' ? V.f.twins[id] : []) || []) : [], say = f => !V.also.includes(f.id) ? (there.includes(f.id) ? 'Dort gibt es das auch' : '') : !one(f.id).have ? 'Zeigt gerade ihre Regeln' : there.includes(f.id) ? 'Wird dort genauso geändert' : 'Kommt dort neu dazu';
    return `<h3>Auch auf anderen Firewalls?</h3>${chips('xalso', O, i => V.also.includes(i), say)}${V.also.length ? `<p class="small mt">Zonen, Interfaces und Objekte werden dort nach ihrem Namen gesucht. Was dort anders ist, fragt dich der SC Manager, bevor etwas übertragen wird.</p>` : ''}`;
  }
  /* the other firewalls must have shown their rules before the app can fit something to them */
  async function ready() {
    const I = V.also.filter(i => !one(i).have || one(i).old); if (!I.length) return true;
    if (!await send('form', 'ask', {fw: I}) || !await settled(I) || I.some(i => !one(i).have)) { V.err = V.err || 'Eine der anderen Firewalls antwortet gerade nicht. Nimm sie heraus oder versuche es noch einmal.'; return false; }
    return true;
  }
  /* a form starts from what the firewall has now, not from what the page still shows of it */
  async function current() {
    const i = V.id, x = () => one(i); if (V.f && x().have === V.f.t && !x().old) return true;
    if (!x().have || x().old) { if (!x().look && !await send('list', 'ask', {fw: [i]})) return false; await settled([i]); }
    if (V.id === i && x().have && x().have !== (V.f || {}).t) { const j = await send('list', 'get', {fw: i}); if (j) keep(i, j.fit); }
    if (V.f && x().have === V.f.t) return true;
    V.err = V.err || 'Die Firewall antwortet gerade nicht. Versuche es noch einmal.'; V.at = 'list'; return false;
  }
  const again = () => { V.also.forEach(i => { delete V.keys[i]; }); };

  // ---------------------------------------------------------------- the form for a rule
  const poll = async (test, then, n) => { await Z.load(); if (test()) { await then(); Z.draw(); } else if (n < 60) setTimeout(() => poll(test, then, n + 1), 600); };
  const own = {
    head: e => `<h2>${e.fresh ? 'Neue Regel' : 'Regel ändern'}</h2><p>Für ${name(V.id)}. Übertragen wird erst, wenn du es freigibst.</p>${e.main ? '<p class="note mt">Diese Regel kommt aus dem Main-Profil. Änderst du sie hier, wirst du beim nächsten Abgleich gefragt, was gelten soll.</p>' : ''}`,
    foot: e => e.fresh ? '' : b('xkill', 'Löschen', '', e.p.id) + (e.how ? b('xdrop', 'Meine Änderung verwerfen', '', 'rule ' + e.p.id) : ''),
    also: e => also('rule', e.fresh ? '' : e.p.id),
    async save(e, p) {
      const wide = ['src', 'dst'].filter(k => !(p[k] || []).length || p[k][0] === 'any').length;
      if ((e.open || []).length && wide && !e.sure) { e.sure = true; e.err = ['Bei Geräten oder Zielen steht jetzt „Alle“. Wähle etwas aus. Soll es so bleiben, speichere noch einmal.']; return; }
      if (!await ready()) { e.err = [esc(V.err)]; V.err = ''; return; }
      const news = p.section && !V.f.sections.includes(p.section), at = e.at === '=' ? null : e.at;
      const j = await send('form', 'put', Object.assign({fw: V.id, k: 'rule', id: e.fresh ? '' : p.id, v: p, at, also: V.also, t: V.f.t}, news ? {top: e.at === ''} : {}));
      if (!j) { e.err = [esc(V.err)]; V.err = ''; return; }
      again(); keep(V.id, j.fit); const r = V.f.list.find(x => x.id === j.fit.made);
      if (r && r.bad.length) { Object.assign(e, {fresh: false, at: '=', how: r.how, p: JSON.parse(JSON.stringify(r.p)), err: r.bad.map(x => R.said(x))}); return; }
      R.close(); V.also = []; Z.toast('Im Entwurf gespeichert');
    }
  };
  const R = window.ZentraleRegeln(Object.assign({}, Z, {V, n1, word, path, one, name, own, on, change: null, failed: i => one(i).err,
    send: (_a, what, o) => send('pick', what, {fw: o.id}), until: (test, then) => poll(test, then, 0)}));

  // ---------------------------------------------------------------- every change of every firewall
  const good = i => { const f = V.fits[i], c = one(i).check; return !!f && !!c && c.sha === f.sha && !c.bad.length && !one(i).old && f.ready; }, inc = () => waits().filter(f => !V.off[f.id] && !live(f.id)).map(f => f.id);
  /* what a change does, in words: nobody should give free what they have not seen */
  function what(i, k, x) {
    const keepF = V.f; V.f = V.fits[i];      /* names are those of this firewall */
    try {
      const act = p => (R.ACT[p.action] || R.ACT.allow)[1], all = p => [p.enabled === false ? 'Ausgeschaltet' : '', act(p), path(p, 'now'), esc(R.extra(p)), p.log ? 'Mit Log' : '', p.section ? 'Kategorie ' + esc(p.section) : ''].filter(Boolean).join(' · ');
      const obj = o => { const B = body(k, o); return [k === 'aliases' ? esc(R.TYPE[o.type] || o.type) : '', esc(B.slice(0, 8).join(', ')) + (B.length > 8 ? ` und ${(B.length - 8).toLocaleString('de-DE')} weitere` : ''), esc(o.description || '')].filter(Boolean).join(' · '); };
      const say = k === 'rule' ? all : obj, now = x.how === '' || !x.how ? x.now : null, me = x.how ? (k === 'rule' ? x.p : x) : x.v, was = x.how === 'edit' ? (k === 'rule' ? V.f.was[x.id] : x.was) : null, nm = o => (o.name && o.name !== (me || {}).name ? esc(o.name) + ' · ' : '');
      if (!x.how) return `${now ? `<br>Dort jetzt: ${nm(now)}${say(now)}` : ''}<br>${me ? 'Deine Änderung: ' + say(me) : 'Du wolltest löschen'}`;
      if (x.how === 'move') { const L = V.f.list.filter(r => r.how !== 'gone'), n = L.findIndex(r => r.id === x.id); return '<br>' + (n > 0 ? `Steht dann nach „${esc(L[n - 1].p.name)}“` : 'Steht dann ganz oben'); }
      return was ? `<br>Bisher: ${nm(was)}${say(was)}<br>Neu: ${say(me)}` : '<br>' + say(me);
    } finally { V.f = keepF; }
  }
  const line = (i, k, x) => { const f = V.fits[i], s = staleOf(f, k, x.id), c = one(i).check, no = c && c.sha === f.sha ? c.bad.filter(y => y[0] === x.id) : [], todo = x.open.length || x.bad.length || no.length;
    return `<div class="le mw rr${x.how === 'gone' ? ' del' : ''}"><span>${esc(x.name || (x.p && x.p.name) || x.id)}<small>${KIND[k][1]}${x.main && k === 'rule' ? ', aus dem Main-Profil' : ''}${what(i, k, x)}${x.behind ? `<br>Wird nie erreicht: „${esc(x.behind)}“ steht davor` : ''}</small>${bads(x.open.map(([y, d]) => fill(OPEN[y] || y, d)).concat(x.bad.map(e => R.said(e)), no.map(([, y, d]) => fill(CHECK[y] || 'Das kann diese Firewall so nicht umsetzen ({d})', CHECK[y] ? d : y + ' ' + d))))}${s ? decide(s) : ''}</span>${tag(x.how === 'gone' ? ['off', 'Löschen'] : x.how === 'new' ? ['ok', 'Neu'] : ['ask', HOW[x.how] || 'Offen'])}
      <div class="tools">${s ? asks(s).replace(/data-v="/g, `data-f="${i}" data-v="`) : live(i) ? '' : (x.how === 'gone' ? '' : b('xopen', todo ? 'Öffnen und entscheiden' : 'Öffnen', 'sm' + (todo ? ' main' : ''), `${i} ${k} ${x.id}`)) + b('xoff', 'Verwerfen', 'sm', `${i} ${k} ${x.id}`)}</div></div>`; };
  function changes(i) {
    const f = V.fits[i], x = one(i); if (!f) return x.err ? `<p class="err">Die Firewall konnte ihre Regeln nicht liefern.</p>${tools(b('xreload', 'Noch einmal', '', i))}` : '<p class="small" role="status">Zeigt gerade ihre Regeln.</p>';
    const L = f.list.filter(r => r.how).map(r => ['rule', r]).concat(...['aliases', 'addresses', 'services'].map(k => f.objs[k].filter(y => y.how).map(y => [k, y]))), cats = f.cats ? `<div class="le mw rr"><span>Reihenfolge der Kategorien<small>${esc(f.sections.join(', '))}</small></span>${tag(['ask', 'Verschoben'])}<div class="tools">${live(i) ? '' : b('xoff', 'Verwerfen', 'sm', `${i} order sections`)}</div></div>` : '', lost = f.stale.map(s => [s.k, Object.assign({}, s, {open: [], bad: [], how: ''})]), c = x.check, all = c && c.sha === f.sha ? c.bad.filter(y => !L.some(z => z[1].id === y[0])) : [];
    return `<div class="les">${cats}${lost.concat(L).slice(0, V.all[i] ? 1e9 : 30).map(([k, y]) => line(i, k, y)).join('')}</div>${L.length > 30 && !V.all[i] ? b('xall', `Alle ${L.length} zeigen`, 'sm', i) : ''}${all.map(([, y, d]) => `<p class="err">${fill(CHECK[y] || 'Das kann diese Firewall so nicht umsetzen ({d})', CHECK[y] ? d : y + ' ' + d)}</p>`).join('')}${f.notes.includes('geoip') ? '<p class="note mt">Für Länder braucht diese Firewall ihre eigene Adresse der GeoIP-Datenbank, dort unter Firewall › Aliase. Bis dahin ist der Alias leer.</p>' : ''}`;
  }
  /* the firewalls of the last time something was given out */
  const last = () => { const J = list().map(f => [f.id, one(f.id).job]).filter(([, j]) => j), run = J.find(([, j]) => LIVE.includes(j.s) || j.s === 'held'), t = run || J.sort((x, y) => y[1].t - x[1].t)[0]; return t ? J.filter(([, j]) => j.r === t[1].r) : []; };
  function round() {
    const J = last(); if (!J.length) return '';
    const st = s => J.filter(([, j]) => s.includes(j.s)), held = st(['held']), run = st(LIVE), bad = st(['back', 'refused', 'late']), back = J[0][1].kind === 'undo', r = J[0][1].r, may = J.every(([i]) => fw(i).may > 2), U = J.filter(([i]) => one(i).undo).map(([i]) => i), code = j => (j.why || '').split(' ')[0];
    const say = j => j.s === 'trial' ? 'Gilt erst, wenn sie sich danach neu gemeldet hat. Sonst geht sie nach 5 Minuten von selbst zurück.' : j.s === 'asked' ? 'Dort muss jemand zustimmen, unter System › SC Manager.' : j.s === 'back' ? `Dort gilt wieder der Stand davor. ${WHY[code(j)] || ''}` : ['refused', 'late'].includes(j.s) ? (WHY[code(j)] || (j.s === 'late' ? WHY.late : 'Dort ist nichts geändert.')) + (code(j) === 'apply' ? ' ' + esc(j.why.slice(6)) : '') : '';
    return `<section class="card"><h2>${run.length ? (back ? 'Wird zurückgenommen' : 'Wird übertragen') : held.length ? (bad.length ? 'Angehalten' : 'Die erste hat es übernommen') : back ? 'Zuletzt zurückgenommen' : 'Zuletzt übertragen'}</h2><div class="les">${J.map(([i, j]) => `<div class="le mw rr"><span>${name(i)}<small>${n1(j.n || 0, 'Änderung', 'Änderungen')}${j.at ? ', ' + ago(j.at) : ''}${say(j) ? '<br>' + say(j) : ''}</small></span>${tag(j.kind === 'undo' && j.s === 'ok' ? ['off', 'Zurückgenommen'] : STATE[j.s])}</div>`).join('')}</div>
      ${err('round')}${!may ? '' : held.length && !run.length ? tools(b('xrest', 'Auf die übrigen übertragen', 'main', r) + b('xcancel', 'Abbrechen', '', r)) : held.length || run.some(([, j]) => j.s === 'asked' || !j.sent) ? tools(b('xcancel', 'Abbrechen', '', r)) : !run.length && U.length ? (V.undo ? `${pw('xu-pw')}${err('undo')}${tools(b('xundo', 'Zurücknehmen', 'main') + b('xunask', 'Doch nicht'))}` : tools(b('xaskundo', 'Zurücknehmen')) + '<p class="small">Das geht einen Tag lang.</p>') : ''}</section>`;
  }
  function give(I) {      /* what is missing before it can go out, or the password */
    const wait = I.filter(i => one(i).look), F = I.map(i => V.fits[i]), open = F.some(f => f && !f.ready), rel = I.every(i => fw(i).may > 2), first = I.includes(V.first) ? V.first : I[0];
    if (!I.length) return '';
    if (wait.length || F.some(f => !f)) return `<p class="note" role="status">${wait.length ? wait.map(name).join(', ') : 'Die Firewall'} prüft gerade, ob alles dort geht.</p>`;
    if (open) return '<p class="note">Weiter geht es, wenn die rot markierten Einträge entschieden sind.</p>';
    if (!I.every(good)) return `<section class="card set"><h2>${I.some(i => one(i).check && one(i).check.sha === V.fits[i].sha && one(i).check.bad.length) ? 'Noch geht nicht alles' : 'Zuerst prüfen'}</h2><p>${I.length === 1 ? 'Die Firewall probiert' : 'Jede Firewall probiert'} die Änderungen aus, ohne sie zu laden, und sagt, was dort nicht geht.</p>${err('go')}${tools(b('xcheck', 'Prüfen', 'main'))}</section>`;
    if (!rel) return '<p class="note">Alles ist vorbereitet und geprüft. Freigeben kann es jemand mit dem Recht dazu.</p>';
    return `<section class="card set"><h2>${I.length > 1 ? 'Zuerst auf einer, dann auf den übrigen' : 'Übertragen'}</h2><p>Erreicht die Firewall danach den SC Manager nicht mehr oder steht ein Dienst, nimmt sie alles nach 5 Minuten von selbst zurück.${I.length > 1 ? ' Die übrigen bekommen es erst, wenn du es dann sagst.' : ''}</p>${I.length > 1 ? `<div class="fld"><span>Zuerst auf</span>${I.map(i => opt('xfirst', i, first, name(i), n1(one(i).n, 'Änderung', 'Änderungen'))).join('')}</div>` : ''}${pw('x-pw')}${err('go')}${tools(b('xgo', `Auf ${name(first)} übertragen`, 'main', first))}</section>`;
  }
  function overview() {
    const W = waits().filter(f => !live(f.id)), I = inc(), run = last().some(([, j]) => LIVE.includes(j.s) || j.s === 'held');
    return `<div class="tools">${b('xback', S.page === 'objs' ? 'Zurück zu den Objekten' : 'Zurück zu den Regeln')}</div>${run ? round() : ''}${W.length || run ? '' : '<section class="card"><h2>Nichts wartet</h2><p>Alle Änderungen sind übertragen oder verworfen.</p></section>'}
      ${W.map(f => { const x = one(f.id); return `<section class="card"><div class="lh"><h2>${esc(f.name)}</h2><span>${n1(x.n, 'Änderung', 'Änderungen')}</span></div>${W.length > 1 ? `<button class="opt ck" data-a="xinc" data-v="${f.id}" role="checkbox" aria-checked="${!V.off[f.id]}"><b>Diesmal mitnehmen</b></button>` : ''}${changes(f.id)}${err('set ' + f.id)}${tools(b('xclear', 'Alle verwerfen', 'sm', f.id))}</section>`; }).join('')}${run ? '' : give(I) + round()}`;
  }

  // ---------------------------------------------------------------- doing
  const cut = v => { const i = v.indexOf(' '); return i < 0 ? [v, ''] : [v.slice(0, i), v.slice(i + 1)]; }, top = () => scrollTo(0, 0), copy = x => JSON.parse(JSON.stringify(x)), val = i => ($(i) ? $(i).value : ''), leave = () => { V.e = V.o = V.csv = null; V.also = []; V.err = ''; };
  const pickFw = i => { leave(); V.id = i; V.f = V.fits[i] || null; V.pick = null; V.q = ''; };
  const openRule = i => { const r = V.f.list.find(x => x.id === i); if (!r) return; V.also = []; R.edit({how: r.how, p: copy(r.p), at: '=', main: r.main, open: r.open, err: r.open.map(([c, d]) => fill(OPEN[c] || c, d)).concat(r.bad.map(x => R.said(x)))}); };
  const openObj = (k, i) => { const x = V.f.objs[k].find(y => y.id === i); if (!x) return; V.also = []; V.o = {k, id: i, name: x.name, type: x.type, body: k === 'aliases' ? x.content || '' : (k === 'addresses' ? x.value : x.items).join('\n'), desc: x.description || '', err: x.open.map(([c, d]) => fill(OPEN[c] || c, d)).concat(x.bad.map(e => R.said(e)))}; V.err = ''; top(); };
  const drop = async (i, k, id) => { const j = await send(V.out ? 'set ' + i : 'list', 'drop', {fw: i, k, id}); if (j) keep(i, j.fit); return !!j; };
  async function shift(i, n) { if (!await current() || !V.f.list.some(r => r.id === i)) return; const s = r => r.p.section || '', me = V.f.list.find(r => r.id === i), L = V.f.list.filter(r => s(r) === s(me) && r.how !== 'gone'), k = L.findIndex(r => r.id === i), at = n < 0 ? (k > 1 ? L[k - 2].id : '') : (L[k + 1] || {}).id; if (at === undefined || (n < 0 && !k)) return;
    const j = await send('list', 'put', {fw: V.id, k: 'rule', id: i, v: me.p, at, t: V.f.t}); if (j) keep(V.id, j.fit); }
  async function put(o, v) {
    if (!await ready()) { o.err = [esc(V.err)]; V.err = ''; return null; }
    const j = await send('form', 'put', {fw: V.id, k: o.k, id: o.fresh ? (o.k === 'aliases' ? o.name.trim() : '') : o.id, v, also: V.also, new: !!o.fresh, t: V.f.t});
    if (!j) { o.err = [esc(V.err)]; V.err = ''; return null; }
    again(); keep(V.id, j.fit); return V.f.objs[o.k].find(x => x.id === j.fit.made) || {bad: []};
  }
  const A = {
    xfw: v => { pickFw(v); load().then(Z.draw); }, async xreload(v) { await send('list', 'ask', {fw: [v]}); Z.load(); }, xall: k => { V.all[k] = true; }, xout: () => { V.out = true; V.err = ''; V.undo = false; top(); Z.load(); }, xback: () => { V.out = false; V.err = ''; top(); Z.load(); },
    xnew: async () => { if (!await current()) return; const f = V.f; V.also = []; R.edit({how: 'new', fresh: true, p: {id: '', name: '', action: 'allow', src_zones: ['any'], dst_zones: ['any'], src: ['any'], dst: ['any'], services: ['any'], apps: [], section: f.sections[f.sections.length - 1] || ''}}); },
    xcsv: async () => { if (await current()) { V.csv = {}; V.err = ''; top(); } }, xcsvend: () => { V.csv = null; V.err = ''; top(); }, xcsvdel: () => { V.csv.del = !V.csv.del; },
    async xcsvout() {
      const j = await csvAsk({}, 'Die Firewall schreibt die Tabelle …'); if (!j || typeof j.csv !== 'string') return;
      const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([j.csv], {type: 'text/csv;charset=utf-8'})); a.download = `Regeln ${(fw(V.id) || {}).name || ''} ${new Date().toISOString().slice(0, 10)}.csv`.replace(/[\\/:*?"<>|]/g, '_'); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 60000); Z.toast('Gespeichert');
    },
    async xcsvin() {
      const f = V.csv.file; V.at = 'csv'; V.err = '';
      if (!f) { V.err = 'Wähle zuerst eine Datei.'; return; } if (f.size > 1500000) { V.err = CSV.csv_too_large + '.'; return; }
      const data = await new Promise((r, x) => { const R_ = new FileReader(); R_.onload = () => r(String(R_.result).split(',')[1] || ''); R_.onerror = x; R_.readAsDataURL(f); }).catch(() => '');
      if (!data) { V.err = CSV.csv_empty + '.'; return; }
      const j = await csvAsk({csv: data, del: !!V.csv.del}, 'Die Firewall liest die Tabelle …'); if (!j) return;
      V.csv.file = null; if (j.errors.length) { V.csv.res = j; return; } if (!j.n) { V.csv.same = true; return; }      /* the file is chosen anew: it was changed in between */
      delete V.keys[V.id]; V.csv = null; V.out = true; top(); Z.toast('Im Entwurf gespeichert'); await load();
    },
    async xsec(v, x) { if (!await current()) return; const L = V.f.sections.slice(), n = L.indexOf(v), d = Number(x.dataset.d); if (n < 0 || !(n + d in L)) return; [L[n], L[n + d]] = [L[n + d], L[n]]; const j = await send('list', 'sections', {fw: V.id, names: L}); if (j) keep(V.id, j.fit); },
    xedit: async v => { if (await current()) openRule(v); }, xup: v => shift(v, -1), xdown: v => shift(v, 1),
    async xkill(v) { if (!await ready()) { V.e.err = [esc(V.err)]; V.err = ''; return; } const j = await send('form', 'put', {fw: V.id, k: 'rule', id: v, v: null, also: V.also, t: V.f.t}); if (!j) { V.e.err = [esc(V.err)]; V.err = ''; return; } again(); keep(V.id, j.fit); R.close(); V.also = []; },
    async xdrop(v) { const [k, i] = cut(v); if (await drop(V.id, k, i) && V.e) R.close(); }, async xoff(v) { const [f, r] = cut(v); await drop(f, ...cut(r)); },
    async xset(v, x) { const i = (x && x.dataset.f) || V.id, [w, r] = cut(v), [k, id] = cut(r), j = await send(V.out ? 'set ' + i : 'list', 'settle', {fw: i, k, id, what: w}); if (j) keep(i, j.fit); },
    xalso: v => { V.also = V.also.includes(v) ? V.also.filter(i => i !== v) : V.also.concat(v); load().then(Z.draw); },
    xonew: k => { V.also = []; V.o = {k, id: '', fresh: true, name: '', type: 'host', body: '', desc: '', err: []}; V.err = ''; top(); }, xoedit: async v => { if (await current()) openObj(...cut(v)); }, xoend: () => { V.o = null; V.also = []; top(); }, xtype: v => { V.o.type = v; V.o.err = []; },
    async xosave() {
      const o = V.o, L = o.body.split(o.k === 'services' ? /\n+/ : /[\s,;]+/).map(x => x.trim()).filter(Boolean); o.err = [];
      if (!o.name.trim()) { o.err = ['Der Name fehlt.']; Z.draw(); $('x-name').focus(); return; }
      const x = await put(o, o.k === 'aliases' ? {type: o.type, content: (o.type === 'geoip' ? L.map(y => y.toUpperCase()) : L).join('\n'), description: o.desc} : o.k === 'addresses' ? {name: o.name, type: 'net', value: L} : {name: o.name, items: L.map(y => y.replace(/\s+/g, '').toLowerCase())});
      if (!x) return; if (x.bad.length) { Object.assign(o, {fresh: false, id: x.id, err: x.bad.map(e => R.said(e))}); return; }
      V.o = null; V.also = []; top(); Z.toast('Im Entwurf gespeichert');
    },
    async xokill() { const x = await put(V.o, null); if (x) { V.o = null; V.also = []; top(); } },
    xopen: v => { const [i, r] = cut(v), [k, id] = cut(r); if (i !== V.id) pickFw(i); V.f = V.fits[i]; if (k === 'rule') { if (S.page !== 'rules') Z.go('rules'); V.out = true; openRule(id); } else { if (S.page !== 'objs') Z.go('objs'); V.out = true; openObj(k, id); } },
    xinc: v => { V.off[v] = !V.off[v]; }, async xclear(v) { if (await send('set ' + v, 'clear', {fw: v})) { delete V.keys[v]; load().then(Z.draw); } }, xfirst: v => { V.first = v; },
    async xcheck() { const I = inc(); if (await send('go', 'check', {fw: I})) { await settled(I); if (I.some(i => one(i).err)) { V.err = 'Eine Firewall hat gerade nicht geantwortet. Versuche es noch einmal.'; V.at = 'go'; } } },
    async xgo(first) { if (!val('x-pw')) return $('x-pw').focus(); const I = inc(); if (await send('go', 'release', {fw: I, first, shas: Object.fromEntries(I.map(i => [i, V.fits[i].sha])), password: val('x-pw')})) { top(); Z.load(); } },
    async xrest(r) { await send('round', 'rest', {r}); Z.load(); }, async xcancel(r) { await send('round', 'cancel', {r}); Z.load(); }, xaskundo: () => { V.undo = true; V.err = ''; }, xunask: () => { V.undo = false; V.err = ''; },
    async xundo() { if (!val('xu-pw')) return $('xu-pw').focus(); if (await send('undo', 'undo', {fw: last().filter(([i]) => one(i).undo).map(([i]) => i), password: val('xu-pw')})) { V.undo = false; Z.load(); } }
  };
  Object.entries(R.A).forEach(([k, f]) => { A['e_' + k] = k === 'rend' ? () => { R.close(); V.also = []; } : f; });
  document.addEventListener('change', ev => { if (ev.target.id === 'x-csv' && V.csv && ev.target.files[0]) { V.csv.file = ev.target.files[0]; V.err = ''; Z.draw(); } });
  document.addEventListener('input', ev => { const k = ev.target.dataset && ev.target.dataset.x, v = ev.target.value; if (!k || !on()) return; if (k === 'q') { V.q = v; Z.draw(); } else if (V.o) V.o[k] = v; });

  const open = () => total(), busy = () => Object.values(D().fw).some(x => x.look || (x.job && (LIVE.includes(x.job.s)))), sub = () => !list().length ? '' : V.out && !V.e && !V.o ? 'Prüfen und übertragen' : (fw(V.id) || {}).name || '';
  return {P: {rules, objs}, A, load, enter: () => { V.csv = null; V.out = false; V.undo = false; V.q = ''; }, open, busy, sub};
};
