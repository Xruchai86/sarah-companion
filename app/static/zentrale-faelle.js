/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The cases on the page System > S.A.R.A.H. (app/cases.py): off until the owner turns them on. Everything in them was written by others (logs, the model, public
   lists), so every word goes through esc(). tests/e2e_sarah.py */
window.ZentraleFaelle = Z => {
  'use strict';
  const {esc, b, tag, seg, kv, ago} = Z, V = {d: null, err: '', at: '', open: '', f: {q: '', about: '', text: '', fw: ''}, found: null, all: false, know: false, wait: false, sure: false};
  const err = at => (V.err && V.at === at ? `<p class="err" role="alert">${esc(V.err)}</p>` : ''), num = n => Number(n).toLocaleString('de-DE'), ON = [['on', 'An'], ['off', 'Aus']];
  const name = i => (V.d.fws.find(f => f.id === i) || {}).name || '', STATE = {queued: ['ask', 'Wartet'], running: ['ask', 'Wird angesehen'], failed: ['warn', 'Nicht eingeschätzt']};
  const weight = c => c.say === 'confirmed' ? ['bad', 'Bestätigt'] : c.say === 'false_positive' ? ['off', 'Fehlalarm'] : STATE[c.state] || (c.score >= 61 ? ['bad', 'Wichtig'] : c.score >= 41 ? ['warn', 'Ansehen'] : ['ok', 'Gering']);
  const SAID = [['classification', 'Einordnung'], ['correlation', 'Zusammenhang'], ['cause', 'Mögliche Ursache'], ['false_positive', 'Spricht für einen Fehlalarm'], ['next_check', 'Als Nächstes prüfen'], ['mitigation', 'Was du tun kannst']];

  function signal(s) {
    const way = [s.src_ip, s.dest_ip && s.dest_ip + (s.dest_port ? ', Port ' + s.dest_port : '')].filter(Boolean).join(' zu ');
    return kv(esc(s.title), `${s.action === 'blocked' ? 'Gesperrt' : 'Nur gemeldet'}, ${num(s.count || 1)} Mal<br>${esc(way)}${+s.peers > 1 ? ` und ${num(s.peers - 1)} weitere` : ''}`);
  }
  function one(c) {
    const open = V.open === c.fw + c.id, more = c.said.assessment || (c.state === 'failed' ? 'Die KI hat keine brauchbare Antwort gegeben.' : '');
    return `<div class="pb"><div class="lh"><b>${esc(c.title)}</b>${tag(weight(c))}</div><p class="small">${esc(c.asset)}, ${esc(name(c.fw))}, ${ago(c.seen)}${c.again ? `, seitdem ${num(c.again)} Mal wieder` : ''}</p>${more ? `<p>${esc(more)}</p>` : ''}
      ${open ? `<div class="more">${SAID.filter(([k]) => c.said[k]).map(([k, l]) => `<h3>${l}</h3><p>${esc(c.said[k])}</p>`).join('')}<h3>Was gemeldet wurde</h3>${c.signals.map(signal).join('')}${c.spike ? '<p class="small mt">Für dieses Gerät sind das deutlich mehr Meldungen als sonst.</p>' : ''}
        ${c.refs.length ? `<h3>Dazu bekannt</h3>${c.refs.map(r => `<p class="small">${esc(r.title)}</p>`).join('')}` : ''}${c.new ? '<p class="small mt">Sie hat den Fall noch einmal angesehen, weil etwas Neues dazu bekannt wurde.</p>' : ''}${c.model ? `<p class="small mt">${c.first && c.first !== c.model ? `Gesichtet von ${esc(c.first)}, genauer eingeschätzt von ${esc(c.model)}.` : `Eingeschätzt von ${esc(c.model)}.`} Das kann falsch sein.</p>` : ''}${err('case')}</div>` : ''}
      <div class="tools">${b('faopen', open ? 'Weniger' : 'Ansehen', 'sm', open ? '' : c.fw + c.id)}${!open ? '' : c.say === 'open' ? b('fayes', 'Stimmt', 'sm') + b('fano', 'Fehlalarm', 'sm') : b('faundo', 'Bewertung zurücknehmen', 'sm')}${open && c.state === 'failed' ? b('faagain', 'Noch einmal ansehen', 'sm') : ''}</div></div>`;
  }
  function list(x, d) {
    const t = !x.on ? ['off', 'Aus'] : x.busy ? ['ask', 'Wird geladen'] : x.paused ? ['warn', 'Angehalten'] : x.error ? ['bad', 'Fehler'] : !x.last ? ['off', d.online ? 'Kommt gleich' : 'Nicht geladen'] : x.stale ? ['warn', 'Veraltet'] : ['ok', 'Aktuell'];
    return `<div class="pb"><div class="lh"><b>${esc(x.name)}</b>${tag(t)}</div><p class="small">${x.key === 'nvd' ? 'Mehrere hunderttausend Einträge, das erste Laden dauert lange. ' : ''}${x.last ? `${num(x.count)} Einträge, geladen ${ago(x.last)}.` : 'Noch keine Einträge.'}${x.paused ? ' Du hast den Stand davor zurückgeholt. Mit „Jetzt laden“ geht es weiter.' : ''}${x.error ? ` Das letzte Laden ging schief (${esc(x.error)}), der alte Stand bleibt.` : ''}</p>
      <div class="tools">${b('fasrc', x.on ? 'Ausschalten' : 'Einschalten', 'sm', x.key)}${x.on && d.online && !x.busy ? b('faload', 'Jetzt laden', 'sm', x.key) : ''}${x.back && !x.paused ? b('faback', 'Stand davor', 'sm', x.key) : ''}</div></div>`;
  }
  function know(d) {
    const may = d.fws.filter(f => f.may), f = V.f, hit = V.found;
    return `<section class="card set wide"><div class="lh"><h2>Was sie weiß</h2>${b('faknow', V.know ? 'Schließen' : 'Öffnen', 'sm')}</div><p>Öffentliche Listen und deine eigenen Notizen helfen ihr, einen Fall einzuordnen.</p>${!V.know ? '' : `
      <h3>Öffentliche Listen</h3><div class="fld"><span>Aus dem Internet laden</span>${seg('faonline', ON, d.online ? 'on' : 'off', 'Aus dem Internet laden')}<small>Der SC Manager lädt ganze Listen von festen Adressen. Über dein Netz wird dabei nichts gesendet.</small></div>${err('src')}${d.lists.map(x => list(x, d)).join('')}
      <h3>Eigene Notizen</h3>${d.notes.map(n => `<div class="pb"><div class="lh"><b>${esc(n.title)}</b><small>${esc(name(n.fw))}</small></div><p>${esc(n.text)}</p><div class="tools">${b('faunnote', 'Löschen', 'sm', n.fw + ' ' + n.id)}</div></div>`).join('')}
      ${!may.length ? '' : `${may.length > 1 ? `<div class="fld"><span>Firewall</span>${seg('fafw', may.map(x => [x.id, esc(x.name)]), f.fw || may[0].id, 'Firewall')}</div>` : ''}<label class="fld"><span>Gerät</span><input id="fa-about" data-fa="about" value="${esc(f.about)}" maxlength="45" autocomplete="off" placeholder="192.168.1.50"><small>IP-Adresse. Leer heißt: gilt allgemein.</small></label>
        <label class="fld"><span>Notiz</span><input id="fa-text" data-fa="text" value="${esc(f.text)}" maxlength="1000" autocomplete="off" placeholder="Der Drucker sucht nachts das Netz ab, das ist normal."></label>${err('note')}<div class="tools">${b('fanote', 'Notiz speichern')}</div>`}
      <h3>Nachschlagen</h3><label class="fld"><span>Suchen</span><input id="fa-q" data-fa="q" value="${esc(f.q)}" maxlength="120" autocomplete="off" placeholder="CVE-2021-44228"></label>${err('q')}<div class="tools">${b('fafind', 'Suchen')}</div>
      ${!hit ? '' : hit.length ? hit.map(h => `<div class="pb"><b>${esc(h.title)}</b><p class="small">${esc(h.text.length > 400 ? h.text.slice(0, 400) + ' …' : h.text)}</p></div>`).join('') : '<p class="small mt">Dazu steht nichts in den geladenen Listen.</p>'}`}</section>`;
  }
  function page() {
    const d = V.d;
    if (!d || d.none) return '';
    const may = d.fws.filter(f => f.may), L = d.cases || [], show = V.all ? L : L.slice(0, 8);
    const head = `<section class="card wide"><div class="lh"><h2>Fälle</h2>${tag(d.on ? ['ok', 'An'] : ['off', 'Aus'])}</div><p>Sie fasst Meldungen zusammen, die zum selben Gerät gehören, und schätzt sie mit deinem Modell ein. An den Firewalls ändert sie dabei nichts.</p>`;
    if (!d.on) return `${head}<p class="small">Sie liest nur Protokolle von Firewalls, die S.A.R.A.H. „über den SC Manager“ gewählt haben und ihre Protokolle hierher schicken.</p>${err('on')}<div class="tools">${b('faon', 'Einschalten')}</div></section>`;
    return `${head}${!may.length ? '<p class="note mt">Noch erfüllt keine Firewall beide Bedingungen: S.A.R.A.H. „über den SC Manager“ und Protokolle an den SC Manager.</p>' : may.length < d.fws.length ? `<p class="small">Gilt für ${esc(may.map(f => f.name).join(', '))}.</p>` : ''}
      ${!d.model ? '<p class="note mt">Ohne Modell sammelt sie nur. Wähle eines unter System › KI.</p>' : d.why ? `<p class="note mt">Die KI antwortet gerade nicht: ${esc(d.why)}</p>` : ''}
      ${show.map(one).join('') || (may.length ? '<p class="small mt">Noch kein Fall. Neue Meldungen werden alle zehn Minuten angesehen.</p>' : '')}
      <div class="tools">${L.length > show.length ? b('faall', `Alle ${L.length} zeigen`, 'sm') : ''}${b('faoff', 'Ausschalten', 'sm')}</div></section>${know(d)}`;
  }
  async function load() { try { V.d = await Z.api('/api/cases'); } catch (_e) { /* the page above says that the app does not answer */ } }
  async function send(at, what, o, t) {
    if (V.wait) return null;
    V.wait = true; V.err = ''; V.at = at;
    try { const r = await Z.api('/api/cases/' + what, o); if (r.found) V.found = r.found; else V.d = r; if (t) Z.toast(t); return r; }
    catch (e) { V.err = e instanceof TypeError ? 'Die App antwortet gerade nicht.' : e.message; return null; }
    finally { V.wait = false; }
  }
  const cur = () => (V.d.cases || []).find(c => c.fw + c.id === V.open) || {}, say = (s, t) => send('case', 'decide', {fw: cur().fw, id: cur().id, say: s}, t), src = k => V.d.lists.find(x => x.key === k);
  const A = {
    faon: () => send('on', 'on', {on: true}, 'Eingeschaltet'), faoff: () => send('on', 'on', {on: false}, 'Ausgeschaltet'), faall: () => { V.all = true; }, faknow: () => { V.know = !V.know; V.err = ''; },
    faopen: v => { V.open = v; V.err = ''; }, fayes: () => say('confirmed', 'Gemerkt'), fano: () => say('false_positive', 'Gemerkt'), faundo: () => say('open', 'Zurückgenommen'), faagain: () => send('case', 'again', {fw: cur().fw, id: cur().id}, 'Kommt wieder dran'),
    faonline: v => send('src', 'online', {on: v === 'on'}, v === 'on' ? 'Die Listen werden geladen' : 'Es wird nichts mehr geladen'), fasrc: v => send('src', 'source', {source: v, on: !src(v).on}), faload: v => send('src', 'load', {source: v}, 'Wird geladen'), faback: v => send('src', 'back', {source: v, n: src(v).generation}, 'Stand davor gilt wieder'),
    fafw: v => { V.f.fw = v; }, faunnote: v => { const [f, i] = v.split(' '); return send('note', 'unnote', {fw: f, id: i}, 'Gelöscht'); }, fafind: () => { V.found = null; return send('q', 'search', {q: V.f.q}); },
    async fanote() { const may = V.d.fws.filter(f => f.may); if (await send('note', 'note', {fw: V.f.fw || may[0].id, about: V.f.about, text: V.f.text}, 'Gespeichert')) V.f.about = V.f.text = ''; }
  };
  document.addEventListener('input', e => { const k = e.target.dataset && e.target.dataset.fa; if (k) V.f[k] = e.target.value; });
  return {A, page, load, leave: () => Object.assign(V, {open: '', err: '', found: null, all: false, know: false})};
};
