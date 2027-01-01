/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The central, part two (app/rollout.py): the common lists and handing them out. "Listen" is what should hold everywhere, "Änderungen" compares it
   with every firewall and gives it out: first one, then the rest. Every firewall works out and checks its part itself; this page only shows what it
   said. zentrale.js draws, asks the server and hands its helpers over. tests/e2e_zentrale.py */
window.ZentraleListen = Z => {
  'use strict';
  const {S, esc, b, tag, seg, kv, now, ago, fw, AREA, stat} = Z;
  const L = {area: '', open: {}, find: {}, txt: {}, off: {}, first: '', err: '', at: '', pw: '', fw: '', undo: false};
  /* title, what goes in, example, where it takes effect on a firewall (k2compile.deck_blocks; the URL profiles of the policies) */
  const TOP = 'Sofort, in allen Zonen mit SC Deck. Die Sperre steht dort als feste Deck-Regel über allen Richtlinien.', WEB = 'Überall, wo eine Richtlinie ein URL-Profil benutzt. Ohne URL-Profil wirkt die Liste nicht.';
  const LISTS = {addr: ['Adressen sperren', 'Einzelne Adressen im Internet oder kleine Netze. Gesperrt wird in beide Richtungen.', '203.0.113.7', TOP],
    web_block: ['Webseiten sperren', '*.example.com meint alle Unterseiten der Adresse.', 'example.com', WEB],
    web_allow: ['Webseiten erlauben', 'Diese Seiten bleiben offen, auch wenn ihre Kategorie gesperrt ist.', 'example.org', WEB],
    feed_free: ['Ausnahmen von den Bedrohungslisten', 'Diese Adressen bleiben erreichbar, auch wenn eine Bedrohungsliste sie nennt.', '198.51.100.4', 'Bei den Bedrohungslisten. Eine Richtlinie kann die Adresse trotzdem sperren.']};
  const wo = t => `<p class="small wo"><b>Wo das wirkt:</b> ${t}</p>`;
  const FEED = {block: ['Bedrohungslisten sperren', 'Verbindungen zu Adressen auf den Listen unten werden gesperrt, nicht nur gemeldet.'], feodo: ['Feodo Tracker', 'Server, die Schadsoftware steuern.'], drop: ['Spamhaus DROP', 'Gekaperte Netze.'], drop6: ['Spamhaus DROP für IPv6', 'Dasselbe für IPv6.']};
  const MAY = {off: 'Nicht verbunden', view: 'Darf nur angesehen werden', area: 'Das ist dort nicht erlaubt', wait: 'Schickt ihre Listen gleich', key: 'Kennt das Freigabe-Passwort noch nicht'};
  const NO = {invalid: 'ist dort nicht gültig', setup: 'Sperren ist dort noch nicht eingerichtet', local: 'gehört zu einem Heimnetz', protected: 'braucht die Firewall selbst', full: 'die Liste ist dort voll', noprofile: 'dort gibt es noch kein URL-Profil'};
  const WHY = {left: 'Nicht alles ließ sich dort zurückstellen. Sieh auf der Firewall nach.', right: 'Der SC Manager darf dort nichts mehr ändern.', crypto: 'Dort fehlt ein Baustein zum Prüfen der Unterschrift.', signature: 'Die Unterschrift passt nicht. Die Firewall muss dem Freigabe-Passwort noch einmal zustimmen.', other: 'Der Auftrag war nicht für diese Firewall.',
    late: 'Eine Woche lang nicht abgeholt.', changed: 'Dort hat sich seit dem Vergleich etwas geändert. Vergleiche noch einmal.', old: 'Der Auftrag war schon einmal da.', noundo: 'Dort gibt es nichts mehr zurückzunehmen.', declined: 'Auf der Firewall abgelehnt.', invalid: 'Die Firewall versteht den Auftrag nicht. Vielleicht fehlt ihr ein Update.',
    pending: 'Dort wartet gerade eine andere Änderung auf ihre Bestätigung.', deadline: 'Danach kam keine neue Verbindung zum SC Manager zustande.', services: 'Danach lief ein Dienst nicht mehr.', lost: 'Die Firewall wurde währenddessen neu gestartet.', apply: 'Die Regeln ließen sich dort nicht laden.', end: 'Das Recht wurde währenddessen entzogen.',
    clash: 'Dort gibt es schon Richtlinien aus einem Main-Profil, die nicht mehr zugeordnet werden können. Lösche sie dort zuerst.', backup: 'Das ist die zweite Firewall eines Clusters. Übertrage zuerst auf die aktive.'};
  const STATE = {check: ['ask', 'Wird verglichen'], queued: ['ask', 'Holt die Änderung ab'], trial: ['ask', 'Auf Probe'], asked: ['warn', 'Wartet dort auf Zustimmung'], held: ['off', 'Kommt danach'], ok: ['ok', 'Übernommen'], back: ['bad', 'Ist zurückgegangen'], refused: ['bad', 'Nicht übernommen'], late: ['bad', 'Nicht abgeholt'], cant: ['bad', 'Nicht mehr dabei'], out: ['off', 'Nicht verteilt']};
  const LIVE = ['queued', 'trial', 'asked'], keys = Object.keys(LISTS), n1 = (n, a, z) => n === 1 ? '1 ' + a : n.toLocaleString('de-DE') + ' ' + z;

  const all = () => (S.r && S.r.areas) || {}, list = () => Object.keys(AREA).filter(a => all()[a] && Object.keys(all()[a].fw).length);
  const cur = () => { const A = list(); return A.includes(L.area) ? L.area : A[0] || ''; }, D = () => all()[cur()];
  const diff = d => { const add = [], del = []; keys.forEach(k => { d.draft[k].forEach(e => { if (!d.goal[k].includes(e)) add.push([k, e]); }); d.goal[k].forEach(e => { if (!d.draft[k].includes(e)) del.push([k, e]); }); }); const f = JSON.stringify(d.draft.feeds) !== JSON.stringify(d.goal.feeds); return {add, del, f, n: add.length + del.length + (f ? 1 : 0)}; };
  const live = d => !!d.round && !d.round.end, planN = p => { const c = x => Object.values(x || {}).reduce((s, v) => s + v.length, 0); return [c(p.add) + p.on.length, c(p.del) + p.off.length]; };
  const planT = p => { if (p.err) return 'Kann hier nicht verglichen werden'; const [a, z] = planN(p), no = p.no.length; return (a || z ? [a ? a.toLocaleString('de-DE') + ' dazu' : '', z ? z.toLocaleString('de-DE') + ' weg' : ''].filter(Boolean).join(', ') : 'Nichts zu ändern') + (no ? ', ' + n1(no, 'geht dort nicht', 'gehen dort nicht') : ''); };
  const may = d => d.may == null ? 3 : d.may, areaSeg = () => list().length > 1 ? seg('larea', list().map(a => [a, AREA[a]]), cur(), 'Bereich') : '';
  const err = at => (L.err && L.at === at ? `<p class="err" role="alert">${esc(L.err)}</p>` : ''), pw = (id, l, s = '') => `<label class="fld"><span>${l}</span><input id="${id}" type="password" autocomplete="off">${s ? `<small>${s}</small>` : ''}</label>`;
  const none = () => `<div class="empty"><h2>Noch keine Firewall</h2><p>Gemeinsame Listen gibt es, sobald eine Firewall verbunden ist.</p>${b('new', 'Firewall hinzufügen', 'main')}</div>`;
  const tick = (a, v, on, t, s, dis) => `<button class="opt ck" role="checkbox" aria-checked="${on}" data-a="${a}" data-v="${esc(v)}"${dis ? ' disabled' : ''}><b>${t}</b><span>${s}</span></button>`;

  // ---------------------------------------------------------------- "Listen"
  function one(d, k) {
    const [t, s, ph, w] = LISTS[k], rw = may(d) > 1, q = (L.find[k] || '').toLowerCase(), E = d.draft[k], gone = d.goal[k].filter(e => !E.includes(e)), note = e => (k === 'addr' && d.draft.notes[e]) || '';
    const hit = E.filter(e => !q || (e + ' ' + note(e)).toLowerCase().includes(q)), show = L.open[k] || hit.length <= 10 ? hit : hit.slice(0, 8);
    return `<section class="card ls" data-list="${k}"><div class="lh"><h2>${t}</h2><span>${n1(E.length, 'Eintrag', 'Einträge')}</span></div><p class="small">${s}</p>${wo(w)}
      ${!rw ? '' : `<div class="ladd"><label class="fld"><span>Neu, je Zeile ein Eintrag</span><textarea id="n-${k}" data-t="${k}" rows="1" spellcheck="false" autocapitalize="off" placeholder="${ph}">${esc(L.txt[k] || '')}</textarea></label>${k === 'addr' ? `<label class="fld"><span>Grund, wenn du magst</span><input id="n-note" data-t="note" maxlength="80" autocomplete="off" value="${esc(L.txt.note || '')}"></label>` : ''}${b('ladd', 'Hinzufügen', '', k)}</div>`}${err(k)}
      ${E.length > 10 ? `<label class="fld"><span>In dieser Liste suchen</span><input id="q-${k}" data-q="${k}" autocomplete="off" value="${esc(L.find[k] || '')}"></label>` : ''}
      <div class="les">${show.map(e => `<div class="le"><span>${esc(e)}${note(e) ? `<small>${esc(note(e))}</small>` : ''}</span>${d.goal[k].includes(e) ? '' : tag(['ask', 'Neu'])}${rw ? `<button class="btn sm" data-a="ldel" data-v="${esc(k + ' ' + e)}" aria-label="${esc(e)} entfernen">Entfernen</button>` : ''}</div>`).join('')}
      ${gone.slice(0, 50).map(e => `<div class="le del"><span>${esc(e)}</span>${tag(['off', 'Fällt weg'])}${rw ? `<button class="btn sm" data-a="lkeep" data-v="${esc(k + ' ' + e)}" aria-label="${esc(e)} behalten">Behalten</button>` : ''}</div>`).join('')}</div>
      ${show.length < hit.length ? b('lall', `Alle ${hit.length.toLocaleString('de-DE')} zeigen`, 'sm', k) : ''}</section>`;
  }
  function lists() {
    const d = D(); if (!d) return none();
    const x = diff(d), F = d.draft.feeds, ro = may(d) < 2, can = Object.values(d.fw).some(f => f.may !== 'view' && f.may !== 'area');
    return `${areaSeg() ? `<div class="tools">${areaSeg()}</div>` : ''}<p class="note">${x.n ? `<b>${n1(x.n, 'Änderung ist', 'Änderungen sind')} noch nicht verteilt.</b> ` : ''}Was hier steht, gilt erst auf deinen Firewalls, wenn du es unter Änderungen verteilst. Einzelne Regeln und Aliase änderst du unter Regeln und Objekte.${can ? '' : ' Dafür muss mindestens eine Firewall es erlauben: dort unter <b>System › SC Manager</b>.'}</p>
      ${x.n && !ro ? `<div class="tools">${b('gorole', 'Vergleichen und verteilen', 'main')}${b('lgoal', 'Verwerfen')}</div>${err('goal')}` : ''}${keys.slice(0, 3).map(k => one(d, k)).join('')}
      <section class="card ls" data-list="feeds"><div class="lh"><h2>Bedrohungslisten</h2></div>${wo(TOP)}${tick('fon', '', F !== null, 'Gemeinsam festlegen', F === null ? 'Aus: Jede Firewall behält ihre eigene Einstellung.' : 'An: Diese Auswahl gilt auf allen.', ro)}${F === null ? '' : Object.entries(FEED).map(([k, [t, s]]) => tick('feed', k, F.includes(k), t, s, ro)).join('')}${err('feeds')}</section>${one(d, 'feed_free')}`;
  }

  // ---------------------------------------------------------------- "Änderungen"
  const usable = (d, i) => !d.fw[i].may && !(fw(i) || {}).silent, picked = (d, i) => usable(d, i) && !L.off[i];
  function pick(d) {
    const x = diff(d), I = Object.keys(d.fw), miss = I.filter(i => d.fw[i].cmp && d.fw[i].cmp.n[0]).length, on = I.filter(i => picked(d, i)).length;
    const what = [...x.add.map(([k, e]) => [k, e, 1]), ...x.del.map(([k, e]) => [k, e, 0])];
    return `<section class="card"><h2>${x.n ? n1(x.n, 'Änderung', 'Änderungen') + ' an den Listen' : miss ? n1(miss, 'Firewall weicht', 'Firewalls weichen') + ' von den Listen ab' : 'Alles verteilt'}</h2>${what.length ? `<div class="les mt">${what.slice(0, 12).map(([k, e, a]) => `<div class="le ${a ? 'add' : 'del'}"><span>${esc(e)}<small>${LISTS[k][0]}</small></span>${tag(a ? ['ok', 'Dazu'] : ['off', 'Weg'])}</div>`).join('')}</div>${what.length > 12 ? `<p class="small mt">Und ${n1(what.length - 12, 'weitere', 'weitere')}.</p>` : ''}` : ''}${x.f ? '<p class="mt">Die Auswahl der Bedrohungslisten ist neu.</p>' : ''}${x.n || miss ? '' : '<p>Neue Einträge legst du unter Listen an.</p>'}</section>
      <section class="card"><h2>Auf welche Firewalls?</h2>${I.map(i => { const f = fw(i) || {}; return tick('pick', i, picked(d, i), esc(f.name), d.fw[i].may ? MAY[d.fw[i].may] + (['view', 'area'].includes(d.fw[i].may) ? '. Ändern lässt sich das nur dort, unter System › SC Manager.' : d.fw[i].may === 'key' ? '. Dort unter System › SC Manager zustimmen.' : '') : f.silent ? 'Meldet sich nicht' : f.report.right === 'propose' ? 'Nimmt Vorschläge an, dort muss jemand zustimmen' : 'Nimmt Änderungen an', !usable(d, i)); }).join('')}
      ${S.r.key || !Z.N.boss() ? '' : '<p class="note mt">Lege unten zuerst ein Freigabe-Passwort fest. Danach kannst du auf jeder Firewall erlauben, dass der SC Manager etwas ändert.</p>'}${err('check')}<div class="tools foot">${b('rcheck', 'Vergleichen', 'main' + (on ? '' : ' no'))}</div><p class="small">Der Vergleich ändert noch nichts.</p></section>`;
  }
  const row = (d, i, e) => { const f = fw(i) || {}, r = d.round;
    const s = e.s === 'checked' ? [e.plan.err ? 'bad' : e.plan.no.length ? 'warn' : 'ok', planT(e.plan)] : STATE[e.s];
    const sub = e.why ? WHY[e.why.split(' ')[0]] || '' : e.s === 'trial' ? 'Gilt erst, wenn sie sich danach neu gemeldet hat.' : e.s === 'check' && f.silent ? 'Meldet sich gerade nicht.' : e.s === 'ok' && e.no && e.no.length ? n1(e.no.length, 'Eintrag ging', 'Einträge gingen') + ' dort nicht.' : e.at ? ago(e.at) : r.first === i && r.go && !r.end ? 'Ist zuerst an der Reihe.' : '';
    return `<button class="tr rr" data-a="rfw" data-v="${esc(i)}"><span class="nm">${esc(f.name || 'Entfernte Firewall')}<small>${sub}</small></span><span>${tag(s)}</span></button>`; };
  function round(d) {
    const r = d.round, E = Object.entries(r.fw), rows = `<div class="tbl rt">${E.map(([i, e]) => row(d, i, e)).join('')}</div>`, any = s => E.filter(([, e]) => s.includes(e.s)).length, tools = t => `<div class="tools foot">${t}</div>`;
    if (!r.first) {      /* compared, not released */
      const C = E.filter(([i, e]) => e.s === 'checked' && !e.plan.err && !d.fw[i].may).map(([i]) => i), wait = any(['check']), work = C.filter(i => planN(r.fw[i].plan).some(Boolean)), first = work.includes(L.first) ? L.first : work[0];
      return `<section class="card"><h2>${wait ? 'Die Firewalls vergleichen' : work.length ? 'Das würde sich ändern' : 'Es gibt nichts zu ändern'}</h2><p>${wait ? 'Jede rechnet selbst aus, was sich bei ihr ändern würde. Das dauert meist ein paar Sekunden, höchstens etwa eine Minute.' : 'Öffne eine Zeile, um die Einträge zu sehen. Bisher ist nichts geändert.'}</p>${rows}${!r.same ? '<p class="note mt">Die Listen haben sich seit dem Vergleich geändert. Vergleiche noch einmal.</p>' : ''}${tools((r.same || !C.length ? '' : b('ragain', 'Noch einmal vergleichen', 'main')) + b('rcancel', 'Zurück'))}</section>
        ${work.length && r.same && may(d) < 3 ? '<p class="note">Vorbereitet ist alles. Freigeben kann es jemand mit dem Recht dazu.</p>' : ''}${work.length && r.same && may(d) > 2 ? `<section class="card set"><h2>Zuerst auf einer, dann auf den übrigen</h2><p>Bekommt die erste danach keine neue Verbindung zum SC Manager oder steht ein Dienst, nimmt sie die Änderung nach 5 Minuten von selbst zurück. Die übrigen warten, bis du es sagst.</p>
          ${work.length > 1 ? `<div class="fld"><span>Zuerst auf</span>${work.map(i => Z.opt('rfirst', i, first, esc((fw(i) || {}).name), planT(r.fw[i].plan))).join('')}</div>` : ''}${pw('r-pw', 'Freigabe-Passwort')}${err('release')}${tools(b('release', `Auf ${esc((fw(first) || {}).name)} übernehmen`, 'main', first))}</section>` : ''}`;
    }
    const held = any(['held']), busy = any(LIVE), bad = any(['back', 'refused', 'late', 'cant']), good = any(['ok']), back = r.kind === 'undo';
    if (!r.end) return `<section class="card"><h2>${busy ? (back ? 'Wird zurückgenommen' : 'Wird verteilt') : bad ? 'Angehalten' : (E.find(([, e]) => e.s === 'ok') ? esc((fw(r.first) || {}).name) + ' hat die Änderung übernommen' : 'Wartet')}</h2><p>${busy ? (any(['asked']) ? 'Auf der Firewall muss jemand zustimmen, unter System › SC Manager.' : 'Du kannst diese Seite schließen, es läuft weiter.') : bad ? 'Eine Firewall hat die Änderung nicht behalten. Die übrigen sind unverändert.' : 'Prüfe dort, ob alles läuft. Dann geht es mit den übrigen weiter.'}</p>${rows}${err('round')}${may(d) < 3 ? '' : tools((!busy && held ? b('rest', bad ? 'Trotzdem auf den übrigen übernehmen' : n1(held, 'weitere übernehmen', 'weitere übernehmen'), bad ? '' : 'main') : '') + b('rcancel', held || any(['asked', 'queued']) ? 'Hier beenden' : 'Nicht weiter warten'))}</section>`;
    const U = may(d) < 3 ? [] : E.filter(([, e]) => e.undo).map(([i]) => i), when = ago(r.end);
    return `<section class="card"><h2>${back ? 'Zuletzt zurückgenommen' : 'Zuletzt verteilt'}, ${when}</h2><p>${bad ? `${n1(good, 'Firewall hat', 'Firewalls haben')} die Änderung übernommen, ${bad} nicht.` : n1(good, 'Firewall hat', 'Firewalls haben') + ' die Änderung übernommen.'}</p>${rows}${U.length ? (L.undo ? `<p class="mt">${n1(U.length, 'Firewall stellt', 'Firewalls stellen')} den Stand davor wieder her.</p>${pw('u-pw', 'Freigabe-Passwort')}${err('undo')}${tools(b('undo', 'Zurücknehmen', 'main') + b('unundo', 'Doch nicht'))}` : tools(b('askundo', 'Zurücknehmen')) + '<p class="small">Das geht einen Tag lang, auch auf der Firewall selbst.</p>') : ''}</section>`;
  }
  function secret() {
    if (!Z.N.boss()) { const k = Z.N.me().key; return may(D()) < 3 || k === 'own' ? '' : `<section class="card"><h2>Freigabe-Passwort</h2><p>${k ? 'Leg zuerst dein eigenes Freigabe-Passwort fest. Vorher kannst du nichts freigeben.' : 'Zum Freigeben brauchst du einen Freigabe-Code vom Inhaber.'}</p>${k ? `<div class="tools foot">${b('go', 'Zu meinem Zugang', 'main', 'mine')}</div>` : ''}</section>`; }
    const o = L.pw, has = S.r.key;
    return `<section class="card set"><h2>Freigabe-Passwort</h2><p>${has ? 'Ohne dieses Passwort geht keine Änderung hinaus, auch nicht, wenn jemand diese App übernimmt.' : 'Damit gibst du jede Änderung frei. Es ist ein eigenes Passwort, nicht das der App, und wird nirgends gespeichert.'}</p>
      ${!has || o ? `${o === 'change' ? pw('s-old', 'Bisheriges Passwort') : ''}${pw('s-new', 'Neues Passwort', 'Mindestens 10 Zeichen.')}${pw('s-two', 'Noch einmal')}${o === 'lost' ? '<p class="note mt">Danach muss jede Firewall dem neuen Passwort zustimmen, dort unter System › SC Manager.</p>' : ''}${err('pw')}<div class="tools foot">${b('pwsave', 'Speichern', 'main')}${has ? b('pwno', 'Abbrechen') : ''}</div>`
        : `<div class="tools foot">${b('pwchange', 'Ändern')}${b('pwlost', 'Vergessen')}</div>`}</section>`;
  }
  function changes() {
    const d = D(); if (!d) return none();
    const r = d.round;
    return `${Z.E().open() ? `<p class="note">Hier geht es um die Listen. An Regeln und Objekten ${Z.E().open() === 1 ? 'wartet 1 Änderung' : `warten ${Z.E().open()} Änderungen`}. ${b('go', 'Ansehen', 'sm', 'rules')}</p>` : ''}${areaSeg() ? `<div class="tools">${areaSeg()}</div>` : ''}${live(d) ? round(d) : pick(d) + (r ? round(d) : '')}
      ${d.hist.length ? `<section class="card"><h2>Frühere Stände</h2><p>Ein früherer Stand kommt zuerst in die Listen. Verteilt wird er erst, wenn du es sagst.</p><div class="les mt">${d.hist.map((h, i) => `<div class="le"><span>${new Date(h.t * 1000).toLocaleString('de-DE', {day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit'})}<small>${h.kind === 'undo' ? 'Zurückgenommen auf ' : 'Verteilt auf '}${n1(h.n, 'Firewall', 'Firewalls')}</small></span>${i ? b('hist', 'In die Listen holen', 'sm', h.id) : tag(['off', 'Letzter'])}</div>`).join('')}</div>${err('hist')}</section>` : ''}${secret()}`;
  }

  // ---------------------------------------------------------------- one firewall
  const lines = (O, cls, t) => Object.entries(O || {}).map(([k, v]) => v.slice(0, 100).map(e => `<div class="le ${cls}"><span>${esc(e)}<small>${LISTS[k][0]}</small></span>${tag(t)}</div>`).join('') + (v.length > 100 ? `<p class="small">Und ${v.length - 100} weitere.</p>` : '')).join('');
  function planBox(i) {      /* what this firewall said about the round, over the page */
    const d = D(), e = d && d.round && d.round.fw[i]; if (!e) return '';
    const p = e.plan, f = fw(i) || {}, no = (e.no && e.no.length ? e.no : p ? p.no : []) || [];
    return `<div class="dh"><div><h2>${esc(f.name)}</h2><p class="small">Änderung an den gemeinsamen Listen</p></div>${b('close', 'Schließen', 'sm')}</div>${e.s === 'checked' ? '' : `<p class="sent">${STATE[e.s][1]}${e.why ? '. ' + (WHY[e.why.split(' ')[0]] || '') : ''}</p>${e.why && e.why.includes(' ') ? `<p class="small mt">${esc(e.why.slice(e.why.indexOf(' ') + 1))}</p>` : ''}`}
      ${!p ? '' : p.err ? `<p class="mt">${WHY[p.err] || ''}</p>` : `<div class="les mt">${lines(p.add, 'add', ['ok', 'Dazu'])}${lines(p.del, 'del', ['off', 'Weg'])}${p.on.map(k => `<div class="le add"><span>${FEED[k][0]}</span>${tag(['ok', 'Ein'])}</div>`).join('')}${p.off.map(k => `<div class="le del"><span>${FEED[k][0]}</span>${tag(['off', 'Aus'])}</div>`).join('')}</div>${planN(p).some(Boolean) ? '' : '<p class="mt">Diese Firewall hat schon alles.</p>'}`}
      ${no.length ? `<h3>Geht dort nicht</h3><div class="les">${no.map(([k, x, c]) => `<div class="le"><span>${esc(x) || LISTS[k][0]}<small>${NO[c] ? NO[c][0].toUpperCase() + NO[c].slice(1) : esc(c)}</small></span></div>`).join('')}</div>` : ''}<div class="df"></div>`;
  }
  function here(f) {      /* in the drawer of a firewall: how it stands against the common lists */
    const a = all()[f.area], x = a && a.fw[f.id]; if (!x || f.state !== 'active') return '';
    if (x.may === 'view' || x.may === 'area') return '';
    const c = x.cmp, act = (w, k, e, t) => f.may < 2 || (w === 'take' && may(a) < 2) ? '' : b('local', t, 'sm', [w, f.id, k, e].join(' ')), line = (k, e, s, t) => `<div class="le"><span>${esc(e) || LISTS[k][0]}<small>${s || LISTS[k][0]}</small></span><div class="tools">${t}</div></div>`;
    if (!c) return `<h3>Gemeinsame Listen</h3><p class="small">${x.may ? MAY[x.may] : 'Die Listen dieser Firewall sind zu lang für den Vergleich.'}.</p>`;
    const cut = (A, g) => A.slice(0, L.fw === f.id ? 500 : 5).map(g).join('');
    return `<h3>Gemeinsame Listen</h3>${x.may ? `<p class="note">${MAY[x.may]}.${x.may === 'key' ? ' Dort unter System › SC Manager zustimmen.' : ''}</p>` : ''}${!c.n[2] && !c.n[1] && !c.feeds ? '<p class="small">Gleich wie die gemeinsamen Listen.</p>' : ''}
      ${c.n[2] ? `<p class="mt"><b>${n1(c.n[2], 'Eintrag fehlt hier', 'Einträge fehlen hier')}</b></p><div class="les">${cut(c.miss, ([k, e, s]) => line(k, e, s ? 'Geht hier nicht: ' + (NO[s] || esc(s)) : '', s ? '' : act('skip', k, e, 'Hier nicht nötig')))}</div>` : ''}
      ${c.n[1] ? `<p class="mt"><b>${n1(c.n[1], 'Eintrag gibt es nur hier', 'Einträge gibt es nur hier')}</b></p><div class="les">${cut(c.more, ([k, e, s]) => s ? line(k, e, 'Wird beim nächsten Verteilen entfernt', act('none', k, e, 'Behalten')) : line(k, e, '', act('take', k, e, 'Für alle') + act('drop', k, e, 'Entfernen')))}</div>` : ''}
      ${c.kept.length ? `<p class="mt"><b>Hier nicht nötig</b></p><div class="les">${cut(c.kept, ([k, e]) => line(k, e, '', act('none', k, e, 'Doch übernehmen')))}</div>` : ''}${c.feeds ? '<p class="small mt">Die Auswahl der Bedrohungslisten ist hier anders.</p>' : ''}
      ${L.fw !== f.id && (c.n[2] > 5 || c.n[1] > 5 || c.kept.length > 5) ? b('fwall', 'Alle zeigen', 'sm', f.id) : ''}${err('local')}`;
  }

  // ---------------------------------------------------------------- doing
  const val = i => { const e = document.getElementById(i); return e ? e.value : ''; }, cutv = v => { const i = v.indexOf(' '); return [v.slice(0, i), v.slice(i + 1)]; };
  async function send(at, what, o = {}) {
    L.err = ''; L.at = at;
    const j = await Z.roll(what, Object.assign({area: cur()}, o));
    if (typeof j === 'string') { L.err = j; return null; }
    return j;
  }
  const busy = () => Object.values(all()).some(d => live(d) && (!d.round.first ? Object.values(d.round.fw).some(e => e.s === 'check') : Object.values(d.round.fw).some(e => LIVE.includes(e.s))));
  const A = {
    larea: v => { L.area = v; L.err = ''; L.undo = false; }, lall: k => { L.open[k] = true; }, gorole: () => Z.go('roll'), fwall: v => { L.fw = v; },
    async ladd(k) { if (!(L.txt[k] || '').trim()) { document.getElementById('n-' + k).focus(); return; } if (await send(k, 'edit', {list: k, op: 'add', value: L.txt[k], note: k === 'addr' ? L.txt.note || '' : ''})) { L.txt[k] = ''; if (k === 'addr') L.txt.note = ''; } },
    async ldel(v) { const [k, e] = cutv(v); await send(k, 'edit', {list: k, op: 'del', value: e}); }, async lkeep(v) { const [k, e] = cutv(v); await send(k, 'edit', {list: k, op: 'add', value: e}); },
    async lgoal() { await send('goal', 'draft', {id: 'goal'}); }, async hist(v) { if (await send('hist', 'draft', {id: v})) Z.go('lists'); },
    async fon() { await send('feeds', 'feeds', {feeds: D().draft.feeds === null ? ['block', 'feodo'] : null}); },
    async feed(k) { const F = D().draft.feeds; await send('feeds', 'feeds', {feeds: F.includes(k) ? F.filter(x => x !== k) : F.concat(k)}); },
    pick: i => { L.off[i] = !L.off[i]; }, rfirst: i => { L.first = i; }, rfw: i => { S.plan = i; },
    async rcheck() { const d = D(); await send('check', 'check', {fw: Object.keys(d.fw).filter(i => picked(d, i))}); Z.load(); },
    async ragain() { await send('check', 'check', {fw: Object.keys(D().round.fw)}); Z.load(); },
    async release(first) { const r = D().round; if (!val('r-pw')) { document.getElementById('r-pw').focus(); return; } await send('release', 'release', {password: val('r-pw'), first, fw: Object.keys(r.fw).filter(i => r.fw[i].s === 'checked')}); Z.load(); },
    async rest() { await send('round', 'rest'); Z.load(); }, async rcancel() { await send('round', 'cancel'); },
    askundo: () => { L.undo = true; }, unundo: () => { L.undo = false; L.err = ''; },
    async undo() { const r = D().round; if (await send('undo', 'undo', {password: val('u-pw'), fw: Object.keys(r.fw).filter(i => r.fw[i].undo)})) L.undo = false; Z.load(); },
    async local(v) { const [what, id, k, ...e] = v.split(' '); if (await send('local', 'local', {what, id, list: k, value: e.join(' ')}) && what === 'take') Z.toast('Steht jetzt in den Listen'); },
    pwchange: () => { L.pw = 'change'; L.err = ''; }, pwlost: () => { L.pw = 'lost'; L.err = ''; }, pwno: () => { L.pw = ''; L.err = ''; },
    async pwsave() { if (val('s-new') !== val('s-two')) { L.err = 'Die beiden neuen Passwörter sind nicht gleich.'; L.at = 'pw'; return; } if (await send('pw', 'password', Object.assign({new: val('s-new')}, L.pw === 'change' ? {old: val('s-old')} : {}))) { L.pw = ''; Z.toast('Gespeichert'); } }
  };
  document.addEventListener('input', e => { const t = e.target.dataset; if (t.t) L.txt[t.t] = e.target.value; if (t.q) { L.find[t.q] = e.target.value; Z.draw(); } });
  /* badge: something waits for the owner */
  const open = () => list().filter(a => { const d = all()[a], r = d.round; return live(d) ? !!r.first && !Object.values(r.fw).some(e => LIVE.includes(e.s)) : diff(d).n > 0; }).length;
  const sub = p => { const d = D(); if (!d) return ''; const x = diff(d).n; return p === 'lists' ? keys.reduce((s, k) => s + d.draft[k].length, 0).toLocaleString('de-DE') + ' Einträge für ' + n1(Object.keys(d.fw).length, 'Firewall', 'Firewalls') : live(d) ? (d.round.first ? 'Eine Änderung ist unterwegs' : 'Noch nichts geändert') : x ? n1(x, 'Änderung wartet', 'Änderungen warten') : 'Alles verteilt'; };
  const usable1 = f => { const a = all()[f.area], x = a && a.fw[f.id]; return !!x && !x.may; }, tried = () => Object.values(all()).some(d => d.hist.length || (d.round && d.round.first));
  return {words: {STATE, WHY, MAY}, P: {lists, roll: changes}, A, usable: usable1, tried, here, planBox, busy, open, sub, missing: f => { const a = all()[f.area], x = a && a.fw[f.id]; return x && !x.may && x.cmp ? x.cmp.n[0] : 0; }};
};
