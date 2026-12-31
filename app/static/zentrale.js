/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The central ("Zentrale", app/fleet.py): all firewalls that report here, adding one, what one of them says. The common lists and handing them out
   are zentrale-listen.js, what works already and what comes later is zentrale-stand.js; both are loaded first and get their helpers from here. Everything a firewall reports is untrusted text: it only enters the page through esc().
   One page, three looks (passage, wasserlinie, signal), nothing moves. Asks every 10 s, while a firewall is being added every 3 s, never in a
   hidden tab; drawn only when something changed. tests/e2e_zentrale.py */
(() => {
  'use strict';
  const $ = i => document.getElementById(i), esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const AREA = {own: 'Eigene', family: 'Freunde &amp; Familie', client: 'Kunden'}, PLACE = {near: 'Vor Ort', far: 'Entfernt'}, TUN = {none: 'Direkt, im selben Netz', wireguard: 'WireGuard', tailscale: 'Tailscale', netbird: 'NetBird', existing: 'Vorhandener Tunnel'}, RIGHT = {view: 'Nur ansehen', propose: 'Änderungen vorschlagen', full: 'Änderungen übernehmen'};
  const WAY = {wireguard: 'Kein fremder Dienst dazwischen, die Schlüssel liegen nur auf deinen Firewalls. Dein Anschluss zu Hause muss von außen erreichbar sein.', tailscale: 'Geht auch ohne eigene öffentliche Adresse. Ein Dienst verteilt die Schlüssel, ihm musst du vertrauen.',
    netbird: 'Wie Tailscale. Den Dienst kannst du auch selbst betreiben.', existing: 'Die Standorte sind schon verbunden, zum Beispiel über IPsec oder OpenVPN.'};
  const LOOKS = ['passage', 'wasserlinie', 'signal'], STEPS = ['Firewall', 'Verbindung', 'Code', 'Prüfen', 'Fertig'];
  const S = {page: 'fw', d: null, r: null, plan: '', err: '', login: false, area: '', open: '', edit: null, sure: false, add: null, busy: false, skew: 0, back: null};

  // ---------------------------------------------------------------- the server
  async function api(path, o) {
    const r = await fetch(path, {method: o ? 'POST' : 'GET', credentials: 'same-origin', headers: Object.assign({'X-Requested-With': 'sarah'}, o ? {'Content-Type': 'application/json'} : {}), body: o ? JSON.stringify(o) : undefined});
    const j = await r.json().catch(() => ({}));
    if (r.status === 401 && j.kind === 'login') { S.login = true; S.d = null; throw new Error('login'); }
    if (!r.ok) throw new Error(j.error || 'Fehler ' + r.status);
    return j;
  }
  function take(j) { S.d = j; S.login = false; S.err = ''; S.skew = j.now - Date.now() / 1000; follow(); }
  let timer = 0, X = null, W = null;
  async function load() {
    clearTimeout(timer);
    if (!document.hidden && !S.login && !S.busy) try { const [j, r] = await Promise.all([api('/api/fleet'), api('/api/rollout')]); if (!S.busy) { S.r = r; take(j); } } catch (e) { if (e.message !== 'login') S.err = e instanceof TypeError ? 'Die App antwortet gerade nicht.' : e.message; }
    draw(); timer = setTimeout(load, S.add || X.busy() ? 3000 : 10000);
  }
  async function send(what, o) {      /* -> the answer, or null with S.add.err / S.err set */
    if (S.busy) return null;
    S.busy = true;
    try { const j = await api('/api/fleet/' + what, o); take(j); return j; }
    catch (e) { const m = e instanceof TypeError ? 'Die App antwortet gerade nicht.' : e.message; if (S.add) S.add.err = m; else if (S.edit) S.edit.err = m; else toast(m); return null; }
    finally { S.busy = false; }
  }
  async function roll(what, o) {      /* the common lists: -> the answer, or the reason why not in words */
    if (S.busy) return 'Einen Moment, die letzte Eingabe läuft noch.';
    S.busy = true;
    try { S.r = await api('/api/rollout/' + what, o); return S.r; }
    catch (e) { return e instanceof TypeError ? 'Die App antwortet gerade nicht.' : e.message; }
    finally { S.busy = false; }
  }

  // ---------------------------------------------------------------- words
  const now = () => Date.now() / 1000 + S.skew, fw = id => ((S.d && S.d.fw) || []).find(f => f.id === id), num = n => Number(n).toLocaleString('de-DE');
  const ago = t => { const s = Math.max(0, now() - t); return s < 90 ? 'gerade eben' : s < 3600 ? 'vor ' + Math.round(s / 60) + ' Minuten' : s < 7200 ? 'vor einer Stunde' : s < 172800 ? 'vor ' + Math.round(s / 3600) + ' Stunden' : 'vor ' + Math.round(s / 86400) + ' Tagen'; };
  const span = s => s < 7200 ? Math.round(s / 60) + ' Minuten' : s < 172800 ? Math.round(s / 3600) + ' Stunden' : Math.round(s / 86400) + ' Tage';
  const rate = b => b == null ? '–' : b >= 1e9 ? (b / 1e9).toFixed(1).replace('.', ',') + ' Gbit/s' : b >= 1e6 ? num(Math.round(b / 1e6)) + ' Mbit/s' : num(Math.round(b / 1e3)) + ' kbit/s';
  const val = v => v == null || v === '' ? '–' : esc(v), sick = f => ((f.report || {}).services || []).filter(s => !s.ok);
  const hosts = t => ((S.d && S.d.fw) || []).filter(f => f.state === 'active' && f.report && (f.report.ways || {})[t]), via = g => { const H = hosts(g.tun); return H.find(h => h.id === g.via) || H[0]; };
  const tunLate = f => f.state === 'tunnel' && !(f.code_until > now());
  function stat(f) {      /* [colour, words] - the one judgement about a firewall, the worst first */
    const r = f.report || {}, n = sick(f).length;
    if (f.state === 'new') return ['ask', f.code_until > now() ? 'Wartet auf den Code' : 'Noch nicht verbunden'];
    if (f.state === 'tunnel') return tunLate(f) ? ['bad', 'Tunnel steht nicht'] : ['ask', 'Tunnel wird verbunden'];
    if (f.state === 'check') return ['ask', 'Zahl vergleichen'];
    if (f.state === 'left') return ['off', 'Vor Ort getrennt'];
    if (!f.last) return ['ask', 'Erste Meldung kommt gleich'];
    if (f.silent) return ['bad', 'Meldet sich nicht'];
    if (n) return ['warn', n === 1 ? '1 Dienst steht' : n + ' Dienste stehen'];
    if (r.incidents) return ['warn', r.incidents === 1 ? '1 Vorfall offen' : num(r.incidents) + ' Vorfälle offen'];
    const m = X.missing(f); if (m) return ['ask', m === 1 ? '1 Eintrag fehlt' : num(m) + ' Einträge fehlen'];
    return ['ok', 'Alles in Ordnung'];
  }

  // ---------------------------------------------------------------- pieces
  const b = (a, t, c = '', v = '') => `<button class="btn ${c}" data-a="${a}" data-v="${esc(v)}">${t}</button>`, tag = ([k, t]) => `<span class="tag ${k}">${t}</span>`;
  const seg = (a, o, cur, l) => `<div class="seg" role="group" aria-label="${l}">${o.map(([v, t]) => `<button data-a="${a}" data-v="${v}" aria-pressed="${v === cur}">${t}</button>`).join('')}</div>`;
  const kv = (k, v) => `<div class="kv"><span>${k}</span><b>${v}</b></div>`;
  const inp = (k, l, v, x = '', s = '') => `<label class="fld"><span>${l}</span><input id="g-${k}" data-g="${k}" value="${esc(v)}" autocomplete="off" ${x}>${s ? `<small>${s}</small>` : ''}</label>`;
  const opt = (a, v, cur, t, s, best) => `<button class="opt" data-a="${a}" data-v="${v}" aria-pressed="${v === cur}"><b>${t}${best ? `<em class="best">${best}</em>` : ''}</b><span>${s}</span></button>`;
  const areas = (a, cur) => `<div class="fld"><span>Gehört zu</span>${seg(a, Object.entries(AREA), cur, 'Gehört zu')}</div>`;

  const ip6 = h => String(h).includes(':') ? '[' + h + ']' : h, own = g => `<div class="pair">${inp('host', 'Adresse der Zentrale', g.host, 'spellcheck="false" autocapitalize="off"')}${inp('port', 'Port', g.port, 'inputmode="numeric" maxlength="5"')}</div><p class="small mt">Die Adresse des Rechners, auf dem diese App läuft. Öffnest du die App über einen vorgeschalteten Webserver, ist es nicht dessen Adresse.</p>`;
  function through(g) {      /* a distant firewall: which way, and through which firewall at home */
    const H = hosts(g.tun), h = via(g), w = h && h.report.ways[g.tun], t = TUN[g.tun], near = S.d.fw.some(f => f.state === 'active' && ['none', 'existing'].includes(f.tunnel));
    return `${Object.keys(WAY).map(k => opt('addtun', k, g.tun, TUN[k], WAY[k], k === 'wireguard' ? 'Empfohlen, sicherster Weg' : '')).join('')}
      ${g.tun === 'existing' ? own(g) : !h ? `<p class="note mt">${near ? `Noch lässt keine deiner Firewalls andere über ${t} herein. Öffne deine Firewall zu Hause, dort <b>System › Zentrale</b>, und schalte es ein. Hier geht es dann von selbst weiter.` : 'Verbinde zuerst deine Firewall zu Hause. Durch sie kommen die entfernten Firewalls herein.'}</p>`
        : `${H.length > 1 ? `<div class="fld"><span>Hereingelassen von</span>${seg('addvia', H.map(f => [f.id, esc(f.name)]), h.id, 'Hereingelassen von')}</div>` : ''}<p class="note mt">${g.tun === 'wireguard' ? `${esc(h.name)} nimmt den Tunnel an, unter <b>${esc(ip6(w.e) + ':' + w.q)}</b>.` : `Die neue Firewall meldet sich beim selben ${t}-Netz an wie ${esc(h.name)}. Den Schlüssel dafür gibst du dort ein, die Zentrale sieht ihn nicht.`} Durch den Tunnel geht nur die Verbindung zur Zentrale.</p>`}`;
  }
  const answer = g => `<h3>Antwortcode</h3><p>Die Firewall legt ihren Tunnel an und zeigt dann einen Antwortcode. Füge ihn hier ein.</p>${inp('back', 'Antwortcode der Firewall', g.back || '', 'spellcheck="false" autocapitalize="off" placeholder="SCA1."')}`;

  // ---------------------------------------------------------------- pages
  const P = {
    fw() {
      const L = S.d.fw, A = Object.keys(AREA).filter(a => L.some(f => f.area === a)), show = L.filter(f => !S.area || f.area === S.area);
      if (!L.length) return `<div class="empty"><h2>Noch keine Firewall</h2><p>Hier siehst du später alle deine Firewalls auf einen Blick und änderst Dinge einmal für alle.</p><p>Lege zuerst eine an. Du bekommst einen Code und fügst ihn auf der Firewall unter System › Zentrale ein.</p><div class="tools">${b('new', 'Firewall hinzufügen', 'main')}${b('go', 'Was schon geht', '', 'what')}</div></div>`;
      return `${W.guide()}<div class="tools">${A.length > 1 ? seg('area', [['', 'Alle']].concat(A.map(a => [a, AREA[a]])), S.area, 'Bereich') : ''}${b('new', 'Firewall hinzufügen', 'main end')}</div>
        <div class="tbl fwt"><div class="tr th"><span>Firewall</span><span>Zustand</span><span>Zentrale darf</span><span>Leitung, rein und raus</span><span class="dv">Geräte</span><span>Zuletzt gemeldet</span><span class="vs">SC Deck</span></div>${show.map(f => { const r = f.report || {}, on = f.state === 'active' && f.last;
          return `<button class="tr${f.silent ? ' still' : ''}" data-a="open" data-v="${f.id}"><span class="nm">${esc(f.name)}<small>${AREA[f.area]}${r.ha === 'backup' ? ', Backup im Cluster' : r.ha === 'master' ? ', Master im Cluster' : ''}</small></span><span>${tag(stat(f))}</span><span class="rg">${on ? W.may(f) : '–'}</span><span class="wt">${on && !f.silent ? `${rate(r.bps_in)}<i>, </i>${rate(r.bps_out)}` : '–'}</span><span class="dv">${on ? val(r.devices) : '–'}</span><span class="ls">${f.last ? ago(f.last) : '–'}</span><span class="vs">${val(r.plugin)}</span></button>`; }).join('')}</div>`;
    },
    add() {
      const g = S.add, V = [
        () => `<h2>Welche Firewall kommt dazu?</h2><p>SC Deck muss dort schon installiert sein, mit dem Menüpunkt System › Zentrale.</p>${inp('name', 'Name', g.name, 'maxlength="40" placeholder="Zum Beispiel: Büro Süd"')}${areas('addarea', g.area)}
          <div class="fld"><span>Wo steht sie?</span>${opt('addplace', 'near', g.place, 'Vor Ort', 'Im selben Netz wie die Zentrale.')}${opt('addplace', 'far', g.place, 'Entfernt', 'An einem anderen Internetanschluss.')}</div>`,
        () => `<h2>Wie erreicht sie die Zentrale?</h2><p>Die Firewall meldet sich selbst, immer verschlüsselt. Dort muss dafür nichts geöffnet werden.</p>
          ${g.place === 'far' ? through(g) : own(g)}`,
        () => { const f = fw(g.id) || {}, left = Math.max(0, Math.ceil((g.until - now()) / 60));
          if (f.state === 'tunnel') return `<h2>${tunLate(f) ? 'Der Tunnel steht nicht' : 'Der Tunnel wird verbunden'}</h2>${tunLate(f) ? `<p>Prüfe auf deiner Firewall zu Hause unter System › Zentrale die Adresse und den Port. Steht ein Router davor, muss er den Port weiterleiten.</p>${b('code', 'Neuer Code', 'main', g.id)}` : '<p>Das kann zwei Minuten dauern. Diese Seite geht von selbst weiter.</p>'}`;
          if (!g.code) return `<h2>${esc(f.name)}</h2>${left ? answer(g) : `<p><b class="bad">Der Code ist abgelaufen.</b></p>${b('code', 'Neuer Code', 'main', g.id)}`}`;
          return `<h2>Code für ${esc(f.name)}</h2><p>Füge ihn auf der Firewall ein: <b>System › Zentrale</b> oder im Einrichtungs-Assistenten.</p><div class="code"><code id="code">${esc(g.code)}</code>${b('copy', 'Kopieren', 'sm')}</div>
          <p>${left ? `Er gilt noch ${left === 1 ? 'eine Minute' : left + ' Minuten'} und nur einmal.${f.tunnel === 'wireguard' ? '' : ' Diese Seite geht von selbst weiter, sobald die Firewall sich meldet.'}` : '<b class="bad">Der Code ist abgelaufen.</b>'}</p>${left ? '' : b('code', 'Neuer Code', 'main', g.id)}
          ${f.tunnel === 'wireguard' && left ? answer(g) : ''}<p class="small mt">Im Code stehen die Adresse der Zentrale, ihr Zertifikat und ein Einmal-Geheimnis. Schick ihn nur der Person, die sich um diese Firewall kümmert.</p>`; },
        () => { const f = fw(g.id) || {}, n = String(f.number || '');
          return `<h2>Zeigt ${esc(f.name)} dieselbe Zahl?</h2><p>Sie steht dort unter System › Zentrale. Sind beide gleich, sitzt niemand dazwischen.</p><div class="nums"><div><small>Zentrale</small><b>${esc(n.slice(0, 3))} ${esc(n.slice(3))}</b></div></div>`; },
        () => { const f = fw(g.id) || {}, r = f.report || {};
          return `<h2>${esc(f.name)} ist verbunden</h2><p>Die Zentrale darf erst einmal nur ansehen. Was als Nächstes möglich ist, steht über der Liste deiner Firewalls.</p>${f.last ? kv('Zustand', tag(stat(f))) + kv('OPNsense', val(r.opnsense)) + kv('SC Deck', val(r.plugin)) + kv('Geräte online', val(r.devices)) + kv('Zonen', val((r.zones || []).map(z => z.name).join(', '))) : '<p class="note mt">Die erste Meldung kommt in den nächsten Sekunden.</p>'}`; }];
      const foot = [() => b('next', 'Weiter', 'main') + b('cancel', 'Abbrechen'), () => b('next', 'Code erzeugen', 'main') + b('prev', 'Zurück'), () => { const f = fw(g.id) || {}; return (f.state === 'new' && f.tunnel === 'wireguard' && f.code_until > now() ? b('answer', 'Tunnel verbinden', 'main') : '') + b('cancel', 'Später fortsetzen'); }, () => b('yes', 'Ja, dieselbe Zahl', 'main') + b('no', 'Nein, abbrechen'), () => b('cancel', 'Zur Liste', 'main')][g.st]();
      return `<ol class="stp">${STEPS.map((t, i) => `<li class="${i < g.st ? 'done' : i === g.st ? 'cur' : ''}"${i === g.st ? ' aria-current="step"' : ''}>${t}</li>`).join('')}</ol><section class="card set">${V[g.st]()}<p class="err" id="err" role="alert">${esc(g.err)}</p><div class="tools foot">${foot}</div></section>`;
    }
  };
  function drawer(f) {
    const r = f.report || {}, e = S.edit, on = f.state === 'active', bad = sick(f), svc = r.services || [], pct = v => v == null ? '–' : v + ' %';
    const top = `<div class="dh"><div><h2>${esc(f.name)}</h2><p class="small">${AREA[f.area]}, ${PLACE[f.place]}</p></div>${b('close', 'Schließen', 'sm')}</div>`;
    if (e) return `${top}${inp('ename', 'Name', e.name, 'maxlength="40"')}${areas('earea', e.area)}<p class="err" role="alert">${esc(e.err)}</p><div class="df">${b('save', 'Speichern', 'main', f.id)}${b('unedit', 'Abbrechen')}</div>`;
    const say = f.state === 'new' ? 'Diese Firewall wartet noch auf ihren Code.' : f.state === 'tunnel' ? (tunLate(f) ? 'Der Tunnel kam nicht zustande. Mit einem neuen Code geht es noch einmal von vorn.' : 'Der Tunnel wird verbunden. Das kann zwei Minuten dauern.') : f.state === 'check' ? 'Die Firewall hat den Code angenommen. Vergleiche jetzt die Zahl.' : f.state === 'left' ? 'Die Verbindung wurde auf der Firewall getrennt. Mit einem neuen Code geht es weiter.' : f.silent ? `Letzte Meldung ${ago(f.last)}. Die Werte unten sind der Stand von da.` : bad.length ? 'Steht: ' + bad.map(s => esc(s.name)).join(', ') : r.incidents ? 'Es gibt offene Vorfälle. Ansehen kannst du sie auf der Firewall.' : 'Alles in Ordnung.';
    const data = on && f.last ? `<h3>Zustand</h3>${kv('Zuletzt gemeldet', ago(f.last))}${kv('Offene Vorfälle', val(r.incidents))}${kv('Geräte online', val(r.devices))}${kv('Leitung rein', rate(r.bps_in))}${kv('Leitung raus', rate(r.bps_out))}${kv('Prozessor', pct(r.cpu))}${kv('Speicher', pct(r.mem))}${kv('Laufzeit', r.uptime == null ? '–' : span(r.uptime))}${r.ha ? kv('Cluster', r.ha === 'master' ? 'Master' : 'Backup') : ''}
      <h3>Fassungen</h3>${kv('OPNsense', val(r.opnsense))}${kv('SC Deck', val(r.plugin))}
      ${svc.length ? `<h3>Dienste</h3>${svc.map(s => kv(esc(s.name), tag(s.ok ? ['ok', 'läuft'] : ['bad', 'steht']))).join('')}` : ''}
      ${(r.zones || []).length ? `<h3>Zonen</h3>${r.zones.map(z => kv(esc(z.name), esc(z.ifs.join(', ')) || '–')).join('')}` : ''}` : '';
    const link = `<h3>Verbindung</h3>${kv('Weg', (TUN[f.tunnel] || esc(f.tunnel)) + (f.via && fw(f.via) ? ' über ' + esc(fw(f.via).name) : ''))}${Object.keys(r.ways || {}).length ? kv('Lässt entfernte herein', Object.keys(WAY).filter(k => r.ways[k]).map(k => TUN[k]).join(', ')) : ''}${kv('Adresse der Zentrale', esc(ip6(f.host) + ':' + f.port))}${on ? kv('Verbunden seit', new Date(f.since * 1000).toLocaleDateString('de-DE')) : ''}`;
    const go = f.state === 'check' ? b('check', 'Zahl vergleichen', 'main wide', f.id) : on || (f.state === 'tunnel' && !tunLate(f)) ? '' : (f.state === 'new' && f.tunnel === 'wireguard' && f.code_until > now() ? b('back', 'Antwortcode eingeben', 'main wide', f.id) + b('code', 'Neuer Code', 'wide', f.id) : b('code', 'Code erzeugen', 'main wide', f.id));
    const foot = S.sure ? `<p class="small">Die Zentrale vergisst diese Firewall. Auf der Firewall selbst ändert sich nichts.</p>${b('remove', 'Ja, entfernen', 'main', f.id)}${b('unsure', 'Doch nicht')}` : b('edit', 'Umbenennen', '', f.id) + b('sure', 'Entfernen');
    return `${top}<p class="sent">${say}</p>${go}${on && f.last ? W.right(f) : ''}${X.here(f)}${data}${link}<div class="df">${foot}</div>`;
  }
  const loginBox = () => `<form class="card set" id="login"><h2>Anmelden</h2><label class="fld"><span>Passwort der App</span><input id="pw" type="password" autocomplete="current-password"></label><p class="err" role="alert">${esc(S.err)}</p><div class="tools foot"><button class="btn main">Anmelden</button></div></form>`;

  X = window.ZentraleListen({S, esc, b, tag, seg, kv, opt, now, ago, fw, AREA, stat, roll, load, draw: () => draw(), toast: t => toast(t), go: v => A.go(v)});
  W = window.ZentraleStand({S, b, tag, RIGHT, toast: t => toast(t), usable: X.usable, tried: X.tried});
  Object.assign(P, X.P, W.P);
  const TITLE = {fw: 'Firewalls', add: 'Firewall hinzufügen', lists: 'Listen', roll: 'Änderungen', what: 'Was schon geht'};

  // ---------------------------------------------------------------- drawing: only what changed, the cursor stays where it was
  function put(el, html) {
    if (el._h === html) return;
    const a = document.activeElement, id = a && el.contains(a) && a.id, sel = id && a.selectionStart != null ? [a.selectionStart, a.selectionEnd] : null, key = a && el.contains(a) && a.dataset.a ? `[data-a="${a.dataset.a}"][data-v="${a.dataset.v}"]` : '', top = el.scrollTop;
    const pw = [...el.querySelectorAll('input[type=password]')].map(x => [x.id, x.value]);      /* a password is never part of the page's text */
    el._h = html; el.innerHTML = html; el.scrollTop = top;
    pw.forEach(([i, v]) => { const x = v && $(i); if (x) x.value = v; });
    const n = id ? $(id) : key ? el.querySelector(key) : null;
    if (n) { n.focus({preventScroll: true}); if (sel) try { n.setSelectionRange(...sel); } catch (_e) { /* a field without a cursor */ } }
  }
  function draw(top) {
    const L = (S.d && S.d.fw) || [], act = L.filter(f => f.state === 'active'), warn = L.filter(f => ['bad', 'warn'].includes(stat(f)[0])).length, page = S.add ? 'add' : S.page, wait = S.r ? X.open() : 0;
    $('title').textContent = S.login ? 'Zentrale' : TITLE[page];
    $('sub').textContent = S.login || page === 'add' || !S.d ? '' : page === 'what' ? '' : page !== 'fw' ? X.sub(page) : !L.length ? '' : !act.length ? 'Noch keine ist verbunden' : `${act.length} verbunden, ${warn ? (warn === 1 ? '1 braucht dich' : warn + ' brauchen dich') : 'alles in Ordnung'}`;
    put($('nav'), S.login ? '' : `${['fw', 'lists', 'roll', 'what'].map(k => `<button class="t" data-a="go" data-v="${k}" ${page === k ? 'aria-current="page"' : ''}>${TITLE[k]}${k === 'fw' && warn ? `<b>${warn}</b>` : k === 'roll' && wait ? `<b>${wait}</b>` : ''}</button>`).join('')}<button class="t new" data-a="new" ${page === 'add' ? 'aria-current="page"' : ''}>Hinzufügen</button><a class="t" href="/">S.A.R.A.H.</a>`);
    put($('main'), S.login ? loginBox() : !S.d ? `<p class="none">${esc(S.err || 'Wird geladen …')}</p>` : (S.err ? `<p class="note bad" role="alert">${esc(S.err)} Der Stand unten ist von vorhin.</p>` : '') + P[page]());
    const pl = !S.login && S.plan && page === 'roll' ? X.planBox(S.plan) : '', f = pl || (!S.login && S.open && fw(S.open)), dr = $('drawer'), was = !dr.hidden;
    dr.hidden = $('shade').hidden = !f; document.body.classList.toggle('lock', !!f);
    if (f) { put(dr, pl || drawer(f)); if (!was) { dr.scrollTop = 0; dr.focus(); } } else { S.open = S.plan = ''; dr._h = null; dr.innerHTML = ''; if (was && S.back) { const x = document.querySelector(`:is([data-a="open"],[data-a="rfw"])[data-v="${S.back}"]`); if (x) x.focus(); } }
    document.querySelectorAll('#looks button').forEach(x => x.setAttribute('aria-pressed', x.dataset.l === document.body.dataset.look));
    if (top === true) scrollTo(0, 0);
  }
  let tt = 0; const toast = t => { $('toast').textContent = t; $('toast').className = 'on'; clearTimeout(tt); tt = setTimeout(() => { $('toast').className = ''; }, 3500); };

  // ---------------------------------------------------------------- adding: the page follows what the firewall does
  function follow() {
    const g = S.add; if (!g || !g.id) return;
    const f = fw(g.id); if (!f) { S.add = null; return; }
    if (g.st === 2 && f.state === 'check') g.st = 3;
    if (g.st < 4 && f.state === 'active') g.st = 4;
    if (g.st === 3 && f.state !== 'check') { S.add = null; S.open = g.id; }
  }
  async function getCode(id) {
    S.edit = null; const keep = S.add; if (!keep) S.add = {st: 2, id, err: '', code: '', until: 0};
    const j = await send('code', {id});
    if (!j) { if (!keep) { toast(S.add.err); S.add = null; } return; }
    Object.assign(S.add, {st: 2, id, code: j.code, until: j.until, err: '', back: ''}); S.open = ''; load();
  }
  const A = {
    go: v => { S.page = v; S.add = null; S.open = S.plan = ''; draw(true); },
    new: () => { S.open = ''; S.add = {st: 0, name: '', area: 'own', place: 'near', tun: 'wireguard', via: '', back: '', host: location.hostname, port: String((S.d && S.d.port) || 6515), err: '', id: '', code: '', until: 0}; draw(true); const i = $('g-name'); if (i) i.focus(); },
    cancel: () => { S.add = null; S.open = ''; draw(true); }, prev: () => { S.add.st--; S.add.err = ''; },
    addarea: v => { S.add.area = v; }, addplace: v => { S.add.place = v; }, addtun: v => { S.add.tun = v; S.add.err = ''; }, addvia: v => { S.add.via = v; }, area: v => { S.area = v; },
    async next() {
      const g = S.add; g.err = '';
      if (g.st === 0) { g.name = g.name.trim(); if (!g.name) g.err = 'Gib der Firewall einen Namen.'; else if (S.d.fw.some(f => f.name.toLowerCase() === g.name.toLowerCase())) g.err = 'Diesen Namen gibt es schon.'; else { g.st = 1; return draw(true); } draw(); return $('g-name').focus(); }
      const t = g.place === 'near' ? 'none' : g.tun, h = ['none', 'existing'].includes(t) ? null : via(g);
      const j = await send('add', {name: g.name, area: g.area, place: g.place, tunnel: t, host: g.host.trim(), port: g.port.trim(), via: h ? h.id : ''});
      if (j) await getCode(j.id);
    },
    code: v => getCode(v), back: v => { S.open = ''; S.add = {st: 2, id: v, err: '', code: '', until: fw(v).code_until, back: ''}; draw(true); const i = $('g-back'); if (i) i.focus(); },
    async answer() { const g = S.add; g.err = ''; if (!(g.back || '').trim()) { g.err = 'Füge den Antwortcode der Firewall ein.'; draw(); return $('g-back').focus(); } if (await send('answer', {id: g.id, answer: g.back})) g.back = ''; }, check: v => { S.open = ''; S.add = {st: 3, id: v, err: ''}; load(); },
    async yes() { if (await send('confirm', {id: S.add.id, same: true})) load(); },
    async no() { const id = S.add.id; if (await send('confirm', {id, same: false})) { S.add = null; S.open = ''; toast('Abgebrochen. Dieser Schlüssel gilt nicht.'); } },
    async copy() { try { await navigator.clipboard.writeText(S.add.code); toast('Kopiert'); } catch (_e) { const r = document.createRange(); r.selectNodeContents($('code')); const s = getSelection(); s.removeAllRanges(); s.addRange(r); let ok = false; try { ok = document.execCommand('copy'); } catch (_f) { /* then by hand */ } toast(ok ? 'Kopiert' : 'Markiert, jetzt kopieren'); } },
    open: v => { S.open = S.back = v; S.edit = null; S.sure = false; }, close: () => { S.open = S.plan = ''; S.edit = null; S.sure = false; },
    edit: v => { const f = fw(v); S.edit = {name: f.name, area: f.area, err: ''}; }, unedit: () => { S.edit = null; }, earea: v => { S.edit.area = v; },
    async save(v) { S.edit.err = ''; if (await send('rename', {id: v, name: S.edit.name, area: S.edit.area})) S.edit = null; },
    sure: () => { S.sure = true; }, unsure: () => { S.sure = false; },
    async remove(v) { if (await send('remove', {id: v})) { S.open = ''; S.sure = false; toast('Entfernt'); } }
  };
  Object.assign(A, X.A, W.A, {rfw: v => { S.plan = S.back = v; }});
  document.addEventListener('click', async e => {
    const l = e.target.closest('[data-l]'), x = e.target.closest('[data-a]');
    if (l) return look(l.dataset.l);
    if (e.target.id === 'shade') { A.close(); return draw(); }
    if (x && !S.busy) { await A[x.dataset.a](x.dataset.v); draw(); }
  });
  document.addEventListener('input', e => { const k = e.target.dataset.g; if (!k) return; if (k === 'ename') S.edit.name = e.target.value; else if (S.add) { S.add[k] = e.target.value; if (S.add.err) { S.add.err = ''; $('err').textContent = ''; } } });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && (S.open || S.plan)) { A.close(); draw(); }
    if (e.key === 'Enter' && e.target.dataset && e.target.dataset.g) { e.preventDefault(); const m = document.querySelector((S.edit ? '#drawer' : '#main') + ' .btn.main'); if (m) m.click(); }
    if (e.key === 'Enter' && e.target.type === 'password' && e.target.id !== 'pw') { const m = e.target.closest('section').querySelector('.btn.main'); if (m) m.click(); }
    if (e.key === 'Tab' && (S.open || S.plan)) { const F = [...$('drawer').querySelectorAll('button, input')], i = F.indexOf(document.activeElement); if (F.length && (e.shiftKey ? i <= 0 : i === F.length - 1)) { e.preventDefault(); F[e.shiftKey ? F.length - 1 : 0].focus(); } }
  });
  document.addEventListener('submit', async e => {
    e.preventDefault(); if (e.target.id !== 'login') return;
    try { S.err = ''; await api('/api/login', {password: $('pw').value}); S.login = false; } catch (x) { S.err = x.message; draw(); return; }
    load();
  });
  document.addEventListener('visibilitychange', () => { if (!document.hidden) load(); });

  // ---------------------------------------------------------------- looks
  function band() {      /* the dots in the head of "Signal", drawn once */
    const c = $('band'), W = c.clientWidth, H = c.clientHeight, d = Math.min(2, devicePixelRatio || 1); if (!W) return;
    c.width = W * d; c.height = H * d; const g = c.getContext('2d'), s = 11; g.scale(d, d); g.fillStyle = '#ffe600'; g.fillRect(0, 0, W, H); g.fillStyle = '#0a0a0a'; g.beginPath();
    for (let y = 0, i = 0; y < H + s; y += s, i++) for (let x = (i & 1) * s / 2; x < W + s; x += s) { const v = Math.sin(x * .009 - .5) + Math.sin(y * .03 + x * .004 + .4) + (x / W - .72) * 2.2, r = Math.min(s * .6, v * s * .26); if (r > .7) { g.moveTo(x + r, y); g.arc(x, y, r, 0, 6.3); } }
    g.fill();
  }
  function look(l) {
    if (!LOOKS.includes(l)) l = LOOKS[0];
    document.body.dataset.look = l; document.body.classList.toggle('deck', l !== 'signal'); try { localStorage.setItem('zentrale.look', l); } catch (_e) { /* private mode */ }
    band(); draw();
  }
  addEventListener('resize', band);
  let l0 = ''; try { l0 = localStorage.getItem('zentrale.look'); } catch (_e) { /* private mode */ }
  look(l0); load();
})();
