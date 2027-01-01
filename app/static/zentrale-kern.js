/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The menu of the SC Manager and its first page, the "Kern" (Vale 26.12.2026): six entries, on a phone five at the bottom and the system behind the
   wheel. What belongs together is one entry; its pages are entries of the menu below it (PC) or behind the button with the page's name (phone),
   never tabs above the page. The views of S.A.R.A.H. (core, incidents, logs, protection, settings) come from app.js, window.Sarah.
   zentrale.js hands its helpers over. tests/e2e_kern.py */
window.ZentraleKern = Z => {
  'use strict';
  const {S, esc, b, tag, stat, ago} = Z, $ = i => document.getElementById(i);
  const {B} = Z, TITLE = {areas: 'Alle Bereiche', core: 'Kern', fw: 'Firewalls', protect: 'Schutz', incidents: 'Vorfälle', probe: 'Untersuchungen', better: 'Verbesserungen', actions: 'Eingriffe', threat: 'Archiv: Bedrohungen', app: 'Archiv: Anwendungen', traffic: 'Archiv: Verbindungen', system: 'Archiv: System',
    main: 'Main-Profil', rules: 'Regeln', objs: 'Objekte', lists: 'Listen', ways: 'Zwischen Standorten', saves: 'Sicherungen', ai: 'KI', sarah: 'S.A.R.A.H.', roll: 'Änderungen', note: 'Benachrichtigungen', link: 'Verbindung', cert: 'Zertifikat', look: 'App und Aussehen', what: 'Was schon geht', users: 'Benutzer', mine: 'Mein Zugang', log: 'Protokoll', add: 'Firewall hinzufügen'};
  const G = [['core', 'Kern', ['core'], '<circle cx="12" cy="12" r="3"/><circle cx="12" cy="12" r="9"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3"/>'],
    ['fws', 'Firewalls', ['fw'], '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01M12 7.5h5M12 16.5h5"/>'],
    ['inc', 'Vorfälle', ['incidents', 'probe', 'better', 'actions'], '<path d="M12 3l9 16H3z"/><path d="M12 10v4M12 17v.5"/>'],
    ['mon', 'Monitor', ['threat', 'app', 'traffic', 'system'], '<path d="M3 20h18M6 16V9M10 16V5M14 16v-6M18 16V8"/>'],
    ['man', 'Verwalten', ['rules', 'objs', 'main', 'lists', 'roll', 'ways', 'saves', 'areas'], '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>'],
    ['sys', 'System', ['note', 'link', 'sarah', 'ai', 'cert', 'users', 'mine', 'log', 'look', 'what'], '<path d="M12 8.6a3.4 3.4 0 1 0 0 6.8 3.4 3.4 0 0 0 0-6.8z"/><path d="M19.2 14.6l1.8 1.4-2 3.4-2.1-.8a7.6 7.6 0 0 1-2.4 1.4L14.1 22h-4.2l-.4-2a7.6 7.6 0 0 1-2.4-1.4l-2.1.8-2-3.4 1.8-1.4a7.5 7.5 0 0 1 0-2.8L3 10.4 5 7l2.1.8a7.6 7.6 0 0 1 2.4-1.4l.4-2h4.2l.4 2a7.6 7.6 0 0 1 2.4 1.4L19 7l2 3.4-1.8 1.4a7.5 7.5 0 0 1 0 2.8z"/>']];
  /* addresses of the old app: messages and the installed app still use them */
  const OLD = {insight: 'probe', more: 'link', tasks: 'core', zentrale: 'fw'}, last = {};
  const group = p => p === 'add' || p === 'protect' ? G[1] : G.find(g => g[2].includes(p)) || (String(p).startsWith('a_') ? G[4] : G[0]), svg = p => `<svg viewBox="0 0 24 24" aria-hidden="true">${p}</svg>`;
  const from = h => { const p = String(h || '').replace(/^#/, '').split('/')[0]; return TITLE[p] && p !== 'add' ? p : OLD[p] || 'core'; };
  /* only what this user may see (zentrale-nutzer.js); an entry without a page is not there */
  B.PAGES.forEach(p => { TITLE['a_' + p.id] = p.name; });
  /* the monitor: each log of the firewalls by itself and all together, as in the plugin; then what the SC Manager keeps itself, the archive */
  const MON = G.find(g => g[0] === 'mon'), LIVE = B.PAGES.filter(p => p.mon), KEPT = MON[2]; MON[2] = LIVE.map(p => 'a_' + p.id).concat(KEPT);
  /* the areas of the firewalls: the menu shows the pages beside the open one, all of them stand on "Alle Bereiche" */
  const has = g => g[2].concat(g[0] === 'man' ? B.near(S.page).map(p => 'a_' + p.id) : []).filter(p => Z.may(p) && (g !== MON || KEPT.includes(p) || list().some(f => f.state === 'active'))), menu = () => G.map(g => [g, has(g)]).filter(([, P]) => P.length), first = () => Z.may('core') ? 'core' : 'fw';
  let open = false, sy = null;

  const list = () => (S.d && S.d.fw) || [], trouble = () => list().map(f => [stat(f), f]).filter(([s]) => s[0] === 'bad' || s[0] === 'warn');
  function counts() {
    const w = sy ? sy.waiting() : 0;
    return {core: w, fw: trouble().length, incidents: sy ? sy.open() : 0, roll: S.r ? Z.X().open() : 0, main: S.r ? Z.M().open() : 0, ways: S.r ? Z.G().open() : 0, rules: S.r ? Z.E().open() : 0, areas: S.r ? B.open() : 0, mine: Z.N.open()};
  }
  const badge = n => n ? `<b>${n}</b>` : '';
  const under = p => KEPT.includes(p) ? 'Im SC Manager gesammelt' : (LIVE.find(x => 'a_' + x.id === p) || {}).mon || '';
  const sect = (P, i) => under(P[i]) ? under(P[i]) !== under(P[i - 1]) ? `<span class="sec">${under(P[i])}</span>` : '' : P[i].startsWith('a_') && !(P[i - 1] || '').startsWith('a_') ? `<span class="sec">${B.AREA[B.PAGES.find(x => 'a_' + x.id === P[i]).area]}</span>` : '';      /* the pages of one area: its name above them */
  function nav(page) {
    const g = group(page), c = counts();
    return menu().map(([[id, name, , ic], P]) => {
      const cur = g[0] === id, sum = P.reduce((a, p) => a + (c[p] || 0), 0);
      return `<button class="t g-${id}" data-a="grp" data-v="${id}" ${cur ? `aria-current="${P.length > 1 ? 'true' : 'page'}"` : ''}>${svg(ic)}<span>${name}</span>${badge(sum)}</button>${cur && P.length > 1 ? `<div class="subs">${P.map((p, i) => `${sect(P, i)}<button class="s" data-a="go" data-v="${p}" ${p === page ? 'aria-current="page"' : ''}>${TITLE[p]}${badge(c[p])}</button>`).join('')}</div>` : ''}`;
    }).join('');
  }
  /* phone: the pages of the open entry */
  function here(page) {
    const g = group(page), P = has(g); if (P.length < 2) { open = false; return ''; }
    return `<button id="hereb" data-a="pages" data-v="" aria-expanded="${open}">Mehr unter ${g[1]}${svg('<path d="M6 9l6 6 6-6"/>')}</button>${open ? `<div class="pgs" role="group" aria-label="${g[1]}">${P.map((p, i) => `${sect(P, i)}<button data-a="go" data-v="${p}" ${p === page ? 'aria-current="page"' : ''}>${TITLE[p]}${badge(counts()[p])}</button>`).join('')}</div>` : ''}`;
  }

  // ---------------------------------------------------------------- the first page
  /* what the sphere shows of the firewalls: nothing, or [how bad, words] */
  function worst() {
    const T = trouble(), DC = {bad: '#ff5f55', warn: '#ffbd4a', off: '#9db4c4', ask: '#fff'}, OKC = {signal: '#ffe600', wasserlinie: '#a8f0d8'}[document.body.dataset.look] || '#7ff0e0';
    if (document.body.dataset.look === 'signal') DC.warn = '#ff7a1a';
    if (window.SarahCore) window.SarahCore.font = getComputedStyle(document.body).fontFamily;
    if (window.SarahCore) window.SarahCore.marks = list().filter(f => f.state !== 'left').slice(0, 6).map(f => { const k = stat(f)[0]; return {n: f.name, c: DC[k] || OKC, hot: k === 'bad' || k === 'warn'}; });
    if (!T.length) return null;
    return [T.some(([s]) => s[0] === 'bad') ? 'bad' : 'warn', T.length === 1 ? '1 braucht dich' : T.length + ' brauchen dich'];
  }
  function fleet() {
    const L = list().filter(f => f.state !== 'left'), O = {bad: 0, warn: 1, ask: 2, ok: 3, off: 4}, wait = S.r ? Z.X().open() : 0, here = S.r ? Z.M().open() : 0, mine = S.r ? Z.E().open() : 0;
    const todo = (mine ? `<div class="le"><span>${mine === 1 ? '1 Änderung an Regeln und Objekten wartet' : mine + ' Änderungen an Regeln und Objekten warten'}</span>${b('go', 'Ansehen', 'sm', 'rules')}</div>` : '') + (wait ? `<div class="le"><span>${wait === 1 ? '1 Änderung ist' : wait + ' Änderungen sind'} an den Listen noch nicht verteilt</span>${b('go', 'Ansehen', 'sm', 'roll')}</div>` : '') + (here ? `<div class="le"><span>${here === 1 ? '1 Änderung' : here + ' Änderungen'} direkt auf einer Firewall</span>${b('go', 'Ansehen', 'sm', 'main')}</div>` : '');
    if (!S.d) return '';
    if (!L.length && !Z.N.any(3)) return '';
    if (!L.length) return `<div class="card"><h3>Firewalls</h3><p>Verbinde deine Firewalls, dann siehst du sie hier alle zusammen.</p><div class="tools">${b('new', 'Firewall hinzufügen', 'main')}</div></div>`;
    return `<div class="card"><h3>Firewalls</h3><div class="fl">${L.map(f => [stat(f), f]).sort((x, y) => O[x[0][0]] - O[y[0][0]]).slice(0, 8).map(([s, f]) => `<button class="tr" data-a="open" data-v="${f.id}"><span class="nm">${esc(f.name)}</span><span>${tag(s)}</span></button>`).join('')}</div>${L.length > 8 ? `<div class="tools">${b('go', `Alle ${L.length} ansehen`, 'sm', 'fw')}</div>` : ''}${todo}</div>`;
  }
  /* the firewall S.A.R.A.H. looks at (set where the app was installed): its protection has no place of its own in the menu */
  function direct() {
    const d = sy && Z.may('protect') && sy.state(); if (!d || d.none || d.fw) return '';
    return `<section class="card dc"><div class="lh"><h2>S.A.R.A.H. schaut auf</h2><span>${d.stale ? 'nicht erreichbar' : 'verbunden'}</span></div><p>${esc(d.host)}</p><div class="tools">${b('go', 'Schutz ansehen', '', 'protect')}${b('go', 'Zertifikat', '', 'link')}</div></section>`;
  }
  const looks = () => `<div class="card"><h3>Aussehen</h3><div class="seg">${[['passage', 'Passage'], ['wasserlinie', 'Wasserlinie'], ['signal', 'Signal']].map(([k, t]) => `<button data-l="${k}" class="${document.body.dataset.look === k ? 'on' : ''}">${t}</button>`).join('')}</div></div>`;
  function sub(page) {
    const L = list(), A = L.filter(f => f.state === 'active').length, w = trouble().length, d = sy && sy.state();
    if (page === 'core') return !L.length ? '' : w ? `${w} von ${L.length} ${L.length === 1 ? 'Firewall braucht' : 'Firewalls ' + (w === 1 ? 'braucht' : 'brauchen')} dich` : A === L.length ? (A === 1 ? 'Deine Firewall ist in Ordnung' : `Alle ${A} Firewalls sind in Ordnung`) : `${A} von ${L.length} Firewalls verbunden`;
    if (KEPT.includes(page) && d && !d.none) return sy.sources() > 1 ? 'Hier gesammelt und aufbewahrt' : 'Hier gesammelt, nur von ' + d.host + (d.stale ? ', der Stand ist von vorhin' : '');
    return ['note', 'look'].includes(page) || !d || d.none ? '' : 'Gemeldet von ' + d.host + (d.stale ? ', der Stand ist von vorhin' : '');
  }

  /* which firewall the pages of S.A.R.A.H. show, when there is more than one to choose from */
  const SEES = ['core', 'protect', 'incidents', 'probe', 'better', 'actions', 'link'];
  function which(page) {
    const el = $('which'), d = sy && sy.state(), L = d && d.fws || []; el.hidden = L.length < 2 || !SEES.includes(page); if (el.hidden) return;
    const h = L.map(f => `<option value="${esc(f.id)}">${esc(f.name)}</option>`).join(''); if (el._h !== h) { el._h = h; el.innerHTML = h; }
    if (document.activeElement !== el) el.value = d.fw;
  }
  $('which').addEventListener('change', e => { sy.choose(e.target.value); e.target.blur(); });

  if (window.Sarah) sy = window.Sarah({get el() { return $('main'); }, login: () => Z.login(), toast: (t, bad) => Z.toast(t, bad), changed: () => Z.changed(), worst, fleet, looks});
  return {TITLE, nav, here, which, sub, group, from, first, looks, direct, sy, last,
    A: {grp: v => { const g = G.find(x => x[0] === v), P = has(g); if (group(S.add ? 'add' : S.page) === g && P.length > 1 && matchMedia('(max-width:899px)').matches) { open = !open; return; } Z.go(P.includes(last[v]) ? last[v] : P[0]); }, pages: () => { open = !open; }},
    shut: () => { const o = open; open = false; return o; }, opened: () => open};
};
