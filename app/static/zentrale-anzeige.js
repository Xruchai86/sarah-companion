/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The central: what is going on on the firewalls right now, logs too (app/areas.py look and seen, central_areas.py show on the firewall). Nothing of it
   is kept: every look asks the firewalls again, one of them or several at once. Columns and what can be asked for come from the firewall.
     window.ZentraleSeiten.push({id, area, name, say, show: 'log', time: 'timestamp' (its column with the time: several firewalls then in one row of time), main: [columns in the table, the others open with the row]})
   Everything a firewall says is untrusted text and only enters the page through esc(). tests/e2e_bereiche.py */
window.ZentraleAnzeige = (Z, H) => {
  'use strict';
  const {S, esc, b, fw} = Z, V = {page: '', fw: [], q: {}, n: 0, meta: null, got: {}, open: '', err: '', ran: false, ask: null, log: false, own: [[], []]};
  const F = () => V.fw.filter(i => H.able(cur()).some(f => f.id === i)), cur = () => H.cur(), name = i => esc((fw(i) || {}).name || '');
  const post = async (what, o) => { try { return await Z.api('/api/areas/' + what, o); } catch (e) { return {bad: e instanceof TypeError ? 'Die App antwortet gerade nicht.' : e.message}; } };
  const L = window.ZentraleFilter(Z, H, V, {F, look: () => look()});      /* the logs: filters instead of a form */
  const nap = ms => new Promise(r => setTimeout(r, ms));

  // ---------------------------------------------------------------- asking
  /* one firewall, one page of it. A newer question makes this one void */
  async function fetch1(i, page, n) {
    const g = V.got[i] = Object.assign(page > 1 ? V.got[i] : {rows: []}, {wait: true, err: ''}), p = cur();
    let a = null;
    for (let k = 0; k < 20 && n === V.n; k++) { a = await post('look', {fw: i, thing: p.show, q: V.q, page}); if (!a.bad || !/antwortet gerade noch/.test(a.bad)) break; await nap(700); }
    for (let k = 0; a && a.id && !a.rows && n === V.n && k < 180; k++) { await nap(k < 10 ? 300 : 700); const r = await post('seen', {fw: i, id: a.id}); if (!r.wait) a = r; }
    if (n !== V.n || cur() !== p) return;      /* another page meanwhile */
    g.wait = false;
    if (!a || !a.rows) g.err = (a && a.bad) || 'Die Firewall hat nicht geantwortet.';
    else {
      const again = L.on(p) && L.learn(p.show, a.meta, i, a.facts); g.rows = page > 1 ? g.rows.concat(a.rows) : a.rows; g.more = a.more; g.page = page; g.need = a.need; g.t = a.t; V.meta = a.meta; if (page === 1) g.facts = a.facts; if (again) return look(); if (!L.on(p) && page === 1 && !Object.keys(V.q).length) V.q = Object.assign({}, a.q);
    }
    Z.draw();
  }
  function look() { V.n++; V.open = ''; V.err = ''; V.ran = true; if (L.on(cur())) V.q = L.q(); const n = V.n; V.got = {}; F().forEach(i => fetch1(i, 1, n)); Z.draw(); }
  function load() {
    const p = cur(); if (!p) return;
    if (V.page !== p.id) { Object.assign(V, {page: p.id, q: {}, meta: null, got: {}, open: '', err: '', ran: false, ask: null}); V.n++; }
    const A = H.able(p).map(f => f.id), log = L.on(p); if (V.log !== log) { V.own[V.log ? 1 : 0] = V.fw; V.log = log; V.fw = V.own[log ? 1 : 0]; }
    V.fw = F().length ? F() : log ? A : A.includes(H.first()) ? [H.first()] : A.slice(0, 1);
    if (V.fw.length && !V.ran) look();
  }

  // ---------------------------------------------------------------- what it looks like
  const two = x => String(x).padStart(2, '0'), day = t => { const d = new Date(t * 1000); return isNaN(d) ? '' : `${two(d.getDate())}.${two(d.getMonth() + 1)}. ${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`; };
  const size = n => { const U = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (n >= 1000 && i < 4) { n /= 1000; i++; } return (i ? n.toFixed(1).replace('.', ',') : n) + ' ' + U[i]; };
  const span = s => s < 60 ? s + ' s' : s < 3600 ? Math.floor(s / 60) + ' min' : s < 86400 ? Math.floor(s / 3600) + ' h ' + Math.floor(s % 3600 / 60) + ' min' : Math.floor(s / 86400) + ' Tage';
  const when = v => { const t = /^\d+(\.\d+)?$/.test(v) ? Number(v) : Date.parse(v) / 1000; return isNaN(t) ? 0 : t; };
  function word(t, v) {
    if (v === '') return '';
    if (t === 'bool') return ['1', 'true', 'yes'].includes(v.toLowerCase()) ? 'Ja' : 'Nein';
    if (t === 'epoch') return when(v) ? day(when(v)) : v;
    return /^\d+$/.test(v) && t === 'bytes' ? size(Number(v)) : /^\d+$/.test(v) && t === 'secs' ? span(Number(v)) : v;
  }
  /* a course of numbers as a small line, a gap stays a gap */
  function spark(v) {
    const N = v.split(';').map(x => x === '' ? null : Number(x)), R = N.filter(x => x !== null && isFinite(x)); if (R.length < 2) return '–';
    const lo = Math.min(0, ...R), hi = Math.max(...R), y = x => (23 - (x - lo) / ((hi - lo) || 1) * 22).toFixed(1); let d = '', on = false;
    N.forEach((x, i) => { if (x === null || !isFinite(x)) { on = false; return; } d += `${on ? 'L' : 'M'}${(i / (N.length - 1) * 140).toFixed(1)} ${y(x)}`; on = true; });
    return `<svg class="spk" viewBox="0 0 140 24" width="140" height="24" role="img" aria-label="Verlauf"><path d="${d}" fill="none" stroke="currentColor" stroke-width="1.5"/></svg>`;
  }
  const cell = (p, c, v) => c[0] === p.time && c[2] !== 'epoch' && when(v) ? day(when(v)) : word(c[2], v);
  function field([k, label, type, , can, must], own) {
    const v = (own === true ? V.ask.v : V.q)[k] || '', at = own === true ? `id="b-${esc(k)}" data-ab="${esc(k)}"` : `id="a-${esc(k)}" data-an="${esc(k)}"`, more = must ? ' <small>nötig</small>' : '';
    return `<label class="fld"><span>${esc(label)}${more}</span>${type === 'dropdown' ? `<select ${at}>${can.map(([x, w]) => `<option value="${esc(x)}"${x === v ? ' selected' : ''}>${esc(w || x)}</option>`).join('')}</select>` : `<input ${at} value="${esc(v)}"${type === 'number' ? ' inputmode="numeric"' : ''} maxlength="200" autocomplete="off" autocapitalize="off" spellcheck="false">`}</label>`;
  }
  /* a button that needs to know something first: its own small form, where it stands */
  const asked = (i, id) => { const k = V.ask; if (!k || k.fw !== i || k.id !== id) return ''; const a = V.meta.acts.find(x => x[0] === k.act); return a ? `<form class="anf mt" aria-label="${esc(a[1])}">${a[5].map(q => field(q, true)).join('')}<div class="tools">${b('asend', esc(a[1]), 'main')}${b('aquit', 'Abbrechen', '')}</div></form>` : ''; };
  const act = (a, i, id) => b('aact', esc(a[1]), 'sm', JSON.stringify([i, a[0], id]));
  function detail(p, i, r, C) {
    const A = V.meta.acts.filter(a => r[2].includes(a[0]));
    return `<div class="and">${C.filter(c => r[1][c[0]]).map(c => `<div class="kv"><span>${esc(c[1])}</span><b>${c[2] === 'spark' ? spark(r[1][c[0]]) : esc(cell(p, c, r[1][c[0]]))}${L.on(p) ? L.both(c[0], r[1]) : ''}</b></div>`).join('')}${A.length && !H.live(i) ? `<div class="tools">${A.map(a => act(a, i, r[0])).join('')}</div>${A.filter(a => a[2]).map(a => `<p class="small">${esc(a[1])}: ${esc(a[2])}</p>`).join('')}${asked(i, r[0])}` : ''}</div>`;
  }
  function table(p) {
    const I = F(), M = V.meta, many = I.length > 1, C = M.form, T = (p.main ? C.filter(c => p.main.includes(c[0])) : C).filter(c => I.some(i => (V.got[i] || {rows: []}).rows.some(r => r[1][c[0]]))).slice(0, p.main ? 12 : 7);
    let R = I.flatMap(i => ((V.got[i] || {}).rows || []).map((r, k) => [i, r, k]));
    if (many && p.time) R = R.map((x, k) => [x, when(x[1][1][p.time] || ''), k]).sort((x, y) => y[1] - x[1] || x[2] - y[2]).map(x => x[0]);
    /* the logs: a class per column for the phone, a dot for what was not simply let through, and no date while everything is from today */
    const log = L.on(p), today = day(Date.now() / 1000).slice(0, 7), short = log && R.every(x => cell(p, [p.time, '', 'epoch'], x[1][1][p.time] || '').startsWith(today));
    const text = (c, r) => { const t = cell(p, c, r[c[0]] || ''); return short && c[0] === p.time ? t.slice(7) : t; }, TONE = {gesperrt: ' bad', gescheitert: ' warn', gemeldet: ' warn'};
    const cls = (c, r) => { const k = (['bytes', 'secs'].includes(c[2]) ? 'num' : '') + (log ? ` c-${c[0]}${r[c[0]] ? '' : ' none'}${c[0] === 'act' ? TONE[r.act] || '' : ''}` : ''); return k ? ` class="${esc(k.trim())}"` : ''; };
    if (!R.length) return I.some(i => (V.got[i] || {}).wait) ? '' : I.every(i => (V.got[i] || {}).err || (V.got[i] || {}).need) ? '' : '<p class="small">Nichts gefunden.</p>';
    return `<div class="ant" tabindex="0" role="region" aria-label="${esc(p.name)}"><table><thead><tr>${many ? '<th>Firewall</th>' : ''}${T.map(c => `<th${['bytes', 'secs'].includes(c[2]) ? ' class="num"' : ''}>${esc(c[1])}</th>`).join('')}<th><span class="vh">Einzelheiten</span></th></tr></thead><tbody>${R.map(([i, r, k]) => { const v = `${i} ${k}`, o = V.open === v;
      return `<tr>${many ? `<td data-l="Firewall"${log ? ' class="c-fw"' : ''}>${name(i)}</td>` : ''}${T.map(c => `<td data-l="${esc(c[1])}"${cls(c, r[1])}>${c[2] === 'spark' ? spark(r[1][c[0]] || '') : ''}<span${c[2] === 'epoch' || /^\S{1,24}$/.test(text(c, r[1])) ? ' class="nw"' : ''}>${c[2] === 'spark' ? '' : (x => log ? L.cell(c[0], r[1], x) : x)(esc(text(c, r[1]))) || '–'}</span></td>`).join('')}<td><button class="btn sm" data-a="aopen" data-v="${v}" aria-expanded="${o}" aria-label="Einzelheiten">${o ? 'Zu' : 'Mehr'}</button></td></tr>${o ? `<tr class="ano"><td colspan="${T.length + (many ? 2 : 1)}">${detail(p, i, r, C)}</td></tr>` : ''}`; }).join('')}</tbody></table></div>`;
  }
  function body(p) {
    const A = H.able(p), I = F(), M = V.meta, all1 = H.list(), log = L.on(p);
    if (!A.length || V.page !== p.id) return null;
    const wait = I.filter(i => (V.got[i] || {}).wait), all = M ? M.acts.filter(a => a[4]) : [], more = I.filter(i => (V.got[i] || {}).more), need = I.some(i => (V.got[i] || {}).need);
    return `${all1.length > 1 ? H.chips('afw', all1, i => V.fw.includes(i), () => '', p) : ''}${log && A.length > 1 ? `<div class="tools">${I.length < A.length ? b('aall', 'Alle Firewalls', 'sm') : `<span class="small">Alle ${A.length} Firewalls zusammen. Tippe auf eine, um sie wegzulassen.</span>`}</div>` : ''}
      <section class="card mt">${log ? L.line() : M && M.ask.length ? `<form class="anf">${M.ask.map(q => field(q)).join('')}<div class="tools">${b('alook', p.go || 'Suchen', 'main')}</div></form>` : `<div class="tools">${b('alook', 'Neu laden', 'sm')}</div>`}
      ${I.filter(i => (V.got[i] || {}).err).map(i => `<p class="err" role="alert">${name(i)}: ${esc(V.got[i].err)}</p>`).join('')}${V.err ? `<p class="err" role="alert">${esc(V.err)}</p>` : ''}
      ${wait.length ? `<p class="small" role="status">${wait.map(name).join(', ')} ${wait.length > 1 ? 'antworten' : 'antwortet'} gerade.</p>` : ''}${need && !wait.length ? '<p class="small">Fülle zuerst aus, was nötig ist.</p>' : ''}
      ${M && log ? L.notes(name) + L.sums() : ''}${M ? table(p) : ''}${more.length ? `<div class="tools">${b('amore', 'Weitere zeigen', 'sm')}</div>` : ''}</section>
      ${all.length ? `<section class="card mt"><h3>Für alles auf einmal</h3>${I.filter(i => !H.live(i)).map(i => `<div class="le"><span>${name(i)}<small>${all.filter(a => a[2]).map(a => esc(a[1]) + ': ' + esc(a[2])).join('<br>')}</small></span><div class="tools">${all.map(a => act(a, i, '')).join('')}</div></div>${asked(i, '')}`).join('')}</section>` : ''}
      <p class="small mt">Das zeigt die Firewall in diesem Moment. Der SC Manager speichert davon nichts.</p>`;
  }

  // ---------------------------------------------------------------- what the buttons do
  const A = Object.assign({}, L.A, {
    alook: () => { (V.meta && !L.on(cur()) ? V.meta.ask : []).forEach(q => { const x = document.getElementById('a-' + q[0]); if (x) V.q[q[0]] = x.value.trim(); }); look(); },
    amore: () => { const n = V.n; F().filter(i => V.got[i].more).forEach(i => fetch1(i, V.got[i].page + 1, n)); },
    afw: v => { const on = V.fw.includes(v); if (on && V.fw.length < 2) return; V.fw = on ? V.fw.filter(i => i !== v) : V.fw.concat(v); if (on) { delete V.got[v]; } else fetch1(v, 1, V.n); },
    aall: () => { const was = F(); V.fw = H.able(cur()).map(f => f.id); V.fw.filter(i => !was.includes(i)).forEach(i => fetch1(i, 1, V.n)); },
    aopen: v => { V.open = V.open === v ? '' : v; },
    async aact(v) {
      const [i, a, id] = JSON.parse(v), q = (V.meta.acts.find(x => x[0] === a) || [])[5] || []; V.err = '';
      if (q.length) { V.ask = {fw: i, act: a, id, v: Object.fromEntries(q.map(x => [x[0], x[3]]))}; setTimeout(() => { const x = document.getElementById('b-' + q[0][0]); if (x) x.focus(); }, 60); return; }
      V.ask = null; if (await H.act(i, cur().show, id, a)) Z.toast('Wartet im Entwurf auf die Freigabe'); else V.err = H.err();
    },
    aquit: () => { V.ask = null; },
    async asend() { const k = V.ask; if (!k) return; V.err = ''; if (await H.act(k.fw, cur().show, k.id, k.act, k.v)) { V.ask = null; Z.toast('Wartet im Entwurf auf die Freigabe'); } else V.err = H.err(); }
  });
  document.addEventListener('input', ev => { const k = ev.target.dataset && ev.target.dataset.an; if (k) V.q[k] = ev.target.value; const m = ev.target.dataset && ev.target.dataset.ab; if (m && V.ask) V.ask.v[m] = ev.target.value; });
  return {A, body, load, enter: () => { V.page = ''; V.n++; }};
};
