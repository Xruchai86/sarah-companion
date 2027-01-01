/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The filters of the logs, the same ones as in the plugin (www/js/scdeck/atlas/logs.js): a value in the table is a filter with one tap, "nicht" turns it
   round, several values of one field mean one of them. They stay when another log is opened; what that log does not know rests. The firewall does the
   filtering (central_deck_logs.py), this only writes down what to ask for: {field: 'a|!b'}, "|", "!" and "%" of a value itself as %7C, %21, %25.
   Policies, devices and interfaces go by their names: one search asks several firewalls. Used by zentrale-anzeige.js. tests/e2e_logs.py */
window.ZentraleFilter = (Z, H, V, N) => {
  'use strict';
  const {esc, b} = Z, KEEP = 'scm.logfilter', $ = i => document.getElementById(i);
  const X = {F: [], min: '60', text: '', pick: null, name: null, asks: {}, can: {}, err: ''};
  const ask = () => X.asks[(H.cur() || {}).show] || [], multi = k => ask().find(a => a[0] === k && a[2].startsWith('multi')), all = () => ask().filter(a => a[2].startsWith('multi'));
  const on = p => !!(p && p.show && p.show.startsWith('deck.log_'));
  /* a fixed word (erlaubt, TCP) has to be one the log knows */
  const fits = f => { const a = multi(f.k); return !!a && (!a[4].length || a[4].some(c => c[0] === f.v)); };
  const word = f => { const c = Object.values(X.asks).flat().filter(a => a[0] === f.k).flatMap(a => a[4]).find(x => x[0] === f.v); return c ? c[1] : {intern: 'eigene Netze', extern: 'Internet'}[f.v] || f.v; };
  const label = k => (multi(k) || Object.values(X.asks).flat().find(a => a[0] === k) || [k, k])[1];
  const code = v => v.replace(/[%|]/g, c => ({'%': '%25', '|': '%7C'}[c])).replace(/^!/, '%21');
  const times = () => ((ask().find(a => a[0] === 'min') || [])[4] || []), time = () => !times().length ? (Number(X.min) > 1440 ? '1440' : X.min) : times().some(t => t[0] === X.min) ? X.min : '1440';

  /* what to ask the firewalls for. On the first look at a log its fields are not known yet: the firewall leaves out what does not apply */
  function q() {
    const o = {min: time()}, known = ask().length; if (X.text.trim()) o.q = X.text.trim();
    X.F.filter(f => !known || fits(f)).forEach(f => { o[f.k] = (o[f.k] ? o[f.k] + '|' : '') + (f.no ? '!' : '') + code(f.v); });
    return o;
  }
  function add(k, v, no) {
    v = String(v).trim().replace(/[\x00-\x1f\x7f]/g, ' '); X.err = ''; if (!v) return false;
    if (k === 'port' && !/^\d{1,5}(-\d{1,5})?$/.test(v)) { X.err = 'Ein Port ist eine Zahl bis 65535 oder ein Bereich wie 8000-8100.'; return false; }
    const old = X.F.find(f => f.k === k && f.v === v), was = X.F.slice(); if (old && old.no === !!no) return true;
    X.F = X.F.filter(f => f !== old).concat({k, v, no: !!no});
    if (Object.values(q()).some(x => x.length > 200)) { X.F = was; X.err = 'So viele Werte passen nicht in einen Filter. Nimm zuerst einen heraus.'; return false; }
    return true;
  }
  const saved = () => { let L = null; try { L = JSON.parse(localStorage.getItem(KEEP)); } catch (_e) { /* storage blocked */ } return (Array.isArray(L) ? L : []).filter(s => s && typeof s.n === 'string' && Array.isArray(s.F) && s.F.every(f => f && typeof f.k === 'string' && typeof f.v === 'string')).slice(0, 12); };
  const store = L => { try { localStorage.setItem(KEEP, JSON.stringify(L)); return true; } catch (_e) { return false; } };

  // ---------------------------------------------------------------- what can be picked
  /* columns of the table -> the filter a value of it stands for */
  const COLS = {name: ['dev'], src: ['src', 'dev'], dst: ['dst'], host: ['peer'], port: ['port'], app: ['app'], rule: ['rule'], cat: ['cat'], iface: ['if'], user: ['user'], kind: ['kind'], act: ['result'], proto: ['proto'], dir: ['dir'], rid: ['rid']};
  function of(c, r) {
    const a = (COLS[c] || []).map(multi).find(Boolean); let v = r[c] || ''; if (!a || !v) return null;
    if (c === 'name' && ['deck.log_dhcp', 'deck.log_vpn'].includes(H.cur().show) && r.src) v = r.src;      /* the name came from the device itself: the firewall may not know it */
    if (c === 'cat') v = v.split(', ')[0];
    if (a[4].length) { const w = a[4].find(x => x[1] === v || x[0] === v.toLowerCase()); if (!w) return null; v = w[0]; }
    return v.length > 190 || (a[0] === 'port' && !/^\d+$/.test(v)) ? null : [a[0], v];
  }
  /* a value of the table as a button */
  const cell = (c, r, t) => { const f = of(c, r); return f ? `<button class="fv" data-a="fset" data-v="${esc(JSON.stringify(f))}" title="Danach filtern">${t}</button>` : t; };
  const both = (c, r) => { const f = of(c, r); return f ? ` <span class="fb">${b('fset', 'Nur das', 'sm', JSON.stringify(f))}${b('fset', 'Ohne', 'sm', JSON.stringify(f.concat(1)))}</span>` : ''; };
  function offers(a) {
    const n = {}, C = Object.keys(COLS).filter(c => COLS[c].includes(a[0]));
    N.F().forEach(i => { const g = V.got[i] || {}; (g.rows || []).forEach(r => C.forEach(c => { const f = of(c, r[1]); if (f && f[0] === a[0]) n[f[1]] = (n[f[1]] || 0) + 1; })); const can = X.can[i] || {}, k = {src: 'dev', dst: 'dev', peer: 'dev'}[a[0]] || a[0]; (can[k] || []).forEach(v => { n[v] = n[v] || 0; }); });
    if (['dev', 'src', 'dst', 'peer'].includes(a[0])) ['intern', 'extern'].forEach(v => { n[v] = n[v] || 0; });
    const L = a[4].length ? a[4].map(([v, t]) => [v, t, n[v] || 0]) : Object.keys(n).map(v => [v, word({k: a[0], v}), n[v]]), s = X.pick.v.trim().toLowerCase();
    return L.filter(x => !s || (x[0] + ' ' + x[1]).toLowerCase().includes(s)).sort((x, y) => a[4].length ? 0 : y[2] - x[2] || x[1].localeCompare(y[1]));
  }
  function picker() {
    const P = X.pick, a = multi(P.k), list = t => all().filter(x => x[2] === t).map(x => `<button class="flt${P.k === x[0] ? ' on' : ''}" data-a="ffield" data-v="${x[0]}" aria-pressed="${P.k === x[0]}">${esc(x[1])}</button>`).join('');
    const O = a ? offers(a) : [];
    return `<div class="fp" role="group" aria-label="Filter hinzufügen"><p class="small">Häufig</p><div class="fr">${list('multi')}</div>${list('multi_more') ? `<p class="small">Technisch</p><div class="fr">${list('multi_more')}</div>` : ''}
      ${a ? `<div class="fe"><div class="seg" role="group" aria-label="${esc(a[1])}"><button data-a="fno" data-v="" aria-pressed="${!P.no}">ist</button><button data-a="fno" data-v="1" aria-pressed="${P.no}">ist nicht</button></div>
        ${a[4].length ? '' : `<form class="fq"><input id="f-v" data-fv="1" value="${esc(P.v)}" maxlength="190" placeholder="${esc({port: 'z. B. 443 oder 8000-8100', dev: 'Name oder Adresse', src: 'Name, Adresse oder Netz', dst: 'Name, Adresse oder Netz', peer: 'Name oder Adresse'}[P.k] || a[1])}" aria-label="${esc(a[1])}" autocomplete="off" autocapitalize="off" spellcheck="false">${b('fown', 'Hinzufügen', 'main')}</form>`}</div>
        ${O.length ? `<div class="fr fo">${O.slice(0, 24).map(([v, t, n]) => `<button class="flt" data-a="foff" data-v="${esc(v)}">${esc(t)}${n ? ` <small>${n}</small>` : ''}</button>`).join('')}</div>${O.length > 24 ? `<p class="small">${O.length - 24} weitere. Tippe ein paar Buchstaben, um sie zu finden.</p>` : ''}` : ''}` : ''}</div>`;
  }

  // ---------------------------------------------------------------- what it looks like
  function line() {
    const L = saved(), odd = multi('result') && multi('result')[4].some(c => c[0] === 'odd'), isOdd = X.F.some(f => f.k === 'result' && f.v === 'odd' && !f.no), T = times(), any = X.F.length || X.text;
    return `<form class="fl1"><input id="f-q" type="search" data-fq="1" value="${esc(X.text)}" maxlength="200" placeholder="Name, Adresse oder Grund" aria-label="Suchen" autocomplete="off" autocapitalize="off" spellcheck="false">${b('alook', 'Suchen', 'main')}
        ${T.length ? `<select id="f-min" data-fm="1" aria-label="Zeitraum">${T.map(([v, t]) => `<option value="${v}"${v === time() ? ' selected' : ''}>${esc(t)}</option>`).join('')}</select>` : ''}</form>
      <div class="fr" role="group" aria-label="Filter">${X.F.map((f, i) => `<span class="flt fc${f.no ? ' no' : ''}${!fits(f) ? ' off' : ''}"><button data-a="fturn" data-v="${i}" title="${f.no ? 'Wieder nur das zeigen' : 'Umkehren: alles außer dem'}">${esc(label(f.k))} ${f.no ? 'nicht ' : ''}<b>${esc(word(f))}</b>${!fits(f) ? ' <small>gilt hier nicht</small>' : ''}</button><button class="x" data-a="fdel" data-v="${i}" aria-label="${esc(label(f.k) + ' ' + word(f))} entfernen">×</button></span>`).join('')}
        <button class="flt plus" id="f-add" data-a="fadd" data-v="" aria-expanded="${!!X.pick}">${X.pick ? 'Fertig' : '+ Filter'}</button>${odd ? `<button class="flt" data-a="fodd" data-v="" aria-pressed="${isOdd}">Nur Auffälliges</button>` : ''}${any ? '<button class="flt" data-a="fkeep" data-v="">Filter merken</button><button class="flt" data-a="fnone" data-v="">Alle weg</button>' : ''}</div>
      ${X.name !== null ? `<form class="fq"><input id="f-n" data-fn="1" value="${esc(X.name)}" maxlength="40" placeholder="Name für diesen Filter" aria-label="Name für diesen Filter" autocomplete="off">${b('fsave', 'Merken', 'main')}${b('fkeep', 'Abbrechen', '')}</form>` : ''}
      ${L.length ? `<div class="fr" role="group" aria-label="Gemerkte Filter">${L.map((s, i) => `<span class="flt fc mem"><button data-a="fuse" data-v="${i}" title="Diesen Filter nehmen">${esc(s.n)}</button><button class="x" data-a="fforget" data-v="${i}" aria-label="${esc(s.n)} vergessen">×</button></span>`).join('')}</div>` : ''}
      ${X.pick ? picker() : ''}${X.err ? `<p class="err" role="alert">${esc(X.err)}</p>` : ''}`;
  }
  /* how much there is in the whole time, and when */
  function sums() {
    const A = N.F().map(i => (V.got[i] || {}).facts).filter(f => f && Object.keys(f.n).length); if (!A.length) return '';
    const n = k => A.reduce((s, f) => s + (f.n[k] || 0), 0), shown = N.F().reduce((s, i) => s + ((V.got[i] || {rows: []}).rows || []).length, 0), de = x => x.toLocaleString('de-DE');
    const B = [['allowed', 'erlaubt', 'pass'], ['blocked', 'gesperrt', 'block'], ['failed', 'gescheitert', 'failed'], ['alerts', 'gemeldet', 'alert']].filter(x => n(x[0])).map(([k, t, v]) => { const f = fits({k: 'result', v}); return f ? `<button class="fv" data-a="fset" data-v="${esc(JSON.stringify(['result', v]))}" title="Danach filtern">${de(n(k))} ${t}</button>` : `<span>${de(n(k))} ${t}</span>`; });
    const w = Math.max(...A.map(f => f.hist.length)), S = A.filter(f => f.hist.length === w), h = Array.from({length: w}, (_x, i) => [0, 1].map(j => S.reduce((s, f) => s + f.hist[i][j], 0))), m = Math.max(1, ...h.map(x => x[0] + x[1])), y = v => (v / m * 40).toFixed(1);
    const t = A[0].now - A[0].min * 60, at = x => { const d = new Date(x * 1000); return (A[0].min > 1440 ? d.toLocaleDateString('de-DE', {day: '2-digit', month: '2-digit'}) + ' ' : '') + d.toLocaleTimeString('de-DE', {hour: '2-digit', minute: '2-digit'}); };
    return `<div class="fs"><p class="small">${shown < n('total') ? `Die neuesten ${de(shown)} von ${de(n('total'))}` : `${de(n('total'))} ${n('total') === 1 ? 'Eintrag' : 'Einträge'}`}${B.length ? ': ' + B.join(', ') : ''}</p>
      ${w > 1 && n('total') ? `<svg class="fh" viewBox="0 0 ${w * 4} 40" preserveAspectRatio="none" role="img" aria-label="Verlauf von ${at(t)} bis ${at(A[0].now)}, gesperrt oder auffällig hervorgehoben">${h.map(([a, c], i) => `${a ? `<rect x="${i * 4}" y="${(40 - y(a)).toFixed(1)}" width="3" height="${y(a)}"/>` : ''}${c ? `<rect class="c" x="${i * 4}" y="${(40 - y(a) - y(c)).toFixed(1)}" width="3" height="${y(c)}"/>` : ''}`).join('')}</svg><p class="small ft"><span>${at(t)}</span><span><i></i>gesperrt oder auffällig</span><span>${at(A[0].now)}</span></p>` : ''}</div>`;
  }
  const notes = name => N.F().filter(i => ((V.got[i] || {}).facts || {}).note).map(i => `<p class="small">${name(i)}: ${esc(V.got[i].facts.note)}</p>`).join('');

  // ---------------------------------------------------------------- what the buttons do
  const foc = i => setTimeout(() => { const x = $(i); if (x) x.focus(); }, 60);
  const A = {
    fset: v => { const [k, w, no] = JSON.parse(v); if (add(k, w, no)) N.look(); },
    fturn: v => { const f = X.F[v]; if (f) { f.no = !f.no; X.err = ''; N.look(); } },
    fdel: v => { X.F.splice(v, 1); X.err = ''; N.look(); },
    fadd: () => { X.pick = X.pick ? null : {k: '', no: false, v: ''}; X.err = ''; },
    ffield: v => { X.pick = {k: v, no: X.pick.no, v: ''}; X.err = ''; if (!multi(v)[4].length) foc('f-v'); },
    fno: v => { X.pick.no = !!v; },
    foff: v => { if (add(X.pick.k, v, X.pick.no)) { X.pick.v = ''; N.look(); } },
    fown: () => { if (add(X.pick.k, X.pick.v, X.pick.no)) { X.pick.v = ''; N.look(); } },
    fodd: () => { const i = X.F.findIndex(f => f.k === 'result' && f.v === 'odd' && !f.no); if (i < 0) add('result', 'odd'); else X.F.splice(i, 1); N.look(); },
    fnone: () => { X.F = []; X.text = ''; X.err = ''; N.look(); },
    fkeep: () => { X.name = X.name === null ? '' : null; if (X.name !== null) foc('f-n'); },
    fsave: () => { const n = X.name.trim(); if (!n) return foc('f-n'); const L = saved().filter(s => s.n !== n); if (L.length > 11) { X.err = 'Zwölf gemerkte Filter sind genug. Vergiss zuerst einen.'; return; } X.err = store(L.concat({n, F: X.F, min: X.min, text: X.text})) ? '' : 'Dieser Browser lässt das Merken nicht zu.'; X.name = null; },
    fuse: v => { const s = saved()[v]; if (!s) return; X.F = s.F.map(f => ({k: f.k, v: f.v, no: !!f.no})); X.min = /^\d{2,5}$/.test(s.min) ? s.min : '60'; X.text = typeof s.text === 'string' ? s.text.slice(0, 200) : ''; X.err = ''; N.look(); },
    fforget: v => { const L = saved(); L.splice(v, 1); store(L); }
  };
  document.addEventListener('input', ev => { const d = ev.target.dataset || {}; if (d.fq) X.text = ev.target.value; else if (d.fn) X.name = ev.target.value; else if (d.fv && X.pick) { X.pick.v = ev.target.value; Z.draw(); } });
  document.addEventListener('change', ev => { const d = ev.target.dataset || {}; if (d.fm) { X.min = ev.target.value; N.look(); } });
  /* -> ask again? The time somebody chose was too long for a log that was not known yet, and it fits after all */
  function learn(thing, meta, i, facts) { if (facts && Object.keys(facts.can).length) X.can[i] = Object.assign({}, X.can[i], facts.can); const was = time(); X.asks[thing] = meta.ask; return time() !== was; }
  return {A, q, on, line, sums, notes, cell, both, learn};
};
