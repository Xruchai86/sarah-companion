/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* Two pages that belong together. "Zwischen Standorten" (app/ways.py): single ways through the tunnel, one sender to one address and port; saved here,
   open only after the release password, closed the same way. "KI" (app/ai.py), for the owner: which model S.A.R.A.H.'s questions go to first, also
   one behind such a way, and a comparison of models with made-up situations. zentrale.js draws, asks the server and hands its helpers over.
   tests/e2e_wege.py */
window.ZentraleWege = Z => {
  'use strict';
  const {S, esc, b, tag, seg, kv, opt, ago, fw} = Z, {STATE, WHY} = Z.words, V = {f: null, err: '', at: '', del: ''}, U = {d: null, err: '', f: null, off: false, wait: '', pick: {}, timer: 0};
  const LIVE = ['queued', 'trial', 'asked'], val = i => { const e = document.getElementById(i); return e ? e.value : ''; }, n1 = (n, a, z) => n === 1 ? '1 ' + a : n + ' ' + z;
  const D = () => (S.r && S.r.ways) || {list: [], fw: {}}, name = i => i ? esc((fw(i) || {}).name || 'Unbekannt') : 'SC Manager', one = i => D().fw[i] || {};
  const HOP = {self: 'Die Adresse gehört der Firewall selbst.', nonet: 'Die Firewall kennt dort kein passendes Netz.', notunnel: 'Der Tunnel steht dort nicht.', central4: 'Der SC Manager hat dort keine IPv4-Adresse.'}, reason = c => HOP[c] || WHY[c] || 'Die Firewall konnte das nicht umsetzen.';
  const field = (k, l, v, x = '', s = '') => `<label class="fld"><span>${l}</span><input id="w-${k}" data-w="${k}" value="${esc(v)}" autocomplete="off" autocapitalize="off" spellcheck="false" ${x}>${s ? `<small>${s}</small>` : ''}</label>`;
  const err = at => (V.err && V.at === at ? `<p class="err" role="alert">${esc(V.err)}</p>` : ''), tools = t => `<div class="tools foot">${t}</div>`;

  // ---------------------------------------------------------------- "Zwischen Standorten"
  const todo = () => Object.keys(D().fw).filter(i => one(i).open), live = i => LIVE.includes((one(i).job || {}).s), rel = () => todo().filter(i => (fw(i) || {}).may > 2);
  function state(w) {
    if (w.bad) return ['bad', 'Geht so nicht']; if (w.err.length) return ['bad', 'Steht nicht'];
    const l = w.path.find(i => live(i)); if (l) return STATE[one(l).job.s];
    return w.entry && !w.path.some(i => one(i).open) ? ['ok', 'Offen'] : ['ask', w.entry ? 'Änderung nicht freigegeben' : 'Noch nicht offen'];
  }
  function row(w) {
    const from = w.src.fw ? `${esc(w.src.ip)} bei ${name(w.src.fw)}` : 'SC Manager' + (w.src.ip ? ` (${esc(w.src.ip)})` : '');
    return `<section class="card wy" data-way="${w.id}"><div class="lh"><h2>${esc(w.n)}</h2>${tag(state(w))}</div>${kv('Von', from)}${kv('Zu', `${esc(w.dst.ip)} bei ${name(w.dst.fw)}, Port ${w.dst.port}${w.proto === 'udp' ? ' (UDP)' : ''}`)}${w.entry ? kv(w.src.fw ? 'Das Gerät ruft auf' : 'Adresse für den SC Manager', `<span class="nb">${esc(w.entry)}</span>`) : ''}${w.path.length > 2 ? kv('Läuft über', name(w.path[1])) : ''}
      ${w.bad ? `<p class="note bad mt">${esc(w.bad)}</p>` : ''}${w.err.map(([i, c]) => `<p class="note bad mt">${name(i)}: ${reason(c)}</p>`).join('')}
      ${V.del === w.id ? `<p class="mt">Der Weg wird hier gelöscht. Auf den Firewalls schließt er sich mit der nächsten Freigabe.</p>${tools(b('wdrop', 'Löschen', 'main', w.id) + b('wkeep', 'Doch nicht'))}` : [w.src.fw, w.dst.fw].every(i => !i || (fw(i) || {}).may > 1) ? `<div class="tools">${b('wedit', 'Ändern', 'sm', w.id)}${b('wdel', 'Löschen', 'sm', w.id)}</div>` : ''}</section>`;
  }
  function release() {
    const T = todo(), J = Object.keys(D().fw).filter(i => !T.includes(i) && live(i)); if (!T.length && !J.length) return '';
    const R = rel(), say = i => { const x = one(i), j = x.job || {}; if (live(i)) return ''; const t = [x.miss.length ? n1(x.miss.length, 'Weg öffnen', 'Wege öffnen') : '', x.more ? n1(x.more, 'Weg schließen', 'Wege schließen') : ''].filter(Boolean).join(', ') || 'Weg anpassen';
      return `${t}${['back', 'refused', 'late'].includes(j.s) ? `. Zuletzt: ${j.s === 'back' ? 'ist zurückgegangen. ' : ''}${reason(String(j.why || '').split(' ')[0])}` : ''}${x.why ? '. ' + esc(x.why) : ''}`; };
    const go = R.filter(i => !live(i) && !one(i).why);
    return `<section class="card set"><h2>${T.length ? 'Freigeben' : 'Wird übertragen'}</h2><p>Jede Firewall übernimmt ihren Teil zuerst auf Probe. Erreicht sie danach den SC Manager nicht mehr, geht alles von selbst zurück.</p><div class="les mt">${T.concat(J).map(i => `<div class="le"><span>${name(i)}<small>${say(i)}</small></span>${tag(live(i) ? STATE[one(i).job.s] : one(i).why ? ['off', 'Nicht bereit'] : ['ask', 'Bereit'])}${live(i) && ['asked', 'queued'].includes(one(i).job.s) && (fw(i) || {}).may > 2 ? b('wcancel', 'Zurückziehen', 'sm', i) : ''}</div>`).join('')}</div>
      ${err('go')}${go.length ? `<label class="fld"><span>Freigabe-Passwort</span><input id="w-pw" type="password" autocomplete="off"></label>${tools(b('wgo', go.length > 1 ? `Auf ${go.length} Firewalls freigeben` : 'Freigeben', 'main'))}` : !T.length || R.length ? '' : '<p class="small mt">Freigeben kann jemand mit dem Recht dafür auf allen diesen Firewalls.</p>'}</section>`;
  }
  function form() {
    const f = V.f, see = x => !((x.report || {}).allow || {}).ways && ![f.sf, f.df].includes(x.id), all = S.d.fw.filter(x => x.state === 'active' && x.may > 1), F = all.filter(x => !see(x)), only = all.filter(see), pick = (a, cur, me) => seg(a, (me ? [['', 'SC Manager']] : []).concat(F.map(x => [x.id, esc(x.name)])), cur, 'Standort');
    return `<section class="card set wide"><h2>${f.id ? 'Weg ändern' : 'Neuer Weg'}</h2>${field('n', 'Name', f.n, 'maxlength="40" placeholder="Zum Beispiel: KI im Büro"')}
      <h3>Wer darf hin?</h3><div class="fld"><span>Steht bei</span>${pick('wsrc', f.sf, true)}</div>${f.sf ? field('sip', 'Adresse des Geräts', f.sip, 'inputmode="decimal" placeholder="192.168.1.20"') : `<details${f.sip ? ' open' : ''}><summary>Der SC Manager meldet sich mit einer anderen Adresse</summary>${field('sip', 'Diese Adresse', f.sip, 'inputmode="decimal"', 'Nur nötig, wenn er sich von einer anderen Adresse aus meldet, als seine Firewalls ihn erreichen.')}</details>`}
      <h3>Wohin?</h3><div class="fld"><span>Steht bei</span>${pick('wdst', f.df)}</div><div class="pair">${field('dip', 'Adresse des Geräts dort', f.dip, 'inputmode="decimal" placeholder="192.168.1.50"')}${field('port', 'Port', f.port, 'inputmode="numeric" maxlength="5"')}</div>
      <div class="fld"><span>Protokoll</span>${seg('wproto', [['tcp', 'TCP'], ['udp', 'UDP']], f.proto, 'Protokoll')}</div><p class="small">Offen ist nur diese eine Verbindung. Ob beide Standorte dasselbe Netz benutzen, spielt keine Rolle.</p>${only.length ? `<p class="small">Nicht zur Wahl, weil dort keine Wege erlaubt sind: ${only.map(x => esc(x.name)).join(', ')}.</p>` : ''}${err('form')}${tools(b('wsave', 'Speichern', 'main') + b('wshut', 'Abbrechen'))}</section>`;
  }
  function ways() {
    if (V.f) return form();
    const L = D().list, can = S.d.fw.filter(f => f.may > 1 && f.state === 'active').length;
    return `<p class="note">Ein Weg lässt ein Gerät an einem Standort genau ein Gerät an einem anderen erreichen, auf einem Port und durch den Tunnel. Ganze Netze werden nie verbunden.</p>${release()}${L.length && can ? `<div class="tools">${b('wnew', 'Neuer Weg', 'main end')}</div>` : ''}${L.map(row).join('')}
      ${L.length ? '' : `<div class="empty"><h2>Noch kein Weg</h2><p>${S.d.fw.some(f => f.tunnel === 'wireguard' && f.state === 'active') ? 'Zum Beispiel vom SC Manager zu einem Rechner mit einer KI an einem anderen Standort.' : 'Dafür muss mindestens eine Firewall über WireGuard verbunden sein.'}</p>${can ? b('wnew', 'Neuer Weg', 'main') : ''}</div>`}`;
  }
  const said = (at, r, t) => { V.err = typeof r === 'string' ? r : ''; V.at = at; if (!V.err && t) Z.toast(t); return !V.err; }, roll = (w, o) => Z.roll(w, o, '/api/ways/');
  const A = {
    wnew: () => { const h = S.d.fw.find(f => f.tunnel === 'wireguard' && f.state === 'active' && f.may > 1 && ((f.report || {}).allow || {}).ways); V.f = {id: '', n: '', sf: '', sip: '', df: h ? h.id : '', dip: '', port: '11434', proto: 'tcp'}; V.err = ''; scrollTo(0, 0); },
    wedit: v => { const w = D().list.find(x => x.id === v); V.f = {id: v, n: w.n, sf: w.src.fw, sip: w.src.ip, df: w.dst.fw, dip: w.dst.ip, port: String(w.dst.port), proto: w.proto}; V.err = ''; scrollTo(0, 0); },
    wshut: () => { V.f = null; V.err = ''; }, wsrc: v => { V.f.sf = v; V.f.sip = ''; }, wdst: v => { V.f.df = v; }, wproto: v => { V.f.proto = v; }, wdel: v => { V.del = v; }, wkeep: () => { V.del = ''; },
    async wsave() { const f = V.f; if (said('form', await roll('save', {id: f.id, n: f.n, src: {fw: f.sf, ip: f.sip.trim()}, dst: {fw: f.df, ip: f.dip.trim(), port: f.port.trim()}, proto: f.proto}), 'Gespeichert, aber noch nicht offen')) { V.f = null; scrollTo(0, 0); } },
    async wdrop(v) { if (said('go', await roll('drop', {id: v}))) V.del = ''; },
    async wgo() { if (said('go', await roll('release', {fw: rel().filter(i => !live(i) && !one(i).why), password: val('w-pw')}), 'Freigegeben')) { const e = document.getElementById('w-pw'); if (e) e.value = ''; } },
    async wcancel(v) { said('go', await roll('cancel', {fw: [v]}), 'Zurückgezogen'); },

    // -------------------------------------------------------------- "KI"
    kiedit: v => { const own = U.d, d = v === 'quick' ? {way: own.way, url: own.url, model: '', think: 'auto', ways: own.ways, ...(own.quick || {})} : v === 'spare' ? {way: '', url: '', model: '', think: 'auto', ways: own.ways, ...(own.spare || {})} : own.url || own.way || !own.home ? own : {...own, url: own.home.url, model: own.home.model}; U.f = {spare: v === 'spare', quick: v === 'quick', both: !!d.both, way: d.way || (!d.url && d.ways.some(w => w.entry) ? d.ways.find(w => w.entry).id : ''), url: d.url, model: d.model, think: d.think, list: null}; U.err = ''; }, kishut: () => { U.f = null; U.off = false; U.err = ''; }, kiask: () => { U.off = true; },
    kiway: v => { Object.assign(U.f, {way: v, list: null}); U.err = ''; }, kimodel: v => { U.f.model = v; }, kiboth: () => { U.f.both = !U.f.both; }, kithink: v => { U.f.think = v; },
    kilist: () => call('models', 'Sucht die Modelle …', {way: U.f.way, url: U.f.url}, j => { U.f.list = j.models; if (!j.models.some(m => m.name === U.f.model)) U.f.model = ''; }),
    kiset: () => call('set', 'Fragt das Modell zur Probe …', {way: U.f.way, url: U.f.url, model: U.f.model, think: U.f.think, spare: U.f.spare, quick: U.f.quick, both: U.f.both}, () => { const s = U.f.spare, q = U.f.quick; U.f = null; scrollTo(0, 0); Z.toast(q ? 'Das kleine Modell sichtet ab jetzt zuerst' : s ? 'Der Ersatz ist gespeichert' : 'Das Modell ist jetzt aktiv'); }),
    kinospare: () => call('nospare', '', {}, () => Z.toast('Der Ersatz ist entfernt')),
    kinoquick: () => call('noquick', '', {}, () => Z.toast('Wieder ein Modell für beides')),
    kioff: () => call('off', '', {}, () => { U.off = false; }), kipick: v => { U.pick[v] = !U.pick[v]; }, kistop: () => call('stop', '', {}),
    kicmpl: () => call('models', 'Sucht die Modelle …', {way: U.d.way, url: U.d.url}, j => { U.have = j.models; }),
    kicmp: () => call('probe', '', {models: Object.keys(U.pick).filter(k => U.pick[k] && k !== ' home'), home: !!U.pick[' home']}, () => { U.have = null; U.pick = {}; })
  };

  const THINK = [['auto', 'Automatisch'], ['off', 'Aus'], ['low', 'Kurz'], ['medium', 'Mittel'], ['high', 'Lang']], gb = n => n ? (n / 1e9).toFixed(1).replace('.', ',') + ' GB' : '', host = u => String(u || '').replace(/^https?:\/\//, '');
  const oops = () => U.err ? `<p class="err" role="alert">${esc(U.err)}</p>` : '', wait = () => U.wait ? `<p class="small" role="status">${U.wait}</p>` : '', place = (d, W = d.ways) => { const w = W.find(x => x.id === d.way); return d.way ? (w ? 'Über den Weg „' + esc(w.n) + '“' : 'Der Weg ist gelöscht') : esc(host(d.url)); };
  function current(d) {
    const c = d.c, h = d.home, st = !d.on ? ['off', 'Wie auf der Firewall'] : c.why ? ['warn', 'Springt gerade ein: die bisherige'] : ['ok', 'Aktiv'];
    /* the two beside the main model: one works along on every case, the other only steps in */
    const also = (t, m, say, bad, B) => `<div class="pb ki2"><div><b>${t}</b>${m ? `<p>${esc(m.model)}<small>${place(m, d.ways)}</small></p>` : ''}<p class="small">${say}</p></div>${bad ? `<p class="note">${bad}</p>` : ''}${U.f ? '' : tools(B)}</div>`;
    return `<section class="card"><div class="lh"><h2>${d.on ? esc(d.model) : 'KI von S.A.R.A.H.'}</h2>${tag(st)}</div>${d.on ? kv('Steht', place(d)) + (c.at ? kv('Letzte Antwort', `${esc(c.last || '')}, ${ago(c.at)}`) : '') + kv('Ersatz für deine erste Firewall', h ? `${esc(h.model)} auf ${esc(host(h.url))}` : 'Die KI, die auf der Firewall eingestellt ist')
      : `<p>S.A.R.A.H. fragt das Modell, das auf der Firewall eingestellt ist${h ? `: <b>${esc(h.model)}</b> auf ${esc(host(h.url))}` : ''}. Hier kannst du ein anderes wählen, auch eins an einem anderen Standort. Das bisherige bleibt als Ersatz. Firewalls, die über den SC Manager eingestellt werden, brauchen die Auswahl hier.</p>`}
      ${d.on && c.why ? `<p class="note mt">Die letzte Frage konnte dieses Modell nicht beantworten. ${esc(c.why)}</p>` : ''}${d.runner ? '' : '<p class="note bad mt">Der SC Manager stellt die Fragen gerade nicht selbst (SARAH_RUNNER=0). Dann gilt die Auswahl hier nicht.</p>'}
      ${U.f ? '' : U.off ? `<p class="mt">Danach fragt deine erste Firewall wieder nur ihr eigenes Modell. Firewalls, die über den SC Manager eingestellt sind, bekommen keine Antwort mehr.</p>${oops()}${tools(b('kioff', 'Ausschalten', 'main') + b('kishut', 'Doch nicht'))}` : `<div class="tools">${b('kiedit', d.on ? 'Ändern' : 'Anderes Modell wählen', d.on ? '' : 'main')}${d.on ? b('kiask', 'Ausschalten') : ''}</div>`}
      ${d.on && !U.off ? also('Kleines Modell für die erste Sichtung', d.quick, d.quick ? 'Es sichtet die Fälle zuerst. Dein großes sieht sich nur an, was verdächtig ist.' : 'Es kann die Fälle zuerst sichten. Dein großes sieht sich dann nur an, was verdächtig ist.', d.quick && c.small ? `Das kleine Modell hat zuletzt nicht brauchbar geantwortet. Das große hat die Sichtung übernommen. ${esc(c.small)}` : '',
        b('kiedit', d.quick ? 'Kleines Modell ändern' : 'Kleines Modell dazu wählen', 'sm', 'quick') + (d.quick ? b('kinoquick', 'Kleines Modell entfernen', 'sm') : ''))
      + also('Ersatz bei Ausfall', d.spare, 'Er antwortet, wenn das erste Modell nicht erreichbar ist. Am besten steht er auf einem anderen Rechner.', '', b('kiedit', d.spare ? 'Ersatz ändern' : 'Ersatz wählen', 'sm', 'spare') + (d.spare ? b('kinospare', 'Ersatz entfernen', 'sm') : '')) : ''}</section>`;
  }
  function choose(d) {
    const f = U.f;
    return `<section class="card set wide"><h2>${f.quick ? 'Welches Modell sichtet zuerst?' : f.spare ? 'Welche KI springt ein?' : 'Welche KI?'}</h2><p>Auf dem Rechner muss Ollama laufen und im Netz erreichbar sein.${f.quick ? ' Nimm ein kleineres Modell als dein bisheriges, zum Beispiel 4B zu 9B.' : ''}</p>${d.ways.map(w => `<button class="opt" data-a="kiway" data-v="${w.id}" aria-pressed="${f.way === w.id}"${w.entry ? '' : ' disabled'}><b>${esc(w.n)}</b><span>${w.entry ? 'An einem anderen Standort, durch den Tunnel.' : 'Dieser Weg ist noch nicht offen.'}</span></button>`).join('')}${opt('kiway', '', f.way, 'Adresse eingeben', 'Ein Rechner in deinem Netz oder in einem, das schon verbunden ist.')}
      ${f.way ? '' : field('url', 'Adresse', f.url, 'placeholder="http://192.168.1.50:11434"')}<p class="small">Steht der Rechner an einem anderen Standort, lege zuerst unter Verwalten › Zwischen Standorten einen Weg an.</p>
      ${f.list ? `<h3>Modell</h3>${f.list.length ? f.list.map(m => `<button class="opt" data-a="kimodel" data-v="${esc(m.name)}" aria-pressed="${f.model === m.name}"><b>${esc(m.name)}</b><span>${gb(m.size)}</span></button>`).join('') : '<p class="note">Dort ist noch kein Modell geladen. Lade eins mit „ollama pull“ und dem Namen.</p>'}
        ${f.quick ? `<h3>Speicher</h3><button class="opt ck" role="checkbox" aria-checked="${f.both}" data-a="kiboth"><b>Beide Modelle im Speicher lassen</b><span>Schneller. Der Rechner muss dafür genug Speicher für beide haben. Sonst wird jedes Modell nach seiner Antwort entladen, wenn beide auf demselben Rechner laufen.</span></button>` : `<h3>Nachdenken vor der Antwort</h3>${seg('kithink', THINK, f.think, 'Nachdenken')}<p class="small mt">Mehr Nachdenken dauert länger. Automatisch nimmt die kürzeste Stufe, die das Modell kann.</p>`}` : ''}${oops()}${wait()}${tools((f.list ? b('kiset', 'Prüfen und verwenden', f.model ? 'main' : '') : b('kilist', 'Modelle anzeigen', 'main')) + b('kishut', 'Abbrechen'))}</section>`;
  }
  const mark = (n, of) => tag([n === of ? 'ok' : n * 5 >= of * 4 ? 'warn' : 'bad', `${n} von ${of}`]);
  function compare(d) {
    const r = d.run, p = d.probe, t = (m, s, on, k) => `<button class="opt ck" role="checkbox" aria-checked="${on}" data-a="kipick" data-v="${esc(k)}"><b>${esc(m)}</b><span>${s}</span></button>`;
    return `<section class="card wide"><h2>Modelle vergleichen</h2><p>Jedes Modell bekommt dieselben ${d.cases} erfundenen Lagen, bei denen die richtige Antwort feststeht. Aus deinem Netz ist nichts dabei. Ohne starke Grafikkarte kann ein Modell dafür eine halbe Stunde brauchen.</p>
      ${r ? `<p role="status" class="mt"><b>${esc(r.model)}</b>, ${r.n} von ${r.of} Antworten sind da.</p>${tools(b('kistop', r.stop ? 'Wird beendet …' : 'Abbrechen'))}` : U.have ? `${U.have.slice(0, 40).map(m => t(m.name, gb(m.size), !!U.pick[m.name], m.name)).join('')}${d.home ? t(d.home.model, 'Das bisherige, auf ' + esc(host(d.home.url)), !!U.pick[' home'], ' home') : ''}${oops()}${tools(b('kicmp', 'Vergleichen', 'main'))}` : d.way || d.url ? `${U.f || U.off ? '' : oops()}${U.f ? '' : wait()}${tools(b('kicmpl', 'Modelle auswählen'))}` : '<p class="small mt">Wähle zuerst oben eine KI.</p>'}
      ${p && !r ? `<h3>Ergebnis, ${ago(p.t)}</h3>${p.rows.map(x => `<div class="pb"><div class="lh"><b>${esc(x.model)}</b><span>${x.home ? 'Das bisherige' : ''}</span></div>${x.err ? `<p class="note bad">${esc(x.err)}</p>` : ''}${x.n ? kv('Brauchbare Antwort', mark(x.json, x.n)) + kv('Lage richtig eingeschätzt', mark(x.level, x.n)) + kv('Nichts dazuerfunden', mark(x.true, x.n)) + kv('Auf Deutsch', mark(x.german, x.n)) + kv('Zeit je Antwort', `${Math.round(x.s)} Sekunden${x.tps ? `, ${String(x.tps).replace('.', ',')} Token je Sekunde` : ''}`) : ''}</div>`).join('')}` : ''}</section>`;
  }
  const page = () => { const d = U.d; return !d ? `<p class="none">${esc(U.err || 'Wird geladen …')}</p>` : current(d) + (U.f ? choose(d) : compare(d)); };
  async function load() {
    clearTimeout(U.timer);
    try { U.d = await Z.api('/api/ai'); } catch (e) { if (!U.d) U.err = e instanceof TypeError ? 'Die App antwortet gerade nicht.' : e.message; }
    if (S.page === 'ai' && U.d && U.d.run) U.timer = setTimeout(async () => { if (S.page === 'ai' && !S.login) { await load(); Z.draw(); } }, 3000);
  }
  async function call(what, say, o, then) {
    if (U.wait) return;
    U.wait = say || ' '; U.err = ''; Z.draw();
    try { const j = await Z.api('/api/ai/' + what, o); U.d = j; if (then) then(j); U.wait = ''; if (j.run) await load(); }
    catch (e) { U.err = e instanceof TypeError ? 'Die App antwortet gerade nicht.' : e.message; }
    U.wait = '';
  }
  document.addEventListener('input', e => { const k = e.target.dataset && e.target.dataset.w; if (!k) return; if (k === 'url') { U.f.url = e.target.value; U.f.list = null; } else if (V.f) V.f[k] = e.target.value; });
  return {P: {ways}, A, page, load, open: () => todo().length, busy: () => S.page === 'ways' && Object.keys(D().fw).some(live), leave: () => { clearTimeout(U.timer); Object.assign(U, {f: null, off: false, err: '', have: null, pick: {}}); Object.assign(V, {f: null, err: '', del: ''}); }};
};
