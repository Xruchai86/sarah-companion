/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* System > S.A.R.A.H. (app/sarahs.py), for the owner: she is set up once here and every firewall that chose "über den SC Manager" follows. What she may do
   is a right, so the settings go out with the release password. Which model she asks stands on the page "KI" (zentrale-wege.js). tests/e2e_sarah.py */
window.ZentraleSarah = Z => {
  'use strict';
  const {S, esc, b, tag, seg, kv, ago, AREA} = Z, F = window.ZentraleFaelle(Z), U = {d: null, err: '', at: '', f: null, g: '', wait: false, timer: 0};
  const val = i => { const e = document.getElementById(i); return e ? e.value : ''; }, err = at => (U.err && U.at === at ? `<p class="err" role="alert">${esc(U.err)}</p>` : '');
  const pw = id => `<label class="fld"><span>Freigabe-Passwort</span><input id="${id}" type="password" autocomplete="off"></label>`, fld = (l, t, s = '') => `<div class="fld"><span>${l}</span>${t}${s ? `<small>${s}</small>` : ''}</div>`;
  const MODE = [['observe', 'Beobachten'], ['propose', 'Vorschlagen'], ['auto', 'Selbst handeln']], MAY = [['off', 'Aus'], ['dry', 'Nur melden'], ['on', 'Selbst tun']], ON = [['on', 'An'], ['off', 'Aus']];
  const SAY = {observe: 'Sie schreibt auf, was sie sieht, und ändert nichts.', propose: 'Sie macht Vorschläge. Ausgeführt wird erst nach einem Klick.', auto: 'Sie tut ohne Klick, was unten auf „Selbst tun“ steht, und nichts anderes.'};
  const RIGHT = [['a_iso', 'Geräte vom Internet trennen', 'Nur bei einem bestätigten Vorfall und höchstens 24 Stunden.'], ['a_zone', 'Lernen, was zwischen Netzen normal ist', 'Ändert nur, was gemeldet wird, nicht die Firewall.'],
    ['a_rule', 'Überflüssige Regeln ausschalten', 'Höchstens eine am Tag, nie gelöscht.'], ['a_dns', 'DNS absichern', 'Ein Schritt am Tag, mit Prüfung danach.']];
  const HOUR = [['15', '15 Minuten'], ['60', '1 Stunde'], ['360', '6 Stunden'], ['720', '12 Stunden'], ['1440', '24 Stunden']], dauer = n => n % 60 ? n + ' Minuten' : n === 60 ? '1 Stunde' : n / 60 + ' Stunden', word = (L, k) => (L.find(x => x[0] === k) || [0, ''])[1];
  const clock = t => new Date(t * 1000).toLocaleString('de-DE', {weekday: 'short', hour: '2-digit', minute: '2-digit'}), when = s => s.times ? 'Täglich um ' + s.times.split(',').join(', ') + ' Uhr' : (s.interval === '60' ? 'Jede Stunde' : 'Alle ' + dauer(+s.interval));

  function head(d) {
    const s = d.set, own = d.fw.filter(f => f.said && f.said.by === 'manager'), st = s.enabled === 'off' ? ['off', 'Aus'] : !d.valid || !d.model ? ['warn', 'Noch nicht fertig'] : ['ok', 'Bereit'];
    return `<section class="card"><div class="lh"><h2>Für alle Firewalls</h2>${tag(st)}</div>${kv('Sieht nach', when(s))}${kv('Arbeitsweise', word(MODE, s.mode))}${kv('Modell', d.model ? esc(d.model) : 'Keins gewählt')}${kv('Gilt für', own.length === 1 ? '1 Firewall' : own.length + ' Firewalls')}
      ${!d.model ? '<p class="note mt">Wähle zuerst unter System › KI ein Modell. Es darf auch an einem anderen Standort stehen.</p>' : ''}${!d.valid ? `<p class="note mt">${!d.key ? 'Lege zuerst unter Verwalten › Listen ein Freigabe-Passwort fest.' : d.n ? 'Das Freigabe-Passwort ist neu. Speichere die Einstellungen noch einmal, damit sie wieder gelten.' : 'Sieh dir die Einstellungen an und speichere sie. Vorher gelten sie auf keiner Firewall.'}</p>` : ''}
      <div class="tools">${U.f ? '' : b('saedit', d.n ? 'Einstellungen ändern' : 'Einrichten', d.valid ? '' : 'main')}${b('saki', 'Modell wählen', d.model ? '' : U.f || !d.valid ? '' : 'main')}</div></section>`;
  }
  function form() {
    const f = U.f, fixed = f.how === 'times';
    return `<section class="card set wide"><h2>Einstellungen</h2><p>Sie gelten auf jeder Firewall, die „über den SC Manager“ gewählt hat.</p>${fld('S.A.R.A.H.', seg('sa_enabled', ON, f.enabled, 'S.A.R.A.H.'))}
      <h3>Wann sieht sie nach?</h3>${seg('sahow', [['interval', 'In festen Abständen'], ['times', 'Zu festen Uhrzeiten']], f.how, 'Wann')}
      ${fixed ? `<label class="fld"><span>Uhrzeiten</span><input id="sa-times" data-sa="times" value="${esc(f.times)}" maxlength="80" autocomplete="off" placeholder="03:00, 15:00"><small>Jeden Tag, höchstens acht. Es gilt die Uhr der jeweiligen Firewall. Haben mehrere dieselbe Zeit, kommen sie nacheinander dran.</small></label>`
        : `<div class="pair"><label class="fld"><span>Alle</span><input id="sa-num" data-sa="num" value="${esc(f.num)}" inputmode="numeric" maxlength="4" autocomplete="off"></label>${fld('Einheit', seg('saunit', [['1', 'Minuten'], ['60', 'Stunden']], f.unit, 'Einheit'))}</div>${fld('Häufig gewählt', seg('sapick', HOUR, '', 'Häufig gewählt'), 'Von 5 Minuten bis 24 Stunden.')}`}
      <p class="small">Ein neuer offener Vorfall wird immer sofort angesehen.</p>
      <h3>Arbeitsweise</h3>${seg('sa_mode', MODE, f.mode, 'Arbeitsweise')}<p class="small mt">${SAY[f.mode]}</p>
      <h3>Was sie selbst darf</h3>${f.mode === 'auto' ? '' : '<p class="small">Wirkt erst bei „Selbst handeln“.</p>'}${RIGHT.map(([k, l, s]) => fld(l, seg('sa_' + k, MAY, f[k], l), s)).join('')}
      <p class="small">Jede Firewall prüft jede Aktion selbst. Ihre festen Grenzen lassen sich hier nicht ändern: Sie trennt zum Beispiel nie die Firewall, das Gateway oder deinen DNS-Server.</p>
      <h3>Untersuchen</h3>${fld('Auffälliges selbst untersuchen', seg('sa_a_inv', ON, f.a_inv, 'Untersuchen'), 'Sie liest dabei nur.')}${fld('Dabei AbuseIPDB fragen', seg('sa_inv_abuse', ON, f.inv_abuse, 'AbuseIPDB'), 'Mit dem Schlüssel, der auf der Firewall liegt. Gesendet wird nur die fremde Adresse.')}
      ${fld('Ereignisse kommen von', seg('sa_sensors', [['auto', 'Automatisch'], ['zen', 'Zenarmor'], ['suricata', 'Suricata']], f.sensors, 'Ereignisse'))}
      <h3>Datenschutz</h3>${fld('Namen und Adressen verschleiern', seg('sa_obfuscate', [['on', 'Eigenes Netz'], ['strict', 'Alles'], ['off', 'Aus']], f.obfuscate, 'Verschleiern'), 'Schon auf der Firewall, bevor etwas hierher geht. „Alles“ verbirgt auch fremde Adressen, die Einschätzung wird dann schwächer.')}
      ${pw('sa-pw')}${err('set')}<div class="tools foot">${b('sasave', 'Für alle freigeben', 'main')}${b('sashut', 'Abbrechen')}</div></section>`;
  }
  const STATE = {ok: ['ok', 'Läuft'], run: ['ask', 'Wird beantwortet'], wait: ['ask', 'Wartet'], away: ['warn', 'Erreicht uns nicht'], no: ['off', 'Nicht bedient'], nomodel: ['warn', 'Kein Modell'], noset: ['warn', 'Noch ohne Einstellungen'], key: ['bad', 'Muss dort neu zustimmen'], error: ['bad', 'Fehler']};
  function how(f, d) {
    const s = f.said;
    if (f.silent) return ['warn', 'Meldet sich nicht']; if (f.old) return ['off', 'SC Deck dort ist zu alt']; if (!s) return ['off', 'Noch nichts gehört'];
    if (s.by === 'off') return ['off', 'Aus']; if (s.by === 'own') return ['off', 'Eigene Einrichtung'];
    return f.pos === 0 ? STATE.run : f.pos ? ['ask', `Wartet, Platz ${f.pos}`] : !f.on ? STATE.no : d.set.enabled === 'off' ? ['off', 'Aus'] : STATE[s.state] || STATE.ok;
  }
  function one(f, d) {
    const s = f.said, mine = s && s.by === 'manager', need = ['a_rule', 'a_dns'].some(k => d.set[k] !== 'off');
    return `<div class="pb" data-sf="${f.id}"><div class="lh"><b>${esc(f.name)}${f.area === 'own' ? '' : ` <small>${AREA[f.area]}</small>`}</b>${tag(how(f, d))}</div>${!s || !mine ? (s ? `<p class="small">Das wählt nur die Firewall selbst, dort unter S.A.R.A.H. oder im Assistenten.</p>` : '') : `
      ${kv('Zuletzt nachgesehen', s.last ? ago(s.last) : 'Noch nie')}${s.next && f.on && d.set.enabled === 'on' ? kv('Nächstes Mal', s.next <= d.now ? 'gleich' : clock(s.next)) : ''}${kv('Nie anfassen', f.protect ? esc(f.protect.split(',').join(', ')) : 'Keine eigenen')}
      ${s.err ? `<p class="note bad mt">${esc(s.err)}</p>` : ''}${s.state === 'key' ? '<p class="note mt">Sie kennt das neue Freigabe-Passwort noch nicht. Wähle dort unter S.A.R.A.H. noch einmal „über den SC Manager“.</p>' : ''}${s.n < d.n && s.state !== 'key' && f.on ? '<p class="small">Die neuen Einstellungen kommen dort innerhalb einer Minute an.</p>' : ''}
      ${need && !s.api ? '<p class="small">Für Regeln und DNS fehlt ihr dort der Zugang. Er wird auf der Firewall eingetragen und bleibt dort.</p>' : ''}`}
      ${U.g === f.id ? `<label class="fld"><span>Geräte, die sie nie anfasst</span><input id="sa-prot" value="${esc(f.protect)}" maxlength="400" autocomplete="off" placeholder="192.168.1.10, 192.168.1.20"><small>IP-Adressen, höchstens zehn.</small></label>${pw('sa-gpw')}${err('g')}<div class="tools">${b('sagset', 'Freigeben', 'main', f.id)}${b('sagno', 'Abbrechen')}</div>`
        : `<div class="tools">${!mine && f.on ? '' : b('saserve', f.on ? 'Nicht mehr bedienen' : 'Bedienen', f.on || !mine ? 'sm' : 'sm main', f.id)}${mine ? b('saguard', 'Geschützte Geräte', 'sm', f.id) : ''}</div>`}</div>`;
  }
  function page() {
    const d = U.d;
    if (!d) return `<p class="none">${esc(U.err || 'Wird geladen …')}</p>`;
    return head(d) + (U.f ? form() : `<section class="card wide"><h2>Firewalls</h2><p>Jede Firewall wählt selbst, ob sie von hier eingestellt wird. Firewalls von Freunden, Familie und Kunden bekommen erst Antworten, wenn du sie hier einschaltest.</p>${err('list')}${d.fw.map(f => one(f, d)).join('') || '<p class="small mt">Noch keine Firewall ist verbunden.</p>'}</section>${F.page()}`);
  }
  async function load() {
    clearTimeout(U.timer);
    await F.load();
    try { U.d = await Z.api('/api/sarahs'); } catch (e) { if (!U.d) U.err = e instanceof TypeError ? 'Die App antwortet gerade nicht.' : e.message; }
    if (S.page === 'sarah') U.timer = setTimeout(async () => { if (S.page === 'sarah' && !S.login) { await load(); Z.draw(); } }, 10000);
  }
  async function send(at, what, o, t) {
    if (U.wait) return false;
    U.wait = true; U.err = ''; U.at = at;
    try { U.d = await Z.api('/api/sarahs/' + what, o); Z.toast(t); return true; }
    catch (e) { U.err = e instanceof TypeError ? 'Die App antwortet gerade nicht.' : e.message; return false; }
    finally { U.wait = false; }
  }
  const A = {
    saedit: () => { const s = U.d.set, n = +s.interval, h = n % 60 === 0; U.f = {...s, how: s.times ? 'times' : 'interval', times: s.times.split(',').join(', '), num: String(h ? n / 60 : n), unit: h ? '60' : '1'}; U.err = ''; },
    sashut: () => { U.f = null; U.err = ''; }, sahow: v => { U.f.how = v; }, saunit: v => { U.f.unit = v; }, sapick: v => { const n = +v, h = n % 60 === 0; U.f.num = String(h ? n / 60 : n); U.f.unit = h ? '60' : '1'; }, saki: () => Z.go('ai'),
    async sasave() {
      const f = U.f, p = document.getElementById('sa-pw'); if (!p.value) return p.focus();
      if (f.how === 'times' && !f.times.trim()) { U.err = 'Trage mindestens eine Uhrzeit ein.'; U.at = 'set'; return; }
      const set = Object.fromEntries(Object.keys(U.d.set).map(k => [k, f[k]])); set.times = f.how === 'times' ? f.times : ''; if (f.how !== 'times') set.interval = /^\d{1,4}$/.test(f.num.trim()) ? String(+f.num * +f.unit) : ''; 
      if (await send('set', 'set', {set, password: p.value}, 'Freigegeben')) { U.f = null; scrollTo(0, 0); }
    },
    saserve: v => { const f = U.d.fw.find(x => x.id === v); return send('list', 'serve', {fw: v, on: !f.on}, f.on ? 'Wird nicht mehr bedient' : 'Wird bedient'); },
    saguard: v => { U.g = v; U.err = ''; }, sagno: () => { U.g = ''; U.err = ''; },
    async sagset(v) { const p = document.getElementById('sa-gpw'); if (!p.value) return p.focus(); if (await send('g', 'guard', {fw: v, protect: val('sa-prot'), password: p.value}, 'Freigegeben')) U.g = ''; }
  };
  ['enabled', 'mode', 'obfuscate', 'sensors', 'a_inv', 'inv_abuse', ...RIGHT.map(r => r[0])].forEach(k => { A['sa_' + k] = v => { U.f[k] = v; }; });
  document.addEventListener('input', e => { const k = e.target.dataset && e.target.dataset.sa; if (k && U.f) U.f[k] = e.target.value; });
  return {A: Object.assign(A, F.A), page, load, leave: () => { F.leave(); clearTimeout(U.timer); Object.assign(U, {f: null, g: '', err: ''}); }};
};
