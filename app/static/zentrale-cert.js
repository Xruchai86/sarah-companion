/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The certificate of the SC Manager itself (app/cert.py): from Let's Encrypt with a proof at Cloudflare, or the one a firewall uploads. For the owner.
   The Cloudflare token goes to the server once and never comes back; the field for it is read when it is sent. When the first certificate arrives the
   app stops speaking http: this page loses its server and says where to go on. tests/e2e_cert.py */
window.ZentraleCert = Z => {
  'use strict';
  const {S, esc, b, tag, kv} = Z, U = {d: null, err: '', gone: false, edit: false, off: false, names: null, agree: false, sent: false, timer: 0};
  const val = i => { const e = document.getElementById(i); return e ? e.value : ''; }, day = t => new Date(t * 1000).toLocaleDateString('de-DE', {day: 'numeric', month: 'long', year: 'numeric'});
  const plain = () => location.protocol !== 'https:', url = n => `https://${n}${location.port ? ':' + location.port : ''}`;
  const pw = `<label class="fld"><span>Dein Passwort</span><input id="c-pw" type="password" autocomplete="current-password"><small>Zum Bestätigen.</small></label>`;
  const err = () => { const t = U.err || (U.d && !U.d.busy && !U.d.on && U.d.error); return t ? `<p class="err" role="alert">${esc(t)}</p>` : ''; };
  const left = t => { const n = Math.max(0, Math.floor((new Date(t.valid_to) - Date.now()) / 864e5)); return `${day(new Date(t.valid_to) / 1000)}, noch ${n === 1 ? '1 Tag' : n + ' Tage'}`; };

  function now(d) {      /* what is in use at this moment */
    const t = d.tls, low = t.on && t.days_left < 14, st = d.busy ? ['ask', 'Wird geholt'] : t.error || (d.on && d.error) ? ['warn', 'Braucht dich'] : low ? ['warn', 'Läuft bald ab'] : t.on ? ['ok', 'Aktiv'] : ['off', 'Keins'];
    const from = !t.on ? '' : t.own ? 'Der SC Manager holt und erneuert es selbst' : 'Deine Firewall lädt es hierher hoch';
    return `<section class="card"><div class="lh"><h2>Zertifikat dieser App</h2>${tag(st)}</div>${t.on ? kv('Name', esc(t.names.join(', '))) + kv('Gültig bis', left(t)) + kv('Aussteller', esc(t.issuer || 'unbekannt')) + kv('Herkunft', from) + (d.on && d.renew ? kv('Nächste Erneuerung', 'ab ' + day(d.renew)) : '')
      : '<p>Der SC Manager läuft ohne https. Meldungen aufs Handy und die Installation als App gehen damit nicht.</p>'}
      ${t.error ? `<p class="note bad mt">${esc(t.error)}</p>` : ''}${d.on && d.error && !d.busy ? `<p class="note bad mt" role="alert">Die letzte Erneuerung hat nicht geklappt. ${esc(d.error)}${d.again ? ` Nächster Versuch ${new Date(d.again * 1000).toLocaleString('de-DE', {weekday: 'long', hour: '2-digit', minute: '2-digit'})} Uhr.` : ''}</p>` : ''}
      ${t.on && plain() ? moved(d, t.names) : ''}
      ${!d.on || d.busy ? '' : U.off ? `<p class="mt">${t.on && t.own ? 'Zugangstoken und Zertifikat werden hier gelöscht. Bis der Container neu startet, bleibt das jetzige geladen. Danach gilt das Zertifikat deiner Firewall. Gibt es keins, läuft der SC Manager ohne https.' : 'Zugangstoken und Zertifikat werden hier gelöscht.'}</p>${pw}${err()}<div class="tools">${b('coff', 'Ja, ausschalten', 'main')}${b('cshut', 'Abbrechen')}</div>`
        : U.edit ? '' : `${err()}<div class="tools">${b('cnow', 'Jetzt erneuern')}${b('cedit', 'Ändern')}${b('cask', 'Ausschalten')}</div>`}</section>`;
  }
  const moved = (d, names) => `<p class="note mt">${d.proxy ? 'Dein Proxy muss den SC Manager jetzt über https ansprechen.' : 'Öffne den SC Manager ab jetzt über diese Adresse:'}</p>${d.proxy ? '' : `<div class="tools">${names.map(n => `<a class="btn main" href="${esc(url(n))}">${esc(url(n))}</a>`).join('')}</div>`}`;
  function form(d) {
    const n = U.names === null ? d.names.join(', ') : U.names;
    return `<section class="card set wide"><h2>${d.on ? 'Ändern' : 'Selbst holen und erneuern'}</h2><p>Der SC Manager holt sein Zertifikat von Let’s Encrypt und erneuert es rechtzeitig. Den Nachweis, dass dir die Domain gehört, trägt er kurz bei Cloudflare ein und löscht ihn wieder. Von außen muss er dafür nicht erreichbar sein.</p>
      <label class="fld"><span>Name</span><input id="c-names" data-cn="1" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="600" placeholder="manager.deine-domain.de" value="${esc(n)}"><small>Unter diesem Namen öffnest du den SC Manager. Mehrere trennst du mit einem Komma.</small></label>
      <label class="fld"><span>Token von Cloudflare</span><input id="c-token" type="password" autocomplete="off" maxlength="200"${d.token ? ' placeholder="Gespeichert. Leer lassen, um es zu behalten"' : ''}><small>Es wird nur auf diesem Rechner gespeichert und hier nie wieder angezeigt.</small></label>
      <h3>So bekommst du das Token</h3><ol class="rl"><li>Öffne bei Cloudflare <a href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noopener noreferrer">Mein Profil › API-Token</a> und wähle „Token erstellen“.</li><li>Nimm die Vorlage für das Bearbeiten von Zonen-DNS (Edit zone DNS).</li><li>Wähle bei den Zonen nur diese eine Domain aus. So kann das Token sonst nichts.</li></ol>
      <h3>Gut zu wissen</h3><ul class="rl"><li>Der Name steht danach in öffentlichen Listen aller Zertifikate. Nimm also keinen, der etwas über dich verrät.</li><li>In deinem Netz muss der Name auf diesen Rechner zeigen, zum Beispiel über einen Host-Override in Unbound.</li>${d.proxy ? '<li><b>Der SC Manager läuft hinter einem Proxy.</b> Mit eigenem Zertifikat spricht er nur noch https. Der Proxy muss ihn dann auch so ansprechen.</li>' : plain() ? '<li>Danach antwortet der SC Manager nur noch über https. Du meldest dich dort neu an.</li>' : ''}<li>Die Verbindung zu deinen Firewalls behält ihr eigenes Zertifikat.</li></ul>
      <button class="opt ck" role="checkbox" aria-checked="${U.agree}" data-a="cagree" data-v=""><b>Ich stimme den Bedingungen von Let’s Encrypt zu</b></button><p class="small"><a href="https://letsencrypt.org/repository/" target="_blank" rel="noopener noreferrer">Bedingungen ansehen</a></p>
      ${pw}${err()}<div class="tools foot">${b('cstart', 'Testen und holen', 'main')}${d.on ? b('cshut', 'Abbrechen') : ''}</div><p class="small">Zuerst läuft ein Test. Erst wenn er klappt, wird das echte Zertifikat geholt.</p></section>`;
  }
  function page() {
    const d = U.d;
    if (U.gone && U.sent) return `<section class="card"><h2>Umgeschaltet auf https</h2><p>Unter dieser Adresse antwortet der SC Manager nicht mehr. Das ist richtig, wenn das neue Zertifikat da ist.</p>${moved(d, d.names)}<p class="small mt">Öffnet sich dort nichts, zeigt der Name in deinem Netz noch nicht auf diesen Rechner.</p></section>`;
    if (!d) return `<p class="none">${esc(U.err || 'Wird geladen …')}</p>`;
    return now(d) + (d.busy ? `<section class="card" role="status"><h2>Zertifikat wird geholt</h2><p><b>${esc(d.step || 'Es geht los')} …</b></p><p class="small">Das dauert meist ein bis drei Minuten. Du kannst die Seite verlassen, es läuft weiter.</p></section>` : !d.on || U.edit ? form(d) : '');
  }
  async function load() {
    clearTimeout(U.timer);
    try { const was = U.d && U.d.busy, j = await Z.api('/api/cert'); U.d = j; U.gone = false; if (was && !j.busy && !j.error) { done(); Z.toast('Das Zertifikat ist da'); } }
    catch (e) { if (e instanceof TypeError || e.moved) { U.gone = plain(); if (!U.d) U.err = 'Die App antwortet gerade nicht.'; } else if (!U.d) U.err = e.message; }
    if (S.page === 'cert' && ((U.d && U.d.busy) || U.gone)) U.timer = setTimeout(async () => { if (S.page === 'cert' && !S.login) { await load(); Z.draw(); } }, 2000);
  }
  const done = () => { U.edit = U.off = false; U.err = ''; U.names = null; U.agree = false; };
  async function call(what, o) {
    if (U.wait) return;
    U.wait = true; U.err = '';
    try { U.d = await Z.api('/api/cert/' + what, o || {}); U.sent = true; if (what === 'off') { done(); Z.toast('Ausgeschaltet'); } if (what === 'start') { U.names = null; scrollTo(0, 0); } await load(); }
    catch (e) { U.err = e instanceof TypeError ? 'Die App antwortet gerade nicht.' : e.message; }
    U.wait = false;
  }
  const A = {cagree: () => { U.agree = !U.agree; }, cedit: () => { U.edit = true; U.err = ''; U.names = null; }, cask: () => { U.off = true; U.err = ''; }, cshut: done,
    cstart: () => call('start', {names: val('c-names'), token: val('c-token'), agree: U.agree, password: val('c-pw')}), cnow: () => call('now'), coff: () => call('off', {password: val('c-pw')})};
  document.addEventListener('input', e => { if (e.target.dataset && e.target.dataset.cn) U.names = e.target.value; });
  return {A, page, load, leave: () => { clearTimeout(U.timer); U.d = null; U.gone = U.sent = false; done(); }};
};
