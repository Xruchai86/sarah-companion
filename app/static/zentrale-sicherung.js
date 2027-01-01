/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* "Sicherungen" (app/backups.py): the encrypted configurations the firewalls have sent, to download and to delete. Nobody can open them here: the password
   is set on the firewall and stays there. Bringing one back is a change like every other, on the page of the areas. zentrale.js hands its helpers over.
   tests/e2e_sicherung.py */
window.ZentraleSicherung = Z => {
  'use strict';
  const {S, esc, b, tag} = Z, U = {d: null, err: '', del: '', all: {}, timer: 0}, FEW = 5;
  const when = t => new Date(t * 1000).toLocaleString('de-DE', {weekday: 'short', day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit'});
  const size = n => n > 1048576 ? (n / 1048576).toLocaleString('de-DE', {maximumFractionDigits: 1}) + ' MB' : Math.ceil(n / 1024) + ' KB';
  const ask = (id, t) => `<div class="mt"><p>${t}</p><div class="tools">${b('sidrop', 'Löschen', 'main', id)}${b('sikeep', 'Doch nicht')}</div></div>`;
  function card(x) {
    const L = U.all[x.fw] ? x.rows : x.rows.slice(0, FEW), old = Date.now() / 1000 - x.rows[0].t > 8 * 86400, may = x.may > 2;
    return `<section class="card set wide" data-saves="${esc(x.fw)}"><div class="lh"><h2>${esc(x.name)}</h2>${tag(x.gone ? ['off', 'Nicht mehr verbunden'] : ['ok', x.rows.length === 1 ? '1 Sicherung' : x.rows.length + ' Sicherungen'])}</div>${old && !x.gone ? '<p class="small">Seit über einer Woche kam keine neue. Solange sich an der Konfiguration nichts ändert, ist das richtig.</p>' : ''}
      <div class="les mt">${L.map(r => `<div class="le"><span>${when(r.t)}<small>${esc([r.version, size(r.size)].filter(Boolean).join(', '))}</small></span>${may ? `<span class="tools"><a class="btn sm" href="/api/backups/${esc(x.fw)}/${esc(r.id)}" download>Herunterladen</a>${b('siask', 'Löschen', 'sm', x.fw + ':' + r.id)}</span>` : ''}</div>${U.del === x.fw + ':' + r.id ? ask(U.del, 'Diese Sicherung ist danach endgültig weg.') : ''}`).join('')}</div>
      ${x.rows.length > FEW && !U.all[x.fw] ? `<div class="tools">${b('simore', `Alle ${x.rows.length} zeigen`, 'sm', x.fw)}</div>` : ''}
      ${!x.gone ? `<div class="tools">${Z.may('a_z_backups_kept') ? b('go', 'Zurückspielen', '', 'a_z_backups_kept') : ''}</div>` : may ? (U.del === x.fw + ':' ? ask(U.del, 'Alle Sicherungen dieser Firewall sind danach endgültig weg.') : `<div class="tools">${b('siask', 'Alle löschen', 'sm', x.fw + ':')}</div>`) : ''}</section>`;
  }
  function page() {
    const d = U.d; if (!d) return `<p class="none">${esc(U.err || 'Wird geladen …')}</p>`;
    const have = d.list.map(x => x.fw), miss = ((S.d && S.d.fw) || []).filter(f => f.state === 'active' && !have.includes(f.id));
    return `${U.err ? `<p class="err" role="alert">${esc(U.err)}</p>` : ''}<p class="note">Jede Firewall verschlüsselt ihre Konfiguration selbst. Der SC Manager kann sie nicht öffnen und kennt das Kennwort nicht. Ohne das Kennwort sind die Sicherungen wertlos.</p>
      ${miss.length ? `<section class="card set wide"><h2>Noch ohne Sicherung</h2><p>${miss.map(f => esc(f.name)).join(', ')}</p><p class="small">Öffne auf der Firewall <b>System › SC Manager</b> und lege dort ein Kennwort für die Sicherungen fest. Danach kommt einmal am Tag eine, wenn sich etwas geändert hat.</p></section>` : ''}
      ${d.list.map(card).join('')}
      ${d.list.length ? '<section class="card set wide"><h2>Wenn eine Firewall ausfällt</h2><ol class="rl"><li>Installiere OPNsense auf dem neuen Gerät.</li><li>Lade hier die letzte Sicherung herunter.</li><li>Öffne in OPNsense <b>System › Konfiguration › Sicherungen</b>, wähle die Datei und gib das Kennwort ein.</li><li>Ordne die Anschlüsse zu, wenn das neue Gerät andere hat.</li><li>Installiere SC Deck. Deine Richtlinien warten dort als Entwurf.</li></ol></section>' : ''}`;
  }
  async function call(f) { try { U.d = await f(); U.err = ''; return true; } catch (e) { U.err = e instanceof TypeError ? 'Die App antwortet gerade nicht.' : e.message; return false; } }
  const A = {siask: v => { U.del = v; }, sikeep: () => { U.del = ''; }, simore: v => { U.all[v] = true; },
    async sidrop(v) { const [fw, id] = v.split(':'); if (await call(() => Z.api('/api/backups/drop', {fw, id}))) { U.del = ''; Z.toast('Gelöscht'); } }};
  return {A, P: {saves: page}, load: () => call(() => Z.api('/api/backups')), leave: () => { U.d = null; U.err = U.del = ''; U.all = {}; }};
};
