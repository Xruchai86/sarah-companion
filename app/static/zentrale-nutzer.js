/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The users of the SC Manager (app/users.py): the login with name, password and second factor, what a new user has to set up first, "Mein Zugang",
   and for the owner "Benutzer" and "Protokoll". What somebody may do is decided by the server for every single request; here it only decides what
   is worth showing. Passwords and codes are read from their fields when they are sent and never become part of the page's text.
   zentrale.js draws, asks the server and hands its helpers over. tests/e2e_nutzer.py */
window.ZentraleNutzer = Z => {
  'use strict';
  const {S, esc, b, tag, seg, ago, AREA} = Z, U = {me: null, name: '', code: false, err: '', at: '', two: null, codes: null, open: '', list: null, edit: null, sure: '', made: null, log: null, who: '', find: '', busy: false};
  const $ = i => document.getElementById(i), val = i => { const e = $(i); return e ? e.value : ''; }, areas = Object.keys(AREA);
  const LVL = ['Nichts', 'Ansehen', 'Vorbereiten', 'Freigeben'], HOME = ['Nichts', 'Ansehen', 'Handeln'];

  // ---------------------------------------------------------------- what may be shown
  const me = () => (S.d && S.d.me) || U.me, boss = () => { const m = me(); return !m || m.owner; };
  const area = a => (S.d && S.d.areas ? S.d.areas[a] || 0 : 3), any = n => areas.some(a => area(a) >= n), fwAny = n => ((S.d && S.d.fw) || []).some(f => f.may >= n), home = () => boss() ? 2 : Math.max(me().rights.home, S.d && S.d.asks ? 1 : 0);      /* asks: connected firewalls that show their state to this user */
  const releases = r => areas.some(a => r[a] >= 3) || Object.values(r.fw).some(v => v >= 3);
  /* pages of the menu: S.A.R.A.H. belongs to one firewall and has a right of its own */
  const PAGE = {cert: boss, ai: boss, sarah: boss, ways: () => boss() || fwAny(2), rules: () => boss() || fwAny(2), objs: () => boss() || fwAny(2), users: boss, log: boss, lists: () => boss() || any(1), roll: () => boss() || any(2), main: () => boss() || fwAny(2), saves: () => boss() || fwAny(1)};
  ['core', 'protect', 'incidents', 'probe', 'better', 'actions', 'threat', 'app', 'traffic', 'system', 'note', 'link'].forEach(p => { PAGE[p] = () => home() > 0; });
  PAGE.areas = PAGE.rules;
  const may = p => (String(p).startsWith('a_') ? PAGE.areas() : !PAGE[p] || PAGE[p]());

  // ---------------------------------------------------------------- pieces
  const err = at => (U.err && U.at === at ? `<p class="err" role="alert">${esc(U.err)}</p>` : ''), tools = t => `<div class="tools foot">${t}</div>`;
  const pw = (id, l, s = '', ac = 'current-password') => `<label class="fld"><span>${l}</span><input id="${id}" type="password" autocomplete="${ac}">${s ? `<small>${s}</small>` : ''}</label>`;
  const digits = id => `<label class="fld cd"><span>Code aus der App</span><input id="${id}" autocomplete="one-time-code" inputmode="numeric" maxlength="8" spellcheck="false"></label>`;
  const day = t => new Date(t * 1000).toLocaleString('de-DE', {weekday: 'short', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit'});
  const qr = q => `<svg class="qr" viewBox="-4 -4 ${q.n + 8} ${q.n + 8}" role="img" aria-label="QR-Code für die Authenticator-App"><path d="${esc(q.path)}"/></svg>`;
  const scan = s => `<p>Scanne das Bild mit einer Authenticator-App auf dem Handy. Sie zeigt danach alle 30 Sekunden einen neuen Code.</p>${qr(s.qr)}<div class="tools"><a class="btn sm" href="${esc(s.uri)}">Auf diesem Handy öffnen</a></div><p class="small">Geht das Scannen nicht, tippe diesen Schlüssel ein:</p><div class="code"><code>${esc(s.secret.replace(/(.{4})(?=.)/g, '$1 '))}</code></div>${digits('u-dig')}`;
  const rescue = C => `<p>Verlierst du das Handy, kommst du mit einem dieser Codes hinein. Jeder gilt einmal. Bewahre sie an einem sicheren Ort auf, nicht nur auf dem Handy. Sie werden nicht noch einmal gezeigt.</p><div class="rc" id="rc">${C.map(c => `<code>${esc(c)}</code>`).join('')}</div>`;

  // ---------------------------------------------------------------- the login
  const loginBox = () => `<form class="card set" id="login"><h2>Anmelden</h2><label class="fld"><span>Name</span><input id="u-name" data-un="name" autocomplete="username" autocapitalize="off" spellcheck="false" maxlength="40" value="${esc(U.name)}"><small>Als Inhaber kannst du das Feld leer lassen.</small></label>
    ${pw('pw', 'Passwort', 'Beim ersten Mal der Startcode vom Inhaber.')}${U.code ? `<label class="fld cd"><span>Code</span><input id="u-code" autocomplete="one-time-code" maxlength="20" spellcheck="false" autocapitalize="off"><small>Aus deiner Authenticator-App, oder einer deiner Rettungscodes.</small></label>` : ''}<p class="err" role="alert">${esc(U.at === 'login' ? U.err : '')}</p><div class="tools foot"><button class="btn main">Anmelden</button></div></form>`;
  async function login() {
    if (U.busy) return;
    const had = U.code; U.busy = true; U.err = ''; U.name = val('u-name').trim();
    try { await Z.api('/api/login', {name: U.name, password: val('pw'), code: U.code ? val('u-code') : ''}); Object.assign(U, {code: false, name: '', me: null, list: null, log: null, codes: null, two: null, made: null, edit: null, open: ''}); U.busy = false; Z.entered(); return; }
    catch (e) { if (e.kind === 'code') { U.code = true; U.err = had ? e.message : ''; } else { U.code = false; U.err = e.message; } U.at = 'login'; }
    U.busy = false; Z.draw(); const f = $(U.code ? 'u-code' : 'pw'); if (f) { f.focus(); f.select(); }
  }

  // ---------------------------------------------------------------- a new user: own password, second factor, rescue codes
  const STEPS = ['Eigenes Passwort', 'Zweiter Faktor', 'Rettungscodes'];
  function setup() {
    const m = U.me; if (!m) return '<p class="none">Wird geladen …</p>';
    const st = U.codes ? 2 : m.setup === 'password' ? 0 : 1, V = [
      () => `<h2>Willkommen, ${esc(m.name)}</h2><p>Leg zuerst dein eigenes Passwort fest. Der Startcode gilt danach nicht mehr.</p>${pw('u-new', 'Neues Passwort', 'Mindestens 10 Zeichen.', 'new-password')}${pw('u-two', 'Noch einmal', '', 'new-password')}${err('me')}${tools(b('ufirst', 'Weiter', 'main') + b('logout', 'Abmelden'))}`,
      () => `<h2>Zweiter Faktor</h2>${U.two ? scan(U.two) + err('me') + tools(b('uon', 'Weiter', 'main') + b('logout', 'Später')) : `<p>Zum Anmelden brauchst du außer dem Passwort einen Code von deinem Handy. So nützt ein gestohlenes Passwort allein nichts.</p>${err('me')}${tools(b('ubegin', 'Einrichten', 'main') + b('logout', 'Später'))}`}`,
      () => `<h2>Deine Rettungscodes</h2>${rescue(U.codes)}${tools(b('ukept', 'Ich habe sie aufbewahrt', 'main') + b('urcopy', 'Kopieren'))}`];
    return `<ol class="stp">${STEPS.map((t, i) => `<li class="${i < st ? 'done' : i === st ? 'cur' : ''}"${i === st ? ' aria-current="step"' : ''}>${t}</li>`).join('')}</ol><section class="card set">${V[st]()}</section>`;
  }

  // ---------------------------------------------------------------- "Mein Zugang"
  const row = (t, s, r) => `<div class="le"><span>${t}${s ? `<small>${s}</small>` : ''}</span>${r}</div>`;
  function rights(r, names) {      /* in words; names: the firewalls that may be named */
    const L = areas.filter(a => r[a]).map(a => `${AREA[a]}: ${LVL[r[a]]}`), F = Object.entries(r.fw).map(([i, v]) => { const f = names(i); return f ? `${esc(f.name)}: ${LVL[v]}` : ''; }).filter(Boolean);
    return L.concat(F, r.home ? [`S.A.R.A.H.: ${HOME[r.home]}`] : []);
  }
  function account() {
    const m = me(), o = U.open, form = (k, t, s, body, does, word) => o === k ? `<section class="card set"><h2>${t}</h2>${body}${err('me')}${tools(b(does, word, 'main') + b('ushut', 'Abbrechen'))}</section>` : `<section class="card"><div class="lh"><h2>${t}</h2></div>${s}</section>`;
    if (!m) return '<p class="none">Wird geladen …</p>';
    const R = m.owner ? [] : rights(m.rights, Z.fw), free = m.owner || releases(m.rights);
    return `<section class="card"><div class="lh"><h2>${esc(m.name)}</h2></div>${m.owner ? '<p>Du darfst alles und verwaltest die übrigen Benutzer.</p>' : `<p>${R.length ? 'Das darfst du:' : 'Der Inhaber hat dir noch kein Recht gegeben.'}</p>${R.length ? `<ul class="rl">${R.map(x => `<li>${x}</li>`).join('')}</ul>` : ''}`}${tools(b('logout', 'Abmelden'))}</section>
      ${m.owner ? '<section class="card"><h2>Passwort</h2><p>Dein Passwort steht in den Einstellungen des Containers, als <b>UI_PASSWORD</b>. Änderst du es dort, bist du überall abgemeldet.</p></section>'
        : form('pw', 'Passwort', `<p>Danach bist du auf allen anderen Geräten abgemeldet.</p>${tools(b('uform', 'Ändern', '', 'pw'))}`, pw('u-old', 'Bisheriges Passwort') + pw('u-new', 'Neues Passwort', 'Mindestens 10 Zeichen.', 'new-password') + pw('u-two', 'Noch einmal', '', 'new-password'), 'upw', 'Speichern')}
      ${U.codes ? `<section class="card set"><h2>Deine Rettungscodes</h2>${rescue(U.codes)}${tools(b('ukept', 'Ich habe sie aufbewahrt', 'main') + b('urcopy', 'Kopieren'))}</section>`
        : U.two ? `<section class="card set"><h2>Zweiter Faktor</h2>${scan(U.two)}${err('me')}${tools(b('uon', 'Einschalten', 'main') + b('ushut', 'Abbrechen'))}</section>`
        : !m.second ? form('two', 'Zweiter Faktor', `<p>Zum Anmelden brauchst du dann außer dem Passwort einen Code von deinem Handy. Das schützt dich, wenn jemand dein Passwort kennt.</p>${tools(b('uform', 'Einrichten', 'main', 'two'))}`, pw('u-pw', 'Dein Passwort'), 'ubegin', 'Weiter')
        : o === 'off' ? form('off', 'Zweiten Faktor ausschalten', '', '<p>Danach reicht zum Anmelden wieder das Passwort allein. Für ein neues Handy: ausschalten und gleich neu einrichten.</p>' + pw('u-pw', 'Dein Passwort'), 'uoff', 'Ausschalten')
        : form('rescue', 'Zweiter Faktor', `<p>Er ist eingeschaltet. Du hast noch ${m.rescue === 1 ? 'einen Rettungscode' : m.rescue + ' Rettungscodes'}.${m.owner ? '' : ' Für ein neues Handy gibt dir der Inhaber einen neuen Startcode.'}</p>${m.rescue < 3 ? '<p class="note mt">Erzeuge neue Rettungscodes, bevor dir die letzten ausgehen.</p>' : ''}${tools(b('uform', 'Neue Rettungscodes', m.rescue < 3 ? 'main' : '', 'rescue') + (m.owner ? b('uform', 'Ausschalten', '', 'off') : ''))}`, '<p>Die bisherigen Codes gelten danach nicht mehr.</p>' + pw('u-pw', 'Dein Passwort'), 'unew', 'Erzeugen')}
      ${!free || (S.d && S.d.off) ? '' : m.owner ? `<section class="card"><h2>Freigabe-Passwort</h2><p>Damit gibst du Änderungen auf den Firewalls frei. Es steht unter Änderungen.</p>${tools(b('go', 'Zu den Änderungen', '', 'roll'))}</section>`
        : !m.key ? '<section class="card"><h2>Freigabe-Passwort</h2><p>Zum Freigeben fehlt dir noch ein Freigabe-Code. Den erzeugt der Inhaber unter System › Benutzer.</p></section>'
        : form('rel', 'Freigabe-Passwort', m.key === 'code' ? `<p>Du hast einen Freigabe-Code bekommen. Leg damit dein eigenes Freigabe-Passwort fest.</p>${tools(b('uform', 'Festlegen', 'main', 'rel'))}` : `<p>Damit gibst du Änderungen auf den Firewalls frei.</p>${tools(b('uform', 'Ändern', '', 'rel'))}`,
          (m.key === 'code' ? pw('u-old', 'Freigabe-Code vom Inhaber', '', 'off') : pw('u-old', 'Bisheriges Freigabe-Passwort', '', 'off')) + pw('u-new', 'Neues Freigabe-Passwort', 'Mindestens 10 Zeichen. Nimm ein anderes als zum Anmelden.', 'new-password') + pw('u-two', 'Noch einmal', '', 'new-password'), 'urel', 'Speichern')}`;
  }

  // ---------------------------------------------------------------- "Benutzer"
  const now = () => Date.now() / 1000 + S.skew;
  const state = u => u.owner ? (u.second ? ['ok', 'Zwei Faktoren'] : ['warn', 'Nur Passwort']) : u.setup === 'password' ? (u.code_until > now() ? ['ask', 'Startcode offen'] : ['warn', 'Startcode abgelaufen']) : u.setup === 'second' ? ['ask', 'Zweiter Faktor fehlt'] : ['ok', 'Eingerichtet'];
  function people() {
    if (!U.list) return `<p class="none">${U.at === 'list' && U.err ? esc(U.err) : 'Wird geladen …'}</p>`;
    if (U.made) { const k = U.made.kind === 'grant'; return `<section class="card set"><h2>${k ? 'Freigabe-Code' : 'Startcode'} für ${esc(U.made.name)}</h2><p>${k ? 'Damit legt sich dieser Benutzer unter „Mein Zugang“ ein eigenes Freigabe-Passwort fest.' : 'Damit meldet sich dieser Benutzer das erste Mal an, mit seinem Namen und diesem Code als Passwort. Danach legt er ein eigenes Passwort und den zweiten Faktor fest.'}</p>
      <div class="code"><code id="ucode">${esc(U.made.code)}</code>${b('ucopy', 'Kopieren', 'sm')}</div><p>Er gilt bis ${day(U.made.until)} und nur einmal. Hier siehst du ihn nur jetzt.</p><p class="small mt">Gib ihn persönlich weiter oder am Telefon, am besten nicht zusammen mit der Adresse der App.</p>${tools(b('udone', 'Fertig', 'main'))}</section>`; }
    if (U.edit) return form();
    return `<div class="tools">${b('uadd', 'Benutzer hinzufügen', 'main')}</div><section class="card ul"><div class="les">${U.list.users.map(u => { const R = u.owner ? ['Darf alles'] : rights(u.rights, Z.fw);
      return `<div class="le"><span>${esc(u.name)}<small>${R.join(', ') || 'Noch keine Rechte'}</small><small>${u.seen ? 'Zuletzt angemeldet ' + ago(u.seen) : u.owner ? '' : 'Noch nie angemeldet'}</small></span>${tag(state(u))}<div class="tools">${u.owner ? b('go', 'Mein Zugang', 'sm', 'mine') : b('uedit', 'Bearbeiten', 'sm', u.id)}</div></div>`; }).join('')}</div></section>
      <p class="small">Was jemand getan hat, steht unter Protokoll. Jeder Benutzer außer dem Inhaber braucht einen zweiten Faktor.</p>`;
  }
  function form() {
    const e = U.edit, u = e.id && U.list.users.find(x => x.id === e.id), r = e.r, F = (S.d && S.d.fw) || [], one = Object.keys(r.fw).filter(i => Z.fw(i)), rest = F.filter(f => !r.fw[f.id] && r[f.area] < 3);
    const lv = (k, cur, l, W = LVL, from = 0) => `<div class="fld lv"><span>${l}</span>${seg('ulv', W.map((t, i) => [k + ' ' + i, t]).slice(from), k + ' ' + cur, l)}</div>`;
    const ask = pw('u-pw', 'Dein Passwort', 'Zum Bestätigen.');
    return `<section class="card set wide"><h2>${u ? esc(u.name) : 'Neuer Benutzer'}</h2><label class="fld"><span>Name</span><input id="u-en" data-un="edit" maxlength="40" autocomplete="off" value="${esc(e.name)}"></label>
      <h3>Rechte je Bereich</h3><p class="small"><b>Ansehen:</b> Zustand und Listen sehen. <b>Vorbereiten:</b> Listen ändern, vergleichen, Entwürfe schreiben. <b>Freigeben:</b> auf den Firewalls übernehmen, Firewalls hinzufügen und entfernen.</p>
      ${areas.map(a => lv(a, r[a], AREA[a])).join('')}
      <h3>Einzelne Firewalls</h3><p class="small">Zusätzlich zum Recht für den Bereich.</p>${one.map(i => `<div class="lf">${lv('fw:' + i, r.fw[i], esc(Z.fw(i).name), LVL)}</div>`).join('')}
      ${rest.length ? `<label class="fld"><span>Firewall dazunehmen</span><select id="u-fw" data-uf="1"><option value="">Auswählen</option>${rest.map(f => `<option value="${f.id}">${esc(f.name)}</option>`).join('')}</select></label>` : one.length ? '' : '<p class="small mt">Es gibt keine Firewall, die nicht schon freigegeben ist.</p>'}
      <h3>S.A.R.A.H.</h3><p class="small">Gilt für die Firewall, auf die S.A.R.A.H. schaut: Kern, Vorfälle, Monitor und Schutz. <b>Dort stehen Gerätenamen und besuchte Adressen.</b> Handeln heißt auch: Vorschläge annehmen und Geräte sperren.</p>${lv('home', r.home, 'S.A.R.A.H.', HOME)}
      ${ask}${err('edit')}${tools(b('usave', u ? 'Speichern' : 'Anlegen', 'main') + b('ushut', 'Abbrechen'))}</section>
      ${!u ? '' : `<section class="card set wide"><h2>Zugang</h2>${releases(u.rights) ? row('Freigabe-Passwort', u.key === 'own' ? 'Festgelegt' : u.key === 'code' ? 'Der Freigabe-Code ist noch nicht eingelöst' : U.list.keys ? 'Fehlt noch. Ohne kann dieser Benutzer nichts freigeben' : 'Leg zuerst unter Änderungen dein eigenes fest', U.list.keys && e.sub !== 'grant' ? b('usub', u.key ? 'Neuer Freigabe-Code' : 'Freigabe-Code erzeugen', 'sm' + (u.key ? '' : ' main'), 'grant') : '') : ''}
      ${e.sub === 'grant' ? `${pw('u-rel', 'Dein Freigabe-Passwort', '', 'off')}${pw('u-pw2', 'Dein Passwort', 'Das zum Anmelden.')}${err('sub')}${tools(b('ugrant', 'Erzeugen', 'main', u.id) + b('usub', 'Abbrechen'))}` : ''}
      ${row('Neu starten', 'Bei vergessenem Passwort oder neuem Handy. Passwort, zweiter Faktor und Freigabe-Passwort werden gelöscht', e.sub === 'restart' ? '' : b('usub', 'Neuer Startcode', 'sm', 'restart'))}
      ${e.sub === 'restart' ? `${pw('u-pw2', 'Dein Passwort')}${err('sub')}${tools(b('urestart', 'Startcode erzeugen', 'main', u.id) + b('usub', 'Abbrechen'))}` : ''}
      ${row('Entfernen', 'Der Benutzer ist sofort abgemeldet. Seine Einträge im Protokoll bleiben', e.sub === 'remove' ? '' : b('usub', 'Entfernen', 'sm', 'remove'))}
      ${e.sub === 'remove' ? `${pw('u-pw2', 'Dein Passwort')}${err('sub')}${tools(b('uremove', 'Ja, entfernen', 'main', u.id) + b('usub', 'Abbrechen'))}` : ''}</section>`}`;
  }

  // ---------------------------------------------------------------- "Protokoll"
  function journal() {
    if (!U.log) return `<p class="none">${U.at === 'log' && U.err ? esc(U.err) : 'Wird geladen …'}</p>`;
    const q = U.find.toLowerCase(), N = [...new Map(U.log.filter(e => e.u).map(e => [e.u, e.n])).entries()], L = U.log.filter(e => (!U.who || e.u === U.who) && (!q || [e.n, e.w, e.d, e.ip].join(' ').toLowerCase().includes(q))), show = L.slice(0, U.all ? 300 : 60);
    return `<p class="note">Hier steht, wer im SC Manager was getan hat. Die Einträge lassen sich hier nicht ändern oder löschen.</p><div class="pair uf"><label class="fld"><span>Benutzer</span><select id="u-who" data-uw="1"><option value="">Alle</option>${N.map(([i, n]) => `<option value="${esc(i)}"${U.who === i ? ' selected' : ''}>${esc(n)}</option>`).join('')}</select></label><label class="fld"><span>Suchen</span><input id="u-find" data-un="find" autocomplete="off" value="${esc(U.find)}"></label></div>
      <section class="card ul"><div class="les">${show.map(e => `<div class="le${e.bad ? ' no' : ''}"><time>${day(e.t)}</time><span>${esc(e.w)}${e.d ? `<small>${esc(e.d)}</small>` : ''}</span><small class="by">${esc(e.n) || 'Unbekannt'}${e.ip ? `, ${esc(e.ip)}` : ''}</small></div>`).join('') || '<p class="none">Dazu gibt es keinen Eintrag.</p>'}</div>${L.length > show.length ? tools(b('uall', `Alle ${L.length} zeigen`, 'sm')) : ''}</section>`;
  }

  // ---------------------------------------------------------------- doing
  async function ask(path, o, at) {      /* -> the answer or null with U.err set */
    if (U.busy) return null;
    U.busy = true; U.err = ''; U.at = at;
    try { return await Z.api(path, o); } catch (e) { U.err = e.message === 'login' || e.message === 'setup' ? '' : e.message; return null; } finally { U.busy = false; }
  }
  const mine_ = j => { U.me = j.me.user; if (S.d) S.d.me = U.me; };
  async function own(what, o) { const j = await ask('/api/account/' + what, o, 'me'); if (j) mine_(j); return j; }
  const twice = at => { if (val('u-new') === val('u-two')) return true; U.err = 'Die beiden neuen Passwörter sind nicht gleich.'; U.at = at; return false; };
  async function users(what, o, at) { const j = await ask('/api/users/' + what, o, at); if (j) { U.list = j; if (j.made) U.made = Object.assign({kind: what}, j.made); scrollTo(0, 0); } return j; }
  async function load(page) {      /* what these pages need beyond the state of the firewalls */
    const at = page === 'users' && !U.edit ? 'list' : page === 'log' ? 'log' : ''; if (!at || !boss()) return;
    try { const j = await Z.api(at === 'log' ? '/api/protokoll' : '/api/users'); if (S.page !== page) return; if (at === 'log') U.log = j.entries; else U.list = j; } catch (e) { if (!U.err) { U.err = e instanceof TypeError ? 'Die App antwortet gerade nicht.' : e.message; U.at = at; } }
  }
  const copy = (t, i) => navigator.clipboard ? navigator.clipboard.writeText(t).then(() => Z.toast('Kopiert')).catch(() => mark(i)) : mark(i);
  const mark = i => { const r = document.createRange(); r.selectNodeContents($(i)); const s = getSelection(); s.removeAllRanges(); s.addRange(r); let ok = false; try { ok = document.execCommand('copy'); } catch (_e) { /* then by hand */ } Z.toast(ok ? 'Kopiert' : 'Markiert, jetzt kopieren'); };
  const A = {
    async logout() { try { await Z.api('/api/logout', {}); } catch (_e) { /* the cookie is gone or the app does not answer */ } try { localStorage.removeItem('sarah.last'); } catch (_e) { /* private mode */ } location.replace('/'); },
    async ufirst() { if (twice('me')) await own('password', {new: val('u-new')}); }, async ubegin() { const j = await own('second', {password: val('u-pw')}); if (j) { U.two = j; U.open = ''; } },
    async uon() { const j = await own('secondon', {code: val('u-dig')}); if (j) { U.codes = j.codes; U.two = null; } }, ukept: () => { U.codes = null; if (S.setup) { S.setup = false; Z.entered(); } }, urcopy: () => copy(U.codes.join('\n'), 'rc'),
    uform: k => { U.open = k; U.err = ''; }, ushut: () => { U.open = ''; U.two = null; U.edit = null; U.err = ''; }, uall: () => { U.all = true; },
    async upw() { if (twice('me') && await own('password', {password: val('u-old'), new: val('u-new')})) { U.open = ''; Z.toast('Passwort geändert'); } },
    async urel() { if (twice('me') && await own('release', {old: val('u-old'), new: val('u-new')})) { U.open = ''; Z.toast('Freigabe-Passwort festgelegt'); } },
    async uoff() { if (await own('secondoff', {password: val('u-pw')})) { U.open = ''; Z.toast('Zweiter Faktor ausgeschaltet'); } }, async unew() { const j = await own('rescue', {password: val('u-pw')}); if (j) { U.codes = j.codes; U.open = ''; } },
    uadd: () => { U.err = ''; U.edit = {id: '', name: '', r: {own: 0, family: 0, client: 0, home: 0, fw: {}}, sub: ''}; scrollTo(0, 0); }, uedit: i => { const u = U.list.users.find(x => x.id === i); U.err = ''; U.edit = {id: i, name: u.name, r: JSON.parse(JSON.stringify(u.rights)), sub: ''}; scrollTo(0, 0); },
    ulv: v => { const i = v.lastIndexOf(' '), k = v.slice(0, i), n = +v.slice(i + 1), r = U.edit.r; if (k.startsWith('fw:')) { if (n) r.fw[k.slice(3)] = n; else delete r.fw[k.slice(3)]; } else r[k] = n; },
    async usave() { const e = U.edit; if (await users(e.id ? 'change' : 'add', {id: e.id, name: e.name, rights: e.r, password: val('u-pw')}, 'edit')) { U.edit = null; if (e.id) Z.toast('Gespeichert'); } },
    usub: k => { U.edit.sub = k; U.err = ''; }, async ugrant(i) { if (await users('grant', {id: i, release: val('u-rel'), password: val('u-pw2')}, 'sub')) U.edit = null; }, async urestart(i) { if (await users('restart', {id: i, password: val('u-pw2')}, 'sub')) U.edit = null; },
    async uremove(i) { if (await users('remove', {id: i, password: val('u-pw2')}, 'sub')) { U.edit = null; Z.toast('Entfernt'); } }, udone: () => { U.made = null; }, ucopy: () => copy(U.made.code, 'ucode')
  };
  document.addEventListener('input', e => { const k = e.target.dataset && e.target.dataset.un; if (k === 'name') U.name = e.target.value; else if (k === 'edit') U.edit.name = e.target.value; else if (k === 'find') { U.find = e.target.value; Z.draw(); } });
  document.addEventListener('change', e => { const d = e.target.dataset || {}; if (d.uf && e.target.value) { U.edit.r.fw[e.target.value] = 1; Z.draw(); } else if (d.uw) { U.who = e.target.value; Z.draw(); } });
  document.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.id === 'u-dig') { const m = e.target.closest('section').querySelector('.btn.main'); if (m) m.click(); } });
  const sub = p => p === 'users' && U.list ? (U.list.users.length === 1 ? 'Bisher nur du' : U.list.users.length + ' Benutzer') : p === 'mine' && me() ? 'Angemeldet als ' + me().name : '';
  /* badge: the own access is not finished */
  const open = () => { const m = me(); return m && !m.owner && m.key === 'code' ? 1 : 0; };
  return {P: {users: people, mine: account, log: journal}, A, loginBox, login, setup, load, may, boss, area, any, home, releases, me, sub, open, U, leave: () => { U.edit = U.made = U.two = U.codes = U.list = U.log = null; U.open = U.err = U.find = U.who = ''; U.all = false; }};
};
