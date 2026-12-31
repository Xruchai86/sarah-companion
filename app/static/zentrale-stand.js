/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The central, part three: says plainly what it can do today, what each firewall allows and what comes later. The steps above the list of firewalls
   lead from "coupled" to the first change; they go away with the first one or when the owner has had enough. When something new works, move it
   from NEXT / LATER to NOW. zentrale.js hands its helpers over. tests/e2e_zentrale.py */
window.ZentraleStand = Z => {
  'use strict';
  const {S, b, tag, RIGHT} = Z, KEY = 'zentrale.guide', SHORT = {view: 'Nur ansehen', propose: 'Vorschlagen', full: 'Ändern'};
  const NOW = [['Zustand sehen', 'Dienste, Vorfälle, Auslastung und Versionen aller Firewalls.', 'fw', 'see'],
    ['Entfernte Firewalls verbinden', 'Durch einen Tunnel, zum Beispiel mit WireGuard.', 'new', ''],
    ['Adressen und Webseiten sperren oder erlauben', 'Einmal eintragen, auf allen übernehmen. Mit Vergleich vorher und einem Weg zurück.', 'lists', 'lists'],
    ['Bedrohungslisten festlegen', 'Welche Listen gesperrt werden und welche Ausnahmen gelten.', 'lists', 'lists']];
  const NEXT = [['Regeln, Objekte und Schutzprofile', 'Deine Aliase und gemeinsame Richtlinien, einmal ändern und auf allen übernehmen.']];
  const LATER = [['Backups', 'Sichern, vergleichen und zurückspielen.'], ['ZFS-Snapshots', 'Anlegen und zurückschalten, wenn die Firewall auf ZFS läuft.'], ['Updates', 'OPNsense und SC Deck aktualisieren, zuerst auf einer Firewall.'],
    ['Übrige Bereiche von SC Deck', 'DNS-Schutz, Wächter, Zeitpläne und Wochenbericht.'], ['OPNsense selbst', 'DNS, DHCP und VPN.']];
  const act = () => ((S.d && S.d.fw) || []).filter(f => f.state === 'active' && f.last), right = f => RIGHT[(f.report || {}).right] ? f.report.right : 'view', can = f => ((f.report || {}).can || []).includes('lists');
  let gone = false; try { gone = localStorage.getItem(KEY) === 'off'; } catch (_e) { /* private mode */ }

  // ---------------------------------------------------------------- the steps to the first change
  function guide() {
    const A = act(); if (gone || !S.r || Z.tried()) return '';
    const st = !A.length ? 0 : !S.r.key ? 1 : !A.some(Z.usable) ? 2 : 3, some = A.some(f => right(f) !== 'view');
    const T = [['Firewall verbinden', 'Die Verbindung ist noch nicht fertig. Öffne die Firewall in der Liste, dort steht, was fehlt.', ''],
      ['Passwort festlegen', 'Bisher darf die Zentrale nur ansehen. Soll sie auch ändern, lege zuerst ein Freigabe-Passwort fest. Damit gibst du später jede Änderung frei.', b('go', 'Passwort festlegen', 'main', 'roll')],
      ['Auf der Firewall erlauben', !A.some(can) ? 'Dafür braucht die Firewall zuerst eine neuere Version von SC Deck. Bis dahin kann die Zentrale nur ansehen.'
        : some ? 'Die Firewall muss deinem Freigabe-Passwort noch zustimmen. Öffne dort <b>System › Zentrale</b>.' : 'Öffne auf der Firewall <b>System › Zentrale</b> und wähle, dass die Zentrale Änderungen vorschlagen oder übernehmen darf. Von hier aus geht das mit Absicht nicht.', ''],
      ['Erste Änderung verteilen', 'Trag etwas in eine Liste ein, zum Beispiel eine Webseite, die überall gesperrt sein soll. Danach vergleichst und verteilst du es unter Änderungen.', b('go', 'Zu den Listen', 'main', 'lists')]];
    return `<section class="card gd"><h2>Schritt ${st + 1} von 4: ${T[st][0]}</h2><ol class="stp">${T.map(([t], i) => `<li class="${i < st ? 'done' : i === st ? 'cur' : ''}"${i === st ? ' aria-current="step"' : ''}>${t}</li>`).join('')}</ol><p>${T[st][1]}</p><div class="tools">${T[st][2]}${b('go', 'Was schon geht', '', 'what')}${b('gdoff', 'Nicht mehr zeigen')}</div></section>`;
  }

  // ---------------------------------------------------------------- "Was schon geht"
  function what() {
    const A = act(), n = A.filter(Z.usable).length, where = w => w === 'see' ? '' : !A.length ? 'Noch ist keine Firewall verbunden.' : n === A.length ? 'Auf allen Firewalls erlaubt.' : n ? `Auf ${n} von ${A.length} Firewalls erlaubt.` : 'Noch auf keiner Firewall erlaubt.';
    const row = ([t, s, go, w], g) => `<div class="le"><span>${t}<small>${s}${w ? ' ' + where(w) : ''}</small></span>${go ? `<button class="btn sm" data-a="${go === 'new' ? 'new' : 'go'}" data-v="${go === 'new' ? '' : go}" aria-label="${t}: öffnen">Öffnen</button>` : tag(g)}</div>`, box = (h, p, R, g) => `<section class="card"><h2>${h}</h2><p>${p}</p><div class="les">${R.map(r => row(r, g)).join('')}</div></section>`;
    return box('Das geht heute', A.length && !n ? 'Ändern kann die Zentrale nur, was du auf der Firewall unter <b>System › Zentrale</b> erlaubst.' : 'Was die Zentrale ändern darf, legst du auf jeder Firewall unter <b>System › Zentrale</b> fest.', NOW) + box('Das kommt als Nächstes', 'Bis dahin änderst du es wie gewohnt auf der Firewall selbst.', NEXT, ['ask', 'Als Nächstes'])
      + box('Das ist geplant', 'In dieser Reihenfolge.', LATER, ['off', 'Geplant']);
  }

  // ---------------------------------------------------------------- one firewall
  const may = f => SHORT[right(f)];
  function rightBox(f) {
    const r = right(f), t = r === 'full' ? 'Gemeinsame Listen übernimmt diese Firewall, sobald du sie freigibst.' : r === 'propose' ? 'Schickst du eine Änderung, muss auf der Firewall jemand zustimmen.' : can(f) ? 'Soll sie auch ändern, erlaube es auf dieser Firewall unter <b>System › Zentrale</b>.' : 'Zum Ändern braucht diese Firewall zuerst eine neuere Version von SC Deck.';
    return `<h3>Das darf die Zentrale hier</h3><p><b>${RIGHT[r]}</b></p><p class="small">${t}</p>`;
  }
  return {P: {what}, A: {gdoff: () => { gone = true; try { localStorage.setItem(KEY, 'off'); } catch (_e) { /* private mode */ } Z.toast('Steht weiter unter „Was schon geht“'); }}, guide, may, right: rightBox};
};
