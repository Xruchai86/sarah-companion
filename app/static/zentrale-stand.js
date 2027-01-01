/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The central, part three: says plainly what it can do today, what each firewall allows and what stays there. The steps above the list of firewalls
   lead from "coupled" to the first change; they go away with the first one or when the owner has had enough. When something new works, add it
   to NOW. zentrale.js hands its helpers over. tests/e2e_zentrale.py */
window.ZentraleStand = Z => {
  'use strict';
  const {S, b, tag, RIGHT} = Z, KEY = 'zentrale.guide', SHORT = {view: 'Nur ansehen', propose: 'Vorschlagen', full: 'Ändern'};
  const NOW = [['Zustand sehen', 'Dienste, Vorfälle, Auslastung und Versionen aller Firewalls.', 'fw', 'see'],
    ['Entfernte Firewalls verbinden', 'Durch einen Tunnel, zum Beispiel mit WireGuard.', 'new', ''],
    ['Adressen und Webseiten sperren oder erlauben', 'Einmal eintragen, auf allen übernehmen. Mit Vergleich vorher und einem Weg zurück.', 'lists', 'lists'],
    ['Bedrohungslisten festlegen', 'Welche Listen gesperrt werden und welche Ausnahmen gelten.', 'lists', 'lists'],
    ['Eine Firewall wie die andere einrichten', 'Regeln, Aliase und Schutzprofile einer Firewall als Vorlage, angepasst an Interfaces und Netze der neuen.', 'main', 'lists'],
    ['Einzelne Regeln und Objekte bearbeiten', 'Anlegen, ändern, verschieben und löschen, für eine Firewall oder für mehrere.', 'rules', 'lists'],
    ['Mehrere Benutzer', 'Jeder mit eigenen Rechten, zweitem Faktor und einem Protokoll, wer was getan hat.', 'users', ''],
    ['Alle übrigen Einstellungen', 'VLANs, DNS, DHCP, VPN, Wächter, Schutzprofile und alles andere aus OPNsense und SC Deck.', 'areas', 'areas'],
    ['Updates, Plugins und Snapshots', 'Suchen, installieren und zurückschalten, für jede Firewall einzeln.', 'areas', 'areas'],
    ['Sicherungen', 'Verschlüsselt hier aufheben, herunterladen und zurückspielen.', 'saves', 'areas'],
    ['Wege zwischen Standorten', 'Ein Gerät erreicht genau ein Gerät an einem anderen Standort, durch den Tunnel.', 'ways', 'ways'],
    ['S.A.R.A.H. für alle', 'Einmal hier eingestellt, gilt sie auf jeder Firewall, die das gewählt hat. Auch was sie darf und wann sie nachsieht.', 'sarah', ''],
    ['Eigene KI', 'S.A.R.A.H. fragt ein Modell deiner Wahl, auch an einem anderen Standort. Mit Ersatz und Vergleich.', 'ai', ''],
    ['Eigenes Zertifikat', 'Für https, von Let’s Encrypt über Cloudflare. Es wird von selbst erneuert.', 'cert', '']];
  const STAY = [['Was der SC Manager darf', 'Sonst könnte er sich selbst mehr erlauben.'], ['Was S.A.R.A.H. selbst tun darf', 'Aus demselben Grund.'], ['Das Kennwort der Sicherungen', 'So kann hier niemand sie öffnen.'],
    ['Die erste Einrichtung und der erste Aufbau eines Clusters', 'Vorher gibt es noch keine Verbindung, und die Datei für den Cluster enthält alle Schlüssel.']];
  const act = () => ((S.d && S.d.fw) || []).filter(f => f.state === 'active' && f.last), allow = f => (f.report || {}).allow || {}, AREAS = {lists: 'Gemeinsame Listen', edit: 'Einzelne Regeln und Objekte', main: 'Main-Profil', ways: 'Wege zwischen Standorten'}, whole = f => (f.report || {}).managed === 'full', can = f => ((f.report || {}).can || []).includes('lists');
  let gone = false; try { gone = localStorage.getItem(KEY) === 'off'; } catch (_e) { /* private mode */ }

  // ---------------------------------------------------------------- the steps to the first change
  function guide() {
    const A = act(); if (gone || !Z.boss() || !S.r || Z.tried()) return '';
    const st = !A.length ? 0 : !S.r.key ? 1 : !A.some(Z.usable) ? 2 : 3, some = A.some(f => allow(f).lists);
    const T = [['Firewall verbinden', 'Die Verbindung ist noch nicht fertig. Öffne die Firewall in der Liste, dort steht, was fehlt.', ''],
      ['Passwort festlegen', 'Bisher darf der SC Manager nur ansehen. Soll er auch ändern, lege zuerst ein Freigabe-Passwort fest. Damit gibst du später jede Änderung frei.', b('go', 'Passwort festlegen', 'main', 'roll')],
      ['Auf der Firewall erlauben', !A.some(can) ? 'Dafür braucht die Firewall zuerst eine neuere Version von SC Deck. Bis dahin kann der SC Manager nur ansehen.'
        : some ? 'Die Firewall muss deinem Freigabe-Passwort noch zustimmen. Öffne dort <b>System › SC Manager</b>.' : 'Öffne auf der Firewall <b>System › SC Manager</b> und wähle, dass der SC Manager Änderungen vorschlagen oder übernehmen darf. Von hier aus geht das mit Absicht nicht.', ''],
      ['Erste Änderung verteilen', 'Trag etwas in eine Liste ein, zum Beispiel eine Webseite, die überall gesperrt sein soll. Danach vergleichst und verteilst du es unter Änderungen.', b('go', 'Zu den Listen', 'main', 'lists')]];
    return `<section class="card gd"><h2>Schritt ${st + 1} von 4: ${T[st][0]}</h2><ol class="stp">${T.map(([t], i) => `<li class="${i < st ? 'done' : i === st ? 'cur' : ''}"${i === st ? ' aria-current="step"' : ''}>${t}</li>`).join('')}</ol><p>${T[st][1]}</p><div class="tools">${T[st][2]}${b('go', 'Was schon geht', '', 'what')}${b('gdoff', 'Nicht mehr zeigen')}</div></section>`;
  }

  // ---------------------------------------------------------------- "Was schon geht"
  function what() {
    const A = act(), n = A.filter(Z.usable).length, where = w => w === 'see' ? '' : !A.length ? 'Noch ist keine Firewall verbunden.' : n === A.length ? 'Auf allen Firewalls erlaubt.' : n ? `Auf ${n} von ${A.length} Firewalls erlaubt.` : 'Noch auf keiner Firewall erlaubt.';
    const row = ([t, s, go, w], g) => `<div class="le"><span>${t}<small>${s}${w ? ' ' + where(w) : ''}</small></span>${go && (go === 'new' ? Z.can() : Z.may(go)) ? `<button class="btn sm" data-a="${go === 'new' ? 'new' : 'go'}" data-v="${go === 'new' ? '' : go}" aria-label="${t}: öffnen">Öffnen</button>` : g ? tag(g) : ''}</div>`, box = (h, p, R, g) => `<section class="card"><h2>${h}</h2><p>${p}</p><div class="les">${R.map(r => row(r, g)).join('')}</div></section>`;
    return box('Das geht heute', A.length && !n ? 'Ändern kann der SC Manager nur, was du auf der Firewall unter <b>System › SC Manager</b> erlaubst.' : 'Was der SC Manager ändern darf, legst du auf jeder Firewall unter <b>System › SC Manager</b> fest.', NOW)
      + box('Das bleibt an der Firewall', 'Mit Absicht, es schützt dich. Alles andere geht von hier.', STAY, ['off', 'Vor Ort']);
  }

  // ---------------------------------------------------------------- one firewall
  const may = f => { if (whole(f)) return 'Vollständig verwaltet'; const L = Object.values(allow(f)); return SHORT[!L.length ? 'view' : L.includes('full') ? 'full' : 'propose']; };
  function rightBox(f) {
    const M = allow(f), more = Object.keys(AREAS).some(a => !M[a]), t = !can(f) ? 'Zum Ändern braucht diese Firewall zuerst eine neuere Version von SC Deck.' : more ? 'Mehr erlaubst du nur auf dieser Firewall, unter <b>System › SC Manager</b>.' : '';
    if (whole(f)) return '<h3>Das darf der SC Manager hier</h3><p><b>Vollständig verwaltet</b></p><p class="small">Er darf alles ändern, auch in Bereichen, die spätere Versionen mitbringen. Weniger erlaubst du nur auf dieser Firewall, unter <b>System › SC Manager</b>.</p>';
    const rest = Object.keys(Z.areas || {}).filter(a => M[a]);
    return `<h3>Das darf der SC Manager hier</h3><div class="les">${Object.entries(AREAS).map(([a, n]) => `<div class="le"><span>${n}</span><b>${RIGHT[M[a]] || RIGHT.view}</b></div>`).join('')}${rest.map(a => `<div class="le"><span>${Z.areas[a]}</span><b>${RIGHT[M[a]]}</b></div>`).join('')}</div>${t ? `<p class="small">${t}</p>` : ''}`;
  }
  return {P: {what}, A: {gdoff: () => { gone = true; try { localStorage.setItem(KEY, 'off'); } catch (_e) { /* private mode */ } Z.toast('Steht weiter unter „Was schon geht“'); }}, guide, may, right: rightBox};
};
