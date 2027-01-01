/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The central: writing rules (app/draft.py). The rules that would go to one firewall as a list in their order, and the form for one rule or one alias.
   What can be chosen comes from that firewall: its zones, interfaces and objects with the setup, its devices, aliases and applications while the form is
   open. Nothing here goes anywhere: it is saved as a draft with the setup (zentrale-main.js), which hands its helpers over. tests/e2e_main.py */
/* words for what a rule names; V.f: the firewall (names, devs, there = its interfaces, ifs = those of the template) */
window.ZentraleWorte = (V, esc) => {
  'use strict';
  function word(x, side) {
    const f = V.f, I = side === 'was' ? f.ifs : f.there, ifn = k => { const i = I.find(y => y.key === k); return i ? i.name : k; }, [k, ...r] = String(x).split(':'), v = r.join(':');
    let m; if (x === 'any') return 'alles'; if (x === 'all') return 'alle Zonen'; if (x === 'self') return 'die Firewall selbst';
    if ((m = /^(?:alias:)?__([A-Za-z0-9]+)_network$/.exec(x))) return 'Netz von ' + ifn(m[1]);
    if (k === 'alias') return 'Alias ' + v; if (k === 'ifnet') return 'Netz von ' + ifn(v); if (k === 'ifaddr') return 'Adresse der Firewall in ' + ifn(v); if (k === 'dev') return f.devs[v] || v;
    if (k === 'own') return 'eigene Adresse der Firewall'; if (x === 'vpn:') return 'Netz hinter einem Tunnel'; if (x === 'vpn:known') return 'Bekannte VPN-Server';
    return f.names[side][x] || x;
  }
  const words = (L, side) => (L || ['any']).map(x => word(x, side)).join(', ');
  const half = (r, k, side) => { const z = words(r[k + '_zones'], side), a = r[k] && r[k].join() !== 'any' ? (r[k + '_not'] ? 'alles außer ' : '') + words(r[k], side) : ''; return a ? `${z} (${a})` : z; };
  const path = (r, side) => esc(`${half(r, 'src', side)} → ${half(r, 'dst', side)}`);
  return {word, path};
};
window.ZentraleRegeln = Z => {
  'use strict';
  const {V, esc, b, tag, opt, n1, word, path, change} = Z, own = Z.own, on = Z.on || (() => true), $ = i => document.getElementById(i), any = L => !(L || []).length || L[0] === 'any';
  const ACT = {allow: ['ok', 'Erlaubt'], deny: ['bad', 'Sperrt'], reject: ['bad', 'Lehnt ab']}, DAYS = ['Mo', 'Di', 'Mi', 'Do', 'Fr', 'Sa', 'So'];
  /* ports: IANA's list, as in the plugin (atlas/k2edit.js). A rule stores the ports, never the name */
  const READY = [['Web', 'tcp:80,443'], ['HTTPS', 'tcp:443'], ['DNS', 'tcpudp:53'], ['Ping', 'icmp'], ['Ping (IPv6)', 'icmp6'], ['NTP (Uhrzeit)', 'udp:123'], ['E-Mail', 'tcp:25,465,587,993,995'], ['SSH', 'tcp:22'], ['Windows-Freigaben (SMB)', 'tcp:445'], ['Remotedesktop (RDP)', 'tcp:3389'],
    ['Drucken', 'tcp:631,9100'], ['QUIC (HTTP/3)', 'udp:443'], ['DNS über TLS', 'tcp:853'], ['FTP', 'tcp:21'], ['LDAP', 'tcpudp:389'], ['LDAPS', 'tcp:636'], ['SNMP', 'udp:161'], ['Syslog', 'udp:514'], ['VNC', 'tcp:5900'], ['WireGuard', 'udp:51820'], ['OpenVPN', 'tcpudp:1194'], ['IPsec', 'udp:500,4500'],
    ['SIP (Telefonie)', 'tcpudp:5060,5061'], ['mDNS', 'udp:5353'], ['MQTT', 'tcp:1883'], ['MQTT über TLS', 'tcp:8883'], ['Home Assistant', 'tcp:8123'], ['Google Cast', 'tcp:8008,8009'], ['AirPlay', 'tcp:7000'], ['RTSP (Kameras)', 'tcp:554'], ['Plex', 'tcp:32400'], ['MySQL, MariaDB', 'tcp:3306'], ['PostgreSQL', 'tcp:5432']];
  const CAT = {streaming: 'Streaming', social: 'Soziale Netzwerke', messaging: 'Messenger', video_call: 'Videokonferenz', gaming: 'Spiele', cloud_storage: 'Cloud-Speicher', office: 'Büro', update: 'Updates', search: 'Suche', news: 'Nachrichten', shopping: 'Einkaufen', ads_tracking: 'Werbung und Tracking', smart_home: 'Smart Home',
    remote_access: 'Fernzugriff', vpn: 'VPN', tunnel: 'Tunnel', anonymizer: 'Anonymisierer', file_sharing: 'Dateitausch', crypto_mining: 'Krypto-Mining', dev: 'Entwicklung', mail: 'E-Mail', os_services: 'Betriebssystem-Dienste', cdn: 'CDN', nas: 'NAS'}, catName = c => CAT[c] || c.replace(/_/g, ' ');
  const ALIAS = {host: ['Adressen und Namen', 'Eine IP-Adresse oder ein Name je Zeile, zum Beispiel 10.0.5.20 oder server.example.com'], network: ['Netze', 'Ein Netz je Zeile, zum Beispiel 10.0.5.0/24'], urltable: ['Liste aus dem Internet', 'Die Adresse der Liste, zum Beispiel https://example.com/liste.txt. Die Firewall holt sie täglich.'], geoip: ['Länder', 'Zwei Buchstaben je Land, zum Beispiel RU KP']};
  const TYPE = Object.assign(Object.fromEntries(Object.entries(ALIAS).map(([k, v]) => [k, v[0]])), {networkgroup: 'Netzgruppe', port: 'Ports', external: 'Von einem Programm gefüllt', mac: 'MAC-Adressen', asn: 'Netze eines Anbieters', urljson: 'Liste aus dem Internet', dynipv6host: 'Dynamische IPv6', authgroup: 'Benutzergruppe'});
  const BAD = {zone: 'Die Zone {d} gibt es dort nicht', name: '{d} gibt es dort nicht', alone: '„Alles“ und „die Firewall selbst“ stehen immer allein', self_zone: 'Ist die Firewall selbst das Ziel, geht keine Zielzone dazu', self_apps: 'Anwendungen gehen nicht, wenn die Firewall selbst das Ziel ist', service: '{d} ist kein gültiger Dienst',
    app: 'Die Anwendung {d} gibt es nicht', prof: 'Das Schutzprofil {d} gibt es dort nicht', alias_name: 'Der Name darf nur Buchstaben, Ziffern und _ enthalten und höchstens 31 Zeichen lang sein', alias_there: 'Einen Alias {d} gibt es dort schon', alias_touched: 'Der Alias {d} wurde dort geändert. Speichere ihn unter einem anderen Namen', alias_empty: 'Der Alias {d} ist leer', alias_line: 'Diese Zeile passt nicht: {d}',
    used: 'Wird noch gebraucht: {d}', noname: 'Der Name fehlt', empty: 'Es steht nichts darin', line: 'Diese Zeile passt nicht: {d}', alias_left: 'Dieser Alias lässt sich nur auf der Firewall ändern'};
  const said = ([c, d], side = 'now') => esc((BAD[c] || c).replace('{d}', d ? word(d, side) : ''));
  const list = (V.pickOf = () => (V.pick && V.pick.id === V.id ? V.pick : {devs: [], apps: [], aliases: [], outside: []}));

  // ---------------------------------------------------------------- names
  const appN = a => a.startsWith('cat:') ? 'Kategorie ' + catName(a.slice(4)) : (list().apps.find(x => x[0] === a) || [])[1] || a;
  const svcN = s => { const r = READY.find(x => x[1] === s), n = V.f.names.now[s]; if (n) return n; if (r) return `${r[0]}${/^icmp/.test(s) ? '' : ` (${ports(s)})`}`; return ports(s); };
  const ports = s => { const [p, x] = s.split(':'); return `${{tcp: 'TCP', udp: 'UDP', tcpudp: 'TCP und UDP'}[p] || p.toUpperCase()}${x ? ' ' + x.replace(/,/g, ', ') : ''}`; };
  const zoneN = z => z === 'any' ? 'Alle Zonen' : z === 'all' ? 'Alle Zonen und das Internet' : V.f.names.now[z] || z;
  const devN = m => (V.e && V.e.devs && V.e.devs[m]) || V.f.devs[m] || (list().devs.find(x => x[0] === m) || [])[1] || m;
  const token = x => x.startsWith('dev:') ? devN(x.slice(4)) : word(x, 'now');
  const extra = p => [!any(p.services) && p.services.map(svcN).join(', '), (p.apps || []).length && p.apps.map(appN).join(', '), p.prof && 'Schutzprofil ' + Object.values(p.prof).join(', '), (p.times || []).length && p.times.map(when).join(' und ')].filter(Boolean).join(' · ');
  const when = w => `${w.days.length === 7 ? 'täglich' : w.days.map(d => DAYS[d]).join(', ')} ${w.from} bis ${w.to}`;

  // ---------------------------------------------------------------- the rules in their order
  const groups = () => { const G = []; V.f.list.forEach(r => { const g = G[G.length - 1]; if (g && g[0] === r.p.section) g[1].push(r); else G.push([r.p.section, [r]]); }); return G; };
  function row(r, n, L) {
    const p = r.p, m = r.mid && V.f.items.find(i => i.kind === 'rule' && i.id === r.mid && i.ok), now = path(p, 'now'), was = m && r.how === 'main' ? path(m.was, 'was') : '', gone = m && (m.gone || []).length ? `<br>Ohne: ${esc(m.gone.map(g => g[1]).join(', '))}` : '', nm = esc(p.name || r.id), x = extra(p);
    return `<div class="le mw rr"><span>${nm}${r.how === 'new' ? '<em>Eigene</em>' : r.how === 'edit' ? '<em>Angepasst</em>' : ''}${p.enabled === false ? '<em>Aus</em>' : ''}<small>${was && was !== now ? `<i>Main:</i> ${was}<br><i>Hier:</i> ${now}` : now}${x ? `<br>${esc(x)}` : ''}${gone}</small>${r.bad.map(e => `<small class="err">${said(e)}</small>`).join('')}</span>${tag(ACT[p.action] || ACT.allow)}
      <div class="tools"><button class="btn sm ic" data-a="rup" data-v="${esc(r.id)}" aria-label="${nm} nach oben"${n ? '' : ' disabled'}>↑</button><button class="btn sm ic" data-a="rdown" data-v="${esc(r.id)}" aria-label="${nm} nach unten"${n < L.length - 1 ? '' : ' disabled'}>↓</button>${b('redit', 'Ändern', 'sm', r.id)}</div></div>`;
  }
  function rules() {
    const f = V.f, all = V.all.yes, A = f.c.draft.aliases, G = groups(); let left = all ? 1e9 : 30;
    const block = ([s, L]) => { if (left <= 0) return ''; const take = L.slice(0, left); left -= take.length; return `<h4>${esc(s)}</h4><div class="les">${take.map((r, n) => row(r, n, L)).join('')}</div>`; };
    return `<div class="lh"><h3>Regeln</h3><span>Es gilt die erste, die passt</span></div>${f.list.length ? G.map(block).join('') + (f.list.length > 30 && !all ? b('mall', `Alle ${f.list.length.toLocaleString('de-DE')} zeigen`, 'sm', 'yes') : '') : '<p class="small">Noch keine Regel.</p>'}
      ${A.length ? `<h3>Eigene Aliase</h3><div class="les">${A.map(a => { const e = f.bad_alias.find(x => x[0] === a.name); return `<div class="le"><span>${esc(a.name)}<small>${TYPE[a.type]}: ${esc(a.content.split('\n').slice(0, 5).join(', '))}${a.content.split('\n').length > 5 ? ' …' : ''}</small>${e ? `<small class="err">${said(e.slice(1))}</small>` : ''}</span>${b('aedit', 'Ändern', 'sm', a.name)}</div>`; }).join('')}</div>` : ''}
      <div class="tools foot">${b('rnew', 'Regel hinzufügen')}${b('anew', 'Alias hinzufügen')}</div>`;
  }
  const broken = () => V.f.bad_alias.length > 0 || V.f.list.some(r => r.bad.length);

  // ---------------------------------------------------------------- one rule
  const chip = (k, x, t, s) => `<span class="chip">${esc(t)}${s ? `<small>${esc(s)}</small>` : ''}<button data-a="rdel" data-v="${esc(k + '|' + x)}" aria-label="${esc(t)} entfernen">×</button></span>`;
  const add = (k, x, t, s) => `<button data-a="radd" data-v="${esc(k + '|' + x)}"><b>${esc(t)}</b>${s ? `<small>${esc(s)}</small>` : ''}</button>`;
  const isNet = v => /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(v) && v.split(/[./]/).every((n, i) => +n <= (i < 4 ? 255 : 32)) || (/^[0-9a-f:]+(\/\d{1,3})?$/i.test(v) && v.split(':').length > 2 && +(v.split('/')[1] || 0) <= 128);
  function offers(k) {      /* [[value, title, detail]] for what is typed */
    const f = V.f, q = (V.e.q[k] || '').trim(), l = q.toLowerCase(), P = list(), have = V.e.p[k] || [], hit = (...t) => !l || t.some(x => String(x || '').toLowerCase().includes(l)); let O = [];
    if (k === 'services') {
      const m = /^(?:(tcp|udp|tcpudp)[:\s]*)?(\d{1,5}(?:-\d{1,5})?(?:\s*,\s*\d{1,5}(?:-\d{1,5})?)*)$/i.exec(q);
      if (m) O = (m[1] ? [m[1].toLowerCase()] : ['tcp', 'udp', 'tcpudp']).map(p => { const v = p + ':' + m[2].replace(/\s/g, ''); return [v, ports(v), 'Eingegeben']; });
      O = O.concat(f.use.services.map(s => [s, svcN(s), 'Dienstobjekt']), READY.map(([t, v]) => [v, t, ports(v)]).filter(x => hit(x[1], x[2])));
    } else if (k === 'apps') O = (l ? [] : ['streaming', 'social', 'gaming', 'ads_tracking']).map(c => ['cat:' + c, 'Kategorie ' + catName(c), '']).filter(x => P.apps.some(a => 'cat:' + a[2] === x[0])).concat(l ? [...new Set(P.apps.map(a => a[2]))].filter(c => c && hit(catName(c))).map(c => ['cat:' + c, 'Kategorie ' + catName(c), n1(P.apps.filter(a => a[2] === c).length, 'Anwendung', 'Anwendungen')]) : [], P.apps.filter(a => l && hit(a[1])).map(a => [a[0], a[1], catName(a[2])]));
    else {
      if (isNet(q)) O.push([q, q, q.includes('/') ? 'Netz' : 'Adresse']);
      const I = f.there, T = Object.fromEntries(P.aliases.map(a => [a[0], a]));
      O = O.concat(I.filter(i => i.kind === 'lan' && hit(i.name, ...i.nets)).map(i => ['ifnet:' + i.key, 'Netz von ' + i.name, i.nets.join(', ')]),
        P.devs.filter(d => l && hit(d[1], d[2], d[0])).map(d => ['dev:' + d[0], d[1], (d[2] || 'gerade nicht im Netz') + ' · Gerät']),
        f.use.aliases.filter(a => !['bogons', 'bogonsv6', 'virusprot', 'sshlockout'].includes(a) || l).filter(a => hit(a, (T[a] || [])[2])).map(a => ['alias:' + a, a, 'Alias' + (T[a] ? ', ' + (TYPE[T[a][1]] || T[a][1]) : '')]),
        P.outside.filter(a => l && hit(a[0])).map(a => ['alias:' + a[0], a[0], 'Liste eines Programms']), f.use.addresses.map(a => [a, word(a, 'now'), 'Adressobjekt']).filter(x => hit(x[1])));
    }
    if (l) O = O.filter(x => x[2] === 'Eingegeben' || hit(x[1], x[2], x[0]));
    return O.filter((x, i) => !have.includes(x[0]) && O.findIndex(y => y[0] === x[0]) === i);
  }
  const DETAIL = {src: 'Name, Adresse, Netz oder Alias', dst: 'Name, Adresse, Netz oder Alias', services: 'Name oder Port, zum Beispiel 443 oder udp 53', apps: 'Name der Anwendung'};
  function picker(k, label, none) {
    const L = any(V.e.p[k]) ? [] : V.e.p[k], O = offers(k), n = V.e.q[k] ? 12 : 5, wait = V.pick && V.pick.id === V.id ? '' : V.pickErr ? 'Geräte und Anwendungen kamen gerade nicht an. Adressen und Netze gehen trotzdem.' : k === 'services' ? '' : 'Geräte und Anwendungen werden gerade geholt.';
    return `<div class="fld pk"><span id="l-${k}">${label}</span><div class="chips">${L.length ? L.map(x => chip(k, x, k === 'services' ? svcN(x) : k === 'apps' ? appN(x) : token(x), x.startsWith('dev:') ? 'Gerät' : '')).join('') : `<em>${none}</em>`}</div>
      <input id="r-${k}" data-r="${k}" value="${esc(V.e.q[k] || '')}" placeholder="${DETAIL[k]}" aria-labelledby="l-${k}" autocomplete="off" autocapitalize="off" spellcheck="false"><div class="mc sg">${O.slice(0, n).map(([v, t, s]) => add(k, v, t, s)).join('')}</div>${V.e.q[k] && !O.length ? '<p class="small">Nichts gefunden.</p>' : O.length > n && V.e.q[k] ? `<p class="small">${(O.length - n).toLocaleString('de-DE')} weitere. Tippe mehr, um sie einzugrenzen.</p>` : ''}${wait ? `<p class="small" role="status">${wait}</p>` : ''}</div>`;
  }
  const seg = (a, O, cur) => `<div class="mc">${O.map(([v, t, s]) => `<button data-a="${a}" data-v="${esc(v)}" aria-pressed="${Array.isArray(cur) ? cur.includes(v) : cur === v}"><b>${esc(t)}</b>${s ? `<small>${esc(s)}</small>` : ''}</button>`).join('')}</div>`;
  const check = (k, on, t, s) => `<button class="opt ck" data-a="rflag" data-v="${k}" role="checkbox" aria-checked="${!!on}"><b>${t}</b>${s ? `<span>${s}</span>` : ''}</button>`;
  const text = (k, v, l, ph = '', more = '') => `<label class="fld"><span>${l}</span><input id="r-${k}" data-r="${k}" value="${esc(v || '')}" placeholder="${esc(ph)}" autocomplete="off" maxlength="${k === 'section' ? 64 : 80}"${more}></label>`;
  const select = (k, v, l, O) => `<label class="fld"><span>${l}</span><select id="r-${k}" data-r="${k}">${O.map(([x, t]) => `<option value="${esc(x)}"${x === v ? ' selected' : ''}>${esc(t)}</option>`).join('')}</select></label>`;
  function form() {
    const f = V.f, e = V.e, p = e.p, zones = (side) => (side === 'src' ? [['any', 'Alle Zonen'], ['all', 'Alle Zonen und das Internet']] : [['any', 'Alle Zonen']]).concat(f.use.zones.map(z => [z, zoneN(z), f.ext.includes(z) && zoneN(z) !== 'Internet' ? 'Internet' : ''])), self = (p.dst || [])[0] === 'self';
    const same = f.list.filter(r => (r.p.section || '') === (p.section || '') && r.id !== p.id && r.how !== 'gone'), pr = p.prof || {}, out = p.action === 'allow' && !self, open = p.action === 'allow' && (p.src_zones || []).some(z => z === 'all' || f.ext.includes(z)) && any(p.src) && any(p.dst);
    return `<section class="card set wide rf">${own ? own.head(e) : `<h2>${e.how === 'new' ? (e.fresh ? 'Neue Regel' : 'Eigene Regel') : 'Regel aus dem Main-Profil anpassen'}</h2><p>${e.how === 'new' ? `Sie gilt nur für ${Z.name(V.id)}` : `Die Änderung gilt nur für ${Z.name(V.id)}. Das Main-Profil bleibt, wie es ist`}. Übertragen wird erst am Ende.</p>`}
      ${text('name', p.name, 'Name', 'Zum Beispiel Drucker im Büro')}<h3>Was soll geschehen?</h3>${seg('ract', [['allow', 'Erlauben'], ['deny', 'Sperren', 'Ohne Antwort'], ['reject', 'Ablehnen', 'Mit Antwort']], p.action)}
      <h3>Von</h3>${seg('rsz', zones('src'), p.src_zones)}${picker('src', 'Geräte und Adressen', 'Alle')}${any(p.src) ? '' : check('src_not', p.src_not, 'Alle außer diesen')}
      <h3>Nach</h3>${seg('rself', [['', 'Zonen und Adressen'], ['self', 'Die Firewall selbst']], self ? 'self' : '')}${self ? '' : `<div class="mt">${seg('rdz', zones('dst'), p.dst_zones)}</div>${picker('dst', 'Ziele', 'Alle')}${any(p.dst) ? '' : check('dst_not', p.dst_not, 'Alle außer diesen')}`}
      <h3>Womit</h3>${picker('services', 'Dienste und Ports', 'Alle')}${self ? '' : picker('apps', 'Anwendungen', 'Alle')}
      ${open ? '<p class="note mt">Diese Regel lässt aus dem Internet jeden zu jedem Ziel. Grenze Quelle oder Ziel ein.</p>' : ''}
      ${out ? `<h3>Schutz</h3>${select('group', pr.group || '', 'Profilgruppe', [['', 'Keine']].concat(f.use.prof.group.map(x => [x, x])))}${pr.group ? '' : `<div class="pair3">${[['url', 'Webseiten'], ['av', 'Virenprüfung'], ['ips', 'Angriffsschutz']].map(([k, t]) => select(k, pr[k] || '', t, [['', 'Keiner']].concat(f.use.prof[k].map(x => [x, x])))).join('')}</div>`}` : ''}
      <h3>Platz in der Liste</h3>${text('section', p.section, own ? 'Kategorie, wenn du magst' : 'Kategorie', '', ' list="r-secs"')}<datalist id="r-secs">${f.sections.map(s => `<option value="${esc(s)}">`).join('')}</datalist>${own && p.section && !f.sections.includes(p.section) ? select('at', e.at === '' ? '' : '$', 'Diese Kategorie ist neu', [['$', 'Ganz nach unten'], ['', 'Ganz nach oben']]) : select('at', e.at, p.section || !own ? 'Stelle in der Kategorie' : 'Stelle', (e.fresh ? [] : [['=', 'Wie bisher']]).concat([['$', 'Am Ende'], ['', 'Am Anfang']], same.map(r => [r.id, 'Nach: ' + (r.p.name || r.id)])))}
      <h3>Zeiten</h3>${(p.times || []).map((w, i) => `<div class="tw"><div class="mc days" role="group" aria-label="Tage">${DAYS.map((d, n) => `<button data-a="rday" data-v="${i} ${n}" aria-pressed="${w.days.includes(n)}"><b>${d}</b></button>`).join('')}</div><label class="fld"><span>Von</span><input type="time" id="r-from${i}" data-r="from ${i}" value="${esc(w.from)}"></label><label class="fld"><span>Bis</span><input type="time" id="r-to${i}" data-r="to ${i}" value="${esc(w.to)}"></label>${b('rtdel', 'Entfernen', 'sm', i)}</div>`).join('') || '<p class="small">Gilt immer.</p>'}${(p.times || []).length < 8 ? `<div class="tools">${b('rtadd', 'Zeitfenster hinzufügen', 'sm')}</div>` : ''}
      <div class="mt">${check('enabled', p.enabled !== false, 'Eingeschaltet')}${check('log', p.log, 'Ins Log schreiben')}</div>${own ? own.also(e) : ''}
      ${e.err.map(x => `<p class="err" role="alert">${x}</p>`).join('')}<div class="tools foot">${b('rsave', 'In den Entwurf', 'main')}${b('rend', 'Abbrechen')}${own ? own.foot(e) : e.fresh ? '' : e.how === 'new' ? b('rkill', 'Löschen') : (e.how === 'edit' ? b('rmain', 'Wieder wie Main') : '') + b('rleave', 'Nicht übertragen')}</div></section>`;
  }
  function aliasForm() {
    const a = V.e.a; return `<section class="card set wide rf"><h2>${V.e.old ? 'Alias ändern' : 'Neuer Alias'}</h2><p>Er kommt mit den Regeln auf ${Z.name(V.id)}. Danach steht er auch in OPNsense unter Firewall › Aliase.</p>${text('aname', a.name, 'Name', 'Zum Beispiel Drucker_Buero', ' autocapitalize="off" spellcheck="false"')}
      <h3>Inhalt</h3>${seg('atype', Object.entries(ALIAS).map(([k, v]) => [k, v[0]]), a.type)}<label class="fld"><span>${ALIAS[a.type][1]}</span><textarea id="r-acontent" data-r="acontent" rows="5" autocapitalize="off" spellcheck="false">${esc(a.content)}</textarea></label>${text('adesc', a.description, 'Beschreibung')}
      ${V.e.err.map(x => `<p class="err" role="alert">${x}</p>`).join('')}<div class="tools foot">${b('asave', 'In den Entwurf', 'main')}${b('rend', 'Abbrechen')}${V.e.old ? b('akill', 'Löschen') : ''}</div></section>`;
  }

  // ---------------------------------------------------------------- what is no longer as it was when it was changed (step "Offene Punkte")
  const stale = pick => { const L = V.f.stale; return !L.length ? '' : `<h3>In Main geändert</h3><p class="small">Diese Regeln hast du für ${Z.name(V.id)} angepasst. Danach haben sie sich im Main-Profil oder durch die Zuordnung geändert.</p>${L.map(([i, n, how]) => `<div class="le"><span>${esc(n || i)}<small>${how === 'gone' ? 'Im Main-Profil gelöscht' : 'Im Main-Profil jetzt anders'}</small></span>${pick('rstale', i, [['mine', 'Meine behalten'], ['main', how === 'gone' ? 'Auch löschen' : 'Die neue nehmen']], '')}</div>`).join('')}`; };

  // ---------------------------------------------------------------- doing
  const cut = v => { const i = v.indexOf('|'); return [v.slice(0, i), v.slice(i + 1)]; }, copy = x => JSON.parse(JSON.stringify(x)), rid = () => 'n' + [...crypto.getRandomValues(new Uint8Array(6))].map(x => x.toString(16).padStart(2, '0')).join('').slice(0, 11);
  const item = i => V.f.list.find(r => r.id === i), top = () => scrollTo(0, 0), edit = e => { V.e = Object.assign({q: {}, err: [], devs: {}, at: '$', back: scrollY}, e); V.err = ''; top(); fetchPick(); };
  const close = () => { const y = V.e ? V.e.back : 0; V.e = null; setTimeout(() => scrollTo(0, y), 0); };
  /* moves are kept one after the other; the last one of a rule replaces only its own direct predecessor, so replaying them gives the same order */
  const move = (d, i, a) => { const P = d.place; if (P.length && P[P.length - 1][0] === i) P.pop(); P.push([i, a]); }, forget = (d, i) => { d.new = d.new.filter(p => p.id !== i); d.place = d.place.filter(x => x[0] !== i); };
  async function fetchPick() {
    if (V.pick && V.pick.id === V.id && Date.now() - V.pick.at < 6e5) return;
    const id = V.id; V.pick = null; V.pickErr = false; const got = async () => { const j = await Z.send('fit', 'picked', {id}); if (j && j.fit && j.fit.devs && V.id === id) { V.pick = Object.assign(j.fit, {id, at: Date.now()}); return true; } return false; };
    if (await got()) return Z.draw();
    if (!await Z.send('fit', 'pick', {id})) { V.pickErr = true; V.err = ''; return Z.draw(); }
    Z.until(() => V.id !== id || Z.failed(id) || !Z.one(id).look, async () => { if (V.id === id && !await got()) V.pickErr = true; });
  }
  const A = {
    rnew: () => { const f = V.f; edit({how: 'new', fresh: true, p: {id: rid(), name: '', action: 'allow', src_zones: ['any'], dst_zones: ['any'], src: ['any'], dst: ['any'], services: ['any'], apps: [], section: f.sections[f.sections.length - 1] || 'Eigene Regeln'}}); },
    redit: v => { const r = item(v); edit({how: r.how, p: copy(r.p), base: r.base, at: '=', mid: r.mid, err: r.bad.map(x => said(x))}); }, rend: () => close(),
    ract: v => { V.e.p.action = v; if (own && V.e.fresh && !V.e.placed) V.e.at = v === 'allow' ? '$' : ''; }, rself: v => { const p = V.e.p; p.dst = [v || 'any']; if (v) { p.dst_zones = ['any']; p.apps = []; p.dst_not = false; } },
    rsz: v => zone('src_zones', v), rdz: v => zone('dst_zones', v),
    radd: v => { const [k, x] = cut(v), p = V.e.p; p[k] = (any(p[k]) ? [] : p[k]).concat(x); if (k === 'apps') delete p.ndpi; if (x.startsWith('dev:')) V.e.devs[x.slice(4)] = devN(x.slice(4)); V.e.q[k] = ''; },
    rdel: v => { const [k, x] = cut(v), p = V.e.p; p[k] = p[k].filter(y => y !== x); if (k === 'apps') delete p.ndpi; if (!p[k].length && k !== 'apps') { p[k] = ['any']; delete p[k + '_not']; } },
    rflag: k => { const p = V.e.p; if (k === 'enabled') p.enabled = p.enabled === false; else p[k] = !p[k]; },
    rtadd: () => { const p = V.e.p; p.times = (p.times || []).concat({days: [0, 1, 2, 3, 4], from: '08:00', to: '17:00'}); }, rtdel: i => { V.e.p.times.splice(+i, 1); }, rday: v => { const [i, d] = v.split(' ').map(Number), w = V.e.p.times[i]; w.days = w.days.includes(d) ? w.days.filter(x => x !== d) : w.days.concat(d).sort(); },
    async rsave() {
      const e = V.e, p = copy(e.p), left = ['src', 'dst', 'services', 'apps'].find(k => (e.q[k] || '').trim()); e.err = []; p.name = (p.name || '').trim(); p.section = (p.section || '').trim();
      if (!p.name) { e.err = ['Gib der Regel einen Namen.']; Z.draw(); return $('r-name').focus(); }
      if (left) { e.err = [`„${esc(e.q[left])}“ steht noch im Suchfeld. Wähle einen Treffer oder leere das Feld.`]; Z.draw(); return $('r-' + left).focus(); }
      if ((p.times || []).some(w => !w.days.length || !w.from || !w.to)) { e.err = ['Jedes Zeitfenster braucht Tage, Beginn und Ende.']; return; }
      if (own) return own.save(e, p);
      if (!await change(c => { const d = c.draft; Object.assign(d.devs, e.devs); if (e.how === 'new') { const i = d.new.findIndex(x => x.id === p.id); if (i < 0) d.new.push(p); else d.new[i] = p; } else d.rules[p.id] = {p, base: e.base};
        if (e.at === '$') { const L = V.f.list.filter(r => r.p.section === p.section && r.id !== p.id); move(d, p.id, L.length ? L[L.length - 1].id : ''); } else if (e.at !== '=') move(d, p.id, e.at); })) { e.err = [esc(V.err)]; V.err = ''; return; }
      const r = item(p.id); if (r && r.bad.length) { Object.assign(e, {fresh: false, at: '=', how: r.how, base: r.base, err: r.bad.map(x => said(x))}); return; }
      close(); Z.toast('Im Entwurf gespeichert');
    },
    async rkill() { const i = V.e.p.id; if (await change(c => forget(c.draft, i))) close(); }, async rmain() { const i = V.e.p.id; if (await change(c => { delete c.draft.rules[i]; })) close(); },
    async rleave() { const m = V.e.mid; if (await change(c => { c.drop = c.drop.filter(x => x !== m).concat(m); })) close(); },
    rup: v => shift(v, -1), rdown: v => shift(v, 1),
    async rstale(v) { const i = v.indexOf(' '), how = v.slice(0, i), id = v.slice(i + 1), gone = V.f.stale.find(x => x[0] === id)[2] === 'gone', r = item(id); await change(c => { const d = c.draft; if (how === 'main') delete d.rules[id]; else if (gone) { d.new.push(Object.assign({}, d.rules[id].p, {id: rid()})); delete d.rules[id]; } else d.rules[id].base = r.base; }); },
    anew: () => edit({a: {name: '', type: 'host', content: '', description: ''}, old: ''}), aedit: n => { const a = V.f.c.draft.aliases.find(x => x.name === n), x = V.f.bad_alias.find(y => y[0] === n); edit({a: copy(a), old: n, err: x ? [said(x.slice(1))] : []}); }, atype: v => { V.e.a.type = v; },
    async asave() {
      const e = V.e, a = copy(e.a); a.name = a.name.trim(); if (a.type === 'geoip') a.content = a.content.toUpperCase(); e.err = [];
      if (V.f.c.draft.aliases.some(x => x.name === a.name && x.name !== e.old)) { e.err = ['Diesen Namen hat schon ein anderer Alias im Entwurf.']; return; }
      if (!await change(c => { const L = c.draft.aliases, i = L.findIndex(x => x.name === e.old); if (i < 0) L.push(a); else L[i] = a; if (e.old && e.old !== a.name) named(c.draft, 'alias:' + e.old, 'alias:' + a.name); })) { e.err = [esc(V.err)]; V.err = ''; return; }
      const x = V.f.bad_alias.find(y => y[0] === a.name); if (x) { e.old = a.name; e.err = [said(x.slice(1))]; return; } close(); Z.toast('Im Entwurf gespeichert');
    },
    async akill() { const n = V.e.old; if (await change(c => { c.draft.aliases = c.draft.aliases.filter(a => a.name !== n); })) close(); }
  };
  const named = (d, x, y) => d.new.concat(Object.values(d.rules).map(e => e.p)).forEach(p => ['src', 'dst'].forEach(k => { p[k] = p[k].map(v => v === x ? y : v); }));
  const zone = (k, v) => { const p = V.e.p, L = p[k] || ['any']; p[k] = ['any', 'all'].includes(v) ? [v] : L.includes(v) ? L.filter(x => x !== v) : L.filter(x => x !== 'any' && x !== 'all').concat(v); if (!p[k].length) p[k] = ['any']; };
  const shift = (i, n) => { const s = item(i).p.section, L = V.f.list.filter(r => r.p.section === s), k = L.findIndex(r => r.id === i), a = n < 0 ? (k > 1 ? L[k - 2].id : '') : (L[k + 1] || {}).id; return a === undefined || (n < 0 && !k) ? null : change(c => move(c.draft, i, a)); };
  document.addEventListener('input', ev => { const t = ev.target, k = t.dataset && t.dataset.r, e = V.e; if (!k || !e || !on()) return; const v = t.value;
    if (e.a) { e.a[{aname: 'name', acontent: 'content', adesc: 'description'}[k]] = v; return; }
    const p = e.p, [w, i] = k.split(' '); if (i !== undefined) { p.times[+i][w] = v; return; }
    if (k === 'at') { e.at = v; e.placed = true; return; } if (['group', 'url', 'av', 'ips'].includes(k)) { p.prof = k === 'group' ? (v ? {group: v} : {}) : Object.assign({}, p.prof, {[k]: v}); if (!v) delete p.prof[k]; Z.draw(); return; }
    if (k === 'name' || k === 'section') { p[k] = v; return; } e.q[k] = v; Z.draw(); });
  document.addEventListener('change', ev => { if (V.e && on() && ev.target.dataset && ev.target.dataset.r === 'section') Z.draw(); });
  document.addEventListener('keydown', async ev => { const k = ev.target.dataset && ev.target.dataset.r; if (ev.key !== 'Enter' || !V.e || !on() || !k || k === 'acontent' || !['INPUT'].includes(ev.target.tagName)) return; ev.preventDefault(); if (['src', 'dst', 'services', 'apps'].includes(k) && V.e.q[k]) { const o = offers(k)[0]; if (o) { A.radd(k + '|' + o[0]); Z.draw(); } } });
  ['ract', 'rself', 'rsz', 'rdz', 'radd', 'rdel', 'rflag', 'rtadd', 'rtdel', 'rday', 'atype'].forEach(k => { const f = A[k]; A[k] = v => { V.e.err = []; f(v); }; });      /* what was wrong may be right now */
  return {A, rules, broken, stale, said, extra, appN, svcN, ports, zoneN, edit, close, ACT, ALIAS, TYPE, READY, form: () => V.e ? (V.e.a ? aliasForm() : form()) : ''};
};
