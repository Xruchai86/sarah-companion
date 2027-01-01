/* Copyright (c) 2026 V.C. Alle Rechte vorbehalten. */
/* The rest of OPNsense's pages in the SC Manager. Like zentrale-bereiche-opn.js; on the firewall they stand in central_extra.php.
   test/t_centralbridge.py checks that every setting and every show has its page, test/t_centralextra.py what they do. */
(() => {
  'use strict';
  const list = (id, area, name, say, show, o) => Object.assign({id: 'z_' + id, area, name, say, show}, o);

  window.ZentraleSeiten = (window.ZentraleSeiten || []).concat([
    {id: 'ids_sets', area: 'services', name: 'Regelwerke', say: 'Woran Suricata Angriffe erkennt. Nach der Freigabe lädt die Firewall, was eingeschaltet ist.', things: ['ids_sets']},
    list('ids_sets', 'services', 'Geladene Regelwerke', 'Welche eingeschaltet sind und wann sie zuletzt geladen wurden.', 'ids_loaded', {main: ['description', 'enabled', 'modified_local']}),
    list('vgroup', 'services', 'Gruppen von Gutscheinen', 'Zugang zum Gästeportal. Neue Gutscheine erzeugst du an der Firewall, nur dort stehen die Codes einmal ganz da.', 'voucher_groups'),
    list('voucher', 'services', 'Gutscheine', 'Jeder einzelne mit seinem Zustand. Vom Code steht hier nur der Anfang.', 'vouchers', {main: ['vouchergroup', 'code', 'state', 'validity', 'starttime', 'expirytime']}),
    {id: 'portal_page', area: 'services', name: 'Seiten des Gästeportals', say: 'Eigene Anmeldeseiten umbenennen und löschen. Hochgeladen werden sie an der Firewall.', things: ['portal_page']},
    {id: 'ovpn_export', area: 'vpn', name: 'OpenVPN für Geräte', say: 'Was in der Datei für ein Gerät steht. Die Datei selbst holst du an der Firewall, denn sie enthält den privaten Schlüssel.', things: ['ovpn_export'], short: {ovpn_export: ['hostname', 'local_port', 'template']}},
    {id: 'crl', area: 'users', name: 'Gesperrte Zertifikate', say: 'Zertifikate, die nicht mehr gelten sollen, je Zertifizierungsstelle.', things: ['crl'], short: {crl: ['caref', 'crlmethod']},
      when: {crl: Object.assign({text: ['crlmethod', ['existing']], serial: ['crlmethod', ['internal']], lifetime: ['crlmethod', ['internal']]}, Object.fromEntries([0, 1, 2, 3, 4, 5, 6].map(n => ['revoked_' + n, ['crlmethod', ['internal']]])))}},
    list('apikeys', 'users', 'API-Schlüssel', 'Womit sich Programme an der Firewall anmelden. Neue erzeugst du an der Firewall.', 'apikeys'),
    list('authcheck', 'users', 'Anmeldeserver prüfen', 'Ob der Server antwortet und das hinterlegte Konto annimmt. Eine Anmeldung mit Kennwort prüfst du an der Firewall.', 'auth_check', {go: 'Prüfen'}),
    list('scrub_order', 'fw', 'Normalisierung ordnen', 'Die erste Regel, die passt, gilt.', 'scrub_order')
  ]);
})();
