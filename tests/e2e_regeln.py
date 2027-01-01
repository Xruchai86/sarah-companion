#!/usr/bin/env python3
# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Single rules and objects in Chromium: the real app; the firewalls answer like central_edit.py of os-scdeck (both real halves together:
test/t_centraledit.py). Looking, a new rule for two firewalls, changing, moving, deleting, objects, a change made there in between, what the firewall
refuses, first one then the other, undo, a user without the right, hostile names, three looks, PC and phone. python tests/e2e_regeln.py [folder]"""
import base64
import copy
import hashlib
import json
import os
import socket
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from cheroot import wsgi  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

from app.fleet import sha  # noqa: E402
from app.main import create_app  # noqa: E402
from app.mains import pack, unpack  # noqa: E402
from tests.fake_opn import FakeOpn  # noqa: E402

SHOTS = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp()
os.makedirs(SHOTS, exist_ok=True)
PW, GO, BAD, ERRS = 'ein-langes-passwort', 'mein-freigabe-wort', [], []


def ok(c, m):
    print(('  OK     ' if c else '  FEHLER ') + m, flush=True)
    if not c:
        BAD.append(m)


def until(p, js, sec=12):
    end = time.time() + sec
    while not p.evaluate(js):
        if time.time() > end:
            p.screenshot(path=SHOTS + '/fehler.png', full_page=True)
            print(p.inner_text('#main')[:1500], ERRS[:5])
            raise AssertionError('nicht eingetreten: ' + js)
        p.wait_for_timeout(60)


H = lambda x: hashlib.sha256(json.dumps(x, sort_keys=True).encode()).hexdigest()      # noqa: E731
I = lambda k, n, kind='lan', *nets: {'key': k, 'name': n, 'kind': kind, 'nets': list(nets)}      # noqa: E731,E741
R = lambda i, n, a, z, act='allow', **kw: dict({'id': i, 'name': n, 'src_zones': [a], 'dst_zones': [z], 'action': act}, **kw)      # noqa: E731
AL = lambda n, t, c, **kw: dict({'name': n, 'type': t, 'on': True, 'content': c, 'description': '', 'used': []}, **kw)      # noqa: E731
PROF = {'url': {'kinder': 'x'}, 'av': {}, 'ips': {}, 'groups': {}}
HOME = {'v': 1, 'ifs': [I('wan', 'WAN', 'wan'), I('lan', 'LAN', 'lan', '192.168.1.0/24'), I('opt1', 'IoT', 'lan', '192.168.20.0/24')], 'sections': ['Sperren', 'Freigaben'],
        'zones': {'lan': {'name': 'LAN', 'kind': 'internal', 'members': ['lan']}, 'iot': {'name': 'IoT', 'kind': 'internal', 'members': ['opt1']}, 'inet': {'name': 'Internet', 'kind': 'external', 'members': ['wan']}},
        'policies': [R('p1', 'Länder sperren', 'lan', 'inet', 'deny', dst=['alias:Laender'], section='Sperren'), R('p2', 'IoT nicht ins LAN', 'iot', 'lan', 'deny', section='Sperren'), R('p3', 'Web <img src=x onerror=window.BOESE=1>', 'lan', 'inet', services=['web'], section='Freigaben'),
                     R('p4', 'Drucker', 'lan', 'iot', dst=['drucker'], section='Freigaben'), R('p5', 'Alles andere', 'lan', 'inet', section='Freigaben')],
        'addresses': {'drucker': {'name': 'Drucker im Flur', 'type': 'net', 'value': ['192.168.20.31']}, 'grp': {'name': 'Alle Drucker', 'type': 'group', 'members': ['drucker']}}, 'services': {'web': {'name': 'Webseiten', 'items': ['tcp:80,443']}}, 'profiles': PROF,
        'aliases': [AL('Laender', 'geoip', 'RU\nKP', used=['SC Deck (aktiv): Länder sperren']), AL('Boese', 'host', '203.0.113.7', description='Von Hand <b>gepflegt</b>'), AL('Zugang', 'urltable', '', left='secret'), AL('Ports', 'port', '', left='type')],
        'geoip': True, 'devs': {}, 'main': {'policies': ['p5'], 'aliases': []}}
BUERO = {'v': 1, 'ifs': [I('wan', 'WAN', 'wan'), I('lan', 'Büro', 'lan', '10.4.0.0/24')], 'sections': [], 'zones': {'z1': {'name': 'LAN', 'kind': 'internal', 'members': ['lan']}, 'z2': {'name': 'Netz draußen', 'kind': 'external', 'members': ['wan']}},
         'policies': [R('p1', 'Telefonanlage', 'z1', 'z2'), R('p2', 'Rest', 'z1', 'z2')], 'addresses': {}, 'services': {}, 'profiles': dict(PROF, url={}), 'aliases': [], 'geoip': True, 'devs': {}, 'main': {'policies': [], 'aliases': []}}
PICK = {'v': 1, 'devs': [['aa:bb:cc:00:00:01', 'Kasse', '192.168.1.40']], 'apps': [['youtube', 'YouTube', 'streaming'], ['zoom', 'Zoom', 'video_call']], 'aliases': [['Boese', 'host', '']], 'outside': []}

with socket.socket() as s_:
    s_.bind(('127.0.0.1', 0))
    WEB = s_.getsockname()[1]
opn = FakeOpn()
app = create_app({'UI_PASSWORD': PW, 'OPNSENSE_URL': opn.url, 'OPNSENSE_KEY': opn.key, 'OPNSENSE_SECRET': opn.secret, 'DATA_DIR': tempfile.mkdtemp(), 'HUB_PORT': '6599'}, start_poller=False)
FL, RO, ED = (app.extensions['sarah'][k] for k in ('fleet', 'rollout', 'edits'))
srv = wsgi.Server(('127.0.0.1', WEB), app, numthreads=6)
threading.Thread(target=srv.safe_start, daemon=True).start()
BASE = 'http://127.0.0.1:%d' % WEB
FWS, GO_ON = [], [True]


class Fw:
    def __init__(self, name, view, right='full', can=('lists', 'main', 'edit')):
        self.id, self.v, self.right, self.can = FL.add(name, 'own', 'near', 'none', '192.168.1.10', 6599), copy.deepcopy(view), right, can
        self.key, self.look, self.done, self.trial, self.undo, self.was, self.bad, self.hold, self.no = 'k' * 20 + self.id, None, None, None, None, None, [], False, None
        FL.d[self.id].update(state='check', key=sha(sha(self.key)), number='123456', t=0, report={'right': 'view'})
        FL.confirm(self.id, True)
        self.seal()
        FWS.append(self)

    def seal(self):
        self.v['rules'] = H({k: x for k, x in self.v.items() if k != 'rules'})

    def names(self):
        return [p['name'] for p in self.v['policies']]

    def take(self, ch):
        v = self.v
        P = {p['id']: p for p in v['policies'] if p['id'] not in ch['gone']}
        P.update(ch['set'])
        v['policies'] = [P[i] for i in ch['order'] or list(P)]
        v['sections'] = ch['sections'] or v['sections']
        for k in ('addresses', 'services'):
            v[k] = {i: x for i, x in dict(v[k], **ch[k]).items() if x}
        v['aliases'] = [a for a in v['aliases'] if a['name'] not in ch['aliases']] + [AL(n, x['type'], x['content'], description=x['description']) for n, x in ch['aliases'].items() if x]
        self.seal()

    def table(self, d):
        """like central_edit.table(), with a much simpler file: id;name"""
        if 'csv' not in d:
            return {'rules': self.v['rules'], 'csv': 'id;name\r\n' + ''.join('%s;%s\r\n' % (x['id'], x['name']) for x in self.v['policies'])}
        L = [x.split(';') for x in base64.b64decode(d['csv']).decode().splitlines()[1:]]
        if any(n == 'FALSCH' for _i, n in L):
            return {'rules': self.v['rules'], 'errors': [{'line': 3, 'id': 'p2', 'col': 'src_zones', 'code': 'csv_unknown_zone', 'value': '<b>x</b>'}]}
        have = {x['id']: x for x in self.v['policies']}
        order = [i for i, _n in L] + ([] if d['del'] else [i for i in have if i not in dict(L)])
        return {'rules': self.v['rules'], 'errors': [], 'policies': [dict(have[i], name=n) for i, n in L if have[i]['name'] != n], 'order': order, 'gone': [i for i in have if i not in order], 'sections': self.v['sections'], 'same': 0}

    def tick(self):
        rep = {'host': 'fw', 'opnsense': '26.7.11', 'plugin': '2.2.0', 'uptime': 900000, 'devices': 22, 'incidents': 0, 'cpu': 12, 'mem': 41, 'services': [], 'right': self.right, 'allow': {} if self.right == 'view' else dict.fromkeys(('lists', 'main', 'ways', 'edit'), self.right), 'ways': {}, 'can': list(self.can)}
        d = {'id': self.id, 'key': self.key, 'report': rep}
        if self.right != 'view':
            L = {'addr': [], 'web_block': [], 'web_allow': [], 'feed_free': [], 'feeds': [], 'mine': {}, 'part': {}}
            d['lists'] = {'v': 1, 'pub': RO.d['key'] and RO.d['key']['pub'], 'base': H(L), 'lists': L, 'trial': self.trial, 'undo': self.undo, 'proposal': None, 'done': self.done, 'main': {'rules': self.v['rules']}}
            q = self.look
            if q:
                d['lists']['look'] = dict({'id': q['id'], 'what': q['what']}, **({'bad': [b for b in self.bad if b[0] in unpack(q['z'])['set']]} if q['what'] == 'try' else {'z': pack(self.v if q['what'] == 'rules' else self.table(unpack(q['z'])) if q['what'] == 'csv' else PICK)}))
        a = FL.call('/report', d)[1]
        self.look = None
        j = a.get('job') or {}
        if 'look' in j:
            self.look = j['look']
        elif self.trial and not self.hold:
            if self.no:
                self.done, self.trial, self.v = {'id': self.trial, 's': 'back', 'why': self.no, 'no': []}, None, self.was
            else:
                self.done, self.undo, self.trial = {'id': self.trial, 's': 'ok', 'why': '', 'no': []}, self.trial, None
        elif j.get('p') and j['id'] not in ((self.done or {}).get('id'), self.trial):
            o = json.loads(j['p'])
            if o['do'] == 'undo':
                self.done, self.undo, self.v = {'id': o['id'], 's': 'ok', 'why': '', 'no': []}, None, self.was
                return
            self.was, self.trial = copy.deepcopy(self.v), o['id']
            assert o['base'] == self.v['rules']
            self.take(unpack(o['z']))


def beat():
    while GO_ON[0]:
        for f in list(FWS):
            f.tick()
        time.sleep(.2)


threading.Thread(target=beat, daemon=True).start()

with sync_playwright() as pw:
    b = pw.chromium.launch()

    def page(w=1440, h=1000, phone=False):
        c = b.new_context(viewport={'width': w, 'height': h}, is_mobile=phone, has_touch=phone)
        p = c.new_page()
        p.set_default_timeout(8000)
        p.on('pageerror', lambda e: ERRS.append(str(e)[:300]))
        p.on('console', lambda m: ERRS.append(m.text[:200]) if m.type == 'error' and '401' not in m.text and '400' not in m.text else None)
        p.goto(BASE + '/zentrale')
        p.fill('#pw', PW)
        p.press('#pw', 'Enter')
        p.wait_for_selector('#nav .t')
        return p

    def act(p, a, v=None):
        p.locator('#main [data-a="%s"]' % a + ('[data-v="%s"]' % v if v is not None else '')).first.click()

    def shot(p, n):
        p.wait_for_timeout(150)
        p.screenshot(path=SHOTS + '/%s.png' % n, full_page=True)
    T = lambda: p.inner_text('#main')      # noqa: E731
    has = lambda t: 'document.querySelector("#main").innerText.includes(%s)' % json.dumps(t)      # noqa: E731
    no = lambda t: '!' + has(t)      # noqa: E731
    to = lambda x: (p.evaluate("p => { location.hash = '#' + p }", x), p.wait_for_timeout(150))      # noqa: E731
    p = page()

    print('== 1 Ansehen')
    to('rules')
    ok('Verbinde zuerst' in T(), 'ohne Firewall sagt die Seite, was fehlt')
    A, B, C, D = Fw('Zuhause', HOME), Fw('Büro Süd', BUERO), Fw('Ferienhaus', HOME, right='view'), Fw('Alt', HOME, can=('lists', 'main'))
    RO.password(GO)
    until(p, has('Telefonanlage'), 20)
    ok(p.locator('#main [data-a=xfw]').first.inner_text() == 'Büro Süd', 'die erste, die mitmacht, wird ohne Zutun gezeigt')
    act(p, 'xfw', A.id)
    until(p, has('Länder sperren'), 20)
    ok('Alles andere' in T() and 'LAN → Internet (Alias Laender)' in T() and 'Sperren' in T() and 'Freigaben' in T() and 'Aus dem Main-Profil' in T(), 'die Regeln der ersten Firewall, nach Kategorien, ohne dass man etwas holen muss')
    ok(p.locator('#main [data-a=xfw]').count() == 4 and p.locator('#main [data-a=xfw]:disabled').count() == 2 and 'zu alt' in T() and 'nur angesehen' in T(), 'wer nicht mitmacht, steht mit dem Grund da')
    shot(p, '1-regeln')
    p.fill('#x-q', 'druck')
    until(p, no('Länder sperren'))
    ok('Drucker' in T(), 'die Suche findet Regeln')
    p.fill('#x-q', '')
    act(p, 'xfw', B.id)
    until(p, has('Telefonanlage'))
    act(p, 'xfw', A.id)
    until(p, has('Länder sperren'))

    print('== 2 Eine neue Regel für zwei Firewalls')
    act(p, 'xnew')
    p.wait_for_selector('#r-name')
    p.fill('#r-name', 'YouTube sperren')
    act(p, 'e_ract', 'deny')
    act(p, 'e_rsz', 'lan')
    act(p, 'e_rdz', 'inet')
    until(p, no('werden gerade geholt'))
    p.fill('#r-apps', 'youtube')
    act(p, 'e_radd', 'apps|youtube')
    p.fill('#r-section', 'Sperren')
    p.locator('#r-section').press('Tab')
    until(p, 'document.querySelector("#r-at").value === ""')
    ok(True, 'eine Sperre kommt ohne Zutun an den Anfang ihrer Kategorie')
    act(p, 'xalso', B.id)
    shot(p, '2-neue-regel')
    act(p, 'e_rsave')
    until(p, has('2 Änderungen warten'))
    ok(A.names()[0] == 'Länder sperren' and len(B.names()) == 2 and p.evaluate('document.querySelector("#main .rr").innerText').startswith('YouTube sperren'), 'steht im Entwurf ganz oben, auf den Firewalls ist nichts geändert')
    shot(p, '3-entwurf')

    print('== 3 Ändern, verschieben, löschen')
    act(p, 'xedit', 'p3')
    p.fill('#r-name', 'Web')
    act(p, 'e_rsave')
    until(p, has('Geändert'))
    act(p, 'xdown', 'p4')
    until(p, has('Verschoben'))
    act(p, 'xedit', 'p2')
    act(p, 'xkill', 'p2')
    until(p, has('Wird gelöscht'))
    ok('5 Änderungen warten' in T(), 'jede Änderung zählt')
    act(p, 'xdrop', 'rule p2')
    until(p, no('Wird gelöscht'))
    ok('4 Änderungen warten' in T(), 'und lässt sich einzeln zurücknehmen')
    act(p, 'xedit', 'p5')
    ok('Main-Profil' in T() and 'beim nächsten Abgleich' in T(), 'bei einer Regel aus dem Main-Profil steht, was das heißt')
    act(p, 'e_rend')

    print('== 4 Objekte')
    to('objs')
    until(p, has('Drucker im Flur'))
    ok('enthält Zugangsdaten' in T().replace('Enthält', 'enthält') and 'Länder sperren' in T() and p.locator('#main [data-a=xoedit][data-v="aliases Zugang"]').count() == 0, 'Aliase, Adressen und Dienste, mit denen, die sie brauchen; Geheimes lässt sich hier nicht öffnen')
    shot(p, '4-objekte')
    act(p, 'xoedit', 'aliases Boese')
    p.fill('#x-body', '203.0.113.7\n203.0.113.8')
    act(p, 'xalso', B.id)
    act(p, 'xosave')
    until(p, has('6 Änderungen warten'))
    act(p, 'xonew', 'services')
    p.fill('#x-name', 'Kasse')
    p.fill('#x-body', 'tcp:quatsch')
    act(p, 'xosave')
    until(p, has('tcp:quatsch'))
    ok('Diese Zeile passt nicht' in T(), 'eine Zeile, die nicht geht, wird genannt, das Formular bleibt offen')
    p.fill('#x-body', 'tcp:8443')
    act(p, 'xosave')
    until(p, has('7 Änderungen warten'))
    act(p, 'xoedit', 'aliases Laender')
    act(p, 'xokill')
    until(p, has('Wird noch gebraucht'))
    ok('Länder sperren' in T(), 'ein Alias, den eine Regel braucht, sagt es')
    act(p, 'xdrop', 'aliases Laender')
    until(p, no('Wird noch gebraucht'))

    print('== 5 Dort hat sich inzwischen etwas geändert')
    A.v['policies'][2]['log'] = True
    A.seal()
    until(p, has('1 Punkt braucht deine Entscheidung'), 20)
    act(p, 'xout')
    until(p, has('Dort inzwischen geändert'))
    ok('Dort jetzt: Web <img' in T() and 'Mit Log' in T() and 'Deine Änderung:' in T(), 'beide Stände stehen nebeneinander')
    ok(p.locator('#main [data-a=xcheck]').count() == 0 and 'Weiter geht es' in T(), 'vor der Entscheidung geht nichts hinaus')
    shot(p, '5-dort-geaendert')
    act(p, 'xset', 'mine rule p3')
    until(p, no('Dort inzwischen geändert'))

    print('== 6 Prüfen und übertragen: zuerst eine')
    ok('Zuhause' in T() and 'Büro Süd' in T() and 'YouTube sperren' in T() and 'Bisher: Web <img' in T() and 'Steht dann nach „Alles andere“' in T() and 'Sperrt · LAN → Netz draußen · YouTube' in T(), 'die Übersicht nennt jede Änderung je Firewall, mit dem Stand davor')
    B.bad = [[next(o['id'] for o in ED.d['fw'][B.id]['ops'] if o['k'] == 'rule'), 'unknown_app', 'youtube']]
    act(p, 'xcheck')
    until(p, has('Die Anwendung youtube kennt diese Firewall nicht'))
    ok(p.locator('#x-pw').count() == 0, 'was eine Firewall nicht kann, sagt sie vorher')
    B.bad = []
    act(p, 'xcheck')
    p.wait_for_selector('#x-pw')
    shot(p, '6-uebertragen')
    act(p, 'xfirst', B.id)
    p.fill('#x-pw', 'falsch-falsch')
    act(p, 'xgo')
    until(p, has('stimmt nicht'))
    p.fill('#x-pw', GO)
    act(p, 'xgo')
    until(p, has('Kommt danach'))
    until(p, has('Auf die übrigen übertragen'), 20)
    ok(B.names()[0] == 'YouTube sperren' and 'YouTube sperren' not in A.names() and any(a['name'] == 'Boese' for a in B.v['aliases']), 'die erste hat es, die andere wartet')
    shot(p, '7-erste-fertig')
    act(p, 'xrest')
    until(p, no('Kommt danach'), 20)
    until(p, has('Nichts wartet'), 20)
    ok(A.names() == ['YouTube sperren', 'Länder sperren', 'IoT nicht ins LAN', 'Web', 'Alles andere', 'Drucker'] and 'Kasse' in [s['name'] for s in A.v['services'].values()], 'dann auch die andere: %s' % A.names())
    act(p, 'xaskundo')
    p.fill('#xu-pw', GO)
    act(p, 'xundo')
    until(p, has('Zurückgenommen'), 20)
    t = time.time()
    while time.time() < t + 8 and 'YouTube sperren' in A.names() + B.names():
        time.sleep(.1)
    ok('YouTube sperren' not in A.names() + B.names(), 'und auf beiden wieder zurück')
    shot(p, '8-zurueck')

    print('== 7 Geht zurück')
    to('rules')
    until(p, has('Länder sperren'), 20)
    act(p, 'xedit', 'p1')
    act(p, 'xkill', 'p1')
    until(p, has('1 Änderung wartet'))
    act(p, 'xout')
    A.no = 'deadline'
    act(p, 'xcheck')
    p.wait_for_selector('#x-pw')
    p.fill('#x-pw', GO)
    p.press('#x-pw', 'Enter')
    until(p, has('Ist zurückgegangen'), 20)
    ok('keine neue Verbindung' in T() and A.names()[0] == 'Länder sperren' and ED.public()['fw'][A.id]['n'] == 1, 'die Firewall nimmt es zurück, der Entwurf bleibt')
    A.no = None
    act(p, 'xclear', A.id)
    until(p, has('Nichts wartet'), 20)

    print('== 7b Regeln als Tabelle, Kategorien umstellen')
    act(p, 'xback')
    until(p, has('Länder sperren'), 20)
    act(p, 'xcsv')
    p.wait_for_selector('#x-csv')
    with p.expect_download() as dl:
        act(p, 'xcsvout')
    text = open(dl.value.path(), encoding='utf-8', newline='').read()
    ok(text.startswith('id;name\r\np1;Länder sperren') and dl.value.suggested_filename.endswith('.csv'), 'die Tabelle wird als Datei gespeichert %s' % dl.value.suggested_filename)
    p.wait_for_selector('#x-csv')
    file = lambda t: p.set_input_files('#x-csv', {'name': 'r.csv', 'mimeType': 'text/csv', 'buffer': t.encode()})      # noqa: E731
    act(p, 'xcsvin')
    until(p, has('Wähle zuerst eine Datei'))
    file(text.replace('Länder sperren', 'FALSCH'))
    act(p, 'xcsvin')
    until(p, has('Diese Zone gibt es dort nicht'), 20)
    ok('Zeile 3, Spalte src_zones' in T() and '<b>x</b>' in T() and ED.public()['fw'][A.id]['n'] == 0, 'was nicht geht, steht mit Zeile und Spalte da, übernommen ist nichts')
    shot(p, 'csv')
    file(text)
    act(p, 'xcsvin')
    until(p, has('Die Datei ändert nichts'), 20)
    file(text.replace('Länder sperren', 'Länder aus Excel').replace('p4;Drucker\r\n', ''))
    act(p, 'xcsvdel')
    ok('Gewählt: r.csv' in T(), 'die gewählte Datei bleibt gewählt')
    act(p, 'xcsvin')
    until(p, has('Länder aus Excel'), 20)
    ok(ED.public()['fw'][A.id]['n'] == 2 and 'Löschen' in T() and A.names()[0] == 'Länder sperren', 'die Änderungen stehen im Entwurf, auf der Firewall ist nichts geändert')
    act(p, 'xclear', A.id)
    until(p, has('Nichts wartet'), 20)
    act(p, 'xback')
    until(p, has('Länder sperren'), 20)
    p.get_by_role('button', name='Kategorie Freigaben nach oben').click()
    until(p, has('1 Änderung wartet'), 20)
    ok(ED.fit(A.id)['sections'][:2] == ['Freigaben', 'Sperren'] and p.locator('#main h4').first.inner_text() == 'Freigaben', 'eine Kategorie wandert mit ihren Regeln')
    act(p, 'xout')
    until(p, has('Reihenfolge der Kategorien'))
    p.locator('#main .rr [data-a=xoff]').click()
    until(p, has('Nichts wartet'), 20)

    print('== 8 Main-Profil daneben, Ansichten, Handy')
    act(p, 'xback')
    until(p, has('Länder sperren'), 20)
    act(p, 'xnew')
    p.fill('#r-name', 'Halb fertig')
    to('main')
    ok(p.locator('#r-name').count() == 0, 'die offene Regel stört die anderen Seiten nicht')
    to('rules')
    p.wait_for_selector('#r-name')
    ok(p.input_value('#r-name') == 'Halb fertig', 'und ist danach noch da')
    act(p, 'e_rend')
    ok(not p.evaluate('window.BOESE') and '<img' in T(), 'ein bösartiger Name bleibt Text')
    for look in ('passage', 'wasserlinie', 'signal'):
        p.locator('#looks [data-l=%s]' % look).click()
        shot(p, 'pc-' + look)
        to('objs')
        shot(p, 'pc-objekte-' + look)
        to('rules')
    for w in (390, 320):
        m = page(w, 800, True)
        m.evaluate("location.hash = '#rules'")
        m.locator('#main [data-a=xfw][data-v="%s"]' % A.id).click()
        for pg, sel in (('rules', '.rr'), ('objs', '[data-a=xoedit]')):
            m.evaluate("p => { location.hash = '#' + p }", pg)
            m.wait_for_selector('#main ' + sel)
            ok(m.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'Handy %d, %s: nichts ragt hinaus' % (w, pg))
            small = m.evaluate('[...document.querySelectorAll("#main button, #main input")].filter(x => x.offsetParent && x.getBoundingClientRect().height < 40).map(x => x.outerHTML.slice(0, 90))')
            ok(not small, 'und alles lässt sich treffen %s' % small[:3])
            over = m.evaluate('''[...document.querySelectorAll("#main .lh")].filter(x => x.children.length > 1).filter(x => {
                const r = document.createRange(); r.selectNodeContents(x.children[0]);
                const a = r.getBoundingClientRect(), b = x.children[1].getBoundingClientRect();
                return a.right > b.left && a.left < b.right && a.bottom > b.top && a.top < b.bottom }).map(x => x.innerText)''')
            ok(not over, 'keine Überschrift liegt unter ihrem Knopf %s' % over)
            shot(m, 'handy-%d-%s' % (w, pg))
        m.evaluate("location.hash = '#rules'")
        m.locator('#main [data-a=xnew]').first.click()
        m.wait_for_selector('#r-name')
        ok(m.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'auch das Formular nicht')
        shot(m, 'handy-%d-form' % w)
        m.close()
    b.close()

GO_ON[0] = False
srv.stop()
ok(not ERRS, 'keine Fehler im Browser %s' % ERRS[:3])
print('e2e_regeln: ' + ('%d FEHLER' % len(BAD) if BAD else 'alles ok') + ', Bilder: ' + SHOTS)
os._exit(1 if BAD else 0)
