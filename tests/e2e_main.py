#!/usr/bin/env python3
# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The Main profile end to end in Chromium: the real app; the firewalls answer like central_main.py of os-scdeck (both real halves together:
test/t_centralmain.py). Taking the template, assigning interfaces and networks, everything left behind with its reason, trial, a change on the spot,
undo, hostile names, three looks on a PC and a phone. Starts everything itself: python tests/e2e_main.py [folder for pictures]"""
import base64, copy, hashlib, json, os, socket, sys, tempfile, threading, time, zlib
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from cheroot import wsgi
from playwright.sync_api import sync_playwright
from tests.fake_opn import FakeOpn
from app.fleet import sha
from app.main import create_app
from app.mains import unpack
from app.mainprofile import oid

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
            raise AssertionError('nicht eingetreten: ' + js)
        p.wait_for_timeout(60)


H = lambda x: hashlib.sha256(json.dumps(x, sort_keys=True).encode()).hexdigest()      # noqa: E731
I = lambda k, n, kind='lan', *nets: {'key': k, 'name': n, 'kind': kind, 'nets': list(nets)}      # noqa: E731,E741
AL = lambda n, t, c, **kw: dict({'name': n, 'enabled': '1', 'type': t, 'proto': '', 'counters': '', 'updatefreq': '', 'content': c, 'expire': '', 'description': '', 'path_expression': ''}, **kw)      # noqa: E731
R = lambda i, n, a, z, act='allow', **kw: dict({'id': i, 'name': n, 'src_zones': [a], 'dst_zones': [z], 'action': act}, **kw)      # noqa: E731
EMPTY = {'url': {}, 'av': {}, 'ips': {}, 'groups': {}}
TPL = {'v': 1, 'ifs': [I('wan', 'WAN', 'wan'), I('lan', 'LAN', 'lan', '192.168.1.0/24'), I('opt1', 'IoT', 'lan', '192.168.20.0/24'), I('opt3', 'Gäste', 'lan', '192.168.30.0/24'), I('opt2', 'WireGuard', 'vpn')],
       'zones': {'lan': {'name': 'LAN', 'members': ['lan'], 'managed': True}, 'iot': {'name': 'IoT', 'members': ['opt1'], 'managed': True}, 'gast': {'name': 'Gäste', 'members': ['opt3'], 'managed': True}, 'vpn': {'name': 'VPN', 'members': ['opt2'], 'managed': True},
                 'inet': {'name': 'Internet', 'kind': 'external', 'members': ['wan']}},
       'addresses': {}, 'services': {}, 'sections': [], 'devs': {'aa:bb:cc:00:11:22': '<img src=x onerror=window.BOESE=1>Konsole'}, 'profiles': dict(EMPTY, url={'kinder': {'categories': {'games': 'override'}, 'override': True}}),
       'aliases': [AL('Laender', 'geoip', 'RU\nKP'), AL('Drucker', 'host', '192.168.1.50'), AL('Zugang', 'urltable', '', left='secret'), AL('Heimnetz', 'network', '192.168.1.0/24')],
       'policies': [R('p1', 'Länder sperren', 'lan', 'inet', 'deny', dst=['alias:Laender']), R('p2', 'IoT nicht ins LAN', 'iot', 'lan', 'deny', dst=['192.168.1.0/24']), R('p3', 'Konsole', 'lan', 'inet', src=['dev:aa:bb:cc:00:11:22']),
                    R('p4', 'Von unterwegs', 'vpn', 'lan'), R('p5', 'Altes Labor sperren', 'lan', 'inet', 'deny', dst=['172.30.0.0/24']), R('p6', 'Gäste ins Internet', 'gast', 'inet'), R('p7', 'Web', 'lan', 'inet', prof={'url': 'kinder'}), R('p8', 'IoT ins Internet', 'iot', 'inet', section='Geräte <i>')]}
HERE = {'v': 1, 'ifs': [I('wan', 'WAN', 'wan'), I('lan', 'Büro', 'lan', '10.4.0.0/23'), I('opt1', 'Kameras', 'lan', '10.4.8.0/24'), I('opt5', 'Labor', 'lan', '10.4.9.0/24')], 'zones': {'lan': {'name': 'Büro', 'kind': 'internal', 'members': ['lan'], 'managed': True}},
        'aliases': {'Laender': '0' * 64}, 'profiles': EMPTY, 'sections': [], 'geoip': False, 'own': [{'id': 'x1', 'name': 'Telefonanlage', 'action': 'allow', 'on': True, 'wide': False}, {'id': 'x2', 'name': 'Rest sperren', 'action': 'deny', 'on': True, 'wide': True}],
        'mine': {'aliases': {}, 'profiles': {}, 'n': 0, 'sha': None}, 'touched': [], 'kept': []}
PICK = {'v': 1, 'devs': [['aa:bb:cc:00:00:01', 'Drucker <b>Flur</b>', '10.4.0.31'], ['aa:bb:cc:00:00:02', 'Kasse', '']], 'apps': [['youtube', 'YouTube', 'streaming'], ['netflix', 'Netflix', 'streaming'], ['zoom', 'Zoom', 'video_call']],
        'aliases': [['Laender', 'geoip', 'Von hier']], 'outside': [['__qfeeds_malware_ip', 'Q-Feeds']]}

with socket.socket() as s_:
    s_.bind(('127.0.0.1', 0))
    WEB = s_.getsockname()[1]
opn = FakeOpn()
app = create_app({'UI_PASSWORD': PW, 'OPNSENSE_URL': opn.url, 'OPNSENSE_KEY': opn.key, 'OPNSENSE_SECRET': opn.secret, 'DATA_DIR': tempfile.mkdtemp(), 'HUB_PORT': '6599'}, start_poller=False)
FL, RO = app.extensions['sarah']['fleet'], app.extensions['sarah']['rollout']
srv = wsgi.Server(('127.0.0.1', WEB), app, numthreads=6)
threading.Thread(target=srv.safe_start, daemon=True).start()
BASE = 'http://127.0.0.1:%d' % WEB


def pack(d):
    d = dict(d, sha=H(d), rules='a' * 64)
    return base64.b64encode(zlib.compress(json.dumps(d).encode())).decode()


class Fw:
    def __init__(self, name, tpl=None, here=None, right='full'):
        self.id, self.tpl, self.h, self.right, self.rules, self.look, self.done, self.trial, self.undo, self.hold, self.got, self.brief, self.old = FL.add(name, 'own', 'near', 'none', '192.168.1.10', 6599), tpl, copy.deepcopy(here), right, 'a' * 64, None, None, None, None, False, None, {}, False
        self.key, self.bad, self.answers = 'k' * 20 + self.id, True, True
        FL.d[self.id].update(state='check', key=sha(sha(self.key)), number='123456', t=0, report={'right': 'view'})
        FL.confirm(self.id, True)

    def tick(self):
        rep = {'host': 'fw', 'opnsense': '26.7.11', 'plugin': '2.2.0', 'uptime': 900000, 'devices': 22, 'incidents': 0, 'cpu': 12, 'mem': 41, 'services': [], 'right': self.right, 'allow': {} if self.right == 'view' else dict.fromkeys(('lists', 'main', 'ways', 'edit'), self.right), 'ways': {}, 'can': ['lists'] if self.old else ['lists', 'main'], 'sent': int(time.time())}
        d = {'id': self.id, 'key': self.key, 'report': rep}
        if self.right != 'view':
            L = {'addr': [], 'web_block': [], 'web_allow': [], 'feed_free': [], 'feeds': [], 'mine': {}, 'part': {}}
            d['lists'] = {'v': 1, 'pub': RO.d['key'] and RO.d['key']['pub'], 'base': H(L), 'lists': L, 'trial': self.trial, 'undo': self.undo, 'proposal': None, 'done': self.done, 'main': dict(self.brief, rules=self.rules)}
            if self.look and self.look['what'] == 'check':
                self.saw = unpack(self.look['z'])
                d['lists']['look'] = {'id': self.look['id'], 'what': 'check', 'bad': [[x['id'], 'unknown_app', 'Kegeln'] for x in self.saw['policies'] if x['name'] == 'IoT nicht ins LAN' and self.bad]}
            elif self.look and self.look['what'] == 'pick' and not self.answers:
                d['lists']['look'] = {'id': self.look['id'], 'what': 'pick', 'err': 'failed'}
            elif self.look:
                x = dict({'template': self.tpl, 'here': self.h, 'pick': PICK}[self.look['what']])
                d['lists']['look'] = dict(self.look, z=pack(x))
        a = FL.call('/report', d)[1]
        self.look = None
        j = a.get('job') or {}
        if 'look' in j:
            self.look = j['look']
        elif self.trial and not self.hold:
            self.done, self.undo, self.trial = {'id': self.trial, 's': 'ok', 'why': '', 'no': []}, self.trial, None
        elif j.get('p') and j['id'] not in ((self.done or {}).get('id'), self.trial):
            o = json.loads(j['p'])
            if o['do'] == 'undo':
                self.done, self.undo, self.brief = {'id': o['id'], 's': 'ok', 'why': '', 'no': []}, None, {}
                return
            self.got, self.trial = unpack(o['z']), o['id']
            self.brief = {'n': len(self.got['policies']), 'sha': o['sha'], 'touched': []}
            self.h['mine'], self.h['touched'], self.h['kept'] = {'aliases': {}, 'profiles': {}, 'n': 1, 'sha': o['sha']}, [], o['keep']


FWS, GO_ON = [], [True]


def beat():
    while GO_ON[0]:
        for f in list(FWS):
            f.tick()
        time.sleep(.25)


threading.Thread(target=beat, daemon=True).start()
def nav(p, to):
    if to == 'fw':
        return p.click('#nav [data-v=fws]')
    p.evaluate("p => { location.hash = '#' + p }", to)
    p.wait_for_timeout(200)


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

    def act(p, a, v=None, w='#main'):
        p.locator(w + ' [data-a="%s"]' % a + ('[data-v="%s"]' % v if v is not None else '')).first.click()

    def shot(p, n):
        p.screenshot(path=SHOTS + '/%s.png' % n, full_page=True)
    T = lambda s='#main': p.text_content(s)      # noqa: E731
    has = lambda t: 'document.querySelector("#main").textContent.includes(%s)' % json.dumps(t)      # noqa: E731
    p = page()
    print('== 1 Vorlage holen')
    nav(p, 'main')
    ok('Verbinde zuerst' in T(), 'ohne Firewall sagt die Seite, was fehlt')
    A = Fw('Zuhause', tpl=TPL, here=HERE)
    B = Fw('Büro Süd', here=HERE)
    C = Fw('Ferienhaus', here=HERE, right='view')
    FWS += [A, B, C]
    RO.password(GO)
    until(p, 'document.querySelectorAll("#main [data-a=msrc]").length === 2')
    ok('Darf nur angesehen werden' in T() and 'Passwörter und Schlüssel' in T(), 'was mitkommt, was dort bleibt, und wer nicht darf')
    shot(p, '1-vorlage')
    act(p, 'msrc', A.id)
    act(p, 'mtake', A.id)
    until(p, has('Vorlage von Zuhause'))
    ok('8 Richtlinien, 4 Aliase und 3 innere Interfaces' in T(), 'die Vorlage liegt im SC Manager')
    until(p, has('Noch nichts übertragen'))
    shot(p, '2-uebersicht')

    print('== 2 Interfaces zuordnen')
    act(p, 'mset', B.id)
    until(p, has('Welches Interface ist welches?'))
    ok('Tunnel werden nie übertragen' in T() and p.locator('[data-a=mif][aria-pressed=true]').count() == 1, 'nur WAN heißt gleich und ist vorgeschlagen, Tunnel stehen nicht zur Wahl')
    ok('Was soll mitkommen?' in T() and p.locator('#main [data-a=mcat]').count() == 0, 'ohne Zutun kommt alles mit')
    act(p, 'mall_', 'some')
    until(p, 'document.querySelectorAll("#main [data-a=mcat]").length === 2')
    act(p, 'mcat', '')
    until(p, has('Diese Sperren fehlen dann') + ' === false && document.querySelector("#main [data-a=mcat][aria-pressed=false]") !== null')
    act(p, 'mcat', 'Geräte <i>')
    until(p, has('Wähle mindestens eine Kategorie'))
    ok(p.locator('[data-a=mnext]').count() == 0, 'ohne Kategorie geht es nicht weiter')
    shot(p, '3a-kategorien')
    act(p, 'mall_', 'all')
    until(p, 'document.querySelectorAll("#main [data-a=mcat]").length === 0')
    ok(p.locator('[data-a=mif][data-v="wan lan"]').count() == 0, 'ein WAN lässt sich nicht mit einem LAN verwechseln')
    act(p, 'mif', 'lan lan')
    until(p, 'document.querySelector("[data-v=\\"lan lan\\"]").getAttribute("aria-pressed") === "true"')
    act(p, 'mif', 'opt1 opt1')
    until(p, 'document.querySelector("[data-v=\\"opt1 opt1\\"]").getAttribute("aria-pressed") === "true"')
    ok('Ohne Zuordnung: Gäste' in T() and 'unverändert: Labor' in T(), 'was offen bleibt, steht da')
    shot(p, '3-interfaces')
    act(p, 'mnext')

    print('== 3 Offene Punkte')
    ok('2 Punkte brauchen deine Entscheidung' in T() and '172.30.0.0/24' in T() and 'Laender' in T() and p.locator('[data-a=mnext]').count() == 0, 'fremdes Netz, Alias mit gleichem Namen und die Sperre dazu: ohne Antwort geht es nicht weiter')
    shot(p, '4-offen')
    act(p, 'mal', 'new Laender')
    until(p, has('1 Punkt braucht'))
    p.fill('#main [data-mv="172.30.0.0/24"] >> nth=0', '10.4.77.0/24')
    p.locator('#main [data-mv="172.30.0.0/24"]').first.press('Tab')
    until(p, has('Alles ist entschieden'))
    act(p, 'mnext')

    print('== 4 Prüfen')
    t = T()
    ok('5 Richtlinien' in t and 'Netz von Büro' in t and '192.168.1.0/24' in t, 'vorher und nachher stehen nebeneinander')
    ok('einzelnes Gerät: <img' in t and p.evaluate('window.BOESE') is None, 'das Gerät mit Namen, der Name bleibt Text')
    ok('Gehört zu einem VPN-Tunnel' in t and 'Enthält Zugangsdaten' in t and 'Interface Gäste' in t, 'jeder Grund in Worten')
    ok('Rest sperren' in t and 'wird nie erreicht' in t and 'GeoIP-Datenbank' in t and 'Passwort geht nicht mit' in t, 'Hinweise: Reihenfolge, GeoIP, Passwort im Schutzprofil')
    act(p, 'mpos', 'before')
    until(p, '!%s' % has('wird nie erreicht'))
    p.fill('#main [data-mv="dev:aa:bb:cc:00:11:22"]', '10.4.0.77')
    p.locator('#main [data-mv="dev:aa:bb:cc:00:11:22"]').press('Enter')
    p.locator('#main h2').first.click()
    until(p, has('6 Richtlinien'))
    act(p, 'redit', oid('pp8'))
    until(p, has('Regel aus dem Main-Profil anpassen'))
    act(p, 'rleave')
    until(p, has('Von dir weggelassen'))
    ok('5 Richtlinien' in T(), 'ein Gerät von hier eingetragen: kommt mit; eine Regel weggelassen: bleibt da')
    shot(p, '5-pruefen')
    act(p, 'mnext')
    until(p, has('Das geht auf Büro Süd nicht'))
    ok('Die Anwendung Kegeln kennt diese Firewall nicht' in T() and p.locator('[data-a=mnext]').count() == 0, 'die Firewall hat selbst geprüft und nennt die Regel, die sie nicht kann')
    shot(p, '5b-geprueft')
    B.bad = False
    act(p, 'mdrop', 'p2')
    until(p, has('4 Richtlinien'))

    print('== 4b Im Entwurf ändern und ergänzen')
    act(p, 'rnew')
    until(p, has('Neue Regel'))
    until(p, '!%s' % has('werden gerade geholt'))
    act(p, 'rsave')
    ok('Gib der Regel einen Namen' in T(), 'ohne Namen geht es nicht')
    p.fill('#r-name', 'Drucker <i>nur</i> hier')
    act(p, 'rsz', 'lan')
    p.fill('#r-src', 'flur')
    ok(p.locator('#main .sg [data-v="src|dev:aa:bb:cc:00:00:01"]').count() == 1 and 'Drucker <b>Flur</b>' in T(), 'Geräte kommen mit Namen von der neuen Firewall, der Name bleibt Text')
    act(p, 'radd', 'src|dev:aa:bb:cc:00:00:01')
    p.fill('#r-services', '9100')
    act(p, 'rsave')
    ok('steht noch im Suchfeld' in T(), 'ein halb eingetippter Port geht nicht verloren')
    p.locator('#r-services').press('Enter')
    p.fill('#r-dst', '10.4.9.7')
    p.locator('#r-dst').press('Enter')
    p.fill('#r-apps', 'you')
    act(p, 'radd', 'apps|youtube')
    act(p, 'rtadd')
    act(p, 'rday', '0 5')
    p.select_option('#r-at', '')
    shot(p, '5c-regel')
    act(p, 'rsave')
    until(p, '!!document.querySelector("#main .rr")')
    t = T()
    ok('Eigene' in t and 'Drucker <i>nur</i> hier' in t and 'TCP 9100' in t and 'YouTube' in t and 'Mo, Di, Mi, Do, Fr, Sa 08:00 bis 17:00' in t, 'die eigene Regel steht in der Liste, mit allem, was sie sagt')
    ok(p.locator('#main .rr > span').first.text_content().startswith('Drucker <i>nur'), 'am gewählten Platz: vorn')
    act(p, 'rdown', p.locator('#main .rr [data-a=rdown]').first.get_attribute('data-v'))
    until(p, 'document.querySelector("#main .rr > span").textContent.startsWith("Länder")')
    ok(True, 'mit den Pfeilen verschoben')
    act(p, 'redit', oid('pp7'))
    ok(p.input_value('#r-name') == 'Web', 'eine Regel aus Main ändern')
    act(p, 'ract', 'reject')
    p.fill('#r-name', 'Web gesperrt')
    act(p, 'rsave')
    until(p, has('Web gesperrt'))
    ok('Angepasst' in T(), 'sie ist als angepasst gekennzeichnet')
    act(p, 'anew')
    p.fill('#r-aname', 'Mein Alias')
    p.fill('#r-acontent', '10.4.0.9')
    act(p, 'asave')
    until(p, has('höchstens 31 Zeichen'))
    p.fill('#r-aname', 'Laender')
    act(p, 'asave')
    until(p, has('gibt es dort schon'))
    p.fill('#r-aname', 'Kassen')
    act(p, 'asave')
    until(p, has('Eigene Aliase'))
    act(p, 'redit', p.locator('#main .rr [data-a=redit]').nth(1).get_attribute('data-v'))
    p.fill('#r-dst', 'kass')
    act(p, 'radd', 'dst|alias:Kassen')
    act(p, 'rsave')
    until(p, has('Alias Kassen'))
    act(p, 'aedit', 'Kassen')
    act(p, 'akill')
    until(p, has('Weiter geht es, wenn'))
    ok('Alias Kassen gibt es dort nicht' in T() and p.locator('[data-a=mnext]').count() == 0, 'ein fehlender Alias wird an der Regel genannt und hält auf')
    act(p, 'anew')
    p.fill('#r-aname', 'Kassen')
    p.fill('#r-acontent', '10.4.0.9')
    act(p, 'asave')
    until(p, '!%s' % has('gibt es dort nicht'))
    shot(p, '5d-entwurf')
    act(p, 'mend')
    until(p, has('Entwurf öffnen'))
    ok('Entwurf' in T(), 'die Übersicht zeigt den Entwurf, übertragen ist nichts')
    ok(B.got is None and any(x[1] == 'Kasse' for x in PICK['devs']) and 'Kasse"' not in open(FL.dir + '/main.json').read(), 'auf der Festplatte liegen nur Geräte, die eine Regel nennt')
    act(p, 'mset', B.id)
    until(p, has('Welches Interface'))
    act(p, 'mnext')
    until(p, '%s || %s' % (has('Alles ist entschieden'), has('Das kommt auf')))
    if 'Alles ist entschieden' in T():
        act(p, 'mnext')
    ok('Web gesperrt' in T() and 'Kassen' in T(), 'später weiter: alles noch da')
    act(p, 'mnext')
    p.wait_for_selector('#m-pw')
    p.fill('#m-pw', 'falsch-falsch')
    act(p, 'mgo')
    until(p, has('stimmt nicht'))
    B.hold = True
    p.fill('#m-pw', GO)
    shot(p, '6-uebertragen')
    act(p, 'mgo')
    until(p, has('Auf Probe'))
    B.hold = False
    until(p, has('Wie das Main-Profil'))
    o = B.got
    ok([x['name'] for x in o['policies']] == ['Länder sperren', 'Drucker <i>nur</i> hier', 'Konsole', 'Altes Labor sperren', 'Web gesperrt'] and o['pos'] == 'before' and o['policies'][2]['src'] == ['10.4.0.77'], 'angekommen ist genau, was die Vorschau zeigte')
    ok([a['name'] for a in o['aliases']] == ['Laender_Main', 'Heimnetz', 'Kassen'] and o['policies'][0]['dst'] == ['alias:Laender_Main'], 'der dortige Alias bleibt, der vom Main-Profil heißt anders')

    print('== 5 Änderung vor Ort, neu abgleichen')
    ok(o['policies'][1]['src'] == ['dev:aa:bb:cc:00:00:01'] and o['policies'][1]['dst'] == ['10.4.9.7', 'alias:Kassen'] and 'prof' not in o['policies'][4], 'die eigene Regel und der Alias sind dabei')
    rid = o['policies'][4]['id']
    B.brief['touched'] = B.h['touched'] = [['policies', rid, 'Web <b>x</b>', 'changed']]
    A.rules = 'b' * 64
    until(p, has('1 Änderung vor Ort'))
    until(p, has('Auf Zuhause hat sich seitdem etwas geändert'))
    ok('Web <b>x</b>' in T() and 'Von selbst wird nichts überschrieben' in T(), 'beides steht da, mit Zeit')
    shot(p, '7-vor-ort')
    nav(p, 'fw')
    until(p, has('1 Änderung vor Ort'))
    nav(p, 'main')
    act(p, 'mset', B.id)
    until(p, has('Welches Interface'))
    ok(p.locator('[data-a=mif][aria-pressed=true]').count() == 3, 'die Zuordnung ist noch da')
    act(p, 'mnext')
    ok('1 Punkt braucht' in T() and 'dort geändert' in T(), 'die Änderung will entschieden sein')
    act(p, 'mtou', 'keep ' + rid)
    until(p, has('Alles ist entschieden'))
    act(p, 'mnext')
    act(p, 'mnext')
    p.wait_for_selector('#m-pw')
    p.fill('#m-pw', GO)
    p.press('#m-pw', 'Enter')
    until(p, has('Wie das Main-Profil'))
    ok(B.h['kept'] == [rid], 'übertragen, die Ausnahme geht mit')

    print('== 6 Zurücknehmen, Rechte')
    act(p, 'maskundo', B.id)
    p.fill('#mu-pw', GO)
    act(p, 'mundo', B.id)
    until(p, has('Zurückgenommen'))
    C.right, C.old = 'full', True
    until(p, has('SC Deck ist dort zu alt'))
    ok(p.locator('[data-a=mset][data-v="%s"]' % C.id).count() == 0, 'eine Firewall mit älterem SC Deck wird genannt und nicht angeboten')

    print('== 7 Drei Looks, PC und Handy')
    q = page(390, 844, True)
    for s, x in (('pc', p), ('handy', q)):
        nav(x, 'main')
        for l in ('passage', 'wasserlinie', 'signal'):
            x.evaluate("l => document.querySelector('#looks [data-l=' + l + ']').click()", l)
            act(x, 'mset', B.id)
            until(x, has('Welches Interface'))
            for st in range(3):
                x.wait_for_timeout(80)
                wide = x.evaluate('[document.documentElement.scrollWidth - innerWidth, ...[...document.querySelectorAll("#main *")].filter(e => e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).display !== "inline").map(e => e.className || e.tagName)]')
                ok(wide[0] <= 0 and len(wide) == 1, '%s, %s, Schritt %d: nichts ragt heraus %s' % (s, l, st, wide if len(wide) > 1 or wide[0] > 0 else ''))
                small = x.evaluate('[...document.querySelectorAll("#main *")].filter(e => e.childNodes.length && [...e.childNodes].some(n => n.nodeType === 3 && n.textContent.trim()) && parseFloat(getComputedStyle(e).fontSize) < 13 && parseFloat(getComputedStyle(e).fontSize) > 0).length')
                ok(small == 0, '%s, %s, Schritt %d: keine Schrift unter 13 px' % (s, l, st))
                shot(x, '8-%s-%s-%d' % (s, l, st))
                if st == 2:
                    for a in ('rnew', 'anew'):
                        act(x, a)
                        x.wait_for_selector('#main .rf')
                        if a == 'rnew':
                            act(x, 'rtadd')
                            act(x, 'radd', 'src|ifnet:opt5')
                        x.wait_for_timeout(150)
                        wide = x.evaluate('[document.documentElement.scrollWidth - innerWidth, ...[...document.querySelectorAll("#main *")].filter(e => e.scrollWidth > e.clientWidth + 1 && !["INPUT", "SELECT"].includes(e.tagName) && getComputedStyle(e).display !== "inline").map(e => e.className || e.tagName)]')
                        small = x.evaluate('[...document.querySelectorAll("#main *")].filter(e => e.childNodes.length && [...e.childNodes].some(n => n.nodeType === 3 && n.textContent.trim()) && parseFloat(getComputedStyle(e).fontSize) < 13 && parseFloat(getComputedStyle(e).fontSize) > 0).length')
                        ok(wide[0] <= 0 and len(wide) == 1 and not small, '%s, %s, %s: nichts ragt heraus, Schrift lesbar %s %s' % (s, l, a, wide, small))
                        shot(x, '9-%s-%s-%s' % (s, l, a))
                        act(x, 'rend')
                if st < 2 and x.locator('[data-a=mnext]').count():
                    act(x, 'mnext')
            act(x, 'mend')
    GO_ON[0] = False
    b.close()
ok(not ERRS, 'keine Fehler im Browser ' + str(ERRS[:3] if ERRS else ''))
print('ERGEBNIS: ' + ('ALLES OK' if not BAD else '%d FEHLER' % len(BAD)))
os._exit(1 if BAD else 0)
