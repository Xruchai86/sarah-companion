#!/usr/bin/env python3
# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Every other area of the firewalls in Chromium: the real app; the firewalls answer like central_areas.py of os-scdeck (both real halves together:
test/t_centralbridge.py). A new VLAN with its interface for two firewalls, what the other one cannot tell, a refusal by OPNsense at the right field,
first one then the other, settings, a secret, a change made there in between, areas nobody agreed to, a user without the right, hostile names, three
looks, PC and phone. python tests/e2e_bereiche.py [folder]"""
import copy
import hashlib
import json
import os
import re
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
PW, GO, BAD, ERRS, FWS, ON = 'ein-langes-passwort', 'mein-freigabe-wort', [], [], [], [True]


def ok(c, m, more=''):
    print(('  OK     ' if c else '  FEHLER ') + m + ('' if c else ' ' + str(more)[:400]), flush=True)
    if not c:
        BAD.append(m)


H = lambda x: hashlib.sha256(json.dumps(x, sort_keys=True).encode()).hexdigest()      # noqa: E731
F = lambda k, n, t='text', hlp='', adv=False, sec=False: [k, n, t, hlp, adv, sec]      # noqa: E731
FORM = {'vlan': [F('if', 'Übergeordnete Schnittstelle', 'dropdown'), F('tag', 'VLAN-Tag', 'text', '802.1Q VLAN-Tag zwischen 1 und 4094'), F('pcp', 'VLAN-Priorität', 'dropdown', '', True), F('descr', 'Beschreibung')],
        'interface': [F('if', 'Gerät', 'dropdown'), F('descr', 'Beschreibung'), F('enable', 'Aktiviert', 'checkbox'), F('type4', 'IPv4-Konfiguration', 'dropdown'), F('ipaddr', 'IPv4-Adresse')],
        'psk': [F('ident', 'Kennung'), F('Key', 'Schlüssel', 'password', '', False, True)],
        'wg_server': [F('name', 'Name'), F('pubkey', 'Öffentlicher Schlüssel'), F('privkey', 'Privater Schlüssel', 'password', '', False, True), F('port', 'Port'), F('tunneladdress', 'Adresse'), F('endpoint', 'Endpunkt'), F('peer_dns', 'DNS'), F('allowed_ips', 'Netze'), F('mtu', 'MTU')],
        'wg_client': [F('enabled', 'Aktiviert', 'checkbox'), F('name', 'Name'), F('pubkey', 'Öffentlicher Schlüssel'), F('tunneladdress', 'Adresse'), F('servers', 'Tunnel', 'select_multiple')],
        'monit': [F('interval', 'Abstand der Prüfung', 'text', 'In Sekunden'), F('alerts', 'Meldungen', 'select_multiple'), F('hosts', 'Ausnahmen', 'list'), F('server', 'Nur dort', 'fixed', 'Lässt sich nur an der Firewall selbst ändern.')],
        'dhcp_range': [F('interface', 'Schnittstelle', 'dropdown'), F('constructor', 'Konstruktor', 'dropdown', '', True), F('start_addr', 'Von'), F('end_addr', 'Bis'), F('description', 'Beschreibung')], 'dnsmasq': [F('enable', 'Aktiviert', 'checkbox'), F('interface', 'Schnittstellen', 'select_multiple'), F('port', 'Port')],
        'deck.zones': [F('name', 'Name'), F('kind', 'Art', 'dropdown'), F('members', 'Schnittstellen', 'select_multiple'), F('managed', 'Von SC Deck übernommen', 'checkbox')],
        'deck.rule': [F('name', 'Name'), F('src', 'Von Zone', 'select_multiple'), F('dst', 'Zu Zone', 'select_multiple'), F('services', 'Dienste', 'textbox'), F('action', 'Aktion', 'dropdown')]}
PAGE = ('monit', 'dnsmasq')
AREA = {'vlan': 'net', 'interface': 'net', 'psk': 'vpn', 'wg_server': 'vpn', 'wg_client': 'vpn', 'monit': 'services', 'dhcp_range': 'dns', 'dnsmasq': 'dns', 'deck.zones': 'deck_net', 'deck.rule': 'edit'}
C = lambda k, n, t='': [k, n, t, '', False, False]      # noqa: E731
SHOWS = {'log': {'form': [C('timestamp', 'Zeit'), C('severity', 'Stufe'), C('process_name', 'Programm'), C('pid', 'Prozess'), C('line', 'Meldung')], 'acts': [],
                 'ask': [['text', 'Suchen', 'text', '', [], False], ['severity', 'Stufe', 'dropdown', '', [['', 'Alle'], ['Error', 'Nur Fehler']], False]]},
         'states': {'form': [C('interface', 'Schnittstelle'), C('proto', 'Protokoll'), C('src_addr', 'Quelle'), C('dst_addr', 'Ziel'), C('bytes', 'Menge', 'bytes'), C('descr', 'Regel')],
                    'acts': [['kill', 'Trennen', 'Das Gerät baut sie bei Bedarf neu auf.', 'deck_logs', False], ['flush', 'Alle trennen', 'Alles im Netz stockt kurz.', 'deck_logs', True], ['mark', 'Merken', 'Schreibt eine Notiz dazu.', 'deck_logs', False, [['note', 'Notiz', 'text', '', [], True]]]], 'ask': [['text', 'Suchen', 'text', '', [], False]]},
         'ping': {'form': [C('send', 'Gesendet'), C('avg', 'Mittel (ms)')], 'acts': [], 'ask': [['hostname', 'Name oder Adresse', 'text', '', [], True]]}}
SHOWS['health'] = {'form': [C('what', 'Wovon'), C('name', 'Wert'), C('course', 'Verlauf', 'spark'), C('now', 'Zuletzt')], 'acts': [], 'ask': []}
SAREA = {'health': 'system', 'log': 'deck_logs', 'states': 'deck_logs', 'ping': 'system'}
TYPE4 = [['none', 'Keine'], ['staticv4', 'Statische IPv4'], ['dhcp', 'DHCP']]


RAN = []


class Fw:
    fail = ''                                              # what it says when it does not take a change
    """answers like central_areas.py"""
    def __init__(self, name, nics, rows, allow):
        self.name, self.nics, self.rows, self.allow, self.n, self.done, self.undo, self.jobs = name, nics, copy.deepcopy(rows), allow, 0, None, None, []
        self.id = FL.add(name, 'own', 'near', 'none', '192.168.1.10', 6515)
        FL.d[self.id].update(state='active', key=sha('k' + self.id), t=int(time.time()))
        FWS.append(self)

    def view(self, things):
        out = {}
        for t in [x for x in things if x in FORM]:
            page = t in PAGE
            R = self.rows.setdefault(t, {})
            sec = {f[0] for f in FORM[t] if f[5]}
            O = {'vlan': {'if': [[x, y] for x, y in self.nics], 'pcp': [['0', 'Bester Versuch (0)'], ['7', 'Netzwerksteuerung (7)']]}, 'interface': {'if': [[x, y] for x, y in self.nics] + [[r['vlanif'], 'VLAN ' + r['tag']] for r in self.rows.get('vlan', {}).values()], 'type4': TYPE4}, 'monit': {'alerts': [['start', 'Start'], ['stop', 'Stopp']]}}.get(t, {})
            nets, zones = [[i, r['descr']] for i, r in self.rows.get('interface', {}).items()], [[i, r['name']] for i, r in self.rows.get('deck.zones', {}).items()]
            O = O or {'dhcp_range': {'interface': nets}, 'dnsmasq': {'interface': nets}, 'deck.zones': {'kind': [['internal', 'Intern'], ['external', 'Internet']], 'members': nets},
                      'deck.rule': {'src': zones, 'dst': [['self', 'Diese Firewall']] + zones, 'action': [['allow', 'erlauben'], ['deny', 'sperren']]}}.get(t, {})
            out[t] = {'acts': [['restart', 'Neu starten', 'Die Überwachung ist dabei kurz aus.']] if page else [], 'area': AREA[t], 'kind': 'page' if page else 'list', 'here': True, 'ops': ['set', 'run', 'apply'] if page else ['set', 'add', 'del', 'apply'], 'form': FORM[t], 'takes': {'interface': {'if': ['vlan']}, 'dhcp_range': {'interface': ['interface']}, 'dnsmasq': {'interface': ['interface']}, 'deck.zones': {'members': ['interface']}, 'deck.rule': {'src': ['deck.zones'], 'dst': ['deck.zones']}}.get(t, {}), 'gives': {'vlan': 'vlanif', 'interface': '', 'deck.zones': ''}.get(t),
                      'rows': {i: {k: (True if v else None) if k in sec else v for k, v in r.items() if k in {f[0] for f in FORM[t]}} for i, r in R.items()}, 'sums': {i: H(r) for i, r in R.items()}, 'options': O,
                      'new': None if page else {f[0]: None if f[5] else {'pcp': '0', 'enable': '1', 'type4': 'none', 'kind': 'internal', 'action': 'allow'}.get(f[0], '') for f in FORM[t]}}
        return {'v': 1, 'cat': [[t, a, 'page' if t in PAGE else 'list'] for t, a in AREA.items() if a in self.allow] + [[t, a, 'show'] for t, a in SAREA.items() if a in self.allow], 'things': out}

    def show(self, d):
        t, q, n = d['thing'], d['q'], d['page']
        need, more = None, False
        if t == 'log':
            R = [['', {'timestamp': '2026-12-31T1%d:%02d:00' % (self.n % 2, 59 - i), 'severity': 'Error' if i % 5 == 0 else 'Notice', 'process_name': 'dnsmasq', 'pid': '77', 'line': '%s %d <img src=x onerror=window.BOESE=1>' % (self.name, i)}, []] for i in range(60)]
            R = [r for r in R if q.get('text', '') in r[1]['line'] and q.get('severity', '') in r[1]['severity']]
            R, more = R[(n - 1) * 25:n * 25], len(R) > n * 25
        elif t == 'states':
            R = [['s1/1', {'interface': 'LAN', 'proto': 'tcp', 'src_addr': '192.168.1.77', 'dst_addr': '203.0.113.9', 'bytes': '12500000', 'descr': 'Internet'}, ['kill', 'mark']]]
        elif t == 'health':
            R = [['', {'what': 'processor', 'name': 'user', 'course': '1;4;;9;2<svg onload=window.BOESE=1>;3', 'now': '3'}, []]]
        else:
            need, R = (None, [['', {'send': '3', 'avg': '12.5'}, []]]) if q.get('hostname') else ('hostname', [])
        return {'v': 1, 'cat': self.view([])['cat'], 'thing': t, 'meta': dict({'area': SAREA[t], 'kind': 'show', 'here': True, 'ops': ['run', 'apply'], 'gives': None, 'takes': {}, 'new': None, 'options': {}}, **SHOWS[t]), 'q': dict({k[0]: k[3] for k in SHOWS[t]['ask']}, **q), 'page': n, 'more': more, 'need': need, 'rows': R}

    def check(self, d):
        bad = []
        for n, s in enumerate(d['steps']):
            if s['op'] != 'add' and s['thing'] not in SHOWS and d['seen'][s['thing']][s['id']] != H(self.rows[s['thing']][s['id']]):
                return [['', 'changed', '', '']]
            if s['thing'] == 'vlan' and s['op'] != 'del' and not 1 <= int(s['data'].get('tag', '1')) <= 4094:
                bad.append([n, 'invalid', 'tag', 'Das Tag muss zwischen 1 und 4094 liegen.'])
        return bad

    def apply(self, d):
        made = {}
        for s in d['steps']:
            R, x = self.rows.setdefault(s['thing'], {}), dict(s['data'])
            for k, v in x.items():
                for i, r in made.items():
                    x[k] = x[k].replace('{%s.vlanif}' % i, r.get('vlanif', '')).replace('{%s}' % i, r.get('_id', ''))
            if s['op'] == 'run':
                RAN.append((self.name, s['thing'], x['act'], *([x['note']] if 'note' in x else [])))
            elif s['op'] == 'del':
                R.pop(s['id'])
            elif s['op'] == 'set':
                R[s['id']].update(x)
            else:
                self.n += 1
                i = 'opt%d' % self.n if s['thing'] == 'interface' else '00000000-0000-4000-8000-%012d' % self.n
                R[i] = dict(x, **({'vlanif': 'vlan0%d' % self.n} if s['thing'] == 'vlan' else {}))
                made[s['id']] = dict(R[i], _id=i)

    def tick(self):
        FL.d[self.id].update(t=int(time.time()), report={'right': 'full', 'can': ['lists', 'main', 'edit', 'areas'], 'allow': {a: 'full' for a in self.allow}, 'host': self.name, 'services': [], 'zones': [], 'ways': {}})
        FL.d[self.id]['last'] = int(time.time())
        said = {'pub': (RO.d['key'] or {}).get('pub'), 'base': 'c' * 64, 'lists': {'addr': [], 'web_block': [], 'web_allow': [], 'feed_free': [], 'feeds': []}}
        if self.done:
            said['done'] = self.done
        if self.undo:
            said['undo'] = self.undo
        out = RO.exchange(self.id, FL.d[self.id], dict(said))
        j = out.get('job') or {}
        if 'look' in j:
            q, d = j['look'], unpack(j['look']['z'])
            RO.exchange(self.id, FL.d[self.id], dict(said, look=dict({'id': q['id'], 'what': q['what']}, **({'z': pack(self.view(d['things']))} if q['what'] == 'areas' else {'z': pack(self.show(d))} if q['what'] == 'show' else {'bad': self.check(d)}))))
        elif 'p' in j:
            o = json.loads(j['p'])
            self.jobs.append(o)
            if o['do'] == 'areas':
                d = unpack(o['z'])
                self.before, bad = copy.deepcopy(self.rows), self.check(d)
                if not bad and not self.fail:
                    self.apply(d)
                self.done = {'id': o['id'], 's': 'refused' if bad else 'ok', 'why': 'changed' if bad else ''}
                if self.fail:
                    self.done.update(s='back', why=self.fail)
            else:
                self.rows, self.done = self.before, {'id': o['id'], 's': 'ok', 'why': ''}
            self.undo = o['id'] if o['do'] == 'areas' and not bad else None


with socket.socket() as s_:
    s_.bind(('127.0.0.1', 0))
    WEB = s_.getsockname()[1]
opn = FakeOpn()
app = create_app({'UI_PASSWORD': PW, 'OPNSENSE_URL': opn.url, 'OPNSENSE_KEY': opn.key, 'OPNSENSE_SECRET': opn.secret, 'DATA_DIR': tempfile.mkdtemp(), 'HUB_PORT': '6599'}, start_poller=False)
FL, RO, AR, US = (app.extensions['sarah'][k] for k in ('fleet', 'rollout', 'areas', 'users'))
threading.Thread(target=wsgi.Server(('127.0.0.1', WEB), app, numthreads=6).safe_start, daemon=True).start()
BASE = 'http://127.0.0.1:%d' % WEB
RO.password(GO)
HOME = Fw('Zuhause', [['igc0', 'igc0 (LAN)'], ['igc1', 'igc1 (Frei)']], {'interface': {'lan': {'if': 'igc0', 'descr': 'LAN <img src=x onerror=window.BOESE=1>', 'enable': '1', 'type4': 'staticv4', 'ipaddr': '192.168.1.1/24'}},
          'wg_server': {'t1': {'name': 'wg0', 'pubkey': 'U' * 43 + '=', 'privkey': 'streng-geheim', 'port': '51820', 'tunneladdress': '10.10.10.1/24', 'endpoint': '', 'peer_dns': '', 'allowed_ips': '', 'mtu': ''}}, 'wg_client': {'c1': {'enabled': '1', 'name': 'Laptop', 'pubkey': 'L' * 43 + '=', 'tunneladdress': '10.10.10.2/32', 'servers': 't1'}},
          'psk': {'u1': {'ident': 'büro', 'Key': 'streng-geheim'}}, 'monit': {'': {'interval': '120', 'alerts': 'start', 'hosts': 'a.example,b.example', 'server': 'nas.haus.lan'}}}, ('net', 'vpn', 'services', 'deck_logs', 'system'))
OFFICE = Fw('Büro', [['ix0', 'ix0'], ['igc1', 'igc1 (Frei)']], {'interface': {}, 'monit': {'': {'interval': '60', 'alerts': '', 'hosts': '', 'server': ''}}}, ('net', 'deck_logs'))
OLD = Fw('Oma', [], {}, ())


def loop():
    while ON[0]:
        for f in FWS:
            with RO.lock:                                        # the way fleet.py calls it
                f.tick()
        time.sleep(0.12)


threading.Thread(target=loop, daemon=True).start()

with sync_playwright() as pw:
    br = pw.chromium.launch()
    p = br.new_page(viewport={'width': 1360, 'height': 900})
    p.set_default_timeout(9000)
    p.on('pageerror', lambda e: ERRS.append(str(e)))
    p.on('console', lambda m: ERRS.append(m.text) if m.type == 'error' and '401' not in m.text and '400' not in m.text else None)
    shot = lambda n: p.screenshot(path='%s/%s.png' % (SHOTS, n), full_page=True)      # noqa: E731
    text = lambda: p.inner_text('#main')      # noqa: E731

    def wait(t, gone=False):
        try:
            p.locator('#main').get_by_text(t).first.wait_for(state='detached' if gone else 'visible')
        except Exception:
            shot('fehler')
            print(text()[:1500], ERRS[:4])
            raise

    def press(t, n=0, exact=True):
        p.locator('#main').get_by_role('button', name=t, exact=exact).nth(n).click()

    def go(page):
        p.evaluate("h => { location.hash = h; }", page)
        p.wait_for_timeout(150)
    p.goto(BASE + '/#areas')
    ok(not ERRS, 'die Seite startet', ERRS)
    p.fill('#pw', PW)
    p.keyboard.press('Enter')
    print('== 1 Alle Bereiche')
    wait('VLANs')
    ok('auf 2 von 3 erlaubt' in text() and 'auf 1 von 3 erlaubt' in text() and 'noch nicht erlaubt' in text(), 'bei jedem Bereich steht, auf wie vielen Firewalls er erlaubt ist')
    p.fill('#b-q', 'dhcp')
    ok('DHCP-Bereiche' in text() and 'VLANs' not in text(), 'die Suche findet Seiten')
    p.fill('#b-q', '')
    shot('1-alle-bereiche')

    print('== 2 Ein neues VLAN für zwei Firewalls')
    p.click('button[aria-label="VLANs öffnen"]')
    wait('Noch nichts da.')
    ok(p.locator('#main button[data-a="bfw"][disabled]').count() == 1 and 'Darf nur angesehen werden' in text(), 'die dritte ist gesperrt, mit dem Grund')
    ok(p.locator('#nav .subs').get_by_role('button', name='Schnittstellen', exact=True).count() == 1, 'im Menü stehen die Seiten desselben Bereichs')
    press('Zuhause', exact=False)
    wait('Stand von Zuhause')
    press('Hinzufügen')
    wait('VLAN-Tag')
    ok('VLAN-Priorität' not in text(), 'seltene Einstellungen sind zuerst zu')
    press('Alle Einstellungen zeigen', exact=False)
    wait('VLAN-Priorität')
    p.get_by_label('Übergeordnete Schnittstelle').select_option('igc0')
    p.get_by_label('VLAN-Tag').fill('5000')
    p.get_by_label('Beschreibung').fill('Gäste')
    press('Büro', exact=False)
    wait('Bekommt es auch')
    shot('2-vlan-formular')
    press('In den Entwurf')
    wait('1 Änderung wartet', gone=False)
    wait('2 Änderungen warten')
    ok(re.search(r'VLAN-Tag:\s+5000', text()) and 'Neu' in text(), 'es steht als neu in der Liste')
    go('#a_interface')
    wait('192.168.1.1/24')
    ok(p.evaluate('window.BOESE') is None and '<img' in text(), 'ein böser Name bleibt Text')
    press('Hinzufügen')
    ok('IPv4-Adresse' not in text(), 'die Adresse erscheint erst bei fester Adresse')
    p.get_by_label('Gerät').select_option(label='Gäste (neu)')
    p.get_by_label('Beschreibung').fill('GAESTE')
    p.get_by_label('IPv4-Konfiguration').select_option('staticv4')
    p.get_by_label('IPv4-Adresse').fill('192.168.30.1/24')
    press('In den Entwurf')
    wait('GAESTE')
    press('Prüfen und übertragen')
    wait('hier noch auswählen')
    ok('Weiter geht es, wenn' in text() and 'Übergeordnete Schnittstelle: hier noch auswählen' in text(), 'was die andere Firewall nicht kennt, muss man dort wählen')
    shot('3-entscheiden')
    press('Öffnen und entscheiden')
    p.get_by_label('Übergeordnete Schnittstelle').select_option('ix0')
    press('In den Entwurf')
    wait('Zuerst prüfen')
    press('Prüfen')
    wait('Noch geht nicht alles')
    ok(text().count('Das Tag muss zwischen 1 und 4094 liegen.') == 2, 'die Ablehnung steht am Eintrag, in den Worten von OPNsense', text())
    for _ in range(2):
        press('Öffnen und entscheiden')
        wait('Das Tag muss zwischen')
        p.get_by_label('VLAN-Tag').fill('30')
        press('In den Entwurf')
        wait('Zurück')
        p.wait_for_timeout(300)
    press('Prüfen')
    wait('Freigabe-Passwort')
    ok('VLAN-Tag: 30' in text() and 'Gerät: Gäste (neu)' in text(), 'vor der Freigabe steht jede Änderung in Worten da')
    shot('4-freigeben')
    p.click('#main button[data-a="bfirst"][data-v="%s"]' % HOME.id)
    p.fill('#b-pw', 'falsch-falsch')
    press('Auf Zuhause übertragen')
    wait('stimmt nicht')
    ok(not HOME.jobs, 'mit falschem Passwort geht nichts hinaus')
    p.fill('#b-pw', GO)
    press('Auf Zuhause übertragen')
    wait('Die erste hat es übernommen')
    ok(HOME.rows['interface']['opt2']['if'] == 'vlan01' and not OFFICE.jobs, 'die erste hat VLAN und Schnittstelle, die zweite wartet', HOME.rows)
    shot('5-die-erste')
    press('Auf die übrigen übertragen')
    wait('Zuletzt übertragen')
    ok([r['tag'] for r in OFFICE.rows['vlan'].values()] == ['30'] and list(OFFICE.rows['vlan'].values())[0]['if'] == 'ix0', 'die zweite hat es mit ihrer eigenen Karte')
    press('Zurücknehmen')
    p.fill('#bu-pw', GO)
    press('Zurücknehmen')
    wait('Zuletzt zurückgenommen')
    ok('opt2' not in HOME.rows['interface'] and not OFFICE.rows['vlan'], 'zurückgenommen auf beiden')

    print('== 3 Einstellungen, Geheimnisse, Änderungen vor Ort')
    go('#a_monit')
    wait('Abstand der Prüfung')
    ok('a.example, b.example' in text() and 'Start' in text(), 'die Seite zeigt den Stand der Firewall', text())
    press('Ändern')
    p.get_by_label('Abstand der Prüfung').fill('90')
    ok(p.locator('.fld', has_text='Nur dort').locator('input, select, textarea').count() == 0 and 'nas.haus.lan' in p.locator('.fld', has_text='Nur dort').inner_text(), 'was nur an der Firewall geht, ist zu sehen und nicht zu ändern')
    press('Stopp')
    p.get_by_label('Ausnahmen').fill('a.example\nc.example')
    shot('6-einstellungen')
    press('In den Entwurf')
    wait('geändert')
    AR_ops = AR.d['fw'][HOME.id]['ops'][0]['data']
    ok(AR_ops == {'interval': '90', 'alerts': 'start,stop', 'hosts': 'a.example,c.example'}, 'nur was sich geändert hat, kommt in den Entwurf', AR_ops)
    HOME.rows['monit']['']['interval'] = '300'
    AR.ask(HOME.id, ['monit'])
    p.wait_for_timeout(1200)
    go('#areas')
    go('#a_monit')
    wait('Dort inzwischen geändert')
    press('Meine Änderung behalten')
    wait('Dort inzwischen geändert', gone=True)
    press('Meine Änderung verwerfen')
    wait('geändert', gone=True)
    press('Neu starten')
    wait('Neu starten wartet auf die Freigabe')
    ok(not RAN and p.get_by_role('button', name='Ändern').count() == 0, 'eine Aktion wartet wie jede andere Änderung')
    go('#areas')
    press('Prüfen und übertragen')
    wait('Eine Aktion lässt sich nicht zurücknehmen')
    shot('6b-aktion')
    press('Prüfen')
    wait('Freigabe-Passwort')
    p.fill('#b-pw', GO)
    press('Auf Zuhause übertragen')
    wait('Zuletzt übertragen')
    ok(RAN == [('Zuhause', 'monit', 'restart')], 'freigegeben: einmal ausgeführt', RAN)
    for HOME.fail, say, bad in (('apply refused: Es wurde nichts installiert. Aktualisiere zuerst OPNsense auf <b>26.7.11.', 'Es wurde nichts installiert. Aktualisiere zuerst OPNsense auf <b>26.7.11.', 'Die Regeln'),
                                ('apply failed', 'Die Firewall hat die Änderung nicht angenommen.', 'Die Regeln')):
        go('#a_monit')
        press('Neu starten')
        wait('Neu starten wartet auf die Freigabe')
        go('#areas')
        press('Prüfen und übertragen')
        press('Prüfen')
        wait('Freigabe-Passwort')
        p.fill('#b-pw', GO)
        press('Auf Zuhause übertragen')
        wait(say)
        ok('Dort gilt wieder der Stand davor' in text() and bad not in text(), 'nimmt die Firewall es nicht an, steht ihr eigener Grund da: ' + say[:30], text()[:600])
        HOME.fail = ''
        press('Verwerfen')
    go('#a_psk')
    wait('büro')
    ok('streng' not in p.content() and 'Schlüssel: hinterlegt' not in p.content() or 'streng' not in p.content(), 'ein Schlüssel erscheint nirgends')
    press('Ändern')
    p.get_by_label('Schlüssel').fill('neuer-geheimer')
    press('In den Entwurf')
    wait('Geändert')
    ok('neuer-geheimer' not in p.content() and 'neuer-geheimer' not in p.evaluate("fetch('/api/rollout', {headers: {'X-Requested-With': 'sarah'}}).then(r => r.text())"), 'auch der neue wird nie mehr gezeigt')
    press('Verwerfen')
    go('#a_dhcp')
    p.wait_for_timeout(500)
    ok('DNS und DHCP' in text() and 'Das geht mit Absicht nur dort' in text(), 'ein Bereich ohne Zustimmung zeigt nichts und sagt, wo man ihn erlaubt', text())

    print('== 3b Logs und Anzeigen')
    go('#a_z_log')
    wait('Zuhause 0 <img')
    ok(p.evaluate('window.BOESE') is None and 'Büro 0' not in text() and 'Prozess' not in text(), 'zuerst eine Firewall, mit den wichtigen Spalten', text())
    press('Weitere zeigen')
    wait('Zuhause 40 <img')
    ok(p.locator('.ant tbody tr').count() == 50, 'die nächste Seite kommt dazu')
    press('Büro', exact=False)
    wait('Büro 0 <img')
    ok(p.locator('.ant thead th').first.inner_text() == 'Firewall', 'mehrere Firewalls stehen in einer Tabelle')
    T = p.eval_on_selector_all('.ant tbody tr', "L => L.map(r => r.querySelector('td:nth-child(2)').innerText.trim())")
    ok(len(T) == 75 and T == sorted(T, reverse=True), 'nach der Zeit gemischt', T[:5])
    p.locator('.ant').get_by_role('button', name='Einzelheiten').first.click()
    wait('Prozess')
    shot('7-log')
    p.get_by_label('Suchen').fill('Zuhause 5')
    p.get_by_label('Stufe').select_option('Error')
    p.keyboard.press('Enter')
    p.get_by_label('Suchen').press('Enter')
    wait('Zuhause 55 <img')
    ok(p.locator('.ant tbody tr').count() == 3 and p.get_by_label('Suchen').input_value() == 'Zuhause 5', 'gesucht wird auf allen gewählten', text())
    go('#a_z_ping')
    wait('Fülle zuerst aus')
    p.get_by_label('Name oder Adresse').fill('example.org')
    press('Senden')
    wait('12.5')
    ok(True, 'was eine Angabe braucht, wartet darauf')
    go('#a_z_states')
    wait('203.0.113.9')
    ok('12,5 MB' in text(), 'Mengen stehen lesbar da', text())
    p.set_viewport_size({'width': 920, 'height': 900})
    LAID = p.evaluate("() => [...document.querySelectorAll('.ant td > .nw')].map(e => e.getClientRects().length > 1 || e.offsetHeight > 24)")
    ok(LAID and not any(LAID), 'eine Adresse bricht nicht um', LAID)
    p.set_viewport_size({'width': 1360, 'height': 900})
    p.locator('.ant').get_by_role('button', name='Einzelheiten').first.click()
    press('Trennen')
    wait('1 Änderung wartet')
    shot('8-verbindung')
    ok(len(RAN) == 1, 'ein Knopf wartet auf die Freigabe')
    press('Prüfen und übertragen')
    wait('Eine Aktion lässt sich nicht zurücknehmen')
    ok('Trennen' in text() and 'Offene Verbindungen' in text() and 'LAN' in text(), 'und steht dort mit Namen', text())
    press('Prüfen')
    wait('Freigabe-Passwort')
    p.fill('#b-pw', GO)
    press('Auf Zuhause übertragen')
    wait('Zuletzt übertragen')
    for _ in range(40):
        if len(RAN) > 1:
            break
        p.wait_for_timeout(150)
    ok(RAN[-1] == ('Zuhause', 'states', 'kill'), 'freigegeben: einmal ausgeführt', RAN)
    go('#a_z_log')
    go('#a_z_states')
    wait('203.0.113.9')
    p.locator('.ant').get_by_role('button', name='Einzelheiten').first.click()
    press('Merken')
    p.locator('#b-note').wait_for()
    p.locator('form[aria-label=Merken]').get_by_role('button', name='Merken').click()
    wait('Es fehlt noch: Notiz')
    ok('wartet' not in text(), 'was ein Knopf braucht, muss da sein')
    p.fill('#b-note', 'Drucker <b>')
    shot('8b-angabe')
    p.locator('form[aria-label=Merken]').get_by_role('button', name='Merken').click()
    wait('1 Änderung wartet')
    press('Prüfen und übertragen')
    wait('Notiz: Drucker <b>')
    ok(True, 'und steht vor der Freigabe da')
    press('Prüfen')
    wait('Freigabe-Passwort')
    p.fill('#b-pw', GO)
    press('Auf Zuhause übertragen')
    for _ in range(60):
        if RAN[-1][2] == 'mark':
            break
        p.wait_for_timeout(150)
    ok(RAN[-1] == ('Zuhause', 'states', 'mark', 'Drucker <b>'), 'die Angabe kommt auf der Firewall an', RAN)

    print('== 3c Ein neues Netz in einem Gang')
    HOME.allow += ('dns', 'deck_net', 'edit')
    HOME.rows.update({'dnsmasq': {'': {'enable': '1', 'interface': 'lan', 'port': '0'}}, 'deck.zones': {'lan': {'name': 'Heimnetz', 'kind': 'internal', 'members': 'lan', 'managed': '1'}, 'wan': {'name': 'WAN', 'kind': 'external', 'members': '', 'managed': '0'}}})
    AR.ask(HOME.id, ['vlan', 'dnsmasq', 'deck.zones'])
    p.wait_for_timeout(1500)
    go('#areas')
    p.click('button[aria-label="Neues Netz öffnen"]')
    wait('Karte, über die das VLAN läuft')
    ok(p.locator('#main button[data-a="nfw"][aria-pressed="true"]').count() == 1, 'zuerst ist eine Firewall gewählt')
    for f in (HOME, OFFICE):
        p.click('#main button[data-a="nfw"][data-v="%s"]' % f.id)
    p.locator('#main h2').get_by_text('Zuhause').wait_for()
    press('In den Entwurf')
    wait('Bitte einen Namen')
    ok('Eine Zahl von 1 bis 4094' in text(), 'was fehlt, steht am Feld')
    p.fill('#n-name', 'Gäste')
    p.fill('#n-tag', '30')
    ok(p.get_by_label('Adresse der Firewall in diesem Netz').input_value() == '192.168.30.1/24' and p.get_by_label('Geräte bekommen Adressen von').input_value() == '192.168.30.100', 'Adresse und Bereich sind vorgeschlagen')
    ok(p.get_by_label('Karte, über die das VLAN läuft').input_value() == 'igc0', 'die Karte des Heimnetzes auch')
    p.get_by_label('Adresse der Firewall in diesem Netz').fill('192.168.1.5/24')
    press('In den Entwurf')
    wait('Das überschneidet sich mit')
    p.get_by_label('Adresse der Firewall in diesem Netz').fill('10.30.0.1/24')
    ok(p.get_by_label('Geräte bekommen Adressen von').input_value() == '10.30.0.100', 'der Bereich folgt der Adresse')
    p.click('#main button[data-a="nfw"][data-v="%s"]' % OFFICE.id)
    p.locator('#main h2').get_by_text('Büro').wait_for()
    wait('Freie Karte', gone=True)
    p.locator('#main select').nth(1).select_option('ix0')
    ok('Dort ist „DNS und DHCP“ nicht erlaubt' in text() and 'Ohne Regeln kommt aus dem neuen Netz niemand heraus' in text(), 'was dort nicht geht, steht dabei', text())
    press('Heimnetz', exact=False)
    shot('9-neues-netz')
    for look in ('wasserlinie', 'signal'):
        p.click('#looks button[data-l="%s"]' % look)
        shot('9-neues-netz-' + look)
    p.click('#looks button[data-l="passage"]')
    p.set_viewport_size({'width': 390, 'height': 800})
    p.wait_for_timeout(300)
    ok(p.evaluate('() => document.documentElement.scrollWidth - innerWidth') <= 0, 'am Handy ragt nichts hinaus')
    shot('9-neues-netz-handy')
    p.set_viewport_size({'width': 1360, 'height': 900})
    press('In den Entwurf')
    wait('Zuerst prüfen')
    ok(AR.d['fw'][HOME.id]['ops'] and len(AR.d['fw'][HOME.id]['ops']) == 8 and len(AR.d['fw'][OFFICE.id]['ops']) == 2, 'jede Firewall bekommt nur, was dort erlaubt ist', [[o['thing'] for o in AR.d['fw'][f.id]['ops']] for f in (HOME, OFFICE)])
    ok('Gäste ins Internet' in text() and 'Von Zone: Gäste (neu)' in text(), 'jede Änderung steht einzeln da', text())
    shot('9-entwurf')
    press('Prüfen')
    wait('Freigabe-Passwort')
    p.click('#main button[data-a="bfirst"][data-v="%s"]' % HOME.id)
    p.fill('#b-pw', GO)
    press('Auf Zuhause übertragen')
    wait('Die erste hat es übernommen')
    new = [i for i, r_ in HOME.rows['interface'].items() if r_['descr'] == 'Gaeste'][0]
    z = [i for i, r_ in HOME.rows['deck.zones'].items() if r_['name'] == 'Gäste'][0]
    ok(HOME.rows['dnsmasq']['']['interface'] == 'lan,' + new and HOME.rows['deck.zones'][z]['members'] == new and [(r_['src'], r_['dst']) for r_ in HOME.rows['deck.rule'].values()] == [(z, 'self'), (z, 'lan'), (z, 'wan')], 'dort hängt alles zusammen', HOME.rows)
    press('Auf die übrigen übertragen')
    wait('Zuletzt übertragen')

    go('#a_dhcp')
    wait('Hinzufügen')
    press('Hinzufügen')
    wait('In den Entwurf')
    press('Alle Einstellungen zeigen', exact=False)
    ok('Konstruktor' in text(), 'ein Feld, das heißt wie etwas in JavaScript selbst (constructor), stört das Formular nicht')
    press('Abbrechen')

    print('== 3d Ein Gerät für WireGuard')
    go('#a_wgdev')
    wait('Unter welcher Adresse ist die Firewall')
    ok(p.locator('#w-addr').input_value() == '10.10.10.3/32', 'die nächste freie Adresse steht schon da')
    press('Gerät anlegen')
    wait('Ein Name oder eine IP-Adresse, ohne Port')
    p.fill('#w-name', 'Handy')
    p.fill('#w-at', 'vpn.example.de')
    shot('9-wireguard')
    SENT = []
    p.on('request', lambda r_: SENT.append((r_.url, r_.post_data or '')))
    press('Gerät anlegen')
    wait('Handy ist vorbereitet')
    conf_ = p.locator('.wgc').inner_text()
    key = re.search('PrivateKey = (.+)', conf_)[1]
    ok('Endpoint = vpn.example.de:51820' in conf_ and p.locator('svg.wgp path').count() == 1, 'die Einstellungen und das Bild dazu', conf_)
    d_ = [o['draft'] if 'draft' in o else o for o in AR.d['fw'][HOME.id]['ops'] if o['thing'] == 'wg_client']
    ok(len(d_) == 1 and '10.10.10.3/32' in json.dumps(d_), 'im Entwurf steht das Gerät', d_)
    shot('9-wireguard-fertig')
    try:
        import io
        import zxingcpp
        from PIL import Image
        got = [x.text for x in zxingcpp.read_barcodes(Image.open(io.BytesIO(p.locator('svg.wgp').screenshot())))]
        ok(got and got[0].strip() == conf_.strip(), 'eine Kamera liest aus dem Bild genau das', got)
    except ImportError:
        print('  NICHT GEPRÜFT: das Bild mit einem Leser (pip install zxing-cpp pillow)')
    with p.expect_download() as dl:
        press('Datei laden')
    ok(dl.value.suggested_filename == 'Handy.conf' and open(dl.value.path(), encoding='utf-8').read() == conf_.rstrip('\n') + '\n', 'dieselben als Datei', dl.value.suggested_filename)
    p.set_viewport_size({'width': 390, 'height': 800})
    p.wait_for_timeout(300)
    ok(p.evaluate('() => document.documentElement.scrollWidth - innerWidth') <= 0, 'am Handy ragt nichts hinaus')
    shot('9-wireguard-handy')
    p.set_viewport_size({'width': 1360, 'height': 900})
    press('Zum Entwurf')
    wait('Zuerst prüfen')
    ok(SENT and not [x for x in SENT if key in x[0] + x[1]] and key not in json.dumps([AR.d, FL.d, RO.d]) and key not in p.content(), 'der private Schlüssel hat den Browser nicht verlassen und ist danach weg')
    press('Alles verwerfen')
    p.wait_for_timeout(600)

    print('== 3e Ein Verlauf als Linie')
    go('#a_z_health')
    wait('processor')
    ok(p.locator('.ant svg.spk path').count() == 1 and p.locator('.ant svg.spk path').get_attribute('d').count('M') == 3 and not p.evaluate('window.BOESE'), 'eine Linie mit Lücken, Fremdes darin wird nicht ausgeführt', p.locator('.ant').inner_html())
    ok(p.locator('.ant svg.spk').bounding_box()['width'] >= 130, 'und sie ist breit genug zum Lesen')
    shot('9-verlauf')

    print('== 4 Löschen, drei Looks, Handy')
    go('#a_interface')
    wait('192.168.1.1/24')
    p.wait_for_timeout(1500)                                     # after a change the firewall shows its state once more
    press('Löschen')
    wait('Wird gelöscht')
    press('Behalten')
    wait('Wird gelöscht', gone=True)
    over = "() => document.documentElement.scrollWidth - innerWidth"
    for look in ('passage', 'wasserlinie', 'signal'):
        p.click('#looks button[data-l="%s"]' % look)
        shot('pc-' + look)
        ok(p.evaluate(over) <= 0, 'PC, %s: nichts ragt hinaus' % look)
    for w in (390, 320):
        p.set_viewport_size({'width': w, 'height': 800})
        for h in ('#areas', '#a_z_log', '#a_interface', '#a_monit'):
            go(h)
            p.wait_for_timeout(500)
            ok(p.evaluate(over) <= 0, 'Handy %d, %s: nichts ragt hinaus' % (w, h), p.evaluate(over))
            shot('handy-%d-%s' % (w, h[1:]))
        go('#a_z_states')
        wait('203.0.113.9')
        p.locator('.ant').get_by_role('button', name='Einzelheiten').first.click()
        BOX = p.evaluate("() => { const r = e => e.getBoundingClientRect(), c = r(document.querySelector('.ant')), b = r(document.querySelector('.ant .btn')), d = r(document.querySelector('.ant .ano .kv')), l = r(document.querySelector('.ant td')); return [b.right - c.right, d.left - l.left, b.width]; }")
        ok(BOX[0] <= 1 and abs(BOX[1]) <= 1 and BOX[2] > 80, 'Handy %d: der Knopf ist ganz zu sehen, die Einzelheiten stehen bündig' % w, BOX)
        shot('handy-%d-einzeln' % w)
        go('#a_monit')
        wait('Abstand der Prüfung')
        press('Ändern')
        shot('handy-%d-form' % w)
        ok(p.evaluate(over) <= 0, 'Handy %d, Formular: nichts ragt hinaus' % w)
        press('Abbrechen')
    ok(not ERRS, 'kein Skriptfehler', ERRS)
    br.close()

print('== 5 Rechte im SC Manager')
c = app.test_client()
hd = {'X-Requested-With': 'sarah'}
ok(c.post('/api/areas/get', json={'fw': HOME.id, 'things': ['vlan']}, headers=hd).status_code == 401, 'ohne Anmeldung nichts')
c.post('/api/login', json={'password': PW}, headers=hd)
ok(c.post('/api/areas/get', json={'fw': HOME.id, 'things': ['interface']}, headers=hd).status_code == 200 and c.post('/api/areas/reboot', json={}, headers=hd).status_code == 404 and c.post('/api/areas/get', json={'fw': HOME.id, 'things': ['interface']}).status_code in (400, 403), 'nur bekannte Aufträge, nur von der eigenen Seite')
r = c.post('/api/areas/ask', json={'fw': [OLD.id], 'things': ['vlan']}, headers=hd)
ok(r.status_code == 400 and 'nur angesehen' in r.get_json()['error'], 'ohne Zustimmung der Firewall lehnt schon die App ab', r.get_data(as_text=True))
ON[0] = False
print('ERGEBNIS: ' + ('%d FEHLER' % len(BAD) if BAD else 'alles ok'))
os._exit(1 if BAD else 0)
