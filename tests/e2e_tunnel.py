#!/usr/bin/env python3
# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The page „VPN-Tunnel“ in Chromium: the real app; the firewalls answer like central_areas.py of os-scdeck (what OPNsense makes of it: test/t_centralbridge.py part d).
Phones into one site with a device that is locked and deleted, two sites in two steps with the port opened last, a second step that fails, a change and its way back,
the same network on both sides, a router in front, the other end of somebody else, gone without a trace, the hint at the zones, PC and phone.
python tests/e2e_tunnel.py [folder]"""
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
    print(('  OK     ' if c else '  FEHLER ') + m + ('' if c else ' ' + str(more)[:900]), flush=True)
    if not c:
        BAD.append(m)


H = lambda x: hashlib.sha256(json.dumps(x, sort_keys=True).encode()).hexdigest()      # noqa: E731
F = lambda k, n, t='text', sec=False: [k, n, t, '', False, sec]      # noqa: E731
FORM = {'wg': [F('enabled', 'Aktiviert', 'checkbox')],
        'wg_server': [F('enabled', 'Aktiviert', 'checkbox'), F('name', 'Name'), F('instance', 'Instanz', 'fixed'), F('pubkey', 'Öffentlicher Schlüssel'), F('privkey', 'Privater Schlüssel', 'password', True), F('port', 'Port'), F('tunneladdress', 'Adresse', 'list'),
                      F('endpoint', 'Endpunkt'), F('peer_dns', 'DNS'), F('allowed_ips', 'Netze'), F('mtu', 'MTU')],
        'wg_client': [F('enabled', 'Aktiviert', 'checkbox'), F('name', 'Name'), F('pubkey', 'Öffentlicher Schlüssel'), F('psk', 'Gemeinsamer Schlüssel', 'password', True), F('tunneladdress', 'Adresse', 'list'), F('serveraddress', 'Gegenstelle'), F('serverport', 'Port dort'),
                      F('servers', 'Tunnel', 'select_multiple'), F('keepalive', 'Lebenszeichen')],
        'interface': [F('if', 'Gerät', 'dropdown'), F('descr', 'Beschreibung'), F('enable', 'Aktiviert', 'checkbox'), F('lock', 'Gegen Löschen geschützt', 'checkbox'), F('type4', 'IPv4', 'dropdown'), F('ipaddr', 'IPv4-Adresse')],
        'unbound': [F('general.enabled', 'Aktiviert', 'checkbox'), F('general.port', 'Port'), F('general.active_interface', 'Schnittstellen', 'select_multiple')],
        'filter': [F('enabled', 'Aktiviert', 'checkbox'), F('action', 'Aktion', 'dropdown'), F('quick', 'Sofort', 'checkbox'), F('interface', 'Schnittstelle', 'select_multiple'), F('direction', 'Richtung', 'dropdown'), F('ipprotocol', 'IP', 'dropdown'),
                   F('protocol', 'Protokoll', 'dropdown'), F('source_net', 'Quelle'), F('destination_net', 'Ziel'), F('destination_port', 'Port'), F('description', 'Beschreibung')],
        'deck.zones': [F('name', 'Name'), F('kind', 'Art', 'dropdown'), F('members', 'Schnittstellen', 'select_multiple'), F('managed', 'Von SC Deck übernommen', 'checkbox'), F('networks', 'Weitere Netze', 'list')],
        'deck.rule': [F('name', 'Name'), F('src', 'Von Zone', 'select_multiple'), F('dst', 'Zu Zone', 'select_multiple'), F('src_net', 'Nur aus', 'textbox'), F('dst_net', 'Nur zu', 'textbox'), F('services', 'Dienste', 'textbox'), F('action', 'Aktion', 'dropdown')]}
PAGE = ('wg', 'unbound')
AREA = {'wg': 'vpn', 'wg_server': 'vpn', 'wg_client': 'vpn', 'interface': 'net', 'unbound': 'dns', 'filter': 'fw', 'deck.zones': 'deck_net', 'deck.rule': 'edit'}
TAKES = {'interface': {'if': ['wg_server:device']}, 'wg_client': {'servers': ['wg_server']}, 'unbound': {'general.active_interface': ['interface']}, 'filter': {'interface': ['interface']}, 'deck.zones': {'members': ['interface']},
         'deck.rule': {'src': ['deck.zones'], 'dst': ['deck.zones']}}
NEW = {'enabled': '1', 'enable': '1', 'quick': '1', 'lock': '1', 'action': 'pass', 'direction': 'in', 'ipprotocol': 'inet', 'protocol': 'any', 'kind': 'internal', 'managed': '0', 'type4': 'none'}
C = lambda k, n, t='': [k, n, t, '', False, False]      # noqa: E731
SHOWS = {'if_now': ('net', [C('description', 'Schnittstelle'), C('identifier', 'Kennung'), C('addr4', 'IPv4')]), 'wg_now': ('vpn', [C('name', 'Name'), C('type', 'Art'), C('if', 'Karte'), C('peer-status', 'Zustand'), C('latest-handshake-age', 'Vor', 'secs')])}
KEY = lambda c: c * 42 + 'A='      # noqa: E731


class Fw:
    """answers like central_areas.py; what it is told to do it does to its own rows"""
    def __init__(self, name, wan, rows, allow, key):
        self.name, self.wan, self.allow, self.key, self.n, self.fail, self.done, self.undo, self.jobs, self.online = name, wan, allow, key, 0, '', None, None, [], []
        self.rows = dict({'wg': {'': {'enabled': '0'}}, 'wg_server': {}, 'wg_client': {}, 'filter': {}, 'unbound': {'': {'general.enabled': '1', 'general.port': '', 'general.active_interface': 'lan'}}}, **copy.deepcopy(rows))
        self.id = FL.add(name, 'own', 'near', 'none', '192.168.1.10', 6515)
        FL.d[self.id].update(state='active', key=sha('k' + self.id), t=int(time.time()))
        FWS.append(self)

    def view(self, things):
        out = {}
        for t in [x for x in things if x in FORM and AREA[x] in self.allow]:
            page, R, sec = t in PAGE, self.rows.setdefault(t, {}), {f[0] for f in FORM[t] if f[5]}
            nets, zones, tuns = [[i, r['descr']] for i, r in self.rows['interface'].items()], [[i, r['name']] for i, r in self.rows.get('deck.zones', {}).items()], [[i, r['name']] for i, r in self.rows['wg_server'].items()]
            O = {'interface': {'if': [['igc0', 'igc0'], ['igc1', 'igc1']] + [['wg' + r['instance'], 'wg' + r['instance']] for r in self.rows['wg_server'].values()], 'type4': [['none', 'Keine'], ['staticv4', 'Statisch'], ['dhcp', 'DHCP']]}, 'wg_client': {'servers': tuns},
                 'unbound': {'general.active_interface': nets}, 'deck.zones': {'kind': [['internal', 'Intern'], ['external', 'Internet']], 'members': nets}, 'deck.rule': {'src': zones, 'dst': [['self', 'Diese Firewall']] + zones, 'action': [['allow', 'erlauben'], ['deny', 'sperren']]},
                 'filter': {'interface': nets, 'action': [['pass', 'Erlauben'], ['block', 'Sperren']], 'direction': [['in', 'In']], 'ipprotocol': [['inet', 'IPv4'], ['inet46', 'IPv4+IPv6']], 'protocol': [[x, x] for x in ('any', 'TCP/UDP', 'UDP')]}}.get(t, {})
            out[t] = {'acts': [], 'area': AREA[t], 'kind': 'page' if page else 'list', 'here': True, 'ops': ['set', 'apply'] if page else ['set', 'add', 'del', 'apply'], 'form': FORM[t], 'gives': '', 'takes': TAKES.get(t, {}), 'name': 'descr' if t == 'interface' else 'description' if t == 'filter' else 'name',
                      'rows': {i: {k: (True if v else None) if k in sec else v for k, v in dict({f[0]: '' for f in FORM[t]}, **r).items()} for i, r in R.items()}, 'sums': {i: H(r) for i, r in R.items()}, 'options': O,
                      'new': None if page else {f[0]: None if f[5] else NEW.get(f[0], '') for f in FORM[t]}}
            if t == 'wg_server':
                out[t]['device'] = ['wg%s', 'instance']
        return {'v': 1, 'cat': [[t, a, 'page' if t in PAGE else 'list'] for t, a in AREA.items() if a in self.allow] + [[t, a, 'show'] for t, (a, _c) in SHOWS.items() if a in self.allow], 'things': out}

    def show(self, d):
        t = d['thing']
        if t == 'if_now':
            R = [{'description': r['descr'], 'identifier': i, 'addr4': self.wan if i == 'wan' else r.get('ipaddr', '')} for i, r in self.rows['interface'].items()]
        else:
            R = [{'name': r['name'], 'type': 'peer', 'if': 'wg' + self.rows['wg_server'][r['servers']]['instance'], 'peer-status': 'online' if r['name'] in self.online else 'offline', 'latest-handshake-age': '42' if r['name'] in self.online else ''} for r in self.rows['wg_client'].values()]
        return {'v': 1, 'cat': self.view([])['cat'], 'thing': t, 'meta': {'area': SHOWS[t][0], 'kind': 'show', 'here': True, 'ops': ['run', 'apply'], 'gives': None, 'takes': {}, 'new': None, 'options': {}, 'form': SHOWS[t][1], 'acts': [], 'ask': []}, 'q': d['q'], 'page': 1, 'more': False, 'need': None,
                'rows': [['', r, []] for r in R]}

    def check(self, d):
        for s in d['steps']:
            if s['op'] != 'add' and d['seen'][s['thing']][s['id']] != H(self.rows[s['thing']][s['id']]):
                return [['', 'changed', '', '']]
        return []

    def apply(self, d):
        made = {}
        for s in d['steps']:
            R, x = self.rows.setdefault(s['thing'], {}), dict(s['data'])
            x = {k: re.sub(r'\{(new:\d+)(\.device)?\}', lambda m: made[m[1]][m[2] or ''], v) for k, v in x.items()}
            if s['op'] == 'del':
                R.pop(s['id'])
            elif s['op'] == 'set':
                R[s['id']].update(x)
            else:
                self.n += 1
                i = 'opt%d' % self.n if s['thing'] == 'interface' else '00000000-0000-4000-8000-%012d' % self.n
                if s['thing'] == 'wg_server':
                    x.update(instance=str(len(R)), pubkey=self.key, privkey='streng-geheim-' + self.key[:3])
                R[i], made[s['id']] = x, {'': i, '.device': 'wg' + x.get('instance', '')}

    def tick(self):
        FL.d[self.id].update(t=int(time.time()), last=int(time.time()), report={'right': 'full', 'can': ['lists', 'main', 'edit', 'areas'], 'allow': {a: 'full' for a in self.allow}, 'host': self.name, 'services': [], 'zones': [], 'ways': {}})
        said = {'pub': (RO.d['key'] or {}).get('pub'), 'base': 'c' * 64, 'lists': {'addr': [], 'web_block': [], 'web_allow': [], 'feed_free': [], 'feeds': []}}
        said.update({k: v for k, v in (('done', self.done), ('undo', self.undo)) if v})
        j = RO.exchange(self.id, FL.d[self.id], dict(said)).get('job') or {}
        if 'look' in j:
            q, d = j['look'], unpack(j['look']['z'])
            RO.exchange(self.id, FL.d[self.id], dict(said, look=dict({'id': q['id'], 'what': q['what']}, **({'z': pack(self.view(d['things']))} if q['what'] == 'areas' else {'z': pack(self.show(d))} if q['what'] == 'show' else {'bad': self.check(d)}))))
        elif 'p' in j:
            o = json.loads(j['p'])
            self.jobs.append(o)
            if o['do'] == 'areas':
                d = unpack(o['z'])
                bad = self.check(d)
                if not bad and not self.fail:
                    self.before = copy.deepcopy(self.rows)
                    self.apply(d)
                self.done = {'id': o['id'], 's': 'refused' if bad else 'back' if self.fail else 'ok', 'why': 'changed' if bad else self.fail}
                self.undo = None if bad or self.fail else o['id']
            elif self.fail:
                self.done = {'id': o['id'], 's': 'back', 'why': self.fail}
            else:
                self.rows, self.done, self.undo = self.before, {'id': o['id'], 's': 'ok', 'why': ''}, None


with socket.socket() as s_:
    s_.bind(('127.0.0.1', 0))
    WEB = s_.getsockname()[1]
opn = FakeOpn()
app = create_app({'UI_PASSWORD': PW, 'OPNSENSE_URL': opn.url, 'OPNSENSE_KEY': opn.key, 'OPNSENSE_SECRET': opn.secret, 'DATA_DIR': tempfile.mkdtemp(), 'HUB_PORT': '6599'}, start_poller=False)
FL, RO, AR = (app.extensions['sarah'][k] for k in ('fleet', 'rollout', 'areas'))
threading.Thread(target=wsgi.Server(('127.0.0.1', WEB), app, numthreads=6).safe_start, daemon=True).start()
BASE = 'http://127.0.0.1:%d' % WEB
RO.password(GO)


def site(lan, lname='LAN', zones=False):
    r = {'interface': {'wan': {'if': 'igc1', 'descr': 'WAN', 'enable': '1', 'lock': '1', 'type4': 'dhcp', 'ipaddr': ''}, 'lan': {'if': 'igc0', 'descr': lname, 'enable': '1', 'lock': '1', 'type4': 'staticv4', 'ipaddr': lan}}}
    if zones:
        r['deck.zones'] = {'z-lan': {'name': 'LAN', 'kind': 'internal', 'members': 'lan', 'managed': '1', 'networks': ''}, 'z-wan': {'name': 'WAN', 'kind': 'external', 'members': 'wan', 'managed': '0', 'networks': ''}}
        r['deck.rule'] = {'p1': {'name': 'Internet', 'src': 'z-lan', 'dst': 'z-wan', 'src_net': '', 'dst_net': '', 'services': '', 'action': 'allow'}}
    return r


ALL = ('net', 'vpn', 'dns', 'fw', 'deck_net', 'edit')
NORD = Fw('Nord', '203.0.113.9/24', site('192.168.10.1/24', zones=True), ALL, KEY('N'))
SUED = Fw('Sued', '192.168.178.2/24', site('192.168.20.1/24', 'LAN <img src=x onerror=window.BOESE=1>'), ALL[:4], KEY('S'))
TWIN = Fw('Zwilling', '198.51.100.7/24', site('192.168.10.1/24'), ALL[:4], KEY('G'))
SHUT = Fw('West', '198.51.100.8/24', site('192.168.40.1/24'), ('vpn',), KEY('K'))


def loop():
    while ON[0]:
        for f in FWS:
            with RO.lock:                                        # the way fleet.py calls it
                f.tick()
        time.sleep(0.12)


threading.Thread(target=loop, daemon=True).start()
OPEN = lambda f: [(r['interface'], r['protocol'], r['destination_port']) for r in f.rows['filter'].values() if r['interface'] == 'wan']      # noqa: E731

with sync_playwright() as pw:
    br = pw.chromium.launch()
    p = br.new_page(viewport={'width': 1360, 'height': 900})
    p.set_default_timeout(8000)
    p.on('pageerror', lambda e: ERRS.append(str(e)))
    p.on('console', lambda m: ERRS.append(m.text) if m.type == 'error' and '401' not in m.text and '400' not in m.text else None)
    text = lambda: p.inner_text('#main')      # noqa: E731

    def shot(n):
        """PC and phone; nothing may stick out"""
        p.screenshot(path='%s/%s.png' % (SHOTS, n), full_page=True)
        p.set_viewport_size({'width': 390, 'height': 800})
        p.wait_for_timeout(250)
        wide = p.evaluate('() => document.documentElement.scrollWidth - innerWidth')
        p.screenshot(path='%s/%s-handy.png' % (SHOTS, n), full_page=True)
        p.set_viewport_size({'width': 1360, 'height': 900})
        p.wait_for_timeout(150)
        ok(wide <= 0, 'am Handy ragt nichts hinaus (%s)' % n, wide)

    def wait(t, gone=False):
        try:
            p.locator('#main').get_by_text(t).first.wait_for(state='detached' if gone else 'visible')
        except Exception:
            p.screenshot(path=SHOTS + '/fehler.png', full_page=True)
            print(t, '|', text()[:2500], ERRS[:4])
            raise

    def press(t, n=0, exact=True):
        p.locator('#main').get_by_role('button', name=t, exact=exact).nth(n).click()

    def go(page):
        p.evaluate("h => { location.hash = h; }", page)
        p.wait_for_timeout(250)

    def release(first, others=False, word='Zuletzt übertragen'):
        """check, password, out: the way of every change"""
        press('Prüfen')
        wait('Freigabe-Passwort')
        if p.locator('#main button[data-a="bfirst"][data-v="%s"]' % first.id).count():
            p.click('#main button[data-a="bfirst"][data-v="%s"]' % first.id)
        p.fill('#b-pw', GO)
        was_ = len(first.jobs)
        press('Auf %s übertragen' % first.name)
        for _ in range(100):
            if len(first.jobs) > was_ and (AR.public()['fw'][first.id]['job'] or {}).get('s') not in ('queued', 'trial'):
                break
            p.wait_for_timeout(100)
        p.wait_for_timeout(300)
        if others:
            wait('Die erste hat es übernommen')
            return
        wait(word)

    def tunnels():
        go('#areas')
        go('#a_tunnel')

    # the first answer of the overview comes late, after "Neuer Tunnel" was pressed: it must not replace the data of the new step
    p.add_init_script("{ const f = window.fetch; let first = true; window.fetch = async (u, o) => { const r = await f(u, o); if (first && String(u).includes('/api/areas/get')) { first = false; await new Promise(x => setTimeout(x, 4000)); window.LATE = true; } return r; }; }")
    p.goto(BASE + '/#a_tunnel')
    p.fill('#pw', PW)
    p.keyboard.press('Enter')
    print('== 1 Mobile Geräte in einen Standort')
    wait('Noch kein Tunnel')
    shot('1-leer')
    press('Neuer Tunnel')
    wait('Wofür?') if 'Wofür?' in text() else None
    wait('Wie kommen die Geräte herein?')
    p.wait_for_function('window.LATE', timeout=15000)
    p.wait_for_timeout(1500)
    ok('Wie kommen die Geräte herein?' in text(), 'eine späte Antwort der Übersicht stört den neuen Schritt nicht')
    ok(p.locator('#main button[data-a="tufw"]').count() == 4 and p.locator('#main button[data-a="tufw"][aria-pressed="true"]').count() == 1, 'eine Firewall genügt, sie ist schon gewählt')
    try:
        p.wait_for_function("() => (document.querySelector('#main input[data-u^=at]') || {}).value === '203.0.113.9'")
    except Exception:
        p.screenshot(path=SHOTS + '/fehler.png', full_page=True)
        raise
    ok(p.input_value('#u-port') == '51820', 'Adresse und Port stehen schon da')
    press('In den Entwurf')
    wait('Prüfe die markierten Felder.')
    ok('Buchstaben, Ziffern' in text() and not AR.d['fw'].get(NORD.id, {}).get('ops'), 'ohne Namen geht nichts in den Entwurf')
    p.fill('#u-name', 'Unterwegs')
    press('Auch das Internet', exact=False)
    shot('2-mobile-geraete')
    press('In den Entwurf')
    wait('Zuerst prüfen')
    ok('Tunnel Unterwegs: ins Internet' in text() and '51820' in text(), 'jede Änderung steht in Worten da', text())
    shot('3-entwurf')
    release(NORD)
    s1 = next(iter(NORD.rows['wg_server'].items()))
    ok(NORD.rows['wg']['']['enabled'] == '1' and NORD.rows['interface']['opt2']['if'] == 'wg0' and NORD.rows['interface']['opt2']['lock'] == '0' and NORD.rows['unbound']['']['general.active_interface'] == 'lan,opt2', 'Tunnel, Schnittstelle und DNS stehen', NORD.rows)
    z = next(r for r in NORD.rows['deck.zones'].values() if r['name'] == 'Unterwegs')
    ok((z['members'], z['networks'], z['managed']) == ('opt2', s1[1]['tunneladdress'].replace('.1/24', '.0/24'), '1') and [r['name'] for r in NORD.rows['deck.rule'].values()][1:] == ['Tunnel Unterwegs: DNS', 'Tunnel Unterwegs: zu den Netzen hier', 'Tunnel Unterwegs: ins Internet'], 'Zone mit Netz und Richtlinien', NORD.rows['deck.rule'])
    ok(OPEN(NORD) == [('wan', 'UDP', '51820')] and not SUED.jobs and not TWIN.jobs, 'am Internetanschluss ist genau ein Port offen, keine andere Firewall ist beteiligt', OPEN(NORD))
    ok(s1[1]['allowed_ips'] == '0.0.0.0/0,::/0', 'mit Internet geht alles durch den Tunnel', s1)

    print('== 2 Ein Gerät: anlegen, sperren, wieder erlauben, löschen')
    for name in ('Handy', 'Laptop'):
        tunnels()
        wait('Gerät hinzufügen')
        press('Gerät hinzufügen')
        wait('Gerät anlegen')
        p.fill('#w-name', name)
        press('Gerät anlegen')
        wait(name + ' ist vorbereitet')
        conf_ = p.locator('.wgc').inner_text()
        ok('Endpoint = 203.0.113.9:51820' in conf_ and p.locator('svg.wgp path').count() == 1, name + ': Einstellungen und Bild dazu', conf_)
        press('Zum Entwurf')
        wait('Zuerst prüfen')
        release(NORD)
    ok(sorted(r['name'] + r['tunneladdress'][-5:] for r in NORD.rows['wg_client'].values()) == ['Handy.2/32', 'Laptop.3/32'], 'jedes mit eigener Adresse', NORD.rows['wg_client'])
    NORD.online = ['Handy']
    tunnels()
    wait('gerade eben gesehen')
    ok(text().count('Nicht verbunden') == 1, 'wer verbunden ist, steht dabei', text())
    shot('4-geraete')
    press('Sperren', 1)
    wait('Zuerst prüfen')
    release(NORD)
    ok({r['name']: r['enabled'] for r in NORD.rows['wg_client'].values()} == {'Handy': '1', 'Laptop': '0'}, 'gesperrt ist nur das eine')
    tunnels()
    wait('Gesperrt')
    p.locator('#main .le', has_text='Laptop').get_by_role('button', name='Löschen', exact=True).click()
    press('Wirklich löschen')
    wait('Zuerst prüfen')
    release(NORD)
    ok([r['name'] for r in NORD.rows['wg_client'].values()] == ['Handy'], 'und gelöscht auch')

    print('== 3 Zwei Standorte: in zwei Schritten, der Port zuletzt')
    tunnels()
    press('Neuer Tunnel')
    wait('Wie kommen die Geräte herein?')
    press('Zwei Standorte', exact=False)
    wait('Welche Netze verbindet er?')
    p.fill('#u-name', 'Filiale')
    for f in (SUED, TWIN):                                       # Nord and Zwilling have the same network
        p.click('#main button[data-a="tufw"][data-v="%s"]' % f.id)
        p.wait_for_timeout(500)
    wait('Welche Netze verbindet er?')
    p.wait_for_timeout(1500)
    press('In den Entwurf')
    wait('gibt es auf beiden Seiten')
    ok('192.168.10.0/24 gibt es auf beiden Seiten' in text() and not AR.public()['fw'][TWIN.id]['n'], 'gleiche Netze auf beiden Seiten sagt die Seite, und nichts geht in den Entwurf', text())
    shot('5-gleiche-netze')
    p.click('#main button[data-a="tufw"][data-v="%s"]' % TWIN.id)
    p.wait_for_timeout(300)
    p.click('#main button[data-a="tufw"][data-v="%s"]' % SUED.id)
    wait('Hinter einem Router')
    ok(p.locator('#main button[data-a="tuacc"][aria-pressed="true"]').inner_text().startswith('Nord') and p.evaluate('window.BOESE') is None, 'annehmen soll die Seite, die von außen erreichbar ist', text())
    p.click('#main button[data-a="tuacc"][data-v="%s"]' % SUED.id)
    wait('Vor Sued steht noch ein Router')
    shot('6-hinter-router')
    press('In den Entwurf')
    wait('Prüfe die markierten Felder.')
    ok(not AR.public()['fw'][SUED.id]['n'], 'ohne Adresse von außen geht es dort nicht weiter')
    p.click('#main button[data-a="tuacc"][data-v="%s"]' % NORD.id)
    p.wait_for_timeout(300)
    ok(p.input_value('#u-port') == '51821', 'der nächste freie Port', p.input_value('#u-port'))
    shot('7-zwei-standorte')
    press('In den Entwurf')
    wait('Zuerst prüfen')
    release(NORD, others=True)
    press('Auf die übrigen übertragen')
    wait('Zuletzt übertragen')
    ok(len(OPEN(NORD)) == 1 and not OPEN(SUED) and len(NORD.rows['wg_server']) == 2 and len(SUED.rows['wg_server']) == 1 and not SUED.rows['wg_client'], 'nach dem ersten Schritt haben beide ihren Schlüssel, offen ist nichts dazugekommen', (OPEN(NORD), OPEN(SUED)))
    tunnels()
    wait('Noch nicht verbunden')
    shot('8-noch-nicht-verbunden')
    press('Verbinden')
    wait('Beide Firewalls haben jetzt ihren Schlüssel')
    p.wait_for_timeout(1200)
    press('In den Entwurf')
    wait('Zuerst prüfen')
    press('Prüfen')
    wait('Freigabe-Passwort')
    first = p.locator('#main button[data-a="bfirst"]')
    print('   ', first.count(), [first.nth(i).inner_text() for i in range(first.count())])
    if first.count():
        p.click('#main button[data-a="bfirst"][data-v="%s"]' % NORD.id)
    p.fill('#b-pw', GO)
    press('Auf Nord übertragen')
    wait('zuerst auf Sued')
    ok(len(OPEN(NORD)) == 1, 'zuerst die Seite mit dem Port: das geht nicht, mit dem Grund', text())
    shot('9-reihenfolge')
    SUED.fail = 'apply failed'
    p.click('#main button[data-a="bfirst"][data-v="%s"]' % SUED.id)
    p.fill('#b-pw', GO)
    press('Auf Sued übertragen')
    wait('Die Firewall hat die Änderung nicht angenommen.')
    ok(len(OPEN(NORD)) == 1 and not SUED.rows['wg_client'] and len(NORD.rows['wg_client']) == 1, 'scheitert die erste Seite, öffnet die andere nichts', (OPEN(NORD), text()))
    shot('10-gescheitert')
    ok('Der Tunnel geht nur auf beiden Seiten' in text() and p.locator('#main').get_by_role('button', name='Auf die übrigen übertragen').count() == 0, 'und dort lässt es sich auch nicht trotzdem übertragen', text())
    SUED.fail = ''
    press('Abbrechen')
    wait('Zuerst prüfen')
    release(SUED, others=True)
    ok(len(OPEN(NORD)) == 1 and len(SUED.rows['wg_client']) == 1, 'die erste ist fertig, offen ist noch nichts')
    press('Auf die übrigen übertragen')
    wait('Zuletzt übertragen')
    a, b_ = [next(r for r in f.rows['wg_client'].values() if r['name'] == 'Filiale') for f in (NORD, SUED)]
    ok(sorted(x[2] for x in OPEN(NORD)) == ['51820', '51821'] and not OPEN(SUED), 'erst jetzt ist der Port offen, und nur auf einer Seite', (OPEN(NORD), OPEN(SUED)))
    ok(a['pubkey'] == KEY('S') and b_['pubkey'] == KEY('N') and '192.168.20.0/24' in a['tunneladdress'] and '192.168.10.0/24' in b_['tunneladdress'] and (b_['serveraddress'], b_['serverport']) == ('203.0.113.9', '51821') and not a.get('serveraddress'), 'jede kennt den Schlüssel und die Netze der anderen', (a, b_))
    z = next(r for r in NORD.rows['deck.zones'].values() if r['name'] == 'Filiale')
    ok('192.168.20.0/24' in z['networks'], 'die Zone kennt die Netze der Gegenseite', z)
    ok(len([r for r in SUED.rows['filter'].values() if r['description'].startswith('Tunnel Filiale: ')]) == 2, 'ohne SC Deck stehen dort Regeln von OPNsense', SUED.rows['filter'])
    ok('streng-geheim' not in json.dumps([AR.d, RO.d, FL.d], default=str) and 'streng-geheim' not in p.content(), 'kein privater Schlüssel hat seine Firewall verlassen')

    print('== 4 Ändern von einer Stelle aus, und zurück')
    NORD.online.append('Filiale')
    tunnels()
    wait('Verbunden')
    p.locator('#main .card', has_text='Filiale').get_by_role('button', name='Ändern', exact=True).click()
    wait('Wer darf zu wem?')
    p.wait_for_timeout(800)
    press('Sued darf zu Nord', exact=False)
    press('In den Entwurf')
    wait('Zuerst prüfen')
    release(SUED, others=True)
    press('Auf die übrigen übertragen')
    wait('Zuletzt übertragen')
    R = [r['name'] for r in NORD.rows['deck.rule'].values() if 'Filiale' in r['name']]
    ok(R == ['Tunnel Filiale: zur Gegenseite'] and len([r for r in SUED.rows['filter'].values() if 'Filiale' in r['description']]) == 1 and len(OPEN(NORD)) == 2, 'eine Richtung ist auf beiden Seiten weg, sonst nichts', (R, SUED.rows['filter']))
    press('Zurücknehmen')
    p.fill('#bu-pw', GO)
    press('Zurücknehmen')
    wait('Zuletzt zurückgenommen')
    ok(len([r for r in NORD.rows['deck.rule'].values() if 'Filiale' in r['name']]) == 2 and len([r for r in SUED.rows['filter'].values() if 'Filiale' in r['description']]) == 2, 'zurückgenommen auf beiden')

    print('== 5 Andere Gegenstelle, und was dort fehlt')
    tunnels()
    press('Neuer Tunnel')
    wait('Wie kommen die Geräte herein?')
    press('Andere Gegenstelle', exact=False)
    wait('Ihr öffentlicher Schlüssel')
    press('West', exact=False)
    wait('Dort fehlt eine Zustimmung')
    ok('„Netzwerk“ ist dort noch nicht erlaubt' in text() and p.locator('#main').get_by_role('button', name='In den Entwurf').count() == 0, 'ohne Zustimmung an der Firewall geht es nicht weiter', text())
    shot('11-zustimmung')
    press('Sued', exact=False)
    wait('Ihr öffentlicher Schlüssel')
    p.fill('#u-name', 'Partner')
    p.fill('#u-pub', KEY('P'))
    p.fill('#u-far', '192.168.50.0/24')
    p.fill('#u-host', 'vpn.partner.de')
    p.wait_for_timeout(1000)
    shot('12-andere-gegenstelle')
    press('In den Entwurf')
    wait('Zuerst prüfen')
    release(SUED)
    c = next(r for r in SUED.rows['wg_client'].values() if r['name'] == 'Partner')
    ok(c['pubkey'] == KEY('P') and c['serveraddress'] == 'vpn.partner.de' and '192.168.50.0/24' in c['tunneladdress'] and not OPEN(SUED), 'sie baut nur auf, offen ist dort nichts', (c, OPEN(SUED)))

    print('== 6 Die Zonen-Seite sagt, wenn ein Netz fehlt')
    zid = next(i for i, r in NORD.rows['deck.zones'].items() if r['name'] == 'Filiale')
    keep = NORD.rows['deck.zones'][zid]['networks']
    NORD.rows['deck.zones'][zid]['networks'] = ''
    AR.ask(NORD.id, ['deck.zones'])
    p.wait_for_timeout(1000)
    go('#a_zones')
    wait('Das kennt die Zone nicht')
    ok('192.168.20.0/24' in text(), 'mit dem Netz, das fehlt')
    shot('13-zonen')
    NORD.rows['deck.zones'][zid]['networks'] = keep
    AR.ask(NORD.id, ['deck.zones'])
    p.wait_for_timeout(1000)

    print('== 7 Restlos wieder weg')
    was = len(NORD.rows['filter'])
    for name, F_, n in (('Filiale', (NORD, SUED), 1), ('Filiale', (NORD, SUED), 0), ('Partner', (SUED,), 0), ('Unterwegs', (NORD,), 0)):
        tunnels()
        wait(name)
        box = p.locator('#main .card', has=p.locator('h2', has_text=name))
        box.locator('.tools').last.get_by_role('button', name='Löschen', exact=True).click()
        wait('Der Tunnel verschwindet samt Regeln')
        if n:
            shot('14-loeschen')
        box = p.locator('#main .card', has=p.locator('h2', has_text=name))
        box.get_by_role('button', name='In den Entwurf', exact=True).click()
        wait('Zuerst prüfen')
        release(F_[0], others=len(F_) > 1)
        if len(F_) > 1:
            ok(len(OPEN(NORD)) == 1, 'beim Löschen geht zuerst der offene Port weg')
            press('Auf die übrigen übertragen')
            wait('Zuletzt übertragen')
        if n:                                                    # taken back: the port only opens again when the other side is there
            for SUED.fail in ('apply failed', ''):
                press('Zurücknehmen')
                p.fill('#bu-pw', GO)
                press('Zurücknehmen')
                wait('Die Firewall hat die Änderung nicht angenommen.' if SUED.fail else 'Zurückgenommen')
                if SUED.fail:
                    p.wait_for_timeout(1500)
                    ok(len(OPEN(NORD)) == 1 and len(NORD.rows['wg_server']) == 1, 'scheitert das Zurücknehmen auf einer Seite, geht auf der anderen nichts auf', (OPEN(NORD), text()))
                    shot('15-zuruecknehmen-gescheitert')
            for _ in range(60):
                if len(OPEN(NORD)) == 2:
                    break
                p.wait_for_timeout(200)
            ok(len(OPEN(NORD)) == 2 and any(r['name'] == 'Filiale' for r in SUED.rows['wg_server'].values()), 'beim zweiten Mal kommt beides wieder, der Port zuletzt', (OPEN(NORD), text()))
    left = json.dumps([{t: r for t, r in f.rows.items() if t != 'wg'} for f in (NORD, SUED)], ensure_ascii=False)
    ok(not [x for x in ('Filiale', 'Partner', 'Unterwegs', 'wg0', 'wg1', 'opt', 'Handy') if x in left] and NORD.rows['unbound']['']['general.active_interface'] == 'lan' and len(NORD.rows['deck.zones']) == 2, 'auf beiden Firewalls ist nichts davon übrig', left)
    tunnels()
    wait('Noch kein Tunnel')
    for f in FWS:                                                # after a day nothing can be taken back any more
        f.undo = None
    for _ in range(50):
        if not AR.d.get('tunnels'):
            break
        p.wait_for_timeout(200)
        go('#areas')
        go('#a_tunnel')
    ok(not AR.d.get('tunnels'), 'und im SC Manager auch nicht', AR.d.get('tunnels'))
    ok(p.evaluate('window.BOESE') is None and not ERRS, 'kein böser Name lief, keine Fehler im Browser', ERRS)
    br.close()
ON[0] = False
print('ERGEBNIS: %s' % ('%d FEHLER' % len(BAD) if BAD else 'alles bestanden'))
sys.exit(1 if BAD else 0)
