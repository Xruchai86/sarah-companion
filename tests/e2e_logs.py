#!/usr/bin/env python3
# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The logs under "Monitor" in Chromium, with two firewalls: each log an entry of its own as in the plugin, one filter line for all of them (tap a value,
turn it round, several values, suggestions, text, time, kept filters), all firewalls at once or some; the archive beside it with visible filters.
What the form of a log is comes from the real central_deck_logs.py (test/_decksample.py); the rows are made up and filtered here the way the firewall
does it (test/t_centraldeck_logs.py checks the real one).  python tests/e2e_logs.py [folder]"""
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import unquote

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from cheroot import wsgi  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

from app.fleet import Hub, sha  # noqa: E402
from app.main import create_app  # noqa: E402
from app.mains import pack, unpack  # noqa: E402
from tests.fake_opn import FakeOpn  # noqa: E402

SHOTS = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp()
os.makedirs(SHOTS, exist_ok=True)
PW, BAD, ERRS, ON, NOW, ASKED = 'ein-langes-passwort', [], [], [True], int(time.time()), []


def ok(c, m, more=''):
    print(('  OK     ' if c else '  FEHLER ') + m + ('' if c else ' ' + str(more)[:500]), flush=True)
    if not c:
        BAD.append(m)


r = subprocess.run([sys.executable, os.path.join(ROOT, '..', 'test', '_decksample.py')], capture_output=True, text=True, timeout=100, check=False, cwd=os.path.join(ROOT, '..', 'test'))
VIEW = json.loads(r.stdout.strip().splitlines()[-1])
with socket.socket() as s_:
    s_.bind(('127.0.0.1', 0))
    WEB = s_.getsockname()[1]
opn = FakeOpn()
app = create_app({'UI_PASSWORD': PW, 'OPNSENSE_URL': opn.url, 'OPNSENSE_KEY': opn.key, 'OPNSENSE_SECRET': opn.secret, 'DATA_DIR': tempfile.mkdtemp(), 'HUB_PORT': '6599'}, start_poller=False)
FL, RO, AN = (app.extensions['sarah'][k] for k in ('fleet', 'rollout', 'analyzer'))
threading.Thread(target=wsgi.Server(('127.0.0.1', WEB), app, numthreads=6).safe_start, daemon=True).start()
RO.password('mein-freigabe-wort')
IDS = {}
for n in ('Zuhause', 'Büro'):
    IDS[n] = FL.add(n, 'own', 'near', 'none', '192.168.1.1%d' % len(IDS), 6515 + len(IDS))
    FL.d[IDS[n]].update(state='active', key=sha('k' + IDS[n]), t=int(time.time()))
WILD = 'Gäste, nur Web (HTTPS) | 100% <i>'
ROWS = {'Zuhause': [('Fernseher', '192.168.1.77', 'a.example', '443', 'Internet für alle', 'erlaubt'), ('Drucker', '192.168.1.78', 'b.example', '80', WILD, 'gesperrt'), ('Fernseher', '192.168.1.77', 'b.example', '8443', WILD, 'gesperrt')],
        'Büro': [('Kasse', '10.0.0.5', 'a.example', '443', 'Internet für alle', 'erlaubt'), ('Kasse', '10.0.0.5', 'c.example', '53', 'DNS', 'gesperrt')]}
COL = {'dev': 0, 'src': 1, 'peer': 2, 'port': 3, 'rule': 4, 'result': 5}
WORD = {'pass': 'erlaubt', 'block': 'gesperrt'}


def answer(name, d):
    v, q = json.loads(json.dumps(VIEW['shows'][d['thing']][0])), d['q']
    ask, log = [a[0] for a in v['meta']['ask']], d['thing'].startswith('deck.log_')
    if log:
        ASKED.append((name, d['thing'], q))
        known = {a[0] for a in ask} if isinstance(ask[0], list) else set(ask)
        R = [(NOW - 60 * i - (30 if name == 'Büro' else 0), x) for i, x in enumerate(ROWS[name])]
        miss = ''
        for k, c in COL.items():
            P = [x for x in q.get(k, '').split('|') if x and k in known]
            val = [WORD.get(unquote(x), unquote(x)) for x in P if x[0] != '!']
            no = [WORD.get(unquote(x[1:]), unquote(x[1:])) for x in P if x[0] == '!']
            if k == 'dev' and val and not any(x[c] in val for _t, x in R):
                miss = ', '.join(val)
            R = [x for x in R if (not val or x[1][c] in val) and x[1][c] not in no]
        R = [x for x in R if not q.get('q') or q['q'] in ' '.join(x[1])]
        form = {f[0] for f in v['meta']['form']}
        v['rows'] = [['', {k: w for k, w in {'t': str(t), 'kind': 'Verkehr', 'act': x[5], 'name': x[0], 'src': x[1], 'dst': '198.51.100.7', 'host': x[2], 'port': x[3], 'rule': x[4], 'app': 'Streaming', 'proto': 'TCP', 'dir': 'ausgehend', 'iface': 'LAN'}.items() if k in form}, []] for t, x in R]
        n = sum(x[5] == 'gesperrt' for _t, x in R)
        v['facts'].update(n={} if miss else {'total': 500 if not q.get('dev') and len(R) > 2 else len(R), 'allowed': len(R) - n, 'blocked': n, 'failed': 0, 'alerts': 0}, note='Das gibt es auf dieser Firewall nicht: ' + miss if miss else '', now=NOW,
                          can={} if miss else {'dev': sorted({x[0] for x in ROWS[name]}), 'rule': sorted({x[4] for x in ROWS[name]}) + ['Nie benutzt'], 'app': ['Streaming', 'Netflix'], 'if': ['LAN'], 'cat': []})
    return dict(v, page=d['page'])


def tick():
    while ON[0]:
        for name, i in IDS.items():
            FL.d[i].update(t=int(time.time()), last=int(time.time()), report={'right': 'full', 'can': ['lists', 'main', 'edit', 'areas'], 'allow': {a: 'full' for a in {c[1] for c in VIEW['cat']}}, 'host': name, 'services': [], 'zones': [], 'ways': {}})
            said = {'pub': (RO.d['key'] or {}).get('pub'), 'base': 'c' * 64, 'lists': {'addr': [], 'web_block': [], 'web_allow': [], 'feed_free': [], 'feeds': []}}
            with FL.lock:
                q = (RO.exchange(i, FL.d[i], dict(said)).get('job') or {}).get('look')
                if q:
                    d = unpack(q['z'])
                    z = {'v': 1, 'cat': VIEW['cat'], 'things': {t: VIEW['things'][t] for t in d['things'] if t in VIEW['things']}} if q['what'] == 'areas' else answer(name, d)
                    RO.exchange(i, FL.d[i], dict(said, look={'id': q['id'], 'what': q['what'], 'z': pack(z)}))
        time.sleep(0.05)


def alert(age, src, dst, dport, sig, sev, act):
    return b'E ' + json.dumps({'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S.000000+0000', time.gmtime(NOW - age)), 'event_type': 'alert', 'src_ip': src, 'src_port': 50000, 'dest_ip': dst, 'dest_port': dport, 'proto': 'TCP', 'alert': {'signature': sig, 'severity': sev, 'action': act, 'signature_id': 1, 'category': 'x'}}).encode()


SIG = 'ET POLICY Datei (exe), 100% "roh" | <b>x</b>'
AN.flush([alert(100 + i, '192.168.1.90', '198.51.100.7', 443, 'ET SCAN Nmap', 2, 'blocked') for i in range(5)] + [alert(200, '192.168.1.45', '198.51.100.8', 22, SIG, 1, 'allowed')])
threading.Thread(target=tick, daemon=True).start()
OVER = 'document.documentElement.scrollWidth - document.documentElement.clientWidth'
with sync_playwright() as pw:
    br = pw.chromium.launch()
    p = br.new_page(viewport={'width': 1360, 'height': 900}, timezone_id='Europe/Berlin')
    p.set_default_timeout(5000)
    p.on('pageerror', lambda e: ERRS.append(str(e)))
    p.on('dialog', lambda d: (ERRS.append('Fenster'), d.dismiss()))

    def go(h):
        p.evaluate('h => { location.hash = h; }', h)

    def rows():
        return p.locator('#main .ant tbody tr:not(.ano)').count()

    def until(n, m):
        try:
            p.wait_for_function("n => document.querySelectorAll('#main .ant tbody tr:not(.ano)').length === n && !document.querySelector('#main [role=status]')", arg=n)
            ok(True, m)
        except Exception:                                      # noqa: BLE001 - the page says more
            ok(False, m, '%d Zeilen: %s' % (rows(), p.inner_text('#main')[:400]))

    def click(t, where='#main'):
        p.locator(where).get_by_role('button', name=t, exact=True).first.click()

    def chips():
        return [x.inner_text().replace('\n', ' ').strip() for x in p.locator('#main [aria-label=Filter] .fc button:first-child').all()]

    def last(log, k):
        return {n: [q.get(k) for m, t, q in ASKED if m == n and t == 'deck.log_' + log][-1] for n in IDS}
    p.goto('http://127.0.0.1:%d/#a_l_all' % WEB)
    p.fill('#pw', PW)
    p.keyboard.press('Enter')
    print('== 1 Menü')
    until(5, 'Alle Logs öffnet sich und zeigt beide Firewalls zusammen')
    M = p.evaluate("[...document.querySelectorAll('#nav .subs > *')].map(x => (x.classList.contains('sec') ? '# ' : '') + x.textContent.trim())")
    ok(M[:13] == ['# Logs', 'Alle Logs', 'Verkehr', 'Bedrohungen', 'Webseiten', 'Dateien und Viren', 'Entschlüsselung', 'DNS', 'Anmeldungen', 'VPN', 'DHCP', 'System', 'Änderungen'], 'die Logs heißen und stehen wie im Plugin', M)
    ok(M[13] == '# Nachschlagen' and M[M.index('# Im SC Manager gesammelt') + 1:] == ['Archiv: Bedrohungen', 'Archiv: Anwendungen', 'Archiv: Verbindungen', 'Archiv: System'] and len(set(M)) == len(M), 'das Gesammelte steht getrennt darunter, kein Name doppelt', M)
    ok(p.locator('#nav .g-mon[aria-current]').count() == 1, 'es gehört zum Monitor')
    T = p.locator('#main .ant tbody tr td:nth-child(2)').all_inner_texts()
    ok([x.inner_text() for x in p.locator('#main .ant tbody tr td:first-child').all()] == ['Zuhause', 'Büro'] * 2 + ['Zuhause'], 'in einer Zeitreihe gemischt', T)

    print('== 2 Antippen, umkehren, mehrere Werte')
    go('#a_l_traffic')
    until(5, 'Verkehr: alle Zeilen')
    t = p.inner_text('#main .fs')
    ok('von 502' in t and '3 gesperrt' in t and p.locator('#main .fh rect').count() > 5, 'Summen und Verlauf über beide', t)
    p.screenshot(path=SHOTS + '/1-verkehr.png', full_page=True)
    click('Fernseher', '#main .ant')
    until(2, 'ein Gerät angetippt: nur seine Zeilen')
    ok(chips() == ['Gerät Fernseher'] and 'Büro: Das gibt es auf dieser Firewall nicht: Fernseher' in p.inner_text('#main'), 'der Filter steht da, und wo es das Gerät nicht gibt', chips())
    click('Kasse' if p.get_by_role('button', name='Kasse', exact=True).count() else '+ Filter')
    p.locator('#main .fp').get_by_role('button', name='Gerät', exact=True).click()
    p.fill('#f-v', 'kas')
    ok(p.locator('#main .fo .flt').all_inner_texts() == ['Kasse'] and p.evaluate("document.activeElement.id") == 'f-v', 'Vorschläge von allen Firewalls, beim Tippen kleiner', p.locator('#main .fo .flt').all_inner_texts())
    p.screenshot(path=SHOTS + '/2-auswahl.png', full_page=True)
    p.locator('#main .fo .flt').first.click()
    until(4, 'zwei Geräte: eines von beiden')
    ok(set(last('traffic', 'dev').values()) == {'Fernseher|Kasse'}, 'so kommt es bei den Firewalls an', last('traffic', 'dev'))
    click('Fertig')
    p.locator('#main .fc button').first.click()
    until(2, 'umgekehrt: nicht der Fernseher, aber die Kasse')
    ok(chips() == ['Gerät nicht Fernseher', 'Gerät Kasse'], 'so steht es da', chips())
    click('Alle weg')
    until(5, 'alle Filter weg')

    print('== 3 Was Zeichen hat, die Ärger machen')
    p.locator('#main .ant').get_by_role('button', name=WILD, exact=True).first.click()
    until(2, 'Richtlinie mit Komma, Klammern, Strich und Prozent')
    ok(set(last('traffic', 'rule').values()) == {WILD.replace('%', '%25').replace('|', '%7C')} and p.locator('#main i:text("")').count() == p.locator('#main .ft i').count(), 'als ein Wert, und nichts davon wird Seite', last('traffic', 'rule'))
    p.locator('#main [data-a="aopen"]').first.click()
    p.locator('#main .and').get_by_role('button', name='Ohne', exact=True).first.click()
    p.wait_for_timeout(600)
    ok(any('nicht' in x for x in chips()), 'in den Einzelheiten: „Ohne“', chips())
    click('Alle weg')
    until(5, 'wieder alles')
    click('+ Filter')
    p.locator('#main .fp').get_by_role('button', name='Port', exact=True).click()
    n = len(ASKED)
    p.fill('#f-v', '80;x')
    p.keyboard.press('Enter')
    ok('Ein Port ist eine Zahl' in p.inner_text('#main') and len(ASKED) == n, 'ein falscher Port geht nicht hinaus')
    p.fill('#f-v', '443')
    click('ist nicht')
    p.locator('#f-v').press('Enter')
    until(3, 'nicht Port 443')
    click('Fertig')
    p.fill('#f-q', 'b.example')
    p.keyboard.press('Enter')
    until(2, 'dazu eine Suche, mit Enter')

    print('== 4 Der Filter bleibt beim Wechsel')
    go('#a_l_login')
    p.wait_for_function("() => document.querySelector('#main .fc.off')")
    ok(chips() == ['Port nicht 443 gilt hier nicht'] and p.input_value('#f-q') == 'b.example', 'im Log ohne Ports ruht er, der Text gilt weiter', chips())
    p.select_option('#f-min', '10080')
    p.wait_for_timeout(600)
    ok(set(last('login', 'min').values()) == {'10080'} and 'port' not in [q for _m, t, q in ASKED if t == 'deck.log_login'][-1], 'sieben Tage; der fremde Filter geht nicht mit')
    go('#a_l_web')
    p.wait_for_timeout(900)
    ok(set(last('web', 'min').values()) == {'1440'} and p.input_value('#f-min') == '1440', 'wo es keine sieben Tage gibt, der längste Zeitraum', last('web', 'min'))
    click('Filter merken')
    p.fill('#f-n', 'Meiner <b>')
    p.keyboard.press('Enter')
    click('Alle weg')
    p.wait_for_timeout(500)
    ok(chips() == [] and p.input_value('#f-q') == '', 'leer')
    p.reload()
    p.locator('#main .mem').first.wait_for()
    click('Meiner <b>')
    p.wait_for_timeout(700)
    ok(len(chips()) == 1 and p.input_value('#f-q') == 'b.example', 'gemerkt, auch nach dem Neuladen', chips())
    p.get_by_label('Meiner <b> vergessen').click()
    ok(p.locator('#main .mem').count() == 0, 'und wieder vergessen')
    click('Alle weg')

    print('== 5 Eine, mehrere, alle')
    go('#a_l_traffic')
    until(5, 'alle')
    p.locator('#main .mc button').filter(has_text='Büro').click()
    until(3, 'nur Zuhause')
    n = len(ASKED)
    click('gesperrt', '#main .ant')
    until(2, 'gesperrt angetippt')
    ok({x[0] for x in ASKED[n:]} == {'Zuhause'}, 'gefragt wird nur die gewählte')
    go('#a_l_dns')
    p.wait_for_timeout(700)
    ok({x[0] for x in ASKED if x[1] == 'deck.log_dns'} == {'Zuhause'} and chips() == ['Ergebnis gesperrt'], 'die Auswahl bleibt beim Wechsel')
    click('Alle Firewalls')
    p.wait_for_timeout(700)
    ok({x[0] for x in ASKED if x[1] == 'deck.log_dns'} == set(IDS), 'mit einem Druck wieder alle')
    p.locator('#main .mc button').filter(has_text='Zuhause').click()
    go('#a_l_dnsdev')
    p.locator('#a-ip').wait_for()
    ok(p.locator('#main .mc [aria-pressed=true]').count() == 1, 'die anderen Seiten behalten ihre eigene Auswahl')

    print('== 6 Handy und die drei Aussehen')
    go('#a_l_traffic')
    click('+ Filter')
    p.locator('#main .fp').get_by_role('button', name='Richtlinie oder Regel', exact=True).click()
    for w in (390, 1360):
        p.set_viewport_size({'width': w, 'height': 844})
        for look in ('passage', 'wasserlinie', 'signal'):
            p.evaluate("l => document.querySelector('#looks button[data-l=' + l + ']').click()", look)
            p.wait_for_timeout(150)
            ok(p.evaluate(OVER) <= 0, '%s bei %d: nichts ragt hinaus' % (look, w), p.evaluate(OVER))
            p.screenshot(path='%s/6-%s-%d.png' % (SHOTS, look, w), full_page=True)
    p.evaluate("document.querySelector('#looks button[data-l=passage]').click()")

    print('== 7 Archiv')
    go('#threat')
    L = '#monBody .lt tr:has(td)'
    p.wait_for_function("() => document.querySelectorAll('#monBody .lt tr').length === 7")
    ok(p.inner_text('#title') == 'Archiv: Bedrohungen' and 'gesammelt und aufbewahrt' in p.inner_text('#sub') and p.locator('#monAdd').is_visible(), 'der Kopf sagt, was es ist, und der Filterknopf ist da', p.inner_text('#sub'))
    p.click('#monAdd')
    p.locator('#monChips .fp').get_by_role('button', name='Signatur', exact=True).click()
    p.fill('#monV', 'exe')
    p.screenshot(path=SHOTS + '/7-archiv.png', full_page=True)
    p.locator('#monChips .fo .flt').first.click()
    p.wait_for_function("() => document.querySelectorAll('#monBody .lt tr').length === 2")
    ok(True, 'Signatur mit Komma, Klammern, Prozent und Strich (ging vorher nicht)')
    p.locator('#monChips .fc button').first.click()
    p.wait_for_function("() => document.querySelectorAll('#monBody .lt tr').length === 6")
    p.locator('#monChips .fp').get_by_role('button', name='Port', exact=True).click()
    p.fill('#monV', '22')
    p.keyboard.press('Enter')
    p.wait_for_function("() => document.querySelectorAll('#monBody .lt tr').length === 0")
    ok(p.locator('#monChips .fc').count() == 2, 'umgekehrt und ein zweiter dazu: nichts übrig')
    go('#system')
    p.wait_for_function("() => document.querySelectorAll('#monChips .fc.off').length === 2")
    ok(True, 'im Systemarchiv ruhen beide')
    go('#threat')
    p.wait_for_function("() => document.querySelectorAll('#monChips .fc:not(.off)').length === 2")
    p.locator('#monChips').get_by_role('button', name='Alle weg').click()
    p.wait_for_function("() => document.querySelectorAll('#monBody .lt tr').length === 7")
    for w in (390, 1360):
        p.set_viewport_size({'width': w, 'height': 844})
        ok(p.evaluate(OVER) <= 0, 'Archiv bei %d: nichts ragt hinaus' % w, p.evaluate(OVER))

    print('== 8 Archiv, sobald mehrere Firewalls liefern (die Antworten sind hier nachgestellt)')
    SEEN = []

    def fake(route):
        u = route.request.url
        if '/sources' in u:
            return route.fulfill(json={'sources': [{'id': 'f1', 'name': 'Zuhause', 'last': NOW}, {'id': 'f2', 'name': 'Büro <b>', 'last': 0}]})
        if '/rules' in u:
            return route.fulfill(json={'fw': {'f1': {'K2:p1': 'Internet'}, 'f2': {'K2:p1': 'Kassen'}}})
        SEEN.append(u)
        if '/summary' in u or '/counts' in u:
            return route.continue_(url=re.sub('fw=[^&]*&?', '', u))      # the server knows no f1
        return route.fulfill(json={'rows': [dict(t=NOW - 9, id=1, fw=f, src='192.168.1.9', dst='198.51.100.7', dport=443, proto='TCP', action='pass', rid='K2:p1', iface='igc0', dir='in') for f in ('f1', 'f2') if 'fw=' not in u or f in u.split('fw=')[1]], 'total': 2, 'cols': []})
    p.route('**/api/logs/**', fake)
    go('#a_l_all')
    p.wait_for_timeout(300)
    go('#traffic')
    p.locator('#monChips .mc button').nth(1).wait_for()
    p.wait_for_function("() => document.querySelectorAll('#monBody .lt tr').length === 3")
    X = p.locator('#monBody .lt tr:has(td)').all_inner_texts()
    ok('Zuhause' in X[0] and 'Internet' in X[0] and 'Büro <b>' in X[1] and 'Kassen' in X[1], 'je Zeile die Firewall und der Name der Regel von dort', X)
    ok('gesammelt und aufbewahrt' in p.inner_text('#sub'), 'der Kopf nennt nicht mehr nur eine', p.inner_text('#sub'))
    p.screenshot(path=SHOTS + '/8-archiv-zwei.png', full_page=True)
    p.locator('#monChips .mc button').nth(1).click()
    p.wait_for_function("() => document.querySelectorAll('#monBody .lt tr').length === 2")
    ok('fw=f1' in SEEN[-1] + SEEN[-2] + SEEN[-3] and 'fw=f1' in p.get_attribute('#monCsv', 'href') and 'Zuhause' not in p.inner_text('#monBody .lt'), 'eine gewählt: nur sie wird gefragt, auch für CSV, ohne eigene Spalte', SEEN[-3:])

    print('== 9 Archiv mit zwei Firewalls, die wirklich senden (über die Verbindung, mit ihrem Schlüssel)')
    p.unroute('**/api/logs/**')
    hub = Hub(FL, 0, '127.0.0.1').start()
    AN.port = 0                                            # only its writer, the lines come through the hub
    AN.start()
    RID = {'Zuhause': 'a' * 32, 'Büro': 'b' * 32}
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname, tls.verify_mode = False, ssl.CERT_NONE
    for name, n in (('Zuhause', 3), ('Büro', 2)):
        i, key = IDS[name], ('Z' if name == 'Zuhause' else 'B') * 43
        FL.d[i]['key'] = sha(sha('k' + i))
        st, a = FL.call('/report', {'id': i, 'key': 'k' + i, 'report': {'host': 'fw', 'managed': 'custom', 'allow': {'deck_logs': 'full'}, 'logs': {
            'k': sha(key), 'on': True, 'queued': 0, 'dropped': 0, 'sum': ('1' if name == 'Büro' else '2') * 64, 'now': NOW, 'map': {'rules': {RID[name]: 'Regel von ' + name}, 'k2': []}}}})
        ok(st == 200 and a['logs']['ca'], name + ': darf senden', a)
        with tls.wrap_socket(socket.create_connection(('127.0.0.1', hub.port), timeout=5)) as c:
            for x in range(n):
                c.sendall(('L %s %s S %s filterlog 1,,,%s,igc0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,10.%d.0.%d,198.51.100.7,51000,443,0\n' % (
                    i, key, time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(NOW - 30 + x)), RID[name], n, x + 1)).encode())
            time.sleep(0.5)
    SQL = "SELECT COUNT(*) FROM fw WHERE site <> ''"
    for _ in range(60):
        with AN.dblock:
            got = AN.con.execute(SQL).fetchone()[0]
        if got == 5:
            break
        time.sleep(0.25)
    ok(got == 5, 'alle Zeilen angekommen', got)
    go('#a_l_all')
    p.reload()
    p.wait_for_timeout(800)
    go('#traffic')
    p.locator('#monChips .mc button').nth(1).wait_for()
    p.wait_for_function("() => [...document.querySelectorAll('#monBody .lt tr')].filter(x => x.innerText.includes('Regel von')).length === 5")
    X = [x for x in p.locator('#monBody .lt tr:has(td)').all_inner_texts() if 'Regel von' in x]
    ok(all(('Zuhause' in x) == ('10.3.0.' in x) and ('Regel von Büro' in x) == ('10.2.0.' in x) for x in X), 'jede Zeile bei ihrer Firewall, mit dem Regelnamen von dort', X)
    p.screenshot(path=SHOTS + '/9-archiv-echt.png', full_page=True)
    p.locator('#monBody .lt tr:has-text("10.2.0.1")').first.click()
    p.wait_for_timeout(600)
    p.screenshot(path=SHOTS + '/9-eintrag.png')
    ok('10.2.0.1' in p.inner_text('body') and 'Regel von Büro' in p.inner_text('body'), 'ein Eintrag geht auf')
    p.keyboard.press('Escape')
    for x in ('S.A.R.A.H.', 'Zuhause'):
        p.locator('#monChips .mc').get_by_role('button', name=x).click()
        p.wait_for_timeout(400)
    p.wait_for_function("() => { const L = [...document.querySelectorAll('#monBody .lt tr:has(td)')]; return L.length === 2 && L.every(x => x.innerText.includes('10.2.0.')); }")
    ok(True, 'nur Büro gewählt: nur deren Zeilen')
    hub.stop()
    ok(not ERRS, 'kein Skriptfehler', ERRS)
    br.close()
ON[0] = False
print('ERGEBNIS: ' + ('%d FEHLER: %s' % (len(BAD), BAD) if BAD else 'ALLE PRÜFUNGEN BESTANDEN'))
sys.stdout.flush()
os._exit(1 if BAD else 0)
