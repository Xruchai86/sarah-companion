#!/usr/bin/env python3
# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The central end to end: the page in Chromium, the real app and port, and as the firewall the real central.py of os-scdeck in a process of its
own. Adding a firewall with code and number, a different number, an expired code, silent and ended couplings, hostile reports, all three
looks on a PC and a phone. Starts everything itself: python tests/e2e_zentrale.py [folder for pictures]"""
import base64, hashlib, hmac, json, os, socket, subprocess, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from cheroot import wsgi
from playwright.sync_api import sync_playwright
from tests.fake_opn import FakeOpn
from app import fleet
from app.fleet import Hub, number, sha
from app.main import create_app

SCDECK = os.path.join(os.path.dirname(ROOT), 'plugin', 'opn', 'scripts', 'scdeck')
SHOTS = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp()
os.makedirs(SHOTS, exist_ok=True)
PW, BAD, ERRS = 'ein-langes-passwort', [], []


def ok(c, m):
    print(('  OK     ' if c else '  FEHLER ') + m)
    if not c:
        BAD.append(m)


def until(p, js, sec=9):
    """like wait_for_function, which the app's CSP does not allow"""
    end = time.time() + sec
    while not p.evaluate(js):
        if time.time() > end:
            raise AssertionError('nicht eingetreten: ' + js)
        p.wait_for_timeout(60)


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


HUB, WEB, fw = port(), port(), FakeOpn()
app = create_app({'UI_PASSWORD': PW, 'OPNSENSE_URL': fw.url, 'OPNSENSE_KEY': fw.key, 'OPNSENSE_SECRET': fw.secret, 'DATA_DIR': tempfile.mkdtemp(), 'HUB_PORT': str(HUB)}, start_poller=False)
FL = app.extensions['sarah']['fleet']
RO = FL.rollout
Hub(FL, HUB, '127.0.0.1').start()
srv = wsgi.Server(('127.0.0.1', WEB), app, numthreads=6)
threading.Thread(target=srv.safe_start, daemon=True).start()
BASE = 'http://127.0.0.1:%d' % WEB


class Firewall:
    """central.py of the plugin, as configd starts it"""

    def __init__(self):
        self.d = tempfile.mkdtemp()
        os.makedirs(self.d + '/h/x')
        self.env = dict(os.environ, SCDECK_CONFDIR=self.d + '/c', SCDECK_HISTDIR=self.d + '/h/x', SCDECK_TMPDIR=self.d, SCDECK_CONFIG=self.d + '/none.xml')

    def run(self, *a):
        r = subprocess.run([sys.executable, '-B', os.path.join(SCDECK, 'central.py')] + list(a), capture_output=True, text=True, env=self.env, timeout=60)
        return json.loads(r.stdout) if r.stdout.strip() else {}

    def pair(self, code):
        with open(self.d + '/scdeck_ce_test01', 'w') as f:
            f.write(code)
        return self.run('pair', 'scdeck_ce_test01')


def demo(name, area, place, age=5, state='active', **rep):
    """a firewall that is already there, with a report of our choice"""
    i = FL.add(name, area, place, 'none' if place == 'near' else 'existing', '192.168.1.10', HUB)
    if state == 'new':
        return i
    key = 'k' * 20 + i
    FL.d[i].update(state='check', key=sha(sha(key)), number='123456', t=0, report={'right': 'view'})
    if state == 'check':
        return i
    FL.confirm(i, True)
    if age is not None:
        r = dict(can=['lists'], host='fw', opnsense='26.7.11', plugin='2.2.0', uptime=900000, devices=22, incidents=0, bps_in=96e6, bps_out=11.4e6, cpu=12, mem=41,
                 services=[{'name': 'IPS (Intrusion Prevention)', 'ok': True}, {'name': 'Virenprüfung', 'ok': True}], zones=[{'key': 'lan', 'name': 'Büro', 'ifs': ['lan']}, {'key': 'gast', 'name': 'Gäste', 'ifs': ['opt1', 'opt2']}])
        r.update(rep)
        FL.call('/report', {'id': i, 'key': key, 'report': r})
        FL.d[i]['t'] -= age
    return i


def nav(p, to):
    if to == 'fw':
        return p.click('#nav [data-v=fws]')
    p.evaluate("p => { location.hash = '#' + p }", to)
    p.wait_for_timeout(200)


with sync_playwright() as pw:
    b = pw.chromium.launch()

    def page(w=1440, h=900, phone=False):
        c = b.new_context(viewport={'width': w, 'height': h}, is_mobile=phone, has_touch=phone)
        p = c.new_page()
        p.set_default_timeout(8000)
        p.on('pageerror', lambda e: ERRS.append(str(e)[:200]))
        p.on('console', lambda m: ERRS.append(m.text[:200]) if m.type == 'error' and '401' not in m.text and '400' not in m.text else None)
        return p

    def inn(p):
        p.goto(BASE + '/zentrale')
        p.fill('#pw', PW)
        p.press('#pw', 'Enter')
        p.wait_for_selector('#nav .t')

    act = lambda p, a, v=None, w='': p.locator(w + ' [data-a="%s"]' % a + ('[data-v="%s"]' % v if v is not None else '')).first.click()
    p = page()
    print('== 1 Anmelden, leere Liste')
    p.goto(BASE + '/zentrale')
    p.fill('#pw', 'falsch-falsch')
    p.click('#login .btn')
    until(p, "document.querySelector('#login .err').textContent")
    ok('Passwort stimmen nicht' in p.text_content('#login .err'), 'falsches Passwort: gesagt')
    inn(p)
    p.wait_for_selector('.empty')
    ok('System › SC Manager' in p.text_content('.empty'), 'leere Liste sagt, wie es geht')
    ok(p.text_content('#brand') == 'SC Manager' and 'SC Manager' in p.title(), 'die App nennt ihren Namen')

    nav(p, 'what')
    t = p.text_content('#main')
    ok(p.text_content('#title') == 'Was schon geht' and t.index('Das geht heute') < t.index('Adressen und Webseiten') < t.index('Eine Firewall wie die andere') < t.index('Einzelne Regeln und Objekte') < t.index('Updates, Plugins und Snapshots') < t.index('Sicherungen') < t.index('Das bleibt an der Firewall') < t.index('Was der SC Manager darf')
       and 'Noch ist keine Firewall verbunden' in t, 'eine Seite sagt, was heute geht und was noch kommt')
    nav(p, 'fw')

    print('== 2 Hinzufügen mit dem echten Gegenstück')
    act(p, 'new', w='#main')
    act(p, 'next')
    ok('Namen' in p.text_content('#err') and p.evaluate('document.activeElement.id') == 'g-name', 'ohne Namen kein Weiter, der Cursor steht im Feld')
    p.fill('#g-name', 'Büro Süd')
    act(p, 'addplace', 'far')
    ok(p.input_value('#g-name') == 'Büro Süd', 'die Eingabe bleibt beim Umschalten')
    act(p, 'next')
    ok(p.locator('.opt .best').count() == 1 and 'WireGuard' in p.locator('.opt', has=p.locator('.best')).text_content() and 'Verbinde zuerst' in p.text_content('.set .note') and p.locator('#g-host').count() == 0, 'entfernt: WireGuard ist gewählt und empfohlen; ohne Firewall zu Hause sagt die Seite, was zuerst kommt')
    act(p, 'next')
    until(p, "document.querySelector('#err').textContent")
    ok(not FL.d, 'so wird nichts angelegt')
    act(p, 'addtun', 'existing')
    ok(not p.text_content('#err') and p.input_value('#g-host') == '127.0.0.1' and p.input_value('#g-port') == str(HUB), 'vorhandener Tunnel: Adresse und Port vorbelegt')
    p.fill('#g-host', 'geht nicht')
    act(p, 'next')
    until(p, "document.querySelector('#err').textContent")
    ok('Adresse' in p.text_content('#err') and not FL.d, 'ungültige Adresse: nichts angelegt')
    p.fill('#g-host', '127.0.0.1')
    act(p, 'next')
    p.wait_for_selector('#code')
    F, code = Firewall(), p.text_content('#code')
    p.screenshot(path=SHOTS + '/code.png')
    s = F.pair(code)
    p.wait_for_selector('.nums', timeout=8000)
    ok(p.text_content('.nums b').replace(' ', '') == s['number'], 'die Seite geht von selbst weiter, beide zeigen %s' % s['number'])
    p.screenshot(path=SHOTS + '/zahl.png')
    act(p, 'yes')
    until(p, "document.querySelector('.set h2').textContent.includes('ist verbunden')")
    s = F.run('ask')
    p.wait_for_selector('.set .kv', timeout=8000)
    ok(s['state'] == 'active' and s['last'], 'verbunden, die erste Meldung steht auf der Seite')
    act(p, 'cancel', w='#main')
    ok(p.locator('.fwt button.tr').count() == 1, 'steht in der Liste')
    f1 = next(iter(FL.d))
    ok(p.text_content('.fwt button .rg') == 'Nur ansehen' and 'Schritt 2 von 4' in p.text_content('.gd h2') and 'nur ansehen' in p.text_content('.gd'), 'die Liste sagt, dass sie nur ansehen darf, und wie es weitergeht')
    p.screenshot(path=SHOTS + '/erste-schritte.png')
    RO.password('ein-freigabe-passwort')
    until(p, "document.querySelector('.gd h2').textContent.includes('Schritt 3')", 14)
    ok(FL.d[f1]['report']['can'] == ['lists', 'main', 'ways', 'edit', 'areas', 'ask'] and 'System › SC Manager' in p.text_content('.gd'), 'danach: auf der Firewall erlauben, das echte Plugin meldet, dass es das kann')
    act(p, 'open', f1)
    ok('Nur ansehen' in p.text_content('#drawer') and 'Mehr erlaubst du nur auf dieser Firewall' in p.text_content('#drawer'), 'auch bei der Firewall steht, was sie erlaubt und wo man es ändert')
    act(p, 'close')
    FL.d[f1]['report']['can'] = []
    until(p, "document.querySelector('.gd').textContent.includes('neuere Version von SC Deck')", 14)
    ok(True, 'ein altes SC Deck: die Seite schickt niemanden vergeblich hin')
    act(p, 'go', 'what', '.gd')
    ok('Noch auf keiner Firewall erlaubt' in p.text_content('#main'), 'die Übersicht nennt, wo es erlaubt ist')
    nav(p, 'fw')
    act(p, 'gdoff')
    p.reload()
    p.wait_for_selector('.fwt')
    ok(p.locator('.gd').count() == 0, 'wer die Schritte nicht will, sieht sie nicht wieder')
    ok(F.pair(code)['error'] == 'coupled', 'derselbe Code koppelt kein zweites Mal')

    print('== 3 Andere Zahl, abgelaufener Code')
    act(p, 'new', w='#main')
    p.fill('#g-name', 'büro süd')
    act(p, 'next')
    ok('gibt es schon' in p.text_content('#err'), 'doppelter Name')
    p.fill('#g-name', 'Zweite')
    act(p, 'next')
    act(p, 'next')
    p.wait_for_selector('#code')
    G = Firewall()
    G.pair(p.text_content('#code'))
    p.wait_for_selector('.nums', timeout=8000)
    act(p, 'no')
    p.wait_for_selector('.fwt')
    ok(G.run('ask')['state'] == 'gone', 'andere Zahl: die Firewall wird abgewiesen')
    i2 = next(i for i, f in FL.d.items() if f['name'] == 'Zweite')
    act(p, 'open', i2)
    fleet.CODE_TTL = 2
    act(p, 'code', i2, '#drawer')
    p.wait_for_selector('#code')
    until(p, "document.querySelector('.set').textContent.includes('abgelaufen')")
    ok(p.locator('.set [data-a="code"]').count() == 1, 'abgelaufen: gesagt, neuer Code mit einem Klick')
    p.reload()
    p.wait_for_selector('.fwt')

    fleet.CODE_TTL = 600
    print('== 4 Zustände')
    haupt = demo('Hauptstandort', 'own', 'near', devices=64, bps_in=412e6, ha='master')
    demo('Filiale Nord', 'own', 'far', incidents=2)
    still = demo('Ferienhaus', 'own', 'far', age=7800)
    demo('Eltern', 'family', 'far', services=[{'name': 'Virenprüfung', 'ok': False}])
    boese = demo('<img src=x onerror=alert(1)>', 'client', 'far', host='<b>x</b>', opnsense='<img src=x onerror=alert(1)>', plugin='"><script>', zones=[{'key': 'a', 'name': '<svg onload=alert(1)>', 'ifs': ['<i>']}])
    demo('Kanzlei am Markt mit einem langen Name', 'client', 'far', state='check')
    demo('Neue Praxis', 'client', 'far', state='new')
    p.reload()
    p.wait_for_selector('.fwt')
    t = {r.locator('.nm').evaluate('e => e.firstChild.textContent'): r.locator('.tag').text_content() for r in p.locator('.fwt button.tr').all()}
    want = {'Hauptstandort': 'Alles in Ordnung', 'Filiale Nord': '2 Vorfälle offen', 'Ferienhaus': 'Meldet sich nicht', 'Eltern': '1 Dienst steht', 'Kanzlei am Markt mit einem langen Name': 'Zahl vergleichen', 'Neue Praxis': 'Noch nicht verbunden'}
    ok(all(t.get(k) == v for k, v in want.items()), 'jede Firewall mit ihrem Urteil %s' % {k: t.get(k) for k in want if t.get(k) != want[k]})
    ok(p.text_content('#sub') == '6 verbunden, 3 brauchen dich' and p.text_content('#nav b') == '3', 'Zahl oben und im Menü: %s' % p.text_content('#sub'))
    act(p, 'area', 'family')
    ok(p.locator('.fwt button.tr').count() == 1 and p.text_content('.fwt .nm small') == 'Freunde & Familie', 'Bereich filtert, er heißt Freunde & Familie')
    act(p, 'area', '')
    act(p, 'open', boese)
    ok(p.locator('#drawer img, #drawer svg, #drawer i, #drawer script').count() == 0 and '<svg' in p.text_content('#drawer'), 'fremder Text bleibt Text')
    p.keyboard.press('Escape')
    ok(p.locator('#drawer').is_hidden() and p.evaluate("document.activeElement.dataset.v") == boese, 'Escape schließt, der Cursor steht wieder in der Zeile')
    act(p, 'open', still)
    ok('vor 2 Stunden' in p.text_content('.sent'), 'stille Firewall: letzter Stand ist als solcher benannt')
    act(p, 'edit', still)
    p.fill('#g-ename', 'Haus am See')
    p.wait_for_timeout(300)
    act(p, 'save', still)
    until(p, "document.querySelector('.dh h2').textContent === 'Haus am See'")
    act(p, 'sure')
    ok(still in FL.d, 'Entfernen fragt erst')
    act(p, 'remove', still)
    until(p, "document.querySelector('#drawer').hidden")
    ok(still not in FL.d, 'dann entfernt')
    demo('Ferienhaus', 'own', 'far', age=7800)
    FL.remove(next(i for i, f in FL.d.items() if f['name'] == 'Büro Süd'))
    ok(F.run('ask')['state'] == 'gone', 'in der Zentrale entfernt: die echte Firewall merkt es')

    print('== 5 Tunnel')
    KEY, OTHER = (base64.b64encode(bytes([i]) * 32).decode() for i in (1, 2))

    def signed(code, k=KEY):
        """the answer code as central.py makes it; both sides together: test/t_centraltun.py"""
        x = code[5:]
        c = json.loads(base64.urlsafe_b64decode(x + '=' * (-len(x) % 4))[:-4])
        raw = json.dumps({'c': c['c'], 'k': k}).encode()
        return c, 'SCA1.' + base64.urlsafe_b64encode(raw + hmac.new(sha(c['s']).encode(), raw, hashlib.sha256).digest()[:16]).decode().rstrip('=')
    act(p, 'new', w='#main')
    p.fill('#g-name', 'Lager')
    act(p, 'addplace', 'far')
    act(p, 'next')
    ok('System › SC Manager' in p.text_content('.set .note') and 'WireGuard' in p.text_content('.set .note'), 'lässt keine andere herein, steht da, wo man es einschaltet')
    WG = {'k': KEY, 'e': 'vpn.example.org', 'q': 51821, 'n': '10.77.5'}
    FL.d[haupt]['report']['ways'] = {'wireguard': WG, 'tailscale': '100.101.1.1'}
    until(p, "document.querySelector('.set .note').textContent.includes('vpn.example.org:51821')")
    ok('Hauptstandort' in p.text_content('.set .note'), 'eingeschaltet: die Seite merkt es selbst und nennt den Weg')
    p.screenshot(path=SHOTS + '/tunnel-wahl.png')
    act(p, 'addtun', 'tailscale')
    ok('sieht ihn nicht' in p.text_content('.set .note'), 'Tailscale: der Schlüssel kommt nur auf die Firewall')
    act(p, 'addtun', 'netbird')
    ok('NetBird' in p.text_content('.set .note') and 'schalte es ein' in p.text_content('.set .note'), 'NetBird: hier noch nicht eingeschaltet')
    act(p, 'addtun', 'wireguard')
    act(p, 'next')
    p.wait_for_selector('#code')
    code = p.text_content('#code')
    c, good = signed(code)
    ok(c['a'] == '10.77.5.1' and c['w'] == dict(WG, i=2), 'im Code stehen die Daten für den Tunnel')
    act(p, 'answer')
    ok('Füge den Antwortcode' in p.text_content('#err') and p.evaluate('document.activeElement.id') == 'g-back', 'ohne Antwortcode kein Weiter')
    p.fill('#g-back', good[:60])
    act(p, 'answer')
    until(p, "document.querySelector('#err').textContent.includes('vollständig')")
    p.wait_for_timeout(3300)
    ok(p.input_value('#g-back') == good[:60], 'halber Antwortcode: gesagt, die Eingabe bleibt beim Nachladen')
    p.screenshot(path=SHOTS + '/tunnel-antwort.png')
    act(p, 'cancel', w='#main .foot')
    lager = next(i for i, f in FL.d.items() if f['name'] == 'Lager')
    act(p, 'open', lager)
    act(p, 'back', lager, '#drawer')
    ok(p.locator('#code').count() == 0 and p.evaluate('document.activeElement.id') == 'g-back', 'später fortsetzen: der Antwortcode lässt sich noch eingeben')
    p.fill('#g-back', good)
    act(p, 'answer')
    until(p, "document.querySelector('.set h2').textContent === 'Der Tunnel wird verbunden'")
    ok(FL.d[lager]['tun'] == {'i': 2, 'k': KEY} and FL._peers(haupt) == [{'k': KEY, 'i': 2}], 'angenommen, die Firewall zu Hause bekommt genau diesen Schlüssel')
    ttl = FL.codes[c['c']]['until']
    FL.codes[c['c']]['until'] = 0
    until(p, "document.querySelector('.set h2').textContent === 'Der Tunnel steht nicht'")
    ok('Router' in p.text_content('.set') and p.locator('.set [data-a="code"]').count() == 1, 'steht er nicht, sagt die Seite, was zu prüfen ist')
    FL.codes[c['c']]['until'] = ttl
    FL.d[lager].update(state='check', number='042007')
    p.wait_for_selector('.nums', timeout=8000)
    ok(p.text_content('.nums b') == '042 007', 'steht er, geht es mit der Zahl weiter')
    nav(p, 'fw')
    act(p, 'open', lager)
    ok('WireGuard über Hauptstandort' in p.text_content('#drawer'), 'der Weg steht bei der Firewall')
    act(p, 'close')
    act(p, 'open', haupt)
    ok('WireGuard, Tailscale' in p.text_content('#drawer'), 'und bei der zu Hause, wen sie hereinlässt')
    act(p, 'sure')
    act(p, 'remove', haupt)
    until(p, "document.querySelector('#toast').textContent.includes('noch eine andere')")
    ok(haupt in FL.d, 'sie lässt sich nicht entfernen, solange andere sie brauchen')
    act(p, 'close')

    print('== 6 Looks, PC und Handy')
    FL.d[boese]['name'] = 'Steuerkanzlei'
    FL.d[boese]['report'].update(opnsense='26.7.11', plugin='2.2.0', zones=[])
    for w, h, ph in ((1440, 900, False), (1000, 800, False), (390, 844, True), (340, 700, True)):
        q = page(w, h, ph)
        inn(q)
        q.wait_for_selector('.fwt')
        for look in ('passage', 'wasserlinie', 'signal'):
            q.evaluate("l => document.querySelector('#looks [data-l=' + l + ']').click()", look)
            q.evaluate('document.fonts.ready')
            for what in ('liste', 'stand', 'offen', 'setup', 'weg', 'code'):
                if what == 'stand':
                    nav(q, 'what')
                if what == 'offen':
                    nav(q, 'fw')
                    act(q, 'open', haupt)
                if what == 'setup':
                    act(q, 'close')
                    act(q, 'new', w='#main')
                if what == 'weg':
                    q.fill('#g-name', 'Bild ' + look)
                    act(q, 'addplace', 'far')
                    act(q, 'next')
                    q.wait_for_selector('.opt .best')
                if what == 'code':
                    act(q, 'next')
                    q.wait_for_selector('#g-back')
                q.wait_for_timeout(120)
                over = q.evaluate("() => { const W = innerWidth, o = [...document.querySelectorAll('#main *, #drawer *, #nav *, #htop *')].filter(e => { const r = e.getBoundingClientRect(); return r.width && (r.right > W + 1 || r.left < -1); }).map(e => e.className || e.tagName); if (document.documentElement.scrollWidth > W + 1) o.push('scroll'); const cut = [...document.querySelectorAll('.btn, .tag, .seg button, #looks button, #nav .t')].filter(e => e.offsetWidth && e.scrollWidth > e.clientWidth + 1).map(e => 'cut:' + e.textContent); document.querySelectorAll('.seg').forEach(g => { if (g.offsetWidth && g.scrollWidth > g.clientWidth + 1) cut.push('seg'); }); const t = document.querySelector('#title').getBoundingClientRect(), l = document.querySelector('#looks').getBoundingClientRect(); if (scrollY === 0 && (t.top < 0 || (t.right > l.left && t.top < l.bottom))) cut.push('Kopf'); const n = document.querySelector('#brand').getBoundingClientRect(); if (scrollY === 0 && (!n.width || n.top < 6 || (n.right > l.left && n.top < l.bottom))) cut.push('Name'); return o.concat(cut).slice(0, 4); }")
                ok(not over, '%s, %s, %d px: nichts ragt heraus %s' % (look, what, w, over))
                q.screenshot(path='%s/%s-%s-%d.png' % (SHOTS, look, what, w))
            act(q, 'cancel', w='#main')
        ok(q.evaluate("localStorage.getItem('zentrale.look')") == 'signal', '%d px: der Look bleibt gemerkt' % w)
        q.context.close()
        for i in [i for i, f in FL.d.items() if f['name'].startswith('Bild ')]:
            FL.remove(i)
    ok(not ERRS, 'keine Skriptfehler, nichts von der CSP gesperrt %s' % ERRS[:3])
    b.close()
print('ERGEBNIS: ' + ('ALLE PRÜFUNGEN BESTANDEN' if not BAD else '%d FEHLER' % len(BAD)))
os._exit(1 if BAD else 0)
