# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Several users with their own rights in a real browser: the owner sets up the second factor and adds people, a new one comes in with the start code, sets a password
and a second factor, sees only what is meant for them, prepares and (with an own release password) releases; the log says who did it. Three looks, PC and phone.
python tests/e2e_nutzer.py <folder for pictures>"""
import os, re, socket, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cheroot import wsgi
from playwright.sync_api import sync_playwright
from tests.fake_opn import FakeOpn
from app.main import create_app
from app.fleet import sha
from app.users import totp

OUT, PW, BAD, ERRS, NOW = sys.argv[1] if len(sys.argv) > 1 else '/tmp/nutzer', 'ein-langes-passwort', [], [], int(time.time())
os.makedirs(OUT, exist_ok=True)


def ok(c, m):
    print(('  OK     ' if c else '  FEHLER ') + m)
    if not c:
        BAD.append(m)


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


fw, WEB = FakeOpn(), port()
app = create_app({'UI_PASSWORD': PW, 'OPNSENSE_URL': fw.url, 'OPNSENSE_KEY': fw.key, 'OPNSENSE_SECRET': fw.secret, 'DATA_DIR': tempfile.mkdtemp()}, start_poller=False)
FL = app.extensions['sarah']['fleet']


def report(i, age=5, **rep):
    r = dict(can=['lists', 'main'], host='fw', opnsense='26.7.11', plugin='2.2.0', uptime=900000, devices=22, incidents=0, bps_in=96e6, bps_out=11.4e6, cpu=12, mem=41, services=[{'name': 'IPS', 'ok': True}], zones=[])
    r.update(rep)
    FL.call('/report', {'id': i, 'key': 'k' * 20 + i, 'report': r})
    FL.d[i]['t'] -= age


def demo(name, area, place, **rep):
    i = FL.add(name, area, place, 'none' if place == 'near' else 'existing', '192.168.1.10', 6515)
    FL.d[i].update(state='check', key=sha(sha('k' * 20 + i)), number='123456', t=0, report={'right': 'view'})
    FL.confirm(i, True)
    report(i, **rep)
    return i


srv = wsgi.Server(('127.0.0.1', WEB), app, numthreads=8)
threading.Thread(target=srv.safe_start, daemon=True).start()
BASE = 'http://127.0.0.1:%d' % WEB
OVER = """() => { const W = innerWidth, E = [...document.querySelectorAll('#main *, #nav *, #htop *, #here *')].filter(e => { const r = e.getBoundingClientRect(); return r.width && r.height && !e.closest('.logs'); }), n = e => e.tagName + ' ' + e.textContent.slice(0, 30);
  return [...E.filter(e => { const r = e.getBoundingClientRect(); return r.right > W + 1 || r.left < -1; }).slice(0, 3).map(n), ...(document.documentElement.scrollWidth > W ? ['Seite zu breit'] : []),
    ...E.filter(e => !e.closest('.stp') && [...e.childNodes].some(x => x.nodeType === 3 && x.textContent.trim()) && parseFloat(getComputedStyle(e).fontSize) < 13).slice(0, 3).map(e => 'klein: ' + n(e))]; }"""


def code(secret, ahead=0):
    return totp(secret, int(time.time()) // 30 + ahead)


with sync_playwright() as pw:
    b = pw.chromium.launch()

    def page(phone=False, at='/'):
        c = b.new_context(viewport={'width': 412, 'height': 915} if phone else {'width': 1440, 'height': 900}, is_mobile=phone, has_touch=phone, locale='de-DE')
        p = c.new_page()
        p.set_default_timeout(8000)
        p.on('pageerror', lambda e: ERRS.append(str(e)[:200]))
        p.on('console', lambda m: ERRS.append(m.text[:200]) if m.type == 'error' and not re.search('40[0139]', m.text) else None)
        p.goto(BASE + at)
        return p

    def login(p, name, password, digits=''):
        p.wait_for_selector('#login')
        if name:
            p.fill('#u-name', name)
        p.fill('#pw', password)
        p.press('#pw', 'Enter')
        if digits:
            p.wait_for_selector('#u-code')
            p.fill('#u-code', digits)
            p.press('#u-code', 'Enter')

    def until(p, js):
        end = time.time() + 10
        while not p.evaluate(js):
            if time.time() > end:
                raise AssertionError('nicht eingetreten: ' + js)
            p.wait_for_timeout(80)

    def click(p, a, v=None):
        p.click('#main [data-a=%s]%s' % (a, '' if v is None else '[data-v="%s"]' % v))
        p.wait_for_timeout(250)

    def to(p, h):
        p.evaluate("h => { location.hash = '#' + h; }", h)
        p.wait_for_timeout(400)

    def shots(p, name, phone):
        for look in ('passage', 'wasserlinie', 'signal'):
            p.evaluate("l => document.querySelector(`#looks [data-l=${l}]`).click()", look)
            p.wait_for_timeout(150)
            bad = p.evaluate(OVER)
            ok(not bad, '%s, %s, %s: nichts ragt hinaus, nichts zu klein %s' % (name, look, 'Handy' if phone else 'PC', bad or ''))
            p.screenshot(path='%s/%s-%s-%s.png' % (OUT, name, look, 'handy' if phone else 'pc'), full_page=True)
        p.evaluate("document.querySelector('#looks [data-l=passage]').click()")

    title = lambda p: p.text_content('#title')
    text = lambda p: p.inner_text('#main')
    menu = lambda p: [x.inner_text().split()[0] for x in p.locator('#nav .t').all()]
    home, south, folk = demo('Zuhause', 'own', 'near', devices=48), demo('Büro <b>Süd</b>', 'client', 'far'), demo('Eltern', 'family', 'far')

    print('== 1 Der Inhaber: Anmelden ohne Namen, zweiter Faktor')
    o = page()
    login(o, '', 'falsch-falsch')
    until(o, "document.querySelector('#login .err').textContent.includes('stimmen nicht')")
    ok(o.locator('#u-code').count() == 0, 'ein falsches Passwort verrät nichts über den zweiten Faktor')
    login(o, '', PW)
    o.wait_for_selector('#nav .t')
    ok(menu(o) == ['Kern', 'Firewalls', 'Vorfälle', 'Monitor', 'Verwalten', 'System'], 'der Inhaber sieht alles')
    o.click('#nav .g-sys')
    ok([x.inner_text().strip() for x in o.locator('#nav .s').all()] == ['Benachrichtigungen', 'Verbindung', 'S.A.R.A.H.', 'KI', 'Zertifikat', 'Benutzer', 'Mein Zugang', 'Protokoll', 'App und Aussehen', 'Was schon geht'], 'Benutzer, Mein Zugang und Protokoll stehen unter System')
    o.click('#nav .s[data-v=mine]')
    ok('UI_PASSWORD' in text(o), 'sein Passwort steht im Container, das wird gesagt')
    click(o, 'uform', 'two')
    o.fill('#u-pw', 'falsch-falsch')
    click(o, 'ubegin')
    ok('Passwort stimmt nicht' in text(o), 'ohne sein Passwort lässt sich nichts umstellen')
    o.fill('#u-pw', PW)
    click(o, 'ubegin')
    o.wait_for_selector('.qr')
    osec = o.inner_text('.code code').replace(' ', '')
    shots(o, 'zweiter-faktor', False)
    o.fill('#u-dig', '000000')
    click(o, 'uon')
    ok('Der Code stimmt nicht' in text(o) and o.locator('.qr').count() == 1, 'ein falscher Code schaltet nichts ein')
    o.fill('#u-dig', code(osec))
    o.press('#u-dig', 'Enter')
    o.wait_for_selector('#rc')
    resc = o.locator('#rc code').all_inner_texts()
    ok(len(resc) == 8, 'acht Rettungscodes')
    click(o, 'ukept')
    ok('8 Rettungscodes' in text(o) and o.locator('#rc').count() == 0, 'danach sind sie weg, nur die Zahl bleibt')

    p = page()
    login(p, '', PW)
    p.wait_for_selector('#u-code')
    ok(p.input_value('#pw') == PW and p.text_content('#login .err') == '', 'jetzt fragt die Anmeldung nach dem Code, das Passwort bleibt stehen')
    p.fill('#u-code', '123456')
    p.press('#u-code', 'Enter')
    until(p, "document.querySelector('#login .err').textContent.includes('Code stimmt nicht')")
    p.fill('#u-code', resc[0])
    p.press('#u-code', 'Enter')
    p.wait_for_selector('#nav .t')
    to(p, 'mine')
    ok('7 Rettungscodes' in text(p), 'mit einem Rettungscode geht es auch, er ist verbraucht')
    p.context.close()

    print('== 2 Einen Benutzer anlegen')
    to(o, 'users')
    ok('Inhaber' in text(o) and 'Bisher nur du' == o.text_content('#sub'), 'die Liste beginnt mit dem Inhaber')
    click(o, 'uadd')
    o.fill('#u-en', 'Kim <i>K</i>')
    click(o, 'ulv', 'client 2')
    o.select_option('#u-fw', folk)
    o.wait_for_timeout(100)
    click(o, 'ulv', 'fw:%s 3' % folk)
    ok(o.input_value('#u-en') == 'Kim <i>K</i>' and o.locator('#main i').count() == 0, 'die Eingaben bleiben beim Wählen stehen')
    shots(o, 'benutzer-anlegen', False)
    click(o, 'usave')
    ok('Passwort stimmt nicht' in text(o), 'anlegen geht nur mit dem Passwort')
    o.fill('#u-pw', PW)
    click(o, 'usave')
    o.wait_for_selector('#ucode')
    start = o.inner_text('#ucode')
    shots(o, 'startcode', False)
    click(o, 'udone')
    ok('Startcode offen' in text(o) and 'Kunden: Vorbereiten' in text(o) and 'Eltern: Freigeben' in text(o) and start not in o.content(), 'er steht in der Liste, der Startcode nirgends mehr')

    print('== 3 Der neue Benutzer am Handy')
    k = page(True)
    login(k, 'kim <i>k</i>', start)
    k.wait_for_selector('#u-new')
    ok(k.locator('#nav .t').count() == 0 and k.locator('#gear').is_hidden() and 'Willkommen, Kim <i>K</i>' in text(k), 'zuerst das eigene Passwort, noch kein Menü')
    shots(k, 'einrichten-1', True)
    k.fill('#u-new', 'kims-passwort')
    k.fill('#u-two', 'kims-passwor')
    click(k, 'ufirst')
    ok('nicht gleich' in text(k), 'zweimal dasselbe Passwort nötig')
    k.fill('#u-two', 'kims-passwort')
    click(k, 'ufirst')
    k.wait_for_selector('#main [data-a=ubegin]')
    k.reload()
    k.wait_for_selector('#main [data-a=ubegin]')
    ok(True, 'nach dem Neuladen geht es an derselben Stelle weiter')
    click(k, 'ubegin')
    k.wait_for_selector('.qr')
    ok(k.get_attribute('#main a.btn', 'href').startswith('otpauth://totp/'), 'am Handy öffnet ein Knopf die Authenticator-App')
    ksec = k.inner_text('.code code').replace(' ', '')
    shots(k, 'einrichten-2', True)
    k.fill('#u-dig', code(ksec))
    click(k, 'uon')
    k.wait_for_selector('#rc')
    shots(k, 'einrichten-3', True)
    click(k, 'ukept')
    k.wait_for_selector('#nav .t')
    k.wait_for_timeout(500)
    ok(title(k) == 'Firewalls' and menu(k)[:3] == ['Firewalls', 'Monitor', 'Verwalten'] and not {'Kern', 'Vorfälle'} & set(menu(k)), 'ohne Recht für S.A.R.A.H. gibt es Kern und Vorfälle nicht, die Logs der eigenen Firewalls schon')
    k.evaluate("location.hash = '#threat'")
    k.wait_for_timeout(300)
    ok(title(k) == 'Firewalls', 'und das Archiv der gesammelten Protokolle auch nicht')
    ok('Süd' in text(k) and 'Eltern' in text(k) and 'Zuhause' not in text(k) and k.locator('#main [data-a=new]').count() == 0, 'nur die eigenen Firewalls, keine neue anlegen')
    shots(k, 'liste-kim', True)
    k.click('[data-a=open][data-v="%s"]' % south)
    ok(k.locator('#drawer [data-a=sure], #drawer [data-a=edit]').count() == 0, 'Entfernen und Umbenennen fehlen ohne das Recht')
    k.click('#drawer [data-a=close]')
    for h in ('core', 'incidents', 'users', 'log', 'protect'):
        to(k, h)
        ok(title(k) == 'Firewalls', 'die Adresse #%s führt zurück zur Liste' % h)
    to(k, 'lists')
    ok(k.locator('#n-addr').count() == 1 and k.locator('#main [data-a=larea]').count() == 0, 'Listen: nur Kunden, ändern erlaubt')
    k.fill('#n-addr', '203.0.113.9')
    click(k, 'ladd', 'addr')
    ok('203.0.113.9' in text(k), 'ein Eintrag geht')
    k.click('#gear')
    k.wait_for_selector('#main')
    to(k, 'mine')
    ok('Kunden: Vorbereiten' in text(k) and 'Eltern: Freigeben' in text(k) and 'fehlt dir noch ein Freigabe-Code' in text(k), 'Mein Zugang nennt die Rechte und was noch fehlt')
    shots(k, 'mein-zugang', True)
    to(k, 'look')
    ok('SC Manager' in text(k) and k.locator('#main [data-l]').count() == 3, 'das Aussehen wählt jeder selbst')

    print('== 4 Freigabe-Code, eigenes Freigabe-Passwort')
    to(o, 'roll')
    o.fill('#s-new', 'freigabe-des-inhabers')
    o.fill('#s-two', 'freigabe-des-inhabers')
    click(o, 'pwsave')
    to(o, 'users')
    kid = o.get_attribute('#main [data-a=uedit]', 'data-v')
    click(o, 'uedit', kid)
    click(o, 'usub', 'grant')
    o.fill('#u-rel', 'freigabe-des-inhabers')
    o.fill('#u-pw2', PW)
    click(o, 'ugrant')
    o.wait_for_selector('#ucode')
    grant = o.inner_text('#ucode')
    click(o, 'udone')
    k.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    to(k, 'mine')
    k.wait_for_selector('#main [data-a=uform][data-v=rel]')
    click(k, 'uform', 'rel')
    k.fill('#u-old', grant)
    k.fill('#u-new', 'kims-freigabe')
    k.fill('#u-two', 'kims-freigabe')
    click(k, 'urel')
    ok('fehlt dir' not in text(k) and app.extensions['sarah']['rollout'].has_key(kid) == 'own', 'Kim hat ein eigenes Freigabe-Passwort')

    print('== 5 Rechte ändern, nur ansehen')
    click(o, 'uedit', kid)
    shots(o, 'benutzer-aendern', False)
    click(o, 'ulv', 'client 1')
    click(o, 'ulv', 'home 1')
    o.fill('#u-pw', PW)
    click(o, 'usave')
    k.reload()
    k.wait_for_selector('#nav .t')
    k.wait_for_timeout(600)
    ok('Kern' in menu(k), 'mit dem Recht für S.A.R.A.H. ist der Kern da')
    to(k, 'lists')
    ok('203.0.113.9' in text(k) and k.locator('#n-addr, #main [data-a=ldel]').count() == 0, 'nur ansehen: Listen ohne Eingabe und ohne Entfernen')
    to(k, 'actions')
    ok(k.locator('[data-act=noaus]').count() == 1 and k.locator('[data-act=noaus]').is_hidden(), 'nur ansehen: der Not-Aus ist nicht zu sehen')

    print('== 6 Protokoll')
    to(o, 'log')
    o.wait_for_selector('#u-who')
    ok('Listen: Entwurf geändert' in text(o) and 'Angemeldet' in text(o) and 'Benutzer angelegt' in text(o), 'es steht da, was war')
    o.select_option('#u-who', kid)
    o.wait_for_timeout(150)
    ok('Benutzer angelegt' not in text(o) and '203.0.113.9' in text(o), 'nach Benutzer gefiltert')
    o.fill('#u-find', 'Freigabe')
    o.wait_for_timeout(150)
    ok('Eigenes Freigabe-Passwort' in text(o) and '203.0.113.9' not in text(o) and o.evaluate('document.activeElement.id') == 'u-find', 'und gesucht, der Cursor bleibt im Feld')
    o.fill('#u-find', '')
    o.select_option('#u-who', '')
    shots(o, 'protokoll', False)
    to(o, 'users')
    shots(o, 'benutzer', False)
    q = page(True)
    login(q, '', PW, code(osec, 1))
    q.wait_for_selector('#nav .t')
    for h in ('users', 'log', 'mine'):
        to(q, h)
        q.wait_for_timeout(300)
        shots(q, 'inhaber-' + h, True)
    to(q, 'users')
    click(q, 'uedit', kid)
    shots(q, 'inhaber-aendern', True)

    print('== 7 Abmelden und Entfernen')
    k.evaluate("localStorage.setItem('sarah.last', '{}')")
    to(k, 'mine')
    click(k, 'logout')
    k.wait_for_selector('#login')
    ok(k.evaluate("localStorage.getItem('sarah.last')") is None, 'abgemeldet, auf dem Gerät bleibt kein Stand der Firewall')
    login(k, 'Kim <i>K</i>', 'kims-passwort', code(ksec, 1))
    k.wait_for_selector('#nav .t')
    click(o, 'uedit', kid)
    click(o, 'usub', 'remove')
    o.fill('#u-pw2', PW)
    click(o, 'uremove', kid)
    ok('Kim' not in text(o), 'entfernt')
    k.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    k.wait_for_selector('#login')
    ok(k.locator('#nav .t').count() == 0, 'und sofort abgemeldet')
    ok(not ERRS, 'keine Fehler im Browser %s' % ERRS[:3])
    b.close()
srv.stop()
print('\n%d Fehler' % len(BAD), BAD)
os._exit(1 if BAD else 0)
