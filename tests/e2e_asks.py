# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The pages of S.A.R.A.H. in an installation without an address and a key of OPNsense, in a real browser: a hint while there is no firewall, then the choice between
two, an action with the release password, a user who sees only his own one.  python tests/e2e_asks.py <folder for pictures>"""
import os, socket, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cheroot import wsgi
from playwright.sync_api import sync_playwright
from tests.test_asks import Bare
from tests.test_users import PW, REL, rights

OUT, BAD, ERRS = sys.argv[1] if len(sys.argv) > 1 else '/tmp/asks', [], []
os.makedirs(OUT, exist_ok=True)


def ok(c, m, more=''):
    print(('  OK     ' if c else '  FEHLER ') + m + ('' if c else ' %s' % (more,)))
    if not c:
        BAD.append(m)


B = Bare(tempfile.mkdtemp())
B.ro.password(REL)
with socket.socket() as s:
    s.bind(('127.0.0.1', 0))
    PORT = s.getsockname()[1]
srv = wsgi.Server(('127.0.0.1', PORT), B.app, numthreads=8)
threading.Thread(target=srv.safe_start, daemon=True).start()
BASE = 'http://127.0.0.1:%d' % PORT
NOW = int(time.time())
STATUS = lambda n, lv: {'now': NOW, 'enabled': True, 'state': lv, 'level': lv, 'config': {'model': 'm', 'mode': 'propose', 'provider': 'ollama'}, 'last': {'t': NOW - 60, 'ok': True, 'level': lv, 'summary': 'Lage von %s <b>x</b>' % n, 'findings': []}, 'history': [], 'act': {}, 'warnings': [], 'names': {}, 'improve': [], 'today': {'calls': 1, 'cap': 9}, 'host': n}      # noqa: E731
with sync_playwright() as p:
    br = p.chromium.launch()

    def page(name='', pw=PW, w=1400, client=None):
        c = br.new_context(viewport={'width': w, 'height': 900})
        pg = c.new_page()
        pg.set_default_timeout(8000)
        pg.on('pageerror', lambda e: ERRS.append(str(e)))
        pg.goto(BASE)
        if client:
            v = client.get_cookie('session') or next(iter(client._cookies.values()))
            c.add_cookies([{'name': v.key, 'value': v.value, 'url': BASE}])
            pg.reload()
        else:
            pg.fill('input[type=password]', pw)
            pg.keyboard.press('Enter')
        pg.wait_for_selector('#nav button, #nav a')
        pg.wait_for_timeout(700)
        return pg

    print('== 1 Noch keine Firewall')
    pg = page()
    t = pg.inner_text('body')
    ok('Noch zeigt keine Firewall ihre Lage' in t and not pg.is_visible('#which'), 'ein Hinweis, was zu tun ist', t[:300])
    for h in ('protect', 'incidents', 'link', 'actions', 'better', 'probe', 'app', 'fw'):
        pg.goto(BASE + '/#' + h)
        pg.wait_for_timeout(400)
        t = pg.inner_text('#main')
        ok('undefined' not in t and 'null' not in t and '502' not in t, h + ': keine kaputte Seite', t[:200])

    print('== 2 Zwei Firewalls')
    a, b = B.line('Alpha', say=STATUS('Alpha', 'calm')), B.line('Beta', 'family', say=STATUS('Beta', 'calm'))
    pg = page()
    pg.wait_for_selector('#which:visible')
    ok(pg.locator('#which option').all_inner_texts() == ['Alpha', 'Beta'] and 'Lage von Alpha <b>x</b>' in pg.inner_text('#main'), 'die eigene zuerst, ihr Text bleibt Text', pg.inner_text('#main')[:300])
    pg.screenshot(path=OUT + '/pc.png')
    pg.select_option('#which', b)
    pg.locator('#main', has_text='Lage von Beta').wait_for()
    ok('Alpha' not in pg.inner_text('#lage') if pg.locator('#lage').count() else 'Lage von Alpha' not in pg.inner_text('#main'), 'umgeschaltet, von der anderen bleibt nichts stehen')
    pg.reload()
    pg.locator('#main', has_text='Lage von Beta').wait_for()
    ok(pg.input_value('#which') == b, 'die Wahl bleibt nach dem Neuladen')
    pg.goto(BASE + '/#link')
    pg.wait_for_timeout(600)
    ok('Beta' in pg.inner_text('#main') and 'Zertifikat erneut' not in pg.inner_text('#main'), 'Verbindung: der Name, kein Zertifikat zum Bestätigen')

    print('== 3 Eine Aktion')
    pg.goto(BASE + '/#core')
    pg.locator('#main', has_text='Lage von Beta').wait_for()
    B.got.clear()
    pg.locator('[data-act=analyze]:visible').first.click()
    pg.wait_for_selector('.sheet input[type=password]')
    pg.keyboard.press('Escape')
    pg.wait_for_timeout(300)
    ok(pg.locator('.sheet').count() == 0 and not [q for _f, q in B.got if 'p' in q], 'abgebrochen: nichts geschieht, und der Knopf geht danach wieder')
    pg.locator('[data-act=analyze]:visible').first.click()
    pg.wait_for_selector('.sheet input[type=password]')
    ok('Freigeben' in pg.inner_text('.sheet') and not [q for _f, q in B.got if 'p' in q], 'fragt nach dem Freigabe-Passwort, vorher geht nichts hinaus')
    pg.fill('.sheet input', 'falsch-falsch')
    pg.click('#shOk')
    pg.wait_for_timeout(700)
    ok(pg.locator('.sheet input').count() == 1 and not [q for _f, q in B.got if 'p' in q], 'ein falsches: fragt noch einmal')
    pg.fill('.sheet input', REL)
    pg.click('#shOk')
    end = time.time() + 5
    while time.time() < end and not [q for _f, q in B.got if 'p' in q]:
        pg.wait_for_timeout(100)
    L = [(f, q) for f, q in B.got if 'p' in q]
    ok(len(L) == 1 and L[0][0] == b and '"c":"analyze"' in L[0][1]['p'], 'das richtige: genau einmal, an die gewählte', L)
    ok(REL not in pg.evaluate("JSON.stringify(localStorage) + JSON.stringify(sessionStorage) + document.body.innerHTML"), 'im Browser bleibt das Passwort nicht liegen')

    print('== 4 Am Handy und mit wenig Rechten')
    ph = page(w=390)
    ok(ph.is_visible('#which') and ph.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'die Auswahl passt aufs Handy')
    for q, n in ((pg, 'PC'), (ph, 'Handy')):
        for look in ('passage', 'wasserlinie', 'signal'):
            q.evaluate("l => { document.body.dataset.look = l; scrollTo(0, 0); }", look)
            q.wait_for_timeout(200)
            r = q.evaluate("() => { const b = i => document.getElementById(i).getBoundingClientRect(); return [b('brand').top, b('which').bottom, b('head').bottom]; }")
            ok(r[0] >= 0 and r[1] <= r[2], '%s, %s: Name, Titel und Auswahl passen in den Kopf' % (n, look), r)
    ph.screenshot(path=OUT + '/handy.png')
    _i, gast, _s = B.make('gast', rights(family=1))
    g = page(client=gast)
    g.goto(BASE + '/#core')
    g.locator('#main', has_text='Lage von Beta').wait_for()
    ok('Alpha' not in g.inner_text('body') and not g.is_visible('#which'), 'ein Gast sieht nur seine')
    br.close()
B.stop = True
srv.stop()
ok(not ERRS, 'keine Fehler im Browser', ERRS[:3])
print('\nERGEBNIS:', 'ALLES BESTANDEN' if not BAD else '%d FEHLER: %s' % (len(BAD), BAD), flush=True)
os._exit(1 if BAD else 0)
