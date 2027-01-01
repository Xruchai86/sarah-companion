#!/usr/bin/env python3
# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The page "Sicherungen" in Chromium against the real app: what is there, download, delete asks first, a firewall that is gone, one that has sent nothing;
hostile names stay text; phone width. python tests/e2e_sicherung.py [folder for pictures]"""
import os, socket, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from cheroot import wsgi
from playwright.sync_api import sync_playwright
from tests.fake_opn import FakeOpn
from tests.test_backups import add, enc, put
from app.main import create_app

SHOTS = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp()
os.makedirs(SHOTS, exist_ok=True)
PW, BAD, ERRS = 'ein-langes-passwort', [], []


def ok(c, m):
    print(('  OK     ' if c else '  FEHLER ') + m, flush=True)
    if not c:
        BAD.append(m)


with socket.socket() as s_:
    s_.bind(('127.0.0.1', 0))
    WEB = s_.getsockname()[1]
opn = FakeOpn()
app = create_app({'UI_PASSWORD': PW, 'OPNSENSE_URL': opn.url, 'OPNSENSE_KEY': opn.key, 'OPNSENSE_SECRET': opn.secret, 'DATA_DIR': tempfile.mkdtemp(), 'HUB_PORT': '6599'}, start_poller=False)
FL = app.extensions['sarah']['fleet']
srv = wsgi.Server(('127.0.0.1', WEB), app, numthreads=6)
threading.Thread(target=srv.safe_start, daemon=True).start()
BASE, now = 'http://127.0.0.1:%d' % WEB, int(time.time())
home, gone, none = add(FL, 'Zu Hause'), add(FL, '<img src=x onerror=window.BOESE=1>'), add(FL, 'Ferienhaus')
for i in range(7):
    put(FL, home, enc(300_000, bytes([i])), t=now - (6 - i) * 86400)
put(FL, gone, enc(), t=now - 40 * 86400)
FL.remove(gone)

with sync_playwright() as pw:
    br = pw.chromium.launch()
    cx = br.new_context(viewport={'width': 1280, 'height': 1000}, accept_downloads=True)
    p = cx.new_page()
    p.on('pageerror', lambda e: ERRS.append(str(e)))
    p.goto(BASE + '/')
    p.fill('input[type=password]', PW)
    p.keyboard.press('Enter')
    p.wait_for_selector('#nav [data-v="man"]')
    p.goto(BASE + '/#saves')
    p.wait_for_selector('[data-saves]')
    t = p.text_content('#main')
    ok(p.text_content('#title') == 'Sicherungen' and p.locator('[data-saves]').count() == 2 and 'Noch ohne Sicherung' in t and 'Ferienhaus' in t, 'zwei Firewalls mit und eine ohne Sicherung')
    ok(p.locator('[data-saves="%s"] a[download]' % home).count() == 5 and '7 Sicherungen' in t, 'die letzten fünf')
    p.click('[data-a="simore"]')
    ok(p.locator('[data-saves="%s"] a[download]' % home).count() == 7, 'alle auf Wunsch')
    with p.expect_download() as d:
        p.locator('[data-saves="%s"] a[download]' % home).first.click()
    ok(open(d.value.path()).read() == enc(300_000, bytes([6])) and d.value.suggested_filename.startswith('config-Zu-Hause-'), 'herunterladen: %s' % d.value.suggested_filename)
    p.screenshot(path=SHOTS + '/sicherung.png', full_page=True)
    p.locator('[data-saves="%s"] [data-a="siask"]' % home).first.click()
    ok('endgültig' in p.text_content('#main') and len(app.extensions['sarah']['fleet'].backups.public()[0]['rows']) == 7, 'löschen fragt vorher')
    p.click('[data-a="sidrop"]')
    p.wait_for_function("() => document.querySelector('#main').textContent.includes('6 Sicherungen')")
    ok(len(FL.backups.public()[0]['rows']) == 6, 'gelöscht')
    p.click('[data-saves="%s"] [data-a="siask"][data-v="%s:"]' % (gone, gone))
    p.click('[data-a="sidrop"]')
    p.wait_for_function("() => document.querySelectorAll('[data-saves]').length === 1")
    ok(True, 'eine entfernte Firewall ganz löschen')
    for w in (360, 1280):
        p.set_viewport_size({'width': w, 'height': 800})
        p.wait_for_timeout(200)
        ok(p.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'nichts ragt heraus bei %d' % w)
        p.screenshot(path=SHOTS + '/sicherung-%d.png' % w, full_page=True)
    p.goto(BASE + '/#what')
    p.wait_for_function("() => document.querySelector('#main').textContent.includes('Das bleibt an der Firewall')")
    p.screenshot(path=SHOTS + '/was.png', full_page=True)
    ok(not p.evaluate('window.BOESE') and not ERRS, 'keine Skriptfehler %s' % ERRS[:2])
    br.close()
srv.stop()
opn.stop()
print('ERGEBNIS: ' + ('ALLE PRÜFUNGEN BESTANDEN' if not BAD else '%d FEHLER' % len(BAD)))
sys.exit(1 if BAD else 0)
