#!/usr/bin/env python3
# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Every page of SC Deck in the SC Manager in Chromium: the real app, and what the real central_deck_*.py show of a made-up firewall (test/_decksample.py).
Every page opens, every form (change and add) opens with all its settings, nothing sticks out on a phone, no script error, no unnamed entry, no word that is
only a key. What an order does with it is tested on the firewall's side (test/t_centraldeck_*.py). python tests/e2e_deck.py [folder]
The same for other pages with what the firewall's side has answered: python ../test/t_centralextra.py <file>, python tests/e2e_deck.py <folder> <file>"""
import json
import os
import socket
import subprocess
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
PW, BAD, ERRS, ON = 'ein-langes-passwort', [], [], [True]


def ok(c, m, more=''):
    if not c:
        print('  FEHLER ' + m + ' ' + str(more)[:500], flush=True)
        BAD.append(m)


FILE = sys.argv[2] if len(sys.argv) > 2 else ''
if FILE:
    with open(FILE, encoding='utf-8') as fh:
        VIEW = json.load(fh)
else:
    r = subprocess.run([sys.executable, os.path.join(ROOT, '..', 'test', '_decksample.py')], capture_output=True, text=True, timeout=100, check=False, cwd=os.path.join(ROOT, '..', 'test'))
    VIEW = json.loads(r.stdout.strip().splitlines()[-1])
if not FILE:                                               # as on every connected firewall: the logs go over the connection
    VIEW['things']['deck.send']['rows'][''].update(way='link', host='', port='', ca='')
AREAS = sorted({a for _t, a, _k in VIEW['cat']})
with socket.socket() as s_:
    s_.bind(('127.0.0.1', 0))
    WEB = s_.getsockname()[1]
opn = FakeOpn()
app = create_app({'UI_PASSWORD': PW, 'OPNSENSE_URL': opn.url, 'OPNSENSE_KEY': opn.key, 'OPNSENSE_SECRET': opn.secret, 'DATA_DIR': tempfile.mkdtemp(), 'HUB_PORT': '6599'}, start_poller=False)
FL, RO = (app.extensions['sarah'][k] for k in ('fleet', 'rollout'))
threading.Thread(target=wsgi.Server(('127.0.0.1', WEB), app, numthreads=6).safe_start, daemon=True).start()
RO.password('mein-freigabe-wort')
ID = FL.add('Zuhause', 'own', 'near', 'none', '192.168.1.10', 6515)
FL.d[ID].update(state='active', key=sha('k' + ID), t=int(time.time()))


def tick():
    while ON[0]:
        FL.d[ID].update(t=int(time.time()), last=int(time.time()), report={'right': 'full', 'can': ['lists', 'main', 'edit', 'areas'], 'allow': {a: 'full' for a in AREAS}, 'host': 'Zuhause', 'services': [], 'zones': [], 'ways': {}})
        said = {'pub': (RO.d['key'] or {}).get('pub'), 'base': 'c' * 64, 'lists': {'addr': [], 'web_block': [], 'web_allow': [], 'feed_free': [], 'feeds': []}}
        with FL.lock:                                             # as fleet.py does; without it two threads write the same file
            q = (RO.exchange(ID, FL.d[ID], dict(said)).get('job') or {}).get('look')
            if q and q['what'] == 'areas':
                d = unpack(q['z'])
                RO.exchange(ID, FL.d[ID], dict(said, look={'id': q['id'], 'what': 'areas', 'z': pack({'v': 1, 'cat': VIEW['cat'], 'things': {t: VIEW['things'][t] for t in d['things'] if t in VIEW['things']}})}))
            if q and q['what'] == 'show':
                d = unpack(q['z'])
                RO.exchange(ID, FL.d[ID], dict(said, look={'id': q['id'], 'what': 'show', 'z': pack(dict(VIEW['shows'][d['thing']][-1 if d['q'].get('ip') or d['q'].get('dom') else 0], page=d['page']))}))
        time.sleep(0.08)


threading.Thread(target=tick, daemon=True).start()
with sync_playwright() as pw:
    br = pw.chromium.launch()
    p = br.new_page(viewport={'width': 1360, 'height': 900})
    p.set_default_timeout(3000)
    p.on('pageerror', lambda e: ERRS.append(str(e)))
    over = 'document.documentElement.scrollWidth - document.documentElement.clientWidth'
    p.goto('http://127.0.0.1:%d/#areas' % WEB)
    p.fill('#pw', PW)
    p.keyboard.press('Enter')
    p.locator('#main').get_by_text('Gutscheine' if FILE else 'Wächter').first.wait_for()
    PAGES = p.evaluate("H => ZentraleSeiten.filter(x => !x.flow && ((x.things || []).some(t => H ? H.includes(t) : t.startsWith('deck.')) || (H ? H.includes(x.show) : (x.show || '').startsWith('deck.')))).map(x => ({id: x.id, name: x.name, things: x.things, show: x.show || '', main: x.main || []}))", [c[0] for c in VIEW['cat']] if FILE else None)
    ok({t for x in PAGES for t in x['things']} == {t for t, _a, _k in VIEW['cat']} - {'deck.rule'}, 'jede Seite der Firewall steht im SC Manager', {t for t, _a, _k in VIEW['cat']} ^ {t for x in PAGES for t in x['things']})
    for x in PAGES:
        p.set_viewport_size({'width': 1360, 'height': 900})
        p.evaluate('h => { location.hash = h; }', '#a_' + x['id'])
        if x['show']:
            M = VIEW['shows'][x['show']][-1]['meta']
            ok(set(x['main']) <= {f[0] for f in M['form']}, x['name'] + ': die Spalten gibt es', x['main'])
            p.locator('#f-min' if x['show'].startswith('deck.log_') else '#main .anf button' if M['ask'] else '#main [data-a="alook"]').first.wait_for()
            for n in ('ip', 'dom'):
                if x['id'] != 'l_dnswho' and n == 'ip' and p.locator('#a-ip').count() or n == 'dom' and p.locator('#a-dom').count():
                    p.fill('#a-' + n, 'a.example' if n == 'dom' else '192.168.1.77')
                    p.locator('#main .anf button').first.click()
        try:
            p.locator('#main .ant tbody tr, #main .ant tr').nth(1).wait_for() if x['show'] else p.locator('#main').get_by_text('Stand von Zuhause').first.wait_for()
        except Exception:                                  # noqa: BLE001 - the page as it stands says more
            ok(False, x['name'] + ': öffnet sich', p.inner_text('#main')[:300])
            continue
        t = p.inner_text('#main')
        ok('Ohne Namen' not in t, x['name'] + ': jeder Eintrag hat einen Namen', t[:400])
        ok('undefined' not in t and '[object' not in t, x['name'] + ': keine leeren Wörter', t[:400])
        p.screenshot(path='%s/%s.png' % (SHOTS, x['id']), full_page=True)
        for w in (390, 1360):
            p.set_viewport_size({'width': w, 'height': 800})
            ok(p.evaluate(over) <= 0, '%s: nichts ragt hinaus bei %d' % (x['name'], w), p.evaluate(over))
            if x['show']:
                p.locator('#main [data-a="aopen"]').first.click()
                ok(p.locator('#main .and').count() == 1 and p.evaluate(over) <= 0, '%s: die Einzelheiten passen bei %d' % (x['name'], w), p.evaluate(over))
                p.screenshot(path='%s/%s-%d.png' % (SHOTS, x['id'], w))
                p.locator('#main [data-a="aopen"]').first.click()
                continue
            for n in x['things']:
                for a in ('bnew', 'bedit'):
                    B = p.locator('#main button[data-a="%s"][data-v^="%s"]' % (a, n))
                    if not B.count():
                        continue
                    B.first.click()
                    more = p.locator('#main').get_by_role('button', name='Alle Einstellungen zeigen')
                    if more.count():
                        more.first.click()
                    ok(p.evaluate(over) <= 0, '%s, %s %s: das Formular passt bei %d' % (x['name'], n, a, w), p.evaluate(over))
                    ok('undefined' not in p.inner_text('#main'), '%s, %s: Formular ohne leere Wörter' % (x['name'], n))
                    if n == 'deck.send':
                        ok([x_ for x_ in p.locator('#main .fld > span').all_inner_texts()][:3] == ['Protokolle senden', 'Weg', 'Was'] and not p.locator('#main').get_by_text('Zertifikat').count() and not p.locator('#main').get_by_text('Port', exact=True).count(),
                           'Protokolle über die Verbindung: nur an oder aus und was', p.inner_text('#main')[:500])
                    if a == 'bedit' or w == 390:
                        p.screenshot(path='%s/%s-%s-%s-%d.png' % (SHOTS, x['id'], n[5:], a, w), full_page=True)
                    p.locator('#main').get_by_role('button', name='Abbrechen').first.click()
    ok(not ERRS, 'kein Skriptfehler', ERRS)
    print('%d Seiten, %d Tabellen und Einstellungen' % (len(PAGES), len(VIEW['cat'])))
    br.close()
ON[0] = False
print('ERGEBNIS: ' + ('%d FEHLER' % len(BAD) if BAD else 'ALLE PRÜFUNGEN BESTANDEN'))
os._exit(1 if BAD else 0)
