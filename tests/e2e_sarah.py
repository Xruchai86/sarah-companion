#!/usr/bin/env python3
# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""System > S.A.R.A.H. in Chromium: the real app; the firewalls answer like central_ai.py of os-scdeck (both real halves together: test/t_centralai.py), the AI is
tests/fake_ollama.py. Starts everything itself: python tests/e2e_sarah.py [folder for pictures]"""
import json, os, socket, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from cheroot import wsgi
from playwright.sync_api import sync_playwright
from tests.fake_ollama import FakeOllama
from tests.fake_opn import FakeOpn
from app.fleet import sha
from app.main import create_app

SHOTS = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp()
os.makedirs(SHOTS, exist_ok=True)
PW, GO, BAD, ERRS = 'ein-langes-passwort', 'mein-freigabe-wort', [], []


def ok(c, m):
    print(('  OK     ' if c else '  FEHLER ') + m, flush=True)
    if not c:
        BAD.append(m)


with socket.socket() as s_:
    s_.bind(('127.0.0.1', 0))
    WEB = s_.getsockname()[1]
OLL, TWO, opn = FakeOllama('qwen3.5:9b'), FakeOllama('gpt-oss:20b'), FakeOpn()
app = create_app({'UI_PASSWORD': PW, 'OPNSENSE_URL': opn.url, 'OPNSENSE_KEY': opn.key, 'OPNSENSE_SECRET': opn.secret, 'DATA_DIR': tempfile.mkdtemp(), 'HUB_PORT': '6598'}, start_poller=False)
FL, RO, AI, SA = (app.extensions['sarah'][k] for k in ('fleet', 'rollout', 'ai', 'sarahs'))
srv = wsgi.Server(('127.0.0.1', WEB), app, numthreads=6)
threading.Thread(target=srv.safe_start, daemon=True).start()
BASE = 'http://127.0.0.1:%d' % WEB


def fw(name, area='own'):
    i = FL.add(name, area, 'near', 'none', '192.168.1.10', 6598)
    FL.d[i].update(state='check', key=sha(sha('k' + i)), number='123456', t=0, report={'right': 'view'})
    FL.confirm(i, True)
    return i


def say(i, by='manager', state='ok', **kw):
    d = {'by': by} if by != 'manager' else dict({'by': by, 'state': state, 'n': (json.loads(SA.d['doc']['p'])['n'] if SA.d['doc'] else 0), 'last': int(time.time()) - 900, 'next': int(time.time()) + 3000, 'level': 'calm', 'api': True, 'protect': '', 'err': ''}, **kw)
    return FL.call('/report', {'id': i, 'key': 'k' + i, 'report': {'host': 'fw', 'plugin': '2.3.0', 'right': 'view', 'ways': {}, 'sent': int(time.time())}, 'sarah': d})[1].get('sarah')


with sync_playwright() as pw:
    b = pw.chromium.launch()

    def page(w=1440, h=1000, phone=False):
        p = b.new_context(viewport={'width': w, 'height': h}, is_mobile=phone, has_touch=phone).new_page()
        p.set_default_timeout(8000)
        p.on('pageerror', lambda e: ERRS.append(str(e)[:300]))
        p.on('console', lambda m: ERRS.append(m.text[:200]) if m.type == 'error' and '401' not in m.text and '400' not in m.text else None)
        p.goto(BASE + '/zentrale')
        p.fill('#pw', PW)
        p.press('#pw', 'Enter')
        p.wait_for_selector('#nav .t')
        return p

    def go(p, to='sarah'):
        p.evaluate("p => { location.hash = '#core'; setTimeout(() => { location.hash = '#' + p }, 50) }", to)
        p.wait_for_timeout(600)

    def act(p, a, v=None, at='#main'):
        p.locator(at + ' [data-a="%s"]' % a + ('[data-v="%s"]' % v if v is not None else '')).first.click()

    def has(p, t):
        p.wait_for_function('t => document.querySelector("#main").textContent.includes(t)', arg=t)
    T = lambda: p.text_content('#main')      # noqa: E731
    p = page()
    go(p)
    print('== 1 Noch nichts eingerichtet')
    ok('Noch nicht fertig' in T() and 'Wähle zuerst unter System › KI ein Modell' in T() and 'Freigabe-Passwort' in T() and 'Noch keine Firewall ist verbunden.' in T(), 'sagt, was fehlt und wo')
    RO.password(GO)
    A, B, C, D = fw('Zuhause'), fw('Büro <b>Süd</b>'), fw('Ferienhaus'), fw('Eltern', 'family')
    AI.set({'url': OLL.url, 'model': 'qwen3.5:9b', 'think': 'auto'})
    say(A, state='noset'), say(B, 'own'), say(D, state='no')
    go(p)
    ok('Büro <b>Süd</b>' in T() and p.locator('[data-sf="%s"] .tag' % B).inner_text() == 'Eigene Einrichtung' and p.locator('[data-sf="%s"] [data-a=saguard]' % B).count() == 0, 'eine mit eigener Einrichtung ist nur zu sehen')
    tg = [p.locator('[data-sf="%s"] .tag' % x).inner_text() for x in (C, D)]
    ok(tg == ['Meldet sich nicht', 'Nicht bedient'], 'Freunde & Familie ab Werk nicht bedient %s' % tg)

    print('== 2 Einrichten')
    act(p, 'saedit')
    p.screenshot(path=SHOTS + '/einstellungen.png', full_page=True)
    act(p, 'sahow', 'times')
    p.fill('#sa-times', '25:00')
    act(p, 'sa_mode', 'auto')
    act(p, 'sa_a_iso', 'on')
    ok(p.input_value('#sa-times') == '25:00', 'Eingaben bleiben beim Umschalten')
    act(p, 'sasave')
    ok(p.evaluate('document.activeElement.id') == 'sa-pw' and SA.d['doc'] is None, 'ohne Freigabe-Passwort geht nichts hinaus')
    p.fill('#sa-pw', 'falsch-falsch')
    p.fill('#sa-times', '15:00, 03:00')
    act(p, 'sasave')
    p.wait_for_selector('#main .err')
    ok(SA.d['doc'] is None and p.input_value('#sa-times') == '15:00, 03:00', 'falsches Passwort: nichts geht hinaus, die Eingaben bleiben (%s)' % p.inner_text('#main .err'))
    p.fill('#sa-pw', GO)
    act(p, 'sasave')
    has(p, 'Täglich um 03:00, 15:00 Uhr')
    ok(SA.d['set']['mode'] == 'auto' and SA.d['set']['a_iso'] == 'on' and json.loads(say(A)['doc']['p'])['set'] == SA.d['set'], 'danach bekommt die Firewall genau das')
    act(p, 'saedit')
    act(p, 'sahow', 'interval')
    act(p, 'sapick', '360')
    ok(p.input_value('#sa-num') == '6' and p.locator('[data-a=saunit][data-v="60"]').get_attribute('aria-pressed') == 'true', 'ein häufiger Abstand mit einem Klick')
    p.fill('#sa-num', '30')
    p.fill('#sa-pw', GO)
    act(p, 'sasave')
    has(p, 'zwischen 5 Minuten und 24 Stunden')
    p.fill('#sa-num', '4')
    p.fill('#sa-pw', GO)
    act(p, 'sasave')
    has(p, 'Alle 4 Stunden')
    ok(SA.d['set']['interval'] == '240' and SA.d['set']['times'] == '', 'eigener Abstand, höchstens 24 Stunden')

    print('== 3 Je Firewall')
    act(p, 'saguard', A)
    p.fill('#sa-prot', '192.168.1.9, drucker')
    p.fill('#sa-gpw', GO)
    act(p, 'sagset', A)
    has(p, 'drucker ist keine IP-Adresse.')
    p.fill('#sa-prot', '192.168.1.9, 192.168.1.10')
    p.fill('#sa-gpw', GO)
    act(p, 'sagset', A)
    p.wait_for_selector('#sa-prot', state='detached')
    ok('192.168.1.9, 192.168.1.10' in p.text_content('[data-sf="%s"]' % A) and json.loads(say(A)['own']['p'])['protect'] == '192.168.1.9,192.168.1.10' and 'own' not in (say(D) or {}), 'geschützte Geräte gehen nur zu dieser')
    act(p, 'saserve', D)
    p.wait_for_function('i => document.querySelector(`[data-sf="${i}"] [data-a=saserve]`).textContent.includes("Nicht mehr")', arg=D)
    ok(SA.may(D) and say(D)['why'] == '', 'die Familie wird auf Wunsch bedient')
    say(A, state='key'), say(D, err='Die KI war nicht erreichbar <i>'), say(B, 'off')
    go(p)
    ok('Muss dort neu zustimmen' in T() and 'nicht erreichbar <i>' in T() and p.locator('[data-sf="%s"] .tag' % B).inner_text() == 'Aus', 'der Zustand jeder Firewall steht da')
    say(A), say(D)
    OLL.hold = threading.Event()
    q = {'q': {'id': '0' * 16, 'system': 's', 'user': 'GEHEIM', 'limit': 60}}
    SA.hold = 0
    SA.start()
    SA.ask(A, q)
    time.sleep(.5)
    SA.ask(D, q)
    go(p)
    ok(p.locator('[data-sf="%s"] .tag' % A).inner_text() == 'Wird beantwortet' and 'Platz 1' in p.locator('[data-sf="%s"] .tag' % D).inner_text() and 'GEHEIM' not in T(), 'wer gerade dran ist und wer wartet')
    p.screenshot(path=SHOTS + '/firewalls.png', full_page=True)
    OLL.hold.set()

    print('== 4 Fälle')
    CA, AN = app.extensions['sarah']['cases'], app.extensions['sarah']['analyzer']
    from tests.test_cases import GOOD, lists
    OLL.reply = lambda b: json.dumps({k: GOOD[k] if k != 'cause' else '<img src=x onerror=alert(1)>' for k in b['format']['properties']})
    say(A)
    FL.d[A]['report']['allow'] = {'deck_logs': 'full'}
    go(p)
    ok('Fälle' in T() and p.locator('#main [data-a=faknow]').count() == 0 and CA.e is None, 'ab Werk aus, nichts angelegt')
    act(p, 'faon')
    p.wait_for_selector('#main [data-a=faoff]')
    t = time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(time.time() - 1300))
    AN.flush([(A, b'E ' + json.dumps({'timestamp': t, 'event_type': 'alert', 'src_ip': '192.168.1.%d' % n, 'dest_ip': '45.83.64.9', 'dest_port': 443, 'proto': 'TCP', 'alert': {'signature': 'ET <b>EXPLOIT</b> CVE-2021-44228', 'signature_id': n, 'severity': 1, 'action': 'allowed'}}).encode()) for n in (50, 51)])
    lists(type('L', (), {'c': CA}))
    CA.work()
    CA.judge(), CA.judge()
    go(p)
    has(p, 'ET <b>EXPLOIT</b>')
    act(p, 'faopen')
    has(p, 'Mögliche Ursache')
    ok('<img src=x' in T() and p.locator('#main img').count() == 0 and '192.168.1.50 spricht mit' in T() and 'Eingeschätzt von qwen3.5:9b' in T(), 'der Fall ist zu lesen, fremder Text bleibt Text')
    act(p, 'fano')
    p.wait_for_selector('#main [data-a=faundo]')
    act(p, 'faknow')
    ok('Nicht geladen' in T() and not CA.public()['online'], 'öffentliche Listen sind ab Werk aus')
    act(p, 'faonline', 'on')
    p.wait_for_selector('#main [data-a=faload]')
    while CA.learn():
        pass
    p.fill('#fa-q', 'log4j')
    act(p, 'fafind')
    has(p, 'CVE-2021-44228 · CISA KEV')
    p.fill('#fa-about', 'drucker')
    p.fill('#fa-text', 'Sucht nachts das Netz ab.')
    act(p, 'fanote')
    has(p, 'Trage die IP-Adresse')
    ok(p.input_value('#fa-text') == 'Sucht nachts das Netz ab.', 'ein Fehler löscht die Eingabe nicht')
    p.fill('#fa-about', '192.168.1.50')
    act(p, 'fanote')
    p.wait_for_selector('#main [data-a=faunnote]')
    ok(CA.public()['notes'][0]['title'] == '192.168.1.50', 'eine eigene Notiz')
    p.screenshot(path=SHOTS + '/faelle.png', full_page=True)
    f = page(390, 800, True)
    go(f)
    f.locator('#main [data-a=faopen]').first.click()
    f.locator('#main [data-a=faknow]').click()
    f.wait_for_timeout(300)
    ok(f.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'auch auf dem Handy ragt nichts heraus')
    f.screenshot(path=SHOTS + '/faelle-handy.png', full_page=True)
    f.close()
    OLL.reply = lambda _b: '{"ok":true}'

    print('== 5 Ersatz und Handy')
    go(p, 'ai')
    act(p, 'kiedit', 'spare')
    p.fill('#w-url', TWO.url)
    p.screenshot(path=SHOTS + '/ersatz.png', full_page=True)
    act(p, 'kilist')
    p.wait_for_selector('#main [data-a=kimodel]')
    act(p, 'kimodel', 'gpt-oss:20b')
    act(p, 'kiset')
    has(p, 'Ersatz entfernen')
    ok(AI.public()['spare']['model'] == 'gpt-oss:20b' and AI.public()['model'] == 'qwen3.5:9b', 'ein zweites Modell als Ersatz')
    act(p, 'kinospare')
    p.wait_for_function('() => !document.querySelector("#main").textContent.includes("Ersatz entfernen")')
    ok(AI.public()['spare'] is None, 'und wieder weg')
    act(p, 'kiedit', 'quick')
    p.fill('#w-url', TWO.url)
    act(p, 'kilist')
    p.wait_for_selector('#main [data-a=kimodel]')
    act(p, 'kimodel', 'gpt-oss:20b')
    act(p, 'kiboth')
    act(p, 'kiset')
    has(p, 'Kleines Modell entfernen')
    q = AI.public()['quick']
    ok(q['model'] == 'gpt-oss:20b' and q['both'] is True and AI.public()['spare'] is None and AI.public()['model'] == 'qwen3.5:9b', 'ein kleines Modell für die erste Sichtung')
    h = page(390, 800, True)
    go(h, 'ai')
    act(h, 'kiedit', 'quick')
    act(h, 'kilist')
    h.wait_for_selector('#main [data-a=kiboth]')
    ok(h.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'auch die Auswahl passt auf das Handy')
    h.close()
    act(p, 'kinoquick')
    p.wait_for_function('() => !document.querySelector("#main").textContent.includes("Kleines Modell entfernen")')
    ok(AI.public()['quick'] is None, 'und wieder ein Modell für beides')
    h = page(390, 800, True)
    go(h)
    h.locator('#main [data-a=saedit]').click()
    h.wait_for_timeout(300)
    ok(h.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'auf dem Handy ragt nichts heraus')
    h.screenshot(path=SHOTS + '/sarah-handy.png', full_page=True)
    b.close()
ok(not ERRS, 'keine Fehler auf den Seiten %s' % ERRS[:3])
print('\nERGEBNIS:', 'ALLE PRÜFUNGEN BESTANDEN' if not BAD else '%d FEHLER: %s' % (len(BAD), BAD))
os._exit(1 if BAD else 0)
