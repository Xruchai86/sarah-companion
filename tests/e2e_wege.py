#!/usr/bin/env python3
# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Ways between two sites and the AI of the owner's choice in Chromium: the real app; the firewalls answer like central_ways.py of os-scdeck (both real
halves together: test/t_centralways.py), the AI is tests/fake_ollama.py. Starts everything itself: python tests/e2e_wege.py [folder for pictures]"""
import base64, hashlib, ipaddress, json, os, socket, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from cheroot import wsgi
from playwright.sync_api import sync_playwright
from tests.fake_ollama import FakeOllama
from tests.fake_opn import FakeOpn
from app import ways as WAYS
from app.fleet import sha
from app.main import create_app
WAYS.PRIVATE = (*WAYS.PRIVATE, ipaddress.ip_network('127.0.0.0/8'))      # here the way ends on this very machine; the rule itself: test_ways.py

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
with socket.socket() as s_:
    s_.bind(('127.0.0.1', 0))
    WEB = s_.getsockname()[1]
GOOD = {'level': 'calm', 'summary': 'Es ist alles ruhig und die Leitung ist in Ordnung.', 'findings': [], 'suggestions': []}
FAR = FakeOllama('qwen3.5:9b', 'qwen3.5:4b', '<img src=x onerror=window.BOESE=1>', port=6520)      # where the way ends for this app
OLD = FakeOllama('gpt-oss:20b', reply=lambda b: json.dumps(GOOD))
opn = FakeOpn()
app = create_app({'UI_PASSWORD': PW, 'OPNSENSE_URL': opn.url, 'OPNSENSE_KEY': opn.key, 'OPNSENSE_SECRET': opn.secret, 'DATA_DIR': tempfile.mkdtemp(), 'HUB_PORT': '6599'}, start_poller=False)
FL, RO, AI = (app.extensions['sarah'][k] for k in ('fleet', 'rollout', 'ai'))
srv = wsgi.Server(('127.0.0.1', WEB), app, numthreads=6)
threading.Thread(target=srv.safe_start, daemon=True).start()
BASE = 'http://127.0.0.1:%d' % WEB


class Fw:
    def __init__(self, name, via='', right='full', host='192.168.1.1', n=None):
        self.right, self.at, self.hops, self.trial, self.done, self.hold, self.err, self.breaks = right, host, [], None, None, False, '', False
        self.up = {'wireguard': {'k': base64.b64encode(b'k' * 32).decode(), 'e': 'zuhause.example.org', 'q': 51821, 'n': n}} if n else {}
        self.id = FL.add(name, 'own', 'far' if via else 'near', 'wireguard' if via else 'none', '' if via else '192.168.1.10', 6599, via=via)
        self.key = 'k' * 20 + self.id
        FL.d[self.id].update(state='check', key=sha(sha(self.key)), number='123456', t=0, report={'right': 'view'}, **({'tun': {'i': 2, 'k': base64.b64encode(b'g' * 32).decode()}} if via else {}))
        FL.confirm(self.id, True)

    def tick(self):
        rep = {'host': 'fw', 'opnsense': '26.7.11', 'plugin': '2.2.0', 'uptime': 900000, 'devices': 22, 'incidents': 0, 'cpu': 12, 'mem': 41, 'services': [], 'right': self.right, 'allow': {} if self.right == 'view' else dict.fromkeys(('lists', 'main', 'ways', 'edit'), self.right), 'ways': self.up, 'can': ['lists', 'main', 'ways'], 'sent': int(time.time())}
        d = {'id': self.id, 'key': self.key, 'report': rep}
        if self.right != 'view':
            L = {'addr': [], 'web_block': [], 'web_allow': [], 'feed_free': [], 'feeds': [], 'mine': {}, 'part': {}}
            d['lists'] = {'v': 1, 'pub': RO.d['key'] and RO.d['key']['pub'], 'base': H(L), 'lists': L, 'trial': self.trial and self.trial['id'], 'undo': None, 'proposal': None, 'done': self.done,
                          'ways': {'sha': WAYS.sha(self.hops), 'hops': [dict(id=h['id'], **({'err': self.err} if self.err else {'at': '%s:%d' % (self.at, h['l'])})) for h in self.hops]}}
        a = FL.call('/report', d)[1]
        if self.trial and not self.hold:
            self.done = {'id': self.trial['id'], 's': 'back' if self.breaks else 'ok', 'why': 'nonet' if self.breaks else '', 'no': []}
            if self.breaks:
                self.hops = self.was
            self.trial = None
        j = a.get('job') or {}
        if j.get('p') and j['id'] != (self.done or {}).get('id') and not self.trial:
            o = json.loads(j['p'])
            assert o['do'] == 'ways' and o['base'] == WAYS.sha(self.hops), o
            self.was, self.hops, self.trial = self.hops, o['hops'], o


FWS, GO_ON = [], [True]


def beat():
    while GO_ON[0]:
        for f in list(FWS):
            f.tick()
        time.sleep(.25)


threading.Thread(target=beat, daemon=True).start()


def nav(p, to):
    p.evaluate("p => { location.hash = '#' + p }", to)
    p.wait_for_timeout(250)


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

    def act(p, a, v=None):
        p.locator('#main [data-a="%s"]' % a + ('[data-v="%s"]' % v if v is not None else '')).first.click()

    def shot(p, n):
        p.screenshot(path=SHOTS + '/%s.png' % n, full_page=True)
    T = lambda: p.text_content('#main')      # noqa: E731
    has = lambda t: 'document.querySelector("#main").textContent.includes(%s)' % json.dumps(t)      # noqa: E731
    p = page()
    print('== 1 Ein Weg')
    nav(p, 'ways')
    ok('Noch kein Weg' in T() and 'über WireGuard' in T() and p.locator('[data-a=wnew]').count() == 0, 'ohne Firewall sagt die Seite, was fehlt')
    HOME = Fw('Zuhause', n='10.77.0', host='127.0.0.1')
    HOME.tick()
    BIG, SMALL = Fw('Büro Süd', via=HOME.id), Fw('Ferien<b>haus', via=HOME.id, right='view')
    FL.d[SMALL.id]['tun']['i'] = 3
    FWS += [HOME, BIG, SMALL]
    RO.password(GO)
    until(p, 'document.querySelectorAll("#main [data-a=wnew]").length === 1')
    act(p, 'wnew')
    ok(p.locator('#main [data-a=wdst]').count() == 2 and p.locator('[data-a=wdst][aria-pressed=true]').inner_text() == 'Büro Süd', 'nur Firewalls, die sich ändern lassen, stehen zur Wahl; die entfernte ist vorgeschlagen')
    act(p, 'wsave')
    until(p, has('Gib dem Weg einen Namen.'))
    p.fill('#w-n', 'KI im Büro')
    p.fill('#w-dip', '8.8.8.8')
    act(p, 'wsave')
    until(p, has('keine Adresse aus einem Heimnetz'))
    ok(p.input_value('#w-n') == 'KI im Büro' and p.input_value('#w-port') == '11434', 'was eingegeben ist, bleibt bei einem Fehler stehen')
    p.fill('#w-dip', '192.168.1.50')
    shot(p, '1-neu')
    p.wait_for_timeout(600)
    ok(p.input_value('#w-dip') == '192.168.1.50', 'die Meldungen der Firewalls stören die Eingabe nicht')
    act(p, 'wsave')
    until(p, has('Noch nicht offen'))
    until(p, has('Auf 2 Firewalls freigeben'))
    ok(not HOME.hops and not BIG.hops, 'gespeichert ist noch nichts offen')
    ok(p.locator('#nav [data-v=ways]').count() == 1, 'die Seite steht im Menü')
    shot(p, '2-freigeben')
    p.fill('#w-pw', 'falsch-falsch')
    act(p, 'wgo')
    until(p, 'document.querySelector("#main .err")')
    HOME.hold = True
    p.fill('#w-pw', GO)
    act(p, 'wgo')
    until(p, has('Wird übertragen'))
    shot(p, '3-probe')
    HOME.hold = False
    until(p, has('127.0.0.1:6520'))
    until(p, 'document.querySelector("#main .wy .lh").textContent.includes("Offen")')
    ok([h['to'] for h in HOME.hops] == ['10.77.0.2'] and [(h['to'], h['port']) for h in BIG.hops] == [('192.168.1.50', 11434)] and 'Freigeben' not in T(), 'jede Firewall hat nur ihren Teil, danach ist nichts mehr offen')
    shot(p, '4-offen')

    print('== 2 Ein Gerät statt des SC Managers, und was schiefgeht')
    act(p, 'wnew')
    p.fill('#w-n', '<img src=x onerror=window.BOESE=1>')
    act(p, 'wsrc', BIG.id)
    act(p, 'wdst', HOME.id)
    act(p, 'wproto', 'udp')
    p.fill('#w-sip', '192.168.1.20')
    p.fill('#w-dip', '192.168.1.20')
    p.fill('#w-port', '554')
    act(p, 'wsave')
    until(p, 'document.querySelectorAll("#main .wy").length === 2')
    ok(not p.evaluate('window.BOESE') and '192.168.1.20 bei Büro Süd' in T() and 'Port 554 (UDP)' in T(), 'gleiche Adresse an zwei Standorten geht, fremde Namen bleiben Text')
    until(p, has('Auf 2 Firewalls freigeben'))
    BIG.breaks = True
    p.fill('#w-pw', GO)
    act(p, 'wgo')
    until(p, has('ist zurückgegangen. Die Firewall kennt dort kein passendes Netz.'))
    ok(len(BIG.hops) == 1, 'was nicht geht, geht zurück, und es steht da warum')
    shot(p, '5-zurueck')
    BIG.breaks = False
    w2 = next(w['id'] for w in RO.ways.d['ways'].values() if w['proto'] == 'udp')
    act(p, 'wdel', w2)
    act(p, 'wdrop', w2)
    until(p, 'document.querySelectorAll("#main .wy").length === 1')
    until(p, has('1 Weg schließen'))
    p.fill('#w-pw', GO)
    act(p, 'wgo')
    until(p, '!document.querySelector("#w-pw") && !document.querySelector("#main .les")')
    ok(len(HOME.hops) == 1 and len(BIG.hops) == 1, 'gelöscht und freigegeben ist er auf den Firewalls zu')
    BIG.err = 'nonet'
    until(p, has('Büro Süd: Die Firewall kennt dort kein passendes Netz.'))
    BIG.err = ''
    until(p, '!document.querySelector("#main .note.bad")')
    held, BIG.hops = BIG.hops, []
    until(p, has('1 Weg öffnen'))
    ok(not BIG.hops, 'dort geschlossen: steht hier, wird aber nicht von selbst wieder geöffnet')
    BIG.hops = held
    until(p, 'document.querySelector("#main .wy .lh").textContent.includes("Offen")')

    print('== 3 KI')
    nav(p, 'ai')
    until(p, has('Anderes Modell wählen'))
    ok('Wie auf der Firewall' in T(), 'ohne Auswahl bleibt alles beim Alten')
    act(p, 'kiedit')
    ok(p.locator('[data-a=kiway][aria-pressed=true]').inner_text().startswith('KI im Büro'), 'der offene Weg ist vorgeschlagen')
    act(p, 'kiway', '')
    p.fill('#w-url', 'http://8.8.8.8:11434')
    act(p, 'kilist')
    until(p, has('in einem deiner Netze'))
    ok(p.input_value('#w-url') == 'http://8.8.8.8:11434', 'die Adresse bleibt stehen')
    act(p, 'kiway', next(iter(RO.ways.d['ways'])))
    act(p, 'kilist')
    until(p, has('qwen3.5:4b'))
    ok('6,6 GB' in T() and not p.evaluate('window.BOESE') and 'img src' not in T(), 'die Modelle dort, seltsame Namen fallen weg')
    act(p, 'kiset')
    until(p, has('Wähle ein Modell.'))
    act(p, 'kimodel', 'qwen3.5:9b')
    shot(p, '6-ki-waehlen')
    FAR.reply = lambda b: 'gern!'
    act(p, 'kiset')
    until(p, has('hält sich nicht an das verlangte Format'))
    FAR.reply = lambda b: json.dumps(GOOD)
    act(p, 'kiset')
    until(p, has('Über den Weg „KI im Büro“'))
    J = {'id': '1', 'system': 's', 'user': 'u', 'limit': 600, 'model': {'url': OLD.url, 'model': 'gpt-oss:20b', 'think': 'low'}}
    ok(AI.ask(J)[2] == 'qwen3.5:9b' and not OLD.asked, 'S.A.R.A.H. fragt jetzt das Modell am anderen Standort')
    BIG.hops = []
    until(p, 'true')
    end = time.time() + 5
    while RO.ways.entry(next(iter(RO.ways.d['ways']))) and time.time() < end:
        time.sleep(.05)
    ok(len(AI.ask(J)) == 2 and OLD.asked, 'ist der Weg zu, antwortet das bisherige')
    nav(p, 'ways')
    nav(p, 'ai')
    until(p, has('Springt gerade ein'))
    ok('nicht auf allen Firewalls offen' in T() and 'gpt-oss:20b' in T(), 'und die Seite sagt es')
    shot(p, '7-ki-ersatz')
    BIG.hops = held
    end = time.time() + 5
    while not RO.ways.entry(next(iter(RO.ways.d['ways']))) and time.time() < end:
        time.sleep(.05)
    AI.ask(J)

    print('== 4 Vergleich')
    act(p, 'kicmpl')
    until(p, has('Das bisherige, auf'))
    act(p, 'kicmp')
    until(p, has('Wähle mindestens ein Modell.'))
    act(p, 'kipick', 'qwen3.5:9b')
    act(p, 'kipick', ' home')
    FAR.hold = threading.Event()
    act(p, 'kicmp')
    until(p, has('0 von 10 Antworten sind da'))
    FAR.hold.set()
    until(p, has('Ergebnis,'), 20)
    ok(T().count('5 von 5') == 6 and T().count('3 von 5') == 2 and '30 Token je Sekunde' in T(), 'beide Modelle mit ihren Ergebnissen')
    shot(p, '8-vergleich')
    act(p, 'kiask')
    act(p, 'kioff')
    until(p, has('Wie auf der Firewall'))
    ok(len(AI.ask(J)) == 2, 'ausgeschaltet fragt S.A.R.A.H. wieder nur das Modell der Firewall')
    AI.d['on'] = True

    print('== 5 Ansichten')
    RO.ways.put(RO.ways.make({'n': 'Kamera im Ferienzimmer mit einem recht langen Namen', 'src': {'fw': BIG.id, 'ip': '192.168.1.20'}, 'dst': {'fw': HOME.id, 'ip': '192.168.1.70', 'port': 554}}))
    for s, w, h, ph in (('pc', 1440, 1000, False), ('handy', 390, 844, True)):
        x = page(w, h, ph)
        for l in ('passage', 'wasserlinie', 'signal'):
            x.evaluate("l => document.querySelector('#looks [data-l=' + l + ']').click()", l)
            for pg, a in (('ways', None), ('ways', 'wnew'), ('ai', None), ('ai', 'kiedit')):
                nav(x, pg)
                x.wait_for_selector('#main .card')
                if a:
                    act(x, a)
                    if a == 'kiedit':
                        act(x, 'kilist')
                        x.wait_for_selector('#main [data-a=kimodel]')
                x.wait_for_timeout(150)
                wide = x.evaluate('[document.documentElement.scrollWidth - innerWidth, ...[...document.querySelectorAll("#main *")].filter(e => e.scrollWidth > e.clientWidth + 1 && e.tagName !== "INPUT" && getComputedStyle(e).display !== "inline").map(e => e.className || e.tagName)]')
                small = x.evaluate('[...document.querySelectorAll("#main *")].filter(e => e.childNodes.length && [...e.childNodes].some(n => n.nodeType === 3 && n.textContent.trim()) && parseFloat(getComputedStyle(e).fontSize) < 13 && parseFloat(getComputedStyle(e).fontSize) > 0).length')
                ok(wide[0] <= 0 and len(wide) == 1 and not small, '%s, %s, %s %s: nichts ragt heraus, Schrift lesbar %s %s' % (s, l, pg, a or '', wide, small))
                shot(x, '9-%s-%s-%s-%s' % (s, l, pg, a or 'da'))
                if a:
                    act(x, {'wnew': 'wshut', 'kiedit': 'kishut'}[a])
    GO_ON[0] = False
    b.close()
ok(not ERRS, 'keine Fehler im Browser ' + str(ERRS[:3] if ERRS else ''))
print('ERGEBNIS: ' + ('ALLES OK' if not BAD else '%d FEHLER' % len(BAD)))
os._exit(1 if BAD else 0)
