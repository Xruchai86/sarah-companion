#!/usr/bin/env python3
# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Common lists end to end in Chromium: the real app; the firewalls answer like central_lists.py of os-scdeck (both real halves together:
test/t_centrallists.py). Password, lists, comparison, first one then the rest, stop, undo, exceptions, hostile answers, three looks on a PC and a
phone. Starts everything itself: python tests/e2e_listen.py [folder for pictures]"""
import hashlib, json, os, socket, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from cheroot import wsgi
from playwright.sync_api import sync_playwright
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


def until(p, js, sec=9):
    end = time.time() + sec
    while not p.evaluate(js):
        if time.time() > end:
            raise AssertionError('nicht eingetreten: ' + js)
        p.wait_for_timeout(60)


with socket.socket() as s_:
    s_.bind(('127.0.0.1', 0))
    WEB = s_.getsockname()[1]
opn = FakeOpn()
app = create_app({'UI_PASSWORD': PW, 'OPNSENSE_URL': opn.url, 'OPNSENSE_KEY': opn.key, 'OPNSENSE_SECRET': opn.secret, 'DATA_DIR': tempfile.mkdtemp(), 'HUB_PORT': '6599'}, start_poller=False)
FL, RO = app.extensions['sarah']['fleet'], app.extensions['sarah']['rollout']
srv = wsgi.Server(('127.0.0.1', WEB), app, numthreads=6)
threading.Thread(target=srv.safe_start, daemon=True).start()
BASE = 'http://127.0.0.1:%d' % WEB


class Fw:
    """one firewall: its lists, and what it answers"""

    def __init__(self, name, area='own', right='full', **lists):
        self.id, self.right, self.pub, self.done, self.trial, self.proposal, self.undo, self.checked, self.hold, self.fail, self.no = FL.add(name, area, 'near', 'none', '192.168.1.10', 6599), right, None, None, None, None, None, None, False, '', []
        self.key = 'k' * 20 + self.id
        FL.d[self.id].update(state='check', key=sha(sha(self.key)), number='123456', t=0, report={'right': 'view'})
        FL.confirm(self.id, True)
        self.l = {'addr': [], 'web_block': [], 'web_allow': [], 'feed_free': [], 'feeds': ['feodo']}
        self.l.update(lists)
        self.mine, self.kept, self.stop = {}, None, False

    def base(self):
        return hashlib.sha256(json.dumps(self.l).encode()).hexdigest()

    def plan(self, o):
        add = {k: [e for e in o['set'][k] if e not in self.l[k] and e not in o['skip'].get(k, []) and [k, e] not in [x[:2] for x in self.no]] for k in self.l if k != 'feeds'}
        rem = {k: [e for e in self.l[k] if e not in o['set'][k] and (e in self.mine.get(k, []) or e in o['drop'].get(k, []))] for k in self.l if k != 'feeds'}
        f = o['set']['feeds']
        return {'add': {k: v for k, v in add.items() if v}, 'del': {k: v for k, v in rem.items() if v}, 'on': [x for x in f or [] if x not in self.l['feeds']], 'off': [x for x in self.l['feeds'] if f is not None and x not in f], 'no': self.no}

    def tick(self):
        if self.stop:
            return
        d = {'id': self.id, 'key': self.key, 'report': {'host': 'fw', 'opnsense': '26.7.11', 'plugin': '2.2.0', 'uptime': 900000, 'devices': 22, 'incidents': 0, 'bps_in': 96e6, 'bps_out': 11e6, 'cpu': 12, 'mem': 41,
                                                         'services': [{'name': 'Virenprüfung', 'ok': True}], 'right': self.right, 'ways': {}, 'sent': int(time.time())}}
        if self.right != 'view':
            d['lists'] = {'v': 1, 'pub': self.pub, 'base': self.base(), 'lists': dict(self.l, mine=self.mine, part={}), 'trial': self.trial, 'undo': self.undo, 'proposal': self.proposal, 'done': self.done, 'checked': self.checked}
        a = FL.call('/report', d)[1]
        self.agree = a.get('pub')
        j = a.get('job') or {}
        if 'check' in j:
            self.checked = dict(self.plan(j['check']), id=j['check']['id'], base=self.base())
        elif self.trial and not self.hold:
            if self.fail:
                self.l, self.done = self.kept, {'id': self.trial, 's': 'back', 'why': self.fail, 'no': []}
            else:
                self.done, self.undo = {'id': self.trial, 's': 'ok', 'why': '', 'no': self.no}, self.trial
            self.trial = None
        elif j.get('p') and j['id'] not in ((self.done or {}).get('id'), self.trial, self.proposal):
            o = json.loads(j['p'])
            if self.right == 'propose':
                self.proposal = o['id']
            elif o['do'] == 'undo':
                self.l, self.undo, self.done = self.kept, None, {'id': o['id'], 's': 'ok', 'why': '', 'no': []}
            else:
                p, self.kept, self.trial = self.plan(o), json.loads(json.dumps(self.l)), o['id']
                for k, v in p['add'].items():
                    self.l[k] = self.l[k] + v
                    self.mine[k] = self.mine.get(k, []) + v
                for k, v in p['del'].items():
                    self.l[k] = [e for e in self.l[k] if e not in v]
                self.l['feeds'] = [f for f in self.l['feeds'] + p['on'] if f not in p['off']]


FWS, GO_ON = [], [True]


def beat():
    while GO_ON[0]:
        for f in list(FWS):
            f.tick()
        time.sleep(.25)


threading.Thread(target=beat, daemon=True).start()
def nav(p, to):
    if to == 'fw':
        return p.click('#nav [data-v=fws]')
    p.evaluate("p => { location.hash = '#' + p }", to)
    p.wait_for_timeout(200)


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

    def act(p, a, v=None, w=''):
        p.locator(w + ' [data-a="%s"]' % a + ('[data-v="%s"]' % v if v is not None else '')).first.click()
    T = lambda s='#main': p.text_content(s)      # noqa: E731
    p = page()
    print('== 1 Noch nichts da')
    nav(p, 'lists')
    ok('Noch keine Firewall' in T(), 'ohne Firewall sagt die Seite, was zuerst kommt')
    A = Fw('Zuhause', web_block=['eigene.example'])
    B = Fw('Büro Süd', addr=['203.0.113.7'])
    C = Fw('Ferienhaus', right='view')
    FWS += [A, B, C]
    A.right = B.right = 'view'
    time.sleep(.6)
    p.reload()
    nav(p, 'lists')
    p.wait_for_selector('[data-list="addr"]')
    ok('System › SC Manager' in T('#main .note'), 'solange keine Firewall es erlaubt, steht da, wo man es erlaubt')
    nav(p, 'roll')
    ok(p.locator('[data-a="pick"][disabled]').count() == 3 and 'zuerst ein Freigabe-Passwort' in T(), 'keine wählbar, der Grund steht dabei')

    print('== 2 Freigabe-Passwort')
    p.fill('#s-new', GO)
    p.fill('#s-two', 'etwas-anderes')
    act(p, 'pwsave')
    ok('nicht gleich' in T('.card.set .err') and p.input_value('#s-new') == GO, 'verschieden: gesagt, die Eingabe bleibt')
    p.fill('#s-two', GO)
    p.press('#s-two', 'Enter')
    p.wait_for_selector('[data-a="pwchange"]')
    ok(RO.d['key'] and GO not in p.content(), 'festgelegt, steht nicht auf der Seite')
    time.sleep(.6)
    for f in (A, B):
        f.pub, f.right = f.agree, 'full'

    print('== 3 Listen')
    nav(p, 'lists')
    act(p, 'ladd', 'addr')
    ok(p.evaluate('document.activeElement.id') == 'n-addr', 'ohne Eintrag geschieht nichts, der Cursor steht im Feld')
    p.fill('#n-addr', '192.168.1.9')
    act(p, 'ladd', 'addr')
    p.wait_for_selector('[data-list="addr"] .err')
    ok('Heimnetz' in T('[data-list="addr"] .err') and p.input_value('#n-addr') == '192.168.1.9', 'Adresse aus dem Heimnetz: Grund steht am Feld, die Eingabe bleibt')
    p.fill('#n-addr', '203.0.113.7\n198.51.100.0/24')
    p.fill('#n-note', 'Angriffe <b>auf</b> das VPN')
    act(p, 'ladd', 'addr')
    p.wait_for_selector('[data-list="addr"] .le')
    ok(p.locator('[data-list="addr"] .le').count() == 2 and p.locator('.le b').count() == 0 and p.input_value('#n-addr') == '', 'mehrere auf einmal, mit Grund')
    p.fill('#n-web_block', 'https://Werbung.example/')
    act(p, 'ladd', 'web_block')
    p.wait_for_selector('[data-list="web_block"] .le')
    ok('werbung.example' in T('[data-list="web_block"] .le') and 'Neu' in T('[data-list="web_block"] .le'), 'Webadresse vereinheitlicht und als neu markiert')
    act(p, 'fon')
    p.wait_for_selector('[data-a="feed"]')
    act(p, 'feed', 'drop')
    until(p, "document.querySelector('[data-a=feed][data-v=drop]').getAttribute('aria-checked') === 'true'")
    ok(RO.d['areas']['own']['draft']['feeds'] == ['block', 'feodo', 'drop'], 'Bedrohungslisten gemeinsam festgelegt')
    ok(T('#nav [data-v="roll"] b') == '1' and '4 Änderungen' in T('#main .note'), 'oben und im Menü steht, dass etwas wartet')
    RO.edit('own', 'web_block', 'add', '\n'.join('seite%d.example' % i for i in range(40)))
    until(p, "document.querySelector('#q-web_block')", 12)
    ok(p.locator('[data-list="web_block"] .le').count() == 8, 'lange Liste: gekürzt')
    p.type('#q-web_block', 'seite39')
    ok(p.locator('[data-list="web_block"] .le').count() == 1 and p.evaluate('document.activeElement.id') == 'q-web_block', 'Suche in der Liste, der Cursor bleibt stehen')
    p.fill('#q-web_block', '')
    RO.edit('own', 'web_block', 'del', '\n'.join('seite%d.example' % i for i in range(40)))
    ok(p.locator('.ls .wo').count() == 5 and 'über allen Richtlinien' in T('[data-list="addr"] .wo') and 'URL-Profil' in T('[data-list="web_block"] .wo') and 'änderst du unter Regeln und Objekte' in T('#main .note'), 'bei jeder Liste steht, wo sie wirkt, und dass Aliase nicht dazugehören')
    p.screenshot(path=SHOTS + '/listen.png', full_page=True)

    print('== 4 Vergleichen')
    act(p, 'gorole')
    p.wait_for_selector('[data-a="rcheck"]')
    ok(p.locator('[data-a="pick"][aria-checked="true"]').count() == 2 and 'nur angesehen' in T('[data-a="pick"][data-v="%s"]' % C.id), 'zwei sind gewählt, die dritte darf nur angesehen werden')
    B.no = [['addr', '198.51.100.0/24', 'protected']]
    act(p, 'rcheck')
    p.wait_for_selector('[data-a="release"]', timeout=12000)
    t = T('.rt')
    ok('5 dazu' in t and 'geht dort nicht' in t and 'Bisher ist nichts geändert' in T() and A.l['web_block'] == ['eigene.example'], 'jede nennt, was sich bei ihr ändern würde')
    act(p, 'rfw', B.id)
    ok('braucht die Firewall selbst' in T('#drawer').replace('Braucht', 'braucht') and 'werbung.example' in T('#drawer'), 'Einzelheiten je Firewall, mit Grund')
    p.screenshot(path=SHOTS + '/vergleich-einzeln.png')
    p.keyboard.press('Escape')
    ok(p.locator('#drawer').is_hidden() and p.evaluate('document.activeElement.dataset.v') == B.id, 'Escape schließt')

    print('== 5 Erst eine, dann die übrigen')
    p.fill('#r-pw', 'ganz-falsch-geraten')
    act(p, 'release')
    p.wait_for_selector('.card.set .err')
    ok('stimmt nicht' in T('.card.set .err') and not A.trial and not B.trial, 'falsches Passwort: nichts geht hinaus')
    act(p, 'rfirst', A.id)
    p.fill('#r-pw', GO)
    p.wait_for_timeout(3300)
    ok(p.input_value('#r-pw') == GO, 'das Passwort bleibt beim Nachladen stehen')
    p.screenshot(path=SHOTS + '/freigabe.png', full_page=True)
    A.hold = True
    p.press('#r-pw', 'Enter')
    until(p, "document.querySelector('.rt').textContent.includes('Auf Probe')")
    ok('Kommt danach' in T('.rt') and B.l['web_block'] == [] and p.locator('[data-a="rest"]').count() == 0, 'die erste ist auf Probe, die zweite wartet')
    p.screenshot(path=SHOTS + '/probe.png')
    A.hold = False
    p.wait_for_selector('[data-a="rest"]', timeout=12000)
    ok('Zuhause hat die Änderung übernommen' in T() and B.l['web_block'] == [], 'übernommen, jetzt fragt die Seite nach den übrigen')
    p.screenshot(path=SHOTS + '/erste.png')
    act(p, 'rest')
    until(p, "document.querySelector('#main').textContent.includes('Zuletzt verteilt')", 12)
    ok('werbung.example' in B.l['web_block'] and 'Alles verteilt' in T() and p.locator('#nav [data-v="roll"] b').count() == 0, 'fertig, der Hinweis im Menü ist weg')
    ok(A.l['web_block'] == ['eigene.example', 'werbung.example'], 'eigene Einträge der Firewall bleiben')

    print('== 6 Abweichungen bei einer Firewall')
    A.l['web_block'] = ['eigene.example']
    nav(p, 'fw')
    until(p, "document.querySelector('.fwt').textContent.includes('1 Eintrag fehlt')", 12)
    act(p, 'open', A.id)
    t = T('#drawer')
    ok('Änderungen übernehmen' in t and 'fehlt hier' in t and 'gibt es nur hier' in t, 'Recht, Fehlendes und Eigenes stehen bei der Firewall')
    p.screenshot(path=SHOTS + '/firewall.png')
    act(p, 'local', 'skip %s web_block werbung.example' % A.id)
    until(p, "document.querySelector('#drawer').textContent.includes('Hier nicht nötig') && !document.querySelector('#drawer').textContent.includes('fehlt hier')")
    ok(True, 'als Ausnahme gemerkt')
    act(p, 'local', 'take %s web_block eigene.example' % A.id)
    until(p, "document.querySelector('#toast').textContent.includes('Listen')")
    ok('eigene.example' in RO.d['areas']['own']['draft']['web_block'], '„Für alle“ legt den Eintrag in die gemeinsame Liste')
    act(p, 'close')

    print('== 7 Eine behält es nicht')
    nav(p, 'roll')
    act(p, 'rcheck')
    p.wait_for_selector('[data-a="release"]', timeout=12000)
    ok('Auf Büro Süd übernehmen' in T('[data-a="release"]') and p.locator('[data-a="rfirst"]').count() == 0, 'nur dort gibt es etwas zu tun, also zuerst dort')
    B.fail = 'services'
    p.fill('#r-pw', GO)
    act(p, 'release')
    until(p, "document.querySelector('#main').textContent.includes('Angehalten')", 12)
    ok('lief ein Dienst nicht mehr' in T() and 'main' not in p.get_attribute('[data-a="rest"]', 'class') and 'eigene.example' not in B.l['web_block'], 'angehalten, Grund genannt, Weitermachen ist nicht der Hauptknopf')
    p.screenshot(path=SHOTS + '/angehalten.png')
    act(p, 'rcancel')
    p.wait_for_selector('[data-a="rcheck"]')
    B.fail = ''

    print('== 8 Zurücknehmen, früherer Stand, vorschlagen')
    act(p, 'rcheck')
    p.wait_for_selector('[data-a="release"]', timeout=12000)
    p.fill('#r-pw', GO)
    act(p, 'release')
    p.wait_for_selector('[data-a="rest"]', timeout=12000)
    act(p, 'rest')
    p.wait_for_selector('[data-a="askundo"]', timeout=12000)
    act(p, 'askundo')
    p.fill('#u-pw', GO)
    act(p, 'undo')
    until(p, "document.querySelector('#main').textContent.includes('Zuletzt zurückgenommen')", 12)
    ok('eigene.example' not in B.l['web_block'] and 'eigene.example' not in RO.d['areas']['own']['goal']['web_block'], 'zurückgenommen, der gemeinsame Stand ist wieder der vorige')
    n = p.locator('[data-a="hist"]').count()
    act(p, 'hist')
    p.wait_for_selector('[data-list="addr"]')
    ok(n >= 1 and T('#title') == 'Listen', 'ein früherer Stand kommt in die Listen, nicht gleich auf die Firewalls')
    B.right = 'propose'
    RO.edit('own', 'addr', 'add', '203.0.113.50')
    nav(p, 'roll')
    until(p, "document.querySelector('[data-a=pick][data-v=\"%s\"]').textContent.includes('Vorschläge')" % B.id, 12)
    act(p, 'pick', A.id)
    act(p, 'rcheck')
    p.wait_for_selector('[data-a="release"]', timeout=12000)
    p.fill('#r-pw', GO)
    act(p, 'release')
    until(p, "document.querySelector('.rt').textContent.includes('Wartet dort')", 12)
    ok('muss jemand zustimmen' in T(), 'Vorschlag: die Seite sagt, dass dort jemand zustimmen muss')
    act(p, 'rcancel')
    p.wait_for_selector('[data-a="rcheck"]')
    act(p, 'pwlost')
    ok('neuen Passwort zustimmen' in T('.card.set'), 'Passwort vergessen: die Folge steht da')
    act(p, 'pwno')
    act(p, 'pwchange')
    p.fill('#s-old', 'falsch-falsch-1')
    p.fill('#s-new', 'noch-ein-besseres')
    p.fill('#s-two', 'noch-ein-besseres')
    act(p, 'pwsave')
    p.wait_for_selector('.card.set .err')
    ok('stimmt nicht' in T('.card.set .err'), 'ändern nur mit dem bisherigen')

    print('== 9 Böse Antworten, Bereiche')
    X = Fw('<img src=x onerror=alert(1)>', 'client', addr=['<svg onload=alert(1)>', '203.0.113.1'])
    FWS.append(X)
    time.sleep(.6)
    X.pub = X.agree
    X.no = [['addr', '<img src=x onerror=alert(2)>', 'boese'], ['<b>', 'x', 'y']]
    time.sleep(.6)
    nav(p, 'lists')
    p.wait_for_selector('[data-a="larea"][data-v="client"]', timeout=12000)
    act(p, 'larea', 'client')
    until(p, "!document.querySelector('.le')")
    ok(True, 'die Listen der Kunden sind eigene')
    p.fill('#n-addr', '203.0.113.99')
    act(p, 'ladd', 'addr')
    p.wait_for_selector('[data-list="addr"] .le')
    ok('203.0.113.99' not in RO.d['areas']['own']['draft']['addr'], 'und bleiben dort')
    nav(p, 'roll')
    act(p, 'rcheck')
    p.wait_for_selector('[data-a="release"]', timeout=12000)
    act(p, 'rfw', X.id)
    ok(p.locator('#drawer img, #drawer svg, #main img').count() == 0 and '<img' in T('#drawer'), 'fremder Text bleibt Text')
    act(p, 'close')
    nav(p, 'fw')
    act(p, 'open', X.id)
    ok(p.locator('#drawer img, #drawer svg').count() == 0 and '<svg' in T('#drawer'), 'auch bei der Firewall')
    act(p, 'close')
    p.context.close()

    print('== 10 Looks, PC und Handy')
    FL.d[X.id]['name'], X.no, X.l['addr'] = 'Steuerkanzlei am Markt', [], []
    A.l['web_block'] = ['eigene.example', 'eine-sehr-lange-adresse-ohne-trennstelle-die-umbrechen-muss.unterseite.example.org']
    OVER = "() => { const W = innerWidth, o = [...document.querySelectorAll('#main *, #drawer *, #nav *, #htop *')].filter(e => { const r = e.getBoundingClientRect(); return r.width && (r.right > W + 1 || r.left < -1); }).map(e => e.className || e.tagName); if (document.documentElement.scrollWidth > W + 1) o.push('scroll'); return o.concat([...document.querySelectorAll('.btn, .tag, .seg button, #looks button, #nav .t, .le, .opt')].filter(e => e.offsetWidth && e.scrollWidth > e.clientWidth + 1).map(e => 'cut:' + e.textContent.slice(0, 40))).slice(0, 4); }"
    RO.d['areas']['own']['draft']['notes'] = {e: 'Angriffe auf das VPN' for e in RO.d['areas']['own']['draft']['addr'][:2]}
    B.right = 'full'
    for w, h, ph in ((1440, 1000, False), (1000, 800, False), (390, 844, True), (340, 700, True)):
        q = page(w, h, ph)
        q.wait_for_selector('.fwt')
        for look in ('passage', 'wasserlinie', 'signal'):
            q.evaluate("l => document.querySelector('#looks [data-l=' + l + ']').click()", look)
            for what in ('listen', 'wahl', 'vergleich', 'firewall'):
                if what == 'listen':
                    nav(q, 'lists')
                    act(q, 'larea', 'own')
                if what == 'wahl':
                    nav(q, 'roll')
                    q.wait_for_selector('[data-a="rcheck"]')
                if what == 'vergleich':
                    act(q, 'rcheck')
                    q.wait_for_selector('[data-a="release"]', timeout=12000)
                if what == 'firewall':
                    act(q, 'rcancel')
                    q.wait_for_selector('[data-a="rcheck"]')
                    nav(q, 'fw')
                    act(q, 'open', A.id)
                q.wait_for_timeout(150)
                over = q.evaluate(OVER)
                ok(not over, '%s, %s, %d px: nichts ragt heraus %s' % (look, what, w, over))
                q.screenshot(path='%s/%s-%s-%d.png' % (SHOTS, look, what, w), full_page=what != 'firewall')
            act(q, 'close')
        q.context.close()
    ok(not ERRS, 'keine Skriptfehler, nichts von der CSP gesperrt %s' % ERRS[:3])
    GO_ON[0] = False
    b.close()
print('ERGEBNIS: ' + ('ALLE PRÜFUNGEN BESTANDEN' if not BAD else '%d FEHLER' % len(BAD)))
os._exit(1 if BAD else 0)
