# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The menu of the SC Manager and its first page in a real browser: six entries, on a phone five at the bottom and the system behind the wheel, no view of the old
app lost, old addresses and "back" work, the sphere shows the state of all firewalls, three looks on PC and phone.  python tests/e2e_kern.py <folder for pictures>"""
import json, os, random, socket, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cheroot import wsgi
from playwright.sync_api import sync_playwright
from tests.fake_opn import FakeOpn
from app.main import create_app
from app.fleet import sha

OUT, PW, BAD, ERRS, NOW = sys.argv[1] if len(sys.argv) > 1 else '/tmp/kern', 'ein-langes-passwort', [], [], int(time.time())
os.makedirs(OUT, exist_ok=True)
PAGES = ['core', 'fw', 'protect', 'incidents', 'probe', 'better', 'actions', 'threat', 'app', 'traffic', 'system', 'main', 'lists', 'roll', 'ways', 'areas', 'note', 'link', 'ai', 'sarah', 'cert', 'look', 'what']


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
FL, AN = app.extensions['sarah']['fleet'], app.extensions['sarah']['analyzer']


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


def alert(age, src, dst, dport, sig, sev, act):
    d = {'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S.000000+0000', time.gmtime(NOW - age)), 'event_type': 'alert', 'src_ip': src, 'src_port': 50000, 'dest_ip': dst, 'dest_port': dport, 'proto': 'TCP',
         'alert': {'signature': sig, 'severity': sev, 'action': act, 'signature_id': 1000 + sev, 'category': 'x'}}
    return b'E ' + json.dumps(d).encode()


random.seed(4)
SIG = [('ET SCAN Suspicious inbound to mySQL', 2, 'blocked'), ('ET INFO External IP Lookup', 3, 'allowed'), ('ET MALWARE Known C2 Domain', 1, 'blocked')]
AN.flush([alert(random.randint(60, 80000), random.choice(['192.168.1.90', '192.168.1.45', '203.0.113.9']), random.choice(['198.51.100.7', '192.168.1.10']), random.choice([443, 3306]), *random.choice(SIG)) for _ in range(90)])
srv = wsgi.Server(('127.0.0.1', WEB), app, numthreads=8)
threading.Thread(target=srv.safe_start, daemon=True).start()
BASE = 'http://127.0.0.1:%d' % WEB
OVER = """() => { const W = innerWidth, E = [...document.querySelectorAll('#main *, #nav *, #htop *, #here *')].filter(e => { const r = e.getBoundingClientRect(); return r.width && r.height && !e.closest('.logs'); }), n = e => e.tagName + ' ' + e.textContent.slice(0, 30);
  return [...E.filter(e => { const r = e.getBoundingClientRect(); return r.right > W + 1 || r.left < -1; }).slice(0, 3).map(n), ...(document.documentElement.scrollWidth > W ? ['Seite zu breit'] : []),
    ...E.filter(e => !e.closest('.stp') && [...e.childNodes].some(x => x.nodeType === 3 && x.textContent.trim()) && parseFloat(getComputedStyle(e).fontSize) < 13).slice(0, 3).map(e => 'klein: ' + n(e))]; }"""

# every text against the colour it really stands on (transparent layers added up, a gradient or picture counts as the page's own colour)
PALE = """() => { const cv = document.createElement('canvas').getContext('2d', {willReadFrequently: true}), rgb = c => { cv.clearRect(0, 0, 1, 1); cv.fillStyle = c; cv.fillRect(0, 0, 1, 1); const d = cv.getImageData(0, 0, 1, 1).data; return [d[0], d[1], d[2], d[3] / 255]; };
  const mix = (a, b) => [0, 1, 2].map(i => a[i] * a[3] + b[i] * (1 - a[3])), lum = c => { const [r, g, b] = c.map(v => (v /= 255) <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4); return .2126 * r + .7152 * g + .0722 * b; }, base = rgb(getComputedStyle(document.body).getPropertyValue('--bg').trim());
  const back = e => { const L = []; for (; e; e = e.parentElement) { const c = rgb(getComputedStyle(e).backgroundColor); if (c[3]) L.push(c); if (c[3] === 1) break; } return L.reverse().reduce((b, c) => mix(c, b), base.slice(0, 3)); }, bad = new Set();
  document.querySelectorAll('#main *').forEach(e => { const r = e.getBoundingClientRect(), s = getComputedStyle(e); if (!r.width || !r.height || s.visibility === 'hidden' || e.closest('[disabled]') || ![...e.childNodes].some(x => x.nodeType === 3 && x.textContent.trim())) return;
    const bg = back(e), a = lum(mix(rgb(s.color), bg)), b = lum(bg), k = (Math.max(a, b) + .05) / (Math.min(a, b) + .05), big = parseFloat(s.fontSize) >= 24 || (parseFloat(s.fontSize) >= 18.66 && +s.fontWeight >= 700);
    if (k < (big ? 3 : 4.5)) bad.add(e.textContent.trim().slice(0, 24) + ' ' + k.toFixed(1)); });
  return [...bad].slice(0, 6); }"""

with sync_playwright() as pw:
    b = pw.chromium.launch()

    def page(phone, at='/'):
        c = b.new_context(viewport={'width': 412, 'height': 915} if phone else {'width': 1440, 'height': 900}, is_mobile=phone, has_touch=phone, locale='de-DE')
        p = c.new_page()
        p.set_default_timeout(8000)
        p.on('pageerror', lambda e: ERRS.append(str(e)[:200]))
        p.on('console', lambda m: ERRS.append(m.text[:200]) if m.type == 'error' and '401' not in m.text and not (m.location or {}).get('url', '').endswith('/api/logs/sources') else None)      # sources: only once several firewalls send their logs
        p.goto(BASE + at)
        p.fill('#pw', PW)
        p.press('#pw', 'Enter')
        p.wait_for_selector('#nav .t')
        return p

    def until(p, js):
        end = time.time() + 14
        while not p.evaluate(js):
            if time.time() > end:
                raise AssertionError('nicht eingetreten: ' + js)
            p.wait_for_timeout(80)

    def to(p, h):
        p.evaluate("h => { location.hash = '#' + h; }", h)
        p.wait_for_timeout(300)

    title = lambda p: p.text_content('#title')
    again = lambda p: (p.evaluate("document.dispatchEvent(new Event('visibilitychange'))"), p.wait_for_timeout(500))

    print('== 1 PC: Menü und Kern')
    p = page(False)
    ok(title(p) == 'Kern' and p.locator('#nav .t').count() == 6 and p.locator('#nav .t').first.inner_text().strip() == 'Kern', 'sechs Punkte, der Kern steht oben und ist die Startseite')
    ok('Verbinde deine Firewalls' in p.text_content('#fleet') and p.locator('#fleet [data-a=new]').count() == 1, 'ohne Firewall sagt der Kern, wie es weitergeht')
    until(p, "document.querySelector('#hud b').textContent === 'Ruhig'")
    home, south, folk = demo('Zuhause', 'own', 'near', devices=48), demo('Büro <b>Süd</b>', 'client', 'far'), demo('Eltern', 'family', 'far')
    again(p)
    ok(p.locator('.fl .tr').count() == 3 and p.text_content('#sub') == 'Alle 3 Firewalls sind in Ordnung' and p.text_content('#hud b') == 'Ruhig' and p.locator('.fl b').count() == 0, 'alle Firewalls stehen im Kern, Namen als Text')
    report(south, incidents=1)
    again(p)
    ok(p.text_content('#hud b') == '1 braucht dich' and 'Süd' in p.locator('.fl .tr').first.inner_text() and p.text_content('#sub') == '1 von 3 Firewalls braucht dich' and p.locator('#nav .g-fws b').inner_text() == '1', 'eine braucht dich: Kugel, Reihenfolge, Kopf und Menü sagen es')
    ok(p.evaluate("document.querySelector('#hud').className") == 'hud watch', 'und die Farbe wechselt')
    FL.d[south]['t'] -= 4000
    again(p)
    ok('alert' in p.evaluate("document.querySelector('#hud').className"), 'meldet sich eine nicht, wird der Kern rot')
    report(south, incidents=1)
    p.click('.fl .tr >> nth=0')
    ok('Süd' in p.text_content('#drawer h2'), 'ein Tipp auf die Firewall öffnet sie')
    p.keyboard.press('Escape')
    p.click('#nav [data-v=inc]')
    ok(title(p) == 'Vorfälle' and [x.inner_text().strip() for x in p.locator('#nav .s').all()] == ['Vorfälle', 'Untersuchungen', 'Verbesserungen', 'Eingriffe'], 'was zusammengehört, steht darunter im Menü')
    p.click('#nav .s[data-v=probe]')
    ok(title(p) == 'Untersuchungen' and p.locator('#invIp').count() == 1 and p.locator('#main [data-act=seg]').count() == 0, 'keine Reiter mehr über der Seite')
    p.go_back()
    p.wait_for_timeout(300)
    ok(title(p) == 'Vorfälle' and p.locator('#incBody').count() == 1, 'Zurück im Browser geht zur vorigen Seite')
    p.click('#nav [data-v=fws]')
    p.click('.dc [data-v=protect]')
    p.wait_for_selector('#prBody .card')
    ok(title(p) == 'Schutz' and p.get_attribute('#nav .g-fws', 'aria-current') == 'page', 'der Schutz liegt bei der Firewall')
    p.click('#nav [data-v=fws]')
    ok(title(p) == 'Firewalls', 'Firewalls führt von dort zurück zur Liste')

    print('== 2 Alte Adressen und Meldungen')
    for old, new in (('incidents', 'Vorfälle'), ('insight', 'Untersuchungen'), ('actions', 'Eingriffe'), ('more', 'Verbindung'), ('tasks', 'Kern'), ('gibtsnicht', 'Kern'), ('protect', 'Schutz')):
        to(p, old)
        ok(title(p) == new, '#%s öffnet %s' % (old, new))
    r = [p.request.get(BASE + u).status for u in ('/zentrale', '/manifest.webmanifest', '/sw.js')]
    m = p.request.get(BASE + '/manifest.webmanifest').json()
    ok(r == [200, 200, 200] and m['start_url'] == '/' and not any('tasks' in s['url'] for s in m['shortcuts']), 'die installierte App startet im Kern, keine Verknüpfung zeigt ins Leere')
    shell = p.request.get(BASE + '/sw.js').text().split('SHELL = [')[1].split(']')[0]
    ok(all(p.request.get(BASE + u).status == 200 for u in json.loads('[' + shell + ']')), 'alles, was für den Start ohne Netz gebraucht wird, gibt es')
    q = page(False, '/zentrale')
    ok(title(q) == 'Firewalls', 'das alte Lesezeichen /zentrale öffnet die Firewalls')
    q.context.close()

    print('== 3 Logs: schnell gewechselt')
    p.evaluate("location.hash = '#threat'")
    p.wait_for_timeout(20)
    p.evaluate("location.hash = '#system'")
    p.wait_for_timeout(1500)
    ok(title(p) == 'Archiv: System' and 'ET ' not in p.text_content('#monBody'), 'die Antwort des vorigen Logs erscheint nicht unter dem neuen')
    to(p, 'threat')
    until(p, "document.querySelectorAll('.lt tr').length > 20")
    ok('90 Einträge' in p.text_content('#monBody'), 'zurück: die Bedrohungen sind da')

    print('== 4 Handy')
    h = page(True)
    vis = [x.inner_text().split('\n')[0].strip() for x in h.locator('#nav .t').all() if x.is_visible()]
    ok(vis == ['Kern', 'Firewalls', 'Vorfälle', 'Monitor', 'Verwalten'] and h.locator('#gear').is_visible(), 'unten fünf Punkte, System hinter dem Rad: %s' % vis)
    ok(all(x.bounding_box()['height'] >= 48 for x in h.locator('#nav .t').all() if x.is_visible()), 'groß genug zum Treffen')
    s = h.locator('#coreStage canvas').bounding_box()
    # the stage is wider than high (names at the ring): round means drawn without stretching
    k = h.evaluate("() => { const c = document.querySelector('#coreStage canvas'); return (c.width / c.clientWidth) / (c.height / c.clientHeight); }")
    ok(abs(k - 1) < .02 and s['y'] + s['height'] < 840, 'die Kugel ist rund und ohne Schieben ganz zu sehen')
    h.click('#nav [data-v=man]')
    ok(title(h) == 'Regeln' and h.locator('.pgs').count() == 0, 'Verwalten beginnt mit den Regeln')
    h.click('#nav [data-v=man]')
    ok([x.inner_text().strip() for x in h.locator('.pgs button').all()] == ['Regeln', 'Objekte', 'Main-Profil', 'Listen', 'Änderungen', 'Zwischen Standorten', 'Sicherungen', 'Alle Bereiche'], 'zweites Tippen zeigt, was noch dazugehört')
    h.screenshot(path=OUT + '/handy-menue.png')
    h.click('.pgs [data-v=lists]')
    ok(title(h) == 'Listen' and h.locator('.pgs').count() == 0, 'gewählt, das Menü schließt')
    h.click('#hereb')
    h.mouse.click(200, 300)
    ok(h.locator('.pgs').count() == 0, 'ein Tipp daneben schließt es auch')
    h.click('#gear')
    ok(title(h) == 'Benachrichtigungen', 'das Rad öffnet System')
    to(h, 'look')
    h.click('#main [data-l=signal]')
    ok(h.evaluate("document.body.dataset.look") == 'signal' and h.locator('#main [data-l=signal].on').count() == 1, 'das Aussehen wechselt unter System')

    print('== 5 Alle Seiten, drei Looks')
    FL.d[south]['name'] = 'Büro Süd'
    p.mouse.move(900, 890)
    fw.status['act']['proposals'] = [{'id': 'iso:192.168.1.90:1', 'type': 'isolate', 'ip': '192.168.1.90', 'score': 90, 'sources': ['dns', 'radar'], 'seconds': 86400}]
    app.extensions['sarah']['poller'].st_t = 0
    for dev, x in (('handy', h), ('pc', p)):
        for look in ('passage', 'wasserlinie', 'signal'):
            x.evaluate("l => document.querySelector('#looks [data-l=' + l + ']').click()", look)
            bad, pale = [], []
            for g in PAGES:
                to(x, g)
                x.wait_for_timeout(1200 if g == 'core' else 250)
                o = x.evaluate(OVER)
                if o or not x.text_content('#main').strip():
                    bad.append((g, o))
                pale += [(g, o)] if (o := x.evaluate(PALE)) else []
                x.screenshot(path='%s/%s-%s-%s.png' % (OUT, dev, look, g))
            ok(not bad, '%s, %s: %d Seiten, nichts ragt heraus, keine Schrift unter 13 px %s' % (dev, look, len(PAGES), bad or ''))
            ok(not pale, '%s, %s: jeder Text hebt sich mindestens 4,5:1 ab %s' % (dev, look, pale or ''))
    to(h, 'core')
    h.click('#wait [data-act=prop-do]')
    h.screenshot(path=OUT + '/handy-frage.png')
    ok('isolieren' in h.text_content('.sheet') and h.evaluate("getComputedStyle(document.querySelector('.sheet')).fontFamily").startswith('Barlow'), 'die Rückfrage hat das Aussehen des Looks')

    print('== 6 Abgemeldet')
    to(p, 'look')
    p.click('[data-act=logout]')
    p.wait_for_selector('#pw')
    ok(p.locator('#nav .t').count() == 0 and title(p) == 'SC Manager', 'abgemeldet: nur noch die Anmeldung')
    ok(not ERRS, 'keine Fehler im Browser %s' % ERRS[:3])
    b.close()
print('\nERGEBNIS:', 'ALLE PRÜFUNGEN BESTANDEN' if not BAD else '%d FEHLER: %s' % (len(BAD), BAD))
sys.stdout.flush()
os._exit(1 if BAD else 0)
