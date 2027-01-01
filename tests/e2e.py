#!/usr/bin/env python3
# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""End-to-end test in a real browser (Chromium via Playwright) against the real server and the stand-in firewall.
Needs tests/devserver.py running (it prints its two ports on the first line of the log passed as argv[1])."""
import json, os, sys, time, urllib.request
from playwright.sync_api import sync_playwright

LOG = sys.argv[1] if len(sys.argv) > 1 else '/tmp/devserver.log'
PORTS = json.loads(open(LOG).readline())
BASE, CTL = 'http://127.0.0.1:%d' % PORTS['app'], 'http://127.0.0.1:%d' % PORTS['ctl']
PW = 'ein-langes-passwort'
SHOTS = os.environ.get('SHOTS', '/tmp/shots'); os.makedirs(SHOTS, exist_ok=True)
BAD = []
NOW = lambda: int(time.time())


def ok(c, msg):
    print(('  OK     ' if c else '  FEHLER ') + msg)
    if not c: BAD.append(msg)
    return c


def ctl(cmd, **kw):
    r = urllib.request.Request(CTL, data=json.dumps(dict(cmd=cmd, **kw)).encode(), method='POST')
    return json.loads(urllib.request.urlopen(r, timeout=10).read())


def calls(cmd):
    return [c for c in ctl('calls')['calls'] if c[1] == cmd]


def waitfn(pg, expr, timeout=8000):
    """wait until a JS expression is truthy. Playwright's own wait_for_function uses eval(), which the app's Content-Security-Policy forbids (rightly);
    evaluate() goes through the debugging protocol and works."""
    end = time.time() + timeout / 1000.0
    while time.time() < end:
        try:
            if pg.evaluate(expr):
                return True
        except Exception:
            pass
        pg.wait_for_timeout(150)
    raise AssertionError('Zeitüberschreitung beim Warten auf: ' + expr[:120])


def refresh(page, wait=350):
    """coming back to the page asks the firewall again at once"""
    ctl('invalidate')
    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))"); page.wait_for_timeout(wait)


def go(page, to):
    page.evaluate("p => { location.hash = '#' + p }", to); page.wait_for_timeout(250)


class Txt(str):
    """the VISIBLE text: the style sheet sets headings and chips in capitals, so `in` ignores case"""
    def __contains__(self, item):
        return str.__contains__(self.lower(), str(item).lower())


def text(page, sel):
    return Txt(page.inner_text(sel))


FAKE_PUSH = """
(() => {
  const b64 = (n) => btoa(String.fromCharCode(...Array.from({length: n}, (_, i) => (i * 7 + 3) % 256))).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
  let sub = null;
  const mk = () => ({ endpoint: 'https://fcm.googleapis.com/fcm/send/e2e-device', toJSON() { return { endpoint: this.endpoint, keys: { p256dh: b64(65), auth: b64(16) } }; }, unsubscribe() { sub = null; return Promise.resolve(true); } });
  Notification.requestPermission = () => Promise.resolve('granted');
  Object.defineProperty(Notification, 'permission', { get: () => 'granted' });
  PushManager.prototype.subscribe = function () { sub = mk(); return Promise.resolve(sub); };
  PushManager.prototype.getSubscription = function () { return Promise.resolve(sub); };
})();
"""


def run():
    errors = []
    with sync_playwright() as pw:
        br = pw.chromium.launch()
        ctx = br.new_context(viewport={'width': 412, 'height': 915}, device_scale_factor=2, is_mobile=True, has_touch=True, locale='de-DE')
        ctx.add_init_script(FAKE_PUSH)
        page = ctx.new_page()
        page.on('pageerror', lambda e: errors.append('pageerror: ' + str(e)))
        page.on('console', lambda m: errors.append('console: ' + m.text) if m.type == 'error' and 'Failed to load resource' not in m.text else None)
        page.on('dialog', lambda d: d.dismiss())

        print('== 1. Anmeldung')
        page.goto(BASE); page.wait_for_selector('#login')
        page.fill('#pw', 'falsch'); page.click('#login .btn'); waitfn(page, "document.querySelector('#login .err').textContent.length > 0")
        ok('Passwort stimmen nicht' in text(page, '#login .err'), 'falsches Passwort: klare Meldung')
        page.fill('#pw', PW); page.click('#login .btn'); page.wait_for_selector('#nav .t')
        ok(page.evaluate("document.cookie === ''"), 'das Sitzungs-Cookie ist für Skripte unsichtbar (HttpOnly)')

        print('== 2. Kern')
        waitfn(page, "document.querySelector('#hud b') && document.querySelector('#hud b').textContent === 'Ruhig'", timeout=8000)
        page.wait_for_timeout(1200)
        w, h, n = page.evaluate("(() => { const c = document.querySelector('#coreStage canvas'); const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data; let n = 0; for (let i = 3; i < d.length; i += 4) if (d[i] > 0) n++; return [c.width, c.height, n]; })()")
        ok(w > 300 and h > 300 and n > 3000, 'die Kern-Animation zeichnet wirklich (Leinwand %dx%d, %d gezeichnete Pixel)' % (w, h, n))
        ok('Keine Vorfälle. Die DNS-Sperren greifen' in text(page, '#lage .lage-text'), 'Lagetext aus der Firewall')
        ok(page.locator('#factsCard .facts > div').count() == 3 and page.locator('.pulse button').count() == 8, 'Fakten (3) und Verlauf der letzten Analysen (8)')
        ok('RUHIG' in text(page, '#lage'), 'Stufe ruhig')
        page.screenshot(path=SHOTS + '/mobil-kern.png')
        ctl('status', patch={'last': {'findings': [{'title': 'Neues Land', 'text': 'kamera-hof spricht erstmals mit Irland.', 'ref': 'kamera-hof', 'src': 'lernmodus'}]}}); refresh(page)
        page.click('#lage summary'); ok(page.evaluate("document.querySelector('#lage details').open"), 'die Befunde klappen auf')
        page.wait_for_timeout(7500)
        ok(page.evaluate("document.querySelector('#lage details').open"), 'und bleiben nach einer Aktualisierung aufgeklappt (es wird nur bei geändertem Inhalt neu gezeichnet)')
        ctl('status', patch={'last': {'findings': []}})

        print('== 3. Vorschläge')
        ctl('proposals', list=[
            {'id': 'iso:192.168.1.90:1790912487', 'type': 'isolate', 'ip': '192.168.1.90', 'score': 90, 'sources': ['dns', 'radar', 'suricata'], 'seconds': 86400},
            {'id': 'dns:doh', 'type': 'dns', 'descr': 'DoH-Resolver sperren (HaGeZi-Liste, IPv4)', 'blocked_reason': 'Beobachtungszeit 7 h von 24 h'},
            {'id': 'shp:apply', 'type': 'shaper', 'add_ms': 73.0, 'down_bw': 425, 'up_bw': 30}])
        refresh(page)
        ok('Wartet auf dich · 3' in text(page, '#wait'), 'drei Vorschläge warten')
        ok('kamera-hof (192.168.1.90) isolieren' in text(page, '#wait'), 'der Vorschlag nennt das Gerät beim Namen: kamera-hof (192.168.1.90)')
        ok(page.locator('#nav .g-core b').inner_text() == '3', 'Zähler an der Navigation: 3')
        ok(page.locator('#wait [data-act=prop-do]').count() == 2, 'der blockierte Vorschlag hat keinen „Ausführen“-Knopf, nur „Ablehnen“')
        ok('Beobachtungszeit 7 h' in text(page, '#wait'), 'er sagt, worauf er wartet')
        page.screenshot(path=SHOTS + '/mobil-vorschlaege.png')
        page.click('#wait [data-act=prop-do] >> nth=0'); page.wait_for_selector('.sheet')
        ok('kamera-hof (192.168.1.90) isolieren' in text(page, '.sheet') and 'Eine Woche' in text(page, '.sheet'), 'Bestätigungsfrage nennt die Maßnahme')
        page.keyboard.press('Escape'); ok(page.locator('.sheet').count() == 0 and not calls('do'), 'Escape bricht ab, nichts wurde gesendet')
        page.click('#wait [data-act=prop-do] >> nth=0'); page.click('#shOk'); page.wait_for_timeout(600)
        ok(any(c[2] == 'iso:192.168.1.90:1790912487' for c in calls('do')), 'nach der Bestätigung ging „do“ mit der richtigen Kennung an die Firewall')
        refresh(page); ok('Wartet auf dich · 2' in text(page, '#wait'), 'der ausgeführte Vorschlag ist weg')
        page.click('#wait [data-act=prop-no] >> nth=0'); page.wait_for_timeout(500)
        ok(len(calls('dismiss')) == 1, '„Ablehnen“ wird ohne Rückfrage gesendet')
        ctl('status', patch={'names': {'192.168.1.92': '<b>fett</b> & "x"'}})
        ctl('proposals', list=[{'id': 'iso:192.168.1.92:5', 'type': 'isolate', 'ip': '192.168.1.92', 'score': 70, 'sources': ['dns']}]); refresh(page)
        ok('<b>fett</b> & "x" (192.168.1.92) isolieren' in text(page, '#wait'), 'ein Gerätename voller Sonderzeichen erscheint als Text, nicht als HTML')
        ok(page.locator('#wait b b').count() == 0, 'und erzeugt kein Element')
        page.click('#wait [data-act=prop-do]'); page.wait_for_selector('.sheet')
        ok('<b>fett</b> & "x" (192.168.1.92) isolieren' in text(page, '.sheet') and '&amp;' not in text(page, '.sheet'), 'auch die Bestätigungsfrage zeigt ihn genau einmal maskiert (kein „&amp;“)')
        page.keyboard.press('Escape')
        ctl('proposals', list=[]); refresh(page)

        ctl('proposals', list=[{'id': 'dns:rdr', 'type': 'dns', 'descr': 'DNS auf die Firewall umleiten (Port 53)', 'affected': [], 'note': ''}])
        refresh(page)
        ok('vorbeugend' in text(page, '#wait'), 'DNS-Vorschlag ohne betroffene Geräte sagt trotzdem, warum (Vale 23.10.: die Karte stand ohne Text da)')
        ctl('proposals', list=[])

        print('== 4. Analyse')
        ctl('next_scan', value={'level': 'watch', 'summary': 'Ein Gerät fragt DNS an der Firewall vorbei.'})
        page.click('[data-act=analyze]'); waitfn(page, "document.querySelector('#hud b').textContent === 'Denkt'", timeout=5000)
        ok(page.locator('[data-act=analyze]').is_disabled(), 'während sie denkt, ist der Knopf gesperrt, der Kern wird violett (DENKT)')
        waitfn(page, "document.querySelector('#hud b').textContent === 'Beobachten'", timeout=14000)
        ok('fragt DNS an der Firewall vorbei' in text(page, '#lage') and 'BEOBACHTEN' in text(page, '#lage'), 'das Ergebnis erscheint, Stufe BEOBACHTEN, der Kern färbt sich um')
        ctl('status', patch={'level': 'calm'})

        print('== 4b. Anwendungen je Gerät: Auswahlfeld statt langer Liste')
        go(page, 'app'); page.wait_for_selector('#appDev', timeout=8000); page.wait_for_timeout(500)
        ok(page.locator('#appDev option').count() == 2 and page.locator('#monBody table.lt').count() == 0, 'ein Auswahlfeld mit 2 Geräten, keine Tabelle aller Geräte')
        ok(page.eval_on_selector('#appDev', 'e => e.value') == '0a:00:27:00:00:09' and 'nflxvideo.net' in text(page, '#appDetail'),
           'vorausgewählt: das Gerät mit dem höchsten Risiko, seine Anwendungen darunter')
        page.select_option('#appDev', '0a:00:27:00:00:04'); page.wait_for_timeout(700)
        ok('router9.teamviewer.com' in text(page, '#appDetail') and 'nflxvideo.net' not in text(page, '#appDetail'), 'anderes Gerät gewählt: nur seine Anwendungen')
        go(page, 'core')

        print('== 5. Aufträge (abgeschaltet)')
        ok(page.locator('nav [data-v=tasks], [data-act=go][data-v=tasks]').count() == 0 and 'Aufträge' not in text(page, 'nav'), 'der Reiter „Aufträge“ ist ausgeblendet (TASKS_ON = false)')
        go(page, 'tasks')
        ok(page.locator('#coreStage').count() == 1, 'ein altes Lesezeichen #tasks landet im Kern')
        print('== 6. Befunde')
        ctl('inv', value={'items': [{'id': 2, 't': NOW() - 600, 'ok': True, 'ip': '192.168.1.90', 'name': 'kamera-hof', 'anlass': 'Vorfall mit Wert 90 aus dns, radar, suricata', 'urteil': 'verdaechtig',
                                     'begruendung': 'Upload 32,9× über dem Grenzwert, dazu eine Suricata-Meldung zu Datenabfluss.', 'unbelegt': ['4711'], 'tools': [{'name': 'vorfaelle', 'warum': 'Was die Quellen melden'}],
                                     'belege': ['vorfaelle: Upload 32,9× über dem Grenzwert'], 'plan': [{'aktion': 'isolieren', 'warum': 'Datenabfluss stoppen', 'link': 'iso:192.168.1.90:1790912487', 'status': 'vorschlag', 'hinweis': ''},
                                                                                                    {'aktion': 'richtlinie', 'warum': 'nur gelernte Dienste', 'link': '', 'status': 'empfehlung', 'hinweis': 'Testmodus läuft seit 0.8 von 3 Tagen'}]}],
                          'queue': [], 'running': None, 'today': 1, 'max_day': 6, 'next': ''})
        go(page, 'insight'); refresh(page)
        ok('kamera-hof' in text(page, '#insBody') and 'VERDÄCHTIG' in text(page, '#insBody') and 'VORSCHLAG' in text(page, '#insBody'), 'Untersuchung mit Urteil und Plan')
        ok('4711' in text(page, '#insBody'), 'eine nicht belegte Zahl wird gewarnt')
        ok(page.locator('[data-act=inv-do]').count() == 1, 'nur der Vorschlag ist ausführbar, die Empfehlung nicht')
        page.fill('#invIp', 'abc'); page.click('[data-act=inv-now]'); waitfn(page, "document.querySelector('#toast.on') && document.querySelector('#toast').textContent.includes('IP')")
        ok('keine gültige IP' in text(page, '#toast'), 'eine ungültige Adresse wird abgelehnt, bevor sie die Firewall sieht')
        ok(not calls('invnow'), 'und nichts wurde gesendet')
        page.fill('#invIp', 'xyz'); page.click('[data-act=inv-now]'); page.wait_for_selector('#toast.on'); page.wait_for_timeout(150)
        ok(page.locator('#toast').count() == 1, 'nie zwei Hinweise übereinander: ein neuer ersetzt den alten')
        ctl('inv', value={'items': [], 'queue': [{'ip': '192.168.1.91', 'key': 'm', 'anlass': 'von dir angestoßen'}], 'running': None, 'today': 0, 'max_day': 6, 'next': ''})
        page.fill('#invIp', '192.168.1.91'); page.click('[data-act=inv-now]'); page.wait_for_timeout(500)
        ok(any(c[2] == '192.168.1.91' for c in calls('invnow')), 'eine gültige Adresse wird eingeplant'); refresh(page)
        ok('wartet' in text(page, '#insBody') and '192.168.1.91' in text(page, '#insBody'), 'sie steht als wartend da')
        go(page, 'better'); ok('DoH-Domains auch in Unbound' in text(page, '#insBody'), 'Reiter „Verbessern“ zeigt die Verbesserungen')
        ok(page.locator('[data-act=imp-ask]').count() == 0, '„Als Auftrag fragen“ ist mit den Aufträgen ausgeblendet')

        print('== 7. Aktionen')
        ctl('action', entry={'type': 'isolate', 'ip': '192.168.1.90', 'descr': 'kamera-hof', 'active': True, 'probation_until': NOW() + 5 * 86400, 'left': 3600})
        ctl('action', entry={'type': 'dns', 'descr': 'DoH-Resolver sperren', 'result': 'failed', 'error': 'HTTP 500'})
        go(page, 'actions'); refresh(page)
        ok('Isoliert' in text(page, '#actLog') and 'fehlgeschlagen' in text(page, '#actLog') and 'auf Probe bis' in text(page, '#actLog'), 'Protokoll mit Probezeit und Fehlschlag')
        ok('kamera-hof' in text(page, '#actLog'), 'im Protokoll steht der Name statt nur der Adresse')
        ok('Autonom' in text(page, '#actTop') and 'automatisch' in text(page, '#actTop'), 'Autonomie-Übersicht')
        page.screenshot(path=SHOTS + '/mobil-aktionen.png')
        page.click('[data-act=release]'); page.wait_for_selector('.sheet')
        ok('Veto einlegen' in text(page, '.sheet'), 'während der Probezeit heißt es „Veto“')
        page.click('#shOk'); page.wait_for_timeout(500); ok(len(calls('release')) == 1, 'das Veto geht an die Firewall')
        page.click('[data-act=noaus]'); page.wait_for_selector('#shF')
        ok(page.locator('#shOk').is_disabled(), 'Not-Aus: der Knopf ist gesperrt …')
        page.fill('#shF', 'nicht'); ok(page.locator('#shOk').is_disabled(), '… auch bei falschem Wort')
        page.fill('#shF', 'not-aus'); ok(page.locator('#shOk').is_enabled(), '… und frei erst nach dem Wort NOT-AUS')
        page.click('#shOk'); page.wait_for_timeout(500); ok(len(calls('noaus')) == 1, 'Not-Aus wurde ausgelöst')

        print('== 8. System: Verbindung, Meldungen, Zertifikat')
        go(page, 'more'); page.wait_for_selector('#moreBody .card'); page.wait_for_timeout(400)
        fp = page.inner_text('pre.fp')
        ok('127.0.0.1' in text(page, '#moreBody') and fp.count(':') == 31 and 'verbunden' in text(page, '#moreBody'), 'Verbindungskarte mit Adresse und Fingerabdruck')
        go(page, 'core'); ok(page.locator('[data-week]').count() == 0 and page.locator('#lage').count() == 1, 'Firewall ohne Wochenbericht: keine Karte, der Schalter nennt das nötige Paket')
        for week in (None, 'kaputt', {'t': NOW()}, {'t': NOW(), 'lines': 'x'}):
            ctl('status', patch={'week': week}); refresh(page)
            ok(page.locator('[data-week]').count() == 0 and page.locator('.core-side .card').count() > 3, 'kein lesbarer Bericht (%s): die Seite bleibt ganz' % str(week)[:20])
        ctl('status', patch={'week': {'t': NOW(), 'from': NOW() - 7 * 86400, 'manual': False, 'lines': [['Vorfälle', '1 Vorfälle, 2 Beobachtungen: <b>kamera</b>'], ['Neue Geräte', '3: drucker'], ['Gesperrt', '12.345 Verbindungsversuche']]}}); refresh(page)
        wk = text(page, '[data-week]'); ok('Wochenbericht' in wk and ' bis ' in wk and '<b>kamera</b>' in wk and '12.345' in wk, 'Wochenbericht mit Zeitraum und Zeilen, Namen als Text')
        page.screenshot(path=SHOTS + '/mobil-mehr.png')
        go(page, 'note'); ok(page.locator('[data-pref=weekly]').count() == 1, 'Meldungen: auch der Wochenbericht hat einen Schalter')
        page.click('[data-pref=scan]'); page.wait_for_timeout(500)
        ok(ctl('prefs')['prefs']['events']['scan'] is False, 'ein Schalter ändert die Einstellung auf dem Server')
        page.click('[data-act=lvl][data-l=alert]'); page.wait_for_timeout(400); ok(ctl('prefs')['prefs']['level'] == 'alert', 'Mindeststufe „Alarm“ wird gespeichert')
        page.click('[data-pref=quiet]'); page.wait_for_selector('[data-q=from]')
        page.fill('[data-q=from]', '23:30'); page.dispatch_event('[data-q=from]', 'change'); page.wait_for_timeout(400)
        q = ctl('prefs')['prefs']['quiet']; ok(q['on'] is True and q['from'] == '23:30', 'Ruhezeiten werden gespeichert (%s)' % q)
        page.click('[data-act=push-on]'); waitfn(page, "document.querySelector('#moreBody').innerText.includes('Auf diesem Gerät') && document.querySelector('[data-act=push-off]')", timeout=6000)
        subs = ctl('subs')['subs']; ok(len(subs) == 1 and subs[0]['sub']['endpoint'].startswith('https://fcm.googleapis.com/'), 'das Gerät ist für Push angemeldet')
        page.click('[data-act=push-off]'); page.wait_for_timeout(700); ok(ctl('subs')['subs'] == [], 'und lässt sich wieder abmelden')
        ctl('rotate'); go(page, 'link'); refresh(page, 600)
        ok('Zertifikat der Firewall hat sich geändert' in text(page, '#moreBody') or page.locator('.banner.bad').count() > 0, 'ein geändertes Zertifikat wird laut gemeldet')
        page.click('[data-act=pin-trust]'); page.wait_for_selector('#shF')
        page.fill('#shF', 'kurz'); ok(page.locator('#shOk').is_disabled(), 'Zertifikat bestätigen braucht das Passwort')
        page.fill('#shF', 'falsches-passwort'); page.click('#shOk'); waitfn(page, "document.querySelector('#toast').textContent.includes('Passwort')"); ok('Passwort' in text(page, '#toast'), 'falsches Passwort: abgelehnt')
        page.wait_for_timeout(2800)
        page.click('[data-act=pin-trust]'); page.wait_for_selector('#shF'); page.fill('#shF', PW); page.click('#shOk'); page.wait_for_timeout(900); refresh(page, 600)
        ok(page.locator('.banner.bad').count() == 0 and 'verbunden' in text(page, '#moreBody'), 'mit dem Passwort ist das neue Zertifikat bestätigt, die Verbindung steht wieder')

        go(page, 'cert'); waitfn(page, "document.querySelector('#c-names')"); ok('läuft ohne https' in text(page, '#main'), 'System › Zertifikat: zeigt den Zustand (hier: keins)')
        page.goto(BASE + '/alt'); page.wait_for_selector('#nav .t'); ok(page.url.rstrip('/').split('#')[0].rstrip('/') == BASE.rstrip('/'), 'die alte Adresse /alt führt in die neue App')
        print('== 9. Ausfälle')
        go(page, 'core'); page.wait_for_selector('#lage')
        ctl('mode', value='drop'); refresh(page, 700)
        ok(page.locator('.banner').count() > 0 and 'nicht erreichbar' in text(page, '#banner') or 'unterbrochen' in text(page, '#banner'), 'ausgefallene Firewall: Hinweis')
        ok('Stand ist von vorhin' in (go(page, 'incidents') or text(page, '#sub')), 'der Stand wird als alt gekennzeichnet')
        go(page, 'core'); ok(text(page, '#hud b').upper() in ('RUHIG', 'BEOBACHTEN'), 'und zeigt weiter den letzten Stand')
        ctl('mode', value=None); refresh(page, 700); ok(page.locator('.banner').count() == 0, 'wieder da: Hinweis weg')
        page.evaluate("navigator.serviceWorker.ready"); page.wait_for_timeout(800)
        ctx.set_offline(True); page.evaluate("document.dispatchEvent(new Event('visibilitychange'))"); page.wait_for_selector('.banner'); ok('Keine Verbindung zu SC Manager' in text(page, '#banner'), 'Browser ohne Netz: Hinweis')
        ok(text(page, '#lage .lage-text') != '', 'der letzte Stand bleibt sichtbar')
        page.reload(); page.wait_for_selector('#nav .t', timeout=8000); page.wait_for_timeout(600)
        ok( text(page, '#lage .lage-text') != '', 'Neustart OHNE Verbindung: die App startet aus dem Zwischenspeicher mit dem letzten Stand')
        ctx.set_offline(False); page.wait_for_timeout(7500); ok(page.locator('.banner').count() == 0, 'mit Verbindung verschwindet der Hinweis von selbst')

        print('== 10. Desktop')
        d = br.new_context(viewport={'width': 1366, 'height': 800}, locale='de-DE'); dp = d.new_page()
        dp.on('pageerror', lambda e: errors.append('pageerror: ' + str(e)))
        dp.goto(BASE); dp.fill('#pw', PW); dp.click('#login .btn'); dp.wait_for_selector('#nav .t'); waitfn(dp, "document.querySelector('#hud b') && document.querySelector('#hud b').textContent.length > 0"); dp.wait_for_timeout(1500)
        ok(dp.locator('#nav').bounding_box()['x'] < 60 and dp.locator('#nav').bounding_box()['width'] < 300 and dp.locator('#nav .g-sys').is_visible() and not dp.locator('#gear').is_visible(), 'Desktop: Seitenleiste statt unterer Leiste')
        a, b = dp.locator('#coreStage').bounding_box(), dp.locator('.core-side').bounding_box()
        ok(a['x'] + a['width'] <= b['x'] + 6 and abs(a['y'] - b['y']) < 120, 'Desktop: Kern links, Lage rechts daneben (zwei Spalten)')
        dp.screenshot(path=SHOTS + '/desktop-kern.png')
        dp.set_viewport_size({'width': 390, 'height': 800}); dp.wait_for_timeout(500)
        ok(dp.locator('#nav').bounding_box()['y'] > 650 and dp.locator('#gear').is_visible() and not dp.locator('#nav .g-sys').is_visible(), 'schmaler: wieder die untere Leiste')
        k = dp.evaluate("() => { const c = document.querySelector('#coreStage canvas'); return (c.width / c.clientWidth) / (c.height / c.clientHeight); }"); ok(abs(k - 1) < .02, 'der Kern bleibt rund (Verzerrung %.3f)' % k)      # the stage is wider than high
        d.close()
        br.close()
    print('== 11. Fehler im Browser')
    ok(errors == [], 'keine JavaScript-Fehler und keine Verstöße gegen die Sicherheitsrichtlinie: %s' % errors[:3])
    print('\nERGEBNIS:', 'ALLE PRÜFUNGEN BESTANDEN' if not BAD else '%d FEHLER: %s' % (len(BAD), BAD))
    sys.exit(1 if BAD else 0)


run()
