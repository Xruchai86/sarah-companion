# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The own certificate in a real browser against Pebble, the test server of Let's Encrypt: from http to https with the real ACME conversation, the real server and
a fake Cloudflare that fills the DNS server of Pebble. Wrong token, a proof that is not found, renewal by ARI, switching off, three looks, PC and phone.
PEBBLE=<folder with pebble and pebble-challtestsrv> python tests/e2e_cert.py <folder for pictures>   (https://github.com/letsencrypt/pebble)"""
import datetime, ipaddress, json, os, re, socket, subprocess, sys, tempfile, threading, time, urllib.request
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from playwright.sync_api import sync_playwright
from tests.fake_cloudflare import FakeCloudflare, TOKEN
from tests.fake_opn import FakeOpn

OUT, PW, BAD, ERRS, BIN = sys.argv[1] if len(sys.argv) > 1 else '/tmp/cert', 'ein-langes-passwort', [], [], os.environ.get('PEBBLE', '/root/bin')
os.makedirs(OUT, exist_ok=True)
NAME = 'manager.heim.example'


def ok(c, m):
    print(('  OK     ' if c else '  FEHLER ') + m, flush=True)
    if not c:
        BAD.append(m)


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


# ---------------------------------------------------------------- Let's Encrypt in small
DIR, ACME, MGMT, DNS, CTL, WEB = tempfile.mkdtemp(), port(), port(), port(), port(), port()
key = ec.generate_private_key(ec.SECP256R1())
who, t0 = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'Pebble server')]), datetime.datetime.now(datetime.timezone.utc)
crt = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key()).serial_number(5).not_valid_before(t0 - datetime.timedelta(days=1)).not_valid_after(t0 + datetime.timedelta(days=9))
       .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), False).add_extension(x509.BasicConstraints(True, None), True).sign(key, hashes.SHA256()))
open(DIR + '/c.pem', 'wb').write(crt.public_bytes(serialization.Encoding.PEM))
open(DIR + '/k.pem', 'wb').write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
json.dump({'pebble': {'listenAddress': '127.0.0.1:%d' % ACME, 'managementListenAddress': '127.0.0.1:%d' % MGMT, 'certificate': DIR + '/c.pem', 'privateKey': DIR + '/k.pem', 'httpPort': 5002, 'tlsPort': 5001, 'keyAlgorithm': 'ecdsa',
                      'retryAfter': {'authz': 1, 'order': 1}, 'profiles': {'default': {'description': 'd', 'validityPeriod': 64 * 86400}}}}, open(DIR + '/conf.json', 'w'))
log = open(DIR + '/pebble.log', 'w')
PROC = [subprocess.Popen([BIN + '/pebble-challtestsrv', '-dnsserver', '127.0.0.1:%d' % DNS, '-management', '127.0.0.1:%d' % CTL, '-http01', '', '-https01', '', '-tlsalpn01', '', '-doh', ''], stdout=log, stderr=log),
        subprocess.Popen([BIN + '/pebble', '-config', DIR + '/conf.json', '-dnsserver', '127.0.0.1:%d' % DNS], stdout=log, stderr=log, env=dict(os.environ, PEBBLE_VA_NOSLEEP='1', PEBBLE_WFE_NONCEREJECT='5'))]
SEEN, BLIND = [], []


def dns(add, name, value):
    SEEN.append((add, name))
    if add and BLIND:
        return
    r = urllib.request.Request('http://127.0.0.1:%d/%s' % (CTL, 'set-txt' if add else 'clear-txt'), json.dumps({'host': name + '.', 'value': value}).encode())
    urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r, timeout=5).read()


cf, fw = FakeCloudflare(hook=dns), FakeOpn()
DATA = tempfile.mkdtemp()
os.environ.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost', DATA_DIR=DATA, CLOUDFLARE_API=cf.url, ACME_DIRECTORY='https://127.0.0.1:%d/dir' % ACME, ACME_STAGING='https://127.0.0.1:%d/dir' % ACME, REQUESTS_CA_BUNDLE=DIR + '/c.pem')
import logging
LINES = []


class Keep(logging.Handler):
    def emit(self, r):
        LINES.append(self.format(r))


logging.basicConfig(level='DEBUG', handlers=[Keep()])
from app import cert as C
from app.__main__ import serve
from app.main import create_app
from app.tls import TLS
C.WAITS = (1, 1)
app = create_app({'UI_PASSWORD': PW, 'OPNSENSE_URL': fw.url, 'OPNSENSE_KEY': fw.key, 'OPNSENSE_SECRET': fw.secret, 'DATA_DIR': DATA}, start_poller=False)
cert = app.extensions['sarah']['cert']
threading.Thread(target=serve, args=(app, WEB), daemon=True).start()
time.sleep(2)
OVER = """() => { const W = innerWidth, E = [...document.querySelectorAll('#main *, #nav *, #htop *, #here *')].filter(e => { const r = e.getBoundingClientRect(); return r.width && r.height; }), n = e => e.tagName + ' ' + (e.textContent || '').slice(0, 40);
  return [...E.filter(e => { const r = e.getBoundingClientRect(); return r.right > W + 1 || r.left < -1; }).slice(0, 3).map(n), ...(document.documentElement.scrollWidth > W ? ['Seite zu breit'] : []),
    ...E.filter(e => [...e.childNodes].some(x => x.nodeType === 3 && x.textContent.trim()) && parseFloat(getComputedStyle(e).fontSize) < 13).slice(0, 3).map(e => 'klein: ' + n(e))]; }"""

try:
    with sync_playwright() as pw:
        b = pw.chromium.launch()

        def page(base, phone=False):
            c = b.new_context(viewport={'width': 412, 'height': 915} if phone else {'width': 1440, 'height': 1000}, is_mobile=phone, has_touch=phone, locale='de-DE', ignore_https_errors=True)
            p = c.new_page()
            p.set_default_timeout(8000)
            p.on('pageerror', lambda e: ERRS.append(str(e)[:200]))
            p.goto(base + '/#cert')
            p.wait_for_selector('#login')
            p.fill('#pw', PW)
            p.click('[data-a="login"], #login .btn.main')
            p.wait_for_selector('#c-names, [data-a="cedit"]')
            return p

        def until(p, words, s=60):
            for _ in range(s * 5):
                if words in p.inner_text('#main'):
                    return True
                time.sleep(.2)
            print('   ', p.evaluate("() => [...document.querySelectorAll('#main .err, #main .tag, #main .bad')].map(e => e.textContent).join(' | ')"), cert.public(), LINES[-12:])
            return False

        def shots(p, name, phone=False):
            for l in ('passage', 'wasserlinie', 'signal'):
                p.evaluate("l => document.querySelector('[data-l=' + l + ']').click()", l)
                time.sleep(.3)
                bad = p.evaluate(OVER)
                ok(not bad, '%s, %s%s: alles passt und ist lesbar %s' % (name, l, ' (Handy)' if phone else '', bad or ''))
                p.screenshot(path='%s/%s-%s%s.png' % (OUT, name, l, '-handy' if phone else ''), full_page=True)

        def fill(p, names, token, agree=True, pwd=PW):
            p.fill('#c-names', names)
            p.fill('#c-token', token)
            if agree != (p.get_attribute('[data-a="cagree"]', 'aria-checked') == 'true'):
                p.click('[data-a="cagree"]')
            p.fill('#c-pw', pwd)
            p.click('[data-a="cstart"]')

        P = page('http://127.0.0.1:%d' % WEB)
        H = page('http://127.0.0.1:%d' % WEB, True)
        ok(until(P, 'läuft ohne https'), 'ohne Zertifikat: die Seite sagt es')
        shots(P, '1-leer')
        shots(H, '1-leer', True)
        fill(P, 'fw.local', TOKEN)
        ok(until(P, 'kein Name, für den es', 5), 'ein interner Name wird abgelehnt')
        fill(P, NAME, TOKEN, agree=False)
        ok(until(P, 'Ohne Zustimmung', 5), 'ohne Zustimmung geht es nicht')
        fill(P, NAME, TOKEN, pwd='falsch')
        ok(until(P, 'Passwort stimmt nicht', 5), 'ohne das Passwort geht es nicht')
        fill(P, NAME, 'x' * 40)
        ok(until(P, 'nimmt dieses Token nicht an', 20), 'falsches Token: die Seite sagt es')
        fill(P, 'manager.fremd.example', TOKEN)
        ok(until(P, 'nicht sehen', 20), 'eine andere Domain als die des Tokens: die Seite sagt es')
        BLIND.append(1)
        fill(P, NAME, TOKEN)
        time.sleep(1.2)
        ok('wird geholt' in P.inner_text('#main'), 'während es läuft, steht der Schritt da')
        shots(P, '2-laeuft')
        ok(until(P, 'Nachweis nicht gefunden', 60), 'der Nachweis fehlt im DNS: ein zweiter Versuch, dann ein klarer Grund')
        ok(not cf.records and TLS.context is None, 'bei Cloudflare bleibt nichts liegen, es läuft weiter http')
        shots(P, '3-fehler')
        BLIND.clear()
        fill(P, NAME, '')
        ok(until(P, 'Umgeschaltet auf https', 90), 'es klappt mit dem Token von eben; die alte Adresse sagt, wo es weitergeht')
        shots(P, '4-umgeschaltet')
        link = P.get_attribute('#main a.btn', 'href')
        ok(link == 'https://%s:%d' % (NAME, WEB), 'der Weg dorthin stimmt: %s' % link)
        ok(not cf.records and sum(a for a, _ in SEEN) == sum(not a for a, _ in SEEN), 'alle Einträge bei Cloudflare sind wieder weg')
        ok(all(n == '_acme-challenge.' + NAME for _, n in SEEN), 'es wurde nur dieser eine Eintrag benutzt')

        SAFE = 'https://127.0.0.1:%d' % WEB            # the name of the certificate is not in any DNS here
        P = page(SAFE)
        ok(until(P, 'Aktiv', 10) and NAME in P.inner_text('#main') and 'noch 63 Tage' in P.inner_text('#main'), 'über https: aktiv, mit Name und Laufzeit')
        when = cert.tick() or cert.public()['renew']
        ok(isinstance(when, int) and time.time() + 30 * 86400 < when < time.time() + 60 * 86400, 'der Server nennt den Zeitpunkt der Erneuerung (ARI): in %d Tagen' % ((when - time.time()) / 86400))
        P.reload()
        ok(until(P, 'Nächste Erneuerung', 10), 'er steht auf der Seite')
        shots(P, '5-aktiv')
        shots(page(SAFE, True), '5-aktiv', True)
        P.click('[data-a="cnow"]')
        ok(until(P, 'erst heute geholt', 5), 'gleich noch einmal erneuern geht nicht')
        old = TLS.fp
        cert.d.update(renew=int(time.time()) - 5, last=cert.d['last'] - 86400)
        ok(cert.tick(), 'zum genannten Zeitpunkt fängt die Erneuerung von selbst an')
        for _ in range(100):
            if TLS.fp != old and not cert.busy:
                break
            time.sleep(.2)
        ok(TLS.fp != old and not cert.public()['error'], 'das neue Zertifikat ist sofort in Benutzung, ohne Neustart')
        P.reload()
        ok(until(P, 'Aktiv', 10), 'die Seite läuft weiter')
        P.click('[data-a="cedit"]')
        ok(P.input_value('#c-names') == NAME and P.input_value('#c-token') == '', 'Ändern: der Name steht da, das Token nicht')
        shots(P, '6-aendern')
        P.click('[data-a="cshut"]')
        P.click('[data-a="cask"]')
        P.fill('#c-pw', PW)
        shots(P, '7-ausschalten')
        P.click('[data-a="coff"]')
        ok(until(P, 'Selbst holen', 10) and not os.path.exists(DATA + '/letsencrypt.json') and not os.path.exists(DATA + '/letsencrypt/key.pem'), 'ausgeschaltet: Token und Schlüssel sind gelöscht')
        ok(TOKEN not in '\n'.join(LINES) and TOKEN not in P.content(), 'das Token steht weder im Log noch auf der Seite')
        ok(all(a and a.startswith('SC-Manager/') for *_, a in cf.calls), 'Cloudflare erfährt nur, dass es der SC Manager ist')
        ok(not ERRS, 'keine Fehler in der Seite %s' % ERRS[:3])
        b.close()
finally:
    for x in PROC:
        x.terminate()
print('\n%d Fehler' % len(BAD))
sys.exit(bool(BAD))
