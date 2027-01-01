# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The app gets its own HTTPS certificate from Let's Encrypt and keeps it fresh (Vale 26.12.2026: "vielleicht letsencrypt direkt in den Manager bauen?
... gegen mein cloudflare, so ist es immer aktuell").

  proof      dns-01: a TXT record _acme-challenge.<name> at Cloudflare. Nothing has to be reachable from outside. The record is deleted again.
  token      a Cloudflare API token for this one domain. Kept in DATA_DIR/letsencrypt.json (0600), never sent to the page, never logged.
  first      a run against the test environment of Let's Encrypt with the same settings: a typo costs no real attempts (their limits are strict)
  where      DATA_DIR/letsencrypt/fullchain.pem + key.pem. tls.py prefers this pair to the one a firewall uploads and checks it before it is used
  renewal    when Let's Encrypt says so (ARI), else when a third of the lifetime is left. It becomes shorter: 90 days now, 64 from 10.02.2027
             (https://letsencrypt.org/2026/10/07/64-day-certs), so no fixed number of days anywhere. A failure is repeated after 1, 6, 24 hours
  not        the certificates of the central (port 6515) and the analyzer: the firewalls pin those

ACME itself is the library of Certbot (package acme). tests/test_cert.py, tests/e2e_cert.py (against Pebble, the test server of Let's Encrypt)."""
import datetime
import hashlib
import json
import logging
import os
import re
import threading
import time

import requests

from . import VERSION
from .tls import inspect

log = logging.getLogger('sarah.cert')
LIVE, TEST = 'https://acme-v02.api.letsencrypt.org/directory', 'https://acme-staging-v02.api.letsencrypt.org/directory'
CLOUDFLARE = 'https://api.cloudflare.com/client/v4'
AGENT = 'SC-Manager/' + VERSION
RE_NAME = re.compile(r'(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]')
RE_TOKEN = re.compile(r'[A-Za-z0-9_-]{30,200}')
BACKOFF = (3600, 6 * 3600, 24 * 3600)
WAITS = (20, 90)                                     # seconds until every server of Cloudflare has the record; the second one after a miss


class CertError(Exception):
    """a reason in words for the page"""


def clean_names(text):
    out = []
    for n in re.split(r'[\s,;]+', str(text or '').lower()):
        n = n.rstrip('.')
        if not n or n in out:
            continue
        if n.startswith('*'):
            raise CertError('Ein Zertifikat für alle Unterseiten gibt es hier nicht. Trag den genauen Namen ein.')
        try:
            n = n.encode('idna').decode()
        except UnicodeError:
            n = ''
        if not RE_NAME.fullmatch(n) or n.endswith(('.local', '.lan', '.internal', '.home.arpa', '.localdomain')):
            raise CertError('Das ist kein Name, für den es ein öffentliches Zertifikat gibt. Er muss zu deiner eigenen Domain gehören, zum Beispiel manager.deine-domain.de.')
        out.append(n)
    if not out:
        raise CertError('Trag den Namen ein, unter dem du den SC Manager öffnest.')
    if len(out) > 5:
        raise CertError('Mehr als 5 Namen sind nicht möglich.')
    return out


# ====================================================================== Cloudflare
class Cloudflare:
    def __init__(self, token, base=None):
        self.base = base or os.environ.get('CLOUDFLARE_API') or CLOUDFLARE            # another address: tests only
        self.s = requests.Session()
        self.s.headers.update({'Authorization': 'Bearer ' + token, 'User-Agent': AGENT})
        self.zones = {}

    def call(self, method, path, **kw):
        try:
            r = self.s.request(method, self.base + path, timeout=20, allow_redirects=False, **kw)
        except requests.exceptions.SSLError:
            raise CertError(BROKEN.replace('{w}', 'Cloudflare'))
        except requests.RequestException:
            raise CertError('Cloudflare ist gerade nicht erreichbar. Prüfe, ob dieser Rechner ins Internet darf.')
        try:
            j = r.json()
        except ValueError:
            j = {}
        j = j if isinstance(j, dict) else {}
        codes = [e.get('code') for e in j.get('errors') or [] if isinstance(e, dict)]
        return r.status_code, j, codes

    def zone(self, name):
        """the id of the zone a name belongs to: the longest one this token may see"""
        parts = name.split('.')
        for i in range(len(parts) - 1):
            z = '.'.join(parts[i:])
            if z in self.zones:
                return self.zones[z]
            st, j, codes = self.call('GET', '/zones', params={'name': z, 'per_page': 5})
            if st in (400, 401) or 9109 in codes or 6003 in codes or 1000 in codes:
                raise CertError('Cloudflare nimmt dieses Token nicht an. Prüfe, ob du es ganz kopiert hast und ob es noch gilt.')
            if st == 429 or st >= 500:
                raise CertError('Cloudflare antwortet gerade nicht richtig. Versuche es später noch einmal.')
            for r in j.get('result') or [] if st == 200 else []:
                if isinstance(r, dict) and r.get('name') == z and re.fullmatch(r'[0-9a-f]{32}', str(r.get('id'))):
                    self.zones[z] = r['id']
                    return r['id']
        raise CertError('Das Token darf die Domain von %s nicht sehen. Es braucht für genau diese Domain das Recht, DNS zu bearbeiten. Fehlt dort noch „Zone lesen“, nimm es dazu.' % name)

    def add(self, name, value):
        z = self.zone(name)
        st, j, codes = self.call('POST', '/zones/%s/dns_records' % z, json={'type': 'TXT', 'name': '_acme-challenge.' + name, 'content': value, 'ttl': 60, 'comment': 'SC Manager'})
        rid = str((j.get('result') or {}).get('id') or '')
        if st == 200 and re.fullmatch(r'[0-9a-f]{32}', rid):
            return z, rid
        if 81057 in codes or 81058 in codes:              # the same record is there already, from a run that was cut off: use it and clean it up
            st, j, codes = self.call('GET', '/zones/%s/dns_records' % z, params={'type': 'TXT', 'name': '_acme-challenge.' + name, 'per_page': 100})
            for r in j.get('result') or [] if st == 200 else []:
                if isinstance(r, dict) and str(r.get('content')).strip('"') == value and re.fullmatch(r'[0-9a-f]{32}', str(r.get('id'))):
                    return z, r['id']
            return None
        if st in (401, 403):
            raise CertError('Das Token darf in dieser Domain keine Einträge anlegen. Es braucht das Recht, DNS zu bearbeiten.')
        raise CertError('Cloudflare hat den Eintrag nicht angelegt (Fehler %s).' % (codes[0] if codes else st))

    def drop(self, rec):
        try:
            if rec and self.call('DELETE', '/zones/%s/dns_records/%s' % rec)[0] != 200:
                log.warning('a TXT record was left at Cloudflare')
        except CertError:
            log.warning('a TXT record was left at Cloudflare')


BROKEN = 'Die Verbindung zu {w} wird unterwegs geöffnet. Nimm diesen Rechner auf der Firewall von der Entschlüsselung aus.'


# ====================================================================== Let's Encrypt
def _client(keyfile, directory):
    """an account per directory; its key is made once. No e-mail address: Let's Encrypt sends none since 2025"""
    import josepy as jose
    from acme import client, errors, messages
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    try:
        with open(keyfile, 'rb') as f:
            key = serialization.load_pem_private_key(f.read(), None)
    except FileNotFoundError:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        _write(keyfile, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    net = client.ClientNetwork(jose.JWKRSA(key=jose.ComparableRSAKey(key)), user_agent=AGENT, timeout=30)
    acme = client.ClientV2(client.ClientV2.get_directory(directory, net), net)
    try:
        acme.new_account(messages.NewRegistration.from_data(terms_of_service_agreed=True))
    except errors.ConflictError as e:                      # the account is there already: its address is all that is needed
        net.account = messages.RegistrationResource(uri=e.location, body=messages.Registration())
    return acme


def _write(path, data):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + '.tmp'
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def issue(folder, names, token, test, step, wait):
    """one certificate -> (chain, key) as PEM. test: the test environment; step(words) tells the page how far it is"""
    from acme import challenges, errors, messages
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    env = os.environ.get
    url = env('ACME_STAGING', TEST) if test else env('ACME_DIRECTORY', LIVE)
    dns, made = Cloudflare(token), []
    step('Cloudflare wird gefragt')
    for n in names:
        dns.zone(n)
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False).sign(key, hashes.SHA256())
    try:
        step('Let’s Encrypt wird gefragt')
        acme = _client(os.path.join(folder, 'account-%s.pem' % hashlib.sha256(url.encode()).hexdigest()[:8]), url)
        order = acme.new_order(csr.public_bytes(serialization.Encoding.PEM))
        todo = []
        step('Der Nachweis wird bei Cloudflare eingetragen')
        for a in order.authorizations:
            if a.body.status == messages.STATUS_VALID:
                continue
            c = next((c for c in a.body.challenges if isinstance(c.chall, challenges.DNS01)), None)
            if not c:
                raise CertError('Let’s Encrypt bietet für diesen Namen keinen Nachweis über DNS an.')
            answer, value = c.response_and_validation(acme.net.key)
            made.append(dns.add(a.body.identifier.value, value))
            todo.append((c, answer))
        if todo:
            step('Warten, bis der Nachweis überall sichtbar ist')
            time.sleep(wait)
        step('Let’s Encrypt prüft den Nachweis')
        for c, answer in todo:
            acme.answer_challenge(c, answer)
        order = acme.poll_and_finalize(order, datetime.datetime.now() + datetime.timedelta(seconds=180))
        return order.fullchain_pem.encode(), key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    except errors.ValidationError as e:
        why = '; '.join('%s: %s' % (a.body.identifier.value, c.error.detail) for a in e.failed_authzrs for c in a.body.challenges if c.error)
        x = CertError('Let’s Encrypt hat den Nachweis nicht gefunden. %s' % why[:300])
        x.again = True                                     # perhaps only too early
        raise x
    except errors.IssuanceError as e:
        raise CertError('Let’s Encrypt hat das Zertifikat abgelehnt: %s' % str(e.error.detail)[:300])
    except messages.Error as e:
        x = CertError({'rateLimited': 'Let’s Encrypt nimmt für diesen Namen gerade keine weiteren Anfragen an. Der SC Manager versucht es später wieder.', 'caa': 'Ein CAA-Eintrag deiner Domain erlaubt Let’s Encrypt nicht. Ergänze dort letsencrypt.org.',
                         'rejectedIdentifier': 'Let’s Encrypt stellt für diesen Namen kein Zertifikat aus.'}.get(e.code, 'Let’s Encrypt meldet einen Fehler: %s' % str(e.detail)[:300]))
        x.again = e.code == 'badNonce'                       # the library asks again once; a busy server may need more
        raise x
    except requests.exceptions.SSLError:
        raise CertError(BROKEN.replace('{w}', 'Let’s Encrypt'))
    except (requests.RequestException, errors.TimeoutError):
        raise CertError('Let’s Encrypt ist gerade nicht erreichbar oder antwortet zu langsam.')
    except errors.Error as e:
        raise CertError('Let’s Encrypt hat nicht wie erwartet geantwortet (%s).' % type(e).__name__)
    finally:
        for r in made:
            dns.drop(r)


def ask_when(folder, chain):
    """ARI: (when to renew or None, when to ask again)"""
    from acme import client, errors
    try:
        net = client.ClientNetwork(user_agent=AGENT, timeout=30)
        a, b = client.ClientV2(client.ClientV2.get_directory(os.environ.get('ACME_DIRECTORY', LIVE), net), net).renewal_time(chain)
        return a and a.timestamp(), b.timestamp()
    except (errors.Error, requests.RequestException, ValueError, KeyError):
        return None, time.time() + 6 * 3600


# ====================================================================== what the app keeps
class Cert:
    def __init__(self, folder, tls=None, notify=None, clock=time.time, issue=issue, ask=ask_when):
        self.path, self.dir, self.tls, self.notify, self.clock, self.issue, self.ask = os.path.join(folder, 'letsencrypt.json'), os.path.join(folder, 'letsencrypt'), tls, notify, clock, issue, ask
        self.lock, self.busy, self.step, self.error, self.tried, self.told = threading.RLock(), False, '', '', None, 0
        try:
            with open(self.path, encoding='utf-8') as f:
                self.d = json.load(f)
        except FileNotFoundError:
            self.d = {}
        except ValueError:                                 # the certificate in the folder goes on working, the settings have to be entered again
            self.d, self.error = {}, 'Die Einstellungen waren nicht lesbar. Richte das Zertifikat noch einmal ein.'

    def _save(self):
        _write(self.path, json.dumps(self.d, separators=(',', ':')).encode())

    def pair(self):
        return os.path.join(self.dir, 'fullchain.pem'), os.path.join(self.dir, 'key.pem')

    def info(self):
        try:
            return inspect(*self.pair())
        except ValueError:
            return None

    def public(self):
        """for the page; the token never leaves"""
        with self.lock:
            t = self.tried or self.d
            f = self.d.get('fail') or {}
            return {'on': bool(self.d.get('on')), 'names': (t.get('names') or []), 'token': bool(t.get('token')), 'busy': self.busy, 'step': self.step, 'error': self.error or f.get('why', ''), 'again': f.get('next') if self.d.get('on') else None,
                    'last': self.d.get('last'), 'renew': self.d.get('renew') if self.d.get('on') else None}

    # ---------------------------------------------------------------- getting one
    def start(self, names, token='', agree=False):
        """new settings: they replace the old ones only when they worked"""
        with self.lock:
            if self.busy:
                raise CertError('Es läuft schon eine Anfrage.')
            names, token = clean_names(names), str(token or '').strip()
            if not token:
                token = (self.tried or {}).get('token') or self.d.get('token') or ''
            if not RE_TOKEN.fullmatch(token):
                raise CertError('Füge das Token von Cloudflare ein.' if not token else 'Das sieht nicht wie ein Token von Cloudflare aus.')
            if agree is not True:
                raise CertError('Ohne Zustimmung zu den Bedingungen von Let’s Encrypt gibt es kein Zertifikat.')
            self.tried = {'names': names, 'token': token}
            self._go(self.tried, test=True)

    def now(self):
        with self.lock:
            if not self.d.get('on'):
                raise CertError('Richte das Zertifikat zuerst ein.')
            if self.busy:
                raise CertError('Es läuft schon eine Anfrage.')
            if self.info() and not self.d.get('fail') and self.clock() - (self.d.get('last') or 0) < 86400:      # Let's Encrypt gives the same names only five a week
                raise CertError('Das Zertifikat ist erst heute geholt worden. Eine Erneuerung ist frühestens morgen wieder möglich.')
            self.tried = None
            self._go(self.d, test=False)

    def off(self):
        with self.lock:
            if self.busy:
                raise CertError('Es läuft gerade eine Anfrage. Warte, bis sie fertig ist.')
            self.d, self.tried, self.error = {}, None, ''
            for p in (self.path,) + self.pair():
                try:
                    os.remove(p)
                except FileNotFoundError:
                    pass

    def _go(self, c, test):
        self.busy, self.error, self.step = True, '', 'Es geht los'
        threading.Thread(target=self._run, args=(dict(c), test), daemon=True, name='cert').start()

    def _say(self, words):
        self.step = words

    def _run(self, c, test):
        why = ''
        try:
            if test:
                self._get(c, True, lambda w: self._say('Testlauf: ' + w))
            self._take(c, *self._get(c, False, self._say))
        except CertError as e:
            why = str(e)
        except Exception as e:                              # a surprise in the library must not leave the page waiting for ever
            log.exception('certificate')
            why = 'Unerwarteter Fehler (%s). Näheres steht im Log des Containers.' % type(e).__name__
        with self.lock:
            self.busy, self.step, self.error = False, '', why if self.tried else ''
            if why:
                log.warning('certificate for %s: %s', ', '.join(c['names']), why)
                if not self.tried and self.d.get('on'):
                    n = (self.d.get('fail') or {}).get('n', 0)
                    self.d['fail'] = {'n': n + 1, 'why': why, 'next': int(self.clock()) + BACKOFF[min(n, len(BACKOFF) - 1)]}
                    self._save()
            else:
                self.tried = None

    def _get(self, c, test, step):
        for i, w in enumerate(WAITS):
            try:
                return self.issue(self.dir, c['names'], c['token'], test, step, w)
            except CertError as e:
                if not getattr(e, 'again', False) or i:
                    raise

    def _take(self, c, chain, key):
        """check first, then both files; a pair that does not fit is never used (tls.check_once)"""
        t = (os.path.join(self.dir, 'new-fullchain.pem'), os.path.join(self.dir, 'new-key.pem'))
        _write(t[0], chain)
        _write(t[1], key)
        try:
            inspect(*t)
        except ValueError as e:
            raise CertError('Das neue Zertifikat ist nicht brauchbar: %s' % e)
        with self.lock:
            for a, b in zip(t, self.pair()):
                os.replace(a, b)
            self.d = {'on': True, 'names': c['names'], 'token': c['token'], 'last': int(self.clock()), 'renew': None, 'ask': 0}
            self._save()
        log.info('certificate for %s', ', '.join(c['names']))
        if self.tls:
            self.tls.poke()

    # ---------------------------------------------------------------- keeping it fresh
    def tick(self):
        """-> True when a renewal was started"""
        now = self.clock()
        with self.lock:
            if self.busy or not self.d.get('on'):
                return False
            i, f = self.info(), self.d.get('fail') or {}
        if i and now >= (self.d.get('ask') or 0):
            with open(self.pair()[0], 'rb') as h:
                when, ask = self.ask(self.dir, h.read())
            with self.lock:
                if not self.d.get('on'):
                    return False
                self.d.update(renew=int(when or i['end'] - i['life'] / 3), ask=int(max(ask, now + 3600)))
                self._save()
        with self.lock:
            if self.busy or not self.d.get('on') or (i and now < self.d['renew'] and i['end'] - now > i['life'] / 3):
                return False
            if i and not f and now - (self.d.get('last') or 0) < 86400:      # a server that keeps saying "now" must not use up the attempts
                return False
            if now < f.get('next', 0):
                if f.get('n', 0) > 1 and (not i or i['end'] - now < 14 * 86400) and self.notify and now - self.told > 86400:
                    self.told = now
                    self.notify('Zertifikat läuft ab', '%s Das jetzige gilt noch %d Tage.' % (f.get('why', ''), max(0, (i['end'] - now) // 86400) if i else 0))
                return False
            self.tried = None
            self._go(self.d, test=False)
            return True

    def run(self, every=600):
        while True:
            try:
                self.tick()
            except Exception:                               # the clock must never die
                log.exception('certificate')
            time.sleep(every)

    def start_clock(self):
        threading.Thread(target=self.run, daemon=True, name='cert-clock').start()
