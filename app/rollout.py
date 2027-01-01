# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Common lists: one change for several firewalls. The other half is central_lists.py of os-scdeck, which compares, checks and takes back by itself;
here is what the owner wants (draft), what was given out last (goal), and who is how far.

  areas      own, family and client share nothing: each has its own lists and its own rounds
  round      collect -> check on every chosen firewall -> release with the release password -> the first firewall -> the owner says go on -> the
             rest. The first failure holds back everything that has not been picked up yet
  password   the release password opens the private key (Ed25519, scrypt + AES-GCM). It is kept nowhere: a stolen session, a copy of /data or this code
             without the owner cannot change a firewall. Each firewall pins the public half when its owner gives the right there
             Every other user who may release has a box of their own around the same key (key.users): made by the owner with a release code that
             lives a week, after that it opens with a password only that user knows. Taking the right away throws the box away
  job        for one firewall, with the state it was compared with, an end date and a growing number; signed when the round is released
Whatever a firewall says is checked here (clean_*): it may belong to somebody else."""
import copy
import ipaddress
import json
import logging
import os
import re
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .fleet import allowed, opens

log = logging.getLogger('sarah.rollout')
DOMAIN = b'scdeck-central-job-1\0'                          # the same line as in central_lists.py of the plugin
AREAS = ('own', 'family', 'client')
SETS, FEEDS = ('addr', 'web_block', 'web_allow', 'feed_free'), ('block', 'feodo', 'drop', 'drop6')
MAX = {'addr': 500, 'web_block': 2000, 'web_allow': 2000, 'feed_free': 100}
JOB_TTL, QUIET, HIST = 7 * 86400, 600, 20
OPEN, FAIL = ('check', 'queued', 'trial', 'asked', 'held'), ('back', 'refused', 'late', 'cant')
RE_WEB = re.compile(r'(?=.{1,250}$)(\*|[^\s./*^?&=;+]+)(\.(\*|\^|[^\s./*^?&=;+]+))+(/[^\s]*)?')
RE_HEX64, RE_ID, RE_CODE = re.compile(r'[0-9a-f]{64}'), re.compile(r'[0-9a-f]{12,32}'), re.compile(r'[a-z]{1,16}')


class RollError(Exception):
    """a message for the owner (German)"""


def empty():
    return {'addr': [], 'web_block': [], 'web_allow': [], 'feed_free': [], 'feeds': None, 'notes': {}}


def entry(k, v):
    """one entry in the spelling of the plugin; RollError says what is wrong"""
    v = str(v or '').strip()
    if k in ('web_block', 'web_allow'):
        v = re.sub(r'^https?://', '', v, flags=re.I)
        host, slash, path = v.partition('/')
        v = host.lower() + (slash + path if path else '')
        if not RE_WEB.fullmatch(v) or '**' in v:
            raise RollError('„%s“ ist keine Webadresse. Richtig ist zum Beispiel example.com oder *.example.com.' % v[:60])
        return v
    try:
        if k == 'feed_free':
            return str(ipaddress.ip_address(v))
        n = ipaddress.ip_network(v, strict=False)
    except ValueError:
        raise RollError('„%s“ ist keine IP-Adresse%s.' % (v[:60], '' if k == 'feed_free' else ' und kein Netz')) from None
    if n.num_addresses > (256 if n.version == 4 else 2 ** 64):
        raise RollError('Das Netz %s ist zu groß. Erlaubt ist höchstens /24.' % n)
    if any(n.version == p.version and n.subnet_of(p) for p in LOCAL):
        raise RollError('%s ist eine Adresse aus einem Heimnetz. Gemeinsam sperren lassen sich nur Adressen im Internet.' % v[:60])
    return str(n.network_address) if n.num_addresses == 1 else str(n)


LOCAL = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8', 'fc00::/7', 'fe80::/10')]


# ---------------------------------------------------------------- what a firewall says
def _strs(v, n=2000):
    return [re.sub(r'[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]', ' ', x)[:260] for x in v[:n] if isinstance(x, str)] if isinstance(v, list) else []


def clean_lists(d):
    d = d if isinstance(d, dict) else {}
    out = {k: _strs(d.get(k), 10000) if d.get(k) is not None else None for k in SETS}
    out['feeds'] = [f for f in FEEDS if f in (d.get('feeds') if isinstance(d.get('feeds'), list) else [])]
    for k in ('mine', 'part'):
        x = d.get(k) if isinstance(d.get(k), dict) else {}
        out[k] = {s: _strs(x[s]) for s in SETS if x.get(s)}
    return out


def clean_plan(p):
    p = p if isinstance(p, dict) else {}
    side = lambda x: {s: _strs(x[s]) for s in SETS if x.get(s)} if isinstance(x, dict) else {}                      # noqa: E731
    return {'base': p['base'] if RE_HEX64.fullmatch(str(p.get('base'))) else '', 'err': str(p['err']) if RE_CODE.fullmatch(str(p.get('err'))) else '', 'add': side(p.get('add')), 'del': side(p.get('del')),
            'on': [f for f in FEEDS if f in _strs(p.get('on'))], 'off': [f for f in FEEDS if f in _strs(p.get('off'))], 'no': clean_no(p.get('no'))}


def clean_no(v):
    return [[x[0], _strs([x[1]])[0] if isinstance(x[1], str) else '', x[2]] for x in (v[:200] if isinstance(v, list) else [])
            if isinstance(x, list) and len(x) == 3 and x[0] in SETS and isinstance(x[2], str) and RE_CODE.fullmatch(x[2])]


class Rollout:
    def __init__(self, fleet):
        self.fleet, self.clock, self.lock = fleet, fleet.clock, fleet.lock
        self.path = os.path.join(fleet.dir, 'lists.json')
        try:
            with open(self.path, encoding='utf-8') as f:
                self.d = json.load(f)
            self.d['areas'], self.d['fw']                       # noqa: B018 - must be there
        except FileNotFoundError:
            self.d = {}
        except (ValueError, KeyError, TypeError):
            log.error('%s ist nicht lesbar und liegt jetzt als lists.json.defekt daneben', self.path)
            os.replace(self.path, self.path + '.defekt')
            self.d = {}
        self.d.setdefault('areas', {})
        self.d.setdefault('fw', {})
        self.d.setdefault('key', None)
        self.d.setdefault('seq', 0)
        fleet.rollout = self
        self.main = self.ways = self.edits = self.areas = None                 # the Main profile (mains.py) and the ways through the tunnel (ways.py), single rules and objects (edits.py), every other area (areas.py): the same key, the same jobs, own pages

    def _others(self):
        return [o for o in (self.main, self.ways, self.edits, self.areas) if o]

    def wants(self, fid):
        """is there something this firewall has not fetched yet?"""
        r = (self.d['areas'].get((self.fleet.d.get(fid) or {}).get('area')) or {}).get('round')
        e = r['fw'].get(fid) if r and not r.get('end') else None
        p = (self.d['fw'].get(fid) or {}).get('proposal')
        if any(o.wants(fid) for o in self._others()):
            return True
        return bool(e and (e['s'] == 'check' or (e['s'] == 'queued' and not e.get('sent')))) or bool(p and not (e and e.get('job') == p and e['s'] == 'asked') and not any(o.asked(fid, p) for o in self._others()))

    def save(self):
        self._write()
        for fid in list(self.fleet.bells):                     # whatever changed: who is concerned is told now, not with its next minute
            if self.wants(fid):
                self.fleet.ring(fid)

    def _write(self):
        tmp = self.path + '.tmp'
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
            json.dump(self.d, f, separators=(',', ':'), ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def _area(self, a):
        if a not in AREAS:
            raise RollError('Ungültige Auswahl.')
        return self.d['areas'].setdefault(a, {'draft': empty(), 'goal': empty(), 'round': None, 'hist': []})

    # ---------------------------------------------------------------- the release password
    @staticmethod
    def _kdf(password, salt):
        return Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(password.encode())

    def password(self, new, old=None):
        """set it, or change it: with the old one the key stays, without it a new key is made and every firewall has to agree again"""
        new = str(new or '')
        if len(new) < 10:
            raise RollError('Das Freigabe-Passwort braucht mindestens 10 Zeichen.')
        with self.lock:
            if any(self._running(a) for a in self.d['areas']) or any(o.busy() for o in self._others()):
                raise RollError('Gerade wird noch etwas verteilt. Warte, bis das fertig ist.')
            others = {}
            if self.d['key'] and old is not None:
                priv, others = self._open(old), self.d['key'].get('users') or {}
            else:                                              # a new key: the boxes of the others hold the old one, they need a new release code
                priv = Ed25519PrivateKey.generate()
            pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
            self.d['key'] = dict(self._box(priv, new), pub=pub, users=others)
            self.save()
            for fid in list(self.fleet.bells):                 # every firewall shows the new key as something to agree to
                self.fleet.ring(fid)

    def _box(self, priv, password):
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        raw = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        return {'salt': salt.hex(), 'nonce': nonce.hex(), 'box': AESGCM(self._kdf(password, salt)).encrypt(nonce, raw, DOMAIN).hex()}

    def grant(self, uid, password, code):
        """the owner lets another user release: a box that opens with this one-time code"""
        with self.lock:
            priv = self._open(password)
            self.d['key'].setdefault('users', {})[uid] = dict(self._box(priv, code), until=int(self.clock()) + JOB_TTL)
            self.save()

    def revoke(self, uid):
        with self.lock:
            if self.d['key'] and (self.d['key'].get('users') or {}).pop(uid, None):
                self.save()

    def own_password(self, uid, old, new):
        """a user's own release password; old = the release code or the password so far"""
        new = str(new or '')
        if len(new) < 10:
            raise RollError('Das Freigabe-Passwort braucht mindestens 10 Zeichen.')
        if new == str(old or ''):
            raise RollError('Nimm ein neues Passwort.')
        with self.lock:
            priv = self._open(old, uid, first=True)
            self.d['key']['users'][uid] = self._box(priv, new)
            self.save()

    def has_key(self, uid=None):
        """'' = none, 'code' = the release code is waiting, 'own' = may release"""
        k = self.d['key']
        if uid is None:
            return 'own' if k else ''
        b = ((k or {}).get('users') or {}).get(uid)
        return '' if not b or b.get('until', self.clock() + 1) < self.clock() else 'code' if b.get('until') else 'own'

    def _open(self, password, uid=None, first=False):
        k = self.d['key']
        if not k:
            raise RollError('Lege zuerst ein Freigabe-Passwort fest.')
        if uid:
            has = self.has_key(uid)
            if not has:
                raise RollError('Dir fehlt noch ein Freigabe-Code. Den gibt dir der Inhaber.')
            if has == 'code' and not first:
                raise RollError('Lege zuerst dein eigenes Freigabe-Passwort fest, unter System › Mein Zugang.')
            k = k['users'][uid]
        try:
            raw = AESGCM(self._kdf(str(password or ''), bytes.fromhex(k['salt']))).decrypt(bytes.fromhex(k['nonce']), bytes.fromhex(k['box']), DOMAIN)
        except InvalidTag:
            raise WrongPassword('Das Freigabe-Passwort stimmt nicht.') from None
        return Ed25519PrivateKey.from_private_bytes(raw)

    # ---------------------------------------------------------------- the lists
    def edit(self, area, k, op, value, note=''):
        """add or remove entries (several: one per line)"""
        if k not in SETS or op not in ('add', 'del'):
            raise RollError('Ungültige Auswahl.')
        vals = [x.strip() for x in str(value or '').splitlines() if x.strip()]
        if not vals:
            raise RollError('Trage zuerst etwas ein.')
        with self.lock:
            s = self._area(area)['draft']
            new = list(s[k])
            for v in vals:
                e = entry(k, v) if op == 'add' else v
                if op == 'del':
                    new = [x for x in new if x != e]
                elif e not in new:
                    new.append(e)
                if k == 'addr' and op == 'add' and str(note or '').strip():
                    s['notes'][e] = _strs([str(note).strip()])[0][:80]
            if len(new) > MAX[k]:
                raise RollError('Mehr als %d Einträge sind in dieser Liste nicht möglich.' % MAX[k])
            other = {'web_block': 'web_allow', 'web_allow': 'web_block'}.get(k)
            both = [x for x in new if other and x in s[other]] if op == 'add' else []
            if both:
                raise RollError('„%s“ steht schon in der anderen Liste. Nimm es dort zuerst heraus.' % both[0][:60])
            s[k] = new
            s['notes'] = {e: n for e, n in s['notes'].items() if e in s['addr']}
            self.save()

    def feeds(self, area, value):
        if value is not None and (not isinstance(value, list) or any(f not in FEEDS for f in value)):
            raise RollError('Ungültige Auswahl.')
        with self.lock:
            self._area(area)['draft']['feeds'] = None if value is None else [f for f in FEEDS if f in value]
            self.save()

    def draft(self, area, which):
        """the draft becomes what was given out last, or an older state again"""
        with self.lock:
            a = self._area(area)
            if which == 'goal':
                a['draft'] = copy.deepcopy(a['goal'])
            else:
                h = next((h for h in a['hist'] if h['id'] == which), None)
                if not h:
                    raise RollError('Diesen Stand gibt es nicht mehr.')
                a['draft'] = copy.deepcopy(h['set'])
            self.save()

    def local(self, fid, k, v, what):
        """an entry only this firewall has, or misses: take it for all, remove it there with the next round, or leave it as an exception"""
        with self.lock:
            f, x = self.fleet.d.get(str(fid)), self.d['fw'].get(str(fid))
            if not f or not x or k not in SETS or what not in ('take', 'drop', 'skip', 'none'):
                raise RollError('Ungültige Auswahl.')
            v = str(v)
            for y in ('drop', 'skip'):
                x.setdefault(y, {}).setdefault(k, [])
                x[y][k] = [e for e in x[y][k] if e != v] + ([v] if what == y else [])
            self.save()
        if what == 'take':
            self.edit(f['area'], k, 'add', v)

    # ---------------------------------------------------------------- a round
    def _may(self, fid, area='lists'):
        """None = this firewall takes changes of this area (fleet.SCOPES), else a code the page explains"""
        f, x = self.fleet.d.get(fid) or {}, self.d['fw'].get(fid)
        if f.get('state') != 'active':
            return 'off'
        may = allowed(f.get('report') or {})
        if not opens(may, area):
            return 'area' if may else 'view'               # area: it allows something, only not this
        if not x or (area == 'lists' and not x.get('base')):
            return 'wait'
        if not self.d['key'] or x.get('pub') != self.d['key']['pub']:
            return 'key'
        return None

    def may_or_old(self, fid, area):
        """_may() for the page, and 'plugin' when the SC Deck there is too old for this area"""
        c = self._may(fid, area)
        return 'plugin' if c in (None, 'area') and area not in ((self.fleet.d[fid].get('report') or {}).get('can') or []) else c

    def waits(self, fid):
        """is a round of lists, a way or a single change still on its way to this firewall?"""
        if any(o.busy(fid) for o in (self.ways, self.edits, self.areas) if o):
            return True
        r = (self.d['areas'].get((self.fleet.d.get(fid) or {}).get('area')) or {}).get('round')
        return bool(r) and not r.get('end') and bool(r.get('first')) and (r['fw'].get(fid) or {}).get('s') in ('queued', 'trial', 'asked', 'held')

    def _running(self, area):
        r = self.d['areas'].get(area, {}).get('round')
        return bool(r) and not r.get('end') and any(x['s'] in ('queued', 'trial', 'asked') for x in r['fw'].values())

    def check(self, area, ids):
        with self.lock:
            a = self._area(area)
            if self._running(area):
                raise RollError('Gerade wird noch etwas verteilt. Warte, bis das fertig ist, oder brich es ab.')
            ids = [i for i in dict.fromkeys(map(str, ids if isinstance(ids, list) else [])) if (self.fleet.d.get(i) or {}).get('area') == area and not self._may(i)]
            if not ids:
                raise RollError('Wähle mindestens eine Firewall, die Änderungen annimmt.')
            a['round'] = {'id': secrets.token_hex(8), 'kind': 'set', 't': int(self.clock()), 'set': copy.deepcopy(a['draft']), 'fw': {i: {'s': 'check'} for i in ids}}
            self.save()

    def job(self, priv, fid, body):
        """one signed job for one firewall"""
        self.d['seq'] = max(self.d['seq'] + 1, int(self.clock() * 1000))
        jid = secrets.token_hex(8)
        p = json.dumps(dict(body, id=jid, fw=fid, seq=self.d['seq'], until=int(self.clock()) + JOB_TTL), separators=(',', ':'), ensure_ascii=False)
        return {'job': jid, 'until': int(self.clock()) + JOB_TTL, 'msg': {'id': jid, 'p': p, 's': priv.sign(DOMAIN + p.encode()).hex()}}

    def _sign(self, priv, fid, r, body):
        r['fw'][fid].update(self.job(priv, fid, body))

    def release(self, area, password, ids, first, uid=None):
        """sign one job for every chosen firewall; only the first may go"""
        with self.lock:
            a = self._area(area)
            r = a['round']
            if not r or r.get('end') or r['kind'] != 'set' or r.get('first'):
                raise RollError('Vergleiche zuerst.')
            if r['set'] != a['draft']:
                raise RollError('Die Listen haben sich seit dem Vergleich geändert. Vergleiche noch einmal.')
            ids = [i for i in map(str, ids if isinstance(ids, list) else []) if (r['fw'].get(i) or {}).get('s') == 'checked' and not r['fw'][i]['plan']['err'] and not self._may(i)]
            if not ids or str(first) not in ids:
                raise RollError('Wähle die Firewall, die zuerst an der Reihe ist.')
            if any(o.busy(i) for i in ids for o in self._others()):
                raise RollError('Auf einer dieser Firewalls läuft gerade eine andere Änderung. Warte, bis sie fertig ist.')
            priv = self._open(password, uid)
            r['fw'] = {i: r['fw'][i] for i in ids}
            for i in ids:
                x = self.d['fw'][i]
                self._sign(priv, i, r, {'do': 'set', 'base': r['fw'][i]['plan']['base'], 'set': r['set'], 'skip': x.get('skip') or {}, 'drop': x.get('drop') or {}})
                r['fw'][i]['s'] = 'queued' if i == str(first) else 'held'
            r.update(first=str(first), go=int(self.clock()), before=copy.deepcopy(a['goal']))
            self.save()

    def rest(self, area):
        with self.lock:
            r = self._area(area)['round']
            if not r or r.get('end') or not r.get('first') or any(x['s'] in ('queued', 'trial', 'asked') for x in r['fw'].values()):
                raise RollError('Das geht gerade nicht.')
            for x in r['fw'].values():
                if x['s'] == 'held':
                    x['s'] = 'queued'
            r.pop('stop', None)
            self.save()

    def cancel(self, area):
        """nothing goes out any more; what is done stays. A proposal nobody has answered is withdrawn, a firewall that has gone silent is not waited
        for (when it took the change after all, the comparison shows it); a change on trial comes to its own end"""
        with self.lock:
            a = self._area(area)
            r = a['round']
            if not r or r.get('end'):
                return
            if not r.get('first'):
                a['round'] = None
            else:
                for i, x in r['fw'].items():
                    quiet = self.clock() - (self.fleet.d.get(i) or {}).get('t', 0) > QUIET
                    if x['s'] in ('held', 'asked') or (x['s'] == 'queued' and (quiet or not x.get('sent'))) or (x['s'] == 'trial' and quiet):
                        x.update(s='out')
                        x.pop('msg', None)
                self._finish(area)
            self.save()

    def undo(self, area, password, ids, uid=None):
        """the last round back, on all or some: every firewall has kept its own way back for a day"""
        with self.lock:
            a = self._area(area)
            r = a['round']
            if not r or not r.get('end') or r['kind'] != 'set':
                raise RollError('Es gibt nichts zurückzunehmen.')
            ids = [i for i in map(str, ids if isinstance(ids, list) else []) if self.can_undo(r, i) and not self._may(i)]
            if not ids:
                raise RollError('Diese Änderung lässt sich dort nicht mehr zurücknehmen. Stelle stattdessen einen früheren Stand her.')
            priv = self._open(password, uid)
            n = {'id': secrets.token_hex(8), 'kind': 'undo', 't': int(self.clock()), 'go': int(self.clock()), 'set': r['before'], 'first': ids[0], 'fw': {i: {'s': 'queued'} for i in ids},
                 'all': all(i in ids for i, x in r['fw'].items() if x['s'] == 'ok')}
            for i in ids:
                self._sign(priv, i, n, {'do': 'undo', 'job': r['fw'][i]['job']})
            a['round'] = n
            self.save()

    def can_undo(self, r, i):
        x = r['fw'].get(i) or {}
        return x.get('s') == 'ok' and bool(x.get('job')) and (self.d['fw'].get(i) or {}).get('undo') == x['job']

    def _finish(self, area):
        """the round is over when nobody is waiting: what was given out is the common state from now on"""
        a = self.d['areas'][area]
        r = a['round']
        st = [x['s'] for x in r['fw'].values()]
        if not r.get('first') or any(s in OPEN for s in st):     # not released yet, or somebody is still at it
            return
        r['end'] = int(self.clock())
        good = sum(s == 'ok' for s in st)
        if r['kind'] == 'undo':
            if good and r['all']:
                if a['draft'] == a['goal']:
                    a['draft'] = copy.deepcopy(r['set'])
                a['goal'] = copy.deepcopy(r['set'])
        elif good:
            for i, x in r['fw'].items():
                if x['s'] == 'ok' and i in self.d['fw']:
                    self.d['fw'][i]['drop'] = {}
        if good:
            a['hist'] = [{'id': r['id'], 't': r['end'], 'kind': r['kind'], 'n': good, 'set': copy.deepcopy(a['goal'])}] + a['hist'][:HIST - 1]

    # ---------------------------------------------------------------- the firewall's side: called with every report (fleet.py), under the lock
    def exchange(self, fid, f, said):
        """-> what goes into the answer. said = the part "lists" of the report, None: only looking, or a plugin before 2.2"""
        self._expire()
        key = self.d['key']
        out = {'pub': key['pub']} if key else {}
        if not isinstance(said, dict):
            if fid in self.d['fw'] and not allowed(f.get('report') or {}):
                self.d['fw'].pop(fid)
                for o in self._others():
                    o.gone(fid)
                self._drop_out(fid, f['area'])
                self.save()
            return out
        x = self.d['fw'].setdefault(fid, {})
        was = json.dumps(x, sort_keys=True)
        b = str(said.get('base')) if RE_HEX64.fullmatch(str(said.get('base'))) else ''
        if isinstance(said.get('lists'), dict):
            x.update(base=b, lists=clean_lists(said['lists']))
        elif 'lists' in said:
            x.update(base=b, lists=None)                         # too long to send
        elif 'lists' not in allowed(f.get('report') or {}):
            x.update(base='', lists=None)                        # not allowed any more: the app forgets them
        elif x.get('base') != b:
            out['need'] = True
        for k in ('undo', 'trial', 'proposal'):
            x[k] = str(said[k]) if RE_ID.fullmatch(str(said.get(k))) else None
        x['pub'] = str(said['pub']) if RE_HEX64.fullmatch(str(said.get('pub'))) else None
        changed = was != json.dumps(x, sort_keys=True)
        a = self.d['areas'].get(f['area']) or {}
        r = a.get('round')
        e = r['fw'].get(fid) if r and not r.get('end') else None
        if e:
            changed |= self._hear(f['area'], r, e, said)
            if e['s'] == 'check':
                out['job'] = {'check': {'id': r['id'], 'set': r['set'], 'skip': x.get('skip') or {}, 'drop': x.get('drop') or {}}}
            elif e['s'] == 'queued':
                out['job'] = e['msg']
                changed |= not e.get('sent')
                e['sent'] = True
            if e['s'] == 'trial':                                # until it holds; everything else reaches the firewall over its open call
                out['stay'] = True
        may = allowed(f.get('report') or {})
        for o in self._others():
            if opens(may, o.AREA):
                o.exchange(fid, said, out)
            else:
                o.gone(fid)                                      # nothing of an area the firewall does not allow waits or stays
        if x['proposal'] and not (e and e.get('job') == x['proposal'] and e['s'] == 'asked') and not any(o.asked(fid, x['proposal']) for o in self._others()):
            out['void'] = x['proposal']                          # withdrawn, or of a round that is long over
        if changed:
            self.save()
        return out

    def _hear(self, area, r, e, said):
        """what the firewall says about its part of the round -> changed?"""
        was = e['s']
        c, d = said.get('checked'), said.get('done')
        if e['s'] == 'check' and isinstance(c, dict) and c.get('id') == r['id']:
            e.update(s='checked', plan=clean_plan(c))
        elif e.get('job') and isinstance(d, dict) and d.get('id') == e['job'] and e['s'] in ('queued', 'trial', 'asked'):
            s = d.get('s') if d.get('s') in ('ok', 'back', 'refused') else 'refused'
            e.update(s=s, why=_strs([d.get('why')])[0] if isinstance(d.get('why'), str) else '', no=clean_no(d.get('no')), at=int(self.clock()))
            e.pop('msg', None)
        elif e.get('job') and said.get('trial') == e['job']:
            e['s'] = 'trial'
        elif e.get('job') and said.get('proposal') == e['job']:
            e['s'] = 'asked'
        if e['s'] == was:
            return False
        if e['s'] in FAIL:
            r['stop'] = True
            for x in r['fw'].values():
                if x['s'] == 'queued' and not x.get('sent') and r['kind'] == 'set':
                    x['s'] = 'held'
        if e['s'] == 'ok' and r['kind'] == 'set':
            fid = next(i for i, y in r['fw'].items() if y is e)
            self.d['fw'][fid]['cant'] = e['no']                  # the comparison does not ask for these again and again
            self.d['areas'][area]['goal'] = copy.deepcopy(r['set'])
        self._finish(area)
        return True

    def _expire(self):
        """a job nobody came for within a week"""
        for area, a in self.d['areas'].items():
            r = a.get('round')
            old = [e for e in r['fw'].values() if e['s'] in ('queued', 'trial', 'asked') and e.get('until', 0) < self.clock()] if r and not r.get('end') else []
            for e in old:
                e.update(s='late')
                e.pop('msg', None)
            if old:
                r['stop'] = True
                self._finish(area)
                self.save()

    def _drop_out(self, fid, area):
        r = (self.d['areas'].get(area) or {}).get('round')
        if r and not r.get('end') and fid in r['fw'] and r['fw'][fid]['s'] in OPEN:
            r['fw'][fid].update(s='cant')
            r['fw'][fid].pop('msg', None)
            if r.get('first'):
                r['stop'] = True
                self._finish(area)

    def gone(self, fid, area):
        """removed, uncoupled or moved to another area (fleet.py, under the lock)"""
        self.d['fw'].pop(fid, None)
        for o in self._others():
            o.gone(fid)
        self._drop_out(fid, area)
        self.save()

    # ---------------------------------------------------------------- for the page
    def compare(self, fid, area):
        """this firewall against what was given out last: what is missing here, what only this one has"""
        x, goal = self.d['fw'].get(fid) or {}, self.d['areas'][area]['goal'] if area in self.d['areas'] else empty()
        L = x.get('lists')
        if not L:
            return None
        skip, miss, more, kept, cant = x.get('skip') or {}, [], [], [], {(k, e): c for k, e, c in x.get('cant') or []}
        for k in SETS:
            have = L.get(k)
            if have is None:
                miss += [[k, e, 'noprofile'] for e in goal[k][:1]]
                continue
            miss += [[k, e, cant.get((k, e), '')] for e in goal[k] if e not in have and e not in skip.get(k, [])]
            more += [[k, e, 'drop' if e in (x.get('drop') or {}).get(k, []) else ''] for e in have + L.get('part', {}).get(k, []) if e not in goal[k]]
            kept += [[k, e, ''] for e in skip.get(k, []) if e in goal[k]]
        fd = None if goal['feeds'] is None or goal['feeds'] == L['feeds'] else {'want': goal['feeds'], 'is': L['feeds']}
        return {'miss': miss[:500], 'more': more[:500], 'kept': kept, 'feeds': fd, 'n': [sum(not c for _k, _e, c in miss), len(more), len(miss)]}

    def public(self):
        with self.lock:
            self._expire()
            out = {}
            for a in AREAS:
                if not any(f['area'] == a for f in self.fleet.d.values()) and a not in self.d['areas']:
                    continue
                x = self._area(a)
                r = x['round']
                if r:
                    r = dict(r, fw={i: dict({k: v for k, v in e.items() if k != 'msg'}, undo=bool(r.get('end')) and r['kind'] == 'set' and self.can_undo(r, i)) for i, e in r['fw'].items()})
                    r.pop('before', None)
                    r.pop('set', None)
                    r['same'] = (x['round']['set'] == x['draft'])
                out[a] = {'draft': x['draft'], 'goal': x['goal'], 'round': r, 'hist': [{k: h[k] for k in ('id', 't', 'kind', 'n')} for h in x['hist']],
                          'fw': {i: {'may': self._may(i), 'cmp': self.compare(i, a)} for i, f in self.fleet.d.items() if f['area'] == a}}
            return {'areas': out, 'key': bool(self.d['key'])}


class WrongPassword(RollError):
    pass
