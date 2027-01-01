# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Who may use the SC Manager, and for what. One file (users.json) and one log (protokoll.jsonl) in the data folder.

  owner      always there and may do everything. The password is UI_PASSWORD of the container: whoever runs the container can always get in.
             The second factor is offered; when the phone is lost, a rescue code helps, or UI_RESET_2FA=1 for one start
  others     made by the owner with a start code (7 days). With it they choose their own password and set up the second factor; before both are
             done, nothing else answers
  rights     home   the firewall S.A.R.A.H. looks at: incidents, monitor, protection, S.A.R.A.H. (1 look, 2 act)
             own, family, client   all firewalls of an area (1 look, 2 prepare, 3 release)
             fw     single firewalls on top of that. Rights only add up, nothing takes away
  release    a right alone is not enough: every user who may release opens the signing key with a password of their own (rollout.py)
Rights are read with every request: taking one away works at once. A session ends when the password, the second factor or the user goes."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import threading
import time
import unicodedata
import urllib.parse

AREAS = ('own', 'family', 'client')
LOOK, PREPARE, RELEASE = 1, 2, 3
CODE_TTL, PENDING_TTL = 7 * 86400, 900
ALPHA = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'                    # nothing that looks alike
RE_FID = re.compile(r'[0-9a-f]{6,32}')
LOG_MAX = 5000


class UserError(Exception):
    """a message for the person (German)"""


def make_code(groups=4):
    return '-'.join(''.join(secrets.choice(ALPHA) for _ in range(4)) for _ in range(groups))


def norm(code):
    return re.sub(r'[^A-Z0-9]', '', str(code or '').upper())


def _hash(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    return {'salt': salt.hex(), 'h': hashlib.scrypt(str(pw).encode(), salt=salt, n=2 ** 14, r=8, p=1).hex()}


def _same(pw, d):
    return hmac.compare_digest(_hash(pw, bytes.fromhex(d['salt']))['h'], d['h'])


DUMMY = _hash('niemand')                                     # an unknown name takes as long as a known one


def totp(secret, step):
    """RFC 6238: SHA-1, 30 seconds, 6 digits - what every authenticator app speaks"""
    h = hmac.new(base64.b32decode(secret), struct.pack('>Q', step), hashlib.sha1).digest()
    o = h[-1] & 15
    return '%06d' % ((struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000)


def clean_rights(r):
    r = r if isinstance(r, dict) else {}

    def lvl(v, top):
        if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= top:
            raise UserError('Ungültige Auswahl.')
        return v
    fw = r.get('fw') or {}
    if not isinstance(fw, dict) or len(fw) > 200 or any(not RE_FID.fullmatch(str(k)) for k in fw):
        raise UserError('Ungültige Auswahl.')
    return dict({a: lvl(r.get(a, 0), 3) for a in AREAS}, home=lvl(r.get('home', 0), 2), fw={k: lvl(v, 3) for k, v in fw.items() if v})


class Users:
    def __init__(self, folder, owner_pw, reset=False, clock=time.time):
        self.path, self.logpath, self.clock = os.path.join(folder, 'users.json'), os.path.join(folder, 'protokoll.jsonl'), clock
        self.lock, self.pending = threading.RLock(), {}
        try:
            with open(self.path, encoding='utf-8') as f:
                self.d = json.load(f)
            self.d['owner'], self.d['users']                 # noqa: B018 - must be there
        except FileNotFoundError:
            self.d = {'owner': {'name': 'Inhaber', 'gen': 1}, 'users': {}}
        # an unreadable file is no reason to forget who has rights and a second factor: the start stops and says so (json error)
        self._owner_pw = _hash(owner_pw)
        self._mark = hashlib.sha256(b'gen\0' + owner_pw.encode()).hexdigest()[:12]      # another UI_PASSWORD ends the owner's sessions
        if reset and self.d['owner'].get('totp'):
            self._drop_second(self.d['owner'])
            self._save()
            self.log(None, 'Zweiter Faktor des Inhabers über UI_RESET_2FA zurückgesetzt')

    def _save(self):
        tmp = self.path + '.tmp'
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
            json.dump(self.d, f, separators=(',', ':'), ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    # ---------------------------------------------------------------- finding somebody
    def _raw(self, uid):
        return self.d['owner'] if uid == 'owner' else self.d['users'].get(uid)

    def _find(self, name):
        """an empty name is the owner: the login before 1.15 had no name"""
        n = self._key(name)
        if not n or n == self._key(self.d['owner']['name']):
            return 'owner'
        return next((i for i, u in self.d['users'].items() if self._key(u['name']) == n), None)

    @staticmethod
    def _key(name):
        return ' '.join(unicodedata.normalize('NFKC', str(name or '')).split()).casefold()

    def _gen(self, uid, u):
        return '%s.%s' % (u['gen'], self._mark if uid == 'owner' else '')

    def view(self, uid):
        """what the rest of the app works with; None = no such user"""
        u = self._raw(uid)
        if not u:
            return None
        own = uid == 'owner'
        return {'id': uid, 'name': u['name'], 'owner': own, 'rights': None if own else u['rights'], 'second': bool(u.get('totp')), 'rescue': len(u.get('rescue') or []),
                'setup': '' if own else 'password' if not u.get('pw') else 'second' if not u.get('totp') else ''}

    def session(self, s):
        """the user of this session cookie, or None: gone, or the password or the second factor has changed since"""
        with self.lock:
            uid = s.get('u')
            u = self._raw(uid) if isinstance(uid, str) else None
            return self.view(uid) if u and s.get('g') == self._gen(uid, u) else None

    def cookie(self, uid):
        with self.lock:
            return {'u': uid, 'g': self._gen(uid, self._raw(uid))}

    # ---------------------------------------------------------------- login
    def password_ok(self, uid, pw):
        u = self._raw(uid) if uid else None
        d = self._owner_pw if uid == 'owner' else (u or {}).get('pw')
        ok = _same(str(pw or ''), d or DUMMY)
        return ok and bool(d)

    def start_ok(self, uid, code):
        """the start code of a user who has no password yet"""
        c = (self._raw(uid) or {}).get('code') if uid and uid != 'owner' else None
        return bool(c) and c['until'] > self.clock() and _same(norm(code), c)

    def second_ok(self, uid, code):
        """the six digits (each only once) or a rescue code (gone afterwards)"""
        code = str(code or '')
        with self.lock:
            u = self._raw(uid)
            t = u.get('totp')
            digits = re.sub(r'\s', '', code)
            if re.fullmatch(r'\d{6}', digits):
                now = int(self.clock()) // 30
                for step in (now, now - 1, now + 1):
                    if step > t.get('last', 0) and hmac.compare_digest(totp(t['secret'], step), digits):
                        t['last'] = step
                        self._save()
                        return True
                return False
            h = hashlib.sha256(norm(code).encode()).hexdigest()
            if norm(code) and h in (u.get('rescue') or []):
                u['rescue'].remove(h)
                self._save()
                return True
        return False

    def login(self, name, pw, code=''):
        """-> (user id or None, what is missing: '' / 'wrong' / 'code' / 'badcode')"""
        uid = self._find(name)
        u = self._raw(uid) if uid else None
        if u and uid != 'owner' and not u.get('pw'):
            return (uid, '') if self.start_ok(uid, pw) else (None, 'wrong')
        if not self.password_ok(uid, pw):
            return None, 'wrong'
        if u.get('totp'):
            if not str(code or '').strip():
                return uid, 'code'
            if not self.second_ok(uid, code):
                return uid, 'badcode'
        with self.lock:
            u['seen'] = int(self.clock())
            self._save()
        return uid, ''

    # ---------------------------------------------------------------- one's own account
    def set_password(self, uid, new, old=None):
        """a user's own password; with the start code still open it is the first one"""
        new = str(new or '')
        if uid == 'owner':
            raise UserError('Das Passwort des Inhabers steht in den Einstellungen des Containers (UI_PASSWORD).')
        if len(new) < 10:
            raise UserError('Das Passwort braucht mindestens 10 Zeichen.')
        with self.lock:
            u = self._raw(uid)
            if u.get('pw') and not self.password_ok(uid, old):
                raise WrongLogin('Das bisherige Passwort stimmt nicht.')
            if self._key(new) == self._key(u['name']) or (u.get('code') and _same(norm(new), u['code'])):
                raise UserError('Nimm ein anderes Passwort, nicht deinen Namen und nicht den Startcode.')
            u['pw'] = _hash(new)
            u.pop('code', None)
            u['gen'] += 1
            self._save()

    def second_start(self, uid):
        """a new secret, kept in memory until the first code proves that the app has it"""
        with self.lock:
            u = self._raw(uid)
            if u.get('totp'):
                raise UserError('Der zweite Faktor ist schon eingerichtet.')
            sec = base64.b32encode(secrets.token_bytes(20)).decode()
            self.pending[uid] = {'secret': sec, 'until': self.clock() + PENDING_TTL}
            uri = 'otpauth://totp/%s?secret=%s&issuer=%s' % (urllib.parse.quote('SC Manager:' + u['name']), sec, urllib.parse.quote('SC Manager'))
        import segno
        m = [list(r) for r in segno.make(uri, error='m', micro=False).matrix]
        path = ''.join('M%d %dh1v1h-1z' % (x, y) for y, r in enumerate(m) for x, v in enumerate(r) if v)
        return {'secret': sec, 'uri': uri, 'qr': {'n': len(m), 'path': path}}

    def second_on(self, uid, code):
        with self.lock:
            p = self.pending.get(uid)
            if not p or p['until'] < self.clock():
                raise UserError('Das hat zu lange gedauert. Fang noch einmal von vorn an.')
            now, digits = int(self.clock()) // 30, re.sub(r'\s', '', str(code or ''))
            step = next((s for s in (now, now - 1, now + 1) if hmac.compare_digest(totp(p['secret'], s), digits)), None)
            if step is None:
                raise WrongLogin('Der Code stimmt nicht. Prüfe, ob die Uhrzeit auf dem Handy automatisch gestellt wird.')
            u = self._raw(uid)
            u['totp'] = {'secret': p['secret'], 'last': step}
            u['gen'] += 1
            u['seen'] = now * 30                               # a new user is in now
            self.pending.pop(uid)
            return self._rescue(u)

    def _rescue(self, u):
        codes = [make_code(3) for _ in range(8)]
        u['rescue'] = [hashlib.sha256(norm(c).encode()).hexdigest() for c in codes]
        self._save()
        return codes

    def new_rescue(self, uid):
        with self.lock:
            u = self._raw(uid)
            if not u.get('totp'):
                raise UserError('Richte zuerst den zweiten Faktor ein.')
            return self._rescue(u)

    @staticmethod
    def _drop_second(u):
        u.pop('totp', None)
        u.pop('rescue', None)
        u['gen'] += 1

    def second_off(self, uid):
        if uid != 'owner':
            raise UserError('Der zweite Faktor ist für alle außer dem Inhaber Pflicht.')
        with self.lock:
            self._drop_second(self._raw(uid))
            self._save()

    # ---------------------------------------------------------------- the owner's page
    def _name(self, name, but=None):
        name = ' '.join(re.sub(r'[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]', ' ', str(name or '')).split())[:40]
        if not name:
            raise UserError('Gib einen Namen ein.')
        if self._find(name) not in (None, but):
            raise UserError('Diesen Namen gibt es schon.')
        return name

    def _other(self, uid):
        u = self.d['users'].get(str(uid))
        if not u:
            raise UserError('Diesen Benutzer gibt es nicht mehr.')
        return u

    def _start(self, u):
        code = make_code()
        u['code'] = dict(_hash(norm(code)), until=int(self.clock() + CODE_TTL))
        return {'code': code, 'until': u['code']['until']}

    def add(self, name, rights):
        with self.lock:
            if len(self.d['users']) >= 50:
                raise UserError('Mehr als 50 Benutzer sind nicht möglich.')
            uid, u = secrets.token_hex(8), {'name': self._name(name), 'rights': clean_rights(rights), 'gen': 1, 't': int(self.clock())}
            r = self._start(u)
            self.d['users'][uid] = u
            self._save()
            return dict(r, id=uid)

    def change(self, uid, name, rights):
        with self.lock:
            if uid == 'owner':
                self.d['owner']['name'] = self._name(name, but='owner')
            else:
                u = self._other(uid)
                u.update(name=self._name(name, but=uid), rights=clean_rights(rights))
            self._save()

    def restart(self, uid):
        """password or phone lost: everything secret is thrown away, a new start code"""
        with self.lock:
            u = self._other(uid)
            u.pop('pw', None)
            self._drop_second(u)
            r = self._start(u)
            self._save()
            return r

    def remove(self, uid):
        with self.lock:
            self._other(uid)
            self.d['users'].pop(uid)
            self.pending.pop(uid, None)
            self._save()

    def forget_fw(self, fid):
        """a firewall was removed: single rights for it go too"""
        with self.lock:
            hit = [u for u in self.d['users'].values() if u['rights']['fw'].pop(fid, None)]
            if hit:
                self._save()

    def list(self):
        with self.lock:
            out = [dict(self.view(i), seen=u.get('seen'), code_until=(u.get('code') or {}).get('until')) for i, u in self.d['users'].items()]
            o = dict(self.view('owner'), seen=self.d['owner'].get('seen'))
        return [o] + sorted(out, key=lambda x: self._key(x['name']))

    # ---------------------------------------------------------------- who did what
    def log(self, user, what, detail='', ip='', bad=False):
        e = {'t': int(self.clock()), 'u': (user or {}).get('id', ''), 'n': (user or {}).get('name', ''), 'w': what, 'd': str(detail)[:300], 'ip': ip}
        if bad:
            e['bad'] = 1
        with self.lock:
            fd = os.open(self.logpath, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, 'a', encoding='utf-8') as f:
                f.write(json.dumps(e, separators=(',', ':'), ensure_ascii=False) + '\n')
                size = f.tell()
            if size > LOG_MAX * 400:                          # never grows for ever: the newest stay
                keep = self._lines()[-LOG_MAX // 2:]
                tmp = self.logpath + '.tmp'
                with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
                    f.writelines(keep)
                os.replace(tmp, self.logpath)

    def _lines(self):
        try:
            with open(self.logpath, encoding='utf-8') as f:
                return f.readlines()
        except FileNotFoundError:
            return []

    def entries(self, uid='', n=300):
        with self.lock:
            lines = self._lines()
        out = []
        for ln in reversed(lines):
            try:
                e = json.loads(ln)
            except ValueError:
                continue                                      # half a line after a power cut
            if not uid or e.get('u') == uid:
                out.append(e)
            if len(out) >= n:
                break
        return out


class WrongLogin(UserError):
    """a wrong password or code: counts for the brake"""


# ---------------------------------------------------------------- may somebody do this?
def level(user, area=None, fid=None, home=False):
    """0-3 for an area or one firewall (area = the area it is in), 0-2 for the firewall of S.A.R.A.H."""
    if user['owner']:
        return 3
    r = user['rights']
    if home:
        return r['home']
    return max(r.get(area, 0) if area in AREAS else 0, r['fw'].get(fid, 0) if fid else 0)


def releases(rights):
    return any(rights[a] >= RELEASE for a in AREAS) or any(v >= RELEASE for v in rights['fw'].values())
