# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""S.A.R.A.H. for every firewall that chose "über den SC Manager" there (central_ai.py of os-scdeck). Set up once here, in force on all of them.

  consent    only the firewall can choose this. Nothing here can set it; the switch per firewall here only says whether it is served (off for the areas
             of friends, family and customers until the owner turns it on)
  settings   one signed text for all: what she may do is a right, so it goes out with the release password like every change, and a copy of /data or a
             stolen session cannot widen it. The devices she must never touch are addresses, so they are one signed text per firewall
  questions  the firewall asks, this app never calls it. One question at a time: what somebody is waiting for first, then the firewall that was served
             longest ago. They stand in memory only, are never logged, and an answer goes to the firewall that asked and to nobody else
  way home   the firewall of OPNSENSE_URL with a setup of its own goes on as before (runner.py); both take turns with the same lock"""
import ipaddress
import json
import logging
import os
import re
import threading
import time

from .ai import AiError, why
from .rollout import RollError

log = logging.getLogger('sarah.sarahs')
DOMAIN = b'scdeck-sarah-1\0'                                    # the same line as in central_ai.py of the plugin
HOLD, LOST, EACH, MAX_Q = 50, 150, 4, 200000                    # s an open question waits; s until nobody asks for it any more; questions per firewall; characters
RE_Q = re.compile(r'[0-9a-f]{16}')
RE_TIME = re.compile(r'(?:[01]\d|2[0-3]):[0-5]\d')
RIGHTS = ('a_iso', 'a_zone', 'a_rule', 'a_dns')
STATES = ('ok', 'wait', 'run', 'away', 'no', 'nomodel', 'noset', 'key', 'error', '')
# the same values as sarah.VALID of the plugin, which looks at them again
SET = {'enabled': ('on', 'off'), 'mode': ('observe', 'propose', 'auto'), 'obfuscate': ('on', 'off', 'strict'), 'sensors': ('auto', 'zen', 'suricata'), 'a_inv': ('on', 'off'), 'inv_abuse': ('on', 'off'),
       **{k: ('off', 'dry', 'on') for k in RIGHTS}}
FIRST = {'enabled': 'on', 'mode': 'propose', 'interval': '60', 'times': '', 'obfuscate': 'on', 'sensors': 'auto', 'a_inv': 'on', 'inv_abuse': 'off', **{k: 'dry' for k in RIGHTS}}


def clean(b):
    """what the page sends -> the whole set, or RollError with the reason"""
    out = {}
    for k, vals in SET.items():
        if b.get(k) not in vals:
            raise RollError('Ungültige Auswahl.')
        out[k] = b[k]
    n, t = str(b.get('interval') or ''), [x for x in re.split(r'[\s,;]+', str(b.get('times') or '')) if x]
    if not (re.fullmatch(r'[1-9]\d{0,3}', n) and 5 <= int(n) <= 1440):
        raise RollError('Der Abstand muss zwischen 5 Minuten und 24 Stunden liegen.')
    if len(t) > 8 or not all(RE_TIME.fullmatch(x) for x in t):
        raise RollError('Trage Uhrzeiten wie 03:00 ein, höchstens acht.')
    return dict(out, interval=n, times=','.join(sorted(set(t))))


def addresses(v):
    """devices she never touches: at most ten addresses"""
    out = []
    for x in [x for x in re.split(r'[\s,;]+', str(v or '')) if x]:
        try:
            out.append(str(ipaddress.ip_address(x)))
        except ValueError:
            raise RollError('%s ist keine IP-Adresse.' % x[:60]) from None
    out = list(dict.fromkeys(out))
    if len(out) > 10 or len(','.join(out)) > 200:
        raise RollError('Mehr als zehn Adressen gehen nicht.')
    return ','.join(out)


class Busy(Exception):
    """a firewall wants the model: everything else waits"""


class Sarahs:
    def __init__(self, rollout, ai, clock=time.time):
        self.ro, self.fleet, self.ai, self.clock, self.lock = rollout, rollout.fleet, ai, clock, threading.RLock()
        self.path, self.hold = os.path.join(self.fleet.dir, 'sarahs.json'), HOLD
        try:
            with open(self.path, encoding='utf-8') as f:
                self.d = json.load(f)
            self.d['set'], self.d['fw'], self.d['n']                # noqa: B018 - must be there
        except FileNotFoundError:
            self.d = {'set': dict(FIRST), 'doc': None, 'n': 0, 'fw': {}}
        except (ValueError, KeyError, TypeError):
            log.error('%s ist nicht lesbar und liegt jetzt als sarahs.json.defekt daneben', self.path)
            os.replace(self.path, self.path + '.defekt')
            self.d = {'set': dict(FIRST), 'doc': None, 'n': 0, 'fw': {}}
        self.q, self.said, self.served = {}, {}, {}                 # questions (firewall, id); last words of each firewall; when it was last served
        self.work, self.turn, self.first = threading.Condition(self.lock), threading.Lock(), False
        self.left = lambda fid: None                                # main.py: what else knows something about a firewall that goes
        self.fleet.sarahs = self

    def save(self):
        tmp = self.path + '.tmp'
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
            json.dump(self.d, f, separators=(',', ':'), ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    # ---------------------------------------------------------------- the owner
    def _key(self):
        return (self.ro.d['key'] or {}).get('pub')

    def _sign(self, priv, body):
        self.d['n'] = max(self.d['n'] + 1, int(self.clock()))       # grows also when an old copy of /data was put back
        p = json.dumps(dict(body, n=self.d['n']), separators=(',', ':'), sort_keys=True)
        return {'p': p, 's': priv.sign(DOMAIN + p.encode()).hex(), 'pub': self._key()}

    def put(self, b, password):
        new = clean(b if isinstance(b, dict) else {})
        priv = self.ro._open(password)
        with self.lock:
            self.d.update(set=new, doc=self._sign(priv, {'do': 'sarah', 'set': new}))
            for fid, mine in self.d['fw'].items():                  # a new release password: the protected devices go out with it again, or they would be lost
                if mine.get('doc') and mine['doc']['pub'] != self._key():
                    mine['doc'] = self._sign(priv, {'do': 'sarahfw', 'fw': fid, 'protect': mine['protect']})
            self.save()
        self._ring()

    def guard(self, fid, v, password):
        """the devices she never touches on one firewall"""
        new = addresses(v)
        if fid not in self.fleet.d:
            raise RollError('Diese Firewall gibt es hier nicht mehr.')
        priv = self.ro._open(password)
        with self.lock:
            self.d['fw'].setdefault(fid, {}).update(protect=new, doc=self._sign(priv, {'do': 'sarahfw', 'fw': fid, 'protect': new}))
            self.save()
        self._ring(fid)

    def serve(self, fid, on):
        """is this firewall answered?"""
        if fid not in self.fleet.d or type(on) is not bool:
            raise RollError('Ungültige Auswahl.')
        with self.lock:
            self.d['fw'].setdefault(fid, {})['on'] = on
            if not on:
                self._drop(fid)
            self.save()
        self._ring(fid)

    def may(self, fid):
        f = self.fleet.d.get(fid) or {}
        return (self.d['fw'].get(fid) or {}).get('on', f.get('area') == 'own')

    def _ring(self, fid=None):
        for i in [fid] if fid else list(self.said):
            if (self.said.get(i) or {}).get('by') == 'manager':
                self.fleet.ring(i)

    def _why(self, fid):
        """why a question of this firewall is not taken, as a code"""
        return 'no' if not self.may(fid) else 'nomodel' if not self.ai.d['on'] else ''

    # ---------------------------------------------------------------- the firewall's side: with its report (fleet.py)
    def exchange(self, fid, x):
        s = lambda k, n=80: re.sub(r'[\x00-\x1f\x7f]', ' ', str(x.get(k) or ''))[:n]      # noqa: E731
        num = lambda k: x[k] if type(x.get(k)) is int and 0 <= x[k] < 1 << 40 else 0      # noqa: E731
        with self.lock:
            by = x.get('by') if x.get('by') in ('manager', 'own', 'off') else 'off'
            self.said[fid] = {'t': int(self.clock()), 'by': by, 'state': s('state') if s('state') in STATES else 'error', 'n': num('n'), 'last': num('last'), 'next': num('next'),
                              'level': s('level') if s('level') in ('calm', 'watch', 'alert') else '', 'api': x.get('api') is True, 'protect': s('protect', 200), 'err': s('err', 200)}
            if by != 'manager':
                self._drop(fid)
                return {}
            m, mine = self.ai.d, self.d['fw'].get(fid) or {}
            return {'why': self._why(fid), 'model': m['model'] if m['on'] else '', 'think': m['think'], **{k: {'p': v['p'], 's': v['s']} for k, v in (('doc', self.d['doc']), ('own', mine.get('doc'))) if v and v['pub'] == self._key()}}

    def gone(self, fid):
        """removed or uncoupled"""
        with self.lock:
            self._drop(fid)
            self.said.pop(fid, None)
            if self.d['fw'].pop(fid, None) is not None:
                self.save()
        self.left(fid)

    # ---------------------------------------------------------------- the questions
    def _drop(self, fid):
        for k in [k for k in self.q if k[0] == fid]:
            self.q.pop(k)['e'].set()

    def _order(self):
        """the questions that wait, the next one first"""
        return sorted((k for k, q in self.q.items() if q['s'] == 'wait'), key=lambda k: (not self.q[k]['now'], self.served.get(k[0], 0), self.q[k]['t']))

    def _tidy(self):
        for k in [k for k, q in self.q.items() if self.clock() - q['seen'] > LOST and q['s'] != 'run']:
            del self.q[k]

    def ask(self, fid, d, free=lambda: None):
        """one call of a firewall about one question -> the answer, or where it stands. fleet.py has checked who it is"""
        q = d.get('q') if isinstance(d.get('q'), dict) else None
        i = str(q.get('id') if q else d.get('ask'))
        with self.lock:
            no = self._why(fid)
            if no:
                self._drop(fid)
                return {'no': no}
            if not RE_Q.fullmatch(i):
                return {'error': 'invalid'}
            self._tidy()
            x = self.q.get((fid, i))
            if not x:
                if not q:
                    return {'need': True}                            # we were restarted: the firewall sends it once more
                if not (isinstance(q.get('system'), str) and isinstance(q.get('user'), str) and len(q['system']) + len(q['user']) <= MAX_Q and type(q.get('limit')) is int):
                    return {'error': 'invalid'}
                if sum(k[0] == fid and y['s'] != 'done' for k, y in self.q.items()) >= EACH:      # an answered one only stays for a call that was cut
                    return {'error': 'Es warten schon vier Fragen dieser Firewall.'}
                x = self.q[(fid, i)] = {'s': 'wait', 'now': q.get('now') is True and (self.fleet.d.get(fid) or {}).get('area') == 'own', 't': self.clock(), 'e': threading.Event(), 'out': None,
                                        'job': {'system': q['system'], 'user': q['user'], 'limit': min(1800, max(30, q['limit'])), 'now': q.get('now') is True}}
                self.work.notify_all()
            x['seen'] = self.clock()
        free()
        x['e'].wait(self.hold if not d.get('brief') else 0)
        with self.lock:
            x['seen'] = self.clock()
            if x['out']:
                return x['out']
            if (fid, i) not in self.q:
                return {'need': True}
            return {'run': True} if x['s'] == 'run' else {'wait': self._order().index((fid, i)) + 1 + any(y['s'] == 'run' for y in self.q.values())}

    def step(self, wait=5):
        """the next question, if there is one"""
        with self.lock:
            self._tidy()
            L = self._order()
            if not L:
                self.work.wait(wait)
                return False
        while self.first:                                           # the firewall of this app waits for its turn
            time.sleep(0.05)
        with self.turn:
            with self.lock:
                L = self._order()
                if not L:
                    return False
                k = L[0]
                x = self.q[k]
                x['s'], self.served[k[0]] = 'run', self.clock()
            t0 = time.monotonic()
            try:
                reply, meta, model = self.ai.answer(x['job'])
                out = {'reply': reply, 'meta': meta, 'model': model, 'ms': int((time.monotonic() - t0) * 1000)}
            except (AiError, RuntimeError) as e:
                out = {'error': why(e)}
            except Exception:                                       # noqa: BLE001 - one strange question must not stop the others
                log.exception('a question')
                out = {'error': 'Die KI ließ sich nicht fragen.'}
            with self.lock:
                x.update(s='done', out=out, job=None, seen=self.clock())      # the question itself is not needed any more
                x['e'].set()
        return True

    def run(self, stop):
        while not stop.is_set():
            self.step()

    def start(self):
        threading.Thread(target=self.run, args=(threading.Event(),), daemon=True, name='sarahs').start()

    def idle(self, fn):
        """something that is not urgent (cases.py): only when no firewall waits or is being answered, else Busy"""
        with self.lock:
            if self.first or self._order() or not self.turn.acquire(blocking=False):
                raise Busy()
        try:
            return fn()
        finally:
            self.turn.release()

    def own_turn(self, fn, most=240):
        """the firewall of this app (runner.py): looks for work when nobody else is being answered. Not before `most` seconds: then it looks next time"""
        self.first = True
        try:
            if not self.turn.acquire(timeout=most):
                return None
        finally:
            self.first = False
        try:
            return fn()
        finally:
            self.turn.release()

    # ---------------------------------------------------------------- for the page
    def public(self):
        all_ = self.fleet.public()                                  # outside of our lock: a report holds the one of the fleet first
        with self.lock:
            now, L = self.clock(), self._order()
            run = next((k[0] for k, q in self.q.items() if q['s'] == 'run'), None)
            fw = []
            for f in all_:
                if f['state'] != 'active':
                    continue
                s, mine = self.said.get(f['id']), self.d['fw'].get(f['id']) or {}
                fw.append({'id': f['id'], 'name': f['name'], 'area': f['area'], 'silent': f['silent'], 'on': self.may(f['id']), 'protect': mine.get('protect', (s or {}).get('protect', '')), 'said': s,
                           'old': s is None and not f['silent'], 'pos': 0 if run == f['id'] else next((n + 1 for n, k in enumerate(L) if k[0] == f['id']), None)})
            doc = self.d['doc']
            return {'set': dict(self.d['set']), 'n': json.loads(doc['p'])['n'] if doc else 0, 'valid': bool(doc) and doc['pub'] == self._key(), 'key': bool(self._key()), 'fw': fw, 'now': int(now),
                    'model': self.ai.d['model'] if self.ai.d['on'] else ''}
