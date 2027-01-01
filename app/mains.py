# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The Main profile in the app: one firewall of the owner gives its template, another one gets it fitted (mainprofile.py). The key, the signed job, the
trial and the way back are those of the common lists (rollout.py); on the firewall it is central_main.py.

  take       ask a firewall of the area "own" for its template. It is kept here; the firewall it came from is not needed any more and nothing binds
             the others to it
  look       ask the target what it looks like now
  check      the target compiles the result for itself, without loading it, and names every rule it could not take
  fit        what would go there with the choices made so far. Nothing is sent. The choices are kept: "Neu abgleichen" starts with them
  release    sign exactly what was shown and checked (sha), for exactly the state the target was in (base)
What a firewall changed in things from Main is never overwritten by itself: each one has to be decided (keep | reset) before anything goes out."""
import base64
import copy
import json
import logging
import os
import re
import secrets
import zlib

from . import draft, mainprofile
from .rollout import RE_CODE, RE_HEX64, RE_ID, RollError, _strs

log = logging.getLogger('sarah.mains')
ZMAX, MAX, LOOK_TTL, PICK_TTL = 700000, 8 * 1024 * 1024, 300, 3600
LIVE = ('queued', 'trial', 'asked')
CONTROL = re.compile(r'[\x00-\x09\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]')
BROKEN = (KeyError, TypeError, ValueError, AttributeError, IndexError, StopIteration, RecursionError)


def pack(d):
    z = base64.b64encode(zlib.compress(json.dumps(d, separators=(',', ':'), ensure_ascii=False).encode(), 9)).decode()
    if len(z) > ZMAX:
        raise RollError('Das ist zu viel für eine Übertragung. Große Aliase kannst du als URL-Alias anlegen.')
    return z


def unpack(z):
    if not isinstance(z, str) or len(z) > ZMAX:
        raise ValueError('size')
    try:
        u = zlib.decompressobj()
        b = u.decompress(base64.b64decode(z, validate=True), MAX)
        if u.unconsumed_tail or not u.eof:
            raise ValueError('size')
        return _plain(json.loads(b))
    except (zlib.error, UnicodeDecodeError) as e:
        raise ValueError('packed') from e


def _plain(v):
    """text of a firewall without characters that could dress it up on the page"""
    if isinstance(v, str):
        return CONTROL.sub(' ', v)
    if isinstance(v, list):
        return [_plain(x) for x in v]
    if isinstance(v, dict):
        return {CONTROL.sub(' ', k): _plain(x) for k, x in v.items()}
    return v


def _shape(what, d):
    """the parts mainprofile.py relies on"""
    lists, maps = (('ifs', 'policies', 'aliases', 'sections'), ('zones', 'addresses', 'services', 'profiles', 'devs')) if what == 'template' else (('ifs', 'own', 'sections', 'touched', 'kept'), ('zones', 'aliases', 'profiles', 'mine'))
    if not isinstance(d, dict) or not all(isinstance(d.get(k), list) for k in lists) or not all(isinstance(d.get(k), dict) for k in maps) or not RE_HEX64.fullmatch(str(d.get('sha'))):
        raise ValueError('shape')
    if any(i['kind'] not in ('lan', 'wan', 'vpn') or not isinstance(i['key'], str) or not isinstance(i['name'], str) or not isinstance(i['nets'], list) for i in d['ifs']):
        raise ValueError('ifs')
    return d


def choice(c):
    """what the page sends, only the parts we know"""
    c = c if isinstance(c, dict) else {}
    m = lambda k: c[k] if isinstance(c.get(k), dict) else {}      # noqa: E731
    out = {'ifs': {str(k)[:40]: _strs(v, 64) for k, v in list(m('ifs').items())[:200] if isinstance(v, list)}, 'vals': {str(k)[:120]: _strs([v])[0].strip() for k, v in list(m('vals').items())[:2000] if isinstance(v, str) and v.strip()},
           'alias': {str(k)[:64]: v for k, v in list(m('alias').items())[:2000] if v in ('own', 'new', 'over')}, 'pos': 'before' if c.get('pos') == 'before' else 'after', 'move': c.get('move') is True}
    out['secs'] = list(dict.fromkeys(_strs(c['secs'], 500))) if isinstance(c.get('secs'), list) else None
    out['draft'] = draft.clean(c.get('draft'))
    for k in ('drop', 'keep', 'reset'):
        out[k] = list(dict.fromkeys(_strs(c.get(k), 5000)))
    return out


class Mains:
    AREA = 'main'                                                # what a firewall has to allow for this (fleet.SCOPES)
    def __init__(self, rollout):
        self.ro, self.fleet, self.clock, self.lock = rollout, rollout.fleet, rollout.clock, rollout.lock
        self.path = os.path.join(self.fleet.dir, 'main.json')
        try:
            with open(self.path, encoding='utf-8') as f:
                self.d = json.load(f)
            self.d['fw']                                          # noqa: B018 - must be there
        except FileNotFoundError:
            self.d = {}
        except (ValueError, KeyError, TypeError):
            log.error('%s ist nicht lesbar und liegt jetzt als main.json.defekt daneben', self.path)
            os.replace(self.path, self.path + '.defekt')
            self.d = {}
        self.d.setdefault('main', None)
        self.d.setdefault('fw', {})
        rollout.main = self
        self.picks = {}                                           # devices, aliases and applications of a firewall while a rule is written: never on disk

    def save(self):
        tmp = self.path + '.tmp'
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
            json.dump(self.d, f, separators=(',', ':'), ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        for fid in list(self.fleet.bells):
            if self.wants(fid):
                self.fleet.ring(fid)

    def _fw(self, fid):
        return self.d['fw'].setdefault(fid, {})

    def _can(self, fid):
        """RollError: this firewall cannot take part right now"""
        f = self.fleet.d.get(fid)
        why = self.ro._may(fid, 'main') if f else 'off'
        if why and not (why == 'area' and 'main' not in ((f.get('report') or {}).get('can') or [])):      # too old for it: said below
            raise RollError({'off': 'Diese Firewall ist nicht verbunden.', 'view': 'Diese Firewall darf nur angesehen werden. Ändern lässt sich das nur dort, unter System › SC Manager.', 'area': 'Diese Firewall erlaubt das Main-Profil nicht. Erlaube es dort unter System › SC Manager.',
                             'wait': 'Diese Firewall schickt ihre Daten gleich. Versuche es noch einmal.',
                             'key': 'Diese Firewall kennt das Freigabe-Passwort noch nicht. Stimme dort unter System › SC Manager zu.'}[why])
        if 'main' not in ((f.get('report') or {}).get('can') or []):
            raise RollError('SC Deck auf dieser Firewall ist dafür zu alt. Aktualisiere es dort zuerst.')
        return f

    # ---------------------------------------------------------------- asking
    def ask(self, fid, what):
        with self.lock:
            fid = str(fid)
            f = self._can(fid)
            if what == 'template' and f['area'] != 'own':
                raise RollError('Das Main-Profil kommt immer von einer deiner eigenen Firewalls.')
            if what == 'here' and not self.d['main']:
                raise RollError('Übernimm zuerst ein Main-Profil.')
            self._fw(fid)['look'] = {'id': secrets.token_hex(8), 'what': what, 't': int(self.clock())}
            self._fw(fid).pop('err', None)
            self.save()

    def picked(self, fid):
        """what a rule can name there, as the firewall said it last; {} when it was not asked or that is too long ago"""
        with self.lock:
            p = self.picks.get(str(fid))
            if p and self.clock() - p['t'] < PICK_TTL:
                return copy.deepcopy(p)
            self.picks.pop(str(fid), None)
            return {}

    def check(self, fid):
        with self.lock:
            fid = str(fid)
            self._can(fid)
            x = self._fw(fid)
            c = choice(x.get('c'))
            try:
                r = self._fit(fid, c)[2]
            except BROKEN:
                raise RollError('Die Daten dieser Firewall passen nicht zusammen. Gleiche neu ab.') from None
            if not r['ready']:
                raise RollError('Es ist noch nicht alles entschieden.')
            if (x.get('check') or {}).get('sha') == r['sha']:
                return
            x['look'] = {'id': secrets.token_hex(8), 'what': 'check', 't': int(self.clock()), 'sha': r['sha'], 'z': pack(r['out']), 'keep': c['keep'], 'move': c['move'], 'ids': {i['id']: i['mid'] or i['id'] for i in r['list']}}
            x.pop('err', None)
            x.pop('check', None)
            self.save()

    def _look(self, fid):
        """the question that is still open"""
        q = (self.d['fw'].get(fid) or {}).get('look')
        return q if q and self.clock() - q['t'] < LOOK_TTL else None

    def forget(self):
        with self.lock:
            if self.busy():
                raise RollError('Gerade wird noch etwas übertragen. Warte, bis das fertig ist.')
            self.d['main'] = None
            self.save()

    # ---------------------------------------------------------------- fitting
    def _both(self, fid):
        x = self.d['fw'].get(fid) or {}
        if not self.d['main'] or not x.get('here'):
            raise RollError('Diese Firewall muss sich erst melden.')
        return _shape('template', unpack(self.d['main']['z'])), _shape('here', unpack(x['here']))

    def _fit(self, fid, c):
        t, h = self._both(fid)
        r = mainprofile.fit(t, h, c)
        draft.apply(r, t, h, c['draft'])
        ids = {p['id'] for p in r['out']['policies']} | set(c['keep'])
        r['away'] = [n for i, n in (h['mine'].get('policies') or []) if i not in ids]
        r['touched'] = [dict(zip(('part', 'id', 'name', 'how'), _strs(x))) for x in h['touched'] if isinstance(x, list) and len(x) == 4 and x[0] != 'aliases']
        for x in r['touched']:
            x['key'] = x['id']
            x['do'] = 'keep' if x['id'] in c['keep'] else 'reset' if x['id'] in c['reset'] else ''
        r['open'] = [x['id'] for x in r['touched'] if not x['do']]
        r['ready'] = r['ready'] and not r['open']
        return t, h, r

    def fit(self, fid, c=None):
        """c None: the choices of the last time, or a proposal by the names of the interfaces"""
        with self.lock:
            fid = str(fid)
            self._can(fid)
            x = self._fw(fid)
            try:
                if c is None:
                    t, h = self._both(fid)
                    c = choice(x.get('c') or {'ifs': mainprofile.suggest(t, h)})
                    c['keep'] = list(dict.fromkeys(c['keep'] + _strs(h['kept'])))
                    c['ifs'] = {k: [y for y in v if y in {i['key'] for i in h['ifs']}] for k, v in c['ifs'].items()}
                else:
                    try:
                        c = choice(c)
                    except ValueError as e:
                        raise RollError('Das sind zu viele eigene Einträge.' if str(e) == 'many' else 'Das lässt sich so nicht speichern. Prüfe die Angaben.') from None
                t, h, r = self._fit(fid, c)
                out, use = r.pop('out'), r.pop('use')
                obj = {k: {i: str(n) for i, n in ((h.get('objects') or {}).get(k) or {}).items()} for k in ('addresses', 'services')}
                show = lambda i: {'key': i['key'], 'name': i['name'], 'kind': i['kind'], 'nets': _strs(i['nets'], 20)}      # noqa: E731
                names = lambda d: {k: str(z.get('name') or k) for k, z in d.items()}      # noqa: E731
                res = dict(r, c=c, ifs=[show(i) for i in t['ifs']], there=[show(i) for i in h['ifs']], own=h['own'], first=not h['mine'].get('n'), over=sorted(h['mine'].get('aliases') or {}), n={'pol': len(out['policies']), 'alias': len(out['aliases']), 'zones': [z.get('name') or k for k, z in out['zones'].items()]},
                           names={'was': {**names(t['zones']), **names(t['addresses'])}, 'now': {**names(h['zones']), **names(out['zones']), **obj['addresses'], **obj['services'], **names(use['addresses']), **names(use['services'])}},
                           devs={**t['devs'], **c['draft']['devs']}, sections=out['sections'], use={'zones': sorted(use['zones']), 'aliases': sorted(use['aliases']), 'addresses': sorted(set(use['addresses']) | set(obj['addresses'])),
                                                                                                    'services': sorted(set(use['services']) | set(obj['services'])), 'prof': use['prof']}, ext=sorted(k for k, z in {**h['zones'], **out['zones']}.items() if z.get('kind') == 'external'))
                json.dumps(res)
            except RollError:
                raise
            except BROKEN as e:
                log.warning('Main profile for %s cannot be fitted: %s %s', fid, type(e).__name__, str(e)[:200])
                raise RollError('Die Daten dieser Firewall passen nicht zusammen. Aktualisiere SC Deck auf beiden Firewalls und gleiche neu ab.') from None
            x['c'] = c
            self.save()
            return res

    # ---------------------------------------------------------------- giving out
    def busy(self, fid=None):
        return any((x.get('job') or {}).get('s') in LIVE for i, x in self.d['fw'].items() if fid in (None, i))

    def release(self, fid, password, sha, uid=None):
        with self.lock:
            fid = str(fid)
            self._can(fid)
            x = self._fw(fid)
            if self.busy(fid) or self.ro.waits(fid):
                raise RollError('Auf dieser Firewall läuft gerade noch eine Änderung. Warte, bis sie fertig ist.')
            c = choice(x.get('c'))
            try:
                _t, h, r = self._fit(fid, c)
            except BROKEN:
                raise RollError('Die Daten dieser Firewall passen nicht zusammen. Gleiche neu ab.') from None
            if not r['ready']:
                raise RollError('Es ist noch nicht alles entschieden.')
            if r['sha'] != sha:
                raise RollError('Seit der Vorschau hat sich etwas geändert. Sieh sie dir noch einmal an.')
            if (x.get('check') or {}).get('sha') != sha or x['check']['bad']:
                raise RollError('Die Firewall hat das noch nicht geprüft.')
            body = {'do': 'main', 'base': h['sha'], 'z': pack(r['out']), 'keep': c['keep'], 'move': c['move'], 'sha': self.d['main']['sha']}
            x['job'] = dict(self.ro.job(self.ro._open(password, uid), fid, body), s='queued', kind='main', t=int(self.clock()), n=[len(r['out']['policies']), len(r['out']['aliases'])], main=self.d['main']['sha'], rules=self.d['main'].get('rules'), draft=mainprofile._sha(c['draft']))
            self.ro._write()                                      # the number of the job must never come twice
            self.save()

    def undo(self, fid, password, uid=None):
        with self.lock:
            fid = str(fid)
            self._can(fid)
            x = self._fw(fid)
            if not self.can_undo(fid) or self.busy(fid) or self.ro.waits(fid):
                raise RollError('Das lässt sich dort nicht mehr zurücknehmen.')
            x['job'] = dict(self.ro.job(self.ro._open(password, uid), fid, {'do': 'undo', 'job': self.ro.d['fw'][fid]['undo']}), s='queued', kind='undo', t=int(self.clock()))
            self.ro._write()
            self.save()

    def can_undo(self, fid):
        """the last change that worked, as long as the firewall keeps it: a refusal in between changes nothing about that"""
        x = self.d['fw'].get(fid) or {}
        j = x.get('job') or {}
        back = x.get('back') or (j.get('job') if j.get('kind') == 'main' and j.get('s') == 'ok' else None)
        return bool(back) and j.get('s') not in LIVE and (self.ro.d['fw'].get(fid) or {}).get('undo') == back

    def cancel(self, fid):
        """not fetched yet, or a proposal nobody has answered: withdrawn. A change on trial comes to its own end"""
        with self.lock:
            j = (self.d['fw'].get(str(fid)) or {}).get('job') or {}
            if j.get('s') == 'asked' or (j.get('s') == 'queued' and not j.get('sent')):
                j.update(s='out')
                j.pop('msg', None)
                self.save()
            elif j.get('s') in LIVE:
                raise RollError('Die Firewall hat die Änderung schon. Sie behält sie nur, wenn danach alles läuft.')

    # ---------------------------------------------------------------- the firewall's side: with every report (rollout.exchange), under the lock
    def wants(self, fid):
        j = (self.d['fw'].get(fid) or {}).get('job') or {}
        return bool(self._look(fid)) or (j.get('s') == 'queued' and not j.get('sent'))

    def asked(self, fid, jid):
        j = (self.d['fw'].get(fid) or {}).get('job') or {}
        return j.get('job') == jid and j.get('s') == 'asked'

    def exchange(self, fid, said, out):
        x = self._fw(fid)
        was = json.dumps([x.get(k) for k in ('look', 'job', 'live', 'err')], sort_keys=True)
        a, q = said.get('look'), self._look(fid)
        if q and isinstance(a, dict) and a.get('id') == q['id']:
            self._got(fid, x, q, a)
        m = said.get('main')
        if isinstance(m, dict):
            x['live'] = {'rules': str(m.get('rules')) if RE_HEX64.fullmatch(str(m.get('rules'))) else None, 'n': m['n'] if type(m.get('n')) is int else 0, 'sha': str(m.get('sha')) if RE_HEX64.fullmatch(str(m.get('sha'))) else None,
                         'touched': [_strs(t) for t in m['touched'][:100] if isinstance(t, list) and len(t) == 4] if isinstance(m.get('touched'), list) else []}
            x['live']['since'] = (json.loads(was)[2] or {}).get('since') if x['live']['touched'] and (json.loads(was)[2] or {}).get('touched') == x['live']['touched'] else int(self.clock()) if x['live']['touched'] else None
        j = x.get('job') or {}
        if j.get('s') in LIVE:
            self._hear(x, j, said)
            if j.get('s') == 'queued' and 'job' not in out:
                out['job'] = j['msg']
                j['sent'] = True
            if j.get('s') == 'trial':
                out['stay'] = True
            if j.get('s') in LIVE and j['until'] < self.clock():
                j.update(s='late')
                j.pop('msg', None)
        q = self._look(fid)
        if q and 'job' not in out:
            out['job'] = {'look': {k: q[k] for k in ('id', 'what', 'z', 'keep', 'move') if k in q}}
        if was != json.dumps([x.get(k) for k in ('look', 'job', 'live', 'err')], sort_keys=True):
            self.save()

    def _got(self, fid, x, q, a):
        x.pop('look')
        try:
            if a.get('err'):
                raise ValueError(str(a['err']) if RE_CODE.fullmatch(str(a['err'])) else 'failed')
            if q['what'] == 'check':
                bad = [_strs(b, 3) for b in a['bad'][:200] if isinstance(b, list) and len(b) == 3]
                x['check'] = {'sha': q['sha'], 'bad': [[q['ids'].get(b[0], ''), b[1][:40], b[2]] for b in bad]}
                return
            if q['what'] == 'pick':
                d = unpack(a.get('z'))
                rows = lambda k, n: [r for r in ([str(y)[:120] for y in r] for r in d[k][:20000] if isinstance(r, list)) if len(r) == n]      # noqa: E731
                self.picks[fid] = {'t': int(self.clock()), 'devs': rows('devs', 3), 'apps': rows('apps', 3), 'aliases': rows('aliases', 3), 'outside': rows('outside', 2)}
                return
            d = _shape(q['what'], unpack(a.get('z')))
        except BROKEN as e:
            log.warning('Answer of firewall %s is not usable: %s', fid, str(e)[:100])
            x['err'] = 'big' if str(e) == 'big' else 'failed'
            return
        if q['what'] == 'here':
            x.update(here=a['z'], ht=int(self.clock()))
            x.pop('check', None)
            return
        self.d['main'] = {'fw': fid, 'name': self.fleet.d[fid]['name'], 't': int(self.clock()), 'z': a['z'], 'sha': d['sha'], 'rules': d['rules'] if RE_HEX64.fullmatch(str(d.get('rules'))) else None,
                          'n': [len(d['policies']), len(d['aliases']), sum(i['kind'] == 'lan' for i in d['ifs'])]}

    def _hear(self, x, j, said):
        d = said.get('done')
        if isinstance(d, dict) and d.get('id') == j['job']:
            j.update(s=d.get('s') if d.get('s') in ('ok', 'back', 'refused') else 'refused', why=_strs([d.get('why')])[0] if isinstance(d.get('why'), str) else '', at=int(self.clock()))
            j.pop('msg', None)
            x.pop('here', None)                                   # it looks different now
            if j['s'] == 'ok':
                x['back'] = j['job'] if j['kind'] == 'main' else None
                x['last'] = {'t': j['at'], 'kind': j['kind'], 'main': j.get('main'), 'rules': j.get('rules'), 'n': j.get('n'), 'draft': j.get('draft')}
                if x.get('c'):
                    x['c'].update(reset=[], move=False)
        elif said.get('trial') == j['job']:
            j['s'] = 'trial'
        elif said.get('proposal') == j['job']:
            j['s'] = 'asked'

    def gone(self, fid):
        """removed, uncoupled, right taken away. The template stays: it does not need its firewall"""
        self.picks.pop(fid, None)
        if self.d['fw'].pop(fid, None) is not None:
            self.save()

    # ---------------------------------------------------------------- for the page
    @staticmethod
    def _open_draft(x):
        """is something prepared here that the firewall does not have yet?"""
        c, last = x.get('c') or {}, x.get('last') or {}
        d = c.get('draft') or {}
        mine = any(d.get(k) for k in ('rules', 'new', 'aliases', 'place'))
        return bool(c.get('ifs')) if not last or last.get('kind') == 'undo' else (mainprofile._sha(d) != last.get('draft') if last.get('draft') else mine)

    def public(self):
        with self.lock:
            m, out = self.d['main'], {}
            for i, f in self.fleet.d.items():
                x = self.d['fw'].get(i) or {}
                j = {k: v for k, v in (x.get('job') or {}).items() if k != 'msg'} or None
                out[i] = {'may': self.ro.may_or_old(i, 'main'), 'look': (self._look(i) or {}).get('what'), 'err': x.get('err'), 'here': bool(x.get('here')), 'ht': x.get('ht'), 'check': x.get('check'), 'job': j, 'undo': self.can_undo(i),
                          'last': x.get('last'), 'open': self._open_draft(x), 'n': (x.get('live') or {}).get('n', 0), 'touched': (x.get('live') or {}).get('touched') or [], 'since': (x.get('live') or {}).get('since'),
                          'behind': bool(m and (x.get('live') or {}).get('n') and (x['live'].get('sha') or '') != m['sha'])}
            pub = None
            if m:
                pub = {k: m[k] for k in ('fw', 'name', 't', 'n')}
                live = ((self.d['fw'].get(m['fw']) or {}).get('live') or {}).get('rules')
                pub['new'] = bool(live and m.get('rules') and live != m['rules'])      # its firewall has changed since: a new template can be taken
            return copy.deepcopy({'main': pub, 'fw': out, 'key': bool(self.ro.d['key'])})
