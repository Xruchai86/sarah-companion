# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Single rules and objects of the firewalls, looked at and changed here (singles.py does the arithmetic). The key, the signed job, the trial and the way
back are those of the common lists (rollout.py); on the firewall it is central_edit.py.

  ask        the firewall shows its rules, aliases and objects. They are kept in memory for an hour, never on disk
  put        one change into the draft of a firewall, if wanted into that of others as well, fitted to each of them. Nothing is sent
  csv        the rules as a table for Excel: the firewall writes it, or reads one and says what it would change. That becomes the draft
  settle     something has changed there since: keep mine, or take what is there. Never decided by itself
  check      the firewall tries the draft without loading it and names what it could not take
  release    sign exactly what was shown and checked (sha), for exactly the state the firewall was in (base). First one, the others wait (rest)
A draft stays until its firewall has taken it, or somebody throws it away."""
import copy
import hashlib
import json
import logging
import os
import re
import secrets

from . import draft, singles
from .mainprofile import _sha
from .mains import BROKEN, LIVE, LOOK_TTL, PICK_TTL, pack, unpack
from .rollout import QUIET, RE_CODE, RE_HEX64, RollError, _strs

log = logging.getLogger('sarah.edits')
VIEW_TTL, MAXOPS, MAXROWS, CSV_MAX = 3600, 300, 2000, 2000000
GONE_ON = 'Diese Firewall hat ihre Regeln noch nicht gezeigt. Lade sie zuerst.'


def _shape(v):
    """everything singles.py relies on"""
    maps, lists = ('zones', 'addresses', 'services', 'profiles', 'devs', 'main'), ('ifs', 'policies', 'sections', 'aliases')
    text = lambda L: isinstance(L, list) and all(isinstance(x, str) for x in L)      # noqa: E731
    if not isinstance(v, dict) or not all(isinstance(v.get(k), dict) for k in maps) or not all(isinstance(v.get(k), list) for k in lists) or not RE_HEX64.fullmatch(str(v.get('rules'))) or not text(v['sections']):
        raise ValueError('shape')
    if any(not isinstance(i['key'], str) or not isinstance(i['name'], str) or i['kind'] not in ('lan', 'wan', 'vpn') or not text(i['nets']) for i in v['ifs']) or not all(isinstance(z, dict) for z in v['zones'].values()):
        raise ValueError('ifs')
    seen = set()
    for p in v['policies']:
        if not draft.RE_ID.fullmatch(p['id']) or p['id'] in seen or any(not text(p[k]) for k in draft.LISTS if p.get(k) is not None) or not isinstance(p.get('name') or '', str) or not isinstance(p.get('section') or '', str) or not isinstance(p.get('prof') or {}, dict):
            raise ValueError('policies')
        seen.add(p['id'])
    if any(not isinstance(a[k], str) for a in v['aliases'] for k in ('name', 'type')) or any(not isinstance(a.get(k) or '', str) for a in v['aliases'] for k in ('content', 'description', 'left')) or any(not text(a.get('used') or []) for a in v['aliases']):
        raise ValueError('aliases')
    if any(not text(x.get(m) or []) for k in singles.OBJ for x in v[k].values() for m in ('value', 'items', 'members')) or any(not isinstance(v['profiles'].get(k) or {}, dict) for k in draft.KINDS.values()) or not text(v['main'].get('policies')) or not text(v['main'].get('aliases')):
        raise ValueError('objects')
    return v


class Edits:
    AREA = 'edit'                                                # what a firewall has to allow for this (fleet.SCOPES)
    KIND, TRY, FILE = 'edit', 'try', 'edits'                      # what differs for the other areas (areas.py): the job, the question, the file

    def __init__(self, rollout):
        self.ro, self.fleet, self.clock, self.lock = rollout, rollout.fleet, rollout.clock, rollout.lock
        self.path = os.path.join(self.fleet.dir, self.FILE + '.json')
        try:
            with open(self.path, encoding='utf-8') as f:
                self.d = json.load(f)
            self.d['fw']                                          # noqa: B018 - must be there
        except FileNotFoundError:
            self.d = {}
        except (ValueError, KeyError, TypeError):
            log.error('%s ist nicht lesbar und liegt jetzt mit der Endung .defekt daneben', self.path)
            os.replace(self.path, self.path + '.defekt')
            self.d = {}
        self.d.setdefault('fw', {})
        setattr(rollout, self.FILE, self)
        self.views, self.picks, self.now, self.tables = {}, {}, {}, {}             # what the firewalls showed, and the checksum each of them reported last: never on disk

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
        x = self.d['fw'].setdefault(fid, {})
        x.setdefault('ops', [])
        return x

    def _can(self, fid):
        why = self.ro._may(fid, 'edit') if fid in self.fleet.d else 'off'
        if why and not (why == 'area' and 'edit' not in ((self.fleet.d[fid].get('report') or {}).get('can') or [])):      # too old for it: said below
            raise RollError({'off': 'Diese Firewall ist nicht verbunden.', 'view': 'Diese Firewall darf nur angesehen werden. Ändern lässt sich das nur dort, unter System › SC Manager.', 'area': 'Diese Firewall erlaubt keine einzelnen Regeln und Objekte. Erlaube es dort unter System › SC Manager.', 'wait': 'Diese Firewall schickt ihre Daten gleich. Versuche es noch einmal.',
                             'key': 'Diese Firewall kennt das Freigabe-Passwort noch nicht. Stimme dort unter System › SC Manager zu.'}[why])
        if 'edit' not in ((self.fleet.d[fid].get('report') or {}).get('can') or []):
            raise RollError('SC Deck auf dieser Firewall ist dafür zu alt. Aktualisiere es dort zuerst.')

    # ---------------------------------------------------------------- asking
    def ask(self, fid, what):
        with self.lock:
            fid = str(fid)
            self._can(fid)
            if what not in ('rules', 'pick'):
                raise RollError('Ungültige Auswahl.')
            self._fw(fid)['look'] = {'id': secrets.token_hex(8), 'what': what, 't': int(self.clock())}
            self._fw(fid).pop('err', None)
            self.save()

    def picked(self, fid):
        with self.lock:
            p = self.picks.get(str(fid))
            if p and self.clock() - p['t'] < PICK_TTL:
                return copy.deepcopy(p)
            self.picks.pop(str(fid), None)
            return {}

    def csv(self, fid, data, delete=False):
        """data None: the firewall writes the table. Else base64 of the file; csv_got() has what came of it"""
        with self.lock:
            fid = str(fid)
            self._can(fid)
            q = {}
            if data is not None:
                self._have(fid)
                self._free(fid)
                if self._fw(fid)['ops']:
                    raise RollError('Für diese Firewall warten schon Änderungen. Übertrage oder verwirf sie zuerst.')
                if not isinstance(data, str) or not data or len(data) > CSV_MAX:
                    raise RollError('Diese CSV-Datei ist leer oder zu groß. Höchstens 1,5 MB.')
                q = {'csv': data, 'del': delete is True}
            z = pack(q)
            if not z:
                raise RollError('Diese CSV-Datei ist zu groß.')
            self.tables.pop(fid, None)
            self._fw(fid)['look'] = {'id': secrets.token_hex(8), 'what': 'csv', 't': int(self.clock()), 'z': z}
            self._fw(fid).pop('err', None)
            self.save()

    def csv_got(self, fid):
        with self.lock:
            p = self.tables.get(str(fid))
            if p and self.clock() - p['t'] < PICK_TTL:
                return copy.deepcopy(p)
            self.tables.pop(str(fid), None)
            return {}

    def _table(self, fid, d):
        """the firewall's answer: the table itself, or what the one it was given changes"""
        if isinstance(d.get('csv'), str):
            return {'csv': d['csv'].replace(' \n', '\r\n')}      # mains.unpack made a blank of the return
        errs = [{k: str(e[k])[:200] for k in ('line', 'id', 'col', 'code', 'value', 'other_line') if e.get(k) not in (None, '')} for e in d['errors'][:200]]
        if errs:
            return {'errors': errs, 'more': int(d.get('more') or 0)}
        v = self._view(fid)
        if not v or v['rules'] != d['rules'] or self._fw(fid)['ops'] or self.busy(fid):
            return {'errors': [{'code': 'since'}]}
        new = {}
        for p in d['policies']:
            if not draft.RE_ID.fullmatch(str(p.get('id'))):
                raise ValueError('id')
            if len(p.get('name') or '') > 80:
                errs.append({'id': p['id'], 'code': 'name_long', 'value': p['name'][:40]})
                continue
            new[p['id']] = singles.clean('rule', p['id'], p)
            if not singles.same('rule', new[p['id']], p):
                errs.append({'id': p['id'], 'code': 'not_here', 'value': str(p.get('name') or '')[:80]})
        if errs:
            return {'errors': errs, 'more': 0}
        ops = singles.reach(v, new, d['order'], d['gone'], d['sections'])
        if len(ops) > MAXROWS:
            return {'errors': [{'code': 'csv_too_many_rows', 'value': str(MAXROWS)}], 'more': 0}
        self._fw(fid)['ops'] = ops
        return {'errors': [], 'n': len(ops)}

    def sections(self, fid, names):
        """the categories in another order; their rules come along"""
        with self.lock:
            fid = str(fid)
            self._can(fid)
            self._free(fid)
            v, x = self._have(fid), self._fw(fid)
            have = singles.apply(v, x['ops'])['sections']
            if not isinstance(names, list) or sorted(map(str, names)) != sorted(have):
                raise RollError('Die Kategorien haben sich inzwischen geändert. Versuche es noch einmal.')
            x['ops'] = [o for o in x['ops'] if o['k'] != 'order']
            if singles.apply(v, x['ops'])['sections'] != names:
                x['ops'].append({'k': 'order', 'id': 'sections', 'v': {'names': names}, 'was': singles.current(v, 'order', ''), 'at': None, 'open': []})
            self.save()

    def _look(self, fid):
        q = (self.d['fw'].get(fid) or {}).get('look')
        return q if q and self.clock() - q['t'] < LOOK_TTL else None

    def _view(self, fid):
        """what the firewall showed; None: not at all, or too long ago"""
        x = self.views.get(fid)
        if x and self.clock() - x['t'] < VIEW_TTL:
            return x['v']
        self.views.pop(fid, None)
        return None

    def _have(self, fid):
        v = self._view(fid)
        if not v:
            raise RollError(GONE_ON)
        return v

    def _old(self, fid):
        """its rules are not the ones it showed any more"""
        v = self._view(fid)
        return bool(v and self.now.get(fid) and self.now[fid] != v['rules'])

    # ---------------------------------------------------------------- the draft
    def _free(self, fid):
        """a draft that is on its way must not change any more"""
        if self.busy(fid):
            raise RollError('Auf dieser Firewall läuft gerade noch eine Änderung. Warte, bis sie fertig ist, oder brich sie ab.')

    def _src(self, fid):
        """is this the firewall the Main profile came from?"""
        return ((self.ro.main.d['main'] if self.ro.main else None) or {}).get('fw') == fid

    @staticmethod
    def _sent(fid, i):
        """the id a rule of one firewall gets on the others"""
        return 'n' + hashlib.sha256((fid + ':' + i).encode()).hexdigest()[:11]

    def _twin(self, fid, i, g, there):
        hit = singles.twin(i, there, main=1 if self._src(fid) else 2 if self._src(g) else 0)
        return hit or (self._sent(fid, i) if self._sent(fid, i) in there else next((x for x in there if self._sent(g, x) == i), None))

    def _eff(self, fid):
        return singles.effective(self._have(fid), self._fw(fid)['ops'])

    def _set(self, fid, k, i, v, at=None, top=None, todo=()):
        """one change into the draft of one firewall; what comes out as no change at all is dropped"""
        x, seen = self._fw(fid), self._have(fid)
        o = next((o for o in x['ops'] if o['k'] == k and o['id'] == i), None)
        rest = [y for y in x['ops'] if y is not o]
        was = o['was'] if o else singles.current(seen, k, i)
        n = {'k': k, 'id': i, 'v': v, 'was': was, 'at': at if at is not None or not o else o['at'], 'open': [list(t) for t in todo]}
        if top if top is not None else (o or {}).get('top'):
            n['top'] = True
        if v is None and was is None:
            x['ops'] = rest
            return
        if v is not None and singles.same(k, v, was) and (k != 'rule' or n['at'] is None or [p['id'] for p in singles.apply(seen, rest + [n])['list'] if p['how'] != 'gone'] == [p['id'] for p in singles.apply(seen, rest)['list'] if p['how'] != 'gone']):
            x['ops'] = rest
            return
        if len(rest) >= MAXOPS:
            raise RollError('Das sind zu viele Änderungen auf einmal. Übertrage zuerst, was schon wartet.')
        x['ops'] = [n if y is o else y for y in x['ops']] if o else rest + [n]

    def put(self, fid, k, i, v, at=None, top=None, also=(), new=False, seen=None):
        """v None = delete. i '' = a new one (an alias brings its name, new=True). also: the same on these firewalls. seen: when the firewall showed
        what the page is changing. -> its id"""
        with self.lock:
            fid, i = str(fid), str(i or '')
            also = [g for g in dict.fromkeys(map(str, also if isinstance(also, (list, tuple)) else [])) if g != fid]
            if k not in singles.KINDS or not (at is None or isinstance(at, str) and len(at) <= 16):
                raise RollError('Ungültige Auswahl.')
            for f in [fid] + also:
                self._can(f)
                self._have(f)
                self._free(f)
            if seen is not None and seen != self.views[fid]['t']:
                raise RollError('Die Regeln wurden inzwischen neu geladen. Öffne den Eintrag noch einmal.')
            keep = {f: copy.deepcopy(self._fw(f)['ops']) for f in [fid] + also}
            try:
                here = self._eff(fid)
                now = singles.current(here, k, i) if i else None
                if not i and k != 'aliases':
                    i, new = 'n' + secrets.token_hex(6)[:11], True
                known = now is not None or singles.current(self._have(fid), k, i) is not None
                if new and known:
                    raise RollError('Diesen Namen gibt es dort schon.')
                if not new and not known and not any(o['k'] == k and o['id'] == i for o in self._fw(fid)['ops']):
                    raise RollError('Das gibt es dort nicht mehr. Lade die Regeln neu.')
                if v is not None:
                    v = singles.clean(k, i, v)
                self._set(fid, k, i, v, at, top)
                for g in also:
                    self._also(fid, g, k, i, v, now, at, top)
            except (RollError, *BROKEN) as e:
                for f, ops in keep.items():
                    self._fw(f)['ops'] = ops
                if isinstance(e, RollError):
                    raise
                raise RollError('Das lässt sich so nicht speichern. Prüfe die Angaben.') from None
            self.save()
            return i

    def _also(self, fid, g, k, i, v, now, at, top):
        """the same change on firewall g, as far as it means the same there; now = what it was here before"""
        here, there = self._eff(fid), self._eff(g)
        if k == 'rule':
            ids = [p['id'] for p in there['policies']]
            j = i if now is None else self._twin(fid, i, g, ids)
            if v is None:
                return self._set(g, k, j, None) if j else None
            mine = singles.current(there, k, j) if j else None
            j = j or (i if singles.RE_SHARED.fullmatch(i) else self._sent(fid, i))
            p, todo = singles.carry(dict(v, id=j), now, here, there, mine)
            for a in singles.needs(p, here, there):
                self._set(g, 'aliases', a, singles.current(here, 'aliases', a))
            deny = p['action'] != 'allow'
            spot = at if at in ('', '$') else self._twin(fid, at, g, ids) if at else None
            if mine is None:
                self._set(g, k, j, p, ('' if deny else '$') if spot is None else spot, deny if top is None else top, todo)
            else:
                self._set(g, k, j, p, spot, top, todo)
            return None
        mine = singles.current(there, k, i)
        if v is None:
            return self._set(g, k, i, None) if mine is not None else None
        if k == 'aliases':
            a, todo = singles.carry_alias(v, now, mine)
            return self._set(g, k, i, a, todo=todo)
        return self._set(g, k, i, v, todo=[['local', x] for x in v.get('value') or [] if singles._local(x)])

    def drop(self, fid, k, i):
        """one change out of the draft again"""
        with self.lock:
            fid = str(fid)
            self._free(fid)
            self._fw(fid)['ops'] = [o for o in self._fw(fid)['ops'] if (o['k'], o['id']) != (k, i)]
            self.save()

    def clear(self, fid):
        with self.lock:
            self._free(str(fid))
            self._fw(str(fid)).update(ops=[])
            self._fw(str(fid)).pop('check', None)
            self.save()

    def settle(self, fid, k, i, what):
        """it has changed there since: 'mine' goes over it, 'there' stays"""
        with self.lock:
            fid = str(fid)
            self._can(fid)
            self._free(fid)
            v = self._have(fid)
            o = next((o for o in self._fw(fid)['ops'] if (o['k'], o['id']) == (k, i)), None)
            if not o or what not in ('mine', 'there'):
                raise RollError('Ungültige Auswahl.')
            if what == 'there':
                return self.drop(fid, k, i)
            o['was'] = singles.current(v, k, i)
            if o['was'] is None and o['v'] is None:
                return self.drop(fid, k, i)
            if o['was'] is None and k == 'rule' and o['at'] is None:
                o['at'] = '$' if o['v']['action'] == 'allow' else ''
            self.save()

    def fit(self, fid):
        """the firewall with the draft in it, for the page"""
        with self.lock:
            fid = str(fid)
            self._can(fid)
            v = self._have(fid)
            x = self._fw(fid)
            try:
                r = singles.apply(v, x['ops'])
                if r['done']:                                     # deleted there already
                    self._fw(fid)['ops'] = [o for o in x['ops'] if [o['k'], o['id']] not in r['done']]
                    self.save()
                known, others, e = r.pop('known'), {g: self._eff(g) for g in self.fleet.d if g != fid and self._view(g)}, singles.effective(v, x['ops'])
                twins = {p['id']: [g for g, w in others.items() if self._twin(fid, p['id'], g, [q['id'] for q in w['policies']])] for p in e['policies'] + [p['p'] for p in r['list'] if p['how'] == 'gone']}
                same = {a['name']: [g for g, w in others.items() if any(b['name'] == a['name'] for b in w['aliases'])] for a in e['aliases']}
                res = dict(r, id=fid, t=self.views[fid]['t'], old=self._old(fid), ifs=[{k: i[k] for k in ('key', 'name', 'kind', 'nets')} for i in v['ifs']], twins={k: L for k, L in twins.items() if L}, same={k: L for k, L in same.items() if L},
                           names={'now': {i: str(z.get('name') or i) for m in (e['zones'], e['addresses'], e['services']) for i, z in m.items()}}, ext=sorted(i for i, z in v['zones'].items() if z.get('kind') == 'external'), was={o['id']: o['was'] for o in x['ops'] if o['k'] == 'rule' and o['was']},
                           use={'zones': sorted(v['zones']), 'aliases': sorted(known.alias - {a['name'] for a in v['aliases'] if a['type'] in ('port', 'authgroup')}), 'addresses': sorted(known.addresses), 'services': sorted(known.services), 'prof': {k: sorted(L) for k, L in known.prof.items()}})
                res.pop('ch')
                res['geoip'] = v.get('geoip', True) is not False
                json.dumps(res)
            except BROKEN as e:
                log.warning('Rules of %s cannot be shown: %s %s', fid, type(e).__name__, str(e)[:200])
                raise RollError('Die Daten dieser Firewall passen nicht zusammen. Lade die Regeln neu.') from None
            return copy.deepcopy(res)

    # ---------------------------------------------------------------- checking, giving out
    def _ready(self, fid):
        self._can(fid)
        v = self._have(fid)
        if self._old(fid):
            raise RollError('Auf dieser Firewall hat sich inzwischen etwas geändert. Lade ihre Regeln neu.')
        r = singles.apply(v, self._fw(fid)['ops'])
        if not self._fw(fid)['ops']:
            raise RollError('Für diese Firewall ist nichts geändert.')
        if not r['ready']:
            raise RollError('Es ist noch nicht alles entschieden.')
        return v, r

    @staticmethod
    def _body(v, r):
        """the change as it travels, to be tried or to be done"""
        return {'base': v['rules'], 'z': pack(r['ch'])}

    @staticmethod
    def _ids(F):
        F = list(dict.fromkeys(map(str, F if isinstance(F, list) else [])))
        if not F:
            raise RollError('Wähle mindestens eine Firewall.')
        return F

    def check(self, F):
        with self.lock:
            ask = {}
            for fid in self._ids(F):
                self._free(fid)
                v, r = self._ready(fid)
                c = self._fw(fid).get('check') or {}
                if c.get('sha') != r['sha'] or c['bad']:
                    ask[fid] = dict({'id': secrets.token_hex(8), 'what': self.TRY, 't': int(self.clock()), 'sha': r['sha']}, **self._body(v, r))
            for fid, q in ask.items():
                self._fw(fid)['look'] = q
                self._fw(fid).pop('err', None)
                self._fw(fid).pop('check', None)
            self.save()

    def busy(self, fid=None):
        return any((x.get('job') or {}).get('s') in LIVE + ('held',) for i, x in self.d['fw'].items() if fid in (None, i))

    def _other(self, fid):
        return self.busy(fid) or self.ro.waits(fid) or bool(self.ro.main and self.ro.main.busy(fid))

    def release(self, F, password, shas, first, uid=None):
        """sign one job for every chosen firewall; only the first may go"""
        with self.lock:
            F, todo, shas = self._ids(F), {}, shas if isinstance(shas, dict) else {}
            if str(first) not in F:
                raise RollError('Wähle die Firewall, die zuerst an der Reihe ist.')
            for fid in F:
                if self._other(fid):
                    raise RollError('Auf einer dieser Firewalls läuft gerade eine andere Änderung. Warte, bis sie fertig ist.')
                v, r = self._ready(fid)
                if r['sha'] != shas.get(fid):
                    raise RollError('Seit der Vorschau hat sich etwas geändert. Sieh sie dir noch einmal an.')
                c = self._fw(fid).get('check') or {}
                if c.get('sha') != r['sha'] or c['bad']:
                    raise RollError('Die Firewall hat das noch nicht geprüft.')
                todo[fid] = (v, r)
            priv, rid = self.ro._open(password, uid), secrets.token_hex(8)
            for fid, (v, r) in todo.items():
                self._fw(fid)['job'] = dict(self.ro.job(priv, fid, dict(self._body(v, r), do=self.KIND)), s='queued' if fid == str(first) else 'held', kind=self.KIND, r=rid, t=int(self.clock()), n=r['ch_n'])
            self.ro._write()                                      # the number of a job must never come twice
            self.save()

    def _round(self, rid):
        return {i: x['job'] for i, x in self.d['fw'].items() if (x.get('job') or {}).get('r') == str(rid)}

    def rest(self, rid):
        """the first one has it: now the others"""
        with self.lock:
            J = self._round(rid)
            if not any(j['s'] == 'held' for j in J.values()) or any(j['s'] in LIVE for j in J.values()):
                raise RollError('Das geht gerade nicht.')
            for fid, j in J.items():
                if j['s'] == 'held':
                    if self._old(fid):
                        raise RollError('Auf einer dieser Firewalls hat sich inzwischen etwas geändert. Brich ab und prüfe sie noch einmal.')
                    j['s'] = 'queued'
            self.save()

    def cancel(self, rid):
        """nothing goes out any more; the drafts stay. A change on trial comes to its own end"""
        with self.lock:
            for fid, j in self._round(rid).items():
                quiet = self.clock() - (self.fleet.d.get(fid) or {}).get('t', 0) > QUIET
                if j['s'] in ('held', 'asked') or j['s'] == 'queued' and (quiet or not j.get('sent')) or j['s'] == 'trial' and quiet:
                    j.update(s='out')
                    j.pop('msg', None)
            self.save()

    def can_undo(self, fid):
        """the last change that worked, as long as the firewall keeps it: a refusal in between changes nothing about that"""
        x = self.d['fw'].get(fid) or {}
        j = x.get('job') or {}
        back = x.get('back') or (j.get('job') if j.get('kind') == self.KIND and j.get('s') == 'ok' else None)
        return bool(back) and j.get('s') not in LIVE + ('held',) and (self.ro.d['fw'].get(fid) or {}).get('undo') == back

    def undo(self, F, password, uid=None):
        with self.lock:
            F = self._ids(F)
            for fid in F:
                self._can(fid)
                if not self.can_undo(fid) or self._other(fid):
                    raise RollError('Das lässt sich dort nicht mehr zurücknehmen.')
            priv, rid = self.ro._open(password, uid), secrets.token_hex(8)
            for fid in F:
                x = self._fw(fid)
                x['job'] = dict(self.ro.job(priv, fid, {'do': 'undo', 'job': self.ro.d['fw'][fid]['undo']}), s='queued', kind='undo', r=rid, t=int(self.clock()), n=x['job'].get('n'))
            self.ro._write()
            self.save()

    # ---------------------------------------------------------------- the firewall's side: with every report (rollout.exchange), under the lock
    def wants(self, fid):
        j = (self.d['fw'].get(fid) or {}).get('job') or {}
        return bool(self._look(fid)) or (j.get('s') == 'queued' and not j.get('sent'))

    def asked(self, fid, jid):
        j = (self.d['fw'].get(fid) or {}).get('job') or {}
        return j.get('job') == jid and j.get('s') == 'asked'

    def exchange(self, fid, said, out):
        m = said.get('main')
        if isinstance(m, dict) and RE_HEX64.fullmatch(str(m.get('rules'))):
            self.now[fid] = str(m['rules'])
        x = self.d['fw'].get(fid)
        if not x:
            return
        part = lambda: json.dumps([x.get(k) for k in ('look', 'job', 'err')], sort_keys=True)      # noqa: E731
        was, a, q = part(), said.get('look'), self._look(fid)
        if q and isinstance(a, dict) and a.get('id') == q['id']:
            self._got(fid, x, q, a)
        j = x.get('job') or {}
        if j.get('s') in LIVE + ('held',):
            self._hear(fid, x, j, said)
            if j['s'] == 'queued' and 'job' not in out:
                out['job'] = j['msg']
                j['sent'] = True
            if j['s'] == 'trial':
                out['stay'] = True
            if j['s'] in LIVE + ('held',) and j['until'] < self.clock():
                j.update(s='late')
                j.pop('msg', None)
        q = self._look(fid)
        if q and 'job' not in out:
            out['job'] = {'look': {k: q[k] for k in ('id', 'what', 'z', 'base') if k in q}}
        if was != part():
            self.save()

    def _got(self, fid, x, q, a):
        x.pop('look')
        try:
            if a.get('err'):
                raise ValueError(str(a['err']) if RE_CODE.fullmatch(str(a['err'])) else 'failed')
            if q['what'] == self.TRY:
                x['check'] = {'sha': q['sha'], 'bad': [[b[0], b[1][:40], b[2]] for b in (_strs(b, 3) for b in a['bad'][:200] if isinstance(b, list)) if len(b) == 3]}
                return
            d = unpack(a.get('z'))
            if q['what'] == 'csv':
                self.tables[fid] = dict(self._table(fid, d), t=int(self.clock()))
                return
            if q['what'] == 'pick':
                rows = lambda k, n: [r for r in ([str(y)[:120] for y in r] for r in d[k][:20000] if isinstance(r, list)) if len(r) == n]      # noqa: E731
                self.picks[fid] = {'t': int(self.clock()), 'devs': rows('devs', 3), 'apps': rows('apps', 3), 'aliases': rows('aliases', 3), 'outside': rows('outside', 2)}
                return
            singles.apply(_shape(d), [])                          # what cannot be reckoned with is not usable
        except BROKEN as e:
            log.warning('Answer of firewall %s is not usable: %s', fid, str(e)[:100])
            x['err'] = 'big' if str(e) == 'big' else 'failed'
            return
        self.views[fid] = {'t': int(self.clock()), 'v': d}
        self.now[fid] = d['rules']

    def _hear(self, fid, x, j, said):
        d = said.get('done')
        if isinstance(d, dict) and d.get('id') == j['job']:
            j.update(s=d.get('s') if d.get('s') in ('ok', 'back', 'refused') else 'refused', why=_strs([d.get('why')])[0] if isinstance(d.get('why'), str) else '', at=int(self.clock()))
            j.pop('msg', None)
            x.pop('check', None)
            if j['s'] == 'ok':
                self.views.pop(fid, None)                         # it looks different now
                x['back'] = j['job'] if j['kind'] == self.KIND else None
                if j['kind'] == self.KIND:
                    x['ops'] = []
        elif j['s'] != 'held' and said.get('trial') == j['job']:
            j['s'] = 'trial'
        elif j['s'] != 'held' and said.get('proposal') == j['job']:
            j['s'] = 'asked'

    def gone(self, fid):
        """removed, uncoupled, right taken away"""
        for m in (self.views, self.picks, self.now, self.tables):
            m.pop(fid, None)
        if self.d['fw'].pop(fid, None) is not None:
            self.save()

    # ---------------------------------------------------------------- for the page
    def public(self):
        with self.lock:
            out = {}
            for i, f in self.fleet.d.items():
                x = self.d['fw'].get(i) or {}
                out[i] = {'may': self.ro.may_or_old(i, 'edit'), 'look': (self._look(i) or {}).get('what'), 'err': x.get('err'), 'have': (self.views[i]['t'] if self._view(i) else None), 'old': self._old(i), 'n': len(x.get('ops') or []), 'rev': _sha(x.get('ops') or [])[:12],
                          'check': x.get('check'), 'job': {k: v for k, v in (x.get('job') or {}).items() if k != 'msg'} or None, 'undo': self.can_undo(i)}
            return copy.deepcopy({'fw': out})
