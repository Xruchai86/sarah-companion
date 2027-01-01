# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Every other area of the firewalls: settings and entries of OPNsense and of SC Deck, all in one shape (central_areas.py on the firewall). Draft, check,
release, first one then the others, the way back: the same as for single rules (edits.py). What a page or a table is called here and where it stands in
the menu says static/zentrale-bereiche.js; its fields come from the firewall, so nothing here has to know them.

  a thing    {area, kind: list | page, ops, form: [[field, label, type, help, advanced, secret]], rows: {id: {field: value}}, sums, new, options: {field:
             [[value, label]]}, takes, gives}. A secret is only ever true (there is one) or None
  acts       [[name, label, what it does]]: its buttons. Pressing one is a step too, op run, data {act}; nothing takes it back
  a step     {thing, op: set | add | del | run, id, data, was, sum, open, name}. New entries are "new:1"; another step names one as {new:1} or {new:1.field}
  a show     what is going on there right now, logs too: {thing, kind: show, form: its columns, ask: what can be asked for, rows: [[id, {column: text}, [buttons]]]}.
             Kept in memory for a while under the number of the look, never on disk. Its buttons are steps like the others and bring their own area
  consent    each area needs its own, given on the firewall (report.allow). It judges every job itself again, by the thing, not by what a job says
  secrets    typed here they stay in the draft, readable for this app only (areas.json, 0600), and are never shown again. They go with the draft"""
import copy
import hashlib
import hmac
import json
import logging
import re
import secrets

from .edits import MAXOPS, Edits
from .fleet import MORE, allowed
from .mains import BROKEN, CONTROL, pack, unpack
from .rollout import RollError, _strs

log = logging.getLogger('sarah.areas')
FROM_SERVER = ('fw_plugins', 'fw_packages', 'fw_news')       # the firewall asks its update server for these, a narrower search does not help
RE_THING, RE_FIELD, RE_USE = re.compile(r'[a-z][a-z0-9_.]{0,63}'), re.compile(r'[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,3}'), re.compile(r'\{(new:[1-9][0-9]{0,2})(?:\.([A-Za-z0-9_-]{1,64}))?\}')
RE_ACT, RE_SUM, MAXVAL = re.compile(r'[a-z][a-z0-9_]{0,30}'), re.compile(r'[0-9a-f]{64}'), 65536
GONE_ON = 'Diese Firewall hat das noch nicht gezeigt. Lade es zuerst.'
NAMES = ('descr', 'description', 'name', 'hostname', 'host', 'network', 'target', 'ident', 'interface', 'tag', 'if')
RE_ITEM = re.compile(r'\{#([1-9][0-9]?)(?:\.([A-Za-z0-9_-]{1,64}))?\}')
RE_TUN, MAXPLAN = re.compile(r'[0-9A-Za-z._-]{1,64}'), 200


def title(row):
    """how an entry is called, by its own fields"""
    return next((row[k][:80] for k in NAMES if isinstance(row.get(k), str) and row[k]), '')


def _facts(f):
    """how much a log holds and what there is to filter for; only numbers and short words get through"""
    if f is None:
        return None
    num = lambda x: type(x) is int and 0 <= x < 1 << 50      # noqa: E721,E731
    if not isinstance(f['n'], dict) or not all(k in ('total', 'allowed', 'blocked', 'failed', 'alerts') and num(v) for k, v in f['n'].items()) or not num(f['now']) or not num(f['min']) or not isinstance(f['note'], str):
        raise ValueError('facts')
    if not isinstance(f['hist'], list) or len(f['hist']) > 100 or not all(isinstance(h, list) and len(h) == 2 and all(num(x) for x in h) for h in f['hist']):
        raise ValueError('facts')
    if not isinstance(f['can'], dict) or not all(RE_FIELD.fullmatch(k) and isinstance(L, list) and len(L) <= 300 and all(isinstance(x, str) and len(x) <= 200 for x in L) for k, L in f['can'].items()):
        raise ValueError('facts')
    return {'n': f['n'], 'hist': f['hist'], 'now': f['now'], 'min': f['min'], 'note': f['note'][:400], 'can': f['can']}


def _shape_show(d, thing, page):
    text = lambda L, n: isinstance(L, list) and len(L) == n and all(isinstance(x, str) for x in L)      # noqa: E731
    m = d['meta']
    if d['thing'] != thing or d['page'] != page or m['kind'] != 'show' or not isinstance(d['cat'], list) or not all(text(c, 3) and RE_THING.fullmatch(c[0]) for c in d['cat']):
        raise ValueError('show')
    if not all(isinstance(f, list) and len(f) == 6 and text(f[:4], 4) and RE_FIELD.fullmatch(f[0]) for f in m['form']) or not all(isinstance(a, list) and len(a) in (5, 6) and text(a[:4], 4) and RE_ACT.fullmatch(a[0]) for a in m['acts']):
        raise ValueError('form')
    if not all(isinstance(q, list) and len(q) == 6 and text(q[:4], 4) and RE_FIELD.fullmatch(q[0]) and q[0] != 'act' and isinstance(q[4], list) and (q[2] not in ('dropdown', 'multi', 'multi_more') or all(text(o, 2) for o in q[4])) for L in [m['ask'], *(a[5] for a in m['acts'] if len(a) > 5)] for q in L):
        raise ValueError('ask')
    known, acts = {f[0] for f in m['form']}, {a[0] for a in m['acts']}
    if not isinstance(d['rows'], list) or len(d['rows']) > 200 or not all(isinstance(r, list) and len(r) == 3 and isinstance(r[0], str) and len(r[0]) <= 1000 and isinstance(r[1], dict) and set(r[1]) <= known and all(isinstance(v, str) for v in r[1].values()) and isinstance(r[2], list) and set(r[2]) <= acts for r in d['rows']):
        raise ValueError('rows')
    if not isinstance(d['q'], dict) or not all(isinstance(v, str) for v in d['q'].values()) or not (d['need'] is None or isinstance(d['need'], str)):
        raise ValueError('q')
    return {'thing': thing, 'page': page, 'facts': _facts(d.get('facts')), 'more': d['more'] is True, 'need': d['need'], 'q': d['q'], 'rows': d['rows'], 'meta': {k: m[k] for k in ('area', 'form', 'acts', 'ask')}}


def _shape(d):
    """everything below relies on"""
    text = lambda *L: all(isinstance(x, str) for x in L)      # noqa: E731
    if not isinstance(d, dict) or not isinstance(d.get('cat'), list) or not isinstance(d.get('things'), dict) or not all(isinstance(c, list) and len(c) == 3 and text(*c) and RE_THING.fullmatch(c[0]) for c in d['cat']):
        raise ValueError('shape')
    for n, t in d['things'].items():
        if not RE_THING.fullmatch(n) or not text(t['area'], t['kind'], *t['ops']) or not all(isinstance(f, list) and len(f) == 6 and text(*f[:4]) and RE_FIELD.fullmatch(f[0]) for f in t['form']):
            raise ValueError('form')
        if not all(isinstance(a, list) and len(a) == 3 and text(*a) and RE_ACT.fullmatch(a[0]) for a in t.setdefault('acts', [])) or bool(t['acts']) != ('run' in t['ops']):
            raise ValueError('acts')
        known, secret = {f[0] for f in t['form']}, {f[0] for f in t['form'] if f[5]}
        if not isinstance(t['rows'], dict) or set(t['rows']) != set(t['sums']) or not all(isinstance(s, str) and RE_SUM.fullmatch(s) for s in t['sums'].values()):
            raise ValueError('rows')
        for r in list(t['rows'].values()) + ([t['new']] if t.get('new') else []):
            if not isinstance(r, dict) or not all(k in known and (v in (True, None) if k in secret else isinstance(v, str)) for k, v in r.items()):
                raise ValueError('values')
        if not all(isinstance(o, list) and len(o) == 2 and text(*o) for L in t['options'].values() for o in L) or not all(isinstance(L, list) and text(*L) for L in t['takes'].values()) or not (t.get('gives') is None or text(t['gives'])):
            raise ValueError('options')
        if t.get('device') is not None and not (isinstance(t['device'], list) and len(t['device']) == 2 and text(*t['device']) and re.fullmatch(r'[a-z0-9]{1,12}%s', t['device'][0])):
            raise ValueError('device')
    return d


def _plain(v):
    """only what a page needs to remember: short texts, yes and no, lists and names of them"""
    return type(v) is bool or isinstance(v, str) and not CONTROL.search(v) or isinstance(v, list) and all(map(_plain, v)) or isinstance(v, dict) and all(isinstance(k, str) and not CONTROL.search(k) and _plain(x) for k, x in v.items())      # noqa: E721


def _ways(takes, thing, gives):
    """by what a field names an entry of that kind: '' its id, else one of its fields. "wg_server:device" says it for this field alone"""
    return [x.partition(':')[2] or gives for x in takes or [] if x.partition(':')[0] == thing and (':' in x or gives is not None)]


def _names(have, a, b):
    """does the entry a name the entry b? Where the firewall does not show by what b is named, the kinds of both decide"""
    t, u = have.get(a['thing']) or {}, have.get(b['thing']) or {}
    row, it = (t.get('rows') or {}).get(a['id']) or {}, (u.get('rows') or {}).get(b['id']) or {}
    dev = u.get('device')                                        # OPNsense makes this name from a number: ["wg%s", "instance"]
    for k, L in (t.get('takes') or {}).items():
        v = row.get(k)
        for by in _ways(L, b['thing'], u.get('gives') or '') if isinstance(v, str) and v else []:
            w = b['id'] if by == '' else dev[0] % it[dev[1]] if by == 'device' and dev and isinstance(it.get(dev[1]), str) else it.get(by)
            if not isinstance(w, str) or w in re.split(r'[,\n]', v):
                return True
    return False


class Areas(Edits):
    AREA = 'areas'                                               # any of fleet.MORE; which one a change needs, _can() looks at
    KIND, TRY, FILE = 'areas', 'areas_try', 'areas'

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.shown = {}                                           # firewall -> {number of the look: {t, d | err}}

    # ---------------------------------------------------------------- who may what
    def _allow(self, fid):
        return set(allowed((self.fleet.d.get(fid) or {}).get('report') or {})) & {'edit', *MORE}      # edit: policies that come with a new network

    def _can(self, fid, things=()):
        if fid not in self.fleet.d or 'areas' not in ((self.fleet.d[fid].get('report') or {}).get('can') or []):
            raise RollError('SC Deck auf dieser Firewall ist dafür zu alt. Aktualisiere es dort zuerst.' if fid in self.fleet.d else 'Diese Firewall ist nicht verbunden.')
        why = self.ro._may(fid, self.AREA)
        if why and why != 'area':
            raise RollError({'off': 'Diese Firewall ist nicht verbunden.', 'wait': 'Diese Firewall schickt ihre Daten gleich. Versuche es noch einmal.', 'key': 'Diese Firewall kennt das Freigabe-Passwort noch nicht. Stimme dort unter System › SC Manager zu.'}.get(
                why, 'Diese Firewall darf nur angesehen werden. Ändern lässt sich das nur dort, unter System › SC Manager.'))
        ok, cat = self._allow(fid), self._cat(fid)
        if not ok or any(cat.get(t, ('',))[0] not in ok for t in things if t in cat):
            raise RollError('Diesem Bereich wurde auf der Firewall noch nicht zugestimmt. Das geht dort unter System › SC Manager.')

    # ---------------------------------------------------------------- what the firewalls showed: never on disk
    def _cat(self, fid):
        """thing -> (area, kind), in the order of the firewall"""
        return {n: (a, k) for n, a, k in (self.views.get(fid) or {}).get('cat') or []}

    def _have(self, fid):
        """the things it showed within the last hour"""
        x = self.views.get(fid) or {}
        return {n: t for n, t in (x.get('things') or {}).items() if self.clock() - t['t'] < 3600}

    def _one(self, fid, thing):
        t = self._have(fid).get(thing)
        if not t:
            raise RollError(GONE_ON)
        return t

    def ask(self, fid, things):      # pylint: disable=arguments-renamed
        """things [] = only the catalogue"""
        with self.lock:
            fid = str(fid)
            if not isinstance(things, list) or len(things) > 60 or not all(isinstance(t, str) and RE_THING.fullmatch(t) for t in things):
                raise RollError('Ungültige Auswahl.')
            self._can(fid, things)
            x = self._fw(fid)
            x['look'] = {'id': secrets.token_hex(8), 'what': 'areas', 't': int(self.clock()), 'things': things, 'z': pack({'things': things})}
            x.pop('err', None)
            self.save()

    def look(self, fid, thing, q, page=1):
        """ask for one page of what is going on there -> the number of the look. seen() has the answer"""
        with self.lock:
            fid = str(fid)
            if not isinstance(thing, str) or not RE_THING.fullmatch(thing) or type(page) is not int or not 0 < page <= 500 or not isinstance(q, dict) or len(q) > 20 or not all(  # noqa: E721
                    RE_FIELD.fullmatch(str(k)) and isinstance(v, str) and len(v) <= 200 and not re.search(r'[\x00-\x1f\x7f]', v) for k, v in q.items()):
                raise RollError('Das lässt sich so nicht suchen. Prüfe die Angaben.')
            self._can(fid, [thing])
            x, old = self._fw(fid), self._look(fid)
            if old and old['what'] != 'show':
                raise RollError('Diese Firewall antwortet gerade noch auf etwas anderes. Versuche es gleich noch einmal.')
            n = secrets.token_hex(8)
            x['look'] = {'id': n, 'what': 'show', 't': int(self.clock()), 'thing': thing, 'page': page, 'z': pack({'thing': thing, 'q': q, 'page': page})}
            self.save()
            return n

    def _kept(self, fid):
        """the last few answers of the last hour"""
        K = {n: a for n, a in list(self.shown.get(fid, {}).items())[-8:] if self.clock() - a['t'] < 3600}
        self.shown[fid] = K
        return K

    def seen(self, fid, n):
        """{wait} or what the firewall showed"""
        slow = 'Die Firewall hat zu lange gebraucht. Suche genauer.'
        with self.lock:
            fid = str(fid)
            self._can(fid, [])
            q, a = self._look(fid) or {}, self._kept(fid).get(str(n))
            if q.get('id') == n:
                return {'wait': True}
            if a and a.get('d') and a['d']['meta']['area'] in self._allow(fid):
                return copy.deepcopy(dict(a['d'], t=a['t']))
            if (a or {}).get('thing') in FROM_SERVER:
                slow = 'Die Firewall hat zu lange gebraucht. Vielleicht antwortet ihre Update-Quelle nicht. Das prüfst du unter „Letzter Lauf“ mit „Verbindung zum Server prüfen“.'
            raise RollError({'value': 'So lässt sich dort nicht suchen. Prüfe die Suche.', 'area': 'Diesem Bereich wurde auf der Firewall noch nicht zugestimmt. Das geht dort unter System › SC Manager.', 'timeout': slow, 'dns': 'Die Firewall findet ihre Update-Quelle nicht, weil ihr DNS keine Antwort gibt. Prüfe dort DNS und Internet.',
                             'failed': 'Die Firewall konnte das nicht liefern.'}.get((a or {}).get('err'), 'Das ist nicht mehr da. Lade es noch einmal.'))

    def _got(self, fid, x, q, a):
        if q['what'] == 'show':
            x.pop('look')
            e, now = {'t': int(self.clock())}, int(self.clock())
            try:
                if a.get('err'):
                    e['err'] = a['err'] if a['err'] in ('value', 'area', 'timeout', 'dns') else 'failed'
                else:
                    d = unpack(a.get('z'))
                    e['d'] = _shape_show(d, q['thing'], q['page'])
                    self.views.setdefault(fid, {'cat': [], 'things': {}})['cat'] = d['cat']
            except BROKEN as f:
                log.warning('Answer of firewall %s is not usable: %s', fid, str(f)[:100])
                e['err'] = 'failed'
            self._kept(fid)[q['id']] = dict(e, t=now, thing=q['thing'])
            return
        if q['what'] == self.TRY:
            x.pop('look')
            try:
                if a.get('err'):
                    raise ValueError(str(a['err'])[:40])
                bad = [[int(b[0]) if str(b[0]).isdigit() else -1] + [CONTROL.sub(' ', s)[:400] for s in _strs(b[1:], 3)] for b in a['bad'][:200] if isinstance(b, list) and len(b) == 4]
                bad = [b for b in bad if len(b) == 4]
                x['check'] = {'sha': q['sha'], 'bad': [b for b in bad if not b[1].startswith('note_')], 'note': [b for b in bad if b[1].startswith('note_')]}      # only worth knowing: does not hold it up
            except BROKEN as e:
                log.warning('Answer of firewall %s is not usable: %s', fid, str(e)[:100])
                x['err'] = 'failed'
            return
        x.pop('look')
        try:
            if a.get('err'):
                raise ValueError(str(a['err'])[:40])
            d = _shape(unpack(a.get('z')))
            if set(d['things']) - set(q['things']) or (set(q['things']) - set(d['things'])) & {c[0] for c in d['cat']}:      # what is not in its list this version does not have
                raise ValueError('things')
        except BROKEN as e:
            log.warning('Answer of firewall %s is not usable: %s', fid, str(e)[:100])
            x['err'] = 'big' if str(e) == 'big' else 'failed'
            return
        v, now = self.views.setdefault(fid, {'cat': [], 'things': {}}), int(self.clock())
        v['cat'] = d['cat']
        v['things'].update({n: dict(t, t=now) for n, t in d['things'].items()})

    # ---------------------------------------------------------------- the draft
    def _new(self, ops):
        have = {int(o['id'][4:]) for o in ops if o['op'] == 'add'}
        return 'new:%d' % next(n for n in range(1, 1000) if n not in have)

    def _uses(self, ops, i):
        return [o for o in ops if any(m[0] == i for v in o['data'].values() if isinstance(v, str) for m in RE_USE.findall(v))]

    def _clean(self, t, ops, thing, data):
        """what was typed, against the form the firewall showed. Whether it is right, OPNsense says when it tries it"""
        F = {f[0]: f for f in t['form']}
        if not isinstance(data, dict) or not data:
            raise RollError('Es ist nichts geändert.')
        for k, v in data.items():
            if k not in F or not isinstance(v, str) or len(v) > MAXVAL or CONTROL.search(v):
                raise RollError('Das lässt sich so nicht speichern. Prüfe die Angaben.')
            for i, part in RE_USE.findall(v):
                o = next((o for o in ops if o['op'] == 'add' and o['id'] == i), None)
                if o is None or part not in _ways(t['takes'].get(k), o['thing'], o.get('gives') or ''):
                    raise RollError('Dieser Eintrag passt hier nicht.')
        return {k: v for k, v in data.items() if not (F[k][5] and v == '')}      # an empty secret: leave the one that is there

    def _press(self, fid, thing, i, act):
        """a button there. It waits in the draft like everything else; one per entry, and not together with another change of it"""
        x, t = self._fw(fid), self._one(fid, thing)
        a = next((a for a in t['acts'] if a[0] == act), None)
        if a is None or i not in t['rows']:
            raise RollError('Das gibt es dort nicht mehr. Lade es neu.')
        o = next((o for o in x['ops'] if (o['thing'], o['id']) == (thing, i)), None)
        if o and o['op'] != 'run':
            raise RollError('Für diesen Eintrag wartet schon eine Änderung. Übertrage oder verwirf zuerst sie.')
        if not o and len(x['ops']) >= MAXOPS:
            raise RollError('Das sind zu viele Änderungen auf einmal. Übertrage zuerst, was schon wartet.')
        n = {'thing': thing, 'op': 'run', 'id': i, 'data': {'act': act}, 'was': {}, 'sum': t['sums'][i], 'open': [], 'name': title(t['rows'][i])}
        x['ops'] = [n if y is o else y for y in x['ops']] if o else x['ops'] + [n]
        return i

    def _press_show(self, fid, thing, i, act, data=None):
        """a button on something that is going on there: only what the firewall offered for this very row. data: what the button itself asks for"""
        x = self._fw(fid)
        for a in reversed(list(self._kept(fid).values())):
            m = a['d']['meta'] if a.get('d') and a['d']['thing'] == thing else None
            b = next((b for b in m['acts'] if b[0] == act), None) if m else None
            r = next((r for r in a['d']['rows'] if r[0] == i and act in r[2]), None) if b and not b[4] else None
            if b and (r if not b[4] else i == ''):
                break
        else:
            raise RollError('Das gibt es dort nicht mehr. Lade es neu.')
        self._acts(fid, [b[3]])
        ask, data = {q[0]: q for q in (b[5] if len(b) > 5 else [])}, data if isinstance(data, dict) else {}
        if not set(data) <= set(ask) or not all(isinstance(v, str) and len(v) <= 200 and '\n' not in v and not CONTROL.search(v) for v in data.values()):
            raise RollError('Diese Angabe passt hier nicht.')
        data = {k: data.get(k, q[3]).strip() for k, q in ask.items()}
        for k, q in ask.items():
            if q[5] and not data[k]:
                raise RollError('Es fehlt noch: %s' % q[1])
            if q[2] == 'dropdown' and data[k] not in [o[0] for o in q[4]]:
                raise RollError('Diese Angabe passt hier nicht.')
        o = next((o for o in x['ops'] if (o['thing'], o['id']) == (thing, i)), None)
        if not o and len(x['ops']) >= MAXOPS:
            raise RollError('Das sind zu viele Änderungen auf einmal. Übertrage zuerst, was schon wartet.')
        n = {'thing': thing, 'op': 'run', 'id': i, 'data': {'act': act, **{k: v for k, v in data.items() if v}}, 'was': {}, 'sum': None, 'open': [], 'name': next((v[:80] for f in m['form'] for v in [r[1].get(f[0])] if v), '') if r else '', 'show': b[:4], 'said': [[ask[k][1], v] for k, v in data.items() if v]}
        x['ops'] = [n if y is o else y for y in x['ops']] if o else x['ops'] + [n]
        self.save()
        return i

    def _acts(self, fid, areas):
        if not set(areas) <= self._allow(fid):
            raise RollError('Diesem Bereich wurde auf der Firewall noch nicht zugestimmt. Das geht dort unter System › SC Manager.')

    def _set(self, fid, thing, i, data):      # pylint: disable=arguments-renamed
        x, t = self._fw(fid), self._one(fid, thing)
        ops = x['ops']
        o = next((o for o in ops if (o['thing'], o['id']) == (thing, i)), None)
        if o and o['op'] == 'run':
            raise RollError('Für diesen Eintrag wartet schon eine Aktion. Übertrage oder verwirf zuerst sie.')
        if not i and t['kind'] == 'list':
            i, o = self._new(ops), None
            if 'add' not in t['ops'] or data is None:
                raise RollError('Das geht dort nicht.')
            n = {'thing': thing, 'op': 'add', 'id': i, 'data': self._clean(t, ops, thing, data), 'was': None, 'sum': None, 'open': [], 'gives': t.get('gives')}
        elif i.startswith('new:'):
            if not o:
                raise RollError('Das gibt es nicht mehr.')
            if data is None:
                if self._uses(ops, i):
                    raise RollError('Eine andere Änderung in diesem Entwurf braucht diesen Eintrag noch. Verwirf zuerst sie.')
                x['ops'] = [y for y in ops if y is not o]
                return i
            new = self._clean(t, ops, thing, data)
            if any(m[0] == i for v in new.values() for m in RE_USE.findall(v)):
                raise RollError('Dieser Eintrag passt hier nicht.')
            n = dict(o, data=dict(o['data'], **new), open=[k for k in o['open'] if k not in new])
        else:
            if i not in t['rows']:
                raise RollError('Das gibt es dort nicht mehr. Lade es neu.')
            row, summ = t['rows'][i], t['sums'][i]
            if data is None:
                if 'del' not in t['ops']:
                    raise RollError('Das lässt sich dort nicht löschen.')
                n = {'thing': thing, 'op': 'del', 'id': i, 'data': {}, 'was': {k: v for k, v in row.items() if v not in ('', None)}, 'sum': summ, 'open': []}
            else:
                if 'set' not in t['ops']:
                    raise RollError('Das lässt sich dort nicht ändern.')
                old = o['data'] if o and o['op'] == 'set' else {}
                new = dict(old, **self._clean(t, ops, thing, data))
                sec = {f[0] for f in t['form'] if f[5]}
                new = {k: v for k, v in new.items() if k in sec or v != row.get(k, '')}
                n = {'thing': thing, 'op': 'set', 'id': i, 'data': new, 'was': {k: row.get(k, '' if k not in sec else None) for k in new}, 'sum': o['sum'] if o else summ, 'open': [k for k in (o or {}).get('open', []) if k not in data]}
                if not new:
                    x['ops'] = [y for y in ops if y is not o]
                    return i
        n['name'] = title({**(t['rows'].get(i) or {}), **{k: v for k, v in n['data'].items() if not RE_USE.search(v)}})
        if not o and len(ops) >= MAXOPS:
            raise RollError('Das sind zu viele Änderungen auf einmal. Übertrage zuerst, was schon wartet.')
        x['ops'] = [n if y is o else y for y in ops] if o else ops + [n]
        return i

    def put(self, fid, thing, i, data, also=(), seen=None, act=None):      # pylint: disable=arguments-differ,arguments-renamed
        """data None = delete. act: press this button instead. i '' = a new entry, or the page itself. also: the same on these firewalls. seen: when the firewall showed it -> its id"""
        with self.lock:
            fid, thing, i = str(fid), str(thing or ''), str(i or '')
            also = [g for g in dict.fromkeys(map(str, also if isinstance(also, (list, tuple)) else [])) if g != fid]
            if act is not None and self._cat(fid).get(thing, ('', ''))[1] == 'show':
                if also:
                    raise RollError('Das geht nur auf einer Firewall. Auf den anderen läuft etwas anderes.')
                self._can(fid, [thing])
                self._free(fid)
                return self._press_show(fid, thing, i, str(act), data)
            for f in [fid] + also:
                self._can(f, [thing])
                self._one(f, thing)
                self._free(f)
            if seen is not None and seen != self._one(fid, thing)['t']:
                raise RollError('Das wurde inzwischen neu geladen. Öffne den Eintrag noch einmal.')
            keep = {f: copy.deepcopy(self._fw(f)['ops']) for f in [fid] + also}
            try:
                if act is not None:
                    j = self._press(fid, thing, i, str(act))
                    for g in also:
                        k = self._twin(fid, g, thing, i)
                        if k is None:
                            raise RollError('Auf %s gibt es diesen Eintrag nicht eindeutig. Nimm sie heraus oder ändere ihn dort einzeln.' % self._name(g))
                        self._press(g, thing, k, str(act))
                else:
                    j = self._set(fid, thing, i, data)
                    for g in also:
                        self._also(fid, g, thing, i, j, data)
            except (RollError, *BROKEN) as e:
                for f, ops in keep.items():
                    self._fw(f)['ops'] = ops
                if isinstance(e, RollError):
                    raise
                raise RollError('Das lässt sich so nicht speichern. Prüfe die Angaben.') from None
            self.save()
            return j

    def many(self, plan, tunnel=None):
        """{firewall: [{thing, id, v}]}: entries that belong together, like a new network; v None deletes. {#1} in a value = what the first of them becomes,
        {#1.device} a name OPNsense makes for it. All of it or nothing. tunnel: what the page of tunnels keeps about it, see _tunnel()"""
        with self.lock:
            good = lambda s: isinstance(s, dict) and isinstance(s.get('thing'), str) and isinstance(s.get('id'), str) and 'v' in s and (s['v'] is None and s['id'] or isinstance(s['v'], dict) and all(isinstance(v, str) for v in s['v'].values()))      # noqa: E731
            if not isinstance(plan, dict) or not plan or not all(isinstance(L, list) and 0 < len(L) <= MAXPLAN and all(good(s) for s in L) for L in plan.values()):
                raise RollError('Das lässt sich so nicht speichern. Prüfe die Angaben.')
            for f, L in plan.items():
                self._can(f, [s['thing'] for s in L])
                self._free(f)
                for s in L:
                    self._one(f, s['thing'])
            note = self._tunnel(plan, tunnel)
            keep = {f: copy.deepcopy(self._fw(f)['ops']) for f in plan}
            try:
                for f, L in plan.items():
                    made = {}
                    use = lambda m: '{%s%s}' % (made[m[1]][0], '.' + (m[2] or made[m[1]][1]) if m[2] or made[m[1]][1] else '')      # noqa: E731,B023  pylint: disable=cell-var-from-loop
                    for n, s in enumerate(L, 1):
                        i = self._set(f, s['thing'], s['id'], None if s['v'] is None else {k: RE_ITEM.sub(use, v) for k, v in s['v'].items()})
                        o = next((o for o in self._fw(f)['ops'] if o['id'] == i and o['op'] == 'add'), None)
                        if o:
                            made[str(n)] = (i, o.get('gives') or '')
            except (RollError, *BROKEN) as e:
                for f, ops in keep.items():
                    self._fw(f)['ops'] = ops
                if isinstance(e, RollError):
                    raise RollError('%s: %s' % (self._name(f), e)) from None
                raise RollError('Das lässt sich so nicht speichern. Prüfe die Angaben.') from None
            if note:
                if not tunnel.get('id'):                     # one of that name that is gone from there, and only waited for its way back
                    self.d['tunnels'] = {i: t for i, t in self.d.get('tunnels', {}).items() if t['name'] != note['name'] or not set(t['fw']) & set(note['fw'])}
                self.d.setdefault('tunnels', {})[note['id']] = {k: v for k, v in note.items() if k not in ('id', 'first')}
                if note['first']:
                    pid = secrets.token_hex(8)
                    for f in plan:
                        self._fw(f)['pair'] = {'id': pid, 'first': note['first'], 'with': dict(zip(plan, reversed(list(plan))))}
            self.save()

    # ---------------------------------------------------------------- tunnels: what belongs together on two firewalls (static/zentrale-tunnel.js)
    def _tunnel(self, plan, t):
        """{id, name, fw: [one or two], o: what was chosen, first}. Kept so that the second step, a change and the end of it know both sides; what really is
        there always comes from the firewalls. first: the two drafts only go together, this firewall first. The page names the one that opens nothing, or that
        closes its port: so a round that stops halfway never leaves an open port behind"""
        if t is None:
            return None
        bad = RollError('Das lässt sich so nicht speichern. Prüfe die Angaben.')
        if not isinstance(t, dict) or not RE_TUN.fullmatch(str(t.get('name'))) or not isinstance(t.get('o'), dict) or len(json.dumps(t['o'])) > 8000 or not _plain(t['o']):
            raise bad
        F, K, i, first = t.get('fw'), self.d.setdefault('tunnels', {}), t.get('id') or secrets.token_hex(6), t.get('first') or ''
        if not isinstance(F, list) or not 0 < len(F) < 3 or len(set(F)) != len(F) or not set(plan) <= set(F) or not t.get('id') and any(f not in self.fleet.d for f in F) or t.get('id') and (t['id'] not in K or K[t['id']]['fw'] != F) or first and (first not in plan or len(plan) != 2):
            raise bad
        if not t.get('id') and len(K) > 200:
            raise RollError('Das sind zu viele Tunnel.')
        if any(self._fw(f)['ops'] for f in plan):
            raise RollError('Dort warten schon andere Änderungen. Übertrage oder verwirf sie zuerst.')
        return {'id': i, 'name': t['name'], 'fw': F, 'o': t['o'], 't': int(self.clock()), 'first': first}

    def _mates(self, fid):
        """the firewalls whose draft only goes together with this one"""
        p = (self.d['fw'].get(fid) or {}).get('pair')
        return [g for g, x in self.d['fw'].items() if p and g != fid and (x.get('pair') or {}).get('id') == p['id']]

    def both(self, what, F):
        """throwing away or taking back one half of a tunnel takes the other half along"""
        with self.lock:
            if what == 'clear':
                return list(dict.fromkeys(F + [g for f in F for g in self._mates(f)]))
            jobs = {i: x.get('job') or {} for i, x in self.d['fw'].items()}
            P = {jobs[f].get('pair') for f in F if f in jobs} - {None}
            return list(dict.fromkeys(F + [i for i, j in jobs.items() if j.get('pair') in P and self.can_undo(i)]))

    def clear(self, fid):
        with self.lock:
            F = self.both('clear', [str(fid)])
            for f in F:
                self._free(f)
            for f in F:
                super().clear(f)
                self._fw(f).pop('pair', None)
            self.save()

    def release(self, F, password, shas, first, uid=None):
        with self.lock:
            F = self._ids(F)
            P = {f: self._fw(f)['pair'] for f in F if self._fw(f).get('pair')}
            for f, p in P.items():
                lost = [g for g in self._mates(f) if g not in F]
                if lost:
                    raise RollError('%s und %s gehören für diesen Tunnel zusammen. Übertrage beide oder keine.' % (self._name(f), self._name(lost[0])))
                if p['first'] in P and (str(first) != p['first'] or len(F) > 2):
                    raise RollError('Dieser Tunnel geht für sich und zuerst auf %s. So bleibt nirgends ein Port offen, wenn etwas schiefgeht.' % self._name(p['first']))
            super().release(F, password, shas, first, uid)
            for f, p in P.items():
                self._fw(f)['job'].update(pair=p['id'], first=p['first'], mate=p['with'][f])
            self.save()

    def rest(self, rid):
        """the other half of a tunnel only goes out when the first one is there: it is the one that opens the port"""
        with self.lock:
            J = self._round(rid)
            for f, j in J.items():
                if j['s'] == 'held' and j.get('pair') and not any(g != f and k.get('pair') == j['pair'] and k['s'] == 'ok' for g, k in J.items()):
                    raise RollError('Die erste Seite hat den Tunnel nicht übernommen. Brich ab und übertrage beide noch einmal.')
            super().rest(rid)

    def undo(self, F, password, uid=None):
        with self.lock:
            # the other way round: who went first comes back last. That is the side that closed its port when the tunnel was deleted, so it only opens again
            # when the other one is there (_hear)
            F = self.both('undo', self._ids(F))
            P = {((self._fw(f).get('job') or {}).get('pair')) for f in F} - {None}
            if any((x.get('pair') or {}).get('id') in P for x in self.d['fw'].values()):
                raise RollError('Die andere Seite des Tunnels wartet noch im Entwurf. Verwirf sie zuerst.')
            jobs = {f: dict(self._fw(f).get('job') or {}) for f in F}
            last = [f for f, j in jobs.items() if j.get('pair') and j['first'] == f]
            for f in last:
                m = (self.d['fw'].get(jobs[f]['mate']) or {}).get('job') or {}
                if jobs[f]['mate'] not in F and not (m.get('pair') == jobs[f]['pair'] and m['s'] in (('ok',) if m['kind'] == 'undo' else ('back', 'refused', 'out'))):
                    raise RollError('Auf der anderen Seite des Tunnels lässt es sich nicht mehr zurücknehmen. Damit kein Port offen bleibt, geht es hier allein auch nicht.')
            super().undo(F, password, uid)
            for f, j in jobs.items():
                if j.get('pair'):
                    self._fw(f)['job'].update({k: j[k] for k in ('pair', 'first', 'mate')}, **({'s': 'held'} if f in last and j['mate'] in F else {}))
            self.save()

    def tunnels(self, may):
        """for the page, as far as both sides may be seen"""
        with self.lock:
            return copy.deepcopy({i: t for i, t in (self.d.get('tunnels') or {}).items() for L in [[f for f in t['fw'] if f in self.fleet.d]] if L and all(may(f) for f in L)})

    def forget(self, tid):
        """only the note about it: on the firewalls there is nothing of it any more"""
        with self.lock:
            if (self.d.get('tunnels') or {}).pop(str(tid), None) is None:
                raise RollError('Das gibt es nicht mehr.')
            self.save()

    def _name(self, fid):
        return str((self.fleet.d.get(fid) or {}).get('name') or 'Die andere Firewall')

    def _twin(self, fid, g, thing, i):
        """the same entry on another firewall: it looks the same, or it is the only one called that. None: not there"""
        a, b = self._one(fid, thing), self._one(g, thing)
        if a['kind'] == 'page':
            return ''
        row, words = a['rows'][i], lambda t, r: {k: self._word(t, k, v) for k, v in r.items()}
        hit = [j for j, r in b['rows'].items() if words(b, r) == words(a, row)]
        hit = hit if len(hit) == 1 else [j for j, r in b['rows'].items() if title(row) and title(r) == title(row)]
        return hit[0] if len(hit) == 1 else None

    @staticmethod
    def _word(t, k, v):
        """a choice by its name: its value may be another one on every firewall"""
        L = {o[0]: o[1] for o in t['options'].get(k) or []}
        return ','.join(sorted(L.get(p, p) for p in v.split(','))) if L and isinstance(v, str) else v

    def _also(self, fid, g, thing, i, made, data):      # pylint: disable=arguments-differ,arguments-renamed
        """the same change on firewall g. What cannot be told there stays open and has to be chosen"""
        a, b, mine = self._one(fid, thing), self._one(g, thing), next((o for o in self._fw(fid)['ops'] if (o['thing'], o['id']) == (thing, made)), None)
        if made.startswith('new:'):
            j = next((o['id'] for o in self._fw(g)['ops'] if o['op'] == 'add' and o.get('from') == [fid, made]), '')
            if data is None:
                return self._set(g, thing, j, None) if j else None
        else:
            j = self._twin(fid, g, thing, made)
            if j is None:
                raise RollError('Auf %s gibt es diesen Eintrag nicht eindeutig. Nimm sie heraus oder ändere ihn dort einzeln.' % self._name(g))
            if data is None:
                return self._set(g, thing, j, None)
            if mine is None:
                return None
        known, out, todo = {f[0] for f in b['form']}, {}, []
        for k, v in (mine['data'] if made.startswith('new:') else {k: v for k, v in mine['data'].items() if k in data}).items():
            if k not in known:
                raise RollError('%s kennt eine dieser Einstellungen nicht. Nimm sie heraus.' % self._name(g))
            ref = RE_USE.fullmatch(v)
            if ref:
                o = next((o for o in self._fw(g)['ops'] if o['op'] == 'add' and o.get('from') == [fid, ref.group(1)]), None)
                out[k] = v.replace(ref.group(1), o['id']) if o else ''
                todo += [] if o else [k]
                continue
            L, T = {o[0]: o[1] for o in a['options'].get(k) or []}, {o[1]: o[0] for o in b['options'].get(k) or []}
            if L and v:
                parts = [T.get(L.get(p, p)) for p in v.split(',')]
                out[k] = ','.join(p for p in parts if p)
                todo += [k] if None in parts else []
            else:
                out[k] = v
        j = self._set(g, thing, j, out)
        o = next((o for o in self._fw(g)['ops'] if (o['thing'], o['id']) == (thing, j)), None)
        if o:
            o['open'] = todo
            o['from'] = [fid, made]
        return None

    def drop(self, fid, thing, i):      # pylint: disable=arguments-renamed
        with self.lock:
            fid = str(fid)
            self._free(fid)
            ops = self._fw(fid)['ops']
            if i.startswith('new:') and self._uses(ops, i):
                raise RollError('Eine andere Änderung in diesem Entwurf braucht diesen Eintrag noch. Verwirf zuerst sie.')
            self._fw(fid)['ops'] = [o for o in ops if (o['thing'], o['id']) != (thing, i)]
            self.save()

    def _stale(self, fid):
        """{thing: {id: changed | gone}}: not any more what it was when the change was made"""
        out, have = {}, self._have(fid)
        for o in self._fw(fid)['ops']:
            t = have.get(o['thing'])
            if o['op'] != 'add' and t and (o['id'] not in t['sums'] if o['op'] == 'run' else t['sums'].get(o['id']) != o['sum']):
                out.setdefault(o['thing'], {})[o['id']] = 'changed' if o['id'] in t['sums'] else 'gone'
        return out

    def settle(self, fid, thing, i, what):      # pylint: disable=arguments-renamed
        """it has changed there since: 'mine' goes over it, 'there' stays"""
        with self.lock:
            fid = str(fid)
            self._can(fid, [thing])
            self._free(fid)
            t = self._one(fid, thing)
            o = next((o for o in self._fw(fid)['ops'] if (o['thing'], o['id']) == (thing, i)), None)
            if not o or what not in ('mine', 'there'):
                raise RollError('Ungültige Auswahl.')
            if what == 'there' or i not in t['rows']:             # what is gone there cannot be changed any more
                return self.drop(fid, thing, i)
            o['sum'], row = t['sums'][i], t['rows'][i]
            o['was'] = {k: row.get(k) for k in (o['data'] or row)}
            self.save()
            return None

    # ---------------------------------------------------------------- what goes out
    def change(self, fid):
        """the steps in an order that works: what is new before what uses it, deleting last and the other way round"""
        ops, rank = self._fw(fid)['ops'], {n: k for k, n in enumerate(self._cat(fid))}
        L, wait, there = [], [o for o in ops if o['op'] != 'del'], set()
        while wait:                                               # an older change can have come to need a newer entry
            o = next((o for o in wait if all(m[0] in there for v in o['data'].values() if isinstance(v, str) for m in RE_USE.findall(v))), wait[0])
            wait.remove(o)
            L.append(o)
            there.add(o['id'])
        have, gone = self._have(fid), sorted((o for o in ops if o['op'] == 'del'), key=lambda o: -rank.get(o['thing'], 0))
        by = {id(o): {id(p) for p in gone if p is not o and _names(have, p, o)} for o in gone}
        while gone:                                               # OPNsense keeps what something else still names. A circle: the order of the firewall
            o = next((o for o in gone if not by[id(o)]), gone[0])
            gone.remove(o)
            for w in by.values():
                w.discard(id(o))
            L.append(o)
        seen = {}
        for o in ops:
            if o['op'] != 'add' and not o.get('show'):
                seen.setdefault(o['thing'], {})[o['id']] = o['sum']
        return {'steps': [{k: o[k] for k in ('thing', 'op', 'id', 'data')} for o in L], 'seen': seen}

    def _sha(self, fid, ch):
        """what was looked at is what goes out. Keyed, because a draft can hold a password and this number is shown to the page"""
        x = self._fw(fid)
        x.setdefault('salt', secrets.token_hex(16))
        return hmac.new(x['salt'].encode(), json.dumps(ch, sort_keys=True).encode(), hashlib.sha256).hexdigest()

    def _ready(self, fid):
        ops, have = self._fw(fid)['ops'], self._have(fid)
        self._can(fid, [o['thing'] for o in ops if not o.get('show')])
        self._acts(fid, [o['show'][3] for o in ops if o.get('show')])
        if not ops:
            raise RollError('Für diese Firewall ist nichts geändert.')
        if any(o['thing'] not in have and not o.get('show') for o in ops):
            raise RollError(GONE_ON)
        if self._stale(fid) or any(o['open'] for o in ops):
            raise RollError('Es ist noch nicht alles entschieden.')
        ch = self.change(fid)
        return have, {'ch': ch, 'sha': self._sha(fid, ch), 'ch_n': len(ops)}

    @staticmethod
    def _body(v, r):
        return {'z': pack(r['ch'])}

    def _old(self, fid):
        return False                                              # every entry has its own checksum: _stale, and the firewall looks again

    def fit(self, fid, things=()):      # pylint: disable=arguments-differ
        """these things with the draft on them, for the page. No secret in it"""
        with self.lock:
            fid = str(fid)
            things = list(things)
            self._can(fid, things)
            x, stale, out = self._fw(fid), self._stale(fid), {}
            ops, ch = x['ops'], self.change(fid)
            order, c, sha = {(s['thing'], s['id']): n for n, s in enumerate(ch['steps'])}, x.get('check') or {}, self._sha(fid, ch)
            bad = lambda o, k='bad': [b[1:] for b in c.get(k) or [] if b[0] == order[(o['thing'], o['id'])]] if c.get('sha') == sha else []      # noqa: E731
            for n in dict.fromkeys(things + [o['thing'] for o in ops]):
                mine = [o for o in ops if o['thing'] == n and o.get('show')]
                t = self._one(fid, n) if n in things and not mine else self._have(fid).get(n)
                if mine and not t:                                # nothing to show here but the buttons that were pressed
                    t = {'area': mine[0]['show'][3], 'kind': 'show', 'ops': ['run'], 'acts': [list(a) for a in dict.fromkeys(tuple(o['show'][:3]) for o in mine)], 'form': [], 'rows': {}, 'new': None, 'options': {}, 'takes': {}, 't': 1}
                if not t:
                    continue
                sec = {f[0] for f in t['form'] if f[5]}
                r = out[n] = {k: copy.deepcopy(t[k]) for k in ('area', 'kind', 'ops', 'acts', 'form', 'rows', 'new', 'options', 't')}
                r['draft'] = {o['id']: {'op': o['op'], 'name': o['name'], 'data': {k: True if k in sec else v for k, v in o['data'].items()}, 'was': o['was'], 'open': o['open'], 'bad': bad(o), 'note': bad(o, 'note'), 'said': o.get('said') or []} for o in ops if o['thing'] == n}
                r['stale'] = stale.get(n) or {}
                for k, L in t['takes'].items():
                    r['options'].setdefault(k, []).extend(['{%s%s}' % (o['id'], '.' + w if w else ''), (o['name'] or 'Neuer Eintrag') + ' (neu)'] for o in ops if o['op'] == 'add' for w in _ways(L, o['thing'], o.get('gives')))
            ready = bool(ops) and not stale and not any(o['open'] for o in ops) and all(o['thing'] in out for o in ops)
            return {'id': fid, 'cat': [[n, a, k] for n, (a, k) in self._cat(fid).items()], 'things': out, 'n': len(ops), 'ready': ready, 'sha': sha, 'bad': [b[1:] for b in c.get('bad') or [] if b[0] < 0] if c.get('sha') == sha else []}

    def _hear(self, fid, x, j, said):
        super()._hear(fid, x, j, said)
        if j['kind'] == 'undo' and j.get('pair') and j['s'] in ('ok', 'back', 'refused'):
            m = (self.d['fw'].get(j['mate']) or {}).get('job') or {}
            if (m.get('r'), m.get('s')) == (j['r'], 'held'):
                m['s'] = 'queued' if j['s'] == 'ok' else 'out'
                if m['s'] == 'out':
                    m.pop('msg', None)
        if j['s'] == 'ok':
            if j['kind'] == self.KIND:
                x.pop('pair', None)
            self.views.get(fid, {}).pop('things', None)           # it looks different now
            self.views.setdefault(fid, {'cat': []}).setdefault('things', {})

    def _view(self, fid):
        return self._have(fid) or None

    # ---------------------------------------------------------------- for the page
    def public(self):
        with self.lock:
            out = {}
            for i in self.fleet.d:
                x = self.d['fw'].get(i) or {}
                out[i] = {'may': self.ro.may_or_old(i, self.AREA), 'allow': sorted(self._allow(i)), 'look': (self._look(i) or {}).get('things') if (self._look(i) or {}).get('what') == 'areas' else ['*'] if (self._look(i) or {}).get('what', 'show') != 'show' else None,
                          'err': x.get('err'), 'have': {**{n: t['t'] for n, t in self._have(i).items()}, **{o['thing']: 1 for o in x.get('ops') or [] if o.get('show')}}, 'cat': [[n, a, k] for n, (a, k) in self._cat(i).items()], 'n': len(x.get('ops') or []), 'things': sorted({o['thing'] for o in x.get('ops') or []}), 'rev': self._rev(x),
                          'check': {k: v for k, v in (x.get('check') or {}).items() if k == 'sha'} | {'bad': len((x.get('check') or {}).get('bad') or [])} if x.get('check') else None, 'job': {k: v for k, v in (x.get('job') or {}).items() if k != 'msg'} or None, 'undo': self.can_undo(i)}
            return copy.deepcopy({'fw': out})

    @staticmethod
    def _rev(x):
        """changes with every change of the draft; keyed like the sha"""
        return hmac.new(str(x.get('salt') or '').encode(), json.dumps([x.get('ops') or [], (x.get('check') or {})], sort_keys=True).encode(), hashlib.sha256).hexdigest()[:12]
