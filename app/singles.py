# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Single rules and objects: pure arithmetic, nothing is read or sent here. edits.py keeps the drafts and talks to the firewalls, central_edit.py of
os-scdeck is the other half.

  v     what a firewall showed of itself (central_edit.view)
  op    one change: {'k': 'rule' | 'aliases' | 'addresses' | 'services', 'id', 'v': what it should be, None = delete, 'was': what it was when it was
        changed, None = new, 'at': where a rule goes: None = stays, '' first and '$' last in its category, or the id it stands behind,
        'top': a category that does not exist yet goes first, 'open': [[code, detail]] = what somebody still has to decide}
  apply(v, ops)      the firewall with the changes in it: every rule in its order, what is wrong, and the change as it would travel. What has changed there
                     since is named (stale) and left out, never overwritten
  carry(...)         the same rule for another firewall: zones, interfaces and objects by what they are called there. What only means something here (a
                     device, an address of the home network, a zone nobody has there) is never guessed: it is left out and named"""
import json
import re

from . import draft
from .mainprofile import RE_STATIC, _sha, net, oid

KINDS, OBJ, AFIELDS = ('rule', 'aliases', 'addresses', 'services'), ('addresses', 'services'), ('type', 'content', 'description')
RULE = ('name', 'enabled', 'src_zones', 'src', 'src_not', 'dst_zones', 'dst', 'dst_not', 'services', 'apps', 'action', 'log', 'state', 'fail', 'prof', 'ndpi', 'until', 'times', 'section')
RE_SHARED = re.compile(r'[mn][0-9a-f]{11}')                     # an id the SC Manager gave: the same rule wherever it stands
RESERVED = ('deckregeln', 'deckrules', 'ohnekategorie', 'uncategorized')
SHARED_NETS = [net(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16', 'fc00::/7', 'fe80::/10')]


def canon(k, x):
    """the same thing, however it is written down"""
    if x is None:
        return None
    if k == 'rule':
        return {f: x[f] for f in RULE if f in x and x[f] not in (None, [], {}, '', ['any']) and not (x[f] is False and f != 'enabled') and not (f == 'enabled' and x[f] is not False) and not (f in ('state', 'fail') and x[f] in ('keep', 'open'))}
    if k == 'aliases':
        return [x.get('type'), sorted(y.strip() for y in str(x.get('content') or '').split('\n') if y.strip()), x.get('description') or '']
    return x


def same(k, a, b):
    return json.dumps(canon(k, a), sort_keys=True) == json.dumps(canon(k, b), sort_keys=True)


def clean(k, i, x):
    """what the page sends -> only what we know. ValueError: not usable at all"""
    if k == 'rule':
        s = re.sub(r'\s+', ' ', x.get('section') or '').strip() if isinstance(x, dict) and isinstance(x.get('section') or '', str) else ''
        out = draft.rule(x, i)
        if not s or re.sub(r'[\s_-]+', '', s.casefold()) in RESERVED:
            out.pop('section')                                    # here rules may stand without a category
        return out
    if k == 'aliases':
        a = draft._alias(dict(x, name=i) if isinstance(x, dict) else x)
        return {f: a[f] for f in AFIELDS}
    if not isinstance(x, dict) or not isinstance(x.get('name'), str):
        raise ValueError(k)
    L = x.get('value' if k == 'addresses' else 'items')
    if not isinstance(L, list) or len(L) > 500 or any(not isinstance(y, str) or len(y) > 200 for y in L) or (k == 'addresses' and x.get('type') != 'net'):
        raise ValueError(k)
    L = list(dict.fromkeys(y.strip() for y in L if y.strip()))
    return {'name': draft._text(x['name'], 60), 'type': 'net', 'value': L} if k == 'addresses' else {'name': draft._text(x['name'], 60), 'items': L}


def current(v, k, i):
    """the thing as the firewall showed it, None: not there"""
    if k == 'rule':
        return next((p for p in v['policies'] if p['id'] == i), None)
    if k == 'order':                                              # the categories, one above the other
        return {'names': list(v['sections'])}
    if k == 'aliases':
        a = next((a for a in v['aliases'] if a['name'] == i), None)
        return a and {f: a.get(f) or '' for f in AFIELDS}
    return v[k].get(i)


def _wide(p):
    a = lambda k: (p.get(k) or ['any']) == ['any']      # noqa: E731
    return p.get('enabled', True) is not False and all(map(a, ('src', 'dst', 'services'))) and not p.get('apps') and not p.get('until') and not p.get('times')


def _covers(q, p):
    """does rule q, open in everything else, already take what p is for?"""
    z = lambda r, k: set(r.get(k) or ['any'])      # noqa: E731
    return all(z(q, k) & {'any', 'all'} or z(p, k) <= z(q, k) for k in ('src_zones', 'dst_zones'))


def _last(names):
    """rules without a category stand behind the others unless it says so"""
    return names if '' in names else names + ['']


def _sorted(P, names):
    rank = {n: k for k, n in enumerate(names)}
    return sorted(P, key=lambda p: rank.get(p.get('section') or '', len(rank)))


def _put(P, p, at):
    """the list with rule p at its place; a category is one block"""
    s = p.get('section') or ''
    P = [q for q in P if q['id'] != p['id']]
    mine = [n for n, q in enumerate(P) if (q.get('section') or '') == s]
    behind = next((n for n in mine if at and P[n]['id'] == at), None)
    n = len(P) if not mine else mine[0] if at == '' else mine[-1] + 1 if behind is None else behind + 1
    return P[:n] + [p] + P[n:]


def apply(v, ops):
    P, was_order = list(v['policies']), [p['id'] for p in v['policies']]
    names = list(dict.fromkeys(list(v['sections']) + [p['section'] for p in P if p.get('section')]))
    how, opens, stale, done, moved, cats = {}, {}, [], [], [], ''
    ch = {'set': {}, 'gone': [], 'aliases': {}, 'addresses': {}, 'services': {}}
    for o in ops:
        k, i, now = o['k'], o['id'], current(v, o['k'], o['id'])
        if o['was'] is not None and now is None and o['v'] is None:
            done.append([k, i])
            continue
        if not same(k, now, o['was']):
            stale.append({'k': k, 'id': i, 'name': str((o['v'] or o['was'] or {}).get('name') or i), 'how': 'gone' if now is None else 'there' if o['was'] is None else 'changed', 'now': now, 'v': o['v']})
            continue
        if k == 'order':
            names, cats = list(dict.fromkeys(o['v']['names'] + names)), 'move'
            continue
        opens[(k, i)] = o.get('open') or []
        if k != 'rule':
            ch[k][i] = o['v']
            how[(k, i)] = 'gone' if o['v'] is None else 'edit' if o['was'] else 'new'
            continue
        if o['v'] is None:
            P = [p for p in P if p['id'] != i]
            ch['gone'].append(i)
            how[(k, i)] = 'gone'
            continue
        p, s, plain = o['v'], o['v'].get('section') or '', same(k, o['v'], o['was'])
        if s and s not in names:
            names = [s] + names if o.get('top') else names + [s]
        if not plain:
            ch['set'][i] = p
        how[(k, i)] = 'new' if o['was'] is None else 'move' if plain else 'edit'
        if plain:
            moved.append(i)
        if o['was'] is None or o['at'] is not None or s != (o['was'].get('section') or ''):
            P = _put(P, p, '$' if o['at'] is None else o['at'])
        else:
            P = [p if q['id'] == i else q for q in P]
    used = {p.get('section') or '' for p in P}
    names = [s for s in names if s in used or s in v['sections']]
    P = _sorted(P, names)
    order, bad = [p['id'] for p in P], []

    # what a rule can name there once everything is done
    after = {k: {i: x for i, x in dict(v[k], **ch[k]).items() if x is not None} for k in OBJ}
    al = {a['name']: a for a in v['aliases']}
    there = {n for n in al if ch['aliases'].get(n, 1) is not None} | {n for n, x in ch['aliases'].items() if x}
    h = {'zones': v['zones'], 'ifs': v['ifs'], 'aliases': there, 'profiles': v['profiles'], 'objects': after}
    known = draft.Known({k: {} for k in ('zones', 'addresses', 'services', 'profiles')} | {'aliases': []}, h, [])
    devs, rows, wide = v['devs'], [], []
    for p in P:
        i, w = p['id'], how.get(('rule', p['id']), '')
        old = json.dumps(current(v, 'rule', i) or {})
        e = [x for x in known.bad(p) if not (x[1] and json.dumps(x[1])[1:-1] in old)] if i in ch['set'] else []      # what ran there before is not our business
        if i in ch['set'] and not p.get('name'):
            e.append(['noname', ''])
        first = next((q for q in wide if _covers(q, p)), None) if not known.fw(p) else None      # the firewall itself is not "any"
        if _wide(p):
            wide.append(p)
        rows.append({'id': i, 'how': w, 'p': p, 'bad': e, 'open': opens.get(('rule', i), []), 'behind': (first.get('name') or first['id']) if first and w in ('new', 'edit', 'move') and p.get('enabled', True) is not False else '', 'main': i in v['main']['policies']})
        bad += [{'k': 'rule', 'id': i, 'name': p.get('name') or i, 'e': x} for x in e]
    for i in ch['gone']:                                          # shown where it stands now
        p, n = current(v, 'rule', i), was_order.index(i)
        before = [x for x in was_order[:n]]
        at = max([k + 1 for k, r in enumerate(rows) if r['id'] in before], default=0)
        rows.insert(at, {'id': i, 'how': 'gone', 'p': p, 'bad': [], 'open': [], 'behind': '', 'main': i in v['main']['policies']})

    def obj(k, i, x, w):
        """what is wrong with an object after the change"""
        if k == 'aliases':
            a = al.get(i) or {}
            if a.get('left'):
                return ['alias_left', i]
            if w == 'gone':
                return ['used', ', '.join(dict.fromkeys(u.split(': ', 1)[-1] for u in a['used']))] if a.get('used') else ['used', next(p.get('name') or p['id'] for p in P if 'alias:' + i in (p.get('src') or []) + (p.get('dst') or []))] if any('alias:' + i in (p.get('src') or []) + (p.get('dst') or []) for p in P) else None
            return draft.alias_bad(dict(x, name=i), dict(h, aliases={n: '' for n in there if n != i}, mine={}), set())
        if w == 'gone':
            who = [p.get('name') or p['id'] for p in P if i in (p.get('src') or []) + (p.get('dst') or []) + (p.get('services') or [])] + [str(y.get('name') or n) for n, y in after[k].items() if i in (y.get('members') or []) + (y.get('items') or [])]
            return ['used', ', '.join(who[:5])] if who else None
        L = x['value'] if k == 'addresses' else x['items']
        if not x['name']:
            return ['noname', '']
        if not L:
            return ['empty', x['name']]
        no = next((y for y in L if (net(y) is None if k == 'addresses' else not known.port(y) and y not in draft.PROTOS)), None)
        return ['line', no] if no else None

    objs = {}
    for k in ('aliases',) + OBJ:
        out = []
        have = {a['name']: dict({f: a.get(f) or '' for f in AFIELDS}, name=a['name'], used=a.get('used') or [], left=a.get('left') or '', on=a.get('on') is not False, main=a['name'] in v['main']['aliases']) for a in v['aliases']} if k == 'aliases' else {i: dict(x, name=str(x.get('name') or i), left='group' if x.get('members') else '') for i, x in v[k].items()}
        for i in dict.fromkeys(list(have) + list(ch[k])):
            w, x = how.get((k, i), ''), ch[k].get(i)
            e = obj(k, i, x, w) if w else None
            out.append(dict(dict(have.get(i) or {'used': [], 'left': ''}, **(x or {})), id=i, how=w, bad=[e] if e else [], open=opens.get((k, i), []), was=current(v, k, i) if w == 'edit' else None))
            if k == 'aliases':
                out[-1]['name'] = i
            bad += [{'k': k, 'id': i, 'name': out[-1]['name'], 'e': e}] if e else []
        objs[k] = sorted(out, key=lambda x: x['name'].casefold())
    moves = bool(ch['gone'] or moved or [i for i in ch['set'] if i not in was_order]) or order != was_order
    old_names = list(v['sections'])
    ch.update(order=order if moves else None, sections=names if [s for s in names if s] != [s for s in old_names if s] or (cats and _last(names) != _last(old_names)) else None, moved=moved)
    need = [{'k': k, 'id': i, 'name': str((ch['set'].get(i) or ch.get(k, {}).get(i) or {}).get('name') or i), 'o': o} for (k, i), L in opens.items() for o in L]
    n = len(ops) - len(done)
    notes = ['geoip'] if not v.get('geoip', True) and any(x and x['type'] == 'geoip' for x in ch['aliases'].values()) else []
    return {'list': rows, 'objs': objs, 'sections': [s for s in names if s], 'cats': cats, 'stale': stale, 'done': done, 'bad': bad, 'open': need, 'ch': ch, 'ch_n': n - len(stale), 'notes': notes, 'known': known, 'devs': devs,
            'ready': n > 0 and not stale and not bad and not need, 'sha': _sha([v['rules'], ch])}


def reach(v, new, order, gone, sections):
    """the changes that make this firewall's rules the ones of a table: what stays in its place is not mentioned. ValueError: they do not get there"""
    have, was = {p['id']: p for p in v['policies']}, [p['id'] for p in v['policies'] if p['id'] not in gone]
    cat = lambda p: p.get('section') or ''      # noqa: E731
    if sorted(order) != sorted(set(was) | set(new)) or set(gone) - set(have) or not all(isinstance(s, str) for s in sections):
        raise ValueError('order')
    rank = {s: n for n, s in enumerate(_last([s for s in sections if s in {cat(p) for p in v['policies']}] or ['']))}
    was.sort(key=lambda i: rank.get(cat(have[i]), len(rank)))      # a category that moves takes its rules along
    at, tails, prev = {i: n for n, i in enumerate(was)}, [], {}      # the longest run of rules that can stay: all others move
    for i in order:
        if i not in at or cat(new.get(i) or have[i]) != cat(have[i]):
            continue
        n = next((k for k, t in enumerate(tails) if at[t] > at[i]), len(tails))
        prev[i] = tails[n - 1] if n else None
        tails[n:n + 1] = [i]
    stay, i = set(), tails[-1] if tails else None
    while i is not None:
        stay.add(i)
        i = prev[i]
    op = lambda i, x, spot=None: {'k': 'rule', 'id': i, 'v': x, 'was': have.get(i), 'at': spot, 'open': []}      # noqa: E731
    ops, last = [op(i, None) for i in gone], {}
    for i in order:
        x = new.get(i) or have[i]
        if i not in stay:
            ops.append(op(i, x, last.get(cat(x), '')))
        elif i in new:
            ops.append(op(i, x))
        last[cat(x)] = i
    if _last([s for s in apply(v, ops)['sections']]) != _last([s for s in sections if s]):
        ops.append({'k': 'order', 'id': 'sections', 'v': {'names': list(sections)}, 'was': current(v, 'order', ''), 'at': None, 'open': []})
    if ops and [x['id'] for x in apply(v, ops)['list'] if x['how'] != 'gone'] != list(order):
        raise ValueError('order')
    return ops


# ------------------------------------------------------------------------------------------------ for another firewall
def _local(x):
    n = net(x)
    return n is not None and any(n.version == s.version and n.subnet_of(s) for s in SHARED_NETS)


def _name(L, i, w):
    """the one thing there with the same name, None: nobody, or more than one"""
    hit = [k for k, x in L if x.casefold() == str(w).casefold()]
    return hit[0] if len(hit) == 1 else None


def _zone(z, a, b):
    if z in ('any', 'all') or z not in a['zones']:
        return z if z in ('any', 'all') else None
    me = a['zones'][z]
    k = _name([(i, str(x.get('name') or i)) for i, x in b['zones'].items() if (x.get('kind') == 'external') == (me.get('kind') == 'external')], z, me.get('name') or z)
    if k is None and me.get('kind') == 'external':                # the internet, whatever it is called there
        out = [[i for i, x in v['zones'].items() if x.get('kind') == 'external'] for v in (a, b)]
        k = out[1][0] if len(out[0]) == len(out[1]) == 1 else None
    return k


def _iface(key, a, b):
    me = next((i for i in a['ifs'] if i['key'] == key), None)
    if not me:
        return None, key
    return _name([(i['key'], i['name']) for i in b['ifs'] if i['kind'] == me['kind']], key, me['name']) if me['kind'] != 'vpn' else None, me['name']


def _token(x, a, b):
    """-> [names there], or [code, detail] of what has to be decided"""
    kind, _, w = x.partition(':')
    if x in ('any', 'self', 'vpn:known'):
        return [x], None
    if kind in ('ifnet', 'ifaddr') or kind == 'alias' and RE_STATIC.fullmatch(w):
        k, n = _iface(w if kind != 'alias' else RE_STATIC.fullmatch(w).group(1), a, b)
        return ([kind + ':' + k if kind != 'alias' else 'alias:__%s_network' % k], None) if k else (None, ['if', n])
    if kind == 'alias':
        if w.startswith('__') or any(y['name'] == w for y in b['aliases']) or w in ('bogons', 'bogonsv6', 'virusprot', 'sshlockout'):
            return [x], None
        y = next((y for y in a['aliases'] if y['name'] == w), None)
        return ([x], None) if y and not y.get('left') and not carry_alias(y, None, None)[1] else (None, ['alias', w])
    if kind == 'dev':
        return None, ['device', w]
    if kind == 'fw':
        return None, ['local', w]
    if x in a['addresses']:
        o = a['addresses'][x]
        if o.get('type') != 'net' or any(_local(y) for y in o['value']):
            return None, ['obj', str(o.get('name') or x)]
        return list(o['value']), None
    return (None, ['local', x]) if _local(x) else ([x], None)


def carry(p, was, a, b, there):
    """rule p of firewall a for firewall b. was, there: it is there already, then only what was changed here changes there -> (rule, [[code, detail]])"""
    out, todo = {'id': p['id']}, []
    for k in RULE:
        if there is not None and was is not None and same('rule', {k: p.get(k)}, {k: was.get(k)}):
            if k in there:
                out[k] = there[k]
            continue
        x = p.get(k)
        if x in (None, [], ''):
            continue
        if k in ('src_zones', 'dst_zones'):
            new = [(_zone(z, a, b), z) for z in x]
            todo += [['zone', str((a['zones'].get(z) or {}).get('name') or z)] for n, z in new if n is None]
            x = list(dict.fromkeys(n for n, _z in new if n)) or ['any']
        elif k in ('src', 'dst'):
            new = []
            for t in x:
                y, no = _token(t, a, b)
                new += y or []
                todo += [no] if no else []
            x = list(dict.fromkeys(new)) or ['any']
        elif k == 'services':
            new = []
            for s in x:
                o = a['services'].get(s)
                hit = o and _name([(i, str(y.get('name') or i)) for i, y in b['services'].items() if y.get('items') == o.get('items')], s, o.get('name') or s)
                new += [hit] if hit else list(o['items']) if o else [s]
            x = list(dict.fromkeys(new))
        elif k == 'prof':
            todo += [['prof', n] for f, n in x.items() if n not in (b['profiles'].get(draft.KINDS[f]) or {})]
            x = {f: n for f, n in x.items() if n in (b['profiles'].get(draft.KINDS[f]) or {})}
            if not x:
                continue
        out[k] = x
    return out, todo


def needs(p, a, b):
    """aliases of firewall a that rule p names and b does not have"""
    have = {x['name'] for x in b['aliases']}
    return [t[6:] for t in dict.fromkeys((p.get('src') or []) + (p.get('dst') or [])) if t.startswith('alias:') and not t.startswith('alias:__') and t[6:] not in have and any(x['name'] == t[6:] for x in a['aliases'])]


def carry_alias(v, was, there):
    """-> (alias for the other firewall, [[code, detail]]). Lines that came and went here come and go there; its own lines stay"""
    v = {f: v.get(f) or '' for f in AFIELDS}
    L = [x for x in v['content'].split('\n') if x]
    if there is None or was is None:
        if there is not None and not same('aliases', there, v):
            return v, [['alias_other', '']]
        return v, [['local', x] for x in L if v['type'] in ('host', 'network') and any(_local(y.lstrip('!')) for y in x.split('-'))]
    if there['type'] != was['type']:
        return v, [['alias_other', '']]
    if v['type'] != was['type']:
        return v, []
    old, own = was['content'].split('\n'), there['content'].split('\n')
    new = [x for x in L if x not in old]
    out = [x for x in own if x and not (x in old and x not in L)] + [x for x in new if x not in own]
    return {'type': v['type'], 'content': '\n'.join(out), 'description': there['description'] if v['description'] == was['description'] else v['description']}, [['local', x] for x in new if v['type'] in ('host', 'network') and any(_local(y.lstrip('!')) for y in x.split('-'))]


def twin(i, there, main=0):
    """the id of the same rule on another firewall, None: not there. Rules the SC Manager made have the same id everywhere. main = 1: this firewall is the
    one the Main profile came from, 2: the other one is"""
    if RE_SHARED.fullmatch(i) and i in there:
        return i
    if main == 1:
        return oid('p' + i) if oid('p' + i) in there else None
    return next((x for x in there if oid('p' + x) == i), None) if main == 2 else None


def effective(v, ops):
    """the firewall as if the draft were there already: what a rule can name while the next one is written"""
    out, r = dict(v), apply(v, ops)
    out['policies'] = [x['p'] for x in r['list'] if x['how'] != 'gone']
    for k in OBJ:
        out[k] = {i: x for i, x in dict(v[k], **r['ch'][k]).items() if x is not None}
    new = r['ch']['aliases']
    out['aliases'] = [dict(a, **(new.get(a['name']) or {})) for a in v['aliases'] if new.get(a['name'], 1) is not None] + [dict(x, name=n, on=True, used=[]) for n, x in new.items() if x and not any(a['name'] == n for a in v['aliases'])]
    return out
