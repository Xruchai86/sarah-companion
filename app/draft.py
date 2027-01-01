# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The draft of one firewall: what the owner changes and adds to the rules of Main before anything goes there. Pure arithmetic, like mainprofile.py.

  clean(d)          what the page sends -> only what we know, every rule in the shape the firewall's compiler takes. ValueError: not a rule
  apply(r, t, h, d) puts the draft over the fitted result r (in place): rules changed, added and moved, new aliases. r['list'] = every rule that would go
                    there, in its order, with what is wrong with it

  d   rules   {id: {'p': rule, 'base': checksum}}   a rule of Main as the owner wants it here. base = what Main gave when it was changed: gives Main something
                                                    else later, the owner is asked (stale) and nothing is overwritten
      new     [rule]                                the owner's additions; their ids start with "n"
      place   [[id, id before it | '']]             moves within a category, one after the other; '' = first
      aliases [{name, type, content, description}]
      devs    {mac: name}                           names of the devices the draft mentions, for reading it

Added rules travel and come back like those of Main: the firewall notes them as brought by the SC Manager, a later round replaces them, and what somebody
changes in them on the firewall is shown and decided. The firewall itself judges every rule with its own compiler before anything can be released (mains.check)."""
import re

from .mainprofile import RE_MAC, RE_NAME, RE_STATIC, SECTION, _sha, alias_sha, net, oid

RE_NEW, RE_ID = re.compile(r'n[0-9a-f]{11}'), re.compile(r'[a-z][a-z0-9]{0,15}')
RE_PORTS = re.compile(r'(tcp|udp|tcpudp):\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?){0,63}')
RE_APP, RE_CLOCK = re.compile(r'(cat:)?[a-z0-9][a-z0-9_.-]{0,59}'), re.compile(r'([01]\d|2[0-3]):[0-5]\d')
RE_ALIAS = re.compile(r'[a-zA-Z]|([_a-zA-Z][a-zA-Z0-9]|[a-zA-Z][_a-zA-Z0-9])[_a-zA-Z0-9]{0,29}')      # OPNsense's own rule (AliasNameField)
RE_HOSTNAME = re.compile(r'(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,62}')
PROTOS = ('icmp', 'icmp6', 'tcp', 'udp', 'esp', 'ah', 'gre', 'igmp')
LISTS = ('src_zones', 'dst_zones', 'src', 'dst', 'services', 'apps')
KINDS = {'url': 'url', 'av': 'av', 'ips': 'ips', 'group': 'groups'}
TYPES = ('host', 'network', 'urltable', 'geoip')
MAXNEW = 500


def _text(v, n):
    return re.sub(r'\s+', ' ', ''.join(c if c.isprintable() else ' ' for c in v)).strip()[:n].strip() if isinstance(v, str) else ''


def rule(p, i):
    """one rule as the page sends it -> the same with only known fields, nothing written that says what is so anyway"""
    if not isinstance(p, dict) or p.get('action') not in ('allow', 'deny', 'reject'):
        raise ValueError('rule')
    out = {'id': i, 'name': _text(p.get('name'), 80), 'action': p['action']}
    for k in LISTS:
        v = p.get(k) or []
        if not isinstance(v, list) or len(v) > 256 or any(not isinstance(x, str) or len(x) > 120 for x in v):
            raise ValueError(k)
        v = list(dict.fromkeys(x.strip() for x in v if x.strip()))
        if v or k != 'apps':
            out[k] = v or ['any']
    for k in ('src_not', 'dst_not', 'log', 'ndpi'):
        if p.get(k) is True:
            out[k] = True
    if p.get('enabled') is False:
        out['enabled'] = False
    if p.get('state') == 'none':
        out['state'] = 'none'
    if p.get('fail') == 'closed':
        out['fail'] = 'closed'
    if p.get('until') is not None:
        if type(p['until']) is not int or not 0 < p['until'] < 4102444800:
            raise ValueError('until')
        out['until'] = p['until']
    if p.get('times'):
        W = p['times']
        if not isinstance(W, list) or len(W) > 8 or not all(isinstance(w, dict) and set(w) == {'days', 'from', 'to'} and isinstance(w['days'], list) and w['days'] and all(type(d) is int and 0 <= d <= 6 for d in w['days'])
                                                            and all(isinstance(w[k], str) and RE_CLOCK.fullmatch(w[k]) for k in ('from', 'to')) for w in W):
            raise ValueError('times')
        out['times'] = [{'days': sorted(set(w['days'])), 'from': w['from'], 'to': w['to']} for w in W]
    prof = p.get('prof') or {}
    if not isinstance(prof, dict) or set(prof) - set(KINDS) or any(not isinstance(v, str) for v in prof.values()):
        raise ValueError('prof')
    prof = {k: v for k, v in prof.items() if v}
    if prof and p['action'] == 'allow':
        out['prof'] = {'group': prof['group']} if 'group' in prof else prof
    s = _text(p.get('section'), 64)
    out['section'] = s if s and re.sub(r'[\s_-]+', '', s.casefold()) not in ('deckregeln', 'deckrules', 'ohnekategorie', 'uncategorized') else SECTION      # names the firewall keeps for itself
    return out


def _alias(a):
    if not isinstance(a, dict) or a.get('type') not in TYPES or not isinstance(a.get('name'), str) or not isinstance(a.get('content'), str) or len(a['content']) > 200000:
        raise ValueError('alias')
    return {'name': a['name'].strip()[:64], 'type': a['type'], 'content': '\n'.join(dict.fromkeys(x for x in re.split(r'[\s,;]+', a['content']) if x)), 'description': _text(a.get('description'), 200)}


def clean(d):
    d = d if isinstance(d, dict) else {}
    m, L = (lambda k: d[k] if isinstance(d.get(k), dict) else {}), (lambda k: d[k] if isinstance(d.get(k), list) else [])      # noqa: E731
    if len(m('rules')) > 2000 or len(L('new')) > MAXNEW or len(L('aliases')) > MAXNEW:
        raise ValueError('many')
    out = {'rules': {}, 'new': [], 'aliases': [_alias(a) for a in L('aliases')]}
    for i, e in m('rules').items():
        if not re.fullmatch(r'm[0-9a-f]{11}', i) or not isinstance(e, dict):
            raise ValueError('rule')
        out['rules'][i] = {'p': rule(e.get('p'), i), 'base': str(e.get('base'))[:64]}
    for p in L('new'):
        if not isinstance(p, dict) or not RE_NEW.fullmatch(str(p.get('id'))) or p['id'] in [x['id'] for x in out['new']]:
            raise ValueError('rule')
        out['new'].append(rule(p, p['id']))
    out['place'] = [[i, a] for i, a in (x for x in L('place')[-5000:] if isinstance(x, list) and len(x) == 2 and all(isinstance(y, str) for y in x)) if RE_ID.fullmatch(i) and (not a or RE_ID.fullmatch(a))]
    said = {t[4:] for p in [e['p'] for e in out['rules'].values()] + out['new'] for k in ('src', 'dst') for t in p[k] if t.startswith('dev:')}
    out['devs'] = {k: _text(v, 60) for k, v in m('devs').items() if k in said}
    return out


def alias_bad(a, h, taken):
    """what is wrong with a new alias -> [code, detail] or None"""
    n, L, there, mine = a['name'], a['content'].split('\n') if a['content'] else [], h['aliases'], (h.get('mine') or {}).get('aliases') or {}
    if not RE_ALIAS.fullmatch(n):
        return ['alias_name', n]
    if n in taken or n in there and n not in mine:
        return ['alias_there', n]
    if n in there and there[n] not in (mine[n], alias_sha(a)):
        return ['alias_touched', n]
    if not L:
        return ['alias_empty', n]
    for x in L:
        v = x.lstrip('!')
        if a['type'] == 'geoip':
            good = re.fullmatch(r'[A-Z]{2}', x)
        elif a['type'] == 'urltable':
            good = re.fullmatch(r'https?://[^\s/@]+(/\S*)?', x)
        else:
            m = re.fullmatch(r'([0-9a-fA-F.:]+)-([0-9a-fA-F.:]+)', v)
            good = net(v) is not None and (a['type'] == 'network' or '/' not in v) or m and all(net(y) for y in m.groups()) or RE_HOSTNAME.fullmatch(v) or v in there
        if not good:
            return ['alias_line', x[:80]]
    return None


class Known:
    """everything a rule can name on this firewall once the draft is there"""

    def __init__(self, out, h, aliases):
        obj = h.get('objects') or {}
        self.zones = set(h['zones']) | set(out['zones'])
        self.ifs = {i['key'] for i in h['ifs']}
        self.alias = set(h['aliases']) | {a['name'] for a in out['aliases']} | set(aliases) | {'bogons', 'bogonsv6', 'virusprot', 'sshlockout'}
        self.addresses, self.services = set(obj.get('addresses') or {}) | set(out['addresses']), set(obj.get('services') or {}) | set(out['services'])
        self.prof = {k: set((h['profiles'].get(v)) or {}) | set(out['profiles'].get(v) or {}) for k, v in KINDS.items()}

    def bad(self, p):
        """-> [[code, detail]]: named here in words; whatever else is not possible the firewall says itself"""
        out = []
        for k in ('src_zones', 'dst_zones'):
            z = p.get(k) or ['any']
            out += [['zone', x] for x in z if x not in self.zones and x != 'any' and not (x == 'all' and k == 'src_zones')]
            if len(z) > 1 and {'any', 'all'} & set(z):
                out.append(['alone', k])
        for k in ('src', 'dst'):
            L = p.get(k) or ['any']
            out += [['name', x] for x in L if not self.token(x, k)]
            if len(L) > 1 and {'any', 'self'} & set(L) or p.get(k + '_not') and L[0] in ('any', 'self'):
                out.append(['alone', k])
        fw = self.fw(p)
        if fw and (p.get('dst_zones') or ['any']) != ['any']:
            out.append(['self_zone', ''])
        if fw and p.get('apps'):
            out.append(['self_apps', ''])
        out += [['service', x] for x in p.get('services') or ['any'] if x != 'any' and x not in PROTOS and x not in self.services and not self.port(x)]
        if len(p.get('services') or []) > 1 and 'any' in p['services']:
            out.append(['alone', 'services'])
        out += [['app', x] for x in p.get('apps') or [] if not RE_APP.fullmatch(x)]
        out += [['prof', v] for k, v in (p.get('prof') or {}).items() if v not in self.prof[k]]
        return out

    @staticmethod
    def fw(p):
        return p.get('dst') == ['self'] or all(x.startswith('ifaddr:') for x in p.get('dst') or ['any'])

    @staticmethod
    def port(x):
        if not RE_PORTS.fullmatch(x):
            return False
        ends = [[int(y) for y in part.split('-')] for part in x.split(':')[1].split(',')]
        return all(1 <= y <= 65535 for e in ends for y in e) and all(e[0] <= e[-1] for e in ends)

    def token(self, x, side):
        kind, _, v = x.partition(':')
        if x in ('any', 'vpn:known') or x == 'self' and side == 'dst':
            return True
        if kind == 'alias':
            m = RE_STATIC.fullmatch(v)
            return m.group(1) in self.ifs if m else v in self.alias or v.startswith('__') and bool(RE_NAME.fullmatch(v))
        if kind in ('ifnet', 'ifaddr'):
            return v in self.ifs
        if kind == 'dev':
            return bool(RE_MAC.fullmatch(v))
        return x in self.addresses or net(x) is not None


def apply(r, t, h, d):
    out, main = r['out'], {oid('p' + p['id']) for p in t['policies']}
    given = {p['id']: _sha(p) for p in out['policies']}
    known_ids = {i['id']: oid('p' + i['id']) for i in r['items'] if i['kind'] == 'rule'}
    back = {v: k for k, v in known_ids.items()}
    sect = lambda s: (s[:57] + ' (Main)') if s in h['sections'] else s      # noqa: E731 - as mainprofile.Fit.section: the owner's categories stay their own
    rows, r['stale'] = [], []
    for p in out['policies']:
        e = d['rules'].get(p['id'])
        if e and e['base'] != given[p['id']]:
            r['stale'].append([p['id'], e['p']['name'] or p.get('name') or '', 'changed'])
        rows.append(dict(e['p'], section=sect(e['p']['section'])) if e else p)
    r['stale'] += [[i, e['p']['name'], 'gone'] for i, e in d['rules'].items() if i not in main]
    rows += [dict(p, section=sect(p['section'])) for p in d['new']]
    order = list(dict.fromkeys(out['sections'] + [p['section'] for p in rows]))
    groups = {s: [p for p in rows if p['section'] == s] for s in order}
    where = {p['id']: p['section'] for p in rows}
    for i, a in d['place']:
        L = groups.get(where.get(i))
        if L is None or a and where.get(a) != where[i] or a == i:
            continue                                       # moved behind something that is not there any more: it stays at its place
        n = next(k for k, p in enumerate(L) if p['id'] == i)
        p = L.pop(n)
        L.insert(next(k for k, q in enumerate(L) if q['id'] == a) + 1 if a else 0, p)
    out['sections'] = [s for s in order if groups[s]]
    out['policies'] = [p for s in out['sections'] for p in groups[s]]

    taken, bad_alias, fresh = {a['name'] for a in out['aliases']} | {i.get('as') or i['id'] for i in r['items'] if i['kind'] == 'alias' and i['ok']}, [], []
    for a in d['aliases']:
        b = alias_bad(a, h, taken)
        taken.add(a['name'])
        if b:
            bad_alias.append([a['name']] + b)
        elif h['aliases'].get(a['name']) != alias_sha(a):
            fresh.append(dict({k: '' for k in ('proto', 'counters', 'expire', 'path_expression')}, enabled='1', updatefreq='1' if a['type'] == 'urltable' else '', **a))
    if any(a['type'] == 'geoip' for a in fresh) and not h.get('geoip', True) and ['geoip'] not in r['notes']:
        r['notes'].append(['geoip'])
    known = Known(out, h, {a['name'] for a in d['aliases']})
    new, r['list'] = {p['id'] for p in d['new']}, []
    for p in out['policies']:
        i = p['id']
        r['list'].append({'id': i, 'mid': back.get(i, ''), 'how': 'new' if i in new else 'edit' if i in d['rules'] else 'main', 'base': given.get(i, ''), 'p': p, 'bad': known.bad(p)})
    # nothing travels that no rule names any more
    used, todo = set(), [x for p in out['policies'] for k in ('src', 'dst') for x in p.get(k) or []]
    while todo:
        x = todo.pop()
        if x in out['addresses'] and x not in used:
            used.add(x)
            todo += out['addresses'][x].get('members') or []
    svc = {x for p in out['policies'] for x in p.get('services') or []}
    r['use'] = {'zones': known.zones, 'aliases': known.alias, 'addresses': dict(out['addresses']), 'services': dict(out['services']), 'prof': {k: sorted(v) for k, v in known.prof.items()}}
    out['addresses'] = {k: v for k, v in out['addresses'].items() if k in used}
    out['services'] = {k: v for k, v in out['services'].items() if k in svc}
    out['aliases'] = out['aliases'] + fresh
    r['bad_alias'] = bad_alias
    r['drafted'] = {'new': len(new), 'edit': sum(1 for x in r['list'] if x['how'] == 'edit'), 'alias': len(d['aliases'])}
    r['ready'] = not r['bad'] and not r['must'] and not r['stale'] and not bad_alias and not any(x['bad'] for x in r['list']) and bool(out['policies'] or out['aliases'])
    r['sha'] = _sha(out)
