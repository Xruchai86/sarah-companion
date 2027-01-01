# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The Main profile: a template of one firewall, fitted to another one. Pure arithmetic: nothing is read or sent here.

  fit(t, h, c) -> what would go to the firewall, and a list of everything that changes, stays behind or has to be decided
  t   the template (plugin: central_main.template), h the other firewall about itself (central_main.here)
  A later round is the same again: what came from Main before (h['mine'], h['touched']) is replaced, not taken for the owner's own.
  c   what the owner chose: ifs {interface of Main: [interfaces there]}, vals {address of Main: address there, '-' = leave out},
      alias {name: 'own' = the one that is there, 'new' = Main's under another name, 'over' = replace it, only one that came from Main}, drop [rules left out on purpose], pos 'after' | 'before',
      secs None = everything, or [categories (sections) of Main]: only their rules and what these need

Three rules stand above everything:
  * what cannot be carried over without doubt stays behind and is named, with the reason
  * a block never vanishes silently: a block rule that could still matter there has to be decided (`must`) before anything can go out
  * an allow never gets wider: of a rule "everything except ..." nothing may be missing, or the whole rule stays behind

Networks become the interface's own network ("ifnet:lan", in aliases OPNsense's __lan_network): right for every size and a changing IPv6 prefix."""
import copy
import hashlib
import ipaddress
import json
import re

RE_STATIC = re.compile(r'__([A-Za-z0-9]+)_network')
RE_MAC = re.compile(r'[0-9a-f]{2}(:[0-9a-f]{2}){5}')
RE_NAME = re.compile(r'[A-Za-z0-9_]{1,63}')
RE_HOST = re.compile(r'(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+[A-Za-z][A-Za-z0-9-]{0,62}\.?')
LOCAL_NAMES = ('local', 'lan', 'home', 'internal', 'intern', 'localdomain', 'arpa', 'box', 'localhost', 'home.arpa')
# the same everywhere: any, all private networks, multicast, link-local, loopback
SAME = {ipaddress.ip_network(n) for n in ('0.0.0.0/0', '::/0', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16', '127.0.0.0/8', '::1/128',
                                          'fc00::/7', 'fd00::/8', 'fe80::/10', '255.255.255.255/32')}
# behind these reasons there is nothing on the other firewall that a block could be missing for
HARMLESS = ('device', 'vpn', 'noif', 'until', 'own', 'drop', 'no6')
PLAIN = ('port', 'urltable', 'urljson', 'geoip', 'asn', 'external')
SECTION = 'Main-Profil'
MAXLINES = 2000


def _sha(v):
    return hashlib.sha256(json.dumps(v, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()


def alias_sha(a):
    return _sha([a.get('type') or '', a.get('proto') or '', sorted(x.strip() for x in str(a.get('content') or '').split('\n') if x.strip()), a.get('path_expression') or ''])


def net(v):
    try:
        return ipaddress.ip_network(str(v).strip(), strict=False)
    except ValueError:
        return None


def oid(x):
    """the id a thing of Main has on every firewall: always the same, and never one the owner would have"""
    return 'm' + hashlib.sha256(str(x).encode()).hexdigest()[:11]


class Left(Exception):
    """this stays behind: why, what it was about, and the address or device the owner could name another one for (vals)"""
    def __init__(self, why, what='', key=''):
        super().__init__(why)
        self.why, self.what, self.key = why, what, key


class Fit:
    def __init__(self, t, h, c):
        self.t, self.h = t, h
        self.map = {k: [x for x in v if x] for k, v in (c.get('ifs') or {}).items() if v}
        self.vals, self.choice, self.drop, self.pos = c.get('vals') or {}, c.get('alias') or {}, set(c.get('drop') or []), 'before' if c.get('pos') == 'before' else 'after'
        self.ifs, self.there = {i['key']: i for i in t['ifs']}, {i['key']: i for i in h['ifs']}
        self.nets = [(net(n), i['key']) for i in t['ifs'] for n in i['nets'] if net(n)]
        self.ask, self.items, self.notes = {}, [], []
        self.alias, self.aleft, self.obj, self.oleft = {}, {}, {}, {}
        mine = h.get('mine') or {}
        self.mine, self.mprof = mine.get('aliases') or {}, mine.get('profiles') or {}
        self.rows, self.zone, self.newz, self.wide, self.fam = [], {}, {}, False, {}

    # ------------------------------------------------------------------------------------------------ interfaces
    def problems(self):
        """what is wrong with the assignment itself"""
        out = []
        for a, bs in self.map.items():
            x = self.ifs.get(a)
            for b in bs:
                y = self.there.get(b)
                if not x or not y or 'vpn' in (x['kind'], y['kind']):
                    out.append(['ifs', a, b])
                elif (x['kind'] == 'wan') != (y['kind'] == 'wan'):
                    out.append(['wan', a, b])
        used = sorted({b for bs in self.map.values() for b in bs})
        have = [(net(n), b) for b in used for n in (self.there.get(b) or {}).get('nets') or []]
        for i, (n, a) in enumerate(have):
            out += [['overlap', a, b] for m, b in have[i + 1:] if a != b and n.version == m.version and n.overlaps(m)]
        return out

    def key(self, k):
        i = self.ifs.get(k)
        if not i or i['kind'] == 'vpn':
            raise Left('vpn' if i else 'noif', i['name'] if i else k)
        if not self.map.get(k):
            raise Left('noif', i['name'])
        return self.map[k]

    def zones(self):
        """a zone of Main = the zones there that hold the assigned interfaces; interfaces in no zone yet get a new one with Main's settings"""
        owner = {m: z for z, d in self.h['zones'].items() for m in d['members']}
        ids = set(self.h['zones'])
        for z, d in self.t['zones'].items():
            keys, why = [], []
            for m in d.get('members') or []:
                try:
                    keys += self.key(m)
                except Left as e:
                    why.append(e.why)
            keys = list(dict.fromkeys(keys))
            have = list(dict.fromkeys(owner[k] for k in keys if k in owner))
            free = [k for k in keys if k not in owner]
            extra = []
            for n in d.get('networks') or []:
                try:
                    extra += self.lit(n, d.get('name') or z)
                except Left as e:
                    self.note('zone', z, d.get('name') or z, e)
            if free:
                nid = z if z not in ids and z not in self.newz else oid('z' + z)
                self.newz[nid] = dict({k: d[k] for k in ('name', 'kind', 'managed', 'intrazone') if k in d}, members=free, networks=[x for x in extra if net(x)])
                owner.update({k: nid for k in free})
                have.append(nid)
            self.zone[z] = have or Left('vpn' if why and set(why) == {'vpn'} else 'noif', d.get('name') or z)

    # ------------------------------------------------------------------------------------------------ addresses
    def lit(self, v, where, alias=False):
        """one address or network -> what it is there (a list), or Left"""
        if v.startswith('own:'):
            raise Left('own' if v[4:] else 'vip', (self.ifs.get(v[4:]) or {}).get('name', ''))
        if v.startswith('vpn:'):
            raise Left('vpn')
        if v in self.vals:
            if self.vals[v] == '-':
                raise Left('drop', v)
            n = net(self.vals[v])
            if n is None:
                raise Left('ask', v)
            if n == net(v):
                return [v]                                 # the same, spelled as in Main: an alias that is there already stays the same one
            return [str(n.network_address) if n.num_addresses == 1 else str(n)]
        n = net(v)
        if n is None:
            raise Left('invalid', v)
        if n in SAME or n.is_multicast:
            return [v]
        for m, k in self.nets:
            if m == n:
                out = []
                for x in self.key(k):
                    now = {net(y).version for y in self.there[x]['nets']}
                    if self.wide or now and now <= self.fam.get(k, {n.version}):
                        out.append('__%s_network' % x if alias else 'ifnet:' + x)
                    else:                                  # there the interface has IPv6 too (or none of this kind), the list of Main did not mean it
                        out += [y for y in self.there[x]['nets'] if net(y).version == n.version]
                if not out:
                    raise Left('no6', v)
                return out
        if n.is_global and not self.inside(n):
            return [v]
        if n.num_addresses == 1:
            raise Left('device', v, v)
        self.ask.setdefault(v, [])
        if where not in self.ask[v]:
            self.ask[v].append(where)
        raise Left('ask', v, v)

    def inside(self, n):
        """a public address that belongs to Main's own networks (IPv6 at home) is not a place in the internet"""
        return any(m.version == n.version and m.overlaps(n) for m, _ in self.nets)

    def look(self, values, wide=False):
        """before a list is gone through: which kinds of address (4, 6) of an interface it names. wide: the list may cover more than before, never less
        (a block, or what an allow leaves out)"""
        self.wide, self.fam = wide, {}
        for v in values:
            n = net(v.lstrip('!').strip())
            for m, k in self.nets:
                if n is not None and m == n:
                    self.fam.setdefault(k, set()).add(n.version)

    # ------------------------------------------------------------------------------------------------ aliases
    def aliases(self):
        self.raw = {a['name']: a for a in self.t['aliases']}
        for n in self.raw:
            try:
                self.one(n, ())
            except Left:                                   # noted in self.aleft
                pass
        order, seen = [], set()

        def put(n):                                        # one that another needs goes first
            if n in seen or n not in self.alias:
                return
            seen.add(n)
            for x in self.raw[n]['content'].split('\n'):
                put(x.strip().lstrip('!'))
            if self.alias[n]['row']:
                order.append(self.alias[n]['row'])
        for n in self.raw:
            put(n)
        self.rows = order

    def one(self, n, trail):
        """-> the name this alias has there; Left when it stays behind"""
        if n in self.alias:
            return self.alias[n]['name']
        if n in self.aleft:
            raise self.aleft[n]
        if n in trail:
            raise Left('invalid', n)
        a = self.raw.get(n)
        if a is None:
            return self.named(n)
        try:
            if a.get('left'):
                raise Left(a['left'], n)
            row = dict(a, content='\n'.join(self.lines(a, trail + (n,))))
            if n in self.h['aliases']:
                if self.choice.get(n) == 'own' or self.h['aliases'][n] == alias_sha(row):
                    self.alias[n] = {'name': n, 'row': None, 'was': a['content']}
                    return n
                pick = self.choice.get(n)
                if n in self.mine and (pick == 'over' or not pick and self.mine[n] == self.h['aliases'][n]):
                    pass                                   # it came from Main and nobody changed it here: it follows
                elif pick != 'new':
                    raise Left('exists', n)
                else:
                    row['name'] = next(x for x in [(n[:26] + '_Main')] + ['%s_Main%d' % (n[:24], i) for i in range(2, 99)] if (x not in self.h['aliases'] or x in self.mine) and x not in self.raw)
            self.alias[n] = {'name': row['name'], 'row': row, 'was': a['content']}
            return row['name']
        except Left as e:
            self.aleft[n] = Left(e.why if e.why in HARMLESS and self.empty(a) or e.why not in HARMLESS else 'mixed', e.what or n, e.key)
            raise self.aleft[n] from None

    def named(self, n):
        """an alias OPNsense has by itself"""
        m = RE_STATIC.fullmatch(n)
        if m:
            to = self.key(m.group(1))
            if len(to) > 1:
                raise Left('ask', n)
            return '__%s_network' % to[0]
        if n in ('bogons', 'bogonsv6', 'virusprot', 'sshlockout'):
            return n
        raise Left('external', n)

    def lines(self, a, trail):
        kind, out = a['type'], []
        L = [x.strip() for x in a['content'].split('\n') if x.strip()]
        if kind in PLAIN:
            return [self.one(x, trail) if kind == 'port' and x in self.raw else x for x in L]
        if kind == 'networkgroup':
            return [self.one(x, trail) for x in L]
        if kind not in ('host', 'network'):
            raise Left('external', a['name'])
        lost = None
        self.look(L)
        for x in L:
            neg, v = ('!', x[1:].strip()) if x.startswith('!') else ('', x)
            try:
                got = self.line(v, a, trail)
                if neg:                                    # OPNsense takes "!" only in front of an address or a network, not of an alias
                    got = [n for y in got for n in (self.there[RE_STATIC.fullmatch(y).group(1)]['nets'] if RE_STATIC.fullmatch(y) else [y])]
                    if not got or any(net(y) is None for y in got):
                        raise Left('mixed', v)
                out += [neg + y for y in got]
                self.look(L)                               # an alias inside looked at its own list meanwhile
            except Left as e:
                if e.why not in ('no6', 'noif') or neg:
                    raise
                lost = e                                   # a network that does not exist there takes nothing from the list
        if lost and not out:
            raise lost
        return list(dict.fromkeys(out))

    def line(self, v, a, trail):
        if re.match(r'(own|vpn):', v) or net(v) is not None:
            return self.lit(v, a['name'], alias=True)
        m = re.fullmatch(r'([0-9a-fA-F.:]+)-([0-9a-fA-F.:]+)', v.replace(' ', ''))
        if m and all(net(x) for x in m.groups()):
            if v in self.vals and self.vals[v] != '-':
                return [self.vals[v]]
            if all(net(x).is_global and not self.inside(net(x)) for x in m.groups()):
                return [v]
            if v in self.vals:
                raise Left('drop', v)
            self.ask.setdefault(v, []).append(a['name'])
            raise Left('ask', v)
        if v in self.raw or RE_STATIC.fullmatch(v):
            if RE_STATIC.fullmatch(v):
                return ['__%s_network' % x for x in self.key(RE_STATIC.fullmatch(v).group(1))]
            return [self.one(v, trail)]
        if RE_HOST.fullmatch(v) and v.rstrip('.').rsplit('.', 1)[-1].lower() not in LOCAL_NAMES:
            return [v]
        if v in self.vals:                                 # a name of the home network: another one there
            if self.vals[v] == '-':
                raise Left('drop', v)
            return [self.vals[v]]
        raise Left('device', v, v)

    def empty(self, a):
        """is there nothing in this alias that would mean something on the other firewall?"""
        if a.get('left') or a['type'] not in ('host', 'network', 'networkgroup'):
            return a.get('left') in HARMLESS
        for x in (x.strip().lstrip('!').strip() for x in a['content'].split('\n') if x.strip()):
            try:
                if a['type'] == 'networkgroup' or x in self.raw:
                    self.one(x, (a['name'],))
                else:
                    self.line(x, a, (a['name'],))
                return False
            except Left as e:
                if e.why not in HARMLESS:
                    return False
        return True

    # ------------------------------------------------------------------------------------------------ objects of SC Deck
    def objects(self):
        for k in self.t['addresses']:
            try:
                self.object(k, ())
            except Left:
                pass

    def object(self, k, trail):
        if k in self.obj:
            return oid('a' + k)
        if k in self.oleft:
            raise self.oleft[k]
        o = self.t['addresses'].get(k)
        try:
            if not o or k in trail:
                raise Left('invalid', k)
            name = o.get('name') or k
            if o.get('type') == 'group':
                new = dict(o, members=[self.object(m, trail + (k,)) for m in o['members']])
            else:
                val = []
                for v in o['value']:
                    self.look([])
                    for x in self.lit(v, name):            # an object holds fixed networks only
                        val += [n for n in self.there[x[6:]]['nets'] if net(n).version == net(v).version] if x.startswith('ifnet:') else [x]
                if not val:
                    raise Left('no6', name)
                new = dict(o, value=list(dict.fromkeys(val)))
        except Left as e:
            many = len((o or {}).get('value') or (o or {}).get('members') or []) > 1
            self.oleft[k] = Left('mixed' if many and e.why in HARMLESS else e.why, e.what, e.key)
            raise self.oleft[k] from None
        self.obj[k] = new
        return oid('a' + k)

    # ------------------------------------------------------------------------------------------------ rules
    def token(self, x, where):
        kind, _, v = x.partition(':')
        if x in ('any', 'self', 'vpn:known'):
            return [x]
        if kind == 'alias':
            if RE_STATIC.fullmatch(v):
                return ['alias:__%s_network' % k for k in self.key(RE_STATIC.fullmatch(v).group(1))]
            return ['alias:' + self.one(v, ())]
        if kind in ('ifaddr', 'ifnet') and v in self.ifs:
            return ['%s:%s' % (kind, k) for k in self.key(v)]
        if kind == 'dev':
            to = str(self.vals.get(x) or '').lower()
            if RE_MAC.fullmatch(to):
                return ['dev:' + to]
            if to and net(to):
                return [str(net(to).network_address) if net(to).num_addresses == 1 else str(net(to))]
            raise Left('drop' if to == '-' else 'device', self.t.get('devs', {}).get(v, v), x)
        if x in self.t['addresses']:
            return [self.object(x, ())]
        return self.lit(x, where)

    def side(self, p, k):
        """-> (the list there, what fell out of it). Raises Left when the rule cannot be carried over"""
        L, out, gone = p.get(k) or ['any'], [], []
        self.look(L, (p.get('action', 'allow') != 'allow') != (p.get(k + '_not') is True))
        for x in L:
            try:
                out += self.token(x, p.get('name') or p['id'])
            except Left as e:
                gone.append(e)
        if not gone:
            return list(dict.fromkeys(out)), []
        hard = [e for e in gone if e.why not in ('noif', 'no6')]
        if out and not hard and not p.get(k + '_not'):
            return list(dict.fromkeys(out)), gone          # a network that does not exist there: the rest of the rule means the same as before
        e = (hard or gone)[0]
        if e.why in HARMLESS and (out or any(x.why not in HARMLESS for x in gone) or p.get(k + '_not')):
            raise Left('mixed', e.what, e.key)
        raise e

    def rule(self, p):
        name = p.get('name') or p['id']
        if p['id'] in self.drop:
            raise Left('drop', name)
        if p.get('until'):
            raise Left('until')
        out, gone = {k: copy.deepcopy(v) for k, v in p.items() if k not in ('id', 'src', 'dst', 'src_zones', 'dst_zones', 'section', 'services', 'prof')}, []
        for k in ('src_zones', 'dst_zones'):
            zs = p.get(k) or ['any']
            new, lost = [], []
            for z in zs:
                got = [z] if z in ('any', 'all') else self.zone.get(z, Left('invalid', z))
                if isinstance(got, Left):
                    lost.append(got)
                else:
                    new += got
            if not new:
                raise lost[0]
            out[k] = list(dict.fromkeys(new))
            gone += lost
        for k in ('src', 'dst'):
            out[k], lost = self.side(p, k)
            gone += lost
        out['services'] = [oid('s' + s) if s in self.t['services'] else s for s in p.get('services') or ['any']]
        if p.get('prof'):
            out['prof'] = {k: self.prof[k + 's' if k == 'group' else k].get(v, v) for k, v in p['prof'].items()}
        out['id'] = oid('p' + p['id'])
        return out, gone

    def profiles(self):
        """the ones the carried rules use. The same name with something else in it there: Main's gets a second name"""
        src, have = self.t['profiles'], self.h['profiles']
        self.prof, out = {k: {} for k in ('url', 'av', 'ips', 'groups')}, {}
        for kind in ('url', 'av', 'ips', 'groups'):
            for n, v in (src.get(kind) or {}).items():
                v = copy.deepcopy(v)
                if v.pop('override', None) or (kind == 'url' and 'override' in list((v.get('categories') or {}).values()) + [v.get(x) for x in ('default', 'unknown', 'db_missing')]):
                    v['categories'] = {c: 'block' if a == 'override' else a for c, a in (v.get('categories') or {}).items()}
                    v.update({x: 'block' for x in ('default', 'unknown', 'db_missing') if v.get(x) == 'override'})
                    self.notes.append(['override', n])
                if kind == 'groups':
                    v = {k: self.prof[k].get(x, x) for k, x in v.items()}
                there = (have.get(kind) or {}).get(n)
                new = n if there in (None, _sha(v)) or n in (self.mprof.get(kind) or {}) else next(x for x in [n[:27] + '-main'] + ['%s-main%d' % (n[:25], i) for i in range(2, 99)]
                                                                                                                                if (have.get(kind) or {}).get(x) in (None, _sha(v)) or x in (self.mprof.get(kind) or {}))
                self.prof[kind][n] = new
                if (have.get(kind) or {}).get(new) is None or new in (self.mprof.get(kind) or {}):
                    out.setdefault(kind, {})[new] = v
        self.newp = out

    def note(self, kind, i, name, e, must=False, action=''):
        self.items.append({'kind': kind, 'id': i, 'name': name, 'ok': False, 'why': e.why, 'what': e.what, 'key': e.key, 'must': must, 'action': action})

    def run(self):
        bad = self.problems()
        both = {}
        for a, bs in self.map.items():
            for b in bs:
                both.setdefault(b, []).append(a)
        self.notes += [['merged', b] + v for b, v in both.items() if len(v) > 1]
        self.zones(), self.aliases(), self.objects(), self.profiles()
        pols, sec = [], []
        for p in self.t['policies']:
            name, act = p.get('name') or p['id'], p.get('action', 'allow')
            try:
                new, gone = self.rule(p)
            except Left as e:
                on = p.get('enabled', True) is not False
                self.note('rule', p['id'], name, e, on and act != 'allow' and e.why not in HARMLESS, act)
                continue
            s = p.get('section') or ''
            new['section'] = self.section(s)
            if new['section'] not in sec:
                sec.append(new['section'])
            pols.append(new)
            self.items.append({'kind': 'rule', 'id': p['id'], 'name': name, 'ok': True, 'action': act, 'was': self.show(p), 'now': self.show(new), 'gone': [[e.why, e.what] for e in gone]})
        for n, a in self.raw.items():
            if n in self.aleft:
                self.note('alias', n, n, self.aleft[n])
            else:
                x = self.alias[n]
                self.items.append({'kind': 'alias', 'id': n, 'name': n, 'ok': True, 'now': x['row']['content'][:2000] if x['row'] else '', 'was': x['was'][:2000], 'same': x['row'] is None,
                                   'as': x['name'] if x['name'] != n else ''})
        for k, e in self.oleft.items():
            self.note('object', k, (self.t['addresses'][k] or {}).get('name') or k, e)
        # what the carried rules need, and nothing else
        used = {x for p in pols for k in ('src', 'dst') for x in p[k]}
        adr, todo = {}, [k for k in self.obj if oid('a' + k) in used]
        while todo:
            k = todo.pop()
            if oid('a' + k) not in adr:
                adr[oid('a' + k)] = self.obj[k]
                todo += [m for m in self.t['addresses'][k].get('members') or [] if self.t['addresses'][k].get('type') == 'group']
        svc = {oid('s' + k): v for k, v in self.t['services'].items() if any(oid('s' + k) in p['services'] for p in pols)}
        zones = {k: z for k, z in self.newz.items()}
        out = {'zones': zones, 'addresses': adr, 'services': svc, 'profiles': self.newp, 'policies': pols, 'sections': sec, 'pos': self.pos, 'aliases': self.rows}
        if any(a['type'] == 'geoip' for a in self.rows) and not self.h.get('geoip', True):
            self.notes.append(['geoip'])                   # the address of the GeoIP list holds a personal key: it is entered on each firewall
        wide = next((o['name'] for o in self.h.get('own') or [] if o['on'] and o['wide']), None)
        if wide and self.pos == 'after' and pols:
            self.notes.append(['wide', wide])
        must = [i['id'] for i in self.items if i.get('must')]
        return {'bad': bad, 'must': must, 'ask': [{'v': v, 'where': w} for v, w in sorted(self.ask.items()) if v not in self.vals], 'items': self.items, 'notes': self.notes,
                'spare': [i['key'] for i in self.h['ifs'] if i['kind'] != 'vpn' and not any(i['key'] in v for v in self.map.values())], 'out': out, 'ready': not bad and not must and bool(pols or self.rows), 'sha': _sha(out)}

    def section(self, s):
        """a section of Main; the order of the list must stay one block for each, so a name that is there already gets an addition"""
        s = s or SECTION
        return (s[:57] + ' (Main)') if s in self.h['sections'] else s

    @staticmethod
    def show(p):
        return {k: p.get(k) for k in ('src_zones', 'src', 'src_not', 'dst_zones', 'dst', 'dst_not') if p.get(k)}


def suggest(t, h):
    """interfaces with the same name there: a proposal for the form, nothing more"""
    by = {}
    for i in h['ifs']:
        if i['kind'] != 'vpn':
            by.setdefault((i['kind'], i['name'].casefold()), i['key'])
    out = {i['key']: [by[(i['kind'], i['name'].casefold())]] for i in t['ifs'] if (i['kind'], i['name'].casefold()) in by}
    wan = [[i['key'] for i in x['ifs'] if i['kind'] == 'wan'] for x in (t, h)]
    if len(wan[0]) == len(wan[1]) == 1:
        out[wan[0][0]] = wan[1]
    return out


def categories(t):
    """the categories of Main in their order, with how many rules each holds; '' = rules without one"""
    n = {}
    for p in t['policies']:
        n[p.get('section') or ''] = n.get(p.get('section') or '', 0) + 1
    return [{'name': s, 'n': n[s]} for s in dict.fromkeys([s for s in t.get('sections') or [] if s in n] + list(n))]


def narrow(t, secs):
    """the template with the rules of these categories only, and of everything else what they need: aliases in aliases, groups in groups"""
    pols = [p for p in t['policies'] if (p.get('section') or '') in secs]
    raw, adr = {a['name']: a for a in t['aliases']}, t['addresses']
    todo, names, objs = [x for p in pols for k in ('src', 'dst') for x in p.get(k) or []], set(), set()
    while todo:
        x = todo.pop()
        if x.startswith('alias:'):
            n = x[6:]
            if n in raw and n not in names:
                names.add(n)
                todo += ['alias:' + v.strip().lstrip('!').strip() for v in raw[n]['content'].split('\n')]
        elif x in adr and x not in objs:
            objs.add(x)
            todo += adr[x].get('members') or [] if adr[x].get('type') == 'group' else []
    zs = {z for p in pols for k in ('src_zones', 'dst_zones') for z in p.get(k) or ['any']}
    use = {k: {p['prof'][k] for p in pols if (p.get('prof') or {}).get(k)} for k in ('url', 'av', 'ips', 'group')}
    src = t['profiles']
    groups = {n: g for n, g in (src.get('groups') or {}).items() if n in use['group']}
    for g in groups.values():
        for k in ('url', 'av', 'ips'):
            use[k].add(g.get(k))
    prof = dict({k: {n: v for n, v in (src.get(k) or {}).items() if n in use[k]} for k in ('url', 'av', 'ips')}, groups=groups)
    return dict(t, policies=pols, aliases=[a for a in t['aliases'] if a['name'] in names], addresses={k: v for k, v in adr.items() if k in objs}, profiles=prof,
                zones=t['zones'] if zs & {'any', 'all'} else {k: z for k, z in t['zones'].items() if k in zs})


def gaps(t, secs):
    """blocks of categories that were not chosen, standing in Main before an allow that was: there the allow would reach further than in Main.
    Compared by zones only, so rather one too many than one too few -> [[category, block, allow]]"""
    on = lambda p: p.get('enabled', True) is not False      # noqa: E731
    meet = lambda a, b, k: bool({'any', 'all'} & (set(a.get(k) or ['any']) | set(b.get(k) or ['any'])) or set(a[k]) & set(b[k]))      # noqa: E731
    out = []
    for i, b in enumerate(t['policies']):
        if on(b) and b.get('action', 'allow') != 'allow' and (b.get('section') or '') not in secs:
            hit = next((a for a in t['policies'][i + 1:] if on(a) and a.get('action', 'allow') == 'allow' and (a.get('section') or '') in secs and meet(a, b, 'src_zones') and meet(a, b, 'dst_zones')), None)
            if hit:
                out.append([b.get('section') or '', b.get('name') or b['id'], hit.get('name') or hit['id']])
    return out


def fit(t, h, c):
    cats, secs = categories(t), c.get('secs')
    r = Fit(t if secs is None else narrow(t, secs), h, c).run()
    r['cats'] = [dict(x, on=secs is None or x['name'] in secs) for x in cats]
    r['gaps'] = [] if secs is None else gaps(t, secs)
    ids, keep = {p['id'] for p in r['out']['policies']}, set(c.get('keep') or [])
    r['away'] = [n for i, n in (h.get('mine') or {}).get('policies') or [] if i not in ids and i not in keep]
    return r
