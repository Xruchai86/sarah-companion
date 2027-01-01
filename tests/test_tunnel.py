# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""A tunnel from one place (static/zentrale-tunnel.js): what goes out for phones, between two firewalls and to somebody else, what is refused, how it is
changed and how nothing of it is left. Against a real OPNsense: test/t_centralbridge.py part d. The page: e2e_tunnel.py"""
import copy
import json
import os
import re
import shutil
import subprocess

import pytest

JS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'app', 'static', 'zentrale-tunnel.js')
pytestmark = pytest.mark.skipif(not shutil.which('node'), reason='node')
KEYS = {'a': 'A' * 42 + 'A=', 'b': 'B' * 42 + 'A=', 'x': 'X' * 42 + 'A='}


def js(code, *args):
    r = subprocess.run(['node', '-e', 'global.window = {}; require(process.argv[1]); const T = window.ZentraleTunnel, a = JSON.parse(process.argv[2]); console.log(JSON.stringify((() => { %s })()))' % code, JS, json.dumps(args)],
                       capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def fw(name='Zuhause', lan='192.168.1.1/24', wan='203.0.113.5/24', deck=True, **more):
    f = {'wg': {'': {'enabled': '0'}}, 'wg_server': {}, 'wg_client': {}, 'interface': {'lan': {'if': 'igc0', 'descr': 'LAN', 'ipaddr': lan}, 'wan': {'if': 'igc1', 'descr': 'WAN', 'type4': 'dhcp', 'ipaddr': ''}},
         'filter': {}, 'unbound': {'': {'general.enabled': '1', 'general.port': '53', 'general.active_interface': 'lan'}}, 'deck.zones': {}, 'deck.rule': {}}
    if deck:
        f['deck.zones'] = {'z1': {'name': 'LAN', 'kind': 'internal', 'members': 'lan', 'managed': '1', 'networks': ''}, 'z2': {'name': 'WAN', 'kind': 'external', 'members': 'wan', 'managed': '0', 'networks': ''}}
    f.update(more)
    return {'f': {t: {'rows': r} for t, r in f.items()}, 'now': {'lan': lan, 'wan': wan}, 'hub': {}, 'name': name}


def opt(kind, F, **more):
    return dict({'kind': kind, 'name': 'Tun', 'fw': F, 'tun': '10.99.1', 'port': '51820', 'ip': '10.99.1.1/24', 'peerIp': '10.99.1.2', 'accept': F[0], 'at': {F[0]: 'vpn.example.de'}, 'wan': {i: 'wan' for i in F}, 'nets': {i: ['lan'] for i in F},
                 'reach': 'site', 'dns': True, 'inet': False, 'here': True, 'there': True, 'pub': '', 'host': '', 'hport': '51820', 'far': ''}, **more)


STEP = """const [o, C, fresh] = a, F = o.fw, P = C.map(c => T.parts(c.f, o.name)), two = o.kind === 'site', K = F.map((i, n) => two ? (P[1 - n].s || {}).pubkey || '' : o.pub);
  return {bad: T.check(o, F, C, P, fresh), plan: F.map((i, n) => T.plan(C[n], P[n], T.side(o, F, n, C, K[n])))}"""


def done(c, plan, key):
    """what the firewall looks like afterwards"""
    c, made = copy.deepcopy(c), {}
    for n, s in enumerate(plan, 1):
        R = c['f'][s['thing']]['rows']
        if s['v'] is None:
            del R[s['id']]
            continue
        v = {k: re.sub(r'\{#\d+\.device\}', 'wg7', v) for k, v in s['v'].items()}
        for k, v_ in v.items():
            for m, i in made.items():
                v[k] = v[k].replace('{#%d}' % m, i)
        if s['id'] or s['thing'] in ('wg', 'unbound'):
            R[s['id']].update(v)
        else:
            i = 'opt9' if s['thing'] == 'interface' else '%s-%d-%d' % (s['thing'], len(R), n)
            R[i] = dict({'instance': '7', 'pubkey': key} if s['thing'] == 'wg_server' else {}, **v)
            made[n] = i
    return c


def things(L, t=None):
    return [s['thing'] if t is None else s['v'] for s in L if t in (None, s['thing'])]


def step(o, C, fresh=False):
    r = js(STEP, o, C, fresh)
    assert r['bad'] == {}, r['bad']
    return r['plan']


@pytest.mark.parametrize('deck', [True, False])
def test_a_way_in_for_phones(deck):
    """one firewall, one step: key, interface, zone, names, rules, the port"""
    o, c = opt('dial', ['a'], inet=True), fw(deck=deck)
    L = step(o, [c], True)[0]
    rule = 'deck.rule' if deck else 'filter'
    assert things(L) == ['wg', 'wg_server', 'interface'] + (['deck.zones'] if deck else []) + ['unbound'] + ([rule] * 3 + ['filter'] if deck else ['filter'] * 8)
    assert things(L, 'wg_server')[0] == {'enabled': '1', 'name': 'Tun', 'tunneladdress': '10.99.1.1/24', 'port': '51820', 'endpoint': 'vpn.example.de', 'peer_dns': '10.99.1.1', 'allowed_ips': '0.0.0.0/0,::/0'}
    assert things(L, 'interface')[0] == {'if': '{#2.device}', 'descr': 'Tun', 'enable': '1', 'lock': '0'}
    W = things(L, 'filter')[-1]
    assert (W['interface'], W['protocol'], W['destination_net'], W['destination_port'], W['direction']) == ('wan', 'UDP', '(self)', '51820', 'in')
    if deck:
        assert things(L, 'deck.zones') == [{'name': 'Tun', 'kind': 'internal', 'members': '{#3}', 'managed': '1', 'networks': '10.99.1.0/24'}]
        assert [(r['src'], r['dst'], r['dst_net'], r['services']) for r in things(L, 'deck.rule')] == [('{#4}', 'self', '', 'tcpudp:53'), ('{#4}', 'z1', '192.168.1.0/24', ''), ('{#4}', 'z2', '', '')]
    else:
        R = things(L, 'filter')[:-1]
        assert [(r['action'], r['destination_net']) for r in R] == [('pass', '(self)'), ('pass', '192.168.1.0/24'), ('block', '(self)'), ('block', '10.0.0.0/8'), ('block', '172.16.0.0/12'), ('block', '192.168.0.0/16'), ('pass', 'any')]
        assert all(r['interface'] == '{#3}' and r['source_net'] == '10.99.1.0/24' for r in R)
    after = done(c, L, KEYS['a'])
    assert step(o, [after])[0] == [], 'a second time there is nothing left to do'


def test_a_phone_may_only_go_where_it_was_said():
    c = fw()
    c['f']['interface']['rows']['opt1'] = {'if': 'igc2', 'descr': 'Kameras', 'ipaddr': '192.168.5.1/24'}
    c['f']['deck.zones']['rows']['z3'] = {'name': 'Kameras', 'kind': 'internal', 'members': 'opt1', 'managed': '1'}
    some = step(opt('dial', ['a'], reach='some', nets={'a': ['opt1']}, dns=False), [c], True)[0]
    assert [(r['dst'], r['dst_net']) for r in things(some, 'deck.rule')] == [('z3', '192.168.5.0/24')] and 'unbound' not in things(some)
    assert things(some, 'wg_server')[0]['allowed_ips'] == '10.99.1.0/24,192.168.5.0/24', 'and the rest goes its own way'
    site = step(opt('dial', ['a']), [c], True)[0]
    assert things(site, 'deck.rule')[1]['dst'] == 'z1,z3' and len(things(site, 'deck.rule')) == 2


def two(deck=(True, True)):
    return [fw(deck=deck[0]), fw('Büro', '10.20.0.1/24', '192.168.178.20/24', deck[1])]


@pytest.mark.parametrize('deck', [(True, True), (False, True), (False, False)])
def test_between_two_firewalls(deck):
    o, C = opt('site', ['a', 'b']), two(deck)
    one = step(o, C, True)
    for L in one:
        assert 'wg_client' not in things(L) and 'filter' not in things(L) and 'deck.rule' not in things(L), 'the first step opens nothing'
    assert [things(L, 'wg_server')[0].get('port') for L in one] == ['51820', None], 'only the side that lets in listens on a port of its own'
    C = [done(c, L, KEYS[k]) for c, L, k in zip(C, one, 'ab')]
    linked = step(o, C)
    A, B = (things(L, 'wg_client')[0] for L in linked)
    assert (A['pubkey'], A['tunneladdress']) == (KEYS['b'], '10.99.1.2/32,10.20.0.0/24') and 'serveraddress' not in A
    assert (B['pubkey'], B['tunneladdress'], B['serveraddress'], B['serverport'], B['keepalive']) == (KEYS['a'], '10.99.1.1/32,192.168.1.0/24', 'vpn.example.de', '51820', '25')
    wan = [[r for r in things(L, 'filter') if r['protocol'] == 'UDP'] for L in linked]
    assert [len(w) for w in wan] == [1, 0], 'one port, on one side'
    if deck[1]:
        assert C[1]['f']['deck.zones']['rows'][next(i for i, z in C[1]['f']['deck.zones']['rows'].items() if z['name'] == 'Tun')]['networks'] == '10.99.1.0/24\n192.168.1.0/24'
        assert sorted((r['src_net'], r['dst_net']) for r in things(linked[1], 'deck.rule')) == [('10.20.0.0/24', '192.168.1.0/24'), ('192.168.1.0/24', '10.20.0.0/24')]
    C = [done(c, L, '') for c, L in zip(C, linked)]
    assert step(o, C) == [[], []]
    st = js("const [t, C] = a; return T.state(t, Object.fromEntries(t.fw.map((i, n) => [i, T.parts(C[n].f, t.name)])), [[{type: 'peer', if: 'wg7', 'peer-status': 'online', 'latest-handshake-age': '40'}], []])", {'name': 'Tun', 'fw': ['a', 'b'], 'o': o}, C)
    assert st['tag'] == ['ok', 'Verbunden']
    one_way = step(dict(o, there=False), C)
    assert [len([s for s in L if s['v'] is None]) for L in one_way] == [2, 2] and all(len([s for s in L if s['v']]) == 1 for L in one_way), 'the rules are replaced, nothing else'


def test_a_change_goes_to_both_sides():
    o, C = opt('site', ['a', 'b']), two()
    for _ in range(2):
        C = [done(c, L, KEYS[k]) for c, L, k in zip(C, step(o, C), 'ab')]
    C[1]['f']['interface']['rows']['opt1'] = {'if': 'igc2', 'descr': 'Lager', 'ipaddr': '10.30.0.1/24'}
    C[1]['f']['deck.zones']['rows']['z3'] = {'name': 'Lager', 'kind': 'internal', 'members': 'opt1', 'managed': '1'}
    hand = {'name': 'von Hand', 'src': next(i for i, z in C[0]['f']['deck.zones']['rows'].items() if z['name'] == 'Tun'), 'dst': 'z1', 'action': 'deny'}
    C[0]['f']['deck.rule']['rows']['h'] = hand
    L = step(dict(o, nets={'a': ['lan'], 'b': ['lan', 'opt1']}, port='5000'), C)
    a = {s['thing']: s['v'] for s in L[0] if s['v'] and s['id']}
    assert a['deck.zones'] == {'networks': '10.99.1.0/24\n10.20.0.0/24\n10.30.0.0/24'} and a['wg_client'] == {'tunneladdress': '10.99.1.2/32,10.20.0.0/24,10.30.0.0/24'} and a['wg_server'] == {'port': '5000'} and a['filter'] == {'destination_port': '5000'}
    assert next(s['v'] for s in L[1] if s['thing'] == 'wg_client') == {'serverport': '5000'} and 'h' not in [s['id'] for s in L[0]], 'a rule made by hand stays'
    after = done(C[0], L[0], '')
    assert step(dict(o, nets={'a': ['lan'], 'b': ['lan', 'opt1']}, port='5000'), [after, done(C[1], L[1], '')]) == [[], []]


def test_to_somebody_else():
    o = opt('peer', ['a'], far='192.168.50.0/24, 10.7.0.0/16', accept='', host='vpn.partner.de', hport='443', ip='172.20.0.2/24', peerIp='172.20.0.1')
    c = fw()
    L = step(o, [c], True)[0]
    assert things(L) == ['wg', 'wg_server', 'interface', 'deck.zones'] and things(L, 'deck.zones')[0]['networks'] == '172.20.0.0/24\n192.168.50.0/24\n10.7.0.0/16'
    c = done(c, L, KEYS['a'])
    say = js("const [o, c] = a; return T.hand(c, T.parts(c.f, o.name), o, 'a')", o, c)
    assert KEYS['a'] in say and '172.20.0.1/24' in say and '172.20.0.2/32, 192.168.1.0/24' in say
    L = step(dict(o, pub=KEYS['x']), [c])[0]
    assert things(L) == ['wg_client', 'deck.rule', 'deck.rule'], 'we call them: no port here'
    assert things(L, 'wg_client')[0] == {'enabled': '1', 'name': 'Tun', 'servers': 'wg_server-0-2', 'pubkey': KEYS['x'], 'tunneladdress': '172.20.0.1/32,192.168.50.0/24,10.7.0.0/16', 'serveraddress': 'vpn.partner.de', 'serverport': '443', 'keepalive': '25'}
    at_once = step(dict(o, pub=KEYS['x'], accept='a', host=''), [fw()], True)[0]
    assert things(at_once)[-4:] == ['wg_client', 'deck.rule', 'deck.rule', 'filter'], 'with the key at hand it is one step'


def bad(o, C, fresh=True):
    return js(STEP, o, C, fresh)['bad']


def test_networks_that_overlap():
    o, C = opt('site', ['a', 'b']), two()
    C[1]['f']['interface']['rows']['lan']['ipaddr'] = C[1]['now']['lan'] = '192.168.1.1/24'
    e = bad(o, C)
    assert 'gibt es auf beiden Seiten, auch in Büro (LAN)' in e['netsa'] and 'Zuhause' in e['netsb']
    C = two()
    C[1]['now']['wan'] = '192.168.1.77/24'
    assert 'Büro (WAN)' in bad(o, C)['netsa'], 'the net between that firewall and its router counts too'
    C = two()
    C[1]['f']['wg_server']['rows']['s'] = {'name': 'alt', 'instance': '0', 'tunneladdress': '10.9.0.1/24'}
    C[1]['f']['wg_client']['rows']['c'] = {'name': 'Oma', 'servers': 's', 'tunneladdress': '10.9.0.2/32,192.168.0.0/16'}
    assert 'Gegenstelle Oma' in bad(o, C)['netsa']
    C = two()
    C[0]['f']['interface']['rows']['lan']['ipaddr'] = '10.99.1.1/24'
    assert js('return T.freeNet(a[0])', C) == '10.99.2'
    e = bad(opt('peer', ['a'], far='192.168.0.0/16', pub=KEYS['x']), [fw()])
    assert 'auf beiden Seiten, hier als LAN' in e['far']


def test_behind_a_router():
    c = fw(wan='192.168.178.20/24')
    say = lambda w: js("const r = T.reach(a[0], 'wan'); return [r.how, T.reachSays(r, '51820', a[0].name)]", fw(wan=w))      # noqa: E731
    assert say('203.0.113.5/24') == ['public', ''] and say('')[0] == 'none'
    how, words = say('192.168.178.20/24')
    assert how == 'private' and 'UDP-Port 51820 an 192.168.178.20' in words
    assert say('100.72.1.5/32')[0] == 'shared' and 'teilt die Adresse' in say('100.72.1.5/32')[1]
    assert say('172.32.0.1/24')[0] == 'public' and say('172.31.0.1/24')[0] == 'private'
    assert 'nur im eigenen Netz' in bad(opt('dial', ['a'], at={'a': '192.168.178.20'}), [c])['ata']
    assert bad(opt('dial', ['a'], at={'a': 'vpn.example.de'}), [c]) == {}
    assert 'teilt' in bad(opt('dial', ['a'], at={'a': '100.72.1.5'}), [fw(wan='100.72.1.5/32')])['ata']


def test_what_is_refused():
    o, c = opt('dial', ['a']), fw()
    c['f']['wg_server']['rows']['s'] = {'name': 'alt', 'instance': '0', 'tunneladdress': '10.9.0.1/24', 'port': '51820'}
    c['hub'] = {'q': 51821, 'n': '10.66.1'}
    assert set(bad(o, [c])) == {'port'} and js('return T.freePort(a[0])', c) == '51822' and 'SC Manager' in bad(dict(o, port='51821'), [c])['port']
    for k, v, f in (('name', 'zwei Worte', 'name'), ('name', 'alt', 'name'), ('name', 'x' * 31, 'name'), ('port', '0', 'port'), ('port', '70000', 'port'), ('at', {'a': 'vpn.example.de:51820'}, 'ata'), ('at', {}, 'ata'), ('at', {'a': 'a b'}, 'ata'), ('wan', {}, 'ata')):
        assert f in bad(dict(o, **dict({'port': '5000'}, **{k: v})), [c]), (k, v)
    assert 'netsa' in bad(dict(o, port='5000', reach='some', nets={'a': []}), [c])
    p = opt('peer', ['a'], far='192.168.50.0/24', accept='', host='1.2.3.4', pub=KEYS['x'])
    assert bad(p, [fw()]) == {}
    for k, v, f in (('pub', 'kurz', 'pub'), ('far', '', 'far'), ('far', '192.168.50.5/24', 'far'), ('far', '0.0.0.0/0', 'far'), ('ip', '10.99.1.1', 'ip'), ('ip', '192.168.1.9/24', 'ip'), ('peerIp', '10.99.1.1', 'peerIp'), ('host', '', 'accept'), ('host', 'x y', 'host'), ('hport', 'x', 'hport')):
        assert f in bad(dict(p, **{k: v}), [fw()]), (k, v)
    assert 'dir' in bad(dict(p, here=False, there=False), [fw()])


def test_what_nobody_agreed_to():
    say = lambda f, w=True: js('return T.lacks(a[0], a[1])', dict(fw(), f={k: v for k, v in fw(deck='filter' not in f)['f'].items() if k not in f}), w)      # noqa: E731
    assert say([]) == [] and '„Netzwerk“' in say(['interface'])[0]
    assert '„Einzelne Regeln“' in js('return T.lacks(a[0], false)', dict(fw(), f={k: v for k, v in fw()['f'].items() if k != 'deck.rule'}))[0]
    assert '„Firewall“' in js('return T.lacks(a[0], true)', dict(fw(), f={k: v for k, v in fw()['f'].items() if k != 'filter'}))[0]
    assert js('return T.lacks(a[0], false)', dict(fw(), f={k: v for k, v in fw()['f'].items() if k != 'filter'})) == []


def drop(c):
    return js("return T.drop(a[0], T.parts(a[0].f, 'Tun'))", c)


@pytest.mark.parametrize('deck', [True, False])
def test_nothing_is_left(deck):
    """what is there after making and deleting it is what was there before"""
    for o in (opt('dial', ['a'], inet=True), opt('peer', ['a'], far='192.168.50.0/24', pub=KEYS['x'])):
        c = fw(deck=deck)
        c['f']['filter']['rows']['r0'] = {'description': 'eigene', 'interface': 'lan', 'protocol': 'UDP', 'action': 'pass', 'destination_port': '53', 'destination_net': '(self)'}
        full = done(c, step(o, [c], True)[0], KEYS['a'])
        full['f']['wg_client']['rows']['p1'] = {'name': 'Handy', 'servers': next(iter(full['f']['wg_server']['rows'])), 'tunneladdress': '10.99.1.9/32'}
        d = drop(full)
        assert d['why'] == []
        left = done(full, d['plan'], '')
        c['f']['wg']['rows']['']['enabled'] = '1'
        assert left == c


def test_what_is_not_only_ours_stays():
    o = opt('dial', ['a'])
    c = done(fw(), step(o, [fw()], True)[0], KEYS['a'])
    z = next(i for i, x in c['f']['deck.zones']['rows'].items() if x['name'] == 'Tun')
    shared = copy.deepcopy(c)
    shared['f']['deck.rule']['rows']['h'] = {'name': 'Alle ins Internet', 'src': 'z1,' + z, 'dst': 'z2'}
    assert drop(shared)['plan'] == [] and 'Alle ins Internet' in drop(shared)['why'][0]
    locked = copy.deepcopy(c)
    locked['f']['interface']['rows']['opt9']['lock'] = '1'
    assert drop(locked)['plan'] == [] and 'geschützt' in drop(locked)['why'][0]
    more = copy.deepcopy(c)
    more['f']['deck.zones']['rows'][z]['members'] = 'lan,opt9'
    d = drop(more)
    assert d['why'] == [] and {'thing': 'deck.zones', 'id': z, 'v': {'members': 'lan'}} in d['plan']
    assert drop(fw())['plan'] == []


def test_a_zone_that_does_not_know_what_is_behind_its_tunnel():
    c = fw()
    f = c['f']
    f['wg_server']['rows']['s'] = {'name': 'buero', 'instance': '3', 'tunneladdress': '10.9.0.1/24'}
    f['wg_client']['rows']['c'] = {'name': 'x', 'enabled': '1', 'servers': 's', 'tunneladdress': '10.9.0.2/32,10.20.0.0/24'}
    f['interface']['rows']['opt4'] = {'if': 'wg3', 'descr': 'BUERO', 'ipaddr': ''}
    f['deck.zones']['rows']['z9'] = {'name': 'Büro', 'kind': 'internal', 'members': 'opt4', 'managed': '1', 'networks': ''}
    say = lambda: js('return T.behind(a[0])', f)      # noqa: E731
    assert len(say()) == 1 and '10.20.0.0/24' in say()[0] and '10.9.0.2' not in say()[0] and 'Weitere Netze' in say()[0]
    f['deck.zones']['draft'] = {'z9': {'op': 'set', 'data': {'networks': '10.20.0.0/16'}}}
    assert say() == []
    f['deck.zones'].pop('draft')
    f['wg_client']['rows']['c']['tunneladdress'] = '0.0.0.0/0'
    assert say() == []
