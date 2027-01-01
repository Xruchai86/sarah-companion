# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The draft of one firewall: rules changed, added, moved; new aliases; Main moving on underneath; nonsense from the page."""
import copy

import pytest

from app import draft as D
from app.mainprofile import _sha, alias_sha, fit, oid
from tests.test_mainprofile import ALL, H, T, alias, iface, rule

NEW = 'n0123456789a'


def new(i=NEW, **kw):
    return dict({'id': i, 'name': 'Neu', 'action': 'allow', 'src_zones': ['lan'], 'dst_zones': ['any'], 'section': 'A'}, **kw)


def go(pols, d=None, h=H, c=ALL, aliases=(), **t):
    t, h, d = dict(copy.deepcopy(T), policies=list(pols), aliases=list(aliases), **t), copy.deepcopy(h), D.clean(d)
    r = fit(t, h, c)
    D.apply(r, t, h, d)
    r['names'] = [p['name'] for p in r['out']['policies']]
    return r


MAIN = [rule('a', section='A'), rule('b', section='A'), rule('c', section='B')]


def test_without_a_draft_nothing_changes():
    r, plain = go(MAIN), fit(dict(copy.deepcopy(T), policies=MAIN), copy.deepcopy(H), ALL)
    assert r['out'] == plain['out'] and r['sha'] == plain['sha'] and r['ready'] and [x['how'] for x in r['list']] == ['main'] * 3


def test_added_changed_and_moved():
    a = go(MAIN)['list'][0]
    p = dict(a['p'], action='deny', name='a anders')
    r = go(MAIN, {'new': [new()], 'rules': {a['id']: {'p': p, 'base': a['base']}}})
    assert r['names'] == ['a anders', 'b', 'Neu', 'c'] and r['ready'] and r['out']['policies'][0]['action'] == 'deny' and r['drafted'] == {'new': 1, 'edit': 1, 'alias': 0}
    r = go(MAIN, {'new': [new()], 'place': [[NEW, oid('pa')], [oid('pb'), ''], [NEW, 'mffffffffff1'], [oid('pc'), oid('pa')]]})
    assert r['names'] == ['b', 'a', 'Neu', 'c'], 'one after the other; behind something that is gone or in another category: ignored'
    r = go(MAIN, {'new': [new(section='Ganz neu')]})
    assert r['out']['sections'] == ['A', 'B', 'Ganz neu'] and r['names'][-1] == 'Neu'
    assert go(MAIN, {'new': [new(section='Haus')]}, h=dict(H, sections=['Haus']))['out']['policies'][-1]['section'] == 'Haus (Main)', "the owner's category there stays their own"
    assert go(MAIN, {'new': [new(section='Ohne Kategorie')]})['out']['policies'][-1]['section'] == 'Main-Profil'


def test_main_moves_on_underneath():
    a = go(MAIN)['list'][0]
    d = {'rules': {a['id']: {'p': dict(a['p'], name='meine'), 'base': a['base']}}}
    r = go([rule('a', section='A', action='reject')] + MAIN[1:], d)
    assert r['stale'] == [[a['id'], 'meine', 'changed']] and not r['ready'] and r['names'][0] == 'meine', 'nothing is overwritten, the owner is asked'
    r = go(MAIN[1:], d)
    assert r['stale'] == [[a['id'], 'meine', 'gone']] and not r['ready']
    r = go(MAIN, d, c=dict(ALL, secs=['B']))
    assert not r['stale'] and r['names'] == ['c'], 'a category that is not chosen is no question'
    assert go(MAIN, d, c=dict(ALL, drop=['a']))['names'] == ['b', 'c']


@pytest.mark.parametrize('kw, codes', [
    ({'src_zones': ['weg']}, ['zone']), ({'src_zones': ['lan', 'any']}, ['alone']), ({'src': ['alias:Fehlt']}, ['name']), ({'src': ['ifnet:lan', 'alias:__opt3_network', 'dev:aa:bb:cc:00:11:22', '10.1.2.3', '2a02::/32', 'alias:__qfeeds_x']}, []),
    ({'src': ['ifnet:opt9']}, ['name']), ({'src': ['self']}, ['name']), ({'dst': ['self'], 'dst_zones': ['lan'], 'apps': ['zoom']}, ['self_zone', 'self_apps']), ({'dst': ['self', '1.1.1.1']}, ['alone']), ({'dst': ['server']}, ['name']),
    ({'services': ['tcp:443', 'udp:1-70', 'icmp']}, []), ({'services': ['tcp:0']}, ['service']), ({'services': ['tcp:90-80']}, ['service']), ({'services': ['tcp:70000']}, ['service']), ({'services': ['quatsch']}, ['service']),
    ({'prof': {'url': 'fehlt'}}, ['prof']), ({'apps': ['cat:gaming', 'youtube']}, [])])
def test_what_a_rule_names_must_be_there(kw, codes):
    r = go(MAIN, {'new': [new(**kw)]})
    assert [b[0] for b in r['list'][2]['bad']] == codes and r['ready'] is (not codes)


def test_a_rule_can_name_what_main_brings_and_only_what_is_named_travels():
    kw = {'addresses': {'x1': {'type': 'net', 'value': ['1.1.1.1']}, 'x2': {'type': 'net', 'value': ['8.8.8.8']}}}
    pols = [dict(rule('a', section='A'), dst=['x1'])]
    x1 = oid('ax1')
    r = go(pols, {'new': [new(dst=[x1])]}, **kw)
    assert r['ready'] and list(r['out']['addresses']) == [x1]
    a = r['list'][0]
    r = go(pols, {'rules': {a['id']: {'p': dict(a['p'], dst=['any']), 'base': a['base']}}}, **kw)
    assert r['ready'] and r['out']['addresses'] == {}, 'the changed rule no longer needs it'
    r = go(pols, {'new': [new(dst=[x1])]}, c=dict(ALL, drop=['a']), **kw)
    assert not r['ready'] and r['list'][0]['bad'] == [['name', x1]], 'left out with the rule that brought it: said, not guessed'


def test_new_aliases():
    a = {'name': 'Kassen', 'type': 'host', 'content': '10.5.0.9, kasse.example.com\n10.5.0.9', 'description': ''}
    r = go(MAIN, {'aliases': [a], 'new': [new(src=['alias:Kassen'])]})
    row = r['out']['aliases'][0]
    assert r['ready'] and row['content'] == '10.5.0.9\nkasse.example.com' and row['enabled'] == '1'
    there = {'Kassen': alias_sha(row)}
    assert go(MAIN, {'aliases': [a]}, h=dict(H, aliases=there, mine={'aliases': there}))['out']['aliases'] == [], 'it is there already'
    assert go(MAIN, {'aliases': [dict(a, content='10.5.0.10')]}, h=dict(H, aliases=there, mine={'aliases': there}))['out']['aliases'][0]['content'] == '10.5.0.10'

    def bad(h=H, aliases=(), **kw):
        return [b[1] for b in go(MAIN, {'aliases': [dict(a, **kw)]}, h=h, aliases=aliases)['bad_alias']]
    assert bad(h=dict(H, aliases={'Kassen': 'f' * 64})) == ['alias_there'] and bad(h=dict(H, aliases={'Kassen': 'f' * 64}, mine={'aliases': there})) == ['alias_touched']
    assert bad(aliases=[alias('Kassen', 'network', '9.9.9.0/24')]) == ['alias_there'], 'Main brings one of that name'
    assert bad(name='9x') == bad(name='a' * 32) == bad(name='__x') == bad(name='a b') == ['alias_name'] and bad(content='') == ['alias_empty']
    assert bad(content='10.0.0.0/8') == bad(content='<b>') == bad(type='geoip', content='de') == bad(type='urltable', content='https://u:p@x.example/') == bad(type='urltable', content='file:///etc/passwd') == ['alias_line']
    assert not bad(type='network', content='10.0.0.0/8 !10.1.0.0/16') and not bad(type='geoip', content='RU KP') and not bad(type='urltable', content='https://x.example/l.txt') and not bad(content='10.0.0.1-10.0.0.9')


@pytest.mark.parametrize('d', [{'new': [new(action='x')]}, {'new': [new(i='x1')]}, {'new': [new(), new()]}, {'new': [new(src=[3])]}, {'new': [new(src='any')]}, {'new': [new(times=[{'days': [9], 'from': '08:00', 'to': '09:00'}])]}, {'new': [new(until='1')]},
                               {'new': [new(prof={'x': 'y'})]}, {'rules': {'x': {}}}, {'rules': {'m0123456789a': {'p': 1}}}, {'aliases': [{'name': 'x'}]}, {'new': [new('n%011x' % i) for i in range(501)]}])
def test_nonsense_is_refused(d):
    with pytest.raises(ValueError):
        D.clean(d)


def test_only_known_fields_and_only_devices_that_are_named_are_kept():
    d = D.clean({'new': [new(evil=1, name='a\x00\u202eb ' * 40, log=1, src=['dev:aa:bb:cc:00:11:22'], fail='open')], 'devs': {'aa:bb:cc:00:11:22': 'Kasse', 'aa:bb:cc:00:11:23': 'Fremd'}, 'place': [['x'], 3, ['a', 'b', 'c'], [NEW, '']], 'mehr': 1})
    p = d['new'][0]
    assert set(p) == {'id', 'name', 'action', 'src_zones', 'dst_zones', 'src', 'dst', 'services', 'section'} and len(p['name']) <= 80 and '\u202e' not in p['name'] and '\x00' not in p['name']
    assert d['devs'] == {'aa:bb:cc:00:11:22': 'Kasse'} and d['place'] == [[NEW, '']] and 'mehr' not in d and D.clean(d) == d and D.clean(None) == {'rules': {}, 'new': [], 'aliases': [], 'place': [], 'devs': {}}
    assert _sha(D.clean(d)) == _sha(d) and iface
