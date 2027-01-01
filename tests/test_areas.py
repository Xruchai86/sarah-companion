# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Every other area of the firewalls (app/areas.py): drafts of settings and entries, fitted to others, checked, given free. The firewall here answers the
way central_areas.py does; both real halves together: test/t_centralbridge.py"""
import copy
import json

import pytest
from app import areas as A
from app.mains import pack, unpack
from app.fleet import Fleet, sha
from app.rollout import RollError, Rollout

PW, LISTS = 'freigabe-passwort', {'addr': [], 'web_block': [], 'web_allow': [], 'feed_free': [], 'feeds': []}

FORM = {'vlan': [['if', 'Schnittstelle', 'dropdown', '', False, False], ['tag', 'VLAN-Tag', 'text', '', False, False], ['descr', 'Beschreibung', 'text', '', False, False]],
        'interface': [['if', 'Gerät', 'dropdown', '', False, False], ['descr', 'Name', 'text', '', False, False], ['ipaddr', 'Adresse', 'text', '', False, False]],
        'psk': [['ident', 'Kennung', 'text', '', False, False], ['Key', 'Schlüssel', 'password', '', False, True]],
        'wg_server': [['name', 'Name', 'text', '', False, False], ['instance', 'Nummer', 'text', '', False, False], ['port', 'Port', 'text', '', False, False]],
        'monit': [['interval', 'Abstand', 'text', '', False, False]]}
AREA, OPS = {'vlan': 'net', 'interface': 'net', 'psk': 'vpn', 'wg_server': 'vpn', 'monit': 'system'}, ['set', 'add', 'del', 'apply']


def shown(things, rows=None, nics=('igc0', 'igc1'), n=1):
    rows = rows or {}
    out = {'v': 1, 'cat': [[t, a, 'page' if t == 'monit' else 'list'] for t, a in AREA.items()], 'things': {}}
    for t in things:
        R = rows.get(t, {'': {'interval': '120'}} if t == 'monit' else {})
        out['things'][t] = {'area': AREA[t], 'kind': 'page' if t == 'monit' else 'list', 'here': True, 'ops': ['set', 'apply'] if t == 'monit' else OPS, 'form': FORM[t], 'takes': {'if': ['vlan', 'wg_server:device']} if t == 'interface' else {}, 'gives': {'vlan': 'vlanif', 'interface': '', 'wg_server': ''}.get(t), **({'device': ['wg%s', 'instance']} if t == 'wg_server' else {}),
                            'rows': R, 'sums': {i: '%064x' % (n + k) for k, i in enumerate(R)}, 'new': None if t == 'monit' else {f[0]: None if f[5] else '' for f in FORM[t]}, 'options': {'if': [[x, x + ' (Karte)'] for x in nics]} if t in ('vlan', 'interface') else {}}
    return out


@pytest.fixture
def two(tmp_path):
    now = [1_800_000_000]
    fl = Fleet(str(tmp_path), clock=lambda: now[0])
    ro = Rollout(fl)
    ar, F = A.Areas(ro), []
    ro.password(PW)
    for name in 'AB':
        i = fl.add(name, 'own', 'near', 'none', '192.168.1.10', 6515)
        fl.d[i].update(state='active', key=sha('k' + i), t=now[0], report={'right': 'full', 'can': ['lists', 'areas'], 'allow': {'net': 'full', 'vpn': 'full', 'system': 'propose'}})
        ro.exchange(i, fl.d[i], {'pub': ro.d['key']['pub'], 'base': 'c' * 64, 'lists': LISTS})
        F.append(i)
    return ar, fl, now, F[0], F[1]


def tell(ar, fid, **said):
    out = {}
    ar.exchange(fid, said, out)
    return out


def show(ar, fid, things, **kw):
    ar.ask(fid, things)
    q = tell(ar, fid)['job']['look']
    assert q['what'] == 'areas' and unpack(q['z']) == {'things': things}
    tell(ar, fid, look={'id': q['id'], 'what': 'areas', 'z': pack(shown(things, **kw))})


def test_looking(two):
    ar, fl, _c, a, _b = two
    show(ar, a, ['vlan', 'monit'])
    f = ar.fit(a, ['vlan', 'monit'])
    assert f['things']['monit']['rows'][''] == {'interval': '120'} and f['things']['vlan']['draft'] == {}
    fl.d[a]['report']['allow'] = {'net': 'full'}
    with pytest.raises(RollError):
        ar.ask(a, ['psk'])                       # the catalogue says which area it is: nobody agreed to that one
    with pytest.raises(RollError):
        ar.fit(a, ['monit'])
    fl.d[a]['report']['allow'] = {}
    assert ar.public()['fw'][a]['may'] == 'view'


def test_an_older_consent_is_not_one_for_the_areas(two):
    """2.2.0 knew only one right, for the lists"""
    ar, fl, _c, a, _b = two
    del fl.d[a]['report']['allow']
    with pytest.raises(RollError):
        ar.ask(a, ['vlan'])


def test_a_new_vlan_with_its_interface(two):
    ar, _f, _c, a, _b = two
    show(ar, a, ['vlan', 'interface'])
    v = ar.put(a, 'vlan', '', {'if': 'igc1', 'tag': '30', 'descr': 'Gäste'})
    i = ar.put(a, 'interface', '', {'if': '{new:1.vlanif}', 'descr': 'GAESTE', 'ipaddr': '192.168.30.1/24'})
    assert (v, i) == ('new:1', 'new:2')
    f = ar.fit(a, ['vlan', 'interface'])
    assert f['things']['vlan']['draft']['new:1']['data']['tag'] == '30' and f['n'] == 2
    assert ['{new:1.vlanif}', 'Gäste (neu)'] in f['things']['interface']['options']['if']
    with pytest.raises(RollError):
        ar.put(a, 'vlan', 'new:1', None)          # the interface still needs it
    ar.put(a, 'vlan', 'new:1', {'tag': '31'})
    assert ar.fit(a, ['vlan'])['things']['vlan']['draft']['new:1']['data'] == {'if': 'igc1', 'tag': '31', 'descr': 'Gäste'}
    for bad in ({'nope': '1'}, {'tag': 5}, {'tag': 'a\x00'}, {'if': '{new:9.vlanif}'}, {'if': '{new:2.vlanif}'}):
        with pytest.raises(RollError):
            ar.put(a, 'interface', 'new:2', bad)


def test_a_whole_network_at_once(two):
    """several entries that belong together, on several firewalls: all of it stands in the draft, or nothing"""
    ar, _f, _c, a, b = two
    show(ar, a, ['vlan', 'interface'], rows={'interface': {'lan': {'if': 'igc0', 'descr': 'LAN', 'ipaddr': '192.168.1.1/24'}}})
    show(ar, b, ['vlan', 'interface'], nics=('ix0',))
    ar.put(a, 'interface', 'lan', {'descr': 'HEIM'})
    net = lambda nic, ip: [{'thing': 'vlan', 'id': '', 'v': {'if': nic, 'tag': '30', 'descr': 'Gäste'}}, {'thing': 'interface', 'id': '', 'v': {'if': '{#1}', 'descr': 'GAESTE', 'ipaddr': ip}}]      # noqa: E731
    before = copy.deepcopy(ar.d['fw'])
    for bad in ({a: net('igc1', '192.168.30.1/24'), b: net('ix0', 'x\x00')}, {a: []}, {}, {a: 'x'}, {a: [{'thing': 'vlan'}]}, {a: [net('igc1', '')[1]]}, {a: net('igc1', '')[1:] + net('igc1', '')[:1]}, {a: [{'thing': 'psk', 'id': '', 'v': {'ident': 'x'}}]}, {'nix': net('igc1', '')}):
        with pytest.raises(RollError):
            ar.many(bad)
        assert ar.d['fw'] == before, bad
    ar.many({a: net('igc1', '192.168.30.1/24') + [{'thing': 'interface', 'id': 'lan', 'v': {'if': '{#1}'}}], b: net('ix0', '192.168.31.1/24')})
    O = {f: [(s['thing'], s['op'], s['id'], s['data']) for s in ar.change(f)['steps']] for f in (a, b)}
    assert O[b] == [('vlan', 'add', 'new:1', {'if': 'ix0', 'tag': '30', 'descr': 'Gäste'}), ('interface', 'add', 'new:2', {'if': '{new:1.vlanif}', 'descr': 'GAESTE', 'ipaddr': '192.168.31.1/24'})]
    assert [x[:3] for x in O[a]] == [('vlan', 'add', 'new:1'), ('interface', 'set', 'lan'), ('interface', 'add', 'new:2')]      # the older change of LAN now needs the VLAN: it goes out after it
    assert O[a][1][3] == {'descr': 'HEIM', 'if': '{new:1.vlanif}'}
    ar.fleet.d[a]['report']['allow'] = {'vpn': 'full'}
    with pytest.raises(RollError):
        ar.many({a: net('igc1', '')})


def test_only_what_changed_is_sent(two):
    ar, _f, _c, a, _b = two
    R = {'interface': {'lan': {'if': 'igc0', 'descr': 'LAN', 'ipaddr': '192.168.1.1/24'}}}
    show(ar, a, ['interface'], rows=R)
    ar.put(a, 'interface', 'lan', {'if': 'igc0', 'descr': 'HEIM', 'ipaddr': '192.168.1.1/24'})
    o = ar.d['fw'][a]['ops'][0]
    assert o['data'] == {'descr': 'HEIM'} and o['was'] == {'descr': 'LAN'}
    ar.put(a, 'interface', 'lan', {'descr': 'LAN'})
    assert ar.d['fw'][a]['ops'] == []


def test_a_secret_never_comes_back(two):
    ar, _f, _c, a, _b = two
    show(ar, a, ['psk'], rows={'psk': {'u1': {'ident': 'x', 'Key': True}}})
    ar.put(a, 'psk', 'u1', {'Key': 'ganz-geheim'})
    ar.put(a, 'psk', '', {'ident': 'y', 'Key': 'auch-geheim'})
    f = ar.fit(a, ['psk'])
    assert 'geheim' not in json.dumps([f, ar.public()]) and f['things']['psk']['draft']['u1']['data'] == {'Key': True}
    ar.put(a, 'psk', 'u1', {'ident': 'x', 'Key': ''})          # an empty field leaves it as it is
    assert ar.d['fw'][a]['ops'][0]['data'] == {'Key': 'ganz-geheim'}


def test_deleting_comes_last_and_the_other_way_round(two):
    ar, _f, _c, a, _b = two
    show(ar, a, ['vlan', 'interface'], rows={'vlan': {'v1': {'if': 'igc1', 'tag': '30', 'descr': ''}}, 'interface': {'opt1': {'if': 'vlan01', 'descr': 'G', 'ipaddr': ''}}})
    ar.put(a, 'vlan', 'v1', None)
    ar.put(a, 'interface', 'opt1', None)
    ar.put(a, 'vlan', '', {'if': 'igc1', 'tag': '40'})
    ch = ar.change(a)
    assert [(s['op'], s['thing']) for s in ch['steps']] == [('add', 'vlan'), ('del', 'interface'), ('del', 'vlan')]
    assert ch['seen'] == {'vlan': {'v1': '%064x' % 1}, 'interface': {'opt1': '%064x' % 1}}


def test_what_is_still_named_is_deleted_after_what_names_it(two):
    """the order of the firewall's list does not tell: a dial-up stands behind the interface on it, an alias behind the rule, and aliases in one another"""
    ar, _f, _c, a, _b = two
    show(ar, a, ['vlan', 'interface'])
    row = {'vlan': ('vlanif', {}, {'v1': {'descr': 'x'}}), 'interface': ('', {'if': ['vlan', 'ppp']}, {'opt1': {'if': 'pppoe0'}}), 'ppp': ('if', {'ports': ['vlan', 'interface']}, {'p0': {'ports': 'vlan01'}}),
           'filter': (None, {'source_net': ['alias'], 'sched': ['schedule']}, {'f1': {'source_net': 'lan,Zwei', 'sched': 'Nachts'}}), 'alias': ('name', {}, {'a1': {'name': 'Eins'}, 'a2': {'name': 'Zwei'}}), 'schedule': ('name', {}, {'s1': {'name': 'Nachts'}})}
    v = ar.views[a]
    v['cat'] = [[n, 'net', 'list'] for n in row]
    v['things'] = {n: {'t': ar.clock(), 'area': 'net', 'gives': g, 'takes': k, 'rows': R} for n, (g, k, R) in row.items()}
    ops = [(n, i) for n, (_g, _k, R) in row.items() for i in R]
    for L in (ops, ops[::-1]):
        ar._fw(a)['ops'] = [{'thing': n, 'op': 'del', 'id': i, 'data': {}, 'sum': 'x'} for n, i in L]
        got = [(s['thing'], s['id']) for s in ar.change(a)['steps']]
        at = got.index
        assert sorted(got) == sorted(ops) and at(('interface', 'opt1')) < at(('ppp', 'p0')) < at(('vlan', 'v1'))
        assert at(('filter', 'f1')) < at(('alias', 'a2')) and at(('filter', 'f1')) < at(('schedule', 's1'))


def test_the_same_elsewhere(two):
    """fitted: choices go by their name, what is not there has to be decided"""
    ar, _f, _c, a, b = two
    show(ar, a, ['vlan', 'interface'], rows={'vlan': {'v1': {'if': 'igc1', 'tag': '30', 'descr': 'Gäste'}}})
    show(ar, b, ['vlan', 'interface'], rows={'vlan': {'w7': {'if': 'ix0', 'tag': '30', 'descr': 'Gäste'}}}, nics=('ix0', 'ix1'))
    ar.put(a, 'vlan', '', {'if': 'igc1', 'tag': '50', 'descr': 'Büro'}, also=[b])
    f = ar.fit(b, ['vlan'])
    assert f['things']['vlan']['draft']['new:1']['open'] == ['if'] and not f['ready']
    with pytest.raises(RollError):
        ar.check([b])
    ar.put(b, 'vlan', 'new:1', {'if': 'ix1'})
    assert ar.fit(b, ['vlan'])['ready']
    ar.put(a, 'vlan', 'v1', {'descr': 'Besuch'}, also=[b])       # the same entry has another id there
    assert ar.fit(b, ['vlan'])['things']['vlan']['draft']['w7']['data'] == {'descr': 'Besuch'}
    was = copy.deepcopy(ar.d)
    show(ar, b, ['vlan', 'interface'], nics=('ix0',))
    with pytest.raises(RollError):
        ar.put(a, 'vlan', 'v1', {'tag': '31'}, also=[b])        # it is not there: nothing changes anywhere
    assert ar.d['fw'][a]['ops'] == was['fw'][a]['ops']


def test_changed_there_in_between(two):
    ar, _f, _c, a, _b = two
    show(ar, a, ['monit'])
    ar.put(a, 'monit', '', {'interval': '60'})
    show(ar, a, ['monit'], rows={'monit': {'': {'interval': '90'}}}, n=7)
    f = ar.fit(a, ['monit'])
    assert f['things']['monit']['stale'] == {'': 'changed'} and not f['ready']
    ar.settle(a, 'monit', '', 'mine')
    assert ar.fit(a, ['monit'])['ready'] and ar.change(a)['seen'] == {'monit': {'': '%064x' % 7}} and ar.d['fw'][a]['ops'][0]['was'] == {'interval': '90'}


def test_check_release_done_undo(two):
    ar, _f, _c, a, b = two
    for f in (a, b):
        show(ar, f, ['monit'])
        ar.put(f, 'monit', '', {'interval': '60'})
    with pytest.raises(RollError):
        ar.release([a, b], PW, {f: ar.fit(f, [])['sha'] for f in (a, b)}, a)             # not checked yet
    ar.check([a, b])
    for f in (a, b):
        q = tell(ar, f)['job']['look']
        assert q['what'] == 'areas_try' and unpack(q['z'])['steps'][0]['data'] == {'interval': '60'}
        tell(ar, f, look={'id': q['id'], 'what': 'areas_try', 'bad': []})
    ar.release([a, b], PW, {f: ar.fit(f, [])['sha'] for f in (a, b)}, a)
    job = tell(ar, a)['job']
    o = json.loads(job['p'])
    assert o['do'] == 'areas' and unpack(o['z'])['steps'][0]['thing'] == 'monit' and 'job' not in tell(ar, b)
    with pytest.raises(RollError):
        ar.put(a, 'monit', '', {'interval': '61'})
    tell(ar, a, trial=o['id'])
    tell(ar, a, done={'id': o['id'], 's': 'ok'})
    assert ar.d['fw'][a]['ops'] == [] and ar.d['fw'][b]['ops']
    ar.rest(ar.d['fw'][a]['job']['r'])
    assert json.loads(tell(ar, b)['job']['p'])['do'] == 'areas'


def test_refused_by_the_check(two):
    ar, _f, _c, a, _b = two
    show(ar, a, ['vlan'])
    ar.put(a, 'vlan', '', {'if': 'igc1', 'tag': '5000'})
    ar.check([a])
    q = tell(ar, a)['job']['look']
    tell(ar, a, look={'id': q['id'], 'what': 'areas_try', 'bad': [[0, 'refused', 'tag', 'Tag 1 bis 4094']]})
    f = ar.fit(a, ['vlan'])
    assert f['things']['vlan']['draft']['new:1']['bad'] == [['refused', 'tag', 'Tag 1 bis 4094']]
    ar.check([a])
    tell(ar, a, look={'id': tell(ar, a)['job']['look']['id'], 'what': 'areas_try', 'bad': [[0, 'note_off', 'tag', '']]})
    d = ar.fit(a, ['vlan'])['things']['vlan']['draft']['new:1']
    assert d['bad'] == [] and d['note'] == [['note_off', 'tag', '']] and ar.public()['fw'][a]['check']['bad'] == 0      # a hint does not hold it up
    ar.check([a])
    assert not tell(ar, a).get('job')                                        # nor is it asked for again
    ar.put(a, 'vlan', 'new:1', {'tag': '5001'})
    ar.check([a])
    tell(ar, a, look={'id': tell(ar, a)['job']['look']['id'], 'what': 'areas_try', 'bad': [[0, 'refused', 'tag', 'Tag 1 bis 4094']]})
    f = ar.fit(a, ['vlan'])
    with pytest.raises(RollError):
        ar.release([a], PW, {a: f['sha']}, a)


def test_nonsense_from_a_firewall(two):
    ar, _f, _c, a, _b = two
    for junk in ({}, {'v': 1}, {'v': 1, 'cat': [], 'things': {'vlan': {'rows': []}}}, dict(shown(['vlan']), cat=[['vlan', 7, 'list']]), {'v': 1, 'cat': [], 'things': {'vlan': dict(shown(['vlan'])['things']['vlan'], rows={'x': {'tag': ['1']}})}}):
        ar.ask(a, ['vlan'])
        q = tell(ar, a)['job']['look']
        tell(ar, a, look={'id': q['id'], 'what': 'areas', 'z': pack(junk)})
        assert ar.public()['fw'][a]['err'] == 'failed', junk


def test_a_button_there(two):
    """a service is restarted: it waits, is checked and given free like every change, and changes nothing that is set"""
    ar, _f, _c, a, b = two
    ar.ask(a, ['vlan', 'neuer'])                                          # this firewall has an older version
    tell(ar, a, look={'id': tell(ar, a)['job']['look']['id'], 'what': 'areas', 'z': pack(shown(['vlan']))})
    assert not ar.public()['fw'][a]['err'] and 'vlan' in ar.public()['fw'][a]['have']
    ar.ask(a, ['vlan', 'monit'])                                          # said to be there, but not sent
    tell(ar, a, look={'id': tell(ar, a)['job']['look']['id'], 'what': 'areas', 'z': pack(shown(['vlan']))})
    assert ar.public()['fw'][a]['err'] == 'failed'
    d = shown(['monit'])
    d['things']['monit'].update(ops=['set', 'run', 'apply'], acts=[['restart', 'Neu starten', '']])
    for f in (a, b):
        ar.ask(f, ['monit'])
        tell(ar, f, look={'id': tell(ar, f)['job']['look']['id'], 'what': 'areas', 'z': pack(d)})
    ar.put(a, 'monit', '', None, act='restart', also=[b])
    assert ar.change(b)['steps'] == [{'thing': 'monit', 'op': 'run', 'id': '', 'data': {'act': 'restart'}}]
    f = ar.fit(a, ['monit'])
    assert f['ready'] and f['things']['monit']['acts'] == [['restart', 'Neu starten', '']] and f['things']['monit']['draft']['']['op'] == 'run'
    with pytest.raises(RollError):
        ar.put(a, 'monit', '', {'interval': '60'})
    with pytest.raises(RollError):
        ar.put(b, 'monit', '', None, act='halt')
    ar.drop(a, 'monit', '')
    ar.put(a, 'monit', '', {'interval': '60'})
    with pytest.raises(RollError):
        ar.put(a, 'monit', '', None, act='restart')


STATES = {'area': 'services', 'kind': 'show', 'here': True, 'ops': ['run', 'apply'], 'gives': None, 'takes': {}, 'form': [['src', 'Quelle', '', '', False, False], ['bytes', 'Menge', 'bytes', '', False, False]],
          'ask': [['text', 'Suchen', 'text', '', [], False], ['proto', 'Protokoll', 'dropdown', '', [['', 'Alle'], ['tcp', 'TCP']], False]], 'acts': [['kill', 'Trennen', 'Trennt diese Verbindung', 'net', False], ['flush', 'Alle trennen', '', 'net', True]]}


def seen(q, page=1, rows=None, **kw):
    return dict({'v': 1, 'cat': [['vlan', 'net', 'list'], ['states', 'services', 'show']], 'thing': 'states', 'meta': STATES, 'q': dict({'text': '', 'proto': ''}, **q), 'page': page, 'more': False, 'need': None,
                 'rows': [['["1"]', {'src': '192.168.1.5\u202e', 'bytes': '1200'}, ['kill']], ['["2"]', {'src': '192.168.1.6', 'bytes': '7'}, []]] if rows is None else rows}, **kw)


def see(ar, fid, q=None, **kw):
    n = ar.look(fid, 'states', q or {}, 1)
    j = tell(ar, fid)['job']['look']
    assert j == {'id': n, 'what': 'show', 'z': j['z']} and unpack(j['z']) == {'thing': 'states', 'q': q or {}, 'page': 1}
    assert ar.seen(fid, n) == {'wait': True}
    tell(ar, fid, look=kw.get('raw') or {'id': n, 'what': 'show', 'z': pack(seen(q or {}, **kw))})
    return n


@pytest.fixture
def watch(two):
    ar, fl, _c, a, b = two
    for i in (a, b):
        fl.d[i]['report']['allow']['services'] = 'full'
    return two


def test_a_look_at_what_is_going_on(watch):
    ar, _f, now, a, b = watch
    n = see(ar, a, {'text': '192.168'})
    d = ar.seen(a, n)
    assert d['rows'][0] == ['["1"]', {'src': '192.168.1.5 ', 'bytes': '1200'}, ['kill']] and d['meta']['form'][1][2] == 'bytes' and d['more'] is False and d['q']['text'] == '192.168'
    assert '192.168.1.5' not in open(ar.path, encoding='utf-8').read()        # what goes on there is not kept
    assert ar.public()['fw'][a]['cat'][1] == ['states', 'services', 'show']
    with pytest.raises(RollError):
        ar.seen(b, n)
    now[0] += 3601
    with pytest.raises(RollError):
        ar.seen(a, n)


def test_a_look_that_fails(watch):
    ar, _f, _c, a, _b = watch
    for err, word in (('value', 'Suche'), ('area', 'zugestimmt'), ('timeout', 'zu lange'), ('<b>', 'nicht liefern')):
        n = ar.look(a, 'states', {}, 1)
        tell(ar, a, look={'id': n, 'what': 'show', 'err': err})
        with pytest.raises(RollError, match=word):
            ar.seen(a, n)
    n = ar.look(a, 'fw_plugins', {}, 1)
    tell(ar, a, look={'id': n, 'what': 'show', 'err': 'dns'})
    with pytest.raises(RollError, match='DNS'):
        ar.seen(a, n)
    n = ar.look(a, 'fw_plugins', {}, 1)
    tell(ar, a, look={'id': n, 'what': 'show', 'err': 'timeout'})
    with pytest.raises(RollError, match='Update-Quelle'):                   # a narrower search would not help there
        ar.seen(a, n)
    assert not ar.public()['fw'][a]['err']                                  # the pages of settings do not care
    for junk in ({'rows': [['x', {'other': 'a'}, []]]}, {'rows': [['x', {'src': 1}, []]]}, {'rows': [['x', {'src': 'a'}, ['halt']]]}, {'meta': {}}, {'thing': 'log'}, {'meta': dict(STATES, ask=[['text', 1, 'text', '', [], False]])}, {'rows': [['x', {}, []]] * 201}):
        n = ar.look(a, 'states', {}, 1)
        tell(ar, a, look={'id': n, 'what': 'show', 'z': pack(seen({}, **junk))})
        with pytest.raises(RollError, match='nicht liefern'):
            ar.seen(a, n)


def test_asking_for_a_look(watch):
    ar, fl, _c, a, _b = watch
    for t, q, page in (('../x', {}, 1), ('states', {'text': 1}, 1), ('states', {'text': 'a\nb'}, 1), ('states', {'text': 'x' * 201}, 1), ('states', [], 1), ('states', {}, 0), ('states', {}, True), ('states', {}, 501), ('states', {str(i): '' for i in range(30)}, 1)):
        with pytest.raises(RollError):
            ar.look(a, t, q, page)
    ar.ask(a, ['vlan'])
    with pytest.raises(RollError, match='antwortet gerade'):                # it does not take the place of something else
        ar.look(a, 'states', {}, 1)
    tell(ar, a, look={'id': tell(ar, a)['job']['look']['id'], 'what': 'areas', 'z': pack(shown(['vlan']))})
    first = ar.look(a, 'states', {}, 1)
    ar.look(a, 'states', {'text': 'neu'}, 1)                                # typing on: only the last one counts
    with pytest.raises(RollError):
        ar.seen(a, first)
    see(ar, a)
    fl.d[a]['report']['allow'].pop('services')
    with pytest.raises(RollError, match='zugestimmt'):
        ar.look(a, 'states', {}, 1)


def test_a_button_on_what_is_going_on(watch):
    """cutting a connection waits in the draft like everything else, with the right of the button and not of the list"""
    ar, fl, now, a, b = watch
    see(ar, a)
    for i, act in (('["2"]', 'kill'), ('["9"]', 'kill'), ('["1"]', 'flush'), ('', 'kill'), ('["1"]', 'halt')):
        with pytest.raises(RollError):
            ar.put(a, 'states', i, None, act=act)
    with pytest.raises(RollError):
        ar.put(a, 'states', '["1"]', None, act='kill', also=[b])            # another firewall has other connections
    with pytest.raises(RollError):
        ar.put(a, 'states', '["1"]', {'src': 'x'})
    ar.put(a, 'states', '["1"]', None, act='kill')
    assert ar.change(a) == {'steps': [{'thing': 'states', 'op': 'run', 'id': '["1"]', 'data': {'act': 'kill'}}], 'seen': {}}
    now[0] += 3601                                                          # the list itself is long gone
    assert ar.fit(a, ['states']) == ar.fit(a, [])
    f = ar.fit(a, [])
    t = f['things']['states']
    assert f['ready'] and t['draft']['["1"]']['name'] == '192.168.1.5 ' and t['acts'] == [['kill', 'Trennen', 'Trennt diese Verbindung']] and not t['rows']
    assert ar.public()['fw'][a]['have'] == {'states': 1} and ar.public()['fw'][a]['things'] == ['states']
    ar.check([a])
    assert unpack(tell(ar, a)['job']['look']['z'])['steps'][0]['id'] == '["1"]'
    fl.d[a]['report']['allow'].pop('net')
    with pytest.raises(RollError, match='zugestimmt'):
        ar.check([a])
    ar.drop(a, 'states', '["1"]')
    assert ar.public()['fw'][a]['n'] == 0


def test_a_button_that_asks_for_something(watch):
    ar, fl, now, a, b = watch
    ask = [['name', 'Name', 'text', '', [], True], ['how', 'Art', 'dropdown', 'x', [['x', 'X'], ['y', 'Y']], False], ['note', 'Notiz', 'text', '', [], False]]
    see(ar, a, meta=dict(STATES, acts=STATES['acts'][:1] + [['make', 'Anlegen', 'Legt an', 'net', True, ask]]))
    for v in (None, {}, {'name': ' '}, {'name': 'a', 'mehr': 'x'}, {'name': 'a', 'act': 'kill'}, {'name': 'a\nb'}, {'name': 'a' * 201}, {'name': 1}, {'name': 'a', 'how': 'z'}):
        with pytest.raises(RollError):
            ar.put(a, 'states', '', v, act='make')
    with pytest.raises(RollError):
        ar.put(a, 'states', '["1"]', {'name': 'a'}, act='kill')              # this one asks for nothing
    ar.put(a, 'states', '', {'name': 'vorher'}, act='make')
    assert ar.change(a)['steps'] == [{'thing': 'states', 'op': 'run', 'id': '', 'data': {'act': 'make', 'name': 'vorher', 'how': 'x'}}]
    assert ar.fit(a, [])['things']['states']['draft']['']['said'] == [['Name', 'vorher'], ['Art', 'x']]
    for bad in ([['name', 'Name', 'text', '', []]], [['act', 'Name', 'text', '', [], True]], 'x'):
        n = see(ar, a, meta=dict(STATES, acts=[['make', 'Anlegen', '', 'net', True, bad]]))
        with pytest.raises(RollError):
            ar.seen(a, n)


def test_a_button_for_all_of_it(watch):
    ar, _f, _c, a, _b = watch
    see(ar, a)
    ar.put(a, 'states', '', None, act='flush')
    assert ar.fit(a, [])['things']['states']['draft']['']['name'] == ''
    ar.drop(a, 'states', '')
    ar.put(a, 'states', '["1"]', None, act='kill')


# ---------------------------------------------------------------- tunnels: an entry named by the device OPNsense makes for it, and two firewalls that belong together
WG = {'wg_server': {'s1': {'name': 'buero', 'instance': '3', 'port': '51820'}, 's2': {'name': 'alt', 'instance': '1', 'port': ''}}, 'interface': {'opt3': {'if': 'wg3', 'descr': 'buero', 'ipaddr': ''}, 'opt4': {'if': 'wg1', 'descr': 'alt', 'ipaddr': ''}}}


def row(thing, v, i=''):
    return {'thing': thing, 'id': i, 'v': v}


def test_an_interface_on_a_tunnel_that_comes_with_it(two):
    ar, _f, _c, a, _b = two
    show(ar, a, ['wg_server', 'interface'])
    for bad in ('{#1}', '{#1.port}', '{#1.instance}', '{#2.device}'):
        with pytest.raises(RollError):
            ar.many({a: [row('wg_server', {'name': 'buero'}), row('interface', {'if': bad, 'descr': 'buero'})]})
    ar.many({a: [row('wg_server', {'name': 'buero'}), row('interface', {'if': '{#1.device}', 'descr': 'buero'})]})
    assert [(s['thing'], s['data'].get('if')) for s in ar.change(a)['steps']] == [('wg_server', None), ('interface', '{new:1.device}')]
    assert ['{new:1.device}', 'buero (neu)'] in ar.fit(a, ['interface'])['things']['interface']['options']['if']


def test_a_tunnel_goes_after_the_interface_on_it(two):
    """its interface is named by the device, which only its number tells"""
    ar, _f, _c, a, _b = two
    show(ar, a, ['wg_server', 'interface'], rows=WG)
    with pytest.raises(RollError):
        ar.many({a: [row('wg_server', None)]})
    ar.many({a: [row('wg_server', None, 's1'), row('wg_server', None, 's2'), row('interface', None, 'opt3')]})
    O = [(s['thing'], s['op'], s['id']) for s in ar.change(a)['steps']]
    assert O.index(('interface', 'del', 'opt3')) < O.index(('wg_server', 'del', 's1')) and len(O) == 3


def through(ar, F, first):
    """looked at, tried, given free"""
    ar.check(F)
    for f in F:
        q = (tell(ar, f).get('job') or {}).get('look')
        if q:
            tell(ar, f, look={'id': q['id'], 'what': 'areas_try', 'bad': []})
    ar.release(F, PW, {f: ar.fit(f)['sha'] for f in F}, first)


def linked(ar, a, b, **more):
    for f in (a, b):
        show(ar, f, ['wg_server', 'interface'], rows=WG)
    ar.many({f: [row('wg_server', {'port': '5000'}, 's1')] for f in (a, b)}, dict({'name': 'buero', 'fw': [a, b], 'o': {'kind': 'site'}, 'first': a}, **more))


def done(ar, f, s='ok'):
    j = tell(ar, f)['job']
    tell(ar, f, done={'id': j['id'], 's': s, 'why': ''})


def test_both_sides_of_a_tunnel_go_together_and_in_order(two):
    """a is the side that opens nothing at its WAN. Only when it has its part, b may open its port"""
    ar, _f, _c, a, b = two
    linked(ar, a, b)
    T = ar.tunnels(lambda i: True)
    assert [(t['name'], t['fw'], t['o']) for t in T.values()] == [('buero', [a, b], {'kind': 'site'})] and not ar.tunnels(lambda i: i == a)
    for F, first in (([b], b), ([a], a), ([a, b], b)):
        with pytest.raises(RollError, match='Tunnel'):
            through(ar, F, first)
        for f in F:
            ar._fw(f).pop('look', None)
    through(ar, [a, b], a)
    assert ar.d['fw'][b]['job']['s'] == 'held' and 'job' not in tell(ar, b), 'nothing goes to b yet'
    done(ar, a, 'back')
    assert ar.d['fw'][b]['job']['s'] == 'held' and 'job' not in tell(ar, b), 'a did not take it: b never opens'
    with pytest.raises(RollError, match='erste Seite'):
        ar.rest(ar.d['fw'][b]['job']['r'])                       # not even when somebody asks for it
    assert ar.d['fw'][b]['job']['s'] == 'held'
    ar.cancel(ar.d['fw'][b]['job']['r'])
    with pytest.raises(RollError):
        through(ar, [b], b)


def test_the_second_half_may_be_tried_again_alone(two):
    ar, fl, _c, a, b = two
    linked(ar, a, b)
    through(ar, [a, b], a)
    done(ar, a)
    ar.rest(ar.d['fw'][b]['job']['r'])
    done(ar, b, 'back')
    ar.ro.d['fw'][a]['undo'] = ar.d['fw'][a]['job']['job']
    with pytest.raises(RollError, match='andere Seite'):
        ar.undo([a], PW)                                        # b still waits for its part: it would open for somebody who is gone
    show(ar, b, ['wg_server', 'interface'], rows=WG)
    through(ar, [b], b)
    done(ar, b)
    ar.ro.d['fw'][b]['undo'] = ar.d['fw'][b]['job']['job']
    assert set(ar.both('undo', [a])) == {a, b}
    ar.undo([a], PW)
    assert [ar.d['fw'][f]['job']['kind'] for f in (a, b)] == ['undo', 'undo'], 'taking back takes both'


def both_done(two):
    """a tunnel both sides have: a went first, b opened or kept the port"""
    ar, _f, _c, a, b = two
    linked(ar, a, b)
    through(ar, [a, b], a)
    done(ar, a)
    ar.rest(ar.d['fw'][b]['job']['r'])
    done(ar, b)
    for f in (a, b):
        ar.ro.d['fw'][f]['undo'] = ar.d['fw'][f]['job']['job']
    return ar, a, b


def test_taking_back_goes_the_other_way_round(two):
    """a was the first to go, so it is the last to come back: when a tunnel was deleted, a is the side whose port opens again"""
    ar, a, b = both_done(two)
    ar.undo([a, b], PW)
    assert (ar.d['fw'][b]['job']['s'], ar.d['fw'][a]['job']['s']) == ('queued', 'held') and 'job' not in tell(ar, a)
    done(ar, b)
    assert ar.d['fw'][a]['job']['s'] == 'queued', 'then the other one, without another password'
    done(ar, a)
    assert [ar.d['fw'][f]['job']['s'] for f in (a, b)] == ['ok', 'ok']


@pytest.mark.parametrize('how', ['back', 'refused'])
def test_taking_back_that_fails_opens_nothing(two, how):
    ar, a, b = both_done(two)
    ar.undo([a], PW)
    done(ar, b, how)
    assert ar.d['fw'][a]['job']['s'] == 'out' and 'job' not in tell(ar, a), 'b failed: a stays closed'
    assert ar.can_undo(a) and ar.can_undo(b), 'and it can be tried again'
    ar.undo([a], PW)
    assert ar.d['fw'][a]['job']['s'] == 'held'
    done(ar, b)
    done(ar, a, how)
    assert ar.both('undo', [a]) == [a]
    ar.undo([a], PW)                                             # b is back already
    done(ar, a)
    assert ar.d['fw'][a]['job']['s'] == 'ok'


def test_taking_back_alone_is_refused_when_the_other_side_cannot(two):
    ar, a, b = both_done(two)
    ar.ro.d['fw'][b]['undo'] = None                              # something else was changed there since
    with pytest.raises(RollError, match='anderen Seite'):
        ar.undo([a], PW)
    assert ar.d['fw'][a]['job']['kind'] == 'areas' and not ar.both('undo', [a])[1:]


def test_throwing_away_one_half_throws_away_both(two):
    ar, _f, _c, a, b = two
    linked(ar, a, b)
    assert set(ar.both('clear', [b])) == {a, b}
    ar.clear(b)
    assert not ar.d['fw'][a]['ops'] and not ar.d['fw'][b]['ops'] and not ar.d['fw'][a].get('pair')


def test_what_is_kept_about_a_tunnel(two):
    ar, _f, _c, a, b = two
    for bad in ({'name': 'a b'}, {'fw': [a]}, {'fw': [a, a]}, {'fw': [a, b, 'x']}, {'o': 'x'}, {'o': {'x': 'y' * 9000}}, {'first': 'x'}, {'id': 'x'}, {'o': {'x': 'a\x00'}}):
        with pytest.raises(RollError):
            linked(ar, a, b, **bad)
        assert not ar.d.get('tunnels') and not ar.d['fw'][a]['ops'], bad
    linked(ar, a, b)
    with pytest.raises(RollError, match='warten schon'):
        ar.many({a: [row('wg_server', {'port': '1'}, 's1')]}, {'name': 'x', 'fw': [a], 'o': {}})
    ar.clear(a)
    t = next(iter(ar.d['tunnels']))
    ar.many({a: [row('wg_server', {'port': '1'}, 's1')]}, {'id': t, 'name': 'buero', 'fw': [a, b], 'o': {'kind': 'neu'}})
    assert len(ar.d['tunnels']) == 1 and ar.d['tunnels'][t]['o'] == {'kind': 'neu'} and not ar.d['fw'][a].get('pair')
    ar.forget(t)
    with pytest.raises(RollError):
        ar.forget(t)


def test_the_same_name_once_more(two):
    """a tunnel that was deleted stays in mind for a day, for its way back; a new one of that name takes its place"""
    ar, _f, _c, a, b = two
    linked(ar, a, b)
    ar.clear(a)
    linked(ar, a, b)
    assert len(ar.d['tunnels']) == 1
