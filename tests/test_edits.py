# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Single rules and objects in the app (edits.py, singles.py): the change against the state that was looked at, one rule for several firewalls whose zones
and objects are not the same, what has changed there in between, first one firewall then the others. With real firewalls: test/t_centraledit.py; the
page: e2e_regeln.py."""
import json

import pytest

from app import edits as E
from app import mains as M
from app import rollout as O
from app import singles as X
from app.fleet import Fleet, sha
from app.mainprofile import oid

PW, LISTS = 'freigabe-passwort', {'addr': [], 'web_block': [], 'web_allow': [], 'feed_free': [], 'feeds': []}


def I(k, n, kind='lan', *nets):      # noqa: E743
    return {'key': k, 'name': n, 'kind': kind, 'nets': list(nets)}


def P(i, n, a, z, act='allow', **kw):
    return dict({'id': i, 'name': n, 'src_zones': [a], 'dst_zones': [z], 'action': act}, **kw)


def al(n, t='host', c='203.0.113.7', **kw):
    return dict({'name': n, 'type': t, 'on': True, 'content': c, 'description': '', 'used': []}, **kw)


A = {'v': 1, 'rules': 'a' * 64, 'ifs': [I('wan', 'WAN', 'wan'), I('lan', 'LAN', 'lan', '192.168.1.0/24'), I('opt1', 'IoT', 'lan', '192.168.20.0/24')], 'sections': ['Basis', 'Rest'],
     'zones': {'lan': {'name': 'LAN', 'kind': 'internal', 'members': ['lan']}, 'iot': {'name': 'IoT', 'kind': 'internal', 'members': ['opt1']}, 'inet': {'name': 'Internet', 'kind': 'external', 'members': ['wan']}},
     'policies': [P('p1', 'Laender', 'lan', 'inet', 'deny', dst=['alias:Laender'], section='Basis'), P('p2', 'Web', 'lan', 'inet', services=['web'], section='Basis'), P('p3', 'Rest', 'lan', 'inet', section='Rest')],
     'addresses': {'o1': {'name': 'DNS', 'type': 'net', 'value': ['9.9.9.9']}}, 'services': {'web': {'name': 'Web', 'items': ['tcp:80,443']}}, 'profiles': {'url': {'kinder': 'x'}, 'av': {}, 'ips': {}, 'groups': {}},
     'aliases': [al('Laender', 'geoip', 'RU', used=['SC Deck (aktiv): Laender']), al('Boese'), al('Drucker', c='192.168.1.50'), al('Zugang', 'urltable', '', left='secret')], 'geoip': True, 'devs': {}, 'main': {'policies': [], 'aliases': []}}
B = {'v': 1, 'rules': 'b' * 64, 'ifs': [I('wan', 'WAN', 'wan'), I('lan', 'LAN', 'lan', '10.4.0.0/24')], 'sections': [], 'zones': {'z1': {'name': 'LAN', 'kind': 'internal', 'members': ['lan']}, 'z2': {'name': 'Netz draußen', 'kind': 'external', 'members': ['wan']}},
     'policies': [P('p1', 'Drucker', 'z1', 'z2', 'deny'), P('p2', 'Alles', 'z1', 'z2')], 'addresses': {}, 'services': {}, 'profiles': {'url': {}, 'av': {}, 'ips': {}, 'groups': {}}, 'aliases': [al('Eigen')], 'geoip': True, 'devs': {}, 'main': {'policies': [], 'aliases': []}}
NEW = P('n0000000000a', 'Neu', 'lan', 'inet', section='Basis')


def op(i, v, was=None, k='rule', at=None, **kw):
    return dict({'k': k, 'id': i, 'v': v, 'was': was, 'at': at}, **kw)


def ids(r):
    return [x['id'] for x in r['list'] if x['how'] != 'gone']


# ---------------------------------------------------------------- one firewall
def test_a_new_rule_goes_to_its_place_and_only_the_change_travels():
    for at, want in (('', ['n0000000000a', 'p1', 'p2', 'p3']), ('p1', ['p1', 'n0000000000a', 'p2', 'p3']), ('$', ['p1', 'p2', 'n0000000000a', 'p3']), ('p3', ['p1', 'p2', 'n0000000000a', 'p3'])):
        r = X.apply(A, [op('n0000000000a', NEW, at=at)])
        assert ids(r) == want and r['ready'], at
        assert r['ch']['order'] == want and list(r['ch']['set']) == ['n0000000000a'] and not r['ch']['gone'] and r['ch']['sections'] is None


def test_changing_moving_and_deleting():
    p2 = A['policies'][1]
    r = X.apply(A, [op('p2', dict(p2, name='Web neu', src=['any']), p2)])
    assert r['ch']['set']['p2']['name'] == 'Web neu' and r['ch']['order'] is None and [x['how'] for x in r['list']] == ['', 'edit', '']
    r = X.apply(A, [op('p2', p2, p2, at='')])
    assert r['ch']['order'] == ['p2', 'p1', 'p3'] and r['ch']['moved'] == ['p2'] and not r['ch']['set'] and r['list'][0]['how'] == 'move'
    r = X.apply(A, [op('p1', None, A['policies'][0])])
    assert r['ch']['gone'] == ['p1'] and r['ch']['order'] == ['p2', 'p3'] and [(x['id'], x['how']) for x in r['list']] == [('p1', 'gone'), ('p2', ''), ('p3', '')]
    r = X.apply(A, [op('p2', dict(p2, section='Rest'), p2)])
    assert ids(r) == ['p1', 'p3', 'p2'] and r['ch']['order'] == ['p1', 'p3', 'p2'], 'another category: at its end'


def test_a_new_category_first_or_last():
    n = dict(NEW, section='Notfall')
    r = X.apply(A, [op(n['id'], n, at='$', top=True)])
    assert r['ch']['sections'] == ['Notfall', 'Basis', 'Rest'] and ids(r)[0] == n['id']
    r = X.apply(A, [op(n['id'], n, at='$')])
    assert r['ch']['sections'] == ['Basis', 'Rest', 'Notfall'] and ids(r)[-1] == n['id']
    r = X.apply(B, [op(n['id'], n, at='$', top=True)])
    assert r['ch']['sections'][0] == 'Notfall' and ids(r) == [n['id'], 'p1', 'p2'], 'rules without a category stay together behind it'


def test_changed_there_since_is_never_overwritten():
    p2 = A['policies'][1]
    now = dict(A, policies=[A['policies'][0], dict(p2, log=True), A['policies'][2]])
    r = X.apply(now, [op('p2', dict(p2, name='Web neu'), p2)])
    assert [(s['id'], s['how']) for s in r['stale']] == [('p2', 'changed')] and not r['ready'] and not r['ch']['set']
    r = X.apply(dict(A, policies=A['policies'][:1]), [op('p2', dict(p2, name='x'), p2), op('p3', None, A['policies'][2])])
    assert [(s['id'], s['how']) for s in r['stale']] == [('p2', 'gone')] and r['done'] == [['rule', 'p3']], 'deleted there already: nothing left to do'
    r = X.apply(A, [op('Boese', {'type': 'host', 'content': '1.1.1.1', 'description': ''}, None, 'aliases')])
    assert r['stale'][0]['how'] == 'there'


def test_objects_are_checked_before_anything_goes_out():
    a = {'type': 'host', 'content': '203.0.113.9', 'description': ''}
    r = X.apply(A, [op('Neu_1', a, None, 'aliases'), op('n0000000000a', dict(NEW, dst=['alias:Neu_1']), at='$')])
    assert r['ready'] and r['ch']['aliases'] == {'Neu_1': a}, 'a rule may name an alias that comes with it'
    was = {k: A['aliases'][0][k] for k in ('type', 'content', 'description')}
    assert X.apply(A, [op('Laender', None, was, 'aliases')])['bad'], 'a rule needs it'
    bad = lambda *o: X.apply(A, list(o))['bad']      # noqa: E731
    assert bad(op('Zugang', a, {'type': 'urltable', 'content': '', 'description': ''}, 'aliases')) and bad(op('Neu 1', a, None, 'aliases')) and bad(op('Neu_1', dict(a, content='kein gueltiger'), None, 'aliases'))
    assert bad(op('web', None, A['services']['web'], 'services')), 'the web rule names it'
    assert bad(op('o2', {'name': 'x', 'type': 'net', 'value': ['999.1.1.1']}, None, 'addresses')) and bad(op('s2', {'name': 'x', 'items': ['tcp:99999']}, None, 'services')) and not bad(op('s2', {'name': 'x', 'items': ['tcp:99']}, None, 'services'))
    assert X.apply(A, [op('n0000000000a', dict(NEW, src_zones=['fehlt']), at='$')])['bad'][0]['id'] == 'n0000000000a'


def test_a_rule_that_can_never_be_reached_is_pointed_out():
    r = X.apply(A, [op('n0000000000b', dict(NEW, id='n0000000000b', section='Rest'), at='$')])
    assert [x['behind'] for x in r['list'] if x['id'] == 'n0000000000b'] == ['Rest'] and r['ready']


# ---------------------------------------------------------------- the same for another firewall
def test_zones_are_found_by_name_and_never_guessed():
    p, o = X.carry(dict(NEW, dst=['203.0.113.7'], services=['web']), None, A, B, None)
    assert p['src_zones'] == ['z1'] and p['dst_zones'] == ['z2'] and o == [], 'LAN by its name, the only way out is the way out'
    assert p['services'] == ['tcp:80,443'], 'an object that is not there: what is in it'
    p, o = X.carry(dict(NEW, src_zones=['lan', 'iot']), None, A, B, None)
    assert p['src_zones'] == ['z1'] and o == [['zone', 'IoT']]


@pytest.mark.parametrize('key,val,want', [('src', ['192.168.1.50'], [['local', '192.168.1.50']]), ('src', ['dev:aa:bb:cc:00:00:01'], [['device', 'aa:bb:cc:00:00:01']]), ('dst', ['alias:Drucker'], [['alias', 'Drucker']]),
                                          ('src', ['ifnet:opt1'], [['if', 'IoT']]), ('prof', {'url': 'kinder'}, [['prof', 'kinder']]), ('dst', ['alias:Zugang'], [['alias', 'Zugang']])])
def test_what_only_means_something_here_has_to_be_decided_there(key, val, want):
    p, o = X.carry(dict(NEW, **{key: val}), None, A, B, None)
    assert o == want
    assert not X.apply(B, [op(NEW['id'], p, at='$', open=o)])['ready']


def test_interfaces_and_objects_that_are_the_same_there_are_taken():
    p, o = X.carry(dict(NEW, src=['ifnet:lan'], dst=['alias:Boese', 'o1'], services=['tcp:22']), None, A, dict(B, services={'s9': {'name': 'web', 'items': ['tcp:80,443']}}), None)
    assert p['src'] == ['ifnet:lan'] and p['dst'] == ['alias:Boese', '9.9.9.9'] and o == []
    assert X.needs(p, A, B) == ['Boese'], 'the alias has to come along'


def test_changing_a_rule_there_keeps_what_was_not_changed_here():
    was = dict(NEW, name='Neu')
    there = dict(P('n0000000000a', 'Neu', 'z1', 'z2'), src=['10.4.0.7'], log=True)
    p, o = X.carry(dict(was, name='Umbenannt', services=['tcp:22']), was, A, B, there)
    assert p['name'] == 'Umbenannt' and p['services'] == ['tcp:22'] and p['src'] == ['10.4.0.7'] and p['log'] is True and p['src_zones'] == ['z1'] and o == []


def test_an_alias_there_gets_the_lines_that_came_and_went():
    was, v = {'type': 'host', 'content': '1.1.1.1\n2.2.2.2', 'description': ''}, {'type': 'host', 'content': '2.2.2.2\n3.3.3.3', 'description': 'neu'}
    a, o = X.carry_alias(v, was, {'type': 'host', 'content': '1.1.1.1\n2.2.2.2\n9.9.9.9', 'description': ''})
    assert a == {'type': 'host', 'content': '2.2.2.2\n9.9.9.9\n3.3.3.3', 'description': 'neu'} and o == []
    assert X.carry_alias(v, None, {'type': 'host', 'content': '7.7.7.7', 'description': ''})[1] == [['alias_other', '']], 'the same name with something else in it is never overwritten unasked'
    assert X.carry_alias({'type': 'host', 'content': '192.168.1.9', 'description': ''}, None, None)[1] == [['local', '192.168.1.9']]


def test_the_same_rule_on_two_firewalls_is_known_by_its_id_only_when_the_manager_made_it():
    assert X.twin('n0000000000a', ['p1', 'n0000000000a']) == 'n0000000000a'
    assert X.twin('p1', ['p1', 'p2']) is None, 'every firewall counts its own rules p1, p2, ...'
    assert X.twin('p1', [oid('pp1')], main=1) == oid('pp1') and X.twin(oid('pp1'), ['p1', 'p2'], main=2) == 'p1' and X.twin('p1', [oid('pp1')]) is None


# ---------------------------------------------------------------- the way there and back
@pytest.fixture
def z(tmp_path):
    class Z:
        def __init__(self):
            self.t = 1_800_000_000
            self.fl = Fleet(str(tmp_path), clock=lambda: self.t)
            self.ro = O.Rollout(self.fl)
            self.ma, self.ed = M.Mains(self.ro), E.Edits(self.ro)
            self.ro.password(PW)
            self.v = {}

        def add(self, name, view, can=('lists', 'main', 'edit')):
            i = self.fl.add(name, 'own', 'near', 'none', '192.168.1.10', 6515)
            self.fl.d[i].update(state='active', key=sha('k' + i), t=self.t, report={'allow': dict.fromkeys(('lists', 'main', 'ways', 'edit'), 'full'), 'can': list(can)})
            self.v[i] = view
            self.say(i)
            return i

        def say(self, i, **said):
            return self.ro.exchange(i, self.fl.d[i], dict({'pub': self.ro.d['key']['pub'], 'base': 'c' * 64, 'lists': LISTS, 'main': {'rules': self.v[i]['rules']}}, **said)).get('job')

        def serve(self, i, bad=()):
            """the firewall answers everything it is asked"""
            while (j := self.say(i)) and 'look' in j:
                q = j['look']
                self.say(i, look=dict({'id': q['id'], 'what': q['what']}, **({'bad': list(bad)} if q['what'] == 'try' else {'z': M.pack(self.v[i] if q['what'] == 'rules' else PICK)})))
            return j

        def open(self, *F):
            for i in F:
                self.ed.ask(i, 'rules'), self.serve(i)

        def shas(self, F):
            return {i: self.ed.fit(i)['sha'] for i in F}

        def go(self, F, first=None):
            self.ed.check(F)
            for i in F:
                self.serve(i)
            self.ed.release(F, PW, self.shas(F), first or F[0])
    return Z()


PICK = {'v': 1, 'devs': [['aa:bb:cc:00:00:01', 'Kasse', '10.4.0.7']], 'apps': [['zoom', 'Zoom', 'video_call']], 'aliases': [], 'outside': []}


def test_rules_are_shown_on_request_and_never_kept_on_disk(z):
    a, old = z.add('A', A), z.add('Alt', A, can=('lists', 'main'))
    with pytest.raises(O.RollError, match='zu alt'):
        z.ed.ask(old, 'rules')
    with pytest.raises(O.RollError, match='noch nicht'):
        z.ed.fit(a)
    z.open(a)
    f = z.ed.fit(a)
    assert [x['p']['name'] for x in f['list']] == ['Laender', 'Web', 'Rest'] and f['sections'] == ['Basis', 'Rest'] and f['ext'] == ['inet'] and f['names']['now']['web'] == 'Web'
    assert 'Laender' not in open(z.ed.path).read()
    z.ed.ask(a, 'pick'), z.serve(a)
    assert z.ed.picked(a)['devs'][0][1] == 'Kasse'
    z.t += 7200
    with pytest.raises(O.RollError, match='noch nicht'):
        z.ed.fit(a)


@pytest.mark.parametrize('bad', ['x', M.pack([]), M.pack(dict(A, policies=[1])), M.pack(dict(A, aliases=[{}])), M.pack(dict(A, zones=[])), M.pack(dict(A, ifs=[{}])), M.pack(dict(A, rules='x'))])
def test_a_broken_answer_changes_nothing(z, bad):
    a = z.add('A', A)
    z.ed.ask(a, 'rules')
    z.say(a, look={'id': z.say(a)['look']['id'], 'what': 'rules', 'z': bad})
    assert z.ed.public()['fw'][a]['err'] == 'failed'


def test_one_rule_for_two_firewalls_first_one_then_the_other(z):
    a, b = z.add('A', A), z.add('B', B)
    with pytest.raises(O.RollError, match='noch nicht'):
        z.ed.put(a, 'rule', '', dict(NEW, dst=['alias:Boese']), at='$', also=[b])
    z.open(a, b)
    i = z.ed.put(a, 'rule', '', dict(NEW, dst=['alias:Boese']), at='$', also=[b])
    assert i.startswith('n') and [o['id'] for o in z.ed.d['fw'][b]['ops']] == ['Boese', i], 'the same id on both, the alias comes along where it is missing'
    assert z.ed.public()['fw'][a]['n'] == 1 and z.ed.public()['fw'][b]['n'] == 2 and z.say(a) is None, 'nothing goes out by itself'
    with pytest.raises(O.RollError, match='nicht geprüft'):
        z.ed.release([a, b], PW, z.shas([a, b]), a)
    z.ed.check([a, b])
    z.serve(a), z.serve(b)
    with pytest.raises(O.WrongPassword):
        z.ed.release([a, b], 'falsch-falsch', z.shas([a, b]), a)
    with pytest.raises(O.RollError, match='Vorschau'):
        z.ed.release([a, b], PW, {a: 'x', b: 'x'}, a)
    z.ed.release([a, b], PW, z.shas([a, b]), a)
    j = z.say(a)
    o = json.loads(j['p'])
    assert o['do'] == 'edit' and o['base'] == 'a' * 64 and z.say(b) is None and z.ed.public()['fw'][b]['job']['s'] == 'held', 'the second one waits'
    with pytest.raises(O.RollError, match='läuft'):
        z.ed.put(a, 'rule', 'p2', None)
    with pytest.raises(O.RollError, match='noch etwas verteilt'):
        z.ro.password('ein-neues-passwort', PW)
    with pytest.raises(O.RollError, match='geht gerade nicht'):
        z.ed.rest(z.ed.public()['fw'][b]['job']['r'])
    z.say(a, trial=j['id'])
    z.say(a, done={'id': j['id'], 's': 'ok', 'why': ''}, undo=j['id'])
    x = z.ed.public()['fw']
    assert x[a]['job']['s'] == 'ok' and x[a]['n'] == 0 and x[a]['undo'] and x[b]['job']['s'] == 'held' and z.say(b) is None, 'and goes on waiting until the owner says so'
    z.ed.rest(x[b]['job']['r'])
    jb = z.say(b)
    assert json.loads(jb['p'])['fw'] == b
    z.say(b, done={'id': jb['id'], 's': 'back', 'why': 'deadline'})
    assert z.ed.public()['fw'][b]['job']['s'] == 'back' and z.ed.public()['fw'][b]['n'] == 2, 'what did not work out is still in the draft'
    z.ed.undo([a], PW)
    o = json.loads(z.say(a)['p'])
    assert o['do'] == 'undo' and not z.ed.public()['fw'][a]['undo']
    z.say(a, done={'id': o['id'], 's': 'refused', 'why': 'pending'}, undo=j['id'])
    assert z.ed.public()['fw'][a]['undo'], 'the firewall still can, so it is offered again'
    z.ed.undo([a], PW)
    o = json.loads(z.say(a)['p'])
    assert (o['do'], o['job']) == ('undo', j['id'])
    z.say(a, done={'id': o['id'], 's': 'ok', 'why': ''}, undo=None)
    assert not z.ed.public()['fw'][a]['undo']


def test_a_change_there_makes_the_look_old(z):
    a = z.add('A', A)
    z.open(a)
    z.ed.put(a, 'rule', 'p2', dict(A['policies'][1], name='Web neu'))
    z.ed.check([a]), z.serve(a)
    s = z.shas([a])
    z.v[a] = dict(A, rules='d' * 64, policies=[A['policies'][0], dict(A['policies'][1], log=True), A['policies'][2]])
    z.say(a)
    assert z.ed.public()['fw'][a]['old']
    with pytest.raises(O.RollError, match='inzwischen'):
        z.ed.release([a], PW, s, a)
    z.open(a)
    f = z.ed.fit(a)
    assert f['stale'][0]['how'] == 'changed' and not f['ready']
    with pytest.raises(O.RollError, match='entschieden'):
        z.ed.check([a])
    z.ed.settle(a, 'rule', 'p2', 'mine')
    f = z.ed.fit(a)
    assert f['ready'] and f['ch_n'] == 1
    z.ed.settle(a, 'rule', 'p2', 'there')
    assert z.ed.public()['fw'][a]['n'] == 0


def test_the_firewall_says_no(z):
    a = z.add('A', A)
    z.open(a)
    z.ed.put(a, 'rule', 'p2', dict(A['policies'][1], apps=['gibtesnicht']))
    z.ed.check([a]), z.serve(a, bad=[['p2', 'unknown_app', 'gibtesnicht']])
    assert z.ed.public()['fw'][a]['check']['bad'] == [['p2', 'unknown_app', 'gibtesnicht']]
    with pytest.raises(O.RollError, match='nicht geprüft'):
        z.ed.release([a], PW, z.shas([a]), a)
    z.ed.check([a]), z.serve(a)
    assert z.ed.public()['fw'][a]['check']['bad'] == [], 'asked again: something may have been put right there'


def test_back_to_what_it_was_leaves_nothing_in_the_draft(z):
    a = z.add('A', A)
    z.open(a)
    z.ed.put(a, 'rule', 'p2', dict(A['policies'][1], name='x'))
    z.ed.put(a, 'rule', 'p2', dict(A['policies'][1]))
    assert z.ed.public()['fw'][a]['n'] == 0
    i = z.ed.put(a, 'rule', '', NEW, at='$')
    z.ed.put(a, 'rule', i, dict(NEW, name='y'))
    assert z.ed.d['fw'][a]['ops'][0]['at'] == '$' and z.ed.fit(a)['list'][2]['p']['name'] == 'y', 'it keeps its place'
    z.ed.put(a, 'rule', i, None)
    assert z.ed.public()['fw'][a]['n'] == 0, 'a new one is simply gone'
    for bad in ({'action': 'kaputt'}, 7, dict(NEW, src='x')):
        with pytest.raises(O.RollError):
            z.ed.put(a, 'rule', '', bad)
    with pytest.raises(O.RollError):
        z.ed.put(a, 'rule', 'gibtesnicht', dict(NEW))


def test_changed_and_deleted_on_every_firewall_that_has_it(z):
    shared = dict(P('n0000000000f', 'Gemeinsam', 'lan', 'inet'))
    a, b = z.add('A', dict(A, sections=[], policies=[shared])), z.add('B', dict(B, policies=[dict(P('n0000000000f', 'Gemeinsam', 'z1', 'z2'), log=True)]))
    z.open(a, b)
    assert z.ed.fit(a)['twins'] == {'n0000000000f': [b]}
    z.ed.put(a, 'rule', shared['id'], dict(shared, name='Neu'), also=[b])
    f = z.ed.fit(b)
    assert f['list'][0]['p']['name'] == 'Neu' and f['list'][0]['p']['log'] is True and f['list'][0]['p']['src_zones'] == ['z1']
    z.ed.put(a, 'rule', shared['id'], None, also=[b])
    assert z.ed.fit(b)['list'][0]['how'] == 'gone' and z.ed.public()['fw'][b]['n'] == 1


def test_a_restart_and_a_firewall_that_left(z):
    a = z.add('A', A)
    z.open(a)
    z.ed.put(a, 'rule', 'p2', None)
    again = E.Edits(z.ro)
    assert again.public()['fw'][a]['n'] == 1 and not again.public()['fw'][a]['have'], 'the draft stays, the rules are asked for again'
    z.ro.gone(a, 'own')
    assert a not in z.ro.edits.d['fw']


def test_a_rule_of_the_owner_on_another_firewall_is_found_again(z):
    a, b = z.add('A', A), z.add('B', B)
    z.open(a, b)
    z.ed.put(a, 'rule', 'p2', dict(A['policies'][1], name='Web überall'), also=[b])
    o = z.ed.d['fw'][b]['ops'][0]
    assert o['id'] not in ('p1', 'p2') and o['was'] is None and o['v']['services'] == ['tcp:80,443'], 'p2 is another rule there: it stays as it is'
    assert [p['p']['name'] for p in z.ed.fit(b)['list']] == ['Web überall', 'Drucker', 'Alles'] or [p['p']['name'] for p in z.ed.fit(b)['list']] == ['Drucker', 'Alles', 'Web überall']
    assert z.ed.fit(a)['twins'] == {'p2': [b]} and z.ed.fit(b)['twins'] == {o['id']: [a]}
    z.ed.put(b, 'rule', o['id'], dict(o['v'], log=True), also=[a])
    p2 = next(p['p'] for p in z.ed.fit(a)['list'] if p['id'] == 'p2')
    assert p2['log'] is True and p2['services'] == ['web'] and len(z.ed.d['fw'][a]['ops']) == 1, 'what was not touched stays as it is written there'


def test_what_has_to_be_decided_there_blocks_only_there_until_somebody_saves_it(z):
    a, b = z.add('A', A), z.add('B', B)
    z.open(a, b)
    i = z.ed.put(a, 'rule', '', dict(NEW, src=['192.168.1.50']), at='$', also=[b])
    fa, fb = z.ed.fit(a), z.ed.fit(b)
    assert fa['ready'] and not fb['ready'] and fb['open'][0]['o'] == ['local', '192.168.1.50']
    with pytest.raises(O.RollError, match='entschieden'):
        z.ed.check([a, b])
    assert not z.ed.d['fw'][a].get('look'), 'all of them or none'
    p = next(r['p'] for r in fb['list'] if r['id'] == i)
    z.ed.put(b, 'rule', i, dict(p, src=['10.4.0.50']))
    assert z.ed.fit(b)['ready'] and next(r['p'] for r in z.ed.fit(a)['list'] if r['id'] == i)['src'] == ['192.168.1.50']


def test_an_alias_for_all_of_them(z):
    a, b = z.add('A', A), z.add('B', dict(B, aliases=[al('Boese', c='203.0.113.7\n203.0.113.99')]))
    z.open(a, b)
    z.ed.put(a, 'aliases', 'Boese', {'type': 'host', 'content': '203.0.113.7\n203.0.113.8', 'description': ''}, also=[b])
    assert z.ed.d['fw'][b]['ops'][0]['v']['content'] == '203.0.113.7\n203.0.113.99\n203.0.113.8' and z.ed.fit(a)['same']['Boese'] == [b]
    with pytest.raises(O.RollError, match='schon'):
        z.ed.put(a, 'aliases', 'Drucker', {'type': 'host', 'content': '1.1.1.1', 'description': ''}, new=True)
    with pytest.raises(O.RollError, match='nicht mehr'):
        z.ed.put(a, 'aliases', 'Tippfehler', {'type': 'host', 'content': '1.1.1.1', 'description': ''})
    z.ed.clear(b)
    assert not z.ed.public()['fw'][b]['n']


def test_nothing_else_starts_while_a_change_is_on_its_way(z):
    a = z.add('A', A)
    z.open(a)
    z.ed.put(a, 'rule', 'p2', None)
    z.go([a])
    assert z.ro.waits(a) and z.ed.busy(a)
    r = z.ed.public()['fw'][a]['job']['r']
    z.ed.cancel(r)
    assert z.ed.public()['fw'][a]['job']['s'] == 'out' and z.ed.public()['fw'][a]['n'] == 1 and not z.ro.waits(a)
