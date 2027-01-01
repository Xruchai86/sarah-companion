# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""S.A.R.A.H. for all firewalls, the app's side (app/sarahs.py): the order of the questions, who gets which answer, who is served, what needs the release
password. Both real halves together: test/t_centralai.py of os-scdeck."""
import json, threading, time
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from app.ai import Ai, AiError
from app.rollout import RollError, WrongPassword
from app.sarahs import DOMAIN, FIRST, Sarahs, addresses, clean
from tests.fake_ollama import FakeOllama
from tests.test_app import ctx, login, post  # noqa: F401
from tests.test_rollout import PW, new, ro  # noqa: F401


class Brain:
    """ai.py without a model: says who asked"""
    def __init__(self):
        self.d, self.seen, self.go = {'on': True, 'model': 'm', 'think': 'auto'}, [], None

    def answer(self, job):
        self.seen.append(job['user'])
        if self.go:
            self.go.wait(5)
        if job['user'] == 'kaputt':
            raise AiError('Die Antwort hatte nicht das verlangte Format.')
        return 'an ' + job['user'], {}, 'm'


@pytest.fixture
def sa(ro):  # noqa: F811
    s = Sarahs(ro, Brain(), ro.clock)
    s.hold = 0
    return s


def q(i, user, **kw):
    return {'q': dict({'id': '%016x' % i, 'system': 's', 'user': user, 'limit': 60}, **kw)}


def said(s, i, by='manager', **kw):
    return s.exchange(i, dict({'by': by, 'state': 'ok'}, **kw))


def test_one_after_the_other_and_fair(sa, ro):  # noqa: F811
    a, b, c = (new(ro, n) for n in ('A', 'B', 'C'))
    for n in range(3):
        sa.ask(a, q(n, 'a%d' % n))
    sa.ask(b, q(7, 'b'))
    assert sa.ask(b, {'ask': '%016x' % 7}) == {'wait': 4}
    sa.clock.t += 1
    sa.step(0)
    sa.ask(c, q(8, 'c', now=True))                                  # somebody waits at the page of C
    for _ in range(5):
        sa.step(0)
    assert sa.ai.seen == ['a0', 'c', 'b', 'a1', 'a2']
    assert sa.ask(b, {'ask': '%016x' % 7})['reply'] == 'an b' and sa.step(0) is False


def test_an_answer_goes_only_to_the_one_who_asked(sa, ro):  # noqa: F811
    a, b = new(ro, 'A'), new(ro, 'B')
    sa.ask(a, q(1, 'geheim'))
    sa.step(0)
    assert sa.ask(b, {'ask': '%016x' % 1}) == {'need': True}
    sa.ask(b, q(1, 'eigenes'))                                      # the same number of another firewall is another question
    sa.step(0)
    assert sa.ask(b, {'ask': '%016x' % 1})['reply'] == 'an eigenes' and sa.ask(a, {'ask': '%016x' % 1})['reply'] == 'an geheim'
    assert 'geheim' not in json.dumps(sa.public()) and 'job' not in json.dumps(sa.public())


def test_over_the_line_only_with_the_key(sa, ro):  # noqa: F811
    a = new(ro, 'A')
    f = ro.fleet
    assert f.ask(dict(q(1, 'x'), id=a, key='falsch'))[0] == 410 and f.ask([])[0] == 410 and f.ask(dict(q(1, 'x'), id='x', key='k' + a))[0] == 410 and not sa.q
    assert f.ask(dict(q(1, 'x'), id=a, key='k' + a)) == (200, {'wait': 1})


def test_others_are_served_only_when_the_owner_says_so(sa, ro):  # noqa: F811
    a, b = new(ro, 'A'), new(ro, 'B', 'family')
    assert sa.ask(b, q(1, 'x')) == {'no': 'no'} and said(sa, b)['why'] == 'no' and said(sa, a)['why'] == ''
    sa.serve(b, True)
    assert sa.ask(b, q(1, 'x', now=True)) == {'wait': 1}
    sa.ask(a, q(2, 'y'))
    sa.ask(a, q(3, 'z', now=True))
    assert sa._order()[0] == (a, '%016x' % 3) and sa.ask(b, {'ask': '%016x' % 1}) == {'wait': 2}      # in a hurry counts only for your own ones
    sa.serve(b, False)
    assert sa.ask(b, {'ask': '%016x' % 1}) == {'no': 'no'} and all(k[0] == a for k in sa.q)
    sa.serve(a, False)
    with pytest.raises(RollError):
        sa.serve(a, 'ja')
    with pytest.raises(RollError):
        sa.serve('x', True)
    assert not sa.q and Sarahs(ro, Brain()).may(a) is False


def test_limits(sa, ro):  # noqa: F811
    a = new(ro, 'A')
    for bad in (q(1, 'x' * 200001), q(1, 5), q(1, 'x', limit='9'), {'q': {'id': '../x'}}, {'q': {}}, {'ask': 5}, {}, q(1, 'x', system=None)):
        assert sa.ask(a, bad) == {'error': 'invalid'}, bad
    for n in range(4):
        assert 'wait' in sa.ask(a, q(n, 'x'))
    assert 'vier' in sa.ask(a, q(9, 'x'))['error']
    for x in sa.q.values():                                         # answered ones are no load any more
        x.update(s='done', out={'reply': '{}'})
    assert 'wait' in sa.ask(a, q(8, 'x')) and len(sa.q) == 5
    sa.clock.t += 200                                               # nobody asks for them any more
    assert sa.ask(a, q(9, 'x')) == {'wait': 1} and len(sa.q) == 1
    sa.ai.d['on'] = False
    assert sa.ask(a, {'ask': '%016x' % 9}) == {'no': 'nomodel'} and not sa.q


def test_a_trouble_of_the_model_is_said_and_the_next_one_runs(sa, ro):  # noqa: F811
    a = new(ro, 'A')
    sa.ask(a, q(1, 'kaputt'))
    sa.ask(a, q(2, 'gut'))
    sa.step(0), sa.step(0)
    assert sa.ask(a, {'ask': '%016x' % 1}) == {'error': 'Die Antwort hatte nicht das verlangte Format.'} and sa.ask(a, {'ask': '%016x' % 2})['reply'] == 'an gut'


def test_leaving_drops_the_questions(sa, ro):  # noqa: F811
    a = new(ro, 'A')
    said(sa, a)
    sa.ask(a, q(1, 'x'))
    assert said(sa, a, 'own') == {} and not sa.q
    sa.ask(a, q(1, 'x'))
    sa.guard(a, '192.168.1.5', PW)
    ro.fleet.remove(a)
    assert not sa.q and a not in sa.d['fw'] and a not in sa.said and sa.public()['fw'] == []


def test_the_firewall_of_this_app_takes_turns(sa, ro):  # noqa: F811
    a = new(ro, 'A')
    sa.ai.go = threading.Event()
    sa.ask(a, q(1, 'a'))
    t = threading.Thread(target=sa.step, args=(0,))
    t.start()
    while not sa.ai.seen:
        time.sleep(0.01)
    assert sa.own_turn(lambda: 1, 0.05) is None and not sa.first
    out = []
    o = threading.Thread(target=lambda: out.append(sa.own_turn(lambda: sa.ai.seen.append('eigene') or 1)))
    o.start()
    while not sa.first:
        time.sleep(0.01)
    sa.ask(a, q(2, 'b'))
    n = threading.Thread(target=sa.step, args=(0,))
    n.start()
    sa.ai.go.set()
    for x in (t, o, n):
        x.join(5)
    assert out == [1] and sa.ai.seen == ['a', 'eigene', 'b']


# ---------------------------------------------------------------- settings and rights
def test_the_release_password_is_needed_and_the_text_is_signed(sa, ro):  # noqa: F811
    a = new(ro, 'A')
    assert set(said(sa, a)) == {'why', 'model', 'think'} and sa.public()['n'] == 0
    for fn in (lambda: sa.put(FIRST, 'falsch'), lambda: sa.guard(a, '192.168.1.5', 'falsch')):
        with pytest.raises(WrongPassword):
            fn()
    assert sa.d['doc'] is None and not sa.d['fw']
    sa.put(dict(FIRST, a_dns='on', times='18:00, 06:00', enabled='on', url='http://x', by='manager', protect='1.1.1.1'), PW)
    sa.guard(a, '192.168.1.5 192.168.1.5', PW)
    out = said(sa, a)
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(ro.d['key']['pub']))
    for k in ('doc', 'own'):
        pub.verify(bytes.fromhex(out[k]['s']), DOMAIN + out[k]['p'].encode())
    d, o = json.loads(out['doc']['p']), json.loads(out['own']['p'])
    assert d['set'] == dict(FIRST, a_dns='on', times='06:00,18:00') and (o['fw'], o['protect']) == (a, '192.168.1.5') and o['n'] > d['n']
    assert 'own' not in said(sa, new(ro, 'B'))                      # the addresses of one firewall stay with it
    assert Sarahs(ro, Brain()).d == sa.d


@pytest.mark.parametrize('bad', [{'mode': 'alles'}, {'a_iso': True}, {'interval': '4'}, {'interval': '1441'}, {'interval': 'x'}, {'times': '24:00'}, {'times': ','.join('%02d:00' % n for n in range(9))}, {'enabled': None}])
def test_only_known_values(bad):
    with pytest.raises(RollError):
        clean(dict(FIRST, **bad))


def test_addresses():
    assert addresses('') == '' and addresses('fd00::0001; 10.0.0.1') == 'fd00::1,10.0.0.1'
    for bad in ('10.0.0.0/8', 'nas', ' '.join('10.0.0.%d' % n for n in range(11))):
        with pytest.raises(RollError):
            addresses(bad)


def test_a_new_release_password(sa, ro):  # noqa: F811
    a = new(ro, 'A')
    sa.put(FIRST, PW)
    sa.guard(a, '192.168.1.5', PW)
    ro.d['key'] = None
    ro.password('ganz-neues-wort')
    assert set(said(sa, a)) == {'why', 'model', 'think'} and sa.public()['valid'] is False
    sa.put(FIRST, 'ganz-neues-wort')
    out = said(sa, a)
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(ro.d['key']['pub'])).verify(bytes.fromhex(out['own']['s']), DOMAIN + out['own']['p'].encode())
    assert json.loads(out['own']['p'])['protect'] == '192.168.1.5' and sa.public()['valid'] is True


def test_hostile_reports_are_cut(sa, ro):  # noqa: F811
    a = new(ro, 'A')
    said(sa, a, by=['x'])
    assert sa.said[a]['by'] == 'off'
    said(sa, a, state='<b>', n=-5, last='x', level='<i>', err='e\n' * 900, protect='p' * 900, api='ja')
    s = sa.said[a]
    assert (s['state'], s['n'], s['last'], s['level'], s['api']) == ('error', 0, 0, '', False) and len(s['err']) <= 200 and '\n' not in s['err'] and len(s['protect']) <= 200


def test_a_broken_file_is_put_aside(sa, ro):  # noqa: F811
    with open(sa.path, 'w') as f:
        f.write('{"set":')
    s = Sarahs(ro, Brain(), ro.clock)
    assert s.d['set'] == FIRST and s.d['doc'] is None and open(sa.path + '.defekt').read() == '{"set":'


# ---------------------------------------------------------------- the second model
def test_the_spare_model(tmp_path):
    a, b = FakeOllama('eins:9b'), FakeOllama('zwei:4b')
    try:
        ai, j = Ai(str(tmp_path)), {'system': 's', 'user': 'u', 'limit': 60}
        with pytest.raises(AiError):
            ai.answer(j)
        with pytest.raises(AiError):
            ai.set({'url': b.url, 'model': 'zwei:4b', 'think': 'auto', 'spare': True})      # no first one yet
        ai.set({'url': a.url, 'model': 'eins:9b', 'think': 'auto'})
        with pytest.raises(AiError):
            ai.set({'url': a.url, 'model': 'eins:9b', 'think': 'auto', 'spare': True})
        ai.set({'url': b.url, 'model': 'zwei:4b', 'think': 'auto', 'spare': True})
        n = len(b.asked)
        assert ai.answer(j)[2] == 'eins:9b' and len(b.asked) == n
        a.reply = lambda body: 'Hier ist deine Antwort.'
        assert ai.answer(j)[2] == 'zwei:4b' and ai.public()['c']['last'] == 'zwei:4b' and ai.public()['c']['why']
        assert Ai(str(tmp_path)).public()['spare']['model'] == 'zwei:4b'
        ai.no_spare()
        with pytest.raises(AiError):
            ai.answer(j)
        a.reply = lambda body: '{"ok":true}'
        assert ai.answer(j)[2] == 'eins:9b' and ai.public()['c']['why'] == ''
    finally:
        a.stop(), b.stop()


# ---------------------------------------------------------------- the page's interface
def test_only_the_owner_and_only_with_the_password(ctx):  # noqa: F811
    app, c, _fw = ctx
    assert c.get('/api/sarahs').status_code == 401 and post(c, '/api/sarahs/set').status_code in (401, 403)
    login(c)
    x = app.extensions['sarah']
    fid = new(x['rollout'], 'A') if x['rollout'].password(PW) is None else ''
    p = c.get('/api/sarahs').get_json()
    assert p['n'] == 0 and p['set'] == FIRST and [f['id'] for f in p['fw']] == [fid]
    assert post(c, '/api/sarahs/set', {'set': FIRST}).status_code == 400 and post(c, '/api/sarahs/set', {'set': FIRST, 'password': 'falsch'}).status_code == 400
    assert post(c, '/api/sarahs/set', {'set': FIRST, 'password': PW}).get_json()['n'] > 0
    assert post(c, '/api/sarahs/guard', {'fw': fid, 'protect': '10.0.0.1', 'password': PW}).get_json()['fw'][0]['protect'] == '10.0.0.1'
    assert post(c, '/api/sarahs/serve', {'fw': fid, 'on': False}).get_json()['fw'][0]['on'] is False
    assert post(c, '/api/sarahs/take', {'fw': fid}).status_code == 404 and post(c, '/api/sarahs/serve', {'fw': '../x', 'on': True}).status_code == 400
