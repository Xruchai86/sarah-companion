# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Common lists, the app's side: what is stored, who gets a job, hostile answers, a silent firewall, areas, throttling. Both real halves together:
test/t_centrallists.py of os-scdeck."""
import json, os
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from app.fleet import Fleet, sha
from app.rollout import DOMAIN, MAX, RollError, Rollout, WrongPassword, clean_lists, clean_plan, entry
from tests.test_app import ctx, login, post  # noqa: F401

PW, BASE = 'freigabe-wort', 'ab' * 32
EMPTY = {'addr': [], 'web_block': [], 'web_allow': [], 'feed_free': [], 'feeds': []}


class Clock:
    t = 1_800_000_000

    def __call__(self):
        return self.t


@pytest.fixture
def ro(tmp_path):
    f = Fleet(str(tmp_path), Clock())
    r = Rollout(f)
    r.password(PW)
    return r


def new(r, name, area='own', right='full'):
    f = r.fleet
    i = f.add(name, area, 'near', 'none', '192.168.1.10', 6515)
    f.d[i].update(state='check', key=sha(sha('k' + i)), number='1', report={'right': 'view'})
    f.confirm(i, True)
    say(r, i, right)
    say(r, i, right)
    return i


def say(r, i, right='full', **k):
    said = dict({'v': 1, 'pub': r.d['key']['pub'], 'base': BASE, 'lists': EMPTY}, **k)
    st, a = r.fleet.call('/report', dict({'id': i, 'key': 'k' + i, 'report': {'right': right, 'ways': {}}}, **({'lists': said} if right != 'view' else {})))
    assert st == 200, a
    return a


def checked(r, i, **k):
    return say(r, i, checked=dict({'id': r.d['areas']['own']['round']['id'], 'base': BASE, 'add': {'addr': ['203.0.113.7']}, 'del': {}, 'on': [], 'off': [], 'no': []}, **k))


def out(r, *ids):
    r.edit('own', 'addr', 'add', '203.0.113.7')
    r.check('own', list(ids))
    for i in ids:
        checked(r, i)
    r.release('own', PW, list(ids), ids[0])


def test_a_job_is_signed_for_one_firewall_and_carries_what_was_compared(ro):
    a, b = new(ro, 'A'), new(ro, 'B')
    out(ro, a, b)
    j = say(ro, a)['job']
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(ro.d['key']['pub']))
    pub.verify(bytes.fromhex(j['s']), DOMAIN + j['p'].encode())
    with pytest.raises(InvalidSignature):
        pub.verify(bytes.fromhex(j['s']), DOMAIN + j['p'].replace('203', '204').encode())
    o = json.loads(j['p'])
    assert o['fw'] == a and o['base'] == BASE and o['until'] > ro.clock() and o['set']['addr'] == ['203.0.113.7'] and 'job' not in say(ro, b)
    ro2 = Rollout(ro.fleet)
    assert ro2.d['areas']['own']['round']['fw'][b]['s'] == 'held' and say(ro2, a)['job'] == j, 'a restart of the app forgets nothing'
    assert o['seq'] < json.loads(ro2.d['areas']['own']['round']['fw'][b]['msg']['p'])['seq'], 'the number grows'


def test_the_password_and_the_key_are_nowhere(ro):
    raw = open(ro.path).read()
    assert PW not in raw and ro._open(PW).private_bytes_raw().hex() not in raw and os.stat(ro.path).st_mode & 0o077 == 0
    with pytest.raises(WrongPassword):
        ro._open('etwas-anderes')
    assert 'box' not in json.dumps(ro.public()) and 'salt' not in json.dumps(ro.public())
    pub = ro.d['key']['pub']
    ro.password('ein-neues-wort', PW)
    assert ro.d['key']['pub'] == pub
    with pytest.raises(WrongPassword):
        ro.password('noch-eins-davon', PW)


def test_a_silent_firewall_does_not_block_the_next_round(ro):
    a, b = new(ro, 'A'), new(ro, 'B')
    out(ro, a, b)
    say(ro, a)
    ro.cancel('own')
    r = ro.d['areas']['own']['round']
    assert r['fw'][a]['s'] == 'queued' and not r.get('end'), 'it may be at it right now'
    ro.clock.t += 700
    ro.cancel('own')
    assert ro.d['areas']['own']['round']['fw'][a]['s'] == 'out' and ro.d['areas']['own']['round']['end']
    ro.edit('own', 'addr', 'add', '203.0.113.8')
    out(ro, a)
    say(ro, a)
    ro.clock.t += 8 * 86400
    ro.public()
    r = ro.d['areas']['own']['round']
    assert r['fw'][a]['s'] == 'late' and r['end'] and 'msg' not in r['fw'][a]


def test_removed_uncoupled_moved_or_lowered_it_takes_no_part_any_more(ro):
    for how in (lambda i: ro.fleet.remove(i), lambda i: ro.fleet.rename(i, 'X' + i, 'family'), lambda i: ro.fleet.call('/bye', {'id': i, 'key': 'k' + i}), lambda i: say(ro, i, 'view')):
        ro.d['areas'].clear()
        a, b = new(ro, 'A%d' % len(ro.fleet.d)), new(ro, 'B%d' % len(ro.fleet.d))
        out(ro, a, b)
        how(b)
        r = ro.d['areas']['own']['round']
        assert r['fw'][b]['s'] == 'cant' and b not in ro.d['fw'] and r['fw'][a]['s'] == 'queued'
        assert 'job' not in (ro.fleet.d.get(b) or {}) and ro.public()


def test_what_a_firewall_says_is_not_believed(ro):
    a = new(ro, 'A')
    ro.edit('own', 'addr', 'add', '203.0.113.7')
    ro.check('own', [a])
    for junk in (None, 5, 'x', [], {'id': None}, {'id': ['x']}, {'id': 'f' * 16}):
        say(ro, a, checked=junk, done=junk, trial=junk, proposal=junk, undo=junk, base=junk, pub=junk)
        assert ro.d['areas']['own']['round']['fw'][a]['s'] == 'check'
    checked(ro, a, add={'addr': [5, None, 'a\x00\u202eb'], 'boese': ['x']}, no=[['addr', 'x', 'geht nicht'], ['addr'], 7, ['addr', {}, 'full']], on=['x', 'drop'], base='kurz', err={'a': 1})
    p = ro.d['areas']['own']['round']['fw'][a]['plan']
    assert p['add'] == {'addr': ['a  b']} and p['no'] == [['addr', '', 'full']] and p['on'] == ['drop'] and p['base'] == '' and p['err'] == ''
    for junk in (None, 3, [], 'x', {'addr': 'x', 'feeds': 'y', 'mine': 3, 'part': []}):
        assert clean_lists(junk)['feeds'] == [] and clean_plan(junk)['no'] == []
    say(ro, a, lists={k: 'x' for k in EMPTY})
    ro.public()


def test_entries():
    assert entry('addr', ' 203.0.113.9/24 ') == '203.0.113.0/24' and entry('web_block', 'HTTPS://Example.COM/Pfad') == 'example.com/Pfad' and entry('addr', '2001:db8::1/128') == '2001:db8::1'
    for k, v in (('addr', '0.0.0.0/0'), ('addr', '10.1.1.1'), ('addr', 'x'), ('feed_free', '203.0.113.0/24'), ('web_block', '*'), ('web_block', 'com'), ('web_allow', '**.example.com'), ('web_block', 'a b.example'), ('web_block', '')):
        with pytest.raises(RollError):
            entry(k, v)


def test_limits_and_history(ro):
    a = new(ro, 'A')
    with pytest.raises(RollError):
        ro.edit('own', 'feed_free', 'add', '\n'.join('203.0.113.%d' % i for i in range(MAX['feed_free'] + 1)))
    assert ro.d['areas']['own']['draft']['feed_free'] == [], 'all or nothing'
    for n in range(3):
        ro.edit('own', 'addr', 'add', '198.51.100.%d' % (n + 1))
        ro.check('own', [a])
        checked(ro, a)
        ro.release('own', PW, [a], a)
        say(ro, a, done={'id': ro.d['areas']['own']['round']['fw'][a]['job'], 's': 'ok', 'why': '', 'no': []})
    h = ro.d['areas']['own']['hist']
    assert [len(x['set']['addr']) for x in h] == [3, 2, 1]
    ro.draft('own', h[2]['id'])
    assert ro.d['areas']['own']['draft']['addr'] == ['198.51.100.1'] and len(ro.d['areas']['own']['goal']['addr']) == 3


def test_a_broken_file_is_put_aside(ro):
    with open(ro.path, 'w') as f:
        f.write('{"areas": 1')
    assert Rollout(ro.fleet).d['key'] is None and os.path.exists(ro.path + '.defekt')


def test_routes_need_the_login_and_guessing_is_slowed_down(ctx):  # noqa: F811
    c = ctx[1]
    assert c.get('/api/rollout').status_code == 401 and c.post('/api/rollout/edit', json={}).status_code in (401, 403)
    login(c)
    assert c.get('/api/rollout').get_json()['key'] is False
    assert post(c, '/api/rollout/password', {'new': PW}).status_code == 200
    assert post(c, '/api/rollout/nix', {}).status_code == 404 and post(c, '/api/rollout/edit', {'area': 'x'}).status_code == 400
    codes = [post(c, '/api/rollout/password', {'new': 'ein-anderes-wort', 'old': 'geraten-%d' % i}).status_code for i in range(8)]
    assert 429 in codes and codes[0] == 400
