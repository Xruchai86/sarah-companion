# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The pages of S.A.R.A.H. without an address and a key of OPNsense (app/asks.py, main.py): the app starts without them, the login stays, each user sees only the
firewalls he may, and an action needs the release password. Both real halves together: test/t_centralask.py of os-scdeck."""
import base64
import json
import os
import threading
import time
import zlib

import pytest

from app import asks as A
from app.main import create_app
from tests.test_users import H, PW, REL, Box, rights

STATUS = {'now': 1, 'enabled': True, 'state': 'calm', 'level': 'calm', 'config': {}, 'last': {}, 'history': [], 'act': {}, 'warnings': []}


class Bare(Box):
    """an installation as it is made new: a password and nothing else"""
    def __init__(self, folder, **env):
        self.app = create_app(dict({'UI_PASSWORD': PW, 'DATA_DIR': folder}, **env), start_poller=False)
        self.x = self.app.extensions['sarah']
        self.fleet, self.users, self.ro, self.asks = (self.x[k] for k in ('fleet', 'users', 'rollout', 'asks'))
        self.boss = self.app.test_client()
        assert self.login(self.boss).status_code == 200
        self.got, self.stop = [], False

    def line(self, name, area='own', allow=None, say=None):
        """a firewall that answers: what it was asked lands in got"""
        fid = self.firewall(name, area)
        self.fleet.d[fid]['report'] = {'can': ['ask'], 'allow': dict.fromkeys(('deck_logs', 'deck_profiles', 'deck_guards'), 'full') if allow is None else allow}

        def run():
            r = None
            while not self.stop:
                q = self.asks.call(fid, {'r': r} if r else {})[1].get('q')
                r = None
                if q:
                    self.got.append((fid, q))
                    r = {'i': q['i'], 'z': A.pack(json.dumps(say or dict(STATUS, host=name)).encode())}
        self.asks.hold = 1
        threading.Thread(target=run, daemon=True).start()
        end = time.time() + 3
        while not self.asks.live(fid) and time.time() < end:
            time.sleep(0.01)
        return fid


@pytest.fixture
def bare(tmp_path):
    b = Bare(str(tmp_path / 'd'))
    yield b
    b.stop = True


def at(c, path, fid, d=None):
    return c.get(path, headers={'X-Fw': fid}) if d is None else c.post(path, data=json.dumps(d), headers=dict(H, **{'X-Fw': fid}))


def test_it_starts_with_a_password_alone_and_still_asks_for_it(bare, tmp_path):
    assert bare.x['opn'] is None and bare.x['runner'] is None
    for p in ('/api/state', '/api/fleet', '/api/incidents', '/api/protect', '/api/apps'):
        assert bare.app.test_client().get(p).status_code == 401, p
    for env in ({'UI_PASSWORD': ''}, {'HUB_PORT': '0'}, {'OPNSENSE_KEY': 'k'}, {'OPNSENSE_KEY': 'k', 'OPNSENSE_SECRET': 's'}):
        with pytest.raises(RuntimeError):
            create_app(dict({'UI_PASSWORD': PW, 'DATA_DIR': str(tmp_path / 'e')}, **env), start_poller=False)
    create_app({'UI_PASSWORD': PW, 'DATA_DIR': str(tmp_path / 'f'), 'OPNSENSE_URL': '', 'OPNSENSE_KEY': '', 'OPNSENSE_SECRET': '', 'OPNSENSE_VERIFY': 'pin'}, start_poller=False)      # the template sends empty fields


def test_without_a_firewall_the_pages_say_so(bare):
    d = bare.boss.get('/api/state').get_json()
    assert d['none'] is True and d['fws'] == [] and not d.get('error')
    for p in ('/api/incidents', '/api/protect'):
        r = bare.boss.get(p)
        assert r.status_code in (400, 502) and r.get_json()['kind'] == 'none', p
    for p in ('/api/fleet', '/api/an/status', '/api/users', '/api/log', '/icon-192.png'):
        assert bare.boss.get(p).status_code < 500, p


def test_the_state_comes_over_the_line(bare):
    a, b = bare.line('Alpha'), bare.line('Beta', 'family')
    d = bare.boss.get('/api/state').get_json()
    assert d['fw'] == a and [f['id'] for f in d['fws']] == [a, b] and d['status']['host'] == 'Alpha' and d['host'] == 'Alpha' and d['verify'] == 'line'
    d = at(bare.boss, '/api/state', b).get_json()
    assert d['fw'] == b and d['status']['host'] == 'Beta'
    assert at(bare.boss, '/api/state', 'f' * 12).get_json()['fw'] == a                     # one that is not there: the first one
    assert {q['c'] for _f, q in bare.got} <= {'status', 'inv'} and all('p' not in q for _f, q in bare.got)


def test_an_action_needs_the_release_password(bare):
    a = bare.line('Alpha')
    bare.ro.password(REL)
    bare.got.clear()
    r = at(bare.boss, '/api/noaus', a, {'confirm': True})
    assert r.status_code == 400 and r.get_json()['kind'] == 'release' and not bare.got
    for _ in range(5):
        r = at(bare.boss, '/api/noaus', a, {'confirm': True, 'release': 'falsch-falsch'})
        assert r.status_code == 400 and r.get_json()['kind'] == 'release' and not bare.got
    assert at(bare.boss, '/api/noaus', a, {'confirm': True, 'release': REL}).status_code == 429              # guessing is slowed down
    bare2 = bare.app.test_client()
    assert bare.login(bare2).status_code == 200 and at(bare2, '/api/noaus', a, {'confirm': True, 'release': REL}).status_code == 429      # and not by a new login


def test_the_signed_order(bare):
    a = bare.line('Alpha')
    bare.ro.password(REL)
    n = []
    for _ in range(2):
        r = at(bare.boss, '/api/noaus', a, {'confirm': True, 'release': REL})
        assert r.status_code == 200, r.get_json()
        q = next(q for _f, q in reversed(bare.got) if 'p' in q)
        o = json.loads(q['p'])
        bare.ro._open(REL, None).public_key().verify(bytes.fromhex(q['s']), A.DOMAIN + q['p'].encode())
        assert (o['fw'], o['c'], o['do']) == (a, 'noaus', 'ask') and 0 < o['until'] - time.time() <= 121 and REL not in json.dumps(q)
        n.append(o['n'])
    assert n[1] > n[0]
    assert REL not in open(os.path.join(bare.x['store'].dir, 'users.json'), encoding='utf-8').read()


def test_each_user_sees_only_his_firewalls(bare):
    a, b = bare.line('Alpha'), bare.line('Beta', 'family')
    bare.ro.password(REL)
    _i, gast, _s = bare.make('gast', rights(family=1))
    d = gast.get('/api/state').get_json()
    assert [f['id'] for f in d['fws']] == [b] and d['status']['host'] == 'Beta'
    bare.got.clear()
    for p in ('/api/state', '/api/incidents', '/api/protect', '/api/apps'):
        assert at(gast, p, a).status_code == 403, p
    assert at(gast, '/api/noaus', b, {'confirm': True, 'release': REL}).status_code == 403 and at(gast, '/api/noaus', a, {'confirm': True, 'release': REL}).status_code == 403
    assert not [x for x in bare.got if x[0] == a or 'p' in x[1]]
    assert gast.get('/api/fleet').get_json()['asks'] == 1
    _i, leer, _s = bare.make('leer', rights())
    assert leer.get('/api/state').status_code in (200, 403) and 'Alpha' not in leer.get('/api/state').get_data(as_text=True)


def test_what_the_firewall_did_not_open_is_not_asked(bare):
    a = bare.line('Alpha', allow={'deck_logs': 'propose'})
    bare.ro.password(REL)
    bare.got.clear()
    r = at(bare.boss, '/api/protect', a)
    assert r.status_code == 502 and r.get_json()['kind'] == 'consent' and not bare.got
    b = bare.line('Beta', allow={'lists': 'full'})
    assert b not in [f['id'] for f in at(bare.boss, '/api/state', a).get_json()['fws']]
    with pytest.raises(A.OpnError):
        A.Far(bare.asks, a).command('feed', '{}')                                          # only at level full


def test_nonsense_from_a_firewall(bare):
    z = lambda raw: base64.b64encode(zlib.compress(raw)).decode()      # noqa: E731
    for bad in (z(b'0' * (A.OUT + 1)), z(b'{'), 'x', '', None, 5, z(b'[' * 200000)):
        with pytest.raises((ValueError, TypeError, RecursionError, zlib.error)):
            A.unpack(bad)
    a = bare.line('Alpha', say=[1, 2])
    assert at(bare.boss, '/api/state', a).status_code < 500


def test_a_lost_answer_is_never_sent_again(bare):
    fid = bare.firewall('Alpha', 'own')
    bare.fleet.d[fid]['report'] = {'can': ['ask'], 'allow': {'deck_logs': 'full'}}
    bare.asks.hold, out = 2, []
    first = threading.Thread(target=lambda: out.append(bare.asks.call(fid, {})[1]))
    first.start()
    time.sleep(0.1)

    def ask():
        try:
            bare.asks.ask(fid, {'c': 'status', 'v': ''}, 'status', 5)
        except A.OpnError as e:
            out.append(str(e))
    t = threading.Thread(target=ask)
    t.start()
    first.join()
    bare.asks.hold = 0
    assert out[0]['q']['c'] == 'status' and bare.asks.call(fid, {})[1] == {}               # it comes back without an answer
    t.join()
    assert 'unterbrochen' in out[1] and not bare.asks.q[fid]


def test_messages_for_the_own_ones_only(bare):
    a, b = bare.line('Alpha'), bare.line('Beta', 'client')
    w = bare.x['watch']
    w.tick()
    assert set(w.p) == {a} and bare.x['store'].seen_of(a) is not None
    sent = []
    w.pusher.send = lambda n, who=None: sent.append((n, who))
    A._Push(w, a).send({'title': 'Vorfall', 'tag': 'inc', 'text': ''})
    me = bare.users.public()[0]['id'] if hasattr(bare.users, 'public') and isinstance(bare.users.public(), list) else None
    assert sent[0][0]['title'] == 'Alpha: Vorfall' and sent[0][0]['tag'] == 'inc-' + a and (me is None or sent[0][1](me))
    bare.fleet.remove(a)
    assert a not in w.p and not bare.x['store'].seen_of(a)
    assert b not in w.p


def test_the_direct_way_stays_as_it_was(fw, tmp_path):
    box = Box(fw, str(tmp_path / 'd'))
    d = box.boss.get('/api/state').get_json()
    assert d['fw'] == '' and [f['id'] for f in d['fws']] == [''] and d['verify'] == 'pin' and not d.get('none')
    _i, gast, _s = box.make('gast', rights(own=1))
    assert gast.get('/api/incidents').status_code in (400, 403, 502) and 'host' not in (gast.get('/api/state').get_json() or {}).get('status', {})
