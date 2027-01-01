# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Several users: login with name and second factor, rights for each area and each firewall, the release password of each user, the log.
The most important test asks EVERY address of the app as somebody without rights."""
import json
import os
import re
import time

import pytest

from app import users as U
from app.main import create_app
from app.rollout import RollError

PW, REL = 'ein-langes-passwort', 'freigabe-passwort'
H = {'X-Requested-With': 'sarah', 'Content-Type': 'application/json'}
NONE = {'home': 0, 'own': 0, 'family': 0, 'client': 0, 'fw': {}}


def rights(**k):
    return dict(NONE, **k)


class Box:
    def __init__(self, fw, folder, **env):
        self.env = dict({'UI_PASSWORD': PW, 'OPNSENSE_URL': fw.url, 'OPNSENSE_KEY': fw.key, 'OPNSENSE_SECRET': fw.secret, 'DATA_DIR': folder}, **env)
        self.app = create_app(self.env, start_poller=False)
        self.x = self.app.extensions['sarah']
        self.fleet, self.users, self.ro = self.x['fleet'], self.x['users'], self.x['rollout']
        self.boss = self.app.test_client()
        r = self.login(self.boss)
        assert r.status_code == 200, r.get_json()

    @staticmethod
    def post(c, path, d=None):
        return c.post(path, data=json.dumps(d or {}), headers=H)

    def login(self, c, name='', pw=PW, code=''):
        return self.post(c, '/api/login', {'name': name, 'password': pw, 'code': code})

    def make(self, name, r, finish=True):
        """a user as the owner makes one -> (id, client that is logged in, secret of the second factor)"""
        j = self.post(self.boss, '/api/users/add', {'name': name, 'rights': r, 'password': PW}).get_json()
        c = self.app.test_client()
        assert self.login(c, name, j['made']['code']).status_code == 200
        if not finish:
            return j['made']['id'], c, j['made']['code']
        assert self.post(c, '/api/account/password', {'new': name + '-passwort'}).status_code == 200
        sec = self.post(c, '/api/account/second').get_json()['secret']
        r2 = self.post(c, '/api/account/secondon', {'code': U.totp(sec, int(time.time()) // 30)})
        assert r2.status_code == 200 and len(r2.get_json()['codes']) == 8
        return j['made']['id'], c, sec

    def firewall(self, name, area):
        """a firewall that is connected and takes changes"""
        fid = self.fleet.add(name, area, 'near', 'none', '192.0.2.9', 6515)
        self.fleet.d[fid].update(state='active', since=1, key='0' * 64, t=int(time.time()), report={'allow': dict.fromkeys(('lists', 'main', 'ways', 'edit'), 'full'), 'can': ['main']})
        self.ro.d['fw'][fid] = {'base': 'a' * 64, 'pub': (self.ro.d['key'] or {}).get('pub')}
        return fid


@pytest.fixture
def box(fw, tmp_path):
    return Box(fw, str(tmp_path / 'd'))


# ---------------------------------------------------------------- login
def test_totp_like_the_standard():
    import base64
    sec = base64.b32encode(b'12345678901234567890').decode()                # RFC 6238, appendix B (the last six digits)
    assert [U.totp(sec, t // 30) for t in (59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000)] == ['287082', '081804', '050471', '005924', '279037', '353130']


def test_the_owner_logs_in_as_before_and_may_do_everything(box):
    me = box.boss.get('/api/me').get_json()
    assert me['login'] and me['user']['owner'] and me['user']['setup'] == ''
    for name in ('', 'Inhaber', ' inhaber '):
        assert box.login(box.app.test_client(), name).status_code == 200, name
    r = box.login(box.app.test_client(), 'Unbekannt')
    assert r.status_code == 401 and r.get_json()['error'] == box.login(box.app.test_client(), '', 'falsch').get_json()['error'], 'the answer does not say which of the two was wrong'


def test_a_cookie_from_before_users_existed_is_not_accepted(box):
    c = box.app.test_client()
    with c.session_transaction() as s:
        s['u'] = 1
    assert c.get('/api/fleet').status_code == 401
    with c.session_transaction() as s:
        s.update(u='owner', g='1.')
    assert c.get('/api/fleet').status_code == 401


def test_a_new_user_does_nothing_before_password_and_second_factor(box):
    uid, c, code = box.make('Kim', rights(own=3, home=2), finish=False)
    for path in ('/api/fleet', '/api/rollout', '/api/state', '/api/users'):
        r = c.get(path)
        assert r.status_code == 403 and r.get_json()['kind'] == 'setup', path
    assert box.post(c, '/api/rollout/edit', {'area': 'own'}).get_json()['kind'] == 'setup'
    assert box.post(c, '/api/account/second').status_code == 403, 'first the password'
    for bad in ('kurz', 'Kim', code):
        assert box.post(c, '/api/account/password', {'new': bad}).status_code == 400, bad
    assert box.post(c, '/api/account/password', {'new': 'kims-passwort'}).get_json()['me']['user']['setup'] == 'second'
    assert box.login(box.app.test_client(), 'Kim', code).status_code == 401, 'the start code is used up'
    assert c.get('/api/fleet').status_code == 403
    j = box.post(c, '/api/account/second').get_json()
    assert j['uri'].startswith('otpauth://totp/SC%20Manager%3AKim?secret=' + j['secret']) and j['qr']['n'] >= 21 and re.fullmatch(r'(M\d+ \d+h1v1h-1z)+', j['qr']['path'])
    assert box.post(c, '/api/account/secondon', {'code': '000000'}).status_code == 401
    assert box.post(c, '/api/account/secondon', {'code': U.totp(j['secret'], int(time.time()) // 30)}).status_code == 200
    assert c.get('/api/fleet').status_code == 200


def test_the_start_code_ends_after_a_week(box):
    uid, _c, code = box.make('Kim', rights(), finish=False)
    clock = box.users.clock
    box.users.clock = lambda: time.time() + 8 * 86400
    assert box.login(box.app.test_client(), 'Kim', code).status_code == 401
    box.users.clock = clock
    assert box.login(box.app.test_client(), 'Kim', code.lower().replace('-', ' ')).status_code == 200, 'typed by hand'


def test_the_second_factor_each_code_once_and_the_rescue_codes(box):
    _uid, c, sec = box.make('Kim', rights(own=1))
    n = box.app.test_client()
    r = box.login(n, 'kim', 'Kim-passwort')
    assert r.status_code == 401 and r.get_json()['kind'] == 'code' and not n.get('/api/me').get_json()['login']
    now = int(time.time()) // 30
    assert box.login(n, 'kim', 'Kim-passwort', U.totp(sec, now)).status_code == 401, 'used when it was set up'
    good = U.totp(sec, now + 1)
    assert box.login(n, 'kim', 'Kim-passwort', good[:3] + ' ' + good[3:]).status_code == 200
    assert box.login(box.app.test_client(), 'kim', 'Kim-passwort', good).status_code == 401, 'read over the shoulder: worth nothing'
    codes = box.post(c, '/api/account/rescue', {'password': 'Kim-passwort'}).get_json()['codes']
    assert box.login(box.app.test_client(), 'kim', 'Kim-passwort', codes[0]).status_code == 200
    assert box.login(box.app.test_client(), 'kim', 'Kim-passwort', codes[0]).status_code == 401
    assert box.post(c, '/api/account/secondoff', {'password': 'Kim-passwort'}).status_code == 400, 'only the owner may go without'


def test_guessing_the_digits_is_slow_from_any_address(box):
    box.make('Kim', rights())
    for i in range(5):
        c = box.app.test_client()
        assert c.post('/api/login', data=json.dumps({'name': 'Kim', 'password': 'Kim-passwort', 'code': '12345%d' % i}), headers=H, environ_overrides={'REMOTE_ADDR': '192.0.2.%d' % i}).status_code == 401
    r = box.app.test_client().post('/api/login', data=json.dumps({'name': 'Kim', 'password': 'Kim-passwort', 'code': '1'}), headers=H, environ_overrides={'REMOTE_ADDR': '192.0.2.77'})
    assert r.status_code == 429
    assert box.login(box.app.test_client()).status_code == 200, 'nobody else is locked out by that'


def test_the_owner_second_factor_and_the_way_back_without_the_phone(box, fw):
    sec = box.post(box.boss, '/api/account/second', {'password': PW}).get_json()['secret']
    assert box.post(box.boss, '/api/account/second', {'password': 'falsch'}).status_code == 401
    old = box.app.test_client()
    box.login(old)
    assert box.post(box.boss, '/api/account/secondon', {'code': U.totp(sec, int(time.time()) // 30)}).status_code == 200
    assert box.boss.get('/api/fleet').status_code == 200 and old.get('/api/fleet').status_code == 401, 'this session goes on, all others end'
    assert box.login(box.app.test_client()).get_json()['kind'] == 'code'
    env = dict(box.env, UI_RESET_2FA='1')
    again = create_app(env, start_poller=False)
    assert again.test_client().post('/api/login', data=json.dumps({'password': PW}), headers=H).status_code == 200
    assert 'UI_RESET_2FA' in json.dumps(again.extensions['sarah']['users'].entries())


def test_another_ui_password_ends_the_sessions_of_the_owner(box, fw):
    cookie = box.boss.get_cookie('session').value
    app = create_app(dict(box.env, UI_PASSWORD='ein-anderes-passwort'), start_poller=False)
    c = app.test_client()
    c.set_cookie('session', cookie)
    assert c.get('/api/fleet').status_code == 401
    c = create_app(box.env, start_poller=False).test_client()
    c.set_cookie('session', cookie)
    assert c.get('/api/fleet').status_code == 200, 'a restart alone ends nothing'


# ---------------------------------------------------------------- rights
OPEN = {'/healthz', '/api/login', '/api/logout', '/api/me'}
OWN = {'/api/account/<what>'}


def routes(app):
    for r in app.url_map.iter_rules():
        if r.rule.startswith('/api/') and r.rule not in OPEN | OWN:
            for m in r.methods & {'GET', 'POST'}:
                yield m, r.rule


WHAT = {'/api/fleet/<what>': ('add', 'code', 'answer', 'confirm', 'rename', 'remove'), '/api/rollout/<what>': ('edit', 'feeds', 'draft', 'local', 'check', 'rest', 'cancel', 'release', 'undo', 'password'),
        '/api/main/<what>': ('take', 'here', 'pick', 'picked', 'check', 'forget', 'fit', 'release', 'undo', 'cancel'), '/api/users/<what>': ('add', 'change', 'restart', 'remove', 'grant'),
        '/api/cert/<what>': ('start', 'now', 'off'), '/api/ways/<what>': ('save', 'drop', 'release', 'cancel'), '/api/rules/<what>': ('ask', 'pick', 'picked', 'get', 'put', 'drop', 'clear', 'settle', 'check', 'release', 'rest', 'cancel', 'undo'), '/api/areas/<what>': ('ask', 'get', 'put', 'drop', 'clear', 'settle', 'check', 'release', 'rest', 'cancel', 'undo'), '/api/cases/<what>': ('on', 'online', 'source', 'load', 'back', 'decide', 'again', 'note', 'unnote', 'search'), '/api/sarahs/<what>': ('set', 'guard', 'serve'), '/api/ai/<what>': ('models', 'set', 'nospare', 'noquick', 'off', 'probe', 'stop')}


def calls(box):
    for m, rule in routes(box.app):
        for w in WHAT.get(rule, ('',)):
            yield m, rule.replace('<what>', w).replace('<kind>', 'app').replace('<rid>', '1')


def test_every_address_asks_who_is_there(box):
    n = 0
    for m, path in calls(box):
        c = box.app.test_client()
        r = c.get(path) if m == 'GET' else box.post(c, path)
        assert r.status_code == 401 and r.get_json()['kind'] == 'login', path
        n += 1
    assert n > 60, n


def test_somebody_without_rights_gets_nothing_from_any_address(box, fw):
    box.post(box.boss, '/api/rollout/password', {'new': REL})
    mine = {a: box.firewall('Geheim-' + a, a) for a in ('own', 'family', 'client')}
    _uid, c, _s = box.make('Kim', rights())
    before = len(fw.calls)
    body = {'id': mine['own'], 'area': 'own', 'fw': [mine['own']], 'first': mine['own'], 'name': 'X', 'password': REL, 'confirm': True, 'list': 'addr', 'op': 'add', 'value': '203.0.113.1', 'what': 'skip', 'new': 'x' * 12, 'place': 'near', 'tunnel': 'none', 'host': '192.0.2.1', 'port': '1'}
    box.boss.get('/api/rollout')                                                         # the first look makes the empty areas
    state = json.dumps([box.fleet.d, box.ro.d], sort_keys=True)
    for m, path in calls(box):
        r = c.get(path) if m == 'GET' else box.post(c, path, body)
        if m == 'GET' and path in ('/api/fleet', '/api/rollout', '/api/backups'):                       # they answer, with nothing in it
            assert r.status_code == 200 and 'Geheim' not in r.get_data(as_text=True) and not any(i in r.get_data(as_text=True) for i in mine.values()), path
            continue
        assert r.status_code == 403 and r.get_json()['kind'] == 'right', (path, r.status_code, r.get_json())
    assert len(fw.calls) == before, 'the firewall was not even asked'
    assert json.dumps([box.fleet.d, box.ro.d], sort_keys=True) == state


def test_only_the_own_areas_and_single_firewalls_are_seen(box):
    box.post(box.boss, '/api/rollout/password', {'new': REL})
    a, b, k = box.firewall('Zuhause', 'own'), box.firewall('Freund', 'family'), box.firewall('Kunde', 'client')
    k2 = box.firewall('Kunde zwei', 'client')
    box.fleet.d[k]['via'] = a
    _uid, c, _s = box.make('Kim', rights(family=1, fw={k: 2}))
    j = c.get('/api/fleet').get_json()
    assert {(f['id'], f['may']) for f in j['fw']} == {(b, 1), (k, 2)} and next(f for f in j['fw'] if f['id'] == k)['via'] is None and 'Zuhause' not in json.dumps(j)
    r = c.get('/api/rollout').get_json()
    assert set(r['areas']) == {'family'} and r['areas']['family']['may'] == 1 and set(r['main']['fw']) == {b, k}, 'a right for one firewall opens no common list'
    assert box.post(c, '/api/rollout/edit', {'area': 'client', 'list': 'addr', 'op': 'add', 'value': '203.0.113.5'}).status_code == 403
    assert box.post(c, '/api/rollout/edit', {'area': 'family', 'list': 'addr', 'op': 'add', 'value': '203.0.113.5'}).status_code == 403
    assert box.post(c, '/api/main/pick', {'id': k}).status_code == 200 and box.post(c, '/api/main/pick', {'id': k2}).status_code == 403 and box.post(c, '/api/main/pick', {'id': b}).status_code == 403
    assert box.post(c, '/api/fleet/rename', {'id': k, 'name': 'Neu', 'area': 'client'}).status_code == 403


def test_rules_of_a_firewall_are_only_for_who_may_prepare_there(box):
    from tests import test_edits as T
    box.post(box.boss, '/api/rollout/password', {'new': REL})
    a, b, k = box.firewall('Zuhause', 'own'), box.firewall('Freund', 'family'), box.firewall('Kunde', 'client')
    ed = box.x['edits']
    for i, v in ((a, T.A), (b, T.B), (k, T.A)):
        box.fleet.d[i]['report'] = {'allow': dict.fromkeys(('lists', 'main', 'ways', 'edit'), 'full'), 'can': ['edit']}
        box.ro.d['fw'][i] = {'base': 'c' * 64, 'pub': box.ro.d['key']['pub']}
        ed.views[i] = {'t': int(time.time()), 'v': v}
    _uid, c, _s = box.make('Kim', rights(own=2, client=1, family=3))
    get = lambda i: box.post(c, '/api/rules/get', {'fw': i})      # noqa: E731
    assert get(a).status_code == 200 and get(k).status_code == 403
    p = dict(T.NEW)
    assert box.post(c, '/api/rules/put', {'fw': a, 'k': 'rule', 'id': '', 'v': p, 'at': '$', 'also': [k]}).status_code == 403, 'not on that one'
    assert box.post(c, '/api/rules/put', {'fw': a, 'k': 'rule', 'id': '', 'v': p, 'at': '$', 'also': 'x'}).status_code == 400
    r = box.post(c, '/api/rules/put', {'fw': a, 'k': 'rule', 'id': '', 'v': p, 'at': '$', 'also': [b]}).get_json()
    assert r['fit']['id'] == a and r['fit']['made'] in [x['id'] for x in r['fit']['list']] and r['rules']['fw'][b]['n'] == 1
    ed.put(k, 'rule', '', p, at='$')
    assert k not in json.dumps(get(a).get_json()['fit']['twins']) and k not in json.dumps(get(a).get_json()['fit']['same']), 'the page does not say what is on a firewall that is not theirs'
    assert box.post(c, '/api/rules/release', {'fw': [a, b], 'first': b, 'shas': {}, 'password': REL}).status_code == 403
    assert box.post(c, '/api/rules/release', {'fw': [b], 'first': b, 'shas': {}, 'password': REL}).status_code == 400
    ed.d['fw'][a]['job'] = {'s': 'held', 'r': 'r1', 'job': 'x', 'until': 9e9}
    ed.d['fw'][b]['job'] = {'s': 'ok', 'r': 'r1', 'job': 'y', 'until': 9e9}
    assert box.post(c, '/api/rules/rest', {'r': 'r1'}).status_code == 403 and box.post(c, '/api/rules/cancel', {'r': 'r1'}).status_code == 403 and box.post(box.boss, '/api/rules/cancel', {'r': 'r1'}).status_code == 200


def test_preparing_is_not_releasing(box):
    box.post(box.boss, '/api/rollout/password', {'new': REL})
    f = box.firewall('Freund', 'family')
    _uid, c, _s = box.make('Kim', rights(family=2))
    assert box.post(c, '/api/rollout/edit', {'area': 'family', 'list': 'addr', 'op': 'add', 'value': '203.0.113.5'}).status_code == 200
    assert box.post(c, '/api/rollout/check', {'area': 'family', 'fw': [f]}).status_code == 200
    box.ro.d['areas']['family']['round']['fw'][f] = {'s': 'checked', 'plan': {'base': 'a' * 64, 'err': ''}}
    assert box.post(c, '/api/rollout/release', {'area': 'family', 'fw': [f], 'first': f, 'password': REL}).status_code == 403, 'not even with the right password'
    assert box.post(box.boss, '/api/rollout/release', {'area': 'family', 'fw': [f], 'first': f, 'password': REL}).status_code == 200
    assert box.post(c, '/api/rollout/cancel', {'area': 'family'}).status_code == 403, 'what somebody released is not stopped by somebody who only prepares'


def test_a_right_that_is_taken_away_is_gone_at_once(box):
    f = box.firewall('Freund', 'family')
    uid, c, _s = box.make('Kim', rights(family=2, home=1))
    c.post('/api/push/subscribe', data=json.dumps({'subscription': {'endpoint': 'https://fcm.googleapis.com/x', 'keys': {'p256dh': 'a' * 20, 'auth': 'b' * 20}}}), headers=H)
    assert len(box.x['store'].subs()) == 1 and c.get('/api/fleet').get_json()['fw']
    assert box.post(box.boss, '/api/users/change', {'id': uid, 'name': 'Kim', 'rights': rights(), 'password': 'falsch'}).status_code == 401
    assert box.post(box.boss, '/api/users/change', {'id': uid, 'name': 'Kim', 'rights': rights(), 'password': PW}).status_code == 200
    assert c.get('/api/fleet').get_json()['fw'] == [] and box.x['store'].subs() == [], 'no more messages about the firewall either'
    box.post(box.boss, '/api/users/remove', {'id': uid, 'password': PW})
    assert c.get('/api/fleet').status_code == 401 and box.fleet.d[f]
    assert box.login(box.app.test_client(), 'Kim', 'Kim-passwort').status_code == 401


def test_wrong_rights_are_refused(box):
    for bad in ({'own': 4}, {'own': True}, {'own': '3'}, {'home': 3}, {'fw': {'../x': 1}}, {'fw': [1]}, {'own': -1}):
        assert box.post(box.boss, '/api/users/add', {'name': 'Kim', 'rights': dict(NONE, **bad), 'password': PW}).status_code == 400, bad
    assert box.post(box.boss, '/api/users/add', {'name': 'INHABER', 'rights': NONE, 'password': PW}).status_code == 400
    assert box.post(box.boss, '/api/users/change', {'id': 'owner', 'name': 'Chef', 'rights': NONE, 'password': PW}).status_code == 200
    assert box.boss.get('/api/me').get_json()['user'] | {'name': 'Chef', 'owner': True} == box.boss.get('/api/me').get_json()['user'], 'the owner has a name, never rights that could be taken away'


# ---------------------------------------------------------------- releasing
def test_everybody_releases_with_a_password_of_their_own(box):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from app.rollout import DOMAIN
    box.post(box.boss, '/api/rollout/password', {'new': REL})
    f = box.firewall('Freund', 'family')
    uid, c, _s = box.make('Kim', rights(family=3))
    box.post(c, '/api/rollout/edit', {'area': 'family', 'list': 'addr', 'op': 'add', 'value': '203.0.113.5'})
    box.post(c, '/api/rollout/check', {'area': 'family', 'fw': [f]})
    box.ro.d['areas']['family']['round']['fw'][f] = {'s': 'checked', 'plan': {'base': 'a' * 64, 'err': ''}}
    go = {'area': 'family', 'fw': [f], 'first': f}
    r = box.post(c, '/api/rollout/release', dict(go, password=REL))
    assert r.status_code == 400 and 'Freigabe-Code' in r.get_json()['error'], 'the right alone is not enough, the password of the owner does not work here'
    assert box.post(box.boss, '/api/users/grant', {'id': uid, 'password': PW, 'release': 'falsch-falsch'}).status_code == 400
    code = box.post(box.boss, '/api/users/grant', {'id': uid, 'password': PW, 'release': REL}).get_json()['made']['code']
    assert c.get('/api/me').get_json()['user']['key'] == 'code'
    assert 'eigenes Freigabe-Passwort' in box.post(c, '/api/rollout/release', dict(go, password=code)).get_json()['error']
    assert box.post(c, '/api/account/release', {'old': 'ABCD-ABCD-ABCD-ABCD', 'new': 'kims-freigabe'}).status_code == 400
    assert box.post(c, '/api/account/release', {'old': code.lower(), 'new': 'kims-freigabe'}).status_code == 200
    assert box.post(c, '/api/rollout/release', dict(go, password='falsch')).status_code == 400
    assert box.post(c, '/api/rollout/release', dict(go, password='kims-freigabe')).status_code == 200
    m = box.ro.d['areas']['family']['round']['fw'][f]['msg']
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(box.ro.d['key']['pub'])).verify(bytes.fromhex(m['s']), DOMAIN + m['p'].encode())
    raw = open(os.path.join(box.fleet.dir, 'lists.json')).read()
    assert 'kims-freigabe' not in raw and code not in raw


def test_the_box_goes_with_the_right_and_with_a_new_key(box):
    box.post(box.boss, '/api/rollout/password', {'new': REL})
    uid, c, _s = box.make('Kim', rights(client=3))

    def grant():
        code = box.post(box.boss, '/api/users/grant', {'id': uid, 'password': PW, 'release': REL}).get_json()['made']['code']
        assert box.post(c, '/api/account/release', {'old': code, 'new': 'kims-freigabe'}).status_code == 200
    grant()
    box.post(box.boss, '/api/users/change', {'id': uid, 'name': 'Kim', 'rights': rights(client=2), 'password': PW})
    assert box.ro.has_key(uid) == '' and box.post(box.boss, '/api/users/grant', {'id': uid, 'password': PW, 'release': REL}).status_code == 400
    box.post(box.boss, '/api/users/change', {'id': uid, 'name': 'Kim', 'rights': rights(client=3), 'password': PW})
    assert box.ro.has_key(uid) == '', 'the right came back, the key does not by itself'
    grant()
    box.post(box.boss, '/api/rollout/password', {'new': REL + '2', 'old': REL})
    assert box.ro.has_key(uid) == 'own' and box.ro._open('kims-freigabe', uid), 'another password of the owner changes nothing for the others'
    box.post(box.boss, '/api/rollout/password', {'new': REL + '3'})
    assert box.ro.has_key(uid) == ''
    with pytest.raises(RollError):
        box.ro._open('kims-freigabe', uid)


def test_a_release_code_ends_after_a_week(box):
    box.post(box.boss, '/api/rollout/password', {'new': REL})
    box.ro.grant('u1', REL, 'ABCDABCDABCDABCD')
    assert box.ro.has_key('u1') == 'code'
    box.ro.clock = lambda: time.time() + 8 * 86400
    assert box.ro.has_key('u1') == ''
    with pytest.raises(RollError):
        box.ro.own_password('u1', 'ABCDABCDABCDABCD', 'ein-neues-passwort')


# ---------------------------------------------------------------- the log and the files
def test_the_log_says_who_did_what_and_holds_no_secret(box):
    box.post(box.boss, '/api/rollout/password', {'new': REL})
    box.firewall('Freund', 'family')
    uid, c, sec = box.make('Kim', rights(family=2))
    box.post(c, '/api/rollout/edit', {'area': 'family', 'list': 'addr', 'op': 'add', 'value': '203.0.113.5'})
    box.login(box.app.test_client(), 'Kim', 'geraten')
    j = box.boss.get('/api/protokoll').get_json()['entries']
    assert any(e['n'] == 'Kim' and 'Entwurf' in e['w'] and '203.0.113.5' in e['d'] for e in j) and any(e.get('bad') and e['n'] == 'Kim' for e in j)
    assert {e['u'] for e in box.boss.get('/api/protokoll?user=' + uid).get_json()['entries']} == {uid}
    assert c.get('/api/protokoll').status_code == 403
    for name in ('users.json', 'protokoll.jsonl'):
        p = os.path.join(box.x['store'].dir, name)
        raw = open(p).read()
        assert oct(os.stat(p).st_mode & 0o777) == '0o600' and not any(x in raw for x in (PW, REL, 'Kim-passwort', 'geraten')), name
    assert sec not in open(box.users.logpath).read()


def test_the_log_does_not_grow_for_ever(box, monkeypatch):
    monkeypatch.setattr(U, 'LOG_MAX', 20)
    for i in range(200):
        box.users.log(None, 'x' * 40, str(i))
    assert os.path.getsize(box.users.logpath) < 20 * 400 + 200 and box.users.entries()[0]['d'] == '199'


def test_an_unreadable_file_of_users_stops_the_start(box):
    with open(box.users.path, 'w') as f:
        f.write('{"owner":')
    with pytest.raises(ValueError):
        create_app(box.env, start_poller=False)


def test_without_the_central_the_page_still_learns_who_is_there(tmp_path, fw):
    app = create_app({'UI_PASSWORD': PW, 'OPNSENSE_URL': fw.url, 'OPNSENSE_KEY': fw.key, 'OPNSENSE_SECRET': fw.secret, 'DATA_DIR': str(tmp_path), 'HUB_PORT': '0', 'ANALYZER_PORT': '0'}, start_poller=False)
    c = app.test_client()
    assert c.get('/api/fleet').status_code == 401
    c.post('/api/login', json={'password': PW}, headers={'X-Requested-With': 'sarah'})
    j = c.get('/api/fleet').get_json()
    assert j['off'] and j['fw'] == [] and j['me']['owner'] and c.get('/api/rollout').get_json()['areas'] == {}
