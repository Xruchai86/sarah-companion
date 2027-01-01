# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The central: coupling (code, commitment, same number), reports only from confirmed firewalls, what is stored, hostile reports, the port itself."""
import base64, hashlib, http.client, json, os, socket, ssl
import pytest
from app.fleet import Fleet, FleetError, Hub, clean, number, sha, CODE_TTL, MAX_BODY
from tests.test_app import H, PW, login, post, ctx, cli  # noqa: F401


class Clock:
    t = 1_800_000_000

    def __call__(self):
        return self.t


@pytest.fixture
def fl(tmp_path):
    c = Clock()
    f = Fleet(str(tmp_path), c)
    f.c = c
    return f


def decode(code):
    raw = code.split('.')[1]
    raw = base64.urlsafe_b64decode(raw + '=' * (-len(raw) % 4))
    assert hashlib.sha256(raw[:-4]).digest()[:4] == raw[-4:]
    return json.loads(raw[:-4])


def new(f, name='Büro Süd'):
    fid = f.add(name, 'own', 'near', 'none', '192.168.1.10', 6515)
    return fid, decode(f.code(fid)['code'])


def pair(f, c, key='K' * 40, nf='a1' * 16, right='view'):
    """what central.py on the firewall does -> (its number, id)"""
    st, a = f.call('/pair', {'cid': c['c'], 'secret': c['s'], 'key': sha(key), 'commit': sha(nf), 'right': right})
    assert st == 200, a
    st, b = f.call('/pair2', {'cid': c['c'], 'n': nf})
    assert st == 200, b
    return number(c['f'], c['c'], sha(key), a['n'], nf), b['id']


def coupled(f, name='Büro Süd'):
    fid, c = new(f, name)
    pair(f, c)
    f.confirm(fid, True)
    return fid, 'K' * 40


def one(f, fid):
    return next(x for x in f.public() if x['id'] == fid)


def test_coupling_shows_the_same_number_and_reports_count_only_after_the_owner_said_so(fl):
    fid, c = new(fl)
    n, i = pair(fl, c, right='full')
    assert i == fid and one(fl, fid)['state'] == 'check' and one(fl, fid)['number'] == n and len(n) == 6
    rep = {'id': fid, 'key': 'K' * 40, 'report': {'host': 'fw', 'devices': 4}}
    assert fl.call('/report', rep)[0] == 202 and not one(fl, fid)['report'].get('host'), 'nothing is taken before the numbers were compared'
    fl.confirm(fid, True)
    assert fl.call('/report', rep) == (200, {'state': 'active', 'name': 'Büro Süd', 'line': True})
    e = one(fl, fid)
    assert e['report']['devices'] == 4 and not e['silent'] and e['number'] is None
    fl.c.t += 301
    assert one(fl, fid)['silent']


def test_different_numbers_make_the_key_worthless(fl):
    fid, c = new(fl)
    pair(fl, c)
    fl.confirm(fid, False)
    assert fl.call('/report', {'id': fid, 'key': 'K' * 40})[0] == 410
    with pytest.raises(FleetError):
        fl.confirm(fid, True)


def test_somebody_in_the_middle_gives_two_different_numbers(fl):
    fid, c = new(fl)
    n, _ = pair(fl, c)
    assert number('00' * 32, c['c'], sha('K' * 40), '00' * 16, 'a1' * 16) != n, 'another certificate'
    assert number(c['f'], c['c'], sha('other'), '00' * 16, 'a1' * 16) != n, 'another key'


def test_a_code_works_once_ten_minutes_and_five_tries(fl):
    fid, c = new(fl)
    pair(fl, c)
    again = {'cid': c['c'], 'secret': c['s'], 'key': sha('x'), 'commit': sha('y')}
    assert fl.call('/pair', again)[0] == 403, 'once'
    c = decode(fl.code(fid)['code'])
    fl.c.t += CODE_TTL + 1
    assert fl.call('/pair', dict(again, cid=c['c'], secret=c['s']))[0] == 403, 'ten minutes'
    c = decode(fl.code(fid)['code'])
    for _ in range(5):
        assert fl.call('/pair', dict(again, cid=c['c'], secret='falsch'))[0] == 403
    assert fl.call('/pair', dict(again, cid=c['c'], secret=c['s']))[0] == 403, 'five wrong tries end it'
    old = decode(fl.code(fid)['code'])
    fl.code(fid)
    assert fl.call('/pair', dict(again, cid=old['c'], secret=old['s']))[0] == 403, 'a new code voids the old one'


def test_a_new_code_while_the_numbers_wait_voids_the_first_key(fl):
    fid, c = new(fl)
    pair(fl, c)
    fl.code(fid)
    assert fl.call('/report', {'id': fid, 'key': 'K' * 40})[0] == 410 and one(fl, fid)['number'] is None


def test_the_commitment_is_binding(fl):
    fid, c = new(fl)
    fl.call('/pair', {'cid': c['c'], 'secret': c['s'], 'key': sha('K'), 'commit': sha('a1' * 16)})
    assert fl.call('/pair2', {'cid': c['c'], 'n': 'b2' * 16}) == (403, {'error': 'commit'})
    assert fl.call('/pair2', {'cid': c['c'], 'n': 'a1' * 16})[0] == 403, 'no second attempt'
    assert one(fl, fid)['state'] == 'new'


def test_removed_or_left_ends_it(fl):
    fid, c = new(fl)
    pair(fl, c)
    fl.confirm(fid, True)
    assert fl.call('/bye', {'id': fid, 'key': 'wrong'})[0] == 410 and one(fl, fid)['state'] == 'active'
    assert fl.call('/bye', {'id': fid, 'key': 'K' * 40})[0] == 200 and one(fl, fid)['state'] == 'left'
    assert fl.call('/report', {'id': fid, 'key': 'K' * 40})[0] == 410
    fid, c = new(fl, 'Zweite')
    pair(fl, c)
    fl.confirm(fid, True)
    fl.remove(fid)
    assert fl.call('/report', {'id': fid, 'key': 'K' * 40})[0] == 410


def test_what_is_on_disk_cannot_speak_as_a_firewall(fl, tmp_path):
    fid, c = new(fl)
    pair(fl, c)
    path = tmp_path / 'fleet' / 'fleet.json'
    raw = path.read_text()
    assert 'K' * 40 not in raw and sha('K' * 40) not in raw and c['s'] not in raw
    stored = json.loads(raw)['fw'][fid]['key']
    assert fl.call('/report', {'id': fid, 'key': stored})[0] == 410
    assert os.stat(path).st_mode & 0o077 == 0
    assert not {'key', 'sec'} & set(one(fl, fid)) and stored not in json.dumps(fl.public())


def test_a_restart_keeps_the_firewalls_and_the_certificate(fl, tmp_path):
    fid, c = new(fl)
    pair(fl, c)
    fl.confirm(fid, True)
    g = Fleet(str(tmp_path), fl.c)
    assert g.fp == fl.fp and g.call('/report', {'id': fid, 'key': 'K' * 40, 'report': {}})[0] == 200


def test_a_broken_file_is_kept_and_the_app_starts(fl, tmp_path):
    new(fl)
    (tmp_path / 'fleet' / 'fleet.json').write_text('{"fw":')
    assert Fleet(str(tmp_path)).public() == [] and (tmp_path / 'fleet' / 'fleet.json.defekt').exists()


def test_a_hostile_report_does_no_harm(fl, tmp_path):
    fid, c = new(fl)
    pair(fl, c)
    fl.confirm(fid, True)
    bad = {'host': 'x\ud800\u202e\x00' * 90, 'devices': float('inf'), 'incidents': True, 'cpu': -1, 'mem': float('nan'), 'right': ['full'], 'zones': [{'ifs': 5}] * 500, 'services': 'x', 'ha': {}, 'can': ['lists', 'evil', 5], 'evil': 1}
    fl.c.t += 400
    assert fl.call('/report', {'id': fid, 'key': 'K' * 40, 'report': bad})[0] == 200
    r = one(fl, fid)['report']
    assert len(r['host']) <= 60 and not set(r['host']) & {'\ud800', '\u202e', '\x00'} and len(r['zones']) == 64 and 'evil' not in r
    assert [r[k] for k in ('devices', 'incidents', 'cpu', 'mem', 'right', 'services', 'ha')] == [None, None, None, None, 'view', [], None] and r['can'] == ['lists']
    json.loads((tmp_path / 'fleet' / 'fleet.json').read_text())
    for d in ([], None, 5, 'x', {'id': []}, {'id': fid, 'key': None}):
        assert fl.call('/report', d)[0] in (404, 410)
    for p in ('/pair', '/pair2', '/bye'):
        assert fl.call(p, {'cid': 5, 'n': None})[0] in (403, 410)
    assert clean(None)['zones'] == []


def test_names_and_addresses_are_checked(fl):
    ok = ('Haus', 'own', 'near', 'none', 'central.lan', '6515')
    fl.add(*ok)
    for i, v in ((0, 'haus'), (0, ''), (1, 'x'), (2, 'x'), (3, 'x'), (4, 'a b'), (4, 'x/y'), (4, ''), (5, '0'), (5, '70000'), (5, 'x')):
        a = list(ok)
        a[0] = 'Neu'
        a[i] = v
        with pytest.raises(FleetError):
            fl.add(*a)
    fl.add('Sechs', 'own', 'far', 'existing', '[fd00::1]', 6515)


# ---------------------------------------------------------------- the port
@pytest.fixture
def hub(fl):
    h = Hub(fl, 0, '127.0.0.1').start()
    yield h
    h.stop()


def ask(hub, path, d, raw=None, fp=None):
    x = ssl._create_unverified_context()
    c = http.client.HTTPSConnection('127.0.0.1', hub.port, timeout=5, context=x)
    c.connect()
    got = hashlib.sha256(c.sock.getpeercert(True)).hexdigest()
    assert fp in (None, got)
    c.request('POST', path, raw if raw is not None else json.dumps(d))
    r = c.getresponse()
    return r.status, json.loads(r.read())


def test_the_port_speaks_only_tls_post_and_small_json(fl, hub):
    fid, c = new(fl)
    st, a = ask(hub, '/pair', {'cid': c['c'], 'secret': c['s'], 'key': sha('K'), 'commit': sha('a1' * 16)}, fp=c['f'])
    assert st == 200 and len(a['n']) == 32
    assert ask(hub, '/pair', None, raw='{')[0] == 400 and ask(hub, '/pair', None, raw='[' * 100000)[0] == 400
    assert ask(hub, '/api/login', {'password': PW})[0] == 404, 'the web app is not behind this port'
    x = http.client.HTTPSConnection('127.0.0.1', hub.port, timeout=5, context=ssl._create_unverified_context())
    x.putrequest('POST', '/report')
    x.putheader('Content-Length', str(MAX_BODY + 1))
    x.endheaders()
    assert x.getresponse().status == 413
    g = http.client.HTTPSConnection('127.0.0.1', hub.port, timeout=5, context=ssl._create_unverified_context())
    g.request('GET', '/')
    assert g.getresponse().status == 501


def test_silent_callers_do_not_block_the_others(fl, hub):
    idle = [socket.create_connection(('127.0.0.1', hub.port)) for _ in range(20)]
    assert ask(hub, '/x', {})[0] == 404
    for s in idle:
        s.close()


# ---------------------------------------------------------------- the app
def test_the_app_side(cli):
    c, fw, app = cli
    assert c.get('/api/fleet').get_json()['fw'] == [] and c.get('/zentrale').status_code == 200
    r = post(c, '/api/fleet/add', {'name': 'Eltern', 'area': 'family', 'place': 'far', 'tunnel': 'existing', 'host': '10.9.0.1', 'port': 6515}).get_json()
    assert post(c, '/api/fleet/code', {'id': r['id']}).get_json()['code'].startswith('SCZ1.')
    assert post(c, '/api/fleet/confirm', {'id': r['id'], 'same': True}).status_code == 400, 'nothing to confirm yet'
    assert post(c, '/api/fleet/nope').status_code == 404
    assert post(c, '/api/fleet/remove', {'id': r['id']}).get_json()['fw'] == []
    assert c.post('/api/fleet/add', json={}).status_code == 403, 'header needed'
    assert app.test_client().get('/api/fleet').status_code == 401


def test_without_login_nothing(ctx):
    app, c, fw = ctx
    assert c.get('/api/fleet').status_code == 401 and post(c, '/api/fleet/add').status_code == 401


# ---------------------------------------------------------------- the open call
def test_the_open_call_is_answered_when_there_is_something(fl, hub):
    import threading, time
    from app.rollout import Rollout
    ro = Rollout(fl)
    fid, key = coupled(fl)
    me = {'id': fid, 'key': key}
    assert ask(hub, '/wait', dict(me, key='x' * 64))[0] == 410 and ask(hub, '/wait', 'x')[0] == 410 and not fl.bells
    fl.hold = 0.2
    assert ask(hub, '/wait', me) == (200, {'go': False}) and not fl.bells, 'nothing to tell: it ends by itself'
    fl.hold, got = 4, []

    def wait():
        t = threading.Thread(target=lambda: got.append((ask(hub, '/wait', me), time.time())))
        t.start()
        end = time.time() + 3
        while fid not in fl.bells and time.time() < end:
            time.sleep(0.01)
        assert fl.public()[0]['live'] is True
        return t
    t = wait()
    ro.d['areas']['own'] = {'draft': {}, 'goal': {}, 'hist': [], 'round': {'id': 'a', 'fw': {fid: {'s': 'check'}}}}
    t0 = time.time()
    ro.save()
    t.join(3)
    assert got[0][0] == (200, {'go': True}) and got[0][1] - t0 < 1
    assert ask(hub, '/wait', me) == (200, {'go': True}), 'it has not fetched it yet: at once again'
    ro.d['areas'] = {}
    t = wait()
    b = fl.bells[fid]
    t2 = threading.Thread(target=lambda: got.append((ask(hub, '/wait', me), 0)))
    t2.start()
    t.join(3)
    assert got[1][0] == (200, {'go': False}) and fl.bells[fid] is not b, 'a new call ends the old one'
    fl.remove(fid)
    t2.join(3)
    assert got[2][0] == (200, {'go': True}) and ask(hub, '/wait', me)[0] == 410, 'removed: it learns it at once'


def test_waiting_calls_take_no_place_from_the_others(fl, hub):
    import threading, time
    fl.hold = 6
    ids = [coupled(fl, 'F%d' % i) for i in range(40)]
    T = [threading.Thread(target=lambda x=x: ask(hub, '/wait', {'id': x[0], 'key': x[1]}), daemon=True) for x in ids]
    for t in T:
        t.start()
        time.sleep(0.02)
    end = time.time() + 5
    while len(fl.bells) < 40 and time.time() < end:
        time.sleep(0.02)
    assert len(fl.bells) == 40, 'more than the 32 places of the port'
    assert ask(hub, '/pair', {'cid': 'x'})[0] == 403, 'and the port still answers'
    for i in list(fl.bells):
        fl.ring(i)
