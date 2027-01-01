# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Encrypted configurations of the firewalls: in pieces, only encrypted ones, only the own ones, the last ones, and still there when the firewall is gone."""
import base64, hashlib, json, os, stat
import pytest
from app import backups as B
from app.fleet import Fleet, sha
from tests.test_app import H, login, post, ctx, cli  # noqa: F401


def enc(n=100, x=b'x'):
    b = base64.encodebytes(hashlib.sha256(x).digest() * (n // 32 + 1)).decode()
    return '---- BEGIN config.xml ----\nVersion: OPNsense 26.7.11\nCipher: AES-256-CBC\nPBKDF2: 100000\nHash: SHA512\n\n' + b + '---- END config.xml ----\n'


def add(f, name, area='own'):
    i = f.add(name, area, 'near', 'none', '192.168.1.10', 6515)
    f.d[i].update(state='active', key=sha(sha('k' + i)))
    return i


@pytest.fixture
def two(tmp_path):
    f = Fleet(str(tmp_path), lambda: 1_800_000_000)
    b = B.Backups(f)
    return f, b, add(f, 'A'), add(f, 'B')


def put(f, i, text, step=None, **over):
    data = text
    h, step = hashlib.sha256(data.encode()).hexdigest(), step or B.PIECE
    of = (len(data) + step - 1) // step
    for n in range(of):
        r = f.call('/backup', dict({'id': i, 'key': 'k' + i, 'op': 'put', 'sha': h, 'n': n, 'of': of, 'size': len(data), 't': 1_800_000_000, 'version': 'OPNsense 26.7.11', 'data': data[n * step:(n + 1) * step]}, **over))
        if r[0] != 200:
            return r
    return r


def get(f, i, h, n=0):
    return f.call('/backup', {'id': i, 'key': 'k' + i, 'op': 'get', 'sha': h, 'n': n})


def test_there_and_back(two):
    f, b, a, c = two
    d = enc(900_000)
    h = hashlib.sha256(d.encode()).hexdigest()
    st, x = put(f, a, d)
    assert st == 200 and x['have'] == [h]
    st, p = get(f, a, h)
    assert st == 200 and p['of'] == 2 and p['data'] + get(f, a, h, 1)[1]['data'] == d
    assert get(f, a, h, 2)[0] == 404 and get(f, c, h)[0] == 404, 'another firewall does not get it'
    path, r = b.file(a, h)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600 and r['version'] == 'OPNsense 26.7.11' and not os.path.exists(os.path.join(b.dir, a, 'part'))
    assert B.Backups(f).public() == b.public() == [{'name': 'A', 'area': 'own', 'gone': False, 'fw': a, 'rows': [r]}]


def test_only_encrypted_ones(two):
    f, b, a, _c = two
    for bad in ('<?xml version="1.0"?><opnsense><system/></opnsense>', enc().replace('END', 'ENDE'), enc() + '<a/>', enc().replace('Hash', 'Hash\n<x>'), '---- BEGIN config.xml ----\n\n---- END config.xml ----\n'):
        assert put(f, a, bad)[0] == 400, bad
    assert put(f, a, enc(), sha='0' * 64)[0] == 400, 'not what its name says'
    assert b.public() == [] and not [x for _d, _s, L in os.walk(b.dir) for x in L]


@pytest.mark.parametrize('over', [{'sha': '../../fleet'}, {'sha': None}, {'n': -1}, {'n': '0'}, {'n': 1}, {'size': 0}, {'size': B.MAX + 1}, {'size': True}, {'of': 0}, {'data': ''}, {'data': 'ä'}, {'data': ['x']}, {'data': 'x' * (B.PIECE + 1)}, {'op': 'list'}, {'op': None}, {'t': 'x'}])
def test_hostile(two, over):
    f, b, a, _c = two
    assert put(f, a, enc(), **over)[0] in (400, 409)
    assert b.public() == []


def test_who_may(two):
    f, b, a, c = two
    assert put(f, a, enc(), key='falsch')[0] == 410 and put(f, 'x', enc())[0] == 410
    f.d[c]['state'] = 'check'
    assert put(f, c, enc())[0] == 410


def test_more_than_announced(two):
    f, b, a, _c = two
    d = enc(2000)
    assert put(f, a, d, step=500, size=900)[0] == 400
    assert put(f, a, d, step=500)[0] == 200, 'and the next one is fine'


def test_the_last_ones_stay(two, monkeypatch):
    f, b, a, _c = two
    monkeypatch.setattr(B, 'KEEP', 3)
    H_ = [hashlib.sha256(enc(x=bytes([i])).encode()).hexdigest() for i in range(5)]
    for i in range(5):
        have = put(f, a, enc(x=bytes([i])))[1]['have']
    assert have == H_[:1:-1] and sorted(os.listdir(os.path.join(b.dir, a))) == sorted(h + '.enc' for h in have)


def test_no_room(two, monkeypatch):
    f, b, a, _c = two
    monkeypatch.setattr(B, 'ROOM', 2 ** 60)
    assert put(f, a, enc())[0] == 507


def test_gone_firewall_and_broken_list(two):
    f, b, a, _c = two
    put(f, a, enc())
    f.remove(a)
    assert b.public()[0]['gone'] and b.public()[0]['name'] == 'A'
    with open(os.path.join(b.dir, 'index.json'), 'w') as x:
        x.write('{kaputt')
    n = B.Backups(f)
    assert n.public()[0]['rows'][0]['id'] == b.public()[0]['rows'][0]['id']
    assert n.drop(a, '') == 1 and n.public() == [] and n.drop(a, '') == 0 and os.listdir(os.path.join(b.dir, a)) == []


def test_api(ctx):  # noqa: F811
    app, c, _fw = ctx
    assert c.get('/api/backups').status_code == 401 and c.get('/api/backups/x/y').status_code == 401
    login(c)
    f = app.extensions['sarah']['fleet']
    a, d = add(f, 'Büro Süd'), enc()
    h = json.loads(json.dumps(put(f, a, d)[1]))['have'][0]
    L = c.get('/api/backups').get_json()['list']
    assert L[0]['may'] == 3 and L[0]['rows'][0]['id'] == h
    r = c.get('/api/backups/%s/%s' % (a, h))
    assert r.status_code == 200 and r.data.decode() == d and 'attachment' in r.headers['Content-Disposition'] and 'config-B-ro-S-d' in r.headers['Content-Disposition']
    for bad in (a + '/' + '0' * 64, '000000000000/' + h, a + '/..%2Findex.json', '%2e%2e/' + h):
        assert c.get('/api/backups/' + bad).status_code in (403, 404), bad
    assert post(c, '/api/backups/drop', {'fw': a, 'id': '0' * 64}).status_code == 404
    assert post(c, '/api/backups/drop', {'fw': a, 'id': h}).get_json()['list'] == []
