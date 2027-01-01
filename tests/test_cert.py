# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The own certificate (app/cert.py): names, the Cloudflare calls, settings that only replace the old ones when they worked, renewal, failures and what
the page gets to see. The ACME conversation itself is tested against Pebble in tests/e2e_cert.py."""
import json, os, stat, time
import pytest
from app import cert as C
from tests.fake_cloudflare import FakeCloudflare, TOKEN, ZONE
from tests.test_tls import pem_pair

NAME = 'manager.heim.example'


def wait(c):
    for _ in range(200):
        if not c.busy:
            return
        time.sleep(.02)
    raise AssertionError('still busy')


class Box:
    """a Cert with a clock and an issuer that can be told to fail"""

    def __init__(self, folder):
        self.t, self.runs, self.fail, self.said, self.when, self.days = time.time(), [], None, [], None, 90
        self.c = C.Cert(str(folder), None, lambda a, b: self.said.append((a, b)), lambda: self.t, self.issue, lambda d, chain: (self.when, self.t + 3600))

    def issue(self, folder, names, token, test, step, w):
        self.runs.append((names, token, test))
        step('x')
        if self.fail:
            raise self.fail
        return pem_pair(names[0], days=self.days)


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def test_names():
    assert C.clean_names(' Manager.Heim.example., b.heim.example\nmanager.heim.example') == [NAME, 'b.heim.example']
    assert C.clean_names('tür.heim.example') == ['xn--tr-xka.heim.example']
    for bad in ('', '*.heim.example', 'fw.local', 'heim', '192.168.1.1', 'a b/c.de', 'x' * 64 + '.de', ' '.join('a%d.de' % i for i in range(6)), 'a.de"><b>.de'):
        with pytest.raises(C.CertError):
            C.clean_names(bad)


def test_cloudflare(monkeypatch):
    f = FakeCloudflare()
    c = C.Cloudflare(TOKEN, f.url)
    rec = c.add(NAME, 'abc')
    assert rec[0] == ZONE and [(r['type'], r['name'], r['content'], r['ttl']) for r in f.records.values()] == [('TXT', '_acme-challenge.' + NAME, 'abc', 60)]
    assert [x[2].get('name') for x in f.calls if x[1] == '/zones'] == [NAME, 'heim.example'], 'the longest zone first, never the ending alone'
    assert c.add(NAME, 'abc') == rec, 'left over from a run that was cut off: used again, so that it is cleaned up'
    c.drop(rec)
    assert not f.records
    for token, mode, name, words in (('x' * 40, '', NAME, 'nimmt dieses Token nicht an'), (TOKEN, 'read', NAME, 'keine Einträge anlegen'), (TOKEN, '', 'a.fremd.example', 'nicht sehen'), (TOKEN, 'down', NAME, 'antwortet gerade nicht richtig')):
        f.mode = mode
        with pytest.raises(C.CertError, match=words) as e:
            C.Cloudflare(token, f.url).add(name, 'v')
        assert token not in str(e.value)
    with pytest.raises(C.CertError, match='nicht erreichbar'):
        C.Cloudflare(TOKEN, 'http://127.0.0.1:9').zone(NAME)


def test_first_a_test_then_the_real_one(box):
    c = box.c
    for a in ((NAME, '', True), (NAME, 'kurz', True), (NAME, TOKEN, False), ('fw.lan', TOKEN, True)):
        with pytest.raises(C.CertError):
            c.start(*a)
    assert not box.runs and not c.public()['on']
    c.start(NAME, TOKEN, True)
    wait(c)
    assert [r[2] for r in box.runs] == [True, False] and c.public()['on'] and c.public()['names'] == [NAME] and not c.public()['error']
    assert TOKEN not in json.dumps(c.public()) and c.public()['token'] is True
    for p in (c.path,) + c.pair():
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert C.Cert(os.path.dirname(c.path)).public()['names'] == [NAME], 'known after a restart'


def test_wrong_settings_leave_the_working_ones_alone(box):
    c = box.c
    c.start(NAME, TOKEN, True); wait(c)
    old = open(c.pair()[0]).read()
    box.fail = C.CertError('geht nicht')
    c.start('neu.heim.example', 'y' * 40, True); wait(c)
    assert c.public()['error'] == 'geht nicht' and c.d['names'] == [NAME] and c.d['token'] == TOKEN and open(c.pair()[0]).read() == old
    assert 'fail' not in c.d, 'a try by hand does not start the clock of the renewals'
    box.fail = None
    c.start('neu.heim.example', '', True); wait(c)
    assert box.runs[-1] == (['neu.heim.example'], 'y' * 40, False), 'an empty field: the token of the last try'


def test_a_proof_that_was_too_early_is_tried_once_more(box):
    x = C.CertError('zu früh'); x.again = True
    box.fail = x
    box.c.start(NAME, TOKEN, True); wait(box.c)
    assert len(box.runs) == 2 and box.c.public()['error'] == 'zu früh'
    box.fail, box.runs = C.CertError('falsch'), []
    box.c.start(NAME, TOKEN, True); wait(box.c)
    assert len(box.runs) == 1


def test_renewal(box):
    c = box.c
    c.start(NAME, TOKEN, True); wait(c)
    box.runs.clear()
    assert not c.tick() and abs(c.public()['renew'] - (box.t + 90 * 86400 - 91 / 3 * 86400)) < 86400, 'without word from the server: a third of the lifetime before the end'
    with pytest.raises(C.CertError, match='erst heute'):
        c.now()
    box.t += 2 * 86400
    box.when = box.t + 5 * 86400
    assert not c.tick() and c.public()['renew'] == int(box.when), 'the server says when'
    box.t += 6 * 86400
    box.when = box.t - 86400
    assert c.tick()
    wait(c)
    assert box.runs == [([NAME], TOKEN, False)] and not c.tick(), 'the old answer of the server does not start another one at once'


def test_a_failing_renewal_is_repeated_and_told(box):
    c = box.c
    box.days = 20
    c.start(NAME, TOKEN, True); wait(c)
    box.runs.clear()
    box.when, box.fail = box.t - 5, C.CertError('Cloudflare sagt nein')
    assert not c.tick(), 'the server says "now" right after a new one: wait a day'
    box.t += 86401
    c.d['ask'] = 0
    assert c.tick(); wait(c)
    gaps = []
    for _ in range(4):
        n = c.d['fail']['next']
        gaps.append(n - int(box.t))
        assert not c.tick(), 'not before its time'
        box.t = n + 1
        assert c.tick(); wait(c)
    assert gaps == [3600, 6 * 3600, 24 * 3600, 24 * 3600] and c.public()['error'] == 'Cloudflare sagt nein' and c.public()['again']
    assert not box.said, 'more than 14 days left: only the page says it'
    box.t += 5 * 86400
    c.d['fail']['next'] = int(box.t) + 60
    c.tick(); c.tick()
    assert len(box.said) == 1 and 'noch' in box.said[0][1], 'once a day'
    box.fail = None
    c.now(); wait(c)
    assert not c.public()['error'] and 'fail' not in c.d


def test_off_and_broken_settings(box, tmp_path):
    c = box.c
    c.start(NAME, TOKEN, True); wait(c)
    c.off()
    assert not os.path.exists(c.path) and not any(map(os.path.exists, c.pair())) and c.public()['on'] is False and not c.public()['token']
    open(c.path, 'w').write('{kaputt')
    n = C.Cert(str(tmp_path))
    assert not n.public()['on'] and 'nicht lesbar' in n.public()['error'] and not n.tick()


def test_only_the_owner_and_only_with_the_password(tmp_path, monkeypatch):
    from app.main import create_app
    from tests.fake_opn import FakeOpn
    fw = FakeOpn()
    app = create_app({'UI_PASSWORD': 'ein-langes-passwort', 'OPNSENSE_URL': fw.url, 'OPNSENSE_KEY': fw.key, 'OPNSENSE_SECRET': fw.secret, 'DATA_DIR': str(tmp_path), 'HUB_PORT': '0'}, start_poller=False)
    c = app.extensions['sarah']['cert']
    c.issue = lambda *a: pem_pair(NAME)
    told = []
    monkeypatch.setattr(app.extensions['sarah']['pusher'], 'send', told.append)
    c.notify('Zertifikat', 'Erneuern ging nicht')                   # the real way of the app, not the one of the other tests
    assert told and told[0]['kind'] == 'cert' and told[0]['level'] == 'alert' and told[0]['tab'] == 'cert'
    H = {'X-Requested-With': 'sarah'}
    w = app.test_client()
    assert w.get('/api/cert', headers=H).status_code == 401 and w.post('/api/cert/start', headers=H, json={}).status_code == 401
    assert w.post('/api/login', headers=H, json={'password': 'ein-langes-passwort'}).status_code == 200
    o = {'names': NAME, 'token': TOKEN, 'agree': True}
    assert w.post('/api/cert/start', headers=H, json=o).status_code in (400, 401, 403) and not c.d
    r = w.post('/api/cert/start', headers=H, json=dict(o, password='ein-langes-passwort'))
    assert r.status_code == 200 and TOKEN not in r.text
    wait(c)
    r = w.get('/api/cert', headers=H)
    assert r.get_json()['on'] and TOKEN not in r.text and TOKEN not in w.get('/api/protokoll', headers=H).text and 'Zertifikat' in w.get('/api/protokoll', headers=H).text
    assert w.post('/api/cert/off', headers=H, json={'password': 'x'}).status_code != 200 and c.d
    assert w.post('/api/cert/nix', headers=H, json={}).status_code == 404
