# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Logs over the connection every firewall has to the SC Manager (fleet.py Hub, analyzer.py take): only with the key for logs and the consent of the owner,
each line kept with its firewall, nobody sees the lines of a firewall he may not see, old lines stay those of S.A.R.A.H.'s own firewall."""
import json
import socket
import ssl
import time

import duckdb
import pytest

from app.analyzer import Analyzer
from app.fleet import Fleet, Hub, sha
from app.logs import Logs
from tests.test_app import H, PW, cli, ctx, login, post  # noqa: F401
from tests.test_fleet import coupled

KEY = 'L' * 43


def iso(back=10):
    return time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(time.time() - back))


def fwline(src='192.168.1.20', back=10, rid='r1'):
    return 'S %s filterlog 1,,,%s,igc0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,%s,198.51.100.7,51000,443,0' % (iso(back), rid, src)


def alert(src='192.168.1.20', back=10):
    return 'E ' + json.dumps({'timestamp': iso(back), 'event_type': 'alert', 'src_ip': src, 'src_port': 1, 'dest_ip': '185.66.66.66', 'dest_port': 443, 'proto': 'TCP', 'alert': {'signature': 'X', 'severity': 1, 'action': 'allowed'}})


def report(fl, fid, key='K' * 40, allow=('deck_logs',), k=KEY, **more):
    return fl.call('/report', {'id': fid, 'key': key, 'report': {'host': 'fw', 'managed': 'custom', 'allow': {a: 'full' for a in allow}, 'logs': dict({'k': sha(k), 'on': True, 'queued': 3, 'dropped': 0}, **more)}})


@pytest.fixture
def hub(tmp_path):
    fl = Fleet(str(tmp_path))
    an = Analyzer(str(tmp_path), {'ANALYZER_PORT': '0'})
    fl.sink = an
    an.start()
    h = Hub(fl, 0, '127.0.0.1').start()
    a, _k = coupled(fl, 'A')
    b, _k = coupled(fl, 'B')
    yield fl, an, h, a, b
    h.stop()
    an.stop()


def dial(h):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    return c.wrap_socket(socket.create_connection(('127.0.0.1', h.port), timeout=5))


def send(h, fid, L, key=KEY):
    with dial(h) as s:
        s.sendall(b''.join(('L %s %s %s\n' % (fid, key, x)).encode() for x in L))
        time.sleep(0.2)


def until(f, sec=8):
    end = time.time() + sec
    while time.time() < end and not f():
        time.sleep(0.1)
    return f()


def n(an, table='fw', **w):
    with an.dblock:
        return an.con.execute('SELECT COUNT(*) FROM %s%s' % (table, " WHERE site = '%s'" % w['site'] if 'site' in w else '')).fetchone()[0]


def test_lines_come_over_the_connection_and_are_kept_by_firewall(hub):
    fl, an, h, a, b = hub
    st, r = report(fl, a)
    assert st == 200 and r['logs']['ca'] and 'map' in r['logs']
    report(fl, b)
    send(h, a, [fwline(), alert(), 'S %s audit Anmeldung' % iso(), fwline('192.168.1.21')])
    send(h, b, [fwline('10.0.0.9')])
    assert until(lambda: n(an) == 3)
    assert (n(an, site=a), n(an, site=b), n(an, 'eve', site=a), n(an, 'sys', site=a)) == (2, 1, 1, 1)
    L = Logs(an)
    assert {x['fw'] for x in L.search('traffic', {})['rows']} == {a, b}
    assert [x['src'] for x in L.search('traffic', {}, sites=[b])['rows']] == ['10.0.0.9']
    assert L.search('traffic', {}, sites=[])['total'] == 0
    assert L.counts(sites=[a])['traffic'] == 2 and L.counts(sites=[b])['threat'] == 0
    assert sum(x['n'] for x in L.summary('traffic', {}, sites=[a])['hist']) == 2
    assert '10.0.0.9' not in L.csv('traffic', {}, sites=[a]) and '10.0.0.9' in L.csv('traffic', {}, sites=[b])
    i = L.search('traffic', {}, sites=[b])['rows'][0]['id']
    assert L.detail('traffic', i, sites=[b])['src'] == '10.0.0.9'
    with pytest.raises(ValueError):
        L.detail('traffic', i, sites=[a])


def test_without_the_key_or_the_consent_nothing_is_taken(hub):
    fl, an, h, a, b = hub
    send(h, a, [fwline()])                                              # never reported a key
    report(fl, a)
    send(h, a, [fwline()], key='M' * 43)
    send(h, a, [fwline()], key='K' * 40)                                # the key of the coupling is not the one for logs
    send(h, b, [fwline()])                                              # a's key does not speak for b
    send(h, 'x' * 12, [fwline()])
    report(fl, a, allow=('net',))                                       # consent is gone
    send(h, a, [fwline()])
    with dial(h) as s:                                                  # something else altogether
        try:
            s.sendall(b'L\n' + b'L ' * 200000)
        except OSError:
            pass                                                        # hung up on after the first line, as it should be
    time.sleep(2.5)
    assert n(an) == 0 and an.c['refused'] >= 5
    assert 'logs' not in report(fl, a, allow=('net',))[1]
    st, _ = fl.call('/report', {'id': a, 'key': KEY, 'report': {}})     # and the one for logs opens nothing else
    assert st == 410
    assert KEY not in json.dumps(fl.public()) and sha(KEY) not in json.dumps(fl.public())


def test_a_line_for_another_firewall_or_without_the_key_in_between_is_dropped(hub):
    fl, an, h, a, b = hub
    report(fl, a)
    report(fl, b)
    with dial(h) as s:
        for x in ('L %s %s %s' % (a, KEY, fwline()), 'mitten drin', 'L %s %s %s' % (b, KEY, fwline('10.0.0.9')), 'L %s %s %s' % (a, KEY, fwline('192.168.1.22'))):
            s.sendall((x + '\n').encode())
        time.sleep(0.2)
    assert until(lambda: n(an) == 2)
    time.sleep(0.5)
    assert n(an, site=b) == 0


def test_taking_the_consent_back_ends_a_running_connection(hub, monkeypatch):
    import app.analyzer as m
    monkeypatch.setattr(m, 'ASK', 0.1)
    fl, an, h, a, _b = hub
    report(fl, a)
    with dial(h) as s:
        s.sendall(('L %s %s %s\n' % (a, KEY, fwline())).encode())
        assert until(lambda: n(an) == 1)
        fl.remove(a)
        time.sleep(0.2)
        try:
            for _ in range(5):
                s.sendall(('L %s %s %s\n' % (a, KEY, fwline())).encode())
                time.sleep(0.1)
        except OSError:
            pass
    time.sleep(2.5)
    assert n(an) == 1


def test_many_connections_of_one_firewall_do_not_shut_the_others_out(hub):
    fl, an, h, a, b = hub
    report(fl, a)
    L = []
    for _ in range(20):
        s = dial(h)
        s.sendall(('L %s %s %s\n' % (a, KEY, fwline())).encode())
        L.append(s)
    time.sleep(0.5)
    assert an.c['refused'] >= 10                                        # more than it ever needs
    assert report(fl, b)[0] == 200
    with dial(h) as s:                                                  # and the port still answers
        body = json.dumps({'id': b, 'key': 'K' * 40}).encode()
        s.sendall(b'POST /report HTTP/1.0\r\nContent-Length: %d\r\n\r\n' % len(body) + body)
        assert b' 200 ' in s.recv(4000)
    for s in L:
        s.close()


def test_the_own_firewall_of_sarah_keeps_its_old_lines(hub):
    fl, an, h, a, b = hub
    an.flush([fwline('192.168.1.5').encode()])                          # the way before 2.3: without a name
    report(fl, a)
    send(h, a, [fwline('192.168.1.6'), alert()])
    assert until(lambda: n(an, site=a) == 1)
    an.set_home(a)
    assert n(an, site='') == 2 and n(an, site=a) == 0 and n(an, 'eve', site='') == 1
    send(h, a, [fwline('192.168.1.7')])
    assert until(lambda: n(an, site='') == 3)
    assert Analyzer.read_home(an.dir) == a


def test_only_alerts_of_the_own_firewall_are_handed_to_it(hub):
    fl, an, h, a, b = hub
    an.set_home(a)
    an.flush([(b, alert('10.0.0.66').encode()), (a, alert('192.168.1.66').encode())])
    assert [x['src_ip'] for x in an.feeder.al] == ['192.168.1.66']
    assert n(an, 'eve', site=b) == 1


def test_rule_numbers_are_read_with_the_map_of_their_own_firewall(hub):
    fl, an, h, a, b = hub
    now = time.time()
    M = lambda lab: {'rules': {'K2:' + lab: 'Regel ' + lab}, 'k2': [{'t': now - 3600, 'rules': {'scdeck:5': 'K2:' + lab}}], 'now': now}      # noqa: E731
    line = 'S %s filterlog 1,5,scdeck,0,igc0,match,pass,in,4,0x0,,64,0,0,DF,6,tcp,60,10.0.0.1,10.0.0.2,1,443,0' % iso(60)
    an.flush([(a, line.encode()), (b, line.encode())])
    report(fl, a, map=M('pa'), sum='1' * 64, now=int(now))
    report(fl, b, map=M('pb'), sum='2' * 64, now=int(now))
    assert report(fl, a, sum='1' * 64)[1]['logs']['map'] == '1' * 64     # it need not be sent again
    an.k2_relabel()
    with an.dblock:
        got = dict(an.con.execute('SELECT site, rid FROM fw').fetchall())
    assert got == {a: 'K2:pa', b: 'K2:pb'}
    assert an.names[b] == {'K2:pb': 'Regel pb'}
    report(fl, a, map={'rules': {'x' * 500: 1}, 'k2': 'quatsch'}, sum='3' * 64)         # rubbish stops nothing
    an.k2_relabel()


def test_when_space_runs_out_the_loudest_firewall_gives_way(tmp_path, monkeypatch):
    an = Analyzer(str(tmp_path), {'ANALYZER_PORT': '0'})
    now = time.time()
    with an.dblock:
        an.con.execute("INSERT INTO fw (t, rid, site) SELECT ? - 20 * 86400 - i, 'r', 'aaaaaaaaaaaa' FROM range(0, 50) t(i)", [now])
        an.con.execute("INSERT INTO fw (t, rid, site) SELECT ? - 3 * 86400 - i, 'r', 'bbbbbbbbbbbb' FROM range(0, 5000) t(i)", [now])
    left = [3]
    monkeypatch.setattr(an, 'used', lambda: an.max_bytes + 1 if left.__setitem__(0, left[0] - 1) or left[0] >= 1 else 0)
    an.clean(now)
    assert n(an, site='aaaaaaaaaaaa') == 50 and n(an, site='bbbbbbbbbbbb') < 5000
    an.stop()


def test_lines_from_the_future_do_not_stay_for_ever(tmp_path):
    an = Analyzer(str(tmp_path), {'ANALYZER_PORT': '0'})
    an.flush([('aaaaaaaaaaaa', fwline(back=-90 * 86400).encode()), ('aaaaaaaaaaaa', fwline().encode())])
    an.clean()
    assert n(an) == 1
    an.stop()


def test_a_database_from_before_gets_the_column(tmp_path):
    an = Analyzer(str(tmp_path), {'ANALYZER_PORT': '0'})
    an.flush([fwline().encode(), alert().encode()])
    an.rollup(time.time() + 7200)
    an.stop()
    an.con.close()
    db = duckdb.connect(an.db_path)
    for tb in ('eve', 'fw', 'sys', 'fw_h', 'eve_h'):
        db.execute('ALTER TABLE %s DROP COLUMN site' % tb)
    db.close()
    an = Analyzer(str(tmp_path), {'ANALYZER_PORT': '0'})
    assert n(an, site='') == 1 and n(an, 'eve', site='') == 1 and n(an, 'fw_h', site='') == 1
    an.flush([fwline().encode()])
    assert n(an, site='') == 2
    an.stop()


def test_the_pages_show_only_what_somebody_may_see(ctx):  # noqa: F811
    app, c, _fw = ctx
    x = app.extensions['sarah']
    fl, an = x['fleet'], x['analyzer']
    a, _k = coupled(fl, 'Büro')
    b, _k = coupled(fl, 'Kunde')
    with fl.lock:
        fl.d[b]['area'] = 'client'
    an.flush([fwline('192.168.1.5').encode(), (a, fwline('192.168.1.6').encode()), (b, fwline('10.9.9.9').encode())])
    assert c.get('/api/logs/sources').status_code == 401
    login(c)
    s = c.get('/api/logs/sources').get_json()['sources']
    assert {(y['id'], y['name']) for y in s} >= {(a, 'Büro'), (b, 'Kunde')} and all(set(y) == {'id', 'name', 'last'} for y in s)
    assert c.get('/api/logs/traffic').get_json()['total'] == 3
    assert c.get('/api/logs/traffic?fw=' + a).get_json()['total'] == 1 and c.get('/api/logs/traffic?fw=%s,%s' % (a, b)).get_json()['total'] == 2
    assert c.get('/api/logs/traffic?fw=' + 'f' * 12).status_code == 403 and c.get("/api/logs/traffic?fw=' OR 1").status_code == 403
    assert c.get('/api/logs/counts?fw=' + b).get_json()['traffic'] == 1
    i = c.get('/api/logs/traffic?fw=' + b).get_json()['rows'][0]['id']
    assert c.get('/api/logs/traffic/entry/%s?fw=%s' % (i, b)).get_json()['src'] == '10.9.9.9' and c.get('/api/logs/traffic/entry/%s?fw=%s' % (i, a)).status_code == 400
    an.names[a] = {'K2:p': 'Web'}
    assert c.get('/api/logs/rules').get_json()['fw'][a] == {'K2:p': 'Web'}


def test_a_user_sees_the_logs_of_his_area_only(fw, tmp_path):  # noqa: F811
    from tests.test_users import Box, rights
    box = Box(fw, str(tmp_path / 'd'))
    an = box.x['analyzer']
    mine, other = box.firewall('Oma', 'family'), box.firewall('Firma', 'client')
    an.flush([fwline('192.168.1.5').encode(), (mine, fwline('10.1.1.1').encode()), (other, fwline('10.9.9.9').encode())])
    _i, c, _s = box.make('Eva', rights(family=1))
    assert [x['src'] for x in c.get('/api/logs/traffic').get_json()['rows']] == ['10.1.1.1']
    assert [x['id'] for x in c.get('/api/logs/sources').get_json()['sources']] == [mine]
    i = box.boss.get('/api/logs/traffic?fw=' + other).get_json()['rows'][0]['id']
    for path in ('traffic?fw=' + other, 'traffic?fw=home', 'traffic?fw=%s,%s' % (mine, other), 'counts?fw=' + other, 'traffic/csv?fw=' + other, 'traffic/summary?fw=home', 'traffic/entry/%s?fw=%s' % (i, other)):
        assert c.get('/api/logs/' + path).status_code == 403, path
    assert c.get('/api/logs/traffic/entry/%s' % i).status_code == 400
    assert set(c.get('/api/logs/rules').get_json()) == {'fw'}
    assert '10.9.9.9' not in c.get('/api/logs/traffic/csv').get_data(as_text=True)
    _i, n_, _s = box.make('Nix', rights())
    assert n_.get('/api/logs/traffic').status_code == 403 and n_.get('/api/logs/sources').status_code == 403
