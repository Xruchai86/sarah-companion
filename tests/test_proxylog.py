# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""1.9.0: the logs of the firewall's proxy (P <conn.log line>) and nDPI sensor (N <flows.log line>) in the Monitor. The lines have the shape
k2decrypt.py / k2connlog.FlowLog of os-scdeck 2.0.29 write. Connections, refused requests and virus finds become rows of their own, hourly values
keep application and policy, a data base of 1.8.x is taken over, broken lines are counted and never stop a batch, and the firewall is only told
"no alerts" while Suricata's lines really come here."""
import json
import re
import time

import duckdb
import pytest

from app import analyzer as A, proxylog
from app.analyzer import Analyzer
from app.logs import BadQuery, Logs

NOW = time.time()


def conn(ago=60, **x):
    d = {'event': 'conn', 'src': '192.168.1.20', 'sport': 50001, 'dst': '198.51.100.7', 'dport': 443, 'sni': 'www.example.org', 'alpn': ['h2'], 'ech': False,
         'ja4': 't13d1516h2_a_b', 'client': 'browser', 'action': 'decrypt', 'reason': 'rule:standard', 'policy': 'pweb', 'tls_up': 'TLSv1.3', 'tls_client': 'TLSv1.3',
         'up': 900, 'down': 51000, 'secs': 1.2, 'http': [], 'ts': round(NOW - ago, 3)}
    d.update(x)
    return b'P ' + json.dumps({k: v for k, v in d.items() if v is not None}, sort_keys=True).encode()


def flow(ago=50, **x):
    d = {'ts': round(NOW - ago, 1), 'dev': 'igc1', 'proto': 'udp', 'src': '192.168.1.30', 'sport': 40000, 'dst': '203.0.113.5', 'dport': 3478, 'app': 'whatsapp',
         'how': 'ndpi', 'ndpi': 'WhatsAppCall', 'policy': 'pchat', 'action': 'allow'}
    d.update(x)
    return b'N ' + json.dumps(d).encode()


@pytest.fixture
def an(tmp_path):
    a = Analyzer(str(tmp_path), {'ANALYZER_PORT': '0'}, default_allow='127.0.0.1')
    yield a
    a.stop()


INFECTED = {'proto': 'http/1.1', 'method': 'GET', 'host': 'files.example', 'path': '/eicar.com', 'verdict': 'infected', 'virus': 'Eicar-Test-Signature', 'size': 68, 'action': 'block'}


def test_connections_flows_requests_and_finds(an):
    L = Logs(an)
    an.flush([conn(), conn(40, action='block', reason='policy:default', policy='default', sni='bad.example', dport=8443),
              conn(35, http=[INFECTED, {'host': 'www.example.org', 'path': '/ok', 'verdict': 'clean'},
                             {'host': 'ads.example', 'path': '/x', 'verdict': 'request_blocked', 'reason': 'category', 'categories': ['werbung']},
                             {'host': 'big.example', 'path': '/iso', 'verdict': 'oversize', 'action': 'pass'}]),
              flow(), flow(45, app='', action='deny', policy='pchat')])
    ap = L.search('app', {})
    assert ap['proxy'] is True and ap['total'] == 3 + 2 + 2, 'three connections, two refused/unchecked requests, two flows'
    by = {(r['type'], r['host'] or r['app'] or ''): r for r in ap['rows']}
    c = by[('proxy', 'www.example.org')]
    assert (c['action'], c['rid'], c['reason'], c['ja4'], c['version'], c['proto']) == ('pass', 'K2:pweb', 'entschlüsselt geprüft', 't13d1516h2_a_b', 'TLS 1.3', 'tcp')
    b = by[('proxy', 'bad.example')]
    assert (b['action'], b['rid'], b['reason']) == ('block', 'default', 'keine Richtlinie erlaubt diese Verbindung')
    assert (by[('web', 'ads.example')]['action'], by[('web', 'ads.example')]['reason']) == ('block', 'URL-Filter: werbung')
    assert (by[('web', 'big.example')]['action'], by[('web', 'big.example')]['reason']) == ('pass', 'zu groß für die Virenprüfung')
    assert by[('ndpi', 'whatsapp')]['rid'] == 'K2:pchat' and by[('ndpi', 'whatsapp')]['action'] == 'pass'
    assert by[('ndpi', '')]['reason'] == 'Anwendung nicht erkannt, sicher gesperrt' and by[('ndpi', '')]['action'] == 'block'
    th = L.search('threat', {})
    assert th['total'] == 1 and th['rows'][0]['sig'] == 'Virenfund: Eicar-Test-Signature' and th['rows'][0]['sev'] == 1 and th['rows'][0]['host'] == 'files.example'
    assert 'proxy' not in th
    assert json.loads(L.detail('threat', th['rows'][0]['id'])['raw'])['virus'] == 'Eicar-Test-Signature'
    st = an.status()
    assert st['proxy']['rows'] == 8 and st['proxy']['last'] >= NOW - 60 and st['counters']['bad'] == 0


def test_a_request_on_an_open_connection_counts_once(an):
    an.flush([conn(event='request', http=[INFECTED])])
    L = Logs(an)
    assert L.search('app', {})['total'] == 0 and L.search('threat', {})['total'] == 1, 'the connection itself comes with its own line at its end'


def test_failures_are_not_blocks():
    assert proxylog.proxy_rows(conn(action='decrypt_failed', reason='client:alert')[2:])[0]['action'] == 'failed'
    r = proxylog.proxy_rows(conn(action='block', error='connect:TimeoutError')[2:])[0]
    assert r['action'] == 'failed' and r['reason'] == 'Server nicht erreichbar'


def test_notes_of_the_proxy_are_ignored_and_broken_lines_counted(an):
    an.flush([b'P {"event":"conf_reload","ts":1}', b'P {"event":"no_orig","src":"1.2.3.4","ts":2}', b'P {cut off', b'N []', b'P {"event":"conn"}', b'N {"ts":true}',
              conn(sport='x', dport=99999999, policy={'a': 1}, http='x', categories='x'), b'E {"event_type":"alert","timestamp":"2026-12-23T10:00:00+0000","alert":{"signature":"X"}}'])
    assert an.c['bad'] == 4 and an.con.execute('SELECT type, sport, dport, pol FROM eve ORDER BY type').fetchall() == [('alert', None, None, None), ('proxy', None, None, None)]


def test_filters_and_tops(an):
    L = Logs(an)
    an.flush([conn(i + 1) for i in range(5)] + [conn(9, action='block', reason='policy:deny', policy='pno', sni='no.example'), flow()])
    assert L.search('app', {'rid': 'K2:pno'})['total'] == 1 and L.search('app', {'app': 'whatsapp'})['total'] == 1
    assert L.search('app', {'action': 'block'})['rows'][0]['host'] == 'no.example' and L.search('app', {'type': '!ndpi'})['total'] == 6
    assert L.search('app', {'q': 'whats'})['total'] == 1
    top = L.summary('app', {})['top']
    assert top['host'][0] == {'v': 'www.example.org', 'n': 5} and {'v': 'K2:pno', 'n': 1} in top['rid'] and top['app'] == [{'v': 'whatsapp', 'n': 1}]
    assert {x['v']: x['n'] for x in top['action']} == {'pass': 6, 'block': 1}
    with pytest.raises(BadQuery):
        L.search('app', {'app': "x' OR 1=1"})
    with pytest.raises(BadQuery):
        L.search('system', {'app': 'x'})
    assert L.csv('app', {}).splitlines()[0].count(';') == len(L.search('app', {})['cols']) - 1


def test_hourly_values_keep_application_and_policy(an):
    L = Logs(an)
    an.flush([conn(3 * 86400 + i) for i in range(4)] + [flow(3 * 86400)])
    an.rollup()
    an.con.execute('DELETE FROM eve')
    s = L.summary('app', {'from': NOW - 7 * 86400})
    assert s['hourly'] and s['top']['app'] == [{'v': 'whatsapp', 'n': 1}] and {'v': 'K2:pweb', 'n': 4} in s['top']['rid']
    assert sum(h['n'] for h in s['hist']) == 5


def test_a_data_base_of_1_8_is_taken_over(tmp_path):
    """the tables exactly as 1.8.5 / 1.8.6 made them, with rows in both"""
    d = tmp_path / 'analyzer'
    d.mkdir()
    con = duckdb.connect(str(d / 'logs.duckdb'))
    con.execute('CREATE TABLE eve (t DOUBLE, type VARCHAR, src VARCHAR, sport INTEGER, dst VARCHAR, dport INTEGER, proto VARCHAR, host VARCHAR, sig VARCHAR, sev TINYINT, '
                'action VARCHAR, raw JSON, cat VARCHAR, sid BIGINT, tls_ver VARCHAR, ja4 VARCHAR, url VARCHAR, agent VARCHAR)')
    con.execute('CREATE TABLE eve_h (h DOUBLE, type VARCHAR, src VARCHAR, dst VARCHAR, dport INTEGER, host VARCHAR, sig VARCHAR, sev TINYINT, action VARCHAR, cat VARCHAR, n BIGINT)')
    con.execute("INSERT INTO eve VALUES (?, 'tls', '192.168.1.20', 1, '198.51.100.7', 443, 'TCP', 'old.example', NULL, NULL, NULL, NULL, NULL, NULL, 'TLS 1.2', 'j', NULL, NULL)", [NOW - 4000])
    con.execute("INSERT INTO eve_h VALUES (?, 'tls', '192.168.1.20', '198.51.100.7', 443, 'old.example', NULL, NULL, NULL, NULL, 7)", [int(NOW // 3600) * 3600 - 5 * 86400])
    con.close()
    for _ in range(2):                                                    # the second start changes nothing
        a = Analyzer(str(tmp_path), {'ANALYZER_PORT': '0'})
        L = Logs(a)
        r = L.search('app', {})
        assert r['total'] == 1 and r['rows'][0]['version'] == 'TLS 1.2' and r['proxy'] is False, 'the app says that the logs of proxy and nDPI are missing'
        assert sum(h['n'] for h in L.summary('app', {'from': NOW - 9 * 86400})['hist']) == 8
        a.stop()
        a.con.close()
    a = Analyzer(str(tmp_path), {'ANALYZER_PORT': '0'})
    a.flush([conn(3700)])
    a.rollup()
    assert sum(h['n'] for h in Logs(a).summary('app', {'from': NOW - 9 * 86400})['hist']) == 9
    a.stop()


def test_lines_from_outside_get_their_policy_too(an):
    """1.8.x only knew 'scdeck:<n>'; the allows from outside log as 'scdeck-in:<n>' (os-scdeck 1.89.10+) and kept their number for ever"""
    t = NOW - 600
    iso = time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(t))
    an.flush([('S %s filterlog 1,%d,%s,0,igc0,match,pass,in,4,0x0,,64,0,0,DF,6,tcp,60,203.0.113.9,192.168.1.5,51000,443,0' % (iso, n, anchor)).encode()
              for n, anchor in ((3, 'scdeck-in'), (3, 'scdeck'), (3, 'scdeckxin'))])
    an.k2source = lambda: {'now': NOW, 'k2': [{'t': t - 60, 'rules': {'scdeck-in:3': 'K2:pin', 'scdeck:3': 'K2:pout', 'scdeckxin:3': 'K2:no'}}]}
    an.con.execute("DELETE FROM fw WHERE rid = 'scdeck:3'")
    assert an.k2_relabel() == 1, 'asked although only a line from outside waits'
    assert {r[0] for r in an.con.execute('SELECT rid FROM fw').fetchall()} == {'K2:pin', 'scdeckxin:3'}


class Stop:
    """lets Feeder.run make one round"""
    n = 0

    def wait(self, _s):
        self.n += 1
        return self.n > 1


@pytest.mark.parametrize('lines,sent', [([b'E {"event_type":"alert"}'], 1), ([b'S 2026-12-23T10:00:00+00:00 audit x'], 0), ([conn()], 0)])
def test_without_suricatas_lines_nothing_is_delivered(an, lines, sent):
    """a delivery without alerts means "there were none": with only other logs sent, the firewall must read eve.json itself"""
    class Fw:
        calls = 0

        def command(self, *_a):
            self.calls += 1
            return {'ok': True}
    for x in lines:
        an.put(x, '127.0.0.1')
    fw = Fw()
    an.feeder.run(fw, an, Stop())
    assert fw.calls == sent


def test_a_restart_knows_when_suricatas_lines_came_last(tmp_path):
    a = Analyzer(str(tmp_path), {'ANALYZER_PORT': '0'})
    a.flush([b'E ' + json.dumps({'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S+0000', time.gmtime(NOW - 500)), 'event_type': 'alert'}).encode(), conn(5)])
    a.con.close()
    b = Analyzer(str(tmp_path), {'ANALYZER_PORT': '0'})
    assert abs(b.c['last_eve'] - (NOW - 500)) < 2
    b.stop()


def test_words_of_the_app_cover_every_type_and_verdict():
    js = open(A.__file__.replace('\\', '/').rsplit('/', 1)[0] + '/static/app.js', encoding='utf-8').read()
    for t in proxylog.TYPES:
        assert re.search(r'LTYPE = \{[^}]*\b%s:' % t, js), t
    for v in proxylog.BARE:
        assert re.search(r'LBUILTIN = \{[^}]*"?%s"?:' % v, js), v


def test_a_burst_goes_in_as_one_batch_and_unchanged(an, monkeypatch):
    """regression (23.12.2026): executemany wrote at most 380 rows a second and kept the views waiting; now rows go in through a file"""
    odd = 'a"b\\c\'d\u00e4\u20ac\U0001f600;--\n\tx'
    now = time.time()
    rows = [{'t': now, 'type': 'proxy', 'src': '192.168.1.%d' % (i % 250), 'sport': i, 'app': odd, 'reason': None} for i in range(4000)]
    rows.append({'t': now, 'type': 'proxy', 'sport': 9999, 'app': 'x\0y\ud800z'})        # neither may cost the batch
    monkeypatch.setattr(A.proxylog, 'proxy_rows', lambda line: rows)
    fw = [b'S %s filterlog 5,,,scdeck:1,igb0,match,pass,in,4,0x0,,64,1,0,DF,6,tcp,60,10.0.0.1,10.0.0.2,%d,443,0,S,1,,1,,' %
          (time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(now)).encode(), 1024 + i) for i in range(4000)]
    sy = [('S %s sshd %s' % (time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(now)), 'M\u00fcller "x" \\n')).encode()]
    start = time.time()
    an.flush([b'P {}'] + fw + sy)
    assert time.time() - start < 5
    q = lambda s: an.con.execute(s).fetchall()
    assert q("SELECT COUNT(*), COUNT(DISTINCT sport) FROM eve WHERE type = 'proxy'") == [(4001, 4001)]
    assert q("SELECT DISTINCT app, reason FROM eve WHERE sport < 4000") == [(odd, None)]
    assert q("SELECT app FROM eve WHERE sport = 9999") == [('xy?z',)]
    assert q("SELECT COUNT(*), COUNT(DISTINCT sport), MIN(src), MAX(dport) FROM fw") == [(4000, 4000, '10.0.0.1', 443)]
    assert abs(q("SELECT MAX(t) FROM fw")[0][0] - now) < 1.1
    assert [r[0] for r in q('SELECT msg FROM sys')] == ['M\u00fcller "x" \\n']
    assert an.c['bad'] == 0 and an.c['written'] == 8002


def test_lines_that_come_late_reach_the_hourly_values(an):
    """regression (23.12.2026): an hour was condensed once; what came after it (disk buffer, first delivery of the proxy's log: up to
    seven days) was in the table, but not in the course and the top lists"""
    now = time.time()
    fw = lambda ago: ('S %s filterlog 5,,,scdeck:1,igb0,match,pass,in,4,0x0,,64,1,0,DF,6,tcp,60,10.0.0.1,10.0.0.2,1024,443,0,S,1,,1,,' %
                      time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(now - ago))).encode()
    q = lambda s: an.con.execute(s).fetchone()[0]
    an.flush([conn(4 * 86400), conn(7200), fw(4 * 86400), fw(7200)])
    an.rollup()
    first = q("SELECT SUM(n) FROM eve_h")
    an.con.execute("DELETE FROM eve WHERE t < %f" % (now - 3 * 86400))                 # hours whose rows are gone keep their values
    an.flush([conn(3 * 86400, sport=i + 1) for i in range(50)] + [flow(2 * 86400), conn(4 * 86400), fw(3 * 86400), conn(0)])
    an.rollup()
    an.rollup()
    assert first == 2 and q("SELECT SUM(n) FROM eve_h") == 2 + 52 and q("SELECT SUM(n) FROM fw_h") == 3
    r = Logs(an).search('app', {'from': now - 7 * 86400, 'to': now + 1})
    assert r['total'] == q("SELECT COUNT(*) FROM eve") == 54


def test_office_macros_and_verdicts_of_a_newer_firewall(an):
    """a macro is a notice of its own, not a virus find; an unknown verdict is shown by its name and never costs the connection"""
    f = lambda **x: dict({'host': 'files.example', 'path': '/a.docm'}, **x)
    an.flush([conn(http=[f(verdict='macro', action='pass', signature='office:macro'), f(verdict='macro', action='block'), f(verdict='neuart', action='block'),
                         f(verdict='ohne_aktion'), {'proto': 'h2', 'verdict': 'response_blocked', 'action': 'block', 'reason': 'app_policy_changed'}, f(verdict='clean', action='pass'), f(verdict=['x'], action='block'), f(verdict=None), 'x'])])
    rows = [(r['action'], r['reason']) for r in Logs(an).search('app', {})['rows'] if r['type'] == 'web']
    assert sorted(rows) == [('block', 'Meldung der Prüfung: neuart'), ('block', 'Office-Datei mit Makros'), ('block', 'Richtlinie geändert, laufende Antwort beendet'),
                            ('pass', 'Office-Datei mit Makros')]
    assert Logs(an).search('threat', {})['total'] == 0 and an.c['bad'] == 0
    assert an.con.execute("SELECT COUNT(*) FROM eve WHERE type = 'proxy'").fetchone() == (1,)
