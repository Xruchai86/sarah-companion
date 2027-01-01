# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The Main profile in the app: who may give a template, answers that are broken or hostile, one change at a time, a restart. The whole way with real
firewalls: test/t_centralmain.py; the page: e2e_main.py."""
import base64
import json
import os
import zlib

import pytest

from app import mains as M
from app import rollout as O
from app.fleet import Fleet, sha

PW, LISTS = 'freigabe-passwort', {'addr': [], 'web_block': [], 'web_allow': [], 'feed_free': [], 'feeds': []}
IFS = [{'key': 'lan', 'name': 'LAN', 'kind': 'lan', 'nets': ['192.168.1.0/24']}]
TPL = {'ifs': IFS, 'policies': [{'id': 'a', 'name': 'Boese\u202e\x07', 'src_zones': ['lan'], 'dst_zones': ['any'], 'action': 'allow'}], 'aliases': [], 'sections': [], 'zones': {'lan': {'name': 'LAN', 'members': ['lan']}}, 'addresses': {}, 'services': {},
       'profiles': {}, 'devs': {}, 'sha': 'a' * 64}
HERE = {'ifs': IFS, 'own': [], 'sections': [], 'touched': [], 'kept': [], 'zones': {}, 'aliases': {}, 'profiles': {}, 'mine': {}, 'sha': 'b' * 64}


def pack(d):
    return base64.b64encode(zlib.compress(json.dumps(d).encode())).decode()


@pytest.fixture
def z(tmp_path):
    class Z:
        def __init__(self):
            self.t = 1_800_000_000
            self.fl = Fleet(str(tmp_path), clock=lambda: self.t)
            self.ro = O.Rollout(self.fl)
            self.ma = M.Mains(self.ro)
            self.ro.password(PW)
            self.pub = self.ro.d['key']['pub']

        def add(self, name, area='own', can=('lists', 'main')):
            i = self.fl.add(name, area, 'near', 'none', '192.168.1.10', 6515)
            self.fl.d[i].update(state='active', key=sha('k' + i), t=self.t, report={'allow': {'lists': 'full', 'main': 'full'}, 'can': list(can)})
            self.say(i)
            return i

        def say(self, i, **said):
            out = self.ro.exchange(i, self.fl.d[i], dict({'pub': self.pub, 'base': 'c' * 64, 'lists': LISTS}, **said))
            return out.get('job')

        def look(self, i, d, **kw):
            q = self.say(i)['look']
            return self.say(i, look=dict({'id': q['id'], 'z': d if isinstance(d, str) else pack(d)}, **kw))

        def ready(self):
            a, b = self.add('A'), self.add('B')
            self.ma.ask(a, 'template'), self.look(a, TPL)
            self.ma.ask(b, 'here'), self.look(b, HERE)
            f = self.ma.fit(b, {'ifs': {'lan': ['lan']}})
            self.ma.check(b)
            q = self.say(b)['look']
            self.say(b, look={'id': q['id'], 'bad': []})
            return a, b, f
    return Z()


def test_only_an_own_firewall_with_the_right_gives_the_template(z):
    fam, old = z.add('Bruder', 'family'), z.add('Alt', can=('lists',))
    with pytest.raises(O.RollError, match='eigenen'):
        z.ma.ask(fam, 'template')
    with pytest.raises(O.RollError, match='zu alt'):
        z.ma.ask(old, 'template')
    with pytest.raises(O.RollError, match='zuerst ein Main-Profil'):
        z.ma.ask(fam, 'here')
    with pytest.raises(O.RollError, match='nicht verbunden'):
        z.ma.ask('gibtesnicht', 'here')


@pytest.mark.parametrize('bad', ['', 'x', pack([]), pack({}), pack(dict(TPL, ifs=[1])), pack(dict(TPL, ifs=[dict(IFS[0], kind='x')])), pack(dict(TPL, sha='x')), base64.b64encode(zlib.compress(b'0' * (9 << 20))).decode()])
def test_a_broken_answer_changes_nothing(z, bad):
    a = z.add('A')
    z.ma.ask(a, 'template')
    z.look(a, bad)
    assert z.ma.public()['main'] is None and z.ma.public()['fw'][a]['err'] == 'failed' and z.ma.public()['fw'][a]['look'] is None


def test_an_answer_nobody_asked_for_is_ignored(z):
    a = z.add('A')
    z.say(a, look={'id': 'f' * 16, 'z': pack(TPL)})
    assert z.ma.public()['main'] is None
    z.ma.ask(a, 'template')
    z.t += 400
    assert z.say(a) is None, 'a question nobody answered for five minutes is over'


def test_nonsense_inside_the_template_is_a_message_not_a_crash(z):
    a, b = z.add('A'), z.add('B')
    for t in (dict(TPL, policies=[7]), dict(TPL, zones={'lan': 3}), dict(TPL, aliases=[{}]), dict(TPL, profiles={'url': [1]}), dict(TPL, policies=[{'id': 'a', 'src_zones': 5}])):
        z.ma.ask(a, 'template'), z.look(a, t)
        z.ma.ask(b, 'here'), z.look(b, HERE)
        with pytest.raises(O.RollError, match='passen nicht zusammen'):
            z.ma.fit(b, {'ifs': {'lan': ['lan']}})


def test_release_needs_the_check_and_exactly_what_was_shown(z):
    a, b, f = z.ready()
    assert '\u202e' not in json.dumps(f, ensure_ascii=False) and '\x07' not in json.dumps(f, ensure_ascii=False)
    with pytest.raises(O.RollError, match='Vorschau'):
        z.ma.release(b, PW, 'd' * 64)
    with pytest.raises(O.WrongPassword):
        z.ma.release(b, 'falsches-passwort', f['sha'])
    z.ma.fit(b, dict(f['c'], pos='before'))
    with pytest.raises(O.RollError, match='Vorschau'):
        z.ma.release(b, PW, f['sha'])
    f = z.ma.fit(b)
    with pytest.raises(O.RollError, match='nicht geprüft'):
        z.ma.release(b, PW, f['sha'])


def test_one_change_at_a_time_and_a_restart_in_between(z):
    a, b, f = z.ready()
    z.ma.release(b, PW, f['sha'])
    with pytest.raises(O.RollError, match='läuft'):
        z.ma.release(b, PW, f['sha'])
    z.ro.edit('own', 'addr', 'add', '203.0.113.7')
    z.ro.check('own', [b])
    o = json.loads(z.ma.d['fw'][b]['job']['msg']['p'])
    assert o['do'] == 'main' and o['fw'] == b and o['base'] == 'b' * 64
    q = z.say(b)['check']
    z.say(b, checked={'id': q['id'], 'base': 'c' * 64, 'add': {'addr': ['203.0.113.7']}, 'del': {}, 'on': [], 'off': [], 'no': []})
    with pytest.raises(O.RollError, match='andere Änderung'):
        z.ro.release('own', PW, [b], b)
    with pytest.raises(O.RollError, match='noch etwas verteilt'):
        z.ro.password('ein-neues-passwort', PW)
    assert os.stat(z.ma.path).st_mode & 0o077 == 0
    again = M.Mains(z.ro)
    assert again.d == z.ma.d and again.wants(b) is False and again.busy(b), 'it was fetched already and is still open'
    jid = o['id']
    assert z.say(b, trial=jid) is None and z.ro.main.public()['fw'][b]['job']['s'] == 'trial'
    z.say(b, done={'id': jid, 's': 'ok', 'why': ''}, undo=jid)
    x = z.ro.main.public()['fw'][b]
    assert x['job']['s'] == 'ok' and x['undo'] and not x['here'], 'a new look before the next round'
    z.ro.gone(b, 'own')
    assert not z.ro.main.busy() and z.ro.main.public()['main']['name'] == 'A'


def test_undo_stays_possible_after_a_refusal(z):
    """the firewall still can, so the button stays: what counts is what the firewall says, not the last job"""
    a, b, f = z.ready()
    z.ma.release(b, PW, f['sha'])
    jid = json.loads(z.say(b)['p'])['id']
    z.say(b, done={'id': jid, 's': 'ok', 'why': ''}, undo=jid)
    for why in ('pending', 'busy'):
        z.ma.undo(b, PW)
        assert not z.ma.public()['fw'][b]['undo'], 'one at a time'
        o = json.loads(z.say(b, undo=jid)['p'])
        assert (o['do'], o['job']) == ('undo', jid)
        z.say(b, done={'id': o['id'], 's': 'refused', 'why': why}, undo=jid)
        assert z.ma.public()['fw'][b]['undo'], why
    z.ma.undo(b, PW)
    o = json.loads(z.say(b, undo=jid)['p'])
    z.say(b, done={'id': o['id'], 's': 'ok', 'why': ''}, undo=None)
    assert not z.ma.public()['fw'][b]['undo'], 'it is back: nothing left to take back'


def test_a_job_nobody_fetches_can_be_withdrawn_or_runs_out(z):
    a, b, f = z.ready()
    z.ma.release(b, PW, f['sha'])
    z.ma.cancel(b)
    assert z.say(b) is None and z.ma.public()['fw'][b]['job']['s'] == 'out'
    z.ma.release(b, PW, f['sha'])
    z.say(b)
    with pytest.raises(O.RollError, match='schon'):
        z.ma.cancel(b)
    z.t += 8 * 86400
    z.say(b)
    assert z.ma.public()['fw'][b]['job']['s'] == 'late'


def test_an_unreadable_file_is_put_aside(z):
    with open(z.ma.path, 'w') as f:
        f.write('{')
    assert M.Mains(z.ro).d == {'main': None, 'fw': {}} and os.path.exists(z.ma.path + '.defekt')
