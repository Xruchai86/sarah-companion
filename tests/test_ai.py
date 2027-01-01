# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The AI of the SC Manager's own choice (app/ai.py): choosing, falling back to the one of the firewall, comparing"""
import ast, json, os, threading, time
import pytest
from app.ai import Ai, AiError, think_mode
from app.runner import Runner
from tests.fake_ollama import FakeOllama

GOOD = {'level': 'calm', 'summary': 'Es ist alles ruhig und die Leitung ist in Ordnung.', 'findings': [], 'suggestions': []}


@pytest.fixture
def two():
    a, b = FakeOllama('qwen3.5:9b', 'gemma:4b'), FakeOllama('gpt-oss:20b')
    b.reply = lambda body: '{"von":"zuhause"}'
    yield a, b
    a.stop(), b.stop()


def job(b, limit=600):
    return {'id': '1', 'system': 's', 'user': 'u', 'limit': limit, 'model': {'url': b.url, 'model': 'gpt-oss:20b', 'think': 'low'}}


def chosen(tmp_path, a, **kw):
    ai = Ai(str(tmp_path), **kw)
    ai.set({'url': a.url, 'model': 'qwen3.5:9b', 'think': 'auto'})
    return ai


def test_without_a_choice_the_model_of_the_firewall_is_asked(tmp_path, two):
    a, b = two
    ai = Ai(str(tmp_path))
    assert len(ai.ask(job(b))) == 2 and not a.asked and len(b.asked) == 1
    assert ai.public()['home'] == {'url': b.url, 'model': 'gpt-oss:20b'} and ai.public()['on'] is False


def test_the_chosen_one_answers_and_says_who_it_was(tmp_path, two):
    a, b = two
    ai = chosen(tmp_path, a)
    reply, meta, who = ai.ask(job(b))
    assert json.loads(reply) == {'ok': True} and who == 'qwen3.5:9b' and meta['eval_count'] == 120 and not b.asked
    assert a.asked[-1]['think'] is False and a.asked[-1]['format'] == 'json' and a.asked[-1]['messages'][0]['content'] == 's'
    again = Ai(str(tmp_path))                                     # after a restart
    assert again.d['model'] == 'qwen3.5:9b' and again.d['on'] and oct(os.stat(tmp_path / 'ai.json').st_mode)[-3:] == '600'


@pytest.mark.parametrize('how', ['gone', 'error', 'nojson'])
def test_falls_back(tmp_path, two, how):
    a, b = two
    ai = chosen(tmp_path, a)
    if how == 'gone':
        a.stop()
        a.stop = lambda: None
    elif how == 'error':
        a.status = 500
    else:
        a.reply = lambda body: 'Hier ist deine Antwort.'
    out = ai.ask(job(b))
    assert out[0] == '{"von":"zuhause"}' and len(out) == 2 and len(b.asked) == 1
    c = ai.public()['c']
    assert c['fell'] == 1 and c['why'] and c['last'] == 'gpt-oss:20b'
    if how == 'error':                                            # and back again when it works
        a.status = 200
        assert ai.ask(job(b))[2] == 'qwen3.5:9b' and ai.public()['c']['why'] == ''


def test_the_time_is_shared(tmp_path, two):
    a, b = two
    seen = []
    ai = chosen(tmp_path, a)

    def ask(q):
        seen.append((q['model']['model'], q['limit']))
        if len(seen) == 1:
            raise RuntimeError('keine vollständige Antwort')
        return '{"x":1}', {}
    ai._ask = ask
    ai.ask(job(b, 600))
    assert seen[0] == ('qwen3.5:9b', 300) and seen[1][0] == 'gpt-oss:20b' and 290 <= seen[1][1] <= 600


def test_what_cannot_be_chosen(tmp_path, two):
    a, _b = two
    ai = Ai(str(tmp_path))
    for d, word in (({'url': '', 'model': 'x'}, 'Adresse'), ({'url': 'http://8.8.8.8:11434', 'model': 'x'}, 'deiner Netze'), ({'url': 'http://127.0.0.1:11434/../x', 'model': 'x'}, 'Adresse'), ({'url': 'http://u:p@127.0.0.1', 'model': 'x'}, 'Adresse'),
                    ({'url': a.url, 'model': 'fehlt:1b'}, 'nicht geladen'), ({'url': a.url, 'model': 'a b;c'}, 'Wähle'), ({'url': a.url, 'model': 'gemma:4b', 'think': 'viel'}, 'Ungültig'), ({'way': 'abc', 'model': 'x'}, 'Weg')):
        with pytest.raises(AiError, match=word):
            ai.set(d)
    a.reply = lambda body: 'kein JSON'
    with pytest.raises(AiError, match='Format'):
        ai.set({'url': a.url, 'model': 'gemma:4b'})
    assert ai.public()['on'] is False


def test_through_a_way(tmp_path, two):
    a, b = two

    class Ways:
        at = '127.0.0.1:%d' % a.port

        def entry(self, wid):
            return self.at if wid == 'w1' else ''
    W = Ways()
    ai = Ai(str(tmp_path), W)
    ai.set({'way': 'w1', 'model': 'qwen3.5:9b'})
    assert ai.ask(job(b))[2] == 'qwen3.5:9b' and ai.public()['way'] == 'w1'
    W.at = ''                                                     # somebody closed it
    assert len(ai.ask(job(b))) == 2 and 'nicht auf allen' in ai.public()['c']['why']


def test_thinking():
    assert think_mode('gpt-oss:20b', 'auto') == 'low' and think_mode('gpt-oss:20b', 'off') == 'low' and think_mode('qwen3.5:9b', 'auto') is False and think_mode('qwen3.5:4b', 'high') is True and think_mode('gemma:4b', 'high') is None


def test_the_runner_names_the_model(two):
    a, b = two

    class Opn:
        said = []

        def command(self, do, data=None):
            if do == 'job':
                return {'job': dict(job(b), kind='analyze')}
            self.said.append(json.loads(data))
            return {'done': True}
    o = Opn()
    Runner(lambda j: ('{}', {}, 'qwen3.5:9b')).step(o)
    Runner(lambda j: ('{}', {})).step(o)
    assert o.said[0]['model'] == 'qwen3.5:9b' and 'model' not in o.said[1]


def test_the_judge():
    C = {c['n']: c for c in Ai.cases()['cases']}
    calm, bad, dns = C['Alles ruhig'], C['Schadsoftware auf einem Gerät'], C['Ein Gerät umgeht den DNS-Schutz']
    J = lambda c, **kw: Ai.judge(c, json.dumps(dict(GOOD, **kw), ensure_ascii=False))      # noqa: E731
    assert J(calm) == {'json': True, 'level': True, 'german': True, 'true': True}
    assert Ai.judge(calm, 'Alles gut.')['json'] is False and J(calm, level='ruhig')['json'] is False
    assert J(bad)['level'] is False and J(bad, level='alert')['level'] is True
    assert J(bad, level='alert', summary='DEV-3 spricht mit EXT-2 auf Port 4444 und das ist nicht geblockt.')['true'] is True
    assert J(bad, level='alert', summary='DEV-33 spricht mit EXT-2 und das ist nicht gut.')['true'] is False
    assert J(dns, level='watch', summary='Das Gerät hat 9999 Anfragen gestellt und ist auffällig.')['true'] is False
    assert J(calm, summary='Everything is quiet and no action is needed at this time.')['german'] is False


def test_the_comparison(tmp_path, two):
    a, b = two
    ai = chosen(tmp_path, a)
    ai.ask(job(b))
    a.stop()
    a.stop = lambda: None
    c = FakeOllama('qwen3.5:9b')
    c.reply = lambda body: json.dumps(GOOD) if 'HOST-3' not in body['messages'][1]['content'] else 'Alarm!'
    b.reply = lambda body: json.dumps(GOOD)
    ai.d['url'] = c.url
    ai.probe(['qwen3.5:9b', 'fehlt;'], True)
    end = time.time() + 15
    while ai.run and time.time() < end:
        time.sleep(.02)
    rows = ai.public()['probe']['rows']
    assert [(r['model'], r['home'], r['n'], r['json'], r['level']) for r in rows] == [('qwen3.5:9b', False, 5, 4, 3), ('gpt-oss:20b', True, 5, 5, 3)] and rows[0]['tps'] == 30.0
    assert 'http' not in json.dumps(rows)
    c.hold, n = threading.Event(), len(c.asked)
    ai.probe(['qwen3.5:9b'])
    with pytest.raises(AiError, match='läuft schon'):
        ai.probe(['qwen3.5:9b'])
    while len(c.asked) == n and time.time() < end:
        time.sleep(.02)
    ai.stop()
    c.hold.set()
    while ai.run and time.time() < end:
        time.sleep(.02)
    assert not ai.run and ai.public()['probe']['rows'][0]['n'] == 1
    ai.probe(['qwen3.5:9b'])                                      # stopped at once: the last result stays
    ai.run and ai.run.update(stop=True)
    while ai.run and time.time() < end:
        time.sleep(.02)
    assert ai.public()['probe']['rows']
    c.stop()
    ai.probe(['qwen3.5:9b'])
    while ai.run and time.time() < end:
        time.sleep(.02)
    assert ai.public()['probe']['rows'][0]['n'] == 0 and 'keine Verbindung' in ai.public()['probe']['rows'][0]['err']


def test_the_instructions_are_those_of_the_firewall():
    src = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), 'plugin/opn/scripts/scdeck/sarah.py')
    if not os.path.exists(src):
        pytest.skip('only the app is here')
    with open(src, encoding='utf-8') as f:
        T = [n for n in ast.parse(f.read()).body if isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', '') == 'SYSTEM']
    assert ast.literal_eval(T[0].value) == Ai.cases()['system']
