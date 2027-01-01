# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The AI of the SC Manager's own choice: S.A.R.A.H.'s questions (runner.py) go to this model first. It can stand at another site, behind a way through
the tunnel (ways.py), or anywhere in the networks here.

  fallback   the model set up on the firewall stays what it is. Is the chosen one away, too slow, or answers without the JSON object asked for, the
             same question goes there, inside the time the firewall gives for it
  model      any model the Ollama there has; the list comes from it
  quick      a second, smaller model for the first look at a case (cases.py). Only when that look finds something, or the rules already gave the case a
             high value, the chosen model is asked for the closer one. One after the other. With `both` off the two share the memory: each is
             unloaded after its answer. Fails the small one, the chosen one does the first look as well
  probe      five made-up situations with a known right answer (probe.json, the firewall's own instructions): how often a model gives a usable
             answer, the right level, German text, no name and no number that is not in the question. So models can be compared on the owner's own
             computers. Nothing of the real network is in it"""
import json
import logging
import os
import re
import threading
import time

from .runner import ask_ollama, get_json, host_is_private

log = logging.getLogger('sarah.ai')
RE_MODEL = re.compile(r'[A-Za-z0-9._:/\-]{1,80}')                # as in sarah.py of the plugin
THINK = ('auto', 'off', 'low', 'medium', 'high')
OUT = {'medium': 1600, 'high': 2600}                              # tokens for an answer when the model thinks first (sarah.THINK_TOKENS)
GERMAN = re.compile(r'\b(der|die|das|und|nicht|ist|ein|eine|keine|wurde|auf|mit|für|von|sind|dein|du)\b', re.I)
CHECK, LEFT = 8, 60                                               # seconds to see whether it is there; below this a second try makes no sense


class AiError(Exception):
    """a message for the owner (German)"""


def think_mode(model, setting):
    """as think_mode() in sarah.py: gpt-oss always thinks, the others can do without"""
    m = model.lower()
    if m.startswith('gpt-oss'):
        return setting if setting in ('low', 'medium', 'high') else 'low'
    if m.startswith(('qwen3', 'deepseek-r1')):
        return setting in ('low', 'medium', 'high')
    return None


def usable(reply):
    """does the text hold the JSON object that was asked for? (sarah.parse_reply)"""
    a, b = (reply or '').find('{'), (reply or '').rfind('}')
    try:
        d = json.loads(reply[a:b + 1]) if 0 <= a < b else None
    except ValueError:
        d = None
    return d if isinstance(d, dict) and d else None


def why(e):
    return re.sub(r'\s+', ' ', str(e))[:200]


class Ai:
    def __init__(self, folder, ways=None, ask=ask_ollama, clock=time.time):
        self.path, self.ways, self._ask, self.clock, self.lock = os.path.join(folder, 'ai.json'), ways, ask, clock, threading.RLock()
        try:
            with open(self.path, encoding='utf-8') as f:
                self.d = json.load(f)
            self.d['on']                                          # noqa: B018 - must be there
        except (OSError, ValueError, KeyError, TypeError):
            self.d = {'on': False, 'way': '', 'url': '', 'model': '', 'think': 'auto', 'home': None, 'probe': None}
        self.c = {'used': 0, 'fell': 0, 'last': None, 'why': '', 'at': 0}
        self.run = None                                           # the comparison that is running

    def save(self):
        tmp = self.path + '.tmp'
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
            json.dump(self.d, f, separators=(',', ':'), ensure_ascii=False)
        os.replace(tmp, self.path)

    # ---------------------------------------------------------------- where it is
    def base(self, way, url):
        """the address of the Ollama, or AiError"""
        if way:
            at = self.ways.entry(way) if self.ways else ''
            if not at:
                raise AiError('Dieser Weg ist noch nicht auf allen Firewalls offen.')
            return 'http://' + at
        url = str(url or '').strip().rstrip('/')
        if url and '://' not in url:
            url = 'http://' + url
        if not re.fullmatch(r'https?://(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]{1,253})(:\d{1,5})?', url):
            raise AiError('Trage die Adresse der KI ein, zum Beispiel http://192.168.1.50:11434.')
        if not host_is_private(url):
            raise AiError('Die KI muss in einem deiner Netze stehen. %s ist dort nicht zu finden.' % url)
        return url

    def models(self, way, url):
        """what the Ollama there has"""
        try:
            r = get_json(self.base(way, url) + '/api/tags', CHECK)
            out = [{'name': m['name'], 'size': m['size'] if type(m.get('size')) is int else 0} for m in r['models'][:200] if RE_MODEL.fullmatch(str(m.get('name')))]
        except RuntimeError as e:
            raise AiError('Die KI antwortet nicht: %s' % why(e)) from None
        except (KeyError, TypeError, AttributeError):
            raise AiError('Unter dieser Adresse antwortet etwas, aber kein Ollama.') from None
        return sorted(out, key=lambda m: m['name'])

    # ---------------------------------------------------------------- the owner
    def set(self, b):
        way, model, think = str(b.get('way') or ''), str(b.get('model') or '').strip(), str(b.get('think') or 'auto')
        url = '' if way else self.base('', b.get('url'))
        if not RE_MODEL.fullmatch(model):
            raise AiError('Wähle ein Modell.')
        if think not in THINK:
            raise AiError('Ungültige Auswahl.')
        have = [m['name'] for m in self.models(way, url)]
        if model not in have and model + ':latest' not in have:
            raise AiError('Das Modell %s ist dort nicht geladen. Lade es auf dem Rechner mit „ollama pull %s“.' % (model, model))
        reply, _m = self._one({'url': self.base(way, url), 'model': model, 'think': think}, {'system': 'Answer with exactly one JSON object and nothing else.', 'user': '{"frage":"Antworte mit {\\"ok\\":true}"}', 'limit': 300})
        if not usable(reply):
            raise AiError('Das Modell hält sich nicht an das verlangte Format. Aktualisiere Ollama auf dem Rechner und versuche es noch einmal, oder nimm ein anderes Modell.')
        with self.lock:
            if b.get('quick') is True:
                if not self.d['on'] or (way, url, model) == (self.d['way'], self.d['url'], self.d['model']):
                    raise AiError('Für die erste Sichtung brauchst du ein anderes, kleineres Modell.')
                self.d['quick'] = {'way': way, 'url': url, 'model': model, 'think': 'auto', 'both': b.get('both') is True}
                self.c.pop('small', None)
                self.save()
                return
            if b.get('spare') is True:
                if not self.d['on'] or (way, url, model) == (self.d['way'], self.d['url'], self.d['model']):
                    raise AiError('Der Ersatz muss ein anderes Modell oder ein anderer Rechner sein.')
                self.d['spare'] = {'way': way, 'url': url, 'model': model, 'think': think}
                self.save()
                return
            self.d.update(on=True, way=way, url=url, model=model, think=think)
            q = self.d.get('quick')
            if q and (q['way'], q['url'], q['model']) == (way, url, model):
                self.d['quick'] = None
            self.c.update(why='', at=0)
            self.save()

    def no_spare(self):
        with self.lock:
            self.d['spare'] = None
            self.save()

    def no_quick(self):
        with self.lock:
            self.d['quick'] = None
            self.c.pop('small', None)
            self.save()

    def two(self):
        return bool(self.d['on'] and self.d.get('quick'))

    def _keep(self, m):
        """two models on one computer that must share its memory: out again after the answer"""
        q = self.d.get('quick') if self.d['on'] else None
        return {'keep': 0} if q and not q['both'] and (m['way'], m['url']) == (q['way'], q['url']) else {}

    def off(self):
        with self.lock:
            self.d['on'] = False
            self.save()

    # ---------------------------------------------------------------- the questions
    def _one(self, m, q):
        """one question to one model -> (reply, counters)"""
        try:
            return self._ask({'system': q['system'], 'user': q['user'], 'limit': q['limit'],
                              'model': {'url': m['url'], 'model': m['model'], 'think': think_mode(m['model'], m['think']), 'num_predict': max(OUT.get(m['think'], 900), q.get('tokens') or 0), 'num_ctx': 8192, 'temperature': 0.2,
                                        **({'format': q['format']} if q.get('format') else {}), **({'keep': m['keep']} if 'keep' in m else {})}})
        except RuntimeError as e:
            raise AiError(why(e)) from None

    def ask(self, job):
        """what Runner calls -> (reply, counters, the model when it was not the one of the firewall)"""
        with self.lock:
            home = {k: job['model'].get(k) for k in ('url', 'model', 'think')}
            if self.d['home'] != home:
                self.d['home'] = home
                self.save()
            d = dict(self.d)
        if not d['on']:
            return self._ask(job)
        t0, limit = time.monotonic(), max(30, int(job.get('limit') or 900))
        try:
            base = self.base(d['way'], d['url'])
            get_json(base + '/api/version', CHECK)                # nobody there: known after some seconds, not after the whole time
            reply, meta = self._one(dict(d, url=base, **self._keep(d)), dict(job, limit=max(30, limit // 2 if limit > 4 * LEFT else limit - LEFT)))
            if not usable(reply):
                raise AiError('Die Antwort hatte nicht das verlangte Format.')
            self.c.update(used=self.c['used'] + 1, last=d['model'], why='', at=int(self.clock()))
            return reply, meta, d['model']
        except (AiError, RuntimeError) as e:
            self.c.update(fell=self.c['fell'] + 1, last=home['model'], why=why(e), at=int(self.clock()))
            log.warning('own model %s: %s, the one of the firewall is asked', d['model'], why(e))
        left = limit - int(time.monotonic() - t0)
        if left < LEFT // 2:
            raise RuntimeError(self.c['why'])
        return self._ask(dict(job, limit=left))

    def answer(self, job):
        """a question of a firewall that is set up over the SC Manager (sarahs.py) -> (reply, counters, model). The firewall has no other model, so the
        second one chosen here steps in when the first is away or answers nonsense.
        job['quick']: the first look at a case, for the small model when there is one"""
        with self.lock:
            d, spare = dict(self.d), self.d.get('spare')
            small = d.get('quick') if job.get('quick') else None
        if not d['on']:
            raise AiError('Im SC Manager ist kein Modell gewählt.')
        said, t0 = '', time.monotonic()
        for n, m in enumerate(([small] if small else []) + [d] + ([spare] if spare else []), -1 if small else 0):
            try:
                base = self.base(m['way'], m['url'])
                get_json(base + '/api/version', CHECK)
                left = int(job['limit'] - (time.monotonic() - t0)) if job.get('now') else job['limit']      # somebody waits at a page: one time for both
                if n < 0:
                    left //= 2                                    # a slow small one must leave time for the other
                reply, meta = self._one(dict(m, url=base, **self._keep(m)), dict(job, limit=max(30, left)))
                if not usable(reply):
                    raise AiError('Die Antwort hatte nicht das verlangte Format.')
            except (AiError, RuntimeError) as e:
                said = why(e)
                if n < 0:
                    self.c['small'] = said
                elif not n:
                    self.c.update(why=said, at=int(self.clock()), fell=self.c['fell'] + 1)
                continue
            if n < 0:
                self.c['small'] = ''
            self.c.update(last=m['model'], at=int(self.clock()), **({} if n else {'why': '', 'used': self.c['used'] + 1}))
            return reply, meta, m['model']
        raise AiError(said)

    # ---------------------------------------------------------------- the comparison
    @staticmethod
    def cases():
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'probe.json'), encoding='utf-8') as f:
            return json.load(f)

    @staticmethod
    def judge(case, reply):
        """-> {json, level, german, true}: did it do what was asked?"""
        d = usable(reply)
        if not d or d.get('level') not in ('calm', 'watch', 'alert') or not isinstance(d.get('summary'), str):
            return {'json': False, 'level': False, 'german': False, 'true': False}
        said = [d['summary']] + [str(x.get(k) or '') for f in ('findings', 'suggestions') for x in (d.get(f) if isinstance(d.get(f), list) else []) if isinstance(x, dict) for k in ('title', 'text', 'ref')]
        t, q = ' '.join(said), json.dumps(case['user'], ensure_ascii=False)
        names = set(re.findall(r'\b(?:DEV|HOST|EXT|DOMAIN)-\d+\b', t))
        nums = set(re.findall(r'\d+(?:[.,:]\d+)*', re.sub(r'\b(?:DEV|HOST|EXT|DOMAIN)-\d+\b', '', t)))
        return {'json': True, 'level': d['level'] in case['level'], 'german': len(GERMAN.findall(t)) >= max(2, len(t.split()) // 12),
                'true': all(re.search(re.escape(n) + r'\b', q) for n in names) and all(n in q for n in nums if len(re.sub(r'\D', '', n)) > 1)}

    def probe(self, models, home=False):
        """starts it; the page asks how far it is"""
        d = self.d
        models = [m for m in dict.fromkeys(map(str, models if isinstance(models, list) else [])) if RE_MODEL.fullmatch(m)][:4]
        todo = [{'url': '', 'model': m, 'think': d['think']} for m in models]
        if todo:
            base = self.base(d['way'], d['url'])
            todo = [dict(m, url=base) for m in todo]
        if home:
            if not d['home']:
                raise AiError('Die KI deiner Firewall hat noch nichts gefragt. Versuche es nach der nächsten Auswertung.')
            t = d['home']['think']
            todo.append({'url': d['home']['url'], 'model': d['home']['model'], 'think': t if isinstance(t, str) else 'medium' if t else 'auto', 'home': True})
        if not todo:
            raise AiError('Wähle mindestens ein Modell.')
        with self.lock:
            if self.run:
                raise AiError('Der Vergleich läuft schon.')
            self.run = {'n': 0, 'of': len(todo) * len(self.cases()['cases']), 'model': todo[0]['model'], 'stop': False}
        threading.Thread(target=self._probe, args=(todo,), daemon=True, name='probe').start()

    def _probe(self, todo):
        p, out = self.cases(), []
        try:
            for m in todo:
                row = {'model': m['model'], 'home': bool(m.get('home')), 'n': 0, 'json': 0, 'level': 0, 'german': 0, 'true': 0, 's': 0, 'tps': None, 'err': ''}
                out.append(row)
                self.run['model'] = m['model']
                for c in p['cases']:
                    if self.run['stop']:
                        break
                    t0 = time.monotonic()
                    try:
                        reply, meta = self._one(m, {'system': p['system'], 'user': json.dumps(c['user'], ensure_ascii=False, separators=(',', ':')), 'limit': 900})[:2]
                    except AiError as e:
                        row['err'] = str(e)
                        self.run['n'] += len(p['cases']) - row['n']
                        break
                    row['n'] += 1
                    row['s'] += time.monotonic() - t0
                    for k, v in self.judge(c, reply).items():
                        row[k] += bool(v)
                    if (meta or {}).get('eval_duration'):
                        row['tps'] = round((meta.get('eval_count') or 0) / (meta['eval_duration'] / 1e9), 1)
                    self.run['n'] += 1
                row['s'] = round(row['s'] / row['n'], 1) if row['n'] else None
            out = [r for r in out if r['n'] or r['err']]
            if out:                                               # stopped before the first answer: the last comparison stays
                with self.lock:
                    self.d['probe'] = {'t': int(self.clock()), 'rows': out}
                    self.save()
        except Exception:                                         # noqa: BLE001 - the page must not wait for ever
            log.exception('comparison')
        finally:
            self.run = None

    def stop(self):
        if self.run:
            self.run['stop'] = True

    def public(self):
        with self.lock:
            d = self.d
            return {**{k: d[k] for k in ('on', 'way', 'url', 'model', 'think', 'probe')}, 'spare': d.get('spare'), 'quick': d.get('quick'), 'home': {k: d['home'][k] for k in ('url', 'model')} if d['home'] else None, 'c': dict(self.c), 'run': dict(self.run) if self.run else None, 'cases': len(self.cases()['cases'])}
