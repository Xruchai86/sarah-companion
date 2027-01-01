# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""S.A.R.A.H.'s engine (engine/) inside the SC Manager. Off until the owner turns it on; until then there is no file, no thread and no look at a log.

  who       only firewalls that give their logs to the SC Manager and let S.A.R.A.H. be run from here (sarahs.py). Both are consents of the firewall
  model     the one chosen under System > KI (ai.py), also at another site; with a small second one there, that takes the first look. It asks only when no firewall wants something, and not more than CALLS times an hour
  hidden    addresses are replaced before the question, as the setting of S.A.R.A.H. says, and put back in the answer
  messages  for the owner's own firewalls, once per device and day, not when S.A.R.A.H. reports an open incident there already (notify.py)
  online    the public lists: a switch of its own, off. Nothing of the own network is in such a request
It reads and writes its own file and nothing else: no rule, no block, no command to a firewall."""
import ipaddress
import json
import logging
import os
import re
import threading
import time

from .ai import AiError
from .engine.core import Engine, Full
from .engine.feed import inside, look
from .engine.sources import PUBLIC_SOURCES
from .engine.updates import Updates
from .notify import in_quiet, note
from .sarahs import Busy

log = logging.getLogger('sarah.cases')
CALLS, LIMIT, IDLE = 12, 600, 15                                # questions an hour; seconds for one; seconds between two looks for work
RE_IP = re.compile(r'(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)|(?<!\w)(?:[0-9a-fA-F]{1,4}|(?=::))(?::[0-9a-fA-F]{0,4}){2,7}(?!\w)')


def address(a):
    try:
        return bool(ipaddress.ip_address(a))
    except ValueError:
        return False


class CaseError(Exception):
    """a message for the owner (German)"""


class Mask:
    """addresses out of a question and back into its answer"""
    def __init__(self, how):
        self.how, self.to, self.back = how, {}, {}

    def hide(self, text):
        def one(m):
            a = m[0]
            if self.how == 'off' or not address(a) or self.how != 'strict' and not inside(a):
                return a
            if a not in self.to:
                n = '%s-%d' % ('GERAET' if inside(a) else 'EXTERN', len(self.to) + 1)
                self.to[a], self.back[n] = n, a
            return self.to[a]
        return RE_IP.sub(one, text)

    def show(self, text):
        return re.sub(r'\b(?:GERAET|EXTERN)-\d+\b', lambda m: self.back.get(m[0], m[0]), text)


class Cases:
    def __init__(self, folder, analyzer, sarahs, watch, pusher, store, sees, clock=time.time):
        self.dir, self.analyzer, self.sarahs, self.fleet, self.watch, self.pusher, self.store, self.sees, self.clock = folder, analyzer, sarahs, sarahs.fleet, watch, pusher, store, sees, clock
        self.path, self.lock, self.wake = os.path.join(folder, 'cases.json'), threading.RLock(), threading.Event()
        self.e, self.threads, self.calls, self.why, self.pruned, self.alive = None, [], [], '', 0, False
        try:
            with open(self.path, encoding='utf-8') as f:
                self.on = json.load(f).get('on') is True
        except (OSError, ValueError, AttributeError):
            self.on = False
        sarahs.left = self.gone

    # ---------------------------------------------------------------- who
    def may(self, fid):
        f = self.fleet.d.get(fid) or {}
        said = self.sarahs.said.get(fid) or {}
        return f.get('state') == 'active' and 'deck_logs' in ((f.get('report') or {}).get('allow') or {}) and said.get('by') == 'manager' and self.sarahs.may(fid)

    def sites(self):
        return [i for i in list(self.fleet.d) if self.may(i)] if self.on and self.sarahs.d['set']['enabled'] == 'on' else []

    # ---------------------------------------------------------------- the owner
    def open(self):
        with self.lock:
            if not self.e:
                e = Engine(os.path.join(self.analyzer.dir, 'engine.duckdb'), self.sites, self.chat, self.tell, self.clock, self.sarahs.ai.two)
                e.knowledge = Updates(e, sites=self.sites)
                self.e = e
            return self.e

    def switch(self, on):
        if type(on) is not bool:
            raise CaseError('Ungültige Auswahl.')
        with self.lock:
            if on:
                self.open()
            self.on = on
            tmp = self.path + '.tmp'
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
                json.dump({'on': on}, f)
            os.replace(tmp, self.path)
        if self.alive:
            self.start()

    def _on(self):
        if not self.on:
            raise CaseError('Die Fälle sind ausgeschaltet.')
        return self.open()

    def do(self, what, b):
        """one button of the page"""
        if what == 'on':
            return self.switch(b.get('on'))
        e = self._on()
        k, src, fid, cid = e.knowledge, str(b.get('source') or ''), str(b.get('fw') or ''), str(b.get('id') or '')
        if what in ('source', 'load', 'back') and src not in PUBLIC_SOURCES or what in ('decide', 'again', 'note', 'unnote') and not self.may(fid):
            raise CaseError('Ungültige Auswahl.')
        try:
            if what == 'online':
                k.set_online(b.get('on'))
            elif what == 'source':
                k.switch('', src, b.get('on'))
            elif what == 'load':
                k.request('', src)
            elif what == 'back':
                k.rollback('', src, 'owner', b.get('n'))
            elif what == 'decide':
                e.feedback(fid, cid, b.get('say'))
            elif what == 'again':
                e.retry(fid, cid)
            elif what in ('note', 'unnote'):
                if fid not in k.known:
                    k.discover()
                text = str(b.get('text') or '').strip()
                if what == 'note' and not 3 <= len(text) <= 1000:
                    raise CaseError('Schreib einen kurzen Text, höchstens 1000 Zeichen.')
                if what == 'note' and len(k.notes(fid)) >= 100:
                    raise CaseError('Mehr als 100 Notizen je Firewall gehen nicht.')
                about = str(b.get('about') or '').strip()
                if what == 'note' and about and not address(about):
                    raise CaseError('Trage die IP-Adresse des Geräts ein oder lass das Feld leer.')
                # a note about a device is found by its address, any other one by its words
                key = cid if what == 'unnote' else about or 'n%x' % int(self.clock() * 1000)
                k.custom(fid, key, about or text.split('\n')[0][:60], text, 'owner', what == 'unnote')
            else:
                raise CaseError('Nicht gefunden.')
        except (ValueError, KeyError, TypeError, PermissionError):
            raise CaseError('Das hat sich inzwischen geändert. Lade die Seite neu.') from None
        self.wake.set()

    def gone(self, fid):
        """removed or uncoupled (sarahs.gone)"""
        with self.lock:
            if not self.e and os.path.exists(os.path.join(self.analyzer.dir, 'engine.duckdb')):
                self.open()                                     # switched off: what it knows about this firewall goes all the same
            if self.e:
                self.e.erase(fid)

    # ---------------------------------------------------------------- the model
    def chat(self, fid, system, user, schema, tokens, deep):
        now = self.clock()
        self.calls = [t for t in self.calls if t > now - 3600]
        if len(self.calls) >= CALLS or not self.sarahs.ai.d['on']:
            raise Busy()
        m = Mask(self.sarahs.d['set']['obfuscate'])
        job = {'system': system, 'user': m.hide(user), 'limit': LIMIT, 'format': schema, 'tokens': tokens, 'now': True, 'quick': not deep}

        def go():
            self.calls.append(now)
            return self.sarahs.ai.answer(job)
        try:
            reply, _meta, model = self.sarahs.idle(go)
        except AiError as e:
            self.why = str(e)
            raise
        self.why = ''
        return m.show(reply[reply.find('{'):reply.rfind('}') + 1]), model

    # ---------------------------------------------------------------- messages
    def tell(self, fid, c):
        """True: sent, False: not wanted, None: later"""
        f, now, prefs = self.fleet.d.get(fid) or {}, self.clock(), self.store.prefs()
        if f.get('area') != 'own' or not prefs['events']['incident'] or c['feedback'] != 'open':
            return False
        high = c['score'] >= 81
        if in_quiet(prefs, now) and not high:
            return None
        st = getattr(self.watch.p.get(fid), 'st', None) or {} if self.watch else {}
        if st.get('open_incident') or self.e.told(fid, c['asset']):
            return False                                        # S.A.R.A.H. herself has reported it, or this device had its message today
        said = (c['deep'] or c['quick'] or {}).get('assessment') or c['context']['signals'][0]['title']
        self.pusher.send(note('incident', 'alert' if high else 'watch', '%s: Auffälliges Gerät %s' % (f.get('name') or '', c['asset']), said, 'sarah', 'case-%s-%s' % (fid, c['asset'])), lambda uid: self.sees(uid, fid))
        return True

    # ---------------------------------------------------------------- the work
    def query(self, sql, par):
        with self.analyzer.dblock:
            return self.analyzer.con.execute(sql, par).fetchall()

    def collect(self):
        for fid in self.sites():
            r = look(self.query, self.analyzer.site(fid), self.e.marker(fid, 'logs'), self.clock())
            if r:
                try:
                    self.e.ingest(fid, r[0], 'logs', r[1])
                except (Full, PermissionError) as x:
                    log.warning('events of one firewall wait (%s)', type(x).__name__)

    def work(self):
        """everything that is quick: new events, cases, messages, the daily clean-up"""
        self.collect()
        while self.on and self.e.aggregate():
            pass
        self.e.knowledge.review()
        self.e.deliver()
        if self.clock() - self.pruned > 86400:
            self.pruned = self.clock()
            self.e.prune()
        return False

    def learn(self):
        return self.e.knowledge.tick()

    def judge(self):
        return self.e.analyze()

    def start(self):
        """also after a restart; the threads stay and do nothing while it is off"""
        with self.lock:
            self.alive = True
            if not self.on or self.threads:
                return
            self.open()

            def loop(fn):
                while True:
                    try:
                        if self.on and fn():
                            continue
                    except Exception:                           # noqa: BLE001 - one bad event must not end it
                        log.exception(fn.__name__)
                    self.wake.wait(IDLE)
                    time.sleep(0.2)
                    self.wake.clear()
            for fn in (self.work, self.learn, self.judge):
                t = threading.Thread(target=loop, args=(fn,), daemon=True, name='cases-' + fn.__name__)
                t.start()
                self.threads.append(t)

    # ---------------------------------------------------------------- for the page
    def public(self):
        fws = [{'id': i, 'name': f['name'], 'may': self.may(i), 'logs': 'deck_logs' in ((f.get('report') or {}).get('allow') or {})} for i, f in self.fleet.d.items() if f['state'] == 'active']
        out = {'on': self.on, 'fws': fws, 'now': int(self.clock())}
        if not self.on:
            return out
        self.open()
        k, ids = self.e.knowledge, [f['id'] for f in fws if f['may']]
        L = self.e.cases(ids, 60)
        return dict(out, online=k.online(), lists=k.lists(), cases=[self.short(c) for c in L], why=self.why, model=bool(self.sarahs.ai.d['on']), notes=[dict(n, fw=i) for i in ids for n in k.notes(i)])

    @staticmethod
    def short(c):
        x = c['context']
        refs = {r['ref']: r['title'] for k in ('references', 'deep_references') for r in x.get(k, [])}
        said = c['deep'] or c['quick'] or {}
        return {'fw': c['site'], 'id': c['id'], 'asset': c['asset'], 't': int(c['stamp']), 'seen': int(c['seen'] or c['stamp']), 'again': c['again'], 'score': c['score'], 'state': c['state'], 'say': c['feedback'],
                'title': x['signals'][0]['title'], 'spike': x['baseline']['spike'], 'model': x.get('model', ''), 'first': x.get('quick_model', ''), 'new': x.get('review_reason', ''), 'risk': said.get('risk'),
                'said': {k: v for k, v in said.items() if isinstance(v, str)}, 'refs': [{'ref': r, 'title': refs.get(r, r)} for r in said.get('citations', [])],
                'signals': [{'title': s['title'], 'source': s['source'], **{k: s['attrs'].get(k, '') for k in ('action', 'src_ip', 'dest_ip', 'dest_port', 'count', 'peers', 'cve')}} for s in x['signals'][:8]]}

    def search(self, words):
        words = str(words or '').strip()
        if len(words) < 3:
            raise CaseError('Gib mindestens drei Zeichen ein.')
        return self._on().knowledge.search([i for i in self.fleet.d if self.may(i)], words)

