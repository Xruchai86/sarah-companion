# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""What the pages of S.A.R.A.H. (core, incidents, protection) ask a firewall that is connected here, over the connection it has. No address, no user and no API key
of the firewall is needed for it (the way with them: opn.py, still there for an installation that has them). The other half: central_ask.py of os-scdeck.

  who calls  the firewall keeps one call open (/ask, fleet.py); a question goes out as its answer, the result comes with the next call. One after the other
  Far        speaks like opn.Opn, so the pages, the clock for messages and the feeder do not know which way is used. The same fixed list of commands
  acting     is signed with the release password, for this firewall, with a number of its own, good for two minutes. Without it nothing is sent
  consent    given on the firewall for each area; it looks again itself. In memory only: no question and no result is stored or logged"""
import base64
import json
import re
import secrets
import threading
import time
import zlib

from .notify import Poller
from .opn import LEVELS, ZONE, OpnError, check_command

DOMAIN = b'scdeck-ask-1\0'                                      # the same line as in central_ask.py of the plugin
LOOK = {'status': 'deck_logs', 'inv': 'deck_logs', 'incidents': 'deck_logs', 'apps': 'deck_logs', 'appdev': 'deck_logs', 'rulemap': 'deck_logs', 'protect': 'deck_profiles'}
WORK = ('analyze', 'invnow', 'icase', 'inote', 'ihand', 'inorm', 'deckset', 'dismiss', 'noaus', 'do', 'release')
WAITS, MOST, OUT = 8, 900000, 8 * 1024 * 1024                   # questions per firewall; what fits into its answer; the largest result unpacked
SAYS = {'right': ('Das ist für den SC Manager dort nicht freigegeben. Öffne auf der Firewall unter System › SC Manager den passenden Bereich.', 'consent'),
        'key': ('Die Firewall kennt dein Freigabe-Passwort noch nicht. Stimme ihm dort unter System › SC Manager zu.', 'consent'), 'late': ('Die Uhren von Firewall und SC Manager gehen zu weit auseinander.', 'firewall'),
        'old': ('Das wurde schon einmal geschickt. Versuch es noch einmal.', 'firewall'), 'slow': ('Die Firewall hat zu lange gebraucht.', 'offline'), 'size': ('Die Antwort der Firewall ist zu groß.', 'firewall'),
        'invalid': ('Die Firewall nimmt diese Angabe nicht an.', 'input'), 'command': ('Das kennt die Firewall nicht. Aktualisiere dort SC Deck.', 'plugin')}


def pack(raw):
    return base64.b64encode(zlib.compress(raw, 6)).decode()


def unpack(v):
    """what a firewall sent, perhaps somebody else's: never more than OUT, however small it came"""
    z = zlib.decompressobj()
    raw = z.decompress(base64.b64decode(v, validate=True), OUT)
    if z.unconsumed_tail or not z.eof:
        raise ValueError
    return json.loads(raw)


class Asks:
    def __init__(self, rollout, clock=time.time):
        self.ro, self.fleet, self.clock, self.hold = rollout, rollout.fleet, clock, 50
        self.cond, self.q, self.heard, self.n = threading.Condition(), {}, {}, 0      # q: {firewall: [question]}; heard: when its last call came or ended
        self.open = {}                                          # the call of each firewall that is open now: a new one ends the old one
        self.left = lambda fid: None                            # Watch.gone (main.py)
        self.fleet.asks = self

    # ---------------------------------------------------------------- the firewall's side (fleet.py has checked who it is)
    def call(self, fid, d, free=lambda: None):
        r, me = d.get('r'), object()
        with self.cond:
            self.open[fid] = me
            self.heard[fid] = self.clock()
            for x in self.q.get(fid, []):
                if x['sent'] and not x['done']:
                    if isinstance(r, dict) and r.get('i') == x['i']:
                        try:
                            x['out'] = (unpack(r['z']), None) if 'z' in r else (None, str(r.get('e')))
                        except (ValueError, KeyError, TypeError, RecursionError, zlib.error):
                            x['out'] = (None, 'failed')
                        x['done'] = True
                    else:                                       # the answer to it was lost on the way. Not sent again: it may have been done
                        x['out'], x['done'] = (None, 'lost'), True
            self.cond.notify_all()
        free()
        with self.cond:
            end = time.monotonic() + self.hold
            while True:
                if self.open.get(fid) is not me:
                    return 200, {}
                x = next((x for x in self.q.get(fid, []) if not x['sent'] and not x['done']), None)
                if x:
                    x['sent'] = True
                    self.open.pop(fid)
                    self.heard[fid] = self.clock() + 110        # it works on it now
                    return 200, {'q': {'i': x['i'], **x['body']}}
                left = end - time.monotonic()
                if left <= 0:
                    self.open.pop(fid)
                    self.heard[fid] = self.clock()
                    return 200, {}
                self.cond.wait(left)

    def live(self, fid):
        return fid in self.open or self.clock() - self.heard.get(fid, 0) < 15

    def gone(self, fid):
        """removed or uncoupled: nobody waits for it any more"""
        with self.cond:
            for x in self.q.pop(fid, []):
                if not x['done']:
                    x['out'], x['done'] = (None, 'gone'), True
            self.open.pop(fid, None)
            self.heard.pop(fid, None)
            self.cond.notify_all()
        self.left(fid)

    # ---------------------------------------------------------------- our side
    def why(self, fid, cmd='status'):
        """why this cannot be asked there: (words, kind), or None"""
        f = self.fleet.d.get(fid)
        if not f or f['state'] != 'active':
            return 'Diese Firewall ist hier nicht verbunden.', 'gone'
        r = f.get('report') or {}
        if 'ask' not in (r.get('can') or []):
            return 'Dafür braucht die Firewall das neueste SC Deck.', 'plugin'
        if cmd in LOOK and LOOK[cmd] not in r.get('allow', {}) or cmd == 'feed' and r.get('allow', {}).get('deck_logs') != 'full':
            return SAYS['right']
        return None if self.live(fid) else ('Die Firewall antwortet gerade nicht.', 'offline')

    def ask(self, fid, body, cmd, timeout=25):
        no = self.why(fid, cmd)
        if no:
            raise OpnError(*no)
        x = {'i': secrets.token_hex(8), 'body': body, 'sent': False, 'done': False, 'out': None}
        with self.cond:
            L = self.q.setdefault(fid, [])
            if len(L) >= WAITS:
                raise OpnError('Die Firewall ist noch mit anderen Fragen beschäftigt.', 'offline')
            L.append(x)
            self.cond.notify_all()
            self.cond.wait_for(lambda: x['done'], timeout)
            if x in L:
                L.remove(x)
        if not x['done']:
            raise OpnError(SAYS['slow'][0] if x['sent'] else 'Die Firewall antwortet gerade nicht.', 'offline')
        out, no = x['out']
        if no:
            raise OpnError(*SAYS.get(no, ('Auf der Firewall ging etwas schief.' if no == 'failed' else 'Die Verbindung zur Firewall wurde unterbrochen.', 'offline')))
        return out

    def sign(self, fid, cmd, value, me, password, uid=None):
        priv = self.ro._open(password, uid)                     # WrongPassword, RollError
        with self.cond:
            self.n = max(self.n + 1, int(self.clock() * 1000))  # grows also after a restart
            n = self.n
        p = json.dumps({'do': 'ask', 'fw': fid, 'c': cmd, 'v': value, 'me': me, 'n': n, 'until': int(self.clock()) + 120}, separators=(',', ':'))
        return {'p': p, 's': priv.sign(DOMAIN + p.encode()).hex()}


class Far:
    """one connected firewall, spoken to like opn.Opn. release: (password, whose, address of the browser) of whoever pressed a button"""
    verify = 'line'

    def __init__(self, asks, fid, release=None):
        self.asks, self.fid, self.by = asks, fid, release

    @property
    def host(self):
        return (self.asks.fleet.d.get(self.fid) or {}).get('name') or ''

    def command(self, cmd, value='', key=None):
        v = check_command(cmd, value, key)
        if cmd == 'feed':
            v = pack(v.encode())
            if len(v) > MOST:
                raise OpnError('Lieferung zu groß.', 'input')
            return self.asks.ask(self.fid, {'c': cmd, 'v': v}, cmd, 120)
        if cmd in LOOK:
            return self.asks.ask(self.fid, {'c': cmd, 'v': v}, cmd)
        if cmd not in WORK:                                     # the model's questions go over sarahs.py
            raise OpnError('Das gibt es auf diesem Weg nicht.', 'input')
        no = self.asks.why(self.fid, cmd)
        if no:
            raise OpnError(*no)
        if not self.by or not self.by[0]:
            raise OpnError('Gib dein Freigabe-Passwort ein.', 'release')
        r = self.asks.ask(self.fid, self.asks.sign(self.fid, cmd, v, self.by[2], *self.by[:2]), cmd, 115)
        return r

    def status(self):
        d = self.asks.ask(self.fid, {'c': 'status', 'v': ''}, 'status')
        if not isinstance(d, dict) or d.get('error'):
            raise OpnError(str(d.get('error') if isinstance(d, dict) else 'Die Antwort der Firewall ist unerwartet.')[:200])
        return d

    def protect(self, zone=None, level=None, ids=None):
        v = ''
        if ids is not None:
            if ids not in LEVELS:
                raise OpnError('Ungültige Stufe.', 'input')
            v = 'ids|' + ids
        elif zone is not None:
            if not ZONE.fullmatch(str(zone)) or level not in LEVELS or zone == 'ids':
                raise OpnError('Ungültige Zone oder Stufe.', 'input')
            v = '%s|%s' % (zone, level)
        d = self.asks.ask(self.fid, {'c': 'protect', 'v': v}, 'protect')
        if not isinstance(d, dict):
            raise OpnError('Die Antwort der Firewall ist unerwartet.')
        return d


class _Seen:
    """the store as the clock of one firewall sees it: what was reported already is kept for each"""
    def __init__(self, store, fid):
        self.store, self.fid, self.prefs = store, fid, store.prefs

    def seen(self):
        return self.store.seen_of(self.fid)

    def set_seen(self, s):
        self.store.set_seen_of(self.fid, s)


class _Push:
    def __init__(self, watch, fid):
        self.watch, self.fid = watch, fid

    def send(self, n):
        name = (self.watch.fleet.d.get(self.fid) or {}).get('name') or ''
        return self.watch.pusher.send(dict(n, title=('%s: %s' % (name, n['title']))[:90], tag='%s-%s' % (n['tag'], self.fid)), lambda uid: self.watch.sees(uid, self.fid))


class Watch:
    """the last state of each connected firewall for the pages, and the clock for messages: only for the owner's own firewalls, as with S.A.R.A.H. herself, and never
    for the one the direct way looks at (skip)"""
    def __init__(self, asks, store, pusher, sees, skip=lambda: None, interval=60):
        self.asks, self.fleet, self.store, self.pusher, self.sees, self.skip, self.interval = asks, asks.fleet, store, pusher, sees, skip, interval
        self.p, self.stop = {}, threading.Event()

    def of(self, fid):
        if fid not in self.p:
            self.p[fid] = Poller(Far(self.asks, fid), _Seen(self.store, fid), _Push(self, fid), self.interval)
        return self.p[fid]

    def gone(self, fid):
        self.p.pop(fid, None)
        self.store.set_seen_of(fid, None)

    def tick(self):
        for fid, f in list(self.fleet.d.items()):
            no = self.asks.why(fid)
            if f['area'] == 'own' and fid != self.skip() and (not no or no[1] == 'offline'):
                self.of(fid).tick()

    def run(self):
        import logging
        while not self.stop.wait(self.interval):
            try:
                self.tick()
            except Exception:                                   # noqa: BLE001 - the clock must never die
                logging.getLogger('sarah.asks').exception('a look at the firewalls')

    def start(self):
        threading.Thread(target=self.run, daemon=True, name='watch').start()


RE_FW = re.compile(r'[0-9a-f]{12}')
