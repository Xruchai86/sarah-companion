# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Single ways between two sites through the WireGuard tunnel of the firewalls. The other half is central_ways.py of os-scdeck, which builds the rules,
takes them back when something breaks and lets its owner close a way there.

  way        one sender (this app, or one address beside a firewall) reaches one address and port beside another firewall. Never a whole network
  entry      the sender calls the firewall beside it, on a port only this way has. So two sites may use the same network, and nobody needs a route
  hops       what each firewall on the path does for it. Each gets its whole set in one job, signed with the release password like everything else
  changes    what stands on the firewalls is compared with what is wanted here all the time: a way that somebody closed there shows as such. Nothing is
             opened again by itself"""
import hashlib
import ipaddress
import json
import logging
import os
import secrets

from .rollout import RE_CODE, RE_HEX64, RE_ID, RollError, _strs

log = logging.getLogger('sarah.ways')
PORTS, MAX = range(6520, 6720), 40                              # the same line as in central_ways.py
LIVE = ('queued', 'trial', 'asked')
PRIVATE = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]


def _ip(v, what):
    try:
        ip = ipaddress.IPv4Address(str(v or '').strip())
    except ValueError:
        raise RollError('Trage bei „%s“ eine IPv4-Adresse ein, zum Beispiel 192.168.1.20.' % what) from None
    if not any(ip in n for n in PRIVATE):
        raise RollError('%s ist keine Adresse aus einem Heimnetz.' % ip)
    return str(ip)


def sha(hops):
    return hashlib.sha256(json.dumps(hops, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


class Ways:
    AREA = 'ways'                                                # what a firewall has to allow for this (fleet.SCOPES)
    def __init__(self, rollout):
        self.ro, self.fleet, self.clock, self.lock = rollout, rollout.fleet, rollout.clock, rollout.lock
        self.path = os.path.join(self.fleet.dir, 'ways.json')
        try:
            with open(self.path, encoding='utf-8') as f:
                self.d = json.load(f)
            self.d['ways'], self.d['fw']                          # noqa: B018 - must be there
        except FileNotFoundError:
            self.d = {'ways': {}, 'fw': {}}
        except (ValueError, KeyError, TypeError):
            log.error('%s ist nicht lesbar und liegt jetzt als ways.json.defekt daneben', self.path)
            os.replace(self.path, self.path + '.defekt')
            self.d = {'ways': {}, 'fw': {}}
        rollout.ways = self

    def save(self):
        tmp = self.path + '.tmp'
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
            json.dump(self.d, f, separators=(',', ':'), ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        for fid in list(self.fleet.bells):
            if self.wants(fid):
                self.fleet.ring(fid)

    # ---------------------------------------------------------------- the path
    def _host(self, fid):
        """the firewall that lets this one in, when it comes by WireGuard"""
        f = self.fleet.d.get(fid) or {}
        return f.get('via') if f.get('tunnel') == 'wireguard' else None

    def path_of(self, w):
        """[(firewall, hop)] from the sender to the target, or RollError with the reason"""
        a, z = w['src']['fw'], w['dst']['fw']
        for i in (a, z):
            if i and i not in self.fleet.d:
                raise RollError('Eine der beiden Firewalls gibt es hier nicht mehr.')
        name = lambda i: self.fleet.d[i]['name']      # noqa: E731
        ha, hz = self._host(a) if a else None, self._host(z)
        if a == z:
            raise RollError('Beide Seiten stehen an derselben Firewall. Dafür braucht es keinen Weg durch den Tunnel.')
        if not a:                                                 # this app stands beside the firewall that lets the other one in
            if not hz:
                raise RollError('%s ist nicht über WireGuard verbunden. Ein Weg durch den Tunnel geht vorerst nur damit.' % name(z) if self.fleet.d[z]['place'] == 'far' else '%s steht im selben Netz wie der SC Manager. Dafür braucht es keinen Weg.' % name(z))
            a = hz
        hub = a if hz == a else z if ha == z else ha if ha and ha == hz else None
        if not hub:
            raise RollError('Zwischen %s und %s gibt es keinen gemeinsamen WireGuard-Tunnel. Ein Weg geht vorerst nur damit.' % (name(a), name(z)))
        wg = (((self.fleet.d.get(hub) or {}).get('report') or {}).get('ways') or {}).get('wireguard')
        if not wg:
            raise RollError('%s lässt gerade niemanden über WireGuard herein. Schalte es dort unter System › SC Manager ein.' % name(hub))

        def inner(i):
            n = 1 if i == hub else (self.fleet.d[i].get('tun') or {}).get('i')
            if not n:
                raise RollError('%s ist noch nicht fertig verbunden.' % name(i))
            return '%s.%d' % (wg['n'], n)
        way = [a, z] if hub in (a, z) else [a, hub, z]
        hop = {'id': w['id'], 'n': w['n'], 'l': w['l'], 'proto': w['proto']}
        out = []
        for k, i in enumerate(way):
            last = k == len(way) - 1
            out.append((i, dict(hop, **{'in': 'tun' if k else 'lan', 'src': inner(way[k - 1]) if k else w['src']['ip'], 'out': 'lan' if last else 'tun', 'to': w['dst']['ip'] if last else inner(way[k + 1]), 'port': w['dst']['port'] if last else w['l']})))
        return out

    def _safe(self, w):
        try:
            return self.path_of(w), ''
        except RollError as e:
            return [], str(e)

    def want(self, fid):
        """the whole set this firewall should have, in the order the plugin keeps"""
        return sorted((h for w in self.d['ways'].values() for i, h in self._safe(w)[0] if i == fid), key=lambda h: h['l'])

    def involved(self, w):
        """every firewall somebody needs a right for"""
        return {i for i in (w['src']['fw'], w['dst']['fw']) if i} | {i for i, _h in self._safe(w)[0]}

    # ---------------------------------------------------------------- the owner
    def make(self, b, wid=None):
        """what the page sends -> a way, checked but not kept yet"""
        s, d = (b.get(k) if isinstance(b.get(k), dict) else {} for k in ('src', 'dst'))
        n = _strs([str(b.get('n') or '')])[0].strip()[:40]
        if not n:
            raise RollError('Gib dem Weg einen Namen.')
        a, z = str(s.get('fw') or ''), str(d.get('fw') or '')
        if z not in self.fleet.d or (a and a not in self.fleet.d):
            raise RollError('Wähle, an welcher Firewall das Ziel steht.')
        port = str(d.get('port') or '').strip()
        if not port.isdigit() or not 0 < int(port) < 65536:
            raise RollError('Der Port muss zwischen 1 und 65535 liegen.')
        with self.lock:
            old = self.d['ways'].get(wid) if wid else None
            if wid and not old:
                raise RollError('Diesen Weg gibt es nicht mehr.')
            used = {w['l'] for w in self.d['ways'].values()} | {h.get('l') for x in self.d['fw'].values() for h in x.get('hops', {}).values()}
            free = next((p for p in PORTS if p not in used), None)
            if not old and (len(self.d['ways']) >= MAX or free is None):
                raise RollError('Mehr als %d Wege sind nicht möglich.' % MAX)
            w = {'id': wid or secrets.token_hex(6), 'n': n, 'src': {'fw': a, 'ip': _ip(s.get('ip'), 'Von') if a or str(s.get('ip') or '').strip() else ''},
                 'dst': {'fw': z, 'ip': _ip(d.get('ip'), 'Zum Gerät'), 'port': int(port)}, 'proto': 'udp' if b.get('proto') == 'udp' else 'tcp', 'l': old['l'] if old else free}
            for i, _h in self.path_of(w):                         # says at once what cannot work
                if 'ways' not in ((self.fleet.d[i].get('report') or {}).get('can') or []):
                    raise RollError('SC Deck auf %s ist dafür zu alt. Aktualisiere es dort zuerst.' % self.fleet.d[i]['name'])
            return w

    def put(self, w):
        with self.lock:
            self.d['ways'][w['id']] = w
            self.save()

    def drop(self, wid):
        with self.lock:
            if self.d['ways'].pop(str(wid), None):
                self.save()

    def open(self, fid):
        """is something wanted here that this firewall does not have, or the other way round?"""
        x = self.d['fw'].get(fid) or {}
        hops = self.want(fid)
        return x.get('sha') != sha(hops) if x.get('sha') else bool(hops)

    def busy(self, fid=None):
        return any((x.get('job') or {}).get('s') in LIVE for i, x in self.d['fw'].items() if fid in (None, i))

    def release(self, password, ids, uid=None):
        with self.lock:
            ids = [i for i in dict.fromkeys(map(str, ids if isinstance(ids, list) else [])) if i in self.fleet.d and self.open(i)]
            if not ids:
                raise RollError('Es gibt nichts freizugeben.')
            for i in ids:
                why = self.why(i)
                if why:
                    raise RollError('%s: %s' % (self.fleet.d[i]['name'], why))
                if self.busy(i) or self.ro.waits(i) or (self.ro.main and self.ro.main.busy(i)):
                    raise RollError('Auf %s läuft gerade noch eine Änderung. Warte, bis sie fertig ist.' % self.fleet.d[i]['name'])
            priv = self.ro._open(password, uid)
            for i in ids:
                x = self.d['fw'][i]
                x['job'] = dict(self.ro.job(priv, i, {'do': 'ways', 'base': x['sha'], 'hops': self.want(i)}), s='queued', t=int(self.clock()))
            self.ro._write()                                      # the number of a job must never come twice
            self.save()

    def why(self, fid):
        """why this firewall cannot take a change right now, in words, or ''"""
        c = self.ro._may(fid, 'ways')
        if c:
            return {'off': 'Sie ist nicht verbunden.', 'view': 'Sie darf nur angesehen werden. Ändern lässt sich das nur dort, unter System › SC Manager.', 'area': 'Sie erlaubt keine Wege durch den Tunnel. Erlaube sie dort unter System › SC Manager.', 'wait': 'Sie schickt ihre Daten gleich. Versuche es noch einmal.',
                    'key': 'Sie kennt das Freigabe-Passwort noch nicht. Stimme dort unter System › SC Manager zu.'}[c]
        if not (self.d['fw'].get(fid) or {}).get('sha'):
            return 'Sie hat noch nicht gemeldet, welche Wege dort offen sind.'
        return ''

    def cancel(self, fid):
        with self.lock:
            j = (self.d['fw'].get(str(fid)) or {}).get('job') or {}
            if j.get('s') == 'asked' or (j.get('s') == 'queued' and not j.get('sent')):
                j.update(s='out')
                j.pop('msg', None)
                self.save()
            elif j.get('s') in LIVE:
                raise RollError('Die Firewall hat die Änderung schon. Sie behält sie nur, wenn danach alles läuft.')

    # ---------------------------------------------------------------- the firewall's side (rollout.exchange), under the lock
    def wants(self, fid):
        j = (self.d['fw'].get(fid) or {}).get('job') or {}
        return j.get('s') == 'queued' and not j.get('sent')

    def asked(self, fid, jid):
        j = (self.d['fw'].get(fid) or {}).get('job') or {}
        return j.get('job') == jid and j.get('s') == 'asked'

    def exchange(self, fid, said, out):
        x = self.d['fw'].setdefault(fid, {})
        was = json.dumps(x, sort_keys=True)
        m = said.get('ways')
        if isinstance(m, dict) and RE_HEX64.fullmatch(str(m.get('sha'))):
            hops = {}
            for h in m['hops'][:MAX] if isinstance(m.get('hops'), list) else []:
                if isinstance(h, dict) and RE_ID.fullmatch(str(h.get('id'))):
                    at, _c, port = str(h.get('at') or '').partition(':')
                    try:
                        at = ipaddress.IPv4Address(at)        # only an address of a home network: a firewall must not send S.A.R.A.H.'s questions elsewhere
                        at = str(at) if port.isdigit() and int(port) in PORTS and any(at in n for n in PRIVATE) else ''
                    except ValueError:
                        at = ''
                    hops[h['id']] = {'at': at, 'l': int(port) if at else None, 'err': str(h['err']) if RE_CODE.fullmatch(str(h.get('err'))) else ''}
            x.update(sha=m['sha'], hops=hops)
        j, d = x.get('job') or {}, said.get('done')
        if j.get('s') in LIVE:
            if isinstance(d, dict) and d.get('id') == j['job']:
                j.update(s=d.get('s') if d.get('s') in ('ok', 'back', 'refused') else 'refused', why=_strs([d.get('why')])[0] if isinstance(d.get('why'), str) else '', at=int(self.clock()))
                j.pop('msg', None)
            elif said.get('trial') == j['job']:
                j['s'] = 'trial'
            elif said.get('proposal') == j['job']:
                j['s'] = 'asked'
            if j['s'] == 'queued' and 'job' not in out:
                out['job'] = j['msg']
                j['sent'] = True
            if j['s'] == 'trial':
                out['stay'] = True
            if j['s'] in LIVE and j['until'] < self.clock():
                j.update(s='late')
                j.pop('msg', None)
        if was != json.dumps(x, sort_keys=True):
            self.save()

    def gone(self, fid):
        """removed, uncoupled, right taken away: the firewall has closed its ways by itself. What is wanted stays here and shows what is missing"""
        if self.d['fw'].pop(fid, None) is not None:
            self.save()

    # ---------------------------------------------------------------- for the page and for the AI (ai.py)
    def entry(self, wid):
        """'address:port' where the sender reaches the target, '' while the way does not stand on every firewall"""
        with self.lock:
            w = self.d['ways'].get(str(wid))
            path = self._safe(w)[0] if w else []
            have = [(self.d['fw'].get(i) or {}).get('hops', {}).get(w['id']) or {} for i, _h in path]
            return '%s:%d' % (have[0]['at'], w['l']) if path and all(h.get('at') for h in have) else ''

    def public(self, see=lambda fid: True):
        with self.lock:
            out, fws = [], {}
            for w in self.d['ways'].values():
                if not all(see(i) for i in self.involved(w)):
                    continue
                path, bad = self._safe(w)
                e = {k: w[k] for k in ('id', 'n', 'src', 'dst', 'proto', 'l')}
                e.update(path=[i for i, _h in path], bad=bad, entry=self.entry(w['id']), err=[[i, x['err']] for i, _h in path for x in [(self.d['fw'].get(i) or {}).get('hops', {}).get(w['id']) or {}] if x.get('err')])
                out.append(e)
            for i in self.fleet.d:
                if not see(i):
                    continue
                x = self.d['fw'].get(i) or {}
                j = {k: x['job'].get(k) for k in ('s', 'why', 'at', 't')} if x.get('job') else None
                have, want = set(x.get('hops') or {}), {h['id'] for h in self.want(i)}
                fws[i] = {'open': self.open(i), 'why': self.why(i), 'job': j, 'miss': sorted(want - have), 'more': len(have - want)}
            return {'list': sorted(out, key=lambda e: e['n'].lower()), 'fw': fws}
