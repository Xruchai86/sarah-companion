# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The central ("Zentrale"): firewalls that report here (os-scdeck central.py). This file only LISTENS; what may be changed on a firewall, and how, is
rollout.py. One thing is asked for on the firewall itself: a firewall whose owner lets distant ones in through it ("host", central_tunnel.py) gets
the list of their public tunnel keys with every answer. Such a key opens the way to THIS port and to nothing else.

  who calls      always the firewall, on a port of its own (HUB_PORT, 6515): no firewall has to open anything, and this port has neither
                 the web app nor its login behind it
  code           made here for one firewall, valid for 10 minutes and once: address, fingerprint of our certificate, a secret. The firewall
                 accepts exactly that certificate
  key            made on the firewall for this one coupling; here only its SHA-256 is kept. Whoever copies /data cannot speak as a firewall
  same number    the firewall commits to a random number before it sees ours, then both show six digits made from everything exchanged.
                 A code changed on its way gives two different numbers; the owner compares them, only then reports are taken
  tunnel         a distant firewall comes through one that is here already. WireGuard: the code carries the host's public key and the address in the
                 tunnel, the firewall makes its own key and gives the public half back (answer code, signed with the secret of the code).
                 Tailscale, NetBird: both firewalls are in the same network of that service, the code carries the host's address there
  right          what the central may do is decided on the firewall and only shown here
Every field of a report is checked here (clean): a firewall of somebody else is not a trusted source."""
import base64
import hashlib
import hmac
import http.server
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import ssl
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .analyzer import LINE_MAX as LOG_LINE, own_cert

log = logging.getLogger('sarah.fleet')
AREAS = ('own', 'family', 'client')
PLACES = ('near', 'far')
TUNNELS = ('none', 'wireguard', 'tailscale', 'netbird', 'existing')
RIGHTS = ('view', 'propose', 'full')
MORE = ('net', 'wan', 'dns', 'fw', 'vpn', 'routes', 'services', 'system', 'users', 'update', 'deck_guards', 'deck_profiles', 'deck_nat', 'deck_tls', 'deck_net', 'deck_logs', 'deck_system')  # areas.py: the same as AREAS in central_areas.py
SCOPES = ('lists', 'main', 'ways', 'edit') + MORE  # what a firewall can allow, each on its own (central_lists.py AREAS); what is not in its report is not allowed
CAN = ('lists', 'main', 'ways', 'edit', 'areas', 'ask')  # what a firewall says its SC Deck lets a central change, whatever it is allowed to; more to come
MESH = ('tailscale', 'netbird')
CODE_TTL, TUN_TTL, TRIES, MAX_FW, MAX_BODY, SILENT = 600, 1800, 5, 64, 1024 * 1024, 300
HOLD = 50                 # an open call is answered after this at the latest: shorter than what routers in between forget
RE_ID, RE_HEX = re.compile(r'[0-9a-f]{12}'), re.compile(r'[0-9a-f]{64}')
RE_LOG = re.compile(rb'L ([0-9a-f]{12}) ([A-Za-z0-9_-]{43}) ')
RE_WGKEY, RE_NET = re.compile(r'[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]='), re.compile(r'10\.(25[0-5]|2[0-4]\d|1?\d?\d)\.(25[0-5]|2[0-4]\d|1?\d?\d)')
RE_HOST = re.compile(r'(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*')


class FleetError(Exception):
    """a message for the owner (German)"""


def sha(*parts):
    h = hashlib.sha256()
    for p in parts:
        b = p if isinstance(p, bytes) else str(p).encode()
        h.update(len(b).to_bytes(4, 'big') + b)                 # length first: no two lists of parts give the same input
    return h.hexdigest()


def number(fp, cid, key_sha, n_central, n_fw):
    """the six digits both sides show - the same lines as in central.py of the plugin (t_central.py holds them together)"""
    return '%06d' % (int(sha('scdeck-central-1', fp, cid, key_sha, n_central, n_fw), 16) % 1000000)


def make_code(d):
    raw = json.dumps(d, separators=(',', ':')).encode()
    return 'SCZ1.' + base64.urlsafe_b64encode(raw + hashlib.sha256(raw).digest()[:4]).decode().rstrip('=')


def read_answer(v):
    """the answer code of a firewall: SCA1.<base64url of json {c, k} + 16 bytes HMAC> -> (code id, public key, what was signed, signature)"""
    v = re.sub(r'\s+', '', str(v or ''))
    try:
        if not re.fullmatch(r'SCA1\.[A-Za-z0-9_-]{40,400}', v):
            raise ValueError
        raw = base64.urlsafe_b64decode(v[5:] + '=' * (-len(v[5:]) % 4))
        d = json.loads(raw[:-16])
        if not (RE_ID.fullmatch(d['c']) and RE_WGKEY.fullmatch(d['k'])):
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError):
        raise FleetError('Dieser Antwortcode ist nicht vollständig. Kopiere ihn auf der Firewall noch einmal.') from None
    return d['c'], d['k'], raw[:-16], raw[-16:]


def valid_host(h):
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return bool(RE_HOST.fullmatch(h))


def text(v, n):
    # surrogates: valid JSON, but no UTF-8 - one of them would make every later save fail; the direction marks could turn a name around
    return re.sub(r'[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]+', ' ', str(v)).strip()[:n] if isinstance(v, (str, int, float)) and not isinstance(v, bool) else ''


def whole(v, top=10 ** 15):
    return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= top else None


def allowed(r):
    """{area: level} of a report. A firewall before 2.3 knows one right, and that is for the common lists"""
    a = r.get('allow') if 'allow' in r else {'lists': r.get('right')}
    return {k: a[k] for k in SCOPES if a.get(k) in RIGHTS[1:]} if isinstance(a, dict) else {}


def opens(may, area):
    """is this allowed? "areas" (areas.py) as soon as one of its areas is; which one, it looks at itself"""
    return any(a in may for a in MORE) if area == 'areas' else area in may


def clean(r):
    """what of a report is kept: known fields, right kind, limited length"""
    r = r if isinstance(r, dict) else {}
    out = {k: text(r.get(k), 60) for k in ('host', 'opnsense', 'plugin')}
    out.update({k: whole(r.get(k)) for k in ('uptime', 'devices', 'incidents', 'bps_in', 'bps_out', 'cpu', 'mem', 'sent')})
    out['allow'] = allowed(r)
    out['managed'] = r.get('managed') if r.get('managed') in ('full', 'custom') and out['allow'] else 'custom' if out['allow'] else 'view'
    out['right'] = out['allow'].get('lists', 'view')
    out['zones'] = [{'key': text(z.get('key'), 32), 'name': text(z.get('name'), 60), 'ifs': [text(i, 32) for i in z.get('ifs', [])[:16]] if isinstance(z.get('ifs'), list) else []}
                    for z in (r.get('zones') if isinstance(r.get('zones'), list) else [])[:64] if isinstance(z, dict)]
    out['services'] = [{'name': text(s.get('name'), 60), 'ok': s.get('ok') is True} for s in (r.get('services') if isinstance(r.get('services'), list) else [])[:40] if isinstance(s, dict)]
    out['can'] = [c for c in CAN if c in r['can']] if isinstance(r.get('can'), list) else []
    out['ha'] = r.get('ha') if r.get('ha') in ('master', 'backup') else None
    out['ways'] = clean_ways(r.get('ways'))
    g = r.get('logs')
    out['logs'] = {'on': g.get('on') is True, 'queued': whole(g.get('queued')), 'dropped': whole(g.get('dropped'))} if isinstance(g, dict) else None
    return out


def clean_ways(w):
    """the ways this firewall lets distant ones in: wireguard {k: public key, e: address outside, q: port, n: 10.x.y}, tailscale / netbird: its address there"""
    w, out = w if isinstance(w, dict) else {}, {}
    g = w.get('wireguard')
    if isinstance(g, dict) and isinstance(g.get('e'), str) and valid_host(g['e']) and RE_WGKEY.fullmatch(str(g.get('k'))) and RE_NET.fullmatch(str(g.get('n'))) and whole(g.get('q'), 65535):
        out['wireguard'] = {'k': g['k'], 'e': g['e'], 'q': int(g['q']), 'n': g['n']}
    for m in MESH:
        try:
            if isinstance(w.get(m), str) and ipaddress.ip_address(w[m]).version == 4:
                out[m] = w[m]
        except ValueError:
            pass
    return out


class Fleet:
    def __init__(self, folder, clock=time.time):
        self.dir, self.clock, self.lock = os.path.join(folder, 'fleet'), clock, threading.RLock()
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.path = os.path.join(self.dir, 'fleet.json')
        self.codes, self.pairing, self.saved = {}, {}, 0          # open codes and half-finished couplings live in memory only
        self.bells, self.heard, self.hold = {}, {}, HOLD          # firewalls whose open call waits here (wait), and when the last one ended
        try:
            with open(self.path, encoding='utf-8') as f:
                self.d = json.load(f)['fw']
        except FileNotFoundError:
            self.d = {}
        except (ValueError, KeyError, TypeError):                # unreadable: kept aside, the app still starts, the firewalls have to be coupled again
            log.error('%s ist nicht lesbar und liegt jetzt als fleet.json.defekt daneben', self.path)
            os.replace(self.path, self.path + '.defekt')
            self.d = {}
        self.sink, self.sums = None, {}                          # sink: analyzer.py, takes the logs of the firewalls; sums: of the map of rule numbers we have of each
        self.rollout = None                                      # rollout.py puts itself here
        self.asks = None                                         # asks.py: what the pages of S.A.R.A.H. ask them
        self.sarahs = None                                       # sarahs.py: S.A.R.A.H. set up here for them
        self.backups = None                                      # backups.py too
        self.cert = own_cert(self.dir)
        with open(self.cert[0], 'rb') as f:
            self.fp = hashlib.sha256(x509.load_pem_x509_certificate(f.read()).public_bytes(serialization.Encoding.DER)).hexdigest()

    def save(self):
        tmp = self.path + '.tmp'
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
            json.dump({'fw': self.d}, f, separators=(',', ':'), ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        self.saved = self.clock()

    # ---------------------------------------------------------------- the owner's side (the app, after login)
    def add(self, name, area, place, tunnel, host, port, pair=False, via=''):
        name, host = text(name, 40), str(host or '').strip().strip('[]')
        if not name:
            raise FleetError('Gib der Firewall einen Namen.')
        if area not in AREAS or place not in PLACES or tunnel not in TUNNELS:
            raise FleetError('Ungültige Auswahl.')
        with self.lock:
            if any(f['name'].lower() == name.lower() for f in self.d.values()):
                raise FleetError('Diesen Namen gibt es schon.')
            if len(self.d) >= MAX_FW:
                raise FleetError('Mehr als %d Firewalls sind nicht möglich.' % MAX_FW)
            extra = {}
            if tunnel == 'wireguard' or tunnel in MESH:
                self._way(via, tunnel)                           # still offered?
                extra = {'via': str(via)}
                host, port = self._through(via, tunnel)
            self._address(host, port)
            fid = secrets.token_hex(6)
            self.d[fid] = {'name': name, 'area': area, 'place': place, 'tunnel': tunnel, 'host': host, 'port': int(port), 'pair': bool(pair), 'state': 'new', 'made': int(self.clock()), **extra}
            self.save()
        return fid

    @staticmethod
    def _address(host, port):
        if not valid_host(host):
            raise FleetError('Trage die Adresse ein, unter der die Firewall den SC Manager erreicht.')
        if not str(port).isdigit() or not 0 < int(port) < 65536:
            raise FleetError('Der Port muss zwischen 1 und 65535 liegen.')

    def _way(self, via, tunnel):
        h = self.d.get(str(via)) or {}
        way = ((h.get('report') or {}).get('ways') or {}).get(tunnel) if h.get('state') == 'active' else None
        if not way:
            raise FleetError('Keine deiner Firewalls lässt gerade andere auf diesem Weg herein. Schalte es dort unter System › SC Manager ein.')
        return h, way

    def _through(self, via, tunnel):
        """(address, port) of the central as a distant firewall calls it: the host's own address in the tunnel, its port is ours"""
        h, way = self._way(via, tunnel)
        return (way['n'] + '.1' if tunnel == 'wireguard' else way), h['port']

    def _inner(self, fid):
        """the last part of a firewall's address in the tunnel: kept while the entry lives, free ones first from 2"""
        f = self.d[fid]
        used = {x['tun']['i'] for k, x in self.d.items() if k != fid and x.get('via') == f['via'] and x.get('tun')}
        i = (f.get('tun') or {}).get('i')
        return i if i and i not in used else next(i for i in range(2, 255) if i not in used)

    def answer(self, fid, text_):
        """the firewall's answer code: its public tunnel key. From the host's next report on the tunnel is open for it"""
        cid, key, signed, mac = read_answer(text_)
        with self.lock:
            f, c = self._get(fid), self.codes.get(cid)
            if not c or c['fid'] != str(fid) or c['until'] < self.clock():
                raise FleetError('Dieser Antwortcode gehört nicht zum letzten Code, oder die Zeit ist um. Erzeuge einen neuen Code.')
            if not hmac.compare_digest(hmac.new(c['sec'].encode(), signed, hashlib.sha256).digest()[:16], mac):
                raise FleetError('Dieser Antwortcode stimmt nicht. Kopiere ihn auf der Firewall noch einmal.')
            if any(x.get('via') == f['via'] and (x.get('tun') or {}).get('k') == key for k, x in self.d.items() if k != str(fid)):
                raise FleetError('Dieser Antwortcode gehört zu einer anderen Firewall.')
            f['tun']['k'] = key
            f['state'], c['until'] = 'tunnel', self.clock() + TUN_TTL
            self.save()

    def _peers(self, via):
        """for the host: who may come through its WireGuard. Whoever is removed or uncoupled is missing here and loses the way"""
        return [{'k': f['tun']['k'], 'i': f['tun']['i']} for f in self.d.values() if f.get('via') == via and (f.get('tun') or {}).get('k')]

    def _get(self, fid):
        f = self.d.get(str(fid))
        if not f:
            raise FleetError('Diese Firewall gibt es nicht mehr.')
        return f

    def code(self, fid):
        """a new code; an older one for the same firewall is void from now on"""
        with self.lock:
            f = self._get(fid)
            if f['state'] == 'active':
                raise FleetError('Diese Firewall ist schon verbunden.')
            self._forget(fid)
            f['state'] = 'new'
            f.pop('key', None)
            f.pop('number', None)
            f.get('tun', {}).pop('k', None)
            more = {}
            if f.get('via'):
                f['host'], f['port'] = self._through(f['via'], f['tunnel'])
                if f['tunnel'] == 'wireguard':
                    w = self._way(f['via'], 'wireguard')[1]
                    f['tun'] = {'i': self._inner(fid)}
                    more = {'w': dict(w, i=f['tun']['i'])}
            ttl = TUN_TTL if f['tunnel'] in MESH else CODE_TTL   # there the plugin of the service may have to be installed first
            cid, sec = secrets.token_hex(6), secrets.token_urlsafe(18)
            self.codes[cid] = {'fid': fid, 'sec': sha(sec), 'until': self.clock() + ttl, 'tries': 0}
            self.save()
            return {'code': make_code({'a': f['host'], 'p': f['port'], 'f': self.fp, 'c': cid, 's': sec, 'n': f['name'], 't': f['tunnel'], **more}), 'until': int(self.clock() + ttl)}

    def _forget(self, fid):
        for d in (self.codes, self.pairing):
            for k in [k for k, v in d.items() if v['fid'] == fid]:
                del d[k]

    def confirm(self, fid, same):
        with self.lock:
            f = self._get(fid)
            if f['state'] != 'check':
                raise FleetError('Hier gibt es gerade nichts zu bestätigen.')
            self._forget(fid)
            if same:
                f.update(state='active', since=int(self.clock()))
            else:                                                # different numbers: this key is never accepted
                f.update(state='new')
                f.pop('key', None)
                f.get('tun', {}).pop('k', None)
            f.pop('number', None)
            self.save()

    def remove(self, fid):
        with self.lock:
            self._get(fid)
            n = sum(1 for f in self.d.values() if f.get('via') == str(fid))
            if n:
                raise FleetError('Über diese Firewall %s. Entferne zuerst diese.' % ('ist noch eine andere verbunden' if n == 1 else 'sind noch %d andere verbunden' % n))
            self._forget(fid)
            self._gone(str(fid), self.d[fid]['area'])
            del self.d[fid]
            self.save()
            self.ring(str(fid))                                  # it learns at once that its key is worth nothing any more

    def rename(self, fid, name, area):
        name = text(name, 40)
        with self.lock:
            f = self._get(fid)
            if not name or area not in AREAS or any(k != fid and x['name'].lower() == name.lower() for k, x in self.d.items()):
                raise FleetError('Der Name fehlt oder ist schon vergeben.')
            if area != f['area']:                                # the lists of the areas have nothing to do with each other
                self._gone(str(fid), f['area'])
            f.update(name=name, area=area)
            self.save()

    def public(self):
        """everything the app may show - neither the key's hash nor a code"""
        now = self.clock()
        with self.lock:
            out = []
            for fid, f in self.d.items():
                last = f.get('t', 0)
                e = {k: f.get(k) for k in ('name', 'area', 'place', 'tunnel', 'host', 'port', 'pair', 'state', 'number', 'since', 'via')}
                e.update(id=fid, last=last or None, silent=f['state'] == 'active' and now - last > SILENT, report=f.get('report'), live=f['state'] == 'active' and self.live(fid))
                e['code_until'] = next((int(c['until']) for c in self.codes.values() if c['fid'] == fid and c['until'] > now), None)
                out.append(e)
        return sorted(out, key=lambda e: (AREAS.index(e['area']), e['name'].lower()))

    # ---------------------------------------------------------------- the firewall's side (the port of the central) -> (HTTP status, answer)
    def ring(self, fid):
        """there is something for this firewall: its open call is answered now"""
        b = self.bells.get(fid)
        if b:
            b['go'] = True
            b['e'].set()

    def wait(self, d, free=lambda: None):
        """the open call of a firewall (central.py line): answered when somebody rings, after HOLD s otherwise. One for each firewall, a new one ends the
        old one. It carries nothing but the words "ask now"."""
        with self.lock:
            f, fid = self._who(d) if isinstance(d, dict) else None, str(d.get('id')) if isinstance(d, dict) else ''
            if not f:
                return 410, {'error': 'gone'}
            if f['state'] != 'active':
                return 202, {'state': 'check'}
            if fid in self.bells:
                self.bells[fid]['e'].set()
            b = self.bells[fid] = {'e': threading.Event(), 'go': bool(self.rollout and self.rollout.wants(fid))}
            if b['go']:
                b['e'].set()
        free()
        b['e'].wait(self.hold)
        with self.lock:
            if self.bells.get(fid) is b:
                del self.bells[fid]
                self.heard[fid] = self.clock()
        return 200, {'go': b['go']}

    def live(self, fid):
        """does an order reach it at once?"""
        return fid in self.bells or self.clock() - self.heard.get(fid, 0) < 15

    def call(self, path, d):
        fn = {'/pair': self._pair, '/pair2': self._pair2, '/report': self._report, '/bye': self._bye, '/backup': self._backup}.get(path)
        return fn(d) if fn and isinstance(d, dict) else (404, {'error': 'unknown'})

    def ask(self, d, free=lambda: None):
        """a question for S.A.R.A.H.'s model (sarahs.py)"""
        with self.lock:
            f = self._who(d) if isinstance(d, dict) else None
            if not f or f['state'] != 'active':
                return 410, {'error': 'gone'}
        return (200, self.sarahs.ask(str(d['id']), d, free)) if self.sarahs else (404, {'error': 'unknown'})

    def question(self, d, free=lambda: None):
        """the open call for what the pages of S.A.R.A.H. ask this firewall (asks.py)"""
        with self.lock:
            f = self._who(d) if isinstance(d, dict) else None
            if not f or f['state'] != 'active':
                return 410, {'error': 'gone'}
        return self.asks.call(str(d['id']), d, free) if self.asks else (404, {'error': 'unknown'})

    def _backup(self, d):
        """a piece of an encrypted configuration, to or from the firewall it belongs to (backups.py)"""
        with self.lock:
            f = self._who(d)
            if not f or f['state'] != 'active':
                return 410, {'error': 'gone'}
            f = dict(f)
        return self.backups.call(str(d.get('id')), f, d) if self.backups else (404, {'error': 'unknown'})

    def _pair(self, d):
        """step 1: code + hash of the new key + commitment -> our random number"""
        with self.lock:
            cid = str(d.get('cid'))
            c = self.codes.get(cid)
            if not c or c['until'] < self.clock():
                return 403, {'error': 'code'}
            if not hmac.compare_digest(c['sec'], sha(str(d.get('secret')))):
                c['tries'] += 1
                if c['tries'] >= TRIES:
                    del self.codes[cid]
                return 403, {'error': 'code'}
            if not all(RE_HEX.fullmatch(str(d.get(k))) for k in ('key', 'commit')):
                return 400, {'error': 'invalid'}
            del self.codes[cid]                                  # once
            n = secrets.token_hex(16)
            self.pairing[cid] = {'fid': c['fid'], 'key': d['key'], 'commit': d['commit'], 'n': n, 'until': self.clock() + 60, 'right': d.get('right')}
            return 200, {'n': n}

    def _pair2(self, d):
        """step 2: the firewall opens its commitment; from here on both know the six digits"""
        with self.lock:
            cid = str(d.get('cid'))
            p = self.pairing.pop(cid, None)
            if not p or not 16 <= len(str(d.get('n'))) <= 128 or p['until'] < self.clock() or p['fid'] not in self.d:
                return 403, {'error': 'code'}
            if not hmac.compare_digest(p['commit'], sha(str(d.get('n')))):
                return 403, {'error': 'commit'}
            f = self.d[p['fid']]
            f.update(state='check', key=sha(p['key']), number=number(self.fp, cid, p['key'], p['n'], str(d['n'])), report={'right': p['right'] if p['right'] in RIGHTS else 'view'}, t=0)
            self.save()
            return 200, {'id': p['fid']}

    def log_ok(self, fid, key):
        """may this connection bring logs? The key for it comes with the reports of the firewall and opens nothing else"""
        with self.lock:
            f = self.d.get(fid)
            return bool(self.sink and f and f['state'] == 'active' and f.get('logk') and hmac.compare_digest(f['logk'], sha(key)) and 'deck_logs' in (f.get('report') or {}).get('allow', {}))

    def _logs(self, fid, f, r):
        """what a report says about the logs -> our answer. None: nothing to send, or nobody here to take it"""
        if not self.sink or 'deck_logs' not in f['report'].get('allow', {}):
            return None
        g = r.get('logs') if isinstance(r, dict) else None
        if isinstance(g, dict):
            if RE_HEX.fullmatch(str(g.get('k'))) and f.get('logk') != g['k']:
                f['logk'] = g['k']
                self.save()
            if 'map' in g and RE_HEX.fullmatch(str(g.get('sum'))):
                self.sink.take_map(fid, g['map'])
                self.sums[fid] = g['sum']
            if g.get('sum') and g['sum'] == self.sums.get(fid):
                self.sink.map_now(fid, whole(g.get('now')) or 0)
        return {'ca': self.sink.cert_sha(), 'map': self.sums.get(fid)}

    def _gone(self, fid, area):
        if self.rollout:
            self.rollout.gone(fid, area)
        if self.sarahs:
            self.sarahs.gone(fid)
        if self.asks:
            self.asks.gone(fid)

    def _who(self, d):
        """key = the hash the firewall sent when it was coupled is made from its key; here the hash of that hash is stored"""
        f = self.d.get(str(d.get('id')))
        ok = f and f.get('key') and hmac.compare_digest(f['key'], sha(sha(str(d.get('key')))))
        return f if ok else None

    def _report(self, d):
        with self.lock:
            f = self._who(d)
            if not f:
                return 410, {'error': 'gone'}                    # removed here, or the numbers did not match
            if f['state'] != 'active':
                return 202, {'state': 'check'}
            if 'report' in d or 'ways' not in f['report']:             # in between a firewall only asks for the common lists
                f['report'] = clean(d.get('report'))
            f['t'] = int(self.clock())
            more = {'peers': self._peers(str(d['id']))} if 'wireguard' in f['report']['ways'] else {}
            if self.rollout:
                more.update(self.rollout.exchange(str(d['id']), f, d.get('lists')))
            if self.sarahs and isinstance(d.get('sarah'), dict):
                more['sarah'] = self.sarahs.exchange(str(d['id']), d['sarah'])
            logs = self._logs(str(d['id']), f, d.get('report'))
            if logs:
                more['logs'] = logs
            if self.clock() - self.saved > 300:                  # a restart shows the last known state; the disk is not written every minute
                self.save()
            return 200, {'state': 'active', 'name': f['name'], 'line': True, **({'ask': True} if self.asks else {}), **more}

    def _bye(self, d):
        with self.lock:
            f = self._who(d)
            if not f:
                return 410, {'error': 'gone'}
            f.update(state='left')
            self._gone(str(d['id']), f['area'])
            f.pop('key', None)
            f.pop('logk', None)
            f.get('tun', {}).pop('k', None)
            self.save()
            return 200, {'ok': True}


class Hub:
    """the port the firewalls call: TLS 1.2+, POST with a small JSON body, nothing else"""

    def __init__(self, fleet, port, host='0.0.0.0'):
        self.fleet, slots, here = fleet, threading.BoundedSemaphore(32), threading.local()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(*fleet.cert)

        class Handler(http.server.BaseHTTPRequestHandler):
            timeout, server_version, sys_version, protocol_version = 15, 'central', '', 'HTTP/1.0'

            def handle(self):
                """the logs of a firewall come here as well, as plain lines and not as HTTP: 'L <id> <key for logs> <line>' (analyzer.py take). No method of HTTP
                starts with this letter that we know"""
                try:
                    if self.rfile.peek(1)[:1] != b'L':
                        return super().handle()
                    first = self.rfile.readline(LOG_LINE)
                    if (m := RE_LOG.match(first)) is None or not first.endswith(b'\n'):
                        raise ValueError
                    fid, key = m[1].decode(), m[2].decode()
                    if not fleet.log_ok(fid, key):
                        raise ValueError
                except ValueError:
                    if fleet.sink:
                        with fleet.sink.lock:
                            fleet.sink.c['refused'] += 1
                    return None
                except OSError:
                    return None
                here.free()
                self.connection.settimeout(1800)                 # a quiet firewall may be silent for a while
                try:
                    fleet.sink.take(self.rfile, fid, key, first, lambda: fleet.log_ok(fid, key))
                except OSError:
                    pass                                         # it went away: what has arrived is kept
                return None

            def do_POST(self):
                try:
                    n = int(self.headers.get('Content-Length') or 0)
                    if not 0 < n <= MAX_BODY:
                        return self.answer(413, {'error': 'size'})
                    d = json.loads(self.rfile.read(n))
                except (ValueError, OSError, RecursionError):
                    return self.answer(400, {'error': 'invalid'})
                self.answer(*(fleet.wait(d, here.free) if self.path == '/wait' else fleet.ask(d, here.free) if self.path == '/ai' else fleet.question(d, here.free) if self.path == '/ask' else fleet.call(self.path, d)))

            def answer(self, status, d):
                b = json.dumps(d).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def log_message(self, fmt, *a):
                log.debug(fmt, *a)

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def process_request(self, sock, addr):
                if not slots.acquire(blocking=False):            # too many at once: hang up, a firewall asks again a minute later
                    return self.shutdown_request(sock)
                super().process_request(sock, addr)

            def process_request_thread(self, sock, addr):        # TLS in the caller's own thread: a slow one blocks nobody
                held = [1]

                def free():                                      # once: a firewall we know may wait without taking a place from the others
                    if held:
                        held.pop()
                        slots.release()
                here.free = free
                try:
                    sock.settimeout(15)
                    try:
                        tls = ctx.wrap_socket(sock, server_side=True)
                    except (ssl.SSLError, OSError):
                        return self.shutdown_request(sock)
                    super().process_request_thread(tls, addr)
                finally:
                    free()

            def handle_error(self, request, client_address):
                log.debug('central: %s', client_address, exc_info=True)

        self.srv = Server((host, port), Handler)
        self.port = self.srv.server_address[1]

    def start(self):
        threading.Thread(target=self.srv.serve_forever, daemon=True, name='central').start()
        return self

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()
