# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""SC Manager - the server: login, users and their rights, a fixed list of commands to the firewall, push, and the web app itself.

Threat model in short: the container holds the firewall's key, so whoever gets into this UI can use it. Hence: a password (hashed, rate limited)
and a second factor, rights that are checked here with every request (users.py; the page only hides what would be refused anyway), a log,
a session cookie (HttpOnly, SameSite=Strict, Secure on https), a header every state-changing call must carry (cross-site forms cannot send it),
a fixed command list instead of a proxy, strict headers (CSP), and a push subscription may only point to the known push services (no SSRF)."""
import base64
import ipaddress
import os
import re
import threading
import time
import urllib.parse

from flask import Flask, g, jsonify, redirect, request, send_file, send_from_directory, session
from flask.sessions import SecureCookieSessionInterface

from . import VERSION
from .notify import Poller, Pusher, note
from .cert import Cert, CertError
from .tls import TLS
from .opn import Opn, OpnError, PinMismatch, fmt_fp
from .store import Store
from .ai import Ai, AiError
from .analyzer import Analyzer
from .logs import Logs, BadQuery
from .runner import Runner
from .asks import RE_FW, Asks, Far, Watch
from .backups import Backups
from .cases import CaseError, Cases
from .fleet import Fleet, FleetError, Hub
from .areas import Areas
from .edits import Edits
from .mains import Mains
from .rollout import AREAS, RollError, Rollout, WrongPassword
from .sarahs import Sarahs
from .users import LOOK, PREPARE, RELEASE, UserError, Users, WrongLogin, level, make_code, norm, releases
from .ways import Ways

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static')
PUSH_HOSTS = ('fcm.googleapis.com', '.push.services.mozilla.com', '.push.apple.com', '.notify.windows.com', '.push.microsoft.com')


COMMANDS = {'analyze': 'Analyse gestartet', 'task': 'Auftrag', 'invnow': 'Untersuchung gestartet', 'do': 'Aktion ausgeführt', 'dismiss': 'Vorschlag verworfen', 'release': 'Eingriff aufgehoben',
            'deckset': 'Einstellung geändert', 'icase': 'Vorfall bearbeitet', 'inote': 'Notiz zum Vorfall', 'inorm': 'Als normal gemerkt', 'ihand': 'Vorfall übergeben', 'noaus': 'Not-Aus'}
AREA_NAME = {'own': 'Eigene', 'family': 'Freunde & Familie', 'client': 'Kunden'}


class Sessions(SecureCookieSessionInterface):
    def get_cookie_secure(self, app):
        return bool(request.is_secure)                        # Secure on https (also behind a proxy that says so), plain http only for a local trial


class Throttle:
    """5 wrong passwords from one address -> locked for a minute, doubling up to 15 minutes"""

    def __init__(self, clock=time.time):
        self.clock, self.d, self.lock = clock, {}, threading.Lock()

    def check(self, who):
        with self.lock:
            e = self.d.get(who)
            return max(0, int(e['until'] - self.clock())) if e and e['until'] > self.clock() else 0

    def fail(self, who):
        with self.lock:
            e = self.d.setdefault(who, {'n': 0, 'until': 0, 'lock': 60})
            e['n'] += 1
            if e['n'] >= 5:
                e['until'] = self.clock() + e['lock']
                e['lock'] = min(e['lock'] * 2, 900)
                e['n'] = 0

    def ok(self, who):
        with self.lock:
            self.d.pop(who, None)


def push_host_ok(endpoint, allow_any=False):
    u = urllib.parse.urlparse(endpoint)
    if allow_any:
        return u.scheme in ('http', 'https') and bool(u.hostname)
    h = (u.hostname or '').lower()
    if u.scheme != 'https' or not h or len(endpoint) > 700:
        return False
    try:
        ipaddress.ip_address(h)
        return False                                          # an IP address is never a push service
    except ValueError:
        pass
    return any(h == p or h.endswith(p) if p.startswith('.') else h == p for p in PUSH_HOSTS)


def create_app(env=None, start_poller=True):
    env = os.environ if env is None else env
    pw = env.get('UI_PASSWORD', '')
    if len(pw) < 8:
        raise RuntimeError('UI_PASSWORD fehlt oder ist kürzer als 8 Zeichen.')
    # the direct way to one firewall with an API key of OPNsense: only for an installation that has it. Without it every firewall is reached over its own connection
    direct = bool(env.get('OPNSENSE_KEY') or env.get('OPNSENSE_SECRET'))
    for k in ('OPNSENSE_URL', 'OPNSENSE_KEY', 'OPNSENSE_SECRET') if direct else ():
        if not env.get(k):
            raise RuntimeError('%s fehlt.' % k)
    if not direct and env.get('HUB_PORT') == '0':
        raise RuntimeError('HUB_PORT=0 schaltet die Verbindung der Firewalls ab. Ohne sie gibt es hier nichts zu verwalten.')
    app = Flask(__name__, static_folder=None)
    app.session_interface = Sessions()
    store = Store(env.get('DATA_DIR', '/data'))
    app.secret_key = store.secret_key()
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Strict', PERMANENT_SESSION_LIFETIME=30 * 86400, MAX_CONTENT_LENGTH=64 * 1024)
    if env.get('TRUST_PROXY') == '1':
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    opn = Opn(env['OPNSENSE_URL'], env['OPNSENSE_KEY'], env['OPNSENSE_SECRET'], store, verify=env.get('OPNSENSE_VERIFY', 'pin')) if direct else None
    pusher = Pusher(store, store.dir, env.get('VAPID_SUBJECT', 'mailto:sarah@localhost.localdomain'), env.get('NTFY_URL', ''), env.get('NTFY_TOPIC', ''), env.get('NTFY_TOKEN', ''))
    poller = Poller(opn, store, pusher, interval=max(15, int(env.get('POLL_SECONDS', '60') or 60)))
    users = Users(store.dir, pw, reset=env.get('UI_RESET_2FA') == '1')
    throttle, code_throttle = Throttle(), Throttle()
    allow_any_push = env.get('PUSH_ALLOW_ANY') == '1'                 # tests only
    analyzer = Analyzer(store.dir, env, default_allow=opn.host if opn else '') if env.get('ANALYZER_PORT', '6514') != '0' else None
    logs = Logs(analyzer) if analyzer else None
    runner = Runner() if opn and env.get('SARAH_RUNNER', '1') != '0' else None
    hub_port = int(env.get('HUB_PORT', '6515') or 0)                   # the central: firewalls report here (fleet.py), 0 = off
    fleet = Fleet(store.dir) if hub_port else None
    backups = Backups(fleet) if fleet else None                        # their encrypted configurations (backups.py)
    rollout = Rollout(fleet) if fleet else None                        # one change for several of them (rollout.py)
    mains = Mains(rollout) if rollout else None                        # the Main profile: one firewall as the template for others (mains.py)
    ways = Ways(rollout) if rollout else None                          # single ways between two sites through the tunnel (ways.py)
    edits = Edits(rollout) if rollout else None                        # single rules and objects of the firewalls (edits.py)
    areas = Areas(rollout) if rollout else None                        # every other area of the firewalls (areas.py)
    ai = Ai(store.dir, ways)                                           # a model of the owner's choice for S.A.R.A.H.'s questions (ai.py)
    if runner:
        runner.ask = ai.ask
    sarahs = Sarahs(rollout, ai) if rollout else None                  # S.A.R.A.H. for every firewall that chose so (sarahs.py)
    if runner and sarahs:
        runner.turn = sarahs.own_turn
    cert = Cert(store.dir, TLS, lambda title, text: pusher.send(note('cert', 'alert', title, text, tab='cert')))      # HTTPS for this app from Let's Encrypt
    if fleet:
        fleet.sink = analyzer                                          # their logs come over the same connection
    asks = Asks(rollout) if rollout else None                          # what the pages of S.A.R.A.H. ask a firewall, without a user and a key of it (asks.py)

    def sees(uid, fid):
        u, f = users.view(uid), fleet.d.get(fid) or {}
        return bool(u and not u['setup'] and level(u, area=f.get('area'), fid=fid) >= LOOK)
    twin = lambda: analyzer.home if opn and analyzer else None          # noqa: E731 - the firewall of the direct way, when it is connected here as well
    watch = Watch(asks, store, pusher, sees, twin, poller.interval) if asks else None
    if watch:
        asks.left = watch.gone
    cases = Cases(store.dir, analyzer, sarahs, watch, pusher, store, sees) if sarahs and analyzer else None      # events become cases, off until the owner turns it on (cases.py)
    old_lines = bool(not opn and analyzer and analyzer.sources().get(''))      # logs from the time of the direct way
    release_throttle = Throttle()
    rulemap = {'t': 0, 'v': {}}
    app.extensions['sarah'] = {'opn': opn, 'store': store, 'pusher': pusher, 'poller': poller, 'throttle': throttle, 'analyzer': analyzer, 'logs': logs, 'runner': runner, 'fleet': fleet, 'rollout': rollout, 'edits': edits, 'areas': areas, 'mains': mains, 'ways': ways, 'ai': ai, 'sarahs': sarahs, 'asks': asks, 'watch': watch, 'cases': cases, 'users': users, 'code_throttle': code_throttle, 'cert': cert}

    def err(msg, code=400, **kw):
        return jsonify(dict(error=msg, **kw)), code

    def guard(write=True, home=0, owner=False, setup=False, at=0):
        """None when allowed, else the error answer. home: what the firewall of S.A.R.A.H. needs (1 look, 2 act); owner: nobody else; setup: also
        while a new user has not finished (password, second factor); at: the same as home, for the firewall this request is about (pick)"""
        g.user = users.session(session)
        if not g.user:
            return err('Bitte anmelden.', 401, kind='login')
        if write:
            if request.headers.get('X-Requested-With') != 'sarah' or not request.is_json:
                return err('Anfrage abgelehnt.', 403)
        if g.user['setup'] and not setup:
            return err('Richte zuerst deinen Zugang fertig ein.', 403, kind='setup')
        if (owner and not g.user['owner']) or (home and level(g.user, home=True) < home):
            return denied()
        if at:
            g.fw = pick()
            if (level(g.user, home=True) if g.fw == '' else on_fw(g.fw) if g.fw else 0 if opn else LOOK) < (RELEASE if at > LOOK and g.fw else at):
                return denied()
        return None

    def choices():
        """the firewalls S.A.R.A.H.'s pages can show this user: '' = the one of the direct way, then the connected ones that allow it, the own ones first"""
        out = [('', opn.host)] if opn and level(g.user, home=True) >= LOOK else []
        L = [(i, f) for i, f in (fleet.d.items() if asks else ()) if on_fw(i) >= LOOK and i != twin() and (asks.why(i) or ('', 'offline'))[1] == 'offline']
        return out + [(i, f['name']) for i, f in sorted(L, key=lambda x: (AREAS.index(x[1]['area']), x[1]['name'].lower()))]

    def pick():
        """the firewall the page names (X-Fw), else the first one; None = there is none yet"""
        want = request.headers.get('X-Fw', '')
        if RE_FW.fullmatch(want) and fleet and want in fleet.d and want != twin():
            return want
        if opn and level(g.user, home=True) >= LOOK:
            return ''
        return next((i for i, _n in choices()), None)

    def there(by=None):
        """(the way to it, its last state) of the firewall of this request"""
        if g.fw == '':
            return opn, poller
        if g.fw is None:
            raise OpnError('Noch ist keine Firewall verbunden, die das dem SC Manager zeigt.', 'none')
        return Far(asks, g.fw, by), watch.of(g.fw)

    def denied():
        return err('Dafür hast du kein Recht. Das gibt dir der Inhaber.', 403, kind='right')

    def on_fw(fid):
        """what this user may do on one firewall (0-3)"""
        f = fleet.d.get(str(fid)) if fleet else None
        return level(g.user, area=f['area'], fid=str(fid)) if f else (3 if g.user['owner'] else 0)

    def on_area(a):
        return level(g.user, area=a) if a in AREAS or g.user['owner'] else 0

    def note_(what, detail='', bad=False, user=None):
        users.log(user or getattr(g, 'user', None), what, detail, request.remote_addr or '', bad)

    def names(ids):
        return ', '.join(fleet.d[str(i)]['name'] for i in (ids if isinstance(ids, list) else [ids]) if str(i) in fleet.d)

    def body():
        d = request.get_json(silent=True)
        return d if isinstance(d, dict) else {}

    def fw(cmd, value='', key=None):
        """one command to the firewall; a failure becomes a clear answer for the app (our own input check: 400, anything on the way: 502)"""
        secret = str(body().get('release') or '')[:500] if request.method == 'POST' and g.fw else ''      # a connected firewall takes an action only signed (asks.py)
        who = 'release:' + g.user['id']
        wait = release_throttle.check(who) if secret else 0
        if wait:
            return err('Zu viele Versuche. Bitte in %d Sekunden erneut versuchen.' % wait, 429, wait=wait)
        try:
            way, last = there((secret, me_key(), request.remote_addr or ''))
            r = way.command(cmd, value, key) if key is not None else way.command(cmd, value)
        except WrongPassword as e:
            release_throttle.fail(who)
            note_('S.A.R.A.H.: ' + COMMANDS.get(cmd, cmd), 'falsches Freigabe-Passwort', bad=True)
            return err(str(e), 400, kind='release')
        except RollError as e:
            return err(str(e))
        except OpnError as e:
            return err(str(e), 400 if e.kind in ('input', 'release') else 502, kind=e.kind)
        if secret:
            release_throttle.ok(who)
        if isinstance(r, dict) and r.get('error'):
            return err(str(r['error'])[:300], 400, kind='firewall')
        last.st_t = 0                                           # the next look at the state asks the firewall again
        if request.method == 'POST':
            note_('S.A.R.A.H.: ' + COMMANDS.get(cmd, cmd) + (', ' + way.host if g.fw else ''), value if cmd not in ('inote',) else str(value).split('|')[0])
        return jsonify({'ok': True, 'result': r})

    # ------------------------------------------------------------ headers on everything
    @app.after_request
    def headers(r):
        r.headers['Content-Security-Policy'] = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
                                                "manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        r.headers['X-Content-Type-Options'] = 'nosniff'
        r.headers['Referrer-Policy'] = 'no-referrer'
        r.headers['X-Frame-Options'] = 'DENY'
        r.headers['Permissions-Policy'] = 'camera=(), geolocation=(), microphone=(self)'
        if request.path.startswith('/api/'):
            r.headers['Cache-Control'] = 'no-store'
        return r

    # ------------------------------------------------------------ session
    @app.get('/healthz')
    def healthz():
        return jsonify({'ok': True, 'version': VERSION})

    @app.post('/api/login')
    def login():
        who = request.remote_addr or '?'
        wait = throttle.check(who)
        if wait:
            return err('Zu viele Versuche. Bitte in %d Sekunden erneut versuchen.' % wait, 429, wait=wait)
        if request.headers.get('X-Requested-With') != 'sarah':
            return err('Anfrage abgelehnt.', 403)
        b = body()
        name = str(b.get('name') or '')[:80]
        uid, miss = users.login(name, str(b.get('password') or '')[:500], str(b.get('code') or '')[:40]) if not code_throttle.check(users._find(name) or '-') else (None, 'later')
        if miss == 'later':                                     # somebody knows the password and guesses the digits: from any address, slowly
            return err('Zu viele falsche Codes. Bitte in %d Sekunden erneut versuchen.' % max(1, code_throttle.check(users._find(name) or '-')), 429)
        if miss == 'code':
            return err('Gib den Code aus deiner Authenticator-App ein.', 401, kind='code')
        if miss:
            throttle.fail(who)
            if miss == 'badcode':
                code_throttle.fail(uid)
            users.log(users.view(uid) if uid else {'name': name}, 'Anmeldung abgelehnt', 'falscher Code' if miss == 'badcode' else 'Name oder Passwort falsch', who, bad=True)
            return err('Der Code stimmt nicht.', 401, kind='code') if miss == 'badcode' else err('Name oder Passwort stimmen nicht.', 401)
        throttle.ok(who)
        code_throttle.ok(uid)
        signed_in(uid)
        users.log(users.view(uid), 'Angemeldet', '', who)
        return jsonify({'ok': True})

    def signed_in(uid):
        session.clear()
        session.update(users.cookie(uid))
        session.permanent = True

    @app.post('/api/logout')
    def logout():
        session.clear()
        return jsonify({'ok': True})

    def me_(u):
        if not u:
            return {'login': False, 'version': VERSION}
        return {'login': True, 'version': VERSION, 'user': dict(u, key=rollout.has_key(None if u['owner'] else u['id']) if rollout else ''), 'keys': bool(rollout and rollout.d['key'])}

    @app.get('/api/me')
    def me():
        return jsonify(me_(users.session(session)))

    # ------------------------------------------------------------ one's own access
    def checked(fn, who):
        """fn() asks for a password or a code: under a brake of its own -> (value, None) or (None, error answer)"""
        wait = throttle.check(who)
        if wait:
            return None, err('Zu viele Versuche. Bitte in %d Sekunden erneut versuchen.' % wait, 429, wait=wait)
        try:
            r = fn()
        except (WrongLogin, WrongPassword) as e:
            throttle.fail(who)
            return None, err(str(e), 401 if isinstance(e, WrongLogin) else 400)
        except (UserError, RollError) as e:
            return None, err(str(e))
        throttle.ok(who)
        return r, None

    def with_password(fn):
        """the login password once more, for what a stolen session must not be able to do"""
        def run():
            if not users.password_ok(g.user['id'], str(body().get('password') or '')[:500]):
                raise WrongLogin('Dein Passwort stimmt nicht.')
            return fn()
        return checked(run, 'own:' + g.user['id'])

    @app.post('/api/account/<what>')
    def account(what):
        no = guard(True, setup=True)
        if no:
            return no
        b, uid = body(), g.user['id']
        if g.user['setup'] and what != {'password': 'password', 'second': 'second'}[g.user['setup']] and not (what == 'secondon' and g.user['setup'] == 'second'):
            return err('Richte zuerst deinen Zugang fertig ein.', 403, kind='setup')
        out = {}
        if what == 'password':
            _r, no = checked(lambda: users.set_password(uid, b.get('new'), b.get('password')), 'own:' + uid)
            words = 'Eigenes Passwort geändert'
        elif what == 'second':                                    # a new secret; only a finished user is asked for the password again
            out, no = checked(lambda: users.second_start(uid), 'own:' + uid) if g.user['setup'] else with_password(lambda: users.second_start(uid))
            words = ''
        elif what == 'secondon':
            r, no = checked(lambda: users.second_on(uid, b.get('code')), 'own:' + uid)
            out, words = {'codes': r}, 'Zweiten Faktor eingerichtet'
        elif what == 'secondoff':
            _r, no = with_password(lambda: users.second_off(uid))
            words = 'Zweiten Faktor ausgeschaltet'
        elif what == 'rescue':
            r, no = with_password(lambda: users.new_rescue(uid))
            out, words = {'codes': r}, 'Neue Rettungscodes erzeugt'
        elif what == 'release' and rollout and not g.user['owner']:
            _r, no = checked(lambda: rollout.own_password(uid, norm(b.get('old')) if rollout.has_key(uid) == 'code' else b.get('old'), b.get('new')), 'own:' + uid)
            words = 'Eigenes Freigabe-Passwort festgelegt'
        else:
            return err('Nicht gefunden.', 404)
        if no:
            return no
        if words:
            note_(words)
        if what in ('password', 'secondon', 'secondoff'):
            signed_in(uid)                                        # every other session of this user has ended with that
        return jsonify(dict(out, ok=True, me=me_(users.view(uid))))

    # ------------------------------------------------------------ users: the owner only, every change with the password
    @app.get('/api/users')
    def users_get():
        no = guard(False, owner=True)
        return no or jsonify(users_())

    def users_(**more):
        return dict({'users': [dict(u, key=rollout.has_key(None if u['owner'] else u['id']) if rollout else '') for u in users.list()], 'keys': bool(rollout and rollout.d['key']), 'now': int(time.time())}, **more)

    @app.post('/api/users/<what>')
    def users_do(what):
        no = guard(True, owner=True)
        if no:
            return no
        b = body()
        uid = str(b.get('id') or '')
        was = users.view(uid) or {}

        def change():
            users.change(uid, b.get('name'), b.get('rights'))
            after(uid)

        def remove():
            users.remove(uid)
            after(uid)

        def restart():
            r = users.restart(uid)
            if rollout:
                rollout.revoke(uid)                                # the release password may be lost with the rest
            return r

        def grant():
            if not was or was['owner'] or not releases(was['rights']):
                raise UserError('Dieser Benutzer darf nichts freigeben.')
            code = make_code()
            rollout.grant(uid, b.get('release'), norm(code))
            return {'code': code, 'until': int(time.time()) + 7 * 86400}

        def after(i):
            u = users.view(i)
            if rollout and not (u and (u['owner'] or releases(u['rights']))):
                rollout.revoke(i)
            if not u or level(u, home=True) < LOOK:
                store.remove_sub(uid=i)
        does = {'add': (lambda: users.add(b.get('name'), b.get('rights')), 'Benutzer angelegt'), 'change': (change, 'Benutzer geändert'), 'restart': (restart, 'Neuer Startcode für Benutzer'),
                'remove': (remove, 'Benutzer entfernt'), 'grant': (grant, 'Freigabe-Code für Benutzer')}
        if what not in does or (what == 'grant' and not rollout):
            return err('Nicht gefunden.', 404)
        r, no = with_password(does[what][0])
        if no:
            return no
        note_(does[what][1], str(b.get('name') or was.get('name') or ''))
        return jsonify(users_(**({'made': dict(r, name=str(b.get('name') or was.get('name') or ''))} if isinstance(r, dict) else {})))

    @app.get('/api/protokoll')
    def protokoll():
        no = guard(False, owner=True)
        return no or jsonify({'entries': users.entries(request.args.get('user', '')), 'now': int(time.time())})

    # ------------------------------------------------------------ state for the app
    @app.get('/api/state')
    def state():
        no = guard(False, at=LOOK)
        if no:
            return no
        stale = False
        err_msg = kind = None
        here = {'fw': g.fw or '', 'fws': [{'id': i, 'name': n} for i, n in choices()], 'now': int(time.time()), 'push': {'key': pusher.public_key(), 'devices': len(store.subs()), 'ntfy': bool(pusher.ntfy)},
                'prefs': store.prefs(), 'version': VERSION, 'tls': TLS.public()}
        if g.fw is None:
            return jsonify(dict(here, none=True, status=None, inv=None, stale=False, health={}, pin=None, verify='line', host='', runner=None))
        opn, poller = there()
        if time.time() - getattr(poller, 'st_t', 0) > 3:
            try:
                st = opn.status()
                try:
                    inv = opn.command('inv')
                except OpnError:
                    inv = poller.inv
                with poller.lock:
                    poller.st, poller.inv, poller.st_t = st, inv, time.time()
                    poller.health.update(ok=True, error=None, kind=None, t=int(time.time()), ok_t=int(time.time()))
            except OpnError as e:
                stale, err_msg, kind = True, str(e), e.kind
                with poller.lock:
                    poller.health.update(ok=False, error=err_msg, kind=kind, t=int(time.time()))
        pin = store.get_pin() if not g.fw else None
        return jsonify(dict(here, status=poller.st, inv=poller.inv, stale=stale or poller.st is None, error=err_msg, kind=kind, now=int(time.time()),
                            health=poller.health, pin={'fp': fmt_fp(pin['fp']), 'since': pin['since']} if pin else None, verify=opn.verify,
                            host=opn.host, runner=runner.c if runner and not g.fw else None))

    # ------------------------------------------------------------ commands (fixed list)
    def simple(cmd, field=None):
        no = guard(True, at=2)
        if no:
            return no
        return fw(cmd, str(body().get(field, '')) if field else '')

    @app.post('/api/analyze')
    def analyze():
        return simple('analyze')

    @app.post('/api/task')
    def task():
        return simple('task', 'text')

    @app.get('/api/tasks')
    def tasks():
        no = guard(False, at=LOOK)
        return no or fw('tasks')

    @app.get('/api/inv')
    def inv():
        no = guard(False, at=LOOK)
        return no or fw('inv')

    @app.post('/api/inv/now')
    def invnow():
        return simple('invnow', 'ip')

    @app.post('/api/do')
    def do():
        return simple('do', 'id')

    @app.post('/api/dismiss')
    def dismiss():
        return simple('dismiss', 'id')

    @app.post('/api/release')
    def release():
        return simple('release', 'id')

    # ------------------------------------------------------------ protection (DECK › Schutzprofile): view and previews read only; applying is
    # /api/do with prf:/sup: and /api/release - the firewall checks everything again (sarahact.py), the app decides nothing itself
    def protect_call(**kw):
        no = guard(False, at=LOOK)
        if no:
            return no
        try:
            r = there()[0].protect(**kw)
        except OpnError as e:
            return err(str(e), 400 if e.kind == 'input' else 502, kind=e.kind)
        if r.get('error') and not r.get('zones'):
            return err(str(r['error'])[:300], 400, kind='firewall')
        return jsonify({'ok': True, 'result': r})

    @app.get('/api/protect')
    def protect():
        return protect_call()

    @app.get('/api/protect/plan')
    def protect_plan():
        return protect_call(zone=request.args.get('zone', ''), level=request.args.get('level', ''))

    @app.get('/api/protect/ids')
    def protect_ids():
        return protect_call(ids=request.args.get('level', ''))

    @app.post('/api/protect/set')
    def protect_set():
        no = guard(True, at=2)
        if no:
            return no
        b = body()
        return fw('deckset', str(b.get('value', '')), str(b.get('key', '')))

    # ------------------------------------------------------------ incidents (same work on them as on the DECK page)
    @app.get('/api/incidents')
    def incidents():
        no = guard(False, at=LOOK)
        return no or fw('incidents')

    @app.post('/api/incident/case')
    def incident_case():
        no = guard(True, at=2)
        if no:
            return no
        b = body()
        return fw('icase', '%s|%s:%s' % (b.get('ip', ''), b.get('status', ''), b.get('until', '')))

    @app.post('/api/incident/note')
    def incident_note():
        no = guard(True, at=2)
        if no:
            return no
        b = body()
        text = str(b.get('text', '')).strip()
        if not text or len(text) > 1000:
            return err('Eine Notiz braucht 1 bis 1000 Zeichen.')
        enc = base64.urlsafe_b64encode(text.encode('utf-8')).decode().rstrip('=')
        return fw('inote', '%s|%s' % (b.get('ip', ''), enc))

    @app.post('/api/incident/normal')
    def incident_normal():
        no = guard(True, at=2)
        if no:
            return no
        b = body()
        return fw('inorm', '%s|%s' % (b.get('ip', ''), b.get('name', '')))

    @app.post('/api/incident/handover')
    def incident_handover():
        no = guard(True, at=2)
        if no:
            return no
        return fw('ihand', str(body().get('ip', '')))

    # ------------------------------------------------------------ analyzer (logs of the firewall)
    @app.get('/api/analyzer')
    def analyzer_status():
        no = guard(False, home=LOOK)
        if no:
            return no
        return jsonify(analyzer.status() if analyzer else {'off': True})

    # ------------------------------------------------------------ monitoring: logs with filters
    def log_sites():
        """the firewalls whose logs this user may see: {id: name}. 'home': S.A.R.A.H.'s own one as long as we do not know it among the others"""
        home = analyzer.home if analyzer and fleet and analyzer.home in fleet.d else None
        out = {i: f['name'] for i, f in (fleet.d.items() if fleet else ()) if on_fw(i) >= LOOK or i == home and level(g.user, home=True) >= LOOK}
        if not home and level(g.user, home=True) >= LOOK and (opn or old_lines):
            out['home'] = 'S.A.R.A.H.'
        return out

    def logs_call(fn):
        """fn(the firewalls asked for). ?fw=id,id: only these, without it all this user may see"""
        no = guard(False)
        if no:
            return no
        may = log_sites() if logs else {}
        want = [x for x in request.args.get('fw', '').split(',') if x] or list(may)
        if logs and (not may or not set(want) <= set(may)) or not logs and level(g.user, home=True) < LOOK:
            return denied()
        sites = ['' if x in ('home', analyzer.home) else x for x in want] if logs else []
        if not logs:
            return err('Der Empfang der Protokolle ist aus (ANALYZER_PORT=0).', 404)
        try:
            return fn(sites)
        except BadQuery as e:
            return err(str(e))

    @app.get('/api/apps')
    def apps():
        """applications per device from the firewall (Zenarmor per device, Suricata mapped through NAT)"""
        no = guard(False, at=LOOK)
        if no:
            return no
        key = request.args.get('device', '')
        return fw('appdev', key) if key else fw('apps')

    @app.get('/api/logs/counts')
    def logs_counts():
        return logs_call(lambda s: jsonify(logs.counts(sites=s)))

    @app.get('/api/logs/sources')
    def logs_sources():
        def run(_s):
            last, L = analyzer.sources(), sorted(log_sites().items(), key=lambda x: x[1].lower())
            out = [{'id': i, 'name': n, 'last': last.get('' if i in ('home', analyzer.home) else i) or None} for i, n in L]
            return jsonify(sources=[x for x in out if x['id'] != 'home' or x['last'] or len(out) == 1])      # with firewalls that send by themselves the old way may never be used
        return logs_call(run)

    @app.get('/api/logs/rules')
    def logs_rules():
        def run(s):
            if opn and '' in s and time.time() - rulemap['t'] > 60:
                try:
                    rulemap['v'] = (opn.command('rulemap') or {}).get('rules') or {}
                    rulemap['t'] = time.time()
                except OpnError:
                    pass                                                  # names are a help, not a must
            own = (rulemap['v'] if opn else analyzer.names.get(analyzer.home, {})) if '' in s else {}
            return jsonify(dict(own, fw={i or analyzer.home or 'home': own if not i else analyzer.names.get(i, {}) for i in s}))      # flat: the page before 2.3
        return logs_call(run)

    @app.get('/api/logs/<kind>')
    def logs_search(kind):
        return logs_call(lambda s: jsonify(logs.search(kind, request.args, sites=s)))

    @app.get('/api/logs/<kind>/summary')
    def logs_summary(kind):
        return logs_call(lambda s: jsonify(logs.summary(kind, request.args, sites=s)))

    @app.get('/api/logs/<kind>/entry/<rid>')
    def logs_entry(kind, rid):
        return logs_call(lambda s: jsonify(logs.detail(kind, rid, sites=s)))

    @app.get('/api/logs/<kind>/csv')
    def logs_csv(kind):
        def run(s):
            names_ = log_sites()
            body_ = logs.csv(kind, request.args, sites=s, names=names_ if len(names_) > 1 else None)
            r = app.response_class(body_, mimetype='text/csv; charset=utf-8')
            r.headers['Content-Disposition'] = 'attachment; filename="sarah-%s-%s.csv"' % (kind, time.strftime('%Y%m%d-%H%M'))
            return r
        return logs_call(run)

    @app.post('/api/noaus')
    def noaus():
        no = guard(True, at=2)
        if no:
            return no
        if body().get('confirm') is not True:
            return err('Not-Aus bitte bestätigen.')
        return fw('noaus')

    # ------------------------------------------------------------ the central: firewalls that report here (stage 1: only their state)
    def fleet_(**more):
        """only what this user may see; the way through a firewall that is hidden stays unnamed"""
        see = [f for f in fleet.public() if on_fw(f['id']) >= LOOK]
        ids = {f['id'] for f in see}
        return jsonify({'now': int(time.time()), 'port': hub_port, 'version': VERSION, 'fw': [dict(f, via=f['via'] if f.get('via') in ids else None, may=on_fw(f['id'])) for f in see], 'me': me_(g.user)['user'],
                        'areas': {a: on_area(a) for a in AREAS}, 'asks': len(choices()), **more})

    @app.get('/api/fleet')
    def fleet_list():
        no = guard(False)
        # off: S.A.R.A.H. still works, so the page needs to know who is there
        return no or (fleet_() if fleet else jsonify({'now': int(time.time()), 'port': 0, 'version': VERSION, 'fw': [], 'off': True, 'me': me_(g.user)['user'], 'areas': {a: 0 for a in AREAS}}))

    @app.post('/api/fleet/<what>')
    def fleet_do(what):
        no = guard(True)
        if no:
            return no
        if not fleet:
            return err('Der Empfang der Firewalls ist aus (HUB_PORT=0).', 404)
        b = body()
        fid, area = str(b.get('id') or ''), str(b.get('area') or '')
        does = {'add': (lambda: {'id': fleet.add(b.get('name'), b.get('area'), b.get('place'), b.get('tunnel'), b.get('host'), b.get('port'), via=b.get('via') or '')}, 'Firewall angelegt'),
                'code': (lambda: fleet.code(fid), 'Code erzeugt'), 'answer': (lambda: fleet.answer(fid, b.get('answer')), 'Antwortcode eingegeben'), 'confirm': (lambda: fleet.confirm(fid, b.get('same') is True), 'Zahl verglichen'),
                'rename': (lambda: fleet.rename(fid, b.get('name'), b.get('area')), 'Firewall umbenannt'), 'remove': (lambda: fleet.remove(fid), 'Firewall entfernt')}
        if what not in does:
            return err('Nicht gefunden.', 404)
        # connecting, moving and removing need the highest right for the area, the new one too. A right for a single firewall is not enough to move it
        if not g.user['owner']:
            now_in = (fleet.d.get(fid) or {}).get('area')
            need = [area] if what == 'add' else [now_in] if what != 'rename' or area == now_in else [now_in, area]
            if any(on_area(a) < RELEASE for a in need) or (what == 'add' and b.get('via') and on_fw(b.get('via')) < LOOK):
                return denied()
        name = names(fid) or str(b.get('name') or '')
        try:
            extra = does[what][0]()
        except FleetError as e:
            return err(str(e))
        if what == 'remove':
            users.forget_fw(fid)
        note_(does[what][1], name + (' → ' + str(b.get('name'))[:40] if what == 'rename' else ' (nicht dieselbe)' if what == 'confirm' and b.get('same') is not True else ''))
        return fleet_(**(extra or {}))

    # ---- encrypted configurations. To see that there are some: the right to look. The file itself and deleting: the highest right there
    def on_kept(fid):
        x = backups.who(fid) if backups else None
        return 0 if not x else on_area(x['area']) if x['gone'] else on_fw(fid)

    @app.get('/api/backups')
    def backups_get():
        no = guard(False)
        return no or jsonify({'list': [dict(x, may=on_kept(x['fw'])) for x in (backups.public() if backups else []) if on_kept(x['fw']) >= LOOK], 'now': int(time.time())})

    @app.get('/api/backups/<fid>/<sha>')
    def backups_file(fid, sha):
        no = guard(False)
        if no:
            return no
        if on_kept(fid) < RELEASE:
            return denied()
        x = backups.file(fid, sha)
        if not x:
            return err('Diese Sicherung gibt es nicht mehr.', 404)
        name = re.sub(r'[^A-Za-z0-9-]+', '-', backups.who(fid)['name']).strip('-') or 'Firewall'
        note_('Sicherung geladen', '%s, %s' % (backups.who(fid)['name'], time.strftime('%d.%m.%Y %H:%M', time.localtime(x[1]['t']))))
        return send_file(x[0], mimetype='application/octet-stream', as_attachment=True, download_name='config-%s-%s.xml' % (name, time.strftime('%Y-%m-%d-%H%M', time.localtime(x[1]['t']))), max_age=0)

    @app.post('/api/backups/drop')
    def backups_drop():
        no = guard(True)
        if no:
            return no
        fid, sha = str(body().get('fw') or ''), str(body().get('id') or '')
        if on_kept(fid) < RELEASE:
            return denied()
        name, n = backups.who(fid)['name'], backups.drop(fid, sha)
        if not n:
            return err('Diese Sicherung gibt es nicht mehr.', 404)
        note_('Sicherung gelöscht', '%s, %d' % (name, n))
        return backups_get()

    # ---- common lists. The release password is asked for with every round and is throttled like the login, for each user apart
    def rolled(**more):
        p, m = rollout.public(), mains.public()
        p['areas'] = {a: dict(x, may=on_area(a)) for a, x in p['areas'].items() if on_area(a) >= LOOK}
        m['fw'] = {i: x for i, x in m['fw'].items() if on_fw(i) >= LOOK}
        if m['main'] and not sees_main():
            m['main'] = None
        e = {'fw': {i: x for i, x in edits.public()['fw'].items() if on_fw(i) >= LOOK}}
        a = {'fw': {i: x for i, x in areas.public()['fw'].items() if on_fw(i) >= PREPARE}}
        return jsonify(dict(p, main=m, rules=e, areas_=dict(a, tunnels=areas.tunnels(lambda i: on_fw(i) >= PREPARE)), ways=ways.public(lambda i: on_fw(i) >= LOOK), now=int(time.time()), **more))

    def sees_main():
        """the template comes from one of the own firewalls and says a lot about it"""
        src = (mains.d['main'] or {}).get('fw')
        return on_fw(src) >= LOOK if src in fleet.d else on_area('own') >= LOOK

    @app.get('/api/rollout')
    def rollout_get():
        no = guard(False)
        if no:
            return no
        return rolled() if rollout else jsonify({'key': '', 'areas': {}, 'main': {'main': None, 'fw': {}}, 'rules': {'fw': {}}, 'areas_': {'fw': {}}, 'ways': {'list': [], 'fw': {}}, 'now': int(time.time())})

    def me_key():
        return None if g.user['owner'] else g.user['id']

    @app.post('/api/rollout/<what>')
    def rollout_do(what):
        no = guard(True)
        if no:
            return no
        if not rollout:
            return err('Der Empfang der Firewalls ist aus (HUB_PORT=0).', 404)
        b = body()
        area, pw = str(b.get('area', '')), b.get('password')
        # (what it does, the right it needs for the area, its words in the log)
        does = {'edit': (lambda: rollout.edit(area, b.get('list'), b.get('op'), b.get('value'), b.get('note')), PREPARE, 'Listen: Entwurf geändert'), 'feeds': (lambda: rollout.feeds(area, b.get('feeds')), PREPARE, 'Listen: Bedrohungslisten gewählt'),
                'draft': (lambda: rollout.draft(area, b.get('id')), PREPARE, 'Listen: früheren Stand geholt'), 'local': (lambda: rollout.local(b.get('id'), b.get('list'), b.get('value'), b.get('what')), 0, 'Listen: Eintrag einer Firewall entschieden'),
                'check': (lambda: rollout.check(area, b.get('fw')), PREPARE, 'Listen: Vergleich gestartet'), 'rest': (lambda: rollout.rest(area), RELEASE, 'Listen: auf die übrigen verteilt'), 'cancel': (lambda: rollout.cancel(area), PREPARE, 'Listen: abgebrochen'),
                'release': (lambda: rollout.release(area, pw, b.get('fw'), b.get('first'), me_key()), RELEASE, 'Listen: freigegeben'), 'undo': (lambda: rollout.undo(area, pw, b.get('fw'), me_key()), RELEASE, 'Listen: zurückgenommen'),
                'password': (lambda: rollout.password(b.get('new'), b.get('old')), 0, 'Freigabe-Passwort geändert' if b.get('old') is not None else 'Freigabe-Passwort neu angelegt')}
        if what not in does:
            return err('Nicht gefunden.', 404)
        fn, need, words = does[what]
        if what == 'password' and not g.user['owner']:
            return denied()
        if what == 'local' and (on_fw(b.get('id')) < PREPARE or (b.get('what') == 'take' and on_area((fleet.d.get(str(b.get('id'))) or {}).get('area')) < PREPARE)):
            return denied()
        if need and on_area(area) < need:
            return denied()
        if what == 'cancel' and on_area(area) < RELEASE and ((rollout.d['areas'].get(area) or {}).get('round') or {}).get('first'):
            return denied()                                       # what somebody released is stopped only by somebody who may release
        detail = ': '.join(x for x in (AREA_NAME.get(area, ''), names(b.get('fw')) if isinstance(b.get('fw'), list) else names(b.get('id')), ('+ ' if b.get('op') == 'add' else '− ') + str(b.get('value') or '').strip().replace('\n', ', ') if what == 'edit' else str(b.get('value') or '') if what == 'local' else '') if x)
        return released(fn, what in ('release', 'undo') or (what == 'password' and b.get('old') is not None), words, detail)

    def released(fn, secret, words='', detail=''):
        """fn() under the brake for the release password -> the state for the page, or what it says is wrong"""
        who = 'release:' + g.user['id']
        wait = release_throttle.check(who) if secret else 0
        if wait:
            return err('Zu viele Versuche. Bitte in %d Sekunden erneut versuchen.' % wait, 429, wait=wait)
        try:
            fit = fn()
        except WrongPassword as e:
            release_throttle.fail(who)
            note_(words, 'falsches Freigabe-Passwort', bad=True)
            return err(str(e))
        except RollError as e:
            return err(str(e))
        if secret:
            release_throttle.ok(who)
        if words:
            note_(words, detail)
        return rolled(**({'fit': fit} if isinstance(fit, dict) else {}))

    @app.post('/api/main/<what>')
    def main_do(what):
        no = guard(True)
        if no:
            return no
        if not mains:
            return err('Der Empfang der Firewalls ist aus (HUB_PORT=0).', 404)
        b = body()
        fid, pw = str(b.get('id', '')), b.get('password')
        # (what it does, the right it needs on that firewall, its words in the log; '' = only looking)
        does = {'take': (lambda: mains.ask(fid, 'template'), RELEASE, 'Main-Profil: Vorlage übernommen'), 'here': (lambda: mains.ask(fid, 'here'), PREPARE, ''), 'pick': (lambda: mains.ask(fid, 'pick'), PREPARE, ''), 'picked': (lambda: mains.picked(fid), PREPARE, ''),
                'check': (lambda: mains.check(fid), PREPARE, 'Main-Profil: Prüfung gestartet'), 'forget': (mains.forget, RELEASE, 'Main-Profil: Vorlage gelöscht'), 'fit': (lambda: mains.fit(fid, b.get('c')), PREPARE, ''),
                'release': (lambda: mains.release(fid, pw, b.get('sha'), me_key()), RELEASE, 'Main-Profil: freigegeben'), 'undo': (lambda: mains.undo(fid, pw, me_key()), RELEASE, 'Main-Profil: zurückgenommen'), 'cancel': (lambda: mains.cancel(fid), RELEASE, 'Main-Profil: abgebrochen')}
        if what not in does:
            return err('Nicht gefunden.', 404)
        fn, need, words = does[what]
        # the template belongs to the own firewalls: replacing or deleting it needs the right for all of them, using it the right to see it
        if (on_area('own') < RELEASE if what in ('take', 'forget') else on_fw(fid) < need or (what != 'undo' and mains.d['main'] and not sees_main())):
            return denied()
        return released(fn, what in ('release', 'undo'), words, names(fid))

    @app.post('/api/rules/<what>')
    def rules_do(what):
        no = guard(True)
        if no:
            return no
        if not edits:
            return err('Der Empfang der Firewalls ist aus (HUB_PORT=0).', 404)
        if what == 'csv':
            request.max_content_length = 2200000                  # a table of rules, only for who is signed in
        b = body()
        texts = lambda v: [str(i) for i in v] if isinstance(v, list) else []      # noqa: E731
        F, also, rid, k, i = texts(b.get('fw')) if isinstance(b.get('fw'), list) else [str(b.get('fw') or '')], texts(b.get('also')), str(b.get('r') or ''), str(b.get('k') or ''), str(b.get('id') or '')
        fid = F[0] if F else ''
        if b.get('also') is not None and not isinstance(b['also'], list):
            return err('Ungültige Auswahl.')
        if what in ('rest', 'cancel'):
            F = [f for f, x in edits.public()['fw'].items() if (x['job'] or {}).get('r') == rid]

        def shown(made=None):
            f = edits.fit(fid)
            for m in ('twins', 'same'):                           # what stands on a firewall this user may not touch is not said
                f[m] = {n: L for n, L in ((n, [g for g in L if on_fw(g) >= PREPARE]) for n, L in f[m].items()) if L}
            return dict(f, made=made)

        def put():
            made = edits.put(fid, k, i, b.get('v'), at=b.get('at'), top=b['top'] if isinstance(b.get('top'), bool) else None, also=also, new=b.get('new') is True, seen=b.get('t'))
            return shown(made)
        # (what it does, the right it needs on every firewall concerned, its words in the log; '' = only looking)
        does = {'ask': (lambda: [edits.ask(f, 'rules') for f in F] and None, PREPARE, ''), 'pick': (lambda: edits.ask(fid, 'pick'), PREPARE, ''), 'picked': (lambda: edits.picked(fid), PREPARE, ''),
                'csv': (lambda: edits.csv(fid, b.get('csv'), b.get('del') is True), PREPARE, 'Regeln: CSV eingelesen' if b.get('csv') else 'Regeln: als CSV ausgegeben'), 'table': (lambda: edits.csv_got(fid), PREPARE, ''),
                'sections': (lambda: edits.sections(fid, b.get('names')) or shown(), PREPARE, 'Regeln und Objekte: Entwurf geändert'), 'get': (shown, PREPARE, ''),
                'put': (put, PREPARE, 'Regeln und Objekte: Entwurf geändert'), 'drop': (lambda: edits.drop(fid, k, i) or shown(), PREPARE, 'Regeln und Objekte: Entwurf geändert'), 'clear': (lambda: edits.clear(fid), PREPARE, 'Regeln und Objekte: Entwurf verworfen'),
                'settle': (lambda: edits.settle(fid, k, i, b.get('what')) or shown(), PREPARE, 'Regeln und Objekte: Entwurf geändert'), 'check': (lambda: edits.check(F), PREPARE, 'Regeln und Objekte: Prüfung gestartet'),
                'release': (lambda: edits.release(F, b.get('password'), b.get('shas'), b.get('first'), me_key()), RELEASE, 'Regeln und Objekte: freigegeben'), 'rest': (lambda: edits.rest(rid), RELEASE, 'Regeln und Objekte: auf die übrigen verteilt'),
                'cancel': (lambda: edits.cancel(rid), RELEASE, 'Regeln und Objekte: abgebrochen'), 'undo': (lambda: edits.undo(F, b.get('password'), me_key()), RELEASE, 'Regeln und Objekte: zurückgenommen')}
        if what not in does:
            return err('Nicht gefunden.', 404)
        fn, need, words = does[what]
        if any(on_fw(f) < need for f in F + also) or (not F and not g.user['owner']):
            return denied()
        said = str((b.get('v') or {}).get('name') or i) if isinstance(b.get('v'), dict) else i
        return released(fn, what in ('release', 'undo'), words, ': '.join(x for x in (names(F + also), said[:80] if what in ('put', 'drop', 'settle') else '') if x))

    @app.post('/api/areas/<what>')
    def areas_do(what):
        no = guard(True)
        if no:
            return no
        if not areas:
            return err('Der Empfang der Firewalls ist aus (HUB_PORT=0).', 404)
        b = body()
        texts = lambda v: [str(i) for i in v] if isinstance(v, list) else []      # noqa: E731
        F, also, things = texts(b.get('fw')) if isinstance(b.get('fw'), list) else [str(b.get('fw') or '')], texts(b.get('also')), texts(b.get('things'))
        fid, rid, thing, i, V = F[0] if F else '', str(b.get('r') or ''), str(b.get('thing') or ''), str(b.get('id') or ''), b.get('v')
        if what == 'many':
            T_ = b.get('tunnel') if isinstance(b.get('tunnel'), dict) else {}
            F = list(dict.fromkeys(([str(f) for f in b['plan']] if isinstance(b.get('plan'), dict) else []) + [f for f in texts(T_.get('fw')) if f in fleet.d]))
        if what in ('rest', 'cancel'):
            F = [f for f, x in areas.public()['fw'].items() if (x['job'] or {}).get('r') == rid]
        if what in ('clear', 'undo'):
            F = areas.both(what, F)
        if what == 'forget':
            F = list((areas.tunnels(lambda i: True).get(i) or {}).get('fw') or [])

        def shown():
            return areas.fit(fid, things)

        def put():
            areas.put(fid, thing, i, V, also=also, seen=b.get('t'), act=b.get('act'))
            return shown()
        # (what it does, the right it needs on every firewall concerned, its words in the log; '' = only looking)
        if what in ('look', 'seen'):                         # what is going on there: nothing of it changes anything
            if len(F) != 1 or on_fw(fid) < PREPARE:
                return denied()
            try:
                return jsonify({'id': areas.look(fid, thing, b.get('q'), b.get('page', 1))} if what == 'look' else areas.seen(fid, i))
            except RollError as e:
                return err(str(e))
        does = {'ask': (lambda: [areas.ask(f, things) for f in F] and None, PREPARE, ''), 'get': (shown, PREPARE, ''), 'put': (put, PREPARE, 'Bereiche: Entwurf geändert'), 'many': (lambda: areas.many(b.get('plan'), b.get('tunnel')), PREPARE, 'Bereiche: Tunnel im Entwurf' if b.get('tunnel') else 'Bereiche: Neues Netz im Entwurf'), 'forget': (lambda: areas.forget(i), PREPARE, 'Bereiche: Tunnel aus der Liste genommen'), 'drop': (lambda: areas.drop(fid, thing, i) or shown(), PREPARE, 'Bereiche: Entwurf geändert'),
                'clear': (lambda: areas.clear(fid), PREPARE, 'Bereiche: Entwurf verworfen'), 'settle': (lambda: areas.settle(fid, thing, i, b.get('what')) or shown(), PREPARE, 'Bereiche: Entwurf geändert'), 'check': (lambda: areas.check(F), PREPARE, 'Bereiche: Prüfung gestartet'),
                'release': (lambda: areas.release(F, b.get('password'), b.get('shas'), b.get('first'), me_key()), RELEASE, 'Bereiche: freigegeben'), 'rest': (lambda: areas.rest(rid), RELEASE, 'Bereiche: auf die übrigen verteilt'),
                'cancel': (lambda: areas.cancel(rid), RELEASE, 'Bereiche: abgebrochen'), 'undo': (lambda: areas.undo(F, b.get('password'), me_key()), RELEASE, 'Bereiche: zurückgenommen')}
        if what not in does:
            return err('Nicht gefunden.', 404)
        fn, need, words = does[what]
        if any(on_fw(f) < need for f in F + also) or (not F and not g.user['owner']):
            return denied()
        return released(fn, what in ('release', 'undo'), words, ': '.join(x for x in (names(F + also), thing[:40] if what in ('put', 'drop', 'settle') else '') if x))

    @app.post('/api/ways/<what>')
    def ways_do(what):
        no = guard(True)
        if no:
            return no
        if not ways:
            return err('Der Empfang der Firewalls ist aus (HUB_PORT=0).', 404)
        b = body()
        wid, ids = str(b.get('id') or ''), [str(i) for i in b.get('fw')] if isinstance(b.get('fw'), list) else []
        may = lambda I, n: all(on_fw(i) >= n for i in I) if I else g.user['owner']      # noqa: E731
        old = ways.d['ways'].get(wid)
        if what not in ('save', 'drop', 'release', 'cancel'):
            return err('Nicht gefunden.', 404)
        if (old and not may(ways.involved(old), PREPARE)) or (what in ('drop', 'save') and not old and not any(on_area(a) >= PREPARE for a in AREAS)) or (what in ('release', 'cancel') and not may(ids, RELEASE)):
            return denied()
        if what == 'save':
            try:
                w = ways.make(b, wid or None)
            except RollError as e:
                return err(str(e))
            if not may(ways.involved(w), PREPARE):
                return denied()
            return released(lambda: ways.put(w), False, 'Weg zwischen Standorten: ' + ('geändert' if old else 'angelegt'), '%s: %s Port %d' % (w['n'], w['dst']['ip'], w['dst']['port']))
        if what == 'drop':
            return released(lambda: ways.drop(wid), False, 'Weg zwischen Standorten: gelöscht', (old or {}).get('n', ''))
        if what == 'cancel':
            return released(lambda: [ways.cancel(i) for i in ids] and None, False, 'Wege: abgebrochen', names(ids))
        return released(lambda: ways.release(b.get('password'), ids, me_key()), True, 'Wege: freigegeben', names(ids))

    # ------------------------------------------------------------ S.A.R.A.H.'s own model
    def ai_state(**more):
        see = [dict({k: w[k] for k in ('id', 'n', 'entry')}, port=w['dst']['port']) for w in ways.public()['list'] if not w['src']['fw']] if ways else []
        return jsonify(dict(ai.public(), ways=see, runner=bool(runner), now=int(time.time()), **more))

    @app.get('/api/ai')
    def ai_get():
        no = guard(False, owner=True)
        return no or ai_state()

    @app.post('/api/ai/<what>')
    def ai_do(what):
        no = guard(True, owner=True)
        if no:
            return no
        b = body()
        does = {'models': (lambda: {'models': ai.models(str(b.get('way') or ''), b.get('url'))}, ''), 'set': (lambda: ai.set(b), 'KI: Modell gewählt'), 'nospare': (ai.no_spare, 'KI: Ersatz entfernt'), 'noquick': (ai.no_quick, 'KI: kleines Modell entfernt'), 'off': (ai.off, 'KI: wieder die der Firewall'), 'probe': (lambda: ai.probe(b.get('models'), b.get('home') is True), 'KI: Vergleich gestartet'), 'stop': (ai.stop, '')}
        if what not in does:
            return err('Nicht gefunden.', 404)
        try:
            more = does[what][0]()
        except AiError as e:
            return err(str(e))
        if does[what][1]:
            note_(does[what][1], str(b.get('model') or '')[:80])
        return ai_state(**(more or {}))

    # ------------------------------------------------------------ S.A.R.A.H. for all firewalls
    @app.get('/api/sarahs')
    def sarahs_get():
        no = guard(False, owner=True)
        return no or (jsonify(sarahs.public()) if sarahs else err('Der Empfang der Firewalls ist aus (HUB_PORT=0).', 404))

    @app.post('/api/sarahs/<what>')
    def sarahs_do(what):
        no = guard(True, owner=True)
        if no:
            return no
        if not sarahs:
            return err('Der Empfang der Firewalls ist aus (HUB_PORT=0).', 404)
        b = body()
        fid = str(b.get('fw') or '')
        name = (fleet.d.get(fid) or {}).get('name', '')
        does = {'set': (lambda: sarahs.put(b.get('set'), b.get('password')), True, 'S.A.R.A.H.: Einstellungen für alle freigegeben', ''),
                'guard': (lambda: sarahs.guard(fid, b.get('protect'), b.get('password')), True, 'S.A.R.A.H.: geschützte Geräte freigegeben', name),
                'serve': (lambda: sarahs.serve(fid, b.get('on')), False, 'S.A.R.A.H.: Firewall ' + ('wird bedient' if b.get('on') is True else 'wird nicht mehr bedient'), name)}
        if what not in does:
            return err('Nicht gefunden.', 404)
        fn, secret, words, detail = does[what]
        r = released(fn, secret, words, detail)
        return r if isinstance(r, tuple) else jsonify(sarahs.public())

    # ------------------------------------------------------------ cases of S.A.R.A.H. (cases.py), for the owner like her settings
    @app.get('/api/cases')
    def cases_get():
        no = guard(False, owner=True)
        return no or jsonify(cases.public() if cases else {'none': True})

    @app.post('/api/cases/<what>')
    def cases_do(what):
        no = guard(True, owner=True)
        if no:
            return no
        if not cases:
            return err('Dafür müssen die Protokolle der Firewalls hier ankommen (ANALYZER_PORT=0 schaltet das ab).', 404)
        b, state = body(), lambda x: 'an' if x is True else 'aus'
        try:
            if what == 'search':
                return jsonify({'found': cases.search(b.get('q'))})
            cases.do(what, b)
        except CaseError as e:
            return err(str(e))
        words = {'on': 'S.A.R.A.H.: Fälle ' + state(b.get('on')), 'online': 'S.A.R.A.H.: öffentliche Quellen ' + state(b.get('on')), 'source': 'S.A.R.A.H.: Quelle ' + state(b.get('on')),
                 'back': 'S.A.R.A.H.: Quelle auf den Stand davor', 'decide': 'S.A.R.A.H.: Fall bewertet', 'note': 'S.A.R.A.H.: Notiz gespeichert', 'unnote': 'S.A.R.A.H.: Notiz gelöscht'}.get(what)
        if words:
            note_(words, str(b.get('source') or '')[:20] or (fleet.d.get(str(b.get('fw') or '')) or {}).get('name', ''))
        return jsonify(cases.public())

    # ------------------------------------------------------------ settings, push, certificate
    @app.get('/api/prefs')
    def prefs_get():
        no = guard(False, home=LOOK)
        return no or jsonify(store.prefs())

    @app.post('/api/prefs')
    def prefs_set():
        no = guard(True, home=2)
        if no:
            return no
        try:
            return jsonify(store.set_prefs(body()))
        except ValueError as e:
            return err(str(e))

    @app.post('/api/push/subscribe')
    def push_sub():
        no = guard(True, home=LOOK)
        if no:
            return no
        s = body().get('subscription')
        k = (s or {}).get('keys') if isinstance(s, dict) else None
        b64 = re.compile(r'[A-Za-z0-9_\-]{10,200}={0,2}')
        if not (isinstance(s, dict) and isinstance(s.get('endpoint'), str) and isinstance(k, dict) and b64.fullmatch(str(k.get('p256dh', ''))) and b64.fullmatch(str(k.get('auth', '')))):
            return err('Ungültiges Abo.')
        if not push_host_ok(s['endpoint'], allow_any_push):
            return err('Dieser Push-Dienst wird nicht akzeptiert.')
        sid = store.add_sub({'endpoint': s['endpoint'], 'keys': {'p256dh': k['p256dh'], 'auth': k['auth']}}, request.headers.get('User-Agent', ''), g.user['id'])
        return jsonify({'ok': True, 'id': sid, 'devices': len(store.subs())})

    @app.post('/api/push/unsubscribe')
    def push_unsub():
        no = guard(True, home=LOOK)
        if no:
            return no
        ep = body().get('endpoint')
        return jsonify({'ok': True, 'removed': store.remove_sub(endpoint=ep) if isinstance(ep, str) else 0, 'devices': len(store.subs())})

    @app.post('/api/push/test')
    def push_test():
        no = guard(True, home=LOOK)
        if no:
            return no
        r = pusher.send(note('test', 'watch', 'SC Manager', 'Test: Meldungen kommen an.', 'more', 'test'))
        return jsonify({'ok': True, **r})

    def cert_state():
        return dict(cert.public(), tls=TLS.public(), proxy=env.get('TRUST_PROXY') == '1', now=int(time.time()))

    @app.get('/api/cert')
    def cert_get():
        no = guard(False, owner=True)
        return no or jsonify(cert_state())

    @app.post('/api/cert/<what>')
    def cert_do(what):
        no = guard(True, owner=True)
        if no:
            return no
        b = body()
        does = {'start': (lambda: cert.start(b.get('names'), b.get('token'), b.get('agree')), 'Zertifikat: neu eingerichtet'), 'now': (cert.now, 'Zertifikat: Erneuerung gestartet'), 'off': (cert.off, 'Zertifikat: ausgeschaltet')}
        if what not in does:
            return err('Nicht gefunden.', 404)
        try:
            if what == 'now':
                cert.now()
            else:                                                 # the token and the name of this app: only with the password
                _r, no = with_password(does[what][0])
                if no:
                    return no
        except CertError as e:
            return err(str(e))
        note_(does[what][1], ', '.join(cert.public()['names']))
        return jsonify(cert_state())

    @app.post('/api/pin/trust')
    def pin_trust():
        no = guard(True, owner=True)
        if no:
            return no
        if not opn:
            return err('Hier gibt es kein Zertifikat zu bestätigen.', 404)
        _r, no = with_password(lambda: None)
        if no:
            return no
        try:
            opn.trust_now()
        except OpnError as e:
            return err(str(e), 502, kind=e.kind)
        with poller.lock:
            poller.st_t = 0
        note_('Neues Zertifikat der Firewall angenommen')
        return jsonify({'ok': True, 'fp': fmt_fp(store.get_pin()['fp'])})

    # ------------------------------------------------------------ the web app
    @app.get('/alt')
    def index():                                                         # the old app is gone (Vale 26.12.2026); a bookmark leads to the new one
        return redirect('/', 302)

    @app.get('/')
    @app.get('/zentrale')                                                # the address before 1.14: bookmarks
    def zentrale():
        r = send_from_directory(STATIC, 'zentrale.html')
        r.headers['Cache-Control'] = 'no-cache'
        return r

    @app.get('/<path:name>')
    def static_file(name):
        if name.startswith('api/') or '..' in name:
            return err('Nicht gefunden.', 404)
        r = send_from_directory(STATIC, name)
        # code and styles are asked again each time (ETag: unchanged costs a 304) - after an update the new page shows at once, not an hour later
        r.headers['Cache-Control'] = 'no-cache' if name in ('sw.js', 'manifest.webmanifest') or name.endswith(('.js', '.css')) else 'public, max-age=3600'
        if name == 'sw.js':
            r.headers['Service-Worker-Allowed'] = '/'
        return r

    if start_poller:
        if opn:
            poller.start()
        cert.start_clock()
        if fleet:
            sarahs.start()
            watch.start()
            app.extensions['sarah']['hub'] = Hub(fleet, hub_port).start()
        if analyzer:
            if opn:
                analyzer.k2source = lambda: opn.command('rulemap')       # os-scdeck 1.89.7: core 2 lines get their policy (k2_relabel)
            if asks:
                analyzer.feeds_for = lambda site: bool((i := site or analyzer.home) and not (opn and not site) and asks.why(i, 'feed') is None)
                threading.Thread(target=analyzer.feed_all, args=(lambda site: Far(asks, site or analyzer.home), threading.Event()), daemon=True, name='feeds').start()
            analyzer.start()
            if cases:
                cases.start()
            if opn:
                threading.Thread(target=analyzer.feeder.run, args=(opn, analyzer, threading.Event()), daemon=True, name='feeder').start()
        if runner:
            threading.Thread(target=runner.run, args=(opn, threading.Event()), daemon=True, name='runner').start()
    return app
