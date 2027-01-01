# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""S.A.R.A.H. Analyzer: receives the firewall's logs (syslog-ng of OPNsense, plugin os-scdeck 0.60+) and keeps them in DuckDB,
so the firewall only sends and never evaluates (docs/ANALYZER-ENTWURF.md).

Lines, one per event (written by analyzer.py on the firewall):
  E <eve.json line>                     Suricata: alerts, drops ... (os-scdeck 2.x: only policies with an IPS profile)
  P <conn.log line>                     the proxy's connections, refused requests and virus finds (proxylog.py)
  N <flows.log line>                    the applications the nDPI sensor recognised (proxylog.py)
  S <ISO time> <program> <message>      firewall log (filterlog), logins/audit

  firewalls  the same lines also come over the connection a firewall has to the SC Manager anyway (port 6515, fleet.py Hub -> take()), each with its id
             and its key for logs in front: 'L <id> <key> E {...'. Every row keeps its firewall (site). '' = S.A.R.A.H.'s own firewall, which is
             all there was before 2.3; once we know its id there (set_home), its lines are kept under '' as well
  receiver   TCP or TLS (own certificate, made here once; the firewall trusts exactly this one - syslog-ng 4.12 checks the certificate,
             not the host name, checked on the test firewall). Only the addresses in ANALYZER_ALLOW may send (default: the firewall).
  queue      fixed size: a burst beyond it is dropped and counted, memory never grows without bound
  writer     batches every 2 s: Suricata lines through DuckDB's own JSON reader (fast), the rest in one insert
  retention  ANALYZER_DAYS (30) and ANALYZER_MAX_GB (20): hourly, the oldest data goes first
Counters (received, written, dropped, bad lines) are shown in the app; the firewall shows its own (sent, waiting, dropped)."""
import contextlib
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import queue
import re
import socket
import socketserver
import ssl
import threading
import time

from . import proxylog
from .logs import FW_COLS

log = logging.getLogger("sarah.analyzer")
LINE_MAX = 256 * 1024
QUEUE_MAX = 200000
BATCH_SECONDS = 2.0
ASK = 5                       # seconds: a running connection of a firewall is asked about its right again
LINES_MAX = 10                # connections of one firewall at once: four kinds of logs, and the old ones while it starts again
TABLES = ('eve', 'sys', 'fw', 'fw_h', 'eve_h')

# the fields the views read (logs.py) are columns of their own, so the full JSON ("raw") is only needed for the detail view of recent
# events and can be emptied after ANALYZER_RAW_DAYS (Vale 22.10.2026: 10.7 GB - every event was stored twice, as columns and as JSON)
EXTRA = (('cat', 'VARCHAR', "j->>'$.alert.category'"), ('sid', 'BIGINT', "TRY_CAST(j->>'$.alert.signature_id' AS BIGINT)"),
         ('tls_ver', 'VARCHAR', "j->>'$.tls.version'"), ('ja4', 'VARCHAR', "j->>'$.tls.ja4'"), ('url', 'VARCHAR', "j->>'$.http.url'"),
         ('agent', 'VARCHAR', "j->>'$.http.http_user_agent'"))
EVE_SQL = """
INSERT INTO eve (site, t, type, src, sport, dst, dport, proto, host, sig, sev, action, raw, %s)
SELECT ?, epoch(TRY_CAST(j->>'timestamp' AS TIMESTAMPTZ)), j->>'event_type', j->>'src_ip', TRY_CAST(j->>'src_port' AS INTEGER),
       j->>'dest_ip', TRY_CAST(j->>'dest_port' AS INTEGER), j->>'proto', COALESCE(j->>'$.tls.sni', j->>'$.http.hostname'), j->>'$.alert.signature',
       TRY_CAST(j->>'$.alert.severity' AS TINYINT), j->>'$.alert.action', j, %s
FROM (SELECT json AS j FROM read_json_objects(?, format='newline_delimited', ignore_errors=true)) WHERE j IS NOT NULL""" % (
    ', '.join(c for c, _t, _e in EXTRA), ', '.join(e for _c, _t, e in EXTRA))


# what only the rows of the proxy and nDPI have (proxylog.py), written directly - not derived from Suricata's JSON like EXTRA
PLAIN = (('app', 'VARCHAR'), ('pol', 'VARCHAR'), ('reason', 'VARCHAR'))

# hourly values (architecture phase 1, docs/ARCHITEKTUR-ZIELBILD.md): every complete hour of firewall and Suricata events is condensed
# into who -> where, action, rule, count, bytes and kept ANALYZER_HOURLY_DAYS (default 400) - a year of overview at a small size; the
# single rows stay ANALYZER_DAYS. Filled once an hour from complete hours only (rollup.upto), before raw rows are deleted.
# fw_h.bytes is the sum of the LOGGED packets' length - filterlog logs single packets (usually the first of a connection), not volume:
# never show it as traffic volume.
FW_H_SQL = ('CREATE TABLE IF NOT EXISTS fw_h (h DOUBLE, iface VARCHAR, action VARCHAR, dir VARCHAR, proto VARCHAR, src VARCHAR, dst VARCHAR, '
            'dport INTEGER, rid VARCHAR, n BIGINT, bytes BIGINT)')
EVE_H_SQL = ('CREATE TABLE IF NOT EXISTS eve_h (h DOUBLE, type VARCHAR, src VARCHAR, dst VARCHAR, dport INTEGER, host VARCHAR, sig VARCHAR, '
             'sev TINYINT, action VARCHAR, cat VARCHAR, n BIGINT)')
K2_EVERY = 60                 # seconds between two core 2 relabel runs (only when 'scdeck:<n>' lines wait)
K2_WINDOW = 2 * 86400         # lines older than this are not looked at again (the firewall keeps only its last load states)
K2_RID = "(rid LIKE 'scdeck:%' OR rid LIKE 'scdeck-in:%')"      # lines still carrying a number: head anchor, and the allows from outside
ROLL_SQL = 'CREATE TABLE IF NOT EXISTS rollup (name VARCHAR PRIMARY KEY, upto DOUBLE)'
ROLL = {'fw': ('fw_h', 'site, iface, action, dir, proto, src, dst, dport, rid', 'n, bytes', 'COUNT(*), SUM(len)'),
        'eve': ('eve_h', 'site, type, src, dst, dport, host, sig, sev, action, cat, app, pol', 'n', 'COUNT(*)')}


def addresses(spec):
    nets = []
    for x in (spec or '').split(','):
        x = x.strip()
        if x:
            try:
                nets.append(ipaddress.ip_network(x, strict=False))
            except ValueError:
                try:
                    for info in socket.getaddrinfo(x, None):
                        nets.append(ipaddress.ip_network(info[4][0]))
                except OSError:
                    log.warning("ANALYZER_ALLOW: %s not resolvable", x)
    return nets


def own_cert(d):
    """a self-made certificate for the receiver (10 years); the firewall pins it. Made once, kept in DATA_DIR/analyzer/tls."""
    cert, key = os.path.join(d, 'cert.pem'), os.path.join(d, 'key.pem')
    if os.path.isfile(cert) and os.path.isfile(key):
        return cert, key
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    os.makedirs(d, exist_ok=True)
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'S.A.R.A.H. Analyzer')])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(k, hashes.SHA256()))
    with open(key + '.tmp', 'wb') as f:
        f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(key + '.tmp', 0o600)
    os.replace(key + '.tmp', key)
    with open(cert + '.tmp', 'wb') as f:
        f.write(c.public_bytes(serialization.Encoding.PEM))
    os.replace(cert + '.tmp', cert)
    return cert, key


class Analyzer:
    def __init__(self, data_dir, env, default_allow=''):
        self.dir = os.path.join(data_dir, 'analyzer')
        os.makedirs(self.dir, exist_ok=True)
        try:
            os.chmod(self.dir, 0o700)                             # the logs are nobody else's business (a shared appdata folder)
        except OSError:
            pass                                                  # not our folder: the logs still have to be written
        self.port = int(env.get('ANALYZER_PORT', '6514') or 0)
        self.tls = env.get('ANALYZER_TLS', 'on') != 'off'
        self.days = max(1, int(env.get('ANALYZER_DAYS', '30') or 30))
        self.max_bytes = int(float(env.get('ANALYZER_MAX_GB', '20') or 20) * 1024 ** 3)
        self.raw_days = max(1, int(env.get('ANALYZER_RAW_DAYS', '3') or 3))     # full JSON / raw firewall line kept this long (detail view)
        self.hourly_days = max(1, int(env.get('ANALYZER_HOURLY_DAYS', '400') or 400))  # hourly values kept this long
        self.allow = addresses(env.get('ANALYZER_ALLOW') or default_allow)
        self.db_path = os.path.join(self.dir, 'logs.duckdb')
        self.q = queue.Queue(QUEUE_MAX)
        self.c = {'received': 0, 'written': 0, 'dropped_queue': 0, 'dropped_long': 0, 'bad': 0, 'refused': 0, 'connections': 0, 'last': 0, 'last_eve': 0, 'senders': {}}
        self.lock = threading.Lock()
        self.dblock = threading.Lock()
        self.stop_ev = threading.Event()
        self.server = None
        from .feeder import Feeder
        self.feeder = Feeder()
        self.feeds, self.feeds_for, self.eves = {'': self.feeder}, lambda site: False, {}      # of each firewall; main.py: does it want one?; its last line of Suricata
        self.k2source = None                                       # main.py: () -> the firewall's rulemap answer (k2_relabel)
        self.home, self.home_asked = self.read_home(self.dir), 0
        self.open = {}                                             # connections of each firewall
        self.maps, self.names, self.last = {}, {}, {}              # of each firewall: load states of its rules, their names, time of the last line
        import duckdb
        self.con = duckdb.connect(self.db_path)
        self.con.execute("SET threads = %d" % max(1, int(env.get('ANALYZER_THREADS', '2') or 2)))
        self.con.execute("SET memory_limit = '%s'" % (env.get('ANALYZER_MEMORY', '1GB') or '1GB'))
        self.con.execute("""CREATE TABLE IF NOT EXISTS eve (t DOUBLE, type VARCHAR, src VARCHAR, sport INTEGER, dst VARCHAR, dport INTEGER, proto VARCHAR,
                            host VARCHAR, sig VARCHAR, sev TINYINT, action VARCHAR, raw JSON)""")
        self.con.execute("CREATE TABLE IF NOT EXISTS sys (t DOUBLE, program VARCHAR, msg VARCHAR)")
        from .logs import FW_SQL, parse_filterlog
        self.con.execute(FW_SQL)
        for q in (FW_H_SQL, EVE_H_SQL, ROLL_SQL):
            self.con.execute(q)
        self.parse_fw = parse_filterlog
        self.migrate()
        self.compact()
        r = self.con.execute("SELECT MAX(t) FROM eve WHERE type NOT IN ('proxy', 'ndpi', 'web', 'virus')").fetchone()[0]
        self.c['last_eve'] = int(r or 0)                           # known again after a restart (feeder.run)
        self.cert = own_cert(os.path.join(self.dir, 'tls')) if self.tls else None

    # ------------------------------------------------------------ receiving
    def allowed(self, ip):
        if not self.allow:
            return False                                      # nobody configured: nobody may send
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in self.allow)

    def put(self, line, sender, site=''):
        with self.lock:
            self.c['received'] += 1
            self.c['last'] = int(time.time())
            self.last[site] = self.c['last']
            if line[:2] == b'E ':
                self.eves[site] = self.c['last']
                if not site:
                    self.c['last_eve'] = self.c['last']
            self.c['senders'][sender] = self.c['senders'].get(sender, 0) + 1
        try:
            if site and self.q.qsize() > QUEUE_MAX // 2:          # a flood from elsewhere leaves room for S.A.R.A.H.'s own firewall
                raise queue.Full
            self.q.put_nowait((site, line) if site else line)
        except queue.Full:
            with self.lock:
                self.c['dropped_queue'] += 1

    def handler(self):
        outer = self

        class H(socketserver.StreamRequestHandler):
            timeout = 600

            def handle(self):
                ip = self.client_address[0]
                if not outer.allowed(ip):
                    with outer.lock:
                        outer.c['refused'] += 1
                    return
                with outer.lock:
                    outer.c['connections'] += 1
                conn = self.connection
                if outer.tls:
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                    ctx.load_cert_chain(*outer.cert)
                    ctx.num_tickets = 0                       # no session tickets: a sender that never reads them gets no reset on close
                    try:
                        conn = ctx.wrap_socket(conn, server_side=True)
                    except (ssl.SSLError, OSError):
                        return
                try:
                    outer.read_lines(conn.makefile('rb'), ip)
                except (OSError, ssl.SSLError):
                    pass                                      # the sender went away: what arrived is kept
        return H

    def read_lines(self, f, ip):
        while not self.stop_ev.is_set():
            line = f.readline(LINE_MAX + 1)
            if not line:
                break
            if len(line) > LINE_MAX and not line.endswith(b'\n'):
                with self.lock:
                    self.c['dropped_long'] += 1
                while line and not line.endswith(b'\n'):      # skip the rest of the overlong line
                    line = f.readline(LINE_MAX + 1)
                continue
            self.put(line.rstrip(b'\r\n'), ip)

    def site(self, fid):
        return '' if fid == self.home else fid

    def take(self, f, fid, key, line, allowed):
        """the lines of one firewall over its connection to the SC Manager, until it goes or allowed() says no. Every line brings id and key along, so a part of
        a line (a message with a line break in it) is never taken for a line of its own"""
        head = ('L %s %s ' % (fid, key)).encode()
        with self.lock:
            if self.open.get(fid, 0) >= LINES_MAX:
                self.c['refused'] += 1
                return
            self.open[fid] = self.open.get(fid, 0) + 1
            self.c['connections'] += 1
        asked = time.monotonic()
        try:
            while line and not self.stop_ev.is_set():
                if time.monotonic() - asked > ASK:
                    if not allowed():
                        return
                    asked = time.monotonic()
                if len(line) > LINE_MAX and not line.endswith(b'\n'):
                    with self.lock:
                        self.c['dropped_long'] += 1
                    while line and not line.endswith(b'\n'):
                        line = f.readline(LINE_MAX + 1)
                elif line.startswith(head):
                    self.put(line[len(head):].rstrip(b'\r\n'), fid, self.site(fid))
                else:
                    with self.lock:
                        self.c['bad'] += 1
                line = f.readline(LINE_MAX + 1)
        finally:
            with self.lock:
                self.open[fid] -= 1
                if not self.open[fid]:
                    del self.open[fid]

    def take_map(self, fid, m):
        """the names of a firewall's rules and which number stood for which rule when: {rules, k2, now}. From somebody else's firewall, so every field is checked"""
        m = m if isinstance(m, dict) else {}
        R, K = m.get('rules') if isinstance(m.get('rules'), dict) else {}, m.get('k2') if isinstance(m.get('k2'), list) else []
        word = lambda a, b, n: isinstance(a, str) and isinstance(b, str) and len(a) <= 64 and len(b) <= n      # noqa: E731
        self.names[fid] = {a: re.sub(r'[\x00-\x1f\x7f]', ' ', b) for a, b in list(R.items())[:5000] if word(a, b, 200)}
        self.maps[fid] = {'now': 0, 'k2': [{'t': x['t'], 'rules': {a: b for a, b in list(x['rules'].items())[:5000] if word(a, b, 64)}} for x in K[-60:]
                          if isinstance(x, dict) and isinstance(x.get('t'), (int, float)) and isinstance(x.get('rules'), dict)]}

    def map_now(self, fid, t):
        """the firewall says at every report whether its map is still this one: lines up to then can be read with it, newer ones have to wait"""
        if fid in self.maps and abs(t - time.time()) < 3600:
            self.maps[fid]['now'] = t

    @staticmethod
    def read_home(d):
        try:
            with open(os.path.join(d, 'home'), encoding='ascii') as f:
                v = f.read(20).strip()
            return v if re.fullmatch(r'[0-9a-f]{12}', v) else None
        except (OSError, UnicodeError):
            return None

    def set_home(self, fid):
        """S.A.R.A.H.'s own firewall is connected here as well: one firewall, so its lines stay together"""
        if not re.fullmatch(r'[0-9a-f]{12}', str(fid)) or fid == self.home:
            return
        self.home = fid
        with open(os.path.join(self.dir, 'home.tmp'), 'w', encoding='ascii') as f:
            f.write(fid)
        os.replace(os.path.join(self.dir, 'home.tmp'), os.path.join(self.dir, 'home'))
        with self.dblock:
            for tb in TABLES:
                self.con.execute("UPDATE %s SET site = '' WHERE site = ?" % tb, [fid])
        with self.lock:
            self.last[''] = max(self.last.get('', 0), self.last.pop(fid, 0))

    def start(self):
        threading.Thread(target=self.writer, daemon=True, name='analyzer-writer').start()
        if not self.port:
            return
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        socketserver.ThreadingTCPServer.daemon_threads = True
        self.server = socketserver.ThreadingTCPServer(('0.0.0.0', self.port), self.handler())
        threading.Thread(target=self.server.serve_forever, daemon=True, name='analyzer-recv').start()
        log.info("analyzer listening on %d (%s), allowed: %s", self.port, 'TLS' if self.tls else 'TCP', ', '.join(map(str, self.allow)) or 'nobody')

    def stop(self):
        self.stop_ev.set()
        if self.server:
            self.server.shutdown()
            self.server.server_close()

    # ------------------------------------------------------------ writing
    def flush(self, lines):
        """lines: bytes (S.A.R.A.H.'s own firewall) or (id of the firewall, bytes)"""
        by = {}
        for x in lines:
            site, raw = x if isinstance(x, tuple) else ('', x)
            by.setdefault(self.site(site), []).append(raw)
        for site, L in by.items():
            self.store(site, L)

    def store(self, site, lines):
        eve, sysrows, fwrows, own, bad = [], [], [], [], 0
        for raw in lines:
            if raw.startswith(b'E '):
                eve.append(raw[2:])
            elif raw.startswith(b'P ') or raw.startswith(b'N '):
                try:
                    own += (proxylog.proxy_rows if raw[:1] == b'P' else proxylog.flow_rows)(raw[2:].decode('utf-8', 'replace'))
                except (ValueError, TypeError, OverflowError):
                    bad += 1
            elif raw.startswith(b'S '):
                p = raw[2:].decode('utf-8', 'replace').split(' ', 2)
                if len(p) == 3:
                    try:
                        t = datetime.datetime.fromisoformat(p[0]).timestamp()
                    except ValueError:
                        t = time.time()
                    f = self.parse_fw(p[2]) if p[1] == 'filterlog' else None
                    if f:
                        fwrows.append((t, f['rid'], f['iface'], f['action'], f['dir'], f['ipv'], f['proto'], f['src'], f['sport'], f['dst'], f['dport'], f['len'], f['rulenr'], p[2][:2000], site))
                    else:
                        sysrows.append((t, p[1][:64], p[2][:4000], site))
                else:
                    bad += 1
            else:
                bad += 1
        written = 0
        with self.dblock:
            if eve:
                path = os.path.join(self.dir, 'batch.ndjson')
                with open(path, 'wb') as f:
                    f.write(b'\n'.join(eve) + b'\n')
                before = self.con.execute('SELECT COUNT(*) FROM eve').fetchone()[0]
                with self.late('eve'):
                    self.con.execute(EVE_SQL, [site, path])
                if not site or self.feeds_for(site):
                    try:
                        self.feeds.setdefault(site, type(self.feeder)()).pick(self.con, path)               # what the DECK on the firewall needs (Analyzer mode)
                    except Exception:
                        log.exception('analyzer: feed records not picked')
                n = self.con.execute('SELECT COUNT(*) FROM eve').fetchone()[0] - before
                written += n
                bad += len(eve) - n
                os.remove(path)
            if own:
                with self.late('eve'):
                    n = self.insert('eve', (*proxylog.COLS, 'site'), [[*(r.get(c) for c in proxylog.COLS), site] for r in own])
                written += n
                bad += len(own) - n
            if sysrows:
                n = self.insert('sys', ('t', 'program', 'msg', 'site'), sysrows)
                written += n
                bad += len(sysrows) - n
            if fwrows:
                with self.late('fw'):
                    n = self.insert('fw', (*FW_COLS, 'site'), fwrows)
                written += n
                bad += len(fwrows) - n
        with self.lock:
            self.c['written'] += written
            self.c['bad'] += bad

    @contextlib.contextmanager
    def late(self, src):
        """around an insert into eve or fw (caller holds dblock): rows of hours that are condensed already are added to the hourly values, too.
        They come when the firewall delivers its disk buffer, and when it starts sending the proxy's log (up to seven days at once)."""
        dst, keys, vals, agg = ROLL[src]
        self.con.execute('BEGIN')
        try:
            last = self.con.execute('SELECT COALESCE(MAX(rowid), -1) FROM %s' % src).fetchone()[0]
            yield
            upto = self.con.execute('SELECT upto FROM rollup WHERE name = ?', [src]).fetchone()
            if upto:
                self.con.execute('INSERT INTO %s (h, %s, %s) SELECT floor(t / 3600) * 3600, %s, %s FROM %s WHERE rowid > ? AND t < ? GROUP BY ALL' % (dst, keys, vals, keys, agg, src),
                                 [last, upto[0]])
            self.con.execute('COMMIT')
        except BaseException:
            self.con.execute('ROLLBACK')
            raise

    def insert(self, table, cols, rows):
        """rows into a table through a JSON file, the way eve.json's lines go in (caller holds dblock) -> rows written. executemany takes about
        2.6 ms a row in DuckDB: 380 rows a second at most, with the views waiting for the lock all the while."""
        info = [(r[1], r[2]) for r in self.con.execute("PRAGMA table_info('%s')" % table).fetchall()]
        typ = dict(info)
        cols = list(cols or [c for c, _t in info])
        path = os.path.join(self.dir, 'rows.ndjson')
        with open(path, 'w', encoding='utf-8', errors='replace', newline='\n') as f:
            for r in rows:                                       # NUL and lone surrogates are valid in JSON but not in a VARCHAR
                f.write(json.dumps({c: v.replace('\0', '') if isinstance(v, str) else v for c, v in zip(cols, r)}, ensure_ascii=False) + '\n')
        try:
            names = ', '.join('"%s"' % c for c in cols)
            spec = ', '.join('"%s": \'%s\'' % (c, typ[c].replace('JSON', 'VARCHAR')) for c in cols)    # JSON: text that is parsed on insert
            return self.con.execute("INSERT INTO %s (%s) SELECT %s FROM read_json(?, format='newline_delimited', columns={%s}, ignore_errors=true, "
                                    "maximum_object_size=16777216)" % (table, names, names, spec), [path]).fetchone()[0]
        finally:
            os.remove(path)

    def writer(self):
        last_clean = last_k2 = 0
        while not self.stop_ev.is_set():
            lines, end = [], time.time() + BATCH_SECONDS
            while time.time() < end and len(lines) < 50000:
                try:
                    lines.append(self.q.get(timeout=max(0.05, end - time.time())))
                except queue.Empty:
                    pass
            if lines:
                try:
                    self.flush(lines)
                except Exception:
                    log.exception("analyzer: batch not written")
                    with self.lock:
                        self.c['bad'] += len(lines)
            if time.time() - last_k2 > K2_EVERY:
                last_k2 = time.time()
                try:
                    self.k2_relabel()
                except Exception:
                    log.exception("analyzer: core 2 lines not relabelled")
            if time.time() - last_clean > 3600:
                last_clean = time.time()
                try:
                    self.clean()
                except Exception:
                    log.exception("analyzer: clean-up failed")

    def k2_relabel(self, now=None):
        """os-scdeck 1.89.7 policy core 2: a rule inside the anchor logs as 'scdeck:<n>', and pf numbers the anchor anew on every
        load (the allows from outside log as 'scdeck-in:<n>', an anchor of their own) - a stored number would name today's policy for a line of last week. Lines (and complete hours) are rewritten to the
        label that was valid when they were written ('K2:<policy>'), with the firewall's recorded load states; what is newer than
        the firewall's answer or older than its oldest state keeps its number. Asks the firewall only while such lines wait."""
        now = now or time.time()
        with self.dblock:
            wait = {r[0] for r in self.con.execute("SELECT DISTINCT site FROM fw WHERE " + K2_RID + " AND t > ?", [now - K2_WINDOW]).fetchall()}
            others = self.con.execute("SELECT COUNT(*) FROM (SELECT 1 FROM fw WHERE site <> '' LIMIT 1)").fetchone()[0]
        done = 0
        if self.k2source and ('' in wait or not self.home and others and now - self.home_asked > 600):      # it also says which of the connected ones it is
            self.home_asked = now
            m = self.k2source() or {}
            if m.get('central') in self.maps or m.get('central') in self.last:
                self.set_home(m['central'])
            done += self.k2_apply(m)
        for site in wait:
            m = self.maps.get(site or self.home) if site or not self.k2source else None      # without the direct way its own connection brings the names
            if m:
                done += self.k2_apply(m, site)
        return done

    def k2_apply(self, m, site=''):
        """m = sarah.py rulemap: {'k2': [{'t', 'rules': {'scdeck:<n>': label}}], 'now': firewall time} -> rows rewritten"""
        sts = sorted((x for x in m.get('k2') or [] if isinstance(x, dict) and isinstance(x.get('t'), (int, float))), key=lambda x: x['t'])
        upto = float(m.get('now') or 0)
        rows = []
        for i, st in enumerate(sts):
            hi = min(sts[i + 1]['t'] if i + 1 < len(sts) else upto, upto)
            for rid, lab in (st.get('rules') or {}).items():
                if isinstance(rid, str) and rid.startswith(('scdeck:', 'scdeck-in:')) and isinstance(lab, str) and lab.startswith('K2:') and st['t'] < hi:
                    rows.append((rid, lab[:64], float(st['t']), float(hi)))
        if not rows:
            return 0
        done = 0
        with self.dblock:
            self.con.execute('CREATE TEMP TABLE IF NOT EXISTS k2map (rid VARCHAR, lab VARCHAR, lo DOUBLE, hi DOUBLE)')
            self.con.execute('DELETE FROM k2map')
            self.con.executemany('INSERT INTO k2map VALUES (?, ?, ?, ?)', rows)
            for table, col, width in (('fw', 't', 0), ('fw_h', 'h', 3600)):          # an hour only when it lies in one state
                done += self.con.execute('UPDATE %s SET rid = k2map.lab FROM k2map WHERE %s.rid = k2map.rid AND %s.%s >= k2map.lo '
                                         'AND %s.%s + %d <= k2map.hi AND %s.site = ?' % (table, table, table, col, table, col, width, table), [site]).fetchone()[0]
            self.con.execute('DELETE FROM k2map')
        return done

    def feed_all(self, way, stop):
        """what the DECK on each connected firewall needs of its own lines (feeder.py), over its connection; the one of the direct way has Feeder.run"""
        while not stop.wait(60):
            for site in {'', *self.eves}:
                if not self.feeds_for(site):
                    if site:
                        self.feeds.pop(site, None)
                    continue
                now = time.time()
                f = self.feeds.setdefault(site, type(self.feeder)())
                f.deliver(way(site), 0 <= now - self.last.get(site, 0) < 600 and now - max(self.eves.get(site, 0), self.c['last_eve'] if not site else 0) < 86400)

    def rollup(self, now=None):
        """complete hours of fw and eve into fw_h / eve_h (each hour once: rollup.upto) -> rows written"""
        now = now or time.time()
        end = int(now // 3600) * 3600                              # the running hour is not complete yet
        done = 0
        with self.dblock:
            for src, (dst, keys, vals, agg) in ROLL.items():
                r = self.con.execute('SELECT upto FROM rollup WHERE name = ?', [src]).fetchone()
                start = r[0] if r else self.con.execute('SELECT floor(MIN(t) / 3600) * 3600 FROM %s' % src).fetchone()[0]
                if start is None or start >= end:
                    continue
                before = self.con.execute('SELECT COUNT(*) FROM %s' % dst).fetchone()[0]
                self.con.execute('INSERT INTO %s (h, %s, %s) SELECT floor(t / 3600) * 3600, %s, %s FROM %s WHERE t >= ? AND t < ? GROUP BY ALL' % (dst, keys, vals, keys, agg, src),
                                 [start, end])
                done += self.con.execute('SELECT COUNT(*) FROM %s' % dst).fetchone()[0] - before
                self.con.execute('INSERT OR REPLACE INTO rollup VALUES (?, ?)', [src, end])
        return done

    def clean(self, now=None):
        """retention: older than ANALYZER_DAYS goes (after its hours were condensed); above ANALYZER_MAX_GB the oldest day goes until it
        fits (DuckDB reuses the freed space); hourly values older than ANALYZER_HOURLY_DAYS go"""
        now = now or time.time()
        self.rollup(now)
        with self.dblock:
            for tb in ('fw_h', 'eve_h'):
                self.con.execute('DELETE FROM %s WHERE h < ?' % tb, [now - self.hourly_days * 86400])
            for tb in ('eve', 'sys', 'fw'):
                self.con.execute('DELETE FROM %s WHERE t < ? OR t > ?' % tb, [now - self.days * 86400, now + 86400])      # from the future: a clock that is wrong
            self.con.execute('CHECKPOINT')
            for _ in range(self.days * 2):
                if self.used() <= self.max_bytes:
                    break
                r = self.con.execute('SELECT site, MIN(t) FROM (SELECT site, t FROM eve UNION ALL SELECT site, t FROM sys UNION ALL SELECT site, t FROM fw) '
                                     'GROUP BY site ORDER BY COUNT(*) DESC LIMIT 1').fetchone()      # a firewall that sends very much does not push the others out
                if r is None:
                    break
                for tb in ('eve', 'sys', 'fw'):
                    self.con.execute('DELETE FROM %s WHERE site = ? AND t < ?' % tb, [r[0], r[1] + 86400])
                self.con.execute('CHECKPOINT')
                if self.used() > self.max_bytes and self.con.execute('SELECT COUNT(*) FROM eve').fetchone()[0] == 0:
                    break
            for tb in ('eve', 'fw'):                    # the full raw form only for the recent days: every view reads the columns
                self.con.execute('UPDATE %s SET raw = NULL WHERE raw IS NOT NULL AND t < ?' % tb, [now - self.raw_days * 86400])
            self.con.execute('CHECKPOINT')

    def compact(self, min_free=0.3):
        """DuckDB reuses freed blocks but never gives them back to the file system: at the start, when more than min_free of the file is
        free, everything is copied into a fresh file, the row counts are compared, and only then the files are swapped - else the old
        file stays as it was. -> bytes saved (0 when nothing was done)"""
        try:
            info = self.con.execute('PRAGMA database_size').fetchone()
            cols = [d[0] for d in self.con.description]
            row = dict(zip(cols, info))
            total, free = int(row.get('total_blocks') or 0), int(row.get('free_blocks') or 0)
            if not total or free / total < min_free:
                return 0
            before = self.size()
            new = self.db_path + '.compact'
            for p in (new, new + '.wal'):
                if os.path.exists(p):
                    os.remove(p)
            counts = {tb: self.con.execute('SELECT COUNT(*) FROM %s' % tb).fetchone()[0] for tb in ('eve', 'sys', 'fw')}
            name = self.con.execute('SELECT current_database()').fetchone()[0]
            self.con.execute("ATTACH '%s' AS compact_db" % new.replace("'", "''"))
            self.con.execute('COPY FROM DATABASE "%s" TO compact_db' % name)
            same = all(self.con.execute('SELECT COUNT(*) FROM compact_db.%s' % tb).fetchone()[0] == n for tb, n in counts.items())
            self.con.execute('DETACH compact_db')
            if not same:
                os.remove(new)
                log.warning('analyzer: compaction skipped - row counts differ')
                return 0
            import duckdb
            self.con.execute('CHECKPOINT')
            self.con.close()
            os.replace(new, self.db_path)
            if os.path.exists(self.db_path + '.wal'):
                os.remove(self.db_path + '.wal')
            self.con = duckdb.connect(self.db_path)
            log.info('analyzer: database compacted %d -> %d bytes', before, self.size())
            return max(0, before - self.size())
        except Exception:
            log.exception('analyzer: compaction failed - the database stays as it was')
            return 0

    def migrate(self):
        """firewall log lines kept as plain text by 1.2.0 are parsed into the table fw (once); the view fields of events stored before
        1.7.0 get their own columns, filled once from the JSON"""
        have = {r[0] for r in self.con.execute("SELECT column_name FROM information_schema.columns WHERE table_name = 'eve'").fetchall()}
        new = [c for c in EXTRA if c[0] not in have]
        for c, typ, _e in new:
            self.con.execute('ALTER TABLE eve ADD COLUMN %s %s' % (c, typ))
        for tb, cols in (('eve', PLAIN), ('eve_h', PLAIN[:2])):    # 1.9.0: rows of the proxy and nDPI; old rows stay without
            for c, typ in cols:
                self.con.execute('ALTER TABLE %s ADD COLUMN IF NOT EXISTS %s %s' % (tb, c, typ))
        for tb in TABLES:                                            # 2.3: which firewall a line is from
            self.con.execute("ALTER TABLE %s ADD COLUMN IF NOT EXISTS site VARCHAR DEFAULT ''" % tb)
        if new:
            self.con.execute('UPDATE eve SET %s WHERE raw IS NOT NULL' % ', '.join('%s = %s' % (c, e.replace('j->>', 'raw->>')) for c, _t, e in EXTRA))
        rows = self.con.execute("SELECT rowid, t, msg FROM sys WHERE program = 'filterlog'").fetchall()
        out = []
        for _, t, msg in rows:
            f = self.parse_fw(msg)
            if f:
                out.append((t, f['rid'], f['iface'], f['action'], f['dir'], f['ipv'], f['proto'], f['src'], f['sport'], f['dst'], f['dport'], f['len'], f['rulenr'], msg[:2000]))
        if out:
            self.con.executemany('INSERT INTO fw (%s) VALUES (%s)' % (', '.join(FW_COLS), ', '.join('?' * 14)), out)
        if rows:
            self.con.execute("DELETE FROM sys WHERE program = 'filterlog'")

    def used(self):
        """what the rows take. The file is no measure for it: deleting makes it grow first, and freed blocks stay in it and are used again"""
        d = self.con.execute('PRAGMA database_size')
        d = dict(zip([x[0] for x in d.description], d.fetchone()))
        return d['used_blocks'] * d['block_size'] + (os.path.getsize(self.db_path + '.wal') if os.path.exists(self.db_path + '.wal') else 0)

    def size(self):
        return sum(os.path.getsize(p) for p in (self.db_path, self.db_path + '.wal') if os.path.exists(p))

    # ------------------------------------------------------------ for the app
    def sources(self):
        """{site: time of the newest line}"""
        with self.dblock:
            d = dict(self.con.execute('SELECT site, MAX(t) FROM (SELECT site, t FROM eve UNION ALL SELECT site, t FROM sys UNION ALL SELECT site, t FROM fw) GROUP BY site').fetchall())
        return {s: int(t or 0) for s, t in d.items()}

    def cert_sha(self):
        """SHA-256 of our own certificate (DER): a firewall that was set up by hand before sees by it that it sends to us already"""
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(self.cert_pem())).hexdigest() if self.cert else None

    def cert_pem(self):
        if not self.cert:
            return ''
        with open(self.cert[0]) as f:
            return f.read()

    def status(self):
        with self.lock:
            c = dict(self.c, senders=dict(self.c['senders']))
        with self.dblock:
            rows = {tb: self.con.execute('SELECT COUNT(*), MIN(t), MAX(t) FROM %s' % tb).fetchone() for tb in ('eve', 'sys', 'fw')}
            rows.update({tb: self.con.execute('SELECT COUNT(*), MIN(h), MAX(h) FROM %s' % tb).fetchone() for tb in ('fw_h', 'eve_h')})
            own = self.con.execute("SELECT COUNT(*), MAX(t) FROM eve WHERE type IN ('proxy', 'ndpi', 'web', 'virus')").fetchone()
        pem = self.cert_pem()
        return {'proxy': {'rows': own[0], 'last': int(own[1]) if own[1] else None},
                'port': self.port, 'tls': self.tls, 'allow': [str(n) for n in self.allow], 'days': self.days, 'max_gb': round(self.max_bytes / 1024 ** 3, 1),
                'raw_days': self.raw_days, 'hourly_days': self.hourly_days,
                'bytes': self.size(), 'queue': self.q.qsize(), 'counters': c, 'feed': dict(self.feeder.c),
                'tables': {tb: {'rows': r[0], 'first': int(r[1]) if r[1] else None, 'last': int(r[2]) if r[2] else None} for tb, r in rows.items()},
                'cert': pem, 'cert_sha256': hashlib.sha256(pem.encode()).hexdigest() if pem else ''}
