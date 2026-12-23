# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The firewall's own decisions as rows of the Analyzer: what the proxy (conn.log) and the nDPI sensor (flows.log) wrote, one JSON line each.
Suricata only sees policies with an IPS profile (os-scdeck 2.x), so the names, applications and virus finds come from here.

  P <conn.log line>     k2decrypt.py: one line per connection, written at its END; 'request' = a refused request on an HTTP/2 connection
                        that is still open (only what is inside it counts, the connection itself follows later)
  N <flows.log line>    k2connlog.FlowLog: the application of a flow and the policy's verdict

Rows go into the table eve under types of their own, so retention, size limit and hourly values apply to them like to everything else:
  proxy   a connection            ndpi   a flow
  web     a refused or not fully checked request inside a connection
  virus   a virus find (shown under Bedrohungen)
The meaning of the fields follows k2connlog.proxy_rows / why on the firewall (the DECK's own firewall log), so both show the same."""
import json
import re

TYPES = ('proxy', 'ndpi', 'web', 'virus')
COLS = ('t', 'type', 'src', 'sport', 'dst', 'dport', 'proto', 'host', 'sig', 'sev', 'action', 'raw', 'cat', 'tls_ver', 'ja4', 'url', 'app', 'pol', 'reason')
RE_POLICY = re.compile(r'[a-z0-9]{1,16}')
VERDICTS = ('infected', 'request_blocked', 'response_blocked', 'oversize', 'partial', 'macro', 'error')      # macro: os-scdeck after 2.0.29
BARE = ('allow', 'intra', 'deny', 'reject', 'default', 'native', 'error')       # no policy decided: the proxy writes the bare verdict


def _s(v, n):
    return str(v)[:n] if v not in (None, '') else None


def _port(v):
    try:
        return int(v) if 0 <= int(v) <= 65535 else None
    except (TypeError, ValueError):
        return None


def policy(v):
    """'<id>[:part]' -> 'K2:<id>' (the key of the firewall's rulemap), a bare verdict as it is, None when nothing is said"""
    pid = str(v or '').split(':', 1)[0]
    if not RE_POLICY.fullmatch(pid):
        return None
    return pid if pid in BARE else 'K2:' + pid


def why(rec):
    """the proxy's reason in words (k2connlog.why)"""
    act, reason = rec.get('action'), str(rec.get('reason') or '')
    head, _sep, rest = reason.partition(':')
    if str(rec.get('error') or '').startswith('connect:'):
        return 'Server nicht erreichbar'
    if head == 'policy':
        return {'default': 'keine Richtlinie erlaubt diese Verbindung',
                'error': 'Proxy konnte die Richtlinie nicht bestimmen, sicher gesperrt'}.get(rest, 'Richtlinie sperrt')
    if head == 'ndpi':
        return 'nDPI bestätigt die Anwendung nicht (%s)' % rest
    if head == 'url':
        return 'URL-Filter: %s' % (_cats(rec) or rest)
    if head == 'virus':
        return 'Virenfund: %s' % rest
    if head == 'oversize':
        return 'zu groß für die Virenprüfung'
    if head == 'partial':
        return 'Archiv nur teilweise auf Viren geprüft'
    if head == 'macro':
        return 'Office-Datei mit Makros'
    if head == 'response_blocked':
        return {'app_policy_changed': 'Richtlinie geändert, laufende Antwort beendet', 'h2_malformed': 'Antwort des Servers fehlerhaft (HTTP/2), beendet'}.get(rest, 'Antwort des Servers gesperrt')
    if head == 'verdict':
        return 'Meldung der Prüfung: %s' % rest
    if head == 'error' and act is None:
        return 'Virenprüfung nicht möglich'
    if act == 'decrypt_failed':
        return 'Gerät lehnt das Zertifikat der Firewall ab'
    if head == 'server_cert' and act == 'block':
        return 'Zertifikat des Servers ist nicht gültig'
    if head == 'server_tls':
        return 'Verschlüsselung mit dem Server nicht möglich'
    if head == 'no_ca':
        return 'Zertifizierungsstelle für die Entschlüsselung fehlt'
    return {'decrypt': 'entschlüsselt geprüft', 'inspect': 'unverschlüsselt (HTTP) geprüft', 'no-decrypt': 'nicht entschlüsselt',
            'pass': 'weder TLS noch HTTP, ohne Inhaltsprüfung'}.get(act, reason)


def _cats(rec):
    c = rec.get('categories')
    return ', '.join(str(x) for x in c) if isinstance(c, list) else ''


def _load(line):
    """one line -> dict with a usable time and address, or ValueError"""
    r = json.loads(line)
    if not isinstance(r, dict) or isinstance(r.get('ts'), bool) or not isinstance(r.get('ts'), (int, float)):
        raise ValueError('no record')
    return r


def proxy_rows(line):
    """a conn.log line -> rows (dicts with COLS keys); [] for the proxy's own notes (reloads, errors); ValueError when it is no record"""
    r = _load(line)
    if r.get('event') not in ('conn', 'request'):
        return []
    act, error = r.get('action'), str(r.get('error') or '')
    failed = act == 'decrypt_failed' or error.startswith('connect:')
    host = _s(r.get('sni') or r.get('host'), 255)
    base = {'t': float(r['ts']), 'src': _s(r.get('src'), 45), 'sport': _port(r.get('sport')), 'dst': _s(r.get('dst'), 45), 'dport': _port(r.get('dport')),
            'proto': 'tcp', 'pol': policy(r.get('policy'))}
    out = []
    if r['event'] == 'conn':
        out.append(dict(base, type='proxy', host=host, app=_s(r.get('app'), 64), action='failed' if failed else 'block' if act == 'block' else 'pass',
                        reason=_s(why(r), 300), cat=_s(_cats(r), 200), ja4=_s(r.get('ja4'), 64), tls_ver=_s(str(r.get('tls_client') or r.get('tls_up') or '').replace('TLSv', 'TLS '), 16),
                        raw=json.dumps(r, separators=(',', ':'), ensure_ascii=False)))
    for ev in r.get('http') if isinstance(r.get('http'), list) else []:
        v = ev.get('verdict') if isinstance(ev, dict) else None
        if not isinstance(v, str) or v == 'clean' or v not in VERDICTS and ev.get('action') not in ('pass', 'block'):
            continue                                             # nothing to report (clean); a verdict of a newer firewall that names its action is shown
        row = dict(base, host=_s(ev.get('host'), 255) or host, url=_s(ev.get('path'), 300), cat=_s(_cats(ev), 200),
                   raw=json.dumps(ev, separators=(',', ':'), ensure_ascii=False))
        if v == 'infected':
            text = 'Virenfund: %s' % (ev.get('virus') or ev.get('signature') or 'ohne Namen')
            row.update(type='virus', action='block', sig=text[:300], sev=1, cat='Virenprüfung (ClamAV)', reason=text[:300])
        else:
            stop = v == 'request_blocked' or ev.get('action') == 'block'
            reason = why({'reason': 'url:%s' % (ev.get('reason') or ''), 'categories': ev.get('categories')} if v == 'request_blocked' else {'reason': '%s:%s' % (v, ev.get('reason') or '') if v == 'response_blocked' else v if v in VERDICTS else 'verdict:' + v})
            row.update(type='web', action='block' if stop else 'pass', reason=_s(reason, 300))
        out.append(row)
    return out


def flow_rows(line):
    """a flows.log line -> its row"""
    r = _load(line)
    app, stop = _s(r.get('app'), 64), r.get('action') not in ('allow', 'native', None)
    reason = ('Anwendung erkannt und gesperrt' if app else 'Anwendung nicht erkannt, sicher gesperrt') if stop else 'Anwendung am Datenstrom erkannt (nDPI)' if app else None
    return [{'t': float(r['ts']), 'type': 'ndpi', 'src': _s(r.get('src'), 45), 'sport': _port(r.get('sport')), 'dst': _s(r.get('dst'), 45),
             'dport': _port(r.get('dport')), 'proto': (_s(r.get('proto'), 16) or '').lower() or None, 'app': app, 'pol': policy(r.get('policy')),
             'action': 'block' if stop else 'pass', 'reason': reason, 'raw': json.dumps(r, separators=(',', ':'), ensure_ascii=False)}]
