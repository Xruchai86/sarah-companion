# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Cloudflare for the tests of app/cert.py: the three calls it uses, with their answers as the real API gives them. Checks the token, knows one zone.
hook(add, name, value) tells the DNS server of the test environment (tests/e2e_cert.py)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

TOKEN, ZONE = 'T0ken_for-one-zone-only-1234567890abcdef', '0123456789abcdef0123456789abcdef'


class FakeCloudflare:
    def __init__(self, zone='heim.example', hook=None):
        self.zone, self.hook, self.records, self.calls, self.mode, self.n = zone, hook, {}, [], '', 0
        me = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def say(self, code, result=None, err=None):
                d = json.dumps({'success': not err, 'errors': [{'code': err, 'message': 'x'}] if err else [], 'messages': [], 'result': result}).encode()
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(d)))
                self.end_headers()
                self.wfile.write(d)

            def go(self):
                u = urlparse(self.path)
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                b = json.loads(self.rfile.read(int(self.headers.get('Content-Length') or 0)) or b'{}')
                me.calls.append((self.command, u.path, q or b, self.headers.get('User-Agent')))
                if self.headers.get('Authorization') != 'Bearer ' + TOKEN:
                    return self.say(403, err=9109)
                if me.mode == 'down':
                    return self.say(503, err=10000)
                if u.path == '/zones':
                    return self.say(200, [{'id': ZONE, 'name': me.zone}] if q.get('name') == me.zone else [])
                if me.mode == 'read':
                    return self.say(403, err=10000)
                if self.command == 'GET':
                    return self.say(200, [r for r in me.records.values() if r['name'] == q.get('name')])
                if self.command == 'POST':
                    if any((r['name'], r['content']) == (b['name'], b['content']) for r in me.records.values()):
                        return self.say(400, err=81058)
                    me.n += 1
                    b['id'] = '%032x' % me.n
                    me.records[b['id']] = b
                    if me.hook:
                        me.hook(True, b['name'], b['content'])
                    return self.say(200, b)
                r = me.records.pop(u.path.rsplit('/', 1)[1], None)
                if r and me.hook:
                    me.hook(False, r['name'], r['content'])
                return self.say(200 if r else 404, {'id': r['id']} if r else None, None if r else 81044)
            do_GET = do_POST = do_DELETE = go

        self.srv = ThreadingHTTPServer(('127.0.0.1', 0), H)
        self.url = 'http://127.0.0.1:%d' % self.srv.server_port
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
