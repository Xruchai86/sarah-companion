# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""An Ollama for the tests: /api/version, /api/tags and /api/chat with the answers the test wants"""
import http.server, json, threading


class FakeOllama:
    def __init__(self, *models, reply=None, port=0):
        self.models, self.reply, self.asked, self.status, self.hold = list(models), reply or (lambda body: '{"ok":true}'), [], 200, None
        me = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def out(self, d, code=200):
                b = json.dumps(d).encode()
                self.send_response(code)
                self.send_header('Content-Length', str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                self.out({'version': '0.34.4'} if self.path == '/api/version' else {'models': [{'name': m, 'size': 6600000000} for m in me.models]})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                me.asked.append(body)
                if me.hold:
                    me.hold.wait(20)
                if me.status != 200:
                    return self.out({'error': 'x'}, me.status)
                self.out({'message': {'content': me.reply(body)}, 'eval_count': 120, 'eval_duration': 4000000000})
        self.srv = http.server.ThreadingHTTPServer(('127.0.0.1', port), H)
        self.srv.daemon_threads = True
        self.port = self.srv.server_address[1]
        self.url = 'http://127.0.0.1:%d' % self.port
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()
