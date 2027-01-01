# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
import html
import logging
import os
import re
import socket
import threading

from cheroot import wsgi
from cheroot.server import HTTPConnection
from cheroot.ssl.builtin import BuiltinSSLAdapter

from .main import create_app
from .tls import TLS

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("sarah")


class Adapter(BuiltinSSLAdapter):
    def wrap(self, sock):
        """no handshake here: cheroot calls this in its one accepting thread, where a caller that connects and says nothing (a browser does that to be
        faster next time) kept everybody else waiting for 10 seconds. Conn does it in the caller's own thread"""
        return self.context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), {"wsgi.url_scheme": "https", "HTTPS": "on"}


class Conn(HTTPConnection):
    shook = False

    def communicate(self):
        if not self.shook and self.server.ssl_adapter is not None:
            raw = lambda name, *a: getattr(socket.socket, name)(self.socket, *a)      # below the TLS
            try:
                self.socket.settimeout(5)
                first = raw("recv", 2048, socket.MSG_PEEK)
                if first and first[0] != 0x16:                                        # http on a port that speaks https since there is a certificate
                    raw("recv", len(first))
                    raw("sendall", moved(first))
                    raw("shutdown", socket.SHUT_WR)
                    return False
                if not first:
                    return False
                self.socket.do_handshake()
                self.socket.settimeout(self.server.timeout)
            except OSError:                                                           # ssl.SSLError is one
                return False
            self.shook = True
        return super().communicate()


def moved(request):
    """the answer to an old bookmark: where the app is now"""
    port = re.search(rb"(?i)\r\nhost:[^\r\n]*?(:\d{1,5})?[ \t]*\r\n", request)
    port = (port and port.group(1) or b"").decode()
    names = [n for n in TLS.public().get("names") or [] if "*" not in n]
    links = "".join('<p><a href="https://{0}/">https://{0}/</a></p>'.format(html.escape(n + port)) for n in names)
    page = ('<!doctype html><html lang="de"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>SC Manager</title><body style="font:18px/1.5 system-ui;margin:3em auto;padding:0 1em;max-width:32em">'
            "<h1>SC Manager</h1><p>Der SC Manager antwortet jetzt über https%s</p>%s</body></html>" % (". Öffne ihn unter dieser Adresse:" if names else ".", links)).encode()
    return b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(page) + page


def build(app, port):
    """one server: HTTPS with the watched TLS context when a checked certificate is there, otherwise plain HTTP"""
    srv = wsgi.Server(("0.0.0.0", port), app, numthreads=8, server_name="sarah")
    if TLS.context is not None:
        adapter = Adapter(*TLS.pair)
        adapter.context = TLS.context                     # the very context the watcher renews: new connections get a renewed certificate
        srv.ssl_adapter = adapter
        srv.ConnectionClass = Conn
    return srv


def serve(app, port):
    TLS.initial()
    stop = threading.Event()
    threading.Thread(target=TLS.watch, args=(stop,), daemon=True, name="tls-watch").start()
    while True:
        srv = build(app, port)
        log.info("listening on port %d (%s)", port, "HTTPS" if TLS.context is not None else "HTTP")
        t = threading.Thread(target=srv.safe_start, daemon=True, name="http")
        t.start()
        TLS.restart.wait()                                # only when the first certificate appears while serving HTTP
        TLS.restart.clear()
        log.info("certificate found: switching to HTTPS")
        srv.stop()
        t.join(10)


if __name__ == "__main__":
    serve(create_app(), int(os.environ.get("PORT", "8080")))
