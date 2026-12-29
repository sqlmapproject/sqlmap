#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Keep-Alive must not be slower than new connections. Server which sends the headers and the body separately waits with the
latter for the (delayed) ACK (40-200 ms), while client doing the same thing with a POST request causes it on its own
"""

import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.core.common import setSocketOption
from lib.core.data import conf
from lib.core.settings import KEEPALIVE_MAX_STALLS
from lib.request import keepalive
from thirdparty.six.moves import urllib as _urllib

class _Server(threading.Thread):
    """Answers with the received body (or 'ok') over persistent connections"""

    def __init__(self):
        threading.Thread.__init__(self)
        self.daemon = True
        self.socket = socket.socket()
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen(5)
        self.url = "http://127.0.0.1:%d/" % self.socket.getsockname()[1]

    def run(self):
        try:
            while True:
                threading.Thread(target=self.serve, args=(self.socket.accept()[0],)).start()
        except (OSError, socket.error):
            pass

    def serve(self, client):
        stream = client.makefile("rb")
        while True:
            length, line = 0, stream.readline()
            if not line:
                break
            while line.strip():
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":")[1])
                line = stream.readline()
            body = stream.read(length) or b"ok"
            client.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body)
        stream.close()
        client.close()

class TestKeepAlive(unittest.TestCase):
    def setUp(self):
        self.server = _Server()
        self.server.start()
        self.handler = keepalive.HTTPKeepAliveHandler()
        self.opener = _urllib.request.build_opener(_urllib.request.ProxyHandler({}), self.handler)
        self.saved = conf.get("keepAlive"), keepalive.setSocketOption
        conf.keepAlive = True

    def tearDown(self):
        conf.keepAlive, keepalive.setSocketOption = self.saved
        for conn, _, _ in self.handler._pool.conns.values():
            conn.close()
        self.server.socket.close()

    def test_socket_options(self):
        names = []
        keepalive.setSocketOption = lambda sock, name: names.append((sock is not None, name))
        self.assertEqual(self.opener.open(_urllib.request.Request(self.server.url)).read(), b"ok")
        self.assertEqual(names, [(True, "TCP_QUICKACK")])
        del names[:]
        self.assertEqual(self.opener.open(_urllib.request.Request(self.server.url, b"\xff\x00id=1", {u"X-Foo": u"bar"})).read(), b"\xff\x00id=1")   # Note: unicode headers with a binary body
        self.assertEqual(names, [(True, "TCP_NODELAY"), (True, "TCP_QUICKACK")])

    def test_unsupported_option(self):
        setSocketOption(self.server.socket, "TCP_NO_SUCH_OPTION")
        setSocketOption(None, "TCP_NODELAY")

    def test_stalls(self):
        class _Connection(object):
            _connectTime = 0.05

        for delays, expected in (([0.04] * KEEPALIVE_MAX_STALLS, True), ([0.2] * (KEEPALIVE_MAX_STALLS - 1) + [0] + [0.2], True), ([0.2] * KEEPALIVE_MAX_STALLS, False)):   # Note: new connection would take 0.05
            conf.keepAlive, self.handler._stalls = True, 0
            for delay in delays:
                self.handler._checkStall(delay, _Connection())
            self.assertEqual(conf.keepAlive, expected)

if __name__ == "__main__":
    unittest.main(verbosity=2)
