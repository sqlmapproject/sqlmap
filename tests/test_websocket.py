#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Unit coverage for the PURE (network-free) parts of the native WebSocket client in
lib/request/websocket.py: the RFC 6455 accept-key computation, client frame masking,
the length-encoding boundaries (7/16/64-bit), fragment reassembly and control-frame
handling. No socket is opened - frames are fed through a primed buffer and a fake sink.

stdlib unittest only (no pytest / no pip); works on Python 2.7 and 3.x.
"""

import base64
import hashlib
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.request.websocket import (
    WebSocket,
    WebSocketConnectionClosedException,
    WebSocketException,
    WebSocketTimeoutException,
    _GUID,
    OPCODE_TEXT,
    OPCODE_CONTINUATION,
    OPCODE_PING,
    OPCODE_CLOSE,
)
from lib.request.connect import Connect

_GET_PAGE = Connect.__dict__["getPage"]


class _FakeSock(object):
    """Captures everything the client sends, so masked client frames / PONGs can be inspected."""
    def __init__(self):
        self.sent = b""

    def sendall(self, data):
        self.sent += data

    def close(self):
        pass


def _serverFrame(data, opcode=OPCODE_TEXT, fin=1):
    """Build an (unmasked, server->client) frame carrying data."""
    if not isinstance(data, bytes):
        data = data.encode("utf-8")
    frame = bytearray([(fin << 7) | opcode])
    length = len(data)
    if length < 126:
        frame.append(length)
    elif length < 65536:
        frame.append(126); frame += struct.pack("!H", length)
    else:
        frame.append(127); frame += struct.pack("!Q", length)
    frame += data
    return bytes(frame)


def _client(buffer=b""):
    ws = WebSocket.__new__(WebSocket)   # bypass connect(): no socket
    ws.sock = _FakeSock()
    ws.status = 101
    ws._headers = {}
    ws._timeout = None
    ws._buffer = buffer
    ws._closed = False
    return ws


class TestWebSocket(unittest.TestCase):
    def test_accept_key_rfc6455_vector(self):
        # RFC 6455 section 1.3 canonical example
        key = "dGhlIHNhbXBsZSBub25jZQ=="
        accept = base64.b64encode(hashlib.sha1((key + _GUID).encode("ascii")).digest()).decode("ascii")
        self.assertEqual(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")

    def test_client_frame_is_masked_and_roundtrips(self):
        ws = _client()
        ws._sendFrame(b"hello", OPCODE_TEXT)
        raw = ws.sock.sent
        self.assertEqual(bytearray(raw)[0], 0x80 | OPCODE_TEXT)   # FIN + text
        self.assertTrue(bytearray(raw)[1] & 0x80, "client frame must set the mask bit")

        # feeding the client's own (masked) frame back through the parser must recover the payload
        fin, opcode, payload = _client(raw)._recvFrame()
        self.assertEqual((fin, opcode, bytes(payload)), (1, OPCODE_TEXT, b"hello"))

    def test_length_encoding_boundaries(self):
        for size in (125, 126, 65535, 65536):
            ws = _client()
            ws._sendFrame(b"A" * size, OPCODE_TEXT)
            fin, opcode, payload = _client(ws.sock.sent)._recvFrame()
            self.assertEqual(len(payload), size, msg="round-trip failed at length %d" % size)

    def test_recv_reassembles_fragments(self):
        buf = _serverFrame("ab", OPCODE_TEXT, fin=0) + _serverFrame("cd", OPCODE_CONTINUATION, fin=1)
        self.assertEqual(_client(buf).recv(), "abcd")

    def test_recv_answers_ping_then_returns_data(self):
        ws = _client(_serverFrame("hi", OPCODE_PING) + _serverFrame("data", OPCODE_TEXT))
        self.assertEqual(ws.recv(), "data")
        # a PONG (opcode 0xA) carrying the ping payload must have been sent back
        pong = bytearray(ws.sock.sent)
        self.assertEqual(pong[0], 0x80 | 0xA)

    def test_recv_close_raises(self):
        ws = _client(_serverFrame(struct.pack("!H", 1000), OPCODE_CLOSE))
        self.assertRaises(WebSocketConnectionClosedException, ws.recv)

    def test_read_timeout_maps_to_ws_timeout(self):
        import socket as _socket
        import ssl as _ssl

        class _RaisingSock(object):
            def __init__(self, exc):
                self.exc = exc
            def recv(self, n):
                raise self.exc

        # both a plain socket timeout and Python 2's TLS 'read operation timed out' must surface as
        # WebSocketTimeoutException (sqlmap's frame loop relies on it), while other SSL errors propagate
        for exc in (_socket.timeout("timed out"), _ssl.SSLError("The read operation timed out")):
            ws = _client(); ws.sock = _RaisingSock(exc)
            self.assertRaises(WebSocketTimeoutException, ws.recv)

        ws = _client(); ws.sock = _RaisingSock(_ssl.SSLError("decryption failed"))
        self.assertRaises(_ssl.SSLError, ws.recv)

    def test_handshake_host_port(self):
        # Note: only the scheme's own default port is omitted (port 443 used to be dropped for 'ws://' too)
        import lib.request.websocket as W

        class _Sent(Exception):
            pass

        class _Capture(_FakeSock):
            def settimeout(self, value):
                pass

            def sendall(self, data):
                raise _Sent(data)

        original = W.socket.create_connection
        try:
            W.socket.create_connection = lambda *args, **kwargs: _Capture()
            for url, host in (("ws://example.com:443/x", "example.com:443"), ("ws://example.com:80/x", "example.com"), ("ws://example.com:8080/x", "example.com:8080")):
                ws = WebSocket.__new__(WebSocket)
                ws._timeout = None
                try:
                    ws.connect(url)
                except _Sent as ex:
                    self.assertIn(("Host: %s\r\n" % host).encode(), ex.args[0])
                else:
                    self.fail("handshake was not sent")
        finally:
            W.socket.create_connection = original

    def test_getpage_preserves_host_header(self):
        import socket
        import tempfile
        import lib.request.websocket as W
        from lib.core.data import conf, kb
        from lib.core.enums import POST_HINT
        from lib.core.option import _setKnowledgeBaseAttributes
        from lib.core.threads import getCurrentThreadData

        class _HandshakeSock(_FakeSock):
            def __init__(self):
                _FakeSock.__init__(self)
                self.handshake = None
                self.sent = []
                self.response = b""

            def settimeout(self, value):
                pass

            def sendall(self, data):
                if self.handshake is None:
                    self.handshake = data
                    key = next(line.split(b":", 1)[1].strip() for line in data.split(b"\r\n") if line.lower().startswith(b"sec-websocket-key:"))
                    accept = base64.b64encode(hashlib.sha1(key + _GUID.encode("ascii")).digest())
                    self.response = b"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n" + _serverFrame("ok")
                else:
                    self.sent.append(data)

            def recv(self, size):
                result, self.response = self.response[:size], self.response[size:]
                return result

        sockets = []
        def create_socket(*args, **kwargs):
            sock = _HandshakeSock()
            sockets.append(sock)
            return sock

        oldConf, oldKb = dict(conf), dict(kb)
        threadData = getCurrentThreadData()
        oldThreadData = dict(threadData.__dict__)
        oldTimeout = socket.getdefaulttimeout()
        original = W.socket.create_connection
        oldGetPage = Connect.__dict__["getPage"]
        fd, headersFile = tempfile.mkstemp(prefix="sqlmap-ws-headers-")
        try:
            with os.fdopen(fd, "w") as f:
                f.write("hOsT: file.example\n")
            threadData.__dict__.clear()
            threadData.reset()
            _setKnowledgeBaseAttributes(False)
            kb.wizardMode, kb.webSocketRecvCount = True, 1
            conf.url = "ws://example.test:8080/test"
            conf.hostname, conf.scheme, conf.port, conf.path = "example.test", "ws", 8080, "/test"
            conf.parameters, conf.data = {}, None
            conf.abortCode, conf.ignoreCode = [], []
            conf.timeout, conf.batch, conf.keepAlive = 3, True, False
            conf.retryOn, conf.ignoreRedirects, conf.scope = None, False, None
            W.socket.create_connection = create_socket
            Connect.getPage = _GET_PAGE
            cases = (
                ("ws://example.test:8080/test", [], None, None, None, False, "example.test:8080"),
                ("ws://user:pass@example.test:8080/test", [], None, None, None, False, "example.test:8080"),
                ("ws://example.test:8080/test", [('hOsT', 'configured.example')], None, None, None, False, "configured.example"),
                ("ws://example.test:8080/test", [('Host', 'configured.example')], "override.example:8443", None, None, False, "override.example:8443"),
                ("ws://example.test:8080/test", [], None, {'Host': 'aux.example'}, None, False, "aux.example"),
                ("ws://example.test:8080/test", [], None, None, headersFile, False, "file.example"),
                ("ws://example.test:8080/test", [], None, None, None, True, "localhost"),
            )
            for url, headers, host, aux, path, localhost, expected in cases:
                conf.url = url
                conf.httpHeaders = headers
                conf.localhost, kb.headersFile = localhost, path
                self.assertEqual(Connect.getPage(url=url, host=host, auxHeaders=aux)[0], "ok")
                hostLines = [line for line in sockets[-1].handshake.split(b"\r\n") if line.lower().startswith(b"host:")]
                self.assertEqual(len(hostLines), 1)
                self.assertEqual(hostLines[0].split(b":", 1)[1].strip(), expected.encode("ascii"))

            # A Cookie header must be sent exactly once, even though it is also passed as the cookie argument
            conf.url = "ws://example.test:8080/test"
            conf.httpHeaders = [("Cookie", "sid=abc")]
            conf.localhost, kb.headersFile = False, None
            self.assertEqual(Connect.getPage(url=conf.url)[0], "ok")
            cookieLines = [line for line in sockets[-1].handshake.split(b"\r\n") if line.lower().startswith(b"cookie:")]
            self.assertEqual(cookieLines, [b"Cookie: sid=abc"])

            # JSON message is not URL encoded, hence, must not be decoded (e.g. '+' used for concatenation in MSSQL payloads became ' ')
            for hint, message, expected in ((POST_HINT.JSON, '{"id": "CHAR(1)+CHAR(2)", "x": "%41"}', b'{"id": "CHAR(1)+CHAR(2)", "x": "%41"}'), (None, "id=1%20AND&x=a+b", b"id=1 AND&x=a b")):
                kb.postHint = hint
                self.assertEqual(Connect.getPage(url=conf.url, post=message)[0], "ok")
                frame = bytearray(sockets[-1].sent[0])
                mask, payload = frame[2:6], frame[6:]
                self.assertEqual(bytes(bytearray(_ ^ mask[i % 4] for i, _ in enumerate(payload))), expected)
        finally:
            Connect.getPage = oldGetPage
            W.socket.create_connection = original
            socket.setdefaulttimeout(oldTimeout)
            conf.clear(); conf.update(oldConf)
            kb.clear(); kb.update(oldKb)
            threadData.__dict__.clear(); threadData.__dict__.update(oldThreadData)
            os.unlink(headersFile)


class TestProxy(unittest.TestCase):
    def test_http_proxy_is_used(self):
        import test_authrefresh
        import lib.request.websocket as W
        from lib.core.data import conf

        class _ProxySock(_FakeSock):
            def __init__(self, status):
                _FakeSock.__init__(self)
                self.received = []
                self.response = b"HTTP/1.1 " + status + b"\r\n\r\n"

            def settimeout(self, value):
                pass

            def sendall(self, data):
                self.received.append(data)

            def recv(self, size):
                result, self.response = self.response[:size], self.response[size:]
                return result

        addresses, sockets = [], []

        env = test_authrefresh.TestAuthRefresh("setUp")
        env.setUp()
        original = W.socket.create_connection
        try:
            conf.authRefresh = None
            conf.retries = 0
            conf.url, conf.hostname, conf.scheme, conf.port = "ws://example.test/test", "example.test", "ws", 80

            def create_connection(address, *args, **kwargs):
                addresses.append(address)
                sockets.append(_ProxySock(status))
                return sockets[-1]

            W.socket.create_connection = create_connection

            for conf.proxy, conf.proxyCred, status, expected in (
                ("http://127.0.0.1:8080", "foo:bar", b"200 OK", ("127.0.0.1", 8080)),
                ("http://127.0.0.1:8080", None, b"403 Forbidden", ("127.0.0.1", 8080)),
                ("socks5://127.0.0.1:1080", None, b"", ("example.test", 80)),
            ):
                _GET_PAGE.__func__(url=conf.url, silent=True)
                self.assertEqual(addresses[-1], expected)
                self.assertEqual(sockets[-1].received[0].startswith(b"CONNECT example.test:80 HTTP/1.1"), conf.proxy.startswith("http"))
                self.assertEqual(b"Proxy-Authorization: Basic Zm9vOmJhcg==" in sockets[-1].received[0], conf.proxyCred is not None)
                self.assertEqual(any(_.startswith(b"GET /test HTTP/1.1") for _ in sockets[-1].received), status != b"403 Forbidden")
        finally:
            W.socket.create_connection = original
            env.tearDown()


class TestFrameSize(unittest.TestCase):
    def test_declared_size_is_capped(self):
        ws = _client(b"\x81\x7f" + struct.pack("!Q", 1 << 40))
        ws._recvSome = lambda: self.fail("frame of such size must not be read")
        self.assertRaises(WebSocketException, ws.recv)

    def test_fragments_are_capped(self):
        import lib.request.websocket as W

        original = W.MAX_CONNECTION_TOTAL_SIZE if hasattr(W, "MAX_CONNECTION_TOTAL_SIZE") else None
        W.MAX_CONNECTION_TOTAL_SIZE = 1000
        ws = _client()
        frames = [_serverFrame("x" * 100, fin=0)] * 50
        ws._recvSome = lambda: frames.pop() if frames else b""
        try:
            with self.assertRaises(WebSocketException) as context:
                ws.recv()
            self.assertIn("oversized", str(context.exception))
        finally:
            W.MAX_CONNECTION_TOTAL_SIZE = original

    def test_large_frame(self):
        frame = _serverFrame("x\n" * 150000 + "y")
        chunks = [frame[_:_ + 8192] for _ in range(0, len(frame), 8192)][::-1]
        ws = _client()
        ws._recvSome = lambda: chunks.pop()
        self.assertEqual(ws.recv(), "x\n" * 150000 + "y")


if __name__ == "__main__":
    unittest.main()
