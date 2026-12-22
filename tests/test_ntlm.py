#!/usr/bin/env python

"""
Regression tests for the native NTLM auth handler: multiple WWW-Authenticate headers
(e.g. IIS sends Negotiate before NTLM), and correct Set-Cookie -> Cookie merging during
the NTLM handshake (attributes like Path/HttpOnly must not become cookie pairs).
"""

import base64
import io
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.core.convert import getText
from lib.request import ntlm
from thirdparty.six.moves import urllib as _urllib


def _challenge_message():
    # minimal NTLMSSP type 2 message: signature, type, flags at [20:24], challenge at [24:32]
    raw = b"NTLMSSP\x00" + struct.pack("<I", 2) + b"\x00" * 12 + struct.pack("<I", ntlm.NTLM_TYPE2_FLAGS) + b"12345678"
    return getText(base64.b64encode(raw))


def _headers(text):
    try:
        from http.client import parse_headers
        return parse_headers(io.BytesIO(text.encode("latin-1")))
    except ImportError:
        from httplib import HTTPMessage
        return HTTPMessage(io.BytesIO(text))


class TestNtlmHeaders(unittest.TestCase):
    def test_header_values_reads_all_duplicate_headers(self):
        msg = _headers("WWW-Authenticate: Negotiate\r\nWWW-Authenticate: NTLM abc\r\n\r\n")
        self.assertEqual(ntlm._headerValues(msg, "www-authenticate"), ["Negotiate", "NTLM abc"])
        self.assertEqual(ntlm._headerValues({"Cookie": "a=1"}, "cookie"), ["a=1"])

    def test_merge_cookies_keeps_pairs_without_attributes_and_honors_max_age(self):
        merged = ntlm._mergeCookies("user=u; old=1", [
            "sid=abc; Path=/; HttpOnly",
            "csrf=xyz; Path=/",
            "old=gone; Max-Age=0",
        ])
        self.assertEqual(merged, "user=u; sid=abc; csrf=xyz")


class TestNtlmHandshake(unittest.TestCase):
    def test_multiple_www_authenticate_and_set_cookie_handling(self):
        challenge = _challenge_message()
        challengeHeaders = _headers(
            "WWW-Authenticate: Negotiate\r\n"
            "WWW-Authenticate: NTLM %s\r\n"
            "Set-Cookie: sid=abc; Path=/; HttpOnly\r\n"
            "Set-Cookie: csrf=xyz; Path=/\r\n\r\n" % challenge)
        okHeaders = _headers("Content-Length: 0\r\n\r\n")

        class _FakeResponse(object):
            def __init__(self, status, reason, headers):
                self.status = status
                self.reason = reason
                self.msg = headers
                self.code = status
            def read(self, *args, **kwargs):
                return b""
            def readline(self, *args, **kwargs):
                return b""
            def close(self):
                pass
            def getheader(self, name, default=None):
                values = ntlm._headerValues(self.msg, name)
                return values[0] if values else default
            def getheaders(self, name):
                return ntlm._headerValues(self.msg, name)

        instances = []
        class _FakeConnection(object):
            def __init__(self, host, *args, **kwargs):
                self.host = host
                self.requests = []
                self.responses = [_FakeResponse(401, "Unauthorized", challengeHeaders),
                                  _FakeResponse(200, "OK", okHeaders)]
                instances.append(self)
            def request(self, method, selector, data, headers):
                self.requests.append((method, selector, data, dict(headers)))
            def getresponse(self):
                return self.responses.pop(0)

        original = ntlm._http_client.HTTPConnection
        ntlm._http_client.HTTPConnection = _FakeConnection
        try:
            url = "http://example.test/protected"
            handler = ntlm.HTTPNtlmAuthHandler()
            handler.add_password(None, url, "DOMAIN\\user", "pass")
            req = _urllib.request.Request(url, headers={"Cookie": "user=u"})
            if hasattr(req, "get_host"):
                req.get_host()                                  # Python 2: host is parsed lazily (as urlopen() does)
            result = handler.http_error_401(req, io.BytesIO(b""), 401, "Unauthorized", challengeHeaders)
            self.assertIsNotNone(result)
            self.assertEqual(len(instances), 1)
            self.assertEqual(len(instances[0].requests), 2)
            secondHeaders = dict((_.lower(), v) for _, v in instances[0].requests[1][3].items())
            self.assertEqual(secondHeaders.get("cookie"), "user=u; sid=abc; csrf=xyz")
            self.assertTrue(secondHeaders.get("authorization", "").startswith("NTLM "))
        finally:
            ntlm._http_client.HTTPConnection = original


class TestNtlmProxiedHttps(unittest.TestCase):
    def _run(self, status=200, url="http://example.test/protected", proxy=None):
        class _Response(object):
            def __init__(self, status, headers):
                self.status = self.code = status
                self.reason = "reason"
                self.msg = headers

            def read(self, *args, **kwargs):
                return b""

            def readline(self, *args, **kwargs):
                return b""

            def close(self):
                pass

            def getheader(self, name, default=None):
                return (ntlm._headerValues(self.msg, name) or [default])[0]

        class _Connection(object):
            def __init__(self, host, *args, **kwargs):
                self.host, self.tunnel, self.sent = host, None, []
                self.responses = [_Response(401, _headers("WWW-Authenticate: NTLM %s\r\n\r\n" % _challenge_message())), _Response(status, _headers("Location: /next\r\n\r\n"))]
                connections.append(self)

            def set_tunnel(self, host, headers=None):
                self.tunnel = (host, headers)

            def request(self, method, selector, data, headers):
                self.sent.append(headers)

            def getresponse(self):
                return self.responses.pop(0)

        class _Parent(object):
            def error(self, *args):
                return ("error",) + args[3:4]

        connections = []
        handler = ntlm.HTTPNtlmAuthHandler()
        handler.parent = _Parent()
        handler.add_password(None, "%s/" % url[:url.find('/', 8)], "DOMAIN\\user", "pass")
        req = _urllib.request.Request(url)
        if hasattr(req, "get_host"):
            req.get_host()  # Note: Python 2 parses the host lazily
        if proxy:
            req.add_unredirected_header("Proxy-authorization", "Basic Zm9vOmJhcg==")
            req.set_proxy(proxy, "https")

        original = ntlm._http_client.HTTPConnection, ntlm._http_client.HTTPSConnection
        ntlm._http_client.HTTPConnection = ntlm._http_client.HTTPSConnection = _Connection
        try:
            return handler.http_error_401(req, io.BytesIO(b""), 401, "Unauthorized", _headers("WWW-Authenticate: NTLM\r\n\r\n")), connections
        finally:
            ntlm._http_client.HTTPConnection, ntlm._http_client.HTTPSConnection = original

    def test_tunnel_is_used(self):
        _, connections = self._run(url="https://example.test/protected", proxy="127.0.0.1:8080")
        self.assertEqual(connections[0].host, "127.0.0.1:8080")
        self.assertEqual(connections[0].tunnel, ("example.test", {"Proxy-authorization": "Basic Zm9vOmJhcg=="}))
        self.assertTrue(all("proxy-authorization" not in [name.lower() for name in headers] for headers in connections[0].sent))

        self.assertIsNone(self._run(url="https://example.test/protected")[1][0].tunnel)


class TestNtlmFinalStatus(unittest.TestCase):
    def _run(self, status=200, url="http://example.test/protected", proxy=None):
        class _Response(object):
            def __init__(self, status, headers):
                self.status = self.code = status
                self.reason = "reason"
                self.msg = headers

            def read(self, *args, **kwargs):
                return b""

            def readline(self, *args, **kwargs):
                return b""

            def close(self):
                pass

            def getheader(self, name, default=None):
                return (ntlm._headerValues(self.msg, name) or [default])[0]

        class _Connection(object):
            def __init__(self, host, *args, **kwargs):
                self.host, self.tunnel, self.sent = host, None, []
                self.responses = [_Response(401, _headers("WWW-Authenticate: NTLM %s\r\n\r\n" % _challenge_message())), _Response(status, _headers("Location: /next\r\n\r\n"))]
                connections.append(self)

            def set_tunnel(self, host, headers=None):
                self.tunnel = (host, headers)

            def request(self, method, selector, data, headers):
                self.sent.append(headers)

            def getresponse(self):
                return self.responses.pop(0)

        class _Parent(object):
            def error(self, *args):
                return ("error",) + args[3:4]

        connections = []
        handler = ntlm.HTTPNtlmAuthHandler()
        handler.parent = _Parent()
        handler.add_password(None, "%s/" % url[:url.find('/', 8)], "DOMAIN\\user", "pass")
        req = _urllib.request.Request(url)
        if hasattr(req, "get_host"):
            req.get_host()  # Note: Python 2 parses the host lazily
        if proxy:
            req.add_unredirected_header("Proxy-authorization", "Basic Zm9vOmJhcg==")
            req.set_proxy(proxy, "https")

        original = ntlm._http_client.HTTPConnection, ntlm._http_client.HTTPSConnection
        ntlm._http_client.HTTPConnection = ntlm._http_client.HTTPSConnection = _Connection
        try:
            return handler.http_error_401(req, io.BytesIO(b""), 401, "Unauthorized", _headers("WWW-Authenticate: NTLM\r\n\r\n")), connections
        finally:
            ntlm._http_client.HTTPConnection, ntlm._http_client.HTTPSConnection = original

    def test_rejected_credentials(self):
        with self.assertRaises(_urllib.error.HTTPError) as context:
            self._run(401)
        self.assertEqual(context.exception.code, 401)

    def test_status_is_processed(self):
        self.assertEqual(self._run(200)[0].code, 200)
        self.assertEqual(self._run(302)[0], ("error", 302))
        self.assertEqual(self._run(500)[0], ("error", 500))


if __name__ == "__main__":
    unittest.main()
