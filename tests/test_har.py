#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Tests for lib/utils/har.py -- HAR (HTTP Archive) collector and HTTP
request/response parsing used by sqlmap's --har-file feature.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.utils import har as H


class TestFakeSocket(unittest.TestCase):
    def test_makefile_returns_bytesio(self):
        sock = H.FakeSocket(b"hello\r\n")
        f = sock.makefile()
        self.assertEqual(f.read(), b"hello\r\n")


class TestRawPair(unittest.TestCase):
    def test_stores_fields(self):
        pair = H.RawPair(b"GET / HTTP/1.0\r\n\r\n",
                         b"HTTP/1.0 200 OK\r\n\r\n",
                         startTime=1000, endTime=2000)
        self.assertEqual(pair.request, b"GET / HTTP/1.0\r\n\r\n")
        self.assertEqual(pair.response, b"HTTP/1.0 200 OK\r\n\r\n")
        self.assertEqual(pair.startTime, 1000)
        self.assertEqual(pair.endTime, 2000)


class TestHTTPCollector(unittest.TestCase):
    def test_collect_and_obtain(self):
        c = H.HTTPCollector()
        c.collectRequest(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n",
                         b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\nbody",
                         startTime=1000, endTime=2000)
        result = c.obtain()
        log = result["log"]
        self.assertEqual(log["version"], "1.2")
        self.assertEqual(log["creator"]["name"], "sqlmap")
        entries = log["entries"]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["request"]["method"], "GET")
        self.assertEqual(entries[0]["response"]["status"], 200)

    def test_request_url_scheme(self):
        # Note: origin-form request lines carry no scheme (HTTPS targets used to be logged as 'http://'), while
        # absolute-form ones (refreshing/crawling/checking requests) used to get the Host prepended to them
        c = H.HTTPCollector()
        for line, scheme in (("GET /?id=1", "https"), ("GET /?id=1", None), ("GET https://other.com:8443/x?id=1", "http")):
            c.collectRequest(("%s HTTP/1.1\r\nHost: example.com\r\n\r\n" % line).encode(), b"HTTP/1.1 200 OK\r\n\r\n", startTime=1000, endTime=2000, scheme=scheme)
        self.assertEqual([_["request"]["url"] for _ in c.obtain()["log"]["entries"]], ["https://example.com/?id=1", "http://example.com/?id=1", "https://other.com:8443/x?id=1"])


class TestHTTPCollectorFactory(unittest.TestCase):
    def test_create_returns_collector(self):
        f = H.HTTPCollectorFactory(harFile=True)
        c = f.create()
        self.assertIsInstance(c, H.HTTPCollector)


class TestEarlyExit(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()  # Note: user's own (session, history, etc.) files must stay as they are
        self.env = dict(os.environ, HOME=self.home, XDG_DATA_HOME=self.home, LOCALAPPDATA=self.home)

    def tearDown(self):
        shutil.rmtree(self.home, ignore_errors=True)

    def test_no_collector(self):
        # an error in the (early) initialization phase, i.e. before the collector gets created
        handle, path = tempfile.mkstemp(suffix=".har")
        os.close(handle)
        try:
            process = subprocess.Popen([sys.executable, "-B", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sqlmap.py"), "-u", "http://127.0.0.1:1/?id=1", "--batch", "--har=%s" % path, "--tamper=nonexisting"], env=self.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            output = process.communicate(b"")[0]
        finally:
            os.remove(path)
        self.assertIn(b"does not exist", output)
        self.assertNotIn(b"Traceback", output)

    def test_full_disk(self):
        if not os.path.exists("/dev/full"):
            self.skipTest("/dev/full needed")
        process = subprocess.Popen([sys.executable, "-B", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sqlmap.py"), "-u", "http://127.0.0.1:1/?id=1", "--batch", "--retries=0", "--har=/dev/full"], env=self.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        output = process.communicate(b"")[0]
        self.assertIn(b"unable to write HAR file", output)
        self.assertNotIn(b"Traceback", output)


class TestHTTP2(unittest.TestCase):
    def test_request(self):
        for version in (b"HTTP/2.0", b"HTTP/2", b"HTTP/1.1"):
            request = H.HTTPRequest(b"GET /a?b=HTTP/2.0 " + version + b"\r\nHost: x\r\n\r\n")
            self.assertEqual((request.command, request.path, request.headers["Host"]), ("GET", "/a?b=HTTP/2.0", "x"))


class TestEntry(unittest.TestCase):
    def test_toDict(self):
        req = H.Request("GET", "/path", "HTTP/1.1",
                        {"Host": "example.com"})
        resp = H.Response("HTTP/1.1", 200, "OK",
                          {"Content-Type": "text/html"}, b"body")
        entry = H.Entry(req, resp, startTime=1000, endTime=2000,
                        extendedArguments={})
        d = entry.toDict()
        self.assertEqual(d["request"]["method"], "GET")
        self.assertEqual(d["response"]["status"], 200)
        self.assertEqual(d["time"], 1000000)
        self.assertTrue(re.search(r"T\d\d:\d\d:\d\d(\.\d+)?[+-]\d\d:\d\d\Z", d["startedDateTime"]), d["startedDateTime"])


class TestRequest(unittest.TestCase):
    def test_parse_simple_get(self):
        raw = b"GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n"
        req = H.Request.parse(raw)
        self.assertEqual(req.method, "GET")
        self.assertEqual(req.path, "/path")
        self.assertEqual(req.httpVersion, "HTTP/1.1")
        self.assertEqual(req.headers.get("Host"), "example.com")

    def test_parse_with_comment(self):
        raw = (b"HTTP request [#1]:\r\n"
               b"POST /submit HTTP/1.0\r\n"
               b"Host: example.com\r\n"
               b"Content-Type: text/plain\r\n"
               b"Content-Length: 4\r\n"
               b"\r\n"
               b"body")
        req = H.Request.parse(raw)
        self.assertEqual(req.method, "POST")
        self.assertEqual(req.path, "/submit")
        self.assertEqual(req.comment, b"HTTP request [#1]:")
        self.assertIn(b"body", req.postBody)

    def test_toDict(self):
        req = H.Request("GET", "/", "HTTP/1.0",
                        {"Host": "test.com", "Accept": "*/*"})
        d = req.toDict()
        self.assertEqual(d["method"], "GET")
        self.assertEqual(d["url"], "http://test.com/")
        self.assertEqual(len(d["headers"]), 2)

    def test_toDict_with_postbody(self):
        req = H.Request("POST", "/", "HTTP/1.1",
                        {"Host": "test.com", "Content-Type": "application/json"},
                        postBody=b'{"a":1}')
        d = req.toDict()
        self.assertEqual(d["postData"]["mimeType"], "application/json")
        self.assertIn('{"a":1}', d["postData"]["text"])

    def test_toDict_binary_postbody_base64(self):
        # Regression: a non-UTF-8 (binary) POST body - e.g. a raw file upload - must be base64-encoded
        # losslessly, not mangled through a lossy text decode, so the exported HAR reproduces the request.
        # Mirrors the Response.toDict() contract (see TestResponse.test_toDict_binary_content_encoded).
        import base64 as _b64
        payload = b"\xff\xd8\xff\xe0\x00\x10JFIF"      # JPEG header: invalid UTF-8, contains a NUL
        req = H.Request("POST", "/upload", "HTTP/1.1",
                        {"Host": "test.com", "Content-Type": "application/octet-stream"},
                        postBody=payload)
        d = req.toDict()
        self.assertEqual(d["postData"]["encoding"], "base64")
        self.assertEqual(_b64.b64decode(d["postData"]["text"]), payload)   # losslessly reconstructable

    def test_url_property(self):
        req = H.Request("GET", "/path?q=1", "HTTP/1.0",
                        {"Host": "example.com"})
        self.assertEqual(req.url, "http://example.com/path?q=1")

    def test_url_no_host_header(self):
        req = H.Request("GET", "/", "HTTP/1.0", {})
        self.assertIn("unknown", req.url)


class TestResponse(unittest.TestCase):
    def test_parse_simple(self):
        raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 4\r\n\r\nbody"
        resp = H.Response.parse(raw)
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.statusText, "OK")
        self.assertEqual(resp.headers.get("Content-Type"), "text/html")
        self.assertEqual(resp.content, b"body")

    def test_parse_with_comment(self):
        raw = (b"HTTP response [#1] (200 Fine):\r\n"
               b"HTTP/1.0 200 Fine\r\n"
               b"Content-Type: text/plain\r\n"
               b"\r\n"
               b"response body")
        resp = H.Response.parse(raw)
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.statusText, "Fine")
        self.assertIn(b"HTTP response", resp.comment)

    def test_toDict(self):
        resp = H.Response("HTTP/1.1", 404, "Not Found",
                          {"Content-Type": "text/html"}, b"not found")
        d = resp.toDict()
        self.assertEqual(d["status"], 404)
        self.assertEqual(d["statusText"], "Not Found")
        self.assertEqual(d["content"]["text"], "not found")
        self.assertEqual(d["content"]["size"], 9)

    def test_toDict_binary_content_encoded(self):
        resp = H.Response("HTTP/1.1", 200, "OK",
                          {"Content-Type": "application/octet-stream"},
                          b"\x00\x01\xff")
        d = resp.toDict()
        self.assertEqual(d["content"]["encoding"], "base64")

    def test_toDict_binary_without_null_still_base64(self):
        # regression: binary content lacking NUL/0x01 (e.g. a JPEG header) must still be
        # base64-encoded, not mangled into the "text" field as a lossy decode
        import base64 as _b64
        jpeg = b"\xff\xd8\xff\xe0\x10JFIF\x02\x03"
        d = H.Response("HTTP/1.1", 200, "OK", {"Content-Type": "image/jpeg"}, jpeg).toDict()
        self.assertEqual(d["content"]["encoding"], "base64")
        self.assertEqual(_b64.b64decode(d["content"]["text"]), jpeg)  # lossless

    def test_toDict_utf8_multibyte_stays_text(self):
        # valid UTF-8 (incl. multibyte) is human-readable text, not base64
        original = b"caf\xc3\xa9 \xe4\xbd\xa0\xe5\xa5\xbd".decode("utf-8")  # cafe+e-acute+two CJK, pure-ASCII source
        d = H.Response("HTTP/1.1", 200, "OK", {"Content-Type": "text/plain; charset=utf-8"},
                       original.encode("utf-8")).toDict()
        self.assertNotIn("encoding", d["content"])
        self.assertEqual(d["content"]["text"], original)

    def test_toDict_non_text_content(self):
        resp = H.Response("HTTP/1.1", 200, "OK",
                          {"Content-Type": "text/plain"}, b"plain text")
        d = resp.toDict()
        self.assertEqual(d["content"]["text"], "plain text")


class TestChunkedResponse(unittest.TestCase):
    def test_body_is_kept(self):
        for body in (b"0", b"00", b"3\r\nabcdef", b"<html></html>"):
            response = H.Response.parse(b"HTTP response [#1] (200 OK):\r\nTransfer-Encoding: chunked\r\n\r\n" + body)
            self.assertEqual(response.content, body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
