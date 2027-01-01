#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Anti-bot challenge handling (lib/request/antibot.py): Anubis proof-of-work solvers, challenge recognition,
clearance cookie hand-over, and the end-to-end solve-and-retry inside Connect.getPage() against a local
Anubis-like server (plus the '--browser' path against a local JavaScript challenge, if a browser is available).
"""

import hashlib
import os
import re
import shutil
import socket
import stat
import struct
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.core.data import conf, kb, cmdLineOptions
from lib.core.enums import PLACE
from lib.core.option import _setKnowledgeBaseAttributes
from lib.core.threads import getCurrentThreadData
from lib.request import antibot
from lib.request.connect import Connect
from lib.request.redirecthandler import SmartRedirectHandler
from thirdparty.six.moves import BaseHTTPServer, socketserver
from thirdparty.six.moves import http_cookiejar as _http_cookiejar
from thirdparty.six.moves import urllib as _urllib

_GET_PAGE = Connect.__dict__['getPage']
_QUERY_PAGE = Connect.__dict__['queryPage']

PASS_PATH = "/.within.website/x/cmd/anubis/api/pass-challenge"
COOKIE = "techaro.lol-anubis-auth"


class TestProofOfWork(unittest.TestCase):
    def test_fast_hex_prefix(self):
        for bits in (4, 8, 12):
            nonce, digest = antibot.anubisProofOfWork("deadbeef", bits)
            self.assertEqual(digest, hashlib.sha256(("deadbeef%d" % nonce).encode("ascii")).hexdigest())
            self.assertTrue(digest.startswith("0" * (bits // 4)))

    def test_raw_sha256_endianness(self):
        # Note: little-endian nonce if the last data byte is >= 128, big-endian otherwise (Anubis' WASM 'sha256')
        for randomData, fmt in (("0011ff", "<I"), ("00117f", ">I")):
            nonce, digest = antibot.anubisProofOfWork(randomData, 10, raw=True)
            self.assertEqual(digest, hashlib.sha256(bytes(bytearray.fromhex(randomData)) + struct.pack(fmt, nonce)).hexdigest())
            self.assertTrue(int(digest, 16) < 1 << (256 - 10))

    def test_first_solution(self):
        nonce, _ = antibot.anubisProofOfWork("abc", 8)
        self.assertTrue(all(not hashlib.sha256(("abc%d" % _).encode("ascii")).hexdigest().startswith("00") for _ in range(nonce)))


class TestRecognition(unittest.TestCase):
    def test_json_script(self):
        page = '<script id="anubis_challenge" type="application/json">{"a":"\\u003cb\\u003e"}</script><script id="x">1</script>'
        self.assertEqual(antibot._jsonScript(page, "anubis_challenge"), {"a": "<b>"})
        self.assertEqual(antibot._jsonScript(page, "x"), 1)
        self.assertIsNone(antibot._jsonScript(page, "missing"))
        self.assertIsNone(antibot._jsonScript(None, "x"))

    def test_malformed_challenge(self):
        pages = ('<script id="anubis_challenge" type="application/json">{broken</script>',
                 '<script id="anubis_challenge" type="application/json">[]</script>',
                 '<script id="anubis_challenge" type="application/json">{"rules":{},"challenge":null}</script>',
                 "anubis_challenge",
                 # invalid hex randomData for the raw sha256 worker
                 '<script id="anubis_challenge" type="application/json">{"rules":{"algorithm":"sha256","difficulty":1},"challenge":{"id":"x","randomData":"zz"}}</script>',
                 # impossible difficulty (negative shift in the proof-of-work target)
                 '<script id="anubis_challenge" type="application/json">{"rules":{"algorithm":"sha256","difficulty":300},"challenge":{"id":"x","randomData":"ab"}}</script>',
                 # infeasible difficulty (would never end)
                 '<script id="anubis_challenge" type="application/json">{"rules":{"algorithm":"fast","difficulty":64},"challenge":{"id":"x","randomData":"ab"}}</script>',
                 # infinite difficulty
                 '<script id="anubis_challenge" type="application/json">{"rules":{"algorithm":"fast","difficulty":Infinity},"challenge":"x"}</script>',
                 # too deep nesting
                 '<script id="anubis_challenge" type="application/json">%s</script>' % ("[" * 100000),
                 # invalid URLs and unexpected types
                 '<script id="anubis_challenge" type="application/json">{"rules":{"algorithm":"fast","difficulty":1},"challenge":"x"}</script><script id="anubis_base_prefix">"http://[::1"</script>',
                 '<script id="anubis_challenge" type="application/json">{"rules":{"algorithm":"preact"},"challenge":"x"}</script><script id="preact_info">[1]</script>',
                 '<script id="anubis_challenge" type="application/json">{"rules":{"algorithm":"preact"},"challenge":"x"}</script><script id="preact_info">{"redir":"http://[::1","challenge":"x"}</script>')
        for page in pages:
            self.assertFalse(antibot.solveAnubis(page, "http://127.0.0.1:1/"), page)

    def test_unsupported_algorithm(self):
        for algorithm in ("argon2id", "hashx", "metarefresh", None):
            page = '<script id="anubis_challenge" type="application/json">{"rules":{"algorithm":%s,"difficulty":4},"challenge":{"id":"x","randomData":"ab"}}</script>' % ('"%s"' % algorithm if algorithm else "null")
            self.assertFalse(antibot.solveAnubis(page, "http://127.0.0.1:1/"), algorithm)

    def test_browser_challenge(self):
        self.assertTrue(antibot.isBrowserChallenge("<html><head><title>Just a moment...</title>"))
        self.assertTrue(antibot.isBrowserChallenge("<script>window._cf_chl_opt={}</script>"))
        self.assertTrue(antibot.isBrowserChallenge('<iframe src="https://geo.captcha-delivery.com/captcha/">'))
        self.assertTrue(antibot.isBrowserChallenge("", {"cf-mitigated": "challenge"}))
        self.assertTrue(antibot.isBrowserChallenge("", {"x-vercel-mitigated": " Challenge "}))
        self.assertFalse(antibot.isBrowserChallenge("", {"cf-mitigated": "block"}))
        self.assertFalse(antibot.isBrowserChallenge(None, None))

    def test_no_false_positives(self):
        for page in ("<title>Just a moment</title>", "<p>Just a moment...</p>", "<p>We use Cloudflare challenges</p>", '<script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script>', '<script src="https://js.datadome.co/tags.js"></script>', "foo_cf_chl_optbar"):
            self.assertFalse(antibot.isBrowserChallenge(page), page)

    def test_find_browser(self):
        directory = tempfile.mkdtemp()
        path = os.environ.get("PATH")
        candidates = antibot.BROWSER_CANDIDATES
        try:
            binary = os.path.join(directory, "chromium.exe" if antibot.IS_WIN else "chromium")
            open(binary, "w").close()
            os.chmod(binary, stat.S_IRWXU)
            antibot.BROWSER_CANDIDATES = ("google-chrome", "chromium")
            os.environ["PATH"] = directory
            self.assertEqual(antibot.findBrowser(), binary)
            os.environ["PATH"] = ""
            self.assertIsNone(antibot.findBrowser())
            antibot.BROWSER_CANDIDATES = (binary,)
            self.assertEqual(antibot.findBrowser(), binary)
        finally:
            antibot.BROWSER_CANDIDATES = candidates
            os.environ["PATH"] = path or ""
            shutil.rmtree(directory, ignore_errors=True)


class TestAdoptCookies(unittest.TestCase):
    def setUp(self):
        self.conf = dict(conf)

    def tearDown(self):
        conf.clear()
        conf.update(self.conf)

    def _run(self, headers, cj, parameters, cookies):
        conf.httpHeaders, conf.cj, conf.parameters, conf.cookieDel = headers, cj, parameters, None
        antibot._adoptCookies(cookies)
        return dict(conf.httpHeaders).get("Cookie"), conf.parameters.get(PLACE.COOKIE)

    def test_append_and_replace(self):
        self.assertEqual(self._run([("Cookie", "a=1; x-id=2")], _http_cookiejar.CookieJar(), {}, [("id", "N"), ("a", "M")])[0], "a=M; x-id=2; id=N")

    def test_replacement_is_literal(self):
        self.assertEqual(self._run([("Cookie", "a=1")], _http_cookiejar.CookieJar(), {}, [("a", r"\1\g<0>")])[0], r"a=\1\g<0>")

    def test_cookie_parameter(self):
        self.assertEqual(self._run([("Cookie", "id=1")], _http_cookiejar.CookieJar(), {PLACE.COOKIE: "id=1"}, [("c", "v")]), ("id=1; c=v", "id=1; c=v"))

    def test_no_header(self):
        self.assertEqual(self._run([], _http_cookiejar.CookieJar(), {}, [("c", "v")])[0], None)    # Note: cookie jar takes care of it
        self.assertEqual(self._run([], None, {}, [("c", "v"), ("d", "w")])[0], "c=v; d=w")           # Note: '--drop-set-cookie' (i.e. no cookie jar)

    def test_cookie_parameter_value_is_synced_to_param_dict(self):
        # Agent.payload() inserts the payload using the original value from paramDict, hence a stale value made cookie injection fail
        conf.httpHeaders, conf.cj, conf.cookieDel = [("Cookie", "sess=old; id=1")], None, None
        conf.parameters = {PLACE.COOKIE: "sess=old; id=1"}
        conf.paramDict = {PLACE.COOKIE: {"sess": "old", "id": "1"}}
        antibot._adoptCookies([("sess", "new")])
        self.assertEqual(conf.paramDict[PLACE.COOKIE], {"sess": "new", "id": "1"})
        self.assertEqual(conf.parameters[PLACE.COOKIE], "sess=new; id=1")

    def test_lowercase_cookie_header_is_replaced_not_duplicated(self):
        conf.httpHeaders, conf.cj, conf.parameters, conf.cookieDel = [("cookie", "a=1; x-id=2")], None, {}, None
        antibot._adoptCookies([("a", "M"), ("id", "N")])
        self.assertEqual(len(conf.httpHeaders), 1)
        self.assertEqual(conf.httpHeaders[0][1], "a=M; x-id=2; id=N")


class _Server(socketserver.ThreadingMixIn, BaseHTTPServer.HTTPServer):
    daemon_threads = True


class _Handler(BaseHTTPServer.BaseHTTPRequestHandler):
    """
    Anubis-like gate (algorithm 'fast') in front of '/test', or a Cloudflare-like JavaScript one (server.mode == "js")
    """

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.do_GET()

    def do_GET(self):
        server = self.server
        path, _, query = self.path.partition('?')
        params = dict(_urllib.parse.parse_qsl(query))
        cookies = dict(_.strip().split('=', 1) for _ in (self.headers.get("Cookie") or "").split(';') if '=' in _)
        ua = self.headers.get("User-Agent") or ""
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))

        with server.lock:
            server.requests.append((self.command, self.path, body, ua))

        if path == PASS_PATH:
            randomData = server.challenges.pop(params.get("id"), None)
            digest = hashlib.sha256(("%s%s" % (randomData, params.get("nonce"))).encode("ascii")).hexdigest() if randomData else None
            if digest and params.get("response") == digest and digest.startswith("0" * server.difficulty) and "elapsedTime" in params and query.count("id=") == 1:
                server.tokens[ua] = "t%d" % len(server.tokens)
                return self._send(302, b"", (("Location", params.get("redir") or "/"), ("Set-Cookie", "%s=%s; Path=/" % (COOKIE, server.tokens[ua]))))
            server.rejected += 1
            return self._send(403, b"<h1>Oh noes!</h1>")

        name = "cf_clearance" if server.mode == "js" else COOKIE
        if cookies.get(name) and cookies.get(name) == server.tokens.get(ua) and "HeadlessChrome" not in ua:
            return self._send(200, b"<html><body>regular content</body></html>")

        if server.mode == "js":
            token = "j%d" % len(server.tokens)
            server.tokens[ua] = token
            script = "" if "HeadlessChrome" in ua else "setTimeout(function(){document.cookie='cf_clearance=%s; path=/';location.reload();},300);" % token
            return self._send(403, ("<!DOCTYPE html><html><head><title>Just a moment...</title></head><body><script>window._cf_chl_opt={};%s</script></body></html>" % script).encode("ascii"), (("cf-mitigated", "challenge"),))

        time.sleep(server.challengeDelay)
        challengeId, randomData = "c%d" % len(server.challenges), "%064x" % len(server.requests)
        server.challenges[challengeId] = randomData
        page = '<html><head><script id="anubis_challenge" type="application/json">{"rules":{"algorithm":"fast","difficulty":%d},"challenge":{"id":"%s","randomData":"%s"}}</script><script id="anubis_base_prefix" type="application/json">""</script></head></html>' % (server.difficulty, challengeId, randomData)
        self._send(200, page.encode("ascii"))

    def _send(self, code, body, headers=()):
        self.send_response(code)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestGetPage(unittest.TestCase):
    def setUp(self):
        self.conf = dict(conf)
        self.cmdLineOptions = dict(cmdLineOptions)
        cmdLineOptions.method = None
        self.kb = dict(kb)
        self.threadData = dict(getCurrentThreadData().__dict__)
        getCurrentThreadData().__dict__.clear()
        getCurrentThreadData().reset()
        self.timeout = socket.getdefaulttimeout()
        self.urlopen = _urllib.request.urlopen
        self.methods = Connect.__dict__['getPage'], Connect.__dict__['queryPage']
        Connect.getPage, Connect.queryPage = _GET_PAGE, _QUERY_PAGE
        _setKnowledgeBaseAttributes(False)
        kb.wizardMode = True
        self.server = _Server(('127.0.0.1', 0), _Handler)
        self.server.lock = threading.Lock()
        self.server.requests, self.server.challenges, self.server.tokens = [], {}, {}
        self.server.rejected, self.server.difficulty, self.server.mode, self.server.challengeDelay = 0, 3, "anubis", 0
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.daemon = True
        self.thread.start()
        conf.url = 'http://127.0.0.1:%d/test' % self.server.server_port
        conf.hostname, conf.scheme, conf.port, conf.path = '127.0.0.1', 'http', self.server.server_port, '/test'
        conf.httpHeaders = [("User-Agent", "sqlmap-test")]
        conf.parameters = {PLACE.GET: "id=1"}
        conf.data = None
        conf.abortCode, conf.ignoreCode = [], []
        conf.batch, conf.keepAlive, conf.retryOn, conf.timeout = True, False, None, 10
        conf.ignoreRedirects, conf.scope, conf.dropSetCookie, conf.browser, conf.proxy, conf.http2 = False, None, False, False, None, False
        conf.authRefresh, conf.cookieDel, conf.agent = None, None, None
        conf.cj = _http_cookiejar.CookieJar()
        kb.choices.redirect = None
        _urllib.request.urlopen = _urllib.request.build_opener(_urllib.request.ProxyHandler({}), SmartRedirectHandler(), _urllib.request.HTTPCookieProcessor(conf.cj)).open

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)
        _urllib.request.urlopen = self.urlopen
        Connect.getPage, Connect.queryPage = self.methods
        socket.setdefaulttimeout(self.timeout)
        conf.clear()
        conf.update(self.conf)
        cmdLineOptions.clear()
        cmdLineOptions.update(self.cmdLineOptions)
        kb.clear()
        kb.update(self.kb)
        getCurrentThreadData().__dict__.clear()
        getCurrentThreadData().__dict__.update(self.threadData)

    def test_anubis_solve_and_retry(self):
        page, _, code = Connect.getPage(get="id=1%20AND%201=1")
        self.assertEqual((page, code), ("<html><body>regular content</body></html>", 200))
        methods = [(method, path.partition('?')[0]) for method, path, _, _ in self.server.requests]
        self.assertEqual(methods, [("GET", "/test"), ("GET", PASS_PATH), ("GET", "/test")])
        solution = self.server.requests[1][1]
        self.assertNotIn("AND", _urllib.parse.unquote(solution))                    # Note: neither payload nor target's own parameters leak into the solution request
        self.assertIn("redir=%s" % _urllib.parse.quote(conf.url, safe=""), solution)
        self.assertEqual(self.server.requests[2][1], "/test?id=1%20AND%201=1")       # Note: retried request is the original one
        self.assertIsNone(kb.choices.redirect)                                     # Note: redirect choice restored (i.e. no prompt left behind)
        self.assertEqual(self.server.rejected, 0)

    def test_post_target_parameters_not_leaked(self):
        conf.parameters = {PLACE.POST: "id=1"}
        conf.data = "id=1"
        Connect.getPage(post="id=1")
        self.assertEqual([(method, path.partition('?')[0], body) for method, path, body, _ in self.server.requests], [("POST", "/test", b"id=1"), ("GET", PASS_PATH, b""), ("POST", "/test", b"id=1")])

    def test_user_cookie_header(self):
        conf.httpHeaders.append(("Cookie", "foo=bar"))
        self.assertEqual(Connect.getPage(cookie="foo=bar")[2], 200)
        self.assertIn("%s=" % COOKIE, dict(conf.httpHeaders)["Cookie"])

    def test_rejected_solution(self):
        self.server.difficulty = 64       # Note: impossible on server side, while client solves difficulty from the page (i.e. 64 -> 0 below)
        original = antibot.anubisProofOfWork
        antibot.anubisProofOfWork = lambda randomData, bits, raw=False: (0, "f" * 64)
        try:
            page, _, code = Connect.getPage(raise404=False)
        finally:
            antibot.anubisProofOfWork = original
        self.assertIn("anubis_challenge", page)
        self.assertEqual(self.server.rejected, 1)
        self.assertEqual(len(self.server.requests), 2)                             # Note: no retry (loop) after a rejected solution

    def test_timing_excluded(self):
        self.server.challengeDelay = 0.5
        before = getCurrentThreadData().excludedTime
        start = time.time()
        Connect.getPage()
        excluded = getCurrentThreadData().excludedTime - before
        self.assertGreaterEqual(excluded, 0.5)                                      # Note: challenge round-trip and solving are not response time (e.g. time-based SQLi)
        self.assertLess(excluded, time.time() - start)                              # Note: while the retried (i.e. real) request still is

    def test_browser_advice_without_switch(self):
        self.server.mode = "js"
        page, _, code = Connect.getPage(raise404=False)
        self.assertEqual(code, 403)
        self.assertEqual(len(self.server.requests), 1)

    def test_browser_not_starting(self):
        self.server.mode = "js"
        conf.browser = True
        kb.browserPath = sys.executable     # Note: ends immediately because of unknown arguments
        page, _, code = Connect.getPage(raise404=False)
        self.assertEqual(code, 403)
        self.assertTrue(kb.browserFailed)

    @unittest.skipIf(os.name == "nt", "needs a shell script")
    def test_browser_is_started_again(self):
        self.server.mode = "js"
        conf.browser = True
        directory = tempfile.mkdtemp()
        try:
            kb.browserPath = os.path.join(directory, "browser")
            with open(kb.browserPath, "w") as f:
                f.write("#!/bin/sh\necho >>'%s/starts'\nexit 1\n" % directory)
            os.chmod(kb.browserPath, 0o755)
            Connect.getPage(raise404=False)
            with open(os.path.join(directory, "starts")) as f:
                self.assertEqual(len(f.readlines()), 2)
        finally:
            shutil.rmtree(directory)

    @unittest.skipUnless(antibot.findBrowser(), "no Chrome/Chromium (based) browser available")
    def test_browser(self):
        self.server.mode = "js"
        conf.browser = True
        kb.browserPath = antibot.findBrowser()
        conf.parameters[PLACE.USER_AGENT] = "sqlmap-test"                          # Note: as with queryPage() (i.e. explicit 'ua')
        conf.agent = "sqlmap-test"
        page, _, code = Connect.getPage(ua="sqlmap-test", raise404=False)
        self.assertEqual((page, code), ("<html><body>regular content</body></html>", 200))
        ua = dict(conf.httpHeaders)["User-Agent"]
        self.assertEqual(conf.parameters[PLACE.USER_AGENT], ua)
        self.assertEqual(conf.agent, ua)
        self.assertTrue(re.search(r"\bChrome/", ua) and "HeadlessChrome" not in ua, ua)
        self.assertEqual(self.server.requests[-1][3], ua)
        self.assertTrue(any(cookie.name == "cf_clearance" for cookie in conf.cj))
        self.assertTrue(kb.browserSolved and not kb.browserFailed)


class TestMaliciousChallenge(unittest.TestCase):
    PAGE = '<script id="anubis_challenge" type="application/json">{"rules":{"algorithm":"%s","difficulty":%d},"challenge":{"randomData":"00ff","id":"1"}}</script><script id="preact_info" type="application/json">%s</script>'

    def setUp(self):
        self.dropSetCookie, conf.dropSetCookie = conf.get("dropSetCookie"), False
        self.sleep = time.sleep

    def tearDown(self):
        conf.dropSetCookie = self.dropSetCookie
        time.sleep = self.sleep

    def test_difficulty_is_capped(self):
        for algorithm, difficulty in (("fast", 15), ("slow", 15), ("sha256", 60)):
            context = antibot.hashlib.sha256
            antibot.hashlib.sha256 = None           # Note: such proof-of-work must not even be started
            try:
                self.assertFalse(antibot.solveAnubis(self.PAGE % (algorithm, difficulty, "null"), "http://example.test/"))
                self.assertRaises(ValueError, antibot.anubisProofOfWork, "00ff", 60)
            finally:
                antibot.hashlib.sha256 = context

    def test_preact(self):
        delays = []

        def sleep(delay):
            delays.append(delay)
            raise ValueError

        time.sleep = sleep
        self.assertFalse(antibot.solveAnubis(self.PAGE % ("preact", 1, '["redir"]'), "http://example.test/"))
        self.assertFalse(antibot.solveAnubis(self.PAGE % ("preact", 1, '{"redir":"/","challenge":"x","difficulty":1000000}'), "http://example.test/"))
        self.assertEqual(len(delays), 1)
        self.assertLessEqual(delays[0], 60)


if __name__ == "__main__":
    unittest.main()
