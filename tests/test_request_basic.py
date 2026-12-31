#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Unit coverage for PURE functions in lib/request/basic.py.

These exercise getHeuristicCharEncoding (with its kb.cache.encoding memoization)
and decodePage's charset + HTML-entity decoding branches, in isolation - WITHOUT
touching the network, the DBMS or any interactive prompt.

stdlib unittest only (no pytest / no pip); works on Python 2.7 and 3.x.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, cpuTime
bootstrap()

from lib.core.data import conf, kb


class TestBasicHeuristicCharEncoding(unittest.TestCase):
    def test_ascii(self):
        from lib.request.basic import getHeuristicCharEncoding
        self.assertEqual(getHeuristicCharEncoding(b"<html></html>"), "ascii")

    def test_cache_hit_returns_same(self):
        from lib.request.basic import getHeuristicCharEncoding
        page = b"<html>hello world</html>"
        first = getHeuristicCharEncoding(page)
        # second call for identical page must come back identical (and from cache)
        self.assertEqual(getHeuristicCharEncoding(page), first)
        key = (len(page), hash(page))
        self.assertEqual(kb.cache.encoding.get(key), first)


class TestBasicDecodePage(unittest.TestCase):
    """decodePage charset + HTML-entity decoding branches."""

    def setUp(self):
        self._old_encoding = conf.encoding
        self._old_null = conf.nullConnection
        conf.nullConnection = False

    def tearDown(self):
        conf.encoding = self._old_encoding
        conf.nullConnection = self._old_null

    def test_html_entity_amp(self):
        from lib.request.basic import decodePage
        from lib.core.common import getText
        conf.encoding = None
        self.assertEqual(
            getText(decodePage(b"<html>foo&amp;bar</html>", None, "text/html; charset=utf-8")),
            "<html>foo&bar</html>",
        )

    def test_numeric_hex_entity_tab(self):
        from lib.request.basic import decodePage
        from lib.core.common import getText
        conf.encoding = None
        self.assertEqual(getText(decodePage(b"&#x9;", None, "text/html; charset=utf-8")), "\t")

    def test_numeric_hex_entity_letter(self):
        from lib.request.basic import decodePage
        from lib.core.common import getText
        conf.encoding = None
        self.assertEqual(getText(decodePage(b"&#x4A;", None, "text/html; charset=utf-8")), "J")

    def test_unicode_entity(self):
        from lib.request.basic import decodePage
        conf.encoding = None
        self.assertEqual(decodePage(b"&#x2122;", None, "text/html; charset=utf-8"), u"\u2122")

    def test_empty_page(self):
        from lib.request.basic import decodePage
        from lib.core.common import getText
        # empty page short-circuits to getUnicode(page)
        self.assertEqual(getText(decodePage(b"", None, "text/html")), "")

    def test_non_printable_bytes_regex_matches_printable_bytes_invariant(self):
        # The C-level scan must accept exactly the bytes the old PRINTABLE_BYTES set accepted.
        from lib.request import basic
        from lib.core.settings import PRINTABLE_BYTES
        matched = set(i for i in range(256) if not basic._NON_PRINTABLE_BYTES_REGEX.search(bytes(bytearray([i]))))
        self.assertEqual(matched, set(_ if isinstance(_, int) else ord(_) for _ in PRINTABLE_BYTES))


class TestRedirectSetCookieMerge(unittest.TestCase):
    """A 302 that sets more than one cookie sends SEPARATE Set-Cookie headers (RFC-6265 forbids
    comma-folding them). The handler must merge ALL of them into the follow-up request's Cookie
    header; a __getitem__ read returns only the first, silently dropping the 2nd+ (e.g. a CSRF token)."""

    _CONF = ("cookieDel", "scope")

    def setUp(self):
        self._c = dict((k, conf.get(k)) for k in self._CONF)
        self._redirect = kb.choices.get("redirect") if kb.get("choices") else None

    def tearDown(self):
        for k, v in self._c.items():
            conf[k] = v
        if kb.get("choices"):
            kb.choices.redirect = self._redirect

    def test_all_set_cookies_merged_across_redirect(self):
        from lib.core.enums import HTTP_HEADER, REDIRECTION
        from thirdparty import six
        from thirdparty.six.moves import urllib as _urllib
        import lib.request.redirecthandler as rh

        conf.cookieDel = None
        conf.scope = None
        kb.choices.redirect = REDIRECTION.YES

        raw = ("Location: http://example.com/home\r\n"
               "Set-Cookie: sid=NEW; Path=/; HttpOnly\r\n"
               "Set-Cookie: csrf=XYZ; Path=/\r\n\r\n")
        # build the same headers object type the redirect handler receives on this interpreter:
        # py3 http.client.HTTPMessage (email.message.Message, get_all) / py2 mimetools.Message (getheaders)
        if six.PY2:
            import mimetools
            headers = mimetools.Message(six.StringIO(raw))
        else:
            from email import message_from_string
            from thirdparty.six.moves.http_client import HTTPMessage
            headers = message_from_string(raw, _class=HTTPMessage)

        # stub the network-following parent so the test touches no socket
        saved = _urllib.request.HTTPRedirectHandler.http_error_302
        _urllib.request.HTTPRedirectHandler.http_error_302 = lambda self, req, fp, code, msg, headers: fp
        try:
            req = _urllib.request.Request("http://example.com/login", headers={"Cookie": "sid=OLD"})
            fp = _urllib.response.addinfourl(six.BytesIO(b""), headers, req.get_full_url())
            rh.SmartRedirectHandler().http_error_302(req, fp, 302, "Found", headers)
        finally:
            _urllib.request.HTTPRedirectHandler.http_error_302 = saved

        merged = req.headers.get(HTTP_HEADER.COOKIE) or req.headers.get("Cookie") or ""
        self.assertIn("sid=NEW", merged)
        self.assertIn("csrf=XYZ", merged)   # the 2nd Set-Cookie must survive the redirect (order-independent)

    def test_credentials_not_forwarded_on_https_downgrade(self):
        from lib.core.enums import REDIRECTION
        from thirdparty import six
        from thirdparty.six.moves import urllib as _urllib
        import lib.request.redirecthandler as rh

        conf.cookieDel = None
        conf.scope = None
        kb.choices.redirect = REDIRECTION.YES

        def _redirect(url, location):
            raw = "Location: %s\r\n\r\n" % location
            if six.PY2:
                import mimetools
                headers = mimetools.Message(six.StringIO(raw))
            else:
                from email import message_from_string
                from thirdparty.six.moves.http_client import HTTPMessage
                headers = message_from_string(raw, _class=HTTPMessage)
            saved = _urllib.request.HTTPRedirectHandler.http_error_302
            _urllib.request.HTTPRedirectHandler.http_error_302 = lambda self, req, fp, code, msg, headers: fp
            try:
                req = _urllib.request.Request(url, headers={"Cookie": "sid=1", "Authorization": "Basic eDp5"})
                fp = _urllib.response.addinfourl(six.BytesIO(b""), headers, req.get_full_url())
                rh.SmartRedirectHandler().http_error_302(req, fp, 302, "Found", headers)
            finally:
                _urllib.request.HTTPRedirectHandler.http_error_302 = saved
            return dict((key.lower(), value) for key, value in req.headers.items())

        self.assertFalse({"cookie", "authorization"} & set(_redirect("https://example.com/login", "http://example.com/home")))
        self.assertFalse({"cookie", "authorization"} & set(_redirect("https://example.com/login", "//other.com/home")))
        self.assertTrue({"cookie", "authorization"} <= set(_redirect("https://example.com/login", "https://www.example.com/home")))
        self.assertTrue({"cookie", "authorization"} <= set(_redirect("http://example.com/login", "https://example.com/home")))
        self.assertFalse({"cookie", "authorization"} & set(_redirect("HTTPS://example.com/login", "HTTP://example.com/home")))
        self.assertEqual([_redirect("https://example.com/login", _).get("host") for _ in ("/home", "home", "//other.com/home")], ["example.com", "example.com", "other.com"])


class TestCookieExpires(unittest.TestCase):
    def test_invalid_date(self):
        from thirdparty.six.moves import http_cookiejar

        for value in ("Fri, 01 Dez 2028 10:00:00 GMT", "Fri, 01 Jan 0000 10:00:00 GMT", "Fri, 32 Dec 2028 10:00:00 GMT", "Fri, 01 Dec 2098 10:00:00 GMT"):
            parsed = http_cookiejar.parse_ns_headers(["PHPSESSID=abc; expires=%s; path=/" % value])
            self.assertEqual(parsed[0][0], ("PHPSESSID", "abc"))


class TestForgeHeadersCookieMerge(unittest.TestCase):
    """A domain-scoped jar cookie (Domain=example.com -> '.example.com') must merge into the
    request for the apex host, not be dropped by a naive endswith() domain check."""

    _CONF = ("cj", "hostname", "httpHeaders", "loadCookies", "cookieDel", "parameters", "csrfToken", "safeUrl")
    _KB = ("mergeCookies", "testMode", "injection")

    def setUp(self):
        self._c = dict((k, conf.get(k)) for k in self._CONF)
        self._k = dict((k, kb.get(k)) for k in self._KB)

    def tearDown(self):
        for k, v in self._c.items():
            conf[k] = v
        for k, v in self._k.items():
            kb[k] = v

    def _jar_with_domain_cookie(self):
        try:
            from http.cookiejar import CookieJar, Cookie
        except ImportError:
            from cookielib import CookieJar, Cookie
        # a domain-scoped cookie the jar stores as '.example.com' (domain_specified=True),
        # exactly as it would after Set-Cookie: sid=NEW; Domain=example.com
        cookie = Cookie(version=0, name="sid", value="NEW", port=None, port_specified=False,
                        domain=".example.com", domain_specified=True, domain_initial_dot=True,
                        path="/", path_specified=True, secure=False, expires=None, discard=True,
                        comment=None, comment_url=None, rest={})
        cj = CookieJar()
        cj.set_cookie(cookie)
        return cj

    def test_domain_cookie_merged_on_apex_host(self):
        from lib.request.basic import forgeHeaders
        from lib.core.enums import PLACE, HTTP_HEADER
        from lib.core.datatype import AttribDict

        conf.cj = self._jar_with_domain_cookie()
        conf.hostname = "example.com"                       # apex host == cookie domain
        conf.httpHeaders = [(HTTP_HEADER.COOKIE, "sid=OLD")]
        conf.loadCookies = False
        conf.cookieDel = None
        conf.parameters = {}
        conf.csrfToken = conf.safeUrl = None
        kb.mergeCookies = True
        kb.testMode = False
        kb.injection = AttribDict()
        kb.injection.place = PLACE.GET

        headers = forgeHeaders()
        # before the fix the domain cookie was skipped for the apex host, leaving 'sid=OLD'
        self.assertEqual(headers.get(HTTP_HEADER.COOKIE), "sid=NEW")

        # delimiter being special inside of a regex character class
        conf.cookieDel = "\\"
        conf.httpHeaders = [(HTTP_HEADER.COOKIE, "sid=OLD\\a=1")]
        self.assertEqual(forgeHeaders().get(HTTP_HEADER.COOKIE), "sid=NEW\\a=1")

        # server's value is not a replacement template
        conf.cookieDel = None
        conf.httpHeaders = [(HTTP_HEADER.COOKIE, "sid=OLD; a=1")]
        for cookie in conf.cj:
            cookie.value = r"\1\g<0>"
        self.assertEqual(forgeHeaders().get(HTTP_HEADER.COOKIE), r"sid=\1\g<0>; a=1")


    def test_cookie_as_second_order_channel(self):
        # payload carried by a cookie set in the first response has to reach the second-order request in the detection phase too
        from lib.request.basic import forgeHeaders
        from lib.core.enums import HTTP_HEADER

        secondUrl = conf.secondUrl
        try:
            for conf.secondUrl, expected in (("http://example.com/result.php", "a=1; sid=NEW"), (None, "a=1")):
                conf.cj = self._jar_with_domain_cookie()
                conf.hostname = "example.com"
                conf.httpHeaders = [(HTTP_HEADER.COOKIE, "a=1")]
                conf.loadCookies = False
                conf.cookieDel = conf.csrfToken = conf.safeUrl = None
                kb.testMode = True
                self.assertEqual(forgeHeaders().get(HTTP_HEADER.COOKIE), expected)
                self.assertEqual(len(conf.cj), 1 if conf.secondUrl else 0)
        finally:
            conf.secondUrl = secondUrl

    def test_oversized_cookie_is_ignored(self):
        from lib.core.enums import HTTP_HEADER
        from lib.core.settings import MAX_COOKIE_LENGTH
        from lib.request.basic import forgeHeaders

        for value, expected in (("x" * (MAX_COOKIE_LENGTH - 3), "x" * (MAX_COOKIE_LENGTH - 3)), ("x" * MAX_COOKIE_LENGTH, "OLD")):
            conf.cj = self._jar_with_domain_cookie()
            list(conf.cj)[0].value = value
            conf.hostname = "example.com"
            conf.httpHeaders = [(HTTP_HEADER.COOKIE, "sid=OLD")]
            conf.loadCookies = False
            conf.cookieDel = None
            kb.mergeCookies = True
            self.assertEqual(forgeHeaders().get(HTTP_HEADER.COOKIE), "sid=%s" % expected)


class TestInvalidRefresh(unittest.TestCase):
    def test_ignored(self):
        import shutil
        import subprocess
        import tempfile
        import threading

        from thirdparty.six.moves import BaseHTTPServer

        class Handler(BaseHTTPServer.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b'<html><head><meta http-equiv="refresh" content="0;url=http://[::1"></head>static</html>')

            def log_message(self, *args):
                pass

        server = BaseHTTPServer.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()

        directory = tempfile.mkdtemp()
        try:
            process = subprocess.Popen([sys.executable, "-B", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sqlmap.py"), "-u", "http://127.0.0.1:%d/?id=1" % server.server_address[1], "--batch", "--technique=B", "--smart", "--output-dir=%s" % directory], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            output = process.communicate(b"")[0]
        finally:
            server.shutdown()
            server.server_close()
            shutil.rmtree(directory, ignore_errors=True)
        self.assertNotIn(b"invalid URL", output)
        self.assertNotIn(b"Traceback", output)
        self.assertIn(b"target URL content is stable", output)


class TestGetWithBody(unittest.TestCase):
    def test_method_is_kept(self):
        import shutil
        import subprocess
        import tempfile
        import threading

        from thirdparty.six.moves import BaseHTTPServer

        requests = []

        class Handler(BaseHTTPServer.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append((self.command, self.rfile.read(int(self.headers.get("Content-Length") or 0))))
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html>static</html>")

            do_POST = do_GET

            def log_message(self, *args):
                pass

        server = BaseHTTPServer.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()

        directory = tempfile.mkdtemp()
        try:
            path = os.path.join(directory, "request.txt")
            with open(path, "w") as f:
                f.write('GET /search HTTP/1.1\nHost: 127.0.0.1:%d\nContent-Type: application/json\nContent-Length: 8\n\n{"id":1}\n' % server.server_address[1])
            for args, expected in (([], ("GET", b'{"id":1}')), (["--data=id=1"], ("POST", b"id=1"))):
                del requests[:]
                process = subprocess.Popen([sys.executable, "-B", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sqlmap.py"), "-r", path, "--batch", "--technique=B", "--smart", "--disable-precon", "--flush-session", "--output-dir=%s" % directory] + args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                process.communicate(b"")
                self.assertEqual(requests[0], expected)
                self.assertEqual(set(_[0] for _ in requests), set((expected[0],)))
        finally:
            server.shutdown()
            server.server_close()
            shutil.rmtree(directory, ignore_errors=True)


class TestEvalCode(unittest.TestCase):
    """Request rebuilding after the (arbitrary) user provided '--eval' code."""

    KEYS = ("parameters", "paramDict", "evalCode", "url", "httpHeaders", "data")

    def setUp(self):
        self._saved = dict((_, conf.get(_)) for _ in self.KEYS)
        self._postHint = kb.postHint
        conf.parameters = {}
        conf.paramDict = {}
        conf.url = "http://127.0.0.1/"
        conf.httpHeaders = []

    def tearDown(self):
        for key, value in self._saved.items():
            conf[key] = value
        kb.postHint = self._postHint

    def _sent(self, evalCode, **parameters):
        from lib.request.connect import Connect

        requests = []

        def getPage(**kwargs):
            requests.append(kwargs)
            return u"foobar", {}, 200

        conf.evalCode = evalCode
        conf.parameters = parameters
        original = Connect.__dict__["getPage"]
        Connect.getPage = staticmethod(getPage)
        try:
            getattr(Connect.queryPage, "__func__", Connect.queryPage)(content=True, noteResponseTime=False)  # Note: other tests can leave it as an unbound method (Python 2)
        finally:
            Connect.getPage = original

        return requests[-1]

    def test_reused_names(self):
        request = self._sent("cookie = {1: 2}; uri = 5; b = 2", GET="b=1", Cookie="a=1")
        self.assertEqual((request["url"], request["cookie"], request["get"]), ("http://127.0.0.1/", "a=1", "b=2"))
        self.assertIsNone(self._sent("del cookie, uri", Cookie="a=1")["cookie"])

    def test_uri_and_cookie(self):
        request = self._sent("uri = uri + 'x'; cookie = 'a=2'", GET="b=1", Cookie="a=1")
        self.assertEqual((request["url"], request["cookie"], request["get"]), ("http://127.0.0.1/x", "a=2", "b=1"))

    def test_parameters_with_same_names(self):
        request = self._sent("uri = '3'", GET="uri=1&cookie=2", Cookie="a=1")
        self.assertEqual((request["url"], request["cookie"], request["get"]), ("http://127.0.0.1/", "a=1", "uri=3&cookie=2"))


class TestCookieEncoding(unittest.TestCase):
    """Encoding of cookie values is being turned off for a target that doesn't decode them."""

    def _sent(self, decodes):
        from lib.request.connect import Connect
        from lib.core.enums import PLACE
        from lib.core.settings import PAYLOAD_DELIMITER
        from thirdparty.six.moves import urllib as _urllib

        requests = []

        def getPage(**kwargs):
            requests.append(kwargs["cookie"])
            value = kwargs["cookie"].split('=', 1)[1]
            return u"luther" if (_urllib.parse.unquote(value) if decodes else value).startswith("7") else u"nobody", {}, 200

        saved = dict((_, conf.get(_)) for _ in ("parameters", "paramDict", "url", "httpHeaders", "string", "batch"))
        savedKb = dict((_, kb.get(_)) for _ in ("checkedCookies", "postHint"))
        choice = kb.choices.cookieEncode
        original = Connect.__dict__["getPage"]
        conf.parameters, conf.paramDict, conf.url, conf.httpHeaders, conf.string, conf.batch = {PLACE.COOKIE: "id=7"}, {PLACE.COOKIE: {"id": "7"}}, "http://127.0.0.1/", [], "luther", True
        kb.checkedCookies, kb.postHint, kb.choices.cookieEncode = set(), None, None
        Connect.getPage = staticmethod(getPage)
        Connect.queryPage = staticmethod(getattr(Connect.queryPage, "__func__", Connect.queryPage))     # Note: other tests can leave it as an unbound method (Python 2)
        try:
            for _ in range(2):
                Connect.queryPage("id=%s7 AND 1=1%s" % (PAYLOAD_DELIMITER, PAYLOAD_DELIMITER), PLACE.COOKIE, noteResponseTime=False)
        finally:
            Connect.getPage = original
            for target, values in ((conf, saved), (kb, savedKb)):
                for key, value in values.items():
                    target[key] = value
            kb.choices.cookieEncode = choice

        return requests

    def test_decoding(self):
        self.assertEqual(self._sent(True), ["id=%37"] + ["id=7%20AND%201%3D1"] * 2)

    def test_not_decoding(self):
        self.assertEqual(self._sent(False), ["id=%37", "id=7"] + ["id=7 AND 1=1"] * 2)


class TestPageMessages(unittest.TestCase):
    """Recognition of (informational) messages inside of response pages."""

    KB_KEYS = ("browserVerification", "captchaDetected", "maxConnectionsFlag", "permissionFlag", "processResponseCounter", "originalPage", "tableFrom")
    CONF_KEYS = ("parameters", "paramDict", "url", "httpHeaders", "skipWaf", "parseErrors")

    def setUp(self):
        self._kb = dict((_, kb.get(_)) for _ in self.KB_KEYS)
        self._conf = dict((_, conf.get(_)) for _ in self.CONF_KEYS)
        conf.parameters = {}
        conf.paramDict = {}
        conf.url = "http://127.0.0.1/"
        conf.httpHeaders = []
        conf.skipWaf = True

    def tearDown(self):
        kb.update(self._kb)
        conf.update(self._conf)

    def test_query_page(self):
        from lib.request.connect import Connect

        original = Connect.__dict__["getPage"]

        try:
            for page, permission, connections in ((u"ACCESS Denied for user", True, False), (u"permission has been rejected", True, False), (u"user NOT allowed", True, False), (u"denied", False, False), (u"Max. number of Connections", False, True), (u"connection", False, False), (u"", False, False), (None, False, False)):
                kb.permissionFlag = False
                Connect.getPage = staticmethod(lambda **kwargs: (page, {}, 200))
                getattr(Connect.queryPage, "__func__", Connect.queryPage)(content=True, noteResponseTime=False)  # Note: other tests can leave it as an unbound method (Python 2)
                self.assertEqual((bool(kb.permissionFlag), kb.maxConnectionsFlag), (permission, connections), page)
        finally:
            Connect.getPage = original

    def test_process_response(self):
        from lib.request.basic import processResponse

        for page, verification, captcha in ((u"Browser Verification", True, False), (u"browserverification", True, False), (u"verification", False, False), (u"<form><img src='/CAPTCHA.png'></form>", False, True), (u"captcha", False, False), (u"foobar", False, False), (None, False, False)):
            kb.browserVerification = kb.captchaDetected = False
            processResponse(page, None)
            self.assertEqual((bool(kb.browserVerification), bool(kb.captchaDetected)), (verification, captcha), page)


class TestEvalCodeMultipart(unittest.TestCase):
    """Request rebuilding after the (arbitrary) user provided '--eval' code."""

    KEYS = ("parameters", "paramDict", "evalCode", "url", "httpHeaders", "data")

    def setUp(self):
        self._saved = dict((_, conf.get(_)) for _ in self.KEYS)
        self._postHint = kb.postHint
        conf.parameters = {}
        conf.paramDict = {}
        conf.url = "http://127.0.0.1/"
        conf.httpHeaders = []

    def tearDown(self):
        for key, value in self._saved.items():
            conf[key] = value
        kb.postHint = self._postHint

    def _sent(self, evalCode, **parameters):
        from lib.request.connect import Connect

        requests = []

        def getPage(**kwargs):
            requests.append(kwargs)
            return u"foobar", {}, 200

        conf.evalCode = evalCode
        conf.parameters = parameters
        original = Connect.__dict__["getPage"]
        Connect.getPage = staticmethod(getPage)
        try:
            getattr(Connect.queryPage, "__func__", Connect.queryPage)(content=True, noteResponseTime=False)  # Note: other tests can leave it as an unbound method (Python 2)
        finally:
            Connect.getPage = original

        return requests[-1]

    def test_multipart(self):
        from lib.core.enums import POST_HINT

        body = '--xyz\r\nContent-Disposition: form-data; name="a"\r\n\r\n%s\r\n--xyz--\r\n'
        kb.postHint = POST_HINT.MULTIPART

        for headers in ([("Content-Type", "multipart/form-data; boundary=xyz")], [("Content-Type", 'multipart/form-data; boundary="xyz"')], [("Content-Type", "multipart/form-data")]):
            conf.httpHeaders = headers
            self.assertEqual(self._sent("a = '1.2-3 (4)'", POST=body % 1)["post"], body % "1.2-3 (4)", headers)
            self.assertIn('name="b"\r\n\r\n2.0\r\n', self._sent("b = 2.0", POST=body % 1)["post"], headers)


class TestRateLimitHeaders(unittest.TestCase):
    """Malformed (server controlled) rate-limit headers must not raise."""

    def test_retry_after(self):
        from lib.request.connect import Connect

        self.assertEqual(Connect._parseRetryAfter({"Retry-After": "7"}), 7.0)
        self.assertEqual(Connect._parseRetryAfter({"Retry-After": "Thu, 01 Jan 1970 00:00:01 GMT"}), 0.0)
        for value in (u"\xb2", "Mon, 01 Jan 99999 00:00:00 GMT", "foobar", ""):
            self.assertIsNone(Connect._parseRetryAfter({"Retry-After": value}), repr(value))

    def test_rate_limit_reset(self):
        from lib.request.connect import Connect

        self.assertEqual(Connect._parseRateLimitReset({"RateLimit-Reset": "7"}), 7.0)
        for value in (u"\xb2", "-1", "foobar", ""):
            self.assertIsNone(Connect._parseRateLimitReset({"X-RateLimit-Reset": value}), repr(value))


class TestCsrfTokenParsing(unittest.TestCase):
    """Odd (server controlled) anti-CSRF token carriers must not raise."""

    KEYS = ("parameters", "paramDict", "csrfToken", "csrfUrl", "cj", "url", "httpHeaders")

    def setUp(self):
        self._saved = dict((_, conf.get(_)) for _ in self.KEYS)
        conf.parameters = {"GET": "csrf=1"}
        conf.paramDict = {"GET": {"csrf": "1"}}
        conf.csrfToken = "csrf"
        conf.csrfUrl = conf.cj = None
        conf.url = "http://127.0.0.1/"
        conf.httpHeaders = []

    def tearDown(self):
        for key, value in self._saved.items():
            conf[key] = value

    def _sent(self, page, headers=None):
        from lib.request.connect import Connect

        requests = []

        def getPage(**kwargs):
            requests.append(kwargs)
            return page, headers or {}, 200

        original = Connect.__dict__["getPage"]
        Connect.getPage = staticmethod(getPage)
        try:
            getattr(Connect.queryPage, "__func__", Connect.queryPage)(content=True, noteResponseTime=False)  # Note: other tests can leave it as an unbound method (Python 2)
        finally:
            Connect.getPage = original

        return requests[-1]["get"]

    def test_from_char_code(self):
        self.assertEqual(self._sent(u'<input name="csrf" value="String.fromCharCode(65, 66)">'), "csrf=AB")
        self.assertEqual(self._sent(u'<input name="csrf" value="String.fromCharCode(65,66,)">'), "csrf=AB")
        self.assertEqual(self._sent(u'<input name="csrf" value="String.fromCharCode(%d)">' % ((1 << 32) + 65)), "csrf=A")

    def test_plain_text(self):
        conf.csrfUrl = "http://127.0.0.1/token"
        for page in (u"ab+cd", u"ab+cd\r\n"):
            self.assertEqual(self._sent(page, {"Content-Type": "text/plain; charset=utf-8"}), "csrf=ab%2Bcd")

    def test_valueless_cookie(self):
        from lib.core.datatype import AttribDict

        conf.cj = [AttribDict({"name": "csrf", "value": None})]
        self.assertEqual(self._sent(u"foobar"), "csrf=")

    def test_cookie_to_header(self):
        class _(type(u"")):
            pass

        # Angular, Axios and Laravel send back the decoded value of cookie 'XSRF-TOKEN' inside of header 'X-XSRF-TOKEN'
        conf.csrfToken = _(u"XSRF\\-TOKEN")
        conf.httpHeaders = [("Foo", "bar"), ("X-XSRF-TOKEN", "old")]
        self.assertEqual(self._sent(u"foobar", {"Set-Cookie": "XSRF-TOKEN=ab%2Bcd%0D%0Aef%3D; path=/"}), "csrf=1")
        self.assertEqual(conf.httpHeaders, [("Foo", "bar"), ("X-XSRF-TOKEN", "ab+cdef=")])


class TestCsrfTokenEncoding(unittest.TestCase):
    def setUp(self):
        import test_authrefresh
        from lib.request.connect import Connect
        self.env = test_authrefresh.TestAuthRefresh("setUp")
        self.env.setUp()
        conf.authRefresh = None
        self.sent = []

        def getPage(**kwargs):
            self.sent.append(kwargs)
            return self.page, {}, 200

        self.page = ""
        Connect.getPage = staticmethod(getPage)

    def tearDown(self):
        self.env.tearDown()

    def test_second_order_request_in_waf_check(self):
        # its response has to be compared with the original (second-order) one
        from lib.core.settings import IPS_WAF_CHECK_PAYLOAD
        from lib.request.connect import Connect

        saved = kb.get("secondReq")
        kb.secondReq = ("http://127.0.0.1/second", "GET", None, None, ())
        try:
            conf.csrfToken = None
            Connect.queryPage(value="id=1&x=%s" % IPS_WAF_CHECK_PAYLOAD, place="GET", content=True)
        finally:
            kb.secondReq = saved

        self.assertEqual(self.sent[-1]["url"], "http://127.0.0.1/second")

    def test_custom_post(self):
        from lib.core.enums import PLACE, POST_HINT
        from lib.request.connect import Connect

        self.page = '<input type="hidden" name="token" value="ab+cd/ef==">'
        conf.csrfToken = type("_", (str,), {"_original": "token"})("token")
        conf.csrfUrl = conf.url
        conf.csrfRetries = 0
        kb.postSpaceToPlus = False

        multipart = '--a\r\nContent-Disposition: form-data; name="x_token"\r\n\r\n1\r\n--a\r\nContent-Disposition: form-data; name="token"\r\n\r\n%s\r\n--a--\r\n'
        for hint, body, expected in ((None, "token=x&id=1", "token=ab%2Bcd%2Fef%3D%3D&id=1"), (POST_HINT.JSON, '{"token": "x", "id": 1}', '{"token": "ab+cd/ef==", "id": 1}'), (POST_HINT.MULTIPART, multipart % "x", multipart % "ab+cd/ef==")):
            kb.postHint = hint
            kb.postUrlEncode = hint is None
            conf.parameters = {PLACE.CUSTOM_POST: body}
            conf.paramDict = {}
            Connect.queryPage(value=body, place=PLACE.CUSTOM_POST, content=True)
            self.assertEqual(self.sent[-1]["post"], expected)

        # inside of the target URL
        kb.postHint = None
        conf.parameters = {PLACE.URI: "http://127.0.0.1/token=y*?token=x&id=1"}
        Connect.queryPage(value="http://127.0.0.1/token=y?token=x&id=1", place=PLACE.URI, content=True)
        self.assertEqual(self.sent[-1]["url"], "http://127.0.0.1/token=y?token=ab%2Bcd%2Fef%3D%3D&id=1")

    def test_param_del(self):
        # (custom) parameter delimiter must not be URL encoded in payload-free requests having the (adjusted) POST data
        from lib.core.enums import PLACE
        from lib.request.connect import Connect

        self.page = '<input type="hidden" name="token" value="ab+cd/ef==">'
        conf.csrfToken = type("_", (str,), {"_original": "token"})("token")
        conf.csrfUrl = conf.url
        conf.csrfRetries = 0
        kb.postHint, kb.postUrlEncode, kb.postSpaceToPlus = None, True, False

        saved = conf.paramDel
        try:
            for delimiter in (';', "\r\n", "||"):
                conf.paramDel = delimiter
                for body, expected in (("token=x%sid=1", "token=ab%2Bcd%2Fef%3D%3D%sid=1"), ("id=1%stoken=x", "id=1%stoken=ab%2Bcd%2Fef%3D%3D")):
                    conf.parameters = {PLACE.POST: body.replace("%s", delimiter)}
                    conf.paramDict = {PLACE.POST: {"token": "x", "id": "1"}}
                    Connect.queryPage(content=True)
                    self.assertEqual(self.sent[-1]["post"], expected.replace("%s", delimiter), msg=repr(delimiter))
        finally:
            conf.paramDel = saved

    def test_percent_inside_of_identificator(self):
        # '%Ad' of a column name is not an (already) URL encoded character, while the one from boundaries is
        from lib.core.common import safeSQLIdentificatorNaming
        from lib.core.enums import PLACE
        from lib.core.settings import PAYLOAD_DELIMITER
        from lib.request.connect import Connect
        from _testutils import set_dbms

        conf.csrfToken = None
        set_dbms("MySQL")
        try:
            conf.parameters = {PLACE.GET: "id=1"}
            conf.paramDict = {PLACE.GET: {"id": "1"}}
            Connect.queryPage(value="id=%s1%%0aUNION SELECT %s,50%%%s" % (PAYLOAD_DELIMITER, safeSQLIdentificatorNaming("%Admin"), PAYLOAD_DELIMITER), place=PLACE.GET, content=True)
        finally:
            set_dbms(None)

        self.assertEqual(self.sent[-1]["get"], "id=1%0aUNION%20SELECT%20%60%25Admin%60%2C50%25")

    def test_payload_inside_of_structured_body(self):
        # e.g. quotes from the payload must not break the body itself
        from lib.core.enums import PLACE, POST_HINT
        from lib.core.settings import PAYLOAD_DELIMITER
        from lib.request.connect import Connect

        conf.csrfToken = None
        kb.postUrlEncode = False
        payload = "1\" OR 'a'<'b'&1"
        for kb.postHint, body, expected in (
            (POST_HINT.JSON, '{"id": "%s"}', '1\\" OR \'a\'<\'b\'&1'),
            (POST_HINT.JSON_LIKE, "{'id': '%s'}", '1" OR \\\'a\\\'<\\\'b\\\'&1'),
            (POST_HINT.XML, "<id>%s</id>", "1&quot; OR &apos;a&apos;&lt;&apos;b&apos;&amp;1"),
            (POST_HINT.MULTIPART, "--a\r\n\r\n%s\r\n--a--", payload),
        ):
            conf.parameters = {PLACE.CUSTOM_POST: body % "1"}
            conf.paramDict = {}
            Connect.queryPage(value=body % ("%s%s%s" % (PAYLOAD_DELIMITER, payload, PAYLOAD_DELIMITER)), place=PLACE.CUSTOM_POST, content=True)
            self.assertEqual(self.sent[-1]["post"], body % expected)


class TestRefreshHeader(unittest.TestCase):
    def setUp(self):
        import test_authrefresh
        self.env = test_authrefresh.TestAuthRefresh("setUp")
        self.env.setUp()
        conf.authRefresh = None

    def tearDown(self):
        self.env.tearDown()

    def test_target(self):
        import io
        from test_ntlm import _headers
        from lib.request.connect import Connect
        from thirdparty.six.moves import urllib as _urllib

        visited = []

        def urlopen(req, *args, **kwargs):
            visited.append(_urllib.parse.urlsplit(req.get_full_url()).path)
            return _urllib.response.addinfourl(io.BytesIO(b"ok"), _headers("Content-Type: text/html\r\nRefresh: %s\r\n\r\n" % refresh if len(visited) == 1 else "X-Foo: bar\r\n\r\n"), req.get_full_url(), 200)

        _urllib.request.urlopen = urlopen

        for refresh, expected in (
            ("0; url=/landing", "/landing"),
            ("0; URL=/landing", "/landing"),
            ("0; Url = '/landing'", "/landing"),
            ("0;/landing", "/landing"),
            ("0; url=/landing?url=/other", "/landing"),
            ("/landing", "/landing"),
            ("5", None),
        ):
            del visited[:]
            Connect.getPage(url=conf.url)
            self.assertEqual(visited, ["/test", expected] if expected else ["/test"], refresh)


class TestRefreshCredentials(unittest.TestCase):
    def setUp(self):
        import test_authrefresh
        self.env = test_authrefresh.TestAuthRefresh("setUp")
        self.env.setUp()
        conf.authRefresh = None

    def tearDown(self):
        self.env.tearDown()

    def test_not_sent_to_downgraded_connection(self):
        import io
        from test_ntlm import _headers
        from lib.core.convert import getText
        from lib.request.connect import Connect
        from thirdparty.six.moves import urllib as _urllib

        visited = []

        def urlopen(req, *args, **kwargs):
            visited.append(dict((key.lower(), getText(value or "")) for key, value in req.header_items()))
            return _urllib.response.addinfourl(io.BytesIO(b"ok"), _headers("Refresh: 0; url=http://127.0.0.1:%d/landing\r\n\r\n" % self.env.server.server_port if len(visited) == 1 else "X-Foo: bar\r\n\r\n"), req.get_full_url(), 200)

        _urllib.request.urlopen = urlopen
        saved = conf.url, conf.hostname, conf.scheme, conf.port, conf.httpHeaders, kb.get("authHeader")
        try:
            conf.url = "https://127.0.0.1:%d/test" % self.env.server.server_port
            conf.hostname, conf.scheme, conf.port = "127.0.0.1", "https", self.env.server.server_port
            conf.httpHeaders = [("Cookie", "session=secret"), ("Authorization", "Bearer secret"), ("X-API-Key", "secret"), ("X-Test", "ok")]
            kb.authHeader = "Basic c2VjcmV0"
            Connect.getPage(url=conf.url)
            self.assertEqual(len(visited), 2)
            self.assertIn("session=secret", visited[0].get("cookie", ""))
            self.assertIn("authorization", visited[0])
            for secret in ("session=secret", "Bearer secret", "Basic c2VjcmV0", "X-API-Key", "secret", "ok"):
                self.assertNotIn(secret, " ".join(visited[1].values()))
            self.assertNotIn("authorization", visited[1])
            self.assertNotIn("x-api-key", visited[1])
        finally:
            conf.url, conf.hostname, conf.scheme, conf.port, conf.httpHeaders, kb.authHeader = saved

    def test_not_sent_to_other_host(self):
        import io
        from test_ntlm import _headers
        from lib.core.common import getRequestHeader
        from lib.core.convert import getText
        from lib.request.connect import Connect
        from thirdparty.six.moves import urllib as _urllib

        visited = []

        def urlopen(req, *args, **kwargs):
            visited.append([getText(getRequestHeader(req, _) or "") for _ in ("Cookie", "Authorization")])
            return _urllib.response.addinfourl(io.BytesIO(b"ok"), _headers("Refresh: 0; url=%s\r\n\r\n" % refresh if len(visited) == 1 else "X-Foo: bar\r\n\r\n"), req.get_full_url(), 200)

        _urllib.request.urlopen = urlopen
        kb.authHeader = "Basic Zm9vOmJhcg=="
        secrets = ["sess=SECRET", kb.authHeader]

        for refresh, expected in (("/landing", secrets), ("http://evil.test/", ["", ""])):
            del visited[:]
            Connect.getPage(url=conf.url, cookie="sess=SECRET")
            self.assertEqual(visited, [secrets, expected])


class TestHostHeader(unittest.TestCase):
    def setUp(self):
        import test_authrefresh
        self.env = test_authrefresh.TestAuthRefresh("setUp")
        self.env.setUp()
        conf.authRefresh = None

    def tearDown(self):
        self.env.tearDown()

    def test_other_host(self):
        from lib.core.common import getRequestHeader
        from lib.core.convert import getText
        from lib.request.connect import Connect
        from thirdparty.six.moves import urllib as _urllib

        hosts = []

        def urlopen(req, *args, **kwargs):
            hosts.append(getText(getRequestHeader(req, "Host")))
            raise _urllib.error.HTTPError(req.get_full_url(), 404, "Not Found", {}, None)

        _urllib.request.urlopen = urlopen
        conf.ignoreCode = [404]
        conf.httpHeaders = [("Host", "vhost.test")]
        Connect.getPage(url=conf.url)
        Connect.getPage(url="http://second.test:8080/result")
        Connect.getPage(url="http://second.test:8080/result", host="vhost.test")
        self.assertEqual(hosts, ["vhost.test", "second.test:8080", "second.test:8080"])


class TestRandomizeDelimiter(unittest.TestCase):
    def setUp(self):
        import test_authrefresh
        from lib.request.connect import Connect
        self.env = test_authrefresh.TestAuthRefresh("setUp")
        self.env.setUp()
        conf.authRefresh = None
        self.sent = []

        def getPage(**kwargs):
            self.sent.append(kwargs)
            return self.page, {}, 200

        self.page = ""
        Connect.getPage = staticmethod(getPage)

    def tearDown(self):
        self.env.tearDown()

    def test_param_del(self):
        import re
        from lib.core.enums import PLACE
        from lib.request.connect import Connect

        conf.rParam = ["b"]
        conf.skipUrlEncode = True
        for delimiter, body in (('|', "b=22|id=1|cc=3"), (None, "b=22&id=1&cc=3")):
            conf.paramDel = delimiter
            conf.parameters = {PLACE.POST: body}
            conf.paramDict = {PLACE.POST: {"id": "1"}}
            for _ in range(5):
                Connect.queryPage(value=body, place=PLACE.POST, content=True)
                delimiter = re.escape(delimiter or '&')
                self.assertTrue(re.search(r"\Ab=\d\d%sid=1%scc=3\Z" % (delimiter, delimiter), self.sent[-1]["post"]), self.sent[-1]["post"])
                delimiter = conf.paramDel


class TestEvalJson(unittest.TestCase):
    def setUp(self):
        import test_authrefresh
        from lib.request.connect import Connect
        self.env = test_authrefresh.TestAuthRefresh("setUp")
        self.env.setUp()
        conf.authRefresh = None
        self.sent = []

        def getPage(**kwargs):
            self.sent.append(kwargs)
            return self.page, {}, 200

        self.page = ""
        Connect.getPage = staticmethod(getPage)

    def tearDown(self):
        self.env.tearDown()

    def test_values(self):
        import json
        from lib.core.enums import PLACE, POST_HINT
        from lib.request.connect import Connect

        kb.postHint = POST_HINT.JSON
        conf.paramDict = {}
        body = '{"id": 1, "s": "x", "f": 1.5, "n": -5, "b": true, "d": "12"}'
        conf.parameters = {PLACE.CUSTOM_POST: body}

        for code, changed in (
            ("id=2", {"id": 2}),
            ("id='3'", {"id": 3}),
            ("f=2.7", {"f": 2.7}),
            ("n=7", {"n": 7}),
            ("b=False", {"b": False}),
            ("d='34'", {"d": "34"}),
            (r"""s='a"b\\c'""", {"s": r'a"b\c'}),
            (r"""z='a"b\\c'""", {"z": r'a"b\c'}),
            ("z=1.5", {"z": 1.5}),
        ):
            conf.evalCode = code
            expected = json.loads(body)
            expected.update(changed)
            Connect.queryPage(value=body, place=PLACE.CUSTOM_POST, content=True)
            self.assertEqual(json.loads(self.sent[-1]["post"]), expected, "%s -> %s" % (code, self.sent[-1]["post"]))


class TestRedirectTraffic(unittest.TestCase):
    def setUp(self):
        import test_authrefresh
        self.env = test_authrefresh.TestAuthRefresh("setUp")
        self.env.setUp()
        conf.authRefresh = None

    def tearDown(self):
        self.env.tearDown()

    def test_post_redirected_as_get(self):
        import lib.request.connect as connect

        logged = []
        original = connect.logHTTPTraffic
        connect.logHTTPTraffic = lambda request, *args: logged.append(request)
        self.env.server.token = "expired"
        self.env.server.redirect = "/landing"
        kb.resendPostOnRedirect = False
        try:
            connect.Connect.getPage(url=conf.url.replace("/test", "/redirect"), post="id=1")
        finally:
            connect.logHTTPTraffic = original

        self.assertEqual(self.env.server.requests[-1][:2], ("/landing", b""))
        self.assertIn("GET /landing HTTP/1.1\r\n", logged[-1])
        self.assertNotIn("id=1", logged[-1])
        self.assertNotIn("content-length", logged[-1].lower())


class TestPermanentRedirect(unittest.TestCase):
    def test_308_is_passed_as_307(self):
        import io
        from test_ntlm import _headers
        from lib.core.enums import REDIRECTION
        from lib.request.redirecthandler import SmartRedirectHandler
        from thirdparty.six.moves import urllib as _urllib

        original = _urllib.request.HTTPRedirectHandler.http_error_302
        old = (kb.choices.redirect, conf.scope, conf.ignoreRedirects)
        codes = []
        _urllib.request.HTTPRedirectHandler.http_error_302 = lambda self, req, fp, code, msg, headers: codes.append(code) or fp
        kb.choices.redirect, conf.scope, conf.ignoreRedirects = REDIRECTION.YES, None, False
        try:
            headers = _headers("Location: /landing\r\n\r\n")
            fp = _urllib.response.addinfourl(io.BytesIO(b""), headers, "http://example.test/", 308)
            result = SmartRedirectHandler().http_error_308(_urllib.request.Request("http://example.test/"), fp, 308, "Permanent Redirect", headers)
        finally:
            _urllib.request.HTTPRedirectHandler.http_error_302 = original
            kb.choices.redirect, conf.scope, conf.ignoreRedirects = old

        self.assertEqual(codes, [307])      # Note: stock (Python < 3.11) redirect_request() raises HTTPError in case of 308
        self.assertEqual(result.redcode, 308)


class TestRedirectBody(unittest.TestCase):
    """A 3xx body without a "text/" Content-Type leaves decodePage() as bytes, while the page parser takes text."""

    def test_non_text_body_is_parsed(self):
        import io
        from test_ntlm import _headers
        from lib.core.common import wasLastResponseDBMSError
        from lib.core.enums import REDIRECTION
        from lib.core.threads import getCurrentThreadData
        from lib.request.redirecthandler import SmartRedirectHandler
        from thirdparty.six.moves import urllib as _urllib

        original = _urllib.request.HTTPRedirectHandler.http_error_302
        old = (kb.choices.redirect, conf.scope, conf.ignoreRedirects)
        threadData = getCurrentThreadData()
        oldErrorPage, oldRedirectMsg = threadData.lastErrorPage, threadData.lastRedirectMsg
        _urllib.request.HTTPRedirectHandler.http_error_302 = lambda self, req, fp, code, msg, headers: fp
        kb.choices.redirect, conf.scope, conf.ignoreRedirects = REDIRECTION.YES, None, False
        threadData.lastErrorPage = None
        try:
            headers = _headers("Location: /landing\r\nContent-Type: application/json\r\n\r\n")
            fp = _urllib.response.addinfourl(io.BytesIO(b'{"error": "You have an error in your SQL syntax"}'), headers, "http://example.test/", 302)
            SmartRedirectHandler().http_error_302(_urllib.request.Request("http://example.test/"), fp, 302, "Found", headers)
            self.assertTrue(wasLastResponseDBMSError())
            self.assertIn(u"SQL syntax", threadData.lastRedirectMsg[1])  # used by the error-based technique
        finally:
            _urllib.request.HTTPRedirectHandler.http_error_302 = original
            kb.choices.redirect, conf.scope, conf.ignoreRedirects = old
            threadData.lastErrorPage, threadData.lastRedirectMsg = oldErrorPage, oldRedirectMsg


class TestKeepAliveTimeout(unittest.TestCase):
    def test_timed_out_request_is_not_repeated(self):
        import errno
        import socket
        from lib.request.keepalive import HTTPKeepAliveHandler
        from thirdparty.six.moves import urllib as _urllib

        sent = []

        class _Connection(object):
            def getresponse(self):
                raise self.error

            def connect(self):
                pass

            def close(self):
                pass

        # Note: reused connection gives up with the given error (while fresh one is always refused)
        for error, expected in ((socket.timeout("timed out"), 1), (socket.error(errno.ETIMEDOUT, "Connection timed out"), 2), (socket.error(errno.ECONNRESET, "Connection reset"), 2)):
            del sent[:]
            handler = HTTPKeepAliveHandler()
            handler._send_request = lambda conn, req: sent.append(req)
            handler._get_connection = lambda host: fresh
            reused, fresh = _Connection(), _Connection()
            reused.error, fresh.error = error, socket.error(errno.ECONNREFUSED, "refused")
            handler._give_back("http://example.test", reused, 1)
            req = _urllib.request.Request("http://example.test/", b"x")
            if hasattr(req, "get_host"):
                req.get_host()  # Note: Python 2 parses the host lazily
            self.assertRaises(_urllib.error.URLError, handler.do_open, req)
            self.assertEqual(len(sent), expected)


class TestErrorPageSize(unittest.TestCase):
    def setUp(self):
        import test_authrefresh
        self.env = test_authrefresh.TestAuthRefresh("setUp")
        self.env.setUp()
        self.saved = kb.originalPage, kb.originalCode
        conf.authRefresh, kb.originalPage, kb.originalCode = None, "error", 500

    def tearDown(self):
        kb.originalPage, kb.originalCode = self.saved
        self.env.tearDown()

    def test_read_is_capped(self):
        import io
        from test_ntlm import _headers
        from lib.core.settings import MAX_CONNECTION_READ_SIZE
        from lib.request.connect import Connect
        from thirdparty.six.moves import urllib as _urllib

        sizes = []

        class _Body(io.BytesIO):
            def read(self, size=-1):
                sizes.append(size)
                return b"error"

        def urlopen(req, *args, **kwargs):
            raise _urllib.error.HTTPError(req.get_full_url(), 500, "Error", _headers("Content-Type: text/html\r\n\r\n"), _Body())

        _urllib.request.urlopen = urlopen
        self.assertEqual(Connect.getPage(url=conf.url)[0], "error")
        self.assertEqual(sizes, [MAX_CONNECTION_READ_SIZE])  # Note: Python 3.0-3.9 allocates (and zeroes) the whole requested size


class TestTemporaryProblem(unittest.TestCase):
    def setUp(self):
        import test_authrefresh
        self.env = test_authrefresh.TestAuthRefresh("setUp")
        self.env.setUp()
        self.saved = [(_, kb.get(_)) for _ in ("originalPage", "originalCode", "reproducedFailures", "temporaryFailures", "threadException")]
        conf.authRefresh, kb.originalPage, kb.originalCode, kb.threadException = None, "regular page", 200, False

    def tearDown(self):
        for key, value in self.saved:
            kb[key] = value
        self.env.tearDown()

    def _get(self, responses):
        import io
        from test_ntlm import _headers
        from lib.request.connect import Connect
        from thirdparty.six.moves import urllib as _urllib

        kb.reproducedFailures, kb.temporaryFailures = {}, set()
        sent = []

        def urlopen(req, *args, **kwargs):
            code, body, length = responses[min(len(sent), len(responses) - 1)]
            sent.append(code)
            headers = _headers("Content-Type: text/html\r\nContent-Length: %d\r\n\r\n" % length)
            if code >= 400:
                raise _urllib.error.HTTPError(req.get_full_url(), code, "Error", headers, io.BytesIO(body))
            retVal = io.BytesIO(body)
            retVal.code, retVal.msg, retVal.info, retVal.geturl = code, "OK", lambda: headers, req.get_full_url
            return retVal

        _urllib.request.urlopen = urlopen
        return [Connect.getPage(url=conf.url)[0::2] for _ in range(6)], len(sent)

    def test_repeated(self):
        regular = (200, b"regular page", 12)
        for failed in ((500, b"Oops", 4), (502, b"Bad gateway", 11), (200, b"", 0), (200, b"regul", 12)):
            results, count = self._get([regular, failed, regular])
            self.assertEqual(results, [("regular page", 200)] * 6, repr(failed))
            self.assertEqual(count, 7)

    def test_regular_failure(self):
        # e.g. HTTP 500 for each invalid SQL: known after a couple of requests
        results, count = self._get([(500, b"SQL error", 9)])
        self.assertEqual(results, [("SQL error", 500)] * 6)
        self.assertEqual(count, 9)

    def test_excluded_time(self):
        # '--delay' of the repeated requests was excluded twice, hence, delayed (i.e. time-based) response looked like a regular one
        import time
        from lib.core.threads import getCurrentThreadData
        from lib.request.connect import Connect

        def failureType(page, code, incomplete=False):
            responses.append(code)
            return 500 if len(responses) < 4 else None

        threadData, original, responses = getCurrentThreadData(), Connect.__dict__["_failureType"], []
        delay, conf.delay, conf.retries, kb.originalPage = conf.delay, 0.1, 3, None
        kb.reproducedFailures, kb.temporaryFailures, conf.httpHeaders = {}, set(), [("X-Auth-Token", "fresh")]
        Connect._failureType = staticmethod(failureType)
        try:
            start, excludedTime = time.time(), threadData.excludedTime
            Connect.getPage(url=conf.url)
            self.assertEqual(len(responses), 4)
            self.assertLess(threadData.excludedTime - excludedTime, time.time() - start)
            self.assertGreater(threadData.excludedTime - excludedTime, 0.35)
        finally:
            Connect._failureType, conf.delay = original, delay


class TestLatinReferences(unittest.TestCase):
    def test_references(self):
        from lib.request.basic import decodePage

        old, pageEncoding = conf.encoding, kb.pageEncoding
        conf.encoding = None
        try:
            for reference in (b"&eacute;", b"&#233;", b"&#xe9;", b"&#XE9;", b"\xc3\xa9"):
                self.assertEqual(decodePage(b"<p>caf" + reference + b"&amp;&#x4A;</p>", None, "text/html; charset=utf-8"), u"<p>caf\xe9&J</p>")
            self.assertEqual(decodePage(b"<p>a&nbsp;b</p>", None, "text/html; charset=utf-8"), u"<p>a\xa0b</p>")
            for value in (u"a&nbsp;b", u"&eacute;", u"&zeta;", u"&#39;", u"&#233;", u"&#8217;", u"&#xe9;", u"&lt;", u"&amp;", u"&amp;lt;"):  # Note: (HTML) data as displayed by the page
                for charset in ("utf-8", "iso-8859-1"):
                    self.assertEqual(decodePage(value.replace(u"&", u"&amp;").encode("ascii"), None, "text/html; charset=%s" % charset), value)
            self.assertEqual(decodePage(b"<p>caf&eacute;&#233;</p>", None, "text/html; charset=iso-8859-1"), u"<p>caf\xe9\xe9</p>")
            self.assertEqual(decodePage(b"<p>&#195;&#235;&#224;&#226;&#224;</p>", None, "text/html; charset=windows-1251"), u"<p>\u0413\u043b\u0430\u0432\u0430</p>")
        finally:
            conf.encoding, kb.pageEncoding = old, pageEncoding


class TestDeflate(unittest.TestCase):
    def test_raw_and_zlib(self):
        import zlib
        from lib.request.basic import decodePage

        old = kb.pageCompress
        kb.pageCompress = True
        try:
            for level in (0, 1, 6, 9):
                for data in (b"foobar", b"<p>foobar</p>" * 1000):
                    wrapped = zlib.compress(data, level)
                    for page in (wrapped, wrapped[2:-4]):
                        self.assertEqual(decodePage(page, "deflate", "text/plain; charset=utf-8"), data.decode("ascii"))
        finally:
            kb.pageCompress = old


class TestCoolOffPage(unittest.TestCase):
    def test_unclosed_headings(self):
        from lib.request.connect import Connect

        old = kb.get("originalPage")
        kb.originalPage = None
        try:
            self.assertTrue(Connect._isCoolOffPage("<html><title>x</title><h1 class='a'><b>Too many requests</b></h1></html>"))
            self.assertFalse(Connect._isCoolOffPage("<html><title>x</title><p>Too many requests</p></html>"))
            start = cpuTime()
            for page in ("<h1>" * 15000, "<h1 " * 15000 + "</h1>"):     # Note: used to be quadratic
                self.assertFalse(Connect._isCoolOffPage(page))
            self.assertLess(cpuTime() - start, 1)
        finally:
            kb.originalPage = old

    def test_regular_page_without_original(self):
        # regular page just having such heading (e.g. documentation) stalled the first request (and each crawled page) for 3 minutes
        import io
        import test_authrefresh
        from lib.request.connect import Connect
        from thirdparty.six.moves import urllib as _urllib

        slept, proxyList = [], conf.get("proxyList")
        body = b"<html><h1>API rate limiting</h1><p>foobar</p></html>"

        env = test_authrefresh.TestAuthRefresh("setUp")
        env.setUp()
        sleep, original = Connect.getPage.__globals__["time"].sleep, kb.get("originalPage")
        try:
            conf.authRefresh = kb.originalPage = None
            conf.retries = 3
            _urllib.request.urlopen = lambda req, *args, **kwargs: _urllib.response.addinfourl(io.BytesIO(body), {}, req.get_full_url(), 200)
            Connect.getPage.__globals__["time"].sleep = slept.append
            for conf.proxyList in (None, ["http://127.0.0.1:1"]):
                del slept[:]
                conf.delay = kb.rateLimitUntil = kb.rateLimitFloor = None
                self.assertIn("foobar", Connect.getPage(url=conf.url)[0])
                self.assertLess(sum(slept), 20)

            # raised delay goes back to the one set by user (and not under it)
            conf.proxyList, conf.delay, kb.rateLimitUntil, kb.rateLimitFloor = None, 0.2, None, None
            Connect.getPage(url=conf.url)
            self.assertEqual(kb.rateLimitFloor, 0.2)
            body = b"<html>foobar</html>"
            self.assertGreater(conf.delay, 0.2)
            for _ in range(100):
                Connect.getPage(url=conf.url)
            self.assertEqual(conf.delay, 0.2)
        finally:
            Connect.getPage.__globals__["time"].sleep, kb.originalPage, conf.proxyList = sleep, original, proxyList
            env.tearDown()


class TestChunkedBody(unittest.TestCase):
    def test_body_is_not_decoded(self):
        import test_authrefresh
        from lib.core.convert import getText
        from lib.request.connect import Connect
        from thirdparty.six.moves import urllib as _urllib

        captured = []

        def urlopen(req, *args, **kwargs):
            captured.append(req.data)
            raise _urllib.error.HTTPError(req.get_full_url(), 404, "Not Found", {}, None)

        env = test_authrefresh.TestAuthRefresh("setUp")
        env.setUp()
        try:
            conf.authRefresh = None
            conf.chunked = True
            conf.ignoreCode = [404]
            _urllib.request.urlopen = urlopen
            Connect.getPage(url=conf.url, post="x=a%2Bb%26c%25d", raise404=False, silent=True)
        finally:
            env.tearDown()

        body, data = getText(captured[0]), ""
        while body:
            size, body = body.split("\r\n", 1)
            size = int(size.split(';')[0], 16)
            data += body[:size]
            body = body[size + 2:]
        self.assertEqual(data, "x=a%2Bb%26c%25d")

    def test_chunk_size_is_in_bytes(self):
        from lib.core.common import chunkSplitPostData
        from lib.core.convert import getBytes

        value = u"\u4e2d\u6587" * 10
        body, data = getBytes(chunkSplitPostData(value)), b""
        while body:
            size, body = body.split(b"\r\n", 1)
            size = int(size.split(b';')[0], 16)
            data += body[:size]
            self.assertEqual(body[size:size + 2], b"\r\n")
            body = body[size + 2:]
        self.assertEqual(data, getBytes(value))


class TestBareAmpersand(unittest.TestCase):
    def _decode(self, page):
        from lib.request.basic import decodePage

        old, conf.encoding = conf.encoding, None
        try:
            return decodePage(page, None, "text/html; charset=utf-8")
        finally:
            conf.encoding = old

    def test_following_reference_is_decoded(self):
        self.assertEqual(self._decode(b"AT&T &lt;b&gt; &zeta;"), u"AT&T <b> \u03b6")
        self.assertEqual(self._decode(b"<a href='/?a=1&b=2'>x</a> &lt; &zeta;"), u"<a href='/?a=1&b=2'>x</a> < \u03b6")

    def test_performance(self):

        start = cpuTime()
        self._decode(b"<a href='/?a=1&b=2'>x</a>\n" * 10000)       # Note: used to be quadratic (i.e. without a single ';')
        self.assertLess(cpuTime() - start, 1)


class TestEncodingDetectionCost(unittest.TestCase):
    def test_same_non_ascii_content(self):
        # payload being reflected in a page having non-ASCII bytes must not cause a (slow) detection for each response
        import lib.request.basic as basic

        saved, calls = basic.detect, []
        basic.detect = lambda page: calls.append(page) or saved(page)
        try:
            page = u"<p>\u043f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440 detection cost</p>".encode("utf8")
            for payload in (b"1 AND 1=1", b"1 AND 1=2", b"1 AND 2=2"):
                self.assertEqual(basic.getHeuristicCharEncoding(page + payload), "utf-8")
            self.assertEqual(len(calls), 1)

            self.assertEqual(basic.getHeuristicCharEncoding(page + b"\xc3\xa9"), "utf-8")
            self.assertEqual(len(calls), 2)

            for payload in (b"1 AND 1=1", b"1 AND 1=2"):    # not recognized
                self.assertIsNone(basic.getHeuristicCharEncoding(b"<p>\xa0\xa0\xa0luther</p>" + payload))
            self.assertEqual(len(calls), 3)
        finally:
            basic.detect = saved


class TestSkipUrlEncode(unittest.TestCase):
    def setUp(self):
        import test_authrefresh
        self.env = test_authrefresh.TestAuthRefresh("setUp")
        self.env.setUp()
        conf.authRefresh = None

    def tearDown(self):
        self.env.tearDown()

    def test_request_line(self):
        from lib.request.connect import Connect

        conf.skipUrlEncode = True
        conf.ignoreCode = [401]
        Connect.getPage(url=conf.url, get=u"id=1 AND '%41'<\"\u0161\"")
        self.assertEqual(self.env.server.requests[-1][0], "/test?id=1%20AND%20'%41'<\"%C5%A1\"")


class TestBasicAuthentication(unittest.TestCase):
    def test_credentials_sent_right_away(self):
        # target can respond with 401 without header 'WWW-Authenticate', while credentials must not be sent anywhere else
        from lib.request.basicauthhandler import SmartHTTPBasicAuthHandler
        from thirdparty.six.moves import urllib as _urllib

        manager = _urllib.request.HTTPPasswordMgrWithDefaultRealm()
        manager.add_password(None, "http://target:80", u"adm\u0161", "p:w")
        handler = SmartHTTPBasicAuthHandler(manager)

        for url, headers, expected in (
            ("http://target/?id=1", {}, "Basic YWRtxaE6cDp3"),
            ("http://other/?id=1", {}, None),
            ("http://target/?id=1", {"Authorization": "foobar"}, "foobar"),
        ):
            req = handler.http_request(_urllib.request.Request(url, headers=headers))
            self.assertEqual(req.get_header("Authorization"), expected, url)


if __name__ == "__main__":
    unittest.main(verbosity=2)
