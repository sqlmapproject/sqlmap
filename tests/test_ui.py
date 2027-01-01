#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Common core of the user interfaces (lib/utils/ui.py), along with the web server used by the --gui
(lib/utils/gui.py). Parser-introspection helpers are exercised with BOTH backends (argparse natively,
optparse via a lightweight stand-in).
"""

import argparse
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.core.common import getSafeExString
from lib.core.data import paths
from lib.core.exception import SqlmapSystemException
from lib.core.settings import CONSOLE_LOG_LEVEL
from lib.core.settings import NONSQL_TECHNIQUES
from lib.utils import api
from lib.utils import gui
from lib.utils import tui
from lib.utils import ui
from lib.utils.flaws import FLAWS
from lib.utils.flaws import getFlawRemedy
from lib.utils.flaws import SQL
from lib.utils.remedy import LANGUAGES
from lib.utils.remedy import renderRemedy
from thirdparty.six.moves import http_client as _http_client


class TestTerminalResize(unittest.TestCase):
    @unittest.skipIf(tui.curses is None or not hasattr(signal, "SIGWINCH"), "missing 'curses' or SIGWINCH")
    def test_ncurses_follows_the_terminal(self):
        # Note: ncurses ignores resizing in case of another signal handler and/or size in the environment (both are left by module readline)
        state = []
        term = {"TERM": os.environ["TERM"]} if "TERM" in os.environ else None
        wrapper, engine, stdout, isatty, termios = tui.curses.wrapper, tui.Engine, sys.stdout, os.isatty, tui.termios
        handler = signal.signal(signal.SIGWINCH, lambda *_: None)
        os.putenv("LINES", "7")
        os.putenv("COLUMNS", "7")

        try:
            tui.Engine = lambda parser: type("Engine", (), {"close": lambda self: None})()
            tui.curses.wrapper = lambda _: state.extend((signal.getsignal(signal.SIGWINCH), subprocess.check_output(["sh", "-c", "env"])))
            sys.stdout = open(os.devnull, "w")
            os.isatty, tui.termios = lambda fd: False, None
            self.assertRaises(SqlmapSystemException, tui.runTui, None)
            os.isatty = lambda fd: True
            os.environ["TERM"] = "xterm"
            tui.runTui(None)
        finally:
            os.isatty, tui.termios = isatty, termios
            sys.stdout.close()
            tui.curses.wrapper, tui.Engine, sys.stdout = wrapper, engine, stdout
            signal.signal(signal.SIGWINCH, handler)
            os.environ.update(term) if term else os.environ.pop("TERM", None)
            os.unsetenv("LINES")
            os.unsetenv("COLUMNS")

        self.assertEqual(state[0], signal.SIG_DFL)
        self.assertNotIn(b"LINES=7", state[1])
        self.assertNotIn(b"COLUMNS=7", state[1])


class _OptparseLikeOption(object):
    """Minimal optparse.Option stand-in (drives the non-argparse branches)."""
    def __init__(self, short, long_, dest, help_, type_=None, takes=True):
        self._short_opts = [short] if short else []
        self._long_opts = [long_] if long_ else []
        self.dest = dest
        self.help = help_
        self.type = type_
        self._takes = takes

    def takes_value(self):
        return self._takes


class _OptparseLikeGroup(object):
    def __init__(self, title, description, options):
        self.title = title
        self.description = description
        self.option_list = options

    def get_description(self):
        return self.description


def _build_argparse():
    p = argparse.ArgumentParser()
    g = p.add_argument_group("Target", "options for the target")
    g.add_argument("-u", "--url", dest="url", help="target url")
    g.add_argument("--level", dest="level", type=int, help="level", choices=[1, 2, 3])
    g.add_argument("--flag", dest="flag", action="store_true", help="a boolean")
    return p, g


class TestArgparseBackend(unittest.TestCase):
    def setUp(self):
        self.parser, self.group = _build_argparse()

    def test_parser_groups_found(self):
        groups = ui._parserGroups(self.parser)
        titles = [ui._groupTitle(g) for g in groups]
        self.assertIn("Target", titles)

    def test_group_options_and_metadata(self):
        opts = ui._groupOptions(self.group)
        self.assertTrue(opts)
        self.assertEqual(ui._groupDescription(self.group), "options for the target")

    def test_opt_accessors(self):
        opts = ui._groupOptions(self.group)
        by_dest = dict((ui._optDest(o), o) for o in opts)
        url = by_dest["url"]
        self.assertIn("--url", ui._optStrings(url))
        self.assertEqual(ui._optHelp(url), "target url")
        self.assertTrue(ui._optTakesValue(url))
        self.assertEqual(ui._optValueType(url), "string")
        self.assertIn("--url", ui._optionLabel(url))

    def test_int_type(self):
        opts = ui._groupOptions(self.group)
        by_dest = dict((ui._optDest(o), o) for o in opts)
        level = by_dest["level"]
        self.assertEqual(ui._optValueType(level), "int")

    def test_store_true_takes_no_value(self):
        opts = ui._groupOptions(self.group)
        by_dest = dict((ui._optDest(o), o) for o in opts)
        self.assertFalse(ui._optTakesValue(by_dest["flag"]))


class TestOptparseBackend(unittest.TestCase):
    def setUp(self):
        self.opt = _OptparseLikeOption("-u", "--url", "url", "target url", type_="string")
        self.intopt = _OptparseLikeOption(None, "--level", "level", "level", type_="int")
        self.boolopt = _OptparseLikeOption(None, "--flag", "flag", "flag", takes=False)
        self.group = _OptparseLikeGroup("Target", "target opts", [self.opt, self.intopt, self.boolopt])

    def test_opt_strings_from_short_long(self):
        self.assertEqual(ui._optStrings(self.opt), ["-u", "--url"])

    def test_value_type_and_takes(self):
        self.assertEqual(ui._optValueType(self.intopt), "int")
        self.assertTrue(ui._optTakesValue(self.opt))
        self.assertFalse(ui._optTakesValue(self.boolopt))

    def test_group_description_via_method(self):
        self.assertEqual(ui._groupDescription(self.group), "target opts")
        self.assertEqual(ui._groupOptions(self.group), [self.opt, self.intopt, self.boolopt])


class TestParseTarget(unittest.TestCase):
    def test_request(self):
        result = ui.parseTarget("POST /login HTTP/1.1\r\nHost: www.target.com:8080\r\nCookie: sid=1\r\nContent-Length: 7\r\nX-Foo: bar\r\n\r\nu=1&p=2")
        self.assertEqual(result["kind"], "request")
        self.assertEqual(result["options"], {"url": "http://www.target.com:8080/login", "data": "u=1&p=2", "cookie": "sid=1", "headers": "X-Foo: bar"})
        self.assertEqual([_["name"] for _ in result["parameters"]], ["u", "p"])

    def test_request_https(self):
        self.assertEqual(ui.parseTarget("GET /?id=1 HTTP/2\nHost: www.target.com\n\n")["url"], "https://www.target.com/?id=1")

    def test_multiline_body_is_left_intact(self):
        result = ui.parseTarget("POST / HTTP/1.1\nHost: www.target.com\nContent-Type: multipart/form-data; boundary=X\n\n--X\nContent-Disposition: form-data; name=\"a\"\n\n1\n--X--")
        self.assertEqual(result["options"], {"url": "http://www.target.com/", "data": "--X\nContent-Disposition: form-data; name=\"a\"\n\n1\n--X--", "headers": "Content-Type: multipart/form-data; boundary=X"})
        self.assertEqual(result["parameters"], [])

    def test_curl_form(self):
        result = ui.parseTarget("curl http://t/ -F a=1 --form 'b=x y'")["options"]
        boundary = re.search(r"\AContent-Type: multipart/form-data; boundary=(\S+)\Z", result["headers"]).group(1)
        self.assertEqual(result["data"].split("--%s" % boundary), ["", "\nContent-Disposition: form-data; name=\"a\"\n\n1\n", "\nContent-Disposition: form-data; name=\"b\"\n\nx y\n", "--"])

    def test_request_method(self):
        self.assertEqual(ui.parseTarget("PUT / HTTP/1.1\nHost: t\n\na=1")["options"], {"url": "http://t/", "method": "PUT", "data": "a=1"})
        result = ui.parseTarget("POST / HTTP/2\nHost: t\n\na=1\nb=2")
        self.assertEqual((result["options"], result["method"]), ({"url": "https://t/", "data": "a=1\nb=2"}, "POST"))

    def test_curl(self):
        result = ui.parseTarget("curl 'https://www.target.com/api' \\\n  -XPUT -H 'Cookie: a=1' -b 'b=2' --data-raw $'{\"a\":\"it\\'s \\u0021\"}' --compressed -o /dev/null")
        self.assertEqual(result["options"], {"url": "https://www.target.com/api", "method": "PUT", "cookie": "a=1; b=2", "data": '{"a":"it\'s !"}'})

    def test_curl_options(self):
        base = {"url": "http://t/?id=1"}
        for text, expected in (
            ("-H 'user-agent: UA' -H 'REFERER: http://r/' -H 'Host: T' -H 'Accept-Encoding: gzip'", {"agent": "UA", "referer": "http://r/"}),
            ("-A UA -e http://r/ -H 'Host: other' -H 'X: a:b' -H 'Y: c' -H broken", {"agent": "UA", "referer": "http://r/", "host": "other", "headers": "X: a:b\\nY: c"}),
            ("-d a=1 -d b=2", {"data": "a=1&b=2"}),
            ("-d a=1 -X POST", {"data": "a=1"}),
            ("-d a=1 -X GET", {"data": "a=1", "method": "GET"}),
            ("-X GET", {}),
            ("--data-raw @a", {"data": "@a"}),
            ("--data-urlencode 'a=b c&d'", {"data": "a=b%20c%26d"}),
            ("--json '{}'", {"data": "{}", "headers": "Content-Type: application/json"}),
            ("--data-raw $'\\x41\\u0042\\n\\\\C'", {"data": "AB\n\\C"}),
            ("--data=a=1", {"data": "a=1"}),
            ("--data-raw=a=1", {"data": "a=1"}),
            ("--data-urlencode=a=b", {"data": "a=b"}),
            ("--json={}", {"data": "{}", "headers": "Content-Type: application/json"}),
            ("--cookie=a=1", {"cookie": "a=1"}),
            ("--user-agent=UA", {"agent": "UA"}),
            ("--referer=http://r/", {"referer": "http://r/"}),
            ("--user=a:b", {"headers": "Authorization: Basic YTpi"}),
            ("--proxy=socks5://p:1", {"proxy": "socks5://p:1"}),
            ("--request=POST", {"method": "POST"}),
            ("--no-such-option=foo", {}),
            ("-I", {"method": "HEAD"}),
            ("-u a:b --proxy socks5://p:1", {"headers": "Authorization: Basic YTpi", "proxy": "socks5://p:1"}),
        ):
            self.assertEqual(ui.parseTarget("curl 'http://t/?id=1' %s" % text)["options"], dict(base, **expected), text)
        self.assertEqual(ui.parseTarget("$ curl t -G -d a=1 -d b=2")["options"], {"url": "http://t?a=1&b=2"})
        self.assertEqual(ui.parseTarget("curl --url http://t/?id=1 --get -d a=1")["options"], {"url": "http://t/?id=1&a=1"})
        self.assertEqual(ui.parseTarget("curl --url=http://t/?id=1 --get --data=a=1")["options"], {"url": "http://t/?id=1&a=1"})
        for text in ("curl http://t/ -X", "curl http://t/ http://u/", "curl -s", "curl http://t/ -F a=@b", "curl http://t/ -d @a"):
            self.assertRaises(ui.UIException, ui.parseTarget, text)

    def test_curl_values_are_never_a_target(self):
        for text in ("-sX PUT", "-skXPUT", "-X PUT --key k.pem -E c.pem", "-X PUT --noproxy '*' --retry-delay 5"):
            for text in ("curl http://t/?id=1 %s" % text, "curl %s http://t/?id=1" % text):
                self.assertEqual(ui.parseTarget(text)["options"], {"url": "http://t/?id=1", "method": "PUT"})
        self.assertEqual(ui.parseTarget("curl -sSL http://t/ -x p:1 -U a:b")["options"], {"url": "http://t/", "proxy": "http://p:1", "proxyCred": "a:b"})
        self.assertRaises(ui.UIException, ui.parseTarget, "curl http://t/?id=1 --no-such-option foo")
        self.assertRaises(ui.UIException, ui.parseTarget, "curl http://t/?id=1 -T foo")

    def test_curl_windows(self):
        self.assertEqual(ui.parseTarget('curl ^"http://www.target.com/^" ^\n --data-raw ^"a=1^&b=2^"')["options"], {"url": "http://www.target.com/", "data": "a=1&b=2"})

    def test_curl_does_not_read_files(self):
        self.assertRaises(ui.UIException, ui.parseTarget, "curl http://www.target.com/ -d @/etc/passwd")

    def test_command(self):
        result = ui.parseTarget('python sqlmap.py -u "http://www.target.com/?id=1" --level=3 --dbs --os-shell -H "X-Foo: bar" --batch')
        self.assertEqual(result["options"], {"url": "http://www.target.com/?id=1", "level": 3, "getDbs": True, "headers": "X-Foo: bar"})
        self.assertEqual(result["ignored"], ["--os-shell"])

    def test_quoting(self):
        # Note: command is to be copied into a shell, hence values must not be able to end the argument
        saved = ui.IS_WIN
        try:
            ui.IS_WIN = False
            for value in (u"http://t/?id=1&b=2", u"$(id)", u"`id`", u"a'b", u"';id;'", u"a b\nc", u"!x", u"*", u"~", u"\\", u'"', u"#a", u"\u017d", u""):
                quoted = ui.quoteArgument(value)
                self.assertEqual((quoted[0], quoted[-1]), ("'", "'"))
                self.assertEqual(ui._split(quoted), [value])
            self.assertEqual(ui.quoteArgument("http://t/a,b=%20+c@d:1"), "http://t/a,b=%20+c@d:1")
            groups = [{"options": [{"dest": "url", "flag": "-u", "type": "string", "default": None}, {"dest": "tor", "flag": "--tor", "type": "bool", "default": None}]}]
            self.assertEqual(ui.buildCommand(groups, {"tor": True, "url": "http://t/?a&b"}), "./sqlmap.py -u 'http://t/?a&b' --tor --batch")
            groups = [{"options": [{"dest": "headers", "flag": "--headers", "type": "string", "default": None}]}]
            self.assertEqual(ui.buildCommand(groups, {"headers": "A: 1\r\nB: 2\n"}), r"./sqlmap.py --headers 'A: 1\nB: 2' --batch")
        finally:
            ui.IS_WIN = saved

    def test_quoting_on_windows(self):
        saved = ui.IS_WIN
        try:
            ui.IS_WIN = True
            for value, expected in (
                (u"http://www.target.com/?id=1", u"http://www.target.com/?id=1"),
                (u"http://www.target.com/?id=1&cat=2", u'"http://www.target.com/?id=1&cat=2"'),    # Note: otherwise everything after '&' would be a new command
                (u"a b", u'"a b"'),
                (u"a&b\\", u'"a&b\\\\"'),
                (u'"&calc&"', u'^"\\^"^&calc^&\\^"^"'),
            ):
                self.assertEqual(ui.quoteArgument(value), expected)
        finally:
            ui.IS_WIN = saved

    def test_non_ascii(self):
        url = u"http://www.target.com/?id=\u017d"
        for text in (u"curl '%s'", u"sqlmap.py -u '%s'"):
            self.assertEqual(ui.parseTarget(text % url)["options"], {"url": url})

    def test_verbosity(self):
        parser = argparse.ArgumentParser()
        parser.add_argument("-v", dest="verbose", type=int)
        parser.add_argument_group("Target").add_argument("-u", "--url", dest="url")
        parser.add_argument_group("General").add_argument("--flush-session", dest="flushSession", action="store_true")
        options = ui.parseTarget("sqlmap -u http://t/ -v 3")["options"]
        self.assertIn(" -v 3", ui.buildCommand(ui.getOptionGroups(parser), options))

    def test_explicit_zero(self):
        self.assertEqual(ui.parseTarget("sqlmap -u 'http://www.target.com/?id=1' --retries 0 -v 0")["options"], {"url": "http://www.target.com/?id=1", "retries": 0, "verbose": 0})

    def test_config_defaults(self):
        # Note: '--save' stores all options (i.e. including those not being a part of the user interface)
        self.assertEqual(ui.parseTarget("[Target]\nurl = http://t/\n[Request]\nthreads = 0\n[Optimization]\nthreads = 1\n[Injection]\nskipStatic = False\n[General]\nverbose = 1\n[Hidden]\njitter = 0\n[Detection]\nlevel = 3")["options"], {"url": "http://t/", "level": "3"})

    def test_url_is_never_a_command(self):
        # Note: URLs can originate from the target (e.g. crawled ones)
        for text in ("http://t/sqlmap --eval=print(1)", "http://t/?id=1 python sqlmap.py --eval=print(1)"):
            self.assertEqual(ui.parseTarget(text)["options"], {"url": text})
        self.assertEqual(ui.parseTarget("http://t/\n[Target]\nurl = http://t/\n[Request]\nevalCode = 1")["options"], {"url": "http://t/"})

    def test_local_code(self):
        self.assertEqual(ui.parseTarget("sqlmap.py -u http://t/?id=1 --eval=id=2 --tamper=/tmp/foo.py")["local"], ["--eval", "--tamper"])
        self.assertEqual(ui.parseTarget("sqlmap.py -u http://t/?id=1 --tamper=between")["local"], [])

    def test_kind(self):
        for text, kind, url in (
            (" HTTP://t/?id=1 ", "url", "HTTP://t/?id=1"),
            ("localhost:8080/?id=1", "url", "http://localhost:8080/?id=1"),
            ("www.target.com", "url", "http://www.target.com"),
            ("MySQL://u:p@h:3306/db", "direct", None),
            ("[Target]\nurl = http://t/", "config", "http://t/"),
            ("$ sqlmap -u http://t/", "command", "http://t/"),
            ("python3 -B /opt/sqlmap/sqlmap.py -u http://t/", "command", "http://t/"),
            ("python -u sqlmap.py -u http://t/", "command", "http://t/"),
            ("--url=http://t/", "command", "http://t/"),
            ("GET http://t/?id=1 HTTP/1.1\nHost: t", "request", "http://t/?id=1"),
            ("GET / HTTP/1.1\nHost: t\nOrigin: https://t", "request", "https://t/"),
            ("Hi, please check this page (https://t/a?id=1). Thanks", "url", "https://t/a?id=1"),
            ("Request URL: http://t/?id=1\nRequest Method: GET", "url", "http://t/?id=1"),
            ('await fetch("http://t/?id=1", {"headers": {"a": "b"}, "body": null, "method": "GET"});', "request", "http://t/?id=1"),
            ("GET / HTTP/1.1\nHost: t\nOrigin: https://tt", "request", "http://t/"),
        ):
            result = ui.parseTarget(text)
            self.assertEqual((result["kind"], result["url"], result["count"]), (kind, url, 1), text)
        for text in ("target", "foo://bar", "www.target.com foo", "a.com\nfoo bar", 'fetch("http://t/", {foo})'):
            self.assertRaises(ui.UIException, ui.parseTarget, text)

        result = ui.parseTarget("http://t/?id=1\n\n https://t/?id=2 \n")
        filename = result["options"]["bulkFile"]
        try:
            self.assertEqual((result["kind"], result["count"], result["url"]), ("list", 2, None))
            with open(filename) as f:
                self.assertEqual(f.read(), "http://t/?id=1\nhttps://t/?id=2")
        finally:
            os.remove(filename)

        for text, expected in (("http://t/?id=1 http://t/?id=2", "http://t/?id=1\nhttp://t/?id=2"), ("a.com/?id=1\n10.0.0.1:8080/x", "http://a.com/?id=1\nhttp://10.0.0.1:8080/x")):
            result = ui.parseTarget(text)
            with open(result["options"]["bulkFile"]) as f:
                self.assertEqual((result["kind"], result["count"], f.read()), ("list", 2, expected))
            os.remove(result["options"]["bulkFile"])
        self.assertEqual(ui.parseTarget("http://t/?q=a b&id=1")["kind"], "url")

    def test_parameters(self):
        self.assertEqual(ui.getParameters("http://t/?a=1&b&a=2&c=", "a=1&a=2&d=x=y"), [("GET", "a"), ("GET", "c"), ("POST", "a"), ("POST", "d")])
        for data in ('{"a=b": 1}', "<a b=\"c\"/>", "a=1\nb=2"):
            self.assertEqual(ui.getParameters("http://t/", data), [])
        self.assertEqual(ui.getParameters("http://t/?a={1}&b=2"), [("GET", "a"), ("GET", "b")])

    def test_normalize_options(self):
        groups = [{"options": [{"dest": name, "flag": "--%s" % name, "type": type_, "default": default} for name, type_, default in (("i", "int", 1), ("f", "float", None), ("b", "bool", None), ("s", "string", "x"))]}]
        for options, expected in (
            ({"i": "7", "f": "0.5", "b": 1, "s": 5}, {"i": 7, "f": 0.5, "b": True, "s": "5"}),
            ({"i": "1", "f": "", "b": "", "s": "x"}, {}),
            ({"i": None, "f": 0, "b": False, "s": ""}, {"f": 0}),
        ):
            self.assertEqual(ui.normalizeOptions(groups, options), expected)
        self.assertRaises(ui.UIException, ui.normalizeOptions, groups, {"i": "0.5"})
        self.assertRaises(ui.UIException, ui.normalizeOptions, groups, {"foo": "1"})

    def test_extra_options(self):
        # Note: e.g. body of a previously scanned target
        result = ui.parseTarget("http://t/", None, {"data": "id=1", "cookie": "a=b"})
        self.assertEqual((result["method"], result["parameters"], result["options"]), ("POST", [{"place": "POST", "name": "id"}], {"url": "http://t/"}))

    def _entry(self, url, method="GET", body=None):
        request = {"method": method, "url": url, "httpVersion": "HTTP/1.1", "headers": [{"name": "Host", "value": url.split("/")[2]}]}
        if body:
            request["postData"] = {"mimeType": "application/x-www-form-urlencoded", "text": body}
        return {"request": request, "response": {}}

    def test_import(self):
        directory = tempfile.mkdtemp()
        try:
            entries = [self._entry("http://www.target.com/?id=1"), self._entry("http://www.target.com/?id=1"), self._entry("http://www.target.com/login", "POST", "a=1"), self._entry("http://www.target.com/about"), self._entry("http://www.target.com/logo.png"), self._entry("https://cdn.other.com:8443/a?b=1")]
            result = ui.parseTarget(json.dumps({"log": {"entries": entries}}), directory)
            self.assertEqual((result["kind"], result["count"], list(result["options"])), ("traffic", 3, ["logFile"]))
            self.assertEqual([(_["name"], _["count"]) for _ in result["hosts"]], [("www.target.com", 2), ("cdn.other.com:8443", 1)])
            self.assertEqual([_["method"] for _ in result["requests"]], ["GET", "POST", "GET"])
            scope = result["hosts"][0]["scope"]
            self.assertEqual(ui.Workspace(None, {"logFile": "t.har", "scope": "|".join(_["scope"] for _ in result["hosts"])}).path, " www.target.com, cdn.other.com:8443")
            for url, expected in (("http://www.target.com/?id=1", True), ("https://www.target.com:443/", True), ("http://www.target.com", True), ("http://www.target.com:8080/", False), ("http://www.target.com.evil.com/", False), ("http://wwwxtarget.com/", False), ("http://evil.com/http://www.target.com/", False)):
                self.assertEqual(re.search(scope, url) is not None, expected, msg=url)

            skipped = "(?!%s)(?:%s)" % (result["requests"][1]["regex"], scope)     # Note: as made by the web interface
            self.assertEqual([re.search(skipped, _) is not None for _ in ("http://www.target.com:80/?id=1", "http://www.target.com:80/login", "http://www.target.com/login", "http://www.target.com/login2", "http://evil.com/")], [True, False, False, True, False])
            self.assertEqual(ui.Workspace(None, {"logFile": "t.har", "scope": skipped}).path, " www.target.com")

            # Note: those without parameters are skipped by the parser itself
            for specification in ('{"openapi": "3.0.0", "servers": [{"url": "http://api.target.com"}], "paths": {"/users": {"get": {"parameters": [{"name": "id", "in": "query", "schema": {"type": "integer"}}]}}}}', "openapi: 3.0.0\npaths: foobar"):
                if specification.startswith("{"):
                    result = ui.parseTarget(specification, directory)
                    self.assertEqual((result["kind"], [_["name"] for _ in result["hosts"]], list(result["options"])), ("openapi", ["api.target.com"], ["openApiFile"]))
                else:
                    self.assertRaises(ui.UIException, ui.parseTarget, specification, directory)

            for broken in ('{"log": {"entries": [{"request": {', '{"log": {"entries": [], "x": "request"}} "request"', '<?xml version="1.0"?><items burpVersion="1"></items>'):
                self.assertRaises(ui.UIException, ui.parseTarget, broken, directory)
        finally:
            shutil.rmtree(directory)

        # Note: body of an ordinary request
        self.assertEqual(ui.parseTarget('POST /a HTTP/1.1\nHost: www.target.com\n\n{"entries": 1, "request": 2, "openapi": "3", "paths": 1}')["kind"], "request")

    def test_invalid(self):
        for text in ("", "foobar", "GET / HTTP/1.1\nFoo: bar", "[Target]\nurl", "sqlmap --help", "sqlmap -u", "sqlmap --no-such-option", "curl 'http://www.target.com"):
            self.assertRaises(ui.UIException, ui.parseTarget, text)

    def test_invalid_url(self):
        # Note: anything other than UIException ends the --tui, while such workspace makes the state of --gui unavailable
        for text in ("http://[", "http://[::1", "curl 'http://[' -H 'Host: a'", "sqlmap -u 'http://['", "GET / HTTP/1.1\nHost: [\n", "GET http://[/ HTTP/1.1\nHost: a\n"):
            self.assertRaises(ui.UIException, ui.parseTarget, text)
        self.assertEqual(ui.parseTarget("http://[::1]:8080/?id=1")["options"], {"url": "http://[::1]:8080/?id=1"})

        engine = ui.Engine.__new__(ui.Engine)
        engine.groups, engine.workspaces = [{"options": [{"dest": "url", "flag": "--url", "type": "string", "default": None}]}], []
        self.assertRaises(ui.UIException, engine.scan, {"url": "http://["})
        self.assertEqual(engine.workspaces, [])

    def test_message(self):
        # Note: presented to the user as is (i.e. without the name of the class)
        self.assertEqual(getSafeExString(ui.UIException("foobar")), "foobar")


class _Job(object):
    status, ended, stopped, paused, background = "done", 1, False, False, False

    def __init__(self, kind, data, log=None, **values):
        self.jobid, self.label, self.kind, self.values = kind, kind, kind, values
        self._data = [{"type_name": name, "status": 1, "value": value} for name, value in data]
        self._log = [{"level": level, "message": message} for level, message in log or []]

    def data(self):
        return self._data

    def log(self, last=0, limit=0):
        return self._log


class TestModel(unittest.TestCase):
    def test_whole_table(self):
        # whole table is one click away after looking only at some of its rows (or columns)
        jobs = [self._page(1, None, ["a", "b\\nc", "d\\\\ne"]), self._page(1, 2, ["a"], dumpWhere="id=1", tbl="users", db="shop"), self._page(1, 2, ["d"], col="name", tbl="users", db="shop")]
        model, rows = ui.buildModel(jobs)
        self.assertEqual((model["tables"]["shop"]["users"]["whole"], model["tables"]["shop"]["users"]["loaded"]), (3, 1))
        for job in jobs[1:]:
            job.dismissed = True
        model, rows = ui.buildModel(jobs)
        self.assertEqual((model["tables"]["shop"]["users"]["whole"], model["tables"]["shop"]["users"]["loaded"]), (0, 3))
        self.assertEqual([_[1] for _ in rows[("shop", "users")]["rows"]], ["a", "b\nc", "d\\ne"])

    def test_statement_rows(self):
        # comma inside of the value is not the one between the columns
        job = _Job("sql", [("SQL_ROWS", {"columns": ["id", "name"], "rows": [["1", "Smith, Jr."], ["2", None]]}), ("SQL_QUERY", ["1,Smith, Jr.", "2,None"])])
        self.assertEqual(ui.buildModel([job])[0]["history"][0]["rows"], {"columns": ["id", "name"], "rows": [["1", "Smith, Jr."], ["2", None]]})
        job = _Job("sql", [("SQL_QUERY", ["", ""])], [("WARNING", "all retrieved values are blank. Please check if the SQL query provided is valid (e.g. names of columns)"), ("WARNING", "something else")])
        self.assertIn("all retrieved values are blank", ui.buildModel([job])[0]["history"][0]["message"])

    def _page(self, first, last, names, **values):
        return _Job("rows", [("DUMP_TABLE", {"db": "shop", "table": "users", "columns": {"name": names, "id": [str(_) for _ in range(first, first + len(names))]}})], limitStart=first, limitStop=last, **values)

    def test_merge(self):
        model, rows = ui.buildModel([
            _Job("scan", [("TARGET", {"url": "http://t/", "query": "id=1", "data": None}), ("TECHNIQUES", [{"parameter": "id", "data": [{"payload": "SLEEP([SLEEPTIME])"}]}]), ("IS_DBA", False), ("DBS", ["shop"])], [("INFO", "the back-end DBMS is MySQL")]),
            _Job("columns", [("COLUMNS", {"shop": {"users": {"id": "int", "name": "text"}}}), ("COUNT", {"shop": {"5": ["users"]}})]),
            self._page(1, 2, ["a", None]),
            self._page(3, 4, ["c"]),
        ])
        self.assertEqual(model["targets"][0]["url"], "http://t/?id=1")
        self.assertEqual(model["targets"][0]["injections"][0]["data"][0]["payload"], "SLEEP(5)")
        self.assertEqual(model["info"], {"DBMS": "MySQL", "IS_DBA": False})
        self.assertEqual(model["tables"]["shop"]["users"]["count"], 5)
        self.assertEqual(rows[("shop", "users")]["rows"], [["1", "a"], ["2", None], ["3", "c"]])
        self.assertIsNone(model["tables"]["shop"]["users"]["next"])         # Note: last page was not a full one

    def test_single_database_dbms(self):
        model, _ = ui.buildModel([_Job("tables", [("TABLES", {"SQLite_masterdb": ["users"]})])])
        self.assertEqual(list(model["tables"]), [""])

    def test_different_condition_replaces_rows(self):
        model, rows = ui.buildModel([self._page(1, 2, ["a", "b"]), self._page(3, 4, ["c", "d"], dumpWhere="id>7")])
        self.assertEqual(len(rows[("shop", "users")]["rows"]), 2)
        self.assertEqual(model["tables"]["shop"]["users"]["next"], 5)

    def test_details(self):
        """Everything that --gui, --tui and the report show is taken from here"""

        injections = lambda name: ("TECHNIQUES", [{"place": "GET", "parameter": name, "data": [None, {"payload": None}, {"payload": "SLEEP([SLEEPTIME])"}]}, {"place": "GET", "parameter": "z"}])
        failed = _Job("tables", [("TABLES", {"shop": None})], [("CRITICAL", "a"), ("ERROR", "b"), ("CRITICAL", "it is protected by some kind of WAF/IPS")])
        stopped = _Job("tables", [], [("CRITICAL", "stopped")])
        stopped.status = "stopped"
        partial = _Job("overview", [("CURRENT_USER", "ro")])
        partial._data[0]["status"] = 0
        sql, unfinished = _Job("sql", [("SQL_QUERY", ["1"])]), _Job("os", [])

        jobs = [
            _Job("scan", [injections("id")], [("INFO", "x"), (CONSOLE_LOG_LEVEL, "web server operating system: Linux\nweb application technology: PHP \nback-end DBMS: MySQL >= 5")], url="http://t/?id=1", timeSec=2),
            _Job("overview", [("BANNER", "8.0"), ("CURRENT_USER", ""), ("CURRENT_DB", None), ("IS_DBA", True), ("DBS", ["b", "", "A"])]),
            _Job("databases", [("DBS", ["c", "A"])]),
            _Job("tables", [("TABLES", {"shop": ["users", ["orders", 3]], "empty": None}), ("COMMON_TABLES", {"guess": ["t"]})]),
            _Job("columns", [("SCHEMA", {"schema": {"t": {"a": "int"}, "u": None}, "none": None}), ("COMMON_COLUMNS", {"shop": {"users": {"x": "numeric"}}}), ("COLUMNS", {"shop": {"orders": {"id": None}}})]),
            _Job("count", [("COUNT", {"shop": {"5": ["users"], "?": ["orders"]}})]),
            _Job("users", [("USERS", ["root"]), ("PASSWORDS", {})]),
            _Job("columns", [("COLUMNS", ["unexpected"]), ("TABLES", None), ("DBS", "unexpected"), ("COUNT", None), ("SCHEMA", None), ("DUMP_TABLE", None)]),
            failed, stopped, partial, sql, unfinished]
        jobs[0].values["data"] = "a=1"
        model, rows = ui.buildModel(jobs)

        self.assertEqual([(_["url"], _["data"], len(_["injections"])) for _ in model["targets"]], [("http://t/?id=1", "a=1", 2)])
        self.assertEqual(model["targets"][0]["injections"][0]["data"][2]["payload"], "SLEEP(2)")
        self.assertEqual(model["info"], {"BANNER": "8.0", "IS_DBA": True, "DBMS": "MySQL >= 5", "OS": "Linux", "TECHNOLOGY": "PHP", "WAF": True})
        self.assertEqual(model["dbs"], ["A", "b", "c"])
        self.assertEqual(sorted(model["listed"]), ["empty", "guess", "none", "schema", "shop"])
        table = lambda count=None, **columns: {"count": count, "columns": columns, "loaded": 0}
        self.assertEqual(model["tables"], {"shop": {"users": table(5, x="numeric"), "orders": table(id=None)}, "empty": {}, "guess": {"t": table()}, "schema": {"t": table(a="int")}})
        self.assertEqual(model["lists"]["USERS"], ["root"])
        self.assertNotIn("PASSWORDS", model["lists"])
        self.assertEqual(model["warnings"], [{"id": "tables", "label": "tables", "message": "b"}])
        self.assertEqual([(_["kind"], _["input"], _["output"]) for _ in model["history"]], [("sql", "sql", ["1"]), ("os", "os", None)])
        self.assertEqual((model["found"], model["proof"], rows), (None, None, {}))

        # Note: details of different targets must not be mixed up
        target = lambda url, data=None: ("TARGET", {"url": url, "query": None, "data": data})
        model, _ = ui.buildModel([_Job("scan", [target("http://a/"), injections("a"), target("http://b/"), injections("b"), target("http://b/", "x=1"), ("BANNER", "8.0")]), _Job("scan", [target("http://a/")])])
        self.assertEqual([(_["url"], _["data"], [__["parameter"] for __ in _["injections"]]) for _ in model["targets"]], [("http://a/", None, ["a", "z"]), ("http://b/", None, ["b", "z"]), ("http://b/", "x=1", [])])
        self.assertEqual((model["info"], model["audit"]), ({}, []))
        self.assertEqual(ui.buildModel([_Job("scan", [injections("a")], direct="mysql://h")])[0]["targets"][0]["url"], "mysql://h")

    def test_rows(self):
        def dump(columns, **values):
            return _Job("rows", [("DUMP_TABLE", {"db": "shop", "table": "users", "columns": columns})], **values)

        # shorter columns are filled up, while 'id' is the first one
        model, rows = ui.buildModel([_Job("columns", [("COLUMNS", {"shop": {"users": {"b": None}}})]), dump({"a": ["1", "2"], "ID": ["7"], "b": None})])
        self.assertEqual((rows[("shop", "users")]["columns"], rows[("shop", "users")]["rows"]), (["ID", "b", "a"], [["7", None, "1"], [None, None, "2"]]))
        info = model["tables"]["shop"]["users"]
        self.assertEqual((info["loaded"], info["next"], info["selected"], info["where"]), (2, None, None, None))

        # next page
        first = dump({"a": ["1", "2"], "b": ["x", "y"]}, limitStart=1, limitStop=2, col="a,b")
        for second, expected in (
            (dump({"b": ["z"], "a": ["3"]}, limitStart=3, limitStop=4), [["1", "x"], ["2", "y"], ["3", "z"]]),
            (dump({"b": ["z"], "a": ["3"]}, limitStart=4, limitStop=5), [["3", "z"]]),      # not consecutive
            (dump({"a": ["3"]}, limitStart=3, limitStop=4), [["3"]]),                       # other columns
        ):
            result = ui.buildModel([first, second])[1][("shop", "users")]
            order = [result["columns"].index(_) for _ in sorted(result["columns"])]
            self.assertEqual([[row[_] for _ in order] for row in result["rows"]], expected)
        self.assertEqual(ui.buildModel([first])[0]["tables"]["shop"]["users"]["next"], 3)
        self.assertEqual(ui.buildModel([first])[0]["tables"]["shop"]["users"]["selected"], ["a", "b"])

    def test_audit(self):
        log = [("INFO", "testing for SQL injection on GET parameter 'a'"), ("WARNING", "GET parameter 'a' does not seem to be injectable"), ("INFO", "skipping GET parameter 'b'"),
               ("INFO", "testing for SQL injection on (custom) POST parameter 'JSON c'"), ("INFO", "testing for SQL injection on parameter 'User-Agent'"), ("INFO", "skipping previously processed GET parameter 'a'")]
        model, _ = ui.buildModel([_Job("scan", [], log, url="http://t/?a=1&b=2&d=3")])
        self.assertEqual([(_["place"], _["name"], _["status"]) for _ in model["audit"]], [("GET", "a", "clean"), ("GET", "b", "skipped"), ("(custom) POST", "JSON c", "incomplete"), ("User-Agent", "User-Agent", "incomplete"), ("GET", "d", "untested")])

        injections = ("TECHNIQUES", [{"place": "GET", "parameter": "a", "data": []}])
        model, _ = ui.buildModel([_Job("scan", [injections], log[:1], url="http://t/?a=1")])
        self.assertEqual(model["audit"], [{"place": "GET", "name": "a", "status": "injectable", "checks": [{"engine": "sql", "label": "SQL", "status": "injectable"}]}])

    def test_search(self):
        model, _ = ui.buildModel([_Job("search", [("COLUMNS", {"password": {"shop": ["users", "users"]}})], col="password")])
        self.assertEqual(model["found"]["items"], [{"db": "shop", "table": "users", "column": "password"}])
        self.assertEqual(model["tables"]["shop"]["users"]["columns"], {})   # Note: not all of them are known
        self.assertEqual(model["listed"], [])

    def test_failure_is_not_an_empty_result(self):
        page = self._page(1, 2, ["a", "b"], db="shop", tbl="users")
        failed = _Job("rows", [], db="shop", tbl="users", dumpWhere="nam=1")
        self.assertIn("nam=1", ui.buildModel([page, failed])[0]["tables"]["shop"]["users"]["message"])
        self.assertIsNone(ui.buildModel([failed, page])[0]["tables"]["shop"]["users"]["message"])
        self.assertEqual(ui.buildModel([_Job("search", [], [("CRITICAL", "not possible")], col="a")])[0]["found"]["message"], "not possible")

    def test_page_after_the_last_one(self):
        page = self._page(1, 2, ["a", "b"], db="shop", tbl="users")
        for log, complete in (([], True), ([("CRITICAL", "unable to connect to the target URL")], False), ([("WARNING", "unable to retrieve the number of entries for table 'users'")], False)):
            model, rows = ui.buildModel([page, _Job("rows", [], log, db="shop", tbl="users", limitStart=3, limitStop=4)])
            self.assertEqual(rows[("shop", "users")]["complete"], complete)
            self.assertEqual(model["tables"]["shop"]["users"]["message"] is None, complete)

    def test_values_are_exact(self):
        model, rows = ui.buildModel([self._page(1, 2, ["C:\\\\Windows", None]), _Job("sql", [("SQL_QUERY", "C:\\\\Windows")], value="SELECT 1")])
        self.assertEqual(rows[("shop", "users")]["rows"], [["1", "C:\\Windows"], ["2", None]])
        self.assertEqual(model["history"][0]["output"], "C:\\Windows")

    def test_outcome(self):
        redirect = (CONSOLE_LOG_LEVEL, "got a 302 redirect to 'http://t/login?token=a'. Do you want to follow? [Y/n] Y")
        nothing = ("CRITICAL", "all tested parameters do not appear to be injectable")
        for log, values, state, kind in (
            ([("INFO", "checking if the target is protected by some kind of WAF/IPS"), nothing], {}, "clean", None),
            ([redirect, nothing], {}, "inconclusive", "redirect"),
            ([redirect, nothing], {"url": "http://t/login/"}, "clean", None),
            ([(CONSOLE_LOG_LEVEL, "got a 302 redirect to 'http://[v1.a'b]/login'. Do you"), nothing], {"url": "http://t/page"}, "inconclusive", "redirect"),
            ([(CONSOLE_LOG_LEVEL, "got a 302 redirect to 'http://t/thanks'. Do you"), nothing], {"data": "a=1"}, "clean", None),
            ([("WARNING", "the web server responded with an HTTP error code (500) which could"), nothing], {}, "inconclusive", "error"),
            ([("CRITICAL", "heuristics detected that the target is protected by some kind of WAF/IPS"), nothing], {}, "inconclusive", "waf"),
            ([("CRITICAL", "WAF/IPS identified as 'CloudFlare'"), nothing], {}, "clean", None),
            ([("CRITICAL", "WAF/IPS identified as 'CloudFlare'"), (CONSOLE_LOG_LEVEL, "are you sure that you want to continue with further target testing? [Y/n] Y"), nothing], {}, "inconclusive", "waf"),
            ([("CRITICAL", "previous heuristics detected that the target is protected by some kind of WAF/IPS"), nothing], {}, "inconclusive", "waf"),
            ([("CRITICAL", "unable to connect to the target URL")], {}, "failed", None),
            ([], {"direct": "mysql://h"}, "connected", None),
        ):
            job = _Job("scan", [], log)
            job.values = dict({"url": "http://t/?id=1"}, **values)
            outcome = ui.buildModel([job])[0]["outcome"]
            self.assertEqual((outcome["state"], outcome["kind"]), (state, kind), log)
            self.assertNotIn("token=a", outcome["reason"] or "")

        for status, state in (("stopped", "stopped"), ("running", "running"), ("failed", "failed")):
            job = _Job("scan", [], url="http://t/")
            job.status = status
            self.assertEqual(ui.buildModel([job])[0]["outcome"]["state"], state)

    def test_scope(self):
        begin = lambda i, url: (CONSOLE_LOG_LEVEL, "[%d/4] URL:\nGET %s\ndo you want to test this URL? [Y/n/q]\n> Y" % (i, url))
        handle, filename = tempfile.mkstemp()
        os.write(handle, b"http://t/?a=1\nhttp://t/?b=1\nhttp://t/?c=1\nhttp://t/?d=1\nhttp://t/?e=1")
        os.close(handle)
        try:
            log = [begin(1, "http://t/?a=1"), ("ERROR", "all tested parameters do not appear to be injectable. Try, skipping to the next target"), begin(2, "http://t/?b=1"), ("ERROR", "unable to connect, skipping to the next target"),
                   begin(3, "http://t:80/?c=1"), (CONSOLE_LOG_LEVEL, "GET parameter 'c' is vulnerable. Do you want to keep testing the others (if any)? [y/N] N"), ("INFO", "skipping 'http://t/?d=1'")]
            data = [("TARGET", {"url": "http://t/", "query": "c=1", "data": None}), ("TECHNIQUES", [{"place": "GET", "parameter": "c", "data": []}])]
            model = ui.buildModel([_Job("scan", data, log, bulkFile=filename)])[0]
        finally:
            os.remove(filename)
        self.assertEqual(model["total"], 4)
        self.assertEqual([(_["status"], _["message"], _["index"]) for _ in model["scope"]], [("clean", None, None), ("failed", "unable to connect", None), ("injectable", None, 0), ("skipped", None, None), ("untested", None, None)])
        self.assertEqual(model["outcome"]["state"], "vulnerable")

    def test_request(self):
        def lines(target, place, name, payload, **options):
            result = ui.describeRequest(dict({"data": None}, **target), {"place": place, "parameter": name}, payload, options)
            return ["".join("[%s]" % text if kind == "mark" else text for kind, text in line) for line in result["lines"]], result["curl"]

        secret = ui.MASK
        url = {"url": "http://t/a?q=x%20y&id=5&token=T"}

        # Note: rest of the request has to be the one of this run, not of the one inside of the session
        shown, curl = lines(url, "GET", "id", "id=5 AND 1=1&token=OLD", cookie="sid=S; b=1", headers="X-Api-Key: K\\nX-Foo: bar", authCred="u:P")
        self.assertEqual(shown, ["GET /a?q=x y&id=5[ AND 1=1]&token=%s HTTP/1.1" % secret, "Host: t", "X-Api-Key: %s" % secret, "X-Foo: bar", "Cookie: sid=%s; b=%s" % (secret, secret), "Authorization: Basic %s" % secret])
        self.assertEqual(curl, "curl 'http://t/a?q=x%20y&id=5%20AND%201=1&token=T' -H 'X-Api-Key: K' -H 'X-Foo: bar' -b 'sid=S; b=1' -u 'u:P'")

        shown, curl = lines({"url": "http://t/"}, "Cookie", "id", "sid=S; id=1;SELECT 1#; c=2", cookie="sid=S; id=1; c=2")
        self.assertEqual((shown[-1], curl), ("Cookie: sid=%s; id=1[;SELECT 1#]; c=%s" % (secret, secret), "curl 'http://t/' -b 'sid=S; id=1%3BSELECT%201%23; c=2'"))

        shown, curl = lines({"url": "http://t/", "data": '{"a": "x", "password": "P"}'}, "(custom) POST", "JSON a", '{"a": "x\' AND 1", "password": "P"}', method="PUT")
        self.assertEqual((shown[0], shown[-1]), ("PUT / HTTP/1.1", '{"a": "x[\' AND 1]", "password": "%s"}' % secret))
        self.assertIn("-X 'PUT' -H 'Content-Type: application/json' --data-raw '{\"a\": \"x'\\'' AND 1\"", curl)

        shown, curl = lines({"url": "http://t/x/1?a=b"}, "URI", "URL path", "http://t/x/1 AND 1=1?a=b")
        self.assertEqual((shown[0], curl), ("GET /x/1[ AND 1=1]?a=b HTTP/1.1", "curl 'http://t/x/1%20AND%201=1%3Fa=b'".replace("%3F", "?")))

        shown, curl = lines({"url": "http://t/"}, "(custom) HEADER", "X-Id", "X-Id,1' AND 'a,b", headers="X-Id: 1*", tamper="space2comment")
        self.assertEqual((shown[-1], curl), ("X-Id: 1[' AND 'a,b]", None))
        self.assertIsNone(ui.describeRequest({"url": "mysql://", "data": None}, {"place": "GET", "parameter": "a"}, "a=1", {}))

    def test_secrets(self):
        for text, expected in (
            ("http://t/?monkey=1&access_token=a b&x=1", "http://t/?monkey=1&access_token=%s&x=1"),
            ("--X\r\nContent-Disposition: form-data; name=\"pass\"\r\n\r\nabc\r\n--X--", "--X\r\nContent-Disposition: form-data; name=\"pass\"\r\n\r\n%s\r\n--X--"),
            ("<a><password>b</password></a>", "<a><password>%s</password></a>"),
            ('{"id": 1, "pin": 1234}', '{"id": 1, "pin": %s}'),
            ("http://joe:pwd@t/?mail=a@b", "http://%s@t/?mail=a@b"),
            ("http://t/?x=eyJhbGciOi.eyJzdWIi.abc-1&author=joe", "http://t/?x=%s&author=joe"),
        ):
            self.assertEqual(ui.maskSecrets(text), expected % ui.MASK)
        document = "- x\n\n```http\nGET /?id=1 AND 1=1&key=a b HTTP/1.1\nCookie: id=2 OR 1=1; sid=b\nAuthorization: Basic x\n```\n\nAuthorization: y"
        self.assertEqual(ui.maskSecrets(document, ["id"], True), "- x\n\n```http\nGET /?id=1 AND 1=1&key=%s HTTP/1.1\nCookie: id=2 OR 1=1; sid=%s\nAuthorization: %s\n```\n\nAuthorization: y" % ((ui.MASK,) * 3))

    def test_privileges(self):
        model = lambda dbms, **values: ui.buildModel([_Job("scan", [("IS_DBA", dbms == "SQLite")], [("INFO", "the back-end DBMS is %s" % dbms), ("CRITICAL", "it is protected by some kind of WAF/IPS")], url="http://t/", **values)])[0]["info"]
        self.assertNotIn("IS_DBA", model("SQLite"))
        self.assertIsNone(model("MySQL")["IS_DBA"])                        # Note: blocked, hence not known
        self.assertIs(model("MySQL", tamper="space2comment")["IS_DBA"], False)

    def test_proof(self):
        for header, verdict, proven in (("proved exploitation of the following injection point(s)", "**PROVEN** - x", True), ("could NOT prove exploitation of the reported injection point(s)", "**NOT PROVEN** - x", False)):
            model, _ = ui.buildModel([_Job("proof", [], [(CONSOLE_LOG_LEVEL, "sqlmap %s:\n---\n## Parameter `id` (GET)\n\n%s\n---" % (header, verdict))])])
            self.assertEqual(model["proof"], {"text": "# sqlmap %s\n\n## Parameter `id` (GET)\n\n%s" % (header, verdict), "proven": proven})


class TestRemedy(unittest.TestCase):
    def _jobs(self, query, name, payload, statement=None, url="http://t/product.php", **values):
        jobs = [_Job("scan", [("TARGET", {"url": url, "query": query, "data": None}), ("TECHNIQUES", [{"place": "GET", "parameter": name, "data": [{"technique": "UNION query", "payload": payload}]}])], [(CONSOLE_LOG_LEVEL, "web application technology: PHP 8.2\nback-end DBMS: MySQL >= 5")], **dict({"url": "%s?%s" % (url, query)}, **values))]
        return jobs + ([_Job("statement", [("SQL_QUERY", [statement])])] if statement else [])

    def _flaw(self, *args, **values):
        model = ui.buildModel(self._jobs(*args, **values))[0]
        return model["remedy"]["flaws"][0]

    def test_inferred(self):
        text = lambda parts: "".join(_[1] for _ in parts)
        for query, name, payload, kind, fixed in (
            ("id=1", "id", "id=1 UNION ALL SELECT 1-- -", "number", "SELECT * FROM products WHERE id=?"),
            ("search=foo", "search", "search=foo%' UNION ALL SELECT 1-- -", "like", "LIKE ?"),
            ("user=foo", "user", "user=foo') UNION ALL SELECT 1-- -", "string", "user=?)"),
            ("sort=price", "sort", "sort=price,(SELECT 1)", "name", "ORDER BY <one of the allowed names>"),
        ):
            flaw = self._flaw(query, name, payload)
            self.assertEqual((flaw["kind"], flaw["exact"]), (kind, False))
            self.assertIn(fixed, text(flaw["fixed"]))
            self.assertNotEqual(flaw["before"], flaw["after"])

    def test_real_statement(self):
        flaw = self._flaw("id=1", "id", "id=1 UNION ALL SELECT 1-- -", "SELECT a FROM goods WHERE gid=1 UNION ALL SELECT 1-- - LIMIT 0, 1")
        self.assertTrue(flaw["exact"])
        self.assertEqual("".join(_[1] for _ in flaw["fixed"]), "SELECT a FROM goods WHERE gid=? LIMIT 0, 1")
        self.assertIn("goods WHERE gid=?", flaw["after"])

    def test_languages(self):
        for language in LANGUAGES:
            for query, name, payload in (("id=1", "id", "id=1 AND 1=1"), ("q=a", "q", "q=a%' AND 1=1-- -"), ("sort=a", "sort", "sort=a,(SELECT 1)")):
                remedy = ui.buildModel(self._jobs(query, name, payload), None, language)[0]["remedy"]
                self.assertEqual((remedy["language"], remedy["detected"]), (language, "PHP"))
                self.assertNotEqual(remedy["flaws"][0]["before"], remedy["flaws"][0]["after"])
                self.assertIn(remedy["flaws"][0]["after"], renderRemedy(remedy))

    def test_hostile_names(self):
        # Note: made to be pasted into a shell or configuration of the web server
        for url in ("http://t/a\"$(id)'`id`.php", "http://t/a\nSecRuleEngine Off.php"):
            for name in ("id", "a$(id)", "a\"'`id`", "a\nb"):
                remedy = ui.buildModel(self._jobs("id=1", name, "id=1 AND 1=1", url=url))[0]["remedy"]
                for step in remedy["steps"]:
                    for value in ("$(id)", "`id`", "\nSecRuleEngine", "\nb"):
                        self.assertNotIn(value, step["code"] or "")

    def test_retest(self):
        jobs = self._jobs("id=1", "id", "id=1 AND 1=1")
        self.assertIsNone(ui.buildModel(jobs)[0]["retest"])
        clean = [("CRITICAL", "all tested parameters do not appear to be injectable.")]
        for data, log, state in (([jobs[0]._data[1]], [], "vulnerable"), ([], clean, "fixed"), ([], [("CRITICAL", "connection timed out to the target URL")], "inconclusive")):
            retest = _Job("retest", [], log)
            retest._data = data
            model = ui.buildModel(jobs + [retest])[0]
            self.assertEqual(model["retest"]["state"], state)
            self.assertEqual(len(model["targets"][0]["injections"]), 1)

    def test_retest_doubts(self):
        # nothing found in some other page (e.g. maintenance one), or behind a filter, doesn't mean that it is fixed
        jobs = self._jobs("id=1", "id", "id=1 AND 1=1")
        jobs[0]._data.insert(0, {"type_name": "PAGE", "status": 1, "value": {"url": "http://t/product.php?id=1", "words": list(range(20))}})
        clean = [("CRITICAL", "all tested parameters do not appear to be injectable.")]
        rounds = []
        for words, log, state in (
            (range(5, 25), [], "fixed"),
            (range(50, 60), [], "inconclusive"),
            (range(20), [("WARNING", "false positive or unexploitable injection point detected")], "inconclusive"),
            (range(20), [("WARNING", "HTTP error codes detected during run:\n403 (Forbidden) - 92 times")], "inconclusive"),
            (range(20), [("WARNING", "HTTP error codes detected during run:\n403 (Forbidden) - 2 times")], "fixed"),
            (range(20), [("WARNING", "the page asks for a login. If it should")], "inconclusive"),
        ):
            retest = _Job("retest", [("PAGE", {"url": "http://t/product.php?id=1", "words": list(words)})], log + clean, outputDir=str(len(rounds)))
            rounds.append(retest)
            model = ui.buildModel(jobs + rounds)[0]
            self.assertEqual((model["retest"]["state"], bool(model["retest"]["reason"])), (state, state != "fixed"))
        self.assertEqual([_["state"] for _ in model["retests"]], ["fixed"] + 3 * ["inconclusive"] + ["fixed", "inconclusive"])

    def test_doubts(self):
        # negative result means something only if the target was really tested
        stable = "testing if the target URL content is stable"
        changed = "the target page is not the same any more as at the beginning (e.g. expired session or blocked access), so this result can not be trusted"
        redirect = "got a 302 redirect to 'http://t/login'. Do you want to follow? [Y/n] Y"
        for log, kind in (
            ([stable], None),
            ([stable, changed], "changed"),
            ([stable, redirect, changed], "redirect"),
            ([redirect, stable], "redirect"),
            (["POST parameter 'csrf' appears to hold an anti-CSRF token. Do you want sqlmap to automatically update it in further requests? [y/N] N", stable], "token"),
            ([stable, "heuristic (basic) test shows that GET parameter 'id' might be SQL injectable"], "unconfirmed"),
        ):
            self.assertEqual((ui._getDoubt(log, "http://t/a?id=1") or {}).get("kind"), kind)

        def _outcome(log, **kwargs):
            job = _Job("scan", [], log, url="http://t/a?id=1")
            job.__dict__.update(kwargs)
            return ui.buildModel([job])[0]["outcome"]

        waf = ("WARNING", "heuristics detected that the target is protected by some kind of WAF/IPS")
        retry = ("CRITICAL", "unable to connect to the target URL. sqlmap is going to retry the request(s)")
        self.assertEqual(_outcome([retry, ("INFO", "all good")])["state"], "clean")   # Note: second attempt went through
        self.assertEqual(_outcome([waf, retry, ("CRITICAL", "unable to connect to the target URL")])["kind"], "waf")
        outcome = _outcome([("INFO", "GET parameter 'id' appears to be 'AND boolean-based blind' injectable (with --string=\"a\")"), retry, ("CRITICAL", "unable to connect to the target URL ('Connection refused')")])
        self.assertEqual((outcome["state"], outcome["kind"], "'id' looked injectable" in outcome["reason"]), ("failed", None, True))

    def test_untested_places(self):
        target = {"url": "http://t/a?id=1", "data": None, "injections": []}
        log = [{"level": "WARNING", "message": "GET parameter 'id' does not seem to be injectable"}]
        audit = ui.getAudit(log, target, options={"cookie": "SID=1; tenant=2", "headers": "Accept: */*\nX-Tenant: 1"})
        self.assertEqual([(_["name"], _["status"]) for _ in audit], [("id", "clean"), ("SID", "untested"), ("tenant", "untested"), ("X-Tenant", "untested")])

    def test_hidden_secret(self):
        # whoever has the guessed secret can make tokens for any user, hence it doesn't belong to a report
        text = ui.hideSecret("weak HMAC secret recovered ('s3cr3tvalue'), token signed with 's3cr3tvalue'")
        self.assertNotIn("s3cr3tvalue", text)
        self.assertEqual(text.count("('s" + ui.MASK), 1)

    def test_later_proof(self):
        # expired session must not turn a proven flaw into an unproven one
        jobs = self._jobs("id=1", "id", "id=1 AND 1=1")
        jobs.append(_Job("proof", [], [(CONSOLE_LOG_LEVEL, "sqlmap proved exploitation of the following injection point(s):\n---\n## Parameter `id` (GET)\n\n**PROVEN** - done\n---")], url=jobs[0].values["url"]))
        jobs.append(_Job("proof", [], [(CONSOLE_LOG_LEVEL, "sqlmap could NOT prove exploitation of the following injection point(s):\n---\n## Parameter `id` (GET)\n\n**NOT PROVEN** - nothing\n---")], url=jobs[0].values["url"]))
        proof = ui.buildModel(jobs)[0]["proof"]
        self.assertEqual((proof["proven"], bool(proof.get("later"))), (True, True))

    def test_multiple_targets(self):
        jobs = self._jobs("id=1", "id", "id=1 AND 1=1") + self._jobs("id=2", "id", "id=2 AND 1=1", url="http://t/b.php")
        remedy = ui.buildModel(jobs)[0]["remedy"]
        self.assertEqual([_["url"].split("?")[0] for _ in remedy["flaws"]], ["http://t/product.php", "http://t/b.php"])
        rules = [_["code"] for _ in remedy["steps"] if _["title"].startswith("Block it")]
        self.assertEqual(len(rules), 1)
        self.assertEqual(len(set(re.findall(r"id:(\d+)", rules[0]))), 2)
        self.assertEqual(len(set(_["title"] for _ in remedy["steps"])), len(remedy["steps"]))
        self.assertIn("in `http://t/b.php", renderRemedy(remedy))
        jobs[0].values["logFile"] = "t.har"
        retest = self._jobs("id=2", "id", "id=2 AND 1=1", url="http://t:80/b.php")[0]
        retest.kind = "retest"
        self.assertEqual(ui.buildModel(jobs + [retest])[0]["retest"]["still"], ["http://t/b.php?id=2"])
        two = self._jobs("id=1&b=1", "id", "id=1 AND 1=1&b=1")
        two[0]._data[1]["value"].append(dict(two[0]._data[1]["value"][0], parameter="b"))
        codes = "".join(_["code"] or "" for _ in ui.buildModel(two)[0]["remedy"]["steps"])
        self.assertEqual(re.findall(r"id:(\d+)", codes), ["1008901", "1008902"])
        remedy = ui.buildModel(jobs + [TestFlaws("test_all")._job("ldap")])[0]["remedy"]
        self.assertEqual(sorted(_.get("engine") or "" for _ in remedy["flaws"]), ["", "", "ldap"])


class TestFlaws(unittest.TestCase):
    TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiZ3Vlc3QifQ.c2lnbmF0dXJl"

    CASES = {                                                              # engine: (parameter, place, title, payload, back-end, body)
        "graphql": ("Query.user(username:)", None, "SQL injection via GraphQL (boolean-based)", "{user:user(username:\"' OR '1'='1\") { id }}", "GraphQL", None),
        "nosql": ("q", "GET", "MongoDB operator injection", "q[$ne]=abcd", "MongoDB", None),
        "ldap": ("q", "GET", "LDAP in-band data exposure", "q=x*)(objectClass=*", "OpenLDAP", None),
        "xpath": ("q", "GET", "XPath boolean-based blind", "q=x') or true() or ('", "Generic XPath", None),
        "ssti": ("q", "GET", "SSTI Jinja2 injection", "q=x{{ 7*7 }}", "Jinja2", None),
        "xxe": ("XML body", None, "In-band file read ('/etc/passwd')", "<!DOCTYPE root [\n<!ENTITY a SYSTEM \"file:///etc/passwd\">\n]>\n<root><q>x&a;</q></root>", None, "<root><q>x</q></root>"),
        "xslt": ("q", "GET", "XSLT in-band (engine fingerprint)", "q=<xsl:value-of select=\"system-property('xsl:vendor')\"/>", "libxslt", None),
        "hql": ("q", "GET", "HQL boolean-based blind", "q=x' OR '1'='1", "Hibernate", None),
        "sparql": ("q", "GET", "SPARQL boolean-based blind", "q=abcd\" || (1=1) || \"\"!=\"", "Apache Jena / Fuseki", None),
        "odata": ("q", "GET", "OData $filter boolean-based blind", "q=abcd' or (1 eq 1) or '1' eq '2", "Microsoft OData (WebAPI/.NET) v4", None),
        "orm": ("q", "GET", "Django ORM lookup boolean-based blind", "q__contains=x&pk__gte=0", "Django ORM", None),
        "jwt": ("JSON Web Token", None, "server accepts an unsigned ('alg':'none') token", TOKEN, "any claim can be forged without a key", None),
    }

    def _job(self, engine, data=(), log=None, kind="check", found=True):
        parameter, place, title, payload, backend, body = self.CASES[engine]
        target = {"url": "http://t/search", "query": "q=x", "data": body}
        finding = {"engine": engine, "target": target, "parameter": parameter, "place": place, "kind": {"jwt": "alg-none-accepted", "xxe": "XXE injection"}.get(engine, title), "title": title, "payload": payload, "backend": backend, "severity": None}
        retVal = _Job(kind, [("TARGET", target)] + ([("FINDINGS", finding)] if found else []) + list(data), log)
        retVal.values = {"url": "http://t/search?q=x", "data": body, engine: True}
        return retVal

    def test_all(self):
        self.assertEqual(set(self.CASES), set(NONSQL_TECHNIQUES))
        self.assertEqual(set(FLAWS), set(NONSQL_TECHNIQUES) | set((SQL,)))

        for engine in NONSQL_TECHNIQUES:
            model, _ = ui.buildModel([self._job(engine)])
            injection = model["targets"][0]["injections"][0]
            self.assertEqual((engine, injection["engine"], injection["name"]), (engine, engine, FLAWS[engine]["name"]))
            self.assertFalse(model["sql"], engine)
            self.assertEqual(model["outcome"]["state"], "vulnerable", engine)
            self.assertTrue(model["severity"]["score"] and model["impact"] and model["behind"]["reach"] and model["heading"], engine)
            self.assertIn(re.search(r"CWE-(\d+)", " ".join(model["advisory"]["classification"])).group(1), " ".join(model["advisory"]["references"]))
            self.assertEqual(model["audit"][0]["checks"][0]["status"], "injectable", engine)

            for language in model["remedy"]["languages"]:
                remedy = ui.buildModel([self._job(engine)], None, language)[0]["remedy"]
                flaw = remedy["flaws"][0]
                self.assertEqual(remedy["language"], language)
                self.assertTrue(flaw["before"] and flaw["after"] and flaw["before"] != flaw["after"], (engine, language))
                self.assertNotEqual(flaw["attack"], flaw["fixed"], (engine, language))
                self.assertIsNone(re.search(r"@[A-Z_]+@", renderRemedy(remedy)), (engine, language))

    def test_messages(self):
        # wording of the engines is what the outcome, "What was tested" and previous targets are made of
        for engine in NONSQL_TECHNIQUES:
            with io.open(os.path.join(paths.SQLMAP_ROOT_PATH, "lib", "techniques", engine, "inject.py"), encoding="utf8") as f:
                content = f.read()
            for message in re.findall(r"\"(testing [^\"]+ on %s parameter '%s')\"", content):
                self.assertTrue(any(re.search(_[1], message % ("GET", "q")) for _ in ui.AUDIT_REGEXES), message)
            for message in re.findall(r"\"(no parameter appears [^\"]+)\"", content):
                self.assertIn("injectable via", message)
        self.assertEqual(re.search(ui.FLAW_REGEX, "    Type: ORM filter leak").group(1), "ORM filter leak")

    def test_orm_frameworks(self):
        for backend, parameter, code in (("Django ORM", "title__contains", "objects.filter"), ("Prisma", "filter[title][contains]", "prisma.article"), ("Sequelize", "title[$like]", "Op.eq"), ("Strapi", "filters[title][$eq]", "sanitizeQuery"), ("Ransack", "q[title_cont]", "ransackable_attributes")):
            remedy = getFlawRemedy({"engine": "orm", "place": "GET", "parameter": parameter, "backend": backend, "data": [{"payload": "%s=x" % parameter}]}, {"url": "http://t/?%s=x" % parameter, "data": None}, {}, {})
            self.assertIn(code, remedy["flaw"]["after"], backend)
            self.assertIn("title=", "".join(_[1] for _ in remedy["flaw"]["normal"]), backend)

    def test_context(self):
        # shown statement and code have to be the ones that the payload breaks out of
        def _flaw(engine, payload, language):
            return getFlawRemedy({"engine": engine, "place": "GET", "parameter": "name", "data": [{"payload": "name=%s" % payload}]}, {"url": "http://t/?name=5", "data": None}, {}, {}, None, language)["flaw"]

        def _text(parts):
            return "".join(_[1] for _ in parts)

        flaw = _flaw("xpath", "5') or true() or ('", "PHP")
        self.assertEqual(_text(flaw["attack"]), "//user[contains(name,'5') or true() or ('')]")
        self.assertEqual(_text(flaw["fixed"]), "//user[contains(name,$value)]")
        self.assertIn("\"//user[contains(name,'\" . $name . \"')]\"", flaw["before"])
        self.assertIn("str_contains(", flaw["after"])

        flaw = _flaw("xpath", "5\" or \"1\"=\"1", "Java")
        self.assertEqual(_text(flaw["attack"]), "//user[name=\"5\" or \"1\"=\"1\"]")
        self.assertIn("\"//user[name=\\\"\" + name + \"\\\"]\"", flaw["before"])

        flaw = _flaw("hql", "5 OR 1=1", "Java")
        self.assertEqual((_text(flaw["attack"]), _text(flaw["fixed"])), ("from User e where e.name = 5 OR 1=1", "from User e where e.name = :value"))
        self.assertIn("e.name = \" + name + \"\"", flaw["before"])
        self.assertIn("number", flaw["why"])

        flaw = _flaw("sparql", "5' || (1=1) || ''!='", "C#")
        self.assertIn("FILTER(str(?o) = '\" + name + \"')", flaw["before"])

        flaw = _flaw("odata", "5\" or (1 eq 1) or \"1\" eq \"2", "C#")
        self.assertEqual(_text(flaw["fixed"]), "$filter=Name eq \"5\"\" or (1 eq 1) or \"\"1\"\" eq \"\"2\"")
        self.assertIn("name.Replace(\"\\\"\", \"\\\"\\\"\")", flaw["after"])

    def test_request(self):
        def _marked(engine):
            request = ui.buildModel([self._job(engine)])[0]["targets"][0]["injections"][0]["data"][0]["request"]
            return request and [text for line in request["lines"] for kind, text in line if kind == "mark"]

        self.assertEqual(_marked("ssti"), ["{{ 7*7 }}"])
        self.assertEqual(_marked("nosql"), ["[$ne]=abcd"])
        self.assertEqual(_marked("xxe"), ["<!DOCTYPE root [\n<!ENTITY a SYSTEM \"file:///etc/passwd\">\n]>\n", "&a;"])
        self.assertFalse(_marked("jwt"))

    def test_records(self):
        model, rows = ui.buildModel([self._job("ldap", [("RECORDS", {"engine": "ldap", "kind": "table", "title": "Directory entries", "columns": ["uid", "mail"], "rows": [["a", None], ["b", "c"]], "note": None})])])
        (source, tables), = model["tables"].items()
        self.assertEqual(model["sources"], {source: "ldap"})
        self.assertEqual(tables["Directory entries"]["count"], 2)
        self.assertEqual(rows[(source, "Directory entries")]["rows"], [["a", None], ["b", "c"]])

    def test_mixed(self):
        scan = _Job("scan", [("TARGET", {"url": "http://t/search", "query": "q=x", "data": None})], [("INFO", "testing if GET parameter 'q' is dynamic"), ("WARNING", "GET parameter 'q' does not seem to be injectable"), ("CRITICAL", "all tested parameters do not appear to be injectable.")], url="http://t/search?q=x")
        self.assertEqual(ui.buildModel([scan])[0]["outcome"]["state"], "clean")

        model, _ = ui.buildModel([scan, self._job("ldap"), self._job("xpath", found=False)])
        self.assertEqual([_["engine"] for _ in model["looks"]], [SQL, "ldap", "xpath"])
        self.assertEqual(model["outcome"]["state"], "vulnerable")
        self.assertFalse(model["sql"])
        self.assertEqual(model["advisory"]["name"], "LDAP injection")
        self.assertIn((SQL, "clean"), [(_["engine"], _["status"]) for _ in model["audit"][0]["checks"]])

    def test_page_is_not_presented(self):
        job = _Job("scan", [("TARGET", {"url": "http://t/", "query": "q=x", "data": None}), ("PAGE", {"url": "http://t/", "words": [1, 2]}), ("USERS", ["root"])], [], url="http://t/?q=x")
        self.assertEqual(ui.buildModel([job])[0]["lists"], {"USERS": ["root"]})

    def test_cracked_passwords_survive_reload(self):
        dump = lambda kind, *values: _Job(kind, [("DUMP_TABLE", {"db": "a", "table": "b", "columns": {"pass": list(values)}})], [], dumpTable=True, tbl="b", db="a", limitStart=1, limitStop=3)
        rows = ("abc", "def", "abc (x)")
        jobs = [_Job("scan", [], [], url="http://t/?id=1"), dump("rows", *rows), dump("crack", "abc (test)", "def", "abc (x)"), dump("rows", *rows)]
        model, result = ui.buildModel(jobs)
        self.assertEqual(list(result.values())[0]["rows"], [["abc (test)"], ["def"], ["abc (x)"]])
        self.assertEqual(list(model["tables"].values())[0]["b"]["passwords"], 1)

    def test_searchable(self):
        for dbms, expected in (("SQLite", False), ("MySQL >= 5.0", True)):
            self.assertEqual(ui.buildModel([_Job("scan", [], [("INFO", "the back-end DBMS is %s" % dbms)], url="http://t/")])[0]["can"]["search"], expected)

    def test_protection(self):
        job = self._job("ssti", log=[("CRITICAL", "WAF/IPS identified as 'CloudFlare'")], found=False)
        model, _ = ui.buildModel([job])
        self.assertEqual(model["info"].get("WAF_NAME"), "CloudFlare")
        self.assertNotIn("CloudFlare", model["outcome"]["reason"] or "")   # Note: it doesn't mean that the target couldn't be tested


class TestWorkspace(unittest.TestCase):
    def _workspace(self, **options):
        class _Directory(object):
            directory = "/tmp"
            groups = [{"options": [{"dest": dest, "flag": flag, "type": kind, "default": None} for dest, flag, kind in (("url", "-u", "string"), ("cookie", "--cookie", "string"), ("proxy", "--proxy", "string"), ("proof", "--proof", "bool"), ("flushSession", "--flush-session", "bool"), ("tamper", "--tamper", "string"), ("randomAgent", "--random-agent", "bool"), ("headers", "--headers", "string"))]}]
        return ui.Workspace(_Directory(), options)

    def test_hostile(self):
        evil = "<img src=x onerror=alert(1)>"
        for engine in NONSQL_TECHNIQUES:
            job = TestFlaws("test_all")._job(engine, [("RECORDS", {"engine": engine, "kind": kind, "title": evil, "columns": [evil], "rows": [[evil]], "text": evil, "note": evil}) for kind in ("table", "text", "file", "os", "note")], [("CRITICAL", "WAF/IPS identified as '%s'" % evil)], kind="scan")
            job.started, job.ended = 1, 2
            finding = next(_["value"] for _ in job.data() if _["type_name"] == "FINDINGS")
            finding.update(title=finding["title"] + evil, parameter=finding["parameter"] + evil, backend="%s%s" % (finding["backend"], evil))
            workspace = self._workspace(**job.values)
            workspace.jobs = [job]
            workspace.model = lambda: ui.buildModel([job])[0]
            saved, ui.getRepeatable = ui.getRepeatable, lambda *args: ""   # Note: options of the test are not complete
            try:
                report = ui.createReport(workspace)
            finally:
                ui.getRepeatable = saved
            self.assertIn("&lt;img", report)
            self.assertNotIn("<img", report)

    def test_assessment(self):
        evil = "<img src=x onerror=alert(1)>%s"
        workspaces = []
        for engine, state in ((None, "clean"), ("xxe", "x"), ("ssti", "x"), (None, "stopped")):
            job = TestFlaws("test_all")._job(engine or "ldap", log=None if engine else [("WARNING", "no parameter appears to be injectable via LDAP injection (1 tested)")] if state == "clean" else [], found=bool(engine), kind="scan")
            job.started, job.ended, job.stopped = 1, 2, state == "stopped"
            job.status = "stopped" if state == "stopped" else "done"
            workspace = self._workspace(**dict(job.values, url="http://%s/?q=%s" % (engine or state, evil)))
            workspace.jobs = [job]
            workspace.model = lambda job=job: ui.buildModel([job])[0]
            workspaces.append(workspace)
        saved, ui.getRepeatable = ui.getRepeatable, lambda *args: ""       # Note: options of the test are not complete
        try:
            report = ui.createAssessment(workspaces)
            nothing = ui.createAssessment(workspaces[:1])
            partial = ui.createAssessment([workspaces[0], workspaces[3]])
        finally:
            ui.getRepeatable = saved
        self.assertIn("2 of 3 tested targets are vulnerable", report)
        self.assertIn("Nothing found in 1 target", nothing)
        self.assertIn("the result is not complete", partial)
        self.assertNotIn("<img", report)
        self.assertEqual(report.count("<h1>"), 5)
        rows = re.findall(r'href="#target\d+"><code>http://(\w+)/', report)
        self.assertEqual((sorted(rows[:2]), sorted(rows[2:])), (["ssti", "xxe"], ["clean", "stopped"]))
        scores = [float(_) for _ in re.findall(r'<td class="\w+">([\d.]+) ', report)]
        self.assertEqual(scores[:2], sorted(scores[:2], reverse=True))

    def test_base_options(self):
        workspace = self._workspace(url="http://t/?id=1", cookie="a=b", getDbs=True, flushSession=True, proof=True, trafficFile="t.txt", harFile="t.har")
        self.assertEqual(workspace.baseOptions(), {"url": "http://t/?id=1", "cookie": "a=b"})

    def test_search_scope(self):
        workspace = self._workspace(url="http://t/?id=1")
        workspace.add = lambda kind, label, options: options
        for dbs, expected in ((["shop", "mysql", "sys"], "shop"), (["a b"], None), ([], None), (["db%d" % _ for _ in range(100)], None)):
            workspace.model = lambda: {"dbs": dbs, "info": {}, "targets": [], "sources": {}, "abilities": {}, "sql": True}
            options = workspace.action("search", value="password")
            self.assertEqual((options.get("db"), options.get("excludeSysDbs")), (expected, None if expected else True))

    def test_stopped_rows_are_not_complete(self):
        rows = {}
        for stopped, expected in ((True, False), (False, True)):
            job = _Job("rows", [], limitStart=1, limitStop=50)
            job.stopped = stopped
            ui._mergeRows(rows, job, {"db": "a", "table": "b", "columns": {"id": ["1", "2"]}}, {"columns": {}}, {})
            self.assertEqual(rows[("a", "b")]["complete"], expected)
        rows, job.stopped = {}, True
        ui._mergeRows(rows, job, {"db": "a", "table": "b", "columns": {"id": []}}, {"columns": {}}, {})
        self.assertEqual(rows, {})

    def test_stopped_cracking_keeps_rows(self):
        rows = {}
        for kind, values in (("rows", ["1", "2", "3"]), ("crack", ["1"])):
            job = _Job(kind, [])
            job.stopped = kind == "crack"
            ui._mergeRows(rows, job, {"db": "a", "table": "b", "columns": {"id": values}}, {"columns": {}}, {})
        self.assertEqual((len(rows[("a", "b")]["rows"]), rows[("a", "b")]["complete"]), (3, True))

    def test_table_with_a_comma(self):
        self.assertRaises(ui.UIException, self._workspace(url="http://t/?id=1").action, "rows", table="a,b")

    def test_search_does_not_dump(self):
        workspace = self._workspace(url="http://t/?id=1", answers="foo=Y")
        workspace.add = lambda kind, label, options: options
        self.assertEqual(workspace.action("search", value="password")["answers"], "foo=Y,do you want to dump found=N")

    def test_title_and_host(self):
        handle, filename = tempfile.mkstemp()
        os.write(handle, b"GET / HTTP/1.1\r\nhost: www.Target.com:8080\r\n\r\n")
        os.close(handle)
        try:
            for options, title, host in (
                ({"url": "https://T:8080/?id=1"}, "T:8080", "t"),
                ({"direct": "mysql://root:pa@ss@Host:3306/db"}, "mysql://Host:3306/db", "host"),
                ({"direct": "sqlite:///tmp/a.db"}, "sqlite:///tmp/a.db", "sqlite:///tmp/a.db"),
                ({"requestFile": filename}, "HTTP request", "www.target.com"),
                ({"requestFile": filename + ".missing"}, "HTTP request", None),
                ({"bulkFile": "/tmp/urls.txt"}, "urls.txt", None),
                ({"bulkFile": "/tmp/%sfoo" % ui.MKSTEMP_PREFIX.REQUEST}, "list of targets", None),
                ({"googleDork": "inurl:a/b"}, "inurl:a/b", None),
                ({"url": "http://t/", "crawlDepth": 2}, "t", None),
                ({}, "scan", None),
            ):
                workspace = self._workspace(**options)
                self.assertEqual((workspace.title, workspace.host), (title, host), options)
        finally:
            os.remove(filename)

    def test_actions(self):
        workspace = self._workspace(url="http://t/?id=1")
        workspace.add = lambda kind, label, options: (label, options)
        keep = "crack them via a dictionary-based attack=N"
        for arguments, label, expected in (
            (("overview",), "Basic information", ui.OVERVIEW_OPTIONS),
            (("databases",), "Databases", {"getDbs": True}),
            (("tables", "a"), "Tables of a", {"getTables": True, "db": "a"}),
            (("tables", "SQLite_masterdb"), "Tables of current database", {"getTables": True, "db": "CD"}),
            (("columns", "a", "t"), "Columns of a.t", {"getColumns": True, "db": "a", "tbl": "t"}),
            (("columns", None, "t"), "Columns of t", {"getColumns": True, "tbl": "t"}),
            (("count", "a"), "Row count of a", {"getCount": True, "db": "a"}),
            (("guess", "a"), "Guessing tables of a", {"commonTables": True, "db": "a"}),
            (("users",), "Users and privileges", {"getUsers": True, "getPrivileges": True, "getRoles": True}),
            (("passwords",), "Password hashes", {"getPasswordHashes": True, "answers": "perform a dictionary-based attack=N"}),
            (("rows", "a", "t"), "Rows 1-50 of a.t", {"dumpTable": True, "db": "a", "tbl": "t", "limitStart": 1, "limitStop": 50, "answers": keep}),
            (("rows", "a", "t", ["x", "y"], "x>1", "51", "10"), "Rows 51-60 of a.t", {"dumpTable": True, "db": "a", "tbl": "t", "limitStart": 51, "limitStop": 60, "col": "x,y", "dumpWhere": "x>1", "answers": keep}),
            (("crack", "a", "t", ["x", "y"], "x>1", 51, 10), "Cracking hashes from a.t", {"dumpTable": True, "db": "a", "tbl": "t", "limitStart": 51, "limitStop": 60, "col": "x,y", "dumpWhere": "x>1"}),
            (("crack",), "Cracking password hashes", {"getPasswordHashes": True}),
            (("rows", "a", "t", None, None, 0, -5), "Rows 1-1 of a.t", {"dumpTable": True, "db": "a", "tbl": "t", "limitStart": 1, "limitStop": 1, "answers": keep}),
            (("rows", "a", "t", None, None, 1, 0), "Rows of a.t", {"dumpTable": True, "db": "a", "tbl": "t", "answers": keep}),
            (("search", None, None, None, None, 1, 0, "pass"), "Search for 'pass'", {"search": True, "col": "pass", "excludeSysDbs": True, "answers": "do you want to dump found=N"}),
            (("proof",), "Proof of exploitation", {"proof": True, "trafficFile": workspace.trafficFile}),
            (("sql", None, None, None, None, 1, 0, "SELECT 1"), "SELECT 1", {"sqlQuery": "SELECT 1"}),
            (("os", None, None, None, None, 1, 0, "id"), "id", {"osCmd": "id"}),
            (("file", None, None, None, None, 1, 0, "/etc/passwd"), "/etc/passwd", {"fileRead": "/etc/passwd"}),
        ):
            self.assertEqual(workspace.action(*arguments), (label, expected))
        for kind in ("rows", "search", "sql", "os", "file", "foo"):
            self.assertRaises(ui.UIException, workspace.action, kind)
        self.assertRaises(ui.UIException, self._workspace(bulkFile="urls.txt").action, "databases")

    def test_report_escapes_target_data(self):
        evil = "<script>alert(1)</script>"
        workspace = self._workspace(url="http://t/?id=1")
        job = _Job("scan", [("TARGET", {"url": "http://t/", "query": evil, "data": evil}), ("TECHNIQUES", [{"place": "GET", "parameter": evil, "data": [{"technique": evil, "title": evil, "payload": evil + "%s"}]}]), ("BANNER", evil), ("DBS", [evil]), ("TABLES", {evil: [evil]})],
                   [(CONSOLE_LOG_LEVEL, "sqlmap proved exploitation of the following injection point(s):\n---\n%s\n---" % evil)], proof=True)
        job.started, job.stopped = 1, False
        workspace.jobs = [job]
        workspace.model = lambda: ui.buildModel([job])[0]
        report = ui.createReport(workspace)
        self.assertNotIn("<script", report)
        self.assertGreater(report.count("&lt;script&gt;"), 8)
        self.assertIn("Proven by sqlmap", report)
        for template in ("## %s", "- %s", "**%s**", "`%s`", "| %s |\n| --- |\n| %s |", "```http\n%s\n```", "```http\n%s", "`%s", "| %s"):
            self.assertNotIn("<script", ui.renderMarkdown(template.replace("%s", evil)))

    def test_report(self):
        def _report(dba, *data, **options):
            log = options.pop("log", [])
            dbms = options.pop("dbms", "PostgreSQL")
            options = dict({"url": "http://t/?id=1&token=abc", "cookie": "sid=def", "proxy": "http://10.1.1.1"}, **options)
            workspace = self._workspace(**options)
            workspace.jobs = [_Job("scan", list(data) + ([("IS_DBA", dba), ("DBMS_FINGERPRINT", "web server operating system: Linux\nback-end DBMS: %s" % dbms)] if data else []), log, **options)]
            workspace.jobs[0].started, workspace.jobs[0].ended, workspace.jobs[0].stopped = 1, 63, False
            workspace.model = lambda: ui.buildModel(workspace.jobs)[0]
            return ui.createReport(workspace)

        data = (("TARGET", {"url": "http://t/", "query": "id=1&token=abc", "data": None}), ("TECHNIQUES", [{"place": "GET", "parameter": "id", "data": [{"technique": "time-based blind", "payload": "id=1 AND SLEEP(5)"}, {"technique": "UNION query", "payload": "id=1 UNION ALL SELECT 1"}]}]))
        report = _report(True, *data)
        for value in ("<b>sqlmap</b>", ui.VERSION_STRING, ui.SITE, "Found by sqlmap", '<div class="score Critical">9.8</div>', "1 min 2 s", "4 techniques".replace("4", "2")):
            self.assertIn(value, report)
        self.assertLess(report.index("UNION ALL"), report.index("SLEEP(5)"))
        command = report[report.index("Repeat it with sqlmap"):]
        self.assertIn("--cookie", command)
        for value in ("abc", "def", "10.1.1.1"):
            self.assertNotIn(value, command)
        self.assertNotIn("token=abc", report)
        self.assertIn('<div class="score High">7.5</div>', _report(False, *data))
        self.assertIn('<div class="score High">7.5</div>', _report(True, dbms="MySQL >= 5.0", *data))
        self.assertIn('<div class="score High">7.5</div>', _report(True, dbms="PostgreSQL (CockroachDB fork)", *data))
        self.assertIn('<div class="score Medium">6.5</div>', _report(False, headers="Authorization: Bearer x", *data))
        self.assertIn("Nothing found by sqlmap", _report(False))
        self.assertIn("tamper script", _report(False, log=[("INFO", "bypassed the WAF/IPS by using tamper script 'space2comment' (with a non-scanner User-Agent)")], *data))
        self.assertNotIn("1 min 2 s", _report(False, log=[("INFO", "resuming back-end DBMS 'mysql' ")], *data))
        self.assertIn("Cookies or credentials", _report(False, headers="Authorization: Bearer x", *data))
        self.assertNotIn('<span class="clean">', _report(False, log=[("WARNING", "the web server responded with an HTTP error code (500) which could"), ("WARNING", "GET parameter 'id' does not seem to be injectable")]))

        for value in ("How to fix it", "Under attack", "Check that it is fixed", "--flush-session"):
            self.assertIn(value, _report(False, *data))

        report = _report(False, ("TABLES", {"shop": ["users", "<b>"]}), *data)
        for value in ("Tables (2)", "&lt;b&gt;"):
            self.assertIn(value, report)

        report = _report(False, log=[("CRITICAL", "could not connect")], url=None, direct="mysql://root:pwd@h/db")
        for value in ("Connection to the database failed", "Could not connect"):
            self.assertIn(value, report)
        for value in ("was connected directly", "pwd"):
            self.assertNotIn(value, report)

    def test_bypass(self):
        # Note: without the tamper script used by sqlmap itself, request would be blocked
        log = [("INFO", "bypassed the WAF/IPS by using tamper script 'space2comment' (with a non-scanner User-Agent)")]
        target = [("TARGET", {"url": "http://t/", "query": "id=1", "data": None}), ("TECHNIQUES", [{"place": "GET", "parameter": "id", "data": [{"technique": "UNION query", "payload": "id=1 UNION SELECT 1"}]}])]
        for log, expected in ((log, None), ([], "curl 'http://t/?id=1%20UNION%20SELECT%201'")):
            model = ui.buildModel([_Job("scan", target, log, url="http://t/?id=1")])[0]
            self.assertEqual(model["targets"][0]["injections"][0]["data"][0]["request"]["curl"], expected)

    def test_severity(self):
        # Note: base score equations from the CVSS v3.1 specification (scope unchanged)
        def _score(vector):
            metrics = dict(_.split(":") for _ in vector.split("/")[1:])
            impact = 1.0
            for _ in "CIA":
                impact *= 1 - {"H": 0.56, "L": 0.22, "N": 0}[metrics[_]]
            total = 6.42 * (1 - impact) + 8.22 * 0.85 * 0.77 * {"N": 0.85, "L": 0.62, "H": 0.27}[metrics["PR"]] * 0.85
            value = int(round(min(total, 10) * 100000))
            return "%.1f" % (value / 100000.0 if value % 10000 == 0 else (value // 10000 + 1) / 10.0)

        for change in (None, "x"):
            for login, privileges in ((None, "N"), ("none", "N"), ("user", "L"), ("admin", "H")):
                severity = ui.getSeverity(change, login)
                self.assertEqual(severity["score"], _score(severity["vector"]))
                self.assertEqual(severity["privileges"], privileges)
                self.assertIn("/PR:%s/" % privileges, severity["vector4"])
                self.assertEqual("/VI:H/" in severity["vector4"], bool(change))
        for options, privileges in (({"headers": "X: y\nAuthorization: Bearer z"}, "L"), ({"authCred": "a:b"}, "L"), ({"cookie": "a=b"}, "N"), ({"headers": "X-Authorization: y"}, "N")):
            self.assertEqual(ui.getSeverity(None, None, options)["privileges"], privileges)
        self.assertEqual(ui.getSeverity(None, "none", {"authCred": "a:b"})["privileges"], "N")

        target = ("TARGET", {"url": "http://t/", "query": "id=1", "data": None})
        for technique, expected in (("stacked queries", "9.8"), ("time-based blind", "7.5")):
            job = _Job("scan", [target, ("TECHNIQUES", [{"place": "GET", "parameter": "id", "data": [{"technique": technique}]}])])
            self.assertEqual(ui.buildModel([job])[0]["severity"]["score"], expected)

    def test_severity_of_multiple_targets(self):
        data = []
        for name, admin in (("a", False), ("b", True), ("c", False)):
            data.extend([("TARGET", {"url": "http://t/%s" % name, "query": "id=1", "data": None}), ("TECHNIQUES", [{"place": "GET", "parameter": "id", "data": []}]), ("IS_DBA", admin), ("DBMS_FINGERPRINT", "web server operating system: Linux\nback-end DBMS: PostgreSQL")])
        model = ui.buildModel([_Job("scan", data, bulkFile="x")])[0]
        self.assertEqual([_["severity"]["rating"] for _ in model["targets"]], ["High", "Critical", "High"])
        self.assertEqual(model["severity"]["rating"], "Critical")


@unittest.skipIf(tui.curses is None, "missing 'curses'")
class TestPaste(unittest.TestCase):
    def test_bytes(self):
        class _Screen(object):                                             # Note: without get_wch() (e.g. Python 2)
            keys = list(bytearray(u"[200~http://t/?id=\u010da\x1b[201~".encode("utf8")))
            timeout = lambda self, value: None
            getch = lambda self: self.keys.pop(0) if self.keys else -1

        instance = tui.Tui.__new__(tui.Tui)
        instance.stdscr = _Screen()
        self.assertEqual(instance.readEscape(), ("paste", u"http://t/?id=\u010da"))


class TestTerminalText(unittest.TestCase):
    def test_clean_text(self):
        printable = u"".join(chr(_) for _ in range(32, 127))
        self.assertEqual(tui.cleanText(printable), printable)
        self.assertEqual(tui.cleanText(u"a\x1b]0;x\x07b\u202ec\x9bd"), u"a ]0;x b c d")


class TestJobs(unittest.TestCase):
    """Runs of a workspace, with the process of sqlmap being replaced"""

    def setUp(self):
        class _Process(object):
            returncode, output = None, b""

            def __init__(self, args, stdout=None, env=None, **kwargs):
                if self.output is None:
                    raise OSError("no such file")
                self.config, self.env, self.signals = args[-1], env, []
                stdout.write(self.output)

            def poll(self):
                return self.returncode

            def wait(self):
                return self.returncode

            def terminate(self):
                self.signals.append("terminate")

            def kill(self):
                self.signals.append("kill")
                self.returncode = -9

        class _Subprocess(object):
            Popen, STDOUT = _Process, subprocess.STDOUT

        self.saved = ui.subprocess, api.DataStore.current_db, api.DataStore.tasks, api.Database.filepath
        self.process, ui.subprocess = _Process, _Subprocess
        api.Database.filepath = ":memory:"
        api.DataStore.current_db, api.DataStore.tasks = api.Database(), {}
        api.DataStore.current_db.connect()
        api.DataStore.current_db.init()

        self.engine = ui.Engine.__new__(ui.Engine)
        self.engine.directory, self.engine.workspaces, self.engine._lock = tempfile.mkdtemp(), [], threading.Lock()

    def tearDown(self):
        for workspace in self.engine.workspaces:
            for job in workspace.jobs:
                if job.process and job.process.returncode is None:         # Note: otherwise it would be waited for
                    job.process.returncode = -15
            workspace.kill()
        api.DataStore.current_db.disconnect()
        ui.subprocess, api.DataStore.current_db, api.DataStore.tasks, api.Database.filepath = self.saved
        shutil.rmtree(self.engine.directory)

    def _workspace(self, **options):
        self.engine.workspaces.append(ui.Workspace(self.engine, options))
        return self.engine.workspaces[-1]

    def _status(self, workspace):
        return [_.status for _ in workspace.jobs]

    def _log(self, job, message, level="INFO"):
        api.DataStore.current_db.execute("INSERT INTO logs VALUES(NULL, ?, ?, ?, ?)", (job.taskid, "00:00:00", level, message))

    def test_check(self):
        workspace = self._workspace(url="http://t/?id=1")
        workspace.action("databases")
        first = workspace.action("check", value="ldap")
        self.assertEqual((first.kind, first.values.get("ldap")), ("check", True))
        self.assertIs(workspace.action("check", value="ldap"), first)
        self.assertIsNot(workspace.action("check", value="xpath"), first)
        self.assertRaises(ui.UIException, workspace.action, "check", value="foobar")

    def test_queue(self):
        workspace, other, foreign = self._workspace(url="http://t/?id=1", cookie="secret"), self._workspace(url="http://T:81/"), self._workspace(url="http://u/")
        first, second = workspace.action("databases"), workspace.action("tables")
        self.assertIs(workspace.action("databases"), first)     # e.g. impatient double click
        self.assertEqual(workspace.current()["message"], "waiting for the other scan of the same host to finish")
        third = other.action("databases")
        foreign.action("databases")
        self.assertFalse(workspace.running)
        for _ in self.engine.workspaces * 2:
            _.tick()
        self.assertTrue(workspace.running)
        self.assertEqual([self._status(_) for _ in self.engine.workspaces], [["running", "queued"], ["queued"], ["running"]])     # one at a time per host (Note: shared session file)

        with open(first.process.config) as f:
            content = f.read()
        for _ in ("cookie = secret", "getdbs = True", "taskid = %s" % first.taskid):
            self.assertIn(_, content)
        self.assertIn(ui.CONSOLE_LOG_ENV, first.process.env)

        # value being retrieved
        self.assertEqual((workspace.current()["message"], workspace.current()["partial"]), ("starting", None))
        self._log(first, "x", CONSOLE_LOG_LEVEL)
        self._log(first, "fetching")
        self._log(first, "y", CONSOLE_LOG_LEVEL)
        self._log(first, "---", CONSOLE_LOG_LEVEL)
        for status, value in ((0, "answered\\nsho"), (1, "done")):
            api.DataStore.current_db.execute("INSERT INTO data VALUES(NULL, ?, ?, ?, ?)", (first.taskid, status, 1, '"%s"' % value))
        current = workspace.current()
        self.assertEqual((current["id"], current["kind"], current["status"], current["message"], current["partial"]), (first.jobid, "databases", "running", "fetching", "sho"))
        self.assertEqual([_["message"] for _ in first.log()], ["x", "fetching", "y"])
        self.assertEqual([_["message"] for _ in first.log(last=first.log()[0]["id"], limit=2)], ["y"])

        first.process.returncode = 0
        for _ in self.engine.workspaces:
            _.tick()
        self.assertEqual([self._status(_) for _ in self.engine.workspaces], [["done", "running"], ["queued"], ["running"]])
        self.assertFalse(os.path.exists(first.process.config))
        self.assertIsNot(workspace.action("databases"), first)

        second.process.returncode = 1
        other.tick()        # not collected yet
        self.assertEqual(third.status, "queued")
        workspace.stop()
        workspace.tick()
        other.tick()
        self.assertEqual([self._status(_) for _ in self.engine.workspaces], [["done", "stopped", "stopped"], ["running"], ["running"]])

    def test_failure(self):
        workspace = self._workspace(url="http://t/?id=1")

        # console output is used if there is nothing else
        self.process.output = b"Traceback"
        job = workspace.action("databases")
        workspace.tick()
        job.process.returncode = 1
        self.assertEqual(job.status, "running")
        workspace.tick()
        self.assertEqual(job.status, "failed")
        self.assertEqual([(_["level"], _["message"]) for _ in job.log()], [("CRITICAL", "Traceback")])

        job = workspace.action("databases")
        workspace.tick()
        self._log(job, "foo")
        job.process.returncode = 0
        workspace.tick()
        self.assertEqual((job.status, [_["message"] for _ in job.log()]), ("done", ["foo"]))

        self.process.output = None
        job = workspace.action("databases")
        workspace.tick()
        self.assertEqual((job.status, workspace.running, len(job.log())), ("failed", False, 1))
        self.assertIsNone(workspace.current())
        self.assertIn("no such file", workspace.model()["warnings"][-1]["message"])
        self.assertIsNone(job.configFile)
        self.assertIsNone(job.output)
        self.assertEqual([_ for _ in os.listdir(self.engine.directory) if _.startswith(ui.MKSTEMP_PREFIX.CONFIG)], [])

    def test_stop(self):
        workspace = self._workspace(url="http://t/?id=1")
        first, second = workspace.action("databases"), workspace.action("tables")
        workspace.tick()
        workspace.stop()
        workspace.stop()
        workspace.tick()
        self.addCleanup(setattr, ui, "KILL_TIMEOUT", ui.KILL_TIMEOUT)
        ui.KILL_TIMEOUT = 0
        self.assertEqual((self._status(workspace), first.process.signals, second.process), (["stopping", "stopped"], ["terminate"], None))
        self.assertEqual(workspace.current()["status"], "stopping")
        self.engine.remove(workspace)
        self.assertEqual((self._status(workspace), first.process.signals), (["stopped", "stopped"], ["terminate", "kill"]))
        self.assertEqual((self.engine.workspaces, api.DataStore.tasks), ([], {}))
        self.assertFalse(os.path.exists(first.process.config))

    def test_stop_of_a_single_run(self):
        workspace = self._workspace(url="http://t/?id=1")
        first = workspace.action("databases")
        workspace.action("tables")
        workspace.tick()
        workspace.stop(first.jobid)
        self.assertEqual(self._status(workspace), ["stopping", "queued"])
        first.process.returncode = 1
        workspace.tick()
        self.assertEqual(self._status(workspace), ["stopped", "running"])

    def test_retest_of_multiple_targets(self):
        workspace = self._workspace(url=None, logFile="t.har", scope="target")
        workspace.model = lambda: {"sources": {}, "sql": True, "abilities": {}, "info": {}, "targets": [{"url": "http://t:80/a?id=1", "injections": [{"parameter": "id"}]}, {"url": "http://t/b?id=1", "injections": []}, {"url": "http://t/c?id=1", "injections": [{"parameter": "id"}]}]}
        options = workspace.action("retest").values
        self.assertNotIn("testParameter", options)
        self.assertEqual(options["answers"], "skip further tests=N")
        for url, expected in (("http://t/a?id=1", True), ("http://t:80/a?id=1", True), ("http://t:80/c?id=1", True), ("http://t/b?id=1", False), ("http://t/a?id=10", False)):
            self.assertEqual(re.search(options["scope"], url) is not None, expected, msg=url)
        del workspace.model

    def test_background(self):
        # basic information is retrieved after the scan and gives way to everything else
        workspace = self._workspace(url="http://t/?id=1")
        workspace.overview = ["getBanner", "getCurrentUser", "getDbs"]
        scan = workspace.add("scan", "Scan", {"url": "http://t/?id=1"})
        workspace.tick()
        for kind, value in ((0, {"url": "http://t/", "query": "id=1", "data": None}), (1, [{"place": "GET", "parameter": "id", "data": [{"technique": "time-based blind", "payload": "1"}]}])):
            api.DataStore.current_db.execute("INSERT INTO data VALUES(NULL, ?, ?, ?, ?)", (scan.taskid, 1, kind, json.dumps(value)))
        self.assertTrue(workspace.slow)
        saved = []
        workspace.save = lambda: saved.append(scan.status)
        for _ in range(3):
            workspace.tick()
        self.assertEqual(saved, ["running"])                               # Note: stored as soon as found, in case of a crash
        del workspace.save
        scan.process.returncode = 0
        workspace.tick()
        jobs = workspace.jobs[1:]
        self.assertEqual([[_ for _ in ("getBanner", "getCurrentUser", "getDbs") if _ in job.values] for job in jobs], [["getCurrentUser"], ["getDbs"], ["getBanner"]])
        self.assertTrue(all(_.background for _ in jobs))
        self.assertEqual(self._status(workspace), ["done", "running", "queued", "queued"])

        process = jobs[0].process
        asked = workspace.action("tables")
        workspace.tick()
        self.assertEqual((process.signals, asked.status), (["terminate"], "queued"))
        process.returncode = 1
        workspace.tick()
        self.assertEqual(self._status(workspace), ["done", "queued", "queued", "queued", "running"])
        asked.process.returncode = 0
        workspace.tick()
        self.assertEqual(self._status(workspace), ["done", "running", "queued", "queued", "done"])
        # other workspaces of the same host have an advantage too
        other = self._workspace(url="http://t/other?id=1")
        asked = other.action("tables")
        self.assertEqual(jobs[0].process.signals, ["terminate"])
        jobs[0].process.returncode = 0
        workspace.tick()
        self.assertEqual(self._status(workspace), ["done", "done", "queued", "queued", "done"])     # Note: finished before being stopped
        other.tick()
        self.assertEqual(asked.status, "running")
        asked.process.returncode = 0
        other.tick()
        workspace.tick()
        workspace.stop()
        self.assertEqual(self._status(workspace), ["done", "done", "stopping", "stopped", "done"])

    def test_statement(self):
        # vulnerable statement is asked for only when it can be retrieved at once
        for i, (technique, dbms, expected) in enumerate((("UNION query", "MySQL >= 5", 1), ("error-based", "PostgreSQL", 1), ("time-based blind", "MySQL >= 5", 0), ("UNION query", "SQLite", 0))):
            workspace = self._workspace(url="http://t%d/?id=1" % i)
            workspace.overview = ["getBanner"]
            scan = workspace.add("scan", "Scan", {"url": "http://t%d/?id=1" % i})
            workspace.tick()
            for kind, value in ((0, {"url": "http://t%d/" % i, "query": "id=1", "data": None}), (1, [{"place": "GET", "parameter": "id", "data": [{"technique": technique, "payload": "1"}]}]), (2, "back-end DBMS: %s" % dbms)):
                api.DataStore.current_db.execute("INSERT INTO data VALUES(NULL, ?, ?, ?, ?)", (scan.taskid, 1, kind, json.dumps(value)))
            scan.process.returncode = 0
            workspace.tick()
            self.assertEqual(len([_ for _ in workspace.jobs if _.kind == "statement"]), expected)

    def test_model_is_refreshed(self):
        workspace = self._workspace(url="http://t/?id=1")
        job = workspace.action("rows", "shop", "users", limit=0)
        workspace.tick()
        self.assertIs(workspace.model(), workspace.model())
        self.assertIsNone(workspace.rows("shop", "users"))
        api.DataStore.current_db.execute("INSERT INTO data VALUES(NULL, ?, ?, ?, ?)", (job.taskid, 1, api.CONTENT_TYPE.DUMP_TABLE, json.dumps({"__infos__": {"db": "shop", "table": "users", "count": 3}, "id": {"length": 2, "values": ["1", "2", "3"]}})))
        self.assertEqual(workspace.rows("shop", "users"), {"columns": ["id"], "rows": [["1"], ["2"], ["3"]], "numbers": [1, 2, 3], "total": 3, "first": 1, "where": None})
        self.assertEqual(workspace.rows("shop", "users", 1, 1)["rows"], [["2"]])
        self.assertEqual(workspace.rows("shop", "users", 1, None)["rows"], [["2"], ["3"]])

    def test_retrieved_file(self):
        workspace = self._workspace(url="http://t/?id=1")
        job = workspace.action("file", value="/etc/passwd")
        self.assertRaises(ui.UIException, workspace.file, job.jobid)
        filename = os.path.join(self.engine.directory, "_etc_passwd")
        with open(filename, "wb") as f:
            f.write(b"root\x00\xff\n")
        api._storeData(api.DataStore.current_db, job.taskid, ["%s (same file)" % filename], api.CONTENT_STATUS.COMPLETE, api.CONTENT_TYPE.FILE_READ)
        self.assertEqual(workspace.file(job.jobid), b"root\x00\xff\n")
        os.remove(filename)
        self.assertRaises(ui.UIException, workspace.file, job.jobid)
        self.assertRaises(ui.UIException, workspace.file, None)

    def test_sorted_and_filtered_rows(self):
        workspace = self._workspace(url="http://t/?id=1")
        job = workspace.action("dump", "shop")
        self.assertEqual((job.label, job.options["dumpTable"], job.options["db"], job.options.get("tbl")), ("Everything in shop", True, "shop", None))
        for table, names in (("users", ["Bob", " ", "alice", "10"]), ("cards", ["1", "2", "3", "4"])):
            api._storeData(api.DataStore.current_db, job.taskid, {"__infos__": {"db": "shop", "table": table, "count": 4}, "id": {"length": 2, "values": ["1", "2", "10", "9"]}, "name": {"length": 5, "values": names}}, api.CONTENT_STATUS.COMPLETE, api.CONTENT_TYPE.DUMP_TABLE)
        rows = lambda **kwargs: workspace.rows("shop", "users", **kwargs)
        self.assertEqual([_[0] for _ in rows(sort="id")["rows"]], ["1", "2", "9", "10"])
        self.assertEqual([_[1] for _ in rows(sort="name", reverse=True)["rows"]], ["Bob", "alice", "10", None])
        self.assertEqual(rows(sort="id", offset=2)["numbers"], [4, 3])
        self.assertEqual((rows(text="ALI")["numbers"], rows(text="ALI")["total"], rows(text="nothing")["total"]), ([3], 1, 0))
        self.assertEqual(rows(sort="missing")["numbers"], [1, 2, 3, 4])
        self.assertEqual(workspace.rows("shop", "cards")["total"], 4)

    def test_scan(self):
        self.engine.groups = [{"options": [{"dest": "url", "flag": "--url", "type": "string", "default": None}, {"dest": "getDbs", "flag": "--dbs", "type": "bool", "default": None}]}]
        self.assertRaises(ui.UIException, self.engine.scan, {"getDbs": True})
        workspace = self.engine.scan({"url": "http://t/", "getDbs": True})
        self.assertEqual([(_.kind, _.values) for _ in workspace.jobs], [("scan", {"url": "http://t/"})])
        self.assertEqual(workspace.overview, ["getDbs"])
        self.assertIs(self.engine.get(workspace.id), workspace)
        self.engine.groups[0]["options"].append({"dest": "flushSession", "flag": "--flush-session", "type": "bool", "default": None})
        for looks, expected in ((["sql", "ldap"], True), (["ldap"], None)):    # Note: SQL injection known from before must survive looking for something else
            self.assertEqual(self.engine.scan({"url": "http://t/", "flushSession": True}, looks).options.get("flushSession"), expected)
        self.assertRaises(ui.UIException, self.engine.get, "foo")

    def test_remembered(self):
        # output directory is the same for all pages of a host, hence each one has to be remembered separately
        saved = paths.SQLMAP_OUTPUT_PATH
        try:
            paths.SQLMAP_OUTPUT_PATH = os.path.join(self.engine.directory, "out")
            os.makedirs(os.path.join(paths.SQLMAP_OUTPUT_PATH, "t"))

            class _Workspace(object):
                multiple = False
                count = 0

                def __init__(self, url, vulnerable, state):
                    _Workspace.count += 1
                    self.id = "%08x" % _Workspace.count
                    self.jobs = [_Job("scan", [])]
                    self.jobs[0].started = self.jobs[0].ended = 1000 + _Workspace.count
                    self.options = {"url": url}
                    self._model = {"scope": [], "retest": None, "targets": [{"url": url, "data": None, "injections": [{}], "info": {}, "severity": {"score": "7.5", "rating": "High", "vector": "x"}}] if vulnerable else [], "outcome": {"state": state}, "info": {"DBMS": "MySQL >= 5.6"}, "looks": [{"engine": "sql"}], "advisory": {"name": "SQL injection"}, "tables": {"a": {"b": {"loaded": 1}, "c": {"loaded": 0}}}}

                def model(self):
                    return self._model

            ui.rememberTargets(_Workspace("http://t/a?id=1", True, "vulnerable"))
            self.assertEqual([(_["severity"], _["flaw"]) for _ in ui.getHistory()], [({"score": "7.5", "rating": "High"}, "SQL injection")])
            ui.rememberTargets(_Workspace("http://t/b?id=1", False, "clean"))
            ui.rememberTargets(_Workspace("http://t/c?id=1", False, "running"))
            ui.rememberTargets(_Workspace("http://gone/?id=1", False, "clean"))
            ui.rememberTargets(_Workspace("http://t/a?id=1", False, "stopped"))
            self.assertEqual(ui.getHistory()[0]["severity"]["score"], "7.5")
            other = _Workspace("http://t/a?id=1", False, "clean")
            other._model["looks"] = [{"engine": "ldap", "status": "done"}]
            ui.rememberTargets(other)                                      # Note: looking for something else doesn't change what was found before
            self.assertEqual([(_["flaw"], _["looks"], _["severity"]["score"]) for _ in ui.getHistory()[:1]], [("SQL injection", ["sql", "ldap"], "7.5")])
            other._model["targets"] = [{"url": "http://t/a?id=1", "data": None, "injections": [{"engine": "ldap"}], "info": {}}]
            ui.rememberTargets(other)
            self.assertEqual(ui.getHistory()[0]["flaw"], "SQL injection and LDAP injection")
            fixed = _Workspace("http://t/z?id=1", True, "vulnerable")
            ui.rememberTargets(fixed)
            found, fixed = fixed, _Workspace("http://t/z?id=1", False, "clean")
            fixed._model.update({"targets": [], "looks": [{"engine": "sql", "status": "done"}], "outcome": {"state": "clean"}})
            ui.rememberTargets(fixed)
            for _ in range(2):                                             # Note: finding stays, no matter if it is still there, or if its scan was opened again
                entry = next(_ for _ in ui.getHistory() if "/z" in _["url"])
                self.assertEqual((entry["vulnerable"], entry["flaw"], entry["found"], entry["missed"], entry["time"]), (True, "SQL injection", found.jobs[0].started, fixed.jobs[0].ended, fixed.jobs[0].ended))
                ui.rememberTargets(found)
            times = [_["time"] for _ in ui.getHistory()]
            self.assertEqual(times, sorted(times, reverse=True))
            mixed = _Workspace("http://t/d", True, "vulnerable")
            mixed.multiple = True
            mixed._model["looks"].append({"engine": "ldap"})
            mixed._model["targets"] = [{"url": "http://t/%s" % _, "data": None, "injections": [{"engine": _}], "info": {}} for _ in ("sql", "ldap")]
            ui.rememberTargets(mixed)
            self.assertEqual(sorted((_["url"], _["looks"], _["flaw"]) for _ in ui.getHistory() if _["url"].endswith("p") or _["url"].endswith("l")), [("http://t/ldap", ["ldap"], "LDAP injection"), ("http://t/sql", ["sql"], "SQL injection")])
            self.assertEqual([_ for _ in os.listdir(paths.SQLMAP_OUTPUT_PATH) if _ != "t"], [ui.HISTORY_FILE])
            result = dict((_["url"], (_["vulnerable"], _["dbms"], _["dumps"])) for _ in ui.getHistory() if "?" in _["url"])
            self.assertEqual(result, {"http://t/a?id=1": (True, "MySQL", 1), "http://t/b?id=1": (False, None, 0), "http://t/c?id=1": (False, None, 0), "http://t/z?id=1": (True, "MySQL", 1)})

            states = dict((_["url"], _["state"]) for _ in ([dict(scan, url=entry["url"]) for entry in ui._getRemembered() for scan in entry["scans"][:1]]))
            self.assertEqual((states["http://t/b?id=1"], states["http://t/c?id=1"]), ("clean", "stopped"))

            pages = _Workspace("http://t/list", False, "inconclusive")
            pages.multiple = True
            pages._model["scope"] = [{"url": "http://t/%s" % _, "method": "GET", "status": _} for _ in ("clean", "incomplete", "failed", "untested")]
            pages._model["targets"] = [{"url": "http://t/%s" % _, "data": None, "injections": [{}], "info": {"DBMS_FINGERPRINT": "back-end DBMS: SQLite"}} for _ in ("1", "2")]
            ui.rememberTargets(pages)
            entries = dict((_["url"], _) for _ in ui._getRemembered())
            self.assertEqual([entries["http://t/%s" % _]["scans"][0]["state"] for _ in ("clean", "incomplete", "failed")], ["clean", "stopped", "failed"])
            self.assertNotIn("http://t/untested", entries)
            self.assertEqual(entries["http://t/1"]["dbms"], "SQLite")

            ui.forgetTarget("http://t/a?id=1", None, "GET")
            self.assertNotIn("http://t/a?id=1", [_["url"] for _ in ui.getHistory()])
            ui.rememberTargets(_Workspace("http://t/a?id=1", False, "clean"))
            self.assertEqual([_["vulnerable"] for _ in ui.getHistory() if _["url"] == "http://t/a?id=1"], [False])

            for content in ("", "{", "[1]", '[{"url": "x"}]'):
                with open(os.path.join(paths.SQLMAP_OUTPUT_PATH, ui.HISTORY_FILE), "w") as f:
                    f.write(content)
                self.assertEqual(ui.getHistory(), [])
        finally:
            paths.SQLMAP_OUTPUT_PATH = saved

    def test_saved(self):
        saved = paths.SQLMAP_OUTPUT_PATH
        try:
            paths.SQLMAP_OUTPUT_PATH = os.path.join(self.engine.directory, "saved")
            imported = os.path.join(self.engine.directory, "traffic.har")
            with open(imported, "wb") as f:
                f.write(b"\x00\xff")
            workspace = self._workspace(url="http://t/?id=1", harFile=imported, cookie="a=1")
            workspace.save()                                               # Note: nothing to be saved yet
            self.assertFalse(os.path.isdir(paths.SQLMAP_OUTPUT_PATH))
            job = workspace.action("sql", value="SELECT 1")
            workspace.tick()
            self._log(job, "foo")
            api.DataStore.current_db.execute("INSERT INTO data VALUES(NULL, ?, ?, ?, ?)", (job.taskid, 1, 1, '"bar"'))
            workspace.login = "low"
            job.process.returncode = 0
            workspace.tick()
            filename = ui.getSavedScan(workspace.id)
            if os.name == "posix":
                self.assertEqual((os.stat(filename).st_mode & 0o777, os.stat(os.path.dirname(filename)).st_mode & 0o777), (0o600, 0o700))

            content = (job.describe(), [_["message"] for _ in job.log()], [_["value"] for _ in job.data()], workspace.options, workspace.version, workspace.login)
            self.assertIs(self.engine.open(workspace.id), workspace)
            self.engine.remove(workspace)
            self.assertEqual(api.DataStore.current_db.execute("SELECT * FROM logs WHERE taskid = ?", (job.taskid,)), [])
            os.remove(imported)

            for _ in range(2):
                workspace = self.engine.open(workspace.id)
                job = workspace.jobs[0]
                self.assertEqual((job.describe(), [_["message"] for _ in job.log()], [_["value"] for _ in job.data()], workspace.options, workspace.version, workspace.login), content)
                with open(imported, "rb") as f:
                    self.assertEqual(f.read(), b"\x00\xff")
                self.engine.remove(workspace)
            self.assertEqual(self.engine.workspaces, [])

            with open(filename, "wb") as f:
                f.write(b"foo")
            for id_ in (workspace.id, "ffffffff", "../targets", None, 5):
                self.assertRaises(ui.UIException, self.engine.open, id_)
                self.assertRaises(ui.UIException, self.engine.assess, [id_])
            self.assertEqual(self.engine.workspaces, [])
        finally:
            paths.SQLMAP_OUTPUT_PATH = saved

    def test_forgotten(self):
        # target scanned from the command line has to stay known after another page of the same host gets scanned
        saved, start = paths.SQLMAP_OUTPUT_PATH, ui.Workspace.add
        try:
            ui.Workspace.add = lambda *args, **kwargs: None
            paths.SQLMAP_OUTPUT_PATH = os.path.join(self.engine.directory, "cli")
            os.makedirs(os.path.join(paths.SQLMAP_OUTPUT_PATH, "t"))
            for name, content in (("target.txt", "http://t/a?id=1 (GET)  # sqlmap.py"), ("log", "sqlmap identified the following injection point(s)\n")):
                with open(os.path.join(paths.SQLMAP_OUTPUT_PATH, "t", name), "w") as f:
                    f.write(content)
            self.engine.groups = [{"options": [{"dest": "url", "flag": "--url", "type": "string", "default": None}]}]
            os.utime(os.path.join(paths.SQLMAP_OUTPUT_PATH, "t", "target.txt"), (1000, 1000))
            self.engine.scan({"url": "http://t/b?id=1"})
            with open(os.path.join(paths.SQLMAP_OUTPUT_PATH, "t", "target.txt"), "w") as f:
                f.write("http://t/b?id=1 (GET)  # sqlmap.py")
            os.utime(os.path.join(paths.SQLMAP_OUTPUT_PATH, "t", "log"), (2000, 2000))
            self.assertEqual(dict((_["url"], _["flaw"]) for _ in ui.getHistory()), {"http://t/a?id=1": "SQL injection", "http://t/b?id=1": None})     # Note: log is older, hence it is not about the last one
        finally:
            paths.SQLMAP_OUTPUT_PATH, ui.Workspace.add = saved, start

    def test_history(self):
        saved = paths.SQLMAP_OUTPUT_PATH
        try:
            paths.SQLMAP_OUTPUT_PATH = os.path.join(self.engine.directory, "out[put]")
            for i, (name, content) in enumerate((("a", "http://a/?id=1 (GET)  # sqlmap.py -u x\n\nfoo"), ("b", "http://b/ (POST)  # sqlmap.py\n\nid=1\n\nx"), ("c", "c.txt"), ("d", "http://d/ (PUT)"))):
                directory = os.path.join(paths.SQLMAP_OUTPUT_PATH, name, "dump", "db")
                os.makedirs(directory)
                open(os.path.join(directory, "t.csv"), "w").close()
                filename = os.path.join(paths.SQLMAP_OUTPUT_PATH, name, "target.txt")
                with open(filename, "wb") as f:     # Note: no newline translation (i.e. as written by sqlmap)
                    f.write(content.encode("utf-8"))
                os.utime(filename, (1000 + i, 1000 + i))
            for name, content in (("a", ""), ("b", "sqlmap identified the following injection point(s) with a total of 5 HTTP(s) requests:\n---\nback-end DBMS: MySQL >= 5.6 (x)\n")):
                with open(os.path.join(paths.SQLMAP_OUTPUT_PATH, name, "log"), "w") as f:
                    f.write(content)
            os.mkdir(os.path.join(paths.SQLMAP_OUTPUT_PATH, "e"))
            os.mkdir(os.path.join(paths.SQLMAP_OUTPUT_PATH, "e", "target.txt"))     # Note: something that can't be read
            expected = [{"url": "http://d/", "data": None, "method": "PUT", "vulnerable": False, "flaw": None, "looks": ["sql"], "dbms": None, "time": 1003, "dumps": 1}, {"url": "http://b/", "data": "id=1\n\nx", "method": "POST", "vulnerable": True, "flaw": "SQL injection", "looks": ["sql"], "dbms": "MySQL", "time": 1001, "dumps": 1}, {"url": "http://a/?id=1", "data": None, "method": "GET", "vulnerable": False, "flaw": None, "looks": ["sql"], "dbms": None, "time": 1000, "dumps": 1}]
            if hasattr(ui.glob, "escape"):      # Note: missing in Python 2
                self.assertEqual(ui.getHistory(), expected)
                self.assertEqual(ui.getHistory(1), expected[:1])
        finally:
            paths.SQLMAP_OUTPUT_PATH = saved


    def test_scan_of_multiple_targets(self):
        self.engine.groups = [{"options": [{"dest": dest, "flag": "--%s" % dest, "type": "string", "default": None} for dest in ("logFile", "answers", "url")]}]
        workspace = self.engine.scan({"logFile": "t.har", "answers": "a=N"}, [ui.SQL, "ldap"])
        self.assertEqual([_.values.get("answers") for _ in workspace.jobs], ["a=N,skip further tests=N"] * 2)
        self.assertEqual([_.values.get("ldap") for _ in workspace.jobs], [None, True])
        self.assertEqual(workspace.options["answers"], "a=N")

class TestExplore(unittest.TestCase):
    def test_target_from_request_log(self):
        # method, headers, cookie and JSON body of such target are available only inside of the log
        class _Workspace(object):
            def __init__(self, options, url, data=None):
                self.options, self.url, self.data = options, url, data

            def baseOptions(self):
                return self.options

            def model(self):
                return {"targets": [{"url": self.url, "data": self.data, "injections": [{}]}]}

        engine = ui.Engine.__new__(ui.Engine)
        engine.scan = lambda options, looks: options
        handle, filename = tempfile.mkstemp()
        os.close(handle)

        def _write(content):
            with open(filename, "w") as f:
                f.write(content)

        def _request(method, url, body=None, **headers):
            retVal = {"method": method, "url": url, "httpVersion": "HTTP/1.1", "headers": [{"name": "Host", "value": "www.target.com"}] + [{"name": _.replace("_", "-"), "value": headers[_]} for _ in sorted(headers)]}
            if body:
                retVal["postData"] = {"mimeType": "application/json", "text": body}
            return {"request": retVal, "response": {}}

        try:
            _write(json.dumps({"log": {"entries": [_request("GET", "http://www.target.com/a?id=1", Cookie="a=b", X_Foo="bar"), _request("GET", "http://www.target.com/a?id=10"), _request("PUT", "http://www.target.com/b", '{"id": 1}')]}}))
            options = engine.explore(_Workspace({"logFile": filename, "level": 2, "scope": "target", "cookie": "old=1"}, "http://www.target.com:80/a?id=1"), 0)
            self.assertEqual(dict((_, options.get(_)) for _ in ("url", "level", "cookie", "headers", "method", "logFile", "scope")), {"url": "http://www.target.com/a?id=1", "level": 2, "cookie": "a=b", "headers": "X-Foo: bar", "method": None, "logFile": None, "scope": None})
            options = engine.explore(_Workspace({"logFile": filename}, "http://www.target.com/b", '{"id": 1}'), 0)
            self.assertEqual((options["url"], options["method"], options["data"]), ("http://www.target.com/b", "PUT", '{"id": 1}'))

            _write('{"openapi": "3.0.0", "servers": [{"url": "http://www.target.com"}], "paths": {"/users/{id}": {"delete": {"parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}]}}}}')
            options = engine.explore(_Workspace({"openApiFile": filename}, "http://www.target.com:80/users/1"), 0)
            self.assertEqual((options["url"], options["method"]), ("http://www.target.com/users/1*", "DELETE"))
        finally:
            os.remove(filename)

        for dest in ("bulkFile", "logFile", "openApiFile"):                    # Note: file is not there anymore
            options = engine.explore(_Workspace({dest: filename}, "http://www.target.com/?id=1", "a=1"), 0)
            self.assertEqual((options["url"], options["data"], options.get(dest)), ("http://www.target.com/?id=1", "a=1", None))


class TestTerminalKeys(unittest.TestCase):
    @unittest.skipIf(tui.curses is None, "missing 'curses'")
    def test_explore_tenth_target(self):
        # Note: letter 'j' is used for scrolling too
        class _Workspace(object):
            multiple = True

            def model(self):
                return {"targets": [{"injections": [_]} for _ in range(10)]}

        explored = []
        instance = tui.Tui.__new__(tui.Tui)
        instance.resetWork()
        for key in "aj":
            instance.workspace = _Workspace()
            instance.engine = type("Engine", (), {"explore": lambda self, workspace, index: explored.append(index)})()
            instance.keyFindings("char", key)
        self.assertEqual(explored, [0, 9])

    @unittest.skipIf(tui.curses is None, "missing 'curses'")
    def test_hints_fit_the_terminal(self):
        class _Hints(tui.Tui):
            def __init__(self, **values):
                self.__dict__.update(values)

            scan = lambda self: type("Job", (), {"status": "done", "ended": 1})()

        engine = type("Engine", (), {"workspaces": [1, 2]})()
        workspace = type("Workspace", (), {"model": lambda self: {"sql": True, "targets": [{"injections": [1]}]}, "options": {}})()
        for values in ({"screen": "new"}, {"screen": "options"}, {"screen": "work", "tab": 0}, {"screen": "work", "tab": 1, "focus": "grid"}, {"screen": "work", "tab": 1, "focus": "tree"}, {"screen": "work", "tab": 2}, {"screen": "work", "tab": 3}):
            hints = _Hints(engine=engine, workspace=workspace, **values).hints(False)
            self.assertLessEqual(len(re.sub(r"  Up/Down scroll\Z", "", hints)), 78, hints)

    @unittest.skipIf(tui.curses is None, "missing 'curses'")
    def test_scan_again(self):
        for injections, stopped, expected in (([{}], False, {"level": 1, "flushSession": True}), ([], False, {"level": 3, "risk": 2}), ([{}], True, {"level": 1})):
            scans = []
            job = type("Job", (), {"ended": 1, "stopped": stopped, "status": "stopped" if stopped else "done"})()
            instance = tui.Tui.__new__(tui.Tui)
            instance.resetWork()
            instance.workspace = type("Workspace", (), {"multiple": False, "jobs": [job], "options": {"level": 1}, "model": lambda self: {"targets": [{"injections": injections}], "looks": [{"engine": "sql"}, {"engine": "ldap"}], "hints": [], "sql": False}})()
            instance.engine = type("Engine", (), {"scan": lambda self, options, looks=None: scans.append((options, looks))})()
            instance.keyFindings("char", "r")
            self.assertEqual(scans, [(expected, ["sql", "ldap"])])

    @unittest.skipIf(tui.curses is None, "missing 'curses'")
    def test_option_value_is_taken_as_typed(self):
        instance = tui.Tui.__new__(tui.Tui)
        instance.resetNew()
        instance.optionsFilter, instance.optionsIndex = tui.Field(), 0
        instance.engine = type("Engine", (), {"command": lambda self, options: None, "groups": [{"title": "Injection", "options": [{"dest": "suffix", "flag": "--suffix", "label": "--suffix", "help": "", "type": "string", "default": None}]}]})()
        for value in (" -- ", "') "):
            instance.keyOptions("char", "\n")
            instance.keyPrompt("char", "\x15")
            instance.keyPrompt("paste", "%s\n" % value)
            instance.keyPrompt("char", "\n")
            self.assertEqual(instance.options()["suffix"], value)

        # Note: zero used to be presented as an empty value, hence lost on confirmation
        self.assertEqual(tui.Field(0).value, "0")
        self.assertEqual(tui.Field(None).value, "")

    @unittest.skipIf(tui.curses is None, "missing 'curses'")
    def test_new_scan_presets_match_options(self):
        instance = tui.Tui.__new__(tui.Tui)
        instance.resetNew("sqlmap -u http://t/?id=1 --level=3 --risk=2 --threads=8")
        instance.engine = _Engine()
        instance.parse()
        self.assertEqual((instance.options().get("level"), instance.options().get("risk"), instance.options().get("threads")), (3, 2, 8))
        rows = dict((label, (value, hint, action)) for label, value, hint, action in instance.rowsNew())
        self.assertIn("Deep", rows["Thoroughness"][0])
        self.assertIn("Custom", rows["Speed"][0])

        rows["Thoroughness"][2](1)      # Everything
        self.assertEqual((instance.options().get("level"), instance.options().get("risk")), (5, 3))
        rows = dict((label, (value, hint, action)) for label, value, hint, action in instance.rowsNew())
        rows["Thoroughness"][2](1)      # Quick
        self.assertEqual((instance.options().get("level", 1), instance.options().get("risk", 1)), (1, 1))
        rows = dict((label, (value, hint, action)) for label, value, hint, action in instance.rowsNew())
        self.assertIn("Quick", rows["Thoroughness"][0])

        rows["Speed"][2](1)             # Normal
        self.assertEqual(instance.options().get("threads"), 4)
        rows = dict((label, (value, hint, action)) for label, value, hint, action in instance.rowsNew())
        rows["Speed"][2](-1)            # Gentle
        self.assertEqual(instance.options().get("threads", 1), 1)
        rows = dict((label, (value, hint, action)) for label, value, hint, action in instance.rowsNew())
        self.assertIn("Gentle", rows["Speed"][0])

        # Note: presets of a replaced target must not stay behind
        instance.resetNew("sqlmap -u http://t/?id=1 --level=3 --risk=2")
        instance.parse()
        instance.target.value = "http://t/?id=1"
        instance.parse()
        self.assertEqual(instance.options().get("level"), None)

    @unittest.skipIf(tui.curses is None, "missing 'curses'")
    def test_tree_count_uses_selected_table(self):
        calls = []

        class _Workspace(object):
            multiple = False

            def model(self):
                return {"targets": [{"injections": [{}]}], "dbs": ["shop"], "tables": {"shop": {"users": {"count": None, "columns": {}, "loaded": 0}}}}

            def action(self, *args, **kwargs):
                calls.append((args, kwargs))

            def rows(self, *args, **kwargs):
                return None

        instance = tui.Tui.__new__(tui.Tui)
        instance.resetWork()
        instance.workspace = _Workspace()
        instance.open = {"shop"}
        instance.node = 1
        self.assertTrue(instance.keyData("char", "c"))
        self.assertEqual(calls, [(("count",), {"db": "shop", "table": "users"})])

    @unittest.skipIf(tui.curses is None, "missing 'curses'")
    def test_keys_are_ignored_in_too_small_terminal(self):
        pressed = []
        instance = tui.Tui.__new__(tui.Tui)
        instance.prompt, instance.screen, instance.quit = None, "work", False
        instance.keyWork = lambda kind, key: pressed.append(key)
        for size in ((tui.MIN_HEIGHT - 1, 80), (24, tui.MIN_WIDTH - 1), (24, 80)):
            instance.stdscr = type("Screen", (), {"getmaxyx": lambda self: size})()
            instance.handle("key", tui.curses.KEY_UP)
        self.assertEqual(pressed, [tui.curses.KEY_UP])
        instance.stdscr = type("Screen", (), {"getmaxyx": lambda self: (1, 1)})()
        instance.handle("key", tui.curses.KEY_F10)
        self.assertTrue(instance.quit)

    @unittest.skipIf(tui.curses is None, "missing 'curses'")
    def test_terminal_without_cursor_hiding(self):
        class _Screen(object):
            keypad = timeout = lambda self, value: None

        class _Tui(tui.Tui):
            initColors = lambda self: None

        def _failing(visibility):
            raise tui.curses.error("curs_set() returned ERR")

        saved = tui.curses.curs_set
        try:
            tui.curses.curs_set = _failing
            self.assertEqual(_Tui(_Screen(), None).screen, "new")
        finally:
            tui.curses.curs_set = saved


class _Engine(object):
    groups, workspaces, pasted = [], [], ""

    def parse(self, text, extra=None):
        return ui.parseTarget(text)


class TestServer(unittest.TestCase):
    def setUp(self):
        self.tokens = gui.Tokens()
        self.server = gui.createServer(gui.createApp(_Engine(), self.tokens), 0)
        thread = threading.Thread(target=self.server.serve_forever)
        thread.daemon = True
        thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _request(self, path, body=None, token=None, host="127.0.0.1"):
        connection = _http_client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        try:
            headers = {"Content-Type": "application/json", "Host": host}
            if token:
                headers["X-Token"] = token
            connection.request("GET" if body is None else "POST", path, None if body is None else json.dumps(body), headers)
            response = connection.getresponse()
            return response.status, response.read().decode("utf-8"), dict((key.lower(), value) for key, value in response.getheaders())
        finally:
            connection.close()

    def test_static(self):
        for path in gui.STATIC_FILES:
            status, content, headers = self._request(path)
            self.assertEqual(status, 200)
            self.assertIn("default-src 'none'", headers["content-security-policy"])
        self.assertEqual(self._request("/../gui.js")[0], 404)

    def test_authentication(self):
        body = {"text": "http://www.target.com/?id=1"}
        self.assertEqual(self._request("/api/parse", body)[0], 401)
        self.assertEqual(self._request("/api/parse", body, "foobar")[0], 401)
        self.assertEqual(self._request("/api/login", {"token": "foobar"})[0], 400)

        single = self.tokens.single
        status, content, _ = self._request("/api/login", {"token": single})
        self.assertEqual(status, 200)
        self.assertEqual(self._request("/api/login", {"token": single})[0], 400)    # Note: usable only once
        self.assertEqual(self._request("/api/login", {"token": self.tokens.reusable})[0], 200)

        token = json.loads(content)["token"]
        self.assertEqual(self._request("/api/parse", body, token)[0], 200)
        self.assertEqual(self._request("/api/parse", {"text": "foobar"}, token)[0], 400)
        self.assertEqual(self._request("/api/parse", {"text": "POST /?id=1 HTTP/1.1\nHost: www.target.com\n\na=%s" % ("x" * 200000)}, token)[0], 200)

    def test_assessment(self):
        self.assertEqual(self._request("/api/assessment", {})[0], 401)
        self.assertEqual(self._request("/api/assessment", {}, self.tokens.session)[0], 400)

    def test_escaped_bytes_do_not_break_response(self):
        url = "http://www.target.com/?id=C:\\x64\\x22"
        status, content, _ = self._request("/api/parse", {"text": url}, self.tokens.session)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(content)["options"]["url"], url)

    def test_foreign_connection(self):
        self.assertIsNone(self.tokens.login(self.tokens.single, False))
        self.assertIsNotNone(self.tokens.single)                            # Note: must not be spent by others
        if sys.platform.startswith("linux"):
            self.assertFalse(gui.isOwnConnection("1", self.server.server_port))
            self.assertFalse(gui.isOwnConnection(None, None))

    def test_foreign_host(self):
        self.assertEqual(self._request("/", host="www.attacker.com")[0], 403)
        self.assertEqual(self._request("/api/parse", {}, self.tokens.session, "www.attacker.com")[0], 403)


if __name__ == "__main__":
    unittest.main()
