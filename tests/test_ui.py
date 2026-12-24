#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Common core of the user interfaces (lib/utils/ui.py), along with the web server used by the --gui
(lib/utils/gui.py). Parser-introspection helpers are exercised with BOTH backends (argparse natively,
optparse via a lightweight stand-in).
"""

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.core.common import getSafeExString
from lib.core.settings import CONSOLE_LOG_LEVEL
from lib.utils import gui
from lib.utils import tui
from lib.utils import ui
from thirdparty.six.moves import http_client as _http_client


class TestTerminalResize(unittest.TestCase):
    @unittest.skipIf(tui.curses is None or not hasattr(signal, "SIGWINCH"), "missing 'curses' or SIGWINCH")
    def test_ncurses_follows_the_terminal(self):
        # Note: ncurses ignores resizing in case of another signal handler and/or size in the environment (both are left by module readline)
        state = []
        wrapper, engine, stdout = tui.curses.wrapper, tui.Engine, sys.stdout
        handler = signal.signal(signal.SIGWINCH, lambda *_: None)
        os.putenv("LINES", "7")
        os.putenv("COLUMNS", "7")

        try:
            tui.Engine = lambda parser: type("Engine", (), {"close": lambda self: None})()
            tui.curses.wrapper = lambda _: state.extend((signal.getsignal(signal.SIGWINCH), subprocess.check_output(["sh", "-c", "env"])))
            sys.stdout = open(os.devnull, "w")
            tui.runTui(None)
        finally:
            sys.stdout.close()
            tui.curses.wrapper, tui.Engine, sys.stdout = wrapper, engine, stdout
            signal.signal(signal.SIGWINCH, handler)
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

    def test_int_type_and_choices(self):
        opts = ui._groupOptions(self.group)
        by_dest = dict((ui._optDest(o), o) for o in opts)
        level = by_dest["level"]
        self.assertEqual(ui._optValueType(level), "int")
        self.assertEqual(ui._optChoices(level), [1, 2, 3])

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
        filename = result["options"]["requestFile"]
        try:
            with open(filename) as f:
                self.assertIn("\n\n1\n--X--", f.read())
        finally:
            os.remove(filename)

    def test_curl(self):
        result = ui.parseTarget("curl 'https://www.target.com/api' \\\n  -XPUT -H 'Cookie: a=1' -b 'b=2' --data-raw $'{\"a\":\"it\\'s \\u0021\"}' --compressed -o /dev/null")
        self.assertEqual(result["options"], {"url": "https://www.target.com/api", "method": "PUT", "cookie": "a=1; b=2", "data": '{"a":"it\'s !"}'})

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
        self.assertEqual(result["ignored"], ["osShell"])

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
        self.assertRaises(ui.UIException, ui.parseTarget, "http://t/\n[Target]\nurl = http://t/\n[Request]\nevalCode = 1")

    def test_local_code(self):
        self.assertEqual(ui.parseTarget("sqlmap.py -u http://t/?id=1 --eval=id=2 --tamper=/tmp/foo.py")["local"], ["--eval", "--tamper"])
        self.assertEqual(ui.parseTarget("sqlmap.py -u http://t/?id=1 --tamper=between")["local"], [])

    def test_extra_options(self):
        # Note: e.g. body of a previously scanned target
        result = ui.parseTarget("http://t/", None, {"data": "id=1", "cookie": "a=b"})
        self.assertEqual((result["method"], result["parameters"], result["options"]), ("POST", [{"place": "POST", "name": "id"}], {"url": "http://t/"}))

    def test_invalid(self):
        for text in ("", "foobar", "sqlmap -u", "sqlmap --no-such-option", "curl 'http://www.target.com"):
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
    status, ended = "done", 1

    def __init__(self, kind, data, log=None, **values):
        self.jobid, self.label, self.kind, self.values = kind, kind, kind, values
        self._data = [{"type_name": name, "status": 1, "value": value} for name, value in data]
        self._log = [{"level": level, "message": message} for level, message in log or []]

    def data(self):
        return self._data

    def log(self, last=0, limit=0):
        return self._log


class TestModel(unittest.TestCase):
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


    def test_audit(self):
        log = [("INFO", "testing for SQL injection on GET parameter 'a'"), ("WARNING", "GET parameter 'a' does not seem to be injectable"), ("INFO", "skipping GET parameter 'b'"),
               ("INFO", "testing for SQL injection on (custom) POST parameter 'JSON c'"), ("INFO", "testing for SQL injection on parameter 'User-Agent'"), ("INFO", "skipping previously processed GET parameter 'a'")]
        model, _ = ui.buildModel([_Job("scan", [], log, url="http://t/?a=1&b=2&d=3")])
        self.assertEqual([(_["place"], _["name"], _["status"]) for _ in model["audit"]], [("GET", "a", "clean"), ("GET", "b", "skipped"), ("(custom) POST", "JSON c", "incomplete"), ("User-Agent", "User-Agent", "incomplete"), ("GET", "d", "untested")])

        injections = ("TECHNIQUES", [{"place": "GET", "parameter": "a", "data": []}])
        model, _ = ui.buildModel([_Job("scan", [injections], log[:1], url="http://t/?a=1")])
        self.assertEqual(model["audit"], [{"place": "GET", "name": "a", "status": "injectable"}])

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

    def test_proof(self):
        for header, verdict, proven in (("proved exploitation of the following injection point(s)", "**PROVEN** - x", True), ("could NOT prove exploitation of the reported injection point(s)", "**NOT PROVEN** - x", False)):
            model, _ = ui.buildModel([_Job("proof", [], [(CONSOLE_LOG_LEVEL, "sqlmap %s:\n---\n## Parameter `id` (GET)\n\n%s\n---" % (header, verdict))])])
            self.assertEqual(model["proof"], {"text": "# sqlmap %s\n\n## Parameter `id` (GET)\n\n%s" % (header, verdict), "proven": proven})


class TestWorkspace(unittest.TestCase):
    def _workspace(self, **options):
        class _Directory(object):
            directory = "/tmp"
        return ui.Workspace(_Directory(), options)

    def test_base_options(self):
        workspace = self._workspace(url="http://t/?id=1", cookie="a=b", getDbs=True, flushSession=True, proof=True, trafficFile="t.txt", harFile="t.har")
        self.assertEqual(workspace.baseOptions(), {"url": "http://t/?id=1", "cookie": "a=b"})

    def test_search_does_not_dump(self):
        workspace = self._workspace(url="http://t/?id=1", answers="foo=Y")
        workspace.add = lambda kind, label, options: options
        self.assertEqual(workspace.action("search", value="password")["answers"], "foo=Y,do you want to dump found=N")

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
        for template in ("## %s", "- %s", "**%s**", "`%s`", "| %s |\n| --- |\n| %s |", "```http\n%s\n```", "```http\n%s", "`%s", "| %s"):
            self.assertNotIn("<script", ui.renderMarkdown(template.replace("%s", evil)))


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


class TestExplore(unittest.TestCase):
    def test_target_from_request_log(self):
        # method, headers, cookie and JSON body of such target are available only inside of the log
        class _Workspace(object):
            def __init__(self, options, url):
                self.options, self.url = options, url

            def baseOptions(self):
                return self.options

            def model(self):
                return {"targets": [{"url": self.url, "data": None}]}

        engine = ui.Engine.__new__(ui.Engine)
        engine.scan = lambda options: options

        options = engine.explore(_Workspace({"logFile": "burp.log", "level": 2}, "http://www.target.com:80/a.php?id=1"), 0)
        self.assertEqual((options["logFile"], options["level"], options.get("url")), ("burp.log", 2, None))
        for url, expected in (("http://www.target.com:80/a.php?id=1", True), ("http://www.target.com/a.php?id=1", True), ("http://www.target.com/a.php?id=10", False), ("http://www.target.com/b.php?id=1", False)):
            self.assertEqual(re.search(options["scope"], url) is not None, expected, msg=url)

        options = engine.explore(_Workspace({"bulkFile": "urls.txt"}, "http://www.target.com/?id=1"), 0)
        self.assertEqual((options["url"], options.get("bulkFile")), ("http://www.target.com/?id=1", None))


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
    groups, workspaces = [], []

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
