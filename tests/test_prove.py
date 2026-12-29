#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Controls used by the switch '--proof' (lib/utils/prove.py): a claim must be backed by requests that were
really sent, and must not be made if the control fails.
"""

import os
import re
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
from _testutils import reset_dbms
from _testutils import set_dbms
bootstrap()

from lib.core.agent import agent
from lib.core.common import getCurrentThreadData
from lib.core.common import setTechnique
from lib.core.convert import htmlEscape
from lib.core.data import conf
from lib.core.data import kb
from lib.core.datatype import AttribDict
from lib.core.datatype import InjectionDict
from lib.core.enums import PAYLOAD
from lib.core.enums import PLACE
from lib.request import inject
from lib.request.connect import Connect
from lib.utils import prove
from lib.utils.ui import renderMarkdown


class TestProve(unittest.TestCase):
    def setUp(self):
        self.getValue, self.injection = inject.getValue, kb.injection
        self.threadData = getCurrentThreadData()
        self.lastRequestMsg = self.threadData.lastRequestMsg
        kb.injection = InjectionDict()
        kb.injection.place, kb.injection.parameter = PLACE.GET, "id"
        kb.injection.conf.update(dict((_, None) for _ in ("string", "notString", "code", "titles")))
        kb.injection.data[PAYLOAD.TECHNIQUE.BOOLEAN] = AttribDict()

    def tearDown(self):
        inject.getValue, kb.injection = self.getValue, self.injection
        self.threadData.lastRequestMsg = self.lastRequestMsg

    def _oracle(self, answers):
        calls = []

        def _(expression, **kwargs):
            calls.append(kwargs)
            left, right = expression.split("=")
            return answers.pop(0) if answers else left == right

        inject.getValue = _
        return calls

    def test_boolean_control(self):
        calls = self._oracle([])
        lines, holds, _ = prove._booleanControl(kb.injection)
        self.assertTrue(holds)
        self.assertIn("5/5", lines[0])
        self.assertEqual(len(calls), 2 * prove.PROVE_REPETITIONS)
        self.assertTrue(all(_["resumeValue"] is False for _ in calls))      # Note: otherwise answers would come from the session

    def test_unstable_boolean_control(self):
        for answers in ([True, True], [False], [True, None]):
            self._oracle(answers)
            lines, holds, _ = prove._booleanControl(kb.injection)
            self.assertFalse(holds)
            self.assertIn("not counted as a proof", lines[-1])

    def test_exchange_quotes_payload(self):
        for place, parameter, message, expected in (
            (PLACE.GET, "id", "GET /?id=1%20AND%201=1 HTTP/1.1\r\nHost: t", ["GET /?id=1 AND 1=1 HTTP/1.1"]),
            (PLACE.POST, "id", "POST / HTTP/1.1\r\nHost: t\r\n\r\nid=1%20AND%201=1", ["POST / HTTP/1.1", "id=1 AND 1=1"]),
            (PLACE.COOKIE, "id", "GET / HTTP/1.1\r\nHost: t\r\nCookie: id=1%20AND%201=1", ["GET / HTTP/1.1", "Cookie: id=1 AND 1=1"]),
            (PLACE.CUSTOM_HEADER, "X-Id #1*", "GET / HTTP/1.1\r\nHost: t\r\nX-Id: 1 AND 1=1", ["GET / HTTP/1.1", "X-Id: 1 AND 1=1"]),
        ):
            kb.injection.place, kb.injection.parameter = place, parameter
            self.threadData.lastRequestMsg = "HTTP request [#1]:\r\n%s" % message
            self.assertEqual(prove._exchange()[0], expected)

    def test_exchange_is_the_sent_request(self):
        # quoted request has to be the one that was sent: e.g. '#' and newline are a part of the payload, while '+' is not a space outside of the URL encoded parts
        saved = kb.postHint, kb.postUrlEncode
        try:
            for place, parameter, hint, message, expected in (
                (PLACE.GET, "id", None, "GET /?id=1%23x%0AAND%201=CHAR(49)%2B0&z=a%26b HTTP/1.1\r\nHost: t", ["GET /?id=1%23x%0AAND 1=CHAR(49)%2B0&z=a%26b HTTP/1.1"]),
                (PLACE.CUSTOM_POST, "JSON id", "JSON", "POST / HTTP/1.1\r\nHost: t\r\n\r\n{\"id\": \"1 AND CHAR(49)+0 LIKE '%31'\"}", ["POST / HTTP/1.1", "{\"id\": \"1 AND CHAR(49)+0 LIKE '%31'\"}"]),
                (PLACE.USER_AGENT, "User-Agent", None, "GET / HTTP/1.1\r\nHost: t\r\nUser-Agent: x' AND CHAR(49)+'%31'='1", ["GET / HTTP/1.1", "User-Agent: x' AND CHAR(49)+'%31'='1"]),
            ):
                kb.injection.place, kb.injection.parameter = place, parameter
                kb.postHint, kb.postUrlEncode = hint, True
                self.threadData.lastRequestMsg = "HTTP request [#1]:\r\n%s" % message
                self.assertEqual(prove._exchange()[0], expected)
        finally:
            kb.postHint, kb.postUrlEncode = saved

    def test_datum_in_chunks(self):
        # Note: the last request returns only the last chunk, hence it must not be presented as the one returning the whole value
        saved = prove._datumQuery, kb.get("requestCounter")
        self.threadData.lastRequestMsg = "HTTP request [#1]:\r\nGET /?id=1 HTTP/1.1\r\nHost: t"
        try:
            prove._datumQuery = lambda stype: ("VERSION()", "banner")
            for requests in (1, 3):
                def _getValue(*args, **kwargs):
                    kb.requestCounter += requests
                    return "8.0.33"

                kb.requestCounter = 0
                inject.getValue = _getValue
                content = "\n".join(prove._datum([PAYLOAD.TECHNIQUE.ERROR]))
                self.assertIn("GET /?id=1", content)
                self.assertEqual("More than one request" in content, requests > 1)
                self.assertEqual("| Requests |" in content, requests > 1)
        finally:
            prove._datumQuery, kb.requestCounter = saved

    def test_markdown_keeps_target_data_inert(self):
        self.assertEqual(prove._code("a``b|\n# c"), "```a``b| # c```")
        self.assertEqual(prove._fence(["```", "x"]), "````http\n```\nx\n````")
        for value in ("a|b", "a`b", "`", "**x**", "<b>x</b>", "x`|`y"):
            html = renderMarkdown(prove._table(["Value", "Other"], [[prove._code(value), "z"]]))
            self.assertIn("<td><code>%s</code></td><td>z</td>" % htmlEscape(value), html)
            html = renderMarkdown(prove._fence(["```", value, "# x"]))
            self.assertEqual(html, "<pre>```\n%s\n# x</pre>" % htmlEscape(value))

class TestProveFlow(unittest.TestCase):
    """
    The whole '--proof' against a simulated back-end. Techniques found in 'broken' don't get the injected SQL
    executed, hence they must not be a part of the proof
    """

    TECHNIQUES = (PAYLOAD.TECHNIQUE.BOOLEAN, PAYLOAD.TECHNIQUE.ERROR, PAYLOAD.TECHNIQUE.UNION, PAYLOAD.TECHNIQUE.STACKED, PAYLOAD.TECHNIQUE.TIME)

    def setUp(self):
        self.threadData = getCurrentThreadData()
        self.saved = [(kb, _, kb.get(_)) for _ in ("injection", "injections", "requestCounter", "identifiedWafs", "wafBypass", "tamperFunctions", "httpErrorCodes", "droppingRequests", "technique")]
        self.saved += [(conf, _, conf.get(_)) for _ in ("url", "method", "parameters", "paramDict", "outputPath", "timeSec", "string", "code", "tamper", "delay", "dumper", "prefix", "suffix")]
        self.saved += [(self.threadData, _, getattr(self.threadData, _)) for _ in ("lastRequestMsg", "lastPage", "lastCode", "lastQueryDuration", "technique")]
        self.saved += [(inject, "getValue", inject.getValue)]
        self.queryPage = Connect.__dict__["queryPage"]

        self.directory = tempfile.mkdtemp()
        self.output = []
        self.broken = set()
        self.payloads = []
        self.delay = lambda seconds: seconds
        self.normal = 0.1
        self.code = 200

        kb.injection = self.current = InjectionDict()
        kb.requestCounter = 0
        kb.identifiedWafs, kb.wafBypass, kb.tamperFunctions, kb.httpErrorCodes, kb.droppingRequests = [], None, [], {}, False
        conf.url, conf.method, conf.timeSec, conf.outputPath = "http://target/x", None, 5, self.directory
        conf.string, conf.code, conf.tamper, conf.delay, conf.prefix, conf.suffix = "drifted", None, None, None, None, None
        conf.parameters, conf.paramDict = {PLACE.GET: "id=1"}, {PLACE.GET: {"id": "1"}}
        conf.dumper = type("Dumper", (object,), {"string": lambda _, header, data: self.output.append((header, data))})()
        inject.getValue, Connect.queryPage = self._getValue, staticmethod(self._queryPage)
        set_dbms("MySQL")

    def tearDown(self):
        for obj, name, value in self.saved:
            setattr(obj, name, value)
        Connect.queryPage = self.queryPage
        shutil.rmtree(self.directory)
        reset_dbms()

    def _sent(self, duration=0.1):
        kb.requestCounter += 1
        self.threadData.lastRequestMsg = "HTTP request [#1]:\r\nGET /x?id=1 HTTP/1.1\r\nHost: target"
        self.threadData.lastPage, self.threadData.lastCode, self.threadData.lastQueryDuration = "x" * 42, self.code, duration

    def _getValue(self, expression, union=True, error=True, blind=True, time=True, expected=None, resumeValue=True, **kwargs):
        gates = {(True, False, False, False): (PAYLOAD.TECHNIQUE.UNION,), (False, True, False, False): (PAYLOAD.TECHNIQUE.ERROR,), (False, False, True, False): (PAYLOAD.TECHNIQUE.BOOLEAN,), (False, False, False, True): (PAYLOAD.TECHNIQUE.TIME, PAYLOAD.TECHNIQUE.STACKED)}
        technique = [_ for _ in gates[(union, error, blind, time)] if _ in kb.injection.data][0]
        setTechnique(technique)     # Note: same as the real one
        self.assertFalse(resumeValue)
        self.assertEqual(conf.string, "found")      # i.e. comparison has to be done as it was during the detection
        self._sent()

        if technique in self.broken:
            return self.answer
        match = re.search(r"\A(\d+)(?:\*(\d+))?(?:=(\d+))?\Z", expression)
        if match:
            result = int(match.group(1)) * int(match.group(2) or 1)
            return result == int(match.group(3)) if match.group(3) else str(result)
        return "8.0.33"

    def _queryPage(self, value=None, *args, **kwargs):
        value = agent.adjustLateValues(agent.removePayloadDelimiters(value)) if value else value
        match = re.search(r"SLEEP\((\d+)\)", value or "")
        self.payloads.append(value)
        technique = PAYLOAD.TECHNIQUE.STACKED if ';' in (value or "") else PAYLOAD.TECHNIQUE.TIME
        self._sent(self.normal + (self.delay(int(match.group(1))) if match and technique not in self.broken else 0))

    def _injection(self, *techniques):
        retVal = InjectionDict()
        retVal.place, retVal.parameter, retVal.prefix, retVal.suffix, retVal.clause = PLACE.GET, "id", "'", " AND 'a'='a", [1]
        retVal.conf.update(dict((_, None) for _ in ("notString", "regexp", "code", "textOnly", "titles")), string="found")
        for technique in techniques:
            vector, where, comment = {
                PAYLOAD.TECHNIQUE.BOOLEAN: ("OR [INFERENCE]", PAYLOAD.WHERE.NEGATIVE, ""),
                PAYLOAD.TECHNIQUE.TIME: ("AND [INFERENCE] AND SLEEP([SLEEPTIME])", PAYLOAD.WHERE.ORIGINAL, ""),
                PAYLOAD.TECHNIQUE.STACKED: (";SELECT IF(([INFERENCE]),SLEEP([SLEEPTIME]),1)", PAYLOAD.WHERE.ORIGINAL, "#"),
            }.get(technique, ("", PAYLOAD.WHERE.ORIGINAL, ""))
            retVal.data[technique] = AttribDict({"vector": vector, "where": where, "comment": comment, "title": "x"})
        return retVal

    def _prove(self, *injections):
        self.output, self.payloads = [], []
        kb.injections = list(injections)
        prove.proveExploitation()
        header, data = self.output[0]
        with open(os.path.join(self.directory, "proof.md")) as f:
            self.assertEqual(f.read(), "# %s\n\n%s\n" % (header, data))
        self.assertEqual(conf.string, "drifted")
        self.assertIs(kb.injection, self.current)
        return header, data

    def test_proven(self):
        header, data = self._prove(self._injection(*self.TECHNIQUES))
        self.assertEqual(header, "sqlmap proved exploitation of the following injection point(s)")
        self.assertIn("- Target: `http://target/x?id=1`", data)
        self.assertIn("- Back-end: MySQL", data)
        self.assertIn("**PROVEN** - the back-end executed injected SQL and returned the result", data)
        self.assertIn("- Confirmed by: UNION query, error-based, boolean-based blind, time-based blind, stacked queries\n", data)
        self.assertNotIn("Not confirmed", data)
        self.assertNotIn("FAIL", data)
        self.assertNotIn("### Protection", data)
        a, b, product = [int(_) for _ in re.search(r"`(\d+)\*(\d+)`[\s\S]+?\(`(\d+)`\)", data).groups()]
        self.assertEqual(a * b, product)
        self.assertIn("`%d` has to be confirmed as the result, and `%d` rejected" % (product, product + 1), data)
        self.assertTrue(re.search(r"\| UNION query +\| PASS +\| returned `%d` +\| 200 +\| 42 +\| 0.100s \|" % product, data))
        self.assertTrue(re.search(r"\| boolean-based blind +\| PASS +\| confirmed `%d` " % product, data))
        self.assertTrue(re.search(r"\| +\| +\| rejected `%d` " % (product + 1), data))
        self.assertTrue(re.search(r"\| back-end DBMS banner +\| `8.0.33` +\| UNION query ", data))
        self.assertIn("### Control: boolean differential", data)
        self.assertIn('only when TRUE', data)
        self.assertEqual(data.count("The response time follows the injected delay."), 2)
        self.assertIn("| injected delay of 10s | 10.10s", data)
        self.assertIn("- %d requests spent on this proof" % kb.requestCounter, data)

    def test_broken_technique(self):
        names = {PAYLOAD.TECHNIQUE.BOOLEAN: "boolean-based blind", PAYLOAD.TECHNIQUE.ERROR: "error-based", PAYLOAD.TECHNIQUE.UNION: "UNION query", PAYLOAD.TECHNIQUE.STACKED: "stacked queries", PAYLOAD.TECHNIQUE.TIME: "time-based blind"}
        for technique in self.TECHNIQUES:
            for answer in (None, True, False, "7"):
                self.broken, self.answer = set([technique]), answer
                others = [_ for _ in self.TECHNIQUES if _ != technique and not (technique == PAYLOAD.TECHNIQUE.TIME and _ == PAYLOAD.TECHNIQUE.STACKED)]
                header, data = self._prove(self._injection(technique, *others))
                self.assertIn("**PROVEN**", data)
                self.assertIn("- Not confirmed by: %s\n" % names[technique], data)

                header, data = self._prove(self._injection(technique))
                self.assertEqual(header, "sqlmap could NOT prove exploitation of the reported injection point(s)")
                self.assertIn("**NOT PROVEN**", data)
                self.assertNotIn("Confirmed by", data)
                self.assertNotIn("PASS", data)
                self.assertNotIn("### Data read", data)

        # challenge passes, while the control does not
        def unstable(expression, **kwargs):
            self.broken = set([PAYLOAD.TECHNIQUE.BOOLEAN] if '*' not in expression else [])
            return self._getValue(expression, **kwargs)

        inject.getValue, self.answer = unstable, True
        header, data = self._prove(self._injection(PAYLOAD.TECHNIQUE.BOOLEAN))
        self.assertIn("PASS", data)
        self.assertIn("**NOT PROVEN**", data)
        inject.getValue = self._getValue

        # one of two
        self.broken = set([PAYLOAD.TECHNIQUE.ERROR])
        header, data = self._prove(self._injection(PAYLOAD.TECHNIQUE.ERROR), self._injection(PAYLOAD.TECHNIQUE.BOOLEAN))
        self.assertEqual(header, "sqlmap proved exploitation of 1 of 2 reported injection point(s)")
        self.assertIn("**PROVEN** - the back-end executed injected SQL and its outcome could be told from the responses", data)
        self.assertTrue(re.search(r"\| back-end DBMS banner \(first 12 characters\) \| `8.0.33` \| boolean-based blind \| 1 ", data))

        def error(*args, **kwargs):
            raise ValueError("a|b")

        inject.getValue = error
        for technique in (PAYLOAD.TECHNIQUE.UNION, PAYLOAD.TECHNIQUE.ERROR):
            self.assertIn("**NOT PROVEN**", self._prove(self._injection(technique))[1])

        # parameters of the target
        inject.getValue, self.broken = self._getValue, set()
        conf.url, conf.method, conf.parameters = "http://target/x?id=1", "PUT", {PLACE.GET: "id=1", PLACE.POST: "a=1"}
        header, data = self._prove(self._injection(PAYLOAD.TECHNIQUE.UNION))
        self.assertIn("- Target: `http://target/x?id=1`\n- Data: `a=1`\n", data)
        self.assertIn("## Parameter `id` (PUT)", data)
        self.assertIn("#### Request (UNION query)\n\n```http\nGET /x?id=1 HTTP/1.1\n```", data)

        # nothing to prove
        self.output, kb.injections = [], [InjectionDict()]
        prove.proveExploitation()
        self.assertEqual(self.output, [])

    def test_boolean_artifact(self):
        for name, value, expected in (("notString", "nope", "contains `nope` only when FALSE."), ("code", 200, "the HTTP status code."), ("titles", True, "the page title."), ("regexp", None, "similarity to the original response.")):
            injection = self._injection(PAYLOAD.TECHNIQUE.BOOLEAN)
            conf.string = "found"
            injection.conf.string = None
            injection.conf[name] = value
            kb.injection = injection
            content, holds, blocked = prove._booleanControl(injection)
            self.assertTrue(holds)
            self.assertFalse(blocked)
            self.assertIn(expected, content[-1])

    def test_blocked(self):
        # Note: an HTTP error as an answer to TRUE conditions could be a product of a protection
        self.broken, self.answer = set([PAYLOAD.TECHNIQUE.BOOLEAN]), None
        for code, expected in ((200, False), (403, True)):
            injection = self._injection(PAYLOAD.TECHNIQUE.BOOLEAN)
            self.code = injection.conf.code = code
            _, data = self._prove(injection)
            self.assertEqual("could be a block instead of a database answer" in data, expected)
            self.assertEqual("A protection could be interfering" in data, expected)
            self.assertEqual("This can be a false positive" in data, not expected)

    def test_time_control(self):
        holds = lambda: prove._timeControl(kb.injection, PAYLOAD.TECHNIQUE.TIME)[1]
        conf.string = "found"
        kb.injection = self._injection(PAYLOAD.TECHNIQUE.TIME)
        for normal, delay, expected in (
            (0.1, lambda seconds: seconds, True),
            (3, lambda seconds: seconds, True),             # slow application
            (0.1, lambda seconds: 3 * seconds, True),       # e.g. evaluated for each of the rows
            (0.1, lambda seconds: seconds * 0.95, True),    # e.g. timer resolution
            (0.1, lambda seconds: 0, False),
            (0.1, lambda seconds: 10, False),               # always slow
            (0.1, lambda seconds: min(seconds, 5), False),  # e.g. timeout
            (0.1, lambda seconds: seconds / 2.0, False),
            (0.1, lambda seconds: 10 if seconds == 5 else seconds, False),
            (0.1, lambda seconds: 10 if seconds == 10 else 0, False),
        ):
            self.normal, self.delay = normal, delay
            self.assertEqual(holds(), expected, (normal, delay(0), delay(5), delay(10)))
            self.assertEqual(conf.timeSec, 5)

        def error(seconds):
            raise ValueError

        self.delay = error
        self.assertFalse(holds())

        # delay which can't be set (e.g. heavy query): conditions are being repeated
        self.payloads = []
        kb.injection.data[PAYLOAD.TECHNIQUE.TIME].update(vector="AND [RANDNUM]=(CASE WHEN ([INFERENCE]) THEN HEAVY([SLEEPTIME]00000000) ELSE [RANDNUM] END)", title="SQLite > 2.0 AND time-based blind (heavy query)")
        content, result = prove._timeControl(kb.injection, PAYLOAD.TECHNIQUE.TIME)
        self.assertTrue(result)
        self.assertIn("| TRUE condition  | 0.10s, 0.10s, 0.10s |", content[0])
        self.assertEqual(self.payloads, [None] * 3)
        self.broken = set([PAYLOAD.TECHNIQUE.TIME])
        for self.answer in (True, False, None):
            self.assertFalse(holds())

    def test_time_control_uses_its_own_technique(self):
        # Note: technique used prior to it (e.g. OR-based boolean) has a different comment and/or placement of the payload
        self._prove(self._injection(*self.TECHNIQUES))
        payloads = [_ for _ in self.payloads if _]
        n = re.search(r"(\d+)=\1", payloads[0]).group(1)
        expected = ["id=1' AND %s=%s AND SLEEP(%d) AND 'a'='a" % (n, n, _) for _ in (0, 5, 10)]
        n = re.search(r"(\d+)=\1", payloads[-1]).group(1)
        expected += ["id=1';SELECT IF((%s=%s),SLEEP(%d),1)#" % (n, n, _) for _ in (0, 5, 10)]
        self.assertEqual(payloads, expected)

    def test_time_control_restores_previous_technique(self):
        original = self.threadData.technique
        try:
            setTechnique(PAYLOAD.TECHNIQUE.UNION)
            kb.injection = self._injection(PAYLOAD.TECHNIQUE.TIME, PAYLOAD.TECHNIQUE.STACKED)
            for technique in (PAYLOAD.TECHNIQUE.TIME, PAYLOAD.TECHNIQUE.STACKED):
                prove._timeControl(kb.injection, technique)
                self.assertEqual(self.threadData.technique, PAYLOAD.TECHNIQUE.UNION)
        finally:
            setTechnique(original)

    def test_datum_query(self):
        self.assertEqual(prove._datumQuery(PAYLOAD.TECHNIQUE.UNION), ("VERSION()", "back-end DBMS banner"))
        self.assertEqual(prove._datumQuery(PAYLOAD.TECHNIQUE.TIME), ("MID((VERSION()),1,12)", "back-end DBMS banner (first 12 characters)"))
        set_dbms("SQLite")
        self.assertEqual(prove._datumQuery(PAYLOAD.TECHNIQUE.UNION), ("SELECT SQLITE_VERSION()", "back-end DBMS banner"))
        set_dbms("Microsoft Access")
        self.assertEqual(prove._datumQuery(PAYLOAD.TECHNIQUE.UNION), (None, None))

    def test_evasion(self):
        self.assertEqual(prove._evasion(), [])
        kb.wafBypass = False
        self.assertEqual(prove._evasion(), ["protection detected in front of the application (not fingerprinted)"])
        kb.wafBypass, kb.identifiedWafs, kb.httpErrorCodes, kb.droppingRequests, conf.delay = True, ["b", "a"], {403: 7, 500: 9, 429: 1}, True, 0.5
        kb.tamperFunctions = [type("tamper", (object,), {"__name__": "tamper.space2comment"})()]
        self.assertEqual(prove._evasion(), [
            "protection identified: `a, b`",
            "automatic bypass applied: non-scanner User-Agent and browser-like headers",
            "tamper scripts in effect: `space2comment`",
            "responses refused by the protection during the run: 403 x7, 429 x1",
            "the target dropped or reset requests during the scan (retried)",
            "requests were delayed by 0.50s each"])
        self.assertIn("### Protection\n\n- protection identified: `a, b`", self._prove(self._injection(PAYLOAD.TECHNIQUE.UNION))[1])

        self.broken, self.answer = set([PAYLOAD.TECHNIQUE.ERROR]), None
        self.assertIn("A protection could be interfering", self._prove(self._injection(PAYLOAD.TECHNIQUE.ERROR))[1])


if __name__ == "__main__":
    unittest.main()
