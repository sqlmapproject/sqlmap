#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Controls used by the switch '--proof' (lib/utils/prove.py): a claim must be backed by requests that were
really sent, and must not be made if the control fails.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.core.common import getCurrentThreadData
from lib.core.convert import htmlEscape
from lib.core.data import kb
from lib.core.datatype import AttribDict
from lib.core.datatype import InjectionDict
from lib.core.enums import PAYLOAD
from lib.core.enums import PLACE
from lib.request import inject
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


if __name__ == "__main__":
    unittest.main()
