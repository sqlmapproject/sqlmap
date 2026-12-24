#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Detection phase (lib/controller/checks.py) being run as a whole (i.e. real payloads, boundaries and
comparison engine) against a small SQLite-backed "web application" replacing the HTTP layer.
"""

import os
import random
import re
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, reset_dbms
bootstrap()

import lib.controller.checks as checks
from lib.core.agent import agent
from lib.core.common import getCurrentThreadData
from lib.core.common import removeReflectiveValues
from lib.core.convert import getUnicode
from lib.core.data import conf, kb
from lib.core.enums import PAYLOAD, PLACE
from lib.core.option import _setKnowledgeBaseAttributes
from lib.parse.html import htmlParser
from lib.parse.payloads import loadBoundaries, loadPayloads
from lib.request.comparison import comparison
from lib.request.connect import Connect

FILLER = " ".join("word%d lorem ipsum" % _ for _ in range(100))
PAGE = "<html><head><title>Shop</title></head><body><p>%s</p>%%s</body></html>" % FILLER


class _Headers(dict):
    headers = []


class TestDetection(unittest.TestCase):
    def setUp(self):
        self._conf, self._kb, self._queryPage = dict(conf), dict(kb), Connect.__dict__["queryPage"]
        _setKnowledgeBaseAttributes()
        kb.wizardMode = True
        conf.batch, conf.hashDB, conf.level, conf.risk = True, None, 1, 1
        conf.technique = [PAYLOAD.TECHNIQUE.BOOLEAN, PAYLOAD.TECHNIQUE.ERROR, PAYLOAD.TECHNIQUE.UNION]
        conf.tests, conf.boundaries = [], []
        loadPayloads()
        loadBoundaries()

        self.requests = []
        self.db = sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE users(id INTEGER, name TEXT)")
        self.db.execute("INSERT INTO users VALUES (1, 'luther')")

    def tearDown(self):
        Connect.queryPage = self._queryPage
        self.db.close()
        for target, saved in ((conf, self._conf), (kb, self._kb)):
            target.clear()
            target.update(saved)
        getCurrentThreadData().reset()
        reset_dbms()

    def _detect(self, value, query, render):
        """
        Returns the found injection, where render(rows, error) returns page and HTTP code
        """

        def queryPage(value=None, place=None, content=False, getRatioValue=False, timeBasedCompare=False, **kwargs):
            threadData = getCurrentThreadData()
            threadData.lastRequestUID += 1
            value = agent.adjustLateValues(agent.removePayloadDelimiters(value or conf.parameters[PLACE.GET])).split('=', 1)[1]
            self.requests.append(value)

            rows, error = [], None
            try:
                rows = self.db.execute(query % value).fetchall()
            except (sqlite3.Error, sqlite3.Warning) as ex:
                error = str(ex)

            page, code = render(rows, error)
            page = getUnicode(page)
            threadData.lastPage, threadData.lastCode = page, code
            threadData.lastHTTPError = (threadData.lastRequestUID, code, "") if code >= 400 else None
            htmlParser(page)

            if timeBasedCompare:
                return False

            return (page, _Headers(), code) if content else comparison(page, _Headers(), code, getRatioValue)

        Connect.queryPage = staticmethod(queryPage)
        conf.url, conf.parameters, conf.paramDict = "http://test.invalid/?id=%s" % value, {PLACE.GET: "id=%s" % value}, {PLACE.GET: {"id": value}}

        kb.originalPage, _, kb.originalCode = queryPage(content=True)
        kb.pageTemplate, kb.errorIsNone = kb.originalPage, True
        checks.checkStability()
        checks.heuristicCheckSqlInjection(PLACE.GET, "id")

        return checks.checkSqlInjection(PLACE.GET, "id", value)

    def test_union_with_boundary_of_higher_level(self):
        # boundary (i.e. "%'") is found with DBMS-specific payload, hence generic UNION payloads have to use it too
        injection = self._detect("luth", "SELECT id, name FROM users WHERE name LIKE '%%%s%%'", lambda rows, error: (PAGE % ("sqlite3.OperationalError: %s" % error if error else "".join("<b>%s</b>" % _[1] for _ in rows)), 200))
        self.assertIn(PAYLOAD.TECHNIQUE.ERROR, injection.data)
        self.assertIn(PAYLOAD.TECHNIQUE.UNION, injection.data)

    def test_dbms_heuristics_are_not_repeated(self):
        # inconclusive (e.g. because of filtering of SELECT) heuristic checks used to be repeated before each of the remaining tests
        saved = checks.heuristicCheckDbms, checks.dialectCheckDbms
        calls = []
        checks.heuristicCheckDbms = checks.dialectCheckDbms = lambda injection: calls.append(injection)
        try:
            injection = self._detect("1", "SELECT id, name FROM users WHERE id=%s", lambda rows, error: (PAGE % ("<b>luther</b> blisset and the others" if rows else ""), 200))
        finally:
            checks.heuristicCheckDbms, checks.dialectCheckDbms = saved
        self.assertIn(PAYLOAD.TECHNIQUE.BOOLEAN, injection.data)
        self.assertEqual(len(calls), 2)

    def test_small_differences(self):
        conf.technique = [PAYLOAD.TECHNIQUE.BOOLEAN]
        for render, option in (
            (lambda rows, error: (PAGE % "", 200 if rows else 404), "code"),
            (lambda rows, error: ("", 200 if rows else 404), "code"),
            (lambda rows, error: (PAGE % ("<b>%s</b>" % rows[0][1] if rows else ""), 200), "string"),
            (lambda rows, error: (PAGE % ("" if rows else "<b>missing</b>"), 200), "notString"),
            (lambda rows, error: (PAGE % ("<input name='name' value='%s'>" % (rows[0][1] if rows else "")), 200), "string"),
        ):
            conf.string = conf.notString = conf.code = None
            injection = self._detect("1", "SELECT id, name FROM users WHERE id=%s", render)
            self.assertIsNotNone(injection, option)
            self.assertFalse(injection.notes, option)
            self.assertTrue(injection.conf[option], option)
            self.assertFalse(conf[option], option)    # Note: must not be used for other parameters

    def test_not_injectable(self):
        conf.technique = [PAYLOAD.TECHNIQUE.BOOLEAN]
        casted = lambda: int(re.search(r"\A\d*", self.requests[-1]).group(0) or 0)
        for render in (
            lambda rows, error: (PAGE % ("<b>luther</b>" if casted() == 1 else "<b>missing</b>"), 200),
            lambda rows, error: (PAGE % "", 200 if casted() == 1 else 404),
            lambda rows, error: (PAGE % ("<b>luther</b>" if self.requests[-1] == "1" else "<b>missing</b>"), 200),
            lambda rows, error: (PAGE % ("<b>%s</b>" % self.requests[-1]), 200),
            lambda rows, error: (PAGE % ("<input name='id' value='%s'>" % self.requests[-1]), 200),
            lambda rows, error: (PAGE % ("<b>abcd%d</b>" % len(self.requests[-1])), 200),
        ):
            conf.string = conf.notString = conf.code = None
            self.assertIsNone(self._detect("1", "SELECT id, name FROM users WHERE id=%s", render))

    def test_false_positive_does_not_affect_next_parameter(self):
        # automatically chosen (e.g.) --string used to be left behind by a false positive, hiding injections in all following parameters
        conf.technique = [PAYLOAD.TECHNIQUE.BOOLEAN]

        def render(rows, error):
            match = re.search(r"\b(\d{4})=(\d{4})\b", self.requests[-1])   # Note: numbers used in check for false positives are shorter
            return PAGE % ("<b>visitor</b>" if self.requests[-1] == "1" or match and match.group(1) == match.group(2) else "<b>nobody</b>"), 200

        injection = self._detect("1", "SELECT %s", render)
        self.assertTrue(injection.notes)
        self.assertEqual((conf.string, conf.notString, conf.code), (None, None, None))
        self.assertFalse(self._detect("1", "SELECT id, name FROM users WHERE id=%s", lambda rows, error: (PAGE % ("<b>luther</b>" if rows else ""), 200)).notes)

    def test_volatile_page(self):
        # value of a changing token used to move True responses randomly to the wrong side of the ratio bound
        conf.technique = [PAYLOAD.TECHNIQUE.BOOLEAN]
        injection = self._detect("1", "SELECT id, name FROM users WHERE id=%s", lambda rows, error: (PAGE % ("<input name='token' value='%032x'><ul class='items'><li>items</li></ul>" % (len(self.requests) * 0x1234567890abcdef1234567) + ("<b>luther</b>" if rows else "")), 200))
        self.assertTrue(kb.dynamicMarkings)
        self.assertIn(PAYLOAD.TECHNIQUE.BOOLEAN, injection.data)

    def test_volatile_table(self):
        # table with random values used to be removed as dynamic content, together with its (stable) structure
        conf.technique = [PAYLOAD.TECHNIQUE.BOOLEAN]
        value = lambda index: "%010d" % ((len(self.requests) * 7 + index) * 1234567891 % 10 ** 10)
        page = "<html><head><title>Report</title></head><body><div class='csrf'>%s</div><table>%s</table><div class='foot'>%s</div></body></html>"
        injection = self._detect("1", "SELECT id, name FROM users WHERE id=%s", lambda rows, error: (page % (value(1), "<tr><td>%s</td><td>%s</td></tr>" % (value(2), value(3)) if rows else "", value(4)), 200))
        self.assertTrue(kb.dynamicStructure)
        self.assertIsNotNone(injection)
        self.assertIn(PAYLOAD.TECHNIQUE.BOOLEAN, injection.data)

    def test_random_value_is_not_match_string(self):
        # value returned by payload itself is different in each of them
        def render(rows, error):
            match = re.search(r"\((\d+)=(\d+)\) THEN (\d+)", self.requests[-1])
            return PAGE % ("" if not match else "<b>%s</b>" % (match.group(3) if match.group(1) == match.group(2) else " ".join("error%s" % _ for _ in "abcdefghijklmnopqrstuvwxyz" * 4))), 200

        conf.level = 5
        conf.tests = [_ for _ in conf.tests if _.title == "PostgreSQL boolean-based blind - Stacked queries"]
        injection = self._detect("1", "%s", render)
        self.assertIn(PAYLOAD.TECHNIQUE.BOOLEAN, injection.data)
        self.assertIsNone(injection.conf.string)

    def test_dbms_heuristics_with_invalid_as_true(self):
        # in case that invalid statements are being evaluated to True, DBMS can't be recognized by its functions
        conf.technique = [PAYLOAD.TECHNIQUE.BOOLEAN]
        self._detect("1", "SELECT id, name FROM users WHERE id=%s", lambda rows, error: (PAGE % ("<b>luther</b>" if rows or error else ""), 200))
        self.assertIsNone(kb.heuristicDbms)
        self.assertIsNone(kb.heuristicExtendedDbms)

    def test_reflected_value(self):
        # reflected value (i.e. "ID: 1" vs "ID: <payload>") used to hide the small difference
        conf.technique = [PAYLOAD.TECHNIQUE.BOOLEAN]
        kb.reflectiveMechanism = True
        injection = self._detect("1", "SELECT id, name FROM users WHERE id=%s", lambda rows, error: (removeReflectiveValues(getUnicode(PAGE % ("<pre>ID: %s<br>First name: %s</pre>" % (self.requests[-1], rows[0][1]) if rows else "")), self.requests[-1]), 200))
        self.assertIn(PAYLOAD.TECHNIQUE.BOOLEAN, injection.data)
        self.assertFalse(injection.notes)

    def test_reflected_value_inside_tag(self):
        # tag with a reflected value used to disappear from the page's structure, hiding differences in case of a slightly dynamic page
        conf.technique = [PAYLOAD.TECHNIQUE.BOOLEAN]
        kb.reflectiveMechanism = True
        page = PAGE % "<form><input type='text' name='id' value='%s'></form><ul><li><b>%06x</b></li><li><i>%06x</i></li></ul><p>%s</p>"
        injection = self._detect("1", "SELECT id, name FROM users WHERE id=%s", lambda rows, error: (removeReflectiveValues(getUnicode(page % (self.requests[-1], len(self.requests) * 7919 % 16 ** 6, len(self.requests) * 104729 % 16 ** 6, "Welcome back %s, your order is ready" % rows[0][1] if rows else "Nothing was found here")), self.requests[-1]), 200))
        self.assertIsNotNone(injection)
        self.assertIn(PAYLOAD.TECHNIQUE.BOOLEAN, injection.data)

    def test_short_record_between_dynamic_values(self):
        # stable text between two dynamic values used to be removed along with them
        conf.technique = [PAYLOAD.TECHNIQUE.BOOLEAN]
        injection = self._detect("1", "SELECT id, name FROM users WHERE id=%s", lambda rows, error: (PAGE % ("<p>Visits: %d</p><p>%s</p><p>Online: %d</p>" % (len(self.requests) * 37 % 90 + 10, "User: %s" % rows[0][1] if rows else "-", len(self.requests) * 53 % 90 + 10)), 200))
        self.assertIsNotNone(injection)
        self.assertIn(PAYLOAD.TECHNIQUE.BOOLEAN, injection.data)

    def test_random_text(self):
        # random amount of a random text used to make the comparison of pages unreliable
        conf.technique = [PAYLOAD.TECHNIQUE.BOOLEAN]
        generator, words = random.Random(1), "lorem ipsum dolor sit amet consectetur elit sed do".split()
        render = lambda rows, error: ("<html><title>News</title><body><h1>News</h1>%s<div>%s</div><p>footer of the page</p></body></html>" % ("<p>1: first story</p>" if rows else "<p>nothing found</p>", " ".join(generator.choice(words) for _ in range(generator.randint(5, 60)))), 200)
        found = 0
        for _ in range(10):
            conf.string = conf.notString = conf.code = None
            injection = self._detect("1", "SELECT id, name FROM users WHERE id=%s", render)
            found += bool(injection and PAYLOAD.TECHNIQUE.BOOLEAN in injection.data and not injection.notes)
        self.assertGreaterEqual(found, 7)

    def test_random_text_with_false_message(self):
        # same as above, with the only reliable difference being the message shown for a False one
        conf.technique = [PAYLOAD.TECHNIQUE.BOOLEAN]
        generator, words = random.Random(1), "lorem ipsum dolor sit amet consectetur elit sed do".split()
        render = lambda rows, error: ("<html><body><h1>News</h1><p>%s</p><a href='/%d'>%s</a>%s%s</body></html>" % (FILLER[:300], generator.randint(1, 50), generator.choice(words), "<b>promo</b>" if generator.random() < .5 else "", "" if rows else "<p>no results for your query</p>"), 200)
        found = 0
        for _ in range(20):
            conf.string = conf.notString = conf.code = None
            injection = self._detect("1", "SELECT id, name FROM users WHERE id=%s", render)
            found += bool(injection and PAYLOAD.TECHNIQUE.BOOLEAN in injection.data and not injection.notes)
        self.assertGreaterEqual(found, 14)

    def test_random_token(self):
        # random token (e.g. CSRF) having more of an effect than the affected content used to hide the injection
        conf.technique = [PAYLOAD.TECHNIQUE.BOOLEAN]
        generator, found = random.Random(1), 0
        render = lambda rows, error: ("<html><body><i>%032x</i><h1>%s</h1><p>%s</p></body></html>" % (generator.getrandbits(128), "Found" if rows else "Missing", FILLER[:120]), 200)
        for _ in range(10):
            conf.string = conf.notString = conf.code = None
            injection = self._detect("1", "SELECT id, name FROM users WHERE id=%s", render)
            found += bool(injection and PAYLOAD.TECHNIQUE.BOOLEAN in injection.data and not injection.notes)
        self.assertGreaterEqual(found, 9)

    def test_difference_inside_tag(self):
        # removal of dynamic content makes the (only) difference inside of form field too small for the comparison engine
        conf.technique = [PAYLOAD.TECHNIQUE.BOOLEAN]
        injection = self._detect("1", "SELECT id, name FROM users WHERE id=%s", lambda rows, error: ("<html><body><h1>Profile of the user</h1><p>(0.%04d)</p><p>%s</p><input value='%s'></body></html>" % (len(self.requests) * 7919 % 10 ** 4, FILLER[:300], rows[0][1] if rows else ""), 200))
        self.assertTrue(kb.dynamicMarkings)
        self.assertIsNotNone(injection)
        self.assertEqual(injection.conf.string, "luther")
        self.assertFalse(injection.notes)

    def test_single_character_is_not_match_string(self):
        # single digit used to be found in the error message too, making the injection look like a false positive
        conf.technique, conf.level = [PAYLOAD.TECHNIQUE.BOOLEAN], 3
        injection = self._detect("id", "SELECT id FROM users GROUP BY %s", lambda rows, error: ("<html><body><p>%s</p></body></html>" % (" ".join("<b>%s</b>" % _ for _ in (1, 2, 3, 4, 5)) if rows else "Error at line 1, column 2345" if error else ""), 200))
        self.assertIn(PAYLOAD.TECHNIQUE.BOOLEAN, injection.data)
        self.assertIsNone(injection.conf.string)
        self.assertFalse(injection.notes)

    def test_default_content_on_error(self):
        # page for an invalid statement showing the default record must not be taken as a True one
        conf.technique = [PAYLOAD.TECHNIQUE.BOOLEAN]
        self.db.execute("INSERT INTO users VALUES (2, 'blisset')")
        injection = self._detect("2", "SELECT id, name FROM users WHERE id=%s", lambda rows, error: (PAGE % "".join("<b>%s</b> <i>item</i>" % _[1] for _ in (((1, "luther"),) if error else rows)), 200))
        self.assertEqual(injection.conf.string, "blisset")
        self.assertFalse(injection.notes)


if __name__ == "__main__":
    unittest.main()
