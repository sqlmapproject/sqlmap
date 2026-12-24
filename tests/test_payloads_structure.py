#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Structural invariants of the injection payload/boundary definitions
(data/xml/payloads/*.xml -> conf.tests, data/xml/boundaries.xml -> conf.boundaries).

These XML files ARE the detection engine: every test/boundary loaded here is
something sqlmap will fire at a target. The fields are pure data, so the right
tests are shape/range invariants - a malformed level, an unknown technique, a
duplicate title, or a test missing its request payload would silently break or
skew detection.
"""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.parse.payloads import loadBoundaries, loadPayloads
from lib.core.data import conf
from lib.core.enums import PAYLOAD
from lib.core.common import getPublicTypeMembers

# load once for the module
loadBoundaries()
loadPayloads()

TECHNIQUES = set(v for _, v in getPublicTypeMembers(PAYLOAD.TECHNIQUE))   # {1..6}
WHERES = set(v for _, v in getPublicTypeMembers(PAYLOAD.WHERE))           # {1,2,3}


class TestLoaded(unittest.TestCase):
    # floors well below the current counts (~340 tests, ~54 boundaries) - high enough to catch a
    # truncated/partially-loaded XML set (not just "> 0"), low enough to survive normal additions
    def test_payloads_loaded(self):
        self.assertGreaterEqual(len(conf.tests), 200, msg="only %d tests loaded" % len(conf.tests))

    def test_boundaries_loaded(self):
        self.assertGreaterEqual(len(conf.boundaries), 30, msg="only %d boundaries loaded" % len(conf.boundaries))


class TestTestEntries(unittest.TestCase):
    def setUp(self):
        # guard against vacuous passes: if payloads failed to load, every loop below
        # would iterate zero times and pass silently
        self.assertTrue(conf.tests, "conf.tests is empty - payloads failed to load")

    def test_required_fields_present(self):
        for t in conf.tests:
            for field in ("title", "stype", "clause", "where", "level", "risk", "request", "response"):
                self.assertIn(field, t, msg="test %r missing field %r" % (t.get("title"), field))

    def test_title_non_empty(self):
        for t in conf.tests:
            self.assertTrue(t.title and t.title.strip(), msg="empty test title")

    def test_titles_unique(self):
        titles = [t.title for t in conf.tests]
        self.assertEqual(len(titles), len(set(titles)), msg="duplicate test titles exist")

    def test_stype_is_known_technique(self):
        for t in conf.tests:
            self.assertIn(t.stype, TECHNIQUES, msg="test %r has unknown stype %r" % (t.title, t.stype))

    def test_level_and_risk_in_range(self):
        for t in conf.tests:
            self.assertIn(t.level, (1, 2, 3, 4, 5), msg="test %r bad level %r" % (t.title, t.level))
            self.assertIn(t.risk, (1, 2, 3), msg="test %r bad risk %r" % (t.title, t.risk))

    def test_maxdb_unusable(self):
        # Note: SAP MaxDB (parser) refuses ';', while a subquery inside the ORDER BY either fails or crashes the DBMS
        for test in conf.tests:
            if "MaxDB" in test.title:
                self.assertFalse(re.search(r"stacked queries|ORDER BY|GROUP BY", test.title), msg=test.title)

    def test_request_has_payload(self):
        for t in conf.tests:
            self.assertIn("payload", t.request, msg="test %r request has no payload" % t.title)

    def test_where_values_valid(self):
        for t in conf.tests:
            for w in t.where:
                self.assertIn(w, WHERES, msg="test %r has bad where %r" % (t.title, w))


class TestParameterReplace(unittest.TestCase):
    def test_branches_are_of_same_type(self):
        # e.g. "CASE WHEN ... THEN 'name' ELSE (SELECT 1 UNION SELECT 2) END" raises a conversion error on Microsoft SQL Server and PostgreSQL
        test = [_ for _ in conf.tests if _.title == "Boolean-based blind - Parameter replace (original value)"][0]
        for payload in (test.vector, test.request.payload, test.response.comparison):
            self.assertIn("THEN [ORIGVALUE] ELSE (SELECT [ORIGVALUE] UNION SELECT NULL) END", payload)


class TestBoundaryEntries(unittest.TestCase):
    def setUp(self):
        self.assertTrue(conf.boundaries, "conf.boundaries is empty - boundaries failed to load")

    def test_required_fields_present(self):
        for b in conf.boundaries:
            for field in ("level", "clause", "where", "ptype"):
                self.assertIn(field, b, msg="boundary missing field %r" % field)

    def test_level_in_range(self):
        for b in conf.boundaries:
            self.assertIn(b.level, (1, 2, 3, 4, 5), msg="boundary bad level %r" % b.level)

    def test_where_values_valid(self):
        for b in conf.boundaries:
            for w in b.where:
                self.assertIn(w, WHERES, msg="boundary bad where %r" % w)

    def test_clause_is_list_like(self):
        for b in conf.boundaries:
            self.assertTrue(isinstance(b.clause, (list, tuple)), msg="boundary clause not list-like")

    def test_ptype_in_range(self):
        # ptype feeds the recorded injection identity (report label, (place,parameter,ptype) dedup
        # key, session hash) - an out-of-range value silently corrupts all three
        for b in conf.boundaries:
            self.assertIn(b.ptype, (1, 2, 3, 4, 5, 6, 7, 8), msg="boundary %r bad ptype %r" % (b.prefix, b.ptype))

    def test_ptype_matches_prefix_quote(self):
        # The lexical quote a prefix opens with must agree with ptype (else the injection is recorded
        # under the wrong type - e.g. a backtick identifier breakout mislabelled numeric). Only the
        # unambiguous cases are asserted: backtick is ALWAYS an identifier delimiter (ptype 6), and a
        # leading single quote is ALWAYS a single-quoted string (ptype 2/3). Double quote is left out
        # on purpose - it is a string literal (4/5) under some DBMS and an ANSI identifier (6) under
        # others, so it is genuinely ambiguous from the prefix alone.
        for b in conf.boundaries:
            prefix = (b.prefix or "").lstrip()
            if prefix.startswith('`'):
                self.assertEqual(b.ptype, 6, msg="backtick prefix %r must be identifier ptype 6, got %r" % (b.prefix, b.ptype))
            elif prefix.startswith("'"):
                self.assertIn(b.ptype, (2, 3), msg="single-quote prefix %r must be ptype 2/3, got %r" % (b.prefix, b.ptype))


class TestHeavyQueries(unittest.TestCase):
    def test_firebird_tables(self):
        # RDB$FUNCTIONS is empty before Firebird 4 (i.e. there is no delay if being a part of the cross join)
        tests = [_ for _ in conf.tests if "Firebird" in _.title and "heavy query" in _.title]
        self.assertTrue(tests)
        for test in tests:
            for value in (test.vector, test.request.payload):
                self.assertNotIn(",RDB$FUNCTIONS", value, msg=test.title)

    def test_access_condition(self):
        # both branches of IIF() are being evaluated if condition has a subquery, hence only the size can depend on it
        tests = [_ for _ in conf.tests if "Microsoft Access" in _.title and "heavy query" in _.title]
        self.assertEqual(len(tests), 3)
        for test in tests:
            self.assertIn("STRING(IIF([INFERENCE],[SLEEPTIME]00000,1),'a')", test.vector, msg=test.title)


class TestInlineQueries(unittest.TestCase):
    def test_usable_as_subquery(self):
        # parameter's value can be a part (e.g. column name) of the statement, where a bare "SELECT ..." is a syntax error
        dbmses, enclosed = set(), set()
        for test in conf.tests:
            if test.stype == PAYLOAD.TECHNIQUE.QUERY:
                dbmses.add(str(test.get("details", {}).get("dbms")))
                if all(_.startswith('(') and _.endswith(')') for _ in (test.vector, test.request.payload)):
                    enclosed.add(str(test.get("details", {}).get("dbms")))
        self.assertEqual(dbmses, enclosed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
