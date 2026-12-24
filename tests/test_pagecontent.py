#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Page-content extraction helpers (lib/core/common.py): getFilteredPageContent,
getPageWordSet, extractTextTagContent, and parseSqliteTableSchema.

The first three feed text-only comparison (--text-only), dynamic-content
removal, and Google-dork style scraping; the last reconstructs column metadata
from a sqlite_master CREATE TABLE statement during enumeration. All pure given
their input (the page must be unicode for tag stripping to engage - a real
gotcha pinned below).
"""

import itertools
import os
import re
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.core.common import (getFilteredPageContent, getPageWordSet,
                             extractTextTagContent, parseSqliteTableSchema,
                             removeDynamicContent)
from lib.core.data import conf
from lib.core.data import kb
from lib.core.settings import REFLECTED_VALUE_MARKER


class TestFilteredPageContent(unittest.TestCase):
    def test_strips_all_tags_in_text_mode(self):
        self.assertEqual(getFilteredPageContent(u"<html><title>foobar</title><body>test</body></html>"),
                         u"foobar test")

    def test_strips_script(self):
        self.assertEqual(getFilteredPageContent(u"<p>keep</p><script>var x=1;</script><p>this</p>"),
                         u"keep this")

    def test_keeps_tags_when_not_only_text(self):
        self.assertEqual(getFilteredPageContent(u"<p>a</p><script>x</script><p>b</p>", onlyText=False),
                         u"<p>a</p> <p>b</p>")

    def test_bytes_input_unchanged(self):
        # GOTCHA: tag stripping only engages for unicode input (charset-identified pages)
        raw = b"<b>x</b>"
        self.assertEqual(getFilteredPageContent(raw), raw)


class TestRemoveDynamicContent(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, kb, "dynamicMarkings", kb.dynamicMarkings)

    def test_border_markings(self):
        # Note: reference are regular expressions as (previously) used for these kind of markings
        for marking in (u"a", u"ab", u"aa", u"a\\", u"\n", u"."):
            for parts in itertools.product((u"a", u"b", u"\\", u"\n", u""), repeat=5):
                page = u"".join(parts)

                kb.dynamicMarkings = [(None, marking)]
                self.assertEqual(removeDynamicContent(page), re.sub(r"(?s)^.+?%s" % re.escape(marking), lambda _: marking, page))

                kb.dynamicMarkings = [(marking, None)]
                self.assertEqual(removeDynamicContent(page), re.sub(r"(?s)%s.+$" % re.escape(marking), lambda _: marking, page))

    def test_all_markings(self):
        kb.dynamicMarkings = [(None, u"<body>"), (u"id=", u";"), (u"</body>", None)]
        self.assertEqual(removeDynamicContent(u"12:30<body>foo id=1; bar id=2;</body>took 0.1s"), u"<body>foo id=; bar id=;</body>")
        self.assertEqual(removeDynamicContent(u"foobar"), u"foobar")


class TestPageWordSet(unittest.TestCase):
    def test_words(self):
        self.assertEqual(sorted(getPageWordSet(u"<html><title>foobar</title><body>test</body></html>")),
                         [u"foobar", u"test"])


class TestExtractTextTagContent(unittest.TestCase):
    def test_multiple_tags(self):
        self.assertEqual(extractTextTagContent(u"<title>Welcome</title><p>Body text</p>"),
                         [u"Welcome", u"Body text"])

    def test_text_tag_content_linear_time(self):
        # each of these took more than 10 seconds (i.e. quadratic time) at this size
        start = time.time()
        page = u'<img src="data:image/png;base64,%s"><p>a%sb</p><b>text</b>' % (u"QUJD" * 25000, REFLECTED_VALUE_MARKER)
        self.assertEqual(extractTextTagContent(page), ["text"])
        self.assertEqual(extractTextTagContent(u"<b>text</b>%s" % (u"<td></td>" * 20000)), ["text"])
        self.assertLess(time.time() - start, 10)


class TestParseSqliteTableSchema(unittest.TestCase):
    def setUp(self):
        # parseSqliteTableSchema keys cachedColumns by conf.db/conf.tbl - reset them (not just
        # cachedColumns) so a leaked db/tbl from a prior test can't shift the storage key and
        # break this test's [None][None] lookup (order-dependent flake under PyPy discovery)
        self.addCleanup(setattr, kb.data, "cachedColumns", kb.data.get("cachedColumns"))
        self.addCleanup(setattr, conf, "db", conf.get("db"))
        self.addCleanup(setattr, conf, "tbl", conf.get("tbl"))
        kb.data.cachedColumns = {}
        conf.db = conf.tbl = None

    def _cols(self):
        # parseSqliteTableSchema stores under cachedColumns[db][table] (both None here)
        return dict(kb.data.cachedColumns[None][None])

    def test_basic_columns_and_types(self):
        parseSqliteTableSchema("CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, age INT)")
        cols = self._cols()
        self.assertEqual(cols["id"], "INTEGER")
        self.assertEqual(cols["name"], "TEXT")
        self.assertEqual(cols["age"], "INT")

    def test_quoted_identifiers_and_sized_types(self):
        parseSqliteTableSchema('CREATE TABLE "t"("id" INTEGER, "n" VARCHAR(50), flag BOOLEAN)')
        cols = self._cols()
        self.assertIn("id", cols)
        self.assertEqual(cols["n"], "VARCHAR")     # size dropped
        self.assertEqual(cols["flag"], "BOOLEAN")


if __name__ == "__main__":
    unittest.main(verbosity=2)
