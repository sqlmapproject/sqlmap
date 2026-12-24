#!/usr/bin/env python

"""
Regression coverage for sitemap parsing state: a budget abort in one parseSitemap call (or target)
must not poison later independent calls, while a shared state explicitly passed within one crawl
still stops the remaining sitemap fetches for that target.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.core.datatype import OrderedSet
from lib.parse import sitemap


class TestSitemapState(unittest.TestCase):
    def setUp(self):
        self._savedGetPage = sitemap.Request.__dict__["getPage"]
        self._savedMaxUrls = sitemap.MAX_SITEMAP_URLS
        self._savedMaxFetches = sitemap.MAX_SITEMAP_FETCHES
        self._savedFollow = sitemap.kb.followSitemapRecursion
        sitemap.kb.followSitemapRecursion = False

    def tearDown(self):
        sitemap.Request.getPage = self._savedGetPage
        sitemap.MAX_SITEMAP_URLS = self._savedMaxUrls
        sitemap.MAX_SITEMAP_FETCHES = self._savedMaxFetches
        sitemap.kb.followSitemapRecursion = self._savedFollow

    def test_budget_abort_does_not_leak_into_later_target(self):
        fetched = []

        def getPage(**kwargs):
            fetched.append(kwargs.get("url"))
            url = kwargs.get("url")
            page = "<urlset><url><loc>%s/loc</loc></url></urlset>" % url.rstrip("/")
            return page, {}, 200

        sitemap.Request.getPage = staticmethod(getPage)
        sitemap.MAX_SITEMAP_URLS = 1

        # Trigger the budget abort with an externally supplied collector already at the URL limit
        # (the same shape crawler.py uses when one target's robots sitemaps fill the shared budget).
        full = OrderedSet(["http://h/already"])
        first = sitemap.parseSitemap("http://h/first.xml", retVal=full, visited=set())
        self.assertEqual(list(first), ["http://h/already"])

        # A new target has its own collector/visited set: it must still fetch its sitemap instead of
        # inheriting the previous target's aborted state.
        fresh = sitemap.parseSitemap("http://h/second.xml", retVal=OrderedSet(), visited=set())
        self.assertIn("http://h/second.xml/loc", fresh)
        self.assertIn("http://h/second.xml", fetched)

    def test_shared_state_stops_later_fetches_within_one_crawl(self):
        fetched = []

        def getPage(**kwargs):
            fetched.append(kwargs.get("url"))
            return "<urlset><url><loc>%s/loc</loc></url></urlset>" % kwargs.get("url").rstrip("/"), {}, 200

        sitemap.Request.getPage = staticmethod(getPage)
        sitemap.MAX_SITEMAP_URLS = 1
        state = {"aborted": False}

        full = OrderedSet(["http://h/already"])
        sitemap.parseSitemap("http://h/first.xml", retVal=full, visited=set(), state=state)
        self.assertTrue(state["aborted"])

        sitemap.parseSitemap("http://h/second.xml", retVal=OrderedSet(), visited=set(), state=state)
        self.assertEqual(fetched, [])


if __name__ == "__main__":
    unittest.main()
