#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Crawler result normalization (lib/utils/crawler.py normalizeCrawlingResults).

--crawl can surface thousands of near-identical URLs; normalization keeps one
representative per distinct endpoint+parameter shape so the scan is not flooded
with value-only variants. The key must span the full path: collapsing on the
last path segment alone silently drops distinct endpoints that share an action
name (e.g. /users/edit vs /products/edit), losing real attack surface.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, save_attrs, restore_attrs
bootstrap()

from lib.core.data import conf, kb
from lib.core.datatype import OrderedSet
from lib.core.threads import getCurrentThreadData
from lib.request.connect import Connect
from lib.utils import crawler
from lib.utils.crawler import crawl, normalizeCrawlingResults


def _t(url, data=None):
    # kb.targets tuple shape: (url, method, data, ...)
    return (url, None, data, None, None)


class TestNormalizeCrawlingResults(unittest.TestCase):
    def _urls(self, targets):
        return [t[0] for t in normalizeCrawlingResults(targets)]

    def test_value_only_variants_collapse(self):
        kept = self._urls([_t("http://h/item?id=1"), _t("http://h/item?id=2"), _t("http://h/item?id=3")])
        self.assertEqual(kept, ["http://h/item?id=1"])

    def test_distinct_endpoints_sharing_action_are_kept(self):
        # the regression: /users/edit and /products/edit must not collapse on the shared last segment
        kept = self._urls([_t("http://h/users/edit?id=1"),
                           _t("http://h/products/edit?id=1"),
                           _t("http://h/orders/edit?id=1"),
                           _t("http://h/users/edit?id=2")])
        self.assertEqual(set(kept), {"http://h/users/edit?id=1",
                                     "http://h/products/edit?id=1",
                                     "http://h/orders/edit?id=1"})

    def test_different_parameter_names_are_kept(self):
        kept = self._urls([_t("http://h/p?id=1"), _t("http://h/p?name=x")])
        self.assertEqual(set(kept), {"http://h/p?id=1", "http://h/p?name=x"})

    def test_different_hosts_are_kept(self):
        kept = self._urls([_t("http://a.tld/edit?id=1"), _t("http://b.tld/edit?id=1")])
        self.assertEqual(set(kept), {"http://a.tld/edit?id=1", "http://b.tld/edit?id=1"})

    def test_post_data_folded_into_shape(self):
        # POST body params participate in the shape, and value-only POST variants collapse
        kept = self._urls([_t("http://h/login", "user=a&pass=b"), _t("http://h/login", "user=c&pass=d")])
        self.assertEqual(kept, ["http://h/login"])



class TestCrawlLinks(unittest.TestCase):
    """Link extraction from a crawled page (quoted, unquoted, spaced and multi-line attribute values)"""

    PAGE = u"""<!DOCTYPE html><!x/><html><body>
<a href="quoted.php?id=1">a</a> <a href=unquoted.php?id=2>b</a> <A HREF = 'spaced.php?id=3'>c</A>
<a class="x"
   href=
   "multiline.php?id=4">d</a> <img src=image.php?id=5> <a href="entity.php?a=1&amp;id=6">e</a>
<a href="https://elsewhere.org/out.php?id=7">f</a>
</body></html>
<script>location.href = "after.php?id=8"</script>"""

    def setUp(self):
        self.saved = save_attrs(Connect, "getPage")
        self.conf = dict(conf)
        self.kb = dict(kb)
        page = self.PAGE                    # Note: unicode, as returned by the real getPage() (non-text content is not parsed for links)
        Connect.getPage = staticmethod(lambda **kwargs: (page if kwargs.get("url") == "http://www.target.com/" else "", None, 200))
        conf.crawlDepth, conf.threads, conf.crawlExclude, conf.forms, conf.scope, conf.bulkFile = 1, 1, None, False, None, None
        kb.targets, kb.crawledHosts, kb.threadContinue = OrderedSet(), set(), True
        kb.checkSitemap, kb.normalizeCrawlingChoice, kb.storeCrawlingChoice = False, False, False
        getCurrentThreadData().lastRedirectURL = None       # Note: a real redirect left by an earlier test would rebase every link (mocked getPage() keeps the same request UID)

    def tearDown(self):
        restore_attrs(self.saved)
        conf.clear()
        conf.update(self.conf)
        kb.clear()
        kb.update(self.kb)

    def test_links(self):
        crawl("http://www.target.com/")
        found = set(_[0].rsplit("/", 1)[-1] for _ in kb.targets)
        self.assertEqual(found, set(("quoted.php?id=1", "unquoted.php?id=2", "spaced.php?id=3", "multiline.php?id=4", "image.php?id=5", "entity.php?a=1&id=6")))

    def test_excluded(self):
        # excluded links (e.g. 'Delete' ones) must be neither opened nor tested
        requested, getPage = [], Connect.getPage
        Connect.getPage = staticmethod(lambda **kwargs: requested.append(kwargs.get("url")) or getPage(**kwargs))
        conf.crawlDepth, conf.batch, conf.crawlExclude = 2, True, r"(?:un)?quoted|spaced"
        crawl("http://www.target.com/")
        found = set(_[0].rsplit("/", 1)[-1] for _ in kb.targets)
        self.assertEqual(found, set(("multiline.php?id=4", "image.php?id=5", "entity.php?a=1&id=6")))
        self.assertFalse([_ for _ in requested if "quoted" in _ or "spaced" in _])

    def test_other_quote_in_link(self):
        # such links were cut at the (other) quote, hence, everything after it (e.g. injectable parameter) was lost
        page = u"""<a href="/a.php?name=O'Reilly&id=1">a</a><a href='/b.php?q="x"&amp;id=1'>b</a><a href="/c.php?id=1' class='d'>c</a>"""
        Connect.getPage = staticmethod(lambda **kwargs: (page if kwargs.get("url", "").endswith("com/") else "", None, 200))
        conf.crawlDepth, conf.batch = 1, True
        crawl("http://www.target.com/")
        self.assertTrue(set(("a.php?name=O'Reilly&id=1", 'b.php?q="x"&id=1')) <= set(_[0].rsplit("/", 1)[-1] for _ in kb.targets))

    def test_repeated_links(self):
        menu = u"".join('<a href="/menu%d.php?id=1">menu</a><img src="/logo.png">' % i for i in range(5))
        requested, checked = [], []

        def getPage(**kwargs):
            url = kwargs.get("url")
            requested.append(url)
            return (menu + u"<a href='%s'>next</a>" % url.replace("id=1", "next=1") if "menu" in url or url.endswith("com/") else "", None, 200)

        self.addCleanup(setattr, crawler, "checkSameHost", crawler.checkSameHost)
        original = crawler.checkSameHost
        crawler.checkSameHost = lambda *args: checked.append(args[0]) or original(*args)

        Connect.getPage = staticmethod(getPage)
        conf.crawlDepth, conf.batch = 3, True
        crawl("http://www.target.com/")
        expected = set("menu%d.php?%s=1" % (i, name) for i in range(5) for name in ("id", "next"))
        self.assertEqual(set(_[0].rsplit("/", 1)[-1] for _ in kb.targets), expected)
        self.assertTrue(expected <= set(_.rsplit("/", 1)[-1] for _ in requested))
        self.assertEqual(len(requested), len(set(requested)))
        self.assertEqual(checked.count("http://www.target.com/menu1.php?id=1"), 1)

    def test_depth_without_new_links(self):
        messages = []
        self.addCleanup(setattr, crawler.logger, "info", crawler.logger.info)
        crawler.logger.info = lambda message: messages.append(message)
        conf.crawlDepth, conf.batch = 100, True
        crawl("http://www.target.com/")
        self.assertEqual(len([_ for _ in messages if "with depth" in _]), 2)

    def test_forms_with_base_href(self):
        url = "http://www.target.com/dir/page.php"
        page = u"""<base href="sub/"><form action="a.php" method="POST"><input name="id" value="1"></form><script>$.post('b.php', {id: 1})</script>"""
        Connect.getPage = staticmethod(lambda **kwargs: (page if kwargs.get("url") == url else "", None, 200))
        conf.crawlDepth, conf.batch, conf.forms = 1, True, True
        crawl(url)
        self.assertEqual([_[0] for _ in kb.targets], ["http://www.target.com/dir/sub/a.php", "http://www.target.com/dir/sub/b.php"])

    def test_invalid_links(self):
        pages = {
            "http://www.target.com/": u"""<base href="http://["><a href="http://[bad/x">a</a><a href="/link.php?id=1">b</a><script src="/app.js"></script>""",
            "http://www.target.com/app.js": u"""var a="//[x";f(a+"/y?id=1");g("/script.php?id=1");\n//# sourceMappingURL=app.js.map""",
            "http://www.target.com/app.js.map": u"[" * 200000,
            "http://www.target.com/robots.txt": u"Disallow: //[x\nDisallow: /robots.php?id=1\n",
            "http://www.target.com/openapi.json": u"""{"a":"//[x"+"/y","b":"/openapi.php?id=1"}; var a="//[x";f(a+"/y?id=1")""",
        }
        Connect.getPage = staticmethod(lambda **kwargs: (pages.get(kwargs.get("url"), ""), None, 200))
        conf.crawlDepth, conf.batch = 2, True
        crawl("http://www.target.com/")
        self.assertEqual(set(_[0].rsplit("/", 1)[-1] for _ in kb.targets), set(("link.php?id=1", "script.php?id=1", "robots.php?id=1", "openapi.php?id=1")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
