#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

HTTP response decoding (lib/request/basic.py decodePage).

Every fetched page passes through decodePage: it inflates gzip/deflate bodies,
applies the charset, and guards against decompression bombs. A regression here
silently corrupts every response sqlmap compares, so the round-trips and the
malformed-input handling are pinned here.
"""

import gzip
import io
import itertools
import os
import sys
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.request.basic import decodePage
from lib.core.common import extractRegexResult
from lib.core.convert import getUnicode
from lib.core.data import conf, kb
from lib.core.exception import SqlmapCompressionException
from lib.core.settings import META_CHARSET_REGEX

BODY = b"Hello plain body content 12345 - no markup here"


def _gzip(data):
    buf = io.BytesIO()
    f = gzip.GzipFile(fileobj=buf, mode="wb")
    f.write(data)
    f.close()
    return buf.getvalue()


def _raw_deflate(data):
    # decodePage uses zlib.decompressobj(-15) => raw deflate (no zlib header)
    co = zlib.compressobj(6, zlib.DEFLATED, -zlib.MAX_WBITS)
    return co.compress(data) + co.flush()


class TestDecompression(unittest.TestCase):
    def test_gzip_roundtrip(self):
        # exact equality (not just substring): the whole body must decompress unchanged
        out = decodePage(_gzip(BODY), "gzip", "text/html; charset=utf-8")
        self.assertEqual(out, BODY.decode("utf-8"))

    def test_deflate_roundtrip(self):
        out = decodePage(_raw_deflate(BODY), "deflate", "text/html")
        self.assertEqual(out, BODY.decode("utf-8"))

    def test_identity_passthrough(self):
        out = decodePage(BODY, None, "text/html")
        self.assertEqual(out, BODY.decode("utf-8"))
        # the exact-equality assertions above already imply a unicode return; a separate
        # type-only test would be redundant.


class TestCharset(unittest.TestCase):
    def test_utf8_decoded_to_unicode(self):
        # several distinct multi-byte sequences (2/3/4-byte) must all decode intact
        original = u"café — 你好 \U0001f512"
        out = decodePage(original.encode("utf-8"), None, "text/html; charset=utf-8")
        self.assertEqual(out, original)

    def test_meta_charset_used_when_no_http_charset(self):
        # charset declared only via <meta> (no HTTP charset) with an attribute on <head>
        # must still be honored; byte 0xC0 is 'А' (U+0410) in windows-1251
        page = b'<html><head lang="ru"><meta charset="windows-1251"></head><body>\xc0\xc1\xc2</body></html>'
        conf.encoding = None
        kb.pageEncoding = None
        out = decodePage(page, None, "text/html")
        self.assertIn(u"АБВ", out)

    def test_http_and_meta_charset(self):
        saved = kb.pageEncoding, conf.encoding
        page = u'<html><head><meta charset="%s"></head><body>%s</body></html>'
        try:
            conf.encoding = None
            for httpCharset, metaCharset, body, expected in (
                ("koi8-r", "windows-1251", "a", "koi8-r"),
                ("koi8-r", "windows-1251", u"\xc0", None),                # Note: not known which one is the right one
                ("windows-1251", "windows-1251", u"\xc0", "windows-1251"),
                ("windows-1251", None, u"\xc0", "windows-1251"),
                (None, "windows-1251", u"\xc0", "windows-1251"),
                (None, None, u"\xc0", None),
            ):
                decodePage((page % (metaCharset or "", body)).encode("latin1"), None, "application/xhtml+xml%s" % ("; charset=%s" % httpCharset if httpCharset else ""))
                self.assertEqual(kb.pageEncoding, expected)
        finally:
            kb.pageEncoding, conf.encoding = saved


class TestPercentDecoding(unittest.TestCase):
    """page is being URL-decoded, while the retrieved values (e.g. stored URLs) must not be changed"""

    def test_retrieved_values(self):
        value = "%s%%s%s" % (kb.chars.start, kb.chars.stop)
        for page, expected in (
            ("<b>a%20b</b>", "<b>a b</b>"),
            ("<b>%41" + value % "a%20b" + "%41</b>", "<b>A" + value % "a%20b" + "A</b>"),
            ("<td>" + value % "%Calendar" + "</td><td>" + value % "%DeepSee" + "</td>",) * 2,
            ("<a href=\"/x\">" + value % "100%25" + "</a>",) * 2,
            ("<a href=\"/x?a=1&b=" + value % "a%2520b%20c" + "\">%41</a>", "<a href=\"/x?a=1&b=" + value % "a%20b c" + "\">A</a>"),
        ):
            self.assertEqual(decodePage(page.encode("ascii"), None, "text/html; charset=utf-8"), expected)


class TestNonAsciiCompatibleCharset(unittest.TestCase):
    """kb.pageEncoding is used for conversion of internal (ASCII) values too"""

    PAGE = u"<html><body>caf\xe9 &amp; %41 &#x42;</body></html>"

    def setUp(self):
        self.saved = kb.pageEncoding, kb.originalPage, conf.encoding
        kb.originalPage, conf.encoding = u"x", None

    def tearDown(self):
        kb.pageEncoding, kb.originalPage, conf.encoding = self.saved

    def _check(self, page, contentType):
        self.assertEqual(decodePage(page, None, contentType), u"<html><body>caf\xe9 & A B</body></html>")
        self.assertEqual(getUnicode(b"SELECT 1"), u"SELECT 1")

    def test_declared(self):
        for charset in ("utf-16", "utf-16-le", "cp037", "utf-7"):
            self._check(self.PAGE.encode(charset), "text/html; charset=%s" % charset)

    def test_wrongly_declared(self):
        self._check(self.PAGE.encode("utf-8"), "text/html; charset=utf-8")
        page = u'<html><head><meta charset="utf-16"></head>caf\xe9 %41</html>'
        self.assertIn(u"caf\xe9 A", decodePage(page.encode("utf-8"), None, "text/html"))
        decodePage(b"<b>%41 &#x42;</b>", None, "text/html; charset=utf-16")
        self.assertEqual(getUnicode(b"SELECT 1"), u"SELECT 1")

    def test_heuristics(self):
        decodePage(self.PAGE.encode("utf-16"), None, "text/html")
        self.assertEqual(getUnicode(b"SELECT 1"), u"SELECT 1")


class TestMetaCharsetRegex(unittest.TestCase):
    """META_CHARSET_REGEX must tolerate real-world <head>/meta forms while staying scoped
    to the head so body content can't hijack the detected charset."""

    def _charset(self, html):
        return extractRegexResult(META_CHARSET_REGEX, html)

    def test_head_with_attributes(self):
        self.assertEqual(self._charset('<html><head lang="en"><meta charset="iso-8859-2"></head></html>'), "iso-8859-2")

    def test_whitespace_around_equals(self):
        self.assertEqual(self._charset('<html><head><meta  charset = "utf-8"></head></html>'), "utf-8")

    def test_single_quotes_stripped(self):
        self.assertEqual(self._charset("<html><head><meta charset='utf-8'></head></html>"), "utf-8")

    def test_http_equiv_content_type(self):
        self.assertEqual(self._charset('<html><head><meta http-equiv="Content-Type" content="text/html; charset=windows-1251"></head></html>'), "windows-1251")

    def test_header_tag_not_matched(self):
        # <header> is not <head>
        self.assertIsNone(self._charset('<html><header><meta charset="utf-8"></header></html>'))

    def test_repeated_heads(self):
        # Note: only the last of repeated openers is allowed to look for the rest (quadratic time otherwise)
        reference = META_CHARSET_REGEX.replace(r"|<head\b[^<>]*>", "")
        self.assertNotEqual(reference, META_CHARSET_REGEX)

        for parts in itertools.product(("<head>", "<head x>", "<head ", "</head>", "<meta ", "charset=a>", ">", "<header>"), repeat=5):
            html = "".join(parts)
            self.assertEqual(self._charset(html), extractRegexResult(reference, html), html)

        self.assertEqual(self._charset("%s<meta charset='utf-8'>" % ("<head>" * 1000)), "utf-8")

    def test_body_meta_not_hijacked(self):
        # a meta whose content merely mentions charset= in the body must not be picked up
        self.assertIsNone(self._charset('<html><head><title>t</title></head><body><meta name="d" content="learn charset=evil"></body></html>'))


class TestMalformed(unittest.TestCase):
    def test_invalid_deflate_raises(self):
        # reserved block type is rejected (Note: zlib wrapped data is a regular "deflate" as per RFC 9110);
        # body has no "<html" so decodePage surfaces it as a compression exception
        self.assertRaises(SqlmapCompressionException,
                          lambda: decodePage(b"\xff" * 10, "deflate", "text/plain"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
