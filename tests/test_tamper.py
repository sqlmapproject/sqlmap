#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Tamper scripts (all ~70): contract, robustness on a payload battery, known
transforms, and documented fragile cases.
"""

import os
import glob
import importlib
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, ROOT
bootstrap()

from lib.core.common import Backend
from lib.core.data import kb
from lib.core.enums import DBMS
from thirdparty import six

TAMPERS = sorted(os.path.basename(f)[:-3] for f in glob.glob(os.path.join(ROOT, "tamper", "*.py"))
                 if not f.endswith("__init__.py"))

# realistic, non-empty payloads (incl. unicode via escape, and a long one)
PAYLOADS = [
    "1 AND 2=2",
    "1 UNION SELECT NULL,NULL-- -",
    "1 AND (SELECT 1 FROM dual)>0",
    "1 AND '1'='1",
    "admin'-- -",
    u"1 AND name='caf\xe9'",
    "1 AND " + "A" * 64,   # modest "longer" payload
]

KNOWN_FRAGILE = set()  # percentage/escapequotes empty/None crashes were FIXED by the author; now covered below
# luanginxmore floods 4.2M parameters to overflow Lua-Nginx WAFs (the huge count is intentional).
# That padding is now built ONCE and cached, not rebuilt per request (it used to cost ~11s + 16MB on
# EVERY request). Still excluded from the battery below because the one-time cold build is slow;
# the caching itself is covered by TestLuanginxmoreCached.
HEAVY = {"luanginxmore"}

# Project contract for falsy input: tamper("") == "" and tamper(None) is None
# (the common idiom `if payload: ...; return payload` passes "" and None through unchanged).
# These tampers legitimately deviate for None: they initialize `retVal = ""` and only reassign
# it inside `if payload:`, so any falsy payload (both "" AND None) returns "" -- i.e. None is
# normalized to "" instead of being passed through. tamper("") == "" still holds for them.
NONE_RETURNS_EMPTY = {
    "sp_password",        # retVal = ""; reassigned only inside `if payload:`
    "space2dash",         # retVal = ""; reassigned only inside `if payload:`
    "space2hash",         # retVal = ""; reassigned only inside `if payload:`
    "space2morehash",     # retVal = ""; reassigned only inside `if payload:`
    "space2mssqlhash",    # retVal = ""; reassigned only inside `if payload:`
    "space2mysqldash",    # retVal = ""; reassigned only inside `if payload:`
}


class TestTamperRobustness(unittest.TestCase):
    def test_no_crash_returns_string(self):
        for name in TAMPERS:
            if name in HEAVY:
                continue
            mod = importlib.import_module("tamper.%s" % name)
            for p in PAYLOADS:
                try:
                    r = mod.tamper(p)
                except Exception as ex:
                    self.fail("tamper '%s' crashed on %r: %s" % (name, p[:25], ex))
                self.assertTrue(isinstance(r, six.string_types),
                                msg="tamper '%s' returned %s for %r" % (name, type(r).__name__, p[:25]))


class TestTamperEmptyNoneHandling(unittest.TestCase):
    def test_graceful_on_empty_and_none(self):
        # Assert the actual return contract on falsy input, not merely "does not raise":
        #   tamper("") == ""  and  tamper(None) is None
        # (NONE_RETURNS_EMPTY tampers normalize None to "" -- see comment on that set.)
        for name in TAMPERS:
            if name in KNOWN_FRAGILE or name in HEAVY:
                continue
            mod = importlib.import_module("tamper.%s" % name)

            try:
                empty_result = mod.tamper("")
            except Exception as ex:
                self.fail("tamper '%s' crashed on %r: %s" % (name, "", ex))
            self.assertEqual(empty_result, "",
                             msg="tamper '%s' returned %r for '' (expected '')" % (name, empty_result))

            try:
                none_result = mod.tamper(None)
            except Exception as ex:
                self.fail("tamper '%s' crashed on %r: %s" % (name, None, ex))
            if name in NONE_RETURNS_EMPTY:
                self.assertEqual(none_result, "",
                                 msg="tamper '%s' returned %r for None (expected '' per NONE_RETURNS_EMPTY)" % (name, none_result))
            else:
                self.assertIsNone(none_result,
                                  msg="tamper '%s' returned %r for None (expected None)" % (name, none_result))

    def test_previously_fragile_now_fixed(self):
        # regression pin: percentage/escapequotes used to crash on empty/None; now must be graceful
        import tamper.percentage as _p
        import tamper.escapequotes as _e
        self.assertEqual(_p.tamper(""), "")
        self.assertIsNone(_p.tamper(None))
        self.assertEqual(_e.tamper(""), "")
        self.assertIsNone(_e.tamper(None))


class TestKnownTransforms(unittest.TestCase):
    # authoritative input->output taken from each tamper's own doctest
    CASES = {
        "space2comment":  ("SELECT id FROM users", "SELECT/**/id/**/FROM/**/users"),
        "between":        ("1 AND A > B--", "1 AND A NOT BETWEEN 0 AND B--"),
        "charencode":     ("SELECT FIELD FROM%20TABLE",
                           "%53%45%4C%45%43%54%20%46%49%45%4C%44%20%46%52%4F%4D%20%54%41%42%4C%45"),
        "apostrophemask": ("1 AND '1'='1", "1 AND %EF%BC%871%EF%BC%87=%EF%BC%871"),
        "equaltolike":    ("SELECT * FROM users WHERE id=1", "SELECT * FROM users WHERE id LIKE 1"),
        "percentage":     ("SELECT FIELD FROM TABLE", "%S%E%L%E%C%T %F%I%E%L%D %F%R%O%M %T%A%B%L%E"),
        # additional deterministic transforms (verified stable across repeated calls)
        "space2plus":                ("1 AND 2>1", "1+AND+2>1"),
        "unionalltounion":           ("1 UNION ALL SELECT 2", "1 UNION SELECT 2"),
        "halfversionedmorekeywords": ("1 AND 2>1", "1/*!0AND 2>1"),
        "versionedkeywords":         ("1 AND 2>1", "1/*!AND*/2>1"),
        "appendnullbyte":            ("1", "1%00"),
        "base64encode":              ("1 AND 1=1", "MSBBTkQgMT0x"),
        "greatest":                  ("1 AND A>B", "1 AND GREATEST(A,B+1)=A"),
        "ifnull2ifisnull":           ("IFNULL(a,b)", "IF(ISNULL(a),b,a)"),
        "symboliclogical":           ("1 AND 2 OR 3", "1 %26%26 2 %7C%7C 3"),
        "bluecoat":                  ("1 AND 2=2", "1 AND%092 LIKE 2"),
        "apostrophenullencode":      ("'", "%00%27"),
    }

    def test_transforms(self):
        for name, (inp, expected) in self.CASES.items():
            mod = importlib.import_module("tamper.%s" % name)
            self.assertEqual(mod.tamper(inp), expected, msg="tamper '%s'(%r)" % (name, inp))


class TestBodyPadding(unittest.TestCase):
    """The junk must keep the body valid, or the target rejects each of the requests"""

    def tearDown(self):
        kb.postHint = None

    def test_bodies(self):
        import json
        import xml.dom.minidom

        from lib.core.common import padPostBody
        from lib.core.enums import POST_HINT

        padding = "abc=%s" % ("a" * 100)

        kb.postHint = POST_HINT.JSON
        self.assertEqual(json.loads(padPostBody(' {"id": "1"}', padding, '&')), {"abc": "a" * 100, "id": "1"})
        for body in ("{}", "[1]"):
            self.assertEqual(padPostBody(body, padding, '&'), body)

        kb.postHint = POST_HINT.JSON_LIKE
        self.assertTrue(padPostBody("{'id': 1}", padding, '&').startswith("{'abc': 'aaa"))

        kb.postHint = POST_HINT.XML
        for body in ("<a>1</a>", '<?xml version="1.0"?>\n<a>1</a>'):
            result = padPostBody(body, padding, '&')
            self.assertEqual(xml.dom.minidom.parseString(result).documentElement.toxml(), "<a>1</a>")
            self.assertGreater(len(result), 100)

        kb.postHint = POST_HINT.MULTIPART
        self.assertEqual(padPostBody("--x", padding, '&'), "--x")


class TestLuanginxmoreCached(unittest.TestCase):
    """luanginxmore's 4.2M-parameter padding is arbitrary and identical every request, so it must be
    built once and reused - not regenerated per request (that cost ~11s + 16MB per HTTP request,
    making the tamper unusable). xrange is shrunk so the test stays instant."""

    def test_prepend_built_once(self):
        import tamper.luanginxmore as t
        from lib.core.enums import HINT

        original = t.xrange
        t._prepend.clear()
        t.xrange = lambda n: range(min(n, 8))    # 4.2M -> 8 so the build is instant
        try:
            h1, h2 = {}, {}
            t.tamper("1 AND 2>1", hints=h1)
            t.tamper("1 AND 2>1", hints=h2)
        finally:
            t.xrange = original
            t._prepend.clear()

        # both requests must reuse the SAME cached object; a per-request rebuild yields distinct ones
        self.assertIs(h1[HINT.PREPEND], h2[HINT.PREPEND])
        self.assertEqual(h1[HINT.PREPEND].count("="), 8)


class TestTamperCount(unittest.TestCase):
    def test_expected_count(self):
        # there are currently 70 tamper scripts; floor at 70 so an accidental deletion (or a glob
        # that silently stops matching) fails loudly rather than passing on a shrunken set
        self.assertGreaterEqual(len(TAMPERS), 70, msg="expected >=70 tampers, found %d" % len(TAMPERS))


class TestSpace2CommentLineQuotes(unittest.TestCase):
    """The leading quote of a payload closes the string in the original statement, hence it must not invert
    the parity (i.e. all outer spaces were left intact, while those inside of literals were replaced)"""

    def test_quoted_injection(self):
        import re

        for name in ("space2dash", "space2hash", "space2mssqlhash", "space2mysqldash", "space2morehash"):
            tamper = importlib.import_module("tamper.%s" % name).tamper
            result = re.sub(r"((--|%23)[A-Za-z]*%0A)+", '+', tamper("1' AND 9227=9227 AND 'a b'='a b"))
            self.assertEqual(result, "1'+AND+9227=9227+AND+'a b'='a b", name)
            self.assertTrue(tamper("1' AND 9227=9227-- wXyZ").endswith("9227=9227-- wXyZ"), name)
class TestQuotedIdentifiers(unittest.TestCase):
    """Keyword-based tampers must leave (delimited) identifiers and literals that are the same as a keyword
    intact (e.g. column `name`), along with the system variables (e.g. @@VERSION)"""

    def test_intact(self):
        payload = "1 AND (SELECT `name`,\"name\",[name],'name',@@VERSION FROM users)>0"

        for name in ("multiplespaces", "versionedkeywords", "versionedmorekeywords", "halfversionedmorekeywords", "space2morehash", "uppercase", "lowercase"):
            result = importlib.import_module("tamper.%s" % name).tamper(payload)
            self.assertTrue("`name`,\"name\",[name],'name',@@version" in result.replace("VERSION", "version"), "%s: %s" % (name, result))

    def test_whole_words(self):
        for name, payload, expected in (("uppercase", "1 or corner=1", "1 OR corner=1"), ("lowercase", "1 OR CORNER=1", "1 or CORNER=1")):
            self.assertEqual(importlib.import_module("tamper.%s" % name).tamper(payload), expected)
class TestSpaceBlanksInsideComment(unittest.TestCase):
    """New line as a replacement for the space of a (trailing) '-- ' comment ends it prematurely"""

    def test_no_newline(self):
        for name in ("space2mysqlblank", "space2randomblank", "space2mssqlblank"):
            tamper = importlib.import_module("tamper.%s" % name).tamper

            for payload in ("1' ORDER BY 1-- wXyZ", "1'-- wXyZ", "1'-- -"):
                for _ in range(200):
                    comment = tamper(payload).split("--")[-1]
                    self.assertFalse("%0A" in comment or "%0D" in comment, "%s: %s" % (name, comment))
class TestAlternativeQuoting(unittest.TestCase):
    """Closing quote of the original string is not a start of a literal, while '' is an escaped quote"""

    def test_break_out(self):
        dollarquote = importlib.import_module("tamper.dollarquote").tamper
        oraclequote = importlib.import_module("tamper.oraclequote").tamper

        self.assertEqual(dollarquote("1' AND 5=5 AND 'ab'='ab"), "1' AND 5=5 AND $$ab$$='ab")
        self.assertEqual(oraclequote("1') AND 5=5 AND ('ab'='ab"), "1') AND 5=5 AND (q'[ab]'='ab")
        self.assertEqual(dollarquote("1 AND a='it''s'"), "1 AND a=$$it's$$")
        self.assertEqual(oraclequote("1 AND a='it''s'"), "1 AND a=q'[it's]'")
class TestGreaterThanReplacement(unittest.TestCase):
    """Operand has to be cut at its own parenthesis level (e.g. it is nested in case of time-based payloads)"""

    PAYLOADS = (
        ("1 AND 1=(SELECT 1 FROM (SELECT(SLEEP(1-(IF(ORD(MID((VERSION()),1,1))>64,0,1)))))a)", "ORD(MID((VERSION()),1,1))", ",0,1)))))a)"),
        ("1 AND 2=(CASE WHEN (6168>6167) THEN 1 ELSE 2 END)", "6168", ") THEN 1 ELSE 2 END)"),
        ("1 AND a=1 AND c>6167", "c", ""),
        ("1' AND ORD(MID((SELECT a FROM b WHERE c=1 AND d=2),1,1))>64 AND 'x'='x", "ORD(MID((SELECT a FROM b WHERE c=1 AND d=2),1,1))", " AND 'x'='x"),
    )

    def test_operand(self):
        for payload, operand, rest in self.PAYLOADS:
            start = payload.index(operand + '>')
            value = payload[start + len(operand) + 1:len(payload) - len(rest)]

            for name, expected in (("greatest", "GREATEST(%s,%s+1)=%s" % (operand, value, operand)), ("least", "LEAST(%s,%s)!=%s" % (operand, value, operand)), ("sign", "SIGN((%s)-(%s))=1" % (operand, value))):
                self.assertEqual(importlib.import_module("tamper.%s" % name).tamper("1 AND SUBSTR(a,1,1)>CHAR(49)"), "1 AND SUBSTR(a,1,1)>CHAR(49)")
                self.assertEqual(importlib.import_module("tamper.%s" % name).tamper(payload), payload[:start] + expected + rest)
class TestSpace2MysqlBlankCharset(unittest.TestCase):
    """%A0 is a syntax error on (default) utf8/utf8mb4 connections, turning random requests false"""

    def test_no_nbsp(self):
        tamper = importlib.import_module("tamper.space2mysqlblank").tamper
        self.assertFalse(any("%A0" in tamper("1 AND 1=1") for _ in range(200)))
class TestCommentBeforeParenthesesMysql(unittest.TestCase):
    """CAST/**/(..), COUNT/**/(..), MID/**/(..) and alike are syntax errors on MySQL"""

    def tearDown(self):
        Backend.flushForcedDbms()

    def test_ignore_space(self):
        tamper = importlib.import_module("tamper.commentbeforeparentheses").tamper
        payload = "1 AND ORD(MID((SELECT IFNULL(CAST(COUNT(*) AS CHAR),0x20)),1,1))>64"

        Backend.forceDbms(DBMS.MYSQL)
        self.assertEqual(tamper(payload), "1 AND ORD/**/(MID((SELECT IFNULL/**/(CAST(COUNT(*) AS CHAR),0x20)),1,1))>64")
        self.assertEqual(tamper("1 UNION SELECT JSON_ARRAYAGG(a) FROM b"), "1 UNION SELECT JSON_ARRAYAGG(a) FROM b")

        Backend.forceDbms(DBMS.PGSQL)
        self.assertTrue("CAST/**/(COUNT/**/(*)" in tamper(payload))
class TestBinaryIsNull(unittest.TestCase):
    """'IS [NOT] binary NULL' is a syntax error"""

    def test_is_null(self):
        tamper = importlib.import_module("tamper.binary").tamper
        self.assertEqual(tamper("1 AND (SELECT a FROM b WHERE c IS NOT NULL) IS NULL"), "1 AND (SELECT a FROM b WHERE c IS NOT NULL) IS NULL")
        self.assertEqual(tamper("1 UNION ALL SELECT NULL"), "1 UNION ALL SELECT binary NULL")
class TestNumericPrefixQuoted(unittest.TestCase):
    """Leading number that is inside of a string (i.e. quoted injection) has to stay intact"""

    def test_quoted(self):
        for name in ("castprefix", "odbcbrace"):
            tamper = importlib.import_module("tamper.%s" % name).tamper

            for payload in ("1' AND 1=1 AND 'a'='a", "1\") AND 1=1-- -", "1%' AND 1=1 AND 'a%'='a"):
                self.assertEqual(tamper(payload), payload)

            self.assertNotEqual(tamper("1) AND 1=1"), "1) AND 1=1")
class TestDigitBeforeUnion(unittest.TestCase):
    """Only a number can be glued with the UNION (i.e. not an identifier ending with a digit)"""

    def test_identifier(self):
        for name in ("0eunion", "dunion"):
            tamper = importlib.import_module("tamper.%s" % name).tamper
            self.assertEqual(tamper("1' AND a=(SELECT b FROM t1 UNION ALL SELECT 2)"), "1' AND a=(SELECT b FROM t1 UNION ALL SELECT 2)")
class TestQuote2ltatPipes(unittest.TestCase):
    """Word boundary after '||' made that alternative (basically) unreachable"""

    def test_pipes(self):
        self.assertEqual(importlib.import_module("tamper.quote2ltat").tamper("' || 1=1-- -"), "'<@ || 1=1-- -")
class TestScientificIgnoreSpace(unittest.TestCase):
    """MySQL requires the parentheses right after the name for all of these functions, not just for MID, CAST and COUNT"""

    def test_functions(self):
        tamper = importlib.import_module("tamper.scientific").tamper

        for name in ("MID", "CAST", "COUNT", "MAX", "SUBSTRING", "GROUP_CONCAT"):
            self.assertTrue("%s(" % name in tamper("1 AND ORD(%s(a))" % name), name)
class TestCharEncodeUnicode(unittest.TestCase):
    """Non-ASCII characters have to be encoded as bytes (e.g. 'c' with caron was '%10D')"""

    def test_unicode(self):
        self.assertEqual(importlib.import_module("tamper.charencode").tamper(u"\u010d\xe9"), "%C4%8D%C3%A9")
        self.assertEqual(importlib.import_module("tamper.chardoubleencode").tamper(u"\u010d\xe9"), "%25C4%258D%25C3%25A9")
class TestPlusToConcatMultiple(unittest.TestCase):
    """Separate concatenations (e.g. second UNION SELECT or the next column) must not be merged"""

    def test_multiple(self):
        payload = "1 UNION ALL SELECT CHAR(65)+CHAR(66)+(SELECT CHAR(67)+'d'),CHAR(69)+x+CHAR(70) FROM a WHERE b=CHAR(71)+CHAR(72)"
        self.assertEqual(importlib.import_module("tamper.plus2concat").tamper(payload), "1 UNION ALL SELECT CONCAT(CHAR(65),CHAR(66))+(SELECT CONCAT(CHAR(67),'d')),CONCAT(CHAR(69),x,CHAR(70)) FROM a WHERE b=CONCAT(CHAR(71),CHAR(72))")
        self.assertEqual(importlib.import_module("tamper.plus2fnconcat").tamper(payload), "1 UNION ALL SELECT {fn CONCAT(CHAR(65),CHAR(66))}+(SELECT {fn CONCAT(CHAR(67),'d')}),{fn CONCAT({fn CONCAT(CHAR(69),x)},CHAR(70))} FROM a WHERE b={fn CONCAT(CHAR(71),CHAR(72))}")
class TestSymbolicLogicalBetween(unittest.TestCase):
    """'BETWEEN x && y' is a syntax error (e.g. '--tamper=between,symboliclogical')"""

    def test_chained_with_between(self):
        payload = importlib.import_module("tamper.between").tamper("1 AND ORD(MID(VERSION(),1,1))>64")
        self.assertEqual(importlib.import_module("tamper.symboliclogical").tamper(payload), "1 %26%26 ORD(MID(VERSION(),1,1)) NOT BETWEEN 0 AND 64")
class TestHex2CharPrefix(unittest.TestCase):
    """Shorter hexadecimal value being a prefix of a longer one, along with the odd number of digits"""

    def test_values(self):
        tamper = importlib.import_module("tamper.hex2char").tamper
        self.assertEqual(tamper("1 AND a=0x41 OR a=0x4142 OR a=0x141"), "1 AND a=CHAR(65) OR a=CONCAT(CHAR(65),CHAR(66)) OR a=CONCAT(CHAR(1),CHAR(65))")
class TestHtmlEncodeUnicode(unittest.TestCase):
    """Reapplying on non-ASCII characters raised ValueError in case of Python 2"""

    def test_idempotent(self):
        tamper = importlib.import_module("tamper.htmlencode").tamper
        self.assertEqual(tamper(u"&#8364;&#32;1"), u"&#8364;&#32;1")
class TestEqualToLikeAssignment(unittest.TestCase):
    """'SET @x LIKE 0x30' is a syntax error (i.e. all Microsoft SQL Server stacked queries were invalid)"""

    def test_assignment(self):
        self.assertEqual(importlib.import_module("tamper.equaltolike").tamper("1;DECLARE @x CHAR(9);SET @x=0x303a303a35;IF(1=1) WAITFOR DELAY @x"), "1;DECLARE @x CHAR(9);SET @x=0x303a303a35;IF(1 LIKE 1) WAITFOR DELAY @x")

class TestBetweenOperand(unittest.TestCase):
    """Right operand has to be taken as a whole, while the rest of the query has to stay separated from it"""

    def test_equal(self):
        tamper = importlib.import_module("tamper.between").tamper
        self.assertEqual(tamper("1 AND (SELECT a FROM b WHERE c=0x41 LIMIT 0,1)=1"), "1 AND (SELECT a FROM b WHERE c BETWEEN 0x41 AND 0x41 LIMIT 0,1)=1")
        self.assertEqual(tamper("1 AND (SELECT a FROM b JOIN c ON b.id=foo.dbo.c.id WHERE d=1)=1"), "1 AND (SELECT a FROM b JOIN c ON b.id BETWEEN foo.dbo.c.id AND foo.dbo.c.id WHERE d=1)=1")
        self.assertEqual(tamper("1 AND A=B-- wXyZ"), "1 AND A BETWEEN B AND B-- wXyZ")

        self.assertEqual(tamper("1 AND A=BINARY 0x41"), "1 AND A BETWEEN BINARY 0x41 AND BINARY 0x41")

        for payload in ("1 AND A=CHAR(65)+CHAR(66)", "1 AND A=CHR(65)||CHR(66)", "1 AND A=N'foo'"):
            self.assertEqual(tamper(payload), payload)

    def test_system_columns(self):
        self.assertEqual(importlib.import_module("tamper.between").tamper("1 UNION ALL SELECT a FROM b WHERE b.attnum>0 AND c=1"), "1 UNION ALL SELECT a FROM b WHERE b.attnum NOT BETWEEN -99 AND 0 AND c=1")

class TestSpace2CommentLineComment(unittest.TestCase):
    """'--/**/' is not a comment on MySQL"""

    def tearDown(self):
        Backend.flushForcedDbms()

    def test_trailing_comment(self):
        for name, blank in (("space2comment", "/**/"), ("space2morecomment", "/**_**/")):
            tamper = importlib.import_module("tamper.%s" % name).tamper

            Backend.forceDbms(DBMS.MYSQL)
            self.assertEqual(tamper("1' ORDER BY 1-- wXyZ"), "1' ORDER BY 1--\twXyZ".replace(' ', blank))
            self.assertEqual(tamper("1-- wXyZ"), "1--\twXyZ")

            Backend.forceDbms(DBMS.PGSQL)
            self.assertEqual(tamper("1' ORDER BY 1-- wXyZ"), "1' ORDER BY 1-- wXyZ".replace(' ', blank))


class TestSpaceInsideIdentifier(unittest.TestCase):
    """Space inside of a quoted identifier (e.g. `order items`) is a part of its name"""

    def test_intact(self):
        for name in ("space2comment", "space2morecomment", "space2dash", "space2hash", "space2mssqlhash", "space2mysqldash", "space2morehash", "space2mssqlblank", "space2mysqlblank", "space2randomblank", "space2plus"):
            tamper = importlib.import_module("tamper.%s" % name).tamper

            for identifier in ("`foo bar`", "[foo bar]", "\"foo bar\"", "[foo's bar]", "'[foo bar'", "\"a] b\"", "\"a [b c] d\"", "\"a ` b\""):
                result = tamper("1 AND (SELECT id FROM %s WHERE 1=1)=1" % identifier)
                self.assertTrue(identifier in result, "%s: %s" % (name, result))
                self.assertEqual(result.count(' '), identifier.count(' '), "%s: %s" % (name, result))


class TestKeywordInsideIdentifier(unittest.TestCase):
    """Keyword can be just a part of the quoted identifier (e.g. `order items`)"""

    def test_intact(self):
        payload = "1 AND (SELECT `user name`,[date of order],'select one' FROM foo.`order by items` WHERE \"from\"=1)>0"

        for name in ("multiplespaces", "versionedkeywords", "versionedmorekeywords", "halfversionedmorekeywords", "uppercase", "lowercase", "randomcase"):
            tamper = importlib.import_module("tamper.%s" % name).tamper
            result = tamper(payload.upper() if name == "lowercase" else payload)

            for _ in ("`user name`", "[date of order]", "'select one'", "`order by items`", "\"from\""):
                self.assertTrue((_.upper() if name == "lowercase" else _) in result, "%s: %s" % (name, result))

        # names of tables can be case-sensitive (MySQL)
        for name in ("uppercase", "randomcase"):
            result = importlib.import_module("tamper.%s" % name).tamper("(select super_priv from mysql.user where user=0x41)=0x59")
            self.assertTrue(" mysql.user " in result and "select" not in result and " user=" not in result, result)

        # part of a dictionary view name
        self.assertTrue("v$version" in importlib.import_module("tamper.multiplespaces").tamper("SELECT banner FROM v$version WHERE ROWNUM=1"))

        # Note: only the keywords are checked, as spaces are (also) being replaced
        self.assertFalse(re.search(r"(?i)`order%23[a-z]+%0A%23", importlib.import_module("tamper.space2morehash").tamper(payload)))

        for name in ("multiplespaces", "versionedkeywords", "versionedmorekeywords", "uppercase", "randomcase"):
            self.assertNotEqual(importlib.import_module("tamper.%s" % name).tamper("1 and a from `x` and b"), "1 and a from `x` and b")


class TestMultipleUnions(unittest.TestCase):
    """Payload can have more than one UNION (e.g. the one used for checking if multiple rows can be retrieved)"""

    def test_multiple(self):
        payload = "1 UNION ALL SELECT NULL,CONCAT(1,2) UNION ALL SELECT NULL,3-- wXyZ"
        self.assertEqual(importlib.import_module("tamper.unionvalues").tamper(payload), "1 UNION ALL VALUES (NULL,CONCAT(1,2)) UNION ALL VALUES (NULL,3)-- wXyZ")
        self.assertEqual(importlib.import_module("tamper.unionvaluesrow").tamper(payload), "1 UNION ALL VALUES ROW(NULL,CONCAT(1,2)) UNION ALL VALUES ROW(NULL,3)-- wXyZ")
        self.assertEqual(importlib.import_module("tamper.misunion").tamper(payload), "1-.1UNION ALL SELECT NULL,CONCAT(1,2) UNION ALL SELECT NULL,3-- wXyZ")

        payload = "1 UNION ALL SELECT (SELECT 1 UNION SELECT 1),2-- wXyZ"
        self.assertEqual(importlib.import_module("tamper.unionvalues").tamper(payload), payload)


class TestSpaceInsideOriginalValue(unittest.TestCase):
    """Blanks of the original parameter value (e.g. ?name=claw hammer) are a part of the string in the original
    statement, hence their replacement makes the condition of such statement (and the injection) false"""

    def test_intact(self):
        import re

        for name in ("space2comment", "space2morecomment", "space2dash", "space2hash", "space2mssqlhash", "space2mysqldash", "space2morehash", "space2mssqlblank", "space2mysqlblank", "space2randomblank", "space2plus"):
            tamper = importlib.import_module("tamper.%s" % name).tamper

            for payload in ("claw hammer' AND 1=1 AND 'a b'='a b", "claw hammer') AND 1=1 AND ('a b'='a b", "claw hammer%\" OR 1=1 AND \"a b\"=\"a b", "claw hammer';SELECT 'a b'='a b"):
                result = tamper(payload)
                self.assertTrue(result.startswith("claw hammer"), "%s: %s" % (name, result))
                self.assertTrue(re.search(r"a b['\"]=['\"]a b\Z", result), "%s: %s" % (name, result))
                self.assertEqual(result.count(' '), 3, "%s: %s" % (name, result))

            for payload in ("claw hammer' || 1=1-- -", "claw hammer' -- x", "claw hammer' /*x*/ OR 1=1"):
                result = tamper(payload)
                self.assertTrue(result.startswith("claw hammer'"), "%s: %s" % (name, result))

            self.assertEqual(tamper("claw hammer"), "claw hammer", name)
            self.assertEqual(tamper("1 AND 'a b'='a c'").count(' '), 2, name)


class TestSqlInsideOriginalValue(unittest.TestCase):
    """Original parameter value which looks like SQL (e.g. ?name=gold and silver) has to stay intact"""

    def test_intact(self):
        for name, value in (("symboliclogical", "gold and silver"), ("equaltolike", "a=b c"), ("equaltorlike", "a=b c"), ("bluecoat", "a=b c"), ("modsecurityversioned", "claw hammer"), ("modsecurityzeroversioned", "claw hammer")):
            tamper = importlib.import_module("tamper.%s" % name).tamper
            self.assertTrue(tamper("%s' AND 1=1-- -" % value).startswith("%s'" % value), name)
            self.assertNotEqual(tamper("%s' AND 1=1-- -" % value), "%s' AND 1=1-- -" % value, name)

        for name in ("uppercase", "randomcase", "versionedkeywords", "versionedmorekeywords", "halfversionedmorekeywords", "space2morehash"):
            self.assertTrue(importlib.import_module("tamper.%s" % name).tamper("order%' AND 1=1-- -").startswith("order%'"), name)


class TestNegatedComparison(unittest.TestCase):
    """'NOT a>b' has to be replaced as 'NOT (a>b)' (e.g. payload '-1 OR NOT [INFERENCE]')"""

    def test_not(self):
        for name, expected in (("greatest", "1 OR NOT GREATEST(A,B+1)=A"), ("least", "1 OR NOT LEAST(A,B)!=A"), ("sign", "1 OR NOT SIGN((A)-(B))=1")):
            self.assertEqual(importlib.import_module("tamper.%s" % name).tamper("1 OR NOT A>B"), expected)


class TestPlusConcatPerformance(unittest.TestCase):
    def test_many_literals(self):
        import time

        literal = "+".join("CHAR(%d)" % _ for _ in range(65, 74))
        payload = "1 AND a NOT IN (%s)" % ",".join([literal] * 60)
        start = time.time()
        self.assertEqual(importlib.import_module("tamper.plus2concat").tamper(payload), "1 AND a NOT IN (%s)" % ",".join(["CONCAT(%s)" % literal.replace("+", ",")] * 60))
        self.assertTrue(time.time() - start < 3)


class TestModsecurityVersionedQuoted(unittest.TestCase):
    """Last string of the quoted payload is closed by the original statement, hence it can't be inside of the comment"""

    def test_quoted(self):
        import re

        for name in ("modsecurityversioned", "modsecurityzeroversioned"):
            tamper = importlib.import_module("tamper.%s" % name).tamper

            for payload, expected in (("1' AND 5=5 AND 'a b'='a b", "1' /*!AND 5=5 AND 'a b'=*/'a b"), ("1\") AND 5=5 AND (\"a\"=\"a", "1\") /*!AND 5=5 AND (\"a\"=*/\"a"), ("1' AND 'a'='a'-- -", "1' /*!AND 'a'='a'*/-- -"), ("1 AND 'a'='a'", "1 /*!AND 'a'='a'*/")):
                self.assertEqual(re.sub(r"!\d{5}", "!", tamper(payload)), expected)


class TestSleep2GetLock(unittest.TestCase):
    def test_other_functions(self):
        tamper = importlib.import_module("tamper.sleep2getlock").tamper
        self.assertTrue(tamper("1 AND SLEEP(5)").startswith("1 AND GET_LOCK('"))
        self.assertEqual(tamper("1 AND PG_SLEEP(5)"), "1 AND PG_SLEEP(5)")


class TestPlusToConcatParentheses(unittest.TestCase):
    def test_end_in_other_expression(self):
        # e.g. (blind) enumeration of tables on Microsoft SQL Server
        payload = "(SELECT a FROM b ORDER BY c+CHAR(46)+d)=(CHAR(100)+CHAR(98))"
        self.assertEqual(importlib.import_module("tamper.plus2concat").tamper(payload), "(SELECT a FROM b ORDER BY c+CHAR(46)+d)=(CONCAT(CHAR(100),CHAR(98)))")
        self.assertEqual(importlib.import_module("tamper.plus2fnconcat").tamper(payload), "(SELECT a FROM b ORDER BY c+CHAR(46)+d)=({fn CONCAT(CHAR(100),CHAR(98))})")


class TestLiteralStartingLikeClosingQuote(unittest.TestCase):
    def test_opening_quote(self):
        for name, payload, expected in (
            ("dollarquote", "1 AND COALESCE(a,' ')='x'", "1 AND COALESCE(a,$$ $$)=$$x$$"),
            ("oraclequote", "1 AND COALESCE(a,' ')='x'", "1 AND COALESCE(a,q'[ ]')=q'[x]'"),
            ("space2plus", "1 AND a='#' AND b=1", "1+AND+a='#'+AND+b=1"),
            ("equaltolike", "1 AND a='+' AND b=1", "1 AND a LIKE '+' AND b LIKE 1"),
        ):
            self.assertEqual(importlib.import_module("tamper.%s" % name).tamper(payload), expected)

    def test_closing_quote(self):
        # value of the parameter can end like the SQL preceding an opening quote (e.g. base64 padding)
        for value in ("abc=", "a(", "claw hammer ", "rock and roll", "someone else", "I would like"):
            payload = "%s' AND 'x'='x" % value
            self.assertEqual(importlib.import_module("tamper.dollarquote").tamper(payload), "%s' AND $$x$$='x" % value)

    def test_blindbinary(self):
        previous = Backend.getForcedDbms()
        Backend.forceDbms(DBMS.PGSQL)
        try:
            self.assertEqual(importlib.import_module("tamper.blindbinary").tamper("1 AND COALESCE(x,' ')='a::b'"), "1 AND (CASE/*x*/WHEN x IS NOT NULL THEN x ELSE ' ' END)='a::b'")
        finally:
            kb.forcedDbms = previous


if __name__ == "__main__":
    unittest.main(verbosity=2)
