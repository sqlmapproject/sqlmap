#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

The blind-SQLi extraction engine (lib/techniques/blind/inference.py bisection).

This is the actual algorithm that pulls data out one character at a time over a
boolean/blind oracle - the heart of sqlmap. It is normally network-coupled, so
here we drive the REAL bisection() against a mock oracle: Request.queryPage is
replaced with a function that decodes the forged payload (we control the payload
template, so it is trivially parseable) and answers the comparison against a
known secret. If bisection's binary search, charset narrowing, or value assembly
regress, these go red - without a live target.

Also asserts the search is logarithmic (binary search), not a linear scan of the
character space.
"""

import os
import re
import sqlite3
import struct
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms, restore_attrs, save_attrs
bootstrap()

from lib.core.data import conf, kb, queries
from lib.core.datatype import AttribDict
from lib.core.common import getCurrentThreadData, getTechnique, setTechnique
from lib.core.enums import DBMS, PAYLOAD
from lib.core.enums import ADJUST_TIME_DELAY
from lib.core.enums import CHARSET_TYPE
from lib.core.settings import PAYLOAD_DELIMITER
from lib.request.connect import Connect
import lib.techniques.blind.inference as inf
from plugins.dbms.sqlite import SQLiteMap

assert SQLiteMap

# bisection does: safeStringFormat(payload, (expression, idx, posValue)); '>' is the
# greater-char marker (swapped to '=' on the final equality check). We pass a parseable
# template so the mock oracle can recover (idx, operator, threshold).
TEMPLATE = "EXPR=%s IDX=%d CMP>%d"
_PARSE = re.compile(r"IDX=(\d+) CMP(.)(\d+)")

# conf/kb knobs bisection reads on the simple single-threaded, no-prediction path
_CONF = {"threads": 1, "api": False, "verbose": 0, "hexConvert": False,
         "charset": None, "firstChar": None, "lastChar": None, "timeSec": 5}
_KB = {"partRun": None, "safeCharEncode": False, "bruteMode": False, "fileReadMode": False,
       "disableShiftTable": False, "originalTimeDelay": 5, "prependFlag": False}


class _EngineCase(unittest.TestCase):
    def setUp(self):
        self._saved_conf = {k: conf.get(k) for k in _CONF}
        self._saved_kb = {k: kb.get(k) for k in _KB}
        self._saved_qp = Connect.__dict__["queryPage"]
        self._saved_processChar = kb.data.get("processChar")
        self._saved_counters = kb.get("counters")
        for k, v in _CONF.items():
            conf[k] = v
        for k, v in _KB.items():
            kb[k] = v
        kb.data.processChar = None
        # getCounter()/kb.counters is a cumulative per-technique query tally; reset it so each test
        # measures only its own extraction (bisection returns the absolute counter, not a per-call delta)
        kb.counters = {}
        set_dbms("MySQL")

    def tearDown(self):
        for k, v in self._saved_conf.items():
            conf[k] = v
        for k, v in self._saved_kb.items():
            kb[k] = v
        kb.data.processChar = self._saved_processChar
        kb.counters = self._saved_counters
        Connect.queryPage = self._saved_qp
        inf.Request.queryPage = self._saved_qp

    def _extract(self, secret, charsetType=None):
        def oracle(payload=None, *args, **kwargs):
            m = _PARSE.search(payload)
            idx, op, threshold = int(m.group(1)), m.group(2), int(m.group(3))
            ch = ord(secret[idx - 1]) if 0 <= idx - 1 < len(secret) else 0
            return (ch > threshold) if op == ">" else (ch == threshold)

        Connect.queryPage = staticmethod(oracle)
        inf.Request.queryPage = staticmethod(oracle)
        td = getCurrentThreadData()
        td.shared.value = ""
        td.shared.index = [0]
        td.shared.start = 0
        td.shared.count = 0
        count, value = inf.bisection(TEMPLATE, "SELECT secret", length=len(secret), charsetType=charsetType)
        return value, count


class TestBisectionExtraction(_EngineCase):
    # NOTE: the alpha / numeric / mixed cases are NOT redundant - getChar has per-class
    # "first character" position heuristics (distinct branches for a-z, A-Z and 0-9 at
    # inference.py ~331-336), so each character class exercises a different code path.
    def test_single_char(self):
        value, _ = self._extract("X")
        self.assertEqual(value, "X")

    def test_alpha(self):
        value, _ = self._extract("AdminUser")    # exercises the a-z / A-Z heuristic branch
        self.assertEqual(value, "AdminUser")

    def test_alphanumeric(self):
        value, _ = self._extract("admin123")
        self.assertEqual(value, "admin123")

    def test_with_spaces_and_symbols(self):
        value, _ = self._extract("p@ss W0rd!")
        self.assertEqual(value, "p@ss W0rd!")

    def test_numeric_string(self):
        value, _ = self._extract("4815162342")    # exercises the 0-9 heuristic branch
        self.assertEqual(value, "4815162342")

    def test_longer_value(self):
        secret = "The quick brown fox 0123456789"
        value, _ = self._extract(secret)
        self.assertEqual(value, secret)


class TestUnicodeExpansion(_EngineCase):
    """charsetType=None starts with a 0..127 table and gradually expands it (shiftTable) to
    reach higher code points. This test exercises the FIRST expansion step (code points
    128..1023) via Latin-1 chars, where the per-byte oracle model is exact.

    NOTE: kb.disableShiftTable is an INTENTIONAL session-level safety latch (sqlmap author's
    design): once expansion runs all the way to the top - only reachable by a code point above
    0xFFFFF, or by a misbehaving always-TRUE oracle - it disables further expansion to prevent
    runaway / erroneous extraction. That is deliberate, so this test does NOT assert that
    expansion survives across such an event.

    (Code points >= 256 are retrieved/assembled byte-wise in real runs - decodeIntToUnicode
    splits them into a byte sequence - so a simple ord()-based mock oracle only models the
    single-byte range; those are out of scope here.)"""

    def test_extracts_latin1_via_first_expansion(self):
        for s in (u"caf\xe9", u"\xfcber", u"ni\xf1o", u"\xe9\xe8\xea\xeb"):
            self.assertEqual(self._extract(s)[0], s, msg="expansion extraction failed for %r" % s)

    def test_extracts_first_character_of_each_expansion(self):
        # the very first (U+0080, U+0400, U+2000) and the last ones of the (gradually) expanded ranges
        set_dbms("SQLite")
        for char in (u"\x80", u"\u0400", u"\u2000", u"\u03ff", u"\u1fff", u"\uffff"):
            secret = u"a%sb" % char
            self.assertEqual(self._extract(secret)[0], secret)


class TestMysqlMultibyteExpansion(_EngineCase):
    """Regression guard for the shiftTable expansion ceiling (getChar, inference.py ~671).

    MySQL's ORD() returns the byte-composite integer of a multibyte UTF-8 character (e.g. CJK
    U+4E2D -> UTF-8 E4 B8 AD -> 0xE4B8AD = 14989485), and decodeIntToUnicode reconstructs the
    character back from that integer. The gradual unicode expansion must therefore be able to
    reach MySQL's full 3-byte ORD range (up to 0xEFBFBF = 15728575). A table whose ceiling
    stops below that (as [2, 2, 3, 3, 3] did, ceiling 0xFFFFF = 1048575) silently truncates or
    garbles every CJK and non-Latin >= U+0800 value on the most common DBMS - see issue #5171.

    Unlike TestUnicodeExpansion (which models a single-byte oracle via ord()), this oracle
    models MySQL ORD() as the char's UTF-8 bytes read big-endian, exercising the real high
    code-point path end to end."""

    def _extract_ord(self, secret):
        def mysql_ord(ch):
            value = 0
            for octet in bytearray(ch.encode("utf-8")):
                value = (value << 8) | octet
            return value

        def oracle(payload=None, *args, **kwargs):
            m = _PARSE.search(payload)
            idx, op, threshold = int(m.group(1)), m.group(2), int(m.group(3))
            ch = mysql_ord(secret[idx - 1]) if 0 <= idx - 1 < len(secret) else 0
            return (ch > threshold) if op == ">" else (ch == threshold)

        Connect.queryPage = staticmethod(oracle)
        inf.Request.queryPage = staticmethod(oracle)
        td = getCurrentThreadData()
        td.shared.value = ""
        td.shared.index = [0]
        td.shared.start = 0
        td.shared.count = 0
        count, value = inf.bisection(TEMPLATE, "SELECT secret", length=len(secret), charsetType=None)
        return value, count

    def test_extracts_3byte_cjk(self):
        # U+4E2D/U+6587 are CJK; each returned None (truncation) / '?' under the regressed ceiling
        for s in (u"\u4e2d", u"\u4e2d\u6587", u"A\u4e2dZ", u"\u4e2d123"):
            self.assertEqual(self._extract_ord(s)[0], s, msg="3-byte extraction failed for %r" % s)

    def test_extracts_near_max_3byte(self):
        # U+FFFD -> UTF-8 EF BF BD -> ORD 0xEFBFBD, just under the 0xEFBFBF 3-byte ceiling
        self.assertEqual(self._extract_ord(u"\ufffd")[0], u"\ufffd")

    def test_2byte_still_extracts(self):
        # guard: raising the ceiling must not disturb the (unchanged) 2-byte path
        self.assertEqual(self._extract_ord(u"caf\xe9")[0], u"caf\xe9")


class TestMaxDBSpaces(_EngineCase):
    def _extractMaxDB(self, secret, **kwargs):
        payload = queries[DBMS.MAXDB].inference.query

        def oracle(payload=None, *args, **kwargs):
            match = re.search(r"(?s)LENGTH\(.+ >= (\d+)", payload)
            if match:
                return len(secret) >= int(match.group(1))
            idx, operator, char = re.search(r"(?s),(\d+),1\)(>|=)'(.)'", payload).groups()
            current = secret[int(idx) - 1:int(idx)] or ' '      # Note: space(s) after the end of the value
            rank = lambda value: -1 if value == ' ' else ord(value)
            return rank(current) > rank(char) if operator == '>' else rank(current) == rank(char)

        Connect.queryPage = staticmethod(oracle)
        inf.Request.queryPage = staticmethod(oracle)
        td = getCurrentThreadData()
        td.shared.value, td.shared.index, td.shared.start, td.shared.count = "", [0], 0, 0
        return inf.bisection("1 AND %s" % payload, "SELECT secret", **kwargs)[1]

    def test_spaces_and_underscores(self):
        # value of the space character is lower than any other on SAP MaxDB (i.e. same as the end of the value)
        set_dbms("SAP MaxDB")
        for secret in ("a b", "first_user with_underscore", "v  two     five_x%", " x"):
            self.assertEqual(self._extractMaxDB(secret), secret)

    def test_cast(self):
        self.assertNotIn("REPLACE", queries[DBMS.MAXDB].cast.query)


class TestSearchIsLogarithmic(_EngineCase):
    def test_query_count_is_sublinear_in_charset(self):
        # GOAL: catch a regression from binary search to a linear/per-codepoint scan.
        # Observed cost is ~6-22 queries/char (it varies: the first-char heuristic's benefit
        # depends on ambient kb/conf state, so a tighter bound would flake). A linear scan of the
        # 128-char ASCII space would be ~128/char (~3840 for 30 chars). Bound at 40/char cleanly
        # separates "logarithmic" (passes) from "linearized" (fails) without being flaky.
        secret = "x" * 30
        _, count = self._extract(secret)
        self.assertLess(count, len(secret) * 40,
                        msg="bisection used %d queries for %d chars (~%.1f/char) - search regressed toward linear?"
                            % (count, len(secret), count / float(len(secret))))


class TestCharComparisonHuffman(unittest.TestCase):
    """Huffman set-membership retrieval on '%c' (character comparison) inference templates.

    Driven against a real SQLite engine (each generated payload is executed as a full SQL boolean
    expression), so the escaping, membership lists, end-of-string detection and Unicode fallback all
    go through the actual dialect rather than a parser's imitation of it."""

    _CONF = ("threads", "api", "verbose", "direct", "timeSec", "hexConvert", "charset", "firstChar",
             "lastChar", "noHuffman", "binaryFields", "eta")
    _KB = ("partRun", "safeCharEncode", "bruteMode", "fileReadMode", "disableShiftTable", "prependFlag",
           "originalTimeDelay", "counters", "disableHuffman", "huffmanModel", "huffmanValidated",
           "huffmanProbes", "huffmanEscapes", "huffmanNullEnd", "lowCardCache", "dumpCharset",
           "dumpCharsetStable", "dumpLengths", "dumpMatch", "litmusCounter", "reliabilityAlarm",
           "threadContinue", "multiThreadMode", "commonOutputs", "trueAnswers")

    def setUp(self):
        self._saved_conf = {k: conf.get(k) for k in self._CONF}
        self._saved_kb = {k: kb.get(k) for k in self._KB}
        self._saved_qp = Connect.__dict__["queryPage"]
        self._saved_processChar = kb.data.get("processChar")
        self._saved_inj_data = kb.injection.data

        for k, v in (("threads", 1), ("api", False), ("verbose", 0), ("direct", False), ("timeSec", 5),
                     ("hexConvert", False), ("charset", None), ("firstChar", None), ("lastChar", None),
                     ("noHuffman", False), ("binaryFields", None), ("eta", False)):
            conf[k] = v
        for k, v in (("partRun", None), ("safeCharEncode", False), ("bruteMode", False), ("fileReadMode", False),
                     ("disableShiftTable", False), ("prependFlag", False), ("originalTimeDelay", 5),
                     ("counters", {}), ("disableHuffman", False), ("huffmanModel", {}), ("huffmanValidated", False),
                     ("huffmanProbes", 0), ("huffmanEscapes", 0), ("huffmanNullEnd", False), ("lowCardCache", {}),
                     ("dumpCharset", {}), ("dumpCharsetStable", {}), ("dumpLengths", {}),
                     ("dumpMatch", {"history": [], "table": {}, "accuracy": {}}), ("litmusCounter", 0),
                     ("reliabilityAlarm", False), ("threadContinue", True), ("multiThreadMode", False),
                     ("commonOutputs", None)):
            kb[k] = v
        kb.data.processChar = None
        kb.injection.data = {}
        set_dbms(DBMS.SQLITE)

    def tearDown(self):
        for k, v in self._saved_conf.items():
            conf[k] = v
        for k, v in self._saved_kb.items():
            kb[k] = v
        kb.data.processChar = self._saved_processChar
        kb.injection.data = self._saved_inj_data
        Connect.queryPage = self._saved_qp
        inf.Request.queryPage = self._saved_qp

    def _extract(self, secret, no_huffman=False, length="auto", charsetType=None, outage=None, answer=False):
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE v (s TEXT)")
        db.execute("INSERT INTO v VALUES (?)", (secret,))

        def oracle(*args, **kwargs):
            retVal = _oracle(*args, **kwargs)
            kb.trueAnswers = kb.trueAnswers + 1 if retVal else 0    # Note: as by Connect.queryPage()
            return retVal

        def _oracle(payload=None, *args, **kwargs):
            if outage and outage():
                getCurrentThreadData().lastPage = "<html>product found</html>" if answer else "Please log in to continue"
                return answer
            sql = "SELECT CASE WHEN (%s) THEN 1 ELSE 0 END" % payload
            try:
                row = db.execute(sql).fetchone()
            except Exception as ex:
                raise AssertionError("invalid SQL generated: %s (%s)" % (sql, ex))
            getCurrentThreadData().lastPage = "<html>product found</html>" if row and row[0] else "<html>nothing here</html>"
            return bool(row and row[0])

        Connect.queryPage = staticmethod(oracle)
        inf.Request.queryPage = staticmethod(oracle)
        kb.data.processChar = None
        kb.disableHuffman = False
        kb.huffmanModel = {}
        kb.huffmanValidated = False
        kb.huffmanProbes = 0
        kb.huffmanEscapes = 0
        kb.huffmanNullEnd = False
        kb.lowCardCache = {}
        kb.dumpCharset = {}
        kb.dumpCharsetStable = {}
        kb.dumpLengths = {}
        kb.dumpMatch = {"history": [], "table": {}, "accuracy": {}}
        kb.litmusCounter = 0
        kb.reliabilityAlarm = False
        kb.counters = {}
        conf.noHuffman = no_huffman
        td = getCurrentThreadData()
        td.shared.value = ""
        count, value = inf.bisection("SUBSTR((%s),%d,1)>'%c'", "SELECT s FROM v",
                                     length=len(secret) if length == "auto" else length, charsetType=charsetType, dump=True)
        db.close()
        huffmanProbes = kb.huffmanProbes
        return value, count, huffmanProbes

    def test_extracts_ascii_and_punctuation(self):
        for secret in ("luther", "a%'b\\c", "Hello, World! 123", "  spaces  "):
            value, _, probes = self._extract(secret)
            self.assertEqual(value, secret)
            self.assertGreater(probes, 0, "Huffman path did not engage for %r" % secret)

    def test_extracts_without_length(self):
        value, _, probes = self._extract("luther", length=None)
        self.assertEqual(value, "luther")
        self.assertGreater(probes, 0)

    def test_unicode_falls_back_to_bisection(self):
        for secret in (u"caf\xe9", u"a\u4e2dZ"):
            value, _, _ = self._extract(secret)
            self.assertEqual(value, secret)

    def test_blank_instead_of_number(self):
        # NULL is retrieved as a blank, also when a number (e.g. length) is expected
        value, count, _ = self._extract(" ", length=None, charsetType=CHARSET_TYPE.DIGITS)
        self.assertFalse(value)
        self.assertLess(count, 10)
        self.assertEqual(self._extract("105", length=None, charsetType=CHARSET_TYPE.DIGITS)[0], "105")

    def test_failing_query(self):
        # e.g. DBMS error for the query itself (while everything else works) being recognized as TRUE
        value, count, _ = self._extract("luther", length=None, outage=lambda: True, answer=True)
        self.assertFalse(value)
        self.assertLess(count, 50)

        # long value consisting of (almost) only TRUE answers
        self.assertEqual(self._extract("a" * 300, length=None)[0], "a" * 300)

    def test_lost_target(self):
        # e.g. expired session: everything is FALSE from some point on (i.e. looking like the end of the value), or TRUE (i.e. endless junk)
        from lib.core.exception import SqlmapConnectionException
        from lib.request import connect

        class _Time(object):
            def __getattr__(self, name):
                return getattr(time, name)

            def sleep(self, _):
                state["slept"] += 1

        def outage():
            state["count"] += 1
            return state["count"] > limit and (not recovers or state["slept"] < 2)

        vector = AttribDict({"vector": inf.INFERENCE_MARKER, "trueCode": None, "falseCode": None})
        saved = save_attrs(inf.agent, "prefixQuery", "suffixQuery", "payload")
        savedGetTechniqueData, savedTime, savedThreadContinue = inf.getTechniqueData, connect.time, kb.threadContinue
        connect.time = _Time()
        inf.getTechniqueData = lambda: vector
        inf.agent.prefixQuery = inf.agent.suffixQuery = lambda query: query
        payload = inf.agent.payload
        inf.agent.payload = lambda *args, **kwargs: kwargs["newValue"] if list(kwargs) == ["newValue"] else payload(*args, **kwargs)
        try:
            for recovers, limit, answer in [(recovers, limit, answer) for recovers in (False, True) for limit in (0, 9, 31) for answer in (False, True)]:
                for no_huffman in (False, True):
                    state = {"count": 0, "slept": 0}
                    kb.knownAnswers, kb.targetLost = {}, False
                    if recovers:
                        self.assertEqual(self._extract("luther", no_huffman, length=None, outage=outage, answer=answer)[0], "luther")
                        self.assertEqual(state["slept"], 2)
                    else:
                        self.assertRaises(SqlmapConnectionException, self._extract, "luther", no_huffman, length=None, outage=outage, answer=answer)
                        self.assertTrue(kb.targetLost)

            # check itself is not usable
            kb.knownAnswers, kb.targetLost = {}, False
            vector.vector = "0 AND %s" % inf.INFERENCE_MARKER
            self.assertEqual(self._extract("luther", length=None)[0], "luther")
        finally:
            restore_attrs(saved)
            inf.getTechniqueData, connect.time, kb.threadContinue = savedGetTechniqueData, savedTime, savedThreadContinue
            kb.knownAnswers, kb.targetLost = {}, False

    def test_transient_junk_in_resumed_session(self):
        # e.g. login page of a single node behind the load balancer (Note: models are not calibrated in resumed session)
        from lib.request import connect

        saved = save_attrs(inf.agent, "prefixQuery", "suffixQuery", "payload") + save_attrs(connect, "TARGET_RECOVERY_DELAYS")
        connect.TARGET_RECOVERY_DELAYS = (0,) * 5
        savedGetTechniqueData, savedKb = inf.getTechniqueData, dict((_, kb.get(_)) for _ in ("knownAnswers", "trueTemplate", "falseTemplate", "nullConnection", "jitterSeen"))
        inf.getTechniqueData = lambda: AttribDict({"vector": inf.INFERENCE_MARKER, "trueCode": None, "falseCode": None})
        inf.agent.prefixQuery = inf.agent.suffixQuery = lambda query: query
        payload = inf.agent.payload
        inf.agent.payload = lambda *args, **kwargs: kwargs["newValue"] if list(kwargs) == ["newValue"] else payload(*args, **kwargs)
        try:
            for step in (5, 7, 11):
                state = []
                kb.knownAnswers, kb.trueTemplate, kb.falseTemplate, kb.nullConnection = {}, None, None, None
                self.assertEqual(self._extract("luther blisset", length=None, outage=lambda: state.append(None) or len(state) % step == 0)[0], "luther blisset")

            # burst of them ending before the end of the value
            for start in range(10, 40):
                state = []
                kb.knownAnswers, kb.trueTemplate, kb.falseTemplate, kb.nullConnection = {}, None, None, None
                self.assertEqual(self._extract("luther blisset", length=None, outage=lambda: state.append(None) or start <= len(state) < start + 7)[0], "luther blisset")
        finally:
            restore_attrs(saved)
            inf.getTechniqueData = savedGetTechniqueData
            kb.update(savedKb)

    def test_newlines(self):
        for no_huffman in (False, True):
            for secret in ("a\nb\n", "a\r\nb\r\n"):
                self.assertEqual(self._extract(secret, no_huffman=no_huffman)[0], secret)

    def test_repeated_value_uses_fewer_requests_than_classic(self):
        secret = "a" * 30
        value, huffCount, probes = self._extract(secret)
        self.assertEqual(value, secret)
        self.assertGreater(probes, 0)
        value, classicCount, _ = self._extract(secret, no_huffman=True)
        self.assertEqual(value, secret)
        self.assertLess(huffCount, classicCount)

    def test_all_char_inference_templates_are_supported(self):
        tested = 0
        for dbms in (DBMS.SQLITE, DBMS.DERBY, DBMS.DB2, DBMS.MAXDB, DBMS.CLICKHOUSE, DBMS.CRATEDB,
                     DBMS.EXTREMEDB, DBMS.FRONTBASE, DBMS.MCKOI, DBMS.FIREBIRD, DBMS.PRESTO):
            set_dbms(dbms)
            inference = queries[dbms].inference
            for atom in (getattr(inference, "query", None), getattr(inference, "query2", None)):
                if not atom or ("'%s'" % inf.CHAR_INFERENCE_MARK) not in atom:
                    continue
                tested += 1
                payload = "1 AND (" + atom + ")-- -"
                found = inf._charInferenceOperand(payload)
                self.assertIsNotNone(found, "%s: %r" % (dbms, atom))
                membership = inf._charMembershipPayload(payload, found, [0, 32, 127], "SELECT s FROM v", 1)
                self.assertNotIn("%s", membership)
                self.assertNotIn("%d", membership)
                self.assertNotIn("%c", membership)
                self.assertEqual(membership.count("("), membership.count(")"))
                self.assertIn("LENGTH", membership.upper())
                self.assertNotIn("''", membership)
                endPayload = inf._charEndPayload(payload, found, "SELECT s FROM v", 1)
                self.assertNotIn("%s", endPayload)
                self.assertNotIn("%d", endPayload)
                self.assertNotIn("%c", endPayload)
                self.assertEqual(endPayload.count("("), endPayload.count(")"))
        self.assertGreaterEqual(tested, 9)

    def test_repeated_inference(self):
        # (heavy query based) vector can contain [INFERENCE] more than once (e.g. SAP MaxDB)
        set_dbms(DBMS.MAXDB)
        payload = " AND ".join(["(%s)" % queries[DBMS.MAXDB].inference.query] * 3)
        found = inf._charInferenceOperand(payload)
        for forged in (inf._charEndPayload(payload, found, "SELECT s FROM v", 2), inf._charMembershipPayload(payload, found, [0, 32, 65], "SELECT s FROM v", 2)):
            self.assertNotIn("%", forged)
            self.assertEqual(forged.count("SELECT s FROM v") % 3, 0, forged)
            self.assertEqual(forged, " AND ".join([forged[:(len(forged) - 10) // 3]] * 3))

    def test_untrimmed_length_used_for_char_boundaries(self):
        # Derby/DB2/Firebird compare strings ignoring trailing spaces ('' = ' ' is TRUE), and their
        # standard <length> atom trims them; the position checks must use the untrimmed variant or a
        # space could never be told apart from the end of the string
        cases = (
            (DBMS.DERBY, "LENGTH(CAST(", "LENGTH(RTRIM("),
            (DBMS.DB2, "CHARACTER_LENGTH(CAST(", "RTRIM("),
            (DBMS.FIREBIRD, "CHAR_LENGTH((", "TRIM("),
        )
        for dbms, expected, forbidden in cases:
            set_dbms(dbms)
            inference = queries[dbms].inference
            atom = inference.query if ("'%s'" % inf.CHAR_INFERENCE_MARK) in inference.query else inference.query2
            payload = "1 AND (" + atom + ")-- -"
            found = inf._charInferenceOperand(payload)
            membership = inf._charMembershipPayload(payload, found, [0, 32], "SELECT s FROM v", 1)
            self.assertIn(expected, membership, dbms)
            self.assertNotIn(forbidden, membership, dbms)


class TestExpansionRecovery(_EngineCase):
    """A burst of lagging responses reads as a run of TRUE answers in time-based blind, expanding the search
    into the Unicode range. The re-extraction has to be able to come back to the (ASCII) character."""

    def test_ascii_character_survives_lag_burst(self):
        saved = dict((_, kb.get(_)) for _ in ("technique", "jitterSeen", "adjustTimeDelay", "responseTimeMode", "timeless"))
        savedTechnique, savedData = getCurrentThreadData().technique, kb.injection.data
        try:
            kb.jitterSeen = False
            kb.responseTimeMode = None
            kb.timeless = None
            kb.adjustTimeDelay = ADJUST_TIME_DELAY.DISABLE
            kb.injection.data = {}
            getCurrentThreadData().technique = PAYLOAD.TECHNIQUE.TIME
            state = {"requests": 0}
            template = "%s%s%s" % (PAYLOAD_DELIMITER, TEMPLATE, PAYLOAD_DELIMITER)
            regex = re.compile(r"IDX=(\d+) CMP(!=|>|=)(\d+)")

            def oracle(payload=None, *args, **kwargs):
                state["requests"] += 1
                if state["requests"] <= 8:      # everything lags, so everything looks delayed
                    return True
                idx, op, threshold = regex.search(payload).groups()
                char = ord("abc"[int(idx) - 1]) if int(idx) <= 3 else 0
                return {">": char > int(threshold), "=": char == int(threshold), "!=": char != int(threshold)}[op]

            Connect.queryPage = staticmethod(oracle)
            inf.Request.queryPage = staticmethod(oracle)
            _, value = inf.bisection(template, "SELECT secret", length=3)
            self.assertEqual(value, "abc")
        finally:
            for key in saved:
                kb[key] = saved[key]
            getCurrentThreadData().technique, kb.injection.data = savedTechnique, savedData


class TestTimeDelayAdjustment(unittest.TestCase):
    def test_candidates(self):
        import lib.core.common as common

        saved = conf.timeSec, kb.delayCandidates, common.isHeavyQueryBased
        try:
            for heavy, duration, expected in (
                (False, 5, 1),
                (True, 6, 1),       # e.g. 1.2 seconds in case of the smallest value
                (True, 4, 2),       # e.g. 0.8 seconds would be too close to the lowest valid delay
                (True, 2, 5),       # fast target
            ):
                common.isHeavyQueryBased = lambda *args: heavy
                conf.timeSec, kb.delayCandidates = 5, 3 * [0]
                for _ in range(3):
                    common.adjustTimeDelay(duration, 0.1)
                self.assertEqual(conf.timeSec, expected, (heavy, duration))
        finally:
            conf.timeSec, kb.delayCandidates, common.isHeavyQueryBased = saved


class TestValueMatchCondition(_EngineCase):
    """Whole-value shortcuts (low-cardinality guesses, predicted names) must not take 'Admin' for 'admin' on
    the back-ends with a case-insensitive default collation."""

    def test_comparison_is_binary(self):
        set_dbms(DBMS.MYSQL)
        self.assertTrue(inf.valueMatchCondition("SELECT 1", "Abc").startswith("(SELECT 1)=BINARY "))
        set_dbms(DBMS.MSSQL)
        condition = inf.valueMatchCondition("SELECT 1", "Abc")
        self.assertTrue(condition.startswith("CAST(CAST((SELECT 1) AS NVARCHAR(MAX)) AS VARBINARY(MAX))=CAST(CAST(("), condition)
        self.assertTrue(condition.endswith(") AS NVARCHAR(MAX)) AS VARBINARY(MAX))"), condition)
        set_dbms(DBMS.PGSQL)
        self.assertNotIn("BINARY", inf.valueMatchCondition("SELECT 1", "A"))

    def test_trailing_spaces(self):
        # e.g. 'foo ' = 'foo' on Firebird and Sybase
        for dbms, concatenation in ((DBMS.FIREBIRD, "||"), (DBMS.DB2, "||"), (DBMS.INFORMIX, "||"), (DBMS.SYBASE, "+")):
            set_dbms(dbms)
            mark = inf.unescaper.escape("'x'")
            self.assertEqual(inf.valueMatchCondition("SELECT 1", "foo"), "(SELECT 1)%s%s=%s%s%s" % (concatenation, mark, inf.unescaper.escape("'foo'"), concatenation, mark))


class TestCustomCharset(_EngineCase):
    def test_no_bitwise_operator(self):
        # e.g. Oracle doesn't have the operator '&' (Note: _PARSE doesn't recognize it either)
        conf.charset = "0123456789abcdef"
        value, count = self._extract("deadbeef0042")
        self.assertEqual(value, "deadbeef0042")
        self.assertLessEqual(count, len(value) * 6)

    def test_characters_outside_of_charset(self):
        # must not be taken for the end of the value (i.e. dumped and stored as a complete one)
        conf.charset = "0123456789abcdef"
        for value, expected in (("12-ab", "12?ab"), ("abcx", "abc?"), ("xabc", "?abc"), (" ", " "), ("ab", "ab")):
            self.assertEqual(self._extract(value)[0], expected)


    def test_predicted_names(self):
        # must not be marked as being outside of the charset just because of not being the predicted one
        conf.charset = "abcdefghijklmnopqrstuvwxyz_"
        saved = kb.get("commonOutputs"), conf.get("noHuffman")
        try:
            conf.noHuffman = True
            kb.cache.charsetAsciiTbl = None
            kb.partRun = "Tables"
            for value in ("ub_c", "u_id", "usx", "u"):
                kb.commonOutputs = {"Tables": set(("usa", "usb", "uaa", "uab"))}
                self.assertEqual(self._extract(value)[0], value)
        finally:
            kb.commonOutputs, conf.noHuffman = saved
            kb.cache.charsetAsciiTbl = None


class TestNameEnumerationNullEnd(_EngineCase):
    def test_end_of_name_without_fallback(self):
        # e.g. Oracle and Microsoft SQL Server return NULL past the end, failing every set-membership test
        payloads = []
        secret = "customer_orders"

        def oracle(payload=None, *args, **kwargs):
            idx, condition = re.search(r"IDX=(\d+) CMP(.+)", payload).groups()
            if int(idx) > len(secret):
                payloads.append(condition)
                return False
            char = ord(secret[int(idx) - 1])
            if " IN (" in condition:
                return char in [int(_) for _ in re.findall(r"\d+", condition)]
            return char > int(condition[1:]) if condition[0] == ">" else char == int(condition[1:])

        savedTechnique = getTechnique()
        saved = dict((_, kb.get(_)) for _ in ("huffmanModel", "huffmanProbes", "huffmanEscapes", "huffmanNullEnd", "disableHuffman", "huffmanValidated", "commonOutputs"))
        conf.noHuffman = False
        kb.huffmanModel, kb.huffmanNullEnd, kb.disableHuffman, kb.huffmanValidated = {}, False, False, False
        kb.partRun, kb.commonOutputs, kb.huffmanProbes, kb.huffmanEscapes = "Tables", {}, 0, 0
        setTechnique(PAYLOAD.TECHNIQUE.BOOLEAN)
        try:
            Connect.queryPage = staticmethod(oracle)
            inf.Request.queryPage = staticmethod(oracle)
            getCurrentThreadData().shared.value = ""
            self.assertEqual(inf.bisection(TEMPLATE, "SELECT secret")[1], secret)
            self.assertEqual(payloads[-1], ">0")
            self.assertEqual(len([_ for _ in payloads if _.startswith(">")]), 1)
        finally:
            kb.update(saved)
            setTechnique(savedTechnique)


class TestBooleanExpression(_EngineCase):
    def test_transient_junk(self):
        # e.g. login page of a single node behind the load balancer (Note: false negative could drop the whole column from the dump)
        from lib.request import inject

        def oracle(payload=None, *args, **kwargs):
            page = pages.pop(0)
            getCurrentThreadData().lastPage = page
            return page == kb.trueTemplate

        saved = dict((_, kb.get(_)) for _ in ("trueTemplate", "falseTemplate", "nullConnection", "fingerprinted"))
        savedInject = save_attrs(inject, "initTechnique", "getTechniqueData", "getTechnique") + save_attrs(inject.agent, "prefixQuery", "suffixQuery", "payload")
        inject.initTechnique = lambda technique: None
        inject.getTechnique = lambda: PAYLOAD.TECHNIQUE.BOOLEAN
        inject.getTechniqueData = lambda: AttribDict({"vector": inf.INFERENCE_MARKER})
        inject.agent.prefixQuery = inject.agent.suffixQuery = lambda query: query
        inject.agent.payload = lambda newValue: newValue
        kb.trueTemplate, kb.falseTemplate, kb.nullConnection, kb.fingerprinted = "<html>product found</html>", "<html>nothing here</html>", None, True
        Connect.queryPage = staticmethod(oracle)
        try:
            for answer, expected in ((kb.trueTemplate, True), (kb.falseTemplate, False)):
                pages = ["Please log in to continue", answer]
                self.assertEqual(inject._goBooleanProxy("(SELECT COUNT(id) FROM users)>0"), expected)
                self.assertFalse(pages)
        finally:
            restore_attrs(savedInject)
            kb.update(saved)


class TestMssqlHexNumbers(_EngineCase):
    def test_prefixed_hexadecimal_form(self):
        # number (e.g. length of a value) in case of '--hex' is being returned as (e.g.) 0x31003200
        conf.hexConvert = True
        set_dbms("Microsoft SQL Server")
        self.assertEqual(self._extract("0x31003200", charsetType=CHARSET_TYPE.DIGITS)[0], "12")


class TestMssqlSupplementaryCharacters(_EngineCase):
    def test_surrogate_pairs_are_joined(self):
        # SUBSTRING() (non _SC collations) works with UTF-16 code units, returning halves of e.g. emoji
        set_dbms("Microsoft SQL Server")
        kb.dbms, savedDbms = "Microsoft SQL Server", kb.get("dbms")
        kb.disableShiftTable = False
        secret = u"a\U0001f600b"
        units = struct.unpack("<4H", secret.encode("utf-16-le"))

        def oracle(payload=None, *args, **kwargs):
            idx, op, threshold = _PARSE.search(payload).groups()
            unit = units[int(idx) - 1] if int(idx) <= len(units) else 0
            return (unit > int(threshold)) if op == ">" else (unit == int(threshold))

        try:
            Connect.queryPage = staticmethod(oracle)
            inf.Request.queryPage = staticmethod(oracle)
            getCurrentThreadData().shared.value = ""
            self.assertEqual(inf.bisection(TEMPLATE, "SELECT secret", length=len(units))[1], secret)
        finally:
            kb.dbms = savedDbms


class TestHexWindow(_EngineCase):
    def test_first_and_last_in_characters(self):
        # options '--first' and '--last' are about the characters, not their hexadecimal digits
        for dbms, secret in (("MySQL", "5465737431"), ("Microsoft SQL Server", "0x54006500730074003100")):
            for first, last, expected in ((2, 3, "es"), (None, 2, "Te"), (4, None, "t1"), (1, 1, "T")):
                set_dbms(dbms)
                conf.hexConvert, conf.firstChar, conf.lastChar = True, first, last
                self.assertEqual(self._extract(secret)[0], expected)

    def test_names_are_not_truncated_when_dumping(self):
        saved = conf.dumpTable
        try:
            conf.lastChar = 2
            for dumpTable, expected in ((True, "surname"), (None, "su")):
                conf.dumpTable = dumpTable
                self.assertEqual(self._extract("surname")[0], expected)
        finally:
            conf.dumpTable = saved


if __name__ == "__main__":
    unittest.main(verbosity=2)


def tearDownModule():
    reset_dbms()   # clear any DBMS forced via set_dbms() so it can't leak into later test modules
