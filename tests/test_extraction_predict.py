#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Coverage for information-theoretic blind-dump prediction improvements:
  * PPM-style hierarchical Dirichlet context mixing for per-column Huffman trees
  * LZ-style cross-row repeated prefix/suffix reuse confirmed via byte-exact SQL substring+hex probes

All end-to-end extraction tests run the real bisection() against a real in-memory SQLite engine.
"""

import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms
bootstrap()

from lib.core.data import conf, kb
from lib.core.common import getCurrentThreadData, getCounter, getTechnique, incrementCounter, setTechnique
from lib.core.datatype import AttribDict
from lib.core.enums import PAYLOAD
from lib.core.settings import INFERENCE_MARKER
from lib.request.connect import Connect
import lib.techniques.blind.inference as inf

_TEMPLATE = "SUBSTR((%s),%d,1)>'%c'"

_URLS = ["https://shop.example.com/products/%d?ref=home" % _ for _ in (1042, 77, 9001, 315, 2468, 13, 5150, 808, 4096, 6502)]

_DATES = ["2024-01-15 10:23:00", "2024-02-21 14:05:00", "2024-03-07 08:45:00", "2024-04-19 22:10:00",
          "2024-05-30 06:30:00", "2024-06-11 12:00:00", "2024-07-04 17:55:00", "2024-08-18 09:15:00",
          "2024-09-29 23:40:00", "2024-10-03 15:20:00"]

_UUIDS = ["550e8400-e29b-41d4-a716-446655440000", "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
          "6ba7b811-9dad-11d1-80b4-00c04fd430c8", "6ba7b812-9dad-11d1-80b4-00c04fd430c8",
          "6ba7b814-9dad-11d1-80b4-00c04fd430c8", "16fd2706-8baf-433b-82eb-8c7fada847da",
          "f47ac10b-58cc-4372-a567-0e02b2c3d479", "00000000-0000-0000-0000-000000000000",
          "ffffffff-ffff-ffff-ffff-ffffffffffff", "123e4567-e89b-12d3-a456-426614174000"]


class _PredictBase(unittest.TestCase):
    _CONF = ("threads", "api", "verbose", "direct", "timeSec", "hexConvert", "charset", "firstChar",
             "lastChar", "noHuffman", "binaryFields", "eta", "multiBit")
    _KB = ("partRun", "safeCharEncode", "bruteMode", "fileReadMode", "disableShiftTable", "prependFlag",
           "originalTimeDelay", "counters", "disableHuffman", "huffmanModel", "huffmanValidated",
           "huffmanProbes", "huffmanEscapes", "huffmanNullEnd", "lowCardCache", "dumpCharset",
           "dumpCharsetStable", "dumpLengths", "dumpMatch", "litmusCounter", "reliabilityAlarm",
           "threadContinue", "multiThreadMode", "commonOutputs", "injection")

    def setUp(self):
        self._savedConf = {key: conf.get(key) for key in self._CONF}
        self._savedKb = {key: kb.get(key) for key in self._KB}
        self._savedInjectionData = kb.injection.data
        self._savedTechnique = getCurrentThreadData().technique
        self._savedRequest = Connect.__dict__["queryPage"]
        self._savedProcessChar = kb.data.get("processChar")
        self._savedProbe = inf._probeLzCondition
        self._savedGetTechniqueData = inf.getTechniqueData
        self._savedContextOrder = inf.DUMP_CONTEXT_ORDER
        self._savedContextAlpha = inf.DUMP_CONTEXT_MIX_ALPHA
        self._savedLzPrefix = inf._lzPrefixCandidate
        if not isinstance(self._savedRequest, staticmethod):
            self._savedRequest = staticmethod(getattr(self._savedRequest, "__func__", self._savedRequest))
        Connect.queryPage = self._savedRequest
        set_dbms("SQLite")

    def tearDown(self):
        Connect.queryPage = self._savedRequest
        inf.Request.queryPage = self._savedRequest
        inf._probeLzCondition = self._savedProbe
        inf.getTechniqueData = self._savedGetTechniqueData
        inf.DUMP_CONTEXT_ORDER = self._savedContextOrder
        inf.DUMP_CONTEXT_MIX_ALPHA = self._savedContextAlpha
        inf._lzPrefixCandidate = self._savedLzPrefix
        setTechnique(self._savedTechnique)
        kb.injection.data = self._savedInjectionData
        kb.data.processChar = self._savedProcessChar
        for key, value in self._savedConf.items():
            conf[key] = value
        for key, value in self._savedKb.items():
            kb[key] = value
        reset_dbms()

    def _extractSequence(self, values, contextOrder=0, contextAlpha=12.0, lz=False):
        conf.threads = 1
        conf.api = False
        conf.verbose = 0
        conf.direct = False
        conf.timeSec = 5
        conf.hexConvert = False
        conf.charset = None
        conf.firstChar = None
        conf.lastChar = None
        conf.noHuffman = False
        conf.binaryFields = None
        conf.eta = False
        conf.multiBit = False
        inf.DUMP_CONTEXT_ORDER = contextOrder
        inf.DUMP_CONTEXT_MIX_ALPHA = contextAlpha
        if lz:
            inf._lzPrefixCandidate = self._savedLzPrefix
        else:
            inf._lzPrefixCandidate = lambda *a, **k: None

        kb.partRun = None
        kb.safeCharEncode = False
        kb.bruteMode = False
        kb.fileReadMode = False
        kb.disableShiftTable = False
        kb.prependFlag = False
        kb.originalTimeDelay = 5
        kb.counters = {}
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
        kb.reliabilityAlarm = True      # skip litmus probes so request counts measure extraction only
        kb.threadContinue = True
        kb.multiThreadMode = False
        kb.commonOutputs = None
        kb.data.processChar = None

        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE v (id INT, s TEXT)")
        for i, value in enumerate(values):
            db.execute("INSERT INTO v VALUES (?,?)", (i, value))

        def oracle(payload=None, *args, **kwargs):
            sql = "SELECT CASE WHEN (%s) THEN 1 ELSE 0 END" % payload
            row = db.execute(sql).fetchone()
            return bool(row and row[0])

        Connect.queryPage = staticmethod(oracle)
        inf.Request.queryPage = staticmethod(oracle)
        vector = AttribDict()
        vector.vector = INFERENCE_MARKER
        vector.title = "SQLite boolean blind test"
        vector.where = 1
        vector.payload = ""
        kb.injection.data = {PAYLOAD.TECHNIQUE.BOOLEAN: vector}
        kb.knownAnswers = {PAYLOAD.TECHNIQUE.BOOLEAN: False}
        setTechnique(PAYLOAD.TECHNIQUE.BOOLEAN)
        inf.getTechniqueData = lambda: vector

        self.probes = 0

        if lz == "miss":
            def missProbe(condition, timeBasedCompare):
                self.probes += 1
                incrementCounter(getTechnique())
                return False
            inf._probeLzCondition = missProbe
        elif lz:
            def fakeProbe(condition, timeBasedCompare):
                if not condition:
                    return False
                try:
                    row = db.execute("SELECT CASE WHEN (%s) THEN 1 ELSE 0 END" % condition).fetchone()
                    incrementCounter(getTechnique())
                    return bool(row and row[0])
                except Exception:
                    return False
            inf._probeLzCondition = fakeProbe
        else:
            inf._probeLzCondition = lambda condition, timeBasedCompare: False

        td = getCurrentThreadData()
        td.shared.value = ""
        valuesOut, total, last = [], 0, getCounter(getTechnique())
        try:
            for i, value in enumerate(values):
                td.shared.value = ""
                td.shared.index = [0]
                td.shared.start = 0
                td.shared.count = 0
                expression = "SELECT s FROM v LIMIT %d,1" % i
                _, extracted = inf.bisection(_TEMPLATE, expression, length=len(value), dump=True)
                valuesOut.append(extracted)
                current = getCounter(getTechnique())
                total += current - last
                last = current
            return total, valuesOut
        finally:
            db.close()


class TestContextMixing(_PredictBase):
    def test_no_counts_equals_order0_prior(self):
        leaves = inf.contextMixLeaves({}, 2, "abc")
        expected = [inf.HUFFMAN_PRIOR_WEIGHTS.get(symbol, 1) for symbol in range(128)]
        self.assertEqual([round(_) for _ in leaves], expected)
        self.assertTrue(all(value > 0 for value in leaves))

    def test_seen_context_sharpens_predicted_symbol(self):
        model = {"": {ord("a"): 10, ord("b"): 1}, "ab": {ord("c"): 1}}
        base = inf.contextMixLeaves({"": {ord("a"): 10, ord("b"): 1}}, 2, "ab")
        mixed = inf.contextMixLeaves(model, 2, "ab")
        baseTotal = sum(base) or 1.0
        mixedTotal = sum(mixed) or 1.0
        self.assertGreater(mixed[ord("c")] / mixedTotal, base[ord("c")] / baseTotal)
        self.assertGreater(mixed[ord("c")] / mixedTotal, mixed[ord("z")] / mixedTotal)
        self.assertTrue(all(value > 0 for value in mixed))

    def test_context_mixing_reduces_requests_on_structured_column(self):
        baselineCount, baselineValues = self._extractSequence(_UUIDS, contextOrder=0)
        mixedCount, mixedValues = self._extractSequence(_UUIDS, contextOrder=2, contextAlpha=12.0)
        self.assertEqual(baselineValues, _UUIDS)
        self.assertEqual(mixedValues, _UUIDS)
        self.assertLess(mixedCount, int(baselineCount * 0.95),
                        "context mixing should save requests on structured values (%d -> %d)" % (baselineCount, mixedCount))


class TestLzReuse(_PredictBase):
    def test_candidates_require_repetition_and_min_length(self):
        self.assertEqual(inf._lzPrefixCandidate(["2024-01", "2024-02"], 7), "2024-0")
        self.assertIsNone(inf._lzPrefixCandidate(["a", "b"], None))
        self.assertIsNone(inf._lzPrefixCandidate([u"\u4e2d\u6587", u"\u4e2d\u6587"], None))

    def test_lz_condition_mssql_same_type(self):
        # VARCHAR and NVARCHAR have different binary (hexadecimal) forms
        set_dbms("Microsoft SQL Server")
        try:
            left, right = inf._lzMatchCondition("(SELECT s)", 1, 3, "abc").split("=")
            self.assertNotIn("NVARCHAR", left)      # already casted inside the expression
            self.assertIn("AS NVARCHAR(MAX)", right)
        finally:
            set_dbms("SQLite")

    def test_lz_condition_is_case_exact_sql(self):
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE v (id INT, s TEXT)")
        for i, value in enumerate(("Abc@example.com", "abc@example.com", "O'Brien-42")):
            db.execute("INSERT INTO v VALUES (?,?)", (i, value))

        def matches(index, start, span, literal):
            condition = inf._lzMatchCondition("(SELECT s FROM v LIMIT %d,1)" % index, start, span, literal)
            sql = "SELECT CASE WHEN (%s) THEN 1 ELSE 0 END" % condition
            return bool(db.execute(sql).fetchone()[0])

        self.assertTrue(matches(0, 1, 3, "Abc"))
        self.assertFalse(matches(0, 1, 3, "abc"))       # collation-insensitive equality must not pass
        self.assertTrue(matches(1, 1, 3, "abc"))
        self.assertTrue(matches(2, 1, 7, "O'Brien"))
        self.assertTrue(matches(2, 9, 2, "42"))
        self.assertIsNone(inf._lzMatchCondition("q", 1, 2, u"\u4e2d"))
        self.assertIsNone(inf._lzMatchCondition("q", 1, 2, "a\x00b"))
        db.close()

    def test_lz_reuse_extracts_values_and_saves_requests(self):
        baselineCount, baselineValues = self._extractSequence(_URLS, lz=False)
        reuseCount, reuseValues = self._extractSequence(_URLS, lz=True)
        self.assertEqual(baselineValues, _URLS)
        self.assertEqual(reuseValues, _URLS)
        self.assertLess(reuseCount, int(baselineCount * 0.85),
                        "LZ prefix reuse should save requests (%d -> %d)" % (baselineCount, reuseCount))

    def test_lz_switches_off_after_misses(self):
        # e.g. hex representations that never match (MSSQL NVARCHAR vs VARCHAR literal)
        _, values = self._extractSequence(_URLS, lz="miss")
        self.assertEqual(values, _URLS)
        self.assertEqual(self.probes, inf.DUMP_LZ_MAX_MISSES)

    def test_lz_plus_context_mixing_extracts_dates(self):
        count, values = self._extractSequence(_DATES, contextOrder=2, contextAlpha=12.0, lz=True)
        self.assertEqual(values, _DATES)
        self.assertGreater(count, 0)


def tearDownModule():
    reset_dbms()


if __name__ == "__main__":
    unittest.main(verbosity=2)
