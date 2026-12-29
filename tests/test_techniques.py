#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Mocked-oracle / canned-input coverage for the self-contained extraction /
inference engines under lib/techniques/*:

  * lib/techniques/union/use.py        - _oneShotUnionUse / unionUse / configUnion
  * lib/techniques/error/use.py        - _oneShotErrorUse / _errorFields / errorUse
  * lib/techniques/ldap/inject.py      - boolean-blind LDAP oracle + blind char inference
  * lib/techniques/graphql/inject.py   - schema walk, query building, blind-SQLi inference
  * lib/techniques/blind/inference.py  - bisection / queryOutputLength edge branches

The established pattern (see tests/test_inference_engine.py,
tests/test_union_engine.py) is followed: the network seam (Request.queryPage /
Request.getPage / the per-module _send / _gqlSend) and the forge/escape chain are
replaced by a deterministic in-process oracle that answers against a known secret,
so the REAL extraction / parsing / bisection logic runs with no live target,
no network and no DBMS.

stdlib unittest only; works on Python 2.7 and 3.x.
"""

import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms, save_attrs, restore_attrs
bootstrap()

from lib.core.data import conf, kb
from lib.core.datatype import AttribDict
from lib.core.common import decodeDbmsHexValue
from lib.core.common import getCurrentThreadData
from lib.core.common import hashDBRetrieve
from lib.core.common import hashDBWrite
from lib.core.common import setTechnique
from lib.core.enums import CHARSET_TYPE
from lib.core.enums import PAYLOAD
from lib.core.enums import PLACE
from lib.core.exception import SqlmapConnectionException
from lib.core.exception import SqlmapSyntaxException
from lib.core.settings import PARTIAL_HEX_VALUE_MARKER
from lib.core.settings import PARTIAL_VALUE_MARKER
from lib.core.agent import agent
from lib.core.unescaper import unescaper
from lib.request.connect import Connect
from lib.request.connect import Connect as Request
from lib.request import inject
from lib.utils.hashdb import HashDB
from plugins.dbms.mysql.syntax import Syntax

import lib.techniques.union.use as uu
import lib.techniques.error.use as eu
import lib.techniques.ldap.inject as ldap
import lib.techniques.graphql.inject as gql
import lib.techniques.blind.inference as inf


# ===========================================================================
# UNION:  lib/techniques/union/use.py
# ===========================================================================

# A UNION injection vector is a tuple consumed positionally by _oneShotUnionUse /
# forgeUnionQuery (vector[0..10]). The exact contents do not matter here because the
# forge chain is stubbed to a pass-through; only the indexes the function itself reads
# (7=unionDuplicates, 8=forcePartialUnion, 9=tableFrom, 10=unionTemplate) carry meaning.
_UNION_VECTOR = (1, 2, None, "", "", "NULL", PAYLOAD.WHERE.ORIGINAL, False, False, None, None)

_UU_CONF = {"hexConvert": False, "limitStart": 0, "limitStop": 0, "pageEncoding": None,
            "forcePartial": False, "disableJson": False, "binaryFields": None,
            "reportJson": False, "api": False, "threads": 1, "verbose": 0, "eta": False,
            "noTruncate": True, "uFrom": None}
_UU_KB = {"jsonAggMode": False, "respTruncated": False, "unionDuplicates": False,
          "forcePartialUnion": False, "tableFrom": None, "unionTemplate": None,
          "nchar": False, "pageEncoding": None, "bruteMode": False, "partRun": None,
          "suppressResumeInfo": False}


def _wrap(start, body, stop=None):
    """Wrap a value in the current UNION markers, exactly as the target page would."""
    return "%s%s%s" % (start, body, stop if stop is not None else kb.chars.stop)


class _UnionCase(unittest.TestCase):
    """Base: stub the forge/escape/transport seam so _oneShotUnionUse's OWN parsing
    (marker extraction, hashDB caching, json-agg, trimming, retry) is what is exercised."""

    def setUp(self):
        self._sc = {k: conf.get(k) for k in _UU_CONF}
        self._sk = {k: kb.get(k) for k in _UU_KB}
        self._sqp = Request.__dict__["queryPage"]
        self._scounters = kb.get("counters")
        self._sinj_data = kb.injection.data
        self._shashdb = conf.get("hashDB")
        self._s_agent = save_attrs(agent, "forgeUnionQuery", "concatQuery", "payload")
        self._s_escape = unescaper.escape

        for k, v in _UU_CONF.items():
            conf[k] = v
        for k, v in _UU_KB.items():
            kb[k] = v

        kb.counters = {}
        conf.hashDB = None                      # disable session resume in these tests
        # minimal injection context the function reads
        entry = AttribDict()
        entry.vector = _UNION_VECTOR
        entry.where = PAYLOAD.WHERE.ORIGINAL
        kb.injection.data = {PAYLOAD.TECHNIQUE.UNION: entry}
        kb.knownAnswers = {}

        # pass-through forge chain: the produced payload text is irrelevant - the mock
        # oracle answers from the EXPRESSION recorded out-of-band, not from the payload
        agent.forgeUnionQuery = lambda *a, **k: "UNION-FORGED"
        agent.concatQuery = lambda expression, unpack=True: expression
        agent.payload = lambda place=None, parameter=None, value=None, newValue=None, where=None: "PAYLOAD"
        unescaper.escape = lambda expression, *a, **k: expression

        set_dbms("MySQL")

    def tearDown(self):
        for k, v in self._sc.items():
            conf[k] = v
        for k, v in self._sk.items():
            kb[k] = v
        Request.queryPage = self._sqp
        uu.Request.queryPage = self._sqp
        kb.counters = self._scounters
        kb.injection.data = self._sinj_data
        conf.hashDB = self._shashdb
        restore_attrs(self._s_agent)
        unescaper.escape = self._s_escape

    def _install_page(self, page):
        def oracle(payload=None, content=False, raise404=False, **kwargs):
            return (page, AttribDict(), 200) if content else page
        Request.queryPage = staticmethod(oracle)
        uu.Request.queryPage = staticmethod(oracle)


class TestOneShotUnionUse(_UnionCase):
    def test_single_value_extracted(self):
        page = "<html>%s</html>" % _wrap(kb.chars.start, "hello")
        self._install_page(page)
        self.assertEqual(uu._oneShotUnionUse("SELECT a"), _wrap(kb.chars.start, "hello"))

    def test_multi_column_delimited(self):
        body = kb.chars.delimiter.join(("u", "p"))
        page = "x %s y" % _wrap(kb.chars.start, body)
        self._install_page(page)
        retVal = uu._oneShotUnionUse("SELECT u,p")
        self.assertIn("u%sp" % kb.chars.delimiter, retVal)

    def test_no_markers_returns_none(self):
        self._install_page("<html>nothing useful here</html>")
        self.assertIsNone(uu._oneShotUnionUse("SELECT a"))

    def test_counter_incremented(self):
        self._install_page(_wrap(kb.chars.start, "v"))
        uu._oneShotUnionUse("SELECT a")
        self.assertEqual(kb.counters.get(PAYLOAD.TECHNIQUE.UNION), 1)

    def test_last_char_trim_patched(self):
        # the page carries chars.stop with its final char trimmed; the engine repairs it
        trimmed = kb.chars.stop[:-1]
        page = "%s%s%s" % (kb.chars.start, "data", trimmed)
        self._install_page(page)
        retVal = uu._oneShotUnionUse("SELECT a")
        self.assertEqual(retVal, _wrap(kb.chars.start, "data"))

    def test_upper_cased_results_lowered(self):
        # force-uppercased response: function lower-cases the whole page before parsing
        page = ("PREFIX %s" % _wrap(kb.chars.start, "value")).upper()
        self._install_page(page)
        retVal = uu._oneShotUnionUse("SELECT a")
        self.assertEqual(retVal, _wrap(kb.chars.start, "value").lower())

    def test_order_by_retry_without_clause(self):
        # first try (with ORDER BY) yields nothing; the engine retries stripping ORDER BY.
        # both expressions feed the same stubbed oracle, so we vary the page by call count.
        state = {"calls": 0}

        def oracle(payload=None, content=False, raise404=False, **kwargs):
            state["calls"] += 1
            page = "" if state["calls"] == 1 else _wrap(kb.chars.start, "recovered")
            return (page, AttribDict(), 200) if content else page

        Request.queryPage = staticmethod(oracle)
        uu.Request.queryPage = staticmethod(oracle)
        retVal = uu._oneShotUnionUse("SELECT a ORDER BY 1")
        self.assertEqual(retVal, _wrap(kb.chars.start, "recovered"))
        self.assertEqual(state["calls"], 2)

    def test_hashdb_resume_short_circuits(self):
        # a cached value is returned without ever touching the oracle
        import tempfile
        from lib.utils.hashdb import HashDB
        from lib.core.common import hashDBWrite

        fd, path = tempfile.mkstemp(suffix=".sqlite")
        os.close(fd)
        os.remove(path)
        saved_loc = (conf.get("hostname"), conf.get("path"), conf.get("port"))
        try:
            conf.hashDB = HashDB(path)
            conf.hostname, conf.path, conf.port = "union.invalid", "/", 80
            hashDBWrite("%s%s" % (conf.hexConvert or False, "SELECT cached"), "CACHED-UNION")
            conf.hashDB.flush()

            def boom(*a, **k):
                raise AssertionError("oracle must not be called on a cache hit")
            Request.queryPage = staticmethod(boom)
            uu.Request.queryPage = staticmethod(boom)

            self.assertEqual(uu._oneShotUnionUse("SELECT cached"), "CACHED-UNION")
        finally:
            conf.hostname, conf.path, conf.port = saved_loc
            try:
                conf.hashDB.closeAll()
            except Exception:
                pass
            if os.path.exists(path):
                os.remove(path)

    def test_json_exact_values(self):
        set_dbms("Microsoft SQL Server")
        kb.jsonAggMode = True
        self._install_page('%s[{"a":12345678901234567890.1200,"b":1.500000000000000e+000,"c":true}]%s' % (kb.chars.start, kb.chars.stop))
        self.assertEqual(uu._oneShotUnionUse("SELECT a,b,c FROM t"), _wrap(kb.chars.start, kb.chars.delimiter.join(("12345678901234567890.1200", "1.5", "1"))))

    def test_nchar_not_turned_off_by_empty_result(self):
        # e.g. empty table - otherwise, all non-ASCII characters of the following tables would be retrieved as '?'
        nchar = kb.get("nchar")
        set_dbms("Microsoft SQL Server")
        try:
            kb.nchar = True
            self._install_page("<html>nothing useful here</html>")
            self.assertIsNone(uu._oneShotUnionUse("SELECT a"))
            self.assertTrue(kb.nchar)
        finally:
            kb.nchar = nchar


class TestJsonAggExtraction(_UnionCase):
    """kb.jsonAggMode path: the page carries a JSON array between the markers (MySQL branch)."""

    def setUp(self):
        _UnionCase.setUp(self)
        kb.jsonAggMode = True

    def test_json_array_rows_wrapped(self):
        # MySQL non-MSSQL/PGSQL branch: json.loads(output) over a JSON-array body, each row
        # re-wrapped in start/stop markers so parseUnionPage can later split it
        import json
        body = json.dumps(["alice", "bob"])
        page = "%s%s%s" % (kb.chars.start, body, kb.chars.stop)
        self._install_page(page)
        retVal = uu._oneShotUnionUse("SELECT name FROM users", False)
        self.assertIn("alice", retVal)
        self.assertIn("bob", retVal)
        self.assertEqual(retVal.count(kb.chars.start), 2)

    def test_trimmed_entries_warning(self):
        entry = "<td>%sfoo%s</td>" % (kb.chars.start, kb.chars.stop)
        messages = []
        _, uu.singleTimeWarnMessage = uu.singleTimeWarnMessage, messages.append
        kb.jsonAggMode = False
        try:
            self._install_page(2 * entry)
            self.assertIn("foo", uu._oneShotUnionUse("SELECT name FROM users", False))
            self.assertEqual(messages, [])

            self._install_page("%s<td>%sbar</td>%s" % (entry, kb.chars.start, entry))
            self.assertIn("foo", uu._oneShotUnionUse("SELECT name FROM users", False))
            self.assertEqual(len(messages), 1)
        finally:
            uu.singleTimeWarnMessage = _

    def test_truncated_aggregate_sets_flag(self):
        # leading marker present but no trailing marker -> single-shot considered truncated
        page = "%sincomplete-json-array-no-stop" % kb.chars.start
        self._install_page(page)
        retVal = uu._oneShotUnionUse("SELECT name FROM users", False)
        self.assertIsNone(retVal)
        self.assertTrue(kb.respTruncated)

    def test_truncated_per_entry_aggregate_sets_flag(self):
        # PostgreSQL STRING_AGG: every entry has its own markers, so a target truncating the value
        # leaves complete entries plus a dangling (partial) leading marker - not a full result
        set_dbms("PostgreSQL")
        entries = "".join("%s%s%s" % (kb.chars.start, _, kb.chars.stop) for _ in ("a", "b"))
        for cut in (kb.chars.start, kb.chars.start[:2]):
            kb.respTruncated = False
            self._install_page("<td>%s%sc</td>" % (entries, cut))
            self.assertIsNone(uu._oneShotUnionUse("SELECT name FROM users", False))
            self.assertTrue(kb.respTruncated)

        self._install_page("<td>%s</td>" % entries)
        self.assertEqual(uu._oneShotUnionUse("SELECT name FROM users", False), entries)


class TestUnionUse(_UnionCase):
    """unionUse() orchestration over the (stubbed) one-shot path. set_dbms forced to a DBMS
    NOT in FROM_DUMMY_TABLE and a scalar (no FROM) expression so the partial/limit/json-agg
    branches are skipped and it falls through to the single one-shot extraction + parse."""

    def setUp(self):
        _UnionCase.setUp(self)
        set_dbms("MySQL")
        # initTechnique() only does session/template bookkeeping (page template, match ratio,
        # resumed conf) irrelevant to the extraction under test, and needs a full injection
        # session to run; stub it so unionUse()'s orchestration + parse is what is exercised.
        self._s_initTechnique = uu.initTechnique
        uu.initTechnique = lambda technique=None: None
        # unionUse() calls getConsoleWidth(); with no tty (test runner) it falls back to
        # curses.initscr(), which flips the terminal to the alternate screen. Pin COLUMNS
        # so that path is never taken and the runner output stays clean.
        self._s_columns = os.environ.get("COLUMNS")
        os.environ["COLUMNS"] = "80"

    def tearDown(self):
        if self._s_columns is None:
            os.environ.pop("COLUMNS", None)
        else:
            os.environ["COLUMNS"] = self._s_columns
        uu.initTechnique = self._s_initTechnique
        _UnionCase.tearDown(self)

    def test_scalar_value(self):
        self._install_page(_wrap(kb.chars.start, "scalar-result"))
        value = uu.unionUse("SELECT 1")
        self.assertEqual(value, "scalar-result")

    def test_scalar_empty(self):
        self._install_page("<html>no markers</html>")
        value = uu.unionUse("SELECT 1")
        self.assertIsNone(value)

    def test_resumed_output_is_announced(self):
        # Note: otherwise (e.g. whole table dump) stored data looks like freshly retrieved
        self._install_page(_wrap(kb.chars.start, "v"))
        saved, savedInfo, messages = uu.hashDBRetrieve, uu.logger.info, []
        uu.logger.info = messages.append
        try:
            uu.unionUse("SELECT 1")
            self.assertEqual(messages, [])
            uu.hashDBRetrieve = lambda *args, **kwargs: _wrap(kb.chars.start, "a") + _wrap(kb.chars.start, "b")
            uu.unionUse("SELECT 1")
            self.assertEqual(messages, ["resumed 2 entries from the stored session"])
        finally:
            uu.hashDBRetrieve, uu.logger.info = saved, savedInfo

    def test_ordering_kept_along_with_limit(self):
        # Note: otherwise, 'ORDER BY id DESC LIMIT 1' results with an arbitrary row
        set_dbms("CrateDB")
        self._install_page(_wrap(kb.chars.start, "v"))
        captured = []
        agent.concatQuery = lambda expression, unpack=True: captured.append(expression) or expression
        uu.unionUse("SELECT a,b FROM t ORDER BY a DESC LIMIT 1")
        self.assertEqual(captured[-1], "SELECT a,b FROM t ORDER BY a DESC LIMIT 1")


# ===========================================================================
# UNION-based:  lib/techniques/union/use.py  (partial / LIMIT-loop branches)
# ===========================================================================

# Distinct from the scalar _UNION_VECTOR / _UU_CONF / _UU_KB above: these drive the
# partial / LIMIT-loop path (NEGATIVE where, forcePartial on, jsonAgg disabled).
_UNION_VECTOR_LIMIT = (1, 2, None, "", "", "NULL", PAYLOAD.WHERE.NEGATIVE, False, False, None, None)

_UU_CONF_LIMIT = {"hexConvert": False, "limitStart": 0, "limitStop": 0, "pageEncoding": None,
                  "forcePartial": True, "disableJson": True, "binaryFields": None,
                  "reportJson": False, "api": False, "threads": 1, "verbose": 0, "eta": False,
                  "noTruncate": True, "uFrom": None}
_UU_KB_LIMIT = {"jsonAggMode": False, "respTruncated": False, "unionDuplicates": False,
                "forcePartialUnion": False, "tableFrom": None, "unionTemplate": None,
                "nchar": False, "pageEncoding": None, "bruteMode": False, "partRun": None,
                "suppressResumeInfo": False, "threadContinue": True}


class _UnionLimitCase(unittest.TestCase):
    """Drive unionUse() down the partial / LIMIT-loop path (jsonAgg disabled, NEGATIVE where,
    forcePartial on). The forge chain is a pass-through; concatQuery records the per-row
    expression so the oracle can recover the LIMIT offset and answer from a known row set."""

    def setUp(self):
        self._sc = {k: conf.get(k) for k in _UU_CONF_LIMIT}
        self._sk = {k: kb.get(k) for k in _UU_KB_LIMIT}
        self._sqp = Request.__dict__["queryPage"]
        self._scounters = kb.get("counters")
        self._sinj_data = kb.injection.data
        self._shashdb = conf.get("hashDB")
        self._sbatch = conf.get("batch")
        self._s_agent = save_attrs(agent, "forgeUnionQuery", "concatQuery", "payload", "_lastexpr")
        self._s_escape = unescaper.escape
        self._s_initTechnique = uu.initTechnique

        for k, v in _UU_CONF_LIMIT.items():
            conf[k] = v
        for k, v in _UU_KB_LIMIT.items():
            kb[k] = v

        conf.batch = True
        conf.hashDB = None
        kb.counters = {}

        entry = AttribDict()
        entry.vector = _UNION_VECTOR_LIMIT
        entry.where = PAYLOAD.WHERE.NEGATIVE
        kb.injection.data = {PAYLOAD.TECHNIQUE.UNION: entry}
        kb.knownAnswers = {}

        # record the expression seen by each _oneShotUnionUse so the oracle can branch on it
        def rec_concat(expression, unpack=True):
            agent._lastexpr = expression
            return expression
        agent.concatQuery = rec_concat
        agent.forgeUnionQuery = lambda *a, **k: "UNION-FORGED"
        agent.payload = lambda place=None, parameter=None, value=None, newValue=None, where=None: "PAYLOAD"
        unescaper.escape = lambda expression, *a, **k: expression
        uu.initTechnique = lambda technique=None: None

        self._s_columns = os.environ.get("COLUMNS")
        os.environ["COLUMNS"] = "80"

        set_dbms("MySQL")

    def tearDown(self):
        for k, v in self._sc.items():
            conf[k] = v
        for k, v in self._sk.items():
            kb[k] = v
        conf.batch = self._sbatch
        Request.queryPage = self._sqp
        uu.Request.queryPage = self._sqp
        kb.counters = self._scounters
        kb.injection.data = self._sinj_data
        conf.hashDB = self._shashdb
        restore_attrs(self._s_agent)
        unescaper.escape = self._s_escape
        uu.initTechnique = self._s_initTechnique

        if self._s_columns is None:
            os.environ.pop("COLUMNS", None)
        else:
            os.environ["COLUMNS"] = self._s_columns

    def _install_row_oracle(self, rows, count=None):
        """rows: list of tuples (per-row columns). Oracle answers COUNT and per-LIMIT rows
        from the recorded expression (agent._lastexpr), wrapping in real start/stop markers."""
        start, stop, delim = kb.chars.start, kb.chars.stop, kb.chars.delimiter
        total = count if count is not None else len(rows)

        def oracle(payload=None, content=False, raise404=False, **kwargs):
            expr = getattr(agent, "_lastexpr", "") or ""
            if "COUNT" in expr.upper():
                body = str(total)
            else:
                m = re.search(r"LIMIT (\d+),1", expr)
                idx = int(m.group(1)) if m else 0
                row = rows[idx] if 0 <= idx < len(rows) else ("?",)
                body = delim.join(row)
            page = "%s%s%s" % (start, body, stop)
            return (page, AttribDict(), 200) if content else page
        Request.queryPage = staticmethod(oracle)
        uu.Request.queryPage = staticmethod(oracle)


class TestUnionPartialDump(_UnionLimitCase):
    def test_multi_row_two_columns(self):
        rows = [("1", "alice"), ("2", "bob"), ("3", "carol")]
        self._install_row_oracle(rows)
        value = uu.unionUse("SELECT id,name FROM users")
        self.assertEqual(list(value), [["1", "alice"], ["2", "bob"], ["3", "carol"]])

    def test_multi_row_single_column(self):
        rows = [("alice",), ("bob",)]
        self._install_row_oracle(rows)
        value = uu.unionUse("SELECT name FROM users")
        self.assertEqual([uu.unArrayizeValue(v) for v in value], ["alice", "bob"])

        # special column types are being preprocessed
        value = uu.unionUse("SELECT CONVERT(VARBINARY(MAX),name) FROM users", dump=True)
        self.assertEqual([uu.unArrayizeValue(v) for v in value], ["alice", "bob"])

    def test_missing_row_warning(self):
        self._install_row_oracle([("1", "a"), ("2", "b"), ("3", "c")])
        oracle = Request.queryPage
        checkInband = uu.Request.checkInband
        _, uu.singleTimeWarnMessage = uu.singleTimeWarnMessage, lambda message: messages.append(message)
        try:
            messages = []
            uu.Request.checkInband = staticmethod(lambda payload=None: True)
            uu.unionUse("SELECT id,name FROM users")
            self.assertEqual(messages, [])

            uu.Request.queryPage = staticmethod(lambda *args, **kwargs: ("", AttribDict(), 500) if "LIMIT 1,1" in agent._lastexpr else oracle(*args, **kwargs))
            self.assertEqual(list(uu.unionUse("SELECT id,name FROM users")), [["1", "a"], ["3", "c"]])
            self.assertEqual(len(messages), 1)
        finally:
            uu.singleTimeWarnMessage = _
            uu.Request.checkInband = staticmethod(checkInband)

    def test_query_count_matches_rows(self):
        # one COUNT query + one query per row = 4 UNION requests for 3 rows
        rows = [("1", "a"), ("2", "b"), ("3", "c")]
        self._install_row_oracle(rows)
        uu.unionUse("SELECT id,name FROM users")
        self.assertEqual(kb.counters.get(PAYLOAD.TECHNIQUE.UNION), 1 + len(rows))

    def test_count_returns_zero_empty(self):
        # COUNT yields "0" -> empty-table sentinel (the function returns []), no row queries
        self._install_row_oracle([], count=0)
        value = uu.unionUse("SELECT id,name FROM users")
        self.assertEqual(value, [])

    def test_single_row_count_one(self):
        # COUNT yields "1": the multi-row thread loop is skipped, falls through to one one-shot
        rows = [("solo",)]
        self._install_row_oracle(rows, count=1)
        value = uu.unionUse("SELECT name FROM users")
        self.assertEqual(uu.unArrayizeValue(value), "solo")

    def test_length_limited_window(self):
        # conf.limitStart/limitStop windowing (dump=True): only rows in [start, stop) survive.
        # With limitStart=2, limitStop=4 over a 5-row table the engine COUNTs then walks
        # offsets 1..3 -> rows index 1,2,3 -> "b","c","d".
        conf.forcePartial = False
        conf.limitStart = 2
        conf.limitStop = 4
        rows = [("a",), ("b",), ("c",), ("d",), ("e",)]
        self._install_row_oracle(rows, count=5)
        value = uu.unionUse("SELECT name FROM users", dump=True)
        self.assertEqual([uu.unArrayizeValue(v) for v in value], ["b", "c", "d"])

    def test_offset_past_the_last_row(self):
        # must not end up with the first row
        conf.limitStart = 2
        self._install_row_oracle([("solo",)])
        self.assertEqual(uu.unionUse("SELECT name FROM users", dump=True), [])

    def test_empty_rows_preserved(self):
        self._install_row_oracle([("alice",), ("",), ("None",), ("bob",)])
        self.assertEqual([uu.unArrayizeValue(_) for _ in uu.unionUse("SELECT name FROM users")], ["alice", "", "None", "bob"])

        self._install_row_oracle([("1", "alice"), ("", ""), ("2", "")])
        self.assertEqual(list(uu.unionUse("SELECT id,name FROM users")), [["1", "alice"], ["", ""], ["2", ""]])


class TestOneShotUnionUseLimited(_UnionLimitCase):
    """_oneShotUnionUse called directly with the `limited` flag set (the per-row caller's mode)."""

    def test_limited_single_row(self):
        start, stop, delim = kb.chars.start, kb.chars.stop, kb.chars.delimiter
        body = delim.join(("7", "zed"))
        page = "%s%s%s" % (start, body, stop)

        def oracle(payload=None, content=False, raise404=False, **kwargs):
            return (page, AttribDict(), 200) if content else page
        Request.queryPage = staticmethod(oracle)
        uu.Request.queryPage = staticmethod(oracle)

        retVal = uu._oneShotUnionUse("SELECT id,name FROM t LIMIT 0,1", unpack=True, limited=True)
        self.assertEqual(retVal, page)
        # one wrapped multi-column entry -> one row of two columns
        self.assertEqual(list(uu.parseUnionPage(retVal)), [["7", "zed"]])


# ===========================================================================
# ERROR-based:  lib/techniques/error/use.py
# ===========================================================================

# An error injection vector is consumed by agent.prefixQuery/suffixQuery (here stubbed
# to a pass-through that just yields the "[QUERY]" placeholder the engine substitutes into).
_ERR_VECTOR = ("pref", "suff", 2, "", "", "NULL", PAYLOAD.WHERE.ORIGINAL, False, False, None, None)

_ERR_CONF = {"hexConvert": False, "noEscape": None, "verbose": 0, "api": False,
             "reportJson": False, "limitStart": 0, "limitStop": 0, "noTruncate": True,
             "threads": 1, "eta": False}
_ERR_KB = {"testMode": True, "safeCharEncode": False, "errorChunkLength": None,
           "fileReadMode": False, "bruteMode": False, "threadContinue": True,
           "suppressResumeInfo": False, "dumpTable": None}


class _ErrorCase(unittest.TestCase):
    """Stub the forge/escape/transport seam so _oneShotErrorUse's OWN parsing (marker
    extraction, trim repair, char restoration) is what is exercised."""

    def setUp(self):
        self._sc = {k: conf.get(k) for k in _ERR_CONF}
        self._sk = {k: kb.get(k) for k in _ERR_KB}
        self._sqp = Request.__dict__["queryPage"]
        self._scounters = kb.get("counters")
        self._stechnique = kb.get("technique")
        self._sinj_data = kb.injection.data
        self._shashdb = conf.get("hashDB")
        self._sbatch = conf.get("batch")

        self._s_agent = save_attrs(agent, "prefixQuery", "suffixQuery", "payload", "nullAndCastField")
        self._s_escape = unescaper.escape

        # restore thread state we touch
        td = getCurrentThreadData()
        self._s_td_uid = td.lastRequestUID
        self._s_td_httperr = td.lastHTTPError
        self._s_td_redirect = td.lastRedirectMsg

        for k, v in _ERR_CONF.items():
            conf[k] = v
        for k, v in _ERR_KB.items():
            kb[k] = v

        conf.batch = True
        conf.hashDB = None                      # disable session resume in these tests
        kb.counters = {}
        kb.technique = PAYLOAD.TECHNIQUE.ERROR
        setTechnique(PAYLOAD.TECHNIQUE.ERROR)

        entry = AttribDict()
        entry.vector = _ERR_VECTOR
        entry.where = PAYLOAD.WHERE.ORIGINAL
        kb.injection.data = {PAYLOAD.TECHNIQUE.ERROR: entry}
        kb.knownAnswers = {}

        # pass-through forge chain: the produced payload text carries the injExpression so
        # the oracle can (optionally) branch on the requested field; agent.payload returns
        # exactly the newValue it is handed.
        agent.prefixQuery = lambda vector, *a, **k: "[QUERY]"
        agent.suffixQuery = lambda query, *a, **k: query
        agent.payload = lambda place=None, parameter=None, value=None, newValue=None, where=None: newValue
        agent.nullAndCastField = lambda field: field
        unescaper.escape = lambda expression, *a, **k: expression

        # getConsoleWidth() in _errorFields hits curses with no tty; pin COLUMNS so it doesn't
        self._s_columns = os.environ.get("COLUMNS")
        os.environ["COLUMNS"] = "80"

        set_dbms("MySQL")

    def tearDown(self):
        for k, v in self._sc.items():
            conf[k] = v
        for k, v in self._sk.items():
            kb[k] = v
        conf.batch = self._sbatch
        Request.queryPage = self._sqp
        eu.Request.queryPage = self._sqp
        kb.counters = self._scounters
        kb.technique = self._stechnique
        setTechnique(None)
        kb.injection.data = self._sinj_data
        conf.hashDB = self._shashdb

        restore_attrs(self._s_agent)
        unescaper.escape = self._s_escape

        td = getCurrentThreadData()
        td.lastRequestUID = self._s_td_uid
        td.lastHTTPError = self._s_td_httperr
        td.lastRedirectMsg = self._s_td_redirect

        if self._s_columns is None:
            os.environ.pop("COLUMNS", None)
        else:
            os.environ["COLUMNS"] = self._s_columns

    @staticmethod
    def _wrap(body):
        return "%s%s%s" % (kb.chars.start, body, kb.chars.stop)

    def _install_page(self, page):
        def oracle(payload=None, content=False, raise404=False, **kwargs):
            return (page, {}, 200) if content else page
        Request.queryPage = staticmethod(oracle)
        eu.Request.queryPage = staticmethod(oracle)

    def _install_field_oracle(self, mapping):
        """Oracle that branches on which field name appears in the forged payload (the
        injExpression is passed through agent.payload unchanged, so it is in `payload`)."""
        def oracle(payload=None, content=False, raise404=False, **kwargs):
            body = "?"
            for field, value in mapping.items():
                if field in (payload or ""):
                    body = value
                    break
            page = "<html>%s</html>" % self._wrap(body)
            return (page, {}, 200) if content else page
        Request.queryPage = staticmethod(oracle)
        eu.Request.queryPage = staticmethod(oracle)


class TestOneShotErrorUse(_ErrorCase):
    def test_single_value_extracted(self):
        self._install_page("<html>%s</html>" % self._wrap("admin"))
        self.assertEqual(eu._oneShotErrorUse("SELECT name"), "admin")

    def test_space_char_restored(self):
        # the kb.chars.space placeholder (used to survive transport) is restored to a literal
        # space by _errorReplaceChars. NOTE: the other char tokens (dollar/at/hash) are random
        # per-run and may collide with the space token, so only space is asserted here.
        body = "hello%sworld" % kb.chars.space
        self._install_page(self._wrap(body))
        self.assertEqual(eu._oneShotErrorUse("SELECT x"), "hello world")

    def test_no_markers_returns_none(self):
        self._install_page("<html>no useful markers here</html>")
        self.assertIsNone(eu._oneShotErrorUse("SELECT x"))

    def test_html_entities_unescaped(self):
        # retVal goes through htmlUnescape() and <br> -> newline on the way out
        self._install_page(self._wrap("a &amp; b<br>c"))
        self.assertEqual(eu._oneShotErrorUse("SELECT x"), "a & b\nc")

    def test_counter_incremented(self):
        self._install_page(self._wrap("v"))
        eu._oneShotErrorUse("SELECT x")
        self.assertEqual(kb.counters.get(PAYLOAD.TECHNIQUE.ERROR), 1)

    def test_field_substituted_into_expression(self):
        # field is replaced (once) by nullAndCastField(field) before forging; the oracle keys
        # on the field name in the resulting payload to prove the right column was requested
        self._install_field_oracle({"surname": "Smith"})
        self.assertEqual(eu._oneShotErrorUse("SELECT surname FROM users", field="surname"), "Smith")

    def test_recovered_from_http_error_body(self):
        # page itself carries no markers; the delimited value lives in the 500-error body
        td = getCurrentThreadData()
        td.lastRequestUID = 4242
        td.lastHTTPError = (4242, 500, "<html>%s</html>" % self._wrap("from-error-page"))
        self._install_page("<html>regular page, no markers</html>")
        self.assertEqual(eu._oneShotErrorUse("SELECT x"), "from-error-page")

    def test_recovered_from_response_header(self):
        # neither page nor error body has it; it is carried back in a response header value
        body = self._wrap("hdr-value")
        page = "<html>nothing</html>"

        def oracle(payload=None, content=False, raise404=False, **kwargs):
            headers = {"X-Leak": body}
            return (page, headers, 200) if content else page
        Request.queryPage = staticmethod(oracle)
        eu.Request.queryPage = staticmethod(oracle)
        self.assertEqual(eu._oneShotErrorUse("SELECT x"), "hdr-value")

    def test_hex_convert_decoded(self):
        # --hex: the delimited body is a hex string decoded by decodeDbmsHexValue
        conf.hexConvert = True
        self._install_page(self._wrap("48656C6C6F"))   # "Hello"
        self.assertEqual(eu._oneShotErrorUse("SELECT x"), "Hello")

    def test_empty_value_between_markers(self):
        self._install_page(self._wrap(""))
        self.assertEqual(eu._oneShotErrorUse("SELECT x"), "")

    def test_no_cast_without_hex_refetch(self):
        # numbers (e.g. count) are mangled by hexadecimal encoding without casting, thus everything used to be lost
        set_dbms("MySQL")
        refetched = []
        params = {"errorUse": inject.errorUse, "isTechniqueAvailable": inject.isTechniqueAvailable, "initTechnique": inject.initTechnique}
        noCast, hexConvert, binaryFields = conf.get("noCast"), conf.get("hexConvert"), conf.get("binaryFields")

        def errorUse(*args):
            if conf.hexConvert:
                refetched.append(True)
                return [u"fine"]
            return [u"\xf0\x9f\x98\x80"]

        inject.errorUse, inject.isTechniqueAvailable, inject.initTechnique = errorUse, lambda technique: technique == PAYLOAD.TECHNIQUE.ERROR, lambda *args: None

        try:
            conf.hexConvert, conf.binaryFields = False, None
            for conf.noCast, expected in ((False, (True, u"fine")), (True, (False, u"\xf0\x9f\x98\x80"))):
                del refetched[:]
                value = uu.unArrayizeValue(inject.getValue("SELECT name FROM users", dump=True))
                self.assertEqual((bool(refetched), value), expected)
        finally:
            for name in params:
                setattr(inject, name, params[name])
            conf.noCast, conf.hexConvert, conf.binaryFields = noCast, hexConvert, binaryFields

    def test_plain_value_not_resumed_for_hex(self):
        # value corrupted by the page charset would be otherwise resumed instead of being re-fetched in its hexadecimal form
        store = {}
        hashDBRetrieve, hashDBWrite, hexConvert, binaryFields = eu.hashDBRetrieve, eu.hashDBWrite, conf.get("hexConvert"), conf.get("binaryFields")
        eu.hashDBRetrieve = lambda key, *args, **kwargs: store.get(key)
        eu.hashDBWrite = lambda key, value, *args: store.__setitem__(key, value)
        try:
            self._install_page(self._wrap("\\xf0"))
            self.assertEqual(eu._oneShotErrorUse("SELECT name FROM users", "name"), "\\xf0")
            self._install_page(self._wrap("616263"))
            self.assertEqual(eu._oneShotErrorUse("SELECT name FROM users", "name"), "\\xf0")
            conf.hexConvert = True
            self.assertEqual(eu._oneShotErrorUse("SELECT name FROM users", "name"), "abc")
            conf.hexConvert, conf.binaryFields = False, ["name"]
            self.assertEqual(eu._oneShotErrorUse("SELECT name FROM users", "name"), "616263")
        finally:
            eu.hashDBRetrieve, eu.hashDBWrite, conf.hexConvert, conf.binaryFields = hashDBRetrieve, hashDBWrite, hexConvert, binaryFields


class TestOneShotErrorUseChunking(_ErrorCase):
    """The MySQL multi-chunk reassembly loop: with kb.errorChunkLength set, output >= chunk
    length triggers another request at the next offset; the engine concatenates the pieces."""

    def setUp(self):
        _ErrorCase.setUp(self)
        kb.testMode = False                       # honor the chunk-offset loop
        kb.errorChunkLength = 4                    # pre-set so the length-probe search is skipped
        conf.verbose = 0

    def test_multi_chunk_reassembled(self):
        # secret returned 4 chars at a time via SUBSTRING(expr, offset, 4); the loop walks offsets
        secret = "abcdefghij"

        def oracle(payload=None, content=False, raise404=False, **kwargs):
            # MySQL substring is rendered as MID((field),offset,length)
            m = re.search(r"(?:MID|SUBSTRING)\(.*?,(\d+),(\d+)\)", payload or "")
            if m:
                off, length = int(m.group(1)), int(m.group(2))
                chunk = secret[off - 1:off - 1 + length]
            else:
                chunk = secret
            return ("%s%s%s" % (kb.chars.start, chunk, kb.chars.stop), {}, 200) if content else None
        Request.queryPage = staticmethod(oracle)
        eu.Request.queryPage = staticmethod(oracle)

        # a field is required for the SUBSTRING windowing branch to engage
        self.assertEqual(eu._oneShotErrorUse("SELECT data FROM t", field="data"), secret)

    def test_decoded_entity_is_not_the_last_chunk(self):
        # unescaped entity (e.g. value itself containing &amp;) gets decoded, making a (full) chunk look like a short one
        secret = "x&amp;yzabcdefghi"
        kb.errorChunkLength = 8

        def oracle(payload=None, content=False, raise404=False, **kwargs):
            off, length = (int(_) for _ in re.search(r"MID\(.*?,(\d+),(\d+)\)", payload).groups())
            return ("%s%s%s" % (kb.chars.start, secret[off - 1:off - 1 + length].replace("&amp;", "&"), kb.chars.stop), {}, 200) if content else None
        eu.Request.queryPage = staticmethod(oracle)

        self.assertEqual(eu._oneShotErrorUse("SELECT data FROM t", field="data"), "x&yzabcdefghi")


    def test_trimmed_chunk_without_hex_retains_content(self):
        # Firebird/Access have no <hex> query, so the \xff sentinel could never trigger a refetch
        set_dbms("Firebird")
        kb.errorChunkLength = 1
        secret = "abc"

        def oracle(payload=None, content=False, raise404=False, **kwargs):
            match = re.search(r"FROM\s+(\d+)\s+FOR\s+(\d+)", payload or "")
            offset, length = int(match.group(1)), int(match.group(2))
            chunk = secret[offset - 1:offset - 1 + length]
            page = "<html>%s%s</html>" % (kb.chars.start, chunk) if offset == 1 else "%s%s%s" % (kb.chars.start, chunk, kb.chars.stop)
            return (page, {}, 200) if content else None
        Request.queryPage = staticmethod(oracle)
        eu.Request.queryPage = staticmethod(oracle)

        value = eu._oneShotErrorUse("SELECT data FROM t", field="data")
        self.assertEqual(value, secret)
        self.assertNotIn("\\xff", value)

    def test_trimmed_chunk_with_hex_keeps_refetch_sentinel(self):
        set_dbms("MySQL")
        kb.errorChunkLength = 4
        page = "<html>%s%s</html>" % (kb.chars.start, "abc")

        def oracle(payload=None, content=False, raise404=False, **kwargs):
            return (page, {}, 200) if content else None
        Request.queryPage = staticmethod(oracle)
        eu.Request.queryPage = staticmethod(oracle)

        self.assertTrue(eu._oneShotErrorUse("SELECT data FROM t", field="data").endswith("\\xff"))


class TestErrorFields(_ErrorCase):
    """_errorFields iterates the field list, recovering one value per column."""

    def test_multi_field_values(self):
        self._install_field_oracle({"user": "alice", "pass": "s3cr3t"})
        values = eu._errorFields("SELECT user,pass FROM t", "user,pass",
                                 ["user", "pass"], suppressOutput=True)
        self.assertEqual(values, ["alice", "s3cr3t"])

    def test_single_field_value(self):
        self._install_field_oracle({"email": "root@localhost"})
        values = eu._errorFields("SELECT email FROM t", "email", ["email"], suppressOutput=True)
        self.assertEqual(values, ["root@localhost"])

    def test_empty_field_yields_null(self):
        # a field listed in emptyFields is short-circuited to the NULL marker (no oracle hit)
        def boom(*a, **k):
            raise AssertionError("oracle must not be called for an empty field")
        Request.queryPage = staticmethod(boom)
        eu.Request.queryPage = staticmethod(boom)
        values = eu._errorFields("SELECT col FROM t", "col", ["col"],
                                 emptyFields=["col"], suppressOutput=True)
        self.assertEqual(values, [" "])

    def test_rownum_field_skipped(self):
        # a "ROWNUM " field is skipped entirely (Oracle limit artifact)
        self._install_field_oracle({"name": "bob"})
        values = eu._errorFields("SELECT name FROM t", "name",
                                 ["ROWNUM x", "name"], suppressOutput=True)
        self.assertEqual(values, ["bob"])


class TestErrorUse(_ErrorCase):
    """errorUse() orchestration. initTechnique() needs a full injection session; stub it so
    the orchestration + _errorFields extraction + result shaping is what is exercised."""

    def setUp(self):
        _ErrorCase.setUp(self)
        self._s_initTechnique = eu.initTechnique
        eu.initTechnique = lambda technique=None: None

    def tearDown(self):
        eu.initTechnique = self._s_initTechnique
        _ErrorCase.tearDown(self)

    def test_scalar_value(self):
        # scalar expression (no FROM): single one-shot extraction, unwrapped from the list
        self._install_page(self._wrap("5.7.40"))
        self.assertEqual(eu.errorUse("SELECT VERSION()"), "5.7.40")

    def test_scalar_no_output_none(self):
        self._install_page("<html>no markers</html>")
        self.assertIsNone(eu.errorUse("SELECT VERSION()"))

    def test_multi_row_dump(self):
        # dump=True over a FROM-table query: errorUse COUNTs the rows then LIMIT-walks them,
        # reconstructing each row's single column value in order
        conf.limitStart = 1
        conf.limitStop = 3
        rows = {0: "alice", 1: "bob", 2: "carol"}

        def oracle(payload=None, content=False, raise404=False, **kwargs):
            nv = payload or ""
            if "COUNT" in nv.upper():
                body = "3"
            else:
                m = re.search(r"LIMIT (\d+),1", nv)
                idx = int(m.group(1)) if m else 0
                body = rows.get(idx, "?")
            return ("%s%s%s" % (kb.chars.start, body, kb.chars.stop), {}, 200) if content else None
        Request.queryPage = staticmethod(oracle)
        eu.Request.queryPage = staticmethod(oracle)

        for column in ("name", "CONVERT(VARBINARY(MAX),name)", "(name).STAsText()"):  # Note: special column types are being preprocessed
            value = eu.errorUse("SELECT %s FROM users" % column, dump=True)
            self.assertEqual([eu.unArrayizeValue(v) for v in value], ["alice", "bob", "carol"], msg=column)

    def test_dump_zero_count_returns_empty(self):
        # COUNT yields "0" (non-positive) -> the query returned no output -> None
        conf.limitStart = 1
        conf.limitStop = 10

        def oracle(payload=None, content=False, raise404=False, **kwargs):
            nv = payload or ""
            body = "0" if "COUNT" in nv.upper() else "x"
            return ("%s%s%s" % (kb.chars.start, body, kb.chars.stop), {}, 200) if content else None
        Request.queryPage = staticmethod(oracle)
        eu.Request.queryPage = staticmethod(oracle)
        # a "0" count is truthy-but-not-positive -> empty-table sentinel (returns [])
        self.assertEqual(eu.errorUse("SELECT name FROM users", dump=True), [])

    def test_offset_past_the_last_row(self):
        # must not end up with the first row
        conf.limitStart = 2

        def oracle(payload=None, content=False, raise404=False, **kwargs):
            return (self._wrap("1" if "COUNT" in payload.upper() else "solo"), {}, 200) if content else None
        Request.queryPage = staticmethod(oracle)
        eu.Request.queryPage = staticmethod(oracle)
        self.assertEqual(eu.errorUse("SELECT name FROM users", dump=True), [])

    def test_firebird_escaped_bytes(self):
        # conversion error from string "...#xc5#xa1..."
        set_dbms("Firebird")
        self._install_page(self._wrap("#xc5#xa1#xc4#x91 #x41#x0a#xe6#x97#xa5"))
        self.assertEqual(eu.errorUse("SELECT name"), u"\u0161\u0111 #x41\n\u65e5")

    def test_h2_escaped_characters(self):
        # Data conversion error converting "...a\\b\000a..."
        from lib.core.common import Backend
        set_dbms("H2")
        Backend.setVersion("2.2")
        self._install_page(self._wrap('C:\\\\\\\\000a\\000a\\00a0""x""'))
        self.assertEqual(eu.errorUse("SELECT name"), u'C:\\\\000a\n\xa0"x"')

    def test_oracle_order_of_rows(self):
        # without sorting, (separate) retrievals of indexed and non-indexed columns have a different order of rows
        set_dbms("Oracle")
        seen = []

        def oracle(payload=None, content=False, raise404=False, **kwargs):
            seen.append(payload)
            return (self._wrap("2" if "COUNT" in payload.upper() else "x"), {}, 200) if content else None
        Request.queryPage = staticmethod(oracle)
        eu.Request.queryPage = staticmethod(oracle)
        eu.errorUse("SELECT NAME,PASSWORD FROM SYS.USER$")
        seen = [_ for _ in seen if "WHERE CAP=" in _]
        self.assertEqual(len(seen), 4)
        self.assertTrue(all("FROM SYS.USER$ ORDER BY ROWNUM) WHERE CAP=" in _ for _ in seen), msg=seen)


# ===========================================================================
# LDAP:  lib/techniques/ldap/inject.py
# ===========================================================================

class TestLdapPureHelpers(unittest.TestCase):
    def test_ratio(self):
        self.assertEqual(ldap._ratio("abc", "abc"), 1.0)
        self.assertLess(ldap._ratio("hello", "zzzzz"), 0.5)
        self.assertEqual(ldap._ratio(None, None), 1.0)

    def test_ldap_literal_escapes_metachars(self):
        self.assertEqual(ldap._ldapLiteral("a*b(c)"), "a\\2ab\\28c\\29")

    def test_ldap_literal_backslash(self):
        self.assertEqual(ldap._ldapLiteral("a\\b"), "a\\5cb")

    def test_is_password_param(self):
        self.assertTrue(ldap._isPasswordParam("password"))
        self.assertTrue(ldap._isPasswordParam("userPwd"))
        self.assertTrue(ldap._isPasswordParam("auth_token"))
        self.assertFalse(ldap._isPasswordParam("username"))
        self.assertFalse(ldap._isPasswordParam(None))

    def test_is_error(self):
        self.assertTrue(ldap._isError("LdapErr: DSID-0123ABCD"))
        self.assertTrue(ldap._isError("Invalid DN syntax (34)"))
        self.assertFalse(ldap._isError("everything is fine"))

    def test_backend_from_error(self):
        self.assertEqual(ldap._backendFromError("LdapErr: DSID-0AB12345 problem"),
                         "Microsoft Active Directory")
        # a generic LDAP error that matches the umbrella regex but no specific signature
        self.assertEqual(ldap._backendFromError("Invalid DN syntax (34)"), "OpenLDAP")
        self.assertIsNone(ldap._backendFromError("no error at all"))

    def test_fingerprint_by_error(self):
        self.assertEqual(ldap._fingerprintByError("Microsoft Active Directory"),
                         "Microsoft Active Directory")
        self.assertEqual(ldap._fingerprintByError("OpenLDAP"), "OpenLDAP")
        self.assertEqual(ldap._fingerprintByError("ApacheDS"), "ApacheDS")
        self.assertEqual(ldap._fingerprintByError("389 Directory Server"),
                         "389 Directory Server")
        self.assertIsNone(ldap._fingerprintByError(None))

    def test_grid_renders_table(self):
        grid = ldap._grid(["a", "bb"], [["1", "2"], ["33", "4"]])
        self.assertIn("| a  | bb |", grid)
        self.assertIn("| 33 | 4  |", grid)
        # header + 2 rows + 4 separators (top, under-header, ... actually 3 borders + n rows)
        self.assertEqual(grid.count("+----+----+"), 3)

    def test_charset_includes_metachars_escaped(self):
        # filter metacharacters ARE extractable - _ldapLiteral() escapes them, so a value containing
        # '*'/'('/')'/'\\' is recovered in full rather than truncated at the first one
        for meta in ("*", "(", ")", "\\"):
            self.assertIn(ord(meta), ldap._CHARSET)
        self.assertIn(ord("a"), ldap._CHARSET)
        self.assertIn(ord("0"), ldap._CHARSET)
        # common characters are still tried before the (rare) metacharacters
        self.assertLess(ldap._CHARSET.index(ord("a")), ldap._CHARSET.index(ord("*")))
        # the escaping the extractor relies on
        self.assertEqual(ldap._ldapLiteral("abc*def"), "abc\\2adef")
        self.assertIn("\\28", ldap._ldapLiteral("x(y)"))

    def test_probe_builder_shapes(self):
        b = ldap._ProbeBuilder("*)")
        self.assertTrue(b.presence("uid").endswith("(uid=*"))
        self.assertIn("(cn=adm*", b.prefix("cn", "adm"))
        # compound probe closes its own (&...) and opens a suffix-eater
        compound = b.presence("uid", constraint=("ou", "people"))
        self.assertIn("(ou=people)", compound)
        self.assertTrue(re.search(r"\(cn=\w+\*\Z", compound))

    def test_probe_builder_default_breakout(self):
        b = ldap._ProbeBuilder(None)
        self.assertEqual(b.breakout, ")")


class _LdapOracleCase(unittest.TestCase):
    """Drive the real boolean oracle + blind inference against an in-process directory.
    The _send seam is replaced by a function that simulates an LDAP-to-application filter
    match: a payload's trailing assertion '(attr=value*' matches when the directory holds
    `attr` whose value starts with `value`."""

    DIRECTORY = {"objectClass": "top", "uid": "admin", "mail": "bob", "cn": "Administrator"}

    def setUp(self):
        self._sparams = conf.get("parameters")
        self._spdict = conf.get("paramDict")
        self._scookiedel = conf.get("cookieDel")
        self._ssend = ldap._send

        conf.parameters = {PLACE.GET: "user=admin"}
        conf.paramDict = {PLACE.GET: {"user": "admin"}}
        conf.cookieDel = None
        # the boolean tests exercise the content-similarity path; null any explicit user oracle that
        # an earlier test module may have left set (the engines now honor --string/--regexp globally)
        conf.string = conf.notString = conf.regexp = conf.code = None

        directory = self.DIRECTORY

        def fake_send(place, parameter, value):
            match = re.search(r"\(&(.+)\)\(cn=[^()]*\Z", value)     # closed (compound) filter, where the last assertion only consumes the original suffix
            if match:
                for negated, attr, pat in re.findall(r"\((!\()?(\w+)=([^()]*)\)", match.group(1)):
                    matches = attr in directory and (directory[attr].startswith(pat.rstrip("*")) if pat.endswith("*") else directory[attr] == pat)
                    if matches == bool(negated):
                        return "FALSE-PAGE-baseline-content"
                return "TRUE-CONTENT-stable-match"
            assertions = re.findall(r"\((\w+)=([^()]*)", value)
            if not assertions:
                return "FALSE-PAGE-baseline-content"
            attr, pat = assertions[-1]
            pat = pat.rstrip("*")
            if attr in directory and directory[attr].startswith(pat):
                return "TRUE-CONTENT-stable-match-%s" % attr
            return "FALSE-PAGE-baseline-content"

        ldap._send = fake_send

    def tearDown(self):
        conf.parameters = self._sparams
        conf.paramDict = self._spdict
        conf.cookieDel = self._scookiedel
        ldap._send = self._ssend


class TestLdapParamSegment(_LdapOracleCase):
    def test_original_value(self):
        self.assertEqual(ldap._originalValue(PLACE.GET, "user"), "admin")

    def test_original_value_from_paramdict_fallback(self):
        self.assertEqual(ldap._originalValue(PLACE.GET, "missing"), "")

    def test_replace_segment(self):
        self.assertEqual(ldap._replaceSegment(PLACE.GET, "user", "XYZ"), "user=XYZ")


class TestLdapOracle(_LdapOracleCase):
    def _oracle(self):
        # _makeOracle now recalibrates its own true/false models on the winning breakout + SENTINEL
        # base (matched (objectClass=*) vs (objectClass=<sentinel>)); pass the breakout, not a template
        return ldap._makeOracle(PLACE.GET, "user", ")")

    def test_exists_true(self):
        oracle, builder = self._oracle(), ldap._ProbeBuilder(")")
        self.assertTrue(ldap._exists(oracle, builder, "uid"))

    def test_exists_false(self):
        oracle, builder = self._oracle(), ldap._ProbeBuilder(")")
        self.assertFalse(ldap._exists(oracle, builder, "nonexistent"))

    def test_infer_attribute_uid(self):
        oracle, builder = self._oracle(), ldap._ProbeBuilder(")")
        self.assertEqual(ldap._inferAttribute(oracle, builder, "uid"), "admin")

    def test_infer_attribute_mail(self):
        oracle, builder = self._oracle(), ldap._ProbeBuilder(")")
        self.assertEqual(ldap._inferAttribute(oracle, builder, "mail"), "bob")

    def test_infer_attribute_missing_is_confirmed_empty(self):
        # _inferAttribute extracts a value (None is reserved for an inconclusive abort); existence is
        # established separately with _exists() before callers treat a value as meaningful
        oracle, builder = self._oracle(), ldap._ProbeBuilder(")")
        self.assertEqual(ldap._inferAttribute(oracle, builder, "zzz"), "")

    def test_enumerate_entry_keys(self):
        oracle, builder = self._oracle(), ldap._ProbeBuilder(")")
        keyAttr, values, partial = ldap._enumerateEntryKeys(oracle, builder)
        self.assertEqual(keyAttr, "uid")
        self.assertEqual(values, ["admin"])
        self.assertFalse(partial)                   # clean end, not an inconclusive abort


class TestLdapBoolean(_LdapOracleCase):
    def test_boolean_divergent_returns_true_page(self):
        page = ldap._boolean(lambda: "TRUE-STABLE-CONTENT-HERE",
                             lambda: "FALSE-DIFFERENT-PAGE-XX")
        self.assertEqual(page, "TRUE-STABLE-CONTENT-HERE")

    def test_boolean_identical_returns_none(self):
        self.assertIsNone(ldap._boolean(lambda: "SAME-PAGE", lambda: "SAME-PAGE"))

    def test_boolean_error_true_returns_none(self):
        self.assertIsNone(ldap._boolean(lambda: "Invalid DN syntax (34)",
                                        lambda: "anything"))

    def test_detect_boolean_finds_tautology(self):
        # the fake oracle returns a stable TRUE page for any tautology assertion
        # '(objectClass=*' / '(uid=*' / '(cn=*' and a distinct FALSE page for SENTINEL
        template, payload, breakout = ldap._detectBoolean(PLACE.GET, "user")
        self.assertIsNotNone(template)
        self.assertIsNotNone(breakout)
        self.assertIn("=*", payload)


# ===========================================================================
# GraphQL:  lib/techniques/graphql/inject.py
# ===========================================================================

class TestGraphqlPureHelpers(unittest.TestCase):
    def test_unwrap_type_chain(self):
        t = {"kind": "NON_NULL", "name": None,
             "ofType": {"kind": "LIST", "name": None,
                        "ofType": {"kind": "SCALAR", "name": "String"}}}
        self.assertEqual(gql._unwrapType(t),
                         [("NON_NULL", None), ("LIST", None), ("SCALAR", "String")])

    def test_unwrap_type_depth_guard(self):
        # malformed / non-dict terminates without recursion error
        self.assertEqual(gql._unwrapType("notadict"), [])

    def test_leaf_name(self):
        chain = [("NON_NULL", None), ("SCALAR", "Int")]
        self.assertEqual(gql._leafName(chain), "Int")
        self.assertIsNone(gql._leafName([("LIST", None)]))

    def test_classify_arg(self):
        self.assertEqual(gql._classifyArg({"kind": "SCALAR", "name": "String"}), "string")
        self.assertEqual(gql._classifyArg({"kind": "SCALAR", "name": "Int"}), "numeric")
        self.assertEqual(gql._classifyArg({"kind": "SCALAR", "name": "ID"}), "id_dual")
        self.assertIsNone(gql._classifyArg({"kind": "SCALAR", "name": "DateTime"}))

    def test_escape_graphql_string(self):
        self.assertEqual(gql._escapeGraphQLString('a"b\\c'), 'a\\"b\\\\c')
        self.assertEqual(gql._escapeGraphQLString("a\nb"), "a\\nb")

    def test_cell(self):
        self.assertEqual(gql._cell(None), "NULL")
        self.assertEqual(gql._cell({"b": 1, "a": 2}), '{"a": 2, "b": 1}')
        self.assertEqual(gql._cell("plain"), "plain")
        self.assertEqual(gql._cell(7), "7")

    def test_chunks(self):
        self.assertEqual(list(gql._chunks([1, 2, 3, 4, 5], 2)), [[1, 2], [3, 4], [5]])

    def test_render_arg(self):
        self.assertEqual(gql._renderArg("id", "5", "numeric"), "id:5")
        self.assertEqual(gql._renderArg("n", "hi", "string"), 'n:"hi"')
        self.assertEqual(gql._renderArg("id", "9", "id_dual"), "id:9")          # digit -> bare
        self.assertEqual(gql._renderArg("id", "ab", "id_dual"), 'id:"ab"')      # non-digit -> quoted

    def test_render_type_str(self):
        self.assertEqual(gql._renderTypeStr(gql._unwrapType(
            {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String"}})), "String!")
        self.assertEqual(gql._renderTypeStr(gql._unwrapType(
            {"kind": "LIST", "name": None, "ofType": {"kind": "OBJECT", "name": "User"}})), "[User]")

    def test_parse_json(self):
        self.assertEqual(gql._parseJSON('{"a": 1}'), {"a": 1})
        self.assertIsNone(gql._parseJSON("not json"))
        self.assertIsNone(gql._parseJSON(""))

    def test_too_deep_json(self):
        import lib.techniques.ldap.inject as ldap
        import lib.techniques.nosql.inject as nosql
        from lib.core.datatype import AttribDict
        from lib.parse.openapi import _loadSpec
        page = '{"entries":%s' % ('[' * 100000)
        self.assertIsNone(gql._parseJSON(page))
        self.assertIsNone(nosql._records(page))
        self.assertFalse(ldap._dumpInband(AttribDict({"template": page}), None))
        self.assertRaises(ValueError, _loadSpec, page)

    def test_is_graphql_response(self):
        self.assertTrue(gql._isGraphQLResponse('{"data": {"__typename": "Query"}}'))
        self.assertFalse(gql._isGraphQLResponse('{"data": {"id": 1}}'))
        self.assertFalse(gql._isGraphQLResponse("[]"))

    def test_error_text(self):
        page = '{"errors": [{"message": "boom", "extensions": {"code": "BAD"}}]}'
        text = gql._errorText(page)
        self.assertIn("boom", text)
        self.assertIn("BAD", text)
        self.assertEqual(gql._errorText("{}"), "")

    def test_slot_value(self):
        self.assertEqual(gql._slotValue('{"data": {"f": {"x": 1}}}'), '{"x": 1}')
        # non-graphql passes through unchanged
        self.assertEqual(gql._slotValue("raw"), "raw")

    def _nn(self, inner):
        return {"kind": "NON_NULL", "ofType": inner}

    def test_render_sibling_omits_optionals(self):
        # OPTIONAL argument (not NON_NULL) with no default -> OMITTED (None), never a bogus sentinel
        # that would invalidate the query and cause a false negative
        self.assertIsNone(gql._renderSibling("limit", {"kind": "SCALAR", "name": "Int"}, None))
        self.assertIsNone(gql._renderSibling("active", {"kind": "SCALAR", "name": "Boolean"}, None))
        self.assertIsNone(gql._renderSibling("tags", {"kind": "LIST"}, None))

    def test_render_sibling_required_native_syntax(self):
        # REQUIRED (NON_NULL) argument with no default -> synthesize NATIVE syntax per kind
        self.assertEqual(gql._renderSibling("limit", self._nn({"kind": "SCALAR", "name": "Int"}), None), "limit:0")
        self.assertEqual(gql._renderSibling("q", self._nn({"kind": "SCALAR", "name": "String"}), None), 'q:"x"')
        self.assertEqual(gql._renderSibling("active", self._nn({"kind": "SCALAR", "name": "Boolean"}), None), "active:false")
        self.assertEqual(gql._renderSibling("ids", self._nn({"kind": "LIST", "ofType": {"kind": "SCALAR", "name": "Int"}}), None), "ids:[]")
        self.assertEqual(gql._renderSibling("cfg", self._nn({"kind": "INPUT_OBJECT", "name": "Cfg"}), None), "cfg:{}")

    def test_required_nested_input_object_is_recursively_populated(self):
        # SearchInput!{ filter: FilterInput!{ term: String! (req), note: String (opt) } }: a required
        # nested input must populate its REQUIRED inner fields recursively, not emit a bare {} the
        # server rejects; optional inner fields are omitted
        gql._inputFields.clear()
        gql._inputFields["SearchInput"] = [("filter", self._nn({"kind": "INPUT_OBJECT", "name": "FilterInput"}), None)]
        gql._inputFields["FilterInput"] = [
            ("term", self._nn({"kind": "SCALAR", "name": "String"}), None),
            ("note", {"kind": "SCALAR", "name": "String"}, None),
        ]
        try:
            out = gql._renderSibling("input", self._nn({"kind": "INPUT_OBJECT", "name": "SearchInput"}), None)
            self.assertEqual(out, 'input:{filter:{term:"x"}}')       # required term populated, optional note omitted
        finally:
            gql._inputFields.clear()

    def test_recursive_input_cycle_is_bounded(self):
        # a self-referential required input must not recurse forever - it terminates at {}
        gql._inputFields.clear()
        gql._inputFields["Node"] = [("child", self._nn({"kind": "INPUT_OBJECT", "name": "Node"}), None)]
        try:
            out = gql._renderSibling("n", self._nn({"kind": "INPUT_OBJECT", "name": "Node"}), None)
            self.assertTrue(out.startswith("n:{child:"))
            self.assertIn("{}", out)                                 # cycle broken with a bare {}
        finally:
            gql._inputFields.clear()

    def test_render_sibling_required_enum_uses_bare_identifier(self):
        gql._enumValues.clear()
        gql._enumValues["Role"] = ["ADMIN", "USER"]
        try:
            self.assertEqual(gql._renderSibling("role", self._nn({"kind": "ENUM", "name": "Role"}), None), "role:ADMIN")
        finally:
            gql._enumValues.clear()

    def test_render_sibling_default_emitted_verbatim(self):
        # a schema defaultValue is ALREADY a serialized GraphQL literal -> emit VERBATIM, never re-quote
        self.assertEqual(gql._renderSibling("active", {"kind": "SCALAR", "name": "Boolean"}, "true"), "active:true")
        self.assertEqual(gql._renderSibling("role", {"kind": "ENUM", "name": "Role"}, "ADMIN"), "role:ADMIN")
        self.assertEqual(gql._renderSibling("ids", {"kind": "LIST"}, "[1, 2]"), "ids:[1, 2]")
        self.assertEqual(gql._renderSibling("filter", {"kind": "INPUT_OBJECT"}, "{a: 1}"), "filter:{a: 1}")
        self.assertEqual(gql._renderSibling("n", {"kind": "SCALAR", "name": "Int"}, "5"), "n:5")
        self.assertEqual(gql._renderSibling("q", {"kind": "SCALAR", "name": "String"}, '"hello"'), 'q:"hello"')

    def _nnInput(self, name):
        return {"kind": "NON_NULL", "ofType": {"kind": "INPUT_OBJECT", "name": name}}

    def test_deep_nested_input_slot_discovered_and_rendered(self):
        # search(input: SearchInput!{ filter: FilterInput!{ credentials: Creds!{ username: String! } } })
        # the injectable leaf is input.filter.credentials.username, THREE levels deep - it must be both
        # DISCOVERED as a slot and RENDERED as the full nested literal
        gql._inputFields.clear()
        gql._inputFields["SearchInput"] = [("filter", self._nnInput("FilterInput"), None)]
        gql._inputFields["FilterInput"] = [("credentials", self._nnInput("Creds"), None)]
        gql._inputFields["Creds"] = [("username", self._nn({"kind": "SCALAR", "name": "String"}), None)]
        try:
            slots = []
            gql._inputSlots("query", "Query", "search",
                            [("input", self._nnInput("SearchInput"), None)],
                            "input", self._nnInput("SearchInput"),
                            "OBJECT", "User", "{ id }",
                            {"SearchInput": {"kind": "INPUT_OBJECT", "name": "SearchInput", "inputFields": [{"name": "filter", "type": self._nnInput("FilterInput")}]},
                             "FilterInput": {"kind": "INPUT_OBJECT", "name": "FilterInput", "inputFields": [{"name": "credentials", "type": self._nnInput("Creds")}]},
                             "Creds": {"kind": "INPUT_OBJECT", "name": "Creds", "inputFields": [{"name": "username", "type": self._nn({"kind": "SCALAR", "name": "String"})}]}},
                            slots)
            paths = [s.targetArg for s in slots]
            self.assertIn("input.filter.credentials.username", paths)

            slot = [s for s in slots if s.targetArg == "input.filter.credentials.username"][0]
            q = gql._buildQuery(slot, "PWN")
            self.assertIn('input: {filter:{credentials:{username:"PWN"}}}', q)
        finally:
            gql._inputFields.clear()

    def test_recursive_input_slot_cycle_bounded(self):
        # a self-referential input object must not loop forever during slot discovery
        gql._inputFields.clear()
        gql._inputFields["Node"] = [("child", self._nnInput("Node"), None), ("val", self._nn({"kind": "SCALAR", "name": "String"}), None)]
        try:
            slots = []
            tbn = {"Node": {"kind": "INPUT_OBJECT", "name": "Node", "inputFields": [
                {"name": "child", "type": self._nnInput("Node")}, {"name": "val", "type": self._nn({"kind": "SCALAR", "name": "String"})}]}}
            gql._inputSlots("mutation", "Mutation", "f", [("n", self._nnInput("Node"), None)],
                            "n", self._nnInput("Node"), "OBJECT", "R", "{ id }", tbn, slots)
            self.assertTrue(any(s.targetArg.endswith(".val") for s in slots))   # terminates + finds a leaf
        finally:
            gql._inputFields.clear()


# A minimal but realistic introspection schema: query user(id: String, limit: Int): User
_GQL_SCHEMA = {
    "queryType": {"name": "Query"},
    "mutationType": {"name": "Mutation"},
    "types": [
        {"kind": "OBJECT", "name": "Query", "fields": [
            {"name": "user", "args": [
                {"name": "id", "type": {"kind": "SCALAR", "name": "String"}, "defaultValue": None},
                {"name": "limit", "type": {"kind": "SCALAR", "name": "Int"}, "defaultValue": None},
            ], "type": {"kind": "OBJECT", "name": "User"}},
        ]},
        {"kind": "OBJECT", "name": "Mutation", "fields": [
            {"name": "addUser", "args": [
                {"name": "name", "type": {"kind": "SCALAR", "name": "String"}, "defaultValue": None},
            ], "type": {"kind": "OBJECT", "name": "User"}},
        ]},
        {"kind": "OBJECT", "name": "User", "fields": [
            {"name": "name", "type": {"kind": "SCALAR", "name": "String"}, "args": []},
            {"name": "uid", "type": {"kind": "SCALAR", "name": "ID"}, "args": []},
        ]},
    ],
}


class TestGraphqlSchemaWalk(unittest.TestCase):
    def setUp(self):
        self._sfields = dict(gql._inputFields)

    def tearDown(self):
        gql._inputFields.clear()
        gql._inputFields.update(self._sfields)

    def test_extract_slots(self):
        slots = gql._extractSlots(_GQL_SCHEMA)
        byArg = dict((s.targetArg, s) for s in slots)
        self.assertIn("id", byArg)
        self.assertEqual(byArg["id"].strategy, "string")
        self.assertEqual(byArg["id"].operation, "query")
        self.assertIn("limit", byArg)
        self.assertEqual(byArg["limit"].strategy, "numeric")
        # the mutation slot is harvested too (reported but not exercised by the scanner)
        self.assertIn("name", byArg)
        self.assertEqual(byArg["name"].operation, "mutation")

    def test_return_selection_set(self):
        slots = gql._extractSlots(_GQL_SCHEMA)
        slot = next(s for s in slots if s.targetArg == "id")
        self.assertEqual(slot.returnKind, "OBJECT")
        self.assertIn("name", slot.returnSel)
        self.assertIn("uid", slot.returnSel)

    def test_scalar_fields(self):
        typeByName = {"User": _GQL_SCHEMA["types"][2],
                      "String": {"kind": "SCALAR", "name": "String"},
                      "ID": {"kind": "SCALAR", "name": "ID"}}
        names = gql._scalarFields(_GQL_SCHEMA["types"][2], typeByName)
        self.assertEqual(set(names), {"name", "uid"})

    def test_render_selection(self):
        self.assertIsNone(gql._renderSelection("SCALAR", "String", [], {}))
        sel = gql._renderSelection("OBJECT", "User", ["name", "uid"], {})
        self.assertEqual(sel, "{ name uid }")


class TestGraphqlQueryBuilding(unittest.TestCase):
    def setUp(self):
        self._sfields = dict(gql._inputFields)
        self.slots = gql._extractSlots(_GQL_SCHEMA)
        self.strSlot = next(s for s in self.slots if s.targetArg == "id")
        self.numSlot = next(s for s in self.slots if s.targetArg == "limit")

    def tearDown(self):
        gql._inputFields.clear()
        gql._inputFields.update(self._sfields)

    def test_build_query_string_arg(self):
        q = gql._buildQuery(self.strSlot, "x' OR '1'='1")
        self.assertTrue(q.startswith("{user:user("))
        self.assertIn('id:"x\' OR \'1\'=\'1"', q)
        self.assertNotIn("limit", q)            # optional sibling with no default is OMITTED (P0-2)
        self.assertIn("{ name uid }", q)

    def test_build_query_numeric_rejects_non_numeric(self):
        self.assertEqual(gql._buildQuery(self.numSlot, "notanumber"), "")

    def test_build_query_numeric_accepts_digit(self):
        self.assertIn("limit:42", gql._buildQuery(self.numSlot, "42"))

    def test_build_batch(self):
        query, aliases = gql._buildBatch(self.strSlot, ["a", "b", "c"])
        self.assertEqual(aliases, ["a0", "a1", "a2"])
        self.assertIn("a0:user(", query)
        self.assertIn("a2:user(", query)

    def test_build_batch_aborts_on_unembeddable(self):
        query, aliases = gql._buildBatch(self.numSlot, ["1", "notnum"])
        self.assertEqual((query, aliases), ("", []))

    def test_mutation_prefix(self):
        mutSlot = next(s for s in self.slots if s.operation == "mutation")
        self.assertTrue(gql._buildQuery(mutSlot, "x").startswith("mutation {"))


def _make_sql_truth(secret, dialect):
    """A generic boolean SQL oracle: evaluate the LENGTH / ASCII-SUBSTRING / bit predicates
    that _inferExpr / _inferExprBatched emit, against a known `secret`, using `dialect`'s
    rendering. Independent of the concrete expression text."""

    def truth(cond):
        m = re.search(r"(?:CHAR_LENGTH|LENGTH|LEN)\(\((.+?)\)\)\s*(>=|>|=)\s*(\d+)", cond)
        if m:
            op, n, L = m.group(2), int(m.group(3)), len(secret)
            return (L >= n) if op == ">=" else (L > n) if op == ">" else (L == n)
        m = re.search(r"\((?:ASCII|UNICODE|ORD\(CONVERT)\((?:SUBSTRING|SUBSTR)\(\((.+?)\),(\d+),1\)(?: USING ucs2\))?\)\s*&\s*(\d+)\)>0", cond)
        if m:
            pos, bit = int(m.group(2)), int(m.group(3))
            c = ord(secret[pos - 1]) if pos - 1 < len(secret) else 0
            return (c & bit) > 0
        m = re.search(r"(?:ASCII|UNICODE|ORD\(CONVERT)\(?(?:SUBSTRING|SUBSTR)\(\((.+?)\),(\d+),1\)(?: USING ucs2\))?\)\s*(>=|>|=)\s*(\d+)", cond)
        if m:
            pos, op, n = int(m.group(2)), m.group(3), int(m.group(4))
            c = ord(secret[pos - 1]) if pos - 1 < len(secret) else 0
            return (c >= n) if op == ">=" else (c > n) if op == ">" else (c == n)
        if cond == "1=1":
            return True
        if cond == "1=2":
            return False
        return False

    return truth


class TestGraphqlBlindInference(unittest.TestCase):
    DIALECT = gql.DIALECTS["MySQL"]

    def test_infer_expr_recovers_string(self):
        truth = _make_sql_truth("Hello", self.DIALECT)
        self.assertEqual(gql._inferExpr(truth, self.DIALECT, "version()"), "Hello")

    def test_infer_expr_recovers_with_symbols(self):
        secret = "root@%"
        truth = _make_sql_truth(secret, self.DIALECT)
        self.assertEqual(gql._inferExpr(truth, self.DIALECT, "CURRENT_USER()"), secret)

    def test_infer_expr_recovers_non_ascii(self):
        secret = u"caf\u00e9\u2603"                                  # e-acute (U+00E9) + snowman (U+2603): beyond printable ASCII
        truth = _make_sql_truth(secret, self.DIALECT)
        self.assertEqual(gql._inferExpr(truth, self.DIALECT, "note"), secret)

    def test_infer_expr_empty_value(self):
        truth = _make_sql_truth("", self.DIALECT)
        self.assertEqual(gql._inferExpr(truth, self.DIALECT, "expr"), "")

    def test_infer_expr_batched_recovers_string(self):
        secret = "MariaDB"
        truth = _make_sql_truth(secret, self.DIALECT)
        truthBatch = lambda conds: [truth(c) for c in conds]
        self.assertEqual(gql._inferExprBatched(truthBatch, truth, self.DIALECT, "version()"), secret)

    def test_infer_expr_batched_recovers_non_ascii(self):
        secret = u"caf\u00e9\u2603"
        truth = _make_sql_truth(secret, self.DIALECT)
        truthBatch = lambda conds: [truth(c) for c in conds]
        self.assertEqual(gql._inferExprBatched(truthBatch, truth, self.DIALECT, "note"), secret)

    def test_infer_expr_batched_empty(self):
        truth = _make_sql_truth("", self.DIALECT)
        truthBatch = lambda conds: [truth(c) for c in conds]
        self.assertEqual(gql._inferExprBatched(truthBatch, truth, self.DIALECT, "expr"), "")

    def test_inferrer_picks_batched_when_supported(self):
        secret = "abc"
        truth = _make_sql_truth(secret, self.DIALECT)
        truthBatch = lambda conds: [truth(c) for c in conds]
        infer = gql._inferrer(truth, truthBatch, self.DIALECT)
        self.assertEqual(infer("version()"), secret)

    def test_inferrer_falls_back_to_sequential(self):
        secret = "xyz"
        truth = _make_sql_truth(secret, self.DIALECT)
        infer = gql._inferrer(truth, None, self.DIALECT)
        self.assertEqual(infer("version()"), secret)

    def test_fingerprint(self):
        for dbms, dialect in gql.DIALECTS.items():
            truth = lambda cond, expected=dialect.fingerprint: cond == expected
            self.assertEqual(gql._fingerprint(truth), dbms)

    def test_fingerprint_unknown(self):
        self.assertIsNone(gql._fingerprint(lambda cond: False))


class TestGraphqlDumpTable(unittest.TestCase):
    DIALECT = gql.DIALECTS["MySQL"]

    def test_dump_table_grid(self):
        # Columns and rows are BOTH enumerated by ordinal position (COUNT + per-index),
        # never a whole-list GROUP_CONCAT the back-end would silently truncate.
        d = self.DIALECT
        colFrom = d.columnFrom("users")
        responses = {
            "(SELECT CAST(COUNT(*) AS CHAR(10)) %s)" % colFrom: "2",
            "(SELECT %s %s %s)" % (d.columnCol, colFrom, d.paginate(d.columnCol, 0)): "id",
            "(SELECT %s %s %s)" % (d.columnCol, colFrom, d.paginate(d.columnCol, 1)): "name",
            "(SELECT CAST(COUNT(*) AS CHAR(10)) FROM %s)" % d.fromIdent("users"): "2",
            d.row(["id", "name"], "users", 0): gql.COL_SEP.join(("1", "alice")),
            d.row(["id", "name"], "users", 1): gql.COL_SEP.join(("2", "bob")),
        }

        def infer(expr, maxLen=gql.MAX_LENGTH):
            return responses.get(expr)

        columns, rows = gql._dumpTable(infer, self.DIALECT, "users")
        self.assertEqual(columns, ["id", "name"])
        self.assertEqual(rows, [["1", "alice"], ["2", "bob"]])

    def test_dump_table_no_columns(self):
        self.assertIsNone(gql._dumpTable(lambda e, maxLen=0: "", self.DIALECT, "users"))


class TestGraphqlParseRows(unittest.TestCase):
    def test_parse_rows_list(self):
        page = '{"data": {"users": [{"id": 1, "name": "a"}, {"id": 2, "name": "b"}]}}'
        columns, rows = gql._parseRows(page, None)
        self.assertEqual(columns, ["id", "name"])
        self.assertEqual(rows, [["1", "a"], ["2", "b"]])

    def test_parse_rows_single_object(self):
        page = '{"data": {"user": {"id": 7, "name": "z"}}}'
        columns, rows = gql._parseRows(page, None)
        self.assertEqual(columns, ["id", "name"])
        self.assertEqual(rows, [["7", "z"]])

    def test_parse_rows_null_data(self):
        self.assertIsNone(gql._parseRows('{"data": {"user": null}}', None))

    def test_parse_rows_non_json(self):
        self.assertIsNone(gql._parseRows("not json", None))

    def test_grid_empty(self):
        self.assertEqual(gql._grid([], []), "(empty)")

    def test_grid_renders(self):
        out = gql._grid(["a", "b"], [["1", "22"]])
        self.assertIn("| a | b  |", out)
        self.assertIn("| 1 | 22 |", out)


# ===========================================================================
# Blind inference:  lib/techniques/blind/inference.py
# ===========================================================================

# bisection forges: safeStringFormat(payload, (expression, idx, posValue)); '>' is the
# greater-char marker (swapped to '=' on the final equality check). A parseable template
# lets the mock oracle recover (idx, operator, threshold) and answer against a known secret.
TEMPLATE = "EXPR=%s IDX=%d CMP>%d"
_PARSE = re.compile(r"IDX=(\d+) CMP(.)(\d+)")

# conf/kb knobs bisection reads on the simple single-threaded, no-prediction path
_CONF = {"threads": 1, "api": False, "verbose": 0, "hexConvert": False,
         "charset": None, "firstChar": None, "lastChar": None, "timeSec": 5, "eta": False,
         "repair": False, "flushSession": None, "freshQueries": None, "hashDB": None}
_KB = {"partRun": None, "safeCharEncode": False, "bruteMode": False, "fileReadMode": False,
       "disableShiftTable": False, "originalTimeDelay": 5, "prependFlag": False,
       "resumeValues": True, "inferenceMode": False}


class _InferenceCase(unittest.TestCase):
    def setUp(self):
        self._saved_conf = {k: conf.get(k) for k in _CONF}
        self._saved_kb = {k: kb.get(k) for k in _KB}
        self._saved_qp = Connect.__dict__["queryPage"]
        self._saved_processChar = kb.data.get("processChar")
        for k, v in _CONF.items():
            conf[k] = v
        for k, v in _KB.items():
            kb[k] = v
        kb.data.processChar = None
        set_dbms("MySQL")

    def tearDown(self):
        for k, v in self._saved_conf.items():
            conf[k] = v
        for k, v in self._saved_kb.items():
            kb[k] = v
        kb.data.processChar = self._saved_processChar
        Connect.queryPage = self._saved_qp
        inf.Request.queryPage = self._saved_qp

    def _install_oracle(self, secret):
        def oracle(payload=None, *args, **kwargs):
            m = _PARSE.search(payload)
            idx, op, threshold = int(m.group(1)), m.group(2), int(m.group(3))
            ch = ord(secret[idx - 1]) if 0 <= idx - 1 < len(secret) else 0
            return (ch > threshold) if op == ">" else (ch == threshold)

        Connect.queryPage = staticmethod(oracle)
        inf.Request.queryPage = staticmethod(oracle)

    @staticmethod
    def _reset_thread():
        td = getCurrentThreadData()
        td.shared.value = ""
        td.shared.index = [0]
        td.shared.start = 0
        td.shared.count = 0

    def _bisect(self, secret, expression="SELECT secret", length=None, **kwargs):
        self._install_oracle(secret)
        self._reset_thread()
        if length is None:
            length = len(secret)
        return inf.bisection(TEMPLATE, expression, length=length, **kwargs)


class TestTrivialReturns(_InferenceCase):
    def test_none_payload(self):
        # payload is None -> (0, None) without ever touching the oracle
        self.assertEqual(inf.bisection(None, "SELECT x"), (0, None))

    def test_zero_length(self):
        # length == 0 -> (0, "") short-circuit
        self._install_oracle("ignored")
        self._reset_thread()
        self.assertEqual(inf.bisection(TEMPLATE, "SELECT x", length=0), (0, ""))


class TestRangeLimiting(_InferenceCase):
    SECRET = "ABCDEFGH"

    def test_first_char_arg(self):
        # firstChar=3 -> start from the 3rd character (1-based) -> drop "AB"
        _, value = self._bisect(self.SECRET, firstChar=3)
        self.assertEqual(value, "CDEFGH")

    def test_last_char_arg(self):
        # lastChar=4 -> stop after the 4th character
        _, value = self._bisect(self.SECRET, lastChar=4)
        self.assertEqual(value, "ABCD")

    def test_conf_first_char(self):
        conf.firstChar = 4
        _, value = self._bisect(self.SECRET)
        self.assertEqual(value, "DEFGH")

    def test_conf_last_char(self):
        conf.lastChar = 3
        _, value = self._bisect(self.SECRET)
        self.assertEqual(value, "ABC")

    def test_first_and_last_window(self):
        # combined window: chars 3..6 inclusive -> "CDEF"
        _, value = self._bisect(self.SECRET, firstChar=3, lastChar=6)
        self.assertEqual(value, "CDEF")

    def test_last_char_not_bypassed_by_prediction_shortcut(self):
        # A common-output prediction hit asks for full-value equality; with --last active that must
        # not discard the range limit and return the whole wordlist candidate.
        conf.lastChar = 2
        conf.noHuffman = True
        saved = save_attrs(agent, "prefixQuery", "suffixQuery", "payload")
        savedGetTechData = inf.getTechniqueData
        savedPartRun, savedCommon = kb.get("partRun"), kb.get("commonOutputs")
        vector = AttribDict()
        vector.vector = inf.INFERENCE_MARKER
        vector.title = "mock"
        vector.falseCode = vector.trueCode = None
        try:
            inf.getTechniqueData = lambda: vector
            kb.partRun = "Tables"
            kb.commonOutputs = {"Tables": set(["admin"])}
            agent.prefixQuery = lambda x: x
            agent.suffixQuery = lambda x: x
            agent.payload = lambda *args, **kwargs: kwargs.get("newValue")

            def oracle(payload=None, *args, **kwargs):
                if "admin" in (payload or ""):
                    return True                  # the whole-value shortcut probe
                match = _PARSE.search(payload)
                if not match:
                    return False
                idx, op, threshold = int(match.group(1)), match.group(2), int(match.group(3))
                ch = ord("admin"[idx - 1]) if 0 <= idx - 1 < 5 else 0
                return (ch > threshold) if op == ">" else (ch == threshold)

            Connect.queryPage = staticmethod(oracle)
            inf.Request.queryPage = staticmethod(oracle)
            self._reset_thread()
            kb.knownAnswers = {inf.getTechnique(): False}
            _, value = inf.bisection(TEMPLATE, "SELECT secret", length=5, dump=False)
            self.assertEqual(value, "ad")
        finally:
            kb.knownAnswers = {}
            inf.getTechniqueData = savedGetTechData
            kb.partRun, kb.commonOutputs = savedPartRun, savedCommon
            restore_attrs(saved)


class TestHexConvert(_InferenceCase):
    def test_hex_output_decoded(self):
        # --hex: the retrieved value is a hex string the engine decodes on the way out
        conf.hexConvert = True
        hexed = "48656C6C6F"            # "Hello"
        _, value = self._bisect(hexed)
        self.assertEqual(value, "Hello")
        self.assertEqual(value, decodeDbmsHexValue(hexed))


class TestHexEncodedShortcutsGated(_InferenceCase):
    """Under --hex / --binary-fields the expression is HEX()-wrapped, so the whole-value equality
    shortcuts (low-card guess, oracle litmus) compare a hex-DECODED value against it and always miss -
    wasting a probe per cell and tripping a spurious "unreliable" alarm. They must be skipped there.
    Spying valueMatchCondition (the guess calls it first, 'continue's on None) and the litmus lets us
    see whether each shortcut was reached without a full injection/agent context."""

    _EXTRA_KB = ("lowCardCache", "dumpCharset", "dumpCharsetStable", "litmusCounter",
                 "reliabilityAlarm", "huffmanModel", "multiThreadMode", "commonOutputs")

    def setUp(self):
        _InferenceCase.setUp(self)
        self._saved_extra_kb = {k: kb.get(k) for k in self._EXTRA_KB}
        self._saved_noHuffman = conf.get("noHuffman")
        self._saved_binaryFields = conf.get("binaryFields")
        self._saved_dbms = kb.get("dbms")
        self._saved_vmc = inf.valueMatchCondition
        self._saved_litmus = inf.oracleReliabilityLitmus
        conf.noHuffman = True            # keep extraction on the classic '>' bisection path
        conf.binaryFields = None
        # bisection only builds the nulled/casted (and HEX-wrapped) expression - the step that sets
        # kb.binaryField - when Backend.getDbms() is truthy; set_dbms() only forces getIdentifiedDbms()
        kb.dbms = "MySQL"
        kb.lowCardCache = {}
        kb.dumpCharset = {}
        kb.dumpCharsetStable = {}
        kb.litmusCounter = 0
        kb.reliabilityAlarm = False
        kb.huffmanModel = {}
        kb.multiThreadMode = False
        kb.commonOutputs = None

    def tearDown(self):
        inf.valueMatchCondition = self._saved_vmc
        inf.oracleReliabilityLitmus = self._saved_litmus
        conf.noHuffman = self._saved_noHuffman
        conf.binaryFields = self._saved_binaryFields
        kb.dbms = self._saved_dbms
        for k, v in self._saved_extra_kb.items():
            kb[k] = v
        _InferenceCase.tearDown(self)

    _HEXED = "48656C6C6F"                # hex of "Hello"; all-ASCII so the shortcuts are applicable

    def _run(self, hexConvert, expression="SELECT secret", binaryField=False):
        conf.hexConvert = hexConvert
        if binaryField:
            conf.binaryFields = [agent.getFields(expression)[6]]     # the field bisection will hex-wrap
        # arm the low-cardinality cache for this column so the guess WOULD fire if not gated
        kb.lowCardCache[inf.normalizedExpression(expression)] = {"Hello": 3}
        calls = {"guess": 0, "litmus": 0}

        def vmc_spy(*args, **kwargs):
            calls["guess"] += 1
            return None                  # None -> guess loop 'continue's: no probe, no agent context needed

        def litmus_spy(*args, **kwargs):
            calls["litmus"] += 1
            return True

        inf.valueMatchCondition = vmc_spy
        inf.oracleReliabilityLitmus = litmus_spy
        _, value = self._bisect(self._HEXED, expression=expression, length=len(self._HEXED), dump=True)
        return value, calls

    def test_shortcuts_fire_without_hex(self):
        # control: on a normal dump both shortcuts are reached (proves the test can actually see them,
        # so the skips below are the gate doing its job, not a dead assertion)
        value, calls = self._run(hexConvert=False)
        self.assertEqual(value, self._HEXED)                 # no decode without --hex
        self.assertGreater(calls["guess"], 0, "low-card guess should run on a normal dump")
        self.assertEqual(calls["litmus"], 1, "oracle litmus should run on a normal dump")

    def test_shortcuts_skipped_under_hex(self):
        value, calls = self._run(hexConvert=True)
        self.assertEqual(value, "Hello")                     # extraction still correct (decoded on the way out)
        self.assertEqual(calls["guess"], 0, "low-card guess must be skipped when the expression is HEX-wrapped")
        self.assertEqual(calls["litmus"], 0, "oracle litmus must be skipped when the expression is HEX-wrapped")
        self.assertFalse(kb.reliabilityAlarm, "no false 'unreliable' alarm on a correct --hex dump")

    def test_shortcuts_skipped_under_binary_field(self):
        value, calls = self._run(hexConvert=False, binaryField=True)
        self.assertEqual(value, self._HEXED)
        self.assertEqual(calls["guess"], 0, "shortcuts must be skipped for a --binary-fields column")
        self.assertEqual(calls["litmus"], 0)

    def test_litmus_skipped_for_range_limited_subsets(self):
        conf.hexConvert = False
        kb.lowCardCache = {}
        calls = {"litmus": 0}

        def litmus_spy(*args, **kwargs):
            calls["litmus"] += 1
            return True

        inf.oracleReliabilityLitmus = litmus_spy
        conf.firstChar = 2
        _, value = self._bisect("Hello", expression="SELECT secret", length=5, dump=True)
        self.assertEqual(value, "ello")
        self.assertEqual(calls["litmus"], 0)
        conf.firstChar = None
        _, value = self._bisect("Hello", expression="SELECT secret", length=5, dump=True, firstChar=2)
        self.assertEqual(value, "ello")
        self.assertEqual(calls["litmus"], 0)

    def _wire_low_card_context(self, expression):
        vector = AttribDict()
        vector.vector = inf.INFERENCE_MARKER
        vector.title = "mock"
        vector.falseCode = vector.trueCode = None
        savedGetTechData = inf.getTechniqueData
        savedHashWrite = inf.hashDBWrite
        savedAgent = save_attrs(agent, "prefixQuery", "suffixQuery", "payload")
        writes = []

        inf.getTechniqueData = lambda: vector
        inf.valueMatchCondition = lambda expr, candidate: "MATCH"
        inf.hashDBWrite = lambda key, value: writes.append((key, value))
        agent.prefixQuery = lambda x: x
        agent.suffixQuery = lambda x: x
        agent.payload = lambda *args, **kwargs: kwargs.get("newValue")

        def oracle(payload=None, *args, **kwargs):
            if payload == "MATCH":
                return True
            match = _PARSE.search(payload)
            if not match:
                return False
            idx, op, threshold = int(match.group(1)), match.group(2), int(match.group(3))
            ch = ord("Hello"[idx - 1]) if 0 <= idx - 1 < 5 else 0
            return (ch > threshold) if op == ">" else (ch == threshold)

        Connect.queryPage = staticmethod(oracle)
        inf.Request.queryPage = staticmethod(oracle)
        kb.lowCardCache[inf.normalizedExpression(expression)] = {"Hello": 3}
        return writes, (savedGetTechData, savedHashWrite, savedAgent)

    def _restore_low_card_context(self, saved):
        savedGetTechData, savedHashWrite, savedAgent = saved
        inf.getTechniqueData = savedGetTechData
        inf.hashDBWrite = savedHashWrite
        restore_attrs(savedAgent)

    def test_low_card_hit_propagates_to_hashdb_write(self):
        conf.hexConvert = False
        expression = "SELECT secret"
        writes, saved = self._wire_low_card_context(expression)
        try:
            self._reset_thread()
            _, value = inf.bisection(TEMPLATE, expression, length=5, dump=True)
            self.assertEqual(value, "Hello")
            self.assertIn((expression, "Hello"), writes)
        finally:
            self._restore_low_card_context(saved)

    def test_low_card_hit_respects_range_limit(self):
        conf.hexConvert = False
        expression = "SELECT secret"
        writes, saved = self._wire_low_card_context(expression)
        try:
            self._reset_thread()
            conf.firstChar = 2
            _, value = inf.bisection(TEMPLATE, expression, length=5, dump=True)
            self.assertEqual(value, "ello")
            self.assertEqual(writes, [])
            self._reset_thread()
            conf.firstChar = None
            _, value = inf.bisection(TEMPLATE, expression, length=5, dump=True, firstChar=2)
            self.assertEqual(value, "ello")
            self.assertEqual(writes, [])
        finally:
            self._restore_low_card_context(saved)


class TestRecordDumpValue(unittest.TestCase):
    _KB = ("lowCardCache", "dumpCharset", "dumpCharsetStable", "dumpLengths", "dumpMatch")

    def setUp(self):
        self._saved = {k: kb.get(k) for k in self._KB}
        for k in self._KB:
            kb[k] = {}
        kb.dumpMatch = {"history": [], "table": {}, "accuracy": {}}

    def tearDown(self):
        for k, v in self._saved.items():
            kb[k] = v

    def test_rows_of_a_column_share_one_key(self):
        # every paginated form must collapse to one key, or per-column learning restarts on each row
        for first, second in (("SELECT a FROM t LIMIT 3,1", "SELECT a FROM t LIMIT 9,1"),
                              ("SELECT a FROM (SELECT a, ROW_NUMBER() OVER (ORDER BY id) AS CAP FROM t)x WHERE CAP=3", "SELECT a FROM (SELECT a, ROW_NUMBER() OVER (ORDER BY id) AS CAP FROM t)x WHERE CAP=9"),
                              ("SELECT FIRST 1 a FROM t ROWS 3 TO 3", "SELECT FIRST 1 a FROM t ROWS 9 TO 9"),
                              ("SELECT FIRST 1 SKIP 3 a FROM t", "SELECT FIRST 1 SKIP 9 a FROM t"),
                              ("SELECT TOP (3,1) a FROM t", "SELECT TOP (9,1) a FROM t")):
            self.assertEqual(inf.normalizedExpression(first), inf.normalizedExpression(second))

    def test_counts_follow_frequency(self):
        for value in ("US", "HR", "US", "US"):
            inf.recordDumpValue("k", value)
        self.assertEqual(kb.lowCardCache["k"], {"US": 3, "HR": 1})

    def test_lengths_and_match_history(self):
        for value in ("john.smith", "john.smith@gmail.com"):
            inf.recordDumpValue("k", value)
        self.assertEqual(kb.dumpLengths["k"], {10: 1, 20: 1})
        history = kb.dumpMatch["history"]
        self.assertEqual("".join(history), "john.smith\0john.smith@gmail.com\0")
        # most recent occurrence of the context wins: after "ith" comes '@' (second value), not "\0"
        self.assertEqual(history[kb.dumpMatch["table"]["ith"]], "@")


class TestProcessCharHook(_InferenceCase):
    def test_process_char_applied_to_each_char(self):
        # kb.data.processChar transforms every assembled character
        kb.data.processChar = lambda c: c.upper()
        _, value = self._bisect("abcde")
        self.assertEqual(value, "ABCDE")


class TestResumeFromHashDB(_InferenceCase):
    """bisection() consults the session store first (hashDBRetrieve(checkConf=True)).
    Exercised against a REAL temporary SQLite HashDB (same approach as test_hashdb.py)."""

    def setUp(self):
        _InferenceCase.setUp(self)
        fd, self.path = tempfile.mkstemp(suffix=".sqlite")
        os.close(fd)
        os.remove(self.path)            # HashDB creates it lazily
        conf.hashDB = HashDB(self.path)
        # hashDBRetrieve/Write key off these
        self._saved_loc = (conf.get("hostname"), conf.get("path"), conf.get("port"))
        conf.hostname = "test.invalid"
        conf.path = "/"
        conf.port = 80

    def tearDown(self):
        conf.hostname, conf.path, conf.port = self._saved_loc
        try:
            conf.hashDB.closeAll()
        except Exception:
            pass
        getCurrentThreadData().hashDBCursor = None
        if os.path.exists(self.path):
            os.remove(self.path)
        _InferenceCase.tearDown(self)

    def test_full_value_resumed(self):
        # a complete cached value short-circuits the whole bisection (0 queries)
        hashDBWrite("SELECT cached", "RESUMED")
        conf.hashDB.flush()
        count, value = self._bisect("ignored-secret", expression="SELECT cached", length=7)
        self.assertEqual(value, "RESUMED")
        self.assertEqual(count, 0)

    def test_partial_value_continued(self):
        # a PARTIAL_VALUE_MARKER value is resumed-from: bisection keeps the prefix
        # and extracts only the remaining characters
        kb.inferenceMode = True          # partial markers are honored only in inference mode
        hashDBWrite("SELECT partial", "%sAB" % PARTIAL_VALUE_MARKER)
        conf.hashDB.flush()
        count, value = self._bisect("ABCDE", expression="SELECT partial", length=5)
        self.assertEqual(value, "ABCDE")
        self.assertGreater(count, 0)     # it did real work for "CDE"

    def test_session_can_be_skipped(self):
        hashDBWrite("SELECT cached", "STALE")
        self._install_oracle("fresh")
        self._reset_thread()
        count, value = inf.bisection(TEMPLATE, "SELECT cached", length=5, resume=False)
        self.assertEqual(value, "fresh")
        self.assertGreater(count, 0)

    def test_resumed_value_is_encoded(self):
        # resumed value has to be the same as the originally retrieved one
        hashDBWrite("SELECT cached", "a\nb\x1b")
        kb.safeCharEncode = True
        try:
            self.assertEqual(self._bisect("ignored", expression="SELECT cached", length=4)[1], "a\\nb\\x1b")
        finally:
            kb.safeCharEncode = False

    def test_interrupted_value(self):
        # already retrieved part has to be continued, except if it is not the start of the value (i.e. '--first')
        def queryPage(payload=None, *args, **kwargs):
            requests.append(payload)
            if len(requests) == limit:
                raise KeyboardInterrupt
            return oracle(payload, *args, **kwargs)

        kb.inferenceMode = True
        for conf.hexConvert, conf.firstChar, marker in ((False, None, PARTIAL_VALUE_MARKER), (True, None, PARTIAL_HEX_VALUE_MARKER), (False, 3, None)):
            expression = "SELECT data%s%s" % (conf.hexConvert, conf.firstChar)
            self._install_oracle("4142434445464748")
            oracle, requests, limit = inf.Request.queryPage, [], 70
            Connect.queryPage = inf.Request.queryPage = staticmethod(queryPage)
            self._reset_thread()
            self.assertRaises(KeyboardInterrupt, inf.bisection, TEMPLATE, expression, length=16)
            stored = hashDBRetrieve(expression) or ""
            self.assertTrue(re.search(r"\A%s4142\d+\Z" % re.escape(marker), stored) if marker else not stored, stored)

            # continued
            count, limit = len(requests), None
            self._reset_thread()
            value = inf.bisection(TEMPLATE, expression, length=16)[1]
            self.assertEqual(value, {None: "42434445464748", PARTIAL_VALUE_MARKER: "4142434445464748", PARTIAL_HEX_VALUE_MARKER: "ABCDEFGH"}[marker])
            self.assertFalse(marker and any(re.search(r",[1-4],1\)", _) for _ in requests[count:]))
            self.assertEqual(hashDBRetrieve(expression), value if marker else None)


class TestQueryOutputLength(_InferenceCase):
    def test_length_retrieved(self):
        # queryOutputLength forges a LENGTH() expression and runs bisection with the
        # DIGITS charset; the mock "secret" is the textual length itself
        self._install_oracle("42")
        self._reset_thread()
        self.assertEqual(int(inf.queryOutputLength("SELECT data", TEMPLATE)), 42)

    def test_length_single_digit(self):
        self._install_oracle("7")
        self._reset_thread()
        self.assertEqual(int(inf.queryOutputLength("SELECT data", TEMPLATE)), 7)

    def test_query_output_length_of_null(self):
        # NULL (i.e. blank) must not be taken for an empty string (i.e. length 0)
        saved = inf.bisection
        try:
            for value, expected in ((" ", None), ("0", "0")):
                inf.bisection = lambda *args, **kwargs: (5, value)
                self.assertEqual(inf.queryOutputLength("SELECT data", "x"), expected)
        finally:
            inf.bisection = saved

    def test_digits_charset_extracts_number(self):
        # direct bisection with the DIGITS charset (queryOutputLength's inner call)
        _, value = self._bisect("2026", charsetType=CHARSET_TYPE.DIGITS)
        self.assertEqual(value, "2026")


class TestConfigUnion(unittest.TestCase):
    """lib/techniques/union/use.py configUnion - pure parsing of --union-char / --union-cols."""

    _CONF = {"uChar": None, "uCols": None, "uColsStart": 1, "uColsStop": 50}

    def setUp(self):
        self._saved = {k: conf.get(k) for k in self._CONF}
        self._saved_uchar = kb.get("uChar")
        for k, v in self._CONF.items():
            conf[k] = v

    def tearDown(self):
        for k, v in self._saved.items():
            conf[k] = v
        kb.uChar = self._saved_uchar

    def test_char_and_range(self):
        uu.configUnion(char="NULL", columns="2-6")
        self.assertEqual(kb.uChar, "NULL")
        self.assertEqual((conf.uColsStart, conf.uColsStop), (2, 6))

    def test_single_column(self):
        uu.configUnion(char="NULL", columns="4")
        self.assertEqual((conf.uColsStart, conf.uColsStop), (4, 4))

    def test_uchar_substitution_quoted(self):
        # conf.uChar (non-digit) gets quoted and substituted into the [CHAR] template
        conf.uChar = "test"
        uu.configUnion(char="x[CHAR]x", columns="1")
        self.assertEqual(kb.uChar, "x'test'x")

    def test_uchar_substitution_digit(self):
        # a digit conf.uChar is substituted unquoted
        conf.uChar = "88"
        uu.configUnion(char="[CHAR]", columns="1")
        self.assertEqual(kb.uChar, "88")

    def test_conf_ucols_overrides_columns_arg(self):
        # conf.uCols takes precedence over the columns argument
        conf.uCols = "3-9"
        uu.configUnion(char="NULL", columns="1-2")
        self.assertEqual((conf.uColsStart, conf.uColsStop), (3, 9))

    def test_non_integer_range_raises(self):
        self.assertRaises(SqlmapSyntaxException, uu.configUnion, char="NULL", columns="abc")

    def test_inverted_range_raises(self):
        self.assertRaises(SqlmapSyntaxException, uu.configUnion, char="NULL", columns="9-2")
        self.assertRaises(SqlmapSyntaxException, uu.configUnion, char="NULL", columns="0-2")

    def test_non_string_char_ignored(self):
        # a non-string char leaves kb.uChar untouched (early return)
        kb.uChar = "SENTINEL"
        uu.configUnion(char=None, columns="1")
        self.assertEqual(kb.uChar, "SENTINEL")


class TestValueParallelEligibility(unittest.TestCase):
    """
    inject.valueParallelEligible() picks the value-parallel path (job-level '--eta' bar / concurrency).
    Safety invariant under test: classic time-based must never run concurrently (interfering SLEEP
    measurements), so it qualifies only single-threaded under '--eta'; a concurrency-safe channel
    (boolean or the timeless oracle) may run under either '--threads' or '--eta'.
    """

    def setUp(self):
        self._avail = set()
        self._realAvail = inject.isTechniqueAvailable
        inject.isTechniqueAvailable = lambda t: t in self._avail
        self._saved = (conf.threads, conf.eta, kb.get("timeless"))

    def tearDown(self):
        inject.isTechniqueAvailable = self._realAvail
        conf.threads, conf.eta, kb.timeless = self._saved

    def _elig(self, threads, eta, techniques, timeless=None):
        conf.threads, conf.eta, kb.timeless = threads, eta, timeless
        self._avail = set(techniques)
        return inject.valueParallelEligible()

    def test_single_thread_eta_time_based_qualifies(self):
        self.assertTrue(self._elig(1, True, {PAYLOAD.TECHNIQUE.TIME}))

    def test_multi_thread_time_based_never_parallel(self):
        self.assertFalse(self._elig(8, True, {PAYLOAD.TECHNIQUE.TIME}))
        self.assertFalse(self._elig(8, False, {PAYLOAD.TECHNIQUE.TIME}))

    def test_boolean_qualifies_under_threads_or_eta(self):
        self.assertTrue(self._elig(8, False, {PAYLOAD.TECHNIQUE.BOOLEAN}))
        self.assertTrue(self._elig(1, True, {PAYLOAD.TECHNIQUE.BOOLEAN}))

    def test_plain_single_thread_no_eta_stays_classic(self):
        self.assertFalse(self._elig(1, False, {PAYLOAD.TECHNIQUE.BOOLEAN}))

    def test_timeless_is_concurrency_safe(self):
        self.assertTrue(self._elig(8, True, {PAYLOAD.TECHNIQUE.TIME}, timeless=object()))


class TestCharsetCorruptionDetection(unittest.TestCase):
    """UNION/error charset-mismatch auto-hex trigger: _pageCharsetCorrupted fires on
    reversibly-decoded high bytes (the '\\xNN' marker) and stays quiet on clean data."""

    def test_detects_reversible_high_bytes(self):
        # e.g. GBK bytes mis-decoded under utf-8 -> reversible '\xNN' escapes for the bad bytes
        self.assertTrue(inject._pageCharsetCorrupted(u"\\xd6\\xd0\\xce\\xe2"))

    def test_detects_inside_nested_rows(self):
        self.assertTrue(inject._pageCharsetCorrupted([[u"1", u"caf\\xe9"], [u"2", u"ok"]]))

    def test_clean_ascii_not_flagged(self):
        self.assertFalse(inject._pageCharsetCorrupted(u"hello world"))

    def test_clean_unicode_not_flagged(self):
        # correctly-decoded unicode must not trigger a needless hex re-fetch
        self.assertFalse(inject._pageCharsetCorrupted(u"\u4e2d\u6587\u6d4b\u8bd5"))

    def test_low_hex_escape_not_flagged(self):
        # a literal low '\x41' (ASCII 'A') is not an undecodable-byte marker
        self.assertFalse(inject._pageCharsetCorrupted(u"literal \\x41 text"))

    def test_refetch(self):
        # values that legitimately look like corrupted ones (e.g. U+0085), as well as binary columns, must not prevent the repair of others
        names = ("isTechniqueAvailable", "errorUse", "setTechnique", "getTechnique")
        saved = dict((_, getattr(inject, _)) for _ in names)
        savedConf = dict((_, conf.get(_)) for _ in ("hexConvert", "noCast", "binaryFields", "direct", "dnsDomain"))
        savedSafe = kb.safeCharEncode
        try:
            set_dbms("MySQL")
            conf.hexConvert = conf.noCast = conf.direct = conf.dnsDomain = None
            conf.binaryFields = ["photo"]
            inject.isTechniqueAvailable = lambda _: _ == PAYLOAD.TECHNIQUE.ERROR
            inject.setTechnique = lambda _: None
            inject.getTechnique = lambda: PAYLOAD.TECHNIQUE.ERROR
            inject.errorUse = lambda query, dump=False: [u"\\x85", u"\u0161"] if conf.hexConvert else [u"\\x85", u"\\xc5\\xa1"]
            self.assertEqual(inject.getValue("SELECT name FROM users", union=False, blind=False, time=False), [u"\\x85", u"\u0161"])
        finally:
            for _ in names:
                setattr(inject, _, saved[_])
            for _ in savedConf:
                conf[_] = savedConf[_]
            kb.safeCharEncode = savedSafe
            reset_dbms()


class TestDistinctExpressionWrap(_InferenceCase):
    """Multi-threaded inference wraps 'SELECT DISTINCT(f) ...' into a derived table; with an expression
    as f (e.g. MySQL password hash IF(...)) the outer SELECT must read it by a column alias."""

    def test_expression_field_is_aliased(self):
        seen = []
        saved = inject._goDns, inject.queryOutputLength, inject.bisection
        conf.threads = 2
        field = "IF(LEFT(a,3)=0x24,b,a)"
        expression = "SELECT DISTINCT(%s) FROM mysql.user WHERE user='root' ORDER BY 1 LIMIT 0,1" % field
        try:
            inject._goDns = lambda *_: None
            inject.queryOutputLength = lambda expression, *_: seen.append(expression) or 1
            inject.bisection = lambda payload, expression, *_, **__: seen.append(expression) or (1, "x")
            inject._goInference("P", expression, field=field)
        finally:
            inject._goDns, inject.queryOutputLength, inject.bisection = saved

        outer, inner = re.match(r"SELECT (\w+) FROM \((.+)\) AS \w+\Z", seen[-1]).groups()
        self.assertIn("DISTINCT(%s) AS %s FROM" % (field, outer), inner)

        # Note: always the same (i.e. it is a part of the session key), regardless of the randomized hash() of Python 3
        self.assertEqual(outer, inject.randomStr(lowercase=True, seed=HashDB.hashKey(field)))

    def test_derived_table_alias(self):
        # Derby (e.g. blind --search) refuses a derived table without an alias
        seen = []
        saved = inject._goDns, inject.queryOutputLength, inject.bisection
        conf.threads = 2
        set_dbms("Apache Derby")
        try:
            inject._goDns = lambda *_: None
            inject.queryOutputLength = lambda expression, *_: 1
            inject.bisection = lambda payload, expression, *_, **__: seen.append(expression) or (1, "x")
            inject._goInference("P", "SELECT DISTINCT(a) FROM t", field="a")
        finally:
            inject._goDns, inject.queryOutputLength, inject.bisection = saved
        self.assertTrue(re.search(r"\ASELECT a FROM \(SELECT DISTINCT\(a\) FROM t\) AS \w+\Z", seen[-1]), msg=seen[-1])

    def test_derived_table_prefixed_column(self):
        # table alias (e.g. Firebird's blind --search) is not visible outside of the derived table
        seen = []
        saved = inject._goDns, inject.queryOutputLength, inject.bisection
        conf.threads = 2
        set_dbms("Firebird")
        try:
            inject._goDns = lambda *_: None
            inject.queryOutputLength = lambda expression, *_: 1
            inject.bisection = lambda payload, expression, *_, **__: seen.append(expression) or (1, "x")
            inject._goInference("P", "SELECT DISTINCT(r.a) FROM t r", field="r.a")
        finally:
            inject._goDns, inject.queryOutputLength, inject.bisection = saved
        self.assertEqual(seen[-1], "SELECT a FROM (SELECT DISTINCT(r.a) FROM t r)")


class TestValueParallelVerification(unittest.TestCase):
    """A value which fails its verification has to be extracted anew, not read back from the session where
    it has just been stored (and a value resumed from the session needs no verification at all)."""

    def setUp(self):
        self._saved = save_attrs(inject, "bisection", "initTechnique", "getTechniqueData", "isTechniqueAvailable", "_verifyInferredValue")
        self._savedAgent = save_attrs(agent, "prefixQuery", "suffixQuery", "payload")
        self._savedConf = dict((_, conf.get(_)) for _ in ("threads", "eta", "verbose", "hashDB"))
        inject.initTechnique = lambda *args: None
        inject.getTechniqueData = lambda *args: AttribDict({"vector": "x"})
        inject.isTechniqueAvailable = lambda *args: True
        agent.prefixQuery = agent.suffixQuery = lambda value, *args, **kwargs: value
        agent.payload = lambda *args, **kwargs: "x"
        conf.threads, conf.eta, conf.verbose, conf.hashDB = 1, False, 0, None
        self.session, self.requests, self.verified = {}, [], []

        def bisection(payload, expression, resume=True, **kwargs):
            getCurrentThreadData().lowCardHit = False
            if resume and expression in self.session:
                return 0, self.session[expression]
            self.requests.append(expression)
            self.session[expression] = getCurrentThreadData().rawValue = "c`t" if len(self.requests) == 1 else "cat"
            return 7, self.session[expression]

        def verify(expression, value):
            self.verified.append(value)
            return value == "cat"

        inject.bisection, inject._verifyInferredValue = bisection, verify

    def tearDown(self):
        restore_attrs(self._saved)
        restore_attrs(self._savedAgent)
        for key in self._savedConf:
            conf[key] = self._savedConf[key]

    def test_derived_table(self):
        saved, kb.derivedTables = kb.derivedTables, {"users": True}
        try:
            self.assertEqual(inject._threadedInferenceValues(lambda index: "SELECT id FROM users LIMIT %d,1" % index, [0], dump=True), ["cat"])
            self.assertEqual(self.requests[0], "SELECT id FROM (SELECT * FROM users HAVING 1)users LIMIT 0,1")
        finally:
            kb.derivedTables = saved

    def test_corrupted_value_is_extracted_anew(self):
        self.assertEqual(inject._threadedInferenceValues(lambda index: "q%d" % index, [0]), ["cat"])
        self.assertEqual(len(self.requests), 2)

    def test_partial_values_on_user_abort(self):
        # values retrieved until the Ctrl+C pressed during the dump are not lost
        bisection, saved = inject.bisection, kb.dumpKeyboardInterrupt

        def _(payload, expression, **kwargs):
            if expression == "q2":
                raise KeyboardInterrupt
            return bisection(payload, expression, **kwargs)

        inject.bisection = _
        try:
            self.assertEqual(inject._threadedInferenceValues(lambda index: "q%d" % index, [0, 1, 2, 3], dump=True), ["cat", "cat", None, None])
            self.assertTrue(kb.dumpKeyboardInterrupt)
            kb.dumpKeyboardInterrupt, kb.lastCtrlCTime = False, None
            self.assertRaises(KeyboardInterrupt, inject._threadedInferenceValues, lambda index: "q%d" % index, [0, 1, 2, 3])
        finally:
            kb.dumpKeyboardInterrupt, kb.lastCtrlCTime = saved, None

    def test_resumed_value_is_not_verified(self):
        self.session["q0"] = "resumed"
        self.assertEqual(inject._threadedInferenceValues(lambda index: "q%d" % index, [0]), ["resumed"])
        self.assertEqual((self.requests, self.verified), ([], []))

    def test_lost_target(self):
        # rest of the values must not be silently missing, contrary to a failure related to a single one
        saved, getValue = kb.targetLost, inject.getValue

        def bisection(payload, expression, **kwargs):
            self.requests.append(expression)
            if expression == "q1":
                raise SqlmapConnectionException("target lost")
            return 0, expression

        inject.bisection = bisection
        inject.getValue = lambda expression, **kwargs: "serial"
        try:
            kb.targetLost = False
            self.assertEqual(inject._threadedInferenceValues(lambda index: "q%d" % index, [0, 1, 2]), ["q0", "serial", "q2"])
            kb.targetLost = True
            del self.requests[:]
            self.assertRaises(SqlmapConnectionException, inject._threadedInferenceValues, lambda index: "q%d" % index, [0, 1, 2])
            self.assertEqual(self.requests, ["q0", "q1"])
        finally:
            kb.targetLost, inject.getValue = saved, getValue

    def test_unstable_value(self):
        # value being different each time must not end up in an endless loop
        def bisection(payload, expression, **kwargs):
            self.requests.append(expression)
            self.assertLess(len(self.requests), 10)
            getCurrentThreadData().rawValue = "value%d" % len(self.requests)
            return 7, getCurrentThreadData().rawValue

        inject.bisection = bisection
        self.assertEqual(inject._threadedInferenceValues(lambda index: "q%d" % index, [0]), ["value4"])

    def test_verification(self):
        payloads, saved = [], (kb.dbms, Connect.__dict__["queryPage"], getCurrentThreadData().lastCode, kb.counters)
        escape = dict(unescaper)

        def queryPage(payload, **kwargs):
            payloads.append(payload)
            getCurrentThreadData().lastCode = code
            return result

        restore_attrs(self._saved)
        inject.getTechniqueData = lambda *args: AttribDict({"vector": inf.INFERENCE_MARKER, "trueCode": 200, "falseCode": 404})
        agent.payload = lambda *args, **kwargs: kwargs["newValue"]
        Connect.queryPage = staticmethod(queryPage)
        try:
            set_dbms("MySQL")
            kb.dbms, kb.counters = "MySQL", {}
            unescaper["MySQL"] = Syntax.escape
            # Note: rejected request (e.g. 414 because of a long literal) says nothing about the value
            for result, code, expected in ((True, 200, True), (False, 200, False), (False, 404, False), (False, 414, True), (False, None, False)):
                self.assertIs(inject._verifyInferredValue("SELECT name FROM users LIMIT 0,1", "o'b"), expected, msg=(result, code))
            self.assertEqual(payloads[-1], "(SELECT IFNULL(CAST(name AS NCHAR),0x20) FROM users LIMIT 0,1)=BINARY 0x6f2762")
            del payloads[:]
            self.assertIsNone(inject._verifyInferredValue("SELECT name FROM users LIMIT 0,1", u"\u0161"))
            self.assertFalse(payloads)
        finally:
            kb.dbms, Connect.queryPage, getCurrentThreadData().lastCode, kb.counters = saved
            unescaper.clear()
            unescaper.update(escape)
            reset_dbms()


class TestInferenceProxy(unittest.TestCase):
    def test_none_string_is_a_value(self):
        saved = save_attrs(inject, "_goInference", "initTechnique", "getTechniqueData")
        savedAgent = save_attrs(agent, "prefixQuery", "suffixQuery", "payload")
        try:
            inject.initTechnique = lambda *args: None
            inject.getTechniqueData = lambda *args: AttribDict({"vector": "x"})
            agent.prefixQuery = agent.suffixQuery = lambda value, *args, **kwargs: value
            agent.payload = lambda *args, **kwargs: "x"
            for value, expected in (("None", "None"), ("", None), (None, None), ("0", "0")):
                inject._goInference = lambda *args, **kwargs: value
                self.assertEqual(inject._goInferenceProxy("SELECT name FROM users LIMIT 0,1"), expected)
        finally:
            restore_attrs(saved)
            restore_attrs(savedAgent)

    def test_verified_empty_value_is_not_repeated(self):
        # time-based costs (at least) a whole '--time-sec' for each empty value
        saved = save_attrs(inject, "_goInferenceProxy", "isTechniqueAvailable")
        savedAnswers, savedTechnique, used = kb.knownAnswers, inject.getTechnique(), []
        savedTables, kb.derivedTables = kb.derivedTables, {"users": False}
        set_dbms("MySQL")
        try:
            inject.isTechniqueAvailable = lambda technique: technique in (PAYLOAD.TECHNIQUE.BOOLEAN, PAYLOAD.TECHNIQUE.TIME)
            inject._goInferenceProxy = lambda *args: used.append(inject.getTechnique())
            for answers, expected in (({PAYLOAD.TECHNIQUE.BOOLEAN: True}, [PAYLOAD.TECHNIQUE.BOOLEAN]), ({}, [PAYLOAD.TECHNIQUE.BOOLEAN, PAYLOAD.TECHNIQUE.TIME])):
                kb.knownAnswers = answers
                del used[:]
                self.assertIsNone(inject.getValue("SELECT name FROM users LIMIT 0,1", dump=True))
                self.assertEqual(used, expected)
        finally:
            kb.knownAnswers, kb.derivedTables = savedAnswers, savedTables
            inject.setTechnique(savedTechnique)
            restore_attrs(saved)

    def test_table_changed_by_vulnerable_statement(self):
        # MySQL: "You can't specify target table 'users' for update in FROM clause"
        saved = save_attrs(inject, "_goInferenceProxy", "isTechniqueAvailable")
        savedTechnique, savedTables, used = inject.getTechnique(), kb.derivedTables, []
        set_dbms("MySQL")
        try:
            kb.derivedTables = {}
            inject.isTechniqueAvailable = lambda technique: technique == PAYLOAD.TECHNIQUE.BOOLEAN

            def _(query, *args):
                used.append(query)
                return "13" if "FROM (SELECT * FROM db.users HAVING 1)users" in query else None

            inject._goInferenceProxy = _
            self.assertEqual(inject.getValue("SELECT COUNT(*) FROM db.users"), "13")
            self.assertEqual(inject.getValue("SELECT COUNT(*) FROM db.users WHERE id>1"), "13")
            self.assertEqual(len(used), 3)

            del used[:]
            for i in range(2):      # Note: other (e.g. empty) tables are tried only once
                self.assertIsNone(inject.getValue("SELECT name FROM db.empty LIMIT 0,1"))
            self.assertEqual([_.count("HAVING 1") for _ in used], [0, 1, 0])

            for query in ("SELECT table_name FROM INFORMATION_SCHEMA.TABLES", "SELECT 1 FROM DUAL", "SELECT a.id FROM db.foo a,db.bar b"):
                del used[:]
                self.assertIsNone(inject.getValue(query))
                self.assertEqual(len(used), 1)
        finally:
            kb.derivedTables = savedTables
            inject.setTechnique(savedTechnique)
            restore_attrs(saved)

    def test_multiple_fields_with_distinct(self):
        # DISTINCT applied only to the first one of (separately retrieved) fields mixes values of different rows
        saved = save_attrs(inject, "_goInference", "initTechnique", "getTechniqueData")
        savedAgent = save_attrs(agent, "prefixQuery", "suffixQuery", "payload")
        queries_ = []
        set_dbms("H2")
        try:
            inject.initTechnique = lambda *args: None
            inject.getTechniqueData = lambda *args: AttribDict({"vector": "x"})
            agent.prefixQuery = agent.suffixQuery = lambda value, *args, **kwargs: value
            agent.payload = lambda *args, **kwargs: "x"
            inject._goInference = lambda payload, expression, *args, **kwargs: queries_.append(expression) or "x"
            inject._goInferenceProxy("SELECT DISTINCT(name),surname FROM users LIMIT 1 OFFSET 0")
        finally:
            restore_attrs(saved)
            restore_attrs(savedAgent)
        self.assertEqual(queries_, ["SELECT name FROM users LIMIT 1 OFFSET 0", "SELECT surname FROM users LIMIT 1 OFFSET 0"])

    def test_dummy_table(self):
        saved = save_attrs(inject, "_goInference", "initTechnique", "getTechniqueData")
        savedAgent = save_attrs(agent, "prefixQuery", "suffixQuery", "payload")
        queries_ = []
        try:
            inject.initTechnique = lambda *args: None
            inject.getTechniqueData = lambda *args: AttribDict({"vector": "x"})
            agent.prefixQuery = agent.suffixQuery = lambda value, *args, **kwargs: value
            agent.payload = lambda *args, **kwargs: "x"
            inject._goInference = lambda payload, expression, *args, **kwargs: queries_.append(expression)
            for dbms, query, expected in (("Oracle", "SELECT 1", "SELECT 1 FROM DUAL"), ("Oracle", "SELECT 1 FROM DUAL", "SELECT 1 FROM DUAL"), ("Oracle", "USER", "USER"), ("Oracle", "select a from b", "select a from b"), ("MySQL", "SELECT 1", "SELECT 1"), ("Microsoft Access", "SELECT 1", "SELECT 1")):
                set_dbms(dbms)
                inject._goInferenceProxy(query)
                self.assertEqual(queries_.pop(), expected)
        finally:
            restore_attrs(saved)
            restore_attrs(savedAgent)
            reset_dbms()


class TestValueParallelEncoding(unittest.TestCase):
    def test_values_are_encoded(self):
        saved = save_attrs(inject, "bisection", "initTechnique", "getTechniqueData", "isTechniqueAvailable", "_verifyInferredValue")
        savedAgent = save_attrs(agent, "prefixQuery", "suffixQuery", "payload")
        savedConf = dict((_, conf.get(_)) for _ in ("threads", "eta", "verbose", "hashDB"))
        try:
            inject.initTechnique = lambda *args: None
            inject.getTechniqueData = lambda *args: AttribDict({"vector": "x"})
            inject.isTechniqueAvailable = lambda *args: True
            inject._verifyInferredValue = lambda *args: True
            agent.prefixQuery = agent.suffixQuery = lambda value, *args, **kwargs: value
            agent.payload = lambda *args, **kwargs: "x"
            conf.threads, conf.eta, conf.verbose, conf.hashDB = 1, False, 0, None
            getCurrentThreadData().lowCardHit = False
            getCurrentThreadData().rawValue = None
            inject.bisection = lambda *args, **kwargs: (1, "a\nb\x1b")
            self.assertEqual(inject._threadedInferenceValues(lambda index: "q%d" % index, [0]), ["a\\nb\\x1b"])
        finally:
            restore_attrs(saved)
            restore_attrs(savedAgent)
            for key in savedConf:
                conf[key] = savedConf[key]


class TestGetValue(unittest.TestCase):
    def setUp(self):
        self._saved = save_attrs(inject, "isTechniqueAvailable", "errorUse", "_goUnion", "_goInferenceProxy", "direct")
        self._conf = dict((_, conf.get(_)) for _ in ("hexConvert", "noCast", "binaryFields", "direct", "dnsDomain", "forceDns"))
        self._technique, self._safeCharEncode = getCurrentThreadData().technique, kb.safeCharEncode
        for _ in self._conf:
            conf[_] = None
        inject.isTechniqueAvailable = lambda _: _ == PAYLOAD.TECHNIQUE.ERROR
        self.queries = []

    def tearDown(self):
        restore_attrs(self._saved)
        for _ in self._conf:
            conf[_] = self._conf[_]
        setTechnique(self._technique)
        kb.safeCharEncode = self._safeCharEncode
        reset_dbms()

    def _errorUse(self, value):
        inject.errorUse = lambda query, dump=False: self.queries.append(query) or (value() if callable(value) else value)

    def test_distinct(self):
        self._errorUse("x")
        for dbms, fromUser, query, expected in (
            ("MySQL", False, "SELECT DISTINCT name FROM users", "SELECT name FROM users"),
            ("MySQL", False, "SELECT DISTINCT(name) FROM users", "SELECT DISTINCT(name) FROM users"),
            ("MySQL", True, "SELECT DISTINCT name FROM users", "SELECT name FROM users"),
            ("MySQL", True, "SELECT name FROM (SELECT DISTINCT name FROM users) x", "SELECT name FROM (SELECT DISTINCT name FROM users) x"),
            ("MySQL", True, "SELECT DISTINCT(name) FROM users", "SELECT DISTINCT(name) FROM users"),
            ("Microsoft Access", True, "SELECT DISTINCT(name) FROM users", "SELECT name FROM users"),
            ("Microsoft Access", True, "SELECT COUNT(*) FROM (SELECT DISTINCT(name) FROM users)", "SELECT COUNT(*) FROM (SELECT DISTINCT(name) FROM users)"),
        ):
            set_dbms(dbms)
            inject.getValue(query, fromUser=fromUser)
            self.assertEqual(self.queries.pop(), expected)

    def test_keywords(self):
        self._errorUse("x")
        set_dbms("MySQL")
        inject.getValue("select name from users where note='select from' and (id in (1,2)) order by id")
        self.assertEqual(self.queries.pop(), "SELECT name FROM users WHERE note='select from' and (id in (1,2)) ORDER BY id")

    def test_worse_hexadecimal_refetch(self):
        # re-fetched value has to be adopted only if being better than the original one
        set_dbms("MySQL")
        for refetched, expected in ((None, u"\\xc5"), (u"\\xc5\\xa1", u"\\xc5"), ([u"\\xc5", u"\\xa1"], u"\\xc5"), (u"\u0161", u"\u0161")):
            self._errorUse(lambda: refetched if conf.hexConvert else u"\\xc5")
            self.assertEqual(inject.getValue("SELECT name FROM users"), expected)
            self.assertFalse(conf.hexConvert)

    def test_mssql_binary_fields(self):
        # Note: NULL inside of a binary column
        set_dbms("Microsoft SQL Server")
        conf.binaryFields = ["photo"]
        self._errorUse([[u"1", None], [u"2", u"0x4100"]])
        self.assertEqual(inject.getValue("SELECT id,photo FROM users"), [[u"1", None], [u"2", u"4100"]])

    def test_direct_boolean(self):
        set_dbms("MySQL")
        conf.direct = "mysql://root@localhost/db"
        inject.direct = lambda query, dump=False: self.queries.append(query) or "1"
        self.assertIs(inject.checkBooleanExpression("1=1"), True)
        self.assertEqual(self.queries, ["SELECT (CASE WHEN (1=1) THEN 1 ELSE 0 END)"])


if __name__ == "__main__":
    unittest.main(verbosity=2)


def tearDownModule():
    reset_dbms()   # clear any DBMS forced via set_dbms() so it can't leak into later test modules
