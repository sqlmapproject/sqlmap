#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

The UNION-based column-count detection engine (lib/techniques/union/test.py).

_findUnionCharCount discovers how many columns a UNION injection needs. Its
fastest path is the ORDER BY technique: a valid target accepts ORDER BY 1..N and
errors on ORDER BY N+1, so it binary-searches for N. We drive the REAL function
against a mock oracle (Request.queryPage replaced) that errors once the requested
column index exceeds a known true count - exercising the actual detection +
binary search with no live target.

This requires the full injection context (conf.parameters / conf.paramDict /
kb.injection) because column detection builds real payloads via agent.payload.
"""

import json
import os
import re
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms, restore_attrs, save_attrs
bootstrap()

from lib.core.agent import agent
from lib.core.data import conf, kb
from lib.core.datatype import AttribDict
from lib.core.enums import HEURISTIC_TEST, PAYLOAD, PLACE
from lib.core.threads import getCurrentThreadData
from lib.request.connect import Connect
import lib.request.connect as connect
import lib.techniques.union.test as ut
import lib.techniques.union.use as uu

MARKER = "MARKER42"
VALID_PAGE = "<html>results %s</html>" % MARKER

_CONF = {"string": MARKER, "notString": None, "regexp": None, "code": None,
         "uCols": None, "uColsStart": 1, "uColsStop": 50, "base64Parameter": ()}
_KB = {"heavilyDynamic": False, "errorIsNone": False, "futileUnion": False,
       "uChar": "NULL", "forceWhere": None}


class TestOrderByColumnCount(unittest.TestCase):
    def setUp(self):
        self._sc = {k: conf.get(k) for k in _CONF}
        self._sk = {k: kb.get(k) for k in _KB}
        self._sp = (conf.get("parameters"), conf.get("paramDict"))
        self._sqp = Connect.__dict__["queryPage"]
        self._stmpl = kb.get("pageTemplate")
        self._sinj = (kb.injection.place, kb.injection.parameter)

        for k, v in _CONF.items():
            conf[k] = v
        for k, v in _KB.items():
            kb[k] = v
        conf.parameters = {PLACE.GET: "id=1"}
        conf.paramDict = {PLACE.GET: {"id": "1"}}
        kb.pageTemplate = VALID_PAGE
        kb.injection.place = None
        kb.injection.parameter = None
        set_dbms("MySQL")

    def tearDown(self):
        for k, v in self._sc.items():
            conf[k] = v
        for k, v in self._sk.items():
            kb[k] = v
        conf.parameters, conf.paramDict = self._sp
        kb.pageTemplate = self._stmpl
        kb.injection.place, kb.injection.parameter = self._sinj
        Connect.queryPage = self._sqp
        ut.Request.queryPage = self._sqp

    def _detect(self, true_count):
        # canary: a leaked agent.payload stub (another module patching the shared singleton and
        # restoring it by assignment) makes every probe below identical, so the ORDER BY oracle turns
        # unusable and this test used to fail as a bare 'None != 25'. Name the cause instead.
        self.assertNotIn("payload", agent.__dict__,
                         "agent.payload is stubbed - a test module leaked it (see _testutils.save_attrs)")

        def oracle(payload=None, place=None, content=False, raise404=True, **kwargs):
            m = re.search(r"ORDER BY (\d+)", payload or "")
            cols = int(m.group(1)) if m else 1
            if cols <= true_count:
                page = VALID_PAGE
            else:
                page = "<html>Unknown column '%d' in 'order clause'</html>" % cols
            return (page, {}, 200) if content else True

        Connect.queryPage = staticmethod(oracle)
        ut.Request.queryPage = staticmethod(oracle)
        kb.orderByColumns = None
        return ut._findUnionCharCount("-- -", PLACE.GET, "id", "1", "", "", PAYLOAD.WHERE.ORIGINAL)

    def test_detect_single_column(self):
        self.assertEqual(self._detect(1), 1)

    def test_detect_small(self):
        self.assertEqual(self._detect(3), 3)

    def test_detect_medium(self):
        self.assertEqual(self._detect(7), 7)

    def test_detect_larger(self):
        self.assertEqual(self._detect(12), 12)

    def test_detect_beyond_first_step(self):
        # > ORDER_BY_STEP (10): forces the expand-then-bisect branch
        self.assertEqual(self._detect(25), 25)

    def test_detect_payload_length(self):
        # number of digits must not be taken for a number of columns (e.g. error message with a cut off payload)
        for length in (2, 3, 4):
            def oracle(payload=None, place=None, content=False, raise404=True, **kwargs):
                position = re.search(r"ORDER BY (\d+)", payload).group(1)
                return (VALID_PAGE if len(position) < length else "<html>failed</html>", {}, 200)

            Connect.queryPage = ut.Request.queryPage = staticmethod(oracle)
            kb.orderByColumns, kb.futileUnion = None, True
            self.assertIsNone(ut._findUnionCharCount("-- -", PLACE.GET, "id", "1", "", "", PAYLOAD.WHERE.ORIGINAL))

        for count in (9, 99):
            self.assertEqual(self._detect(count), count)

    def test_detect_custom_range_upper_bound(self):
        conf.uCols, conf.uColsStart, conf.uColsStop = "1-3", 1, 3
        self.assertEqual(self._detect(3), 3)

    def _usable(self, highPage, highCode=200):
        def oracle(payload=None, place=None, content=False, raise404=True, **kwargs):
            cols = int(re.search(r"ORDER BY (\d+)", payload).group(1))
            return (kb.pageTemplate, {}, 200) if cols <= 3 else (highPage, {}, highCode)

        Connect.queryPage = ut.Request.queryPage = staticmethod(oracle)
        kb.orderByColumns = None
        return ut._findUnionCharCount("-- -", PLACE.GET, "id", "1", "", "", PAYLOAD.WHERE.ORIGINAL)

    def test_detect_small_difference(self):
        # generic error message or just an erroneous HTTP code in case of a large page
        saved = (kb.get("pageStable"), kb.get("originalCode"), kb.get("matchRatio"))
        try:
            conf.string, kb.futileUnion, kb.originalCode = None, True, 200
            kb.pageTemplate = "<html>%s</html>" % " ".join("lorem%d ipsum" % _ for _ in range(500))
            for highPage, highCode, pageStable, expected, originalCode in (
                (kb.pageTemplate, 500, True, 3, 200),
                (kb.pageTemplate.replace("</html>", "<b>oops</b></html>"), 200, True, 3, 200),
                (kb.pageTemplate.replace("</html>", "<b>oops</b></html>"), 200, False, None, 200),
                (kb.pageTemplate, 200, True, None, 200),
                (kb.pageTemplate, 500, True, None, 500),
            ):
                kb.pageStable, kb.matchRatio, kb.originalCode = pageStable, None, originalCode
                self.assertEqual(self._usable(highPage, highCode), expected)
        finally:
            kb.pageStable, kb.originalCode, kb.matchRatio = saved

    def _brute(self, valid, heuristic, single=False):
        # ORDER BY position is not being checked (e.g. SAP MaxDB in case of a single row)
        saved = (kb.get("pageStable"), kb.get("originalCode"), kb.get("matchRatio"), kb.get("heuristicTest"))
        requests = []

        def oracle(payload=None, place=None, content=False, raise404=True, **kwargs):
            requests.append(payload)
            if "ORDER BY" in payload:
                return (kb.pageTemplate if valid else "<html>syntax error</html>", {}, 200)
            elif payload.count("NULL") == 4:
                return ("<html><table><tr><td></td><td></td></tr></table></html>" if single else kb.pageTemplate.replace("</html>", "<b></b></html>"), {}, 200)
            else:
                return ("<html>different number of columns</html>", {}, 500)

        try:
            Connect.queryPage = ut.Request.queryPage = staticmethod(oracle)
            kb.orderByColumns, kb.futileUnion, kb.heuristicTest = None, True, heuristic
            kb.pageStable, kb.matchRatio, kb.originalCode = True, None, 200
            conf.uColsStop = 10
            return ut._findUnionCharCount("-- -", PLACE.GET, "id", "1", "", "", PAYLOAD.WHERE.ORIGINAL), len(requests)
        finally:
            kb.pageStable, kb.originalCode, kb.matchRatio, kb.heuristicTest = saved

    def test_detect_unchecked_position(self):
        conf.string = None
        self.assertEqual(self._brute(True, HEURISTIC_TEST.POSITIVE), (4, 12))
        self.assertEqual(self._brute(True, HEURISTIC_TEST.NEGATIVE), (None, 2))
        self.assertEqual(self._brute(False, HEURISTIC_TEST.POSITIVE)[0], None)
        self.assertLessEqual(self._brute(False, HEURISTIC_TEST.POSITIVE)[1], 2)

    def test_detect_missing_string(self):
        # string found for other technique is not part of the (single) injected row
        self.assertEqual(self._brute(True, HEURISTIC_TEST.POSITIVE, True), (4, 12))
        self.assertEqual(conf.string, MARKER)


class TestNestedOrderBy(unittest.TestCase):
    def test_union_preserves_ordering_inside_limited_subquery_and_literals(self):
        original_init = uu.initTechnique
        original_use = uu._oneShotUnionUse
        saved_json = kb.get('jsonAggMode')
        saved_run = kb.get('partRun')
        set_dbms('Oracle')
        captured = []
        def capture(query, *args, **kwargs):
            captured.append(query)
            raise RuntimeError('stop after query construction')
        uu.initTechnique = lambda *args: None
        uu._oneShotUnionUse = capture
        try:
            for inner, outer in (('ORDER BY', 'ORDER BY'), ('Order By', 'order by')):
                query = "SELECT a,b FROM (SELECT a,'ORDER BY literal' AS b FROM t %s a,b) x WHERE ROWNUM<=20 %s a" % (inner, outer)
                with self.assertRaises(RuntimeError):
                    uu.unionUse(query)
                self.assertIn('FROM t %s a,b)' % inner, captured[-1])
                self.assertIn("'ORDER BY literal'", captured[-1])
                self.assertFalse(captured[-1].rstrip().endswith('%s a' % outer))
            set_dbms('H2')
            for clause in ("LENGTH(b)", "a DESC NULLS LAST, b", '"b"'):
                with self.assertRaises(RuntimeError):
                    uu.unionUse("SELECT a,b FROM t ORDER BY %s" % clause)
                self.assertTrue(captured[-1].rstrip().endswith(" FROM t"))
        finally:
            uu.initTechnique = original_init
            uu._oneShotUnionUse = original_use
            kb.jsonAggMode = saved_json
            kb.partRun = saved_run


class TestMaxDBPartialUnion(unittest.TestCase):
    def test_limit_at_the_end_of_statement(self):
        # LIMIT is not allowed inside of subqueries, hence, the very same row was being retrieved over and over again
        set_dbms("SAP MaxDB")
        query = uu.agent.forgeUnionQuery("SELECT name FROM users LIMIT 1,1", 1, 3, "-- a", "", "", "NULL", 2, limited=True)
        self.assertTrue(query.strip().endswith("SELECT NULL,name,NULL FROM users LIMIT 1,1-- a"), msg=query)

    def test_paging(self):
        saved = save_attrs(uu, "initTechnique", "_oneShotUnionUse")
        savedKb = dict((_, kb.get(_)) for _ in ("jsonAggMode", "partRun", "forcePartialUnion", "threadContinue"))
        savedData = kb.injection.data
        seen = []
        set_dbms("SAP MaxDB")

        def oneShot(query, *args, **kwargs):
            seen.append(query)
            match = re.search(r" LIMIT (\d+),1\Z", query)
            value = "3" if "COUNT(*)" in query else ("row%s" % match.group(1) if match else None)
            return "%s%s%s" % (kb.chars.start, value, kb.chars.stop) if value else None

        try:
            uu.initTechnique, uu._oneShotUnionUse = lambda *args: None, oneShot
            kb.jsonAggMode, kb.forcePartialUnion, kb.threadContinue = False, True, True
            kb.injection.data = {PAYLOAD.TECHNIQUE.UNION: AttribDict({"where": PAYLOAD.WHERE.NEGATIVE})}
            self.assertEqual(sorted(uu.unArrayizeValue(_) for _ in uu.unionUse("SELECT name FROM users")), ["row0", "row1", "row2"], msg=seen)
        finally:
            restore_attrs(saved)
            kb.injection.data = savedData
            for _ in savedKb:
                kb[_] = savedKb[_]


class TestChunkedJsonAgg(unittest.TestCase):
    """Chunked (windowed) JSON aggregation must alias projected fields in the derived table: the outer
    aggregate cannot re-evaluate qualified/expression fields from the original query scope."""

    def setUp(self):
        self._saved = (kb.get("jsonAggMode"), kb.get("respTruncated"), uu._oneShotUnionUse)

    def tearDown(self):
        kb.jsonAggMode, kb.respTruncated, uu._oneShotUnionUse = self._saved

    def test_sqlite_qualified_and_expression_fields_execute(self):
        set_dbms("SQLite")
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE users(name TEXT, id INT)")
        db.executemany("INSERT INTO users VALUES (?,?)", [("alice", 1), ("bob", 2), ("carol", 3)])
        expression = "SELECT users.name, LENGTH(users.name) FROM users ORDER BY id"
        _, _, _, _, _, fieldsList, fields, _ = agent.getFields(expression)
        start, stop = kb.chars.start, kb.chars.stop

        def fakeOneShot(query, unpack=True, limited=False):
            row = db.execute(query).fetchone()
            if not row or row[0] is None:
                return None
            body = row[0][len(start):-len(stop)]
            return "".join("%s%s%s" % (start, item, stop) for item in json.loads(body))

        uu._oneShotUnionUse = fakeOneShot
        try:
            rows = uu._chunkedJsonAggUse(expression, fields, fieldsList, 3)
        finally:
            db.close()
        self.assertEqual([list(_) for _ in rows], [["alice", "5"], ["bob", "3"], ["carol", "5"]])

    def test_truncated_aggregate_of_small_table(self):
        # Note: flag is being reset by each request (i.e. also by the counting one)
        def fakeOneShot(query, unpack=True, limited=False):
            kb.respTruncated = "JSON_GROUP_ARRAY" in query and "LIMIT" not in query
            if kb.respTruncated:
                return None
            entries = ["180"] if "COUNT(*)" in query else ["a", "b"]
            return "".join("%s%s%s" % (kb.chars.start, _, kb.chars.stop) for _ in entries)

        def chunked(expression, expressionFields, expressionFieldsList, count):
            self.assertEqual(count, 180)
            return ["a"] * count

        set_dbms("SQLite")
        saved = (uu.initTechnique, uu._chunkedJsonAggUse, kb.get("partRun"))
        kb.counters.setdefault(PAYLOAD.TECHNIQUE.UNION, 0)
        uu.initTechnique, uu._oneShotUnionUse, uu._chunkedJsonAggUse = lambda technique: None, fakeOneShot, chunked
        try:
            self.assertEqual(len(uu.unionUse("SELECT name FROM users")), 180)
        finally:
            uu.initTechnique, uu._chunkedJsonAggUse, kb.partRun = saved

    def test_postgres_query_aggregates_aliases_not_original_expressions(self):
        set_dbms("PostgreSQL")
        expression = "SELECT users.name, LENGTH(users.name) FROM users"
        _, _, _, _, _, fieldsList, fields, _ = agent.getFields(expression)
        captured = []

        def fakeOneShot(query, unpack=True, limited=False):
            captured.append(query)
            return None

        uu._oneShotUnionUse = fakeOneShot
        self.assertIsNone(uu._chunkedJsonAggUse(expression, fields, fieldsList, 1))
        query = captured[0]
        self.assertIn("users.name AS sqlmap_c0", query)
        self.assertIn("LENGTH(users.name) AS sqlmap_c1", query)
        self.assertIn("COALESCE(sqlmap_c0::text,' ')", query)
        self.assertNotIn("COALESCE(users.name", query)

    def _captured(self, dbms, expression):
        set_dbms(dbms)
        _, _, _, _, _, fieldsList, fields, _ = agent.getFields(expression)
        captured = []
        uu._oneShotUnionUse = lambda query, *a, **k: captured.append(query) or None
        uu._chunkedJsonAggUse(expression, fields, fieldsList, 1)
        return captured[0] if captured else None

    def test_cast_field_is_not_mistaken_for_an_alias(self):
        query = self._captured("PostgreSQL", "SELECT CAST(id AS TEXT), name FROM users")
        self.assertIn("CAST(id AS TEXT) AS sqlmap_c0", query)
        self.assertIn("COALESCE(sqlmap_c0::text,' ')", query)

    def test_bare_columns_and_inner_distinct_are_not_rewritten(self):
        expression = "SELECT schemaname FROM (SELECT DISTINCT(schemaname) AS schemaname FROM pg_tables) AS sqlmap_schemas"
        query = self._captured("PostgreSQL", expression)
        self.assertIn("COALESCE(schemaname::text,' ')", query)
        self.assertIn("(%s ORDER BY 1" % expression, query)

    def test_distinct_query_falls_back_instead_of_invalid_rewrite(self):
        set_dbms("SQLite")
        expression = "SELECT DISTINCT name FROM users"
        _, _, _, _, _, fieldsList, fields, _ = agent.getFields(expression)
        calls = []
        uu._oneShotUnionUse = lambda *a, **k: calls.append(a) or None
        self.assertIsNone(uu._chunkedJsonAggUse(expression, fields, fieldsList, 1))
        self.assertEqual(calls, [])


class TestMssqlJsonAggFalsyValues(unittest.TestCase):
    """Regression: MSSQL UNION dumps use FOR JSON (jsonAggMode), whose output carries native JSON
    types. A real 0 / '' / false is a value; only JSON null is SQL NULL. The old `row.get(field) or
    NULL` mapped every falsy value to the literal string 'NULL' - proven live (SELECT 0,'','ok'
    dumped as NULL,NULL,ok). We drive the REAL _oneShotUnionUse against a mock FOR JSON page."""

    def setUp(self):
        self._s = {
            "hexConvert": conf.get("hexConvert"), "parameters": conf.get("parameters"),
            "paramDict": conf.get("paramDict"), "base64Parameter": conf.get("base64Parameter"),
            "pageEncoding": conf.get("pageEncoding"), "hashDB": conf.get("hashDB"),
            "inj": (kb.injection.place, kb.injection.parameter, kb.injection.data),
            "jsonAggMode": kb.get("jsonAggMode"), "unionDuplicates": kb.get("unionDuplicates"),
            "forcePartialUnion": kb.get("forcePartialUnion"), "tableFrom": kb.get("tableFrom"),
            "unionTemplate": kb.get("unionTemplate"), "qp": Connect.__dict__["queryPage"],
            "lastErrorPage": getCurrentThreadData().lastErrorPage,
        }
        getCurrentThreadData().lastErrorPage = tuple()
        conf.hexConvert = False
        conf.parameters = {PLACE.GET: "id=1"}
        conf.paramDict = {PLACE.GET: {"id": "1"}}
        conf.base64Parameter = ()
        conf.pageEncoding = None
        conf.hashDB = None
        v = AttribDict()
        v.vector = (0, 4, "", "", "", "NULL", PAYLOAD.WHERE.NEGATIVE, False, False, None, None)
        kb.injection.place = PLACE.GET
        kb.injection.parameter = "id"
        kb.injection.data = {PAYLOAD.TECHNIQUE.UNION: v}
        kb.jsonAggMode = True
        kb.unionDuplicates = kb.forcePartialUnion = False
        kb.tableFrom = kb.unionTemplate = None
        set_dbms("MSSQL")

    def tearDown(self):
        conf.hexConvert = self._s["hexConvert"]
        conf.parameters = self._s["parameters"]
        conf.paramDict = self._s["paramDict"]
        conf.base64Parameter = self._s["base64Parameter"]
        conf.pageEncoding = self._s["pageEncoding"]
        conf.hashDB = self._s["hashDB"]
        kb.injection.place, kb.injection.parameter, kb.injection.data = self._s["inj"]
        kb.jsonAggMode = self._s["jsonAggMode"]
        kb.unionDuplicates = self._s["unionDuplicates"]
        kb.forcePartialUnion = self._s["forcePartialUnion"]
        kb.tableFrom = self._s["tableFrom"]
        kb.unionTemplate = self._s["unionTemplate"]
        getCurrentThreadData().lastErrorPage = self._s["lastErrorPage"]
        Connect.queryPage = self._s["qp"]
        uu.Request.queryPage = self._s["qp"]

    def _dump(self, jsonstr):
        # jsonstr is exactly what MSSQL FOR JSON AUTO, INCLUDE_NULL_VALUES emits (literal to keep key
        # order stable across py2/py3); object_pairs_hook=OrderedDict preserves that order downstream
        page = "%s%s%s" % (kb.chars.start, jsonstr, kb.chars.stop)

        def oracle(payload=None, content=False, raise404=True, **kwargs):
            return (page, {}, 200) if content else True

        Connect.queryPage = staticmethod(oracle)
        uu.Request.queryPage = staticmethod(oracle)
        kb.jsonAggMode = True
        out = uu._oneShotUnionUse("SELECT a,b,c,d FROM users", False)
        firstRow = out.replace(kb.chars.start, "").split(kb.chars.stop)[0]
        return firstRow.split(kb.chars.delimiter)

    def test_falsy_values_preserved(self):
        fields = self._dump('[{"a":0,"b":"","c":"ok","d":null}]')
        self.assertEqual(fields, ["0", "", "ok", " "])      # only JSON null -> NULL (i.e. ' ' - distinguishable from a string 'NULL')

    def test_unnamed_columns_aliased(self):
        # FOR JSON refuses unnamed columns (i.e. "Column expressions and data sources without names or aliases cannot be formatted as JSON text")
        seen = []
        initTechnique, uu.initTechnique = uu.initTechnique, lambda *args: None
        _oneShotUnionUse, uu._oneShotUnionUse = uu._oneShotUnionUse, lambda expression, *args, **kwargs: seen.append(expression) or "%s1%s" % (kb.chars.start, kb.chars.stop)
        try:
            for fields, expected in (("s.name+'.'+o.name", "s.name+'.'+o.name AS sqlmap_c0"), ("name,CONVERT(INT,id)", "name,CONVERT(INT,id) AS sqlmap_c1"), ("o.[a b],TYPE_NAME(x) AS type_name", "o.[a b],TYPE_NAME(x) AS type_name"), ("*", "*")):
                del seen[:]
                uu.unionUse("SELECT %s FROM users" % fields)
                self.assertTrue("(SELECT %s FROM users FOR JSON AUTO" % expected in seen[0], seen[0])
        finally:
            uu.initTechnique, uu._oneShotUnionUse = initTechnique, _oneShotUnionUse

    def test_html_references_inside_of_values(self):
        self.assertEqual(self._dump('[{"a":"&lt;b&gt; &amp;amp;","b":"&quot;"}]'), ["&lt;b&gt; &amp;amp;", "&quot;"])
        self.assertEqual(self._dump('[{&quot;a&quot;:&quot;x &amp;amp;&quot;}]'), ["x &amp;"])     # page not being decoded (e.g. because of its Content-Type)


class TestUnionPosition(unittest.TestCase):
    def _run(self, oracle, function, *args):
        savedKb = dict((_, kb.get(_)) for _ in ("uChar", "forceWhere", "dbms", "forcedDbms", "stickyDBMS", "htmlFp", "tableFrom", "unionTemplate", "unionDuplicates", "errorIsNone", "resolutionDbms"))
        savedConf = dict((_, conf.get(_)) for _ in ("parameters", "paramDict", "dbms", "dbmsHandler", "base64Parameter", "hashDB"))
        savedInjection = (kb.injection.place, kb.injection.parameter, kb.injection.dbms)
        savedQueryPage = Connect.__dict__["queryPage"]
        try:
            reset_dbms()
            kb.uChar, kb.forceWhere, kb.dbms, kb.htmlFp, kb.tableFrom, kb.unionTemplate = "NULL", None, None, [], None, None
            kb.injection.place = kb.injection.parameter = kb.injection.dbms = None
            conf.parameters, conf.paramDict, conf.dbms, conf.dbmsHandler, conf.base64Parameter, conf.hashDB = {PLACE.GET: "id=1"}, {PLACE.GET: {"id": "1"}}, None, None, (), None
            Connect.queryPage = ut.Request.queryPage = staticmethod(oracle)
            return function("-- -", PLACE.GET, "id", "", "", 2, *args)[1], kb.dbms
        finally:
            Connect.queryPage = ut.Request.queryPage = savedQueryPage
            for target, saved in ((kb, savedKb), (conf, savedConf)):
                for key in saved:
                    target[key] = saved[key]
            kb.injection.place, kb.injection.parameter, kb.injection.dbms = savedInjection

    def test_position_without_concat(self):
        # generic (i.e. DBMS not known) concatenation with CONCAT() is not supported on SQLite < 3.44
        def oracle(payload=None, place=None, content=False, raise404=True, **kwargs):
            page = ""
            connection = sqlite3.connect(":memory:")
            try:
                if "CONCAT(" not in payload:
                    query = "SELECT 1,2 WHERE 1=%s" % agent.adjustLateValues(agent.removePayloadDelimiters(payload)).split('=', 1)[1]
                    page = " ".join(str(_[0]) for _ in connection.execute(query).fetchall())
            except sqlite3.Error:
                pass
            finally:
                connection.close()
            return page, None, 200

        vector, dbms = self._run(oracle, ut._unionPosition, PAYLOAD.WHERE.NEGATIVE)
        self.assertEqual(vector[0], 0)
        self.assertEqual(dbms, "SQLite")

    def test_national_character_set_column(self):
        # regular string can't be merged with (e.g.) NVARCHAR2 column on Oracle (i.e. ORA-12704)
        def oracle(payload=None, place=None, content=False, raise404=True, **kwargs):
            payload = re.sub(r"CHR\((\d+)\)", lambda match: "'%s'" % chr(int(match.group(1))), agent.adjustLateValues(agent.removePayloadDelimiters(payload)))
            match = re.search(r"NULL,TO_NCHAR\((.+)\) FROM DUAL", payload)
            return "".join(re.findall(r"'([^']+)'", match.group(1))) if match else "", None, 200

        def position(*args):
            retVal = []
            for dbms in ("Oracle", "PostgreSQL"):
                set_dbms(dbms)
                kb.unionTemplate = None
                retVal.append(((ut._unionPosition(*args)[1] or [None])[0], kb.unionTemplate))
            return None, retVal

        self.assertEqual(self._run(oracle, position, PAYLOAD.WHERE.NEGATIVE)[0], [(1, ["NULL", "TO_NCHAR(%s)"]), (None, None)])

    def test_template_of_continued_search(self):
        # template has to stay the one of the found column, even if the search goes on (because of a DBMS error inside of the response)
        def oracle(payload=None, place=None, content=False, raise404=True, **kwargs):
            payload = re.sub(r"CHR\((\d+)\)", lambda match: "'%s'" % chr(int(match.group(1))), agent.adjustLateValues(agent.removePayloadDelimiters(payload)))
            match = re.search(r"NULL,TO_NCHAR\((.+)\) FROM DUAL", payload)
            return "".join(re.findall(r"'([^']+)'", match.group(1))) if match else "", None, 200

        def position(*args):
            set_dbms("Oracle")
            kb.errorIsNone = True
            return None, (ut._unionPosition(*args)[1][0], kb.unionTemplate)

        saved = ut.wasLastResponseDBMSError, ut.random.shuffle
        ut.wasLastResponseDBMSError, ut.random.shuffle = lambda: True, lambda values: values.reverse()
        try:
            self.assertEqual(self._run(oracle, position, PAYLOAD.WHERE.NEGATIVE)[0], (1, ["NULL", "TO_NCHAR(%s)"]))
        finally:
            ut.wasLastResponseDBMSError, ut.random.shuffle = saved

    def test_single_row_in_random_order(self):
        # page shows only the first row, while DBMS (e.g. TiDB) returned the injected one before the original one by chance
        def oracle(payload=None, place=None, content=False, raise404=True, **kwargs):
            payload = agent.adjustLateValues(agent.removePayloadDelimiters(payload)).split('=', 1)[1]
            values = re.findall(r"'([^']+)'", payload.split("UNION ALL SELECT")[1])
            return "Hello %s" % "".join(values), None, 200

        for unstable, where in ((True, PAYLOAD.WHERE.NEGATIVE), (False, PAYLOAD.WHERE.ORIGINAL)):
            def server(payload=None, unstable=unstable, **kwargs):
                page, headers, code = oracle(payload, **kwargs)
                if not unstable:            # all of the rows are being shown
                    page = "Hello luther %s" % " ".join("".join(re.findall(r"'([^']+)'", _)) * (15 if " FROM (" in _ else 1) for _ in agent.removePayloadDelimiters(payload).split("UNION ALL SELECT")[1:])
                return page, headers, code
            vector = self._run(server, ut._unionConfirm)[0]
            self.assertEqual(vector[6], where)


class TestMysqlJsonAggNoCast(unittest.TestCase):
    def test_null_values_do_not_shift_columns(self):
        # CONCAT_WS() skips NULL values
        seen = []
        saved = (uu.initTechnique, uu._oneShotUnionUse, conf.get("noCast"), kb.get("jsonAggMode"))
        uu.initTechnique = lambda *args: None
        uu._oneShotUnionUse = lambda expression, *args, **kwargs: seen.append(expression) or "%s1%s" % (kb.chars.start, kb.chars.stop)
        set_dbms("MySQL")
        conf.noCast = True
        try:
            uu.unionUse("SELECT id,name FROM users")
            self.assertTrue("IFNULL(id,' '),IFNULL(name,' ')))" in seen[0], seen[0])

            # GROUP_CONCAT() and LIST() skip the whole row in case of a NULL value
            for dbms in ("H2", "HSQLDB", "Firebird"):
                set_dbms(dbms)
                uu.unionUse("SELECT id,name FROM users")
                self.assertTrue("||COALESCE(id||'',' ')||" in seen[-1] and "||COALESCE(name||'',' ')||" in seen[-1], seen[-1])

            # NULL has to be distinguishable from an empty value (i.e. '' || NULL || '')
            conf.noCast = False
            set_dbms("Oracle")
            uu.unionUse("SELECT id,name FROM users")
            self.assertTrue("(NVL(id||'',' ')||" in seen[-1] and "||NVL(name||'',' ') NULL ON NULL)" in seen[-1], seen[-1])
        finally:
            uu.initTechnique, uu._oneShotUnionUse, conf.noCast, kb.jsonAggMode = saved


class TestUnionRows(unittest.TestCase):
    """Dumps an actual table through a page showing the results of UNION (MySQL queries are being run on SQLite)"""

    ROWS = [(1, "luther", None, "blissett"), (2, "fluffy", "", "it's"), (3, None, None, "a \\ \"b\""), (4, "wu", " x ", u"\u0161\u0111\u4e2d")] + [(_, "user%d" % _, None, "x" * _) for _ in range(5, 12)]

    class _JsonArrayAgg(object):
        def __init__(self):
            self.values = []

        def step(self, value):
            self.values.append(value)

        def finalize(self):
            return json.dumps(self.values)

    def setUp(self):
        self._conf = dict((_, conf.get(_)) for _ in ("api", "base64Parameter", "batch", "binaryFields", "code", "disableJson", "eta", "forcePartial", "hexConvert", "limitStart", "limitStop", "noCast", "parameters", "paramDict", "reportJson", "threads", "verbose"))
        self._kb = dict((_, kb.get(_)) for _ in ("bruteMode", "counters", "forcePartialUnion", "jsonAggMode", "knownAnswers", "nchar", "partRun", "respTruncated", "safeCharEncode", "tableFrom", "targetLost", "testMode", "threadContinue", "unionDuplicates", "unionTemplate"))
        self._data, self._technique = kb.injection.data, getCurrentThreadData().technique
        self._attrs = save_attrs(uu, "initTechnique", "hashDBRetrieve", "hashDBWrite", "JSON_AGG_CHUNK_ROWS", "singleTimeWarnMessage") + save_attrs(agent, "payload") + save_attrs(Connect, "queryPage") + save_attrs(connect, "TARGET_RECOVERY_DELAYS")

        for _ in self._conf:
            conf[_] = None
        conf.base64Parameter, conf.batch, conf.threads, conf.verbose = (), True, 1, 0
        kb.update({"bruteMode": False, "counters": {PAYLOAD.TECHNIQUE.UNION: 0}, "jsonAggMode": False, "knownAnswers": {}, "nchar": False, "respTruncated": False, "safeCharEncode": False, "targetLost": False, "testMode": False, "threadContinue": True})
        set_dbms("MySQL")
        getCurrentThreadData().technique = PAYLOAD.TECHNIQUE.UNION
        kb.injection.data = {PAYLOAD.TECHNIQUE.UNION: AttribDict({"where": PAYLOAD.WHERE.ORIGINAL, "vector": (1, 3, "-- -", "", "", "NULL", PAYLOAD.WHERE.ORIGINAL, False, False, None, None)})}

        self.session, self.warnings, self.queries, self.limit, self.failing = {}, [], [], None, ()
        uu.initTechnique, uu.JSON_AGG_CHUNK_ROWS, uu.singleTimeWarnMessage = lambda technique: None, 4, self.warnings.append
        uu.hashDBRetrieve, uu.hashDBWrite = lambda key, *args, **kwargs: self.session.get(key), self.session.__setitem__
        agent.payload = lambda **kwargs: kwargs["newValue"]
        Connect.queryPage = staticmethod(self._queryPage)
        connect.TARGET_RECOVERY_DELAYS = (0,) * 5

        self.connection = sqlite3.connect(":memory:", check_same_thread=False)
        self.connection.create_function("CONCAT", -1, lambda *args: None if None in args else "".join("%s" % _ for _ in args))
        self.connection.create_function("CONCAT_WS", -1, lambda delimiter, *args: delimiter.join("%s" % _ for _ in args if _ is not None))
        self.connection.create_aggregate("JSON_ARRAYAGG", 1, self._JsonArrayAgg)
        self.connection.execute("CREATE TABLE users(id INTEGER,name TEXT,note TEXT,surname TEXT)")
        self.connection.executemany("INSERT INTO users VALUES(?,?,?,?)", self.ROWS)

    def tearDown(self):
        self.connection.close()
        restore_attrs(self._attrs)
        conf.update(self._conf)
        kb.update(self._kb)
        kb.injection.data, getCurrentThreadData().technique = self._data, self._technique
        reset_dbms()

    def _queryPage(self, payload=None, content=False, raise404=True, **kwargs):
        self.queries.append(payload)
        kb.respTruncated = False    # Note: as by Connect.getPage()
        if len(self.queries) in self.failing:
            return "Please log in", None, 200
        query = re.sub(r"\b0x([0-9a-f]+)", r"CAST(X'\1' AS TEXT)", payload).replace("-- -", "")
        query = re.sub(r"CONVERT\((.+) USING utf8mb4\) COLLATE utf8mb4_bin", r"\1", query)
        try:
            rows = self.connection.execute("SELECT NULL,NULL,NULL WHERE 1=0%s" % query).fetchall()
        except sqlite3.OperationalError:
            return "You have an error in your SQL syntax", None, 500
        return "".join("<li>%s</li>" % row[1] for row in rows)[:self.limit], None, 200

    def _dump(self, columns="id,name,note,surname", dump=True):
        return sorted(([int(_[0])] + list(_[1:]) for _ in uu.unionUse("SELECT %s FROM users ORDER BY id" % columns, dump=dump)), key=lambda _: _[0])

    def _expected(self, start=1, stop=None):
        return [[row[0]] + [' ' if _ is None else _ for _ in row[1:]] for row in self.ROWS[start - 1:stop]]

    def test_rows(self):
        for conf.noCast in (None, True):
            # one request for everything, windows of 4 rows (being cut in half when needed), and one request per row
            for self.limit, conf.disableJson, kb.injection.data[PAYLOAD.TECHNIQUE.UNION].where, expected in ((None, None, PAYLOAD.WHERE.ORIGINAL, (1, 0)), (300, None, PAYLOAD.WHERE.ORIGINAL, (5, 1)), (120, None, PAYLOAD.WHERE.ORIGINAL, (9, 2)), (None, True, PAYLOAD.WHERE.NEGATIVE, (12, 0)), (None, True, PAYLOAD.WHERE.ORIGINAL, (1, 0))):
                if conf.noCast and conf.disableJson:
                    continue    # Note: rows having NULL can't be retrieved
                self.session.clear()
                del self.queries[:]
                self.assertEqual(self._dump(), self._expected(), (conf.noCast, self.limit, conf.disableJson))
                count = len(self.queries)

                # everything is being resumed (except of what couldn't be retrieved)
                self.assertEqual(self._dump(), self._expected())
                self.assertEqual((count, len(self.queries) - count), expected)

    def test_expressions(self):
        # output columns are being referenced by their (existing) aliases outside of the window
        self.limit = 200
        self.assertEqual(self._dump("id AS num, users.name AS `x`, IFNULL(CAST(id AS CHAR), '-'),LENGTH(surname)"), [[row[0], ' ' if row[1] is None else row[1], str(row[0]), str(len(row[3]))] for row in self.ROWS])
        self.assertIn("JSON_ARRAYAGG", self.queries[-1])

    def test_small_table(self):
        # Note: windows would only waste requests in case of a small table and a problem other than the size
        for uu.JSON_AGG_CHUNK_ROWS, expected in ((11, True), (12, False)):
            self.session.clear()
            del self.queries[:]
            self.failing = (1,)
            self.assertEqual(self._dump(), self._expected())
            self.assertEqual(any("LIMIT 0," in _ for _ in self.queries), expected)

    def test_outage(self):
        # rows missing because of the target itself (e.g. expired session) must not look like missing ones
        conf.disableJson = True
        kb.injection.data[PAYLOAD.TECHNIQUE.UNION].where = PAYLOAD.WHERE.NEGATIVE
        for start in range(2, 13):
            for count in (2, 4):     # Note: request and following check(s)
                self.session.clear()
                del self.queries[:]
                self.failing, kb.knownAnswers, kb.targetLost = range(start, start + count), {}, False
                self.assertEqual(self._dump(), self._expected(), (start, count))


if __name__ == "__main__":
    unittest.main(verbosity=2)


def tearDownModule():
    reset_dbms()   # clear any DBMS forced via set_dbms() so it can't leak into later test modules
