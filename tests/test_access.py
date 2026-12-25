#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Microsoft Access (Jet) specific behavior, as verified against the real (Jet 4.0) engine
"""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms, restore_attrs, save_attrs
bootstrap()

import lib.request.inject as inject
from lib.core.agent import agent
from lib.core.common import getCurrentThreadData
from lib.core.common import safeSQLIdentificatorNaming
from lib.core.data import conf, kb, queries
from lib.core.enums import DBMS
from lib.core.unescaper import Unescaper


class _AccessCase(unittest.TestCase):
    def setUp(self):
        self._restore = []
        self._conf = dict((_, conf.get(_)) for _ in ("batch", "binaryFields", "col", "commonColumns", "db", "direct", "extensiveFp", "forcePartial", "limitStart", "limitStop", "noCast", "pivotColumn", "tbl", "dumpWhere", "uFrom", "uValues", "threads"))
        self._kb = dict((_, kb.get(_)) for _ in ("brute", "choices", "dumpTable", "errorChunkLength", "forcePartialUnion", "orderByColumns", "respTruncated", "tableFrom", "uChar", "unionTableTried", "unionTemplate"))
        for _ in self._conf:
            conf[_] = None
        conf.batch = True
        self._technique = getCurrentThreadData().technique
        set_dbms(DBMS.ACCESS)

    def tearDown(self):
        for saved in reversed(self._restore):
            if isinstance(saved, tuple):
                saved[0].clear()
                saved[0].update(saved[1])
            else:
                restore_attrs(saved)
        conf.update(self._conf)
        kb.update(self._kb)
        getCurrentThreadData().technique = self._technique
        reset_dbms()

    def _patch(self, obj, **attributes):
        # Note: attributes of conf, kb and similar are dictionary items
        self._restore.append((obj, dict(obj)) if isinstance(obj, dict) else save_attrs(obj, *attributes))
        for name in attributes:
            setattr(obj, name, attributes[name])


class TestNull(_AccessCase):
    def test_null_is_not_blank(self):
        # LEN(NULL)=0 is NULL (i.e. neither true), while LEN('')=0 is true
        self.assertEqual(agent.nullAndCastField("name"), "IIF(RTRIM(CVAR(name)) IS NULL,' ',RTRIM(CVAR(name)))")


class TestEscaping(_AccessCase):
    def test_limits(self):
        from plugins.dbms.access.syntax import Syntax

        escaped = Syntax.escape(u"'%s'" % (u"a\u017e" * 200))
        self.assertNotIn("CHR(382)", escaped)       # Note: CHR() accepts only 0-255
        self.assertEqual(escaped.count("CHRW(382)"), 200)

        # number of operators at the same level is limited
        self.assertTrue(escaped.startswith("((") and escaped.endswith("))"))
        self.assertLess(max(_.count('&') for _ in re.findall(r"\((?:CHRW?\(\d+\)&?)+\)", escaped)), 95)

    def test_operators_around(self):
        from plugins.dbms.access.syntax import Syntax

        self.assertEqual(Syntax.escape("name='ab'"), "name=(CHR(97)&CHR(98))")


class TestInference(_AccessCase):
    def test_unicode_characters(self):
        from lib.core.common import decodeIntToUnicode

        self.assertEqual(decodeIntToUnicode(0xd55c), u"\ud55c")

        # ASCW() of 0xd55c is negative
        self.assertEqual(queries[DBMS.ACCESS].inference.query % ("name", 1, 64), "(65536+ASCW(MID((name),1,1))) MOD 65536>64")

    def test_whole_value(self):
        import lib.techniques.blind.inference as inference

        # Note: '=' is case-insensitive, while only first 255 characters are being compared
        self._patch(inference, unescaper=Unescaper())
        self.assertEqual(inference.valueMatchCondition("SELECT name FROM users", "Admin"), "STRCOMP((SELECT name FROM users),'Admin',0)=0")
        self.assertIsNone(inference.valueMatchCondition("SELECT name FROM users", "a" * 255))

    def test_output_length(self):
        # Note: result of a subquery is being trimmed to 255 characters
        self.assertEqual(agent.forgeQueryOutputLength("SELECT TOP 1 bio FROM memos"), "SELECT TOP 1 LEN(RTRIM(CVAR(bio))) FROM memos")

    def test_character_taken_inside_of_subquery(self):
        import lib.techniques.blind.inference as inference

        secret = "x" * 300
        payloads, stored = [], {}

        def oracle(payload=None, *args, **kwargs):
            match = re.search(r"MID\(\((.+?)\),(\d+),1\)\)\) MOD 65536( FROM memos\))?(.)(\d+)", payload)
            payloads.append(payload)
            char = ord(secret[int(match.group(2)) - 1]) if int(match.group(2)) <= (len(secret) if match.group(3) else 255) else 0
            return char > int(match.group(5)) if match.group(4) == '>' else char == int(match.group(5))

        self._patch(inference.Request, queryPage=staticmethod(oracle))
        self._patch(inference, hashDBWrite=lambda key, value, *args: stored.update({key: value}), unescaper=Unescaper())
        self._patch(kb, processResponseCounter=0)
        self._patch(kb.data, processChar=None)
        self._patch(kb, partRun=None, counters={})
        conf.threads = 1

        query = "SELECT TOP 1 bio FROM memos"
        value = inference.bisection("AND " + queries[DBMS.ACCESS].inference.query, query, length=len(secret))[1]

        self.assertEqual(value, secret)
        self.assertTrue(payloads[0].startswith("AND (SELECT TOP 1 (65536+ASCW(MID(("))
        self.assertEqual(stored, {query: secret})   # Note: otherwise, value would not be resumed

    def test_no_dummy_table(self):
        seen = []

        # Note: neither of system tables is always available (Note: FROM is not mandatory outside of subqueries)
        self._patch(inject, _goInferenceFields=lambda expression, *args, **kwargs: seen.append(expression) or [])
        self._patch(kb.injection, data={1: None})
        self._patch(inject.agent, payload=lambda **kwargs: kwargs["newValue"])
        self._patch(inject, initTechnique=lambda *args: None, getTechniqueData=lambda *args: type("", (), {"vector": "[INFERENCE]"}))
        inject._goInferenceProxy("SELECT 1+1")
        self.assertEqual(seen, ["SELECT 1+1"])


class TestPivoting(_AccessCase):
    ROWS = [("a", "1"), ("a", "1"), ("A", "2"), ("%", "1"), (" ", " ")]

    def test_row_key(self):
        # Note: at most 255 characters are being sorted (and compared)
        for count in (1, 2, 10, 50):
            key = agent.rowKey(["c%d" % _ for _ in range(count)])
            sizes = [int(_) for _ in re.findall(r",(\d+)\)", key)]
            self.assertTrue(len(sizes) == 2 * count and min(sizes) > 0 and (count == 50 or sum(sizes) + count * 5 <= 255), msg=key)

    def test_wildcards(self):
        self.assertNotIn(" LIKE ", queries[DBMS.ACCESS].dump_table.blind.query2)

    def test_duplicate_rows(self):
        import lib.utils.pivotdumptable as pivotdumptable

        # Note: all rows have to be retrieved, including those having the same values in every column
        keys = [".%s %s" % _ for _ in self.ROWS]
        self._patch(pivotdumptable, unescaper=Unescaper())
        self._patch(kb.data, cachedColumns={})

        def getValue(query, *args, **kwargs):
            pivot = re.search(r"CVAR\(('\.'.+?)\)(>|=)'(.*?)'\Z", query)

            if query == "SELECT COUNT(*) FROM t":
                return len(self.ROWS)
            elif "DISTINCT" in query:
                return len(set(keys)) if "'.'" in query else 2
            elif query.startswith("SELECT COUNT(*)"):
                return keys.count(pivot.group(3))
            elif query.startswith("SELECT MIN("):
                values = sorted(_ for _ in keys if _ > pivot.group(3))
                return values[0] if values else None
            else:
                return self.ROWS[keys.index(pivot.group(3))][("a", "b").index(re.search(r"TOP 1 (\w)", query).group(1))]

        self._patch(pivotdumptable.inject, getValue=getValue)
        entries = pivotdumptable.pivotDumpTable("t", ["a", "b"])[0]
        self.assertEqual(sorted(zip(entries["a"], entries["b"])), sorted(self.ROWS))


class TestQueries(_AccessCase):
    def test_limit_query(self):
        # Note: there is no paging support
        query = agent.limitQuery(3, "SELECT id,UCASE(name) FROM users WHERE id>1 ORDER BY id", "UCASE(name)", "id")
        self.assertIn("SELECT TOP 1 sqlmap_c1 FROM (SELECT id,UCASE(name) AS sqlmap_c1,'.'&(MID(id,1,", query)
        self.assertIn("(SELECT TOP 4 * FROM (SELECT qk,qo0 FROM (SELECT id,", query)
        self.assertIn(",id AS qo0 FROM users WHERE id>1)) ORDER BY qo0,qk) ORDER BY qo0 DESC,qk DESC)", query)
        self.assertNotIn("ORDER BY id", query)

        query = agent.limitQuery(3, "SELECT id,name AS x FROM users ORDER BY 2 DESC, LEN(name)")
        self.assertIn(",name AS qo0,LEN(name) AS qo1 FROM users)", query)
        self.assertIn(" ORDER BY qo0 DESC,qo1,qk) ORDER BY qo0,qo1 DESC,qk DESC)", query)

        self.assertTrue(agent.limitQuery(3, "SELECT name FROM users", "name").endswith(" FROM users) ORDER BY qk) HAVING COUNT(*)>3)"))

    def test_blind_tables(self):
        # last found name is part of the next query
        from plugins.generic.databases import Databases

        names, seen = ["MSysACEs", "Order Items", "it's"], []

        def getValue(query, *args, **kwargs):
            if "COUNT(" in query:
                return str(len(names))
            seen.append(re.search(r"Name>'(.*)'\Z", query).group(1))
            return names[len(seen) - 1]

        self._patch(inject, getValue=getValue)
        self._patch(kb.data, cachedTables={})
        self._patch(kb.injection, data={inject.PAYLOAD.TECHNIQUE.BOOLEAN: {}})
        names.append("users")
        conf.db = "testdb"
        handler = Databases()
        handler.forceDbmsEnum = lambda: None
        self.assertEqual(len(handler.getTables(bruteForce=False)["testdb"]), 4)
        self.assertEqual(seen, [" ", "MSysACEs", "Order Items", "it''s"])

    def test_limit_query_top(self):
        self.assertIn("(SELECT TOP 5 name,", agent.limitQuery(3, "SELECT TOP 5 name FROM users ORDER BY id DESC", "name", "name"))

    def test_limit_condition(self):
        self.assertEqual(agent.limitCondition("SELECT TOP 5 name FROM users")[-1], 5)
        self.assertTrue(agent.limitCondition("SELECT TOP 5 name FROM users")[1])
        self.assertFalse(agent.limitCondition("SELECT TOP 1 name FROM users")[1])

    def test_concat_top(self):
        self.assertTrue(agent.concatQuery("SELECT TOP 2 name FROM users").startswith("TOP 2 '%s'&" % kb.chars.start))
        self.assertTrue(agent.concatQuery("SELECT TOP 2 name FROM users").endswith("&'%s' FROM users" % kb.chars.stop))

    def test_union_top_order(self):
        # Note: ORDER BY of the last query is related to the whole UNION
        kb.unionTemplate = None
        query = agent.forgeUnionQuery("TOP 2 name FROM users ORDER BY id DESC", 1, 2, "", "", "", "NULL", 1)
        self.assertIn("SELECT NULL,qq FROM (SELECT TOP 2 name AS qq FROM users ORDER BY id DESC)", query)

    def test_distinct(self):
        seen = []
        self._patch(inject, _goUnion=lambda query, *args: seen.append(query) or "x", isTechniqueAvailable=lambda _: _ == inject.PAYLOAD.TECHNIQUE.UNION)
        self._patch(kb.injection, data={inject.PAYLOAD.TECHNIQUE.UNION: type("", (), {"vector": [None] * 11, "where": 1})})
        inject.getValue("SELECT DISTINCT(name) FROM users", fromUser=True)
        self.assertEqual(seen, ["SELECT name FROM users"])


class TestUnionTable(_AccessCase):
    def _search(self, usable):
        import lib.techniques.union.test as union

        payloads = []
        self._patch(agent, payload=lambda **kwargs: kwargs["newValue"])
        self._patch(union, randomStr=lambda *args, **kwargs: "phrase", unescaper=Unescaper())
        self._patch(union.Request, queryPage=staticmethod(lambda payload=None, **kwargs: payloads.append(payload) or ("phrase" if usable(payload) else "error", None, 200)))
        kb.unionTableTried = kb.tableFrom = None
        conf.tbl = "secrets"
        return union._findUnionTable("GET", "id", "", "", "", 2), payloads

    def test_system_tables_not_available(self):
        found, payloads = self._search(lambda payload: "secrets" in payload)
        self.assertTrue(found)
        self.assertEqual(len(payloads), 3)
        self.assertEqual(kb.tableFrom, "(SELECT COUNT(*) FROM %s)" % safeSQLIdentificatorNaming("secrets", True))     # Note: exactly one row

    def test_nothing_usable(self):
        found, payloads = self._search(lambda payload: False)
        self.assertFalse(found)
        self.assertIsNone(kb.tableFrom)
        self.assertLess(len(payloads), 60)
        self.assertGreater(len(payloads), 10)

        import lib.techniques.union.test as union
        count = len(payloads)
        self.assertFalse(union._findUnionTable("GET", "id", "", "", "", 2))     # Note: done only once per parameter
        self.assertEqual(len(payloads), count)

    def test_search_only_when_needed(self):
        import lib.techniques.union.test as union

        searches = []

        def findUnionTable(*args):
            searches.append(args)
            kb.tableFrom = "found"
            return True

        self._patch(union, _findUnionCharCount=lambda *args: 2, _findUnionTable=findUnionTable, _unionConfirm=lambda *args: ("payload", "vector") if usable or kb.tableFrom else (None, None), readInput=lambda *args, **kwargs: False)
        self._patch(kb, futileUnion=False, fuzzUnionTest=False)
        self._patch(conf, dbms=None, uChar=None, uCols=None, uColsStart=1, uColsStop=10)

        for dbms, usable, orderByColumns, uFrom, expected in ((DBMS.ACCESS, False, 2, None, True), (DBMS.ACCESS, True, 2, None, False), (DBMS.ACCESS, False, 2, "users", False), (DBMS.MSSQL, False, 2, None, False)):
            del searches[:]
            set_dbms(dbms)
            kb.uChar, kb.tableFrom, kb.orderByColumns, conf.uFrom = "NULL", None, orderByColumns, uFrom
            self.assertEqual(any(union._unionTestByCharBruteforce("", "GET", "id", "1", "", "")), expected or usable)
            self.assertEqual(len(searches), int(expected))

    def test_table_not_forgotten(self):
        # Note: it was being reset by every second response
        from lib.request.basic import processResponse

        kb.tableFrom = "users"
        self._patch(conf, parseErrors=False)
        processResponse("<html>foobar</html>", {})
        self.assertEqual(kb.tableFrom, "users")


class TestTrimmedUnion(_AccessCase):
    def test_entries_similar_to_trailing_marker(self):
        saved, (kb.chars.start, kb.chars.stop) = (kb.chars.start, kb.chars.stop), ("qpxkq", "qxxxq")
        try:
            self.test_entries_longer_than_255()
        finally:
            kb.chars.start, kb.chars.stop = saved

    def test_entries_longer_than_255(self):
        import lib.techniques.union.use as union

        self.ROWS, stored = ["short", "x" * 200 + "y" * 250], []

        def server(payload=None, **kwargs):
            row = re.search(r"row=(\d+)", payload)
            rows = self.ROWS if row is None else [self.ROWS[int(row.group(1))]]
            chunk = re.search(r"MID\(\(.+\),(\d+),(\d+)\)", payload)
            page = ""

            if "COUNT(*)" in payload:
                rows = [str(len(rows))]

            for value in rows:
                if chunk:
                    value = value[int(chunk.group(1)) - 1:][:int(chunk.group(2))]
                page += "<b>%s</b>" % (kb.chars.start + value + kb.chars.stop)[:255]

            return (page, None, 200)

        vector = (0, 1, "", "", "", "NULL", 1, False, False, None, None)
        self._patch(union, initTechnique=lambda *args: None, hashDBRetrieve=lambda *args, **kwargs: None, hashDBWrite=lambda key, value, *args: stored.append(value), unescaper=Unescaper())
        self._patch(union.Request, queryPage=staticmethod(server), checkInband=staticmethod(lambda *args: None))
        self._patch(union.agent, payload=lambda **kwargs: kwargs["newValue"], limitQuery=lambda num, query, *args: query.replace("memos", "memos WHERE row=%d" % num))
        self._patch(kb.injection, data={union.PAYLOAD.TECHNIQUE.UNION: type("", (), {"vector": vector, "where": 1})})
        self._patch(kb, forcePartialUnion=False, jsonAggMode=False, partRun=None)
        conf.threads = 1

        self.assertEqual(sorted(union.unionUse("SELECT bio FROM memos")), sorted(self.ROWS))
        self.assertFalse([_ for _ in stored if _ and _.count(kb.chars.start) != _.count(kb.chars.stop)])      # Note: otherwise, trimmed values would be resumed
        self.assertIsNone(conf.forcePartial)

        # single entry
        del self.ROWS[0]
        self.assertEqual(union.unionUse("SELECT TOP 1 bio FROM memos"), self.ROWS[0])


class TestErrorBased(_AccessCase):
    def test_payloads(self):
        tests = [_ for _ in conf.tests or () if "DLOOKUP" in _.title] or self._load()
        self.assertEqual(len(tests), 3)
        for test in tests:
            self.assertEqual(test.details.dbms, DBMS.ACCESS)
            # Note: leading (random) number makes it a malformed expression even if the retrieved value is a valid one
            self.assertIn("DLOOKUP('[RANDNUM] [DELIMITER_START]'&([QUERY])&'[DELIMITER_STOP]'", test.vector)

    def _load(self):
        from lib.parse.payloads import loadPayloads

        self._patch(conf, tests=[])
        loadPayloads()
        return [_ for _ in conf.tests if "DLOOKUP" in _.title]

    def test_chunks_and_missing_from(self):
        import lib.techniques.error.use as error

        secret, payloads = "0123456789" * 50, []

        def server(payload=None, **kwargs):
            payloads.append(payload)
            length = re.search(r"STRING\((\d+),'(.)'\)", payload)
            chunk = re.search(r"MID\(\(.+\),(\d+),(\d+)\) FROM", payload)
            value = int(length.group(1)) * length.group(2) if length else secret[int(chunk.group(1)) - 1:][:int(chunk.group(2))] if chunk else "2"
            return (("%s%s%s" % (kb.chars.start, value, kb.chars.stop))[:255], None, 200)

        technique = inject.PAYLOAD.TECHNIQUE.ERROR
        self._patch(error, getTechnique=lambda: technique, getTechniqueData=lambda *args: type("", (), {"vector": "[QUERY]"}), hashDBRetrieve=lambda *args, **kwargs: None, hashDBWrite=lambda *args, **kwargs: None, unescaper=Unescaper())
        self._patch(error.Request, queryPage=staticmethod(server))
        self._patch(error.agent, payload=lambda **kwargs: kwargs["newValue"], prefixQuery=lambda query, *args, **kwargs: query, suffixQuery=lambda query, *args, **kwargs: query)
        self._patch(kb, testMode=False)
        kb.errorChunkLength = None
        self.assertEqual(error._oneShotErrorUse("SELECT TOP 1 bio FROM memos", "bio"), secret)
        self.assertTrue(200 < kb.errorChunkLength < 255)

        # Note: subquery without FROM is not allowed
        self.assertEqual(error._oneShotErrorUse("SELECT 1+1", "1+1"), "2")
        self.assertFalse(payloads[-1].startswith("SELECT"))


class TestNames(_AccessCase):
    def test_reserved_names(self):
        # Note: refused if not being quoted
        for name in ("password", "image", "counter", "note", "Order Items"):
            self.assertEqual(safeSQLIdentificatorNaming(name, True), "`%s`" % name)
        self.assertEqual(safeSQLIdentificatorNaming("yes"), "`yes`")
        self.assertEqual(safeSQLIdentificatorNaming("id"), "id")


class TestRequestedColumns(_AccessCase):
    def test_requested_columns(self):
        import lib.utils.brute as brute
        from lib.core.datatype import AttribDict

        # Note: only requested columns are being checked (e.g. '--dump -T users -C id,foobar,nope'), even if not inside of a wordlist
        checked = []

        def checkBooleanExpression(expression, *args, **kwargs):
            checked.append(expression)
            return any("%s " % _ in expression for _ in ("id", "foobar")) and "users" in expression

        self._patch(brute, runThreads=lambda threads, function, *args, **kwargs: function(), getFileItems=lambda *args, **kwargs: ["id", "name"], getPageWordSet=lambda *args: set())
        self._patch(brute.inject, checkBooleanExpression=checkBooleanExpression)
        self._patch(kb.data, cachedColumns={})
        self._patch(kb, threadContinue=True, originalPage=None)
        kb.choices = AttribDict({"tableExists": None, "columnExists": None}, keycheck=False)
        kb.brute = AttribDict({"tables": [], "columns": []})
        conf.direct, conf.tbl, conf.col, conf.threads = True, "users", "id,foobar,nope", 1

        columns = list(list(brute.columnExists("foobar.txt").values())[0].values())[0]
        self.assertEqual(sorted(columns), ["foobar", "id"])
        self.assertFalse(any("name" in _ for _ in checked))
        self.assertFalse(kb.brute.columns)      # Note: otherwise, partial results would be resumed as the complete ones

        # wordlist is being used for everything else
        conf.col = None
        brute.columnExists("foobar.txt")
        self.assertTrue(any("name" in _ for _ in checked))


class TestFingerprint(_AccessCase):
    def _handler(self, checkBooleanExpression):
        import plugins.dbms.access.fingerprint as fingerprint
        from plugins.dbms.access import AccessMap

        self._patch(fingerprint.inject, checkBooleanExpression=checkBooleanExpression)
        return AccessMap()

    def test_sandbox(self):
        for result in (True, False):
            self.assertEqual(self._handler(lambda expression, *args, **kwargs: result and expression == "LEN(CURDIR())>0")._sandBoxCheck(), "not sandboxed" if result else "sandboxed")

    def test_database_directory(self):
        import plugins.dbms.access.fingerprint as fingerprint

        randStr = "abmd"
        self._patch(fingerprint, randomStr=lambda *args, **kwargs: randStr, wasLastResponseDBMSError=lambda: True)
        modes = []
        handler = self._handler(lambda *args, **kwargs: modes.append(kb.bruteMode))
        threadData = getCurrentThreadData()
        saved = threadData.lastErrorPage
        try:
            for path, expected in (("C:\\inetpub\\badmdb\\abmd.mdb", "C:\\inetpub\\badmdb"), ("C:\\abmd.mdb", "C:")):
                threadData.lastErrorPage = (0, "Could not find file '%s'." % path)
                self.assertEqual(handler._getDatabaseDir(), expected)
            self.assertEqual(modes, [True] * 2)     # Note: otherwise, (error) response would be replaced by the one of a control request
            self.assertFalse(kb.bruteMode)
        finally:
            threadData.lastErrorPage = saved

        self._patch(handler, _getDatabaseDir=lambda: None, _sandBoxCheck=lambda: "sandboxed", _sysTablesCheck=lambda: None)
        self._patch(fingerprint.Format, getDbms=staticmethod(lambda *args: DBMS.ACCESS), getErrorParsedDBMSes=staticmethod(lambda: None))
        self._patch(fingerprint.Backend, getOs=staticmethod(lambda: None))
        conf.extensiveFp = True
        self.assertNotIn("directory", handler.getFingerprint())


if __name__ == "__main__":
    unittest.main()
