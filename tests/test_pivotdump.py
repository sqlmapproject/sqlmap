#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Pivot based row retrieval (lib/utils/pivotdumptable.py)
"""

import os
import re
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms
bootstrap()

import lib.utils.pivotdumptable as P
from lib.core.data import conf, kb
from lib.core.enums import DBMS
from lib.core.enums import EXPECTED
from lib.core.exception import SqlmapNoneDataException
from lib.core.unescaper import Unescaper
from plugins.dbms.sybase.syntax import Syntax


class TestPivotDumpTable(unittest.TestCase):
    ROWS = [{"key_id": "a", "key": "1"}, {"key_id": "a", "key": "2"}, {"key_id": "b", "key": "3"}]

    def setUp(self):
        self._getValue, self._unescaper = P.inject.getValue, P.unescaper
        P.unescaper = Unescaper()   # Note: DBMS specific escaping could be registered by other tests
        self._saved = dict((_, conf.get(_)) for _ in ("db", "pivotColumn", "limitStart", "limitStop", "dumpWhere", "tbl"))
        for _ in self._saved:
            conf[_] = None
        set_dbms("Sybase")
        self._cachedColumns, kb.data.cachedColumns = kb.data.get("cachedColumns"), {}

        def getValue(query, *args, **kwargs):
            if kwargs.get("expected") == EXPECTED.INT:
                return len(self.ROWS)
            column = re.search(r"SELECT (?:MIN|MAX)\(.*?\b(key_id|key)\b", query).group(1)
            pivot, op, value = re.search(r"WHERE .*?\b(key_id|key)\b.*?(>|=|LIKE )'?(\w*| *)'?", query).groups()
            values = sorted(_[column] for _ in self.ROWS if (_[pivot] > value if op == '>' else _[pivot] == value))
            return values[0] if values else None

        P.inject.getValue = getValue

    def tearDown(self):
        P.inject.getValue, P.unescaper = self._getValue, self._unescaper
        kb.data.cachedColumns = self._cachedColumns
        for _ in self._saved:
            conf[_] = self._saved[_]
        reset_dbms()

    def test_pivot_column_exact_name(self):
        conf.pivotColumn = "key"
        entries, _ = P.pivotDumpTable("t", ["key", "key_id"])
        self.assertEqual(list(entries["key"]), ["1", "2", "3"])

    def test_none_text(self):
        self.ROWS = [{"key_id": "a", "key": "None"}, {"key_id": "b", "key": ""}, {"key_id": "c", "key": [None]}]
        conf.pivotColumn = "key_id"
        self.assertEqual(list(P.pivotDumpTable("t", ["key", "key_id"])[0]["key"]), ["None", "", ""])

    def test_no_more_pivot_values(self):
        # MIN() of no rows is (casted) NULL (i.e. ' ') in error-based, which must not restart the retrieval
        getValue = P.inject.getValue
        P.inject.getValue = lambda *args, **kwargs: getValue(*args, **kwargs) or " "
        conf.pivotColumn = "key_id"
        entries, _ = P.pivotDumpTable("t", ["key", "key_id"], blind=False)
        self.assertEqual(list(entries["key_id"]), ["a", "b"])

    def test_start_stop_only_in_dump(self):
        # '--start' / '--stop' are related only to dumping of table entries (e.g. not to the enumeration of its columns)
        conf.limitStart, conf.limitStop = 2, 2
        saved = kb.dumpTable
        try:
            kb.dumpTable = None
            self.assertEqual(list(P.pivotDumpTable("t", ["key"])[0]["key"]), ["1", "2", "3"])
            kb.dumpTable = "t"
            self.assertEqual(list(P.pivotDumpTable("t", ["key"])[0]["key"]), ["2"])
            conf.limitStart, conf.limitStop = 3, 2  # reversed
            self.assertEqual(list(P.pivotDumpTable("t", ["key"])[0]["key"]), ["2", "3"])
        finally:
            kb.dumpTable = saved

    def test_dump_flag(self):
        # '--first' / '--last' are used only for dumped values (i.e. flag dump), while the pivot itself has to be complete
        seen, getValue = {}, P.inject.getValue

        def _(query, *args, **kwargs):
            seen["value" if query.startswith("SELECT MAX") else "pivot"] = kwargs.get("dump", False)
            return getValue(query, *args, **kwargs)

        P.inject.getValue = _
        saved = kb.dumpTable
        try:
            for table, blind in (("t", True), ("t", False), (None, True)):
                kb.dumpTable = table
                P.pivotDumpTable("t", ["key", "key_id"], blind=blind)
                self.assertEqual(seen, {"pivot": False, "value": bool(table and blind)})
        finally:
            kb.dumpTable = saved

    def test_composite_pivot(self):
        # (inner) markers would trim the value of a pivot itself in error-based
        seen = []

        def getValue(query, *args, **kwargs):
            seen.append(query)
            return (3 if len(seen) in (1, 4) else 2) if kwargs.get("expected") == EXPECTED.INT else None

        P.inject.getValue = getValue
        P.pivotDumpTable("t", ["key", "key_id"], blind=False)
        self.assertTrue(len(seen) > 4 and kb.chars.delimiter[::-1] in seen[-1], msg=seen)
        self.assertFalse(any(_ in query for query in seen for _ in (kb.chars.start, kb.chars.stop, kb.chars.delimiter)))


    def test_quoted_pivot_value(self):
        # (e.g.) SAP MaxDB doesn't have an escaping of strings, hence, the rest of rows were lost after the value "it's"
        seen = []

        def getValue(query, *args, **kwargs):
            seen.append(query)
            return 2 if kwargs.get("expected") == EXPECTED.INT else "it's"

        P.inject.getValue = getValue
        P.pivotDumpTable("t", ["key", "key_id"])
        self.assertTrue(any(_.endswith("='it''s'") for _ in seen), msg=seen)
        self.assertFalse(any("'it's'" in _ for _ in seen), msg=seen)

    def _maxdb(self, blind, null=True, duplicates=False):
        set_dbms("SAP MaxDB")
        seen = []

        def getValue(query, *args, **kwargs):
            seen.append(query)
            if kwargs.get("expected") == EXPECTED.INT:
                return 2 if "HEX(SYSKEY)" in query or not duplicates or "DISTINCT" not in query else 1
            elif kwargs.get("expected") == EXPECTED.BOOL:
                return null
            elif "MIN(" in query:
                return "a" if query.endswith("'%s'" % ' ') else ("b" if query.endswith("'a'") else None)
            else:
                return None

        P.inject.getValue = getValue
        return P.pivotDumpTable("APP.t", ["key", "key_id"], blind=blind)[0], seen

    def test_maxdb_null(self):
        # NULL can't be told apart from the empty string in blind retrieval
        self.assertEqual(list(self._maxdb(True)[0]["key"]), [" ", " "])
        self.assertEqual(list(self._maxdb(True, null=False)[0]["key"]), ["", ""])

    def test_maxdb_inband(self):
        # MAX() can't be used on LONG columns
        self.assertFalse(any("MAX(" in _ for _ in self._maxdb(False)[1]))
        self.assertTrue(any("MAX(" in _ for _ in self._maxdb(True)[1]))

    def test_maxdb_hex(self):
        # result of HEX() is limited, while the values can be in UTF-16
        saved = conf.hexConvert, kb.dbms
        try:
            conf.hexConvert, kb.dbms = True, "SAP MaxDB"
            kb.data.cachedColumns = {"APP": {'"t"': {"key": "LONG", "key_id": "INTEGER"}}}
            conf.db = "APP"
            seen = self._maxdb(False)[1]
            self.assertTrue(any("SUBSTR(key,1,3800)" in _ for _ in seen), msg=seen)
            self.assertTrue(any("SUBSTR(key,1,450)" in _ for _ in seen), msg=seen)
        finally:
            conf.hexConvert, kb.dbms = saved

    def test_maxdb_duplicate_rows(self):
        entries, seen = self._maxdb(True, duplicates=True)
        self.assertEqual(sorted(entries), ["key", "key_id"])
        self.assertEqual(len(entries["key"]), 2)
        self.assertTrue(any("CHR(HEX(SYSKEY))='b'" in _ for _ in seen), msg=seen)


class TestPivotDumpRows(unittest.TestCase):
    """Dumps an actual table (Sybase queries are being run on SQLite)"""

    ROWS = [("luther", "x"), ("luther", "y"), ("it's", "x"), ("it's", "x"), ("it's", "x"), (None, "y"), ("", "y")]

    def setUp(self):
        self._saved = P.inject.getValue, P.unescaper, kb.data.get("cachedColumns"), kb.dumpTable
        self._conf = dict((_, conf.get(_)) for _ in ("db", "pivotColumn", "limitStart", "limitStop", "dumpWhere", "tbl"))
        for _ in self._conf:
            conf[_] = None
        P.unescaper = Unescaper()
        kb.data.cachedColumns, kb.dumpTable = {}, "t"
        set_dbms("Sybase")

        self.connection = sqlite3.connect(":memory:")
        self.connection.create_function("TXT", 1, lambda value: value)
        self.connection.execute("CREATE TABLE t(a TEXT,b TEXT)")
        self.connection.executemany("INSERT INTO t VALUES(?,?)", self.ROWS)
        P.inject.getValue = self._getValue

    def tearDown(self):
        self.connection.close()
        P.inject.getValue, P.unescaper, kb.data.cachedColumns, kb.dumpTable = self._saved
        for _ in self._conf:
            conf[_] = self._conf[_]
        reset_dbms()

    def _getValue(self, query, blind=True, union=True, error=True, **kwargs):
        self.assertEqual((blind, union, error), (self.blind, not self.blind, not self.blind), msg=query)
        query = query.replace("CONVERT(VARCHAR(16384),", "TXT(").replace("ISNULL(", "IFNULL(").replace('+', "||")
        return self.connection.execute(query).fetchone()[0]

    def _dump(self, table="t", columns=("a", "b"), **kwargs):
        retVal = []
        for self.blind in (True, False):
            entries, _ = P.pivotDumpTable(table, list(columns), blind=self.blind, **kwargs)
            self.assertEqual(sorted(entries), sorted(columns))
            retVal.append(sorted(zip(*(entries[_] for _ in columns))))
        self.assertEqual(retVal[0], retVal[1])
        return retVal[0]

    def _rows(self, *rows):
        return sorted(tuple("" if _ is None else _ for _ in row) for row in rows)

    def test_rows(self):
        # not a single column is having unique values, while some rows are the same
        self.assertEqual(self._dump(), self._rows(*self.ROWS))

        P.unescaper[DBMS.SYBASE] = Syntax.escape
        self.assertEqual(self._dump(), self._rows(*self.ROWS))

    def test_ranges(self):
        for start, stop, expected in ((None, 2, 2), (3, None, 3), (2, 3, 2)):
            conf.limitStart, conf.limitStop = start, stop
            self.assertEqual(len(self._dump()), expected, msg=(start, stop))

    def test_where(self):
        conf.tbl, conf.dumpWhere = "t", "b='x'"
        self.assertEqual(self._dump(), self._rows(*(_ for _ in self.ROWS if _[1] == 'x')))

        # option '--where' is related only to the dumped table (e.g. not to the enumeration of names)
        self.assertEqual(self._dump("(SELECT DISTINCT b AS name FROM t) AS qq", ["qq.name"], alias="qq"), [("x",), ("y",)])

    def test_empty(self):
        self.connection.execute("DELETE FROM t")
        self.assertEqual(self._dump(), [])

    def test_no_columns(self):
        P.inject.getValue = lambda query, *args, **kwargs: None if "DISTINCT" in query else 4
        self.assertRaises(SqlmapNoneDataException, P.pivotDumpTable, "t", ["a", "b"])

    def test_lost_pivot_value(self):
        # retrieval continues with the following character, while an already retrieved value (e.g. because of ignored
        # punctuation in case of a language specific sorting) is not a new row
        rows = {" ": "a-b", "a-b": None, "a.": "c", "c": None, "d": "a-b"}
        self.blind = True

        def getValue(query, *args, **kwargs):
            if kwargs.get("expected") == EXPECTED.INT:
                return 4
            pivot = re.search(r">'(.+)'\Z", query)
            return rows.get(pivot.group(1)) if pivot else "1"

        P.inject.getValue = getValue
        self.assertEqual(list(P.pivotDumpTable("t", ["a", "b"])[0]["a"]), ["a-b", "c"])


class TestPivotValueMatching(unittest.TestCase):
    def test_no_wildcards(self):
        # e.g. pivot value '50%' matching the row with '50 pages', while '[DRAFT]' not matching even its own
        for dbms in ("Microsoft SQL Server", "Sybase", "SAP MaxDB"):
            query = P.queries[dbms].dump_table.blind.query2 % ("pages", "docs", "title", "50%")
            self.assertTrue(query.endswith("='50%'"), msg=query)


if __name__ == "__main__":
    unittest.main(verbosity=2)
