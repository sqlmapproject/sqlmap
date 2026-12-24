#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Pivot based row retrieval (lib/utils/pivotdumptable.py)
"""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms
bootstrap()

import lib.utils.pivotdumptable as P
from lib.core.data import conf, kb
from lib.core.enums import EXPECTED
from lib.core.unescaper import Unescaper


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


class TestPivotValueMatching(unittest.TestCase):
    def test_no_wildcards(self):
        # e.g. pivot value '50%' matching the row with '50 pages', while '[DRAFT]' not matching even its own
        for dbms in ("Microsoft SQL Server", "Sybase", "SAP MaxDB"):
            query = P.queries[dbms].dump_table.blind.query2 % ("pages", "docs", "title", "50%")
            self.assertTrue(query.endswith("='50%'"), msg=query)


if __name__ == "__main__":
    unittest.main(verbosity=2)
