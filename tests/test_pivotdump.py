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
        self._saved = dict((_, conf.get(_)) for _ in ("pivotColumn", "limitStart", "limitStop", "dumpWhere", "tbl"))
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
