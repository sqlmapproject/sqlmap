#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Unit tests for plugins/generic/entries.py (Entries), exercising dumpTable /
dumpAll / dumpFoundTables / dumpFoundColumn by MOCKING the injection layer
(lib.request.inject.getValue) and the dumper.

No network and no DBMS are involved: conf.direct=True selects the simple inband
branches, or conf.direct=False with a BOOLEAN injection state selects the
inference (blind) branches; inject.getValue is patched to return canned rows in
the exact shape the methods parse, and conf.dumper is replaced with a recording
stub so we can assert on what each method produced (kb.data caches / returned
dicts). Every test restores all touched conf.* / kb.* / patched module attributes
in tearDown so nothing leaks.
"""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms

bootstrap()

from lib.core.common import Backend
from lib.core.common import safeSQLIdentificatorNaming
from lib.core.data import conf, kb
from lib.core.datatype import AttribDict
from lib.core.enums import EXPECTED, PAYLOAD

import plugins.generic.search as smod
import plugins.generic.entries as emod
import plugins.generic.custom as cmod
import plugins.generic.misc as mmod
from plugins.generic.entries import Entries


# --------------------------------------------------------------------------- #
# Helpers/base from tests/test_search_enum.py (inband TestEntries)
# --------------------------------------------------------------------------- #

class _RecordingDumperSE(object):
    """Minimal stand-in for conf.dumper that records calls instead of printing/writing."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.listed = []          # (header, elements)
        self.dbTablesArg = None
        self.dbColumnsArg = None
        self.dbTableColumnsArg = None
        self.tableValues = []

    def lister(self, header, elements, content_type=None, sort=True):
        self.listed.append((header, list(elements) if elements else []))

    def dbTables(self, dbTables):
        self.dbTablesArg = dbTables

    def dbColumns(self, dbColumnsDict, colConsider, dbs):
        self.dbColumnsArg = (dbColumnsDict, colConsider, dbs)

    def dbTableColumns(self, tableColumns, content_type=None):
        self.dbTableColumnsArg = tableColumns

    def dbTableValues(self, tableValues):
        self.tableValues.append(tableValues)


class _TestEntriesSE(Entries):
    """Entries with cross-mixin collaborators stubbed (forceDbmsEnum/getCurrentDb/getColumns/getTables)."""

    def __init__(self):
        Entries.__init__(self)
        self.getColumnsResult = {}    # {db: {tbl: {col: type}}}
        self.getTablesResult = {}     # value assigned to kb.data.cachedTables
        self.getColumnsCalls = []

    def forceDbmsEnum(self):
        pass

    def getCurrentDb(self):
        return "testdb"

    def getColumns(self, onlyColNames=False, colTuple=None, bruteForce=None, dumpMode=False):
        self.getColumnsCalls.append((conf.db, conf.tbl))
        kb.data.cachedColumns = dict(self.getColumnsResult)

    def getTables(self, bruteForce=None):
        kb.data.cachedTables = dict(self.getTablesResult)


class _SearchEnumBase(unittest.TestCase):
    def setUp(self):
        # Save mutated globals
        self._saved_conf = {k: conf.get(k) for k in (
            "db", "tbl", "col", "direct", "excludeSysDbs", "exclude", "search",
            "disableHashing", "noKeyset", "keyset", "forcePivoting",
        )}
        self._saved_dumper = conf.get("dumper")
        self._search_getValue = smod.inject.getValue
        self._entries_getValue = emod.inject.getValue
        self._search_readInput = smod.readInput
        self._entries_readInput = emod.readInput
        self._saved_has_is = kb.data.get("has_information_schema")
        self._saved_cachedColumns = kb.data.get("cachedColumns")
        self._saved_cachedTables = kb.data.get("cachedTables")
        self._saved_dumpedTable = kb.data.get("dumpedTable")
        self._saved_dumpKbInt = kb.get("dumpKeyboardInterrupt")
        self._saved_permissionFlag = kb.get("permissionFlag")

        set_dbms("MySQL")
        conf.direct = True
        conf.excludeSysDbs = False
        conf.exclude = None
        conf.search = True
        conf.disableHashing = True
        conf.noKeyset = True
        conf.keyset = False
        conf.forcePivoting = False
        conf.dumper = _RecordingDumperSE()

        kb.data.has_information_schema = True
        kb.data.cachedColumns = {}
        kb.data.cachedTables = {}
        kb.data.dumpedTable = {}
        kb.dumpKeyboardInterrupt = False
        kb.permissionFlag = False

        # Non-interactive prompts: collapse readInput to its default.
        def _readInput(message, default=None, checkBatch=True, boolean=False):
            if boolean:
                return True if (default in (None, 'Y', 'y', True)) else False
            return default
        smod.readInput = _readInput
        emod.readInput = _readInput

    def tearDown(self):
        for k, v in self._saved_conf.items():
            conf[k] = v
        conf.dumper = self._saved_dumper
        smod.inject.getValue = self._search_getValue
        emod.inject.getValue = self._entries_getValue
        smod.readInput = self._search_readInput
        emod.readInput = self._entries_readInput
        kb.data.has_information_schema = self._saved_has_is
        kb.data.cachedColumns = self._saved_cachedColumns
        kb.data.cachedTables = self._saved_cachedTables
        kb.data.dumpedTable = self._saved_dumpedTable
        kb.dumpKeyboardInterrupt = self._saved_dumpKbInt
        kb.permissionFlag = self._saved_permissionFlag


class TestEntries(_SearchEnumBase):
    def _entries_with_cols(self, db="testdb", tbl="users", cols=("id", "name")):
        e = _TestEntriesSE()
        e.getColumnsResult = {db: {tbl: {c: "varchar" for c in cols}}}
        return e

    # --- dumpTable: inband (conf.direct) ------------------------------------

    def test_dump_table_inband_rows(self):
        e = self._entries_with_cols(cols=("id", "name"))
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = None
        # MySQL inband dump returns a list of [colVal, colVal] rows.
        emod.inject.getValue = lambda *a, **k: [["1", "alice"], ["2", "bob"]]

        e.dumpTable()

        dumped = conf.dumper.tableValues[-1]
        self.assertEqual(dumped["__infos__"]["count"], 2)
        self.assertEqual(dumped["__infos__"]["table"], "users")
        self.assertEqual(dumped["__infos__"]["db"], "testdb")
        self.assertEqual(list(dumped["id"]["values"]), ["1", "2"])
        self.assertEqual(list(dumped["name"]["values"]), ["alice", "bob"])

    def test_dump_table_order_of_separately_retrieved_columns(self):
        # rows having the same value of a non-unique column are being returned in an arbitrary order, which can be
        # different for (e.g.) an indexed column, hence silently mixing the data of different rows
        saved = (kb.injection.data, conf.get("threads"), conf.get("technique"))
        try:
            conf.direct = False
            conf.threads, conf.technique = 1, None
            for technique in (PAYLOAD.TECHNIQUE.ERROR, PAYLOAD.TECHNIQUE.TIME):
                for unique, sortable, expected in ((True, 4, "id"), (False, 4, "id,data,notes,total"), (False, 2, "id,data"), (False, 0, "id")):
                    queries = []

                    def getValue(query, *args, **kwargs):
                        queries.append(query)
                        if "COUNT(DISTINCT" in query:
                            return unique
                        elif " x)=1" in query:
                            return re.search(r"ORDER BY ([\w,]+)", query).group(1).count(',') < sortable
                        elif "COUNT(*)" in query:
                            return "2"
                        else:
                            return [["1", "a", "b", "3"], ["1", "c", "d", "4"]] if technique == PAYLOAD.TECHNIQUE.ERROR else "1"

                    kb.injection.data = {technique: AttribDict({"title": "x", "where": 1, "vector": "x"})}
                    kb.data.dumpedTable = {}
                    conf.db, conf.tbl, conf.col = "testdb", "users", None
                    emod.inject.getValue = getValue
                    self._entries_with_cols(cols=("id", "data", "notes", "total")).dumpTable()
                    dumping = [_ for _ in queries if "COUNT(" not in _]
                    self.assertTrue(dumping)
                    for query in dumping:
                        self.assertEqual(re.search(r" ORDER BY ([^ ]+)", query).group(1), expected)
        finally:
            kb.injection.data, conf.threads, conf.technique = saved

    def test_dump_table_order_by_lob(self):
        # Note: LOB columns can't be used for ordering in their original form
        saved = (kb.injection.data, conf.get("threads"), emod.inject.checkBooleanExpression)
        try:
            conf.direct, conf.threads = False, 1
            set_dbms("SAP HANA")
            for cols, technique, expected in ((("BIO",), PAYLOAD.TECHNIQUE.BOOLEAN, r"CAST\(BIO AS NVARCHAR\(5000\)\)"), (("BIO", "ID"), PAYLOAD.TECHNIQUE.BOOLEAN, r"ID,CAST\(BIO AS NVARCHAR\(5000\)\)"), (("ID", "NAME"), PAYLOAD.TECHNIQUE.ERROR, "ID,NAME")):
                queries = []

                def getValue(query, *args, **kwargs):
                    if "COUNT(DISTINCT" in query:
                        return False
                    elif " x)=1" in query:
                        return not re.search(r"ORDER BY (\w+,)*BIO\b", query)
                    elif "COUNT(*)" in query:
                        return "2"
                    queries.append(query)
                    return [["1"] * len(cols)] * 2 if technique == PAYLOAD.TECHNIQUE.ERROR else "1"

                kb.injection.data = {technique: AttribDict({"title": "x", "where": 1, "vector": "x"})}
                kb.data.dumpedTable = {}
                conf.db, conf.tbl, conf.col = "APP", "USERS", None
                emod.inject.getValue = emod.inject.checkBooleanExpression = getValue
                self._entries_with_cols(db="APP", tbl="USERS", cols=cols).dumpTable()
                self.assertTrue(queries)
                for query in queries:
                    self.assertTrue(re.search(" ORDER BY %s" % expected, query), query)
        finally:
            kb.injection.data, conf.threads, emod.inject.checkBooleanExpression = saved

    def test_dump_table_geometry_on_old_mysql(self):
        # ST_AsText() is not available before MySQL 5.6 (i.e. its usage would end up with an error for the whole table)
        saved, savedDbms = kb.injection.data, kb.dbms
        try:
            conf.direct, kb.dbms = False, "MySQL"
            kb.injection.data = {PAYLOAD.TECHNIQUE.UNION: AttribDict({"title": "x", "where": 1, "vector": "x"})}
            for available in (True, False):
                queries = []

                def getValue(query, *args, **kwargs):
                    if "ST_AsText(NULL)" in query:
                        return "1" if available else None
                    queries.append((query, list(conf.binaryFields or [])))
                    return [["1", "x"]]

                conf.db, conf.tbl, conf.col = "testdb", "places", None
                emod.inject.getValue = getValue
                e = _TestEntriesSE()
                e.getColumnsResult = {"testdb": {"places": {"id": "int(11)", "g": "geometry"}}}
                e.dumpTable()
                self.assertTrue(queries)
                self.assertEqual("ST_AsText(g)" in queries[0][0], available)
                self.assertIn("g", queries[0][1])   # retrieved in hexadecimal form if not converted
        finally:
            kb.injection.data, kb.dbms = saved, savedDbms

    def test_dump_table_uses_foundData(self):
        e = _TestEntriesSE()
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = None
        emod.inject.getValue = lambda *a, **k: [["x"]]
        foundData = {"testdb": {"users": {"id": "int"}}}

        e.dumpTable(foundData=foundData)

        # foundData short-circuits column discovery: getColumns must not run.
        self.assertEqual(e.getColumnsCalls, [])
        self.assertIn("id", conf.dumper.tableValues[-1])

    def test_dump_table_no_columns_skips(self):
        e = _TestEntriesSE()
        e.getColumnsResult = {}     # discovery yields nothing
        conf.db = "testdb"
        conf.tbl = "ghost"
        conf.col = None
        emod.inject.getValue = lambda *a, **k: self.fail("should not fetch entries")

        e.dumpTable()
        # No columns => no values dumped.
        self.assertEqual(conf.dumper.tableValues, [])

    def test_dump_table_empty_entries(self):
        e = self._entries_with_cols(cols=("id",))
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = None
        emod.inject.getValue = lambda *a, **k: None     # no rows

        e.dumpTable()
        # Nothing retrieved => dumpedTable empty => dbTableValues not called.
        self.assertEqual(conf.dumper.tableValues, [])

    def test_dump_table_current_db(self):
        e = self._entries_with_cols(db="testdb", tbl="users", cols=("id",))
        conf.db = None              # triggers getCurrentDb() -> "testdb"
        conf.tbl = "users"
        conf.col = None
        emod.inject.getValue = lambda *a, **k: [["7"]]

        e.dumpTable()
        self.assertEqual(conf.db, "testdb")
        self.assertEqual(list(conf.dumper.tableValues[-1]["id"]["values"]), ["7"])

    def test_dump_table_multiple_db_error(self):
        e = _TestEntriesSE()
        conf.db = "a,b"
        conf.tbl = "users"
        conf.col = None
        from lib.core.exception import SqlmapMissingMandatoryOptionException
        self.assertRaises(SqlmapMissingMandatoryOptionException, e.dumpTable)

    def test_dump_table_get_tables_when_no_tbl(self):
        e = _TestEntriesSE()
        e.getTablesResult = {"testdb": ["users"]}
        e.getColumnsResult = {"testdb": {"users": {"id": "int"}}}
        conf.db = "testdb"
        conf.tbl = None
        conf.col = None
        emod.inject.getValue = lambda *a, **k: [["42"]]

        e.dumpTable()
        # Tables were discovered via getTables, then the row dumped.
        self.assertEqual(list(conf.dumper.tableValues[-1]["id"]["values"]), ["42"])

    # --- dumpAll: single-db delegation --------------------------------------

    def test_dump_all_single_db_delegates(self):
        e = self._entries_with_cols(db="testdb", tbl="users", cols=("id",))
        # dumpAll with db set & tbl None must delegate straight to dumpTable.
        conf.db = "testdb"
        conf.tbl = None
        conf.col = None
        e.getTablesResult = {"testdb": ["users"]}
        emod.inject.getValue = lambda *a, **k: [["9"]]

        e.dumpAll()
        self.assertTrue(conf.dumper.tableValues)


# --------------------------------------------------------------------------- #
# Helpers/base from tests/test_generic_more.py (inband dump branches)
# --------------------------------------------------------------------------- #

class _RecordingDumperGM(object):
    """Recording stand-in for conf.dumper (no printing / file writing)."""

    def __init__(self):
        self.tableValues = []
        self.sqlQueries = []

    def dbTableValues(self, tableValues):
        self.tableValues.append(tableValues)

    def sqlQuery(self, query, queryRes):
        self.sqlQueries.append((query, queryRes))


class _TestEntriesGM(Entries):
    """Entries with cross-mixin collaborators stubbed.

    forceDbmsEnum / getCurrentDb / getColumns / getTables are normally supplied by
    sibling mixins; we emulate column/table discovery by populating kb.data.cached*
    from canned attributes, exactly as the production plugins do.
    """

    def __init__(self):
        Entries.__init__(self)
        self.getColumnsResult = {}     # assigned to kb.data.cachedColumns
        self.getTablesResult = {}      # assigned to kb.data.cachedTables
        self.getColumnsCalls = []
        self.getTablesCalls = 0

    def forceDbmsEnum(self):
        pass

    def getCurrentDb(self):
        return "testdb"

    def getColumns(self, onlyColNames=False, colTuple=None, bruteForce=None, dumpMode=False):
        self.getColumnsCalls.append((conf.db, conf.tbl))
        kb.data.cachedColumns = dict(self.getColumnsResult)

    def getTables(self, bruteForce=None):
        self.getTablesCalls += 1
        kb.data.cachedTables = dict(self.getTablesResult)


class _GenericBase(unittest.TestCase):
    """Snapshot/restore for everything the generic mixins touch."""

    _CONF_KEYS = (
        "db", "tbl", "col", "direct", "batch", "exclude", "search",
        "disableHashing", "noKeyset", "keyset", "forcePivoting", "dumpWhere",
        "tmpPath", "sqlQuery", "sqlFile", "regKey", "regVal", "regData",
        "regType", "osPwn", "osShell", "cleanup", "privEsc",
    )

    def setUp(self):
        self._saved_conf = {k: conf.get(k) for k in self._CONF_KEYS}
        self._saved_dumper = conf.get("dumper")

        self._saved_getValue = {
            emod: emod.inject.getValue,
            cmod: cmod.inject.getValue,
            mmod: mmod.inject.getValue,
        }
        self._saved_goStacked = {
            cmod: cmod.inject.goStacked,
            mmod: mmod.inject.goStacked,
        }
        self._saved_emod_readInput = emod.readInput
        self._saved_mmod_readInput = mmod.readInput

        self._saved_kb = {
            "cachedColumns": kb.data.get("cachedColumns"),
            "cachedTables": kb.data.get("cachedTables"),
            "dumpedTable": kb.data.get("dumpedTable"),
            "has_information_schema": kb.data.get("has_information_schema"),
            "dumpKeyboardInterrupt": kb.get("dumpKeyboardInterrupt"),
            "permissionFlag": kb.get("permissionFlag"),
            "hintValue": kb.get("hintValue"),
            "injection_data": kb.injection.data,
            "bannerFp": kb.get("bannerFp"),
            "os": kb.get("os"),
        }
        self._saved_forceDbms = kb.get("forcedDbms")

        conf.direct = True
        conf.batch = True
        conf.exclude = None
        conf.search = False
        conf.disableHashing = True
        conf.noKeyset = True
        conf.keyset = False
        conf.forcePivoting = False
        conf.dumpWhere = None
        conf.dumper = _RecordingDumperGM()

        kb.data.cachedColumns = {}
        kb.data.cachedTables = {}
        kb.data.dumpedTable = {}
        kb.data.has_information_schema = True
        kb.dumpKeyboardInterrupt = False
        kb.permissionFlag = False

        def _readInput(message, default=None, checkBatch=True, boolean=False):
            if boolean:
                return default in (None, 'Y', 'y', True)
            return default

        emod.readInput = _readInput
        mmod.readInput = _readInput

    def tearDown(self):
        for k, v in self._saved_conf.items():
            conf[k] = v
        conf.dumper = self._saved_dumper

        for mod, fn in self._saved_getValue.items():
            mod.inject.getValue = fn
        for mod, fn in self._saved_goStacked.items():
            mod.inject.goStacked = fn
        emod.readInput = self._saved_emod_readInput
        mmod.readInput = self._saved_mmod_readInput

        kb.data.cachedColumns = self._saved_kb["cachedColumns"]
        kb.data.cachedTables = self._saved_kb["cachedTables"]
        kb.data.dumpedTable = self._saved_kb["dumpedTable"]
        kb.data.has_information_schema = self._saved_kb["has_information_schema"]
        kb.dumpKeyboardInterrupt = self._saved_kb["dumpKeyboardInterrupt"]
        kb.permissionFlag = self._saved_kb["permissionFlag"]
        kb.hintValue = self._saved_kb["hintValue"]
        kb.injection.data = self._saved_kb["injection_data"]
        kb.bannerFp = self._saved_kb["bannerFp"]
        kb.os = self._saved_kb["os"]
        kb.forcedDbms = self._saved_forceDbms

    @staticmethod
    def _force_os(os_name):
        # Backend.setOs only assigns when kb.os is currently None; reset first so
        # tests can deterministically pin the back-end OS.
        kb.os = None
        Backend.setOs(os_name)


class TestEntriesDumpTable(_GenericBase):
    def _entries(self, db="testdb", tbl="users", cols=("id", "name")):
        e = _TestEntriesGM()
        e.getColumnsResult = {db: {tbl: {c: "varchar" for c in cols}}}
        return e

    def test_exclude_filters_columns(self):
        set_dbms("MySQL")
        e = self._entries(cols=("id", "secret"))
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = None
        conf.exclude = "secret"
        emod.inject.getValue = lambda *a, **k: [["1"]]

        e.dumpTable()
        dumped = conf.dumper.tableValues[-1]
        self.assertIn("id", dumped)
        self.assertNotIn("secret", dumped)

    def test_exclude_filters_quoted_columns(self):
        set_dbms("MySQL")
        e = self._entries(cols=("id", "`order`"))
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = None
        conf.exclude = r"\A(?:order)\Z"
        emod.inject.getValue = lambda *a, **k: [["1"]]

        e.dumpTable()
        self.assertEqual([_ for _ in conf.dumper.tableValues[-1] if _ != "__infos__"], ["id"])
    def test_dump_found_chosen_quoted(self):
        # user picks from the displayed (i.e. unquoted) names
        set_dbms("MySQL")
        e = _TestEntriesGM()
        dumped = []
        e.dumpTable = lambda *a, **k: dumped.append((conf.db, conf.tbl))
        emod.readInput = lambda message, default=None, checkBatch=True, boolean=False: True if boolean else ("my-db" if "database(s)" in message else "my table, users")
        e.dumpFoundTables({"`my-db`": ["`my table`", "users", "foo"], "testdb": ["users"]})
        self.assertEqual(dumped, [("`my-db`", "`my table`"), ("`my-db`", "users")])
        del dumped[:]
        e.dumpFoundColumn({"`my-db`": {"`my table`": {"id": None}, "foo": {"id": None}}, "testdb": {"users": {"id": None}}}, None, '1')
        self.assertEqual(dumped, [("`my-db`", "`my table`")])

    def test_mixed_case_names(self):
        # neither table nor column can be reached without quotes
        for dbms in ("Oracle", "Firebird", "IBM DB2", "H2", "HSQLDB", "Apache Derby", "SAP HANA", "Altibase"):
            set_dbms(dbms)
            queries = []
            emod.inject.getValue = lambda query, *a, **k: queries.append(query) or [["1", "foo"]]
            conf.db, conf.tbl, conf.col = "APP", '"OrderItem"', None
            self._entries(db="APP", tbl='"OrderItem"', cols=("ID", '"userName"')).dumpTable()
            self.assertTrue(queries and all('"OrderItem"' in _ and '"userName"' in _ for _ in queries), msg="%s: %s" % (dbms, queries))

    def test_preprocessed_quoted_column(self):
        # special column types need the preprocessing regardless of the column name
        saved, kb.dbms = kb.dbms, None
        self.addCleanup(kb.__setitem__, "dbms", saved)
        for dbms, type_, column, expected in (("Oracle", "XMLTYPE", '"myDoc"', '("myDoc").getStringVal()'), ("Oracle", "XMLTYPE", "DOC", "(DOC).getStringVal()")):
            set_dbms(dbms)
            kb.dbms = dbms
            queries = []
            emod.inject.getValue = lambda query, *a, **k: queries.append(query) or [["1", "foo"]]
            conf.db, conf.tbl, conf.col = '"T1"' if dbms == "Oracle" else "T1", "T2", None
            db, tbl = safeSQLIdentificatorNaming(conf.db), safeSQLIdentificatorNaming(conf.tbl, True)
            e = self._entries()
            e.getColumnsResult = {db: {tbl: {"ID": "int", column: type_}}}
            e.dumpTable()
            self.assertTrue(any(expected in _ for _ in queries), msg="%s: %s" % (expected, queries))

    def test_binary_fields_quoted(self):
        # user provided names have to match the (safe) ones used while dumping
        saved = conf.get("binaryFields")
        try:
            for dbms, provided, column in (("Oracle", "photo", "PHOTO"), ("Oracle", '"userPhoto"', '"userPhoto"'), ("PostgreSQL", "userPhoto", '"userPhoto"'), ("MySQL", "order", "`order`"), ("MySQL", "photo", "photo")):
                set_dbms(dbms)
                conf.binaryFields = [provided]
                found = []
                emod.inject.getValue = lambda *a, **k: found.append(list(conf.binaryFields)) or [["1", "foo"]]
                conf.db, conf.tbl, conf.col = '"T1"', '"T2"', None
                self._entries(db=safeSQLIdentificatorNaming(conf.db), tbl=safeSQLIdentificatorNaming(conf.tbl, True), cols=("ID", column)).dumpTable()
                self.assertTrue(found and all(_ == [column] for _ in found), msg="%s: %s" % (column, found))
                self.assertEqual(conf.binaryFields, [provided])
        finally:
            conf.binaryFields = saved

    def test_dump_found_chosen_letter_case(self):
        set_dbms("Oracle")
        e = _TestEntriesGM()
        dumped = []
        e.dumpTable = lambda *a, **k: dumped.append((conf.db, conf.tbl))
        emod.readInput = lambda message, default=None, checkBatch=True, boolean=False: True if boolean else ("app" if "database(s)" in message else "OrderItem, users")
        e.dumpFoundTables({"APP": ['"OrderItem"', "ORDERITEM", "USERS"]})
        self.assertEqual(dumped, [("APP", '"OrderItem"'), ("APP", "USERS")])

    def test_direct_start_stop(self):
        set_dbms("MySQL")
        rows = [["1", "luther"], ["2", "fluffy"], ["3", "wu"]]
        emod.inject.getValue = lambda *a, **k: rows
        self.addCleanup(conf.__setitem__, "limitStart", conf.get("limitStart"))
        self.addCleanup(conf.__setitem__, "limitStop", conf.get("limitStop"))
        for start, stop, expected in ((None, None, ["1", "2", "3"]), (2, 2, ["2"]), (2, None, ["2", "3"]), (None, 1, ["1"]), (9, None, [])):
            conf.db, conf.tbl, conf.col = "testdb", "users", None
            conf.limitStart, conf.limitStop = start, stop
            del conf.dumper.tableValues[:]
            self._entries().dumpTable()
            self.assertEqual(list(conf.dumper.tableValues[-1]["id"]["values"]) if conf.dumper.tableValues else [], expected)

    def test_direct_mssql_and_sybase_retrieve_whole_rows(self):
        for dbms in ("Microsoft SQL Server", "Sybase"):
            set_dbms(dbms)
            queries = []
            emod.inject.getValue = lambda query, *a, **k: queries.append(query) or [["1", "luther"], ["10", "fluffy"]]
            conf.db, conf.tbl, conf.col = "testdb", "users", None
            del conf.dumper.tableValues[:]
            kb.data.dumpedTable = {}
            self._entries(tbl="dbo.users").dumpTable()
            self.assertEqual(len(queries), 1, msg=dbms)
            self.assertEqual(list(conf.dumper.tableValues[-1]["id"]["values"]), ["1", "10"], msg=dbms)

    def _mssql_error_dump(self, count):
        set_dbms("Microsoft SQL Server")
        queries = []

        def gv(query, *a, **k):
            queries.append(query)
            if k.get("expected") == EXPECTED.BOOL:
                return "DISTINCT" not in query          # i.e. no unique column
            return count if k.get("expected") == EXPECTED.INT or "COUNT(*)" in query else "x"

        saved, emod.isTechniqueAvailable = emod.isTechniqueAvailable, lambda technique: technique == emod.PAYLOAD.TECHNIQUE.ERROR
        emod.inject.getValue = gv
        conf.db, conf.tbl, conf.col, conf.direct = "testdb", "users", None, False
        try:
            self._entries(tbl="dbo.users").dumpTable()
        finally:
            emod.isTechniqueAvailable = saved

        return queries

    def test_mssql_count_without_database(self):
        saved, queries = kb.injection.data, []
        set_dbms("Microsoft SQL Server")
        emod.inject.getValue = lambda query, *a, **k: queries.append(query) or "0"
        conf.db, conf.tbl, conf.col, conf.direct = "", "users", None, False
        kb.injection.data = {emod.PAYLOAD.TECHNIQUE.BOOLEAN: {"title": "AND boolean-based blind"}}
        entries = self._entries(db="", tbl="dbo.users")
        entries.getCurrentDb = lambda: None
        try:
            entries.dumpTable()
        finally:
            kb.injection.data = saved
        self.assertTrue(queries)
        self.assertTrue(all("SELECT" in _ for _ in queries), queries)

    def test_mssql_error_empty_table(self):
        self._mssql_error_dump("0")
        self.assertEqual(conf.dumper.tableValues, [])

    def test_mssql_error_stable_order(self):
        queries = [_ for _ in self._mssql_error_dump("2") if _.startswith("SELECT ") and "ROW_NUMBER()" in _]
        self.assertEqual(len(queries), 4)
        for query in queries:
            self.assertIn("(ORDER BY id,name)", query)
        self.assertEqual(conf.dumper.tableValues[-1]["__infos__"]["count"], 2)

    def test_exclude_all_columns_skips(self):
        set_dbms("MySQL")
        e = self._entries(cols=("secret",))
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = None
        conf.exclude = "secret"
        emod.inject.getValue = lambda *a, **k: self.fail("should not fetch entries")

        e.dumpTable()
        # all columns excluded => "no usable column names" => nothing dumped
        self.assertEqual(conf.dumper.tableValues, [])

    def test_dumpwhere_rewrites_query(self):
        set_dbms("MySQL")
        e = self._entries(cols=("id",))
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = None
        conf.dumpWhere = "id>5"
        captured = {}

        def gv(query, *a, **k):
            captured["query"] = query
            return [["9"]]

        emod.inject.getValue = gv
        e.dumpTable()
        # agent.whereQuery folds conf.dumpWhere into the dump query
        self.assertIn("id>5", captured["query"])
        self.assertEqual(list(conf.dumper.tableValues[-1]["id"]["values"]), ["9"])

    def test_disablehashing_false_path(self):
        # conf.disableHashing False => attackDumpedTable() is invoked; with no
        # hashes present it must complete without raising and still emit values.
        set_dbms("MySQL")
        e = self._entries(cols=("id", "name"))
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = None
        conf.disableHashing = False
        emod.inject.getValue = lambda *a, **k: [["1", "alice"]]

        # Spy on attackDumpedTable: with disableHashing False it MUST be invoked
        # after the values are dumped. A recorder replaces it so we can assert the
        # call happened (and no real dictionary attack runs).
        saved_attack = emod.attackDumpedTable
        calls = {"n": 0}
        emod.attackDumpedTable = lambda *a, **k: calls.__setitem__("n", calls["n"] + 1)
        try:
            e.dumpTable()
        finally:
            emod.attackDumpedTable = saved_attack

        self.assertEqual(calls["n"], 1)
        self.assertEqual(conf.dumper.tableValues[-1]["__infos__"]["count"], 1)

    def test_missing_columns_skips_table(self):
        # getColumns yields nothing for the targeted table => skip without fetching.
        set_dbms("MySQL")
        e = _TestEntriesGM()
        e.getColumnsResult = {"testdb": {"other": {"id": "int"}}}
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = None
        emod.inject.getValue = lambda *a, **k: self.fail("should not fetch entries")

        e.dumpTable()
        self.assertEqual(conf.dumper.tableValues, [])

    def test_multiple_tables_one_dumped(self):
        set_dbms("MySQL")
        e = _TestEntriesGM()
        e.getColumnsResult = {"testdb": {"users": {"id": "int"}, "posts": {"pid": "int"}}}
        conf.db = "testdb"
        conf.tbl = "users,posts"
        conf.col = None
        emod.inject.getValue = lambda *a, **k: [["1"]]

        e.dumpTable()
        # both tables share the same cachedColumns dict => both dumped
        tables = [tv["__infos__"]["table"] for tv in conf.dumper.tableValues]
        self.assertIn("users", tables)
        self.assertIn("posts", tables)

    def test_metadb_suffix_db(self):
        # A db whose name carries the METADB_SUFFIX must not get a "db" prefix in
        # kb.dumpTable, and dumping still succeeds.
        from lib.core.settings import METADB_SUFFIX
        set_dbms("MySQL")
        metadb = "x%s" % METADB_SUFFIX
        e = self._entries(db=metadb, tbl="t", cols=("c",))
        conf.db = metadb
        conf.tbl = "t"
        conf.col = None
        emod.inject.getValue = lambda *a, **k: [["v"]]

        e.dumpTable()
        self.assertEqual(list(conf.dumper.tableValues[-1]["c"]["values"]), ["v"])

    def test_preprocessed_binary_and_lob_columns(self):
        # preprocessed form has to be recognized as binary too (e.g. MSSQL's image), while LOBs (and hexed BLOBs) can't be longer than VARCHAR2
        saved = kb.dbms, conf.get("binaryFields"), conf.get("direct"), emod.isTechniqueAvailable
        try:
            conf.direct, emod.isTechniqueAvailable = None, lambda technique: technique == emod.PAYLOAD.TECHNIQUE.ERROR
            for dbms, type_, expected, binary in (("Oracle", "BLOB", "DBMS_LOB.SUBSTR(DOC,1900,1)", True), ("Oracle", "CLOB", "DBMS_LOB.SUBSTR(DOC,FLOOR(3800*LENGTH(DBMS_LOB.SUBSTR(DOC,1266,1))/LENGTHB(DBMS_LOB.SUBSTR(DOC,1266,1))),1)", False), ("Oracle", "BINARY_DOUBLE", "DOC", False), ("Oracle", "DATE", "TO_CHAR(DOC,'YYYY-MM-DD HH24:MI:SS')", False), ("Presto", "array(integer)", "JSON_FORMAT(CAST(DOC AS JSON))", False), ("Presto", "json", "JSON_FORMAT(CAST(DOC AS JSON))", False), ("Microsoft SQL Server", "image", "CONVERT(VARBINARY(MAX),DOC)", True)):
                set_dbms(dbms)
                kb.dbms = dbms
                conf.binaryFields = None
                found = []
                emod.inject.getValue = lambda query, *a, **k: found.append((query, list(conf.binaryFields or []))) or [["1", "foo"]]
                conf.db, conf.tbl, conf.col = "T1", "T2", None
                e = self._entries()
                e.getColumnsResult = {safeSQLIdentificatorNaming(conf.db): {safeSQLIdentificatorNaming(conf.tbl, True): {"ID": "int", "DOC": type_}}}
                e.dumpTable()
                self.assertTrue(any(expected in _[0] or expected in _[1] for _ in found), msg="%s: %s" % (type_, found))
                self.assertEqual(expected in found[0][1], binary, msg="%s: %s" % (type_, found))
                self.assertFalse(conf.binaryFields)
        finally:
            kb.dbms, conf.binaryFields, conf.direct, emod.isTechniqueAvailable = saved

    def test_direct_binary_columns_not_preprocessed(self):
        # in direct mode bare name is turned into the hex form, thus preprocessed one would be converted twice (e.g. MSSQL's image)
        saved = kb.dbms, conf.get("binaryFields"), conf.get("direct")
        try:
            set_dbms("Microsoft SQL Server")
            kb.dbms = "Microsoft SQL Server"
            conf.direct, conf.binaryFields = "mssql://foo:bar@127.0.0.1:1433/T1", None
            found = []
            emod.inject.getValue = lambda query, *a, **k: found.append(query) or [["1", "foo", "2"]]
            conf.db, conf.tbl, conf.col = "T1", "T2", None
            e = self._entries()
            e.getColumnsResult = {safeSQLIdentificatorNaming(conf.db): {safeSQLIdentificatorNaming(conf.tbl, True): {"ID": "int", "DOC": "image", "AMOUNT": "money"}}}
            e.dumpTable()
            self.assertTrue(any("CONVERT(NVARCHAR(50),AMOUNT,2),DOC,ID" in _ for _ in found), msg=found)
        finally:
            kb.dbms, conf.binaryFields, conf.direct = saved


class TestEntriesDumpAll(_GenericBase):
    def test_dumpall_multiple_dbs_tables(self):
        set_dbms("MySQL")
        e = _TestEntriesGM()
        conf.db = None
        conf.tbl = None
        conf.col = None
        e.getTablesResult = {"db1": ["t1"], "db2": ["t2"]}
        # dumpTable re-discovers columns per (db, tbl); supply both.
        e.getColumnsResult = {
            "db1": {"t1": {"a": "int"}},
            "db2": {"t2": {"b": "int"}},
        }
        emod.inject.getValue = lambda *a, **k: [["x"]]

        e.dumpAll()
        # Every table contributed a values batch.
        self.assertEqual(len(conf.dumper.tableValues), 2)

    def test_dumpall_list_cached_tables(self):
        # cachedTables as a bare list => wrapped under {None: [...]}.
        set_dbms("MySQL")
        e = _TestEntriesGM()
        conf.db = None
        conf.tbl = None
        conf.col = None

        # getTables sets cachedTables; emulate the list shape directly.
        class _ListTables(_TestEntriesGM):
            def getTables(self_inner, bruteForce=None):
                kb.data.cachedTables = ["users"]

        e = _ListTables()
        # dumpAll wraps a bare list as {None: [...]}; dumpTable then resolves the
        # None db via getCurrentDb() -> "testdb", so columns live under "testdb".
        e.getColumnsResult = {"testdb": {"users": {"id": "int"}}}
        emod.inject.getValue = lambda *a, **k: [["1"]]

        e.dumpAll()
        self.assertTrue(conf.dumper.tableValues)
        # The bare-list None db must be resolved via getCurrentDb() -> "testdb"
        # before the dump; assert the dumped __infos__ carries the real db (not
        # None) for the requested "users" table.
        infos = conf.dumper.tableValues[-1]["__infos__"]
        self.assertEqual(infos["db"], "testdb")
        self.assertEqual(infos["table"], "users")

    def test_dumpall_exclude_skips_table(self):
        set_dbms("MySQL")
        e = _TestEntriesGM()
        conf.db = None
        conf.tbl = None
        conf.col = None
        conf.exclude = "secret"
        e.getTablesResult = {"db1": ["secret", "users"]}
        e.getColumnsResult = {"db1": {"users": {"id": "int"}, "secret": {"id": "int"}}}
        emod.inject.getValue = lambda *a, **k: [["1"]]

        e.dumpAll()
        tables = [tv["__infos__"]["table"] for tv in conf.dumper.tableValues]
        self.assertIn("users", tables)
        self.assertNotIn("secret", tables)


class TestEntriesDumpFound(_GenericBase):
    def _entries(self):
        e = _TestEntriesGM()
        e.getColumnsResult = {"testdb": {"users": {"id": "int"}}}
        return e

    def test_dump_found_tables_yes_all(self):
        set_dbms("MySQL")
        e = self._entries()
        emod.inject.getValue = lambda *a, **k: [["1"]]
        # batch readInput -> 'Y' (boolean True) and 'a'/'a' for db/table choices.
        e.dumpFoundTables({"testdb": ["users"]})
        self.assertTrue(conf.dumper.tableValues)
        # The interactive selection must dump the REQUESTED db/table, not just
        # "something": assert the dumped __infos__ maps to testdb.users.
        infos = conf.dumper.tableValues[-1]["__infos__"]
        self.assertEqual(infos["db"], "testdb")
        self.assertEqual(infos["table"], "users")

    def test_dump_found_tables_declined(self):
        set_dbms("MySQL")
        e = self._entries()

        def _no(message, default=None, checkBatch=True, boolean=False):
            if boolean:
                return False
            return default

        emod.readInput = _no
        emod.inject.getValue = lambda *a, **k: self.fail("must not dump when declined")
        e.dumpFoundTables({"testdb": ["users"]})
        self.assertEqual(conf.dumper.tableValues, [])

    def test_dump_found_column_yes_all(self):
        set_dbms("MySQL")
        e = self._entries()
        emod.inject.getValue = lambda *a, **k: [["1"]]
        dbs = {"testdb": {"users": {"id": "int"}}}
        e.dumpFoundColumn(dbs, foundCols=None, colConsider='1')
        self.assertTrue(conf.dumper.tableValues)
        # The selection must dump the REQUESTED db/table mapping, not just
        # "something": assert the dumped __infos__ maps to testdb.users.
        infos = conf.dumper.tableValues[-1]["__infos__"]
        self.assertEqual(infos["db"], "testdb")
        self.assertEqual(infos["table"], "users")


# --------------------------------------------------------------------------- #
# Helpers/base from tests/test_generic_enum_more.py (inference branches)
# --------------------------------------------------------------------------- #

class _RecordingDumperInf(object):
    def __init__(self):
        self.tableValues = []

    def dbTableValues(self, tableValues):
        self.tableValues.append(tableValues)


class _TestEntriesInf(Entries):
    def __init__(self):
        Entries.__init__(self)
        self.getColumnsResult = {}
        self.getTablesResult = {}

    def forceDbmsEnum(self):
        pass

    def getCurrentDb(self):
        return "testdb"

    def getColumns(self, onlyColNames=False, colTuple=None, bruteForce=None, dumpMode=False):
        kb.data.cachedColumns = dict(self.getColumnsResult)

    def getTables(self, bruteForce=None):
        kb.data.cachedTables = dict(self.getTablesResult)


class _EntriesBase(unittest.TestCase):
    _CONF_KEYS = ("db", "tbl", "col", "direct", "technique", "exclude", "search",
                  "disableHashing", "noKeyset", "keyset", "forcePivoting", "dumpWhere")

    def setUp(self):
        self._saved_conf = {k: conf.get(k) for k in self._CONF_KEYS}
        self._saved_dumper = conf.get("dumper")
        self._gv = emod.inject.getValue
        self._cbe = emod.inject.checkBooleanExpression
        self._readInput = emod.readInput
        self._saved_has_is = kb.data.get("has_information_schema")
        self._saved_cachedColumns = kb.data.get("cachedColumns")
        self._saved_cachedTables = kb.data.get("cachedTables")
        self._saved_dumpedTable = kb.data.get("dumpedTable")
        self._saved_dumpKbInt = kb.get("dumpKeyboardInterrupt")
        self._saved_permissionFlag = kb.get("permissionFlag")
        self._saved_injection_data = kb.injection.data

        set_dbms("MySQL")
        conf.direct = False
        conf.technique = None
        conf.exclude = None
        conf.search = False
        conf.disableHashing = True
        conf.noKeyset = True
        conf.keyset = False
        conf.forcePivoting = False
        conf.dumpWhere = None
        conf.dumper = _RecordingDumperInf()

        kb.data.has_information_schema = True
        kb.data.cachedColumns = {}
        kb.data.cachedTables = {}
        kb.data.dumpedTable = {}
        kb.dumpKeyboardInterrupt = False
        kb.permissionFlag = False
        kb.injection.data = {PAYLOAD.TECHNIQUE.BOOLEAN: {"title": "AND boolean-based blind"}}

        emod.readInput = lambda *a, **k: (k.get("default") if k.get("default") is not None else (a[1] if len(a) > 1 else None))

    def tearDown(self):
        for k, v in self._saved_conf.items():
            conf[k] = v
        conf.dumper = self._saved_dumper
        emod.inject.getValue = self._gv
        emod.inject.checkBooleanExpression = self._cbe
        emod.readInput = self._readInput
        kb.data.has_information_schema = self._saved_has_is
        kb.data.cachedColumns = self._saved_cachedColumns
        kb.data.cachedTables = self._saved_cachedTables
        kb.data.dumpedTable = self._saved_dumpedTable
        kb.dumpKeyboardInterrupt = self._saved_dumpKbInt
        kb.permissionFlag = self._saved_permissionFlag
        kb.injection.data = self._saved_injection_data


class TestEntriesInference(_EntriesBase):
    def _entries(self, db="testdb", tbl="users", cols=("id", "name")):
        e = _TestEntriesInf()
        e.getColumnsResult = {db: {tbl: {c: "varchar" for c in cols}}}
        return e

    def test_dump_table_inference_sqlite_without_rowid(self):
        # column "rowid" doesn't exist in views and WITHOUT ROWID tables, thus everything used to be dumped as blank
        import sqlite3
        connection = sqlite3.connect(":memory:")
        connection.execute("CREATE TABLE t1(id INTEGER, name TEXT)")
        connection.execute("CREATE TABLE t2(id INTEGER, name TEXT, PRIMARY KEY(id, name)) WITHOUT ROWID")
        for table in ("t1", "t2"):
            connection.executemany("INSERT INTO %s VALUES(?, ?)" % table, ((2, "b"), (1, "c"), (1, "a")))

        def gv(query, *a, **k):
            try:
                return "%s" % connection.execute(query).fetchone()[0]
            except sqlite3.Error:
                return None

        check = emod.inject.checkBooleanExpression
        emod.inject.getValue = gv
        emod.inject.checkBooleanExpression = lambda expression, *a, **k: gv("SELECT %s" % expression) == "1"
        try:
            set_dbms("SQLite")
            for table, order in (("t1", "2b1c1a"), ("t2", "1a1c2b")):
                e = self._entries(cols=("id", "name"))
                conf.db, conf.tbl, conf.col = "testdb", table, None
                e.getColumnsResult = {"testdb": {table: {"id": "INTEGER", "name": "TEXT"}}}
                e.dumpTable()
                dumped = conf.dumper.tableValues[-1]
                self.assertEqual("".join("%s%s" % _ for _ in zip(dumped["id"]["values"], dumped["name"]["values"])), order)
        finally:
            emod.inject.checkBooleanExpression = check
            connection.close()

    def test_dump_table_inference_db2(self):
        # rows have to be ordered by the column itself, not by its (casted) value
        queries = []
        set_dbms("IBM DB2")
        e = self._entries()
        conf.db, conf.tbl, conf.col = "TESTDB", "USERS", None
        e.getColumnsResult = {"TESTDB": {"USERS": {"id": "INTEGER", "name": "VARCHAR(100)"}}}
        kb.data.cachedColumns = e.getColumnsResult
        emod.inject.getValue = lambda query, *a, **k: queries.append(query) or "1"
        e.dumpTable()
        self.assertTrue(any(re.search(r"^SELECT id FROM \(SELECT ROW_NUMBER\(\) OVER \(ORDER BY \w+\) AS CAP,testdb\.users\.\* FROM testdb\.users\) AS qq WHERE CAP=1$", _, re.I) for _ in queries), queries)

    def test_dump_table_inference_column_pivot(self):
        # Blind dump (conf.direct=False, BOOLEAN available): a row count, then one
        # value per (index, column). Assert the per-column pivoted values match.
        set_dbms("MySQL")
        e = self._entries(cols=("id", "name"))
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = None

        # data[index][column] -> value. 2 rows, columns id/name.
        data = {0: {"id": "1", "name": "alice"}, 1: {"id": "2", "name": "bob"}}

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return "2"   # row count
            elif k.get("expected") == EXPECTED.BOOL:
                return True
            # MySQL blind cell query: 'SELECT <col> FROM testdb.users ORDER BY ...
            # LIMIT <index>,1'. The row index is the LIMIT offset; the column is the
            # SELECT projection.
            import re as _re
            idx = int(_re.search(r"LIMIT\s+(\d+)\s*,\s*1", query).group(1))
            proj = query.split(" FROM ", 1)[0]
            col = "name" if "name" in proj else "id"
            return data[idx][col]

        emod.inject.getValue = gv
        e.dumpTable()
        dumped = conf.dumper.tableValues[-1]
        self.assertEqual(dumped["__infos__"]["count"], 2)
        self.assertEqual(list(dumped["id"]["values"]), ["1", "2"])
        self.assertEqual(list(dumped["name"]["values"]), ["alice", "bob"])

    def test_dump_table_inference_interrupted(self):
        # value that was not retrieved must not look like a NULL
        set_dbms("MySQL")

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return "2"
            elif k.get("expected") == EXPECTED.BOOL:
                return True
            column, index = re.search(r"SELECT (\w+) .+ LIMIT (\d+)", query).groups()
            if (column, index) == ("name", "1"):
                raise KeyboardInterrupt
            return "%s%s" % (column, index)

        emod.inject.getValue = gv
        e = self._entries(cols=("id", "name"))
        conf.db, conf.tbl, conf.col = "testdb", "users", None
        e.dumpTable()
        dumped = conf.dumper.tableValues[-1]
        self.assertEqual((list(dumped["id"]["values"]), list(dumped["name"]["values"]), dumped["__infos__"]["count"]), (["id0"], ["name0"], 1))

    def test_dump_table_inference_parallel(self):
        # cells of all rows are being retrieved at once, where in case of Ctrl+C only the complete rows are to be kept
        set_dbms("MySQL")
        original, threads = emod.inject._threadedInferenceValues, conf.threads
        emod.inject.getValue = lambda query, *a, **k: "3" if k.get("expected") == EXPECTED.INT else True

        try:
            conf.threads = 4
            for interrupted, conf.api in ((False, False), (True, False), (True, True)):
                def values(builder, tasks, *a, **k):
                    retVal = ["%s%s" % re.search(r"SELECT (\w+) .+ LIMIT (\d+)", builder(_)).groups() for _ in tasks]
                    if interrupted:
                        kb.dumpKeyboardInterrupt = True
                        retVal[3] = None
                    return retVal

                emod.inject._threadedInferenceValues = values
                e = self._entries()
                conf.db, conf.tbl, conf.col = "testdb", "users", None
                kb.dumpKeyboardInterrupt = False
                e.dumpTable()
                dumped = conf.dumper.tableValues[-1]
                for column in ("id", "name"):
                    self.assertEqual(list(dumped[column]["values"]), ["%s%d" % (column, _) for _ in ((0,) if conf.api else (0, 2) if interrupted else (0, 1, 2))])
        finally:
            emod.inject._threadedInferenceValues, conf.threads, conf.api = original, threads, None

    def test_dump_table_inference_keyset_giving_up_falls_back(self):
        # A keyset walk that gives up mid-table hands back None (issue #6097: a key value that did
        # not come back). The table must then be dumped by the standard OFFSET path IN FULL - a
        # short table would otherwise be presented as the whole thing.
        set_dbms("MySQL")
        e = self._entries(cols=("id", "name"))
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = None
        conf.noKeyset = False
        conf.keyset = True                          # keyset regardless of the row-count threshold

        savedResolve, savedDump = emod.resolveKeysetCursor, emod.keysetDumpTable
        attempted = []
        emod.resolveKeysetCursor = lambda tbl, colList: ["id"]
        emod.keysetDumpTable = lambda *a, **k: attempted.append(a) or None   # gave up, nothing kept

        data = {0: {"id": "1", "name": "alice"}, 1: {"id": "2", "name": "bob"}}

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return "2"
            elif k.get("expected") == EXPECTED.BOOL:
                return True
            import re as _re
            idx = int(_re.search(r"LIMIT\s+(\d+)\s*,\s*1", query).group(1))
            proj = query.split(" FROM ", 1)[0]
            return data[idx]["name" if "name" in proj else "id"]

        emod.inject.getValue = gv

        try:
            e.dumpTable()
        finally:
            emod.resolveKeysetCursor, emod.keysetDumpTable = savedResolve, savedDump

        self.assertEqual(len(attempted), 1)         # the walk really was tried, then discarded
        dumped = conf.dumper.tableValues[-1]
        self.assertEqual(dumped["__infos__"]["count"], 2)
        self.assertEqual(list(dumped["id"]["values"]), ["1", "2"])
        self.assertEqual(list(dumped["name"]["values"]), ["alice", "bob"])

    def test_dump_table_inference_empty_table(self):
        # A zero row count in the inference path yields empty per-column value
        # lists and no dbTableValues emission (dumpedTable stays effectively empty).
        set_dbms("MySQL")
        e = self._entries(cols=("id",))
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = None

        emod.inject.getValue = lambda query, *a, **k: ("0" if k.get("expected") == EXPECTED.INT else self.fail("must not fetch cells for empty table"))
        e.dumpTable()
        # count 0 => empty entries => nothing dumped
        self.assertEqual(conf.dumper.tableValues, [])

    def test_dump_table_inference_count_failure_skips(self):
        # A non-numeric count in the inference path => the table is skipped with a
        # warning, no values dumped.
        set_dbms("MySQL")
        e = self._entries(cols=("id",))
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = None

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return None   # count failed
            elif k.get("expected") == EXPECTED.BOOL:
                return True
            self.fail("must not fetch cells when count failed")

        emod.inject.getValue = gv
        e.dumpTable()
        self.assertEqual(conf.dumper.tableValues, [])

    def test_dump_table_inference_null_column(self):
        # NULLs of a (skipped) empty column have to be distinguishable from a string 'NULL'
        set_dbms("MySQL")
        e = self._entries(cols=("note", "name"))
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = None

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return "12"
            elif k.get("expected") == EXPECTED.BOOL:
                return False
            return "NULL"

        checkBooleanExpression, emod.inject.checkBooleanExpression = emod.inject.checkBooleanExpression, lambda expression, *a, **k: "COUNT(note)" not in expression
        emod.inject.getValue = gv
        try:
            e.dumpTable()
        finally:
            emod.inject.checkBooleanExpression = checkBooleanExpression
        dumped = conf.dumper.tableValues[-1]
        self.assertEqual(set(dumped["note"]["values"]), set([" "]))
        self.assertEqual(set(value for key in dumped if key not in ("note", "__infos__") for value in dumped[key]["values"]), set(["NULL"]))


if __name__ == "__main__":
    unittest.main()


def tearDownModule():
    reset_dbms()   # clear any DBMS forced via set_dbms() so it can't leak into later test modules
