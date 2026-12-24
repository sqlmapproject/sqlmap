#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Unit tests for the enumeration methods of plugins/generic/databases.py.

The injection layer (lib.request.inject.getValue) is mocked so no network or
live DBMS is required; each test drives a single enumeration method down a
specific branch (conf.direct "inband" path or the isInferenceAvailable() blind
path) and asserts on the returned value / kb.data.cached* state.

CRITICAL: every test restores conf.*, the patched dbmod.inject.getValue, and the
mutated kb.data flags in tearDown so global state does not leak into the rest of
the suite.
"""

import os
import re
import sqlite3
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms

bootstrap()

from lib.core.data import conf, kb, queries
from lib.core.enums import EXPECTED, PAYLOAD
from lib.core.exception import SqlmapConnectionException
import plugins.generic.databases as dbmod
from plugins.generic.databases import Databases

# Databases.forceDbmsEnum() is supplied at runtime by the concrete dbms fingerprint
# plugin mixin (plugins/dbms/*/fingerprint.py); a bare Databases() instance lacks it,
# so neutralize it for the duration of these tests. Restored in tearDown via the saved ref.
_NOOP = lambda self: None


def _inference_gv(count, sequence):
    """Build an inject.getValue stub for blind inference branches.

    Returns `count` (as str) whenever the caller asks for EXPECTED.INT, otherwise
    yields the next item from `sequence` wrapped as a single-cell row ([value]),
    cycling if exhausted. This mirrors the count-then-per-row contract of every
    isInferenceAvailable() branch.
    """
    state = {"i": 0}

    def gv(query, *a, **k):
        if k.get("expected") == EXPECTED.INT:
            return str(count)
        val = sequence[state["i"] % len(sequence)]
        state["i"] += 1
        return [val]

    return gv


class _BaseEnumTest(unittest.TestCase):
    """Shared setup/teardown that snapshots and restores all touched global state."""

    # conf keys every test may read/write
    _CONF_KEYS = ("direct", "technique", "db", "tbl", "col", "exclude",
                  "getComments", "excludeSysDbs", "search", "freshQueries", "threads")

    def setUp(self):
        self._saved_conf = {k: conf.get(k) for k in self._CONF_KEYS}
        self._saved_getValue = dbmod.inject.getValue
        self._saved_injection_data = kb.injection.data
        self._saved_has_is = kb.data.get("has_information_schema")
        # the inference paths of getTables/getColumns set kb.hintValue as a side effect;
        # snapshot it so we never leak a stale hint into other test files (e.g. the
        # inference engine's tryHint(), whose setUp does not reset it).
        self._saved_hintValue = kb.get("hintValue")
        self._saved_forceDbmsEnum = getattr(Databases, "forceDbmsEnum", None)
        Databases.forceDbmsEnum = _NOOP

        # sane defaults shared by most tests
        conf.getComments = False
        conf.excludeSysDbs = False
        conf.exclude = None
        conf.search = False
        conf.freshQueries = False
        conf.col = None
        kb.data.has_information_schema = True

    def tearDown(self):
        for k, v in self._saved_conf.items():
            conf[k] = v
        dbmod.inject.getValue = self._saved_getValue
        kb.injection.data = self._saved_injection_data
        kb.data.has_information_schema = self._saved_has_is
        kb.hintValue = self._saved_hintValue
        if self._saved_forceDbmsEnum is not None:
            Databases.forceDbmsEnum = self._saved_forceDbmsEnum
        else:
            try:
                del Databases.forceDbmsEnum
            except AttributeError:
                pass

    # helpers -----------------------------------------------------------------

    def _fresh(self):
        """Return a Databases() instance with every cache reset to empty."""
        d = Databases()
        kb.data.currentDb = ""
        kb.data.cachedDbs = []
        kb.data.cachedTables = {}
        kb.data.cachedColumns = {}
        kb.data.cachedCounts = {}
        kb.data.cachedStatements = []
        kb.data.cachedProcedures = []
        return d

    def _enable_inference(self):
        """Take the blind inference branch: conf.direct off, a BOOLEAN technique present."""
        conf.direct = False
        conf.technique = None
        conf.threads = 1   # exercise the serial getValue() path these tests mock (>1 takes the value-parallel branch)
        kb.injection.data = {PAYLOAD.TECHNIQUE.BOOLEAN: {"title": "AND boolean-based blind"}}


class TestGetCurrentDb(_BaseEnumTest):
    def test_current_db_mysql(self):
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        dbmod.inject.getValue = lambda query, *a, **k: "testdb"
        self.assertEqual(d.getCurrentDb(), "testdb")
        self.assertEqual(kb.data.currentDb, "testdb")

    def test_current_db_cached(self):
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        kb.data.currentDb = "already"

        def _boom(*a, **k):
            raise AssertionError("inject.getValue must not be called when currentDb is cached")

        dbmod.inject.getValue = _boom
        self.assertEqual(d.getCurrentDb(), "already")

    def test_current_db_oracle_schema_warning_branch(self):
        # Oracle takes the schema-name warning branch; result still returned.
        set_dbms("Oracle")
        conf.direct = True
        d = self._fresh()
        dbmod.inject.getValue = lambda query, *a, **k: "SYSTEM"
        self.assertEqual(d.getCurrentDb(), "SYSTEM")


class TestGetDbs(_BaseEnumTest):
    def test_get_dbs_direct_mysql(self):
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        dbmod.inject.getValue = lambda query, *a, **k: [["information_schema"], ["mysql"], ["testdb"]]
        result = d.getDbs()
        self.assertEqual(sorted(result), ["information_schema", "mysql", "testdb"])
        self.assertIn("testdb", kb.data.cachedDbs)

    def test_get_dbs_cached_short_circuit(self):
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        kb.data.cachedDbs = ["pre", "cached"]

        def _boom(*a, **k):
            raise AssertionError("must not query when cachedDbs is populated")

        dbmod.inject.getValue = _boom
        self.assertEqual(d.getDbs(), ["pre", "cached"])

    def test_get_dbs_direct_pgsql_schema_branch(self):
        set_dbms("PostgreSQL")
        conf.direct = True
        d = self._fresh()
        dbmod.inject.getValue = lambda query, *a, **k: [["public"], ["information_schema"]]
        result = d.getDbs()
        self.assertEqual(sorted(result), ["information_schema", "public"])

    def test_get_dbs_mysql_no_information_schema(self):
        # MySQL < 5: query2 / count2 branch; still inband under conf.direct.
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        kb.data.has_information_schema = False
        dbmod.inject.getValue = lambda query, *a, **k: [["mysql"], ["app"]]
        result = d.getDbs()
        self.assertEqual(sorted(result), ["app", "mysql"])

    def test_get_dbs_inference(self):
        set_dbms("MySQL")
        self._enable_inference()
        d = self._fresh()

        names = ["alpha", "beta", "default"]     # Note: same as with inband techniques, reserved word has to stay unquoted
        state = {"i": 0}

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return str(len(names))
            val = names[state["i"]]
            state["i"] += 1
            return [val]

        dbmod.inject.getValue = gv
        result = d.getDbs()
        self.assertEqual(sorted(result), sorted(names))

    def test_get_dbs_fallback_to_current(self):
        # No dbs returned inband -> falls back to current database.
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        state = {"n": 0}

        def gv(query, *a, **k):
            state["n"] += 1
            if state["n"] == 1:
                return None          # getDbs inband: nothing
            return "fallbackdb"      # getCurrentDb

        dbmod.inject.getValue = gv
        result = d.getDbs()
        self.assertEqual(result, ["fallbackdb"])

    def test_get_dbs_failed_entry(self):
        # e.g. error-based technique returns None for an entry which it could not retrieve
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        dbmod.inject.getValue = lambda query, *a, **k: ["testdb", None, "mysql"]
        self.assertEqual(d.getDbs(), ["mysql", "testdb"])


class TestGetTables(_BaseEnumTest):
    def test_get_tables_direct_mysql(self):
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = None
        dbmod.inject.getValue = lambda query, *a, **k: [["testdb", "users"], ["testdb", "posts"]]
        result = d.getTables()
        self.assertIn("testdb", result)
        self.assertEqual(sorted(result["testdb"]), ["posts", "users"])

    def test_get_tables_exclude_quoted(self):
        set_dbms("MySQL")
        conf.direct = True
        conf.db, conf.exclude = "testdb", r"\A(?:order|my table)\Z"
        dbmod.inject.getValue = lambda *a, **k: ["order", "my table", "users"]
        self.assertEqual(self._fresh().getTables(), {"testdb": ["users"]})

    def test_get_tables_direct_hsqldb_condition(self):
        # condition is appended to the query (i.e. there must be no trailing ORDER BY clause)
        set_dbms("HSQLDB")
        conf.direct = True
        d = self._fresh()
        conf.db, conf.tbl = "PUBLIC", None
        seen = []
        dbmod.inject.getValue = lambda query, *a, **k: seen.append(query) or ["USERS"]
        self.assertEqual(d.getTables(), {"PUBLIC": ["USERS"]})
        self.assertTrue(re.search(r" FROM [\w.]+ WHERE table_schem IN \('PUBLIC'\)\Z", seen[0]), seen[0])

    def test_get_tables_direct_monetdb_chosen_schema(self):
        set_dbms("MonetDB")
        conf.direct = True
        d = self._fresh()
        conf.db = "s2"
        conf.tbl = None
        dbmod.inject.getValue = lambda query, *a, **k: ["orders"] if "schemas.name IN ('s2')" in query else [["sys", "t1"], ["s2", "orders"]]
        self.assertEqual(d.getTables(), {"s2": ["orders"]})

    def test_get_tables_many_databases(self):
        # names of all databases inside of a single request can be too much for the web server (e.g. 414 or 431)
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        names = ["db%02d" % _ for _ in range(23)]
        conf.db, conf.tbl = ",".join(names), None
        seen = []

        def _getValue(query, *a, **k):
            seen.append(re.findall(r"'(db\d+)'", query))
            return [[_, "t"] for _ in seen[-1]] if "db10" not in seen[-1] else None

        dbmod.inject.getValue = _getValue
        self.assertEqual(d.getTables(), dict((_, ["t"]) for _ in names[:10] + names[20:]))
        self.assertEqual([len(_) for _ in seen], [10, 10, 3])

    def test_get_tables_cached_short_circuit(self):
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        kb.data.cachedTables = {"db": ["t1"]}

        def _boom(*a, **k):
            raise AssertionError("must not query when cachedTables is populated")

        dbmod.inject.getValue = _boom
        self.assertEqual(d.getTables(), {"db": ["t1"]})

    def test_get_tables_direct_pgsql(self):
        set_dbms("PostgreSQL")
        conf.direct = True
        d = self._fresh()
        conf.db = "public"
        conf.tbl = None
        dbmod.inject.getValue = lambda query, *a, **k: [["public", "accounts"]]
        result = d.getTables()
        self.assertEqual(result.get("public"), ["accounts"])

    def test_get_tables_inference(self):
        set_dbms("MySQL")
        self._enable_inference()
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = None

        tables = ["t_a", "t_b"]
        state = {"i": 0}

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return str(len(tables))
            val = tables[state["i"] % len(tables)]
            state["i"] += 1
            return [val]

        dbmod.inject.getValue = gv
        result = d.getTables()
        self.assertIn("testdb", result)
        self.assertEqual(sorted(result["testdb"]), sorted(tables))

    def test_get_tables_inference_spanner(self):
        # Spanner's blind template must page per row (it used to crash with "not all arguments converted", #6151)
        set_dbms("Spanner")
        self._enable_inference()
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = None

        tables = ["t_a", "t_b"]
        queries_ = []

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return str(len(tables))
            queries_.append(query)
            return [tables[len(queries_) - 1]]

        dbmod.inject.getValue = gv
        result = d.getTables()
        self.assertEqual(sorted(result["testdb"]), sorted(tables))
        self.assertEqual([_.endswith("OFFSET %d" % i) for i, _ in enumerate(queries_)], [True, True])

    def test_get_tables_inference_exclude_sysdbs_tidb(self):
        from lib.core.settings import MYSQL_SYSTEM_DBS
        set_dbms("MySQL")
        self._enable_inference()
        d = self._fresh()
        d.excludeDbsList = MYSQL_SYSTEM_DBS
        kb.data.cachedDbs = ["INFORMATION_SCHEMA", "METRICS_SCHEMA", "PERFORMANCE_SCHEMA", "mysql", "sys", "test"]
        conf.db = conf.tbl = None
        conf.excludeSysDbs = True
        dbmod.inject.getValue = lambda query, *a, **k: "1" if k.get("expected") == EXPECTED.INT else ["users"]
        self.assertEqual(d.getTables(), {"test": ["users"]})

    def test_get_tables_inference_exclude_sysdbs_cockroachdb(self):
        from lib.core.settings import PGSQL_SYSTEM_DBS
        set_dbms("PostgreSQL")
        self._enable_inference()
        d = self._fresh()
        d.excludeDbsList = PGSQL_SYSTEM_DBS
        kb.data.cachedDbs = ["crdb_internal", "information_schema", "pg_catalog", "pg_extension", "public"]
        conf.db = conf.tbl = None
        conf.excludeSysDbs = True
        dbmod.inject.getValue = lambda query, *a, **k: "1" if k.get("expected") == EXPECTED.INT else ["users"]
        self.assertEqual(d.getTables(), {"public": ["users"]})

    def test_hana_system_dbs(self):
        # Note: as found on SAP HANA 2.00.089
        from lib.core.settings import HANA_SYSTEM_DBS
        for schema in ("SYS", "SYSTEM", "_SYS_AFL", "_SYS_AUDIT", "_SYS_BI", "_SYS_BIC", "_SYS_EPM", "_SYS_PLAN_STABILITY", "_SYS_REPO", "_SYS_SECURITY", "_SYS_SQL_ANALYZER", "_SYS_STATISTICS", "_SYS_TASK", "_SYS_WORKLOAD_REPLAY"):
            self.assertIn(schema, HANA_SYSTEM_DBS)


class TestGetColumns(_BaseEnumTest):
    def _run_direct(self, dbms, db, tbl, rows):
        set_dbms(dbms)
        conf.direct = True
        d = self._fresh()
        conf.db = db
        conf.tbl = tbl
        def getValue(query, *a, **k):
            self.query = query
            return rows
        dbmod.inject.getValue = getValue
        return d.getColumns()

    def test_columns_direct_mysql(self):
        result = self._run_direct("MySQL", "testdb", "users", [["id", "int"], ["age", "int"]])
        self.assertIn("testdb", result)
        cols = result["testdb"]["users"]
        self.assertEqual(cols.get("id"), "int")
        self.assertEqual(cols.get("age"), "int")

    def test_columns_direct_pgsql(self):
        result = self._run_direct("PostgreSQL", "public", "users", [["id", "integer"]])
        self.assertEqual(result["public"]["users"].get("id"), "integer")

    def test_columns_direct_oracle_uppercase(self):
        result = self._run_direct("Oracle", "SYSTEM", "USERS", [["ID", "NUMBER"]])
        # Oracle quotes the identifier ("SYSTEM"); assert the column landed regardless.
        flat = {}
        for tables in result.values():
            for cols in tables.values():
                flat.update(cols)
        self.assertEqual(flat.get("ID"), "NUMBER")

    def test_columns_hana(self):
        # Note: SYS.COLUMNS is not accessible to regular users, while SYS.TABLE_COLUMNS doesn't contain columns of views
        root = queries["SAP HANA"]
        for query in (root.columns.inband.query, root.columns.blind.query, root.columns.blind.query2, root.columns.blind.count, root.search_column.inband.query, root.search_column.blind.query, root.column_comment.query):
            self.assertNotIn("SYS.COLUMNS", query)
            self.assertIn("SYS.TABLE_COLUMNS", query)
            self.assertIn("SYS.VIEW_COLUMNS", query)

    def test_hana_blind_union(self):
        # Note: subquery having UNION can't be used with neither IN nor BETWEEN (e.g. "subqueries with TOP/LIMIT clauses")
        root = queries["SAP HANA"]
        for query in (root.columns.blind.query, root.columns.blind.query2, root.columns.blind.count, root.table_comment.query, root.column_comment.query):
            self.assertNotIn("UNION", query)
            self.assertNotIn("FULL OUTER JOIN", query)    # Note: heavy query (i.e. time-based) is being run for false conditions too

    def test_blank_comments(self):
        # Note: missing comments are being retrieved as ' ' (i.e. value used for NULLs)
        saved, savedInfo = conf.getComments, dbmod.logger.info
        messages = []
        dbmod.logger.info = lambda message, *args: messages.append(message)
        try:
            conf.getComments = True
            for dbms in ("SAP HANA", "Oracle"):
                for comment in (" ", "foobar"):
                    del messages[:]
                    set_dbms(dbms)
                    conf.direct, conf.db, conf.tbl = True, "APP", "USERS"
                    d = self._fresh()
                    dbmod.inject.getValue = lambda query, *a, **k: comment if "COMMENT" in query.upper() else [["ID", "INTEGER"]]
                    d.getColumns()
                    self.assertEqual([_ for _ in messages if "retrieved comment" in _], ["retrieved comment 'foobar' for column 'ID'"] if comment.strip() else [])
        finally:
            conf.getComments, dbmod.logger.info = saved, savedInfo

    def test_comment_queries_mssql(self):
        # Note: schema is not the same thing as the database there (i.e. comments were never found)
        set_dbms("Microsoft SQL Server")
        root, forge = queries["Microsoft SQL Server"], self._fresh()._forgeCommentQuery
        for table, schema, name in (("users", "dbo", "users"), ("sales.[it's]", "sales", "it''s")):
            self.assertEqual(forge(root.table_comment.query, "shopdb", table), "SELECT value FROM shopdb.sys.fn_listextendedproperty('MS_Description','schema','%s','table','%s',NULL,NULL)" % (schema, name))
        self.assertIn("'dbo','table','users','column','id')", forge(root.column_comment.query, "shopdb", "dbo.users", "id"))

    def test_columns_direct_mssql(self):
        result = self._run_direct("Microsoft SQL Server", "master", "users", [["id", "int"]])
        # MSSQL wraps the db identifier in [brackets]; assert the column landed.
        flat = {}
        for tables in result.values():
            for cols in tables.values():
                flat.update(cols)
        self.assertEqual(flat.get("id"), "int")

    def test_columns_only_names(self):
        # onlyColNames is ONLY read in the inference branch (the INBAND path
        # ignores it), so drive the blind inference path like
        # test_columns_inference_mysql but with onlyColNames=True. The flag must
        # SUPPRESS the type lookup: each column's value lands as None instead of
        # the real type. Asserting cols.get("id") is None proves the flag took
        # effect (otherwise the type query would run and return "int").
        set_dbms("MySQL")
        self._enable_inference()
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = "users"

        colnames = ["id", "name"]
        state = {"i": 0}
        type_queries = {"n": 0}

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return str(len(colnames))
            # With onlyColNames the second-stage type query (blind.query2, which
            # selects column_type) must NEVER be issued.
            if "column_type" in query.lower():
                type_queries["n"] += 1
                return ["int"]
            val = colnames[state["i"] % len(colnames)]
            state["i"] += 1
            return [val]

        dbmod.inject.getValue = gv
        result = d.getColumns(onlyColNames=True)
        cols = result["testdb"]["users"]
        # both column names enumerated...
        self.assertEqual(len(cols), len(colnames))
        self.assertIn("id", cols)
        # ...but their types were suppressed (None), and no type query ran.
        self.assertIsNone(cols.get("id"))
        self.assertEqual(type_queries["n"], 0)

    def test_columns_inference_mysql(self):
        set_dbms("MySQL")
        self._enable_inference()
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = "users"

        colnames = ["id", "name"]
        state = {"i": 0, "names": True}

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return str(len(colnames))
            # alternate: column name then its type
            if state["names"]:
                val = colnames[state["i"] % len(colnames)]
                state["i"] += 1
                state["names"] = False
                return [val]
            else:
                state["names"] = True
                return ["int"]

        dbmod.inject.getValue = gv
        result = d.getColumns()
        self.assertIn("testdb", result)
        cols = result["testdb"]["users"]
        # both columns enumerated (reserved words like "name" get quoted, so count, not exact keys)
        self.assertEqual(len(cols), len(colnames))
        self.assertEqual(cols.get("id"), "int")

    def test_columns_inference_types(self):
        for dbms, typeColumn in (("Cubrid", "data_type"), ("SAP HANA", "DATA_TYPE_NAME"), ("Snowflake", "DATA_TYPE"), ("HSQLDB", "type_name")):
            set_dbms(dbms)
            self._enable_inference()
            d = self._fresh()
            conf.db, conf.tbl = "TESTDB", "USERS"

            def gv(query, *a, **k):
                if k.get("expected") == EXPECTED.INT:
                    return "1"
                elif query.startswith("SELECT %s FROM " % typeColumn) and "'FOO'" in query:
                    return ["varchar"]
                return ["FOO"]

            dbmod.inject.getValue = gv
            self.assertEqual([_ for tables in d.getColumns().values() for _ in tables.values()], [{"FOO": "varchar"}], msg=dbms)

    def test_columns_inference_condition_in_name_query(self):
        # with '-C' the count is filtered, thus the names have to be too (otherwise first column(s) of the table are returned)
        for dbms in ("MonetDB", "ClickHouse", "Snowflake", "Spanner", "MySQL"):
            set_dbms(dbms)
            self._enable_inference()
            d = self._fresh()
            conf.db, conf.tbl, conf.col = "testdb", "users", "SURNAME"
            seen = []

            def gv(query, *a, **k):
                seen.append(query)
                return "1" if k.get("expected") == EXPECTED.INT else ["SURNAME"]

            dbmod.inject.getValue = gv
            d.getColumns(onlyColNames=True)
            self.assertEqual(len(seen), 2, msg="%s: %s" % (dbms, seen))
            for query in seen:
                self.assertIn("%s='SURNAME'" % queries[dbms].columns.blind.condition, query, msg=dbms)

    def test_columns_direct_oracle_mixed_case(self):
        # names being used exactly as they are stored
        self._run_direct("Oracle", "APP", "OrderItem", [["ID", "NUMBER"], ["userName", "VARCHAR2"]])
        self.assertEqual(kb.data.cachedColumns, {"APP": {'"OrderItem"': {"ID": "NUMBER", '"userName"': "VARCHAR2"}}})
        self.assertIn("TABLE_NAME='OrderItem' AND OWNER='APP'", self.query)

    def test_columns_apostrophe_in_table_name(self):
        for dbms in ("MySQL", "PostgreSQL", "Oracle", "Firebird"):
            self._run_direct(dbms, "T1", "o'brien", [["ID", "INT"]])
            self.assertIn("'o''brien'", self.query, msg=dbms)

    def test_columns_apostrophe_in_database_name(self):
        for dbms in ("MySQL", "PostgreSQL", "Oracle"):
            self._run_direct(dbms, "o'neil", "T1", [["ID", "INT"]])
            self.assertIn("'o''neil'", self.query, msg=dbms)


class TestFirebirdTypes(_BaseEnumTest):
    def test_recent_types(self):
        set_dbms("Firebird")
        conf.direct = True
        d = self._fresh()
        conf.db, conf.tbl = "Firebird_masterdb", "T1"
        dbmod.inject.getValue = lambda query, *a, **k: [["BO", "23"], ["I128", "26"], ["TZ", "29"]]
        columns = list(list(d.getColumns().values())[0].values())[0]
        self.assertEqual(columns, {"BO": "BOOLEAN", "I128": "INT128", "TZ": "TIMESTAMP WITH TIME ZONE"})
class TestPreprocessField(_BaseEnumTest):
    def test_table_name_containing_database_name(self):
        from lib.core.agent import agent

        set_dbms("Microsoft SQL Server")
        saved, savedColumns = kb.dbms, kb.data.get("cachedColumns")
        try:
            kb.dbms = "Microsoft SQL Server"
            conf.db = "app"
            kb.data.cachedColumns = {"app": {"dbo.app_users": {"img": "image"}, "dbo.users": {"img": "image"}}}
            for table in ("app.dbo.users", "app..users", "dbo.users", "app.dbo.app_users", "dbo.app_users", "app_users"):
                self.assertEqual(agent.preprocessField(table, "img"), "CONVERT(VARBINARY(MAX),img)", table)
        finally:
            kb.dbms, kb.data.cachedColumns = saved, savedColumns

    def test_mssql_timestamp_column(self):
        # "Explicit conversion from data type timestamp to nvarchar(max) is not allowed"
        from lib.core.agent import agent

        set_dbms("Microsoft SQL Server")
        saved, savedColumns = kb.dbms, kb.data.get("cachedColumns")
        try:
            kb.dbms = "Microsoft SQL Server"
            conf.db = "app"
            kb.data.cachedColumns = {"app": {"dbo.users": {"ts": "timestamp"}}}
            self.assertEqual(agent.preprocessField("dbo.users", "ts"), "master.dbo.fn_varbintohexstr(ts)")
        finally:
            kb.dbms, kb.data.cachedColumns = saved, savedColumns

    def test_derby_numeric_columns(self):
        # Derby refuses CAST(<numeric> AS VARCHAR)
        from lib.core.agent import agent

        set_dbms("Apache Derby")
        saved, savedColumns = kb.dbms, kb.data.get("cachedColumns")
        try:
            kb.dbms = "Apache Derby"
            conf.db = "APP"
            kb.data.cachedColumns = {"APP": {"T": {"A": "INTEGER NOT NULL", "B": "DECIMAL(5,2) NOT NULL", "C": "DOUBLE", "D": "VARCHAR(5) NOT NULL"}}}
            self.assertEqual([agent.preprocessField("APP.T", _) for _ in "ABCD"], ["CHAR(A)", "CHAR(B)", "CHAR(C)", "D"])
            self.assertEqual(agent.nullAndCastField("LENGTH(D)"), "COALESCE(RTRIM(CAST(CAST(LENGTH(D) AS CHAR(254)) AS VARCHAR(32672))),' ')")
        finally:
            kb.dbms, kb.data.cachedColumns = saved, savedColumns

    def test_derby_blind_column_type(self):
        set_dbms("Apache Derby")
        d = self._fresh()
        conf.db, conf.tbl = "APP", "T"
        seen = []

        def getValue(query, *args, **kwargs):
            seen.append(query)
            return "1" if "COUNT(" in query else "ID" if "CASE" not in query else 'B'
        dbmod.inject.getValue = getValue
        self._enable_inference()
        columns = d.getColumns(onlyColNames=True, dumpMode=True)
        self.assertIn("WHEN UPPER(RTRIM(CAST(COLUMNDATATYPE AS CHAR(254)))) LIKE 'INTEGER%' THEN", seen[-1])
        self.assertEqual(list(columns.values()), [{"T": {"ID": "DECIMAL"}}])

    def test_mssql_float_column(self):
        # default conversion rounds to 6 digits (e.g. 1234567.89 -> 1.23457e+006)
        from lib.core.agent import agent
        import lib.techniques.union.use as uu

        set_dbms("Microsoft SQL Server")
        saved, savedColumns, savedDirect = kb.dbms, kb.data.get("cachedColumns"), conf.direct
        savedUse = uu.initTechnique, uu._oneShotUnionUse
        seen = []
        try:
            kb.dbms = "Microsoft SQL Server"
            conf.db = "app"
            conf.direct = False
            kb.data.cachedColumns = {"app": {"dbo.users": {"f": "float", "[a b]": "real"}}}
            f, r = (agent.preprocessField("dbo.users", _) for _ in ("f", "[a b]"))
            self.assertEqual(f, "CONVERT(NVARCHAR(50),f,(CASE WHEN CAST(CAST(f AS NVARCHAR(50)) AS FLOAT)=f THEN 0 ELSE 2 END))")
            self.assertIn("AS REAL)=[a b]", r)

            # FOR JSON returns them in their full precision
            uu.initTechnique = lambda *args: None
            kb.counters[PAYLOAD.TECHNIQUE.UNION] = 0
            uu._oneShotUnionUse = lambda expression, *args, **kwargs: seen.append(expression) or "%s1%s" % (kb.chars.start, kb.chars.stop)
            uu.unionUse("SELECT %s,id,%s FROM users" % (f, r))
            self.assertIn("(SELECT f,id,[a b] FROM users FOR JSON", seen[0])
        finally:
            uu.initTechnique, uu._oneShotUnionUse = savedUse
            kb.dbms, kb.data.cachedColumns, conf.direct = saved, savedColumns, savedDirect

    def test_hana_lob_and_array_columns(self):
        # Note: NVARCHAR is limited to 5000 characters, while arrays can't be converted to text
        from lib.core.agent import agent
        from lib.core.dicts import DUMP_DATA_PREPROCESS

        self.assertIn("STRING_AGG(", DUMP_DATA_PREPROCESS["SAP HANA"]["ARRAY"])

        set_dbms("SAP HANA")
        saved, savedColumns = kb.dbms, kb.data.get("cachedColumns")
        try:
            kb.dbms = "SAP HANA"
            conf.db = "APP"
            kb.data.cachedColumns = {"APP": {"USERS": {"BIO": "NCLOB", "TAGS": "ARRAY", "NAME": "NVARCHAR"}}}
            for column, expected in (("BIO", "IFNULL(TO_NCLOB(BIO),' ')"), ("TAGS", "IFNULL(%s,' ')" % DUMP_DATA_PREPROCESS["SAP HANA"]["ARRAY"].replace("%s", "TAGS")), ("NAME", "IFNULL(CAST(NAME AS NVARCHAR(5000)),' ')")):
                self.assertEqual(agent.nullAndCastField(agent.preprocessField("USERS", column)), expected)
        finally:
            kb.dbms, kb.data.cachedColumns = saved, savedColumns
class TestDirectBinaryFields(_BaseEnumTest):
    def test_table_named_as_binary_column(self):
        from lib.request.direct import direct
        saved, conf.binaryFields = conf.get("binaryFields"), ["photo"]
        try:
            set_dbms("MySQL")
            queries_ = []

            class _Connector(object):
                def select(self, query):
                    queries_.append(query)
                    return []

            savedConnector, conf.dbmsConnector = conf.get("dbmsConnector"), _Connector()
            conf.direct = True
            try:
                direct("SELECT id,photo FROM app.photo ORDER BY id")
                direct("SELECT id,photo FROM photo ORDER BY id")
            finally:
                conf.dbmsConnector = savedConnector
            self.assertEqual(queries_, ["SELECT id,HEX(photo) FROM app.photo ORDER BY id", "SELECT id,HEX(photo) FROM photo ORDER BY id"])
        finally:
            conf.binaryFields = saved
class TestDirectStatements(_BaseEnumTest):
    def test_not_wrapped_into_select(self):
        from lib.request.direct import direct

        executed = []

        class _Connector(object):
            def execute(self, query):
                executed.append(query)

        set_dbms("MySQL")
        saved, conf.dbmsConnector = conf.get("dbmsConnector"), _Connector()
        conf.direct = True
        try:
            statements = ["COMMIT", "START TRANSACTION; DELETE FROM a; COMMIT", "BEGIN; DELETE FROM a", "INSERT\nINTO a VALUES(1)"]
            for statement in statements:
                direct(statement)
            self.assertEqual(executed, statements)
        finally:
            conf.dbmsConnector = saved

    def test_missing_dummy_table(self):
        from lib.request.direct import direct

        executed = []

        class _Connector(object):
            def select(self, query):
                executed.append(query)
                return [(1,)]

        saved, conf.dbmsConnector = conf.get("dbmsConnector"), _Connector()
        conf.direct = True
        try:
            for dbms, expected in (("Oracle", " FROM DUAL"), ("SAP HANA", " FROM DUMMY"), ("MySQL", "")):
                set_dbms(dbms)
                direct("SELECT 1+1")
                self.assertEqual("".join(re.findall(r" FROM \w+$", executed.pop())), expected)
        finally:
            conf.dbmsConnector = saved

    def test_hana_connector_rows(self):
        # Note: rows are being returned as objects which are neither tuples nor lists
        import importlib

        class _Row(object):
            def __getitem__(self, index):
                return ("APP", "USERS")[index]

        saved = dict((_, sys.modules.pop(_, None)) for _ in ("hdbcli", "plugins.dbms.hana.connector"))
        try:
            sys.modules["hdbcli"] = type(sys)("hdbcli")
            sys.modules["hdbcli"].dbapi = type(sys)("dbapi")
            sys.modules["hdbcli"].dbapi.Error = ValueError
            connector = importlib.import_module("plugins.dbms.hana.connector").Connector()
            connector.cursor = type("_Cursor", (object,), {"fetchall": lambda self: [_Row()]})()
            self.assertEqual(connector.fetchall(), [("APP", "USERS")])
        finally:
            for name in saved:
                sys.modules.pop(name, None)
                if saved[name] is not None:
                    sys.modules[name] = saved[name]
class TestDirectStructuredValues(_BaseEnumTest):
    def test_array_and_json(self):
        from lib.request.direct import direct

        class _Connector(object):
            def select(self, query):
                return [(1, [1, None, u"a,b"], {u"a": [1]}), (2, [], None)]

        set_dbms("PostgreSQL")
        saved, conf.dbmsConnector = conf.get("dbmsConnector"), _Connector()
        conf.direct = True
        try:
            self.assertEqual([list(row) for row in direct("SELECT id,arr,j FROM t")], [[u"1", u'[1, null, "a,b"]', u'{"a": [1]}'], [u"2", u"[]", u"NULL"]])
        finally:
            conf.dbmsConnector = saved


class TestGetCount(_BaseEnumTest):
    def test_count_current_db(self):
        queries = []

        def getValue(query, *args, **kwargs):
            queries.append(query)
            return "3" if "COUNT(" in query.upper() else "testdb"

        conf.direct = True
        for dbms, db, tbl, expected in (("MySQL", "CD", "users", "testdb.users"), ("MySQL", None, "foo.users", "foo.users"), ("Microsoft SQL Server", None, "dbo.users", "testdb.dbo.users"), ("Microsoft SQL Server", None, "foo.dbo.users", "foo.dbo.users")):
            set_dbms(dbms)
            d = self._fresh()
            conf.db, conf.tbl = db, tbl
            dbmod.inject.getValue = getValue
            d.getCount()
            self.assertTrue(queries[-1].endswith(" FROM %s" % expected), queries[-1])

    def test_count_single_table_mysql(self):
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = "users"
        dbmod.inject.getValue = lambda query, *a, **k: "42"
        result = d.getCount()
        self.assertEqual(result, {"testdb": {42: ["users"]}})

    def test_count_dotted_table_splits_db(self):
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        conf.db = None
        conf.tbl = "shop.orders"
        dbmod.inject.getValue = lambda query, *a, **k: "7"
        result = d.getCount()
        self.assertEqual(result, {"shop": {7: ["orders"]}})

    def test_count_multiple_tables(self):
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = "users,posts"
        counts = {"users": "3", "posts": "5"}

        def gv(query, *a, **k):
            # the table name appears in the FROM clause of the generated query
            for t, c in counts.items():
                if t in query:
                    return c
            return "0"

        dbmod.inject.getValue = gv
        result = d.getCount()
        self.assertIn("testdb", result)
        self.assertIn("users", result["testdb"][3])
        self.assertIn("posts", result["testdb"][5])

    def test_count_with_too_slow_tables(self):
        # table which can't be counted (e.g. because of a timeout) used to lose the results of all others
        queries = []

        def getValue(query, *args, **kwargs):
            queries.append(query)
            if "slow" in query:
                raise SqlmapConnectionException("connection timed out to the target URL")
            return "3"

        set_dbms("MySQL")
        conf.direct, retries, conf.retries = True, conf.retries, 2
        dbmod.inject.getValue = getValue

        try:
            for tbl, expected, count in (("a,slow1,slow2,b", ["a", "b"], 4), ("a,slow1,slow2,slow3,b", ["a"], 4)):
                del queries[:]
                d = self._fresh()
                conf.db, conf.tbl = "testdb", tbl
                self.assertEqual(d.getCount(), {"testdb": {3: expected}})
                self.assertEqual(len(queries), count)
        finally:
            conf.retries = retries


class TestGetStatements(_BaseEnumTest):
    def test_statements_direct_mysql(self):
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        dbmod.inject.getValue = lambda query, *a, **k: [["SELECT 1"], ["SELECT 2"]]
        result = d.getStatements()
        self.assertEqual(sorted(result), ["SELECT 1", "SELECT 2"])

    def test_statements_direct_pgsql(self):
        set_dbms("PostgreSQL")
        conf.direct = True
        d = self._fresh()
        dbmod.inject.getValue = lambda query, *a, **k: [["SELECT now()"]]
        result = d.getStatements()
        self.assertEqual(result, ["SELECT now()"])

    def test_statements_inference(self):
        set_dbms("PostgreSQL")
        self._enable_inference()
        d = self._fresh()
        stmts = ["SELECT a", "SELECT b"]
        state = {"i": 0}

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return str(len(stmts))
            val = stmts[state["i"] % len(stmts)]
            state["i"] += 1
            return [val]

        dbmod.inject.getValue = gv
        result = d.getStatements()
        self.assertEqual(sorted(result), sorted(stmts))

    def test_statements_mysql_blind_processlist_text_not_parsed_as_int(self):
        set_dbms("MySQL")
        self._enable_inference()
        d = self._fresh()
        root = queries["MySQL"].statements
        stmts = ["SELECT 1 FROM dual", "SHOW PROCESSLIST -- non-numeric SQL text"]
        ids = [101, 102]
        calls = []

        def gv(query, *a, **k):
            calls.append((query, k.get("expected")))
            if k.get("expected") == EXPECTED.INT:
                if query == root.blind.count:
                    return str(len(stmts))
                if query == root.blind.query3 % 0:
                    return ids[0]
                if query == root.blind.query3 % 1:
                    return ids[1]
                return None
            if query == root.blind.query2 % ids[0]:
                return [stmts[0]]
            if query == root.blind.query2 % ids[1]:
                return [stmts[1]]
            if query == root.blind.query % 0:
                return ["fallback"]
            if query == root.blind.query % 1:
                return ["fallback"]
            return None

        dbmod.inject.getValue = gv
        self.assertEqual(d.getStatements(), stmts)
        self.assertNotIn((root.blind.query2 % ids[0], EXPECTED.INT), calls)
        self.assertIn((root.blind.query2 % ids[0], None), calls)

    def test_statements_hana(self):
        # Note: own requests are being cached too, hence positions are changing during the retrieval
        set_dbms("SAP HANA")
        self._enable_inference()
        d = self._fresh()
        root = queries["SAP HANA"].statements
        self.assertIn("NOT LIKE '%[DELIMITER_START]%'", root.inband.query)
        retrieved = {root.blind.count: "1", root.blind.query3 % 0: 101, root.blind.query2 % 101: ["SELECT 1 FROM DUMMY"]}
        dbmod.inject.getValue = lambda query, *a, **k: retrieved.get(query)
        self.assertEqual(d.getStatements(), ["SELECT 1 FROM DUMMY"])
        self.assertTrue(all("NOT LIKE '%M_SQL_PLAN_CACHE%'" in _ for _ in (root.blind.count, root.blind.query % 0, root.blind.query3 % 0)))

    def test_statements_inference_all_dbms(self):
        for dbms in queries:
            blind = getattr(queries[dbms].statements, "blind", None)
            if blind and "query" in blind:
                self.assertNotEqual(blind.query % 0, blind.query % 1, dbms)


class TestGetSchema(_BaseEnumTest):
    def test_schema_mysql(self):
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = None
        conf.col = None
        state = {"n": 0}

        def gv(query, *a, **k):
            state["n"] += 1
            if state["n"] == 1:
                # getTables call
                return [["testdb", "users"]]
            # getColumns call
            return [["id", "int"]]

        dbmod.inject.getValue = gv
        result = d.getSchema()
        self.assertIn("testdb", result)
        self.assertIn("users", result["testdb"])
        self.assertEqual(result["testdb"]["users"].get("id"), "int")


class TestGetLinks(_BaseEnumTest):
    def setUp(self):
        _BaseEnumTest.setUp(self)
        self._saved_links = kb.data.get("cachedLinks")

    def tearDown(self):
        kb.data.cachedLinks = self._saved_links
        _BaseEnumTest.tearDown(self)

    def test_unsupported_dbms_does_not_query(self):
        d = self._fresh()
        dbmod.inject.getValue = lambda *a, **k: self.fail("unsupported DBMS must not query links")
        saved = dbmod.logger.warning
        warnings = []
        try:
            dbmod.logger.warning = warnings.append
            for dbms in queries:
                if "links" not in queries[dbms]:
                    set_dbms(dbms)
                    self.assertEqual(d.getLinks(), [])
                    self.assertIn(dbms, warnings[-1])
        finally:
            dbmod.logger.warning = saved

    def test_direct_links_and_cache(self):
        conf.direct = True
        for dbms in ("Microsoft SQL Server", "Oracle"):
            set_dbms(dbms)
            d = self._fresh()
            calls = []

            def gv(query, **kwargs):
                calls.append(query)
                return [["remote -> db.example"], ["other -> <unknown>"]]

            dbmod.inject.getValue = gv
            expected = ["remote -> db.example", "other -> <unknown>"]
            self.assertEqual(d.getLinks(), expected)
            self.assertEqual(d.getLinks(), expected)
            self.assertEqual(calls, [queries[dbms].links.inband.query])

    def test_blind_links_use_zero_based_paging(self):
        self._enable_inference()
        for dbms in ("Microsoft SQL Server", "Oracle"):
            set_dbms(dbms)
            d = self._fresh()
            calls = []
            values = iter(["2", ["first -> host1"], ["second -> host2"]])

            def gv(query, **kwargs):
                calls.append(query)
                return next(values)

            dbmod.inject.getValue = gv
            self.assertEqual(d.getLinks(), ["first -> host1", "second -> host2"])
            root = queries[dbms].links
            self.assertEqual(calls, [root.blind.count, root.blind.query % 0, root.blind.query % 1])

    def test_empty_direct_results(self):
        set_dbms("Microsoft SQL Server")
        conf.direct = True
        d = self._fresh()
        dbmod.inject.getValue = lambda *a, **k: None
        self.assertEqual(d.getLinks(), [])

    def test_oracle_query_paging_and_null_destination(self):
        # Evaluate the catalog/paging SQL with compatible SQLite expressions; live Oracle is
        # not required for this check of owner-qualified names, NULL handling and row offsets.
        conn = sqlite3.connect(":memory:")
        try:
            conn.create_function("NVL", 2, lambda value, default: default if value is None else value)
            conn.execute("CREATE TABLE ALL_DB_LINKS (OWNER TEXT, DB_LINK TEXT, HOST TEXT)")
            conn.executemany("INSERT INTO ALL_DB_LINKS VALUES (?,?,?)", [("PUBLIC", "REMOTE", "db.example"), ("APP", "REMOTE", None)])
            root = queries["Oracle"].links
            expected = ["APP.REMOTE -> <unknown>", "PUBLIC.REMOTE -> db.example"]
            self.assertEqual([row[0] for row in conn.execute(root.inband.query)], expected)
            self.assertEqual(conn.execute(root.blind.count).fetchone()[0], 2)
            self.assertEqual([conn.execute(root.blind.query % i).fetchone()[0] for i in range(2)], expected)
            self.assertIsNone(conn.execute(root.blind.query % 2).fetchone())
        finally:
            conn.close()

    def test_empty_or_unavailable_blind_count_does_not_fetch_rows(self):
        set_dbms("Oracle")
        self._enable_inference()
        for count in (0, "0", None, "unavailable"):
            d = self._fresh()

            def gv(query, **kwargs):
                self.assertEqual(kwargs.get("expected"), EXPECTED.INT)
                return count

            dbmod.inject.getValue = gv
            self.assertEqual(d.getLinks(), [])

    def test_help_is_one_line(self):
        output = subprocess.check_output([sys.executable, os.path.join(os.path.dirname(__file__), "..", "sqlmap.py"), "-hh"])
        lines = output.decode("utf-8").splitlines()
        helpLines = [line for line in lines if "--links" in line]
        self.assertEqual(len(helpLines), 1)
        self.assertIn("Enumerate DBMS links", helpLines[0])
        self.assertLessEqual(len(helpLines[0]), 78)


class TestGetProcedures(_BaseEnumTest):
    def test_procedures_direct_pgsql(self):
        set_dbms("PostgreSQL")
        conf.direct = True
        d = self._fresh()
        dbmod.inject.getValue = lambda query, *a, **k: [["proc_a"], ["proc_b"]]
        result = d.getProcedures()
        self.assertEqual(sorted(result), ["proc_a", "proc_b"])

    def test_procedures_inference_mysql(self):
        set_dbms("MySQL")
        self._enable_inference()
        d = self._fresh()
        procs = ["sp_one", "sp_two"]
        state = {"i": 0}

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return str(len(procs))
            val = procs[state["i"] % len(procs)]
            state["i"] += 1
            return [val]

        dbmod.inject.getValue = gv
        result = d.getProcedures()
        self.assertEqual(sorted(result), sorted(procs))


# --------------------------------------------------------------------------- #
# Inference / brute-force branches (relocated from test_generic_enum_more.py)
# --------------------------------------------------------------------------- #

class _DbBase(unittest.TestCase):
    _CONF_KEYS = ("direct", "technique", "db", "tbl", "col", "exclude",
                  "getComments", "excludeSysDbs", "search", "freshQueries", "threads")

    def setUp(self):
        self._saved_conf = {k: conf.get(k) for k in self._CONF_KEYS}
        self._saved_getValue = dbmod.inject.getValue
        self._saved_checkBool = dbmod.inject.checkBooleanExpression
        self._saved_injection_data = kb.injection.data
        self._saved_has_is = kb.data.get("has_information_schema")
        self._saved_hintValue = kb.get("hintValue")
        self._saved_brute = kb.brute
        self._saved_cached_tables = kb.data.get("cachedTables")
        self._saved_cached_columns = kb.data.get("cachedColumns")
        self._saved_choices = dict(kb.choices)
        self._saved_readInput = dbmod.readInput
        self._saved_forceDbmsEnum = getattr(Databases, "forceDbmsEnum", None)
        Databases.forceDbmsEnum = _NOOP

        conf.getComments = False
        conf.excludeSysDbs = False
        conf.exclude = None
        conf.search = False
        conf.freshQueries = False
        conf.col = None
        kb.data.has_information_schema = True

    def tearDown(self):
        for k, v in self._saved_conf.items():
            conf[k] = v
        dbmod.inject.getValue = self._saved_getValue
        dbmod.inject.checkBooleanExpression = self._saved_checkBool
        dbmod.readInput = self._saved_readInput
        kb.injection.data = self._saved_injection_data
        kb.data.has_information_schema = self._saved_has_is
        kb.hintValue = self._saved_hintValue
        kb.brute = self._saved_brute
        for key, value in (("cachedTables", self._saved_cached_tables), ("cachedColumns", self._saved_cached_columns)):
            if value is None:
                kb.data.pop(key, None)
            else:
                kb.data[key] = value
        kb.choices.clear()
        kb.choices.update(self._saved_choices)
        if self._saved_forceDbmsEnum is not None:
            Databases.forceDbmsEnum = self._saved_forceDbmsEnum
        else:
            try:
                del Databases.forceDbmsEnum
            except AttributeError:
                pass

    def _fresh(self):
        d = Databases()
        kb.data.currentDb = ""
        kb.data.cachedDbs = []
        kb.data.cachedTables = {}
        kb.data.cachedColumns = {}
        kb.data.cachedCounts = {}
        kb.data.cachedStatements = []
        kb.data.cachedProcedures = []
        return d

    def _inference(self):
        conf.direct = False
        conf.technique = None
        conf.threads = 1   # exercise the serial getValue() path these tests mock (>1 takes the value-parallel branch)
        kb.injection.data = {PAYLOAD.TECHNIQUE.BOOLEAN: {"title": "AND boolean-based blind"}}


class TestDatabasesInference(_DbBase):
    def test_get_columns_inference_pgsql_types(self):
        # Blind column enumeration on PostgreSQL: a count, then for each index a
        # column name followed by its type. Assert the {db:{tbl:{col:type}}} parse.
        set_dbms("PostgreSQL")
        self._inference()
        d = self._fresh()
        conf.db = "public"
        conf.tbl = "users"

        names = ["id", "email"]
        state = {"i": 0, "name": True}

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return str(len(names))
            if state["name"]:
                val = names[state["i"] % len(names)]
                state["i"] += 1
                state["name"] = False
                return [val]
            state["name"] = True
            return ["integer"]

        dbmod.inject.getValue = gv
        result = d.getColumns()
        cols = result["public"]["users"]
        self.assertEqual(len(cols), 2)
        self.assertEqual(cols.get("id"), "integer")

    def test_get_columns_inference_condition(self):
        # '-C' has to be used in retrieval of column names (not just their number), otherwise the first N columns are being returned
        for dbms in ("PostgreSQL", "MonetDB", "ClickHouse", "Snowflake", "Spanner", "Oracle", "H2"):
            set_dbms(dbms)
            self._inference()
            d = self._fresh()
            conf.db, conf.tbl, conf.col = "public", "users", "email"
            seen = []

            def gv(query, *a, **k):
                seen.append(query)
                return "1" if k.get("expected") == EXPECTED.INT else ["email"]

            dbmod.inject.getValue = gv
            d.getColumns(onlyColNames=True)
            self.assertEqual(len(seen), 2)
            for query in seen:
                self.assertTrue(re.search(r"(?i)\bAND \((columns\.)?\w*name='email'\)", query), "%s: %s" % (dbms, query))
                self.assertFalse(re.search(r"(?i)\)x WHERE .*email", query), "%s: %s" % (dbms, query))
            if dbms == "MonetDB":
                self.assertTrue(seen[-1].endswith(")x WHERE x.y-1=0"), seen[-1])  # query is already limited to a single row

    def test_get_columns_inference_types(self):
        for dbms, retrieved, expected in (("Cubrid", "VARCHAR", "VARCHAR"), ("Snowflake", "TEXT", "TEXT"), ("SAP HANA", "NVARCHAR", "NVARCHAR"), ("Altibase", "12", "VARCHAR"), ("Altibase", "-5", "BIGINT")):
            set_dbms(dbms)
            self._inference()
            d = self._fresh()
            conf.db, conf.tbl = "public", "users"

            def gv(query, *a, **k):
                if k.get("expected") == EXPECTED.INT:
                    return "1"
                return [retrieved] if "'email'" in query else ["email"]

            dbmod.inject.getValue = gv
            self.assertEqual([list(_.values()) for db in d.getColumns().values() for _ in db.values()], [[expected]], dbms)

    def test_get_columns_inference_mssql_condition(self):
        # -C condition has to be placed before the ORDER BY clause(s)
        set_dbms("Microsoft SQL Server")
        self._inference()
        d = self._fresh()
        conf.db = "app"
        conf.tbl = "dbo.users"
        conf.col = "id"
        queries_ = []

        def gv(query, *a, **k):
            queries_.append(query)
            return "1" if k.get("expected") == EXPECTED.INT else ["id"]

        dbmod.inject.getValue = gv
        d.getColumns()
        names = [_ for _ in queries_ if "ORDER BY" in _]
        self.assertTrue(names)
        for query in names:
            self.assertEqual(query.count("='id') ORDER BY"), 2, query)

    def test_get_columns_inference_dump_mode_collist(self):
        # dumpMode with an explicit conf.col list: in the inference branch the
        # columns are taken straight from colList (no count/name queries at all),
        # with only a single-bit binary probe per column (otherwise, binary
        # values would be dumped as NULL in case of '-C')
        set_dbms("MySQL")
        self._inference()
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = "id,name"

        def boom(*a, **k):
            if "THEN '1' ELSE '0' END" not in a[0]:
                raise AssertionError("only the binary probe is allowed for dumpMode+colList in inference branch")
            return "1" if "'name'" in a[0] else "0"

        dbmod.inject.getValue = boom
        result = d.getColumns(onlyColNames=True, dumpMode=True)
        cols = result["testdb"]["users"]
        # "name" is a reserved word -> safeSQLIdentificatorNaming backtick-quotes it;
        # both columns must be present (count, since exact key varies by quoting).
        self.assertEqual(len(cols), 2)
        self.assertIn("id", cols)
        self.assertIsNone(cols.get("id"))
        self.assertEqual([_ for _ in cols.values() if _], ["binary"])

    def test_get_columns_inband_dump_mode_collist_types(self):
        # types are needed for a proper dumping of (e.g.) binary columns
        for dbms, retrieved in (("MySQL", [["ID", "int"], ["photo", "blob"]]), ("SQLite", "CREATE TABLE users(ID int, photo blob, other TEXT)")):
            for value, expected in ((retrieved, ["int", "blob"]), (None, [None, None])):
                set_dbms(dbms)
                conf.direct = True
                d = self._fresh()
                conf.db, conf.tbl, conf.col = "testdb", "users", "id,photo"
                dbmod.inject.getValue = lambda *a, **k: value
                cols = d.getColumns(onlyColNames=True, dumpMode=True)["testdb"]["users"]
                self.assertEqual([cols["id"], cols["photo"]], expected, msg=dbms)
                self.assertEqual(len(cols), 2)

    def test_get_columns_dump_mode_misspelled(self):
        # table full of NULL values used to be the only sign of a misspelled column name
        set_dbms("MySQL")
        conf.direct = True
        messages = []
        saved = dbmod.logger.warning
        dbmod.logger.warning = lambda message, *a, **k: messages.append(message)
        try:
            for retrieved, expected in (([["ID", "int"]], ["phto"]), ([["ID", "int"], ["phto", "blob"]], [])):
                del messages[:]
                d = self._fresh()
                conf.db, conf.tbl, conf.col = "testdb", "users", "id,phto"
                dbmod.inject.getValue = lambda *a, **k: retrieved
                d.getColumns(onlyColNames=True, dumpMode=True)
                self.assertEqual([re.search(r"column\(s\) '(.+?)'", _).group(1) for _ in messages], expected)

            # definition of a view can't be retrieved, hence nothing is known about its columns
            set_dbms("SQLite")
            del messages[:]
            d = self._fresh()
            conf.tbl, conf.col = "v_users", "id"
            dbmod.inject.getValue = lambda *a, **k: None
            d.getColumns(onlyColNames=True, dumpMode=True)
            self.assertEqual(messages, [])
        finally:
            dbmod.logger.warning = saved

    def test_get_columns_inference_mysql_binary_probe(self):
        # BIT and spatial values are being lost (i.e. NULL) if not recognized as binary, same as in case of BLOB
        set_dbms("MySQL")
        self._inference()
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = "users"

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return "1"
            elif "CASE WHEN" not in query:
                return ["geo"]
            return "1" if all("LIKE '%s%%'" % _ in query for _ in ("GEOM", "POINT", "BIT")) and "LIKE '%BLOB%'" in query else "0"

        dbmod.inject.getValue = gv
        result = d.getColumns(onlyColNames=True, dumpMode=True)
        self.assertEqual(result["testdb"]["users"]["geo"], "binary")

    def test_get_columns_inference_mssql_binary_probe(self):
        # MSSQL can't measure/extract an integer CASE result, hence the probe has to yield strings
        set_dbms("Microsoft SQL Server")
        self._inference()
        d = self._fresh()
        conf.db = "app"
        conf.tbl = "dbo.users"
        queries_ = []

        def gv(query, *a, **k):
            queries_.append(query)
            if k.get("expected") == EXPECTED.INT:
                return "1"
            return "1" if "CASE WHEN" in query else ["img"]

        dbmod.inject.getValue = gv
        result = d.getColumns(onlyColNames=True, dumpMode=True)
        self.assertTrue(any("THEN '1' ELSE '0' END" in _ for _ in queries_), queries_)
        self.assertNotIn(list(result["app"].values())[0]["img"], (None, ""))

        # types requiring a special handling are being recognized by the very same probe
        dbmod.inject.getValue = lambda query, *a, **k: "1" if k.get("expected") == EXPECTED.INT else (re.search(r"='IMAGE' THEN '(\w)'", query).group(1) if "CASE WHEN" in query else ["img"])
        result = self._fresh().getColumns(onlyColNames=True, dumpMode=True)
        self.assertEqual(list(result["app"].values())[0]["img"], "IMAGE")

    def test_get_count_over_cached_tables_inference(self):
        # getCount with no conf.tbl: it calls getTables() then per-table _tableGetCount.
        # Drive the inband table fetch + per-table count and assert the
        # {db:{count:[tables]}} grouping (tables sharing a count are grouped).
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = None
        kb.data.cachedTables = {"testdb": ["users", "posts"]}

        counts = {"users": "5", "posts": "5"}

        def gv(query, *a, **k):
            for t, c in counts.items():
                if t in query:
                    return c
            return "0"

        dbmod.inject.getValue = gv
        result = d.getCount()
        # both tables have count 5 -> grouped under the same key
        self.assertEqual(sorted(result["testdb"][5]), ["posts", "users"])

    def test_get_statements_count_zero_returns_empty(self):
        # Inference path: a zero count short-circuits to the (empty) cache.
        set_dbms("PostgreSQL")
        self._inference()
        d = self._fresh()
        # getStatements compares the count with the int literal 0 (count == 0), so
        # the count stub must return an int 0 (not "0") to take the empty branch.
        dbmod.inject.getValue = lambda query, *a, **k: 0 if k.get("expected") == EXPECTED.INT else self.fail("must not fetch rows when count is 0")
        result = d.getStatements()
        self.assertEqual(result, [])

    def test_get_procedures_inference(self):
        set_dbms("PostgreSQL")
        self._inference()
        d = self._fresh()
        dbmod.inject.getValue = _inference_gv(2, ["sp_a", "sp_b"])
        result = d.getProcedures()
        self.assertEqual(sorted(result), ["sp_a", "sp_b"])

    def test_get_dbs_mssql_inband_paging(self):
        # MSSQL with no rows from the primary query falls into the query2 paging
        # loop (one indexed query per db until a blank value stops it).
        set_dbms("Microsoft SQL Server")
        conf.direct = True
        d = self._fresh()
        dbs = ["master", "model"]

        def gv(query, *a, **k):
            # The primary inband query is 'SELECT name FROM master..sysdatabases'
            # (no DB_NAME); make it return nothing so getDbs falls into the
            # 'SELECT DB_NAME(<index>)' paging loop (query2).
            if "DB_NAME" not in query:
                return None
            import re as _re
            idx = int(_re.findall(r"DB_NAME\((\d+)\)", query)[0])
            return dbs[idx] if idx < len(dbs) else ""

        dbmod.inject.getValue = gv
        result = d.getDbs()
        self.assertEqual(sorted(result), ["master", "model"])

    def test_get_tables_inference_grouped_per_db(self):
        # Blind table enumeration: count for the db, then one table name per index.
        set_dbms("MySQL")
        self._inference()
        d = self._fresh()
        conf.db = "shop"
        conf.tbl = None
        dbmod.inject.getValue = _inference_gv(2, ["orders", "items"])
        result = d.getTables()
        self.assertIn("shop", result)
        self.assertEqual(sorted(result["shop"]), ["items", "orders"])

    def test_get_columns_inference_spanner_quoted_schema(self):
        set_dbms("Spanner")
        self._inference()
        d = self._fresh()
        conf.db, conf.tbl = "order", "users"
        seen = []

        def gv(query, *a, **k):
            seen.append(query)
            return "1" if k.get("expected") == EXPECTED.INT else ["email"]

        dbmod.inject.getValue = gv
        d.getColumns(onlyColNames=True)
        self.assertEqual(len(seen), 2)
        for query in seen:
            self.assertTrue("CASE 'order' WHEN" in query, query)


class TestDatabasesBruteForce(_DbBase):
    def test_get_columns_bruteforce_resume_does_not_mix_tables(self):
        # Cached columns belong to one table each; a multi-table -T call must not reuse table 1's
        # dict for table 2 (which leaked every earlier table's columns into later ones).
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = "t1,t2"
        kb.data.has_information_schema = False
        kb.brute.columns = [
            ("testdb", "t1", "id", "int"),
            ("testdb", "t2", "email", "text"),
        ]

        def boom(*a, **k):
            raise AssertionError("fully cached tables must resume without querying")

        dbmod.inject.getValue = boom
        result = d.getColumns()
        self.assertEqual(result["testdb"]["t1"], {"id": "int"})
        self.assertEqual(result["testdb"]["t2"], {"email": "text"})

    def test_get_columns_bruteforce_partial_cache_is_not_treated_as_complete(self):
        # Only 't1' is in kb.brute.columns; 't2' was never brute-forced. Resuming would present
        # 't2' with no columns instead of probing it.
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = "t1,t2"
        kb.data.has_information_schema = False
        kb.brute.columns = [("testdb", "t1", "id", "int")]
        kb.choices.columnExists = "Y"
        called = []
        saved = dbmod.columnExists

        def fakeColumnExists(*a, **k):
            called.append(True)
            return {"testdb": {"t1": {"id": "int"}, "t2": {"email": "text"}}}

        dbmod.columnExists = fakeColumnExists
        try:
            d.getColumns()
        finally:
            dbmod.columnExists = saved
        self.assertTrue(called, "partial cache must fall through to columnExists()")

    def test_get_columns_bruteforce_resume_honors_fresh_queries_and_collist(self):
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = "t1"
        conf.col = "id"
        kb.data.has_information_schema = False
        kb.brute.columns = [
            ("testdb", "t1", "id", "int"),
            ("testdb", "t1", "email", "text"),
        ]

        # -C id must filter cached columns, not add all cached columns
        dbmod.inject.getValue = lambda *a, **k: None
        result = d.getColumns()
        self.assertEqual(result["testdb"]["t1"], {"id": "int"})

        # --fresh-queries must bypass even a cached result (with colList set)
        conf.freshQueries = True
        kb.choices.columnExists = "Y"
        called = []
        saved = dbmod.columnExists

        def fakeColumnExists(*a, **k):
            called.append(True)
            return {"testdb": {"t1": {"id": "int"}}}

        dbmod.columnExists = fakeColumnExists
        try:
            d.getColumns()
        finally:
            dbmod.columnExists = saved
        self.assertTrue(called, "--fresh-queries with -C must not resume cached columns")

    def test_get_tables_bruteforce_resume_multiple_databases(self):
        # -D a,b caches one kb.brute.tables entry per database; resume must match those entries (and
        # not compare each single-db key against the joined "a,b" string).
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        conf.db = "db1,db2"
        kb.data.has_information_schema = False
        kb.brute.tables = [("db1", "t1"), ("db2", "t2")]

        def boom(*a, **k):
            raise AssertionError("fully cached databases must resume without probing")

        self.addCleanup(setattr, dbmod, "tableExists", dbmod.tableExists)
        dbmod.tableExists = boom
        result = d.getTables()
        self.assertEqual(result, {"db1": ["t1"], "db2": ["t2"]})

    def test_get_columns_mysql_lt5_bruteforce_decline(self):
        # MySQL < 5 (no information_schema) forces bruteForce in getColumns; with
        # the common-column-existence prompt answered 'N' it returns None without
        # issuing any column query.
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = "users"
        kb.data.has_information_schema = False
        kb.choices.columnExists = None
        dbmod.readInput = lambda *a, **k: "N"

        def boom(*a, **k):
            raise AssertionError("bruteForce decline must not query columns")

        dbmod.inject.getValue = boom
        result = d.getColumns()
        self.assertIsNone(result)

    def test_get_columns_bruteforce_dumpmode_collist_on_decline(self):
        # bruteForce + decline + dumpMode + colList: the columns from colList are
        # stored with None type (the dump-mode salvage branch), not dropped.
        set_dbms("MySQL")
        conf.direct = True
        d = self._fresh()
        conf.db = "testdb"
        conf.tbl = "users"
        conf.col = "a,b"
        kb.data.has_information_schema = False
        kb.choices.columnExists = None
        dbmod.readInput = lambda *a, **k: "N"
        dbmod.inject.getValue = lambda *a, **k: None
        result = d.getColumns(dumpMode=True)
        cols = result["testdb"]["users"]
        self.assertEqual(sorted(cols.keys()), ["a", "b"])
        self.assertIsNone(cols.get("a"))


class TestApostropheInDatabaseName(_BaseEnumTest):
    def test_tables(self):
        seen = []
        for dbms in ("MySQL", "PostgreSQL"):
            set_dbms(dbms)
            conf.direct = True
            conf.db = "o'neil"
            d = self._fresh()
            dbmod.inject.getValue = lambda query, *a, **k: seen.append(query) or [["o'neil", "t1"]]
            d.getTables()
            self.assertIn("'o''neil'", seen[-1], msg=dbms)


if __name__ == "__main__":
    unittest.main()


def tearDownModule():
    reset_dbms()   # clear any DBMS forced via set_dbms() so it can't leak into later test modules
