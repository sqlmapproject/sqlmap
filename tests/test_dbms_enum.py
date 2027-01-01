#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

DBMS-specific enumeration overrides (plugins/dbms/<dbms>/enumeration.py),
driven through each full DBMS handler with the injection layer mocked, so the
dialect-specific table/column/user/privilege discovery paths run without a live
target, network, or DBMS. The in-band (UNION/error/direct) branch is taken via
conf.direct=True and inject.getValue is stubbed with canned result rows;
conf.batch=True avoids interactive prompts.

Consolidated from former tests/test_dbms_enum.py (Microsoft SQL Server),
tests/test_dbms_enum_a.py (Oracle/PostgreSQL/MySQL/SQLite) and
tests/test_dbms_enum_b.py (Sybase/MaxDB/MSSQL extra/DB2/Informix/Firebird/HSQLDB).

stdlib unittest only (no pytest / no pip); works on Python 2.7 and 3.x.
"""

import importlib
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms
bootstrap()

from lib.core.agent import agent
from lib.core.common import Backend
from lib.core.common import getCurrentThreadData
from lib.core.common import safeSQLIdentificatorNaming
from lib.core.common import splitFields
from lib.core.data import conf, kb, logger, queries
from lib.core.datatype import AttribDict
from lib.core.dicts import DUMP_DATA_PREPROCESS
from lib.core.enums import DBMS
from lib.core.enums import EXPECTED
from lib.core.enums import PAYLOAD
from lib.core.exception import SqlmapBaseException
from lib.core.exception import SqlmapUnsupportedFeatureException
from lib.request import inject


# ---------------------------------------------------------------------------
# Base for Microsoft SQL Server getTables (former test_dbms_enum.py)
# ---------------------------------------------------------------------------

class _EnumBaseMSSQL(unittest.TestCase):
    """Snapshot/restore the global state these enumerators mutate."""
    module = None  # the enumeration module whose inject.getValue we patch

    def setUp(self):
        self._direct = conf.direct
        self._db = conf.db
        self._gv = self.module.inject.getValue
        self._cachedTables = kb.data.get("cachedTables")
        self._cachedColumns = kb.data.get("cachedColumns")
        self._hintValue = kb.hintValue
        conf.direct = True
        kb.data.cachedTables = {}
        kb.data.cachedColumns = {}

    def tearDown(self):
        conf.direct = self._direct
        conf.db = self._db
        self.module.inject.getValue = self._gv
        kb.data.cachedTables = self._cachedTables
        kb.data.cachedColumns = self._cachedColumns
        kb.hintValue = self._hintValue


class TestMSSQLServerEnum(_EnumBaseMSSQL):
    import plugins.dbms.mssqlserver.enumeration as module

    def _handler(self):
        from plugins.dbms.mssqlserver import MSSQLServerMap
        set_dbms("Microsoft SQL Server")
        return MSSQLServerMap()

    def test_get_tables(self):
        # one database (conf.db), single-column rows: getTables keys the cache by
        # the db loop variable and stores the rows run through
        # arrayize -> unArrayize -> safeSQLIdentificatorNaming -> sorted().
        conf.db = "appdb"
        self.module.inject.getValue = lambda q, *a, **k: (
            3 if k.get("expected") == EXPECTED.INT else [["users"], ["products"], ["customers"]]
        )
        self._handler().getTables()
        tables = kb.data.cachedTables
        self.assertEqual(list(tables.keys()), ["appdb"])
        stored = tables["appdb"]
        # value is a real sorted list (the final sort step), not an echo of input
        self.assertEqual(stored, sorted(stored))
        # MSSQL qualifies bare names with the dbo schema; assert exact membership
        self.assertIn("dbo.users", stored)
        self.assertEqual(stored, ["dbo.customers", "dbo.products", "dbo.users"])

    def test_get_tables_exclude(self):
        self.addCleanup(conf.__setitem__, "exclude", conf.get("exclude"))
        conf.db, conf.exclude = "appdb", r"\A(?:users|order details)\Z"
        self.module.inject.getValue = lambda q, *a, **k: [["users"], ["order details"], ["sales.users"], ["products"]]
        self._handler().getTables()
        self.assertEqual(kb.data.cachedTables, {"appdb": ["dbo.products", "sales.users"]})

    def test_get_tables_multiple_dbs(self):
        # exercise the per-database keying with two DBs (conf.db = "a,b"): each db
        # in the loop gets its OWN sorted table list. Rows are single-column;
        # unArrayizeValue collapses each 1-tuple row to the scalar table name.
        conf.db = "appdb,salesdb"

        def getValue(q, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return 3
            # the query carries the db name (%s substituted); route per database
            if "appdb" in q:
                return [["users"], ["sessions"], ["accounts"]]
            return [["orders"], ["invoices"]]

        self.module.inject.getValue = getValue
        self._handler().getTables()
        tables = kb.data.cachedTables
        # exactly the two requested databases, each mapped to its own sorted list
        self.assertEqual(sorted(tables.keys()), ["appdb", "salesdb"])
        self.assertEqual(tables["appdb"], ["dbo.accounts", "dbo.sessions", "dbo.users"])
        self.assertEqual(tables["salesdb"], ["dbo.invoices", "dbo.orders"])

    def _schemaAware(self, query, *args, **kwargs):
        # 'sysobjects.uid' is a schema id (SQL Server 2005+), hence joining it with 'sysusers' misses the tables of user-defined schemas
        self.queries.append(query)
        return [["dbo.users"], ["Sales.Order Details"]] if "sys.schemas" in query else [["dbo.users"]]

    def test_get_tables_user_defined_schema(self):
        self.queries = []
        conf.db = "appdb"
        self.module.inject.getValue = self._schemaAware
        self._handler().getTables()
        self.assertEqual(kb.data.cachedTables, {"appdb": ["Sales.[Order Details]", "dbo.users"]})

    def test_search_user_defined_schema(self):
        self.queries = []
        saved = dict((_, conf.get(_)) for _ in ("tbl", "col", "exclude", "excludeSysDbs", "dumper"))
        savedVersion = kb.dbmsVersion
        found = []

        class _Dumper(object):
            def dbTables(self, tables):
                found.append(tables)

            def dbColumns(self, columns, colConsider, dbs):
                found.append(dbs)

        try:
            handler = self._handler()
            handler.likeOrExact = lambda what: ("2", "='%s'")
            handler.dumpFoundTables = handler.dumpFoundColumn = lambda *args: None
            kb.dbmsVersion = ["2022"]
            conf.exclude = conf.excludeSysDbs = None
            conf.dumper = _Dumper()
            conf.db, conf.tbl, conf.col = "appdb", "users", None
            self.module.inject.getValue = self._schemaAware
            handler.searchTable()
            self.assertEqual(found.pop(), {"appdb": ["dbo.users", "Sales.[Order Details]"]})
            self.assertIn("appdb..sysobjects.name='users'", self.queries[-1])
            conf.db, conf.tbl, conf.col = "appdb", None, "id"
            handler.searchColumn()
            self.assertEqual(found.pop(), {"appdb": {"dbo.users": {"id": None}, "Sales.[Order Details]": {"id": None}}})

            # rows have to be ordered by the value itself (i.e. not by '1'), as the same clause is being used in retrieval of its length
            conf.direct = False
            conf.db, conf.tbl, conf.col = "appdb", None, "id"
            self.module.inject.getValue = lambda query, *args, **kwargs: 2 if kwargs.get("expected") == EXPECTED.INT else (self.queries.append(query), "dbo.users" if "OFFSET 0" in query else "Sales.Order Details")[1]
            handler.searchColumn()
            self.assertEqual(found.pop(), {"appdb": {"dbo.users": {"id": None}, "Sales.[Order Details]": {"id": None}}})
            self.assertIn(" ORDER BY appdb.sys.schemas.name+'.'+appdb..sysobjects.name OFFSET 1 ROWS", self.queries[-1])
            conf.direct = True
            self.module.inject.getValue = self._schemaAware

            # no schemas in SQL Server 2000
            kb.dbmsVersion = ["2000"]
            conf.db, conf.tbl, conf.col = "appdb", "users", None
            handler.searchTable()
            self.assertNotIn("sys.schemas", self.queries[-1])
        finally:
            kb.dbmsVersion = savedVersion
            for key in saved:
                conf[key] = saved[key]


# ---------------------------------------------------------------------------
# Base for Oracle/PostgreSQL/MySQL/SQLite (former test_dbms_enum_a.py)
# ---------------------------------------------------------------------------

class _EnumBaseA(unittest.TestCase):
    """Snapshot/restore the global state these enumerators mutate.

    Other tests in the suite depend on clean globals (a leaked kb.hintValue
    breaks test_inference_engine; a leaked forced DBMS breaks others), so every
    knob touched here is captured in setUp and put back in tearDown.
    """

    # the enumeration module whose inject.getValue we patch (overridden per DBMS)
    module = None

    def setUp(self):
        # conf knobs
        self._direct = conf.direct
        self._batch = conf.batch
        self._user = conf.user
        self._db = conf.get("db")
        self._tbl = conf.get("tbl")
        self._exclude = conf.get("exclude")

        # injection layer (some override modules - e.g. SQLite/PostgreSQL - do not
        # import inject because their overrides return constants without querying)
        self._has_inject = hasattr(self.module, "inject")
        if self._has_inject:
            self._gv = self.module.inject.getValue

        # kb.data cached* containers
        self._cachedTables = kb.data.get("cachedTables")
        self._cachedColumns = kb.data.get("cachedColumns")
        self._cachedDbs = kb.data.get("cachedDbs")
        self._cachedUsers = kb.data.get("cachedUsers")
        self._cachedUsersRoles = kb.data.get("cachedUsersRoles")
        self._cachedUsersPrivileges = kb.data.get("cachedUsersPrivileges")
        self._has_information_schema = kb.data.get("has_information_schema")

        # state other tests are sensitive to
        self._hintValue = kb.hintValue
        self._injectionData = kb.injection.data
        self._forcedDbms = Backend.getForcedDbms()
        self._stickyDBMS = kb.stickyDBMS

        # avoid readInput EOFError flakiness and interactive prompts
        conf.direct = True
        conf.batch = True

    def tearDown(self):
        conf.direct = self._direct
        conf.batch = self._batch
        conf.user = self._user
        conf.db = self._db
        conf.tbl = self._tbl
        conf.exclude = self._exclude

        if self._has_inject:
            self.module.inject.getValue = self._gv

        kb.data.cachedTables = self._cachedTables
        kb.data.cachedColumns = self._cachedColumns
        kb.data.cachedDbs = self._cachedDbs
        kb.data.cachedUsers = self._cachedUsers
        kb.data.cachedUsersRoles = self._cachedUsersRoles
        kb.data.cachedUsersPrivileges = self._cachedUsersPrivileges
        kb.data.has_information_schema = self._has_information_schema

        kb.hintValue = self._hintValue
        kb.injection.data = self._injectionData
        kb.stickyDBMS = self._stickyDBMS
        if self._forcedDbms is not None:
            Backend.forceDbms(self._forcedDbms)
        else:
            kb.forcedDbms = None


class TestOracleEnum(_EnumBaseA):
    module = importlib.import_module("plugins.generic.users")       # Oracle roles go through the generic getRoles()

    def _handler(self):
        from plugins.dbms.oracle import OracleMap
        set_dbms("Oracle")
        return OracleMap()

    def test_get_roles(self):
        # rows are [GRANTEE, GRANTED_ROLE]; first column is the user, the rest roles
        conf.user = None
        kb.data.cachedUsersRoles = {}
        self.module.inject.getValue = lambda q, *a, **k: [
            ["SYS", "DBA"], ["SYS", "CONNECT"], ["SCOTT", "RESOURCE"]
        ]
        roles, areAdmins = self._handler().getRoles()
        self.assertIn("SYS", roles)
        self.assertIn("SCOTT", roles)
        self.assertEqual(set(roles["SYS"]), {"DBA", "CONNECT"})
        # DBA implies administrator
        self.assertIn("SYS", areAdmins)

    def test_get_roles_filtered_by_user(self):
        # conf.user populates a WHERE clause; canned rows still drive the parse
        conf.user = "SCOTT"
        kb.data.cachedUsersRoles = {}
        self.module.inject.getValue = lambda q, *a, **k: [["SCOTT", "RESOURCE"]]
        roles, _ = self._handler().getRoles()
        self.assertEqual(list(roles.keys()), ["SCOTT"])
        self.assertEqual(roles["SCOTT"], ["RESOURCE"])

    def test_get_roles_multiple_roles_per_user(self):
        # a user appearing across several rows accumulates all granted roles
        conf.user = None
        kb.data.cachedUsersRoles = {}
        self.module.inject.getValue = lambda q, *a, **k: [
            ["APP", "CONNECT"], ["APP", "RESOURCE"], ["APP", "CREATE SESSION"]
        ]
        roles, _ = self._handler().getRoles()
        self.assertEqual(
            set(roles["APP"]), {"CONNECT", "RESOURCE", "CREATE SESSION"}
        )


class TestPostgreSQLEnum(_EnumBaseA):
    module = importlib.import_module("plugins.dbms.postgresql.enumeration")

    def _handler(self):
        from plugins.dbms.postgresql import PostgreSQLMap
        set_dbms("PostgreSQL")
        return PostgreSQLMap()

    def test_get_hostname_unsupported(self):
        # PostgreSQL overrides getHostname purely to warn; it returns None
        self.assertIsNone(self._handler().getHostname())


class TestMySQLEnum(_EnumBaseA):
    # MySQL's enumeration.py adds no overrides (it is a bare `pass`); cover the
    # generic discovery path through the full MySQL handler instead.
    module = importlib.import_module("plugins.generic.enumeration")

    def _handler(self):
        from plugins.dbms.mysql import MySQLMap
        set_dbms("MySQL")
        return MySQLMap()

    def test_get_dbs(self):
        conf.db = None
        kb.data.cachedDbs = []
        kb.data.has_information_schema = True
        self.module.inject.getValue = lambda q, *a, **k: (
            3 if k.get("expected") == EXPECTED.INT
            else [["information_schema"], ["testdb"], ["mysql"]]
        )
        dbs = self._handler().getDbs()
        self.assertIn("testdb", dbs)
        self.assertEqual(set(kb.data.cachedDbs), set(dbs))


class TestSQLiteEnum(_EnumBaseA):
    module = importlib.import_module("plugins.dbms.sqlite.enumeration")

    def _handler(self):
        from plugins.dbms.sqlite import SQLiteMap
        set_dbms("SQLite")
        return SQLiteMap()

    def test_unsupported_simple_overrides(self):
        # SQLite overrides these to a warning + an empty/neutral return value
        h = self._handler()
        self.assertIsNone(h.getCurrentUser())
        self.assertIsNone(h.getCurrentDb())
        self.assertIsNone(h.getHostname())
        self.assertEqual(h.getUsers(), [])
        self.assertEqual(h.getDbs(), [])
        self.assertEqual(h.searchDb(), [])
        self.assertEqual(h.getStatements(), [])
        self.assertEqual(h.getPasswordHashes(), {})
        self.assertEqual(h.getPrivileges(), {})

    def test_is_dba_always_true(self):
        # on SQLite the current user is treated as having all privileges
        self.assertTrue(self._handler().isDba())

    def test_search_column_raises(self):
        with self.assertRaises(SqlmapUnsupportedFeatureException):
            self._handler().searchColumn()


# ---------------------------------------------------------------------------
# Base + helpers for Sybase/MaxDB/MSSQL extra/DB2/Informix/Firebird/HSQLDB
# (former test_dbms_enum_b.py)
# ---------------------------------------------------------------------------

def _fresh_cached():
    kb.data.cachedDbs = []
    kb.data.cachedTables = {}
    kb.data.cachedColumns = {}
    kb.data.cachedUsers = []
    kb.data.cachedUsersPrivileges = {}
    kb.data.cachedCounts = {}
    kb.data.cachedStatements = []
    kb.data.banner = None


class _NoOpDumper(object):
    """Swallow every dumper call so search methods don't emit/prompt."""

    def __getattr__(self, name):
        return lambda *a, **k: None


def _handler(display_name, dirname):
    """Instantiate the full *Map handler for the given DBMS."""
    set_dbms(display_name)
    main = importlib.import_module("plugins.dbms.%s" % dirname)
    cls = [getattr(main, n) for n in dir(main) if n.endswith("Map")][0]
    return cls()


class _EnumBaseB(unittest.TestCase):
    """Snapshot/restore every global these enumerators mutate."""

    # subclasses set these
    display_name = None
    dirname = None

    def setUp(self):
        # config snapshot
        self._direct = conf.direct
        self._batch = conf.batch
        self._db = conf.db
        self._tbl = conf.tbl
        self._col = conf.col
        self._user = conf.user
        self._exclude = conf.exclude
        self._search = conf.search
        self._getBanner = conf.getBanner
        self._excludeSysDbs = conf.excludeSysDbs
        self._dumper = conf.get("dumper")

        # kb snapshot
        self._cached = {k: kb.data.get(k) for k in (
            "cachedDbs", "cachedTables", "cachedColumns", "cachedUsers",
            "cachedUsersPrivileges", "cachedUsersRoles", "cachedCounts", "cachedStatements", "banner",
        )}
        self._hintValue = kb.hintValue
        self._injectionData = kb.injection.data
        self._currentDb = kb.data.get("currentDb")
        self._hasIS = kb.data.get("has_information_schema")

        # injection layer snapshot
        self._gv = inject.getValue
        self._cbe = getattr(inject, "checkBooleanExpression", None)

        # baseline config the in-band/non-interactive paths need
        conf.direct = True
        conf.batch = True
        kb.data.has_information_schema = True
        _fresh_cached()

        # restore the chosen DBMS for every test
        self.handler = _handler(self.display_name, self.dirname)
        # the enumeration module whose pivotDumpTable some tests stub
        self.em = importlib.import_module("plugins.dbms.%s.enumeration" % self.dirname)

    def tearDown(self):
        conf.direct = self._direct
        conf.batch = self._batch
        conf.db = self._db
        conf.tbl = self._tbl
        conf.col = self._col
        conf.user = self._user
        conf.exclude = self._exclude
        conf.search = self._search
        conf.getBanner = self._getBanner
        conf.excludeSysDbs = self._excludeSysDbs
        conf.dumper = self._dumper

        for k, v in self._cached.items():
            kb.data[k] = v
        kb.hintValue = self._hintValue
        kb.injection.data = self._injectionData
        kb.data.currentDb = self._currentDb
        kb.data.has_information_schema = self._hasIS

        inject.getValue = self._gv
        if self._cbe is not None:
            inject.checkBooleanExpression = self._cbe
        if hasattr(self.em, "pivotDumpTable"):
            # restore the pristine reference from the wrapper module
            import lib.utils.pivotdumptable as _pdt
            self.em.pivotDumpTable = _pdt.pivotDumpTable


# ---------------------------------------------------------------------------
# Sybase
# ---------------------------------------------------------------------------

class TestSybaseEnum(_EnumBaseB):
    display_name = "Sybase"
    dirname = "sybase"

    def _pivot(self, *value_lists):
        """Make em.pivotDumpTable return canned (entries, lengths) per call.

        Each successive call pops the next mapping of {colName: [values]}.
        """
        calls = list(value_lists)

        def fake(table, colList, count=None, blind=True, alias=None):
            mapping = calls.pop(0) if calls else {}
            entries = {}
            lengths = {}
            for col in colList:
                vals = mapping.get(col.split(".")[-1], [])
                entries[col] = list(vals)
                lengths[col] = 0
            return entries, lengths

        self.em.pivotDumpTable = fake

    def test_get_users(self):
        self._pivot({"name": ["sa", "guest"]})
        users = self.handler.getUsers()
        self.assertIn("sa", users)
        self.assertIn("guest", users)

    def test_get_password_hashes(self):
        # raw bytes of the hash can't survive a VARCHAR conversion, hence they are retrieved in hexadecimal form
        import plugins.generic.users as users
        original = users.pivotDumpTable
        queried = []

        self._pivot({"name": ["sa", "nopass"], "password": ["c0070f96", " "]}, {"name": ["sa", "nopass"]}, {"name": ["sa", "nopass"], "password": ["c0070f96", " "]})

        def fake(table, *args, **kwargs):
            queried.append(table)
            return self.em.pivotDumpTable(table, *args, **kwargs)

        users.pivotDumpTable = fake
        try:
            for direct in (True, False):
                kb.data.cachedUsersPasswords = {}
                conf.direct = direct
                kb.injection.data = {} if direct else {PAYLOAD.TECHNIQUE.BOOLEAN: AttribDict({"title": "x", "where": 1})}
                self.handler.getPasswordHashes()
                self.assertEqual(kb.data.cachedUsersPasswords, {"sa": ["0xc0070f96"], "nopass": ["NULL"]})
        finally:
            users.pivotDumpTable = original
            kb.data.cachedUsersPasswords = {}

        self.assertEqual(len(queried), 2)
        self.assertTrue(all("BINTOSTR(password)" in _ for _ in queried))

    def test_get_dbs(self):
        self._pivot({"name": ["master", "model"]})
        dbs = self.handler.getDbs()
        self.assertEqual(sorted(dbs), ["master", "model"])

    def test_get_tables(self):
        conf.db = "testdb"
        self._pivot({"name": ["users", "logs"]})
        tables = self.handler.getTables()
        self.assertIn("testdb", tables)
        self.assertEqual(sorted(tables["testdb"]), ["logs", "users"])

    def test_get_tables_exclude_sysdbs(self):
        conf.db = "master,sybpcidb,testdb"
        conf.excludeSysDbs = True
        self._pivot({"name": ["users"]})
        self.assertEqual(self.handler.getTables(), {"testdb": ["users"]})

    def test_get_columns_uses_tables_of_the_current_database(self):
        # tables of all databases are already known (e.g. --tables --columns)
        kb.data.cachedTables = {"master": ["dbo.spt_values"], "testdb": ["dbo.users"]}
        conf.db = "testdb"
        conf.tbl = None
        self._pivot({"name": ["id"], "usertype": ["7"]})
        self.assertEqual(self.handler.getColumns(), {"testdb": {"dbo.users": {"id": "int"}}})

    def test_get_columns_of_quoted_tables(self):
        # OBJECT_ID('testdb.dbo.[order]') is NULL
        queried = []

        def fake(table, colList, *args, **kwargs):
            queried.append(table)
            return dict((_, ["first name" if _.endswith("name") else "7"]) for _ in colList), {}

        self.em.pivotDumpTable = fake
        conf.db = "testdb"
        for name, expected in (("order", "testdb.dbo.order"), ("dbo.[my table]", "testdb.dbo.my table"), ("joe.users", "testdb.joe.users"), ("o'brien", "testdb.dbo.o''brien")):
            _fresh_cached()
            conf.tbl = name
            self.assertEqual(list(self.handler.getColumns()["testdb"].values()), [{"[first name]": "int"}])
            self.assertIn("object_id('%s')" % expected, queried[-1])

    def test_get_columns(self):
        conf.db = "testdb"
        conf.tbl = "users"
        # column pivot returns name + usertype: REAL Sybase numeric type ids that
        # getColumns resolves through SYBASE_TYPES (7 -> "int", 2 -> "varchar").
        from lib.core.dicts import SYBASE_TYPES
        self._pivot({"name": ["id", "name"], "usertype": ["7", "2"]})
        cols = self.handler.getColumns()
        self.assertIn("testdb", cols)
        # table key is identifier-normalized (may be schema-qualified)
        tbls = cols["testdb"]
        self.assertTrue(any("users" in t for t in tbls))
        colset = list(tbls.values())[0]
        # the VALUE is the resolved type name, not the raw usertype number:
        # proves the SYBASE_TYPES numeric->name mapping actually ran.
        self.assertEqual(colset["id"], SYBASE_TYPES[7])      # "int"
        self.assertEqual(colset["[name]"], SYBASE_TYPES[2])  # "varchar"

    def test_get_privileges(self):
        # getPrivileges -> getUsers (pivot) then isDba (checkBooleanExpression).
        # Drive the admin-set branch BOTH ways via the isDba oracle so the result
        # is not forced by a constant-True stub.
        conf.user = None

        # oracle True: every user is flagged DBA -> admins == all users
        self._pivot({"name": ["sa", "guest"]})
        inject.checkBooleanExpression = lambda *a, **k: True
        privs, admins = self.handler.getPrivileges()
        self.assertIn("sa", privs)        # users still enumerated as privilege keys
        self.assertIn("guest", privs)
        self.assertEqual(admins, set(["sa", "guest"]))

        # oracle False: nobody is a DBA -> admins is empty, but users still listed
        _fresh_cached()
        self._pivot({"name": ["sa", "guest"]})
        inject.checkBooleanExpression = lambda *a, **k: False
        privs, admins = self.handler.getPrivileges()
        self.assertIn("sa", privs)
        self.assertEqual(admins, set())

    def test_search_not_implemented(self):
        # these intentionally return [] with a warning on Sybase
        self.assertEqual(self.handler.searchDb(), [])
        self.assertEqual(self.handler.searchTable(), [])
        self.assertEqual(self.handler.searchColumn(), [])

    def test_get_hostname(self):
        # not possible on Sybase; just must not raise
        self.assertIsNone(self.handler.getHostname())

    def test_get_statements(self):
        self.assertEqual(self.handler.getStatements(), [])


# ---------------------------------------------------------------------------
# SAP MaxDB
# ---------------------------------------------------------------------------

class TestMaxDBEnum(_EnumBaseB):
    display_name = "SAP MaxDB"
    dirname = "maxdb"

    def _pivot(self, *value_lists):
        calls = list(value_lists)

        def fake(table, colList, count=None, blind=True, alias=None):
            mapping = calls.pop(0) if calls else {}
            entries = {}
            lengths = {}
            for col in colList:
                vals = mapping.get(col.split(".")[-1], [])
                entries[col] = list(vals)
                lengths[col] = 0
            return entries, lengths

        self.em.pivotDumpTable = fake

    def test_get_dbs(self):
        self._pivot({"schemaname": ["SYSTEM", "DOMAIN"]})
        dbs = self.handler.getDbs()
        self.assertEqual(sorted(dbs), ["DOMAIN", "SYSTEM"])

    def test_get_tables(self):
        conf.db = "SYSTEM"
        self._pivot({"tablename": ["USERS", "TABLES"]})
        tables = self.handler.getTables()
        # db key is identifier-normalized (uppercase names get quoted)
        self.assertEqual(len(tables), 1)
        tbls = list(tables.values())[0]
        self.assertEqual(sorted(tbls), ['"TABLES"', "USERS"])

    def test_get_columns(self):
        conf.db = "SYSTEM"
        conf.tbl = "USERS"
        self._pivot({
            "columnname": ["ID", "LOGIN"],
            "datatype": ["INTEGER", "CHAR"],
            "len": ["4", "32"],
        })
        cols = self.handler.getColumns()
        self.assertEqual(len(cols), 1)
        tbls = list(cols.values())[0]
        self.assertIn("USERS", tbls)
        self.assertEqual(tbls["USERS"]["ID"], "INTEGER(4)")

    def test_get_columns_uses_tables_of_the_current_database(self):
        # tables of all databases are already known (e.g. --tables --columns)
        kb.data.cachedTables = {"SALES": ["ITEMS"], "TESTDB": ["USERS"]}
        conf.db, conf.tbl = "TESTDB", None
        self._pivot({"columnname": ["ID"], "datatype": ["INTEGER"], "len": ["4"]})
        self.assertEqual(self.handler.getColumns(), {"TESTDB": {"USERS": {"ID": "INTEGER(4)"}}})

    def test_get_privileges_empty(self):
        self.assertEqual(self.handler.getPrivileges(), {})

    def test_get_password_hashes_empty(self):
        self.assertEqual(self.handler.getPasswordHashes(), {})

    def test_get_hostname(self):
        seen = []
        inject.getValue = lambda query, *a, **k: seen.append(query) or "HOST"
        saved, kb.data.hostname = kb.data.get("hostname"), None
        try:
            self.assertEqual(self.handler.getHostname(), "HOST")
            self.assertEqual(seen, ["SELECT NODE FROM SYSINFO.INSTANCE"])
        finally:
            kb.data.hostname = saved

    def _pivotTables(self):
        tables, pivot = [], self.em.pivotDumpTable

        def fake(table, *args, **kwargs):
            tables.append(table)
            return pivot(table, *args, **kwargs)

        self.em.pivotDumpTable = fake
        return tables

    def test_all_databases(self):
        # without '-D' only the tables of a (magic) database 'USER' were being enumerated
        conf.db = conf.tbl = None
        self._pivot({"schemaname": ["APP", "O'X"]}, {"tablename": ["USERS"]}, {"tablename": ["T"]})
        tables = self._pivotTables()
        self.assertEqual(len(self.handler.getTables()), 2)
        self.assertIn("schemaname='APP'", tables[1])
        self.assertIn("schemaname='O''X'", tables[2])

    def test_dump_column_types(self):
        # types of columns are needed for a proper dumping (e.g. LONG)
        conf.db, conf.tbl, conf.col = "APP", "BIG", "ID,T"
        self._pivot({"columnname": ["T"], "datatype": ["LONG     "], "len": [" "]})
        tables = self._pivotTables()
        columns = self.handler.getColumns(dumpMode=True)["APP"]["BIG"]
        self.assertEqual(sorted(columns.values(), key=str), ["LONG", None])
        self.assertIn(" AND columnname IN ('ID','T')", tables[0])
        self.assertIn("LONG", DUMP_DATA_PREPROCESS[DBMS.MAXDB])

    def _dumpTable(self, value, type_="VARCHAR(10)"):
        entries = importlib.import_module("plugins.generic.entries")
        seen = []
        inject.getValue = lambda query, *a, **k: seen.append(query) or value
        saved = entries.pivotDumpTable, entries.isTechniqueAvailable, conf.direct
        entries.pivotDumpTable = lambda table, colList, count=None, blind=True, alias=None: seen.append((table, blind)) or (dict((_, ["x"]) for _ in colList), dict((_, 1) for _ in colList))
        entries.isTechniqueAvailable = lambda technique: technique == PAYLOAD.TECHNIQUE.UNION
        conf.direct, conf.dumper = False, _NoOpDumper()
        conf.db, conf.tbl, conf.col = "APP", "BIG", None
        self.handler.getColumns = lambda *a, **k: kb.data.cachedColumns.update({"APP": {"BIG": {"ID": "INTEGER(10)", "TXT": type_}}})
        try:
            self.handler.dumpTable()
        finally:
            entries.pivotDumpTable, entries.isTechniqueAvailable, conf.direct = saved
        return seen

    def test_views(self):
        self.assertIn("'VIEW'", queries["SAP MaxDB"].tables.inband.query)

    def test_get_roles(self):
        # e.g. role was being shown for its owner instead of the user that has it
        conf.user = "app"
        self._pivot({"grantee": ["APP", "APP"], "role": ["WEBROLE", "R2"]})
        tables = self._pivotTables()
        self.assertEqual(self.handler.getRoles(), ({"APP": ["WEBROLE", "R2"]}, set()))
        self.assertIn(" AND grantee IN ('APP')", tables[0])
        self.assertEqual(json.loads(json.dumps(self.handler.getRoles()[0])), {"APP": ["WEBROLE", "R2"]})

    def _searchFor(self, method, **mapping):
        found = []
        saved = conf.batch, conf.dumper
        self._pivot(mapping)
        tables = self._pivotTables()
        conf.batch, conf.dumper = True, _NoOpDumper()
        conf.dumper.lister = conf.dumper.dbTables = lambda *args: found.append(args[-1])
        conf.dumper.dbColumns = lambda *args: found.append(args)
        self.handler.dumpFoundTables = self.handler.dumpFoundColumn = lambda *args: None
        try:
            getattr(self.handler, method)()
        finally:
            conf.batch, conf.dumper = saved
        return found[0], tables[0]

    def test_search(self):
        conf.db, conf.tbl, conf.col = "app", None, None
        self.assertEqual(self._searchFor("searchDb", schemaname=["APP"])[0], ["APP"])

        conf.db, conf.tbl, conf.excludeSysDbs = None, "it's", True
        found, table = self._searchFor("searchTable", schemaname=["APP", "APP"], tablename=["USERS", "V_USERS"])
        self.assertEqual(found, {"APP": ["USERS", "V_USERS"]})
        self.assertIn("LIKE '%it''s%' AND NOT schemaname IN ('SYSINFO','DOMAIN')", table)

        conf.db, conf.tbl, conf.col = "APP", "USERS", "LOGIN"
        found, table = self._searchFor("searchColumn", schemaname=["APP"], tablename=["USERS"], columnname=["LOGIN"], datatype=["VARCHAR"])
        self.assertEqual(found, ({"LOGIN": {"APP": ["USERS"]}}, "1", {"APP": {"USERS": {"LOGIN": "VARCHAR"}}}))
        self.assertIn("columnname LIKE '%LOGIN%' AND schemaname IN ('APP') AND tablename IN ('USERS')", table)

    def test_comments(self):
        seen = []
        saved = self.em.isTechniqueAvailable, conf.getComments
        inject.getValue = lambda query, *a, **k: seen.append(query) or "comment"
        conf.db, conf.tbl = "APP", "USERS"
        try:
            self.em.isTechniqueAvailable, conf.getComments = lambda technique: technique == PAYLOAD.TECHNIQUE.UNION, True
            self._pivot({"tablename": ["USERS"]}, {"columnname": ["NAME"], "datatype": ["CHAR"], "len": ["32"]})
            self.handler.getTables()
            self.handler.getColumns()
        finally:
            self.em.isTechniqueAvailable, conf.getComments = saved
        self.assertEqual([_.split(" WHERE ")[-1] for _ in seen], ["schemaname='APP' AND tablename='USERS'", "schemaname='APP' AND tablename='USERS' AND columnname='NAME'"])

    def test_dump_schema_qualified(self):
        self.assertTrue(any(" FROM APP.BIG" in _ for _ in self._dumpTable([["1", "x"]]) if not isinstance(_, tuple)))

    def test_dump_wide_rows(self):
        # width of the whole row is limited, while LONG columns can't be concatenated with others nor retrieved in a blind manner
        self.assertIn(("APP.BIG", False), self._dumpTable(None))
        self.assertIn(("APP.BIG", False), self._dumpTable([["1", "x"]], "LONG"))
        self.assertFalse(any(isinstance(_, tuple) for _ in self._dumpTable([["1", "x"]])))

    def test_is_dba(self):
        # "Correlated subquery not allowed" in case of a (scalar) subquery inside of the UNION SELECT
        self.assertTrue(queries["SAP MaxDB"].is_dba.query.startswith("USER() IN (SELECT "))

    def test_get_statements(self):
        self.assertEqual(self.handler.getStatements(), [])


# ---------------------------------------------------------------------------
# Microsoft SQL Server (methods NOT covered by TestMSSQLServerEnum above)
# ---------------------------------------------------------------------------

class TestMSSQLServerExtraEnum(_EnumBaseB):
    display_name = "Microsoft SQL Server"
    dirname = "mssqlserver"

    def test_get_privileges(self):
        # getPrivileges -> getUsers (generic, inject.getValue) then isDba.
        # Exercise the admin-set branch BOTH ways via the isDba oracle.
        conf.user = None
        inject.getValue = lambda q, *a, **k: ["sa", "BUILTIN\\Administrators"]

        # oracle True: all users flagged DBA
        inject.checkBooleanExpression = lambda *a, **k: True
        privs, admins = self.handler.getPrivileges()
        self.assertIn("sa", privs)
        self.assertEqual(admins, set(["sa", "BUILTIN\\Administrators"]))

        # oracle False: none are DBA -> empty admin set, users still enumerated
        _fresh_cached()
        inject.getValue = lambda q, *a, **k: ["sa", "BUILTIN\\Administrators"]
        inject.checkBooleanExpression = lambda *a, **k: False
        privs, admins = self.handler.getPrivileges()
        self.assertIn("sa", privs)
        self.assertEqual(admins, set())

    def test_get_privileges_users(self):
        inject.checkBooleanExpression = lambda query, *a, **k: "'sa'" in query
        conf.user = "sa,guest"
        self.assertEqual(self.handler.getPrivileges(), ({"sa": None, "guest": None}, set(["sa"])))

        _fresh_cached()
        conf.user = "CU"
        self.handler.getCurrentUser = lambda: "sa"
        self.assertEqual(self.handler.getPrivileges(), ({"sa": None}, set(["sa"])))

    def test_search_table(self):
        conf.db = "testdb"
        conf.tbl = "users"
        # in-band branch: getValue returns matching table name(s)
        inject.getValue = lambda q, *a, **k: ["users"]
        # capture the discovered tables instead of dumping them
        captured = {}
        conf.dumper = _NoOpDumper()
        self.handler.dumpFoundTables = lambda tables: captured.update(tables)
        self.handler.searchTable()
        # at least one database mapped to the matched table
        flat = set()
        for tbls in captured.values():
            flat.update(tbls)
        self.assertTrue(any("users" in t for t in flat))

    def test_search_column(self):
        conf.db = "testdb"
        conf.tbl = None
        conf.col = "password"
        # exact match (no wildcard) so no recursive getColumns call;
        # getValue returns the tables that contain the column
        inject.getValue = lambda q, *a, **k: ["users"]
        captured = {}
        conf.dumper = _NoOpDumper()
        self.handler.dumpFoundColumn = lambda dbs, foundCols, colConsider: captured.update(dbs)
        self.handler.searchColumn()
        # the searched column was located in at least one table
        flat = set()
        for tbls in captured.values():
            flat.update(tbls)
        self.assertTrue(any("users" in t for t in flat))


    def test_failed_name_retrieval(self):
        found, saved = [], (conf.direct, kb.injection.data)
        self.handler.dumpFoundColumn = lambda *args: found.append(args)
        self.handler.dumpFoundTables = lambda *args: found.append(args)
        conf.dumper = _NoOpDumper()
        inject.getValue = lambda query, *args, **kwargs: "1" if kwargs.get("expected") else None
        try:
            conf.direct = False
            kb.injection.data = {PAYLOAD.TECHNIQUE.BOOLEAN: {"title": "AND boolean-based blind"}}
            conf.db, conf.tbl, conf.col = "testdb", None, "password"
            self.handler.searchColumn()
            conf.tbl, conf.col = "users", None
            self.handler.searchTable()
            self.assertEqual(found, [])
        finally:
            conf.direct, kb.injection.data = saved


# ---------------------------------------------------------------------------
# IBM DB2
# ---------------------------------------------------------------------------

class TestDB2Enum(_EnumBaseB):
    display_name = "IBM DB2"
    dirname = "db2"

    def test_get_password_hashes_empty(self):
        self.assertEqual(self.handler.getPasswordHashes(), {})

    def test_get_statements_empty(self):
        self.assertEqual(self.handler.getStatements(), [])


# ---------------------------------------------------------------------------
# Informix
# ---------------------------------------------------------------------------

class TestInformixEnum(_EnumBaseB):
    display_name = "Informix"
    dirname = "informix"

    def test_get_tables_and_count(self):
        queries_ = []

        def gv(query, *a, **k):
            queries_.append(query)
            return "7" if "COUNT(" in query else ["users", "vusers"]

        inject.getValue = gv
        conf.db, conf.tbl = "testdb", None
        self.assertEqual(sorted(self.handler.getTables()["testdb"]), ["users", "vusers"])
        self.assertIn(" FROM testdb:SYSTABLES ", queries_[0])
        conf.tbl = "users"
        self.assertEqual(self.handler.getCount(), {"testdb": {7: ["users"]}})
        self.assertTrue(queries_[-1].endswith(" FROM testdb:users"))

    def test_identifiers(self):
        self.assertEqual(safeSQLIdentificatorNaming("name"), "name")    # Note: "name" is a string there
        self.assertEqual(safeSQLIdentificatorNaming("first name"), '"first name"')

    def test_limited_union(self):
        query = agent.limitQuery(3, "SELECT name FROM testdb:users", None)
        self.assertEqual(query, "SELECT SKIP 3 LIMIT 1 name FROM testdb:users")
        query = agent.forgeUnionQuery(agent.concatQuery(query), 0, 1, None, "", "", "NULL", None, limited=True)
        self.assertIn("(SELECT * FROM (SELECT SKIP 3 LIMIT 1 '", query)

    def test_search_db(self):
        self.assertEqual(self.handler.searchDb(), [])

    def test_search_table(self):
        self.assertEqual(self.handler.searchTable(), [])

    def test_search_column(self):
        self.assertEqual(self.handler.searchColumn(), [])

    def test_get_statements(self):
        self.assertEqual(self.handler.getStatements(), [])


# ---------------------------------------------------------------------------
# Firebird
# ---------------------------------------------------------------------------

class TestFirebirdEnum(_EnumBaseB):
    display_name = "Firebird"
    dirname = "firebird"

    def test_get_dbs_empty(self):
        self.assertEqual(self.handler.getDbs(), [])

    def test_get_password_hashes_empty(self):
        self.assertEqual(self.handler.getPasswordHashes(), {})

    def test_search_db_empty(self):
        self.assertEqual(self.handler.searchDb(), [])

    def test_get_hostname(self):
        self.assertIsNone(self.handler.getHostname())

    def test_get_statements_generic(self):
        seen = {"query": None}

        def gv(query, *a, **k):
            seen["query"] = query
            return [["SELECT 1 FROM RDB$DATABASE"]]

        inject.getValue = gv
        self.assertEqual(self.handler.getStatements(), ["SELECT 1 FROM RDB$DATABASE"])
        self.assertIn("MON$STATEMENTS", seen["query"])

    def test_get_statements_pre_21_warns(self):
        saved = kb.dbmsVersion
        Backend.setVersion("Firebird 2.0.7")
        try:
            self.assertEqual(self.handler.getStatements(), [])
        finally:
            kb.dbmsVersion = saved

    def test_get_roles_generic(self):
        seen = {"query": None}

        def gv(query, *a, **k):
            seen["query"] = query
            return [["SYSDBA", "RDB$ADMIN"], ["SYSDBA", "SQLMAP_ROLE"]]

        inject.getValue = gv
        roles, _ = self.handler.getRoles()
        self.assertIn("RDB$USER_PRIVILEGES", seen["query"])
        self.assertEqual(set(roles["SYSDBA"]), set(["RDB$ADMIN", "SQLMAP_ROLE"]))

    def test_get_roles_pre_2_warns(self):
        saved = kb.dbmsVersion
        Backend.setVersion("Firebird 1.5.6")
        try:
            self.assertEqual(self.handler.getRoles(), {})
        finally:
            kb.dbmsVersion = saved


# ---------------------------------------------------------------------------
# HSQLDB
# ---------------------------------------------------------------------------

class TestHSQLDBEnum(_EnumBaseB):
    display_name = "HSQLDB"
    dirname = "hsqldb"

    def test_get_banner(self):
        conf.getBanner = True
        kb.data.banner = None
        # getValue returns a single-element LIST; getBanner pipes it through
        # unArrayizeValue, which must unwrap it to the scalar banner string.
        inject.getValue = lambda q, *a, **k: ["HSQLDB 2.5.1"]
        banner = self.handler.getBanner()
        self.assertEqual(banner, "HSQLDB 2.5.1")

    def test_get_privileges_generic(self):
        seen = {"query": None}

        def gv(query, *a, **k):
            seen["query"] = query
            return [["PUBLIC", "SELECT"], ["PUBLIC", "USAGE"]]

        inject.getValue = gv
        privileges, areAdmins = self.handler.getPrivileges()
        self.assertIn("INFORMATION_SCHEMA.TABLE_PRIVILEGES", seen["query"])
        self.assertEqual(set(privileges["PUBLIC"]), set(["SELECT", "USAGE"]))
        self.assertEqual(areAdmins, set())

    def test_get_privileges_pre_2_warns(self):
        saved = kb.dbmsVersion
        Backend.setVersion("HSQLDB 1.8.0")
        try:
            self.assertEqual(self.handler.getPrivileges(), {})
        finally:
            kb.dbmsVersion = saved

    def test_get_hostname(self):
        self.assertIsNone(self.handler.getHostname())

    def test_get_statements_generic(self):
        seen = {"query": None}

        def gv(query, *a, **k):
            seen["query"] = query
            return [["SELECT 1 FROM INFORMATION_SCHEMA.SYSTEM_USERS"]]

        inject.getValue = gv
        self.assertEqual(self.handler.getStatements(), ["SELECT 1 FROM INFORMATION_SCHEMA.SYSTEM_USERS"])
        self.assertIn("INFORMATION_SCHEMA.SYSTEM_SESSIONS", seen["query"])

    def test_get_statements_pre_2_warns(self):
        saved = kb.dbmsVersion
        Backend.setVersion("HSQLDB 1.8.0")
        try:
            self.assertEqual(self.handler.getStatements(), [])
        finally:
            kb.dbmsVersion = saved

    def test_get_current_db_default_schema(self):
        from lib.core.settings import HSQLDB_DEFAULT_SCHEMA
        self.assertEqual(self.handler.getCurrentDb(), HSQLDB_DEFAULT_SCHEMA)


# ---------------------------------------------------------------------------
# H2
# ---------------------------------------------------------------------------

class TestH2Enum(_EnumBaseB):
    display_name = "H2"
    dirname = "h2"

    def test_get_privileges_generic(self):
        seen = {"query": None}

        def gv(query, *a, **k):
            seen["query"] = query
            return [["SA", "SELECT, DELETE"]]

        inject.getValue = gv
        privileges, areAdmins = self.handler.getPrivileges()
        self.assertIn("INFORMATION_SCHEMA.RIGHTS", seen["query"])
        self.assertEqual(set(privileges["SA"]), set(["SELECT", "DELETE"]))
        self.assertEqual(areAdmins, set())

    def test_get_statements_generic(self):
        seen = {"query": None}

        def gv(query, *a, **k):
            seen["query"] = query
            return [["SELECT 1 FROM INFORMATION_SCHEMA.USERS"]]

        inject.getValue = gv
        self.assertEqual(self.handler.getStatements(), ["SELECT 1 FROM INFORMATION_SCHEMA.USERS"])
        self.assertIn("INFORMATION_SCHEMA.SESSIONS", seen["query"])

    def test_get_statements_pre_2_warns(self):
        saved = kb.dbmsVersion
        Backend.setVersion("1.4.200")
        try:
            self.assertEqual(self.handler.getStatements(), [])
        finally:
            kb.dbmsVersion = saved


# ---------------------------------------------------------------------------
# Apache Derby
# ---------------------------------------------------------------------------

class TestDerbyEnum(_EnumBaseB):
    display_name = "Apache Derby"
    dirname = "derby"

    def test_get_statements_generic(self):
        seen = {"query": None}

        def gv(query, *a, **k):
            seen["query"] = query
            return [["SELECT * FROM SYSIBM.SYSDUMMY1"]]

        inject.getValue = gv
        self.assertEqual(self.handler.getStatements(), ["SELECT * FROM SYSIBM.SYSDUMMY1"])
        self.assertIn("SYSCS_DIAG.TRANSACTION_TABLE", seen["query"])


# ---------------------------------------------------------------------------
# MonetDB
# ---------------------------------------------------------------------------

class TestMonetDBEnum(_EnumBaseB):
    display_name = "MonetDB"
    dirname = "monetdb"

    def test_get_privileges_generic(self):
        seen = {"query": None}

        def gv(query, *a, **k):
            seen["query"] = query
            return [["public", "SELECT"], ["public", "EXECUTE"]]

        inject.getValue = gv
        privileges, areAdmins = self.handler.getPrivileges()
        self.assertIn("sys.describe_privileges", seen["query"])
        self.assertEqual(set(privileges["public"]), set(["SELECT", "EXECUTE"]))
        self.assertEqual(areAdmins, set())

    def test_get_roles_generic(self):
        seen = {"query": None}

        def gv(query, *a, **k):
            seen["query"] = query
            return [["monetdb", "sqlmap_role"]]

        inject.getValue = gv
        roles, _ = self.handler.getRoles()
        self.assertIn("sys.user_role", seen["query"])
        self.assertEqual(roles["monetdb"], ["sqlmap_role"])

    def test_get_statements_generic(self):
        seen = {"query": None}

        def gv(query, *a, **k):
            seen["query"] = query
            return [["SELECT 1"]]

        inject.getValue = gv
        self.assertEqual(self.handler.getStatements(), ["SELECT 1"])
        self.assertIn("sys.prepared_statements", seen["query"])


# ---------------------------------------------------------------------------
# Presto / Trino
# ---------------------------------------------------------------------------

class TestPrestoEnum(_EnumBaseB):
    display_name = "Presto"
    dirname = "presto"

    def test_get_statements_generic(self):
        saved = kb.dbmsVersion
        Backend.setVersion("Presto 481")
        seen = {"query": None}

        def gv(query, *a, **k):
            seen["query"] = query
            return [["SELECT * FROM users"]]

        inject.getValue = gv
        try:
            self.assertEqual(self.handler.getStatements(), ["SELECT * FROM users"])
            self.assertIn("system.runtime.queries", seen["query"])
        finally:
            kb.dbmsVersion = saved

    def test_get_statements_pre_0178_warns(self):
        saved = kb.dbmsVersion
        Backend.setVersion("Presto 0.177")
        try:
            self.assertEqual(self.handler.getStatements(), [])
        finally:
            kb.dbmsVersion = saved


# ---------------------------------------------------------------------------
# All DBMSes
# ---------------------------------------------------------------------------

class TestNamesInQueries(unittest.TestCase):
    """
    Every enumeration of every DBMS is being run (inband and blind) with names containing an apostrophe, where names
    have to be escaped, without the quotes of identificators and compared with a proper column
    """

    HANDLERS = (
        (DBMS.ACCESS, "access"), (DBMS.ALTIBASE, "altibase"), (DBMS.CACHE, "cache"), (DBMS.CLICKHOUSE, "clickhouse"), (DBMS.CRATEDB, "cratedb"),
        (DBMS.CUBRID, "cubrid"), (DBMS.DB2, "db2"), (DBMS.DERBY, "derby"), (DBMS.EXTREMEDB, "extremedb"), (DBMS.FIREBIRD, "firebird"),
        (DBMS.FRONTBASE, "frontbase"), (DBMS.H2, "h2"), (DBMS.HANA, "hana"), (DBMS.HSQLDB, "hsqldb"), (DBMS.INFORMIX, "informix"),
        (DBMS.MAXDB, "maxdb"), (DBMS.MCKOI, "mckoi"), (DBMS.MIMERSQL, "mimersql"), (DBMS.MONETDB, "monetdb"), (DBMS.MSSQL, "mssqlserver"),
        (DBMS.MYSQL, "mysql"), (DBMS.ORACLE, "oracle"), (DBMS.PGSQL, "postgresql"), (DBMS.PRESTO, "presto"), (DBMS.RAIMA, "raima"),
        (DBMS.SNOWFLAKE, "snowflake"), (DBMS.SPANNER, "spanner"), (DBMS.SQLITE, "sqlite"), (DBMS.SYBASE, "sybase"), (DBMS.VERTICA, "vertica"),
        (DBMS.VIRTUOSO, "virtuoso"),
    )

    DEFAULT_VERSION = "9"
    VERSIONS = {DBMS.MSSQL: "2019", DBMS.MYSQL: "8.0", DBMS.H2: "2", DBMS.HSQLDB: "2.5", DBMS.FIREBIRD: "3.0", DBMS.PRESTO: "0.300", DBMS.ORACLE: "19", DBMS.MAXDB: "7.9"}

    # (method, conf.db, conf.tbl, conf.col, conf.user)
    CALLS = (
        ("isDba", None, None, None, None),
        ("getUsers", None, None, None, None),
        ("getPasswordHashes", None, None, None, None),
        ("getPasswordHashes", None, None, None, "o'usr"),
        ("getPrivileges", None, None, None, None),
        ("getPrivileges", None, None, None, "o'usr"),
        ("getRoles", None, None, None, None),
        ("getRoles", None, None, None, "o'usr"),
        ("getTables", "o'db", None, None, None),
        ("getColumns", "o'db", "o'tbl", None, None),
        ("getColumns", "o'db", "o'tbl", "o'col", None),
        ("getCount", "o'db", None, None, None),
        ("searchDb", "o'db", None, None, None),
        ("searchTable", "o'db", "o'tbl", None, None),
        ("searchColumn", "o'db", "o'tbl", "o'col", None),
    )

    COLUMNS = {
        "db": r"SCHEM|DATABASE|OWNER|NSPNAME|TBCREATOR|USER_NAME|\ANAME",
        "tbl": r"\ATAB(LE)?_?NAME|\ATABLE\Z|\ATB(L_)?NAME|CLASS|REL|OBJECT_NAME|\ANAME",
        "col": r"ATT|COL|FIELD|\ANAME",
        "usr": r"USE|GRANTEE|A_NME|\AU\Z|\ANAME",
    }

    def setUp(self):
        self._conf, self._kb = dict(conf), dict(kb)
        self._gv, self._threaded = inject.getValue, inject._threadedInferenceValues
        self._databases = importlib.import_module("plugins.generic.databases")
        self._tableExists, self._databases.tableExists = self._databases.tableExists, lambda *args, **kwargs: None
        self._injectionData = kb.injection.data
        self._disableStdOut = getCurrentThreadData().disableStdOut
        self._disabled = logger.disabled
        logger.disabled = True

    def tearDown(self):
        for current, saved in ((conf, self._conf), (kb, self._kb)):
            current.clear()
            current.update(saved)
        kb.injection.data = self._injectionData
        inject.getValue, inject._threadedInferenceValues = self._gv, self._threaded
        self._databases.tableExists = self._tableExists
        getCurrentThreadData().disableStdOut = self._disableStdOut
        logger.disabled = self._disabled
        reset_dbms()

    def _run(self, dbms, dirname, technique, call, threads=1):
        """
        Returns queries used by a given enumeration
        """

        retVal = []

        def getValue(query, *args, **kwargs):
            retVal.append(query)
            if kwargs.get("expected") == EXPECTED.BOOL:
                return True
            elif kwargs.get("expected") == EXPECTED.INT or re.match(r"(?i)SELECT\s+(LTRIM\(STR\()?COUNT\(", query):
                return 2
            elif technique == PAYLOAD.TECHNIQUE.BOOLEAN:
                return "o'v%d" % (len(retVal) % 5)
            else:
                count = len(splitFields(re.sub(r"(?i) FROM .*", "", query)))
                return [["o'r%d%d" % (i, j) for j in range(count)] if count > 1 else "o'r%d" % i for i in range(2)]

        inject.getValue = getValue
        inject._threadedInferenceValues = lambda builder, indices, *args, **kwargs: [getValue(builder(_)) for _ in indices]
        kb.data = AttribDict()
        handler = _handler(dbms, dirname)
        _fresh_cached()
        kb.data.has_information_schema = True
        kb.data.currentUser = ""
        kb.dbmsVersion = [self.VERSIONS.get(dbms, self.DEFAULT_VERSION)]
        kb.dumpTable = None
        kb.injection.data = {technique: AttribDict({"where": PAYLOAD.WHERE.ORIGINAL, "vector": None, "title": ""})}
        conf.batch, conf.direct, conf.technique, conf.getComments, conf.exclude, conf.threads = True, None, None, threads == 1, None, threads
        method, conf.db, conf.tbl, conf.col, conf.user = call
        conf.search = method.startswith("search")
        conf.dumper = _NoOpDumper()

        try:
            getattr(handler, method)()
        except SqlmapBaseException:
            pass

        return retVal

    def test_names(self):
        seen = set()
        for dbms, dirname in self.HANDLERS:
            for technique, threads in ((PAYLOAD.TECHNIQUE.UNION, 1), (PAYLOAD.TECHNIQUE.BOOLEAN, 1), (PAYLOAD.TECHNIQUE.BOOLEAN, 4)):
                for call in self.CALLS:
                    for query in self._run(dbms, dirname, technique, call, threads):
                        if dbms == DBMS.INFORMIX and "o'db:" in query:      # Note: name of a database can't be quoted there
                            continue

                        message = "%s (%s): %s" % (dbms, call[0], query)
                        self.assertFalse(re.search("['\"`]", re.sub(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|`(?:[^`]|``)*`|\[[^\]]*\]", "", query)), msg=message)
                        self.assertFalse(re.search(r"%[sd]\b|'None'|\[DB\]", query), msg=message)
                        self.assertFalse(re.search(r"(?<!OBJECT_ID\()'%?[\"`\[](o''|o__ORD_)", query), msg=message)

                        for column, quote, kind in re.findall(r"([\w.$\":\[\]()]+)\s*(?:=|<>|!=|I?LIKE|IN)\s*\(?'%?(\W?)o''(db|tbl|col|usr)\b", query):
                            seen.add((dbms, technique, kind))
                            self.assertEqual(quote, "", msg=message)
                            self.assertTrue(re.search(self.COLUMNS[kind], re.split(r"[.(]", column.upper().strip('()"'))[-1]), msg=message)

        for technique in (PAYLOAD.TECHNIQUE.UNION, PAYLOAD.TECHNIQUE.BOOLEAN):
            for kind, count in (("db", 20), ("tbl", 20), ("col", 15), ("usr", 10)):
                self.assertGreaterEqual(len([_ for _ in seen if _[1:] == (technique, kind)]), count, msg="%s %s" % (technique, kind))

    def test_dump(self):
        # the second row (i.e. index 1 or 2) of a column in case of blind techniques
        expected = {
            DBMS.ALTIBASE: "SELECT %s FROM mydb.mytbl ORDER BY myid LIMIT 2,1",
            DBMS.CACHE: "SELECT TOP 1 %s FROM (SELECT TOP ALL * FROM mydb.mytbl ORDER BY myid) WHERE %%VID=2",
            DBMS.CLICKHOUSE: "SELECT %s FROM mydb.mytbl ORDER BY myid LIMIT 1,1",
            DBMS.CRATEDB: "SELECT %s FROM mydb.mytbl ORDER BY myid LIMIT 1 OFFSET 1",
            DBMS.CUBRID: "SELECT %s FROM mydb.mytbl ORDER BY myid LIMIT 1,1",
            DBMS.DB2: "SELECT %s FROM (SELECT ROW_NUMBER() OVER (ORDER BY myid) AS CAP,mydb.mytbl.* FROM mydb.mytbl) AS qq WHERE CAP=2",
            DBMS.DERBY: "SELECT %s FROM mydb.mytbl ORDER BY myid OFFSET 1 ROWS FETCH FIRST 1 ROW ONLY",
            DBMS.FIREBIRD: "SELECT FIRST 1 SKIP 1 %s FROM mytbl ORDER BY myid",
            DBMS.FRONTBASE: "SELECT TOP (1,1) %s FROM mydb.mytbl ORDER BY myid",
            DBMS.H2: "SELECT %s FROM mydb.mytbl ORDER BY myid LIMIT 1 OFFSET 1",
            DBMS.HANA: "SELECT %s FROM mydb.mytbl ORDER BY myid LIMIT 1 OFFSET 1",
            DBMS.HSQLDB: "SELECT %s FROM mydb.mytbl ORDER BY myid LIMIT 1 OFFSET 1",
            DBMS.INFORMIX: "SELECT SKIP 1 LIMIT 1 %s FROM mydb:mytbl ORDER BY myid",
            DBMS.MIMERSQL: "SELECT %s FROM mydb.mytbl ORDER BY myid OFFSET 1 FETCH 1",
            DBMS.MONETDB: "SELECT z FROM (SELECT %s AS z,row_number() over(ORDER BY myid) AS y FROM mydb.mytbl)x WHERE x.y-1=1",
            DBMS.MSSQL: "SELECT %s FROM (SELECT *, %s AS SQLMAPCAPVAL, ROW_NUMBER() OVER (ORDER BY myid) AS CAP FROM mydb.dbo.mytbl)x WHERE CAP=2",
            DBMS.MYSQL: "SELECT %s FROM mydb.mytbl ORDER BY myid LIMIT 1,1",
            DBMS.ORACLE: "SELECT %s FROM (SELECT qq.*,ROWNUM AS CAP FROM mydb.mytbl qq ORDER BY ROWNUM) WHERE CAP=2",
            DBMS.PGSQL: "SELECT %s FROM mydb.mytbl ORDER BY myid OFFSET 1 LIMIT 1",
            DBMS.PRESTO: "SELECT %s FROM mydb.mytbl ORDER BY myid OFFSET 1 LIMIT 1",
            DBMS.SNOWFLAKE: "SELECT %s FROM mydb.mytbl ORDER BY myid LIMIT 1 OFFSET 1",
            DBMS.SPANNER: "SELECT %s FROM mydb.mytbl ORDER BY myid LIMIT 1 OFFSET 1",
            DBMS.SQLITE: "SELECT %s FROM mytbl ORDER BY rowid LIMIT 1,1",
            DBMS.VERTICA: "SELECT %s FROM mydb.mytbl ORDER BY myid OFFSET 1 LIMIT 1",
            DBMS.VIRTUOSO: "SELECT TOP (1,1) %s FROM mydb.mytbl ORDER BY myid",
        }

        for dbms, dirname in self.HANDLERS:
            if dbms in expected:
                call = ("dumpTable", "mydb", "mytbl", "mycol,myid", None)
                blind = [_.replace('"', "").strip() for _ in self._run(dbms, dirname, PAYLOAD.TECHNIQUE.BOOLEAN, call)]
                self.assertEqual(blind[-2:], [_.replace('"', "").strip() for _ in self._run(dbms, dirname, PAYLOAD.TECHNIQUE.BOOLEAN, call, 4)][-2:], msg=dbms)
                self.assertEqual(blind[-2:], [re.sub(r"%s", column, expected[dbms]).replace("%%", "%") for column in ("mycol", "myid")], msg=dbms)

                table = re.search(r"\bmy(db\S+)?tbl\b", expected[dbms]).group(0)
                self.assertIn("COUNT(*)", [_ for _ in blind if _.endswith(" FROM %s" % table)][0], msg=dbms)

                inband = self._run(dbms, dirname, PAYLOAD.TECHNIQUE.UNION, call)[-1].replace('"', "")
                self.assertTrue(re.search(r"\ASELECT mycol,myid FROM %s( ORDER BY (myid|ROWNUM))?\Z" % table, inband), msg="%s: %s" % (dbms, inband))


if __name__ == "__main__":
    unittest.main()


def tearDownModule():
    reset_dbms()   # clear any DBMS forced via set_dbms() so it can't leak into later test modules
