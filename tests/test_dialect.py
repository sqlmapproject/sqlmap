#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Per-DBMS query building (the injection-engine "dialect" layer).

These pin the exact SQL that agent.* emits for each back-end. They are the
regression net for queries.xml edits and for dialect gates in agent.py - the
kind of change that silently mis-builds a payload for one DBMS while leaving
every other green.

Includes the SYBASE limitQuery fix: Sybase must now emit a TOP-based limited
query like MSSQL (previously it fell through and returned the query unchanged).
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms
bootstrap()

from lib.core.agent import agent
from lib.core.data import conf, kb
from lib.core.enums import DBMS


class TestLimitQuery(unittest.TestCase):
    """agent.limitQuery(num, query, field) per dialect (probed, not guessed)."""

    def test_mysql(self):
        set_dbms(DBMS.MYSQL)
        self.assertEqual(agent.limitQuery(0, "SELECT name FROM users", "name"),
                         "SELECT name FROM users LIMIT 0,1")

    def test_pgsql(self):
        set_dbms(DBMS.PGSQL)
        self.assertEqual(agent.limitQuery(0, "SELECT name FROM users", "name"),
                         "SELECT name FROM users OFFSET 0 LIMIT 1")

    def test_oracle(self):
        set_dbms(DBMS.ORACLE)
        self.assertEqual(agent.limitQuery(0, "SELECT name FROM users", "name"),
                         "SELECT name FROM (SELECT name,ROWNUM AS CAP FROM users) WHERE CAP=1")

    def test_oracle_db2_expressions(self):
        # (outer) query can't reach into the expressions of a derived table (e.g. silently using the same named column from the vulnerable query)
        for dbms, counter, alias in ((DBMS.ORACLE, "ROWNUM", ""), (DBMS.DB2, "ROW_NUMBER() OVER ()", " AS qq")):
            set_dbms(dbms)
            for field, outer, inner in (("UPPER(name)", "sqlmap_c1", "id,UPPER(name) AS sqlmap_c1"), ("id", "id", "id,UPPER(name) AS sqlmap_c1"), (["id", "UPPER(name)"], "id,sqlmap_c1", "id,UPPER(name) AS sqlmap_c1"), (None, "id,sqlmap_c1", "id,UPPER(name) AS sqlmap_c1")):
                self.assertEqual(agent.limitQuery(0, "SELECT id,UPPER(name) FROM users", field), "SELECT %s FROM (SELECT %s,%s AS CAP FROM users)%s WHERE CAP=1" % (outer, inner, counter, alias))
            self.assertEqual(agent.limitQuery(0, "SELECT u.id,u.name AS \"n\" FROM users u"), "SELECT sqlmap_c0,\"n\" FROM (SELECT u.id AS sqlmap_c0,u.name AS \"n\",%s AS CAP FROM users u)%s WHERE CAP=1" % (counter, alias))

    def test_oracle_db2_concatenated_expressions(self):
        # REGRESSION: outer fields were split at the concatenation operator, thus (e.g.) error-based retrieval of the DB2 columns (i.e. single field at a time) was using all of them
        for dbms, counter, alias in ((DBMS.ORACLE, "ROWNUM", ""), (DBMS.DB2, "ROW_NUMBER() OVER ()", " AS qq")):
            set_dbms(dbms)
            type_ = "RTRIM(coltype)||'('||length||')'"
            for field, outer, inner in (("name", "name", "name,%s AS sqlmap_c1" % type_), (type_, "sqlmap_c1", "name,%s AS sqlmap_c1" % type_), (None, "name,sqlmap_c1", "name,%s AS sqlmap_c1" % type_)):
                self.assertEqual(agent.limitQuery(0, "SELECT name,%s FROM c" % type_, field), "SELECT %s FROM (SELECT %s,%s AS CAP FROM c)%s WHERE CAP=1" % (outer, inner, counter, alias))

    def test_positional_order_is_preserved(self):
        # selected expression has to keep its position, so that ORDER BY <ordinal> still refers to the same column
        for dbms, counter, alias in ((DBMS.ORACLE, "ROWNUM", ""), (DBMS.DB2, "ROW_NUMBER() OVER ()", " AS qq")):
            set_dbms(dbms)
            query = agent.limitQuery(1, "SELECT id,UPPER(name) FROM users ORDER BY 1", "UPPER(name)")
            self.assertEqual(query, "SELECT sqlmap_c1 FROM (SELECT id,UPPER(name) AS sqlmap_c1,%s AS CAP FROM users ORDER BY 1)%s WHERE CAP=2" % (counter, alias), msg=str(dbms))

    def test_replaced_is_the_selected_expression(self):
        for dbms in (DBMS.ORACLE, DBMS.DB2, DBMS.CACHE):
            set_dbms(dbms)
            query = agent.replaceField(agent.limitQuery(1, "SELECT LOWER(a||b),a||b FROM t", "a||b"), "a||b", "X(a||b)")
            self.assertIn("X(a||b) AS sqlmap_c1", query, msg=str(dbms))

    def test_qualified_wildcard_is_not_aliased(self):
        for dbms in (DBMS.ORACLE, DBMS.DB2, DBMS.CACHE):
            set_dbms(dbms)
            for query in (agent.limitQuery(1, "SELECT t.* FROM users t"), agent.limitQuery(1, "SELECT t.*,UPPER(name) FROM users t", "UPPER(name)")):
                self.assertNotIn("t.* AS", query, msg=str(dbms))
                self.assertIn("t.*", query, msg=str(dbms))

    def test_distinct_values_are_ordered(self):
        # otherwise, same row can't be reliably retrieved with multiple queries (e.g. blind --search on TiDB)
        set_dbms(DBMS.MYSQL)
        self.assertEqual(agent.limitQuery(1, "SELECT DISTINCT(table_name) FROM t"), "SELECT DISTINCT(table_name) FROM t ORDER BY 1 LIMIT 1,1")
        self.assertEqual(agent.limitQuery(1, "SELECT DISTINCT(table_name) FROM t ORDER BY 1 DESC"), "SELECT DISTINCT(table_name) FROM t ORDER BY 1 DESC LIMIT 1,1")
        self.assertEqual(agent.limitQuery(1, "SELECT DISTINCT(table_name),x FROM t"), "SELECT DISTINCT(table_name),x FROM t LIMIT 1,1")  # Note: (blind) fields are retrieved one by one
        set_dbms(DBMS.CRATEDB)
        self.assertEqual(agent.limitQuery(1, "SELECT DISTINCT(table_name) FROM t"), "SELECT DISTINCT(table_name) FROM t ORDER BY 1 LIMIT 1 OFFSET 1")

    def test_hsqldb_order_direction(self):
        # DESC was left before the (moved) ORDER BY clause, thus being used as an alias of the table
        set_dbms(DBMS.HSQLDB)
        self.assertEqual(agent.limitQuery(1, "SELECT id FROM users ORDER BY id DESC, name ASC", "id"), "SELECT LIMIT 1 1 id FROM users ORDER BY id DESC, name ASC")
        self.assertEqual(agent.limitQuery(1, "SELECT DISTINCT(table_schem) FROM t"), "SELECT DISTINCT(table_schem) FROM t ORDER BY 1 LIMIT 1 OFFSET 1")

    def test_mssql_is_top_based(self):
        set_dbms(DBMS.MSSQL)
        q = agent.limitQuery(0, "SELECT name FROM users", "name")
        self.assertTrue(q.startswith("SELECT TOP 1 name FROM users WHERE"), msg=q)
        self.assertIn("ORDER BY 1", q)

    def test_sybase_limit_without_top(self):
        # Note: ASE refuses TOP inside of subqueries ("Incorrect syntax near the keyword 'TOP'")
        set_dbms(DBMS.SYBASE)
        q = agent.limitQuery(3, "SELECT name FROM users", "name")
        self.assertTrue(q.startswith("SELECT name FROM (SELECT MAX("), msg=q)
        self.assertNotIn("TOP", q)
        self.assertIn("<=3 AND ", q)
        self.assertTrue(q.endswith(">3) x"), msg=q)

    def test_custom_limit_is_consumed(self):
        # Note: otherwise, the second LIMIT gets appended (or it is ignored)
        for dbms, clause in ((DBMS.MONETDB, "LIMIT 2 OFFSET 1"), (DBMS.VERTICA, "OFFSET 1 LIMIT 2"), (DBMS.PRESTO, "OFFSET 1 LIMIT 2"), (DBMS.CUBRID, "LIMIT 1,2"), (DBMS.EXTREMEDB, "LIMIT 1,2"), (DBMS.SNOWFLAKE, "LIMIT 2 OFFSET 1"), (DBMS.HSQLDB, "LIMIT 2 OFFSET 1")):
            set_dbms(dbms)
            for clause, limits in ((clause, (1, 3)), ("LIMIT 2", (0, 2))):
                expression, _, _, startLimit, stopLimit = agent.limitCondition("SELECT id FROM users %s" % clause)
                self.assertEqual((expression.strip(), startLimit, stopLimit), ("SELECT id FROM users",) + limits, dbms)

    def test_cache_without_field(self):
        # e.g. partial UNION and (blind) search
        set_dbms(DBMS.CACHE)
        self.assertEqual(agent.limitQuery(1, "SELECT id,name FROM users"), "SELECT TOP 1 id,name FROM (SELECT id,name FROM users) WHERE %VID>1")
        self.assertEqual(agent.limitQuery(1, "SELECT DISTINCT(table_schema) FROM t"), "SELECT TOP 1 table_schema FROM (SELECT DISTINCT(table_schema) FROM t) WHERE %VID>1")

    def test_monetdb_row_limit(self):
        set_dbms(DBMS.MONETDB)
        # quoted column (i.e. word boundary does not match next to a quote)
        self.assertEqual(agent.limitQuery(1, "SELECT id,\"name\" FROM users", "\"name\""),
                         "SELECT x.z FROM (SELECT \"name\" AS z,row_number() over() AS y FROM users)x WHERE x.y-1=1")
        # requested order
        self.assertEqual(agent.limitQuery(1, "SELECT id,name FROM users ORDER BY id DESC", "id"),
                         "SELECT x.z FROM (SELECT id AS z,row_number() over(ORDER BY id DESC) AS y FROM users)x WHERE x.y-1=1")
        # without a field (e.g. partial UNION), as LIMIT is not supported inside scalar subqueries
        self.assertEqual(agent.limitQuery(1, "SELECT id,name FROM users ORDER BY id"), "SELECT id,name FROM (SELECT id,name FROM users ORDER BY id LIMIT 1 OFFSET 1)x")
        self.assertEqual(agent.limitQuery(1, "SELECT \"a b\",UPPER(name),id AS x FROM users"), "SELECT \"a b\",sqlmap_c1,x FROM (SELECT \"a b\",UPPER(name) AS sqlmap_c1,id AS x FROM users LIMIT 1 OFFSET 1)x")
        # (blind) search
        self.assertEqual(agent.limitQuery(1, "SELECT DISTINCT(name) FROM users"), "SELECT x.z FROM (SELECT DISTINCT(name) AS z FROM users LIMIT 1 OFFSET 1)x")


class TestNullAndCastField(unittest.TestCase):
    """agent.nullAndCastField('col') differs per dialect - pin each."""

    CASES = {
        DBMS.MYSQL:  "IFNULL(CAST(col AS NCHAR),' ')",
        # MSSQL/PGSQL casts are unbounded (NVARCHAR(MAX)/TEXT) so long values are not silently truncated
        DBMS.MSSQL:  "ISNULL(CAST(col AS NVARCHAR(MAX)),' ')",
        DBMS.SYBASE: "ISNULL(CONVERT(VARCHAR(16384),col),' ')",
        DBMS.PGSQL:  "COALESCE(CAST(col AS TEXT)::text,' ')",
        DBMS.ORACLE: "NVL(CAST(col AS VARCHAR(4000)),' ')",
    }

    def test_per_dbms(self):
        for dbms, expected in self.CASES.items():
            set_dbms(dbms)
            self.assertEqual(agent.nullAndCastField("col"), expected, msg="nullAndCastField for %s" % dbms)

    def test_first_field_shortcut(self):
        # Note: SUBSTR()/CASE as the first one of multiple fields must not leave the rest of them out
        set_dbms(DBMS.H2)
        for field in ("SUBSTR(a,1,2)", "(CASE WHEN a=1 THEN 2 ELSE 3 END)"):
            query = "SELECT %s,b FROM t" % field
            self.assertEqual(agent.getFields(query)[5], [field, "b"])
            self.assertIn("IFNULL(CAST(b AS LONGVARCHAR),' ')", agent.concatQuery(query))
            self.assertTrue(agent.concatQuery(query).endswith(" FROM t"))


class TestHexConvertField(unittest.TestCase):
    # hexConvertField differs per dialect; pin each (was a one-platform stub before)
    CASES = {
        DBMS.MYSQL:  "HEX(name)",
        DBMS.ORACLE: "RAWTOHEX(name)",
        DBMS.PGSQL:  "ENCODE(CONVERT_TO((name),'UTF8'),'HEX')",
        DBMS.MSSQL:  "master.dbo.fn_varbintohexstr(CAST(name AS VARBINARY(8000)))",
    }

    def test_per_dbms(self):
        for dbms, expected in self.CASES.items():
            set_dbms(dbms)
            self.assertEqual(agent.hexConvertField("name"), expected, msg="hexConvertField for %s" % dbms)


class TestForgeUnionQuery(unittest.TestCase):
    def test_position_and_count(self):
        # count=3, position=1 -> the real column is slotted at index 1, NULLs elsewhere
        set_dbms(DBMS.MYSQL)
        q = agent.forgeUnionQuery("SELECT a FROM t", 1, 3, None, "", "", "NULL", None)
        self.assertEqual(q, " UNION ALL SELECT NULL,a,NULL FROM t")


class TestStringEscaping(unittest.TestCase):
    """Encoding of the SQL string literals is positional."""

    def test_short_literal_between_others(self):
        from plugins.dbms.mysql.syntax import Syntax
        set_dbms(DBMS.MYSQL)
        self.assertEqual(Syntax.escape("SELECT REPLACE(name,',',';') FROM users WHERE name IN ('a','b')"),
                         "SELECT REPLACE(name,0x2c,0x3b) FROM users WHERE name IN (0x61,0x62)")


class TestClickHouseEscaping(unittest.TestCase):
    def test_non_ascii_as_utf8_bytes(self):
        from plugins.dbms.clickhouse.syntax import Syntax
        set_dbms(DBMS.CLICKHOUSE)
        self.assertEqual(Syntax.escape(u"SELECT 'a\u0107'"), "SELECT char(97)||char(196)||char(135)")


class TestMySQLEscaping(unittest.TestCase):
    def test_supplementary_character(self):
        from lib.core.convert import decodeHex, getUnicode
        from plugins.dbms.mysql.syntax import Syntax
        set_dbms(DBMS.MYSQL)
        value = getUnicode(decodeHex("f09f9880"))
        self.assertEqual(Syntax.escape(u"SELECT '%s'" % value), "SELECT _utf8mb4 0xf09f9880")
        self.assertEqual(Syntax.escape(u"SELECT '\u0107'"), "SELECT CONVERT(0xc487 USING utf8)")


class TestFirebirdEscaping(unittest.TestCase):
    def test_non_ascii(self):
        # Note: ASCII_CHAR() accepts only values up to 255
        from lib.core.common import Backend
        from plugins.dbms.firebird.syntax import Syntax
        set_dbms(DBMS.FIREBIRD)
        Backend.setVersion("3.0")
        self.assertEqual(Syntax.escape(u"SELECT 'a\u0107'"), "SELECT CAST(ASCII_CHAR(97)||ASCII_CHAR(196)||ASCII_CHAR(135) AS VARCHAR(2) CHARACTER SET UTF8)")  # UNICODE_CHAR() is not available before Firebird 5


class TestForgeUnionQueryFillers(unittest.TestCase):
    """Custom column values have to be used in all the forms of the UNION query."""

    def _forge(self, **kwargs):
        return agent.forgeUnionQuery("'q'", 1, 3, None, "", "", "NULL", None, **kwargs).strip()

    def test_custom_values_and_template(self):
        set_dbms(DBMS.SQLITE)
        saved = (conf.uValues, kb.unionTemplate)
        try:
            for conf.uValues, kb.unionTemplate in (("9,'x',*", None), (None, ["9", "'x'", "%s"])):
                self.assertTrue(self._forge().endswith("UNION ALL SELECT 9,'x','q'"))
                self.assertTrue(self._forge(limited=True).endswith("UNION ALL SELECT 9,'x',(SELECT 'q')"))
                self.assertTrue(self._forge(multipleUnions="'r'").endswith("UNION ALL SELECT 9,'x','q' UNION ALL SELECT 9,'x','r'"))
        finally:
            conf.uValues, kb.unionTemplate = saved


if __name__ == "__main__":
    unittest.main(verbosity=2)


def tearDownModule():
    reset_dbms()   # clear any DBMS forced via set_dbms() so it can't leak into later test modules
