#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

User provided SQL queries (i.e. --sql-query, --sql-shell and --sql-file).

Forged queries are being run - the way that error-based and blind techniques do it (COUNT(*) followed by
a separate query for each field of each row) - against a real (SQLite) database, where the result has to
be the same as for the original query.
"""

import os
import re
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms
bootstrap()

from lib.core.agent import agent
from lib.core.common import Backend
from lib.core.common import cleanStatement
from lib.core.common import decodeIdentificator
from lib.core.common import maskNested
from lib.core.common import stripOrderBy
from lib.core.data import kb
from lib.core.enums import DBMS
from lib.core.settings import SQL_SCALAR_REGEX
from lib.utils import userquery
from lib.utils.userquery import MAX_LIMIT
from lib.utils.userquery import forgeUserQuery
from lib.utils.userquery import splitStatements

ROWS = ((1, "ann", "it", 500), (2, "bob", "it", 300), (3, "cid", "hr", 300), (4, "dee", "hr", 700), (5, "eve", "ops", 100), (6, "fay", None, 100), (7, "o'neil, jr", "ops", 900))
QUERIES = (
    "SELECT name FROM emp",
    "SELECT dept,id FROM emp",                                              # index on dept vs table order
    "SELECT name n, salary s FROM emp",
    "SELECT name AS T, id AS S FROM emp",                                   # letters contained in SELECT
    "SELECT name AS \"My Name\" FROM emp ORDER BY \"My Name\" DESC",
    "SELECT name,name FROM emp",
    "SELECT dept FROM emp",
    "SELECT name FROM emp ORDER BY salary DESC, name",
    "SELECT salary,name FROM emp ORDER BY 1 DESC,2",
    "SELECT id, salary*2 AS s FROM emp ORDER BY s, id LIMIT 3",
    "SELECT id FROM emp ORDER BY id LIMIT 2 OFFSET 3",
    "SELECT dept,COUNT(*) FROM emp GROUP BY dept",
    "SELECT dept d,COUNT(*) c FROM emp GROUP BY d HAVING c>1 ORDER BY c DESC,d",
    "SELECT COUNT(*) FROM emp GROUP BY dept",
    "SELECT MAX(salary),MIN(name) FROM emp",
    "SELECT MAX(salary) FROM emp",                                          # numeric (not lexicographic)
    "SELECT COUNT(DISTINCT dept) FROM emp",
    "SELECT DISTINCT dept FROM emp",
    "SELECT DISTINCT salary FROM emp ORDER BY salary DESC",
    "SELECT name FROM emp WHERE id=1 UNION SELECT dept FROM emp",
    "SELECT 'a' AS x,name FROM emp WHERE id<3 UNION ALL SELECT 'b',dept FROM emp ORDER BY 1,2",
    "SELECT UPPER(name),salary+1 FROM emp",
    "SELECT CASE WHEN salary>400 THEN 'x' ELSE 'y' END FROM emp",
    "SELECT name,' LIMIT 1, FROM (' FROM emp",
    "SELECT name FROM emp WHERE name IN ('o''neil, jr',' ORDER BY ')",
    "SELECT x.d FROM (SELECT dept AS d,id FROM emp ORDER BY id DESC LIMIT 2) x",
    "SELECT a.name,b.name FROM emp a JOIN emp b ON a.id=b.id+1 ORDER BY b.id DESC",
    "SELECT e.name,(SELECT COUNT(*) FROM emp i WHERE i.dept=e.dept) FROM emp e",
    "SELECT * FROM (SELECT dept,MAX(id) FROM emp GROUP BY dept) x",
    "SELECT name /* a, b */,id -- c\nFROM\n\temp;",
    "SELECT 1+1",
    "SELECT 1,'b'",
    "SELECT name FROM emp WHERE id>100",
    "SELECT Name AS N,ID FROM emp ORDER BY n DESC",                         # letter case
    "SELECT id,name FROM emp ORDER BY  NAME desc , ID",
    "SELECT MAX(id,salary) FROM emp",                                       # not an aggregate
    "SELECT COUNT(*) FROM emp LIMIT 0",
)

QUERIES = (
    "SELECT name FROM emp",
    "SELECT dept,id FROM emp",                                              # index on dept vs table order
    "SELECT name n, salary s FROM emp",
    "SELECT name AS T, id AS S FROM emp",                                   # letters contained in SELECT
    "SELECT name AS \"My Name\" FROM emp ORDER BY \"My Name\" DESC",
    "SELECT name,name FROM emp",
    "SELECT dept FROM emp",
    "SELECT name FROM emp ORDER BY salary DESC, name",
    "SELECT salary,name FROM emp ORDER BY 1 DESC,2",
    "SELECT id, salary*2 AS s FROM emp ORDER BY s, id LIMIT 3",
    "SELECT id FROM emp ORDER BY id LIMIT 2 OFFSET 3",
    "SELECT dept,COUNT(*) FROM emp GROUP BY dept",
    "SELECT dept d,COUNT(*) c FROM emp GROUP BY d HAVING c>1 ORDER BY c DESC,d",
    "SELECT COUNT(*) FROM emp GROUP BY dept",
    "SELECT MAX(salary),MIN(name) FROM emp",
    "SELECT MAX(salary) FROM emp",                                          # numeric (not lexicographic)
    "SELECT COUNT(DISTINCT dept) FROM emp",
    "SELECT DISTINCT dept FROM emp",
    "SELECT DISTINCT salary FROM emp ORDER BY salary DESC",
    "SELECT name FROM emp WHERE id=1 UNION SELECT dept FROM emp",
    "SELECT 'a' AS x,name FROM emp WHERE id<3 UNION ALL SELECT 'b',dept FROM emp ORDER BY 1,2",
    "SELECT UPPER(name),salary+1 FROM emp",
    "SELECT CASE WHEN salary>400 THEN 'x' ELSE 'y' END FROM emp",
    "SELECT name,' LIMIT 1, FROM (' FROM emp",
    "SELECT name FROM emp WHERE name IN ('o''neil, jr',' ORDER BY ')",
    "SELECT x.d FROM (SELECT dept AS d,id FROM emp ORDER BY id DESC LIMIT 2) x",
    "SELECT a.name,b.name FROM emp a JOIN emp b ON a.id=b.id+1 ORDER BY b.id DESC",
    "SELECT e.name,(SELECT COUNT(*) FROM emp i WHERE i.dept=e.dept) FROM emp e",
    "SELECT * FROM (SELECT dept,MAX(id) FROM emp GROUP BY dept) x",
    "SELECT name /* a, b */,id -- c\nFROM\n\temp;",
    "SELECT 1+1",
    "SELECT 1,'b'",
    "SELECT name FROM emp WHERE id>100",
)


class TestForgeUserQuery(unittest.TestCase):
    def setUp(self):
        self.connection = sqlite3.connect(":memory:")
        self.connection.execute("CREATE TABLE emp (id INTEGER, name TEXT, dept TEXT, salary INTEGER)")
        self.connection.executemany("INSERT INTO emp VALUES (?,?,?,?)", ROWS)
        self.connection.execute("CREATE INDEX idx ON emp(dept)")

    def tearDown(self):
        self.connection.close()
        reset_dbms()

    def _run(self, query):
        return [tuple(_) for _ in self.connection.execute(query).fetchall()]

    def _retrieve(self, query):
        """
        Mimics the row/field based retrieval (e.g. errorUse() and _goInferenceProxy())
        """

        if re.search(SQL_SCALAR_REGEX, query, re.I):
            return self._run("SELECT %s" % query)

        _, _, _, _, _, fieldsList, fields, _ = agent.getFields(query)
        query, limitCond, _, start, stop = agent.limitCondition(query)
        self.assertTrue(limitCond, msg=query)
        self.assertEqual((start, stop), (0, None), msg=query)

        retVal = []
        for num in range(self._run(stripOrderBy(query.replace(fields, "COUNT(*)", 1)))[0][0]):
            retVal.append(tuple(self._run(agent.replaceFields(agent.limitQuery(num, query, field, fieldsList[0]), fields, field))[0][0] for field in fieldsList))
        return retVal

    def test_sqlite_equivalence(self):
        set_dbms(DBMS.SQLITE)
        for query in QUERIES:
            for stable in (True, False):
                forged = forgeUserQuery(query, stable)
                expected, result = self._run(query), self._retrieve(forged)
                if " ORDER BY " not in maskNested(cleanStatement(query)):
                    expected, result = sorted(expected, key=repr), sorted(result, key=repr)
                self.assertEqual(result, expected, msg="%s -> %s" % (query, forged))

    def test_sybase_equivalence(self):
        # rows are being numbered by counting of the preceding ones, as TOP is not supported inside of subqueries
        set_dbms(DBMS.SYBASE)
        run, self._run = self._run, lambda query: run(re.sub(r"CONVERT\(VARCHAR\(16384\),([\w.]+)\)", r"CAST(\1 AS TEXT)", query).replace("+CHAR(1)+", "||CHAR(1)||").replace("ISNULL(", "IFNULL("))
        for query in QUERIES:
            if " LIMIT " not in maskNested(cleanStatement(query)) and "SELECT *" not in query:
                forged = forgeUserQuery(query)
                expected = run(query)
                result = self._retrieve(forged)
                if " ORDER BY " in maskNested(cleanStatement(query)):
                    expected, result = [[str(_) for _ in row] for row in expected], [[str(_) for _ in row] for row in result]
                else:
                    expected, result = (sorted([str(_) for _ in row] for row in rows) for rows in (expected, result))
                self.assertEqual(result, expected, msg="%s -> %s" % (query, forged))

    def test_asterisk_expansion(self):
        # keywords can be written in lowercase, while names of columns can contain quotes and parentheses
        from lib.core.data import conf
        original = dict((_, conf.get(_)) for _ in ("db", "tbl", "sqlQuery", "dbmsHandler"))

        class Handler(object):
            columns = {}

            def getColumns(self, onlyColNames=False):
                return {conf.db: {conf.tbl: self.columns}}

        try:
            conf.dbmsHandler = Handler()
            for dbms in (DBMS.MYSQL, DBMS.PGSQL, DBMS.MSSQL, DBMS.ORACLE, DBMS.SQLITE):
                set_dbms(dbms)
                for query in ("select * from emp", "Select * From emp where id=1", "SELECT * FROM emp"):
                    conf.db, conf.tbl, conf.sqlQuery = "testdb", None, None
                    Handler.columns = {"id": None, "name": None}
                    self.assertTrue(forgeUserQuery(query).startswith("SELECT id,name FROM ("), msg="%s (%s)" % (query, dbms))

            set_dbms(DBMS.MYSQL)
            for name in ("`it's`", "`a (b`", "`a FROM b`", "it's"):
                conf.db, conf.tbl, conf.sqlQuery = "testdb", None, None
                Handler.columns = {name: None}
                self.assertIn("from emp", forgeUserQuery("select * from emp"))

            # names of tables can be quoted (MSSQL), come with a schema (e.g. dbo) or be folded to lowercase (PostgreSQL)
            asked = []
            Handler.columns = {"id": None}
            Handler.getColumns = lambda self, onlyColNames=False: asked.append((conf.db, conf.tbl)) or {conf.db: {conf.tbl: self.columns}}
            set_dbms(DBMS.MSSQL)
            for query in ("select * from [emp]", "select * from dbo.emp", "select * from [dbo].[emp]"):
                self.assertNotIn('*', forgeUserQuery(query), msg=query)
                self.assertIn(asked.pop(), ((None, "emp"), (None, "dbo.emp")), msg=query)
            forgeUserQuery("select * from testdb.dbo.emp")
            self.assertEqual(asked.pop(), ("testdb", "dbo.emp"))
            forgeUserQuery("select * from sales.staff")
            self.assertEqual(asked.pop(), (None, "sales.staff"))
            set_dbms(DBMS.PGSQL)
            forgeUserQuery("Select * From Emp")
            self.assertEqual(asked.pop(), (None, "emp"))
        finally:
            for _ in original:
                conf[_] = original[_]

    def _asterisk(self, queries, tables):
        """
        Compares output (i.e. rows and the pairing of their cells, as the order of columns is different) of queries with an asterisk
        """

        from lib.core.data import conf
        original = dict((_, conf.get(_)) for _ in ("db", "tbl", "sqlQuery", "dbmsHandler"))

        class Handler(object):
            def getColumns(self, onlyColNames=False):
                return {conf.db: {conf.tbl: dict((_, None) for _ in tables[conf.tbl])}}

        try:
            conf.dbmsHandler = Handler()
            conf.sqlQuery = None
            set_dbms(DBMS.SQLITE)
            for query in queries:
                forged = forgeUserQuery(query)
                expected, result = self._run(query), self._retrieve(forged)
                self.assertEqual([sorted(_, key=repr) for _ in result], [sorted(_, key=repr) for _ in expected], msg="%s -> %s" % (query, forged))
                self.assertEqual(sorted(zip(*result), key=repr), sorted(zip(*expected), key=repr), msg="%s -> %s" % (query, forged))
        finally:
            for _ in original:
                conf[_] = original[_]

    def test_asterisk_positions(self):
        # columns are being expanded in the alphabetical order, while ORDER BY 1 and UNION depend on the original one
        self._asterisk((
            "SELECT * FROM emp ORDER BY 1 DESC LIMIT 2",
            "SELECT * FROM emp ORDER BY 2 LIMIT 2",
            "SELECT * FROM emp ORDER BY 4 DESC,1",
            "SELECT e.* FROM emp e ORDER BY 1 LIMIT 3",
            "SELECT * FROM (SELECT * FROM emp) x ORDER BY 1 DESC LIMIT 1",
            "SELECT * FROM emp WHERE id=1 UNION ALL SELECT * FROM emp WHERE id=2 ORDER BY id",
            "SELECT * FROM emp WHERE id=1 UNION ALL SELECT 0,'zed','it',5 ORDER BY name DESC LIMIT 1",
        ), {"emp": ("id", "`name`", "dept", "salary")})

    def test_asterisk_common_columns(self):
        self.connection.execute("CREATE TABLE boss (dept TEXT, boss TEXT)")
        self.connection.executemany("INSERT INTO boss VALUES (?,?)", (("it", "x"), ("hr", "y")))
        self._asterisk((
            "SELECT * FROM emp JOIN boss USING(dept) ORDER BY id",
            "SELECT * FROM emp e LEFT JOIN boss b USING (dept) ORDER BY e.id",
            "SELECT * FROM emp NATURAL JOIN boss ORDER BY id",
        ), {"emp": ("id", "name", "dept", "salary"), "boss": ("dept", "boss")})

    def test_use_database(self):
        from lib.core.data import conf
        original = conf.db
        checkBooleanExpression = userquery.inject.checkBooleanExpression
        userquery.inject.checkBooleanExpression = lambda expression: re.search(r"FROM shop\.(dbo\.)?(users|items)\)|DB_ID\('shop'\)", expression) is not None

        try:
            conf.db = "shop"
            set_dbms(DBMS.MYSQL)
            for query, expected in (
                ("select * from users", "select * from shop.users"),
                ("select id from users", "select id from shop.users"),
                ("select a,users from users u, items i", "select a,users from shop.users u, shop.items i"),
                ("select 'from users' from (select 1 from users) x join orders on 1=1", "select 'from users' from (select 1 from shop.users) x join orders on 1=1"),
                ("select id from testdb.users", "select id from testdb.users"),
                ("with users as (select 1 as id) select id from users", "with users as (select 1 as id) select id from users"),
            ):
                self.assertEqual(userquery.qualifyTables(query), expected)

            set_dbms(DBMS.MSSQL)
            self.assertEqual(userquery.qualifyTables("select id from users"), "select id from shop.dbo.users")

            conf.db = None
            self.assertEqual(userquery.qualifyTables("select id from shop.users join sales.staff on 1=1"), "select id from shop.dbo.users join sales.staff on 1=1")
            set_dbms(DBMS.MYSQL)
            self.assertEqual(userquery.qualifyTables("select id from users"), "select id from users")
        finally:
            userquery.inject.checkBooleanExpression = checkBooleanExpression
            conf.db = original

    def test_glued_keywords(self):
        set_dbms(DBMS.SQLITE)
        for query in ("select count(*)from emp", "select name from emp where(id=1)", "select name n from emp where name='ann'or name='bob'", "select id,'x'from emp", "select(select max(id) from emp)"):
            self.assertEqual(sorted(self._retrieve(forgeUserQuery(query))), sorted(self._run(query)), msg=query)

    def test_quoted_identifiers(self):
        self.connection.execute("CREATE TABLE odd (id INTEGER, `it's` TEXT, `a, b` TEXT, `x(y` TEXT)")
        self.connection.executemany("INSERT INTO odd VALUES (?,?,?,?)", ((1, "i1", "a1", "x1"), (2, "i2", "a2", "x2")))
        set_dbms(DBMS.SQLITE)
        for query in ("select `it's`,id from odd", "select id,[a, b] from odd", "select \"x(y\",`it's`,[a, b] from odd", "select id,`it's` from odd where `it's`='i1'"):
            forged = forgeUserQuery(query)
            run, self._run = self._run, lambda _: TestForgeUserQuery._run(self, decodeIdentificator(_))
            try:
                self.assertEqual(sorted(self._retrieve(forged)), sorted(self._run(query)), msg=query)
            finally:
                self._run = run

        set_dbms(DBMS.PGSQL)
        self.assertEqual(len(agent.getFields(forgeUserQuery("SELECT ARRAY[1,2],'a,b',id FROM emp"))[5]), 3)
        self.assertIn("ARRAY[1,2] AS c1", decodeIdentificator(forgeUserQuery("SELECT ARRAY[1,2],id FROM emp")))

    def test_exists(self):
        set_dbms(DBMS.SQLITE)
        for query in ("SELECT id FROM emp WHERE EXISTS(SELECT 1 FROM emp x WHERE x.id=emp.id+1)", "SELECT name,id FROM emp WHERE NOT EXISTS(SELECT 1 FROM emp x WHERE x.id=emp.id+1)"):
            self.assertEqual(sorted(self._retrieve(forgeUserQuery(query))), sorted(self._run(query)), msg=query)
            self.assertIn(" FROM emp ", agent.concatQuery(query))

    def test_with_asterisk(self):
        set_dbms(DBMS.SQLITE)
        for query in ("WITH t AS (SELECT id,name FROM emp) SELECT * FROM t", "WITH t AS (SELECT id FROM emp) SELECT t.* FROM t WHERE id>3", "WITH a AS (SELECT 1 AS x), b AS (SELECT 2 AS y) SELECT * FROM a,b"):
            self.assertEqual(sorted(self._retrieve(forgeUserQuery(query))), sorted(self._run(query)), msg=query)

    def test_literals(self):
        from plugins.dbms.mssqlserver.syntax import Syntax as MSSQLSyntax
        from plugins.dbms.mysql.syntax import Syntax as MySQLSyntax
        from plugins.dbms.postgresql.syntax import Syntax as PGSQLSyntax
        from plugins.dbms.sqlite.syntax import Syntax as SQLiteSyntax
        syntax = {DBMS.MSSQL: MSSQLSyntax, DBMS.MYSQL: MySQLSyntax, DBMS.PGSQL: PGSQLSyntax, DBMS.SQLITE: SQLiteSyntax}
        for dbms, query, expected in (
            (DBMS.MSSQL, "name=N'a'", "name=CHAR(97)"),
            (DBMS.MYSQL, "a='b'or c", "a=0x62 or c"),
            (DBMS.MYSQL, "a LIKE'%x%' OR b='c'", "a LIKE0x257825 OR b=0x63"),
            (DBMS.MYSQL, "x'41'", "x'41'"),
            (DBMS.SQLITE, "SELECT x'41'", "SELECT x'41'"),
            (DBMS.PGSQL, "E'a\\tb'", "E'a\\tb'"),
            (DBMS.PGSQL, "B'101'", "B'101'"),
        ):
            set_dbms(dbms)
            self.assertEqual(syntax[dbms].escape(query), expected)

    def test_pgsql_unstable_order(self):
        set_dbms(DBMS.PGSQL)
        for query in ("SELECT id FROM a WHERE id NOT IN (SELECT id FROM b)", "SELECT a.id FROM a JOIN b ON a.id=b.id", "SELECT a.id FROM a,b"):
            self.assertIn("ORDER BY 1", forgeUserQuery(query), msg=query)
        self.assertEqual(forgeUserQuery("SELECT id FROM a WHERE id=1"), "SELECT id FROM a WHERE id=1")

    def test_mssql_for_xml(self):
        set_dbms(DBMS.MSSQL)
        self.assertEqual(forgeUserQuery("select name from users for xml path('')"), "(select name from users for xml path(''))")

    def test_mssql_table_hints(self):
        set_dbms(DBMS.MSSQL)
        for query in ("select name from users(nolock)", "select name from users (nolock)", "select name from users with (nolock)", "select name from users with(nolock)"):
            self.assertIn("from users WITH (nolock)", forgeUserQuery(query), msg=query)

    def test_dollar_quoted(self):
        set_dbms(DBMS.PGSQL)
        self.assertEqual(forgeUserQuery("select $$a b$$"), "(select 'a b')")
        self.assertEqual(forgeUserQuery("select $x$it's$x$"), "(select 'it''s')")
        self.assertEqual(forgeUserQuery("select $tag$-- not a /* comment */$tag$"), "(select '-- not a /* comment */')")
        self.assertEqual(forgeUserQuery("select '$$not a dollar quote$$'"), "(select '$$not a dollar quote$$')")
        self.assertEqual(forgeUserQuery("select 1 -- $$not a dollar quote$$"), "(select 1)")

        for query, expected in (
            ("select $$a;b$$; select 1", ["select 'a;b'", "select 1"]),
            ("select 1 -- $$comment$$\n; select $$x$$", ["select 1", "select 'x'"]),
            ("select '$$a;b$$; select 1", ["select '$$a;b$$; select 1"]),
            ("do $$ begin perform 1; perform 'a'; end $$; select 1", ["do ' begin perform 1; perform ''a''; end '", "select 1"]),
        ):
            self.assertEqual(splitStatements(query), expected, query)

    def test_pgsql_escape_string(self):
        from lib.core.unescaper import unescaper

        set_dbms(DBMS.PGSQL)
        for query, expected in (
            (r"select E'it\'s;b'; select 1", ["select E'it''s;b'", "select 1"]),
            (r"select E'a\\'; select 'b'", [r"select E'a\\'", "select 'b'"]),
            (r"select e'a\\\'b;', 'c'; select 1", [r"select e'a\\''b;', 'c'", "select 1"]),
            (r"select E'$$a;b$$';", [r"select E'$$a;b$$'"]),
            (r"select name'a\'; select 1", [r"select name'a\'", "select 1"]),
        ):
            self.assertEqual(splitStatements(query), expected, query)

        self.assertEqual(unescaper.escape(forgeUserQuery(r"select E'it\'s -- x'||'a'")), "(select E'it''s -- x'||(CHR(97)))")

    def test_comment_lines_inside_literals(self):
        from lib.core.common import stripCommentLines

        set_dbms(DBMS.PGSQL)
        for query, expected in (
            ("-- remove\nselect 1\n-- remove too\nselect 2", "select 1\nselect 2"),
            ("select $$a\n-- inside\nb$$", "select 'a\n-- inside\nb'"),
            ("select 'a\n-- inside'\n-- outside", "select 'a\n-- inside'\n"),
            ("select E'a\\'\n-- inside'", "select E'a''\n-- inside'"),
            ("select 1 /* block\n-- inside */\n-- outside", "select 1 /* block\n-- inside */\n"),
        ):
            self.assertEqual(stripCommentLines(query), expected, query)

        set_dbms(DBMS.MYSQL)
        self.assertEqual(stripCommentLines("select 'a\\' -- inside'\n-- outside"), "select 'a\\' -- inside'\n")
        self.assertEqual(stripCommentLines("select 1--2\nselect 3"), "select 1--2\nselect 3")
        self.assertEqual(stripCommentLines("select 1 -- it's\n-- outside\nfrom a"), "select 1 -- it's\nfrom a")

        set_dbms(DBMS.MSSQL)
        self.assertEqual(stripCommentLines("select * from\n#temp\n-- x"), "select * from\n#temp\n")

    def test_mysql_double_quoted(self):
        set_dbms(DBMS.MYSQL)
        self.assertEqual(cleanStatement("select \"it's\", \"a\""), "select 'it''s', \"a\"")

    def test_mysql_backslash_escaped_quotes(self):
        set_dbms(DBMS.MYSQL)
        for query, expected in (
            ("select 'it\\'s ORDER BY x' from t order by y", "select '________________' from t order by y"),
            ("select 'C:\\\\' from t order by y", "select '____' from t order by y"),
        ):
            self.assertEqual(maskNested(query), expected)

    def test_mssql_bracketed_names(self):
        set_dbms(DBMS.MSSQL)
        self.assertEqual(cleanStatement("select [a  --b] ,\n c -- d"), "select [a  --b] , c")
        set_dbms(DBMS.PGSQL)
        self.assertEqual(cleanStatement("select a[1 --b\n]"), "select a[1 ]")

    def test_informix(self):
        set_dbms(DBMS.INFORMIX)
        self.assertEqual(forgeUserQuery("SELECT name FROM emp ORDER BY id LIMIT 3"), "SELECT name FROM (SELECT FIRST 3 name FROM emp ORDER BY id) x")
        self.assertEqual(forgeUserQuery("SELECT SKIP 1 LIMIT 2 UPPER(name) FROM emp ORDER BY id"), "SELECT c1 FROM (SELECT SKIP 1 LIMIT 2 UPPER(name) AS c1 FROM emp ORDER BY id) x")
        self.assertEqual(forgeUserQuery("SELECT COUNT(*) FROM emp"), "SELECT c1 FROM (SELECT COUNT(*) AS c1 FROM emp) x")

    def test_tidb_ordering(self):
        # results of DISTINCT, GROUP BY and UNION come in a random order on TiDB, while blind techniques retrieve the same row with multiple queries
        from lib.core.common import Backend
        from lib.core.enums import FORK
        set_dbms(DBMS.MYSQL)
        original = Backend.isFork
        try:
            for fork, order in ((FORK.TIDB, " ORDER BY 1 LIMIT %d" % MAX_LIMIT), (FORK.MARIADB, "")):
                Backend.isFork = staticmethod(lambda _, fork=fork: _ == fork)
                self.assertEqual(forgeUserQuery("SELECT DISTINCT name FROM emp"), "SELECT name FROM (SELECT DISTINCT name FROM emp%s) x" % order)
                self.assertEqual(forgeUserQuery("SELECT name FROM emp GROUP BY name"), "SELECT name FROM (SELECT name FROM emp GROUP BY name%s) x" % order)
                self.assertEqual(forgeUserQuery("SELECT name FROM a UNION SELECT name FROM b"), "SELECT name FROM (SELECT name FROM a UNION SELECT name FROM b%s) x" % order)
                self.assertEqual(forgeUserQuery("SELECT name FROM emp"), "SELECT name FROM emp")
        finally:
            Backend.isFork = staticmethod(original)

    def test_pgsql_ordering(self):
        # e.g. the same DISTINCT query comes ordered (index) for OFFSET 0, and unordered (hash) for OFFSET 5
        set_dbms(DBMS.PGSQL)
        self.assertEqual(forgeUserQuery("SELECT DISTINCT(b) FROM dup WHERE a=1"), "SELECT c1 FROM (SELECT DISTINCT(b) AS c1 FROM dup WHERE a=1 ORDER BY 1) x")
        self.assertEqual(forgeUserQuery("SELECT b FROM dup GROUP BY b"), "SELECT b FROM (SELECT b FROM dup GROUP BY b ORDER BY 1) x")
        self.assertEqual(forgeUserQuery("SELECT DISTINCT b FROM dup ORDER BY b DESC"), "SELECT b FROM (SELECT DISTINCT b FROM dup ORDER BY b DESC) x")
        self.assertEqual(forgeUserQuery("SELECT DISTINCT b FROM dup", False), "SELECT b FROM (SELECT DISTINCT b FROM dup) x")

    def test_untouched(self):
        for dbms in (DBMS.MYSQL, DBMS.PGSQL, DBMS.MSSQL, DBMS.ORACLE, DBMS.SQLITE, DBMS.FIREBIRD):
            set_dbms(dbms)
            for query in ("SELECT name FROM emp", "SELECT name FROM emp WHERE id=1", "CREATE TABLE a(b INT)"):
                self.assertEqual(forgeUserQuery(query), query)

        set_dbms(DBMS.MAXDB)
        self.assertEqual(forgeUserQuery("SELECT DISTINCT a AS b FROM c"), "SELECT DISTINCT a AS b FROM c")

    def test_maxdb_pivot(self):
        # LIMIT is not allowed inside of a subquery, hence, all rows ended blank in case of blind techniques
        set_dbms(DBMS.MAXDB)
        seen = []
        original, alias = userquery.pivotDumpTable, kb.aliasName

        def pivotDumpTable(table, columns, blind=True):
            seen.append(table)
            return dict((column, ["%s%d" % (column, _) for _ in range(3)]) for column in columns), {}

        try:
            userquery.pivotDumpTable, kb.aliasName = pivotDumpTable, "x"
            self.assertEqual(userquery.pivotUserQuery("SELECT id,UPPER(name) FROM users ORDER BY id LIMIT 1,2"), [["x.id1", "x.c21"], ["x.id2", "x.c22"]])
            self.assertEqual(seen, ["(SELECT id,UPPER(name) AS c2 FROM users) AS x"])
            self.assertEqual(len(userquery.pivotUserQuery("SELECT DISTINCT name FROM users")), 3)
            self.assertEqual(userquery.pivotUserQuery("SELECT id FROM users LIMIT 2"), [["x.id0"], ["x.id1"]])
            for query in ("SELECT COUNT(*) FROM users", "SELECT USER() FROM DUAL", "SELECT 1", "SELECT 1,2", "SELECT 1,2 FROM dual"):
                self.assertEqual(userquery.pivotUserQuery(query), None)
        finally:
            userquery.pivotDumpTable, kb.aliasName = original, alias

    def test_other_dbmses(self):
        # Note: otherwise, ORDER BY inside of a derived table is either refused or ignored
        for dbms, expected in (
            (DBMS.H2, "SELECT b,c FROM (SELECT a AS b,c FROM d ORDER BY b DESC,2 LIMIT 9223372036854775807) x"),
            (DBMS.CRATEDB, "SELECT b,c FROM (SELECT a AS b,c FROM d ORDER BY b DESC,2 LIMIT 1000000) x"),
            (DBMS.DB2, "SELECT b,c FROM (SELECT a AS b,c FROM d ORDER BY b DESC,2 FETCH FIRST 2147483647 ROWS ONLY) x"),
            (DBMS.FIREBIRD, "SELECT b,c FROM (SELECT a AS b,c FROM d ORDER BY b DESC,2 ROWS 2147483647) x"),
            (DBMS.HANA, "SELECT b,c FROM (SELECT a AS b,c FROM d ORDER BY b DESC,2 LIMIT 2147483647) x"),
            (DBMS.CACHE, "SELECT b,c FROM (SELECT TOP ALL a AS b,c FROM d ORDER BY b DESC,2) x"),
        ):
            set_dbms(dbms)
            self.assertEqual(forgeUserQuery("SELECT a AS b,c FROM d ORDER BY b DESC"), expected)

        set_dbms(DBMS.CLICKHOUSE)
        self.assertEqual(forgeUserQuery("SELECT u.a,v.b FROM u JOIN v ON u.c=v.c LIMIT 2", False), "SELECT a,b FROM (SELECT u.a AS a,v.b AS b FROM u JOIN v ON u.c=v.c LIMIT 2) x")

    def test_derby_numeric_columns(self):
        # Note: CAST(<numeric> AS VARCHAR) is being refused
        set_dbms(DBMS.DERBY)
        original = userquery.inject.checkBooleanExpression
        userquery.inject.checkBooleanExpression = lambda expression: "VARCHAR(id)" not in expression and "VARCHAR(c1)" not in expression
        try:
            self.assertEqual(forgeUserQuery("SELECT name FROM emp"), "SELECT name FROM (SELECT name FROM emp) x")
            self.assertEqual(forgeUserQuery("SELECT id,name FROM emp", False), "SELECT id,name FROM (SELECT CAST(id AS CHAR(254)) AS id,name FROM (SELECT id,name FROM emp) y) x")
            self.assertEqual(forgeUserQuery("SELECT MAX(id) FROM emp"), "(SELECT c1 FROM (SELECT CAST(c1 AS CHAR(254)) AS c1 FROM (SELECT MAX(id) AS c1 FROM emp) y) x)")
        finally:
            userquery.inject.checkBooleanExpression = original

    def test_monetdb_fields(self):
        # field has to be chosen in the outer query only (i.e. not mixed with the other ones)
        set_dbms(DBMS.MONETDB)
        self.assertEqual(forgeUserQuery("SELECT a+1 FROM b ORDER BY c DESC,a+1", False), "SELECT c1 FROM (SELECT a+1 AS c1,c AS o1 FROM b ORDER BY c DESC,a+1 LIMIT 2147483647) x")
        query = forgeUserQuery("SELECT UPPER(name) AS a,b FROM emp ORDER BY b")
        self.assertEqual(agent.replaceFields(agent.limitQuery(1, query, "b"), "a,b", "b"), "SELECT x.z FROM (SELECT b AS z FROM (SELECT UPPER(name) AS a,b FROM emp ORDER BY b,1 LIMIT 2147483647) x LIMIT 1 OFFSET 1)x")

    def test_min_max_of_other_dbmses(self):
        # Note: engine would use MAX(CAST(id AS ...)) otherwise
        for dbms in (DBMS.CRATEDB, DBMS.CLICKHOUSE, DBMS.SYBASE, DBMS.FIREBIRD):
            set_dbms(dbms)
            self.assertEqual(forgeUserQuery("SELECT MAX(id) FROM emp WHERE a=(b)"), "(SELECT MAX(id) FROM emp WHERE a=(b))")

        set_dbms(DBMS.MAXDB)
        for query in ("SELECT MAX(id) FROM emp GROUP BY dept", "SELECT MAX(id),MIN(id) FROM emp", "SELECT MAX(id) FROM emp UNION SELECT 1"):
            self.assertEqual(forgeUserQuery(query), query)

    def test_mssql(self):
        set_dbms(DBMS.MSSQL)
        for query, expected in (
            ("SELECT name FROM emp ORDER BY id", "SELECT name FROM (SELECT TOP 2147483647 name FROM emp ORDER BY id) x ORDER BY (SELECT NULL)"),
            ("SELECT DISTINCT TOP 2 dept FROM emp ORDER BY dept", "SELECT dept FROM (SELECT DISTINCT TOP 2 dept FROM emp ORDER BY dept) x ORDER BY (SELECT NULL)"),
            ("SELECT TOP 1 WITH TIES a,b FROM c ORDER BY a", "SELECT a,b FROM (SELECT TOP 1 WITH TIES a,b FROM c ORDER BY a) x ORDER BY (SELECT NULL)"),
            ("SELECT total=COUNT(*) FROM emp GROUP BY dept", "SELECT total FROM (SELECT total=COUNT(*) FROM emp GROUP BY dept) x"),
            # Note: the same column can't be used twice inside of the ORDER BY clause
            ("SELECT a AS b,c FROM d ORDER BY b DESC", "SELECT b,c FROM (SELECT TOP 2147483647 a AS b,c FROM d ORDER BY b DESC,2) x ORDER BY (SELECT NULL)"),
            ("SELECT a FROM b UNION SELECT c FROM d ORDER BY 1", "SELECT a FROM (SELECT TOP 2147483647 a FROM (SELECT a FROM b UNION SELECT c FROM d) x ORDER BY 1) x ORDER BY (SELECT NULL)"),
            ("WITH t(a) AS (SELECT id FROM emp),u AS (SELECT a FROM t) SELECT COUNT(*) FROM u", "(SELECT COUNT(*) FROM (SELECT a FROM (SELECT id FROM emp) t(a)) u)"),
            ("WITH a AS (SELECT id AS b,x AS a FROM c) SELECT b, a FROM d, a", "SELECT b,a FROM (SELECT TOP 2147483647 b,a FROM d, (SELECT id AS b,x AS a FROM c) a ORDER BY 1,2) x ORDER BY (SELECT NULL)"),
        ):
            self.assertEqual(forgeUserQuery(query), expected)

        # Note: nested ORDER BY clauses have to stay intact
        limited = agent.limitQuery(1, "SELECT a FROM (SELECT TOP 2 a FROM b ORDER BY c) x ORDER BY (SELECT NULL)", "a", "a")
        self.assertIn("(SELECT TOP 2 a FROM b ORDER BY c) x", limited)

    def test_mysql(self):
        set_dbms(DBMS.MYSQL)
        self.assertEqual(forgeUserQuery("SELECT a,b FROM c"), "SELECT a,b FROM (SELECT a,b FROM c LIMIT 9223372036854775807) x")
        self.assertEqual(forgeUserQuery("SELECT a,b FROM c ORDER BY b LIMIT 5"), "SELECT a,b FROM (SELECT a,b FROM c ORDER BY b,1 LIMIT 5) x")
        self.assertEqual(forgeUserQuery("SELECT 'it\\'s, ok' AS a FROM b # c"), "SELECT a FROM (SELECT 'it''s, ok' AS a FROM b) x")

    def test_typed_literals(self):
        set_dbms(DBMS.ORACLE)
        self.assertEqual(forgeUserQuery("SELECT a FROM b WHERE c>DATE '2020-01-02'"), "SELECT a FROM b WHERE c>TO_DATE('2020-01-02','YYYY-MM-DD')")
        self.assertEqual(forgeUserQuery("SELECT USER"), "(SELECT USER FROM DUAL)")
        set_dbms(DBMS.PGSQL)
        self.assertEqual(forgeUserQuery("SELECT a FROM b WHERE c>now()-INTERVAL '1 day'"), "SELECT a FROM b WHERE c>now()-CAST('1 day' AS INTERVAL)")

    def test_opengauss_order(self):
        from lib.core.enums import FORK
        set_dbms(DBMS.PGSQL)
        query = "SELECT DISTINCT a FROM b ORDER BY a"
        self.assertNotIn("OFFSET", forgeUserQuery(query))
        isFork = Backend.isFork
        Backend.isFork = staticmethod(lambda fork: fork == FORK.OPENGAUSS)
        try:
            self.assertIn("ORDER BY a OFFSET 0", forgeUserQuery(query))
        finally:
            Backend.isFork = staticmethod(isFork)

    def test_nested_limit(self):
        set_dbms(DBMS.MYSQL)
        query = "SELECT a FROM (SELECT a FROM b LIMIT 2,3) x"
        self.assertEqual(agent.limitCondition(query)[:2] + agent.limitCondition(query)[3:], (query, True, 0, None))

    def test_row_limits_and_nesting(self):
        # user's own limit must not be followed by another one, along with the queries inside of parentheses, common table expressions and derived tables
        for dbms, query, expected in (
            (DBMS.MSSQL, "SELECT a FROM b ORDER BY a OFFSET 1 ROWS FETCH NEXT 2 ROWS ONLY", "SELECT a FROM (SELECT a FROM b ORDER BY a OFFSET 1 ROWS FETCH NEXT 2 ROWS ONLY) x ORDER BY (SELECT NULL)"),
            (DBMS.MSSQL, "SELECT a,c FROM b", "SELECT a,c FROM (SELECT TOP 2147483647 a,c FROM b ORDER BY 1,2) x ORDER BY (SELECT NULL)"),
            (DBMS.H2, "SELECT DISTINCT a FROM b", "SELECT a FROM (SELECT DISTINCT a FROM b ORDER BY 1 LIMIT 9223372036854775807) x"),
            (DBMS.H2, "SELECT a,c FROM b ORDER BY a LIMIT 2", "SELECT a,c FROM (SELECT a,c FROM b ORDER BY a,2 LIMIT 2) x"),
            (DBMS.FIREBIRD, "SELECT FIRST 2 SKIP 1 a,b FROM c ORDER BY a", "SELECT a,b FROM (SELECT FIRST 2 SKIP 1 a,b FROM c ORDER BY a,2) x"),
            (DBMS.CACHE, "SELECT TOP 5 a,c FROM b ORDER BY a", "SELECT a,c FROM (SELECT TOP 5 a,c FROM b ORDER BY a,2) x"),
            (DBMS.CACHE, "SELECT a FROM b UNION SELECT c FROM d", "SELECT a FROM (SELECT TOP ALL a FROM (SELECT a FROM b UNION SELECT c FROM d) x ORDER BY 1) x"),
            (DBMS.CACHE, "SELECT a,c FROM b ORDER BY a LIMIT 2", "SELECT a,c FROM (SELECT TOP 2 a,c FROM b ORDER BY a,2) x"),
            (DBMS.CACHE, "SELECT a FROM b LIMIT 1,2", "SELECT a FROM (SELECT TOP 3 a FROM b) x WHERE %VID>1"),
            (DBMS.CACHE, "SELECT a FROM b UNION SELECT c FROM d ORDER BY 1 LIMIT 2 OFFSET 1", "SELECT a FROM (SELECT TOP 3 a FROM (SELECT a FROM b UNION SELECT c FROM d) x ORDER BY 1) x WHERE %VID>1"),
            (DBMS.SYBASE, "SELECT TOP 2 a FROM b ORDER BY c DESC,d", "SELECT TOP 2 a FROM (SELECT a,c AS o1,d AS o2 FROM b) x ORDER BY o1 DESC,o2"),
            (DBMS.MAXDB, "SELECT MAX(id) FROM emp", "(SELECT MAX(id) FROM emp)"),
            (DBMS.MSSQL, "WITH t AS (SELECT id FROM emp) SELECT z.id FROM t z", "SELECT z.id FROM (SELECT id FROM emp) z"),
            (DBMS.MSSQL, "WITH t AS (SELECT 1 AS n UNION ALL SELECT n+1 FROM t WHERE n<4) SELECT n FROM t", "SELECT n FROM (WITH t AS (SELECT 1 AS n UNION ALL SELECT n+1 FROM t WHERE n<4) SELECT n FROM t) x"),
            (DBMS.PGSQL, "( SELECT a FROM b LIMIT 2 )", "SELECT a FROM (SELECT a FROM b LIMIT 2) x"),
            (DBMS.PGSQL, "(SELECT a FROM b) UNION (SELECT c FROM d)", "SELECT a FROM ((SELECT a FROM b) UNION (SELECT c FROM d) ORDER BY 1) x"),
            (DBMS.PGSQL, "SELECT * FROM func()", "SELECT c1 FROM (SELECT CAST(x AS TEXT) AS c1 FROM (SELECT * FROM func()) x) x"),
            (DBMS.MYSQL, "SELECT * FROM a, LATERAL (SELECT 1) x", "SELECT * FROM a, LATERAL (SELECT 1) x"),
            (DBMS.MYSQL, "SELECT * FROM (SELECT 1+1) a, (SELECT 2+2,3) b", "SELECT c1,c2,c3 FROM (SELECT a.c1,b.c1 AS c2,b.c2 AS c3 FROM (SELECT 1+1 AS c1) a, (SELECT 2+2 AS c1,3 AS c2) b LIMIT 9223372036854775807) x"),
        ):
            set_dbms(dbms)
            self.assertEqual(forgeUserQuery(query), expected, msg="%s (%s)" % (query, dbms))

if __name__ == "__main__":
    unittest.main()
