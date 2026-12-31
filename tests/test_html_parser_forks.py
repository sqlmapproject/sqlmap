#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import itertools
import os
import random
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.core.data import kb
from lib.core.data import paths
from lib.core.enums import DBMS
from lib.core.enums import FORK
from lib.parse.html import _getElements
from lib.parse.html import _optimizeRegex
from lib.parse.html import HTMLHandler
from lib.parse.html import htmlParser
from thirdparty import six


class TestOptimizedErrorRegexes(unittest.TestCase):
    def test_same_results(self):
        samples = (" mysqli_", " pg_", " mssql_", " oci_", " ifx_", " ibase_", " SQLite3::", " maxdb_", " sybase_", " ingres_", "MySQL", "ERROR", " SQL_Server", " SQL Server", "Driver", "DB2", "Informix", " Roadhouse.Cms.", "Server message", " in statement [", "(at pos 1)")
        counter = 0

        for name, attrs in _getElements(paths.ERRORS_XML):
            regexp = attrs.get("regexp") or ""
            optimized = _optimizeRegex(regexp)

            if optimized != regexp:
                counter += 1
                prefix = re.sub(r"\(\?s\)", "", regexp.split(".*?")[0])
                suffixes = [_ for _ in samples if re.search(regexp, prefix + _, re.I)]
                self.assertTrue(suffixes, regexp)

                for suffix in suffixes:
                    for parts in itertools.product((prefix, prefix.lower(), suffix, suffix[1:], " ", "\n"), repeat=4):
                        content = "".join(parts)
                        self.assertEqual(re.search(optimized, content, re.I) is not None, re.search(regexp, content, re.I) is not None, "%s: %s" % (regexp, repr(content)))

        self.assertGreaterEqual(counter, 20)

    def test_repeated_words(self):
        page = '{"level":"Warning","message":"foobar"},' * 1000

        for content, expected in ((page, None), ("%s Warning: mysql_connect()" % page, DBMS.MYSQL), ("%s pg_connect()" % page, DBMS.PGSQL)):
            kb.cache.parsedDbms.clear()
            self.assertEqual(htmlParser(content), expected)

    def test_hana(self):
        for page in ("SAP DBTech JDBC: [257] (at 30): sql syntax error", "sql syntax error: unterminated quoted string literal: line 1 col 30 (at pos 30)", "invalid number: Failed to parse constant abc", "invalid column name: ABC: line 1 col 30 (at pos 29)", "invalid number: SQL Error"):
            kb.cache.parsedDbms.clear()
            self.assertEqual(htmlParser(page), DBMS.HANA, page)

    def test_sqlite_error_codes(self):
        for page in ("[SQLITE_ERROR] SQL error or missing database (near \"foo\": syntax error)", "<title>Error: SQLITE_ERROR: near &quot;&#39;%&#39;&quot;: syntax error</title>"):  # JDBC, node-sqlite3
            kb.cache.parsedDbms.clear()
            self.assertEqual(htmlParser(page), DBMS.SQLITE)

    def test_messages_without_driver_name(self):
        for page, expected in (
            ("Unterminated string literal started at position 36 in SQL SELECT * FROM users WHERE id = '1''. Expected  char", DBMS.PGSQL),
            ("ERROR: syntax error at end of input\n  Position: 36", DBMS.PGSQL),
            ("Unknown column 'foobar' in 'where clause'", DBMS.MYSQL),
            ("Unknown column 'foobar' in 'WHERE'", DBMS.MYSQL),
            ("You have an error in your SQL syntax; check the manual that corresponds to your TiDB version for the right syntax to use", DBMS.MYSQL),
            ("Found a quote for which there is no matching quote.", DBMS.INFORMIX),
        ):
            kb.cache.parsedDbms.clear()
            self.assertEqual(htmlParser(page), expected, page)

class TestHtmlParserForks(unittest.TestCase):
    def setUp(self):
        kb.forkNote = None
        kb.cache.parsedDbms.clear()

    # NOTE: these forks all speak the PostgreSQL wire protocol and inherit its error wording, so
    # the brand name itself never appears next to 'ERROR:' - only a leaked driver package or an
    # engine-internal source reference tells them apart from stock PostgreSQL
    def test_cockroachdb_error_fingerprint(self):
        for page in (
            "ERROR: relation \"crdb_internal.tables\" does not exist",
            "DETAIL: stack trace: github.com/cockroachdb/cockroach/pkg/sql/conn_executor.go:733",
        ):
            kb.forkNote = None
            kb.cache.parsedDbms.clear()
            self.assertEqual(htmlParser(page), DBMS.PGSQL)
            self.assertEqual(kb.forkNote, FORK.COCKROACHDB)

    def test_yugabytedb_error_fingerprint(self):
        for page in (
            "com.yugabyte.util.PSQLException: ERROR: syntax error at or near \"'\"",
            "ERROR:  Query error: [Query error (yb/tserver/read_query.cc:265): MISMATCHED_SCHEMA]",
        ):
            kb.forkNote = None
            kb.cache.parsedDbms.clear()
            self.assertEqual(htmlParser(page), DBMS.PGSQL)
            self.assertEqual(kb.forkNote, FORK.YUGABYTEDB)

    def test_opengauss_error_fingerprint(self):
        page = "org.opengauss.util.PSQLException: ERROR: syntax error at or near \"'\""
        dbms = htmlParser(page)
        self.assertEqual(dbms, DBMS.PGSQL)
        self.assertEqual(kb.forkNote, FORK.OPENGAUSS)

    def test_duckdb_error_fingerprint(self):
        # Messages below are verbatim from DuckDB 1.1.3/1.5.5 (the module was renamed
        #'duckdb.duckdb' -> '_duckdb')
        for page in (
            "_duckdb.ParserException: Parser Error: unterminated quoted string at or near \"'''\"",
            "duckdb.duckdb.CatalogException: Catalog Error: Table with name t does not exist!",
            "_duckdb.BinderException: Binder Error: Referenced column \"x\" not found in FROM clause!",
            "at org.duckdb.DuckDBPreparedStatement.execute(DuckDBPreparedStatement.java:180)",
        ):
            kb.forkNote = None
            kb.cache.parsedDbms.clear()
            self.assertEqual(htmlParser(page), DBMS.PGSQL)
            self.assertEqual(kb.forkNote, FORK.DUCKDB)

    def test_trino_error_fingerprint(self):
        # the generic Presto 'mismatched input' entry also matches, so this pins the ordering
        # that keeps the Trino fork note from being swallowed by it
        page = "io.trino.jdbc.TrinoSQLException: line 1:15: mismatched input 'FROM'. Expecting: <expression>"
        dbms = htmlParser(page)
        self.assertEqual(dbms, DBMS.PRESTO)
        self.assertEqual(kb.forkNote, FORK.TRINO)

    def test_doris_error_fingerprint(self):
        # Doris speaks the MySQL wire protocol, so the client-side exception is MySQL's own -
        # only the leaked FE package name tells the fork apart
        page = "com.mysql.jdbc.exceptions.MySQLSyntaxErrorException at org.apache.doris.qe.ConnectProcessor"
        dbms = htmlParser(page)
        self.assertEqual(dbms, DBMS.MYSQL)
        self.assertEqual(kb.forkNote, FORK.DORIS)

    def test_parsed_dbms_cache_is_bounded(self):
        capacity = kb.cache.parsedDbms.capacity
        for index in range(capacity + 5):
            htmlParser("benign page marker %d" % index)
        self.assertLessEqual(len(kb.cache.parsedDbms), capacity)
        self.assertEqual(htmlParser("Warning: mysql_fetch_array() expects parameter 1 to be resource"), DBMS.MYSQL)

    def test_cache_hit_skips_handler_construction_and_preserves_error_marking(self):
        import lib.parse.html as html_module
        from lib.core.threads import getCurrentThreadData

        threadData = getCurrentThreadData()
        savedErrorPage = threadData.lastErrorPage
        originalHandler = html_module.HTMLHandler
        try:
            # benign page: first call parses, second call must hit cache without constructing a handler
            page = "benign cache-hit page"
            self.assertIsNone(htmlParser(page))
            class _Boom(object):
                def __init__(self, *args, **kwargs):
                    raise AssertionError("HTMLHandler constructed on cache hit")
            html_module.HTMLHandler = _Boom
            self.assertIsNone(htmlParser(page))

            # a generic SQL error page still marks lastErrorPage on a cache hit
            html_module.HTMLHandler = originalHandler
            errorPage = "SQL syntax error in query"
            self.assertIsNone(htmlParser(errorPage))
            threadData.lastErrorPage = None
            self.assertIsNone(htmlParser(errorPage))
            self.assertEqual(threadData.lastErrorPage[1], errorPage)
        finally:
            html_module.HTMLHandler = originalHandler
            threadData.lastErrorPage = savedErrorPage

    def test_errors_file_parsed_once(self):
        import lib.parse.html as html_module

        calls = []
        original = html_module.parseXmlFile
        html_module.parseXmlFile = lambda *args: calls.append(args) or original(*args)
        try:
            for index in range(3):
                self.assertIsNone(htmlParser("benign page counter %d" % index))
            self.assertEqual(htmlParser("counter Warning: mysql_fetch_array() expects parameter 1 to be resource"), DBMS.MYSQL)
        finally:
            html_module.parseXmlFile = original
        self.assertLessEqual(len(calls), 1)

    def test_starrocks_error_fingerprint(self):
        for page in (
            "com.mysql.jdbc.exceptions.MySQLSyntaxErrorException at com.starrocks.qe.ConnectProcessor",
            "(1064, 'Getting syntax error from line 1, column 7 to line 1, column 62. Detail message: x.')",
        ):
            kb.forkNote = None
            kb.cache.parsedDbms.clear()
            self.assertEqual(htmlParser(page), DBMS.MYSQL)
            self.assertEqual(kb.forkNote, FORK.STARROCKS)

    def test_mssql_error_without_product_name(self):
        # e.g. DB-Library/TDS clients give only the server's message
        for page, dbms in (
            ("(102, b\"Incorrect syntax near ')'.DB-Lib error message 20018, severity 15\")", DBMS.MSSQL),
            ("Incorrect syntax near the keyword 'AND'.", DBMS.MSSQL),
            ("Sybase message: Incorrect syntax near ')'.", DBMS.SYBASE),
        ):
            kb.cache.parsedDbms.clear()
            self.assertEqual(htmlParser(page), dbms)

    def test_oracledb_driver_error(self):
        # unbalanced quotes are being reported by the (thin) driver itself (i.e. without ORA- code)
        self.assertEqual(htmlParser("<b>DPY-2041: missing ending quote (')</b>"), DBMS.ORACLE)

    def test_pgsql_unterminated_string(self):
        # e.g. message without a severity (PHP's PDOException, psycopg2's str(ex))
        for kind in ("string", "identifier"):
            self.assertEqual(htmlParser("<b>unterminated quoted %s at or near \"' AND 1=1\"</b>" % kind), DBMS.PGSQL)

    def test_firebird_multiline_error(self):
        # message as given by the client library (e.g. isql, Python's drivers)
        self.assertEqual(htmlParser("Dynamic SQL Error\n-SQL error code = -104\n-Token unknown - line 1, column 44\n-'"), DBMS.FIREBIRD)


class TestKeywordFilter(unittest.TestCase):
    """Fast (keyword) check done prior to the regular expression must never hide its match"""

    def _sample(self, tokens, rand):
        retVal = u""
        for op, value in tokens:
            op = str(op).lower()
            if op == "literal":
                retVal += six.unichr(value)
            elif op == "any":
                retVal += rand.choice(u"xZ7 _-")
            elif op == "not_literal":
                retVal += rand.choice([_ for _ in u"xZ7 _-" if _ != six.unichr(value)])
            elif op == "in":
                negate, chars = False, u""
                for op_, value_ in value:
                    op_, value_ = str(op_).lower(), str(value_).lower() if "category" in str(op_).lower() else value_
                    if op_ == "negate":
                        negate = True
                    elif op_ == "literal":
                        chars += six.unichr(value_)
                    elif op_ == "range":
                        chars += u"".join(six.unichr(_) for _ in range(value_[0], value_[1] + 1))
                    else:
                        chars += {"category_digit": u"0123456789", "category_word": u"aZ0_", "category_not_word": u" -<", "category_space": u" "}[value_]
                retVal += rand.choice([_ for _ in u"aZ0_ -<.:'" if _ not in chars] if negate else chars)
            elif op in ("max_repeat", "min_repeat"):
                retVal += u"".join(self._sample(value[2], rand) for _ in range(rand.randint(value[0], min(int(value[1]), value[0] + 2))))
            elif op == "subpattern":
                retVal += self._sample(value[-1], rand)
            elif op == "branch":
                retVal += self._sample(rand.choice(value[1]), rand)
            elif op != "at":
                raise ValueError(op)
        return retVal

    def test_no_missed_matches(self):
        parser, rand, count = getattr(re, "_parser", None) or __import__("sre_parse"), random.Random(0), 0
        for name, attrs in _getElements(paths.ERRORS_XML):
            if name == "error":
                regexp = attrs["regexp"]
                for _ in range(20):
                    page = self._sample(parser.parse(regexp), rand)
                    page = rand.choice((page, page.upper(), page.lower()))
                    if re.search(regexp, page, re.I):
                        handler = HTMLHandler(u"")
                        handler._urldecodedPage, handler._lowerPage, handler._dbms = page, page.lower(), "x"
                        handler.startElement("error", {"regexp": regexp})
                        self.assertEqual(handler.dbms, "x", (regexp, page))
                        count += 1
        self.assertGreater(count, 1000)


if __name__ == "__main__":
    unittest.main()
