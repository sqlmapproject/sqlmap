#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Consolidated unit coverage for lib/core/agent.py.

This file merges the agent.py tests previously spread across
test_agent.py, test_agent_dialects.py, test_core_more.py and
test_core_extra.py:

  * Payload assembly helpers (DBMS-independent string transforms that wrap,
    fold and clean a payload on its way to the wire): prefix/suffix, payload
    delimiters, field extraction, CONCAT folding, RAND-marker cleanup.

  * Cross-dialect exercise of the payload-assembly helpers. agent.py builds SQL
    payloads from per-DBMS dialect templates (queries.xml); the helpers are pure
    given the identified back-end DBMS, so driving each one across EVERY
    supported dialect walks the dialect-specific branches (CAST forms,
    concatenation operators, LIMIT/TOP/ROWNUM shapes, ...) without a live target.

  * Argument-combination / shape coverage for forgeUnionQuery, limitQuery,
    whereQuery, getComment, concatQuery(unpack=False), cleanupPayload markers,
    adjustLateValues, getFields shapes, prefix/suffix args, nullAndCastField
    noCast, plus the pure agent helpers (extractPayload/replacePayload, ...).

stdlib unittest only (no pytest / no pip); works on Python 2.7 and 3.x.
"""

import os
import re
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, cpuTime, reset_dbms, set_dbms
bootstrap()

from lib.core.agent import agent
from lib.core.data import conf, kb, queries
from lib.core.enums import DBMS
from lib.core.settings import (
    PAYLOAD_DELIMITER,
    SLEEP_TIME_MARKER,
    BOUNDED_BASE64_MARKER,
)

DIALECTS = sorted(queries.keys())

# --------------------------------------------------------------------------- #
# Per-dialect expectation maps (keyed by the DBMS display name == queries key).
#
# These were derived by inspecting the actual agent.py output for every dialect
# (the queries.xml templates drive the branches). They pin the *distinctive*
# dialect token so an assertion fails if the dialect branch collapses to the
# wrong form (e.g. concat operator swapped, null-wrapper dropped).
# --------------------------------------------------------------------------- #

# concatQuery / simpleConcatenate join operator per dialect.
CONCAT_OPERATOR = {
    "ClickHouse": "CONCAT(",
    "MySQL": "CONCAT(",
    "SAP MaxDB": "CONCAT(",
    "Microsoft SQL Server": "+",
    "Sybase": "+",
    "Microsoft Access": "&",
}
# everything not listed above uses the SQL standard "||"
CONCAT_OPERATOR_DEFAULT = "||"

# nullAndCastField / nullCastConcatFields NULL-wrapper function per dialect.
NULL_WRAPPER = {
    "Altibase": "NVL",
    "Apache Derby": "COALESCE",
    "ClickHouse": "ifNull",
    "CrateDB": "COALESCE",
    "Cubrid": "IFNULL",
    "Firebird": "COALESCE",
    "FrontBase": "COALESCE",
    "H2": "IFNULL",
    "HSQLDB": "IFNULL",
    "IBM DB2": "COALESCE",
    "Informix": "NVL",
    "InterSystems Cache": "COALESCE",
    "Mckoi": "IF(",
    "Microsoft Access": "IIF",
    "Microsoft SQL Server": "ISNULL",
    "MimerSQL": "COALESCE",
    "MonetDB": "COALESCE",
    "MySQL": "IFNULL",
    "Oracle": "NVL",
    "PostgreSQL": "COALESCE",
    "Presto": "COALESCE",
    "Raima Database Manager": "IFNULL",
    "SAP HANA": "IFNULL",
    "SAP MaxDB": "VALUE",
    "SQLite": "COALESCE",
    "Snowflake": "NVL",
    "Spanner": "IFNULL",
    "Sybase": "ISNULL",
    "Vertica": "COALESCE",
    "Virtuoso": "__MAX_NOTNULL",
    "eXtremeDB": "IFNULL",
}

# hexConvertField: dialects that DO have a hex function, mapped to its token.
HEX_FUNCTION = {
    "Altibase": "HEX_ENCODE(",
    "ClickHouse": "hex(",
    "Cubrid": "HEX(",
    "H2": "RAWTOHEX(",
    "IBM DB2": "HEX(",
    "Microsoft SQL Server": "fn_varbintohexstr",
    "MySQL": "HEX(",
    "Oracle": "RAWTOHEX(",
    "PostgreSQL": "ENCODE(",
    "Presto": "TO_HEX(",
    "SAP HANA": "BINTOHEX(",
    "SAP MaxDB": "HEX(",
    "SQLite": "HEX(",
    "Spanner": "TO_HEX(",
    "Sybase": "BINTOSTR",
    "Vertica": "TO_HEX(",
}
# dialects that intentionally do NOT support hex conversion and return the
# field unchanged (a no-op the old "colname in out" check silently masked).
HEX_NOOP = set(DIALECTS) - set(HEX_FUNCTION)

# limitQuery: dialects whose limit template is empty so the call legitimately
# raises (no .limit.query). These are skipped by name in the limit-token test.
LIMIT_RAISES = {"Mckoi", "Raima Database Manager"}
# dialects with no special limitQuery branch: the query is returned unchanged
# (no limit token is emitted).
LIMIT_PASSTHROUGH = {"SAP MaxDB"}
# broad set of dialect limit tokens; every running, non-passthrough dialect
# emits at least one of these.
LIMIT_TOKENS = ("LIMIT", "TOP", "ROWNUM", "FETCH", "ROWS", "OFFSET", "ROW_NUMBER")


class DbmsStateMixin(object):
    """Snapshot/restore the Backend/kb DBMS-forcing state so set_dbms() does not leak."""

    def setUp(self):
        self._forcedDbms = kb.forcedDbms
        self._sticky = kb.stickyDBMS
        self._batch = conf.batch
        conf.batch = True

    def tearDown(self):
        kb.forcedDbms = self._forcedDbms
        kb.stickyDBMS = self._sticky
        conf.batch = self._batch


# --------------------------------------------------------------------------- #
# Single-DBMS payload-assembly helpers (formerly test_agent.py)
# --------------------------------------------------------------------------- #

class TestPayloadDelimiters(unittest.TestCase):
    def test_add(self):
        self.assertEqual(agent.addPayloadDelimiters("1 AND 1=1"),
                         "%s1 AND 1=1%s" % (PAYLOAD_DELIMITER, PAYLOAD_DELIMITER))

    def test_remove(self):
        wrapped = "%spayload%s" % (PAYLOAD_DELIMITER, PAYLOAD_DELIMITER)
        self.assertEqual(agent.removePayloadDelimiters(wrapped), "payload")

    def test_remove_none_is_none(self):
        self.assertIsNone(agent.removePayloadDelimiters(None))

    def test_roundtrip(self):
        for p in ["1=1", "1 AND SLEEP(5)", "' OR '1'='1", "", "a%sb" % "x"]:
            self.assertEqual(agent.removePayloadDelimiters(agent.addPayloadDelimiters(p)), p,
                             msg="delimiter round-trip for %r" % p)


class TestPrefixSuffix(unittest.TestCase):
    def test_prefix_default_pads_space(self):
        # with no configured prefix, a single leading space is prepended
        self.assertEqual(agent.prefixQuery("1=1"), " 1=1")

    def test_prefix_randstr_stays_quoted(self):
        # e.g. unknown DBMS (i.e. detection phase) and those without the escaping
        try:
            for dbms in (None, DBMS.MAXDB, DBMS.MYSQL):
                if dbms:
                    set_dbms(dbms)
                out = agent.prefixQuery("1=1", prefix="'||(SELECT '[RANDSTR]' FROM DUAL WHERE [RANDNUM]=[RANDNUM]")
                self.assertTrue(re.search(r"SELECT ('\w+'|0x\w+) FROM", out), msg="%s: %s" % (dbms, out))
        finally:
            reset_dbms()

    def test_suffix_default_identity(self):
        self.assertEqual(agent.suffixQuery("1=1"), "1=1")


class TestGetFields(unittest.TestCase):
    def test_multiline_scalar_literal(self):
        field = "HEX('a;\n  b')"
        result = agent.getFields("SELECT %s" % field)
        self.assertEqual(result[5], [field])
        self.assertEqual(result[6], field)

    def test_extracts_select_list(self):
        # getFields(query) returns an 8-tuple; the fields-bearing slots are:
        #   [0],[1] = regex match objects for the SELECT/expression (must be found, not None)
        #   [5]     = parsed field list, [6] = raw fields string
        # (asserting the match objects guards against a refactor that silently shifts the tuple)
        result = agent.getFields("SELECT a,b FROM t")
        self.assertIsNotNone(result[0], msg="getFields did not match the SELECT")
        self.assertEqual(result[5], ["a", "b"])
        self.assertEqual(result[6], "a,b")


class TestConcatQuery(unittest.TestCase):
    def test_mysql_concat_folding(self):
        set_dbms(DBMS.MYSQL)
        q = agent.concatQuery("SELECT a FROM t")
        # folds the field through CONCAT with the start/stop delimiters and keeps the FROM
        self.assertTrue(q.startswith("CONCAT("), msg=q)
        self.assertIn("IFNULL(CAST(a AS NCHAR),' ')", q)
        self.assertTrue(q.endswith("FROM t"), msg=q)


class TestCleanupPayload(unittest.TestCase):
    def test_randnum_marker_replaced_with_digits(self):
        out = agent.cleanupPayload("SELECT [RANDNUM]")
        self.assertNotIn("[RANDNUM]", out, msg="marker not replaced: %r" % out)   # actually substituted
        self.assertTrue(out.startswith("SELECT "), msg=out)
        self.assertTrue(out.split()[-1].isdigit(), msg=out)   # ...and replaced with a concrete number


# --------------------------------------------------------------------------- #
# Cross-dialect smoke coverage (formerly test_agent_dialects.py)
# --------------------------------------------------------------------------- #

class TestNullCastConcatFields(unittest.TestCase):
    def test_all_dialects(self):
        for dbms in DIALECTS:
            set_dbms(dbms)
            out = agent.nullCastConcatFields("user,password")
            self.assertIsInstance(out, str, msg=dbms)
            # both column names survive the null/cast/concat rewrite
            self.assertIn("user", out, msg=dbms)
            self.assertIn("password", out, msg=dbms)
            # the dialect-specific NULL-wrapper must be present (the column-name
            # check above is always satisfied and so cannot catch a broken
            # branch); this fails if the wrapper collapses to the wrong form.
            self.assertIn(NULL_WRAPPER[dbms], out, msg="%s: %s" % (dbms, out))

    def test_literal_passthrough(self):
        for dbms in DIALECTS:
            set_dbms(dbms)
            # a bare quoted literal is returned untouched
            self.assertEqual(agent.nullCastConcatFields("'abc'"), "'abc'", msg=dbms)

    def test_complete_expressions(self):
        # Note: already being NULL safe and casted
        set_dbms(DBMS.MSSQL)
        for field in ("(CASE WHEN (1=1) THEN 1 ELSE 0 END)", "(IIF(1=1,1,0))", "SUBSTRING((a),1,10)", "MID((a),1,10)"):
            self.assertEqual(agent.nullCastConcatFields(field), field)
            if field.startswith('('):
                self.assertEqual(agent.nullAndCastField(field), field)

    def test_no_cast(self):
        # Note: number can't be concatenated with a string on Microsoft SQL Server
        saved = conf.noCast
        try:
            conf.noCast = True
            for dbms, field, casted in ((DBMS.MSSQL, "COUNT(*)", True), (DBMS.MSSQL, "name", False), (DBMS.MYSQL, "COUNT(*)", False)):
                set_dbms(dbms)
                self.assertEqual(agent.nullAndCastField(field) != field, casted)
        finally:
            conf.noCast = saved


class TestNullAndCastField(unittest.TestCase):
    def test_all_dialects(self):
        for dbms in DIALECTS:
            set_dbms(dbms)
            out = agent.nullAndCastField("colname")
            self.assertIsInstance(out, str, msg=dbms)
            self.assertIn("colname", out, msg=dbms)
            # dialect-specific NULL wrapper (IFNULL/COALESCE/NVL/ISNULL/IIF/...)
            self.assertIn(NULL_WRAPPER[dbms], out, msg="%s: %s" % (dbms, out))


class TestNullAndCastFieldSuffix(unittest.TestCase):
    def test_as_alias_suffix_preserved(self):
        # a trailing ' AS <alias>' is split off, processed field re-appended with the alias
        set_dbms(DBMS.MYSQL)
        out = agent.nullAndCastField("colname AS foo")
        self.assertTrue(out.endswith(" AS foo"), msg=out)
        self.assertIn("colname", out)

    def test_large_field_without_alias_is_fast(self):
        # Regression: the ' AS <alias>' detection must not catastrophically backtrack
        # on a long field with no suffix (e.g. a hex-encoded binary file written via
        # UNION DUMPFILE), which used to take tens of seconds per field.
        set_dbms(DBMS.MYSQL)
        field = "0x" + ("41" * 60000)
        start = cpuTime()
        out = agent.nullAndCastField(field)
        self.assertLess(cpuTime() - start, 2.0)
        self.assertIn(field, out)


class TestHexConvertField(unittest.TestCase):
    def test_all_dialects(self):
        for dbms in DIALECTS:
            set_dbms(dbms)
            out = agent.hexConvertField("colname")
            self.assertIsInstance(out, str, msg=dbms)
            self.assertIn("colname", out, msg=dbms)
            if dbms in HEX_FUNCTION:
                # the dialect's hex function wraps the field
                self.assertIn(HEX_FUNCTION[dbms], out, msg="%s: %s" % (dbms, out))
            else:
                # intentional no-op: the field is returned verbatim. The old
                # "colname in out" check masked this; pin the exact identity.
                self.assertEqual(out, "colname", msg="%s expected no-op: %s" % (dbms, out))


class TestConcatQueryDialects(unittest.TestCase):
    def test_all_dialects(self):
        for dbms in DIALECTS:
            set_dbms(dbms)
            out = agent.concatQuery("SELECT user FROM users")
            self.assertIsInstance(out, str, msg=dbms)
            # concatQuery output is dialect-specific: MySQL/ClickHouse/
            # SAP MaxDB use CONCAT(...), MSSQL/Sybase use +, Access uses &, and
            # the rest use the SQL-standard ||. Assert the right operator so the
            # test fails if the dialect collapses to the wrong concatenation.
            expected = CONCAT_OPERATOR.get(dbms, CONCAT_OPERATOR_DEFAULT)
            self.assertIn(expected, out, msg="%s: %s" % (dbms, out))


class TestSimpleConcatenate(unittest.TestCase):
    def test_all_dialects(self):
        for dbms in DIALECTS:
            set_dbms(dbms)
            out = agent.simpleConcatenate("a", "b")
            self.assertIsInstance(out, str, msg=dbms)
            self.assertIn("a", out, msg=dbms)
            self.assertIn("b", out, msg=dbms)


class TestForgeUnionQueryDialects(unittest.TestCase):
    def test_all_dialects(self):
        for dbms in DIALECTS:
            set_dbms(dbms)
            count = 3
            out = agent.forgeUnionQuery("SELECT user FROM users", -1, count, None,
                                        None, None, "NULL", None)
            self.assertIsInstance(out, str, msg=dbms)
            self.assertIn("UNION", out.upper(), msg=dbms)
            # position -1 with char NULL fills every one of the `count` columns
            # with the char, so the NULL char must appear exactly `count` times.
            # (a hardcoded "UNION in out" check could not catch a wrong column
            # count.) Match NULL as a whole token to avoid matching substrings.
            self.assertEqual(re.findall(r"\bNULL\b", out).__len__(), count,
                             msg="%s expected %d NULLs: %s" % (dbms, count, out))


class TestLimitQueryDialects(unittest.TestCase):
    def test_all_dialects(self):
        for dbms in DIALECTS:
            set_dbms(dbms)

            # Only Mckoi/Raima have an empty limit template and legitimately
            # raise; skip exactly those by name rather than swallowing *any*
            # exception (which would hide a real regression in another dialect).
            if dbms in LIMIT_RAISES:
                with self.assertRaises(Exception, msg=dbms):
                    agent.limitQuery(0, "SELECT user FROM users", "user")
                continue

            out = agent.limitQuery(0, "SELECT user FROM users", "user")
            self.assertIsInstance(out, str, msg=dbms)

            if dbms in LIMIT_PASSTHROUGH:
                # these dialects have no dedicated limitQuery branch and return
                # the query unchanged (documented no-op).
                self.assertEqual(out, "SELECT user FROM users", msg=dbms)
            elif dbms == DBMS.SYBASE:
                # rows are being numbered by counting of the preceding ones
                self.assertIn("SELECT COUNT(*)", out)
            else:
                # every other running dialect emits a real limit construct
                self.assertTrue(any(tok in out.upper() for tok in LIMIT_TOKENS),
                                msg="%s missing limit token: %s" % (dbms, out))


class TestLimitQuerySybase(unittest.TestCase):
    def test_order(self):
        # Note: run by SQLite to check that all of the rows are being returned in the requested order
        set_dbms(DBMS.SYBASE)
        connection = sqlite3.connect(":memory:")
        connection.executescript("CREATE TABLE users(id INT,name TEXT);INSERT INTO users VALUES(3,'c'),(1,'a'),(2,'b'),(4,'a'),(5,NULL)")
        for query in ("SELECT id,name FROM users ORDER BY id", "SELECT name,id FROM users ORDER BY name DESC,id", "SELECT id,name FROM users ORDER BY 2,1 DESC", "SELECT id AS n FROM users ORDER BY n DESC", "SELECT id,name AS x FROM users ORDER BY x,id", "SELECT MAX(id) AS m,name FROM users GROUP BY name ORDER BY m", "SELECT id FROM users ORDER BY LOWER(name),id"):
            expected = [tuple(None if _ is None else str(_) for _ in row) for row in connection.execute(query).fetchall()]
            result = []
            for num in range(len(expected)):
                limited = agent.limitQuery(num, query).replace("+CHAR(1)+", "||CHAR(1)||").replace("ISNULL(", "IFNULL(")
                result.extend(connection.execute(re.sub(r"CONVERT\(VARCHAR\(\d+\),([\w.]+)\)", r"CAST(\1 AS TEXT)", limited)).fetchall())
            self.assertEqual(result, expected, msg=query)
        connection.close()

    def test_field(self):
        set_dbms(DBMS.SYBASE)
        for query in ("SELECT id,name FROM users", "SELECT id,name FROM users ORDER BY 2 desc"):
            self.assertEqual(agent.limitQuery(1, query.replace("SELECT ", "SELECT TOP 5 ")), agent.limitQuery(1, query))
            self.assertTrue(agent.limitQuery(1, query, "name", "name").startswith("SELECT name FROM (SELECT MAX("))
            for field, uniqueField in (("name", None), ("other", "other")):
                self.assertTrue(agent.limitQuery(1, query, field, uniqueField).startswith("SELECT id,name FROM (SELECT MAX("))
        self.assertEqual(agent.limitQuery(1, "SELECT id FROM users ORDER BY id desc"), agent.limitQuery(1, "SELECT id FROM users ORDER BY id DESC"))
        self.assertIn("3 AS sqlmap_k0", agent.limitQuery(1, "SELECT id,name FROM users ORDER BY 3"))


class TestForgeCaseStatement(unittest.TestCase):
    def test_all_dialects(self):
        for dbms in DIALECTS:
            set_dbms(dbms)
            out = agent.forgeCaseStatement("1=1")
            self.assertIsInstance(out, str, msg=dbms)
            # dialects vary on the conditional form (CASE / IIF / IF); the
            # condition itself is always embedded
            self.assertIn("1=1", out, msg=dbms)
            # ...but the conditional construct itself must also be present,
            # otherwise the "1=1" check alone could pass on a degenerate output.
            self.assertTrue("CASE" in out or "IIF" in out or "IF(" in out,
                            msg="%s missing conditional construct: %s" % (dbms, out))


class TestPrefixSuffixAcrossDialects(unittest.TestCase):
    def test_prefix_suffix(self):
        for dbms in DIALECTS:
            set_dbms(dbms)
            prefix = agent.prefixQuery("1=1")
            suffix = agent.suffixQuery("1=1")
            self.assertIsInstance(prefix, str, msg=dbms)
            self.assertIsInstance(suffix, str, msg=dbms)
            # prefixQuery pads a leading space ahead of the expression by default
            self.assertEqual(prefix, " 1=1", msg="%s prefix: %r" % (dbms, prefix))
            # suffixQuery returns the expression itself (no extra clause/comment)
            self.assertEqual(suffix, "1=1", msg="%s suffix: %r" % (dbms, suffix))


class TestRunAsDBMSUserAndWhere(unittest.TestCase):
    def test_run_as_user_noop_without_conf(self):
        for dbms in DIALECTS:
            set_dbms(dbms)
            # without conf.dbmsCred the query is returned unchanged
            self.assertEqual(agent.runAsDBMSUser("SELECT 1"), "SELECT 1", msg=dbms)

    def test_run_as_user_quotes(self):
        saved = [conf.get(_) for _ in ("dbmsCred", "dbmsUsername", "dbmsPassword")]
        try:
            conf.dbmsCred, conf.dbmsUsername, conf.dbmsPassword = "sa:a'b", "sa", "a'b"
            query = agent.runAsDBMSUser("SELECT 'x'")
            self.assertIn("'';'sa';'a''b'", query)
            self.assertIn("SELECT ''x''", query)
            self.assertEqual(agent.runAsDBMSUser(query.replace("OPENROWSET", "Ad Hoc Distributed Queries")).count("a''b"), 1)
            conf.dbmsPassword = None
            self.assertIn("'';'sa';''", agent.runAsDBMSUser("SELECT 1"))
        finally:
            conf.dbmsCred, conf.dbmsUsername, conf.dbmsPassword = saved


# --------------------------------------------------------------------------- #
# Argument-combination / shape coverage (formerly test_core_more.py)
# --------------------------------------------------------------------------- #

class TestForgeUnionQuery(DbmsStateMixin, unittest.TestCase):
    """forgeUnionQuery arg combinations not reached by the dialect smoke test."""

    def test_limited_subselect_wraps_query(self):
        set_dbms(DBMS.MYSQL)
        # limited=True wraps the payload as (SELECT ...) at `position`, fills the
        # rest with `char`, and appends the FROM/comment/suffix
        out = agent.forgeUnionQuery("SELECT user FROM mysql.user", 1, 3, None,
                                    None, None, "NULL", None, limited=True)
        self.assertIn("(SELECT user FROM mysql.user)", out)
        self.assertTrue(out.startswith(" UNION ALL SELECT NULL,(SELECT"), msg=out)
        # position 1 of 3 => NULL,<payload>,NULL
        self.assertEqual(out.count("NULL"), 2, msg=out)

    def test_multiple_unions_appends_second_select(self):
        set_dbms(DBMS.MYSQL)
        out = agent.forgeUnionQuery("SELECT a FROM t", 0, 2, None, None, None,
                                    "NULL", None, multipleUnions="b")
        # the multipleUnions payload produces a *second* UNION ALL SELECT
        self.assertEqual(out.upper().count("UNION ALL SELECT"), 2, msg=out)
        self.assertIn("b", out)

    def test_distinct_comes_first(self):
        set_dbms(DBMS.CACHE)
        for position in range(3):
            out = agent.forgeUnionQuery("SELECT DISTINCT(name) FROM users", position, 3, None, None, None, "NULL", None)
            columns = ["NULL"] * 3
            columns[position] = "(name)"
            self.assertTrue(out.startswith(" UNION ALL SELECT DISTINCT %s FROM users" % ','.join(columns)), msg=out)

    def test_from_table_override(self):
        set_dbms(DBMS.MYSQL)
        out = agent.forgeUnionQuery("SELECT 1", 0, 1, None, None, None, "NULL",
                                    None, fromTable=" FROM dummytable")
        self.assertIn("FROM dummytable", out, msg=out)

    def test_into_outfile_forces_null_position(self):
        set_dbms(DBMS.MYSQL)
        # an INTO OUTFILE clause forces position 0 / char NULL and re-appends the file part
        out = agent.forgeUnionQuery("SELECT a INTO OUTFILE '/tmp/o.txt' FROM t",
                                    1, 2, None, None, None, "NULL", None)
        self.assertIn("INTO OUTFILE '/tmp/o.txt'", out, msg=out)

    def test_collate_clause_on_mysql(self):
        set_dbms(DBMS.MYSQL)
        # collate=True on MySQL wraps a non-NULL, non-numeric value in the
        # MYSQL_UNION_VALUE_CAST collation wrapper
        out = agent.forgeUnionQuery("SELECT user FROM mysql.user", 0, 1, None,
                                    None, None, "NULL", None, collate=True)
        self.assertIn("CONVERT", out.upper(), msg=out)

    def test_tidb_no_collation(self):
        # TiDB: 'Invalid use of group function' for COLLATE over aggregates, wrong rows for binary JSON_ARRAYAGG() values
        from lib.core.common import Backend
        from lib.core.enums import FORK
        from lib.techniques.union.use import _jsonRow
        set_dbms(DBMS.MYSQL)
        original = Backend.isFork
        try:
            for fork in (FORK.TIDB, FORK.MARIADB):
                Backend.isFork = staticmethod(lambda _, fork=fork: _ == fork)
                out = agent.forgeUnionQuery("SELECT COUNT(*) FROM users", 0, 2, None, None, None, "NULL", None, collate=True)
                self.assertEqual("COLLATE" in out, fork != FORK.TIDB, msg=out)
                self.assertEqual(_jsonRow("x", ["a", "b"]), "CONVERT(CONCAT_WS('x',a,b) USING utf8mb4)" if fork == FORK.TIDB else "CONCAT_WS('x',a,b)")
        finally:
            Backend.isFork = staticmethod(original)

    def test_tidb_multibyte_characters(self):
        # hexadecimal literal makes the value a binary one on TiDB, where ASCII() returns only the first byte
        import lib.core.agent as amod
        from lib.core.enums import FORK
        payload = "ORD(MID((SELECT IFNULL(CAST(a AS NCHAR),0x20) FROM t),1,1))>64"
        original = amod.hashDBRetrieve
        try:
            for fork, expected in ((FORK.TIDB, "ORD(SUBSTR((SELECT IFNULL(CAST(a AS CHAR),SPACE(1)) FROM t),1,1))>64"), (FORK.MEMSQL, "ASCII(SUBSTR((SELECT IFNULL(CAST(a AS CHAR),0x20) FROM t),1,1))>64")):
                amod.hashDBRetrieve = lambda *args, **kwargs: fork
                self.assertEqual(agent.adjustLateValues(payload), expected)
        finally:
            amod.hashDBRetrieve = original

    def test_ordered_top(self):
        # Note: otherwise, (outer) ORDER BY is being applied after the TOP
        for dbms, query, expected in (
            (DBMS.ACCESS, "TOP 1 a FROM t ORDER BY b", "NULL,qq,NULL FROM (SELECT TOP 1 a AS qq FROM t ORDER BY b)"),
            (DBMS.ACCESS, "a FROM t ORDER BY b", "NULL,a,NULL FROM t ORDER BY b"),
            (DBMS.ACCESS, "TOP 1 a FROM t", "TOP 1 NULL,a,NULL FROM t"),
            (DBMS.MSSQL, "TOP 1 a FROM t ORDER BY b", "TOP 1 NULL,a,NULL FROM t ORDER BY b"),
        ):
            set_dbms(dbms)
            self.assertEqual(agent.forgeUnionQuery(query, 1, 3, None, None, None, "NULL", None), " UNION ALL SELECT %s" % expected)

    def test_template(self):
        saved = kb.unionTemplate
        set_dbms(DBMS.DERBY)
        try:
            for kb.unionTemplate, expected in ((["1", "%s", "'x'"], "1,a,'x'"), (["1", "%s"], "NULL,a,NULL"), (None, "NULL,a,NULL")):    # Note: one with a different number of columns is not usable
                self.assertEqual(agent.forgeUnionQuery("a FROM t", 1, 3, None, None, None, "NULL", None), " UNION ALL SELECT %s FROM t" % expected)
        finally:
            kb.unionTemplate = saved


class TestLimitQuery(DbmsStateMixin, unittest.TestCase):
    """limitQuery dialect shapes beyond the single limitQuery(0,...) smoke test."""

    def test_no_from_returns_unchanged(self):
        set_dbms(DBMS.MYSQL)
        self.assertEqual(agent.limitQuery(5, "SELECT 1", "1"), "SELECT 1")

    def test_mysql_appends_limit_offset_one(self):
        set_dbms(DBMS.MYSQL)
        out = agent.limitQuery(7, "SELECT user FROM mysql.user", "user")
        self.assertTrue(out.endswith("LIMIT 7,1"), msg=out)

    def test_pgsql_offset_form(self):
        set_dbms(DBMS.PGSQL)
        out = agent.limitQuery(4, "SELECT usename FROM pg_shadow", "usename")
        self.assertIn("OFFSET 4 LIMIT 1", out, msg=out)

    def test_oracle_rownum_wrap(self):
        set_dbms(DBMS.ORACLE)
        out = agent.limitQuery(2, "SELECT banner FROM v$version", ["banner"])
        # Oracle wraps in a ROWNUM-bounded subselect ending with =<num+1>
        self.assertIn("ROWNUM", out.upper(), msg=out)
        self.assertTrue(out.rstrip().endswith("=3"), msg=out)

    def test_firebird_first_skip(self):
        set_dbms(DBMS.FIREBIRD)
        out = agent.limitQuery(3, "SELECT foo FROM bar", "foo")
        self.assertIsInstance(out, str)
        self.assertIn("foo", out)
        # Firebird uses ROWS <num+1> TO <num+1> (the FIRST/SKIP emulation); pin
        # the exact shape so a broken offset arithmetic is caught.
        self.assertTrue(out.endswith("ROWS 4 TO 4"), msg=out)

    def test_mssql_top_not_in(self):
        set_dbms(DBMS.MSSQL)
        out = agent.limitQuery(2, "SELECT name FROM sysobjects", "name", uniqueField="name")
        # MSSQL emulates LIMIT via TOP + NOT IN
        self.assertIn("TOP", out.upper(), msg=out)
        self.assertIn("NOT IN", out.upper(), msg=out)

    def test_hsqldb_nested_order(self):
        set_dbms(DBMS.HSQLDB)
        for query, expected in (
            ("SELECT a FROM t ORDER BY b", "SELECT LIMIT 2 1 a FROM t ORDER BY b"),
            ("SELECT a FROM (SELECT a FROM t ORDER BY b) x", "SELECT LIMIT 2 1 a FROM (SELECT a FROM t ORDER BY b) x"),
            ("SELECT a FROM (SELECT a FROM t ORDER BY b) x ORDER BY a DESC", "SELECT LIMIT 2 1 a FROM (SELECT a FROM t ORDER BY b) x ORDER BY a DESC"),
            ("SELECT a FROM (SELECT a FROM t ORDER BY a) x ORDER BY a", "SELECT LIMIT 2 1 a FROM (SELECT a FROM t ORDER BY a) x ORDER BY a"),
        ):
            self.assertEqual(agent.limitQuery(2, query), expected)

    def test_mssql_aliased_unique_field(self):
        # alias of the (unique) field is allowed only inside of the SELECT list
        set_dbms(DBMS.MSSQL)
        field = "s.name+'.'+o.name AS table_name"
        saved = kb.dbmsVersion
        try:
            for version in ("2008", "2019"):
                kb.dbmsVersion = [version]
                for uniqueField in (field, None):
                    out = agent.limitQuery(2, "SELECT %s FROM o INNER JOIN s ON o.uid=s.id WHERE o.xtype='U'" % field, field, uniqueField)
                    self.assertEqual(out.count("AS table_name"), 1, msg=out)
                    self.assertTrue(out.index("AS table_name") < out.index(" FROM "), msg=out)
        finally:
            kb.dbmsVersion = saved

    def test_rows(self):
        first = "SELECT TOP 1 a FROM t WHERE ISNULL(CAST(a AS NVARCHAR(MAX)),' ') NOT IN (SELECT TOP 2 ISNULL(CAST(a AS NVARCHAR(MAX)),' ') FROM t ORDER BY 1) ORDER BY 1"
        saved = kb.dbmsVersion
        try:
            for dbms, versions, query, field, expected in (
                (DBMS.MSSQL, ("2012", "Azure"), "SELECT a FROM t ORDER BY b", "a", "SELECT a FROM t ORDER BY b OFFSET 2 ROWS FETCH NEXT 1 ROWS ONLY"),
                (DBMS.MSSQL, ("2012", "Azure"), "SELECT a FROM (SELECT TOP 5 a FROM t ORDER BY b) x", "a", "SELECT a FROM (SELECT TOP 5 a FROM t ORDER BY b) x ORDER BY 1 OFFSET 2 ROWS FETCH NEXT 1 ROWS ONLY"),
                (DBMS.MSSQL, ("2008",), "SELECT a FROM t", "a", first),
                (DBMS.MSSQL, ("2008", "2012"), "SELECT TOP 5 a FROM t", "a", first),     # Note: TOP and OFFSET can't be used together
                (DBMS.MSSQL, ("2008", "2012"), "SELECT DISTINCT(a) FROM t ORDER BY a", "a", "SELECT TOP 1 a FROM t WHERE a NOT IN (SELECT TOP 2 a FROM t ORDER BY a) ORDER BY a"),
                (DBMS.MONETDB, (None,), "SELECT a,b FROM t ORDER BY b", "a", "SELECT x.z FROM (SELECT a AS z,row_number() over(ORDER BY b) AS y FROM t)x WHERE x.y-1=2"),
                (DBMS.MONETDB, (None,), "SELECT UPPER(a) FROM (SELECT a FROM t ORDER BY b) q", "UPPER(a)", "SELECT x.z FROM (SELECT UPPER(a) AS z,row_number() over() AS y FROM (SELECT a FROM t ORDER BY b) q)x WHERE x.y-1=2"),
                (DBMS.MONETDB, (None,), "SELECT a FROM t", "c", "SELECT a FROM t"),
                (DBMS.CACHE, (None,), "SELECT a FROM (SELECT TOP 3 a FROM t ORDER BY b) x", "a", "SELECT TOP 1 a FROM (SELECT a FROM (SELECT TOP 3 a FROM t ORDER BY b) x) WHERE %VID>2"),
                (DBMS.CACHE, (None,), "SELECT UPPER(a) FROM t", "UPPER(a)", "SELECT TOP 1 sqlmap_c0 FROM (SELECT UPPER(a) AS sqlmap_c0 FROM t) WHERE %VID>2"),
                (DBMS.ORACLE, (None,), "SELECT a||b FROM t", None, "SELECT sqlmap_c0 FROM (SELECT a||b AS sqlmap_c0,ROWNUM AS CAP FROM t) WHERE CAP=3"),
            ):
                set_dbms(dbms)
                for version in versions:
                    kb.dbmsVersion = [version] if version else saved
                    self.assertEqual(agent.limitQuery(2, query, field), expected)
        finally:
            kb.dbmsVersion = saved

    def test_access_field(self):
        set_dbms(DBMS.ACCESS)
        for field, uniqueField, expected in (("a", "a", "a"), ("c", "c", "a,b"), ("a", None, "a,b")):
            self.assertTrue(agent.limitQuery(2, "SELECT a,b FROM t", field, uniqueField).startswith("SELECT TOP 1 %s FROM (SELECT a,b," % expected))
        self.assertIn("5 AS qo0", agent.limitQuery(2, "SELECT a FROM t ORDER BY 5"))


class TestLimitConditionUserLimit(DbmsStateMixin, unittest.TestCase):
    """A user LIMIT in --sql-query must be parsed AND stripped for the 'append LIMIT/OFFSET'
    DBMSes, else limitQuery appends a 2nd LIMIT and blind/error read bogus offsets."""

    APPEND_DBMSES = (DBMS.MYSQL, DBMS.PGSQL, DBMS.SQLITE, DBMS.H2, DBMS.CLICKHOUSE, DBMS.CRATEDB, DBMS.SPANNER, DBMS.HANA, DBMS.CACHE)

    def test_user_limit_stripped_and_parsed(self):
        for dbms in self.APPEND_DBMSES:
            set_dbms(dbms)
            expression, limitCond, _, startLimit, stopLimit = agent.limitCondition("SELECT name FROM t ORDER BY y LIMIT 3")
            self.assertTrue(limitCond, msg=dbms)
            self.assertEqual((startLimit, stopLimit), (0, 3), msg=dbms)
            self.assertIsNone(re.search(r"(?i)\bLIMIT\b", expression), msg="%s not stripped: %s" % (dbms, expression))

    def test_cache_ordering(self):
        # InterSystems IRIS allows ORDER BY inside of a subquery only along with TOP (i.e. not along with LIMIT)
        set_dbms(DBMS.CACHE)
        self.assertEqual(agent.limitCondition("SELECT a FROM t ORDER BY b LIMIT 1 OFFSET 2"), ("SELECT a FROM t ORDER BY b", True, None, 2, 3))
        for query, field, expected in (
            ("SELECT id,name FROM t ORDER BY id", "name", "SELECT TOP 1 name FROM (SELECT TOP ALL id,name FROM t ORDER BY id) WHERE %VID>4"),
            ("SELECT id,name FROM t ORDER BY id DESC", None, "SELECT TOP 1 id,name FROM (SELECT TOP ALL id,name FROM t ORDER BY id DESC) WHERE %VID>4"),
            ("SELECT id,UPPER(name) FROM t", None, "SELECT TOP 1 id,sqlmap_c1 FROM (SELECT id,UPPER(name) AS sqlmap_c1 FROM t) WHERE %VID>4"),
            ("SELECT DISTINCT(name) FROM t ORDER BY name", "name", "SELECT TOP 1 name FROM (SELECT DISTINCT TOP ALL(name) FROM t ORDER BY name) WHERE %VID>4"),
            ("SELECT TOP 9 name FROM t ORDER BY id", "name", "SELECT TOP 1 name FROM (SELECT TOP 9 name FROM t ORDER BY id) WHERE %VID>4"),
        ):
            self.assertEqual(agent.limitQuery(4, query, field), expected)

    def test_dump_range(self):
        set_dbms(DBMS.MYSQL)
        saved = conf.limitStart, conf.limitStop
        try:
            for start, stop, expected in ((3, 5, (2, 5)), (5, 3, (2, 5)), (4, 4, (3, 4)), (3, None, (2, None)), (None, 3, (0, 3))):
                conf.limitStart, conf.limitStop = start, stop
                self.assertEqual(agent.limitCondition("SELECT name FROM t", dump=True)[3:], expected)
        finally:
            conf.limitStart, conf.limitStop = saved


class TestWhereQuery(DbmsStateMixin, unittest.TestCase):
    """whereQuery only acts when conf.dumpWhere is set."""

    def setUp(self):
        DbmsStateMixin.setUp(self)
        self._dumpWhere = conf.dumpWhere
        self._tbl = conf.tbl

    def tearDown(self):
        conf.dumpWhere = self._dumpWhere
        conf.tbl = self._tbl
        DbmsStateMixin.tearDown(self)

    def test_no_dumpwhere_is_identity(self):
        set_dbms(DBMS.MYSQL)
        conf.dumpWhere = None
        self.assertEqual(agent.whereQuery("SELECT a FROM t"), "SELECT a FROM t")

    def test_appends_where_clause(self):
        set_dbms(DBMS.MYSQL)
        conf.dumpWhere = "id>10"
        conf.tbl = None
        out = agent.whereQuery("SELECT a FROM t")
        self.assertIn("WHERE id>10", out, msg=out)

    def test_leading_keyword_is_dropped(self):
        from lib.core.option import _cleanupOptions

        set_dbms(DBMS.MYSQL)
        conf.dumpWhere = " where id>10"
        conf.tbl = None
        _cleanupOptions()
        self.assertEqual(agent.whereQuery("SELECT a FROM t"), "SELECT a FROM t WHERE id>10")

    def test_existing_where_gets_anded(self):
        set_dbms(DBMS.MYSQL)
        conf.dumpWhere = "id>10"
        conf.tbl = None
        out = agent.whereQuery("SELECT a FROM t WHERE b=1")
        self.assertIn("AND id>10", out, msg=out)

    def test_backslashes(self):
        conf.dumpWhere = "path LIKE 'C:\\Users\\1%'"
        conf.tbl = "t"
        set_dbms(DBMS.MSSQL)
        self.assertEqual(agent.whereQuery("SELECT MIN(a) FROM (SELECT a FROM t)"), "SELECT MIN(a) FROM (SELECT a FROM t WHERE %s)" % conf.dumpWhere)
        set_dbms(DBMS.ORACLE)
        self.assertIn("FROM t qq WHERE %s ORDER BY ROWNUM)" % conf.dumpWhere, agent.whereQuery("SELECT a FROM (SELECT qq.*,ROWNUM AS CAP FROM t qq ORDER BY ROWNUM) WHERE CAP=1"))
        set_dbms(DBMS.MONETDB)
        self.assertIn("SELECT a||'\\d' AS z", agent.limitQuery(0, "SELECT a||'\\d' FROM t", "a"))

    def test_column_named_as_table(self):
        conf.dumpWhere = "id>1"
        for tbl, query, expected in (
            ("email", "SELECT MIN(email) FROM email WHERE email>' '", "SELECT MIN(email) FROM email WHERE email>' ' AND id>1"),
            ("name", "SELECT COUNT(DISTINCT(username)) FROM db.name", "SELECT COUNT(DISTINCT(username)) FROM db.name WHERE id>1"),
            ("\"a\"", "SELECT \"a\" FROM (SELECT ROW_NUMBER() OVER (ORDER BY \"a\") AS CAP,\"x y\".\"a\".* FROM \"x y\".\"a\") AS qq WHERE CAP=1", "SELECT \"a\" FROM (SELECT ROW_NUMBER() OVER (ORDER BY \"a\") AS CAP,\"x y\".\"a\".* FROM \"x y\".\"a\" WHERE id>1) AS qq WHERE CAP=1"),
        ):
            conf.tbl = tbl
            self.assertEqual(agent.whereQuery(query), expected)

    def test_order_by_suffix_preserved(self):
        set_dbms(DBMS.MYSQL)
        conf.dumpWhere = "id>10"
        conf.tbl = None
        conf.dumpWhere = "id>1 ORDER BY id"
        for paging in ("", " LIMIT 1,1", " OFFSET 1 LIMIT 1", " LIMIT 1 OFFSET 1", " OFFSET 1 ROWS FETCH FIRST 1 ROWS ONLY", " ROWS 2 TO 2"):
            self.assertEqual(agent.whereQuery("SELECT a FROM t ORDER BY a%s" % paging), "SELECT a FROM t WHERE id>1 ORDER BY id%s" % paging)
        conf.dumpWhere = "id=1 OR name=' LIMIT ' LIMIT 5"
        self.assertEqual(agent.whereQuery("SELECT a FROM t"), "SELECT a FROM t WHERE (id=1 OR name=' LIMIT ') LIMIT 5")
        conf.dumpWhere = "id>1"
        self.assertEqual(agent.whereQuery("SELECT SKIP 1 LIMIT 1 a FROM t ORDER BY a"), "SELECT SKIP 1 LIMIT 1 a FROM t WHERE id>1 ORDER BY a")
        conf.dumpWhere = "id>10"

        out = agent.whereQuery("SELECT a FROM t ORDER BY a")
        # the genuine trailing ORDER BY is kept after the spliced WHERE
        self.assertIn("WHERE id>10", out, msg=out)
        # the ORDER BY must survive *after* the spliced WHERE clause; the
        # substring check alone could pass even if the suffix were dropped.
        self.assertTrue(out.rstrip().endswith("ORDER BY a"), msg=out)


class TestGetComment(unittest.TestCase):
    def test_present(self):
        from lib.core.datatype import AttribDict
        self.assertEqual(agent.getComment(AttribDict({"comment": "-- x"})), "-- x")

    def test_absent_returns_empty(self):
        from lib.core.datatype import AttribDict
        self.assertEqual(agent.getComment(AttribDict()), "")


class TestConcatQueryUnpack(DbmsStateMixin, unittest.TestCase):
    def test_unpack_false_returns_input_unchanged(self):
        set_dbms(DBMS.MYSQL)
        self.assertEqual(agent.concatQuery("SELECT a FROM t", unpack=False),
                         "SELECT a FROM t")

    def test_pgsql_unpack_uses_pipe_concat(self):
        set_dbms(DBMS.PGSQL)
        out = agent.concatQuery("SELECT usename FROM pg_shadow")
        self.assertIn("||", out, msg=out)
        self.assertIn(kb.chars.start, out, msg=out)
        self.assertIn(kb.chars.stop, out, msg=out)


class TestCleanupPayloadOrigValue(DbmsStateMixin, unittest.TestCase):
    def test_origvalue_digit_inlined(self):
        out = agent.cleanupPayload("x=[ORIGVALUE]", origValue="42")
        self.assertEqual(out, "x=42")

    def test_origvalue_nondigit_quoted(self):
        out = agent.cleanupPayload("x=[ORIGVALUE]", origValue="abc")
        self.assertIn("'abc'", out, msg=out)

    def test_original_marker_raw_substitution(self):
        out = agent.cleanupPayload("p=[ORIGINAL]", origValue="raw")
        self.assertEqual(out, "p=raw")

    def test_origvalue_identifier_raw_for_group_order_by(self):
        self.assertEqual(agent.cleanupPayload("[ORIGVALUE]", origValue="p.name", clause=[2, 3]), "p.name")
        self.assertIn("'p.name'", agent.cleanupPayload("[ORIGVALUE]", origValue="p.name", clause=[1, 2, 3]))

    def test_random_numbers_are_different(self):
        # Note: otherwise, each condition could be TRUE (e.g. [RANDNUM]=(... ELSE (SELECT [RANDNUM1] UNION SELECT [RANDNUM2]) END) on SQLite)
        from lib.core import agent as module

        numbers = iter((2458, 2458, 2459, 2458, 2460))
        saved, module.randomInt = (module.randomInt, conf.string), lambda *args: next(numbers)
        conf.string = "9"
        try:
            values = agent.cleanupPayload("[RANDNUM] [RANDNUM1] [RANDNUM]").split()
            self.assertEqual(values[0], values[2])
            self.assertEqual(set(values), set(("2458", "2460")))
        finally:
            module.randomInt, conf.string = saved

    def test_random_values_avoid_string_marker(self):
        # a reflected [RANDNUM] (e.g. quoted back in a DBMS error message) containing the --string
        # marker would fake a True response (e.g. --string=98 vs. 8988)
        saved = conf.string
        conf.string = "9"
        try:
            for _ in range(200):
                self.assertNotIn("9", agent.cleanupPayload("[RANDNUM] [RANDNUM1]"))
        finally:
            conf.string = saved

    def test_space_replace_marker(self):
        out = agent.cleanupPayload("a[SPACE_REPLACE]b")
        self.assertEqual(out, "a%sb" % kb.chars.space)

    def test_non_string_returns_none(self):
        self.assertIsNone(agent.cleanupPayload(None))


class TestAdjustLateValues(DbmsStateMixin, unittest.TestCase):
    def test_sleeptime_replaced_with_timesec(self):
        out = agent.adjustLateValues("SLEEP(%s)" % SLEEP_TIME_MARKER)
        self.assertEqual(out, "SLEEP(%s)" % conf.timeSec)
        self.assertNotIn(SLEEP_TIME_MARKER, out)

    def test_randnum_marker_substituted(self):
        out = agent.adjustLateValues("v=[RANDNUM]")
        self.assertNotIn("[RANDNUM]", out)
        self.assertTrue(out.split("=")[1].isdigit(), msg=out)

    def test_bounded_base64_marker_encoded(self):
        payload = "%sAB%s" % (BOUNDED_BASE64_MARKER, BOUNDED_BASE64_MARKER)
        out = agent.adjustLateValues(payload)
        # the marked region is base64-encoded and the markers are consumed
        self.assertNotIn(BOUNDED_BASE64_MARKER, out)
        self.assertEqual(out, "QUI=")

    def test_empty_payload_passthrough(self):
        self.assertEqual(agent.adjustLateValues(""), "")


class TestGetFieldsShapes(DbmsStateMixin, unittest.TestCase):
    def test_select_top(self):
        set_dbms(DBMS.MSSQL)
        res = agent.getFields("SELECT TOP 1 name FROM sysobjects")
        self.assertIsNotNone(res[3], msg="fieldsSelectTop not matched")
        self.assertEqual(res[6], "name")

    def test_distinct(self):
        set_dbms(DBMS.MYSQL)
        res = agent.getFields("SELECT DISTINCT(name) FROM t")
        self.assertEqual(res[6], "name")

    def test_distinct_hsqldb(self):
        # HSQLDB blind queries use SELECT [LIMIT n m] DISTINCT(col); the field must be the
        # column (not the whole query), otherwise casting wraps an invalid CAST(SELECT ...).
        set_dbms(DBMS.HSQLDB)
        res = agent.getFields("SELECT LIMIT 0 1 DISTINCT(user) FROM INFORMATION_SCHEMA.SYSTEM_USERS ORDER BY user")
        self.assertEqual(res[6], "user")

    def test_function_is_single_element(self):
        set_dbms(DBMS.MYSQL)
        res = agent.getFields("SELECT COUNT(*) FROM t")
        self.assertEqual(res[5], ["COUNT(*)"])

    def test_no_from_keeps_whole_select_list(self):
        set_dbms(DBMS.MYSQL)
        res = agent.getFields("SELECT a,b,c")
        self.assertIsNone(res[0], msg="fieldsSelectFrom must be None without FROM")
        self.assertEqual(res[5], ["a", "b", "c"])


class TestPrefixSuffixArgs(DbmsStateMixin, unittest.TestCase):
    def test_prefix_with_explicit_prefix(self):
        set_dbms(DBMS.MYSQL)
        out = agent.prefixQuery("1=1", prefix="')")
        self.assertIn("')", out, msg=out)
        self.assertTrue(out.endswith("1=1"), msg=out)

    def test_pre_where_prefix(self):
        # random string has to stay a string (Note: DBMS is either not known during the detection or its strings are not being escaped)
        prefix = "'||(SELECT '[RANDSTR]' WHERE 1=1"
        try:
            for dbms in (None, "SAP HANA"):
                reset_dbms()
                if dbms:
                    set_dbms(dbms)
                self.assertTrue(re.search(r"\A'\|\|\(SELECT '\w+' WHERE 1=1 AND 2=2\Z", agent.prefixQuery("AND 2=2", prefix=prefix)), dbms)
        finally:
            reset_dbms()

    def test_prefix_group_by_clause_uses_prefix_verbatim(self):
        set_dbms(DBMS.MYSQL)
        # clause == [2] (GROUP BY / ORDER BY) => no trailing space added
        out = agent.prefixQuery("1=1", prefix="X", clause=[2])
        self.assertEqual(out, "X1=1")

        # used technique can be of a different kind (e.g. id=surname UNION ALL SELECT...) than the one setting the clause
        out = agent.prefixQuery("UNION ALL SELECT 1", prefix="", clause=[2])
        self.assertEqual(out, " UNION ALL SELECT 1")

    def test_suffix_appends_comment(self):
        set_dbms(DBMS.MYSQL)
        out = agent.suffixQuery("1=1", comment="-- -")
        self.assertTrue(out.startswith("1=1"), msg=out)
        self.assertIn("-", out)

    def test_suffix_appends_suffix_no_comment(self):
        set_dbms(DBMS.MYSQL)
        out = agent.suffixQuery("1=1", suffix="')")
        self.assertIn("')", out, msg=out)

    def test_suffix_maxdb_balanced_quotes(self):
        # "Invalid end of SQL statement" because of the (application's) trailing quote being left inside of the comment
        set_dbms(DBMS.MAXDB)
        self.assertTrue(agent.suffixQuery("' UNION ALL SELECT NULL FROM DUAL", comment="-- abcd").endswith("-- abcd'"))
        self.assertTrue(agent.suffixQuery(" UNION ALL SELECT 'a' FROM DUAL", comment="-- abcd").endswith("-- abcd"))
        set_dbms(DBMS.ORACLE)
        self.assertTrue(agent.suffixQuery("' UNION ALL SELECT NULL FROM DUAL", comment="-- abcd").endswith("-- abcd"))


class TestNullAndCastFieldNoCast(DbmsStateMixin, unittest.TestCase):
    def setUp(self):
        DbmsStateMixin.setUp(self)
        self._noCast = conf.noCast

    def tearDown(self):
        conf.noCast = self._noCast
        DbmsStateMixin.tearDown(self)

    def test_nocast_returns_field_unchanged(self):
        set_dbms(DBMS.MYSQL)
        conf.noCast = True
        self.assertEqual(agent.nullAndCastField("colname"), "colname")

    def test_mssql_hex_not_trimmed(self):
        saved = kb.dbmsVersion
        set_dbms(DBMS.MSSQL)
        try:
            for version, expected in ((["2005"], "fn_varbintohexstr(CAST(img AS VARBINARY(8000)))"), (["2022"], "CONVERT(NVARCHAR(MAX),CAST(img AS VARBINARY(MAX)),1)"), (["Unknown"], "VARBINARY(8000)")):
                kb.dbmsVersion = version
                self.assertIn(expected, agent.hexConvertField("img"))
        finally:
            kb.dbmsVersion = saved

    def test_sqlite_binary_field_null(self):
        # HEX(NULL) is an empty string in SQLite, hence NULL would be shown as a blank value
        saved = conf.get("binaryFields"), conf.get("direct")
        set_dbms(DBMS.SQLITE)
        try:
            conf.binaryFields, conf.direct, conf.noCast = ["photo"], None, False
            connection = sqlite3.connect(":memory:")
            for value, expected in (("NULL", " "), ("X''", ""), ("X'00FF'", "00FF")):
                query = "SELECT %s FROM (SELECT %s AS photo)" % (agent.nullAndCastField("photo"), value)
                self.assertEqual(connection.execute(query).fetchone()[0], expected)
            connection.close()
            self.assertEqual(agent.hexConvertField("name"), "HEX(name)")
            conf.noCast = True      # Note: NULL would result with a loss of the whole row
            self.assertEqual(agent.hexConvertField("photo"), "HEX(photo)")
        finally:
            conf.binaryFields, conf.direct = saved

    def test_binary_field_with_hex_switch(self):
        # value is being decoded once in case of --hex, thus raw bytes have to be sent as hexadecimal text
        hexConvert, binaryFields, binaryField = conf.get("hexConvert"), conf.get("binaryFields"), kb.get("binaryField")
        set_dbms(DBMS.MYSQL)
        conf.noCast = False
        try:
            conf.hexConvert, conf.binaryFields = False, ["img"]
            self.assertEqual(agent.nullAndCastField("img"), "IFNULL(HEX(img),' ')")
            conf.hexConvert = True
            self.assertEqual(agent.nullAndCastField("img"), "HEX(IFNULL(HEX(img),' '))")
            self.assertEqual(agent.nullAndCastField("id").count("HEX("), 1)
        finally:
            conf.hexConvert, conf.binaryFields, kb.binaryField = hexConvert, binaryFields, binaryField

    def test_cast_present_when_nocast_off(self):
        set_dbms(DBMS.MYSQL)
        conf.noCast = False
        out = agent.nullAndCastField("colname")
        self.assertIn("CAST", out.upper(), msg=out)
        self.assertIn("colname", out)


# --------------------------------------------------------------------------- #
# Pure agent helpers (formerly test_core_extra.py)
# --------------------------------------------------------------------------- #

class TestAgentPure(unittest.TestCase):
    """Pure agent.py methods independent of full injection state."""

    @classmethod
    def setUpClass(cls):
        from lib.core.agent import agent
        cls.agent = agent

    def tearDown(self):
        set_dbms(None)

    def test_get_comment_present(self):
        from lib.core.datatype import AttribDict
        request = AttribDict()
        request.comment = "-- foo"
        self.assertEqual(self.agent.getComment(request), "-- foo")

    def test_get_comment_absent(self):
        from lib.core.datatype import AttribDict
        request = AttribDict()
        self.assertEqual(self.agent.getComment(request), "")

    def test_add_payload_delimiters(self):
        from lib.core.settings import PAYLOAD_DELIMITER
        value = "1 AND 1=1"
        result = self.agent.addPayloadDelimiters(value)
        self.assertEqual(result, "%s%s%s" % (PAYLOAD_DELIMITER, value, PAYLOAD_DELIMITER))
        # falsy value returned unchanged
        self.assertEqual(self.agent.addPayloadDelimiters(""), "")

    def test_remove_payload_delimiters_roundtrip(self):
        self.assertEqual(
            self.agent.removePayloadDelimiters(self.agent.addPayloadDelimiters("1 AND 1=1")),
            "1 AND 1=1",
        )

    def test_extract_payload(self):
        wrapped = "prefix" + self.agent.addPayloadDelimiters("1 AND 1=1") + "suffix"
        self.assertEqual(self.agent.extractPayload(wrapped), "1 AND 1=1")

    def test_replace_payload(self):
        wrapped = "prefix" + self.agent.addPayloadDelimiters("OLD") + "suffix"
        replaced = self.agent.replacePayload(wrapped, "NEW")
        self.assertEqual(self.agent.extractPayload(replaced), "NEW")
        # surrounding text preserved
        self.assertTrue(replaced.startswith("prefix"))
        self.assertTrue(replaced.endswith("suffix"))

    def test_simple_concatenate_mysql(self):
        set_dbms(DBMS.MYSQL)
        # MySQL concatenate query template is 'CONCAT(%s,%s)'
        self.assertEqual(self.agent.simpleConcatenate("a", "b"), "CONCAT(a,b)")

    def test_hex_convert_field_mysql(self):
        set_dbms(DBMS.MYSQL)
        # MySQL hex template is 'HEX(%s)'
        self.assertEqual(self.agent.hexConvertField("col"), "HEX(col)")

    def test_get_fields_select_from(self):
        set_dbms(DBMS.MYSQL)
        result = self.agent.getFields("SELECT a, b FROM users")
        fieldsToCastList = result[5]
        fieldsToCastStr = result[6]
        self.assertEqual(fieldsToCastStr, "a, b")
        self.assertEqual(fieldsToCastList, ["a", "b"])

    def test_get_fields_no_from(self):
        set_dbms(DBMS.MYSQL)
        # a bare SELECT without FROM -> fieldsSelectFrom is None, casts the whole select list
        result = self.agent.getFields("SELECT 1")
        fieldsSelectFrom = result[0]
        self.assertIsNone(fieldsSelectFrom)
        self.assertEqual(result[6], "1")

    def test_query_output_length(self):
        for dbms, query, expected in (
            (DBMS.MYSQL, "SELECT TOP 1 a FROM t", "CHAR_LENGTH((SELECT TOP 1 a FROM t))"),
            (DBMS.MYSQL, "SELECT MAX(a) FROM t", "CHAR_LENGTH((SELECT MAX(a) FROM t))"),
            (DBMS.MYSQL, "SELECT a FROM t", "SELECT CHAR_LENGTH(a) FROM t"),
            (DBMS.ACCESS, "SELECT TOP 1 a FROM t", "SELECT TOP 1 LEN(RTRIM(CVAR(a))) FROM t"),
        ):
            set_dbms(dbms)
            self.assertEqual(agent.forgeQueryOutputLength(query), expected)


class TestAgentWhereQuery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from lib.core.agent import agent
        cls.agent = agent

    def setUp(self):
        self._old_dumpWhere = conf.dumpWhere
        self._old_tbl = conf.tbl
        conf.tbl = None

    def tearDown(self):
        conf.dumpWhere = self._old_dumpWhere
        conf.tbl = self._old_tbl
        set_dbms(None)

    def test_no_dumpwhere_passthrough(self):
        conf.dumpWhere = None
        query = "SELECT a FROM t"
        self.assertEqual(self.agent.whereQuery(query), query)

    def test_appends_where_clause(self):
        set_dbms(DBMS.MYSQL)
        conf.dumpWhere = "id>0"
        # no existing WHERE -> appends ' WHERE id>0'
        self.assertEqual(self.agent.whereQuery("SELECT a FROM t"), "SELECT a FROM t WHERE id>0")

    def test_and_when_where_present(self):
        set_dbms(DBMS.MYSQL)
        conf.dumpWhere = "id>0"
        # existing WHERE -> appended with AND
        self.assertEqual(
            self.agent.whereQuery("SELECT a FROM t WHERE x=1"),
            "SELECT a FROM t WHERE x=1 AND id>0",
        )

    def test_splices_before_order_by(self):
        set_dbms(DBMS.MYSQL)
        conf.dumpWhere = "id>0"
        # WHERE must be spliced before the trailing ORDER BY suffix
        self.assertEqual(
            self.agent.whereQuery("SELECT a FROM t ORDER BY a"),
            "SELECT a FROM t WHERE id>0 ORDER BY a",
        )

    def test_or_condition_not_mixed_with_and(self):
        set_dbms(DBMS.MYSQL)
        conf.dumpWhere = "id=1 OR id=2"
        self.assertEqual(self.agent.whereQuery("SELECT MIN(id) FROM t WHERE id>'3'"), "SELECT MIN(id) FROM t WHERE id>'3' AND (id=1 OR id=2)")
        conf.dumpWhere = "name='a OR ORDER BY b' OR id=2 ORDER BY id"
        self.assertEqual(self.agent.whereQuery("SELECT a FROM t"), "SELECT a FROM t WHERE (name='a OR ORDER BY b' OR id=2) ORDER BY id")

    def test_backslash_kept_verbatim(self):
        conf.dumpWhere = "path='C:\\temp\\dir'"
        set_dbms(DBMS.MYSQL)
        conf.tbl = "users"
        self.assertEqual(self.agent.whereQuery("SELECT COUNT(*) FROM (SELECT * FROM users)x"), "SELECT COUNT(*) FROM (SELECT * FROM users WHERE path='C:\\temp\\dir')x")
        set_dbms(DBMS.ORACLE)
        self.assertIn("FROM t qq WHERE path='C:\\temp\\dir' ORDER BY ROWNUM) WHERE CAP=1", self.agent.whereQuery("SELECT a FROM (SELECT qq.*,ROWNUM CAP FROM t qq ORDER BY ROWNUM) WHERE CAP=1"))


class TestMixedCollations(unittest.TestCase):
    def test_mssql_dump(self):
        # "Cannot resolve collation conflict between ... in add operator"
        saved = kb.dumpTable, kb.nchar
        try:
            set_dbms("Microsoft SQL Server")
            kb.nchar = True
            for table, count in (("app.dbo.users", 2), (None, 0)):
                kb.dumpTable = table
                self.assertEqual(agent.nullCastConcatFields("name,[a b]").count("AS NVARCHAR(MAX)) COLLATE DATABASE_DEFAULT,"), count)
        finally:
            kb.dumpTable, kb.nchar = saved


class TestFieldInsideOfKeyword(unittest.TestCase):
    def test_short_names(self):
        # (e.g.) column A used to turn the "SELECT MAX(A)" into "SELECT MCHR(A)X(A)"
        self.assertEqual(agent.replaceField("SELECT MAX(A) FROM t WHERE A=1", "A", "CHR(A)"), "SELECT MAX(CHR(A)) FROM t WHERE A=1")
        self.assertEqual(agent.replaceField('SELECT "C",E FROM t', '"C",E', "x"), "SELECT x FROM t")
        self.assertEqual(agent.replaceField("SELECT a\\1 FROM t", "a", r"\1"), r"SELECT \1\1 FROM t")
        set_dbms("Oracle")
        self.assertTrue(agent.concatQuery("SELECT E FROM t").startswith("'%s'||NVL(CAST(E AS " % kb.chars.start))


class TestMaxDBQueries(unittest.TestCase):
    def test_generic_concatenation(self):
        # CONCAT() accepts only two arguments
        set_dbms("SAP MaxDB")
        for query in ("a,b", "SELECT a,b"):
            self.assertIn("CONCAT(CONCAT(CONCAT(CONCAT('%s',VALUE(CHR(a),' ')),'%s'),VALUE(CHR(b),' ')),'%s')" % (kb.chars.start, kb.chars.delimiter, kb.chars.stop), agent.concatQuery(query))

    def test_dummy_table(self):
        # table VERSIONS was used by queries, while the DUAL is being used for forging (i.e. "... FROM VERSIONS)")
        set_dbms("SAP MaxDB")
        self.assertEqual(agent.forgeCaseStatement("1=1").count(" FROM "), 1)
        self.assertTrue(agent.forgeCaseStatement("1=1").endswith(" FROM DUAL"))

    def test_output_length(self):
        # LENGTH(id) of a number is a length of its internal representation, while (e.g.) CHR((SELECT ...)) is not allowed
        set_dbms("SAP MaxDB")
        self.assertIn("LENGTH(CHR(id))", agent.forgeQueryOutputLength("SELECT id FROM users"))
        self.assertIn("LENGTH((SELECT MAX(id) FROM users))", agent.forgeQueryOutputLength("SELECT MAX(id) FROM users"))

    def test_no_cast(self):
        # there is no implicit casting (e.g. "SUBSTR((SELECT COUNT(*) FROM t),1,1)>'1'")
        set_dbms("SAP MaxDB")
        saved = conf.noCast
        try:
            conf.noCast = True
            self.assertEqual(agent.nullAndCastField("COUNT(*)"), "VALUE(CHR(COUNT(*)),' ')")
            set_dbms("MySQL")
            self.assertEqual(agent.nullAndCastField("COUNT(*)"), "COUNT(*)")
        finally:
            conf.noCast = saved

    def test_current_schema(self):
        # value inside of the concatenation is padded with spaces up to the width of the type
        for query in (queries["SAP MaxDB"].current_db.query, queries["SAP MaxDB"].current_user.query):
            self.assertIn("RTRIM(", query)

    def test_hex(self):
        # leading dot is used for recognizing the encoding, while NULL is different than an empty string
        set_dbms("SAP MaxDB")
        saved = conf.hexConvert
        try:
            conf.hexConvert = True
            self.assertEqual(agent.nullAndCastField("name"), "VALUE(HEX(CONCAT('.',CHR(name))),'20')")
        finally:
            conf.hexConvert = saved


class TestMssqlOutputLength(unittest.TestCase):
    def test_non_character_types(self):
        # "Conversion failed when converting the varchar value '.' to data type int"
        set_dbms("Microsoft SQL Server")
        self.assertIn("LEN(ISNULL(CAST(id AS NVARCHAR(MAX)),", agent.forgeQueryOutputLength("SELECT id FROM users"))


if __name__ == "__main__":
    unittest.main(verbosity=2)


def tearDownModule():
    reset_dbms()   # clear any DBMS forced via set_dbms() so it can't leak into later test modules
