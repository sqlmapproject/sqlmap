#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Identifier quoting per DBMS dialect, CSV value escaping, and dump value
replacement markers.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms
bootstrap()

from lib.core.common import foldIdentificatorCase, safeSQLIdentificatorNaming, unsafeSQLIdentificatorNaming, safeCSValue
from lib.core.enums import DBMS
from lib.core.settings import UPPER_CASE_DBMSES


class TestIdentifierQuoting(unittest.TestCase):
    # special-char identifier -> the per-dialect quoting wrapper
    WRAP = {
        DBMS.MYSQL:  "`weird name`",
        DBMS.MSSQL:  "[weird name]",
        DBMS.PGSQL:  '"weird name"',
        DBMS.ORACLE: '"weird name"',
    }

    def test_special_identifier_quoting(self):
        for dbms, wrapped in self.WRAP.items():
            set_dbms(dbms)
            self.assertEqual(safeSQLIdentificatorNaming("weird name"), wrapped, msg=str(dbms))

    def test_simple_identifier_roundtrip(self):
        # plain identifier needs no quoting; round-trips identically on case-preserving dialects
        for dbms in (DBMS.MYSQL, DBMS.MSSQL, DBMS.PGSQL):
            set_dbms(dbms)
            for ident in ("users", "password", "tbl1"):
                self.assertEqual(safeSQLIdentificatorNaming(ident), ident, msg="%s %r" % (dbms, ident))
                self.assertEqual(unsafeSQLIdentificatorNaming(safeSQLIdentificatorNaming(ident)), ident)

    def test_mssql_default_schema(self):
        # table name containing (sub)string 'dbo' still has to be prefixed with the default schema
        set_dbms(DBMS.MSSQL)
        for name, expected in (("users", "dbo.users"), ("handbook", "dbo.handbook"), ("dbo_log", "dbo.dbo_log"), ("dbo.users", "dbo.users"), ("[dbo].users", "dbo.users"), ("sales.handbook", "sales.handbook"), ("order details", "dbo.[order details]"), ("dbo.order details", "dbo.[order details]")):
            self.assertEqual(safeSQLIdentificatorNaming(name, True), expected)
            self.assertEqual(safeSQLIdentificatorNaming(expected, True), expected)

    def test_mssql_schema_qualified_quoting(self):
        # table names are being enumerated together with the schema (e.g. dbo.order)
        for dbms in (DBMS.MSSQL, DBMS.SYBASE):
            set_dbms(dbms)
            for name, expected in (("dbo.order", "dbo.[order]"), ("dbo.2fast", "dbo.[2fast]"), ("dbo.foo.bar", "dbo.[foo.bar]"), ("sales.User", "sales.[User]"), ("my-schema.users", "[my-schema].users"), ("order", "dbo.[order]"), ("master..sysdatabases", "master..sysdatabases"), ("INFORMATION_SCHEMA.TABLES", "INFORMATION_SCHEMA.[TABLES]")):
                self.assertEqual(safeSQLIdentificatorNaming(name, True), expected)
                self.assertEqual(safeSQLIdentificatorNaming(expected, True), expected)
            self.assertEqual(unsafeSQLIdentificatorNaming("dbo.[order]"), "order")
            self.assertEqual(unsafeSQLIdentificatorNaming("sales.[User]"), "sales.User")

    def test_mixed_case_quoting(self):
        # unquoted names are being folded to lowercase, hence (e.g.) PostgreSQL table "OrderItem" is otherwise unreachable
        for dbms in (DBMS.PGSQL, DBMS.MONETDB, DBMS.CRATEDB):
            set_dbms(dbms)
            self.assertEqual(safeSQLIdentificatorNaming("OrderItem", True), '"OrderItem"')
            self.assertEqual(safeSQLIdentificatorNaming('"OrderItem"', True), '"OrderItem"')
            self.assertEqual(unsafeSQLIdentificatorNaming('"OrderItem"'), "OrderItem")
            self.assertEqual(safeSQLIdentificatorNaming("order_item", True), "order_item")
        set_dbms(DBMS.MYSQL)
        self.assertEqual(safeSQLIdentificatorNaming("OrderItem", True), "OrderItem")

    def test_upper_case_dbmses(self):
        # unquoted names are being folded to uppercase, hence (e.g.) Oracle table "OrderItem" is otherwise unreachable
        for dbms in UPPER_CASE_DBMSES:
            set_dbms(dbms)
            for name in ("OrderItem", "users", "weird name"):
                for isTable in (False, True):
                    self.assertEqual(safeSQLIdentificatorNaming(name, isTable), '"%s"' % name, msg=dbms)
                    self.assertEqual(safeSQLIdentificatorNaming('"%s"' % name, isTable), '"%s"' % name, msg=dbms)
                self.assertEqual(unsafeSQLIdentificatorNaming('"%s"' % name), name, msg=dbms)
            self.assertEqual(safeSQLIdentificatorNaming("ORDER_ITEM", True), "ORDER_ITEM", msg=dbms)
            self.assertEqual(safeSQLIdentificatorNaming("Oracle_masterdb"), "Oracle_masterdb", msg=dbms)

    def test_fold_identificator_case(self):
        # names provided by user in any letter case still have to work
        for dbms in UPPER_CASE_DBMSES:
            set_dbms(dbms)
            self.assertEqual(foldIdentificatorCase('users,"OrderItem",Logs'), 'USERS,"OrderItem",LOGS', msg=dbms)
            self.assertEqual(safeSQLIdentificatorNaming(foldIdentificatorCase("users"), True), "USERS", msg=dbms)
        for dbms in (DBMS.MYSQL, DBMS.PGSQL, DBMS.MSSQL, DBMS.SQLITE):
            set_dbms(dbms)
            self.assertEqual(foldIdentificatorCase("users,Logs"), "users,Logs", msg=dbms)
        self.assertIsNone(foldIdentificatorCase(None))

    def test_unsafe_strips_quotes(self):
        for dbms in (DBMS.MYSQL, DBMS.MSSQL, DBMS.PGSQL):
            set_dbms(dbms)
            self.assertEqual(unsafeSQLIdentificatorNaming(safeSQLIdentificatorNaming("weird name")), "weird name")


class TestSafeCSValue(unittest.TestCase):
    CASES = [
        ("foobar",   "foobar"),       # plain -> unchanged
        ("foo,bar",  '"foo,bar"'),    # contains delimiter -> quoted
        ('he"y',     '"he""y"'),      # contains quote -> doubled + wrapped
        ("a\nb",     '"a\nb"'),       # contains newline -> quoted
        ('"a","b"',  '"""a"",""b"""'),  # value that begins+ends with a quote must STILL be escaped
        ('"',        '""""'),           # lone quote -> doubled + wrapped
    ]

    def test_table(self):
        for inp, expected in self.CASES:
            self.assertEqual(safeCSValue(inp), expected, msg="safeCSValue(%r)" % inp)

    def test_csv_roundtrip(self):
        # the real invariant: a dumped cell must come back as exactly ONE field with its original
        # content (a value that begins+ends with '"' must not be emitted verbatim - that splits it)
        import csv
        for value in ("foobar", "foo,bar", 'he"y', '"a","b"', '"', 'a"b"c'):
            line = safeCSValue(value)
            fields = next(csv.reader([line]))   # csv.reader accepts any iterable of text lines (py2+py3)
            self.assertEqual(fields, [value], msg="round-trip failed for %r -> %r" % (value, line))


# (DUMP_REPLACEMENTS markers are covered in test_dicts.py - not duplicated here)


if __name__ == "__main__":
    unittest.main(verbosity=2)


def tearDownModule():
    reset_dbms()   # clear any DBMS forced via set_dbms() so it can't leak into later test modules
