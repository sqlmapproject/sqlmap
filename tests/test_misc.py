#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Assorted pure helpers: stats, set ops, value predicates, value/counter stacks,
enum helpers, DBMS alias/version checks, column prioritization.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms
bootstrap()

from lib.core import common as C
from lib.core.settings import NULL
from lib.core.enums import DBMS


class TestClosedStreams(unittest.TestCase):
    def test_closed(self):
        if os.name != "posix":
            self.skipTest("POSIX shell needed")
        for redirection in ("<&-", ">&-", "<&- >&- 2>&-"):
            process = subprocess.Popen("exec '%s' -B sqlmap.py --version %s" % (sys.executable, redirection), shell=True, cwd=C.paths.SQLMAP_ROOT_PATH, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            error = process.communicate()[1]
            self.assertEqual((process.returncode, error), (0, b""), redirection)


class TestStats(unittest.TestCase):
    def test_average(self):
        self.assertEqual(C.average([1, 2, 3, 4]), 2.5)
        self.assertEqual(C.average([5]), 5)

    def test_stdev(self):
        self.assertAlmostEqual(C.stdev([1, 2, 3, 4]), 1.2909944, places=5)
        self.assertIsNone(C.stdev([5]))   # undefined for single sample


class TestSetOps(unittest.TestCase):
    def test_intersect(self):
        self.assertEqual(C.intersect([1, 2, 3], [2, 3, 4]), [2, 3])
        self.assertEqual(C.intersect([1], [2]), [])

    def test_filterPairValues(self):
        self.assertEqual(C.filterPairValues([[1, 2], [3], [4, 5], []]), [[1, 2], [4, 5]])


class TestValuePredicates(unittest.TestCase):
    def test_isNoneValue(self):
        for v in (None, [], "", {}):
            self.assertTrue(C.isNoneValue(v), msg="isNoneValue(%r)" % (v,))

    def test_isNullValue(self):
        self.assertTrue(C.isNullValue(NULL))
        # discriminating negatives: an always-True impl must fail these
        self.assertFalse(C.isNullValue(None))
        self.assertFalse(C.isNullValue(""))
        self.assertFalse(C.isNullValue("x"))

    def test_isNumPosStrValue(self):
        for v, exp in [("5", True), ("0", False), ("-1", False), ("a", False), ("12", True)]:
            self.assertEqual(bool(C.isNumPosStrValue(v)), exp, msg="isNumPosStrValue(%r)" % v)

    def test_firstNotNone(self):
        self.assertEqual(C.firstNotNone(None, None, 5, 6), 5)
        self.assertIsNone(C.firstNotNone(None, None))


class TestValueStackAndCounters(unittest.TestCase):
    def test_push_pop(self):
        C.pushValue(7)
        C.pushValue("x")
        self.assertEqual(C.popValue(), "x")
        self.assertEqual(C.popValue(), 7)

    def test_counters(self):
        C.resetCounter("UNITTEST")
        C.incrementCounter("UNITTEST")
        C.incrementCounter("UNITTEST")
        self.assertEqual(C.getCounter("UNITTEST"), 2)


class TestEnumAndDbmsHelpers(unittest.TestCase):
    def test_aliasToDbmsEnum(self):
        self.assertEqual(C.aliasToDbmsEnum("mysql"), DBMS.MYSQL)
        self.assertEqual(C.aliasToDbmsEnum("postgres"), DBMS.PGSQL)

    def test_getPublicTypeMembers(self):
        members = list(C.getPublicTypeMembers(DBMS, onlyValues=True))
        # goal is correct EXTRACTION, not a magic count: real members present, no private/dunder leak
        self.assertIn(DBMS.MYSQL, members)
        self.assertIn(DBMS.MSSQL, members)
        self.assertIn(DBMS.ORACLE, members)
        self.assertFalse(any(str(m).startswith("_") for m in members), msg="leaked private member: %r" % members)

    def test_isDBMSVersionAtLeast(self):
        set_dbms(DBMS.MYSQL)
        C.Backend.setVersion("5.7")
        self.assertTrue(C.isDBMSVersionAtLeast("5.0"))
        self.assertFalse(C.isDBMSVersionAtLeast("8.0"))


class TestColumnPriority(unittest.TestCase):
    def test_prioritySortColumns(self):
        # assert the FULL ordering, not just the first element (id-like floats to front,
        # rest keep their relative order)
        self.assertEqual(C.prioritySortColumns(["data", "id", "name"]), ["id", "data", "name"])

    def test_prioritySortColumns_empty(self):
        self.assertEqual(C.prioritySortColumns([]), [])


class TestDirectStatements(unittest.TestCase):
    def test_statement_is_never_resumed(self):
        # e.g. the same command run twice inside of --os-shell (with -d)
        import lib.request.direct as dmod
        import lib.request.inject as inject
        from lib.core.data import conf

        class Connector(object):
            count = 0

            def select(self, query):
                self.count += 1
                return [(u"run %d" % self.count,)]

        session = {}
        saved = (dmod.hashDBRetrieve, dmod.hashDBWrite, conf.get("dbmsConnector"), conf.get("direct"))
        dmod.hashDBRetrieve = lambda key, *args: session.get(key)
        dmod.hashDBWrite = lambda key, value, *args: session.__setitem__(key, value)
        conf.dbmsConnector, conf.direct = Connector(), "mysql://root@127.0.0.1:3306/test"

        try:
            self.assertEqual([inject.goStacked("SELECT sys_eval(0x64617465)") for _ in range(2)], [["run 1"], ["run 2"]])
            self.assertEqual([inject.getValue("SELECT 1") for _ in range(2)], [["run 3"], ["run 3"]])
        finally:
            dmod.hashDBRetrieve, dmod.hashDBWrite, conf.dbmsConnector, conf.direct = saved

    def test_hung_query_is_cancelled(self):
        # closing of the connection waits for the running query in (e.g.) psycopg2, hence it has to be stopped first
        import threading
        import lib.request.direct as dmod
        from lib.core.data import conf
        from plugins.generic.connector import Connector as GenericConnector

        calls, stopped = [], threading.Event()

        class Connection(object):
            def cancel(self):
                calls.append("cancel")
                stopped.set()

            def close(self):
                calls.append("close")

        class Connector(GenericConnector):
            def connect(self):
                calls.append("connect")

            def select(self, query):
                stopped.wait(10)

        saved = (dmod.hashDBRetrieve, dmod.hashDBWrite, conf.get("dbmsConnector"), conf.get("timeout"))
        dmod.hashDBRetrieve = dmod.hashDBWrite = lambda *args: None
        conf.dbmsConnector, conf.timeout = Connector(), 0.1
        conf.dbmsConnector.connector = Connection()

        try:
            self.assertIsNone(dmod.direct("SELECT 1"))
            self.assertEqual(calls, ["cancel", "close", "connect"])
        finally:
            stopped.set()
            dmod.hashDBRetrieve, dmod.hashDBWrite, conf.dbmsConnector, conf.timeout = saved

    def test_null_values_while_dumping(self):
        # has to be distinguishable from a string 'NULL' (e.g. in case of --dump-format=JSONL)
        import lib.request.direct as dmod
        import lib.request.inject as inject
        from lib.core.data import conf

        class Connector(object):
            def select(self, query):
                return [(None,), (u"NULL",)] if "SELECT a FROM" in query else [(u"1", None), (u"2", u"NULL")]

        saved = (dmod.hashDBRetrieve, dmod.hashDBWrite, conf.get("dbmsConnector"), conf.get("direct"))
        dmod.hashDBRetrieve = dmod.hashDBWrite = lambda *args: None
        conf.dbmsConnector, conf.direct = Connector(), "mysql://root@127.0.0.1:3306/test"

        try:
            self.assertEqual([list(_) for _ in inject.getValue("SELECT a,b FROM c", dump=True)], [["1", " "], ["2", "NULL"]])
            self.assertEqual(inject.getValue("SELECT a FROM c", dump=True), [" ", "NULL"])
            self.assertEqual([list(_) for _ in inject.getValue("SELECT a,b FROM c")], [["1", "NULL"], ["2", "NULL"]])
        finally:
            dmod.hashDBRetrieve, dmod.hashDBWrite, conf.dbmsConnector, conf.direct = saved

    def test_mssql_binary_values(self):
        # zero bytes must not be lost (e.g. 0x4100 is not the same as 0x41)
        import lib.request.direct as dmod
        import lib.request.inject as inject
        from lib.core.data import conf, kb
        from _testutils import set_dbms

        class Connector(object):
            def select(self, query):
                return [(u"1", u"0x4100"), (u"2", u"0x00FF")]

        saved = (dmod.hashDBRetrieve, dmod.hashDBWrite, conf.get("dbmsConnector"), conf.get("direct"), conf.get("binaryFields"), kb.forcedDbms)
        dmod.hashDBRetrieve = dmod.hashDBWrite = lambda *args: None
        conf.dbmsConnector, conf.direct, conf.binaryFields = Connector(), "mssql://sa@127.0.0.1:1433/test", ["b"]

        try:
            set_dbms("Microsoft SQL Server")
            self.assertEqual([list(_) for _ in inject.getValue("SELECT a,b FROM c", dump=True)], [["1", "4100"], ["2", "00FF"]])
        finally:
            dmod.hashDBRetrieve, dmod.hashDBWrite, conf.dbmsConnector, conf.direct, conf.binaryFields, kb.forcedDbms = saved


class TestArrayHelpers(unittest.TestCase):
    def test_unArrayizeValue(self):
        self.assertEqual(C.unArrayizeValue([5]), 5)        # single-element list -> the element
        self.assertEqual(C.unArrayizeValue([1, 2]), 1)     # multi -> first
        self.assertEqual(C.unArrayizeValue(7), 7)          # scalar -> unchanged
        self.assertIsNone(C.unArrayizeValue([]))           # empty -> None

    def test_arrayizeValue(self):
        self.assertEqual(C.arrayizeValue(5), [5])          # scalar -> wrapped
        self.assertEqual(C.arrayizeValue([5]), [5])        # list -> unchanged

    def test_roundtrip_scalar(self):
        for v in (0, 1, "x", "value"):
            self.assertEqual(C.unArrayizeValue(C.arrayizeValue(v)), v)


class TestBrokenPipe(unittest.TestCase):
    def test_exit_code(self):
        # failed run has to be recognizable by scripts
        home = tempfile.mkdtemp()
        env = dict(os.environ, HOME=home, XDG_DATA_HOME=home, LOCALAPPDATA=home)
        try:
            for arguments in (["--retries=0"], ["--sql-file=nonexisting"], ["-p", "nonexisting"]):
                process = subprocess.Popen([sys.executable, "-B", "sqlmap.py", "-u", "http://127.0.0.1:1/?id=1", "--batch"] + arguments, cwd=C.paths.SQLMAP_ROOT_PATH, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                output = process.communicate(b"")[0]
                self.assertEqual(process.returncode, 1, output)
        finally:
            shutil.rmtree(home, ignore_errors=True)

    def test_help(self):
        process = subprocess.Popen([sys.executable, "-B", "sqlmap.py", "-hh"], cwd=C.paths.SQLMAP_ROOT_PATH, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        process.stdout.close()      # e.g. '| head'
        error = process.stderr.read()
        process.stderr.close()
        process.wait()
        self.assertEqual(error, b"")


class TestHomePath(unittest.TestCase):
    def test_xdg_data_home(self):
        if os.name != "posix":
            self.skipTest("XDG directories are not used")
        savedPaths, savedEnv = dict(C.paths), dict((_, os.environ.get(_)) for _ in ("HOME", "XDG_DATA_HOME"))
        try:
            os.environ["HOME"] = "/nonexistent"
            for value, expected in (("/xdg", "/xdg/sqlmap"), ("", "/nonexistent/.local/share/sqlmap"), ("relative", "/nonexistent/.local/share/sqlmap")):
                os.environ["XDG_DATA_HOME"] = value
                C.setPaths(C.paths.SQLMAP_ROOT_PATH)
                self.assertEqual(C.paths.SQLMAP_HOME_PATH, expected)
        finally:
            C.paths.clear()
            C.paths.update(savedPaths)
            for _ in savedEnv:
                if savedEnv[_] is None:
                    os.environ.pop(_, None)
                else:
                    os.environ[_] = savedEnv[_]


if __name__ == "__main__":
    unittest.main(verbosity=2)


def tearDownModule():
    reset_dbms()   # clear any DBMS forced via set_dbms() so it can't leak into later test modules
