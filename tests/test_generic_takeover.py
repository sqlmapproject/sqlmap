#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Unit tests for the generic plugin mixins covering:

  * plugins/generic/custom.py   - sqlQuery SELECT/non-query/stacked branches, the
    MSSQL FROM rewrite, METADB suffix stripping, SqlmapNoneDataException handling,
    and sqlFile.
  * plugins/generic/misc.py     - getRemoteTempPath (posix / windows-direct / MSSQL
    ErrorLog), getVersionFromBanner, delRemoteFile, createSupportTbl, likeOrExact.
  * plugins/generic/takeover.py - the PURE helpers only: Takeover.__init__ table
    naming and the regRead/regAdd/regDel/osBof/osSmb control flow with the process/
    network collaborators stubbed out (no metasploit/icmpsh/UDF spawning).

The injection layer (lib.request.inject.{getValue,goStacked}) is patched per
module, conf.direct=True selects the simple inband branches, conf.batch=True keeps
prompts non-interactive, and conf.dumper is a recording stub. Every test restores
all touched conf.* / kb.* / patched module attributes in tearDown so nothing leaks.
"""

import io
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms

bootstrap()

from lib.core.common import Backend
from lib.core.convert import encodeHex
from lib.core.data import conf, kb
from lib.core.enums import OS
from lib.core.settings import NULL

import plugins.generic.entries as emod
import plugins.generic.custom as cmod
import plugins.generic.misc as mmod
import plugins.generic.takeover as tmod
import lib.core.common as common
from plugins.generic.custom import Custom
from plugins.generic.misc import Miscellaneous


class _RecordingDumper(object):
    """Recording stand-in for conf.dumper (no printing / file writing)."""

    def __init__(self):
        self.tableValues = []
        self.sqlQueries = []

    def dbTableValues(self, tableValues):
        self.tableValues.append(tableValues)

    def sqlQuery(self, query, queryRes):
        self.sqlQueries.append((query, queryRes))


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
        conf.dumper = _RecordingDumper()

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


# --------------------------------------------------------------------------- #
# custom.py
# --------------------------------------------------------------------------- #


class TestCustomSqlQuery(_GenericBase):
    def test_select_joins_listlike_rows(self):
        set_dbms("MySQL")
        c = Custom()
        cmod.inject.getValue = lambda query, **k: [["1", "alice"], ["2", "bob"]]
        out = c.sqlQuery("SELECT id, name FROM users;")
        # SELECT + list-like rows => each row's columns joined (comma) into one scalar string,
        # order and every column preserved (a dropped column or wrong separator must fail here)
        self.assertEqual(out, ["1,alice", "2,bob"])

    def test_select_scalar_passthrough(self):
        set_dbms("MySQL")
        c = Custom()
        captured = {}

        def gv(query, **k):
            captured["query"] = query
            captured["fromUser"] = k.get("fromUser")
            return "42"

        cmod.inject.getValue = gv
        out = c.sqlQuery("SELECT COUNT(*) FROM users")
        self.assertEqual(out, "42")
        self.assertTrue(captured["fromUser"])

    def test_null_marker(self):
        set_dbms("MySQL")
        for output, expected in (([["5", " "], ["6", ""]], ["5,NULL", "6,"]), (["luther", " "], ["luther", "NULL"]), (" ", "NULL"), ("a b", "a b")):
            cmod.inject.getValue = lambda query, **k: output
            self.assertEqual(Custom().sqlQuery("SELECT id, name FROM users"), expected)

    def test_metadb_suffix_stripped(self):
        from lib.core.settings import METADB_SUFFIX
        set_dbms("MySQL")
        c = Custom()
        captured = {}

        def gv(query, **k):
            captured["query"] = query
            return "x"

        cmod.inject.getValue = gv
        c.sqlQuery("SELECT * FROM foo%s.bar" % METADB_SUFFIX)
        # the METADB-suffixed schema qualifier is stripped before injection
        self.assertNotIn(METADB_SUFFIX, captured["query"])

    def test_mssql_from_dbo_rewrite(self):
        set_dbms("Microsoft SQL Server")
        c = Custom()
        captured = {}

        def gv(query, **k):
            captured["query"] = query
            return "x"

        cmod.inject.getValue = gv
        c.sqlQuery("SELECT * FROM mydb.users")
        # single-dot FROM target gets the .dbo. schema spliced in for MSSQL
        self.assertIn("mydb.dbo.users", captured["query"])

    def test_nonquery_without_stacking_warns_none(self):
        set_dbms("MySQL")
        conf.direct = False
        kb.injection.data = {}        # no stacking technique available
        c = Custom()
        cmod.inject.getValue = lambda *a, **k: self.fail("must not run a query")
        out = c.sqlQuery("DELETE FROM users")
        self.assertIsNone(out)

    def test_nonquery_stacked_returns_null(self):
        set_dbms("MySQL")
        conf.direct = True            # direct => stacked execution allowed
        c = Custom()
        calls = {}

        def go(query, *a, **k):
            calls["query"] = query

        cmod.inject.goStacked = go
        out = c.sqlQuery("DROP TABLE users")
        self.assertEqual(out, NULL)
        self.assertIn("DROP TABLE users", calls["query"])

    def test_nonedata_exception_handled(self):
        from lib.core.exception import SqlmapNoneDataException
        set_dbms("MySQL")
        c = Custom()

        def boom(*a, **k):
            raise SqlmapNoneDataException("no data")

        cmod.inject.getValue = boom
        # exception is swallowed and logged; output stays None
        self.assertIsNone(c.sqlQuery("SELECT 1"))

    def test_unescaped_retry(self):
        set_dbms("PostgreSQL")
        conf.direct = False
        cmod.inject.getValue = lambda query, **k: ["1"] if conf.noEscape else None      # e.g. operator does not exist: timestamp > text
        self.assertEqual(Custom().sqlQuery("SELECT id FROM t WHERE created>'2026-01-01'"), ["1"])
        self.assertFalse(conf.noEscape)
        self.assertIsNone(Custom().sqlQuery("SELECT id FROM t"))

    def test_unordered_retry(self):
        # columns of some types can't be used for ordering, while the same query must not be run twice
        set_dbms("Microsoft SQL Server")
        conf.direct, conf.db, conf.tbl = False, "shop", "users"
        queries = []

        def getValue(query, output, **kwargs):
            queries.append(query)
            return output if " ORDER BY 1,2)" not in query else None

        for output, count in ((["1"], 2), (None, 2)):
            del queries[:]
            cmod.inject.getValue = lambda query, **kwargs: getValue(query, output)
            self.assertEqual(Custom().sqlQuery("SELECT a,b FROM shop.dbo.t"), output)
            self.assertEqual(len(queries), count, queries)
            self.assertEqual(len(set(queries)), len(queries))
            self.assertEqual((conf.db, conf.tbl), ("shop", "users"))

        del queries[:]
        cmod.inject.getValue = lambda query, **kwargs: queries.append(query) or ["1"]
        self.assertEqual(Custom().sqlQuery("SELECT a,b FROM shop.dbo.t"), ["1"])
        self.assertEqual(len(queries), 1, queries)

        del queries[:]
        cmod.inject.getValue = lambda query, **kwargs: queries.append(query)
        self.assertEqual(Custom().sqlQuery("SELECT a FROM shop.dbo.t"), None)
        self.assertEqual(len(queries), 1, queries)

    def test_failed_rows(self):
        set_dbms("MySQL")
        conf.direct = False
        cmod.inject.getValue = lambda query, **k: [None, None]      # e.g. unknown column in case of error-based technique
        self.assertIsNone(Custom().sqlQuery("SELECT nosuch FROM users"))
        messages = []
        original, cmod.logger.warning = cmod.logger.warning, messages.append
        try:
            for output, expected in ((["", ""], 1), ([["", ""], ["", ""]], 1), (["", " "], 0), (["", "a"], 0)):
                del messages[:]
                cmod.inject.getValue = lambda query, **k: list(output)
                Custom().sqlQuery("SELECT nosuch FROM users")
                self.assertEqual(len([_ for _ in messages if "blank" in _]), expected, output)
        finally:
            cmod.logger.warning = original
        cmod.inject.getValue = lambda query, **k: [None, "a"]
        self.assertEqual(Custom().sqlQuery("SELECT name FROM users"), [None, "a"])


class TestCustomSqlShell(_GenericBase):
    def _runSqlShell(self, lines, getValue):
        def _input(prompt):
            if not lines:
                raise EOFError
            return lines.pop(0)

        original = cmod._input, cmod.autoCompletion
        cmod._input, cmod.autoCompletion = _input, lambda *a: None
        cmod.inject.getValue = getValue

        try:
            set_dbms("MySQL")
            Custom().sqlShell()
        finally:
            cmod._input, cmod.autoCompletion = original
        return [query for query, output in conf.dumper.sqlQueries]

    def test_statements(self):
        self.assertEqual(self._runSqlShell(["select 1; select 'a;b'", "", "q", "select 2"], lambda query, **k: "x"), ["select 1", "select 'a;b'"])

    def test_interruption(self):
        from lib.core.exception import SqlmapConnectionException

        def getValue(query, **k):
            if "sleep" in query:
                raise KeyboardInterrupt
            elif "down" in query:
                raise SqlmapConnectionException("connection refused")
            return "x"

        self.assertEqual(self._runSqlShell(["select sleep(9)", "select down", "select 1"], getValue), ["select 1"])


class TestCustomSqlFile(_GenericBase):
    def test_sqlfile_glued_select(self):
        self.assertEqual(self._runSqlFile(u"select*from a\nselect(2)\n"), ["select*from a", "select(2)"])

    def test_sqlfile_quote_inside_comment(self):
        self.assertEqual(self._runSqlFile(u"SELECT 1 -- don't\n;\nSELECT 2;\n"), ["SELECT 1", "SELECT 2"])

    def _runSqlFile(self, content, suffix=".sql", dbms="MySQL"):
        handle, filename = tempfile.mkstemp(suffix=suffix)
        os.close(handle)
        self.addCleanup(os.unlink, filename)
        with io.open(filename, "w", encoding="utf-8", newline="") as f:
            f.write(content)

        set_dbms(dbms)
        cmod.inject.getValue = lambda query, **k: "r"
        conf.sqlFile = filename
        Custom().sqlFile()
        return [query for query, output in conf.dumper.sqlQueries]

    def test_sqlfile_select_snippets(self):
        self.assertEqual(self._runSqlFile(u"SELECT 1; SELECT 2;\n"), ["SELECT 1", "SELECT 2"])

    def test_sqlfile_nonselect_snippet(self):
        cmod.inject.goStacked = lambda *a, **k: None
        self.assertEqual(self._runSqlFile(u"DROP TABLE x"), ["DROP TABLE x"])

    def test_sqlfile_direct_multiple_statements(self):
        cmod.inject.goStacked = lambda *a, **k: None
        conf.direct = True
        content = u"BEGIN TRANSACTION;\nINSERT INTO a VALUES('x;y');\nCREATE TRIGGER t AFTER INSERT ON a BEGIN DELETE FROM b; DELETE FROM c; END;\nCOMMIT;\nSELECT 1;"
        self.assertEqual(self._runSqlFile(content), [content])
        conf.dumper.sqlQueries = []
        self.assertEqual(self._runSqlFile(content, dbms="SQLite"), ["INSERT INTO a VALUES('x;y')", "CREATE TRIGGER t AFTER INSERT ON a BEGIN DELETE FROM b; DELETE FROM c; END", "SELECT 1"])

    def test_group_statements(self):
        for statement in ("DECLARE x INT; BEGIN IF 1=1 THEN BEGIN y; END; END IF; END", "CREATE PROCEDURE p AS x INT; BEGIN y; END p", "BEGIN x; y; END"):
            self.assertEqual(Custom()._groupStatements(["a"] + statement.split("; ") + ["b"]), ["a", statement, "b"])

    def test_sqlfile_preserves_percent_tokens_without_prompting(self):
        saved = common.readInput
        try:
            common.readInput = lambda *a, **k: self.fail("user SQL must not request template substitutions")
            query = u"SELECT DATE_FORMAT(NOW(), '%m%m'), '%RANDSTR1%', '%RANDINT1%'"
            self.assertEqual(self._runSqlFile(query), [query])
        finally:
            common.readInput = saved

    def test_sqlfile_preserves_hash_and_quoted_delimiters(self):
        first = u"SELECT '#keep;  value', 'it''s;  quoted', \"semi;  colon\""
        self.assertEqual(self._runSqlFile(first + u"; SELECT 2;"), [first, "SELECT 2"])

    def test_sqlfile_preserves_multiline_literal(self):
        query = u"SELECT 'a;\n  b'"
        self.assertEqual(self._runSqlFile(query), [query])

    def test_sqlfile_preserves_crlf_literal(self):
        query = u"SELECT 'a;\r\n  b'"
        self.assertEqual(self._runSqlFile(query + u";\r\nSELECT 2;"), [query, "SELECT 2"])

    def test_sqlfile_newline_separated_selects(self):
        self.assertEqual(self._runSqlFile(u"SELECT 'a;b'\nSELECT 2\n"), ["SELECT 'a;b'", "SELECT 2"])

    def test_sqlfile_comments_with_delimiters(self):
        self.assertEqual(self._runSqlFile(u"SELECT 1; -- one; two\n/* x;y */ SELECT 2;"), ["SELECT 1", "SELECT 2"])

    def test_sqlfile_multiline_union(self):
        self.assertEqual(self._runSqlFile(u"SELECT 1 UNION ALL\nSELECT 2\nSELECT 3"), ["SELECT 1 UNION ALL SELECT 2", "SELECT 3"])

    def test_sqlfile_multiline_select(self):
        query = u"SELECT name\nFROM users"
        self.assertEqual(self._runSqlFile(query), [query])

    def test_sqlfile_preserves_mixed_batch(self):
        batch = u"UPDATE users SET name='#keep;  value';\nSELECT name FROM users;"
        executed = []
        cmod.inject.goStacked = lambda query, **k: executed.append(query)
        self.assertEqual(self._runSqlFile(batch), [batch])
        self.assertEqual(executed, [batch.rstrip(';')])

    def test_sqlfile_arbitrary_extension(self):
        self.assertEqual(self._runSqlFile(u"SELECT 1", suffix=".txt"), ["SELECT 1"])

    def test_sqlfile_without_extension(self):
        self.assertEqual(self._runSqlFile(u"SELECT 1", suffix=""), ["SELECT 1"])

    def test_sqlfile_empty(self):
        self.assertEqual(self._runSqlFile(u" \n;\n "), [])


# --------------------------------------------------------------------------- #
# misc.py
# --------------------------------------------------------------------------- #


class _TestMisc(Miscellaneous):
    """Miscellaneous with the OS/exec collaborators stubbed."""

    cmdTblName = "sqlmapoutput"

    def __init__(self):
        Miscellaneous.__init__(self)
        self.checkDbmsOsCalls = 0
        self.execCmdCalls = []

    def checkDbmsOs(self, detailed=False, vatch=False):
        self.checkDbmsOsCalls += 1

    def execCmd(self, cmd, silent=False):
        self.execCmdCalls.append((cmd, silent))


class TestMisc(_GenericBase):
    def test_remote_temp_path_posix(self):
        set_dbms("MySQL")
        self._force_os(OS.LINUX)
        conf.tmpPath = None
        m = _TestMisc()
        out = m.getRemoteTempPath()
        self.assertEqual(out, "/tmp")
        self.assertEqual(conf.tmpPath, "/tmp")

    def test_remote_temp_path_windows_direct(self):
        set_dbms("MySQL")
        self._force_os(OS.WINDOWS)
        conf.tmpPath = None
        conf.direct = True
        m = _TestMisc()
        out = m.getRemoteTempPath()
        self.assertEqual(out, "%TEMP%")

    def test_remote_temp_path_explicit_windows_drive(self):
        # An explicit Windows-style drive path flips Backend OS to Windows.
        set_dbms("MySQL")
        conf.tmpPath = "C:\\Temp"
        kb.os = None  # let getRemoteTempPath detect Windows from the drive path
        m = _TestMisc()
        out = m.getRemoteTempPath()
        self.assertTrue(Backend.isOs(OS.WINDOWS))
        self.assertIn("Temp", out)
        self.assertNotIn("\\", out)   # ntToPosixSlashes normalized the path

    def test_remote_temp_path_mssql_errorlog(self):
        set_dbms("Microsoft SQL Server")
        conf.tmpPath = None
        mmod.inject.getValue = lambda query, **k: "C:\\Logs\\ERRORLOG"
        m = _TestMisc()
        out = m.getRemoteTempPath()
        # ntpath.dirname strips the ERRORLOG filename, then ntToPosixSlashes
        # normalizes the slashes: the exact temp dir must be "C:/Logs". Asserting
        # the full path (and that the filename is gone) proves dirname ran.
        self.assertEqual(out, "C:/Logs")
        self.assertNotIn("ERRORLOG", out)

    def test_get_version_from_banner(self):
        set_dbms("MySQL")
        conf.direct = True
        kb.bannerFp = {}
        mmod.inject.getValue = lambda query, **k: "5.7.31-log"
        m = _TestMisc()
        m.getVersionFromBanner()
        # regex \d[\d.-]* extracts the leading numeric-ish run (trailing '-' kept)
        self.assertEqual(kb.bannerFp["dbmsVersion"], "5.7.31-")

    def test_get_version_from_banner_cached(self):
        set_dbms("MySQL")
        kb.bannerFp = {"dbmsVersion": "8.0"}
        mmod.inject.getValue = lambda *a, **k: self.fail("must not query when cached")
        m = _TestMisc()
        m.getVersionFromBanner()
        self.assertEqual(kb.bannerFp["dbmsVersion"], "8.0")

    def test_del_remote_file_posix(self):
        set_dbms("MySQL")
        self._force_os(OS.LINUX)
        m = _TestMisc()
        m.delRemoteFile("/tmp/foo")
        self.assertEqual(m.execCmdCalls[-1], ("rm -f \"/tmp/foo\"", True))

    def test_del_remote_file_windows(self):
        set_dbms("MySQL")
        self._force_os(OS.WINDOWS)
        m = _TestMisc()
        m.delRemoteFile("C:/Program Files/foo")
        cmd, silent = m.execCmdCalls[-1]
        self.assertEqual(cmd, "del /F /Q \"C:\\Program Files\\foo\"")
        self.assertTrue(silent)

    def test_del_remote_file_empty_noop(self):
        set_dbms("MySQL")
        m = _TestMisc()
        m.delRemoteFile(None)
        self.assertEqual(m.execCmdCalls, [])
        self.assertEqual(m.checkDbmsOsCalls, 0)

    def test_create_support_tbl(self):
        set_dbms("MySQL")
        m = _TestMisc()
        stacked = []
        mmod.inject.goStacked = lambda query, **k: stacked.append(query)
        m.createSupportTbl("mytbl", "data", "TEXT")
        joined = " | ".join(stacked)
        self.assertIn("DROP TABLE mytbl", joined)
        self.assertIn("CREATE TABLE mytbl(data TEXT)", joined)

    def test_create_support_tbl_mssql_cmdtbl(self):
        set_dbms("Microsoft SQL Server")
        m = _TestMisc()
        stacked = []
        mmod.inject.goStacked = lambda query, **k: stacked.append(query)
        m.createSupportTbl(m.cmdTblName, "data", "NVARCHAR(4000)")
        joined = " | ".join(stacked)
        # MSSQL cmd output table gets an IDENTITY id column
        self.assertIn("IDENTITY", joined)

    def test_like_or_exact_default(self):
        m = _TestMisc()
        mmod.readInput = lambda *a, **k: '1'
        choice, cond = m.likeOrExact("table")
        self.assertEqual(choice, '1')
        self.assertIn("LIKE", cond)

    def test_like_or_exact_exact(self):
        m = _TestMisc()
        mmod.readInput = lambda *a, **k: '2'
        choice, cond = m.likeOrExact("table")
        self.assertEqual(choice, '2')
        self.assertEqual(cond, "='%s'")

    def test_like_or_exact_invalid(self):
        from lib.core.exception import SqlmapNoneDataException
        m = _TestMisc()
        mmod.readInput = lambda *a, **k: '9'
        self.assertRaises(SqlmapNoneDataException, m.likeOrExact, "table")


# --------------------------------------------------------------------------- #
# takeover.py (pure helpers only)
# --------------------------------------------------------------------------- #


class _TestTakeover(tmod.Takeover):
    """Takeover with all process/network collaborators stubbed.

    Only the pure control-flow helpers (table naming, reg read/add/del dispatch,
    osBof/osSmb guards) are exercised; metasploit/icmpsh/UDF spawning is replaced
    with recorders so no external process or socket is ever created.
    """

    def __init__(self):
        tmod.Takeover.__init__(self)
        self.regCalls = []
        self.osVal = OS.WINDOWS
        self.smbCalled = False
        self.bofCalled = False
        self._regInitCalled = 0

    # neutralize environment setup / OS detection
    def _regInit(self):
        self._regInitCalled += 1

    def checkDbmsOs(self, detailed=False, vatch=False):
        pass

    def initEnv(self, *a, **k):
        pass

    def getRemoteTempPath(self):
        return "/tmp"

    def createMsfShellcode(self, *a, **k):
        pass

    def readRegKey(self, regKey, regValue, parse=False):
        self.regCalls.append(("read", regKey, regValue))
        return "value"

    def addRegKey(self, regKey, regValue, regType, regData):
        self.regCalls.append(("add", regKey, regValue, regType, regData))

    def delRegKey(self, regKey, regValue):
        self.regCalls.append(("del", regKey, regValue))

    def smb(self):
        self.smbCalled = True

    def bof(self):
        self.bofCalled = True


class _TestTakeoverCleanup(_TestTakeover, Miscellaneous):
    pass


class TestTakeover(_GenericBase):
    def _saved_takeover_readInput(self):
        return tmod.readInput

    def setUp(self):
        _GenericBase.setUp(self)
        self._saved_t_readInput = tmod.readInput

    def tearDown(self):
        tmod.readInput = self._saved_t_readInput
        _GenericBase.tearDown(self)

    def test_init_cmd_table_name(self):
        set_dbms("MySQL")
        t = _TestTakeover()
        self.assertEqual(t.cmdTblName, "%soutput" % conf.tablePrefix)
        self.assertEqual(t.tblField, "data")

    def test_reg_read_from_conf(self):
        set_dbms("Microsoft SQL Server")
        conf.regKey = "HKLM\\Soft"
        conf.regVal = "Name"
        t = _TestTakeover()
        out = t.regRead()
        self.assertEqual(out, "value")
        self.assertEqual(t.regCalls[-1], ("read", "HKLM\\Soft", "Name"))
        self.assertEqual(t._regInitCalled, 1)

    def test_reg_without_stacking(self):
        # used to end with (e.g.) "on Microsoft Access it is not possible to write files"
        from lib.core.exception import SqlmapUnsupportedDBMSException

        set_dbms("Microsoft Access")
        original, tmod.isStackingAvailable = tmod.isStackingAvailable, lambda: False
        try:
            conf.direct = None
            self.assertRaises(SqlmapUnsupportedDBMSException, tmod.Takeover._regInit, _TestTakeover())
        finally:
            tmod.isStackingAvailable = original

    def test_reg_read_defaults(self):
        set_dbms("Microsoft SQL Server")
        conf.regKey = None
        conf.regVal = None
        tmod.readInput = lambda message, default=None, **k: default
        t = _TestTakeover()
        t.regRead()
        kind, regKey, regVal = t.regCalls[-1]
        self.assertEqual(kind, "read")
        self.assertIn("CurrentVersion", regKey)
        self.assertEqual(regVal, "ProductName")

    def test_reg_add_from_conf(self):
        set_dbms("Microsoft SQL Server")
        conf.regKey = "HKLM\\Soft"
        conf.regVal = "Name"
        conf.regData = "data"
        conf.regType = "REG_SZ"
        t = _TestTakeover()
        t.regAdd()
        self.assertEqual(t.regCalls[-1], ("add", "HKLM\\Soft", "Name", "REG_SZ", "data"))

    def test_reg_add_missing_key_raises(self):
        from lib.core.exception import SqlmapMissingMandatoryOptionException
        set_dbms("Microsoft SQL Server")
        conf.regKey = None
        conf.regVal = None
        conf.regData = None
        conf.regType = None
        tmod.readInput = lambda *a, **k: ""    # empty -> missing mandatory option
        t = _TestTakeover()
        self.assertRaises(SqlmapMissingMandatoryOptionException, t.regAdd)

    def test_reg_del_confirmed(self):
        set_dbms("Microsoft SQL Server")
        conf.regKey = "HKLM\\Soft"
        conf.regVal = "Name"
        tmod.readInput = lambda message, default=None, boolean=False, **k: True if boolean else default
        t = _TestTakeover()
        t.regDel()
        self.assertEqual(t.regCalls[-1], ("del", "HKLM\\Soft", "Name"))

    def test_reg_del_declined(self):
        set_dbms("Microsoft SQL Server")
        conf.regKey = "HKLM\\Soft"
        conf.regVal = "Name"
        tmod.readInput = lambda message, default=None, boolean=False, **k: False if boolean else default
        t = _TestTakeover()
        t.regDel()
        # declined => no delRegKey call recorded
        self.assertEqual([c for c in t.regCalls if c[0] == "del"], [])

    def test_h2_shell_and_alias_removal(self):
        import lib.takeover.abstraction as amod
        from plugins.dbms.h2.takeover import Takeover

        set_dbms("H2")
        statements = []
        commands = ["id", "exit"]
        saved = (amod._input, amod.autoCompletion, cmod.inject.goStacked, amod.Abstraction.runCmd)
        amod._input = lambda prompt: commands.pop(0)
        amod.autoCompletion = lambda *args, **kwargs: None
        cmod.inject.goStacked = lambda query, silent=False: statements.append(query)
        amod.Abstraction.runCmd = lambda self, cmd: statements.append(cmd)
        kb.h2ExecAlias = None

        try:
            Takeover().osShell()
        finally:
            amod._input, amod.autoCompletion, cmod.inject.goStacked, amod.Abstraction.runCmd = saved

        self.assertEqual(statements[1], "id")
        alias = statements[0].split(" AS ")[0].split()[-1]
        self.assertTrue(re.search(r"\ACALL %s\('\w+',''\)\Z" % alias, statements[2]), msg=statements[2])    # kept output is being removed
        self.assertEqual(statements[3:], ["DROP ALIAS IF EXISTS %s" % alias])

    def test_osbof_wrong_dbms_raises(self):
        from lib.core.exception import SqlmapUnsupportedDBMSException
        set_dbms("MySQL")
        conf.direct = True
        t = _TestTakeover()
        self.assertRaises(SqlmapUnsupportedDBMSException, t.osBof)

    def test_osbof_no_stacking_returns(self):
        set_dbms("Microsoft SQL Server")
        conf.direct = False
        kb.injection.data = {}        # no stacking, not direct => early return
        t = _TestTakeover()
        self.assertIsNone(t.osBof())
        self.assertFalse(t.bofCalled)

    def test_ossmb_non_windows_raises(self):
        from lib.core.exception import SqlmapUnsupportedDBMSException
        set_dbms("MySQL")
        conf.direct = True
        t = _TestTakeover()

        # checkDbmsOs is a no-op here, so force the non-Windows OS explicitly
        self._force_os(OS.LINUX)
        self.assertRaises(SqlmapUnsupportedDBMSException, t.osSmb)
        self.assertFalse(t.smbCalled)

    def test_ossmb_windows_invokes_smb(self):
        set_dbms("MySQL")
        conf.direct = True
        self._force_os(OS.WINDOWS)
        t = _TestTakeover()
        t.osSmb()
        self.assertTrue(t.smbCalled)


class TestWebBackdoor(unittest.TestCase):
    def test_command_is_url_encoded(self):
        import lib.takeover.web as wmod

        urls = []
        handler = wmod.Web()
        handler.webBackdoorUrl = "http://127.0.0.1/tmpb.php"
        original = wmod.Request.__dict__["getPage"]
        wmod.Request.getPage = staticmethod(lambda **kwargs: urls.append(kwargs["url"]) or ("<pre>out</pre>", None, None))

        try:
            self.assertEqual(handler.webBackdoorRunCmd("cd /tmp && echo 'a+b' #%41\\x41"), "out")
        finally:
            wmod.Request.getPage = original

        self.assertEqual(urls, ["http://127.0.0.1/tmpb.php?cmd=cd%20%2Ftmp%20%26%26%20echo%20%27a%2Bb%27%20%23%2541%5Cx41"])

    def test_output_not_html_url_decoded(self):
        # Regression: command output is taken verbatim. The page fetch must run with
        # kb.disableHtmlDecoding so a literal '&amp;'/'%41' in the output is not turned
        # into '&'/'A', and the <pre> capture must be greedy so output that itself
        # contains '</pre>' is not truncated.
        import lib.takeover.web as wmod
        from lib.core.data import kb

        seen = {}
        handler = wmod.Web()
        handler.webBackdoorUrl = "http://127.0.0.1/tmpb.php"
        original = wmod.Request.__dict__["getPage"]
        saved = kb.get("disableHtmlDecoding")

        def fake(**kwargs):
            seen["disable"] = kb.disableHtmlDecoding
            return ("<pre>a</pre>b &amp; %41</pre>", None, None)
        wmod.Request.getPage = staticmethod(fake)

        kb.disableHtmlDecoding = False
        try:
            out = handler.webBackdoorRunCmd("echo x")
            self.assertFalse(kb.disableHtmlDecoding)   # must not stay turned off for the regular pages
        finally:
            wmod.Request.getPage = original
            kb.disableHtmlDecoding = saved

        self.assertTrue(seen["disable"])                   # decoding disabled during fetch
        self.assertEqual(out, "a</pre>b &amp; %41")        # greedy + verbatim


class TestWebInit(_GenericBase):
    def test_asp_backdoor_file_path(self):
        import lib.takeover.web as wmod

        page = 'sqlmap file uploader <input type=hidden name=scriptsdir value="C:\\inetpub\\Scripts">'
        patches = {
            "getManualDirectories": lambda: ["C:/inetpub/wwwroot"],
            "getAutoDirectories": lambda: [],
            "readInput": lambda message, default=None, **kwargs: default,
        }
        saved = dict((_, getattr(wmod, _)) for _ in patches)
        saved_conf = dict((_, conf.get(_)) for _ in ("url", "scheme", "hostname", "port", "ipv6"))
        saved_paths, saved_getPage = kb.absFilePaths, wmod.Request.__dict__["getPage"]

        handler = wmod.Web()
        handler.checkDbmsOs = lambda *args: None
        handler._webFileInject = handler.webUpload = lambda *args, **kwargs: True
        handler.webBackdoorRunCmd = lambda cmd: cmd

        try:
            for name in patches:
                setattr(wmod, name, patches[name])
            wmod.Request.getPage = staticmethod(lambda **kwargs: (page, None, None))
            conf.url, conf.scheme, conf.hostname, conf.port, conf.ipv6 = "http://127.0.0.1/vuln.asp", "http", "127.0.0.1", 80, False
            kb.absFilePaths = set(["C:/inetpub/wwwroot/vuln.asp"])
            self._force_os(OS.WINDOWS)
            handler.webInit()
        finally:
            for name in saved:
                setattr(wmod, name, saved[name])
            conf.update(saved_conf)
            kb.absFilePaths, wmod.Request.getPage = saved_paths, saved_getPage

        name = handler.webBackdoorUrl.split('/')[-1]
        self.assertEqual(handler.webBackdoorFilePath, "C:/inetpub/Scripts/%s" % name)
        self.assertTrue(handler.webRunCmdFilePath.startswith("C:/inetpub/Scripts/tmpe"))


class TestRegistry(_GenericBase):
    def test_paths_and_data_with_spaces(self):
        from lib.takeover.registry import Registry

        calls, batches = [], []
        saved = (conf.tmpPath, conf.outputPath)
        conf.tmpPath, conf.outputPath = "C:/Program Files/MSSQL/Log", tempfile.mkdtemp()

        def _writeFile(local, remote, *args, **kwargs):
            with open(local) as f:
                batches.append(f.read())

        try:
            handler = Registry()
            handler.writeFile = _writeFile
            handler.execCmd = lambda cmd: calls.append(cmd)
            handler.delRemoteFile = lambda filename: None

            for data in ("C:\\Program Files\\", "plain", 1):
                handler.addRegKey("HKLM\\Foo", "bar", "REG_SZ", data)
        finally:
            os.rmdir(conf.outputPath)
            conf.tmpPath, conf.outputPath = saved

        self.assertTrue(calls[0].startswith("call \"C:\\Program Files\\MSSQL\\Log\\tmpr"), calls[0])
        self.assertIn("/d \"C:\\Program Files\\\\\" /f", batches[0])
        self.assertIn("/d \"plain\" /f", batches[1])
        self.assertIn("/d \"1\" /f", batches[2])


class TestPostgreSQLCopyExec(_GenericBase):
    def test_output_taken_literally(self):
        import plugins.dbms.postgresql.takeover as pmod

        set_dbms("PostgreSQL")
        conf.direct = True
        queries, saved = [], (pmod.inject.goStacked, pmod.inject.getValue)
        self._force_os(OS.LINUX)
        handler = pmod.Takeover()
        handler.cmdTblName, handler.tblField = "cmdtbl", "data"

        try:
            pmod.inject.goStacked = lambda query, **kwargs: queries.append(query)
            pmod.inject.getValue = lambda query, **kwargs: [["a\tb\nc\\d"]]     # Note: rows are being aggregated by the query itself
            output = handler.copyExecCmd("echo 'x'")
        finally:
            pmod.inject.goStacked, pmod.inject.getValue = saved

        self.assertEqual(output, "a\tb\nc\\d")
        self.assertIn("FROM PROGRAM E'(echo ''x''\n)|tr -d ''\\134000-\\134003\\134015''' WITH (FORMAT csv, DELIMITER E'\\x01', QUOTE E'\\x02', NULL E'\\x03', ENCODING 'LATIN1')", queries[0])

    def test_output_charset(self):
        import plugins.dbms.postgresql.takeover as pmod

        set_dbms("PostgreSQL")
        conf.direct = True
        saved = (pmod.inject.goStacked, pmod.inject.getValue, pmod.inject.checkBooleanExpression)
        self._force_os(OS.LINUX)
        handler = pmod.Takeover()
        handler.cmdTblName, handler.tblField = "cmdtbl", "data"

        try:
            pmod.inject.goStacked = lambda query, **kwargs: None
            for utf8, retrieved, expected in (
                (True, u"\xc5\xa1 \xe6\x97\xa5", u"\u0161 \u65e5"),     # UTF-8 output being read as LATIN1
                (True, u"caf\xe9 \xff", u"caf\xe9 \xff"),               # not a valid UTF-8
                (False, u"\xc5\xa1", u"\xc5\xa1"),
            ):
                pmod.inject.checkBooleanExpression = lambda query, **kwargs: utf8
                pmod.inject.getValue = lambda query, **kwargs: retrieved
                self.assertEqual(handler.copyExecCmd("foobar"), expected)
        finally:
            pmod.inject.goStacked, pmod.inject.getValue, pmod.inject.checkBooleanExpression = saved


class TestHexadecimalEscapesInCommands(_GenericBase):
    COMMAND = r"printf '\x41\\x00'"

    def test_mysql(self):
        from plugins.dbms.mysql.syntax import Syntax

        set_dbms("MySQL")
        self.assertEqual(Syntax.escape(tmod.Takeover().udfForgeCmd(self.COMMAND)), "0x%s" % encodeHex(self.COMMAND, binary=False))

    def test_pgsql(self):
        import plugins.dbms.postgresql.takeover as pmod

        set_dbms("PostgreSQL")
        conf.direct = True
        queries, saved = [], (pmod.inject.goStacked, pmod.inject.getValue)
        self._force_os(OS.LINUX)
        handler = pmod.Takeover()
        handler.cmdTblName, handler.tblField = "cmdtbl", "data"

        try:
            pmod.inject.goStacked = lambda query, **kwargs: queries.append(query)
            pmod.inject.getValue = lambda query, **kwargs: None
            handler.copyExecCmd(self.COMMAND)
        finally:
            pmod.inject.goStacked, pmod.inject.getValue = saved

        self.assertIn(r"printf ''\134x41\134\134x00''", queries[0])


class TestPostgreSQLPlExec(_GenericBase):
    def test_command_run_once(self):
        import lib.takeover.udf as umod
        import plugins.dbms.postgresql.takeover as pmod

        set_dbms("PostgreSQL")
        conf.direct = True
        stacked, values = [], []
        saved, savedFunc = (umod.inject.goStacked, umod.inject.getValue), kb.get("plExecFunc")
        handler = pmod.Takeover()
        handler.cmdTblName, handler.tblField = "cmdtbl", "data"

        try:
            kb.plExecFunc = "foobar"
            umod.inject.goStacked = lambda query, *args, **kwargs: stacked.append(query)
            umod.inject.getValue = lambda query, **kwargs: values.append(query) or [["x"]]
            output = handler.plExecCmd("id")
        finally:
            (umod.inject.goStacked, umod.inject.getValue), kb.plExecFunc = saved, savedFunc

        self.assertEqual(output, "x")
        self.assertEqual(len([_ for _ in stacked if "foobar(" in _]), 1)
        self.assertFalse(any("foobar(" in _ for _ in values))


class TestGadget(_GenericBase):
    def test_repeated_statement_not_resumed(self):
        import lib.request.inject as imod
        from lib.core.datatype import AttribDict

        calls, saved, savedGadget = [], imod.getValue, kb.get("gadget")
        conf.direct = False
        kb.injection.data = {}

        try:
            kb.gadget = AttribDict({"command": "RUN('%s')"})
            imod.getValue = lambda expression, **kwargs: calls.append((expression, kwargs.get("resumeValue", True)))
            imod.goStacked("DROP TABLE foobar")
        finally:
            imod.getValue, kb.gadget = saved, savedGadget

        self.assertEqual(calls, [("(RUN('44524f50205441424c4520666f6f626172')) IS NOT NULL", False)])


class TestPostgreSQLPlPerl(_GenericBase):
    def test_non_ascii_output_decoded(self):
        import plugins.dbms.postgresql.takeover as pmod

        set_dbms("PostgreSQL")
        conf.direct = True
        queries, saved, savedFunc = [], (pmod.inject.goStacked, pmod.inject.getValue), kb.get("plExecFunc")
        handler = pmod.Takeover()

        try:
            kb.plExecFunc = None
            pmod.inject.goStacked = lambda query, **kwargs: queries.append(query)
            pmod.inject.getValue = lambda query, **kwargs: None
            handler._plExecFunc()
        finally:
            (pmod.inject.goStacked, pmod.inject.getValue), kb.plExecFunc = saved, savedFunc

        self.assertTrue(any("LANGUAGE plperlu" in _ and "utf8::decode($r)" in _ for _ in queries))


class TestCleanup(_GenericBase):
    def _cleanup(self, dbms):
        set_dbms(dbms)
        self._force_os(OS.LINUX)
        conf.direct = True
        queries, saved = [], (mmod.inject.goStacked, mmod.readInput)
        handler = _TestMisc()
        handler.cmdTblName, handler.fileTblName, handler.webBackdoorFilePath = "cmdtbl", "filetbl", None

        try:
            mmod.inject.goStacked = lambda query, **kwargs: queries.append(query)
            mmod.readInput = lambda *args, **kwargs: True
            handler.cleanup()
        finally:
            mmod.inject.goStacked, mmod.readInput = saved

        return queries

    def test_support_table_removed_with_gadget(self):
        saved, savedGadget = mmod.inject.goStacked, kb.get("gadget")
        set_dbms("PostgreSQL")
        self._force_os(OS.LINUX)
        conf.direct = False
        kb.injection.data = {}
        queries, handler = [], _TestMisc()
        handler.fileTblName, handler.webBackdoorFilePath = "filetbl", None

        try:
            kb.gadget = True
            mmod.inject.goStacked = lambda query, **kwargs: queries.append(query)
            handler.cleanup(onlyFileTbl=True)
        finally:
            mmod.inject.goStacked, kb.gadget = saved, savedGadget

        self.assertIn("DROP TABLE filetbl", queries)

    def test_udfs_created_again_after_cleanup(self):
        set_dbms("MySQL")
        self._force_os(OS.WINDOWS)
        conf.direct, conf.osCmd, conf.regRead = True, "id", True
        queries, saved = [], (mmod.inject.goStacked, mmod.inject.getValue, mmod.readInput, conf.osCmd, conf.regRead)
        handler = _TestTakeoverCleanup()
        handler.fileTblName = "filetbl"
        handler.udfSetLocalPaths = handler.udfSetRemotePath = lambda: None
        handler.udfLocalFile = handler.udfRemoteFile = __file__
        handler.writeFile = lambda *args, **kwargs: True
        handler.udfCreateFromSharedLib = lambda udf, inpRet: (queries.append("CREATE %s" % udf), handler.createdUdf.add(udf))
        handler.sysUdfs = dict((_, {}) for _ in ("sys_exec", "sys_eval", "sys_bineval", "sys_fileread"))

        try:
            mmod.inject.goStacked = lambda query, **kwargs: queries.append(query)
            mmod.inject.getValue = lambda *args, **kwargs: False
            mmod.readInput = lambda *args, **kwargs: True
            handler.udfInjectSys()      # e.g. --os-cmd
            handler.cleanup()
            del queries[:]
            handler.udfInjectSys()      # e.g. --reg-read in the same run
        finally:
            mmod.inject.goStacked, mmod.inject.getValue, mmod.readInput, conf.osCmd, conf.regRead = saved

        self.assertIn("CREATE sys_eval", queries)

    def test_mssql_procedure_not_used_after_removal(self):
        set_dbms("Microsoft SQL Server")
        handler = _TestTakeoverCleanup()
        handler.fileTblName = "filetbl"
        handler.xpCmdshellStr, saved = "master..new_xp_cmdshell", (mmod.inject.goStacked, mmod.readInput, kb.get("xpCmdshellAvailable"))
        handler.webBackdoorFilePath = None

        try:
            mmod.inject.goStacked = lambda query, **kwargs: None
            mmod.readInput = lambda *args, **kwargs: True
            kb.xpCmdshellAvailable, conf.direct = True, True
            handler.cleanup()
            self.assertEqual((handler.xpCmdshellStr, kb.xpCmdshellAvailable), ("master..xp_cmdshell", False))
        finally:
            mmod.inject.goStacked, mmod.readInput, kb.xpCmdshellAvailable = saved

    def test_mssql_procedure(self):
        self.assertIn("EXEC master..sp_executesql N'DROP PROCEDURE new_xp_cmdshell'", self._cleanup("Microsoft SQL Server"))

    def test_pgsql_pl_function(self):
        kb.plExecFunc = "foobar"
        try:
            self.assertIn("DROP FUNCTION foobar(text)", self._cleanup("PostgreSQL"))
        finally:
            kb.plExecFunc = None


if __name__ == "__main__":
    unittest.main()


def tearDownModule():
    reset_dbms()   # clear any DBMS forced via set_dbms() so it can't leak into later test modules
