#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Unit tests for the Microsoft SQL Server OS-takeover helpers:

  * lib/takeover/xp_cmdshell.py - xpCmdshellForgeCmd (non-ASCII commands have to
    travel as NVARCHAR/UTF-16LE, not as mangled UTF-8 bytes in a VARCHAR) and
    xpCmdshellWriteFile (a blank line has to be echoed as 'echo.' so that the
    written file keeps it, not as a bare 'echo' that prints 'ECHO is on.').
  * lib/takeover/metasploit.py  - the SMB relay command line must set SRVHOST to
    the local address even for a bind payload (otherwise it becomes 'None').
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms
bootstrap()

from lib.core.data import conf, kb


def _mssqlHandler():
    from plugins.dbms.mssqlserver import MSSQLServerMap
    set_dbms("Microsoft SQL Server")
    return MSSQLServerMap()


class TestXpCmdshellForge(unittest.TestCase):
    def setUp(self):
        self._saved = conf.direct, conf.dbmsCred
        conf.direct, conf.dbmsCred = False, None

    def tearDown(self):
        conf.direct, conf.dbmsCred = self._saved
        reset_dbms()

    def test_ascii_command_is_varchar_hex(self):
        fs = _mssqlHandler()
        fs.xpCmdshellForgeCmd("whoami")
        self.assertIn("VARCHAR(8000)", fs._forgedCmd)
        self.assertNotIn("NVARCHAR", fs._forgedCmd)
        # 'whoami' as plain hex bytes
        self.assertIn("0x77686f616d69", fs._forgedCmd.lower())

    def test_non_ascii_command_is_nvarchar_utf16le(self):
        fs = _mssqlHandler()
        fs.xpCmdshellForgeCmd(u"echo \u0161")  # 'echo s-caron' (U+0161)
        self.assertIn("NVARCHAR(4000)", fs._forgedCmd)
        # UTF-16LE of the string ('echo ' + U+0161 -> 61 01) must be present,
        # never the raw UTF-8 bytes (c5 a1) that produced console mojibake
        self.assertIn("6101", fs._forgedCmd.lower())        # U+0161 little-endian (0x61 0x01)
        self.assertNotIn("c5a1", fs._forgedCmd.lower())     # UTF-8 encoding (the bug)

    def test_created_procedure_is_removed_after_failure(self):
        from lib.core.exception import SqlmapUnsupportedFeatureException
        from lib.takeover import xp_cmdshell

        fs = _mssqlHandler()
        fs.xpCmdshellStr = "master..xp_cmdshell"
        fs._xpCmdshellCheck = lambda: False
        fs._xpCmdshellConfigure = lambda mode: None
        fs._xpCmdshellCreate = lambda: setattr(fs, "xpCmdshellStr", "master..new_xp_cmdshell")

        queries = []
        saved = xp_cmdshell.inject.goStacked, xp_cmdshell.hashDBWrite, conf.batch, kb.xpCmdshellAvailable
        xp_cmdshell.inject.goStacked, xp_cmdshell.hashDBWrite, conf.batch, kb.xpCmdshellAvailable = lambda query, *args, **kwargs: queries.append(query), lambda *args: None, True, False
        try:
            self.assertRaises(SqlmapUnsupportedFeatureException, fs.xpCmdshellInit)
        finally:
            xp_cmdshell.inject.goStacked, xp_cmdshell.hashDBWrite, conf.batch, kb.xpCmdshellAvailable = saved

        self.assertEqual(queries, ["EXEC master..sp_executesql N'DROP PROCEDURE new_xp_cmdshell'"])
        self.assertEqual(fs.xpCmdshellStr, "master..xp_cmdshell")

    def test_blank_line_is_echoed_as_echo_dot(self):
        fs = _mssqlHandler()
        emitted = []
        fs.xpCmdshellExecCmd = lambda cmd, *a, **k: emitted.append(cmd)
        fs.xpCmdshellWriteFile("a\n\nb", "C:\\T", "out.txt")
        joined = " ".join(emitted)
        # a bare 'echo >>' prints 'ECHO is on.'; the blank line must use 'echo.'
        self.assertIn("echo. >>", joined)
        self.assertNotIn("echo  >>", joined)


class TestSmbRelaySrvHost(unittest.TestCase):
    def test_bind_payload_keeps_local_srvhost(self):
        from lib.takeover.metasploit import Metasploit

        set_dbms("Microsoft SQL Server")
        kb.oldMsf = False
        m = Metasploit()
        m._msfConsole = "msfconsole"
        m.localIP = "10.0.0.5"

        def prepare(encode=True):
            # emulate a bind connection: _selectLhost() returns None for bind
            m.connectionStr = "bind_tcp"
            m.lhostStr = None
            m.rhostStr = "127.0.0.1"
            m.portStr = "4444"
            m.payloadStr = "windows/meterpreter"
            m.encoderStr = None
            m.payloadConnStr = "windows/meterpreter/bind_tcp"

        m._prepareIngredients = prepare
        m._selectSMBPort = lambda: "445"

        m._forgeMsfCliCmdForSmbrelay()

        self.assertIn("set SRVHOST 10.0.0.5", m._cliCmd)
        self.assertNotIn("SRVHOST None", m._cliCmd)


if __name__ == "__main__":
    unittest.main(verbosity=2)
