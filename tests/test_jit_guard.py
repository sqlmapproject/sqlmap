#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

A crash is offered for reporting regardless of the experimental Python JIT, where the report itself carries the state of it (along
with the CPU and the result of the bytecode check), as an advisory based on a guess would only hide genuine sqlmap bugs.

Driven through a subprocess because it is main()'s own except chain under test.
"""

import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Forces a crash inside init(), i.e. the same place #6117 landed, without needing a target.
# NOTE: the injected fault must raise on Python 2 as well - 'a' < 128 does NOT (Python 2 orders
# mismatched types by type name and quietly returns a bool), which let a broken run reach the
# network on the PyPy-2.7 job instead of the exception handler under test.
# codeIsModified() is neutralized because its branch sits earlier in the chain and would
# otherwise win on any working tree with uncommitted edits (or a stale txt/checksum.md5).
DRIVER = """
import sys
sys.path.insert(0, %r)
sys.argv = ["sqlmap.py", "-u", "http://127.0.0.1/?id=1", "--batch"]
import sqlmap
import lib.core.option
sqlmap.codeIsModified = lambda: False
lib.core.option.loadPayloads = lambda: iter([])()
sqlmap.main()
""" % ROOT

TRACEBACK = "TypeError"
PROMPT = "automatically create a new (anonymized) issue"


def _run(jit, cpu=None, syntaxError=None):
    env = dict(os.environ)
    env["PYTHON_JIT"] = jit
    driver = DRIVER.replace("sqlmap.main()", "lib.core.common.getCpuInfo = lambda: %r\nsqlmap.main()" % cpu) if cpu else DRIVER
    if syntaxError:
        driver = driver.replace("sqlmap.main()", "def _(): raise SyntaxError(%r)\nlib.core.option.loadPayloads = _\nsqlmap.main()" % syntaxError)
    proc = subprocess.Popen([sys.executable, "-c", driver], cwd=ROOT, env=env,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT)
    out = proc.communicate(input=b"")[0]
    return out.decode("utf-8", "replace")


def _jitEnabled(jit):
    """Whether the guard in sqlmap.py would consider the JIT enabled (mirrors its condition)."""
    code = ("import sys, os; print(sys._jit.is_enabled() if hasattr(sys, '_jit') "
            "else (sys.version_info >= (3, 13) and os.environ.get('PYTHON_JIT') == '1'))")
    env = dict(os.environ)
    env["PYTHON_JIT"] = jit
    return subprocess.check_output([sys.executable, "-c", code], env=env).strip() == b"True"


class TestJitGuard(unittest.TestCase):
    def test_crash_is_reported_regardless_of_jit(self):
        for jit in ('0', '1'):
            out = _run(jit)
            self.assertIn(TRACEBACK, out)
            self.assertIn("Bytecode: intact", out)
            self.assertEqual(re.search(r"Python version: .*\bJIT\b", out) is not None, _jitEnabled(jit))
            self.assertIn(PROMPT, out)

    def test_unstable_cpu_is_mentioned_while_crash_is_still_reported(self):
        for cpu, expected in (("Intel(R) Core(TM) i7-14700KF (GenuineIntel Family 6 Model 183 Stepping 1)", True), ("Intel64 Family 6 Model 183 Stepping 1, GenuineIntel", True), ("AMD Ryzen 9 5900X 12-Core Processor (AuthenticAMD Family 25 Model 33 Stepping 0)", False)):
            out = _run('0', cpu)
            self.assertIn("CPU: %s" % cpu, out)
            self.assertEqual("Vmin Shift" in out, expected)
            self.assertIn(PROMPT, out)

    # Regression (#6225): text pasted into a source file was being reported as an issue
    def test_damaged_source_is_not_reported(self):
        for message, expected in (("invalid character '?' (U+FF1A)", True), ("invalid non-printable character U+00A0", True), ("invalid syntax", False)):
            out = _run('0', syntaxError=message)
            self.assertEqual("corrupted installation detected" in out, expected)
            self.assertEqual(PROMPT in out, not expected)


# Tool id 3 is unused by CPython's own well-known ids (DEBUGGER=0, COVERAGE=1, PROFILER=2, OPTIMIZER=5)
_TEST_TOOL_ID = 3

_MONITORING_DRIVER = """
import sys
sys.path.insert(0, %r)
sys.monitoring.use_tool_id(%d, "test-tool")
sys.monitoring.set_events(%d, sys.monitoring.events.PY_START)
import sqlmap
print(sys.monitoring.get_tool(%d))
print(sys.monitoring.get_events(%d))
""" % (ROOT, _TEST_TOOL_ID, _TEST_TOOL_ID, _TEST_TOOL_ID, _TEST_TOOL_ID)


def _monitoringStateAfterImport(jit):
    env = dict(os.environ)
    env["PYTHON_JIT"] = jit
    out = subprocess.check_output([sys.executable, "-c", _MONITORING_DRIVER], cwd=ROOT, env=env)
    tool, events = out.decode("utf-8").strip().splitlines()
    return tool, int(events)


class TestMonitoringGuard(unittest.TestCase):
    """
    The other half of the cpython#156319 mitigation: the tier-2 corruption needs BOTH the JIT and
    an active sys.monitoring tool (debugger/profiler/coverage) at once - neither alone triggers it.
    So sqlmap only silences an already-registered tool's events when the JIT is also on, and leaves
    it alone otherwise. A plain `coverage run sqlmap.py ...` (JIT off) must keep working - which is
    exactly what broke CI the first time this guard shipped unconditionally.
    """

    def test_active_tool_is_silenced_when_jit_is_on(self):
        if not hasattr(sys, "monitoring"):
            self.skipTest("interpreter has no sys.monitoring (needs 3.12+)")
        if not _jitEnabled('1'):
            self.skipTest("interpreter does not report the JIT as enabled")

        tool, events = _monitoringStateAfterImport('1')
        self.assertEqual(tool, "test-tool")    # still registered - its own owner can still free it
        self.assertEqual(events, 0)            # but events cleared to NO_EVENTS

    def test_active_tool_is_left_alone_without_jit(self):
        if not hasattr(sys, "monitoring"):
            self.skipTest("interpreter has no sys.monitoring (needs 3.12+)")
        if _jitEnabled('0'):
            self.skipTest("JIT stays enabled with PYTHON_JIT=0 on this build")

        tool, events = _monitoringStateAfterImport('0')
        self.assertEqual(tool, "test-tool")
        self.assertNotEqual(events, 0)         # untouched - e.g. a real `coverage run` must keep working


if __name__ == "__main__":
    unittest.main()
