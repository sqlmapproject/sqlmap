#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

checkBytecode(): Python loads damaged .pyc files without a complaint, while the exceptions they raise look like bugs of the program
"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.core.common import checkBytecode
from lib.core.common import unhandledExceptionMessage

SOURCE = "def join(first, second):\n    return first.replace(second, '') + missing\n"

class TestCheckBytecode(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.path = os.path.join(self.directory, "damaged.py")
        with open(self.path, "w") as f:
            f.write(SOURCE)

    def tearDown(self):
        shutil.rmtree(self.directory)

    def _run(self, damage):
        namespace = {}
        exec(compile(SOURCE, self.path, "exec"), namespace)
        function = namespace["join"]

        if damage:
            code = function.__code__
            content = bytearray(code.co_code)
            content[-1] ^= 1    # Note: never executed (after the raised exception)
            if hasattr(code, "replace"):
                function.__code__ = code.replace(co_code=bytes(content))
            else:
                args = [code.co_argcount] + ([code.co_kwonlyargcount] if sys.version_info >= (3, 0) else [])
                args += [code.co_nlocals, code.co_stacksize, code.co_flags, bytes(content), code.co_consts, code.co_names, code.co_varnames, code.co_filename, code.co_name, code.co_firstlineno, code.co_lnotab, code.co_freevars, code.co_cellvars]
                function.__code__ = type(code)(*args)

        try:
            function("a", "b")
        except NameError:
            return checkBytecode(), unhandledExceptionMessage()

    def test_intact(self):
        result, message = self._run(damage=False)
        self.assertIsNone(result)
        self.assertIn("Bytecode: intact\n", message)

    def test_damaged(self):
        result, message = self._run(damage=True)
        self.assertIn("join in damaged.py", result)
        self.assertIn("Bytecode: join in damaged.py", message)

    def test_changed_source(self):
        with open(self.path, "w") as f:
            f.write("\n" + SOURCE)
        self.assertIsNone(self._run(damage=True)[0])

if __name__ == "__main__":
    unittest.main(verbosity=2)
