#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Tab completion in case of the libedit based readline (lib/core/readlineng.py), as found on macOS and in
standalone builds of Python.
"""

import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

import lib.core.readlineng as readlineng


class TestLibedit(unittest.TestCase):
    def _load(self, doc):
        bound = []
        module = types.ModuleType("readline", doc)
        module.parse_and_bind = bound.append
        module.GetOutputFile = lambda: None

        namespace = {"__name__": "readlineng"}
        saved = sys.modules.get("readline")
        path = os.path.splitext(readlineng.__file__)[0] + ".py"

        try:
            sys.modules["readline"] = module
            with open(path) as f:
                exec(compile(f.read(), path, "exec"), namespace)
        finally:
            if saved is None:
                del sys.modules["readline"]
            else:
                sys.modules["readline"] = saved

        return namespace["uses_libedit"], bound

    def test_detection(self):
        self.assertEqual(self._load("Importing this module enables command line editing using libedit readline."), (True, ["bind ^I rl_complete"]))
        self.assertEqual(self._load("Importing this module enables command line editing using GNU readline."), (False, []))


if __name__ == "__main__":
    unittest.main()
