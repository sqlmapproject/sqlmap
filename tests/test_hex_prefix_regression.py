#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap

bootstrap()

from lib.core.common import isHexEncodedString


class TestHexPrefixDetection(unittest.TestCase):
    def test_bare_x_is_not_a_hex_prefix(self):
        self.assertFalse(isHexEncodedString("x4142"))
        self.assertFalse(isHexEncodedString("4142x"))

    def test_prefix_requires_digits(self):
        self.assertFalse(isHexEncodedString("0x"))
        self.assertFalse(isHexEncodedString("0X"))

    def test_valid_hex_is_still_detected(self):
        self.assertTrue(isHexEncodedString("4142"))
        self.assertTrue(isHexEncodedString("0x4142"))
        self.assertTrue(isHexEncodedString("0X4142"))


if __name__ == "__main__":
    unittest.main()
