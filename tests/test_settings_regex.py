#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Compiled-regex battery for lib/core/settings.py.

settings.py defines ~40 module-level *_REGEX patterns that drive WAF/error/
charset/IP/title detection. A bad edit to any one of them is a silent failure
(detection just stops firing). This compiles them all and pins the behavior of
the high-traffic detection patterns with positive + negative cases.
"""

import itertools
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

import lib.core.settings as S
from lib.core.common import extractRegexResult


class TestAllRegexesCompile(unittest.TestCase):
    def test_every_regex_constant_compiles(self):
        names = [n for n in dir(S) if n.endswith("_REGEX")]
        self.assertGreater(len(names), 20, msg="expected many *_REGEX constants")
        failures = []
        for name in names:
            value = getattr(S, name)
            if isinstance(value, str):
                # some carry a single %s placeholder (e.g. SENSITIVE_DATA_REGEX) - fill it before compiling
                candidate = value.replace("%s", "X") if "%s" in value else value
                try:
                    re.compile(candidate)
                except re.error as ex:
                    failures.append("%s: %s" % (name, ex))
        self.assertEqual(failures, [], msg="non-compiling regexes: %s" % failures)


class TestDetectionPatterns(unittest.TestCase):
    def test_ip_address(self):
        self.assertTrue(re.search(S.IP_ADDRESS_REGEX, "connect to 192.168.0.1 now"))
        self.assertFalse(re.search(S.IP_ADDRESS_REGEX, "999.999.999.999"))

    def test_page_regexes_word_boundaries(self):
        for content, expected in (("Your IP was blocked", True), ("ip banned", True), ("zip blocked", False), ("ips blocked", False)):
            self.assertEqual(re.search(S.BLOCKED_IP_REGEX, content) is not None, expected, content)
        for content, expected in (("Max number of connections", True), ("climax of connections", False)):
            self.assertEqual(re.search(S.MAX_CONNECTIONS_REGEX, content, re.I) is not None, expected, content)

    def test_blocked_ip_repeated(self):
        # Note: only the last "ip" of the line is allowed to look for the rest (quadratic time otherwise, e.g. '[{"ip":"1.2.3.4"},...' in a single line)
        reference = r"(?i)ip(?<=\bip)\b.*\b(banned|blocked|block\s?list|firewall)"
        for parts in itertools.product(("ip", "IP ", "zip", " ", "\n", "_", "blocked", "block list"), repeat=5):
            content = "".join(parts)
            self.assertEqual(re.search(S.BLOCKED_IP_REGEX, content) is not None, re.search(reference, content) is not None, repr(content))

        content = '{"ip":"1.2.3.4","name":"foobar"},' * 100
        self.assertIsNone(re.search(S.BLOCKED_IP_REGEX, content))
        self.assertIsNotNone(re.search(S.BLOCKED_IP_REGEX, "%s blocked" % content))

    def test_permission_denied(self):
        self.assertEqual(extractRegexResult(S.PERMISSION_DENIED_REGEX, "access denied for user 'x'"),
                         "access denied")

    def test_parameter_splitting(self):
        self.assertEqual(re.split(S.PARAMETER_SPLITTING_REGEX, "a,b;c|d"), ["a", "b", "c", "d"])

    def test_quality_value_wildcard_is_not_injection_mark(self):
        for value, marked in (("ISO-8859-1;q=0.7,*;q=0.1", False), ("gzip, *;q=0", False), ("text/*;q=0.8,*/*;q=0.5", False), ("text/html;q=0.9*", True), ("en;q=0.5,foo*", True)):
            self.assertEqual('*' in re.sub(S.PROBLEMATIC_CUSTOM_INJECTION_PATTERNS, "", value), marked, msg=value)

    def test_html_title(self):
        self.assertEqual(extractRegexResult(S.HTML_TITLE_REGEX, "<title>Hello</title>"), "Hello")
        # case-insensitive tag, first-of-two wins, empty/absent -> None (probed)
        self.assertEqual(extractRegexResult(S.HTML_TITLE_REGEX, "<TITLE>x</TITLE>"), "x")
        self.assertEqual(extractRegexResult(S.HTML_TITLE_REGEX, "<title>A</title><title>B</title>"), "A")
        self.assertIsNone(extractRegexResult(S.HTML_TITLE_REGEX, "<title></title>"))
        self.assertIsNone(extractRegexResult(S.HTML_TITLE_REGEX, "no title here"))

    def test_aspnet_fields(self):
        for name, regex in (("__VIEWSTATE", S.VIEWSTATE_REGEX), ("__EVENTVALIDATION", S.EVENTVALIDATION_REGEX)):
            for content in ('<input type="hidden" name="%s" id="%s" value="/wEPDw==" />', '<input value="foo" name="%s" class="bar" id="%s" value="/wEPDw==">', '<input name=%s id=%s value="/wEPDw==">'):
                match = re.search(regex, content % (name, name))
                self.assertEqual(match.group("result"), "/wEPDw==")
                self.assertTrue(match.group("name").startswith(name))

            # Note: used to take a cubic time (i.e. hours for the content used here)
            self.assertIsNone(re.search(regex, name * 1000))

if __name__ == "__main__":
    unittest.main(verbosity=2)
