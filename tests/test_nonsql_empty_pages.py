#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Empty response bodies are valid oracle samples (a blank 200 page on match or no-match), while a failed
request (_send() returning None) is not - it must never be confused with an empty page or treated as
a reproducible sample.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

import lib.techniques.nosql.inject as nosql
import lib.techniques.ssti.inject as ssti
import lib.techniques.ldap.inject as ldap
import lib.techniques.xpath.inject as xpath
import lib.techniques.hql.inject as hql
import lib.techniques.odata.inject as odata
import lib.techniques.sparql.inject as sparql

from lib.core.enums import PLACE

_ENGINES = (nosql, ssti, ldap, xpath, hql, odata, sparql)


def _once(first, second):
    values = iter((first, second))
    return lambda: next(values)


class TestBooleanEmptyPages(unittest.TestCase):
    def test_empty_true_or_false_page_accepted(self):
        for engine in _ENGINES:
            self.assertEqual(engine._boolean(lambda: "", lambda: "false-page"), "", engine.__name__)
            self.assertEqual(engine._boolean(lambda: "true-page", lambda: ""), "true-page", engine.__name__)

    def test_failed_reproduction_rejected(self):
        for engine in _ENGINES:
            # a failed second send (None) must not pass as an empty page
            self.assertIsNone(engine._boolean(_once("", None), lambda: "false-page"), engine.__name__)
            self.assertIsNone(engine._boolean(lambda: "", _once("false-page", None)), engine.__name__)


class TestDetectionEmptyTemplate(unittest.TestCase):
    def _save(self, module, names):
        return dict((name, getattr(module, name)) for name in names if hasattr(module, name))

    def _restore(self, module, saved):
        for name, value in saved.items():
            setattr(module, name, value)

    def test_detection_keeps_empty_true_template(self):
        for module in (ldap, xpath, hql, odata, sparql):
            names = ("_boolean", "_originalValue", "_send", "_xpathConfirm", "evaluated", "_evaluated")
            saved = self._save(module, names)

            try:
                module._boolean = lambda truthy, falsy: ""
                module._originalValue = lambda place, parameter: "x"
                if hasattr(module, "_send"):
                    module._send = lambda *args, **kwargs: "false-page"
                if hasattr(module, "evaluated"):
                    module.evaluated = lambda *args, **kwargs: True
                if hasattr(module, "_evaluated"):
                    module._evaluated = lambda *args, **kwargs: True
                if hasattr(module, "_xpathConfirm"):
                    module._xpathConfirm = lambda *args, **kwargs: True

                template = module._detectBoolean(PLACE.GET, "q")[0]
                self.assertEqual(template, "", module.__name__)
                self.assertIsNotNone(template, module.__name__)
            finally:
                self._restore(module, saved)


class TestOracleEmptyModels(unittest.TestCase):
    def test_failed_reproduction_of_empty_model_disables_extraction(self):
        for module, make in (
            (ldap, lambda: ldap._makeOracle(PLACE.GET, "q", "*)")),
            (xpath, lambda: xpath._makeOracle(PLACE.GET, "q", xpath.Boundary("' OR ", "", True), "x")),
            (hql, lambda: hql._makeOracle(PLACE.GET, "q", hql.Boundary("' OR ", "", False), "x")),
            (odata, lambda: odata._makeOracle(PLACE.GET, "q", odata.Boundary("' OR ", ""))),
            (sparql, lambda: sparql._makeOracle(PLACE.GET, "q", sparql.Boundary("' OR ", "", 0))),
        ):
            savedSend = module._send
            hadSentinel = hasattr(module, "SENTINEL")
            savedSentinel = getattr(module, "SENTINEL", None)
            responses = iter(("", "false-page", None, "false-page"))

            try:
                module.SENTINEL = "sentinel"
                module._send = lambda *args, **kwargs: next(responses)
                self.assertIsNone(make(), module.__name__)
            finally:
                module._send = savedSend
                if hadSentinel:
                    module.SENTINEL = savedSentinel
                elif hasattr(module, "SENTINEL"):
                    delattr(module, "SENTINEL")


class TestNoSqlEmptyPages(unittest.TestCase):
    def test_mongo_empty_true_page(self):
        saved = nosql._proven
        nosql._proven = lambda truthy, falsy, twin, results=iter(("", None)): next(results)
        try:
            self.assertEqual(nosql._detectMongo(PLACE.GET, "q"), "")
        finally:
            nosql._proven = saved

    def test_reproduced_accepts_empty_page_and_rejects_failure(self):
        savedCode = nosql._lastCode
        try:
            nosql._lastCode = 200
            self.assertEqual(nosql._reproduced(_once("", "")), "")
            self.assertIsNone(nosql._reproduced(_once("", None)))
        finally:
            nosql._lastCode = savedCode


if __name__ == "__main__":
    unittest.main()
