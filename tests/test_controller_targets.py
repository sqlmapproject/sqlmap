#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Bookkeeping of (already) tested targets in multi-target runs (lib/controller/controller.py)
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

import lib.controller.controller as controller
from lib.core.data import conf
from lib.core.data import kb
from lib.core.enums import PLACE
from thirdparty.six.moves.urllib.parse import urlsplit


class TestMultipleTargets(unittest.TestCase):
    STUBS = ("initTargetEnv", "parseTargetUrl", "setupTargetEnv", "checkConnection", "checkWaf", "checkJWT", "heuristicCheckSqlInjection")
    CONF = ("url", "method", "data", "cookie", "httpHeaders", "hostname", "port", "path", "parameters", "paramDict", "testParameter", "paramFilter", "skip", "rParam", "technique", "smart", "level", "multipleTargets", "scope")
    KB = ("targets", "testedParams", "vulnHosts", "injections", "processUserMarks", "postHint")

    def setUp(self):
        self._stubs = dict((_, getattr(controller, _)) for _ in self.STUBS)
        self._conf = dict((_, conf.get(_)) for _ in self.CONF)
        self._kb = dict((_, kb.get(_)) for _ in self.KB)

    def tearDown(self):
        for name, value in self._stubs.items():
            setattr(controller, name, value)
        conf.update(self._conf)
        kb.update(self._kb)

    def _run(self, *urls):
        tested = []

        def _parse():
            _ = urlsplit(conf.url)
            conf.hostname, conf.port, conf.path = _.hostname, _.port or 80, _.path
            conf.parameters, conf.paramDict = {PLACE.GET: _.query}, {PLACE.GET: dict([_.query.split('=')])}

        for name in self.STUBS:
            setattr(controller, name, lambda *args, **kwargs: True)

        controller.parseTargetUrl = _parse
        controller.heuristicCheckSqlInjection = lambda place, parameter: tested.append(conf.url)

        conf.update({"url": None, "httpHeaders": [], "testParameter": [], "paramFilter": [], "skip": [], "rParam": [], "technique": [], "smart": True, "level": 1, "multipleTargets": True, "scope": '.'})
        kb.update({"targets": [(_, None, None, None, None) for _ in urls], "testedParams": set(), "vulnHosts": set(), "injections": [], "processUserMarks": None, "postHint": None})
        controller.start()

        return tested

    def test_same_host_different_port(self):
        urls = ["http://t:81/?id=1", "http://t:82/?id=1"]
        self.assertEqual(self._run(*urls), urls)

    def test_same_target_once(self):
        self.assertEqual(self._run("http://t:81/?id=1", "http://t:81/?id=2"), ["http://t:81/?id=1"])


if __name__ == "__main__":
    unittest.main()
