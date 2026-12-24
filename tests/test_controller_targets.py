#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Bookkeeping of (already) tested targets in multi-target runs (lib/controller/controller.py)
"""

import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

import lib.controller.controller as controller
import lib.core.option as option
from lib.core.data import conf
from lib.core.data import kb
from lib.core.datatype import AttribDict
from lib.core.datatype import InjectionDict
from lib.core.enums import HASHDB_KEYS
from lib.core.enums import PLACE
from thirdparty.six.moves.urllib.parse import urlsplit


class TestMultipleTargets(unittest.TestCase):
    STUBS = ("initTargetEnv", "parseTargetUrl", "setupTargetEnv", "checkConnection", "checkWaf", "checkJWT", "heuristicCheckSqlInjection")
    CONF = ("url", "method", "data", "cookie", "httpHeaders", "hostname", "port", "path", "parameters", "paramDict", "testParameter", "paramFilter", "skip", "rParam", "technique", "smart", "level", "multipleTargets", "scope", "agent", "randomAgent", "mobile", "referer", "host")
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

    def _run(self, *urls, **options):
        tested = []

        def _parse():
            _ = urlsplit(conf.url)
            conf.hostname, conf.port, conf.path = _.hostname, _.port or 80, _.path
            conf.parameters, conf.paramDict = {PLACE.GET: _.query}, {PLACE.GET: dict([_.query.split('=')])}

        for name in self.STUBS:
            setattr(controller, name, lambda *args, **kwargs: True)

        controller.parseTargetUrl = _parse
        controller.heuristicCheckSqlInjection = lambda place, parameter: tested.append(conf.url)

        conf.update({"url": None, "httpHeaders": options.pop("httpHeaders", []), "testParameter": [], "paramFilter": [], "skip": [], "rParam": [], "technique": [], "smart": True, "level": 1, "multipleTargets": True, "scope": '.'})
        conf.update(options)
        kb.update({"targets": [_ if isinstance(_, tuple) else (_, None, None, None, None) for _ in urls], "testedParams": set(), "vulnHosts": set(), "injections": [], "processUserMarks": None, "postHint": None})
        controller.start()

        return tested

    def test_same_host_different_port(self):
        urls = ["http://t:81/?id=1", "http://t:82/?id=1"]
        self.assertEqual(self._run(*urls), urls)

    def test_explicit_headers_override_target_ones(self):
        target = ("http://t:81/?id=1", None, None, None, (("User-Agent", "file"), ("Referer", "file"), ("Host", "file")))
        headers = [("User-Agent", "user"), ("Referer", "user"), ("Host", "user")]
        for custom, expected in (({"agent": "user"}, ("user", "file", "file")), ({"referer": "user", "host": "user"}, ("file", "user", "user"))):
            options = dict({"agent": None, "randomAgent": None, "mobile": None, "referer": None, "host": None}, **custom)
            self._run(target, httpHeaders=list(headers), **options)
            self.assertEqual(tuple(dict(conf.httpHeaders)[_] for _ in ("User-Agent", "Referer", "Host")), expected)

    def test_explicit_cookie_overrides_logged_one(self):
        handle, path = tempfile.mkstemp()
        os.write(handle, b"GET /?id=1 HTTP/1.1\r\nHost: t\r\nCookie: a=log\r\n\r\n")
        os.close(handle)
        saved = conf.logFile
        try:
            for cookie, expected in ((None, "a=log"), ("a=user", "a=user")):
                conf.logFile, conf.cookie, conf.scope, kb.targets = path, cookie, None, set()
                option._setMultipleTargets()
                self.assertEqual([_[3] for _ in kb.targets], [expected])
        finally:
            conf.logFile = saved
            os.remove(path)

    def test_prompt_shows_the_used_method(self):
        saved, messages = controller.readInput, []
        controller.readInput = lambda message, *args, **kwargs: messages.append(message) or 'N'
        try:
            for method, data, expected in ((None, None, "GET"), (None, "id=1", "POST"), ("PUT", "id=1", "PUT")):
                self._run(("http://t:81/?id=1", method, data, None, None), scope=None)
                self.assertIn("\n%s http://t:81/?id=1" % expected, messages[-1])
        finally:
            controller.readInput = saved

    def test_same_target_once(self):
        self.assertEqual(self._run("http://t:81/?id=1", "http://t:81/?id=2"), ["http://t:81/?id=1"])

    def test_fill_blank_fields(self):
        batch, conf.batch = conf.batch, True
        try:
            for value, regex in (("name=&username=Smith&user_name=", r"\Aname=\w+&username=Smith&user_name=\w+\Z"), ("csrf_token=abc&token=&user_id=&a=", r"\Acsrf_token=abc&token=\w+&user_id=\d+&a=\w+\Z"), ("a=1&b=2", r"\Aa=1&b=2\Z")):
                self.assertTrue(re.search(regex, controller._randomFillBlankFields(value)), value)
        finally:
            conf.batch = batch

    def test_blocked_payloads_are_mentioned(self):
        messages = []
        savedConf, savedKb = dict((_, conf.get(_)) for _ in ("tamper", "randomAgent")), dict((_, kb.get(_)) for _ in ("httpErrorCodes", "identifiedWafs", "wafBypass"))
        savedRetrieve, savedError = controller.hashDBRetrieve, controller.logger.error

        try:
            conf.tamper = conf.randomAgent = None
            kb.identifiedWafs = set()
            kb.httpErrorCodes = {403: 11, 500: 3}
            controller.logger.error = lambda message, *args: messages.append(message)

            for detected in (True, False):
                kb.wafBypass = detected
                controller.hashDBRetrieve = lambda key, *args: detected if key == HASHDB_KEYS.CHECK_WAF_RESULT else None
                self._run("http://t:81/?id=1")

            self.assertEqual(len(messages), 2)
            self.assertIn("blocked responses: 11", messages[0])
            self.assertNotIn("--random-agent", messages[0])
            self.assertIn("If you suspect", messages[1])
            self.assertIn("--random-agent", messages[1])
        finally:
            controller.hashDBRetrieve, controller.logger.error = savedRetrieve, savedError
            conf.update(savedConf)
            kb.update(savedKb)


class TestResumedSessionOfOtherPage(unittest.TestCase):
    """Session is bound to the path only, hence user has to know when it was made for (e.g.) other 'page' of 'index.php'"""

    def test_warning(self):
        savedConf = dict((_, conf.get(_)) for _ in ("parameters", "paramDel", "forms", "csrfToken", "dumper", "hashDBFile", "tamper", "hpp", "freshQueries", "api", "reportJson", "wizard"))
        savedKb = dict((_, kb.get(_)) for _ in ("injections", "testQueryCount"))
        savedWarning, messages = controller.logger.warning, []

        injection = InjectionDict()
        injection.place, injection.parameter = PLACE.GET, "id"
        injection.data = {1: AttribDict({"payload": "page=a b&id=1 AND 1=1&token=x", "title": "", "vector": "", "comment": ""})}

        try:
            conf.update(dict.fromkeys(savedConf))
            conf.dumper = AttribDict({"string": lambda *args, **kwargs: None})
            kb.injections, kb.testQueryCount = [injection], 0
            controller.logger.warning = messages.append

            for query, forms, csrfToken, expected in (("page=a+b&id=2&token=x", None, None, None), ("page=c&id=1&token=x", None, None, "'page'"), ("page=c&id=1&token=x", True, None, None), ("page=a%20b&id=1&token=y", None, "token", None)):
                del messages[:]
                conf.parameters, conf.forms, conf.csrfToken = {PLACE.GET: query}, forms, csrfToken
                controller._showInjections()
                self.assertEqual(len(messages), 1 if expected else 0, query)
                self.assertIn(expected or "", "".join(messages))
        finally:
            controller.logger.warning = savedWarning
            conf.update(savedConf)
            kb.update(savedKb)


if __name__ == "__main__":
    unittest.main()
