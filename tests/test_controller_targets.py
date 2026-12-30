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
from thirdparty import six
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
            place, value = (PLACE.POST, conf.data) if conf.data else (PLACE.GET, _.query)
            conf.parameters, conf.paramDict = {place: value}, {place: dict([value.split('=')])}
            kb.injection, kb.injections = InjectionDict(), []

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

    def test_forms_of_the_vulnerable_page(self):
        # injection found in one of the requests doesn't say anything about the others for the same page
        names = ("checkSqlInjection", "action", "_showInjections", "_saveToHashDB", "_saveToResultsFile", "heuristicCheckSqlInjection")
        saved, known = dict((_, getattr(controller, _)) for _ in names), dict((_, kb.get(_)) for _ in ("injection", "skipVulnHost"))
        saved["readInput"], seen = controller.readInput, []

        def _check(place, parameter, value):
            seen.append((conf.method, conf.data))
            retVal = InjectionDict()
            retVal.place, retVal.parameter = place, parameter
            retVal.data[1] = {}
            return retVal

        try:
            for name in names[1:-1]:
                setattr(controller, name, lambda *args, **kwargs: None)
            controller.checkSqlInjection = _check
            controller.readInput = lambda message, *args, **kwargs: 'Y' if "want to test this URL" in message else False
            url = "http://t:81/?id=1"
            self._run(*[(url, method, data, None, None) for method, data in ((None, None), ("POST", "id=1"), ("POST", "id=2"), ("POST", "name=1"))], smart=False)
            self.assertEqual(seen, [(None, None), ("POST", "id=1"), ("POST", "name=1")])
        finally:
            for name, value in saved.items():
                setattr(controller, name, value)
            kb.update(known)

    def test_fill_blank_fields(self):
        batch, conf.batch = conf.batch, True
        try:
            for value, regex in (("name=&username=Smith&user_name=", r"\Aname=\w+&username=Smith&user_name=\w+\Z"), ("csrf_token=abc&token=&user_id=&a=", r"\Acsrf_token=abc&token=\w+&user_id=\d+&a=\w+\Z"), ("__VIEWSTATE=&ctl00$name=&a=", r"\A__VIEWSTATE=&ctl00\$name=&a=[A-Za-z]+\Z"), ("a=1&b=2", r"\Aa=1&b=2\Z")):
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

            for query, forms, csrfToken, expected in (("page=a+b&id=2&token=x", None, None, None), ("page=c&id=1&token=x", None, None, "'page'"), ("page=c&id=1&token=x", True, None, None), ("page=a%20b&id=1&token=y", None, "token", None), ("page=c&id=1&&token=y", None, None, "'page, token'"), ("page=a", None, None, None), ("page=a&id=1&token=x", None, None, "'page'")):
                del messages[:]
                conf.parameters, conf.forms, conf.csrfToken = {PLACE.GET: query}, forms, csrfToken
                controller._showInjections()
                self.assertEqual(len(messages), 1 if expected else 0, query)
                self.assertIn(expected or "", "".join(messages))
        finally:
            controller.logger.warning = savedWarning
            conf.update(savedConf)
            kb.update(savedKb)


class TestResultsFile(unittest.TestCase):
    def test_lines(self):
        savedConf, savedKb = dict((_, conf.get(_)) for _ in ("resultsFP", "url", "csvDel")), dict((_, kb.get(_)) for _ in ("injections", "falsePositives", "originalUrls"))

        def injection(place, parameter, techniques, *notes):
            retVal = InjectionDict()
            retVal.place, retVal.parameter, retVal.notes = place, parameter, list(notes)
            retVal.data = dict((_, None) for _ in techniques)
            return retVal

        try:
            kb.injections, kb.falsePositives = [injection(PLACE.GET, "id", (6, 1)), injection(PLACE.GET, "id", (5,)), injection(None, None, ())], [injection(PLACE.POST, "a,b", (1,), "false positive")]
            for conf.url, conf.csvDel, expected in (("http://t/?id=1*", ',', ['"http://t/?a=1,2",GET,id,BTU,', '"http://t/?a=1,2",POST,"a,b",B,false positive']), ("http://t/?id=2", ';', ["http://t/?id=2;GET;id;BTU;", 'http://t/?id=2;POST;a,b;B;false positive'])):
                conf.resultsFP, kb.originalUrls = six.StringIO(), {"http://t/?id=1*": "http://t/?a=1,2"}
                controller._saveToResultsFile()
                self.assertEqual(sorted(conf.resultsFP.getvalue().splitlines()), expected)
        finally:
            conf.update(savedConf)
            kb.update(savedKb)


class TestAutoWafBypass(unittest.TestCase):
    def test_technique(self):
        savedConf, savedKb = conf.technique, dict((_, kb.get(_)) for _ in ("tamperFunctions", "droppingRequests", "identifiedWafs"))
        saved, seen = controller.checkSqlInjection, []

        def check(place, parameter, value):
            seen.append(conf.technique)
            retVal = InjectionDict()
            if successful and len(seen) == 2:
                retVal.place = place
            return retVal

        try:
            controller.checkSqlInjection = check
            kb.droppingRequests, kb.identifiedWafs = False, set()

            # Note: only a (quick) boolean-based check, except if that technique should not be used
            for technique, expected in (([], [1]), ([1, 5], [1]), ([6], [6])):
                for successful in (True, False):
                    del seen[:]
                    conf.technique, kb.tamperFunctions = technique, ["original"]
                    retVal = controller._autoWafBypass(PLACE.GET, "id", '1')
                    self.assertEqual(seen, [expected] * len(seen))
                    self.assertEqual(conf.technique, technique)
                    self.assertEqual((retVal is not None, len(seen) == 2, kb.tamperFunctions != ["original"]), (successful,) * 3)
        finally:
            controller.checkSqlInjection, conf.technique = saved, savedConf
            kb.update(savedKb)


if __name__ == "__main__":
    unittest.main()
