#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Conditions of the payload/retrieval engines (agent.py, union/use.py, error/use.py, comparison.py) which
were not covered by any other test (i.e. found by breaking them one at a time)
"""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms
bootstrap()

import lib.techniques.error.use as eu
import lib.techniques.union.use as uu

from lib.core.agent import agent
from lib.core.common import escapePostHintValue
from lib.core.common import getCurrentThreadData
from lib.core.common import setTechnique
from lib.core.data import conf, kb
from lib.core.datatype import AttribDict
from lib.core.enums import PAYLOAD, PLACE, POST_HINT
from lib.core.settings import PAYLOAD_DELIMITER
from lib.core.settings import UPPER_RATIO_BOUND
from lib.request.comparison import comparison


class _Base(unittest.TestCase):
    CONF = ("base64Parameter", "binaryFields", "disableJson", "encoding", "forcePartial", "hashDB", "hexConvert", "limitStart", "limitStop", "noCast", "noEscape", "parameters", "paramDict", "reportJson", "string", "notString", "regexp", "code", "skipXmlEncode", "titles", "textOnly")
    KB = ("bruteMode", "customInjectionMark", "dbmsVersion", "dynamicMarkings", "dynamicStructure", "errorChunkLength", "errorIsNone", "forcePartialUnion", "forceWhere", "jsonAggMode", "matchRatio", "negativeLogic", "nullConnection", "pageTemplate", "postHint", "skipSeqMatcher", "testMode")

    def setUp(self):
        self._conf = dict((_, conf.get(_)) for _ in self.CONF)
        self._kb = dict((_, kb.get(_)) for _ in self.KB)
        self._injection = (kb.injection.place, kb.injection.parameter, kb.injection.data)
        self._technique = getCurrentThreadData().technique
        self._functions = (eu.Request.__dict__["queryPage"], eu.Request.__dict__["checkInband"], uu._oneShotUnionUse, uu.initTechnique)
        for _ in self.CONF:
            conf[_] = None

    def tearDown(self):
        conf.update(self._conf)
        kb.update(self._kb)
        kb.injection.place, kb.injection.parameter, kb.injection.data = self._injection
        setTechnique(self._technique)
        eu.Request.queryPage, eu.Request.checkInband = self._functions[:2]
        uu._oneShotUnionUse, uu.initTechnique = self._functions[2:]
        reset_dbms()


class TestBareJsonValue(_Base):
    def _payload(self, body, newValue, hint):
        conf.parameters, conf.paramDict = {PLACE.CUSTOM_POST: body}, {PLACE.CUSTOM_POST: {"#1*": body}}
        kb.customInjectionMark, kb.postHint = '*', hint
        return agent.payload(place=PLACE.CUSTOM_POST, parameter="#1*", newValue=newValue, where=PAYLOAD.WHERE.ORIGINAL).replace(PAYLOAD_DELIMITER, "")

    def test_quoting(self):
        # payload inside of an unquoted value has to be turned into a string, or body is not a valid JSON anymore
        for body, hint, expected in (
            ('{"id":1*,"x":2}', POST_HINT.JSON, '{"id":"1 AND 1=1","x":2}'),
            ('{"id": true*}', POST_HINT.JSON, '{"id": "true AND 1=1"}'),
            ('[-1.5*,2]', POST_HINT.JSON, '["-1.5 AND 1=1",2]'),
            ("{id:1*}", POST_HINT.JSON_LIKE, "{id:'1 AND 1=1'}"),
            ('{"id":"1*"}', POST_HINT.JSON, '{"id":"1 AND 1=1"}'),
        ):
            self.assertEqual(self._payload(body, " AND 1=1", hint), expected)

    def test_escaping(self):
        conf.skipXmlEncode = False
        for hint, expected in (
            (POST_HINT.JSON, 'a\'b\\"c\\\\d'),
            (POST_HINT.JSON_LIKE, 'a\\\'b"c\\\\d'),
            (POST_HINT.XML, 'a&apos;b&quot;c\\d'),
            (None, 'a\'b"c\\d'),
        ):
            kb.postHint = hint
            self.assertEqual(escapePostHintValue('a\'b"c\\d'), expected)


class TestLimit(_Base):
    def test_condition(self):
        for dbms, query, expected in (
            ("CrateDB", "SELECT a FROM t OFFSET 2 LIMIT 3", ("SELECT a FROM t", True, 2, 5)),
            ("PostgreSQL", "SELECT a FROM t LIMIT 3 OFFSET 2", ("SELECT a FROM t", True, 2, 5)),
            ("Sybase", "SELECT TOP 5 a FROM t ORDER BY a", ("SELECT a FROM t ORDER BY a", True, 0, 5)),    # TOP can't be used inside of a subquery
            ("Sybase", "SELECT TOP 1 a FROM t ORDER BY a", ("SELECT a FROM t ORDER BY a", True, 0, 1)),
        ):
            set_dbms(dbms)
            expression, limitCond, _, startLimit, stopLimit = agent.limitCondition(query)
            self.assertEqual((expression, limitCond, startLimit, stopLimit), expected)

    def test_hsqldb_ordering(self):
        set_dbms("HSQLDB")
        for query, expected in (
            ("SELECT a FROM t", "SELECT LIMIT 2 1 a FROM t ORDER BY a"),
            ('SELECT a FROM t ORDER BY "b c" DESC, d', 'SELECT LIMIT 2 1 a FROM t ORDER BY "b c" DESC, d'),
            ("SELECT a FROM (SELECT a FROM t ORDER BY b) x", "SELECT LIMIT 2 1 a FROM (SELECT a FROM t ORDER BY b) x"),
            ("SELECT DISTINCT(a) FROM t", "SELECT DISTINCT(a) FROM t ORDER BY 1 LIMIT 1 OFFSET 2"),
        ):
            self.assertEqual(agent.limitQuery(2, query, "a"), expected)


class TestUnionAggregation(_Base):
    def _run(self, dbms, expression):
        seen = []
        set_dbms(dbms)
        setTechnique(PAYLOAD.TECHNIQUE.UNION)
        kb.injection.data = {PAYLOAD.TECHNIQUE.UNION: AttribDict({"where": PAYLOAD.WHERE.ORIGINAL, "vector": None})}
        kb.forcePartialUnion = False
        kb.counters.setdefault(PAYLOAD.TECHNIQUE.UNION, 0)
        uu.initTechnique = lambda *args: None
        uu._oneShotUnionUse = lambda expression, *args, **kwargs: seen.append(expression) or "%s7%s" % (kb.chars.start, kb.chars.stop)
        uu.unionUse(expression)
        return seen

    def test_aggregates_are_not_nested(self):
        # e.g. JSON_ARRAYAGG(MAX(id)) is not valid
        self.assertIn("JSON_ARRAYAGG(", self._run("MySQL", "SELECT id FROM t")[0])
        for expression in ("SELECT MAX(id) FROM t", "SELECT MIN(id) FROM t", "SELECT COUNT(id) FROM t"):
            self.assertEqual(self._run("MySQL", expression), [expression])

        # while the literal is not a call
        self.assertIn("JSON_ARRAYAGG(", self._run("MySQL", "SELECT id FROM t WHERE a='MAX(id)'")[0])


class TestErrorRetrieval(_Base):
    def setUp(self):
        _Base.setUp(self)
        conf.parameters, conf.paramDict, conf.base64Parameter = {PLACE.GET: "id=1"}, {PLACE.GET: {"id": "1"}}, ()
        kb.testMode, kb.bruteMode, kb.forceWhere, kb.errorChunkLength = False, False, None, 0
        kb.injection.place, kb.injection.parameter = PLACE.GET, "id"
        kb.injection.data = {PAYLOAD.TECHNIQUE.ERROR: AttribDict({"vector": "AND X([QUERY])", "where": PAYLOAD.WHERE.ORIGINAL, "comment": "", "prefix": "", "suffix": ""})}
        setTechnique(PAYLOAD.TECHNIQUE.ERROR)
        set_dbms("MySQL")

    def _run(self, answer, *args):
        self.payloads = []

        def oracle(payload=None, *args, **kwargs):
            self.payloads.append(payload)
            return answer(payload), {}, 200

        eu.Request.queryPage = staticmethod(oracle)
        return eu._oneShotErrorUse(*args)

    def test_chunk_is_halved_in_case_of_trimmed_output(self):
        # multi-byte characters take more space than the ones used for the calculation of the chunk length
        secret = u"0123\u0161\u0111\u010d\u0107\u017e567890123456789"
        kb.errorChunkLength = 12

        def answer(payload):
            offset, length = (int(_) for _ in re.search(r"MID\(.+?,(\d+),(\d+)\)", payload).groups())
            value = secret[offset - 1:][:length]
            return u"'%s%s" % (kb.chars.start, value + kb.chars.stop + "'" if len(value.encode("utf8")) <= 12 else value[:8])

        self.assertEqual(self._run(answer, "SELECT a FROM t", "a"), secret)

    def test_empty_response_is_retried_once(self):
        eu.Request.checkInband = staticmethod(lambda *args, **kwargs: True)
        self.assertEqual(self._run(lambda payload: "'%s7%s'" % (kb.chars.start, kb.chars.stop) if len(self.payloads) > 1 else "", "SELECT 7"), "7")
        self.assertIsNone(self._run(lambda payload: "", "SELECT 7"))
        self.assertEqual(len(self.payloads), 2)

    def test_h2_escaping(self):
        for version, expected in (("2", u'a"\u0161\n\\'), ("1.4", u'a""\\0161\\000a\\\\')):
            set_dbms("H2")
            kb.dbmsVersion = [version]
            self.assertEqual(self._run(lambda payload: u'"%sa""\\0161\\000a\\\\%s"' % (kb.chars.start, kb.chars.stop), "SELECT a"), expected)


class TestDynamicStructure(_Base):
    def test_structure_is_ignored_for_restricted_comparison(self):
        # difference in structure must not matter when only the title (or text) is being compared
        template = u"<html><title>t</title><body><p>%s</p></body></html>" % ("hello " * 200)
        page = template.replace("</body>", "<i class='x'></i></body>")
        threadData = getCurrentThreadData()
        saved = dict((_, getattr(threadData, _)) for _ in ("lastPageTemplate", "lastPageTemplateStructural", "lastPageTemplateCleaned", "lastPageTemplateJsonMin") if hasattr(threadData, _))
        try:
            kb.pageTemplate, kb.negativeLogic, kb.nullConnection, kb.dynamicMarkings, kb.skipSeqMatcher, kb.errorIsNone = template, False, None, [], False, False    # Note: page can be marked as an erroneous one by a previous test
            for dynamicStructure, option, equal in ((True, None, False), (True, "titles", True), (True, "textOnly", True), (False, None, True)):
                kb.dynamicStructure = dynamicStructure
                conf.titles = conf.textOnly = False
                if option:
                    conf[option] = True
                threadData.lastPageTemplate = None
                kb.cache.comparison = {}
                kb.matchRatio = None
                self.assertEqual(comparison(page, None, 200, getRatioValue=True) > UPPER_RATIO_BOUND, equal, option)
        finally:
            for _ in saved:
                setattr(threadData, _, saved[_])


if __name__ == "__main__":
    unittest.main()
