#!/usr/bin/env python

"""
Custom injection-point delivery for the non-SQL engines: a marker inside a JSON/XML request body
(PLACE.CUSTOM_POST) must be located/replaced in place without corrupting the surrounding body, and
the rebuilt body must actually be submitted as the POST body (not dropped, and not a synthesized
'name=value' form string). Also pins SSTI Cookie parameter delivery.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.core.data import conf
from lib.core.data import kb
from lib.core.enums import HTTPMETHOD
from lib.core.enums import PLACE
from lib.core.enums import POST_HINT
from lib.utils import nonsql
from lib.techniques.hql import inject as hql
from lib.techniques.ldap import inject as ldap
from lib.techniques.nosql import inject as nosql
from lib.techniques.odata import inject as odata
from lib.techniques.sparql import inject as sparql
from lib.techniques.ssti import inject as ssti
from lib.techniques.xpath import inject as xpath
from lib.techniques.xslt import inject as xslt
from thirdparty.six.moves.urllib.parse import unquote


class TestCustomPostHelpers(unittest.TestCase):
    def setUp(self):
        self._saved = (conf.get("parameters"), conf.get("paramDict"), conf.get("skipXmlEncode"),
                       kb.get("customInjectionMark"), kb.get("postHint"), kb.get("postUrlEncode"))
        kb.customInjectionMark = "*"
        kb.postUrlEncode = True
        conf.skipXmlEncode = False
        conf.parameters = {}
        conf.paramDict = {}

    def tearDown(self):
        conf.parameters, conf.paramDict, conf.skipXmlEncode, kb.customInjectionMark, kb.postHint, kb.postUrlEncode = self._saved

    def _set(self, body, parameter, hint):
        conf.parameters = {PLACE.CUSTOM_POST: body}
        conf.paramDict = {PLACE.CUSTOM_POST: {parameter: body}}
        kb.postHint = hint

    def test_json_string_value_replacement_preserves_siblings(self):
        self._set('{"name":"x*","role":"user"}', "JSON name", POST_HINT.JSON)
        self.assertEqual(nonsql.customPostOriginalValue(PLACE.CUSTOM_POST, "JSON name"), "x")
        self.assertEqual(nonsql.customPostPayload(PLACE.CUSTOM_POST, "JSON name", 'x"y'),
                         '{"name":"x\\"y","role":"user"}')

    def test_json_marker_inside_value_preserves_suffix(self):
        self._set('{"name":"a*b"}', "JSON name", POST_HINT.JSON)
        self.assertEqual(nonsql.customPostOriginalValue(PLACE.CUSTOM_POST, "JSON name"), "a")
        self.assertEqual(nonsql.customPostPayload(PLACE.CUSTOM_POST, "JSON name", "a{{7*7}}"),
                         '{"name":"a{{7*7}}b"}')

    def test_xml_value_replacement_is_escaped(self):
        body = "<root><n>1*</n></root>"
        self._set(body, "XML (generic) n", POST_HINT.XML)
        self.assertEqual(nonsql.customPostOriginalValue(PLACE.CUSTOM_POST, "XML (generic) n"), "1")
        self.assertEqual(nonsql.customPostPayload(PLACE.CUSTOM_POST, "XML (generic) n", "1<x>&"),
                         "<root><n>1&lt;x&gt;&amp;</n></root>")

    def test_xml_value_with_quotes_is_replaced_whole(self):
        cases = [
            ("<root><n>O'Brien*</n></root>", "XML (generic) n", "O'Brien", "<root><n>O&apos;BrienX</n></root>"),
            ('<root><n>say "hi"*</n></root>', "XML (generic) n", 'say "hi"', '<root><n>say &quot;hi&quot;X</n></root>'),
            ("<root><item id='say \"hi\"*'/></root>", "XML (generic) id", 'say "hi"',
             "<root><item id='say &quot;hi&quot;X'/></root>"),
        ]
        for body, parameter, expectedOriginal, expectedPayload in cases:
            self._set(body, parameter, POST_HINT.XML)
            self.assertEqual(nonsql.customPostOriginalValue(PLACE.CUSTOM_POST, parameter), expectedOriginal, body)
            self.assertEqual(nonsql.customPostPayload(PLACE.CUSTOM_POST, parameter, expectedOriginal + "X"),
                             expectedPayload, body)

    def test_json_bare_values_are_quoted_on_replacement(self):
        for body, parameter, original, expected in (
            ('{"id":1.5*}', "JSON id", "1.5", '{"id":"PAYLOAD"}'),
            ('{"id":true*}', "JSON id", "true", '{"id":"PAYLOAD"}'),
            ('{"id":null*}', "JSON id", "null", '{"id":"PAYLOAD"}'),
            ('{"x":1,"id":2.5*}', "JSON id", "2.5", '{"x":1,"id":"PAYLOAD"}'),
            ("{'id':1.5*}", "JSON-like id", "1.5", "{'id':'PAYLOAD'}"),
        ):
            hint = POST_HINT.JSON_LIKE if parameter.startswith("JSON-like") else POST_HINT.JSON
            self._set(body, parameter, hint)
            self.assertEqual(nonsql.customPostOriginalValue(PLACE.CUSTOM_POST, parameter), original, body)
            self.assertEqual(nonsql.customPostPayload(PLACE.CUSTOM_POST, parameter, "PAYLOAD"), expected, body)

    def test_json_bare_number_replacement(self):
        self._set('{"id":1.5*}', "JSON id", POST_HINT.JSON)
        self.assertEqual(nonsql.customPostPayload(PLACE.CUSTOM_POST, "JSON id", "2.5"), '{"id":2.5}')

    def test_json_escaped_quote_value_replaced_whole(self):
        body = '{"name":"O\\"Brien*","role":"user"}'
        self._set(body, "JSON name", POST_HINT.JSON)
        self.assertEqual(nonsql.customPostOriginalValue(PLACE.CUSTOM_POST, "JSON name"), 'O"Brien')
        self.assertEqual(nonsql.customPostPayload(PLACE.CUSTOM_POST, "JSON name", 'O"BrienX'),
                         '{"name":"O\\"BrienX","role":"user"}')


class TestJsonBareValues(unittest.TestCase):
    """SQLi payload for a value outside of a string (e.g. number, boolean, null) has to be sent as a string (otherwise malformed)"""

    def test_payload(self):
        from lib.core.agent import agent

        saved = (conf.get("parameters"), conf.get("paramDict"), kb.get("customInjectionMark"), kb.get("postHint"), kb.injection.place, kb.injection.parameter)
        kb.customInjectionMark, kb.postHint, kb.injection.place, kb.injection.parameter = "*", POST_HINT.JSON, None, None
        try:
            for body, original in (
                ('{"id": 1*}', "1"),
                ('{"id": -1*, "b": 2}', "-1"),
                ('{"id": 1.5*}', "1.5"),
                ('{"id": true*}', "true"),
                ('{"id": null*}', "null"),
                ('{"id": [1*, 5]}', "1"),
                ('{"id": ["a", 5*]}', "5"),
                ('{"id": "1*"}', "1"),
                ('{"id": "a, 5*"}', "a, 5"),
                ('{"id": "luther*"}', "luther"),
            ):
                conf.parameters, conf.paramDict = {PLACE.CUSTOM_POST: body}, {PLACE.CUSTOM_POST: {"JSON id": body}}
                payload = agent.removePayloadDelimiters(agent.payload(PLACE.CUSTOM_POST, "JSON id", newValue=" AND 3=3", where=1))
                quoted = '%s*"' % original in body
                self.assertEqual(payload, body.replace("%s*" % original, "%s AND 3=3" % original if quoted else '"%s AND 3=3"' % original))
                self.assertEqual(agent.removePayloadDelimiters(agent.payload(PLACE.CUSTOM_POST, "JSON id", "", "7")), body.replace("%s*" % original, "7"))

            # quote of the value itself is relevant (i.e. not the first one inside of the body)
            kb.postHint = POST_HINT.JSON_LIKE
            for body, original, expected in (
                ("{a:'x', b:\"y*\"}", "y", "{a:'x', b:\"%s\"}"),
                ("{\"a\":'x*', \"b\":2}", "x", "{\"a\":'%s', \"b\":2}"),
                ("{\"a\":'x', \"b\":2*}", "2", "{\"a\":'x', \"b\":'%s'}"),
                ("{a:\"it's 5*\"}", "it's 5", "{a:\"%s\"}"),
            ):
                conf.parameters, conf.paramDict = {PLACE.CUSTOM_POST: body}, {PLACE.CUSTOM_POST: {"JSON-like b": body}}
                self.assertEqual(agent.removePayloadDelimiters(agent.payload(PLACE.CUSTOM_POST, "JSON-like b", newValue=" AND 3=3", where=1)), expected % ("%s AND 3=3" % original))
                self.assertEqual(agent.removePayloadDelimiters(agent.payload(PLACE.CUSTOM_POST, "JSON-like b", newValue="7 AND 3=3", where=3)), expected % "7 AND 3=3")
        finally:
            conf.parameters, conf.paramDict, kb.customInjectionMark, kb.postHint, kb.injection.place, kb.injection.parameter = saved

    def test_full_replacement_uses_whole_original_value(self):
        from lib.core.agent import agent
        from lib.core.enums import PAYLOAD

        saved = (conf.get("parameters"), conf.get("paramDict"), kb.get("customInjectionMark"), kb.get("postHint"), kb.injection.place, kb.injection.parameter)
        kb.customInjectionMark, kb.injection.place, kb.injection.parameter = "*", None, None
        try:
            for hint, body, expected in (
                (POST_HINT.XML, "<root><n>O'Brien*</n></root>", "<root><n>7</n></root>"),
                (POST_HINT.XML, '<root><n>a>b*</n></root>', "<root><n>7</n></root>"),
                (POST_HINT.XML, "<root><item id='say \"hi\"*'/></root>", "<root><item id='7'/></root>"),
                (POST_HINT.XML, "<root><!-- it's --><n>x*</n></root>", "<root><!-- it's --><n>7</n></root>"),
                (POST_HINT.XML, "<root><a><![CDATA[it's]]></a><n>x*</n></root>", "<root><a><![CDATA[it's]]></a><n>7</n></root>"),
                (POST_HINT.XML, "<root><n><![CDATA[it's*]]></n></root>", "<root><n><![CDATA[7]]></n></root>"),
                (POST_HINT.XML, "<?xml version='1.0'?><n>x*</n>", "<?xml version='1.0'?><n>7</n>"),
                (POST_HINT.JSON, '{"id":"O\\"Brien*"}', '{"id":"7"}'),
                (POST_HINT.JSON, '{"id":"a\\\\*"}', '{"id":"7"}'),
            ):
                kb.postHint = hint
                conf.parameters, conf.paramDict = {PLACE.CUSTOM_POST: body}, {PLACE.CUSTOM_POST: {"X": body}}
                self.assertEqual(agent.removePayloadDelimiters(agent.payload(PLACE.CUSTOM_POST, "X", "", "7", PAYLOAD.WHERE.REPLACE)), expected, body)
        finally:
            conf.parameters, conf.paramDict, kb.customInjectionMark, kb.postHint, kb.injection.place, kb.injection.parameter = saved


class TestNonSqlCustomPostDelivery(unittest.TestCase):
    _ENGINES = (
        ("hql", hql._send),
        ("ssti", ssti._send),
        ("sparql", sparql._send),
        ("odata", odata._send),
        ("xslt", xslt._send),
        ("ldap", ldap._send),
        ("xpath", xpath._send),
    )

    def setUp(self):
        self._saved = {
            "parameters": conf.get("parameters"), "paramDict": conf.get("paramDict"),
            "delay": conf.get("delay"), "verbose": conf.get("verbose"), "method": conf.get("method"),
            "cookieDel": conf.get("cookieDel"), "paramDel": conf.get("paramDel"),
            "skipXmlEncode": conf.get("skipXmlEncode"), "data": conf.get("data"),
            "customInjectionMark": kb.get("customInjectionMark"), "postHint": kb.get("postHint"),
            "postUrlEncode": kb.get("postUrlEncode"),
            "getPage": hql.Request.__dict__["getPage"], "getPage2": ssti.Request.__dict__["getPage"],
            "getPage3": sparql.Request.__dict__["getPage"], "getPage4": odata.Request.__dict__["getPage"],
            "getPage5": xslt.Request.__dict__["getPage"], "getPage6": ldap.Request.__dict__["getPage"],
            "getPage7": xpath.Request.__dict__["getPage"],
        }
        conf.delay, conf.verbose = 0, 0
        conf.method = HTTPMETHOD.POST
        conf.cookieDel = conf.paramDel = None
        conf.skipXmlEncode = False
        kb.customInjectionMark = "*"
        kb.postUrlEncode = True

    def tearDown(self):
        hql.Request.getPage = self._saved["getPage"]
        ssti.Request.getPage = self._saved["getPage2"]
        sparql.Request.getPage = self._saved["getPage3"]
        odata.Request.getPage = self._saved["getPage4"]
        xslt.Request.getPage = self._saved["getPage5"]
        ldap.Request.getPage = self._saved["getPage6"]
        xpath.Request.getPage = self._saved["getPage7"]
        conf.parameters = self._saved["parameters"]
        conf.paramDict = self._saved["paramDict"]
        conf.delay, conf.verbose, conf.method = self._saved["delay"], self._saved["verbose"], self._saved["method"]
        conf.cookieDel, conf.paramDel = self._saved["cookieDel"], self._saved["paramDel"]
        conf.skipXmlEncode, conf.data = self._saved["skipXmlEncode"], self._saved["data"]
        kb.customInjectionMark, kb.postHint, kb.postUrlEncode = (
            self._saved["customInjectionMark"], self._saved["postHint"], self._saved["postUrlEncode"])

    def _capture(self, module):
        seen = []

        def getPage(**kwargs):
            seen.append(kwargs)
            return "ok", {}, 200

        module.Request.getPage = staticmethod(getPage)
        return seen

    def test_every_engine_sends_replaced_json_custom_post_body(self):
        body = '{"name":"x*","role":"user"}'
        conf.parameters = {PLACE.CUSTOM_POST: body}
        conf.paramDict = {PLACE.CUSTOM_POST: {"JSON name": body}}
        kb.postHint = POST_HINT.JSON

        for name, send in self._ENGINES:
            module = {"hql": hql, "ssti": ssti, "sparql": sparql, "odata": odata,
                      "xslt": xslt, "ldap": ldap, "xpath": xpath}[name]
            seen = self._capture(module)
            original = getattr(module, "_originalValue")(PLACE.CUSTOM_POST, "JSON name")
            self.assertEqual(original, "x", "%s original value" % name)
            page = send(PLACE.CUSTOM_POST, "JSON name", original + "{{7*7}}")
            self.assertEqual(page, "ok", "%s send result" % name)
            self.assertEqual(len(seen), 1, "%s request count" % name)
            self.assertEqual(seen[0].get("post"), '{"name":"x{{7*7}}","role":"user"}', name)
            self.assertIsNone(seen[0].get("get"), name)
            self.assertEqual(conf.parameters[PLACE.CUSTOM_POST], body, "%s must not corrupt conf.parameters" % name)

    def test_ssti_cookie_parameter_is_actually_sent(self):
        conf.parameters = {PLACE.GET: "id=1", PLACE.COOKIE: "x=test"}
        conf.paramDict = {PLACE.GET: {"id": "1"}, PLACE.COOKIE: {"x": "test"}}
        kb.postHint = None
        seen = self._capture(ssti)
        page = ssti._send(PLACE.COOKIE, "x", "test{{7*7}}")
        self.assertEqual(page, "ok")
        self.assertEqual(len(seen), 1)
        self.assertEqual(unquote(seen[0].get("cookie")), "x=test{{7*7}}")
        self.assertEqual(conf.parameters[PLACE.COOKIE], "x=test")


class TestOriginalValueIsNotDoubleEncoded(unittest.TestCase):
    """Special characters inside of parameters are kept URL encoded (e.g. 'q=C%2B%2B'), hence need to be decoded before being encoded again"""

    def test_round_trip(self):
        import importlib
        from lib.core.data import conf
        from lib.core.enums import PLACE

        old = conf.parameters
        try:
            for place in (PLACE.GET, PLACE.POST):
                conf.parameters = {place: "q=C%2B%2B 50%25&z=1"}
                for name in ("hql", "nosql", "odata", "sparql", "ssti", "xpath", "xslt"):
                    engine = importlib.import_module("lib.techniques.%s.inject" % name)
                    self.assertEqual(engine._originalValue(place, "q"), "C++ 50%", name)
        finally:
            conf.parameters = old


class TestNonAsciiValue(unittest.TestCase):
    """Python 2's own quote() fails with KeyError on non-ASCII characters, while its unquote() returns a character for each byte"""

    def test_sent_value(self):
        saved = conf.get("parameters"), conf.get("paramDict"), nosql.Request.__dict__["getPage"]
        sent = []

        def getPage(*args, **kwargs):
            sent.append(kwargs.get("get") or kwargs.get("post") or "".join(conf.parameters.values()))
            return "x", None, 200

        try:
            nosql.Request.getPage = staticmethod(getPage)
            for place, value in ((PLACE.GET, u"J\xf6rg"), (PLACE.POST, u"J%C3%B6rg")):
                for engine in (hql, ldap, nosql, odata, sparql, ssti, xpath, xslt):
                    conf.parameters, conf.paramDict = {place: u"name=%s" % value}, {place: {"name": value}}
                    del sent[:]
                    original = engine._originalValue(place, "name")
                    self.assertEqual(original, u"J\xf6rg", (engine.__name__, place))
                    (engine._fetchValue if engine is nosql else engine._send)(place, "name", original)
                    self.assertEqual(sent, ["name=J%C3%B6rg"], (engine.__name__, place))
        finally:
            conf.parameters, conf.paramDict, nosql.Request.getPage = saved[0], saved[1], saved[2]


class TestSkipParameter(unittest.TestCase):
    """Options '-p', '--skip' and '--param-exclude'"""

    def test_options(self):
        saved = (conf.get("testParameter"), conf.get("skip"), conf.get("paramExclude"))
        try:
            for testParameter, skip, paramExclude, place, parameter, expected in (
                (None, None, None, PLACE.GET, "id", False),
                (["id"], None, None, PLACE.GET, "id", False),
                (["id"], None, None, PLACE.GET, "name", True),
                (["id"], None, None, PLACE.CUSTOM_POST, "JSON id", False),
                (["id"], None, None, PLACE.CUSTOM_POST, "XML (generic) id", False),
                (["id"], ["id"], None, PLACE.GET, "id", False),
                (None, ["id"], None, PLACE.GET, "id", True),
                (None, ["id"], None, PLACE.CUSTOM_POST, "JSON id", True),
                (None, ["id"], None, PLACE.GET, "name", False),
                (None, ["cookie"], None, PLACE.COOKIE, "id", True),
                (None, None, "token|session", PLACE.GET, "mytoken", True),
                (None, None, "token|session", PLACE.GET, "id", False),
                (None, None, "cookie", PLACE.COOKIE, "id", True),
            ):
                conf.testParameter, conf.skip, conf.paramExclude = testParameter, skip, paramExclude
                self.assertEqual(nonsql.skipParameter(place, parameter), expected, (testParameter, skip, paramExclude, parameter))
        finally:
            conf.testParameter, conf.skip, conf.paramExclude = saved


class TestParameterDelimiter(unittest.TestCase):
    def test_options(self):
        # options '--param-del' and '--cookie-del'
        saved = (conf.get("paramDel"), conf.get("cookieDel"), conf.get("parameters"), conf.get("paramDict"))
        try:
            for engine in (hql, ldap, nosql, odata, sparql, ssti, xpath, xslt):
                conf.paramDel, conf.cookieDel = None, None
                self.assertEqual((engine._delim(PLACE.GET), engine._delim(PLACE.COOKIE)), ('&', ';'), engine.__name__)
                conf.paramDel, conf.cookieDel = ';', '|'
                self.assertEqual((engine._delim(PLACE.GET), engine._delim(PLACE.COOKIE)), (';', '|'), engine.__name__)
        finally:
            conf.paramDel, conf.cookieDel, conf.parameters, conf.paramDict = saved


if __name__ == "__main__":
    unittest.main()
