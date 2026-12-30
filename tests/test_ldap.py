#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Offline, deterministic tests for the LDAP injection engine. Mock oracles stand in for the
HTTP/LDAP layer so detection, fingerprinting, blind inference, and output formatting can
be exercised without a live target.
"""

import unittest

from _testutils import bootstrap
bootstrap()

import lib.techniques.ldap.inject as ldap
from lib.utils.nonsql import grid

# several setUps here write these conf keys without restoring them; snapshot/restore at the module
# boundary so they can't leak into later test modules (order-dependent flakiness)
_LDAP_CONF_KEYS = ("parameters", "paramDict", "skipUrlEncode", "cookieDel")
_saved_conf = {}

def setUpModule():
    from lib.core.data import conf
    for k in _LDAP_CONF_KEYS:
        _saved_conf[k] = conf.get(k)

def tearDownModule():
    from lib.core.data import conf
    for k, v in _saved_conf.items():
        conf[k] = v

# --- Helpers ----------------------------------------------------------------

SENTINEL = ldap.SENTINEL


def _mockOracle(value):
    """Build a mock extract oracle that knows the full target value. Probes
    use _ProbeBuilder.prefix() which encodes via _ldapLiteral; reverse it
    so the plain prefix can be compared."""
    class Oracle(object):
        def extract(self, probe):
            # Decode LDAP \xx hex escapes (done by _ldapLiteral).
            def _ldapDecode(s):
                return re.sub(r"\\([0-9a-fA-F]{2})",
                              lambda m: chr(int(m.group(1), 16)), s)

            # Exact match: SENTINEL)(&(attr=_ldapLiteral(value)))(eater
            match = re.search(r"\(&\(\w+=([^()*]*)\)\)", probe)
            if match:
                return value == _ldapDecode(match.group(1))

            # Probe format: SENTINEL)(attr=_ldapLiteral(prefix_char)*
            idx = probe.rfind(")(")
            if idx < 0:
                return False
            rest = probe[idx + 2:]  # after )(
            if "=" not in rest or not rest.endswith("*"):
                return False
            inner = rest[:-1]  # strip trailing *
            attr, val = inner.split("=", 1)
            prefix = _ldapDecode(val)
            return value.startswith(prefix)
    return Oracle()


import re


# --- Tests ------------------------------------------------------------------

class TestHelpers(unittest.TestCase):
    def test_ratio_identical(self):
        self.assertGreater(ldap._ratio("abc", "abc"), 0.9)

    def test_ratio_different(self):
        self.assertLess(ldap._ratio("abc", "xyz"), 0.5)

    def test_ratio_none(self):
        self.assertEqual(ldap._ratio(None, "abc"), 0.0)
        self.assertEqual(ldap._ratio("abc", None), 0.0)

    def test_delim_get(self):
        from lib.core.enums import PLACE
        self.assertEqual(ldap._delim(PLACE.GET), '&')

    def test_delim_cookie_default(self):
        from lib.core.enums import PLACE
        self.assertEqual(ldap._delim(PLACE.COOKIE), ';')

    def test_originalValue(self):
        from lib.core.enums import PLACE
        from lib.core.data import conf
        conf.parameters = {PLACE.GET: 'q=test&x=123'}
        conf.paramDict = {PLACE.GET: {'q': 'test', 'x': '123'}}
        self.assertEqual(ldap._originalValue(PLACE.GET, 'q'), 'test')
        self.assertEqual(ldap._originalValue(PLACE.GET, 'x'), '123')

    def test_replaceSegment(self):
        from lib.core.enums import PLACE
        from lib.core.data import conf
        conf.parameters = {PLACE.GET: 'q=old&x=123'}
        conf.paramDict = {PLACE.GET: {'q': 'old', 'x': '123'}}
        result = ldap._replaceSegment(PLACE.GET, 'q', 'new')
        self.assertIn('q=new', result)
        self.assertIn('x=123', result)


class TestFingerprinting(unittest.TestCase):
    # The mapping branches recognise a distinctive vendor substring *anywhere* inside
    # a realistic error banner and normalise it to a canonical backend name. Feeding
    # an embedded substring (not the bare canonical name) proves the source performs
    # real substring discrimination rather than echoing its input.
    def test_fingerprintByError_ad(self):
        self.assertEqual(
            ldap._fingerprintByError("LDAP error from Microsoft Active Directory server"),
            "Microsoft Active Directory")

    def test_fingerprintByError_openldap(self):
        self.assertEqual(ldap._fingerprintByError("OpenLDAP 2.4.57 SERVER_DOWN"),
                         "OpenLDAP")

    def test_fingerprintByError_apacheds(self):
        self.assertEqual(ldap._fingerprintByError("org.apache.directory.ApacheDS 2.0"),
                         "ApacheDS")

    def test_fingerprintByError_oracle(self):
        self.assertEqual(ldap._fingerprintByError("Oracle Internet Directory / Oracle stack"),
                         "Oracle Directory Server")

    def test_fingerprintByError_389(self):
        self.assertEqual(ldap._fingerprintByError("Red Hat 389 ns-slapd"),
                         "389 Directory Server")

    def test_fingerprintByError_precedence_ad_over_oracle(self):
        # A banner carrying two recognised substrings resolves to the earlier branch
        # (Active Directory), proving the result is driven by branch order, not by an
        # echo of whichever name happens to appear.
        self.assertEqual(
            ldap._fingerprintByError("Microsoft Active Directory bridged to Oracle"),
            "Microsoft Active Directory")

    def test_fingerprintByError_none_and_empty(self):
        # The only real branch reachable by non-mapping banners: the falsy guard.
        self.assertIsNone(ldap._fingerprintByError(None))
        self.assertIsNone(ldap._fingerprintByError(""))

    def test_fingerprintByError_passthrough_when_unmatched(self):
        # Banners that match no vendor branch (including the "python-ldap"/"Java JNDI"
        # case, whose source branch is observationally identical to the catch-all) are
        # returned verbatim. This single test documents that pass-through contract and,
        # crucially, asserts such banners are NOT misclassified into a specific backend.
        for banner in ("Generic LDAP", "python-ldap 3.4.0", "Caused by: Java JNDI",
                       "some unrecognised directory service"):
            result = ldap._fingerprintByError(banner)
            self.assertEqual(result, banner)
            self.assertNotIn(result, ("Microsoft Active Directory", "OpenLDAP",
                                      "ApacheDS", "Oracle Directory Server",
                                      "389 Directory Server"))


class TestGrid(unittest.TestCase):
    def test_grid_simple(self):
        cols = ["attr", "value"]
        rows = [("uid", "admin"), ("cn", "Admin User")]
        output = grid(cols, rows)
        self.assertIn("attr", output)
        self.assertIn("uid", output)
        self.assertIn("admin", output)
        self.assertIn("cn", output)
        self.assertIn("Admin User", output)

    def test_grid_empty(self):
        output = grid(["a"], [])
        self.assertIn("a", output)

    def test_grid_single_row(self):
        cols = ["col"]
        rows = [("val",)]
        output = grid(cols, rows)
        self.assertIn("col", output)
        self.assertIn("val", output)


class TestErrorDetection(unittest.TestCase):
    def setUp(self):
        from lib.core.enums import PLACE
        from lib.core.data import conf
        conf.parameters = {PLACE.GET: 'q=x'}
        conf.paramDict = {PLACE.GET: {'q': 'x'}}
        conf.skipUrlEncode = False
        conf.cookieDel = ';'

        self._originalSend = ldap._send

    def tearDown(self):
        ldap._send = self._originalSend

    def test_detectError_openldap(self):
        ldap._send = lambda p, pm, v: (
            "<html>Bad search filter (-7)</html>" if ")" in (v or "") else "<html>OK</html>"
        )
        from lib.core.enums import PLACE
        backend, _ = ldap._probeBackendByParserError(PLACE.GET, 'q')
        self.assertEqual(backend, "OpenLDAP")

    def test_detectError_ad(self):
        ldap._send = lambda p, pm, v: (
            "LDAP: error code 49 - 80090308: LdapErr: DSID-0C090308, "
            "comment: AcceptSecurityContext error, data 525" if ")" in (v or "") else "OK"
        )
        from lib.core.enums import PLACE
        backend, _ = ldap._probeBackendByParserError(PLACE.GET, 'q')
        self.assertEqual(backend, "Microsoft Active Directory")

    def test_detectError_apacheds(self):
        ldap._send = lambda p, pm, v: (
            "javax.naming.directory.InvalidSearchFilterException: Unbalanced parenthesis"
            if ")" in (v or "") else "OK"
        )
        from lib.core.enums import PLACE
        backend, _ = ldap._probeBackendByParserError(PLACE.GET, 'q')
        self.assertEqual(backend, "ApacheDS")

    def test_detectError_notInjected(self):
        ldap._send = lambda p, pm, v: "<html>OK</html>"
        from lib.core.enums import PLACE
        backend, _ = ldap._probeBackendByParserError(PLACE.GET, 'q')
        self.assertIsNone(backend)

    def test_detectError_uses_ldap_metacharacter(self):
        """Blockers 1: error detection must use LDAP filter metacharacter,
        not an apostrophe (which is not an LDAP special char)."""
        # Verify the probe appends ')' (unbalanced paren), not "'" (SQL quote)
        calls = []
        ldap._send = lambda p, pm, v: calls.append(v) or "<html>OK</html>"
        from lib.core.enums import PLACE
        ldap._probeBackendByParserError(PLACE.GET, 'q')
        self.assertTrue(any(v.endswith(')') for v in calls))
        self.assertFalse(any("'" in v for v in calls if len(v) > 2))


class TestBooleanDetection(unittest.TestCase):
    def setUp(self):
        from lib.core.enums import PLACE
        from lib.core.data import conf
        conf.parameters = {PLACE.GET: 'q=x'}
        conf.paramDict = {PLACE.GET: {'q': 'x'}}
        conf.skipUrlEncode = False
        conf.cookieDel = ';'

        self._originalSend = ldap._send

    def tearDown(self):
        ldap._send = self._originalSend

    def test_boolean_divergence(self):
        """True payload returns different content than false payload.
        The engine tries multiple breakout prefixes; the first '*')' with
        '(objectClass=*)' tautology should succeed."""
        def fakeSend(place, param, value):
            # First breakout '*)' with (objectClass=*) succeeds
            if value.startswith("x*)(") and value.endswith("(objectClass=*"):
                return '{"count":15}'
            return '{"count":0}'

        ldap._send = fakeSend
        from lib.core.enums import PLACE
        template, bypass, breakout = ldap._detectBoolean(PLACE.GET, 'q')
        self.assertIsNotNone(template)
        self.assertEqual(breakout, "*)")
        self.assertIn("*)(objectClass=*", bypass)

    def test_empty_false_page(self):
        self.assertEqual(ldap._boolean(lambda: "<li>John Smith</li>", lambda: ""), "<li>John Smith</li>")
        self.assertIsNone(ldap._boolean(lambda: "<li>John Smith</li>", lambda: None))

    def test_empty_true_page(self):
        self.assertEqual(ldap._boolean(lambda: "", lambda: "<li>No such user</li>"), "")
        calls = []

        def once():
            calls.append(1)
            return "" if len(calls) == 1 else None

        self.assertIsNone(ldap._boolean(once, lambda: "<li>No such user</li>"))

    def test_ldap_breakout_uses_matched_false_filter(self):
        # the false control must share the true control's breakout+attribute+open-fragment shape,
        # differing ONLY in the assertion value: (attr=*) vs (attr=<sentinel>). It must NEVER be a
        # bare original+SENTINEL string (an unmatched control a validation layer could diverge on).
        sent = []

        def spy(place, param, value):
            sent.append(value)
            return '{"count":15}' if value.startswith("x*)(") and value.endswith("(objectClass=*") else '{"count":0}'

        ldap._send = spy
        from lib.core.enums import PLACE
        template, _, _ = ldap._detectBoolean(PLACE.GET, 'q')
        self.assertIsNotNone(template)
        self.assertTrue(any(v.endswith("=%s" % SENTINEL) and "(" in v for v in sent),
                        "no syntax-matched false LDAP filter control was sent: %r" % sent[:8])
        self.assertNotIn("x%s" % SENTINEL, sent)   # the discredited bare original+SENTINEL is gone

    def test_ldap_403_is_inconclusive(self):
        # a 403 (WAF / rate-limit) must NOT enter the oracle as a page - _send returns None
        from lib.request.connect import Connect
        from lib.core.enums import PLACE
        orig = Connect.__dict__["getPage"]
        Connect.getPage = staticmethod(lambda **kw: ("blocked by WAF", {}, 403))
        try:
            self.assertIsNone(ldap._send(PLACE.GET, 'q', 'x'))
        finally:
            Connect.getPage = orig


class TestExtraction(unittest.TestCase):
    def test_inferAttribute_simple(self):
        """Blind-extract a value with a controlled oracle."""
        oracle = _mockOracle("admin")
        builder = ldap._ProbeBuilder(")")
        value = ldap._inferAttribute(oracle, builder, "uid")
        self.assertEqual(value, "admin")

    def test_inferAttribute_empty(self):
        """No charset chars match -> a confirmed empty value, not an inconclusive abort."""
        oracle = _mockOracle("")
        builder = ldap._ProbeBuilder(")")
        value = ldap._inferAttribute(oracle, builder, "uid")
        self.assertEqual(value, "")

    def test_inferAttribute_partial(self):
        """Probe matches a single char only."""
        oracle = _mockOracle("a")
        builder = ldap._ProbeBuilder(")")
        value = ldap._inferAttribute(oracle, builder, "uid")
        self.assertEqual(value, "a")

    def test_inferAttribute_email(self):
        """Extract value with special characters."""
        oracle = _mockOracle("admin@example.com")
        builder = ldap._ProbeBuilder(")")
        value = ldap._inferAttribute(oracle, builder, "mail")
        self.assertEqual(value, "admin@example.com")

    def test_inferAttribute_inconclusive_aborts_not_truncates(self):
        """An oracle that stays INCONCLUSIVE must abort the attribute (return None) rather than
        truncate it to whatever prefix was recovered before the ambiguous bit."""
        from lib.utils.nonsql import InconclusiveError

        class InconclusiveOracle(object):
            def extract(self, payload):
                raise InconclusiveError()

        builder = ldap._ProbeBuilder(")")
        self.assertIsNone(ldap._inferAttribute(InconclusiveOracle(), builder, "uid"))


class TestDumpEntriesEmptyValue(unittest.TestCase):
    def test_confirmed_empty_attribute_is_not_marked_inconclusive(self):
        saved = (ldap._enumerateEntryKeys, ldap._exists, ldap.reportRecords)
        captured = {}

        class EmptyOracle(object):
            def extract(self, payload):
                return False

        try:
            ldap._enumerateEntryKeys = lambda oracle, builder: ("uid", ["u1"], False)
            ldap._exists = lambda oracle, builder, attr, constraint=None, exclusions=None: attr == "cn"
            ldap.reportRecords = lambda header, title, columns, rows, note=None: captured.update(columns=columns, rows=rows)
            dumped = ldap._dumpEntries(EmptyOracle(), ldap._ProbeBuilder(")"), "GET", "q")
        finally:
            ldap._enumerateEntryKeys, ldap._exists, ldap.reportRecords = saved

        self.assertTrue(dumped)
        self.assertIn("cn", captured["columns"])
        self.assertEqual(captured["rows"][0][captured["columns"].index("cn")], "")


class TestMultiValueDump(unittest.TestCase):
    """Multi-valued LDAP attributes must NOT be 'enumerated' via entry-scoped negation (which excludes
    the whole entry and mixes entries) - recover ONE matching value and label it honestly."""

    def setUp(self):
        self._exists, self._infer, self._reportRecords = ldap._exists, ldap._inferAttribute, ldap.reportRecords

    def tearDown(self):
        ldap._exists, ldap._inferAttribute, ldap.reportRecords = self._exists, self._infer, self._reportRecords

    def test_reports_one_value_and_never_excludes(self):
        captured = {}
        exclusionsSeen = []

        ldap._exists = lambda oracle, builder, attr, **kw: attr == "member"
        def fakeInfer(oracle, builder, attr, constraint=None, exclusions=None, **kw):
            exclusionsSeen.append(exclusions)
            return "cn=alice,dc=x" if attr == "member" else None
        ldap._inferAttribute = fakeInfer
        ldap.reportRecords = lambda header, title, cols, rows, note=None: captured.update(title=header, cols=cols, rows=rows)

        dumped = ldap._dumpMultiValues(object(), ldap._ProbeBuilder(")"), "GET", "q")
        self.assertTrue(dumped)
        self.assertEqual(captured["rows"], [("cn=alice,dc=x",)])          # exactly one value
        self.assertIn("one matching value", captured["title"].lower())    # honest label
        # the broken exclusion walk must be gone: _inferAttribute is called WITHOUT exclusions
        self.assertTrue(all(e in (None, [], ()) for e in exclusionsSeen))


class TestIsError(unittest.TestCase):
    def test_isError_positive(self):
        self.assertTrue(ldap._isError("Bad search filter (-7)"))

    def test_isError_negative(self):
        self.assertFalse(ldap._isError("<html>OK</html>"))

    def test_isError_ad(self):
        self.assertTrue(ldap._isError("AcceptSecurityContext error, data 525"))


class TestSlot(unittest.TestCase):
    def test_slot_defaults(self):
        slot = ldap.Slot(place="GET", parameter="q")
        self.assertEqual(slot.place, "GET")
        self.assertEqual(slot.parameter, "q")
        self.assertIsNone(slot.backend)
        self.assertIsNone(slot.oracle)
        self.assertIsNone(slot.template)
        self.assertIsNone(slot.payload)
        self.assertIsNone(slot.breakout)
        self.assertIsNone(slot.bypass)


class TestBoundaries(unittest.TestCase):
    def setUp(self):
        self._originalSend = ldap._send

    def tearDown(self):
        ldap._send = self._originalSend

    def test_breakout_prefixes_defined(self):
        """Verify the breakout prefix list is non-empty and ordered."""
        self.assertGreaterEqual(len(ldap.LDAP_BREAKOUT_PREFIXES), 4)
        # First prefix should be the simplest/most generic
        self.assertEqual(ldap.LDAP_BREAKOUT_PREFIXES[0], "*)")

    def test_detectBoolean_returns_prefix(self):
        """_detectBoolean must return the winning breakout prefix."""
        def fakeSend(place, param, value):
            if value.startswith("x*)(") and value.endswith("(objectClass=*"):
                return '{"count":15}'
            return '{"count":0}'
        ldap._send = fakeSend
        from lib.core.enums import PLACE
        template, bypass, breakout = ldap._detectBoolean(PLACE.GET, 'q')
        self.assertIsNotNone(template)
        self.assertEqual(breakout, "*)")

    def test_detectBoolean_fallback_prefix(self):
        """When first prefix fails, try next one."""
        calls = []
        def fakeSend(place, param, value):
            calls.append(value)
            # First breakout '*)' -- error
            if value.startswith("x*)(") and value.endswith("(objectClass=*"):
                return '{"error":"Bad search filter"}'
            # Second breakout ')' succeeds
            if value.startswith("x)(") and value.endswith("(objectClass=*"):
                return '{"count":15}'
            return '{"count":0}'
        ldap._send = fakeSend
        from lib.core.enums import PLACE
        template, bypass, breakout = ldap._detectBoolean(PLACE.GET, 'q')
        self.assertIsNotNone(template)
        self.assertEqual(breakout, ")")


class TestAuthBypassRestriction(unittest.TestCase):
    def test_auth_bypass_password_like(self):
        """Blockers 6: wildcard auth bypass only for password-like params."""
        self.assertTrue(ldap._isPasswordParam("password"))
        self.assertTrue(ldap._isPasswordParam("pass"))
        self.assertTrue(ldap._isPasswordParam("pwd"))
        self.assertTrue(ldap._isPasswordParam("passphrase"))
        self.assertTrue(ldap._isPasswordParam("secret"))
        self.assertTrue(ldap._isPasswordParam("pincode"))
        self.assertTrue(ldap._isPasswordParam("credential"))
        self.assertTrue(ldap._isPasswordParam("apikey"))
        self.assertTrue(ldap._isPasswordParam("token"))
        self.assertTrue(ldap._isPasswordParam("auth_token"))

    def test_auth_bypass_needs_wildcard(self):
        """Difference has to be caused by the wildcard itself."""
        self.addCleanup(setattr, ldap, "_send", ldap._send)
        style = "/* comment */ " * 20
        volatile = iter(range(100))
        for respond, expected in (
            (lambda value: "Welcome to the mailbox, it has 12 new messages" if value == "*" else "Wrong password", "*"),
            (lambda value: "Wrong password", None),
            (lambda value: ldap.stripReflection(style + "Wrong password", value), None),
            (lambda value: "Password is too short" if len(value) < 3 else "Wrong", None),
            (lambda value: "Wrong password " + chr(97 + next(volatile)) * 30, None),
        ):
            ldap._send = lambda place, parameter, value: respond(value)
            self.assertEqual(ldap._detectAuthBypass("POST", "password"), expected)

    def test_auth_bypass_search_like(self):
        """Search parameter 'q' is NOT reported as auth bypass."""
        self.assertFalse(ldap._isPasswordParam("q"))
        self.assertFalse(ldap._isPasswordParam("search"))
        self.assertFalse(ldap._isPasswordParam("query"))
        self.assertFalse(ldap._isPasswordParam("username"))
        self.assertFalse(ldap._isPasswordParam("id"))

    def test_auth_bypass_empty_failure_page(self):
        self.addCleanup(setattr, ldap, "_send", ldap._send)
        ldap._send = lambda place, parameter, value: "Welcome" if value == "*" else ""
        self.assertEqual(ldap._detectAuthBypass("POST", "password"), "*")
        ldap._send = lambda place, parameter, value: "Welcome" if value == "*" else None
        self.assertIsNone(ldap._detectAuthBypass("POST", "password"))


class TestCookiePlace(unittest.TestCase):
    def test_cookie_not_in_ldap_places(self):
        """Blockers 2: cookie/URI not in LDAP_PLACES until _send supports them."""
        from lib.core.enums import PLACE
        self.assertNotIn(PLACE.COOKIE, ldap.LDAP_PLACES)
        self.assertNotIn(PLACE.URI, ldap.LDAP_PLACES)


class TestNestedFilterParsing(unittest.TestCase):
    def setUp(self):
        # Import the REAL vulnserver parser (same technique as
        # tests/test_graphql.py :: TestVulnserverGraphqlParser). `extra` and
        # `extra/vulnserver` are packages, so a plain import works.
        from extra.vulnserver import vulnserver
        self.vs = vulnserver

    def test_nested_compound_parses_all_siblings(self):
        """Blockers 3: nested (&) inside (|) must parse all siblings."""
        f = '(|(&(uid=a)(cn=b))(mail=*))'

        # The REAL _ldap_match must balance brackets across nested compounds.
        # Outer (| ... ) starts at 0 and ends at len(f).
        outer_end = self.vs._ldap_match(f, 0)
        self.assertEqual(outer_end, len(f))
        # Inner (& ... )'s opening '(' is at position 2; _ldap_match must
        # return the position right before the (mail=*) sibling.
        inner_end = self.vs._ldap_match(f, 2)
        self.assertEqual(f[inner_end:inner_end+8], '(mail=*)')

        # The REAL filter->SQL conversion must surface EVERY sibling condition:
        # both members of the nested (&) AND the (mail=*) sibling of the (|).
        clause, params, end = self.vs._ldap_filter_to_sql(f)
        self.assertEqual(end, len(f))
        self.assertIsNotNone(clause)
        # nested-(&) siblings -> AND-joined, both columns present
        self.assertIn(" AND ", clause)
        self.assertIn("uid", clause)
        self.assertIn("cn", clause)
        # outer-(|) sibling must NOT be dropped
        self.assertIn(" OR ", clause)
        self.assertIn("mail", clause)
        # the two equality values are parameterized in order
        self.assertEqual(params, ["a", "b"])


class TestGetTransport(unittest.TestCase):
    def test_get_is_encoded(self):
        # GET parameters are kept decoded, so a sibling (or original) value with a space used to end up raw inside
        # the request line - every probe failed on the client side and the parameter was reported as not injectable
        from lib.core.data import conf
        from lib.core.enums import PLACE
        import lib.techniques.ldap.inject as engine

        sent = []
        saved = (conf.parameters, conf.paramDict, conf.verbose, engine.Request.__dict__["getPage"])
        try:
            conf.parameters = {PLACE.GET: "q=x&name=John Smith"}
            conf.paramDict = {PLACE.GET: {"q": "x", "name": "John Smith"}}
            conf.verbose = 1
            engine.Request.getPage = staticmethod(lambda **kwargs: sent.append(kwargs["get"]) or ("ok", None, 200))
            engine._send(PLACE.GET, "q", "x*)(cn=a&b")
        finally:
            conf.parameters, conf.paramDict, conf.verbose, engine.Request.getPage = saved

        self.assertEqual(sent, ["q=x%2A%29%28cn%3Da%26b&name=John%20Smith"])


class TestTransport(unittest.TestCase):
    def test_builder_is_not_transport_encoded(self):
        # Note: JSON and XML bodies are not URL decoded by the application
        builder = ldap._ProbeBuilder(")")
        self.assertIn(")(&(uid=a b)(cn=R&D+=%*))", builder.prefix("cn", "R&D+=%", constraint=("uid", "a b")))


class TestFilterContexts(unittest.TestCase):
    """Whole path (i.e. detection, oracle and extraction) over a small LDAP filter evaluator"""

    ENTRIES = (
        {"uid": "eve", "cn": u"Eve", "objectclass": "person"},
        {"uid": "mm", "cn": u"M\xfcller", "objectclass": "person"},
        {"uid": "jsmith", "cn": u"John Smith", "objectclass": "person"},
    )

    def setUp(self):
        from lib.core.data import conf
        from lib.core.enums import PLACE
        self.conf, self.place = conf, PLACE.GET
        self._saved = (ldap._send, conf.parameters, conf.paramDict, conf.testParameter, conf.get("dumper"))

    def tearDown(self):
        ldap._send, self.conf.parameters, self.conf.paramDict, self.conf.testParameter, self.conf.dumper = self._saved

    def _parse(self, value, i=0):
        if value[i:i + 1] != "(":
            raise ValueError(value)
        if value[i + 1] in "&|!":
            operator, i, parts = value[i + 1], i + 2, []
            while value[i:i + 1] == "(":
                part, i = self._parse(value, i)
                parts.append(part)
            if value[i:i + 1] != ")":
                raise ValueError(value)
            return {"&": lambda _: all(part(_) for part in parts), "|": lambda _: any(part(_) for part in parts), "!": lambda _: not parts[0](_)}[operator], i + 1
        match = re.compile(r"\((\w+)=([^()]*)\)").match(value, i)
        if not match:
            raise ValueError(value)
        name = match.group(1).lower()
        regex = ".*".join(re.escape(re.sub(r"\\([0-9a-f]{2})", lambda _: chr(int(_.group(1), 16)), part)) for part in match.group(2).split("*"))
        return lambda _: name in _ and re.match(r"(?i)(?:%s)\Z" % regex, _[name]) is not None, match.end()

    def _run(self, template, original):
        self.conf.parameters, self.conf.paramDict, self.conf.testParameter = {self.place: "q=%s" % original}, {self.place: {"q": original}}, None

        def send(place, parameter, value):
            value = template.replace("INPUT", value)
            try:
                match, end = self._parse(value)
                if end != len(value):
                    return None
            except (ValueError, IndexError):
                return None
            return "<p>Welcome back, dear customer</p>" if any(match(_) for _ in self.ENTRIES) else "<div>nothing here</div>"

        output = []

        class Dumper(object):
            def singleString(self, value, *args, **kwargs):
                output.append(value)

        self.conf.dumper = Dumper()
        ldap._send = send
        ldap.ldapScan()
        return "\n".join(output)

    def test_or_filter(self):
        for original in ("Eve", "xx"):      # matching and non-matching original value
            output = self._run("(|(cn=INPUT)(uid=INPUT))", original)
            for value in ("eve", "mm", "jsmith", "john smith"):
                self.assertIn("| %s " % value, output)

    def test_and_filter(self):
        output = self._run("(&(cn=INPUT)(objectClass=person))", "Eve")
        self.assertIn("| eve ", output)
        self.assertNotIn("jsmith", output)

    def test_truncated_value_is_marked(self):
        self.assertIn("| m? ", self._run("(|(cn=INPUT)(uid=INPUT))", "xx"))

    def test_inconclusive_probe_is_not_fatal(self):
        class Oracle(object):
            def extract(self, payload):
                raise ldap.InconclusiveError()

        builder = ldap._ProbeBuilder(")")
        self.assertIsNone(ldap._fingerprintByAttribute(Oracle(), builder))
        self.assertIsNone(ldap._probeRootDSE(Oracle(), builder))
        self.assertFalse(ldap._dumpMultiValues(Oracle(), builder, "GET", "q"))


if __name__ == "__main__":
    unittest.main()
