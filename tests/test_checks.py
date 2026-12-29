#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Unit tests for lib/controller/checks.py driven with a MOCKED HTTP layer.

checks.py is the injection-detection controller; almost everything in it goes
through the network seam (lib.request.connect.Connect, imported into the module
as `Request`). By monkeypatching `Request.queryPage` / `Request.getPage` to
return canned (page, headers/ratio, code) tuples - and stubbing `agent.payload`
where the real payload machinery would require a fully-built target - the
decision logic of each check (the kb.*/conf.*/return-value verdict) can be
exercised offline, without a live target, DBMS, or DNS.

Every test snapshots and restores the conf/kb fields it touches AND every
module attribute it monkeypatches, so ordering between tests (and with the rest
of the suite) is irrelevant. conf.batch is forced on to avoid interactive
prompts, and readInput is stubbed per-test where a branch would prompt.
"""

import os
import re
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, save_attrs, restore_attrs
bootstrap()

import lib.controller.checks as checks
from lib.core.data import conf, kb
from lib.core.datatype import AttribDict, InjectionDict
from lib.core.dicts import FROM_DUMMY_TABLE
from lib.core.enums import DBMS
from lib.core.enums import HEURISTIC_TEST
from lib.core.enums import HTTP_HEADER
from lib.core.enums import HTTPMETHOD
from lib.core.enums import NULLCONNECTION
from lib.core.enums import PAYLOAD
from lib.core.enums import PLACE
from lib.core.settings import SINGLE_QUOTE_MARKER
from lib.core.common import Backend
from lib.core.common import getCurrentThreadData
from lib.core.common import removeDynamicContent
from lib.parse.html import htmlParser


# conf/kb fields any of the checks read or write; snapshotted wholesale so a
# test never leaks state into another test or the rest of the suite.
_CONF_KEYS = (
    "paramDict", "parameters", "url", "hostname", "method", "skipHeuristics",
    "prefix", "suffix", "nosql", "graphql", "ldap", "xpath", "ssti", "beep", "string",
    "notString", "regexp", "regex", "dummy", "offline", "skipWaf", "data",
    "hashDB", "cj", "cookie", "dropSetCookie", "httpHeaders", "proxy", "tor",
    "tamper", "timeout", "retries", "textOnly", "ignoreCode", "disablePrecon",
    "ipv6", "multipleTargets", "level", "base64Parameter", "batch", "code", "titles",
)
_KB_KEYS = (
    "pageTemplate", "negativeLogic",
    "heavilyDynamic", "dynamicParameter", "originalPage", "originalPageTime",
    "originalCode", "ignoreCasted", "heuristicMode", "disableHtmlDecoding",
    "heuristicTest", "heuristicPage", "heuristicCode", "pageStable",
    "nullConnection", "pageCompress", "matchRatio", "skipSeqMatcher",
    "choices", "injection", "errorIsNone", "serverHeader", "identifiedWafs",
    "tamperFunctions", "resendPostOnRedirect", "checkWafMode", "wafBypass",
    "heuristicExtendedDbms", "resumeValues", "mergeCookies", "httpErrorCodes",
)


def _snapshot():
    return (
        dict((k, conf.get(k)) for k in _CONF_KEYS),
        dict((k, kb.get(k)) for k in _KB_KEYS),
    )


def _restore(snap):
    confSnap, kbSnap = snap
    for k, v in confSnap.items():
        conf[k] = v
    for k, v in kbSnap.items():
        kb[k] = v


class _ChecksTestBase(unittest.TestCase):
    """Snapshots conf/kb and the patchable seams; restores them in tearDown."""

    def setUp(self):
        self._snap = _snapshot()
        # remember the real seams so monkeypatches can't leak. agent.payload /
        # addPayloadDelimiters are class methods on a shared singleton, so they need
        # save_attrs()/restore_attrs() rather than a plain reassignment (see _testutils).
        self._origQueryPage = checks.Request.__dict__["queryPage"]
        self._origGetPage = checks.Request.__dict__["getPage"]
        self._savedAgent = save_attrs(checks.agent, "payload", "addPayloadDelimiters")
        self._origReadInput = checks.readInput
        self._origDbmsErr = checks.wasLastResponseDBMSError
        self._origHttpErr = checks.wasLastResponseHTTPError
        self._origCBE = checks.checkBooleanExpression
        self.addCleanup(setattr, getCurrentThreadData(), "lastCode", getCurrentThreadData().lastCode)

        # sane offline baseline shared by most checks
        conf.batch = True
        conf.skipHeuristics = False
        conf.prefix = conf.suffix = None
        conf.hashDB = None
        conf.dummy = conf.offline = conf.proxy = conf.tor = None
        kb.choices = AttribDict(keycheck=False)

    def tearDown(self):
        checks.Request.queryPage = self._origQueryPage
        checks.Request.getPage = self._origGetPage
        restore_attrs(self._savedAgent)
        checks.readInput = self._origReadInput
        checks.wasLastResponseDBMSError = self._origDbmsErr
        checks.wasLastResponseHTTPError = self._origHttpErr
        checks.checkBooleanExpression = self._origCBE
        _restore(self._snap)

    # --- helpers ---

    def _patchQueryPage(self, fn):
        checks.Request.queryPage = staticmethod(fn)

    def _patchGetPage(self, fn):
        checks.Request.getPage = staticmethod(fn)

    @staticmethod
    def _contentQuery(page, code=200, headers=None):
        """A queryPage that returns (page, headers/ratio, code) when content is
        requested and a plain truthiness otherwise."""
        def _fn(*args, **kwargs):
            if kwargs.get("content"):
                return (page, headers, code)
            return bool(page)
        return _fn

    @staticmethod
    def _detectingContentQuery(page, code=200, headers=None):
        """Like _contentQuery, but mirrors the real connection layer's
        error-detection seam: it advances the request UID and runs the REAL
        htmlParser() over the page (exactly as Connect.getPage() does), so the
        page is classified by sqlmap's genuine error regexes. The unstubbed
        wasLastResponseDBMSError() then reads the threadData.lastErrorPage this
        leaves behind - the heuristic verdict is the detector's, not the stub's."""
        def _fn(*args, **kwargs):
            threadData = getCurrentThreadData()
            kb.requestCounter = (kb.get("requestCounter") or 0) + 1
            threadData.lastRequestUID = kb.requestCounter
            htmlParser(page or "")
            if kwargs.get("content"):
                return (page, headers, code)
            return bool(page)
        return _fn

    @staticmethod
    def _comparingQuery(page, code=200, headers=None):
        """A queryPage that, for a non-content request, runs the REAL
        comparison() engine of the injected page against kb.pageTemplate (the
        same call Connect.queryPage makes for its True/False verdict). The
        matchRatio/seqMatcher dynamicity logic therefore actually executes -
        the verdict is computed, not hard-coded."""
        def _fn(*args, **kwargs):
            if kwargs.get("content"):
                return (page, headers, code)
            return checks.comparison(page, headers, code, getRatioValue=False)
        return _fn


class TestHeuristicCheckSqlInjection(_ChecksTestBase):
    def setUp(self):
        super(TestHeuristicCheckSqlInjection, self).setUp()
        conf.paramDict = {PLACE.GET: {"id": "1"}}
        conf.parameters = {PLACE.GET: "id=1"}
        conf.url = "http://test.invalid/index.php?id=1"
        conf.method = None
        conf.nosql = conf.graphql = conf.ldap = conf.xpath = conf.ssti = False
        conf.beep = False
        kb.heavilyDynamic = False
        kb.dynamicParameter = False
        kb.originalPage = ""
        kb.ignoreCasted = False
        # clear any error-page marker left by an earlier request so the real
        # wasLastResponseDBMSError() starts from a clean slate
        td = getCurrentThreadData()
        td.lastErrorPage = tuple()
        td.lastRequestUID = 0
        # bypass the full payload-building machinery (needs a built target)
        checks.agent.payload = lambda *a, **kw: "PAYLOAD"

    def test_skip_heuristics_returns_none(self):
        conf.skipHeuristics = True
        self.assertIsNone(checks.heuristicCheckSqlInjection(PLACE.GET, "id"))

    def test_positive_on_dbms_error(self):
        # Feed a GENUINE MySQL error page (matches sqlmap's real error regex in
        # data/xml/errors.xml) through the detecting stub and let the UNSTUBBED
        # wasLastResponseDBMSError() classify it. The POSITIVE verdict is then
        # the real detector's, not a hard-coded True.
        page = ("<html><body>You have an error in your SQL syntax; check the "
                "manual that corresponds to your MySQL server version</body></html>")
        self._patchQueryPage(self._detectingContentQuery(page))
        result = checks.heuristicCheckSqlInjection(PLACE.GET, "id")
        self.assertEqual(result, HEURISTIC_TEST.POSITIVE)
        self.assertEqual(kb.heuristicTest, HEURISTIC_TEST.POSITIVE)

    def test_negative_on_clean_page(self):
        # A clean page matches none of sqlmap's error regexes, so the unstubbed
        # wasLastResponseDBMSError() returns false -> NEGATIVE verdict.
        self._patchQueryPage(self._detectingContentQuery("a perfectly ordinary page"))
        result = checks.heuristicCheckSqlInjection(PLACE.GET, "id")
        self.assertEqual(result, HEURISTIC_TEST.NEGATIVE)
        self.assertEqual(kb.heuristicTest, HEURISTIC_TEST.NEGATIVE)

    def test_arithmetic_expression(self):
        checks.agent.payload = lambda *args, **kwargs: kwargs.get("newValue")
        kb.dynamicParameter = True

        def _evaluated(value):
            match = re.search(r"\A(\d+)-(\d+)\Z", value)
            return match is not None and int(match.group(1)) - int(match.group(2)) == 1

        # a target which responds the same to any expression (e.g. falls back to the default value) evaluates nothing
        for response, expected in ((_evaluated, HEURISTIC_TEST.POSITIVE), (lambda value: not value.isdigit(), HEURISTIC_TEST.NEGATIVE), (lambda value: value.startswith("1."), HEURISTIC_TEST.CASTED)):
            self._patchQueryPage(lambda value, *args, **kwargs: ("page", None, 200) if kwargs.get("content") else response(value))
            self.assertEqual(checks.heuristicCheckSqlInjection(PLACE.GET, "id"), expected)

    def test_file_inclusion_message(self):
        messages = []
        checks.agent.payload = lambda *args, **kwargs: kwargs.get("newValue")
        self.addCleanup(setattr, checks, "logger", checks.logger)

        class _Logger(object):
            def __getattr__(self, _):
                return messages.append

        checks.logger = _Logger()

        for page, expected in (("fopen(%s): failed to open stream: No such file or directory", True), ("fopen(foobar): failed to open stream\n%s", False), ("%s", False), ("no such file", False)):
            for case in (lambda _: _, lambda _: _.upper()):
                del messages[:]

                def _fn(value, *args, **kwargs):
                    content = "x" * 1000 + "\n" + case(page % value if "%s" in page else page)
                    return (content, None, 200) if kwargs.get("content") else True

                self._patchQueryPage(_fn)
                checks.heuristicCheckSqlInjection(PLACE.GET, "id")
                self.assertEqual(any("(FI)" in _ for _ in messages), expected, page)

    def test_records_page_and_resets_mode(self):
        self._patchQueryPage(self._detectingContentQuery("nothing special here"))
        checks.heuristicCheckSqlInjection(PLACE.GET, "id")
        # mode flags must be flipped back off after the check
        self.assertFalse(kb.heuristicMode)
        self.assertFalse(kb.disableHtmlDecoding)


class TestHeuristicCheckDbms(_ChecksTestBase):
    def setUp(self):
        super(TestHeuristicCheckDbms, self).setUp()
        kb.injection = InjectionDict()

    def test_skip_heuristics_returns_false(self):
        conf.skipHeuristics = True
        self.assertFalse(checks.heuristicCheckDbms(InjectionDict()))

    def test_no_match_when_all_expressions_false(self):
        checks.checkBooleanExpression = lambda expr: False
        self.assertFalse(checks.heuristicCheckDbms(InjectionDict()))

    def test_identifies_dbms_on_distinguishing_pair(self):
        # An expr-AWARE oracle that recognises ONLY the predicate
        # heuristicCheckDbms() builds for one CHOSEN target DBMS. The function
        # iterates every DBMS, forging for each the pair
        #   positive: (SELECT '<r1>'<FROM dbms>)=<Q><r1><Q>   -> must be True
        #   negative: (SELECT '<r1>'<FROM dbms>)=<Q><r2><Q>   -> must be False
        # (<Q> == SINGLE_QUOTE_MARKER, r1 != r2). The DBMS is reported only when
        # the positive holds AND the negative fails. The oracle below returns
        # True exactly for that shape - it keys off the chosen DBMS's UNIQUE
        # FROM clause (so no other DBMS's predicate matches) and off the two
        # quoted literals being equal (so the "must differ" negative is False).
        # Firebird is chosen because its FROM clause (' FROM RDB$DATABASE') is
        # unique in FROM_DUMMY_TABLE and it is not a HEURISTIC_NULL_EVAL DBMS,
        # so heuristicCheckDbms() takes the SELECT-literal predicate path for it.
        target = DBMS.FIREBIRD
        targetFrom = FROM_DUMMY_TABLE[target]
        predicate = re.compile(
            r"\(SELECT '([^']*)'( FROM [^)]*)?\)="
            + re.escape(SINGLE_QUOTE_MARKER) + r"(.*?)" + re.escape(SINGLE_QUOTE_MARKER)
        )

        def oracle(expr):
            match = predicate.search(expr)
            if not match:
                return False
            selected, fromClause, compared = match.group(1), match.group(2) or "", match.group(3)
            # True only for the target DBMS's FROM clause with matching literals
            return fromClause == targetFrom and selected == compared

        checks.checkBooleanExpression = oracle
        result = checks.heuristicCheckDbms(InjectionDict())
        # real predicate matching must single out the chosen DBMS, not whatever
        # getPublicTypeMembers() happens to yield first
        self.assertEqual(result, target)
        self.assertEqual(kb.heuristicExtendedDbms, target)


class TestCheckDynParam(_ChecksTestBase):
    # A stable baseline page that checkDynParam's injected response is compared
    # against by the REAL comparison() engine. Long enough that difflib's
    # quick_ratio is meaningful rather than degenerate.
    _BASELINE = ("<html><head><title>Welcome</title></head><body>"
                 + "the quick brown fox jumps over the lazy dog. " * 20
                 + "</body></html>")

    def setUp(self):
        super(TestCheckDynParam, self).setUp()
        conf.method = None
        checks.agent.payload = lambda *a, **kw: "PAYLOAD"
        # state the real comparison() engine reads
        conf.string = conf.notString = conf.regexp = conf.code = None
        conf.titles = conf.textOnly = False
        kb.nullConnection = False
        kb.heavilyDynamic = False
        kb.skipSeqMatcher = False
        kb.errorIsNone = False
        kb.negativeLogic = False
        kb.pageCompress = False
        kb.matchRatio = None
        kb.pageTemplate = self._BASELINE

    def test_redirect_short_circuits(self):
        kb.choices.redirect = "yes"
        self.assertIsNone(checks.checkDynParam(PLACE.GET, "id", "1"))

    def test_dynamic_when_page_differs(self):
        # A response wildly different from the baseline drives the real
        # comparison() ratio below LOWER_RATIO_BOUND -> queryPage returns False
        # (page differs) -> parameter is dynamic.
        self._patchQueryPage(self._comparingQuery("totally unrelated content " + "Z" * 200))
        result = checks.checkDynParam(PLACE.GET, "id", "1")
        self.assertTrue(result)
        self.assertTrue(kb.dynamicParameter)

    def test_not_dynamic_when_page_same(self):
        # An identical response yields ratio 1.0 (> UPPER_RATIO_BOUND) from the
        # real comparison() -> queryPage returns True (page same) -> not dynamic.
        self._patchQueryPage(self._comparingQuery(self._BASELINE))
        result = checks.checkDynParam(PLACE.GET, "id", "1")
        self.assertFalse(result)
        self.assertFalse(kb.dynamicParameter)


class TestCheckDynamicContent(_ChecksTestBase):
    def setUp(self):
        super(TestCheckDynamicContent, self).setUp()
        kb.nullConnection = False

    def test_null_connection_skips(self):
        kb.nullConnection = NULLCONNECTION.HEAD
        self.assertIsNone(checks.checkDynamicContent("a", "b"))

    def test_missing_page_aborts(self):
        self.assertIsNone(checks.checkDynamicContent(None, "x"))

    def test_identical_pages_no_dynamicity(self):
        # high ratio -> no dynamic-content engine, no further requests
        self._patchQueryPage(lambda *a, **kw: self.fail("should not request"))
        self.assertIsNone(checks.checkDynamicContent("identical content", "identical content"))

    def test_stable_text_between_dynamic_values(self):
        # Note: (short) text between dynamic values can be the only difference between True and False responses
        saved = dict((_, kb.get(_)) for _ in ("dynamicMarkings", "dynamicStructure", "skipSeqMatcher"))
        page = "<html><body><p>Here you can find the current token</p><b>%s</b><p>of this session</p>%s<p>Visits: %d</p><ul><li>luther</li></ul><p>Online: %d</p><div>Copyright by some company</div></body></html>"
        self._patchQueryPage(lambda *a, **kw: True)

        try:
            for filler, stays in (("<p>lorem ipsum dolor sit amet</p>" * 40, True), ("", False)):
                first, second = page % ("8f2a", filler, 12, 34), page % ("c71d", filler, 56, 78)
                checks.checkDynamicContent(first, second)
                self.assertEqual("8f2a" in removeDynamicContent(first), False)
                self.assertEqual("luther" in removeDynamicContent(first), stays)
                self.assertEqual(kb.dynamicStructure, not stays)
        finally:
            kb.update(saved)


class TestCheckStability(_ChecksTestBase):
    def setUp(self):
        super(TestCheckStability, self).setUp()
        kb.originalPageTime = time.time()
        kb.nullConnection = False

    def test_stable_when_pages_match(self):
        kb.originalPage = "SAME PAGE"
        self._patchQueryPage(self._contentQuery("SAME PAGE"))
        self.assertTrue(checks.checkStability())
        self.assertTrue(kb.pageStable)

    def test_redirect_returns_none(self):
        kb.originalPage = "SAME PAGE"
        self._patchQueryPage(self._contentQuery("SAME PAGE"))
        kb.choices.redirect = "yes"
        self.assertIsNone(checks.checkStability())

    def test_unstable_continue_choice(self):
        kb.originalPage = "FIRST PAGE CONTENT"
        conf.retries = 0
        kb.heavilyDynamic = False
        checks.readInput = lambda *a, **kw: "C"

        def _q(*a, **kw):
            if kw.get("content"):
                return ("SECOND DIFFERENT PAGE", None, 200)
            return True  # keeps checkDynamicContent's retry loop from firing
        self._patchQueryPage(_q)

        result = checks.checkStability()
        self.assertFalse(result)
        self.assertFalse(kb.pageStable)

    def test_unstable_string_choice_sets_conf_string(self):
        kb.originalPage = "FIRST"
        self._patchQueryPage(self._contentQuery("SECOND"))
        replies = iter(["S", "MATCHME"])
        checks.readInput = lambda *a, **kw: next(replies)
        checks.checkStability()
        self.assertEqual(conf.string, "MATCHME")

    def test_unstable_regex_choice_sets_conf_regexp(self):
        kb.originalPage = "FIRST"
        conf.regexp = None
        self._patchQueryPage(self._contentQuery("SECOND"))
        replies = iter(["R", "MATCH.E"])
        checks.readInput = lambda *a, **kw: next(replies)
        checks.checkStability()
        self.assertEqual(conf.regexp, "MATCH.E")


class TestCheckNullConnection(_ChecksTestBase):
    def setUp(self):
        super(TestCheckNullConnection, self).setUp()
        conf.data = None
        kb.pageCompress = False
        kb.nullConnection = None
        kb.originalPage = None

    def test_post_data_disables_null_connection(self):
        conf.data = "a=b"
        self.assertFalse(checks.checkNullConnection())

    def test_head_content_length(self):
        def _getPage(*a, **kw):
            if kw.get("method") == HTTPMETHOD.HEAD:
                return ("", {HTTP_HEADER.CONTENT_LENGTH: "1234"}, 200)
            return ("x", {}, 200)
        self._patchGetPage(_getPage)
        self.assertTrue(checks.checkNullConnection())
        self.assertEqual(kb.nullConnection, NULLCONNECTION.HEAD)

    def test_range_content_range(self):
        def _getPage(*a, **kw):
            if kw.get("method") == HTTPMETHOD.HEAD:
                return ("", {}, 200)            # no Content-Length on HEAD
            if kw.get("auxHeaders"):
                return ("A", {HTTP_HEADER.CONTENT_RANGE: "bytes 0-0/100"}, 206)
            return ("x", {}, 200)
        self._patchGetPage(_getPage)
        self.assertTrue(checks.checkNullConnection())
        self.assertEqual(kb.nullConnection, NULLCONNECTION.RANGE)

    def test_not_supported(self):
        # nothing usable on any method -> nullConnection ends up False
        self._patchGetPage(lambda *a, **kw: ("xx", {}, 200))
        self.assertFalse(checks.checkNullConnection())
        self.assertFalse(kb.nullConnection)


class TestCheckConnection(_ChecksTestBase):
    def setUp(self):
        super(TestCheckConnection, self).setUp()
        conf.hostname = "1.2.3.4"   # dotted-quad -> no DNS resolution
        conf.string = conf.regexp = None
        conf.cj = None
        conf.ignoreCode = None
        kb.httpErrorCodes = {}
        checks.wasLastResponseHTTPError = lambda: False
        checks.wasLastResponseDBMSError = lambda: False
        td = getCurrentThreadData()
        td.lastPage = "PAGE CONTENT"
        td.lastCode = 200

    class _Headers(object):
        headers = "Server: test\r\n"

    def test_success_sets_error_is_none(self):
        self._patchQueryPage(lambda *a, **kw: ("PAGE CONTENT", self._Headers(), 200))
        self.assertTrue(checks.checkConnection())
        self.assertTrue(kb.errorIsNone)
        self.assertEqual(kb.originalPage, "PAGE CONTENT")

    def test_dbms_error_clears_error_is_none(self):
        self._patchQueryPage(lambda *a, **kw: ("oops SQL error", self._Headers(), 200))
        checks.wasLastResponseDBMSError = lambda: True
        self.assertTrue(checks.checkConnection())
        self.assertFalse(kb.errorIsNone)

    def test_string_not_in_response_still_continues(self):
        conf.string = "NEEDLE-NOT-PRESENT"
        self._patchQueryPage(lambda *a, **kw: ("haystack only", self._Headers(), 200))
        # warns but carries on (returns True)
        self.assertTrue(checks.checkConnection())


class TestCheckWaf(_ChecksTestBase):
    def setUp(self):
        super(TestCheckWaf, self).setUp()
        conf.string = conf.notString = conf.regexp = None
        conf.dummy = conf.offline = conf.skipWaf = None
        kb.originalCode = 200
        kb.originalPage = "page"
        conf.parameters = {PLACE.GET: "id=1"}
        kb.resendPostOnRedirect = False
        conf.timeout = 30
        kb.identifiedWafs = []
        conf.tamper = None
        kb.tamperFunctions = []
        checks.agent.addPayloadDelimiters = lambda v: v

    def test_skips_when_string_set(self):
        conf.string = "x"
        self.assertIsNone(checks.checkWaf())

    def test_skips_when_ratio_is_not_a_similarity(self):
        # '--code' and '--lengths' turn the page ratio into a plain match / no match
        self._patchQueryPage(lambda *a, **kw: self.fail("requested"))
        for option in ("code", "lengths"):
            saved = conf.get(option)
            try:
                conf[option] = 500
                self.assertIsNone(checks.checkWaf(), msg=option)
            finally:
                conf[option] = saved

    def test_not_detected_on_high_ratio(self):
        # queryPage()[1] is the ratio; high ratio -> not blocked
        self._patchQueryPage(lambda *a, **kw: ("ok", 0.9, 200))
        self.assertFalse(checks.checkWaf())

    def test_not_detected_when_harmless_value_differs_too(self):
        # e.g. API refusing any unknown parameter or an accidental error, while after a block (e.g. ban) nothing can be told
        checks.readInput = lambda *a, **kw: True
        import lib.utils.wafbypass as wafbypass
        self.addCleanup(setattr, wafbypass, "neutralizeFingerprint", wafbypass.neutralizeFingerprint)
        wafbypass.neutralizeFingerprint = lambda: None

        for responses, expected in (
            (((0.1, 400), (0.1, 400)), False),
            (((0.1, 406), (0.1, 403)), True),
            (((0.1, 403), (0.1, 400)), True),   # WAF/IPS in front of such API
            (((0.1, 406), (0.1, 406)), False),
            (((0.1, 500), (0.9, 200), (0.9, 200)), False),
            (((0.1, 406), (0.9, 200), (0.1, 406)), True),
        ):
            responses = list(responses)

            def _fn(*args, **kwargs):
                ratio, getCurrentThreadData().lastCode = responses.pop(0)
                return None, ratio

            self._patchQueryPage(_fn)
            self.assertEqual(checks.checkWaf(), expected)
            self.assertEqual(responses, [])

    def test_detected_on_low_ratio(self):
        getCurrentThreadData().lastCode = 403
        self._patchQueryPage(lambda *a, **kw: ("blocked", 0.1, 403))
        checks.readInput = lambda *a, **kw: True   # continue + accept bypass
        import lib.utils.wafbypass as wafbypass
        orig = wafbypass.neutralizeFingerprint
        wafbypass.neutralizeFingerprint = lambda: None
        try:
            self.assertTrue(checks.checkWaf())
        finally:
            wafbypass.neutralizeFingerprint = orig

    def test_blocked_default_agent(self):
        # everything is blocked (original request included) because of the default User-Agent
        saved = dict((_, conf.get(_)) for _ in ("agent", "randomAgent", "mobile", "hostname"))
        blocked = lambda: "sqlmap" in dict(conf.httpHeaders)[HTTP_HEADER.USER_AGENT]
        headers = [(HTTP_HEADER.USER_AGENT, "sqlmap/2.0")]
        threadData = getCurrentThreadData()
        savedLast = threadData.lastPage, threadData.lastCode

        def _queryPage(*args, **kwargs):
            page, code = ("blocked", 403) if blocked() else ("page", 200)
            threadData.lastPage, threadData.lastCode = page, code
            return (page, None, code) if kwargs.get("content") else (True, 1.0, code)

        try:
            self._patchQueryPage(_queryPage)
            conf.randomAgent = conf.mobile = None
            conf.hostname = "127.0.0.1"
            for accepted in (True, False):
                conf.agent, conf.httpHeaders, conf.parameters[PLACE.USER_AGENT] = None, list(headers), "sqlmap/2.0"
                kb.originalCode, kb.originalPage, kb.wafBypass = 403, "blocked", None
                checks.readInput = lambda message, *args, **kwargs: accepted or "bypass" not in message
                self.assertTrue(checks.checkWaf())
                self.assertEqual(blocked(), not accepted)
                self.assertEqual(conf.parameters[PLACE.USER_AGENT] == "sqlmap/2.0", not accepted)
                self.assertEqual((kb.originalCode, kb.originalPage), (200, "page") if accepted else (403, "blocked"))

            # accepted bypass is being resumed from the session
            conf.agent, conf.httpHeaders = None, list(headers)
            kb.originalCode, kb.originalPage, kb.wafBypass = 403, "blocked", None
            savedRetrieve, checks.hashDBRetrieve = checks.hashDBRetrieve, lambda *args: True
            try:
                self.assertTrue(checks.checkWaf())
            finally:
                checks.hashDBRetrieve = savedRetrieve
            self.assertEqual((blocked(), kb.originalCode, kb.originalPage), (False, 200, "page"))

            # User-Agent chosen by the user is not touched
            conf.agent, conf.httpHeaders, kb.originalCode = "sqlmap", list(headers), 403
            self.assertFalse(checks.checkWaf())
            self.assertTrue(blocked())
        finally:
            conf.update(saved)
            threadData.lastPage, threadData.lastCode = savedLast


class TestCheckFalsePositives(_ChecksTestBase):
    def test_expressions(self):
        def _evaluated(expression):
            match = re.search(r"\A(\d+)(?:-(\d+))?=(\d+)\Z", expression)
            return match is not None and int(match.group(1)) - int(match.group(2) or 0) == int(match.group(3))

        conf.level = 3
        injection = InjectionDict()
        injection.place, injection.parameter = PLACE.GET, "q"
        injection.data = {PAYLOAD.TECHNIQUE.BOOLEAN: AttribDict()}

        # full-text search ignores repeated words, hence "57=57" and "57=58" always give a different page
        for response, expected in ((_evaluated, True), (lambda expression: len(set(re.findall(r"\d+", expression))) == 1, False), (lambda expression: True, False)):
            checks.checkBooleanExpression = response
            self.assertEqual(checks.checkFalsePositives(injection), expected)

        # page with a random content passing one round by accident
        conf.level = 1
        responses = [True, False, False, False, True, False]
        checks.checkBooleanExpression = lambda expression: responses.pop(0) if responses else False
        self.assertFalse(checks.checkFalsePositives(injection))

    def test_low_match_ratio(self):
        # match ratio comes from a page for some other (longer) error, hence, the one for an invalid statement looked like a True one
        threadData, injection = getCurrentThreadData(), InjectionDict()
        saved = threadData.lastComparisonRatio
        injection.place, injection.parameter = PLACE.GET, "id"
        ratios = {}

        def _oracle(expression):
            match = re.search(r"\A(\d+)=(\d+)\Z", expression)
            threadData.lastComparisonRatio = ratios["invalid"] if ' ' in expression else float(match is not None and match.group(1) == match.group(2))
            return threadData.lastComparisonRatio - injection.data[PAYLOAD.TECHNIQUE.BOOLEAN].matchRatio > 0.05

        checks.checkBooleanExpression = _oracle
        try:
            conf.string = conf.notString = conf.regexp = conf.code = None
            for ratios["invalid"], expected in ((0.12, True), (1.0, False)):    # Note: page for an invalid statement can't be the same as the original one
                injection.data = {PAYLOAD.TECHNIQUE.BOOLEAN: AttribDict({"matchRatio": 0.052, "where": PAYLOAD.WHERE.ORIGINAL})}
                self.assertEqual(checks.checkFalsePositives(injection), expected)
                self.assertEqual(injection.data[PAYLOAD.TECHNIQUE.BOOLEAN].matchRatio, 0.12 if expected else 0.052)
        finally:
            threadData.lastComparisonRatio = saved


class TestCheckInternet(_ChecksTestBase):
    def test_internet_available(self):
        self._patchGetPage(lambda *a, **kw: ("ok", None, checks.CHECK_INTERNET_CODE))
        self.assertTrue(checks.checkInternet())

    def test_internet_unavailable(self):
        self._patchGetPage(lambda *a, **kw: ("captive portal", None, 500))
        self.assertFalse(checks.checkInternet())


class TestExtendTests(_ChecksTestBase):
    _KB = ("reduceTests", "extendTests", "heuristicDbms", "heuristicExtendedDbms", "testMode", "endDetection", "forcedDbms", "dbms", "errorIsNone", "pageTemplate", "testType", "vulnHosts", "cache")
    _CONF = ("tests", "boundaries", "dbms", "testFilter", "testSkip", "technique", "level", "risk", "uChar", "httpCollector")

    def test_dbms_known_only_from_a_payload(self):
        # neither the error messages nor the heuristics know the DBMS, just the successful payload does
        savedKb = dict((_, kb.get(_)) for _ in self._KB)
        savedConf = dict((_, conf.get(_)) for _ in self._CONF)
        saved = save_attrs(checks, "getSortedInjectionTests", "getPageTemplate", "readInput", "checkFalsePositives", "checkSuhosinPatch", "checkFilteredChars")
        savedAgent = save_attrs(checks.agent, "payload", "prefixQuery", "suffixQuery", "getComment")
        requested = []

        def _test(name, stype, level):
            return AttribDict({"title": name, "stype": stype, "level": level, "risk": 1, "clause": [1], "where": [1], "vector": "x",
                               "request": AttribDict({"payload": name}), "response": AttribDict({"time": "5"}), "details": AttribDict({"dbms": DBMS.MYSQL})})

        def _queryPage(payload=None, *args, **kwargs):
            requested.append(payload)
            return payload == "first"

        try:
            for key in ("reduceTests", "extendTests", "heuristicDbms", "heuristicExtendedDbms", "forcedDbms", "dbms"):
                kb[key] = None
            kb.endDetection, kb.vulnHosts = False, set()
            for key in ("dbms", "testFilter", "testSkip", "technique", "uChar", "httpCollector"):
                conf[key] = None
            conf.level, conf.risk = 1, 1
            conf.boundaries = [AttribDict({"level": 1, "clause": [1], "where": [1], "ptype": 1, "prefix": "", "suffix": ""})]
            kb.cache = AttribDict({"intBoundaries": None, "alphaBoundaries": None})
            checks.getSortedInjectionTests = lambda: [_test("first", 5, 1), _test("second", 4, 5)]
            checks.getPageTemplate = lambda *args: ("", False)
            checks.readInput = lambda *args, **kwargs: True
            checks.checkFalsePositives = lambda *args: True
            checks.checkSuhosinPatch = checks.checkFilteredChars = lambda *args: None
            checks.agent.payload = lambda *args, **kwargs: kwargs.get("newValue")
            checks.agent.prefixQuery = checks.agent.suffixQuery = lambda value, *args, **kwargs: value
            checks.agent.getComment = lambda *args: None
            self._patchQueryPage(_queryPage)
            checks.checkSqlInjection(PLACE.GET, "id", "1")
            self.assertEqual(kb.extendTests, [DBMS.MYSQL])
            self.assertIn("second", requested)
        finally:
            restore_attrs(saved)
            restore_attrs(savedAgent)
            for key in savedKb:
                kb[key] = savedKb[key]
            for key in savedConf:
                conf[key] = savedConf[key]


class TestCheckFalsePositivesFallback(_ChecksTestBase):
    def test_time_based_without_boolean(self):
        # page for an invalid statement is the same as for a True one, while the time-based channel is just fine
        def _oracle(expression):
            match = re.search(r"\A(\d+)=(\d+)\Z", expression)
            return PAYLOAD.TECHNIQUE.BOOLEAN in kb.injection.data if match is None else match.group(1) == match.group(2)

        checks.checkBooleanExpression = _oracle
        savedLevel, conf.level = conf.level, 1
        try:
            injection = InjectionDict()
            injection.data[PAYLOAD.TECHNIQUE.BOOLEAN] = injection.data[PAYLOAD.TECHNIQUE.TIME] = AttribDict()
            self.assertTrue(checks.checkFalsePositives(injection))
            self.assertEqual(list(injection.data), [PAYLOAD.TECHNIQUE.TIME])

            injection.data = {PAYLOAD.TECHNIQUE.BOOLEAN: AttribDict()}
            self.assertFalse(checks.checkFalsePositives(injection))

            injection.data = {PAYLOAD.TECHNIQUE.STACKED: AttribDict(), PAYLOAD.TECHNIQUE.TIME: AttribDict()}
            checks.checkBooleanExpression = lambda expression: False
            self.assertFalse(checks.checkFalsePositives(injection))
        finally:
            conf.level = savedLevel

    def test_generic_union_along_with_blind(self):
        def _evaluated(expression):
            match = re.search(r"\A(\d+)(?:-(\d+))?=(\d+)\Z", expression)
            return match is not None and int(match.group(1)) - int(match.group(2) or 0) == int(match.group(3))

        def _injection(title, *techniques):
            retVal = InjectionDict()
            retVal.place, retVal.parameter = PLACE.GET, "q"
            for technique in techniques:
                retVal.data[technique] = AttribDict({"title": title if technique == PAYLOAD.TECHNIQUE.UNION else None})
            return retVal

        generic, specific = "Generic UNION query (NULL) - 1 column", "MySQL UNION query (NULL) - 1 column"
        savedLevel, conf.level = conf.level, 1
        try:
            checks.checkBooleanExpression = lambda expression: False
            injection = _injection(generic, PAYLOAD.TECHNIQUE.STACKED, PAYLOAD.TECHNIQUE.TIME, PAYLOAD.TECHNIQUE.UNION)
            self.assertFalse(checks.checkFalsePositives(injection))

            injection = _injection(specific, PAYLOAD.TECHNIQUE.TIME, PAYLOAD.TECHNIQUE.UNION)
            self.assertTrue(checks.checkFalsePositives(injection))
            self.assertEqual(sorted(injection.data), [PAYLOAD.TECHNIQUE.TIME, PAYLOAD.TECHNIQUE.UNION])

            checks.checkBooleanExpression = lambda expression: PAYLOAD.TECHNIQUE.UNION not in kb.injection.data and _evaluated(expression)
            injection = _injection(generic, PAYLOAD.TECHNIQUE.TIME, PAYLOAD.TECHNIQUE.UNION)
            self.assertTrue(checks.checkFalsePositives(injection))
            self.assertEqual(list(injection.data), [PAYLOAD.TECHNIQUE.TIME])

            checks.checkBooleanExpression = _evaluated
            injection = _injection(generic, PAYLOAD.TECHNIQUE.BOOLEAN, PAYLOAD.TECHNIQUE.UNION)
            self.assertTrue(checks.checkFalsePositives(injection))
            self.assertEqual(sorted(injection.data), [PAYLOAD.TECHNIQUE.BOOLEAN, PAYLOAD.TECHNIQUE.UNION])
        finally:
            conf.level = savedLevel

    def test_union_is_checked_with_guessed_dbms(self):
        # UNION query was tested as if the DBMS was unknown (e.g. CONCAT() without FROM on Apache Derby), hence, a usable one was dropped
        injection = InjectionDict()
        injection.place, injection.parameter = PLACE.GET, "id"
        for technique in (PAYLOAD.TECHNIQUE.BOOLEAN, PAYLOAD.TECHNIQUE.UNION):
            injection.data[technique] = AttribDict({"title": "Generic UNION query (NULL) - 3 columns"})

        def _check(expression):
            match = re.search(r"\A(\d+)(?:-(\d+))?=(\d+)\Z", expression)
            usable = PAYLOAD.TECHNIQUE.UNION not in kb.injection.data or Backend.getIdentifiedDbms() == DBMS.DERBY
            return usable and match is not None and int(match.group(1)) - int(match.group(2) or 0) == int(match.group(3))

        saved = conf.level, kb.dbms, kb.forcedDbms, kb.stickyDBMS, kb.heuristicDbms, kb.heuristicExtendedDbms
        conf.level, kb.dbms, kb.forcedDbms, kb.stickyDBMS, kb.heuristicDbms, kb.heuristicExtendedDbms = 1, None, None, False, None, DBMS.DERBY
        checks.checkBooleanExpression = _check
        try:
            self.assertTrue(checks.checkFalsePositives(injection))
            self.assertEqual(sorted(injection.data), [PAYLOAD.TECHNIQUE.BOOLEAN, PAYLOAD.TECHNIQUE.UNION])
            self.assertIsNone(kb.forcedDbms)
        finally:
            conf.level, kb.dbms, kb.forcedDbms, kb.stickyDBMS, kb.heuristicDbms, kb.heuristicExtendedDbms = saved


class TestChooseMatchString(unittest.TestCase):
    def test_numbers_and_short_ones_are_the_last_resort(self):
        # e.g. "37" is a part of response header "Date: Tue, 22 Dec 2026 16:48:37 GMT" once in a minute
        self.assertEqual(checks.chooseMatchString(["37", "in", "4070", "available", "widget", "5"]), "widget")
        self.assertEqual(checks.chooseMatchString(["5", "37", "a.b"]), "37")
        self.assertEqual(checks.chooseMatchString(["5", "a.b"]), "a.b")


class TestCheckFilteredChars(_ChecksTestBase):
    def test_removed_character(self):
        # e.g. MySQL: "...AND 43214320" (character '>' removed) is True as well as "...AND 4321>4320"
        import re
        from lib.core.enums import PAYLOAD

        injection = InjectionDict()
        injection.data = {PAYLOAD.TECHNIQUE.BOOLEAN: AttribDict(), PAYLOAD.TECHNIQUE.TIME: AttribDict()}
        conf.tamper = None

        for removed, expected in ((True, ["between"]), (False, []), (None, ["between"])):
            def _check(expression, *args, **kwargs):
                for function in kb.tamperFunctions:
                    expression = function(payload="1 AND %s" % expression)[len("1 AND "):]
                if removed is None and '>' in expression:   # Note: request is being blocked
                    return False
                elif removed:
                    expression = expression.replace('>', "")
                match = re.search(r"\A(\d+)>(\d+)\Z", expression)
                return int(match.group(1)) > int(match.group(2)) if match else True

            kb.tamperFunctions = []
            checks.checkBooleanExpression = _check
            checks.checkFilteredChars(injection)
            self.assertEqual([_.__name__ for _ in kb.tamperFunctions], expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
