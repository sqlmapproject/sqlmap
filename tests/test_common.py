#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Consolidated unit coverage for lib/core/common.py.

This module merges the previously separate test_common_utils.py,
test_common_parsers.py and the common.py-specific classes from
test_core_more.py, test_core_extra.py and test_core_final.py into a single
file. Test logic is unchanged from those sources.

Everything runs in isolation (no network, no DBMS, no persistent filesystem
mutation of the project). Any function that reads/writes global conf/kb/Backend
state has that state saved and restored around the call so test ordering stays
irrelevant. Temp files go to the temporary directory and are removed.

stdlib unittest only (no pytest / no pip); works on Python 2.7 and 3.x.
"""

import atexit
import base64
import itertools
import json
import os
import re
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms
bootstrap()

from lib.core.data import conf, kb, logger, paths
from lib.core.defaults import defaults
from lib.core.enums import (
    CHARSET_TYPE,
    DBMS,
    EXPECTED,
    HTTPMETHOD,
    PLACE,
    SORT_ORDER,
)
from lib.core.exception import (
    SqlmapSystemException,
)
from lib.core.threads import getCurrentThreadData
from lib.core.settings import (
    NULL,
    PAYLOAD_DELIMITER,
    REFLECTED_VALUE_MARKER,
)
from lib.core.common import (
    aliasToDbmsEnum,
    applyFunctionRecursively,
    arrayizeValue,
    Backend,
    boldifyMessage,
    calculateDeltaSeconds,
    checkFile,
    checkOldOptions,
    checkSystemEncoding,
    cleanReplaceUnicode,
    commonFinderOnly,
    enumValueToNameLookup,
    expandAsteriskForColumns,
    extractErrorMessage,
    extractExpectedValue,
    extractRegexResult,
    extractStructuralTokens,
    extractTextTagContent,
    filePathToSafeString,
    filterListValue,
    filterNone,
    filterPairValues,
    filterStringValue,
    findMultipartPostBoundary,
    findPageForms,
    flattenValue,
    Format,
    getCharset,
    getFilteredPageContent,
    getHeader,
    getLimitRange,
    getPageWordSet,
    getPartRun,
    getRequestHeader,
    getSQLSnippet,
    getTechnique,
    getText,
    intersect,
    isDBMSVersionAtLeast,
    isListLike,
    isNoneValue,
    isNullValue,
    isNumber,
    isNumPosStrValue,
    isWindowsDriveLetterPath,
    isZipFile,
    joinValue,
    listToStrValue,
    normalizeUnicode,
    paramToDict,
    parseJson,
    parsePasswordHash,
    parseRequestFile,
    parseTargetDirect,
    parseTargetUrl,
    parseUnionPage,
    removePostHintPrefix,
    removeReflectiveValues,
    resetCookieJar,
    safeExpandUser,
    safeFilepathEncode,
    safeSQLIdentificatorNaming,
    safeStringFormat,
    saveConfig,
    serializeObject,
    setColor,
    setTechnique,
    splitFields,
    trimAlphaNum,
    unArrayizeValue,
    unserializeObject,
    urlencode,
    zeroDepthSearch,
)

SCRATCH = tempfile.mkdtemp(prefix="sqlmap-tests-")   # per-run temp dir (portable; replaces a stale hardcoded path)
atexit.register(lambda: shutil.rmtree(SCRATCH, ignore_errors=True))


def _write_temp(content, suffix):
    """Write `content` (str) to a temporary file, return its path."""
    if not os.path.isdir(SCRATCH):
        os.makedirs(SCRATCH)
    handle, path = tempfile.mkstemp(suffix=suffix, dir=SCRATCH)
    os.write(handle, content if isinstance(content, bytes) else content.encode("utf-8"))
    os.close(handle)
    return path


class _FakeRequest(object):
    """Minimal stand-in for urllib2.Request used by getRequestHeader()."""

    def __init__(self, headers):
        self.headers = headers

    def header_items(self):
        return self.headers.items()


# =========================================================================== #
# from tests/test_common_utils.py
# =========================================================================== #

class TestParamToDict(unittest.TestCase):
    """Parameter string -> OrderedDict for the various injection places."""

    def test_get_two_params(self):
        result = paramToDict(PLACE.GET, "id=1&name=foo")
        self.assertEqual(list(result.items()), [("id", "1"), ("name", "foo")])

    def test_get_preserves_order(self):
        result = paramToDict(PLACE.GET, "c=3&a=1&b=2")
        self.assertEqual(list(result.keys()), ["c", "a", "b"])

    def test_post_place(self):
        result = paramToDict(PLACE.POST, "user=admin&pass=secret")
        self.assertEqual(result["user"], "admin")
        self.assertEqual(result["pass"], "secret")

    def test_other_place_parameters_no_warning(self):
        # parameters of '-p' present in some other place are no reason for a warning
        messages = []
        _, conf.testParameter = conf.testParameter, ["id", "sort"]
        self.addCleanup(setattr, conf, "testParameter", _)
        self.addCleanup(setattr, logger, "warning", logger.warning)
        logger.warning = messages.append

        self.assertFalse(paramToDict(PLACE.COOKIE, "session=1"))
        self.assertEqual(messages, [])

    def test_empty_value(self):
        result = paramToDict(PLACE.GET, "id=&name=x")
        self.assertEqual(result["id"], "")
        self.assertEqual(result["name"], "x")

    def test_tainted_values(self):
        # ordinary values starting with 999 (e.g. ID, phone number or price) are not leftovers of a manual testing
        from lib.core import common

        messages = []
        self.addCleanup(setattr, common, "readInput", common.readInput)
        self.addCleanup(setattr, logger, "warning", logger.warning)
        common.readInput = lambda *args, **kwargs: True
        logger.warning = messages.append

        for value, expected in (("99912", False), ("9995550100", False), ("999.99", False), ("999", True), ("9999", True), ("9999 OR 1=1", True), ("-1", True)):
            del messages[:]
            paramToDict(PLACE.GET, "id=%s" % value)
            self.assertEqual(any("tainted" in _ for _ in messages), expected, msg=value)

    def test_value_with_equal_signs(self):
        # value is re-joined on '=' so embedded '=' survives
        result = paramToDict(PLACE.GET, "token=a=b=c")
        self.assertEqual(result["token"], "a=b=c")

    def test_cookie_delimiter(self):
        # COOKIE place splits on ';' rather than '&'
        result = paramToDict(PLACE.COOKIE, "foo=bar;baz=qux")
        self.assertEqual(list(result.items()), [("foo", "bar"), ("baz", "qux")])

    def test_param_without_equals_ignored(self):
        # an element with no '=' has len(parts) < 2 and is skipped
        result = paramToDict(PLACE.GET, "lonely&id=1")
        self.assertEqual(list(result.items()), [("id", "1")])

    def test_html_entity_in_value_not_split(self):
        # a genuine HTML entity in a value must not be split on its '&'/';' (any entity length)
        result = paramToDict(PLACE.GET, "q=foo&amp;bar&id=5")
        self.assertEqual(list(result.items()), [("q", "foo&amp;bar"), ("id", "5")])
        result = paramToDict(PLACE.GET, "q=foo&mdash;bar&id=5")
        self.assertEqual(list(result.items()), [("q", "foo&mdash;bar"), ("id", "5")])

    def test_html_entity_in_cookie_value_not_corrupted(self):
        # regression: the entity's own ';' must not act as the cookie delimiter
        result = paramToDict(PLACE.COOKIE, "token=a&mdash;b; id=5")
        self.assertEqual(list(result.items()), [("token", "a&mdash;b"), ("id", "5")])

    def test_non_entity_ampersand_still_splits(self):
        # "&nope;" is not a real entity, so '&' remains a genuine delimiter
        result = paramToDict(PLACE.GET, "a=1&nope=2")
        self.assertEqual(list(result.items()), [("a", "1"), ("nope", "2")])

    def test_base64_value(self):
        for name, value in (("base64Parameter", ["q"]), ("testParameter", None), ("multipleTargets", None), ("paramDel", None), ("csrfToken", None)):
            self.addCleanup(conf.__setitem__, name, conf.get(name))
            conf[name] = value
        self.addCleanup(setattr, kb, "base64Originals", kb.base64Originals)
        kb.base64Originals = {}

        for value in ("YVxiKzE=", "YVxiKzE%3D"):    # Note: 'a\b+1'
            self.assertEqual(list(paramToDict(PLACE.POST, "id=1&q=%s" % value).items()), [("id", "1"), ("q", "a\\b+1")])
            self.assertEqual(kb.base64Originals, {"q": value})

    def test_value_with_structure(self):
        # injecting inside of the value, while the rest of it (and other parameters) stays the same
        from lib.core import common
        from lib.core.settings import BOUNDED_INJECTION_MARKER as MARKER

        def _parse(value):
            return json.loads(re.sub(r"\d{4,}(?=%s)" % re.escape(MARKER), "RAND", value))

        self.addCleanup(setattr, common, "readInput", common.readInput)
        for name in ("testParameter", "multipleTargets", "base64Parameter", "paramDel", "csrfToken"):
            self.addCleanup(conf.__setitem__, name, conf.get(name))
            conf[name] = None
        common.readInput = lambda *args, **kwargs: True

        for value, expected in (
            ('{"a":1,"b":{"c":true,"d":null},"e":[]}', {"a": {"a": "1%s", "b": {"c": True, "d": None}, "e": []}, "c": {"a": 1, "b": {"c": "true%s", "d": None}, "e": []}, "d": {"a": 1, "b": {"c": True, "d": "RAND%s"}, "e": []}, "e": {"a": 1, "b": {"c": True, "d": None}, "e": ["RAND%s"]}}),
            ('{"a": 1, "b": "x"}', {"a": {"a": "1%s", "b": "x"}, "b": {"a": 1, "b": "x%s"}}),
            ('{"a":"1*","b":["2"]}', {"a": {"a": "1%s", "b": ["2"]}}),
        ):
            result = paramToDict(PLACE.GET, "x=0&q=%s&z=2" % value)
            self.assertEqual(sorted(result), sorted(["x", "z"] + ["q (%s)" % key for key in expected]))
            for key in expected:
                actual = re.search(r"\Ax=0&q=(.+)&z=2\Z", result["q (%s)" % key]).group(1)
                self.assertEqual(_parse(actual), json.loads(json.dumps(expected[key]).replace("%s", MARKER)))
                self.assertEqual(", " in actual, ", " in value)      # Note: formatting stays the same too

        for value, expected in (("<a><b>7</b></a>", "<a><b>7%s</b></a>"), ("(1)", "(1%s)")):
            self.assertEqual(paramToDict(PLACE.GET, "x=0&q=%s&z=2" % value)["q"], "x=0&q=%s&z=2" % (expected % MARKER))

    def test_json_deserializable_candidates_keep_json_escaping(self):
        # The candidate value is spliced into the parameter string: backslashes/newlines inside JSON
        # data must not be interpreted as re.sub replacement escapes (which corrupted the JSON).
        import lib.core.common as common
        from lib.core.settings import BOUNDED_INJECTION_MARKER

        keys = ("testParameter", "multipleTargets", "base64Parameter", "paramDel", "cookieDel", "csrfToken")
        existed = set(_ for _ in keys if _ in conf)
        saved = dict((_, conf.get(_)) for _ in keys)
        original_readInput = common.readInput
        try:
            conf.testParameter = conf.multipleTargets = conf.base64Parameter = None
            conf.paramDel = conf.cookieDel = conf.csrfToken = None
            common.readInput = lambda *a, **k: 'Y'
            for body, expected in (
                ('q={"name":"a\\\\b"}', 'a\\b'),
                ('q={"name":"a\\nb"}', 'a\nb'),
                ('q={"name":"a\\"b"}', 'a"b'),
            ):
                result = paramToDict(PLACE.GET, body)
                self.assertEqual(len(result), 1)
                candidate = list(result.values())[0]
                parsed = json.loads(candidate.split("=", 1)[1])
                self.assertEqual(parsed["name"], expected + BOUNDED_INJECTION_MARKER)
        finally:
            common.readInput = original_readInput
            for key in keys:
                if key in existed:
                    conf[key] = saved[key]
                else:
                    conf.pop(key, None)


class TestExpandMnemonics(unittest.TestCase):
    def test_value_with_equal_sign(self):
        from lib.core.common import expandMnemonics
        try:
            from optparse import OptionGroup, OptionParser
        except ImportError:  # Note: deprecated
            return

        class _(object):
            pass

        parser = OptionParser()
        group = OptionGroup(parser, "Target")
        group.add_option("-u", "--url", dest="url")
        group.add_option("--batch", dest="batch", action="store_true")
        parser.add_option_group(group)

        expandMnemonics("u=http://t/?id=1&x=2,bat", parser, _)
        self.assertEqual((_.url, _.batch), ("http://t/?id=1&x=2", True))


class TestGetCharset(unittest.TestCase):
    """Inference charsets are fixed integer tables."""

    def test_binary(self):
        self.assertEqual(getCharset(CHARSET_TYPE.BINARY), [0, 1, 47, 48, 49])

    def test_default_is_full_ascii(self):
        self.assertEqual(getCharset(None), list(range(0, 128)))

    def test_digits(self):
        result = getCharset(CHARSET_TYPE.DIGITS)
        self.assertEqual(result, list(range(0, 10)) + list(range(47, 58)))

    def test_alpha_has_no_digits(self):
        result = getCharset(CHARSET_TYPE.ALPHA)
        # ASCII codes for '0'..'9' are 48..57; ALPHA must exclude them
        self.assertFalse(any(48 <= _ <= 57 for _ in result))
        self.assertIn(ord("A"), result)
        self.assertIn(ord("z"), result)

    def test_alphanum_superset_of_alpha(self):
        alpha = set(getCharset(CHARSET_TYPE.ALPHA))
        alphanum = set(getCharset(CHARSET_TYPE.ALPHANUM))
        self.assertTrue(alpha.issubset(alphanum))
        self.assertIn(ord("5"), alphanum)

    def test_hexadecimal_contains_hex_letters(self):
        result = getCharset(CHARSET_TYPE.HEXADECIMAL)
        for ch in "0123456789abcdefABCDEF":
            self.assertIn(ord(ch), result, msg="missing %r" % ch)


class TestGetLimitRange(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(list(getLimitRange(10)), list(range(0, 10)))

    def test_plus_one(self):
        self.assertEqual(list(getLimitRange(3, plusOne=True)), [1, 2, 3])

    def test_string_count_coerced(self):
        # count is int()-coerced internally
        self.assertEqual(list(getLimitRange("4")), [0, 1, 2, 3])

    def test_length(self):
        self.assertEqual(len(getLimitRange(7)), 7)


class TestParseUnionPage(unittest.TestCase):
    def test_none(self):
        self.assertIsNone(parseUnionPage(None))

    def test_two_entries(self):
        page = "%sfoo%s%sbar%s" % (kb.chars.start, kb.chars.stop, kb.chars.start, kb.chars.stop)
        # returns a BigArray; compare element-wise
        self.assertEqual(list(parseUnionPage(page)), ["foo", "bar"])

    def test_single_entry_unwrapped(self):
        # a lone wrapped string is returned as the bare string, not a 1-element list
        page = "%shello%s" % (kb.chars.start, kb.chars.stop)
        self.assertEqual(parseUnionPage(page), "hello")

    def test_multi_column_row(self):
        # a single row whose values are joined by kb.chars.delimiter becomes one
        # nested list entry
        page = "%sa%sb%s" % (kb.chars.start, kb.chars.delimiter, kb.chars.stop)
        self.assertEqual(list(parseUnionPage(page)), [["a", "b"]])

    def test_unmarked_page_returned_verbatim(self):
        self.assertEqual(parseUnionPage("no markers here"), "no markers here")


class TestSafeStringFormat(unittest.TestCase):
    def test_basic_tuple(self):
        self.assertEqual(safeStringFormat("SELECT foo FROM %s LIMIT %d", ("bar", "1")),
                         "SELECT foo FROM bar LIMIT 1")

    def test_literal_percent_preserved(self):
        self.assertEqual(
            safeStringFormat("SELECT foo FROM %s WHERE name LIKE '%susan%' LIMIT %d", ("bar", "1")),
            "SELECT foo FROM bar WHERE name LIKE '%susan%' LIMIT 1")

    def test_single_string_param(self):
        self.assertEqual(safeStringFormat("a %s b", "X"), "a X b")

    def test_scalar_non_string(self):
        self.assertEqual(safeStringFormat("n=%d", 5), "n=5")


class TestUrlencode(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(urlencode("AND 1>(2+3)#"), "AND%201%3E%282%2B3%29%23")

    def test_none(self):
        self.assertIsNone(urlencode(None))

    def test_spaceplus(self):
        self.assertEqual(urlencode("a b", spaceplus=True), "a+b")

    def test_convall_encodes_safe_chars(self):
        # with convall the explicit 'safe' set is dropped, so '/' gets encoded
        self.assertEqual(urlencode("a/b", convall=True), "a%2Fb")

    def test_safe_char_default_kept(self):
        # by default '-' and '_' are in the safe set
        self.assertEqual(urlencode("a-b_c"), "a-b_c")


class TestParseTargetUrl(unittest.TestCase):
    """parseTargetUrl mutates conf.* in place; save and restore everything touched."""

    def _save(self):
        return {k: conf.get(k) for k in
                ("url", "scheme", "path", "hostname", "port", "ipv6")}

    def _restore(self, saved):
        for k, v in saved.items():
            conf[k] = v

    def test_https_url(self):
        saved = self._save()
        orig_params = conf.parameters.get(PLACE.GET)
        try:
            conf.url = "https://www.test.com/?id=1"
            parseTargetUrl()
            self.assertEqual(conf.hostname, "www.test.com")
            self.assertEqual(conf.scheme, "https")
            self.assertEqual(conf.port, 443)
            self.assertEqual(conf.parameters[PLACE.GET], "id=1")
        finally:
            self._restore(saved)
            if orig_params is None:
                conf.parameters.pop(PLACE.GET, None)
            else:
                conf.parameters[PLACE.GET] = orig_params

    def test_scheme_defaulted_and_port(self):
        saved = self._save()
        try:
            conf.url = "example.org:8080/app"
            parseTargetUrl()
            self.assertEqual(conf.hostname, "example.org")
            self.assertEqual(conf.scheme, "http")
            self.assertEqual(conf.port, 8080)
        finally:
            self._restore(saved)

    def test_empty_url_returns_none(self):
        saved = self._save()
        try:
            conf.url = ""
            self.assertIsNone(parseTargetUrl())
        finally:
            self._restore(saved)


class TestParseTargetDirect(unittest.TestCase):
    """parseTargetDirect under smokeMode (early-returns before driver imports)."""

    def _save(self):
        return {k: conf.get(k) for k in
                ("direct", "dbms", "dbmsUser", "dbmsPass", "dbmsDb", "hostname", "port")}

    def _restore(self, saved):
        for k, v in saved.items():
            conf[k] = v

    def test_full_mysql_dsn(self):
        saved = self._save()
        orig_smoke = kb.smokeMode
        orig_none = conf.parameters.get(None)
        try:
            kb.smokeMode = True
            conf.direct = "mysql://root:testpass@127.0.0.1:3306/testdb"
            parseTargetDirect()
            self.assertEqual(conf.dbms, "mysql")
            self.assertEqual(conf.dbmsUser, "root")
            self.assertEqual(conf.dbmsPass, "testpass")
            self.assertEqual(conf.dbmsDb, "testdb")
            self.assertEqual(conf.hostname, "127.0.0.1")
            self.assertEqual(conf.port, 3306)
        finally:
            self._restore(saved)
            kb.smokeMode = orig_smoke
            if orig_none is None:
                conf.parameters.pop(None, None)
            else:
                conf.parameters[None] = orig_none

    def test_quoted_password(self):
        saved = self._save()
        orig_smoke = kb.smokeMode
        orig_none = conf.parameters.get(None)
        try:
            kb.smokeMode = True
            conf.direct = "mysql://user:'P@ssw0rd'@127.0.0.1:3306/test"
            parseTargetDirect()
            self.assertEqual(conf.dbmsPass, "P@ssw0rd")
            self.assertEqual(conf.hostname, "127.0.0.1")
        finally:
            self._restore(saved)
            kb.smokeMode = orig_smoke
            if orig_none is None:
                conf.parameters.pop(None, None)
            else:
                conf.parameters[None] = orig_none

    def test_quote_characters_inside_credentials(self):
        # Note: only a matching pair of surrounding quotes is syntax, other quote characters are part of the value
        saved = self._save()
        orig_smoke = kb.smokeMode
        orig_none = conf.parameters.get(None)
        try:
            kb.smokeMode = True
            for direct, user, password in (
                ("mysql://user:Pa55\"@127.0.0.1:3306/test", "user", "Pa55\""),
                ("mysql://user:'Pa55\"'@127.0.0.1:3306/test", "user", "Pa55\""),
                ("mysql://user:\"'P@ss'\"@127.0.0.1:3306/test", "user", "'P@ss'"),
                ("mysql://user:'@127.0.0.1:3306/test", "user", "'"),
            ):
                conf.direct = direct
                parseTargetDirect()
                self.assertEqual((conf.dbmsUser, conf.dbmsPass), (user, password), direct)
                self.assertEqual(conf.hostname, "127.0.0.1")
        finally:
            self._restore(saved)
            kb.smokeMode = orig_smoke
            if orig_none is None:
                conf.parameters.pop(None, None)
            else:
                conf.parameters[None] = orig_none

    def test_empty_direct_returns_none(self):
        saved = self._save()
        try:
            conf.direct = None
            self.assertIsNone(parseTargetDirect())
        finally:
            self._restore(saved)


class TestSafeSQLIdentificatorNaming(unittest.TestCase):
    """Quoting of identifiers is DBMS-specific; drive it via kb.forcedDbms."""

    def _run(self, dbms, name, **kw):
        orig = kb.forcedDbms
        try:
            kb.forcedDbms = dbms
            return getText(safeSQLIdentificatorNaming(name, **kw))
        finally:
            kb.forcedDbms = orig

    def test_mssql_keyword_bracketed(self):
        self.assertEqual(self._run(DBMS.MSSQL, "begin"), "[begin]")

    def test_plain_name_unquoted(self):
        self.assertEqual(self._run(DBMS.MSSQL, "foobar"), "foobar")

    def test_firebird_name_with_space_double_quoted(self):
        self.assertEqual(self._run(DBMS.FIREBIRD, "foo bar"), '"foo bar"')

    def test_mysql_keyword_backticked(self):
        self.assertEqual(self._run(DBMS.MYSQL, "select"), "`select`")

    def test_unsafe_naming_passthrough(self):
        orig = conf.unsafeNaming
        try:
            conf.unsafeNaming = True
            self.assertEqual(self._run(DBMS.MYSQL, "select"), "select")
        finally:
            conf.unsafeNaming = orig

    def test_part_of_select_keyword_quoted(self):
        # fields are replaced textually inside the query, where column 'S' would hit the "SELECT" itself
        for dbms, expected in ((DBMS.SQLITE, "`S`"), (DBMS.PGSQL, '"S"'), (DBMS.MSSQL, "[S]")):
            self.assertEqual(self._run(dbms, "S"), expected)
            self.assertEqual(self._run(dbms, expected), expected)  # Note: already safe names can go through it again (e.g. -C "[S]")
            self.assertEqual(self._run(dbms, "s"), "s")

    def test_oracle_keyword_quoted(self):
        self.assertEqual(self._run(DBMS.ORACLE, "TABLE"), '"TABLE"')


class TestGetPartRun(unittest.TestCase):
    def test_no_dbms_handler_in_stack(self):
        # called from a test (no conf.dbmsHandler.* on the stack) -> None
        self.assertIsNone(getPartRun())

    def test_non_alias_form_also_none(self):
        self.assertIsNone(getPartRun(alias=False))

    def test_enumeration_method(self):
        # e.g. type of the content inside of a REST API response
        class _Handler(object):
            def getTables(self):
                return self._retrieve()

            def getHostname(self):
                return self._retrieve()

            def getCurrentUser(self):
                return self.getHostname()

            def _retrieve(self):
                return getPartRun(alias=False), getPartRun()

        old, conf.dbmsHandler = conf.dbmsHandler, _Handler()
        try:
            self.assertEqual(conf.dbmsHandler.getTables(), ("getTables", "Tables"))
            self.assertEqual(conf.dbmsHandler.getHostname(), ("getHostname", "getHostname"))
            self.assertEqual(conf.dbmsHandler.getCurrentUser(), ("getHostname", "getHostname"))     # Note: the closest one
        finally:
            conf.dbmsHandler = old


# =========================================================================== #
# from tests/test_common_parsers.py
# =========================================================================== #

class TestOpenFileEncoding(unittest.TestCase):
    def test_utf16(self):
        from lib.core.common import openFile

        for encoding in ("utf-16", "utf-8", "utf-8-sig"):
            handle, path = tempfile.mkstemp()
            try:
                os.write(handle, u"http://h/?id=1\r\n\u0161\r\n".encode(encoding))
                os.close(handle)
                with openFile(path) as f:
                    self.assertEqual(f.read(), u"http://h/?id=1\r\n\u0161\r\n")
            finally:
                os.unlink(path)


class TestParseRequestFileBurp(unittest.TestCase):
    """_parseBurpLog via parseRequestFile (plain '=====' log + Burp XML history)."""

    def setUp(self):
        self._scope = conf.scope
        self._method = conf.method
        self._headers = conf.headers
        conf.scope = None
        conf.method = None  # avoid a leaked conf.method overriding the parsed verb

    def tearDown(self):
        conf.scope = self._scope
        conf.method = self._method
        conf.headers = self._headers

    def test_absolute_uri_without_host(self):
        path = _write_temp("GET http://www.target.com:8080/vuln.php?id=1 HTTP/1.0\r\nUser-Agent: foobar\r\n\r\n", ".txt")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)

        self.assertEqual(targets, [("http://www.target.com:8080/vuln.php?id=1", HTTPMETHOD.GET, None, None, (("User-Agent", "foobar"),))])

    def test_plain_burp_log_get(self):
        content = (
            "======================================================\n"
            "GET http://www.target.com:80/vuln.php?id=1 HTTP/1.1\n"
            "Host: www.target.com\n"
            "Cookie: PHPSESSID=abc\n"
            "======================================================\n"
        )
        path = _write_temp(content, ".log")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)

        self.assertEqual(len(targets), 1)
        url, method, data, cookie, headers = targets[0]
        self.assertEqual(url, "http://www.target.com:80/vuln.php?id=1")
        self.assertEqual(method, HTTPMETHOD.GET)
        self.assertIsNone(data)
        self.assertEqual(cookie, "PHPSESSID=abc")
        self.assertIn(("Host", "www.target.com"), headers)

    def test_conditional_headers_are_dropped(self):
        for names in (("Host", "If-None-Match", "If-Modified-Since", "Connection"), ("host", "if-none-match", "if-modified-since", "connection")):
            path = _write_temp("GET /vuln.php?id=1 HTTP/2\r\n%s: www.target.com\r\n%s: \"abc\"\r\n%s: x\r\n%s: keep-alive\r\n\r\n" % names, ".txt")
            try:
                targets = list(parseRequestFile(path))
            finally:
                os.unlink(path)

            self.assertEqual(targets[0][4], ((names[0], "www.target.com"),))

    def test_chunked_body(self):
        for newline in ("\r\n", "\n"):
            path = _write_temp(newline.join(("POST /vuln.php HTTP/1.1", "Host: www.target.com", "Transfer-Encoding: chunked", "", "5;x=y", "id=1&", "3", "z=2", "0", "", "")), ".txt")
            try:
                _, _, data, _, headers = list(parseRequestFile(path))[0]
            finally:
                os.unlink(path)

            self.assertEqual((data, headers), ("id=1&z=2", (("Host", "www.target.com"),)))

    def test_response_after_request(self):
        path = _write_temp("GET /vuln.php?id=1 HTTP/1.1\r\nHost: www.target.com\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\nSet-Cookie: a=b\r\n\r\nhello", ".txt")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)

        self.assertEqual(targets, [("http://www.target.com:80/vuln.php?id=1", HTTPMETHOD.GET, None, None, (("Host", "www.target.com"),))])

        path = _write_temp("POST /vuln.php HTTP/1.1\r\nHost: www.target.com\r\n\r\nid=1&b=2\r\nHTTP/1.1 200 OK\r\nServer: foo\r\n\r\nhello", ".txt")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)

        self.assertEqual([_[2] for _ in targets], ["id=1&b=2"])

    def test_burp_xml_history_base64_request(self):
        req = "GET /vuln.php?id=1 HTTP/1.1\r\nHost: www.target.com\r\nCookie: SID=xyz\r\n\r\n"
        b64 = base64.b64encode(req.encode()).decode()
        xml = ('<items><item><port>80</port>'
               '<request base64="true"><![CDATA[%s]]></request>'
               '</item></items>' % b64)
        path = _write_temp(xml, ".xml")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)

        self.assertEqual(len(targets), 1)
        url, method, data, cookie, headers = targets[0]
        self.assertEqual(url, "http://www.target.com:80/vuln.php?id=1")
        self.assertEqual(method, HTTPMETHOD.GET)
        self.assertEqual(cookie, "SID=xyz")

    def test_burp_xml_history_protocol(self):
        # Note: item's <protocol> decides the scheme (the port alone can't tell e.g. HTTPS on 8443 or HTTP on 443)
        req = base64.b64encode(b"GET /vuln.php?id=1 HTTP/1.1\r\nHost: www.target.com\r\n\r\n").decode()
        items = "".join('<item><port>%s</port>\n<protocol>%s</protocol><request base64="true"><![CDATA[%s]]></request></item>' % (port, protocol, req) for port, protocol in ((8443, "https"), (443, "http"), (443, "https"), (8080, "")))
        path = _write_temp("<items>%s</items>" % items, ".xml")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)

        self.assertEqual([_[0] for _ in targets], ["https://www.target.com:8443/vuln.php?id=1", "http://www.target.com:443/vuln.php?id=1", "https://www.target.com:443/vuln.php?id=1", "http://www.target.com:8080/vuln.php?id=1"])
        self.assertTrue(all("://" not in value for _ in targets for key, value in _[4] if key == "Host"))

    def test_har_log(self):
        # Note: HAR (HTTP Archive) logs (e.g. ZAP, browsers), including HTTP/2 entries (pseudo-headers, no Host)
        entries = [
            {"request": {"method": "GET", "url": "https://www.target.com:8443/vuln.php?id=1", "headers": [{"name": "Host", "value": "www.target.com:8443"}, {"name": "Cookie", "value": "SID=xyz"}]}},
            {"request": {"method": "POST", "url": "https://www.target.com/api", "headers": [{"name": ":authority", "value": "www.target.com"}, {"name": "content-type", "value": "application/json"}], "postData": {"text": '{"id": 1}'}}},
            {"request": {"method": "GET", "url": "https://www.target.com/logo.png", "headers": []}},
        ]
        path = _write_temp(json.dumps({"log": {"version": "1.2", "entries": entries}}), ".har")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)

        self.assertEqual([_[:4] for _ in targets], [("https://www.target.com:8443/vuln.php?id=1", HTTPMETHOD.GET, None, "SID=xyz"), ("https://www.target.com/api", HTTPMETHOD.POST, '{"id": 1}', None)])
        self.assertEqual(targets[1][4], (("Host", "www.target.com"), ("content-type", "application/json")))

    def test_post_body_captured(self):
        content = (
            "======================================================\n"
            "POST http://www.target.com:80/login HTTP/1.1\n"
            "Host: www.target.com\n"
            "Content-Length: 17\n"
            "\n"
            "user=admin&pw=1\n"
            "======================================================\n"
        )
        path = _write_temp(content, ".log")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)

        self.assertEqual(len(targets), 1)
        url, method, data, cookie, headers = targets[0]
        self.assertEqual(method, HTTPMETHOD.POST)
        self.assertEqual(data, "user=admin&pw=1")

    def test_request_line_with_trailing_space(self):
        path = _write_temp("GET /vuln.php?id=1 HTTP/1.1 \nHost: www.target.com\n\n", ".txt")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)

        self.assertEqual([_[:2] for _ in targets], [("http://www.target.com:80/vuln.php?id=1", HTTPMETHOD.GET)])

    def test_scope_filters_out_nonmatching(self):
        content = (
            "======================================================\n"
            "GET http://www.target.com:80/vuln.php?id=1 HTTP/1.1\n"
            "Host: www.target.com\n"
            "======================================================\n"
        )
        path = _write_temp(content, ".log")
        try:
            conf.scope = r"example\.org"  # does not match target.com
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)
        self.assertEqual(targets, [])

    def test_har_with_params_only(self):
        entry = {"request": {"method": "POST", "url": "http://www.target.com/vuln.php", "headers": [], "postData": {"mimeType": "application/x-www-form-urlencoded", "params": [{"name": "id", "value": "1"}, {"name": "n", "value": "a b&c"}, {"name": "e"}]}}}
        path = _write_temp(json.dumps({"log": {"entries": [entry]}}), ".har")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)

        self.assertEqual([_[2] for _ in targets], ["id=1&n=a%20b%26c&e="])

    def test_invalid_entries_skipped(self):
        from lib.core.convert import getBytes

        # Note: single broken entry must not prevent the usage of others
        entries = [{"request": {"method": "GET", "url": url, "headers": []}} for url in ("http://[www.target.com/?id=1", "http://www.target.com/vuln.php?id=1")]
        req = base64.b64encode(b"GET /vuln.php?id=1 HTTP/1.1\r\nHost: www.target.com\r\n\r\n").decode()
        items = "".join('<item><port>80</port><request base64="true"><![CDATA[%s]]></request></item>' % _ for _ in (u"R0VU\u0161", req))
        for content, suffix in ((json.dumps({"log": {"version": "1.2", "entries": entries}}), ".har"), ("<items>%s</items>" % items, ".xml")):
            path = _write_temp(getBytes(content), suffix)
            try:
                targets = list(parseRequestFile(path))
            finally:
                os.unlink(path)
            self.assertEqual([_[0].replace(":80/", "/") for _ in targets], ["http://www.target.com/vuln.php?id=1"])

    def test_zap_log(self):
        path = _write_temp("===1 ==========\r\nGET http://h/a?id=1 HTTP/1.1\r\nHost: h\r\n\r\n\r\n\r\n===2 ==========\r\nPOST http://h/b HTTP/1.1\r\nHost: h\r\nContent-Length: 8\r\n\r\nid=1&b=2\r\n", ".txt")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)

        self.assertEqual([_[:3] for _ in targets], [("http://h/a?id=1", HTTPMETHOD.GET, None), ("http://h/b", HTTPMETHOD.POST, "id=1&b=2")])

    def test_large_burp_log(self):
        # Note: search for the entry header line used to take a quadratic time (i.e. minutes for the content used here)
        separator = "=" * 54
        entry = separator + "\r\n12:00:00  %s://www.target.com:%d  [127.0.0.1]\r\n" + separator + "\r\nGET /?id=%d HTTP/1.1\r\nHost: www.target.com\r\n\r\n\r\n" + separator + "\r\nHTTP/1.1 200 OK\r\n\r\n" + "foobar " * 1500 + "\r\n" + separator + "\r\n\r\n\r\n\r\n"
        expected, content = [], []

        for i in range(1000):
            scheme, port = ("http", 8000 + i) if i % 2 else ("https", 443)
            content.append(entry % (scheme, port, i))
            expected.append("%s://www.target.com:%d/?id=%d" % (scheme, port, i))

        path = _write_temp("".join(content), ".log")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)

        self.assertEqual([_[0] for _ in targets], expected)

    def test_urls_inside_body(self):
        # Note: used to take a cubic time (i.e. minutes for the content used here)
        body = json.dumps([{"url": "http://www.site.com/item/%d" % i, "price:": ":%d" % i} for i in range(2000)])
        path = _write_temp("POST /import HTTP/1.1\nHost: www.target.com\nContent-Type: application/json\n\n%s\n" % body, ".req")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)

        self.assertEqual([_[:3] for _ in targets], [("http://www.target.com:80/import", HTTPMETHOD.POST, body)])

    def test_scheme_and_port_from_header(self):
        for body in ("", "\n\nhttp://www.site.com:81/"):
            path = _write_temp("12:00:00  https://www.target.com:8443  [127.0.0.1]\n======================================================\nPOST /?id=1 HTTP/1.1\nHost: www.target.com%s\n" % body, ".req")
            try:
                targets = list(parseRequestFile(path))
            finally:
                os.unlink(path)

            self.assertEqual([_[0] for _ in targets], ["https://www.target.com:8443/?id=1"])


class TestParseRequestFileSeparator(unittest.TestCase):
    def test_separator_inside_body(self):
        body = '{"text": "http://foo.bar:80/ ============", "id": 1}'
        path = _write_temp("POST /vuln.php HTTP/1.1\r\nHost: www.target.com\r\nContent-Type: application/json\r\n\r\n%s" % body, ".txt")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)

        self.assertEqual([_[2] for _ in targets], [body])


class TestParseRequestFileWebScarab(unittest.TestCase):
    """_parseWebScarabLog via parseRequestFile."""

    def setUp(self):
        self._scope = conf.scope
        conf.scope = None

    def tearDown(self):
        conf.scope = self._scope

    def test_get_conversation(self):
        content = (
            "### Conversation : 1\n"
            "URL: http://www.target.com/vuln.php?id=1\n"
            "METHOD: GET\n"
            "COOKIE: SID=abc\n"
        )
        path = _write_temp(content, ".log")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)

        self.assertEqual(len(targets), 1)
        url, method, data, cookie, headers = targets[0]
        self.assertEqual(url, "http://www.target.com/vuln.php?id=1")
        self.assertEqual(method, "GET")
        self.assertIsNone(data)
        self.assertEqual(cookie, "SID=abc")
        self.assertEqual(headers, tuple())

    def test_post_conversation_skipped(self):
        # POST bodies live in separate files -> WebScarab POSTs are skipped
        content = (
            "### Conversation : 1\n"
            "URL: http://www.target.com/login\n"
            "METHOD: POST\n"
        )
        path = _write_temp(content, ".log")
        try:
            targets = list(parseRequestFile(path))
        finally:
            os.unlink(path)
        self.assertEqual(targets, [])


class TestParseTargetDirectNonSmoke(unittest.TestCase):
    """parseTargetDirect() non-smoke branch: resolves the canonical DBMS name.

    Uses SQLite because its driver (stdlib sqlite3) is always importable.
    """

    _KEYS = ("direct", "dbms", "dbmsUser", "dbmsPass", "dbmsDb", "hostname", "port")

    def setUp(self):
        self._saved = {k: conf.get(k) for k in self._KEYS}
        self._smoke = kb.smokeMode
        self._params_none = conf.parameters.get(None)

    def tearDown(self):
        for k, v in self._saved.items():
            conf[k] = v
        kb.smokeMode = self._smoke
        if self._params_none is None:
            conf.parameters.pop(None, None)
        else:
            conf.parameters[None] = self._params_none

    def test_sqlite_local_dsn(self):
        kb.smokeMode = False
        conf.direct = "sqlite://%s" % os.path.join(SCRATCH, "test.db")
        parseTargetDirect()
        # non-smoke path canonicalizes the DBMS name via DBMS_DICT
        self.assertEqual(conf.dbms, DBMS.SQLITE)
        # local file DBMS: hostname forced to localhost, port 0
        self.assertEqual(conf.hostname, "localhost")
        self.assertEqual(conf.port, 0)
        self.assertEqual(conf.parameters[None], "direct connection")


class TestRemoveReflectiveValues(unittest.TestCase):
    def setUp(self):
        self._mech = kb.reflectiveMechanism
        self._heur = kb.heuristicMode
        kb.reflectiveMechanism = True
        kb.heuristicMode = False

    def tearDown(self):
        kb.reflectiveMechanism = self._mech
        kb.heuristicMode = self._heur

    def test_reflected_payload_masked(self):
        content = u"<html>You searched for 1 AND 1=2 here</html>"
        out = removeReflectiveValues(content, "1 AND 1=2")
        self.assertIn(REFLECTED_VALUE_MARKER, out)
        self.assertNotIn("AND 1=2", out)

    def test_no_reflection_returns_content_unchanged(self):
        content = u"<html>nothing interesting</html>"
        out = removeReflectiveValues(content, "1 AND 1=2")
        self.assertEqual(out, content)

    def test_none_payload_returns_content(self):
        content = u"<html>x</html>"
        self.assertEqual(removeReflectiveValues(content, None), content)

    def test_bytes_content_returned_as_is(self):
        # non-text content short-circuits (isinstance text_type check)
        content = b"<html>1 AND 1=2</html>"
        self.assertEqual(removeReflectiveValues(content, "1 AND 1=2"), content)


class TestFindPageForms(unittest.TestCase):
    def setUp(self):
        self._scope = conf.scope
        self._crawlExclude = conf.crawlExclude
        self._cookie = conf.cookie
        conf.scope = None
        conf.crawlExclude = None
        conf.cookie = None

    def tearDown(self):
        conf.scope = self._scope
        conf.crawlExclude = self._crawlExclude
        conf.cookie = self._cookie

    def test_post_form_discovered(self):
        html = ('<html><form action="/input.php" method="POST">'
                '<input type="text" name="id" value="1">'
                '<input type="submit" value="Go"></form></html>')
        forms = findPageForms(html, "http://www.site.com")
        self.assertEqual(forms, set([("http://www.site.com/input.php", "POST", "id=1", None, None)]))

    def test_order_of_appearance(self):
        html = "".join('<form action="/%d.php" method="POST"><input name="id" value="1"></form>' % _ for _ in range(10))
        self.assertEqual([_[0] for _ in findPageForms(html, "http://www.site.com")], ["http://www.site.com/%d.php" % _ for _ in range(10)])

    def test_get_form_discovered(self):
        html = ('<html><form action="/search" method="GET">'
                '<input type="text" name="q" value="x">'
                '<input type="submit" value="Go"></form></html>')
        forms = findPageForms(html, "http://www.site.com")
        self.assertEqual(len(forms), 1)
        url, method, data, _cookie, _ = list(forms)[0]
        self.assertEqual(method, "GET")
        self.assertIn("q=x", url)

    def test_inline_js_post_discovered(self):
        # the `.post('url', {k: v})` regex branch (independent of HTML form parsing)
        html = "<script>$.post('/api/save', {name: 'foo', id: '1'});</script>"
        forms = findPageForms(html, "http://www.site.com")
        self.assertTrue(any(m == HTTPMETHOD.POST and u.endswith("/api/save") for (u, m, d, c, e) in forms))

    def test_inline_js_relative_and_invalid(self):
        # relative URLs are relative to the page itself (not to the previously found form)
        html = """<form action="/other/f.php" method="POST"><input name="q" value="1"></form>
<script>$.post('a.php', {id: 1});
x.open('POST', 'http://[bad/x'); x.send('id=1');
y.open('POST', 'b.php'); y.send('id=1');</script>"""
        forms = findPageForms(html, "http://www.site.com/dir/page")
        self.assertEqual(set(_[0] for _ in forms), set(("http://www.site.com/other/f.php", "http://www.site.com/dir/a.php", "http://www.site.com/dir/b.php")))

    def test_inline_js_out_of_scope(self):
        # same filtering as for regular forms
        html = """<script>$.post('/a.php?x=1&amp;y=2', {id: 1}); $.post('/logout.php', {id: 1}); $.post('http://other.com/b.php', {id: 1});</script>"""
        a, logout = "http://www.site.com/a.php?x=1&y=2", "http://www.site.com/logout.php"
        for conf.scope, conf.crawlExclude, expected in ((None, None, [a, logout]), (None, "logout", [a]), ("LOGOUT", None, [logout]), ("site", "a[.]php", [logout])):
            self.assertEqual([_[0] for _ in findPageForms(html, "http://www.site.com")], expected)

    def test_blank_content_returns_empty_set(self):
        self.assertEqual(findPageForms("", "http://www.site.com"), set())


class TestSaveConfig(unittest.TestCase):
    def test_writes_ini_with_sections(self):
        path = _write_temp("", ".ini")
        try:
            saveConfig(conf, path)
            with open(path) as f:
                data = f.read()
        finally:
            os.unlink(path)

        # optDict families become [Section] headers
        self.assertIn("[Target]", data)
        self.assertIn("[Request]", data)
        self.assertIn("[Enumeration]", data)
        self.assertTrue(len(data) > 0)


class TestGetSQLSnippet(unittest.TestCase):
    def test_mssql_proc_loaded(self):
        snippet = getSQLSnippet(DBMS.MSSQL, "activate_sp_oacreate")
        self.assertIn("RECONFIGURE", snippet)

    def test_variable_substitution(self):
        # %VAR% placeholders are substituted from kwargs (here %ENABLE%);
        # supplying it avoids the interactive "provide substitution values" prompt.
        snippet = getSQLSnippet(DBMS.MSSQL, "configure_xp_cmdshell", ENABLE="1")
        self.assertIn("xp_cmdshell", snippet)
        self.assertIn("RECONFIGURE", snippet)
        # comments (#...) are stripped and the placeholder is fully resolved
        self.assertNotIn("#", snippet)
        self.assertNotIn("%ENABLE%", snippet)


class TestCheckSystemEncoding(unittest.TestCase):
    def test_noop_on_normal_encoding(self):
        # On a normal default encoding this is a no-op and must not raise.
        self.assertIsNone(checkSystemEncoding())


class TestFormatGetOs(unittest.TestCase):
    def setUp(self):
        self._api = conf.api
        conf.api = False

    def tearDown(self):
        conf.api = self._api

    def test_humanizes_type_and_technology(self):
        info = {
            "type": set(["Linux"]),
            "distrib": set(["Ubuntu"]),
            "release": set(["8.10"]),
            "technology": set(["PHP 5.2.6", "Apache 2.2.9"]),
        }
        out = Format.getOs("back-end DBMS", info)
        self.assertTrue(out.startswith("back-end DBMS operating system: Linux"))
        self.assertIn("Ubuntu", out)
        self.assertIn("8.10", out)
        self.assertIn("web application technology:", out)

    def test_same_in_api_mode(self):
        # dictionary used to end as a Python literal inside of the fingerprint (e.g. "{'web application technology': 'IIS'}")
        orig = conf.api
        try:
            conf.api = True
            info = {"type": set(["Windows"]), "technology": set(["IIS"])}
            out = Format.getOs("back-end DBMS", info)
            self.assertEqual(out, "back-end DBMS operating system: Windows\nweb application technology: IIS")
        finally:
            conf.api = orig


class TestBackendSetters(unittest.TestCase):
    """Backend OS/version setters write kb state; save and restore it."""

    _KEYS = ("os", "osVersion", "osSP", "dbmsVersion")

    def setUp(self):
        self._saved = {k: kb.get(k) for k in self._KEYS}

    def tearDown(self):
        for k, v in self._saved.items():
            kb[k] = v

    def test_set_get_os(self):
        kb.os = None
        self.assertEqual(Backend.setOs("windows"), "Windows")  # capitalized
        self.assertEqual(Backend.getOs(), "Windows")

    def test_set_os_none_returns_none(self):
        self.assertIsNone(Backend.setOs(None))

    def test_set_os_version(self):
        kb.osVersion = None
        Backend.setOsVersion("2008")
        self.assertEqual(Backend.getOsVersion(), "2008")

    def test_set_os_service_pack(self):
        kb.osSP = None
        Backend.setOsServicePack(3)
        self.assertEqual(Backend.getOsServicePack(), 3)

    def test_set_get_version(self):
        kb.dbmsVersion = []
        self.assertEqual(Backend.setVersion("5.7"), ["5.7"])
        self.assertEqual(Backend.getVersion(), "5.7")

    def test_set_version_list(self):
        kb.dbmsVersion = []
        Backend.setVersionList(["8.0", "8.1"])
        self.assertEqual(Backend.getVersionList(), ["8.0", "8.1"])


class TestIdentifiedDbms(unittest.TestCase):
    def test_provided_over_error_parsed(self):
        # content of the error page used to have precedence over the explicitly provided option '--dbms'
        from lib.core.data import kb
        from lib.core.enums import HEURISTIC_TEST
        saved = dict((_, (_ in store, store.get(_), store)) for store, names in ((kb, ("htmlFp", "heuristicTest", "forcedDbms", "dbms", "injection", "stickyDBMS")), (conf, ("dbms", "dbmsHandler"))) for _ in names if not (store is conf and _ == "dbms"))
        dbms = conf.get("dbms")
        try:
            kb.htmlFp, kb.heuristicTest = ["SAP MaxDB"], HEURISTIC_TEST.POSITIVE
            kb.forcedDbms = kb.dbms = kb.injection = conf.dbmsHandler = None
            conf.dbms = "SAP HANA"
            self.assertEqual(Backend.getIdentifiedDbms(), "SAP HANA")
            conf.dbms = None
            self.assertEqual(Backend.getIdentifiedDbms(), "SAP MaxDB")
        finally:
            conf.dbms = dbms
            for name, (present, value, store) in saved.items():
                if present:
                    store[name] = value
                else:
                    store.pop(name, None)


class TestUrlencodeExtraBranches(unittest.TestCase):
    def test_like_percent_encoded(self):
        # '%' inside a LIKE '...' literal is encoded to %25
        self.assertEqual(urlencode("AND name LIKE '%DBA%'"),
                         "AND%20name%20LIKE%20%27%25DBA%25%27")

    def test_convall_drops_safe_set(self):
        self.assertEqual(urlencode("a&b", convall=True), "a%26b")

    def test_limit_does_not_crash_on_long_input(self):
        out = urlencode("x " * 4000, limit=True)
        self.assertTrue(len(out) > 0)

    def test_direct_mode_returns_value_unchanged(self):
        orig = conf.direct
        try:
            conf.direct = "mysql://u:p@h:3306/d"
            self.assertEqual(urlencode("a b"), "a b")
        finally:
            conf.direct = orig


class TestSafeStringFormatExtraBranches(unittest.TestCase):
    def test_percent_d_in_payload_region_becomes_string(self):
        fmt = "SELECT %s" + PAYLOAD_DELIMITER + " AND %d " + PAYLOAD_DELIMITER
        self.assertEqual(
            safeStringFormat(fmt, ("a", "5")),
            "SELECT a" + PAYLOAD_DELIMITER + " AND 5 " + PAYLOAD_DELIMITER)

    def test_scalar_string_percent_preserved(self):
        # single-string param path: plain replace, embedded '%' survives
        self.assertEqual(safeStringFormat("LIKE %s", "100%done"), "LIKE 100%done")

    def test_two_params_list(self):
        self.assertEqual(safeStringFormat("%s/%s", ("a", "b")), "a/b")


# =========================================================================== #
# from tests/test_core_more.py (common.py classes)
# =========================================================================== #

class TestSmallPredicates(unittest.TestCase):
    def test_is_none_value(self):
        self.assertTrue(isNoneValue(None))
        self.assertTrue(isNoneValue("None"))
        self.assertTrue(isNoneValue(""))
        self.assertTrue(isNoneValue([]))
        self.assertTrue(isNoneValue(["None", ""]))
        self.assertTrue(isNoneValue({}))
        self.assertFalse(isNoneValue([2]))
        self.assertFalse(isNoneValue("x"))

    def test_is_null_value(self):
        self.assertTrue(isNullValue(u"NULL"))
        self.assertTrue(isNullValue(u"null"))
        self.assertFalse(isNullValue(u"foobar"))
        self.assertFalse(isNullValue(5))

    def test_is_num_pos_str_value(self):
        self.assertTrue(isNumPosStrValue(1))
        self.assertTrue(isNumPosStrValue("1"))
        self.assertFalse(isNumPosStrValue(0))
        self.assertFalse(isNumPosStrValue("-2"))
        self.assertFalse(isNumPosStrValue("100000000000000000000"))
        self.assertFalse(isNumPosStrValue("abc"))

    def test_is_number(self):
        self.assertTrue(isNumber(1))
        self.assertTrue(isNumber("0"))
        self.assertTrue(isNumber("3.14"))
        self.assertFalse(isNumber("foobar"))
        self.assertFalse(isNumber(None))

    def test_is_list_like(self):
        self.assertTrue(isListLike([1]))
        self.assertTrue(isListLike((1,)))
        self.assertTrue(isListLike(set([1])))
        self.assertFalse(isListLike("x"))
        self.assertFalse(isListLike(5))


class TestValueShaping(unittest.TestCase):
    def test_filter_pair_values(self):
        self.assertEqual(filterPairValues([[1, 2], [3], 1, [4, 5]]), [[1, 2], [4, 5]])
        self.assertEqual(filterPairValues(None), [])

    def test_filter_list_value(self):
        self.assertEqual(filterListValue(["users", "admins", "logs"], r"(users|admins)"),
                         ["users", "admins"])
        # non-list input returned unchanged
        self.assertEqual(filterListValue("notlist", r"x"), "notlist")
        # no regex returns input
        self.assertEqual(filterListValue(["a"], None), ["a"])

    def test_filter_none(self):
        self.assertEqual(filterNone([1, 2, "", None, 3, 0]), [1, 2, 3, 0])

    def test_filter_string_value(self):
        self.assertEqual(filterStringValue("wzydeadbeef0123#", r"[0-9a-f]"), "deadbeef0123")

    def test_un_arrayize_value(self):
        self.assertEqual(unArrayizeValue(["1"]), "1")
        self.assertEqual(unArrayizeValue("1"), "1")
        self.assertEqual(unArrayizeValue(["1", "2"]), "1")
        self.assertEqual(unArrayizeValue([["a", "b"], "c"]), "a")
        self.assertIsNone(unArrayizeValue([]))

    def test_flatten_value(self):
        self.assertEqual(list(flattenValue([["1"], [["2"], "3"]])), ["1", "2", "3"])

    def test_arrayize_value(self):
        self.assertEqual(arrayizeValue("1"), ["1"])
        self.assertEqual(arrayizeValue(["1"]), ["1"])

    def test_join_value(self):
        self.assertEqual(joinValue(["1", "2"]), "1,2")
        self.assertEqual(joinValue("1"), "1")
        self.assertEqual(joinValue(["1", None]), "1,None")


class TestZeroDepthAndSplit(unittest.TestCase):
    def test_zero_depth_search_skips_parens(self):
        expr = "SELECT (SELECT id FROM users WHERE 2>1) AS r FROM DUAL"
        idx = zeroDepthSearch(expr, " FROM ")
        # only the outer top-level FROM is found, not the one inside the subselect
        self.assertEqual(len(idx), 1)
        self.assertTrue(expr[idx[0]:].startswith(" FROM DUAL"))

    def test_zero_depth_search_ignores_quoted(self):
        expr = "a , 'b , c' , d"
        # commas inside the quoted literal are not reported
        self.assertEqual(len(zeroDepthSearch(expr, ",")), 2)

    def test_split_fields_basic(self):
        self.assertEqual(splitFields("foo, bar, max(foo, bar)"),
                         ["foo", "bar", "max(foo,bar)"])

    def test_split_fields_quoted(self):
        self.assertEqual(splitFields("a, 'b, c', d"), ["a", "'b, c'", "d"])

    def test_split_fields_custom_delimiter(self):
        self.assertEqual(splitFields("a; b; max(c; d)", delimiter=";"),
                         ["a", "b", "max(c;d)"])


class TestAliasToDbmsEnum(unittest.TestCase):
    def test_known_aliases(self):
        self.assertEqual(aliasToDbmsEnum("mssql"), DBMS.MSSQL)
        self.assertEqual(aliasToDbmsEnum("mysql"), DBMS.MYSQL)
        self.assertEqual(aliasToDbmsEnum("postgres"), DBMS.PGSQL)

    def test_unknown_alias_returns_none(self):
        self.assertIsNone(aliasToDbmsEnum("definitely_not_a_dbms"))

    def test_empty_returns_none(self):
        self.assertIsNone(aliasToDbmsEnum(""))


class TestIsDBMSVersionAtLeast(unittest.TestCase):
    """Version gating drives per-DBMS query selection; comparison must be component-wise."""

    def setUp(self):
        self._saved = kb.get("dbmsVersion")

    def tearDown(self):
        kb.dbmsVersion = self._saved

    def _at_least(self, version, minimum):
        kb.dbmsVersion = version
        return isDBMSVersionAtLeast(minimum)

    def test_single_major_thresholds(self):
        self.assertTrue(self._at_least("5.4.3", "5"))
        self.assertTrue(self._at_least("8.0.32", "8"))
        self.assertFalse(self._at_least("5.7.44", "8"))

    def test_multi_digit_minor_ordering(self):
        # floats mis-sorted these (10.11->10.11 vs 10.5->10.5): component-wise fixes it
        self.assertTrue(self._at_least("10.11", "10.5"))    # MariaDB
        self.assertFalse(self._at_least("10.6", "10.11"))
        self.assertTrue(self._at_least("5.10.0", "5.5"))
        self.assertTrue(self._at_least("9.10", "9.6"))      # PostgreSQL

    def test_presto_sequential_minor(self):
        # Presto 0.NNN: release 99 is OLDER than release 178 (float made 0.99 > 0.178)
        self.assertFalse(self._at_least("0.99", "0.178"))
        self.assertTrue(self._at_least("0.180", "0.178"))

    def test_range_and_prefix_semantics(self):
        self.assertTrue(self._at_least("2", ">=2.0"))
        self.assertFalse(self._at_least("2", ">2"))
        self.assertFalse(self._at_least("<2", "2"))
        self.assertTrue(self._at_least("<2", "1.5"))

    def test_unknown_version_is_none(self):
        from lib.core.settings import UNKNOWN_DBMS_VERSION
        kb.dbmsVersion = UNKNOWN_DBMS_VERSION
        self.assertIsNone(isDBMSVersionAtLeast("5"))


class TestGetPageWordSet(unittest.TestCase):
    def test_word_extraction(self):
        words = getPageWordSet(u"<html><title>foobar</title><body>test</body></html>")
        self.assertEqual(sorted(words), [u"foobar", u"test"])

    def test_non_string_returns_empty(self):
        self.assertEqual(getPageWordSet(None), set())


class TestNormalizeUnicode(unittest.TestCase):
    def test_accents_stripped(self):
        # normalizeUnicode collapses accented chars to their ASCII base
        self.assertEqual(normalizeUnicode(u"\xe9\xe8"), "ee")

    def test_plain_ascii_unchanged(self):
        self.assertEqual(normalizeUnicode(u"abc123"), "abc123")

    def test_none_returns_none(self):
        self.assertIsNone(normalizeUnicode(None))


class TestResetCookieJar(unittest.TestCase):
    """resetCookieJar's clear branch (conf.loadCookies falsy)."""

    def setUp(self):
        self._loadCookies = conf.loadCookies
        conf.loadCookies = None

    def tearDown(self):
        conf.loadCookies = self._loadCookies

    def test_clear_branch(self):
        try:
            from http.cookiejar import CookieJar
        except ImportError:  # Python 2
            from cookielib import CookieJar

        jar = CookieJar()
        cleared = {"called": False}

        class _Jar(object):
            def clear(self):
                cleared["called"] = True

        resetCookieJar(_Jar())
        self.assertTrue(cleared["called"])
        # also accepts a real jar without raising
        self.assertIsNone(resetCookieJar(jar))


    def test_empty_value_is_kept(self):
        try:
            from http.cookiejar import MozillaCookieJar
        except ImportError:  # Python 2
            from cookielib import MozillaCookieJar

        handle, path = tempfile.mkstemp()
        os.close(handle)
        jar = MozillaCookieJar()
        try:
            with open(path, "w") as f:
                f.write("a.test\tFALSE\t/\tFALSE\t0\tempty\t\na.test\tFALSE\t/\tFALSE\t0\tname\tvalue \n")
            conf.loadCookies = path
            resetCookieJar(jar)
            self.assertEqual(dict((_.name, _.value) for _ in jar), {"empty": "", "name": "value"})
        finally:
            os.remove(path)
            if jar.filename:
                os.remove(jar.filename)


# =========================================================================== #
# from tests/test_core_extra.py (common.py classes)
# =========================================================================== #

class TestCommonStringHelpers(unittest.TestCase):
    """Small pure string/list/regex/encoding helpers in lib/core/common.py."""

    def test_posix_to_nt_slashes(self):
        from lib.core.common import posixToNtSlashes
        self.assertEqual(posixToNtSlashes("C:/Windows"), "C:\\Windows")
        self.assertEqual(posixToNtSlashes("a/b/c"), "a\\b\\c")
        # falsy input returned unchanged
        self.assertEqual(posixToNtSlashes(""), "")
        self.assertIsNone(posixToNtSlashes(None))

    def test_nt_to_posix_slashes(self):
        from lib.core.common import ntToPosixSlashes
        self.assertEqual(ntToPosixSlashes("C:\\Windows"), "C:/Windows")
        self.assertEqual(ntToPosixSlashes("a\\b\\c"), "a/b/c")
        self.assertEqual(ntToPosixSlashes(""), "")

    def test_is_hex_encoded_string(self):
        from lib.core.common import isHexEncodedString
        self.assertTrue(isHexEncodedString("DEADBEEF"))
        self.assertTrue(isHexEncodedString("0x1234"))   # 'x' is allowed by the regex
        self.assertFalse(isHexEncodedString("test"))
        self.assertFalse(isHexEncodedString("12 34"))   # space breaks it

    def test_is_digit(self):
        from lib.core.common import isDigit
        self.assertTrue(isDigit("123456"))
        self.assertFalse(isDigit("3b3"))
        self.assertFalse(isDigit(u"\xb2"))              # superscript-2: str.isdigit() True, isDigit False
        self.assertFalse(isDigit(""))                   # empty -> no match
        self.assertFalse(isDigit(None))

    def test_sanitize_str(self):
        from lib.core.common import sanitizeStr
        self.assertEqual(sanitizeStr("foo\n\rbar"), "foo bar")
        self.assertEqual(sanitizeStr("a\r\nb"), "a b")
        self.assertEqual(sanitizeStr(None), "None")

    def test_filter_control_chars(self):
        from lib.core.common import filterControlChars
        self.assertEqual(filterControlChars("AND 1>(2+3)\n--"), "AND 1>(2+3) --")
        # custom replacement character
        self.assertEqual(filterControlChars("a\tb", replacement="_"), "a_b")

    def test_normalize_path(self):
        from lib.core.common import normalizePath
        self.assertEqual(normalizePath("//var///log/apache.log"), "/var/log/apache.log")
        self.assertEqual(normalizePath("/a/b/../c"), "/a/c")

    def test_directory_path(self):
        from lib.core.common import directoryPath
        self.assertEqual(directoryPath("/var/log/apache.log"), "/var/log")
        # no extension -> returned unchanged
        self.assertEqual(directoryPath("/var/log"), "/var/log")

    def test_longest_common_prefix(self):
        from lib.core.common import longestCommonPrefix
        self.assertEqual(longestCommonPrefix("foobar", "fobar"), "fo")
        self.assertEqual(longestCommonPrefix("abc", "abd", "abe"), "ab")
        # single sequence returned verbatim
        self.assertEqual(longestCommonPrefix("only"), "only")

    def test_first_not_none(self):
        from lib.core.common import firstNotNone
        self.assertEqual(firstNotNone(None, None, 1, 2, 3), 1)
        self.assertEqual(firstNotNone(None, 0), 0)      # 0 is not None
        self.assertIsNone(firstNotNone(None, None))

    def test_decode_string_escape(self):
        from lib.core.common import decodeStringEscape
        self.assertEqual(decodeStringEscape("a\\tb"), "a\tb")
        self.assertEqual(decodeStringEscape("a\\nb"), "a\nb")
        # no backslash -> unchanged
        self.assertEqual(decodeStringEscape("plain"), "plain")

    def test_encode_string_escape(self):
        from lib.core.common import encodeStringEscape
        self.assertEqual(encodeStringEscape("a\tb"), "a\\tb")
        self.assertEqual(encodeStringEscape("a\nb"), "a\\nb")
        self.assertEqual(encodeStringEscape("plain"), "plain")

    def test_decode_encode_string_escape_roundtrip(self):
        from lib.core.common import decodeStringEscape, encodeStringEscape
        self.assertEqual(decodeStringEscape(encodeStringEscape("x\ty\nz")), "x\ty\nz")

    def test_escape_json_value(self):
        from lib.core.common import escapeJsonValue
        # newline gets escaped (literal '\n' becomes the two chars backslash+n)
        self.assertNotIn("\n", escapeJsonValue("foo\nbar"))
        self.assertIn("\\n", escapeJsonValue("foo\nbar"))
        # tab gets escaped to '\t'
        self.assertIn("\\t", escapeJsonValue("foo\tbar"))
        # quote and backslash escaped
        self.assertEqual(escapeJsonValue('a"b'), 'a\\"b')
        self.assertEqual(escapeJsonValue("a\\b"), "a\\\\b")
        # ordinary characters untouched
        self.assertEqual(escapeJsonValue("plain text"), "plain text")

    def test_clean_query(self):
        from lib.core.common import cleanQuery
        self.assertEqual(cleanQuery("select id from users"), "SELECT id FROM users")
        # already-uppercase keywords stay; identifiers untouched
        self.assertEqual(cleanQuery("SELECT a FROM t"), "SELECT a FROM t")
        # quoted identifiers can be case sensitive
        for query in ("SELECT `from` FROM testdb.`update`", "SELECT [from] FROM testdb.dbo.[update]", 'SELECT "from" FROM public."update"'):
            self.assertEqual(cleanQuery(query), query)
        self.assertEqual(cleanQuery("SELECT ARRAY[(select 1)]"), "SELECT ARRAY[(SELECT 1)]")

    def test_json_minimize_canonical(self):
        from lib.core.common import jsonMinimize
        # key order / whitespace independence
        self.assertEqual(jsonMinimize('{"b": 2, "a": 1}'), jsonMinimize('{"a":1,  "b":2}'))
        # nested leaf path
        self.assertEqual(jsonMinimize('{"a": {"b": 1}}'), ".a.b=1")
        # empty object
        self.assertEqual(jsonMinimize("{}"), "")
        # not parseable -> None (and only None)
        self.assertIsNone(jsonMinimize("not json"))

    def test_json_minimize_array_length_registers(self):
        from lib.core.common import jsonMinimize
        # array length change must perturb the projection
        self.assertNotEqual(jsonMinimize('{"a": [1, 2]}'), jsonMinimize('{"a": [1, 2, 3]}'))

    def test_list_to_str_value(self):
        from lib.core.common import listToStrValue
        self.assertEqual(listToStrValue([1, 2, 3]), "1, 2, 3")
        # set/tuple/generator normalized via list first
        self.assertEqual(listToStrValue((1, 2)), "1, 2")
        # non-list passes through
        self.assertEqual(listToStrValue("abc"), "abc")

    def test_intersect(self):
        from lib.core.common import intersect
        self.assertEqual(intersect([1, 2, 3], set([1, 3])), [1, 3])
        # order follows containerA
        self.assertEqual(intersect([3, 2, 1], [1, 2]), [2, 1])
        # case-insensitive option
        self.assertEqual(intersect(["FOO", "bar"], ["foo"], lowerCase=True), ["foo"])

    def test_priority_sort_columns(self):
        from lib.core.common import prioritySortColumns
        # 'id'-containing columns first, then by ascending length
        self.assertEqual(
            prioritySortColumns(["password", "userid", "name", "id"]),
            ["id", "userid", "name", "password"],
        )

    def test_safe_variable_naming(self):
        from lib.core.common import safeVariableNaming
        self.assertEqual(safeVariableNaming("class.id"), "EVAL_636c6173732e6964")
        # plain identifier left untouched
        self.assertEqual(safeVariableNaming("foobar"), "foobar")

    def test_unsafe_variable_naming(self):
        from lib.core.common import unsafeVariableNaming
        self.assertEqual(unsafeVariableNaming("EVAL_636c6173732e6964"), "class.id")
        self.assertEqual(unsafeVariableNaming("foobar"), "foobar")

    def test_variable_naming_roundtrip(self):
        from lib.core.common import safeVariableNaming, unsafeVariableNaming
        self.assertEqual(unsafeVariableNaming(safeVariableNaming("a-b")), "a-b")

    def test_average(self):
        from lib.core.common import average
        self.assertAlmostEqual(average([0.9, 0.9, 0.9, 1.0, 0.8, 0.9]), 0.9, places=6)
        self.assertEqual(average([2, 4]), 3.0)
        self.assertIsNone(average([]))

    def test_stdev(self):
        from lib.core.common import stdev
        self.assertEqual("%.3f" % stdev([0.9, 0.9, 0.9, 1.0, 0.8, 0.9]), "0.063")
        # fewer than 2 values -> None
        self.assertIsNone(stdev([1.0]))
        self.assertIsNone(stdev([]))


class TestCommonSafeCompare(unittest.TestCase):
    """Constant-time / checksum helpers."""

    def test_safe_compare_strings(self):
        from lib.core.common import safeCompareStrings
        self.assertTrue(safeCompareStrings("test", "test"))
        self.assertFalse(safeCompareStrings("test1", "test2"))
        self.assertFalse(safeCompareStrings("test", None))
        # both None compares equal (a == b path)
        self.assertTrue(safeCompareStrings(None, None))

    def test_safe_cs_value(self):
        from lib.core.common import safeCSValue
        # ensure deterministic delimiter
        old = conf.get("csvDel")
        conf.csvDel = defaults.csvDel
        try:
            self.assertEqual(safeCSValue("foo, bar"), '"foo, bar"')
            self.assertEqual(safeCSValue("foobar"), "foobar")
            self.assertEqual(safeCSValue("foo\rbar"), '"foo\rbar"')
            self.assertEqual(safeCSValue('foo"bar'), '"foo""bar"')
        finally:
            conf.csvDel = old


class TestCommonSafeExString(unittest.TestCase):
    def test_sqlmap_exception_message(self):
        from lib.core.common import getSafeExString
        from lib.core.exception import SqlmapBaseException
        self.assertEqual(getSafeExString(SqlmapBaseException("foobar")), "foobar")

    def test_oserror_prefixed_with_type(self):
        from lib.core.common import getSafeExString
        self.assertEqual(getSafeExString(OSError(0, "foobar")), "OSError: foobar")

    def test_generic_value_error(self):
        from lib.core.common import getSafeExString
        self.assertEqual(getSafeExString(ValueError("bad input")), "ValueError: bad input")


class TestCommonHostHeader(unittest.TestCase):
    def test_plain_host(self):
        from lib.core.common import getHostHeader
        self.assertEqual(getHostHeader("http://www.target.com/vuln.php?id=1"), "www.target.com")

    def test_default_port_stripped(self):
        from lib.core.common import getHostHeader
        self.assertEqual(getHostHeader("http://www.target.com:80/x"), "www.target.com")
        self.assertEqual(getHostHeader("https://www.target.com:443/x"), "www.target.com")

    def test_nondefault_port_kept(self):
        from lib.core.common import getHostHeader
        self.assertEqual(getHostHeader("http://www.target.com:8080/x"), "www.target.com:8080")

    def test_ipv6_brackets(self):
        from lib.core.common import getHostHeader
        self.assertEqual(getHostHeader("http://[::1]:8080/vuln.php?id=1"), "[::1]:8080")
        self.assertEqual(getHostHeader("http://[::1]/vuln.php?id=1"), "[::1]")


class TestCommonCheckSameHost(unittest.TestCase):
    def test_same_host(self):
        from lib.core.common import checkSameHost
        self.assertTrue(checkSameHost(
            "http://www.target.com/page1.php?id=1",
            "http://www.target.com/images/page2.php",
        ))

    def test_different_host(self):
        from lib.core.common import checkSameHost
        self.assertFalse(checkSameHost(
            "http://www.target.com/page1.php?id=1",
            "http://www.target2.com/images/page2.php",
        ))

    def test_www_prefix_ignored(self):
        from lib.core.common import checkSameHost
        # leading 'www.' is stripped before comparison
        self.assertTrue(checkSameHost("http://www.target.com/a", "http://target.com/b"))

    def test_single_url_true_and_empty_none(self):
        from lib.core.common import checkSameHost
        self.assertTrue(checkSameHost("http://only.com/a"))
        self.assertIsNone(checkSameHost())


class TestCommonUrldecode(unittest.TestCase):
    def test_convall_true(self):
        from lib.core.common import urldecode
        self.assertEqual(urldecode("AND%201%3E%282%2B3%29%23", convall=True), "AND 1>(2+3)#")

    def test_convall_false_keeps_unsafe(self):
        from lib.core.common import urldecode
        # %2B (plus) is in the default 'unsafe' set so it stays encoded when convall=False
        self.assertEqual(urldecode("AND%201%3E%282%2B3%29%23", convall=False), "AND 1>(2%2B3)#")

    def test_bytes_input(self):
        from lib.core.common import urldecode
        self.assertEqual(urldecode(b"AND%201%3E%282%2B3%29%23", convall=False), "AND 1>(2%2B3)#")

    def test_spaceplus(self):
        from lib.core.common import urldecode
        # with spaceplus the '+' becomes a space
        self.assertEqual(urldecode("a+b", convall=False, spaceplus=True), "a b")
        # without spaceplus the '+' stays
        self.assertEqual(urldecode("a+b", convall=False, spaceplus=False), "a+b")


class TestCommonChunkSplit(unittest.TestCase):
    def test_chunk_split_post_data(self):
        import random
        from lib.core.common import chunkSplitPostData
        from lib.core.patch import unisonRandom
        # The pinned docstring value is produced under sqlmap's cross-version PRNG; install it
        # (then restore the stdlib functions) so the expectation is deterministic here too.
        _saved = (random.choice, random.randint, random.sample, random.seed)
        unisonRandom()
        try:
            random.seed(0)
            expected = ('5;4Xe90\r\nSELEC\r\n3;irWlc\r\nT u\r\n1;eT4zO\r\ns\r\n'
                        '5;YB4hM\r\nernam\r\n9;2pUD8\r\ne,passwor\r\n3;mp07y\r\nd F\r\n'
                        '5;8RKXi\r\nROM u\r\n4;MvMhO\r\nsers\r\n0\r\n\r\n')
            self.assertEqual(chunkSplitPostData("SELECT username,password FROM users"), expected)
        finally:
            random.choice, random.randint, random.sample, random.seed = _saved

    def test_chunk_split_terminator(self):
        from lib.core.common import chunkSplitPostData
        # regardless of content, the chunked stream must end with the zero-length terminator
        # (assertion is seed-independent, so don't touch the global RNG)
        self.assertTrue(chunkSplitPostData("abc").endswith("0\r\n\r\n"))


class TestCommonDecodeIntToUnicode(unittest.TestCase):
    def tearDown(self):
        set_dbms(None)

    def test_basic_ascii(self):
        from lib.core.common import decodeIntToUnicode
        self.assertEqual(decodeIntToUnicode(35), "#")
        self.assertEqual(decodeIntToUnicode(64), "@")
        self.assertEqual(decodeIntToUnicode(65), "A")

    def test_non_int_passthrough(self):
        from lib.core.common import decodeIntToUnicode
        # non-int is returned unchanged
        self.assertEqual(decodeIntToUnicode("x"), "x")

    def test_pgsql_high_codepoint(self):
        from lib.core.common import decodeIntToUnicode
        set_dbms(DBMS.PGSQL)
        # value > 255 on PGSQL takes the _unichr(value) branch
        self.assertEqual(decodeIntToUnicode(0x2122), u"\u2122")

    def test_mssql_ascii_only_bytes(self):
        from lib.core.common import decodeIntToUnicode
        set_dbms(DBMS.MSSQL)
        for value in (0x160, 0x10d, 0x416, 0x2122, 0xd83d):      # Note: both bytes of the first ones are ASCII
            self.assertEqual(ord(decodeIntToUnicode(value)), value)


class TestCommonDecodeDbmsHex(unittest.TestCase):
    def setUp(self):
        self._old_binary = kb.binaryField
        kb.binaryField = False

    def tearDown(self):
        kb.binaryField = self._old_binary
        set_dbms(None)

    def test_plain_hex(self):
        from lib.core.common import decodeDbmsHexValue
        self.assertEqual(decodeDbmsHexValue("3132332031"), u"123 1")

    def test_odd_length_appends_question_mark(self):
        from lib.core.common import decodeDbmsHexValue
        self.assertEqual(decodeDbmsHexValue("313233203"), u"123 ?")

    def test_list_input(self):
        from lib.core.common import decodeDbmsHexValue
        self.assertEqual(decodeDbmsHexValue(["0x31", "0x32"]), [u"1", u"2"])

    def test_non_hex_passthrough(self):
        from lib.core.common import decodeDbmsHexValue
        self.assertEqual(decodeDbmsHexValue("5.1.41"), u"5.1.41")

    def test_mssql_binary_field(self):
        # (last) binary column must not have an impact to values of others, while it is a (hexed) text itself
        from lib.core.common import decodeDbmsHexValue
        set_dbms(DBMS.MSSQL)
        kb.binaryField = True
        self.assertEqual(decodeDbmsHexValue(["0x61016200", "0x300078003000300046004600"]), [u"\u0161b", u"0x00FF"])


class TestCommonUnsafeSQLIdentificator(unittest.TestCase):
    def tearDown(self):
        set_dbms(None)

    def test_mssql_brackets(self):
        from lib.core.common import unsafeSQLIdentificatorNaming
        from lib.core.common import getText
        set_dbms(DBMS.MSSQL)
        self.assertEqual(getText(unsafeSQLIdentificatorNaming("[begin]")), "begin")
        self.assertEqual(getText(unsafeSQLIdentificatorNaming("foobar")), "foobar")

    def test_mysql_backticks(self):
        from lib.core.common import unsafeSQLIdentificatorNaming, getText
        set_dbms(DBMS.MYSQL)
        self.assertEqual(getText(unsafeSQLIdentificatorNaming("`col`")), "col")

    def test_oracle_keeps_case(self):
        from lib.core.common import unsafeSQLIdentificatorNaming, getText
        set_dbms(DBMS.ORACLE)
        self.assertEqual(getText(unsafeSQLIdentificatorNaming('"name"')), "name")


class TestCommonParseSqliteSchema(unittest.TestCase):
    def setUp(self):
        self._old_cached = kb.data.get("cachedColumns")
        self._old_db = conf.db
        self._old_tbl = conf.tbl
        kb.data.cachedColumns = {}
        conf.db = "SQLITE_MASTER"
        conf.tbl = "users"

    def tearDown(self):
        kb.data.cachedColumns = self._old_cached
        conf.db = self._old_db
        conf.tbl = self._old_tbl

    def test_simple_schema(self):
        from lib.core.common import parseSqliteTableSchema
        self.assertTrue(parseSqliteTableSchema(
            "CREATE TABLE users(\n\t\tid INTEGER,\n\t\tname TEXT\n);"))
        cols = kb.data.cachedColumns[conf.db][conf.tbl]
        self.assertEqual(tuple(cols.items()), (("id", "INTEGER"), ("name", "TEXT")))

    def test_constraints_skipped(self):
        from lib.core.common import parseSqliteTableSchema
        self.assertTrue(parseSqliteTableSchema(
            "CREATE TABLE suppliers(\n\tsupplier_id INTEGER PRIMARY KEY DESC,\n\tname TEXT NOT NULL\n);"))
        cols = kb.data.cachedColumns[conf.db][conf.tbl]
        self.assertEqual(tuple(cols.items()), (("supplier_id", "INTEGER"), ("name", "TEXT")))

    def test_phantom_columns(self):
        # neither comments, default values nor (nested) expressions hold columns
        from lib.core.common import parseSqliteTableSchema
        for schema in (
            "CREATE TABLE t(a INTEGER, -- 0=new, 1=done (user's)\n b TEXT /* foo, bar) */, c TEXT)",
            "CREATE TABLE t(a INTEGER, b TEXT DEFAULT 'x, y', c TEXT DEFAULT 'it''s, z')",
            "CREATE TABLE t(a INTEGER, b TEXT CHECK (b IN (upper('u'), 'v')), c TEXT)",
        ):
            kb.data.cachedColumns = {}
            self.assertTrue(parseSqliteTableSchema(schema))
            self.assertEqual(tuple(kb.data.cachedColumns[conf.db][conf.tbl].items()), (("a", "INTEGER"), ("b", "TEXT"), ("c", "TEXT")))

    def test_parentheses_in_table_name(self):
        from lib.core.common import parseSqliteTableSchema
        for name in ('"users (old)"', "`users (old)`", "[users (old)]", "'users (old)'", '"a""b (c)"'):
            kb.data.cachedColumns = {}
            self.assertTrue(parseSqliteTableSchema("CREATE TABLE %s(a INTEGER, b TEXT)" % name))
            self.assertEqual(tuple(kb.data.cachedColumns[conf.db][conf.tbl].items()), (("a", "INTEGER"), ("b", "TEXT")))

    def test_virtual_table_options(self):
        from lib.core.common import parseSqliteTableSchema
        self.assertTrue(parseSqliteTableSchema("CREATE VIRTUAL TABLE t USING fts5(title, body UNINDEXED, tokenize = 'porter ascii', prefix='2,3', content=\"\", detail=none)"))
        self.assertEqual(list(kb.data.cachedColumns[conf.db][conf.tbl]), ["title", "body"])

    def test_special_characters_in_names(self):
        from lib.core.common import parseSqliteTableSchema, unsafeSQLIdentificatorNaming
        set_dbms(DBMS.SQLITE)
        self.assertTrue(parseSqliteTableSchema("CREATE TABLE t(id INTEGER, \"Price (USD)\" REAL DEFAULT 1, `foo,bar` INTEGER, [x) y] TEXT DEFAULT 'a, \"b', \"c\"\"d\" TEXT)"))
        self.assertEqual([(unsafeSQLIdentificatorNaming(_), type_) for _, type_ in kb.data.cachedColumns[conf.db][conf.tbl].items()], [("id", "INTEGER"), ("Price (USD)", "REAL"), ("foo,bar", "INTEGER"), ("x) y", "TEXT"), ('c"d', "TEXT")])


# =========================================================================== #
# from tests/test_core_final.py (common.py classes)
# =========================================================================== #

class TestCommonPureHelpers(unittest.TestCase):
    """Pure string/encoding/list/regex helpers from lib/core/common.py."""

    def test_boldify_message_marks_known_pattern(self):
        self.assertEqual(
            boldifyMessage("GET parameter id is not injectable", istty=True),
            "\x1b[1mGET parameter id is not injectable\x1b[0m",
        )

    def test_boldify_message_leaves_plain_unchanged(self):
        self.assertEqual(boldifyMessage("just a plain message", istty=True), "just a plain message")

    def test_calculate_delta_seconds_from_epoch(self):
        self.assertGreater(calculateDeltaSeconds(0), 1151721660)

    def test_calculate_delta_seconds_nonnegative(self):
        import time as _time
        self.assertGreaterEqual(calculateDeltaSeconds(_time.time()), 0.0)

    def test_common_finder_only_returns_longest_common_prefix(self):
        self.assertEqual(commonFinderOnly("abcd", ["abcdefg", "foobar", "abcde"]), "abcde")

    def test_enum_value_to_name_lookup_hit(self):
        self.assertEqual(enumValueToNameLookup(SORT_ORDER, SORT_ORDER.LAST), "LAST")

    def test_enum_value_to_name_lookup_miss(self):
        self.assertIsNone(enumValueToNameLookup(SORT_ORDER, -987654321))

    def test_file_path_to_safe_string(self):
        self.assertEqual(filePathToSafeString("C:/Windows/system32"), "C__Windows_system32")

    def test_file_path_to_safe_string_spaces_backslashes(self):
        self.assertEqual(filePathToSafeString("a b\\c:d"), "a_b_c_d")

    def test_is_windows_drive_letter_path_true(self):
        self.assertTrue(isWindowsDriveLetterPath("C:\\boot.ini"))

    def test_is_windows_drive_letter_path_false(self):
        self.assertFalse(isWindowsDriveLetterPath("/var/log/apache.log"))

    def test_clean_replace_unicode_list(self):
        self.assertEqual(cleanReplaceUnicode(["a", "b"]), ["a", "b"])

    def test_clean_replace_unicode_scalar(self):
        self.assertEqual(cleanReplaceUnicode(u"plain"), u"plain")

    def test_trim_alpha_num(self):
        self.assertEqual(trimAlphaNum("AND 1>(2+3)-- foobar"), " 1>(2+3)-- ")

    def test_trim_alpha_num_all_alnum(self):
        self.assertEqual(trimAlphaNum("abc123"), "")

    def test_trim_alpha_num_empty(self):
        self.assertEqual(trimAlphaNum(""), "")

    def test_list_to_str_value_list(self):
        self.assertEqual(listToStrValue([1, 2, 3]), "1, 2, 3")

    def test_list_to_str_value_tuple(self):
        self.assertEqual(listToStrValue((4, 5)), "4, 5")

    def test_list_to_str_value_scalar(self):
        self.assertEqual(listToStrValue("foo"), "foo")

    def test_intersect_lists(self):
        self.assertEqual(intersect([1, 2, 3], set([1, 3])), [1, 3])

    def test_intersect_lowercase(self):
        self.assertEqual(intersect(["A", "B"], ["a"], lowerCase=True), ["a"])

    def test_intersect_empty(self):
        self.assertEqual(intersect([], [1, 2]), [])

    def test_apply_function_recursively(self):
        self.assertEqual(
            applyFunctionRecursively([1, 2, [3, -9]], lambda _: _ > 0),
            [True, True, [True, False]],
        )

    def test_apply_function_recursively_scalar(self):
        self.assertEqual(applyFunctionRecursively(5, lambda _: _ + 1), 6)


class TestCommonRegexAndPage(unittest.TestCase):
    """Regex / page-content extraction helpers."""

    def test_extract_regex_result_hit(self):
        self.assertEqual(extractRegexResult(r"a(?P<result>[^g]+)g", "abcdefg"), "bcdef")

    def test_extract_regex_result_no_match(self):
        self.assertIsNone(extractRegexResult(r"a(?P<result>[^g]+)g", "xyz"))

    def test_extract_regex_result_no_result_group(self):
        self.assertIsNone(extractRegexResult(r"plain", "plain"))

    def test_extract_regex_result_empty_content(self):
        self.assertIsNone(extractRegexResult(r"a(?P<result>.)b", ""))

    def test_extract_text_tag_content(self):
        self.assertEqual(
            extractTextTagContent("<html><head><title>Title</title></head><body><pre>foobar</pre></body></html>"),
            ["Title", "foobar"],
        )

    def test_extract_text_tag_content_empty(self):
        self.assertEqual(extractTextTagContent(""), [])

    def test_get_filtered_page_content(self):
        self.assertEqual(
            getFilteredPageContent(u"<html><title>foobar</title><body>test</body></html>"),
            "foobar test",
        )

    def test_get_filtered_page_content_drops_script(self):
        page = u"<html><script>var x=1;</script><body>hello</body></html>"
        self.assertNotIn("var x", getFilteredPageContent(page))
        self.assertIn("hello", getFilteredPageContent(page))

    def test_get_filtered_page_content_nonstring_passthrough(self):
        self.assertEqual(getFilteredPageContent(None), None)

    def test_unclosed_markup_is_linear(self):
        # Note: used to take a quadratic time (i.e. minutes for the content used here)
        start = time.time()
        for part in ("<!--", "<script ", "<style>", "<"):
            page = u"<b>foo</b>%s" % (part * (500000 // len(part)))
            self.assertTrue(getFilteredPageContent(page).startswith("foo"))
            self.assertTrue("tag:b" in extractStructuralTokens(page))
        self.assertTrue(time.time() - start < 30)

    def test_extract_error_message_oracle(self):
        page = (u"<html><title>Test</title>\n<b>Warning</b>: oci_parse() "
                u"[function.oci-parse]: ORA-01756: quoted string not properly "
                u"terminated<br><p>Only a test page</p></html>")
        self.assertEqual(
            getText(extractErrorMessage(page)),
            "oci_parse() [function.oci-parse]: ORA-01756: quoted string not properly terminated",
        )

    def test_extract_error_message_none_for_plain(self):
        self.assertIsNone(extractErrorMessage("Warning: This is only a dummy foobar test"))

    def test_extract_error_message_prose_like_dbms_signature(self):
        # a specific DBMS signature must be extracted even when it reads like plain text (few
        # non-writing chars) - the non-writing-char ratio guards only the generic keyword regexes
        page = "Microsoft OLE DB Provider for SQL Server error '80040e14' Unclosed quotation mark after the character string ''."
        self.assertEqual(extractErrorMessage(page), "Unclosed quotation mark after the character string ''.")

    def test_extract_error_message_generic_prose_still_rejected(self):
        # the generic '(fatal|error|warning): ...' path must still drop natural-language prose
        self.assertIsNone(extractErrorMessage("Error: everything is working fine and nothing is wrong here"))

    def test_extract_error_message_unknown_sql(self):
        threadData = getCurrentThreadData()
        original = threadData.lastErrorPage

        try:
            threadData.lastErrorPage = (threadData.lastRequestUID, "")  # Note: response recognized as an DBMS error page

            for parts in itertools.product(("SQL", "mysql ", ":", "<b>", "\n", "x"), repeat=5):
                page = "".join(parts)
                match = re.search(r"[^\n]*SQL[^\n:]*:[^\n]*", re.sub(r"<[^>]+>", "", page), re.I)
                self.assertEqual(extractErrorMessage(page), match.group(0) if match else None, repr(page))

            # Note: used to take a quadratic time (i.e. minutes for the content used here)
            page = "<p>foo SQL bar</p>" * 10000
            self.assertIsNone(extractErrorMessage(page))
            self.assertEqual(extractErrorMessage("%s\nfoobar SQL problem: 1" % page), "foobar SQL problem: 1")
        finally:
            threadData.lastErrorPage = original

    def test_extract_error_message_non_string(self):
        self.assertIsNone(extractErrorMessage(None))

    def test_find_multipart_post_boundary(self):
        post = ("-----------------------------9051914041544843365972754266\n"
                "Content-Disposition: form-data; name=text\n\ndefault")
        self.assertEqual(findMultipartPostBoundary(post), "9051914041544843365972754266")

    def test_find_multipart_post_boundary_none(self):
        self.assertIsNone(findMultipartPostBoundary(""))


class TestCommonHeadersAndExpected(unittest.TestCase):

    def test_get_header_case_insensitive(self):
        self.assertEqual(getHeader({"Foo": "bar"}, "foo"), "bar")

    def test_get_header_missing(self):
        self.assertIsNone(getHeader({"Foo": "bar"}, "x"))

    def test_get_header_empty_dict(self):
        self.assertIsNone(getHeader({}, "anything"))

    def test_get_request_header_hit(self):
        self.assertEqual(getText(getRequestHeader(_FakeRequest({"FOO": "BAR"}), "foo")), "BAR")

    def test_get_request_header_miss(self):
        self.assertIsNone(getRequestHeader(_FakeRequest({"FOO": "BAR"}), "missing"))

    def test_extract_expected_value_bool_true(self):
        self.assertIs(extractExpectedValue(["1"], EXPECTED.BOOL), True)

    def test_extract_expected_value_bool_false(self):
        self.assertIs(extractExpectedValue(["0"], EXPECTED.BOOL), False)

    def test_extract_expected_value_bool_word(self):
        self.assertIs(extractExpectedValue(["true"], EXPECTED.BOOL), True)
        self.assertIs(extractExpectedValue(["false"], EXPECTED.BOOL), False)

    def test_extract_expected_value_int(self):
        self.assertEqual(extractExpectedValue("5", EXPECTED.INT), 5)

    def test_extract_expected_value_int_invalid(self):
        self.assertIsNone(extractExpectedValue(u"7\xb9645", EXPECTED.INT))

    def test_extract_expected_value_no_expected(self):
        self.assertEqual(extractExpectedValue("foo", None), "foo")


class TestParseJsonAndHash(unittest.TestCase):

    def test_parse_json_double_quotes(self):
        self.assertEqual(parseJson('{"id":1}')["id"], 1)

    def test_parse_json_single_quotes(self):
        self.assertEqual(parseJson("{'id':1, 'foo':[2,3,4]}")["id"], 1)

    def test_parse_json_not_json(self):
        self.assertIsNone(parseJson("this is not json"))

    def test_parse_password_hash_mssql(self):
        saved = kb.forcedDbms
        try:
            kb.forcedDbms = DBMS.MSSQL
            result = parsePasswordHash("0x01004086ceb60c90646a8ab9889fe3ed8e5c150b5460ece8425a")
            self.assertIn("salt: 4086ceb6", result)
            self.assertIn("header: 0x0100", result)
        finally:
            kb.forcedDbms = saved

    def test_parse_password_hash_none(self):
        self.assertEqual(parsePasswordHash(None), NULL)

    def test_parse_password_hash_blank(self):
        self.assertEqual(parsePasswordHash(" "), NULL)


class TestSerializeAndTechnique(unittest.TestCase):

    def test_serialize_roundtrip(self):
        self.assertEqual(unserializeObject(serializeObject([1, 2, 3])), [1, 2, 3])

    def test_serialize_object_is_str(self):
        self.assertIsInstance(serializeObject([1, 2, ("a", "b")]), str)

    def test_unserialize_none(self):
        self.assertIsNone(unserializeObject(None))

    def test_set_get_technique_thread_local(self):
        saved = getTechnique()
        try:
            setTechnique(5)
            self.assertEqual(getTechnique(), 5)
        finally:
            setTechnique(saved)

    def test_get_technique_falls_back_to_kb(self):
        saved_thread = getTechnique()
        saved_kb = kb.get("technique")
        try:
            setTechnique(None)
            kb.technique = 7
            self.assertEqual(getTechnique(), 7)
        finally:
            setTechnique(saved_thread)
            kb.technique = saved_kb


class TestRemovePostHint(unittest.TestCase):

    def test_removes_known_prefix(self):
        self.assertEqual(removePostHintPrefix("JSON id"), "id")

    def test_no_prefix_unchanged(self):
        self.assertEqual(removePostHintPrefix("id"), "id")


class TestFileHelpers(unittest.TestCase):

    def test_check_file_existing(self):
        self.assertTrue(checkFile(__file__))

    def test_check_file_missing_no_raise(self):
        self.assertFalse(checkFile("/no/such/path_xyz_123", raiseOnError=False))

    def test_check_file_missing_raises(self):
        with self.assertRaises(SqlmapSystemException):
            checkFile("/no/such/path_xyz_123", raiseOnError=True)

    def test_is_zip_file_wordlist(self):
        # paths.WORDLIST is a zip-compressed wordlist shipped with sqlmap
        self.assertTrue(isZipFile(paths.WORDLIST))

    def test_is_zip_file_plain_text(self):
        self.assertFalse(isZipFile(paths.SQL_KEYWORDS))

    def test_safe_filepath_encode_ascii_passthrough(self):
        # On Python 3 the function returns the value unchanged for str input
        self.assertEqual(safeFilepathEncode("/tmp/x"), "/tmp/x")

    def test_safe_expand_user_basename_preserved(self):
        self.assertIn(os.path.basename(__file__), safeExpandUser(__file__))


class TestCheckOldOptions(unittest.TestCase):

    def test_no_old_options_is_noop(self):
        # Returns None and does not raise when no deprecated options are present
        self.assertIsNone(checkOldOptions(["-u", "http://test.invalid/?id=1", "--banner"]))


class TestSetColorHandlerMismatch(unittest.TestCase):
    """
    Regression test for issue #6122: setColor() decided whether to colorize purely from
    conf.disableColoring/IS_TTY, independent of whether the installed LOGGER_HANDLER actually
    supports colorize() (a plain logging.StreamHandler - installed for --disable-coloring, or as
    the ansistrm-unavailable fallback - never defines it). A multiprocessing hash-cracking worker
    hit exactly this mismatch (conf.disableColoring not carried over into the worker) and crashed
    with an AttributeError that got misreported as "there was a problem while hashing entry".
    """

    def setUp(self):
        import lib.core.common as common_mod
        self._common_mod = common_mod
        self._saved_handler = common_mod.LOGGER_HANDLER
        self._saved_disableColoring = conf.get("disableColoring")

    def tearDown(self):
        self._common_mod.LOGGER_HANDLER = self._saved_handler
        conf.disableColoring = self._saved_disableColoring

    def test_plain_handler_without_colorize_does_not_raise(self):
        import logging
        self._common_mod.LOGGER_HANDLER = logging.StreamHandler()   # no .colorize(), like the --disable-coloring handler
        conf.disableColoring = False    # the desync: coloring "should" apply, but handler can't
        result = setColor("[INFO] current status: abcde", istty=True)   # must not raise
        self.assertIsInstance(result, str)

    def test_colorizing_handler_still_used(self):
        # sanity check: a handler that DOES define colorize() is unaffected by the guard
        calls = []

        class _FakeColorizingHandler(object):
            def colorize(self, message, levelno, force=False):
                calls.append((message, levelno, force))
                return "COLORIZED"

        self._common_mod.LOGGER_HANDLER = _FakeColorizingHandler()
        conf.disableColoring = False
        result = setColor("[INFO] current status: abcde", istty=True)
        self.assertEqual(result, "COLORIZED")
        self.assertEqual(len(calls), 1)


class TestReadInputSingleAnswer(unittest.TestCase):
    """--answers=N (single answer for all questions) has to be a negative answer for boolean questions too"""

    def test_boolean(self):
        from lib.core.common import readInput

        saved = conf.get("answers")
        try:
            for answer, expected in (("N", False), ("n", False), ("Y", True), ("y", True)):
                conf.answers = answer
                self.assertIs(readInput("do you want to continue? [Y/n]", default='Y', boolean=True), expected)
            conf.answers = "3"
            self.assertEqual(readInput("your choice", default="1"), "3")
        finally:
            conf.answers = saved
class TestOpenFileStdin(unittest.TestCase):
    """'-r -' (and alike) has to work on Python 2 too, where STDIN gives bytes"""

    def test_dash(self):
        from lib.core.common import openFile

        class _Stdin(object):
            def read(self):
                return "GET /?id=1 HTTP/1.1\nHost: www.target.com\n"

        saved, content = sys.stdin, kb.cache.content
        try:
            kb.cache.content = {}
            sys.stdin = _Stdin()
            with openFile("-") as f:
                self.assertEqual(f.read(), u"GET /?id=1 HTTP/1.1\nHost: www.target.com\n")
        finally:
            sys.stdin, kb.cache.content = saved, content
class TestChunkSplitNonAscii(unittest.TestCase):
    """Chunk sizes have to be in bytes, not characters"""

    def test_sizes(self):
        from lib.core.common import chunkSplitPostData
        from lib.core.convert import getBytes, getUnicode

        value = u'{"id": "1", "name": "\u010d\u0107\u017e \u4f60\u597d"}'
        data, result = getBytes(chunkSplitPostData(value)), b""
        while data:
            head, data = data.split(b"\r\n", 1)
            size = int(head.split(b";")[0], 16)
            result += data[:size]
            self.assertEqual(data[size:size + 2], b"\r\n")
            data = data[size + 2:]
        self.assertEqual(getUnicode(result), value)
class TestAsciifyUrlIPv6(unittest.TestCase):
    def test_brackets_kept(self):
        from lib.core.common import asciifyUrl

        self.assertEqual(asciifyUrl(u"http://[::1]:8080/caf\u00e9?id=1"), "http://[::1]:8080/caf%C3%A9?id=1")
        self.assertEqual(asciifyUrl(u"http://a.test/caf\u00e9?id=a+b"), "http://a.test/caf%C3%A9?id=a+b")
class TestSafeCompareStringsNonAscii(unittest.TestCase):
    """REST API credentials can be non-ASCII"""

    def test_unicode(self):
        from lib.core.common import safeCompareStrings

        self.assertTrue(safeCompareStrings(u"p\u0161\u010d", u"p\u0161\u010d"))
        self.assertFalse(safeCompareStrings(u"p\u0161\u010d", u"p\u0161c"))
        self.assertFalse(safeCompareStrings("admin", u"\u0161"))
        self.assertTrue(safeCompareStrings(b"abc", b"abc"))
class TestParseSqliteTableSchemaDelimiters(unittest.TestCase):
    """Commas inside of comments, literals and (multi-line) parentheses do not delimit columns"""

    def test_against_sqlite(self):
        import sqlite3

        from lib.core.common import parseSqliteTableSchema

        db, tbl, cached = conf.get("db"), conf.get("tbl"), kb.data.get("cachedColumns")
        try:
            conf.db, conf.tbl = "SQLite_masterdb", 't'
            for schema in (
                "CREATE TABLE t(id INTEGER, -- old, unused\n/* foo, bar */ body TEXT DEFAULT 'x, y', kind TEXT CHECK (kind IN (\n'a',\n'b')), size INT)",
                "CREATE TABLE t(a INT, -- it's a\n b TEXT, c TEXT DEFAULT 'it''s, ok')",
                "CREATE TABLE t(a TEXT CHECK (a IN ('x)','y(')), b DECIMAL(10,2) DEFAULT (abs(-1)), c TEXT, CONSTRAINT u UNIQUE (\na,\nb))",
            ):
                kb.data.cachedColumns = {}
                parseSqliteTableSchema(schema)
                connection = sqlite3.connect(":memory:")
                connection.execute(schema)
                self.assertEqual(list(kb.data.cachedColumns[conf.db]['t']), [_[1] for _ in connection.execute("PRAGMA table_info(t)")])
        finally:
            conf.db, conf.tbl, kb.data.cachedColumns = db, tbl, cached


class TestExpandAsteriskForColumns(unittest.TestCase):
    def test_table_names(self):
        saved = conf.db, conf.tbl, conf.dbmsHandler, conf.batch, kb.forcedDbms
        requested = []

        class _Handler(object):
            @staticmethod
            def getColumns(onlyColNames=False):
                requested.append((conf.db, conf.tbl))
                return {conf.db: {conf.tbl: {"b": None, "a": None}}}

        try:
            conf.dbmsHandler, conf.batch = _Handler, True
            for dbms, table, expected in (
                (DBMS.MSSQL, "users", (None, "dbo.users")),
                (DBMS.MSSQL, "dbo.users", (None, "dbo.users")),
                (DBMS.MSSQL, "app.users", (None, "app.users")),
                (DBMS.MSSQL, "testdb..users", ("testdb", "dbo.users")),
                (DBMS.MSSQL, "testdb.dbo.users", ("testdb", "dbo.users")),
                (DBMS.MSSQL, "testdb.app.users", ("testdb", "app.users")),
                (DBMS.MYSQL, "testdb.users", ("testdb", "users")),
                (DBMS.PGSQL, "Public.Users", ("public", "users")),
            ):
                set_dbms(dbms)
                expression = expandAsteriskForColumns("SELECT * FROM %s WHERE a=1" % table)
                self.assertEqual(requested.pop(), expected)
                self.assertEqual(expression, "SELECT a, b FROM %s WHERE a=1" % table)
        finally:
            conf.db, conf.tbl, conf.dbmsHandler, conf.batch, kb.forcedDbms = saved


if __name__ == "__main__":
    unittest.main(verbosity=2)


def tearDownModule():
    reset_dbms()   # clear any DBMS forced via set_dbms() so it can't leak into later test modules
