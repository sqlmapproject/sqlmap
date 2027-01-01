#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Option setup / normalization helpers in lib/core/option.py.

These exercise the (mostly) pure config-massaging functions that parse, validate
and normalize user-supplied option values into the canonical conf.*/kb.* shapes
that the rest of sqlmap relies on - WITHOUT touching the network, the DBMS, the
filesystem (beyond what bootstrap already set up) or any interactive prompt.

option.py mutates the global conf/kb singletons aggressively, so every test that
writes a conf/kb field saves and restores it via the _preserve() helper so the
shared state stays pristine for the other test files in the suite.
"""

import collections
import contextlib
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from lib.core.data import conf, kb, logger
from lib.core.common import Backend
from lib.core.enums import AUTH_TYPE
from lib.core.optiondict import optDict
from lib.core.enums import HTTP_HEADER
from lib.core.enums import MKSTEMP_PREFIX
from lib.core.settings import DEFAULT_USER_AGENT
from lib.core.settings import IGNORE_CODE_WILDCARD
from lib.core.settings import MAX_CONNECT_RETRIES
from lib.core.settings import NONSQL_TECHNIQUES
from lib.core.settings import TEMP_DIR_STALE_DAYS
from lib.core.exception import SqlmapFilePathException
from lib.core.exception import SqlmapGenericException
from lib.core.exception import SqlmapMissingDependence
from lib.core.exception import SqlmapMissingMandatoryOptionException
from lib.core.exception import SqlmapSyntaxException
from lib.core.exception import SqlmapSystemException
from lib.core.exception import SqlmapUnsupportedDBMSException
from lib.core.exception import SqlmapValueException
from thirdparty import six
from thirdparty.six.moves import urllib as _urllib

import lib.core.option as option

_SENTINEL = object()

# temporary directory for the preprocess/postprocess/safe-req fixture files
_SCRATCH = tempfile.mkdtemp(prefix="sqlmap-test-")

# conf/kb fields that Backend.getIdentifiedDbms()/getOs() consult; any test that
# might touch DBMS/OS forcing snapshots ALL of them so no fingerprint state leaks
# into sibling test files (e.g. test_target_parsing's resume tests).
_BACKEND_CONF_KEYS = ("dbms", "forceDbms", "os")
_BACKEND_KB_KEYS = ("dbms", "dbmsVersion", "forcedDbms", "dbmsFilter", "os", "osVersion", "osSP")


def tearDownModule():
    """Remove the scratch fixture directory so it never lingers on disk (and so a
    stray __init__.py there can't shadow imports in a subsequent run)."""
    import shutil
    if os.path.isdir(_SCRATCH):
        shutil.rmtree(_SCRATCH, ignore_errors=True)


class _BackendGuard(unittest.TestCase):
    """Mixin: fully snapshot & restore Backend-relevant conf/kb state per test."""

    def setUp(self):
        super(_BackendGuard, self).setUp()
        self._snap_conf = {k: (conf[k] if k in conf else _SENTINEL) for k in _BACKEND_CONF_KEYS}
        self._snap_kb = {k: (kb[k] if k in kb else _SENTINEL) for k in _BACKEND_KB_KEYS}

    def tearDown(self):
        for store, snap, keys in ((conf, self._snap_conf, _BACKEND_CONF_KEYS),
                                  (kb, self._snap_kb, _BACKEND_KB_KEYS)):
            for k in keys:
                if snap[k] is _SENTINEL:
                    try:
                        del store[k]
                    except KeyError:
                        pass
                else:
                    store[k] = snap[k]
        super(_BackendGuard, self).tearDown()


@contextlib.contextmanager
def _preserve(target, *keys):
    """Save the given keys of an AttribDict (conf/kb), then restore on exit.

    Missing keys are restored to absent so a test can't leak a brand-new field.
    """
    saved = {}
    for key in keys:
        saved[key] = target[key] if key in target else _SENTINEL
    try:
        yield
    finally:
        for key in keys:
            if saved[key] is _SENTINEL:
                try:
                    del target[key]
                except KeyError:
                    pass
            else:
                target[key] = saved[key]


class _ImportSandboxMixin(object):
    """Loaders in option.py (tamper/preprocess/postprocess) permanently
    `sys.path.insert(0, <script dir>)` and import the script module, which would
    otherwise leak the scratch directory onto sys.path (shadowing later imports)
    and leave stray modules in sys.modules for the rest of the suite. Snapshot
    both around the test class and restore them so the shared interpreter state
    stays pristine for the other ~900 tests.
    """

    @classmethod
    def setUpClass(cls):
        cls._saved_path = list(sys.path)
        cls._saved_modules = set(sys.modules)

    @classmethod
    def tearDownClass(cls):
        sys.path[:] = cls._saved_path
        for name in list(sys.modules):
            if name not in cls._saved_modules:
                del sys.modules[name]


class TestSetTechnique(unittest.TestCase):
    def test_letters_to_ints(self):
        # BEUST(Q) letters map to the PAYLOAD.TECHNIQUE ints (B=1,E=2,U=6,S=4,T=5)
        with _preserve(conf, "technique"):
            conf.technique = "BEUST"
            option._setTechnique()
            self.assertEqual(conf.technique, [1, 2, 6, 4, 5])

    def test_lowercase_accepted(self):
        with _preserve(conf, "technique"):
            conf.technique = "bt"
            option._setTechnique()
            self.assertEqual(conf.technique, [1, 5])

    def test_invalid_letter_raises(self):
        with _preserve(conf, "technique"):
            conf.technique = "X"
            self.assertRaises(SqlmapSyntaxException, option._setTechnique)

    def test_already_list_left_alone(self):
        # non-string (already-normalized) value is a no-op
        with _preserve(conf, "technique"):
            conf.technique = [1, 6]
            option._setTechnique()
            self.assertEqual(conf.technique, [1, 6])


class TestSetDBMS(_BackendGuard):
    def test_none_noop(self):
        with _preserve(conf, "dbms"):
            conf.dbms = None
            option._setDBMS()
            self.assertIsNone(conf.dbms)

    def test_plain_canonicalized(self):
        # input is lowercased then mapped to the canonical DBMS name via DBMS_ALIASES
        with _preserve(conf, "dbms"):
            conf.dbms = "MySQL"
            option._setDBMS()
            self.assertEqual(conf.dbms, "MySQL")

        # non-identity case: an all-caps spelling must be lowercased and run
        # through the alias map back to the canonical "MySQL" (proves the
        # lower -> alias-lookup -> canonical transform actually executes, rather
        # than the test passing because input already equals output)
        with _preserve(conf, "dbms"):
            conf.dbms = "MYSQL"
            option._setDBMS()
            self.assertEqual(conf.dbms, "MySQL")

    def test_alias_canonicalized(self):
        # "pgsql" is an alias for PostgreSQL
        with _preserve(conf, "dbms"):
            conf.dbms = "pgsql"
            option._setDBMS()
            self.assertEqual(conf.dbms.lower(), "postgresql")

    def test_version_extracted_into_backend(self):
        # _setDBMS calls Backend.setVersion -> mutates kb.dbmsVersion; preserve it too
        with _preserve(conf, "dbms"), _preserve(kb, "dbmsVersion"):
            conf.dbms = "mysql 5.7"
            option._setDBMS()
            self.assertEqual(conf.dbms, "MySQL")
            self.assertIn("5.7", Backend.getVersion())

    def test_unsupported_raises(self):
        with _preserve(conf, "dbms"):
            conf.dbms = "totallynotadbms"
            self.assertRaises(SqlmapUnsupportedDBMSException, option._setDBMS)


class TestSetOS(_BackendGuard):
    def test_none_noop(self):
        with _preserve(conf, "os"):
            conf.os = None
            option._setOS()  # must not raise

    def test_valid_os_sets_backend(self):
        # _setOS calls Backend.setOs -> mutates kb.os; preserve it too
        with _preserve(conf, "os"), _preserve(kb, "os"):
            conf.os = "Linux"
            option._setOS()
            self.assertEqual(Backend.getOs(), "Linux")

    def test_unsupported_os_raises(self):
        with _preserve(conf, "os"):
            conf.os = "plan9"
            self.assertRaises(SqlmapUnsupportedDBMSException, option._setOS)


class TestSetDBMSAuthentication(unittest.TestCase):
    def test_none_noop(self):
        with _preserve(conf, "dbmsCred", "dbmsUsername", "dbmsPassword"):
            conf.dbmsCred = None
            option._setDBMSAuthentication()
            # nothing populated
            self.assertIsNone(conf.get("dbmsUsername"))

    def test_splits_user_password(self):
        with _preserve(conf, "dbmsCred", "dbmsUsername", "dbmsPassword"):
            conf.dbmsCred = "root:secret"
            option._setDBMSAuthentication()
            self.assertEqual(conf.dbmsUsername, "root")
            self.assertEqual(conf.dbmsPassword, "secret")

    def test_empty_password_allowed(self):
        with _preserve(conf, "dbmsCred", "dbmsUsername", "dbmsPassword"):
            conf.dbmsCred = "sa:"
            option._setDBMSAuthentication()
            self.assertEqual(conf.dbmsUsername, "sa")
            self.assertEqual(conf.dbmsPassword, "")


class TestSetThreads(unittest.TestCase):
    def test_zero_becomes_one(self):
        with _preserve(conf, "threads"):
            conf.threads = 0
            option._setThreads()
            self.assertEqual(conf.threads, 1)

    def test_negative_becomes_one(self):
        with _preserve(conf, "threads"):
            conf.threads = -5
            option._setThreads()
            self.assertEqual(conf.threads, 1)

    def test_non_int_becomes_one(self):
        with _preserve(conf, "threads"):
            conf.threads = None
            option._setThreads()
            self.assertEqual(conf.threads, 1)

    def test_positive_int_preserved(self):
        with _preserve(conf, "threads"):
            conf.threads = 7
            option._setThreads()
            self.assertEqual(conf.threads, 7)


class TestSetPrefixSuffix(unittest.TestCase):
    def test_no_prefix_suffix_noop(self):
        with _preserve(conf, "prefix", "suffix", "boundaries"):
            conf.prefix = None
            conf.suffix = None
            conf.boundaries = []
            option._setPrefixSuffix()
            self.assertEqual(conf.boundaries, [])

    def test_builds_single_boundary(self):
        with _preserve(conf, "prefix", "suffix", "boundaries"):
            conf.prefix = "')"
            conf.suffix = "-- -"
            conf.boundaries = []
            option._setPrefixSuffix()
            self.assertEqual(len(conf.boundaries), 1)
            b = conf.boundaries[0]
            self.assertEqual(b.prefix, "')")
            self.assertEqual(b.suffix, "-- -")
            self.assertEqual(b.level, 1)

    def test_ptype_single_quote(self):
        with _preserve(conf, "prefix", "suffix", "boundaries"):
            conf.prefix = "'"
            conf.suffix = "'"
            conf.boundaries = []
            option._setPrefixSuffix()
            self.assertEqual(conf.boundaries[0].ptype, 2)

    def test_ptype_double_quote(self):
        with _preserve(conf, "prefix", "suffix", "boundaries"):
            conf.prefix = '"'
            conf.suffix = '"'
            conf.boundaries = []
            option._setPrefixSuffix()
            self.assertEqual(conf.boundaries[0].ptype, 4)

    def test_ptype_plain(self):
        with _preserve(conf, "prefix", "suffix", "boundaries"):
            conf.prefix = " "
            conf.suffix = ""
            conf.boundaries = []
            option._setPrefixSuffix()
            self.assertEqual(conf.boundaries[0].ptype, 1)


class TestSetHostname(unittest.TestCase):
    def test_extracts_host(self):
        with _preserve(conf, "url", "hostname"):
            conf.url = "http://www.example.com:8080/page?id=1"
            option._setHostname()
            self.assertEqual(conf.hostname, "www.example.com")

    def test_no_url_noop(self):
        with _preserve(conf, "url", "hostname"):
            conf.url = None
            conf.hostname = "preexisting"
            option._setHostname()
            self.assertEqual(conf.hostname, "preexisting")


class TestSetRequestFromFile(unittest.TestCase):
    def test_file_names(self):
        directory = tempfile.mkdtemp()
        try:
            paths_ = [os.path.join(directory, _) for _ in ("a.txt", "b.txt", "c,d.txt")]
            for i, path in enumerate(paths_):
                with open(path, "w") as f:
                    f.write("GET /%d?id=1 HTTP/1.1\nHost: h\n\n" % i)
            for value, count in (("%s, %s" % tuple(paths_[:2]), 2), ('"%s"' % paths_[0], 1), (paths_[2], 1)):
                with _preserve(conf, "requestFile", "secondReq", "data", "cookie", "multipleTargets", "scope", "headers", "method"), _preserve(kb, "targets"):
                    for key in ("secondReq", "data", "cookie", "scope", "headers", "method"):
                        conf[key] = None
                    kb.targets = set()
                    conf.requestFile = value
                    option._setRequestFromFile()
                    self.assertEqual(len(kb.targets), count)
        finally:
            shutil.rmtree(directory)

    def test_explicit_values(self):
        # Note: options '--data', '--cookie' and '--method' are overriding the values from the request file
        directory = tempfile.mkdtemp()
        try:
            for name, content in (("get", "GET /?id=1 HTTP/1.1\nHost: h\nCookie: a=1\n\n"), ("put", "PUT /?id=1 HTTP/1.1\nHost: h\nCookie: a=1\n\nb=1")):
                with open(os.path.join(directory, "1-request-%s" % name), "w") as f:
                    f.write(content)

            keys = ("requestFile", "logFile", "secondReq", "data", "cookie", "multipleTargets", "scope", "headers", "method", "paramDel")
            for name, data, cookie, method, expected in (
                ("get", None, None, None, ("GET", None, "a=1")),
                ("get", None, "c=2", None, ("GET", None, "c=2")),
                ("get", "d=2", None, None, ("POST", "d=2", "a=1")),
                ("get", "", None, None, ("POST", "", "a=1")),
                ("get", "d=2", None, "GET", ("GET", "d=2", "a=1")),
                ("put", None, "c=2", None, ("PUT", "b=1", "c=2")),
                ("put", "d=2", None, None, ("PUT", "d=2", "a=1")),
            ):
                with _preserve(conf, *keys), _preserve(kb, "targets"):
                    for key in keys:
                        conf[key] = None
                    kb.targets = set()
                    conf.requestFile, conf.data, conf.cookie, conf.method = os.path.join(directory, "1-request-%s" % name), data, cookie, method
                    option._setRequestFromFile()
                    self.assertEqual([_[1:4] for _ in kb.targets], [expected])

            for cookie in (None, "c=2"):
                with _preserve(conf, *keys), _preserve(kb, "targets"):
                    for key in keys:
                        conf[key] = None
                    kb.targets = set()
                    conf.logFile, conf.cookie = directory, cookie
                    option._setMultipleTargets()
                    self.assertEqual(set(_[3] for _ in kb.targets), set([cookie or "a=1"]))
                    self.assertEqual(len(kb.targets), 2)
        finally:
            shutil.rmtree(directory)


class TestSetHTTPHeaderSetters(unittest.TestCase):
    def test_referer_appended(self):
        with _preserve(conf, "referer", "httpHeaders"):
            conf.httpHeaders = []
            conf.referer = "http://ref.example/"
            option._setHTTPReferer()
            self.assertIn((HTTP_HEADER.REFERER, "http://ref.example/"), conf.httpHeaders)

    def test_referer_none_noop(self):
        with _preserve(conf, "referer", "httpHeaders"):
            conf.httpHeaders = []
            conf.referer = None
            option._setHTTPReferer()
            self.assertEqual(conf.httpHeaders, [])

    def test_host_appended(self):
        with _preserve(conf, "host", "httpHeaders"):
            conf.httpHeaders = []
            conf.host = "victim.local"
            option._setHTTPHost()
            self.assertIn((HTTP_HEADER.HOST, "victim.local"), conf.httpHeaders)

    def test_cookie_appended(self):
        with _preserve(conf, "cookie", "httpHeaders"):
            conf.httpHeaders = []
            conf.cookie = "SESSION=abc"
            option._setHTTPCookies()
            self.assertIn((HTTP_HEADER.COOKIE, "SESSION=abc"), conf.httpHeaders)


class TestSetHTTPUserAgent(unittest.TestCase):
    def test_explicit_agent(self):
        with _preserve(conf, "agent", "mobile", "randomAgent", "httpHeaders"):
            conf.httpHeaders = []
            conf.mobile = False
            conf.randomAgent = False
            conf.agent = "MyCustomUA/1.0"
            option._setHTTPUserAgent()
            self.assertIn((HTTP_HEADER.USER_AGENT, "MyCustomUA/1.0"), conf.httpHeaders)

    def test_default_agent_when_unset(self):
        with _preserve(conf, "agent", "mobile", "randomAgent", "httpHeaders"):
            conf.httpHeaders = []
            conf.mobile = False
            conf.randomAgent = False
            conf.agent = None
            option._setHTTPUserAgent()
            self.assertIn((HTTP_HEADER.USER_AGENT, DEFAULT_USER_AGENT), conf.httpHeaders)

    def test_existing_ua_not_duplicated(self):
        with _preserve(conf, "agent", "mobile", "randomAgent", "httpHeaders"):
            conf.httpHeaders = [(HTTP_HEADER.USER_AGENT, "Already/1.0")]
            conf.mobile = False
            conf.randomAgent = False
            conf.agent = None
            option._setHTTPUserAgent()
            uas = [v for (h, v) in conf.httpHeaders if h.upper() == HTTP_HEADER.USER_AGENT.upper()]
            self.assertEqual(uas, ["Already/1.0"])


class TestSetStdinPipeTargets(unittest.TestCase):
    def test_targets_without_scheme(self):
        lines = ("www.site.com/index.php?id=1", "my-site.example.com:8080/x/a.pl?id=1", "127.0.0.1:81/a?id=1", "site.info?id=1", "# comment", "/index.php?id=1", "1,http://x.com/a.php?id=1")
        with _preserve(conf, "url", "direct", "logFile", "bulkFile", "requestFile", "googleDork", "openApiFile", "stdinPipe", "method", "data", "cookie"), _preserve(kb, "targets"):
            for key in ("url", "direct", "logFile", "bulkFile", "requestFile", "googleDork", "openApiFile"):
                conf[key] = None
            conf.stdinPipe = iter(["%s\n" % _ for _ in lines])
            option._setStdinPipeTargets()
            self.assertEqual([_[0] for _ in kb.targets], list(lines[:4]) + ["http://x.com/a.php?id=1"])


class TestSetHTTPExtraHeaders(unittest.TestCase):
    def test_parses_newline_separated(self):
        with _preserve(conf, "headers", "httpHeaders", "requestFile", "encoding"):
            conf.httpHeaders = []
            conf.headers = "X-Foo: bar\nX-Baz: qux"
            option._setHTTPExtraHeaders()
            self.assertIn(("X-Foo", "bar"), conf.httpHeaders)
            self.assertIn(("X-Baz", "qux"), conf.httpHeaders)

    def test_escaped_newline_form(self):
        with _preserve(conf, "headers", "httpHeaders", "requestFile", "encoding"):
            conf.httpHeaders = []
            conf.headers = "X-A: 1\\nX-B: 2"
            option._setHTTPExtraHeaders()
            self.assertIn(("X-A", "1"), conf.httpHeaders)
            self.assertIn(("X-B", "2"), conf.httpHeaders)

    def test_body_length_headers_are_ignored(self):
        with _preserve(conf, "headers", "httpHeaders", "requestFile", "encoding"):
            conf.httpHeaders = []
            conf.headers = "content-length: 3\nX-A: 1\nTransfer-Encoding: chunked"
            option._setHTTPExtraHeaders()
            self.assertEqual(conf.httpHeaders, [("X-A", "1")])

    def test_blank_parts_are_ignored(self):
        with _preserve(conf, "headers", "httpHeaders", "requestFile", "encoding"):
            conf.httpHeaders = []
            conf.headers = "X-A: 1\nX-B:\n: 2\nTransfer-Encoding : chunked"
            option._setHTTPExtraHeaders()
            self.assertEqual(conf.httpHeaders, [("X-A", "1")])

    def test_invalid_header_raises(self):
        with _preserve(conf, "headers", "httpHeaders", "requestFile", "encoding"):
            conf.httpHeaders = []
            conf.headers = "no-colon-here"
            self.assertRaises(SqlmapSyntaxException, option._setHTTPExtraHeaders)

    def test_no_headers_adds_cache_control(self):
        # with no explicit headers and no requestFile, a Cache-Control:no-cache is appended
        with _preserve(conf, "headers", "httpHeaders", "requestFile", "encoding"):
            conf.httpHeaders = []
            conf.headers = None
            conf.requestFile = None
            conf.encoding = None
            option._setHTTPExtraHeaders()
            self.assertIn((HTTP_HEADER.CACHE_CONTROL, "no-cache"), conf.httpHeaders)


class TestNormalizeOptions(unittest.TestCase):
    def test_integer_coercion(self):
        # 'threads' is an INTEGER option; a string value is coerced to int in place
        opts = {"threads": "5"}
        option._normalizeOptions(opts)
        self.assertEqual(opts["threads"], 5)

    def test_bad_integer_becomes_zero(self):
        opts = {"threads": "notanumber"}
        option._normalizeOptions(opts)
        self.assertEqual(opts["threads"], 0)

    def test_boolean_coercion(self):
        # e.g. SQLMAP_PURGE=0 must not purge
        for value, expected in (("0", False), ("false", False), ("", False), ("no", False), ("1", True), ("True", True), (True, True), (False, False), (1, True)):
            opts = {"purge": value}
            option._normalizeOptions(opts)
            self.assertIs(opts["purge"], expected, value)

    def test_none_left_alone(self):
        opts = {"threads": None}
        option._normalizeOptions(opts)
        self.assertIsNone(opts["threads"])

    def test_unknown_key_untouched(self):
        opts = {"definitelyNotAnOption": "value"}
        option._normalizeOptions(opts)
        self.assertEqual(opts["definitelyNotAnOption"], "value")


class TestSetVerbosity(unittest.TestCase):
    def _restore_logger(self):
        return _preserve(conf, "verbose", "eta")

    def test_none_becomes_one(self):
        saved_level = logger.level
        try:
            with self._restore_logger():
                conf.verbose = None
                conf.eta = False
                option.setVerbosity()
                self.assertEqual(conf.verbose, 1)
                self.assertEqual(logger.level, logging.INFO)
        finally:
            logger.setLevel(saved_level)

    def test_zero_sets_error_level(self):
        saved_level = logger.level
        try:
            with self._restore_logger():
                conf.verbose = 0
                conf.eta = False
                option.setVerbosity()
                self.assertEqual(logger.level, logging.ERROR)
        finally:
            logger.setLevel(saved_level)

    def test_two_sets_debug_level(self):
        saved_level = logger.level
        try:
            with self._restore_logger():
                conf.verbose = 2
                conf.eta = False
                option.setVerbosity()
                self.assertEqual(logger.level, logging.DEBUG)
        finally:
            logger.setLevel(saved_level)


class TestCleanupOptions(_BackendGuard):
    """_cleanupOptions touches a huge number of conf fields; preserve broadly."""

    # the subset of conf keys these tests read or write
    _KEYS = (
        "encoding", "eta", "testParameter", "ignoreCode", "abortCode",
        "paramFilter", "base64Parameter", "agent", "user", "rParam",
        "paramDel", "skip", "cookie", "delay", "url", "fileRead",
        "fileWrite", "fileDest", "msfPath", "tmpPath", "googleDork",
        "logFile", "bulkFile", "forms", "crawlDepth", "stdinPipe",
        "multipleTargets", "optimize", "os", "forceDbms", "dbms",
        "uValues", "uCols", "testFilter", "csrfToken", "testSkip",
        "tor", "timeSec", "retries", "code", "csvDel", "torPort",
        "torType", "outputDir", "string", "getAll", "noCast",
        "dumpFormat", "col", "exclude", "binaryFields", "proxy",
        "proxyFile", "dummy", "batch", "scope",
    )

    def _base(self):
        """Set the cleanup-relevant conf fields to inert defaults, then let the
        individual test override the one(s) it cares about."""
        for key in self._KEYS:
            conf[key] = None
        conf.eta = False
        conf.optimize = False
        conf.tor = False
        conf.getAll = False
        conf.noCast = False
        conf.dummy = False
        conf.batch = False
        conf.timeSec = 5
        conf.retries = 3
        conf.multipleTargets = False

    def test_test_parameter_split(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.testParameter = "id,name"
            option._cleanupOptions()
            self.assertEqual(conf.testParameter, ["id", "name"])

    def test_names_with_stray_commas(self):
        with _preserve(conf, "db", "tbl", *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.db, conf.tbl, conf.col = " testdb", "users, creds,", "id,, user name , surname"
            option._cleanupOptions()
            self.assertEqual((conf.db, conf.tbl, conf.col), ("testdb", "users,creds", "id,user name,surname"))

    def test_exclude_list(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.exclude = "users, logs,temp"
            option._cleanupOptions()
            self.assertEqual([_ for _ in ("users", "logs", "temp", "users_archive", "blogs", "mytemp") if re.search(conf.exclude, _) is None], ["users_archive", "blogs", "mytemp"])

    def test_no_cast_keeps_null_marker(self):
        original = dict(option.DUMP_REPLACEMENTS)
        try:
            with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
                kb.explicitSettings = set()
                kb.randomPool = {}
                self._base()
                conf.noCast = True
                option._cleanupOptions()
                self.assertEqual(option.DUMP_REPLACEMENTS, {" ": "NULL"})
        finally:
            option.DUMP_REPLACEMENTS.update(original)

    def test_empty_test_parameter_becomes_list(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.testParameter = None
            option._cleanupOptions()
            self.assertEqual(conf.testParameter, [])

    def test_ignore_code_wildcard(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.ignoreCode = IGNORE_CODE_WILDCARD
            option._cleanupOptions()
            self.assertIn(404, conf.ignoreCode)
            self.assertIn(0, conf.ignoreCode)

    def test_ignore_code_list(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.ignoreCode = "401,403"
            option._cleanupOptions()
            self.assertEqual(conf.ignoreCode, [401, 403])

    def test_ignore_code_invalid_raises(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.ignoreCode = "abc"
            self.assertRaises(SqlmapSyntaxException, option._cleanupOptions)

    def test_abort_code_list(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.abortCode = "500,502"
            option._cleanupOptions()
            self.assertEqual(conf.abortCode, [500, 502])

    def test_param_filter_uppercased_and_split(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.paramFilter = "get,post"
            option._cleanupOptions()
            self.assertEqual(conf.paramFilter, ["GET", "POST"])

    def test_skip_split(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.skip = "a, b ,c"
            option._cleanupOptions()
            self.assertEqual(conf.skip, ["a", "b", "c"])

    def test_url_scheme_prepended(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.url = "example.com/page?id=1"
            option._cleanupOptions()
            self.assertTrue(conf.url.startswith("http://"), msg=conf.url)

    def test_url_credentials(self):
        with _preserve(conf, "authType", "authCred", "authFile", *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            for authCred, authFile, expected in ((None, None, "user:p@ss"), ("a:b", None, "a:b"), (None, "key.pem", None)):    # Note: explicit options have precedence
                self._base()
                conf.authType, conf.authCred, conf.authFile = None, authCred, authFile
                conf.url = "http://user:p%40ss@h/?id=1"
                option._cleanupOptions()
                self.assertEqual((conf.url, conf.authCred), ("http://h/?id=1", expected))

    def test_unusable_encoding(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            for encoding in ("foobar", "hex", "rot_13", "zlib"):
                self._base()
                conf.encoding = encoding
                self.assertRaises(SqlmapValueException, option._cleanupOptions)
                self.assertIsNone(conf.encoding)    # Note: used while reporting the error itself

    def test_url_quotes_and_scheme(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            for url, expected in (("'http://h/?id=1'", "http://h/?id=1"), ("'http://h/?id=1", "http://h/?id=1"), ('"h/?id=1"', "http://h/?id=1"), ("http://h/?id='1'", "http://h/?id='1'"), (" http://h/?id=1 ", "http://h/?id=1"), ("//h/?id=1", "http://h/?id=1")):
                self._base()
                conf.url = url
                option._cleanupOptions()
                self.assertEqual(conf.url, expected)
            for url in ("ftp://h/?id=1", "http:/h/?id=1", "htp://h/?id=1"):
                self._base()
                conf.url = url
                self.assertRaises(SqlmapSyntaxException, option._cleanupOptions)

    def test_url_credentials_extracted_to_basic_auth(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"), \
                _preserve(conf, "authType", "authCred"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.authType = None
            conf.authCred = None
            conf.url = "http://user:pass@example.com/page?id=1"
            option._cleanupOptions()
            self.assertNotIn("user:pass@", conf.url)
            self.assertEqual(conf.authCred, "user:pass")

    def test_url_credentials_special(self):
        for url, authType, authCred, expected in (
            ("http://user:p%40s+s@example.com/?id=1", None, None, (AUTH_TYPE.BASIC, "user:p@s+s")),
            ("http://john@corp.com:pass@example.com/?id=1", None, None, (AUTH_TYPE.BASIC, "john@corp.com:pass")),
            ("http://user:pass@example.com/?id=1", "Digest", None, ("Digest", "user:pass")),
            ("http://user:pass@example.com/?id=1", "Basic", "foo:bar", ("Basic", "foo:bar")),
        ):
            with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"), \
                    _preserve(conf, "authType", "authCred", "authFile"):
                kb.explicitSettings = set()
                kb.randomPool = {}
                self._base()
                conf.url, conf.authType, conf.authCred, conf.authFile = url, authType, authCred, None
                option._cleanupOptions()
                self.assertEqual(conf.url, "http://example.com/?id=1")
                self.assertEqual((conf.authType, conf.authCred), expected)

    def test_random_pool_from_rparam(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.rParam = "id=1,2,3"
            option._cleanupOptions()
            self.assertEqual(conf.rParam, ["id"])
            self.assertEqual(kb.randomPool["id"], ["1", "2", "3"])

    def test_pasted_header_names(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"), \
                _preserve(conf, "referer", "host"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.cookie, conf.agent, conf.referer, conf.host = "Cookie: a=1; b=2", "user-agent: foo", "Referer: http://h/", "h:80"
            option._cleanupOptions()
            self.assertEqual((conf.cookie, conf.agent, conf.referer, conf.host), ("a=1; b=2", "foo", "http://h/", "h:80"))

    def test_code_cast_to_int(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.code = "200"
            option._cleanupOptions()
            self.assertEqual(conf.code, 200)

    def test_dump_format_uppercased(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.dumpFormat = "csv"
            option._cleanupOptions()
            self.assertEqual(conf.dumpFormat, "CSV")

    def test_uvalues_sets_ucols(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.uValues = "NULL,1,2"
            option._cleanupOptions()
            self.assertEqual(conf.uCols, "3-3")

    def test_multiple_targets_flag(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.crawlDepth = 2
            option._cleanupOptions()
            self.assertTrue(conf.multipleTargets)

    def test_proxy_disables_precon(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"), \
                _preserve(conf, "disablePrecon"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.disablePrecon = False
            conf.proxy = "http://127.0.0.1:8080"
            option._cleanupOptions()
            self.assertTrue(conf.disablePrecon)

    def test_restored_for_next_target(self):
        from lib.core.data import mergedOptions
        from lib.core.settings import RESTORE_MERGED_OPTIONS
        from lib.core.target import _restoreMergedOptions
        with _preserve(conf, *(set(self._KEYS) | set(RESTORE_MERGED_OPTIONS))), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"), _preserve(mergedOptions, *RESTORE_MERGED_OPTIONS):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            conf.code = conf.string = None
            conf.notString = "not\\tfound"
            option._cleanupOptions()
            conf.code, conf.string, conf.notString = 200, "luther", "error"     # e.g. automatically chosen for the previous target
            _restoreMergedOptions()
            self.assertEqual((conf.code, conf.string, conf.notString), (None, None, "not\tfound"))


class TestBasicOptionValidation(_BackendGuard):
    """_basicOptionValidation reads a wide swathe of conf; set up a benign baseline
    and flip one offending pair per test."""

    _KEYS = (
        "limitStart", "limitStop", "level", "risk", "firstChar", "lastChar",
        "textOnly", "nullConnection", "uValues", "uChar", "base64Parameter",
        "tamper", "eta", "verbose", "direct", "url", "dbms", "tor", "proxy",
        "ignoreProxy", "regexp", "timeSec", "torPort", "torType", "dumpFormat",
        "technique", "threads", "optimize", "csrfToken",
        "csrfUrl", "string", "notString", "noCast", "hexConvert",
    )

    def _base(self):
        for key in self._KEYS:
            conf[key] = None
        conf.textOnly = False
        conf.nullConnection = False
        conf.eta = False
        conf.direct = False
        conf.tor = False
        conf.ignoreProxy = False
        conf.optimize = False
        conf.noCast = False
        conf.hexConvert = False
        conf.verbose = 1
        conf.timeSec = 5
        conf.torPort = None
        conf.torType = "SOCKS5"
        conf.dumpFormat = "CSV"
        conf.technique = [1, 2, 6, 4, 5]
        conf.threads = 1

    def test_clean_baseline_passes(self):
        with _preserve(conf, *self._KEYS):
            self._base()
            option._basicOptionValidation()  # must not raise

    def test_one_non_sql_technique_at_a_time(self):
        """Every pair must be refused, and refused BY NAME - assertRaises alone would be satisfied by
        any unrelated validation error, which is how a missing entry hid here in the first place."""

        with _preserve(conf, *(self._KEYS + NONSQL_TECHNIQUES)):
            for name in NONSQL_TECHNIQUES:
                for other in NONSQL_TECHNIQUES:
                    if other == name:
                        continue
                    self._base()
                    for _ in NONSQL_TECHNIQUES:
                        conf[_] = False
                    conf[name] = conf[other] = True
                    try:
                        option._basicOptionValidation()
                    except SqlmapSyntaxException as ex:
                        message = str(ex)
                        self.assertIn("--%s" % name, message)
                        self.assertIn("--%s" % other, message)
                    else:
                        self.fail("'--%s --%s' was accepted" % (name, other))

    def test_single_non_sql_technique_passes(self):
        with _preserve(conf, *(self._KEYS + NONSQL_TECHNIQUES)):
            for name in NONSQL_TECHNIQUES:
                self._base()
                for _ in NONSQL_TECHNIQUES:
                    conf[_] = False
                conf[name] = True
                option._basicOptionValidation()  # must not raise

    def test_bad_level_raises(self):
        with _preserve(conf, *self._KEYS):
            self._base()
            conf.level = 99
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_bad_values_raise(self):
        """e.g. 'HTTPS' for Tor was silently ending as SOCKS4 (i.e. DNS leak)"""
        keys = self._KEYS + ("search", "db", "tbl", "col", "uCols", "retries", "timeout")
        for key, value, valid in (("torType", "HTTPS", "HTTP"), ("search", True, None), ("uCols", "a-b", "1-10"), ("uCols", "1-2-3", "5"), ("retries", -1, 0), ("timeout", -1, 30)):
            with _preserve(conf, *keys):
                self._base()
                conf[key] = valid
                option._basicOptionValidation()  # must not raise
                conf[key] = value
                self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_bad_numeric_values_raise(self):
        keys = self._KEYS + ("code", "jitter", "googlePage", "proxyFreq", "safeFreq")
        for key, value, valid in (("code", 1000, 999), ("code", -1, 200), ("jitter", -1, 0),
                                  ("googlePage", 0, 1), ("proxyFreq", -1, 0), ("safeFreq", -1, 0),
                                  ("verbose", 99, 1), ("verbose", -1, 1)):
            with _preserve(conf, *keys):
                self._base()
                conf[key] = valid
                option._basicOptionValidation()  # must not raise
                conf[key] = value
                self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_bad_risk_raises(self):
        with _preserve(conf, *self._KEYS):
            self._base()
            conf.risk = 9
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_textonly_nullconnection_incompatible(self):
        with _preserve(conf, *self._KEYS):
            self._base()
            conf.textOnly = True
            conf.nullConnection = True
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_direct_url_incompatible(self):
        with _preserve(conf, *self._KEYS):
            self._base()
            conf.direct = "mysql://u:p@h/db"
            conf.url = "http://x/?id=1"
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_empty_technique_raises(self):
        with _preserve(conf, *self._KEYS):
            self._base()
            conf.technique = []
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_bad_regexp_raises(self):
        with _preserve(conf, *self._KEYS):
            self._base()
            conf.regexp = "("
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_bad_dump_format_raises(self):
        with _preserve(conf, *self._KEYS):
            self._base()
            conf.dumpFormat = "BOGUS"
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_bad_tor_port_raises(self):
        with _preserve(conf, *self._KEYS):
            self._base()
            conf.torPort = 70000
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_uvalues_uchar_incompatible(self):
        with _preserve(conf, *self._KEYS):
            self._base()
            conf.uValues = "NULL,1"
            conf.uChar = "NULL"
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_tor_ignoreproxy_incompatible(self):
        with _preserve(conf, *self._KEYS):
            self._base()
            conf.tor = True
            conf.ignoreProxy = True
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)


class TestSetTamperingFunctions(_ImportSandboxMixin, unittest.TestCase):
    """_setTamperingFunctions imports the named tamper modules and appends their
    tamper() callables to kb.tamperFunctions."""

    def test_none_noop(self):
        with _preserve(conf, "tamper"), _preserve(kb, "tamperFunctions"):
            kb.tamperFunctions = []
            conf.tamper = None
            option._setTamperingFunctions()
            self.assertEqual(kb.tamperFunctions, [])

    def test_loads_named_scripts(self):
        # 'between' (HIGHEST) before 'space2comment' (LOW) keeps priorities
        # non-increasing, so the interactive "mixed order" prompt is not triggered.
        with _preserve(conf, "tamper"), _preserve(kb, "tamperFunctions"):
            kb.tamperFunctions = []
            conf.tamper = "between,space2comment"
            option._setTamperingFunctions()
            self.assertEqual(len(kb.tamperFunctions), 2)
            names = sorted(f.__name__ for f in kb.tamperFunctions)
            self.assertEqual(names, ["between", "space2comment"])
            # each loaded entry is a callable tamper function
            self.assertTrue(all(callable(f) for f in kb.tamperFunctions))

    def test_mixed_order_auto_resolved_in_batch(self):
        # 'space2comment' (LOW) before 'between' (HIGHEST) trips the priority
        # mixup; in batch mode readInput uses the 'Y' default and auto-resolves,
        # sorting kb.tamperFunctions by priority (descending).
        with _preserve(conf, "tamper", "batch"), _preserve(kb, "tamperFunctions"):
            kb.tamperFunctions = []
            conf.batch = True
            conf.tamper = "space2comment,between"
            option._setTamperingFunctions()
            self.assertEqual(len(kb.tamperFunctions), 2)
            # after auto-resolve, 'between' (HIGHEST) comes first
            self.assertEqual(kb.tamperFunctions[0].__name__, "between")

    def test_missing_script_raises(self):
        with _preserve(conf, "tamper"), _preserve(kb, "tamperFunctions"):
            kb.tamperFunctions = []
            conf.tamper = "definitely_not_a_tamper_script_xyz"
            self.assertRaises(SqlmapFilePathException, option._setTamperingFunctions)

    def test_tamper_warning_covers_all_nonsql_techniques(self):
        with _preserve(conf, "tamper", *NONSQL_TECHNIQUES), _preserve(kb, "tamperFunctions"):
            kb.tamperFunctions = []
            for engine in NONSQL_TECHNIQUES:
                conf[engine] = engine == "jwt"
            conf.tamper = "space2comment"
            warnings = []
            saved = option.logger.warning
            option.logger.warning = lambda message, *args: warnings.append(message % args if args else message)
            try:
                option._setTamperingFunctions()
            finally:
                option.logger.warning = saved
            self.assertTrue(any("'--jwt'" in _ for _ in warnings), warnings)


class TestSetPreprocessFunctions(_ImportSandboxMixin, unittest.TestCase):
    """_setPreprocessFunctions imports a preprocess(req) script and appends it to
    kb.preprocessFunctions (after a successful test-run against a dummy Request)."""

    @classmethod
    def setUpClass(cls):
        super(TestSetPreprocessFunctions, cls).setUpClass()
        if not os.path.isdir(_SCRATCH):
            os.makedirs(_SCRATCH)
        # an empty __init__.py is required next to the script
        with open(os.path.join(_SCRATCH, "__init__.py"), "w") as f:
            f.write("")
        cls.script = os.path.join(_SCRATCH, "pre_ok.py")
        with open(cls.script, "w") as f:
            f.write("#!/usr/bin/env\n\ndef preprocess(req):\n    pass\n")
        cls.bad = os.path.join(_SCRATCH, "pre_no_func.py")
        with open(cls.bad, "w") as f:
            f.write("#!/usr/bin/env\n\ndef notpreprocess(req):\n    pass\n")

    def test_none_noop(self):
        with _preserve(conf, "preprocess"), _preserve(kb, "preprocessFunctions"):
            kb.preprocessFunctions = []
            conf.preprocess = None
            option._setPreprocessFunctions()
            self.assertEqual(kb.preprocessFunctions, [])

    def test_loads_script(self):
        with _preserve(conf, "preprocess", "debug"), _preserve(kb, "preprocessFunctions"):
            kb.preprocessFunctions = []
            conf.debug = False
            conf.preprocess = self.script
            option._setPreprocessFunctions()
            self.assertEqual(len(kb.preprocessFunctions), 1)
            self.assertTrue(callable(kb.preprocessFunctions[0]))

    def test_missing_function_raises(self):
        with _preserve(conf, "preprocess", "debug"), _preserve(kb, "preprocessFunctions"):
            kb.preprocessFunctions = []
            conf.debug = False
            conf.preprocess = self.bad
            self.assertRaises(SqlmapGenericException, option._setPreprocessFunctions)

    def test_missing_file_raises(self):
        with _preserve(conf, "preprocess", "debug"), _preserve(kb, "preprocessFunctions"):
            kb.preprocessFunctions = []
            conf.debug = False
            conf.preprocess = os.path.join(_SCRATCH, "nope.py")
            self.assertRaises(SqlmapFilePathException, option._setPreprocessFunctions)


class TestSetPostprocessFunctions(_ImportSandboxMixin, unittest.TestCase):
    """_setPostprocessFunctions imports a postprocess(page, headers, code) script
    that must return a (page, headers, code) tuple."""

    @classmethod
    def setUpClass(cls):
        super(TestSetPostprocessFunctions, cls).setUpClass()
        if not os.path.isdir(_SCRATCH):
            os.makedirs(_SCRATCH)
        with open(os.path.join(_SCRATCH, "__init__.py"), "w") as f:
            f.write("")
        cls.script = os.path.join(_SCRATCH, "post_ok.py")
        with open(cls.script, "w") as f:
            f.write("#!/usr/bin/env\n\ndef postprocess(page, headers=None, code=None):\n    return page, headers, code\n")
        cls.bad = os.path.join(_SCRATCH, "post_no_func.py")
        with open(cls.bad, "w") as f:
            f.write("#!/usr/bin/env\n\ndef other(page, headers=None, code=None):\n    return page, headers, code\n")

    def test_none_noop(self):
        with _preserve(conf, "postprocess"), _preserve(kb, "postprocessFunctions"):
            kb.postprocessFunctions = []
            conf.postprocess = None
            option._setPostprocessFunctions()
            self.assertEqual(kb.postprocessFunctions, [])

    def test_loads_script(self):
        with _preserve(conf, "postprocess"), _preserve(kb, "postprocessFunctions"):
            kb.postprocessFunctions = []
            conf.postprocess = self.script
            option._setPostprocessFunctions()
            self.assertEqual(len(kb.postprocessFunctions), 1)
            self.assertTrue(callable(kb.postprocessFunctions[0]))

    def test_missing_function_raises(self):
        with _preserve(conf, "postprocess"), _preserve(kb, "postprocessFunctions"):
            kb.postprocessFunctions = []
            conf.postprocess = self.bad
            self.assertRaises(SqlmapGenericException, option._setPostprocessFunctions)


class TestSetSafeVisit(unittest.TestCase):
    """_setSafeVisit parses a raw HTTP request file into kb.safeReq, or normalizes
    a bare safeUrl, and enforces safeFreq > 0."""

    @classmethod
    def setUpClass(cls):
        if not os.path.isdir(_SCRATCH):
            os.makedirs(_SCRATCH)
        cls.reqfile = os.path.join(_SCRATCH, "safe_req.txt")
        with open(cls.reqfile, "w") as f:
            f.write("GET /safe?ping=1 HTTP/1.1\nHost: victim.example\nUser-Agent: t\n\n")
        cls.badfile = os.path.join(_SCRATCH, "safe_req_bad.txt")
        with open(cls.badfile, "w") as f:
            f.write("this is not a valid request line\n")

    def _keys(self):
        return ("safeUrl", "safeReqFile", "safeFreq", "safePost")

    def test_noop_when_unset(self):
        with _preserve(conf, *self._keys()):
            conf.safeUrl = None
            conf.safeReqFile = None
            conf.safeFreq = 0
            option._setSafeVisit()  # must not raise

    def test_safe_url_scheme_prepended(self):
        with _preserve(conf, *self._keys()):
            conf.safeUrl = "victim.example/keepalive"
            conf.safeReqFile = None
            conf.safeFreq = 5
            option._setSafeVisit()
            self.assertTrue(conf.safeUrl.startswith("http://"), msg=conf.safeUrl)

    def test_safe_url_requires_positive_freq(self):
        with _preserve(conf, *self._keys()):
            conf.safeUrl = "http://victim.example/k"
            conf.safeReqFile = None
            conf.safeFreq = 0
            self.assertRaises(SqlmapSyntaxException, option._setSafeVisit)

    def test_safe_req_file_parsed(self):
        with _preserve(conf, *self._keys()), _preserve(kb, "safeReq"):
            conf.safeUrl = None
            conf.safePost = None
            conf.safeReqFile = self.reqfile
            conf.safeFreq = 3
            option._setSafeVisit()
            self.assertEqual(kb.safeReq.method, "GET")
            self.assertIn("victim.example", kb.safeReq.url)
            self.assertEqual(kb.safeReq.headers.get("User-Agent"), "t")

    def test_safe_req_file_invalid_format_raises(self):
        with _preserve(conf, *self._keys()), _preserve(kb, "safeReq"):
            conf.safeUrl = None
            conf.safePost = None
            conf.safeReqFile = self.badfile
            conf.safeFreq = 3
            self.assertRaises(SqlmapSyntaxException, option._setSafeVisit)


class TestCleanupOptionsExtra(unittest.TestCase):
    """Additional _cleanupOptions normalization branches not covered by
    TestCleanupOptions."""

    _KEYS = (
        "encoding", "eta", "testParameter", "ignoreCode", "abortCode",
        "paramFilter", "base64Parameter", "agent", "user", "rParam",
        "paramDel", "skip", "cookie", "delay", "url", "fileRead",
        "fileWrite", "fileDest", "msfPath", "tmpPath", "googleDork",
        "logFile", "bulkFile", "forms", "crawlDepth", "stdinPipe",
        "multipleTargets", "optimize", "os", "forceDbms", "dbms",
        "uValues", "uCols", "testFilter", "csrfToken", "testSkip",
        "tor", "timeSec", "retries", "code", "csvDel", "torPort",
        "torType", "outputDir", "string", "getAll", "noCast",
        "dumpFormat", "col", "exclude", "binaryFields", "proxy",
        "proxyFile", "dummy", "batch", "scope",
    )

    def _base(self):
        for key in self._KEYS:
            conf[key] = None
        conf.eta = False
        conf.optimize = False
        conf.tor = False
        conf.getAll = False
        conf.noCast = False
        conf.dummy = False
        conf.batch = False
        conf.timeSec = 5
        conf.retries = 3
        conf.multipleTargets = False

    @contextlib.contextmanager
    def _ctx(self):
        with _preserve(conf, *self._KEYS), _preserve(kb, "explicitSettings", "randomPool", "dbmsFilter", "adjustTimeDelay"):
            kb.explicitSettings = set()
            kb.randomPool = {}
            self._base()
            yield

    def test_delay_cast_to_float(self):
        with self._ctx():
            conf.delay = "2"
            option._cleanupOptions()
            self.assertEqual(conf.delay, 2.0)
            self.assertIsInstance(conf.delay, float)

    def test_csv_del_escape_decoded(self):
        with self._ctx():
            conf.csvDel = "\\t"
            option._cleanupOptions()
            self.assertEqual(conf.csvDel, "\t")

    def test_param_del_escape_decoded(self):
        with self._ctx():
            conf.paramDel = "\\n"
            option._cleanupOptions()
            self.assertEqual(conf.paramDel, "\n")

    def test_col_whitespace_normalized(self):
        with self._ctx():
            conf.col = "id , name ,  pass"
            option._cleanupOptions()
            self.assertEqual(conf.col, "id,name,pass")

    def test_binary_fields_split(self):
        with self._ctx():
            conf.binaryFields = "data, blob"
            option._cleanupOptions()
            self.assertEqual(conf.binaryFields, ["data", "blob"])

    def test_tor_type_uppercased(self):
        with self._ctx():
            conf.torType = "socks5"
            option._cleanupOptions()
            self.assertEqual(conf.torType, "SOCKS5")

    def test_abort_code_empty_becomes_list(self):
        with self._ctx():
            conf.abortCode = None
            option._cleanupOptions()
            self.assertEqual(conf.abortCode, [])

    def test_abort_code_invalid_raises(self):
        with self._ctx():
            conf.abortCode = "notanumber"
            self.assertRaises(SqlmapSyntaxException, option._cleanupOptions)

    def test_dummy_forces_batch(self):
        with self._ctx():
            conf.dummy = True
            option._cleanupOptions()
            self.assertTrue(conf.batch)

    def test_string_escape_decoded(self):
        with self._ctx():
            conf.string = "a\\tb"
            option._cleanupOptions()
            self.assertEqual(conf.string, "a\tb")

    def test_retries_clamped(self):
        with self._ctx():
            conf.retries = 9999
            option._cleanupOptions()
            # clamped to exactly MAX_CONNECT_RETRIES, not merely "less than 9999"
            self.assertEqual(conf.retries, MAX_CONNECT_RETRIES)

    def test_unknown_encoding_raises(self):
        with self._ctx():
            for encoding in ("definitely-not-an-encoding", u"\xe4"):
                conf.encoding = encoding
                self.assertRaises(SqlmapValueException, option._cleanupOptions)

    def test_user_spaces_around_commas_normalized(self):
        with self._ctx():
            # only whitespace *around* the list separators collapses; a space
            # inside a single name is kept (e.g. 'NT AUTHORITY\\SYSTEM')
            conf.user = "  NT AUTHORITY\\SYSTEM , low  "
            option._cleanupOptions()
            self.assertEqual(conf.user, "NT AUTHORITY\\SYSTEM,low")


class TestBasicOptionValidationExtra(unittest.TestCase):
    """Additional illegal option combinations / validation branches in
    _basicOptionValidation not covered by TestBasicOptionValidation."""

    _KEYS = (
        "limitStart", "limitStop", "level", "risk", "firstChar", "lastChar",
        "textOnly", "nullConnection", "uValues", "uChar", "base64Parameter",
        "tamper", "eta", "verbose", "direct", "url", "dbms", "tor", "proxy",
        "ignoreProxy", "regexp", "timeSec", "torPort", "torType", "dumpFormat",
        "technique", "threads", "optimize", "csrfToken",
        "csrfUrl", "csrfMethod", "csrfData", "string", "notString", "noCast",
        "hexConvert", "titles", "dumpTable", "search", "dumpAll", "data",
        "requestFile", "forms", "googleDork", "bulkFile", "chunked",
        "cookieDel", "dbmsCred", "mobile", "agent", "crawlExclude",
        "crawlDepth", "safePost", "safeUrl", "safeReqFile", "safeFreq",
        "proxyFile", "proxyFreq", "checkTor", "alert", "secondUrl",
        "secondReq", "http2", "osPwn",
    )

    def _base(self):
        for key in self._KEYS:
            conf[key] = None
        conf.textOnly = False
        conf.nullConnection = False
        conf.eta = False
        conf.direct = False
        conf.tor = False
        conf.ignoreProxy = False
        conf.optimize = False
        conf.noCast = False
        conf.hexConvert = False
        conf.titles = False
        conf.mobile = False
        conf.chunked = False
        conf.checkTor = False
        conf.http2 = False
        conf.osPwn = False
        conf.verbose = 1
        conf.timeSec = 5
        conf.torPort = None
        conf.torType = "SOCKS5"
        conf.dumpFormat = "CSV"
        conf.technique = [1, 2, 6, 4, 5]
        conf.threads = 1

    @contextlib.contextmanager
    def _ctx(self):
        with _preserve(conf, *self._KEYS):
            self._base()
            yield

    def test_multi_character_delimiters(self):
        # e.g. '--param-del="\\r\\n"' or '--csv-del="||"'
        with self._ctx(), _preserve(conf, "paramDel", "csvDel"):
            conf.paramDel, conf.csvDel = "\r\n", "||"
            option._basicOptionValidation()

            conf.csvDel = ""
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_values(self):
        for name, valid, invalid in (
            ("limitStart", (None, 1), (0, -1, "1")),
            ("limitStop", (None, 1), (0, -1, "1")),
            ("firstChar", (None, 1), (0, -1, "1")),
            ("lastChar", (None, 1), (0, -1, "1")),
            ("delay", (None, 0, 0.5), (-1, float("nan"), float("inf"), 10 ** 9)),
            ("timeLimit", (None, 0, 60), (-1, float("nan"), float("inf"), 10 ** 9)),
            ("csrfRetries", (None, 0, 1), (-1,)),
            ("crawlDepth", (None, 0, 1), (-1,)),
        ):
            with self._ctx(), _preserve(conf, name):
                for conf[name] in valid:
                    option._basicOptionValidation()
                for conf[name] in invalid:
                    self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_incompatible_pairs(self):
        for first, second in (("smart", "skipHeuristics"), ("http2", "chunked")):
            with self._ctx(), _preserve(conf, first, second):
                conf.data = "id=1"
                for conf[first], conf[second] in ((True, False), (False, True)):
                    option._basicOptionValidation()
                conf[first] = conf[second] = True
                self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_browser(self):
        original = option.findBrowser
        with self._ctx(), _preserve(conf, "browser"), _preserve(kb, "browserPath"):
            try:
                conf.browser, kb.browserPath = True, None
                option.findBrowser = lambda: "/usr/bin/chromium"
                option._basicOptionValidation()
                self.assertEqual(kb.browserPath, "/usr/bin/chromium")

                option.findBrowser = lambda: None
                self.assertRaises(SqlmapMissingDependence, option._basicOptionValidation)
                conf.browser = False
                option._basicOptionValidation()
            finally:
                option.findBrowser = original

    def test_bad_limit_start_raises(self):
        with self._ctx():
            conf.limitStart = -1
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_bad_limit_stop_raises(self):
        with self._ctx():
            conf.limitStop = 0
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_first_char_gt_last_char_raises(self):
        with self._ctx():
            conf.firstChar = 5
            conf.lastChar = 2
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_base64_tamper_incompatible(self):
        with self._ctx():
            conf.base64Parameter = "id"
            conf.tamper = "space2comment"
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_direct_dbms_incompatible(self):
        with self._ctx():
            conf.direct = "mysql://u:p@h/db"
            conf.dbms = "MySQL"
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_titles_nullconnection_incompatible(self):
        with self._ctx():
            conf.titles = True
            conf.nullConnection = True
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_dump_search_incompatible(self):
        with self._ctx():
            conf.dumpTable = True
            conf.search = True
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_string_notstring_incompatible(self):
        with self._ctx():
            conf.string = "ok"
            conf.notString = "bad"
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_chunked_requires_post(self):
        with self._ctx():
            conf.chunked = True
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_cookie_del_single_char(self):
        with self._ctx():
            conf.cookieDel = ";;"
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_dbms_cred_format(self):
        with self._ctx():
            conf.dbmsCred = "rootnopassword"
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_mobile_agent_incompatible(self):
        with self._ctx():
            conf.mobile = True
            conf.agent = "UA/1.0"
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_proxy_ignoreproxy_incompatible(self):
        with self._ctx():
            conf.proxy = "http://127.0.0.1:8080"
            conf.ignoreProxy = True
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_csrf_url_requires_token(self):
        with self._ctx():
            conf.csrfUrl = "http://x/token"
            conf.csrfToken = None
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_csrf_token_threads_incompatible(self):
        with self._ctx():
            conf.csrfToken = "tok"
            conf.threads = 4
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_time_sec_must_be_positive(self):
        with self._ctx():
            conf.timeSec = 0
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_forms_requires_target(self):
        with self._ctx():
            conf.forms = True
            conf.url = None
            conf.googleDork = None
            conf.bulkFile = None
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_safe_post_requires_safe_url(self):
        with self._ctx():
            conf.safePost = "x=1"
            conf.safeUrl = None
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_proxy_freq_requires_proxy_file(self):
        with self._ctx():
            conf.proxyFreq = 5
            conf.proxyFile = None
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_check_tor_requires_tor_or_proxy(self):
        with self._ctx():
            conf.checkTor = True
            conf.tor = False
            conf.proxy = None
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_second_url_req_incompatible(self):
        with self._ctx():
            conf.secondUrl = "http://x/2"
            conf.secondReq = "/path/req.txt"
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)

    def test_alert_unsafe_requires_env(self):
        # _basicOptionValidation raises SqlmapSystemException for --alert without env
        with self._ctx():
            saved = os.environ.pop("SQLMAP_UNSAFE_ALERT", None)
            try:
                conf.alert = "echo hi"
                self.assertRaises(SqlmapSystemException, option._basicOptionValidation)
            finally:
                if saved is not None:
                    os.environ["SQLMAP_UNSAFE_ALERT"] = saved


class TestNormalizeOptionsExtra(unittest.TestCase):
    """_normalizeOptions coerces values by option type. TestNormalizeOptions covers
    INTEGER; here cover FLOAT and BOOLEAN coercion (STRING is left untouched)."""

    def test_float_coercion(self):
        # 'delay' is a FLOAT option; a string value is coerced to float
        opts = {"delay": "2.5"}
        option._normalizeOptions(opts)
        self.assertEqual(opts["delay"], 2.5)

    def test_bad_float_becomes_zero(self):
        opts = {"delay": "notafloat"}
        option._normalizeOptions(opts)
        self.assertEqual(opts["delay"], 0.0)

    def test_boolean_coercion(self):
        # 'forms' is a BOOLEAN option; a truthy non-empty value -> True
        opts = {"forms": 1}
        option._normalizeOptions(opts)
        self.assertIs(opts["forms"], True)

    def test_boolean_empty_false(self):
        opts = {"forms": ""}
        option._normalizeOptions(opts)
        self.assertIs(opts["forms"], False)


class TestSetVerbosityExtra(unittest.TestCase):
    """setVerbosity branches not covered by TestSetVerbosity."""

    def test_eta_clamps_verbose(self):
        saved_level = logger.level
        try:
            with _preserve(conf, "verbose", "eta"):
                conf.verbose = 5
                conf.eta = True
                option.setVerbosity()
                # with eta on and verbose > 2, verbose is clamped to 2 (DEBUG)
                self.assertEqual(conf.verbose, 2)
                self.assertEqual(logger.level, logging.DEBUG)
        finally:
            logger.setLevel(saved_level)

    def test_string_verbose_coerced_to_int(self):
        saved_level = logger.level
        try:
            with _preserve(conf, "verbose", "eta"):
                conf.verbose = "1"
                conf.eta = False
                option.setVerbosity()
                self.assertEqual(conf.verbose, 1)
                self.assertEqual(logger.level, logging.INFO)
        finally:
            logger.setLevel(saved_level)


class TestOptionSetPrefixSuffix(unittest.TestCase):
    """_setPrefixSuffix boundary construction (pure conf-mutation, no I/O)."""

    def setUp(self):
        self._saved = {k: conf.get(k) for k in ("prefix", "suffix", "boundaries")}

    def tearDown(self):
        for k, v in self._saved.items():
            conf[k] = v

    def _run(self, prefix, suffix):
        from lib.core.option import _setPrefixSuffix
        conf.prefix = prefix
        conf.suffix = suffix
        conf.boundaries = None
        _setPrefixSuffix()
        return conf.boundaries

    def test_none_no_boundary(self):
        # when either prefix or suffix is None, no boundary is created
        self.assertIsNone(self._run(None, None))

    def test_single_quote_ptype(self):
        boundaries = self._run("' AND ", "'")
        self.assertEqual(len(boundaries), 1)
        b = boundaries[0]
        self.assertEqual(b.prefix, "' AND ")
        self.assertEqual(b.suffix, "'")
        self.assertEqual(b.ptype, 2)         # single-quote, no LIKE
        self.assertEqual(b.level, 1)
        self.assertEqual(b.clause, [0])

    def test_double_quote_ptype(self):
        boundaries = self._run('" AND ', '"')
        self.assertEqual(boundaries[0].ptype, 4)   # double-quote, no LIKE

    def test_numeric_ptype(self):
        boundaries = self._run(" AND ", "")
        self.assertEqual(boundaries[0].ptype, 1)   # no quoting

    def test_like_single_quote_ptype(self):
        boundaries = self._run("' AND ", "' like '%")
        self.assertEqual(boundaries[0].ptype, 3)   # LIKE with single quote


class TestOptionSetWriteFile(unittest.TestCase):

    def setUp(self):
        self._saved = (conf.fileWrite, conf.fileDest, conf.get("fileWriteType"))

    def tearDown(self):
        conf.fileWrite, conf.fileDest, conf.fileWriteType = self._saved

    def test_noop_when_no_filewrite(self):
        conf.fileWrite = None
        self.assertIsNone(option._setWriteFile())

    def test_raises_on_missing_local_file(self):
        conf.fileWrite = "/no/such/local_file_xyz"
        conf.fileDest = "/var/www/x"
        with self.assertRaises(SqlmapFilePathException):
            option._setWriteFile()

    def test_raises_on_missing_dest(self):
        fd, path = tempfile.mkstemp()
        os.close(fd)
        try:
            conf.fileWrite = path
            conf.fileDest = None
            with self.assertRaises(SqlmapMissingMandatoryOptionException):
                option._setWriteFile()
        finally:
            os.unlink(path)

    def test_sets_file_write_type(self):
        fd, path = tempfile.mkstemp()
        os.close(fd)
        try:
            conf.fileWrite = path
            conf.fileDest = "/var/www/x"
            option._setWriteFile()
            self.assertIn(conf.fileWriteType, ("text", "binary"))
        finally:
            os.unlink(path)


class TestOptionSetHTTPTimeout(unittest.TestCase):

    def setUp(self):
        self._savedTimeout = conf.timeout
        self._savedSocket = socket.getdefaulttimeout()

    def tearDown(self):
        conf.timeout = self._savedTimeout
        socket.setdefaulttimeout(self._savedSocket)

    def test_explicit_timeout(self):
        conf.timeout = 10
        option._setHTTPTimeout()
        self.assertEqual(conf.timeout, 10.0)

    def test_below_minimum_is_clamped(self):
        conf.timeout = 1
        option._setHTTPTimeout()
        self.assertEqual(conf.timeout, 3.0)

    def test_default_when_unset(self):
        conf.timeout = None
        option._setHTTPTimeout()
        self.assertEqual(conf.timeout, 30.0)


class TestOptionSetHTTPAuthentication(unittest.TestCase):

    def setUp(self):
        self._saved = {
            "authType": conf.authType,
            "authCred": conf.authCred,
            "authFile": conf.authFile,
            "authUsername": conf.authUsername,
            "authPassword": conf.authPassword,
            "httpHeaders": list(conf.httpHeaders),
            "passwordMgr": kb.passwordMgr,
        }
        # provide a real password manager so the basic/digest branches work
        kb.passwordMgr = _urllib.request.HTTPPasswordMgrWithDefaultRealm()

    def tearDown(self):
        conf.authType = self._saved["authType"]
        conf.authCred = self._saved["authCred"]
        conf.authFile = self._saved["authFile"]
        conf.authUsername = self._saved["authUsername"]
        conf.authPassword = self._saved["authPassword"]
        conf.httpHeaders = self._saved["httpHeaders"]
        kb.passwordMgr = self._saved["passwordMgr"]

    def test_noop_when_nothing_set(self):
        conf.authType = None
        conf.authCred = None
        conf.authFile = None
        self.assertIsNone(option._setHTTPAuthentication())

    def test_basic_credentials_parsed(self):
        conf.authType = "basic"
        conf.authCred = "admin:secret"
        conf.authFile = None
        option._setHTTPAuthentication()
        self.assertEqual(conf.authUsername, "admin")
        self.assertEqual(conf.authPassword, "secret")

    def test_ntlm_credentials_parsed(self):
        conf.authType = "ntlm"
        conf.authCred = "DOMAIN\\user:pa:ss"
        conf.authFile = None
        conf.authUsername = None
        conf.authPassword = None
        # The NTLM handler is now native (lib/request/ntlm.py), so no optional
        # dependency is involved and credential parsing must succeed outright.
        option._setHTTPAuthentication()
        self.assertEqual(conf.authUsername, "DOMAIN\\user")
        self.assertEqual(conf.authPassword, "pa:ss")

    def test_ntlm_bad_format_raises(self):
        conf.authType = "ntlm"
        conf.authCred = "nobackslash:pass"
        conf.authFile = None
        with self.assertRaises(SqlmapSyntaxException):
            option._setHTTPAuthentication()

    def test_bearer_appends_authorization_header(self):
        conf.authType = "bearer"
        conf.authCred = "tok123"
        conf.authFile = None
        conf.httpHeaders = []
        option._setHTTPAuthentication()
        self.assertIn((HTTP_HEADER.AUTHORIZATION, "Bearer tok123"), conf.httpHeaders)

    def test_bearer_prefix(self):
        # e.g. copied value of the whole header
        conf.authType = "bearer"
        conf.authCred = " bearer  tok123 "
        conf.authFile = None
        conf.httpHeaders = []
        option._setHTTPAuthentication()
        self.assertEqual(conf.httpHeaders, [(HTTP_HEADER.AUTHORIZATION, "Bearer tok123")])

    def test_unsupported_type_raises(self):
        conf.authType = "wrongtype"
        conf.authCred = "a:b"
        conf.authFile = None
        with self.assertRaises(SqlmapSyntaxException):
            option._setHTTPAuthentication()

    def test_type_without_credentials_raises(self):
        conf.authType = "basic"
        conf.authCred = None
        conf.authFile = None
        with self.assertRaises(SqlmapSyntaxException):
            option._setHTTPAuthentication()

    def test_credentials_without_type_raises(self):
        conf.authType = None
        conf.authCred = "a:b"
        conf.authFile = None
        with self.assertRaises(SqlmapSyntaxException):
            option._setHTTPAuthentication()

    def test_authfile_without_type_defaults_to_pki(self):
        conf.authType = None
        conf.authCred = None
        conf.authFile = __file__  # exists, so checkFile() inside PKI branch passes
        option._setHTTPAuthentication()
        self.assertEqual(conf.authType, AUTH_TYPE.PKI)

    def test_pki_type_without_authfile_raises(self):
        conf.authType = "pki"
        conf.authCred = "x"
        conf.authFile = None
        with self.assertRaises(SqlmapSyntaxException):
            option._setHTTPAuthentication()


class TestOptionSetAuthCred(unittest.TestCase):

    def setUp(self):
        self._saved = {
            "scheme": conf.scheme,
            "hostname": conf.hostname,
            "port": conf.port,
            "authUsername": conf.authUsername,
            "authPassword": conf.authPassword,
            "passwordMgr": kb.passwordMgr,
        }

    def tearDown(self):
        conf.scheme = self._saved["scheme"]
        conf.hostname = self._saved["hostname"]
        conf.port = self._saved["port"]
        conf.authUsername = self._saved["authUsername"]
        conf.authPassword = self._saved["authPassword"]
        kb.passwordMgr = self._saved["passwordMgr"]

    def test_noop_without_password_manager(self):
        kb.passwordMgr = None
        # Must not raise when there is no password manager configured
        self.assertIsNone(option._setAuthCred())

    def test_adds_credentials_to_manager(self):
        kb.passwordMgr = _urllib.request.HTTPPasswordMgrWithDefaultRealm()
        conf.scheme = "http"
        conf.hostname = "host"
        conf.port = 80
        conf.authUsername = "u"
        conf.authPassword = "p"
        option._setAuthCred()
        self.assertEqual(
            kb.passwordMgr.find_user_password(None, "http://host:80"),
            ("u", "p"),
        )


class TestNonSqlTechniqueRegistry(unittest.TestCase):
    """NONSQL_TECHNIQUES governs three things that used to be spelled out separately: the target loop's
    branches, the '--mine-params'/'--report-json' gates, and the one-at-a-time validation. They had
    already drifted - '--jwt' was in the branches but not the validation, so '--jwt --nosql' was
    accepted and then ran NEITHER (the nosql branch wins, and conf.jwt suppresses the passive JWT
    heuristic). Anchoring the list to the branches that consume it is what makes the next engine safe."""

    def _read(self, *parts):
        with open(os.path.join(_ROOT, *parts)) as f:
            return f.read()

    def test_every_branch_is_registered(self):
        branches = set(re.findall(r"from lib\.techniques\.(\w+)\.inject import", self._read("lib", "controller", "controller.py")))
        self.assertTrue(branches)
        self.assertEqual(sorted(branches - set(NONSQL_TECHNIQUES)), [])

    def test_every_registered_technique_has_a_branch_and_a_switch(self):
        controller = self._read("lib", "controller", "controller.py")
        cmdline = self._read("lib", "parse", "cmdline.py")

        for name in NONSQL_TECHNIQUES:
            self.assertIn("from lib.techniques.%s.inject import" % name, controller, name)
            self.assertIn('dest="%s"' % name, cmdline, name)
            self.assertEqual(optDict["Techniques"].get(name), "boolean", name)


class TestSetHTTPHandlersProxyCredentials(unittest.TestCase):
    """_setHTTPHandlers(): credentials embedded in the proxy URL (dropped for HTTP(S) and left
    URL-encoded for SOCKS ever since the fix for #5875). Global state (shared proxy handler,
    installed opener, SOCKS hooks) is pinned, so nothing leaks into other modules."""

    _KEYS = ("proxy", "proxyCred", "proxyList", "hostname", "ignoreProxy", "cj", "keepAlive")

    def setUp(self):
        from _testutils import save_attrs

        self._socks, self._socksAddress, self._socksType = [], [], []
        self._saved = save_attrs(option.socks, "setdefaultproxy", "wrapmodule", "unwrapmodule")
        self._saved += save_attrs(option.proxyHandler, "proxies", "http_open", "https_open")
        self._saved += save_attrs(option._urllib.request, "install_opener")

        option.socks.setdefaultproxy = lambda *args, **kwargs: (self._socks.append((kwargs.get("username"), kwargs.get("password"))), self._socksAddress.append(args[1:3]), self._socksType.append(args[0]))
        option.socks.wrapmodule = option.socks.unwrapmodule = lambda *args: None
        option._urllib.request.install_opener = lambda *args: None

    def tearDown(self):
        from _testutils import restore_attrs

        restore_attrs(self._saved)

    def _run(self, proxy, proxyCred=None):
        with _preserve(conf, *self._KEYS), _preserve(kb, "proxies"):
            conf.proxy, conf.proxyCred, conf.proxyList = proxy, proxyCred, None
            option._setHTTPHandlers()
            return (kb.proxies or {}).get("http")

    def test_http_url_credentials(self):
        # Note: kept URL-encoded, as urllib decodes them itself when building 'Proxy-Authorization'
        self.assertEqual(self._run("http://user:p%40ss@127.0.0.1:8080"), "user:p%40ss@127.0.0.1:8080")

    def test_proxy_cred_takes_precedence(self):
        self.assertEqual(self._run("http://user:p%40ss@127.0.0.1:8080", "other:pw"), "other:pw@127.0.0.1:8080")

    def test_http_without_credentials(self):
        self.assertEqual(self._run("http://127.0.0.1:8080"), "127.0.0.1:8080")

    def test_socks_url_credentials_decoded(self):
        self._run("socks5://user:p%40ss@127.0.0.1:1080")
        self.assertEqual(self._socks, [("user", "p@ss")])

    def test_socks_type(self):
        self._run("socks4://127.0.0.1:1080")
        self._run("socks5://127.0.0.1:1080")
        self.assertEqual(self._socksType, [option.socks.PROXY_TYPE_SOCKS4, option.socks.PROXY_TYPE_SOCKS5])

    def test_ipv6_http_address(self):
        self.assertEqual(self._run("http://[::1]:8080"), "[::1]:8080")

    def test_socks5_long_and_non_ascii_values(self):
        # lengths over 127 were sent as two bytes, while non-ASCII credentials ended with an unhandled exception on Python 2
        import io

        from thirdparty.socks import socks

        class _Connection(object):
            sent = type("_", (io.BytesIO,), {"close": lambda self: None})()

            def makefile(self, mode, *args):
                if 'r' in mode:
                    return io.BytesIO(b"\x05\x02\x01\x00\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
                return self.sent

        saved = socks.socksocket.default_proxy
        try:
            socks.set_default_proxy(socks.PROXY_TYPE_SOCKS5, "127.0.0.1", 1080, username=u"k\xf6r", password="p" * 200)
            sock = socks.socksocket()
            sock.proxy = socks.socksocket.default_proxy
        finally:
            socks.socksocket.default_proxy = saved
        host = ".".join(("a" * 60,) * 3)
        connection = _Connection()
        try:
            sock._SOCKS5_request(connection, b"\x01", (host, 80))
        finally:
            sock.close()
        sent = connection.sent.getvalue()
        self.assertIn(b"\x01\x04k\xc3\xb6r\xc8" + b"p" * 200, sent)
        self.assertIn(b"\x03\xb6" + host.encode("ascii") + b"\x00\x50", sent)

    def test_ipv6_socks_address_unbracketed(self):
        self._run("socks5://[::1]:1080")
        self.assertEqual(self._socksAddress, [("::1", 1080)])

    def test_invalid_port_rejected(self):
        for port in ("0", "65536", "abc", ""):
            with self.assertRaises(SqlmapSyntaxException):
                self._run("http://127.0.0.1:%s" % port)

    def test_non_ascii_proxy_cred(self):
        self.assertEqual(self._run(u"http://127.0.0.1:8080", u"k\xf6r:p\u20ac"), "k%C3%B6r:p%E2%82%AC@127.0.0.1:8080")

        request = option._urllib.request.Request("http://www.target.com/")
        option.proxyHandler.proxy_open(request, option.proxyHandler.proxies["http"], "http")     # Note: ended with UnicodeEncodeError on Python 2
        self.assertEqual(request.get_header("Proxy-authorization"), "Basic a8O2cjpw4oKs")

    def test_socks_default_timeout(self):
        # option '--timeout' (i.e. global default timeout) was ignored, hence silent proxy (or target behind it) resulted in a hang
        from thirdparty.socks import socks

        saved = socket.getdefaulttimeout()
        socket.setdefaulttimeout(7)
        try:
            sock = socks.socksocket()
            self.assertEqual(sock.gettimeout(), 7)
            sock.close()
        finally:
            socket.setdefaulttimeout(saved)





class TestStandaloneModesIgnoreStdin(unittest.TestCase):
    """Standalone modes must not treat a non-TTY STDIN pipe as targets."""

    def test_standalone_modes_do_not_set_stdin_pipe(self):
        from lib.parse.cmdline import cmdLineParser

        for argv in (["--update"], ["--smoke-test"], ["--vuln-test"], ["--fp-test"], ["--payload-lint"], ["--api-test"], ["--wizard"], ["--dependencies"], ["--purge"], ["--list-tampers"], ["--crack=hash.txt"]):
            args = cmdLineParser(argv)
            self.assertFalse(args.stdinPipe, argv)



class TestMistypedOption(unittest.TestCase):
    def test_user_interfaces_are_started(self):
        from lib.core.exception import SqlmapSilentQuitException
        from lib.parse import cmdline
        from lib.utils import gui

        started = []
        saved, gui.runGui = (gui.runGui, cmdline._input), lambda parser, command: started.append(command)
        cmdline._input = lambda *args: ""   # Note: waiting for Enter on Windows
        try:
            for switch in ("--gui", "--gu", "-gui"):
                self.assertRaises(SqlmapSilentQuitException, cmdline.cmdLineParser, ["sqlmap.py", "-u", "http://a/?b=1&c=2", switch])
            self.assertEqual(started, ["sqlmap -u 'http://a/?b=1&c=2'"] * 3)

            _, sys.stdout = sys.stdout, six.StringIO()
            try:
                self.assertRaises(SystemExit, cmdline.cmdLineParser, ["sqlmap.py", "--gui", "-h"])
                self.assertIn("--gui", sys.stdout.getvalue())
            finally:
                sys.stdout = _
            self.assertEqual(len(started), 3)
        finally:
            gui.runGui, cmdline._input = saved

    def test_user_interfaces_are_offered(self):
        """New user has to find them in the error about a missing target and in the basic help"""
        from lib.parse import cmdline

        class _Terminal(object):
            encoding = "utf8"

            def fileno(self):
                return slave

        master, slave = os.openpty() if hasattr(os, "openpty") else (None, None)
        if master is None:
            self.skipTest("no pseudo-terminal")

        for argv in ([], ["-h"]):
            saved = sys.stdin, sys.stdout, sys.stderr, cmdline._input
            sys.stdin, sys.stdout, sys.stderr, cmdline._input = _Terminal(), six.StringIO(), six.StringIO(), lambda *args: ""
            try:
                self.assertRaises(SystemExit, cmdline.cmdLineParser, ["sqlmap.py"] + argv)
                output = sys.stdout.getvalue() + sys.stderr.getvalue()
            finally:
                sys.stdin, sys.stdout, sys.stderr, cmdline._input = saved
            for switch in ("--gui", "--tui", "--wizard", "--shell"):
                self.assertIn(switch, output, argv)
        os.close(master)
        os.close(slave)

    def test_stray_arguments_are_reported(self):
        from lib.parse.cmdline import cmdLineParser

        for argv, expected in ((["--dump", "users"], "ignoring argument 'users'"), (["-T", "--dump"], "option '-T' took '--dump'"), (["--tamper", "a", "--tamper", "b", "-v", "3", "-T", "users"], None)):
            saved, sys.stdout = (sys.stdout, kb.wizardMode), six.StringIO()
            kb.wizardMode = False
            try:
                args = cmdLineParser(["sqlmap.py", "-u", "http://a/?id=1"] + argv)
                output = sys.stdout.getvalue()
            finally:
                sys.stdout, kb.wizardMode = saved
            self.assertIn(expected, output) if expected else self.assertEqual(output, "")
        self.assertEqual(args.tamper, "a,b")

        for target in ("127.0.0.1:8080/?id=1", "localhost/?id=1", "HTTP://a/?id=1", "www.site.com/?id=1"):
            self.assertEqual(cmdLineParser(["sqlmap.py", target]).url, target)

    def test_closest_option_is_suggested(self):
        from lib.parse import cmdline

        for argv, expected in ((["-u", "http://a/?id=1", "--tabels"], "did you mean '--tables'?"), (["-u", "http://a/?id=1", "--qwxzy"], "--qwxzy\n")):
            saved, sys.stderr = (sys.stderr, cmdline._input), six.StringIO()
            cmdline._input = lambda *args: ""   # Note: waiting for Enter on Windows
            try:
                self.assertRaises(SystemExit, cmdline.cmdLineParser, ["sqlmap.py"] + argv)
                self.assertIn(expected, sys.stderr.getvalue())
            finally:
                sys.stderr, cmdline._input = saved


class TestAttachedShortOptions(unittest.TestCase):
    def test_attached_header_and_mnemonics_are_not_dropped(self):
        from lib.parse.cmdline import cmdLineParser

        args = cmdLineParser(["sqlmap.py", "-u", "http://a/?id=1", "-HX-Foo: bar", "-H", "X-Baz: qux", "-zbat"])

        self.assertIn("X-Foo: bar", args.headers)
        self.assertIn("X-Baz: qux", args.headers)
        self.assertTrue(args.batch)

    def test_value_of_previous_option(self):
        from lib.parse.cmdline import cmdLineParser

        args = cmdLineParser(["sqlmap.py", "-u", "http://a/?id=1", "--prefix", "-Hello", "--suffix", "-zbat"])

        self.assertEqual((args.prefix, args.suffix), ("-Hello", "-zbat"))
        self.assertFalse(args.headers)
        self.assertFalse(args.batch)


class TestSocketPreConnect(unittest.TestCase):
    def _start(self):
        # Note: thread has to notice the 'kb.threadContinue' before it is restored, or it would stay running along with the other tests
        threads = threading.enumerate()
        option._setSocketPreConnect()
        for thread in threading.enumerate():
            if thread not in threads:
                thread.join(10)
                self.assertFalse(thread.is_alive())

    def test_first_connection_goes_first(self):
        # single-threaded server would otherwise wait for the idle one
        create_connection, seen, connection = socket.create_connection, [], object()
        with _preserve(conf, "disablePrecon"), _preserve(kb, "threadContinue"):
            try:
                conf.disablePrecon, kb.threadContinue = False, False
                self._start()
                socket._create_connection = lambda address: seen.append(list(socket._ready)) or connection
                self.assertIs(socket.create_connection(("127.0.0.1", 1)), connection)
                self.assertEqual((seen, len(socket._ready)), ([[]], 1))
            finally:
                socket.create_connection = create_connection
                for _ in ("_create_connection", "_ready"):
                    if hasattr(socket, _):
                        delattr(socket, _)

    def test_closed_connection_is_not_used(self):
        # server can drop idle (i.e. made in advance) connections sooner than those get used
        server = socket.socket()
        accepted = []
        create_connection = socket.create_connection
        with _preserve(conf, "disablePrecon"), _preserve(kb, "threadContinue"):
            try:
                server.bind(("127.0.0.1", 0))
                server.listen(5)
                conf.disablePrecon, kb.threadContinue = False, False
                self._start()
                address = server.getsockname()
                for closed in (True, False):
                    ready = socket._create_connection(address)
                    accepted.append(server.accept()[0])
                    if closed:
                        accepted[-1].close()
                        time.sleep(0.1)
                    socket._ready[((address,), frozenset())] = collections.deque([(ready, time.time())])
                    used = socket.create_connection(address)
                    self.assertEqual(used is ready, not closed)
                    accepted.extend((ready, used))
            finally:
                for _ in accepted + [server]:
                    _.close()
                socket.create_connection = create_connection
                for _ in ("_create_connection", "_ready"):
                    if hasattr(socket, _):
                        delattr(socket, _)


class TestTemporaryDirectory(unittest.TestCase):
    def test_user_directory_is_not_adopted(self):
        # Note: directory used by sqlmap is being removed at the end, hence it must never be the one from (e.g.) TMPDIR
        saved = tempfile.tempdir, conf.get("tmpDir"), conf.get("tempDirs"), kb.get("tempDir")
        parent = tempfile.mkdtemp(prefix="sqlmap-work")
        try:
            tempfile.tempdir, conf.tmpDir, conf.tempDirs = parent, None, []
            option._createTemporaryDirectory()
            own = kb.tempDir
            self.assertEqual(os.path.dirname(own), parent)
            option._createTemporaryDirectory()      # e.g. repeated initialization
            self.assertEqual(kb.tempDir, own)
            self.assertNotIn(parent, conf.tempDirs)
        finally:
            tempfile.tempdir, conf.tmpDir, conf.tempDirs, kb.tempDir = saved
            shutil.rmtree(parent, ignore_errors=True)

    @unittest.skipIf(os.name == "nt", "stale directories are not being removed on Windows")
    def test_directories_of_killed_processes_are_removed(self):
        process = subprocess.Popen([sys.executable, "-c", ""])
        process.wait()

        def _make(name, content=None, age=2 * TEMP_DIR_STALE_DAYS):
            directory = os.path.join(parent, name)
            os.mkdir(directory)
            if content:
                open(os.path.join(directory, content), "w").close()
            os.utime(directory, (time.time() - age * 24 * 60 * 60,) * 2)

        saved = tempfile.tempdir
        parent = tempfile.tempdir = tempfile.mkdtemp()
        try:
            _make("sqlmapabcdefgh-%d" % process.pid)
            _make("sqlmapbigarray-%d" % process.pid, "%sfoo" % MKSTEMP_PREFIX.BIG_ARRAY)
            _make("sqlmapui-abcdefgh-%d" % process.pid, "ipc.sqlite")
            kept = ("sqlmaphijklmno-%d" % process.pid, "sqlmapuiabcdef-%d" % process.pid, "sqlmaprecently-%d" % process.pid, "sqlmaprunning_-%d" % os.getpid(), "sqlmap-work-%d" % process.pid)
            _make(kept[0], "%sfoo.txt" % MKSTEMP_PREFIX.HASHES)
            _make(kept[1], "%sfoo.txt" % MKSTEMP_PREFIX.HASHES)
            _make(kept[2], age=0)
            _make(kept[3])
            _make(kept[4])
            option._removeStaleTemporaryDirectories()
            self.assertEqual(sorted(os.listdir(parent)), sorted(kept))
        finally:
            tempfile.tempdir = saved
            shutil.rmtree(parent, ignore_errors=True)


class TestChunkedContentLength(unittest.TestCase):
    """With '--chunked' there must be no Content-Length, regardless of the source of POST data (e.g. '-r'),
    and it has to be back once the chunked encoding is (automatically) turned off (e.g. 411)"""

    def _send(self):
        from thirdparty.six.moves import http_client as _http_client

        class _Socket(object):
            data = b""

            def sendall(self, data):
                self.data += data

        connection = _http_client.HTTPConnection("127.0.0.1")
        connection.sock = _Socket()
        connection.request("POST", '/', b"id=1", {"Content-Length": "4"} if not conf.chunked else {})
        return b"content-length" in connection.sock.data.lower()

    def test_header(self):
        from lib.core.option import _setHttpOptions
        from thirdparty.six.moves import http_client as _http_client

        connection = _http_client.HTTPConnection
        attributes = dict(connection.__dict__)
        saved = dict((_, conf.get(_)) for _ in ("chunked", "data", "http10"))
        try:
            conf.chunked, conf.data, conf.http10 = True, None, False
            _setHttpOptions()
            self.assertFalse(self._send())
            conf.chunked = False
            self.assertTrue(self._send())
        finally:
            conf.update(saved)
            for name in ("_set_content_length", "putheader", "_putheader"):
                if name in attributes:
                    setattr(connection, name, attributes[name])
                elif name in connection.__dict__:
                    delattr(connection, name)


class TestHttp2Chunked(_BackendGuard):
    def test_combination_raises(self):
        self._KEYS = TestBasicOptionValidation._KEYS
        with _preserve(conf, "http2", "chunked", "data", *self._KEYS):
            TestBasicOptionValidation.__dict__["_base"](self)
            conf.data = "id=1"
            conf.http2, conf.chunked = False, True
            option._basicOptionValidation()  # must not raise
            conf.http2 = True
            self.assertRaises(SqlmapSyntaxException, option._basicOptionValidation)


class TestCreateHomeDirectories(unittest.TestCase):
    def test_unknown_home(self):
        # neither HOME nor user account is known (i.e. expanduser('~') returns '~')
        from lib.core.data import paths

        savedPaths, savedPurge, savedLevel, savedCwd = dict(paths), conf.get("purge"), logger.level, os.getcwd()
        savedMkdtemp, directory = option.tempfile.mkdtemp, tempfile.mkdtemp()
        try:
            logger.setLevel(logging.CRITICAL)
            os.chdir(directory)
            option.tempfile.mkdtemp = lambda prefix="": savedMkdtemp(prefix=prefix, dir=directory)
            conf.purge = None
            paths.SQLMAP_OUTPUT_PATH, paths.SQLMAP_HISTORY_PATH = "~/.local/share/sqlmap/output", "~/.local/share/sqlmap/history"
            paths.SQL_SHELL_HISTORY = "~/.local/share/sqlmap/history/sql.hst"
            option._createHomeDirectories()
            self.assertFalse(os.path.exists("~"))
            self.assertTrue(paths.SQLMAP_OUTPUT_PATH.startswith(directory))
            self.assertEqual(paths.SQL_SHELL_HISTORY, os.path.join(paths.SQLMAP_HISTORY_PATH, "sql.hst"))
        finally:
            os.chdir(savedCwd)
            option.tempfile.mkdtemp = savedMkdtemp
            shutil.rmtree(directory)
            conf.purge = savedPurge
            logger.setLevel(savedLevel)
            paths.clear()
            paths.update(savedPaths)


if __name__ == "__main__":
    unittest.main(verbosity=2)
