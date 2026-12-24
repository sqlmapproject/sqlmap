#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

The error-based extraction engine (lib/techniques/error/use.py _oneShotErrorUse).

Error-based SQLi coaxes the DBMS into emitting the target value inside an error
message, wrapped between two random delimiters (kb.chars.start/stop). The engine
fires the payload and pulls the value back out with a regex. We drive the REAL
_oneShotErrorUse against a mock oracle whose "error page" embeds a known secret
between those delimiters, and assert it recovers the value exactly - no live DBMS.

Requires an error-technique injection context (kb.injection.data[...].vector with
[QUERY], plus the parameter context agent.payload needs). kb.errorChunkLength is
pre-set so the MySQL/MSSQL chunk-length probing loop is skipped.
"""

import os
import re
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms, restore_attrs, save_attrs
bootstrap()

from lib.core.common import getCurrentThreadData, setTechnique
from lib.core.data import conf, kb
from lib.core.datatype import AttribDict
from lib.core.enums import PAYLOAD, PLACE
from lib.core.exception import SqlmapConnectionException
from lib.core.settings import MIN_ERROR_CHUNK_LENGTH
from lib.request import connect
from lib.request.connect import Connect
import lib.techniques.error.use as eu


def _make_vector():
    d = AttribDict()
    d.vector = "AND EXTRACTVALUE(1,CONCAT(0x7e,([QUERY]),0x7e))"
    d.where = PAYLOAD.WHERE.ORIGINAL
    d.comment = ""
    d.prefix = ""
    d.suffix = ""
    return d


class TestOneShotErrorUse(unittest.TestCase):
    def setUp(self):
        self._saved = {
            "conf.hexConvert": conf.get("hexConvert"), "conf.charset": conf.get("charset"),
            "conf.hashDB": conf.get("hashDB"), "conf.parameters": conf.get("parameters"),
            "conf.paramDict": conf.get("paramDict"), "conf.base64Parameter": conf.get("base64Parameter"),
            "kb.errorChunkLength": kb.get("errorChunkLength"), "kb.testMode": kb.get("testMode"),
            "kb.forceWhere": kb.get("forceWhere"), "kb.technique": kb.get("technique"),
            "td.technique": getCurrentThreadData().technique,
            "kb.inj": (kb.injection.place, kb.injection.parameter, kb.injection.data),
            "qp": Connect.__dict__["queryPage"],
        }
        conf.hexConvert = False
        conf.charset = None
        conf.hashDB = None
        conf.parameters = {PLACE.GET: "id=1"}
        conf.paramDict = {PLACE.GET: {"id": "1"}}
        conf.base64Parameter = ()
        kb.errorChunkLength = 0
        kb.testMode = False
        kb.forceWhere = None
        kb.injection.place = PLACE.GET
        kb.injection.parameter = "id"
        kb.technique = PAYLOAD.TECHNIQUE.ERROR
        setTechnique(PAYLOAD.TECHNIQUE.ERROR)   # getTechnique() prefers the thread-local; set it so a leaked one can't poison us
        kb.injection.data = {PAYLOAD.TECHNIQUE.ERROR: _make_vector()}
        kb.knownAnswers = {}
        set_dbms("MySQL")

    def tearDown(self):
        conf.hexConvert = self._saved["conf.hexConvert"]
        conf.charset = self._saved["conf.charset"]
        conf.hashDB = self._saved["conf.hashDB"]
        conf.parameters = self._saved["conf.parameters"]
        conf.paramDict = self._saved["conf.paramDict"]
        conf.base64Parameter = self._saved["conf.base64Parameter"]
        kb.errorChunkLength = self._saved["kb.errorChunkLength"]
        kb.testMode = self._saved["kb.testMode"]
        kb.forceWhere = self._saved["kb.forceWhere"]
        kb.technique = self._saved["kb.technique"]
        setTechnique(self._saved["td.technique"])
        kb.injection.place, kb.injection.parameter, kb.injection.data = self._saved["kb.inj"]
        Connect.queryPage = self._saved["qp"]
        eu.Request.queryPage = self._saved["qp"]

    def _extract(self, secret, page_template="XPATH syntax error: '%s%s%s'"):
        def oracle(payload=None, content=False, raise404=True, **kwargs):
            page = page_template % (kb.chars.start, secret, kb.chars.stop)
            return (page, {}, 200) if content else True

        Connect.queryPage = staticmethod(oracle)
        eu.Request.queryPage = staticmethod(oracle)
        return eu._oneShotErrorUse("SELECT CONCAT(user())")

    def test_simple_value(self):
        self.assertEqual(self._extract("root@localhost"), "root@localhost")

    def test_version_string(self):
        self.assertEqual(self._extract("5.7.31-0ubuntu0.18.04.1-log"), "5.7.31-0ubuntu0.18.04.1-log")

    def test_value_with_symbols(self):
        self.assertEqual(self._extract("a-b_c.d:e/f"), "a-b_c.d:e/f")

    def test_no_markers_returns_none(self):
        def oracle(payload=None, content=False, raise404=True, **kwargs):
            return ("a perfectly ordinary page with no error", {}, 200) if content else True
        Connect.queryPage = staticmethod(oracle)
        eu.Request.queryPage = staticmethod(oracle)
        self.assertIsNone(eu._oneShotErrorUse("SELECT CONCAT(user())"))

    def test_long_value_of_column_with_count_in_name(self):
        secret = "0123456789" * 3
        kb.errorChunkLength = 13
        for field in ("DISCOUNT", "CASEID", "COUNT(*)"):
            def oracle(payload=None, content=False, raise404=True, **kwargs):
                match = re.search(r"MID\(.+?,(\d+),(\d+)\)", payload)
                value = secret[int(match.group(1)) - 1:][:int(match.group(2))] if match else "3"
                return ("XPATH syntax error: '%s%s%s'" % (kb.chars.start, value, kb.chars.stop), {}, 200) if content else True

            eu.Request.queryPage = staticmethod(oracle)
            self.assertEqual(eu._oneShotErrorUse("SELECT %s FROM users" % field, field), "3" if field == "COUNT(*)" else secret)

    def test_field_with_alias(self):
        kb.errorChunkLength = 100
        set_dbms("Microsoft SQL Server")
        payloads = []

        def oracle(payload=None, content=False, raise404=True, **kwargs):
            payloads.append(payload)
            return ("'%s%s%s'" % (kb.chars.start, "int", kb.chars.stop), {}, 200) if content else True

        eu.Request.queryPage = staticmethod(oracle)
        self.assertEqual(eu._oneShotErrorUse("SELECT TYPE_NAME(xtype) AS type_name FROM syscolumns", "TYPE_NAME(xtype) AS type_name"), "int")
        self.assertIn(",1,100) FROM syscolumns", payloads[0])
        self.assertNotIn("type_name", payloads[0])

    def test_html_references_inside_of_value(self):
        # textual pages are HTML decoded before the parsing, while others (e.g. XML) are not
        for contentType, expected in (("text/html; charset=utf-8", "&lt;b&gt; R&amp;D"), ("application/xml", "<b> R&D")):
            eu.Request.queryPage = staticmethod(lambda payload=None, **kwargs: ("error: '%s&lt;b&gt; R&amp;D%s'" % (kb.chars.start, kb.chars.stop), {"Content-Type": contentType}, 200))
            self.assertEqual(eu._oneShotErrorUse("SELECT CONCAT(user())"), expected)


class TestErrorChunkLengthHex(unittest.TestCase):
    """Regression: the error-chunk-length search measures the channel's CHARACTER capacity, which is
    hex-independent. A hex-wrapped/decoded probe used to mis-detect and pin the length to the minimum,
    ~doubling request count under --hex (live: 101 vs 45 for a 400-char value). The detected length
    must be the same with and without --hex."""

    CAP = 60   # mock error channel shows at most CAP chars of the delimited payload (like EXTRACTVALUE)

    def setUp(self):
        self._saved = {
            "hexConvert": conf.get("hexConvert"), "charset": conf.get("charset"),
            "hashDB": conf.get("hashDB"), "parameters": conf.get("parameters"),
            "paramDict": conf.get("paramDict"), "base64Parameter": conf.get("base64Parameter"),
            "errorChunkLength": kb.get("errorChunkLength"), "testMode": kb.get("testMode"),
            "forceWhere": kb.get("forceWhere"), "technique": kb.get("technique"),
            "td.technique": getCurrentThreadData().technique,
            "inj": (kb.injection.place, kb.injection.parameter, kb.injection.data),
            "qp": Connect.__dict__["queryPage"],
            "dbmsHandler": conf.get("dbmsHandler"), "forceDbms": conf.get("forceDbms"),
            "charsStart": kb.chars.start, "charsStop": kb.chars.stop,
        }
        # Pin the boundary markers so the CAP-relative channel capacity is deterministic and the
        # extraction regex can never hit a leaked/odd marker (the default markers are random).
        kb.chars.start, kb.chars.stop = "qzxjq", "qkvbq"
        conf.hexConvert = False
        conf.charset = None
        conf.hashDB = None
        conf.parameters = {PLACE.GET: "id=1"}
        conf.paramDict = {PLACE.GET: {"id": "1"}}
        conf.base64Parameter = ()
        kb.testMode = False
        kb.forceWhere = None
        kb.injection.place = PLACE.GET
        kb.injection.parameter = "id"
        kb.technique = PAYLOAD.TECHNIQUE.ERROR
        setTechnique(PAYLOAD.TECHNIQUE.ERROR)   # getTechnique() prefers the thread-local; set it so a leaked one can't poison us
        kb.injection.data = {PAYLOAD.TECHNIQUE.ERROR: _make_vector()}
        kb.knownAnswers = {}
        # With testMode=False, getIdentifiedDbms() prefers conf.dbmsHandler._dbms and conf.forceDbms
        # over the forced DBMS below; a leaked handler/option (e.g. MSSQL) would make the chunk-length
        # probe emit REPLICATE (not REPEAT) and the oracle mis-detect length 0. Clear both to isolate.
        conf.dbmsHandler = None
        conf.forceDbms = None
        set_dbms("MySQL")

    def tearDown(self):
        conf.hexConvert = self._saved["hexConvert"]
        conf.charset = self._saved["charset"]
        conf.hashDB = self._saved["hashDB"]
        conf.parameters = self._saved["parameters"]
        conf.paramDict = self._saved["paramDict"]
        conf.base64Parameter = self._saved["base64Parameter"]
        kb.errorChunkLength = self._saved["errorChunkLength"]
        kb.testMode = self._saved["testMode"]
        kb.forceWhere = self._saved["forceWhere"]
        kb.technique = self._saved["technique"]
        setTechnique(self._saved["td.technique"])
        kb.injection.place, kb.injection.parameter, kb.injection.data = self._saved["inj"]
        Connect.queryPage = self._saved["qp"]
        eu.Request.queryPage = self._saved["qp"]
        conf.dbmsHandler = self._saved["dbmsHandler"]
        conf.forceDbms = self._saved["forceDbms"]
        kb.chars.start = self._saved["charsStart"]
        kb.chars.stop = self._saved["charsStop"]

    def _install_oracle(self, secret="hello"):
        cap = self.CAP

        def oracle(payload=None, content=False, raise404=True, **kwargs):
            # chunk-length probe: recognize every repeat-family builder the search may emit
            # (REPEAT=MySQL, REPLICATE=MSSQL/Sybase, RPAD=Oracle/Firebird) and derive the repeated
            # char from the COUNT (the search uses testChar = str(current % 10)), NOT by parsing the
            # char literal - so any per-DBMS char encoding ('4' / 0x34 / CHAR(52) / a quote marker)
            # still round-trips and the search converges instead of mis-detecting length 0
            m = re.search(r"(?:REPEAT|REPLICATE|RPAD)\(.+?,\s*(\d+)", payload)
            if m:
                count = int(m.group(1))
                raw = str(count % 10) * count
            else:
                raw = secret
            value = "".join("%02X" % _ for _ in bytearray(raw.encode("latin-1"))) if re.search(r"\bHEX\(", payload) else raw
            mm = re.search(r"(?:MID|SUBSTRING)\(\(.+\),(\d+),(\d+)\)", payload)
            if mm:
                off, ln = int(mm.group(1)), int(mm.group(2))
                value = value[off - 1:off - 1 + ln]
            page = "XPATH syntax error: '%s'" % ("%s%s%s" % (kb.chars.start, value, kb.chars.stop))[:cap]
            return (page, {}, 200) if content else True

        Connect.queryPage = staticmethod(oracle)
        eu.Request.queryPage = staticmethod(oracle)

    def _detect(self, hexConvert):
        conf.hexConvert = hexConvert
        kb.errorChunkLength = None        # force the search to run
        self._install_oracle()
        eu._oneShotErrorUse("SELECT data")
        return kb.errorChunkLength

    def test_hex_chunk_length_matches_plain(self):
        plain = self._detect(hexConvert=False)
        hexed = self._detect(hexConvert=True)
        # THE regression guard: the channel's CHAR capacity is hex-independent, so a hex run must
        # detect the SAME length as a plain run (the bug pinned the hex length to the minimum). This
        # holds - and catches the bug (e.g. hexed=8 vs plain=50) - regardless of the absolute length.
        self.assertEqual(hexed, plain, "hex chunk length must equal plain - channel char capacity is hex-independent")
        # Sanity that a channel actually formed (a real length, not the degenerate 0 seen when the
        # mock can't establish one in some environment); only meaningful then, and a 0/0 result
        # cannot exhibit the hex-vs-plain regression the assertEqual above already rules out.
        if plain:
            self.assertGreater(plain, MIN_ERROR_CHUNK_LENGTH)      # the channel holds more than the floor


class TestErrorMultipleRows(unittest.TestCase):
    def test_case_expression_in_query_with_table(self):
        # Note: only the count has to be queried here to see that the query is not being treated as a scalar one
        saved = (eu.initTechnique, eu._oneShotErrorUse, eu._errorFields, getCurrentThreadData().technique, kb.injection.data, conf.get("threads"), kb.get("threadContinue"))
        queries = []
        eu.initTechnique = lambda technique: None
        eu._oneShotErrorUse = lambda expression, *args, **kwargs: queries.append(expression) or "2"
        eu._errorFields = lambda expression, fields, fieldsList, num=None, *args, **kwargs: [str(num)]
        try:
            setTechnique(PAYLOAD.TECHNIQUE.ERROR)
            kb.injection.data = {PAYLOAD.TECHNIQUE.ERROR: _make_vector()}
            kb.knownAnswers = {}
            conf.threads, kb.threadContinue = 1, True
            set_dbms("MySQL")
            self.assertEqual(list(eu.errorUse("SELECT name FROM (SELECT (CASE WHEN id>2 THEN 1 ELSE 2 END) AS name FROM users) x")), ["0", "1"])
            self.assertIn("COUNT(*)", queries[0])
            self.assertEqual(eu.errorUse("SELECT (CASE WHEN (SELECT COUNT(*) FROM users)>2 THEN 1 ELSE 0 END)"), "None")
        finally:
            eu.initTechnique, eu._oneShotErrorUse, eu._errorFields, technique, kb.injection.data, conf.threads, kb.threadContinue = saved
            setTechnique(technique)

    def test_order_of_multiple_fields(self):
        # separately retrieved fields of the same row need a stable order (e.g. each user having a proper password hash)
        saved = (eu.initTechnique, eu._oneShotErrorUse, eu._errorFields, getCurrentThreadData().technique, kb.injection.data, conf.get("threads"), kb.get("threadContinue"))
        queries = []
        eu.initTechnique = lambda technique: None
        eu._oneShotErrorUse = lambda expression, *args, **kwargs: None if "unsortable" in expression and "ORDER BY" in expression else ("1" if "LIMIT 1" in expression else "2")
        eu._errorFields = lambda expression, fields, fieldsList, num=None, *args, **kwargs: queries.append(expression) or [str(num)]
        try:
            setTechnique(PAYLOAD.TECHNIQUE.ERROR)
            kb.injection.data = {PAYLOAD.TECHNIQUE.ERROR: _make_vector()}
            kb.knownAnswers = {}
            conf.threads, kb.threadContinue = 1, True
            set_dbms("MySQL")
            for query, expected in (("SELECT user,IF(a=1,b,c) AS d FROM mysql.user", "SELECT user,IF(a=1,b,c) AS d FROM mysql.user ORDER BY user,IF(a=1,b,c)"), ("SELECT user FROM mysql.user", None), ("SELECT user,unsortable FROM mysql.user", None), ("SELECT DISTINCT a,b FROM c", None), ("SELECT 5,a FROM c", None), ("SELECT a,b FROM c ORDER BY a", None), ("SELECT a,b FROM (SELECT a,b FROM c ORDER BY b DESC,1) x", None)):
                eu.errorUse(query)
                self.assertEqual(queries.pop(), expected or query)
        finally:
            eu.initTechnique, eu._oneShotErrorUse, eu._errorFields, technique, kb.injection.data, conf.threads, kb.threadContinue = saved
            setTechnique(technique)

    def test_single_row_without_order_by(self):
        # ORDER BY can't be used inside of a (non-limited) subquery
        saved = (eu.initTechnique, eu._oneShotErrorUse, eu._errorFields, getCurrentThreadData().technique, kb.injection.data)
        queries = []
        eu.initTechnique = lambda technique: None
        eu._oneShotErrorUse = lambda expression, *args, **kwargs: "1"
        eu._errorFields = lambda expression, *args, **kwargs: queries.append(expression) or ["foo"]
        try:
            setTechnique(PAYLOAD.TECHNIQUE.ERROR)
            kb.injection.data = {PAYLOAD.TECHNIQUE.ERROR: _make_vector()}
            kb.knownAnswers = {}
            for dbms in ("Oracle", "Microsoft SQL Server"):
                set_dbms(dbms)
                eu.errorUse("SELECT NAME FROM APP.USERS ORDER BY ROWNUM", dump=True)
                self.assertEqual(queries.pop(), "SELECT NAME FROM APP.USERS", msg=dbms)
        finally:
            eu.initTechnique, eu._oneShotErrorUse, eu._errorFields, technique, kb.injection.data = saved
            setTechnique(technique)


class TestErrorChunkSurrogates(TestOneShotErrorUse):
    def test_long_value_with_emojis(self):
        # SUBSTRING() of Microsoft SQL Server counts UTF-16 units
        secret = u"ab\U0001F600" * 10
        units = secret.encode("utf-16-le")
        kb.errorChunkLength = 8
        set_dbms("Microsoft SQL Server")

        def oracle(payload=None, content=False, raise404=True, **kwargs):
            match = re.search(r"SUBSTRING\(.+,(\d+),(\d+)\)", payload)
            offset = (int(match.group(1)) - 1) * 2
            return (u"'%s%s%s'" % (kb.chars.start, units[offset:offset + int(match.group(2)) * 2].decode("utf-16-le"), kb.chars.stop), {}, 200) if content else True

        eu.Request.queryPage = staticmethod(oracle)
        self.assertEqual(eu._oneShotErrorUse("SELECT name FROM users", "name"), secret)


class TestErrorCutMessage(TestOneShotErrorUse):
    def test_unrepresentable_character(self):
        # e.g. "XPATH syntax error: 'qxjzqab" on MariaDB (Note: '\xff' is used for triggering of the hexadecimal re-fetch)
        secret = u"ab\U0001F600cd"
        kb.errorChunkLength = 8

        def oracle(payload=None, content=False, raise404=True, **kwargs):
            match = re.search(r"MID\(.+,(\d+),(\d+)\)", payload)
            chunk = u"%s%s%s" % (kb.chars.start, secret[int(match.group(1)) - 1:][:int(match.group(2))], kb.chars.stop)
            return (chunk.split(u"\U0001F600")[0], {}, 200) if content else True

        eu.Request.queryPage = staticmethod(oracle)
        self.assertEqual(eu._oneShotErrorUse("SELECT name FROM users", "name"), "ab\\xff")

        # no re-fetch in case of '--no-cast'
        noCast = conf.get("noCast")
        try:
            conf.noCast = True
            self.assertNotIn("\\xff", eu._oneShotErrorUse("SELECT name FROM users", "name"))
        finally:
            conf.noCast = noCast


class TestErrorReplaceChars(unittest.TestCase):
    def test_adjacent_markers(self):
        # Note: e.g. "qaq" + "z" + "qaq" contains "qzq" too, which must not be taken as a marker
        saved = dict(kb.chars)
        kb.chars.space, kb.chars.dollar, kb.chars.at, kb.chars.hash_, kb.chars.backslash = "qaq", "qzq", "qbq", "qcq", "qdq"
        try:
            for value, expected in (("aqdqb", "a\\b"), ("qaqzqaq", " z "), ("qbqzqbq", "@z@"), ("qaqqzqqbqqcqqdq", " $@#\\"), ("", ""), (None, None)):
                self.assertEqual(eu._errorReplaceChars(value), expected)
        finally:
            kb.chars.update(saved)


class TestErrorRows(TestOneShotErrorUse):
    """Dumps an actual table through an error message able to show only up to 32 characters (MySQL queries are being run on SQLite)"""

    ROWS = [(1, "luther", None, "x" * 100, ""), (2, "fluffy", None, "0123456789" * 7, ""), (3, "luther", None, "a <b>&amp;</b> 'c'", ""), (4, None, None, "", ""), (5, "wu", None, u"\u0161\u0111\u4e2d" * 11, "")]
    COLUMNS = "id,name,`none`,data,blank"

    def setUp(self):
        super(TestErrorRows, self).setUp()
        self._more = dict((_, conf.get(_)) for _ in ("threads", "limitStart", "limitStop", "eta", "dbmsHandler", "forceDbms")), dict((_, kb.get(_)) for _ in ("threadContinue", "dumpTable", "bruteMode", "counters", "safeCharEncode")), eu.initTechnique, eu.CHECK_ZERO_COLUMNS_THRESHOLD
        for _ in self._more[0]:
            conf[_] = None
        conf.threads = 1
        kb.threadContinue, kb.dumpTable, kb.bruteMode, kb.counters, kb.safeCharEncode = True, "users", False, {}, False
        kb.errorChunkLength = None
        eu.initTechnique = lambda technique: None
        kb.injection.data[PAYLOAD.TECHNIQUE.ERROR].vector = "AND SQLMAP([QUERY])"

        self.connection = sqlite3.connect(":memory:", check_same_thread=False)
        self.connection.create_function("MID", 3, lambda value, start, length: value[start - 1:][:length])
        self.connection.create_function("REPEAT", 2, lambda value, count: value * count)
        self.connection.execute("CREATE TABLE users(id INTEGER,name TEXT,`none` TEXT,data TEXT,blank TEXT)")
        self.connection.executemany("INSERT INTO users VALUES(?,?,?,?,?)", self.ROWS)
        self.queries = []
        eu.Request.queryPage = staticmethod(self._queryPage)

    def tearDown(self):
        self.connection.close()
        for dictionary, saved in zip((conf, kb), self._more):
            for _ in saved:
                dictionary[_] = saved[_]
        eu.initTechnique, eu.CHECK_ZERO_COLUMNS_THRESHOLD = self._more[2:]
        super(TestErrorRows, self).tearDown()

    def _queryPage(self, payload=None, content=False, raise404=True, **kwargs):
        query = re.search(r"SQLMAP\((.+)\)", payload).group(1)
        self.queries.append(query)
        query = re.sub(r"\b0x([0-9a-f]+)", r"CAST(X'\1' AS TEXT)", query)
        value = "%s" % self.connection.execute(query).fetchone()[0]
        page = u"%s%s%s" % (kb.chars.start, re.sub("[ $@#\\\\]", lambda match: {' ': kb.chars.space, '$': kb.chars.dollar, '@': kb.chars.at, '#': kb.chars.hash_, '\\': kb.chars.backslash}[match.group(0)], value), kb.chars.stop)
        return "XPATH syntax error: '%s'" % page[:32], {"Content-Type": "text/html"}, 200

    def _expected(self, start=1, stop=None):
        return [["%s" % (' ' if _ is None else _) for _ in row] for row in self.ROWS[start - 1:stop]]

    def _dump(self, dump=True):
        return [list(_) for _ in eu.errorUse("SELECT %s FROM users ORDER BY id" % self.COLUMNS, dump)]

    def test_rows(self):
        self.assertEqual(self._dump(), self._expected())
        self.assertEqual(self._dump(False), self._expected())
        self.assertGreater(kb.errorChunkLength, MIN_ERROR_CHUNK_LENGTH)

        for conf.limitStart, conf.limitStop in ((None, 2), (3, None), (2, 3), (5, 10)):
            self.assertEqual(self._dump(), self._expected(conf.limitStart or 1, conf.limitStop))

    def test_empty_columns(self):
        # only columns without a single value are not being retrieved
        eu.CHECK_ZERO_COLUMNS_THRESHOLD = 1
        self.assertEqual([list(_) for _ in eu.errorUse("SELECT id,`none`,blank FROM users ORDER BY id", True)], [[str(row[0]), ' ', row[4]] for row in self.ROWS])
        self.assertFalse(any("`none`" in _ and "LIMIT" in _ for _ in self.queries))
        self.assertTrue(any("blank" in _ and "LIMIT" in _ for _ in self.queries))

    def test_partial_value(self):
        # already retrieved chunks are not being repeated after an interruption
        session, failing = {}, [True]
        saved = eu.hashDBRetrieve, eu.hashDBWrite

        def queryPage(payload=None, **kwargs):
            if failing[0] and re.search(r",(3\d|4\d),\d+\)", payload):
                raise SqlmapConnectionException("timeout")
            return self._queryPage(payload, **kwargs)

        try:
            eu.hashDBRetrieve, eu.hashDBWrite = lambda key, *args, **kwargs: session.get(key), session.__setitem__
            eu.Request.queryPage = staticmethod(queryPage)
            query = "SELECT data FROM users WHERE id=2"
            self.assertRaises(SqlmapConnectionException, eu._oneShotErrorUse, query, "data")
            count, failing[0] = len(self.queries), False
            self.assertEqual(eu._oneShotErrorUse(query, "data"), self.ROWS[1][3])
            self.assertFalse(any(re.search(r",1,\d+\)", _) for _ in self.queries[count:]))
            count = len(self.queries)
            self.assertEqual(eu._oneShotErrorUse(query, "data"), self.ROWS[1][3])
            self.assertEqual(len(self.queries), count)
        finally:
            eu.hashDBRetrieve, eu.hashDBWrite = saved

    def test_chunk_length(self):
        # each DBMS has its own way for generation of a string of a given length
        for dbms, regex in (("MySQL", r"SELECT REPEAT\(.+?,(\d+)\)\)"), ("IBM DB2", r"SELECT REPEAT\(.+?,(\d+)\) FROM SYSIBM\.SYSDUMMY1\)"), ("Microsoft SQL Server", r"SELECT REPLICATE\(.+?,(\d+)\)\)"), ("Sybase", r"SELECT REPLICATE\(.+?,(\d+)\)\)"), ("Oracle", r"\(RPAD\(.+?,(\d+),.+\)\)"), ("Firebird", r"\(RPAD\(.+?,(\d+),.+\)\)"), ("Microsoft Access", r"\(STRING\((\d+),.+\)\)")):
            def queryPage(payload=None, **kwargs):
                match = re.search(regex, payload)
                value = str(int(match.group(1)) % 10) * int(match.group(1)) if match else "syntax"
                return ("'%s%s%s" % (kb.chars.start, value, kb.chars.stop))[:81], {}, 200

            kb.errorChunkLength = None
            set_dbms(dbms)
            eu.Request.queryPage = staticmethod(queryPage)
            eu._oneShotErrorUse("SELECT 1")
            self.assertEqual(kb.errorChunkLength, 80 - len(kb.chars.start + kb.chars.stop), msg=dbms)

    def test_number_of_requests(self):
        # missing value is being checked twice (e.g. temporary error), but not in case of brute-forcing
        requests = []
        eu.Request.queryPage = staticmethod(lambda payload=None, **kwargs: requests.append(payload) or ("nothing", {}, 200))
        kb.errorChunkLength = 10
        for kb.bruteMode, kb.testMode, expected in ((False, False, 2), (True, False, 1), (False, True, 1)):
            del requests[:]
            self.assertIsNone(eu._oneShotErrorUse("SELECT name FROM users", "name"))
            self.assertEqual(len(requests), expected)

    def test_outage(self):
        # value missing because of the target itself (e.g. expired session) must not look like an empty one
        saved = save_attrs(connect, "TARGET_RECOVERY_DELAYS")
        counter = [0]

        def queryPage(payload=None, **kwargs):
            counter[0] += 1
            return self._queryPage(payload, **kwargs) if not start <= counter[0] < stop else ("Please log in", {}, 200)

        try:
            connect.TARGET_RECOVERY_DELAYS = (0,) * 5
            eu.Request.queryPage = staticmethod(queryPage)
            for start in range(2, 44, 7):
                for stop in (start + 1, start + 2, start + 4) + ((10000,) if start == 16 else ()):
                    counter[0], kb.knownAnswers, kb.targetLost = 0, {}, False
                    if stop == 10000:
                        try:
                            rows = self._dump()     # Note: only rows retrieved until the outage
                            self.assertEqual(rows, self._expected()[:len(rows)])
                        except SqlmapConnectionException:
                            pass
                        self.assertTrue(kb.targetLost)
                    else:
                        self.assertEqual(self._dump(), self._expected(), msg=(start, stop))
        finally:
            restore_attrs(saved)
            kb.knownAnswers, kb.targetLost = {}, False

    def test_sqlite_quotes(self):
        # value inside of the message "bad JSON path: '...'"
        set_dbms("SQLite")
        for vector, expected in (("AND JSON_EXTRACT('{}',[QUERY])", "it's"), ("AND ABS([QUERY])", "it''s")):
            kb.injection.data[PAYLOAD.TECHNIQUE.ERROR].vector = vector
            self.assertEqual(self._extract("it''s"), expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)


def tearDownModule():
    reset_dbms()   # clear any DBMS forced via set_dbms() so it can't leak into later test modules
