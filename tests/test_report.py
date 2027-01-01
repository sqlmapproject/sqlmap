#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

JSON scan report collector/assembler (lib/utils/api.py), shared by the REST API
endpoint /scan/<id>/data and the CLI --report-json writer.

The whole point of the feature is that both produce the SAME structure, so these
tests pin the shared contract: the per-content_type merge (partial -> complete),
the assembled {success, data:[{status,type,type_name,value}], error} shape, the
partRun fallback for untyped output, and the meta-wrapped file written to disk.
A regression here is a divergence between the API and the report - the exact bug
this design exists to prevent.
"""

import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

import lib.utils.api as api
from lib.core.data import conf, kb
from lib.core.enums import CONTENT_TYPE, CONTENT_STATUS


class _CollectorCase(unittest.TestCase):
    def setUp(self):
        self.c = api.setupReportCollector()
        self._saved_partRun = kb.get("partRun")

    def tearDown(self):
        kb.partRun = self._saved_partRun
        # setupReportCollector() attaches a ReportErrorRecorder to the GLOBAL logger; drop it so it does
        # not leak a handler bound to a now-closed collector into later tests
        from lib.core.data import logger
        for handler in list(logger.handlers):
            if isinstance(handler, api.ReportErrorRecorder):
                logger.removeHandler(handler)
        try:
            self.c.disconnect()
        except Exception:
            pass

    def _store(self, value, content_type, status=CONTENT_STATUS.COMPLETE):
        api._storeData(self.c, api.REPORT_TASKID, value, status, content_type)


class TestAssembledShape(_CollectorCase):
    def test_structure_and_typename(self):
        self._store("MySQL >= 5.0.12", CONTENT_TYPE.DBMS_FINGERPRINT)
        result = api._assembleData(self.c, api.REPORT_TASKID)
        self.assertEqual(result["success"], True)
        self.assertEqual(result["error"], [])
        self.assertEqual(len(result["data"]), 1)
        entry = result["data"][0]
        self.assertEqual(sorted(entry.keys()), ["status", "type", "type_name", "value"])
        self.assertEqual(entry["type"], CONTENT_TYPE.DBMS_FINGERPRINT)
        self.assertEqual(entry["type_name"], "DBMS_FINGERPRINT")     # int -> readable name
        self.assertEqual(entry["value"], "MySQL >= 5.0.12")

    def test_structured_values_preserved(self):
        # dict / list / bool must survive as native JSON types (not stringified) - this is what
        # makes the report machine-consumable, exactly like the API
        self._store({"url": "http://h/?id=1", "data": None}, CONTENT_TYPE.TARGET)
        self._store(["a", "b", "c"], CONTENT_TYPE.DBS)
        self._store(True, CONTENT_TYPE.IS_DBA)
        by_type = {d["type"]: d["value"] for d in api._assembleData(self.c, api.REPORT_TASKID)["data"]}
        self.assertEqual(by_type[CONTENT_TYPE.TARGET], {"url": "http://h/?id=1", "data": None})
        self.assertEqual(by_type[CONTENT_TYPE.DBS], ["a", "b", "c"])
        self.assertIs(by_type[CONTENT_TYPE.IS_DBA], True)


class TestMergeSemantics(_CollectorCase):
    def test_complete_replaces_partials(self):
        # the API appends IN_PROGRESS chunks then a COMPLETE replaces them; final value is COMPLETE
        self._store("roo", CONTENT_TYPE.CURRENT_USER, CONTENT_STATUS.IN_PROGRESS)
        self._store("t@localhost", CONTENT_TYPE.CURRENT_USER, CONTENT_STATUS.COMPLETE)
        data = api._assembleData(self.c, api.REPORT_TASKID)["data"]
        self.assertEqual(len(data), 1)                      # one row, not two
        self.assertEqual(data[0]["value"], "t@localhost")
        self.assertEqual(data[0]["status"], CONTENT_STATUS.COMPLETE)

    def test_inprogress_chunks_accumulate(self):
        self._store("foo", CONTENT_TYPE.BANNER, CONTENT_STATUS.IN_PROGRESS)
        self._store("bar", CONTENT_TYPE.BANNER, CONTENT_STATUS.IN_PROGRESS)
        data = api._assembleData(self.c, api.REPORT_TASKID)["data"]
        self.assertEqual(data[0]["value"], "foobar")        # appended


class TestFingerprint(_CollectorCase):
    def test_action_continues_without_data(self):
        # failed enumeration step (e.g. missing rights for '--statements') must not stop the following ones
        from lib.controller import action
        from lib.core.exception import SqlmapNoneDataException

        steps = []

        def failing(name):
            def _():
                steps.append(name)
                raise SqlmapNoneDataException("no rights")
            return _

        class Handler(object):
            getUsers, getStatements, getProcedures = staticmethod(failing("users")), staticmethod(failing("statements")), staticmethod(failing("procs"))

            def getFingerprint(self):
                return "MySQL"

            def getLinks(self):
                raise StopIteration     # Note: rest of action() is not of interest here

        names = ("dbmsHandler", "dumper", "getUsers", "getStatements", "getProcs", "getLinks")
        saved = dict((_, conf.get(_)) for _ in names)
        saved_handler, saved_dbms, saved_bypass = action.setHandler, kb.get("dbms"), kb.get("wafBypass")
        try:
            action.setHandler = lambda: None
            kb.dbms, kb.wafBypass = "MySQL", None
            conf.dbmsHandler = Handler()
            conf.dumper = type("Dumper", (object,), dict((_, lambda *args: None) for _ in ("singleString", "users", "statements", "procedures", "links")))()
            conf.getUsers = conf.getStatements = conf.getProcs = conf.getLinks = True
            self.assertRaises(StopIteration, action.action)
            self.assertEqual(steps, ["users", "statements", "procs"])
        finally:
            action.setHandler, kb.dbms, kb.wafBypass = saved_handler, saved_dbms, saved_bypass
            for _ in names:
                conf[_] = saved[_]

    def test_action_reports_fingerprint(self):
        # back-end DBMS was missing in the REST API results and --report-json
        from lib.controller import action
        from lib.core.dump import Dump

        class _Dump(Dump):
            def _write(self, *args, **kwargs):
                raise StopIteration     # Note: rest of action() is not of interest here

        class _Handler(object):
            getFingerprint = lambda self: "back-end DBMS: SQLite"

        saved = dict((_, conf.get(_)) for _ in ("dumper", "dbmsHandler", "reportCollector"))
        saved_handler, saved_bypass, saved_dbms = action.setHandler, kb.get("wafBypass"), kb.get("dbms")
        try:
            action.setHandler = lambda: None
            conf.dumper, conf.dbmsHandler, conf.reportCollector = _Dump(), _Handler(), self.c
            kb.partRun = kb.wafBypass = None
            kb.dbms = "SQLite"
            self.assertRaises(StopIteration, action.action)
        finally:
            action.setHandler, kb.wafBypass, kb.dbms = saved_handler, saved_bypass, saved_dbms
            for name, value in saved.items():
                conf[name] = value

        data = api._assembleData(self.c, api.REPORT_TASKID)["data"]
        self.assertEqual([(_["type_name"], _["value"]) for _ in data], [("DBMS_FINGERPRINT", "back-end DBMS: SQLite")])


class TestPartRunFallback(_CollectorCase):
    def test_untyped_output_tagged_via_partrun(self):
        # untyped output during a part-run is tagged by kb.partRun
        kb.partRun = "getFingerprint"
        self._store("back-end DBMS: MySQL >= 5.1", None)    # content_type=None
        data = api._assembleData(self.c, api.REPORT_TASKID)["data"]
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["type"], CONTENT_TYPE.DBMS_FINGERPRINT)
        self.assertEqual(data[0]["value"], "back-end DBMS: MySQL >= 5.1")

    def test_untyped_output_without_partrun_is_ignored(self):
        kb.partRun = None
        self._store("just a log line", None)
        self.assertEqual(api._assembleData(self.c, api.REPORT_TASKID)["data"], [])


class TestSanitize(unittest.TestCase):
    """The shared assembler strips internal plumbing (matchRatio/trueCode/falseCode/templatePayload/
    where/conf) from TECHNIQUES and restructures DUMP_TABLE (drop __infos__ wrapper + per-column
    'length'), so neither the API nor the report leaks consumer-irrelevant internals. Deterministic
    (no run variance), unlike the live API-vs-report comparison."""

    def test_techniques_internals_stripped_and_named(self):
        injection = {
            "place": "GET", "parameter": "id", "ptype": 1, "dbms": "MySQL",
            "conf": {"string": "x", "regexp": None},          # internal -> must be dropped
            "data": {"1": {"title": "boolean", "payload": "id=1 AND 1=1", "vector": "AND [INFERENCE]",
                           "comment": "", "where": 1, "matchRatio": 0.74, "trueCode": 200,
                           "falseCode": 200, "trueLength": None, "templatePayload": None},
                     "6": {"title": "union", "payload": "id=1 UNION ...", "vector": "...", "comment": ""}},
        }
        injection["ptype"] = 1
        injection["clause"] = [1, 8, 9]
        injection["prefix"] = ""
        injection["suffix"] = ""
        original = json.loads(json.dumps(injection))   # deep copy to prove no mutation
        out = api._sanitizeScanData(CONTENT_TYPE.TECHNIQUES, [injection])[0]
        # detection/construction internals dropped
        for field in ("conf", "ptype", "clause", "prefix", "suffix"):
            self.assertNotIn(field, out)
        # data is now an ordered LIST (not a map keyed by opaque ids), each entry named
        self.assertIsInstance(out["data"], list)
        self.assertEqual([t["technique"] for t in out["data"]], ["boolean-based blind", "UNION query"])
        first = out["data"][0]
        self.assertEqual(sorted(first.keys()), ["comment", "payload", "technique", "title", "vector"])
        self.assertEqual(first["payload"], "id=1 AND 1=1")    # consumer-relevant fields preserved
        self.assertEqual(out["dbms"], "MySQL")
        # input not mutated (operates on a copy - must not corrupt live kb.injections)
        self.assertEqual(injection, original)

    def test_dump_table_restructured_and_unquoted(self):
        value = {
            "__infos__": {"db": "`master`", "table": "users", "count": 3},
            "id": {"length": 2, "values": ["1", "2", "3"]},
            "`name`": {"length": 9, "values": ["alice", " ", ""]},   # backtick id; " " is a DB NULL, "" is empty
        }
        out = api._sanitizeScanData(CONTENT_TYPE.DUMP_TABLE, value)
        self.assertEqual(sorted(out.keys()), ["columns", "count", "db", "table"])
        self.assertNotIn("__infos__", out)
        self.assertEqual(out["db"], "master")                 # quoting stripped (context-free)
        self.assertEqual(out["table"], "users")
        self.assertEqual(out["count"], 3)
        # columns flattened to value lists (no 'length'), identifiers unquoted
        self.assertEqual(out["columns"]["id"], ["1", "2", "3"])
        self.assertNotIn("`name`", out["columns"])
        # DB NULL (" ") -> JSON null; genuine empty string ("") preserved
        self.assertEqual(out["columns"]["name"], ["alice", None, ""])

    def test_schema_listing_identifiers_cleaned(self):
        # TABLES/COLUMNS/SCHEMA/COUNT must have their identifiers unquoted too (consistency with
        # DUMP_TABLE) - a regression here is the exact "X cleaned but Y not" inconsistency to avoid
        tables = api._sanitizeScanData(CONTENT_TYPE.TABLES, {"`master`": ["users", "`order`"]})
        self.assertEqual(tables, {"master": ["users", "order"]})
        columns = api._sanitizeScanData(CONTENT_TYPE.COLUMNS,
                                        {"`master`": {"users": {"id": "int", "`name`": "varchar(500)"}}})
        self.assertEqual(columns, {"master": {"users": {"id": "int", "name": "varchar(500)"}}})
        schema = api._sanitizeScanData(CONTENT_TYPE.SCHEMA, {"sys": {"w": {"`events`": "varchar(128)"}}})
        self.assertEqual(schema, {"sys": {"w": {"events": "varchar(128)"}}})
        count = api._sanitizeScanData(CONTENT_TYPE.COUNT, {"`master`": {"5": ["users"]}})
        self.assertEqual(count, {"master": {"5": ["users"]}})

    def test_identifier_unquoting_is_context_free(self):
        # all DBMS quote styles handled without Backend context (so CLI and API server agree)
        self.assertEqual(api._cleanIdentifier("`tbl`"), "tbl")     # MySQL
        self.assertEqual(api._cleanIdentifier('"tbl"'), "tbl")     # PostgreSQL/Oracle
        self.assertEqual(api._cleanIdentifier("[tbl]"), "tbl")     # MSSQL
        self.assertEqual(api._cleanIdentifier('"Price __ORD_28__USD__ORD_29__"'), "Price (USD)")
        self.assertEqual(api._cleanIdentifier('"c__ORD_22____ORD_22__d"'), 'c"d')
        self.assertEqual(api._cleanIdentifier("plain"), "plain")

    def test_other_types_pass_through(self):
        # non-TECHNIQUES/DUMP_TABLE values are returned unchanged
        self.assertEqual(api._sanitizeScanData(CONTENT_TYPE.CURRENT_USER, "root@%"), "root@%")
        self.assertEqual(api._sanitizeScanData(CONTENT_TYPE.DBS, ["a", "b"]), ["a", "b"])
        self.assertIs(api._sanitizeScanData(CONTENT_TYPE.IS_DBA, True), True)


class TestErrors(_CollectorCase):
    def test_errors_captured(self):
        self.c.execute("INSERT INTO errors VALUES(NULL, ?, ?)", (api.REPORT_TASKID, "something failed"))
        result = api._assembleData(self.c, api.REPORT_TASKID)
        self.assertEqual(result["error"], ["something failed"])


class TestWriteReportJson(_CollectorCase):
    def test_file_is_valid_json_with_meta(self):
        self._store("admin", CONTENT_TYPE.CURRENT_USER)
        saved_url = conf.get("url")
        conf.url = "http://target/?id=1"
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            api.writeReportJson(self.c, path)
            with io.open(path, encoding="utf-8") as f:   # explicit UTF-8 + closed handle (no ResourceWarning, no cp1252 on Windows)
                loaded = json.load(f)
            # core shape == API /scan/<id>/data, plus a meta wrapper
            self.assertEqual(sorted(loaded.keys()), ["data", "error", "meta", "success"])
            self.assertEqual(loaded["data"][0]["value"], "admin")
            self.assertEqual(loaded["data"][0]["type_name"], "CURRENT_USER")
            self.assertEqual(loaded["meta"]["url"], "http://target/?id=1")
            self.assertEqual(loaded["meta"]["api_version"], 2)   # MAJOR-only integer, for compatibility checks
            self.assertIn("sqlmap_version", loaded["meta"])
            self.assertIn("timestamp", loaded["meta"])
        finally:
            conf.url = saved_url
            os.remove(path)


class TestMultiTargetTaskId(_CollectorCase):
    """
    Regression coverage for issue #6123: a '-m' bulk-file run shares ONE process (and thus one
    report collector) across many targets. _storeData()'s COMPLETE-status branch deletes any
    existing row for a (taskid, content_type) key before inserting the new one, so if every
    target reused the same fixed REPORT_TASKID, a later target's TARGET/TECHNIQUES write would
    silently delete an earlier target's row of the same content_type. The fix keys each target's
    writes by kb.reportTaskId instead.
    """

    def setUp(self):
        super(TestMultiTargetTaskId, self).setUp()
        from lib.core.dump import Dump
        self._had_reportTaskId = "reportTaskId" in kb
        self._saved_reportTaskId = kb.get("reportTaskId")
        self._saved_dumper = conf.get("dumper")
        self._saved_reportCollector = conf.get("reportCollector")
        conf.dumper = Dump()
        conf.reportCollector = self.c

    def tearDown(self):
        # restore to the PRIOR STATE exactly - if the key was absent before (the common case, since
        # kb.reportTaskId is normally set lazily by a multi-target run), setting it to the saved None
        # would instead leave it explicitly present with value None, which breaks the
        # kb.get("reportTaskId", REPORT_TASKID) fallback used elsewhere (e.g. ReportErrorRecorder.emit())
        # for the rest of the test process - order-dependent flakiness, since Python 2's unittest
        # discover() does not sort tests/ (unlike Python 3's), so this class can run before
        # TestReportErrorCapture depending on the checkout's raw directory order
        if self._had_reportTaskId:
            kb.reportTaskId = self._saved_reportTaskId
        else:
            del kb.reportTaskId
        conf.dumper = self._saved_dumper
        conf.reportCollector = self._saved_reportCollector
        super(TestMultiTargetTaskId, self).tearDown()

    def test_second_target_does_not_overwrite_first(self):
        kb.reportTaskId = 1
        conf.dumper._reportData({"url": "http://host1/?id=1"}, CONTENT_TYPE.TARGET)

        kb.reportTaskId = 2
        conf.dumper._reportData({"url": "http://host2/?id=1"}, CONTENT_TYPE.TARGET)

        first = api._assembleData(self.c, 1)["data"]
        second = api._assembleData(self.c, 2)["data"]
        self.assertEqual(first[0]["value"]["url"], "http://host1/?id=1")    # not clobbered by target #2
        self.assertEqual(second[0]["value"]["url"], "http://host2/?id=1")

    def test_structured_body_is_reported(self):
        from lib.controller.controller import _targetInfo
        kb.reportTaskId = 1
        from lib.core.settings import ASTERISK_MARKER
        saved = conf.parameters, conf.data, conf.url, kb.customInjectionMark
        try:
            kb.customInjectionMark = '*'
            conf.url = "http://host/?id=1"
            conf.parameters, conf.data = {"GET": "id=1"}, '{"a": "x%sy*"}' % ASTERISK_MARKER
            self.assertEqual(_targetInfo(), {"url": "http://host/?id=1", "query": "id=1", "data": '{"a": "x*y"}'})
            conf.parameters, conf.data = {"POST": "a=1"}, "a=1"
            self.assertEqual(_targetInfo()["data"], "a=1")
            conf.parameters, conf.data = {"GET": "id=1"}, None
            self.assertIsNone(_targetInfo()["data"])
        finally:
            conf.parameters, conf.data, conf.url, kb.customInjectionMark = saved

    def test_all_results_of_the_same_run_are_kept(self):
        kb.reportTaskId = 1
        for table in ("users", "cards"):
            conf.dumper._reportData({"__infos__": {"table": table}}, CONTENT_TYPE.DUMP_TABLE)
        conf.dumper.sqlQuery("SELECT 1", ["1"])
        conf.dumper.sqlQuery("SELECT name FROM users", ["b", "a", "a"])
        for user in ("first", "second"):
            conf.dumper.currentUser(user)

        data = api._assembleData(self.c, 1)["data"]
        self.assertEqual([_["value"]["table"] for _ in data if _["type"] == CONTENT_TYPE.DUMP_TABLE], ["users", "cards"])
        self.assertEqual([_["value"] for _ in data if _["type"] == CONTENT_TYPE.SQL_QUERY], [["1"], ["b", "a", "a"]])
        self.assertEqual([_["value"] for _ in data if _["type"] == CONTENT_TYPE.CURRENT_USER], ["second"])

    def test_write_report_json_wraps_multiple_targets(self):
        kb.reportTaskId = 1
        conf.dumper._reportData({"url": "http://host1/?id=1"}, CONTENT_TYPE.TARGET)
        kb.reportTaskId = 2
        conf.dumper._reportData({"url": "http://host2/?id=1"}, CONTENT_TYPE.TARGET)

        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            api.writeReportJson(self.c, path)
            with io.open(path, encoding="utf-8") as f:
                loaded = json.load(f)
            self.assertIn("targets", loaded)
            self.assertEqual(len(loaded["targets"]), 2)
            urls = [t["data"][0]["value"]["url"] for t in loaded["targets"]]
            self.assertEqual(urls, ["http://host1/?id=1", "http://host2/?id=1"])
        finally:
            os.remove(path)

    def test_single_target_report_keeps_flat_shape(self):
        # backward compatibility: exactly one taskid -> no 'targets' wrapper, same shape as before
        kb.reportTaskId = 1
        conf.dumper._reportData({"url": "http://host1/?id=1"}, CONTENT_TYPE.TARGET)

        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            api.writeReportJson(self.c, path)
            with io.open(path, encoding="utf-8") as f:
                loaded = json.load(f)
            self.assertNotIn("targets", loaded)
            self.assertEqual(loaded["data"][0]["value"]["url"], "http://host1/?id=1")
        finally:
            os.remove(path)

    def test_error_recorded_under_active_target(self):
        import logging
        from lib.core.data import logger

        saved_level = logger.level
        logger.setLevel(logging.ERROR)
        # mute pre-existing handlers (e.g. console) but not the ReportErrorRecorder added by setUp
        muted = [(handler, handler.level) for handler in logger.handlers if not isinstance(handler, api.ReportErrorRecorder)]
        for handler, _ in muted:
            handler.setLevel(logging.CRITICAL + 1)
        try:
            kb.reportTaskId = 2
            logger.error("boom for target 2")
            self.assertTrue(any("boom for target 2" in _ for _ in api._assembleData(self.c, 2)["error"]))
            self.assertEqual(api._assembleData(self.c, 1)["error"], [])    # not attributed to target #1
        finally:
            logger.setLevel(saved_level)
            for handler, level in muted:
                handler.setLevel(level)


if __name__ == "__main__":
    unittest.main(verbosity=2)
