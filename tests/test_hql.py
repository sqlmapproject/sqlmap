#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Offline, deterministic tests for the HQL/JPQL (Hibernate ORM) injection engine. Mock
oracles stand in for the HTTP/ORM layer so detection, fingerprinting, entity leakage,
blind attribute enumeration, value extraction and output formatting can be exercised
without a live Hibernate target.
"""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
from _testutils import compared
bootstrap()

import lib.techniques.hql.inject as hql
from lib.utils.nonsql import grid


class TestHelpers(unittest.TestCase):
    def test_ratio(self):
        self.assertGreater(hql._ratio("abc", "abc"), 0.9)
        self.assertLess(hql._ratio("abc", "xyz"), 0.5)

    def test_is_error(self):
        self.assertTrue(hql._isError("org.hibernate.query.SyntaxException: token recognition error at: '''"))
        self.assertTrue(hql._isError("org.hibernate.query.sqm.UnknownEntityException: Could not resolve root entity 'Ghost'"))
        self.assertFalse(hql._isError("normal page content"))

    def test_backend_from_error(self):
        self.assertEqual(hql._backendFromError("org.hibernate.query.SemanticException: boom"), "Hibernate")
        self.assertIsNotNone(hql._backendFromError("org.eclipse.persistence.exceptions.JPQLException"))
        self.assertIsNone(hql._backendFromError("plain page"))

    def test_entity_from_error(self):
        self.assertEqual(hql._entityFromError("Could not resolve attribute 'zzz' of 'lab.App$Member'"), "lab.App$Member")
        self.assertEqual(hql._entityFromError("Could not resolve root entity 'Ghost'"), "Ghost")
        self.assertIsNone(hql._entityFromError("nothing here"))

    def test_short_entity(self):
        self.assertEqual(hql._shortEntity("lab.App$Member"), "Member")
        self.assertEqual(hql._shortEntity("com.acme.model.User"), "User")
        self.assertEqual(hql._shortEntity("User"), "User")


class TestOriginalValue(unittest.TestCase):
    def setUp(self):
        self.originalParameters = hql.conf.parameters
        self.originalParamDict = hql.conf.paramDict

    def tearDown(self):
        hql.conf.parameters = self.originalParameters
        hql.conf.paramDict = self.originalParamDict

    def test_original_value_parsed_from_raw_query_string(self):
        hql.conf.parameters = {"GET": "id=1&name=alice"}
        self.assertEqual(hql._originalValue("GET", "name"), "alice")

    def test_original_value_falls_back_to_param_dict(self):
        hql.conf.parameters = {}
        hql.conf.paramDict = {"GET": {"name": "bob"}}
        self.assertEqual(hql._originalValue("GET", "name"), "bob")

    def test_original_value_missing_returns_empty(self):
        hql.conf.parameters = {}
        hql.conf.paramDict = {}
        self.assertEqual(hql._originalValue("GET", "nope"), "")


class TestBoundary(unittest.TestCase):
    def test_wrap_string(self):
        b = hql.Boundary("' OR ", " OR '1'='2", True)
        self.assertEqual(hql._wrap("SEN", b, "1=1"), "SEN' OR 1=1 OR '1'='2")

    def test_base_sentinel_vs_numeric(self):
        self.assertEqual(hql._base(hql.Boundary("' OR ", " OR '1'='2", True), "x"), hql.SENTINEL)
        self.assertEqual(hql._base(hql.Boundary(" OR ", "", False), "5"), "-1")

    def test_scalar_casts_attribute(self):
        expr = hql._scalar("Member", "LENGTH(CAST(_h.id AS string))", "id")
        self.assertIn("CAST(_h.id AS string)", expr)
        self.assertIn("FROM Member _h", expr)
        self.assertIn("MIN(_h2.id)", expr)


class TestDetection(unittest.TestCase):
    def setUp(self):
        self.original = hql._send

    def tearDown(self):
        hql._send = self.original

    def test_boolean_detection(self):
        # TRUE payloads return rows, FALSE payloads return an empty (but stable) page
        def mock(place, parameter, value):
            if "OR '1'='1" in value or "OR 1=1" in value or compared(value):
                return "<html><body><div>alice</div><div>bob</div></body></html>"
            return "<html><body></body></html>"
        hql._send = mock
        template, payload, boundary = hql._detectBoolean("GET", "name")
        self.assertIsNotNone(template)
        self.assertIn("OR '1'='1", payload)
        self.assertTrue(boundary.sentinel)

    def test_no_detection_when_static(self):
        hql._send = lambda place, parameter, value: "<html>same</html>"
        template, _, _ = hql._detectBoolean("GET", "name")
        self.assertIsNone(template)

    def test_confirm_hql_battery_on_orm(self):
        # a Hibernate back-end evaluates str(): str(1)='1' true, str(1)='2' false -> diverges -> HQL
        # confirmed with no error leakage
        def mock(place, parameter, value):
            return "<html><div>row</div></html>" if "str(1)='1'" in value else "<html></html>"
        hql._send = mock
        boundary = hql.Boundary("' OR ", " OR '1'='2", True)
        self.assertTrue(hql._confirmHql("GET", "name", boundary, "x"))

    def test_confirm_hql_battery_rejects_plain_sql(self):
        # a raw-SQL back-end has no str() function -> the payload ERRORS on both sides -> no divergence
        def mock(place, parameter, value):
            if "str(" in value:
                return "You have an error in your SQL syntax; no such function: str"
            return "<html><div>row</div></html>"
        hql._send = mock
        boundary = hql.Boundary("' OR ", " OR '1'='2", True)
        self.assertFalse(hql._confirmHql("GET", "name", boundary, "x"))

    def test_confirm_hql_battery_rejects_sqlite_flexible_cast(self):
        # SQLite accepts arbitrary CAST type names, so CAST(1 AS string)='1' is TRUE on plain SQLite;
        # the battery must NOT use cast aliases and must NOT confirm HQL here (str() has no SQLite fn ->
        # errors -> no divergence). This is the exact P0-3 false-positive being guarded against.
        def mock(place, parameter, value):
            if "str(" in value:                                   # SQLite: no such function -> error
                return "SQLite error: no such function: str"
            if "CAST(1 AS string)='1'" in value:                  # SQLite WOULD accept this as true...
                return "<html><div>row</div></html>"
            return "<html></html>"
        hql._send = mock
        boundary = hql.Boundary("' OR ", " OR '1'='2", True)
        self.assertFalse(hql._confirmHql("GET", "name", boundary, "x"))   # ...but the battery no longer uses casts


class TestHttpErrorBodies(unittest.TestCase):
    """ORM parser diagnostics commonly arrive with HTTP 500; error/entity probes must inspect those
    bodies even though the boolean oracle must still reject 5xx as a sample."""

    def setUp(self):
        self._saved = (hql.conf.get("parameters"), hql.conf.get("paramDict"), hql.conf.get("delay"), hql.conf.get("verbose"), hql.Request.__dict__["getPage"])
        hql.conf.parameters = {"GET": "name=alice"}
        hql.conf.paramDict = {"GET": {"name": "alice"}}
        hql.conf.delay = 0
        hql.conf.verbose = 0

    def tearDown(self):
        hql.conf.parameters, hql.conf.paramDict, hql.conf.delay, hql.conf.verbose, hql.Request.getPage = self._saved

    def _installServer(self, normal="<html>ok</html>", error="org.hibernate.query.SyntaxException: unexpected token", errorCode=500):
        def getPage(**kwargs):
            raw = hql.conf.parameters.get("GET", "")
            value = raw.split("=", 1)[1] if "=" in raw else raw
            if value == "alice":
                return (normal, {}, 200)
            return (error, {}, errorCode)
        hql.Request.getPage = staticmethod(getPage)

    def test_default_send_rejects_5xx_error_body(self):
        self._installServer()
        self.assertIsNone(hql._send("GET", "name", "alice'"))

    def test_probe_error_inspects_5xx_orm_diagnostic(self):
        self._installServer()
        backend, page = hql._probeError("GET", "name")
        self.assertEqual(backend, "Hibernate")
        self.assertIn("SyntaxException", page)

    def test_leak_entity_inspects_5xx_diagnostic(self):
        self._installServer(error="Could not resolve attribute 'xyz' of 'com.app.User'", errorCode=503)
        boundary = hql.Boundary("' OR ", " OR '1'='2", True)
        self.assertEqual(hql._leakEntity("GET", "name", boundary, "alice"), "com.app.User")


def _recordOracle(record, entity="Member"):
    """Build a truth(predicate) that answers the LENGTH/SUBSTRING/EXISTS predicates
    the engine emits, evaluated against an in-memory record dict."""

    def truth(predicate):
        # entity brute / attribute existence
        m = re.search(r"FROM (\w+) _h", predicate)
        if m and m.group(1) != entity:
            return False
        # entity brute: EXISTS(SELECT 1 FROM <entity> _h)
        if re.search(r"EXISTS\(SELECT 1 FROM \w+ _h\)", predicate):
            return True
        # attribute existence: EXISTS(SELECT _h.<attr> FROM <entity> _h)
        m = re.search(r"SELECT _h\.(\w+) FROM", predicate)
        if m:
            return m.group(1) in record
        # length: LENGTH(CAST(_h.<attr> AS string)) ... >= N
        if "LENGTH" in predicate:
            m = re.search(r"CAST\(_h\.(\w+) AS string\)", predicate)
            n = re.search(r">=(\d+)", predicate)
            if m and n:
                return len(str(record.get(m.group(1), ""))) >= int(n.group(1))
        # char: LOCATE(SUBSTRING(CAST(_h.<attr> AS string),<pos>,1),'<lit>') ... >=<N>
        if "LOCATE" in predicate:
            m = re.search(r"SUBSTRING\(CAST\(_h\.(\w+) AS string\),(\d+),1\),'([^']*)'", predicate)
            n = re.search(r">=(\d+)\s*$", predicate)
            if m and n:
                attr, pos, literal = m.group(1), int(m.group(2)), m.group(3)
                value = str(record.get(attr, ""))
                index = (literal.find(value[pos - 1]) + 1) if pos <= len(value) else 0
                return index >= int(n.group(1))
        return False

    return truth


class TestExtraction(unittest.TestCase):
    def setUp(self):
        self.record = {"id": "1", "name": "alice", "secret": "s3cr3t-alice", "role": "admin"}
        self.truth = _recordOracle(self.record)

    def test_brute_entities(self):
        self.assertEqual(hql._bruteEntities(self.truth), ["Member"])

    def test_enum_fields(self):
        fields = hql._enumFields(self.truth, "Member")
        for expected in ("id", "name", "secret", "role"):
            self.assertIn(expected, fields)

    def test_infer_string_value(self):
        self.assertEqual(hql._inferValue(self.truth, "Member", "name", "id"), "alice")

    def test_infer_secret_with_symbols(self):
        self.assertEqual(hql._inferValue(self.truth, "Member", "secret", "id"), "s3cr3t-alice")

    def test_infer_numeric_via_cast(self):
        self.assertEqual(hql._inferValue(self.truth, "Member", "id", "id"), "1")

    def test_infer_absent_attribute_empty(self):
        self.assertEqual(hql._inferValue(self.truth, "Member", "nope", "id"), "")

    def test_infer_inconclusive_aborts_value(self):
        """A truth() that stays INCONCLUSIVE must abort the value (return None) rather than emit a
        length/char chosen from an ambiguous bit."""
        from lib.utils.nonsql import InconclusiveError

        def inconclusiveTruth(predicate):
            raise InconclusiveError()

        self.assertIsNone(hql._inferValue(inconclusiveTruth, "Member", "name", "id"))


def _multiOracle(records):
    """Row-aware oracle: honors the "_h2.<pin> > <after>" walk bound by selecting the
    smallest-id record strictly greater than `after`."""

    def pick(predicate):
        m = re.search(r"_h2\.\w+>(\d+)", predicate)
        after = int(m.group(1)) if m else None
        cands = [r for r in records if after is None or int(r["id"]) > after]
        return min(cands, key=lambda r: int(r["id"])) if cands else None

    def truth(predicate):
        if re.search(r"EXISTS\(SELECT 1 FROM \w+ _h\)", predicate):
            return True
        m = re.search(r"EXISTS\(SELECT _h\.(\w+) FROM", predicate)
        if m:
            return m.group(1) in records[0]
        rec = pick(predicate)
        if rec is None:
            return False
        if "LENGTH" in predicate:
            m = re.search(r"CAST\(_h\.(\w+) AS string\)", predicate)
            n = re.search(r">=(\d+)", predicate)
            if m and n:
                return len(str(rec.get(m.group(1), ""))) >= int(n.group(1))
        if "LOCATE" in predicate:
            m = re.search(r"SUBSTRING\(CAST\(_h\.(\w+) AS string\),(\d+),1\),'([^']*)'", predicate)
            n = re.search(r">=(\d+)\s*$", predicate)
            if m and n:
                value = str(rec.get(m.group(1), ""))
                pos, literal = int(m.group(2)), m.group(3)
                index = (literal.find(value[pos - 1]) + 1) if pos <= len(value) else 0
                return index >= int(n.group(1))
        return False

    return truth


class TestMultiRow(unittest.TestCase):
    def setUp(self):
        self.records = [
            {"id": "1", "name": "alice", "role": "admin"},
            {"id": "2", "name": "bob", "role": "user"},
            {"id": "5", "name": "carol", "role": "staff"},
        ]
        self.truth = _multiOracle(self.records)

    def _walk(self, fields, pin):
        rows, after = [], None
        for _ in range(20):
            pinValue = hql._inferValue(self.truth, "Member", pin, pin, after)
            if not pinValue:
                break
            record = {pin: pinValue}
            for field in fields:
                if field != pin:
                    record[field] = hql._inferValue(self.truth, "Member", field, pin, after)
            rows.append(record)
            if not re.match(r"\A\d+\Z", pinValue):
                break
            after = pinValue
        return rows

    def test_walks_all_rows_in_order(self):
        rows = self._walk(["id", "name", "role"], "id")
        self.assertEqual([r["name"] for r in rows], ["alice", "bob", "carol"])
        self.assertEqual([r["id"] for r in rows], ["1", "2", "5"])
        self.assertEqual(rows[2]["role"], "staff")


class TestGrid(unittest.TestCase):
    def test_grid(self):
        out = grid(["id", "name"], [["1", "alice"]])
        self.assertIn("alice", out)
        self.assertIn("+--", out)


class TestConclusion(unittest.TestCase):
    def test_no_contradiction_without_oracle(self):
        # confirmed injection (without usable extraction) followed by "no parameter appears to be injectable"
        messages = []

        class _Logger(object):
            def __getattr__(self, name):
                return messages.append

        names = ("_probeError", "_detectBoolean", "_leakEntity", "_makeOracle", "_originalValue", "skipParameter", "logger", "conf", "reportFinding")
        old = dict((_, getattr(hql, _)) for _ in names)
        try:
            hql._probeError = lambda *args: ("Hibernate", "")
            hql._detectBoolean = lambda *args: ("x", "' OR '1'='1", None)
            hql._leakEntity = hql._makeOracle = lambda *args: None
            hql._originalValue = lambda *args: "x"
            hql.skipParameter = lambda *args: False
            hql.logger = _Logger()
            hql.conf = type("C", (), {"paramDict": {"GET": {"q": "x"}}, "beep": False})()
            hql.reportFinding = lambda *args: None
            hql.hqlScan()
        finally:
            for _ in old:
                setattr(hql, _, old[_])

        self.assertTrue(any("is vulnerable to HQL injection" in _ for _ in messages))
        self.assertFalse(any("no parameter appears" in _ for _ in messages))


if __name__ == "__main__":
    unittest.main()
