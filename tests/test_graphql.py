#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Offline, deterministic tests for the GraphQL injection engine. Mock oracles stand in for the
HTTP/GraphQL layer so endpoint detection, introspection parsing, slot enumeration, query
construction, and boolean/error-based detection can be exercised without a live target.
"""

import json
import re
import unittest

from _testutils import bootstrap
bootstrap()

import lib.techniques.graphql.inject as gi
from lib.utils.nonsql import grid

# --- Mock helpers -----------------------------------------------------------

MATCH = '{"data":{"user":{"id":1,"name":"luther","surname":"blisset"}}}'
NOMATCH = '{"data":{"user":null}}'
DB_ERROR = '{"errors":[{"message":"You have an error in your SQL syntax; check the manual...","path":["user"]}]}'
GQL_PARSE_ERROR = '{"errors":[{"message":"Syntax Error: Expected Name, found )","extensions":{"code":"GRAPHQL_PARSE_FAILED"}}]}'

MOCK_SCHEMA = {
    "data": {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "subscriptionType": None,
        "directives": [],
        "types": [
            {"kind": "OBJECT", "name": "Query", "fields": [
                {"name": "user", "args": [
                    {"name": "username", "defaultValue": None,
                     "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String", "ofType": None}}}
                ], "type": {"kind": "OBJECT", "name": "User", "ofType": None}},
                {"name": "byId", "args": [
                    {"name": "id", "defaultValue": None,
                     "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "Int", "ofType": None}}}
                ], "type": {"kind": "OBJECT", "name": "User", "ofType": None}},
                {"name": "login", "args": [
                    {"name": "username", "defaultValue": None,
                     "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String", "ofType": None}}},
                    {"name": "password", "defaultValue": None,
                     "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String", "ofType": None}}},
                ], "type": {"kind": "OBJECT", "name": "AuthPayload", "ofType": None}},
                {"name": "version", "args": [],
                 "type": {"kind": "SCALAR", "name": "String", "ofType": None}},
            ], "inputFields": None, "enumValues": None},
            {"kind": "SCALAR", "name": "String"},
            {"kind": "SCALAR", "name": "Int"},
            {"kind": "SCALAR", "name": "Float"},
            {"kind": "SCALAR", "name": "ID"},
            {"kind": "OBJECT", "name": "User", "fields": [
                {"name": "id", "args": [], "type": {"kind": "SCALAR", "name": "Int", "ofType": None}},
                {"name": "name", "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}},
            ], "inputFields": None, "enumValues": None},
            {"kind": "OBJECT", "name": "AuthPayload", "fields": [
                {"name": "token", "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}},
                {"name": "user", "args": [], "type": {"kind": "OBJECT", "name": "User", "ofType": None}},
            ], "inputFields": None, "enumValues": None},
        ]
    }}
}


def _slot(opType, rootName, fieldName, argName, strategy="string",
           returnKind="OBJECT", returnType="User",
           returnSel="{ id name }", allArgs=None):
    """Test helper: build a minimal Slot with sensible defaults"""
    if allArgs is None:
        argType = {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String", "ofType": None}}
        if strategy == "numeric":
            argType = {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "Int", "ofType": None}}
        elif strategy == "id_dual":
            argType = {"kind": "SCALAR", "name": "ID"}
        allArgs = [(argName, argType, None)]
    return gi.Slot(opType, rootName, fieldName, allArgs, argName, strategy,
                    returnKind, returnType, returnSel)


# --- Tests -----------------------------------------------------------------

class TestGraphqlHelpers(unittest.TestCase):
    """Unit tests for type-walking, classification, and response parsing"""

    def test_unwrap_simple_scalar(self):
        chain = gi._unwrapType({"kind": "SCALAR", "name": "String"})
        self.assertEqual(chain, [("SCALAR", "String")])

    def test_unwrap_non_null(self):
        chain = gi._unwrapType({"kind": "NON_NULL", "name": None,
                                 "ofType": {"kind": "SCALAR", "name": "String"}})
        self.assertEqual(chain, [("NON_NULL", None), ("SCALAR", "String")])

    def test_unwrap_list_non_null(self):
        chain = gi._unwrapType({"kind": "LIST", "name": None,
                                 "ofType": {"kind": "NON_NULL", "name": None,
                                            "ofType": {"kind": "OBJECT", "name": "User"}}})
        self.assertEqual(chain, [("LIST", None), ("NON_NULL", None), ("OBJECT", "User")])

    def test_classify_string(self):
        self.assertEqual(gi._classifyArg({"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "String"}}), "string")

    def test_classify_int(self):
        self.assertEqual(gi._classifyArg({"kind": "SCALAR", "name": "Int"}), "numeric")

    def test_classify_float(self):
        self.assertEqual(gi._classifyArg({"kind": "SCALAR", "name": "Float"}), "numeric")

    def test_classify_id(self):
        self.assertEqual(gi._classifyArg({"kind": "SCALAR", "name": "ID"}), "id_dual")

    def test_classify_boolean_is_none(self):
        self.assertIsNone(gi._classifyArg({"kind": "SCALAR", "name": "Boolean"}))

    def test_escape_graphql_string(self):
        self.assertEqual(gi._escapeGraphQLString('test"quote'), 'test\\"quote')
        self.assertEqual(gi._escapeGraphQLString("back\\slash"), "back\\\\slash")

    def test_is_graphql_response_with_typename(self):
        self.assertTrue(gi._isGraphQLResponse('{"data":{"__typename":"Query"}}'))

    def test_is_graphql_response_parse_error(self):
        self.assertTrue(gi._isGraphQLResponse(
            '{"errors":[{"message":"Syntax Error: Unexpected <EOF>","extensions":{"code":"GRAPHQL_PARSE_FAILED"}}]}'))

    def test_not_graphql_response(self):
        self.assertFalse(gi._isGraphQLResponse("<html><body>hello</body></html>"))
        self.assertFalse(gi._isGraphQLResponse(""))
        self.assertFalse(gi._isGraphQLResponse('{"data":{"user":{"id":1}}}'))    # no __typename, no graphql error phrasing

    def test_error_text_extraction(self):
        err = gi._errorText(DB_ERROR)
        self.assertIn("SQL syntax", err)
        self.assertIn("check the manual", err)

    def test_error_text_from_parse_failure(self):
        err = gi._errorText(GQL_PARSE_ERROR)
        self.assertIn("GRAPHQL_PARSE_FAILED", err)
        self.assertIn("Syntax Error", err)

    def test_slot_value_from_data(self):
        val = gi._slotValue(MATCH)
        self.assertIn("luther", val)
        self.assertIn("blisset", val)

    def test_slot_value_null(self):
        val = gi._slotValue(NOMATCH)
        self.assertIn("null", val)


class TestGraphqlIntrospection(unittest.TestCase):
    """Schema walking and slot enumeration"""

    def test_extract_slots(self):
        schema = MOCK_SCHEMA["data"]["__schema"]
        slots = gi._extractSlots(schema)
        names = [(s.parentType, s.fieldName, s.targetArg, s.strategy) for s in slots]
        self.assertIn(("Query", "user", "username", "string"), names)
        self.assertIn(("Query", "byId", "id", "numeric"), names)

    def test_login_has_two_args(self):
        """login(username: String!, password: String!) -- both required args should be in Slot"""
        schema = MOCK_SCHEMA["data"]["__schema"]
        slots = gi._extractSlots(schema)
        loginSlots = [s for s in slots if s.fieldName == "login"]
        self.assertEqual(len(loginSlots), 2)
        for s in loginSlots:
            self.assertEqual(len(s.allArgs), 2)       # username + password

    def test_scalar_return_has_empty_selection(self):
        """version: String -- field with no args produces no slots"""
        schema = MOCK_SCHEMA["data"]["__schema"]
        slots = gi._extractSlots(schema)
        # version has no args, so it should NOT appear in slots
        versionSlots = [s for s in slots if s.fieldName == "version"]
        self.assertEqual(len(versionSlots), 0)


class TestGraphqlBuildQuery(unittest.TestCase):
    """GraphQL query document construction from Slot + value"""

    def test_string_arg(self):
        slot = _slot("query", "Query", "user", "username", "string")
        q = gi._buildQuery(slot, "luther")
        self.assertIn('user(username:"luther")', q)
        self.assertIn("{ id name }", q)

    def test_string_injection_payload(self):
        slot = _slot("query", "Query", "user", "username", "string")
        q = gi._buildQuery(slot, "' OR '1'='1")
        self.assertIn("' OR '1'='1", q)

    def test_numeric_with_payload_is_empty(self):
        """Numeric GraphQL literals cannot carry SQL payloads; _buildQuery returns ''"""
        slot = _slot("query", "Query", "byId", "id", "numeric")
        q = gi._buildQuery(slot, "1 OR 1=1")
        self.assertEqual(q, "")

    def test_numeric_with_valid_integer(self):
        slot = _slot("query", "Query", "byId", "id", "numeric")
        q = gi._buildQuery(slot, "1")
        self.assertIn("byId(id:1)", q)

    def test_id_string(self):
        slot = _slot("query", "Query", "get", "uid", "id_dual")
        q = gi._buildQuery(slot, "abc")
        self.assertIn('get(uid:"abc")', q)

    def test_id_numeric(self):
        slot = _slot("query", "Query", "get", "uid", "id_dual")
        q = gi._buildQuery(slot, "123")
        self.assertIn("get(uid:123)", q)

    def test_two_required_args_renders_both(self):
        """login(username: String!, password: String!) -- uninjected sibling gets a default"""
        allArgs = [
            ("username", {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String", "ofType": None}}, None),
            ("password", {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String", "ofType": None}}, None),
        ]
        slot = gi.Slot("query", "Query", "login", allArgs, "password", "string",
                        "OBJECT", "AuthPayload", "{ token user { id name } }")
        q = gi._buildQuery(slot, "' OR '1'='1")
        self.assertIn("login(", q)
        self.assertIn("username:", q)       # required sibling rendered
        self.assertIn("password:", q)       # target arg rendered
        self.assertIn("' OR '1'='1", q)

    def test_mutation_wraps_with_mutation_keyword(self):
        allArgs = [
            ("id", {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "Int", "ofType": None}}, None),
            ("email", {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String", "ofType": None}}, None),
        ]
        slot = gi.Slot("mutation", "Mutation", "updateUser", allArgs, "email", "string",
                        "OBJECT", "User", "{ id name }")
        q = gi._buildQuery(slot, "x' OR '1'='1")
        self.assertTrue(q.startswith("mutation {"))


class TestGraphqlBooleanDetection(unittest.TestCase):
    """Boolean-based detection via mock oracle"""

    def setUp(self):
        self._gql = gi._gqlSend
        self._conf = gi.conf
        gi.conf = type("C", (), {"url": "http://test/graphql"})()

        pages = {"true": MATCH, "false": NOMATCH}
        def fakeSend(endpoint, query, variables=None, **kwargs):
            if "'1'='1" in query:
                return pages["true"], 200
            if "'1'='2" in query:
                return pages["false"], 200
            match = re.search(r"OR '(\d+)'>'(\d+)", query)
            if match and match.group(1) > match.group(2):
                return pages["true"], 200
            return NOMATCH, 200
        gi._gqlSend = fakeSend

    def tearDown(self):
        gi._gqlSend = self._gql
        gi.conf = self._conf

    def test_argument_dependent_result_is_not_an_oracle(self):
        # resolvers returning something made of the argument, without any SQL
        slot = _slot("query", "Query", "hello", "name", "string")
        for resolver in (lambda _: "Hello %s" % _, lambda _: re.sub(r"[^a-z0-9]+", "-", _.lower()), len, lambda _: "1=1" in re.sub("'", "", _)):
            def fakeSend(endpoint, query, variables=None, **kwargs):
                return json.dumps({"data": {"hello": resolver(re.search(r'name:"(.*)"', query).group(1))}}), 200
            gi._gqlSend = fakeSend
            self.assertIsNone(gi._detectBoolean(slot, "http://test/graphql")[0])

    def test_boolean_detected(self):
        slot = _slot("query", "Query", "user", "username", "string")
        oracleType, template, _win = gi._detectBoolean(slot, "http://test/graphql")
        self.assertIsNotNone(oracleType)
        self.assertIn("boolean-based", oracleType)

    def test_numeric_skipped(self):
        slot = _slot("query", "Query", "byId", "id", "numeric")
        oracleType, template, _win = gi._detectBoolean(slot, "http://test/graphql")
        self.assertIsNone(oracleType)

    def test_graphql_two_true_transport_failures_do_not_confirm(self):
        # the TRUE query fails transport (-> None), the FALSE succeeds: two None trues must NOT be
        # read as a reproducible page that "differs" from false (the classic fabricated confirmation)
        def fakeSend(endpoint, query, variables=None, **kwargs):
            if "'1'='1" in query:
                return None, 0            # transport failure on the true payload
            return NOMATCH, 200
        gi._gqlSend = fakeSend
        slot = _slot("query", "Query", "user", "username", "string")
        oracleType, _, _win = gi._detectBoolean(slot, "http://test/graphql")
        self.assertIsNone(oracleType)

    def test_graphql_false_page_is_replayed(self):
        # a FALSE page that does not reproduce (jitter) must not establish an oracle
        state = {"n": 0}
        def fakeSend(endpoint, query, variables=None, **kwargs):
            if "'1'='1" in query:
                return MATCH, 200
            state["n"] += 1
            if state["n"] % 2:                                    # false response is unstable (jitter)
                return '{"data":{"user":{"id":1,"name":"alpha"}}}', 200
            return '{"data":{"user":{"totally":"different","shape":"here","x":12345,"y":67890}}}', 200
        gi._gqlSend = fakeSend
        slot = _slot("query", "Query", "user", "username", "string")
        oracleType, _, _win = gi._detectBoolean(slot, "http://test/graphql")
        self.assertIsNone(oracleType)

    def test_graphql_resolver_error_false_is_not_a_boolean_oracle(self):
        # P0-3: the FALSE payload trips a stable HTTP-200 resolver error ({data:null, errors:[...]}),
        # which yields the same {"user":null} observation as a genuine false. That is NOT a boolean
        # oracle (it belongs to error-based detection) - _detectBoolean must reject the errored pair.
        def fakeSend(endpoint, query, variables=None, **kwargs):
            if "'1'='1" in query:                                 # true -> real rows
                return MATCH, 200
            return '{"data":{"user":null},"errors":[{"message":"resolver failed","path":["user"]}]}', 200
        gi._gqlSend = fakeSend
        slot = _slot("query", "Query", "user", "username", "string")
        oracleType, _, _win = gi._detectBoolean(slot, "http://test/graphql")
        self.assertIsNone(oracleType)

    def test_has_errors_and_alias_errored(self):
        self.assertTrue(gi._hasErrors('{"data":{"user":null},"errors":[{"message":"x"}]}'))
        self.assertFalse(gi._hasErrors('{"data":{"user":null}}'))
        # an alias with an error path, or an absent alias, is errored/unknown
        self.assertTrue(gi._aliasErrored('{"data":{"a0":null},"errors":[{"message":"e","path":["a0"]}]}', "a0"))
        self.assertTrue(gi._aliasErrored('{"data":{"a1":true}}', "a0"))     # a0 absent
        self.assertFalse(gi._aliasErrored('{"data":{"a0":true}}', "a0"))


class TestGraphqlErrorDetection(unittest.TestCase):
    """Error-based detection via mock oracle"""

    def setUp(self):
        self._gql = gi._gqlSend
        self._conf = gi.conf
        gi.conf = type("C", (), {"url": "http://test/graphql"})()

        def fakeSend(endpoint, query, variables=None, **kwargs):
            if "'" in query and "'1'='1" not in query:
                return DB_ERROR, 500
            return NOMATCH, 200
        gi._gqlSend = fakeSend

    def tearDown(self):
        gi._gqlSend = self._gql
        gi.conf = self._conf

    def test_error_detected(self):
        slot = _slot("query", "Query", "user", "username", "string")
        oracleType, detail, _win = gi._detectError(slot, "http://test/graphql")
        self.assertEqual(oracleType, "error-based")

    def test_report_shows_winning_error_payload_not_boolean(self):
        # boolean payloads do NOT diverge (both -> NOMATCH) so boolean detection fails; only the error
        # payloads trip a DB error. The reported reproducer must be the WINNING error payload, never the
        # generic ' OR '1'='1 boolean payload.
        def fakeSend(endpoint, query, variables=None, **kwargs):
            if "'1'='" in query:               # both boolean payloads ('1'='1 / '1'='2) -> identical, no oracle
                return NOMATCH, 200
            if "'" in query:                    # error payloads (', '', '") -> DB error
                return DB_ERROR, 500
            return NOMATCH, 200
        gi._gqlSend = fakeSend
        reports = []
        gi.conf.dumper = type("D", (), {"singleString": lambda self, m: reports.append(m)})()
        gi.conf.beep = False
        slot = _slot("query", "Query", "user", "username", "string")
        oracleType, _oracle, _detail = gi._testSlot(slot, "http://test/graphql")
        self.assertEqual(oracleType, "error-based")
        report = next(r for r in reports if "Payload:" in r)
        self.assertNotIn("'1'='1", report)                 # not the boolean payload
        self.assertIn("error-based", report)


class TestGraphqlParseRows(unittest.TestCase):
    """JSON data row parsing for in-band dumps"""

    def test_single_object(self):
        page = '{"data":{"user":{"id":1,"name":"luther","surname":"blisset"}}}'
        slot = _slot("query", "Query", "user", "username", "string")
        result = gi._parseRows(page, slot)
        self.assertIsNotNone(result)
        columns, rows = result
        self.assertIn("id", columns)
        self.assertIn("name", columns)
        self.assertEqual(rows[0][columns.index("name")], "luther")

    def test_list_of_objects(self):
        page = '{"data":{"search":[{"id":1,"name":"luther"},{"id":2,"name":"fluffy"}]}}'
        slot = _slot("query", "Query", "search", "term", "string")
        columns, rows = gi._parseRows(page, slot)
        self.assertEqual(len(rows), 2)
        names = [r[columns.index("name")] for r in rows]
        self.assertIn("luther", names)
        self.assertIn("fluffy", names)

    def test_null_returns_none(self):
        page = '{"data":{"user":null}}'
        slot = _slot("query", "Query", "user", "username", "string")
        self.assertIsNone(gi._parseRows(page, slot))

    def test_non_json_returns_none(self):
        self.assertIsNone(gi._parseRows("<html></html>", None))


class TestGraphqlGrid(unittest.TestCase):
    """ASCII table rendering"""

    def test_grid(self):
        output = grid(["id", "name"], [["1", "luther"], ["2", "fluffy"]])
        self.assertIn("id", output)
        self.assertIn("luther", output)
        self.assertIn("fluffy", output)
        self.assertIn("+-", output)
        self.assertIn("|", output)


class TestGraphqlEndpointDetection(unittest.TestCase):
    """Mock endpoint detection"""

    def setUp(self):
        self._gql = gi._gqlSend
        def fakeSend(endpoint, query, variables=None, **kwargs):
            if endpoint.endswith("/graphql") and "__typename" in query:
                return '{"data":{"__typename":"Query"}}', 200
            return 'Not Found', 404
        gi._gqlSend = fakeSend

    def tearDown(self):
        gi._gqlSend = self._gql

    def test_detect_direct_url(self):
        endpoint, page = gi._detectEndpoint("http://test/graphql", probePaths=False)
        self.assertEqual(endpoint, "http://test/graphql")

    def test_detect_via_probe(self):
        endpoint, page = gi._detectEndpoint("http://test", probePaths=True)
        self.assertEqual(endpoint, "http://test/graphql")

    def test_not_graphql_endpoint(self):
        def fakeSend(endpoint, query, variables=None, **kwargs):
            return 'Not Found', 404
        gi._gqlSend = fakeSend
        endpoint, page = gi._detectEndpoint("http://test", probePaths=True)
        self.assertIsNone(endpoint)


class TestGraphqlIntrospectionFallback(unittest.TestCase):
    """Introspection without specifiedByURL (older servers)"""

    def setUp(self):
        self._gql = gi._gqlSend
        self._conf = gi.conf
        gi.conf = type("C", (), {"url": "http://test/graphql"})()

    def tearDown(self):
        gi._gqlSend = self._gql
        gi.conf = self._conf

    def test_fallback_without_specifiedByURL(self):
        calls = []
        def fakeSend(endpoint, query, variables=None, **kwargs):
            calls.append(query)
            if "specifiedByURL" in query:
                return '{"errors":[{"message":"Unknown field specifiedByURL"}]}', 400
            return json.dumps(MOCK_SCHEMA), 200

        gi._gqlSend = fakeSend
        schema = gi._introspect("http://test/graphql")
        self.assertIsNotNone(schema)
        self.assertIn("queryType", schema)
        self.assertEqual(len(calls), 2)       # first fails, second succeeds


class TestGraphqlNestedReturnSelection(unittest.TestCase):
    """Nested return selections for object-typed fields within the return type"""

    def test_auth_payload_nested_user(self):
        """AuthPayload { token, user { id name } } -- selection must nest user sub-fields"""
        schema = MOCK_SCHEMA["data"]["__schema"]
        slots = gi._extractSlots(schema)
        loginSlots = [s for s in slots if s.fieldName == "login"]
        self.assertTrue(len(loginSlots) > 0)
        # The nested selection should include 'user { ... }' at some level
        for s in loginSlots:
            self.assertIn("token", s.returnSel)
            # user sub-fields should appear
            self.assertIn("id", s.returnSel)
            self.assertIn("name", s.returnSel)


class TestGraphqlCell(unittest.TestCase):
    """Dump-cell rendering: scalars as text, nested structures as compact JSON, null as NULL"""

    def test_scalar(self):
        self.assertEqual(gi._cell("luther"), "luther")
        self.assertEqual(gi._cell(7), "7")

    def test_null(self):
        self.assertEqual(gi._cell(None), "NULL")

    def test_nested_object_is_json_not_repr(self):
        # issue B: a nested object must not leak Python dict syntax into the dump
        self.assertEqual(gi._cell({"id": 1, "name": "luther"}), '{"id": 1, "name": "luther"}')
        self.assertEqual(gi._cell([1, 2]), "[1, 2]")


class TestGraphqlDialects(unittest.TestCase):
    """Per-DBMS SQL building blocks"""

    def test_sqlite_ordinal_and_length(self):
        d = gi.DIALECTS["SQLite"]
        self.assertEqual(d.length("x"), "LENGTH((x))")
        self.assertEqual(d.ordinal("x", 3), "UNICODE(SUBSTR((x),3,1))")

    def test_sqlite_row_handles_nulls(self):
        d = gi.DIALECTS["SQLite"]
        sql = d.row(["name", "surname"], "users", 3)
        self.assertIn("LIMIT 1 OFFSET 3", sql)                       # per-row, not a whole-table GROUP_CONCAT
        self.assertIn('COALESCE(CAST("name" AS TEXT),\'NULL\')', sql)   # column identifier quoted
        self.assertIn('FROM "users"', sql)                              # table identifier quoted

    def test_row_quotes_reserved_and_mixedcase_identifiers(self):
        # a reserved word / mixed-case / spaced / quote-bearing name must be quoted, not interpolated raw
        d = gi.DIALECTS["PostgreSQL"]
        sql = d.row(["order", 'we"ird'], "myTable", 0)
        self.assertIn('CAST("order" AS TEXT)', sql)
        self.assertIn('CAST("we""ird" AS TEXT)', sql)                  # embedded quote doubled
        d2 = gi.DIALECTS["Microsoft SQL Server"]
        self.assertIn("[order]", d2.row(["order"], "dbo.t", 0))

    def test_pgsql_schema_qualified_from(self):
        # a "schema.table" catalog name qualifies AND quotes both parts for the dump FROM
        d = gi.DIALECTS["PostgreSQL"]
        self.assertIn('FROM "secret"."users"', d.row(["id"], "secret.users", 0))
        self.assertEqual(d.fromIdent("secret.users"), '"secret"."users"')

    def test_mysql_uses_sleep_delay(self):
        d = gi.DIALECTS["MySQL"]
        self.assertIn("IF((1=1),SLEEP(5),0)", d.delay("1=1", 5))

    def test_postgresql_delay_is_boolean(self):
        # "argument of OR must be type boolean, not type integer"
        self.assertTrue(gi.DIALECTS["PostgreSQL"].delay("1=1", 5).endswith("END)=1"))

    def test_count_is_textual(self):
        # PostgreSQL and Microsoft SQL Server refuse SUBSTRING()/LEN() on a number
        exprs = []
        gi._inferCount(lambda expr: exprs.append(expr) or "1", "FROM users", "x")
        self.assertIn("CAST(COUNT(*) AS CHAR", exprs[0])

    def test_non_ascii_ordinal(self):
        self.assertNotIn("ASCII(", gi.DIALECTS["MySQL"].ordinal("x", 3))
        self.assertIn("NVARCHAR", gi.DIALECTS["Microsoft SQL Server"].row(["a"], "dbo.t", 0))

    def test_sqlite_has_no_delay(self):
        self.assertIsNone(gi.DIALECTS["SQLite"].delay)


def _dbmsTruth(dbms):
    """A truth() oracle that behaves like a real `dbms` back-end: it answers each
    dialect's fingerprint predicate by the SQL *semantics* a genuine instance would
    exhibit, keyed on the function tokens the predicate emits - never on the
    fingerprint constant itself. A predicate referencing a function the back-end does
    not implement raises an error on a real server and is therefore falsy here."""

    # Which vendor-specific tokens each back-end actually understands. A predicate is
    # true only if every vendor token it mentions belongs to this back-end (mirroring
    # an unknown function being a hard error rather than a false comparison).
    knows = {
        "SQLite": ("SQLITE_VERSION()",),
        "Microsoft SQL Server": ("@@VERSION",),
        "PostgreSQL": ("version()",),
        "MySQL": ("@@VERSION_COMMENT", "@@VERSION"),
    }
    # @@VERSION exists on both MSSQL and MySQL; the distinguishing factor is the
    # '%Microsoft%' banner match, which only an actual Microsoft server satisfies.
    vendorTokens = ("SQLITE_VERSION()", "@@VERSION_COMMENT", "@@VERSION", "version()")
    owned = knows[dbms]

    def truth(cond):
        # Any vendor token the predicate names must be implemented by this back-end,
        # else the probe errors out (falsy).
        for token in vendorTokens:
            if token in cond and token not in owned:
                # @@VERSION is shared; let the banner clause below decide instead.
                if token == "@@VERSION" and "@@VERSION_COMMENT" not in cond:
                    continue
                return False
        if not any(token in cond for token in vendorTokens):
            return False
        # @@VERSION LIKE '%Microsoft%' is only true on a real Microsoft server.
        if "@@VERSION" in cond and "Microsoft" in cond:
            return dbms == "Microsoft SQL Server"
        # version() LIKE 'PostgreSQL%' is only true on a real PostgreSQL server.
        if "version()" in cond and "PostgreSQL" in cond:
            return dbms == "PostgreSQL"
        return True

    return truth


class TestGraphqlFingerprint(unittest.TestCase):
    """DBMS fingerprinting drives off the universal truth() predicate"""

    def test_identifies_sqlite(self):
        # A SQLite-modelled oracle answers only SQLite's own probe; _fingerprint must
        # discriminate to land on SQLite rather than echo the asserted constant.
        self.assertEqual(gi._fingerprint(_dbmsTruth("SQLite")), "SQLite")

    def test_identifies_mysql(self):
        self.assertEqual(gi._fingerprint(_dbmsTruth("MySQL")), "MySQL")

    def test_identifies_mssql(self):
        # @@VERSION is shared with MySQL; only the '%Microsoft%' banner match resolves it.
        self.assertEqual(gi._fingerprint(_dbmsTruth("Microsoft SQL Server")),
                         "Microsoft SQL Server")

    def test_identifies_postgresql(self):
        self.assertEqual(gi._fingerprint(_dbmsTruth("PostgreSQL")), "PostgreSQL")

    def test_unknown_backend(self):
        self.assertIsNone(gi._fingerprint(lambda cond: False))


def _mockOracle(target):
    """A synthetic SQLite-like dialect plus truth/truthBatch closures that answer comparison and bit
    predicates against a known `target` string - lets the blind extractors be exercised without HTTP."""

    dialect = gi.Dialect(
        fingerprint="FP", delay=None, banner=None, currentUser=None, currentDb=None,
        tableFrom=None, tableCol=None, columnFrom=None, columnCol=None, paginate=None,
        length=lambda expr: "LEN(%s)" % expr,
        ordinal=lambda expr, pos: "ORD(%s,%d)" % (expr, pos),
        row=None, fromIdent=lambda table: table)

    def _value(cond):
        pos = None
        if cond.startswith("LEN("):
            value = len(target)
        else:                                          # ORD(<expr>,<pos>)
            pos = int(cond[cond.index(",") + 1:cond.rindex(")")])
            value = ord(target[pos - 1]) if pos - 1 < len(target) else 0
        return value

    def truth(cond):
        tail = cond[cond.rindex(")") + 1:]             # e.g. ">=65"
        op = re.match(r"(>=|>|=)", tail).group(1)
        num = int(tail[len(op):])
        value = _value(cond)
        return {">": value > num, ">=": value >= num, "=": value == num}[op]

    def truthBatch(conditions):
        results = []
        for cond in conditions:
            bit = re.match(r"\(ORD\(.*?,(\d+)\) & (\d+)\)>0$", cond)
            if bit:
                pos, mask = int(bit.group(1)), int(bit.group(2))
                value = ord(target[pos - 1]) if pos - 1 < len(target) else 0
                results.append((value & mask) > 0)
            else:
                results.append(truth(cond))
        return results

    return dialect, truth, truthBatch


class TestGraphqlInference(unittest.TestCase):
    """Blind value recovery: sequential bisection and bit-parallel batched extraction"""

    def test_sequential_extraction(self):
        for target in ("3.45.1", "users,creds", "db3a16990a0008a3b04707fdef6584a0", ""):
            dialect, truth, _ = _mockOracle(target)
            self.assertEqual(gi._inferExpr(truth, dialect, "EXPR"), target)

    def test_batched_extraction_matches_sequential(self):
        for target in ("3.45.1", "users,creds", "luther~~~blisset^^^fluffy~~~bunny"):
            dialect, truth, truthBatch = _mockOracle(target)
            self.assertEqual(gi._inferExprBatched(truthBatch, truth, dialect, "EXPR"), target)

    def test_batched_empty(self):
        dialect, truth, truthBatch = _mockOracle("")
        self.assertEqual(gi._inferExprBatched(truthBatch, truth, dialect, "EXPR"), "")

    def test_inconclusive_truth_aborts_value_not_fabricates(self):
        # a persistently-inconclusive oracle must abort the value (None), never coerce to false bits
        dialect = gi.DIALECTS["SQLite"]

        def truth(cond):
            raise gi.InconclusiveError()

        def truthBatch(conds):
            raise gi.InconclusiveError()

        self.assertIsNone(gi._inferExpr(truth, dialect, "EXPR"))
        self.assertIsNone(gi._inferExprBatched(truthBatch, truth, dialect, "EXPR"))

    def test_make_oracle_batch_transport_failure_raises_not_false(self):
        # a FAILED batch request must raise InconclusiveError, NOT decay into a list of False bits
        # (which would silently corrupt every value extracted through the batch path)
        slot = _slot("query", "Query", "user", "username", "string")
        MATCHV = '{"data":{"user":{"id":1,"name":"luther"}}}'
        NOMATCHV = '{"data":{"user":null}}'
        saved = gi._gqlSend
        try:
            def fakeSend(endpoint, query, variables=None, **kwargs):
                if "1=1" in query:
                    return MATCHV, 200
                if "1=2" in query:
                    return NOMATCHV, 200
                return MATCHV, 200
            gi._gqlSend = fakeSend
            truth, truthBatch = gi._makeOracle(slot, "http://test/graphql")
            self.assertIsNotNone(truth)

            # now make the batch endpoint fail transport -> must raise, not return [False, ...]
            gi._gqlSend = lambda endpoint, query, variables=None: (None, 0)
            self.assertRaises(gi.InconclusiveError, truthBatch, ["1=1", "1=2"])
        finally:
            gi._gqlSend = saved


class TestGraphqlDumpTable(unittest.TestCase):
    """Whole-table dump: column list + COUNT(*) + one row-scalar per ordinal offset"""

    def test_dump_table(self):
        d = gi.DIALECTS["SQLite"]
        colFrom = d.columnFrom("users")
        responses = {
            # columns are enumerated by ordinal position (COUNT + per-index), like rows
            "(SELECT CAST(COUNT(*) AS CHAR(10)) %s)" % colFrom: "2",
            "(SELECT %s %s %s)" % (d.columnCol, colFrom, d.paginate(d.columnCol, 0)): "id",
            "(SELECT %s %s %s)" % (d.columnCol, colFrom, d.paginate(d.columnCol, 1)): "name",
            "(SELECT CAST(COUNT(*) AS CHAR(10)) FROM %s)" % d.fromIdent("users"): "2",
            d.row(["id", "name"], "users", 0): "1~~~null",
            d.row(["id", "name"], "users", 1): "2~~~luther",
        }

        def infer(expr, maxLen=gi.MAX_LENGTH):
            return responses.get(expr)

        columns, rows = gi._dumpTable(infer, d, "users")
        self.assertEqual(columns, ["id", "name"])
        self.assertEqual(rows, [["1", "null"], ["2", "luther"]])


class TestGraphqlMakeOracle(unittest.TestCase):
    """Universal truth()/truthBatch() primitive built from a slot's true/false contrast"""

    USER_OBJ = {"id": 1, "name": "luther", "surname": "blisset"}

    def setUp(self):
        self._gql = gi._gqlSend

        def fakeSend(endpoint, query, variables=None, **kwargs):
            if "a0:" in query:                                 # batched, aliased request
                data = {}
                for m in re.finditer(r'(a\d+):\w+\(\w+:"[^"]*\((1=1|1=2)\)', query):
                    data[m.group(1)] = self.USER_OBJ if m.group(2) == "1=1" else None
                return json.dumps({"data": data}), 200
            if "(1=1)" in query:
                return json.dumps({"data": {"user": self.USER_OBJ}}), 200
            return json.dumps({"data": {"user": None}}), 200

        gi._gqlSend = fakeSend

    def tearDown(self):
        gi._gqlSend = self._gql

    def test_truth_primitive(self):
        slot = _slot("query", "Query", "user", "username", "string")
        truth, truthBatch = gi._makeOracle(slot, "http://test/graphql")
        self.assertIsNotNone(truth)
        self.assertTrue(truth("1=1"))
        self.assertFalse(truth("1=2"))

    def test_batched_truth(self):
        slot = _slot("query", "Query", "user", "username", "string")
        _, truthBatch = gi._makeOracle(slot, "http://test/graphql")
        self.assertEqual(truthBatch(["1=1", "1=2", "1=1"]), [True, False, True])


class TestGraphqlSelection(unittest.TestCase):
    def test_field_with_required_argument_is_not_selected(self):
        string, obj = {"kind": "SCALAR", "name": "String"}, {"kind": "OBJECT", "name": "User"}
        size = [{"name": "size", "defaultValue": None, "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "Int"}}}]
        optional = [{"name": "size", "defaultValue": None, "type": {"kind": "SCALAR", "name": "Int"}}]
        schema = {"queryType": {"name": "Query"}, "types": [
            {"kind": "OBJECT", "name": "Query", "fields": [{"name": "user", "type": obj, "args": [{"name": "name", "type": string}]}]},
            {"kind": "OBJECT", "name": "User", "fields": [{"name": "nick", "type": string, "args": []}, {"name": "icon", "type": string, "args": optional}, {"name": "avatar", "type": string, "args": size}, {"name": "friend", "type": obj, "args": size}]}]}
        self.assertEqual(gi._extractSlots(schema)[0].returnSel, "{ nick icon }")

    def test_introspection_reaches_nested_list_type(self):
        # [String!]! consists of 4 levels
        from lib.core.settings import GRAPHQL_INTROSPECTION_QUERY
        self.assertTrue(all(_.count("kind name") == 4 for _ in re.findall(r"(?m)^ {8}type \{.+", GRAPHQL_INTROSPECTION_QUERY)))


class TestVulnserverGraphqlParser(unittest.TestCase):
    """The vulnserver's selection parser must survive aliased batches and bracketed payloads"""

    def setUp(self):
        from extra.vulnserver import vulnserver
        self.vs = vulnserver

    def test_match_skips_quoted_brackets(self):
        text = 'user(username:"x\' OR (1=1)-- "){ id }'
        end = self.vs._graphql_match(text, text.index("("))
        self.assertEqual(text[end - 1], ")")          # the args close-paren, not one inside the string

    def test_single_field(self):
        sels = self.vs._graphql_selections('user(username:"luther"){ id name }')
        self.assertEqual(sels, [(None, "user", 'username:"luther"')])

    def test_aliased_batch_with_payloads(self):
        body = 'a0:user(username:"x\' OR (1=1)-- "){ id } a1:user(username:"x\' OR (1=2)-- "){ id }'
        sels = self.vs._graphql_selections(body)
        self.assertEqual([(a, f) for a, f, _ in sels], [("a0", "user"), ("a1", "user")])
        self.assertIn("(1=1)", sels[0][2])
        self.assertIn("(1=2)", sels[1][2])

    def test_nested_selection_set(self):
        sels = self.vs._graphql_selections('login(username:"a", password:"b"){ token user { id name } }')
        self.assertEqual(len(sels), 1)
        self.assertEqual(sels[0][1], "login")


class TestGraphqlMutationPlanner(unittest.TestCase):
    """Mutation slots are auto-tested (read-like ranked first), impact-classified, dry-run preferred."""

    def test_impact_classification(self):
        self.assertEqual(gi._mutationImpact("login"), "read-like")
        self.assertEqual(gi._mutationImpact("verifyToken"), "read-like")
        self.assertEqual(gi._mutationImpact("createUser"), "write-like")
        self.assertEqual(gi._mutationImpact("deletePost"), "write-like")
        self.assertEqual(gi._mutationImpact("frobnicate"), "unknown")

    def test_mixed_names_are_write_like_not_read_like(self):
        # a read-like substring must NOT mask a write token in the same (camelCase/snake) name
        for name in ("updateUserPreview", "previewDeleteUser", "getAndDeleteUser", "createSession",
                     "validateAndRemoveUser", "preview_delete_user", "get-and-delete-user"):
            self.assertEqual(gi._mutationImpact(name), "write-like", name)
        # genuine read-like names stay read-like
        for name in ("login", "verifyToken", "previewReport", "checkSession", "fetchToken"):
            self.assertEqual(gi._mutationImpact(name), "read-like", name)

    def test_ranking_puts_read_like_first_write_like_last(self):
        slots = [_slot("mutation", "Mutation", "deleteUser", "id"),
                 _slot("mutation", "Mutation", "frobnicate", "x"),
                 _slot("mutation", "Mutation", "login", "username")]
        ranked = [s.fieldName for s in gi._rankMutations(slots)]
        self.assertEqual(ranked[0], "login")            # read-like first
        self.assertEqual(ranked[-1], "deleteUser")      # write-like last

    def test_write_like_mutation_not_auto_enumerated(self):
        # a write-like mutation is NOT eligible as the bulk-enumeration oracle (non-persistence
        # unverified), whereas a read-like one is. This is the gate graphqlScan applies.
        createSlot = _slot("mutation", "Mutation", "createUser", "name")
        loginSlot = _slot("mutation", "Mutation", "login", "username")
        self.assertFalse(gi._mutationImpact("createUser") == "read-like" or gi._dryRunVerified(createSlot, "http://x"))
        self.assertTrue(gi._mutationImpact("login") == "read-like" or gi._dryRunVerified(loginSlot, "http://x"))
        self.assertFalse(gi._dryRunVerified(createSlot, "http://x"))   # no automatic non-persistence proof

    def test_mutation_oracle_is_never_batched(self):
        # a mutation must NOT return truthBatch: aliased batching executes the write resolver once per
        # alias (many writes per request). A boolean-diverging mutation slot yields (truth, None).
        MATCHV = '{"data":{"createUser":{"id":1,"name":"luther"}}}'
        NOMATCHV = '{"data":{"createUser":null}}'
        saved = gi._gqlSend
        try:
            gi._gqlSend = lambda endpoint, query, variables=None: (MATCHV if "1=1" in query else NOMATCHV, 200)
            slot = _slot("mutation", "Mutation", "createUser", "name", "string")
            truth, truthBatch = gi._makeOracle(slot, "http://test/graphql")
            self.assertIsNotNone(truth)
            self.assertIsNone(truthBatch)               # batching disabled for mutations
        finally:
            gi._gqlSend = saved

    def test_dryrun_flag_forced_true_even_when_optional(self):
        # an optional Boolean 'dryRun' sibling is normally omitted; for a mutation probe it is forced
        # true so the write does not commit
        allArgs = [
            ("name", {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String", "ofType": None}}, None),
            ("dryRun", {"kind": "SCALAR", "name": "Boolean"}, None),
        ]
        slot = gi.Slot("mutation", "Mutation", "createUser", allArgs, "name", "string",
                        "OBJECT", "User", "{ id }")
        q = gi._buildQuery(slot, "x")
        self.assertIn("dryRun:true", q)


class TestGraphqlSiblingDefaults(unittest.TestCase):
    """Required sibling arguments must use their real type, not be hardcoded as strings"""

    def test_numeric_sibling_not_quoted(self):
        """field(name: String!, limit: Int!) -- injecting 'name' renders limit:0, not limit:\"0\""""
        allArgs = [
            ("name", {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String", "ofType": None}}, None),
            ("limit", {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "Int", "ofType": None}}, None),
        ]
        slot = gi.Slot("query", "Query", "search", allArgs, "name", "string",
                        "OBJECT", "User", "{ id }")
        q = gi._buildQuery(slot, "' OR '1'='1")
        self.assertIn("limit:0", q)
        self.assertNotIn('limit:"0"', q)

    def test_boolean_sibling_uses_native_syntax(self):
        """field(name: String!, active: Boolean!) -- a required Boolean renders as the native `false`
        literal, NOT the quoted string "x" (which would make the whole query fail to parse)"""
        allArgs = [
            ("name", {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String", "ofType": None}}, None),
            ("active", {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "Boolean", "ofType": None}}, None),
        ]
        slot = gi.Slot("query", "Query", "toggle", allArgs, "name", "string",
                        "OBJECT", "User", "{ id }")
        q = gi._buildQuery(slot, "test")
        self.assertIn('active:false', q)
        self.assertNotIn('active:"x"', q)

    def test_optional_sibling_is_omitted(self):
        """field(name: String!, verbose: Boolean) -- an OPTIONAL sibling with no default is omitted,
        not filled with a bogus sentinel that would invalidate the query"""
        allArgs = [
            ("name", {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "String", "ofType": None}}, None),
            ("verbose", {"kind": "SCALAR", "name": "Boolean"}, None),
        ]
        slot = gi.Slot("query", "Query", "toggle", allArgs, "name", "string",
                        "OBJECT", "User", "{ id }")
        q = gi._buildQuery(slot, "test")
        self.assertNotIn("verbose", q)


class TestGraphqlScalarReturnSelection(unittest.TestCase):
    """Scalar and list-of-scalar returns must not get a spurious {__typename} selection"""

    def test_scalar_return_has_no_selection(self):
        """version(format: String): String -- no sub-selection"""
        allArgs = [
            ("format", {"kind": "SCALAR", "name": "String"}, None),
        ]
        slot = gi.Slot("query", "Query", "version", allArgs, "format", "string",
                        "SCALAR", "String", None)
        q = gi._buildQuery(slot, "json")
        self.assertIn('version(format:"json")', q)
        self.assertNotIn("{", q.split(")")[1] if ")" in q else q)

    def test_list_of_scalars_has_no_selection(self):
        """tags(prefix: String): [String] -- no sub-selection"""
        allArgs = [
            ("prefix", {"kind": "SCALAR", "name": "String"}, None),
        ]
        slot = gi.Slot("query", "Query", "tags", allArgs, "prefix", "string",
                        "SCALAR", "String", None)
        q = gi._buildQuery(slot, "a")
        self.assertIn('tags(prefix:"a")', q)
        self.assertNotIn("{", q.split(")")[1] if ")" in q else q)


class TestGraphqlUnicodeSafety(unittest.TestCase):
    """All string conversions must be safe under Python 2 and 3 for non-ASCII data"""

    def test_escape_graphql_string_unicode(self):
        escaped = gi._escapeGraphQLString(u"caf\xe9")
        self.assertIn("caf", escaped)

    def test_error_text_unicode(self):
        page = u'{"errors":[{"message":"caf\xe9","extensions":{"code":"SYNTAX_ERROR"}}]}'
        text = gi._errorText(page)
        self.assertIn("caf", text)

    def test_cell_unicode(self):
        self.assertIn("caf", gi._cell(u"caf\xe9"))


class TestGraphqlSuggestionRecovery(unittest.TestCase):
    """G1: schema recovery from 'Did you mean' suggestions when introspection is disabled."""

    def setUp(self):
        self._gql = gi._gqlSend

    def tearDown(self):
        gi._gqlSend = self._gql

    def test_harvest_suggestions_both_quote_styles(self):
        # graphql-js uses double quotes; some servers use single quotes + Oxford 'or'
        self.assertEqual(
            gi._harvestSuggestions('Cannot query field "x" on type "Query". Did you mean "user" or "search"?'),
            ["user", "search"])
        self.assertEqual(
            gi._harvestSuggestions("Cannot query field 'x' on type 'Query'. Did you mean 'user', 'me', or 'node'?"),
            ["user", "me", "node"])
        self.assertEqual(gi._harvestSuggestions("no suggestion here"), [])

    def test_suggest_fields_from_validation_errors(self):
        # An unknown field elicits the closest real field names (graphql-js phrasing)
        def fake(endpoint, query, variables=None):
            if "{ user }" in query or "{user}" in query:
                return '{"data":{"user":null}}', 200          # 'user' is a real (resolving) field
            return ('{"errors":[{"message":"Cannot query field \\"%s\\" on type \\"Query\\". '
                    'Did you mean \\"user\\", \\"search\\" or \\"login\\"?"}]}'
                    % "zz", 200)
        gi._gqlSend = fake
        fields = gi._suggestFields("http://t/graphql", "query")
        for expected in ("user", "search", "login"):
            self.assertIn(expected, fields)

    def test_suggest_args_from_unknown_argument(self):
        def fake(endpoint, query, variables=None):
            return ('{"errors":[{"message":"Unknown argument \\"zz\\" on field \\"Query.user\\". '
                    'Did you mean \\"username\\"?"}]}', 200)
        gi._gqlSend = fake
        self.assertIn("username", gi._suggestArgs("http://t/graphql", "query", "user"))

    def test_introspect_via_suggestions_builds_slots(self):
        def fake(endpoint, query, variables=None):
            # introspection-style queries already filtered upstream; here every unknown field
            # yields the same suggestion set, and 'search' resolves as a real field
            if "{ search }" in query or "{search}" in query:
                return '{"data":{"search":[]}}', 200
            if "Unknown argument" in query:   # never matches; args fall back to wordlist
                return '{}', 200
            return ('{"errors":[{"message":"Cannot query field \\"zz\\" on type \\"Query\\". '
                    'Did you mean \\"search\\"?"}]}', 200)
        gi._gqlSend = fake
        slots = gi._introspectViaSuggestions("http://t/graphql")
        self.assertIsNotNone(slots)
        self.assertTrue(any(s.fieldName == "search" for s in slots))
        self.assertTrue(all(s.strategy == "string" for s in slots))

    def test_introspect_via_suggestions_none_without_suggestions(self):
        def fake(endpoint, query, variables=None):
            return '{"errors":[{"message":"Syntax Error: unexpected token"}]}', 200
        gi._gqlSend = fake
        self.assertIsNone(gi._introspectViaSuggestions("http://t/graphql"))


if __name__ == "__main__":
    unittest.main()
