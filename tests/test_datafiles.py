#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Repo / data-file invariants - the cheap structural guards that catch whole
bug classes seen this session: tamper contract, per-DBMS query-tag coverage,
errors.xml regex compilation, XML well-formedness, and source ASCII-safety
(the py2 'no coding header' constraint).
"""

import os
import re
import sys
import glob
import importlib
import sqlite3
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, ROOT
bootstrap()


class TestTamperContract(unittest.TestCase):
    def test_every_tamper_has_contract(self):
        names = [os.path.basename(f)[:-3] for f in glob.glob(os.path.join(ROOT, "tamper", "*.py"))
                 if not f.endswith("__init__.py")]
        self.assertGreater(len(names), 50)  # sanity: we expect ~70
        for name in names:
            mod = importlib.import_module("tamper.%s" % name)
            self.assertTrue(callable(getattr(mod, "tamper", None)), msg="%s: no tamper()" % name)
            self.assertTrue(hasattr(mod, "__priority__"), msg="%s: no __priority__" % name)
            # dependencies() is OPTIONAL (e.g. randomcomments omits it); if present it must be callable
            dep = getattr(mod, "dependencies", None)
            self.assertTrue(dep is None or callable(dep), msg="%s: non-callable dependencies" % name)

    def test_every_tamper_priority_is_valid(self):
        # __priority__ must be one of the PRIORITY enum values (or None) - a typo'd priority
        # silently mis-orders the tamper chain (_setTamperingFunctions sorts on it)
        from lib.core.enums import PRIORITY
        valid = set(v for n, v in vars(PRIORITY).items() if not n.startswith("_"))
        names = [os.path.basename(f)[:-3] for f in glob.glob(os.path.join(ROOT, "tamper", "*.py"))
                 if not f.endswith("__init__.py")]
        for name in names:
            mod = importlib.import_module("tamper.%s" % name)
            priority = getattr(mod, "__priority__", None)
            self.assertTrue(priority is None or priority in valid,
                            msg="%s: __priority__ %r is not a PRIORITY value" % (name, priority))


class TestQueriesXmlCoverage(unittest.TestCase):
    CORE_TAGS = ("cast", "substring", "length", "count", "inference", "comment")

    def test_every_dbms_has_core_tags(self):
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml"))
        dbmses = tree.findall(".//dbms")
        self.assertGreaterEqual(len(dbmses), 25)
        for dbms in dbmses:
            present = set(child.tag for child in dbms.iter())
            missing = [t for t in self.CORE_TAGS if t not in present]
            self.assertEqual(missing, [], msg="%s missing core tags: %s" % (dbms.get("value"), missing))

    def test_column_comment_queries_format_with_three_args(self):
        # Regression: getColumns() formats every column_comment query with (db, tbl, name)
        # via '%'-formatting (plugins/generic/databases.py). A literal LIKE wildcard that is not
        # escaped to '%%' (or a wrong placeholder count) raises at format time and aborts
        # '--columns --comments' before any request. Vertica's entry had 'LIKE '%.%s'' (ValueError).
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml"))
        for dbms in tree.findall(".//dbms"):
            for node in dbms.iter("column_comment"):
                query = node.get("query")
                if query:
                    try:
                        query % (("db", "schema", "tbl", "col") if dbms.get("value") == "Microsoft SQL Server" else ("db", "tbl", "col"))
                    except (ValueError, TypeError) as ex:
                        self.fail("%s column_comment query cannot be formatted with (db, tbl, name): %r (%s)"
                                  % (dbms.get("value"), query, ex))


    def test_tds_table_queries_carry_the_owner(self):
        # Regression: safeSQLIdentificatorNaming() prepends DEFAULT_MSSQL_SCHEMA ('dbo.') to any MSSQL or
        # Sybase table name that has no dot in it. A <tables> query that projects the bare name therefore
        # makes every table owned by anyone but dbo unreachable: --columns/--count/--dump all end up asking
        # for 'db.dbo.<table>'. Both dialects must resolve the owner and project '<owner>.<table>'.
        # Note: since SQL Server 2005 the 'sysobjects.uid' is an id of the schema (i.e. not of the user)
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml"))
        seen = 0
        for dbms in tree.findall(".//dbms"):
            if dbms.get("value") not in ("Microsoft SQL Server", "Sybase"):
                continue
            for node in dbms.iter("tables"):
                query = (node.find("inband") if node.find("inband") is not None else node).get("query") or ""
                if not query:
                    continue
                seen += 1
                self.assertIn("sys.schemas" if dbms.get("value") == "Microsoft SQL Server" else "sysusers", query, msg="%s <tables> does not resolve the table owner" % dbms.get("value"))
                self.assertIn("+'.'+", query, msg="%s <tables> does not qualify the table with its owner" % dbms.get("value"))
        self.assertEqual(seen, 2)

    def test_sybase_catalog_queries_take_the_argument_count_the_plugin_passes(self):
        # plugins/dbms/sybase/enumeration.py formats these with ((db,) * 7) and (db, db, db, db, db.owner.table).
        # pivotDumpTable() then selects '<alias>.name' (and '<alias>.usertype'), so those output column
        # names have to survive the projection.
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml"))
        sybase = [_ for _ in tree.findall(".//dbms") if _.get("value") == "Sybase"][0]
        tables = sybase.find("tables").find("inband").get("query")
        columns = sybase.find("columns").find("inband").get("query")
        self.assertEqual(tables.count("%s"), 7)
        self.assertEqual(columns.count("%s"), 5)
        self.assertIn("AS name", tables)
        self.assertIn("usertype", columns)
        # the table has to be resolved by owner, not by a bare sysobjects.name match: two owners can hold
        # a same-named table, and matching on the name alone returned both tables' columns merged
        self.assertIn("object_id(", columns)
        self.assertNotIn("sysobjects.name='%s'", columns)

    def test_pgsql_table_comment_excludes_column_comments(self):
        # pg_description holds comments of both the table (objsubid=0) and its columns under the same objoid
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml"))
        queries = [_.get("query") for _ in tree.iter("table_comment") if "FROM pg_description" in (_.get("query") or "")]
        self.assertEqual(len(queries), 2)
        for query in queries:
            self.assertIn("objsubid=0", query)

    def test_postgresql_listing_has_system_tables(self):
        # Note: only views of system schemas are left out, while tables are there (as in 'pg_tables'), hence no parentheses around the OR
        with open(os.path.join(ROOT, "data", "xml", "queries.xml")) as f:
            content = f.read()
        self.assertEqual(content.count("WHERE relkind IN ('r','p') OR relkind IN ('v','m','f') AND nspname NOT IN ('pg_catalog','information_schema')"), 14)

    def test_mysql_blind_statements_skip_idle_processes(self):
        # Idle processes (e.g. 'event_scheduler') have NULL in INFO. Those are not counted, hence they must not be paged either
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml"))
        node = [_ for _ in tree.findall(".//dbms") if _.get("value") == "MySQL"][0].find("statements/blind")
        self.assertIn("COUNT(INFO)", node.get("count"))
        for name in ("query", "query3"):
            self.assertIn("WHERE INFO IS NOT NULL ORDER BY ID", node.get(name))

    def test_sybase_login_roles_are_joined(self):
        # without the join any login was reported as DBA as soon as one of them had 'sa_role'
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml"))
        sybase = [_ for _ in tree.findall(".//dbms") if _.get("value") == "Sybase"][0]
        for query in (sybase.find("is_dba").get("query2"), sybase.find("roles/inband").get("query")):
            self.assertIn("master..syslogins.suid=master..sysloginroles.suid", query)

    def test_blind_users_count_matches_the_paged_rows(self):
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml"))
        users = dict((_.get("value"), _.find("users/blind")) for _ in tree.findall(".//dbms"))
        # sysibm.sysdbauth can have multiple rows (grantors) per grantee
        self.assertIn("COUNT(DISTINCT(grantee))", users["IBM DB2"].get("count"))
        self.assertIn("(SELECT DISTINCT(grantee) FROM", users["IBM DB2"].get("query"))
        for name in ("count", "query"):
            self.assertIn("WHERE U_IS_ROLE=0", users["Virtuoso"].get(name))

    def test_inband_queries_do_not_end_with_dummy_table(self):
        # multiple-row query ending with a FROM_DUMMY_TABLE entry is treated as a single-row one (i.e. no rows retrieved)
        from lib.core.dicts import FROM_DUMMY_TABLE
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml"))
        for dbms in tree.iter("dbms"):
            dummy = FROM_DUMMY_TABLE.get(dbms.get("value"))
            for node in dbms.iter("inband") if dummy else ():
                for name, query in node.items():
                    self.assertFalse(query.upper().endswith(dummy.upper()), "%s: %s='%s'" % (dbms.get("value"), name, query))

    def test_isnull_uses_the_null_marker(self):
        # single space is the NULL marker, while an empty string is being dumped as '<blank>' (DUMP_REPLACEMENTS)
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml"))
        for dbms in tree.findall(".//dbms"):
            query = dbms.find("isnull").get("query")
            if query:
                self.assertIn("' '", query, msg=dbms.get("value"))

    def test_blind_search_column_takes_database_in_both_count_and_query(self):
        # plugins/generic/search.py formats both queries with the database name
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml"))
        for node in tree.findall(".//search_column/blind"):
            if node.get("count2"):
                self.assertEqual("'%s'" in node.get("query2"), "'%s'" in node.get("count2"), msg=node.get("query2"))


class TestErrorsXmlCompile(unittest.TestCase):
    def test_all_error_regexes_compile(self):
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "errors.xml"))
        regexes = [e.get("regexp") for e in tree.findall(".//error")]
        self.assertGreater(len(regexes), 100)
        for rgx in regexes:
            try:
                re.compile(rgx)
            except re.error as ex:
                self.fail("errors.xml regex does not compile: %r (%s)" % (rgx, ex))


class TestXmlWellFormed(unittest.TestCase):
    def test_core_xml_parses(self):
        for rel in ("queries.xml", "boundaries.xml", "errors.xml",
                    os.path.join("payloads", "boolean_blind.xml"),
                    os.path.join("payloads", "union_query.xml")):
            path = os.path.join(ROOT, "data", "xml", rel)
            ET.parse(path)  # raises on malformed

    def test_banner_xml_parses(self):
        for path in glob.glob(os.path.join(ROOT, "data", "xml", "banner", "*.xml")):
            ET.parse(path)  # raises on malformed

    def test_firebird_error_payloads(self):
        # Note: Firebird does not support SELECT without a FROM
        root = ET.parse(os.path.join(ROOT, "data", "xml", "payloads", "error_based.xml")).getroot()
        for test in root.findall("test"):
            if test.findtext("details/dbms") == "Firebird":
                for value in (test.findtext("vector"), test.findtext("request/payload")):
                    self.assertFalse("(SELECT [RANDNUM]=" in value, value)

    def test_postgresql_sleep_vectors(self):
        # Note: CockroachDB evaluates a subquery inside of CASE regardless of its condition (i.e. it would always sleep)
        for name in ("time_blind", "stacked_queries"):
            for test in ET.parse(os.path.join(ROOT, "data", "xml", "payloads", "%s.xml" % name)).getroot().findall("test"):
                vector = test.findtext("vector")
                if "PG_SLEEP" in vector and "ORDER BY" not in test.findtext("title"):
                    self.assertIn("PG_SLEEP(CASE WHEN ([INFERENCE]) THEN [SLEEPTIME] ELSE 0 END)", vector)

    def test_hana_error_vectors(self):
        payloads = ET.parse(os.path.join(ROOT, "data", "xml", "payloads", "error_based.xml")).getroot()
        vectors = [test.findtext("vector") for test in payloads.iter("test") if "SAP HANA" in test.findtext("title")]
        self.assertEqual(len(vectors), 5)
        for vector in vectors:
            self.assertIn("REPLACE(([QUERY]),CHAR(92),'[BACKSLASH_REPLACE]')", vector)      # Note: backslashes are being dropped from messages

    def test_hana_insert(self):
        # Note: FROM is mandatory (e.g. "INSERT INTO users VALUES('[here]')")
        boundaries = ET.parse(os.path.join(ROOT, "data", "xml", "boundaries.xml")).getroot()
        self.assertTrue(any("FROM DUMMY" in (_.findtext("prefix") or "") and "9" in _.findtext("clause").split(',') for _ in boundaries.iter("boundary")))
        payloads = ET.parse(os.path.join(ROOT, "data", "xml", "payloads", "error_based.xml")).getroot()
        for test in payloads.iter("test"):
            if re.search(r"SAP HANA (AND|OR) ", test.findtext("title")):
                self.assertIn("9", test.findtext("clause").split(','))

    def test_or_payloads_risk(self):
        # Note: OR payloads can affect all rows (e.g. inside of an UPDATE statement)
        for path in glob.glob(os.path.join(ROOT, "data", "xml", "payloads", "*.xml")):
            for test in ET.parse(path).getroot().findall("test"):
                if test.findtext("request/payload", "").strip().startswith("OR "):
                    self.assertEqual(test.findtext("risk"), "3", test.findtext("title"))

    def test_payload_titles(self):
        for path in glob.glob(os.path.join(ROOT, "data", "xml", "payloads", "*.xml")):
            for test in ET.parse(path).getroot().findall("test"):
                title = test.findtext("title")
                if "- comment)" in title:
                    self.assertTrue(test.find("request/comment") is not None, title)
                match = re.search(r" >= ([\d.]+)", title)
                if match and test.find("details/dbms_version") is not None:
                    self.assertTrue(match.group(1) in test.findtext("details/dbms_version"), title)

    def test_sap_errors(self):
        # SAP HANA and SAP MaxDB have almost the same JDBC driver messages
        def dbms(message):
            for element in ET.parse(os.path.join(ROOT, "data", "xml", "errors.xml")).getroot().iter("dbms"):
                if any(re.search(_.get("regexp"), message, re.I) for _ in element.iter("error")):
                    return element.get("value")
        self.assertEqual(dbms("com.sap.db.jdbc.exceptions.JDBCDriverException: SAP DBTech JDBC: [257]: sql syntax error: incorrect syntax near"), "SAP HANA")
        self.assertEqual(dbms("SAP DBTech JDBC: [257] (at 30): sql syntax error"), "SAP HANA")
        self.assertEqual(dbms("com.sap.dbtech.jdbc.exceptions.DatabaseException: [-3014] (at 30): Invalid end of SQL statement"), "SAP MaxDB")
        self.assertEqual(dbms("SAP DBTech JDBC: [-4004] (at 15): Unknown table name:FOO"), "SAP MaxDB")

    def test_hana_time_vectors(self):
        # Note: subqueries are being evaluated in advance (i.e. regardless of the used condition), hence condition has to be inside
        payloads = ET.parse(os.path.join(ROOT, "data", "xml", "payloads", "time_blind.xml")).getroot()
        vectors = [test.findtext("vector") for test in payloads.iter("test") if "SAP HANA" in test.findtext("title")]
        self.assertEqual(len(vectors), 4)
        for vector in vectors:
            self.assertTrue(re.search(r"\(SELECT COUNT\(\*\) FROM .+ AND T1\.ELEMENT_NUMBER<=\(CASE WHEN \(.+\) THEN 5000 ELSE 1 END\)\)", vector), vector)


class TestSourceAsciiSafety(unittest.TestCase):
    # sqlmap source files carry NO coding header, so any non-ASCII byte breaks py2 parsing.
    # This guards the exact regression introduced (and fixed) earlier this session.
    CODING_RE = re.compile(b"coding[:=]\\s*([-\\w.]+)")

    def test_lib_and_plugins_are_ascii(self):
        offenders = []
        for base in ("lib", "plugins"):
            for path in glob.glob(os.path.join(ROOT, base, "**", "*.py"), recursive=True) if sys.version_info >= (3, 5) \
                    else self._walk(os.path.join(ROOT, base)):
                with open(path, "rb") as f:
                    head = f.read(256)
                    data = head + f.read()
                if self.CODING_RE.search(head):  # explicit coding header -> non-ASCII allowed
                    continue
                try:
                    data.decode("ascii")
                except UnicodeDecodeError:
                    offenders.append(os.path.relpath(path, ROOT))
        self.assertEqual(offenders, [], msg="non-ASCII source w/o coding header (breaks py2): %s" % offenders)

    @staticmethod
    def _walk(top):
        for dirpath, _, files in os.walk(top):
            for fn in files:
                if fn.endswith(".py"):
                    yield os.path.join(dirpath, fn)


class TestSettingsIntegrity(unittest.TestCase):
    def test_milestone_and_version(self):
        from lib.core.settings import HASHDB_MILESTONE_VALUE, VERSION
        self.assertTrue(HASHDB_MILESTONE_VALUE)
        self.assertTrue(re.match(r"^\d+\.\d+(\.\d+)*$", VERSION), msg="unexpected VERSION %r" % VERSION)


class TestInbandListings(unittest.TestCase):
    def test_not_recognized_as_scalar(self):
        # listing starting with a function call is treated as a single row query (i.e. only the first or no row at all would be retrieved)
        from lib.core.settings import SQL_SCALAR_REGEX
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml"))
        offenders = []
        for dbms in tree.getroot():
            for node in dbms:
                for inband in node.findall("inband"):
                    query = inband.get("query") or ""
                    if re.search(SQL_SCALAR_REGEX, query, re.I) and not re.search(r"(?i)\ASELECT\s+(DISTINCT|MAX)\(", query):
                        offenders.append((dbms.get("value"), node.tag))
        self.assertEqual(offenders, [])

    def test_condition_is_column(self):
        # (e.g.) "... JOIN SYS_USERS_ GRANTEE ON GRANTEE_ID=GRANTEE.USER_ID WHERE (GRANTEE = 'foo')" compares a table alias
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml"))
        offenders = []
        for dbms in tree.getroot():
            for node in dbms:
                for inband in node.findall("inband"):
                    condition = inband.get("condition")
                    if condition and re.search(r"(?i)(?<![\w.])%s\." % re.escape(condition), inband.get("query") or ""):
                        offenders.append((dbms.get("value"), node.tag))
        self.assertEqual(offenders, [])

    def test_blind_column_type_shape(self):
        # getColumns() (i.e. dumping) splits the query at the first FROM, hence it must not be the one of a subquery
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml"))
        for dbms in tree.getroot():
            for blind in dbms.findall("columns/blind"):
                match = re.match(r"(?is)\s*SELECT\s+(.+?)\s+FROM\s+(.+)", blind.get("query2") or "")
                if match:
                    self.assertEqual(match.group(1).count('('), match.group(1).count(')'), msg=dbms.get("value"))


class TestListingQueries(unittest.TestCase):
    # filters which are intentionally different for the count and the query itself or for the inband and the blind one
    EXCEPTIONS = set((("Oracle", "statements"), ("SAP HANA", "statements"), ("Vertica", "privileges"), ("IBM DB2", "columns")))

    @staticmethod
    def _signature(query):
        # Returns used tables along with comparisons of columns with constants (i.e. without the ones used for paging)
        query = query.upper().replace("%%", "%").replace("!=", "<>")
        tables = set(re.split(r"[.:]+", _)[-1] for _ in re.findall(r"\b(?:FROM|JOIN)\s+([\w.$%:]+)", query))
        query = re.sub(r"(?:\b[\w%$]+\.+)+(?=\w)", "", query)
        filters = re.findall(r"[\w$()]+\s*(?:<>|=|\b(?:NOT\s+)?LIKE\b|\b(?:NOT\s+)?IN\b)\s*(?:\('[^)]*\)|'[^']*'|\d+\b)", query)
        return tables, set(re.sub(r"\s+", "", _) for _ in filters)

    def _nodes(self):
        for dbms in ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml")).getroot():
            for node in dbms:
                if (dbms.get("value"), node.tag) not in self.EXCEPTIONS:
                    yield dbms.get("value"), node

    def test_count_filters(self):
        # otherwise, either some of the rows are going to be missed or non-existing ones are going to be asked for
        seen = 0
        for dbms, node in self._nodes():
            for item in node:
                for name, count in item.items():
                    query = item.get(name.replace("count", "query"))
                    if name.startswith("count") and count and query and node.tag != "dump_table":
                        seen += 1
                        tables, filters = self._signature(query)
                        self.assertEqual(self._signature(count)[1], filters, msg="%s <%s> %s" % (dbms, node.tag, name))
                        self.assertTrue(self._signature(count)[0] <= tables, msg="%s <%s> %s" % (dbms, node.tag, name))
        self.assertGreater(seen, 200)

    def test_inband_filters(self):
        # Note: value (e.g. of a chosen user) is being added to the inband query by using the attribute 'condition'
        seen = 0
        for dbms, node in self._nodes():
            inband, blind = node.find("inband"), node.find("blind")
            for name in ("query", "query2") if inband is not None and blind is not None else ():
                if inband.get(name) and blind.get(name) and not (name == "query2" and node.tag == "columns"):
                    seen += 1
                    first, second = (set(_ for _ in self._signature(__.get(name))[1] if "'%S'" not in _) for __ in (inband, blind))
                    self.assertEqual(first, second, msg="%s <%s> %s" % (dbms, node.tag, name))
        self.assertGreater(seen, 150)

    def test_shape(self):
        # Note: names are unique there
        unique = set((("PostgreSQL", "privileges"), ("IBM DB2", "search_table"), ("HSQLDB", "dbs"), ("MonetDB", "dbs"), ("MonetDB", "tables"), ("CrateDB", "search_db"), ("InterSystems Cache", "dbs"), ("Virtuoso", "users"), ("Spanner", "dbs")))
        distinct = set()
        for dbms in ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml")).getroot():
            for node in dbms:
                for item in node.iter():
                    for name, query in item.items():
                        message = "%s <%s> %s: %s" % (dbms.get("value"), node.tag, name, query)
                        self.assertFalse(re.search(r"(?:!=|<>)\s*(?:\(?'?%%?[sd]|[A-Za-z(])|>=%d|>>=|LIMIT 1,%d|,1,%d\)|LIMIT %d OFFSET 1\b", query), msg=message)
                        count = item.get(name.replace("query", "count"))
                        if item.tag == "blind" and name.startswith("query") and count and node.tag != "dump_table" and ("DISTINCT" in query) != ("DISTINCT" in count):
                            distinct.add((dbms.get("value"), node.tag))     # otherwise, number of rows would be different
                if node.tag == "inference":
                    self.assertTrue(re.search(r">'?%[dc]|'%c'<", node.get("query")), msg=message)
        self.assertEqual(distinct, unique)


class TestSQLiteQueries(unittest.TestCase):
    ROWS = (("b", "it's"), ("a", None), ("d", ""), ("c", "x"))

    def setUp(self):
        self.connection = sqlite3.connect(":memory:")
        self.connection.executescript("CREATE TABLE users(name TEXT, \"a b\" INTEGER); CREATE INDEX idx ON users(name); CREATE VIEW v AS SELECT name FROM users; CREATE TABLE t(k TEXT PRIMARY KEY, v TEXT);")
        self.connection.executemany("INSERT INTO t VALUES (?,?)", self.ROWS)
        self.node = [_ for _ in ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml")).getroot() if _.get("value") == "SQLite"][0]

    def tearDown(self):
        self.connection.close()

    def _run(self, query, *args):
        return [_[0] for _ in self.connection.execute(query % args if args else query).fetchall()]

    def test_listings(self):
        tables = ["t", "users", "v"]
        blind = self.node.find("tables/blind")
        self.assertEqual(sorted(self._run(self.node.find("tables/inband").get("query"))), tables)
        self.assertEqual(self._run(blind.get("count")), [len(tables)])
        self.assertEqual(sorted(self._run(blind.get("query"), _)[0] for _ in range(len(tables))), tables)

        inband, blind = self.node.find("search_table/inband"), self.node.find("search_table/blind")
        condition = "%s LIKE '%%s%%'" % inband.get("condition")
        self.assertEqual(self._run(inband.get("query"), condition), ["users"])
        condition = "%s LIKE '%%s%%'" % blind.get("condition")
        self.assertEqual(self._run("%s AND %s" % (blind.get("query2"), condition)), ["users"])
        self.assertEqual(self._run("%s AND %s" % (blind.get("count2"), condition)), [1])

        for name in ("inband", "blind"):
            columns = self.node.find("columns/%s" % name)
            self.assertIn("CREATE TABLE users(", self._run(columns.get("query"), "users")[0])
            self.assertEqual([_ for _ in self._run(columns.get("query"), "v") if _], [])
            if sqlite3.sqlite_version_info >= (3, 16):      # Note: table-valued PRAGMA functions
                self.assertEqual(self._run(columns.get("query2"), "users"), ['("name" TEXT,"a b" INTEGER)'])

    def test_dump(self):
        keys, values = [_[0] for _ in sorted(self.ROWS)], dict(self.ROWS)
        blind = self.node.find("dump_table/blind")
        self.assertEqual(sorted(self._run(self.node.find("dump_table/inband").get("query"), 'k', 't')), keys)
        self.assertEqual(self._run(blind.get("count"), 't'), [len(keys)])
        self.assertEqual([self._run(blind.get("query"), 'v', 't', 'k', _)[0] for _ in range(len(keys))], [values[_] for _ in keys])
        self.assertEqual(self._run(blind.get("query"), blind.get("rowid"), 't', blind.get("rowid"), 1), [2])

        self.assertEqual(self._run(blind.get("keyset_first"), 'k', 't'), keys[:1])
        for i in range(len(keys)):
            key = keys[i]
            self.assertEqual(self._run(blind.get("keyset_next"), 'k', 't', 'k', key), [(keys + [None])[i + 1]])
            self.assertEqual(self._run(blind.get("keyset_by"), 'v', 't', 'k', key), [values[key]])
            self.assertEqual(self._run(blind.get("keyset_seed"), 'k', 't', 'k', i), [key])
            self.assertEqual(self._run(blind.get("keyset_ordered"), 'k', 't', "k>'%s'" % key, 'k'), keys[i + 1:i + 2])
            self.assertEqual(self._run(blind.get("keyset_where"), 'v', 't', "k='%s'" % key), [values[key]])

    def test_functions(self):
        value = "'aB1'"
        get = lambda tag: self.node.find(tag).get("query")
        for expected, query in (
            ("12", get("cast") % "12"),
            (3, get("length") % value),
            (" ", get("isnull") % "NULL"),
            ("", get("isnull") % "''"),
            ("B1", get("substring") % (value, 2, 5)),
            ("614231", get("hex") % value),
            ("aB1x", get("concatenate") % (value, "'x'")),
            (1, get("count") % "1"),
            (1, "(%s)" % get("case") % "1=1"),
            (0, "(%s)" % get("case") % "1=2"),
            (0, get("inference") % (value, 2, 'B')),
            (1, get("inference") % (value, 2, 'A')),
        ):
            self.assertEqual(self._run("SELECT " + query), [expected], msg=query)
        self.assertEqual(self._run(get("banner")), [sqlite3.sqlite_version])
        self.assertEqual(re.search(get("limitregexp"), "SELECT a FROM b LIMIT 3, 4").groups(), ('3', '4'))
        self.assertEqual(re.search(self.node.find("limitregexp").get("query2"), "SELECT a FROM b LIMIT 3").groups(), ('3',))
        self.assertEqual(self._run("SELECT k FROM t " + get("order") % 'k' + " " + get("limit") % (1, 2)), ['b', 'c'])


class TestOracleSubstring(unittest.TestCase):
    def test_code_points(self):
        # SUBSTRC() composes characters (e.g. 'e' + U+0301), where ASCII() returns only the first one and LENGTH() counts both
        with open(os.path.join(ROOT, "data", "xml", "queries.xml"), "rb") as f:
            self.assertNotIn(b"SUBSTRC(", f.read())


class TestPrestoCast(unittest.TestCase):
    def test_not_trimmed(self):
        # Note: VARCHAR(n) silently trims everything longer
        tree = ET.parse(os.path.join(ROOT, "data", "xml", "queries.xml"))
        self.assertEqual([_.find("cast").get("query") for _ in tree.getroot() if _.get("value") == "Presto"], ["CAST(%s AS VARCHAR)"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
