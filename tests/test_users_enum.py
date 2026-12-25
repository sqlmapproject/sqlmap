#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Unit tests for the enumeration methods of plugins/generic/users.py.

The injection layer (lib.request.inject.getValue) is mocked so the methods can
be exercised against canned result rows without a live target, network, or DBMS.
Each test sets conf.direct = True to drive the inband (union/error/query OR
conf.direct) branch of the method under test, patches inject.getValue with rows
matching the shape the method parses, then asserts the relevant kb.data.cached*
container was populated. Inference (blind) branches set conf.direct = False with a
BOOLEAN technique present and follow the count-then-per-index contract.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, set_dbms, reset_dbms

bootstrap()

from lib.core.common import Backend
from lib.core.data import conf, kb
from lib.core.enums import EXPECTED, PAYLOAD
import plugins.generic.users as umod
from plugins.generic.users import Users
from lib.core.settings import CURRENT_USER


def _inference_gv(count, sequence):
    """Build an inject.getValue stub for blind inference branches.

    Returns `count` (as str) whenever the caller asks for EXPECTED.INT, otherwise
    yields the next item from `sequence` wrapped as a single-cell row ([value]),
    cycling if exhausted. This mirrors the count-then-per-row contract of every
    isInferenceAvailable() branch.
    """
    state = {"i": 0}

    def gv(query, *a, **k):
        if k.get("expected") == EXPECTED.INT:
            return str(count)
        val = sequence[state["i"] % len(sequence)]
        state["i"] += 1
        return [val]

    return gv


class TestUsersEnum(unittest.TestCase):
    def setUp(self):
        # Snapshot the global state these tests mutate so tearDown can restore it
        # exactly (other test files share conf / kb / the inject module).
        self._direct = conf.direct
        self._user = conf.user
        self._gv = umod.inject.getValue
        self._cbe = umod.inject.checkBooleanExpression
        self._store = umod.storeHashesToFile
        self._attack = umod.attackCachedUsersPasswords
        self._readInput = umod.readInput
        self._his = kb.data.get("has_information_schema")

        set_dbms("MySQL")
        conf.direct = True
        conf.user = None
        kb.data.has_information_schema = True

        # Neutralize the side effects getPasswordHashes triggers once it has
        # populated the cache (file write + interactive dictionary attack prompt).
        umod.storeHashesToFile = lambda *a, **k: None
        umod.attackCachedUsersPasswords = lambda *a, **k: None
        umod.readInput = lambda *a, **k: "N"

    def tearDown(self):
        conf.direct = self._direct
        conf.user = self._user
        umod.inject.getValue = self._gv
        umod.inject.checkBooleanExpression = self._cbe
        umod.storeHashesToFile = self._store
        umod.attackCachedUsersPasswords = self._attack
        umod.readInput = self._readInput
        if self._his is None:
            kb.data.pop("has_information_schema", None)
        else:
            kb.data.has_information_schema = self._his

    # --- getUsers -----------------------------------------------------------

    def test_users_hsqldb(self):
        # USER is a function (i.e. current user) in HSQLDB 2.x, where the column was renamed to USER_NAME
        for version, column in (("1.8.0", "user"), ("2.7.2", "user_name")):
            set_dbms("HSQLDB")
            Backend.setVersion("= %s" % version)
            asked = []
            umod.inject.getValue = lambda query, *a, **k: asked.append(query) or [["SA"], ["BOB"]]
            kb.data.cachedUsers = []
            self.assertEqual(Users().getUsers(), ["SA", "BOB"])
            self.assertTrue(asked[0].startswith("SELECT %s FROM" % column), asked[0])

    def test_get_users_mysql(self):
        umod.inject.getValue = lambda query, *a, **k: [["root"], ["guest"]]
        kb.data.cachedUsers = []
        res = Users().getUsers()
        self.assertIn("root", res)
        self.assertIn("guest", res)
        self.assertIn("root", kb.data.cachedUsers)

    def test_get_users_postgresql(self):
        set_dbms("PostgreSQL")
        umod.inject.getValue = lambda query, *a, **k: [["postgres"], ["app"]]
        kb.data.cachedUsers = []
        res = Users().getUsers()
        self.assertEqual(sorted(res), ["app", "postgres"])

    def test_get_users_mssql(self):
        set_dbms("Microsoft SQL Server")
        umod.inject.getValue = lambda query, *a, **k: [["sa"], ["dbo"]]
        kb.data.cachedUsers = []
        res = Users().getUsers()
        self.assertIn("sa", res)

    def test_get_users_oracle(self):
        set_dbms("Oracle")
        umod.inject.getValue = lambda query, *a, **k: [["SYS"], ["SYSTEM"]]
        kb.data.cachedUsers = []
        res = Users().getUsers()
        self.assertIn("SYS", res)

    def test_get_users_none_leaves_cache_empty(self):
        # isNoneValue([]) -> cache stays empty; inband branch skips appends.
        # Strengthen: prove getUsers actually QUERIED (no stale-cache short-circuit
        # returning the constant []) by spying on getValue, then in the same test
        # re-run with a non-empty result to prove the cache repopulates from the
        # newly fetched rows.
        calls = {"n": 0}

        def gv_empty(query, *a, **k):
            calls["n"] += 1
            return []

        umod.inject.getValue = gv_empty
        users = Users()
        kb.data.cachedUsers = []
        res = users.getUsers()
        self.assertEqual(res, [])
        # The inband branch must have issued at least one query, not short-circuited.
        self.assertGreaterEqual(calls["n"], 1)

        # Paired non-empty case: same instance, fresh cache, real rows -> cache
        # must repopulate with exactly those users.
        umod.inject.getValue = lambda query, *a, **k: [["root"], ["guest"]]
        kb.data.cachedUsers = []
        res2 = users.getUsers()
        self.assertEqual(sorted(res2), ["guest", "root"])
        self.assertIn("root", kb.data.cachedUsers)

    # --- getCurrentUser -----------------------------------------------------

    def test_get_current_user(self):
        umod.inject.getValue = lambda query, *a, **k: "root@localhost"
        users = Users()
        kb.data.currentUser = ""
        self.assertEqual(users.getCurrentUser(), "root@localhost")
        self.assertEqual(kb.data.currentUser, "root@localhost")

    # --- isDba --------------------------------------------------------------

    def test_is_dba_mysql(self):
        umod.inject.getValue = lambda query, *a, **k: "root@localhost"
        users = Users()
        kb.data.currentUser = ""
        # drive the oracle BOTH ways so a constant-True stub can't force the result
        umod.inject.checkBooleanExpression = lambda query, *a, **k: True
        kb.data.isDba = None
        self.assertTrue(users.isDba())
        umod.inject.checkBooleanExpression = lambda query, *a, **k: False
        kb.data.isDba = None
        self.assertFalse(users.isDba())

    def test_is_dba_postgresql_false(self):
        set_dbms("PostgreSQL")
        umod.inject.checkBooleanExpression = lambda query, *a, **k: False
        users = Users()
        kb.data.isDba = None
        self.assertFalse(users.isDba())

    # --- getPasswordHashes --------------------------------------------------

    def test_hsqldb_password_hashes_condition(self):
        # condition is appended to the query (i.e. there must be no trailing ORDER BY clause)
        set_dbms("HSQLDB")
        users = Users()
        kb.data.cachedUsersPasswords = {}
        conf.user = "SA"
        seen = []
        umod.inject.getValue = lambda query, *args, **kwargs: seen.append(query) or [["SA", "d41d8cd98f00b204e9800998ecf8427e"]]
        users.getPasswordHashes()
        self.assertTrue(seen[0].endswith("SYSTEM_USERS WHERE user_name IS NOT NULL AND (user_name = 'SA')"), seen[0])

    def test_get_password_hashes_mysql(self):
        # filterPairValues keeps length-2 rows -> {user: [hash]}
        umod.inject.getValue = lambda query, *a, **k: [["root", "*ABC123"], ["guest", "*DEF456"]]
        users = Users()
        kb.data.cachedUsersPasswords = {}
        res = users.getPasswordHashes()
        self.assertIn("root", res)
        self.assertIn("guest", res)
        self.assertEqual(res["root"], ["*ABC123"])

    def test_get_password_hashes_old_mysql(self):
        # Note: before MySQL 5.7 hashes are inside of the column 'password' (while 'authentication_string' is blank or NULL)
        old = [["root", "*ABC123"], ["nopass", ""]]
        umod.inject.getValue = lambda query, *a, **k: old if "authentication_string" not in query else [["root", " "], ["nopass", None]]
        kb.data.cachedUsersPasswords = {}
        self.assertEqual(Users().getPasswordHashes()["root"], ["*ABC123"])

        # no user having a password
        umod.inject.getValue = lambda query, *a, **k: None if "authentication_string" not in query else [["root", ""]]
        kb.data.cachedUsersPasswords = {}
        self.assertEqual(Users().getPasswordHashes(), {"root": [umod.NULL]})

    def test_get_password_hashes_with_conf_user(self):
        conf.user = "root@localhost"
        umod.inject.getValue = lambda query, *a, **k: [["root", "*HASH"]]
        users = Users()
        kb.data.cachedUsersPasswords = {}
        res = users.getPasswordHashes()
        self.assertIn("root", res)

    def test_get_password_hashes_oracle(self):
        set_dbms("Oracle")
        conf.user = "system"
        umod.inject.getValue = lambda query, *a, **k: [["SYSTEM", "ABCDEF1234567890"]]
        users = Users()
        kb.data.cachedUsersPasswords = {}
        res = users.getPasswordHashes()
        self.assertIn("SYSTEM", res)
        # conf.user upper-cased for Oracle
        self.assertEqual(conf.user, "SYSTEM")

    def test_get_password_hashes_current_user(self):
        conf.user = CURRENT_USER
        # First getValue resolves current user, subsequent ones return the rows.
        def gv(query, *a, **k):
            if "CURRENT_USER" in query.upper() or "current_user" in query:
                return "root@localhost"
            return [["root", "*HASH"]]
        umod.inject.getValue = gv
        users = Users()
        kb.data.currentUser = ""
        kb.data.cachedUsersPasswords = {}
        res = users.getPasswordHashes()
        self.assertIn("root", res)

    # --- getPrivileges ------------------------------------------------------

    def test_get_privileges_mysql(self):
        # MySQL with information_schema: privilege column added verbatim.
        umod.inject.getValue = lambda query, *a, **k: [["root", "SUPER"], ["guest", "SELECT"]]
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        privileges, areAdmins = users.getPrivileges()
        self.assertIn("root", privileges)
        self.assertIn("SUPER", privileges["root"])
        self.assertIn("root", areAdmins)
        self.assertNotIn("guest", areAdmins)

    def test_get_privileges_failed_row(self):
        umod.inject.getValue = lambda query, *a, **k: [None, ["root", "FILE"]]
        kb.data.cachedUsersPrivileges = {}
        privileges, _ = Users().getPrivileges()
        self.assertEqual(privileges, {"root": ["FILE"]})

    def test_get_privileges_postgresql(self):
        set_dbms("PostgreSQL")
        from lib.core.dicts import PGSQL_PRIVS
        # PGSQL: digit columns map to PGSQL_PRIVS by column index; col 1 == True.
        idx = sorted(PGSQL_PRIVS.keys())[0]
        row = ["pguser"] + ["0"] * (max(PGSQL_PRIVS.keys()))
        row[idx] = "1"
        umod.inject.getValue = lambda query, *a, **k: [row]
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        privileges, areAdmins = users.getPrivileges()
        self.assertIn("pguser", privileges)
        self.assertIn(PGSQL_PRIVS[idx], privileges["pguser"])

    def test_get_privileges_oracle(self):
        set_dbms("Oracle")
        umod.inject.getValue = lambda query, *a, **k: [["SYS", "DBA"]]
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        privileges, areAdmins = users.getPrivileges()
        self.assertIn("SYS", privileges)
        self.assertIn("DBA", privileges["SYS"])
        self.assertIn("SYS", areAdmins)

    def test_get_privileges_with_conf_user(self):
        conf.user = "root"
        umod.inject.getValue = lambda query, *a, **k: [["root", "SELECT"]]
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        privileges, areAdmins = users.getPrivileges()
        self.assertIn("root", privileges)

    def test_get_privileges_cache_guard_under_direct(self):
        # Regression: the inband guard must short-circuit when the cache is already
        # populated, even under conf.direct. A precedence bug ('not cached and any(...)
        # or conf.direct') once made the trailing 'or conf.direct' override the guard,
        # so a second getPrivileges() (e.g. --privileges then --roles under -d) re-ran
        # the whole enumeration. Assert the second call issues zero injection queries.
        calls = {"n": 0}

        def counting_gv(query, *a, **k):
            calls["n"] += 1
            return [["root", "SUPER"], ["guest", "SELECT"]]

        umod.inject.getValue = counting_gv
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        users.getPrivileges()
        first = calls["n"]
        self.assertGreater(first, 0)
        users.getPrivileges()
        self.assertEqual(calls["n"] - first, 0, "populated cache must suppress re-enumeration under --direct")

    # --- getRoles (delegates to getPrivileges) ------------------------------

    def test_get_roles(self):
        umod.inject.getValue = lambda query, *a, **k: [["root", "SUPER"]]
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        privileges, areAdmins = users.getRoles()
        self.assertIn("root", privileges)
        self.assertIn("root", areAdmins)

    def test_get_roles_oracle_upper_case_user(self):
        set_dbms("Oracle")
        conf.user = "scott"
        umod.inject.getValue = lambda query, *a, **k: [["SCOTT", "DBA"]] if "'SCOTT'" in query else None
        kb.data.cachedUsersRoles = {}
        self.assertEqual(Users().getRoles(), ({"SCOTT": ["DBA"]}, {"SCOTT"}))

    def test_get_roles_inband_only_block_falls_back(self):
        # e.g. SAP MaxDB / Sybase declare an inband roles query with an empty <blind/>
        set_dbms("SAP MaxDB")
        original = Users.__dict__["getPrivileges"]
        try:
            calls = []
            Users.getPrivileges = lambda self, query2=False: calls.append(query2) or ({}, set())
            Users().getRoles()
            self.assertEqual(calls, [False])
        finally:
            Users.getPrivileges = original
            reset_dbms()


# --------------------------------------------------------------------------- #
# Privilege parsing / inference branches (relocated from test_generic_enum_more.py)
# --------------------------------------------------------------------------- #

class _UsersBase(unittest.TestCase):
    def setUp(self):
        self._direct = conf.direct
        self._technique = conf.technique
        self._user = conf.user
        self._gv = umod.inject.getValue
        self._cbe = umod.inject.checkBooleanExpression
        self._store = umod.storeHashesToFile
        self._attack = umod.attackCachedUsersPasswords
        self._readInput = umod.readInput
        self._his = kb.data.get("has_information_schema")
        self._injection_data = kb.injection.data

        set_dbms("MySQL")
        conf.direct = True
        conf.user = None
        kb.data.has_information_schema = True

        umod.storeHashesToFile = lambda *a, **k: None
        umod.attackCachedUsersPasswords = lambda *a, **k: None
        umod.readInput = lambda *a, **k: "N"

    def tearDown(self):
        conf.direct = self._direct
        conf.technique = self._technique
        conf.user = self._user
        umod.inject.getValue = self._gv
        umod.inject.checkBooleanExpression = self._cbe
        umod.storeHashesToFile = self._store
        umod.attackCachedUsersPasswords = self._attack
        umod.readInput = self._readInput
        kb.injection.data = self._injection_data
        if self._his is None:
            kb.data.pop("has_information_schema", None)
        else:
            kb.data.has_information_schema = self._his

    def _inference(self):
        conf.direct = False
        conf.technique = None
        kb.injection.data = {PAYLOAD.TECHNIQUE.BOOLEAN: {"title": "AND boolean-based blind"}}


class TestUsersPrivilegesInband(_UsersBase):
    def test_privileges_pgsql_multiple_digit_columns(self):
        # PostgreSQL: privilege columns are digit flags; a column index maps to
        # PGSQL_PRIVS only when its value is "1". Set createdb(1)=1 and super(2)=1,
        # leave the rest 0; assert exactly those two privileges are parsed and that
        # "super" makes the user an admin.
        set_dbms("PostgreSQL")
        from lib.core.dicts import PGSQL_PRIVS
        ncols = max(PGSQL_PRIVS.keys())
        row = ["pguser"] + ["0"] * ncols
        row[1] = "1"   # createdb
        row[2] = "1"   # super
        umod.inject.getValue = lambda query, *a, **k: [row]
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        privileges, areAdmins = users.getPrivileges()
        self.assertEqual(set(privileges["pguser"]), {PGSQL_PRIVS[1], PGSQL_PRIVS[2]})
        self.assertIn("pguser", areAdmins)

    def test_privileges_mysql_lt5_yn_flags(self):
        # MySQL < 5 (no information_schema): privilege columns are 'Y'/'N' flags
        # mapped to MYSQL_PRIVS by column position. Y in col 1 -> select_priv.
        set_dbms("MySQL")
        from lib.core.dicts import MYSQL_PRIVS
        kb.data.has_information_schema = False
        ncols = max(MYSQL_PRIVS.keys())
        row = ["root"] + ["N"] * ncols
        row[1] = "Y"   # select_priv
        row[3] = "Y"   # update_priv
        umod.inject.getValue = lambda query, *a, **k: [row]
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        privileges, areAdmins = users.getPrivileges()
        self.assertIn(MYSQL_PRIVS[1], privileges["root"])
        self.assertIn(MYSQL_PRIVS[3], privileges["root"])
        self.assertNotIn(MYSQL_PRIVS[2], privileges["root"])

    def test_privileges_firebird_letter_codes(self):
        # Firebird: each privilege is a single letter mapped via FIREBIRD_PRIVS.
        set_dbms("Firebird")
        from lib.core.dicts import FIREBIRD_PRIVS
        umod.inject.getValue = lambda query, *a, **k: [["fbuser", "S"], ["fbuser", "I"]]
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        privileges, areAdmins = users.getPrivileges()
        self.assertEqual(set(privileges["fbuser"]),
                         {FIREBIRD_PRIVS["S"], FIREBIRD_PRIVS["I"]})

    def test_privileges_informix_letter_codes(self):
        set_dbms("Informix")
        from lib.core.dicts import INFORMIX_PRIVS
        umod.inject.getValue = lambda query, *a, **k: [["informix", "D"], ["public", "C"]]
        kb.data.cachedUsersPrivileges = {}
        privileges, _ = Users().getPrivileges()
        self.assertEqual(privileges, {"informix": [INFORMIX_PRIVS["D"]], "public": [INFORMIX_PRIVS["C"]]})

    def test_privileges_hana(self):
        set_dbms("SAP HANA")
        umod.inject.getValue = lambda query, *a, **k: [["SYSTEM", "USER ADMIN"], ["SYSTEM", "CATALOG READ"]]
        kb.data.cachedUsersPrivileges = {}
        privileges, _ = Users().getPrivileges()
        self.assertEqual(set(privileges["SYSTEM"]), {"USER ADMIN", "CATALOG READ"})

    def test_privileges_db2_grant_codes(self):
        # DB2: privilege string is "<name>,<grant-letters>"; each 'Y'/'G' letter at
        # position i appends the DB2_PRIVS[i] name to the privilege.
        set_dbms("DB2")
        from lib.core.dicts import DB2_PRIVS
        conf.user = "db2admin"
        # "DBADM" plus a grant string whose first letter (position 1) is 'Y' ->
        # DB2_PRIVS[1] ("CONTROLAUTH") is appended.
        umod.inject.getValue = lambda query, *a, **k: [["DB2ADMIN", "DBADM,Y"]]
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        privileges, areAdmins = users.getPrivileges()
        joined = " ".join(privileges["DB2ADMIN"])
        self.assertIn("DBADM", joined)
        self.assertIn(DB2_PRIVS[1], joined)

    def test_privileges_h2_rights_query_and_split(self):
        # H2 INFORMATION_SCHEMA.RIGHTS stores a comma-separated RIGHTS string per
        # grantee; each right is exposed individually.
        set_dbms("H2")
        seen = {"query": None}

        def gv(query, *a, **k):
            seen["query"] = query
            return [["SA", "SELECT, DELETE"], ["APP", "ALTER ANY SCHEMA"]]

        umod.inject.getValue = gv
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        privileges, areAdmins = users.getPrivileges()
        self.assertIn("INFORMATION_SCHEMA.RIGHTS", seen["query"])
        self.assertEqual(set(privileges["SA"]), set(["SELECT", "DELETE"]))
        self.assertEqual(privileges["APP"], ["ALTER ANY SCHEMA"])
        self.assertEqual(areAdmins, set())

    def test_privileges_hsqldb_standard_views(self):
        # HSQLDB >= 2.0 exposes SQL standard privilege views; generic role/object
        # privileges are returned as strings.
        set_dbms("HSQLDB")
        seen = {"query": None}

        def gv(query, *a, **k):
            seen["query"] = query
            return [["PUBLIC", "SELECT"], ["PUBLIC", "USAGE"], ["DBA", "DELETE"]]

        umod.inject.getValue = gv
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        privileges, areAdmins = users.getPrivileges()
        self.assertIn("INFORMATION_SCHEMA.TABLE_PRIVILEGES", seen["query"])
        self.assertEqual(set(privileges["PUBLIC"]), set(["SELECT", "USAGE"]))
        self.assertEqual(privileges["DBA"], ["DELETE"])


class TestUsersRolesInband(_UsersBase):
    def test_roles_clickhouse_inband(self):
        # Generic role enumeration now honors a complete <roles> query block
        # (inband + blind) instead of always falling back to privileges.
        set_dbms("ClickHouse")
        seen = {"query": None}

        def gv(query, *a, **k):
            seen["query"] = query
            return [["alice", "r1"], ["alice", "r2"], ["bob", "r3"]]

        umod.inject.getValue = gv
        users = Users()
        kb.data.cachedUsersRoles = {}
        roles, areAdmins = users.getRoles()
        self.assertIn("granted_role_name", seen["query"])
        self.assertEqual(set(roles["alice"]), set(["r1", "r2"]))
        self.assertEqual(roles["bob"], ["r3"])
        self.assertEqual(areAdmins, set())

    def test_roles_clickhouse_inband_filtered_by_user(self):
        set_dbms("ClickHouse")
        conf.user = "alice"
        seen = {"query": None}

        def gv(query, *a, **k):
            seen["query"] = query
            return [["alice", "r1"]]

        umod.inject.getValue = gv
        users = Users()
        kb.data.cachedUsersRoles = {}
        roles, _ = users.getRoles()
        self.assertIn("AND (user_name = 'alice')", seen["query"])
        self.assertEqual(roles, {"alice": ["r1"]})

    def test_roles_inference_clickhouse(self):
        set_dbms("ClickHouse")
        self._inference()
        conf.user = "alice"
        seen = []

        def gv(query, *a, **k):
            seen.append(query)
            if k.get("expected") == EXPECTED.INT:
                return "2"
            return ["r2"] if len(seen) % 2 else ["r1"]

        umod.inject.getValue = gv
        users = Users()
        kb.data.cachedUsersRoles = {}
        roles, areAdmins = users.getRoles()
        self.assertTrue(any("granted_role_name" in query for query in seen))
        self.assertEqual(set(roles["alice"]), set(["r1", "r2"]))
        self.assertEqual(areAdmins, set())

    def test_roles_inference_firebird_skip_before_user(self):
        # Firebird blind roles use FIRST 1 SKIP <index> ... RDB$USER='<user>', i.e. the
        # offset placeholder comes before the user one (same order as getPrivileges).
        set_dbms("Firebird")
        self._inference()
        conf.user = "SYSDBA"
        seen = []

        def gv(query, *a, **k):
            seen.append(query)
            if k.get("expected") == EXPECTED.INT:
                return "2"
            return ["SQLMAP_ROLE"] if "SKIP 0" in query else ["RDB$ADMIN"]

        umod.inject.getValue = gv
        users = Users()
        kb.data.cachedUsersRoles = {}
        roles, _ = users.getRoles()
        self.assertTrue(any("SKIP 0" in query and "RDB$USER='SYSDBA'" in query for query in seen))
        self.assertEqual(set(roles["SYSDBA"]), set(["RDB$ADMIN", "SQLMAP_ROLE"]))


class TestUsersPrivilegesInference(_UsersBase):
    def test_privileges_inference_mysql(self):
        # Blind privilege enumeration for a named user: count, then one privilege
        # string per index. MySQL >= 5 adds each verbatim.
        set_dbms("MySQL")
        self._inference()
        conf.user = "root"
        privs = ["SELECT", "SUPER"]
        umod.inject.getValue = _inference_gv(2, privs)
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        privileges, areAdmins = users.getPrivileges()
        # the user key is wildcard-wrapped for the MySQL information_schema LIKE
        key = [k for k in privileges if "root" in k][0]
        self.assertEqual(set(privileges[key]), {"SELECT", "SUPER"})
        self.assertTrue(areAdmins)   # SUPER => admin

    def test_privileges_inference_oracle(self):
        set_dbms("Oracle")
        self._inference()
        conf.user = "system"
        umod.inject.getValue = _inference_gv(1, ["DBA"])
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        privileges, areAdmins = users.getPrivileges()
        self.assertIn("SYSTEM", privileges)
        self.assertEqual(privileges["SYSTEM"], ["DBA"])
        self.assertIn("SYSTEM", areAdmins)

    def test_privileges_inference_h2(self):
        set_dbms("H2")
        self._inference()
        conf.user = "SA"
        umod.inject.getValue = _inference_gv(2, ["SELECT, INSERT", "UPDATE"])
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        privileges, areAdmins = users.getPrivileges()
        self.assertEqual(set(privileges["SA"]), set(["SELECT", "INSERT", "UPDATE"]))
        self.assertEqual(areAdmins, set())

    def test_privileges_inference_hsqldb(self):
        set_dbms("HSQLDB")
        self._inference()
        conf.user = "SA"
        seen = []

        def gv(query, *a, **k):
            seen.append(query)
            if k.get("expected") == EXPECTED.INT:
                return "2"
            return ["USAGE"] if len(seen) % 2 == 0 else ["SELECT"]

        umod.inject.getValue = gv
        users = Users()
        kb.data.cachedUsersPrivileges = {}
        privileges, areAdmins = users.getPrivileges()
        self.assertTrue(any("INFORMATION_SCHEMA.TABLE_PRIVILEGES" in query for query in seen))
        self.assertTrue(any(query.startswith("SELECT DISTINCT(PRIVILEGE_TYPE)") for query in seen))
        self.assertEqual(set(privileges["SA"]), set(["SELECT", "USAGE"]))
        self.assertEqual(areAdmins, set())


class TestUsersPasswordHashesInference(_UsersBase):
    def test_password_hashes_inference_grouping(self):
        # Blind password-hash enumeration for two users: per-user count, then one
        # hash per index. Assert each user maps to its own hash list.
        set_dbms("MySQL")
        self._inference()
        conf.user = "root,guest"

        # per-user single hash; count is 1 for every user
        hashes = {"root": "*ROOTHASH", "guest": "*GUESTHASH"}

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.INT:
                return "1"
            for u, h in hashes.items():
                if u in query:
                    return [h]
            return [None]

        umod.inject.getValue = gv
        users = Users()
        kb.data.cachedUsersPasswords = {}
        res = users.getPasswordHashes()
        self.assertEqual(res["root"], ["*ROOTHASH"])
        self.assertEqual(res["guest"], ["*GUESTHASH"])

    def test_password_hashes_inference_old_mysql(self):
        set_dbms("MySQL")
        self._inference()
        conf.user = "root"

        def gv(query, *a, **k):
            if k.get("expected") == EXPECTED.BOOL:
                return True
            return "1" if k.get("expected") == EXPECTED.INT else ("" if "authentication_string" in query else "*ABC123")

        umod.inject.getValue = gv
        kb.data.cachedUsersPasswords = {}
        self.assertEqual(Users().getPasswordHashes()["root"], ["*ABC123"])

    def test_password_hashes_inference_dedup(self):
        # The same hash returned twice for a user must be de-duplicated at the end
        # (kb.data.cachedUsersPasswords[user] = list(set(...))).
        set_dbms("MySQL")
        self._inference()
        conf.user = "root"
        umod.inject.getValue = _inference_gv(2, ["*DUP", "*DUP"])
        users = Users()
        kb.data.cachedUsersPasswords = {}
        res = users.getPasswordHashes()
        self.assertEqual(res["root"], ["*DUP"])


class TestUsersGetUsersInference(_UsersBase):
    def test_get_users_inference(self):
        set_dbms("MySQL")
        self._inference()
        umod.inject.getValue = _inference_gv(2, ["root@localhost", "guest@%"])
        users = Users()
        kb.data.cachedUsers = []
        res = users.getUsers()
        self.assertEqual(sorted(res), ["guest@%", "root@localhost"])

    def test_is_dba_mssql(self):
        # MSSQL isDba goes through the generic checkBooleanExpression branch; drive the oracle
        # BOTH ways so a constant-True stub can't force the result
        set_dbms("Microsoft SQL Server")
        users = Users()
        umod.inject.checkBooleanExpression = lambda query, *a, **k: True
        kb.data.isDba = None
        self.assertTrue(users.isDba())
        umod.inject.checkBooleanExpression = lambda query, *a, **k: False
        kb.data.isDba = None
        self.assertFalse(users.isDba())


if __name__ == "__main__":
    unittest.main()


def tearDownModule():
    reset_dbms()   # clear any DBMS forced via set_dbms() so it can't leak into later test modules
