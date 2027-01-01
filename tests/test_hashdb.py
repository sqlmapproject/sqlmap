#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Session storage layer (lib/utils/hashdb.py) - the on-disk SQLite cache that
makes --flush-session / resume work.

Exercised against a REAL temporary SQLite file (no network, no DBMS): scalar
write/retrieve, serialized round-trip for every container type sqlmap stores,
overwrite semantics, missing-key -> None, and key-hash determinism.

This is also the end-to-end regression for the base64-pickle bytes fix: a
serialized value containing raw `bytes` must survive a write/flush/retrieve
cycle on both Python 2 and 3 (it silently failed on py3 before the patch.py fix).
"""

import os
import sqlite3
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.utils.hashdb import HashDB
from lib.core.common import hashDBRetrieve
from lib.core.common import hashDBWrite
from lib.utils import hashdb
from lib.core.data import conf
from lib.core.data import kb
from lib.core.datatype import AttribDict
from lib.core.bigarray import BigArray


class _HashDBCase(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".sqlite")
        os.close(fd)
        os.remove(self.path)            # HashDB creates it lazily
        self.db = HashDB(self.path)

    def tearDown(self):
        try:
            self.db.closeAll()
        except Exception:
            pass
        if os.path.exists(self.path):
            os.remove(self.path)


class TestSessionKey(_HashDBCase):
    KEYS = ("hashDB", "hostname", "port", "path", "direct", "flushSession", "freshQueries")

    def test_ports_not_mixed(self):
        # different web servers on the same host (e.g. local containers) must not share the results
        saved = (dict((_, conf.get(_)) for _ in self.KEYS), kb.resumeValues)
        conf.update({"hashDB": self.db, "hostname": "127.0.0.1", "path": "/", "direct": None, "flushSession": False, "freshQueries": False})
        kb.resumeValues = True
        try:
            for port in (80, 8001, 8002):
                conf.port = port
                self.assertIsNone(hashDBRetrieve("query"))
                hashDBWrite("query", "value%d" % port)
                self.db.flush()
                self.assertEqual(hashDBRetrieve("query"), "value%d" % port)
        finally:
            conf.update(saved[0])
            kb.resumeValues = saved[1]

    def test_direct_databases_not_mixed(self):
        # e.g. two SQLite files
        saved = (dict((_, conf.get(_)) for _ in self.KEYS + ("dbmsDb",)), kb.resumeValues)
        conf.update({"hashDB": self.db, "hostname": "localhost", "path": None, "port": 0, "direct": "sqlite3://a.db", "flushSession": False, "freshQueries": False})
        kb.resumeValues = True
        try:
            for conf.dbmsDb in ("a.db", "b.db"):
                self.assertIsNone(hashDBRetrieve("query"))
                hashDBWrite("query", conf.dbmsDb)
                self.db.flush()
                self.assertEqual(hashDBRetrieve("query"), conf.dbmsDb)
        finally:
            conf.update(saved[0])
            kb.resumeValues = saved[1]


class TestScalar(_HashDBCase):
    def test_string_roundtrip(self):
        self.db.write("greeting", "hello")
        self.db.flush()
        self.assertEqual(self.db.retrieve("greeting"), "hello")

    def test_non_serialized_number_comes_back_as_text(self):
        # non-serialized writes are stored via getUnicode()
        self.db.write("num", 5)
        self.db.flush()
        self.assertEqual(self.db.retrieve("num"), "5")

    def test_missing_key_is_none(self):
        self.assertIsNone(self.db.retrieve("never-written"))

    def test_overwrite_last_wins(self):
        self.db.write("k", "v1")
        self.db.write("k", "v2")
        self.db.flush()
        self.assertEqual(self.db.retrieve("k"), "v2")

    def test_keys_are_independent(self):
        self.db.write("a", "1")
        self.db.write("b", "2")
        self.db.flush()
        self.assertEqual(self.db.retrieve("a"), "1")
        self.assertEqual(self.db.retrieve("b"), "2")


class TestSerialized(_HashDBCase):
    def test_list_dict_tuple_set(self):
        cases = {
            "list":  [1, 2, 3, "x"],
            "dict":  {"k": [1, {"n": "v"}]},
            "tuple": (1, "a", None),
            "set":   set([1, 2, 3]),
        }
        for key, val in cases.items():
            self.db.write(key, val, True)
        self.db.flush()
        for key, val in cases.items():
            self.assertEqual(self.db.retrieve(key, True), val, msg="serialized round-trip for %s" % key)

    def test_attribdict_roundtrip(self):
        ad = AttribDict()
        ad.x = 1
        ad.y = [1, 2]
        self.db.write("ad", ad, True)
        self.db.flush()
        got = self.db.retrieve("ad", True)
        self.assertIsInstance(got, AttribDict)
        self.assertEqual(got.x, 1)
        self.assertEqual(got.y, [1, 2])

    def test_foreign_mapping_roundtrips_as_dict(self):
        # a stdlib dict subclass (e.g. OrderedDict) must round-trip its data rather than
        # silently degrade to its text repr (session codec: round-trip or fail loudly)
        from collections import OrderedDict
        from thirdparty import six
        val = OrderedDict([("b", 2), ("a", [1, {"n": "v"}])])
        self.db.write("od", val, True)
        self.db.flush()
        got = self.db.retrieve("od", True)
        self.assertEqual(got, {"b": 2, "a": [1, {"n": "v"}]})   # data preserved (was lost to text repr before)
        if six.PY3:
            self.assertEqual(list(got), ["b", "a"])             # order preserved where dicts are ordered

    def test_bigarray_roundtrip(self):
        self.db.write("ba", BigArray([1, 2, 3]), True)
        self.db.flush()
        got = self.db.retrieve("ba", True)
        self.assertIsInstance(got, BigArray)
        self.assertEqual(list(got), [1, 2, 3])

    def test_bytes_containing_value_survives(self):
        # REGRESSION (base64-pickle bytes fix): silently failed to restore on py3 before the fix.
        # Must round-trip through SQLite, not the in-memory caches: write+flush here, then open a
        # FRESH HashDB on the same file (empty read/write caches) so retrieve() hits the disk path.
        value = {"raw": b"\x00\x01\xff", "items": [b"ab", "s", 1]}
        self.db.write("bytesval", value, True)
        self.db.flush()

        fresh = HashDB(self.path)
        try:
            # sanity: the value is genuinely not in the fresh in-memory caches
            self.assertFalse(fresh._write_cache)
            hash_ = HashDB.hashKey("bytesval")
            self.assertIsNone(fresh._read_cache.get(hash_))
            self.assertEqual(fresh.retrieve("bytesval", True), value)
        finally:
            fresh.closeAll()


class TestKeyHashing(_HashDBCase):
    def test_distinct_keys_distinct_hashes(self):
        # a broken hashKey that keys only on (say) length or the last char would collide; require
        # 200 distinct keys to map to 200 distinct hashes. (Determinism is implied: the retrieve
        # round-trips in TestScalar already depend on hashKey being stable.)
        keys = ["key_%d_%s" % (i, "abcdefgh"[i % 8]) for i in range(200)]
        hashes = set(HashDB.hashKey(k) for k in keys)
        self.assertEqual(len(hashes), len(keys), msg="hashKey produced collisions across distinct keys")


class TestFailedFlush(_HashDBCase):
    def _stored(self):
        connection = sqlite3.connect(self.path)
        try:
            return connection.execute("SELECT COUNT(*) FROM storage").fetchone()[0]
        finally:
            connection.close()

    def _failOnce(self, ex):
        # the tenth INSERT fails (and keeps failing until the method returns)
        db, state = self.db, {"count": 0}

        class _Cursor(object):
            def __init__(self, cursor):
                self._cursor = cursor

            def __getattr__(self, name):
                return getattr(self._cursor, name)

            def execute(self, statement, *args):
                if statement.startswith("INSERT"):
                    state["count"] += 1
                    if state["count"] >= 10:
                        raise ex
                return self._cursor.execute(statement, *args)

        saved, db.cursor = db.cursor, _Cursor(db.cursor)
        retries, hashdb.HASHDB_FLUSH_RETRIES = hashdb.HASHDB_FLUSH_RETRIES, 0
        try:
            db.flush()
        finally:
            db.cursor, hashdb.HASHDB_FLUSH_RETRIES = saved, retries

    def test_values_are_kept(self):
        for ex in (KeyboardInterrupt(), sqlite3.OperationalError("database is locked")):
            for i in range(50):
                self.db.write("%s%d" % (type(ex).__name__, i), "value")
            try:
                self._failOnce(ex)
            except KeyboardInterrupt:
                pass
            self.assertEqual(len(self.db._write_cache), 50)
            self.db.write("%s0" % type(ex).__name__, "newer")
            self.db.flush()
            self.assertEqual(self.db._write_cache, {})
            self.db._read_cache.clear()
            self.assertEqual(self.db.retrieve("%s0" % type(ex).__name__), "newer")
        self.assertEqual(self._stored(), 100)


class TestParallelWriters(_HashDBCase):
    def test_wal_file_stays_small(self):
        def _write(index):
            for i in range(10000):
                self.db.write("%d-%d" % (index, i), "x" * 100)

        threads = [threading.Thread(target=_write, args=(_,)) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.db.flush()

        connection = sqlite3.connect(self.path)
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM storage").fetchone()[0], 80000)
        connection.close()

        if os.path.exists("%s-wal" % self.path):    # Note: not used in case of PyPy
            self.assertLess(os.path.getsize("%s-wal" % self.path), 32 * 1024 * 1024)


class TestUnusableSessionFile(unittest.TestCase):
    def test_no_traceback_on_exit(self):
        # session file that can't be opened is first noticed during the final flush (i.e. outside of the main exception handling)
        import shutil
        import subprocess
        import threading

        from thirdparty.six.moves import BaseHTTPServer

        class Handler(BaseHTTPServer.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"static")

            def log_message(self, *args):
                pass

        server = BaseHTTPServer.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()

        directory = tempfile.mkdtemp()
        os.makedirs(os.path.join(directory, "127.0.0.1", "session.sqlite"))
        try:
            process = subprocess.Popen([sys.executable, "-B", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sqlmap.py"), "-u", "http://127.0.0.1:%d/?id=1" % server.server_address[1], "--batch", "--technique=B", "--output-dir=%s" % directory], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            output = process.communicate(b"")[0]
        finally:
            server.shutdown()
            server.server_close()
            shutil.rmtree(directory, ignore_errors=True)
        self.assertIn(b"error occurred while opening a session file", output)
        self.assertNotIn(b"Traceback", output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
