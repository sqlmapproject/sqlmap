#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Dictionary-attack machinery in lib/utils/hash.py (the cracking loop, hash-file
parsing, result storage and table/cache post-processing) - the part NOT covered
by tests/test_hash.py, which only exercises the pure hash-format functions.

These run the single-process cracking path (conf.disableMulti=True) against a
TINY temp wordlist that contains the known plaintext, so a known hash is cracked
deterministically in milliseconds without interactive prompts, multiprocessing
pools, network, or the real default dictionary. conf.hashDB is forced to None so
hashDBRetrieve/hashDBWrite become no-ops (no session DB side effects).
"""

import glob
import hashlib
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.utils import hash as H
from lib.core.data import conf, kb
from lib.core.enums import MKSTEMP_PREFIX

import atexit
import shutil
SCRATCH = tempfile.mkdtemp(prefix="sqlmap_test_hashcrack_")
atexit.register(lambda: shutil.rmtree(SCRATCH, ignore_errors=True))

# known plaintext / hashes shared across tests
PW = "testpass"
MD5_HASH = hashlib.md5(PW.encode("utf-8")).hexdigest()


def _produce(queue, count):
    for i in range(count):
        queue.put(("user%d" % i, "hash%d" % i, "x" * 50))


class _CrackBase(unittest.TestCase):
    """Sets up a tiny wordlist and non-interactive, no-DB, single-process state."""

    @classmethod
    def setUpClass(cls):
        cls._tmpfiles = []

        # tiny wordlist containing the known plaintext (plus decoys)
        cls.wordlist = os.path.join(SCRATCH, "test_hash_crack_wl.txt")
        with open(cls.wordlist, "w") as f:
            f.write("foo\nbar\n%s\nbaz\n" % PW)
        cls._tmpfiles.append(cls.wordlist)

    @classmethod
    def tearDownClass(cls):
        for path in cls._tmpfiles:
            try:
                os.remove(path)
            except OSError:
                pass

    def setUp(self):
        # snapshot global state we mutate
        self._saved = {
            "disableMulti": conf.disableMulti,
            "hashDB": conf.hashDB,
            "hashFile": conf.hashFile,
            "wordlists": kb.wordlists,
            "cachedUsersPasswords": kb.data.cachedUsersPasswords if "cachedUsersPasswords" in kb.data else None,
            "storeHashes": kb.choices.storeHashes if "storeHashes" in kb.choices else None,
        }

        # deterministic, fast, side-effect-free cracking
        conf.disableMulti = True
        conf.hashDB = None
        kb.wordlists = [self.wordlist]

        # cracking prints "[INFO] cracked password ..." via dataToStdout(forceOutput=True), which
        # bypasses both the logger and kb.wizardMode suppression; redirect stdout so the unittest
        # report stays clean (these tests assert on return values/kb, never on console output).
        self._saved_stdout = sys.stdout
        sys.stdout = open(os.devnull, "w")

    def tearDown(self):
        if getattr(self, "_saved_stdout", None) is not None:
            try:
                sys.stdout.close()
            finally:
                sys.stdout = self._saved_stdout
        conf.disableMulti = self._saved["disableMulti"]
        conf.hashDB = self._saved["hashDB"]
        conf.hashFile = self._saved["hashFile"]
        kb.wordlists = self._saved["wordlists"]
        kb.data.cachedUsersPasswords = self._saved["cachedUsersPasswords"]
        kb.choices.storeHashes = self._saved["storeHashes"]


class TestDefaultDictionary(_CrackBase):
    def test_depends_on_hash_type(self):
        saved, used = (H._bruteProcessVariantA, H._bruteProcessVariantB, H.readInput), []
        try:
            H._bruteProcessVariantA = lambda *args: used.append((args[1], args[6]))
            H._bruteProcessVariantB = lambda *args: used.append((args[3], args[9]))
            H.readInput = lambda message, default=None, *args, **kwargs: False if kwargs.get("boolean") else default
            kb.wordlists = None
            H.dictionaryAttack({"a": ["$P$B8rVv1kUwTGcOmQRwn4u7Q9eBq0xZz1"], "b": [MD5_HASH]})
            self.assertEqual(dict(used), {H.HASH.PHPASS: [H.paths.SMALL_DICT], H.HASH.MD5_GENERIC: [H.paths.WORDLIST]})

            del used[:]
            kb.wordlists = [self.wordlist]
            H.dictionaryAttack({"a": ["$P$B8rVv1kUwTGcOmQRwn4u7Q9eBq0xZz1"], "b": [MD5_HASH]})
            self.assertEqual(set(_[1][0] for _ in used), set((self.wordlist,)))
        finally:
            H._bruteProcessVariantA, H._bruteProcessVariantB, H.readInput = saved


class TestDictionaryAttack(_CrackBase):
    def test_crack_md5_generic_variant_a(self):
        # generic (no-salt) algorithms go through _bruteProcessVariantA
        results = H.dictionaryAttack({"admin": [MD5_HASH]})
        self.assertEqual(results, [("admin", MD5_HASH, PW)])

    def test_crack_mysql_old(self):
        # same regular expression in HASH.ORACLE_OLD resulted with a usage of the wrong function
        h = H.mysql_old_passwd(PW, uppercase=False)
        self.assertEqual(H.dictionaryAttack({"admin": [h]}), [("admin", h, PW)])

    def test_crack_postgres_variant_b(self):
        # username-dependent algorithm goes through _bruteProcessVariantB
        h = H.postgres_passwd(PW, "testuser", uppercase=False)
        results = H.dictionaryAttack({"testuser": [h]})
        self.assertEqual(results, [("testuser", h, PW)])

    def test_crack_django_md5_salted_variant_b(self):
        # salted algorithm: salt is parsed out of the stored hash by dictionaryAttack
        h = H.django_md5_passwd(PW, "salt")
        results = H.dictionaryAttack({"u2": [h]})
        self.assertEqual(results, [("u2", h, PW)])

    def test_crack_ldap_salted_variant_b(self):
        # '{SSHA...}' scheme prefix must not be treated as a part of the Base64 encoded digest and salt
        for hash_ in ("{SSHA}b6Pws1EHTS3fKjeOIwAiP6yGMzsRbMjh", "{SSHA256}rysTpaw8VhrICRmvuXxSCNqW3qV6okf8vwNORfKIo4apHZowSlQDYw==", "{SSHA512}7aN5pPaVW5VAyjeuxCx5bTKX9/g5cB9nXHBvet7nyCnRp2rejtqZdYzqg27SdwCdNOwRgeQj/rTBU3dP0dV+vKkdmjBKVANj"):
            self.assertEqual(H.dictionaryAttack({"u3": [hash_]}), [("u3", hash_, PW)])
    def test_crack_vbulletin_colon_in_salt(self):
        # vBulletin salt consists of arbitrary printable characters (including ':')
        hash_ = "a457f67e1da9bfba7e0071169033385b:a:b"
        self.assertEqual(H.dictionaryAttack({"u4": [hash_]}), [("u4", hash_, PW)])
    def test_crack_werkzeug_unicode_hash(self):
        # dumped values are Unicode, while Python 2's pbkdf2_hmac() accepts only native string for the hash name
        hash_ = u"pbkdf2:sha1:1000$sAlT$711ddc785aa134d4b3b885036ef89104571e3d4d"
        self.assertEqual(H.dictionaryAttack({"u5": [hash_]}), [("u5", hash_, PW)])

    def test_multiple_salted_hashes_are_all_attempted(self):
        # the salted path mutates attack_info via _finalize after each crack; it must not skip the
        # following hash when iterating (two crackable hashes must both be returned)
        h1 = H.django_md5_passwd(PW, "salt1")
        h2 = H.django_md5_passwd(PW, "salt2")
        results = H.dictionaryAttack({"u1": [h1], "u2": [h2]})
        self.assertEqual(sorted(results), sorted([("u1", h1, PW), ("u2", h2, PW)]))

    def test_no_password_found_returns_empty(self):
        # plaintext not in wordlist -> nothing cracked
        h = hashlib.md5(b"not-in-wordlist-xyz").hexdigest()
        results = H.dictionaryAttack({"admin": [h]})
        self.assertEqual(results, [])

    def test_unknown_hash_format_ignored(self):
        # a value that hashRecognition rejects produces no hash_regexes and no results
        results = H.dictionaryAttack({"admin": ["not_a_hash"]})
        self.assertEqual(results, [])

    def test_vbulletin_hashcat_modes(self):
        # Reference: https://hashcat.net/wiki/doku.php?id=example_hashes
        self.assertEqual(H.HASHCAT_MODES[H.hashRecognition("16780ba78d2d5f02f3202901c1b6d975:568")], 2611)
        self.assertEqual(H.HASHCAT_MODES[H.hashRecognition("bf366348c53ddcfbd16e63edfdd1eee6:181264250056774603641874043270")], 2711)

    def test_empty_attack_dict(self):
        self.assertEqual(H.dictionaryAttack({}), [])


class TestCrackHashFile(_CrackBase):
    def setUp(self):
        super(TestCrackHashFile, self).setUp()
        # capture the parsed attack_dict that crackHashFile feeds to dictionaryAttack
        self._captured = {}
        self._real_attack = H.dictionaryAttack

        def _capture(attack_dict):
            self._captured.clear()
            self._captured.update(attack_dict)
            return []

        H.dictionaryAttack = _capture

    def tearDown(self):
        H.dictionaryAttack = self._real_attack
        super(TestCrackHashFile, self).tearDown()

    def test_user_colon_hash_file(self):
        path = os.path.join(SCRATCH, "test_hash_crack_hashes.txt")
        with open(path, "w") as f:
            f.write("admin:%s\n" % MD5_HASH)
        self._tmpfiles.append(path)

        conf.hashFile = path
        self.assertIsNone(H.crackHashFile(path))

        # the "user:hash" line is parsed into {username: [hash]}
        self.assertEqual(self._captured, {"admin": [MD5_HASH]})

    def test_user_with_multiple_hashes(self):
        path = os.path.join(SCRATCH, "test_hash_crack_multiple.txt")
        sha1_hash = hashlib.sha1(PW.encode("utf-8")).hexdigest()
        with open(path, "w") as f:
            f.write("admin:%s\nadmin:%s\n" % (MD5_HASH, sha1_hash))
        self._tmpfiles.append(path)

        conf.hashFile = path
        H.crackHashFile(path)

        self.assertEqual(self._captured, {"admin": [MD5_HASH, sha1_hash]})

    def test_bare_hash_file(self):
        # no "user:hash" structure -> a dummy user is synthesised per line
        path = os.path.join(SCRATCH, "test_hash_crack_bare.txt")
        with open(path, "w") as f:
            f.write("%s\n" % MD5_HASH)
        self._tmpfiles.append(path)

        conf.hashFile = path
        self.assertIsNone(H.crackHashFile(path))

        from lib.core.settings import DUMMY_USER_PREFIX
        self.assertEqual(len(self._captured), 1)
        (key, value), = self._captured.items()
        # the synthesised key uses the dummy-user prefix and maps to the bare hash
        self.assertTrue(key.startswith(DUMMY_USER_PREFIX),
                        msg="bare line was not assigned a dummy user: %r" % key)
        self.assertEqual(value, [MD5_HASH])

    def test_hash_sign_in_salt(self):
        line = "%s:a#b" % MD5_HASH
        path = os.path.join(SCRATCH, "salted.txt")
        with open(path, "w") as f:
            f.write("# comment\n%s\n" % line)
        conf.hashFile = path
        H.crackHashFile(path)
        self.assertEqual(list(self._captured.values()), [[line]])


class TestFinalize(_CrackBase):
    def test_larger_number_of_results(self):
        # results not fitting into the pipe used to be lost because of (too early) termination of processes
        import multiprocessing
        context = multiprocessing.get_context("fork") if "fork" in getattr(multiprocessing, "get_all_start_methods", lambda: ())() else multiprocessing
        queue = context.Queue()
        process = context.Process(target=_produce, args=(queue, 5000))
        process.start()
        while queue.empty() and process.is_alive():     # Note: start of a process can take a while (e.g. on a busy Windows machine)
            time.sleep(0.1)
        results = []
        H._finalize(queue, results, [process])
        self.assertEqual(len(results), 5000)


class TestAttackCachedUsersPasswords(_CrackBase):
    def test_annotates_cleartext(self):
        kb.data.cachedUsersPasswords = {"admin": [MD5_HASH]}
        H.attackCachedUsersPasswords()
        # the original value is augmented in place with the recovered clear-text
        self.assertIn("clear-text password: %s" % PW, kb.data.cachedUsersPasswords["admin"][0])

    def test_no_cached_data_is_noop(self):
        kb.data.cachedUsersPasswords = {}
        # must simply return without touching anything
        self.assertIsNone(H.attackCachedUsersPasswords())


class TestAttackDumpedTable(_CrackBase):
    def setUp(self):
        super(TestAttackDumpedTable, self).setUp()
        self._saved_table = kb.data.get("dumpedTable")
        self._saved_batch, conf.batch = conf.batch, True

    def tearDown(self):
        kb.data.dumpedTable, conf.batch = self._saved_table, self._saved_batch
        super(TestAttackDumpedTable, self).tearDown()

    def _attack(self, **columns):
        kb.data.dumpedTable = dict((_, {"length": 0, "values": columns[_]}) for _ in columns)
        kb.data.dumpedTable["__infos__"] = {"count": max(len(_) for _ in columns.values()), "table": "t", "db": "d"}
        H.attackDumpedTable()
        return dict((_, kb.data.dumpedTable[_]["values"]) for _ in columns)

    def test_base64_digest_is_annotated(self):
        hash_ = "F5rUXGziy5fPECniEgRugQ=="  # Base64 encoded (raw) MD5("testpass")
        self.assertEqual(self._attack(username=["admin"], pwd=[hash_])["pwd"], ["%s (%s)" % (hash_, PW)])
    def test_multiple_hash_columns_without_user_column(self):
        sha1_hash = hashlib.sha1(PW.encode("utf-8")).hexdigest()
        self.assertEqual(self._attack(pwd1=[MD5_HASH], pwd2=[sha1_hash]), {"pwd1": ["%s (%s)" % (MD5_HASH, PW)], "pwd2": ["%s (%s)" % (sha1_hash, PW)]})


class TestStoreHashesToFile(_CrackBase):
    def setUp(self):
        super(TestStoreHashesToFile, self).setUp()
        # own directory, as other (e.g. parallel) runs put the same files into the common one
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        self.addCleanup(setattr, tempfile, "tempdir", tempfile.tempdir)
        tempfile.tempdir = directory

    def _hash_tempfiles(self):
        pattern = os.path.join(tempfile.gettempdir(), MKSTEMP_PREFIX.HASHES + "*")
        return set(glob.glob(pattern))

    def test_store_disabled_writes_nothing(self):
        kb.choices.storeHashes = False
        before = self._hash_tempfiles()
        H.storeHashesToFile({"admin": [MD5_HASH]})
        self.assertEqual(self._hash_tempfiles(), before)

    def test_store_enabled_writes_recognised_hash(self):
        kb.choices.storeHashes = True
        before = self._hash_tempfiles()
        try:
            H.storeHashesToFile({"admin": [MD5_HASH]})
            new = self._hash_tempfiles() - before
            self.assertEqual(len(new), 1)
            with open(next(iter(new))) as fh:
                written = fh.read()
            self.assertIn(MD5_HASH, written)
            self.assertIn("admin", written)
        finally:
            for path in self._hash_tempfiles() - before:
                try:
                    os.remove(path)
                except OSError:
                    pass

    def test_empty_attack_dict_is_noop(self):
        kb.choices.storeHashes = True
        before = self._hash_tempfiles()
        H.storeHashesToFile({})
        self.assertEqual(self._hash_tempfiles(), before)


class TestMultiprocessing(_CrackBase):
    """Same as above, but with (many) worker processes"""

    def setUp(self):
        super(TestMultiprocessing, self).setUp()
        import multiprocessing
        self._cpus = [(_, _.cpu_count) for _ in (os, multiprocessing) if hasattr(_, "cpu_count")]
        for module, _ in self._cpus:
            module.cpu_count = lambda: 8
        conf.disableMulti = False

    def tearDown(self):
        for module, original in self._cpus:
            module.cpu_count = original
        H._multiprocessing = None
        super(TestMultiprocessing, self).tearDown()

    def _crack(self, count):
        words = ["word%d" % _ for _ in range(count)]
        path = os.path.join(SCRATCH, "words%d.txt" % count)
        with open(path, "w") as f:
            f.write("\n".join(words))
        kb.wordlists = [path]
        results = H.dictionaryAttack(dict(("user%d" % i, [hashlib.md5(word.encode("utf-8")).hexdigest()]) for i, word in enumerate(words)))
        return len(set(_[2] for _ in results))

    def test_whole_wordlist_is_tried(self):
        # words used to be skipped as soon as the first of processes finished its part of a (small) wordlist
        for _ in range(3):
            self.assertEqual(self._crack(200), 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
