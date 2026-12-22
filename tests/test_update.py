#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Self-update through the zipball (lib/core/update.py, the --update option without a git checkout). Driven
against a throwaway installation directory with the download faked, thus neither the real one nor the
network is ever touched.
"""

import os
import shutil
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

import lib.core.update as update
from lib.core.data import conf
from lib.core.data import paths


class TestZipballUpdate(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="sqlmap_update_")
        self.saved = (paths.SQLMAP_ROOT_PATH, conf.get("updateAll"), update.TYPE, update.getLatestRevision, update.readInput, update._urllib.request.urlretrieve)
        paths.SQLMAP_ROOT_PATH = os.path.join(self.directory, "sqlmap")
        conf.updateAll = True
        update.TYPE = "dev"
        update.getLatestRevision = lambda: None
        update.readInput = lambda *args, **kwargs: True
        os.makedirs(os.path.join(paths.SQLMAP_ROOT_PATH, "lib"))
        for name in ("sqlmap.py", os.path.join("lib", "old.py")):
            self._write(os.path.join(paths.SQLMAP_ROOT_PATH, name), "old")

    def tearDown(self):
        paths.SQLMAP_ROOT_PATH, conf.updateAll, update.TYPE, update.getLatestRevision, update.readInput, update._urllib.request.urlretrieve = self.saved
        shutil.rmtree(self.directory, ignore_errors=True)

    def _write(self, path, content):
        with open(path, "w") as f:
            f.write(content)

    def _read(self, *args):
        with open(os.path.join(paths.SQLMAP_ROOT_PATH, *args)) as f:
            return f.read()

    def test_failed_download_keeps_installation(self):
        def _failing(url):
            raise IOError("network is unreachable")

        def _garbage(url):
            path = os.path.join(self.directory, "garbage")
            self._write(path, "<html>captive portal</html>")
            return path, None

        for urlretrieve in (_failing, _garbage):
            update._urllib.request.urlretrieve = urlretrieve
            update.update()
            self.assertEqual(self._read("sqlmap.py"), "old")
            self.assertEqual(self._read("lib", "old.py"), "old")

    def test_successful_update(self):
        path = os.path.join(self.directory, "archive.zip")
        with zipfile.ZipFile(path, "w") as f:
            f.writestr("sqlmap-master/sqlmap.py", "new")
            f.writestr("sqlmap-master/lib/core/settings.py", "VERSION = \"9.9\"\n")
        update._urllib.request.urlretrieve = lambda url: (path, None)
        update.update()
        self.assertEqual(self._read("sqlmap.py"), "new")
        self.assertFalse(os.path.exists(os.path.join(paths.SQLMAP_ROOT_PATH, "lib", "old.py")))


if __name__ == "__main__":
    unittest.main()
