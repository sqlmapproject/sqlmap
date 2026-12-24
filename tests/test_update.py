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


class TestCommandUpdate(unittest.TestCase):
    def _run(self, output, returncode, type_):
        class _Process(object):
            def __init__(self, *args, **kwargs):
                self.returncode = returncode

            def communicate(self):
                return output, None

        messages = []
        saved = (conf.get("updateAll"), update.TYPE, update.subprocess.Popen, update.logger.info, update.logger.error, update.os.path.exists)

        try:
            conf.updateAll, update.TYPE, update.subprocess.Popen, update.os.path.exists = True, type_, _Process, lambda path: True
            update.logger.info = update.logger.error = lambda message, *args: messages.append(message)
            update.update()
        finally:
            conf.updateAll, update.TYPE, update.subprocess.Popen, update.logger.info, update.logger.error, update.os.path.exists = saved

        return messages

    def test_pip_messages(self):
        for output, expected in (
            (b"Successfully uninstalled sqlmap-1.10.12\nSuccessfully installed sqlmap-2.0\n", "updated to the latest revision '2.0'"),
            (b"Requirement already satisfied: sqlmap in /usr/lib/python3/dist-packages (2.0)\n", "already at the latest revision '2.0'"),
            (b"Requirement already up-to-date: sqlmap in /usr/lib/python2.7/dist-packages (1.10.12)\n", "already at the latest revision '1.10.12'"),
        ):
            self.assertIn(expected, self._run(output, 0, "pip"))

    def test_pip_unreachable_repository(self):
        # pip ends with 0 here, as the package is already installed
        output = b"WARNING: Retrying (Retry(total=0, connect=None)) after connection broken by 'NewConnectionError()': /simple/sqlmap/\nRequirement already satisfied: sqlmap in /usr/lib/python3/dist-packages (1.10.12)\n"
        messages = self._run(output, 0, "pip")
        self.assertFalse(any("the latest revision" in _ for _ in messages), messages)
        self.assertTrue(any("update could not be completed" in _ for _ in messages), messages)
        self.assertFalse(any("'git' package" in _ for _ in messages), messages)

    def test_git_failed(self):
        output = b"Updated 0 paths from the index\nfatal: unable to access 'https://github.com/sqlmapproject/sqlmap.git/': Could not resolve host: github.com\n"
        messages = self._run(output, 128, "dev")
        self.assertTrue(any("Could not resolve host: github.com" in _ for _ in messages), messages)
        self.assertFalse(any("'git' package" in _ for _ in messages), messages)   # it is installed

        if not update.IS_WIN:
            messages = self._run(b"/bin/sh: 1: git: not found\n", 127, "dev")
            self.assertTrue(any("'git' package" in _ for _ in messages), messages)

    def test_git_not_a_repository(self):
        messages = self._run(b"fatal: not a git repository (or any of the parent directories): .git\n", 128, "dev")
        self.assertTrue(any(_.startswith("not a valid git repository") for _ in messages), messages)


class TestRevisionNumber(unittest.TestCase):
    def test_not_taken_from_working_directory(self):
        import lib.core.revision as revision

        calls = []
        saved = (revision.os.path.exists, revision.subprocess.Popen)

        def _popen(*args, **kwargs):
            calls.append(kwargs.get("cwd"))
            raise OSError

        try:
            revision.os.path.exists, revision.subprocess.Popen = lambda path: False, _popen
            self.assertEqual(revision.getRevisionNumber(), None)
        finally:
            revision.os.path.exists, revision.subprocess.Popen = saved

        self.assertEqual(calls, [os.path.dirname(os.path.abspath(revision.__file__))])


if __name__ == "__main__":
    unittest.main()
