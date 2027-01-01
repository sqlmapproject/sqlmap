#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Offline tests for the '-c' configuration-file contract.

configFileParser() walks optDict and reads an option only from the section named after the family that
declares it, so an option is silently dropped - a debug line, nothing else - when the shipped template
and optDict disagree about either its NAME or its SECTION. Both halves of that contract are pinned here
because both had already drifted: three real switches were missing from optDict entirely, the
[Brute force] section could never match the "Brute" family, 'sessionFile' sat under [General] while it
is declared under Target, and two options outlived the switches they configured.
"""

import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

from lib.core.optiondict import optDict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(ROOT, "sqlmap.conf")

_SECTION_REGEX = re.compile(r"^\[(?P<name>.+)\]\s*$")
_OPTION_REGEX = re.compile(r"^(?P<name>[A-Za-z][A-Za-z0-9_]*)\s*=")


def _configOptions():
    """Every (section, option) pair the shipped template declares, in file order."""

    retVal, section = [], None

    with open(CONFIG) as f:
        for line in f:
            line = line.strip()
            match = _SECTION_REGEX.match(line)
            if match:
                section = match.group("name")
                continue
            match = _OPTION_REGEX.match(line)
            if match:
                retVal.append((section, match.group("name")))

    return retVal


def _sources():
    retVal = []

    for root in ("lib", "plugins"):
        for base, _, files in os.walk(os.path.join(ROOT, root)):
            for name in files:
                if name.endswith(".py"):
                    with open(os.path.join(base, name)) as f:
                        retVal.append(f.read())

    return "\n".join(retVal)


class TestSurroundingWhitespace(unittest.TestCase):
    def test_roundtrip(self):
        from lib.core.common import saveConfig
        from lib.core.data import conf
        from lib.parse.configfile import configFileParser

        handle, filename = tempfile.mkstemp()
        os.close(handle)
        old = dict((_, conf.get(_)) for _ in ("url", "suffix"))

        try:
            for value in (" -- ", " AND 'a'='a", "-- -", " ", '" -- "', '"foo"', "'foo '", 'a "b" ', "a;b ;c "):
                saveConfig({"url": "http://127.0.0.1/?id=1", "suffix": value}, filename)
                conf.suffix = None
                configFileParser(filename)
                self.assertEqual(conf.suffix, value)
        finally:
            os.remove(filename)
            conf.update(old)


class TestConfigFileContract(unittest.TestCase):
    def test_template_is_not_empty(self):
        self.assertGreater(len(_configOptions()), 100)

    def test_every_option_is_readable_from_its_section(self):
        """The actual lookup configFileProxy() performs: optDict[section][option]."""

        unreadable = ["[%s] %s" % (section, option) for section, option in _configOptions()
                      if option not in optDict.get(section, {})]
        self.assertEqual(unreadable, [], "silently ignored when set via '-c': %s" % ", ".join(unreadable))

    def test_every_section_names_a_family(self):
        sections = set(section for section, _ in _configOptions())
        self.assertEqual(sorted(sections - set(optDict)), [])

    def test_no_option_outlives_its_switch(self):
        """An option nothing reads any more is worse than absent: it reads as supported and does
        nothing. Consumption is either a 'conf.<name>' reference or a lookup by name (the API and the
        library facade address options as strings)."""

        sources = _sources()
        orphans = sorted(set(option for _, option in _configOptions()
                             if not re.search(r"\bconf\.%s\b" % option, sources) and '"%s"' % option not in sources))
        self.assertEqual(orphans, [], "configure nothing: %s" % ", ".join(orphans))

    def test_every_documented_switch_is_known(self):
        """The other direction: a documented switch missing from optDict is silently dropped by '--save'
        and rejected by the REST API (hidden ones are added directly to the 'parser')."""

        with open(os.path.join(ROOT, "lib", "parse", "cmdline.py")) as f:
            documented = re.findall(r'(?<!parser)\.add_argument\([^\n]*dest="(\w+)"', f.read())

        self.assertGreater(len(documented), 100)
        known = set(option for options in optDict.values() for option in options)
        self.assertEqual(sorted(set(documented) - known - set(("header", "mnemonics", "gui", "shell", "tui"))), [])


class TestConfigFileRoundTrip(unittest.TestCase):
    """'--save' writes through the same optDict families, and the library facade serializes its kwargs
    that way before handing them over as '-c'. So a config sqlmap writes must be one sqlmap can read."""

    def test_saved_config_reads_back(self):
        import tempfile

        from lib.core.common import saveConfig
        from lib.core.data import conf
        from lib.parse.configfile import configFileParser

        handle, path = tempfile.mkstemp(suffix=".ini")
        os.close(handle)

        # `conf` is the process-wide singleton every other test file shares, so this one saves and
        # restores the WHOLE of it. Clearing it (or leaving a key behind) is not a local mistake: an
        # emptied conf makes `conf.get("direct")` answer for the rest of the run, which silently turns
        # urlencode() into the identity function in test files that run later.
        saved = dict(conf)

        try:
            conf.url = "http://127.0.0.1:1/?id=1"
            conf.commonTables = True
            conf.getLinks = True
            conf.getAudit = True
            conf.authRefresh = "refresh_auth.py"
            conf.tablePrefix = "zzz"
            saveConfig(conf, path)

            conf.url, conf.commonTables, conf.tablePrefix = None, False, "overwritten"
            conf.getLinks = False
            conf.getAudit = False
            conf.authRefresh = None
            configFileParser(path)

            self.assertEqual(conf.url, "http://127.0.0.1:1/?id=1")
            self.assertTrue(conf.commonTables)
            self.assertTrue(conf.getLinks)
            self.assertTrue(conf.getAudit)
            self.assertEqual(conf.authRefresh, "refresh_auth.py")
            self.assertEqual(conf.tablePrefix, "zzz")
        finally:
            conf.clear()
            conf.update(saved)
            os.unlink(path)

    def test_option_in_former_section(self):
        # 'authRefresh' was a part of the section [General] before being moved to [Request]
        import tempfile

        from lib.core.data import conf
        from lib.parse.configfile import configFileParser

        handle, path = tempfile.mkstemp(suffix=".ini")
        os.write(handle, b"[Target]\nurl = http://127.0.0.1:1/?id=1\n\n[General]\nauthRefresh = refresh_auth.py\n")
        os.close(handle)
        saved = dict(conf)

        try:
            configFileParser(path)
            self.assertEqual(conf.authRefresh, "refresh_auth.py")
        finally:
            conf.clear()
            conf.update(saved)
            os.unlink(path)

    def test_explicit_zero_survives(self):
        # '-v 0 --retries 0 --save=...' followed by '-c' ended up with defaults (1 and 3)
        import tempfile

        from lib.core.common import saveConfig
        from lib.core.data import conf
        from lib.parse.configfile import configFileParser

        handle, path = tempfile.mkstemp(suffix=".ini")
        os.close(handle)
        saved = dict(conf)

        try:
            saveConfig({"url": "http://127.0.0.1:1/?id=1", "verbose": 0, "retries": 0}, path)
            conf.verbose = conf.retries = None
            configFileParser(path)
            self.assertEqual((conf.verbose, conf.retries), (0, 0))
        finally:
            conf.clear()
            conf.update(saved)
            os.unlink(path)


class TestConfigValues(unittest.TestCase):
    def test_semicolon(self):
        """Python 2 used to silently cut the value (e.g. SQL statement from --gui) at the first ' ;'."""

        from lib.core.common import saveConfig
        from lib.core.data import conf
        from lib.parse.configfile import configFileParser

        handle, path = tempfile.mkstemp()
        os.close(handle)
        backup = dict(conf)

        try:
            saveConfig({"url": "http://www.target.com/?id=1", "cookie": "a=1 ;b=2", "sqlQuery": "SELECT 1 ; SELECT 2"}, path)
            configFileParser(path)
            self.assertEqual((conf.cookie, conf.sqlQuery), ("a=1 ;b=2", "SELECT 1 ; SELECT 2"))
        finally:
            conf.clear()
            conf.update(backup)
            os.remove(path)


    def test_multiline(self):
        """Empty lines were dropped by Python 2 (e.g. those between the headers and values of a multipart body),
        lines starting with '#' or ';' by Python 3, and indentation by both"""

        from lib.core.common import saveConfig
        from lib.core.data import conf
        from lib.parse.configfile import configFileParser

        handle, path = tempfile.mkstemp()
        os.close(handle)
        backup = dict(conf)

        try:
            for value in (u"--X\nContent-Disposition: form-data; name=\"id\"\n\n1\n--X--\n", u"a\n# b\n; c\n\n\nd", u'{\n  "id": 1\n}', u"\n\na", u" a\n b ", u"\u00a0a"):
                saveConfig({"url": "http://www.target.com/?id=1", "data": value}, path)
                conf.data = None
                configFileParser(path)
                self.assertEqual(conf.data, value)
        finally:
            conf.clear()
            conf.update(backup)
            os.remove(path)

    def test_literal_config_line_marker_roundtrip(self):
        from lib.core.common import saveConfig
        from lib.core.data import conf
        from lib.parse.configfile import configFileParser

        handle, path = tempfile.mkstemp()
        os.close(handle)
        backup = dict(conf)
        try:
            for value in ("x __CONFIG_LINE__ y", "__CONFIG_LINE__", "a\n__CONFIG_LINE__ b", "a\n__CONFIG_LINE____CONFIG_LINE__\n# __CONFIG_LINE__"):
                saveConfig({"url": "http://www.target.com/?id=1", "data": value}, path)
                conf.data = None
                configFileParser(path)
                self.assertEqual(conf.data, value)
        finally:
            conf.clear()
            conf.update(backup)
            os.remove(path)

    def test_paste_into_user_interface(self):
        """Saved configuration has to mean the same for '-c' and for --gui/--tui"""

        from lib.core.common import openFile
        from lib.core.common import saveConfig
        from lib.utils.ui import parseTarget

        handle, path = tempfile.mkstemp()
        os.close(handle)
        options = {"url": "http://www.target.com/?id=1", "suffix": " -- ", "cookie": "a=1 ;b=2", "data": "a\n\n# b"}

        try:
            saveConfig(options, path)
            with openFile(path, "r") as f:
                self.assertEqual(parseTarget(f.read())["options"], options)
        finally:
            os.remove(path)


class TestUnknownOption(unittest.TestCase):
    def test_warning(self):
        from lib.core.data import conf
        from lib.core.data import logger
        from lib.parse import configfile

        handle, filename = tempfile.mkstemp()
        os.close(handle)
        old, warning, messages = dict(conf), logger.warning, []
        try:
            with open(filename, "w") as f:
                f.write("[Target]\nurl = http://a.test/?id=1\n[Enumeration]\ngetBaner = True\ngetBanner = True\n")
            logger.warning = messages.append
            configfile.configFileParser(filename)
            self.assertEqual(len(messages), 1)
            self.assertIn("'getbaner'", messages[0])
            del messages[:]
            configfile.cmdLineOptions["url"] = "http://a.test/?id=1"
            configfile.configFileParser(os.path.join(ROOT, "sqlmap.conf"))
            self.assertEqual(messages, [])
        finally:
            configfile.cmdLineOptions.pop("url", None)
            logger.warning = warning
            os.remove(filename)
            conf.clear()
            conf.update(old)


class TestConfigInjection(unittest.TestCase):
    """
    Values (e.g. names of tables chosen in user interfaces) can originate from the target. They must not be
    able to introduce other options (e.g. evalCode)
    """

    def test_line_boundaries(self):
        from lib.core.common import openFile
        from lib.core.common import saveConfig
        from lib.core.common import UnicodeRawConfigParser

        for boundary in (u"\n", u"\r", u"\r\n", u"\x0b", u"\x0c", u"\x1c", u"\x1d", u"\x1e", u"\x85", u"\u2028", u"\u2029"):
            for option in ("url", "data", "tbl"):
                handle, path = tempfile.mkstemp()
                os.close(handle)
                try:
                    saveConfig({"url": "http://t/?id=1", option: u"x%sevalCode = 1%s[Request]%sevalCode = 1" % (boundary, boundary, boundary)}, path)
                    config = UnicodeRawConfigParser()
                    with openFile(path, "r") as f:
                        config.read_file(f) if hasattr(config, "read_file") else config.readfp(f)
                    self.assertFalse(config.has_option("Request", "evalCode"), repr((boundary, option)))
                finally:
                    os.remove(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
