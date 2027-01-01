#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import csv
import locale
import os
import re
import signal
import sys
import time

try:
    import curses
except ImportError:
    curses = None

try:
    import termios
except ImportError:                                                        # Note: e.g. Windows
    termios = None

from lib.core.common import getSafeExString
from lib.core.common import openFile
from lib.core.compat import xrange
from lib.core.convert import getConsoleLength
from lib.core.convert import getUnicode
from lib.core.exception import SqlmapMissingDependence
from lib.core.exception import SqlmapSystemException
from lib.core.settings import CONSOLE_LOG_LEVEL
from lib.core.settings import UNICODE_ENCODING
from lib.core.settings import VERSION_STRING
from lib.utils.remedy import renderRemedy
from lib.utils.flaws import SQL
from lib.utils.ui import AUDIT_LABELS
from lib.utils.ui import createReport
from lib.utils.ui import describeFlaw
from lib.utils.ui import DEFAULT_LIMIT
from lib.utils.ui import Engine
from lib.utils.ui import getFacts
from lib.utils.ui import getHistory
from lib.utils.ui import OVERVIEW_OPTIONS
from lib.utils.ui import UIException
from thirdparty import six

DEPTHS = (
    ("Quick", {}, "usual payloads, URL and body parameters"),
    ("Deep", {"level": 3, "risk": 2}, "more payloads, also cookies and headers"),
    ("Everything", {"level": 5, "risk": 3}, "all payloads (careful: can modify data in UPDATE/DELETE)"),
)

SPEEDS = (("Gentle", 1), ("Normal", 4), ("Fast", 10))

TABS = ("Findings", "Data", "SQL", "Log")

SPINNER = "|/-\\"

# Number of seconds after which the end of a scan is worth a bell
BELL_AFTER = 20

MIN_WIDTH, MIN_HEIGHT = 60, 16

PASTE_START, PASTE_END = "[200~", "\x1b[201~"

def cleanText(value):
    """
    Returns text safe to be displayed inside of a terminal (Note: values come from a potentially hostile target)

    >>> cleanText(u"foo\\x1b[31mbar\\n") == u"foo [31mbar "
    True
    """

    return re.sub(u"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069]", u" ", getUnicode(value))

def fitText(value, width):
    """
    Returns text cut (or padded) to the given display width

    >>> fitText(u"foobar", 4) == u"foo~"
    True
    >>> fitText(u"foo", 5) == u"foo  "
    True
    """

    value = cleanText(value)

    if width <= 0:
        return u""

    if getConsoleLength(value) > width:
        value = value[:width]
        while value and getConsoleLength(value) > width - 1:
            value = value[:-1]
        value += u"~"

    return value + u" " * (width - getConsoleLength(value))

def wrapText(value, width):
    """
    Returns list of lines not longer than the given width

    >>> wrapText("foo bar foobar", 7) == ["foo bar", "foobar"]
    True
    """

    retVal = []
    width = max(1, width)

    for line in getUnicode(value).splitlines() or [""]:
        line = cleanText(line)
        while len(line) > width:
            index = line.rfind(" ", 0, width + 1)
            index = index if index > width // 3 else width
            retVal.append(line[:index])
            line = line[index:].lstrip()
        retVal.append(line)

    return retVal

class Field(object):
    """
    Single-line text editor
    """

    def __init__(self, value=""):
        self.set(value)

    def set(self, value):
        self.value = getUnicode("" if value is None else value)
        self.position = len(self.value)

    def handle(self, kind, key):
        if kind == "paste":
            self.insert(key)
        elif kind == "char" and key in ("\x7f", "\x08") or key == curses.KEY_BACKSPACE:
            if self.position:
                self.value = self.value[:self.position - 1] + self.value[self.position:]
                self.position -= 1
        elif kind == "char" and key == "\x15":                             # Ctrl+U
            self.set("")
        elif kind == "char" and key == "\x01" or key == curses.KEY_HOME:
            self.position = 0
        elif kind == "char" and key == "\x05" or key == curses.KEY_END:
            self.position = len(self.value)
        elif kind == "char" and key >= " ":
            self.insert(key)
        elif key == curses.KEY_DC:
            self.value = self.value[:self.position] + self.value[self.position + 1:]
        elif key == curses.KEY_LEFT and self.position:
            self.position -= 1
        elif key == curses.KEY_RIGHT and self.position < len(self.value):
            self.position += 1
        else:
            return False
        return True

    def insert(self, text):
        self.value = self.value[:self.position] + text + self.value[self.position:]
        self.position += len(text)

class Tui(object):
    def __init__(self, stdscr, engine):
        self.stdscr = stdscr
        self.engine = engine
        self.history = getHistory(8)
        self.workspace = None
        self.screen = "new"
        self.quit = False
        self.message = None
        self.rung = []
        self.spin = 0
        self.prompt = None
        self.resetNew()
        self.resetWork()
        self.optionsFilter = Field()
        self.optionsIndex = 0

        try:
            curses.curs_set(0)
        except curses.error:                                               # Note: terminal can't hide the cursor (e.g. TERM=vt100)
            pass

        stdscr.keypad(True)
        stdscr.timeout(250)
        self.initColors()

    def resetNew(self, text=""):
        self.target = Field(text)
        self.parsed = None
        self.error = ""
        self.manual = {}
        self.parameter = 0
        self.depth = 0
        self.speed = 0
        self.overview = True
        self.row = 0

    def resetWork(self):
        self.tab = 0
        self.scroll = 0
        self.open = set()
        self.node = 0
        self.table = None
        self.focus = "tree"
        self.cell = [0, 0]
        self.where = {}
        self.sql = Field()
        self.run = None
        self.treeFilter = ""

    def initColors(self):
        self.attrs = dict((_, 0) for _ in ("accent", "good", "bad", "info"))
        self.attrs.update({"muted": curses.A_DIM, "bold": curses.A_BOLD, "select": curses.A_REVERSE, None: 0})

        if curses.has_colors():
            try:
                curses.start_color()
                curses.use_default_colors()                                # Note: respecting both dark and light terminals
                extended = curses.COLORS >= 256
                for index, (name, color, fallback) in enumerate((("accent", 172, curses.COLOR_YELLOW), ("good", 35, curses.COLOR_GREEN), ("bad", 167, curses.COLOR_RED), ("info", 32, curses.COLOR_CYAN))):
                    curses.init_pair(index + 1, color if extended else fallback, -1)
                    self.attrs[name] = curses.color_pair(index + 1)
                if extended:
                    curses.init_pair(5, 244, -1)
                    self.attrs["muted"] = curses.color_pair(5)
                    curses.init_pair(6, 16, 214)
                    self.attrs["select"] = curses.color_pair(6)
            except curses.error:
                pass

        self.attrs["title"] = self.attrs["accent"] | curses.A_BOLD

    # --- input ---

    def read(self):
        """
        Returns (kind, value) pair for the pressed key, where kind is one of: 'char', 'key' and 'paste'
        """

        try:
            if hasattr(self.stdscr, "get_wch"):
                key = self.stdscr.get_wch()
            else:
                key = self.stdscr.getch()
                if key == -1:
                    return None, None
                elif key < 256:
                    data = six.int2byte(key)
                    for _ in xrange(3 if key >= 0xf0 else 2 if key >= 0xe0 else 1 if key >= 0xc0 else 0):
                        data += six.int2byte(self.stdscr.getch() & 0xff)
                    key = data.decode(UNICODE_ENCODING, "replace")
        except curses.error:
            return None, None

        if not isinstance(key, six.string_types):
            return "key", key
        elif key == "\x1b":
            return self.readEscape()

        return "char", key

    def readEscape(self):
        text = u""
        self.stdscr.timeout(25)

        try:
            while len(text) < len(PASTE_START):
                kind, key = self._next()
                if kind != "char":
                    break
                text += key

            if text == PASTE_START:
                self.stdscr.timeout(1000)
                text = u""
                while not text.endswith(PASTE_END):
                    kind, key = self._next()
                    if kind is None:
                        break
                    text += key if kind == "char" else u""
                if not hasattr(self.stdscr, "get_wch"):                    # Note: got as separate bytes
                    text = text.encode("latin1").decode(UNICODE_ENCODING, "replace")
                return "paste", re.sub(r"\r\n?", "\n", text[:-len(PASTE_END)] if text.endswith(PASTE_END) else text)
        finally:
            self.stdscr.timeout(250)

        return ("escape", None) if not text else (None, None)

    def _next(self):
        try:
            key = self.stdscr.get_wch() if hasattr(self.stdscr, "get_wch") else self.stdscr.getch()
        except curses.error:
            return None, None

        if isinstance(key, six.string_types):
            return "char", key
        elif key == -1:
            return None, None
        elif key < 256 and not hasattr(self.stdscr, "get_wch"):
            return "char", six.unichr(key)
        return "key", key

    # --- output ---

    def put(self, y, x, text, attr=None, width=None):
        height, columns = self.stdscr.getmaxyx()

        if not (0 <= y < height and 0 <= x < columns):
            return

        text = fitText(text, min(width, columns - x)) if width is not None else fitText(text, min(columns - x, getConsoleLength(cleanText(text))))

        try:
            self.stdscr.addstr(y, x, text.encode(UNICODE_ENCODING) if six.PY2 else text, self.attrs.get(attr, attr) or 0)
        except curses.error:                                               # Note: writing to the bottom-right corner
            pass

    def putField(self, y, x, field, width, attr=None):
        """
        Displays text editor along with its cursor
        """

        offset = max(0, field.position - width + 1)
        text = re.sub(r"\n", u" ", field.value)
        self.put(y, x, text[offset:offset + width], attr, width)

        current = text[field.position:field.position + 1] or " "
        self.put(y, x + getConsoleLength(cleanText(text[offset:field.position])), current, curses.A_REVERSE)

    def ring(self):
        """
        Notifies about the end of a longer scan (e.g. while being in some other window)
        """

        for workspace in self.engine.workspaces:
            scan = workspace.jobs[0]
            if scan.ended and scan not in self.rung:
                self.rung.append(scan)
                if scan.started and scan.ended - scan.started > BELL_AFTER and not scan.stopped:
                    curses.beep()

    def draw(self):
        height, width = self.stdscr.getmaxyx()
        self.stdscr.erase()

        if self.tooSmall():
            self.put(0, 0, "Please enlarge the terminal (at least %dx%d)" % (MIN_WIDTH, MIN_HEIGHT))
            self.stdscr.refresh()
            return

        self.drawHeader(width)
        getattr(self, "draw%s" % self.screen.capitalize())(2, height - 3, width)
        self.drawStatus(height - 2, width)
        self.stdscr.refresh()

    def tooSmall(self):
        height, width = self.stdscr.getmaxyx()
        return height < MIN_HEIGHT or width < MIN_WIDTH

    def drawHeader(self, width):
        self.put(0, 1, "sqlmap", "title")
        self.put(0, 8, VERSION_STRING.split('/')[-1], "muted")
        x = 10 + len(VERSION_STRING.split('/')[-1])

        if self.screen == "work":
            title = self.workspace.title
            self.put(0, x, title, "bold", min(getConsoleLength(title), width - x - 46))
            if len(self.engine.workspaces) > 1:
                self.put(0, x + getConsoleLength(title) + 1, "(%d/%d)" % (self.engine.workspaces.index(self.workspace) + 1, len(self.engine.workspaces)), "muted")
            x = width - sum(len(_) + 5 for _ in TABS)
            for index, name in enumerate(TABS):
                self.put(0, x, " %d %s " % (index + 1, name), "select" if index == self.tab else "muted")
                x += len(name) + 5
        else:
            self.put(0, x, "New scan" if self.screen == "new" else "All options", "bold")

        self.put(1, 0, u"\u2500" * width if UTF8 else "-" * width, "muted")

    def drawStatus(self, y, width):
        current = self.workspace.current() if self.workspace and self.screen == "work" else None

        if self.prompt:
            label, field, _ = self.prompt
            self.put(y, 1, "%s " % label, "accent")
            self.putField(y, 2 + len(label), field, width - len(label) - 4)
        elif self.message and time.time() < self.message[1]:
            self.put(y, 1, self.message[0], "accent", width - 2)
        elif current:
            self.spin += 1
            head = "%s %s  %ds  " % (SPINNER[self.spin % 4], fitText(current["label"], min(34, len(current["label"]))), current["elapsed"] or 0)
            self.put(y, 1, head, "accent")
            self.put(y, 1 + len(head), "retrieving: %s" % current["partial"] if current["partial"] else current["message"], None, width - len(head) - 2)

        self.put(y + 1, 1, "Enter confirm   Esc cancel" if self.prompt else self.hints(bool(current)), "muted", width - 2)

    def hints(self, busy):
        if self.screen == "new":
            return "F10 quit  F2 start  F3 options%s  Up/Down move  Left/Right change" % ("  Esc back" if self.engine.workspaces else "")
        elif self.screen == "options":
            return "type to filter   Up/Down move   Enter change   Del clear   Esc done"

        common = "F10 quit  %s  n new%s" % ("x stop" if busy else "Tab view", "  w next" if len(self.engine.workspaces) > 1 else "")

        if self.tab == 0:
            return "%s%s  Up/Down scroll" % (common, "  r continue" if self.scan().status == "stopped" else "  r try again  s report" if self.unreached() else "  r scan deeper  s report" if self.failed() else "" if busy else "  p prove  s report  r scan again" if self.workspace.model()["sql"] else "  s report  r scan again")
        elif self.tab == 1 and self.focus == "grid":
            return "Esc tables  Enter value  g more  a all  f where  k crack hashes  e export"
        elif self.tab == 1:
            return "%s  Enter open  g rows  c count  / filter" % common
        elif self.tab == 2:
            return "F10 quit  F1-F4 view  Enter run  !cmd OS command  <path read file"
        return "%s  Up/Down scroll  Left/Right run  End follow" % common

    def notify(self, message):
        self.message = (message, time.time() + 4)

    # --- new scan ---

    def options(self):
        retVal = dict(self.parsed["options"]) if self.parsed else {}
        retVal.update(DEPTHS[self.depth][1])

        if self.speed:
            retVal["threads"] = SPEEDS[self.speed][1]
        if self.overview:
            retVal.update(OVERVIEW_OPTIONS)
        if self.parameter and self.parsed:
            retVal["testParameter"] = self.parsed["parameters"][self.parameter - 1]["name"]

        retVal.update(self.manual)

        return dict((key, value) for key, value in retVal.items() if value is not None)

    def parse(self):
        self.parsed, self.error, self.parameter = None, "", 0

        if self.target.value.strip():
            try:
                self.parsed = self.engine.parse(self.target.value, self.manual)
            except UIException as ex:
                self.error = getSafeExString(ex)

    def rowsNew(self):
        def _toggle(dest):
            self.manual[dest] = None if self.options().get(dest) else True

        def _cycle(name, count):
            return lambda step: setattr(self, name, (getattr(self, name) + step) % count)

        def _number(dest):
            return int(options.get(dest) or 1)

        def _preset(name, presets, current, dests):
            def _(step):
                setattr(self, name, ((current if current is not None else getattr(self, name)) + step) % len(presets))
                for dest in dests:                                         # Note: otherwise, those would have precedence
                    self.manual.pop(dest, None)
                    if self.parsed:
                        self.parsed["options"].pop(dest, None)

            return "< %s >" % (presets[current][0] if current is not None else "Custom"), _

        check = lambda value: "[x]" if value else "[ ]"
        options = self.options()
        level, risk, threads = _number("level"), _number("risk"), _number("threads")
        depth = next((i for i, _ in enumerate(DEPTHS) if (_[1].get("level", 1), _[1].get("risk", 1)) == (level, risk)), None)
        depthLabel, depthAction = _preset("depth", DEPTHS, depth, ("level", "risk"))
        speedLabel, speedAction = _preset("speed", SPEEDS, next((i for i, _ in enumerate(SPEEDS) if _[1] == threads), None), ("threads",))
        parameters = self.parsed["parameters"] if self.parsed else []
        rows = [("Target", None, None, None)]

        if parameters:
            rows.append(("Test", "< %s >" % (parameters[self.parameter - 1]["name"] if self.parameter else "all parameters"), ", ".join(_["name"] for _ in parameters), _cycle("parameter", len(parameters) + 1)))
        elif self.parsed and self.parsed["url"] and not self.parsed["options"].get("data"):
            rows.append(("Find forms", check(options.get("forms")), "no parameters in here, test forms on the page instead", lambda step: _toggle("forms")))

        rows.extend((
            ("Thoroughness", depthLabel, DEPTHS[depth][2] if depth is not None else "level %d, risk %d" % (level, risk), depthAction),
            ("Speed", speedLabel, "%d concurrent request%s" % (threads, "s" if threads > 1 else ""), speedAction),
            ("As a browser", check(options.get("randomAgent")), "use User-Agent of a real browser", lambda step: _toggle("randomAgent")),
            ("Through Tor", check(options.get("tor")), "", lambda step: _toggle("tor")),
            ("Basic info", check(self.overview), "if vulnerable, get version, user and databases", lambda step: setattr(self, "overview", not self.overview)),
            ("All options", "...", "%d changed" % len([_ for _ in self.manual if self.manual[_] is not None]) if any(_ is not None for _ in self.manual.values()) else "", lambda step: self.show("options")),
            ("Start scan", "", "", lambda step: self.start()),
        ))

        return rows

    def drawNew(self, top, bottom, width):
        rows = self.rowsNew()
        self.row = min(self.row, len(rows) + len(self.history) - 1)
        y = top

        for index, (label, value, hint, _) in enumerate(rows):
            selected = index == self.row
            if index == 0:
                self.put(y, 2, label, "title" if selected else "bold")
                lines = self.target.value.count("\n") + 1
                if lines > 1 and not selected:
                    self.put(y, 17, "%s (%d lines)" % (self.target.value.split("\n")[0], lines), None, width - 19)
                elif selected:
                    self.putField(y, 17, self.target, width - 19)
                else:
                    self.put(y, 17, self.target.value, None, width - 19)
                y += 1
                if self.parsed:
                    kind = {"url": "URL", "curl": "cURL command", "request": "HTTP request", "command": "sqlmap command", "config": "configuration", "direct": "direct connection", "list": "%d targets" % self.parsed["count"]}[self.parsed["kind"]]
                    self.put(y, 17, "%s: %s" % (kind, "%s %s" % (self.parsed["method"], self.parsed["url"]) if self.parsed["url"] else "ok"), "good", width - 19)
                    if self.parsed["local"]:                               # Note: could have been pasted from an untrusted source
                        y += 1
                        self.put(y, 17, "Careful: %s runs code on your own computer" % ", ".join(self.parsed["local"]), "bad", width - 19)
                else:
                    self.put(y, 17, self.error or "paste a URL, HTTP request, cURL or sqlmap command", "muted", width - 19)
                y += 2
            elif label == "Start scan":
                y += 1
                self.put(y, 2, "  Start scan  ", "select" if selected else "bold")
                if not selected:
                    self.put(y, 17, "F2", "muted")
                y += 2
            else:
                self.put(y, 2, label, "title" if selected else None)
                self.put(y, 17, value, "select" if selected else "bold")
                self.put(y, 19 + len(value), hint, "muted", width - 21 - len(value))
                y += 1

        try:
            command = self.engine.command(self.options())
        except UIException as ex:
            command = getSafeExString(ex)

        for line in wrapText("$ %s" % command, width - 4)[:3]:
            self.put(y, 2, line, "info")
            y += 1

        if self.history and y + 2 < bottom:
            y += 1
            self.put(y, 2, "Previous targets", "bold")
            offset = max(0, self.row - len(rows) - (bottom - y) + 1)
            for index, item in enumerate(self.history[offset:offset + bottom - y]):
                y += 1
                selected = self.row == len(rows) + offset + index
                self.put(y, 2, item["url"], "select" if selected else None, min(width - 38, getConsoleLength(item["url"])))
                self.put(y, width - 34, "%s  %s" % (time.strftime("%Y-%m-%d", time.localtime(item.get("found") or item["time"])), (item.get("flaw") or "vulnerable") if item["vulnerable"] else ""), "bad" if item["vulnerable"] else "muted", 32)

    def keyNew(self, kind, key):
        rows = self.rowsNew()

        if key == curses.KEY_F2:
            self.start()
        elif key == curses.KEY_F3:
            self.show("options")
        elif kind == "escape" and self.engine.workspaces:
            self.workspace = self.workspace or self.engine.workspaces[-1]
            self.show("work")
        elif key == curses.KEY_DOWN or key == "\t":
            self.row = (self.row + 1) % (len(rows) + len(self.history))
        elif key == curses.KEY_UP or key == curses.KEY_BTAB:
            self.row = (self.row - 1) % (len(rows) + len(self.history))
        elif kind == "paste" or self.row == 0 and key not in ("\n", "\r", curses.KEY_ENTER):
            if kind == "paste" and "\n" in key.strip():
                self.target.set(key.strip("\n"))
            else:
                self.target.handle(kind, key.strip("\n") if kind == "paste" else key)
            self.row = 0
            self.parse()
        elif key in ("\n", "\r", " ", curses.KEY_ENTER, curses.KEY_RIGHT, curses.KEY_LEFT):
            if self.row == 0:
                self.row = len(rows) - 1
            elif self.row < len(rows):
                if self.row < len(rows) - 2 or key not in (curses.KEY_LEFT, curses.KEY_RIGHT):
                    rows[self.row][3](-1 if key == curses.KEY_LEFT else 1)
            elif key not in (curses.KEY_LEFT, curses.KEY_RIGHT):
                item = self.history[self.row - len(rows)]
                if item.get("scans"):                                      # Note: nothing gets sent to the target
                    self.workspace = self.engine.open((next((_ for _ in item["scans"] if _["engines"]), None) or item["scans"][0])["id"])
                    self.resetWork()
                    self.show("work")
                    return
                self.resetNew(item["url"])
                if item["data"]:
                    self.manual["data"] = item["data"]
                self.parse()
                self.row = len(self.rowsNew()) - 1

    def start(self):
        if self.error and not self.parsed:
            raise UIException(self.error)
        self.workspace = self.engine.scan(self.options())
        self.resetWork()
        self.show("work")

    def show(self, screen):
        self.screen = screen
        if screen == "options":
            self.optionsFilter.set("")
            self.optionsIndex = 0

    # --- all options ---

    def rowsOptions(self):
        needle = self.optionsFilter.value.lower()
        return [(group["title"], option) for group in self.engine.groups for option in group["options"] if needle in ("%s %s %s" % (option["label"], option["help"], group["title"])).lower()]

    def drawOptions(self, top, bottom, width):
        rows, values = self.rowsOptions(), self.options()
        self.optionsIndex = max(0, min(self.optionsIndex, len(rows) - 1))
        self.put(top, 2, "Filter", "title")
        self.putField(top, 9, self.optionsFilter, width - 24)
        self.put(top, width - 13, "%d options" % len(rows), "muted")

        # Note: description of the selected option is displayed in full at the bottom
        height = bottom - top - 5
        lines, position, last = [], 0, None

        for index, (title, option) in enumerate(rows):
            if title != last:
                lines.append((None, title))
                last = title
            if index == self.optionsIndex:
                position = len(lines)
            lines.append((index, option))

        offset = max(0, min(position - height // 2, len(lines) - height))

        for i, (index, item) in enumerate(lines[offset:offset + height]):
            y = top + 2 + i
            if index is None:
                self.put(y, 2, item, "bold")
                continue
            value = values.get(item["dest"])
            text = ("[x]" if value else "[ ]") if item["type"] == "bool" else (value if value is not None else item["default"] if item["default"] is not None else "")
            selected = index == self.optionsIndex
            self.put(y, 4, item["flag"], "select" if selected else "accent" if value is not None else None, 24)
            self.put(y, 29, text, "bold" if value is not None else "muted", 20)
            self.put(y, 50, item["help"], "muted", width - 52)

        if rows:
            for i, line in enumerate(wrapText(rows[self.optionsIndex][1]["help"], width - 4)[:2]):
                self.put(bottom - 2 + i, 2, line, "info")
        else:
            self.put(top + 2, 2, "Nothing matches that", "muted")

    def keyOptions(self, kind, key):
        rows = self.rowsOptions()

        if kind == "escape" or key == curses.KEY_F3:
            self.show("new")
        elif key in (curses.KEY_DOWN, curses.KEY_UP, curses.KEY_NPAGE, curses.KEY_PPAGE):
            self.optionsIndex += {curses.KEY_DOWN: 1, curses.KEY_UP: -1, curses.KEY_NPAGE: 10, curses.KEY_PPAGE: -10}[key]
            self.optionsIndex = max(0, min(self.optionsIndex, len(rows) - 1))
        elif key in ("\n", "\r", curses.KEY_ENTER) and rows:
            option = rows[self.optionsIndex][1]
            value = self.options().get(option["dest"])
            if option["type"] == "bool":
                self.setOption(option["dest"], None if value else True)
            else:
                self.ask(option["flag"], "" if value is None else value, lambda text: self.setOption(option["dest"], text or None))
        elif key == curses.KEY_DC and rows:
            self.setOption(rows[self.optionsIndex][1]["dest"], None)
        elif self.optionsFilter.handle(kind, key):
            self.optionsIndex = 0

    def setOption(self, dest, value):
        if value is not None:
            self.engine.command({dest: value})                             # Note: validation

        self.manual[dest] = value

        if dest in OVERVIEW_OPTIONS and value is None:
            self.overview = False

    def ask(self, label, value, callback):
        self.prompt = (label, Field(value), callback)

    def keyPrompt(self, kind, key):
        _, field, callback = self.prompt

        if kind == "escape":
            self.prompt = None
        elif key in ("\n", "\r", curses.KEY_ENTER):
            self.prompt = None
            callback(field.value)                                          # Note: surrounding spaces can be of importance (e.g. --suffix=" -- ")
        else:
            field.handle(kind, key.strip("\n") if kind == "paste" else key)

    # --- workspace ---

    def drawWork(self, top, bottom, width):
        getattr(self, "draw%s" % TABS[self.tab].capitalize())(top, bottom, width)

    def keyWork(self, kind, key):
        tab = {curses.KEY_F1: 0, curses.KEY_F2: 1, curses.KEY_F3: 2, curses.KEY_F4: 3}.get(key)

        if tab is None and self.tab != 2 and key in ("1", "2", "3", "4"):
            tab = int(key) - 1
        elif key == "\t":
            tab = (self.tab + 1) % len(TABS)
        elif key == curses.KEY_BTAB:
            tab = (self.tab - 1) % len(TABS)

        if tab is not None:
            self.tab, self.scroll = tab, 0
        elif getattr(self, "key%s" % TABS[self.tab].capitalize())(kind, key):
            pass
        elif key == "n" or kind == "escape":
            if key == "n":
                self.resetNew()
                self.history = getHistory(8)
            elif not self.target.value:                                    # Note: opened from the previous targets
                self.resetNew(self.workspace.options.get("url") or self.workspace.options.get("direct") or "")
                self.manual = dict((_, self.workspace.options[_]) for _ in self.workspace.options if _ not in ("url", "direct"))
                self.overview = bool(self.manual.get("getDbs"))
                self.parse()
            self.show("new")
        elif key == "x":
            self.workspace.stop()
        elif key == "w":
            index = self.engine.workspaces.index(self.workspace)
            self.workspace = self.engine.workspaces[(index + 1) % len(self.engine.workspaces)]
            self.resetWork()

    def scan(self):
        return self.workspace.jobs[0]

    def failed(self):
        model = self.workspace.model()
        return self.scan().ended is not None and not self.usable(model)

    def unreached(self):
        return self.failed() and (self.workspace.model().get("outcome") or {}).get("state") == "failed"

    def usable(self, model):
        return any(_["injections"] for _ in model["targets"]) or bool(self.workspace.options.get("direct"))

    def scrollKeys(self, key):
        step = {curses.KEY_DOWN: 1, curses.KEY_UP: -1, curses.KEY_NPAGE: 15, curses.KEY_PPAGE: -15, "j": 1, "k": -1}.get(key)
        if step:
            self.scroll = max(0, self.scroll + step)
            return True
        return False

    def drawLines(self, lines, top, bottom):
        self.scroll = max(0, min(self.scroll, len(lines) - (bottom - top + 1)))
        for i, segments in enumerate(lines[self.scroll:self.scroll + bottom - top + 1]):
            x = 2
            for text, attr in segments:
                self.put(top + i, x, text, attr)
                x += getConsoleLength(cleanText(text))

    def drawFindings(self, top, bottom, width):
        model, scan = self.workspace.model(), self.scan()
        info = model["info"]
        found = [_ for _ in model["targets"] if _["injections"]]
        busy = scan.ended is None
        lines = []

        if len(found) > 1:
            title = "%d vulnerable targets" % len(found)
        elif found:
            title = describeFlaw(model)
        else:
            title = "Looking for a way in..." if busy else "Stopped" if scan.stopped else "Connected" if self.usable(model) else {"failed": "Not tested", "inconclusive": "Inconclusive"}.get(model["outcome"]["state"], "Nothing found")

        lines.append([(title, "title")])

        if len(model["targets"]) == 1:
            lines.append([(model["targets"][0]["url"], "muted")])

        lines.append([])

        for label, value in getFacts(model):
            lines.append([("%-15s" % label, "muted"), (value, "bold")])

        if info:
            lines.append([])

        for index, target in enumerate(found):
            if self.workspace.multiple:
                lines.append([("[%s] " % "abcdefghij"[index] if index < 10 else "    ", "accent"), (target["url"], "bold")])
            for injection in target["injections"]:
                lines.append([("%s " % (injection.get("parameter") or "-"), "bad"), ("(%s)" % injection.get("place"), "muted")] + ([("  %s" % injection["name"], "bold")] if injection.get("engine") else []))
                for technique in injection.get("data") or []:
                    lines.append([("  %-22s " % technique.get("technique"), "bold"), (technique.get("title") or "", None)])
                    lines.extend([[("    %s" % _, "accent")] for _ in wrapText(technique.get("payload") or "", width - 8)])
                lines.append([])

        if model["proof"]:
            lines.append([("Proof of exploitation" if model["proof"]["proven"] else "Could not be fully proven", "good" if model["proof"]["proven"] else "bad")])
            lines.extend([[("  %s" % _, None)] for line in model["proof"]["text"].split("\n") for _ in wrapText(line, width - 6) or [""]])
            lines.append([])

        if found and not busy:
            lines.append([("How to fix it", "bold")])
            if model["remedy"]:
                lines.extend([[("  %s" % _, None)] for line in renderRemedy(model["remedy"]).split("\n") for _ in wrapText(line, width - 6) or [""]])
                lines.append([])
            for item in model["advisory"]["fix"]:
                lines.extend([[("%s %s" % ("  " if i else " -", _), None)] for i, _ in enumerate(wrapText(item, width - 8))])
            lines.append([])

        if model["audit"] and not busy:
            lines.append([("What was tested", "bold")])
            lines.extend([[("  %-22s" % _["name"], None), ("%-14s" % _["place"], "muted"), (AUDIT_LABELS[_["status"]], {"injectable": "bad", "clean": "good"}.get(_["status"], "muted"))] + ([("  (%s)" % ", ".join("%s: %s" % (check["label"], AUDIT_LABELS[check["status"]]) for check in _["checks"]), "muted")] if any(check["engine"] != SQL for check in _["checks"]) else []) for _ in model["audit"]])
            lines.append([])

        for note in model["notes"]:
            lines.extend([[(_, "muted")] for _ in wrapText("%s. %s" % (note["title"], note["text"]), width - 4)])

        for hint in model["hints"]:
            lines.append([("Could be %s too%s. " % (hint["name"], " (parameter %s)" % hint["parameter"] if hint["parameter"] else ""), "accent"), ("Press c to check it", "good")])

        if model["hints"] or model["notes"]:
            lines.append([])

        if found and self.workspace.multiple:
            lines.append([("Press a letter to explore the target", "muted")])
        elif found and not model["sql"] and not busy:
            lines.append([("Press 2 for the retrieved data%s, s to save a report" % (", 3 for files and commands (<file or !command)" if model["abilities"] else ""), "good")])
        elif self.usable(model) and not busy:
            lines.append([("Press 2 to browse the data, 3 to run SQL, p to prove it, s to save a report", "good")])
        elif busy:
            for item in scan.log(limit=bottom - top - len(lines)):
                if item["level"] != CONSOLE_LOG_LEVEL:
                    lines.append(self.logLine(item))
        elif scan.stopped:
            lines.append([("Press r to continue the scan", "good")])
        else:
            reason = model["outcome"]["reason"] or next((_["message"] for _ in model["warnings"] if _["id"] == scan.jobid), None)
            lines.extend([[(_, None)] for _ in wrapText(reason or "None of the tested parameters looks injectable", width - 4)])
            if model["outcome"]["kind"] == "waf":
                lines.extend([[], [("Payloads are disguised with the option --tamper (press Esc and then F3)", "good")]])
            elif (reason or "").startswith("No parameter(s) found"):
                lines.extend([[], [("To look for the parameters, press Esc and turn on one of the 'Find' choices", "good")]])
            lines.extend([[], [("Press r to %s, or Esc to change the options" % ("try again" if self.unreached() else "scan deeper"), "good")]])

        self.drawLines(lines, top, bottom)

    def keyFindings(self, kind, key):
        if self.workspace.multiple and kind == "char" and key in "abcdefghij":    # Note: has to precede the scrolling (i.e. 'j')
            found = [i for i, _ in enumerate(self.workspace.model()["targets"]) if _["injections"]]
            index = "abcdefghij".index(key)
            if index < len(found):
                self.workspace = self.engine.explore(self.workspace, found[index])
                self.resetWork()
                return True

        if self.scrollKeys(key):
            return True
        elif key == "c" and self.workspace.model()["hints"]:
            self.workspace.action("check", value=self.workspace.model()["hints"][0]["engine"])
            return True
        elif key == "p" and self.workspace.model()["sql"]:
            self.workspace.action("proof")
            return True
        elif key == "s" and self.scan().ended is not None:
            self.ask("Save report to", "sqlmap-report-%s-%s.html" % (re.sub(r"[^\w.-]+", "_", self.workspace.title), time.strftime("%Y-%m-%d-%H%M%S")), self.saveReport)
            return True
        elif key == "r" and self.scan().ended is not None:
            options = dict(self.workspace.options)
            if self.scan().stopped:                                        # Note: picking up where it was left off
                options.pop("flushSession", None)
                options.pop("freshQueries", None)
            elif self.unreached():
                pass
            elif self.failed():
                options.update(DEPTHS[2 if options.get("level", 1) >= 3 else 1][1])
            else:
                options["flushSession"] = True
            self.workspace = self.engine.scan(options, [_["engine"] for _ in self.workspace.model()["looks"]])
            self.resetWork()
            return True
        return False

    def save(self, filename, content):
        filename = os.path.expanduser(filename)
        if os.path.exists(filename):
            raise UIException("file '%s' already exists" % filename)
        try:
            with openFile(filename, "w+") as f:
                f.write(content)
        except SqlmapSystemException as ex:
            raise UIException(getSafeExString(ex))
        return os.path.abspath(filename)

    def saveReport(self, filename):
        filename = filename.strip()

        if filename:
            self.notify("Report saved to '%s'" % self.save(filename, createReport(self.workspace)))

    # Data

    def nodes(self, model):
        retVal = []
        needle = self.treeFilter.lower()

        for db in sorted(set(model["dbs"]) | set(model["tables"]), key=lambda _: _.lower()) or [""]:
            tables = model["tables"].get(db)
            names = [_ for _ in sorted(tables or {}, key=lambda _: _.lower()) if needle in _.lower()]
            if needle and not names:
                continue
            retVal.append((db, None))
            if db in self.open or needle:
                retVal.extend((db, _) for _ in names)

        return retVal

    def drawData(self, top, bottom, width):
        model = self.workspace.model()

        if self.workspace.multiple or not self.usable(model):
            self.put(top, 2, "Pick one of the targets in Findings first" if self.workspace.multiple else "Available once the target turns out to be injectable", "muted")
            return

        if not model["sql"] and not model["tables"]:
            self.put(top, 2, "There is nothing to browse in case of such flaw", "muted")
            return

        nodes = self.nodes(model)
        self.node = max(0, min(self.node, len(nodes) - 1))
        left = min(36, width // 3)
        height = bottom - top + 1
        offset = max(0, min(self.node - height // 2, len(nodes) - height))

        if not nodes:
            self.put(top, 1, "No match for '%s'" % self.treeFilter, "muted", left - 1)

        for i, (db, name) in enumerate(nodes[offset:offset + height]):
            selected = offset + i == self.node
            tables = model["tables"].get(db)
            if name is None:
                text = "%s %s" % ("v" if db in self.open or self.treeFilter else ">", db or "(current)")
                count = len(tables) if tables is not None else ""
            else:
                text = "    %s" % name
                count = tables[name]["count"] if tables[name]["count"] is not None else ""
            attr = "select" if selected and self.focus == "tree" else "title" if selected else "bold" if name is None else None
            self.put(top + i, 1, text, attr, left - 9)
            self.put(top + i, left - 8, "%7s" % count, attr if selected else "muted", 7)

        for y in xrange(top, bottom + 1):
            self.put(y, left, u"\u2502" if UTF8 else "|", "muted")

        self.drawGrid(model, top, bottom, left + 2, width)

    def drawGrid(self, model, top, bottom, left, width):
        info = model["tables"].get(self.table[0], {}).get(self.table[1]) if self.table else None

        if not info:
            for i, line in enumerate(wrapText("Open a database and pick a table. Only what you open gets retrieved from the target.", width - left - 2)):
                self.put(top + i, left, line, "muted")
            return

        result = self.workspace.rows(self.table[0], self.table[1], limit=0)
        columns = result["columns"] if result else sorted(info["columns"], key=lambda _: _.lower() != "id")
        rows = result["rows"] if result else []
        status = ", ".join(_ for _ in ("%s rows" % info["count"] if info["count"] is not None else "", "%d retrieved" % len(rows) if result else "", "where %s" % result["where"] if result and result["where"] else "", info.get("message") or "") if _)

        self.put(top, left, self.table[1], "title")
        self.put(top, left + getConsoleLength(self.table[1]) + 2, status, "muted")

        self.cell[0] = max(0, min(self.cell[0], len(rows) - 1))
        self.cell[1] = max(0, min(self.cell[1], len(columns) - 1))

        height = bottom - top - 3
        offset = max(0, min(self.cell[0] - height // 2, len(rows) - height))
        visible = rows[offset:offset + height]

        if not columns:
            self.put(top + 2, left, "Retrieving columns..." if self.workspace.current() else "Press Enter to retrieve columns", "muted")
            return

        widths = []
        for index, name in enumerate(columns):
            widths.append(min(48, max([getConsoleLength(cleanText(name)), len(info["columns"].get(name) or "") if not result else 0] + [getConsoleLength(cleanText(_[index])) if _[index] is not None else 4 for _ in visible])))

        first = 0
        while first < self.cell[1] and sum(_ + 2 for _ in widths[first:self.cell[1] + 1]) > width - left - 7:
            first += 1

        x = left + 6 if result else left
        for index in xrange(first, len(columns)):
            if x >= width - 1:
                break
            size = min(widths[index], width - x - 1)
            self.put(top + 1, x, columns[index], "bold", size)
            self.put(top + 2, x, info["columns"].get(columns[index]) or "", "muted", size)
            for i, row in enumerate(visible):
                selected = self.focus == "grid" and offset + i == self.cell[0] and index == self.cell[1]
                value = row[index]
                self.put(top + 3 + i, x, "NULL" if value is None else value, "select" if selected else "muted" if value is None else "accent" if CRACKED_REGEX.search(value) else None, size)
            x += widths[index] + 2

        for i in xrange(len(visible)):
            self.put(top + 3 + i, left, "%5d" % (result["first"] + offset + i), "muted")

        if not result:
            busy = any(_.status in ("queued", "running") and _.kind == "rows" for _ in self.workspace.jobs)
            self.put(top + 4, left, "Retrieving rows..." if busy else "Press Enter to get first %d rows" % DEFAULT_LIMIT, "muted" if busy else "good")
        elif info.get("next") and len(visible) < height:
            self.put(top + 4 + len(visible), left, "Press g to get next %d rows" % DEFAULT_LIMIT, "good")

    def getRows(self, everything=False):
        db, table = self.table
        info = self.workspace.model()["tables"].get(db, {}).get(table, {})
        where = self.where.get(self.table)

        if everything:
            self.workspace.action("rows", db=db, table=table, where=where, limit=0)
        elif info.get("loaded") and info.get("where") == where:
            if info.get("next"):
                self.workspace.action("rows", db=db, table=table, where=where, start=info["next"])
            else:
                self.notify("That is all there is")
        else:
            self.workspace.action("rows", db=db, table=table, where=where)

    def setWhere(self, value):
        self.where[self.table] = value.strip() or None
        self.getRows()

    def keyData(self, kind, key):
        model = self.workspace.model()

        if self.workspace.multiple or not self.usable(model):
            return False

        if self.focus == "grid" and self.table:
            result = self.workspace.rows(self.table[0], self.table[1], limit=0)
            steps = {curses.KEY_DOWN: (1, 0), curses.KEY_UP: (-1, 0), curses.KEY_NPAGE: (20, 0), curses.KEY_PPAGE: (-20, 0), curses.KEY_RIGHT: (0, 1), curses.KEY_LEFT: (0, -1), curses.KEY_HOME: (-10 ** 9, 0), curses.KEY_END: (10 ** 9, 0)}
            if kind == "escape" or key == curses.KEY_LEFT and self.cell[1] == 0:
                self.focus = "tree"
                return True
            elif key in steps:
                self.cell = [self.cell[0] + steps[key][0], self.cell[1] + steps[key][1]]
                return True
            elif key in ("\n", "\r") and result and result["rows"]:
                self.notify("%s: %s" % (result["columns"][self.cell[1]], result["rows"][self.cell[0]][self.cell[1]]))
                return True
        else:
            nodes = self.nodes(model)
            db, name = nodes[self.node] if self.node < len(nodes) else (None, None)

            if key in (curses.KEY_DOWN, curses.KEY_UP, curses.KEY_NPAGE, curses.KEY_PPAGE):
                self.node += {curses.KEY_DOWN: 1, curses.KEY_UP: -1, curses.KEY_NPAGE: 15, curses.KEY_PPAGE: -15}[key]
                return True
            elif key == "/":
                self.ask("Filter", self.treeFilter, lambda value: setattr(self, "treeFilter", value.strip()))
                return True
            elif kind == "escape" and self.treeFilter:
                self.treeFilter = ""
                return True
            elif not nodes:
                return False
            elif key == "c":
                self.workspace.action("count", db=db, table=name)
                return True
            elif key == curses.KEY_RIGHT and name and self.table == (db, name):
                self.focus = "grid"
                return True
            elif key in ("\n", "\r", " ", curses.KEY_ENTER, curses.KEY_RIGHT):
                if name is None:
                    if db in self.open and key != curses.KEY_RIGHT:
                        self.open.discard(db)
                    else:
                        self.open.add(db)
                        if db not in model["listed"]:
                            self.workspace.action("tables", db=db)
                elif self.table == (db, name):
                    if model["tables"][db][name]["loaded"]:
                        self.focus = "grid"
                    elif model["tables"][db][name]["columns"]:
                        self.getRows()
                    else:
                        self.workspace.action("columns", db=db, table=name)
                else:
                    self.table, self.cell = (db, name), [0, 0]
                    if not model["tables"][db][name]["columns"]:
                        self.workspace.action("columns", db=db, table=name)
                return True
            elif key == curses.KEY_LEFT:
                self.open.discard(db)
                if (db, None) in nodes:
                    self.node = nodes.index((db, None))
                return True

            if key in ("g", "a", "f", "e", "k") and name:
                self.table = (db, name)

        if key in ("g", "a", "f", "e", "k") and self.table:
            if key == "f":
                self.ask("WHERE", self.where.get(self.table), self.setWhere)
            elif key == "e":
                self.ask("Export to", "%s.csv" % re.sub(r"[^\w.-]+", "_", ".".join(_ for _ in self.table if _)), self.export)
            elif key == "k":
                info = model["tables"].get(self.table[0], {}).get(self.table[1], {})
                if info.get("loaded"):
                    self.workspace.action("crack", db=self.table[0], table=self.table[1], columns=info["selected"], where=info["where"], start=info["first"], limit=info["loaded"])
                else:
                    self.notify("Get the rows first")
            else:
                self.getRows(key == "a")
            return True

        return False

    def export(self, filename):
        filename = filename.strip()
        result = self.workspace.rows(self.table[0], self.table[1], limit=0)

        if not result:
            self.notify("Nothing to export yet")
        elif filename:
            stream = six.StringIO()
            writer = csv.writer(stream)
            for row in [result["columns"]] + result["rows"]:
                row = [re.sub(r"\A(?=[=@\t\r]|[+-](?![\d .()-]*\Z))", "'", _ or "") for _ in row]     # Note: otherwise, value looking like a formula would be run by a spreadsheet
                writer.writerow([_.encode(UNICODE_ENCODING) if six.PY2 else _ for _ in row])
            self.notify("Saved %d rows to '%s'" % (len(result["rows"]), self.save(filename, getUnicode(stream.getvalue()).replace("\r\n", "\n"))))

    # SQL

    def drawSql(self, top, bottom, width):
        model = self.workspace.model()
        self.put(top, 2, "SQL>", "title")
        self.putField(top, 7, self.sql, width - 9)
        lines = []

        if self.workspace.multiple or not self.usable(model):
            lines.append([("Available once the target turns out to be injectable", "muted")])

        for item in reversed(model["history"]):
            lines.append([({"sql": "SQL> ", "os": "OS> ", "file": "FILE> "}[item["kind"]], "accent"), (item["input"], "bold")])
            output = item["output"]
            if item["kind"] == "file" and self.workspace.content(item["id"]) is not None:
                output = self.workspace.content(item["id"])
            if not output:
                text = {"queued": "waiting...", "running": "running..."}.get(item["status"]) or item["message"] or "no output"
                lines.extend([[("  %s" % _, "muted")] for _ in wrapText(text, width - 6)])
            else:
                for value in output if isinstance(output, list) else [output]:
                    value = ", ".join(getUnicode(_) for _ in value) if isinstance(value, list) else "NULL" if value == " " else value
                    lines.extend([[("  %s" % _, None)] for _ in wrapText(value, width - 6)])
            lines.append([])

        self.drawLines(lines, top + 2, bottom)

    def keySql(self, kind, key):
        if kind == "escape":
            return False
        elif key in ("\n", "\r", curses.KEY_ENTER):
            value = self.sql.value.strip()
            if value:
                action = {"!": "os", "<": "file"}.get(value[0], "sql")
                self.workspace.action(action, value=value if action == "sql" else value[1:].strip())
                self.sql.set("")
                self.scroll = 0
        elif key in (curses.KEY_UP, curses.KEY_DOWN, curses.KEY_NPAGE, curses.KEY_PPAGE):
            self.scrollKeys(key)
        else:
            self.sql.handle(kind, key)
        return True

    # Log

    def logLine(self, item):
        level = "" if item["level"] == CONSOLE_LOG_LEVEL else item["level"]
        return [("%s " % item["time"], "muted"), ("%-9s" % level, {"INFO": "good", "WARNING": "accent", "ERROR": "bad", "CRITICAL": "bad"}.get(level, "info")), (item["message"].replace("\n", " "), None)]

    def drawLog(self, top, bottom, width):
        jobs = self.workspace.jobs
        index = min(self.run, len(jobs) - 1) if self.run is not None else len(jobs) - 1
        job = jobs[index]

        self.put(top, 2, "< %d/%d >" % (index + 1, len(jobs)), "accent")
        self.put(top, 14, "%s  (%s)" % (job.label, job.status), "bold", width - 16)

        lines = []
        for item in job.log(limit=3000):
            line = self.logLine(item)
            for i, text in enumerate(wrapText(item["message"], width - 23)):
                lines.append((line[:2] if i == 0 else [(" " * 18, None)]) + [(text, None)])

        # Note: scrolling from the bottom
        height = bottom - top - 1
        self.scroll = max(0, min(self.scroll, len(lines) - height))
        end = len(lines) - self.scroll

        for i, segments in enumerate(lines[max(0, end - height):end]):
            x = 2
            for text, attr in segments:
                self.put(top + 2 + i, x, text, attr)
                x += len(text)

    def keyLog(self, kind, key):
        count = len(self.workspace.jobs)

        if key in (curses.KEY_LEFT, curses.KEY_RIGHT):
            index = min(self.run, count - 1) if self.run is not None else count - 1
            self.run = max(0, min(count - 1, index + (1 if key == curses.KEY_RIGHT else -1)))
            self.scroll = 0
        elif key == curses.KEY_END:
            self.run, self.scroll = None, 0
        elif key in (curses.KEY_UP, curses.KEY_DOWN, curses.KEY_NPAGE, curses.KEY_PPAGE):
            self.scroll = max(0, self.scroll - {curses.KEY_DOWN: 1, curses.KEY_UP: -1, curses.KEY_NPAGE: 15, curses.KEY_PPAGE: -15}[key])
        else:
            return False
        return True

    # --- main loop ---

    def handle(self, kind, key):
        try:
            if key == curses.KEY_F10 or key == "\x11":                     # Ctrl+Q
                self.quit = True
            elif key == curses.KEY_RESIZE:
                self.stdscr.clear()                                        # Note: terminals (e.g. tmux) move the content while being resized, hence everything has to be drawn again
            elif self.tooSmall():                                          # Note: nothing is displayed (e.g. positions are not being limited to the existing items)
                pass
            elif self.prompt:
                self.keyPrompt(kind, key)
            else:
                getattr(self, "key%s" % self.screen.capitalize())(kind, key)
        except UIException as ex:
            self.notify(getSafeExString(ex))

    def loop(self):
        while not self.quit:
            self.ring()
            self.draw()
            kind, key = self.read()
            if kind:
                self.message = None
                self.handle(kind, key)

UTF8 = True

# Note: successfully cracked hashes are presented as 'hash (password)'
CRACKED_REGEX = re.compile(r"\A[0-9a-zA-Z*$./=:_-]{13,} \(.*\)\Z")

def runTui(parser, command=""):
    global UTF8

    if curses is None:
        raise SqlmapMissingDependence("missing 'curses' module (e.g. on Windows run 'pip install windows-curses')")

    if not all(hasattr(_, "fileno") and os.isatty(_.fileno()) for _ in (sys.stdin, sys.stdout)) or os.environ.get("TERM") == "dumb":
        raise SqlmapSystemException("switch '--tui' needs a (real) terminal (e.g. 'docker run -it ...' or 'ssh -t ...')")

    # Note: ncurses follows the size of the terminal only without another signal handler and fixed size in the environment (both left by module readline)
    if hasattr(signal, "SIGWINCH"):
        signal.signal(signal.SIGWINCH, signal.SIG_DFL)
        for name in ("LINES", "COLUMNS"):
            os.unsetenv(name)

    # Note: ncurses by default waits for a whole second after the Esc
    os.environ.setdefault("ESCDELAY", "25")

    try:
        locale.setlocale(locale.LC_ALL, "")
    except locale.Error:
        pass

    # Note: ncurses follows the real locale, while Python 3 pretends that the plain 'C' one is UTF-8 (i.e. non-ASCII input and output would be lost)
    encoding = locale.nl_langinfo(locale.CODESET) if hasattr(locale, "nl_langinfo") else locale.getpreferredencoding()

    if encoding in ("ANSI_X3.4-1968", "US-ASCII", "646"):
        try:
            locale.setlocale(locale.LC_CTYPE, "C.UTF-8")
            encoding = UNICODE_ENCODING
        except locale.Error:
            pass

    UTF8 = "UTF" in (encoding or "").upper()
    engine = Engine(parser)

    def _bracketedPaste(enabled):
        sys.stdout.write("\x1b[?2004%s" % ('h' if enabled else 'l'))
        sys.stdout.flush()

    def _main(stdscr):
        _bracketedPaste(True)
        tui = Tui(stdscr, engine)
        if command:
            tui.target.set(command)
            tui.parse()
        tui.loop()

    # Note: otherwise Ctrl+S would freeze the terminal, while Ctrl+Q would never come
    settings = termios.tcgetattr(sys.stdin.fileno()) if termios else None
    if settings:
        termios.tcsetattr(sys.stdin.fileno(), termios.TCSANOW, [settings[0] & ~termios.IXON] + settings[1:])

    try:
        curses.wrapper(_main)
    except KeyboardInterrupt:
        pass
    except curses.error as ex:
        raise SqlmapSystemException("unable to create ncurses UI ('%s')" % getSafeExString(ex))
    finally:
        engine.close()                                                     # Note: has to be the first one as writing to a closed terminal fails
        _bracketedPaste(False)
        if settings:
            termios.tcsetattr(sys.stdin.fileno(), termios.TCSANOW, settings)
