#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import re

from xml.sax.handler import ContentHandler

from lib.core.common import singleTimeWarnMessage
from lib.core.common import urldecode
from lib.core.common import parseXmlFile
from lib.core.data import kb
from lib.core.data import paths
from lib.core.decorators import cachedmethod
from lib.core.settings import HEURISTIC_PAGE_SIZE_THRESHOLD
from lib.core.threads import getCurrentThreadData

def _optimizeRegex(regexp):
    """
    Returns equivalent (in terms of a found match) regular expression where only the last of repeated
    leading words is allowed to look for the rest, as doing it from each one of them takes quadratic time

    >>> _optimizeRegex(r"Warning.*?\\Wpg_") == r"Warning(?:(?!Warning).)*?\\Wpg_"
    True
    >>> _optimizeRegex(r"ORA-\\d{5}") == r"ORA-\\d{5}"
    True
    """

    return re.sub(r"\A((?:\(\?s\))?)([\w ]+)\.\*\?", r"\1\2(?:(?!\2).)*?", regexp)

class HTMLHandler(ContentHandler):
    """
    This class defines methods to parse the input HTML page to
    fingerprint the back-end database management system
    """

    def __init__(self, page):
        ContentHandler.__init__(self)

        self._dbms = None
        self._page = (page or "")
        self._urldecodedPage = urldecode(self._page)
        try:
            self._lowerPage = self._urldecodedPage.lower()  # Note: keyword pre-filter must match the page that re.search() runs on (the URL-decoded one)
        except SystemError:  # https://bugs.python.org/issue18183
            self._lowerPage = None

        self.dbms = None

    def _markAsErrorPage(self):
        _markErrorPage(self._page)

    def startElement(self, name, attrs):
        if self.dbms:
            return

        if name == "dbms":
            self._dbms = attrs.get("value")

        elif name == "error":
            regexp = attrs.get("regexp")
            if regexp not in kb.cache.regex:
                # Note: only the mandatory words (i.e. without escapes, character classes, groups, quantifiers and optional characters)
                keywords = re.sub(r"\\.|\[[^\]]*\]|\{[^}]*\}|\w\?", " ", regexp)
                keywords = re.findall(r"\w+", re.sub(r"\([^()]*\)", " ", keywords).lower())
                kb.cache.regex[regexp] = (keywords, _optimizeRegex(regexp))

            keywords, optimized = kb.cache.regex[regexp]

            if (self._lowerPage is None or all(_ in self._lowerPage for _ in keywords)) and re.search(optimized, self._urldecodedPage, re.I):
                self.dbms = self._dbms
                self._markAsErrorPage()
                kb.forkNote = kb.forkNote or attrs.get("fork")

class ElementsHandler(ContentHandler):
    """
    This class collects all elements (i.e. names and attributes) of a XML file
    """

    def __init__(self):
        ContentHandler.__init__(self)

        self.elements = []

    def startElement(self, name, attrs):
        self.elements.append((name, dict(attrs.items())))

@cachedmethod
def _getElements(xmlfile):
    handler = ElementsHandler()
    parseXmlFile(xmlfile, handler)
    return handler.elements

def _markErrorPage(page):
    threadData = getCurrentThreadData()
    threadData.lastErrorPage = (threadData.lastRequestUID, page)

def htmlParser(page):
    """
    This function calls a class that parses the input HTML page to
    fingerprint the back-end database management system

    >>> from lib.core.enums import DBMS
    >>> htmlParser("Warning: mysql_fetch_array() expects parameter 1 to be resource") == DBMS.MYSQL
    True
    >>> threadData = getCurrentThreadData()
    >>> threadData.lastErrorPage = None
    """

    page = page[:HEURISTIC_PAGE_SIZE_THRESHOLD]
    key = hash(page)

    # Cache check before constructing the handler / URL-decoding + lowercasing the page: response pages
    # repeat across requests (boolean oracle, same template), so the common hit must not redo that work.
    cached = kb.cache.parsedDbms.get(key, kb.cache.parsedDbms)    # Note: get() as LRU entry can get evicted (between 'in' and '[]') by other thread
    if cached is not kb.cache.parsedDbms:
        dbms, errorPage = cached
        if dbms or errorPage:
            _markErrorPage(page)
        return dbms

    xmlfile = paths.ERRORS_XML
    handler = HTMLHandler(page)

    # generic SQL warning/error messages
    genericError = re.search(r"SQL (warning|error|syntax)", page, re.I) is not None
    if genericError:
        handler._markAsErrorPage()

    try:
        for name, attrs in _getElements(xmlfile):   # Note: parsing the XML file itself for each page is (too) slow
            handler.startElement(name, attrs)
    except Exception:
        # DBMS fingerprinting from the error page is best-effort - a broken or third-party-patched
        # xml.sax (e.g. a modified stdlib on some distros) must not abort the whole scan (see #6086)
        singleTimeWarnMessage("unable to parse the response page for DBMS-specific error messages")

    if handler.dbms and handler.dbms not in kb.htmlFp:
        kb.lastParserStatus = handler.dbms
        kb.htmlFp.append(handler.dbms)
    else:
        kb.lastParserStatus = None

    kb.cache.parsedDbms[key] = (handler.dbms, bool(genericError or handler.dbms))

    return handler.dbms
