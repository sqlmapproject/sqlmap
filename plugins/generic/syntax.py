#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import re

from lib.core.common import Backend
from lib.core.common import decodeIdentificator
from lib.core.convert import getBytes
from lib.core.data import conf
from lib.core.enums import DBMS
from lib.core.exception import SqlmapUndefinedMethod
from lib.core.settings import IDENTIFICATOR_CHAR_MARKER

class Syntax(object):
    """
    This class defines generic syntax functionalities for plugins.
    """

    def __init__(self):
        pass

    @staticmethod
    def _escape(expression, quote=True, escaper=None):
        retVal = expression

        if quote:
            # Match a full SQL string literal, honouring the '' (doubled single quote) escape - e.g.
            # 'a''b' is ONE literal whose value is a'b, not 'a'' followed by a dangling b'. The old
            # r"'[^']*'+" split on the inner '' and left the tail bare, corrupting the encoded payload.
            def _(match):
                item = match.group(0)
                if IDENTIFICATOR_CHAR_MARKER[:6] in item:  # Note: name used as a literal (e.g. OBJECT_ID('testdb.dbo.[foo,bar]'))
                    item = "'%s'" % decodeIdentificator(item[1:-1].replace(IDENTIFICATOR_CHAR_MARKER % ord("'"), "''"))
                prefix = expression[max(0, match.start() - 1):match.start()]
                value = item[1:-1].replace("''", "'")   # inner content with '' collapsed to the real quote
                if value:
                    if Backend.isDbms(DBMS.SQLITE) and prefix == 'X':
                        return item
                    if re.search(r"\[(SLEEPTIME|RAND)", value) is None:  # e.g. '[SLEEPTIME]' marker
                        replacement = escaper(value) if not conf.noEscape else value

                        if replacement != value:
                            return replacement
                        elif len(value) != len(getBytes(value)) and prefix != 'n' and Backend.getDbms() in (DBMS.MYSQL, DBMS.PGSQL, DBMS.ORACLE, DBMS.MSSQL):
                            return "n%s" % item
                return item

            # Note: replacing by position, as short literal (e.g. ',') can also be found "between" the others (e.g. 'a','b')
            retVal = re.sub(r"'(?:[^']|'')*'", _, expression)
        else:
            retVal = escaper(expression)

        return retVal

    @staticmethod
    def escape(expression, quote=True):
        errMsg = "'escape' method must be defined "
        errMsg += "inside the specific DBMS plugin"
        raise SqlmapUndefinedMethod(errMsg)
