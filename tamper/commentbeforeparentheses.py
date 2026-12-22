#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import re

from lib.core.common import Backend
from lib.core.enums import DBMS
from lib.core.enums import PRIORITY
from lib.core.settings import IGNORE_SPACE_AFFECTED_KEYWORDS

__priority__ = PRIORITY.NORMAL

def dependencies():
    pass

def tamper(payload, **kwargs):
    """
    Prepends (inline) comment before parentheses (e.g. ( -> /**/()

    Tested against:
        * MySQL 8.4.9
        * MariaDB 11.8.8
        * PostgreSQL 16.11
        * SQLite 3.45.1
        * Microsoft SQL Server 2022
        * Oracle 23ai

    Notes:
        * Useful to bypass web application firewalls that block usage
          of function calls

    >>> tamper('SELECT ABS(1)')
    'SELECT ABS/**/(1)'
    """

    retVal = payload

    if payload:
        # Note: MySQL (by default) doesn't tolerate anything between the name of these functions and the parentheses
        ignore = IGNORE_SPACE_AFFECTED_KEYWORDS if Backend.getIdentifiedDbms() in (None, DBMS.MYSQL) else ()
        retVal = re.sub(r"\b(\w+)\(", lambda match: match.group(0) if match.group(1).upper() in ignore else "%s/**/(" % match.group(1), retVal)

    return retVal
