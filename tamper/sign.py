#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import re

from lib.core.enums import PRIORITY

__priority__ = PRIORITY.HIGHEST

def dependencies():
    pass

def tamper(payload, **kwargs):
    """
    Replaces greater than operator ('>') with 'SIGN' counterpart (e.g. SIGN((A)-(B))=1)

    Tested against:
        * MySQL 8.4.9
        * MariaDB 11.8.8
        * PostgreSQL 16.11
        * SQLite 3.45.1
        * Microsoft SQL Server 2022
        * Oracle 23ai

    Notes:
        * Useful to bypass filtering of comparison operators altogether (>, <,
          >=, <=), as SIGN() needs none of them - only subtraction and '='.
          sqlmap's blind inference always compares a numeric ordinal against an
          integer literal, so SIGN((A)-(B))=1 is an exact equivalent of A>B
          there (no NULL/decimal/date/collation/overflow concerns in that domain)

    >>> tamper('1 AND A > B')
    '1 AND SIGN((A)-(B))=1'
    """

    retVal = payload

    if payload:
        # Note: 'IF(' and 'WHEN (' are for time-based payloads, while the operand has to be a complete expression
        matches = [_ for _ in re.finditer(r"(?i)(?=(\b(?:AND|OR)\s+(?:NOT\s+)?|\bIF\(|\bWHEN\s+\(?)([^><]+?)\s*(?<![<>!])>(?!=)\s*(\w+\b(?!\()|'[^']+'))", payload) if _.group(2).count('(') == _.group(2).count(')')]

        if matches:
            match = matches[-1]
            retVal = "%s%s%s" % (payload[:match.end(1)], "SIGN((%s)-(%s))=1" % (match.group(2), match.group(3)), payload[match.end(3):])

    return retVal
