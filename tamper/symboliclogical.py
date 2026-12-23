#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import re

from lib.core.common import splitOriginalValue
from lib.core.enums import PRIORITY

__priority__ = PRIORITY.HIGHEST

def dependencies():
    pass

def tamper(payload, **kwargs):
    """
    Replaces AND and OR logical operators with their symbolic counterparts (&& and ||)

    Requirement:
        * MySQL (without PIPES_AS_CONCAT in sql_mode)

    Notes:
        * On other DBMSes operator && is either invalid or has a different meaning, while || is used
          for concatenation of strings

    >>> tamper("1 AND '1'='1")
    "1 %26%26 '1'='1"
    >>> tamper('1 AND 2 BETWEEN 1 AND 3 AND 4')
    '1 %26%26 2 BETWEEN 1 AND 3 %26%26 4'
    """

    prefix, payload = splitOriginalValue(payload)
    if prefix:
        return prefix + tamper(payload, **kwargs)

    retVal = payload

    if payload:
        retVal = re.sub(r"(?i)(\bBETWEEN\b(?:(?!\bAND\b).)*\bAND\b)|\bAND\b", lambda match: match.group(1) or "%26%26", re.sub(r"(?i)\bOR\b", "%7C%7C", payload))  # Note: AND of the 'BETWEEN x AND y' is not a logical operator

    return retVal
