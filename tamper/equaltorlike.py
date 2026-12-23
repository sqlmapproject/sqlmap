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
    Replaces all occurrences of operator equal ('=') with 'RLIKE' counterpart

    Tested against:
        * MySQL 4, 5.0 and 5.5

    Notes:
        * Useful to bypass weak and bespoke web application firewalls that
          filter the equal character ('=')
        * RLIKE matches on any part of the value (e.g. 'items' RLIKE 'item'). Hence, results can be
          wrong for similar names
        * MySQL >= 8.0 does not support hexadecimal (binary) literals in regular expressions. Hence,
          usage of switch '--no-escape' could be required

    >>> tamper('SELECT * FROM users WHERE id=1')
    'SELECT * FROM users WHERE id RLIKE 1'
    """

    prefix, payload = splitOriginalValue(payload)
    if prefix:
        return prefix + tamper(payload, **kwargs)

    retVal = payload

    if payload:
        retVal = re.sub(r"\s*(?<![<>!=])=(?!=)\s*", " RLIKE ", retVal)  # Note: skipping compound operators (e.g. >=, <=, !=)

    return retVal
