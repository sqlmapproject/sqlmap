#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import os

from lib.core.common import randomStr
from lib.core.common import singleTimeWarnMessage
from lib.core.enums import HINT
from lib.core.enums import PRIORITY

__priority__ = PRIORITY.NORMAL

# Biggest (default) size of a body that the common WAFs inspect
PADDING_SIZE = 128 * 1024

# Same for all requests (Note: so the target sees only one additional parameter)
_padding = []

def dependencies():
    singleTimeWarnMessage("tamper script '%s' is only meant to be run on POST requests" % (os.path.basename(__file__).split(".")[0]))

def tamper(payload, **kwargs):
    """
    Puts 128 KB of junk data at the start of the request body (form data, JSON or XML), before the payload

    Requirement:
        * POST request

    Reference:
        * https://github.com/assetnote/nowafpls

    Notes:
        * WAFs usually inspect only the start of the body (e.g. first 8 KB to 128 KB in case of AWS WAF, Azure WAF and Cloudflare)

    >>> hints={}; tamper("1 AND 2>1", hints=hints)
    '1 AND 2>1'
    >>> len(hints[HINT.PADDING].split('=')[1]) == PADDING_SIZE
    True
    """

    if not _padding:
        _padding.append("%s=%s" % (randomStr(6, lowercase=True), "a" * PADDING_SIZE))

    kwargs.get("hints", {})[HINT.PADDING] = _padding[0]

    return payload
