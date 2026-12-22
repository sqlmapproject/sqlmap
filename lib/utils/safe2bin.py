#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import binascii
import re
import string
import sys

PY3 = sys.version_info >= (3, 0)

try:
    # Py2
    text_type = unicode
    string_types = (basestring,)
except NameError:
    # Py3
    xrange = range
    text_type = str
    string_types = (str,)
    unichr = chr

# Regex used for recognition of hex encoded characters
HEX_ENCODED_CHAR_REGEX = r"(?P<result>\\x[0-9A-Fa-f]{2})"

# Raw chars that will be safe encoded to their slash (\) representations (e.g. newline to \n)
SAFE_ENCODE_SLASH_REPLACEMENTS = "\t\n\r\x0b\x0c"

# Characters that don't need to be safe encoded
SAFE_CHARS = "".join([_ for _ in string.printable.replace('\\', '') if _ not in SAFE_ENCODE_SLASH_REPLACEMENTS])
SAFE_CHAR_REGEX = re.compile("[^%s]" % re.escape(SAFE_CHARS))

# Prefix used for hex encoded values
HEX_ENCODED_PREFIX = r"\x"

# Strings used for temporary marking of hex encoded prefixes (to prevent double encoding)
HEX_ENCODED_PREFIX_MARKER = "__HEX_ENCODED_PREFIX__"

# String used for temporary marking of slash characters
SLASH_MARKER = "__SLASH__"

# Control characters able to affect the terminal (Note: everything except whitespaces and SGR, i.e. color, sequences. Those
# in range \x80-\x9f are applicable only to Unicode values as otherwise they can be a regular part of a multi-byte character)
TERMINAL_CONTROL_REGEX = r"[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]|\x1b(?!\[[\d;]*m)"
TERMINAL_CONTROL_BYTES_REGEX = re.compile(TERMINAL_CONTROL_REGEX)
TERMINAL_CONTROL_TEXT_REGEX = re.compile(u"%s|[\x80-\x9f]" % TERMINAL_CONTROL_REGEX)

def safeterminalencode(value):
    """
    Returns value safe to be written to a terminal (Note: it can contain parts coming from a hostile target)

    >>> safeterminalencode('foo\x1b]0;bar\x07') == 'foo\\\\x1b]0;bar\\\\x07'
    True
    >>> safeterminalencode('\x1b[31mfoo\x1b[0m\\n') == '\x1b[31mfoo\x1b[0m\\n'
    True
    """

    if isinstance(value, string_types):
        regex = TERMINAL_CONTROL_TEXT_REGEX if isinstance(value, text_type) else TERMINAL_CONTROL_BYTES_REGEX
        value = regex.sub(lambda match: "\\x%02x" % ord(match.group(0)), value)

    return value

def safecharencode(value):
    """
    Returns safe representation of a given basestring value

    >>> safecharencode(u'test123') == u'test123'
    True
    >>> safecharencode(u'test\x01\x02\xaf') == u'test\\\\x01\\\\x02\\xaf'
    True
    """

    retVal = value

    if isinstance(value, string_types):
        if SAFE_CHAR_REGEX.search(value):
            # NOTE (checked twice, do NOT "fix" by deleting): this marker keeps an already-`\x`-carrying
            # value (incl. getUnicode's 'reversible' \xNN) from double-escaping to `\\x` in console/CSV.
            # Dropping it only swaps that for the rare literal-`\x`-in-data round-trip - a bad trade.
            retVal = retVal.replace(HEX_ENCODED_PREFIX, HEX_ENCODED_PREFIX_MARKER)
            retVal = retVal.replace('\\', SLASH_MARKER)

            for char in SAFE_ENCODE_SLASH_REPLACEMENTS:
                retVal = retVal.replace(char, repr(char).strip('\''))

            for char in set(retVal):
                if not (char in string.printable or isinstance(value, text_type) and ord(char) >= 160):
                    retVal = retVal.replace(char, '\\x%02x' % ord(char))

            retVal = retVal.replace(SLASH_MARKER, "\\\\")
            retVal = retVal.replace(HEX_ENCODED_PREFIX_MARKER, HEX_ENCODED_PREFIX)
    elif isinstance(value, list):
        for i in xrange(len(value)):
            retVal[i] = safecharencode(value[i])

    return retVal

def safechardecode(value, binary=False):
    """
    Reverse function to safecharencode

    >>> safechardecode(u'test123') == u'test123'
    True
    >>> safechardecode(safecharencode(u'test\x01\x02\xaf')) == u'test\x01\x02\xaf'
    True
    """

    retVal = value
    if isinstance(value, string_types):
        retVal = retVal.replace('\\\\', SLASH_MARKER)

        while True:
            match = re.search(HEX_ENCODED_CHAR_REGEX, retVal)
            if match:
                retVal = retVal.replace(match.group("result"), unichr(ord(binascii.unhexlify(match.group("result").lstrip("\\x")))))
            else:
                break

        for char in SAFE_ENCODE_SLASH_REPLACEMENTS[::-1]:
            retVal = retVal.replace(repr(char).strip('\''), char)

        retVal = retVal.replace(SLASH_MARKER, '\\')

        if binary:
            if isinstance(retVal, text_type):
                retVal = retVal.encode("utf8", errors="surrogatepass" if PY3 else "strict")

    elif isinstance(value, list):
        retVal = [safechardecode(_, binary) for _ in value]

    elif isinstance(value, tuple):
        retVal = tuple(safechardecode(_, binary) for _ in value)

    return retVal
