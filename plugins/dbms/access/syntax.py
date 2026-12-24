#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

from lib.core.compat import xrange
from lib.core.convert import getOrds
from plugins.generic.syntax import Syntax as GenericSyntax

class Syntax(GenericSyntax):
    @staticmethod
    def escape(expression, quote=True):
        """
        >>> Syntax.escape("SELECT 'abcdefgh' FROM foobar") == "SELECT (CHR(97)&CHR(98)&CHR(99)&CHR(100)&CHR(101)&CHR(102)&CHR(103)&CHR(104)) FROM foobar"
        True
        >>> Syntax.escape(u"SELECT 'a\u017e\U0001f600' FROM foobar") == "SELECT (CHR(97)&CHRW(382)&CHRW(55357)&CHRW(56832)) FROM foobar"
        True
        >>> Syntax.escape("'%s'" % ('a' * 51)) == "((%s)&(CHR(97)))" % "&".join(["CHR(97)"] * 50)
        True
        """

        def escaper(value):
            chars = []

            for _ in getOrds(value):
                if _ < 128:
                    chars.append("CHR(%d)" % _)
                elif _ < 0x10000:
                    chars.append("CHRW(%d)" % _)
                else:
                    _ -= 0x10000
                    chars.extend(("CHRW(%d)" % (0xd800 + (_ >> 10)), "CHRW(%d)" % (0xdc00 + (_ & 0x3ff))))

            # Note: expression having about 100 operators (at the same level) is refused as a too complex one
            while len(chars) > 1:
                chars = ["(%s)" % "&".join(chars[i:i + 50]) for i in xrange(0, len(chars), 50)]

            return "".join(chars)

        return Syntax._escape(expression, quote, escaper)
