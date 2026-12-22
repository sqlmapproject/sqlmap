#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import os
import sys
import time

PYVERSION = sys.version.split()[0]

if PYVERSION < "2.7":
    sys.exit("[%s] [CRITICAL] incompatible Python version detected ('%s'). To successfully run sqlmap you'll have to use version 2.7 or 3.x (visit 'https://www.python.org/downloads/')" % (time.strftime("%X"), PYVERSION))

# Note: Python3 sets closed standard streams (e.g. '<&-', '>&-', daemons and pythonw.exe) to None
for _ in ("stdin", "stdout", "stderr"):
    if getattr(sys, _) is None:
        setattr(sys, _, open(os.devnull, "r" if _ == "stdin" else "w"))

errors = []
extensions = ("bz2", "gzip", "pyexpat", "ssl", "sqlite3", "zlib")
for _ in extensions:
    try:
        __import__(_)
    except ImportError:
        errors.append(_)

if errors:
    errMsg = "[%s] [CRITICAL] missing one or more core extensions (%s), " % (time.strftime("%X"), ", ".join("'%s'" % _ for _ in errors))
    errMsg += "most likely because the current version of Python has been "
    errMsg += "built without appropriate dev packages"
    sys.exit(errMsg)
