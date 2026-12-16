#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

from lib.core.common import isDBMSVersionAtLeast
from lib.core.data import logger
from plugins.generic.enumeration import Enumeration as GenericEnumeration

class Enumeration(GenericEnumeration):
    def getDbs(self):
        warnMsg = "on Firebird it is not possible to enumerate databases (use only '--tables')"
        logger.warning(warnMsg)

        return []

    def getPasswordHashes(self):
        warnMsg = "on Firebird it is not possible to enumerate the user password hashes"
        logger.warning(warnMsg)

        return {}

    def searchDb(self):
        warnMsg = "on Firebird it is not possible to search databases"
        logger.warning(warnMsg)

        return []

    def getHostname(self):
        warnMsg = "on Firebird it is not possible to enumerate the hostname"
        logger.warning(warnMsg)

    def getRoles(self, *args, **kwargs):
        if isDBMSVersionAtLeast("2") is False:
            warnMsg = "on Firebird < 2.0 it is not possible to enumerate the user roles"
            logger.warning(warnMsg)

            return {}

        return GenericEnumeration.getRoles(self, *args, **kwargs)

    def getStatements(self):
        if isDBMSVersionAtLeast("2.1") is False:
            warnMsg = "on Firebird < 2.1 it is not possible to enumerate the SQL statements"
            logger.warning(warnMsg)

            return []

        return GenericEnumeration.getStatements(self)
