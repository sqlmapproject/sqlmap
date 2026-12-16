#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

from lib.core.common import isDBMSVersionAtLeast
from lib.core.common import unArrayizeValue
from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger
from lib.core.data import queries
from lib.core.enums import DBMS
from lib.core.settings import HSQLDB_DEFAULT_SCHEMA
from lib.request import inject
from plugins.generic.enumeration import Enumeration as GenericEnumeration

class Enumeration(GenericEnumeration):
    def getBanner(self):
        if not conf.getBanner:
            return

        if kb.data.banner is None:
            infoMsg = "fetching banner"
            logger.info(infoMsg)

            query = queries[DBMS.HSQLDB].banner.query
            kb.data.banner = unArrayizeValue(inject.getValue(query, safeCharEncode=True))

        return kb.data.banner

    def getPrivileges(self, *args, **kwargs):
        if isDBMSVersionAtLeast("2") is False:
            warnMsg = "on HSQLDB < 2.0 it is not possible to enumerate the user privileges"
            logger.warning(warnMsg)

            return {}

        return GenericEnumeration.getPrivileges(self, *args, **kwargs)

    def getHostname(self):
        warnMsg = "on HSQLDB it is not possible to enumerate the hostname"
        logger.warning(warnMsg)

    def getCurrentDb(self):
        return HSQLDB_DEFAULT_SCHEMA

    def getStatements(self):
        if isDBMSVersionAtLeast("2") is False:
            warnMsg = "on HSQLDB < 2.0 it is not possible to enumerate the SQL statements"
            logger.warning(warnMsg)

            return []

        return GenericEnumeration.getStatements(self)
