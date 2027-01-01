#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import re

from lib.core.common import isListLike
from lib.core.common import isNoneValue
from lib.core.common import isTechniqueAvailable
from lib.core.common import readInput
from lib.core.common import safeSQLIdentificatorNaming
from lib.core.common import unArrayizeValue
from lib.core.common import unsafeSQLIdentificatorNaming
from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger
from lib.core.data import paths
from lib.core.data import queries
from lib.core.enums import DBMS
from lib.core.enums import PAYLOAD
from lib.core.exception import SqlmapMissingMandatoryOptionException
from lib.core.exception import SqlmapNoneDataException
from lib.core.exception import SqlmapUserQuitException
from lib.core.settings import CURRENT_DB
from lib.core.settings import CURRENT_USER
from lib.request import inject
from lib.utils.brute import columnExists
from lib.utils.pivotdumptable import pivotDumpTable
from plugins.generic.enumeration import Enumeration as GenericEnumeration
from thirdparty import six
from thirdparty.six.moves import zip as _zip

class Enumeration(GenericEnumeration):
    def _getRows(self, query, *names):
        blind = not isTechniqueAvailable(PAYLOAD.TECHNIQUE.UNION)
        columns = ["%s.%s" % (kb.aliasName, name) for name in names]
        retVal = pivotDumpTable("(%s) AS %s" % (query, kb.aliasName), columns, blind=blind)

        return list(_zip(*(retVal[0][column] for column in columns))) if retVal else []

    def _getComment(self, query, what):
        # Note: comments are stored as LONG (i.e. not retrievable with blind techniques)
        comment = unArrayizeValue(inject.getValue(query, blind=False, time=False)) if isTechniqueAvailable(PAYLOAD.TECHNIQUE.UNION) else None

        if not isNoneValue(comment) and comment.strip():
            infoMsg = "retrieved comment '%s' for %s" % (comment, what)
            logger.info(infoMsg)

    def getPasswordHashes(self):
        warnMsg = "on SAP MaxDB it is not possible to enumerate the user password hashes"
        logger.warning(warnMsg)

        return {}

    def getDbs(self):
        if len(kb.data.cachedDbs) > 0:
            return kb.data.cachedDbs

        infoMsg = "fetching database names"
        logger.info(infoMsg)

        rootQuery = queries[DBMS.MAXDB].dbs
        query = rootQuery.inband.query
        blind = not isTechniqueAvailable(PAYLOAD.TECHNIQUE.UNION)
        retVal = pivotDumpTable("(%s) AS %s" % (query, kb.aliasName), ['%s.schemaname' % kb.aliasName], blind=blind)

        if retVal:
            kb.data.cachedDbs = next(six.itervalues(retVal[0]))

        if kb.data.cachedDbs:
            kb.data.cachedDbs.sort()

        return kb.data.cachedDbs

    def getTables(self, bruteForce=None):
        if len(kb.data.cachedTables) > 0:
            return kb.data.cachedTables

        self.forceDbmsEnum()

        if conf.db == CURRENT_DB:
            conf.db = self.getCurrentDb()

        if conf.db:
            dbs = conf.db.split(',')
        else:
            dbs = self.getDbs()

        for db in (_ for _ in dbs if _):
            dbs[dbs.index(db)] = safeSQLIdentificatorNaming(db)

        if conf.excludeSysDbs:
            infoMsg = "skipping system database%s '%s'" % ("s" if len(self.excludeDbsList) > 1 else "", ", ".join(self.excludeDbsList))
            logger.info(infoMsg)
            dbs = [_ for _ in dbs if unsafeSQLIdentificatorNaming(_) not in self.excludeDbsList]

        infoMsg = "fetching tables for database"
        infoMsg += "%s: '%s'" % ("s" if len(dbs) > 1 else "", ", ".join(db if isinstance(db, six.string_types) else db[0] for db in sorted(dbs)))
        logger.info(infoMsg)

        rootQuery = queries[DBMS.MAXDB].tables

        for db in dbs:
            query = rootQuery.inband.query % unsafeSQLIdentificatorNaming(db).replace("'", "''")
            blind = not isTechniqueAvailable(PAYLOAD.TECHNIQUE.UNION)
            retVal = pivotDumpTable("(%s) AS %s" % (query, kb.aliasName), ['%s.tablename' % kb.aliasName], blind=blind)

            if retVal:
                for table in list(retVal[0].values())[0]:
                    if conf.getComments:
                        self._getComment(queries[DBMS.MAXDB].table_comment.query % tuple(unsafeSQLIdentificatorNaming(_).replace("'", "''") for _ in (db, table)), "table '%s' in database '%s'" % (table, unsafeSQLIdentificatorNaming(db)))

                    if db not in kb.data.cachedTables:
                        kb.data.cachedTables[db] = [safeSQLIdentificatorNaming(table, True)]
                    else:
                        kb.data.cachedTables[db].append(safeSQLIdentificatorNaming(table, True))

        for db, tables in kb.data.cachedTables.items():
            kb.data.cachedTables[db] = sorted(_ for _ in tables if not conf.exclude or re.search(conf.exclude, unsafeSQLIdentificatorNaming(_), re.I) is None) if tables else tables

        return kb.data.cachedTables

    def getColumns(self, onlyColNames=False, colTuple=None, bruteForce=None, dumpMode=False):
        self.forceDbmsEnum()

        if conf.db is None or conf.db == CURRENT_DB:
            if conf.db is None:
                warnMsg = "missing database parameter. sqlmap is going "
                warnMsg += "to use the current database to enumerate "
                warnMsg += "table(s) columns"
                logger.warning(warnMsg)

            conf.db = self.getCurrentDb()

        elif conf.db is not None:
            if ',' in conf.db:
                errMsg = "only one database name is allowed when enumerating "
                errMsg += "the tables' columns"
                raise SqlmapMissingMandatoryOptionException(errMsg)

        conf.db = safeSQLIdentificatorNaming(conf.db)

        if conf.col:
            colList = conf.col.split(',')
        else:
            colList = []

        if conf.exclude:
            colList = [_ for _ in colList if re.search(conf.exclude, _, re.I) is None]

        for col in colList:
            colList[colList.index(col)] = safeSQLIdentificatorNaming(col)

        if conf.tbl:
            tblList = conf.tbl.split(',')
        else:
            self.getTables()

            if len(kb.data.cachedTables) > 0:
                tblList = kb.data.cachedTables.get(conf.db) or list(kb.data.cachedTables.values())

                if tblList and isListLike(tblList[0]):
                    tblList = tblList[0]

                tblList = list(tblList)
            else:
                errMsg = "unable to retrieve the tables "
                errMsg += "in database '%s'" % unsafeSQLIdentificatorNaming(conf.db)
                raise SqlmapNoneDataException(errMsg)

        for tbl in tblList:
            tblList[tblList.index(tbl)] = safeSQLIdentificatorNaming(tbl, True)

        if bruteForce:
            resumeAvailable = False

            for tbl in tblList:
                for db, table, colName, colType in kb.brute.columns:
                    if db == conf.db and table == tbl:
                        resumeAvailable = True
                        break

            if resumeAvailable and not conf.freshQueries or colList:
                columns = {}

                for column in colList:
                    columns[column] = None

                for tbl in tblList:
                    for db, table, colName, colType in kb.brute.columns:
                        if db == conf.db and table == tbl:
                            columns[colName] = colType

                    if conf.db in kb.data.cachedColumns:
                        kb.data.cachedColumns[safeSQLIdentificatorNaming(conf.db)][safeSQLIdentificatorNaming(tbl, True)] = columns
                    else:
                        kb.data.cachedColumns[safeSQLIdentificatorNaming(conf.db)] = {safeSQLIdentificatorNaming(tbl, True): columns}

                return kb.data.cachedColumns

            message = "do you want to use common column existence check? [y/N/q] "
            choice = readInput(message, default='Y' if 'Y' in message else 'N').upper()

            if choice == 'N':
                return
            elif choice == 'Q':
                raise SqlmapUserQuitException
            else:
                return columnExists(paths.COMMON_COLUMNS)

        rootQuery = queries[DBMS.MAXDB].columns

        for tbl in tblList:
            if conf.db is not None and len(kb.data.cachedColumns) > 0 and conf.db in kb.data.cachedColumns and tbl in kb.data.cachedColumns[conf.db]:
                infoMsg = "fetched table columns from "
                infoMsg += "database '%s'" % unsafeSQLIdentificatorNaming(conf.db)
                logger.info(infoMsg)

                return {conf.db: kb.data.cachedColumns[conf.db]}

            infoMsg = "fetching columns "
            infoMsg += "for table '%s' " % unsafeSQLIdentificatorNaming(tbl)
            infoMsg += "in database '%s'" % unsafeSQLIdentificatorNaming(conf.db)
            logger.info(infoMsg)

            blind = not isTechniqueAvailable(PAYLOAD.TECHNIQUE.UNION)

            query = rootQuery.inband.query % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))

            if dumpMode and colList:
                # Note: types are needed for a proper dumping (e.g. of the LONG columns)
                query += " AND columnname IN (%s)" % ','.join("'%s'" % unsafeSQLIdentificatorNaming(_).replace("'", "''") for _ in colList)

            retVal = pivotDumpTable("(%s) AS %s" % (query, kb.aliasName), ['%s.columnname' % kb.aliasName, '%s.datatype' % kb.aliasName, '%s.len' % kb.aliasName], blind=blind)

            if retVal:
                columns = dict((_, None) for _ in colList) if dumpMode else {}

                for columnname, datatype, length in _zip(retVal[0]["%s.columnname" % kb.aliasName], retVal[0]["%s.datatype" % kb.aliasName], retVal[0]["%s.len" % kb.aliasName]):
                    if conf.getComments:
                        self._getComment(queries[DBMS.MAXDB].column_comment.query % tuple(unsafeSQLIdentificatorNaming(_).replace("'", "''") for _ in (conf.db, tbl, columnname)), "column '%s'" % columnname)

                    columns[safeSQLIdentificatorNaming(columnname)] = "%s(%s)" % (datatype.strip(), length) if (length or "").strip() else (datatype or "").strip()

                if conf.db not in kb.data.cachedColumns:
                    kb.data.cachedColumns[conf.db] = {}
                kb.data.cachedColumns[conf.db][tbl] = columns

        return kb.data.cachedColumns

    def getPrivileges(self, *args, **kwargs):
        warnMsg = "on SAP MaxDB it is not possible to enumerate the user privileges"
        logger.warning(warnMsg)

        return {}

    def getRoles(self, *args, **kwargs):
        infoMsg = "fetching database users roles"

        rootQuery = queries[DBMS.MAXDB].roles
        query = rootQuery.inband.query

        if conf.user == CURRENT_USER:
            infoMsg += " for current user"
            conf.user = self.getCurrentUser()

        logger.info(infoMsg)

        if conf.user:
            query += " AND %s IN (%s)" % (rootQuery.inband.condition, ','.join("'%s'" % _.strip().upper().replace("'", "''") for _ in conf.user.split(',')))

        if not kb.data.cachedUsersRoles:
            for user, role in self._getRows(query, "grantee", "role"):
                roles = kb.data.cachedUsersRoles.setdefault(user, [])
                if role not in roles:
                    roles.append(role)

        if not kb.data.cachedUsersRoles:
            errMsg = "unable to retrieve the roles "
            errMsg += "for the database users"
            raise SqlmapNoneDataException(errMsg)

        return kb.data.cachedUsersRoles, set()

    def _searchRows(self, what, value, node, param, *names):
        infoMsg = "searching %s%s '%s'" % (what, "s LIKE" if "LIKE" in param else "", unsafeSQLIdentificatorNaming(value))
        logger.info(infoMsg)

        condition = "%s%s" % (node.condition, param % unsafeSQLIdentificatorNaming(value).replace("'", "''"))

        if what != "database" and conf.db:
            condition += " AND schemaname IN (%s)" % ','.join("'%s'" % unsafeSQLIdentificatorNaming(safeSQLIdentificatorNaming(_)).replace("'", "''") for _ in conf.db.split(','))
        elif conf.excludeSysDbs:
            condition += " AND NOT schemaname IN (%s)" % ','.join("'%s'" % _ for _ in self.excludeDbsList)

        if what == "column" and conf.tbl:
            condition += " AND tablename IN (%s)" % ','.join("'%s'" % unsafeSQLIdentificatorNaming(safeSQLIdentificatorNaming(_, True)).replace("'", "''") for _ in conf.tbl.split(','))

        return self._getRows(node.query % condition, *names)

    def searchDb(self):
        foundDbs = []
        _, param = self.likeOrExact("database")

        for db in conf.db.split(','):
            foundDbs.extend(safeSQLIdentificatorNaming(_[0]) for _ in self._searchRows("database", safeSQLIdentificatorNaming(db), queries[DBMS.MAXDB].search_db.inband, param, "schemaname"))

        conf.dumper.lister("found databases", foundDbs)

    def searchTable(self):
        foundTbls = {}
        _, param = self.likeOrExact("table")

        if conf.db == CURRENT_DB:
            conf.db = self.getCurrentDb()

        for tbl in conf.tbl.split(','):
            for db, table in self._searchRows("table", safeSQLIdentificatorNaming(tbl, True), queries[DBMS.MAXDB].search_table.inband, param, "schemaname", "tablename"):
                foundTbls.setdefault(safeSQLIdentificatorNaming(db), []).append(safeSQLIdentificatorNaming(table, True))

        if not foundTbls:
            warnMsg = "no databases contain any of the provided tables"
            logger.warning(warnMsg)
            return

        conf.dumper.dbTables(foundTbls)
        self.dumpFoundTables(foundTbls)

    def searchColumn(self):
        dbs, foundCols = {}, {}
        consider, param = self.likeOrExact("column")

        if conf.db == CURRENT_DB:
            conf.db = self.getCurrentDb()

        for column in conf.col.split(','):
            column = safeSQLIdentificatorNaming(column)
            foundCols[column] = {}

            for db, tbl, name, datatype in self._searchRows("column", column, queries[DBMS.MAXDB].search_column.inband, param, "schemaname", "tablename", "columnname", "datatype"):
                db, tbl = safeSQLIdentificatorNaming(db), safeSQLIdentificatorNaming(tbl, True)
                dbs.setdefault(db, {}).setdefault(tbl, {})[safeSQLIdentificatorNaming(name)] = datatype.strip()

                if tbl not in foundCols[column].setdefault(db, []):
                    foundCols[column][db].append(tbl)

        if not dbs:
            warnMsg = "no databases have tables containing any of the "
            warnMsg += "provided columns"
            logger.warning(warnMsg)
            return

        conf.dumper.dbColumns(foundCols, consider, dbs)
        self.dumpFoundColumn(dbs, foundCols, consider)

    def getStatements(self):
        warnMsg = "on SAP MaxDB it is not possible to enumerate the SQL statements"
        logger.warning(warnMsg)

        return []
