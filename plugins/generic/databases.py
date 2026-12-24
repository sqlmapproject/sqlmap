#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import re

from lib.core.agent import agent
from lib.core.common import arrayizeValue
from lib.core.common import Backend
from lib.core.common import filterNone
from lib.core.common import foldIdentificatorCase
from lib.core.common import filterPairValues
from lib.core.common import flattenValue
from lib.core.common import getLimitRange
from lib.core.common import getSafeExString
from lib.core.common import isInferenceAvailable
from lib.core.common import isListLike
from lib.core.common import isNoneValue
from lib.core.common import isNumPosStrValue
from lib.core.common import isTechniqueAvailable
from lib.core.common import maskNested
from lib.core.common import parseSqliteTableSchema
from lib.core.common import popValue
from lib.core.common import pushValue
from lib.core.common import readInput
from lib.core.common import safeSQLIdentificatorNaming
from lib.core.common import safeStringFormat
from lib.core.common import singleTimeLogMessage
from lib.core.common import singleTimeWarnMessage
from lib.core.common import unArrayizeValue
from lib.core.common import unsafeSQLIdentificatorNaming
from lib.core.compat import xrange
from lib.core.convert import getUnicode
from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger
from lib.core.data import paths
from lib.core.data import queries
from lib.core.decorators import stackedmethod
from lib.core.dicts import ALTIBASE_TYPES
from lib.core.dicts import DUMP_DATA_PREPROCESS
from lib.core.dicts import FIREBIRD_TYPES
from lib.core.dicts import INFORMIX_TYPES
from lib.core.enums import CHARSET_TYPE
from lib.core.enums import DBMS
from lib.core.enums import EXPECTED
from lib.core.enums import FORK
from lib.core.enums import PAYLOAD
from lib.core.exception import SqlmapConnectionException
from lib.core.exception import SqlmapMissingMandatoryOptionException
from lib.core.exception import SqlmapNoneDataException
from lib.core.exception import SqlmapUserQuitException
from lib.core.settings import BINARY_FIELDS_TYPE_KEYWORDS
from lib.core.settings import CURRENT_DB
from lib.core.settings import MAX_DBS_PER_QUERY
from lib.core.settings import METADB_SUFFIX
from lib.core.settings import MYSQL_BINARY_CAST_TYPE_PREFIXES
from lib.core.settings import PLUS_ONE_DBMSES
from lib.core.settings import REFLECTED_VALUE_MARKER
from lib.core.settings import VERTICA_DEFAULT_SCHEMA
from lib.request import inject
from lib.utils.brute import columnExists
from lib.utils.brute import tableExists
from thirdparty import six

class Databases(object):
    """
    This class defines databases' enumeration functionalities for plugins.
    """

    def __init__(self):
        kb.data.currentDb = ""
        kb.data.cachedDbs = []
        kb.data.cachedTables = {}
        kb.data.cachedColumns = {}
        kb.data.cachedCounts = {}
        kb.data.dumpedTable = {}
        kb.data.cachedStatements = []
        kb.data.cachedProcedures = []
        kb.data.cachedLinks = []
        kb.data.cachedAudit = []

    def getCurrentDb(self):
        infoMsg = "fetching current database"
        logger.info(infoMsg)

        query = queries[Backend.getIdentifiedDbms()].current_db.query

        if not kb.data.currentDb:
            kb.data.currentDb = unArrayizeValue(inject.getValue(query, safeCharEncode=False))

        if not kb.data.currentDb and Backend.isDbms(DBMS.VERTICA):
            kb.data.currentDb = VERTICA_DEFAULT_SCHEMA

        if Backend.getIdentifiedDbms() in (DBMS.ORACLE, DBMS.DB2, DBMS.PGSQL, DBMS.MONETDB, DBMS.DERBY, DBMS.VERTICA, DBMS.PRESTO, DBMS.MIMERSQL, DBMS.CRATEDB, DBMS.CACHE, DBMS.FRONTBASE, DBMS.SNOWFLAKE):
            warnMsg = "on %s you'll need to use " % Backend.getIdentifiedDbms()
            warnMsg += "schema names for enumeration as the counterpart to database "
            warnMsg += "names on other DBMSes"
            singleTimeWarnMessage(warnMsg)
        elif Backend.getIdentifiedDbms() in (DBMS.ALTIBASE, DBMS.CUBRID):
            warnMsg = "on %s you'll need to use " % Backend.getIdentifiedDbms()
            warnMsg += "user names for enumeration as the counterpart to database "
            warnMsg += "names on other DBMSes"
            singleTimeWarnMessage(warnMsg)

        return kb.data.currentDb

    def getDbs(self):
        if len(kb.data.cachedDbs) > 0:
            return kb.data.cachedDbs

        infoMsg = None

        if Backend.isDbms(DBMS.MYSQL) and not kb.data.has_information_schema:
            warnMsg = "information_schema not available, "
            warnMsg += "back-end DBMS is MySQL < 5.0. Database "
            warnMsg += "names will be fetched from the 'mysql' database"
            logger.warning(warnMsg)

        elif Backend.getIdentifiedDbms() in (DBMS.ORACLE, DBMS.DB2, DBMS.PGSQL, DBMS.MONETDB, DBMS.DERBY, DBMS.VERTICA, DBMS.PRESTO, DBMS.MIMERSQL, DBMS.CRATEDB, DBMS.CACHE, DBMS.FRONTBASE, DBMS.SNOWFLAKE, DBMS.SPANNER):
            warnMsg = "schema names are going to be used on %s " % Backend.getIdentifiedDbms()
            warnMsg += "for enumeration as the counterpart to database "
            warnMsg += "names on other DBMSes"
            logger.warning(warnMsg)

            infoMsg = "fetching database (schema) names"

        elif Backend.getIdentifiedDbms() in (DBMS.ALTIBASE, DBMS.CUBRID):
            warnMsg = "user names are going to be used on %s " % Backend.getIdentifiedDbms()
            warnMsg += "for enumeration as the counterpart to database "
            warnMsg += "names on other DBMSes"
            logger.warning(warnMsg)

            infoMsg = "fetching database (user) names"

        else:
            infoMsg = "fetching database names"

        if infoMsg:
            logger.info(infoMsg)

        rootQuery = queries[Backend.getIdentifiedDbms()].dbs

        if any(isTechniqueAvailable(_) for _ in (PAYLOAD.TECHNIQUE.UNION, PAYLOAD.TECHNIQUE.ERROR, PAYLOAD.TECHNIQUE.QUERY)) or conf.direct:
            if Backend.isDbms(DBMS.MYSQL) and not kb.data.has_information_schema:
                query = rootQuery.inband.query2
            else:
                query = rootQuery.inband.query
            values = inject.getValue(query, blind=False, time=False)

            if not isNoneValue(values):
                kb.data.cachedDbs = arrayizeValue(values)

        if not kb.data.cachedDbs and isInferenceAvailable() and not conf.direct:
            infoMsg = "fetching number of databases"
            logger.info(infoMsg)

            if Backend.isDbms(DBMS.MYSQL) and not kb.data.has_information_schema:
                query = rootQuery.blind.count2
            else:
                query = rootQuery.blind.count
            count = inject.getValue(query, union=False, error=False, expected=EXPECTED.INT, charsetType=CHARSET_TYPE.DIGITS)

            if not isNumPosStrValue(count):
                errMsg = "unable to retrieve the number of databases"
                logger.error(errMsg)
            else:
                plusOne = Backend.getIdentifiedDbms() in PLUS_ONE_DBMSES
                indexRange = getLimitRange(count, plusOne=plusOne)

                for index in indexRange:
                    if Backend.isDbms(DBMS.SYBASE):
                        query = rootQuery.blind.query % (kb.data.cachedDbs[-1] if kb.data.cachedDbs else " ")
                    elif Backend.isDbms(DBMS.MYSQL) and not kb.data.has_information_schema:
                        query = rootQuery.blind.query2 % index
                    else:
                        query = rootQuery.blind.query % index

                    db = unArrayizeValue(inject.getValue(query, union=False, error=False))

                    if not isNoneValue(db):
                        kb.data.cachedDbs.append(db)

        if not kb.data.cachedDbs and Backend.isDbms(DBMS.MSSQL):
            if any(isTechniqueAvailable(_) for _ in (PAYLOAD.TECHNIQUE.UNION, PAYLOAD.TECHNIQUE.ERROR, PAYLOAD.TECHNIQUE.QUERY)) or conf.direct:
                blinds = (False, True)
            else:
                blinds = (True,)

            for blind in blinds:
                count = 0
                kb.data.cachedDbs = []
                while True:
                    query = rootQuery.inband.query2 % count
                    value = unArrayizeValue(inject.getValue(query, blind=blind))
                    if not (value or "").strip():
                        break
                    else:
                        kb.data.cachedDbs.append(value)
                        count += 1
                if kb.data.cachedDbs:
                    break

        if not kb.data.cachedDbs:
            infoMsg = "falling back to current database"
            logger.info(infoMsg)
            self.getCurrentDb()

            if kb.data.currentDb:
                kb.data.cachedDbs = [kb.data.currentDb]
            else:
                errMsg = "unable to retrieve the database names"
                raise SqlmapNoneDataException(errMsg)

        if kb.data.cachedDbs:
            kb.data.cachedDbs = sorted(_ for _ in set(flattenValue(kb.data.cachedDbs)) if _)     # Note: skipping (None) entries whose retrieval failed

        return kb.data.cachedDbs

    def getTables(self, bruteForce=None):
        if len(kb.data.cachedTables) > 0:
            return kb.data.cachedTables

        self.forceDbmsEnum()

        if bruteForce is None:
            if Backend.isDbms(DBMS.MYSQL) and not kb.data.has_information_schema:
                warnMsg = "information_schema not available, "
                warnMsg += "back-end DBMS is MySQL < 5.0"
                logger.warning(warnMsg)
                bruteForce = True

            elif Backend.getIdentifiedDbms() in (DBMS.MCKOI, DBMS.EXTREMEDB, DBMS.RAIMA):
                bruteForce = True

            elif Backend.getIdentifiedDbms() in (DBMS.ACCESS,):
                try:
                    tables = self.getTables(False)
                except SqlmapNoneDataException:
                    tables = None

                if not tables:
                    warnMsg = "cannot retrieve table names, "
                    warnMsg += "back-end DBMS is %s" % Backend.getIdentifiedDbms()
                    logger.warning(warnMsg)
                    bruteForce = True
                else:
                    return tables

        if conf.db == CURRENT_DB:
            conf.db = self.getCurrentDb()

        if conf.db:
            dbs = conf.db.split(',')
        else:
            dbs = self.getDbs()

        dbs = [_ for _ in dbs if _ and _.strip()]

        if conf.exclude:
            for db in [_ for _ in dbs if re.search(conf.exclude, _, re.I) is not None]:
                infoMsg = "skipping database '%s'" % unsafeSQLIdentificatorNaming(db)
                singleTimeLogMessage(infoMsg)
                dbs.remove(db)

        for db in dbs:
            dbs[dbs.index(db)] = safeSQLIdentificatorNaming(db)

        if bruteForce:
            cachedTables = {}

            for cachedDb, table in kb.brute.tables:
                cachedDb = safeSQLIdentificatorNaming(cachedDb)
                if cachedDb in dbs:
                    cachedTables.setdefault(cachedDb, []).append(foldIdentificatorCase(table))  # Note: older sessions hold names as found inside the wordlist

            # A partial cache (only some requested databases were brute-forced) is not resumable:
            # returning it would silently present the missing database(s) as empty.
            resumeAvailable = bool(dbs) and all(db in cachedTables for db in dbs)

            if resumeAvailable and not conf.freshQueries:
                for db in dbs:
                    for table in cachedTables.get(db, []):
                        if db not in kb.data.cachedTables:
                            kb.data.cachedTables[db] = [table]
                        elif table not in kb.data.cachedTables[db]:
                            kb.data.cachedTables[db].append(table)

                return kb.data.cachedTables

            message = "do you want to use common table existence check? %s " % ("[Y/n/q]" if Backend.getIdentifiedDbms() in (DBMS.ACCESS, DBMS.MCKOI, DBMS.EXTREMEDB) else "[y/N/q]")
            choice = readInput(message, default='Y' if 'Y' in message else 'N').upper()

            if choice == 'N':
                return
            elif choice == 'Q':
                raise SqlmapUserQuitException
            else:
                return tableExists(paths.COMMON_TABLES)

        infoMsg = "fetching tables for database"
        infoMsg += "%s: '%s'" % ("s" if len(dbs) > 1 else "", ", ".join(unsafeSQLIdentificatorNaming(unArrayizeValue(db)) for db in sorted(dbs)))
        logger.info(infoMsg)

        rootQuery = queries[Backend.getIdentifiedDbms()].tables

        if any(isTechniqueAvailable(_) for _ in (PAYLOAD.TECHNIQUE.UNION, PAYLOAD.TECHNIQUE.ERROR, PAYLOAD.TECHNIQUE.QUERY)) or conf.direct:
            values = []

            for query, condition in ((rootQuery.inband.query, getattr(rootQuery.inband, "condition", None)), (getattr(rootQuery.inband, "query2", None), getattr(rootQuery.inband, "condition2", None))):
                if not isNoneValue(values) or not query:
                    break

                chunks = [None]

                if condition:
                    if not Backend.isDbms(DBMS.SQLITE):
                        query += " %s %s" % ("AND" if re.search(r"(?i)\bWHERE\b", maskNested(query)) else "WHERE", condition)
                        names = [unsafeSQLIdentificatorNaming(db) for db in sorted(dbs)]

                        if conf.excludeSysDbs:
                            infoMsg = "skipping system database%s '%s'" % ("s" if len(self.excludeDbsList) > 1 else "", ", ".join(unsafeSQLIdentificatorNaming(db) for db in self.excludeDbsList))
                            logger.info(infoMsg)
                            names = [_ for _ in names if _ not in self.excludeDbsList]

                        # Note: too long requests are being refused (e.g. 414 or 431)
                        chunks = [names[i:i + MAX_DBS_PER_QUERY] for i in xrange(0, len(names), MAX_DBS_PER_QUERY)]

                    if len(dbs) < 2 and ("%s," % condition) in query:
                        query = query.replace("%s," % condition, "", 1)

                elif Backend.isDbms(DBMS.INFORMIX):
                    chunks = [unsafeSQLIdentificatorNaming(db) for db in dbs if not (conf.excludeSysDbs and unsafeSQLIdentificatorNaming(db) in self.excludeDbsList)]

                values = []

                for chunk in chunks:
                    if Backend.isDbms(DBMS.INFORMIX):
                        values.extend((chunk, unArrayizeValue(_)) for _ in arrayizeValue(inject.getValue(query % chunk, blind=False, time=False) or []))
                        continue

                    chunkQuery = query if chunk is None else "%s IN (%s)" % (query, ','.join("'%s'" % _.replace("'", "''") for _ in chunk))

                    if Backend.isDbms(DBMS.SPANNER):
                        chunkQuery = chunkQuery.replace("IN ('default')", "IN ('')")

                    output = inject.getValue(chunkQuery, blind=False, time=False)

                    if not isNoneValue(output):
                        values.extend(arrayizeValue(output))

            if not isNoneValue(values):
                values = [_ for _ in arrayizeValue(values) if _]

                if len(values) > 0 and not isListLike(values[0]):
                    values = [(dbs[0], _) for _ in values]

                for db, table in filterPairValues(values):
                    table = unArrayizeValue(table)

                    if not isNoneValue(table):
                        db = safeSQLIdentificatorNaming(db)
                        table = safeSQLIdentificatorNaming(table, True).strip()

                        if conf.getComments:
                            _ = queries[Backend.getIdentifiedDbms()].table_comment
                            if hasattr(_, "query"):
                                query = _.query % (unsafeSQLIdentificatorNaming(db).replace("'", "''"), unsafeSQLIdentificatorNaming(table))

                                comment = unArrayizeValue(inject.getValue(query, blind=False, time=False))
                                if not isNoneValue(comment) and comment.strip():
                                    infoMsg = "retrieved comment '%s' for table '%s'" % (comment, unsafeSQLIdentificatorNaming(table))
                                    if METADB_SUFFIX not in db:
                                        infoMsg += " in database '%s'" % unsafeSQLIdentificatorNaming(db)
                                    logger.info(infoMsg)
                            else:
                                warnMsg = "on %s it is not " % Backend.getIdentifiedDbms()
                                warnMsg += "possible to get table comments"
                                singleTimeWarnMessage(warnMsg)

                        if db not in kb.data.cachedTables:
                            kb.data.cachedTables[db] = [table]
                        else:
                            kb.data.cachedTables[db].append(table)

        if not kb.data.cachedTables and isInferenceAvailable() and not conf.direct:
            for db in dbs:
                if conf.excludeSysDbs and unsafeSQLIdentificatorNaming(db) in self.excludeDbsList:
                    infoMsg = "skipping system database '%s'" % unsafeSQLIdentificatorNaming(db)
                    logger.info(infoMsg)
                    continue

                for _query, _count in ((rootQuery.blind.query, rootQuery.blind.count), (getattr(rootQuery.blind, "query2", None), getattr(rootQuery.blind, "count2", None))):
                    if _query is None:
                        break

                    infoMsg = "fetching number of tables for "
                    infoMsg += "database '%s'" % unsafeSQLIdentificatorNaming(db)
                    logger.info(infoMsg)

                    if Backend.getIdentifiedDbms() in (DBMS.SPANNER,):
                        query = _count % (unsafeSQLIdentificatorNaming(db).replace("'", "''"), unsafeSQLIdentificatorNaming(db).replace("'", "''"))
                    elif Backend.getIdentifiedDbms() not in (DBMS.SQLITE, DBMS.FIREBIRD, DBMS.MAXDB, DBMS.ACCESS, DBMS.MCKOI, DBMS.EXTREMEDB):
                        query = _count % unsafeSQLIdentificatorNaming(db).replace("'", "''")
                    else:
                        query = _count

                    count = inject.getValue(query, union=False, error=False, expected=EXPECTED.INT, charsetType=CHARSET_TYPE.DIGITS)

                    if count == 0:
                        warnMsg = "database '%s' " % unsafeSQLIdentificatorNaming(db)
                        warnMsg += "appears to be empty"
                        logger.warning(warnMsg)
                        break

                    elif not isNumPosStrValue(count):
                        warnMsg = "unable to retrieve the number of "
                        warnMsg += "tables for database '%s'" % unsafeSQLIdentificatorNaming(db)
                        singleTimeWarnMessage(warnMsg)
                        continue

                    tables = []

                    plusOne = Backend.getIdentifiedDbms() in PLUS_ONE_DBMSES
                    indexRange = getLimitRange(count, plusOne=plusOne)

                    # Value-parallel, prediction-assisted name enumeration for the DBMSes using the
                    # generic "<db>, <index>" blind template. Retrieves whole names concurrently (one per
                    # worker, each decoded sequentially so wordlist prediction applies). Used with '--threads'
                    # and under '--eta' (one whole-job bar/ETA) per valueParallelEligible(); plain single-thread
                    # stays on the classic getValue loop, which still gets predictive inference via getPartRun.
                    # The special templates stay serial.
                    genericTemplate = Backend.getIdentifiedDbms() not in (DBMS.SYBASE, DBMS.MAXDB, DBMS.ACCESS, DBMS.MCKOI, DBMS.EXTREMEDB, DBMS.SQLITE, DBMS.FIREBIRD, DBMS.HSQLDB, DBMS.INFORMIX, DBMS.FRONTBASE, DBMS.VIRTUOSO, DBMS.SPANNER)

                    if genericTemplate and inject.valueParallelEligible():
                        for table in (inject._threadedInferenceValues(lambda index: _query % (unsafeSQLIdentificatorNaming(db).replace("'", "''"), index), indexRange, context="Tables") or []):
                            if not isNoneValue(table):
                                kb.hintValue = table
                                tables.append(safeSQLIdentificatorNaming(table, True))
                    else:
                        for index in indexRange:
                            pivotValue = unsafeSQLIdentificatorNaming(tables[-1]).replace("'", "''") if tables else " "

                            if Backend.isDbms(DBMS.SYBASE):
                                query = _query % (db, pivotValue)
                            elif Backend.getIdentifiedDbms() in (DBMS.MAXDB, DBMS.ACCESS, DBMS.MCKOI, DBMS.EXTREMEDB):
                                query = _query % pivotValue
                            elif Backend.getIdentifiedDbms() in (DBMS.SQLITE, DBMS.FIREBIRD):
                                query = _query % index
                            elif Backend.getIdentifiedDbms() in (DBMS.HSQLDB, DBMS.INFORMIX, DBMS.FRONTBASE, DBMS.VIRTUOSO):
                                query = _query % (index, unsafeSQLIdentificatorNaming(db).replace("'", "''"))
                            elif Backend.getIdentifiedDbms() in (DBMS.SPANNER,):
                                query = _query % (unsafeSQLIdentificatorNaming(db).replace("'", "''"), unsafeSQLIdentificatorNaming(db).replace("'", "''"), index)
                            else:
                                query = _query % (unsafeSQLIdentificatorNaming(db).replace("'", "''"), index)

                            table = unArrayizeValue(inject.getValue(query, union=False, error=False))

                            if not isNoneValue(table):
                                kb.hintValue = table
                                table = safeSQLIdentificatorNaming(table, True)
                                tables.append(table)

                    if tables:
                        kb.data.cachedTables[db] = tables

                        if conf.getComments:
                            for table in tables:
                                _ = queries[Backend.getIdentifiedDbms()].table_comment
                                if hasattr(_, "query"):
                                    query = _.query % (unsafeSQLIdentificatorNaming(db).replace("'", "''"), unsafeSQLIdentificatorNaming(table))

                                    comment = unArrayizeValue(inject.getValue(query, union=False, error=False))
                                    if not isNoneValue(comment) and comment.strip():
                                        infoMsg = "retrieved comment '%s' for table '%s'" % (comment, unsafeSQLIdentificatorNaming(table))
                                        if METADB_SUFFIX not in db:
                                            infoMsg += " in database '%s'" % unsafeSQLIdentificatorNaming(db)
                                        logger.info(infoMsg)
                                else:
                                    warnMsg = "on %s it is not " % Backend.getIdentifiedDbms()
                                    warnMsg += "possible to get table comments"
                                    singleTimeWarnMessage(warnMsg)

                        break
                    else:
                        warnMsg = "unable to retrieve the table names "
                        warnMsg += "for database '%s'" % unsafeSQLIdentificatorNaming(db)
                        logger.warning(warnMsg)

        if isNoneValue(kb.data.cachedTables):
            kb.data.cachedTables.clear()

        if not kb.data.cachedTables:
            errMsg = "unable to retrieve the table names for any database"
            if bruteForce is None:
                logger.error(errMsg)
                return self.getTables(bruteForce=True)
            elif not conf.search:
                raise SqlmapNoneDataException(errMsg)
        else:
            for db, tables in kb.data.cachedTables.items():
                kb.data.cachedTables[db] = sorted(tables) if tables else tables

        if kb.data.cachedTables:
            for db in kb.data.cachedTables:
                kb.data.cachedTables[db] = list(set(kb.data.cachedTables[db]))

                if conf.exclude and kb.data.cachedTables[db]:
                    kb.data.cachedTables[db] = [_ for _ in kb.data.cachedTables[db] if re.search(conf.exclude, unsafeSQLIdentificatorNaming(_), re.I) is None]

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

            if not conf.db:
                errMsg = "unable to retrieve the current "
                errMsg += "database name"
                raise SqlmapNoneDataException(errMsg)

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

        colList = [_ for _ in colList if _]

        if conf.tbl:
            tblList = conf.tbl.split(',')
        else:
            self.getTables()

            if len(kb.data.cachedTables) > 0:
                if conf.db in kb.data.cachedTables:
                    tblList = kb.data.cachedTables[conf.db]
                else:
                    tblList = list(six.itervalues(kb.data.cachedTables))

                if tblList and isListLike(tblList[0]):
                    tblList = tblList[0]

                tblList = list(tblList)
            elif not conf.search:
                errMsg = "unable to retrieve the tables"
                if METADB_SUFFIX not in conf.db:
                    errMsg += " in database '%s'" % unsafeSQLIdentificatorNaming(conf.db)
                raise SqlmapNoneDataException(errMsg)
            else:
                return kb.data.cachedColumns

        if conf.exclude:
            tblList = [_ for _ in tblList if re.search(conf.exclude, _, re.I) is None]

        tblList = filterNone(safeSQLIdentificatorNaming(_, True) for _ in tblList)

        if bruteForce is None:
            if Backend.isDbms(DBMS.MYSQL) and not kb.data.has_information_schema:
                warnMsg = "information_schema not available, "
                warnMsg += "back-end DBMS is MySQL < 5.0"
                logger.warning(warnMsg)
                bruteForce = True

            elif Backend.getIdentifiedDbms() in (DBMS.ACCESS, DBMS.MCKOI, DBMS.EXTREMEDB, DBMS.RAIMA):
                warnMsg = "cannot retrieve column names, "
                warnMsg += "back-end DBMS is %s" % Backend.getIdentifiedDbms()
                singleTimeWarnMessage(warnMsg)
                bruteForce = True

        if bruteForce:
            cachedColumns = {}

            for tbl in tblList:
                for db, table, colName, colType in kb.brute.columns:
                    if db == conf.db and table == tbl and (not colList or colName in colList):
                        cachedColumns.setdefault(tbl, {})[colName] = colType

            # Resume only when EVERY requested table has cached columns, and never under
            # --fresh-queries. A partial cache must fall through to the brute-force probe rather than
            # presenting the unprobed table(s) as empty, and each table needs its OWN columns dict (the
            # old code reused one dict across the whole tblList, leaking earlier tables' columns into
            # every later table). Requested -C names filter the resumed columns like the normal paths.
            resumeAvailable = bool(tblList) and all(tbl in cachedColumns and all(_ in cachedColumns[tbl] for _ in colList) for tbl in tblList)

            if resumeAvailable and not conf.freshQueries:
                for tbl in tblList:
                    columns = cachedColumns[tbl]
                    key = safeSQLIdentificatorNaming(tbl, True)

                    if safeSQLIdentificatorNaming(conf.db) in kb.data.cachedColumns:
                        kb.data.cachedColumns[safeSQLIdentificatorNaming(conf.db)][key] = columns
                    else:
                        kb.data.cachedColumns[safeSQLIdentificatorNaming(conf.db)] = {key: columns}

                return kb.data.cachedColumns

            if kb.choices.columnExists is None:
                message = "do you want to use common column existence check? %s" % ("[Y/n/q]" if Backend.getIdentifiedDbms() in (DBMS.ACCESS, DBMS.MCKOI, DBMS.EXTREMEDB) else "[y/N/q]")
                kb.choices.columnExists = readInput(message, default='Y' if 'Y' in message else 'N').upper()

            if kb.choices.columnExists == 'N':
                if dumpMode and colList:
                    kb.data.cachedColumns[safeSQLIdentificatorNaming(conf.db)] = {safeSQLIdentificatorNaming(tbl, True): dict((_, None) for _ in colList)}
                    return kb.data.cachedColumns
                else:
                    return None
            elif kb.choices.columnExists == 'Q':
                raise SqlmapUserQuitException
            else:
                return columnExists(paths.COMMON_COLUMNS)

        rootQuery = queries[Backend.getIdentifiedDbms()].columns
        condition = rootQuery.blind.condition if 'condition' in rootQuery.blind else None

        if any(isTechniqueAvailable(_) for _ in (PAYLOAD.TECHNIQUE.UNION, PAYLOAD.TECHNIQUE.ERROR, PAYLOAD.TECHNIQUE.QUERY)) or conf.direct:
            for tbl in tblList:
                if conf.db is not None and len(kb.data.cachedColumns) > 0 \
                   and conf.db in kb.data.cachedColumns and tbl in \
                   kb.data.cachedColumns[conf.db]:
                    infoMsg = "fetched table columns from "
                    infoMsg += "database '%s'" % unsafeSQLIdentificatorNaming(conf.db)
                    logger.info(infoMsg)

                    return {conf.db: kb.data.cachedColumns[conf.db]}

                infoMsg = "fetching columns "
                condQuery = ""

                if len(colList) > 0:
                    if colTuple:
                        _, colCondParam = colTuple
                        infoMsg += "LIKE '%s' " % ", ".join(unsafeSQLIdentificatorNaming(col) for col in sorted(colList))
                    else:
                        colCondParam = "='%s'"
                        infoMsg += "'%s' " % ", ".join(unsafeSQLIdentificatorNaming(col) for col in sorted(colList))

                    condQueryStr = "%%s%s" % colCondParam
                    condQuery = " AND (%s)" % " OR ".join(condQueryStr % (condition, unsafeSQLIdentificatorNaming(col).replace("'", "''")) for col in sorted(colList))

                if Backend.getIdentifiedDbms() in (DBMS.MYSQL, DBMS.PGSQL, DBMS.HSQLDB, DBMS.H2, DBMS.MONETDB, DBMS.VERTICA, DBMS.PRESTO, DBMS.CRATEDB, DBMS.CUBRID, DBMS.CACHE, DBMS.FRONTBASE, DBMS.VIRTUOSO, DBMS.CLICKHOUSE, DBMS.SNOWFLAKE):
                    query = rootQuery.inband.query % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))
                    query = query.replace(" ORDER BY ", "%s ORDER BY " % condQuery) if " ORDER BY " in query else query + condQuery  # e.g. PostgreSQL

                    if Backend.isDbms(DBMS.MYSQL) and Backend.isFork(FORK.DRIZZLE):
                        query = re.sub("column_type", "data_type", query, flags=re.I)

                elif Backend.isDbms(DBMS.SPANNER):
                    query = rootQuery.inband.query % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))
                    query += condQuery

                elif Backend.getIdentifiedDbms() in (DBMS.ORACLE, DBMS.DB2, DBMS.DERBY, DBMS.ALTIBASE, DBMS.MIMERSQL, DBMS.SNOWFLAKE, DBMS.HANA):
                    query = rootQuery.inband.query % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))
                    query = query.replace(" ORDER BY ", "%s ORDER BY " % condQuery) if " ORDER BY " in query else query + condQuery  # e.g. SAP HANA

                elif Backend.isDbms(DBMS.MSSQL):
                    query = rootQuery.inband.query % (conf.db, conf.db, conf.db, conf.db, conf.db, safeSQLIdentificatorNaming(tbl, True))
                    query += condQuery.replace("[DB]", conf.db)

                elif Backend.getIdentifiedDbms() in (DBMS.SQLITE, DBMS.FIREBIRD):
                    query = rootQuery.inband.query % unsafeSQLIdentificatorNaming(tbl).replace("'", "''")

                elif Backend.isDbms(DBMS.INFORMIX):
                    query = rootQuery.inband.query % (conf.db, conf.db, conf.db, conf.db, conf.db, unsafeSQLIdentificatorNaming(tbl).replace("'", "''"))
                    query += condQuery

                if dumpMode and colList:
                    # Note: types are needed for a proper dumping (e.g. of the binary columns)
                    types = {}
                    values = inject.getValue(query, blind=False, time=False)
                    if Backend.isDbms(DBMS.SQLITE):
                        if parseSqliteTableSchema(unArrayizeValue(values), tbl):    # Note: not the case for views
                            types = dict((unsafeSQLIdentificatorNaming(_).lower(), type_) for _, type_ in kb.data.cachedColumns[conf.db][safeSQLIdentificatorNaming(tbl, True)].items())
                    else:
                        for columnData in ([values] if isListLike(values) and values and not isListLike(values[0]) else arrayizeValue(values)):
                            if isListLike(columnData) and len(columnData) > 1 and not isNoneValue(columnData):
                                types[getUnicode(unArrayizeValue(columnData[0])).lower()] = unArrayizeValue(columnData[1])

                    missing = [unsafeSQLIdentificatorNaming(_) for _ in colList if unsafeSQLIdentificatorNaming(_).lower() not in types]
                    if missing and (types or isNoneValue(values) and Backend.getIdentifiedDbms() not in (DBMS.SQLITE, DBMS.FIREBIRD)):  # Note: query without a column condition returns nothing only if there is no such table (e.g. SQLite view)
                        warnMsg = "unable to find column(s) '%s' in the definition " % ", ".join(missing)
                        warnMsg += "of table '%s' (please check the spelling)" % unsafeSQLIdentificatorNaming(tbl)
                        logger.warning(warnMsg)

                    values = [filterNone((_, types.get(unsafeSQLIdentificatorNaming(_).lower()))) for _ in colList]
                else:
                    infoMsg += "for table '%s' " % unsafeSQLIdentificatorNaming(tbl)
                    if METADB_SUFFIX not in conf.db:
                        infoMsg += "in database '%s'" % unsafeSQLIdentificatorNaming(conf.db)
                    logger.info(infoMsg)

                    values = None

                    if values is None:
                        values = inject.getValue(query, blind=False, time=False)
                        if values and isinstance(values[0], six.string_types):
                            values = [values]

                if Backend.isDbms(DBMS.MSSQL) and isNoneValue(values):
                    index, values = 1, []

                    while True:
                        query = rootQuery.inband.query2 % (conf.db, safeSQLIdentificatorNaming(tbl, True), index)
                        value = unArrayizeValue(inject.getValue(query, blind=False, time=False))

                        if isNoneValue(value) or value == " ":
                            break
                        else:
                            values.append((value,))
                            index += 1

                if Backend.isDbms(DBMS.SQLITE):
                    if dumpMode and colList:
                        if conf.db not in kb.data.cachedColumns:
                            kb.data.cachedColumns[conf.db] = {}
                        kb.data.cachedColumns[conf.db][safeSQLIdentificatorNaming(tbl, True)] = dict((_, types.get(unsafeSQLIdentificatorNaming(_).lower())) for _ in colList)
                    else:
                        if not unArrayizeValue(values):     # Note: view (definition doesn't contain column types, nor necessarily names)
                            values = inject.getValue(rootQuery.inband.query2 % unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), blind=False, time=False)

                        parseSqliteTableSchema(unArrayizeValue(values), tbl)

                elif not isNoneValue(values):
                    table = {}
                    columns = {}

                    for columnData in values:
                        if not isNoneValue(columnData):
                            columnData = [unArrayizeValue(_) for _ in columnData]
                            name = safeSQLIdentificatorNaming(columnData[0])

                            if name:
                                if conf.getComments:
                                    _ = queries[Backend.getIdentifiedDbms()].column_comment
                                    if hasattr(_, "query"):
                                        query = _.query % (unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"), unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(name).replace("'", "''"))

                                        comment = unArrayizeValue(inject.getValue(query, blind=False, time=False))
                                        if not isNoneValue(comment) and comment.strip():
                                            infoMsg = "retrieved comment '%s' for column '%s'" % (comment, unsafeSQLIdentificatorNaming(name))
                                            logger.info(infoMsg)
                                    else:
                                        warnMsg = "on %s it is not " % Backend.getIdentifiedDbms()
                                        warnMsg += "possible to get column comments"
                                        singleTimeWarnMessage(warnMsg)

                                if len(columnData) == 1:
                                    columns[name] = None
                                else:
                                    key = int(columnData[1]) if isinstance(columnData[1], six.string_types) and columnData[1].lstrip('-').isdigit() else columnData[1]
                                    if Backend.isDbms(DBMS.FIREBIRD):
                                        columnData[1] = FIREBIRD_TYPES.get(key, columnData[1])
                                    elif Backend.isDbms(DBMS.ALTIBASE):
                                        columnData[1] = ALTIBASE_TYPES.get(key, columnData[1])
                                    elif Backend.isDbms(DBMS.INFORMIX):
                                        notNull = False
                                        if isinstance(key, int) and key > 255:
                                            key -= 256
                                            notNull = True
                                        columnData[1] = INFORMIX_TYPES.get(key, columnData[1])
                                        if notNull:
                                            columnData[1] = "%s NOT NULL" % columnData[1]

                                    columns[name] = columnData[1]

                    if conf.db in kb.data.cachedColumns:
                        kb.data.cachedColumns[safeSQLIdentificatorNaming(conf.db)][safeSQLIdentificatorNaming(tbl, True)] = columns
                    else:
                        table[safeSQLIdentificatorNaming(tbl, True)] = columns
                        kb.data.cachedColumns[safeSQLIdentificatorNaming(conf.db)] = table

        elif isInferenceAvailable() and not conf.direct:
            for tbl in tblList:
                if conf.db is not None and len(kb.data.cachedColumns) > 0 \
                   and conf.db in kb.data.cachedColumns and tbl in \
                   kb.data.cachedColumns[conf.db]:
                    infoMsg = "fetched table columns from "
                    infoMsg += "database '%s'" % unsafeSQLIdentificatorNaming(conf.db)
                    logger.info(infoMsg)

                    return {conf.db: kb.data.cachedColumns[conf.db]}

                infoMsg = "fetching columns "
                condQuery = ""

                if len(colList) > 0:
                    if colTuple:
                        _, colCondParam = colTuple
                        infoMsg += "LIKE '%s' " % ", ".join(unsafeSQLIdentificatorNaming(col) for col in sorted(colList))
                    else:
                        colCondParam = "='%s'"
                        infoMsg += "'%s' " % ", ".join(unsafeSQLIdentificatorNaming(col) for col in sorted(colList))

                    condQueryStr = "%%s%s" % colCondParam
                    condQuery = " AND (%s)" % " OR ".join(condQueryStr % (condition, unsafeSQLIdentificatorNaming(col).replace("'", "''")) for col in sorted(colList))

                if Backend.getIdentifiedDbms() in (DBMS.MYSQL, DBMS.PGSQL, DBMS.HSQLDB, DBMS.H2, DBMS.MONETDB, DBMS.VERTICA, DBMS.PRESTO, DBMS.CRATEDB, DBMS.CUBRID, DBMS.CACHE, DBMS.FRONTBASE, DBMS.VIRTUOSO, DBMS.CLICKHOUSE, DBMS.SNOWFLAKE):
                    query = rootQuery.blind.count % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))
                    query += condQuery

                elif Backend.getIdentifiedDbms() in (DBMS.ORACLE, DBMS.DB2, DBMS.DERBY, DBMS.ALTIBASE, DBMS.MIMERSQL, DBMS.HANA):
                    query = rootQuery.blind.count % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))
                    query += condQuery

                elif Backend.isDbms(DBMS.MSSQL):
                    query = rootQuery.blind.count % (conf.db, conf.db, safeSQLIdentificatorNaming(tbl, True))
                    query += condQuery.replace("[DB]", conf.db)

                elif Backend.isDbms(DBMS.FIREBIRD):
                    query = rootQuery.blind.count % unsafeSQLIdentificatorNaming(tbl).replace("'", "''")
                    query += condQuery

                elif Backend.isDbms(DBMS.SPANNER):
                    query = rootQuery.blind.count % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))
                    query += condQuery

                elif Backend.isDbms(DBMS.INFORMIX):
                    query = rootQuery.blind.count % (conf.db, conf.db, conf.db, conf.db, conf.db, unsafeSQLIdentificatorNaming(tbl).replace("'", "''"))
                    query += condQuery

                elif Backend.isDbms(DBMS.SQLITE):
                    if dumpMode and colList:
                        if conf.db not in kb.data.cachedColumns:
                            kb.data.cachedColumns[conf.db] = {}
                        kb.data.cachedColumns[conf.db][safeSQLIdentificatorNaming(tbl, True)] = dict((_, None) for _ in colList)
                    else:
                        query = rootQuery.blind.query % unsafeSQLIdentificatorNaming(tbl).replace("'", "''")
                        value = unArrayizeValue(inject.getValue(query, union=False, error=False))

                        if not value:   # Note: view
                            value = unArrayizeValue(inject.getValue(rootQuery.blind.query2 % unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), union=False, error=False))

                        parseSqliteTableSchema(value, tbl)

                    continue

                table = {}
                columns = {}

                if dumpMode and colList:
                    count = 0
                else:
                    infoMsg += "for table '%s' " % unsafeSQLIdentificatorNaming(tbl)
                    if METADB_SUFFIX not in conf.db:
                        infoMsg += "in database '%s'" % unsafeSQLIdentificatorNaming(conf.db)
                    logger.info(infoMsg)

                    count = inject.getValue(query, union=False, error=False, expected=EXPECTED.INT, charsetType=CHARSET_TYPE.DIGITS)

                    if not isNumPosStrValue(count):
                        if Backend.isDbms(DBMS.MSSQL):
                            count, index, values = 0, 1, []
                            while True:
                                query = rootQuery.blind.query3 % (conf.db, safeSQLIdentificatorNaming(tbl, True), index)
                                value = unArrayizeValue(inject.getValue(query, union=False, error=False))

                                if isNoneValue(value) or value == " ":
                                    break
                                else:
                                    columns[safeSQLIdentificatorNaming(value)] = None
                                    index += 1

                        if not columns:
                            errMsg = "unable to retrieve the %scolumns " % ("number of " if not Backend.isDbms(DBMS.MSSQL) else "")
                            errMsg += "for table '%s' " % unsafeSQLIdentificatorNaming(tbl)
                            if METADB_SUFFIX not in conf.db:
                                errMsg += "in database '%s'" % unsafeSQLIdentificatorNaming(conf.db)
                            logger.error(errMsg)
                            continue

                def columnNameQuery(index):
                    if Backend.getIdentifiedDbms() in (DBMS.MYSQL, DBMS.PGSQL, DBMS.HSQLDB, DBMS.VERTICA, DBMS.PRESTO, DBMS.CRATEDB, DBMS.CUBRID, DBMS.CACHE, DBMS.FRONTBASE, DBMS.VIRTUOSO):
                        query = rootQuery.blind.query % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))
                        query = query.replace(" ORDER BY ", "%s ORDER BY " % condQuery) if " ORDER BY " in query else query + condQuery  # e.g. PostgreSQL
                        field = None
                    elif Backend.isDbms(DBMS.H2):
                        query = rootQuery.blind.query % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))
                        query = query.replace(" ORDER BY ", "%s ORDER BY " % condQuery)
                        field = None
                    elif Backend.getIdentifiedDbms() in (DBMS.MIMERSQL, DBMS.HANA, DBMS.SNOWFLAKE):
                        query = rootQuery.blind.query % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))
                        query = query.replace(" ORDER BY ", "%s ORDER BY " % condQuery)
                        field = None
                    elif Backend.isDbms(DBMS.SPANNER):
                        query = rootQuery.blind.query % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))
                        query = query.replace(" ORDER BY ", "%s ORDER BY " % condQuery)
                        field = None
                    elif Backend.getIdentifiedDbms() in (DBMS.MONETDB, DBMS.CLICKHOUSE):
                        query = safeStringFormat(rootQuery.blind.query, (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"), index))
                        query = query.replace(")x WHERE ", "%s)x WHERE " % condQuery) if ")x WHERE " in query else query + condQuery  # e.g. MonetDB
                        field = None
                        if Backend.isDbms(DBMS.MONETDB):
                            return query  # Note: already limited to a single row
                    elif Backend.getIdentifiedDbms() in (DBMS.ORACLE, DBMS.DB2, DBMS.DERBY, DBMS.ALTIBASE):
                        query = rootQuery.blind.query % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))
                        query += condQuery
                        field = None
                    elif Backend.isDbms(DBMS.MSSQL):
                        query = rootQuery.blind.query % (conf.db, conf.db, conf.db, conf.db, safeSQLIdentificatorNaming(tbl, True), conf.db, index, conf.db, conf.db, conf.db, conf.db, safeSQLIdentificatorNaming(tbl, True), conf.db, conf.db)
                        query = query.replace(" ORDER BY ", "%s ORDER BY " % condQuery.replace("[DB]", conf.db))
                        field = condition.replace("[DB]", conf.db)
                    elif Backend.isDbms(DBMS.FIREBIRD):
                        query = rootQuery.blind.query % unsafeSQLIdentificatorNaming(tbl).replace("'", "''")
                        query += condQuery
                        field = None
                    elif Backend.isDbms(DBMS.INFORMIX):
                        query = rootQuery.blind.query % (conf.db, conf.db, conf.db, conf.db, conf.db, unsafeSQLIdentificatorNaming(tbl).replace("'", "''"))
                        query += condQuery
                        field = condition

                    return agent.limitQuery(index, query, field, field)

                indexList = list(getLimitRange(count)) if not (dumpMode and colList) else colList

                # Value-parallel column-NAME enumeration: the same axis/mechanism as getTables (one name per
                # worker, decoded sequentially - no length probe, predictive inference applies, names stream
                # live, and under '--eta' a single whole-job bar/ETA is drawn). Eligibility is shared via
                # valueParallelEligible(); serial fallback only when also fetching per-column comments (those
                # need an extra per-column query).
                columnNames = [unsafeSQLIdentificatorNaming(_) for _ in colList] if dumpMode and colList else None
                if columnNames is None and not conf.getComments and inject.valueParallelEligible():
                    columnNames = inject._threadedInferenceValues(columnNameQuery, indexList, context="Columns")

                for position, index in enumerate(indexList):
                    if columnNames is not None:
                        column = unArrayizeValue(columnNames[position])
                    else:
                        column = unArrayizeValue(inject.getValue(columnNameQuery(index), union=False, error=False))

                    if not isNoneValue(column):
                        if conf.getComments:
                            _ = queries[Backend.getIdentifiedDbms()].column_comment
                            if hasattr(_, "query"):
                                query = _.query % (unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"), unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(column).replace("'", "''"))

                                comment = unArrayizeValue(inject.getValue(query, union=False, error=False))
                                if not isNoneValue(comment) and comment.strip():
                                    infoMsg = "retrieved comment '%s' for column '%s'" % (comment, unsafeSQLIdentificatorNaming(column))
                                    logger.info(infoMsg)
                            else:
                                warnMsg = "on %s it is not " % Backend.getIdentifiedDbms()
                                warnMsg += "possible to get column comments"
                                singleTimeWarnMessage(warnMsg)

                        # In dump mode we don't need the exact type, only whether the column is binary (so its raw
                        # bytes get hex-extracted instead of mangled/truncated - issues #8/#582/#2827). Rather than
                        # extract the whole type string char-by-char, wrap the type query into a single-bit check and
                        # extract just that (~10x fewer requests). Skipped where query2 doesn't yield a type name:
                        # Firebird/Informix (numeric type codes, needed as such for the latter), and PostgreSQL
                        # (its bytea already renders fine, so it's excluded from auto-hexing anyway).
                        binaryProbe = onlyColNames and dumpMode and not Backend.getIdentifiedDbms() in (DBMS.PGSQL, DBMS.FIREBIRD, DBMS.INFORMIX, DBMS.ALTIBASE)

                        if not onlyColNames or binaryProbe or (dumpMode and Backend.isDbms(DBMS.INFORMIX)):
                            query = None
                            if Backend.getIdentifiedDbms() in (DBMS.MYSQL, DBMS.PGSQL, DBMS.HSQLDB, DBMS.H2, DBMS.VERTICA, DBMS.PRESTO, DBMS.CRATEDB, DBMS.CUBRID, DBMS.CACHE, DBMS.FRONTBASE, DBMS.VIRTUOSO, DBMS.CLICKHOUSE):
                                query = rootQuery.blind.query2 % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), column.replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))
                            elif Backend.getIdentifiedDbms() in (DBMS.ORACLE, DBMS.DB2, DBMS.DERBY, DBMS.ALTIBASE, DBMS.MIMERSQL, DBMS.SNOWFLAKE, DBMS.HANA):
                                query = rootQuery.blind.query2 % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), column.replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))
                            elif Backend.isDbms(DBMS.MSSQL):
                                query = rootQuery.blind.query2 % (conf.db, conf.db, conf.db, column.replace("'", "''"), conf.db, conf.db, safeSQLIdentificatorNaming(tbl, True))
                            elif Backend.isDbms(DBMS.FIREBIRD):
                                query = rootQuery.blind.query2 % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), column.replace("'", "''"))
                            elif Backend.isDbms(DBMS.INFORMIX):
                                query = rootQuery.blind.query2 % (conf.db, conf.db, conf.db, conf.db, conf.db, unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), column.replace("'", "''"))
                            elif Backend.isDbms(DBMS.MONETDB):
                                query = rootQuery.blind.query2 % (column.replace("'", "''"), unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))
                            elif Backend.isDbms(DBMS.SPANNER):
                                query = rootQuery.blind.query2 % (unsafeSQLIdentificatorNaming(tbl).replace("'", "''"), column.replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"), unsafeSQLIdentificatorNaming(conf.db).replace("'", "''"))

                            preprocessed = sorted(DUMP_DATA_PREPROCESS.get(Backend.getIdentifiedDbms(), {}))
                            if binaryProbe and query:
                                typeMatch = re.match(r"(?is)\s*SELECT\s+(.+?)\s+FROM\s+(.+)", query)
                                if typeMatch:
                                    patterns = ["%%%s%%" % _ for _ in BINARY_FIELDS_TYPE_KEYWORDS if not (Backend.isDbms(DBMS.ORACLE) and _ == "BINARY")]  # Note: BINARY_DOUBLE and BINARY_FLOAT are numeric
                                    if Backend.isDbms(DBMS.MYSQL):
                                        patterns.extend("%s%%" % _ for _ in MYSQL_BINARY_CAST_TYPE_PREFIXES)
                                    binaryCondition = " OR ".join("UPPER(%s) LIKE '%s'" % (typeMatch.group(1), _) for _ in patterns)
                                    query = "SELECT (CASE %sWHEN %s THEN '1' ELSE '0' END) FROM %s" % ("".join(("WHEN UPPER(%s) LIKE '%s%%' THEN '%s' " if Backend.getIdentifiedDbms() in (DBMS.PRESTO, DBMS.DERBY, DBMS.DB2) else "WHEN UPPER(%s)='%s' THEN '%s' ") % (typeMatch.group(1), type_, chr(ord('A') + i)) for i, type_ in enumerate(preprocessed)), binaryCondition, typeMatch.group(2))
                                else:
                                    query = None  # unexpected shape - fall back to leaving the type unknown

                            colType = unArrayizeValue(inject.getValue(query, union=False, error=False)) if query else None

                            if binaryProbe:
                                column = safeSQLIdentificatorNaming(column)
                                columns[column] = "binary" if colType in ('1', 1) else None  # sentinel matched by BINARY_FIELDS_TYPE_REGEX
                                if isinstance(colType, six.string_types) and len(colType) == 1 and 0 <= ord(colType) - ord('A') < len(preprocessed):
                                    columns[column] = preprocessed[ord(colType) - ord('A')]
                            else:
                                key = int(colType) if hasattr(colType, "isdigit") and colType.lstrip('-').isdigit() else colType

                                if Backend.isDbms(DBMS.FIREBIRD):
                                    colType = FIREBIRD_TYPES.get(key, colType)
                                elif Backend.isDbms(DBMS.ALTIBASE):
                                    colType = ALTIBASE_TYPES.get(key, colType)
                                elif Backend.isDbms(DBMS.INFORMIX):
                                    notNull = False
                                    if isinstance(key, int) and key > 255:
                                        key -= 256
                                        notNull = True
                                    colType = INFORMIX_TYPES.get(key, colType)
                                    if notNull:
                                        colType = "%s NOT NULL" % colType

                                column = safeSQLIdentificatorNaming(column)
                                columns[column] = colType
                        else:
                            column = safeSQLIdentificatorNaming(column)
                            columns[column] = None

                if columns:
                    if conf.db in kb.data.cachedColumns:
                        kb.data.cachedColumns[safeSQLIdentificatorNaming(conf.db)][safeSQLIdentificatorNaming(tbl, True)] = columns
                    else:
                        table[safeSQLIdentificatorNaming(tbl, True)] = columns
                        kb.data.cachedColumns[safeSQLIdentificatorNaming(conf.db)] = table

        if not kb.data.cachedColumns:
            warnMsg = "unable to retrieve column names for "
            warnMsg += ("table '%s' " % unsafeSQLIdentificatorNaming(unArrayizeValue(tblList))) if len(tblList) == 1 else "any table "
            if METADB_SUFFIX not in conf.db:
                warnMsg += "in database '%s'" % unsafeSQLIdentificatorNaming(conf.db)
            logger.warning(warnMsg)

            if bruteForce is None:
                return self.getColumns(onlyColNames=onlyColNames, colTuple=colTuple, bruteForce=True)

        return kb.data.cachedColumns

    @stackedmethod
    def getSchema(self):
        infoMsg = "enumerating database management system schema"
        logger.info(infoMsg)

        try:
            pushValue(conf.db)
            pushValue(conf.tbl)
            pushValue(conf.col)

            kb.data.cachedTables = {}
            kb.data.cachedColumns = {}

            self.getTables()

            infoMsg = "fetched tables: "
            infoMsg += ", ".join(["%s" % ", ".join("'%s%s%s'" % (unsafeSQLIdentificatorNaming(db), ".." if Backend.isDbms(DBMS.MSSQL) or Backend.isDbms(DBMS.SYBASE) else '.', unsafeSQLIdentificatorNaming(_)) if db else "'%s'" % unsafeSQLIdentificatorNaming(_) for _ in tbl) for db, tbl in kb.data.cachedTables.items()])
            logger.info(infoMsg)

            for db, tables in kb.data.cachedTables.items():
                for tbl in tables:
                    conf.db = db
                    conf.tbl = tbl

                    self.getColumns()
        finally:
            conf.col = popValue()
            conf.tbl = popValue()
            conf.db = popValue()

        return kb.data.cachedColumns

    def _tableGetCount(self, db, table):
        if not db or not table:
            return None

        if Backend.getIdentifiedDbms() in (DBMS.SQLITE, DBMS.ACCESS, DBMS.FIREBIRD, DBMS.MCKOI, DBMS.EXTREMEDB):
            query = "SELECT %s FROM %s" % (queries[Backend.getIdentifiedDbms()].count.query % '*', safeSQLIdentificatorNaming(table, True))
        elif Backend.isDbms(DBMS.INFORMIX):
            query = "SELECT %s FROM %s:%s" % (queries[Backend.getIdentifiedDbms()].count.query % '*', db, safeSQLIdentificatorNaming(table, True))
        else:
            query = "SELECT %s FROM %s.%s" % (queries[Backend.getIdentifiedDbms()].count.query % '*', safeSQLIdentificatorNaming(db), safeSQLIdentificatorNaming(table, True))

        query = agent.whereQuery(query)
        count = inject.getValue(query, expected=EXPECTED.INT, charsetType=CHARSET_TYPE.DIGITS)

        if isNumPosStrValue(count) or count in (0, "0"):     # Note: including empty tables (i.e. 0 entries)
            if safeSQLIdentificatorNaming(db) not in kb.data.cachedCounts:
                kb.data.cachedCounts[safeSQLIdentificatorNaming(db)] = {}

            if int(count) in kb.data.cachedCounts[safeSQLIdentificatorNaming(db)]:
                kb.data.cachedCounts[safeSQLIdentificatorNaming(db)][int(count)].append(safeSQLIdentificatorNaming(table, True))
            else:
                kb.data.cachedCounts[safeSQLIdentificatorNaming(db)][int(count)] = [safeSQLIdentificatorNaming(table, True)]

    def getCount(self):
        if not conf.tbl:
            warnMsg = "missing table parameter, sqlmap will retrieve "
            warnMsg += "the number of entries for all database "
            warnMsg += "management system databases' tables"
            logger.warning(warnMsg)

        elif "." in conf.tbl:
            if not conf.db and not (Backend.getIdentifiedDbms() in (DBMS.MSSQL, DBMS.SYBASE) and conf.tbl.count('.') == 1):     # Note: owner/schema (e.g. dbo.users)
                conf.db, conf.tbl = conf.tbl.split('.', 1)

        if conf.db == CURRENT_DB:
            conf.db = self.getCurrentDb()

        if conf.tbl is not None and conf.db is None and Backend.getIdentifiedDbms() not in (DBMS.SQLITE, DBMS.ACCESS, DBMS.FIREBIRD, DBMS.MCKOI, DBMS.EXTREMEDB):
            warnMsg = "missing database parameter. sqlmap is going to "
            warnMsg += "use the current database to retrieve the "
            warnMsg += "number of entries for table '%s'" % unsafeSQLIdentificatorNaming(conf.tbl)
            logger.warning(warnMsg)

            conf.db = self.getCurrentDb()

        self.forceDbmsEnum()

        if conf.tbl:
            targets = [(conf.db, table) for table in conf.tbl.split(',')]
        else:
            self.getTables()
            targets = [(db, table) for db, tables in kb.data.cachedTables.items() for table in tables]

        failed = 0
        for db, table in targets:
            try:
                self._tableGetCount(db, table)
                failed = 0
            except SqlmapConnectionException as ex:     # Note: counting of a huge (or remote) table can take longer than the timeout
                errMsg = "unable to retrieve the number of entries for table '%s' ('%s')" % (unsafeSQLIdentificatorNaming(table), getSafeExString(ex))
                logger.critical(errMsg)

                failed += 1
                if failed > conf.retries:
                    break

        return kb.data.cachedCounts

    def getStatements(self):
        infoMsg = "fetching SQL statements"
        logger.info(infoMsg)

        rootQuery = queries[Backend.getIdentifiedDbms()].statements

        if "inband" not in rootQuery and "blind" not in rootQuery:
            warnMsg = "on %s it is not possible to enumerate the SQL statements" % Backend.getIdentifiedDbms()
            logger.warning(warnMsg)
            return kb.data.cachedStatements

        if any(isTechniqueAvailable(_) for _ in (PAYLOAD.TECHNIQUE.UNION, PAYLOAD.TECHNIQUE.ERROR, PAYLOAD.TECHNIQUE.QUERY)) or conf.direct:
            if Backend.isDbms(DBMS.MYSQL) and Backend.isFork(FORK.DRIZZLE):
                query = rootQuery.inband.query2
            else:
                query = rootQuery.inband.query

            while True:
                values = inject.getValue(query, blind=False, time=False)

                if not isNoneValue(values):
                    kb.data.cachedStatements = []
                    for value in arrayizeValue(values):
                        value = (unArrayizeValue(value) or "").strip()
                        if not isNoneValue(value):
                            kb.data.cachedStatements.append(value.strip())

                elif Backend.isDbms(DBMS.PGSQL) and "current_query" not in query:
                    query = query.replace("query", "current_query")
                    continue

                break

        if not kb.data.cachedStatements and isInferenceAvailable() and not conf.direct:
            infoMsg = "fetching number of statements"
            logger.info(infoMsg)

            query = rootQuery.blind.count

            if Backend.isDbms(DBMS.MYSQL) and Backend.isFork(FORK.DRIZZLE):
                query = re.sub("INFORMATION_SCHEMA", "DATA_DICTIONARY", query, flags=re.I)

            count = inject.getValue(query, union=False, error=False, expected=EXPECTED.INT, charsetType=CHARSET_TYPE.DIGITS)

            if count == 0:
                return kb.data.cachedStatements
            elif not isNumPosStrValue(count):
                errMsg = "unable to retrieve the number of statements"
                raise SqlmapNoneDataException(errMsg)

            plusOne = Backend.getIdentifiedDbms() in PLUS_ONE_DBMSES
            indexRange = getLimitRange(count, plusOne=plusOne)

            for index in indexRange:
                value = None

                if Backend.getIdentifiedDbms() in (DBMS.MYSQL, DBMS.HANA):  # case with multiple processes
                    query = rootQuery.blind.query3 % index
                    identifier = unArrayizeValue(inject.getValue(query, union=False, error=False, expected=EXPECTED.INT))

                    if not isNoneValue(identifier):
                        query = rootQuery.blind.query2 % identifier
                        value = unArrayizeValue(inject.getValue(query, union=False, error=False))

                if isNoneValue(value):
                    query = rootQuery.blind.query % index

                    if Backend.isDbms(DBMS.MYSQL) and Backend.isFork(FORK.DRIZZLE):
                        query = re.sub("INFORMATION_SCHEMA", "DATA_DICTIONARY", query, flags=re.I)

                    value = unArrayizeValue(inject.getValue(query, union=False, error=False))

                if not isNoneValue(value):
                    kb.data.cachedStatements.append(value)

        if not kb.data.cachedStatements:
            errMsg = "unable to retrieve the statements"
            logger.error(errMsg)
        else:
            kb.data.cachedStatements = [_.replace(REFLECTED_VALUE_MARKER, "<payload>") for _ in kb.data.cachedStatements]

        return kb.data.cachedStatements

    def getLinks(self):
        dbms = Backend.getIdentifiedDbms()
        if dbms not in queries or "links" not in queries[dbms]:
            logger.warning("enumeration of database links is not supported on %s" % dbms)
            return []

        if kb.data.cachedLinks:
            return kb.data.cachedLinks

        logger.info("fetching database links visible to the current user")
        rootQuery = queries[dbms].links

        if any(isTechniqueAvailable(_) for _ in (PAYLOAD.TECHNIQUE.UNION, PAYLOAD.TECHNIQUE.ERROR, PAYLOAD.TECHNIQUE.QUERY)) or conf.direct:
            values = inject.getValue(rootQuery.inband.query, blind=False, time=False)
            if not isNoneValue(values):
                for value in arrayizeValue(values):
                    value = unArrayizeValue(value)
                    if not isNoneValue(value):
                        kb.data.cachedLinks.append(value.strip())

        if not kb.data.cachedLinks and isInferenceAvailable() and not conf.direct:
            count = inject.getValue(rootQuery.blind.count, union=False, error=False, expected=EXPECTED.INT, charsetType=CHARSET_TYPE.DIGITS)
            if count in (0, "0"):
                return []
            elif not isNumPosStrValue(count):
                logger.warning("unable to retrieve the number of database links")
                return []

            for index in getLimitRange(count):
                value = unArrayizeValue(inject.getValue(rootQuery.blind.query % index, union=False, error=False))
                if not isNoneValue(value):
                    kb.data.cachedLinks.append(value.strip())

        return kb.data.cachedLinks

    def getAudit(self):
        from importlib import import_module
        from lib.core.settings import DBMS_DIRECTORY_DICT

        dbms = Backend.getIdentifiedDbms()
        if dbms not in (DBMS.MYSQL, DBMS.PGSQL, DBMS.MSSQL, DBMS.ORACLE) or Backend.isFork(FORK.DUCKDB):
            logger.warning("security configuration audit is not supported on %s" % dbms)
            return []

        module = import_module("plugins.dbms.%s.audit" % DBMS_DIRECTORY_DICT[dbms])
        return module.Audit().getAudit()

    def getProcedures(self):
        infoMsg = "fetching stored procedures"
        logger.info(infoMsg)

        dbms = Backend.getIdentifiedDbms()
        rootQuery = queries[dbms].procedures if dbms in queries and "procedures" in queries[dbms] else {}

        # Generic-first by design: a DBMS is supported iff it declares a <procedures> query block in
        # queries.xml (INFORMATION_SCHEMA.ROUTINES / pg_proc / sys.sql_modules / ALL_SOURCE / RDB$PROCEDURES).
        # Engines without stored procedures (or without a declared block) fall through with a clean
        # warning - same model as getStatements() (uneven coverage is the established convention).
        if "inband" not in rootQuery and "blind" not in rootQuery:
            warnMsg = "on %s it is not possible to enumerate the stored procedures" % Backend.getIdentifiedDbms()
            logger.warning(warnMsg)
            return kb.data.cachedProcedures

        if any(isTechniqueAvailable(_) for _ in (PAYLOAD.TECHNIQUE.UNION, PAYLOAD.TECHNIQUE.ERROR, PAYLOAD.TECHNIQUE.QUERY)) or conf.direct:
            query = rootQuery.inband.query

            values = inject.getValue(query, blind=False, time=False)

            if not isNoneValue(values):
                kb.data.cachedProcedures = []
                for value in arrayizeValue(values):
                    value = (unArrayizeValue(value) or "").strip()
                    if not isNoneValue(value):
                        kb.data.cachedProcedures.append(value.strip())

        if not kb.data.cachedProcedures and isInferenceAvailable() and not conf.direct:
            infoMsg = "fetching number of stored procedures"
            logger.info(infoMsg)

            count = inject.getValue(rootQuery.blind.count, union=False, error=False, expected=EXPECTED.INT, charsetType=CHARSET_TYPE.DIGITS)

            if count == 0:
                return kb.data.cachedProcedures
            elif not isNumPosStrValue(count):
                errMsg = "unable to retrieve the number of stored procedures"
                raise SqlmapNoneDataException(errMsg)

            # every <procedures> blind query uses 0-based paging (MySQL "LIMIT %d,1", PostgreSQL/MSSQL/Oracle
            # "OFFSET %d"), so the index range stays 0-based here regardless of PLUS_ONE_DBMSES (unlike
            # getStatements(), whose Oracle idiom is 1-based; MSSQL is now 0-based, out of PLUS_ONE_DBMSES)
            indexRange = getLimitRange(count)

            for index in indexRange:
                query = rootQuery.blind.query % index
                value = unArrayizeValue(inject.getValue(query, union=False, error=False))

                if not isNoneValue(value):
                    kb.data.cachedProcedures.append((value or "").strip())

        if not kb.data.cachedProcedures:
            errMsg = "unable to retrieve the stored procedures"
            logger.error(errMsg)
        else:
            kb.data.cachedProcedures = [_.replace(REFLECTED_VALUE_MARKER, "<payload>") for _ in kb.data.cachedProcedures]

        return kb.data.cachedProcedures
