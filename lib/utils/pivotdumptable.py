#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import re

from lib.core.agent import agent
from lib.core.bigarray import BigArray
from lib.core.common import Backend
from lib.core.common import decodeIdentificator
from lib.core.common import filterNone
from lib.core.common import getSafeExString
from lib.core.common import isNoneValue
from lib.core.common import isNumPosStrValue
from lib.core.common import prioritySortColumns
from lib.core.common import singleTimeWarnMessage
from lib.core.common import unArrayizeValue
from lib.core.common import unsafeSQLIdentificatorNaming
from lib.core.compat import xrange
from lib.core.convert import getConsoleLength
from lib.core.convert import getUnicode
from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger
from lib.core.data import queries
from lib.core.dicts import DUMP_REPLACEMENTS
from lib.core.enums import CHARSET_TYPE
from lib.core.enums import DBMS
from lib.core.enums import EXPECTED
from lib.core.exception import SqlmapConnectionException
from lib.core.exception import SqlmapNoneDataException
from lib.core.settings import NULL
from lib.core.settings import SINGLE_QUOTE_MARKER
from lib.core.unescaper import unescaper
from lib.request import inject
from lib.utils.safe2bin import safechardecode
from thirdparty.six import unichr as _unichr

def pivotDumpTable(table, colList, count=None, blind=True, alias=None):
    lengths = {}
    entries = {}

    dumpNode = queries[Backend.getIdentifiedDbms()].dump_table.blind
    whereQuery = agent.whereQuery if not table.startswith('(') else lambda query: query     # Note: option '--where' is not meant for the enumeration of (e.g.) column names

    validColumnList = False
    validPivotValue = False
    compositePivot = None
    duplicates = False

    if count is None:
        query = dumpNode.count % table
        query = whereQuery(query)
        count = inject.getValue(query, union=False, error=False, expected=EXPECTED.INT, charsetType=CHARSET_TYPE.DIGITS) if blind else inject.getValue(query, blind=False, time=False, expected=EXPECTED.INT)

    if hasattr(count, "isdigit") and count.isdigit():
        count = int(count)

    if count == 0:
        infoMsg = "table '%s' appears to be empty" % unsafeSQLIdentificatorNaming(table)
        logger.info(infoMsg)

        for column in colList:
            lengths[column] = getConsoleLength(decodeIdentificator(column))
            entries[column] = []

        return entries, lengths

    elif not isNumPosStrValue(count):
        return None

    for column in colList:
        lengths[column] = 0
        entries[column] = BigArray()

    colList = prioritySortColumns(filterNone(colList))

    if conf.pivotColumn:
        for _ in colList:
            if re.search(r"\A(.+\.)?%s\Z" % re.escape(conf.pivotColumn), unsafeSQLIdentificatorNaming(_), re.I):
                infoMsg = "using column '%s' as a pivot " % conf.pivotColumn
                infoMsg += "for retrieving row data"
                logger.info(infoMsg)

                colList.remove(_)
                colList.insert(0, _)

                validPivotValue = True
                break

        if not validPivotValue:
            warnMsg = "column '%s' not " % conf.pivotColumn
            warnMsg += "found in table '%s'" % table
            logger.warning(warnMsg)

    if not validPivotValue:
        distinct = 0

        for column in colList:
            infoMsg = "fetching number of distinct "
            infoMsg += "values for column '%s'" % decodeIdentificator(column.replace(("%s." % alias) if alias else "", ""))
            logger.info(infoMsg)

            query = dumpNode.count2 % (column, table)
            query = whereQuery(query)
            value = inject.getValue(query, blind=blind, union=not blind, error=not blind, expected=EXPECTED.INT, charsetType=CHARSET_TYPE.DIGITS)

            if isNumPosStrValue(value):
                validColumnList = True
                distinct = max(distinct, int(value))

                if value == count:
                    infoMsg = "using column '%s' as a pivot " % decodeIdentificator(column.replace(("%s." % alias) if alias else "", ""))
                    infoMsg += "for retrieving row data"
                    logger.info(infoMsg)

                    validPivotValue = True
                    colList.remove(column)
                    colList.insert(0, column)
                    break

        if not validColumnList and not Backend.isDbms(DBMS.ACCESS):     # Note: longer values can't be used in DISTINCT there
            errMsg = "all provided column name(s) are non-existent"
            raise SqlmapNoneDataException(errMsg)

        if not validPivotValue and Backend.isDbms(DBMS.MAXDB) and not table.startswith('('):
            # Note: implicit (unique) key of the tables without a primary key
            query = dumpNode.count2 % ("HEX(SYSKEY)", table)
            query = whereQuery(query)
            value = inject.getValue(query, blind=blind, union=not blind, error=not blind, expected=EXPECTED.INT, charsetType=CHARSET_TYPE.DIGITS)

            if isNumPosStrValue(value) and int(value) == count:
                infoMsg = "using an implicit key 'SYSKEY' as a pivot "
                infoMsg += "for retrieving row data"
                logger.info(infoMsg)

                compositePivot = "HEX(SYSKEY)"

        if not validPivotValue and compositePivot is None:
            # No single column holds all-distinct values. Fall back to a COMPOSITE pivot (a
            # concatenation of every column) whose combined value is unique per row, so rows sharing
            # a value in every individual column are no longer silently dropped (ref: #1545).
            # Note: result of the plain concatenation can be too long for sorting on Microsoft Access
            # Note: LONG columns (i.e. SUBSTR(...)) can't be compared on SAP MaxDB
            fields = [_ for _ in (agent.preprocessField(table, _) for _ in colList) if "SUBSTR(" not in _] if Backend.isDbms(DBMS.MAXDB) else colList
            _composite = agent.rowKey(colList) if Backend.isDbms(DBMS.ACCESS) else agent.concatQuery(','.join(fields)).replace(kb.chars.start, "").replace(kb.chars.stop, "").replace(kb.chars.delimiter, kb.chars.delimiter[::-1])     # Note: otherwise, value of the pivot itself would be trimmed (or split) on extraction
            query = dumpNode.count2 % (_composite, table)
            query = whereQuery(query)
            value = inject.getValue(query, blind=blind, union=not blind, error=not blind, expected=EXPECTED.INT, charsetType=CHARSET_TYPE.DIGITS)

            # Note: rows having the same value in every column (i.e. duplicates) don't have a unique combined value either
            if isNumPosStrValue(value) and int(value) >= (distinct if len(fields) == len(colList) else count):
                infoMsg = "using a concatenation of all columns as a "
                infoMsg += "composite pivot for retrieving row data"
                logger.info(infoMsg)

                compositePivot = _composite
                duplicates = int(value) < count

        if compositePivot is not None:
            lengths[compositePivot] = 0
            entries[compositePivot] = BigArray()
            colList.insert(0, compositePivot)

        elif not validPivotValue:
            warnMsg = "no proper pivot column provided (with unique values)."
            warnMsg += " It won't be possible to retrieve all rows"
            logger.warning(warnMsg)

    pivotValue = " "
    breakRetrieval = False

    def _prepare(query, pivotValue):
        escaped = unescaper.escape(pivotValue, False)
        return (query.replace("'%s'", "%s"), escaped) if escaped != pivotValue else (query, pivotValue.replace("'", "''"))

    def _(column, pivotValue):
        if column == colList[0]:
            query, escaped = _prepare(dumpNode.query, pivotValue)
            query = query % (agent.preprocessField(table, column), table, agent.preprocessField(table, column), escaped)
        else:
            query, escaped = _prepare(dumpNode.query2, pivotValue)
            query = query % (agent.preprocessField(table, column), table, agent.preprocessField(table, colList[0]), escaped if SINGLE_QUOTE_MARKER not in dumpNode.query2 else pivotValue)

            if not blind and Backend.isDbms(DBMS.MAXDB):    # Note: MAX() can't be used on LONG columns, while it strips the (NULL marking) space
                query = re.sub(r"\ASELECT MAX\((.+?)\) FROM ", r"SELECT \g<1> FROM ", query)

        query = whereQuery(query)
        retVal = unArrayizeValue(inject.getValue(query, blind=blind, time=blind, union=not blind, error=not blind, dump=blind and bool(kb.dumpTable) and column != colList[0]))     # Note: pivot value has to be complete (e.g. regardless of --first)

        # Note: hexadecimal form of the LONG columns can be too long (e.g. in case of UTF-16)
        if not blind and conf.hexConvert and Backend.isDbms(DBMS.MAXDB) and isNoneValue(retVal) and "SUBSTR(" in query:
            retVal = unArrayizeValue(inject.getValue(re.sub(r",1,(3800|1900)\)", ",1,450)", query), blind=False, time=False))

        # Note: in blind retrieval on SAP MaxDB NULL can't be distinguished from an empty string
        if blind and Backend.isDbms(DBMS.MAXDB) and column != colList[0] and isNoneValue(retVal) and inject.getValue("(%s) IS NULL" % query, union=False, error=False, expected=EXPECTED.BOOL, charsetType=CHARSET_TYPE.BINARY, suppressOutput=True):
            retVal = " "

        return None if column == colList[0] and retVal == " " else retVal     # Note: MIN() of no (more) rows is (casted) NULL

    def _repeated(pivotValue):
        condition, escaped = _prepare(dumpNode.query2[dumpNode.query2.index(" WHERE "):], pivotValue)
        condition = condition % (agent.preprocessField(table, colList[0]), escaped if SINGLE_QUOTE_MARKER not in dumpNode.query2 else pivotValue)
        query = whereQuery("%s%s" % (dumpNode.count % table, condition))
        retVal = unArrayizeValue(inject.getValue(query, blind=blind, time=blind, union=not blind, error=not blind, expected=EXPECTED.INT, charsetType=CHARSET_TYPE.DIGITS))
        return int(retVal) if isNumPosStrValue(retVal) else 1

    limitStart, limitStop = conf.limitStart, conf.limitStop
    if limitStart and limitStop and limitStart > limitStop:  # Note: reversed range (cf. getLimitRange())
        limitStart, limitStop = limitStop, limitStart

    try:
        for i in xrange(count):
            if breakRetrieval:
                break

            for column in colList:
                value = _(column, pivotValue)
                if column == colList[0]:
                    if isNoneValue(value):
                        try:
                            for pivotValue in filterNone(("  " if pivotValue == " " else None, "%s%s" % (pivotValue[0], _unichr(ord(pivotValue[1]) + 1)) if len(pivotValue) > 1 else None, _unichr(ord(pivotValue[0]) + 1))):
                                value = _(column, pivotValue)
                                if any(value == entry for entry in entries[column]):    # Note: already retrieved one (e.g. ignored punctuation in case of a language specific sorting)
                                    value = None
                                if not isNoneValue(value):
                                    break
                        except ValueError:
                            pass

                    if isNoneValue(value) or value == NULL:
                        breakRetrieval = True
                        break

                    pivotValue = safechardecode(value)

                if kb.dumpTable and (limitStart or limitStop):  # Note: not used in case of enumeration of (e.g.) column names
                    if limitStart and (i + 1) < limitStart:
                        warnMsg = "skipping first %d pivot " % (limitStart - 1)
                        warnMsg += "point values"
                        singleTimeWarnMessage(warnMsg)
                        break
                    elif limitStop and (i + 1) > limitStop:
                        breakRetrieval = True
                        break

                value = unArrayizeValue(value)
                value = "" if value is None else value  # Note: 'None' is a perfectly valid value

                lengths[column] = max(lengths[column], getConsoleLength(DUMP_REPLACEMENTS.get(getUnicode(value), getUnicode(value))))
                entries[column].append(value)
            else:
                if duplicates and not (limitStart or limitStop):
                    for _i in xrange(_repeated(pivotValue) - 1):
                        for column in colList:
                            entries[column].append(entries[column][-1])

    except KeyboardInterrupt:
        kb.dumpKeyboardInterrupt = True

        warnMsg = "user aborted during enumeration. sqlmap "
        warnMsg += "will display partial output"
        logger.warning(warnMsg)

    except SqlmapConnectionException as ex:
        errMsg = "connection exception detected ('%s'). sqlmap " % getSafeExString(ex)
        errMsg += "will display partial output"

        logger.critical(errMsg)

    # The composite pivot is a synthetic paging key, not a real column - drop it from the output
    if compositePivot is not None:
        entries.pop(compositePivot, None)
        lengths.pop(compositePivot, None)

    return entries, lengths
