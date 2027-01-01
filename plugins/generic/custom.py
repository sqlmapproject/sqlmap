#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

from __future__ import print_function

import os
import re
import sys

from lib.core.common import applyFunctionRecursively
from lib.core.common import Backend
from lib.core.common import cleanStatement
from lib.core.common import flattenValue
from lib.core.common import getSafeExString
from lib.core.common import isListLike
from lib.core.common import isNoneValue
from lib.core.common import isStackingAvailable
from lib.core.common import isTechniqueAvailable
from lib.core.common import joinValue
from lib.core.common import maskNested
from lib.core.common import normalizeStrings
from lib.core.common import popValue
from lib.core.common import pushValue
from lib.core.common import readCachedFileContent
from lib.core.common import splitFields
from lib.core.common import stripCommentLines
from lib.core.common import zeroDepthSearch
from lib.core.compat import xrange
from lib.core.convert import getUnicode
from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger
from lib.core.dicts import SQL_STATEMENTS
from lib.core.enums import AUTOCOMPLETE_TYPE
from lib.core.enums import CONTENT_TYPE
from lib.core.enums import DBMS
from lib.core.enums import PAYLOAD
from lib.core.exception import SqlmapConnectionException
from lib.core.exception import SqlmapNoneDataException
from lib.core.settings import CONSOLE_LOG_ENV
from lib.core.settings import METADB_SUFFIX
from lib.core.settings import NULL
from lib.core.settings import PARAMETER_SPLITTING_REGEX
from lib.core.shell import autoCompletion
from lib.request import inject
from lib.utils.userquery import forgeUserQuery
from lib.utils.userquery import pivotUserQuery
from lib.utils.userquery import qualifyTables
from lib.utils.userquery import splitStatements
from thirdparty.six.moves import input as _input

class Custom(object):
    """
    This class defines custom enumeration functionalities for plugins.
    """

    def __init__(self):
        pass

    def sqlQuery(self, query):
        output = None
        sqlType = None
        kb.expandedColumns = None
        query = (cleanStatement(query) if not conf.direct else normalizeStrings(query)).rstrip(';')
        query = re.sub(r"(?i)\A(SELECT)(?=[*(\"'`\[])", r"\g<1> ", query)       # e.g. 'select*from users'

        try:
            for sqlTitle, sqlStatements in SQL_STATEMENTS.items():
                for sqlStatement in sqlStatements:
                    if query.lower().startswith(sqlStatement):
                        sqlType = sqlTitle
                        break

            if not re.search(r"\b(OPENROWSET|INTO)\b", maskNested(query), re.I) and (not sqlType or "SELECT" in sqlType):
                infoMsg = "fetching %s query output: '%s'" % (sqlType if sqlType is not None else "SQL", query)
                logger.info(infoMsg)

                query = re.sub(r"(?i)\w+%s\.?" % METADB_SUFFIX, "", query)
                query = qualifyTables(query)

                match = re.search(r"(?i)\A(SHOW|DESC|DESCRIBE|EXPLAIN|PRAGMA|TABLE)\s", query)
                if not conf.direct and match:
                    warnMsg = "%s statements can't be used inside of a subquery. "
                    warnMsg += "You are advised to use a SELECT statement instead "
                    warnMsg += "(e.g. from INFORMATION_SCHEMA)"
                    warnMsg %= match.group(1).upper()
                    logger.warning(warnMsg)

                if conf.direct:
                    output = inject.getValue(query, fromUser=True)
                else:
                    forged = None

                    # Note: columns of some types (e.g. XML) can't be used for ordering, hence the second run
                    for stable in (True, False):
                        previous = forged

                        pushValue(conf.db)
                        pushValue(conf.tbl)

                        try:
                            forged = forgeUserQuery(query, stable)
                        finally:
                            conf.tbl = popValue()
                            conf.db = popValue()

                        if forged != previous:
                            output = pivotUserQuery(forged) if Backend.isDbms(DBMS.MAXDB) and not isTechniqueAvailable(PAYLOAD.TECHNIQUE.UNION) else None

                            if output is None:
                                output = inject.getValue(forged, fromUser=True)

                        if not isNoneValue(output):
                            break

                    # Note: escaped strings (e.g. CHR(...)||CHR(...)) can't be used everywhere (e.g. "created>'2026-01-01'" on PostgreSQL), hence the last try
                    if output is None and "'" in query and not conf.noEscape:
                        conf.noEscape = True

                        try:
                            output = inject.getValue(forged, fromUser=True)
                        finally:
                            conf.noEscape = False

                    # Note: values of all rows failed to be retrieved (e.g. non-existing column), while real NULLs are represented with ' '
                    if output and isListLike(output) and not conf.noCast and all(_ is None or isListLike(_) and all(__ is None for __ in _) for _ in output):
                        output = None

                if output is None:
                    warnMsg = "no output (i.e. there are no matching rows "
                    warnMsg += "or the SQL query provided is not valid)"
                    logger.warning(warnMsg)
                elif isListLike(output) and not output:
                    logger.info("no rows retrieved")
                elif not conf.direct and isListLike(output) and all(_ == "" for _ in flattenValue(output)):     # Note: blind techniques can't distinguish those from a failed query
                    warnMsg = "all retrieved values are blank. Please check if the SQL "
                    warnMsg += "query provided is valid (e.g. names of columns)"
                    logger.warning(warnMsg)

                if conf.api and os.environ.get(CONSOLE_LOG_ENV) and output and isListLike(output) and any(isListLike(_) for _ in output):     # Note: otherwise a comma inside of the value could not be distinguished from the one between the columns
                    conf.dumper._sendData({"columns": kb.expandedColumns, "rows": [[None if __ == " " else "" if __ is None else getUnicode(__) for __ in (_ if isListLike(_) else [_])] for _ in output]}, CONTENT_TYPE.SQL_ROWS)

                # Note: NULLs are represented with ' ' (cf. DUMP_REPLACEMENTS)
                if isListLike(output):
                    for i in xrange(len(output)):
                        output[i] = applyFunctionRecursively(output[i], lambda _: NULL if _ == " " else _)

                        if sqlType and "SELECT" in sqlType:
                            output[i] = joinValue(output[i])
                elif output == " ":
                    output = NULL

                return output
            elif not isStackingAvailable() and not conf.direct and not inject.getGadget():
                warnMsg = "execution of non-query SQL statements is only "
                warnMsg += "available when stacked queries are supported"
                logger.warning(warnMsg)

                return None
            else:
                if sqlType:
                    infoMsg = "executing %s statement: '%s'" % (sqlType if sqlType is not None else "SQL", query)
                else:
                    infoMsg = "executing unknown SQL command: '%s'" % query
                logger.info(infoMsg)

                inject.goStacked(query)

                output = NULL

        except SqlmapNoneDataException as ex:
            logger.warning(ex)

        return output

    def sqlShell(self):
        infoMsg = "calling %s shell. To quit type " % Backend.getIdentifiedDbms()
        infoMsg += "'x' or 'q' and press ENTER"
        logger.info(infoMsg)

        autoCompletion(AUTOCOMPLETE_TYPE.SQL)

        while True:
            query = None

            try:
                query = _input("sql-shell> ")
                query = getUnicode(query, encoding=sys.stdin.encoding)
                query = query.strip("; ")
            except UnicodeDecodeError:
                print()
                errMsg = "invalid user input"
                logger.error(errMsg)
            except KeyboardInterrupt:
                print()
                errMsg = "user aborted"
                logger.error(errMsg)
            except EOFError:
                print()
                errMsg = "exit"
                logger.error(errMsg)
                break

            if not query:
                continue

            if query.lower() in ("x", "q", "exit", "quit"):
                break

            if query.lower() in ("?", "help"):
                logger.info("enter an SQL statement (e.g. 'SELECT 1'), or 'x' to quit")
                continue

            queries = splitStatements(query)
            if not all(self._isSelect(_) for _ in queries):     # Note: (e.g.) variables are shared between the statements
                queries = [query]

            for query in queries:
                try:
                    output = self.sqlQuery(query)
                except KeyboardInterrupt:
                    print()
                    errMsg = "user aborted"
                    logger.error(errMsg)
                    break
                except SqlmapConnectionException as ex:
                    logger.critical(getSafeExString(ex))
                    break

                if output:
                    conf.dumper.sqlQuery(query, output)

    def _isSelect(self, query):
        return re.search(r"(?i)\A[(\s]*(?:SELECT|WITH)\b", query) is not None or query.lower().startswith(SQL_STATEMENTS["SQL SELECT statement"])

    def _groupStatements(self, parts):
        """
        Puts back together statements having a body (e.g. triggers) that were split by a semicolon
        """

        retVal = []
        depth = 0
        opened = False

        for part in parts:
            if opened:
                retVal[-1] += "; %s" % part
            else:
                retVal.append(part)
                opened = re.search(r"(?i)\A(DECLARE\b|EXECUTE\s+BLOCK\b|CREATE\b.*\b(TRIGGER|PROCEDURE|FUNCTION|PACKAGE)\b|BEGIN\s+(?!(DEFERRED|IMMEDIATE|EXCLUSIVE|TRANSACTION|WORK)\b))", maskNested(part)) is not None

            if opened:
                begins = len(re.findall(r"(?i)\bBEGIN\b", maskNested(part)))
                ends = 1 if re.search(r"(?i)\AEND\b(?!\s+(IF|LOOP|CASE|WHILE)\b)", part) else 0
                depth += begins - ends
                opened = depth > 0 or not (begins or ends)

        return retVal

    def sqlFile(self):
        infoMsg = "executing SQL statements from given file(s)"
        logger.info(infoMsg)

        for filename in re.split(PARAMETER_SPLITTING_REGEX, conf.sqlFile):
            filename = filename.strip()

            if not filename:
                continue

            # User SQL is not a bundled procedure template: preserve literals and percent tokens.
            snippet = readCachedFileContent(filename)
            snippet = stripCommentLines(snippet)  # Note: also normalizes PostgreSQL specific string literals

            if zeroDepthSearch(cleanStatement("x\n%s\nx" % snippet), ';'):  # Note: comments can contain quotes, while the last ';' is being stripped
                queries = splitFields(cleanStatement(snippet), delimiter=';')  # Note: comments can contain ';'
            else:
                queries = splitFields(re.sub(r"(?i)\b(UNION|ALL|DISTINCT|EXCEPT|INTERSECT|MINUS)\s*\n\s*", r"\g<1> ", snippet), delimiter='\n')

            queries = [_.strip() for _ in queries if _.strip()]

            if conf.direct and Backend.getIdentifiedDbms() not in (DBMS.MYSQL, DBMS.PGSQL, DBMS.MSSQL, DBMS.SYBASE) and zeroDepthSearch(snippet, ';'):  # Note: other drivers accept only one statement at a time
                queries = [_ for _ in self._groupStatements(queries) if not re.search(r"(?i)\A(BEGIN|START|COMMIT|END)(\s+(DEFERRED|IMMEDIATE|EXCLUSIVE|TRANSACTION|WORK))*\Z", _)]  # Note: each statement is being committed on its own
                single = True
            else:
                single = False

            if queries and (single or all(self._isSelect(query) for query in queries)):
                for query in queries:
                    conf.dumper.sqlQuery(query, self.sqlQuery(query))
            elif queries:
                conf.dumper.sqlQuery(snippet, self.sqlQuery(snippet))
