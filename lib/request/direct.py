#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import binascii
import json
import re
import time

from lib.core.agent import agent
from lib.core.common import Backend
from lib.core.common import calculateDeltaSeconds
from lib.core.common import extractExpectedValue
from lib.core.common import getCurrentThreadData
from lib.core.common import hashDBRetrieve
from lib.core.common import hashDBWrite
from lib.core.common import isListLike
from lib.core.convert import getUnicode
from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger
from lib.core.dicts import FROM_DUMMY_TABLE
from lib.core.dicts import SQL_STATEMENTS
from lib.core.enums import CUSTOM_LOGGING
from lib.core.enums import DBMS
from lib.core.enums import EXPECTED
from lib.core.enums import TIMEOUT_STATE
from lib.core.settings import UNICODE_ENCODING
from lib.utils.safe2bin import safecharencode
from lib.utils.timeout import timeout

def _hexifyBinary(value):
    """
    Renders a raw binary cell returned by a driver in -d mode as uppercase hex, instead of letting it reach
    the text channel as a str() like '<memory at 0x...>' (PostgreSQL bytea -> psycopg2 memoryview) or a
    control-character blob that gets blanked/corrupted (e.g. MSSQL varbinary -> bytes). Text columns come back
    as native strings, so only genuine binary values are converted (matches HEX()-based rendering elsewhere).
    """

    if isinstance(value, memoryview):
        value = value.tobytes()
    if isinstance(value, (bytes, bytearray)):
        return getUnicode(binascii.hexlify(value)).upper()
    elif isinstance(value, (list, dict)):  # Note: e.g. PostgreSQL array and JSON(B) values (otherwise mistaken for a row)
        return getUnicode(json.dumps(value, default=lambda _: getUnicode(_hexifyBinary(_))))
    return value

def direct(query, content=True, resume=True, dump=False):
    select = True
    query = agent.payloadDirect(query)
    query = agent.adjustLateValues(query)
    threadData = getCurrentThreadData()

    if Backend.getIdentifiedDbms() in (DBMS.ORACLE, DBMS.HANA) and query.upper().startswith("SELECT ") and " FROM " not in query.upper():
        query += FROM_DUMMY_TABLE[Backend.getIdentifiedDbms()]

    statement = re.sub(r"[\s;]+|\Z", " ", query.lower(), count=2)  # e.g. 'COMMIT', 'START TRANSACTION;...', 'INSERT\nINTO...'

    for sqlTitle, sqlStatements in SQL_STATEMENTS.items():
        for sqlStatement in sqlStatements:
            if statement.startswith(sqlStatement) and sqlTitle != "SQL SELECT statement":
                select = False
                break

    if select:
        # only auto-wrap a bare scalar expression (e.g. 'CURRENT_USER', '48*60') in SELECT; a user-supplied
        # complete row-returning statement (--sql-query 'PRAGMA ...' / 'WITH ...' / 'EXPLAIN ...') must be left
        # intact, otherwise 'SELECT PRAGMA ...' is a syntax error and silently returns nothing
        if re.search(r"(?i)\A\s*(?:SELECT|WITH|PRAGMA|EXPLAIN|DESCRIBE|DESC|SHOW|TABLE|VALUES)\b", query) is None:
            query = "SELECT %s" % query

        if conf.binaryFields:
            for field in conf.binaryFields:
                field = field.strip()
                query = re.sub(r"(?<![\w.])(?<!FROM )%s(?![\w.])" % re.escape(field), agent.hexConvertField(field), query)  # Note: table (or database) could have the same name

    logger.log(CUSTOM_LOGGING.PAYLOAD, query)

    output = hashDBRetrieve(query, True, True) if resume else None  # Note: e.g. command execution (SELECT sys_eval(...)) has to be repeated
    state = None
    start = time.time()

    if not select and re.search(r"(?i)\bEXEC ", query) is None:
        _, state = timeout(func=conf.dbmsConnector.execute, args=(query,), duration=conf.timeout, default=None)
    elif not (output and ("%soutput" % conf.tablePrefix) not in query and ("%sfile" % conf.tablePrefix) not in query):
        output, state = timeout(func=conf.dbmsConnector.select, args=(query,), duration=conf.timeout, default=None)
        if output and isListLike(output):
            output = [tuple(_hexifyBinary(_) for _ in row) if isListLike(row) else _hexifyBinary(row) for row in output]
        if state == TIMEOUT_STATE.NORMAL:
            hashDBWrite(query, output, True)
    elif output:
        infoMsg = "resumed: %s..." % getUnicode(output, UNICODE_ENCODING)[:20]
        logger.info(infoMsg)

    if state in (TIMEOUT_STATE.TIMEOUT, TIMEOUT_STATE.EXCEPTION):
        # a timed-out OR fatally-errored query (e.g. the connector raised SqlmapConnectionException, or the
        # connection dropped mid-scan) left the connection unusable; reconnect so the rest of the scan
        # recovers instead of every following query being silently swallowed to None (wrong/empty data)
        # or getting the answer of the previous one.
        # A genuinely dead DB makes connect() raise here and the scan aborts cleanly, as with TIMEOUT.
        if state == TIMEOUT_STATE.TIMEOUT:
            timeout(func=conf.dbmsConnector.cancel, duration=conf.timeout)
        conf.dbmsConnector.close()
        conf.dbmsConnector.connect()

    threadData.lastQueryDuration = calculateDeltaSeconds(start)

    if not output:
        return output
    elif content:
        if output and isListLike(output):
            if len(output[0]) == 1:
                output = [_[0] for _ in output]

            if dump:    # Note: the same form as with all other techniques (cf. DUMP_REPLACEMENTS), making it distinguishable from a string 'NULL'
                output = [tuple(" " if _ is None else _ for _ in row) if isListLike(row) else (" " if row is None else row) for row in output]

        retVal = getUnicode(output, noneToNull=True)
        return safecharencode(retVal) if kb.safeCharEncode else retVal
    else:
        return extractExpectedValue(output, EXPECTED.BOOL)
