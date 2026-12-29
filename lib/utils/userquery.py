#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import re

from lib.core.common import Backend
from lib.core.common import cleanStatement
from lib.core.common import encodeIdentificator
from lib.core.common import expandAsteriskForColumns
from lib.core.common import isTechniqueAvailable
from lib.core.common import maskNested
from lib.core.common import singleTimeWarnMessage
from lib.core.common import splitFields
from lib.core.common import stripOrderBy
from lib.core.compat import xrange
from lib.core.data import conf
from lib.core.data import kb
from lib.core.dicts import FROM_DUMMY_TABLE
from lib.core.enums import DBMS
from lib.core.enums import FORK
from lib.core.enums import PAYLOAD
from lib.core.settings import BRUTE_TABLE_EXISTS_TEMPLATE
from lib.core.settings import CURRENT_DB
from lib.core.settings import DEFAULT_MSSQL_SCHEMA
from lib.request import inject
from lib.utils.pivotdumptable import pivotDumpTable
from thirdparty.six.moves import zip as _zip

# Note: all regular expressions are meant for a maskNested() form of a query
IDENTIFIER = r"(?:[A-Za-z_][\w$#]*|\"_*\"|`_*`|\[_*\])"
SELECT_REGEX = r"(?i)\bSELECT\b(?P<quantifier>\s+(?:ALL\b|DISTINCT\s+ON\s*\(_*\)|DISTINCT\b))?(?P<top>\s*\bTOP\s*(?:\(_*\)|\d+)(?:\s+PERCENT\b)?(?:\s+WITH\s+TIES\b)?|(?:\s+(?:SKIP|FIRST|LIMIT)\s+\d+)+(?=\s+[^\s\d,]))?\s*"
COMBINE_REGEX = r"(?i)\b(?:UNION|INTERSECT|EXCEPT|MINUS)\b"
ASTERISK_REGEX = r"(?:\A|\.)\s*\*\Z"
LIMIT_REGEX = r"(?i)\s(?:LIMIT|OFFSET|FETCH|ROWS(?=\s+\d))\s"
CLAUSE_REGEX = r"(?i)\s*(?:\b(?:FROM|WHERE|GROUP\s+BY|HAVING|ORDER\s+BY|LIMIT|OFFSET|FETCH|ROWS(?=\s+\d)|UNION|INTERSECT|EXCEPT|MINUS)\b|\Z)"
AFTER_FROM_REGEX = CLAUSE_REGEX.replace("FROM|", "").replace(r"\s*(?:", r"\s*(?:\bSTART\s+WITH\b|\bCONNECT\s+BY\b|", 1)
AGGREGATE_REGEX = r"(?i)\b(?:COUNT|SUM|AVG|MIN|MAX)\((_*)\)"

# Words that can't be an implicit alias (e.g. 'CASE ... END'), nor be followed by one (e.g. 'NOT active')
NON_ALIAS_REGEX = r"(?i)\A(?:END|NULL|TRUE|FALSE|UNKNOWN|PRECISION|VARYING|ZONE)\Z"
NON_ALIAS_PREFIX_REGEX = r"(?i)(?:\A|\W)(?:AND|OR|XOR|NOT|IS|I?LIKE|RLIKE|REGEXP|IN|BETWEEN|ESCAPE|DIV|MOD|COLLATE|BINARY|INTERVAL(?:\s+\S+)?|CASE|WHEN|THEN|ELSE|PRIOR|CONNECT_BY_ROOT|OVER|ALL|ANY|SOME)\Z"

# Names that can't be (safely) referenced from the outer query (i.e. pseudo-columns, functions without parentheses and reserved words)
UNSAFE_NAME_REGEX = r"(?i)\A(?:ROWNUM|ROWID|_ROWID_|OID|CTID|LEVEL|USER|UID|SYSDATE|SYSTIMESTAMP|CURRENT_\w+|SESSION_USER|SYSTEM_USER|LOCALTIME\w*|NULL|TRUE|FALSE|DEFAULT|ORDER|GROUP|KEY|KEYS|INDEX|DESC|ASC|RANK|ROW|ROWS|ROW_NUMBER|TABLE|COLUMN|CHECK|PRIMARY|UNIQUE|END|TO|IN|IS|AS|BY|ON|OR|IF|LIMIT|OFFSET|SET|VALUES|SIZE|MODE|DATE|NUMBER|COMMENT|ACCESS|SESSION|START|RANGE|INTERVAL|FUNCTION|SYSTEM|WINDOW|LEAD|LAG|FIRST_VALUE|LAST_VALUE|FILE|SHARE|OPTION|AUDIT|ONLINE|OFFLINE|RESOURCE|PUBLIC|LONG|RAW|CONDITION|SIGNAL|TRIGGER|USAGE|READ|WRITE|LINEAR|SCHEMA|DATABASE|DATABASES|PERCENT|PLAN|RULE|SAVE|BACKUP)\Z"

# "Unlimited" LIMIT/TOP, needed for keeping (or simply allowing) the ORDER BY clause inside of a derived table
MAX_LIMIT = 9223372036854775807
MAX_TOP = 2147483647

# DBMSes (other than the major ones) where the forging is known to work, along with a clause needed for keeping the ORDER BY inside of a derived table
DERIVED_ORDER_SUFFIX = {
    DBMS.H2: " LIMIT %d" % MAX_LIMIT,
    DBMS.HSQLDB: " LIMIT %d" % MAX_TOP,
    DBMS.DERBY: " FETCH FIRST %d ROWS ONLY" % MAX_TOP,
    DBMS.DB2: " FETCH FIRST %d ROWS ONLY" % MAX_TOP,
    DBMS.MONETDB: " LIMIT %d" % MAX_TOP,
    DBMS.CRATEDB: " LIMIT 1000000",     # Note: memory for the whole number of rows is being reserved in advance (i.e. fails in case of higher values)
    DBMS.CLICKHOUSE: " LIMIT %d" % MAX_LIMIT,
    DBMS.PRESTO: " LIMIT %d" % MAX_TOP,
    DBMS.FIREBIRD: " ROWS %d" % MAX_TOP,
    DBMS.CACHE: "",     # Note: 'TOP ALL' is being used
    DBMS.INFORMIX: "",
    DBMS.HANA: " LIMIT %d" % MAX_TOP,
}

def _splitAlias(field):
    """
    Returns (expression, alias) parts of a query field

    >>> _splitAlias("COUNT(*) AS total")
    ('COUNT(*)', 'total')
    >>> _splitAlias("a.name owner")
    ('a.name', 'owner')
    >>> _splitAlias("CASE WHEN a>b THEN a ELSE b END")
    ('CASE WHEN a>b THEN a ELSE b END', None)
    >>> _splitAlias("CAST(a AS CHAR)")
    ('CAST(a AS CHAR)', None)
    """

    outer = maskNested(field)

    match = re.search(r"(?i)\s+AS\s+(%s|'_*')\Z" % IDENTIFIER, outer) or re.search(r"\s*(?<=[\w)\]\"'`])\s*(?<!\w)(%s)\Z" % IDENTIFIER, outer)
    if match and (match.group(0).strip()[:3].upper() == "AS " or not (re.search(NON_ALIAS_REGEX, match.group(1)) or re.search(NON_ALIAS_PREFIX_REGEX, outer[:match.start()]) or match.group(1).startswith('[') and match.group(0) == match.group(1))):
        return field[:match.start()], field[match.start(1):]

    if Backend.isDbms(DBMS.MSSQL):      # e.g. 'SELECT total=COUNT(*)'
        match = re.search(r"\A(%s)\s*=\s*" % IDENTIFIER, outer)
        if match:
            return field[match.end():], field[match.start(1):match.end(1)]

    return field, None

def _expandAsterisk(field, tail, positional=False):
    """
    Returns columns represented by an asterisk (e.g. '*' or 'u.*'), based on the rest of the query (e.g.
    ' FROM users u JOIN (SELECT ...) r ON ...'), along with the (adjusted) rest of the query
    """

    columns = []
    outer = maskNested(tail)
    outer = outer[:re.search(AFTER_FROM_REGEX, outer).start()]
    prefix = field[:-1].strip().rstrip('.').lower()
    shift = 0

    if re.search(r"(?i)\b(?:LATERAL|APPLY)\b", outer):
        return None, tail

    regex = r"(?i)(?:\bFROM|\bJOIN|,)\s*(?P<table>\(_*\)|%s(?:\.+%s)*(?P<call>\s*\()?)(?:\s*(?:\bAS\s+)?(?<!\w)(?P<alias>(?!(?:ON|USING|JOIN|NATURAL|INNER|LEFT|RIGHT|FULL|CROSS)\b)%s))?" % ((IDENTIFIER,) * 3)

    matches = list(re.finditer(regex, outer))
    tables = []

    if len(matches) == 1 and not prefix and re.search(r"\A\w", matches[0].group("table")) and not matches[0].group("call"):
        query = expandAsteriskForColumns("SELECT *%s" % tail)
        if query.startswith("SELECT *"):
            return None, tail

        match = re.search(r"(?i)\sFROM\s", maskNested(query))
        if not match:
            return None, tail

        return splitFields(query[len("SELECT "):match.start()]), query[match.start():]

    for match in matches:
        start, end = match.start("table") + shift, match.end("table") + shift
        table = tail[start:end]
        alias = tail[match.start("alias") + shift:match.end("alias") + shift]
        name = alias or ("" if table.startswith('(') else table)

        if prefix and prefix not in (name.lower(), name.split('.')[-1].lower()):
            continue

        if match.group("call"):
            return None, tail
        elif table.startswith('('):
            query, fields = _nameFields(table[1:-1].strip(), positional=positional)
            names = [_[1] for _ in fields or ()]
            tail = "%s(%s)%s" % (tail[:start], query, tail[end:])
            shift += len(query) + 2 - len(table)
        else:
            query = expandAsteriskForColumns("SELECT * FROM %s" % table)
            names = splitFields(query[len("SELECT "):query.index(" FROM ")]) if not query.startswith("SELECT *") else None

        if not names:
            return None, tail

        tables.extend((name, _, re.sub(r"\W", "", _).lower()) for _ in names)

    # Note: columns used for joining are common to both tables (i.e. those can't even be qualified on some DBMSes)
    shared = set()
    if not prefix:
        for match in re.finditer(r"(?i)\bUSING\s*\((_*)\)", outer):
            shared.update(re.sub(r"\W", "", _).lower() for _ in tail[match.start(1) + shift:match.end(1) + shift].split(','))
        if re.search(r"(?i)\bNATURAL\b", outer):
            keys = [_[2] for _ in tables]
            shared.update(_ for _ in keys if keys.count(_) > 1)

    for name, column, key in tables:
        if key not in shared:
            columns.append("%s.%s" % (name, column) if name else column)
        elif column not in columns:
            columns.append(column)

    return columns, tail

def _isPositional(tail):
    """
    Checks if columns are being referenced by their position in the given part of a query after the fields (i.e. combined queries and ORDER BY 1)

    >>> _isPositional(" FROM a ORDER BY b,2 DESC LIMIT 1")
    True
    >>> _isPositional(" FROM a ORDER BY b LIMIT 1")
    False
    """

    outer = maskNested(tail)
    match = re.search(r"(?i)\sORDER\s+BY\s(.+)", outer)
    return re.search(COMBINE_REGEX, outer) is not None or match is not None and any(re.search(r"\A\s*\d+(?:\s|\Z)", _) for _ in match.group(1).split(','))

def _nameFields(query, combined=False, positional=False):
    """
    Returns query having all of its output columns uniquely named, along with the list of (expression, name)
    values (or None if that's not possible)
    """

    if query.startswith('('):       # e.g. '(SELECT ...) UNION (SELECT ...)'
        end = maskNested(query).find(')')
        inner, fields = _nameFields(query[1:end].strip(), combined=True)
        return "(%s%s" % (inner, query[end:]), fields

    outer = maskNested(query)
    match = re.search(SELECT_REGEX, outer)
    if not match:
        return query, None

    start = match.end()
    end = start + re.search(CLAUSE_REGEX, outer[start:]).start()
    tail = query[end:]
    fields = []
    asterisks = {}
    positional = positional or combined or _isPositional(tail)

    for field in splitFields(query[start:end]):
        if re.search(ASTERISK_REGEX, field.strip()):
            columns, tail = _expandAsterisk(field.strip(), tail, positional)
            if not columns:
                return query, None
            asterisks.update((len(fields) + i, field.strip() if i == 0 else None) for i in xrange(len(columns)))
            fields.extend(columns)
        else:
            fields.append(field.strip())

    # Note: names of columns are being retrieved in a different order than the one of an asterisk, hence it has to be left as is
    if asterisks and positional:
        columns = [fields[i].split('.')[-1] for i in asterisks]
        rename = any(not re.search(r"\A[A-Za-z_]\w*\Z", _) or re.search(UNSAFE_NAME_REGEX, _) for _ in columns)
        outer = maskNested(tail)

        if len(set(_.split('.')[-1].lower() for _ in fields)) != len(fields) or rename and (combined or Backend.isDbms(DBMS.ORACLE) and '*' in asterisks.values()):
            singleTimeWarnMessage("order of columns represented by '*' is not known. You are advised to provide their names")
            asterisks = {}
        elif rename and re.search(COMBINE_REGEX, outer) and len(columns) == len(fields):
            inner, order = "%s%s" % (query[:end], tail), ""
            match, limit = re.search(r"(?i)\sORDER\s+BY\s", outer), re.search(LIMIT_REGEX, outer)
            if match:
                order = tail[match.start():limit.start() if limit else len(tail)]
                if _isPositional(order):
                    singleTimeWarnMessage("rows are not going to be ordered as requested. You are advised to provide the names of columns")
                    order = ""
                if not limit:
                    inner = "%s%s" % (query[:end], tail[:match.start()])
            return _nameFields("SELECT %s FROM (%s) y%s" % (','.join(columns), inner, order))
    else:
        asterisks = {}

    parts, extra, retVal, names = [], [], [], []

    for index, field in enumerate(fields):
        unique = None
        expression, alias = _splitAlias(field)
        name = alias

        if not alias and re.search(r"\A(?:%s\.)*%s\Z" % (IDENTIFIER, IDENTIFIER), maskNested(field)):
            name = field.split('.')[-1]

        # Note: engine replaces the (first occurrence of) field's name, hence it must not be a part of the word SELECT
        if name and re.search(r"\A[A-Za-z_]\w*\Z", name) and name in "SELECT":
            name = name.lower()

        if not name or not re.search(r"\A[A-Za-z_]\w*\Z", name) or re.search(UNSAFE_NAME_REGEX, name) or name.lower() in names:
            unique = "c%d" % (len(names) + 1)
            while re.search(r"(?i)\b%s\b" % unique, query):
                unique = "c%s" % unique

            if alias and alias.lower() not in names:
                match = re.search(r"(?i)\b(?:GROUP\s+BY|HAVING|ORDER\s+BY)\b", maskNested(tail))
                if match:
                    tail = tail[:match.start()] + re.sub(r"(?i)(?<![\w.])%s(?!\w)" % re.escape(alias), unique, tail[match.start():])

            name, field = unique, "%s AS %s" % (expression, unique)
        elif not alias and '.' in field and Backend.isDbms(DBMS.CLICKHOUSE):    # Note: otherwise, name of the column outside of a derived table depends on the query itself
            field = "%s AS %s" % (field, name)

        names.append(name.lower())
        if index in asterisks:
            parts.append(asterisks[index])
            if name == unique:
                extra.append(field)
        else:
            parts.append(field)
        retVal.append((expression, name))

    return "%s%s%s" % (query[:start], ','.join(_ for _ in parts + extra if _), tail), retVal

def splitStatements(query):
    """
    Returns list of (semicolon separated) statements

    >>> splitStatements("SELECT 'a;b'; SELECT 1 -- foo; bar")
    ["SELECT 'a;b'", 'SELECT 1']
    """

    if ';' in query.strip("; "):    # Note: comments can contain ';' too
        return [_.strip() for _ in splitFields(cleanStatement(query), delimiter=';') if _.strip()]
    else:
        return [_ for _ in (query.strip("; "),) if _]

def qualifyTables(query):
    """
    Qualifies table names which come without a database, provided that those exist in the one chosen by the option '-D' (i.e. as after the
    statement USE), along with adding of the missing schema in case of Microsoft SQL Server (e.g. testdb.users -> testdb.dbo.users)
    """

    found = {}
    database = conf.db if conf.db and ',' not in conf.db and conf.db != CURRENT_DB else None
    mssql = Backend.getIdentifiedDbms() in (DBMS.MSSQL, DBMS.SYBASE)
    identifier = r"[A-Za-z_][\w$]*|\"(?:[^\"]|\"\")+\"|`(?:[^`]|``)+`|\[(?:[^\]]|\]\])+\]"

    if not database and not mssql:
        return query

    def check(expression):
        if expression not in found:
            found[expression] = inject.checkBooleanExpression(expression)
        return found[expression]

    def qualify(match):
        retVal = match.group(0)
        prefix, table, child = match.group(1), match.group(2), match.group(3)

        if not prefix or prefix.startswith(',') and not _isTableList(query[:match.start()]):
            pass
        elif child:
            name = re.sub(r"\A\W|\W\Z", "", table)
            if Backend.isDbms(DBMS.MSSQL) and name.lower() not in (DEFAULT_MSSQL_SCHEMA, "sys", "information_schema") and check("DB_ID('%s') IS NOT NULL" % name.replace("'", "''")):     # Note: otherwise, that's a schema (e.g. sales.staff)
                retVal = "%s%s.%s.%s" % (prefix, table, DEFAULT_MSSQL_SCHEMA, child)
        elif database and not re.search(r"(?i)(?:\A\s*WITH|\bRECURSIVE|,)\s*%s\s*(?:\([^()]*\)\s*)?AS\s*\(" % re.escape(table), query):      # Note: common table expression
            name = "%s.%s%s" % (database, "%s." % DEFAULT_MSSQL_SCHEMA if mssql else "", table)
            if check(BRUTE_TABLE_EXISTS_TEMPLATE % (1, name)):
                retVal = "%s%s" % (prefix, name)

        return retVal

    # Note: function calls are not going to be found
    return re.sub(r"(?i)'(?:[^']|'')*'|(\b(?:FROM|JOIN)\b\s*|,\s*)(%s)(?:\.(%s))?(?![\w$.])" % (identifier, identifier), qualify, query)

def _isTableList(prefix):
    """
    Checks if a comma after the given part of a query separates the tables (e.g. ',a' inside of a 'SELECT b,a FROM a' is a column)

    >>> _isTableList("SELECT b FROM a")
    True
    >>> _isTableList("SELECT b")
    False
    """

    while re.search(r"\([^()]*\)", prefix):
        prefix = re.sub(r"\([^()]*\)", "", prefix)

    return [_.upper() for _ in re.findall(r"(?i)\b(?:SELECT|FROM|WHERE|BY|HAVING)\b", prefix)][-1:] == ["FROM"]

def _separateKeywords(query):
    """
    Puts spaces between the clauses and everything glued to them, as (textual) processing of queries depends on it

    >>> _separateKeywords("select*from users")
    'select * from users'
    >>> _separateKeywords("select count(*)from`users`where(id=1)")
    'select count(*) from `users` where (id=1)'
    """

    keywords = r"FROM|WHERE|GROUP\s+BY|HAVING|ORDER\s+BY|LIMIT|OFFSET|FETCH|UNION|INTERSECT|EXCEPT|MINUS"
    positions = [_.end() for _ in re.finditer(r"(?i)[*)\]\"'`](?=(?:%s)\b)|(?<![\w.@#$])(?:SELECT|%s)(?=[*(\"'`\[])" % (keywords, keywords), maskNested(query))]

    for position in reversed(positions):
        query = "%s %s" % (query[:position], query[position:])

    return query

def _encodeIdentificators(query):
    """
    Hides special characters of quoted identificators (e.g. `it's` or [a, b]), as they can't be distinguished from the SQL syntax otherwise
    Note: they are being restored right before the sending of payload
    """

    quoted = r"`(?:[^`]|``)*`"

    if not Backend.isDbms(DBMS.MYSQL):      # Note: string there
        quoted += r"|\"(?:[^\"]|\"\")*\""

    if Backend.getIdentifiedDbms() in (DBMS.MSSQL, DBMS.SYBASE, DBMS.SQLITE, DBMS.ACCESS):
        quoted += r"|\[(?:[^\]]|\]\])*\]"
    else:       # e.g. 'SELECT ARRAY[1,2]'
        query = re.sub(r"'(?:[^']|'')*'|\[(?:'(?:[^']|'')*'|[^\[\]'])*\]", lambda match: match.group(0).replace(',', encodeIdentificator(',', None)) if match.group(0)[0] == '[' else match.group(0), query)

    return re.sub(r"(?s)'(?:[^']|'')*'|(%s)" % quoted, lambda match: "%s%s%s" % (match.group(1)[0], encodeIdentificator(match.group(1)[1:-1], None), match.group(1)[-1]) if match.group(1) else match.group(0), query)

def _inlineTables(query):
    """
    Replaces common table expressions with derived tables (e.g. Microsoft SQL Server doesn't allow WITH
    inside of a subquery)

    >>> _inlineTables("WITH a AS (SELECT 1 AS b) SELECT b FROM a")
    'SELECT b FROM (SELECT 1 AS b) a'
    """

    match = re.search(r"(?i)\bSELECT\b", maskNested(query))
    if not match:
        return query

    tables = []

    def inline(value):
        for name, columns, body in reversed(tables):
            regex = r"(?i)('(?:''|[^'])*')|(\b(?:FROM|JOIN)\s+|,\s*)%s(?![\w.(])(\s+(?:AS\s+)?(?!(?:FROM|ON|WHERE|JOIN|INNER|LEFT|RIGHT|FULL|CROSS|GROUP|ORDER|HAVING|UNION|EXCEPT|INTERSECT|OPTION)\b)\w+)?(?=\s|\)|,|\Z)" % re.escape(name)
            value = re.sub(regex, lambda _: _.group(1) or (_.group(0) if _.group(2).startswith(',') and not _isTableList(value[:_.start()]) else "%s(%s)%s%s" % (_.group(2), body, _.group(3) or " %s" % name, columns)), value)
        return value

    for definition in splitFields(query[len("WITH "):match.start()]):
        _ = re.search(r"(?i)\A\s*(%s)\s*(\(_*\))?\s*AS\s*\((_*)\)\s*\Z" % IDENTIFIER, maskNested(definition))
        if not _:
            return query

        name, columns, body = (definition[max(0, _.start(i)):max(0, _.end(i))] for i in xrange(1, 4))
        if re.search(r"(?i)\b(?:FROM|JOIN)\s+%s(?!\w)" % re.escape(name), body):    # recursive ones can't be inlined
            return query

        tables.append((name, columns, inline(body)))

    return inline(query[match.start():])

def _isSingleRow(expression, outer):
    """
    Checks if a query with a given (only) field is known to result with a single row
    """

    if re.search(r"(?i)\A(?:WITH\b|\()|\b(?:GROUP\s+BY|HAVING|OVER|TOP|START\s+WITH|CONNECT\s+BY)\b|%s" % COMBINE_REGEX[4:], outer) or re.search(LIMIT_REGEX, outer):
        return False

    dummy = FROM_DUMMY_TABLE.get(Backend.getIdentifiedDbms())
    if not re.search(r"(?i)\bFROM\b", outer) or dummy and outer.upper().endswith(dummy):
        return not (Backend.isDbms(DBMS.PGSQL) and re.search(r"\w\(", expression))      # e.g. 'SELECT pg_ls_dir('/')'

    match = re.search(AGGREGATE_REGEX, maskNested(expression))
    return match is not None and len(splitFields(expression[match.start(1):match.end(1)])) == 1

def _castNumeric(query, names):
    """
    Casts numeric columns of a derived table (Note: Apache Derby refuses CAST(<numeric> AS VARCHAR), used by engine for all fields)
    """

    fields = []
    for name in names:
        if inject.checkBooleanExpression("(SELECT COUNT(VARCHAR(%s)) FROM (%s) x)>=0" % (name, query)):
            fields.append(name)
        else:
            fields.append("CAST(%s AS CHAR(254)) AS %s" % (name, name))

    return query if fields == names else "SELECT %s FROM (%s) y" % (','.join(fields), query)

def forgeUserQuery(query, stable=True):
    """
    Forges an arbitrary (user provided) row-returning query into the form that all of the techniques can
    deal with (i.e. 'SELECT <names> FROM (<query>) x'). Otherwise, as they are based on textual replacements
    inside of the query, things like aliases, DISTINCT, GROUP BY, ORDER BY, UNION, WITH, etc. would either
    fail or (even worse) silently result with a wrong output

    @param stable: enforce the total ordering of rows in cases when their fields are retrieved separately
    """

    dbms = Backend.getIdentifiedDbms()
    query = cleanStatement(query)

    query = _separateKeywords(query)
    query = _encodeIdentificators(query)

    while query.startswith('(') and maskNested(query).find(')') == len(query) - 1:
        query = query[1:-1].strip()

    if dbms not in (DBMS.MYSQL, DBMS.PGSQL, DBMS.MSSQL, DBMS.ORACLE, DBMS.SQLITE, DBMS.SYBASE) and dbms not in DERIVED_ORDER_SUFFIX or not re.search(r"(?i)\A\(*\s*(?:SELECT|WITH)\b", query):
        outer = maskNested(query)
        match = re.search(r"(?i)\ASELECT\s+((?:MIN|MAX)\(_*\))\s+FROM\b", outer)

        # Note: otherwise, engine casts the argument of MIN()/MAX() to string (e.g. '9' being bigger than '21')
        if match and _isSingleRow(query[match.start(1):match.end(1)], outer):
            return "(%s)" % query

        return query

    # Note: strings are being escaped (e.g. CHR(...)||CHR(...)), while typed literals can't be used that way
    if Backend.isDbms(DBMS.PGSQL):
        query = re.sub(r"(?i)\b(DATE|TIME|TIMESTAMP|TIMESTAMPTZ|INTERVAL)\s*('[^']+')(?!\s*(?:YEAR|MONTH|DAY|HOUR|MINUTE|SECOND)\b)", r"CAST(\g<2> AS \g<1>)", query)
    elif Backend.isDbms(DBMS.ORACLE):
        query = re.sub(r"(?i)\bDATE\s*('[\d-]+')", r"TO_DATE(\g<1>,'YYYY-MM-DD')", query)
        query = re.sub(r"(?i)\bTIMESTAMP\s*('[\d:. -]+')", r"TO_TIMESTAMP(\g<1>,'YYYY-MM-DD HH24:MI:SS.FF')", query)

    if Backend.isDbms(DBMS.MSSQL):      # e.g. 'SELECT * FROM users(NOLOCK)'
        query = re.sub(r"(?i)\s*(?:\bWITH\s*)?\(\s*(NOLOCK|READUNCOMMITTED|READPAST|UPDLOCK|HOLDLOCK|ROWLOCK|TABLOCK)\s*\)", r" WITH (\g<1>)", query)

    # Note: result is a single value, while the clause itself is allowed only at the end of a whole (sub)query
    if Backend.isDbms(DBMS.MSSQL) and re.search(r"(?i)\sFOR\s+(?:XML|JSON)\s", maskNested(query)):
        return "(%s)" % query

    if re.search(r"(?i)\AWITH\b", query) and (Backend.isDbms(DBMS.MSSQL) or re.search(r"(?i)\bSELECT\s+(?:[^()]+,\s*)?(?:\w+\.)?\*", maskNested(query))):     # Note: columns of (e.g.) 'WITH t AS (SELECT id FROM users) SELECT * FROM t' are known only that way
        query = _inlineTables(query)

    if dbms in FROM_DUMMY_TABLE and re.search(r"(?i)\ASELECT\b", query) and not re.search(r"(?i)\bFROM\b|%s" % COMBINE_REGEX[4:], maskNested(query)):
        query += FROM_DUMMY_TABLE[dbms]

    if Backend.isDbms(DBMS.INFORMIX):   # Note: allowed only at the beginning in case of a derived table (e.g. 'SELECT FIRST 5 ...')
        query = re.sub(r"(?is)\A(SELECT)(\s.+)\s+LIMIT\s+(\d+)\Z", r"\g<1> FIRST \g<3>\g<2>", query)

    total, offset = None, 0
    if Backend.isDbms(DBMS.CACHE):      # Note: LIMIT can't be used along with ORDER BY inside of a derived table (i.e. 'TOP' is being used)
        match = re.search(r"(?i)\sLIMIT\s+(?:(\d+)\s*,\s*)?(\d+)(?:\s+OFFSET\s+(\d+))?\Z", maskNested(query))
        if match:
            offset = int(match.group(1) or match.group(3) or 0)
            total = offset + int(match.group(2))
            query = query[:match.start()]

    forged, fields = _nameFields(query)
    if not fields:
        if Backend.isDbms(DBMS.PGSQL):      # Note: usage of a whole-row reference (e.g. for 'SELECT * FROM func()')
            return "SELECT c1 FROM (SELECT CAST(x AS TEXT) AS c1 FROM (%s) x) x" % query
        return query

    outer = maskNested(forged)
    names = [name for _, name in fields]
    combined = re.search(COMBINE_REGEX, outer) is not None
    top = re.search(SELECT_REGEX, outer).group("top") if not outer.startswith('(') else None
    limit = re.search(LIMIT_REGEX, outer) if not Backend.isDbms(DBMS.INFORMIX) else None
    ordered = re.search(r"(?i)\sORDER\s+BY\s", outer)
    match = re.search(SELECT_REGEX, outer)
    positional = match is not None and any(re.search(ASTERISK_REGEX, _.strip()) for _ in outer[match.end():match.end() + re.search(CLAUSE_REGEX, outer[match.end():]).start()].split(','))     # Note: asterisk left as is (cf. _nameFields())
    separated = len(fields) > 1 and not isTechniqueAvailable(PAYLOAD.TECHNIQUE.UNION)

    if _isSingleRow(fields[0][0], outer) and len(fields) == 1 and not Backend.isDbms(DBMS.INFORMIX):    # Note: only a whole query can be used as a derived table there
        start = re.search(SELECT_REGEX, outer).end()
        end = start + re.search(CLAUSE_REGEX, outer[start:]).start()
        if Backend.isDbms(DBMS.DERBY):
            forged = "%s%s AS c1%s" % (forged[:start], fields[0][0], forged[end:ordered.start() if ordered else len(forged)])
            return "(SELECT c1 FROM (%s) x)" % _castNumeric(forged, ["c1"])
        return "(%s%s%s)" % (forged[:start], fields[0][0], forged[end:ordered.start() if ordered else len(forged)])

    # Note: PostgreSQL uses different plans (i.e. orders of rows) for such queries depending on the value of OFFSET (e.g. 'SELECT id FROM a WHERE id NOT IN (SELECT id FROM b)')
    unstable = Backend.isDbms(DBMS.PGSQL) and re.search(r"(?i)\(\s*SELECT\b|\bJOIN\b|\bFROM\s+[^()']+,", re.sub(r"'(?:[^']|'')*'", "''", query)) is not None

    # Note: plain column(s) of a plain table (i.e. nothing to be forged)
    if not separated and not (stable and unstable) and not any((combined, top, limit, total, ordered, Backend.isDbms(DBMS.DERBY))) and re.search(r"(?i)\ASELECT (?!ALL\b|DISTINCT\b)", outer) and not re.search(r"(?i)\b(?:GROUP\s+BY|HAVING|CONNECT\s+BY)\b", outer):
        if all(re.search(r"\A\w+\Z" if Backend.isDbms(DBMS.ORACLE) else r"\A[\w.]+\Z", expression) and name == expression.split('.')[-1] for expression, name in fields) and forged == query.replace(", ", ','):
            return query

    # Note: neither ORDER BY is allowed inside of a derived table, nor TOP inside of a subquery (i.e. engine takes care of them)
    if Backend.isDbms(DBMS.SYBASE):
        keys, hidden = [], []
        if ordered:
            for key in splitFields(forged[ordered.end():]):
                match = re.search(r"(?is)\A(.+?)(\s+(?:ASC|DESC))?\Z", key.strip())
                key = match.group(1)
                name = names[int(key) - 1] if key.isdigit() and 0 < int(key) <= len(names) else ([name for expression, name in fields if key.lower() in (expression.lower(), name.lower())] or [None])[0]
                if not name:
                    name = "o%d" % (len(hidden) + 1)
                    hidden.append(",%s AS %s" % (key, name))
                keys.append("%s%s" % (name, match.group(2) or ""))
            forged = forged[:ordered.start()]

        if top:
            match = re.search(SELECT_REGEX, outer)
            forged = forged[:match.start("top")] + forged[match.end("top"):]

        if hidden:
            index = re.search(r"(?i)\sFROM\s", maskNested(forged)).start()
            forged = "%s%s%s" % (forged[:index], "".join(hidden), forged[index:])

        return "SELECT %s%s FROM (%s) x%s" % ("%s " % top.strip() if top else "", ','.join(names), forged, " ORDER BY %s" % ','.join(keys) if keys else "")

    # Fields of the same row are being retrieved with separate queries, while (e.g.) usage of a different index
    # changes the order of rows, thus silently mixing the data of different ones
    # Note: MySQL materializes such derived table, hence only the ambiguous ORDER BY has to be dealt with
    # Note: TiDB returns results of DISTINCT, GROUP BY and UNION in a random order, hence, even a single field (retrieved character by character) has to be ordered
    # Note: PostgreSQL can switch to a different plan (e.g. hashing instead of sorting) for the bigger OFFSET
    parallel = (Backend.isFork(FORK.TIDB) or Backend.isDbms(DBMS.PGSQL) or dbms in DERIVED_ORDER_SUFFIX) and not isTechniqueAvailable(PAYLOAD.TECHNIQUE.UNION) and (separated or combined or unstable or re.search(r"(?i)\A\(*SELECT\s+DISTINCT\b|\bGROUP\s+BY\b", outer) is not None)
    if stable and (separated or parallel) and (ordered or parallel or dbms != DBMS.MYSQL) and not re.search(r"(?i)\bWITH\s+TIES\b", outer):
        end = limit.start() if limit else len(forged)
        used = [re.sub(r"(?i)\s+(ASC|DESC)\b.*", "", _).strip().lower() for _ in splitFields(forged[ordered.end():end])] if ordered else []
        if positional and not all(_.isdigit() for _ in used):   # Note: position of the named one is not known
            ties = [_ for _ in names if _.lower() not in used]
        else:
            ties = [str(i + 1) for i in xrange(len(fields)) if str(i + 1) not in used and (positional or not any(_.lower() in used for _ in fields[i]))]
        if ties:
            forged = "%s%s%s%s" % (forged[:end], ',' if ordered else " ORDER BY ", ','.join(ties), forged[end:])
            ordered = re.search(r"(?i)\sORDER\s+BY\s", maskNested(forged))

    # Note: MonetDB refuses (i.e. 'mergejoin: more than one match') to order a derived table by a column which is not a part of it
    if Backend.isDbms(DBMS.MONETDB) and ordered and not combined:
        limit = re.search(LIMIT_REGEX, maskNested(forged))
        keys = [re.sub(r"(?i)\s+(ASC|DESC)\b.*", "", _).strip() for _ in splitFields(forged[ordered.end():limit.start() if limit else len(forged)])]
        hidden = [_ for _ in keys if not _.isdigit() and not any(_.lower() in (expression.lower(), name.lower()) for expression, name in fields)]
        index = re.search(r"(?i)\sFROM\s", maskNested(forged)).start()
        forged = "%s%s%s" % (forged[:index], "".join(",%s AS o%d" % (hidden[i], i + 1) for i in xrange(len(hidden))), forged[index:])

    if Backend.isDbms(DBMS.MSSQL):
        if ordered and not top and not limit:
            if combined:
                index = re.search(r"(?i)\sORDER\s+BY\s", maskNested(forged)).start()
                forged = "SELECT TOP %d %s FROM (%s) x%s" % (MAX_TOP, '*' if positional else ','.join(names), forged[:index], forged[index:])
            else:
                index = re.search(SELECT_REGEX, maskNested(forged)).end()
                forged = "%s TOP %d %s" % (forged[:index].rstrip(), MAX_TOP, forged[index:])
    elif dbms in (DBMS.MYSQL, DBMS.SQLITE) and not limit and (ordered or separated or parallel):
        forged = "%s LIMIT %d" % (forged, MAX_LIMIT)
    elif Backend.isDbms(DBMS.CACHE) and (ordered or total) and not top:
        index = ordered.start() if ordered else len(forged)
        forged = "SELECT TOP %s %s FROM (%s) x%s" % (total or "ALL", '*' if positional else ','.join(names), forged[:index], forged[index:]) if combined else re.sub(r"(?i)\ASELECT((?:\s+DISTINCT\b)?)", r"SELECT\g<1> TOP %s" % (total or "ALL"), forged)
    elif dbms in DERIVED_ORDER_SUFFIX and ordered and not limit and not top:
        forged += DERIVED_ORDER_SUFFIX[dbms]
    elif Backend.isFork(FORK.OPENGAUSS) and ordered and not limit:
        forged += " OFFSET 0"   # Note: ORDER BY is being removed from the derived table otherwise

    if Backend.isDbms(DBMS.DERBY):
        forged = _castNumeric(forged, names)

    if offset:
        return "SELECT %s FROM (%s) x WHERE %%VID>%d" % (','.join(names), forged, offset)

    # Note: otherwise, the engine would order rows by itself
    return "SELECT %s FROM (%s) x%s" % (','.join(names), forged, " ORDER BY (SELECT NULL)" if (ordered or separated) and Backend.isDbms(DBMS.MSSQL) else "")

def pivotUserQuery(query):
    """
    Returns rows of a (user provided) query by using the pivoting (or None if not applicable). It's needed in case
    of blind techniques on SAP MaxDB, where LIMIT is not allowed inside of a subquery
    """

    forged, fields = _nameFields(query)
    outer = maskNested(forged)
    dummy = FROM_DUMMY_TABLE.get(Backend.getIdentifiedDbms())

    if not fields or len(fields) == 1 and _isSingleRow(fields[0][0], outer) or not re.search(r"(?i)\sFROM\s", outer) or outer.upper().endswith(dummy):
        return None

    start, stop = 0, None
    limit = re.search(r"(?i)\sLIMIT\s+(?:(\d+)\s*,\s*)?(\d+)\s*\Z", outer)
    if limit:
        start = int(limit.group(1) or 0)
        stop = start + int(limit.group(2))
        forged = forged[:limit.start()]

    if stripOrderBy(forged) != forged:
        singleTimeWarnMessage("ORDER BY is not supported in provided SQL query (i.e. rows are going to be ordered by values of a pivot column)")
        forged = stripOrderBy(forged)

    columns = ["%s.%s" % (kb.aliasName, name) for _, name in fields]
    result = pivotDumpTable("(%s) AS %s" % (forged, kb.aliasName), columns, blind=True)

    return [list(_) for _ in _zip(*(result[0][column] for column in columns))][start:stop] if result else None
