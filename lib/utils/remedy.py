#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import re

from lib.core.common import urldecode
from lib.core.convert import getUnicode
from lib.core.enums import DBMS

# Queries returning the very statement they are a part of (i.e. the vulnerable one, along with everything around the injected value)
STATEMENT_QUERIES = {
    DBMS.MYSQL: "SELECT INFO FROM INFORMATION_SCHEMA.PROCESSLIST WHERE ID=CONNECTION_ID()",
    DBMS.PGSQL: "SELECT CURRENT_QUERY()",
    DBMS.MSSQL: "SELECT TEXT FROM SYS.DM_EXEC_REQUESTS CROSS APPLY SYS.DM_EXEC_SQL_TEXT(SQL_HANDLE) WHERE SESSION_ID=@@SPID",
    DBMS.H2: "SELECT EXECUTING_STATEMENT FROM INFORMATION_SCHEMA.SESSIONS WHERE SESSION_ID=SESSION_ID()",
    DBMS.CLICKHOUSE: "SELECT query FROM system.processes WHERE query_id=queryID()",
    DBMS.FIREBIRD: "SELECT MON$SQL_TEXT FROM MON$STATEMENTS WHERE MON$ATTACHMENT_ID=CURRENT_CONNECTION AND MON$STATE=1",
}

# Marks of the platform (Note: inside of the used technologies, URL and names of cookies)
LANGUAGE_REGEXES = (
    ("WordPress", r"wordpress|/wp-(content|admin|json|includes)|wordpress_"),
    ("PHP", r"\bphp\b|\.php\d?\b|phpsessid|laravel|ci_session"),
    ("C#", r"asp\.net|\biis\b|\.as[phm]x?\b|asp\.net_sessionid|\.aspnet"),
    ("Java", r"\b(jsp|java|servlet|tomcat|jetty|jboss|wildfly|weblogic|websphere|glassfish|spring)\b|\.jspx?\b|\.(do|action)\b|jsessionid"),
    ("Python", r"\b(python|werkzeug|gunicorn|uvicorn|django|flask|wsgiserver)\b|\.py\b|csrftoken"),
    ("Node.js", r"\b(express|node\.?js|next\.js|koa)\b|connect\.sid"),
    ("Ruby", r"\b(ruby|rails|puma|passenger|webrick|rack)\b|\.rb\b|_session_id"),
    ("Perl", r"\b(perl|mod_perl)\b|\.(pl|cgi)\b"),
)

LANGUAGES = ("PHP", "WordPress", "Java", "C#", "Python", "Node.js", "Ruby", "Go", "Perl")

# Parts of the (web) application's code that most probably have the same flaw (file masks and regular expression)
SIBLING_REGEXES = {
    "PHP": (("*.php",), r"(select|insert|update|delete|where|order by) .*(\. *\$|\$[a-z_{])"),
    "WordPress": (("*.php",), r"(select|insert|update|delete|where|order by) .*(\. *\$|\$[a-z_{])"),
    "Java": (("*.java", "*.jsp"), r"(select|insert|update|delete|where|order by) .*\" *\+"),
    "C#": (("*.cs", "*.cshtml", "*.aspx"), r"((select|insert|update|delete|where|order by) .*\" *\+|\$\".*(select|insert|update|delete) .*\{)"),
    "Python": (("*.py",), r"(select|insert|update|delete|where|order by) .*([\"'] *(\+|%|\.format)|\{)"),
    "Node.js": (("*.js", "*.ts"), r"(select|insert|update|delete|where|order by) .*([\"'] *\+|\$\{)"),
    "Ruby": (("*.rb",), r"(select|insert|update|delete|where|order).*(#\{|[\"'] *\+)"),
    "Go": (("*.go",), r"(select|insert|update|delete|where|order by) .*(\" *\+|%[svd])"),
    "Perl": (("*.pl", "*.pm", "*.cgi"), r"(select|insert|update|delete|where|order by) .*(\. *\$|\$[a-z_{])"),
}

SEARCH_NAMES = r"(?i)\A(q|s|query|search\w*|srch|keywords?|kw|term|find|filter|text|phrase|needle)\Z"
SORT_NAMES = r"(?i)\A(sort|order)[_-]?(by|col|column|field|dir)?\Z|\A(dir|direction|group_?by)\Z"
USER_NAMES = r"(?i)\A(user|username|user_?name|login|uname|usr|email|mail)\Z"
PASSWORD_NAMES = r"(?i)pass|pwd"

# Names saying nothing about the content of the page
GENERIC_NAMES = r"(?i)\A(index|default|main|home|page|view|show|list|get|post|api|rest|v\d+|search|find|details?|item|item_?id|login|signin|auth|ajax|json|data|query|process|do|test|app|www|web|public|cgi-bin|\d+|)\Z"

# Replacements of the value inside of the fixed statement
VALUE = u"?"
ALLOWED = {"name": u"<one of the allowed names>", "list": u"<only numbers>"}

def getLanguage(info, url, cookie=None):
    """
    Returns programming language of the web application (None if there is nothing to tell)

    >>> getLanguage({"TECHNOLOGY": "Apache 2.4.71, PHP 8.2.33"}, "http://www.target.com/")
    'PHP'
    >>> getLanguage({}, "http://www.target.com/", "JSESSIONID=1")
    'Java'
    >>> getLanguage({}, "http://www.target.com/?a=.php") is None
    True
    """

    names = " ".join(re.findall(r"(?:\A|;)\s*([^=;]+)=", cookie or ""))
    text = "%s %s %s" % (info.get("TECHNOLOGY") or "", re.sub(r"\A\w+://[^/]*|[?#].*", "", url or ""), names)

    return next((language for language, regex in LANGUAGE_REGEXES if re.search(regex, text, re.I)), None)

def getValue(target, injection, options):
    """
    Returns original value of the parameter

    >>> getValue({"url": "http://www.target.com/?id=1&a=b", "data": None}, {"place": "GET", "parameter": "id"}, {}) == "1"
    True
    >>> getValue({"url": "http://www.target.com/", "data": '{"id": 7}'}, {"place": "(custom) POST", "parameter": "JSON id"}, {}) == "7"
    True
    """

    place, name = injection.get("place") or "", (injection.get("parameter") or "").split(" ")[-1]
    escaped = re.escape(name)
    url, data = getUnicode(target.get("url") or ""), getUnicode(target.get("data") or "")
    headers = "%s\n" % getUnicode(options.get("headers") or "").replace("\\n", "\n")

    if place == "GET":
        text, regex = url, r"[?&]%s=([^&#]*)" % escaped
    elif place == "Cookie":
        text, regex = "%s;%s" % (getUnicode(options.get("cookie") or ""), headers), r"(?:\A|[;:\s])%s=([^;\n]*)" % escaped
    elif place.endswith("POST") or data:
        text, regex = data, r"(?s)(?:\A|&)%s=([^&]*)|\"%s\"\s*:\s*\"?([^\"},\]]*)|<%s[^>]*>([^<]*)|name=\"%s\"\r?\n(?:[^\r\n]+\r?\n)*\r?\n([^\r\n]*)" % ((escaped,) * 4)
    else:
        text, regex = headers, r"(?im)^%s:\s*(.*?)\s*$" % escaped

    match = re.search(regex, text)
    retVal = next((_ for _ in match.groups() if _ is not None), "") if match else ""

    return urldecode(retVal, convall=True).replace("*", "").strip()

def _getBoundary(mark):
    """
    Returns characters used for getting out of the original context along with the word following them

    >>> _getBoundary("') UNION ALL SELECT NULL-- abcd") == ("')", "UNION")
    True
    >>> _getBoundary("-1234 OR 1=1") == ("", "OR")
    True
    """

    match = re.search(r"\A-?[\w.]*?((?:[%'\"`)\]]\s*)*)\s*(;|,|\|\||\b[A-Za-z]{2,}\b)", mark or "")

    return (re.sub(r"\s+", "", match.group(1)), match.group(2)) if match else ("", "")

def recoverStatement(text, value, marks):
    """
    Returns parts of the original statement before and after the value of the parameter, out of the one having the payload
    of sqlmap inside (None if not recognized). In case that the ending can't be told it is None

    >>> recoverStatement("SELECT * FROM users WHERE id='a' UNION ALL SELECT 1,(SELECT 2 FROM x)-- -' LIMIT 0, 1", "a", ["' UNION ALL SELECT 1,3-- -"]) == ("SELECT * FROM users WHERE id='", "' LIMIT 0, 1")
    True
    >>> recoverStatement("SELECT * FROM users WHERE id=1 AND 7=CAST((SELECT 2) AS NUMERIC) LIMIT 1", "1", [" AND 3=CAST((SELECT 1) AS NUMERIC)"]) == ("SELECT * FROM users WHERE id=", " LIMIT 1")
    True
    >>> recoverStatement("SELECT 1", "1", [" AND 1=1"]) is None
    True
    """

    text = getUnicode(text)

    for mark in marks:
        boundary, word = _getBoundary(mark)

        if not word:
            continue

        match = re.search(r"(?s)\A(.*?[\s=,(%%'\"`<>])(?:%s|-?\d+)%s\s*%s" % (re.escape(value), r"\s*".join(re.escape(_) for _ in boundary), re.escape(word)), text)

        if match:
            # Note: numbers and strings of the payload are random
            ending = re.search(r"--\s?(?:-|[A-Za-z]{4})?\Z|#\Z", mark)
            ending = r"--\s?(?:-|[A-Za-z]{4})(?!\w)" if ending and ending.group(0) != "#" else re.sub(r"(?:\\?[A-Za-z]){4,}", r"\\w+", re.sub(r"\d+", r"\\d+", re.escape(re.sub(r"\A\w+", "", mark[-10:]))))
            found = re.search(r"(?s)\A.*%s" % ending, text[match.end():])
            retVal = (match.group(1), text[match.end() + found.end():].rstrip() if found else None)

            return tuple(re.sub(r"\s+", " ", _) if _ and "--" not in _ else _ for _ in retVal)

    return None

def _plural(name):
    """
    >>> [_plural(_) for _ in ("product", "category", "news", "box")] == ["products", "categories", "news", "boxes"]
    True
    """

    if re.search(r"(?i)s\Z", name):
        return name
    elif re.search(r"(?i)[^aeiou]y\Z", name):
        return "%sies" % name[:-1]

    return "%s%s" % (name, "es" if re.search(r"(?i)(x|ch|sh)\Z", name) else "s")

def inferStatement(url, name, value, boundary, siblings=(), tables=None):
    """
    Returns the most probable parts of the statement before and after the value. Quotes and parentheses are known from the
    payload, while the rest are (educated) guesses based on the names

    >>> inferStatement("http://www.target.com/product.php?id=1", "id", "1", "") == ("SELECT * FROM products WHERE id=", "")
    True
    >>> inferStatement("http://www.target.com/?search=a", "search", "a", "'") == ("SELECT * FROM items WHERE name LIKE '%", "%'")
    True
    >>> inferStatement("http://www.target.com/login", "user", "a", "')", ["pass"]) == ("SELECT * FROM users WHERE (username='", "') AND password='...'")
    True
    >>> inferStatement("http://www.target.com/shop/list?sort=price", "sort", "price", "") == ("SELECT * FROM shop ORDER BY ", "")
    True
    """

    tables = tables or {}
    key = re.sub(r"\W+", "_", name).strip("_") or "id"
    quote = next((_ for _ in boundary if _ in "'\"`"), "")
    login = re.search(USER_NAMES, key) is not None and any(re.search(PASSWORD_NAMES, _) for _ in siblings) or re.search(PASSWORD_NAMES, key) is not None
    base = re.sub(r"(?i)[_-]?(ids?|no|num|name)\Z", "", re.sub(r"(?<=[a-z])Id\Z", "", key))
    words = [re.sub(r"\.\w+\Z", "", _) for _ in re.sub(r"\A\w+://[^/]*|[?#].*", "", url or "").split("/")][::-1]
    generic = re.search(SEARCH_NAMES, key) or re.search(SORT_NAMES, key)
    candidates = (["user"] if login else []) + ([base] if not generic else []) + words
    candidates = [re.sub(r"\W+", "_", _) for _ in candidates if not re.search(GENERIC_NAMES, _) and len(_) > 2]

    # Note: names of the real tables have an advantage
    known = dict((re.sub(r"(?i)\A(\w+\.|wp_|tbl_?)", "", _).lower(), _) for _ in tables)
    table = next((known[form] for _ in candidates for form in (_.lower(), _plural(_.lower())) if form in known), None)
    table = table or (_plural(candidates[0]) if len(candidates) and candidates[0] != words[-1] and candidates[0] in (base, "user") else (candidates[0] if generic else _plural(candidates[0])) if candidates else "items")
    columns = tables.get(table) or {}

    if quote == "`" or not quote and (re.search(SORT_NAMES, key) or value and not re.search(r"\A[\d\s.,-]+\Z", value)):
        return "SELECT * FROM %s ORDER BY %s" % (table, quote), quote

    parentheses = boundary.count(")")
    head = "SELECT * FROM %s WHERE %s" % (table, "(" * parentheses)
    tail = ")" * parentheses

    if quote and (re.search(SEARCH_NAMES, key) or "%" in boundary):
        column = next((_ for _ in columns if re.search(r"(?i)name|title|text|desc", _)), "name")
        return "%s%s LIKE %s%%" % (head, column, quote), "%%%s%s" % (quote, tail)

    if login:
        user = next((_ for _ in columns if re.search(USER_NAMES, _)), "username")
        password = next((_ for _ in columns if re.search(PASSWORD_NAMES, _)), "password")
        if re.search(PASSWORD_NAMES, key):
            head = head.replace("WHERE ", "WHERE %s='...' AND " % user)
            column = password
        else:
            column, tail = user, "%s AND %s='...'" % (tail, password)
    else:
        column = next((_ for _ in columns if _.lower() == key.lower()), "id" if re.search(r"(?i)id\Z", key) else key.lower())

    if "," in value and not quote:
        return "%s%s IN (" % (head, column), ")%s" % tail[1 if parentheses else 0:]

    return "%s%s=%s" % (head, column, quote), "%s%s" % (quote, tail)

def _describe(head, tail, value):
    """
    Returns kind of the place where the value ends up, along with the parts of the statement around the whole literal and
    the parts of the literal around the value, and its quote

    >>> _describe("SELECT * FROM a WHERE b LIKE '%", "%' LIMIT 1", "c") == ("like", "SELECT * FROM a WHERE b LIKE ", " LIMIT 1", "%", "%", "'")
    True
    >>> _describe("SELECT * FROM a WHERE b='it''s' AND c=", "", "1")[:2] == ("number", "SELECT * FROM a WHERE b='it''s' AND c=")
    True
    """

    quote, start = None, 0

    for i, char in enumerate(head):                                        # Note: value is quoted only if there is some quote left opened
        if quote is None and char in "'\"`":
            quote, start = char, i
        elif char == quote:
            quote = None

    if quote == "`" or quote == '"' and re.search(r"(?i)\b(order|group)\s+by\s[^'()]*\Z", head[:start]):
        return "name", head, tail or "", "", "", ""
    elif quote:
        end = (tail or "").find(quote)
        before, after = head[start + 1:], tail[:end] if end >= 0 else ""
        kind = "like" if re.search(r"(?i)\blike\s*\(?\s*\Z", head[:start]) else "string"
        return kind, head[:start], tail[end + 1:] if end >= 0 else "", before, after, quote
    elif re.search(r"\A\s*-?\d+(\s*,\s*-?\d+)+\s*\Z", value):
        return "list", head, tail or "", "", "", ""
    elif re.search(r"\A\s*-?\d+(\.\d+)?\s*\Z", value) and not re.search(r"(?i)\b(order|group)\s+by\s[^()]*\Z", head):
        return "number", head, tail or "", "", "", ""

    return "name", head, tail or "", "", "", ""

def _join(glue, *parts):
    return glue.join(_ for _ in parts if _)

def _literal(value, extra=""):
    """
    Returns value in a form of the (double quoted) string of a programming language

    >>> _literal('a"$b', "$") == '"a\\\\"\\\\$b"'
    True
    >>> _literal("") == ""
    True
    """

    if not value:
        return ""

    value = value.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    for _ in extra:
        value = value.replace(_, "\\%s" % _)

    return '"%s"' % value

def getSource(language, place, name):
    """
    Returns code used for getting the value sent by the user
    """

    if place == "Cookie":
        kind = "cookie"
    elif place in ("User-Agent", "Referer", "Host") or place.endswith("HEADER"):
        kind = "header"
    elif place == "URI":
        kind = "path"
    elif re.search(r"\A(JSON|JSON-like) ", name or "") or place.endswith("JSON"):
        kind = "json"
    elif place == "GET":
        kind = "get"
    else:
        kind = "post"

    if kind == "path":
        name = "id"

    text = _literal(re.sub(r"[\x00-\x1f]", "", (name or "").split(" ")[-1] or "value"), "$" if language in ("PHP", "WordPress") else "#" if language == "Ruby" else "$@" if language == "Perl" else "")
    cgi = "HTTP_%s" % re.sub(r"\W", "_", text.strip('"')).upper()

    return {
        "PHP": {"get": "$_GET[%s]", "post": "$_POST[%s]", "json": "$body[%s]", "cookie": "$_COOKIE[%s]", "header": '$_SERVER["%s"]' % cgi, "path": "$path[%s]"},
        "Java": {"json": "body.getString(%s)", "cookie": "cookies.get(%s)", "header": "request.getHeader(%s)", "path": "path.get(%s)"},
        "C#": {"get": "(string)Request.Query[%s]", "post": "(string)Request.Form[%s]", "json": "(string)body[%s]", "cookie": "Request.Cookies[%s]", "header": "(string)Request.Headers[%s]", "path": "(string)RouteData.Values[%s]"},
        "Python": {"get": "request.args[%s]", "post": "request.form[%s]", "json": "request.json[%s]", "cookie": "request.cookies[%s]", "header": "request.headers[%s]", "path": "request.view_args[%s]"},
        "Node.js": {"get": "req.query[%s]", "post": "req.body[%s]", "json": "req.body[%s]", "cookie": "req.cookies[%s]", "header": "req.get(%s)", "path": "req.params[%s]"},
        "Ruby": {"cookie": "cookies[%s]", "header": "request.headers[%s]"},
        "Go": {"get": "r.URL.Query().Get(%s)", "json": "body[%s]", "cookie": "cookies[%s]", "header": "r.Header.Get(%s)", "path": "r.PathValue(%s)"},
        "Perl": {"cookie": "$q->cookie(%s)", "header": '$ENV{"%s"}' % cgi},
    }["PHP" if language == "WordPress" else language].get(kind, {"Java": "request.getParameter(%s)", "Ruby": "params[%s]", "Go": "r.FormValue(%s)", "Perl": "$q->param(%s)"}.get(language, "")).replace("%s", text)

def getVariable(name, place=None):
    """
    Returns name of the variable for the given parameter

    >>> getVariable("JSON user-name") == "user_name" and getVariable("id") == "id" and getVariable("class") == "user_class"
    True
    """

    retVal = re.sub(r"\W+", "_", (name or "").split(" ")[-1] if place != "URI" else "id").strip("_") or "value"

    if re.search(r"(?i)\A(\d|(in|is|or|and|if|for|from|class|new|function|def|return|type|end|case|do|this|self|import|select|string|int|long|sql|body|request|result|user_agent|statement|command|rows|allowed|func|package|var|range|my|sort|order|default|public|with|del|not|lambda|switch|goto|map|next|print|q|s|y|m|tr|x|filter|query|document|page|base|client|key|transform|template)\Z)", retVal):
        retVal = "user_%s" % retVal

    return retVal

def getCode(language, dbms, context, place, name, value, choices=()):
    """
    Returns vulnerable and fixed code of the application. Here, 'context' is the result of _describe()

    >>> before, after = getCode("PHP", "MySQL", ("number", "SELECT * FROM a WHERE id=", " LIMIT 1", "", "", ""), "GET", "id", "1")
    >>> '"SELECT * FROM a WHERE id=" . $id . " LIMIT 1"' in before and '"SELECT * FROM a WHERE id=? LIMIT 1"' in after
    True
    """

    kind, head, tail, before, after, quote = context
    source = getSource(language, place, name)
    var = getVariable(name, place)

    integer = kind == "number" and re.search(r"\A\s*-?\d{1,18}\s*\Z", value) is not None
    choices = [_ for _ in ([value] if re.search(r"\A\w+\Z", value) and not value.isdigit() else []) + [_ for _ in choices if re.search(r"\A\w+\Z", _) and _ != value][:3]]
    choices += [_ for _ in ("name", "id") if _ not in choices][:max(0, 2 - len(choices))]
    allowed = ", ".join('"%s"' % _ for _ in choices)
    first = '"%s"' % choices[0]
    fake = dbms in (DBMS.MYSQL, None)                                      # Note: "?" is the most common one
    numbered = {DBMS.PGSQL: "$1", DBMS.MSSQL: "@p1", DBMS.ORACLE: ":1"}.get(dbms, VALUE)

    def _sql(mark, double=False):
        return re.sub("%", "%%", head) + mark + re.sub("%", "%%", tail) if double else head + mark + tail

    if language in ("PHP", "WordPress", "Perl"):
        wordpress, perl = language == "WordPress", language == "Perl"
        special = "$@" if perl else "$"
        lit = lambda _: _literal(_, special)
        var = "$%s" % var
        my = "my " if perl else ""
        built = _join(" . ", lit(head + quote + before), var, lit(after + quote + tail)) if kind != "name" else _join(" . ", lit(head), var, lit(tail))
        run = {"PHP": "$result = $db->query($sql);", "WordPress": "$rows = $wpdb->get_results($sql);", "Perl": "my $rows = $dbh->selectall_arrayref($sql);"}[language]
        assign = "%s%s = %s;" % (my, var, source)
        old = "%s\n%s$sql = %s;\n%s" % (assign, my, built, run)
        bound = _join(" . ", lit(before), var, lit(after))

        if kind == "name":
            check = "%s = %s;\nif (!in_array(%s, [%s], true)) {\n    %s = %s;\n}" % (var, source, var, allowed, var, first)
            if perl:
                check = "my %%allowed = map { $_ => 1 } (%s);\nmy %s = %s;\n%s = %s unless $allowed{%s};" % (allowed, var, source, var, first, var)
            return old, "%s\n%s$sql = %s;\n%s" % (check, my, built, run)
        elif kind == "list":
            check = "%s = implode(\",\", array_map(\"intval\", explode(\",\", %s)));" % (var, source) if not perl else "my %s = join(\",\", map { int($_) } split(/,/, %s));" % (var, source)
            return old, "%s\n%s$sql = %s;\n%s" % (check, my, built, run)
        elif wordpress:
            return old, "%s\n$sql = $wpdb->prepare(%s, %s);\n%s" % (assign, lit(_sql("%d" if integer else "%s", True)), bound, run)
        elif perl:
            return old, "%s\nmy $sql = %s;\nmy $rows = $dbh->selectall_arrayref($sql, undef, %s);" % (assign, lit(_sql(VALUE)), bound)
        elif fake:
            assign = "%s = %s;" % (var, bound.replace(var, source)) if bound != var else assign
            return old, "%s\n$statement = $db->prepare(%s);\n$statement->bind_param(\"%s\", %s);\n$statement->execute();\n$result = $statement->get_result();" % (assign, lit(_sql(VALUE)), "i" if integer else "s", var)
        return old, "%s\n$statement = $db->prepare(%s);\n$statement->execute([%s]);\n$result = $statement->fetchAll();" % (assign, lit(_sql(VALUE)), bound)

    lit = lambda _: _literal(_, "#" if language == "Ruby" else "")
    built = _join(" + ", lit(head + quote + before), var, lit(after + quote + tail)) if kind != "name" else _join(" + ", lit(head), var, lit(tail))
    bound = _join(" + ", lit(before), var, lit(after))

    if language == "Java":
        assign = "String %s = %s;" % (var, source)
        old = "%s\nString sql = %s;\nResultSet rows = connection.createStatement().executeQuery(sql);" % (assign, built)
        execute = "String sql = %s;\nResultSet rows = connection.createStatement().executeQuery(sql);" % built
        if kind == "name":
            return old, "%s\nif (!List.of(%s).contains(%s)) {\n    %s = %s;\n}\n%s" % (assign, allowed, var, var, first, execute)
        elif kind == "list":
            return old, "String %s = Arrays.stream(%s.split(\",\"))\n    .map(_id -> String.valueOf(Long.parseLong(_id.trim())))\n    .collect(Collectors.joining(\",\"));\n%s" % (var, source, execute)
        return old, "%s\nPreparedStatement statement = connection.prepareStatement(\n    %s);\nstatement.%s;\nResultSet rows = statement.executeQuery();" % (assign, lit(_sql(VALUE)), "setLong(1, Long.parseLong(%s))" % var if integer else "setString(1, %s)" % bound)

    elif language == "C#":
        assign = "var %s = %s;" % (var, source)
        execute = "command.CommandText = %s;\nusing var rows = command.ExecuteReader();" % built
        old = "%s\n%s" % (assign, execute)
        mark = "%s%s" % (":" if dbms == DBMS.ORACLE else "@", var)
        if kind == "name":
            return old, "%s\nif (!new[] { %s }.Contains(%s))\n    %s = %s;\n%s" % (assign, allowed, var, var, first, execute)
        elif kind == "list":
            return old, "var %s = string.Join(\",\", %s.Split(',').Select(long.Parse));\n%s" % (var, "(%s)" % source, execute)
        kind_ = {DBMS.MSSQL: "Sql", DBMS.MYSQL: "MySql", DBMS.PGSQL: "Npgsql", DBMS.ORACLE: "Oracle", DBMS.SQLITE: "Sqlite"}.get(dbms, "Sql")
        return old, "%s\ncommand.CommandText = %s;\ncommand.Parameters.Add(new %sParameter(\"%s\", %s));\nusing var rows = command.ExecuteReader();" % (assign, lit(_sql(mark)), kind_, mark, "long.Parse(%s)" % var if integer else bound)

    elif language == "Python":
        assign = "%s = %s" % (var, source)
        execute = "sql = %s\ncursor.execute(sql)" % built
        old = "%s\n%s" % (assign, execute)
        if kind == "name":
            return old, "%s\nif %s not in (%s,):\n    %s = %s\n%s" % (assign, var, allowed, var, first, execute)
        elif kind == "list":
            return old, "%s = \",\".join(str(int(_)) for _ in %s.split(\",\"))\n%s" % (var, source, execute)
        mark = {DBMS.SQLITE: VALUE, DBMS.MSSQL: VALUE, DBMS.ORACLE: ":1"}.get(dbms, "%s")
        return old, "%s\ncursor.execute(%s, (%s,))" % (assign, lit(_sql(mark, mark == "%s")), "int(%s)" % var if integer else bound)

    elif language == "Node.js":
        assign = "const %s = %s;" % (var, source)
        execute = "const sql = %s;\nconst rows = await db.query(sql);" % built
        old = "%s\n%s" % (assign, execute)
        if kind == "name":
            return old, "const %s = [%s].includes(%s) ? %s : %s;\n%s" % (var, allowed, source, source, first, execute)
        elif kind == "list":
            return old, "const %s = %s.split(\",\").map(_ => parseInt(_, 10) || 0).join(\",\");\n%s" % (var, source, execute)
        if dbms == DBMS.MSSQL:
            return old, "%s\nconst rows = await db.request()\n    .input(\"%s\", %s)\n    .query(%s);" % (assign, var, "Number(%s)" % var if integer else bound, lit(_sql("@%s" % var)))
        return old, "%s\nconst rows = await db.%s(%s, [%s]);" % (assign, "execute" if fake else "query", lit(_sql(numbered)), "Number(%s)" % var if integer else bound)

    elif language == "Ruby":
        assign = "%s = %s" % (var, source)
        execute = "sql = %s\nrows = ActiveRecord::Base.connection.select_all(sql)" % built
        old = "%s\n%s" % (assign, execute)
        if kind == "name":
            return old, "%s\n%s = %s unless [%s].include?(%s)\n%s" % (assign, var, first, allowed, var, execute)
        elif kind == "list":
            return old, "%s = %s.split(\",\").map(&:to_i).join(\",\")\n%s" % (var, source, execute)
        return old, "%s\nsql = ActiveRecord::Base.sanitize_sql([%s, %s])\nrows = ActiveRecord::Base.connection.select_all(sql)" % (assign, lit(_sql(VALUE)), "Integer(%s)" % var if integer else bound)

    assign = "%s := %s" % (var, source)
    execute = "rows, err := db.Query(%s)" % built
    old = "%s\n%s" % (assign, execute)
    if kind == "name":
        return old, "%s\nif !slices.Contains([]string{%s}, %s) {\n    %s = %s\n}\n%s" % (assign, allowed, var, var, first, execute)
    elif kind == "list":
        return old, "%s\nif !regexp.MustCompile(`^\\d+(,\\d+)*$`).MatchString(%s) {\n    http.Error(w, \"Bad Request\", http.StatusBadRequest)\n    return\n}\n%s" % (assign, var, execute)
    return old, "%s\nrows, err := db.Query(%s, %s)" % (assign, lit(_sql(numbered)), bound)

def getRule(place, name, check, path, flaw="SQL injection", id_=1008901):
    """
    Returns rule of the ModSecurity (i.e. virtual patch) for the given parameter (None if not possible)
    """

    name = (name or "").split(" ")[-1]
    collection = {"GET": "ARGS", "POST": "ARGS", "Cookie": "REQUEST_COOKIES", "User-Agent": "REQUEST_HEADERS", "Referer": "REQUEST_HEADERS"}.get(place)

    if not collection or not re.search(r"\A[\w-]+\Z", name) or not re.search(r"\A/[\w./~-]*\Z", path):
        return None

    # Note: transformations are there because (e.g.) '//A.php' and '/%61.php' are the same page too
    return "SecRule REQUEST_FILENAME \"@contains %s\" \\\n    \"id:%d, phase:2, t:none, t:urlDecodeUni, t:normalizePath, t:lowercase, deny, status:403, log, msg:'%s in %s (temporary rule)', chain\"\n    SecRule %s:%s \"%s\"" % (path.lower(), id_, flaw, name, collection, name, check)

def _getAccount(dbms, db):
    """
    Returns statements for making an account with only the usual privileges (None if not known)
    """

    db = db if re.search(r"\A[\w$-]+\Z", db or "") else "shop"
    name = "%s_app" % re.sub(r"\W", "_", db).lower()
    password = "<long random password>"

    return {
        DBMS.MYSQL: "CREATE USER '%s'@'localhost' IDENTIFIED BY '%s';\nGRANT SELECT, INSERT, UPDATE, DELETE ON `%s`.* TO '%s'@'localhost';" % (name, password, db, name),
        DBMS.PGSQL: "CREATE ROLE %s LOGIN PASSWORD '%s';\nGRANT USAGE ON SCHEMA public TO %s;\nGRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %s;\nGRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO %s;" % (name, password, name, name, name),
        DBMS.MSSQL: "CREATE LOGIN %s WITH PASSWORD = '%s';\nUSE [%s];\nCREATE USER %s FOR LOGIN %s;\nALTER ROLE db_datareader ADD MEMBER %s;\nALTER ROLE db_datawriter ADD MEMBER %s;" % (name, password, db, name, name, name, name),
    }.get(dbms)

def _getStorage(values):
    """
    Returns the way how the passwords are stored (None if there is nothing wrong with it, or it can't be told)

    >>> _getStorage(["e10adc3949ba59abbe56e057f20f883e", "d8578edf8458ce06fbc5bb76a58c5ca4 (qwerty)"])
    'as unsalted MD5'
    >>> _getStorage(["$2y$10$abcdefghijklmnopqrstuuJ8ZkZ6a1u5YkSxM7o1gkz5cVqv5qQ2a"]) is None
    True
    """

    values = [re.sub(r" \(.*\)\Z", "", _) for _ in values if _]

    if not values:
        return None

    for regex, retVal in ((r"[0-9a-fA-F]{32}", "as unsalted MD5"), (r"[0-9a-fA-F]{40}", "as unsalted SHA-1"), (r"[0-9a-fA-F]{64}", "as unsalted SHA-256"), (r"\*?[0-9A-F]{40}", "in the format of MySQL"), (r"[^$*:{ ]{1,24}", "in plain text")):
        if all(re.search(r"\A%s\Z" % regex, _) for _ in values):
            return retVal

    return None

def getRemedy(model, target, options, rows=None, language=None):
    """
    Returns explanation of the flaw(s) along with everything needed for fixing it: vulnerable and fixed code, and further steps
    """

    info, url = model["info"], getUnicode(target["url"])
    detected = getLanguage(info, url, getUnicode(options.get("cookie") or ""))
    dbms = next((_ for _ in (DBMS.MYSQL, DBMS.PGSQL, DBMS.MSSQL, DBMS.ORACLE, DBMS.SQLITE, DBMS.H2, DBMS.FIREBIRD, DBMS.CLICKHOUSE) if (info.get("DBMS") or "").lower().startswith(_.lower())), None if not info.get("DBMS") else info["DBMS"])
    chosen = language if language in LANGUAGES else detected or {DBMS.MSSQL: "C#", DBMS.ORACLE: "Java"}.get(dbms, "PHP")
    path = re.sub(r"\A\w+://[^/?#]*|[?#].*", "", url) or "/"
    tables = {}
    for names in model["tables"].values():
        for name, table in names.items():
            tables[name] = table["columns"]
    siblings = re.findall(r"(?:[?&]|\A)([\w.-]+)=", "%s&%s" % (url, getUnicode(target.get("data") or ""))) + re.findall(r"\"([\w-]+)\"\s*:", getUnicode(target.get("data") or ""))

    retVal = {"language": chosen, "detected": detected, "languages": list(LANGUAGES), "flaws": [], "steps": []}
    techniques = set()

    for injection in target["injections"]:
        place, name = injection.get("place") or "", injection.get("parameter") or ""
        value = getValue(target, injection, options)
        marks = []
        for _ in injection.get("data") or []:
            if isinstance(_, dict):
                techniques.add(_.get("technique"))
                marks.extend(text for line in (_.get("request") or {}).get("lines") or [] for kind, text in line if kind == "mark")

        boundary = next((_ for _ in (_getBoundary(mark)[0] for mark in marks) if _), "")
        value = value or ("a" if boundary.strip(")") else "1")
        found = recoverStatement(model["statement"], value, marks) if model.get("statement") else None
        head, tail = found or inferStatement(url, name.split(" ")[-1], value, boundary, [_ for _ in siblings if _ != name], tables)
        if found:
            # Note: values of other parameters could be there too
            head, tail = [re.sub(r"(?i)(\w*(?:%s)\w*\s*=\s*)'[^']+'" % "pass|pwd|token|secret", r"\1'...'", _) if _ else _ for _ in (head, tail)]
        context = _describe(head, tail, value)
        kind, start, end, before, after, quote = context
        depth = boundary.count(")")
        table = re.search(r"(?i)\bfrom\s+[`\"\[]?([\w.]+)", head)
        old, new = getCode(chosen, dbms, context, place, name, value, tables.get(table.group(1)) or () if table else ())
        attack = "%s%s%s OR %s%s1%s%s=%s1" % (value, quote, ")" * depth, "(" * depth, quote, after, quote, quote) if kind != "name" else "(SELECT ...)"
        title, why = {
            "number": ("The number is pasted into the statement as it came", "There are no quotes around it, so a space is enough to add more SQL."),
            "list": ("The list is pasted into the statement as it came", "Nothing checks that its items are only numbers."),
            "string": ("The text is pasted between the quotes of the statement", "A quote inside of the value ends the text early, and the rest of the value becomes SQL."),
            "like": ("The searched text is pasted between the quotes of the statement", "A quote inside of the value ends the text early, and the rest of the value becomes SQL."),
            "name": ("The value is used as a part of the statement itself (e.g. the name of a column)", "Such a value can't be sent separately as a parameter, so it has to be picked from a list of allowed ones."),
        }[kind]

        retVal["flaws"].append({
            "parameter": name, "place": place, "kind": kind, "title": title, "why": why, "exact": found is not None,
            "normal": [("", head), ("mark", value), ("", tail or "")],
            "attack": [("", head), ("mark", attack), ("", tail or "")],
            "fixed": [("", start), ("mark", VALUE if kind not in ("name", "list") else ALLOWED[kind]), ("", end)],
            "before": old, "after": new,
        })

        rule = getRule(place, name, {"number": "!@rx ^-?[0-9.]*$", "list": "!@rx ^[0-9, -]*$", "name": "!@rx ^[A-Za-z0-9_]*$"}.get(kind, "@detectSQLi"), path)
        if rule:
            text = "Can't change the code today? This rule for ModSecurity (Apache, nginx, IIS) lets only %s through for '%s' on this page." % ({"number": "numbers", "list": "numbers and commas"}.get(kind, "letters, digits and underscores"), name) if kind not in ("string", "like") else "Can't change the code today? This rule for ModSecurity (Apache, nginx, IIS) blocks what looks like SQL in '%s' on this page. It can be bypassed, so it only buys some time." % name
            retVal["steps"].append({"title": "Block it until then (parameter %s)" % name, "text": text, "code": rule})

    masks, regex = SIBLING_REGEXES[chosen]
    retVal["steps"].insert(0, {"title": "Look for the same mistake elsewhere", "text": "Where there is one, there are usually more. This lists the suspicious lines of the source code.", "code": "grep -rniE %s '%s' ." % (" ".join("--include='%s'" % _ for _ in masks), regex.replace("'", "'\\''"))})

    account = _getAccount(dbms, info.get("CURRENT_DB"))
    if info.get("IS_DBA"):
        retVal["steps"].append({"title": "Stop using an administrator's account", "text": "The application is connected as %s, an administrator of the whole database server. With an account like this one, the next mistake costs much less:" % (info.get("CURRENT_USER") or "an administrator") if account else "The application is connected as %s, an administrator of the whole database server. Give it an account that can only read and change its own data." % (info.get("CURRENT_USER") or "an administrator"), "code": account})
    elif not info.get("NO_USERS"):
        retVal["steps"].append({"title": "Check the database account", "text": "%s should be able to read and change only what the application needs." % ("The account %s is not an administrator, which is good. It" % info["CURRENT_USER"] if info.get("CURRENT_USER") and info.get("IS_DBA") is False else "The account of the application"), "code": None})

    if any("error" in (_ or "") for _ in techniques):
        retVal["steps"].append({"title": "Stop showing database errors", "text": "Error messages of the database end up in the page, and they were used for reading the data. Log them, and show a general message instead.", "code": {
            "PHP": "; php.ini\ndisplay_errors = Off\nlog_errors = On", "WordPress": "// wp-config.php\ndefine(\"WP_DEBUG_DISPLAY\", false);", "C#": "<!-- web.config -->\n<customErrors mode=\"On\" />", "Java": "<!-- web.xml -->\n<error-page>\n    <location>/error.html</location>\n</error-page>", "Python": "app.run(debug=False)", "Node.js": "NODE_ENV=production", "Ruby": "# config/environments/production.rb\nconfig.consider_all_requests_local = false"}.get(chosen)})

    for (db, name), result in sorted((rows or {}).items(), key=lambda _: "%s.%s" % _[0]):
        for i, column in enumerate(result["columns"]):
            storage = _getStorage([row[i] for row in result["rows"]]) if re.search(PASSWORD_NAMES, column) else None
            if storage:
                retVal["steps"].append({"title": "Store the passwords properly", "text": "Passwords inside of %s.%s look like they are stored %s, so whoever got them can use them too. Hash them with bcrypt or Argon2, and make the users choose new ones." % (name, column, storage), "code": {"PHP": "$hash = password_hash($password, PASSWORD_DEFAULT);\n$valid = password_verify($password, $hash);", "Python": "from argon2 import PasswordHasher\nhash = PasswordHasher().hash(password)", "Node.js": "const hash = await bcrypt.hash(password, 12);", "Ruby": "has_secure_password", "Java": "String hash = new BCryptPasswordEncoder().encode(password);", "C#": "string hash = new PasswordHasher<User>().HashPassword(user, password);", "Go": "hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)"}.get(chosen)})

    if all(_["place"] == "GET" for _ in retVal["flaws"]):
        names = "|".join(sorted(set(re.escape(_["parameter"]) for _ in retVal["flaws"] if re.search(r"\A[\w.-]+\Z", _["parameter"]))))
        server = "nginx" if "nginx" in (info.get("TECHNOLOGY") or "").lower() else "apache2"
        code = "grep -aiE \"[?&](%s)=[^ &]*(%%27|%%22|union|select|sleep|benchmark|waitfor|(%%20|\\+)(and|or)(%%20|\\+))\" /var/log/%s/access.log*" % (names, server) if names else None
        text = "Somebody else could have found it before you. Look for such requests from unknown addresses (those of this scan are there too)."
    else:
        code = None
        text = "Somebody else could have found it before you. Values sent this way are usually not a part of the access log, so look for an unusual number of requests to %s from the same address, and check the log of the database." % path
    retVal["steps"].append({"title": "Check if it was already used", "text": "%s If there are any, treat the data as leaked and change the passwords and keys stored in it." % text, "code": code})

    return retVal

def renderRemedy(remedy, command=None):
    """
    Returns the same in a form of the (Markdown) document
    """

    def _code(value, language=""):
        value = getUnicode(value)
        fence = "`" * max(3, 1 + max([len(_) for _ in re.findall(r"`+", value)] or [0]))
        return ["%s%s" % (fence, language), value, fence, ""]

    out = []

    for flaw in remedy["flaws"]:
        language, kind = flaw.get("language") or remedy["language"], "" if flaw.get("engine") else "sql"
        out.extend(("### Fix for %s`%s`%s" % ("" if flaw.get("engine") in ("xxe", "jwt", "graphql") else "parameter ", flaw["parameter"], " in `%s`" % flaw["url"] if flaw.get("url") else ""), "", "%s. %s" % (flaw["title"], flaw["why"]), ""))
        out.extend(("%s%s:" % ({"xxe": "Usual document", "jwt": "Usual token"}.get(flaw.get("engine"), "Statement of the application"), "" if flaw["exact"] else " (inferred, so the names can be different)"), ""))
        out.extend(_code("".join(_[1] for _ in flaw["normal"]), kind))
        out.extend(("The same one under attack:", ""))
        out.extend(_code("".join(_[1] for _ in flaw["attack"]), kind))
        out.extend(("Vulnerable (%s):" % language, ""))
        out.extend(_code(flaw["before"], language.lower()))
        out.extend(("Fixed:", ""))
        out.extend(_code(flaw["after"], language.lower()))

    for number, step in enumerate(remedy["steps"], 1):
        out.extend(("%d. **%s.** %s" % (number, step["title"], step["text"]), ""))
        if step["code"]:
            out.extend(_code(step["code"]))

    if command:
        out.extend(("Check that it is fixed:", ""))
        out.extend(_code(command))

    return "\n".join(out).strip()
