#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import re

from lib.core.common import decodeBase64
from lib.core.convert import getUnicode
from lib.utils.jwt import forgeJWT
from lib.utils.jwt import parseJWT
from lib.utils.remedy import getSource
from lib.utils.remedy import getRule
from lib.utils.remedy import getValue
from lib.utils.remedy import getVariable
from lib.utils.remedy import LANGUAGES

# Name used for the usual (i.e. SQL) scan
SQL = "sql"

_INJECTION = "OWASP A05:2025 Injection"
_CWE = "https://cwe.mitre.org/data/definitions/%d.html"
_SHEET = "https://cheatsheetseries.owasp.org/cheatsheets/%s_Cheat_Sheet.html"

# Explanation of the flaws (used both in the interface and report). Here, 'reads' is the reason for the confidentiality score, while
# 'back' describes what is behind the application
FLAWS = {
    SQL: {
        "name": "SQL injection", "label": "SQL", "about": "Values ending up inside of a database query",
        "classification": ("CWE-89", _INJECTION),
        "impact": "The value sent by the user becomes a part of an SQL statement. Anybody who can send such a request may be able to read everything that the application's database account can.",
        "admin": "The account in use is a database administrator, so this is not limited to the data of this application. Changing data, reading files and running commands on the database server may be possible too.",
        "limited": "The account in use is not a database administrator, which limits the damage mostly to the data that this application works with. Depending on its privileges, changing that data may be possible too.",
        "sqlite": "The database is SQLite, which has no accounts, so this covers the whole database file. Changing data may be possible too.",
        "reads": "Everything that the database account can read is exposed",
        "back": "Database server",
        "fix": (
            "Use parameterized queries (prepared statements) everywhere a value reaches the database. Filtering or escaping the input by hand is not a replacement.",
            "Names of tables and columns, or the sort order, can't be parameterized. Pick them from a fixed list of allowed values.",
            "Give the application a database account that has only the privileges it needs.",
            "Don't rely on a WAF. It slows an attacker down, while the flaw stays.",
        ),
        "references": (_CWE % 89, _SHEET % "SQL_Injection_Prevention"),
    },
    "nosql": {
        "name": "NoSQL injection", "label": "NoSQL", "about": "MongoDB, Elasticsearch, Neo4j, CouchDB and similar",
        "classification": ("CWE-943", _INJECTION),
        "impact": "The value sent by the user changes the meaning of a query of the NoSQL database. Anybody who can send such a request may be able to log in without a password, or to read documents of other users.",
        "reads": "Documents that the application can read are exposed",
        "back": "NoSQL database",
        "fix": (
            "Accept only the expected type. A text field must stay a text, and never become an object with operators (e.g. $ne).",
            "Never build queries, or code run by the database (e.g. $where), by gluing texts together. Send values separately.",
            "Turn off running of JavaScript inside of the database, if it is not needed.",
            "Give the application a database account that has only the privileges it needs.",
        ),
        "references": (_CWE % 943, _SHEET % "Injection_Prevention"),
    },
    "graphql": {
        "name": "Injection via GraphQL", "label": "GraphQL", "about": "Arguments of a GraphQL API",
        "classification": ("CWE-89", _INJECTION),
        "impact": "An argument of the GraphQL query becomes a part of the database query made by its resolver. Anybody who can use this API may be able to read everything that the application's database account can.",
        "reads": "Everything that the database account can read is exposed",
        "back": "GraphQL API",
        "fix": (
            "Use parameterized queries inside of the resolvers. The type String says nothing about the content.",
            "Check who is asking in each of the resolvers, not only at the entrance.",
            "Turn off introspection and detailed errors in production. That hides the flaw, but doesn't fix it.",
            "Limit the depth and the number of queries sent at once.",
        ),
        "references": (_CWE % 89, _SHEET % "GraphQL"),
    },
    "ldap": {
        "name": "LDAP injection", "label": "LDAP", "about": "Logins and searches that use a directory (e.g. Active Directory)",
        "classification": ("CWE-90", _INJECTION),
        "impact": "The value sent by the user becomes a part of an LDAP filter. Anybody who can send such a request may be able to read entries of the directory (names, e-mails, groups), or to log in as somebody else.",
        "reads": "Entries that the application can read from the directory are exposed",
        "back": "Directory",
        "fix": (
            "Escape every value before it is put into the filter (RFC 4515), with the function made for that.",
            "Names of attributes must come from a fixed list of allowed ones.",
            "Check the password by binding as that user, and never by comparing it inside of a filter.",
            "Let the application read only the part of the directory that it needs.",
        ),
        "references": (_CWE % 90, _SHEET % "LDAP_Injection_Prevention"),
    },
    "xpath": {
        "name": "XPath injection", "label": "XPath", "about": "Searches inside of XML documents",
        "classification": ("CWE-643", _INJECTION),
        "impact": "The value sent by the user becomes a part of an XPath expression. XPath has no accounts or privileges, so anybody who can send such a request may be able to read the whole XML document.",
        "reads": "The whole XML document is exposed, as XPath knows of no privileges",
        "back": "XML document",
        "fix": (
            "Use variables of XPath for the values, or compare them in the code instead of inside of the expression.",
            "If that is not possible, accept only letters and digits.",
            "Don't keep passwords and similar data in the same XML document.",
        ),
        "references": (_CWE % 643, _SHEET % "Injection_Prevention"),
    },
    "ssti": {
        "name": "Server-side template injection", "label": "SSTI", "about": "Values ending up inside of a page template",
        "classification": ("CWE-1336", _INJECTION),
        "impact": "The value sent by the user becomes a part of the template, so it is run by the server. Anybody who can send such a request may be able to read the secrets of the application.",
        "os": "This template engine lets commands be run on the server too, which means a complete takeover of the application.",
        "reads": "Whatever the application can read (e.g. its settings and secrets) is exposed",
        "back": "Template engine",
        "fix": (
            "Never build a template out of a value sent by the user. Keep templates in files, and pass the values to them as data.",
            "If users have to write templates, use an engine without logic (e.g. Mustache), or a sandboxed one.",
            "Run the application under an account with as few privileges as possible.",
        ),
        "references": (_CWE % 1336, "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection"),
    },
    "xxe": {
        "name": "XML external entity injection", "label": "XXE", "about": "Requests with an XML body",
        "classification": ("CWE-611", "OWASP A02:2025 Security Misconfiguration"),
        "impact": "The XML parser does what the document tells it to, including the loading of external entities. Anybody who can send such a document may be able to read files of the server, and to send requests to its internal network.",
        "expansion": "The XML parser accepts entities defined by the sender. Reading of files was not possible, but such documents can use up all of the memory (e.g. 'billion laughs').",
        "reads": "Files that the application can read are exposed",
        "back": "XML parser", "does": "Loads external entities",
        "fix": (
            "Refuse documents with a DTD (i.e. DOCTYPE). Ordinary data never needs one.",
            "Where a DTD is needed, turn off external entities, external DTDs and XInclude.",
            "Keep the XML library up to date, as new ones have safer defaults.",
            "Don't let the server connect wherever it wants to.",
        ),
        "references": (_CWE % 611, _SHEET % "XML_External_Entity_Prevention"),
    },
    "xslt": {
        "name": "XSLT injection", "label": "XSLT", "about": "Values ending up inside of an XSL stylesheet",
        "classification": ("CWE-91", _INJECTION),
        "impact": "The value sent by the user becomes a part of the XSL stylesheet, which is a program run by the server. Anybody who can send such a request may be able to read the processed document, and often files of the server too.",
        "os": "Functions for running commands are available too, which means a complete takeover of the application.",
        "reads": "The processed document, and files that the application can read, are exposed",
        "back": "XSLT processor",
        "fix": (
            "Keep the stylesheet in a file, and pass the values to it as parameters.",
            "Turn on secure processing, and turn off extensions and reading of other documents (i.e. document()).",
            "Never let users send a stylesheet of their own.",
        ),
        "references": (_CWE % 91, _SHEET % "Injection_Prevention"),
    },
    "hql": {
        "name": "HQL injection", "label": "HQL", "about": "Java and .NET applications with Hibernate",
        "classification": ("CWE-564", _INJECTION),
        "impact": "The value sent by the user becomes a part of a Hibernate (HQL/JPQL) query. Anybody who can send such a request may be able to read all of the entities that the application works with, including those of other users.",
        "reads": "Entities mapped by the application are exposed",
        "back": "Object mapper",
        "fix": (
            "Use named parameters (e.g. :name) for the values. An ORM doesn't help if the query is glued together.",
            "Names of attributes and the sort order can't be parameterized. Pick them from a fixed list of allowed values.",
            "Give the application a database account that has only the privileges it needs.",
        ),
        "references": (_CWE % 564, _SHEET % "Query_Parameterization"),
    },
    "sparql": {
        "name": "SPARQL injection", "label": "SPARQL", "about": "Searches inside of linked data (RDF)",
        "classification": ("CWE-943", _INJECTION),
        "impact": "The value sent by the user becomes a part of a SPARQL query. Anybody who can send such a request may be able to read everything stored in the graph.",
        "reads": "Everything stored in the graph is exposed",
        "back": "RDF store",
        "fix": (
            "Bind the values as literals, with the function made for that, instead of gluing the query together.",
            "Use a read-only endpoint for searches, and turn off SERVICE if it is not needed.",
            "Keep the data that is not public in a separate store.",
        ),
        "references": (_CWE % 943, _SHEET % "Injection_Prevention"),
    },
    "odata": {
        "name": "OData injection", "label": "OData", "about": "Values ending up inside of the $filter of an OData service",
        "classification": ("CWE-943", _INJECTION),
        "impact": "The value sent by the user becomes a part of the $filter sent to an OData service. Anybody who can send such a request may be able to read entities that the application would never show.",
        "reads": "Entities that the application can get from the service are exposed",
        "back": "OData service",
        "fix": (
            "Double every quote inside of the value, and encode it, or let the OData library build the filter.",
            "Restrict who can see what in the service itself, and not by adding conditions to the filter.",
            "Allow filtering only by the properties that are meant for that.",
        ),
        "references": (_CWE % 943, _SHEET % "Injection_Prevention"),
    },
    "orm": {
        "name": "ORM filter leak", "label": "ORM", "about": "Filters of Django, Prisma, Sequelize, Strapi or Ransack made out of the request",
        "classification": ("CWE-943", _INJECTION),
        "impact": "Names of the parameters choose what the database is asked about. Anybody who can send such a request may be able to read fields that the application never shows (e.g. passwords and tokens), of related records too, by guessing them character by character.",
        "reads": "All of the fields reachable from the filtered records are exposed",
        "back": "Database (through the ORM)",
        "fix": (
            "Never pass the whole request to the filter. Take the expected values one by one, and use fixed names for the fields.",
            "If users have to choose the field or operator, pick it from a fixed list of the allowed ones.",
            "Accept only the expected type. A text must stay a text, and never become an object with operators.",
            "Don't show errors of the ORM, as those list the names of the fields. That hides the flaw, but doesn't fix it.",
        ),
        "references": (_CWE % 943, _SHEET % "Injection_Prevention"),
    },
    "jwt": {
        "name": "Weak JSON Web Token", "label": "JWT", "about": "Tokens that say who the user is",
        "classification": ("CWE-347", "OWASP A04:2025 Cryptographic Failures"),
        "impact": "The token that says who the user is can be forged. Anybody can become any other user, including an administrator, without knowing the password.",
        "injection": "A value from inside of the token becomes a part of a database query.",
        "weak": "The token is not handled as strictly as it should be.",
        "reads": "Whoever forges a token sees everything that its user can",
        "back": "Token check", "does": "Can be fooled",
        "fix": (
            "Check the signature of each token, and accept only the algorithm that is used for signing.",
            "Use a long random secret, different for each of the environments, and keep it out of the source code.",
            "Let tokens expire soon, and check that they did.",
            "Treat everything inside of the token, including 'kid', as an ordinary user input.",
        ),
        "references": (_CWE % 347, _SHEET % "JSON_Web_Token_for_Java"),
    },
}

# Names of the token's weaknesses, along with the information if it lets the attacker forge a token
JWT_WEAKNESSES = {
    "weak-hmac-secret": ("Guessable secret", True),
    "alg-none-accepted": ("Unsigned token accepted", True),
    "signature-not-verified": ("Signature not checked", True),
    "expired-accepted": ("Expired token accepted", False),
    "kid-injection-confirmed": ("SQL injection in 'kid'", False),
    "claim-injection-confirmed": ("SQL injection in a claim", False),
}

# Characters (or words) without which the flaw can't be used, as (rule of the ModSecurity, regular expression for the access log)
_MARKS = {
    "nosql": (None, r"(\[|%5B)(\$|%24)[a-z]+|(\$|%24)where"),
    "ldap": (r"[()*|&\\\\]", r"%28|%29|\(|\)|\*|%2A"),
    "xpath": (r"['\\\"\[\]()]", r"%27|%22|(%20|\+)(or|and)(%20|\+)"),
    "ssti": (r"[{}$<>%#]", r"(\{|%7B){2}|(\$|%24)(\{|%7B)|(<|%3C)(%25|%)|(#|%23)(\{|%7B)"),
    "xslt": (r"[<>()]|document|xsl:", r"xsl(:|%3A)|document(\(|%28)|system-property"),
    "hql": (r"['\\\"()]", r"%27|%22|(%20|\+)(or|and)(%20|\+)"),
    "sparql": (r"['\\\"{}|&]", r"%27|%22|(\||%7C){2}|(&|%26){2}"),
    "odata": (r"['()]", r"%27|(%20|\+)(or|and|eq)(%20|\+)"),
    "orm": (None, r"__[a-z]+=|_(start|cont|eq|gteq|not_in)(_any)?(\]|%5D|=)|(\[|%5B)(\$|%24)?(startsWith|contains|like|eq|ne|gte|not|notIn|or|OR)(\]|%5D)"),
}

# Regular expression for finding of the suspicious source code
_SIBLINGS = {
    "nosql": r"\$where|find(One)?\(.*(req\.|request|params|\$_)|(MATCH|FILTER|FROM) .*[\"'] *[+.]",
    "graphql": r"(resolve|=>|Query).*(select|where) .*([\"'] *[+.]|\$\{|%s)|(select|where) .*[\"'] *\+ *(args|username|id)",
    "ldap": r"\((uid|cn|sn|mail|samaccountname|memberof)=[^)]*[\"'] *[+.%&]",
    "xpath": r"(xpath|evaluate|selectnodes|selectsinglenode).*[\"'] *[+.%]",
    "ssti": r"render_template_string|from_string\(|createTemplate\(|new Template\(|Velocity\.evaluate|ERB\.new|(pug|jade|ejs)\.(render|compile)\(|renderString\(|(_|doT)\.template\(|Handlebars\.compile\(|parseExpression\(",
    "xxe": r"DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|XmlTextReader|XmlUrlResolver|LIBXML_NOENT|resolve_entities|noent|simplexml_load_string|loadXML\(",
    "xslt": r"XSLTProcessor|TransformerFactory|XslCompiledTransform|etree\.XSLT|Nokogiri::XSLT|importStylesheet",
    "hql": r"create(Query|SQLQuery|NativeQuery)\(.*\" *\+",
    "sparql": r"(select|ask|construct) .*\{.*[\"'] *[+.%]|QueryFactory\.create\(.*\+",
    "odata": r"\$filter.*([\"'] *[+.%]|\{)",
    "orm": r"(filter|exclude|get)\(\*\*|where: *(req\.|request\.|JSON\.parse)|ransack\(params",
    "jwt": r"verify_signature|algorithms? *[=:].*none|jwt\.decode\(|ParseUnverified|ReadJwtToken|JWT_SECRET *=",
}

# Names of languages the template engines are used from
_TEMPLATES = (
    ("Jinja2", "Python", 'return render_template_string("Hello " + @VAR@)', 'return render_template_string("Hello {{ value }}", value=@VAR@)', "Hello ", "{{ value }}"),
    ("Tornado", "Python", 'return Template("Hello " + @VAR@).generate()', 'return Template("Hello {{ value }}").generate(value=@VAR@)', "Hello ", "{{ value }}"),
    ("Mako", "Python", 'return Template("Hello " + @VAR@).render()', 'return Template("Hello ${value | h}").render(value=@VAR@)', "Hello ", "${value | h}"),
    ("Twig", "PHP", 'echo $twig->createTemplate("Hello " . @VAR@)->render();', 'echo $twig->createTemplate("Hello {{ value }}")->render(["value" => @VAR@]);', "Hello ", "{{ value }}"),
    ("Smarty", "PHP", '$smarty->display("string:Hello " . @VAR@);', '$smarty->assign("value", @VAR@);\n$smarty->display("string:Hello {$value|escape}");', "Hello ", "{$value|escape}"),
    ("Freemarker", "Java", 'Template page = new Template("page", "Hello " + @VAR@, configuration);\npage.process(Map.of(), writer);', 'Template page = new Template("page", "Hello ${value?html}", configuration);\npage.process(Map.of("value", @VAR@), writer);', "Hello ", "${value?html}"),
    ("Velocity", "Java", 'Velocity.evaluate(context, writer, "page", "Hello " + @VAR@);', 'context.put("value", @VAR@);\nVelocity.evaluate(context, writer, "page", "Hello $value");', "Hello ", "$value"),
    ("Spring", "Java", 'Object result = new SpelExpressionParser().parseExpression(@VAR@).getValue();', '// Value is only shown, and never run as an expression\nmodel.addAttribute("value", @VAR@);\nreturn "page";\n\n<!-- page.html -->\n<p th:text="${value}"></p>', "", "th:text=\"${value}\""),
    ("Struts", "Java", None, None, "", ""),
    ("ERB", "Ruby", 'page = ERB.new("Hello " + @VAR@).result', 'page = ERB.new("Hello <%= ERB::Util.h(value) %>").result_with_hash(value: @VAR@)', "Hello ", "<%= ERB::Util.h(value) %>"),
    ("EJS", "Node.js", 'res.send(ejs.render("Hello " + @VAR@));', 'res.send(ejs.render("Hello <%= value %>", { value: @VAR@ }));', "Hello ", "<%= value %>"),
    ("Eta", "Node.js", 'res.send(eta.renderString("Hello " + @VAR@, {}));', 'res.send(eta.renderString("Hello <%= it.value %>", { value: @VAR@ }));', "Hello ", "<%= it.value %>"),
    ("Lodash", "Node.js", 'res.send(_.template("Hello " + @VAR@)({}));', 'res.send(_.template("Hello <%- value %>")({ value: @VAR@ }));', "Hello ", "<%- value %>"),
    ("doT", "Node.js", 'res.send(doT.template("Hello " + @VAR@)({}));', 'res.send(doT.template("Hello {{! it.value }}")({ value: @VAR@ }));', "Hello ", "{{! it.value }}"),
    ("Nunjucks", "Node.js", 'res.send(nunjucks.renderString("Hello " + @VAR@, {}));', 'res.send(nunjucks.renderString("Hello {{ value }}", { value: @VAR@ }));', "Hello ", "{{ value }}"),
    ("Pug", "Node.js", 'res.send(pug.render("p Hello " + @VAR@));', 'res.send(pug.render("p Hello #{value}", { value: @VAR@ }));', "p Hello ", "#{value}"),
    ("Handlebars", "Node.js", 'res.send(Handlebars.compile("Hello " + @VAR@)({}));', 'res.send(Handlebars.compile("Hello {{value}}")({ value: @VAR@ }));', "Hello ", "{{value}}"),
)

# NoSQL databases with a query language, as (query, mark of the value, code for sending the query, along with its version having the value apart)
_QUERY_DBMSES = {
    "Neo4j": ("MATCH (u:User) WHERE u.@NAME@ = '", "' RETURN u", "$value", {
        "Python": ("rows = session.run(@QUERY@)", "rows = session.run(@QUERY@, value=@VAR@)"),
        "Node.js": ("const result = await session.run(@QUERY@);", "const result = await session.run(@QUERY@, { value: @VAR@ });"),
        "Java": ("Result rows = session.run(@QUERY@);", "Result rows = session.run(@QUERY@, Values.parameters(\"value\", @VAR@));"),
    }),
    "ArangoDB": ("FOR u IN users FILTER u.@NAME@ == '", "' RETURN u", "@value", {
        "Python": ("rows = db.aql.execute(@QUERY@)", "rows = db.aql.execute(@QUERY@, bind_vars={\"value\": @VAR@})"),
        "Node.js": ("const rows = await db.query(@QUERY@);", "const rows = await db.query(@QUERY@, { value: @VAR@ });"),
    }),
    "Couchbase": ("SELECT u.* FROM users u WHERE u.@NAME@ = '", "'", "$value", {
        "Python": ("rows = cluster.query(@QUERY@)", "rows = cluster.query(@QUERY@, QueryOptions(named_parameters={\"value\": @VAR@}))"),
        "Node.js": ("const { rows } = await cluster.query(@QUERY@);", "const { rows } = await cluster.query(@QUERY@, { parameters: { value: @VAR@ } });"),
    }),
    "DynamoDB": ("SELECT * FROM users WHERE @NAME@ = '", "'", "?", {
        "Python": ("rows = dynamodb.execute_statement(Statement=@QUERY@)", "rows = dynamodb.execute_statement(Statement=@QUERY@, Parameters=[{\"S\": @VAR@}])"),
        "Node.js": ("const rows = await client.send(new ExecuteStatementCommand({ Statement: @QUERY@ }));", "const rows = await client.send(new ExecuteStatementCommand({\n    Statement: @QUERY@,\n    Parameters: [{ S: @VAR@ }]\n}));"),
    }),
}

# Vulnerable and fixed code of the application, where the value is already inside of the variable
_CODE = {
    "nosql": {                                                             # Note: operators (e.g. 'name[$ne]=x')
        "PHP": ("$rows = $collection->find([\"@NAME@\" => @VAR@]);", "if (!is_string(@VAR@)) {\n    http_response_code(400);\n    exit;\n}\n$rows = $collection->find([\"@NAME@\" => @VAR@]);"),
        "Python": ("rows = collection.find({\"@NAME@\": @VAR@})", "if not isinstance(@VAR@, str):\n    abort(400)\nrows = collection.find({\"@NAME@\": {\"$eq\": @VAR@}})"),
        "Node.js": ("const rows = await collection.find({ \"@NAME@\": @VAR@ }).toArray();", "if (typeof @VAR@ !== \"string\")\n    return res.status(400).end();\nconst rows = await collection.find({ \"@NAME@\": { $eq: @VAR@ } }).toArray();"),
        "Ruby": ("rows = collection.find(\"@NAME@\" => @VAR@)", "rows = collection.find(\"@NAME@\" => { \"$eq\" => @VAR@.to_s })"),
        "Java": ("Document filter = Document.parse(\"{ '@NAME@': \" + @VAR@ + \" }\");\nvar rows = collection.find(filter);", "var rows = collection.find(Filters.eq(\"@NAME@\", @VAR@));"),
        "C#": ("var rows = collection.Find(BsonDocument.Parse(\"{ '@NAME@': \" + @VAR@ + \" }\")).ToList();", "var rows = collection.Find(Builders<BsonDocument>.Filter.Eq(\"@NAME@\", @VAR@)).ToList();"),
        "Go": ("var filter bson.D\nbson.UnmarshalExtJSON([]byte(`{\"@NAME@\": ` + @VAR@ + `}`), false, &filter)\nrows, err := collection.Find(ctx, filter)", "rows, err := collection.Find(ctx, bson.D{{Key: \"@NAME@\", Value: @VAR@}})"),
    },
    "where": {                                                             # Note: JavaScript run by the database
        "PHP": ("$rows = $collection->find([\"$where\" => \"this.@NAME@ == '\" . @VAR@ . \"'\"]);".replace("\"$where\"", "'$where'"), "$rows = $collection->find([\"@NAME@\" => (string) @VAR@]);"),
        "Python": ("rows = collection.find({\"$where\": \"this.@NAME@ == '\" + @VAR@ + \"'\"})", "rows = collection.find({\"@NAME@\": {\"$eq\": str(@VAR@)}})"),
        "Node.js": ("const rows = await collection.find({ $where: \"this.@NAME@ == '\" + @VAR@ + \"'\" }).toArray();", "const rows = await collection.find({ \"@NAME@\": { $eq: String(@VAR@) } }).toArray();"),
        "Java": ("var rows = collection.find(Filters.where(\"this.@NAME@ == '\" + @VAR@ + \"'\"));", "var rows = collection.find(Filters.eq(\"@NAME@\", @VAR@));"),
    },
    "lucene": {                                                            # Note: search engines (e.g. Elasticsearch and Solr)
        "Python": ("rows = client.search(index=\"items\", query={\"query_string\": {\"query\": \"@NAME@:\" + @VAR@}})", "rows = client.search(index=\"items\", query={\"match\": {\"@NAME@\": @VAR@}})"),
        "Node.js": ("const rows = await client.search({ index: \"items\", query: { query_string: { query: \"@NAME@:\" + @VAR@ } } });", "const rows = await client.search({ index: \"items\", query: { match: { \"@NAME@\": String(@VAR@) } } });"),
        "PHP": ("$rows = $client->search([\"index\" => \"items\", \"body\" => [\"query\" => [\"query_string\" => [\"query\" => \"@NAME@:\" . @VAR@]]]]);", "$rows = $client->search([\"index\" => \"items\", \"body\" => [\"query\" => [\"match\" => [\"@NAME@\" => (string) @VAR@]]]]);"),
    },
    "ldap": {
        "PHP": ("$filter = \"(&(objectClass=person)(@NAME@=\" . @VAR@ . \"))\";\n$result = ldap_search($connection, $base, $filter);", "$filter = \"(&(objectClass=person)(@NAME@=\" . ldap_escape(@VAR@, \"\", LDAP_ESCAPE_FILTER) . \"))\";\n$result = ldap_search($connection, $base, $filter);"),
        "Java": ("String filter = \"(&(objectClass=person)(@NAME@=\" + @VAR@ + \"))\";\nvar rows = context.search(base, filter, controls);", "String filter = \"(&(objectClass=person)(@NAME@={0}))\";\nvar rows = context.search(base, filter, new Object[] { @VAR@ }, controls);"),
        "C#": ("searcher.Filter = \"(&(objectClass=person)(@NAME@=\" + @VAR@ + \"))\";\nvar rows = searcher.FindAll();", "var escaped = Regex.Replace(@VAR@, @\"[\\\\*()\\0]\", _ => \"\\\\\" + ((int)_.Value[0]).ToString(\"x2\"));\nsearcher.Filter = \"(&(objectClass=person)(@NAME@=\" + escaped + \"))\";\nvar rows = searcher.FindAll();"),
        "Python": ("connection.search(base, \"(&(objectClass=person)(@NAME@=%s))\" % @VAR@)", "from ldap3.utils.conv import escape_filter_chars\n\nconnection.search(base, \"(&(objectClass=person)(@NAME@=%s))\" % escape_filter_chars(@VAR@))"),
        "Node.js": ("client.search(base, { filter: \"(&(objectClass=person)(@NAME@=\" + @VAR@ + \"))\" }, callback);", "const filter = new ldap.AndFilter({ filters: [\n    new ldap.EqualityFilter({ attribute: \"objectClass\", value: \"person\" }),\n    new ldap.EqualityFilter({ attribute: \"@NAME@\", value: String(@VAR@) })\n] });\nclient.search(base, { filter }, callback);"),
        "Ruby": ("filter = Net::LDAP::Filter.construct(\"(&(objectClass=person)(@NAME@=#{@VAR@}))\")\nrows = ldap.search(base: base, filter: filter)", "filter = Net::LDAP::Filter.equals(\"objectClass\", \"person\") & Net::LDAP::Filter.equals(\"@NAME@\", @VAR@)\nrows = ldap.search(base: base, filter: filter)"),
        "Go": ("filter := \"(&(objectClass=person)(@NAME@=\" + @VAR@ + \"))\"\nrequest.Filter = filter\nrows, err := connection.Search(request)", "filter := \"(&(objectClass=person)(@NAME@=\" + ldap.EscapeFilter(@VAR@) + \"))\"\nrequest.Filter = filter\nrows, err := connection.Search(request)"),
    },
    "xpath": {
        "PHP": ("$rows = $xpath->query(\"//user[@NAME@='\" . @VAR@ . \"']\");", "// XPath of PHP has no variables, so the value is compared here\n$rows = [];\nforeach ($xpath->query(\"//user\") as $user) {\n    if ($xpath->evaluate(\"string(@NAME@)\", $user) === @VAR@) {\n        $rows[] = $user;\n    }\n}"),
        "Java": ("String expression = \"//user[@NAME@='\" + @VAR@ + \"']\";\nvar rows = xpath.evaluate(expression, document, XPathConstants.NODESET);", "xpath.setXPathVariableResolver(_name -> @VAR@);\nvar rows = xpath.evaluate(\"//user[@NAME@=$value]\", document, XPathConstants.NODESET);"),
        "C#": ("var rows = document.SelectNodes(\"//user[@NAME@='\" + @VAR@ + \"']\");", "// LINQ to XML, with the value compared as an ordinary text\nvar rows = XDocument.Load(path).Descendants(\"user\")\n    .Where(_ => (string)_.Element(\"@NAME@\") == @VAR@);"),
        "Python": ("rows = tree.xpath(\"//user[@NAME@='%s']\" % @VAR@)", "rows = tree.xpath(\"//user[@NAME@=$value]\", value=@VAR@)"),
        "Node.js": ("const rows = xpath.select(\"//user[@NAME@='\" + @VAR@ + \"']\", document);", "const rows = xpath.parse(\"//user[@NAME@=$value]\")\n    .select({ node: document, variables: { value: String(@VAR@) } });"),
        "Ruby": ("rows = document.xpath(\"//user[@NAME@='#{@VAR@}']\")", "rows = document.xpath(\"//user[@NAME@=$value]\", nil, { \"value\" => @VAR@ })"),
    },
    "xxe": {
        "PHP": ("$document = new DOMDocument();\n$document->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD);", "$document = new DOMDocument();\n$document->loadXML($xml, LIBXML_NONET);\nif ($document->doctype) {\n    http_response_code(400);\n    exit;\n}"),
        "Java": ("var factory = DocumentBuilderFactory.newInstance();\nvar document = factory.newDocumentBuilder().parse(request.getInputStream());", "var factory = DocumentBuilderFactory.newInstance();\nfactory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\nfactory.setXIncludeAware(false);\nvar document = factory.newDocumentBuilder().parse(request.getInputStream());"),
        "C#": ("var document = new XmlDocument { XmlResolver = new XmlUrlResolver() };\ndocument.Load(Request.Body);", "var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };\nusing var reader = XmlReader.Create(Request.Body, settings);\nvar document = new XmlDocument { XmlResolver = null };\ndocument.Load(reader);"),
        "Python": ("parser = etree.XMLParser(resolve_entities=True, load_dtd=True)\ndocument = etree.fromstring(request.data, parser)", "parser = etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)\ndocument = etree.fromstring(request.data, parser)\nif document.getroottree().docinfo.doctype:\n    abort(400)"),
        "Node.js": ("const document = libxmljs.parseXml(req.body, { noent: true });", "const document = libxmljs.parseXml(req.body, { noent: false, dtdload: false, nonet: true });"),
        "Ruby": ("document = Nokogiri::XML(request.body.read) { |config| config.noent.dtdload }", "document = Nokogiri::XML(request.body.read) { |config| config.strict.nonet }\nhalt 400 if document.internal_subset"),
    },
    "xslt": {
        "PHP": ("$stylesheet = new DOMDocument();\n$stylesheet->loadXML(str_replace(\"[value]\", @VAR@, file_get_contents(\"page.xsl\")));\n$processor = new XSLTProcessor();\n$processor->importStylesheet($stylesheet);\necho $processor->transformToXML($document);", "$stylesheet = new DOMDocument();\n$stylesheet->load(\"page.xsl\");                  // has <xsl:param name=\"value\"/>\n$processor = new XSLTProcessor();\n$processor->importStylesheet($stylesheet);\n$processor->setParameter(\"\", \"value\", @VAR@);\necho $processor->transformToXML($document);"),
        "Java": ("String xsl = template.replace(\"[value]\", @VAR@);\nvar transformer = TransformerFactory.newInstance().newTransformer(new StreamSource(new StringReader(xsl)));\ntransformer.transform(document, output);", "var factory = TransformerFactory.newInstance();\nfactory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);\nvar transformer = factory.newTransformer(new StreamSource(\"page.xsl\"));     // has <xsl:param name=\"value\"/>\ntransformer.setParameter(\"value\", @VAR@);\ntransformer.transform(document, output);"),
        "C#": ("var xsl = template.Replace(\"[value]\", @VAR@);\ntransform.Load(XmlReader.Create(new StringReader(xsl)), XsltSettings.TrustedXslt, new XmlUrlResolver());\ntransform.Transform(document, null, output);", "transform.Load(\"page.xsl\", XsltSettings.Default, null);     // has <xsl:param name=\"value\"/>\nvar arguments = new XsltArgumentList();\narguments.AddParam(\"value\", \"\", @VAR@);\ntransform.Transform(document, arguments, output);"),
        "Python": ("transform = etree.XSLT(etree.fromstring(template.replace(\"[value]\", @VAR@)))\nresult = transform(document)", "# page.xsl has <xsl:param name=\"value\"/>\ntransform = etree.XSLT(etree.parse(\"page.xsl\"), access_control=etree.XSLTAccessControl.DENY_ALL)\nresult = transform(document, value=etree.XSLT.strparam(@VAR@))"),
        "Ruby": ("stylesheet = Nokogiri::XSLT(template.sub(\"[value]\", @VAR@))\nresult = stylesheet.transform(document)", "stylesheet = Nokogiri::XSLT(File.read(\"page.xsl\"))     # has <xsl:param name=\"value\"/>\nresult = stylesheet.transform(document, Nokogiri::XSLT.quote_params([\"value\", @VAR@]))"),
    },
    "hql": {
        "Java": ("String hql = \"from @ENTITY@ e where e.@NAME@ = '\" + @VAR@ + \"'\";\nvar rows = session.createQuery(hql, @ENTITY@.class).list();", "String hql = \"from @ENTITY@ e where e.@NAME@ = :value\";\nvar rows = session.createQuery(hql, @ENTITY@.class)\n    .setParameter(\"value\", @VAR@)\n    .list();"),
        "C#": ("var rows = session.CreateQuery(\"from @ENTITY@ e where e.@NAME@ = '\" + @VAR@ + \"'\").List();", "var rows = session.CreateQuery(\"from @ENTITY@ e where e.@NAME@ = :value\")\n    .SetParameter(\"value\", @VAR@)\n    .List();"),
    },
    "sparql": {
        "Java": ("String query = \"SELECT ?s WHERE { ?s ?p ?o FILTER(str(?o) = \\\"\" + @VAR@ + \"\\\") }\";\nvar rows = QueryExecutionFactory.create(query, model).execSelect();", "var query = new ParameterizedSparqlString(\"SELECT ?s WHERE { ?s ?p ?o FILTER(str(?o) = ?value) }\");\nquery.setLiteral(\"value\", @VAR@);\nvar rows = QueryExecutionFactory.create(query.asQuery(), model).execSelect();"),
        "Python": ("rows = graph.query('SELECT ?s WHERE { ?s ?p ?o FILTER(str(?o) = \"%s\") }' % @VAR@)", "rows = graph.query(\"SELECT ?s WHERE { ?s ?p ?o FILTER(str(?o) = ?value) }\",\n    initBindings={\"value\": Literal(@VAR@)})"),
        "C#": ("var query = \"SELECT ?s WHERE { ?s ?p ?o FILTER(str(?o) = \\\"\" + @VAR@ + \"\\\") }\";\nvar rows = endpoint.QueryWithResultSet(query);", "var query = new SparqlParameterizedString(\"SELECT ?s WHERE { ?s ?p ?o FILTER(str(?o) = @value) }\");\nquery.SetLiteral(\"value\", @VAR@);\nvar rows = endpoint.QueryWithResultSet(query.ToString());"),
    },
    "odata": {
        "C#": ("var filter = \"@NAME@ eq '\" + @VAR@ + \"'\";\nvar rows = await http.GetStringAsync(service + \"?$filter=\" + filter);", "var filter = \"@NAME@ eq '\" + @VAR@.Replace(\"'\", \"''\") + \"'\";\nvar rows = await http.GetStringAsync(service + \"?$filter=\" + Uri.EscapeDataString(filter));"),
        "Java": ("String filter = \"@NAME@ eq '\" + @VAR@ + \"'\";\nvar address = URI.create(service + \"?$filter=\" + URLEncoder.encode(filter, UTF_8));", "String filter = \"@NAME@ eq '\" + @VAR@.replace(\"'\", \"''\") + \"'\";\nvar address = URI.create(service + \"?$filter=\" + URLEncoder.encode(filter, UTF_8));"),
        "Python": ("rows = requests.get(service, params={\"$filter\": \"@NAME@ eq '%s'\" % @VAR@})", "rows = requests.get(service, params={\"$filter\": \"@NAME@ eq '%s'\" % @VAR@.replace(\"'\", \"''\")})"),
        "Node.js": ("const filter = \"@NAME@ eq '\" + @VAR@ + \"'\";\nconst rows = await fetch(service + \"?$filter=\" + encodeURIComponent(filter));", "const filter = \"@NAME@ eq '\" + String(@VAR@).replaceAll(\"'\", \"''\") + \"'\";\nconst rows = await fetch(service + \"?$filter=\" + encodeURIComponent(filter));"),
        "PHP": ("$filter = \"@NAME@ eq '\" . @VAR@ . \"'\";\n$rows = file_get_contents($service . '?$filter=' . rawurlencode($filter));", "$filter = \"@NAME@ eq '\" . str_replace(\"'\", \"''\", @VAR@) . \"'\";\n$rows = file_get_contents($service . '?$filter=' . rawurlencode($filter));"),
    },
    "orm": {
        "Python": ("rows = Article.objects.filter(**request.GET.dict())", "rows = Article.objects.filter(@NAME@=request.GET.get(\"@NAME@\", \"\"))"),
        "Node.js": ("const rows = await prisma.article.findMany({ where: req.query });", "const rows = await prisma.article.findMany({ where: { @NAME@: String(req.query.@NAME@) } });"),
        "Sequelize": ("const rows = await Article.findAll({ where: req.query });", "const { Op } = require(\"sequelize\");\nconst rows = await Article.findAll({ where: { @NAME@: { [Op.eq]: String(req.query.@NAME@) } } });"),
        "Strapi": ("const rows = await strapi.entityService.findMany(\"api::article.article\", ctx.query);", "await this.validateQuery(ctx);\nconst query = await this.sanitizeQuery(ctx);\nconst rows = await strapi.entityService.findMany(\"api::article.article\", query);"),
        "Ruby": ("rows = Article.ransack(params[:q]).result", "class Article < ApplicationRecord\n  def self.ransackable_attributes(auth = nil) = [\"@NAME@\"]\n  def self.ransackable_associations(auth = nil) = []\nend\n\nrows = Article.ransack(params[:q]).result"),
    },
    "graphql": {
        "Node.js": ("@FIELD@: (_, { @NAME@ }) =>\n    db.query(\"SELECT * FROM users WHERE @NAME@ = '\" + @NAME@ + \"'\")", "@FIELD@: (_, { @NAME@ }) =>\n    db.query(\"SELECT * FROM users WHERE @NAME@ = ?\", [@NAME@])"),
        "Python": ("def resolve_@FIELD@(root, info, @NAME@):\n    return db.execute(\"SELECT * FROM users WHERE @NAME@ = '%s'\" % @NAME@)", "def resolve_@FIELD@(root, info, @NAME@):\n    return db.execute(\"SELECT * FROM users WHERE @NAME@ = ?\", (@NAME@,))"),
        "Java": ("@QueryMapping\npublic List<Map<String, Object>> @FIELD@(@Argument String @NAME@) {\n    return jdbc.queryForList(\"SELECT * FROM users WHERE @NAME@ = '\" + @NAME@ + \"'\");\n}", "@QueryMapping\npublic List<Map<String, Object>> @FIELD@(@Argument String @NAME@) {\n    return jdbc.queryForList(\"SELECT * FROM users WHERE @NAME@ = ?\", @NAME@);\n}"),
        "PHP": ("public function @FIELD@($root, array $args) {\n    return DB::select(\"SELECT * FROM users WHERE @NAME@ = '\" . $args[\"@NAME@\"] . \"'\");\n}", "public function @FIELD@($root, array $args) {\n    return DB::select(\"SELECT * FROM users WHERE @NAME@ = ?\", [$args[\"@NAME@\"]]);\n}"),
        "C#": ("public IEnumerable<User> @FIELD@(string @NAME@) =>\n    connection.Query<User>(\"SELECT * FROM users WHERE @NAME@ = '\" + @NAME@ + \"'\");", "public IEnumerable<User> @FIELD@(string @NAME@) =>\n    connection.Query<User>(\"SELECT * FROM users WHERE @NAME@ = @value\", new { value = @NAME@ });"),
        "Ruby": ("def @FIELD@(@NAME@:)\n  User.where(\"@NAME@ = '#{@NAME@}'\")\nend", "def @FIELD@(@NAME@:)\n  User.where(\"@NAME@ = ?\", @NAME@)\nend"),
    },
}

# Reading of the token as (without checking of the signature, with the weak secret, the right way)
_TOKEN_CODE = {
    "PHP": ("$claims = json_decode(base64_decode(explode(\".\", $token)[1]));", "$claims = JWT::decode($token, new Key(\"@SECRET@\", \"@ALG@\"));", "$claims = JWT::decode($token, new Key(getenv(\"JWT_SECRET\"), \"@ALG@\"));"),
    "Java": ("var claims = JWT.decode(token).getClaims();", "var claims = JWT.require(Algorithm.HMAC256(\"@SECRET@\")).build().verify(token).getClaims();", "var algorithm = Algorithm.HMAC256(System.getenv(\"JWT_SECRET\"));\nvar claims = JWT.require(algorithm).build().verify(token).getClaims();"),
    "C#": ("var claims = new JwtSecurityTokenHandler().ReadJwtToken(token).Claims;", "var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(\"@SECRET@\"));", "var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(Environment.GetEnvironmentVariable(\"JWT_SECRET\")));\nvar user = new JwtSecurityTokenHandler().ValidateToken(token, new TokenValidationParameters {\n    IssuerSigningKey = key,\n    ValidateIssuerSigningKey = true,\n    ValidAlgorithms = new[] { \"@ALG@\" },\n    ValidateLifetime = true,\n    ValidIssuer = issuer,\n    ValidAudience = audience\n}, out _);"),
    "Python": ("claims = jwt.decode(token, options={\"verify_signature\": False})", "claims = jwt.decode(token, \"@SECRET@\", algorithms=[\"@ALG@\"])", "claims = jwt.decode(token, os.environ[\"JWT_SECRET\"], algorithms=[\"@ALG@\"],\n    options={\"require\": [\"exp\"]})"),
    "Node.js": ("const claims = jwt.decode(token);", "const claims = jwt.verify(token, \"@SECRET@\");", "const claims = jwt.verify(token, process.env.JWT_SECRET, { algorithms: [\"@ALG@\"] });"),
    "Ruby": ("claims, = JWT.decode(token, nil, false)", "claims, = JWT.decode(token, \"@SECRET@\", true)", "claims, = JWT.decode(token, ENV.fetch(\"JWT_SECRET\"), true, { algorithm: \"@ALG@\" })"),
    "Go": ("token, _, err := jwt.NewParser().ParseUnverified(text, claims)", "key := []byte(\"@SECRET@\")", "key := []byte(os.Getenv(\"JWT_SECRET\"))\ntoken, err := jwt.ParseWithClaims(text, claims,\n    func(*jwt.Token) (any, error) { return key, nil },\n    jwt.WithValidMethods([]string{\"@ALG@\"}), jwt.WithExpirationRequired())"),
}

def decodeToken(token):
    """
    Returns readable content of the JSON Web Token, without its signature (Note: otherwise it could be used by anybody who sees it)

    >>> decodeToken("eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYSJ9.AAAA") == '{"alg":"HS256"}.{"user":"a"}.(signature)'
    True
    >>> decodeToken("abc") == "abc"
    True
    """

    parts = getUnicode(token or "").split('.')

    if len(parts) != 3:
        return getUnicode(token or "")

    try:
        return ".".join([getUnicode(decodeBase64(_, binary=True)) for _ in parts[:2]] + [u"(signature)"])
    except Exception:                                                      # Note: malformed one
        return u"(unreadable token)"

def describeToken(value):
    """
    Returns readable content of the token that shows the given weakness

    >>> describeToken({"kind": "alg-none-accepted", "payload": "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYSJ9.AAAA"}) == '{"alg":"none"}.{"user":"a"}.'
    True
    """

    retVal, kind = decodeToken(value.get("payload")), value.get("kind")
    secret = re.search(r"\('(.*)'\)", getUnicode(value.get("title") or ""), re.S)

    if kind == "alg-none-accepted":
        retVal = re.sub(r'("alg"\s*:\s*)"[^"]*"', r'\1"none"', retVal, count=1).replace("(signature)", "")
    elif kind == "signature-not-verified":
        retVal = retVal.replace("(signature)", "(wrong signature)")
    elif kind == "expired-accepted":
        retVal = re.sub(r'("exp"\s*:\s*)\d+', r"\g<1>1", retVal)
    elif kind == "kid-injection-confirmed":
        retVal = re.sub(r'("kid"\s*:\s*"[^"]*)', r"\1'", retVal)
    elif kind == "weak-hmac-secret" and secret:
        retVal = retVal.replace("(signature)", "(signed with '%s')" % secret.group(1))

    return retVal

def forgeToken(value):
    """
    Returns working token with the changed content (i.e. with a harmless mark), or None if the given weakness is not enough for it

    >>> token = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYSJ9.AAAA"
    >>> parseJWT(forgeToken({"kind": "alg-none-accepted", "payload": token}))["payload"] == {"user": "a", "forged": "sqlmap"}
    True
    >>> forgeToken({"kind": "expired-accepted", "payload": token}) is None
    True
    """

    data, kind = parseJWT(getUnicode(value.get("payload") or "")), value.get("kind")
    secret = re.search(r"\('(.*)'\)", getUnicode(value.get("title") or ""), re.S)

    if not data or not isinstance(data["payload"], dict):
        return None

    payload = dict(data["payload"], forged="sqlmap")

    try:
        if kind == "alg-none-accepted":
            return forgeJWT(dict(data["header"], alg="none"), payload)
        elif kind == "weak-hmac-secret" and secret:
            return forgeJWT(data["header"], payload, secret.group(1))
    except ValueError:
        pass

def isFlaw(value):
    """
    Tells if the reported finding is something to act upon (i.e. not just a remark)
    """

    return isinstance(value, dict) and bool(value.get("engine")) and value.get("severity") not in ("info", "low", "medium")

def getTechnique(value):
    """
    Returns (short name, description) of the way how the flaw was confirmed

    >>> getTechnique({"engine": "jwt", "kind": "alg-none-accepted", "title": "accepts"})[0] == "Unsigned token accepted"
    True
    """

    title = getUnicode(value.get("title") or value.get("kind") or "")

    if value["engine"] == "jwt":
        return JWT_WEAKNESSES.get(value.get("kind"), (title,))[0], "%s (%s)" % (title[:1].upper() + title[1:], getUnicode(value.get("backend") or ""))

    return title, "Back-end: %s" % getUnicode(value["backend"]) if value.get("backend") else ""

def getFlawImpact(injections, abilities=()):
    """
    Returns consequences of the (non-SQL) flaws as (kind of the score, reason for the changing of data, explanations)
    """

    kind, change, retVal = "read", None, []

    for engine in sorted(set(_["engine"] for _ in injections)):
        flaw, kinds = FLAWS[engine], set(kind_ for _ in injections if _["engine"] == engine for kind_ in _["kinds"])
        text = flaw["impact"]

        if engine == "xxe" and "XXE injection" not in kinds:
            text = flaw["expansion"]
            kind = "stop" if len(injections) == 1 else kind
        elif engine == "jwt" and any(JWT_WEAKNESSES.get(_, (None, False))[1] for _ in kinds):
            kind, change = "forge" if kind != "all" else kind, change or "With a forged token, data can be changed in the name of any user"
            if any("-injection-" in _ for _ in kinds):
                text = "%s %s" % (text, flaw["injection"])
        elif engine == "jwt":
            text = "%s %s" % (flaw["injection"], FLAWS[SQL]["impact"]) if any("-injection-" in _ for _ in kinds) else flaw["weak"]
        elif "os" in abilities and abilities["os"] == engine and flaw.get("os"):
            kind, change = "all", "Commands can be run on the server"
            text = "%s %s" % (text, flaw["os"])

        retVal.append(text)

    return kind, change, retVal

def mergeAdvisory(engines):
    """
    Returns explanation of all of the given flaws

    >>> mergeAdvisory(["sql"])["name"] == "SQL injection" and len(mergeAdvisory(["sql", "ldap"])["classification"]) == 3
    True
    """

    retVal = {"name": " and ".join(FLAWS[_]["name"] for _ in engines) if len(engines) < 3 else "%d kinds of flaws" % len(engines), "classification": [], "fix": [], "references": []}

    for engine in engines:
        for key in ("classification", "fix", "references"):
            retVal[key].extend(_ for _ in FLAWS[engine][key] if _ not in retVal[key])

    return retVal

def _quote(value):
    return getUnicode(value).replace("\\", "\\\\").replace('"', '\\"')

def _escapeFilter(value):
    """
    >>> _escapeFilter("x*)(a=*") == r"x\\2a\\29\\28a=\\2a"
    True
    """

    return re.sub(r"[\\*()\x00]", lambda _: "\\%02x" % ord(_.group(0)), value)

def _getPayload(injection):
    """
    Returns value of the parameter as sent by sqlmap
    """

    payload = next((getUnicode(_["payload"]) for _ in injection.get("data") or [] if _.get("payload")), "")
    marks = [text for _ in injection.get("data") or [] for line in (_.get("request") or {}).get("lines") or [] for kind, text in line if kind == "mark"]
    name = injection.get("parameter") or ""

    if payload.startswith("%s=" % name):
        return payload[len(name) + 1:]
    elif payload.startswith("%s[" % name) or not marks:
        return payload

    return marks[0]

def _requote(code, old, new):
    """
    Returns code with the changed quotes around of the value (Note: only the first line has them)

    >>> print(_requote("query('a=' + b)", "'", '"'))
    query(\\"a=\\" + b)
    """

    first, _, rest = code.partition("\n")
    if old == "'":
        first = first.replace("'", new and '\\"')
    elif '\\"' in first:
        first = first.replace('\\"', new)
    else:
        first = first.replace('"', new and "\\'")

    return first + _ + rest

def getFlawRemedy(injection, target, options, info, detected=None, language=None, tables=()):
    """
    Returns explanation of the (non-SQL) flaw along with the vulnerable and fixed code, and the further steps

    >>> result = getFlawRemedy({"engine": "ldap", "place": "GET", "parameter": "uid", "kinds": [], "data": [{"payload": "uid=x*)(a=*"}]}, {"url": "http://www.target.com/?uid=x", "data": None}, {}, {}, "Python")
    >>> result["language"] == "Python" and "escape_filter_chars(uid)" in result["flaw"]["after"]
    True
    """

    engine, place, parameter = injection["engine"], injection.get("place") or "", injection.get("parameter") or ""
    backend, kinds = getUnicode(injection.get("backend") or ""), injection.get("kinds") or []
    flaw, name = FLAWS[engine], parameter.split(" ")[-1]
    path = re.sub(r"\A\w+://[^/?#]*|[?#].*", "", getUnicode(target["url"])) or "/"
    value, payload = getValue(target, injection, options) or "x", _getPayload(injection)
    codes, entity, field, steps = _CODE.get(engine), "User", None, []
    assign = True                                                          # Note: value is first put into a variable

    if engine == "nosql":
        dbms = next((_ for _ in _QUERY_DBMSES if _ in backend), None)
        title, why = "The query is glued together with the value", "A quote inside of the value ends the text early, and the rest of the value becomes a part of the query."
        if dbms:
            head, tail, mark, calls = _QUERY_DBMSES[dbms]
            head = head.replace("@NAME@", name)
            codes = dict((_, (calls[_][0].replace("@QUERY@", '"%s" + @VAR@ + "%s"' % (head, tail)), calls[_][1].replace("@QUERY@", '"%s"' % (head.rstrip("'") + mark + tail[1:])))) for _ in calls)
            normal, attack, fixed = (head, value, tail), (head, payload, tail), (head.rstrip("'"), mark, tail[1:])
        elif "$where" in backend:
            codes = _CODE["where"]
            normal, attack, fixed = ("this.%s == '" % name, value, "'"), ("this.%s == '" % name, payload, "'"), ("{\"%s\": {\"$eq\": " % name, '"..."', "}}")
            title, why = "The value becomes a part of the JavaScript run by the database", "A quote inside of the value ends the text early, and the rest of the value is run as a code."
        elif re.search(r"(?i)elastic|solr|lucene|opensearch", backend):
            codes = _CODE["lucene"]
            normal, attack, fixed = ("%s:" % name, value, ""), ("%s:" % name, payload, ""), ("{\"match\": {\"%s\": " % name, '"..."', "}}")
            title, why = "The value becomes a part of the search expression", "Words and characters like *, OR and : have a special meaning there, so the value can ask for anything."
        else:
            match = re.search(r"\[(\$\w+)\]=(.*)\Z|\"(\$\w+)\"\s*:\s*\"?([^\"}]*)", payload, re.S)
            operator = '{"%s": "%s"}' % (match.group(1) or match.group(3), (match.group(2) if match.group(1) else match.group(4))[:40]) if match else payload
            normal, attack, fixed = ("{\"%s\": " % name, '"%s"' % value, "}"), ("{\"%s\": " % name, operator, "}"), ("{\"%s\": {\"$eq\": " % name, '"..."', "}}")
            title, why = "The value can be an object instead of a text", "Nothing checks its type, so an operator of the database (e.g. $ne, i.e. \"is not\") gets in, and the condition is always true."
            steps.append(("Refuse operators for the whole application", "Requests never need names starting with $. This removes them before the code sees them.", {"Node.js": "// npm install express-mongo-sanitize (Express 4 only)\napp.use(mongoSanitize());\n\n// Mongoose\nmongoose.set(\"sanitizeFilter\", true);", "PHP": "array_walk_recursive($_GET, fn(&$_, $key) => str_starts_with((string) $key, '$') && exit(http_response_code(400)));"}))
            steps.append(("Turn off JavaScript inside of the database", "Operators like $where are rarely needed, while they let the attacker run a code.", "# mongod.conf\nsecurity:\n  javascriptEnabled: false"))

    elif engine == "graphql":
        match = re.search(r"\A(\w+)\.(\w+)\((\w+):\)", parameter)
        field, name = (match.group(2), match.group(3)) if match else ("user", "name")
        assign, path = False, path if path != "/" else "/graphql"
        match = re.search(r'\b%s\s*:\s*"((?:[^"\\]|\\.)*)"' % re.escape(name), payload)
        value, payload = "x", match.group(1) if match else "' OR '1'='1"
        head = "SELECT * FROM users WHERE %s = '" % name
        normal, attack, fixed = (head, value, "'"), (head, payload, "'"), (head[:-1], "?", "")
        title, why = "The resolver glues the argument into the database query", "GraphQL only checks that it is a text. A quote inside of it ends the text of the query early, and the rest becomes SQL."
        if "NoSQL injection" in kinds:
            codes = {"Node.js": ("%s: (_, { %s }) =>\n    collection.find({ $where: \"this.%s == '\" + %s + \"'\" }).toArray()" % (field, name, name, name), "%s: (_, { %s }) =>\n    collection.find({ %s: { $eq: String(%s) } }).toArray()" % (field, name, name, name)), "Python": ("def resolve_%s(root, info, %s):\n    return collection.find({\"$where\": \"this.%s == '%%s'\" %% %s})" % (field, name, name, name), "def resolve_%s(root, info, %s):\n    return collection.find({\"%s\": {\"$eq\": str(%s)}})" % (field, name, name, name))}
            head = "this.%s == '" % name
            normal, attack, fixed = (head, value, "'"), (head, payload, "'"), ("{\"%s\": {\"$eq\": " % name, '"..."', "}}")
        steps.append(("Turn off introspection in production", "It hands over the whole list of queries and their arguments to anybody who asks. Mistakes are still there, just harder to find.", {"Node.js": "new ApolloServer({ typeDefs, resolvers, introspection: process.env.NODE_ENV !== \"production\" });", "Java": "# application.properties\nspring.graphql.schema.introspection.enabled=false", "C#": "builder.Services.AddGraphQLServer().AllowIntrospection(false);", "Python": "schema_view = GraphQLView.as_view(schema=schema, validation_rules=(DisableIntrospection,))", "PHP": "DocumentValidator::addRule(new DisableIntrospection(DisableIntrospection::ENABLED));"}))

    elif engine == "ldap":
        name = {"q": "cn", "search": "cn", "name": "cn", "user": "uid", "username": "uid", "login": "uid", "email": "mail"}.get(name.lower(), name)
        name = name if re.search(r"\A[A-Za-z][\w-]*\Z", name) else "uid"
        head, tail = "(&(objectClass=person)(%s=" % name, "))"
        normal, attack, fixed = (head, value, tail), (head, payload, tail), (head, _escapeFilter(payload), tail)
        title, why = "The value is pasted into the LDAP filter as it came", "Parentheses and * have a special meaning there. When escaped, the very same value is just a name that nobody has."

    elif engine == "xpath":
        name = name if re.search(r"\A[A-Za-z]\w+\Z", name) else "name"
        name = "name" if re.search(r"(?i)\A(query|search|filter|term|keyword)\Z", name) else name
        head, tail = "//user[%s='" % name, "']"
        normal, attack, fixed = (head, value, tail), (head, payload, tail), ("//user[%s=" % name, "$value", "]")
        title, why = "The value is pasted into the XPath expression as it came", "A quote inside of the value ends the text early, and the rest of the value becomes a part of the expression."

    elif engine == "ssti":
        backend = re.sub(r"\A.+\(probable (.+)\)\Z", r"\1", backend)
        template = next((_ for _ in _TEMPLATES if _[0].lower() in backend.lower()), _TEMPLATES[0])
        codes = {template[1]: template[2:4]}
        normal, attack, fixed = (template[4], value, ""), (template[4], payload, ""), (template[4], template[5], "")
        title, why = "The template is made out of the value", "Whatever the value has inside of %s is run by the server. A value passed to the template as data is only shown." % {"Freemarker": "${...}", "Mako": "${...}", "Spring": "${...}", "Struts": "%{...}", "ERB": "<%= ... %>", "EJS": "<%= ... %>", "Eta": "<%= ... %>", "Lodash": "<%= ... %>", "doT": "{{= ... }}", "Smarty": "{...}", "Pug": "#{...}", "Velocity": "#set(...) and similar"}.get(template[0], "{{ ... }}")
        if template[0] == "Struts":
            codes = {"Java": ("<!-- pom.xml -->\n<dependency>\n    <groupId>org.apache.struts</groupId>\n    <artifactId>struts2-core</artifactId>\n    <version>2.3.31</version>\n</dependency>", "<!-- pom.xml (take the newest one from https://struts.apache.org) -->\n<dependency>\n    <groupId>org.apache.struts</groupId>\n    <artifactId>struts2-core</artifactId>\n    <version>6.7.4</version>\n</dependency>")}
            normal, attack, fixed = ("Content-Type: ", "multipart/form-data", ""), ("Content-Type: ", payload, ""), ("Content-Type: ", "(refused)", "")
            title, why = "This version of Struts has a known hole", "A malformed header ends up inside of an error message, which is then run as an expression. Only an update helps."
            assign = False
        steps.append(("Change the secrets", "Keys and passwords from the settings of the application could have been read already, so replace them all once this is fixed.", None))

    elif engine == "xxe":
        assign, name = False, "xml"
        text = getUnicode(target["shown"]["data"] if target.get("shown") else target.get("data") or "")
        declaration, body = re.search(r"(?s)\A(\s*<\?xml.*?\?>)?(.*)", text or "").groups()
        match = re.search(r"<!DOCTYPE.*?\]>|<!DOCTYPE[^>]*>|<xi:include[^>]*>", payload, re.S)
        normal, attack, fixed = ("", (text or "")[:300], ""), (declaration or "", re.sub(r"\s+", " ", match.group(0) if match else payload)[:300], " %s" % body.strip()[:200]), ("", "(document with a DOCTYPE is refused)", "")
        title, why = "The XML parser loads whatever the document asks for", "Entity is a shortcut for some other text, and an external one takes that text out of a file or an address. The parser has to be told not to do that."
        steps.append(("Limit where the server can connect to", "The same flaw lets the attacker send requests from the server (e.g. to the address with the credentials of the cloud). Allow only what is needed.", "# Metadata of the cloud should not be reachable by the application\niptables -A OUTPUT -d 169.254.169.254 -m owner --uid-owner www-data -j REJECT"))

    elif engine == "xslt":
        head, tail = "<xsl:value-of select=\"", "\"/>"
        if payload.lstrip().startswith("<"):
            head, tail = "<p>", "</p>"
        normal, attack, fixed = (head, value, tail), (head, payload, tail), ("<xsl:value-of select=\"", "$value", "\"/>")
        title, why = "The stylesheet is made out of the value", "Stylesheet is a program, so the value is run by the server. A value passed as a parameter is only shown."

    elif engine == "hql":
        entity = next((_ for _ in tables if re.search(r"\A[A-Z]\w*\Z", _)), "User")
        name = name if re.search(r"\A[A-Za-z]\w+\Z", name) else "name"
        head, tail = "from %s e where e.%s = '" % (entity, name), "'"
        normal, attack, fixed = (head, value, tail), (head, payload, tail), (head[:-1], ":value", "")
        title, why = "The value is pasted into the HQL query as it came", "A quote inside of the value ends the text early, and the rest of the value becomes a part of the query."

    elif engine == "sparql":
        head, tail = "SELECT ?s WHERE { ?s ?p ?o FILTER(str(?o) = \"", "\") }"
        normal, attack, fixed = (head, value, tail), (head, payload, tail), (head[:-1], "?value", tail[1:])
        title, why = "The value is pasted into the SPARQL query as it came", "A quote inside of the value ends the text early, and the rest of the value becomes a part of the query."

    elif engine == "odata":
        name = name[:1].upper() + name[1:] if re.search(r"\A[A-Za-z]\w+\Z", name) else "Name"
        head, tail = "$filter=%s eq '" % name, "'"
        normal, attack, fixed = (head, value, tail), (head, payload, tail), (head, payload.replace("'", "''"), tail)
        title, why = "The value is pasted into the $filter as it came", "A quote inside of the value ends the text early. When doubled, it is just a character, and the very same value matches nothing."

    elif engine == "orm":
        framework = next((_ for _ in ("Prisma", "Sequelize", "Strapi") if _ in backend), None)
        chosen = "Node.js" if framework else "Ruby" if "Ransack" in backend else "Python"
        assign, codes = False, {chosen: codes.get(framework, codes[chosen])}
        name = re.sub(r"__[a-z]+\Z|_(cont|eq|start|end|matches|gteq|lteq|gt|lt|in)\Z", "", ([_ for _ in re.findall(r"[^\[\]]+", name) if not re.search(r"\A(\$.*|equals|not|in|notIn|contains|startsWith|endsWith|gte?|lte?)\Z", _)] or ["name"])[-1])
        name = name if re.search(r"\A[A-Za-z]\w*\Z", name) else "name"
        payload = next((getUnicode(_["payload"]) for _ in injection.get("data") or [] if _.get("payload")), payload)      # Note: has all of the parameters
        payload = (payload.replace("&", ", ") if chosen == "Python" else payload)[:300]
        head, tail = {"Python": ("Article.objects.filter(", ")"), "Node.js": ({"Sequelize": "Article.findAll({ where: ", "Strapi": "findMany(\"api::article.article\", { "}.get(framework, "prisma.article.findMany({ where: "), " })"), "Ruby": ("Article.ransack(", ")")}[chosen]
        normal, attack, fixed = (head, "%s=%s" % (name, value), tail), (head, payload, tail), (head, "%s=" % name, "..." + tail)
        title, why = "The request chooses the names used by the filter", "Values are sent to the database in a safe way, but names are not checked at all. A name can hold another field, a comparison (e.g. \"starts with\") or a related record, so the number of shown records answers any question about the data."
        if framework == "Strapi":
            steps.append(("Update Strapi", "Versions before 4.8.0 have this flaw in the generated API itself (CVE-2023-22894), so nothing has to be wrong in your own code. Update to the latest version.", None))
        elif framework == "Sequelize":
            steps.append(("Turn off the operator aliases", "Versions before 5 turn names like $like into operators. Update, and don't use the option operatorsAliases.", None))
        steps.append(("Change the secrets", "Passwords and tokens stored in the database could have been read already, so replace them once this is fixed.", None))

    else:
        assign, name = False, "token"
        content = _getPayload(injection)
        match = re.search(r'"alg"\s*:\s*"(\w+)"', content)
        algorithm = match.group(1) if match and match.group(1).lower() != "none" else "HS256"
        secret = next((re.search(r"\(\'(.*)\'\)", getUnicode(_.get("title") or ""), re.S) for _ in injection.get("data") or [] if "secret" in getUnicode(_.get("technique") or "").lower()), None)
        secret = secret.group(1) if secret else None
        unverified = any(_ in kinds for _ in ("alg-none-accepted", "signature-not-verified")) or not secret
        codes = dict((_, [part.replace("@ALG@", algorithm).replace("@SECRET@", _quote(secret or "")) for part in (_TOKEN_CODE[_][0 if unverified else 1], _TOKEN_CODE[_][2])]) for _ in _TOKEN_CODE)
        for _ in codes:
            if algorithm.startswith("HS"):
                codes[_] = [part.replace("HMAC256", "HMAC%s" % algorithm[2:]) for part in codes[_]]
            else:                                                          # Note: signed with a private key, hence checked with the public one
                for old, new in (('Algorithm.HMAC256(System.getenv("JWT_SECRET"))', "Algorithm.%s(publicKey)" % ("RSA%s" % algorithm[2:] if algorithm.startswith("RS") else "ECDSA%s" % algorithm[2:])), ('new SymmetricSecurityKey(Encoding.UTF8.GetBytes(Environment.GetEnvironmentVariable("JWT_SECRET")))', "publicKey"), ("JWT_SECRET", "JWT_PUBLIC_KEY")):
                    codes[_] = [part.replace(old, new) for part in codes[_]]
        parts = content.split("}.")
        claims = "%s}" % parts[1] if len(parts) > 2 else '{"user":"guest"}'
        normal, attack, fixed = ('{"alg":"%s"}.%s.' % (algorithm, claims), "signature", ""), ("", '{"alg":"none"}' if "alg-none-accepted" in kinds else '{"alg":"%s"}' % algorithm, ".%s.%s" % (re.sub(r'("(?:user\w*|sub|name|role|login)"\s*:\s*)"[^"]*"', r'\1"admin"', claims), "" if "alg-none-accepted" in kinds else "(signed with '%s')" % secret if secret else "anything")), ("", "(refused, the signature is not right)", "")
        title, why = ("The signature of the token is not really checked", "The content of the token is only encoded, so anybody can change it. The signature is the only thing that shows who made it.") if unverified else ("The secret used for signing is easy to guess", "It was found with a list of common passwords, without asking the server anything. Whoever has it can sign any token.")
        if algorithm.startswith("HS"):
            steps.append(("Change the secret", "Long and random, and out of the source code. All users will have to log in again, and that is good, as tokens forged so far stop working too.", "# at least 32 random bytes\nexport JWT_SECRET=\"$(openssl rand -base64 48)\""))
        if any("-injection-" in _ for _ in kinds):
            steps.append(("Don't trust the content of the token either", "A value from inside of the token is pasted into an SQL statement. Use a parameterized query there too, and look up the key ('kid') in a fixed list.", {"Python": "key = KEYS.get(jwt.get_unverified_header(token).get(\"kid\"))\nif key is None:\n    abort(401)", "Node.js": "const key = KEYS.get(jwt.decode(token, { complete: true }).header.kid);\nif (!key)\n    return res.status(401).end();", "PHP": "$claims = JWT::decode($token, [\"key1\" => new Key($secret, \"%s\")]);     // picked by 'kid'" % algorithm}))
        if "expired-accepted" in kinds:
            steps.append(("Let tokens expire", "An expired token was accepted, so a stolen one works forever. Give them some 15 minutes, and check 'exp' each time.", None))

    if engine in ("xpath", "hql", "sparql", "odata"):                      # Note: payload tells what is really around of the value
        quote, match = head[-1], re.search(r"\A[^'\"]*(['\"])(\)?)", payload)
        found = match.group(1) if match else ""

        if engine == "xpath" and match and match.group(2):
            head, tail, fixed = "//user[contains(%s,'" % name, "')]", ("//user[contains(%s," % name, "$value", ")]")
            pairs = (("[@NAME@='", "[contains(@NAME@,'"), ("']", "')]"), ("[@NAME@=$value]", "[contains(@NAME@,$value)]"), ('$xpath->evaluate("string(@NAME@)", $user) === @VAR@', 'str_contains($xpath->evaluate("string(@NAME@)", $user), @VAR@)'), ('(string)_.Element("@NAME@") == @VAR@', '((string)_.Element("@NAME@") ?? "").Contains(@VAR@)'))
            for old, new in pairs:
                codes = dict((_, [part.replace(old, new) for part in codes[_]]) for _ in codes)

        if found != quote:
            codes = dict((_, [_requote(part, quote, found) if i == 0 or engine == "odata" else part for i, part in enumerate(codes[_])]) for _ in codes)
            head, tail = head[:-1] + found, found + tail[1:]
            if engine == "odata" and found:
                fixed = (head, payload.replace(found, found * 2), tail)

        if not found:
            why = "Nothing checks that the value is a number, so the rest of it becomes a part of the %s." % ("expression" if engine == "xpath" else "query")

        normal, attack = (head, value, tail), (head, payload, tail)

    languages = [_ for _ in LANGUAGES if _ in codes]
    chosen = next((_ for _ in (language, detected, "PHP" if "WordPress" in (language, detected) else None, "Java" if engine in ("hql", "sparql") else "C#" if engine == "odata" else "Node.js") if _ in codes), languages[0])
    before, after = codes[chosen]

    if engine == "ssti" and len(languages) == 1:                           # Note: told by the template engine itself
        detected = chosen

    if assign:
        var = getVariable(parameter, place)
        var = "$%s" % var if chosen == "PHP" else var
        source = getSource(chosen, place, parameter)
        prefix = {"PHP": "%s = %s;", "Java": "String %s = %s;", "C#": "var %s = %s;", "Node.js": "const %s = %s;", "Go": "%s := %s"}.get(chosen, "%s = %s") % (var, source)
        before, after = ["%s\n%s" % (prefix, _.replace("@VAR@", var)) for _ in (before, after)]

    before, after = [_.replace("@NAME@", name).replace("@ENTITY@", entity).replace("@FIELD@", field or "") for _ in (before, after)]

    retVal = []
    masks = " ".join("--include='*.%s'" % _ for _ in {"PHP": ("php",), "Java": ("java", "jsp"), "C#": ("cs", "cshtml"), "Python": ("py",), "Node.js": ("js", "ts"), "Ruby": ("rb",), "Go": ("go",)}.get(chosen, ("*",)))
    retVal.append({"title": "Look for the same mistake elsewhere", "text": "Where there is one, there are usually more. This lists the suspicious lines of the source code.", "code": "grep -rniE %s '%s' ." % (masks, _SIBLINGS[engine].replace("'", "'\\''"))})
    retVal.extend({"title": title_, "text": text, "code": code.get(chosen) if isinstance(code, dict) else code} for title_, text, code in steps)

    rule = check = None
    if engine == "xxe":
        rule = "SecRule REQUEST_FILENAME \"@contains %s\" \\\n    \"id:1008911, phase:2, t:none, t:urlDecodeUni, t:normalizePath, t:lowercase, deny, status:403, log, msg:'XXE (temporary rule)', chain\"\n    SecRule REQUEST_BODY \"@rx (?i)<!(?:DOCTYPE|ENTITY)|XInclude\"" % path.lower() if re.search(r"\A/[\w./~-]*\Z", path) else None
    elif engine == "nosql" and "[$" in payload:
        rule = "SecRule ARGS_NAMES \"@rx \\[\\$\" \\\n    \"id:1008912, phase:2, t:none, t:urlDecodeUni, deny, status:403, log, msg:'NoSQL operator (temporary rule)'\""
    elif _MARKS.get(engine, (None,))[0]:
        check, rule = "@rx %s" % _MARKS[engine][0], None
        rule = getRule(place, parameter, check, path, flaw["name"], 1008913 + sorted(_MARKS).index(engine))

    if rule:
        retVal.append({"title": "Block it until then%s" % ("" if engine == "xxe" else " (parameter %s)" % parameter), "text": "Can't change the code today? This rule for ModSecurity (Apache, nginx, IIS) refuses what the attack needs. It can refuse some ordinary values too, so use it only to buy some time.", "code": rule})

    if engine == "xxe":
        text, code = "Files that the application can read could have been taken already. Look for unusual XML documents sent to %s, and change the passwords and keys stored in the settings of the server." % path, None
    elif engine == "jwt":
        text, code = "A forged token looks just like a real one, so look for actions of administrators from unknown addresses.", None
    elif engine == "graphql" or place != "GET":
        text, code = "Somebody else could have found it before you. Values sent this way are usually not a part of the access log, so look for an unusual number of requests to %s from the same address." % path, None
    else:
        server = "nginx" if "nginx" in (info.get("TECHNOLOGY") or "").lower() else "apache2"
        text = "Somebody else could have found it before you. Look for such requests from unknown addresses (those of this scan are there too). If there are any, treat the data as leaked."
        code = "grep -aiE \"[?&]%s[^ &]*(%s)\" /var/log/%s/access.log*" % (re.escape(parameter), _MARKS[engine][1].replace("$", "\\$"), server) if re.search(r"\A[\w.-]+\Z", parameter) else None
    retVal.append({"title": "Check if it was already used", "text": text, "code": code})

    return {
        "language": chosen, "detected": detected, "languages": languages, "steps": retVal,
        "flaw": {
            "parameter": parameter, "place": place, "kind": engine, "engine": engine, "title": title, "why": why, "exact": False,
            "normal": [("", normal[0]), ("mark", normal[1]), ("", normal[2])],
            "attack": [("", attack[0]), ("mark", attack[1]), ("", attack[2])],
            "fixed": [("", fixed[0]), ("mark", fixed[1]), ("", fixed[2])],
            "before": before, "after": after,
        },
    }
