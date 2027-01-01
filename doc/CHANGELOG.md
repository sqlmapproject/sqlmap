# Version 2.0 (2027-01-01)

* [View changes](https://github.com/sqlmapproject/sqlmap/compare/1.10...2.0)
* [View issues](https://github.com/sqlmapproject/sqlmap/milestone/12?closed=1)

## Injection techniques

* Added the switch `--nosql`. It tests for NoSQL injection. It also dumps the data that it finds.
* Added the switch `--xpath`. It tests for XPath injection.
* Added the switch `--ldap`. It tests for LDAP injection.
* Added the switch `--ssti`. It tests for server-side template injection. It also covers Struts2 and OGNL.
* Added the switch `--graphql`. It tests for GraphQL injection.
* Added the switch `--hql`. It tests for HQL and JPQL (Hibernate ORM) injection.
* Added the switch `--sparql`. It tests for SPARQL injection in triple stores (Apache Jena, Virtuoso, Blazegraph, GraphDB). It confirms the finding with a SPARQL-only construct and then blindly dumps the predicates and the triple objects of the default graph.
* Added the switch `--odata`. It tests for OData `$filter` injection (Microsoft OData, Apache Olingo). It confirms the finding with an OData-only function, tells the versions apart, and blindly dumps the entities, including the properties that the endpoint does not return.
* Added the switch `--orm`. It tests for ORM filter leaks (Django, Prisma, Sequelize, Strapi, Ransack), where the names of the request parameters choose the field, the operator and the relation used by a filter. There is no SQL injection, but sqlmap reads the fields that the application never shows (e.g. password hashes and tokens), also from the related records.
* Added the switch `--xslt`. It tests for XSLT injection. The engine names itself in the response. sqlmap then dumps the XML document that the stylesheet transforms. It also reads the files that the engine can reach. When the engine exposes an extension bridge (PHP `php:function` or the Xalan `java:` namespace), sqlmap reads any file through it, and with `--os-cmd` or `--os-shell` it runs operating system commands.
* Added the switch `--xxe`. It tests for XML External Entity injection. It uses in-band, error-based, and out-of-band channels. The options `--oob-server` and `--oob-token` set your own out-of-band server.
* Added the switch `--jwt`. It examines JSON Web Tokens for weak keys and for injection in the claims.
* sqlmap now offers to get around a WAF/IPS on its own. Once it identifies one and the ordinary payloads come back blocked, it drops the scanner fingerprint and tries the tamper scripts that suit that WAF, and it keeps the first one that brings the injection back.

## User interfaces

* Rewrote the switch `--gui`. It used to be a window with a form for the options. It is now a complete application in the web browser, for everything from the first request to the final report. It is served only from your own computer, and a token protects it. It needs no additional packages. It has a light and a dark theme.
* A scan starts from whatever you have: a URL, a raw HTTP request, a command from "Copy as cURL" in the browser, a sqlmap command, a configuration file, or a database address. `--gui` also opens recorded traffic (HAR, Burp) and OpenAPI specifications, and it asks which of the hosts and requests to test.
* Each finding in `--gui` comes with an explanation in plain words: the path of the attack, the request with the payload marked in it, what is within reach, and the CVSS score (3.1 and 4.0) with the reason for each metric. The score counts only what the scan has shown.
* `--gui` shows how to fix the flaw: the vulnerable statement (the real one, when the database gives it), the vulnerable and the fixed code in the language of the site, and the further steps (e.g. a temporary WAF rule). One click checks if the flaw can still be found. The answer is 'Not found anymore', because a filter can hide the flaw too, or 'Couldn't tell' when the page looks different, asks for a login, or refuses the requests.
* `--gui` has a browser for the data. Pick a database and a table, filter the rows with a condition, look for columns in all databases, crack the hashes, and save the rows as CSV or JSON. Only what you open is retrieved from the target. It can also run SQL queries, read files, and run commands, where the target allows that.
* `--gui` makes evidence and reports: the proof with its requests and responses, the finding as Markdown for a ticket, a report in one HTML file, and one report on all of the targets.
* All of that also works for the flaws other than SQL injection (e.g. LDAP injection, template injection, XXE, ORM filter leak, or a weak JSON Web Token), and one scan can look for several of them.
* Rewrote the switch `--tui`. It offers the same scans, findings, fixes, data, and reports inside of the terminal (e.g. over SSH).
* `--gui` and `--tui` store each scan (the results, the log, the date and the version). A stored scan can be opened and reported at any time, without a new request to the target. A finding stays, with its date, also when a later scan does not find it. The files are in the directory `.scans` of the output directory, only the current user can read them, and they hold the used options (e.g. cookies) and the retrieved data. A target can be forgotten, and `--purge` removes everything.

## Speed

* Added the switch `--timeless`. It reads each blind bit from the HTTP/2 response order. It does not use a delay. sqlmap calibrates the target first, and it uses the usual time-based technique if the target does not support it.
* Added the switch `--multi-bit`. On a page that renders rows, one request reads a bit from each row that comes back instead of only one bit.
* Added set-membership (Huffman) retrieval for blind dumps. It needs fewer requests for each character. Use `--no-huffman` to stop it.
* Made the blind dumps faster. sqlmap learns how long the values of each column are and which values repeat, so it guesses the end of a value and the likely next characters. On our test targets this took a third to a half fewer requests.
* Added keyset (seek) pagination for blind table dumps. Use `--no-keyset` to stop it.
* Added parallel retrieval of values in blind mode. Each thread retrieves a different value.
* Made Keep-Alive the default. Use the switch `--no-keep-alive` to stop it.
* Added the reuse of HTTP/2 connections.
* Added the switch `--lengths`. It compares the pages only by the content length.
* Made the HashDB operations faster.
* Made the processing of large pages much faster. Also, large Burp logs (`-l`), request files (`-r`) with big JSON bodies, and pages made to slow sqlmap down no longer take minutes to process.
* Made the tamper script `luanginxmore` much faster.

## Targets and results

* Added the option `--openapi`. It makes the list of targets from an OpenAPI or Swagger document. The options `--openapi-base` and `--openapi-tags` limit that list.
* Added the switch `--mine-params`. It finds hidden GET parameters.
* Added the switch `--proof`. It proves the exploitation of each injection point that it finds. It also writes the proof to the file `proof.md`, in Markdown. It quotes the requests, and the part of the response with the answer of the database.
* Added the option `--report-json`. It writes the results of the run to a JSON file.
* Added the switch `--procs`. It retrieves the stored procedures and their source code.
* Added the switch `--links`. It enumerates the database links (Microsoft SQL Server linked servers and Oracle database links).
* Added the switch `--audit`. It audits the security configuration of MySQL, PostgreSQL, Microsoft SQL Server, and Oracle.
* Added the switch `--browser`. It uses a headless browser to pass the anti-bot challenges. sqlmap solves the Anubis challenges on its own.
* Added the option `--auth-refresh`. It runs a script that refreshes the authentication when the target answers with HTTP 401.
* The option `-l` now also reads HAR logs (e.g. from ZAP or a browser).
* The option `-T` now also limits the `--graphql` dumps.
* sqlmap now suggests the closest option for a mistyped one, and warns about each parameter from `-p` that is not in the request.
* Added JSONL as a dump format.
* Added the cracking of newer password hashes: bcrypt, SHA-256 and SHA-512 crypt, PBKDF2 (Django, Werkzeug, and ASP.NET Identity), scrypt (Werkzeug, only on Python 3), PostgreSQL SCRAM, MySQL `caching_sha2_password`, and Oracle 12c.
* Added the use of sqlmap as a library.
* Added experimental support for gRPC-Web (text) requests.
* Added the switch `--skip-xmlencode`. It stops the safe encoding of the payloads in SOAP/XML data.
* Improved the crawler. It now finds the endpoints in JavaScript files.

## Back-end DBMS

* Added support for SAP HANA.
* The switches `--search`, `--comments`, and `--roles` now work on SAP MaxDB.
* Added support for Snowflake.
* Added support for Google Cloud Spanner.
* Added support for DuckDB and Trino as forks.
* Added the switch `--esperanto`. It enumerates a back-end DBMS that sqlmap cannot identify.
* Added XQuery support to the switch `--xpath`. XQuery is a superset of XPath, so the same injection point gives more. On a back-end that supports it, sqlmap reads a file through `unparsed-text()`.
* Added error-based payloads for CUBRID, InterSystems Cache, Virtuoso, H2, Firebird, Vertica, SAP HANA, and Microsoft Access.
* Added time-based payloads for CUBRID and Microsoft Access.
* Added a boolean-based blind payload for the MySQL ORDER BY clause.
* The option `--suffix` now also applies to the DNS exfiltration queries.
* Added out-of-band DNS channels for H2 and ClickHouse.
* The option `--dns-domain` now also accepts the value `interactsh`. sqlmap then uses a public interactsh server, so you do not need your own domain. It needs the optional package `pycryptodome`.
* Added PostgreSQL command execution through a PL extension.
* Added the running of non-query statements without stacked queries through a gadget. On PostgreSQL, when the `dblink` extension is there and the current user can run it, `--sql-query`, `--file-write`, `--os-cmd`, and `--os-shell` now work from a plain (e.g. boolean-based) injection point.
* Added file read and file write support for SQLite through the `fileio` extension functions `readfile` and `writefile`.
* Added file write support for SQLite without that extension. With stacked queries, `--file-write` puts the content inside a new SQLite database file, which is enough for PHP code.
* Added file write support for PostgreSQL without stacked queries and without the `dblink` extension. The switch `--file-read` without stacked queries now also reads files outside the data directory on PostgreSQL 9.4 to 10.
* Added file read support for HSQLDB and DuckDB.
* Added error signatures for PostgreSQL, MySQL, TiDB, and Informix messages that do not carry the name of the driver.
* Added the data access and the security type of a routine to the output of `--procs` on MySQL and PostgreSQL, so a routine that runs as its definer or that modifies data stands out.
* Added stacked query payloads for Microsoft SQL Server and Sybase that carry no semicolon, so a filtered semicolon alone no longer hides the technique.
* Added the error signatures that tell the MySQL and the PostgreSQL forks apart: Doris, StarRocks, CockroachDB, YugabyteDB, OpenGauss, DuckDB, and Trino. These forks keep the wording of the engine that they come from, so only a leaked driver package or an engine-internal source reference gives them away.
* Made the fingerprinting payloads friendlier to a WAF, so the version detection survives where it used to get blocked.
* Added the tamper scripts `blindbinary`, `bodypadding` (hides the payload behind 128 KB of junk data, because many WAFs check only the start of a request body), `castprefix`, `dollarquote`, `infoschema2innodb`, `mid2leftright`, `mssqlnosemicolon`, `odbcbrace`, `oraclequote`, `quote2ltat`, `sign`, `sleep2hex`, `uniontable`, `unionvalues`, and `unionvaluesrow`.

## Fewer dependencies

* Added an HTTP/2 client. It uses only the standard library.
* Added WebSocket support. It uses only the standard library.
* Added the decoding of Brotli and Zstandard responses. It uses only the standard library.
* Added Kerberos and Negotiate authentication. It uses only the standard library.
* Added NTLM authentication. This removed a deprecated third-party library.
* The option `-d` now works for many DBMSes without a third-party driver. sqlmap has its own small clients for them, and it uses them when the driver is missing.
* Rewrote the Keep-Alive handler. This removed the third-party package `keepalive`.
* Removed the third-party packages `beautifulsoup`, `multipart`, `odict`, and `prettyprint`.
* Replaced SocksiPy with PySocks.

## Security

* Removed all use of `pickle`. sqlmap now uses JSON for the session data and for the other serialized data.
* The REST API now requires authentication credentials.
* Put the option `--eval` behind the environment variable `SQLMAP_UNSAFE_EVAL`.
* Put the option `--alert` behind the environment variable `SQLMAP_UNSAFE_ALERT`.
* The REST API server now refuses the options that write to a file of your choice (`dumpFile`, `harFile`, `resultsFile`, and `trafficFile`) and the option `msfPath`. A client with a password could use them to run its own code on the server.
* Hardened the Brotli and the Zstandard decoders against hostile input.
* The target can no longer send control characters (e.g. escape sequences) to your terminal.
* sqlmap no longer sends the credentials to a different host after a redirection.
* The option `--tor-type` no longer accepts the value `HTTPS`. It used to end as SOCKS4, so the name of the target was resolved outside of Tor.

## Correctness

* sqlmap now ends with the exit code 1 when a run fails (e.g. it cannot connect to the target, or a parameter from `-p` is not in the request). It was 0. A run that finds no injection still ends with 0.
* The environment variables for switches (e.g. `SQLMAP_PURGE`) now accept `0` and `false`. Such a value used to turn the switch on.
* sqlmap no longer loses the retrieved data when the session file is locked, when the disk is full, or after Ctrl+C.
* The REST API now reports the errors of a scan in `error`, as `--report-json` does. An inactive connection no longer blocks the server.
* sqlmap now warns about each unknown option in a configuration file.
* sqlmap now warns about each argument that does not belong to any option (e.g. `users` in `--dump users`, which dumps everything).
* The switch `--update` of the PyPI package now updates the Python environment that runs sqlmap. Note: in versions before 1.10.7, `--update` can keep printing dots after a big update is already done. In that case, press Ctrl+C.
* When sqlmap is used as a library, the relative paths now start from the current directory.
* Made the boolean inference more reliable when the network has much jitter.
* Added automatic recovery when the page charset and the data charset do not agree.
* sqlmap now finds binary fields automatically in blind mode.
* Added support for the response code 429 (rate limit).
* Corrected the retrieval of UTF8MB4 characters from MySQL.
* Corrected the Set-Cookie behavior in redirections. Added support for domain cookies.
* sqlmap now keeps the value of an injected Host header.
* Removed the time outliers from the time statistics.
* Improved the detection of the SQL dialect of the target.
* The switch `--xpath` no longer reports an injection when the page changes only because it shows the payload again. Reflection is not proof that an expression was evaluated.
* sqlmap now makes sure that the random markers around the retrieved data are all different. Two equal markers made the error-based technique give back the wrong character.
* Made the heuristic hints of the non-SQL switches exclusive. A signature no longer matches the errors of a different engine, an ordinary SQL error, or a page that only contains the name of a template engine.
* Corrected the GraphQL validation signatures. They now match the quotes in the way that the JSON body escapes them.
* Added the error signatures of Mako and of DynamoDB. sqlmap did not recognise the errors of these two back-ends.
* sqlmap no longer stops with an exception on a JWT whose signature is not valid base64url. Such a signature cannot be an HMAC that sqlmap could verify, so it is reported as not crackable instead.
* Corrected the uppercasing of the keywords in the shown queries. A word that merely contains a keyword (e.g. a table named `selected`) and a keyword inside a quoted string are now left alone.
* Corrected the cracking of the old Oracle password hashes when the user name or the password does not come in as text.
* sqlmap now skips a UNION test whose request has no `char` element instead of stopping with an exception. Only a hand-edited `payloads/union_query.xml` can hold such a test.
* The gadget check now runs the gadget itself instead of only looking for the extension. A user that cannot use it no longer gets a false success.
* Corrected the dumps in which the values of different rows were mixed. This happened with the error-based and the blind techniques on tables without a unique column (e.g. on MySQL, MariaDB, and Microsoft SQL Server). The same problem gave some of the password hashes from `--passwords` to the wrong users.
* sqlmap now finds more injections with the default options: on pages with volatile content, on pages with only small differences, and in the UNION queries on SQLite.
* Corrected `--file-write` on MySQL and MariaDB (binary files were damaged, and large ones were cut), and the output of `--os-cmd` and `--os-shell` (e.g. nothing came back on PostgreSQL with the blind techniques).
* Corrected the time-based technique on CockroachDB, and `--passwords` on Sybase and on MySQL before version 5.7.
* Corrected the retrieval from the MySQL table that the vulnerable statement itself changes (e.g. an injection in `UPDATE users`). MySQL refuses to read such a table directly, so nothing was retrieved.
* Corrected the detection for text parameters whose value is also printed on the page. sqlmap could pick that same value as the string that marks a true response, and then it rejected a real injection.
* Corrected more than 360 smaller issues. They were in the request handling (cookies, anti-CSRF tokens, `--param-del`, `-p`, HTTP/2, proxies), in the handling of the SQL queries (`--sql-query` with LIMIT and OFFSET, MIN() and MAX(), string literals), and in the dumps (`--dump-format`, `--start` and `--stop`, `--count`).
* sqlmap now recognizes a target that blocks only its default User-Agent, and it offers to get around that. It also uses the tamper scripts that it chose on its own when it resumes a session.
* Corrected more than 15 tamper scripts. The payloads with quoted names, values with spaces, or more than one UNION were damaged (e.g. by `between`, `space2comment`, and `modsecurityversioned`).
* Corrected the dumps on Oracle (a long BLOB or CLOB value made the whole row disappear, and the dates had no time) and on Microsoft SQL Server (the dates had no seconds, and the money values were rounded).
* Corrected `--hex` for binary columns, and the values that contain the word NULL. They were shown as missing.
* Corrected the switch `--mine-params`. It reported each parameter on the pages that repeat the whole query string.
* Corrected the takeover features on Microsoft SQL Server, now tested on a real Windows Server: the output of `--os-cmd` (blank lines, non-ASCII characters), `--file-read` and `--file-write` (UTF-16, empty, and large files), `--reg-read`, `--reg-add`, and `--reg-del` (special characters in the values), `--dbms-cred` (it did not work since version 2012), and the DBA status of the Windows logins.
* Corrected the retrieval of rows on Microsoft SQL Server 2012+ and Azure. Duplicate rows were lost.
* Corrected the REST API results of a scan with many targets. Only the results of the last target came back. Each target now also has its own group in `--report-json`.
* A Cookie header given with `-H` or `--headers` is now tested in the same way as `--cookie`.
* Corrected the scans with many targets (e.g. `-m`). The comparison string or HTTP code that sqlmap chose for one target was also used for the next ones, so their injections could be missed.
* Corrected the blind dumps of the SQLite tables without a rowid. All of the values came back blank.
* Corrected the dumps, `--search`, `--count`, and `--sql-query` on the less common DBMSes (TiDB, CockroachDB, CrateDB, ClickHouse, MonetDB, H2, HSQLDB, Derby, and Firebird). For example, Derby gave blank numeric columns, and TiDB gave damaged non-ASCII characters.
* Corrected the takeover features on MySQL and PostgreSQL. `--file-write` on PostgreSQL could report success for a file that was not written, `--os-cmd` on PostgreSQL lost the output of a command that failed, and the file upload on MySQL lowered the server variable `max_allowed_packet`.
* Corrected `--sql-file` with the option `-d`. On MySQL and SQLite nothing was executed when the file had more than one statement.
* Corrected the detection of a boolean-based injection on pages where a whole table or list changes with each request, and the resuming of such injections.
* Corrected `--count` when one table is too slow. sqlmap now skips that table and keeps the other counts.
* Corrected the blind retrieval of values with Windows line endings on DBMSes such as Oracle, DB2, and SQLite. The value could end at the first carriage return.
* Corrected the UNION technique on pages that show only one row when the DBMS does not keep the order of the rows (e.g. TiDB). The retrieval could fail at random.
* Corrected the error-based dumps on InterSystems IRIS (every value was `1`), and the custom queries with `ORDER BY` or `LIMIT` there.
* Corrected the custom `SELECT DISTINCT(...)` queries with the UNION technique when the first column is not the injectable one (e.g. on InterSystems IRIS).
* Corrected the retrieval of values with URL-encoded characters. For example, a stored `a%20b` was shown as `a b`.
* Corrected `--tables` on servers with many databases. The request was too long, and sqlmap found no tables.
* Corrected displaying of NULL values in dumped tables with switch `--no-cast`.
* `--tables` (along with `--dump` and `--search`) now covers views on PostgreSQL, SQLite and Firebird.
* Custom queries (`--sql-query`, `--sql-shell` and `--sql-file`) now work with multiple columns, `ORDER BY`, `GROUP BY` and `UNION` on H2, HSQLDB, Apache Derby, MonetDB, CrateDB, ClickHouse and Firebird too.
* The results of custom queries (`--sql-query`, `--sql-shell`, and `--sql-file`) now show `NULL` for a NULL value. They used to show an empty line on most of the DBMSes.
* sqlmap no longer takes some error pages for a UNION query with 9, 99, or 999 columns. This happened on pages that print a part of the payload. The scan could then run for more than half an hour without a result.
* A failed `--users`, `--statements`, or `--procs` (e.g. because of missing rights) no longer stops the rest of the run (e.g. with `-a`).
* Custom queries with `LIMIT` and `OFFSET` now work on InterSystems IRIS and Cache together with `ORDER BY`, and also with the blind and error-based techniques.
* Custom queries can now be typed carelessly: in lowercase, without spaces (e.g. `select*from users`), with quoted names (e.g. `` `it's` ``), comments, and more statements in one line. sqlmap now also tells you when a query probably failed.
* Corrected the reading of request files: UTF-16 files (e.g. from Windows PowerShell), a response saved after the request, lowercase headers from HTTP/2, and HAR files with only the parsed parameters.
* Corrected the targets from the standard input. A URL without `http://` and with a page name (e.g. `www.site.com/index.php?id=1`) was sent to a wrong host.
* Corrected the blind dumps when the target sometimes answers with a wrong page (e.g. a login or an error page from one server behind a load balancer). Such an answer gave wrong characters without a warning.
* With `--charset`, a character outside of that charset is now shown as `?`. Before, the value was cut there and stored as complete.
* Corrected rows with mixed data on Oracle (error-based). For example, `--passwords` could show a user with the password hash of another user.
* Corrected dumping on Microsoft SQL Server: `timestamp` columns, exact `float` values, columns with different collations, long texts with emoji, and wrong or invented rows in tables without a unique column.
* Tables and columns with `%`, `@`, `$`, a backslash or an apostrophe in their names can now be dumped.
* Corrected PostgreSQL's `bytea` values in SQLite dumps (`--dump-format=SQLITE`).
* Corrected the UNION dumps of smaller tables when the server cuts long responses. Rows were lost without a warning.
* Corrected `--os-cmd` on H2. Command was run again with each request of the blind technique.
* Corrected the data retrieved with the error-based technique on H2 (doubled backslashes and quotes).
* Corrected the detection on pages with changing numbers next to the affected content.
* Corrected the injections in cookies. sqlmap now checks if the target decodes the cookie values. If it does not, sqlmap turns off the URL encoding for them.
* Corrected the detection on pages with a random text (e.g. advertisements or CSRF tokens), and on pages where the only difference is a single digit.
* Corrected the detection of ORDER BY and GROUP BY injections on Apache Derby, CrateDB, HSQLDB, MonetDB, and Trino.
* Corrected the switch `--nosql` for MongoDB (`$where`), Solr, Cassandra, and newer Lucene versions.
* Made the retrieval work on unreliable servers. sqlmap repeats a request that comes back with a temporary server error, or with an empty or cut response, and waits longer between the attempts to reconnect. Such responses gave wrong data before.
* sqlmap now notices when the target stops giving the right answers during the retrieval (e.g. an expired session or blocked access). It waits for the target to recover, or stops with a message. Before, it continued with wrong data. Run it again to continue from the same place.
* Corrected the error-based retrieval of long values with non-ASCII characters. Parts of them were missing.
* Corrected IBM DB2. The time-based technique took it for Oracle, the blind technique mixed up the rows of a table, and the values of binary, XML and long columns were wrong or missing. sqlmap now also has its own time-based payloads for it.
* sqlmap no longer takes 16-digit numbers (e.g. payment cards) for Oracle password hashes.
* Corrected Sybase. Custom queries and `--where` failed on it, times came without seconds, and money values were rounded to 2 decimals.
* Corrected Informix. A column with a name such as `name` was dumped as that same word in every row, the blind technique skipped rows of larger tables, long values were cut at 2048 characters, and `--count`, `--start`, `--stop`, `--where` and custom queries failed. Views are now listed too. The content of TEXT, BYTE, CLOB and BLOB columns can't be read with a query there, so sqlmap shows only that there is a value.
* Corrected the time-based technique on Firebird 3, and the queries with non-ASCII characters on Firebird 3 and 4.
* Corrected a hang on Ctrl-C with Python 3.14.
* sqlmap now turns off an attached debugger, profiler, or coverage tool (`sys.monitoring`) at the start, because with one attached, CPython can corrupt the local variables. When sqlmap crashes with the experimental Python JIT compiler on, it asks to run again without it.
* The crash report now shows the CPU and the JIT or free-threading mode of the interpreter. sqlmap also warns about the Vmin Shift instability of Intel 13th and 14th generation CPUs.
* Corrected Microsoft Access, now tested on a real one: NULL and blank values were swapped, long and non-ASCII values were damaged, and the UNION technique needed a readable system table. sqlmap now looks for a usable table itself (`--union-from` still sets it).
* Corrected the dumps on DBMSes without row numbers (e.g. Microsoft Access) and with `--force-pivoting`. Duplicate rows, and rows without a unique column, were lost.
* Corrected the injection into the values of INSERT and UPDATE. Some of its boundaries were not valid SQL until sqlmap knew the back-end DBMS.
* Corrected the option `--dbms`. An error message from the target could override it. Also, SAP HANA errors were reported as SAP MaxDB.
* Corrected the connections made in advance. sqlmap could use one that the server had already closed, and then report that it cannot connect. Also, a web server that handles only one connection at a time could stop responding.
* Corrected SAP MaxDB, now tested on a real one: `--tables` and the dumps cover all schemas, LONG and BYTE columns can be dumped (UNION), underscores and non-ASCII characters are kept, and `--hostname` works.
* Corrected the dumps of columns with short uppercase names (e.g. `A`) on DBMSes without row numbers and with `--force-pivoting`. The values came back blank or wrong.
* When the column names can't be read, the option `-C` now makes sqlmap check only the given columns.
* Corrected `SELECT *` in custom queries with `UNION`, `USING`, `NATURAL JOIN`, or `ORDER BY` with a column number.
* Corrected `--comments` on Microsoft SQL Server and `--users` on HSQLDB. They found nothing.
* An SQLite dump (`--dump-format=SQLITE`) made in parts with `--start` and `--stop` now keeps the earlier parts.
* Corrected the UNION dumps with `--no-cast` when there are NULL values. The columns were shifted (MySQL), or the rows were missing (H2, HSQLDB, and Firebird).
* The blind techniques now also notice when the target starts to answer everything with TRUE (e.g. an expired session). Before, sqlmap could retrieve junk without an end.
* The user names with an apostrophe (e.g. `O'Brien`) now work with `--passwords`, `--privileges`, `--roles`, and `--is-dba`.
* Corrected the UNION query technique on Oracle when the columns use the national character set (e.g. `NVARCHAR2`). sqlmap reported such a parameter as not injectable.
* Corrected rare wrong values with the UNION query technique. sqlmap could take the start of a value (e.g. `xxx`) for its own cut-off marker.
* Corrected the switch `--browser` on macOS (the browser could wait for the system keychain) and on Linux without a desktop session.
* Corrected the switch `--timeless` on Python 2 with SQLite. It always went back to the usual time-based technique.
* Corrected the non-SQL techniques (e.g. `--nosql`, `--ldap`) for targets with an empty page as the true or false response.
* Corrected the replacing of values with quotes, comments or CDATA sections before the injection mark (`*`) in JSON and XML bodies.
* Corrected the custom queries with PostgreSQL strings such as `$$a;b$$` and `E'it\'s'`.
* Corrected the boolean-based blind detection for short pages that show DBMS errors. sqlmap sometimes rejected a real injection as a false positive.
* Corrected the check for false positives. sqlmap skipped it when a blind technique was found together with a generic UNION query.
* Corrected the switch `--forms` for pages with a relative `<base href>` (e.g. `/app/`). sqlmap did not find any form on them.
* Corrected a crash of the options `--os-shell` and `--os-cmd` on MySQL. It happened when sqlmap uploaded the file stager with a UNION query after a blind query.
* Corrected the option `--report-json` and the REST API for runs with more results of the same kind. Only the last dumped table (or SQL query) was kept.
* Corrected the reported request body (`--report-json` and the REST API) when it is JSON, XML, or similar. It was left out.
* Corrected the log file of a target scanned through the REST API or `--gui`. It holds the same readable text as after a normal run, instead of raw Python data.
* Corrected the option `--crawl-exclude`. The excluded pages (e.g. 'logout') were not crawled, but they were still tested.
* A run started by `--gui` or `--tui` stops when the user interface is killed.
* sqlmap warns when the tested page asks for a login.
* Corrected the options `--sql-query` and `--sql-shell` for a column that does not exist. sqlmap tried to retrieve each of the rows, with thousands of requests. It now stops after a few of them and gives a warning.
* Corrected the option `-T` for a table with a quoted word inside of its name (e.g. `it's "quoted" table`). The quotes were removed.
* sqlmap opens the original page once more when it found nothing. It warns when the page is not the same any more (e.g. the session expired, or the target blocks the requests). `--gui` and `--tui` do not show such a scan as a clean one.
* Corrected the switch `--flush-session` in `--gui` and the REST API when the target is down. The stored data was lost. sqlmap now clears it only after the target responds.
* Corrected the stop of a run started by the REST API or `--gui`. It keeps the rows that it already retrieved. The rows have no gaps, also with several threads and for large tables. When a run has many targets, the stop does not continue with the next one.
* Corrected the switch `--search` with `--exclude-sysdbs` for Oracle and other DBMSes with many system schemas. The requests were too long for the web server. The search also ignores the letter case on more DBMSes.
* Corrected the start of the REST API server on macOS. It could take more than 30 seconds.
* Corrected the options `--string`, `--not-string` and `--regexp` when the match is only in the response headers (e.g. `--string "Location: /home"`). sqlmap did not find the injection when the pages were otherwise the same.
* Corrected the time-based `RLIKE` payloads for MySQL. In a `DELETE` or `UPDATE` statement they could match all rows of the table.
* Corrected the switch `--ssti`. sqlmap named some template engines wrong (e.g. EJS as ERB), and it could tell that a command was run when it was not.
* The switch `--ssti` now also knows Tornado, Smarty, EJS, Eta, Lodash, Underscore, doT and Nunjucks. It also finds the injection inside of an existing expression (e.g. `{{ "Hello " + "VALUE" }}`).
* The switch `--xxe` with `--file-read` can now read a file through a local DTD also from PHP with a newer libxml, without a connection to the outside.
* sqlmap now finds the time-based injection in the text values of the `INSERT` and `UPDATE` statements for MySQL (e.g. a logged `User-Agent`) at the default level.
* The option `--csrf-token` now also refreshes a token that a cookie carries and a request header sends back, such as the cookie `XSRF-TOKEN` with the header `X-XSRF-TOKEN` (Laravel, Angular, Axios) or `csrftoken` with `X-CSRFToken` (Django).
* The option `-d` now runs the SQLite statements `ATTACH DATABASE` and `DETACH DATABASE`. Before, they failed with a syntax error.
* Corrected the option `--timeout` with the option `-d`. On PostgreSQL, sqlmap still waited for the end of the slow query. It now stops the query and continues.

## Changed behavior

* The option `-X` now sets the HTTP method, the same as `--method`. Its old function (the identifiers that sqlmap must not enumerate) is now in the option `--exclude`.
* Removed the switches `--keep-alive` and `--predict-output`. sqlmap now does both on its own.
* The switch `--flush-session` no longer deletes the results of the previous targets from the same host in the same run (e.g. with `-m`). In `--gui`, `--tui` and the REST API it clears only the current page, and not the whole host.
* With several targets, sqlmap no longer skips the other forms of a page (e.g. a POST request) after it has found an injection in one of them.
* The option `--report-json` and the REST API now also contain the findings and the data of the non-SQL switches (e.g. `--nosql`).
* The names of the databases, tables, and columns now keep their letter case. On Oracle, IBM DB2, Firebird, H2, and others, sqlmap still turns a name like `-T users` into upper case, but a quoted one (e.g. `-T '"MyTable"'`) is used as it is.
* The error-based and the blind dumps now send one or two more requests for each table. They use them to find a safe order of the rows.
* The option `-D` now works like the statement `USE` for custom queries (`--sql-query`, `--sql-shell`, and `--sql-file`). A table name without a database is taken from that database, if the table exists there.
* A GET request with a body (e.g. from `-r`) is now really sent as GET. Before, it went out as POST.
* The headers `Content-Length` and `Transfer-Encoding` given with `-H` or `--headers` are now ignored. sqlmap sets them on its own.
* The options `--auth-type` and `--auth-cred` now override the credentials from the URL.
* JSON and XML values with the same name are now all tested. The second one is shown as (e.g.) `JSON #2 id`.
* Names with special characters (e.g. `Price (USD)`), reserved words, and quotes can now be dumped.
* The options `--skip`, `--param-exclude`, `--param-del`, and `-p` now also apply to the non-SQL switches (e.g. `--nosql`).
* The options `--user-agent`, `--referer`, `--host`, and `--cookie` now override the values from the request file (`-r`) or from the log (`-l`).
* The REST API no longer accepts the options `--preprocess`, `--postprocess`, and `--auth-refresh`, and it no longer accepts a path to a tamper script. All of them run local code.
* The switches `--http2` and `--chunked` can no longer be used together.
* WebSocket connections now go through the HTTP proxy (`--proxy`).
* The option `--timeout` now also applies to SOCKS proxies and to Tor.
* With the option `-p`, sqlmap no longer tests the URL itself when the target has no other parameters (e.g. `-p uid` for a cookie).
* The time-based payloads for SQLite no longer use `RANDOMBLOB()`. Each delayed request took more than 1.5 GB of memory on the target. The new ones need SQLite 3.8.3 (2014) or newer. The detection takes a minute longer, because the delay is now close to the value of `--time-sec`.
* With `--auth-type=basic`, sqlmap now sends the credentials with each request, the same as curl. It no longer waits for the target to ask for them.
* The value given to `--eval` for a JSON parameter is now escaped automatically.
* The tamper script `space2mysqlblank` no longer uses the character `%A0`, and the tamper script `least` now uses `!=`.
* A session of a target on a port other than 80 or 443 from an older version is not resumed. The target is tested again.
* The lines of a multipart body from a request file (`-r`) are now always sent with CRLF ends.

## Quality

* Added a unit test suite. It has more than 120 modules, and it runs on Python 2 and Python 3.
* Added Pyflakes and more self-test stages to the CI/CD pipeline.
* Added `doc/ARCHITECTURE.md`.
* The automatic tests now also run sqlmap against real MySQL, PostgreSQL, Microsoft SQL Server, and Oracle servers.

# Version 1.10 (2026-01-01)

* [View changes](https://github.com/sqlmapproject/sqlmap/compare/1.9...1.10)
* [View issues](https://github.com/sqlmapproject/sqlmap/milestone/11?closed=1)

# Version 1.9 (2025-01-02)

* [View changes](https://github.com/sqlmapproject/sqlmap/compare/1.8...1.9)
* [View issues](https://github.com/sqlmapproject/sqlmap/milestone/10?closed=1)

# Version 1.8 (2024-01-03)

* [View changes](https://github.com/sqlmapproject/sqlmap/compare/1.7...1.8)
* [View issues](https://github.com/sqlmapproject/sqlmap/milestone/9?closed=1)

# Version 1.7 (2023-01-02)

* [View changes](https://github.com/sqlmapproject/sqlmap/compare/1.6...1.7)
* [View issues](https://github.com/sqlmapproject/sqlmap/milestone/8?closed=1)

# Version 1.6 (2022-01-03)

* [View changes](https://github.com/sqlmapproject/sqlmap/compare/1.5...1.6)
* [View issues](https://github.com/sqlmapproject/sqlmap/milestone/7?closed=1)

# Version 1.5 (2021-01-03)

* [View changes](https://github.com/sqlmapproject/sqlmap/compare/1.4...1.5)
* [View issues](https://github.com/sqlmapproject/sqlmap/milestone/6?closed=1)

# Version 1.4 (2020-01-01)

* [View changes](https://github.com/sqlmapproject/sqlmap/compare/1.3...1.4)
* [View issues](https://github.com/sqlmapproject/sqlmap/milestone/5?closed=1)

# Version 1.3 (2019-01-05)

* [View changes](https://github.com/sqlmapproject/sqlmap/compare/1.2...1.3)
* [View issues](https://github.com/sqlmapproject/sqlmap/milestone/4?closed=1)

# Version 1.2 (2018-01-08)

* [View changes](https://github.com/sqlmapproject/sqlmap/compare/1.1...1.2)
* [View issues](https://github.com/sqlmapproject/sqlmap/milestone/3?closed=1)

# Version 1.1 (2017-04-07)

* [View changes](https://github.com/sqlmapproject/sqlmap/compare/1.0...1.1)
* [View issues](https://github.com/sqlmapproject/sqlmap/milestone/2?closed=1)

# Version 1.0 (2016-02-27)

* Implemented support for automatic decoding of page content through detected charset.
* Implemented mechanism for proper data dumping on DBMSes not supporting `LIMIT/OFFSET` like mechanism(s) (e.g. Microsoft SQL Server, Sybase, etc.).
* Major improvements to program stabilization based on user reports.
* Added new tampering scripts avoiding popular WAF/IPS mechanisms.
* Fixed major bug with DNS leaking in Tor mode.
* Added wordlist compilation made of the most popular cracking dictionaries.
* Implemented multi-processor hash cracking routine(s).
* Implemented advanced detection techniques for inband and time-based injections by usage of standard deviation method.
* Old resume files are now deprecated and replaced by faster SQLite based session mechanism.
* Substantial code optimization and smaller memory footprint.
* Added option `-m` for scanning multiple targets enlisted in a given textual file.
* Added option `--randomize` for randomly changing value of a given parameter(s) based on it's original form.
* Added switch `--force-ssl` for forcing usage of SSL/HTTPS requests.
* Added option `--host` for manually setting HTTP Host header value.
* Added option `--eval` for evaluating provided Python code (with resulting parameter values) right before the request itself.
* Added option `--skip` for skipping tests for given parameter(s).
* Added switch `--titles` for comparing pages based only on their titles.
* Added option `--charset` for forcing character encoding used for data retrieval.
* Added switch `--check-tor` for checking if Tor is used properly.
* Added option `--crawl` for multithreaded crawling of a given website starting from the target url.
* Added option `--csv-del` for manually setting delimiting character used in CSV output.
* Added switch `--hex` for using DBMS hex conversion function(s) for data retrieval.
* Added switch `--smart` for conducting through tests only in case of positive heuristic(s).
* Added switch `--check-waf` for checking of existence of WAF/IPS protection.
* Added switch `--schema` to enumerate DBMS schema: shows all columns of all databases' tables.
* Added switch `--count` to count the number of entries for a specific table or all database(s) tables.
* Major improvements to switches `--tables` and `--columns`.
* Takeover switch `--os-pwn` improved: stealthier, faster and AV-proof.
* Added switch `--mobile` to imitate a mobile device through HTTP User-Agent header.
* Added switch `-a` to enumerate all DBMS data.
* Added option `--alert` to run host OS command(s) when SQL injection is found.
* Added option `--answers` to set user answers to asked questions during sqlmap run.
* Added option `--auth-file` to set HTTP authentication PEM cert/private key file.
* Added option `--charset` to force character encoding used during data retrieval.
* Added switch `--check-tor` to force checking of proper usage of Tor.
* Added option `--code` to set HTTP code to match when query is evaluated to True.
* Added option `--cookie-del` to set character to be used while splitting cookie values.
* Added option `--crawl` to set the crawling depth for the website starting from the target URL.
* Added option `--crawl-exclude` for setting regular expression for excluding pages from crawling (e.g. `"logout"`).
* Added option `--csrf-token` to set the parameter name that is holding the anti-CSRF token.
* Added option `--csrf-url` for setting the URL address for extracting the anti-CSRF token.
* Added option `--csv-del` for setting the delimiting character that will be used in CSV output (default `,`).
* Added option `--dbms-cred` to set the DBMS authentication credentials (user:password).
* Added switch `--dependencies` for turning on the checking of missing (non-core) sqlmap dependencies.
* Added switch `--disable-coloring` to disable console output coloring.
* Added option `--dns-domain` to set the domain name for usage in DNS exfiltration attack(s).
* Added option `--dump-format` to set the format of dumped data (`CSV` (default), `HTML` or `SQLITE`).
* Added option `--eval` for setting the Python code that will be evaluated before the request.
* Added switch `--force-ssl` to force usage of SSL/HTTPS.
* Added switch `--hex` to force usage of DBMS hex function(s) for data retrieval.
* Added option `-H` to set extra HTTP header (e.g. `"X-Forwarded-For: 127.0.0.1"`).
* Added switch `-hh` for showing advanced help message.
* Added option `--host` to set the HTTP Host header value.
* Added switch `--hostname` to turn on retrieval of DBMS server hostname.
* Added switch `--hpp` to turn on the usage of HTTP parameter pollution WAF bypass method.
* Added switch `--identify-waf` for turning on the thorough testing of WAF/IPS protection.
* Added switch `--ignore-401` to ignore HTTP Error Code 401 (Unauthorized).
* Added switch `--invalid-bignum` for usage of big numbers while invalidating values.
* Added switch `--invalid-logical` for usage of logical operations while invalidating values.
* Added switch `--invalid-string` for usage of random strings while invalidating values.
* Added option `--load-cookies` to set the file containing cookies in Netscape/wget format.
* Added option `-m` to set the textual file holding multiple targets for scanning purposes.
* Added option `--method` to force usage of provided HTTP method (e.g. `PUT`).
* Added switch `--no-cast` for turning off payload casting mechanism.
* Added switch `--no-escape` for turning off string escaping mechanism.
* Added option `--not-string` for setting string to be matched when query is evaluated to False.
* Added switch `--offline` to force work in offline mode (i.e. only use session data).
* Added option `--output-dir` to set custom output directory path.
* Added option `--param-del` to set character used for splitting parameter values.
* Added option `--pivot-column` to set column name that will be used while dumping tables by usage of pivot(ing).
* Added option `--proxy-file` to set file holding proxy list.
* Added switch `--purge-output` to turn on safe removal of all content(s) from output directory.
* Added option `--randomize` to set parameter name(s) that will be randomly changed during sqlmap run.
* Added option `--safe-post` to set POST data for sending to safe URL.
* Added option `--safe-req` for loading HTTP request from a file that will be used during sending to safe URL.
* Added option `--skip` to skip testing of given parameter(s).
* Added switch `--skip-static` to skip testing parameters that not appear to be dynamic.
* Added switch `--skip-urlencode` to skip URL encoding of payload data.
* Added switch `--skip-waf` to skip heuristic detection of WAF/IPS protection.
* Added switch `--smart` to conduct thorough tests only if positive heuristic(s).
* Added option `--sql-file` for setting file(s) holding SQL statements to be executed (in case of stacked SQLi).
* Added switch `--sqlmap-shell` to turn on interactive sqlmap shell prompt.
* Added option `--test-filter` for test filtration by payloads and/or titles (e.g. `ROW`).
* Added option `--test-skip` for skipping tests by payloads and/or titles (e.g. `BENCHMARK`).
* Added switch `--titles` to turn on comparison of pages based only on their titles.
* Added option `--tor-port` to explicitly set Tor proxy port.
* Added option `--tor-type` to set Tor proxy type (`HTTP` (default), `SOCKS4` or `SOCKS5`).
* Added option `--union-from` to set table to be used in `FROM` part of UNION query SQL injection.
* Added option `--where` to set `WHERE` condition to be used during the table dumping.
* Added option `-X` to exclude DBMS database table column(s) from enumeration.
* Added option `-x` to set URL of sitemap(.xml) for target(s) parsing.
* Added option `-z` for usage of short mnemonics (e.g. `"flu,bat,ban,tec=EU"`).

# Version 0.9 (2011-04-10)

* Rewritten SQL injection detection engine.
* Support to directly connect to the database without passing via a SQL injection, option `-d`.
* Added full support for both time-based blind SQL injection and error-based SQL injection techniques.
* Implemented support for SQLite 2 and 3.
* Implemented support for Firebird.
* Implemented support for Microsoft Access, Sybase and SAP MaxDB.
* Extended old `--dump -C` functionality to be able to search for specific database(s), table(s) and column(s), option `--search`.
* Added support to tamper injection data with option `--tamper`.
* Added automatic recognition of password hashes format and support to crack them with a dictionary-based attack.
* Added support to enumerate roles on Oracle, `--roles` switch.
* Added support for SOAP based web services requests.
* Added support to fetch unicode data.
* Added support to use persistent HTTP(s) connection for speed improvement, switch `--keep-alive`.
* Implemented several optimization switches to speed up the exploitation of SQL injections.
* Support to test and inject against HTTP Referer header.
* Implemented HTTP(s) proxy authentication support, option `--proxy-cred`.
* Implemented feature to speedup the enumeration of table names.
* Support for customizable HTTP(s) redirections.
* Support to replicate the back-end DBMS tables structure and entries in a local SQLite 3 database, switch `--replicate`.
* Support to parse and test forms on target url, switch `--forms`.
* Added switches to brute-force tables names and columns names with a dictionary attack, `--common-tables` and `--common-columns`. Useful for instance when system table `information_schema` is not available on MySQL.
* Basic support for REST-style URL parameters by using the asterisk (`*`) to mark where to test for and exploit SQL injection.
* Added safe URL feature, `--safe-url` and `--safe-freq`.
* Added switch `--text-only` to strip from the HTTP response body the HTML/JS code and compare pages based only on their textual content.
* Implemented few other features and switches.
* Over 100 bugs fixed.
* Major code refactoring.
* User's manual updated.

# Version 0.8 (2010-03-14)

* Support to enumerate and dump all databases' tables containing user provided column(s) by specifying for instance `--dump -C user,pass`. Useful to identify for instance tables containing custom application credentials.
* Support to parse `-C` (column name(s)) when fetching columns of a table with `--columns`: it will enumerate only columns like the provided one(s) within the specified table.
* Support for takeover features on PostgreSQL 8.4.
* Enhanced `--priv-esc` to rely on new Metasploit Meterpreter's 'getsystem' command to elevate privileges of the user running the back-end DBMS instance to SYSTEM on Windows.
* Automatic support in `--os-pwn` to use the web uploader/backdoor to upload and execute the Metasploit payload stager when stacked queries SQL injection is not supported, for instance on MySQL/PHP and MySQL/ASP, but there is a writable folder within the web server document root.
* Fixed web backdoor functionality for `--os-cmd`, `--os-shell` and `--os-pwn` useful when web application does not support stacked queries.
* Added support to properly read (`--read-file`) also binary files via PostgreSQL by injecting sqlmap new `sys_fileread()` user-defined function.
* Updated active fingerprint and comment injection fingerprint for MySQL 5.1, MySQL 5.4 and MySQL 5.5.
* Updated active fingerprint for PostgreSQL 8.4.
* Support for NTLM authentication via python-ntlm third party library, https://code.google.com/p/python-ntlm/, `--auth-type NTLM`.
* Support to automatically decode `deflate`, `gzip` and `x-gzip` HTTP responses.
* Support for Certificate authentication, `--auth-cert` option added.
* Added support for regular expression based scope when parsing Burp or Web Scarab proxy log file (`-l`), `--scope`.
* Added option `-r` to load a single HTTP request from a text file.
* Added switch `--ignore-proxy` to ignore the system default HTTP proxy.
* Added support to ignore Set-Cookie in HTTP responses, `--drop-set-cookie`.
* Added support to specify which Google dork result page to parse, `--gpage` to be used together with `-g`.
* Major bug fix and enhancements to the multi-threading (`--threads`) functionality.
* Fixed URL encoding/decoding of GET/POST parameters and Cookie header.
* Refactored `--update` to use `python-svn` third party library if available or `svn` command to update sqlmap to the latest development version from subversion repository.
* Major bugs fixed.
* Cleanup of UDF source code repository, https://svn.sqlmap.org/sqlmap/trunk/sqlmap/extra/udfhack.
* Major code cleanup.
* Added simple file encryption/compression utility, extra/cloak/cloak.py, used by sqlmap to decrypt on the fly Churrasco, UPX executable and web shells consequently reducing drastically the number of anti-virus software that mistakenly mark sqlmap as a malware.
* Updated user's manual.
* Created several demo videos, hosted on YouTube (https://www.youtube.com/user/inquisb) and linked from https://sqlmap.org/demo.html.

# Version 0.8 release candidate (2009-09-21)

* Major enhancement to the Microsoft SQL Server stored procedure heap-based buffer overflow exploit (`--os-bof`) to automatically bypass DEP memory protection.
* Added support for MySQL and PostgreSQL to execute Metasploit shellcode via UDF 'sys_bineval' (in-memory, anti-forensics technique) as an option instead of uploading the standalone payload stager executable.
* Added options for MySQL, PostgreSQL and Microsoft SQL Server to read/add/delete Windows registry keys.
* Added options for MySQL and PostgreSQL to inject custom user-defined functions.
* Added support for `--first` and `--last` so the user now has even more granularity in what to enumerate in the query output.
* Minor enhancement to save the session by default in 'output/hostname/session' file if `-s` option is not specified.
* Minor improvement to automatically remove sqlmap created temporary files from the DBMS underlying file system.
* Minor bugs fixed.
* Major code refactoring.

# Version 0.7 (2009-07-25)

* Adapted Metasploit wrapping functions to work with latest 3.3 development version too.
* Adjusted code to make sqlmap 0.7 to work again on Mac OSX too.
* Reset takeover OOB features (if any of `--os-pwn`, `--os-smbrelay` or `--os-bof` is selected) when running under Windows because msfconsole and msfcli are not supported on the native Windows Ruby interpreter. This make sqlmap 0.7 to work again on Windows too.
* Minor improvement so that sqlmap tests also all parameters with no value (eg. par=).
* HTTPS requests over HTTP proxy now work on either Python 2.4, 2.5 and 2.6+.
* Major bug fix to sql-query/sql-shell features.
* Major bug fix in `--read-file` option.
* Major silent bug fix to multi-threading functionality.
* Fixed the web backdoor functionality (for MySQL) when (usually) stacked queries are not supported and `--os-shell` is provided.
* Fixed MySQL 'comment injection' version fingerprint.
* Fixed basic Microsoft SQL Server 2000 fingerprint.
* Many minor bug fixes and code refactoring.

# Version 0.7 release candidate (2009-04-22)

* Added support to execute arbitrary commands on the database server underlying operating system either returning the standard output or not via UDF injection on MySQL and PostgreSQL and via xp_cmdshell() stored procedure on Microsoft SQL Server;
* Added support for out-of-band connection between the attacker box and the database server underlying operating system via stand-alone payload stager created by Metasploit and supporting Meterpreter, shell and VNC payloads for both Windows and Linux;
* Added support for out-of-band connection via Microsoft SQL Server 2000 and 2005 'sp_replwritetovarbin' stored procedure heap-based buffer overflow (MS09-004) exploitation with multi-stage Metasploit payload support;
* Added support for out-of-band connection via SMB reflection attack with UNC path request from the database server to the attacker box by using the Metasploit smb_relay exploit;
* Added support to read and write (upload) both text and binary files on the database server underlying file system for MySQL, PostgreSQL and Microsoft SQL Server;
* Added database process' user privilege escalation via Windows Access Tokens kidnapping on MySQL and Microsoft SQL Server via either Meterpreter's incognito extension or Churrasco stand-alone executable;
* Speed up the inference algorithm by providing the minimum required charset for the query output;
* Major bug fix in the comparison algorithm to correctly handle also the case that the url is stable and the False response changes the page content very little;
* Many minor bug fixes, minor enhancements and layout adjustments.

# Version 0.6.4 (2009-02-03)

* Major enhancement to make the comparison algorithm work properly also on url not stables automatically by using the difflib Sequence Matcher object;
* Major enhancement to support SQL data definition statements, SQL data manipulation statements, etc from user in SQL query and SQL shell if stacked queries are supported by the web application technology;
* Major speed increase in DBMS basic fingerprint;
* Minor enhancement to support an option (`--is-dba`) to show if the current user is a database management system administrator;
* Minor enhancement to support an option (`--union-tech`) to specify the technique to use to detect the number of columns used in the web application SELECT statement: NULL bruteforcing (default) or ORDER BY clause bruteforcing;
* Added internal support to forge CASE statements, used only by `--is-dba` query at the moment;
* Minor layout adjustment to the `--update` output;
* Increased default timeout to 30 seconds;
* Major bug fix to correctly handle custom SQL "limited" queries on Microsoft SQL Server and Oracle;
* Major bug fix to avoid tracebacks when multiple targets are specified and one of them is not reachable;
* Minor bug fix to make the Partial UNION query SQL injection technique work properly also on Oracle and Microsoft SQL Server;
* Minor bug fix to make the `--postfix` work even if `--prefix` is not provided;
* Updated documentation.

# Version 0.6.3 (2008-12-18)

* Major enhancement to get list of targets to test from Burp proxy (https://portswigger.net/suite/) requests log file path or WebScarab proxy (https://www.owasp.org/index.php/Category:OWASP_WebScarab_Project) 'conversations/' folder path by providing option -l <filepath>;
* Major enhancement to support Partial UNION query SQL injection technique too;
* Major enhancement to test if the web application technology supports stacked queries (multiple statements) by providing option `--stacked-test` which will be then used someday also by takeover functionality;
* Major enhancement to test if the injectable parameter is affected by a time based blind SQL injection technique by providing option `--time-test`;
* Minor enhancement to fingerprint the web server operating system and the web application technology by parsing some HTTP response headers;
* Minor enhancement to fingerprint the back-end DBMS operating system by parsing the DBMS banner value when -b option is provided;
* Minor enhancement to be able to specify the number of seconds before timeout the connection by providing option `--timeout #`, default is set to 10 seconds and must be 3 or higher;
* Minor enhancement to be able to specify the number of seconds to wait between each HTTP request by providing option `--delay #`;
* Minor enhancement to be able to get the injection payload `--prefix` and `--postfix` from user;
* Minor enhancement to be able to enumerate table columns and dump table entries, also when the database name is not provided, by using the current database on MySQL and Microsoft SQL Server, the 'public' scheme on PostgreSQL and the 'USERS' TABLESPACE_NAME on Oracle;
* Minor enhancemet to support also `--regexp`, `--excl-str` and `--excl-reg` options rather than only `--string` when comparing HTTP responses page content;
* Minor enhancement to be able to specify extra HTTP headers by providing option `--headers`. By default Accept, Accept-Language and Accept-Charset headers are set;
* Minor improvement to be able to provide CU (as current user) as user value (`-U`) when enumerating users privileges or users passwords;
* Minor improvements to sqlmap Debian package files;
* Minor improvement to use Python psyco (https://psyco.sourceforge.net/) library if available to speed up the sqlmap algorithmic operations;
* Minor improvement to retry the HTTP request up to three times in case an exception is raised during the connection to the target url;
* Major bug fix to correctly enumerate columns on Microsoft SQL Server;
* Major bug fix so that when the user provide a SELECT statement to be processed with an asterisk as columns, now it also work if in the FROM there is no database name specified;
* Minor bug fix to correctly dump table entries when the column is provided;
* Minor bug fix to correctly handle session.error, session.timeout and httplib.BadStatusLine exceptions in HTTP requests;
* Minor bug fix to correctly catch connection exceptions and notify to the user also if they occur within a thread;
* Increased default output level from 0 to 1;
* Updated documentation.

# Version 0.6.2 (2008-11-02)

* Major bug fix to correctly dump tables entries when `--stop` is not specified;
* Major bug fix so that the users' privileges enumeration now works properly also on both MySQL < 5.0 and MySQL >= 5.0;
* Major bug fix when the request is POST to also send the GET parameters if any have been provided;
* Major bug fix to correctly update sqlmap to the latest stable release with command line `--update`;
* Major bug fix so that when the expected value of a query (count variable) is an integer and, for some reasons, its resumed value from the session file is a string or a binary file, the query is executed again and its new output saved to the session file;
* Minor bug fix in MySQL comment injection fingerprint technique;
* Minor improvement to correctly enumerate tables, columns and dump tables entries on Oracle and on PostgreSQL when the database name is not 'public' schema or a system database;
* Minor improvement to be able to dump entries on MySQL < 5.0 when database name, table name and column(s) are provided;
* Updated the database management system fingerprint checks to correctly identify MySQL 5.1.x, MySQL 6.0.x and PostgreSQL 8.3;
* More user-friendly warning messages.

# Version 0.6.1 (2008-08-20)

* Major bug fix to blind SQL injection bisection algorithm to handle an exception;
* Added a Metasploit Framework 3 auxiliary module to run sqlmap;
* Implemented possibility to test for and inject also on LIKE statements;
* Implemented `--start` and `--stop` options to set the first and the last table entry to dump;
* Added non-interactive/batch-mode (`--batch`) option to make it easy to wrap sqlmap in Metasploit and any other tool;
* Minor enhancement to save also the length of query output in the session file when retrieving the query output length for ETA or for resume purposes;
* Changed the order sqlmap dump table entries from column by column to row by row. Now it also dumps entries as they are stored in the tables, not forcing the entries' order alphabetically anymore;
* Minor bug fix to correctly handle parameters' value with `%` character.

# Version 0.6 (2008-09-01)

* Complete code refactor and many bugs fixed;
* Added multithreading support to set the maximum number of concurrent HTTP requests;
* Implemented SQL shell (`--sql-shell`) functionality and fixed SQL query (`--sql-query`, before called `-e`) to be able to run whatever SELECT statement and get its output in both inband and blind SQL injection attack;
* Added an option (`--privileges`) to retrieve DBMS users privileges, it also notifies if the user is a DBMS administrator;
* Added support (`-c`) to read options from configuration file, an example of valid INI file is sqlmap.conf and support (`--save`) to save command line options on a configuration file;
* Created a function that updates the whole sqlmap to the latest stable version available by running sqlmap with `--update` option;
* Created sqlmap .deb (Debian, Ubuntu, etc.) and .rpm (Fedora, etc.) installation binary packages;
* Created sqlmap .exe (Windows) portable executable;
* Save a lot of more information to the session file, useful when resuming injection on the same target to not loose time on identifying injection, UNION fields and back-end DBMS twice or more times;
* Improved automatic check for parenthesis when testing and forging SQL query vector;
* Now it checks for SQL injection on all GET/POST/Cookie parameters then it lets the user select which parameter to perform the injection on in case that more than one is injectable;
* Implemented support for HTTPS requests over HTTP(S) proxy;
* Added a check to handle NULL or not available queries output;
* More entropy (randomStr() and randomInt() functions in lib/core/common.py) in inband SQL injection concatenated query and in AND condition checks;
* Improved XML files structure;
* Implemented the possibility to change the HTTP Referer header;
* Added support to resume from session file also when running with inband SQL injection attack;
* Added an option (`--os-shell`) to execute operating system commands if the back-end DBMS is MySQL, the web server has the PHP engine active and permits write access on a directory within the document root;
* Added a check to assure that the provided string to match (`--string`) is within the page content;
* Fixed various queries in XML file;
* Added LIMIT, ORDER BY and COUNT queries to the XML file and adapted the library to parse it;
* Fixed password fetching function, mainly for Microsoft SQL Server and reviewed the password hashes parsing function;
* Major bug fixed to avoid tracebacks when the testable parameter(s) is dynamic, but not injectable;
* Enhanced logging system: added three more levels of verbosity to show also HTTP sent and received traffic;
* Enhancement to handle Set-Cookie from target url and automatically re-establish the Session when it expires;
* Added support to inject also on Set-Cookie parameters;
* Implemented TAB completion and command history on both `--sql-shell` and `--os-shell`;
* Renamed some command line options;
* Added a conversion library;
* Added code schema and reminders for future developments;
* Added Copyright comment and $Id$;
* Updated the command line layout and help messages;
* Updated some docstrings;
* Updated documentation files.

# Version 0.5 (2007-11-04)

* Added support for Oracle database management system
* Extended inband SQL injection functionality (`--union-use`) to all other possible queries since it only worked with `-e` and `--file` on all DMBS plugins;
* Added support to extract database users password hash on Microsoft SQL Server;
* Added a fuzzer function with the aim to parse HTML page looking for standard database error messages consequently improving database fingerprinting;
* Added support for SQL injection on HTTP Cookie and User-Agent headers;
* Reviewed HTTP request library (lib/request.py) to support the extended inband SQL injection functionality. Split getValue() into getInband() and getBlind();
* Major enhancements in common library and added checkForBrackets() method to check if the bracket(s) are needed to perform a UNION query SQL injection attack;
* Implemented `--dump-all` functionality to dump entire DBMS data from all databases tables;
* Added support to exclude DBMS system databases' when enumeration tables and dumping their entries (`--exclude-sysdbs`);
* Implemented in Dump.dbTableValues() method the CSV file dumped data automatic saving in csv/ folder by default;
* Added DB2, Informix and Sybase DBMS error messages and minor improvements in xml/errors.xml;
* Major improvement in all three DBMS plugins so now sqlmap does not get entire databases' tables structure when all of database/table/ column are specified to be dumped;
* Important fixes in lib/option.py to make sqlmap properly work also with python 2.5 and handle the CSV dump files creation work also under Windows operating system, function __setCSVDir() and fixed also in lib/dump.py;
* Minor enhancement in lib/injection.py to randomize the number requested to test the presence of a SQL injection affected parameter and implemented the possibilities to break (q) the for cycle when using the google dork option (`-g`);
* Minor fix in lib/request.py to properly encode the url to request in case the "fixed" part of the url has blank spaces;
* More minor layout enhancements in some libraries;
* Renamed DMBS plugins;
* Complete code refactoring, a lot of minor and some major fixes in libraries, many minor improvements;
* Updated all documentation files.

# Version 0.4 (2007-06-15)

* Added DBMS fingerprint based also upon HTML error messages parsing defined in lib/parser.py which reads an XML file defining default error messages for each supported DBMS;
* Added Microsoft SQL Server extensive DBMS fingerprint checks based upon accurate '@@version' parsing matching on an XML file to get also the exact patching level of the DBMS;
* Added support for query ETA (Estimated Time of Arrival) real time calculation (`--eta`);
* Added support to extract database management system users password hash on MySQL and PostgreSQL (`--passwords`);
* Added docstrings to all functions, classes and methods, consequently released the sqlmap development documentation <https://sqlmap.org/dev/>;
* Implemented Google dorking feature (`-g`) to take advantage of Google results affected by SQL injection to perform other command line argument on their DBMS;
* Improved logging functionality: passed from banal 'print' to Python native logging library;
* Added support for more than one parameter in `-p` command line option;
* Added support for HTTP Basic and Digest authentication methods (`--basic-auth` and `--digest-auth`);
* Added the command line option `--remote-dbms` to manually specify the remote DBMS;
* Major improvements in union.UnionCheck() and union.UnionUse() functions to make it possible to exploit inband SQL injection also with database comment characters (`--` and `#`) in UNION query statements;
* Added the possibility to save the output into a file while performing the queries (`-o OUTPUTFILE`) so it is possible to stop and resume the same query output retrieving in a second time (`--resume`);
* Added support to specify the database table column to enumerate (`-C COL`);
* Added inband SQL injection (UNION query) support (`--union-use`);
* Complete code refactoring, a lot of minor and some major fixes in libraries, many minor improvements;
* Reviewed the directory tree structure;
* Split lib/common.py: inband injection functionalities now are moved to lib/union.py;
* Updated documentation files.

# Version 0.3 (2007-01-20)

* Added module for MS SQL Server;
* Strongly improved MySQL dbms active fingerprint and added MySQL comment injection check;
* Added PostgreSQL dbms active fingerprint;
* Added support for string match (`--string`);
* Added support for UNION check (`--union-check`);
* Removed duplicated code, delegated most of features to the engine in common.py and option.py;
* Added support for `--data` command line argument to pass the string for POST requests;
* Added encodeParams() method to encode url parameters before making http request;
* Many bug fixes;
* Rewritten documentation files;
* Complete code restyling.

# Version 0.2 (2006-12-13)

* complete refactor of entire program;
* added TODO and THANKS files;
* added some papers references in README file;
* moved headers to user-agents.txt, now -f parameter specifies a file (user-agents.txt) and randomize the selection of User-Agent header;
* strongly improved program plugins (mysqlmap.py and postgres.py), major enhancements: * improved active mysql fingerprint check_dbms(); * improved enumeration functions for both databases; * minor changes in the unescape() functions;
* replaced old inference algorithm with a new bisection algorithm.
* reviewed command line parameters, now with -p it's possible to specify the parameter you know it's vulnerable to sql injection, this way the script won't perform the sql injection checks itself; removed the TOKEN parameter;
* improved Common class, adding support for http proxy and http post method in hash_page;
* added OptionCheck class in option.py which performs all needed checks on command line parameters and values;
* added InjectionCheck class in injection.py which performs check on url stability, dynamics of parameters and injection on dynamic url parameters;
* improved output methods in dump.py;
* layout enhancement on main program file (sqlmap.py), adapted to call new option/injection classes and improvements on catching of exceptions.
