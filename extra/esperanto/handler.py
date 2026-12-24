#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

from .engine import Esperanto
from .records import OracleUndecided


def _sanitize(s):
    """Escape C0/DEL/C1 control bytes in recovered DB content before it is logged - a stored
    value can carry ANSI/OSC sequences that would otherwise drive or forge the sqlmap console."""
    if not isinstance(s, type(u"")):
        return s
    return "".join(c if (u" " <= c < u"\x7f") or c > u"\x9f" else "\\x%02x" % ord(c) for c in s)


def buildHandler():
    """Build the sqlmap dbmsHandler that drives enumeration through this engine when
    the back-end cannot be (or should not be) fingerprinted. sqlmap-core imports are
    deferred here so the engine above stays dependency-free for standalone use.

    The user still commands *what* to retrieve (--banner / --tables / --dump / ...);
    esperanto only works out *how* on a dialect it discovers from scratch, and every
    probe rides sqlmap's own boolean inference (request / comparison / WAF stack)."""
    from lib.core.data import conf
    from lib.core.data import kb
    from lib.core.data import logger
    from lib.core.enums import CHARSET_TYPE
    from lib.core.enums import EXPECTED
    from lib.core.exception import SqlmapDataException
    from lib.core.exception import SqlmapUnsupportedFeatureException
    from lib.request.inject import checkBooleanExpression
    from lib.request.inject import getValue
    from plugins.generic.enumeration import Enumeration
    from plugins.generic.misc import Miscellaneous

    # boolean-blind-only oracle (no inband UNION marker): whole-page true/false, so a
    # reflective target that filters out the reflected marker can't defeat it
    def _blindOracle(condition):
        return getValue(condition, expected=EXPECTED.BOOL, charsetType=CHARSET_TYPE.BINARY,
                        suppressOutput=True, union=False, error=False, time=False)

    _CURRENT = "<current>"      # display/cache key for the unnamed current database (never a real name)

    class _EsperantoHandler(Enumeration, Miscellaneous):
        def __init__(self):
            Enumeration.__init__(self)
            Miscellaneous.__init__(self)
            self._esp = None
            self._notesLogged = 0       # how many dialect.notes already surfaced (see _flushNotes)
            self._identCache = {}       # current user/db: fetch (and announce) once
            self._colCache = {}         # (db, table) -> ordered column names, so a dump
                                        # reuses what --columns already enumerated
            self._scopeCache = {}       # table -> resolved schema (see _scopeFor)

        def __getattr__(self, name):
            # this handler only mixes in Enumeration/Miscellaneous (read-only, boolean-oracle
            # extraction); any DBMS-specific capability (--os-*/--file-*/--sql-shell/--udf-*/--reg-*/
            # --cleanup) has no generic equivalent - fail cleanly instead of an AttributeError deep
            # in action(). Leading underscore excluded so internal/dunder lookups behave normally.
            if name.startswith("_"):
                raise AttributeError(name)
            raise SqlmapUnsupportedFeatureException("Esperanto does not support '%s' (only enumeration and dump are available)" % name)

        def _engine(self):
            if self._esp is None:
                # esperanto is a PURE boolean-oracle engine: every probe is one true/false
                # question, so it gains nothing from UNION/error inband extraction - while
                # those need a concatenated marker whose generic form is CONCAT() when the
                # backend is unidentified (agent.py), and CONCAT() does not exist on SQLite/
                # Firebird/Oracle (they use ||) so every such probe errors. so PREFER the
                # boolean-blind technique: no marker, no concatenation, whole-page true/false,
                # works everywhere. only fall back to whatever-technique-is-available if the
                # target has no usable boolean-blind vector. _ask decides what an undecidable
                # probe MEANS by context (skip a candidate rung vs degrade a data read loudly).
                esp = Esperanto(_blindOracle, retries=2)
                logger.info("Esperanto is discovering the back-end SQL dialect (agnostic mode, boolean-blind)")
                try:
                    esp.discover()
                except RuntimeError:
                    # no usable boolean-blind vector on this target - retry with any technique
                    # sqlmap detected (UNION/error/time); may hit the CONCAT limitation above
                    esp = Esperanto(lambda condition: checkBooleanExpression(condition), retries=2)
                    logger.info("Esperanto is retrying discovery through any available inference technique")
                    try:
                        esp.discover()
                    except RuntimeError as ex:
                        # genuinely unusable (unstable target, or no substring/pattern
                        # primitive) - stop cleanly instead of surfacing an internal traceback
                        raise SqlmapDataException("Esperanto could not establish reliable data extraction on this target (%s)" % ex)
                logger.info("Esperanto identified the back-end SQL dialect: %s" % (esp.identify().get("product") or "unknown"))
                logger.debug("Esperanto dialect: %r" % esp.dialect)
                esp._progress = lambda value: logger.info("retrieved: %s" % _sanitize(value))  # live feedback (sanitized)
                self._esp = esp
                self._notesLogged = 0
                self._flushNotes()                      # discovery-time notes
            return self._esp

        def _flushNotes(self):
            # surface degradation notes LOUDLY as they accrue. Enumeration/dump append notes
            # AFTER discovery, so logging once would hide every runtime degradation (incomplete
            # listing, truncation, blocked paging) - flush the NEW ones after each operation.
            notes = self._esp.dialect.notes if self._esp else []
            for note in notes[self._notesLogged:]:
                logger.warning("Esperanto: %s" % note)
            self._notesLogged = len(notes)

        def _givenDb(self):
            # -D, except the placeholder key that generic code (e.g. --dump-all) copies back into conf.db
            return None if conf.db == _CURRENT else conf.db

        def _scopeDb(self):
            # the database to scope table/column lookups to: -D if given, else the
            # current one. WITHOUT this, a same-named table in another schema (e.g.
            # information_schema.USERS vs shop.users) merges columns and breaks dump.
            return self._givenDb() or self.getCurrentDb()

        def _scopeFor(self, table):
            # scope for a SPECIFIC table: -D wins; else the current schema IF the table
            # is there; else the schema the table actually lives in (PG-family: tables
            # often sit in 'public' while current_schema is the login user's own schema).
            if self._givenDb():
                return self._givenDb()
            if table in self._scopeCache:
                return self._scopeCache[table]
            esp = self._engine()
            cur = self.getCurrentDb()
            scope = cur if (cur and esp.hasTable(table, cur)) else (esp.tableSchema(table) or cur)
            self._scopeCache[table] = scope
            return scope

        def getFingerprint(self):
            # concise fingerprint only; the version banner is shown for --banner, not
            # printed unbidden on every run (and not re-extracted here)
            product = self._engine().identify().get("product") or "unknown"
            return "back-end DBMS: %s (via Esperanto DBMS-agnostic engine)" % product

        def getBanner(self):
            # the ONLY path that blind-reads the full version string (expensive); the
            # fingerprint/product naming never does
            logger.info("fetching banner")
            kb.data.banner = self._engine().banner()
            return kb.data.banner

        def getCurrentUser(self):
            if "user" not in self._identCache:
                expr = self._engine().dialect.identity.get("user")
                if expr:
                    logger.info("fetching current user")
                elif conf.getCurrentUser:
                    logger.warning("Esperanto cannot retrieve the current user on this back-end (no known expression)")
                self._identCache["user"] = self._safeExtract(expr) if expr else None
            kb.data.currentUser = self._identCache["user"]
            return kb.data.currentUser

        def getCurrentDb(self):
            # called repeatedly to scope tables/columns/dump -> fetch and announce once
            if "db" not in self._identCache:
                expr = self._engine().dialect.identity.get("database")
                if expr:
                    logger.info("fetching current database")
                elif conf.getCurrentDb:
                    logger.warning("Esperanto cannot retrieve the current database name on this back-end (no known expression)")
                self._identCache["db"] = self._safeExtract(expr) if expr else None
            kb.data.currentDb = self._identCache["db"]
            return kb.data.currentDb

        def _safeExtract(self, expr):
            # current user/db are used as SQL QUALIFIERS + cache keys + scoping decisions, so
            # they must be EXACT - a truncated/case-ambiguous value here becomes wrong SQL.
            try:
                res = self._esp.extractResult(expr)
            except OracleUndecided:
                logger.warning("Esperanto could not retrieve %s (inconclusive responses)" % expr)
                return None
            if res.value is not None and not res.exact:
                logger.warning("Esperanto could not reliably retrieve %s (%s), ignoring it" % (expr, res.integrity))
                return None
            return res.value

        def isDba(self, user=None):
            # UNKNOWN, not a negative claim: Esperanto has no generic DBA probe, so returning
            # False would assert "not a DBA" on no evidence. Report it can't tell and return
            # None (unknown) so a transient can't be read as a proven privilege verdict.
            logger.warning("Esperanto cannot determine DBA status (no generic privilege probe)")
            kb.data.isDba = None
            return kb.data.isDba

        def getDbs(self):
            logger.info("fetching database names")
            kb.data.cachedDbs = self._engine().enumerate("database", limit=(conf.limitStop or 50)) or []
            if not kb.data.cachedDbs:
                logger.warning("Esperanto could not enumerate database names on this back-end (use only '--tables')")
            self._flushNotes()
            return kb.data.cachedDbs

        def _unsupported(self, what, retVal=None):
            # DBMS-specific catalogs (users, privileges, ...) have no agnostic equivalent - warn and
            # return the empty shape the dumper expects (as native plugins do), so the run goes on
            logger.warning("Esperanto cannot %s (no DBMS-agnostic way)" % what)
            return retVal

        def getUsers(self):
            return self._unsupported("enumerate database users", [])

        def getPasswordHashes(self):
            return self._unsupported("enumerate user password hashes", {})

        def getPrivileges(self, *args, **kwargs):
            return self._unsupported("enumerate user privileges", {})

        def getRoles(self, *args, **kwargs):
            return self._unsupported("enumerate user roles", {})

        def getHostname(self):
            return self._unsupported("enumerate the server hostname")

        def getStatements(self):
            return self._unsupported("enumerate SQL statements", [])

        def getProcedures(self):
            return self._unsupported("enumerate stored procedures", [])

        def getLinks(self):
            return self._unsupported("enumerate database links", [])

        def getAudit(self):
            return self._unsupported("audit the security configuration", [])

        def search(self):
            return self._unsupported("search the back-end (switch '--search')")

        def sqlQuery(self, query):
            return self._unsupported("run custom SQL queries")

        def sqlShell(self):
            return self._unsupported("run custom SQL queries")

        sqlFile = sqlShell

        def _count(self, table, db):
            # COUNT(*) is DBMS-agnostic; None when the table can't be read (missing / not accessible)
            try:
                return self._engine().extractInteger("(SELECT COUNT(*) FROM %s)" % self._engine().qualify(table, db))
            except (OracleUndecided, OverflowError):
                return None

        def getCount(self):
            if conf.tbl:
                tables = [(_.strip(), self._scopeFor(_.strip())) for _ in conf.tbl.split(",") if _.strip()]
            else:
                db, names = next(iter(self.getTables().items()), (_CURRENT, []))
                tables = [(_, None if db == _CURRENT else db) for _ in names]
            kb.data.cachedCounts = {}
            for table, db in tables:
                logger.info("fetching number of entries for table '%s'%s" % (table, (" in database '%s'" % db) if db else ""))
                count = self._count(table, db)
                if count is None:
                    logger.warning("Esperanto could not retrieve the number of entries for table '%s'" % table)
                else:
                    kb.data.cachedCounts.setdefault(db or _CURRENT, {}).setdefault(count, []).append(table)
            self._flushNotes()
            return kb.data.cachedCounts

        def getTables(self, bruteForce=None):
            # scope to the requested database (-D) or the current one, so the listing
            # isn't polluted with every schema's tables (e.g. information_schema)
            db = self._givenDb() or self.getCurrentDb()
            lim = conf.limitStop or 100
            infoMsg = "fetching tables"
            if db:
                infoMsg += " for database '%s'" % db
            logger.info(infoMsg)
            names = self._engine().enumerate("table", limit=lim, schema=db) or []
            if not names and not self._givenDb() and db != "public":
                # current schema empty (PG-family: login-user schema) -> tables usually
                # live in 'public'; broaden rather than report nothing
                logger.info("no tables found, trying database 'public'")
                pub = self._engine().enumerate("table", limit=lim, schema="public") or []
                if pub:
                    names, db = pub, "public"
            kb.data.cachedTables = {db or _CURRENT: names}
            self._flushNotes()
            return kb.data.cachedTables

        def _eachTable(self):
            # option '-T' accepts a comma-separated list of tables
            tables = conf.tbl
            try:
                for table in tables.split(","):
                    if table.strip():
                        conf.tbl = table.strip()
                        yield conf.tbl
            finally:
                conf.tbl = tables

        def getColumns(self, onlyColNames=False, colTuple=None, bruteForce=None, dumpMode=False):
            if not conf.tbl:
                logger.error("Esperanto requires a table (option '-T') to enumerate columns")
                return {}
            if ',' in conf.tbl:
                retVal = {}
                for _ in self._eachTable():
                    for db, tables in self.getColumns(onlyColNames, colTuple, bruteForce, dumpMode).items():
                        retVal.setdefault(db, {}).update(tables)
                kb.data.cachedColumns = retVal
                return kb.data.cachedColumns
            db = self._scopeFor(conf.tbl)
            infoMsg = "fetching columns for table '%s'" % conf.tbl
            if db:
                infoMsg += " in database '%s'" % db
            logger.info(infoMsg)
            names = self._engine().columns(conf.tbl, schema=db) or []
            self._colCache[(db, conf.tbl)] = names       # let a following dump reuse these
            kb.data.cachedColumns = {db or _CURRENT: {conf.tbl: dict((n, None) for n in names)}}
            self._flushNotes()
            return kb.data.cachedColumns

        def getSchema(self):
            esp = self._engine()
            # use the EFFECTIVE db that getTables() actually resolved (it may have broadened to
            # 'public' when the current schema was empty) - recomputing the scope here would miss
            # that and look columns up in the wrong (empty) schema.
            tabmap = self.getTables()
            effdb, tables = next(iter(tabmap.items()), (_CURRENT, []))
            colscope = self._scopeDb() if effdb == _CURRENT else effdb
            schema = {}
            for table in (tables or []):
                schema[table] = dict((n, None) for n in (esp.columns(table, schema=colscope) or []))
            kb.data.cachedColumns = {effdb: schema}
            self._flushNotes()
            return kb.data.cachedColumns

        def dumpTable(self, foundData=None):
            if not conf.tbl:
                logger.error("Esperanto requires a table (option '-T') to dump")
                return
            if ',' in conf.tbl:
                for _ in self._eachTable():
                    self.dumpTable(foundData)
                return
            db = self._scopeFor(conf.tbl)
            cols = [c.strip() for c in conf.col.split(",")] if conf.col else None
            if cols is None:
                cols = self._colCache.get((db, conf.tbl))    # reuse --columns' result; don't re-walk
            infoMsg = "fetching entries"
            if cols:
                infoMsg += " of column(s) '%s'" % ", ".join(cols)
            infoMsg += " for table '%s'" % conf.tbl
            if db:
                infoMsg += " in database '%s'" % db
            logger.info(infoMsg)
            # sqlmap row-SELECTORS change WHICH rows come back, so REFUSE (don't silently return
            # different data): --where filters, --start offsets. --stop is honored as a row cap.
            if getattr(conf, "dumpWhere", None):
                logger.error("Esperanto does not support option '--where' (refusing to return unfiltered rows)")
                return
            if getattr(conf, "limitStart", None):
                logger.error("Esperanto does not support option '--start' (refusing to return the wrong row range)")
                return
            # the SAME qualified reference for count and dump (_count), so a non-default schema can't
            # make the count hit a different (unqualified) table than the dump (#8).
            if conf.limitStop:
                limit = conf.limitStop
            else:
                limit = self._count(conf.tbl, db)
                if limit is None:
                    if not self._engine().hasTable(conf.tbl, db):
                        logger.error("Esperanto could not access table '%s' (non-existent or not accessible)" % conf.tbl)
                        return
                    limit = 1 << 30             # unknown count -> effectively "all" (keyset stops at end)
                logger.info("option '--stop' not used, dumping all %s" % ("%d rows" % limit if limit < (1 << 30) else "rows (count unknown)"))
            result = self._engine().dump(conf.tbl, columns=cols, schema=db, limit=limit)
            if not result or not result["columns"]:
                logger.error("Esperanto could not dump table '%s'" % conf.tbl)
                return
            table_data = {}
            for i, name in enumerate(result["columns"]):
                values = [("NULL" if row[i] is None else row[i]) for row in result["rows"]]
                width = max([len(name)] + [len(v) for v in values]) if values else len(name)
                table_data[name] = {"length": width, "values": values}
            table_data["__infos__"] = {"count": len(result["rows"]), "table": conf.tbl, "db": db or _CURRENT}
            if not result["complete"] and not (conf.limitStop and len(result["rows"]) >= conf.limitStop):   # not when --stop cut it
                logger.warning("Esperanto dump of '%s' may be incomplete" % conf.tbl)
            if not result.get("exact", True):       # coverage may be complete yet content inexact
                logger.warning("Esperanto dump of '%s': values recovered via a collation-dependent "
                               "comparison, so letter case and accents might be inaccurate" % conf.tbl)
            kb.data.dumpedTable = table_data
            self._flushNotes()
            conf.dumper.dbTableValues(kb.data.dumpedTable)

    return _EsperantoHandler()
