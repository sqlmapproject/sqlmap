#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import importlib
import logging
import os
import re
import sys
import traceback
import warnings

_sqlalchemy = None
_sqlalchemyLoaded = False

def getSqlalchemy():
    """
    Lazily imports the optional SQLAlchemy package (the import itself is ~100ms, so it must not run on
    every sqlmap startup; it is only needed for '-d' connections or the missing-driver hint)
    """

    global _sqlalchemy, _sqlalchemyLoaded

    if not _sqlalchemyLoaded:
        _sqlalchemyLoaded = True

        try:
            import MySQLdb  # used by SQLAlchemy in case of MySQL
            warnings.filterwarnings("error", category=MySQLdb.Warning)
        except (ImportError, AttributeError):
            pass

        # Reference: https://github.com/sqlmapproject/sqlmap/issues/5727
        # Reference: https://stackoverflow.com/a/14076841
        try:
            import pymysql
            pymysql.install_as_MySQLdb()
        except (ImportError, AttributeError):
            pass

        _path = list(sys.path)
        try:
            sys.path = sys.path[1:]
            module = importlib.import_module("sqlalchemy")
            if hasattr(module, "dialects"):
                _sqlalchemy = module
                warnings.simplefilter(action="ignore", category=_sqlalchemy.exc.SAWarning)
        except:
            pass
        finally:
            sys.path = _path

    return _sqlalchemy

from lib.core.data import conf
from lib.core.data import logger
from lib.core.dicts import MYSQL_CONNECT_ARGS
from lib.core.exception import SqlmapConnectionException
from lib.core.exception import SqlmapFilePathException
from lib.core.exception import SqlmapMissingDependence
from plugins.generic.connector import Connector as GenericConnector
from thirdparty import six
from thirdparty.six.moves import urllib as _urllib

def getSafeExString(ex, encoding=None):  # Cross-referenced function
    raise NotImplementedError

class SQLAlchemy(GenericConnector):
    def __init__(self, dialect=None):
        GenericConnector.__init__(self)

        self.dialect = dialect
        self.address = conf.direct
        self.engine = None

        if conf.dbmsUser:
            self.address = self.address.replace("'%s':" % conf.dbmsUser, "%s:" % _urllib.parse.quote(conf.dbmsUser))
            self.address = self.address.replace("%s:" % conf.dbmsUser, "%s:" % _urllib.parse.quote(conf.dbmsUser))

        if conf.dbmsPass:
            self.address = self.address.replace(":'%s'@" % conf.dbmsPass, ":%s@" % _urllib.parse.quote(conf.dbmsPass))
            self.address = self.address.replace(":%s@" % conf.dbmsPass, ":%s@" % _urllib.parse.quote(conf.dbmsPass))

        if self.dialect:
            self.address = re.sub(r"\A.+://", "%s://" % self.dialect, self.address)

    def connect(self):
        _sqlalchemy = getSqlalchemy()

        if _sqlalchemy:
            self.initConnection()

            try:
                if not self.port and self.db:
                    if not os.path.exists(self.db):
                        raise SqlmapFilePathException("the provided database file '%s' does not exist" % self.db)

                    _ = self.address.split("//", 1)
                    # Note: SQLAlchemy's absolute-SQLite form is 'sqlite:///' + abspath (the abspath's own
                    # leading '/' completes the triple slash on POSIX). A 4th slash yields db '//path' (only
                    # tolerated on Linux by accident) and, on Windows, '/C:\...' which fails to open.
                    self.address = "%s///%s" % (_[0], os.path.abspath(self.db))

                if self.dialect == "sqlite":
                    engine = _sqlalchemy.create_engine(self.address, connect_args={"check_same_thread": False})
                elif self.dialect == "oracle":
                    engine = _sqlalchemy.create_engine(self.address)
                elif self.dialect == "postgresql":
                    engine = _sqlalchemy.create_engine(self.address, connect_args={"connect_timeout": int(conf.timeout)})
                elif self.dialect == "mysql":
                    engine = _sqlalchemy.create_engine(self.address, connect_args=dict(MYSQL_CONNECT_ARGS, connect_timeout=int(conf.timeout), read_timeout=int(conf.timeout)))
                else:
                    engine = _sqlalchemy.create_engine(self.address, connect_args={})

                self.engine = engine
                self.connector = engine.connect()

                if self.dialect == "mysql":     # Note: needed only for services not responding with a greeting, while queries can last longer
                    self.connector.connection.connection._read_timeout = None
            except (TypeError, ValueError) as ex:
                if "_get_server_version_info" in traceback.format_exc():
                    try:
                        import pymssql
                        if int(pymssql.__version__[0]) < 2:
                            raise SqlmapConnectionException("SQLAlchemy connection issue (obsolete version of pymssql ('%s') is causing problems)" % pymssql.__version__)
                    except ImportError:
                        pass
                    # Note: surface (as a proper SqlmapConnectionException) instead of silently continuing with self.connector left None
                    raise SqlmapConnectionException("SQLAlchemy connection issue ('%s')" % getSafeExString(ex))
                elif "invalid literal for int() with base 10: '0b" in traceback.format_exc():
                    raise SqlmapConnectionException("SQLAlchemy connection issue ('https://bitbucket.org/zzzeek/sqlalchemy/issues/3975')")
                else:
                    # Note: raise as SqlmapConnectionException (like the generic handler below) so the caller's native-connector
                    # fallback engages and no raw TypeError/ValueError can reach sqlmap's top-level handler
                    raise SqlmapConnectionException("SQLAlchemy connection issue ('%s')" % getSafeExString(ex))
            except SqlmapFilePathException:
                raise
            except Exception as ex:
                raise SqlmapConnectionException("SQLAlchemy connection issue ('%s')" % getSafeExString(ex))

            self.printConnected()
        else:
            raise SqlmapMissingDependence("SQLAlchemy not available (e.g. 'pip%s install SQLAlchemy')" % ('3' if six.PY3 else ""))

    def cancel(self, connection=None):
        GenericConnector.cancel(self, connection or self.connector.connection.connection)

    def close(self):
        try:
            GenericConnector.close(self)
        finally:
            # Note: closing the connection only returns it to the engine's pool (the underlying DBAPI
            # connection, e.g. sqlite3, stays open) - disposing the engine is what actually releases it
            if self.engine is not None:
                try:
                    self.engine.dispose()
                except Exception as ex:
                    logger.debug(getSafeExString(ex))
                self.engine = None

    def fetchall(self):
        _sqlalchemy = getSqlalchemy()

        try:
            retVal = []
            for row in self.cursor.fetchall():
                retVal.append(tuple(row))
            return retVal
        except _sqlalchemy.exc.ProgrammingError as ex:
            logger.log(logging.WARN if conf.dbmsHandler else logging.DEBUG, "(remote) %s" % getSafeExString(ex))
            return None

    def execute(self, query, commit=True):
        _sqlalchemy = getSqlalchemy()
        retVal = False

        if commit and self.dialect == "mysql":  # Note: SQLAlchemy hides (i.e. dumps to the stderr) errors of all statements after the first one
            cursor = self.connector.connection.cursor()

            try:
                cursor.execute(query)
                while cursor.nextset():
                    pass
                retVal = True
            except Exception as ex:
                logger.log(logging.WARN if conf.dbmsHandler else logging.DEBUG, "(remote) %s" % getSafeExString(ex))
            finally:
                cursor.close()

            return retVal

        # Reference: https://stackoverflow.com/a/69491015
        if hasattr(_sqlalchemy, "text"):
            query = _sqlalchemy.text(query.replace(':', "\\:"))  # Note: otherwise, ':name' (e.g. inside a string literal) is treated as a bind parameter

        try:
            self.cursor = self.connector.execute(query)
            # Note: SQLAlchemy 2.0+ dropped implicit autocommit (otherwise DML changes - e.g. via --sql-query -
            # would be silently lost). SELECT goes through select() with commit=False so the result set is
            # fetched BEFORE committing: on some drivers (e.g. pymssql) commit() discards the open cursor, which
            # otherwise made every MSSQL '-d' query silently return empty (banner/is-dba/dump all blank).
            if commit and hasattr(self.connector, "commit"):
                self.connector.commit()
            retVal = True
        except (_sqlalchemy.exc.OperationalError, _sqlalchemy.exc.ProgrammingError, _sqlalchemy.exc.DataError, _sqlalchemy.exc.IntegrityError) as ex:
            logger.log(logging.WARN if conf.dbmsHandler else logging.DEBUG, "(remote) %s" % getSafeExString(ex))
            # Roll back the failed statement's transaction so it does not poison every following query with
            # 'InFailedSqlTransaction' (SQLAlchemy 2.0+ keeps the transaction open after an error). Without this
            # a single legitimately-failing probe - e.g. AURORA_VERSION() on vanilla PostgreSQL during
            # fingerprinting - made all later queries silently return wrong values (e.g. '--is-dba' read False)
            if hasattr(self.connector, "rollback"):
                try:
                    self.connector.rollback()
                except Exception:
                    pass
        except _sqlalchemy.exc.InternalError as ex:
            raise SqlmapConnectionException(getSafeExString(ex))

        return retVal

    def select(self, query):
        retVal = None

        # Fetch BEFORE committing (commit=False): committing can discard the open result cursor on some drivers
        # (e.g. pymssql), which silently emptied every MSSQL '-d' result. No DML is persisted by a SELECT anyway.
        if self.execute(query, commit=False):
            retVal = self.fetchall()
            if hasattr(self.connector, "commit"):
                try:
                    self.connector.commit()
                except Exception:
                    pass

        return retVal
