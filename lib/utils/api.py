#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

from __future__ import print_function

import contextlib
import logging
import os
import re
import shlex
import socket
import sqlite3
import sys
import tempfile
import threading
import time

from wsgiref.simple_server import WSGIRequestHandler

from lib.core.common import dataToStdout
from lib.core.common import decodeIdentificator
from lib.core.common import getSafeExString
from lib.core.common import openFile
from lib.core.common import safeCompareStrings
from lib.core.common import saveConfig
from lib.core.common import setColor
from lib.core.common import unArrayizeValue
from lib.core.compat import xrange
from lib.core.convert import decodeBase64
from lib.core.convert import dejsonize
from lib.core.convert import encodeBase64
from lib.core.convert import encodeHex
from lib.core.convert import getBytes
from lib.core.convert import getText
from lib.core.convert import getUnicode
from lib.core.convert import jsonize
from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger
from lib.core.data import paths
from lib.core.datatype import AttribDict
from lib.core.defaults import _defaults
from lib.core.dicts import PART_RUN_CONTENT_TYPES
from lib.core.enums import AUTOCOMPLETE_TYPE
from lib.core.enums import CONTENT_STATUS
from lib.core.enums import CONTENT_TYPE
from lib.core.enums import MKSTEMP_PREFIX
from lib.core.enums import PAYLOAD
from lib.core.exception import SqlmapConnectionException
from lib.core.log import LOGGER_HANDLER
from lib.core.optiondict import optDict
from lib.core.settings import CONSOLE_LOG_ENV
from lib.core.settings import CONSOLE_LOG_LEVEL
from lib.core.settings import IDENTIFICATOR_CHAR_MARKER
from lib.core.settings import IS_WIN
from lib.core.settings import RESTAPI_CLIENT_TIMEOUT
from lib.core.settings import RESTAPI_DEFAULT_ADAPTER
from lib.core.settings import RESTAPI_DEFAULT_ADDRESS
from lib.core.settings import RESTAPI_DEFAULT_PORT
from lib.core.settings import RESTAPI_UNSUPPORTED_OPTIONS
from lib.core.settings import RESTAPI_VERSION
from lib.core.settings import VERSION_STRING
from lib.core.shell import autoCompletion
from lib.core.subprocessng import Popen
from lib.core.threads import setDaemon
from lib.parse.cmdline import cmdLineParser
from thirdparty.bottle.bottle import error as return_error
from thirdparty.bottle.bottle import get
from thirdparty.bottle.bottle import hook
from thirdparty.bottle.bottle import post
from thirdparty.bottle.bottle import request
from thirdparty.bottle.bottle import response
from thirdparty.bottle.bottle import route
from thirdparty.bottle.bottle import run
from thirdparty.bottle.bottle import server_names
from thirdparty import six
from thirdparty.six.moves import http_client as _http_client
from thirdparty.six.moves import input as _input
from thirdparty.six.moves import urllib as _urllib

# Global data storage
class DataStore(object):
    admin_token = ""
    current_db = None
    tasks = dict()
    username = None
    password = None

RESTAPI_READONLY_OPTIONS = ("api", "taskid", "database")

# Reverse map CONTENT_TYPE int -> name (e.g. 2 -> "DBMS_FINGERPRINT"), for machine-readable reports
CONTENT_TYPE_NAMES = dict((v, k) for k, v in vars(CONTENT_TYPE).items() if not k.startswith("_") and isinstance(v, int))

# Task id used for the single-target CLI collector backing --report-json
REPORT_TASKID = 0

# Results that can be reported multiple times in a single run (e.g. one per dumped table)
MULTI_RESULT_TYPES = (CONTENT_TYPE.DUMP_TABLE, CONTENT_TYPE.SQL_QUERY, CONTENT_TYPE.FINDINGS, CONTENT_TYPE.RECORDS)

def _storeData(cursor, taskid, value, status=CONTENT_STATUS.IN_PROGRESS, content_type=None):
    """
    Records a single (status, content_type, value) result row into an IPC-style 'data' table.

    Shared by the REST API (via StdDbOut) and the CLI --report-json collector so both capture
    results through identical logic (partial outputs are appended; a COMPLETE output replaces
    its partials, along with the previous COMPLETE one if there can be only one of the kind).
    """

    if content_type is None:
        if kb.partRun is not None:
            content_type = PART_RUN_CONTENT_TYPES.get(kb.partRun)
        else:
            # Ignore all non-relevant (untyped) messages
            return

    single = status == CONTENT_STATUS.COMPLETE and content_type not in MULTI_RESULT_TYPES
    output = cursor.execute("SELECT id FROM data WHERE taskid = ? AND content_type = ? AND (status = ? OR ?)", (taskid, content_type, CONTENT_STATUS.IN_PROGRESS, single))

    # Delete partial output from the database if we have got a complete output
    if status == CONTENT_STATUS.COMPLETE:
        if len(output) > 0:
            for index in xrange(len(output)):
                cursor.execute("DELETE FROM data WHERE id = ?", (output[index][0],))

        cursor.execute("INSERT INTO data VALUES(NULL, ?, ?, ?, ?)", (taskid, status, content_type, jsonize(value)))
        if kb.partRun:
            kb.partRun = None

    elif status == CONTENT_STATUS.IN_PROGRESS:
        if len(output) == 0:
            cursor.execute("INSERT INTO data VALUES(NULL, ?, ?, ?, ?)", (taskid, status, content_type, jsonize(getUnicode(value))))
        else:
            # Note: appending to the stored (JSON) string, as parsing and rewriting it for each partial output is slow
            cursor.execute("UPDATE data SET value = substr(value, 1, length(value) - 1) || ? WHERE id = ?", (jsonize(getUnicode(value))[1:], output[0][0]))

# Internal detection/plumbing fields that are meaningless to API/report consumers and are stripped
# from the assembled output (the underlying kb/session structures keep them; only the output is cleaned)
INJECTION_INTERNAL_FIELDS = ("conf", "prefix", "suffix", "ptype", "clause")            # detection/construction internals, irrelevant to a result consumer
TECHNIQUE_INTERNAL_FIELDS = ("matchRatio", "trueCode", "falseCode", "trueLength", "templatePayload", "where")  # per-technique internals

def _cleanIdentifier(name):
    """
    Strips SQL identifier quoting (`backticks`, "double quotes", [brackets]) in a DBMS-INDEPENDENT
    way. Used instead of unsafeSQLIdentificatorNaming (which needs Backend.getIdentifiedDbms) so the
    result is identical in the CLI and in the API server process - which has no Backend context
    because the scan ran in a subprocess. Context-free => API and report stay in parity.
    """

    if isinstance(name, six.string_types):
        for ch in ("`", "\"", "[", "]"):
            name = name.replace(ch, "")
            _ = IDENTIFICATOR_CHAR_MARKER % ord(ch)
            name = name.replace(_ * 2, _)   # Note: (escaped) quotes are being doubled
        name = decodeIdentificator(name)
    return name

def _cleanIdentifiersDeep(value):
    """
    Recursively unquotes every identifier in a metadata structure (dict keys and string leaves -
    db/table/column names). Used for the schema-listing content types (TABLES/COLUMNS/SCHEMA/COUNT)
    whose payload is entirely identifiers + types/counts (never user row data), so cleaning every
    string is safe. NOT used for DUMP_TABLE, whose leaf values are real row data.
    """

    if isinstance(value, dict):
        return dict((_cleanIdentifier(k), _cleanIdentifiersDeep(v)) for k, v in value.items())
    elif isinstance(value, (list, tuple)):
        return [_cleanIdentifiersDeep(_) for _ in value]
    elif isinstance(value, six.string_types):
        return _cleanIdentifier(value)
    return value

# Schema-listing content types: pure identifiers + types/counts, so identifier quoting is cleaned
# recursively for consistency with DUMP_TABLE (which is handled separately because it carries row data)
IDENTIFIER_KEYED_TYPES = (CONTENT_TYPE.TABLES, CONTENT_TYPE.COLUMNS, CONTENT_TYPE.SCHEMA, CONTENT_TYPE.COUNT)

def _sanitizeScanData(content_type, value):
    """
    Reshapes an assembled result value into the clean, consumer-facing form used by BOTH the API
    response and the --report-json file: internal detection/plumbing fields are dropped, the
    per-technique map becomes a named list, and dumped-table identifiers are unquoted. Operates on
    the dejsonized copy, so the live kb/session structures are never modified. Falls back to the raw
    value on any surprise.
    """

    try:
        if content_type == CONTENT_TYPE.TECHNIQUES and isinstance(value, (list, tuple)):
            cleaned = []
            for injection in value:
                if not isinstance(injection, dict):
                    cleaned.append(injection)
                    continue
                injection = dict(injection)
                for field in INJECTION_INTERNAL_FIELDS:
                    injection.pop(field, None)
                techniques = injection.get("data")
                if isinstance(techniques, dict):
                    # turn the {"1": {...}, "2": {...}} map (keyed by opaque technique ids) into an
                    # ordered list, each entry naming its technique (e.g. "boolean-based blind")
                    reduced = []
                    for stype in sorted(techniques, key=lambda _: int(_) if str(_).isdigit() else _):
                        details = techniques[stype]
                        if isinstance(details, dict):
                            details = dict(details)
                            for field in TECHNIQUE_INTERNAL_FIELDS:
                                details.pop(field, None)
                            key = int(stype) if str(stype).isdigit() else stype
                            entry = {"technique": PAYLOAD.SQLINJECTION.get(key, key)}
                            entry.update(details)
                            details = entry
                        reduced.append(details)
                    injection["data"] = reduced
                cleaned.append(injection)
            return cleaned

        elif content_type == CONTENT_TYPE.DUMP_TABLE and isinstance(value, dict):
            infos = value.get("__infos__") or {}
            result = {"db": _cleanIdentifier(infos.get("db")), "table": _cleanIdentifier(infos.get("table")), "count": infos.get("count"), "columns": {}}
            for column, cell in value.items():
                if column == "__infos__":
                    continue
                # clean the identifier, drop the per-column display 'length', keep just the values list
                values = cell.get("values") if isinstance(cell, dict) else cell
                if isinstance(values, (list, tuple)):
                    # sqlmap represents a DB NULL as a single space (DUMP_REPLACEMENTS); surface it as
                    # JSON null. An empty string "" is a genuine empty value and is left as-is.
                    values = [None if _ == " " else _ for _ in values]
                result["columns"][_cleanIdentifier(column)] = values
            return result

        elif content_type in IDENTIFIER_KEYED_TYPES and isinstance(value, (dict, list, tuple)):
            return _cleanIdentifiersDeep(value)

    except Exception as ex:
        logger.debug("failed to sanitize scan data (content type %s): %s" % (content_type, getSafeExString(ex)))

    return value

def _assembleData(cursor, taskid):
    """
    Assembles all stored results for a task into the canonical scan-data structure
    {"success": True, "data": [{status, type, type_name, value}, ...], "error": [...]}.

    Shared by the REST API endpoint /scan/<id>/data and the CLI --report-json writer so the two
    produce identical output (the CLI report is this dict plus a 'meta' wrapper).
    """

    json_data_message = list()
    json_errors_message = list()

    for status, content_type, value in cursor.execute("SELECT status, content_type, value FROM data WHERE taskid = ? ORDER BY id ASC", (taskid,)):
        json_data_message.append({"status": status, "type": content_type, "type_name": CONTENT_TYPE_NAMES.get(content_type), "value": _sanitizeScanData(content_type, dejsonize(value))})

    for error, in cursor.execute("SELECT error FROM errors WHERE taskid = ? ORDER BY id ASC", (taskid,)):
        json_errors_message.append(error)

    return {"success": True, "data": json_data_message, "error": json_errors_message}

def setupReportCollector():
    """
    Creates an in-memory IPC-style database used to collect results for a CLI --report-json run.
    Reuses the same Database/schema the REST API uses so capture+assembly logic is shared.
    """

    collector = Database(":memory:")
    collector.connect("report")
    collector.init()

    # record error/critical log messages into the collector so that a CLI --report-json report carries
    # the same 'error' content the REST API exposes via /scan/<id>/data - letting consumers tell a
    # failed/unreachable run apart from a clean "nothing found" one (both otherwise have empty 'data')
    logger.addHandler(ReportErrorRecorder(collector))

    return collector

def writeReportJson(collector, filepath):
    """
    Writes the collected results to filepath as JSON, in the same shape as the REST API's
    /scan/<id>/data response, wrapped with a small 'meta' block for standalone consumers.

    A multi-target run (e.g. '-m' bulk file) stores each target under its own taskid (see
    kb.reportTaskId), so every taskid present in the collector is assembled here; a single-target
    run still yields exactly one taskid and keeps the flat {success, data, error} shape.
    """

    taskids = sorted(row[0] for row in collector.execute("SELECT DISTINCT taskid FROM data")) or [REPORT_TASKID]

    if len(taskids) > 1:
        result = {"success": True, "targets": [_assembleData(collector, taskid) for taskid in taskids]}
    else:
        result = _assembleData(collector, taskids[0])

    result["meta"] = {
        "api_version": int(RESTAPI_VERSION.split(".")[0]),   # MAJOR only - the part that matters for client compatibility
        "sqlmap_version": VERSION_STRING,
        "url": conf.get("url"),
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
    }

    with openFile(filepath, "w+") as f:
        f.write(getText(jsonize(result)))

# API objects
class Database(object):
    filepath = None

    def __init__(self, database=None):
        self.database = self.filepath if database is None else database
        self.connection = None
        self.cursor = None

    def connect(self, who="server"):
        self.connection = sqlite3.connect(self.database, timeout=3, isolation_level=None, check_same_thread=False)
        self.cursor = self.connection.cursor()
        self.cursor.execute("PRAGMA synchronous=OFF")     # Note: otherwise, each (log) message waits for the disk
        self.lock = threading.Lock()
        logger.debug("REST API %s connected to IPC database" % who)

    def disconnect(self):
        if self.cursor:
            self.cursor.close()

        if self.connection:
            self.connection.close()

    def commit(self):
        self.connection.commit()

    def execute(self, statement, arguments=None):
        with self.lock:
            while True:
                try:
                    if arguments:
                        self.cursor.execute(statement, arguments)
                    else:
                        self.cursor.execute(statement)
                except sqlite3.OperationalError as ex:
                    if "locked" not in getSafeExString(ex):
                        raise
                    else:
                        time.sleep(1)
                else:
                    break

            if statement.lstrip().upper().startswith("SELECT"):
                return self.cursor.fetchall()

    def init(self):
        self.execute("CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY AUTOINCREMENT, taskid INTEGER, time TEXT, level TEXT, message TEXT)")
        self.execute("CREATE TABLE IF NOT EXISTS data(id INTEGER PRIMARY KEY AUTOINCREMENT, taskid INTEGER, status INTEGER, content_type INTEGER, value TEXT)")
        self.execute("CREATE TABLE IF NOT EXISTS errors(id INTEGER PRIMARY KEY AUTOINCREMENT, taskid INTEGER, error TEXT)")

        for table in ("logs", "data", "errors"):
            self.execute("CREATE INDEX IF NOT EXISTS %s_taskid ON %s(taskid)" % (table, table))

class Task(object):
    def __init__(self, taskid, remote_addr):
        self.remote_addr = remote_addr
        self.process = None
        self.config_file = None
        self.output_directory = None
        self.options = None
        self._original_options = None
        self.initialize_options(taskid)

    def initialize_options(self, taskid):
        datatype = {"boolean": False, "string": None, "integer": None, "float": None}
        self.options = AttribDict()

        for _ in optDict:
            for name, type_ in optDict[_].items():
                type_ = unArrayizeValue(type_)
                self.options[name] = _defaults.get(name, datatype[type_])

        # Let sqlmap engine knows it is getting called by the API,
        # the task ID and the file path of the IPC database
        self.options.api = True
        self.options.taskid = taskid
        self.options.database = Database.filepath

        # Enforce batch mode and disable coloring and ETA
        self.options.batch = True
        self.options.disableColoring = True
        self.options.eta = False

        self._original_options = AttribDict(self.options)

    def set_option(self, option, value):
        self.options[option] = value

    def get_option(self, option):
        return self.options[option]

    def get_options(self):
        return self.options

    def reset_options(self):
        self.options = AttribDict(self._original_options)

    def engine_start(self):
        self.remove_config_file()
        handle, configFile = tempfile.mkstemp(prefix=MKSTEMP_PREFIX.CONFIG, text=True)
        self.config_file = configFile

        try:
            os.close(handle)
            saveConfig(self.options, configFile)

            if os.path.exists("sqlmap.py"):
                self.process = Popen([sys.executable or "python", "sqlmap.py", "--api", "-c", configFile], shell=False, close_fds=not IS_WIN)
            elif os.path.exists(os.path.join(os.getcwd(), "sqlmap.py")):
                self.process = Popen([sys.executable or "python", "sqlmap.py", "--api", "-c", configFile], shell=False, cwd=os.getcwd(), close_fds=not IS_WIN)
            elif os.path.exists(os.path.join(os.path.abspath(os.path.dirname(sys.argv[0])), "sqlmap.py")):
                self.process = Popen([sys.executable or "python", "sqlmap.py", "--api", "-c", configFile], shell=False, cwd=os.path.join(os.path.abspath(os.path.dirname(sys.argv[0]))), close_fds=not IS_WIN)
            else:
                self.process = Popen(["sqlmap", "--api", "-c", configFile], shell=False, close_fds=not IS_WIN)
        except:
            self.remove_config_file()
            raise

    def remove_config_file(self):
        if self.config_file:
            try:
                os.remove(self.config_file)
            except OSError:
                pass
            self.config_file = None

    def engine_stop(self):
        if self.process:
            self.process.terminate()
            retVal = self.process.wait()
            self.remove_config_file()
            return retVal
        else:
            return None

    def engine_process(self):
        return self.process

    def engine_kill(self):
        if self.process:
            try:
                self.process.kill()
                retVal = self.process.wait()
                self.remove_config_file()
                return retVal
            except:
                pass
        return None

    def engine_get_id(self):
        if self.process:
            return self.process.pid
        else:
            return None

    def engine_get_returncode(self):
        if self.process:
            if self.process.poll() is not None:
                self.remove_config_file()   # Note: contains credentials, cookies, etc.
            return self.process.returncode
        else:
            return None

    def engine_has_terminated(self):
        return isinstance(self.engine_get_returncode(), int)

# Wrapper functions for sqlmap engine
class StdDbOut(object):
    def __init__(self, taskid, messagetype="stdout"):
        # Overwrite system standard output and standard error to write
        # to an IPC database
        self.messagetype = messagetype
        self.taskid = taskid

        if self.messagetype == "stdout":
            sys.stdout = self
        else:
            sys.stderr = self

    def write(self, value, status=CONTENT_STATUS.IN_PROGRESS, content_type=None):
        if self.messagetype == "stdout":
            # Note: otherwise ignored messages (e.g. findings of non-SQL techniques, answered questions) are of interest to the user interfaces
            if content_type is None and kb.partRun is None and os.environ.get(CONSOLE_LOG_ENV) and isinstance(value, six.string_types) and '\n' in value and value.strip():
                conf.databaseCursor.execute("INSERT INTO logs VALUES(NULL, ?, ?, ?, ?)", (self.taskid, time.strftime("%X"), CONSOLE_LOG_LEVEL, getUnicode(value.strip("\r\n"))))

            # Note: per-target key in multi-target scans, so a later target's COMPLETE row doesn't delete an earlier one's (#2503)
            taskid = "%s-%s" % (self.taskid, kb.reportTaskId) if kb.get("reportTaskId") else self.taskid
            _storeData(conf.databaseCursor, taskid, value, status, content_type)
        else:
            conf.databaseCursor.execute("INSERT INTO errors VALUES(NULL, ?, ?)", (self.taskid, getUnicode(value) if value else ""))

    def flush(self):
        pass

    def close(self):
        pass

    def seek(self):
        pass

class LogRecorder(logging.StreamHandler):
    def emit(self, record):
        """
        Record emitted events to IPC database for asynchronous I/O
        communication with the parent process
        """
        message = getUnicode(record.msg % record.args if record.args else record.msg)
        conf.databaseCursor.execute("INSERT INTO logs VALUES(NULL, ?, ?, ?, ?)", (conf.taskid, time.strftime("%X"), record.levelname, message))

        if record.levelno >= logging.ERROR:  # Note: same as in case of ReportErrorRecorder
            conf.databaseCursor.execute("INSERT INTO errors VALUES(NULL, ?, ?)", (conf.taskid, message))

class ReportErrorRecorder(logging.Handler):
    def __init__(self, collector):
        """
        Records error/critical log messages into a report collector's 'errors' table (the counterpart
        of StdDbOut's stderr branch for CLI --report-json runs)
        """
        logging.Handler.__init__(self)
        self.setLevel(logging.ERROR)
        self.collector = collector

    def emit(self, record):
        try:
            taskid = kb.get("reportTaskId", REPORT_TASKID)
            self.collector.execute("INSERT INTO errors VALUES(NULL, ?, ?)", (taskid, getUnicode(record.msg % record.args if record.args else record.msg)))
        except Exception:
            pass

def setRestAPILog():
    if conf.api:
        try:
            conf.databaseCursor = Database(conf.database)
            conf.databaseCursor.connect("client")
        except sqlite3.OperationalError as ex:
            raise SqlmapConnectionException("%s ('%s')" % (ex, conf.database))

        # Set a logging handler that writes log messages to a IPC database
        logger.removeHandler(LOGGER_HANDLER)
        LOGGER_RECORDER = LogRecorder()
        logger.addHandler(LOGGER_RECORDER)

        if os.environ.get(CONSOLE_LOG_ENV) and not IS_WIN:
            parent = os.getppid()

            def _watch():                                                  # Note: otherwise, target would be still tested after the user interface gets killed
                while os.getppid() == parent:
                    time.sleep(1)
                os._exit(1)

            thread = threading.Thread(target=_watch, name="watcher")
            setDaemon(thread)
            thread.start()

# Generic functions
def is_admin(token):
    return safeCompareStrings(DataStore.admin_token, token)

def validate_task_options(taskid, options, caller):
    if not isinstance(options, dict):
        logger.warning("[%s] Invalid JSON options provided to %s()" % (taskid, caller))
        return "Invalid JSON options"

    for key in options:
        if key in RESTAPI_UNSUPPORTED_OPTIONS or key in RESTAPI_READONLY_OPTIONS:
            logger.warning("[%s] Unsupported option '%s' provided to %s()" % (taskid, key, caller))
            return "Unsupported option '%s'" % key
        elif key == "tamper" and re.search(r"[/\\]", "%s" % (options[key],)):  # Note: only those shipped with sqlmap (others are arbitrary local code)
            logger.warning("[%s] Custom tamper script provided to %s()" % (taskid, caller))
            return "Unsupported value for option '%s'" % key
        elif key not in DataStore.tasks[taskid].options:
            logger.warning("[%s] Unknown option '%s' provided to %s()" % (taskid, key, caller))
            return "Unknown option '%s'" % key

@hook('before_request')
def check_authentication():
    if not any((DataStore.username, DataStore.password)):
        return

    authorization = request.headers.get("Authorization", "")
    match = re.search(r"(?i)\ABasic\s+([^\s]+)", authorization)

    if not match:
        request.environ["PATH_INFO"] = "/error/401"

    try:
        creds = decodeBase64(match.group(1), binary=False)
    except:
        request.environ["PATH_INFO"] = "/error/401"
    else:
        if ':' not in creds:
            request.environ["PATH_INFO"] = "/error/401"
        else:
            username, password = creds.split(':', 1)
            if not (safeCompareStrings(username.strip(), DataStore.username or "") and safeCompareStrings(password.strip(), DataStore.password or "")):  # Note: constant-time comparison (mirrors is_admin) to avoid a timing side-channel on the credentials
                request.environ["PATH_INFO"] = "/error/401"

@hook("after_request")
def security_headers(json_header=True):
    """
    Set some headers across all HTTP responses
    """
    response.headers["Server"] = "Server"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Pragma"] = "no-cache"
    response.headers["Cache-Control"] = "no-cache"
    response.headers["Expires"] = "0"

    if json_header:
        response.content_type = "application/json; charset=UTF-8"

##############################
# HTTP Status Code functions #
##############################

@return_error(400)  # Bad Request (e.g. malformed JSON in the request body)
def error400(error=None):
    security_headers()
    return jsonize({"success": False, "message": "Invalid JSON options"})

@return_error(401)  # Access Denied
def error401(error=None):
    security_headers(False)
    return "Access denied"

@return_error(404)  # Not Found
def error404(error=None):
    security_headers(False)
    return "Nothing here"

@return_error(405)  # Method Not Allowed (e.g. when requesting a POST method via GET)
def error405(error=None):
    security_headers(False)
    return "Method not allowed"

@return_error(500)  # Internal Server Error
def error500(error=None):
    security_headers(False)
    return "Internal server error"

#############
# Auxiliary #
#############

@route('/error/401', method="ANY")
def path_401():
    response.status = 401
    return response

#############################
# Task management functions #
#############################

# Users' methods
@get("/task/new")
def task_new():
    """
    Create a new task
    """
    taskid = encodeHex(os.urandom(8), binary=False)
    remote_addr = request.remote_addr

    DataStore.tasks[taskid] = Task(taskid, remote_addr)

    logger.debug("Created new task: '%s'" % taskid)
    return jsonize({"success": True, "taskid": taskid})

@get("/task/<taskid>/delete")
def task_delete(taskid):
    """
    Delete an existing task
    """
    if taskid in DataStore.tasks:
        DataStore.tasks[taskid].engine_kill()
        DataStore.tasks.pop(taskid)

        logger.debug("(%s) Deleted task" % taskid)
        return jsonize({"success": True})
    else:
        response.status = 404
        logger.warning("[%s] Non-existing task ID provided to task_delete()" % taskid)
        return jsonize({"success": False, "message": "Non-existing task ID"})

###################
# Admin functions #
###################

@get("/admin/list")
@get("/admin/<token>/list")
def task_list(token=None):
    """
    Pull task list
    """
    tasks = {}

    for key in list(DataStore.tasks):
        if is_admin(token) or DataStore.tasks[key].remote_addr == request.remote_addr:
            # NOTE: tolerate a task being deleted concurrently (scan_status would then return an
            # error envelope without a "status" key); skip it rather than raising KeyError
            status = dejsonize(scan_status(key)).get("status")
            if status is not None:
                tasks[key] = status

    logger.debug("(%s) Listed task pool (%s)" % (token, "admin" if is_admin(token) else request.remote_addr))
    return jsonize({"success": True, "tasks": tasks, "tasks_num": len(tasks)})

@get("/admin/flush")
@get("/admin/<token>/flush")
def task_flush(token=None):
    """
    Flush task spool (delete all tasks)
    """

    for key in list(DataStore.tasks):
        if is_admin(token) or DataStore.tasks[key].remote_addr == request.remote_addr:
            DataStore.tasks[key].engine_kill()
            del DataStore.tasks[key]

    logger.debug("(%s) Flushed task pool (%s)" % (token, "admin" if is_admin(token) else request.remote_addr))
    return jsonize({"success": True})

##################################
# sqlmap core interact functions #
##################################

# Handle task's options
@get("/option/<taskid>/list")
def option_list(taskid):
    """
    List options for a certain task ID
    """
    if taskid not in DataStore.tasks:
        logger.warning("[%s] Invalid task ID provided to option_list()" % taskid)
        return jsonize({"success": False, "message": "Invalid task ID"})

    logger.debug("(%s) Listed task options" % taskid)
    return jsonize({"success": True, "options": DataStore.tasks[taskid].get_options()})

@post("/option/<taskid>/get")
def option_get(taskid):
    """
    Get value of option(s) for a certain task ID
    """
    if taskid not in DataStore.tasks:
        logger.warning("[%s] Invalid task ID provided to option_get()" % taskid)
        return jsonize({"success": False, "message": "Invalid task ID"})

    options = request.json or []
    results = {}

    if not isinstance(options, (list, dict)) or not all(isinstance(_, six.string_types) for _ in options):
        logger.warning("[%s] Invalid JSON options provided to option_get()" % taskid)
        return jsonize({"success": False, "message": "Invalid JSON options"})

    for option in options:
        if option in DataStore.tasks[taskid].options:
            results[option] = DataStore.tasks[taskid].options[option]
        else:
            logger.debug("(%s) Requested value for unknown option '%s'" % (taskid, option))
            return jsonize({"success": False, "message": "Unknown option '%s'" % option})

    logger.debug("(%s) Retrieved values for option(s) '%s'" % (taskid, ','.join(options)))

    return jsonize({"success": True, "options": results})

@post("/option/<taskid>/set")
def option_set(taskid):
    """
    Set value of option(s) for a certain task ID
    """

    if taskid not in DataStore.tasks:
        logger.warning("[%s] Invalid task ID provided to option_set()" % taskid)
        return jsonize({"success": False, "message": "Invalid task ID"})

    if request.json is None:
        logger.warning("[%s] Invalid JSON options provided to option_set()" % taskid)
        return jsonize({"success": False, "message": "Invalid JSON options"})

    message = validate_task_options(taskid, request.json, "option_set")
    if message:
        return jsonize({"success": False, "message": message})

    for option, value in request.json.items():
        DataStore.tasks[taskid].set_option(option, value)

    logger.debug("(%s) Requested to set options" % taskid)
    return jsonize({"success": True})

# Handle scans
@post("/scan/<taskid>/start")
def scan_start(taskid):
    """
    Launch a scan
    """

    if taskid not in DataStore.tasks:
        logger.warning("[%s] Invalid task ID provided to scan_start()" % taskid)
        return jsonize({"success": False, "message": "Invalid task ID"})

    if request.json is None:
        logger.warning("[%s] Invalid JSON options provided to scan_start()" % taskid)
        return jsonize({"success": False, "message": "Invalid JSON options"})

    if DataStore.tasks[taskid].engine_process() is not None and not DataStore.tasks[taskid].engine_has_terminated():
        logger.warning("[%s] Scan already running" % taskid)
        return jsonize({"success": False, "message": "Scan already running"})

    message = validate_task_options(taskid, request.json, "scan_start")
    if message:
        return jsonize({"success": False, "message": message})

    # Initialize sqlmap engine's options with user's provided options, if any
    for option, value in request.json.items():
        DataStore.tasks[taskid].set_option(option, value)

    # Launch sqlmap engine in a separate process
    DataStore.tasks[taskid].engine_start()

    logger.debug("(%s) Started scan" % taskid)
    return jsonize({"success": True, "engineid": DataStore.tasks[taskid].engine_get_id()})

@get("/scan/<taskid>/stop")
def scan_stop(taskid):
    """
    Stop a scan
    """

    if (taskid not in DataStore.tasks or DataStore.tasks[taskid].engine_process() is None or DataStore.tasks[taskid].engine_has_terminated()):
        logger.warning("[%s] Invalid task ID provided to scan_stop()" % taskid)
        return jsonize({"success": False, "message": "Invalid task ID"})

    DataStore.tasks[taskid].engine_stop()

    logger.debug("(%s) Stopped scan" % taskid)
    return jsonize({"success": True})

@get("/scan/<taskid>/kill")
def scan_kill(taskid):
    """
    Kill a scan
    """

    if (taskid not in DataStore.tasks or DataStore.tasks[taskid].engine_process() is None or DataStore.tasks[taskid].engine_has_terminated()):
        logger.warning("[%s] Invalid task ID provided to scan_kill()" % taskid)
        return jsonize({"success": False, "message": "Invalid task ID"})

    DataStore.tasks[taskid].engine_kill()

    logger.debug("(%s) Killed scan" % taskid)
    return jsonize({"success": True})

@get("/scan/<taskid>/status")
def scan_status(taskid):
    """
    Returns status of a scan
    """

    if taskid not in DataStore.tasks:
        logger.warning("[%s] Invalid task ID provided to scan_status()" % taskid)
        return jsonize({"success": False, "message": "Invalid task ID"})

    if DataStore.tasks[taskid].engine_process() is None:
        status = "not running"
    else:
        status = "terminated" if DataStore.tasks[taskid].engine_has_terminated() is True else "running"

    logger.debug("(%s) Retrieved scan status" % taskid)
    return jsonize({
        "success": True,
        "status": status,
        "returncode": DataStore.tasks[taskid].engine_get_returncode()
    })

@get("/scan/<taskid>/data")
def scan_data(taskid):
    """
    Retrieve the data of a scan
    """

    if taskid not in DataStore.tasks:
        logger.warning("[%s] Invalid task ID provided to scan_data()" % taskid)
        return jsonize({"success": False, "message": "Invalid task ID"})

    # Read all data and error messages from the IPC database (shared assembler - same output as --report-json)
    result = _assembleData(DataStore.current_db, taskid)

    # Note: fold in per-target rows ('<taskid>-<n>', see StdDbOut.write) of multi-target scans, in target order
    prefix = "%s-" % taskid
    subtaskids = [_[0] for _ in DataStore.current_db.execute("SELECT DISTINCT taskid FROM data WHERE taskid LIKE ?", (prefix + '%',)) if _[0][len(prefix):].isdigit()]
    for subtaskid in sorted(subtaskids, key=lambda _: int(_[len(prefix):])):
        result["data"].extend(_assembleData(DataStore.current_db, subtaskid)["data"])

    logger.debug("(%s) Retrieved scan data and error messages" % taskid)
    return jsonize(result)

# Functions to handle scans' logs
@get("/scan/<taskid>/log/<start>/<end>")
def scan_log_limited(taskid, start, end):
    """
    Retrieve a subset of log messages
    """

    json_log_messages = list()

    if taskid not in DataStore.tasks:
        logger.warning("[%s] Invalid task ID provided to scan_log_limited()" % taskid)
        return jsonize({"success": False, "message": "Invalid task ID"})

    if not all(re.search(r"\A[0-9]{1,18}\Z", _) for _ in (start, end)) or int(end) < int(start):  # Note: up to the range of SQLite's INTEGER
        logger.warning("[%s] Invalid start or end value provided to scan_log_limited()" % taskid)
        return jsonize({"success": False, "message": "Invalid start or end value, must be digits"})

    start = max(1, int(start))
    end = max(1, int(end))

    # Read a subset of log messages from the IPC database
    for time_, level, message in DataStore.current_db.execute("SELECT time, level, message FROM logs WHERE taskid = ? AND id >= ? AND id <= ? ORDER BY id ASC", (taskid, start, end)):
        json_log_messages.append({"time": time_, "level": level, "message": message})

    logger.debug("(%s) Retrieved scan log messages subset" % taskid)
    return jsonize({"success": True, "log": json_log_messages})

@get("/scan/<taskid>/log")
def scan_log(taskid):
    """
    Retrieve the log messages
    """

    json_log_messages = list()

    if taskid not in DataStore.tasks:
        logger.warning("[%s] Invalid task ID provided to scan_log()" % taskid)
        return jsonize({"success": False, "message": "Invalid task ID"})

    # Read all log messages from the IPC database
    for time_, level, message in DataStore.current_db.execute("SELECT time, level, message FROM logs WHERE taskid = ? ORDER BY id ASC", (taskid,)):
        json_log_messages.append({"time": time_, "level": level, "message": message})

    logger.debug("(%s) Retrieved scan log messages" % taskid)
    return jsonize({"success": True, "log": json_log_messages})

# Function to handle files inside the output directory
@get("/download/<taskid>/<target>/<filename:path>")
def download(taskid, target, filename):
    """
    Download a certain file from the file system
    """

    if taskid not in DataStore.tasks:
        logger.warning("[%s] Invalid task ID provided to download()" % taskid)
        return jsonize({"success": False, "message": "Invalid task ID"})

    path = os.path.abspath(os.path.join(paths.SQLMAP_OUTPUT_PATH, target, filename))
    # Prevent file path traversal
    if not path.startswith(os.path.join(paths.SQLMAP_OUTPUT_PATH, "")):
        logger.warning("[%s] Forbidden path (%s)" % (taskid, target))
        return jsonize({"success": False, "message": "Forbidden path"})

    if os.path.isfile(path):
        logger.debug("(%s) Retrieved content of file %s" % (taskid, target))
        with openFile(path, "rb") as f:
            content = f.read()
        return jsonize({"success": True, "file": encodeBase64(content, binary=False)})
    else:
        logger.warning("[%s] File does not exist (%s)" % (taskid, target))
        return jsonize({"success": False, "message": "File does not exist"})

@get("/version")
def version(token=None):
    """
    Fetch server version
    """

    logger.debug("Fetched version (%s)" % ("admin" if is_admin(token) else request.remote_addr))
    return jsonize({"success": True, "version": VERSION_STRING.split('/')[-1], "api_version": int(RESTAPI_VERSION.split(".")[0])})

class _RequestHandler(WSGIRequestHandler):
    timeout = RESTAPI_CLIENT_TIMEOUT  # Note: otherwise a single inactive connection blocks everybody else

    def address_string(self):
        return self.client_address[0]

    def log_message(self, *args, **kwargs):
        pass

    def handle(self):
        try:
            WSGIRequestHandler.handle(self)
        except socket.timeout:
            pass

def server(host=RESTAPI_DEFAULT_ADDRESS, port=RESTAPI_DEFAULT_PORT, adapter=RESTAPI_DEFAULT_ADAPTER, username=None, password=None, database=None):
    """
    REST API server
    """

    if not all((username, password)):
        logger.critical("REST API server requires both username and password")

    DataStore.admin_token = encodeHex(os.urandom(16), binary=False)
    DataStore.username = username
    DataStore.password = password

    if not database:
        _, Database.filepath = tempfile.mkstemp(prefix=MKSTEMP_PREFIX.IPC, text=False)
        os.close(_)
    else:
        Database.filepath = database

    if port == 0:  # random
        with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
            s.bind((host, 0))
            port = s.getsockname()[1]

    logger.info("Running REST API server at '%s:%d'.." % (host, port))
    logger.info("Admin (secret) token: %s" % DataStore.admin_token)
    logger.debug("IPC database: '%s'" % Database.filepath)

    # Initialize IPC database
    DataStore.current_db = Database()
    DataStore.current_db.connect()
    DataStore.current_db.init()

    # Run RESTful API
    try:
        # Supported adapters: aiohttp, auto, bjoern, cgi, cherrypy, diesel, eventlet, fapws3, flup, gae, gevent, geventSocketIO, gunicorn, meinheld, paste, rocket, tornado, twisted, waitress, wsgiref
        # Reference: https://bottlepy.org/docs/dev/deployment.html || bottle.server_names

        if adapter == "gevent":
            from gevent import monkey
            monkey.patch_all()
        elif adapter == "eventlet":
            import eventlet
            eventlet.monkey_patch()
        logger.debug("Using adapter '%s' to run Bottle" % adapter)
        run(host=host, port=port, quiet=True, debug=True, server=adapter, **({"handler_class": _RequestHandler} if adapter == "wsgiref" else {}))
    except (socket.error, OverflowError) as ex:                            # Note: e.g. no permissions, unknown host or an invalid port
        if "already in use" in getSafeExString(ex):
            logger.error("Address already in use ('%s:%s')" % (host, port))
        else:
            logger.critical("unable to run the server at '%s:%s' ('%s')" % (host, port, getSafeExString(ex)))
        return False
    except ImportError:
        if adapter.lower() not in server_names:
            errMsg = "Adapter '%s' is unknown. " % adapter
            errMsg += "List of supported adapters: %s" % ', '.join(sorted(list(server_names.keys())))
        else:
            errMsg = "Server support for adapter '%s' is not installed on this system " % adapter
            errMsg += "(Note: you can try to install it with 'apt install python-%s' or 'pip%s install %s')" % (adapter, '3' if six.PY3 else "", adapter)
        logger.critical(errMsg)
        return False
    finally:
        DataStore.current_db.disconnect()

        # Note: still running scans (if any) are writing to it
        if not database and not any(_.engine_process() and not _.engine_has_terminated() for _ in DataStore.tasks.values()):
            try:
                os.remove(Database.filepath)
            except OSError:
                pass

def _client(url, options=None, check=False):
    logger.debug("Calling '%s'" % url)
    try:
        headers = {"Content-Type": "application/json"}

        if options is not None:
            data = getBytes(jsonize(options), unsafe=False)
        else:
            data = None

        if DataStore.username or DataStore.password:
            headers["Authorization"] = "Basic %s" % encodeBase64("%s:%s" % (DataStore.username or "", DataStore.password or ""), binary=False)

        req = _urllib.request.Request(url, data, headers)
        response = _urllib.request.urlopen(req)
        text = getText(response.read())
    except Exception as ex:
        if check:
            raise
        text = jsonize({"success": False, "message": "Failed to load and parse '%s' (%s)" % (url, getSafeExString(ex))})  # Note: (e.g.) stopped server must not end the whole client session
    return text

def client(host=RESTAPI_DEFAULT_ADDRESS, port=RESTAPI_DEFAULT_PORT, username=None, password=None):
    """
    REST API client
    """

    DataStore.username = username
    DataStore.password = password

    auth = ' --user "%s:%s"' % (username, password) if (username or password) else ""  # REST API requires HTTP Basic auth
    dbgMsg = "Example client access from command line:"
    dbgMsg += "\n\t$ taskid=$(curl -s%s http://%s:%d/task/new | grep -o -I '[a-f0-9]\\{16\\}') && echo $taskid" % (auth, host, port)
    dbgMsg += "\n\t$ curl%s -H \"Content-Type: application/json\" -X POST -d '{\"url\": \"https://sekumart.sekuripy.hr/product.php?id=1\"}' http://%s:%d/scan/$taskid/start" % (auth, host, port)
    dbgMsg += "\n\t$ curl%s http://%s:%d/scan/$taskid/data" % (auth, host, port)
    dbgMsg += "\n\t$ curl%s http://%s:%d/scan/$taskid/log" % (auth, host, port)
    logger.debug(dbgMsg)

    addr = "http://%s:%d" % (host, port)
    logger.info("Starting REST API client to '%s'..." % addr)

    try:
        _client(addr, check=True)
    except Exception as ex:
        if not isinstance(ex, _urllib.error.HTTPError) or ex.code == _http_client.UNAUTHORIZED:
            errMsg = "There has been a problem while connecting to the "
            errMsg += "REST API server at '%s' " % addr
            errMsg += "(%s)" % getSafeExString(ex)
            logger.critical(errMsg)
            return False

    commands = ("help", "new", "use", "data", "log", "status", "option", "stop", "kill", "list", "flush", "version", "exit", "bye", "quit")
    colors = ('red', 'green', 'yellow', 'blue', 'magenta', 'cyan', 'lightgrey', 'lightred', 'lightgreen', 'lightyellow', 'lightblue', 'lightmagenta', 'lightcyan')
    autoCompletion(AUTOCOMPLETE_TYPE.API, commands=commands)

    taskid = None
    logger.info("Type 'help' or '?' for a list of available commands")

    while True:
        try:
            color = colors[int(taskid or "0", 16) % len(colors)]
            command = _input("api%s> " % (" (%s)" % setColor(taskid, color) if taskid else "")).strip()
            command = re.sub(r"\A(\w+)", lambda match: match.group(1).lower(), command)
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if command in ("data", "log", "status", "stop", "kill"):
            if not taskid:
                logger.error("No task ID in use")
                continue
            raw = _client("%s/scan/%s/%s" % (addr, taskid, command))
            res = dejsonize(raw)
            if not res["success"]:
                logger.error("Failed to execute command %s" % command)
            dataToStdout("%s\n" % raw)

        elif command.startswith("option"):
            if not taskid:
                logger.error("No task ID in use")
                continue
            try:
                command, option = command.split(" ", 1)
            except ValueError:
                raw = _client("%s/option/%s/list" % (addr, taskid))
            else:
                options = re.split(r"\s*,\s*", option.strip())
                raw = _client("%s/option/%s/get" % (addr, taskid), options)
            res = dejsonize(raw)
            if not res["success"]:
                logger.error("Failed to execute command %s" % command)
            dataToStdout("%s\n" % raw)

        elif command.startswith("new"):
            if ' ' not in command:
                logger.error("Program arguments are missing")
                continue

            try:
                argv = ["sqlmap.py"] + shlex.split(command)[1:]
            except Exception as ex:
                logger.error("Error occurred while parsing arguments ('%s')" % getSafeExString(ex))
                taskid = None
                continue

            try:
                cmdLineOptions = cmdLineParser(argv).__dict__
            except:
                taskid = None
                continue

            for key in list(cmdLineOptions):
                if cmdLineOptions[key] is None:
                    del cmdLineOptions[key]

            raw = _client("%s/task/new" % addr)
            res = dejsonize(raw)
            if not res["success"]:
                logger.error("Failed to create new task ('%s')" % res.get("message", ""))
                continue
            taskid = res["taskid"]
            logger.info("New task ID is '%s'" % taskid)

            raw = _client("%s/scan/%s/start" % (addr, taskid), cmdLineOptions)
            res = dejsonize(raw)
            if not res["success"]:
                logger.error("Failed to start scan ('%s')" % res.get("message", ""))
                continue
            logger.info("Scanning started")

        elif command.startswith("use"):
            taskid = (command.split()[1] if ' ' in command else "").strip("'\"")
            if not taskid:
                logger.error("Task ID is missing")
                taskid = None
                continue
            elif not re.search(r"\A[0-9a-fA-F]{16}\Z", taskid):
                logger.error("Invalid task ID '%s'" % taskid)
                taskid = None
                continue
            logger.info("Switching to task ID '%s' " % taskid)

        elif command in ("version",):
            raw = _client("%s/%s" % (addr, command))
            res = dejsonize(raw)
            if not res["success"]:
                logger.error("Failed to execute command %s" % command)
            dataToStdout("%s\n" % raw)

        elif command in ("list", "flush"):
            raw = _client("%s/admin/%s" % (addr, command))
            res = dejsonize(raw)
            if not res["success"]:
                logger.error("Failed to execute command %s" % command)
            elif command == "flush":
                taskid = None
            dataToStdout("%s\n" % raw)

        elif command in ("exit", "bye", "quit", 'q'):
            return

        elif command in ("help", "?"):
            msg = "help           Show this help message\n"
            msg += "new ARGS       Start a new scan task with provided arguments (e.g. 'new -u \"https://sekumart.sekuripy.hr/product.php?id=1\"')\n"
            msg += "use TASKID     Switch current context to a different task (e.g. 'use c04d8c5c7582efb4')\n"
            msg += "data           Retrieve and show data for current task\n"
            msg += "log            Retrieve and show log for current task\n"
            msg += "status         Retrieve and show status for current task\n"
            msg += "option OPTION  Retrieve and show option for current task\n"
            msg += "options        Retrieve and show all options for current task\n"
            msg += "stop           Stop current task\n"
            msg += "kill           Kill current task\n"
            msg += "list           Display all tasks\n"
            msg += "version        Fetch server version\n"
            msg += "flush          Flush tasks (delete all tasks)\n"
            msg += "exit           Exit this client\n"

            dataToStdout(msg)

        elif command:
            logger.error("Unknown command '%s'" % command)
