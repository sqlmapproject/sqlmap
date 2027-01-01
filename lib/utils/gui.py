#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

from __future__ import print_function

import os
import re
import socket
import sys
import webbrowser

from lib.core.common import getSafeExString
from lib.core.common import openFile
from lib.core.common import safeCompareStrings
from lib.core.convert import encodeBase64
from lib.core.convert import encodeHex
from lib.core.convert import getBytes
from lib.core.convert import getUnicode
from lib.core.convert import jsonize
from lib.core.data import logger
from lib.core.data import paths
from lib.core.settings import GUI_DEFAULT_PORT
from lib.core.settings import IS_WIN
from lib.core.settings import LOCALHOST
from lib.core.settings import VERSION_STRING
from lib.utils.flaws import FLAWS
from lib.utils.flaws import SQL
from lib.utils.remedy import LANGUAGES
from lib.utils.ui import createAssessment
from lib.utils.ui import createReport
from lib.utils.ui import Engine
from lib.utils.ui import forgetTarget
from lib.utils.ui import getHistory
from lib.utils.ui import getTicket
from lib.utils.ui import getTampers
from lib.utils.ui import LOGINS
from lib.utils.ui import UIException
from thirdparty import six
from thirdparty.bottle.bottle import BaseRequest
from thirdparty.bottle.bottle import Bottle
from thirdparty.bottle.bottle import HTTPResponse
from thirdparty.bottle.bottle import request
from thirdparty.six.moves import socketserver as _socketserver

# Maximum size of the request body (in bytes)
MAX_BODY_SIZE = 16 * 1024 * 1024

STATIC_FILES = {
    "/": ("index.html", "text/html; charset=UTF-8"),
    "/gui.css": ("gui.css", "text/css; charset=UTF-8"),
    "/gui.js": ("gui.js", "application/javascript; charset=UTF-8"),
}

SECURITY_HEADERS = {
    # Note: results come from the (potentially hostile) target, hence nothing except own static files is allowed to run
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

def isOwnConnection(client, server):
    """
    Checks that the (local) connection was made by the same user. Otherwise, any other local user could take the
    token out of the list of processes and use it before the browser does
    """

    if IS_WIN or sys.platform == "darwin":                                 # Note: not visible to other users there
        return True

    retVal = False

    try:
        with open("/proc/net/tcp") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if [int(_.split(':')[1], 16) for _ in parts[1:3]] == [int(client), int(server)]:
                    if int(parts[7]) != os.getuid():
                        return False
                    retVal = True
    except (IOError, OSError, IndexError, TypeError, ValueError):
        return False

    return retVal

class Tokens(object):
    """
    Access tokens. The one opened in a browser is usable only once as (contrary to the one printed to the
    console) it can be seen by other local users as a part of the browser's command line
    """

    def __init__(self):
        self.reusable = encodeHex(os.urandom(16), binary=False)
        self.single = encodeHex(os.urandom(16), binary=False)
        self.session = encodeHex(os.urandom(16), binary=False)

    def login(self, value, owned=True):
        value = getBytes(value if isinstance(value, six.string_types) else "")

        if owned and self.single and safeCompareStrings(getBytes(self.single), value):
            self.single = None
            return self.session
        elif safeCompareStrings(getBytes(self.reusable), value) or safeCompareStrings(getBytes(self.session), value):
            return self.session

        return None

    def valid(self, value):
        return safeCompareStrings(getBytes(self.session), getBytes(value or ""))

def createApp(engine, tokens):
    app = Bottle()
    BaseRequest.MEMFILE_MAX = MAX_BODY_SIZE                                    # Note: default one (100 KB) is too small for pasted requests and lists of targets

    def _json(value, status=200):
        headers = dict(SECURITY_HEADERS)
        headers["Content-Type"] = "application/json; charset=UTF-8"
        return HTTPResponse(getBytes(jsonize(value), unsafe=False), status, headers)

    def _api(path):
        def decorator(function):
            def wrapper(**kwargs):
                if not _local():
                    return _json({"error": "invalid host"}, 403)
                if path != "/api/login" and not tokens.valid(request.headers.get("X-Token")):
                    return _json({"error": "unauthorized"}, 401)

                try:
                    body = request.json
                    return _json(function(body if isinstance(body, dict) else {}, **kwargs) or {})
                except UIException as ex:
                    return _json({"error": getSafeExString(ex)}, 400)
                except HTTPResponse as ex:                                 # Note: e.g. malformed JSON
                    return _json({"error": "too big (more than %d MB)" % (MAX_BODY_SIZE >> 20) if ex.status_code == 413 else "invalid request"}, ex.status_code)
                except Exception as ex:
                    logger.debug("problem occurred while processing the GUI request ('%s')" % getSafeExString(ex))
                    return _json({"error": getSafeExString(ex)}, 500)

            app.route(path, "POST", wrapper)
            return function
        return decorator

    def _local():                                                          # Note: protection against the DNS rebinding
        return re.search(r"\A(127\.0\.0\.1|localhost|\[::1\])(:\d+)?\Z", request.headers.get("Host") or "") is not None

    @app.get("/")
    @app.get("/gui.css")
    @app.get("/gui.js")
    def static():
        if not _local():
            return HTTPResponse("invalid host", 403)

        filename, contentType = STATIC_FILES[request.path]
        with openFile(os.path.join(paths.SQLMAP_GUI_PATH, filename), "rb") as f:
            headers = dict(SECURITY_HEADERS)
            headers["Content-Type"] = contentType
            return HTTPResponse(getBytes(f.read()), 200, headers)

    @_api("/api/login")
    def login(body):
        token = tokens.login(body.get("token"), isOwnConnection(request.environ.get("REMOTE_PORT"), request.environ.get("SERVER_PORT")))
        if not token:
            raise UIException("this link can't be used (anymore). Please open the one printed in the terminal")
        retVal = {"token": token, "pasted": engine.pasted}
        engine.pasted = ""                                                 # Note: only for the first one
        return retVal

    @_api("/api/init")
    def init(body):
        return {"version": VERSION_STRING.split('/')[-1], "groups": engine.groups, "tampers": getTampers(), "history": getHistory(), "flaws": [{"engine": _, "label": FLAWS[_]["label"], "name": FLAWS[_]["name"], "about": FLAWS[_]["about"]} for _ in FLAWS]}

    @_api("/api/parse")
    def parse(body):
        return engine.parse(body.get("text"), body.get("options"))

    @_api("/api/command")
    def command(body):
        return {"command": engine.command(body.get("options") or {})}

    @_api("/api/scan")
    def scan(body):
        return {"id": engine.scan(body.get("options") or {}, body.get("looks")).id}

    @_api("/api/open")
    def open_(body):
        return {"id": engine.open(body.get("id")).id}

    @_api("/api/forget")
    def forget(body):
        forgetTarget(body.get("url"), body.get("data"), body.get("method"))

    @_api("/api/state")
    def state(body):
        """
        Everything that page needs to be up to date (i.e. it can be freely reloaded or opened multiple times)
        """

        retVal = {"workspaces": []}

        if body.get("history"):
            retVal["history"] = getHistory()

        for workspace in list(engine.workspaces):
            model = workspace.model()
            retVal["workspaces"].append({
                "id": workspace.id,
                "title": workspace.title,
                "path": workspace.path,
                "url": workspace.options.get("url"),
                "data": workspace.options.get("data"),
                "busy": any(_.ended is None and not (_.stopped and _.started is None) for _ in workspace.jobs),
                "queued": workspace.jobs[0].status == "queued",
                "started": workspace.jobs[0].started,
                "vulnerable": any(_["injections"] for _ in model["targets"]),
                "engines": [_ for _ in FLAWS if any((injection.get("engine") or SQL) == _ for target in model["targets"] for injection in target["injections"])],
                "severity": (model["severity"] or {}).get("rating"),
                "dbms": None if workspace.multiple else re.split(r" (?=[<>=\d(])", model["info"].get("DBMS") or model["info"].get("BACKEND") or "")[0] or None,
                "state": model["outcome"]["state"],
                "retrieved": any(_["loaded"] for tables in model["tables"].values() for _ in tables.values()) or bool(model["proof"]),
            })

            if workspace.id == body.get("id"):
                current = workspace.current()
                jobs = [_ for _ in workspace.jobs if _.jobid == (body.get("job") or (current or {}).get("id"))] or workspace.jobs[-1:]
                retVal["active"] = {
                    "id": workspace.id,
                    "version": workspace.version,
                    "options": workspace.options,
                    "multiple": workspace.multiple,
                    "jobs": [_.describe() for _ in workspace.jobs],
                    "current": current,
                    "model": workspace.model(),
                    "log": {"job": jobs[0].jobid, "lines": jobs[0].log(int(body.get("last") or 0) if jobs[0].jobid == body.get("job") else 0)},
                }

        return retVal

    @_api("/api/<id_>/action")
    def action(body, id_):
        arguments = dict((_, body[_]) for _ in ("db", "table", "columns", "where", "start", "limit", "value", "fresh") if _ in body)
        return {"job": engine.get(id_).action(body.get("kind"), **arguments).jobid}

    @_api("/api/<id_>/dismiss")
    def dismiss(body, id_):
        engine.get(id_).dismiss(body.get("db"), body.get("table"))

    @_api("/api/<id_>/rows")
    def rows(body, id_):
        limit = body.get("limit", 200)
        return {"result": engine.get(id_).rows(body.get("db"), body.get("table"), int(body.get("offset") or 0), limit, body.get("sort"), body.get("reverse"), body.get("text"))}

    @_api("/api/<id_>/file")
    def file_(body, id_):
        return {"content": encodeBase64(engine.get(id_).file(body.get("job")), binary=False)}

    @_api("/api/assessment")
    def assessment(body):
        if body.get("ids"):
            content, failed = engine.assess(body["ids"])
            return {"content": content, "failed": failed}
        workspaces = [_ for _ in engine.workspaces if _.jobs[0].status not in ("queued", "running", "stopping")]
        if not workspaces:
            raise UIException("nothing is finished yet")
        return {"content": createAssessment(workspaces)}

    @_api("/api/<id_>/report")
    def report(body, id_):
        return {"content": createReport(engine.get(id_))}

    @_api("/api/<id_>/traffic")
    def traffic(body, id_):
        filename = engine.get(id_).trafficFile
        if not os.path.isfile(filename):
            raise UIException("no HTTP traffic recorded")
        with openFile(filename, "r") as f:
            return {"content": getUnicode(f.read())}

    @_api("/api/<id_>/explore")
    def explore(body, id_):
        return {"id": engine.explore(engine.get(id_), int(body.get("index") or 0)).id}

    @_api("/api/<id_>/stop")
    def stop(body, id_):
        engine.get(id_).stop(body.get("job"))

    @_api("/api/<id_>/login")
    def setLogin(body, id_):
        engine.get(id_).login = body["value"] if body.get("value") in LOGINS else None
        engine.get(id_).save()

    @_api("/api/<id_>/language")
    def setLanguage(body, id_):
        engine.get(id_).language = body["value"] if body.get("value") in LANGUAGES else None
        engine.get(id_).save()

    @_api("/api/<id_>/remedy")
    def remedy(body, id_):
        return {"content": getTicket(engine.get(id_))}

    @_api("/api/<id_>/close")
    def close(body, id_):
        engine.remove(engine.get(id_))

    return app

def createServer(app, port=GUI_DEFAULT_PORT):
    from wsgiref.simple_server import make_server
    from wsgiref.simple_server import WSGIRequestHandler
    from wsgiref.simple_server import WSGIServer

    class _Server(_socketserver.ThreadingMixIn, WSGIServer):               # Note: threaded because of browsers' speculative connections
        daemon_threads = True
        allow_reuse_address = not IS_WIN

        def handle_error(self, *args):                                     # Note: e.g. connection dropped by a browser
            pass

    class _Handler(WSGIRequestHandler):
        def get_environ(self):
            retVal = WSGIRequestHandler.get_environ(self)
            retVal["REMOTE_PORT"] = str(self.client_address[1])
            return retVal

        def address_string(self):
            return self.client_address[0]

        def log_request(self, *args, **kwargs):
            pass

    try:
        return make_server(LOCALHOST, port, app, _Server, _Handler)
    except socket.error:                                                   # Note: already in use
        return make_server(LOCALHOST, 0, app, _Server, _Handler)

def runGui(parser, command=""):
    engine = Engine(parser)
    engine.pasted = command
    tokens = Tokens()
    server = createServer(createApp(engine, tokens))
    address = "http://%s:%d/" % (LOCALHOST, server.server_port)

    print("[i] graphical user interface is available at:\n\n    %s#%s\n" % (address, tokens.reusable))

    if IS_WIN or sys.platform == "darwin" or os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        try:
            webbrowser.open("%s#%s" % (address, tokens.single))
        except Exception as ex:
            logger.debug("unable to open the browser ('%s')" % getSafeExString(ex))
    else:
        print("[i] no display found. Forward the port (e.g. 'ssh -L %d:%s:%d <host>') and open the link above, or use '--tui'\n" % (server.server_port, LOCALHOST, server.server_port))

    print("[i] press Ctrl+C to quit")
    sys.stdout.flush()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[i] quitting")
    finally:
        server.server_close()
        engine.close()
