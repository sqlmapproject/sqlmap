#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Runs sqlmap against a real DBMS (Note: '--vuln-test' covers only SQLite), e.g.:

    docker run -d -p 3306:3306 -e MYSQL_ROOT_PASSWORD=Testpass1 mysql:8.4
    python -B tests/live.py mysql

A minimal vulnerable page is put in front of the DBMS. Table is then dumped with each of the techniques (and directly,
where possible), where the resulting content has to be exactly the same as the original one
"""

from __future__ import print_function

import csv
import glob
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from extra.dbwire import mysql
from extra.dbwire import postgres
from extra.dbwire import tds

try:
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from socketserver import ThreadingMixIn
    from urllib.parse import parse_qs, urlparse
except ImportError:
    from BaseHTTPServer import BaseHTTPRequestHandler, HTTPServer
    from SocketServer import ThreadingMixIn
    from urlparse import parse_qs, urlparse

def escape(value):
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

ADDRESS = "127.0.0.1"
PASSWORD = "Testpass1"
ROWS = (("1", "luther", "blisset"), ("2", "fluffy", "bunny"), ("3", "wu", "ming, \"jr\""), ("4", None, "nameisnull"), ("5", "o'neil", u"\u0161u\u0107uraj"), ("6", "", "<b>&amp;"))
TITLES = {'B': "boolean-based blind", 'E': "error-based", 'U': "UNION query", 'S': "stacked queries", 'T': "time-based blind", 'Q': "inline query"}

def _oracle(**kwargs):
    import oracledb
    oracledb.defaults.fetch_lobs = False
    retVal = oracledb.connect(user=kwargs["user"], password=kwargs["password"], host=kwargs["host"], port=kwargs["port"], service_name=kwargs["database"])
    retVal.autocommit = True
    return retVal

# connector, port, user, database, type of a (Unicode) text column, prefix of a (Unicode) literal, '-d' URL scheme, techniques
DBMSES = {
    "mysql": (mysql.connect, 3306, "root", "mysql", "VARCHAR(50) CHARACTER SET utf8mb4", "", "mysql", "BEUT"),
    "pgsql": (postgres.connect, 5432, "postgres", "postgres", "VARCHAR(50)", "", "postgresql", "BEUST"),
    "mssql": (tds.connect, 1433, "sa", "tempdb", "NVARCHAR(50)", "N", "mssql", "BEUSTQ"),
    "oracle": (_oracle, 1521, "system", "FREEPDB1", "NVARCHAR2(50)", "N", None, "BEUT"),
}

class ThreadingServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    request_queue_size = 128

def main(name):
    connector, port, user, database, coltype, prefix, scheme, techniques = DBMSES[name]

    def _connect():
        return connector(host=ADDRESS, port=port, user=user, password=PASSWORD, database=database)

    pool = []   # Note: idle connections

    def _query(sql, fetch=True):
        try:
            connection = pool.pop()
        except IndexError:
            connection = _connect()
        reusable = name == "oracle"     # Note: failed query doesn't break its connection, while the new one is rather expensive
        try:
            cursor = connection.cursor()
            cursor.execute(sql)
            retVal = cursor.fetchall() if fetch and cursor.description else []
            reusable = True
            return retVal
        finally:
            if reusable:
                pool.append(connection)
            else:
                connection.close()

    start = time.time()
    while True:
        try:
            _connect().close()
            break
        except Exception as ex:
            if time.time() - start > 180:
                print("unable to connect (%s)" % ex)
                return 1
            time.sleep(1)

    try:
        _query("DROP TABLE users", False)
    except Exception:
        pass

    _query("CREATE TABLE users (id INTEGER, name %s, surname %s)" % (coltype, coltype), False)
    for row in ROWS:
        _query("INSERT INTO users (id, name, surname) VALUES (%s)" % ", ".join("NULL" if _ is None else _ if _.isdigit() else "%s'%s'" % (prefix, _.replace("'", "''")) for _ in row), False)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            value = parse_qs(urlparse(self.path).query, keep_blank_values=True).get("id", [""])[0]
            try:
                output = "<table>%s</table>" % "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % escape(u"%s" % _) for _ in row) for row in _query("SELECT id, name, surname FROM users WHERE id=%s" % value))
            except Exception as ex:
                output = "error: %s" % escape(u"%s" % ex)

            output = ("<html><body>%s</body></html>" % output).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(output)))
            self.end_headers()
            self.wfile.write(output)

        def log_message(self, *args):
            pass

    server = ThreadingServer((ADDRESS, 0), Handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.daemon = True
    thread.start()

    tmpdir = tempfile.mkdtemp(prefix="sqlmaplive")
    url = "http://%s:%d/?id=1" % (ADDRESS, server.server_address[1])
    runs = [(_, ["-u", url, "--technique=%s" % _]) for _ in techniques]
    if scheme:
        runs.append(("direct", ["-d", "%s://%s:%s@%s:%d/%s" % (scheme, user, PASSWORD, ADDRESS, port, database)]))

    # Note: (Oracle and empty strings) the same thing as NULL
    expected = sorted(tuple("NULL" if _ is None or (_ == "" and name == "oracle") else "<blank>" if _ == "" else _ for _ in row) for row in ROWS)
    failed = []

    # Note: single value in case of delays, as each character takes seconds
    everything = ["--banner", "--current-user", "--is-dba", "--dump", "-T", "users"]
    single = ["--sql-query=SELECT name FROM users WHERE id=3"]

    def _run(label, options):
        begin = time.time()
        home = os.path.join(tmpdir, label)
        os.mkdir(home)

        env = dict(os.environ, HOME=home, XDG_DATA_HOME=home, LOCALAPPDATA=home, TMPDIR=home, TEMP=home, TMP=home, PYTHONIOENCODING="utf-8")
        command = [sys.executable, "-B", os.path.join(ROOT, "sqlmap.py")] + options + ["--batch", "--non-interactive", "--disable-coloring", "--time-sec=1"] + (single if label in "ST" else everything)
        output = subprocess.Popen(command, cwd=home, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).communicate()[0].decode("utf-8", "replace")

        problems = []
        checks = ["SELECT name FROM users WHERE id=3: 'wu'"] if label in "ST" else ["banner:", "current user: '", "current user is DBA: True"]
        for check in checks + (["Type: %s" % TITLES[label]] if label in TITLES else []):
            if check.lower() not in output.lower():
                problems.append("missing '%s'" % check)

        if re.search(r"unhandled exception|Traceback", output):
            problems.append("unhandled exception")

        content = []
        for filename in glob.glob(os.path.join(home, "sqlmap", "output", "*", "dump", "*", "*.csv")):
            with io.open(filename, encoding="utf-8", newline="") as f:
                data = f.read()
            if sys.version_info[0] == 2:
                content = [tuple(_.decode("utf-8") for _ in row) for row in csv.reader(io.BytesIO(data.encode("utf-8")))]
            else:
                content = [tuple(_) for _ in csv.reader(io.StringIO(data))]
        if label not in "ST" and sorted(content[1:]) != expected:
            problems.append("dumped %s instead of %s" % (sorted(content[1:]), expected))

        if problems:
            failed.append(label)
            print("%s\n%s\n" % (" ".join(command), output))
        print("[%s] %s: %s (%d seconds)" % (name, label, ", ".join(problems) or "OK", time.time() - begin))
        sys.stdout.flush()

    threads = [threading.Thread(target=_run, args=_) for _ in runs]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    shutil.rmtree(tmpdir, ignore_errors=True)
    return int(bool(failed))

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in DBMSES:
        sys.exit("usage: %s <%s>" % (sys.argv[0], '|'.join(sorted(DBMSES))))
    sys.exit(main(sys.argv[1]))
