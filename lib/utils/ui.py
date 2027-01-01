#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

# Common core of the user interfaces (--gui and --tui): makes sense of whatever the user pasted, runs
# scans through the REST API machinery (lib/utils/api.py) and merges their results into a browsable model

import atexit
import contextlib
import glob
import gzip
import io
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

from collections import OrderedDict

from lib.core.common import getSafeExString
from lib.core.common import openFile
from lib.core.common import parseRequestFile
from lib.core.common import saveConfig
from lib.core.common import unArrayizeValue
from lib.core.common import urldecode
from lib.core.compat import xrange
from lib.core.convert import decodeBase64
from lib.core.convert import dejsonize
from lib.core.convert import encodeBase64
from lib.core.convert import encodeHex
from lib.core.convert import getBytes
from lib.core.convert import getUnicode
from lib.core.convert import htmlEscape
from lib.core.data import conf
from lib.core.data import logger
from lib.core.data import paths
from lib.core.datatype import AttribDict
from lib.core.defaults import defaults
from lib.core.dicts import DBMS_DICT
from lib.core.enums import CONTENT_TYPE
from lib.core.enums import DBMS
from lib.core.enums import HTTP_HEADER
from lib.core.enums import HTTPMETHOD
from lib.core.enums import MKSTEMP_PREFIX
from lib.core.enums import PLACE
from lib.core.exception import SqlmapBaseException
from lib.core.option import initOptions
from lib.core.optiondict import optDict
from lib.core.settings import CONSOLE_LOG_ENV
from lib.core.settings import CONSOLE_LOG_LEVEL
from lib.core.settings import CURRENT_DB
from lib.core.settings import DEFAULT_USER_AGENT
from lib.core.settings import DESCRIPTION
from lib.core.settings import IS_WIN
from lib.core.settings import METADB_SUFFIX
from lib.core.settings import MSSQL_SYSTEM_DBS
from lib.core.settings import MYSQL_SYSTEM_DBS
from lib.core.settings import NONSQL_TECHNIQUES
from lib.core.settings import PGSQL_SYSTEM_DBS
from lib.core.settings import SITE
from lib.core.settings import SLEEP_TIME_MARKER
from lib.core.settings import SUPPORTED_DBMS
from lib.core.settings import TYPE
from lib.core.settings import UNICODE_ENCODING
from lib.core.settings import VERSION_STRING
from lib.parse.configfile import getConfigValue
from lib.parse.configfile import readConfig
from lib.parse.openapi import openApiTargets
from lib.utils.api import DataStore
from lib.utils.api import Database
from lib.utils.api import scan_data
from lib.utils.api import Task
from lib.utils.flaws import describeToken
from lib.utils.flaws import forgeToken
from lib.utils.flaws import FLAWS
from lib.utils.flaws import getFlawImpact
from lib.utils.flaws import getFlawRemedy
from lib.utils.flaws import getTechnique
from lib.utils.flaws import isFlaw
from lib.utils.flaws import mergeAdvisory
from lib.utils.flaws import SQL
from lib.utils.remedy import getLanguage
from lib.utils.remedy import renderRemedy
from lib.utils.remedy import getRemedy
from lib.utils.remedy import LANGUAGES
from lib.utils.remedy import STATEMENT_QUERIES
from thirdparty import six
from thirdparty.six.moves import configparser as _configparser
from thirdparty.six.moves import urllib as _urllib

# Options without a meaning inside of the user interface (e.g. those requiring an interactive terminal)
UNSUPPORTED_DESTS = ("help", "advancedHelp", "showVersion", "sqlShell", "osShell", "osPwn", "osSmb", "osBof", "shell", "wizard", "gui", "tui", "updateAll", "dependencies", "listTampers", "purge", "saveConfig", "configFile", "batch", "beep", "eta", "disableColoring", "mnemonics", "reportJson", "api", "taskid", "database", "smokeTest", "fpTest", "payloadLint", "apiTest")

# Maximum number of requests from an imported file to be listed
MAX_SHOWN_REQUESTS = 1000

# Links that are not opened while crawling (Note: only if they are not in the name of the host)
CRAWL_EXCLUDE_REGEX = r"(?i)\A\w+://[^/]+/.*(?:log-?(?:out|off)|sign-?out|delete|remove|destroy|unsubscribe|cancel)"

# Maximum number of remembered scans of the same target
MAX_SAVED_SCANS = 100

# Options producing more than one target (i.e. nothing to browse until one of them is picked)
MULTI_TARGET_DESTS = ("logFile", "bulkFile", "googleDork", "openApiFile", "crawlDepth", "forms")

# Options running code on the user's own computer (Note: worth a warning when being part of something that was pasted)
LOCAL_CODE_OPTIONS = (("evalCode", "--eval"), ("alert", "--alert"), ("preprocess", "--preprocess"), ("postprocess", "--postprocess"), ("authRefresh", "--auth-refresh"))

# Families of options describing WHAT to retrieve (contrary to HOW to reach and inject the target)
ACTION_FAMILIES = ("Enumeration", "Brute", "User-defined function", "File system", "Takeover", "Windows")

# Options that are part of the above families, but are to be preserved between the actions
KEEP_DESTS = ("excludeSysDbs", "firstChar", "lastChar", "msfPath", "tmpPath", "shLib")

# Options to be used only in the first run
# (Note: files with the HTTP traffic would be otherwise overwritten by each of the following runs)
ONE_TIME_DESTS = ("flushSession", "freshQueries", "proof", "trafficFile", "harFile")

# Request headers not worth taking over from the pasted requests (i.e. (re)generated by sqlmap itself)
SKIP_HEADERS = tuple(_.upper() for _ in (HTTP_HEADER.HOST, HTTP_HEADER.CONTENT_LENGTH, HTTP_HEADER.CONNECTION, HTTP_HEADER.ACCEPT_ENCODING, HTTP_HEADER.COOKIE, HTTP_HEADER.USER_AGENT, HTTP_HEADER.REFERER))

# Basic information retrieved as soon as the target is found to be injectable
OVERVIEW_OPTIONS = {"getBanner": True, "getCurrentUser": True, "getCurrentDb": True, "isDba": True, "getDbs": True}

# cURL options with the value which are safe to be ignored
CURL_IGNORED_VALUES = ("-o", "--output", "-m", "--max-time", "--connect-timeout", "-w", "--write-out", "--retry", "--resolve", "--cacert", "--capath", "--ciphers", "--max-redirs", "-c", "--cookie-jar", "-D", "--dump-header", "--limit-rate", "--tls-max", "--interface", "-E", "--cert", "--cert-type", "--key", "--key-type", "--pass", "--pinnedpubkey", "--noproxy", "-r", "--range", "--retry-delay", "--retry-max-time", "-y", "--speed-time", "-Y", "--speed-limit", "-C", "--continue-at", "--connect-to", "--dns-servers", "--doh-url", "-z", "--time-cond", "--keepalive-time", "--stderr", "--trace", "--trace-ascii", "--proto", "--proto-default", "--proto-redir", "--tls13-ciphers", "--curves", "--local-port", "--unix-socket", "--output-dir")

# Short cURL options without the value (i.e. those that can be glued together with some other, e.g. '-sXPOST')
CURL_SHORT_SWITCHES = "#0123456789BGILMNORSZafgijklnpqsv"

# The same, but in parts and by its importance, as with slow techniques (i.e. one bit at a time, each of them costing seconds) it can take a lot of time
SLOW_OVERVIEW = (
    ("Basic information", ("getCurrentUser", "getCurrentDb", "isDba")),
    ("Databases", ("getDbs",)),
    ("Version", ("getBanner",)),
)

SLOW_TECHNIQUES = ("time-based blind", "stacked queries")

# DBMSes where sqlmap can read files, or run commands
FILE_DBMSES = (DBMS.MYSQL, DBMS.PGSQL, DBMS.MSSQL, DBMS.ORACLE, DBMS.SQLITE, DBMS.H2)
COMMAND_DBMSES = (DBMS.MYSQL, DBMS.PGSQL, DBMS.MSSQL, DBMS.H2)
UNSEARCHABLE_DBMSES = (DBMS.SQLITE, DBMS.ACCESS, DBMS.INFORMIX, DBMS.SYBASE, DBMS.RAIMA, DBMS.MCKOI, DBMS.EXTREMEDB, DBMS.SNOWFLAKE, DBMS.VIRTUOSO)
HASH_DBMSES = (DBMS.MYSQL, DBMS.PGSQL, DBMS.MSSQL, DBMS.ORACLE, DBMS.SYBASE, DBMS.HSQLDB, DBMS.INFORMIX, DBMS.VERTICA, DBMS.ALTIBASE, DBMS.FRONTBASE)

# Parts of the console output that are not a part of the value being retrieved (e.g. answered questions)
PARTIAL_NOISE_REGEX = r"\A(?:do you want|what |> |\[\d+\] )|\[(?:INFO|WARNING|ERROR|CRITICAL)\]|\(done\)\Z"

# Regular expressions used for extraction of the back-end details from the console output
FINGERPRINT_REGEXES = (
    ("DBMS", r"(?m)^(?:back-end DBMS: |the back-end DBMS is )(.+)"),
    ("OS", r"(?m)^(?:web server|back-end DBMS) operating system: (.+)"),
    ("TECHNOLOGY", r"(?m)^web application technology: (.+)"),
)

# Automatic bypass of the protection (Note: without it the requests can't be repeated)
BYPASS_REGEX = r"\A(?:using a random \(non-scanner\) User-Agent|bypassed the WAF/IPS by using tamper script '([^']+)')"

# Maximum number of databases to be searched through by using their names
MAX_SEARCH_DBS = 20

# Names of system databases for the most common DBMSes
SYSTEM_DBS = set(_.lower() for _ in MYSQL_SYSTEM_DBS + MSSQL_SYSTEM_DBS + PGSQL_SYSTEM_DBS) - set(("postgres",))

# Outcome of the switch '--proof' inside of the console output
PROOF_REGEX = r"(?s)\A(sqlmap (?:could NOT prove|proved) exploitation of [^\n]+):\n---\n(.+)\n---\Z"

# Regular expressions used for extraction of the outcome per tested parameter (Note: place is missing for e.g. User-Agent)
AUDIT_REGEXES = (
    ("incomplete", r"\Atesting for SQL injection on (?:(.+?) )?parameter '(.+)'\Z"),
    ("clean", r"\A(?:(.+?) )?parameter '(.+)' does not seem to be injectable\Z"),
    ("incomplete", r"\Atesting (?:%s)(?: injection| filter leak)? on (?:(.+?) )?parameter '(.+)'\Z" % "|".join(re.escape(FLAWS[_]["label"]) for _ in NONSQL_TECHNIQUES)),
    ("incomplete", r"\Atesting (?:mutation )?(argument) (\S+\(\w+:\))"),
    ("incomplete", r"\Atesting XXE injection on the (XML) (request body)"),
    ("incomplete", r"\Afound a (JSON Web Token) in the (.+?) \("),
    ("skipped", r"\A(?:skipping|ignoring) (?:randomizing |static |anti-CSRF token )?(?:(?!previously processed)(.+?) )?parameter '(.+)'\Z"),
)

# Mark of a found injection inside of the log file (Note: second one is for those made by the user interfaces of some earlier revisions)
HISTORY_REGEX = r"(?m)^sqlmap (?:identified|resumed) the following injection point|^\[?\{.*'place': "

# The same for the other kinds of flaws
FLAW_REGEX = r"(?m)^    Type: ((?:%s) (?:injection|filter leak)|SSTI)$" % "|".join(re.escape(FLAWS[_]["label"]) for _ in NONSQL_TECHNIQUES)

# Targets scanned from the user interface (inside of the output directory)
HISTORY_FILE = "targets.json"

# Directory (inside of the output one) with all of the finished scans (Note: with a dot, as hostnames can't start with it)
SCANS_DIRECTORY = ".scans"

# Outcome of the scan for each of the targets (in case of multiple ones)
SCOPE_REGEX = r"\A\[\d+/(\d+|\?)\] (?:URL|Form):\n(\S+) (\S+)"

# Names of parameters and headers whose values have no place in a report
SECRET_REGEX = r"(?i)\A(pass|key|sid|pin|code|otp|sig|nonce|ticket|cvv|cvc)\Z|auth(?!ors?\b)|assertion|saml(request|response)|passphrase|card_?(no\b|num)|token|secret|passw|pwd|session|sess_?id|jwt|csrf|xsrf|credential|signature|(api|access|private|secret|app)[-_]?key"

# Replacement for the secrets
MASK = u"\u2022" * 4

# Options changing the request further on its way to the target (i.e. it can't be shown, nor replayed as is)
REQUEST_CHANGING_OPTIONS = (("tamper", "--tamper"), ("csrfToken", "--csrf-token"), ("evalCode", "--eval"), ("randomize", "--randomize"), ("hpp", "--hpp"), ("chunked", "--chunked"), ("base64Parameter", "--base64"), ("preprocess", "--preprocess"))

# CVSS 3.1 and 4.0 base scores per required privileges (none, low, high) depending on whether the attacker can only read, do everything, act as somebody else, or just use up the resources
# Reference: https://www.first.org/cvss/v4-0/examples (Note: CVE-2023-30545, where SQL injection used for reading only is rated with 'C:H/I:N/A:N')
CVSS_SCORES = {
    "read": {"N": ("7.5", "8.7"), "L": ("6.5", "7.1"), "H": ("4.9", "6.9")},
    "all": {"N": ("9.8", "9.3"), "L": ("8.8", "8.7"), "H": ("7.2", "8.6")},
    "forge": {"N": ("9.1", "9.3"), "L": ("8.1", "8.6"), "H": ("6.5", "8.5")},
    "stop": {"N": ("5.3", "6.9"), "L": ("4.3", "5.3"), "H": ("2.7", "5.1")},
}

# Impact on the confidentiality, integrity and availability for each of those
CVSS_VALUES = {"H": "High", "L": "Low", "N": "None"}
CVSS_IMPACTS = {"read": "HNN", "all": "HHH", "forge": "HHN", "stop": "NNL"}

# Kinds of runs that look for flaws
SCAN_KINDS = ("scan", "check")

# Facts retrieved through the flaws other than SQL injection
RECORD_FACTS = {"dbms": "DBMS", "banner": "BANNER", "current user": "CURRENT_USER", "current database": "CURRENT_DB"}

# Log lines pointing to some other kind of flaw
HINT_REGEX = r"\Aheuristic \([^)]+\) test shows that (?:.*?parameter '(.+?)' )?.+\(rerun with switch '--(%s)'\)" % "|".join(NONSQL_TECHNIQUES)

# Name of the protection (Note: not a problem by itself)
WAF_REGEX = r"\AWAF/IPS identified as '(.+)'"

# Reasons because of which there was nothing to test (Note: only for the flaws other than SQL injection)
# Number of refused requests after which the result of the scan can not be trusted
MIN_BLOCKED_REQUESTS = 10

# Similarity of the pages under which they are considered to be different ones (Note: intentionally low, as content of the page can change)
MIN_PAGE_SIMILARITY = 0.5

# HTTP headers that are sent by each of the browsers, hence not worth mentioning when they were not tested
COMMON_HEADERS_REGEX = r"(?i)\A(?:Host|User-Agent|Referer|Origin|Cookie|Authorization|Connection|Accept.*|Content-.+|Sec-.+|Cache-Control|Pragma|Upgrade.*|DNT|Priority|TE|If-.+|X-Requested-With)\Z"

LOGIN_PAGE_REGEX = r"\Athe page asks for a login"
UNTESTABLE_REGEX = r"\Ano (?:parameter\(s\) found|parameters found|XML body found|JSON Web Token found|GraphQL endpoint found|testable arguments found)|\A(?:could not locate the document root|the XML body is not)"

# Who can reach the vulnerable page, as told by the user (Note: that can't be known for sure from the requests)
LOGINS = {"none": "N", "user": "L", "admin": "H"}

# DBMSes where an administrator can change data and files with functions callable from any query, hence without stacked queries (Note: verified, contrary to forks and e.g. Oracle)
ADMIN_WRITE_REGEX = r"(?m)^(?:back-end DBMS: )?(?:PostgreSQL|H2)\b(?!.*\bfork\b)"

# Outlines on a 24x24 grid (Note: same as in gui.js)
REPORT_ICONS = {
    "logo": "M6 6l6 6-6 6M13.5 18h6",
    "user": "M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM4.5 20.5c.8-4 3.7-6 7.5-6s6.7 2 7.5 6",
    "bug": "M8 9a4 4 0 0 1 8 0v6a4 4 0 0 1-8 0zM8 12H3.5M20.5 12H16M8 9L4.5 6.5M16 9l3.5-2.5M8 15l-3.5 3M16 15l3.5 3M12 11v8",
    "server": "M4 4h16v7H4zM4 13h16v7H4zM7.5 7.5h.5M7.5 16.5h.5M12 7.5h5M12 16.5h5",
    "data": "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3",
    "proof": "M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6zM8.5 12l2.5 2.5 4.5-5",
    "alert": "M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6zM12 8v5M12 16v.5",
}

REPORT_STYLE = """
*{box-sizing:border-box;-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{font:15px/1.6 system-ui,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;color:#14171f;background:#e9ebf0;margin:0}
.sheet{max-width:980px;margin:32px auto;background:#fff;border:1px solid #d5d9e2;border-radius:10px;overflow:hidden}
main{padding:8px 48px 40px}
svg{fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none;display:block}
.cover{background:#12151d;color:#e8ebf2;padding:32px 48px 36px;border-bottom:5px solid #ffb000}
.brand{display:flex;align-items:center;gap:16px;padding-bottom:26px;border-bottom:1px solid #2a303e}
.logo{width:60px;height:60px;border-radius:14px;background:#2a2f3b;color:#ffb000;display:grid;place-items:center;flex:none}.logo svg{stroke-width:2.6}
.brand b{display:block;font-size:34px;line-height:1.1;letter-spacing:-.02em}
.brand span{color:#a3abbd;font-size:14px}
.brand .link{margin-left:auto;text-align:right;line-height:1.5}
.cover a{color:#ffb000;font-weight:600;text-decoration:none}
.kind{color:#ffb000;font-weight:600;margin:26px 0 4px}
h1{font-size:32px;line-height:1.2;letter-spacing:-.015em;margin:0;overflow-wrap:anywhere}
.cover code{display:block;margin-top:10px;font-size:15px;color:#dfe4ee}
.meta{display:flex;flex-wrap:wrap;gap:14px 40px;margin:26px 0 0}.meta dt{color:#a3abbd;font-size:13px}.meta dd{margin:0;font-weight:600}
.verdict{display:flex;align-items:stretch;border-bottom:1px solid #dfe2e9}
.verdict>div{padding:22px 24px;display:flex;gap:16px;align-items:center;flex:1}.verdict>div+div{border-left:1px solid #dfe2e9}
.verdict>:first-child{padding-left:48px}.verdict>:last-child{padding-right:48px}
.verdict b{display:block;font-size:20px;line-height:1.25}.verdict span{color:#5b6272;font-size:13.5px}
.score{width:66px;height:66px;border-radius:12px;display:grid;place-items:center;font-size:25px;font-weight:700;color:#fff;background:#5b6272;flex:none}
.score.Critical{background:#a80a30}.score.High{background:#e5173f}.score.Medium{background:#b45309}.score.good{background:#0b7a4b}.score.warn{background:#965900}
h2{font-size:22px;letter-spacing:-.01em;margin:40px 0 12px;padding-top:22px;border-top:1px solid #dfe2e9;display:flex;gap:12px}h2 i{font-style:normal;color:#a86b00;min-width:20px}
main>h2:first-child{border:0;margin-top:0}
h3{font-size:17px;margin:26px 0 8px;overflow-wrap:anywhere}h4{font-size:15px;margin:22px 0 6px}h5{font-size:14.5px;margin:20px 0 6px}h6{font-size:13px;margin:14px 0 6px;color:#5b6272}
p{margin:10px 0;max-width:80ch}li{margin:4px 0;max-width:80ch}
code,pre{font:13px/1.65 ui-monospace,'SF Mono','Cascadia Mono',Menlo,Consolas,'DejaVu Sans Mono','Liberation Mono',monospace;overflow-wrap:anywhere}
pre{white-space:pre-wrap;background:#161a24;color:#dfe4ee;padding:14px 18px;border-radius:8px;margin:10px 0}
table{border-collapse:collapse;width:100%;margin:12px 0}
th,td{text-align:left;vertical-align:top;padding:8px 14px 8px 0;border-bottom:1px solid #dfe2e9;overflow-wrap:anywhere}
th{color:#5b6272;font-weight:600;font-size:13.5px}thead th,tr:first-child>th{border-bottom:2px solid #c6cbd6}
.facts td:first-child{width:210px;color:#5b6272}.facts td+td{font-weight:600}
.payload{display:block;margin-top:4px}.ways td:first-child,.ways th:first-child{width:170px}
.metrics td:first-child{width:180px}.metrics td:nth-child(2){width:110px;font-weight:600}.scope{table-layout:fixed}.scope th:first-child{width:52%}
.inconclusive,.failed{color:#965900;font-weight:600}
.path{display:flex;list-style:none;padding:0;margin:20px 0 8px}
.path li{flex:1;min-width:0;margin:0;text-align:center;position:relative;padding:0 8px;font-size:13.5px;color:#5b6272;line-height:1.45}
.path b{display:block;color:#14171f;font-size:15px;overflow-wrap:anywhere}.path .bad b{color:#c60d36}
.node{width:54px;height:54px;border-radius:50%;border:2px solid #c6cbd6;display:grid;place-items:center;margin:0 auto 8px;color:#475064;background:#fff}
.bad .node{background:#e5173f;border-color:#e5173f;color:#fff}
.path li+li::before{content:"";position:absolute;top:26px;left:calc(-50% + 34px);width:calc(100% - 68px);height:2px;background:#e5173f}
.seal{display:flex;gap:18px;align-items:center;border:2px solid #0b7a4b;border-radius:10px;padding:16px 20px;margin:14px 0 20px;color:#0b7a4b}.seal b{display:block;font-size:18px;line-height:1.3}.seal span{color:#5b6272;font-size:13.5px}.seal.bad{border-color:#d0103a;color:#d0103a}
.statements tr>th{width:120px;border-bottom:1px solid #dfe2e9}.statements .attack td{background:#fde8ec}.statements .attack mark{background:#d0103a;color:#fff}.statements .fixed mark{background:#0b7a4b;color:#fff}pre.old{border-left:4px solid #e5173f}pre.new{border-left:4px solid #46cf91}
mark{background:#ffd766;color:#1c1300;border-radius:3px;padding:1px 3px;-webkit-box-decoration-break:clone;box-decoration-break:clone}
.http{color:#8fb7ff}
.injectable{color:#d0103a;font-weight:600}.clean{color:#0b7a4b;font-weight:600}
.muted{color:#5b6272;font-size:13.5px}
main a{color:#1b57d1}
.end{display:flex;gap:16px;align-items:center;background:#12151d;color:#a3abbd;padding:22px 48px;font-size:13.5px}.end .logo{width:42px;height:42px;border-radius:10px}.end b{color:#e8ebf2}.end a{color:#ffb000;font-weight:600;text-decoration:none}
@media (max-width:720px){.sheet{margin:0;border:0;border-radius:0}main{padding:8px 20px 32px}.cover,.end{padding-left:20px;padding-right:20px}.brand{flex-wrap:wrap}.brand .link{margin:0;text-align:left}.verdict{display:block}.verdict>div{padding:16px 20px!important;border:0!important}.path{display:block}.path li{text-align:left;padding:0 0 14px 70px;min-height:68px}.path .node{position:absolute;left:0;top:0}.path li+li::before{display:none}table{display:block;overflow-x:auto}}
.targets td:first-child{width:32px}.targets td:last-child{white-space:nowrap}
.chapter{border-top:5px solid #12151d;margin-top:56px;padding-top:8px;break-before:page}.chapter>h1{font-size:26px}.chapter .kind{color:#a86b00}.chapter>h2:first-of-type{border:0;margin-top:14px}
@page{size:A4;margin:16mm 14mm 18mm;@bottom-left{content:"sqlmap  |  https://sqlmap.org";font:9pt sans-serif;color:#5b6272}@bottom-right{content:"Page " counter(page) " of " counter(pages);font:9pt sans-serif;color:#5b6272}}
@media print{body{background:#fff;font-size:13px}.sheet{margin:0;border:0;border-radius:0;max-width:none;overflow:visible}main{padding:0}.cover{border-radius:8px 8px 0 0}.verdict{border:1px solid #dfe2e9;border-top:0}h2{margin-top:26px}h2,h3,h4,h5,h6,h3+p{break-after:avoid}pre,tr,li,.path,.seal,.end,.verdict{break-inside:avoid}thead{display:table-header-group}p{orphans:3;widows:3}.end{display:none}}
"""

# Options that say nothing about the finding, or are of use only on this computer (e.g. proxy)
REPORT_LOCAL_OPTIONS = ("getBanner", "getCurrentUser", "getCurrentDb", "isDba", "getDbs", "proxy", "proxyCred", "proxyFile", "proxyFreq", "tor", "torPort", "torType", "threads", "outputDir", "tmpDir", "trafficFile", "harFile", "dumpFile", "flushSession", "freshQueries", "verbose")

AUDIT_LABELS = {"injectable": "injectable", "clean": "not injectable", "skipped": "skipped", "incomplete": "not finished", "untested": "not tested", "failed": "could not be tested", "inconclusive": "inconclusive"}

# Known facts about the target (label, name inside of the model)
FACTS = (("Back-end", "BACKEND"), ("DBMS", "DBMS"), ("Version", "BANNER"), ("User", "CURRENT_USER"), ("Administrator", "IS_DBA"), ("Database", "CURRENT_DB"), ("Host name", "HOSTNAME"), ("OS", "OS"), ("Technology", "TECHNOLOGY"), ("WAF/IPS", "WAF"), ("Protection", "WAF_NAME"))

# Values offered to the user instead of typing
OPTION_CHOICES = {"dbms": sorted(DBMS_DICT, key=lambda _: _.lower()), "level": [str(_) for _ in xrange(1, 6)], "risk": [str(_) for _ in xrange(1, 4)]}

# Maximum size of the retrieved file to be shown (in bytes)
MAX_FILE_SIZE = 16 * 1024 * 1024

# Default number of rows to be retrieved at once
DEFAULT_LIMIT = 50

# Maximum time (in seconds) for the stopped run to finish by itself, prior to being killed
KILL_TIMEOUT = 5

class UIException(SqlmapBaseException):
    """
    Problem that should be presented to the user (e.g. invalid value of an option)
    """

# --- parser-backend compatibility (works for both optparse and argparse objects) ---

def _parserGroups(parser):
    groups = getattr(parser, "option_groups", None)
    if groups is None:
        groups = [_ for _ in getattr(parser, "_action_groups", []) if getattr(_, "title", None) not in (None, "positional arguments", "optional arguments", "options")]
    return groups or []

def _groupOptions(group):
    for attr in ("option_list", "_group_actions", "_actions"):
        if hasattr(group, attr):
            return getattr(group, attr)
    return []

def _groupTitle(group):
    return getattr(group, "title", "") or ""

def _groupDescription(group):
    if hasattr(group, "get_description"):
        return group.get_description() or ""
    return getattr(group, "description", "") or ""

def _optStrings(option):
    if hasattr(option, "option_strings"):                                  # argparse
        return list(option.option_strings)
    return list(getattr(option, "_short_opts", None) or []) + list(getattr(option, "_long_opts", None) or [])

def _optDest(option):
    return getattr(option, "dest", None)

def _optHelp(option):
    return getattr(option, "help", "") or ""

def _optTakesValue(option):
    if hasattr(option, "takes_value"):                                     # optparse Option
        try:
            return option.takes_value()
        except Exception:
            pass
    return getattr(option, "nargs", 1) != 0                                # argparse: store_true/false has nargs 0

def _optValueType(option):
    kind = getattr(option, "type", None)
    if kind in ("int", int):
        return "int"
    if kind in ("float", float):
        return "float"
    return "string"

def _optionLabel(option):
    return ", ".join(_optStrings(option)) or (_optDest(option) or "")

def _preferredFlag(option):
    strings = _optStrings(option)
    longOptions = [_ for _ in strings if _.startswith("--")]
    return (longOptions or strings or [""])[0]

# --- options ---

def getOptionGroups(parser):
    """
    Returns (JSON-serializable) description of all options usable inside of the user interface
    """

    retVal = []
    known = set(_ for family in optDict.values() for _ in family)

    for group in _parserGroups(parser):
        options = []

        # Note: option '-v' is not a part of any group (while being a regular part of e.g. pasted commands and configuration files)
        verbose = [_ for _ in _groupOptions(parser) if _optDest(_) == "verbose"] if _groupTitle(group) == "General" else []

        for option in _groupOptions(group) + verbose:
            dest = _optDest(option)
            if dest in known and dest not in UNSUPPORTED_DESTS:
                options.append({
                    "dest": dest,
                    "flag": _preferredFlag(option),
                    "label": _optionLabel(option),
                    "help": _optHelp(option),
                    "type": _optValueType(option) if _optTakesValue(option) else "bool",
                    "default": defaults.get(dest),
                    "choices": OPTION_CHOICES.get(dest),
                })

        if options:
            retVal.append({"title": _groupTitle(group), "description": _groupDescription(group), "options": options})

    return retVal

def getTampers():
    """
    Returns names of available tamper scripts along with their descriptions

    >>> "space2comment" in [_["name"] for _ in getTampers()]
    True
    """

    retVal = []

    for filename in sorted(glob.glob(os.path.join(getattr(glob, "escape", lambda _: _)(paths.SQLMAP_TAMPER_PATH), "*.py"))):
        with openFile(filename, "r") as f:
            match = re.search(r'(?s)\ndef tamper\(.+?"""(.+?)(?:\n\s*\n|""")', getUnicode(f.read()))
        if match:
            retVal.append({"name": os.path.splitext(os.path.basename(filename))[0], "help": re.sub(r"\s+", " ", match.group(1)).strip()})

    return retVal

def normalizeOptions(groups, options):
    """
    Returns options having non-default values only, casted to their respective types

    >>> groups = [{"options": [{"dest": "level", "flag": "--level", "type": "int", "default": 1}, {"dest": "tor", "flag": "--tor", "type": "bool", "default": None}]}]
    >>> normalizeOptions(groups, {"level": "3", "tor": False}) == {"level": 3}
    True
    """

    retVal = {}
    known = dict((option["dest"], option) for group in groups for option in group["options"])

    for dest, value in options.items():
        if dest not in known:
            raise UIException("unsupported option '%s'" % dest)

        option = known[dest]

        if option["type"] == "bool":
            value = bool(value)
        elif value in (None, ""):
            continue
        elif option["type"] in ("int", "float"):
            try:
                value = (int if option["type"] == "int" else float)(value)
            except (TypeError, ValueError):
                raise UIException("option '%s' requires a number (not '%s')" % (option["flag"], getUnicode(value)))
        else:
            value = getUnicode(value)

        if value is not False and value != option["default"]:
            retVal[dest] = value

    return retVal

def _careful(options):
    """
    Leaves out links (e.g. 'Delete') that change something, or end the session, just by being opened

    >>> _careful({"url": "x"})
    {'url': 'x'}
    >>> [re.search(_careful({"crawlDepth": 2})["crawlExclude"], _) is not None for _ in ("http://delete.com/a?id=1", "http://a.com/user/delete?id=1")]
    [False, True]
    """

    return dict(options, crawlExclude=CRAWL_EXCLUDE_REGEX) if options.get("crawlDepth") and not options.get("crawlExclude") else options

def quoteArgument(value):
    """
    Returns command line argument quoted for the current platform's shell
    """

    value = getUnicode(value)

    if IS_WIN:
        if not re.search(r"[&|<>^()]", value):
            return getUnicode(subprocess.list2cmdline([value]))

        # Note: list2cmdline() quotes only values with spaces (hence the enforcing one), while (e.g.) '&' would otherwise end the command
        retVal = u'"%s' % getUnicode(subprocess.list2cmdline([u" %s" % value]))[2:]
        return re.sub(r'(["%&|<>^()])', r"^\1", retVal) if '"' in value else retVal
    elif re.search(r"\A[\w@%+=:,./-]+\Z", value) and not re.search(r"[^\x00-\x7f]", value):
        return value
    else:
        return u"'%s'" % value.replace(u"'", u"'\"'\"'")

def buildCommand(groups, options):
    """
    Returns equivalent command line for given options
    """

    parts = [u"sqlmap" if TYPE == "pip" else u"sqlmap.py" if IS_WIN else u"./sqlmap.py"]
    options = normalizeOptions(groups, options)

    for group in groups:
        for option in group["options"]:
            if option["dest"] in options:
                parts.append(option["flag"])
                if option["type"] != "bool":
                    value = getUnicode(options[option["dest"]])
                    # Note: new line inside of an argument is not portable (e.g. it ends the command in case of Windows)
                    parts.append(quoteArgument(re.sub(r"\r?\n", r"\\n", value.strip()) if option["dest"] == "headers" else value))

    parts.append(u"--batch")

    return u" ".join(parts)

# --- recognition of the pasted content ---

def _split(text):
    text = text.encode(UNICODE_ENCODING) if six.PY2 else text              # Note: module shlex in Python 2 can't process non-ASCII unicode
    try:
        return [getUnicode(_) for _ in shlex.split(text)]
    except ValueError as ex:
        raise UIException("unable to parse the command (%s)" % getSafeExString(ex))

def _splitUrl(url):
    try:
        return _urllib.parse.urlsplit(url or "")
    except ValueError as ex:                                               # Note: e.g. 'http://[' (i.e. IPv6 address still being typed)
        raise UIException("invalid URL (%s)" % getSafeExString(ex).split(": ", 1)[-1])

def _saveHeaders(retVal, headers):
    extra = []

    for name, value in headers:
        if name.upper() == HTTP_HEADER.COOKIE.upper():
            retVal["cookie"] = "%s; %s" % (retVal["cookie"], value) if retVal.get("cookie") else value
        elif name.upper() == HTTP_HEADER.USER_AGENT.upper():
            retVal["agent"] = value
        elif name.upper() == HTTP_HEADER.REFERER.upper():
            retVal["referer"] = value
        elif name.upper() == HTTP_HEADER.HOST.upper() and value.lower() != _splitUrl(retVal.get("url")).netloc.lower():
            retVal["host"] = value
        elif name.upper() not in SKIP_HEADERS:
            extra.append("%s: %s" % (name, value))

    if extra:
        retVal["headers"] = "\\n".join(extra)

def _parseCurl(text):
    text = text.strip()

    if '^"' in text:                                                       # Note: "Copy as cURL (cmd)"
        text = re.sub(r"\^\r?\n", " ", text)
        text = re.sub(r"\^(.)", r"\1", text)
    else:
        text = re.sub(r"\\\r?\n", " ", text)

    def _(match):                                                          # Note: ANSI-C quoting (i.e. $'...')
        escapes = {'n': "\n", 'r': "\r", 't': "\t"}
        value = re.sub(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})|\\(.)", lambda _: six.unichr(int(_.group(1) or _.group(2), 16)) if not _.group(3) else escapes.get(_.group(3), _.group(3)), match.group(1))
        return "'%s'" % value.replace("'", "'\"'\"'")

    arguments = _split(re.sub(r"(?<=\s)\$'((?:\\.|[^'\\])*)'", _, text))[1:]

    retVal, headers, data, form = {}, [], [], []
    method, asQuery = None, False
    i = 0

    while i < len(arguments):
        match = re.search(r"\A-([%s]+)([A-Za-z].*)" % CURL_SHORT_SWITCHES, arguments[i])
        if match:                                                          # Note: glued switches (e.g. -sXPOST)
            arguments[i:i + 1] = ["-%s" % _ for _ in match.group(1)] + ["-%s" % match.group(2)]

        name, value = arguments[i], None

        if name.startswith("--") and "=" in name:                          # Note: --option=value
            name, value = name.split("=", 1)
        elif re.search(r"\A-[XHdbAeuxF].", name):                           # Note: glued value (e.g. -XPOST)
            name, value = name[:2], name[2:]

        if name in ("-X", "--request", "-H", "--header", "-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json", "-b", "--cookie", "-A", "--user-agent", "-e", "--referer", "-u", "--user", "-x", "--proxy", "-U", "--proxy-user", "--url", "-F", "--form", "-T", "--upload-file") + CURL_IGNORED_VALUES and value is None:
            i += 1
            if i >= len(arguments):
                raise UIException("cURL option '%s' is missing a value" % name)
            value = arguments[i]

        if name in ("-X", "--request"):
            method = value
        elif name in ("-H", "--header"):
            if ':' in value:
                headers.append([_.strip() for _ in value.split(':', 1)])
        elif name in ("-T", "--upload-file"):
            raise UIException("cURL command takes the body from a file. Please paste the raw HTTP request instead")
        elif name in ("-F", "--form"):
            if '=' not in value or value.split('=', 1)[1][:1] in ('@', '<'):
                raise UIException("cURL command takes a part of the form from a file ('%s'). Please paste the raw HTTP request instead" % value)
            form.append(value.split('=', 1))
        elif name.startswith("--data") or name in ("-d", "--json"):
            if value.startswith('@') and name != "--data-raw":
                raise UIException("cURL command takes the body from a file ('%s'). Please paste the raw HTTP request instead" % value[1:])
            if name == "--data-urlencode" and '=' in value:
                value = "%s=%s" % (value.split('=', 1)[0], _urllib.parse.quote(getBytes(value.split('=', 1)[1])))
            if name == "--json":
                headers.append(["Content-Type", "application/json"])
            data.append(value)
        elif name in ("-b", "--cookie"):
            headers.append([HTTP_HEADER.COOKIE, value])
        elif name in ("-A", "--user-agent"):
            headers.append([HTTP_HEADER.USER_AGENT, value])
        elif name in ("-e", "--referer"):
            headers.append([HTTP_HEADER.REFERER, value])
        elif name in ("-u", "--user"):
            headers.append([HTTP_HEADER.AUTHORIZATION, "Basic %s" % encodeBase64(value, binary=False)])
        elif name in ("-x", "--proxy"):
            retVal["proxy"] = value if "://" in value else "http://%s" % value
        elif name in ("-U", "--proxy-user"):
            retVal["proxyCred"] = value
        elif name in ("-G", "--get"):
            asQuery = True
        elif name in ("-I", "--head"):
            method = HTTPMETHOD.HEAD
        elif name == "--url" or not name.startswith('-'):
            if retVal.get("url"):                                          # Note: e.g. value of an unknown option must not be used as a target
                raise UIException("cURL command contains more than one URL ('%s' and '%s')" % (retVal["url"], value or name))
            retVal["url"] = value if name == "--url" else name

        i += 1

    if not retVal.get("url"):
        raise UIException("cURL command does not contain a URL")

    if "://" not in retVal["url"]:
        retVal["url"] = "http://%s" % retVal["url"]

    if form:
        boundary = "----sqlmap%s" % encodeHex(os.urandom(8), binary=False)
        headers = [_ for _ in headers if _[0].upper() != HTTP_HEADER.CONTENT_TYPE.upper()] + [[HTTP_HEADER.CONTENT_TYPE, "multipart/form-data; boundary=%s" % boundary]]
        retVal["data"] = "%s--%s--" % ("".join("--%s\nContent-Disposition: form-data; name=\"%s\"\n\n%s\n" % (boundary, name, value) for name, value in form), boundary)
    elif data and asQuery:
        retVal["url"] += "%s%s" % ('&' if '?' in retVal["url"] else '?', '&'.join(data))
    elif data:
        retVal["data"] = '&'.join(data)

    if method and method != (HTTPMETHOD.POST if retVal.get("data") else HTTPMETHOD.GET):
        retVal["method"] = method

    _saveHeaders(retVal, headers)

    return retVal

def _parseRequest(text, directory):
    text = "\n".join(text.strip("\r\n").splitlines())

    # Note: request line as displayed by browsers and proxies in case of HTTP/2 (e.g. 'GET / HTTP/2')
    secure = re.search(r"\A\S+ \S+ HTTP/[23]", text) is not None
    host = re.search(r"(?im)^Host:[ \t]*(\S+)", text)

    if host and re.search(r"(?im)^(Origin|Referer):[ \t]*https://%s(/|\s|$)" % re.escape(host.group(1)), text):
        secure = True

    handle, filename = tempfile.mkstemp(prefix=MKSTEMP_PREFIX.REQUEST, dir=directory)
    os.close(handle)

    with openFile(filename, "w+") as f:
        f.write(getUnicode(text))

    try:
        result = next(parseRequestFile(filename, False), None)
    except Exception as ex:
        raise UIException("invalid HTTP request (%s)" % getSafeExString(ex))

    if not result:
        raise UIException("invalid HTTP request (e.g. missing 'Host' header)")

    url, method, data, _, headers = result

    if secure:
        url = re.sub(r"\Ahttp://", "https://", url)
        url = re.sub(r"\A(https://[^/]+):80(?=/|\Z)", r"\1", url)

    url = re.sub(r"\A(http://[^/]+):80(?=/|\Z)", r"\1", url)
    url = re.sub(r"\A(https://[^/]+):443(?=/|\Z)", r"\1", url)

    os.remove(filename)

    retVal = {"url": url}

    if data:
        retVal["data"] = data

    if method != (HTTPMETHOD.POST if data else HTTPMETHOD.GET):
        retVal["method"] = method

    _saveHeaders(retVal, headers)

    return retVal, url, data

def _parseConfig(text):
    try:
        config = readConfig(io.StringIO(text))
    except _configparser.Error as ex:
        raise UIException("invalid configuration (%s)" % getSafeExString(ex).split("\n")[0])

    retVal = {}

    for section in config.sections():
        for dest in optDict.get(section, {}):
            value = getConfigValue(config, section, dest) if config.has_option(section, dest) else None
            if value:
                value = (value.lower() in ("1", "true", "yes", "on")) if "boolean" in optDict[section][dest] else value
                if value and value != getUnicode(defaults.get(dest)) and not (value == "0" and dest not in defaults):  # Note: skipping default values (e.g. as in case of '--save')
                    retVal[dest] = value

    return retVal

_parserLock = threading.Lock()

def _parseCommand(text):
    from lib.parse.cmdline import cmdLineParser

    arguments = _split(re.sub(r"\\\r?\n", " ", text.strip()))

    if arguments and not arguments[0].startswith('-'):                     # Note: e.g. 'python -B sqlmap.py -u ...'
        while arguments and not re.search(r"sqlmap(\.py)?\Z", arguments.pop(0)):
            pass

    if any(_ in ("-h", "-hh", "--help", "--version", "--gui", "--tui", "--shell") for _ in arguments):
        raise UIException("nothing to run in the given command")

    with _parserLock:
        streams = sys.stdout, sys.stderr
        sys.stdout = sys.stderr = output = six.StringIO()
        sys.argv.append("--non-interactive")                               # Note: no waiting for a key press on Windows
        verbose = conf.verbose
        conf.verbose = None

        try:
            options = dict(vars(cmdLineParser(["sqlmap.py", "--ignore-stdin"] + arguments)))
            options["verbose"] = conf.verbose if conf.verbose is not None else options.get("verbose")
        except SystemExit:
            message = [_ for _ in getUnicode(output.getvalue()).splitlines() if _.strip()]
            raise UIException(re.sub(r"\A.*?error: ", "", message[-1]) if message else "invalid command")
        finally:
            conf.verbose = verbose
            sys.argv.pop()
            sys.stdout, sys.stderr = streams

    if options.get("headers"):
        options["headers"] = re.sub(r"\r?\n", r"\\n", options["headers"].strip())

    known = set(_ for family in optDict.values() for _ in family)

    return dict((_, options[_]) for _ in options if _ in known and options[_] not in (None, "") and options[_] is not False and options[_] != defaults.get(_))

def getLocalCode(options):
    """
    Returns names of the used options that run code on the user's own computer

    >>> getLocalCode({"url": "http://www.target.com/?id=1", "tamper": "space2comment", "evalCode": "id=1"})
    ['--eval']
    """

    retVal = [flag for dest, flag in LOCAL_CODE_OPTIONS if options.get(dest)]

    if re.search(r"[/\\]|\.py\b", options.get("tamper") or ""):            # Note: other than those shipped with sqlmap
        retVal.append("--tamper")

    return retVal

def getParameters(url, data=None):
    """
    Returns list of (place, name) pairs for parameters found in given URL and (form) data

    >>> getParameters("http://www.target.com/vuln.php?id=1&cat=2", "q=1") == [("GET", "id"), ("GET", "cat"), ("POST", "q")]
    True
    >>> getParameters("http://www.target.com/", '{"a": 1}')
    []
    """

    retVal = []

    for place, value in (("GET", _splitUrl(url).query), ("POST", data or "")):
        if place == "POST" and re.search(r"\A\s*[\[{<]|[\r\n]", value):     # Note: JSON, XML, multipart, etc.
            continue
        for part in value.split('&'):
            if '=' in part and (place, part.split('=')[0]) not in retVal:
                retVal.append((place, part.split('=')[0]))

    return retVal

def _getUrlRegex(url):
    """
    Returns regular expression matching only the given URL (Note: default port is there only sometimes)

    >>> re.search(_getUrlRegex("http://www.target.com/a?id=1"), "http://www.target.com:80/a?id=1") is not None
    True
    >>> re.search(_getUrlRegex("http://www.target.com/a?id=1"), "http://www.target.com/a?id=10") is None
    True
    """

    host, rest = re.search(r"\A(\w+://[^/?]+)?(.*)", re.sub(r"\A(\w+://[^/?]+?):(?:80|443)(?=[/?]|\Z)", r"\g<1>", url), re.S).groups("")

    return r"\A%s(?::(?:80|443))?%s\Z" % (re.escape(host), re.escape(rest))

def _parseImport(text, directory):
    """
    Recognizes content of files with multiple requests: recorded traffic (HAR, Burp) and OpenAPI/Swagger specifications
    """

    if re.search(r"\A\s*\{", text) and '"entries"' in text and '"request"' in text or re.search(r"\A\s*(<\?xml|<!DOCTYPE items|<items\b)", text) and "<items" in text or re.search(r"\A={20,}\s", text):
        kind, dest = "traffic", "logFile"
    elif re.search(r"\A\s*\{", text) and re.search(r'"(openapi|swagger)"\s*:', text) and '"paths"' in text or re.search(r"(?m)^['\"]?(openapi|swagger)['\"]?\s*:", text) and re.search(r"(?m)^['\"]?paths['\"]?\s*:", text):
        kind, dest = "openapi", "openApiFile"
    else:
        return None

    handle, filename = tempfile.mkstemp(prefix=MKSTEMP_PREFIX.REQUEST, dir=directory)
    os.close(handle)
    with openFile(filename, "w+") as f:
        f.write(text)

    try:
        requests = [_[:3] for _ in (openApiTargets(text) if kind == "openapi" else parseRequestFile(filename))]
    except ValueError as ex:
        raise UIException(getSafeExString(ex))

    hosts, unique, seen = OrderedDict(), [], set()
    for url, method, data in requests:
        if not re.search(r"(?i)\Ahttps?://[^/]", url or "") or (url, method, data) in seen:
            continue
        seen.add((url, method, data))
        host = re.sub(r"\A(http://.+):80\Z|\A(https://.+):443\Z", lambda _: _.group(1) or _.group(2), "://".join(_urllib.parse.urlsplit(url)[:2]).lower()).split("://")[-1].split("@")[-1]
        hosts[host] = hosts.get(host, 0) + 1
        unique.append({"host": host, "method": method or HTTPMETHOD.GET, "url": maskSecrets(url), "testable": bool(data or re.search(r"[?*]", url)), "regex": _getUrlRegex(url)})

    if not unique:
        raise UIException("there are no usable requests in this %s" % ("file" if kind == "traffic" else "specification. If it has no address of the server, set the option 'openapi-base' of sqlmap"))

    return {
        "kind": kind, "options": {dest: filename}, "url": None, "method": None, "parameters": [], "ignored": [], "local": [],
        "count": len(unique), "hosts": [{"name": _, "count": hosts[_], "scope": r"\Ahttps?://%s%s([/?#]|\Z)" % (re.escape(_).replace("\\-", "-"), "" if ':' in _ else "(:(80|443))?")} for _ in hosts],
        "requests": unique[:MAX_SHOWN_REQUESTS],
    }

def _findRequest(options, url, data):
    """
    Returns (url, method, data, headers) of the given target out of the used file with multiple requests (if any)
    """

    normalize = lambda value: re.sub(r"\A(http://[^/?]+):80(?=[/?]|\Z)|\A(https://[^/?]+):443(?=[/?]|\Z)", lambda _: _.group(1) or _.group(2), value or "")
    found = []

    try:
        if options.get("logFile"):
            found = [(_[0], _[1], _[2], _[4]) for _ in parseRequestFile(options["logFile"])]
        elif options.get("openApiFile") and os.path.isfile(options["openApiFile"]):
            with openFile(options["openApiFile"], "r") as f:
                found = openApiTargets(getUnicode(f.read()))
    except (IOError, OSError, ValueError, SqlmapBaseException):
        pass

    found = [(normalize(_[0]), _[1], _[2], _[3] or []) for _ in found if normalize(_[0]).replace("*", "") == normalize(url).replace("*", "")]

    return next((_ for _ in found if (_[2] or "").replace("*", "") == (data or "").replace("*", "")), found[0] if found else None)

def _parseFetch(text):
    """
    >>> _parseFetch('fetch("http://www.target.com/", {"headers": {"x-foo": "bar"}, "body": "id=1", "method": "POST"});') == {"url": "http://www.target.com/", "headers": "x-foo: bar", "data": "id=1"}
    True
    """

    try:
        url, settings = json.loads("[%s]" % text[text.index('(') + 1:text.rindex(')')])[:2]
        retVal = {"url": url}
        if settings.get("body"):
            retVal["data"] = settings["body"]
        if settings.get("method") and settings["method"] != (HTTPMETHOD.POST if settings.get("body") else HTTPMETHOD.GET):
            retVal["method"] = settings["method"]
        if settings.get("headers"):
            _saveHeaders(retVal, settings["headers"].items())
        return retVal
    except (ValueError, AttributeError, TypeError):
        raise UIException("not recognized as a call of the function 'fetch'")

def parseTarget(text, directory=None, extra=None):
    """
    Recognizes pasted content: URL(s), raw HTTP request, cURL command, sqlmap command, sqlmap configuration
    file or a connection string for the direct connection. Request can be additionally described by the
    (already chosen) extra options

    >>> parseTarget("www.target.com/vuln.php?id=1")["options"] == {"url": "http://www.target.com/vuln.php?id=1"}
    True
    >>> parseTarget("mysql://root:pass@127.0.0.1:3306/test")["kind"]
    'direct'
    >>> parseTarget("curl 'http://www.target.com/' -H 'X-Foo: bar' --data-raw 'id=1'")["options"] == {"url": "http://www.target.com/", "headers": "X-Foo: bar", "data": "id=1"}
    True
    """

    text = getUnicode(text or "").strip()
    lines = [_.strip() for _ in text.splitlines() if _.strip()]
    pieces = text.split()
    url = data = None
    ignored = []
    isUrl = re.search(r"\A(https?|wss?)://\S", text, re.I) is not None

    if not text:
        raise UIException("nothing to parse")

    imported = _parseImport(text, directory)
    if imported:
        return imported

    if re.search(r"\A(\$\s+)?curl(\.exe)?\s", text):
        kind, options = "curl", _parseCurl(re.sub(r"\A\$\s+", "", text))
    elif isUrl and len(lines) == 1 and not (len(pieces) > 1 and all(re.search(r"\A(https?|wss?)://\S", _, re.I) for _ in pieces)):                                        # Note: has to precede the others as it can come from the target itself (e.g. crawled 'http://.../sqlmap --eval=...')
        kind, options = "url", {"url": text}
    elif re.search(r"\A[A-Z]+ \S.* HTTP/[\d.]+\s*$", lines[0]):
        kind = "request"
        options, url, data = _parseRequest(text, directory)
    elif not isUrl and re.search(r"(?m)^\[Target\]\s*$", text):
        kind, options = "config", _parseConfig(text)
    elif not isUrl and re.search(r"\A-{1,2}\w|\A(\$\s+)?\S*(python[\d.]*(\.exe)?\s+(-\w\s+)*\S*)?sqlmap(\.py)?\s+-", text):
        kind, options = "command", _parseCommand(text)
    elif len(pieces) > 1 and all(re.search(r"(?i)\A((https?|wss?)://\S+|[a-z0-9-]+(\.[a-z0-9-]+)*\.([a-z][a-z0-9-]+|\d+)(:\d+)?([/?]\S*)?)\Z", _) for _ in pieces):
        kind = "list"
        lines = [_ if "://" in _ else "http://%s" % _ for _ in pieces]
        handle, filename = tempfile.mkstemp(prefix=MKSTEMP_PREFIX.REQUEST, dir=directory)
        os.close(handle)
        with openFile(filename, "w+") as f:
            f.write("\n".join(lines))
        options = {"bulkFile": filename}
    elif len(lines) == 1 and "://" in text and text.split("://")[0].lower() in SUPPORTED_DBMS:
        kind, options = "direct", {"direct": text}
    elif len(lines) == 1 and re.search(r"\A[\w.-]+(:\d+)?(/\S*|\?\S*)?\Z", text) and ('.' in text or text.startswith("localhost")):
        kind, options = "url", {"url": "http://%s" % text}
    elif re.search(r"(?s)\A(await )?fetch\(\"https?://.+\)\W*\Z", text):    # Note: "Copy as fetch" from the browser
        kind, options = "request", _parseFetch(text)
    elif re.search(r"(?i)\bhttps?://\w", text):                             # Note: e.g. part of a message
        kind, options = "url", {"url": re.sub(r"[).,;:!\]]+\Z", "", re.search(r"(?i)\bhttps?://[^\s\"'<>`]+", text).group(0))}
    else:
        raise UIException("not recognized as a URL, HTTP request, cURL or sqlmap command")

    for dest in list(options):
        if dest in UNSUPPORTED_DESTS:
            del options[dest]
            if dest != "batch":
                ignored.append({"osSmb": "--os-smbrelay", "updateAll": "--update", "saveConfig": "--save", "configFile": "-c", "mnemonics": "-z"}.get(dest) or "--%s" % re.sub(r"([A-Z])", r"-\1", dest).lower())

    url = url or options.get("url")
    extra = extra or {}
    data = extra.get("data") or data or options.get("data")

    return {
        "kind": kind,
        "options": options,
        "url": url,
        "method": extra.get("method") or options.get("method") or (HTTPMETHOD.POST if data else HTTPMETHOD.GET),
        "parameters": [{"place": place, "name": name} for place, name in getParameters(url, data)],
        "count": len(lines) if kind == "list" else 1,
        "ignored": ignored,
        "local": getLocalCode(options),
    }

def _getRemembered():
    """
    Returns targets remembered by the user interface itself
    """

    try:
        with openFile(os.path.join(paths.SQLMAP_OUTPUT_PATH, HISTORY_FILE), "r") as f:
            return [_ for _ in json.loads(getUnicode(f.read())) if _["url"] and _["time"] is not None and all(key in _ for key in ("data", "method", "vulnerable", "dbms", "dumps", "directory"))]
    except (IOError, OSError, ValueError, KeyError, TypeError, SqlmapBaseException):      # Note: openFile() raises its own exception
        return []

def _latest(entries, limit, important):
    """
    Returns entries (most recent first) without the oldest ones over the limit, where the important ones are the last to go

    >>> _latest([1, 2, 3, 4, 5], 3, lambda _: _ > 3)
    [1, 4, 5]
    """

    kept = set(id(_) for _ in sorted(entries, key=lambda _: not important(_))[:limit])

    return [_ for _ in entries if id(_) in kept]

def _targetKey(entry):
    return tuple(entry[_] for _ in ("url", "data", "method"))

def rememberTargets(workspace):
    """
    Stores targets of the finished runs, as the output directory (i.e. target.txt) has only the last one for each of the hosts
    """

    options, model = workspace.options, workspace.model()
    state = (model["outcome"] or {}).get("state")
    state = "stopped" if state in (None, "running") else state             # Note: replaced at the end, unless there is none (e.g. in case of a crash)
    entries = []

    if workspace.multiple or not options.get("url"):
        entries.extend((_["url"], _["data"], None, _, "vulnerable") for _ in model["targets"] if _["injections"])
        entries.extend((_["url"], None, _["method"], None, "stopped" if _["status"] == "incomplete" else _["status"]) for _ in model["scope"] if _["status"] in ("clean", "inconclusive", "incomplete", "failed") and MASK not in _["url"])
    else:
        entries.append((options["url"], options.get("data"), options.get("method"), next((_ for _ in model["targets"] if _["injections"]), None), state))

    if not entries or options.get("outputDir"):
        return

    remembered = OrderedDict((_targetKey(_), _) for _ in _getRemembered())
    started = int(workspace.jobs[0].started or time.time())
    ended = int(max(_.ended or 0 for _ in workspace.jobs) or time.time())

    for url, data, method, target, state in entries:
        engines = [_ for _ in FLAWS if any((injection.get("engine") or SQL) == _ for injection in target["injections"])] if target is not None else []
        try:
            directory = (_urllib.parse.urlsplit(url).hostname or "").lower()
        except ValueError:
            continue

        if not directory or not os.path.isdir(os.path.join(paths.SQLMAP_OUTPUT_PATH, directory)):
            continue

        entry = {
            "url": url,
            "data": data or None,
            "method": (method or (HTTPMETHOD.POST if data else HTTPMETHOD.GET)).upper(),
            "time": ended,
            "vulnerable": target is not None,
            "looks": engines if workspace.multiple and engines else [_["engine"] for _ in model["looks"]],
            "engines": engines,
            "flaw": mergeAdvisory(engines)["name"] if engines else None,
            "found": started if engines else None,                         # Note: when it was found for the first time
            "missed": None,                                                # Note: when it was looked for, but not found anymore
            "fixed": model["retest"]["time"] if engines and (model.get("retest") or {}).get("state") == "fixed" else None,
            "severity": dict((_, target["severity"][_]) for _ in ("score", "rating")) if target is not None and target.get("severity") else None,
            "dbms": None,
            "dumps": 0,
            "directory": directory,
        }
        old = remembered.get(_targetKey(entry))
        old = None if old and old.get("forgotten") else old
        scan = {"id": workspace.id, "time": started, "engines": engines, "state": state}
        scans = [scan] + [_ for _ in (old or {}).get("scans") or [] if _["id"] != workspace.id]
        entry["scans"] = _latest(sorted(scans, key=lambda _: _["time"], reverse=True), MAX_SAVED_SCANS, lambda _: _["engines"])

        if target is not None:
            match = re.search(r"\w[\w ]*\w", re.sub(r"\Aback-end DBMS: ", "", (target["info"].get("DBMS_FINGERPRINT") if len(model["targets"]) > 1 else model["info"].get("DBMS")) or ""))
            entry["dbms"] = match.group(0) if match else model["info"].get("BACKEND") or (old["dbms"] if old else None)
            entry["dumps"] = max(sum(1 for tables in model["tables"].values() for _ in tables.values() if _["loaded"]), old["dumps"] if old else 0)

        if entry["scans"][0]["id"] != workspace.id:                        # Note: older one was opened again
            old.update({"scans": entry["scans"], "dumps": max(entry["dumps"], old["dumps"]), "fixed": entry["fixed"] or old.get("fixed")})
            continue

        if old and old["vulnerable"]:                                      # Note: what was found before stays, no matter what happens later (e.g. somebody could have fixed it, or the target blocks us in the meantime)
            looked = [_["engine"] for _ in model["looks"] if _["status"] == "done"] if target is not None or state == "clean" else []
            before = old.get("engines") or [_ for _ in FLAWS if FLAWS[_]["name"] == old.get("flaw")] or [SQL]
            kept = [_ for _ in before if _ not in engines]
            entry["found"] = old.get("found") or old["time"]
            if not engines:
                entry["fixed"] = old.get("fixed")
            if kept:
                engines = [_ for _ in FLAWS if _ in kept or _ in engines]
                severities = [_ for _ in (entry["severity"], old.get("severity")) if _]
                entry.update({
                    "vulnerable": True,
                    "looks": [_ for _ in FLAWS if _ in kept or _ in entry["looks"]],
                    "engines": engines,
                    "flaw": mergeAdvisory(engines)["name"],
                    "missed": entry["time"] if all(_ in looked for _ in engines) else old.get("missed"),
                    "severity": max(severities, key=lambda _: float(_["score"])) if severities else None,
                    "dbms": old["dbms"] if SQL in kept else entry["dbms"] or old["dbms"],
                    "dumps": max(entry["dumps"], old["dumps"]),
                })

        remembered[_targetKey(entry)] = entry

    _storeRemembered(sorted(remembered.values(), key=lambda _: _["time"], reverse=True))

def _replaceFile(source, destination):
    if IS_WIN and not hasattr(os, "replace") and os.path.exists(destination):  # Note: Python 2
        os.remove(destination)
    getattr(os, "replace", os.rename)(source, destination)

def getSavedScan(id_):
    """
    Returns path to the file with the saved scan
    """

    if not re.search(r"\A[0-9a-f]{8}\Z", getUnicode(id_ or "")):
        raise UIException("no such scan")

    return os.path.join(paths.SQLMAP_OUTPUT_PATH, SCANS_DIRECTORY, "%s.gz" % id_)

def _storeRemembered(entries, limit=5000):
    """
    Stores remembered targets (Note: at once, as otherwise everything could be lost in case of an interruption)
    """

    handle, filename = tempfile.mkstemp(prefix=HISTORY_FILE, dir=paths.SQLMAP_OUTPUT_PATH)
    os.close(handle)

    try:
        with openFile(filename, "w+") as f:
            f.write(getUnicode(json.dumps(_latest(entries, limit, lambda _: _["vulnerable"]))))
        _replaceFile(filename, os.path.join(paths.SQLMAP_OUTPUT_PATH, HISTORY_FILE))
    except Exception:
        os.remove(filename)
        raise

def _getKnown():
    """
    Returns everything known about the previously scanned targets (most recent first)
    """

    retVal = []
    remembered = [_ for _ in _getRemembered() if _.get("scans") or _.get("forgotten") or os.path.isdir(os.path.join(paths.SQLMAP_OUTPUT_PATH, _["directory"]))]     # Note: nothing to continue from otherwise

    escape = getattr(glob, "escape", lambda _: _)                          # Note: missing in Python 2

    for filename in glob.glob(os.path.join(escape(paths.SQLMAP_OUTPUT_PATH), "*", "target.txt")):
        try:
            with openFile(filename, "r") as f:
                content = getUnicode(f.read(64 * 1024))
            match = re.search(r"\A(\S+) \(([A-Z]+)\)", content)
            if match:
                directory = os.path.dirname(filename)
                log = ""
                if os.path.isfile(os.path.join(directory, "log")) and os.path.getmtime(os.path.join(directory, "log")) > os.path.getmtime(filename):      # Note: otherwise nothing was found in the last run, while everything inside belongs to other pages of the same host
                    with openFile(os.path.join(directory, "log"), "r") as f:
                        log = getUnicode(f.read())
                    start = max([0] + [_.start() for regex in (HISTORY_REGEX, FLAW_REGEX) for _ in re.finditer(regex, log)])
                    log = log[start:]                                      # Note: the last one found
                dbms = re.search(r"(?m)^back-end DBMS: (\w[\w ]*\w)", log)
                flaw = re.search(FLAW_REGEX, log)
                sql = re.search(HISTORY_REGEX, log)
                retVal.append({
                    "directory": os.path.basename(directory),
                    "url": match.group(1),
                    "data": content.split("\n\n", 1)[1] if match.group(2) != HTTPMETHOD.GET and "\n\n" in content else None,
                    "method": match.group(2),
                    "time": int(os.path.getmtime(filename)),
                    "vulnerable": bool(sql or flaw),
                    "flaw": FLAWS[SQL]["name"] if sql else flaw.group(1).replace("SSTI", FLAWS["ssti"]["name"]) if flaw else None,
                    "looks": [SQL] if sql or not flaw else [_ for _ in NONSQL_TECHNIQUES if flaw.group(1).startswith(FLAWS[_]["label"])],
                    "dbms": dbms.group(1) if dbms else None,
                    "dumps": len([_ for _ in glob.glob(os.path.join(escape(directory), "dump", "*", "*")) if not re.search(r"\.\d+\Z", _)]) if sql or not flaw else 0,     # Note: without the backups of the previous ones
                })
        except (IOError, OSError, SqlmapBaseException):                    # Note: openFile() raises its own exception
            pass

    retVal = OrderedDict((_targetKey(_), _) for _ in sorted(retVal, key=lambda _: _["time"]))
    stored = set()

    for entry in remembered:
        same = retVal.get(_targetKey(entry))
        if same and same["time"] > entry["time"] + 2 and (same["vulnerable"] or not entry["vulnerable"]):     # Note: scanned from the command line in the meantime
            if entry.get("forgotten"):
                continue
            same["scans"] = entry.get("scans") or []
            if entry["vulnerable"]:
                same["engines"] = [_ for _ in FLAWS if _ in same["looks"] or _ in (entry.get("engines") or [])]
                same.update({"looks": same["engines"], "flaw": mergeAdvisory(same["engines"])["name"], "severity": entry.get("severity"), "found": entry.get("found") or entry["time"], "dbms": same["dbms"] or entry["dbms"], "dumps": max(same["dumps"], entry["dumps"])})
        else:
            retVal[_targetKey(entry)] = entry
            stored.add(_targetKey(entry))

    retVal = sorted(retVal.values(), key=lambda _: _["time"], reverse=True)

    known = [_ for _ in retVal if _["vulnerable"] or _.get("scans") or _targetKey(_) in stored]
    retVal = [_ for _ in retVal if not _.get("forgotten")]
    if any(_targetKey(_) not in stored for _ in known):
        try:
            _storeRemembered(known)                                       # Note: those found from the command line are otherwise forgotten with the next target from the same host
        except (IOError, OSError, SqlmapBaseException) as ex:
            logger.debug("unable to remember the previous targets ('%s')" % getSafeExString(ex))

    return retVal

def forgetTarget(url, data, method):
    """
    Removes everything that the user interface remembers about the given target
    """

    key = (url, data or None, method)
    entries = [_ for _ in _getRemembered() if _targetKey(_) != key]
    gone = [_ for _ in _getRemembered() if _targetKey(_) == key]
    used = set(scan["id"] for _ in entries for scan in _.get("scans") or [])     # Note: scan of multiple targets belongs to all of them

    for scan in (scan for _ in gone for scan in _.get("scans") or [] if scan["id"] not in used):
        filename = getSavedScan(scan["id"])
        if os.path.isfile(filename):
            os.remove(filename)

    # Note: otherwise it would be found again inside of the output directory
    entries.insert(0, {"url": url, "data": data or None, "method": method, "time": int(time.time()), "vulnerable": False, "dbms": None, "dumps": 0, "directory": "", "forgotten": True})
    _storeRemembered(entries)

def getHistory(limit=5000):
    """
    Returns previously scanned targets (most recent first)
    """

    retVal = [dict((key, _[key]) for key in _ if key != "directory") for _ in _getKnown()[:limit]]

    try:
        saved = set(os.listdir(os.path.join(paths.SQLMAP_OUTPUT_PATH, SCANS_DIRECTORY)))
    except (IOError, OSError):
        saved = set()

    for entry in retVal:
        if entry.get("scans"):
            entry["scans"] = [_ for _ in entry["scans"] if "%s.gz" % _["id"] in saved]

    return retVal

# --- running ---

@contextlib.contextmanager
def _transaction():
    """
    Note: without it, every single statement would be waiting for the disk
    """

    DataStore.current_db.execute("BEGIN")
    try:
        yield
    finally:
        DataStore.current_db.execute("COMMIT")

class Job(Task):
    """
    Single sqlmap run
    """

    def __init__(self, workspace, kind, label, options, jobid=None):
        self.jobid = jobid or encodeHex(os.urandom(8), binary=False)
        Task.__init__(self, "x%s" % self.jobid, None)                      # Note: prefix as a column 'taskid' has a numeric affinity
        self.workspace = workspace
        self.kind = kind
        self.label = label
        self.values = options
        self.started = None
        self.ended = None
        self.stopped = False
        self.background = False                                            # Note: has to give way to everything asked by the user
        self.paused = False
        self.dismissed = False                                             # Note: user went back to the results from before
        self.configFile = None
        self.output = None
        self.returncode = None                                             # Note: known only for those from the saved scans
        self._signature = None
        self._data = []

        for option, value in options.items():
            self.set_option(option, value)

    @property
    def taskid(self):
        return self.options.taskid

    @property
    def status(self):
        if self.ended is not None:
            return "stopped" if self.stopped else ("done" if (self.engine_get_returncode() if self.returncode is None else self.returncode) == 0 else "failed")
        elif self.stopped:
            return "stopped" if self.started is None else "stopping"
        return "queued" if self.started is None else "running"

    def terminate(self):
        try:
            self.process.terminate()
        except OSError:
            pass

    def cleanup(self):
        if self.configFile:
            try:
                os.remove(self.configFile)                                 # Note: potentially containing credentials
            except OSError:
                pass

        if self.output:
            self.output.close()

        self.configFile = self.output = None

    def engine_start(self):
        handle, self.configFile = tempfile.mkstemp(prefix=MKSTEMP_PREFIX.CONFIG, dir=self.workspace.engine.directory, text=True)
        os.close(handle)
        saveConfig(self.options, self.configFile)

        # Note: child's console output must not end up inside of the parent's (e.g. curses) one. It is
        # used only in case that something goes wrong prior to the initialization of the IPC database
        self.output = tempfile.TemporaryFile(dir=self.workspace.engine.directory)
        env = os.environ.copy()
        env[CONSOLE_LOG_ENV] = "1"

        with open(os.devnull, "rb") as devnull:
            self.process = subprocess.Popen([sys.executable or "python", os.path.join(paths.SQLMAP_ROOT_PATH, "sqlmap.py"), "--api", "-c", self.configFile], shell=False, stdin=devnull, stdout=self.output, stderr=subprocess.STDOUT, close_fds=not IS_WIN, env=env)

        self.started = time.time()

    def finish(self):
        self.ended = time.time()

        if not DataStore.current_db.execute("SELECT id FROM logs WHERE taskid = ? LIMIT 1", (self.taskid,)):
            self.output.seek(0)
            message = getUnicode(self.output.read()).strip()
            if message and not self.stopped:
                DataStore.current_db.execute("INSERT INTO logs VALUES(NULL, ?, ?, ?, ?)", (self.taskid, time.strftime("%X"), "CRITICAL", message))

        self.cleanup()

        if self.paused and self.engine_get_returncode() != 0:              # Note: what was already retrieved is reused (if it wasn't finished in the meantime)
            self.started = self.ended = None

        self.paused = False

    def signature(self):
        return DataStore.current_db.execute("SELECT COUNT(*), MAX(id), SUM(LENGTH(value)) FROM data WHERE taskid = ? OR taskid LIKE ?", (self.taskid, "%s-%%" % self.taskid))[0]

    def data(self):
        """
        Returns (typed) results retrieved so far
        """

        signature = self.signature()

        if signature != self._signature:
            self._data = dejsonize(scan_data(self.taskid)).get("data", self._data)      # Note: target could be closed in the meantime
            self._signature = signature

        return self._data

    def log(self, last=0, limit=2000):
        rows = DataStore.current_db.execute("SELECT id, time, level, message FROM (SELECT * FROM logs WHERE taskid = ? AND id > ? ORDER BY id DESC LIMIT ?) ORDER BY id ASC", (self.taskid, last, limit))
        return [{"id": id_, "time": time_, "level": level, "message": message} for id_, time_, level, message in rows if level != CONSOLE_LOG_LEVEL or re.search(r"[^\s|+-]", message)]

    def describe(self):
        return {
            "id": self.jobid,
            "kind": self.kind,
            "label": self.label,
            "status": self.status,
            "background": self.background,
            "started": self.started,
            "elapsed": round((self.ended or time.time()) - self.started, 1) if self.started else None,
        }

class Workspace(object):
    """
    Target along with all of its runs
    """

    def __init__(self, engine, options, id_=None):
        self.engine = engine
        self.id = id_ or encodeHex(os.urandom(4), binary=False)
        self.version = VERSION_STRING.split('/')[-1]
        self.options = options
        self.jobs = []
        self.login = None                                                  # Note: one of LOGINS
        self.language = None                                               # Note: one of LANGUAGES
        self.overview = []                                                 # Note: names of options left for after the initial run
        self._signature = None
        self._found = 0
        self._model = None
        self._rows = {}
        self._lock = threading.RLock()

    @property
    def title(self):
        for dest in ("url", "direct", "requestFile", "bulkFile", "logFile", "openApiFile", "googleDork"):
            value = self.options.get(dest)
            if value:
                if dest == "url":
                    return _urllib.parse.urlsplit(value).netloc.split("@")[-1] or value
                elif dest == "direct":
                    return re.sub(r"//.*@", "//", value)
                elif dest == "requestFile":
                    targets = self.model()["targets"]
                    return _urllib.parse.urlsplit(targets[0]["url"]).netloc.split("@")[-1] if targets else "HTTP request"
                elif os.path.basename(value).startswith(MKSTEMP_PREFIX.REQUEST):
                    return "%d targets" % self.count if self.count else {"logFile": "Recorded traffic", "openApiFile": "OpenAPI specification"}.get(dest, "list of targets")
                return "%s" % (value if dest == "googleDork" else os.path.basename(value))
        return "scan"

    @property
    def count(self):
        """
        Number of targets inside of the list
        """

        try:
            with openFile(self.options["bulkFile"], "r") as f:
                return len([_ for _ in f.read().splitlines() if _.strip()])
        except (KeyError, IOError, OSError, SqlmapBaseException):          # Note: openFile() raises its own exception
            return None

    @property
    def path(self):
        """
        Path of the target (e.g. for telling apart scans of the same host), or hosts in case of a file with multiple requests
        """

        if not self.options.get("url") and self.options.get("scope"):
            hosts = re.findall(r"\\Ahttps\?://(.+?)(?:\(:\(80\|443\)\)\?)?\(\[/\?#\]", self.options["scope"])   # Note: as made by _parseImport()
            if hosts:
                return " %s" % ", ".join(re.sub(r"\\(.)", r"\g<1>", _) for _ in hosts)

        return _urllib.parse.urlsplit(self.options.get("url") or "").path

    @property
    def host(self):
        """
        Hostname of the target, as the session file is shared between all of the runs against the same host
        (None if not known in advance)
        """

        if self.multiple:
            return None
        elif self.options.get("url"):
            return (_urllib.parse.urlsplit(self.options["url"]).hostname or "").lower()
        elif self.options.get("requestFile"):
            try:
                with openFile(self.options["requestFile"], "r") as f:
                    match = re.search(r"(?im)^Host:\s*(?:https?://)?([^\s:/]+)", getUnicode(f.read()))
                    return match.group(1).lower() if match else None
            except (IOError, OSError, SqlmapBaseException):                # Note: openFile() raises its own exception
                return None
        else:
            match = re.search(r"(?:@|://)([\w.-]+):\d+/", self.options.get("direct") or "")
            return match.group(1).lower() if match else (self.options.get("direct") or None)

    @property
    def multiple(self):
        return any(self.options.get(_) for _ in MULTI_TARGET_DESTS)

    @property
    def trafficFile(self):
        """
        File with the HTTP traffic of the (last) proof of exploitation
        """

        return os.path.join(self.engine.directory, "%s.txt" % self.id)

    def baseOptions(self):
        """
        Returns options describing only how to reach (and inject) the target
        """

        skip = set(_ for family in ACTION_FAMILIES for _ in optDict[family]) - set(KEEP_DESTS)
        return dict((key, value) for key, value in self.options.items() if key not in skip and key not in ONE_TIME_DESTS and key not in NONSQL_TECHNIQUES)

    @property
    def slow(self):
        """
        Tells if only the slowest of techniques can be used
        """

        techniques = set(_.get("technique") for target in self.model()["targets"] for injection in target["injections"] if not injection.get("engine") for _ in injection.get("data") or [] if isinstance(_, dict))
        return bool(techniques) and all(_ in SLOW_TECHNIQUES for _ in techniques)

    def add(self, kind, label, options, base=None, background=False):
        values = dict(self.baseOptions() if base is None else base)
        values.update(options)

        with self._lock:
            for job in self.jobs:                                          # Note: e.g. impatient double click
                if job.values == values and job.status in ("queued", "running"):
                    return job

            job = Job(self, kind, label, values)
            job.background = background

            for _ in [_ for workspace in self.rivals() for _ in workspace.jobs]:
                if not background and _.background and _.status == "running" and not _.paused:
                    _.paused = True
                    _.terminate()

            DataStore.tasks[job.taskid] = job
            self.jobs.append(job)

        return job

    def rivals(self):
        """
        Returns workspaces (including this one) whose runs can't be active at the same time
        """

        return [self] + [_ for _ in self.engine.workspaces if _ is not self and (None in (_.host, self.host) or _.host == self.host)]

    def skipNone(self):
        """
        Returns options for testing everything in a multi-target run (Note: by default, all other URLs of the same host would be skipped after the first injectable one)
        """

        return {"answers": self._answers("skip further tests=N")} if self.multiple else {}

    def _answers(self, answer):
        return ",".join(_ for _ in (self.options.get("answers"), answer) if _)

    def action(self, kind, db=None, table=None, columns=None, where=None, start=1, limit=DEFAULT_LIMIT, value=None, fresh=False):
        """
        Queues retrieval of the given kind
        """

        if self.multiple and kind != "retest":
            raise UIException("please pick one of the found targets first")

        if db in self.model()["sources"]:
            raise UIException("everything that could be retrieved is already here")

        if "," in (table or ""):                                           # Note: would be treated as a list of tables
            raise UIException("tables with a comma in the name can't be opened. Please use 'Run SQL' instead")

        scope = {}
        model = self.model()
        others = any(_["injections"] for _ in model["targets"]) and not model["sql"]
        via = model["abilities"].get(kind)                                 # Note: confirmed way of doing it, hence preferred

        if _dbName(db):
            scope["db"] = db

        if table:
            scope["tbl"] = table

        name = ".".join(_ for _ in (scope.get("db"), table) if _) or "current database"

        if kind == "check" and value in FLAWS:
            return self.check(value)
        elif kind == "retest":
            # Note: everything already known is left out, while (real) session file stays as it is
            directory, job = tempfile.mkdtemp(prefix="retest", dir=self.engine.directory), None
            found = [_ for target in model["targets"] for _ in target["injections"]]
            scope = None
            if self.options.get("logFile") or self.options.get("bulkFile"): # Note: there is no need for testing the others again
                scope = "|".join(_getUrlRegex(_["url"]) for _ in model["targets"] if _["injections"])
            for engine in [_ for _ in FLAWS if any((injection.get("engine") or SQL) == _ for injection in found)]:
                names = [_.get("parameter") for _ in found if (_.get("engine") or SQL) == engine]
                options = dict(self.skipNone(), outputDir=directory)
                if scope:
                    options["scope"] = scope
                if engine != SQL:
                    options[engine] = True
                if engine not in ("graphql", "jwt", "xxe") and not self.multiple and all(re.search(r"\A[\w.-]+\Z", _ or "") for _ in names):
                    options["testParameter"] = ",".join(sorted(set(names)))
                job = self.add(kind, "Checking if it is fixed", options)
            if job is None:
                raise UIException("nothing to check")
            return job
        elif kind not in ("os", "file") and others:
            raise UIException("that is possible only through an SQL injection")
        elif kind == "overview":
            label, options = "Basic information", dict(OVERVIEW_OPTIONS)
        elif kind == "databases":
            label, options = "Databases", {"getDbs": True}
        elif kind == "tables":
            label, options = "Tables of %s" % name, {"getTables": True}
            if "db" not in scope:                                          # Note: otherwise tables of all databases would be retrieved
                options["db"] = CURRENT_DB
        elif kind == "columns":
            label, options = "Columns of %s" % name, {"getColumns": True}
        elif kind == "count":
            label, options = "Row count of %s" % name, {"getCount": True}
        elif kind == "guess":
            label, options = "Guessing tables of %s" % name, {"commonTables": True}
        elif kind == "users":
            label, options = "Users and privileges", {"getUsers": True, "getPrivileges": True, "getRoles": True}
        elif kind == "passwords":
            label, options = "Password hashes", {"getPasswordHashes": True, "answers": self._answers("perform a dictionary-based attack=N")}
        elif kind == "crack" and table:
            label, options = "Cracking hashes from %s" % name, {"dumpTable": True, "limitStart": max(1, int(start)), "limitStop": max(1, int(start)) + max(1, int(limit)) - 1}
            if columns:
                options["col"] = ",".join(columns)
            if where:
                options["dumpWhere"] = where
        elif kind == "crack":
            label, options = "Cracking password hashes", {"getPasswordHashes": True}
        elif kind == "rows" and table:
            # Note: hashes are cracked only on demand, as it can take much longer than the retrieval itself
            label, options = "Rows of %s" % name, {"dumpTable": True, "answers": self._answers("crack them via a dictionary-based attack=N")}
            if fresh:                                                      # Note: otherwise the ones retrieved earlier would be presented as the current ones
                options["freshQueries"] = True
            if limit:
                start, limit = max(1, int(start)), max(1, int(limit))
                options.update({"limitStart": start, "limitStop": start + limit - 1})
                label = "Rows %d-%d of %s" % (start, start + limit - 1, name)
            if columns:
                options["col"] = ",".join(columns)
            if where:
                options["dumpWhere"] = where
        elif kind == "dump":
            label, options = "Everything in %s" % name, {"dumpTable": True, "answers": self._answers("crack them via a dictionary-based attack=N")}
        elif kind == "search" and value:
            # Note: by default, content of all found columns would be automatically dumped
            label, options = "Search for '%s'" % value, {"search": True, "col": value, "answers": self._answers("do you want to dump found=N")}
            dbs = self.model()["dbs"]
            wanted = [_ for _ in dbs if _.lower() not in SYSTEM_DBS or _ == self.model()["info"].get("CURRENT_DB")]
            if 0 < len(wanted) <= MAX_SEARCH_DBS and not any(re.search(r"[^\w$#-]", _) for _ in wanted):
                options["db"] = ",".join(wanted)
            else:
                options["excludeSysDbs"] = True
        elif kind == "statement":
            label, options = "Vulnerable statement", {"sqlQuery": self._statementQuery()}
        elif kind == "proof":
            label, options = "Proof of exploitation", {"proof": True, "trafficFile": self.trafficFile}
        elif kind == "sql" and value:
            label, options = value, {"sqlQuery": value}
        elif kind == "os" and value:
            label, options = value, {"osCmd": value}
        elif kind == "file" and value:
            label, options = value, {"fileRead": value}
        else:
            raise UIException("invalid action")

        if via:
            options[via] = True
        elif kind in ("os", "file") and others:
            raise UIException("the found flaw doesn't allow that")

        options.update(scope)

        return self.add(kind, label, options)

    def check(self, engine):
        """
        Queues search for the given kind of flaw
        """

        job = next((_ for _ in self.jobs if _.kind in SCAN_KINDS and getEngine(_.values) == engine and _.status in ("queued", "running")), None)

        options = {engine: True} if engine != SQL else {}
        options.update(self.skipNone())

        return job or self.add("check", "Looking for %s" % FLAWS[engine]["name"], options, background=True)

    @property
    def running(self):
        return any(_.started and _.ended is None for _ in self.jobs)

    def tick(self):
        """
        Collects finished and starts the next queued run (Note: one at a time per host as concurrent runs would corrupt the shared session file)
        """

        with self._lock:
            for job in self.jobs:
                if job.started and job.ended is None and job.engine_has_terminated():
                    job.finish()
                    self.save()

                    if job.kind in SCAN_KINDS and getEngine(job.values) == SQL and job.status == "done" and self.overview:
                        self._addOverview()

            # Note: long scan (e.g. of many targets) must not lose everything in case of a crash
            if self.jobs and self.jobs[0].status == "running":
                found = DataStore.current_db.execute("SELECT COUNT(*) FROM data WHERE taskid = ? AND content_type IN (?, ?)", (self.jobs[0].taskid, CONTENT_TYPE.TECHNIQUES, CONTENT_TYPE.FINDINGS))[0][0]
                if found != self._found:
                    self._found = found
                    self.save()

            queued = sorted((_ for _ in self.jobs if _.status == "queued"), key=lambda _: (_.background, _.kind == "check"))

            rivals = self.rivals() if queued else []

            if queued and not any(_.running for _ in rivals) and not (queued[0].background and any(job.status == "queued" and not job.background for _ in rivals for job in _.jobs)):
                job = queued[0]
                try:
                    job.engine_start()
                except Exception as ex:
                    job.cleanup()
                    job.started = job.ended = time.time()
                    DataStore.current_db.execute("INSERT INTO logs VALUES(NULL, ?, ?, ?, ?)", (job.taskid, time.strftime("%X"), "CRITICAL", "unable to start sqlmap (%s)" % getSafeExString(ex)))

    def save(self):
        """
        Stores everything that is known, so that it can be opened again at any time (Note: without a single request to the target)
        """

        if not self.jobs or self.options.get("outputDir"):
            return

        prefix, files, jobs = os.path.join(self.engine.directory, ""), {}, []

        def _local(options):                                               # Note: temporary files (e.g. recorded traffic) are gone together with the user interface
            retVal = dict(options)
            for name, value in options.items():
                if isinstance(value, six.string_types) and value.startswith(prefix):
                    retVal[name] = [value[len(prefix):]]
                    if os.path.isfile(value):
                        with openFile(value, "rb") as f:
                            files[value[len(prefix):]] = encodeBase64(f.read(), binary=False)
            return retVal

        try:
            for job in self.jobs:
                if job.ended is not None or job is self.jobs[0]:           # Note: first one is stored right away, so that it stays known no matter what
                    jobs.append({
                        "id": job.jobid,
                        "kind": job.kind,
                        "label": job.label,
                        "values": _local(job.values),
                        "started": job.started,
                        "ended": job.ended or time.time(),
                        "stopped": job.stopped or job.ended is None,
                        "background": job.background,
                        "returncode": job.engine_get_returncode() if job.returncode is None else job.returncode,
                        "logs": DataStore.current_db.execute("SELECT time, level, message FROM logs WHERE taskid = ? ORDER BY id ASC", (job.taskid,)),
                        "errors": [_[0] for _ in DataStore.current_db.execute("SELECT error FROM errors WHERE taskid = ? ORDER BY id ASC", (job.taskid,))],
                        "data": [(taskid[len(job.taskid):], status, type_, value) for taskid, status, type_, value in DataStore.current_db.execute("SELECT taskid, status, content_type, value FROM data WHERE taskid = ? OR taskid LIKE ? ORDER BY id ASC", (job.taskid, "%s-%%" % job.taskid))],
                    })

            content = json.dumps({"format": 1, "version": self.version, "id": self.id, "options": _local(self.options), "login": self.login, "language": self.language, "jobs": jobs, "files": files})

            directory = os.path.join(paths.SQLMAP_OUTPUT_PATH, SCANS_DIRECTORY)
            if not os.path.isdir(directory):
                os.makedirs(directory, 0o700)

            handle, filename = tempfile.mkstemp(dir=directory)             # Note: accessible to the current user only, as it can contain cookies and retrieved data
            os.close(handle)
            try:
                with contextlib.closing(gzip.open(filename, "wb", 3)) as f:
                    f.write(getBytes(content))
                _replaceFile(filename, os.path.join(directory, "%s.gz" % self.id))
            except Exception:
                os.remove(filename)
                raise

            rememberTargets(self)
        except (IOError, OSError, SqlmapBaseException) as ex:
            logger.debug("unable to save the scan ('%s')" % getSafeExString(ex))

    def unload(self):
        """
        Forgets everything about the runs (Note: they could be opened again)
        """

        with _transaction():
            for job in self.jobs:
                DataStore.tasks.pop(job.taskid, None)
                for table in ("logs", "errors", "data"):
                    DataStore.current_db.execute("DELETE FROM %s WHERE taskid = ? OR taskid LIKE ?" % table, (job.taskid, "%s-%%" % job.taskid))

    @staticmethod
    def load(engine, id_):
        """
        Returns previously saved scan
        """

        try:
            with contextlib.closing(gzip.open(getSavedScan(id_), "rb")) as f:
                content = json.loads(getUnicode(f.read()))

            for name, value in content["files"].items():
                with openFile(os.path.join(engine.directory, os.path.basename(name)), "wb") as f:
                    f.write(decodeBase64(value, binary=True))

            def _local(options):
                return dict((name, os.path.join(engine.directory, value[0]) if isinstance(value, list) else value) for name, value in options.items())

            retVal = Workspace(engine, _local(content["options"]), content["id"])
            retVal.version, retVal.login, retVal.language = content["version"], content["login"], content["language"]

            for item in content["jobs"]:
                job = Job(retVal, item["kind"], item["label"], _local(item["values"]), item["id"])
                job.started, job.ended, job.stopped, job.background, job.returncode = item["started"], item["ended"], item["stopped"], item["background"], item["returncode"]
                with _transaction():
                    for row in item["logs"]:
                        DataStore.current_db.execute("INSERT INTO logs VALUES(NULL, ?, ?, ?, ?)", (job.taskid,) + tuple(row))
                    for error in item["errors"]:
                        DataStore.current_db.execute("INSERT INTO errors VALUES(NULL, ?, ?)", (job.taskid, error))
                    for row in item["data"]:
                        DataStore.current_db.execute("INSERT INTO data VALUES(NULL, ?, ?, ?, ?)", ("%s%s" % (job.taskid, row[0]),) + tuple(row[1:]))
                DataStore.tasks[job.taskid] = job
                retVal.jobs.append(job)

            retVal.model()
            return retVal
        except Exception as ex:                                            # Note: e.g. damaged file
            logger.debug("unable to open the saved scan ('%s')" % getSafeExString(ex))
            raise UIException("the saved scan can't be opened (anymore). Please scan the target again")

    def _statementQuery(self):
        """
        Returns query for getting the vulnerable statement from the database (None if not possible, or if not possible at once,
        as it changes with each request)
        """

        model = self.model()
        techniques = [_.get("technique") for target in model["targets"] for injection in target["injections"] if not injection.get("engine") for _ in injection.get("data") or [] if isinstance(_, dict)]
        dbms = (model["info"].get("DBMS") or "").lower()

        return next((query for name, query in STATEMENT_QUERIES.items() if dbms.startswith(name.lower())), None) if any(_ in ("UNION query", "error-based") for _ in techniques) else None

    def _addOverview(self):
        """
        Queues retrieval of the basic information (Note: apart from the initial run, so that the finding is presented, and other things done, without waiting for it)
        """

        if self.model()["sql"]:
            for label, names in SLOW_OVERVIEW if self.slow else (("Basic information", tuple(OVERVIEW_OPTIONS)),):
                options = dict((_, True) for _ in names if _ in self.overview)
                if options:
                    self.add("overview", label, options, background=True)

            query = self._statementQuery()
            if query:
                self.add("statement", "Vulnerable statement", {"sqlQuery": query}, background=True)

    def stop(self, jobid=None):
        """
        Stops all of the runs (or just the given one)
        """

        with self._lock:
            for job in self.jobs:
                if job.ended is None and not job.stopped and jobid in (None, job.jobid):
                    job.stopped = True
                    if job.started and not job.paused:
                        job.terminate()
                    elif not job.started:                                  # Note: otherwise its report would always have the current time
                        job.ended = time.time()
                        self.save()
                    job.paused = False

    def kill(self):
        self.stop()

        deadline = time.time() + KILL_TIMEOUT                              # Note: stopped run has to take care of its own processes (e.g. those used for cracking of hashes)
        while any(_.started and _.ended is None and not _.engine_has_terminated() for _ in self.jobs) and time.time() < deadline:
            time.sleep(0.05)

        with self._lock:
            for job in self.jobs:
                if job.started and job.ended is None:
                    job.engine_kill()
                    job.finish()
                    self.save()

    def current(self):
        """
        Returns active run along with the value that is currently being retrieved (if any)
        """

        for job in self.jobs:
            if job.status in ("running", "stopping"):
                retVal = job.describe()
                partial = [_["value"] for _ in job.data() if _["status"] == 0 and isinstance(_["value"], six.string_types)]
                lines = re.split(r"[\r\n]", partial[-1]) if partial else [""]
                retVal["partial"] = lines[-1].strip()[-200:] or None
                retVal["values"] = [_.strip()[:200] for _ in lines[:-1] if _.strip() and not re.search(PARTIAL_NOISE_REGEX, _.strip())][-100:]
                last = [_ for _ in job.log(limit=20) if _["level"] not in (CONSOLE_LOG_LEVEL, "WARNING") and not _["message"].startswith("fetched data logged")]
                retVal["message"] = last[-1]["message"] if last else "starting"
                return retVal

        for job in self.jobs:
            if job.status == "queued":
                retVal = job.describe()
                retVal.update({"partial": None, "values": [], "message": "waiting for the other scan of the same host to finish"})
                return retVal

        return None

    def model(self):
        """
        Returns everything that is known about the target
        """

        with self._lock:
            signature = [self.login, self.language] + [(_.status, _.dismissed, _.signature()) for _ in self.jobs]

            if self.multiple:                                              # Note: what is being tested is known only from the log
                signature.append(DataStore.current_db.execute("SELECT MAX(id) FROM logs WHERE taskid = ? AND (message LIKE '[%] URL:%' OR message LIKE '[%] Form:%' OR message LIKE '%skipping %')", (self.jobs[0].taskid,)))

            if signature != self._signature:
                self._model, self._rows = buildModel(self.jobs, self.login, self.language)
                self._signature = signature

            return self._model

    def dismiss(self, db, table):
        """
        Goes back to the whole table (Note: retrieved before the one with only some of its rows or columns)
        """

        for job in self.jobs:
            if job.kind in ("rows", "crack") and job.ended and job.values.get("tbl") == table and _dbName(job.values.get("db")) == _dbName(db) and (job.values.get("dumpWhere") or job.values.get("col")):
                job.dismissed = True

    def content(self, id_):
        """
        Returns content of the file retrieved through a flaw other than SQL injection (None if there isn't any)
        """

        self.model()

        return self._rows.get((None, id_))

    def file(self, jobid):
        """
        Returns content of the file retrieved from the target
        """

        content = self.content(jobid)

        if content is not None:
            return getBytes(content)

        for entry in self.model()["history"]:
            if entry["id"] == jobid and entry["kind"] == "file" and entry["output"]:
                filename = re.sub(r" \((same file|size differs from remote file)\)\Z", "", unArrayizeValue(entry["output"]))
                if os.path.isfile(filename):
                    with openFile(filename, "rb") as f:
                        return f.read(MAX_FILE_SIZE)

        raise UIException("file is not available (anymore)")

    def rows(self, db, table, offset=0, limit=200, sort=None, reverse=False, text=None):
        """
        Returns (part of) already retrieved rows, optionally sorted by the given column and/or having only those containing the given text
        """

        self.model()
        result = self._rows.get((db or "", table))

        if not result:
            return None

        rows = list(enumerate(result["rows"], result["first"]))

        if text:
            text = getUnicode(text)
            rows = [_ for _ in rows if any(value is not None and text.lower() in getUnicode(value).lower() for value in _[1])]

        if sort in result["columns"]:
            index = result["columns"].index(sort)
            rows.sort(key=lambda _: _sortKey(_[1][index]), reverse=bool(reverse))

        total = len(rows)
        rows = rows[offset:offset + limit if limit else None]

        return {"columns": result["columns"], "rows": [_[1] for _ in rows], "numbers": [_[0] for _ in rows], "total": total, "first": result["first"], "where": result["where"]}

def _sortKey(value):
    """
    Sorts numbers by their value, before the text (Note: with NULL being the first one)

    >>> sorted(["b", "10", None, "9", "A"], key=_sortKey) == [None, "9", "10", "A", "b"]
    True
    """

    if value is None:
        return (0, 0, "")

    return (1, float(value), "") if re.search(r"\A-?\d+(\.\d+)?\Z", value) else (2, 0, value.lower())

def _dbName(value):
    """
    Returns name of the database (empty for DBMSes without a support for multiple databases, e.g. 'SQLite_masterdb')
    """

    return "" if not value or METADB_SUFFIX in value else value

def _unescape(value):
    """
    Returns value(s) with a proper representation of backslashes (Note: control characters are left escaped)

    >>> _unescape({"BUILTIN\\\\\\\\Users": ["a", None]}) == {"BUILTIN\\\\Users": ["a", None]}
    True
    """

    if isinstance(value, dict):
        return dict((_unescape(key), _unescape(value[key])) for key in value)
    elif isinstance(value, list):
        return [_unescape(_) for _ in value]
    else:
        return value.replace("\\\\", "\\") if isinstance(value, six.string_types) else value

def _decode(value):
    """
    Returns original form of the retrieved value (Note: other control characters are left escaped, as those can't be told apart from the same text)

    >>> _decode("a\\nb\\\\\\\\nc") == "a" + chr(10) + "b\\\\nc"
    True
    """

    return re.sub(r"\\([\\nrt])", lambda _: {"n": "\n", "r": "\r", "t": "\t"}.get(_.group(1), "\\"), value) if isinstance(value, six.string_types) else value

def _getRating(score):
    """
    Returns qualitative rating of the CVSS score

    >>> [_getRating(_) for _ in ("9.0", "8.9", "6.9", "3.9")] == ["Critical", "High", "Medium", "Low"]
    True
    """

    return next(rating for limit, rating in ((9, "Critical"), (7, "High"), (4, "Medium"), (0, "Low")) if float(score) >= limit)

def getSeverity(change, login=None, options=None, kind=None, reads=None):
    """
    Returns CVSS score, along with the explanation for each of its metrics. Only what was shown by the scan is counted
    (Note: 'change' is the reason why the attacker can change data too, if any, while 'kind' is one of the CVSS_SCORES)

    >>> [getSeverity(None)[_] for _ in ("rating", "score", "vector")] == ["High", "7.5", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"]
    True
    >>> getSeverity("stacked", "user")["score"] == "8.8"
    True
    """

    options = options or {}
    authenticated = any(options.get(_) for _ in ("authType", "authCred", "authFile")) or re.search(r"(?i)(?:\A|\n|\\n)\s*Authorization:", options.get("headers") or "") is not None
    privileges = LOGINS.get(login) or ("L" if authenticated else "N")
    sql, kind = kind is None, kind or ("all" if change else "read")
    impacts = CVSS_IMPACTS[kind]
    score, score4 = CVSS_SCORES[kind][privileges]

    if login in LOGINS:
        why = {"none": "Anybody can reach it, without a login", "user": "An ordinary account is needed to reach it", "admin": "An administrator's account is needed to reach it"}[login]
    elif authenticated:
        why = "Credentials were used for the scan, so a login is assumed to be needed"
    elif options.get("cookie") or re.search(r"(?i)(?:\A|\n|\\n)\s*Cookie:", options.get("headers") or ""):
        why = "No login is assumed. Cookies were used for the scan, so check this if they belong to a logged in user"
    else:
        why = "The scan was made without any login"

    return {
        "rating": _getRating(score), "score": score, "vector": "CVSS:3.1/AV:N/AC:L/PR:%s/UI:N/S:U/C:%s/I:%s/A:%s" % ((privileges,) + tuple(impacts)),
        "rating4": _getRating(score4), "score4": score4, "vector4": "CVSS:4.0/AV:N/AC:L/AT:N/PR:%s/UI:N/VC:%s/VI:%s/VA:%s/SC:N/SI:N/SA:N" % ((privileges,) + tuple(impacts)),
        "login": login if login in LOGINS else None,
        "privileges": privileges,
        "metrics": [
            {"name": "Attack vector", "value": "Network", "why": "It is exploited by sending HTTP requests"},
            {"name": "Attack complexity", "value": "Low", "why": "It works each time, without any special conditions"},
            {"name": "Privileges required", "value": {"N": "None", "L": "Low", "H": "High"}[privileges], "why": why},
            {"name": "User interaction", "value": "None", "why": "Nobody has to click on anything"},
            {"name": "Scope", "value": "Unchanged", "why": "The application and its database count as one (as advised by FIRST)" if sql else "The application and what is behind it count as one"},
            {"name": "Confidentiality", "value": CVSS_VALUES[impacts[0]], "why": (reads or FLAWS[SQL]["reads"]) if impacts[0] != "N" else "Reading of anything was not shown"},
            {"name": "Integrity", "value": CVSS_VALUES[impacts[1]], "why": change or "Changing data was not shown, only reading" if impacts[0] != "N" else "Changing of anything was not shown"},
            {"name": "Availability", "value": CVSS_VALUES[impacts[2]], "why": "Whoever can do that can delete the data or stop the %s too" % ("database" if sql else "application") if kind == "all" else "Such requests can use up the memory of the server" if kind == "stop" else "Stopping the service was not shown"},
        ],
        "note": "Only what was shown by the scan is counted." + ("" if change or not sql else " If the vulnerable statement itself changes data (i.e. INSERT, UPDATE or DELETE), the score is %s." % CVSS_SCORES["all"][privileges][0]),
    }

def getEngine(options):
    """
    Returns kind of the flaw that is being looked for

    >>> getEngine({"ldap": True}) == "ldap" and getEngine({"url": "http://www.target.com/"}) == "sql"
    True
    """

    return next((_ for _ in NONSQL_TECHNIQUES if options.get(_)), SQL)

def _getRequest(target, injection, payload, options):
    """
    Returns arguments for the describeRequest(). In case of the GraphQL payload is a query, hence there is no trace of it inside of the original request
    """

    if injection.get("engine") != "graphql":
        return target, injection, payload, options

    options = dict((_, options[_]) for _ in options if _ != "method")

    return {"url": target["url"], "data": '{"query": ""}'}, {"place": "(custom) POST", "parameter": injection["parameter"]}, json.dumps({"query": payload}), options

def _getReach(model):
    """
    Returns what was retrieved through the flaw other than SQL injection, as (name, note)
    """

    tables = [table for source in model["sources"] for name, table in model["tables"].get(source, {}).items() if name not in ("Schema", "Tables")]
    counts = [(len([_ for _ in model["history"] if _["kind"] == "file" and _["output"]]), "file"), (sum(_["count"] or 0 for _ in tables if not _["text"]), "record"), (len([_ for _ in tables if _["text"]]), "value")]
    reach = ["%d %s%s" % (count, noun, "" if count == 1 else "s") for count, noun in counts if count]

    if "os" in model["abilities"]:
        return "The whole server", ", ".join(["commands can be run"] + reach)

    if any(look["engine"] == "jwt" for look in model["looks"]) and not reach:
        return "Any account", "including administrators"

    return ", ".join(reach) or ("Files of the server" if "file" in model["abilities"] else "Data"), "already retrieved" if reach else ""

def _getRemedies(model, target, options, rows, language):
    """
    Returns everything needed for fixing all of the found flaws
    """

    others = [_ for _ in target["injections"] if _.get("engine")]
    detected = getLanguage(model["info"], target["url"], getUnicode(options.get("cookie") or ""))
    parts = [getFlawRemedy(_, target, options, model["info"], detected, language, [name for source in model["sources"] for name in model["tables"].get(source, {})]) for _ in others]
    detected = detected or next((_["detected"] for _ in parts if _["detected"]), None)

    for part in parts:
        part["flaw"]["language"] = part["language"]
        part["flaws"] = [part["flaw"]]

    if len(others) != len(target["injections"]):
        parts.insert(0, getRemedy(model, dict(target, injections=[_ for _ in target["injections"] if not _.get("engine")]), options, dict((_, rows[_]) for _ in rows if _[0] not in model["sources"]), language or detected))
        parts[0]["detected"] = detected

    return _joinRemedies(parts)

def _getPage(url):
    """
    >>> _getPage("http://www.target.com:80/a?id=1") == "http://www.target.com/a"
    True
    """

    return re.sub(r"\A(http://[^/?]+):80(?=[/?]|\Z)|\A(https://[^/?]+):443(?=[/?]|\Z)", lambda _: _.group(1) or _.group(2), re.sub(r"[?#].*", "", url or ""))

def _getSimilarity(first, second):
    """
    Returns similarity (0-1) of the pages, described by their (hashed) words

    >>> _getSimilarity([1, 2, 3], [2, 3, 4])
    0.5
    """

    first, second = set(first), set(second)
    return len(first & second) / float(len(first | second)) if first or second else 1.0

def _joinRemedies(parts):
    """
    Merges given remedies into a single one, as most of the steps are the same
    """

    retVal = {"language": parts[0]["language"], "detected": parts[0]["detected"], "languages": [], "flaws": [], "steps": []}

    for part in parts:
        retVal["languages"] = [_ for _ in LANGUAGES if _ in retVal["languages"] or _ in part["languages"]]
        retVal["flaws"].extend(part["flaws"])
        for step in part["steps"]:
            same = next((_ for _ in retVal["steps"] if _["title"] == step["title"]), None)
            if same is None:
                last = [i for i, _ in enumerate(retVal["steps"]) if _["title"].startswith("Block it")] if step["title"].startswith("Block it") else []
                retVal["steps"].insert(last[-1] + 1 if last else len(retVal["steps"]), step)
            elif step["code"] and same["code"] and step["code"] not in same["code"]:
                same["code"] = "%s\n\n%s" % (same["code"], step["code"])

    count = 1008900
    for step in retVal["steps"]:                                           # Note: ModSecurity refuses to start in case of two rules with the same identifier
        if (step["code"] or "").startswith("SecRule "):
            for old in re.findall(r"\"id:\d+,", step["code"]):
                count += 1
                step["code"] = step["code"].replace(old, "\"id:#%d," % count, 1)
            step["code"] = step["code"].replace("\"id:#", "\"id:")

    return retVal

def buildModel(jobs, login=None, language=None):
    """
    Merges results of all runs into a single structure
    """

    passwords = {}
    model = {"targets": [], "info": {}, "dbs": [], "tables": {}, "listed": [], "found": None, "proof": None, "severity": None, "impact": None, "bypass": {}, "url": None, "outcome": None, "advisory": mergeAdvisory([SQL]), "sql": False, "sources": {}, "abilities": {}, "notes": [], "hints": [], "looks": [], "behind": None, "heading": None, "scope": [], "total": None, "audit": [], "lists": {}, "history": [], "warnings": [], "statement": None, "remedy": None, "retest": None, "retests": []}
    rows = {}
    files = {}
    retests, pages, after = OrderedDict(), {}, {}
    scan = None                                                            # Note: log of the initial run
    multiple = bool(jobs) and any(jobs[0].values.get(_) for _ in MULTI_TARGET_DESTS)

    def _table(db, name):
        return model["tables"].setdefault(_dbName(db), {}).setdefault(name, {"count": None, "columns": {}, "loaded": 0})

    def _listed(db):                                                       # Note: otherwise only some of the tables could be known (e.g. those found by a search)
        if _dbName(db) not in model["listed"]:
            model["listed"].append(_dbName(db))

    def _merge(value):
        for db, tables in value.items():
            for name, columns in (tables or {}).items():
                if isinstance(columns, dict):
                    _table(db, name)["columns"].update(columns)

    def _target(job, url, data):
        target = next((_ for _ in model["targets"] if _["url"] == url and _["data"] == data), None)
        if target is None:
            target = {"url": url, "data": data, "injections": [], "info": {}}
            model["targets"].append(target)
        return target

    def _finding(job, value):
        """
        Takes over a flaw other than SQL injection, in the very same form
        """

        engine = value.get("engine")
        technique, title = getTechnique(value)

        if not isFlaw(value):
            if not any(_["title"] == technique and _["text"] == title for _ in model["notes"]):
                model["notes"].append({"engine": engine, "title": technique, "text": title})
            return

        where = value.get("target") or {}
        url = "%s%s" % (where.get("url") or "", "?%s" % where["query"] if where.get("query") and engine != "graphql" else "")
        target = model["targets"][0] if model["targets"] and not multiple else _target(job, url, where.get("data"))
        target.setdefault("options", job.values)
        place = value.get("place") or {"xxe": "(custom) POST", "graphql": "argument", "jwt": "token"}.get(engine, "")
        name = _parameterName(place, value.get("parameter"))
        injection = next((_ for _ in target["injections"] if (_.get("engine"), _.get("place"), _.get("parameter")) == (engine, place, name)), None)

        if injection is None:
            injection = {"engine": engine, "name": FLAWS[engine]["name"], "place": place, "parameter": name, "kinds": [], "backend": None if engine == "jwt" else value.get("backend"), "data": []}
            if engine == "xxe" and value.get("kind") != "XXE injection":
                injection["name"] = "Unsafe XML parser"
            target["injections"].append(injection)

        if value.get("kind") not in injection["kinds"]:
            injection["kinds"].append(value.get("kind"))

        if not any(_["technique"] == technique for _ in injection["data"]):
            injection["data"].append({"technique": technique, "title": title, "payload": describeToken(value) if engine == "jwt" else value.get("payload"), "forged": forgeToken(value) if engine == "jwt" else None})

    def _record(job, entry, value):
        """
        Takes over what was retrieved through a flaw other than SQL injection
        """

        engine, kind, title, text = value.get("engine"), value.get("kind"), getUnicode(value.get("title") or ""), value.get("text")

        if engine not in FLAWS:
            return
        elif kind == "ability":
            model["abilities"].setdefault(title, engine)
        elif kind == "info":
            if title.lower() in RECORD_FACTS:
                model["info"][RECORD_FACTS[title.lower()]] = text
        elif kind in ("file", "command"):
            if entry and entry["output"] is None:
                current = entry
            else:
                current = next((_ for _ in model["history"] if _["id"].startswith("%s." % job.jobid) and _["input"] == title), None)
                if current is None:
                    current = {"id": "%s.%d" % (job.jobid, len(model["history"])), "kind": "file" if kind == "file" else "os", "input": title, "status": "done", "output": None, "rows": None, "message": None, "warnings": 0}
                    model["history"].append(current)
            current["output"] = title if kind == "file" else text
            if kind == "file":
                files[current["id"]] = text
        elif kind in ("table", "text"):
            source = FLAWS[engine]["back"]
            columns, page = (value.get("columns") or [], value.get("rows") or []) if kind == "table" else ([title], [[text]])
            if columns[:1] == ["#"]:                                       # Note: just an ordinal number
                columns, page = columns[1:], [_[1:] for _ in page]
            model["sources"][source] = engine
            _listed(source)
            table = _table(source, title)
            table["columns"] = dict((_, None) for _ in columns)
            table.update({"count": len(page), "engine": engine, "note": value.get("note"), "text": kind == "text"})
            rows[(source, title)] = {"whole": None, "columns": columns, "rows": [row + [None] * (len(columns) - len(row)) for row in page], "first": 1, "where": None, "selected": None, "complete": True, "cracked": False}

    for job in jobs:
        if getattr(job, "dismissed", False):
            continue

        entry = None
        target = None
        log = job.log(limit=100000)
        engine = getEngine(job.values)

        if job.kind in SCAN_KINDS:
            model["looks"].append({"engine": engine, "id": job.jobid, "status": job.status})

        if scan is None:
            scan = log

        for item in job.data() if job.kind in SCAN_KINDS or job.kind == "retest" else ():
            if item["type_name"] == "PAGE" and item["value"]:
                (pages if job.kind != "retest" else after.setdefault(job.jobid, {}))[_getPage(item["value"]["url"])] = item["value"]["words"]

        if job.kind == "retest":                                           # Note: has nothing to do with the results of other runs
            found = any(_["type_name"] == "TECHNIQUES" and _["value"] or _["type_name"] == "FINDINGS" and isFlaw(_["value"]) for _ in job.data())
            outcome = getOutcome([job], {"targets": [], "scope": [_ for _ in getScope(job, job.log(limit=100000), []) if _["status"] != "untested"] if multiple else []})
            state = "vulnerable" if found else {"clean": "fixed", "running": "running", "stopped": "stopped"}.get(outcome["state"], "inconclusive")
            reason = next((_["message"] for _ in getScope(job, job.log(limit=100000), []) if _["message"]), None) if multiple else None
            reason = (reason or outcome["reason"]) if state == "inconclusive" else None
            if state == "fixed" and any(_getSimilarity(pages[_], words) < MIN_PAGE_SIMILARITY for _, words in after.get(job.jobid, {}).items() if _ in pages):
                state, reason = "inconclusive", "The page looks different than when the flaw was found (e.g. it is under maintenance, or it asks for a login), so nothing can be said. Check it in your browser first."
            elif state == "vulnerable" and engine == "jwt" and all(_["value"].get("kind") == "weak-hmac-secret" for _ in job.data() if _["type_name"] == "FINDINGS" and isFlaw(_["value"])):
                state, reason = "inconclusive", "The used token was made with the old secret, so it says nothing about the new one. Log in again, and scan it with the new token."
            retests.setdefault(job.values.get("outputDir"), []).append({"state": state, "reason": reason, "time": int(job.ended or 0), "still": [_["value"].get("url") if _["type_name"] == "TARGET" else (_["value"].get("target") or {}).get("url") for _ in job.data() if _["type_name"] == "TARGET" or _["type_name"] == "FINDINGS" and isFlaw(_["value"])] if multiple else []})
            continue

        if job.kind in ("sql", "os", "file"):
            entry = {"id": job.jobid, "kind": job.kind, "input": job.label, "status": job.status, "output": None, "rows": None, "message": None, "warnings": 0}
            model["history"].append(entry)

        elif job.kind == "search":
            model["found"] = {"value": job.values.get("col"), "status": job.status, "items": []}

        for item in job.data():
            name, value = item["type_name"], item["value"]

            if not item["status"]:                                         # Note: partial value
                continue

            if name == "TARGET" and isinstance(value, dict):
                url = "%s%s" % (value.get("url") or "", "?%s" % value["query"] if value.get("query") and engine != "graphql" else "")
                target = _target(job, url, value.get("data"))
            elif name == "TECHNIQUES" and isinstance(value, list):
                if target is None:
                    target = _target(job, job.values.get("url") or job.values.get("direct") or "", job.values.get("data"))
                target["injections"] = value + [_ for _ in target["injections"] if _.get("engine")]
                target["options"] = job.values
                for injection in value:
                    injection["parameter"] = _parameterName(injection.get("place"), injection.get("parameter"))
                    for technique in injection.get("data") or []:
                        if isinstance(technique, dict) and technique.get("payload"):
                            technique["payload"] = technique["payload"].replace(SLEEP_TIME_MARKER, str(job.values.get("timeSec") or defaults.timeSec))
            elif name == "FINDINGS" and isinstance(value, dict):
                _finding(job, value)
            elif name == "RECORDS" and isinstance(value, dict):
                _record(job, entry, value)
            elif name == "FILE_READ" and engine != SQL:                    # Note: content is already a part of the records
                continue
            elif name in ("BANNER", "CURRENT_USER", "CURRENT_DB", "HOSTNAME", "IS_DBA", "DBMS_FINGERPRINT"):
                if value not in (None, "", []):
                    value = _unescape(value)
                    model["info"][name] = value
                    if target is not None:
                        target["info"][name] = value
            elif name == "DBS" and isinstance(value, list):
                model["dbs"] = sorted(set(model["dbs"]) | set(_ for _ in value if _), key=lambda _: _.lower())
            elif name in ("TABLES", "COMMON_TABLES") and isinstance(value, dict):
                for db, tables in value.items():
                    model["tables"].setdefault(_dbName(db), {})
                    _listed(db)
                    for _ in tables or []:
                        _table(db, _[0] if isinstance(_, list) else _)
            elif name == "COLUMNS" and job.kind == "search" and isinstance(value, dict):
                for column, dbs in sorted(value.items()):
                    for db, tables in sorted(dbs.items()):
                        for table in sorted(set(tables)):
                            _table(db, table)
                            model["found"]["items"].append({"db": _dbName(db), "table": table, "column": column})
            elif name in ("COLUMNS", "SCHEMA", "COMMON_COLUMNS") and isinstance(value, dict):
                if name == "SCHEMA":
                    for db in value:
                        _listed(db)
                _merge(value)
            elif name == "COUNT" and isinstance(value, dict):
                for db, counts in value.items():
                    for count, tables in counts.items():
                        for _ in tables:
                            _table(db, _)["count"] = int(count) if count.isdigit() else None
            elif name == "DUMP_TABLE" and isinstance(value, dict):
                _mergeRows(rows, job, value, _table(value.get("db"), value.get("table")), passwords)
            elif name == "SQL_QUERY" and job.kind == "statement":
                model["statement"] = _unescape(unArrayizeValue(value))
            elif name == "SQL_ROWS":
                if entry:                                                  # Note: only in case of a single statement
                    entry["rows"] = {"columns": value["columns"], "rows": [[_decode(_) for _ in row] for row in value["rows"]]} if entry["rows"] is None else {}
            elif name in ("SQL_QUERY", "OS_CMD", "FILE_READ") and entry:
                value = _unescape(value) if entry["kind"] == "sql" else value
                entry["output"] = value if entry["output"] is None else ([entry["output"]] if not isinstance(entry["output"], list) else entry["output"]) + (value if isinstance(value, list) else [value])     # Note: e.g. multiple SQL statements
            elif value not in (None, "", [], {}) and name != "PAGE":
                model["lists"][name or "OTHER"] = _unescape(value)

        if job.kind == "proof" or job.values.get("proof"):
            for _ in log:
                match = re.search(PROOF_REGEX, _["message"]) if _["level"] == CONSOLE_LOG_LEVEL else None
                if match:
                    keep = [injection.get("parameter") for target in model["targets"] for injection in target["injections"]]
                    proof = {"text": maskSecrets("# %s\n\n%s" % match.groups(), keep, True), "proven": re.search(r"(?m)^\*\*NOT PROVEN\*\*", match.group(2)) is None}
                    if model["proof"] and model["proof"]["proven"] and not proof["proven"]:     # Note: e.g. expired session
                        model["proof"]["later"] = int(job.ended or time.time())
                    else:
                        model["proof"] = proof

        if engine == SQL and (not model["info"].get("DBMS") or job.kind == "scan"):
            text = "\n".join(_["message"] for _ in log if _["level"] in (CONSOLE_LOG_LEVEL, "INFO"))
            text = "%s\n%s" % (model["info"].pop("DBMS_FINGERPRINT", ""), text)

            for label, regex in FINGERPRINT_REGEXES:
                match = re.search(regex, text)
                if match:
                    model["info"][label] = match.group(1).strip()

        for _ in log:
            match = re.search(BYPASS_REGEX, _["message"])
            if match:
                model["bypass"]["randomAgent"] = True
                if match.group(1):
                    model["bypass"]["tamper"] = match.group(1)

            match = re.search(HINT_REGEX, _["message"])
            if match and not any(hint["engine"] == match.group(2) for hint in model["hints"]):
                model["hints"].append({"engine": match.group(2), "label": FLAWS[match.group(2)]["label"], "name": FLAWS[match.group(2)]["name"], "parameter": _parameterName(None, match.group(1))})

            match = re.search(WAF_REGEX, _["message"])
            if match:
                model["info"]["WAF_NAME"] = match.group(1)

        critical = [_["message"] for _ in log if _["level"] in ("CRITICAL", "ERROR") and not re.search(WAF_REGEX, _["message"])]
        if any("is protected by some kind of WAF" in _ for _ in critical):
            model["info"]["WAF"] = True
            critical = [_ for _ in critical if "is protected by some kind of WAF" not in _]
        if critical and job.status in ("done", "failed"):
            model["warnings"].append({"id": job.jobid, "label": job.label, "message": critical[-1]})

        if entry and job.status in ("done", "failed"):
            warnings = [_["message"] for _ in log if _["level"] == "WARNING" and not re.search(r"\Areflective value|\Aturning off pre-connect", _["message"])]
            entry["warnings"] = len(warnings)
            entry["message"] = critical[-1] if critical else next((_ for _ in warnings if re.search(r"query provided is (not )?valid", _)), warnings[-1] if warnings and not entry["output"] else None)

        if job.kind == "search":
            model["found"]["message"] = critical[-1] if critical and job.status in ("done", "failed") else None
        elif job.kind == "rows" and job.values.get("tbl"):                 # Note: otherwise rows of some previous run would look like the outcome of this one
            failed = job.status in ("done", "failed") and not any(_["type_name"] == "DUMP_TABLE" and _["status"] for _ in job.data())
            previous = rows.get((_dbName(job.values.get("db")), job.values["tbl"]))

            if failed and job.status == "done" and not job.stopped and not critical and previous and previous["where"] == job.values.get("dumpWhere") and job.values.get("limitStart") == previous["first"] + len(previous["rows"]) and not any(re.search(r"unable to (connect|retrieve the number)|connection (timed out|reset|dropped)", _["message"]) for _ in log):
                previous["complete"] = True                                # Note: previous page was the last one
                failed = False

            _table(job.values.get("db"), job.values["tbl"])["message"] = (critical[-1] if critical else "unable to retrieve the rows%s. See the log for details" % (" where %s" % job.values["dumpWhere"] if job.values.get("dumpWhere") else "")) if failed else None

    if re.search(r"(?i)\bsqlite\b", model["info"].get("DBMS") or ""):     # Note: there are no users, hence it says nothing about the privileges
        model["info"].pop("IS_DBA", None)
        model["info"]["NO_USERS"] = True
    elif model["info"].get("WAF") and model["info"].get("IS_DBA") is False and not any(_.values.get("tamper") for _ in jobs):
        model["info"]["IS_DBA"] = None                                     # Note: blocked request looks the same as a negative answer

    if retests:                                                            # Note: there is a run for each of the found kinds
        rounds = [next(_ for state in ("running", "vulnerable", "inconclusive", "stopped", "fixed") for _ in round_ if _["state"] == state) for round_ in retests.values()]
        last = list(retests.values())[-1]
        model["retest"] = rounds[-1]
        model["retests"] = [dict((_, round_[_]) for _ in ("state", "time", "reason")) for round_ in rounds]
        still = set(_getPage(url) for _ in last for url in _["still"])
        model["retest"]["still"] = [maskSecrets(_["url"]) for _ in model["targets"] if _["injections"] and _getPage(_["url"]) in still]

    model["hints"] = [_ for _ in model["hints"] if not any(look["engine"] == _["engine"] for look in model["looks"])]
    model["sql"] = bool(jobs and jobs[0].values.get("direct")) or any(not _.get("engine") for target in model["targets"] for _ in target["injections"])

    product = next((_ for _ in DBMS_DICT if re.search(r"(?i)\A%s\b" % re.escape(_), model["info"].get("DBMS") or "")), None)
    model["can"] = dict((name, name in model["abilities"] or model["sql"] and (product is None or product in dbmses)) for name, dbmses in (("file", FILE_DBMSES), ("os", COMMAND_DBMSES), ("passwords", HASH_DBMSES)))
    model["can"]["search"] = product not in UNSEARCHABLE_DBMSES

    if jobs and any(jobs[0].values.get(_) for _ in MULTI_TARGET_DESTS):
        model["scope"] = getScope(jobs[0], scan, model["targets"])
        model["total"] = next((int(_.group(1)) for _ in (re.search(SCOPE_REGEX, item["message"]) for item in reversed(scan)) if _ and _.group(1) != '?'), None)

    if jobs:
        model["url"] = maskSecrets(jobs[0].values["url"]) if jobs[0].values.get("url") else None
        model["outcome"] = getOutcome([_ for _ in jobs if _.kind in SCAN_KINDS] or jobs[:1], model)

    settings = {}
    for target in model["targets"]:
        names = [_.get("parameter") for _ in target["injections"]]
        target["shown"] = {"url": maskSecrets(target["url"], names), "data": maskSecrets(target["data"], names) if target["data"] else None}
        values = target.pop("options", {})
        settings[target["url"]] = values
        for injection in target["injections"]:
            for technique in injection.get("data") or []:
                if isinstance(technique, dict) and technique.get("payload"):
                    technique["request"] = describeRequest(*_getRequest(target, injection, technique["payload"], dict(values, **model["bypass"])))

        if target["injections"]:
            target["admin"] = bool(target["info"].get("IS_DBA")) and re.search(r"(?i)\bsqlite\b", target["info"].get("DBMS_FINGERPRINT") or "") is None
            single = len(model["targets"]) == 1
            others = [_ for _ in target["injections"] if _.get("engine")]
            techniques = set(_.get("technique") for injection in target["injections"] if not injection.get("engine") for _ in injection.get("data") or [] if isinstance(_, dict))
            info = model["info"] if single else target["info"]
            change = None

            if "stacked queries" in techniques:
                change = "Stacked queries work, so any statement can be run (e.g. UPDATE or DELETE)"
            elif single and "os" not in model["abilities"] and any(_["kind"] == "os" and _["output"] for _ in model["history"]):
                change = "A command was run on the database server"
            elif (info.get("IS_DBA") if single else target["admin"]) and re.search(ADMIN_WRITE_REGEX, info.get("DBMS") or info.get("DBMS_FINGERPRINT") or ""):
                change = "The database account is an administrator, who can change data and files even from inside of a query"

            severities = [getSeverity(change, login, values)] if len(others) != len(target["injections"]) else []
            target["impact"] = []

            if others:
                kind, change, target["impact"] = getFlawImpact(others, model["abilities"])
                engines = sorted(set(_["engine"] for _ in others))
                severities.append(getSeverity(change, login, values, kind, ". ".join(FLAWS[_]["reads"] for _ in engines)))

            target["severity"] = max(severities, key=lambda _: float(_["score"]))

    vulnerable = [_ for _ in model["targets"] if _["injections"]]
    if vulnerable:
        model["severity"] = max((_["severity"] for _ in vulnerable), key=lambda _: float(_["score"]))
        extra = None
        if len(model["targets"]) == 1:
            extra = "sqlite" if model["info"].get("NO_USERS") else {True: "admin", False: "limited"}.get(model["info"].get("IS_DBA"))
        impacts = [FLAWS[SQL][_] for _ in ("impact", extra) if _] if any(not _.get("engine") for target in vulnerable for _ in target["injections"]) else []
        for target in vulnerable:
            impacts.extend(_ for _ in target.pop("impact") if _ not in impacts)
        model["impact"] = " ".join(impacts)

        found = [_ for target in vulnerable for _ in target["injections"]]
        engines = [_ for _ in (SQL,) + NONSQL_TECHNIQUES if any((injection.get("engine") or SQL) == _ for injection in found)]
        model["advisory"] = mergeAdvisory(engines)
        names = [_ for _ in OrderedDict((_.get("name") or FLAWS[SQL]["name"], None) for _ in found)]
        if len(names) < 3:
            model["advisory"]["name"] = " and ".join(names)
        model["heading"] = describeFlaw(model)

        if len(engines) == 1 and engines[0] != SQL:
            backends = [_ for _ in OrderedDict((_["backend"], None) for _ in found) if _]
            if engines[0] != "graphql" and backends and len(model["targets"]) == 1:
                model["info"]["BACKEND"] = ", ".join(backends)
            model["behind"] = {"label": FLAWS[engines[0]]["back"], "name": ", ".join(backends) or FLAWS[engines[0]].get("does") or FLAWS[engines[0]]["label"], "reach": _getReach(model)}

    technology = model["info"].get("TECHNOLOGY") if len(set(_urllib.parse.urlsplit(_["url"]).netloc for _ in model["targets"])) == 1 else None

    if len(model["targets"]) > 1:                                          # Note: otherwise details of different targets would be mixed up
        model["info"], model["dbs"] = {}, []
    elif jobs and not any(jobs[0].values.get(_) for _ in MULTI_TARGET_DESTS):
        # Note: target is reported only in case of a finding
        target = model["targets"][0] if model["targets"] else {"url": jobs[0].values.get("url"), "data": jobs[0].values.get("data"), "injections": []}
        for job in [_ for _ in jobs if _.kind in SCAN_KINDS] or jobs[:1]:
            if job.status != "queued":
                _mergeAudit(model["audit"], getEngine(job.values), getAudit(job.log(limit=100000), target, getEngine(job.values), job.status, job.values))
        if model["outcome"]["state"] == "inconclusive":                    # Note: otherwise it would contradict the outcome
            for entry in model["audit"]:
                entry["status"] = "inconclusive" if entry["status"] == "clean" else entry["status"]
                for check in entry["checks"]:
                    check["status"] = "inconclusive" if check["status"] == "clean" else check["status"]

    for (db, name), result in rows.items():
        _table(db, name).update({"loaded": len(result["rows"]), "next": None if result["complete"] else result["first"] + len(result["rows"]), "first": result["first"], "cracked": result["cracked"], "passwords": len(set(_ for row in result["rows"] for _ in row) & set(passwords.get((db, name), {}).values())), "selected": result["selected"], "where": result["where"], "whole": len(result["whole"]["rows"]) if result["whole"] else 0})

    if vulnerable and not jobs[0].values.get("direct"):
        try:
            if len(model["targets"]) == 1:
                model["remedy"] = _getRemedies(model, vulnerable[0], settings[vulnerable[0]["url"]], rows, language)
            else:
                parts = []
                for target in vulnerable:
                    dbms = target["info"].get("DBMS_FINGERPRINT")
                    info = dict(target["info"], DBMS=dbms, TECHNOLOGY=technology, NO_USERS=re.search(r"(?i)\bsqlite\b", dbms or "") is not None)
                    if info["NO_USERS"]:
                        info.pop("IS_DBA", None)
                    parts.append(_getRemedies(dict(model, info=info, tables={}, sources={}, statement=None), target, settings[target["url"]], {}, language))
                    for flaw in parts[-1]["flaws"]:
                        flaw["url"] = target["shown"]["url"]
                model["remedy"] = _joinRemedies(parts)
        except Exception as ex:                                            # Note: made out of the untrusted data, while everything else must stay available
            logger.debug("unable to make the advice ('%s')" % getSafeExString(ex))

    if model["retest"]:
        model["retest"]["untested"] = [_["name"] for _ in model.get("audit") or [] if _["status"] == "untested" and _["place"] not in (PLACE.COOKIE, PLACE.CUSTOM_HEADER)]

    for id_ in files:                                                      # Note: name of a table can't be None
        rows[(None, id_)] = files[id_]

    return model, rows

def _parameterName(place, name):
    """
    Returns name of the parameter without the internal mark of the custom injection point

    >>> _parameterName("(custom) HEADER", "User-Agent #1*")
    'User-Agent'
    >>> _parameterName("URI", "#1*")
    'URL path'
    """

    if re.search(r"#\d+\*\Z", name or ""):
        return re.sub(r"\s*#\d+\*\Z", "", name) or {"URI": "URL path"}.get(place, "marked value")

    return name

def maskSecrets(text, keep=(), document=False):
    """
    Hides values of passwords, tokens, etc. (except for the parameters to keep). In case of a (Markdown) document
    headers inside of the quoted HTTP requests are processed too

    >>> maskSecrets("/?id=1&token=abc", ["id"]) == "/?id=1&token=%s" % MASK
    True
    >>> maskSecrets('{"password": "a", "name": "b"}') == '{"password": "%s", "name": "b"}' % MASK
    True
    >>> maskSecrets('{"pin": 1234, "id": 1}') == '{"pin": %s, "id": 1}' % MASK
    True
    >>> maskSecrets("http://user:pass@www.target.com/?mail=a@b.com") == "http://%s@www.target.com/?mail=a@b.com" % MASK
    True
    """

    text = getUnicode(text)
    keep = set(getUnicode(_).split(" ")[-1] for _ in keep if _)             # Note: e.g. 'JSON name'

    def _(match):
        name = match.group("name")
        return match.group(0) if name in keep or not re.search(SECRET_REGEX, name) else match.group("head") + MASK + match.group("tail")

    if document:
        def _header(match):
            return _maskHeader(match.group(1), match.group(2), keep)

        text = re.sub(r"(?s)(?<=```http\n).+?(?=\n```)", lambda block: re.sub(r"(?m)^([\w-]+): (.+)$", lambda match: "%s: %s" % (match.group(1), _header(match)), block.group(0)), text)

    text = re.sub(r"(?<=://)[^/?#@\s`]+(?=@)", MASK, text)
    text = re.sub(r"\beyJ[\w-]{5,}\.[\w-]+\.[\w-]*", MASK, text)           # Note: JSON Web Token
    text = re.sub(r"(?P<head>(?:(?<=[?&;\s`])|\A)(?P<name>[\w.\[\]-]+)=)[^&;\r\n`]+?(?P<tail>)(?= HTTP/\d|[&;\r\n`]|\Z)", _, text)
    text = re.sub(r"(?P<head>\"(?P<name>[^\"\\]+)\"\s*:\s*\")(?:[^\"\\]|\\.)+(?P<tail>\")", _, text)
    text = re.sub(r"(?P<head>\"(?P<name>[^\"\\]+)\"\s*:\s*)-?\d[\d.eE+-]*(?P<tail>)", _, text)
    text = re.sub(r"(?P<head><(?P<name>[\w:.-]+)(?: [^<>]*)?>)[^<>]+(?P<tail></(?P=name)>)", _, text)

    return re.sub(r"(?P<head>\bname=\"(?P<name>[^\"]+)\"\r?\n(?:[\w-]+: .*\r?\n)*\r?\n)(?!--)[^\r\n]+(?P<tail>)", _, text)

def _maskHeader(name, value, keep=()):
    if name.lower() == HTTP_HEADER.COOKIE.lower():
        return re.sub(r"([^=;\s]+)=([^;]*)", lambda _: _.group(0) if _.group(1) in keep else "%s=%s" % (_.group(1), MASK), value)
    elif name not in keep and re.search(SECRET_REGEX, name):
        return MASK
    return maskSecrets(value, keep)

def describeRequest(target, injection, payload, options):
    """
    Returns HTTP request carrying the given payload: lines consisting of the (kind, text) pairs, to be shown (i.e. readable
    and without secrets), along with the cURL command for sending it (None if it can't be repeated that way)

    >>> target = {"url": "http://www.target.com/?id=1&token=a", "data": None}
    >>> result = describeRequest(target, {"place": "GET", "parameter": "id"}, "id=1 AND 1=1&token=b", {})
    >>> [text for kind, text in result["lines"][0] if kind == "mark"] == [" AND 1=1"]
    True
    >>> result["curl"] == "curl 'http://www.target.com/?id=1%20AND%201=1&token=a'"
    True
    """

    place, name = injection.get("place") or "", injection.get("parameter") or ""
    payload, data = getUnicode(payload), getUnicode(target.get("data") or "")
    form = data and re.search(r"\A\s*[\[{<]|[\r\n]", data) is None

    try:
        parts = _urllib.parse.urlsplit(getUnicode(target["url"]))
    except ValueError:
        return None

    if not parts.netloc:                                                   # Note: e.g. direct connection
        return None

    raw = {"path": parts.path or "/", "query": parts.query, "body": data, "cookie": getUnicode(options.get("cookie") or "")}
    header = None

    if place == "GET":
        part = "query"
    elif place == "URI":
        part = "path"
        raw["path"] += "?%s" % parts.query if parts.query else ""
        raw["query"] = ""
        payload = re.sub(r"\A\w+://[^/?]+", "", payload)
    elif place == "Cookie":
        part = "cookie"
    elif place in ("User-Agent", "Referer", "Host") or place.endswith("HEADER"):
        part = "header"
        header, payload = [_.strip() for _ in payload.split(",", 1)] if place.endswith("HEADER") and "," in payload else (place, payload)
    elif place.endswith("POST") or re.search(r"\A[A-Z]+\Z", place):
        part = "body"
    else:
        return None

    headers = [[_.strip() for _ in line.split(":", 1)] for line in re.split(r"\\n|\r?\n", getUnicode(options.get("headers") or "")) if ":" in line]
    for dest, title in (("host", "Host"), ("agent", "User-Agent"), ("referer", "Referer")):
        if options.get(dest):
            headers.append([title, getUnicode(options[dest])])

    if header:
        raw["header"] = next((_[1].replace("*", "") for _ in headers if _[0].lower() == header.lower()), "")
        headers = [_ for _ in headers if _[0].lower() != header.lower()]

    def _readable(value):
        return urldecode(value, convall=True) if part in ("query", "path") or part == "body" and form else value

    # Note: payload could be coming from the stored session, while the rest of the request is different this time
    original, before, after = raw[part].replace("*", "") if part in ("path", "body") else raw[part], "", ""
    replaced = False
    separator = {"query": "&", "body": "&" if form else None, "cookie": ";"}.get(part)

    if separator and injection.get("engine") != "orm":                     # Note: there, payload has all of the parameters
        regex = r"(?s)(?:\A|%s\s*)%s=(.*?)(?=%s\s*[^=%s\s]+=|\Z)" % (separator, re.escape(name), separator, separator)
        old, new = re.search(regex, original), re.search(regex, payload)
        if old and new:
            before, original, after = original[:old.start(1)], old.group(1), original[old.end(1):]
            payload = new.group(1)
            replaced = True
        elif old and re.search(r"(?s)\A%s\[[^=]*\]=" % re.escape(name), payload):     # Note: changed name of the parameter (e.g. 'id[$ne]=1')
            start = old.start(1) - len(name) - 1
            before, original, after = original[:start], original[start:old.end(1)], original[old.end(1):]
            replaced = True

    original = _readable(original)
    prologue = re.search(r"(?s)\A(<!DOCTYPE.+?\]>\s*)?", payload).group(0)  # Note: put in front of the document that is otherwise the same
    document, payload = payload, payload[len(prologue):]
    limit = min(len(original), len(payload))
    head = next((i for i in xrange(limit) if original[i] != payload[i]), limit)
    tail = next((i for i in xrange(limit - head) if original[-1 - i] != payload[-1 - i]), limit - head)
    segments = (payload[:head], payload[head:len(payload) - tail], payload[len(payload) - tail:])
    payload = document

    # Request to be shown

    def _masked(value):
        return _maskHeader(header or HTTP_HEADER.COOKIE, value, (name, header)) if part in ("cookie", "header") else maskSecrets(value, (name,))

    def _marked():
        return [_ for _ in (("mark", prologue), ("", _readable(_masked(before)) + _masked(segments[0])), ("mark", segments[1]), ("", _masked(segments[2]) + _readable(_masked(after)))) if _[1]]

    if options.get("method"):
        method = getUnicode(options["method"]).upper()
    else:
        method = HTTPMETHOD.POST if data else HTTPMETHOD.GET

    contentType = None if not data or any(_[0].lower() == "content-type" for _ in headers) else ("application/json" if re.search(r"\A\s*[\[{]", data) else ("application/xml" if re.search(r"\A\s*<", data) else "application/x-www-form-urlencoded"))
    credentials, authType = getUnicode(options.get("authCred") or ""), getUnicode(options.get("authType") or "Basic")

    line = [("verb", method), ("", " ")]
    line.extend(_marked() if part == "path" else [("", raw["path"])])
    if part == "query":
        line.extend([("", "?")] + _marked())
    elif raw["query"]:
        line.append(("", "?%s" % maskSecrets(raw["query"])))
    lines = [line + [("header", " HTTP/1.1")]]

    if not any(_[0].lower() == "host" for _ in headers) and (header or "").lower() != "host":
        lines.append([("header", "Host: "), ("", parts.netloc.split("@")[-1])])
    for title, value in headers:
        lines.append([("header", "%s: " % title), ("", _maskHeader(title, value))])
    if header:
        lines.append([("header", "%s: " % header)] + _marked())
    if options.get("randomAgent") and (header or "").lower() != "user-agent" and not options.get("agent"):
        lines.append([("header", "User-Agent: "), ("", "(of a random browser)")])
    if part == "cookie" or raw["cookie"]:
        lines.append([("header", "Cookie: ")] + (_marked() if part == "cookie" else [("", _maskHeader(HTTP_HEADER.COOKIE, raw["cookie"]))]))
    if credentials:
        lines.append([("header", "Authorization: "), ("", "%s %s" % (authType, MASK))])
    if contentType:
        lines.append([("header", "Content-Type: "), ("", contentType)])
    if data:
        lines.extend([[("", "")], _marked() if part == "body" else [("", maskSecrets(data))]])

    changed = [flag for dest, flag in REQUEST_CHANGING_OPTIONS if options.get(dest)]
    if changed:
        value = " %s" % getUnicode(options["tamper"]) if changed[0] == "--tamper" else ""
        return {"lines": lines, "curl": None, "note": "Shown as it was before being changed by %s%s" % (", ".join(changed), value)}

    # The same thing, but ready to be run

    def _quote(value):
        return "'%s'" % value.replace("'", "'\\''")

    def _encode(value, extra=""):
        return getUnicode(_urllib.parse.quote(getBytes(value), safe="/,?:@=$-_.!~*()%s" % extra))

    if part == "cookie":
        sent = before + segments[0] + _encode(segments[1]) + segments[2] + after
    elif part in ("query", "path") or part == "body" and form:
        extra = "" if replaced else "&"                                    # Note: otherwise it is a whole (i.e. having other parameters too)
        sent = before + _encode(segments[0], extra) + _encode(segments[1]) + _encode(segments[2], extra) + after
    else:
        sent = before + "".join(segments) + after

    values = dict(raw)
    values[part] = sent
    address = "%s://%s%s%s" % (parts.scheme, parts.netloc, values["path"], "?%s" % values["query"] if values["query"] else "")
    command = ["curl"]

    if re.search(r"[\[\]{}]", address):
        command.append("-g")
    command.append(_quote(address))
    if method != (HTTPMETHOD.POST if data else HTTPMETHOD.GET):
        command.append("-X %s" % _quote(method))
    for title, value in headers + ([[header, sent]] if header else []):
        command.append("-H %s" % _quote("%s: %s" % (title, value)))
    if options.get("randomAgent") and (header or "").lower() != "user-agent" and not options.get("agent"):
        command.append("-A 'Mozilla/5.0'")
    if values["cookie"]:
        command.append("-b %s" % _quote(values["cookie"]))
    if credentials and authType.lower() == "bearer":
        command.append("-H %s" % _quote("Authorization: Bearer %s" % credentials))
    elif credentials:
        command.append("%s-u %s" % ({"digest": "--digest ", "ntlm": "--ntlm "}.get(authType.lower(), ""), _quote(credentials)))
    if contentType and not form:
        command.append("-H %s" % _quote("Content-Type: %s" % contentType))
    if data:
        command.append("--data-raw %s" % _quote(values["body"]))

    return {"lines": lines, "curl": " ".join(command), "note": None}

def _getDoubt(log, url, method=None):
    """
    Returns reason because of which a negative result doesn't mean much (None if there isn't any)
    """

    def _path(value):                                                      # Note: location comes from the target, hence it doesn't have to be a valid URL
        return re.sub(r"\A(\w+:)?//[^/?#]*|[?#].*", "", value or "").rstrip("/")

    log = list(log)

    start = next((i for i, message in enumerate(log) if message.startswith("testing if the target URL content is stable")), len(log))
    match = next((_ for _ in (re.search(r"\Agot a \d+ redirect to '([^']+)'", message) for message in log[start:]) if _ and _path(_.group(1)) != _path(url)), None)
    changed = any(message.startswith("the target page is not the same any more") for message in log)

    if changed and match:
        return {"kind": "redirect", "message": "In the middle of the scan the target started to redirect to '%s', so the session has probably expired. Scan again with fresh cookies." % maskSecrets(match.group(1))}
    elif changed:
        return {"kind": "changed", "message": "The page is not the same as it was at the beginning of the scan. Either the session expired in the meantime, or the target started to block the requests. Check it in your browser, and scan again (with fresh cookies)."}

    token = next((_.group(1) for _ in (re.search(r"parameter '([^']+)' appears to hold an anti-CSRF token", message) for message in log) if _), None)
    if token:
        return {"kind": "token", "token": token, "message": "Parameter '%s' looks like a token that works only once, so the target probably refused all of the requests after the first one. sqlmap can take a fresh one before each of the requests." % token}

    for message in log:
        match = re.search(r"\Agot a (\d+) redirect to '([^']+)'", message)
        if match and _path(match.group(2)) != _path(url) and (method in (None, HTTPMETHOD.GET) or re.search(r"(?i)log-?(in|on)|sign-?in|auth|sso", match.group(2))):
            return {"kind": "redirect", "message": "Every request ended up at '%s', so what was tested is probably not the page you had in mind. If it needs a login, add the cookies of a logged in user." % maskSecrets(match.group(2))}

        match = re.search(r"\Athe web server responded with an HTTP error code \((\d+)\)", message)
        if match:
            return {"kind": "error", "message": "The target responded with an HTTP error %s to a perfectly normal request. Such a page says little about its parameters, so check that it works in your browser first." % match.group(1)}

        if re.search(LOGIN_PAGE_REGEX, message):
            return {"kind": "login", "message": "The page asks for a login, so probably only the login page was tested. Add the (valid) cookies of a logged in user."}

        if message == "false positive or unexploitable injection point detected" or re.search(r"\Aheuristic \(basic\) test shows that .+ might be SQL injectable", message):
            return {"kind": "unconfirmed", "message": "One of the parameters looked injectable, but that could not be confirmed. Something could be blocking the requests (e.g. a WAF). Try a deeper scan or disguised payloads, or check it by hand."}

        match = re.search(r"\b(40[36]|429|503) \([^)]*\) - (\d+) times", message) if message.startswith("HTTP error codes detected") else None
        if match and int(match.group(2)) >= MIN_BLOCKED_REQUESTS:
            return {"kind": "waf", "message": "%s requests were refused (HTTP error %s), so something in front of the application (e.g. a filter or a WAF) could be hiding the flaw." % (match.group(2), match.group(1))}

    # Note: question is there for the identified ones too, but only if an obvious attack was really refused
    if any(re.search(r"detected that the target is protected by some kind of WAF|\Aare you sure that you want to continue with further target testing", _) for _ in log):
        return {"kind": "waf", "message": "An obvious attack was refused, so some kind of WAF/IPS could be hiding the flaw. Try again with the payloads disguised."}

    return None

def getScope(job, log, targets):
    """
    Returns outcome of the scan for each of the targets
    """

    retVal, messages = [], []
    pending = None

    def _finish():
        if retVal and not retVal[-1]["message"] and retVal[-1]["status"] == "clean":
            doubt = _getDoubt(messages, retVal[-1]["url"], retVal[-1]["method"])
            if doubt:
                retVal[-1].update({"status": "inconclusive", "message": doubt["message"]})

    for item in log:
        message = item["message"]
        match = re.search(SCOPE_REGEX, message)
        skipped = re.search(r"\Askipping '(.+)'\Z", message)
        if match or skipped:
            _finish()
            messages = []
            pending = {"url": match.group(3) if match else skipped.group(1), "method": match.group(2) if match else None, "status": "incomplete" if match else "skipped", "message": None, "index": None}
            retVal.append(pending)
        elif pending:
            messages.append(message)
            if re.search(r"\Aall tested parameters do not appear|\Ano parameter appears to be injectable via|\Ano JWT weaknesses|\Ano injectable arguments|the XML (?:body does not appear|parser is reachable but appears hardened)", message):
                pending["status"] = "clean"
            elif re.search(r"\A(.+ is vulnerable\. Do you want|sqlmap resumed the following injection)", message):
                pending["status"] = "injectable"
            elif pending["status"] == "incomplete" and item["level"] in ("ERROR", "CRITICAL") and re.search(r", skipping to the next (target|URL|form)|%s" % UNTESTABLE_REGEX, message):
                pending.update({"status": "failed", "message": re.sub(r", skipping to the next.*", "", message)})

    _finish()

    normalize = lambda url: re.sub(r"\A(http://[^/?]+):80(?=[/?]|\Z)|\A(https://[^/?]+):443(?=[/?]|\Z)", lambda _: _.group(1) or _.group(2), url or "")

    for i, target in enumerate(targets):
        entry = next((_ for _ in retVal if _["index"] is None and normalize(_["url"]) == normalize(target["url"])), None)
        if entry and target["injections"]:
            entry.update({"status": "injectable", "message": None, "index": i})

    if job.values.get("bulkFile") and job.status in ("stopped", "failed", "done"):
        try:
            with openFile(job.values["bulkFile"], "r") as f:
                for line in getUnicode(f.read()).splitlines():
                    if line.strip() and not any(normalize(_["url"]) == normalize(line.strip()) for _ in retVal):
                        retVal.append({"url": line.strip(), "method": None, "status": "untested", "message": None if re.search(r"[?*]", line) else "There are no parameters in this URL.", "index": None})
        except (IOError, OSError, SqlmapBaseException):                    # Note: openFile() raises its own exception
            pass

    for entry in retVal:
        entry["url"] = maskSecrets(entry["url"])

    return retVal

def getOutcome(jobs, model):
    """
    Returns the way how the scan ended, along with the explanation (if there is any). In case of multiple runs (i.e. one for each kind
    of the flaw), those that had nothing to test (e.g. there is no XML body) don't change the outcome of the others
    """

    outcomes = [_getOutcome(job, job.log(limit=100000), model) for job in jobs]

    for state in ("vulnerable", "running", "stopped", "inconclusive", "clean", "connected", "failed"):
        retVal = next((_ for _ in outcomes if _["state"] == state), None)
        if retVal:
            return retVal

def _getOutcome(job, log, model):
    engine = getEngine(job.values)
    critical = [_["message"] for _ in log if _["level"] == "CRITICAL" and not re.search(r"\Aall tested parameters|is protected by some kind of WAF|is going to retry the request|%s" % WAF_REGEX, _["message"])]
    if engine != SQL:
        critical.extend(_["message"] for _ in log if re.search(UNTESTABLE_REGEX, _["message"]))
    scope = set(_["status"] for _ in model["scope"])
    reason = kind = doubt = None

    if any(_["injections"] for _ in model["targets"]):
        state = "vulnerable"
    elif job.status in ("queued", "running", "stopping"):
        state = "running"
    elif job.status == "stopped":
        state = "stopped"
    elif job.values.get("direct"):
        state = "failed" if job.status == "failed" or critical else "connected"
    elif scope:
        state = "clean" if scope <= set(("clean", "skipped")) else ("failed" if scope == set(("failed",)) else "inconclusive")
        reason = "Some of the targets could not be properly tested. See the reasons below." if state == "inconclusive" else None
    elif job.status == "failed" or critical:
        state = "failed"
    else:
        doubt = _getDoubt([_["message"] for _ in log], job.values.get("url") or (model["targets"][0]["url"] if model["targets"] else ""), job.values.get("method") or (HTTPMETHOD.POST if job.values.get("data") else HTTPMETHOD.GET))
        state = "inconclusive" if doubt else "clean"
        reason, kind = (doubt["message"], doubt["kind"]) if doubt else (None, None)

    if state == "failed" and not reason:
        retried = [re.sub(r"\. sqlmap is going to retry the request.*", "", _["message"]) for _ in log if "is going to retry the request" in _["message"]]
        reason = (critical or retried or ["The scan ended unexpectedly. See the log for details."])[-1]
        if any(re.search(r"detected that the target is protected by some kind of WAF|%s" % WAF_REGEX, _["message"]) for _ in log) and re.search(r"(?i)connect|timed out|timeout", reason) and "refused" not in reason:
            reason, kind = "The target is protected by a WAF/IPS, which drops the connections. Scanning again the same way is going to end the same.", "waf"

    if state in ("failed", "stopped"):
        hits = OrderedDict((_.group(1), _.group(2)) for _ in (re.search(r"parameter '([^']+)' (?:appears to be|is) '(.+)' injectable", item["message"]) for item in log) if _)
        if hits:
            reason = "%sBefore that, parameter%s %s looked injectable (%s), so finish the scan to have it confirmed." % ("%s. " % reason.rstrip(".") if reason else "", "" if len(hits) == 1 else "s", ", ".join("'%s'" % _ for _ in hits), ", ".join(OrderedDict.fromkeys(hits.values())))

    return {"state": state, "reason": reason[0].upper() + reason[1:] if reason else reason, "kind": kind, "token": doubt.get("token") if doubt else None}

def getFacts(model):
    """
    Returns known facts about the target as (label, value) pairs

    >>> getFacts({"info": {"IS_DBA": None, "BANNER": "8.0"}})
    [('Version', '8.0'), ('Administrator', 'unknown (the check was blocked)')]
    """

    return [(label, {True: "yes", False: "no", None: "unknown (the check was blocked)"}[model["info"][name]] if name in ("IS_DBA", "WAF") else model["info"][name]) for label, name in FACTS if name in model["info"] and not (name == "WAF" and model["info"].get("WAF_NAME"))]

def _mergeAudit(audit, engine, entries):
    """
    Adds outcome of a single run, as the same parameter can be tested for different kinds of flaws
    """

    for entry in entries:
        same = next((_ for _ in audit if (_["name"], _["place"]) == (entry["name"], entry["place"])), None)
        if same is None:
            same = dict(entry, checks=[])
            audit.append(same)
        elif entry["status"] == "injectable" or same["status"] == "untested":
            same["status"] = entry["status"]
        same["checks"].append({"engine": engine, "label": FLAWS[engine]["label"], "status": entry["status"]})

def getAudit(log, target, engine=SQL, status=None, options=None):
    """
    Returns outcome of the scan for each of the parameters
    """

    injections = [_ for _ in target["injections"] if (_.get("engine") or SQL) == engine]

    retVal = []

    def _set(place, name, status):
        name = _parameterName(place, name)
        entry = next((_ for _ in retVal if _["name"] == name and _["place"] == place), None)
        if entry is None and status == "injectable":                       # Note: HTTP method is used as a place in case of e.g. PUT
            entry = next((_ for _ in retVal if _["name"] == name and _["status"] == "incomplete"), None)
        if entry is None:
            retVal.append({"place": place, "name": name, "status": status})
        elif status != "skipped":                                          # Note: e.g. skipping previously tested ones
            entry["status"] = status

    for item in log:
        for status, regex in AUDIT_REGEXES:
            match = re.search(regex, item["message"])
            if match:
                _set(match.group(1) or match.group(2), match.group(2), status)
                break

    if engine != SQL:
        failed = any(re.search(UNTESTABLE_REGEX, _["message"]) for _ in log)
        for entry in retVal:
            if entry["status"] == "incomplete" and status not in ("running", "stopping", "stopped"):
                entry["status"] = "failed" if failed or status == "failed" else "clean"
        if engine in ("jwt", "graphql", "xxe"):
            names = {"jwt": ("token", "JSON Web Token"), "xxe": ("(custom) POST", "XML body")}
            for entry in retVal:
                entry["place"], entry["name"] = names.get(engine, ("argument", entry["name"]))
        for injection in injections:
            _set(injection.get("place"), injection.get("parameter"), "injectable")
        return retVal

    if retVal or injections:
        for injection in injections:
            _set(injection.get("place"), injection.get("parameter"), "injectable")

        # Note: by default sqlmap stops at the first injectable one
        for place, name in getParameters(target["url"], target["data"]):
            if not any(_["name"] == name for _ in retVal):
                _set(place, name, "untested")

        if re.search(r"\A\s*\{", target["data"] or ""):
            try:
                content = json.loads(target["data"].replace("*", ""), object_pairs_hook=OrderedDict)
            except ValueError:
                content = {}
            for name in ("JSON %s" % _ for _ in content if not isinstance(content[_], (dict, list))):
                if not any(_["name"] == name for _ in retVal):
                    _set("(custom) POST", name, "untested")

        # Note: tested only at the higher levels (or when asked for)
        for place, separator, value in ((PLACE.COOKIE, "=", re.sub(r";\s*", "\n", getUnicode((options or {}).get("cookie") or ""))), (PLACE.CUSTOM_HEADER, ":", getUnicode((options or {}).get("headers") or ""))):
            for name in (_.split(separator)[0].strip() for _ in re.split(r"\\n|\r?\n", value) if separator in _):
                if name and not (place == PLACE.CUSTOM_HEADER and re.search(COMMON_HEADERS_REGEX, name)) and not any(_["name"].lower() == name.lower() for _ in retVal):
                    _set(place, name, "untested")

    return retVal

def renderMarkdown(text):
    """
    Returns HTML form of a Markdown document made by the switch '--proof' (Note: same subset as in markdown() of gui.js)

    >>> renderMarkdown("### a\\n\\n- **b** `<c>`") == "<h5>a</h5><ul><li><b>b</b> <code>&lt;c&gt;</code></li></ul>"
    True
    """

    def _inline(value):
        parts = re.split(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", value)     # Note: text, ticks, code, text...
        retVal = ""
        for i in xrange(0, len(parts), 3):
            retVal += re.sub(r"\*\*(.+?)\*\*", r"<b>\g<1></b>", getUnicode(htmlEscape(parts[i])))
            if i + 2 < len(parts):
                retVal += "<code>%s</code>" % getUnicode(htmlEscape(parts[i + 2].strip()))
        return retVal

    out = []
    lines = getUnicode(text).split("\n")

    while lines:
        line = lines.pop(0)
        fence = re.search(r"\A(`{3,})\w*\Z", line)
        heading = re.search(r"\A(#{1,4}) (.+)", line)

        if fence:
            block = []
            while lines and lines[0] != fence.group(1):
                block.append(lines.pop(0))
            lines[:1] = []
            out.append("<pre>%s</pre>" % getUnicode(htmlEscape("\n".join(block))))
        elif heading:
            level = len(heading.group(1)) + 2
            out.append("<h%d>%s</h%d>" % (level, _inline(heading.group(2)), level) if level > 3 else "")
        elif line.startswith("- "):
            block = [line]
            while lines and lines[0].startswith("- "):
                block.append(lines.pop(0))
            out.append("<ul>%s</ul>" % "".join("<li>%s</li>" % _inline(_[2:]) for _ in block))
        elif line.startswith("| "):
            block = [line]
            while lines and lines[0].startswith("| "):
                block.append(lines.pop(0))
            rows = [[_.strip().replace("\\|", "|") for _ in re.split(r"(?<!\\)\|", row)[1:-1]] for row in block]
            out.append("<table>%s</table>" % "".join("<tr>%s</tr>" % "".join("<%s>%s</%s>" % (tag, _inline(_), tag) for _ in row) for tag, row in [("th", rows[0])] + [("td", _) for _ in rows[2:]]))
        elif line:
            out.append("<p>%s</p>" % _inline(line))

    return re.sub(r"<td>(PASS|FAIL)</td>", lambda _: '<td class="%s">%s</td>' % ("clean" if _.group(1) == "PASS" else "injectable", _.group(1)), "".join(out)).replace("<b>PROVEN</b>", '<b class="clean">PROVEN</b>').replace("<b>NOT PROVEN</b>", '<b class="injectable">NOT PROVEN</b>')

def _icon(name, size=24):
    return '<svg viewBox="0 0 24 24" width="%d" height="%d" aria-hidden="true"><path d="%s"/></svg>' % (size, size, REPORT_ICONS[name])

def _getUsefulness(technique):
    """
    Returns rank of the technique (the most useful one first)
    """

    order = ("union", "error", "inline", "boolean", "stacked", "time")
    return next((i for i, _ in enumerate(order) if _ in (technique.get("technique") or "").lower()), len(order))

def _getProduct(info):
    """
    Returns name of the DBMS with the exact version if known

    >>> _getProduct({"DBMS": "MySQL >= 5.6", "BANNER": "5.7.44-log"}) == "MySQL 5.7.44"
    True
    >>> _getProduct({"DBMS": "MySQL >= 5.0.0 (MariaDB fork)", "BANNER": "10.5.9-MariaDB"}) == "MySQL 10.5.9 (MariaDB fork)"
    True
    >>> _getProduct({"DBMS": "Microsoft SQL Server 2019", "BANNER": "Microsoft SQL Server 2019 - 15.0.2000.5"}) == "Microsoft SQL Server 2019"
    True
    """

    retVal = info.get("DBMS") or ""
    match = re.search(r"\d+(?:\.\d+)+", getUnicode(info.get("BANNER") or ""))

    if match and re.search(r"[<>]", retVal):
        retVal = re.sub(r"[<>]=? ?[\d.]+(?: and [<>]=? ?[\d.]+)?", match.group(0), retVal, count=1)
    elif match and retVal and not re.search(r"\d", retVal):
        retVal = "%s %s" % (retVal, match.group(0))

    return retVal

def getRepeatable(workspace, retest=False):
    """
    Returns command for repeating the scan, without secrets and with nothing specific for this computer (None if not possible).
    In case of the retest, everything already known about the target is left out
    """

    options = dict((_, workspace.options[_]) for _ in workspace.options if _ not in REPORT_LOCAL_OPTIONS)

    if not options.get("url"):
        return None

    names = (options.get("testParameter") or "").split(",") + [_.get("parameter") for target in workspace.model()["targets"] for _ in target["injections"]]
    for dest in ("url", "data", "referer", "agent", "secondUrl", "safeUrl", "safePost", "csrfUrl", "csrfData"):
        if options.get(dest):
            options[dest] = maskSecrets(options[dest], names)
    if options.get("cookie"):
        options["cookie"] = _maskHeader(HTTP_HEADER.COOKIE, options["cookie"])
    if options.get("headers"):
        options["headers"] = "\n".join("%s: %s" % (name, _maskHeader(name, value)) for name, value in ([_.strip() for _ in line.split(":", 1)] for line in re.split(r"\\n|\r?\n", options["headers"]) if ":" in line))
    if options.get("authCred"):
        options["authCred"] = MASK

    if retest:
        options["flushSession"] = True
    elif workspace.model()["sql"] and (workspace.model()["proof"] or {}).get("proven"):
        options["proof"] = True

    if workspace.model()["bypass"]:                                        # Note: otherwise it would have to be found again
        options.update(workspace.model()["bypass"])

    model = workspace.model()
    engines = [_ for _ in FLAWS if any((injection.get("engine") or SQL) == _ for target in model["targets"] for injection in target["injections"])] or [_["engine"] for _ in model["looks"]] or [SQL]
    base = dict((_, options[_]) for _ in options if _ not in NONSQL_TECHNIQUES)

    return "\n".join(buildCommand(workspace.engine.groups, dict(base, **({_: True} if _ != SQL else {}))) for _ in engines)

def describeFlaw(model):
    """
    Returns short description of what was found in a (single) target

    >>> describeFlaw({"advisory": {"name": "SQL injection"}, "targets": [{"injections": [{"parameter": "id"}, {"parameter": "id"}]}]}) == "SQL injection in parameter id"
    True
    """

    found = [_ for target in model["targets"] for _ in target["injections"]]
    names = [_ for _ in OrderedDict(((_.get("parameter") or _.get("place") or "-"), None) for _ in found)]

    if len(names) > 1 and all(_.get("engine") == "graphql" for _ in found):
        return "%s in %d arguments" % (model["advisory"]["name"], len(names))

    if set(_.get("engine") for _ in found) <= set(("jwt", "xxe")):         # Note: there is no parameter
        return model["advisory"]["name"]

    return "%s in %s %s" % (model["advisory"]["name"], "argument" if all(_.get("engine") == "graphql" for _ in found) else "parameter" if len(names) == 1 else "parameters", ", ".join(names) if len(names) < 6 else "%s and %d more" % (", ".join(names[:4]), len(names) - 4))

RETEST_LABELS = {"fixed": "Not found anymore", "vulnerable": "Still vulnerable", "inconclusive": "Couldn't tell"}

def hideSecret(text):
    """
    Leaves out most of the guessed secret, as whoever has it can make tokens for any user

    >>> hideSecret("HMAC secret recovered ('foobar')") == "HMAC secret recovered ('f%s')" % MASK
    True
    """

    return re.sub(r"((?:secret recovered \(|signed with )')([^'])[^']*(?=')", lambda _: _.group(1) + _.group(2) + MASK, getUnicode(text))

def getTicket(workspace):
    """
    Returns (Markdown) text with everything needed by whoever has to fix it
    """

    model, scan = workspace.model(), workspace.jobs[0]
    if not model["remedy"]:
        raise UIException("nothing to fix")

    _date = lambda _: time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(_))
    out = ["## %s" % describeFlaw(model), "", "- Page: `%s`" % (model["targets"][0]["shown"]["url"] if len(model["targets"]) == 1 else model["url"] or workspace.title), "- Severity: %s %s (`%s`)" % (model["severity"]["rating"], model["severity"]["score"], model["severity"]["vector"]), "- Classification: %s" % ", ".join(model["advisory"]["classification"]), "- Found: %s with sqlmap %s" % (_date(scan.started or time.time()), workspace.version)]
    out.extend("- Checked again: %s, %s" % (_date(_["time"]), RETEST_LABELS[_["state"]].lower()) for _ in model["retests"] if _["state"] in RETEST_LABELS)

    return hideSecret("%s\n\n%s\n\n%s" % ("\n".join(out), model["impact"], renderRemedy(model["remedy"], getRepeatable(workspace, True))))

def _getRecords():
    return dict((scan["id"], entry) for entry in _getRemembered() for scan in entry.get("scans") or [])

def _getHistory(workspace, records):
    """
    Returns what is known about the finding from the other scans of the same target, as (label, value) pairs
    """

    retVal = []
    entry = records.get(workspace.id)
    _date = lambda _: time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(_))

    if entry and entry["vulnerable"] and not workspace.multiple and any(_["injections"] for _ in workspace.model()["targets"]):
        ended = max(_.ended or 0 for _ in workspace.jobs)
        if (entry.get("found") or time.time()) < int(workspace.jobs[0].started or 0) - 60:
            retVal.append(("First found", _date(entry["found"])))
        if (entry.get("fixed") or 0) > ended:
            retVal.append(("Later", "Not found anymore on %s, when checked from scratch" % _date(entry["fixed"])))
        elif (entry.get("missed") or 0) > ended:
            retVal.append(("Later", "Not found anymore by the scan on %s" % _date(entry["missed"])))

    return retVal

def createReport(workspace, records=None):
    """
    Returns (standalone) HTML report
    """

    model = workspace.model()
    info, proof, severity = model["info"], model["proof"], model["severity"]
    scan = workspace.jobs[0]
    found = [_ for _ in model["targets"] if _["injections"]]
    direct, multiple = workspace.options.get("direct"), bool(model["scope"]) or len(model["targets"]) > 1
    proven = bool(found and proof and proof["proven"])
    outcome = model["outcome"] or {"state": "clean", "reason": None}
    version = workspace.version
    started = time.gmtime(scan.started or scan.ended or time.time())
    sections = []
    out = []

    def _add(template, *args):                                             # Note: everything originating from the target is untrusted
        out.append(template % tuple(getUnicode(htmlEscape(hideSecret(_))) for _ in args))

    def _section(title):
        sections.append(title)
        _add("<h2><i>%s</i>%s</h2>", len(sections), title)

    def _table(header, rows, kind=""):
        out.append("<table%s>%s" % (' class="%s"' % kind if kind else "", ("<thead><tr>%s</tr></thead>" % "".join("<th>%s</th>" % _ for _ in header) if any(header) else "")))
        for row in rows:
            _add("<tr>%s</tr>" % ("<td>%s</td>" * len(row)), *row)
        out.append("</table>")

    def _status(status):
        return '<span class="%s">%s</span>' % (status, AUDIT_LABELS[status])

    advisory, flaw = model["advisory"], model["advisory"]["name"]
    others = any(_["engine"] != SQL for _ in model["looks"])
    names = sorted(set((_.get("parameter") or _.get("place") or "-") for target in found for _ in target["injections"]))
    if found:
        heading = "%s in %d of %d targets" % (flaw, len(found), max(len(found), len(model["scope"]) or len(model["targets"]))) if multiple and max(len(model["scope"]), len(model["targets"])) > 1 else describeFlaw(model)
    elif direct and outcome["state"] == "connected":
        heading = "Direct connection to the database"
    elif direct:
        heading = {"failed": "Connection to the database failed", "stopped": "The connection was stopped"}.get(outcome["state"], "Not connected yet")
    else:
        heading = {"failed": "The target could not be tested", "stopped": "The scan was stopped", "running": "The scan is still running", "inconclusive": "Nothing found, but the result is inconclusive"}.get(outcome["state"], "No flaws found" if others else "No SQL injection found")

    if found and not multiple:
        address = found[0]["shown"]["url"]
    else:
        address = maskSecrets(workspace.options["url"]) if workspace.options.get("url") else workspace.title

    # Cover

    _add('<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="generator" content="%s"><title>sqlmap report: %s</title>', VERSION_STRING, workspace.title)
    out.append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><style>%s</style></head><body><div class=\"sheet\">" % REPORT_STYLE)
    out.append('<header class="cover"><div class="brand"><div class="logo">%s</div><div><b>sqlmap</b><span>%s</span></div><div class="link"><a href="%s">%s</a><br><span>version %s</span></div></div>' % (_icon("logo", 36), DESCRIPTION[0].upper() + DESCRIPTION[1:], SITE, SITE.split("//")[-1], version))
    _add('<p class="kind">%s report</p><h1>%s</h1>%s<dl class="meta">' % ("Security test" if others else "SQL injection", "%s", "" if multiple and found else "<code>%s</code>"), *((heading,) if multiple and found else (heading, address)))
    meta = [("Tested on", time.strftime("%Y-%m-%d %H:%M UTC", started))]
    resumed = bool(found) and any(re.search(r"\Aresuming (?:back-end DBMS|injection point)|^sqlmap resumed the following", _["message"]) for _ in scan.log(limit=100000))
    if scan.started and scan.ended and not resumed:                        # Note: otherwise it would say nothing about the time needed
        minutes, seconds = divmod(int(scan.ended - scan.started), 60)
        meta.append(("Duration", "%s%d s" % ("%d min " % minutes if minutes else "", seconds)))
    if info.get("DBMS"):
        meta.append(("Database", _getProduct(info)))
    elif info.get("BACKEND"):
        meta.append(("Back-end", info["BACKEND"]))
    meta.append(("Tested with", "sqlmap %s" % version))
    if model["retest"] and found:
        meta.append(("Retested on %s" % time.strftime("%Y-%m-%d", time.gmtime(model["retest"]["time"])), RETEST_LABELS.get(model["retest"]["state"], "Not finished")))
    for label, value in meta:
        _add("<div><dt>%s</dt><dd>%s</dd></div>", label, value)
    out.append('</dl></header><div class="verdict">')

    if found:
        _add('<div><div class="score %s">%s</div><div><b>%s</b><span>CVSS 3.1 base score</span></div></div>', severity["rating"], severity["score"], severity["rating"])
        if proven:
            _add('<div><div class="score good">%s</div><div><b>Proven by sqlmap</b><span>%%s</span></div></div>' % _icon("proof", 38), "The database executed the injected SQL and returned the expected result")
        elif proof:
            _add('<div><div class="score warn">%s</div><div><b>Found, but not proven</b><span>%%s</span></div></div>' % _icon("alert", 38), "The additional check could not confirm the exploitation")
        else:
            _add('<div><div class="score">%s</div><div><b>Found by sqlmap</b><span>%%s</span></div></div>' % _icon("bug", 38), "Confirmed by %s" % ", ".join(sorted(set(_["technique"] for target in found for injection in target["injections"] for _ in injection.get("data") or [] if isinstance(_, dict) and _.get("technique")))))
    else:
        good = outcome["state"] == "clean" or direct and outcome["state"] == "connected"
        _add('<div><div class="score %%s">%s</div><div><b>%%s</b><span>%%s</span></div></div>' % _icon("proof" if good else "alert", 38), "good" if good else "warn", "Connected" if direct and good else {"clean": "Nothing found by sqlmap", "failed": "Not tested", "stopped": "Not finished", "running": "Not finished", "inconclusive": "Inconclusive"}.get(outcome["state"], outcome["state"]),
             "No web application was tested" if direct and good else "The database could not be used" if direct else "With the settings listed below" if good else "This says nothing about the security of the target")
    out.append("</div><main>")

    # Content

    _section("Summary")
    if found:
        flaw = re.sub(r"\A[A-Z][a-z]+\b", lambda match: match.group(0).lower(), flaw)     # Note: inside of a sentence (e.g. 'server-side template injection')
        _add("<p><b>%s</b></p><p>%s</p>", "sqlmap found %s%s." % (heading if multiple else "%s in %s" % (flaw, ("the XML body" if names[0] == "XML body" else "parameter '%s'" % names[0]) if len(names) == 1 else "parameters %s" % ", ".join("'%s'" % _ for _ in names)), " and proved that it can be exploited" if proven else ""), model["impact"])
        rows = [("Severity", severity["rating"]), ("CVSS 3.1", "%s  %s" % (severity["score"], severity["vector"])), ("CVSS 4.0", "%s  %s" % (severity["score4"], severity["vector4"])), ("Classification", ", ".join(advisory["classification"]))]
        _table(("", ""), rows, "facts")
        _add("<h3>How it was scored%s</h3>", " (the worst target)" if len(found) > 1 else "")
        _table(("Metric", "Value", "Why"), [(_["name"], _["value"], _["why"]) for _ in severity["metrics"]], "metrics")
        _add('<p class="muted">%s Check it with the calculators of FIRST: <a href="https://www.first.org/cvss/calculator/3-1#%s">3.1</a>, <a href="https://www.first.org/cvss/calculator/4-0#%s">4.0</a></p>', severity["note"], severity["vector"], severity["vector4"])
    elif direct and outcome["state"] != "connected":
        _add("<p><b>%s.</b></p><p>%s</p>", heading, outcome["reason"] or "")
    elif direct:
        out.append("<p>sqlmap was connected directly to the database. No web application was tested.</p>")
    else:
        verdict = {"failed": "The target was not tested.", "stopped": "The scan was stopped before it finished, so this says nothing about the target.", "running": "The scan is still running.", "inconclusive": "The result is inconclusive: nothing was found, but the test was not a fair one."}
        _add("<p><b>%s</b></p><p>%s</p>", verdict.get(outcome["state"], "sqlmap found %s with the used settings." % ("none of the flaws that it was looking for" if others else "no SQL injection")), outcome["reason"] or ("That is not a guarantee that there is none." if outcome["state"] == "clean" else ""))

    if model["scope"]:
        _section("Targets")
        out.append('<table class="scope"><thead><tr><th>Target</th><th>Result</th></tr></thead>')
        for _ in model["scope"]:
            _add('<tr><td><code>%%s</code></td><td>%s%%s</td></tr>' % _status(_["status"]), _["url"], ". %s" % _["message"] if _["message"] else "")
        out.append("</table>")

    if found and not multiple:
        _section("How the attack works")
        ways = len(set(_.get("technique") for injection in found[0]["injections"] for _ in injection.get("data") or [] if isinstance(_, dict)))
        tables = sum(len(_) for _ in model["tables"].values())
        reach = ["%d %s%s" % (count, noun, "" if count == 1 else "s") for count, noun in ((len([_ for _ in model["dbs"] if _.lower() not in SYSTEM_DBS]), "database"), (tables, "table")) if count]
        rows = sum(_.get("loaded") or 0 for tables_ in model["tables"].values() for _ in tables_.values())
        behind = model["behind"]
        technology = sorted((info.get("TECHNOLOGY") or "Application").split(", "), key=lambda _: re.search(r"(?i)\A(apache|nginx|microsoft iis|litespeed|caddy)", _) is None)
        out.append('<ol class="path">')
        for kind, image, label, name, note in (
            ("", "user", "Attacker", "%s request" % (workspace.options.get("method") or (HTTPMETHOD.POST if found[0]["data"] else HTTPMETHOD.GET)).upper(), _splitUrl(found[0]["shown"]["url"]).path),
            ("bad", "bug", "Parameter", ", ".join(names), "%d technique%s" % (ways, "" if ways == 1 else "s")),
            ("", "server", "Web server", technology[0], ", ".join(technology[1:] + [_ for _ in (info.get("OS"),) if _])),
            ("", "data", "Database server", _getProduct(info) or "DBMS", info.get("CURRENT_USER") or "") if not behind else ("", "server" if "os" in model["abilities"] else "data", behind["label"], behind["name"], info.get("DBMS") or ""),
            ("bad", "data", "Within reach") + tuple(behind["reach"]) if behind else ("bad", "data", "Within reach", ", ".join(reach) or info.get("CURRENT_DB") or "Data", ", ".join(_ for _ in ({True: "administrator", False: "limited account"}.get(None if info.get("NO_USERS") else info.get("IS_DBA")), "%d rows read" % rows if rows else None) if _)),
        ):
            _add('<li class="%%s"><div class="node">%s</div>%%s<b>%%s</b>%%s</li>' % _icon(image), kind, label, name, note)
        out.append("</ol>")

    number, total = 0, sum(len(_["injections"]) for _ in found)
    if found:
        _section("Finding" if total == 1 else "Findings")
    for target in found:
        for injection in target["injections"]:
            number += 1
            _add("<h3>%s%s%s %s (%s)</h3>", "%d.%d  " % (len(sections), number) if total > 1 else "", "%s: " % (injection.get("name") or FLAWS[SQL]["name"]) if others else "", "%s, parameter" % (_splitUrl(target["shown"]["url"]).path or "/") if multiple else "Parameter", injection.get("parameter") or "-", (injection.get("place") or "-").replace("(custom) ", ""))
            _add("<p><code>%s</code></p>", target["shown"]["url"])
            if multiple:
                _add("<p>Severity: <b>%s (%s)</b>%s%s</p>", target["severity"]["rating"], target["severity"]["score"], ", database user: %s" % target["info"]["CURRENT_USER"] if target["info"].get("CURRENT_USER") else "", " (administrator)" if target["admin"] else "")
            ways = sorted((_ for _ in injection.get("data") or [] if isinstance(_, dict)), key=_getUsefulness)
            shown = next((_ for _ in ways if _.get("request")), None)
            if shown:
                out.append("<pre>%s</pre>" % "\n".join("".join({"mark": "<mark>%s</mark>", "header": '<span class="http">%s</span>', "verb": "<b>%s</b>"}.get(kind, "%s") % getUnicode(htmlEscape(text)) for kind, text in line) for line in shown["request"]["lines"]))
                _add('<p class="muted">Marked part is what sqlmap has added%s. Values are shown decoded, and the secrets masked.%s</p>', " (%s)" % shown["technique"] if shown.get("technique") else "", " %s." % shown["request"]["note"] if shown["request"]["note"] else "")
            out.append('<table class="ways">' "<thead><tr><th>Technique</th><th>Payload</th></tr></thead>")
            for _ in ways:
                technique = _.get("technique") or ""
                _add('<tr><td><b>%s</b></td><td>%s<code class="payload">%s</code></td></tr>', technique[:1].upper() + technique[1:], _.get("title") or "", maskSecrets(_.get("payload") or "", (injection.get("parameter"),)))
            out.append("</table>")

    if proof:
        _section("Proof of exploitation")
        if proven:
            verified = re.search(r"(?m)^- Verified: (.+? UTC)", proof["text"])
            _add('<div class="seal">%s<div><b>Exploitation proven by sqlmap</b><span>%%s</span></div></div>' % _icon("proof", 44), "Numbers were drawn at random after the scan, and only the database could compute the answer.%s" % (" Verified on %s." % verified.group(1) if verified else ""))
        out.append(renderMarkdown(proof["text"]))

    if model["notes"]:
        _section("Remarks")
        out.append("<ul>")
        for _ in model["notes"]:
            _add("<li><b>%s.</b> %s</li>", _["title"], _["text"])
        out.append("</ul>")

    facts = getFacts(model)
    if facts:
        _section("What was learned about the target")
        _table(("", ""), facts, "facts")

    tables = [(db, name, table) for db, names in sorted(model["tables"].items()) for name, table in sorted(names.items())]
    if tables or model["dbs"]:
        _section("Data within reach")
        if model["dbs"]:
            for label, names in (("Databases", [_ for _ in model["dbs"] if _.lower() not in SYSTEM_DBS]), ("System databases", [_ for _ in model["dbs"] if _.lower() in SYSTEM_DBS])):
                if names:
                    _add("<p>%s: %s</p>", label, ", ".join(names))
        out.append('<p class="muted">Retrieved values are left out on purpose.</p>')
        known, others = [], []
        for _ in tables:
            (known if _[2]["loaded"] or _[2]["count"] is not None or _[2].get("next", 0) is None else others).append(_)
        if known:
            _table(("Table", "Rows", "Retrieved during the test"), [("%s%s" % ("%s." % db if db and db not in model["sources"] else "", name), (table["loaded"] if table.get("next", 0) is None and not table.get("where") else "not counted") if table["count"] is None else table["count"], "%d row%s" % (table["loaded"], "" if table["loaded"] == 1 else "s") if table["loaded"] else "-") for db, name, table in known])
        if others:
            _add("<p>%s: <code>%s</code></p>", "Other tables (%d)" % len(others) if known else "Tables (%d)" % len(others), ", ".join("%s%s" % ("%s." % db if db else "", name) for db, name, _ in others))

    if found:
        _section("How to fix it")
        remedy, retest = model["remedy"], model["retest"]

        if retest and retest["state"] in RETEST_LABELS:
            _add('<div class="seal%%s">%s<div><b>%%s</b><span>%%s</span></div></div>' % _icon("proof" if retest["state"] == "fixed" else "alert", 44), "" if retest["state"] == "fixed" else " bad", RETEST_LABELS[retest["state"]], "Scanned again from scratch on %s. %s" % (time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(retest["time"])), {"fixed": "A filter can hide it too, so check that the code was really changed.%s" % (" Not tested at all: %s." % ", ".join(retest["untested"]) if retest.get("untested") else ""), "vulnerable": "sqlmap still finds it%s." % (" in: %s" % ", ".join(retest["still"]) if retest.get("still") else "")}.get(retest["state"], retest["reason"] or "")))
            if len(model["retests"]) > 1:
                _table(("Checked on", "Result"), [(time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(_["time"])), RETEST_LABELS.get(_["state"], "Not finished")) for _ in model["retests"]])

        for item in (remedy or {}).get("flaws", ()):
            if item.get("url"):
                _add('<h3>%s</h3><p class="muted"><code>%s</code></p><p><b>%s.</b> %s</p>', item["parameter"] if item.get("engine") in ("xxe", "jwt", "graphql") else "Parameter %s" % item["parameter"], item["url"], item["title"], item["why"])
            else:
                _add("<h3>%s</h3><p><b>%s.</b> %s</p>", item["parameter"] if item.get("engine") in ("xxe", "jwt", "graphql") else "Parameter %s" % item["parameter"], item["title"], item["why"])
            out.append('<table class="statements">')
            for label, key in (({"xxe": "Document", "jwt": "Token"}.get(item.get("engine"), "Statement"), "normal"), ("Under attack", "attack"), ("Fixed", "fixed")):
                _add('<tr class="%%s"><th>%%s</th><td><code>%s</code></td></tr>' % "".join("<mark>%s</mark>" if kind else "%s" for kind, _ in item[key]), key, label, *[_[1] for _ in item[key]])
            _add('</table><p class="muted">%s</p>', "This is the statement of the application, as reported by the database itself." if item["exact"] else "This is inferred from the payload that works and from the names, so the names can be different.")
            _add('<h4>Vulnerable (%s)</h4><pre class="old">%s</pre><h4>Fixed</h4><pre class="new">%s</pre>', item.get("language") or remedy["language"], item["before"], item["after"])

        if remedy:
            if not remedy["detected"]:
                _add('<p class="muted">The programming language could not be recognized, so %s is only an example.</p>', remedy["language"])
            _add("<h3>What else to do</h3>")
            for number, step in enumerate(remedy["steps"], 1):
                _add("<h4>%s. %s</h4><p>%s</p>", number, step["title"], step["text"])
                if step["code"]:
                    _add("<pre>%s</pre>", step["code"])
            command = getRepeatable(workspace, True)
            if command:
                _add("<h4>%s. Check that it is fixed</h4><p>Nothing should be found by this command anymore.</p><pre>%s</pre>", len(remedy["steps"]) + 1, command)
            _add("<h3>The rules</h3>")

        out.append("<ol>")
        for _ in advisory["fix"]:
            _add("<li>%s</li>", _)
        out.append("</ol><h4>References</h4><ul>")
        for _ in advisory["references"]:
            _add('<li><a href="%s">%s</a></li>', _, _)
        out.append("</ul>")

    _section("How it was tested" if not direct else "About the run")
    if model["audit"]:
        out.append("<table><thead><tr><th>Parameter</th><th>Place</th><th>Result</th></tr></thead>")
        for _ in model["audit"]:
            _add("<tr><td>%%s</td><td>%%s</td><td>%s</td></tr>" % ("<br>".join("%s: %s" % (check["label"], _status(check["status"])) for check in _["checks"]) if others else _status(_["status"])), _["name"], (_["place"] or "-").replace("(custom) ", ""))
        out.append("</table>")

    settings = [("Tool", "sqlmap/%s (%s)" % (version, SITE)), ("Started", time.strftime("%Y-%m-%d %H:%M:%S UTC", started))]
    if scan.ended:
        settings.append(("Finished", time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(max(_.ended or 0 for _ in workspace.jobs if _.kind != "retest")))))
    settings.extend(_getHistory(workspace, _getRecords() if records is None else records))
    if resumed:
        settings.append(("Continued", "from an earlier scan of the same target, with what was already known about it"))
    if not direct:
        settings.append(("User-Agent", maskSecrets(workspace.options["agent"]) if workspace.options.get("agent") else "of a random browser" if workspace.options.get("randomAgent") or model["bypass"] else DEFAULT_USER_AGENT))
        if others:
            settings.append(("Looked for", ", ".join(FLAWS[_["engine"]]["name"] for _ in model["looks"])))
        settings.append(("Level and risk", "%s of 5, %s of 3" % (workspace.options.get("level") or defaults.level, workspace.options.get("risk") or defaults.risk)))
        settings.extend((label, workspace.options[dest]) for label, dest in (("Only parameters", "testParameter"), ("Techniques", "technique"), ("Tamper scripts", "tamper")) if workspace.options.get(dest))
        if model["bypass"].get("tamper"):
            settings.append(("WAF/IPS bypass", "tamper script '%s', found by sqlmap" % model["bypass"]["tamper"]))
        if workspace.options.get("cookie") or workspace.options.get("authCred") or re.search(r"(?i)\b(?:Authorization|Cookie):", workspace.options.get("headers") or ""):
            settings.append(("Cookies or credentials", "provided"))
    _table(("", ""), settings, "facts")

    command = getRepeatable(workspace)
    if command:
        _add("<h4>Repeat it with sqlmap</h4><pre>%s</pre>", command)
        if MASK in command:
            _add('<p class="muted">Replace %s with the real values.</p>', MASK)

    out.append('</main><footer class="end"><div class="logo">%s</div><div><b>sqlmap</b> is an open source penetration testing tool for detecting and exploiting SQL injection and similar flaws, developed since 2006.<br><a href="%s">%s</a></div></footer></div></body></html>\n' % (_icon("logo", 26), SITE, SITE))

    return "\n".join(out)

def createAssessment(workspaces):
    """
    Returns (standalone) HTML report about all of the given workspaces, with the worst findings first
    """

    versions, records = set(), _getRecords()
    items = OrderedDict()
    pages = {}
    out = []

    def _add(template, *args):                                             # Note: everything originating from the target is untrusted
        out.append(template % tuple(getUnicode(htmlEscape(getUnicode(_))) for _ in args))

    for workspace in workspaces:
        model = workspace.model()
        report = createReport(workspace, records)
        found = [_ for _ in model["targets"] if _["injections"]]
        state = (model["outcome"] or {}).get("state")
        key = workspace.id if workspace.multiple or not workspace.options.get("url") else (workspace.options["url"], workspace.options.get("data"), workspace.options.get("method"))
        address = maskSecrets(workspace.options["url"]) if workspace.options.get("url") else workspace.title

        # Note: number of different pages, as the same one can be inside of multiple scans
        for page, status in [((_["shown"]["url"], _["shown"]["data"]), 2) for _ in found] + ([((_["url"], None), 0 if _["status"] in ("failed", "incomplete", "untested") else 1) for _ in model["scope"] if _["status"] not in ("injectable", "skipped")] if model["scope"] else [] if found else [((address, maskSecrets(workspace.options.get("data") or "") or None), 0 if state in ("failed", "stopped", "running") else 1)]):
            pages[page] = max(status, pages.get(page, 0))

        if key in items and (bool(items[key]["severity"]), items[key]["started"] or 0) > (bool(found), workspace.jobs[0].started or 0):
            continue

        versions.add(workspace.version)
        items[key] = {
            "address": address,
            "gone": bool(found) and (model.get("retest") or {}).get("state") == "fixed",
            "note": "; ".join("%s: %s" % (label, value[0].lower() + value[1:]) for label, value in _getHistory(workspace, records) + ([("Checked again on %s" % time.strftime("%Y-%m-%d", time.gmtime(model["retest"]["time"])), RETEST_LABELS[model["retest"]["state"]])] if found and (model.get("retest") or {}).get("state") in RETEST_LABELS else [])),
            "severity": model["severity"] if any(_["injections"] for _ in model["targets"]) else None,
            "title": re.search(r"<h1>(.*?)</h1>", report, re.S).group(1),  # Note: already escaped
            "content": re.search(r"<main>(.*)</main>", report, re.S).group(1),
            "state": "injectable" if any(_["injections"] for _ in model["targets"]) else "clean" if (model["outcome"] or {}).get("state") in ("clean", "connected") else "inconclusive",
            "started": workspace.jobs[0].started,
            "ended": max(_.ended or 0 for _ in workspace.jobs),
        }

    items = list(items.values())

    if not items:
        raise UIException("none of the saved scans can be opened (anymore)")

    version = ", ".join(sorted(versions))
    counted = [list(pages.values()).count(_) for _ in xrange(3)]
    gone = sum(1 for _ in items if _["gone"])
    items.sort(key=lambda _: -float((_["severity"] or {}).get("score") or 0))
    vulnerable, clean = [_ for _ in items if _["severity"]], all(_["state"] == "clean" for _ in items)
    started, ended = min([_["started"] for _ in items if _["started"]] or [time.time()]), max(_["ended"] for _ in items) or time.time()
    first, last = [time.strftime("%Y-%m-%d", time.gmtime(_)) for _ in (started, ended)]

    _add('<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="generator" content="%s"><title>sqlmap report: %s targets</title>', VERSION_STRING, len(items))
    out.append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><style>%s</style></head><body><div class=\"sheet\">" % REPORT_STYLE)
    out.append('<header class="cover"><div class="brand"><div class="logo">%s</div><div><b>sqlmap</b><span>%s</span></div><div class="link"><a href="%s">%s</a><br><span>version %s</span></div></div>' % (_icon("logo", 36), DESCRIPTION[0].upper() + DESCRIPTION[1:], SITE, SITE.split("//")[-1], version))
    _add('<p class="kind">Security assessment report</p><h1>%s</h1><dl class="meta"><div><dt>Tested on</dt><dd>%s</dd></div><div><dt>Targets</dt><dd>%s</dd></div><div><dt>Tested with</dt><dd>sqlmap %s</dd></div></dl></header>', ("Flaws were found in %d of %d tested targets, and are %s" % (counted[2], counted[1] + counted[2], "not found anymore" if gone >= counted[2] else "not found anymore in %d of them" % gone) if gone else "%d of %d tested targets %s vulnerable" % (counted[2], counted[1] + counted[2], "is" if counted[2] == 1 else "are")) if vulnerable else "Nothing found in %d targets" % counted[1] if clean else "Nothing found, but the result is not complete", first if first == last else "%s to %s" % (first, last), "%d%s" % (len(pages), ", with %d not (completely) tested" % counted[0] if counted[0] else ""), version)

    out.append('<div class="verdict">')
    if vulnerable:
        worst = vulnerable[0]["severity"]
        counts = [(_, sum(1 for item in vulnerable if item["severity"]["rating"] == _)) for _ in ("Critical", "High", "Medium", "Low")]
        _add('<div><div class="score %s">%s</div><div><b>%s</b><span>The worst CVSS 3.1 base score</span></div></div>', worst["rating"], worst["score"], worst["rating"])
        _add('<div><div class="score">%s</div><div><b>Found by sqlmap</b><span>%%s</span></div></div>' % _icon("bug", 38), ", ".join("%d %s" % (count, name.lower()) for name, count in counts if count))
    else:
        _add('<div><div class="score %s">%s</div><div><b>Nothing found by sqlmap</b><span>%%s</span></div></div>' % ("good" if clean else "warn", _icon("proof" if clean else "alert", 38)), "With the settings listed for each of the targets" if clean else "Some of the targets could not be (completely) tested")

    out.append('</div><main><h2>All targets</h2><table class="targets"><thead><tr><th>#</th><th>Target</th><th>Result</th><th>Severity</th></tr></thead>')
    for i, item in enumerate(items, 1):
        _add('<tr><td>%%s</td><td><a href="#target%%s"><code>%%s</code></a></td><td>%s%%s</td><td class="%%s">%%s</td></tr>' % item["title"].replace("%", "%%"), i, i, item["address"], ". %s" % item["note"] if item["note"] else "", item["state"], "%s %s" % (item["severity"]["score"], item["severity"]["rating"]) if item["severity"] else "-")
    out.append("</table>")

    for i, item in enumerate(items, 1):
        _add('<section class="chapter" id="target%%s"><p class="kind">Target %%s of %%s</p><h1>%s</h1><p><code>%%s</code></p>' % item["title"].replace("%", "%%"), i, i, len(items), item["address"])
        out.append("%s</section>" % item["content"])

    out.append('</main><footer class="end"><div class="logo">%s</div><div><b>sqlmap</b> is an open source penetration testing tool. <a href="%s">%s</a></div></footer></div></body></html>' % (_icon("logo", 26), SITE, SITE))

    return "\n".join(out)

def _mergeRows(rows, job, value, info, passwords):
    """
    Appends freshly dumped page to already retrieved rows of the same table (if being consecutive)
    """

    columns = value.get("columns") or {}
    order = [_ for _ in info["columns"] if _ in columns]
    order.extend(_ for _ in columns if _ not in order)
    order.sort(key=lambda _: _.lower() != "id")                            # Note: original order of columns is not known
    first = job.values.get("limitStart") or 1
    where = job.values.get("dumpWhere")
    count = max([len(_ or []) for _ in columns.values()] or [0])
    page = [[_decode(columns[name][i] if i < len(columns[name] or []) else None) for name in order] for i in range(count)]
    complete = not job.stopped and (not job.values.get("limitStop") or count < job.values["limitStop"] - first + 1)
    key = (_dbName(value.get("db")), value.get("table"))
    existing = rows.get(key)

    if job.stopped and not count:                                          # Note: otherwise it would look like the table is empty
        return

    if job.stopped and existing and existing["where"] == where and existing["first"] == first and set(existing["columns"]) == set(order) and count < len(existing["rows"]):     # Note: more of the same rows are already there
        return

    # Note: cracked ones come as 'hash (password)', and are kept for the same table being retrieved again
    passwords = passwords.setdefault(key, {})
    if job.kind == "crack" and existing:
        before = set(_ for row in existing["rows"] for _ in row)
        for item in set(_ for row in page for _ in row if _) - before:
            match = re.search(r"(?s)\A(\S+) \(.*\)\Z", item)
            if match and match.group(1) in before:
                passwords[match.group(1)] = item
    page = [[passwords.get(_, _) for _ in row] for row in page]

    cracked = job.kind == "crack" and not job.stopped

    if existing and existing["where"] == where and set(existing["columns"]) == set(order) and first == existing["first"] + len(existing["rows"]):
        mapping = [order.index(_) for _ in existing["columns"]]
        existing["rows"].extend([row[_] for _ in mapping] for row in page)
        existing["complete"] = complete
        existing["cracked"] = cracked
    else:
        whole = existing if existing and existing["complete"] and not (existing["where"] or existing["selected"]) else existing and existing["whole"]
        rows[key] = {"whole": whole if where or job.values.get("col") else None, "columns": order, "rows": page, "first": first, "where": where, "selected": job.values["col"].split(",") if job.values.get("col") else None, "complete": existing["complete"] if existing and job.kind == "crack" else complete, "cracked": cracked}

class Engine(object):
    """
    Owner of all workspaces and the resources (e.g. IPC database) shared between them
    """

    def __init__(self, parser):
        self.groups = getOptionGroups(parser)
        self.workspaces = []
        self.pasted = ""                                                   # Note: command used for running the (graphical) user interface
        self.directory = tempfile.mkdtemp(prefix="sqlmapui-", suffix="-%d" % os.getpid())   # Note: accessible to the current user only
        self._closed = threading.Event()
        self._lock = threading.Lock()

        Database.filepath = os.path.join(self.directory, "ipc.sqlite")
        DataStore.current_db = Database()
        DataStore.current_db.connect()
        DataStore.current_db.init()

        # Note: target parsing functions depend on (default) global settings
        initOptions(AttribDict((_, None) for family in optDict.values() for _ in family))

        # Note: no run must outlive the user interface (e.g. in case of a closed terminal)
        atexit.register(self.close)

        signals = [getattr(signal, _) for _ in ("SIGTERM", "SIGHUP") if hasattr(signal, _)]

        def _exit(*_):
            for signum in signals:                                         # Note: closed terminal can result in multiple signals, while the cleanup must not be interrupted
                signal.signal(signum, signal.SIG_IGN)
            sys.exit(1)

        for signum in signals:
            try:
                signal.signal(signum, _exit)
            except ValueError:                                             # Note: not in the main thread
                pass

        thread = threading.Thread(target=self._watch)
        thread.daemon = True
        thread.start()

    def _watch(self):
        while not self._closed.wait(0.2):
            for workspace in list(self.workspaces):
                try:
                    workspace.tick()
                except Exception as ex:
                    logger.debug("problem occurred while processing the workspace ('%s')" % getSafeExString(ex))

    def parse(self, text, extra=None):
        return parseTarget(text, self.directory, extra)

    def command(self, options):
        return buildCommand(self.groups, _careful(options))

    def scan(self, options, looks=None):
        """
        Creates a new workspace and starts the initial run, followed by one for each of the other wanted kinds of flaws
        """

        options = _careful(normalizeOptions(self.groups, options))

        if not any(options.get(_) for _ in ("url", "direct", "requestFile", "logFile", "bulkFile", "googleDork", "openApiFile")):
            raise UIException("missing a target")

        _splitUrl(options.get("url"))                                      # Note: otherwise state of all workspaces would become unavailable

        looks = [_ for _ in FLAWS if _ in (looks or [getEngine(options)])] or [SQL]
        options = dict((_, options[_]) for _ in options if _ not in NONSQL_TECHNIQUES)
        if looks[0] != SQL and not options.get("direct"):
            options[looks[0]] = True
            options.pop("flushSession", None)                              # Note: used only by the SQL injection, hence something found before would be lost for nothing

        _getKnown()                                                        # Note: target from the last run in the same output directory is about to be overwritten

        workspace = Workspace(self, options)
        base = dict(options)

        if not workspace.multiple and not options.get("direct"):
            workspace.overview = [_ for _ in OVERVIEW_OPTIONS if base.pop(_, None)]

        workspace.add("scan", "Scan" if getEngine(options) == SQL else "Looking for %s" % FLAWS[getEngine(options)]["name"], workspace.skipNone(), base=base)
        if not options.get("direct"):
            for engine in looks[1:]:
                workspace.check(engine)
        self.workspaces.append(workspace)
        workspace.save()

        return workspace

    def open(self, id_):
        """
        Opens previously saved scan
        """

        with self._lock:
            retVal = next((_ for _ in self.workspaces if _.id == id_), None)

            if retVal is None:
                retVal = Workspace.load(self, id_)
                self.workspaces.append(retVal)

        return retVal

    def assess(self, ids):
        """
        Returns report about all of the given (saved) scans, along with the number of those that can't be read anymore
        """

        failed = []

        def _load():                                                       # Note: one at a time, as there could be thousands of them
            for id_ in ids:
                with self._lock:
                    workspace = next((_ for _ in self.workspaces if _.id == id_), None)
                    try:
                        saved = Workspace.load(self, id_) if workspace is None else None
                    except UIException:
                        failed.append(id_)
                        continue
                    try:
                        yield workspace or saved
                    finally:
                        if saved:
                            saved.unload()

        return createAssessment(_load()), len(failed)

    def explore(self, workspace, index):
        """
        Creates a new workspace out of one of the targets found in a multi-target run
        """

        try:
            target = workspace.model()["targets"][index]
        except IndexError:
            raise UIException("no such target")

        options = dict((key, value) for key, value in workspace.baseOptions().items() if key not in MULTI_TARGET_DESTS)
        options.pop("scope", None)
        options["url"] = target["url"]

        if target["data"]:
            options["data"] = target["data"]

        request = _findRequest(workspace.options, target["url"], target["data"])
        if request:                                                            # Note: the only place having the whole request (i.e. method, headers, cookie and JSON body)
            options["url"], method, data, headers = request
            if data:
                options["data"] = data
            if method and method != (HTTPMETHOD.POST if data else HTTPMETHOD.GET):
                options["method"] = method
            if any(_[0].upper() == HTTP_HEADER.COOKIE.upper() for _ in headers):
                options.pop("cookie", None)
            _saveHeaders(options, headers)

        options.update(OVERVIEW_OPTIONS)

        return self.scan(options, [_.get("engine") or SQL for _ in target["injections"]])

    def get(self, id_):
        for workspace in self.workspaces:
            if workspace.id == id_:
                return workspace

        raise UIException("no such workspace")

    def remove(self, workspace):
        self.workspaces.remove(workspace)
        workspace.kill()
        with self._lock:
            workspace.unload()

    def close(self):
        with self._lock:
            if self._closed.is_set():
                return
            self._closed.set()

        for workspace in self.workspaces:                                  # Note: all at once, as waiting for them one by one takes longer
            workspace.stop()

        for workspace in self.workspaces:
            workspace.kill()

        DataStore.current_db.disconnect()
        shutil.rmtree(self.directory, ignore_errors=True)
