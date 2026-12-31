#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Shared detection primitives for the non-SQL injection techniques (--nosql, --xpath, --ldap, --hql,
--ssti, --graphql, --xxe). Each of those engines historically carried its own copy of the same
response-comparison, error/blocked-status filtering, blind-bit classification and user-oracle logic;
this module is the single home for that shared machinery so the behavior is uniform and reviewable
in one place rather than drifting across six files.
"""

import re

from lib.core.common import dataToOutFile
from lib.core.common import escapePostHintValue
from lib.core.common import extractRegexResult
from lib.core.common import getSafeExString
from lib.core.common import intersect
from lib.core.common import jsonValueParts
from lib.core.common import isNumber
from lib.core.common import randomStr
from lib.core.common import removePostHintPrefix
from lib.core.common import urldecode
from lib.core.common import urlencode
from lib.core.common import xmlValueStart
from lib.core.convert import getBytes
from lib.core.convert import getUnicode
from lib.core.convert import htmlUnescape
from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger
from lib.core.enums import CONTENT_TYPE
from lib.core.enums import PLACE
from lib.core.enums import POST_HINT
from lib.core.settings import NONSQL_TECHNIQUES
from lib.core.settings import REFLECTED_VALUE_MARKER
from lib.core.settings import UPPER_RATIO_BOUND
from lib.core.threads import _SequenceMatcher
from lib.parse.html import htmlParser
from lib.utils.xrange import xrange
from thirdparty.six.moves import urllib as _urllib

# Minimum similarity margin by which a blind-extraction response must lean toward the confirmed TRUE
# model over the FALSE model before a bit is accepted as true (else ambiguous -> false). Deliberately
# generous: a small (e.g. 5%) margin lets a noisy page fabricate values one character at a time.
EXTRACT_MATCH_MARGIN = 0.2

# HTTP statuses that mean the response is BLOCKED (WAF / rate-limit); together with 5xx these must
# never be fed to a boolean oracle as if they were application content.
BLOCKED_HTTP_CODES = frozenset((403, 429))

# generic SQL/DBMS error marker (mirrors lib/parse/html.py's own generic check), used alongside the
# DBMS-specific errors.xml signatures that htmlParser() recognizes
_SQL_ERROR_REGEX = re.compile(r"(?i)SQL (warning|error|syntax)")


def skipParameter(place, parameter):
    """True when the parameter should not be tested because of the options '-p', '--skip' and '--param-exclude' (mirrors
    the regular SQL injection scan, where names inside of a structured POST body are used without a prefix - e.g. 'JSON id')"""

    names = (parameter, removePostHintPrefix(parameter))
    if conf.testParameter:
        return not any(_ in conf.testParameter for _ in names)
    if place == PLACE.COOKIE and intersect((PLACE.COOKIE,), conf.skip or (), True):
        return True
    if any(_ in (conf.skip or ()) for _ in names):
        return True
    return bool(conf.paramExclude) and (any(re.search(conf.paramExclude, _, re.I) for _ in names) or re.search(r"\A(?:%s)\Z" % conf.paramExclude, place, re.I) is not None)


def quote(value, safe=""):
    """
    URL encodes the whole value (Note: Python 2's own fails with KeyError in case of non-ASCII characters)

    >>> quote(u"J\\xf6rg & co") == "J%C3%B6rg%20%26%20co"
    True
    """

    return _urllib.parse.quote(getBytes(value, unsafe=False), safe=safe)


def ratio(first, second):
    """Content-similarity ratio shared by every non-SQL detector (difflib quick_ratio over the two
    response bodies) - one implementation instead of six identical copies."""
    return _SequenceMatcher(None, first or "", second or "").quick_ratio()


def stripReflection(page, payload):
    """
    Remove the payload from the page before any two responses are compared.

    An endpoint that merely ECHOES the parameter returns a different page for every different payload, so
    a true/false differential is satisfied without a single expression, filter or operator ever being
    interpreted. That is not injection, and it is how plain reflective search pages were reported as
    XPath / LDAP / NoSQL injectable.

    Deliberately NOT lib.core.common.removeReflectiveValues: that one is a scan-wide heuristic which
    switches ITSELF OFF after REFLECTIVE_MISS_THRESHOLD misses, after a regex timeout, and during
    heuristic mode - so a detection guard built on it silently stops guarding mid-scan. This is a plain,
    deterministic substring removal with no global state and no failure mode. The two are complementary,
    and the engines apply both.

    The raw, URL-decoded and URL-encoded forms are all removed: a payload travels encoded, and an
    application may echo whichever of the three it happened to hold.
    """

    if not page or not payload:
        return page

    retVal = getUnicode(page)
    forms = set()
    for form in (payload, urldecode(payload, convall=True), urlencode(payload, safe="")):
        try:
            forms.add(getUnicode(form))
        except Exception:
            pass
    # longest first, so a shorter form cannot chop a longer one into unremovable pieces
    for form in sorted(filter(None, forms), key=len, reverse=True):
        if form in retVal:
            retVal = retVal.replace(form, REFLECTED_VALUE_MARKER)
    return retVal


def blockedStatus(code):
    """True when an HTTP status means the response is blocked/errored (a 5xx, or a WAF/rate-limit
    403/429) and so is not a usable oracle sample. `_send()` implementations return None for these
    (and for transport exceptions) so the boolean routines, which reject None, can never decide on
    a non-answer."""
    return bool(code) and (code >= 500 or code in BLOCKED_HTTP_CODES)


def sqlErrorPresent(page):
    """True when the response carries a recognized SQL/DBMS error - either a DBMS-specific signature
    from sqlmap's errors.xml (via htmlParser) or the generic 'SQL warning/error/syntax' marker. The
    non-SQL detectors treat such a page as NOT a valid boolean template, so a payload that merely
    trips a back-end SQL syntax error cannot fake a true/false divergence and get a plainly SQL-
    injectable parameter mis-reported as NoSQL / XPath / LDAP / HQL."""
    page = page or ""
    return bool(htmlParser(page)) or bool(_SQL_ERROR_REGEX.search(page))


def twinOperands():
    """Two different random numbers of equal length as (bigger, smaller) strings. A comparison built from
    them and the one with swapped operands consist of the very same characters, hence only a back-end that
    evaluates them can tell one from another. Digits 0-2 are skipped as those are used in detection payloads."""

    values = set()
    while len(values) != 2:
        values.add(randomStr(4, alphabet="3456789"))
    return tuple(sorted(values, reverse=True))


def evaluated(truePage, falsePage, twin, isError, rounds=3):
    """
    Final proof that a found true/false divergence comes from the EVALUATION of the payloads and not from
    their text (e.g. partially reflected value, any-word search, WAF rule matching '1=1', hash of the value).

    `twin` is a 0-arg callable returning responses for a further (true, false) pair, having the same meaning,
    but a different text. False one has to look like the known false page, while the true one has to differ
    from it in the direction of the known true page.
    """

    gap = 1 - ratio(truePage, falsePage)
    for _ in xrange(rounds):
        twinTrue, twinFalse = twin()
        if not (twinTrue or twinFalse) or any(_ is None or isError(_) for _ in (twinTrue, twinFalse)):
            return False
        if userOracleActive():
            if not (userDecision(twinTrue) is True and userDecision(twinFalse) is False):
                return False
        elif ratio(twinTrue, twinFalse) >= UPPER_RATIO_BOUND:
            return False
        elif ratio(twinFalse, falsePage) - ratio(twinFalse, truePage) < gap / 2 or ratio(twinTrue, truePage) <= ratio(twinTrue, falsePage):
            return False
    return True


# Visible placeholder for a single recovered cell/attribute whose extraction was INCONCLUSIVE (the
# oracle stayed ambiguous after retries). Rendered in dumps in place of the value so a failed cell is
# never silently shown as a genuine empty string - `None` from an extractor means "unknown", `""` means
# "really empty", and they must stay distinguishable in the output.
INCONCLUSIVE_MARK = "<inconclusive>"


class InconclusiveError(Exception):
    """Raised by resolveBit(abort=True) when a bit stays INCONCLUSIVE after retries. Per-value
    extractors catch it to ABORT the current value (return what was recovered so far, marked
    incomplete) instead of substituting a semantic False - which would corrupt a length, pick the
    wrong half of a bisection, or truncate enumeration."""


class Decision(object):
    """Tri(+)-state blind-inference outcome. INCONCLUSIVE is deliberately DISTINCT from FALSE: an
    ambiguous comparison (equally close to both models, close to neither, or a transport/blocked
    anomaly) must be retried/aborted, NOT silently read as a semantic false - which would shorten a
    value, pick the wrong half of a bisection or truncate enumeration."""
    TRUE = "TRUE"
    FALSE = "FALSE"
    INCONCLUSIVE = "INCONCLUSIVE"


def decide(page, trueModel, falseModel, margin=EXTRACT_MATCH_MARGIN):
    """Classify a blind-inference response against the two calibrated models, returning a Decision.
    TRUE when it resembles the confirmed TRUE model (identical, or clearly closer to it than to the
    FALSE model by `margin`); FALSE when it resembles the FALSE model; INCONCLUSIVE when it leans to
    neither (so the caller can retry or abort rather than guess)."""
    if page is None:
        return Decision.INCONCLUSIVE
    simTrue, simFalse = ratio(trueModel, page), ratio(falseModel, page)
    if simTrue >= UPPER_RATIO_BOUND and simTrue >= simFalse:
        return Decision.TRUE
    if simFalse >= UPPER_RATIO_BOUND and simFalse >= simTrue:
        return Decision.FALSE
    if (simTrue - simFalse) >= margin:
        return Decision.TRUE
    if (simFalse - simTrue) >= margin:
        return Decision.FALSE
    return Decision.INCONCLUSIVE


def resolveBit(page, trueModel, falseModel, resend, retries=2, margin=EXTRACT_MATCH_MARGIN, abort=True):
    """Resolve one blind bit to True/False. On an INCONCLUSIVE first read, RE-SEND (fresh, cache-
    bypassing) up to `retries` times to ride out transient jitter before deciding. `resend` is a
    0-arg callable returning a fresh page (or None on error/block). If a bit stays INCONCLUSIVE after
    the retries: raise InconclusiveError when `abort` (the caller aborts the CURRENT VALUE rather than
    corrupt it), else return False."""
    d = decide(page, trueModel, falseModel, margin)
    tries = 0
    while d is Decision.INCONCLUSIVE and tries < retries:
        page = resend()
        if page is None:
            break
        d = decide(page, trueModel, falseModel, margin)
        tries += 1
    if d is Decision.INCONCLUSIVE and abort:
        raise InconclusiveError()
    return d is Decision.TRUE


def leansTrue(page, trueModel, falseModel, margin=EXTRACT_MATCH_MARGIN):
    """Boolean shorthand for `decide(...) is Decision.TRUE` (kept for callers that don't retry).
    A page indistinguishable from the FALSE model, or ambiguous, is NOT true - so a dynamic token, a
    changed error page, a WAF/rate-limit body or a transient exception can never fabricate a bit."""
    return decide(page, trueModel, falseModel, margin) is Decision.TRUE


def userOracleActive():
    """True when the user supplied an explicit true/false response signal (--string / --not-string /
    --regexp) that the non-SQL techniques should honor instead of relying on raw page similarity."""
    return bool(getattr(conf, "string", None) or getattr(conf, "notString", None) or getattr(conf, "regexp", None))


def userDecision(page):
    """Classify a response with the user's explicit oracle (--string / --not-string / --regexp),
    returning True/False, or None when no override is set (caller falls back to content comparison).
    Page-only: HTTP-code overrides (--code) stay per-engine, where the status line is available.

    This routes the non-SQL boolean detectors through sqlmap's documented detection overrides - the
    same knobs the SQL engine honors - rather than discarding them for a fixed similarity ratio."""
    page = page or ""
    if getattr(conf, "string", None):
        return conf.string in page
    if getattr(conf, "notString", None):
        return conf.notString not in page
    if getattr(conf, "regexp", None):
        return re.search(conf.regexp, page) is not None
    return None


def _customPostParts(place, parameter):
    """Return (body, markerIndex, rawOriginal, decodedOriginal, bare) for a custom-POST injection point,
    where `bare` stands for a JSON value outside of a string (e.g. a number).

    conf.paramDict[place][parameter] carries the whole request body with ONLY this parameter's custom
    injection marker still present (the others are already stripped by target.py), so replacing that
    marker's value span is enough to rebuild the body without losing sibling fields/markup."""

    body = ((conf.paramDict or {}).get(place) or {}).get(parameter) or ""
    mark = kb.get("customInjectionMark") or "*"
    index = body.find(mark)
    if index < 0:
        return body, -1, "", "", False
    prefix = body[:index]
    hint = kb.get("postHint")
    bare = False
    if hint in (POST_HINT.SOAP, POST_HINT.XML):
        raw = prefix[xmlValueStart(prefix):]
        decoded = htmlUnescape(raw) if '&' in raw else raw
    elif hint in (POST_HINT.JSON, POST_HINT.JSON_LIKE, POST_HINT.GRPC_WEB):
        raw, decoded, bare = jsonValueParts(prefix, hint == POST_HINT.JSON_LIKE)
    else:
        _ = extractRegexResult(r"(?s)(?P<result>[^\s<>{}();'\"&]+\Z)", prefix) or ""
        raw = _.split('=', 1)[1] if '=' in _ else _
        decoded = raw
    return body, index, raw, decoded, bare


def customPostOriginalValue(place, parameter):
    """Original (decoded) value prefix of a custom-POST injection point, or None when not locatable."""

    _, index, _, decoded, _ = _customPostParts(place, parameter)
    return decoded if index >= 0 else None


def _escapeCustomPostValue(value):
    value = getUnicode(value)
    if kb.get("postHint"):
        return escapePostHintValue(value)
    if kb.get("postUrlEncode"):
        return urlencode(value, safe="")
    return value


def customPostPayload(place, parameter, value):
    """Rebuild a custom-POST request body with the parameter's marker value replaced by `value`.

    `value` is the complete replacement for the decoded original value (as the non-SQL _send
    helpers expect), escaped for the detected body syntax. Returns None if the injection point is gone."""

    body, index, raw, _, bare = _customPostParts(place, parameter)
    if index < 0:
        return None
    mark = kb.get("customInjectionMark") or "*"
    start = index - len(raw or "")
    if start < 0:
        start = index
    value = getUnicode(value)
    replacement = _escapeCustomPostValue(value)
    if bare and value != raw and not isNumber(value):
        replacement = ("'%s'" if kb.get("postHint") == POST_HINT.JSON_LIKE else '"%s"') % replacement
    return body[:start] + replacement + body[index + len(mark):]


def grid(columns, rows):
    """
    Renders results as a table

    >>> print(grid(["a", "b"], [["1", None]]))
    +---+------+
    | a | b    |
    +---+------+
    | 1 | None |
    +---+------+
    """

    columns = [getUnicode(_) for _ in columns]
    rows = [[getUnicode(_) for _ in row] for row in rows]
    widths = [max([len(columns[index])] + [len(row[index]) for row in rows if index < len(row)]) for index in xrange(len(columns))]
    separator = "+%s+" % "+".join("-" * (width + 2) for width in widths)

    def line(cells):
        return "| %s |" % " | ".join((cells[index] if index < len(cells) else "").ljust(widths[index]) for index in xrange(len(columns)))

    return "\n".join([separator, line(columns), separator] + [line(row) for row in rows] + [separator])


def _store(content_type, **values):
    """Passes a structured result to the REST API and '--report-json' (Note: console has already got the readable one)"""

    if conf.get("api") or conf.get("reportCollector") is not None:
        values["engine"] = next((_ for _ in NONSQL_TECHNIQUES if conf.get(_)), None)
        conf.dumper._sendData(values, content_type)
        conf.dumper._reportData(values, content_type)


def storeFinding(parameter, place, kind, title, payload, backend=None, severity=None, name=None):
    """
    Stores a finding. Here, 'name' is the changed name of the parameter inside of the payload, if any (e.g. 'id[$ne]'), while
    it is empty when the payload has all of the parameters
    """

    if conf.get("api") or conf.get("reportCollector") is not None:
        from lib.controller.controller import _targetInfo

        full = customPostPayload(place, parameter, payload) if place == PLACE.CUSTOM_POST and name is None else payload if name == "" else None
        _store(CONTENT_TYPE.FINDINGS, target=_targetInfo(), parameter=parameter, place=place, kind=kind, title=title, payload=full or ("%s=%s" % (name or parameter, payload) if place else payload), backend=backend, severity=severity)


def reportFinding(parameter, place, kind, title, payload, backend=None, extra=(), name=None):
    """
    Reports a confirmed injection point
    """

    lines = ["---", "Parameter: %s (%s)" % (parameter, place), "    Type: %s" % kind, "    Title: %s" % title]
    lines += ["    Payload: %s" % (payload if name == "" else "%s=%s" % (name or parameter, payload))] + ["    %s" % _ for _ in extra] + ["---"]
    conf.dumper.singleString("\n".join(lines))
    storeFinding(parameter, place, kind, title, payload, backend, name=name)


def reportRecords(header, title, columns, rows, note=None):
    """
    Reports retrieved records. Here, 'header' is for the console, while 'title' is just the name of what was retrieved
    """

    if rows:
        conf.dumper.singleString("%s:\n%s" % (header, grid(columns, rows)))
        _store(CONTENT_TYPE.RECORDS, kind="table", title=title, columns=[getUnicode(_) for _ in columns], rows=[[None if _ is None else getUnicode(_) for _ in row] for row in rows], note=note)


def reportText(header, title, text, kind="text", note=None, shown=None):
    """
    Reports retrieved text (e.g. output of an OS command). Here, 'shown' is its form for the console, if different
    """

    conf.dumper.singleString("%s%s" % (header, text if shown is None else shown))
    _store(CONTENT_TYPE.RECORDS, kind=kind, title=title, text=getUnicode(text), note=note)


def storeAbility(name):
    """
    Stores what can be done through the found flaw, apart from reading the data ("os" for running commands, "file" for reading files)
    """

    _store(CONTENT_TYPE.RECORDS, kind="ability", title=name)


def saveFile(remoteFile, content):
    """
    Saves the retrieved file to the output directory. Returns its local path (None if not possible)
    """

    try:
        retVal = dataToOutFile(remoteFile, getBytes(content))
    except Exception as ex:
        logger.debug("could not save the retrieved file to disk ('%s')" % getSafeExString(ex))
        retVal = None

    _store(CONTENT_TYPE.RECORDS, kind="file", title=remoteFile, text=getUnicode(content), note=None)

    return retVal


def reportFile(header, remoteFile, content):
    """
    Saves the retrieved file and reports it (parity with '--file-read'), or just shows it if it can't be saved
    """

    localPath = saveFile(remoteFile, content)
    if localPath:
        conf.dumper.rFile([localPath])
    else:
        conf.dumper.singleString("%s file read ('%s'):\n%s" % (header, remoteFile, content))
