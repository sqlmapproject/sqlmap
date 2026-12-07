#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import hashlib
import json
import re
import struct
import time

from lib.core.common import popValue
from lib.core.common import pushValue
from lib.core.common import singleTimeLogMessage
from lib.core.common import singleTimeWarnMessage
from lib.core.common import urlencode
from lib.core.convert import decodeHex
from lib.core.convert import getBytes
from lib.core.convert import getUnicode
from lib.core.data import conf
from lib.core.data import kb
from lib.core.enums import HTTP_HEADER
from lib.core.enums import PLACE
from lib.core.enums import REDIRECTION
from lib.core.settings import DEFAULT_COOKIE_DELIMITER
from thirdparty.six.moves import urllib as _urllib

def _jsonScript(page, id_):
    """
    Returns the (parsed) content of an embedded JSON script block (e.g. '<script id="foo" type="application/json">...')

    >>> _jsonScript('<script id="foo" type="application/json">{"a":1}</script>', "foo")["a"]
    1
    """

    match = re.search(r'(?is)<script\b[^>]*\bid="%s"[^>]*>(.*?)</script>' % re.escape(id_), page or "")
    return json.loads(match.group(1)) if match else None

def anubisProofOfWork(randomData, bits, raw=False):
    """
    Returns (nonce, hash) such that sha256(randomData + nonce) starts with 'bits' zero bits ('fast'/'slow' Anubis algorithm),
    or with 'raw' sha256(unhex(randomData) + uint32(nonce)), where the nonce's endianness depends on the last byte of the
    data (Anubis 'sha256' WASM algorithm)

    >>> anubisProofOfWork("abc", 8)
    (252, '00e6fe2fa1d885b56b771f9f9098ddc018d72efb61c0e10367bb5a8b82289f6a')
    >>> anubisProofOfWork("abcd", 8, raw=True)
    (42, '00ebbd2e622cc5a6c39c48707ddfd0bd679515e63fd28cbb0426e68448af0714')
    """

    data = decodeHex(randomData) if raw else getBytes(randomData)
    fmt = "<I" if raw and ord(data[-1:]) >= 128 else ">I"
    prefix = hashlib.sha256(data)
    limit = 1 << (256 - bits)
    nonce = 0

    while True:
        _ = prefix.copy()
        _.update(struct.pack(fmt, nonce) if raw else ("%d" % nonce).encode("ascii"))
        digest = _.hexdigest()
        if int(digest, 16) < limit:
            return nonce, digest
        nonce += 1

def isAnubisChallenge(page):
    return "anubis_challenge" in (page or "")

def solveAnubis(page, url):
    """
    Solves the Anubis (Reference: https://github.com/TecharoHQ/anubis) bot-protection challenge (if present in a given page)
    the same way its JavaScript client does, so the resulting clearance cookie ends up in the cookie jar. Returns True if
    the challenge got (seemingly) passed
    """

    if conf.dropSetCookie or not isAnubisChallenge(page):
        return False

    try:
        data = _jsonScript(page, "anubis_challenge")
        challenge, rules = data["challenge"], data["rules"]
        algorithm, difficulty = rules.get("algorithm"), int(rules.get("difficulty") or 0)
        prefix = _jsonScript(page, "anubis_base_prefix") or ""
        info = _jsonScript(page, "preact_info")
    except (TypeError, ValueError, KeyError, AttributeError):
        return False

    # Note: older versions (pre-v1.20) were using a plain string challenge (without an id)
    randomData, id_ = (challenge.get("randomData"), challenge.get("id")) if isinstance(challenge, dict) else (challenge, None)

    if algorithm in ("fast", "slow", "sha256") and randomData:
        infoMsg = "target is protected by Anubis bot-protection. sqlmap is going to solve its proof-of-work challenge (difficulty: %d)" % difficulty
        singleTimeLogMessage(infoMsg)

        start = time.time()
        nonce, digest = anubisProofOfWork(randomData, difficulty if algorithm == "sha256" else 4 * difficulty, raw=algorithm == "sha256")  # Note: hexadecimal digits vs bits
        params = [("id", id_), ("response", digest), ("nonce", nonce), ("redir", url), ("elapsedTime", int(1000 * (time.time() - start)))]
        target = "%s/.within.website/x/cmd/anubis/api/pass-challenge?%s" % (prefix, "&".join("%s=%s" % (key, urlencode(getUnicode(value), safe="", convall=True)) for key, value in params if value is not None))
    elif algorithm == "preact" and info and info.get("redir") and info.get("challenge"):
        infoMsg = "target is protected by Anubis bot-protection. sqlmap is going to solve its (preact) challenge"
        singleTimeLogMessage(infoMsg)

        time.sleep(int(info.get("difficulty") or 0) * 0.08 + 0.1)  # Note: server rejects responses that are faster than 'difficulty' * 80ms
        target = "%s&result=%s" % (info["redir"], hashlib.sha256(getBytes(info["challenge"])).hexdigest())
    else:
        if algorithm != "metarefresh":  # Note: handled by the (generic) refresh following (if accepted)
            singleTimeWarnMessage("target is protected by Anubis bot-protection with an unsupported challenge ('%s')" % algorithm)
        return False

    from lib.request.connect import Connect as Request

    with kb.locks.challenge:
        previous = dict((cookie.name, cookie.value) for cookie in conf.cj or [])
        pushValue(kb.choices.redirect)
        kb.choices.redirect = REDIRECTION.NO  # Note: clearance cookie comes with the (otherwise unneeded) redirect back

        try:
            code = Request.getPage(url=_urllib.parse.urljoin(url, target), silent=True, raise404=False, challenged=True)[2]
        finally:
            kb.choices.redirect = popValue()

    if code is None or code >= 400:
        singleTimeWarnMessage("Anubis challenge solution got rejected by the target (%s)" % code)
        return False

    # Note: cookie jar's (new) values are not being appended to the user provided cookie(s) while testing (see forgeHeaders())
    delimiter = conf.cookieDel or DEFAULT_COOKIE_DELIMITER

    for cookie in conf.cj or []:
        if previous.get(cookie.name) != cookie.value:
            def _(value):
                return value if re.search(r"(?:\A|[%s\s])%s=" % (re.escape(delimiter), re.escape(cookie.name)), value) else "%s%s %s=%s" % (value, delimiter, cookie.name, cookie.value)

            conf.httpHeaders = [(key, _(value) if key == HTTP_HEADER.COOKIE else value) for key, value in conf.httpHeaders]

            if PLACE.COOKIE in conf.parameters:
                conf.parameters[PLACE.COOKIE] = _(conf.parameters[PLACE.COOKIE])

    return True
