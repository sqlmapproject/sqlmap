#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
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
from lib.core.data import logger
from lib.core.enums import HTTP_HEADER
from lib.core.enums import PLACE
from lib.core.enums import REDIRECTION
from lib.core.settings import BROWSER_CANDIDATES
from lib.core.settings import BROWSER_CHALLENGE_REGEX
from lib.core.settings import BROWSER_CHALLENGE_TIMEOUT
from lib.core.settings import DEFAULT_COOKIE_DELIMITER
from lib.core.settings import IS_WIN
from lib.core.settings import MAX_ANUBIS_PROOF_OF_WORK_BITS
from lib.request.websocket import WebSocket
from lib.request.websocket import WebSocketException
from thirdparty.six.moves import http_cookiejar as _http_cookiejar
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

    if bits > MAX_ANUBIS_PROOF_OF_WORK_BITS:
        raise ValueError("too high difficulty")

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

def _adoptCookies(cookies):
    """
    Puts given (clearance) cookies into the user provided Cookie header(s), as cookie jar's (new) values are not being
    appended to those while testing (see forgeHeaders()), while without a cookie jar (i.e. '--drop-set-cookie') those
    are the only way to go
    """

    delimiter = conf.cookieDel or DEFAULT_COOKIE_DELIMITER

    for name, value in cookies:
        def _(header):
            retVal, count = re.subn(r"(?:\A|(?<=[%s\s]))%s=[^%s]*" % (re.escape(delimiter), re.escape(name), re.escape(delimiter)), lambda match: "%s=%s" % (name, value), header)
            return retVal if count else "%s%s %s=%s" % (header, delimiter, name, value)

        if any(key.upper() == HTTP_HEADER.COOKIE.upper() for key, _ in conf.httpHeaders):
            conf.httpHeaders = [(key, _(value_) if key.upper() == HTTP_HEADER.COOKIE.upper() else value_) for key, value_ in conf.httpHeaders]
        elif conf.cj is None:
            conf.httpHeaders.append((HTTP_HEADER.COOKIE, "%s=%s" % (name, value)))

        if PLACE.COOKIE in conf.parameters:
            conf.parameters[PLACE.COOKIE] = _(conf.parameters[PLACE.COOKIE])

            if name in (conf.paramDict or {}).get(PLACE.COOKIE, {}):    # Note: used as the original value (i.e. to be replaced) by the agent.payload()
                conf.paramDict[PLACE.COOKIE][name] = value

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
    except (TypeError, ValueError, KeyError, AttributeError, OverflowError, RuntimeError):   # Note: e.g. infinite 'difficulty' (OverflowError) or too deep nesting (RuntimeError)
        return False

    # Note: older versions (pre-v1.20) were using a plain string challenge (without an id)
    randomData, id_ = (challenge.get("randomData"), challenge.get("id")) if isinstance(challenge, dict) else (challenge, None)

    if algorithm in ("fast", "slow", "sha256") and randomData:
        infoMsg = "target is protected by Anubis bot-protection. sqlmap is going to solve its proof-of-work challenge (difficulty: %d)" % difficulty
        singleTimeLogMessage(infoMsg)

        start = time.time()
        try:
            nonce, digest = anubisProofOfWork(randomData, difficulty if algorithm == "sha256" else 4 * difficulty, raw=algorithm == "sha256")  # Note: hexadecimal digits vs bits
            params = [("id", id_), ("response", digest), ("nonce", nonce), ("redir", conf.url or url), ("elapsedTime", int(1000 * (time.time() - start)))]
            target = _urllib.parse.urljoin(url, "%s/.within.website/x/cmd/anubis/api/pass-challenge?%s" % (prefix, "&".join("%s=%s" % (key, urlencode(getUnicode(value), safe="", convall=True)) for key, value in params if value is not None)))
        except Exception as ex:
            # malformed challenge data (e.g. invalid hex randomData or an impossible difficulty) must not
            # abort the request/scan - it simply is not a solvable Anubis challenge
            singleTimeWarnMessage("target sent a malformed Anubis challenge ('%s')" % getUnicode(ex))
            return False
    elif algorithm == "preact" and isinstance(info, dict) and info.get("redir") and info.get("challenge"):
        infoMsg = "target is protected by Anubis bot-protection. sqlmap is going to solve its (preact) challenge"
        singleTimeLogMessage(infoMsg)

        try:
            time.sleep(min(int(info.get("difficulty") or 0) * 0.08 + 0.1, BROWSER_CHALLENGE_TIMEOUT))  # Note: server rejects responses that are faster than 'difficulty' * 80ms
            target = _urllib.parse.urljoin(url, "%s&result=%s" % (info["redir"], hashlib.sha256(getBytes(info["challenge"])).hexdigest()))
        except Exception as ex:
            singleTimeWarnMessage("target sent a malformed Anubis challenge ('%s')" % getUnicode(ex))
            return False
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
            code = Request.getPage(url=target, direct=True, silent=True, raise404=False, challenged=True)[2]  # Note: 'direct' as otherwise target's own (GET/POST) parameters would be appended
        finally:
            kb.choices.redirect = popValue()

    if code is None or code >= 400:
        singleTimeWarnMessage("Anubis challenge solution got rejected by the target (%s)" % code)
        return False

    _adoptCookies((cookie.name, cookie.value) for cookie in conf.cj or [] if previous.get(cookie.name) != cookie.value)

    return True

def isBrowserChallenge(page, headers=None):
    """
    Returns True for a (JavaScript) anti-bot challenge that (only) a real browser can pass (e.g. Cloudflare's 'Just a moment...')

    >>> isBrowserChallenge('<html><head><title>Just a moment...</title>')
    True
    >>> isBrowserChallenge('foobar', {'cf-mitigated': 'challenge'})
    True
    >>> isBrowserChallenge('<html><head><title>Just a moment</title>')
    False
    """

    return any((_ or "").strip().lower() == "challenge" for _ in ((headers or {}).get("cf-mitigated"), (headers or {}).get("x-vercel-mitigated"))) or re.search(BROWSER_CHALLENGE_REGEX, page or "") is not None

def findBrowser():
    """
    Returns the path of a locally installed Chrome/Chromium (based) browser (if any)
    """

    for candidate in BROWSER_CANDIDATES:
        candidate = os.path.expandvars(candidate)
        if os.path.isabs(candidate):
            if os.path.isfile(candidate):
                return candidate
        else:
            for directory in os.environ.get("PATH", "").split(os.pathsep):
                path = os.path.join(directory, "%s%s" % (candidate, ".exe" if IS_WIN else ""))
                if os.path.isfile(path) and os.access(path, os.X_OK):
                    return path

def solveBrowser(page, headers, url):
    """
    Passes the (JavaScript) anti-bot challenge inside a locally installed (headless) Chrome/Chromium, driven over the
    DevTools protocol (Reference: https://chromedevtools.github.io/devtools-protocol/), and adopts the resulting
    (clearance) cookies, together with the browser's User-Agent (as those are usually bound together). Returns True
    on success
    """

    if not isBrowserChallenge(page, headers):
        return False

    if not conf.browser:
        singleTimeWarnMessage("target is serving a JavaScript anti-bot challenge (e.g. Cloudflare). You are advised to rerun with switch '--browser'")
        return False

    start = time.time()

    with kb.locks.challenge:
        if kb.browserFailed:
            return False

        if (kb.browserSolved or 0) > start:     # Note: solved by another thread in the meantime
            return True

        start = time.time()
        url = conf.url or url  # Note: original (i.e. payload-free) URL
        infoMsg = "target is serving a JavaScript anti-bot challenge. sqlmap is going to pass it inside a (headless) browser"
        logger.info(infoMsg)

        directory = tempfile.mkdtemp(prefix="sqlmapbrowser")
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()

        args = [kb.browserPath, "--headless=new", "--remote-debugging-port=%d" % port, "--user-data-dir=%s" % directory, "--no-first-run", "--no-default-browser-check", "--disable-quic", "--ignore-certificate-errors", "--window-size=1366,768", "--disable-background-networking", "--disable-component-update", "--component-updater=url-source=http://127.0.0.1:9/", "--disable-default-apps", "--disable-extensions", "--disable-sync", "--disable-domain-reliability", "--disable-client-side-phishing-detection", "--disable-breakpad", "--no-pings", "--metrics-recording-only", "--password-store=basic", "--use-mock-keychain", "--disable-features=NetworkTimeServiceQuerying,CertificateTransparencyComponentUpdater,OptimizationHints,MediaRouter,Translate,AutofillServerCommunication", "about:blank"]   # Note: no browser's own (i.e. non-target) traffic, nor (blocking) prompts of a system keychain
        if conf.proxy:
            args.append("--proxy-server=%s" % conf.proxy)   # Note: same egress IP address (as clearance is usually bound to it)
        if not conf.http2:
            args.append("--disable-http2")  # Note: same HTTP protocol version as sqlmap (e.g. Anubis' policy rules can differ between those)
        if not IS_WIN and hasattr(os, "geteuid") and os.geteuid() == 0:
            args.append("--no-sandbox")

        devnull = open(os.devnull, "w")
        process, ws = None, WebSocket()
        cookies, ua, target = None, None, None

        try:
            opener = _urllib.request.build_opener(_urllib.request.ProxyHandler({}))

            for _ in range(2):          # Note: browser can occasionally crash at its start (e.g. busy machine)
                process = subprocess.Popen(args, stdout=devnull, stderr=devnull)

                while not target and time.time() - start < BROWSER_CHALLENGE_TIMEOUT and process.poll() is None:
                    try:
                        target = [_ for _ in json.loads(opener.open("http://127.0.0.1:%d/json/list" % port, timeout=1).read().decode("utf8")) if _.get("type") == "page"][0]["webSocketDebuggerUrl"]
                    except (IOError, ValueError, IndexError, KeyError):
                        time.sleep(0.5)

                if target or process.poll() is None:
                    break

            if not target:
                raise WebSocketException("unable to connect to the browser's DevTools")

            ws.settimeout(BROWSER_CHALLENGE_TIMEOUT)
            ws.connect(target)
            counter = [0]

            def call(method, **params):
                counter[0] += 1
                ws.send(json.dumps({"id": counter[0], "method": method, "params": params}))
                while True:
                    message = json.loads(ws.recv())
                    if message.get("id") == counter[0]:
                        if "error" in message:
                            raise WebSocketException(message["error"].get("message"))
                        return message.get("result") or {}

            def evaluate(expression):
                return (call("Runtime.evaluate", expression=expression, returnByValue=True).get("result") or {}).get("value")

            ua = re.sub(r"HeadlessChrome", "Chrome", evaluate("navigator.userAgent") or "")
            call("Network.setUserAgentOverride", userAgent=ua)
            call("Page.navigate", url=url)

            while time.time() - start < BROWSER_CHALLENGE_TIMEOUT:
                time.sleep(1)
                try:
                    content = evaluate("document.readyState + document.documentElement.outerHTML") or ""
                except WebSocketException:     # Note: e.g. 'Execution context was destroyed' (in the middle of navigation)
                    continue

                if content.startswith("complete") and not isBrowserChallenge(content):
                    cookies = call("Network.getCookies", urls=[url]).get("cookies") or []
                    break
        except (WebSocketException, socket.error, OSError, ValueError) as ex:
            logger.debug("problem occurred while using the browser ('%s')" % getUnicode(ex))
        finally:
            ws.close()
            if process is not None and process.poll() is None:
                process.terminate()
                for _ in range(50):
                    if process.poll() is not None:
                        break
                    time.sleep(0.1)
                else:
                    process.kill()
            devnull.close()
            shutil.rmtree(directory, ignore_errors=True)

        if cookies is None:
            kb.browserFailed = True
            if target:
                singleTimeWarnMessage("sqlmap was not able to pass the anti-bot challenge inside the browser (e.g. interactive CAPTCHA)")
            else:
                singleTimeWarnMessage("sqlmap was not able to start the browser ('%s')" % kb.browserPath)
            return False

        for cookie in cookies:
            if conf.cj is not None:
                domain = cookie.get("domain") or ""
                expires = int(cookie.get("expires") or -1)
                conf.cj.set_cookie(_http_cookiejar.Cookie(0, cookie["name"], cookie["value"], None, False, domain, domain.startswith('.'), domain.startswith('.'), cookie.get("path") or '/', True, cookie.get("secure", False), expires if expires > 0 else None, expires <= 0, None, None, {}))

        _adoptCookies((cookie["name"], cookie["value"]) for cookie in cookies)

        if ua:
            conf.httpHeaders = [(key, ua if key.upper() == HTTP_HEADER.USER_AGENT.upper() else value) for key, value in conf.httpHeaders]
            conf.agent = ua if conf.agent else conf.agent
            if PLACE.USER_AGENT in conf.parameters:
                conf.parameters[PLACE.USER_AGENT] = ua
            singleTimeLogMessage("sqlmap is going to use browser's HTTP User-Agent header value '%s' from now on" % ua)

        logger.info("browser passed the anti-bot challenge (cookie(s): %s)" % ", ".join("'%s'" % cookie["name"] for cookie in cookies))
        kb.browserSolved = time.time()

    return True
