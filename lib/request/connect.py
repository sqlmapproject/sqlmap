#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import binascii
import calendar
import email.utils
import inspect
import io
import logging
import os
import random
import re
import socket
import string
import struct
import sys
import time
import traceback

from lib.request import antibot
from lib.request import websocket
from lib.request import authrefresh
from lib.request.websocket import WebSocketException

from lib.core.agent import agent
from lib.core.common import asciifyUrl
from lib.core.common import calculateDeltaSeconds
from lib.core.common import checkFile
from lib.core.common import checkSameHost
from lib.core.common import chunkSplitPostData
from lib.core.common import clearConsoleLine
from lib.core.common import dataToStdout
from lib.core.common import escapePostHintValue
from lib.core.common import evaluateCode
from lib.core.common import extractRegexResult
from lib.core.common import filterNone
from lib.core.common import findMultipartPostBoundary
from lib.core.common import getCurrentThreadData
from lib.core.common import getHeader
from lib.core.common import getHostHeader
from lib.core.common import getRequestHeader
from lib.core.common import getSafeExString
from lib.core.common import getTechnique
from lib.core.common import incrementCounter
from lib.core.common import isCsrfHeader
from lib.core.common import isDigit
from lib.core.common import listToStrValue
from lib.core.common import logHTTPTraffic
from lib.core.common import openFile
from lib.core.common import padPostBody
from lib.core.common import popValue
from lib.core.common import parseJson
from lib.core.common import pushValue
from lib.core.common import randomizeParameterValue
from lib.core.common import randomInt
from lib.core.common import randomStr
from lib.core.common import readInput
from lib.core.common import removeReflectiveValues
from lib.core.common import safeVariableNaming
from lib.core.common import singleTimeLogMessage
from lib.core.common import singleTimeWarnMessage
from lib.core.common import stdev
from lib.core.common import unArrayizeValue
from lib.core.common import unsafeVariableNaming
from lib.core.common import urldecode
from lib.core.common import urlencode
from lib.core.common import wasLastResponseDelayed
from lib.core.compat import patchHeaders
from lib.core.compat import xrange
from lib.core.convert import encodeBase64
from lib.core.convert import getBytes
from lib.core.convert import getText
from lib.core.convert import getUnicode
from lib.core.convert import htmlUnescape
from lib.core.data import cmdLineOptions
from lib.core.data import conf
from lib.core.data import kb
from lib.core.data import logger
from lib.core.datatype import AttribDict
from lib.core.decorators import stackedmethod
from lib.core.dicts import POST_HINT_CONTENT_TYPES
from lib.core.enums import ADJUST_TIME_DELAY
from lib.core.enums import AUTH_TYPE
from lib.core.enums import CUSTOM_LOGGING
from lib.core.enums import HINT
from lib.core.enums import HTTP_HEADER
from lib.core.enums import HTTPMETHOD
from lib.core.enums import NULLCONNECTION
from lib.core.enums import PAYLOAD
from lib.core.enums import PLACE
from lib.core.enums import POST_HINT
from lib.core.enums import REDIRECTION
from lib.core.enums import WEB_PLATFORM
from lib.core.exception import SqlmapCompressionException
from lib.core.exception import SqlmapConnectionException
from lib.core.exception import SqlmapGenericException
from lib.core.exception import SqlmapMissingDependence
from lib.core.exception import SqlmapSkipTargetException
from lib.core.exception import SqlmapSyntaxException
from lib.core.exception import SqlmapTokenException
from lib.core.exception import SqlmapValueException
from lib.core.settings import ASTERISK_MARKER
from lib.core.settings import BOUNDARY_BACKSLASH_MARKER
from lib.core.settings import DEFAULT_CONTENT_TYPE
from lib.core.settings import DEFAULT_COOKIE_DELIMITER
from lib.core.settings import DEFAULT_GET_POST_DELIMITER
from lib.core.settings import DEFAULT_USER_AGENT
from lib.core.settings import EVALCODE_ENCODED_PREFIX
from lib.core.settings import HTTP_ACCEPT_ENCODING_HEADER_VALUE
from lib.core.settings import HTTP_ZSTD_AVAILABLE
from lib.core.settings import HTTP_ACCEPT_HEADER_VALUE
from lib.core.settings import IDENTIFICATOR_CHAR_MARKER
from lib.core.settings import IS_WIN
from lib.core.settings import JAVASCRIPT_HREF_REGEX
from lib.core.settings import LARGE_READ_TRIM_MARKER
from lib.core.settings import LIVE_COOKIES_TIMEOUT
from lib.core.settings import MAX_CONNECTION_READ_SIZE
from lib.core.settings import MAX_CONNECTIONS_REGEX
from lib.core.settings import MAX_CONNECTION_TOTAL_SIZE
from lib.core.settings import MAX_CONSECUTIVE_CONNECTION_ERRORS
from lib.core.settings import MAX_JITTER_SPIKE_TIME
from lib.core.settings import MAX_REFRESH_DELAY
from lib.core.settings import MAX_REPRODUCED_FAILURES
from lib.core.settings import JITTER_SIGMAS
from lib.core.settings import JITTER_SPIKE_CHANCE
from lib.core.settings import JITTER_JUNK_RESPONSES
from lib.core.settings import META_REFRESH_REGEX
from lib.core.settings import MAX_TIME_RESPONSES
from lib.core.settings import MIN_TIME_RESPONSES
from lib.core.settings import PAYLOAD_DELIMITER
from lib.core.settings import PERMISSION_DENIED_REGEX
from lib.core.settings import PLAIN_TEXT_CONTENT_TYPE
from lib.core.settings import RANDOM_INTEGER_MARKER
from lib.core.settings import RANDOM_STRING_MARKER
from lib.core.settings import RATE_LIMIT_DEFAULT_DELAY
from lib.core.settings import RATE_LIMIT_DELAY_DECAY
from lib.core.settings import RATE_LIMIT_INITIAL_DELAY
from lib.core.settings import RATE_LIMIT_MAX_DELAY
from lib.core.settings import RATE_LIMIT_MAX_RETRIES
from lib.core.settings import RATE_LIMIT_PAGE_REGEX
from lib.core.settings import TARGET_RECOVERY_DELAYS
from lib.core.settings import TEXT_CONTENT_TYPE_REGEX
from lib.core.settings import TOO_MANY_REQUESTS_HTTP_CODE
from lib.core.settings import UNENCODED_ORIGINAL_VALUE
from lib.core.settings import UNICODE_ENCODING
from lib.core.settings import URI_HTTP_HEADER
from lib.core.settings import WARN_TIME_STDEV
from lib.core.settings import WEBSOCKET_INITIAL_TIMEOUT
from lib.core.settings import YUGE_FACTOR
from lib.request.basic import decodePage
from lib.request.basic import forgeHeaders
from lib.request.basic import processResponse
from lib.request.comparison import comparison
from lib.request.direct import direct
from lib.request.methodrequest import MethodRequest
from lib.utils.grpcweb import decodeResponse as grpcDecodeResponse
from lib.utils.grpcweb import encodeBody as grpcEncodeBody
from lib.utils.safe2bin import safecharencode
from lib.utils.sqllint import checkSanity
from thirdparty import six
from collections import OrderedDict
from thirdparty.six import unichr as _unichr
from thirdparty.six.moves import http_client as _http_client
from thirdparty.six.moves import urllib as _urllib
from thirdparty.socks.socks import ProxyError

class Connect(object):
    """
    This class defines methods used to perform HTTP requests
    """

    @staticmethod
    def _getPageProxy(**kwargs):
        try:
            if (len(inspect.stack()) > sys.getrecursionlimit() // 2):   # Note: https://github.com/sqlmapproject/sqlmap/issues/4525
                warnMsg = "unable to connect to the target URL"
                raise SqlmapConnectionException(warnMsg)
        except (TypeError, UnicodeError):
            pass

        try:
            return Connect.getPage(**kwargs)
        except RuntimeError:
            return None, None, None

    @staticmethod
    def _retryProxy(**kwargs):
        threadData = getCurrentThreadData()
        threadData.retriesCount += 1

        if conf.proxyList and threadData.retriesCount >= conf.retries and not kb.locks.handlers.locked():
            warnMsg = "changing proxy"
            logger.warning(warnMsg)

            conf.proxy = None
            threadData.retriesCount = 0

            setHTTPHandlers()

        if kb.testMode and kb.previousMethod == PAYLOAD.METHOD.TIME:
            # timed based payloads can cause web server unresponsiveness
            # if the injectable piece of code is some kind of JOIN-like query
            warnMsg = "most likely the web server instance hasn't recovered yet "
            warnMsg += "from the previous time-based payload. If the problem "
            warnMsg += "persists please wait for a few minutes and rerun "
            warnMsg += "without flag 'T' in option '--technique' "
            warnMsg += "(e.g. '--flush-session --technique=BEUS') or try to "
            warnMsg += "lower the value of option '--time-sec' (e.g. '--time-sec=2')"
            singleTimeWarnMessage(warnMsg)

        elif kb.originalPage is None:
            if conf.tor:
                warnMsg = "please make sure that you have "
                warnMsg += "Tor installed and running so "
                warnMsg += "you can successfully use "
                warnMsg += "switch '--tor' "
                if IS_WIN:
                    warnMsg += "(e.g. 'https://www.torproject.org/download/')"
                else:
                    warnMsg += "(e.g. 'https://help.ubuntu.com/community/Tor')"
            else:
                warnMsg = "if the problem persists please check that the provided "
                warnMsg += "target URL is reachable"

                items = []
                if not conf.randomAgent:
                    items.append("switch '--random-agent'")
                if not any((conf.proxy, conf.proxyFile, conf.tor)):
                    items.append("proxy switches ('--proxy', '--proxy-file'...)")
                if items:
                    warnMsg += ". In case that it is, "
                    warnMsg += "you can try to rerun with "
                    warnMsg += " and/or ".join(items)

            singleTimeWarnMessage(warnMsg)

        elif conf.threads > 1:
            warnMsg = "if the problem persists please try to lower "
            warnMsg += "the number of used threads (option '--threads')"
            singleTimeWarnMessage(warnMsg)

        kwargs['retrying'] = True
        return Connect._getPageProxy(**kwargs)

    @staticmethod
    def _parseRetryAfter(responseHeaders):
        """
        Parses a 'Retry-After' response header (RFC 7231 delta-seconds or an HTTP-date) into a number
        of seconds to wait, or None when it is absent or unparseable.
        """

        value = (responseHeaders.get(HTTP_HEADER.RETRY_AFTER) if responseHeaders else None) or ""
        value = value.strip()

        try:
            if value.isdigit():
                return float(value)

            parsed = email.utils.parsedate(value)
            return max(0.0, calendar.timegm(parsed) - time.time()) if parsed else None
        except (ValueError, OverflowError):     # Note: e.g. superscript digit(s) or an out-of-range year
            return None

    @staticmethod
    def _parseRateLimitReset(responseHeaders):
        """
        Parses a '(X-)RateLimit-Reset' response header (delta-seconds or an epoch timestamp, as used by
        e.g. GitHub) into a number of seconds to wait, or None when it is absent or unparseable.
        """

        value = ((responseHeaders.get("RateLimit-Reset") or responseHeaders.get("X-RateLimit-Reset")) if responseHeaders else None) or ""
        value = value.strip()

        try:
            value = float(value) if value.isdigit() else None
        except ValueError:      # Note: e.g. superscript digit(s)
            value = None

        if value is None:
            return None

        return max(0.0, value - time.time()) if value > 10 ** 9 else value

    @staticmethod
    def _isCoolOffPage(page):
        """
        Returns True for a (soft) rate-limiting "cool off" page (e.g. 'Too many requests. Please slow down'),
        unless the original page itself carries the same marker (i.e. it is the regular content)
        """

        def _(page):  # Note: only the title/headings (or a short non-HTML response) count, so a regular page merely reflecting (e.g. dumped) content can't trigger it
            page = page or ""
            text = " ".join(re.findall(r"(?is)<(?:title|h[1-3])\b[^<>]*>(.*?)</", page[:page.rfind("</") + 2])) if '<' in page else page[:1024]
            return re.search(RATE_LIMIT_PAGE_REGEX, text) is not None

        return _(page) and not _(kb.originalPage)

    @staticmethod
    def _rateLimitRetry(responseHeaders, code, **kwargs):
        """
        Handles a rate-limited response by honoring its 'Retry-After' (capped), adaptively raising the
        inter-request delay so subsequent requests self-throttle under the limit, then re-issuing the
        request. Returns the retried (page, headers, code) or None when the retry budget is exhausted,
        so the caller can surface the rate-limited response as-is.
        """

        threadData = getCurrentThreadData()
        if threadData.retriesCount >= max(conf.retries, RATE_LIMIT_MAX_RETRIES) or kb.threadException:
            return None

        retryAfter = Connect._parseRetryAfter(responseHeaders)
        if retryAfter is None:
            retryAfter = Connect._parseRateLimitReset(responseHeaders)

        # exponential backoff (e.g. 1, 2, 4, 8,... seconds) when the target doesn't say how long to cool off
        backoff = min(retryAfter if retryAfter is not None else RATE_LIMIT_DEFAULT_DELAY * 2 ** threadData.retriesCount, RATE_LIMIT_MAX_DELAY)

        # auto-throttle (once per cool-off event, not per thread or retry): double the inter-request delay, which then
        # decays back on each regular response (see getPage()), so the pace settles just under the target's limit. The
        # user-set '--delay' is the floor that is never undercut
        now = time.time()
        if threadData.retriesCount == 0 and now >= (kb.get("rateLimitUntil") or 0):
            if kb.get("rateLimitFloor") is None:
                kb.rateLimitFloor = conf.delay or 0
            conf.delay = min(RATE_LIMIT_MAX_DELAY, max(2 * (conf.delay or 0), RATE_LIMIT_INITIAL_DELAY))

        # shared cool-off window, so the other threads hold off too (instead of hammering the target in the meantime)
        kb.rateLimitUntil = max(kb.get("rateLimitUntil") or 0, now + backoff)

        singleTimeWarnMessage("target appears to be rate-limiting requests. sqlmap is backing off accordingly (consider raising the value of option '--delay' or lowering the value of option '--threads')")
        logger.debug("rate-limited (HTTP %d)%s; sleeping %.1f second(s), inter-request delay now %.1f second(s)" % (code, " honoring 'Retry-After'" if retryAfter is not None else "", backoff, conf.delay))

        _ = time.time()
        time.sleep(max(0, kb.rateLimitUntil - time.time()))
        threadData.excludedTime += calculateDeltaSeconds(_)
        return Connect._retryProxy(**kwargs)

    @staticmethod
    def _failureType(page, code, incomplete=False):
        """
        Returns the kind of a response that could be a result of a temporary problem (e.g. overloaded server)
        """

        retVal = None

        if (kb.originalPage is None or code != kb.originalCode) and ((code or 0) >= _http_client.INTERNAL_SERVER_ERROR or code == _http_client.REQUEST_TIMEOUT):
            retVal = code
        elif incomplete:
            retVal = "incomplete"
        elif not page and (code == kb.originalCode if kb.originalPage else kb.originalPage is None and code == _http_client.OK):
            retVal = "empty"

        return retVal

    @staticmethod
    def checkInband(payload=None):
        """
        Makes sure (after a failed retrieval) that the first successful in-band (i.e. error-based or UNION query) payload,
        being remembered by the previous calls, still works. Returns False if the retrieval should be repeated
        """

        technique = getTechnique()

        if kb.testMode or kb.bruteMode:
            return True
        elif payload is not None:
            kb.knownAnswers.setdefault(technique, payload)
            return True
        elif technique not in kb.knownAnswers:
            return True

        def check():
            threadData = getCurrentThreadData()
            page, headers, _ = Connect.queryPage(kb.knownAnswers[technique], content=True, raise404=False)
            incrementCounter(technique)

            candidates = [page, listToStrValue(headers.values()) if headers else None]
            candidates.extend(_[-1] for _ in (threadData.lastHTTPError, threadData.lastRedirectMsg) if _ and _[0] == threadData.lastRequestUID)

            return any(kb.chars.start.lower() in getUnicode(_ or "").lower() for _ in candidates)

        return Connect.checkTarget(check)

    @staticmethod
    def checkTarget(check):
        """
        Makes sure that the target still gives a known answer. Returns False if it had to be waited for (i.e. results
        obtained in the meantime can't be trusted), while an exception is being raised if it didn't recover at all
        """

        if check():
            kb.targetLost = False
            return True

        if not kb.targetLost:
            singleTimeWarnMessage("target stopped giving the expected answers (e.g. outage or expired session). sqlmap is going to wait for it to recover")

            for delay in TARGET_RECOVERY_DELAYS:
                time.sleep(delay)
                if not kb.threadContinue:
                    break
                elif check():
                    kb.reproducedFailures.clear()
                    return False

        kb.targetLost = True
        raise SqlmapConnectionException("target does not give the expected answers any more (e.g. expired session or blocked access). Please check it and rerun to continue")

    @staticmethod
    def _connReadProxy(conn):
        parts = []
        kb.respTruncated = False

        if not kb.dnsMode and conn:
            headers = conn.info()
            if kb.pageCompress and headers and hasattr(headers, "getheader") and (headers.getheader(HTTP_HEADER.CONTENT_ENCODING, "").lower() in ("gzip", "deflate") or "text" not in headers.getheader(HTTP_HEADER.CONTENT_TYPE, "").lower()):
                part = conn.read(MAX_CONNECTION_TOTAL_SIZE)
                if len(part) == MAX_CONNECTION_TOTAL_SIZE:
                    warnMsg = "large compressed response detected. Disabling compression"
                    singleTimeWarnMessage(warnMsg)
                    kb.pageCompress = False
                    raise SqlmapCompressionException
                parts.append(part)
            else:
                while True:
                    if not conn:
                        break
                    else:
                        try:
                            part = conn.read(MAX_CONNECTION_READ_SIZE)
                        except AssertionError:
                            part = b""

                    if len(part) == MAX_CONNECTION_READ_SIZE:
                        warnMsg = "large response detected. This could take a while"
                        singleTimeWarnMessage(warnMsg)
                        part = re.sub(getBytes(r"(?si)%s.+?%s" % (kb.chars.stop, kb.chars.start)), getBytes("%s%s%s" % (kb.chars.stop, LARGE_READ_TRIM_MARKER, kb.chars.start)), part)
                        parts.append(part)
                        kb.respTruncated = True  # response exceeded the read cap and was trimmed (signal for chunked UNION dumping)
                    else:
                        parts.append(part)
                        break

                    if sum(len(_) for _ in parts) > MAX_CONNECTION_TOTAL_SIZE:
                        warnMsg = "response too large. Automatically trimming it"
                        singleTimeWarnMessage(warnMsg)
                        kb.respTruncated = True
                        break

        if conf.yuge:
            parts = YUGE_FACTOR * parts

        retVal = b"".join(parts)

        return retVal

    @staticmethod
    def getPage(**kwargs):
        """
        This method connects to the target URL or proxy and returns
        the target URL page content
        """

        if conf.offline:
            return None, None, None

        url = kwargs.get("url", None) or conf.url
        get = kwargs.get("get", None)
        post = kwargs.get("post", None)
        method = kwargs.get("method", None)
        cookie = kwargs.get("cookie", None)
        ua = kwargs.get("ua", None) or conf.agent
        referer = kwargs.get("referer", None) or conf.referer
        host = kwargs.get("host", None)
        direct_ = kwargs.get("direct", False)
        multipart = kwargs.get("multipart", None)
        silent = kwargs.get("silent", False)
        raise404 = kwargs.get("raise404", True)
        timeout = kwargs.get("timeout", None) or conf.timeout
        auxHeaders = kwargs.get("auxHeaders", None)
        response = kwargs.get("response", False)
        ignoreTimeout = kwargs.get("ignoreTimeout", False) or kb.ignoreTimeout or conf.ignoreTimeouts
        refreshing = kwargs.get("refreshing", False)
        retrying = kwargs.get("retrying", False)
        crawling = kwargs.get("crawling", False)
        checking = kwargs.get("checking", False)
        skipRead = kwargs.get("skipRead", False)
        finalCode = kwargs.get("finalCode", False)
        chunked = kwargs.get("chunked", False) or conf.chunked

        threadData = getCurrentThreadData()
        start = time.time()

        if isinstance(conf.delay, (int, float)) and conf.delay > 0:
            time.sleep(conf.delay)

        if (kb.get("rateLimitUntil") or 0) > time.time():  # i.e. another thread hit the rate limit
            time.sleep(max(0, kb.rateLimitUntil - time.time()))

        threadData.excludedTime += calculateDeltaSeconds(start)     # Note: (inter-request) waiting is not a response time (e.g. for time-based SQLi)
        start, excludedTime = time.time(), threadData.excludedTime

        with kb.locks.request:
            kb.requestCounter += 1
            threadData.lastRequestUID = requestUID = kb.requestCounter

            if conf.proxyFreq:
                if kb.requestCounter % conf.proxyFreq == 0:
                    conf.proxy = None

                    warnMsg = "changing proxy"
                    logger.warning(warnMsg)

                    setHTTPHandlers()

        if conf.dummy:
            page, headers, code = randomStr(int(randomInt()), alphabet=[_unichr(_) for _ in xrange(256)]), None, None
            threadData.lastPage = page
            threadData.lastCode = code
            return page, headers, code

        # Simulated jitter (--jitter=N, testing): ~1 in N requests is perturbed to stress the time-/
        # boolean-based blind jitter defenses. Half the fired events add realistic response LATENCY
        # (Gaussian jitter across low->high noise, or an occasional heavy-tailed spike) and let the
        # genuine request proceed; the other half short-circuit with a transient "junk" response
        # (gateway 5xx, rate-limit, a same-HTTP-code interstitial/maintenance page, or an empty body).
        if conf.jitter and randomInt() % conf.jitter == 0:
            if randomInt() % 2 == 0:
                if random.random() < JITTER_SPIKE_CHANCE:
                    time.sleep(random.uniform(MAX_JITTER_SPIKE_TIME / 2.0, MAX_JITTER_SPIKE_TIME))  # heavy-tailed spike
                else:
                    time.sleep(abs(random.gauss(0, random.choice(JITTER_SIGMAS))))  # continuous jitter
                # NOTE: falls through to the genuine request, which now carries the injected latency
            else:
                page, code = random.choice(JITTER_JUNK_RESPONSES)
                headers = None
                threadData.lastPage = page
                threadData.lastCode = code
                return page, headers, code

        if conf.liveCookies:
            with kb.locks.liveCookies:
                if not checkFile(conf.liveCookies, raiseOnError=False) or os.path.getsize(conf.liveCookies) == 0:
                    warnMsg = "[%s] [WARNING] live cookies file '%s' is empty or non-existent. Waiting for timeout (%d seconds)" % (time.strftime("%X"), conf.liveCookies, LIVE_COOKIES_TIMEOUT)
                    dataToStdout(warnMsg)

                    valid = False
                    for _ in xrange(LIVE_COOKIES_TIMEOUT):
                        if checkFile(conf.liveCookies, raiseOnError=False) and os.path.getsize(conf.liveCookies) > 0:
                            valid = True
                            break
                        else:
                            dataToStdout('.')
                            time.sleep(1)

                    dataToStdout("\n")

                    if not valid:
                        errMsg = "live cookies file '%s' is still empty or non-existent after %d seconds" % (conf.liveCookies, LIVE_COOKIES_TIMEOUT)
                        raise SqlmapValueException(errMsg)

                with openFile(conf.liveCookies) as f:
                    live = re.sub(r"(?i)\ACookie:\s*", "", f.read().strip())

                # Note: (live) values are taken, except for the cookie(s) currently carrying the payload (i.e. differing from the original value)
                delimiter = conf.cookieDel or DEFAULT_COOKIE_DELIMITER
                original = conf.paramDict.get(PLACE.COOKIE) or {}
                for part in (cookie or "").split(delimiter):
                    name, _, value = part.strip().partition('=')
                    if name in original and value != original[name]:
                        regex = r"(\A|(?<=[%s\s]))%s=[^%s]*" % (re.escape(delimiter), re.escape(name), re.escape(delimiter))
                        live = re.sub(regex, lambda match: "%s=%s" % (name, value), live) if re.search(regex, live) else "%s%s %s=%s" % (live, delimiter, name, value)

                cookie = live

        if multipart:
            post = multipart
        else:
            if not post:
                chunked = False

            elif chunked:
                post = chunkSplitPostData(post)

        webSocket = url.lower().startswith("ws")

        if not _urllib.parse.urlsplit(url).netloc:
            url = _urllib.parse.urljoin(conf.url, url)

        # flag to know if we are dealing with the same target host
        target = checkSameHost(url, conf.url) and not kwargs.get("downgraded", False)

        if not retrying:
            # Reset the number of connection retries
            threadData.retriesCount = 0

        # fix for known issue when urllib2 just skips the other part of provided
        # url split with space char while urlencoding it in the later phase
        url = url.replace(" ", "%20")

        if "://" not in url:
            url = "http://%s" % url

        conn = None
        threadData.lastIncomplete = False
        page = None
        code = None
        status = None

        _ = _urllib.parse.urlsplit(url)
        requestMsg = u"HTTP request [#%d]:\r\n%s " % (threadData.lastRequestUID, method or (HTTPMETHOD.POST if post is not None else HTTPMETHOD.GET))
        requestMsg += getUnicode(("%s%s" % (_.path or "/", ("?%s" % _.query) if _.query else "")) if not any((refreshing, crawling, checking)) else url)
        responseMsg = u"HTTP response "
        requestHeaders = u""
        responseHeaders = None
        logHeaders = u""
        skipLogTraffic = False
        authRetry = False
        authVersion = None

        raise404 = raise404 and not kb.ignoreNotFound

        # support for non-latin (e.g. cyrillic) URLs as urllib/urllib2 doesn't
        # support those by default
        url = asciifyUrl(url)

        try:
            socket.setdefaulttimeout(timeout)

            if direct_:
                if '?' in url:
                    url, params = url.split('?', 1)
                    params = urlencode(params)
                    url = "%s?%s" % (url, params)

            elif any((refreshing, crawling, checking)):
                pass

            elif target:
                if conf.forceSSL:
                    url = re.sub(r"(?i)\A(http|ws):", r"\g<1>s:", url)
                    url = re.sub(r"(?i):80(?=[/?#]|\Z)", ":443", url)

                if PLACE.GET in conf.parameters and not get:
                    get = conf.parameters[PLACE.GET]

                    if not conf.skipUrlEncode:
                        get = urlencode(get, safe="%%&=-_%s" % (conf.paramDel or ""), limit=True)

                if get:
                    if conf.skipUrlEncode:  # Note: (raw) spaces, control and non-ASCII characters can't be a part of the request line
                        get = _urllib.parse.quote(getBytes(get), safe=string.punctuation)

                    if '?' in url:
                        url = "%s%s%s" % (url, DEFAULT_GET_POST_DELIMITER, get)
                        requestMsg += "%s%s" % (DEFAULT_GET_POST_DELIMITER, get)
                    else:
                        url = "%s?%s" % (url, get)
                        requestMsg += "?%s" % get

                if PLACE.POST in conf.parameters and not post and method != HTTPMETHOD.GET:
                    post = conf.parameters[PLACE.POST]

            elif get:
                url = "%s?%s" % (url, get)
                requestMsg += "?%s" % get

            requestMsg += " %s" % _http_client.HTTPConnection._http_vsn_str

            # Prepare HTTP headers
            headers = forgeHeaders({HTTP_HEADER.COOKIE: cookie, HTTP_HEADER.USER_AGENT: ua, HTTP_HEADER.REFERER: referer, HTTP_HEADER.HOST: target and (host or getHeader(dict(conf.httpHeaders), HTTP_HEADER.HOST)) or getHostHeader(url)}, base=None if target else {})
            # WebSocket builds its own default Host, but must preserve explicit overrides.
            customWsHost = webSocket and bool(host or getHeader(dict(conf.httpHeaders), HTTP_HEADER.HOST) or getHeader(auxHeaders, HTTP_HEADER.HOST) is not None)

            if HTTP_HEADER.COOKIE in headers:
                cookie = headers[HTTP_HEADER.COOKIE]

            if kb.authHeader and target:
                headers[HTTP_HEADER.AUTHORIZATION] = kb.authHeader

            if kb.proxyAuthHeader:
                headers[HTTP_HEADER.PROXY_AUTHORIZATION] = kb.proxyAuthHeader

            if not conf.requestFile or not target:
                if not getHeader(headers, HTTP_HEADER.ACCEPT):
                    headers[HTTP_HEADER.ACCEPT] = HTTP_ACCEPT_HEADER_VALUE

                if not getHeader(headers, HTTP_HEADER.ACCEPT_ENCODING):
                    headers[HTTP_HEADER.ACCEPT_ENCODING] = HTTP_ACCEPT_ENCODING_HEADER_VALUE if kb.pageCompress else "identity"

            elif conf.requestFile and getHeader(headers, HTTP_HEADER.USER_AGENT) == DEFAULT_USER_AGENT:
                for header in headers:
                    if header.upper() == HTTP_HEADER.USER_AGENT.upper():
                        del headers[header]
                        break

            if post is not None and not multipart and not getHeader(headers, HTTP_HEADER.CONTENT_TYPE):
                headers[HTTP_HEADER.CONTENT_TYPE] = POST_HINT_CONTENT_TYPES.get(kb.postHint, DEFAULT_CONTENT_TYPE if unArrayizeValue(conf.base64Parameter) != HTTPMETHOD.POST else PLAIN_TEXT_CONTENT_TYPE)

            if headers.get(HTTP_HEADER.CONTENT_TYPE) == POST_HINT_CONTENT_TYPES[POST_HINT.MULTIPART]:
                warnMsg = "missing 'boundary' parameter in '%s' header. " % HTTP_HEADER.CONTENT_TYPE
                warnMsg += "Will try to reconstruct"
                singleTimeWarnMessage(warnMsg)

                boundary = findMultipartPostBoundary(conf.data)
                if boundary:
                    headers[HTTP_HEADER.CONTENT_TYPE] = "%s; boundary=%s" % (headers[HTTP_HEADER.CONTENT_TYPE], boundary)

            if conf.keepAlive:
                headers[HTTP_HEADER.CONNECTION] = "keep-alive"

            if chunked:
                headers[HTTP_HEADER.TRANSFER_ENCODING] = "chunked"

            if auxHeaders:
                headers = forgeHeaders(auxHeaders, headers)

            if kb.headersFile:
                with openFile(kb.headersFile, 'r') as f:
                    content = f.read()
                for line in content.split("\n"):
                    line = getText(line.strip())
                    if ':' in line:
                        header, value = line.split(':', 1)
                        headers[header] = value
                        if webSocket and header.upper() == HTTP_HEADER.HOST.upper():
                            headers[HTTP_HEADER.HOST] = value
                            customWsHost = True

            if conf.localhost:
                headers[HTTP_HEADER.HOST] = "localhost"
                customWsHost = True

            for key, value in list(headers.items()):
                if key.upper() == HTTP_HEADER.ACCEPT_ENCODING.upper():
                    # keep only content-codings sqlmap can actually decode (see decodePage): a browser-pasted
                    # 'Accept-Encoding' must not make the server return a body we cannot read. 'br' is always
                    # decodable (in-tree decoder), 'zstd' only on interpreters that ship it; anything else is
                    # dropped, falling back to "identity".
                    decodable = ["gzip", "x-gzip", "deflate", "br", "identity"] + (["zstd"] if HTTP_ZSTD_AVAILABLE else [])
                    value = ','.join(_ for _ in re.split(r"\s*,\s*", value) if _.split(';', 1)[0].strip().lower() in decodable) or "identity"

                del headers[key]
                if isinstance(value, six.string_types):
                    for char in (r"\r", r"\n"):
                        value = re.sub(r"(%s)([^ \t])" % char, r"\g<1>\t\g<2>", value)
                    headers[getBytes(key) if six.PY2 else key] = getBytes(value.strip("\r\n"))  # Note: Python3 has_header() expects non-bytes value

            if six.PY2:
                url = getBytes(url)  # Note: Python3 requires text while Python2 has problems when mixing text with binary POST

            if webSocket:
                from lib.request.http2 import proxy_tuple

                ws = websocket.WebSocket()
                try:
                    ws.settimeout(WEBSOCKET_INITIAL_TIMEOUT if kb.webSocketRecvCount is None else timeout)
                    wsHeaders = tuple("%s: %s" % (getUnicode(key), getUnicode(value)) for key, value in headers.items() if getUnicode(key).upper() != HTTP_HEADER.HOST.upper())
                    ws.connect(url, header=wsHeaders, cookie=cookie, hostHeader=getHeader(headers, HTTP_HEADER.HOST) if customWsHost else None, proxy=proxy_tuple(conf.proxy, conf.proxyCred) if not (conf.proxy or "").lower().startswith("socks") else None)  # Note: SOCKS proxy is being used through the (patched) socket module
                    ws.send((post or "") if kb.postHint else urldecode(post or ""))    # Note: (e.g.) JSON message is not URL encoded (i.e. '+' and '%41' have to be sent as is)

                    _page = []

                    if kb.webSocketRecvCount is None:
                        while True:
                            try:
                                _page.append(ws.recv())
                                if sum(len(_) for _ in _page) > MAX_CONNECTION_TOTAL_SIZE:
                                    warnMsg = "WebSocket response too large. Automatically trimming it"
                                    singleTimeWarnMessage(warnMsg)
                                    break
                            except (websocket.WebSocketTimeoutException, websocket.WebSocketNormalClosureException):
                                kb.webSocketRecvCount = len(_page)
                                break
                    else:
                        for i in xrange(max(1, kb.webSocketRecvCount)):
                            # Note: a later response may carry fewer frames than the calibration one
                            # (e.g. a FALSE boolean-blind reply); stop on timeout or normal closure,
                            # mirroring the initial recv loop above
                            try:
                                _page.append(ws.recv())
                            except (websocket.WebSocketTimeoutException, websocket.WebSocketNormalClosureException):
                                break

                    page = "\n".join(_page)
                finally:
                    ws.close()

                code = ws.status
                status = _http_client.responses.get(code, "")

                class _(dict):
                    pass

                responseHeaders = _(ws.getheaders())
                responseHeaders.headers = ["%s: %s\r\n" % (_[0].capitalize(), _[1]) for _ in responseHeaders.items()]

                requestHeaders += "\r\n".join(wsHeaders)
                requestMsg += "\r\n%s" % requestHeaders

                if post is not None:
                    requestMsg += "\r\n\r\n%s" % getUnicode(post)

                requestMsg += "\r\n"

                threadData.lastRequestMsg = requestMsg

                logger.log(CUSTOM_LOGGING.TRAFFIC_OUT, requestMsg)
            else:
                # re-encode a gRPC-Web body from its injected JSON view, fixing length prefixes
                if kb.postHint == POST_HINT.GRPC_WEB and post is not None:
                    post = grpcEncodeBody(post)

                post = getBytes(post)

                # Reference: https://github.com/sqlmapproject/sqlmap/issues/6049
                if cmdLineOptions.method is None and method == HTTPMETHOD.GET and post == b"":
                    post = None

                if unArrayizeValue(conf.base64Parameter) == HTTPMETHOD.POST:
                    if kb.place != HTTPMETHOD.POST:
                        conf.data = getattr(conf.data, UNENCODED_ORIGINAL_VALUE, conf.data)
                    else:
                        post = urldecode(post, convall=True)
                        post = encodeBase64(post, safe=conf.base64Safe)

                if target and cmdLineOptions.method or method and (method not in (HTTPMETHOD.GET, HTTPMETHOD.POST) or method == HTTPMETHOD.GET and post is not None):  # Note: e.g. GET with a body (would be turned into POST)
                    req = MethodRequest(url, post, headers)
                    req.set_method(cmdLineOptions.method or method)
                elif url is not None:
                    req = _urllib.request.Request(url, post, headers)
                else:
                    return None, None, None

                for function in kb.preprocessFunctions:
                    try:
                        function(req)
                    except Exception as ex:
                        errMsg = "error occurred while running preprocess "
                        errMsg += "function '%s' ('%s')" % (function.__name__, getSafeExString(ex))
                        raise SqlmapGenericException(errMsg)
                    else:
                        post, headers = req.data, req.headers

                authVersion = authrefresh.apply(req)
                headers = req.headers

                requestHeaders += "\r\n".join(["%s: %s" % (u"-".join(_.capitalize() for _ in getUnicode(key).split(u'-')) if hasattr(key, "capitalize") else getUnicode(key), getUnicode(value)) for (key, value) in req.header_items()])

                if not getRequestHeader(req, HTTP_HEADER.COOKIE) and conf.cj:
                    conf.cj._policy._now = conf.cj._now = int(time.time())
                    with conf.cj._cookies_lock:
                        cookies = conf.cj._cookies_for_request(req)
                    requestHeaders += "\r\n%s" % ("Cookie: %s" % ";".join("%s=%s" % (getUnicode(cookie.name), getUnicode(cookie.value)) for cookie in cookies))

                if post is not None:
                    if not getRequestHeader(req, HTTP_HEADER.CONTENT_LENGTH) and not chunked:
                        requestHeaders += "\r\n%s: %d" % (string.capwords(HTTP_HEADER.CONTENT_LENGTH), len(post))

                if not getRequestHeader(req, HTTP_HEADER.CONNECTION):
                    requestHeaders += "\r\n%s: %s" % (HTTP_HEADER.CONNECTION, "close" if not conf.keepAlive else "keep-alive")

                requestMsg += "\r\n%s" % requestHeaders

                if post is not None:
                    requestMsg += "\r\n\r\n%s" % getUnicode(post)

                if not chunked:
                    requestMsg += "\r\n"

                if conf.cj:
                    for cookie in conf.cj:
                        if cookie.value is None:
                            cookie.value = ""
                        else:
                            for char in (r"\r", r"\n"):
                                cookie.value = re.sub(r"(%s)([^ \t])" % char, r"\g<1>\t\g<2>", cookie.value)

                # Build-only capture: return the fully-assembled request instead of sending it, so the
                # HTTP/2 timeless-timing oracle (lib/request/timeless.py) can coalesce two of these into a
                # single multiplexed pair rather than issue them as independent single-stream requests.
                if kwargs.get("buildOnly"):
                    return (url, method or (HTTPMETHOD.POST if post is not None else HTTPMETHOD.GET), headers, post)

                if conf.http2:
                    from lib.request.http2 import open_url as http2OpenUrl
                    from lib.request.http2 import proxy_tuple

                    if not url.lower().startswith("https://"):
                        raise SqlmapGenericException("switch '--http2' supports only HTTPS targets (URL '%s')" % url)

                    # Note: (preemptive) Basic authentication, as urllib's handlers are bypassed
                    if (conf.authType or "").lower() == AUTH_TYPE.BASIC and conf.authUsername is not None and HTTP_HEADER.AUTHORIZATION not in headers:
                        headers[HTTP_HEADER.AUTHORIZATION] = "Basic %s" % encodeBase64("%s:%s" % (conf.authUsername, conf.authPassword or ""), binary=False)

                    try:
                        h2proxy = proxy_tuple(conf.proxy, conf.proxyCred)
                    except ValueError:
                        raise SqlmapMissingDependence("native HTTP/2 client does not support SOCKS proxies (omit switch '--http2' or use an HTTP proxy)")

                    # Note: cookie jar handling (i.e. Set-Cookie), as urllib's HTTPCookieProcessor is bypassed
                    if conf.cj is not None and HTTP_HEADER.COOKIE not in headers:
                        try:
                            conf.cj.add_cookie_header(req)
                            if req.get_header(HTTP_HEADER.COOKIE):
                                headers[HTTP_HEADER.COOKIE] = req.get_header(HTTP_HEADER.COOKIE)
                        except Exception as ex:
                            logger.debug("problem occurred while adding HTTP/2 cookies ('%s')" % getSafeExString(ex))

                    try:
                        conn = http2OpenUrl(url, method or (HTTPMETHOD.POST if post is not None else HTTPMETHOD.GET), headers, post, timeout, follow_redirects=kb.choices.redirect != REDIRECTION.NO and not conf.ignoreRedirects, proxy=h2proxy, sensitive_headers=tuple(kb.authRefreshHeaders) if conf.authRefresh else ())
                    except IOError as ex:
                        raise _http_client.HTTPException(getSafeExString(ex))
                    else:
                        if conf.cj is not None:
                            try:
                                for _ in conn.history + [conn]:
                                    conf.cj.extract_cookies(_, _urllib.request.Request(_.geturl()))
                            except Exception as ex:
                                logger.debug("problem occurred while storing HTTP/2 cookies ('%s')" % getSafeExString(ex))

                        if conn.code >= 400:
                            raise _urllib.error.HTTPError(conn.geturl(), conn.code, conn.msg, conn.info(), io.BytesIO(conn.read()))

                        requestMsg = re.sub(r" HTTP/[0-9.]+\r\n", " %s\r\n" % conn.http_version, requestMsg, count=1)

                        if not multipart:
                            threadData.lastRequestMsg = requestMsg

                            logger.log(CUSTOM_LOGGING.TRAFFIC_OUT, requestMsg)
                else:
                    if not multipart:
                        threadData.lastRequestMsg = requestMsg

                        logger.log(CUSTOM_LOGGING.TRAFFIC_OUT, requestMsg)

                    conn = _urllib.request.urlopen(req)

                if not kb.authHeader and getRequestHeader(req, HTTP_HEADER.AUTHORIZATION) and (conf.authType or "").lower() == AUTH_TYPE.BASIC.lower():
                    kb.authHeader = getUnicode(getRequestHeader(req, HTTP_HEADER.AUTHORIZATION))

                if not kb.proxyAuthHeader and getRequestHeader(req, HTTP_HEADER.PROXY_AUTHORIZATION):
                    kb.proxyAuthHeader = getRequestHeader(req, HTTP_HEADER.PROXY_AUTHORIZATION)

                # Return response object
                if response:
                    return conn, None, None

                # Get HTTP response
                if hasattr(conn, "redurl"):
                    page = (threadData.lastRedirectMsg[1] if kb.choices.redirect == REDIRECTION.NO else Connect._connReadProxy(conn)) if not skipRead else None
                    skipLogTraffic = kb.choices.redirect == REDIRECTION.NO
                    code = conn.redcode if not finalCode else code
                else:
                    page = Connect._connReadProxy(conn) if not skipRead else None

                if conn:
                    code = (code or conn.code) if conn.code == kb.originalCode else conn.code  # do not override redirection code (for comparison purposes)
                    responseHeaders = conn.info()
                    responseHeaders[URI_HTTP_HEADER] = conn.geturl() if hasattr(conn, "geturl") else url

                    if getattr(conn, "redurl", None) is not None:
                        responseHeaders[HTTP_HEADER.LOCATION] = conn.redurl

                    responseHeaders = patchHeaders(responseHeaders)
                    kb.serverHeader = responseHeaders.get(HTTP_HEADER.SERVER, kb.serverHeader)
                else:
                    code = None
                    responseHeaders = {}

                length = getUnicode(responseHeaders.get(HTTP_HEADER.CONTENT_LENGTH) or "")
                threadData.lastIncomplete = bool(page) and not hasattr(conn, "redurl") and method != HTTPMETHOD.HEAD and isDigit(length) and len(page) < min(int(length), MAX_CONNECTION_READ_SIZE)

                page = decodePage(page, responseHeaders.get(HTTP_HEADER.CONTENT_ENCODING), responseHeaders.get(HTTP_HEADER.CONTENT_TYPE), percentDecode=not crawling)
                status = getUnicode(conn.msg) if conn and getattr(conn, "msg", None) else None

            kb.connErrorCounter = 0

            if not refreshing:
                refresh = re.sub(r"(?i)\A[\s\d.]*[;,]?\s*(url\s*=\s*)?", "", responseHeaders.get(HTTP_HEADER.REFRESH, "")).strip("'\" ")

                if extractRegexResult(META_REFRESH_REGEX, page):
                    refresh = htmlUnescape(extractRegexResult(META_REFRESH_REGEX, page))

                    debugMsg = "got HTML meta refresh header"
                    logger.debug(debugMsg)

                if not refresh:
                    refresh = extractRegexResult(JAVASCRIPT_HREF_REGEX, page)

                    if refresh:
                        debugMsg = "got JavaScript redirect logic"
                        logger.debug(debugMsg)

                if refresh:
                    try:
                        _urllib.parse.urljoin(url, refresh)
                    except ValueError:  # e.g. 'http://['
                        refresh = None

                if refresh:
                    if kb.alwaysRefresh is None:
                        msg = "got a refresh intent "
                        msg += "(redirect-like response common to login pages) to '%s'. " % refresh
                        msg += "Do you want to apply it from now on? [Y/n] "

                        kb.alwaysRefresh = readInput(msg, default='Y', boolean=True)

                    if kb.alwaysRefresh:
                        origin = url

                        if re.search(r"\Ahttps?://", refresh, re.I):
                            url = refresh
                        else:
                            url = _urllib.parse.urljoin(url, refresh)

                        # Note: honoring the announced delay (e.g. 'content="3; url=..."'), as some anti-bot challenges (e.g. Anubis) reject the premature follow-ups
                        delay = re.search(r"(?i)\A\s*(\d+)\s*[;,]", responseHeaders.get(HTTP_HEADER.REFRESH, "")) or re.search(r'(?i)<meta http-equiv="?refresh"?[^>]+content="?\s*(\d+)\s*[;,]', page or "")
                        if delay:
                            time.sleep(min(int(delay.group(1)), MAX_REFRESH_DELAY))
                            threadData.excludedTime += min(int(delay.group(1)), MAX_REFRESH_DELAY)

                        threadData.lastRedirectMsg = (threadData.lastRequestUID, page)
                        kwargs["refreshing"] = True
                        kwargs["url"] = url
                        kwargs["get"] = None
                        kwargs["post"] = None

                        # Note: same rule as for HTTP redirects (credentials are not to be forwarded to a different host or over a downgraded connection)
                        kwargs["downgraded"] = url.lower().startswith("http://") and (origin.lower().startswith("https://") or kwargs.get("downgraded", False))
                        if not checkSameHost(origin, url) or kwargs["downgraded"]:
                            kwargs["cookie"] = kwargs["host"] = kwargs["auxHeaders"] = None

                        try:
                            return Connect._getPageProxy(**kwargs)
                        except SqlmapSyntaxException:
                            pass

            # Explicit closing of connection object
            if conn and not conf.keepAlive:
                try:
                    if hasattr(conn, "fp") and hasattr(conn.fp, '_sock'):
                        conn.fp._sock.close()
                    conn.close()
                except Exception as ex:
                    warnMsg = "problem occurred during connection closing ('%s')" % getSafeExString(ex)
                    logger.warning(warnMsg)

            # Keep-alive: dispose the response explicitly. Its wrapped close() hands the socket
            # back to the pool when the body was fully drained, otherwise drops it (a size-capped
            # partial read must not be reused). This avoids leaning on GC to reclaim it (delayed on
            # non-refcounting runtimes like PyPy). Guarded by the handler's marker so the HTTP/2
            # reuse pool is left untouched.
            elif conn is not None and getattr(conn, "_keepaliveManaged", False):
                try:
                    conn.close()
                except Exception:
                    pass

        except SqlmapConnectionException as ex:
            if conf.proxyList and not kb.threadException:
                warnMsg = "unable to connect to the target URL ('%s')" % getSafeExString(ex)
                logger.critical(warnMsg)
                threadData.retriesCount = conf.retries
                return Connect._retryProxy(**kwargs)
            else:
                raise

        except _urllib.error.HTTPError as ex:
            page = None
            responseHeaders = None

            if checking and not (ex.code == _http_client.UNAUTHORIZED and authVersion is not None):
                return None, None, None

            try:
                page = ex.read(MAX_CONNECTION_READ_SIZE) if not skipRead else None  # Note: older Python 3 versions (e.g. 3.9) allocate the whole requested size for each response
                responseHeaders = ex.info()
                responseHeaders[URI_HTTP_HEADER] = ex.geturl()
                responseHeaders = patchHeaders(responseHeaders)
                page = decodePage(page, responseHeaders.get(HTTP_HEADER.CONTENT_ENCODING), responseHeaders.get(HTTP_HEADER.CONTENT_TYPE), percentDecode=not crawling)
            except socket.timeout:
                warnMsg = "connection timed out while trying "
                warnMsg += "to get error page information (%d)" % ex.code
                logger.warning(warnMsg)
                return None, None, None
            except KeyboardInterrupt:
                raise
            except:
                pass
            finally:
                page = getUnicode(page)

                try:
                    ex.close()
                except Exception:
                    pass

            code = ex.code
            status = getUnicode(getattr(ex, "reason", None) or getSafeExString(ex).split(": ", 1)[-1])

            if not (code == _http_client.UNAUTHORIZED and authVersion is not None):
                kb.originalCode = kb.originalCode or code
            threadData.lastHTTPError = (threadData.lastRequestUID, code, status)
            kb.httpErrorCodes[code] = kb.httpErrorCodes.get(code, 0) + 1

            responseMsg += "[#%d] (%s %s):\r\n" % (threadData.lastRequestUID, code, status)

            if responseHeaders and getattr(responseHeaders, "headers", None):
                logHeaders = "".join(getUnicode(responseHeaders.headers)).strip()

            logHTTPTraffic(requestMsg, "%s%s\r\n\r\n%s" % (responseMsg, logHeaders, (page or "")[:MAX_CONNECTION_READ_SIZE]), start, time.time())

            skipLogTraffic = True

            if conf.verbose <= 5:
                responseMsg += getUnicode(logHeaders)
            elif conf.verbose > 5:
                responseMsg += "%s\r\n\r\n%s" % (logHeaders, (page or "")[:MAX_CONNECTION_READ_SIZE])

            if not multipart:
                logger.log(CUSTOM_LOGGING.TRAFFIC_IN, responseMsg)

            if code in conf.abortCode:
                errMsg = "aborting due to detected HTTP code '%d'" % code
                singleTimeLogMessage(errMsg, logging.CRITICAL)
                raise SystemExit

            if ex.code == _http_client.UNAUTHORIZED and authVersion is not None and authrefresh.sameOrigin(ex.geturl(), url):
                if kwargs.get("authRetried"):
                    with kb.locks.authRefresh:
                        if authVersion == kb.authRefreshVersion:
                            kb.authRefreshFailed = True
                    raise SqlmapConnectionException("authentication refresh did not authorize the retried request (401)")
                authrefresh.refresh(authVersion)
                authRetry = True
            elif ex.code not in (conf.ignoreCode or []):
                if ex.code == TOO_MANY_REQUESTS_HTTP_CODE or (ex.code == _http_client.SERVICE_UNAVAILABLE and Connect._parseRetryAfter(responseHeaders) is not None) or (ex.code in (_http_client.FORBIDDEN, _http_client.SERVICE_UNAVAILABLE) and Connect._isCoolOffPage(page)):
                    retried = Connect._rateLimitRetry(responseHeaders, ex.code, **kwargs)
                    if retried is not None:
                        return retried
                    warnMsg = "target kept rate-limiting despite the backing off (%d)" % code
                    singleTimeWarnMessage(warnMsg)
                elif ex.code == _http_client.UNAUTHORIZED and not antibot.isAnubisChallenge(page):
                    errMsg = "not authorized. Try to provide the right HTTP "
                    errMsg += "authentication type and valid credentials (%d). " % code
                    errMsg += "If this is intended, try to rerun by providing "
                    errMsg += "a valid value for option '--ignore-code'"
                    raise SqlmapConnectionException(errMsg)
                elif chunked and ex.code in (_http_client.METHOD_NOT_ALLOWED, _http_client.LENGTH_REQUIRED):
                    warnMsg = "turning off HTTP chunked transfer encoding "
                    warnMsg += "as it seems that the target site doesn't support it (%d)" % code
                    singleTimeWarnMessage(warnMsg)
                    conf.chunked = kwargs["chunked"] = False
                    return Connect.getPage(**kwargs)
                elif ex.code == _http_client.REQUEST_URI_TOO_LONG:
                    warnMsg = "request URI is marked as too long by the target. "
                    warnMsg += "You are advised to try switches '--no-cast' and/or '--no-escape'"
                    singleTimeWarnMessage(warnMsg)
                elif ex.code == _http_client.NOT_FOUND:
                    if raise404:
                        errMsg = "page not found (%d)" % code
                        raise SqlmapConnectionException(errMsg)
                    else:
                        debugMsg = "page not found (%d)" % code
                        singleTimeLogMessage(debugMsg, logging.DEBUG)
                elif ex.code == _http_client.GATEWAY_TIMEOUT:
                    if ignoreTimeout:
                        return None if not conf.ignoreTimeouts else "", None, None
                    else:
                        warnMsg = "unable to connect to the target URL (%d - %s)" % (ex.code, _http_client.responses[ex.code])
                        if threadData.retriesCount < conf.retries and not kb.threadException:
                            warnMsg += ". sqlmap is going to retry the request"
                            logger.critical(warnMsg)
                            return Connect._retryProxy(**kwargs)
                        elif kb.testMode:
                            logger.critical(warnMsg)
                            return None, None, None
                        else:
                            raise SqlmapConnectionException(warnMsg)
                else:
                    debugMsg = "got HTTP error code: %d ('%s')" % (code, status)
                    logger.debug(debugMsg)

        except (_urllib.error.URLError, socket.error, socket.timeout, _http_client.HTTPException, struct.error, binascii.Error, ProxyError, SqlmapCompressionException, WebSocketException, TypeError, ValueError, OverflowError, AttributeError, OSError, AssertionError, KeyError, IndexError):  # Note: IndexError in case of an empty Digest challenge value (e.g. 'opaque=')
            tbMsg = traceback.format_exc()

            if conf.debug:
                dataToStdout(tbMsg)

            if checking:
                return None, None, None
            elif "KeyError:" in tbMsg:
                if "content-length" in tbMsg:
                    return None, None, None
                else:
                    raise
            elif "AttributeError:" in tbMsg:
                if "WSAECONNREFUSED" in tbMsg:
                    return None, None, None
                else:
                    raise
            elif "no host given" in tbMsg:
                warnMsg = "invalid URL address used (%s)" % repr(url)
                raise SqlmapSyntaxException(warnMsg)
            elif any(_ in tbMsg for _ in ("forcibly closed", "Connection is already closed", "ConnectionAbortedError")):
                warnMsg = "connection was forcibly closed by the target URL"
            elif "timed out" in tbMsg:
                if kb.testMode and kb.testType not in (None, PAYLOAD.TECHNIQUE.TIME, PAYLOAD.TECHNIQUE.STACKED):
                    singleTimeWarnMessage("there is a possibility that the target (or WAF/IPS) is dropping 'suspicious' requests")
                    kb.droppingRequests = True
                warnMsg = "connection timed out to the target URL"
            elif "Connection reset" in tbMsg:
                if not conf.disablePrecon:
                    singleTimeWarnMessage("turning off pre-connect mechanism because of connection reset(s)")
                    conf.disablePrecon = True

                if kb.testMode:
                    singleTimeWarnMessage("there is a possibility that the target (or WAF/IPS) is resetting 'suspicious' requests")
                    kb.droppingRequests = True
                warnMsg = "connection reset to the target URL"
            elif "URLError" in tbMsg or "error" in tbMsg:
                warnMsg = "unable to connect to the target URL"
                match = re.search(r"Errno \d+\] ([^>\n]+)", tbMsg)
                if match:
                    warnMsg += " ('%s')" % match.group(1).strip()
            elif "NTLM" in tbMsg:
                warnMsg = "there has been a problem with NTLM authentication"
            elif "Invalid header name" in tbMsg:  # (e.g. PostgreSQL ::Text payload)
                return None, None, None
            elif "BadStatusLine" in tbMsg:
                warnMsg = "connection dropped or unknown HTTP "
                warnMsg += "status code received"
                if not conf.agent and not conf.randomAgent:
                    warnMsg += ". Try to force the HTTP User-Agent "
                    warnMsg += "header with option '--user-agent' or switch '--random-agent'"
            elif "IncompleteRead" in tbMsg:
                warnMsg = "there was an incomplete read error while retrieving data "
                warnMsg += "from the target URL"
            elif "Handshake status" in tbMsg:
                status = re.search(r"Handshake status ([\d]{3})", tbMsg)
                errMsg = "WebSocket handshake status %s" % (status.group(1) if status else "unknown")
                raise SqlmapConnectionException(errMsg)
            elif "SqlmapCompressionException" in tbMsg:
                warnMsg = "problems with response (de)compression"
                retrying = True
            else:
                warnMsg = "unable to connect to the target URL"

            if "BadStatusLine" not in tbMsg and any((conf.proxy, conf.tor)):
                warnMsg += " or proxy"

            if silent:
                return None, None, None

            with kb.locks.connError:
                kb.connErrorCounter += 1

                if kb.connErrorCounter >= MAX_CONSECUTIVE_CONNECTION_ERRORS and kb.choices.connError is None:
                    message = "there seems to be a continuous problem with connection to the target. "
                    message += "Are you sure that you want to continue? [y/N] "

                    kb.choices.connError = readInput(message, default='N', boolean=True)

                if kb.choices.connError is False:
                    raise SqlmapSkipTargetException

            if "forcibly closed" in tbMsg:
                logger.critical(warnMsg)
                return None, None, None
            elif ignoreTimeout and any(_ in tbMsg for _ in ("timed out", "IncompleteRead", "Interrupted system call")):
                return None if not conf.ignoreTimeouts else "", None, None
            elif threadData.retriesCount < conf.retries and not kb.threadException:
                warnMsg += ". sqlmap is going to retry the request"
                if not retrying:
                    warnMsg += "(s)"
                    logger.critical(warnMsg)
                else:
                    logger.debug(warnMsg)

                # Note: giving some time to the target to recover (e.g. restart of a web server), except where payloads themselves could be the reason (e.g. WAF)
                if threadData.retriesCount and kb.originalPage and not any((kb.testMode, kb.bruteMode, "timed out" in tbMsg)):
                    _ = time.time()
                    time.sleep(2 ** threadData.retriesCount)
                    threadData.excludedTime += calculateDeltaSeconds(_)

                return Connect._retryProxy(**kwargs)
            elif kb.testMode or kb.multiThreadMode:
                logger.critical(warnMsg)
                return None, None, None
            else:
                raise SqlmapConnectionException(warnMsg)

        finally:
            for function in kb.postprocessFunctions:
                try:
                    page, responseHeaders, code = function(page, responseHeaders, code)
                except Exception as ex:
                    errMsg = "error occurred while running postprocess "
                    errMsg += "function '%s' ('%s')" % (function.__name__, getSafeExString(ex))
                    raise SqlmapGenericException(errMsg)

                # a postprocess function may replace responseHeaders with a plain dict lacking
                # the internal '.headers' attribute expected further down (e.g. in processResponse())
                responseHeaders = patchHeaders(responseHeaders)

            if isinstance(page, six.binary_type):
                if HTTP_HEADER.CONTENT_TYPE in (responseHeaders or {}) and not re.search(TEXT_CONTENT_TYPE_REGEX, responseHeaders[HTTP_HEADER.CONTENT_TYPE]):
                    page = six.text_type(page, errors="ignore")
                else:
                    page = getUnicode(page)

            for _ in (getattr(conn, "redcode", None), code):
                if _ is not None and _ in conf.abortCode:
                    errMsg = "aborting due to detected HTTP code '%d'" % _
                    singleTimeLogMessage(errMsg, logging.CRITICAL)
                    raise SystemExit

            # decode a gRPC-Web response to readable text so the oracle/error/inband paths see the
            # message fields + trailer (grpc-message) instead of an opaque base64 blob. Headers are
            # passed so a trailers-only error (empty body, grpc-status/message in headers) is still surfaced
            if kb.postHint == POST_HINT.GRPC_WEB:
                page = grpcDecodeResponse(page, responseHeaders)

            # Note: in case of a (nested) retried request, its (last) response is the relevant one
            if threadData.lastRequestUID == requestUID:
                threadData.lastPage = page
                threadData.lastCode = code

            socket.setdefaulttimeout(conf.timeout)

        if authRetry:
            # Authentication latency is not evidence of a time-based SQL injection.
            threadData.excludedTime += calculateDeltaSeconds(start)
            kwargs["authRetried"] = True
            return Connect.getPage(**kwargs)

        # Dirty patch for Python3.11.0a7 (e.g. https://github.com/sqlmapproject/sqlmap/issues/5091)
        if not (sys.version_info[:2] == (3, 11) and sys.version_info.releaselevel != "final"):
            if conf.retryOn and re.search(conf.retryOn, page or "", re.I):
                if threadData.retriesCount < conf.retries:
                    warnMsg = "forced retry of the request because of undesired page content"
                    logger.warning(warnMsg)
                    return Connect._retryProxy(**kwargs)

        # Note: failed response is being repeated to distinguish a temporary problem from the regular behavior (e.g. HTTP 500 for each invalid SQL)
        failure = Connect._failureType(page, code, threadData.lastIncomplete) if not any((skipRead, checking, crawling, refreshing, method == HTTPMETHOD.HEAD, kwargs.get("repeating"))) and target else None
        if failure and kb.reproducedFailures.get(failure, 0) < MAX_REPRODUCED_FAILURES and not kb.threadException:
            kwargs["repeating"] = kwargs["retrying"] = True
            for _ in xrange(conf.retries if failure in kb.temporaryFailures or kb.originalPage is None else 1):
                if kb.originalPage is None:
                    kb.originalCode = None

                threadData.excludedTime = excludedTime + calculateDeltaSeconds(start)     # Note: only the last response is the relevant one (e.g. for time-based SQLi), while everything before is excluded once (e.g. delay of the previous repeated request)
                start, excludedTime = time.time(), threadData.excludedTime
                page, responseHeaders, code = Connect._getPageProxy(**kwargs)
                if Connect._failureType(page, code, threadData.lastIncomplete) != failure:
                    logger.debug("temporary problem detected (%s)" % ("HTTP code %d" % failure if isinstance(failure, int) else "%s response" % failure))
                    kb.temporaryFailures.add(failure)
                    kb.reproducedFailures[failure] = 0
                    break
            else:
                kb.reproducedFailures[failure] = kb.reproducedFailures.get(failure, 0) + 1
            return page, responseHeaders, code

        if not kwargs.get("challenged"):
            agent = conf.parameters.get(PLACE.USER_AGENT)
            if antibot.solveAnubis(page, url) or antibot.solveBrowser(page, responseHeaders, url):
                threadData.excludedTime = excludedTime + calculateDeltaSeconds(start)    # Note: challenge (round-trip and solving) is not a response time (e.g. for time-based SQLi)
                kwargs["challenged"] = True
                if kwargs.get("ua") == agent:  # Note: User-Agent might have been changed (i.e. browser's one), while it is not the one being tested
                    kwargs["ua"] = conf.parameters.get(PLACE.USER_AGENT)
                return Connect.getPage(**kwargs)
        elif kb.browserSolved and antibot.isBrowserChallenge(page, responseHeaders):
            kb.browserFailed = True
            singleTimeWarnMessage("target did not accept the clearance obtained by the browser (e.g. bound to its TLS fingerprint)")

        # Note: without the original page (e.g. first request or crawling) it could be the regular content too (e.g. '<h1>Rate limiting</h1>'), hence, not insisting for minutes (nor changing proxies, as that resets the counter)
        if Connect._isCoolOffPage(page) and (kb.originalPage is not None or threadData.retriesCount < conf.retries - bool(conf.proxyList)):
            retried = Connect._rateLimitRetry(responseHeaders, code, **kwargs)
            if retried is not None:
                return retried
            warnMsg = "target kept serving a rate-limiting page despite the backing off"
            singleTimeWarnMessage(warnMsg)
        else:
            if kb.get("rateLimitFloor") is not None and (conf.delay or 0) > kb.rateLimitFloor:
                conf.delay = max(kb.rateLimitFloor, conf.delay * RATE_LIMIT_DELAY_DECAY)

            if responseHeaders and (responseHeaders.get("RateLimit-Remaining") or responseHeaders.get("X-RateLimit-Remaining") or "").strip() == "0":
                # proactively waiting out (all threads) the announced window instead of running into the rate limit
                reset = Connect._parseRateLimitReset(responseHeaders)
                if reset:
                    singleTimeWarnMessage("target announced that the rate-limit quota got exhausted. sqlmap is going to wait it out accordingly")
                    kb.rateLimitUntil = max(kb.get("rateLimitUntil") or 0, time.time() + min(reset, RATE_LIMIT_MAX_DELAY))

        processResponse(page, responseHeaders, code, status)

        if not skipLogTraffic:
            if conn and getattr(conn, "redurl", None):
                _ = _urllib.parse.urlsplit(conn.redurl)
                _ = ("%s%s" % (_.path or "/", ("?%s" % _.query) if _.query else ""))
                requestMsg = re.sub(r"(\n[A-Z]+ ).+?( HTTP/\d)", r"\g<1>%s\g<2>" % getUnicode(_).replace("\\", "\\\\"), requestMsg, count=1)

                if kb.resendPostOnRedirect is False:
                    requestMsg = re.sub(r"(\[#\d+\]:\r?\n)POST ", r"\g<1>GET ", requestMsg)
                    requestMsg = re.sub(r"(?i)Content-length: \d+(\r?\n|\Z)", "", requestMsg)
                    requestMsg = re.sub(r"(?s)\r?\n\r?\n.+", "\r\n", requestMsg)

                responseMsg += "[#%d] (%s %s):\r\n" % (threadData.lastRequestUID, conn.code, status)
            elif "\n" not in responseMsg:
                responseMsg += "[#%d] (%s %s):\r\n" % (threadData.lastRequestUID, code, status)

            if responseHeaders:
                logHeaders = "".join(getUnicode(responseHeaders.headers)).strip()

            logHTTPTraffic(requestMsg, "%s%s\r\n\r\n%s" % (responseMsg, logHeaders, (page or "")[:MAX_CONNECTION_READ_SIZE]), start, time.time())

            if conf.verbose <= 5:
                responseMsg += getUnicode(logHeaders)
            elif conf.verbose > 5:
                responseMsg += "%s\r\n\r\n%s" % (logHeaders, (page or "")[:MAX_CONNECTION_READ_SIZE])

            if not multipart:
                logger.log(CUSTOM_LOGGING.TRAFFIC_IN, responseMsg)

        return page, responseHeaders, code

    @staticmethod
    @stackedmethod
    def queryPage(value=None, place=None, content=False, getRatioValue=False, silent=False, method=None, timeBasedCompare=False, noteResponseTime=True, auxHeaders=None, response=False, raise404=None, removeReflection=True, disableTampering=False, ignoreSecondOrder=False, buildOnly=False):
        """
        This method calls a function to get the target URL page content
        and returns its page ratio (0 <= ratio <= 1) or a boolean value
        representing False/True match in case of !getRatioValue
        """

        if conf.direct:
            return direct(value, content)

        # Snapshot the pristine payload for the timeless oracle before placement/tampering rewrites it,
        # so its sentinel-bracketed comparison can be negated to build the symmetric-oracle pair.
        timelessOrigValue = value if (timeBasedCompare and kb.get("timeless") is not None) else None

        # Timeless disengaged mid-value: bisection froze its comparison template from the heavy (no-delay)
        # vector when this value started, so it keeps forging heavy payloads until it builds the next one -
        # and wall-clock comparison reads every one of them as False. Re-forge those stragglers onto the
        # restored vector. Only fires while such a payload is actually in flight (it must still carry the
        # timeless sentinels), so it is a no-op on any ordinary time-based scan.
        if timeBasedCompare and value and kb.get("timelessRestore") and kb.get("timeless") is None:
            from lib.request.timeless import restoreClassicValue
            value = restoreClassicValue(value, kb.timelessRestore) or value

        get = None
        post = None
        cookie = None
        ua = None
        referer = None
        host = None
        page = None
        pageLength = None
        uri = None
        code = None

        if not place:
            place = kb.injection.place or PLACE.GET

        kb.place = place

        if not auxHeaders:
            auxHeaders = {}

        raise404 = place != PLACE.URI if raise404 is None else raise404
        method = method or conf.method

        postUrlEncode = kb.postUrlEncode

        # Note: e.g. '%Ad' inside of a SQL identificator (e.g. `%Admin`) must not be mistaken for an (already) URL encoded character
        percents = set(re.findall(r"%s([0-9a-fA-F]{2})" % (IDENTIFICATOR_CHAR_MARKER % ord('%')), value or ""))

        value = agent.adjustLateValues(value)
        payload = agent.extractPayload(value)
        threadData = getCurrentThreadData()

        # Opt-in sanity lint of the outbound (pre-tamper) payload. Skipped during
        # detection (kb.testMode) where deliberately-invalid probes are expected;
        # for operational payloads a structural defect is a genuine bug worth a
        # heads-up. Enabled via SQLMAP_LINT_PAYLOADS (e.g. CI/--vuln-test runs).
        if payload and not kb.testMode and os.environ.get("SQLMAP_LINT_PAYLOADS"):
            for issue in checkSanity(agent.removePayloadDelimiters(value)):
                singleTimeWarnMessage("potentially malformed SQL payload emitted (%s): %s" % (issue, payload))
                break

        if conf.httpHeaders:
            headers = OrderedDict(conf.httpHeaders)
            contentType = max(headers[_] or "" if _.upper() == HTTP_HEADER.CONTENT_TYPE.upper() else "" for _ in headers) or None

            if (kb.postHint or conf.skipUrlEncode) and postUrlEncode:
                postUrlEncode = False
                if not (conf.skipUrlEncode and contentType):    # NOTE: https://github.com/sqlmapproject/sqlmap/issues/5092
                    conf.httpHeaders = [_ for _ in conf.httpHeaders if _[1] != contentType]
                    contentType = POST_HINT_CONTENT_TYPES.get(kb.postHint, PLAIN_TEXT_CONTENT_TYPE)
                    conf.httpHeaders.append((HTTP_HEADER.CONTENT_TYPE, contentType))
                    if "urlencoded" in contentType:
                        postUrlEncode = True

        if payload:
            delimiter = conf.paramDel or (DEFAULT_GET_POST_DELIMITER if place != PLACE.COOKIE else DEFAULT_COOKIE_DELIMITER)

            if not disableTampering and kb.tamperFunctions:
                hints = {}  # Note: shared among all tamper functions (e.g. 'luanginx,space2comment' must keep the former's HINT.PREPEND)

                for function in kb.tamperFunctions:

                    try:
                        payload = function(payload=payload, headers=auxHeaders, delimiter=delimiter, hints=hints)
                    except Exception as ex:
                        errMsg = "error occurred while running tamper "
                        errMsg += "function '%s' ('%s')" % (function.__name__, getSafeExString(ex))
                        raise SqlmapGenericException(errMsg)

                    if not isinstance(payload, six.string_types):
                        errMsg = "tamper function '%s' returns " % function.__name__
                        errMsg += "invalid payload type ('%s')" % type(payload)
                        raise SqlmapValueException(errMsg)

                value = agent.replacePayload(value, payload)

                if hints:
                    if HINT.APPEND in hints:
                        value = "%s%s%s" % (value, delimiter, hints[HINT.APPEND])

                    if HINT.PREPEND in hints:
                        if place == PLACE.URI:
                            match = re.search(r"\w+\s*=\s*%s" % PAYLOAD_DELIMITER, value) or re.search(r"[^?%s/]=\s*%s" % (re.escape(delimiter), PAYLOAD_DELIMITER), value)
                            if match:
                                value = value.replace(match.group(0), "%s%s%s" % (hints[HINT.PREPEND], delimiter, match.group(0)))
                        else:
                            value = "%s%s%s" % (hints[HINT.PREPEND], delimiter, value)

                    if HINT.PADDING in hints and place in (PLACE.POST, PLACE.CUSTOM_POST):
                        value = padPostBody(value, hints[HINT.PADDING], delimiter)

            logger.log(CUSTOM_LOGGING.PAYLOAD, safecharencode(payload.replace('\\', BOUNDARY_BACKSLASH_MARKER)).replace(BOUNDARY_BACKSLASH_MARKER, '\\'))

            if place == PLACE.CUSTOM_POST and kb.postHint:
                payload = escapePostHintValue(payload)
                value = agent.replacePayload(value, payload)
            else:
                # GET, POST, URI and Cookie payload needs to be thoroughly URL encoded
                if (place in (PLACE.GET, PLACE.URI, PLACE.COOKIE) or place == PLACE.CUSTOM_HEADER and value.split(',')[0].upper() == HTTP_HEADER.COOKIE.upper()) and not conf.skipUrlEncode or place in (PLACE.POST, PLACE.CUSTOM_POST) and postUrlEncode:
                    skip = False

                    if place == PLACE.COOKIE or place == PLACE.CUSTOM_HEADER and value.split(',')[0].upper() == HTTP_HEADER.COOKIE.upper():
                        encode = not conf.url.endswith(".aspx") if kb.choices.cookieEncode is None else kb.choices.cookieEncode  # Reference: https://support.microsoft.com/en-us/kb/313282

                        # Note: lots of platforms (e.g. Flask, Django, Java and Go) don't decode cookie values, hence encoded payloads can't work there
                        match = re.search(r"([^=;\s]+)=%s" % re.escape(PAYLOAD_DELIMITER), value)
                        origValue = conf.paramDict.get(place, {}).get(match.group(1)) if match else None
                        if encode and origValue and match.group(1) not in kb.checkedCookies and re.search(r"\A[\w.-]+\Z", origValue):
                            kb.checkedCookies.add(match.group(1))
                            choice, kb.choices.cookieEncode = kb.choices.cookieEncode, False
                            try:
                                encode = Connect.queryPage(agent.replacePayload(value, "".join("%%%02x" % ord(_) for _ in origValue)), place, raise404=False, disableTampering=True) or not Connect.queryPage(agent.replacePayload(value, origValue), place, raise404=False, disableTampering=True)
                            finally:
                                kb.choices.cookieEncode = choice

                            if choice and not encode:
                                logger.info("turning off URL encoding of cookie values as the target does not decode them")
                                kb.choices.cookieEncode = False

                        if kb.choices.cookieEncode is None:
                            msg = "do you want to URL encode cookie values (implementation specific)? %s" % ("[Y/n]" if encode else "[y/N]")
                            kb.choices.cookieEncode = readInput(msg, default='Y' if encode else 'N', boolean=True)
                        if not kb.choices.cookieEncode:
                            skip = True

                    if not skip:
                        if place in (PLACE.POST, PLACE.CUSTOM_POST):  # potential problems in other cases (e.g. URL encoding of whole URI - including path)
                            value = urlencode(value, safe="%%&=-_%s" % (conf.paramDel or ""), spaceplus=kb.postSpaceToPlus)
                        if not kb.tamperFunctions:
                            for _ in percents:
                                payload = payload.replace("%%%s" % _, "%%25%s" % _)

                        payload = urlencode(payload, safe='%', spaceplus=kb.postSpaceToPlus)
                        value = agent.replacePayload(value, payload)
                        postUrlEncode = False

            if conf.hpp:
                if (extractRegexResult(r"\.(?P<result>\w+)(?:\?|\Z)", conf.url) or "").lower() not in (WEB_PLATFORM.ASP, WEB_PLATFORM.ASPX):
                    warnMsg = "HTTP parameter pollution should work only against "
                    warnMsg += "ASP(.NET) targets"
                    singleTimeWarnMessage(warnMsg)
                if place in (PLACE.GET, PLACE.POST):
                    _ = re.escape(PAYLOAD_DELIMITER)
                    match = re.search(r"(?P<name>\w+)=%s(?P<value>.+?)%s" % (_, _), value)
                    if match:
                        payload = match.group("value")

                        for splitter in (urlencode(' '), ' '):
                            if splitter in payload:
                                prefix, suffix = ("*/", "/*") if splitter == ' ' else (urlencode(_) for _ in ("*/", "/*"))
                                parts = payload.split(splitter)
                                parts[0] = "%s%s" % (parts[0], suffix)
                                parts[-1] = "%s%s=%s%s" % (DEFAULT_GET_POST_DELIMITER, match.group("name"), prefix, parts[-1])
                                for i in xrange(1, len(parts) - 1):
                                    parts[i] = "%s%s=%s%s%s" % (DEFAULT_GET_POST_DELIMITER, match.group("name"), prefix, parts[i], suffix)
                                payload = "".join(parts)

                        for splitter in (urlencode(','), ','):
                            payload = payload.replace(splitter, "%s%s=" % (DEFAULT_GET_POST_DELIMITER, match.group("name")))

                        value = agent.replacePayload(value, payload)
                else:
                    warnMsg = "HTTP parameter pollution works only with regular "
                    warnMsg += "GET and POST parameters"
                    singleTimeWarnMessage(warnMsg)

        if place:
            value = agent.removePayloadDelimiters(value)

        if PLACE.GET in conf.parameters:
            get = conf.parameters[PLACE.GET] if place != PLACE.GET or not value else value
        elif place == PLACE.GET:  # Note: for (e.g.) checkWaf() when there are no GET parameters
            get = value

        if PLACE.POST in conf.parameters:
            post = conf.parameters[PLACE.POST] if place != PLACE.POST or not value else value
        elif place == PLACE.POST:
            post = value

        if PLACE.CUSTOM_POST in conf.parameters:
            post = conf.parameters[PLACE.CUSTOM_POST].replace(kb.customInjectionMark, "") if place != PLACE.CUSTOM_POST or not value else value
            post = post.replace(ASTERISK_MARKER, '*') if post else post

        if PLACE.COOKIE in conf.parameters:
            cookie = conf.parameters[PLACE.COOKIE] if place != PLACE.COOKIE or not value else value

        if PLACE.USER_AGENT in conf.parameters:
            ua = conf.parameters[PLACE.USER_AGENT] if place != PLACE.USER_AGENT or not value else value

        if PLACE.REFERER in conf.parameters:
            referer = conf.parameters[PLACE.REFERER] if place != PLACE.REFERER or not value else value

        if PLACE.HOST in conf.parameters:
            host = conf.parameters[PLACE.HOST] if place != PLACE.HOST or not value else value

        if PLACE.URI in conf.parameters:
            uri = conf.url if place != PLACE.URI or not value else value
        else:
            uri = conf.url

        if value and place == PLACE.CUSTOM_HEADER:
            if value.split(',')[0].capitalize() == PLACE.COOKIE:
                cookie = value.split(',', 1)[-1]
            else:
                auxHeaders[value.split(',')[0]] = value.split(',', 1)[-1]

        if conf.csrfToken:
            token = AttribDict()

            def _adjustParameter(paramString, parameter, newValue):
                retVal = paramString

                if urlencode(parameter) in paramString:
                    parameter = urlencode(parameter)

                # Note: anchor to a real parameter boundary (start or right after the active parameter
                # delimiter - '&' by default, option '--param-del' otherwise) so that adjusting e.g.
                # 'token' does not match inside a longer name like 'csrf_token'/'user_token' and rewrite
                # the wrong parameter (which broke anti-CSRF token injection); the value span has to
                # stop at that same delimiter or a following parameter gets swallowed and dropped
                delimiter = conf.paramDel or DEFAULT_GET_POST_DELIMITER
                match = re.search(r"(?is)(?:\A|(?<=%s))%s=.*?(?=%s|\Z)" % (re.escape(delimiter), re.escape(parameter), re.escape(delimiter)), paramString)
                if match:
                    retVal = "%s%s=%s%s" % (paramString[:match.start()], parameter, newValue, paramString[match.end():])
                else:
                    match = re.search(r"(?i)[\"']%s[\"']\s*:\s*[\"'](?P<value>[^\"']*)" % re.escape(parameter), paramString) or kb.postHint == POST_HINT.MULTIPART and re.search(r"(?is)\bname=\"?%s\"?[ \t]*(?=[\r\n;])[^\n]*\n(?:[^\r\n]+\r?\n)*\r?\n(?P<value>.*?)(?=\r?\n--)" % re.escape(parameter), paramString)
                    if match:
                        retVal = "%s%s%s" % (paramString[:match.start("value")], newValue, paramString[match.end("value"):])

                return retVal

            for attempt in xrange(conf.csrfRetries + 1):
                if token:
                    break

                if attempt > 0:
                    warnMsg = "unable to find anti-CSRF token '%s' at '%s'" % (conf.csrfToken._original, conf.csrfUrl or conf.url)
                    warnMsg += ". sqlmap is going to retry the request"
                    logger.warning(warnMsg)

                page, headers, code = Connect.getPage(url=conf.csrfUrl or conf.url, post=conf.csrfData or (conf.data if conf.csrfUrl == conf.url and (conf.csrfMethod or "").upper() == HTTPMETHOD.POST else None), method=conf.csrfMethod or (conf.method if conf.csrfUrl == conf.url else None), cookie=conf.parameters.get(PLACE.COOKIE), direct=True, silent=True, ua=conf.parameters.get(PLACE.USER_AGENT), referer=conf.parameters.get(PLACE.REFERER), host=conf.parameters.get(PLACE.HOST))
                page = urldecode(page, spaceplus=False)  # for anti-CSRF tokens with special characters in their name (e.g. 'foo:bar=...') - Note: '+' is a legitimate (e.g. Base64) token value character

                match = re.search(r"(?i)<input[^>]+\bname=[\"']?(?P<name>%s)\b[^>]*\bvalue=[\"']?(?P<value>[^>'\"]*)" % conf.csrfToken, page or "", re.I)

                if not match:
                    match = re.search(r"(?i)<input[^>]+\bvalue=[\"']?(?P<value>[^>'\"]*)[\"']?[^>]*\bname=[\"']?(?P<name>%s)\b" % conf.csrfToken, page or "", re.I)

                    if not match:
                        match = re.search(r"(?P<name>%s)[\"']\s*:\s*[\"'](?P<value>[^\"']+)" % conf.csrfToken, page or "", re.I)

                        if not match:
                            match = re.search(r"\b(?P<name>%s)\s*[:=]\s*(?P<value>[^\s;,]+)" % conf.csrfToken, getUnicode(headers), re.I)

                            if not match:
                                match = re.search(r"\b(?P<name>%s)\s*=\s*['\"]?(?P<value>[^;'\"]+)" % conf.csrfToken, page or "", re.I)

                                if not match:
                                    match = re.search(r"<meta\s+name=[\"']?(?P<name>%s)[\"']?[^>]+\b(value|content)=[\"']?(?P<value>[^>\"']+)" % conf.csrfToken, page or "", re.I)

                if match:
                    token.name, token.value = match.group("name"), match.group("value")

                    match = re.search(r"String\.fromCharCode\(([\d+, ]+)\)", token.value)
                    if match:
                        token.value = "".join(_unichr(int(_) & 0xffff) for _ in re.findall(r"\d+", match.group(1)))  # Note: same as in JavaScript (UTF-16 code units)

                if not token:
                    if conf.csrfUrl and conf.csrfToken and conf.csrfUrl != conf.url and code == _http_client.OK:
                        if headers and PLAIN_TEXT_CONTENT_TYPE in headers.get(HTTP_HEADER.CONTENT_TYPE, ""):
                            token.name = conf.csrfToken
                            token.value = (page or "").strip()

                    if not token and conf.cj and any(re.search(conf.csrfToken, _.name, re.I) for _ in conf.cj):
                        for _ in conf.cj:
                            if re.search(conf.csrfToken, _.name, re.I):
                                token.name, token.value = _.name, _.value or ""  # Note: 'Set-Cookie: foo' (i.e. without '=') has a value of None
                                if not any(re.search(conf.csrfToken, ' '.join(_), re.I) for _ in (conf.paramDict.get(PLACE.GET, {}), conf.paramDict.get(PLACE.POST, {}))) and not any(isCsrfHeader(_[0], token.name) for _ in conf.httpHeaders):
                                    if post:
                                        post = "%s%s%s=%s" % (post, conf.paramDel or DEFAULT_GET_POST_DELIMITER, token.name, token.value)
                                    elif get:
                                        get = "%s%s%s=%s" % (get, conf.paramDel or DEFAULT_GET_POST_DELIMITER, token.name, token.value)
                                    else:
                                        get = "%s=%s" % (token.name, token.value)
                                break

            if not token:
                errMsg = "anti-CSRF token '%s' can't be found at '%s'" % (conf.csrfToken._original, conf.csrfUrl or conf.url)
                if not conf.csrfUrl:
                    errMsg += ". You can try to rerun by providing "
                    errMsg += "a valid value for option '--csrf-url'"
                raise SqlmapTokenException(errMsg)

            if token:
                token.value = token.value.strip("'\"")

                # Note: (decoded) token value has to be URL encoded for (URL encoded) places (e.g. Base64 token 'ab+cd/ef==' -> 'ab%2Bcd%2Fef%3D%3D')
                encoded = urlencode(token.value, convall=True)

                for candidate in (PLACE.GET, PLACE.POST, PLACE.CUSTOM_POST, PLACE.URI):
                    if candidate in conf.parameters:
                        if candidate == PLACE.URI and uri:
                            base, _, query = uri.partition('?')     # Note: adjusting (only) the query part, as the token can be right after the '?'
                            uri = "%s?%s" % (base, _adjustParameter(query, token.name, encoded)) if query else uri
                        elif candidate == PLACE.GET and get:
                            get = _adjustParameter(get, token.name, encoded)
                        elif candidate in (PLACE.POST, PLACE.CUSTOM_POST) and post:
                            post = _adjustParameter(post, token.name, encoded if candidate == PLACE.POST or kb.postUrlEncode and not kb.postHint else token.value)

                for i in xrange(len(conf.httpHeaders)):
                    if conf.httpHeaders[i][0].lower() == token.name.lower():
                        conf.httpHeaders[i] = (conf.httpHeaders[i][0], token.value)
                    elif isCsrfHeader(conf.httpHeaders[i][0], token.name):
                        conf.httpHeaders[i] = (conf.httpHeaders[i][0], re.sub(r"[\r\n]+", "", urldecode(token.value, convall=True, spaceplus=False)))  # Note: same as in JavaScript frameworks (decoded value of the cookie)

        if conf.rParam:
            def _randomizeParameter(paramString, randomParameter, delimiter=conf.paramDel):
                retVal = paramString
                delimiter = re.escape(delimiter or "&;")
                # Note: anchor to a real parameter boundary (start, or the ('&'/';' by default) delimiter with any
                # following space), like _adjustParameter, so randomizing 'id' does not match inside a
                # longer name such as 'user-id'/'session-id'; the captured prefix is kept on replace
                match = re.search(r"(?:\A|[%s]\s*)%s=(?P<value>[^%s]*)" % (delimiter, re.escape(randomParameter), delimiter), paramString)
                if match:
                    origValue = match.group("value")
                    newValue = randomizeParameterValue(origValue) if randomParameter not in kb.randomPool else random.sample(kb.randomPool[randomParameter], 1)[0]
                    retVal = re.sub(r"(\A|[%s]\s*)%s=[^%s]*" % (delimiter, re.escape(randomParameter), delimiter), lambda m: "%s%s=%s" % (m.group(1), randomParameter, newValue), paramString)
                else:
                    match = re.search(r"(\A|\b)(%s\b[^\w]+)(?P<value>\w+)" % re.escape(randomParameter), paramString)
                    if match:
                        origValue = match.group("value")
                        newValue = randomizeParameterValue(origValue) if randomParameter not in kb.randomPool else random.sample(kb.randomPool[randomParameter], 1)[0]
                        retVal = paramString.replace(match.group(0), "%s%s" % (match.group(2), newValue))
                return retVal

            for randomParameter in conf.rParam:
                for item in (PLACE.GET, PLACE.POST, PLACE.COOKIE, PLACE.URI, PLACE.CUSTOM_POST):
                    if item in conf.parameters:
                        if item == PLACE.GET and get:
                            get = _randomizeParameter(get, randomParameter)
                        elif item in (PLACE.POST, PLACE.CUSTOM_POST) and post:
                            post = _randomizeParameter(post, randomParameter)
                        elif item == PLACE.COOKIE and cookie:
                            cookie = _randomizeParameter(cookie, randomParameter, conf.cookieDel)
                        elif item == PLACE.URI and uri:
                            uri = _randomizeParameter(uri, randomParameter)

        if conf.evalCode:
            delimiter = conf.paramDel or DEFAULT_GET_POST_DELIMITER
            variables = {"uri": uri, "lastPage": threadData.lastPage, "_locals": locals(), "cookie": cookie}
            originals = {}

            if not get and PLACE.URI in conf.parameters:
                query = _urllib.parse.urlsplit(uri).query or ""
            else:
                query = None

            for item in filterNone((get, post if not kb.postHint else None, query)):
                for part in item.split(delimiter):
                    if '=' in part:
                        name, value = part.split('=', 1)
                        name = name.strip()
                        if safeVariableNaming(name) != name:
                            conf.evalCode = re.sub(r"\b%s\b" % re.escape(name), safeVariableNaming(name), conf.evalCode)
                            name = safeVariableNaming(name)
                        value = urldecode(value, convall=True, spaceplus=(item == post and kb.postSpaceToPlus))
                        variables[name] = value

            if post and kb.postHint in (POST_HINT.JSON, POST_HINT.JSON_LIKE, POST_HINT.GRPC_WEB):
                json_ = parseJson(post)
                for name, value in (json_ if isinstance(json_, dict) else {}).items():
                    if safeVariableNaming(name) != name:
                        conf.evalCode = re.sub(r"\b%s\b" % re.escape(name), safeVariableNaming(name), conf.evalCode)
                        name = safeVariableNaming(name)
                    variables[name] = value

            if cookie:
                for part in cookie.split(conf.cookieDel or DEFAULT_COOKIE_DELIMITER):
                    if '=' in part:
                        name, value = part.split('=', 1)
                        name = name.strip()
                        if safeVariableNaming(name) != name:
                            conf.evalCode = re.sub(r"\b%s\b" % re.escape(name), safeVariableNaming(name), conf.evalCode)
                            name = safeVariableNaming(name)
                        value = urldecode(value, convall=True)
                        variables[name] = value

            while True:
                try:
                    compile(getBytes(re.sub(r"\s*;\s*", "\n", conf.evalCode)), "", "exec")
                except SyntaxError as ex:
                    if ex.text:
                        original = replacement = getUnicode(ex.text.strip())

                        if '=' in original:
                            name, value = original.split('=', 1)
                            name = name.strip()
                            if safeVariableNaming(name) != name:
                                replacement = re.sub(r"\b%s\b" % re.escape(name), safeVariableNaming(name), replacement)
                        else:
                            for _ in re.findall(r"[A-Za-z_]+", original)[::-1]:
                                if safeVariableNaming(_) != _:
                                    replacement = replacement.replace(_, safeVariableNaming(_))
                                    break

                        if original == replacement:
                            conf.evalCode = conf.evalCode.replace(EVALCODE_ENCODED_PREFIX, "")
                            break
                        else:
                            conf.evalCode = conf.evalCode.replace(getUnicode(ex.text.strip(), UNICODE_ENCODING), replacement)
                    else:
                        break
                else:
                    break

            originals.update(variables)
            evaluateCode(conf.evalCode, variables)

            for variable in list(variables.keys()):
                if unsafeVariableNaming(variable) != variable:
                    entry = variables[variable]
                    del variables[variable]
                    variables[unsafeVariableNaming(variable)] = entry

            # Note: (HTTP) parameters could have the same names, while provided code can delete those or reuse the names for something else (e.g. imported Cookie class)
            skip = ["__builtins__"]

            if originals["uri"] is uri:
                skip.append("uri")
                uri = variables.get("uri") if isinstance(variables.get("uri"), (six.string_types, type(None))) else uri

            if originals["cookie"] is cookie:
                skip.append("cookie")
                cookie = variables.get("cookie") if isinstance(variables.get("cookie"), (six.string_types, type(None))) else cookie

            for name, entry in variables.items():
                if name not in skip and originals.get(name, "") != entry:
                    if isinstance(entry, (int, float, six.string_types, six.binary_type)):
                        found = False
                        unquoted = isinstance(entry, (int, float))
                        entry = getUnicode(entry, UNICODE_ENCODING)
                        entry = entry.lower() if isinstance(variables[name], bool) and kb.postHint in (POST_HINT.JSON, POST_HINT.JSON_LIKE, POST_HINT.GRPC_WEB) else entry

                        if kb.postHint == POST_HINT.MULTIPART:
                            boundary = extractRegexResult(r"boundary=\"?(?P<result>[^\s;\"]+)", contentType) or findMultipartPostBoundary(post)
                            if boundary:
                                boundary = "--%s" % boundary
                                parts = post.split(boundary)
                                match = re.search(r'\bname="%s"' % re.escape(name), post)
                                if not match and len(parts) > 1:
                                    parts.insert(2, parts[1])
                                    parts[2] = re.sub(r'\bname="[^"]+"[^\r\n]*', lambda _: 'name="%s"' % name, parts[2])
                                for i in xrange(len(parts)):
                                    part = parts[i]
                                    if re.search(r'\bname="%s"' % re.escape(name), part):
                                        match = re.search(r"(?s)\A.+?\r?\n\r?\n", part)
                                        if match:
                                            found = True
                                            first = match.group(0)
                                            second = part[len(first):]
                                            second = re.sub(r"(?s).+?(\r?\n?\-*\Z)", lambda _: "%s%s" % (entry, _.group(1)), second)
                                            parts[i] = "%s%s" % (first, second)
                                post = boundary.join(parts)

                        elif kb.postHint and re.search(r"\b%s\b" % re.escape(name), post or ""):
                            if kb.postHint in (POST_HINT.XML, POST_HINT.SOAP):
                                if re.search(r"<%s\b" % re.escape(name), post):
                                    found = True
                                    post = re.sub(r"(?s)(<%s\b[^>]*>)(.*?)(</%s)" % (re.escape(name), re.escape(name)), r"\g<1>%s\g<3>" % entry.replace('\\', r'\\'), post)
                                elif re.search(r"\b%s>" % re.escape(name), post):
                                    found = True
                                    post = re.sub(r"(?s)(\b%s>)(.*?)(</[^<]*\b%s>)" % (re.escape(name), re.escape(name)), r"\g<1>%s\g<3>" % entry.replace('\\', r'\\'), post)

                            elif kb.postHint in (POST_HINT.JSON, POST_HINT.JSON_LIKE, POST_HINT.GRPC_WEB):
                                match = re.search(r"['\"]%s['\"]:" % re.escape(name), post)
                                if match:
                                    quote = match.group(0)[0]
                                    post = post.replace("\\%s" % quote, BOUNDARY_BACKSLASH_MARKER)
                                    match = re.search(r"(%s%s%s:\s*)(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null|%s[^%s]*%s)" % (quote, re.escape(name), quote, quote, quote, quote), post)
                                    if match:
                                        found = True
                                        post = post.replace(match.group(0), "%s%s" % (match.group(1), entry if unquoted or entry.isdigit() and match.group(2)[0] != quote else "%s%s%s" % (quote, escapePostHintValue(entry), quote)))
                                    post = post.replace(BOUNDARY_BACKSLASH_MARKER, "\\%s" % quote)

                            regex = r"\b(%s)\b([^\w]+)(\w+)" % re.escape(name)
                            if not found and re.search(regex, (post or "")):
                                found = True
                                post = re.sub(regex, r"\g<1>\g<2>%s" % entry.replace('\\', r'\\'), post)

                        regex = r"((\A|%s)%s=).*?(%s|\Z)" % (re.escape(delimiter), re.escape(name), re.escape(delimiter))
                        if not found and re.search(regex, (post or "")):
                            found = True
                            post = re.sub(regex, r"\g<1>%s\g<3>" % entry.replace('\\', r'\\'), post)

                        if re.search(regex, (get or "")):
                            found = True
                            get = re.sub(regex, r"\g<1>%s\g<3>" % entry.replace('\\', r'\\'), get)

                        if re.search(regex, (query or "")):
                            found = True
                            uri = re.sub(regex.replace(r"\A", r"\?"), r"\g<1>%s\g<3>" % entry.replace('\\', r'\\'), uri)

                        regex = r"((\A|%s\s*)%s=).*?(%s|\Z)" % (re.escape(conf.cookieDel or DEFAULT_COOKIE_DELIMITER), re.escape(name), re.escape(conf.cookieDel or DEFAULT_COOKIE_DELIMITER))
                        if re.search(regex, (cookie or "")):
                            found = True
                            cookie = re.sub(regex, r"\g<1>%s\g<3>" % entry.replace('\\', r'\\'), cookie)

                        if not found:
                            if post is not None:
                                if kb.postHint in (POST_HINT.JSON, POST_HINT.JSON_LIKE, POST_HINT.GRPC_WEB):
                                    match = re.search(r"['\"]", post)
                                    if match:
                                        quote = match.group(0)
                                        post = re.sub(r"\}\Z", "%s%s}" % (',' if re.search(r"\w", post) else "", "%s%s%s:%s" % (quote, name, quote, entry if unquoted or entry.isdigit() else "%s%s%s" % (quote, escapePostHintValue(entry).replace('\\', r'\\'), quote))), post)
                                else:
                                    post += "%s%s=%s" % (delimiter, name, entry)
                            elif get is not None:
                                get += "%s%s=%s" % (delimiter, name, entry)
                            elif cookie is not None:
                                cookie += "%s%s=%s" % (conf.cookieDel or DEFAULT_COOKIE_DELIMITER, name, entry)

        if not conf.skipUrlEncode:
            get = urlencode(get, safe="%%&=-_%s" % (conf.paramDel or ""), limit=True)

        if post is not None:
            if place not in (PLACE.POST, PLACE.CUSTOM_POST) and hasattr(post, UNENCODED_ORIGINAL_VALUE):
                post = getattr(post, UNENCODED_ORIGINAL_VALUE)
            elif postUrlEncode:
                post = urlencode(post, safe="%%&=-_%s" % (conf.paramDel or ""), spaceplus=kb.postSpaceToPlus)

        # The timeless path returns before the ordinary send, so run the '--safe-url'/'--safe-req' keep-alive
        # for it too - a long extraction otherwise loses the session it depends on. Not under buildOnly:
        # that is the timeless oracle assembling the very requests of this comparison, and counting each of
        # them would fire the safe request several times per bit.
        if (conf.safeFreq or 0) > 0 and not buildOnly:
            kb.queryCounter += 1
            if kb.queryCounter % conf.safeFreq == 0:
                # Note: "safe" visit must not carry the payload (e.g. in case of Cookie injection)
                if conf.safeUrl:
                    Connect.getPage(url=conf.safeUrl, post=conf.safePost, cookie=conf.parameters.get(PLACE.COOKIE) if place == PLACE.COOKIE else cookie, direct=True, silent=True, ua=ua, referer=referer, host=host)
                elif kb.safeReq:
                    Connect.getPage(url=kb.safeReq.url, post=kb.safeReq.post, method=kb.safeReq.method, auxHeaders=kb.safeReq.headers, direct=True)

        # When the timeless oracle is engaged (by action() at the start of extraction, so the heavy vector
        # is in place before any payload is built), a boolean comparison is answered by relative HTTP/2
        # response order instead of wall-clock timing - orders of magnitude faster and jitter-immune, and
        # it skips the time-based statistical warm-up entirely. The comparison request is assembled exactly
        # as it would be sent (buildOnly) and the bit is read from a coalesced pair. Not engaged -> timing.
        if timeBasedCompare and kb.get("timeless") is not None:
            from lib.request.timeless import CONNECTIVITY_ERRORS
            from lib.request.timeless import TimelessUnusable
            from lib.request.timeless import disengage
            from lib.request.timeless import negatePayload
            # Build the condition and negation requests through the SAME path (queryPage buildOnly on the
            # raw pre-placement value) so the pair differs ONLY by the negated comparison - building cond
            # from the already-placed uri/get/post while neg goes through fresh placement would make them
            # non-corresponding and flip the order.
            negValue = negatePayload(timelessOrigValue)
            try:
                if negValue is None:
                    # No sentinels (a tamper script mangled them, or a non-timeless vector slipped through):
                    # the symmetric oracle cannot be built, and there is no calibrated alternative reading.
                    raise TimelessUnusable("payload carries no negatable comparison")
                condSpec = Connect.queryPage(timelessOrigValue, place=place, buildOnly=True)
                negSpec = Connect.queryPage(negValue, place=place, buildOnly=True)
                return kb.timeless.readBitFromSpecs(condSpec, negSpec)
            except CONNECTIVITY_ERRORS as ex:
                # Either the oracle can no longer be trusted (a fresh connection failed calibration, the
                # responses drifted off the calibrated control) or the target stopped negotiating HTTP/2
                # altogether. Disengage - which restores the classic time-based vector - and answer this
                # comparison the wall-clock way instead of crashing the scan. The payload in flight was
                # forged from the heavy (millisecond) vector, so it has to be re-forged onto the restored
                # one first: re-sending it as-is would read False whatever the truth.
                warnMsg = "HTTP/2 timeless timing is no longer reliable ('%s'). Falling back to classic time-based" % getSafeExString(ex)
                singleTimeWarnMessage(warnMsg)
                disengage()
                # Re-run this comparison the wall-clock way. The payload in flight was forged from the
                # heavy (millisecond) vector, so re-sending it as-is would read False whatever the truth -
                # the straggler rewrite at the top of queryPage puts it back on the restored vector, the
                # same way it will handle the rest of this value.
                if kb.get("timelessRestore"):
                    return Connect.queryPage(timelessOrigValue, place=place, content=content, getRatioValue=getRatioValue, silent=silent, method=method, timeBasedCompare=timeBasedCompare, noteResponseTime=noteResponseTime, auxHeaders=auxHeaders, response=response, raise404=raise404, removeReflection=removeReflection, disableTampering=disableTampering, ignoreSecondOrder=ignoreSecondOrder)

        if timeBasedCompare and not conf.disableStats:
            if len(kb.responseTimes.get(kb.responseTimeMode, [])) < MIN_TIME_RESPONSES:
                clearConsoleLine()

                kb.responseTimes.setdefault(kb.responseTimeMode, [])

                if conf.tor:
                    warnMsg = "it's highly recommended to avoid usage of switch '--tor' for "
                    warnMsg += "time-based injections because of inherent high latency time"
                    singleTimeWarnMessage(warnMsg)

                warnMsg = "[%s] [WARNING] %stime-based comparison requires " % (time.strftime("%X"), "(case) " if kb.responseTimeMode else "")
                warnMsg += "%s statistical model, please wait" % ("larger" if len(kb.responseTimes) == 1 else "reset of")
                dataToStdout(warnMsg)

                while len(kb.responseTimes[kb.responseTimeMode]) < MIN_TIME_RESPONSES:
                    _ = kb.responseTimePayload.replace(RANDOM_INTEGER_MARKER, str(randomInt(6))).replace(RANDOM_STRING_MARKER, randomStr()) if kb.responseTimePayload else kb.responseTimePayload
                    Connect.queryPage(value=_, content=True, raise404=False)
                    dataToStdout('.')

                dataToStdout(" (done)\n")

            elif not kb.testMode:
                warnMsg = "it is very important to not stress the network connection "
                warnMsg += "during usage of time-based payloads to prevent potential "
                warnMsg += "disruptions"
                singleTimeWarnMessage(warnMsg)

            if not kb.laggingChecked:
                kb.laggingChecked = True

                deviation = stdev(kb.responseTimes[kb.responseTimeMode])

                if deviation is not None and deviation > WARN_TIME_STDEV:
                    kb.adjustTimeDelay = ADJUST_TIME_DELAY.DISABLE

                    warnMsg = "considerable lagging has been detected "
                    warnMsg += "in connection response(s). Please use as high "
                    warnMsg += "value for option '--time-sec' as possible (e.g. "
                    warnMsg += "10 or more)"
                    logger.critical(warnMsg)

        start = time.time()

        excludedTime = threadData.excludedTime

        if kb.nullConnection and not content and not response and not timeBasedCompare:
            noteResponseTime = False

            try:
                pushValue(kb.pageCompress)
                kb.pageCompress = False

                if kb.nullConnection == NULLCONNECTION.HEAD:
                    method = HTTPMETHOD.HEAD
                elif kb.nullConnection == NULLCONNECTION.RANGE:
                    auxHeaders[HTTP_HEADER.RANGE] = "bytes=-1"

                _, headers, code = Connect.getPage(url=uri, get=get, post=post, method=method, cookie=cookie, ua=ua, referer=referer, host=host, silent=silent, auxHeaders=auxHeaders, raise404=raise404, skipRead=(kb.nullConnection == NULLCONNECTION.SKIP_READ))

                if headers:
                    try:
                        if kb.nullConnection in (NULLCONNECTION.HEAD, NULLCONNECTION.SKIP_READ) and headers.get(HTTP_HEADER.CONTENT_LENGTH):
                            pageLength = int(headers[HTTP_HEADER.CONTENT_LENGTH].split(',')[0])
                        elif kb.nullConnection == NULLCONNECTION.RANGE and headers.get(HTTP_HEADER.CONTENT_RANGE):
                            pageLength = int(headers[HTTP_HEADER.CONTENT_RANGE][headers[HTTP_HEADER.CONTENT_RANGE].find('/') + 1:])
                    except ValueError:
                        pass
            finally:
                kb.pageCompress = popValue()

        # Timeless-timing oracle: after all placement/tampering, hand back the fully-assembled request
        # (url, method, headers, post) instead of sending it, so two payloads can be coalesced into one
        # multiplexed HTTP/2 pair (lib/request/timeless.py).
        if buildOnly:
            return Connect.getPage(url=uri, get=get, post=post, method=method, cookie=cookie, ua=ua, referer=referer, host=host, silent=True, auxHeaders=auxHeaders, buildOnly=True)

        if pageLength is None:
            try:
                page, headers, code = Connect.getPage(url=uri, get=get, post=post, method=method, cookie=cookie, ua=ua, referer=referer, host=host, silent=silent, auxHeaders=auxHeaders, response=response, raise404=raise404, ignoreTimeout=timeBasedCompare)
            except MemoryError:
                page, headers, code = None, None, None
                warnMsg = "site returned an insanely large response"
                if kb.testMode:
                    warnMsg += " in testing phase. This is a common "
                    warnMsg += "behavior in custom WAF/IPS solutions"
                singleTimeWarnMessage(warnMsg)

        if not ignoreSecondOrder:
            if conf.secondUrl:
                page, headers, code = Connect.getPage(url=conf.secondUrl, cookie=cookie, ua=ua, silent=silent, auxHeaders=auxHeaders, response=response, raise404=False, ignoreTimeout=timeBasedCompare, refreshing=True)
            elif kb.secondReq:
                def _(value):
                    if kb.customInjectionMark in (value or ""):
                        if payload is None:
                            value = value.replace(kb.customInjectionMark, "")
                        else:
                            value = re.sub(r"\w*%s" % re.escape(kb.customInjectionMark), lambda _: payload, value)  # Note: function replacement inserts payload literally - avoids re.sub interpreting backslashes / group refs (e.g. \1, \g<...>) in the payload
                    return value
                page, headers, code = Connect.getPage(url=_(kb.secondReq[0]), post=_(kb.secondReq[2]), method=kb.secondReq[1], cookie=kb.secondReq[3], silent=silent, auxHeaders=dict(auxHeaders, **dict(kb.secondReq[4])), response=response, raise404=False, ignoreTimeout=timeBasedCompare, refreshing=True)

        threadData.lastQueryDuration = max(0, calculateDeltaSeconds(start) - (threadData.excludedTime - excludedTime))

        kb.originalCode = code if kb.originalCode is None else kb.originalCode
        kb.originalPage = page if kb.originalPage is None else kb.originalPage

        if kb.testMode:
            kb.testQueryCount += 1

        if timeBasedCompare:
            retVal = wasLastResponseDelayed()
            kb.trueAnswers = kb.trueAnswers + 1 if retVal else 0
            return retVal
        elif noteResponseTime:
            kb.responseTimes.setdefault(kb.responseTimeMode, [])
            kb.responseTimes[kb.responseTimeMode].append(threadData.lastQueryDuration)
            if len(kb.responseTimes[kb.responseTimeMode]) > MAX_TIME_RESPONSES:
                kb.responseTimes[kb.responseTimeMode] = kb.responseTimes[kb.responseTimeMode][-MAX_TIME_RESPONSES // 2:]

        if not response and removeReflection:
            page = removeReflectiveValues(page, payload)

        lowered = (page or "").lower()  # Note: used for (much faster) prefiltering, as (case-insensitive) regular expressions are slow on large pages

        kb.maxConnectionsFlag = "connection" in lowered and re.search(MAX_CONNECTIONS_REGEX, page, re.I) is not None

        message = extractRegexResult(PERMISSION_DENIED_REGEX, page, re.I) if any(_ in lowered for _ in ("denied", "forbidden", "unauthorized", "rejected", "not allowed")) else None
        if message:
            kb.permissionFlag = True
            singleTimeWarnMessage("potential permission problems detected ('%s')" % message)

        headers = patchHeaders(headers)

        if content or response:
            return page, headers, code

        if getRatioValue:
            return comparison(page, headers, code, getRatioValue=False, pageLength=pageLength), comparison(page, headers, code, getRatioValue=True, pageLength=pageLength)
        else:
            retVal = comparison(page, headers, code, getRatioValue, pageLength)
            kb.trueAnswers = kb.trueAnswers + 1 if retVal else 0
            return retVal

def setHTTPHandlers():  # Cross-referenced function
    raise NotImplementedError
