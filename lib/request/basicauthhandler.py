#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

from lib.core.convert import encodeBase64
from lib.core.enums import HTTP_HEADER
from thirdparty.six.moves import urllib as _urllib

class SmartHTTPBasicAuthHandler(_urllib.request.HTTPBasicAuthHandler):
    """
    Reference: https://selenic.com/hg/rev/6c51a5056020
    Fix for a: https://bugs.python.org/issue8797
    """

    def __init__(self, *args, **kwargs):
        _urllib.request.HTTPBasicAuthHandler.__init__(self, *args, **kwargs)
        self.retried_req = set()
        self.retried_count = 0

    def reset_retry_count(self):
        # Python 2.6.5 will call this on 401 or 407 errors and thus loop
        # forever. We disable reset_retry_count completely and reset in
        # http_error_auth_reqed instead.
        pass

    def http_request(self, req):
        # Note: credentials are sent right away (same as curl does), as some targets (e.g. REST APIs) respond with 401 without asking for them (header 'WWW-Authenticate')
        if not req.has_header(HTTP_HEADER.AUTHORIZATION):
            username, password = self.passwd.find_user_password(None, req.get_full_url())
            if username is not None:
                req.add_unredirected_header(HTTP_HEADER.AUTHORIZATION, "Basic %s" % encodeBase64("%s:%s" % (username, password), binary=False))

        return req

    https_request = http_request

    def http_error_auth_reqed(self, auth_header, host, req, headers):
        # Reset the retry counter once for each request.
        if hash(req) not in self.retried_req:
            self.retried_req.add(hash(req))
            self.retried_count = 0
        else:
            if self.retried_count > 5:
                raise _urllib.error.HTTPError(req.get_full_url(), 401, "basic auth failed", headers, None)
            else:
                self.retried_count += 1

        return _urllib.request.HTTPBasicAuthHandler.http_error_auth_reqed(self, auth_header, host, req, headers)
