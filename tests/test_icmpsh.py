#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

ICMP shell master (extra/icmpsh): data exchanged with the slave has to be handled as bytes
"""

import io
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

import extra.icmpsh.icmpsh_m as im

class _Packet(object):
    ICMP_ECHOREPLY = 0

    def __init__(self, data=None):
        self.data = data

    def __getattr__(self, name):
        return lambda *args: None

class _Request(_Packet):
    def child(self):
        return self

    get_ip_dst = lambda self: "127.0.0.1"
    get_ip_src = lambda self: "127.0.0.2"
    get_icmp_type = lambda self: 8
    get_data_as_string = lambda self: b"C:\\caf\x82>"

@unittest.skipIf(os.name == "nt", "icmpsh master can only run on Posix systems")
class TestIcmpshMaster(unittest.TestCase):
    def test_exchange(self):
        sent = []

        def Data(value):
            self.assertIsInstance(value, bytes)
            sent.append(value)

        impacket = types.ModuleType("impacket")
        impacket.ImpactDecoder = types.ModuleType("ImpactDecoder")
        impacket.ImpactPacket = types.ModuleType("ImpactPacket")
        impacket.ImpactDecoder.IPDecoder = lambda: type("Decoder", (object,), {"decode": lambda self, _: _Request()})()
        impacket.ImpactPacket.IP = impacket.ImpactPacket.ICMP = _Packet
        impacket.ImpactPacket.Data = Data

        class Socket(_Packet):
            recv = lambda self, size: b"x"

        lines = ["whoami\n", "exit\n"]
        stdin = type("Input", (object,), {"fileno": lambda self: 0, "readline": lambda self: lines.pop(0)})()
        stdout = io.StringIO() if sys.version_info[0] >= 3 else io.BytesIO()
        saved = (sys.stdin, sys.stdout, sys.modules.get("impacket"), im.setNonBlocking, im.socket, im.select)

        try:
            sys.stdin, sys.stdout, sys.modules["impacket"] = stdin, stdout, impacket
            im.setNonBlocking = lambda fd: None
            im.socket = type("socket", (object,), {"socket": staticmethod(lambda *args: Socket()), "error": OSError, "AF_INET": 0, "SOCK_RAW": 0, "IPPROTO_ICMP": 0, "IPPROTO_IP": 0, "IP_HDRINCL": 0})
            im.select = type("select", (object,), {"select": staticmethod(lambda r, w, x: (r, w, x))})
            im.main("127.0.0.1", "127.0.0.2")
        finally:
            sys.stdin, sys.stdout, _, im.setNonBlocking, im.socket, im.select = saved
            if _ is None:
                del sys.modules["impacket"]
            else:
                sys.modules["impacket"] = _

        self.assertEqual(sent, [b"whoami\n"])
        self.assertEqual(stdout.getvalue().count("C:\\caf"), 2)

if __name__ == "__main__":
    unittest.main(verbosity=2)
