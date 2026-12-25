#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Protocol-transcript coverage for the dependency-free wire clients in extra/dbwire: PostgreSQL SCRAM
server verification, MySQL capability negotiation, TDS framing and affected-row counts, Trino session
state, and the shared DB-API error/URL helpers.

Network-free - a fake socket replays a recorded server transcript, so a hostile or malformed peer can be
expressed exactly. These are the cases that are awkward to reach against a real server: a rogue server
that does not know the password, a peer that never terminates a message, a server missing a mandatory
capability.

stdlib unittest only (no pytest / no pip); works on Python 2.7 and 3.x.
"""

import base64
import datetime
import hashlib
import hmac
import os
import socket
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap
bootstrap()

import extra.dbwire as dbwire
from extra.dbwire import clickhouse as _clickhouse
from extra.dbwire import connection_lost
from extra.dbwire import cubrid as _cubrid
from extra.dbwire import firebird as _firebird
from extra.dbwire import http_origin
from extra.dbwire import monetdb as _monetdb
from extra.dbwire import mysql as _mysql
from extra.dbwire import postgres as _postgres
from extra.dbwire import presto as _presto
from extra.dbwire import recvn
from extra.dbwire import sybase as _sybase
from extra.dbwire import tds as _tds


class FakeSocket(object):
    """Replays `inbound` to the client and records everything the client writes."""

    def __init__(self, inbound=b""):
        self.inbound = bytearray(inbound)
        self.sent = bytearray()
        self.timeouts = []
        self.closed = False

    def feed(self, data):
        self.inbound.extend(data)

    def recv(self, count):
        if not self.inbound:
            return b""
        chunk = bytes(self.inbound[:count])
        del self.inbound[:count]
        return chunk

    def sendall(self, data):
        self.sent.extend(data)

    def settimeout(self, value):
        self.timeouts.append(value)

    def setsockopt(self, *_args):
        pass

    def close(self):
        self.closed = True


def _pg(mtype, payload):
    return mtype + struct.pack("!I", len(payload) + 4) + payload


def _scram_transcript(password, client_nonce_from, server_extra="SRV", forge_signature=False, error=None):
    """Builds an AuthenticationSASLContinue + SASLFinal pair the way a real server would."""

    salt = b"0123456789abcdef"
    iterations = 4096
    snonce = client_nonce_from + server_extra
    server_first = "r=%s,s=%s,i=%d" % (snonce, base64.b64encode(salt).decode("ascii"), iterations)
    if error is not None:
        final = "e=%s" % error
    else:
        salted = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        client_first_bare = "n=,r=%s" % client_nonce_from
        auth_message = "%s,%s,c=biws,r=%s" % (client_first_bare, server_first, snonce)
        server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
        signature = hmac.new(server_key, auth_message.encode("ascii"), hashlib.sha256).digest()
        if forge_signature:
            signature = os.urandom(32)
        final = "v=%s" % base64.b64encode(signature).decode("ascii")
    return server_first, final


class PostgresScramTest(unittest.TestCase):
    """RFC 5802 requires the CLIENT to authenticate the server too. dbwire has no TLS underneath, so this
    verification is the only thing standing between a scan and a server that merely answers the port."""

    def _run(self, password="secret", **kwargs):
        sock = FakeSocket(_pg(b"R", struct.pack("!I", 10) + b"SCRAM-SHA-256\x00\x00"))

        def _feed_rest():
            sent = bytes(sock.sent)
            client_first = sent[sent.index(b"SCRAM-SHA-256\x00") + 18:].decode("ascii")
            nonce = [_[2:] for _ in client_first.split(",") if _.startswith("r=")][0]
            server_first, final = _scram_transcript(password, nonce, **kwargs)
            sock.feed(_pg(b"R", struct.pack("!I", 11) + server_first.encode("ascii")))
            sock.feed(_pg(b"R", struct.pack("!I", 12) + final.encode("ascii")))
            sock.feed(_pg(b"R", struct.pack("!I", 0)))

        original = sock.recv

        def recv(count):                # top up lazily, once the client has sent its client-first
            if not sock.inbound and b"SCRAM-SHA-256\x00" in bytes(sock.sent):
                _feed_rest()
            return original(count)

        sock.recv = recv
        return _postgres._authenticate(sock, "user", password)

    def test_valid_server_is_accepted(self):
        self._run()                     # returns on AuthenticationOk without raising

    def test_forged_server_signature_is_rejected(self):
        """A server that does not hold the credentials cannot produce ServerSignature."""
        try:
            self._run(forge_signature=True)
            self.fail("a forged server signature was accepted")
        except dbwire.OperationalError as ex:
            self.assertIn("signature", str(ex))

    def test_server_nonce_must_extend_the_client_nonce(self):
        """A server answering with a nonce of its own has not seen the client's - RFC 5802 5.1."""

        sock = FakeSocket(_pg(b"R", struct.pack("!I", 10) + b"SCRAM-SHA-256\x00\x00"))
        original = sock.recv

        def recv(count):
            if not sock.inbound and b"SCRAM-SHA-256\x00" in bytes(sock.sent):
                server_first, final = _scram_transcript("secret", "COMPLETELYUNRELATED")
                sock.feed(_pg(b"R", struct.pack("!I", 11) + server_first.encode("ascii")))
                sock.feed(_pg(b"R", struct.pack("!I", 12) + final.encode("ascii")))
            return original(count)

        sock.recv = recv
        try:
            _postgres._authenticate(sock, "user", "secret")
            self.fail("an unrelated server nonce was accepted")
        except dbwire.OperationalError as ex:
            self.assertIn("nonce", str(ex))

    def test_server_reported_error_is_surfaced(self):
        try:
            self._run(error="invalid-proof")
            self.fail("a SCRAM error was ignored")
        except dbwire.OperationalError as ex:
            self.assertIn("invalid-proof", str(ex))

    def test_low_iteration_count_is_rejected(self):
        """A tiny iteration count makes an offline attack on the captured exchange cheap."""

        sock = FakeSocket(_pg(b"R", struct.pack("!I", 10) + b"SCRAM-SHA-256\x00\x00"))
        original = sock.recv

        def recv(count):
            if not sock.inbound and b"SCRAM-SHA-256\x00" in bytes(sock.sent):
                sent = bytes(sock.sent)
                client_first = sent[sent.index(b"SCRAM-SHA-256\x00") + 18:].decode("ascii")
                nonce = [_[2:] for _ in client_first.split(",") if _.startswith("r=")][0]
                first = "r=%sSRV,s=%s,i=1" % (nonce, base64.b64encode(b"salt").decode("ascii"))
                sock.feed(_pg(b"R", struct.pack("!I", 11) + first.encode("ascii")))
            return original(count)

        sock.recv = recv
        self.assertRaises(dbwire.OperationalError, _postgres._authenticate, sock, "user", "secret")


def _mysql_handshake(server_caps):
    """The initial handshake packet of a server advertising `server_caps`."""

    payload = b"\x0a" + b"8.0.0-fake\x00" + struct.pack("<I", 1) + b"12345678" + b"\x00"
    payload += struct.pack("<H", server_caps & 0xffff)
    payload += b"\x21" + struct.pack("<H", 2)
    payload += struct.pack("<H", (server_caps >> 16) & 0xffff)
    payload += struct.pack("<B", 21) + (b"\x00" * 10) + b"123456789012\x00"
    payload += b"mysql_native_password\x00"
    return payload


class MysqlCapabilityTest(unittest.TestCase):
    def _connect_with(self, server_caps):
        """Drive the real handshake path with a fake server advertising `server_caps`."""

        payload = _mysql_handshake(server_caps)
        sock = FakeSocket(struct.pack("<I", len(payload))[:3] + b"\x00" + payload)
        self._last_sock = sock
        saved = socket.create_connection
        socket.create_connection = lambda *a, **k: sock
        try:
            _mysql.connect(host="h", port=3306, user="u", password="p", database=None, connect_timeout=1)
        finally:
            socket.create_connection = saved
        return sock

    def test_server_without_protocol_41_is_refused_cleanly(self):
        """Claiming a capability the server never advertised desynchronizes the handshake instead of
        failing; refuse up front."""

        try:
            self._connect_with(_mysql._CLIENT_SECURE_CONNECTION)
            self.fail("a pre-4.1 server was accepted")
        except dbwire.OperationalError as ex:
            self.assertIn("4.1 protocol", str(ex))

    def test_multiple_statements_are_requested(self):
        try:
            self._connect_with(_mysql._CLIENT_PROTOCOL_41 | _mysql._CLIENT_MULTI_STATEMENTS)
        except dbwire.Error:
            pass
        self.assertTrue(struct.unpack("<I", bytes(self._last_sock.sent)[4:8])[0] & _mysql._CLIENT_MULTI_STATEMENTS)

    def test_client_flags_never_exceed_the_server_capabilities(self):
        caps = (_mysql._CLIENT_PROTOCOL_41 | _mysql._CLIENT_SECURE_CONNECTION | _mysql._CLIENT_LONG_PASSWORD)
        try:
            sock = self._connect_with(caps)         # fake server sends nothing back -> auth read fails
        except dbwire.Error:
            sock = self._last_sock
        sent = bytes(sock.sent)
        self.assertTrue(sent, "client sent no handshake response")
        flags = struct.unpack("<I", sent[4:8])[0]
        self.assertEqual(flags & ~caps, 0, "client claimed capabilities the server did not advertise")
        self.assertTrue(flags & _mysql._CLIENT_PROTOCOL_41)
        self.assertFalse(flags & _mysql._CLIENT_PLUGIN_AUTH, "PLUGIN_AUTH was not advertised by the server")


def _mysql_packets(data):
    """Splits a recorded client byte stream into MySQL packet payloads."""

    out, off = [], 0
    while off + 4 <= len(data):
        length = struct.unpack("<I", data[off:off + 3] + b"\x00")[0]
        out.append(bytes(data[off + 4:off + 4 + length]))
        off += 4 + length
    return out


class MysqlConnectTranscriptTest(unittest.TestCase):
    """connect() has to keep the connect deadline armed until the login exchange is over, and the charset
    has to end up set - a swallowed 'SET NAMES' failure decodes every later row as utf-8 that never was."""

    _OK = b"\x00\x00\x00\x02\x00\x00\x00"
    _ERR = b"\xff" + struct.pack("<H", 1115) + b"#42000" + b"Unknown character set: 'utf8mb4'"

    def _packet(self, payload, seq=0):
        return struct.pack("<I", len(payload))[:3] + struct.pack("<B", seq) + payload

    def _connect(self, *replies):
        caps = (_mysql._CLIENT_PROTOCOL_41 | _mysql._CLIENT_SECURE_CONNECTION | _mysql._CLIENT_PLUGIN_AUTH)
        handshake = _mysql_handshake(caps)
        inbound = self._packet(handshake) + b"".join(self._packet(_, 2) for _ in replies)
        sock = FakeSocket(inbound)
        saved = socket.create_connection
        socket.create_connection = lambda *a, **k: sock
        try:
            connection = _mysql.connect(host="h", port=3306, user="u", password="p", database=None, connect_timeout=7)
        finally:
            socket.create_connection = saved
        return connection, sock

    def test_deadline_is_dropped_only_once_logged_in(self):
        _connection, sock = self._connect(self._OK, self._OK, self._OK)
        self.assertIsNone(sock.timeouts[-1], "connect deadline outlived the handshake")
        self.assertNotIn(None, sock.timeouts[:-1], "connect deadline was dropped before the handshake")

    def test_deadline_is_kept_when_the_server_goes_silent(self):
        """A peer that accepts the connection and then says nothing is alive as far as keepalive() is
        concerned - without a deadline the login read never returns."""

        try:
            self._connect()                 # nothing after the handshake packet
            self.fail("a silent server was accepted")
        except dbwire.Error:
            pass

    def test_charset_falls_back_when_utf8mb4_is_rejected(self):
        """Pre-5.5.3 servers have no utf8mb4."""

        _connection, sock = self._connect(self._OK, self._ERR, self._OK, self._OK)
        queries = [_[1:] for _ in _mysql_packets(sock.sent) if _[:1] == b"\x03"]
        self.assertEqual(queries[:2], [b"SET NAMES utf8mb4", b"SET NAMES utf8"])
        self.assertIn(b"SET autocommit=1", queries)

    def test_charset_fallback_is_not_sent_when_utf8mb4_is_accepted(self):
        _connection, sock = self._connect(self._OK, self._OK, self._OK)
        queries = [_[1:] for _ in _mysql_packets(sock.sent) if _[:1] == b"\x03"]
        self.assertEqual(queries, [b"SET NAMES utf8mb4", b"SET autocommit=1"])


class TdsFramingTest(unittest.TestCase):
    def _packet(self, body, eom=True):
        return struct.pack(">BBHHBB", 4, 1 if eom else 0, len(body) + 8, 0, 0, 0) + body

    def test_message_is_reassembled_across_packets(self):
        sock = FakeSocket(self._packet(b"AAA", eom=False) + self._packet(b"BBB", eom=True))
        self.assertEqual(_tds._read_message(sock), b"AAABBB")

    def test_unterminated_message_is_bounded(self):
        """The packet length is 16-bit, so a per-packet cap can never fire: a peer that never sets EOM
        would stream forever. The CUMULATIVE message is what must be bounded."""

        chunk = self._packet(b"A" * 4000, eom=False)
        sock = FakeSocket(chunk * 64)

        original = sock.recv

        def recv(count):                # endless stream of non-final packets
            if not sock.inbound:
                sock.feed(chunk * 64)
            return original(count)

        sock.recv = recv
        saved = _tds._MAX_MESSAGE_LENGTH
        try:
            _tds._MAX_MESSAGE_LENGTH = 100000
            self.assertRaises(dbwire.InterfaceError, _tds._read_message, sock)
        finally:
            _tds._MAX_MESSAGE_LENGTH = saved

    def test_zero_length_packet_is_rejected(self):
        sock = FakeSocket(struct.pack(">BBHHBB", 4, 1, 0, 0, 0, 0))
        self.assertRaises(dbwire.InterfaceError, _tds._read_message, sock)

    def test_done_token_carries_the_affected_row_count(self):
        """DONE reports DoneRowCount when the DONE_COUNT status bit is set - the only place a DML
        statement's affected-row count exists, since it returns no rows."""

        done = struct.pack("<B", 0xfd) + struct.pack("<HHq", _tds._DONE_COUNT, 0, 5000)
        sock = FakeSocket(struct.pack(">BBHHBB", 4, 1, len(done) + 8, 0, 0, 0) + done)
        description, rows, affected = _tds._parse_tokens(sock)
        self.assertIsNone(description)
        self.assertEqual(rows, [])
        self.assertEqual(affected, 5000)

    def test_done_without_the_count_flag_is_not_a_row_count(self):
        done = struct.pack("<B", 0xfd) + struct.pack("<HHq", 0, 0, 1234)
        sock = FakeSocket(struct.pack(">BBHHBB", 4, 1, len(done) + 8, 0, 0, 0) + done)
        self.assertIsNone(_tds._parse_tokens(sock)[2])


class SybaseLoginTest(unittest.TestCase):
    """The TDS 5.0 LOGINREC is one fixed-layout record: every field sits at a byte offset the server counts
    on, so a field that changes width silently shifts the credentials into the reserved area."""

    def _loginrec(self):
        return _sybase._loginrec("dbwire", "tester", "guest1234", "dbwire", "srv", "utf8", 2048)

    def test_field_offsets_match_the_fixed_layout(self):
        login = self._loginrec()
        self.assertEqual(len(login), 568 + 35, "LOGINREC is not the fixed 568 bytes plus a CAPABILITY token")
        for offset, size, expected in ((0, 30, b"dbwire"), (31, 30, b"tester"), (62, 30, b"guest1234"),
                                       (140, 30, b"dbwire"), (171, 30, b"srv"), (462, 10, b"dbwire"),
                                       (525, 30, b"utf8"), (557, 6, b"2048")):
            self.assertEqual(login[offset:offset + size].rstrip(b"\x00"), expected, offset)
            self.assertEqual(login[offset + size:offset + size + 1], struct.pack("<B", len(expected)), offset)
        self.assertEqual(login[458:462], b"\x05\x00\x00\x00", "TDS version is not 5.0.0.0")
        self.assertEqual(login[202:204], b"\x00\x09", "remote password is not prefixed with its length")
        self.assertEqual(login[457:458], struct.pack("<B", 11), "remote password length excludes the prefix")

    def test_no_optional_capability_is_claimed(self):
        """A claimed capability makes the server answer in that format. Everything this client cannot parse
        - wide ROWFMT2 rows above all - has to stay unclaimed, so the server converts down to the baseline."""

        capability = self._loginrec()[568:]
        self.assertEqual(bytearray(capability)[0], 0xe2)
        self.assertEqual(capability[3:5], b"\x01\x0e")           # request capabilities, 14 bytes
        self.assertEqual(capability[5:19], b"\x00" * 14)
        self.assertEqual(capability[19:21], b"\x02\x0e")         # response capabilities, 14 bytes
        self.assertEqual(capability[21:35], b"\x00" * 14)


class SybaseTokenTest(unittest.TestCase):
    """Fixtures are bytes recorded off ASE 16's wire."""

    def _response(self, blob):
        class Replay(object):
            def __init__(self, data):
                self.data = bytearray(data)

            def recv(self, count):
                chunk = bytes(self.data[:count]); del self.data[:count]; return chunk

        packet = struct.pack(">BBHHBB", 4, 1, len(blob) + 8, 0, 0, 0) + blob
        return _sybase.Connection(Replay(packet), "utf-8")._read_response()

    def test_rowfmt_and_row(self):
        blob = (b"\xee\x19\x00\x02\x00\x03one\x10\x07\x00\x00\x00\x38\x00"
                b"\x03txt\x10\x02\x00\x00\x00\x27\x03\x00"
                b"\xd1\x01\x00\x00\x00\x03abc"
                b"\xfd\x10\x00\x02\x00\x01\x00\x00\x00")
        description, rows, affected = self._response(blob)
        self.assertEqual([_[0] for _ in description], ["one", "txt"])
        self.assertEqual(rows, [("1", "abc")])
        self.assertEqual(affected, 1)

    def test_done_row_count_is_four_bytes(self):
        """Microsoft widened DoneRowCount to 8 bytes; ASE did not, so reading 8 here eats the next token."""

        description, rows, affected = self._response(b"\xfd\x10\x00\x02\x00\x2a\x00\x00\x00")
        self.assertIsNone(description)
        self.assertEqual(affected, 42)
        self.assertIsNone(self._response(b"\xfd\x00\x00\x02\x00\x2a\x00\x00\x00")[2],
                          "a row count without the DONE_COUNT status bit is meaningless")

    def test_server_error_is_raised_and_informational_message_is_not(self):
        def eed(number, severity, message):
            body = (struct.pack("<i", number) + struct.pack("<3B", 1, severity, 5) + b"ZZZZZ" +
                    b"\x00" + struct.pack("<H", 1) + struct.pack("<H", len(message)) + message +
                    struct.pack("<B", 8) + b"MYSYBASE" + b"\x00" + struct.pack("<H", 1))
            return b"\xe5" + struct.pack("<H", len(body)) + body

        # severity 10 and below is informational - 'Changed database context' arrives on every USE
        self._response(eed(5701, 10, b"Changed database context to 'master'.") +
                       b"\xfd\x00\x00\x02\x00\x00\x00\x00\x00")
        fatal = eed(208, 16, b"nope not found. Specify owner.objectname")
        try:
            self._response(fatal + b"\xfd\x02\x00\x02\x00\x00\x00\x00\x00")
            self.fail("a severity 16 server error was swallowed")
        except dbwire.ProgrammingError as ex:
            self.assertIn("not found", str(ex))

    def test_packet_size_negotiation_is_honoured(self):
        """A packet bigger than the login negotiated is not refused, the connection is dropped - so the
        server's answer to the requested size has to become the send chunk size."""

        envchange = b"\xe3\x07\x00\x04\x04" + b"8192" + b"\x00"
        class Replay(object):
            def __init__(self, data):
                self.data = bytearray(data)

            def recv(self, count):
                chunk = bytes(self.data[:count]); del self.data[:count]; return chunk

        blob = envchange + b"\xfd\x00\x00\x02\x00\x00\x00\x00\x00"
        connection = _sybase.Connection(Replay(struct.pack(">BBHHBB", 4, 1, len(blob) + 8, 0, 0, 0) + blob), "utf-8")
        self.assertEqual(connection._chunk, _sybase._PACKET_SIZE - 8)
        connection._read_response()
        self.assertEqual(connection._chunk, 8192 - 8)


class SybaseDecoderTest(unittest.TestCase):
    def _column(self, dtype, scale=0, usertype=0):
        col = _sybase._Column()
        col.name, col.type, col.size, col.scale, col.usertype = "c", dtype, 0, scale, usertype
        return col

    def test_numeric_is_the_mirror_image_of_the_microsoft_encoding(self):
        """ASE sends a big-endian magnitude with 1 meaning negative; Microsoft sends little-endian with 1
        meaning positive. Sharing one decoder between the two silently returns wrong numbers."""

        for raw, scale, expected in ((b"\x01\x00\x00\xbcaN", 3, "-12345.678"),
                                     (b"\x00\x00\x00'\x0f", 2, "99.99"),
                                     (b"\x00\x00\x00\x00\x01", 0, "1"),
                                     (b"\x01\x00\x00\x00\x01", 0, "-1")):
            self.assertEqual(_sybase._decode_numeric(raw, scale), expected, raw)
        self.assertNotEqual(_sybase._decode_numeric(b"\x01\x00\x00\xbcaN", 3),
                            _tds._decode_numeric(b"\x01\x00\x00\xbcaN", 3))

    def test_date_and_time_columns_survive_the_servers_conversion(self):
        """Unclaimed date/time capabilities make ASE send both as a plain datetime; only the user type still
        says how much of it the column holds."""

        raw = struct.pack("<iI", 46245, 0)
        self.assertEqual(_sybase._decode_value(self._column(0x6f, usertype=37), raw, "utf-8"), "2026-08-13")
        raw = struct.pack("<iI", 0, 11001600)
        self.assertEqual(_sybase._decode_value(self._column(0x6f, usertype=38), raw, "utf-8"), "10:11:12")
        raw = struct.pack("<iI", 46245, 11001704)
        self.assertTrue(_sybase._decode_value(self._column(0x6f), raw, "utf-8").startswith("2026-08-13 10:11:12"))

    def test_unicode_columns_are_told_apart_by_user_type(self):
        """univarchar travels as LONGBINARY: without the user type it would be hex-dumped as binary."""

        raw = u"\u017eabac".encode("utf-16-le")
        self.assertEqual(_sybase._decode_value(self._column(0xe1, usertype=35), raw, "utf-8"), u"\u017eabac")
        self.assertEqual(_sybase._decode_value(self._column(0xe1), raw, "utf-8"), raw)

    def test_integers_and_money(self):
        self.assertEqual(_sybase._decode_value(self._column(0x26), b"\xc8", "utf-8"), "200")   # tinyint
        self.assertEqual(_sybase._decode_value(self._column(0x26), b"\xf9\xff", "utf-8"), "-7")
        self.assertEqual(_sybase._decode_value(self._column(0x26), b"\xff" * 7 + b"\x7f", "utf-8"),
                         "9223372036854775807")
        self.assertEqual(_sybase._decode_value(self._column(0x6e), b"\x00\x00\x00\x00\x40\xe2\x01\x00", "utf-8"),
                         "12.3456")

    def test_a_zero_length_value_is_null(self):
        """TDS 5 has no separate NULL marker for a length-prefixed value - and neither has ASE."""

        col = self._column(0x27)
        self.assertIsNone(_sybase._read_value(col, b"\x00", 0, "utf-8")[0])
        self.assertEqual(_sybase._read_value(col, b"\x03abc", 0, "utf-8")[0], "abc")


class TrinoSessionStateTest(unittest.TestCase):
    """Trino is stateless on the wire: the server reports each session change as a response header and the
    client must echo it back, or USE / SET SESSION silently do nothing on the next statement."""

    def _connection(self):
        return _presto.Connection("h", 8080, "u", None, "tpch", "tiny", 10)

    def test_set_catalog_and_schema_are_carried(self):
        c = self._connection()
        c._apply_state({"x-trino-set-catalog": "hive", "x-trino-set-schema": "sf1"})
        self.assertEqual(c._headers["X-Trino-Catalog"], "hive")
        self.assertEqual(c._headers["X-Trino-Schema"], "sf1")

    def test_session_properties_accumulate_and_clear(self):
        c = self._connection()
        c._apply_state({"x-trino-set-session": "query_max_run_time=7m"})
        self.assertEqual(c._headers["X-Trino-Session"], "query_max_run_time=7m")
        c._apply_state({"x-trino-set-session": "join_distribution_type=BROADCAST"})
        self.assertIn("join_distribution_type=BROADCAST", c._headers["X-Trino-Session"])
        self.assertIn("query_max_run_time=7m", c._headers["X-Trino-Session"])
        c._apply_state({"x-trino-clear-session": "query_max_run_time"})
        self.assertNotIn("query_max_run_time", c._headers["X-Trino-Session"])

    def test_transaction_id_is_carried_then_cleared(self):
        c = self._connection()
        c._apply_state({"x-trino-started-transaction-id": "abc123"})
        self.assertEqual(c._headers["X-Trino-Transaction-Id"], "abc123")
        c._apply_state({"x-trino-clear-transaction-id": "true"})
        self.assertNotIn("X-Trino-Transaction-Id", c._headers)

    def test_schema_is_never_sent_without_a_catalog(self):
        """Trino rejects every request with 'Schema is set but catalog is not'."""

        c = _presto.Connection("h", 8080, "u", None, None, "tiny", 10)
        self.assertNotIn("X-Trino-Schema", c._headers)
        self.assertNotIn("X-Presto-Schema", c._headers)


class CubridAutoCommitTest(unittest.TestCase):
    """CUBRID has no server-side autocommit switch that outlives a statement: the EXECUTE request carries
    its own auto_commit byte, and a statement sent with it clear is rolled back when the CAS worker goes
    away. It must stay clear for a SELECT, whose request handle the paged fetch still reads from."""

    def _auto_commit_byte(self, stmt_type):
        connection = object.__new__(_cubrid.Connection)
        connection._protocol_version = 8
        connection._sock = None
        sent = []

        def _call(writer):
            sent.append(writer.payload())
            # EXECUTE response: total(4) cache_reusable(1) result_count(4) includes_column_info(1) shard_id(4)
            return _cubrid._Reader(struct.pack(">iBiBi", 0, 0, 0, 0, 0))

        connection._call = _call
        prepare = _cubrid._Reader(struct.pack(">iBiBi", 0, stmt_type, 0, 0, 0))
        connection._execute(1, prepare)

        args, off = [], 1                       # skip the function code, then walk [len(4)][value] args
        payload = sent[0]
        while off < len(payload):
            (length,) = struct.unpack(">i", payload[off:off + 4])
            args.append(payload[off + 4:off + 4 + length])
            off += 4 + length
        return bytearray(args[6])[0]            # handle, flag, max_col_size, max_row, binds, fetch, auto_commit

    def test_dml_is_committed_by_the_execute_request(self):
        self.assertEqual(self._auto_commit_byte(_cubrid._STMT_SELECT + 1), 1)

    def test_select_does_not_end_the_transaction(self):
        self.assertEqual(self._auto_commit_byte(_cubrid._STMT_SELECT), 0)


class BoundedReadTest(unittest.TestCase):
    """A length taken off the wire is attacker/corruption controlled: unchecked, it either reads until
    memory runs out or (on a short buffer) hands back silently truncated data."""

    def test_cubrid_short_response_is_not_silently_truncated(self):
        reader = _cubrid._Reader(b"AB")
        self.assertRaises(dbwire.InterfaceError, reader.raw, 8)
        self.assertRaises(dbwire.InterfaceError, reader.raw, -1)

    def test_firebird_rejects_an_out_of_range_length(self):
        wire = _firebird._Wire(FakeSocket())
        self.assertRaises(dbwire.InterfaceError, wire.recv, -1)
        self.assertRaises(dbwire.InterfaceError, wire.recv, _firebird._MAX_MESSAGE_LENGTH + 1)

    def test_monetdb_unterminated_block_stream_is_bounded(self):
        """The MAPI block length is a 15-bit field, so only the accumulated response can be bounded."""

        block = struct.pack("<H", (4000 << 1) | 0) + b"A" * 4000       # last-flag clear -> never ends
        sock = FakeSocket(block * 32)
        original = sock.recv

        def recv(count):
            if not sock.inbound:
                sock.feed(block * 32)
            return original(count)

        sock.recv = recv
        saved = _monetdb._MAX_MESSAGE_LENGTH
        try:
            _monetdb._MAX_MESSAGE_LENGTH = 100000
            self.assertRaises(dbwire.InterfaceError, _monetdb._getblock, sock)
        finally:
            _monetdb._MAX_MESSAGE_LENGTH = saved


class DecoderTest(unittest.TestCase):
    """Byte fixtures for the socket-free decoders, taken from what the real servers put on the wire."""

    def test_tds_column_name_is_a_character_count(self):
        """COLMETADATA ColName is B_VARCHAR - a length in UCS-2 characters (MS-TDS 2.2.7.4), so the count
        byte is followed by twice as many bytes."""

        data = struct.pack("<B", 3) + u"abc".encode("utf-16-le") + b"TRAILING"
        self.assertEqual(_tds._read_b_varchar(data, 0), ("abc", 7))
        self.assertEqual(_tds._read_b_varchar(struct.pack("<B", 0) + b"X", 0), ("", 1))

    def test_clickhouse_tabseparated_escapes(self):
        """ClickHouse escapes only \\t \\n \\r \\0 \\b \\f \\' \\\\ - a control byte such as 0x01 is written
        raw, and a String holding invalid UTF-8 comes back as bytes rather than mojibake."""

        self.assertIsNone(_clickhouse._unescape(b"\\N"))
        self.assertEqual(_clickhouse._unescape(b"tab\\there"), b"tab\there")
        self.assertEqual(_clickhouse._unescape(b"nl\\nx"), b"nl\nx")
        self.assertEqual(_clickhouse._unescape(b"a\\\\b"), b"a\\b")
        self.assertEqual(_clickhouse._unescape(b"\\0"), b"\x00")
        self.assertEqual(_clickhouse._unescape(b"\x01\x02"), b"\x01\x02")
        self.assertEqual(_clickhouse._decode_cell(b"\x00\xff\x80"), b"\x00\xff\x80")

    def test_postgres_bytea_both_output_formats(self):
        """bytea arrives as text in whatever bytea_output the server is set to. 'escape' renders a literal
        backslash as '\\\\', so it can never collide with the '\\x' hex-format prefix."""

        for wire, expected in ((b"\\x5c78414243", b"\\xABC"),   # hex format
                               (b"\\\\xABC", b"\\xABC"),        # escape format, value starts with a backslash
                               (b"\\x00ff80", b"\x00\xff\x80"),
                               (b"\\000\\377\\200", b"\x00\xff\x80"),
                               (b"\\\\", b"\\"),
                               (b"\\\\001", b"\\001")):
            self.assertEqual(_postgres._decode_bytea(wire), expected, wire)

    def test_monetdb_quoted_values_keep_the_delimiter_out(self):
        """mserver escapes tab/quote/newline/backslash INSIDE a quoted value, so the literal ',\\t' field
        delimiter cannot occur in one; control bytes arrive as C octal escapes."""

        line = u'[ 2,\t"a,\\tb",\t"q\\"uote",\t"ctl:\\001",\t"euro-\u20ac",\tNULL\t]'
        description, rows = _monetdb._parse_result(u"%% id,\tv # name\n%s" % line)
        self.assertEqual([_[0] for _ in description], ["id", "v"])
        self.assertEqual(rows, [("2", "a,\tb", 'q"uote', "ctl:\x01", u"euro-\u20ac", None)])

    def test_cubrid_error_classification(self):
        """CUBRID points at the offending token as "before '<fragment>'"; a coercion failure is a DataError."""

        for message, expected in (("(remote) Syntax: In line 1, column 1 before ' 1'", dbwire.ProgrammingError),
                                  ("(remote) Unknown class \"public.t\".", dbwire.ProgrammingError),
                                  ("(remote) Cannot coerce value of domain \"character\" to domain \"integer\".",
                                   dbwire.DataError),
                                  ("(remote) unique constraint violated", dbwire.IntegrityError)):
            self.assertRaises(expected, _cubrid.Connection._raise, -494, message)


class MysqlAuthAndResultsTest(unittest.TestCase):
    # 1024-bit test key: MySQL ships a 2048-bit one, the padding and DER layout are the same
    _PEM = (b"-----BEGIN PUBLIC KEY-----\n"
            b"MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCgeB4leYOnsK7ZQjpQuPD6cIHw\n"
            b"PDNgaj/MBOTGkYEwv+DBVeiuNlpsmvrN0Ut+09+PPHjVkVU6O+2Jm0C8TEnkqTmH\n"
            b"Gd1864+K8CkVg4mWXodUzaofZwFcYpy2WdZDM7l67NgPsneyHqZnPjCn8MRPTRli\n"
            b"/Lbe8bgZ514JY3FGAwIDAQAB\n"
            b"-----END PUBLIC KEY-----\n")
    _D = int("3f25254fbfd263e16ddc8668262db07e0c59c56c1b177c97e033a8c6cea914c2dcb19799b93c20370e81550e5ff3e771d8"
             "8e864a1c277a83ec8432b8b5a01b8f24cef05c5e5e9fca56ed4bd758c27d16ba5b3dad657c99d9308331f0f0b542e198eb66"
             "2230b163618bcb02dce33f4c5d22f72cca159863950761395ee2886829", 16)

    def test_full_auth_password_is_oaep_encrypted_with_the_servers_key(self):
        """caching_sha2_password full auth over plaintext (a cold server cache, e.g. right after a restart,
        and the only way in on MySQL 9 where mysql_native_password is gone) - RSAES-OAEP with SHA-1."""

        der = base64.b64decode(b"".join(self._PEM.splitlines()[1:-1]))
        n = int(base64.b16encode(der[29:29 + 128]), 16)
        message = b"secret\x00"
        cipher = _mysql._rsa_encrypt(self._PEM, message)
        self.assertEqual(len(cipher), 128)
        em = bytearray(base64.b16decode(("%0256x" % pow(int(base64.b16encode(cipher), 16), self._D, n)).upper()))

        def mgf1(seed, length):
            return bytearray(b"".join(hashlib.sha1(bytes(seed) + struct.pack(">I", i)).digest() for i in range(length // 20 + 1))[:length])

        self.assertEqual(em[0], 0)
        masked_seed, masked_db = em[1:21], em[21:]
        seed = bytearray(a ^ b for a, b in zip(masked_seed, mgf1(masked_db, 20)))
        db = bytes(bytearray(a ^ b for a, b in zip(masked_db, mgf1(seed, len(masked_db)))))
        self.assertTrue(db.startswith(hashlib.sha1(b"").digest()))
        self.assertTrue(db.endswith(b"\x01" + message))

    @staticmethod
    def _packet(payload, seq):
        return struct.pack("<I", len(payload))[:3] + struct.pack("<B", seq) + payload

    def test_call_result_sets_are_all_read(self):
        """A CALL answers with a result set per SELECT plus a closing OK, chained by SERVER_MORE_RESULTS_EXISTS.
        Whatever is left unread would be taken as the next query's answer."""

        lenc = lambda _: struct.pack("<B", len(_)) + _
        column = b"".join(lenc(_) for _ in (b"def", b"", b"", b"", b"x", b"")) + b"\x0c" + struct.pack("<HIBHB", 33, 11, 253, 0, 0) + b"\x00\x00"
        eof = lambda status: b"\xfe\x00\x00" + struct.pack("<H", status)
        result = [b"\x01", column, eof(0x0a), lenc(b"1"), eof(0x0a)]           # SELECT 1 inside the procedure
        result += [b"\x01", column, eof(0x0a), lenc(b"2"), eof(0x0a)]          # SELECT 2 inside the procedure
        result += [b"\x00\x00\x00" + struct.pack("<H", 0x02) + b"\x00\x00"]     # the CALL's own OK
        result += [b"\x01", column, eof(0x02), lenc(b"3"), eof(0x02)]          # the next query
        sock = FakeSocket(b"".join(self._packet(_, i + 1) for i, _ in enumerate(result)))
        cursor = _mysql.Connection(sock).cursor()
        cursor.execute("CALL p()")
        self.assertEqual(cursor.fetchall(), [("1",)])
        cursor.execute("SELECT 3")
        self.assertEqual(cursor.fetchall(), [("3",)])


class QueryTranscriptTest(unittest.TestCase):
    """A whole statement per client, from the bytes of the server's answer to the rows of the cursor."""

    def _patched(self, module, *replies):
        """Makes module's HTTP opener answer with the given bodies (exceptions are raised), recording the requests"""

        class Response(object):
            def __init__(self, body):
                self.read = lambda: body

            def info(self):
                return {}

        requests, replies = [], list(replies)

        def urlopen(request, timeout=None):
            requests.append(request)
            reply = replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return Response(reply)

        self.addCleanup(setattr, module, "_urlopen", module._urlopen)
        module._urlopen = urlopen
        return requests

    def test_mysql(self):
        lenc = lambda _: b"\xfb" if _ is None else (struct.pack("<B", len(_)) if len(_) < 251 else b"\xfc" + struct.pack("<H", len(_))) + _
        column = lambda name, kind, charset: b"".join(lenc(_) for _ in (b"def", b"", b"", b"", name, b"")) + b"\x0c" + struct.pack("<HIBHB", charset, 11, kind, 0, 0) + b"\x00\x00"
        eof = b"\xfe\x00\x00\x02\x00"
        rows = ((u"\u0107".encode("utf8"), b"\x01\x02", b"\x00\xff", b"\x31"), (None, None, None, None), (b"x" * 300, b"\x00", b"", b""))
        payloads = [b"\x04", column(b"t", 253, 33), column(b"b", 16, 63), column(b"x", 252, 63), column(b"i", 3, 63), eof]
        payloads += [b"".join(lenc(_) for _ in row) for row in rows] + [eof]
        payloads += [b"\x00\xfc\x2c\x01\x00\x02\x00\x00\x00"]                               # OK, 300 affected rows
        payloads += [b"\xff" + struct.pack("<H", 1064) + b"#42000bad syntax"]
        sock = FakeSocket(b"".join(struct.pack("<I", len(_))[:3] + b"\x01" + _ for _ in payloads))
        cursor = _mysql.Connection(sock).cursor()
        cursor.execute("SELECT 1")
        self.assertEqual([(_[0], _[1]) for _ in cursor.description], [("t", 253), ("b", 16), ("x", 252), ("i", 3)])
        self.assertEqual(cursor.rowcount, 3)
        self.assertEqual(cursor.fetchone(), (u"\u0107", "258", b"\x00\xff", "1"))
        self.assertEqual(cursor.fetchall(), [(None, None, None, None), (u"x" * 300, "0", b"", "")])
        self.assertIsNone(cursor.fetchone())
        cursor.execute("UPDATE t SET a=1")
        self.assertEqual((cursor.description, cursor.fetchall(), cursor.rowcount), (None, [], 300))
        try:
            cursor.execute("SELEC")
            self.fail("server error was ignored")
        except dbwire.ProgrammingError as ex:
            self.assertIn("bad syntax", str(ex))
        self.assertEqual(_mysql_packets(sock.sent), [b"\x03SELECT 1", b"\x03UPDATE t SET a=1", b"\x03SELEC"])

    def test_mysql_sha2_scramble(self):
        """The server undoes it: XOR with SHA256(stored + salt) gives SHA256(password), whose digest is 'stored'"""

        sha256 = lambda _: hashlib.sha256(_).digest()
        salt = b"01234567890123456789"
        stored = sha256(sha256(b"secret"))
        token = _mysql._scramble_sha2("secret", salt)
        self.assertEqual(sha256(bytes(bytearray(a ^ b for a, b in zip(bytearray(token), bytearray(sha256(stored + salt)))))), stored)
        self.assertEqual(_mysql._scramble_sha2("", salt), b"")

    def test_postgres(self):
        column = lambda name, oid: name + b"\x00" + struct.pack("!IHIhih", 0, 0, oid, -1, -1, 0)
        value = lambda _: struct.pack("!i", -1) if _ is None else struct.pack("!i", len(_)) + _
        row = lambda *args: _pg(b"D", struct.pack("!H", len(args)) + b"".join(value(_) for _ in args))
        ready = lambda status=b"I": _pg(b"Z", status)
        rowset = _pg(b"T", struct.pack("!H", 2) + column(b"t", 25) + column(b"b", 17))

        sock = FakeSocket()
        connection = _postgres.Connection(sock)
        cursor = connection.cursor()

        sock.feed(_pg(b"S", b"a\x00b\x00") + rowset + row(u"\u0107".encode("utf8"), b"\\x00ff") + row(None, None) + row(b"\xff\xfe", b"") + _pg(b"C", b"SELECT 3\x00") + ready())
        cursor.execute("SELECT 1")
        self.assertEqual([(_[0], _[1]) for _ in cursor.description], [("t", 25), ("b", 17)])
        self.assertEqual(cursor.rowcount, 3)
        self.assertEqual(cursor.fetchone(), (u"\u0107", b"\x00\xff"))
        self.assertEqual(cursor.fetchall(), [(None, None), (b"\xff\xfe", b"")])
        self.assertIsNone(cursor.fetchone())

        # only the last result set counts
        sock.feed(rowset + row(b"old", None) + _pg(b"C", b"SELECT 1\x00") + rowset + row(b"new", None) + _pg(b"C", b"SELECT 1\x00") + ready())
        cursor.execute("SELECT 1; SELECT 2")
        self.assertEqual(cursor.fetchall(), [("new", None)])

        sock.feed(_pg(b"C", b"INSERT 0 7\x00") + ready())
        cursor.execute("INSERT")
        self.assertEqual((cursor.description, cursor.fetchall(), cursor.rowcount), (None, [], 7))

        # an aborted transaction is rolled back prior to the next statement
        del sock.sent[:]
        for state, expected in ((b"23505", dbwire.IntegrityError), (b"22012", dbwire.DataError), (b"57014", dbwire.OperationalError), (b"42601", dbwire.ProgrammingError)):
            sock.feed(_pg(b"E", b"SERROR\x00C" + state + b"\x00Mthe message\x00\x00") + ready(b"E") + _pg(b"C", b"ROLLBACK\x00") + ready())
            try:
                cursor.execute("BROKEN")
                self.fail("server error was ignored")
            except dbwire.Error as ex:
                self.assertIs(type(ex), expected)
                self.assertIn("the message", str(ex))
            sock.feed(_pg(b"I", b"") + ready())
            cursor.execute("")
            self.assertEqual(bytes(sock.sent), _pg(b"Q", b"BROKEN\x00") + _pg(b"Q", b"ROLLBACK\x00") + _pg(b"Q", b"\x00"))
            del sock.sent[:]

        # a COPY has to be refused, otherwise both sides wait forever
        sock.feed(_pg(b"G", b"\x00\x00\x00") + _pg(b"E", b"C57014\x00Mrefused\x00\x00") + ready())
        self.assertRaises(dbwire.OperationalError, cursor.execute, "COPY t FROM STDIN")
        self.assertIn(_pg(b"f", b"COPY FROM STDIN is not supported\x00"), bytes(sock.sent))

        sock.feed(rowset + _pg(b"D", struct.pack("!Hi", 1, 9) + b"short") + ready())
        self.assertRaises(dbwire.InterfaceError, cursor.execute, "SELECT 1")

    def test_postgres_passwords(self):
        md5 = lambda _: hashlib.md5(_).hexdigest().encode("ascii")
        for request, expected in ((struct.pack("!I", 3), b"secret\x00"), (struct.pack("!I", 5) + b"salt", b"md5" + md5(md5(b"secretadmin") + b"salt") + b"\x00")):
            sock = FakeSocket(_pg(b"N", b"\x00") + _pg(b"R", request) + _pg(b"R", struct.pack("!I", 0)))
            _postgres._authenticate(sock, "admin", "secret")
            self.assertEqual(bytes(sock.sent), _pg(b"p", expected))
        self.assertRaises(dbwire.OperationalError, _postgres._authenticate, FakeSocket(_pg(b"E", b"C28P01\x00Mno\x00\x00")), "admin", "secret")

    def test_clickhouse(self):
        error = _clickhouse.HTTPError("http://h", 500, "x", {}, None)
        error.read = lambda: b"Code: 62. DB::Exception\n"
        requests = self._patched(_clickhouse, b"a\tb\n\\N\t\xc4\x87\n\xff\tx\\ty\n\t\n", b"", error, socket.timeout("timed out"), b"1\n1\n")
        connection = _clickhouse.Connection("h", 8123, "u", "p", "d&b", None)
        cursor = connection.cursor()
        cursor.execute("SELECT 1")
        self.assertEqual(cursor.rowcount, 3)
        self.assertEqual([_[0] for _ in cursor.description], ["a", "b"])
        self.assertEqual(cursor.fetchone(), (None, u"\u0107"))
        self.assertEqual(cursor.fetchall(), [(b"\xff", "x\ty"), ("", "")])
        self.assertIsNone(cursor.fetchone())
        cursor.execute("CREATE")
        self.assertEqual((cursor.description, cursor.fetchall()), (None, []))
        self.assertRaises(dbwire.ProgrammingError, cursor.execute, "BROKEN")
        self.assertRaises(dbwire.OperationalError, cursor.execute, "SELECT SLEEP")
        self.assertIn("database=d%26b&", requests[0].get_full_url())
        self.assertEqual(requests[0].get_header("Authorization"), "Basic dTpw")
        self.assertIsNotNone(_clickhouse.connect("h"))

    def test_presto(self):
        def http_error(code):
            retVal = _presto.HTTPError("http://h", code, "x", {}, None)
            retVal.read = lambda: b"reason"
            return retVal

        self.addCleanup(setattr, _presto, "time", _presto.time)
        _presto.time = type("time", (object,), {"sleep": staticmethod(lambda seconds: None)})

        requests = self._patched(_presto,
            b'{"nextUri": "http://h/2"}',
            http_error(503),
            b'{"columns": [{"name": "a", "type": "varbinary"}, {"name": "b", "type": "array(integer)"}, {"name": "c", "type": "varchar(3)"}], "data": [["AP8=", [1, 2], "x"]], "nextUri": "http://h/3"}',
            b'{"columns": [{"name": "a", "type": "varbinary"}], "data": [[null, null, null]]}',
            b'{"error": {"message": "line 1:1: mismatched input"}}',
            http_error(401),
            b"<html>")
        connection = _presto.Connection("h", 8080, "u", "p", None, None, None)
        cursor = connection.cursor()
        cursor.execute("SELECT 1")
        self.assertEqual([(_.get_full_url(), _.data) for _ in requests], [("http://h:8080/v1/statement", b"SELECT 1"), ("http://h/2", None), ("http://h/2", None), ("http://h/3", None)])
        self.assertEqual(requests[0].get_header("Authorization"), "Basic dTpw")
        self.assertEqual([_[0] for _ in cursor.description], ["a", "b", "c"])
        self.assertEqual(cursor.rowcount, 2)
        self.assertEqual(cursor.fetchone(), (b"\x00\xff", "[1, 2]", "x"))
        self.assertEqual(cursor.fetchall(), [(None, None, None)])
        self.assertIsNone(cursor.fetchone())
        for expected in (dbwire.ProgrammingError, dbwire.ProgrammingError, dbwire.InterfaceError):
            self.assertRaises(expected, cursor.execute, "BROKEN")

        requests = self._patched(_presto, *(http_error(503) for _ in range(10)))
        self.assertRaises(dbwire.ProgrammingError, cursor.execute, "SELECT 1")
        self.assertEqual(len(requests), 5)

    def test_tds(self):
        """A column of each type: as sent within a row, along with NULL where the type can hold it"""

        utf16 = lambda _: _.encode("utf-16-le")
        size = lambda _, width="<H": struct.pack(width, len(_)) + _
        plp = lambda _: struct.pack("<Q", len(_)) + size(_[:3], "<I") + (size(_[3:], "<I") if _[3:] else b"") + struct.pack("<I", 0)
        days = lambda y, m, d: struct.pack("<I", (datetime.date(y, m, d) - datetime.date(1, 1, 1)).days)[:3]
        dt = struct.pack("<iI", (datetime.date(2024, 1, 2) - datetime.date(1900, 1, 1)).days, 3600 * 300)
        sdt = struct.pack("<HH", (datetime.date(2024, 1, 2) - datetime.date(1900, 1, 1)).days, 61)
        guid = b"\xff\x19\x96\x6f\x86\x8b\x11\xd0\xb4\x2d\x00\xc0\x4f\xc9\x64\xff"
        latin, cyrillic = b"\x09\x04\xd0\x00\x34", b"\x19\x04\xd0\x00\x00"
        null = b"\x00"
        lnull = b"\xff\xff"
        plpnull = b"\xff" * 8
        variant = lambda base, properties, value: struct.pack("<iBB", len(properties) + len(value) + 2, base, len(properties)) + properties + value

        columns = (
            (b"\x30", b"\xff", "255", None),
            (b"\x32", b"\x01", "1", None),
            (b"\x32", b"\x00", "0", None),
            (b"\x34", struct.pack("<h", -2), "-2", None),
            (b"\x38", struct.pack("<i", -3), "-3", None),
            (b"\x7f", struct.pack("<q", -2 ** 62), str(-2 ** 62), None),
            (b"\x3b", struct.pack("<f", 0.5), "0.5", None),
            (b"\x3e", struct.pack("<d", 0.1), "0.1", None),
            (b"\x7a", struct.pack("<i", -5), "-0.0005", None),
            (b"\x3c", struct.pack("<iI", -1, 0xffffffff - 12344), "-1.2345", None),
            (b"\x3c", struct.pack("<iI", 1, 0), "429496.7296", None),
            (b"\x3d", dt, "2024-01-02 01:00:00", None),
            (b"\x3a", sdt, "2024-01-02 01:01:00", None),
            (b"\x26\x01", b"\x01\xc8", "200", null),
            (b"\x26\x02", b"\x02\xff\xff", "-1", null),
            (b"\x26\x08", b"\x08" + struct.pack("<q", 2 ** 40), str(2 ** 40), null),
            (b"\x68\x01", b"\x01\x01", "1", null),
            (b"\x68\x01", b"\x01\x00", "0", null),
            (b"\x6d\x04", b"\x04" + struct.pack("<f", 1.5), "1.5", null),
            (b"\x6d\x08", b"\x08" + struct.pack("<d", 0.1), "0.1", null),
            (b"\x6e\x04", b"\x04" + struct.pack("<i", 12345), "1.2345", null),
            (b"\x6f\x08", b"\x08" + dt, "2024-01-02 01:00:00", null),
            (b"\x6f\x04", b"\x04" + sdt, "2024-01-02 01:01:00", null),
            (b"\x24\x10", b"\x10" + guid, "6F9619FF-8B86-D011-B42D-00C04FC964FF", null),
            (b"\x6c\x05\x05\x02", b"\x05\x00" + struct.pack("<I", 12345), "-123.45", null),
            (b"\x6a\x09\x12\x03", b"\x09\x01" + struct.pack("<Q", 5), "0.005", null),
            (b"\x6a\x05\x05\x00", b"\x05\x01" + struct.pack("<I", 300), "300", null),
            (b"\xa7\x05\x00" + latin, size(b"\x80"), u"\u20ac", lnull),
            (b"\xaf\x05\x00" + cyrillic, size(b"\xc6"), u"\u0416", lnull),
            (b"\xa7\xff\xff" + latin, plp(b"abcde"), "abcde", plpnull),
            (b"\xe7\x0a\x00" + latin, size(utf16(u"\u0107\u20ac")), u"\u0107\u20ac", lnull),
            (b"\xe7\xff\xff" + latin, plp(utf16(u"\u0107\u20ac")), u"\u0107\u20ac", plpnull),
            (b"\xa5\x05\x00", size(b"\x00\xff"), b"\x00\xff", lnull),
            (b"\xad\xff\xff", plp(b"\x00\xff"), b"\x00\xff", plpnull),
            (b"\x28", b"\x03" + days(2024, 1, 2), "2024-01-02", null),
            (b"\x29\x07", b"\x05" + struct.pack("<Q", 3661 * 10 ** 7 + 1)[:5], "01:01:01.0000001", null),
            (b"\x2a\x00", b"\x06" + struct.pack("<I", 3661)[:3] + days(2024, 1, 2), "2024-01-02 01:01:01", null),
            (b"\x2b\x03", b"\x09" + struct.pack("<I", 3661005) + days(2024, 1, 2) + struct.pack("<h", -90), "2024-01-01 23:31:01.005 -01:30", null),
            (b"\x2b\x00", b"\x08" + struct.pack("<I", 0)[:3] + days(2024, 1, 2) + struct.pack("<h", 330), "2024-01-02 05:30:00 +05:30", null),
            (b"\x23" + struct.pack("<i", 9) + latin + b"\x01" + size(b"t\x00").replace(b"\x02", b"\x01", 1), b"\x10" + b"p" * 24 + size(b"\x80", "<i"), u"\u20ac", null),
            (b"\x63" + struct.pack("<i", 9) + latin + b"\x00", b"\x10" + b"p" * 24 + size(utf16(u"\u0107"), "<i"), u"\u0107", null),
            (b"\x22" + struct.pack("<i", 9) + b"\x00", b"\x10" + b"p" * 24 + size(b"\x00\xff", "<i"), b"\x00\xff", null),
            (b"\xf1\x00", plp(utf16(u"<a/>")), "<a/>", plpnull),
            (b"\xf1\x01\x01d\x00\x01o\x00\x01\x00c\x00", plp(utf16(u"<a/>")), "<a/>", plpnull),
            (b"\xf0\xff\xff\x01d\x00\x01s\x00\x01t\x00\x01\x00a\x00", plp(b"\x00\xff"), b"\x00\xff", plpnull),
            (b"\x62" + struct.pack("<i", 8009), variant(0x38, b"", struct.pack("<i", -7)), "-7", struct.pack("<i", 0)),
            (b"\x62" + struct.pack("<i", 8009), variant(0xe7, latin + b"\x10\x00", utf16(u"\u0107")), u"\u0107", struct.pack("<i", 0)),
        )

        body = b"\x81" + struct.pack("<H", len(columns))
        for i, (info, _, _, _) in enumerate(columns):
            body += b"\x00" * 6 + info + size(b"", "<B") if not i else b"\x00" * 6 + info + b"\x02" + utf16(u"%02d" % i)
        nullable = [_[3] is not None for _ in columns]
        rows = b"\xd1" + b"".join(_[1] for _ in columns)
        rows += b"\xd1" + b"".join(_[3] if _[3] is not None else _[1] for _ in columns)
        bitmap = bytearray((len(columns) + 7) // 8)
        for i, _ in enumerate(nullable):
            if _:
                bitmap[i // 8] |= 1 << (i % 8)
        rows += b"\xd2" + bytes(bitmap) + b"".join(_[1] for _ in columns if _[3] is None)
        info = b"\xab" + size(b"whatever") + b"\xe3" + size(b"change") + b"\xa9" + size(b"\x01\x00")
        done = lambda status, count: b"\xfd" + struct.pack("<HHq", status, 0, count)

        packet = lambda _: struct.pack(">BBHHBB", 4, 1, len(_) + 8, 0, 0, 0) + _
        sock = FakeSocket(packet(info + body + rows + b"\x79" + struct.pack("<i", 0) + done(0x10, 3)))
        cursor = _tds.Connection(sock).cursor()
        cursor.execute("SELECT 1")
        self.assertEqual([_[0] for _ in cursor.description], [""] + ["%02d" % i for i in range(1, len(columns))])
        full, nulls, compressed = cursor.fetchall()
        for i, (info, _, expected, _) in enumerate(columns):
            self.assertEqual(full[i], expected, (info, full[i], expected))
        self.assertEqual(nulls, tuple(None if nullable[i] else _[2] for i, _ in enumerate(columns)))
        self.assertEqual(compressed, nulls)

        error = lambda _: b"\xaa" + size(struct.pack("<iBB", 208, 1, 16) + struct.pack("<H", len(_)) + utf16(_) + b"\x00\x00")
        sock.feed(packet(done(0x11, 2) + done(0x01, 9) + done(0x10, 3)) + packet(error(u"Invalid object name") + done(0x02, 0)))
        cursor.execute("UPDATE")
        self.assertEqual((cursor.fetchall(), cursor.rowcount), ([], 5))
        try:
            cursor.execute("BROKEN")
            self.fail("server error was ignored")
        except dbwire.ProgrammingError as ex:
            self.assertIn("Invalid object name", str(ex))

    def test_tds_variants(self):
        dt = struct.pack("<iI", 0, 300)
        for body, expected in ((b"\x30\x00\xff", "255"), (b"\x32\x00\x01", "1"), (b"\x32\x00\x00", "0"),
            (b"\x34\x00" + struct.pack("<h", -2), "-2"), (b"\x7f\x00" + struct.pack("<q", -2 ** 40), str(-2 ** 40)),
            (b"\x3b\x00" + struct.pack("<f", 0.5), "0.5"), (b"\x3e\x00" + struct.pack("<d", 0.1), "0.1"),
            (b"\x7a\x00" + struct.pack("<i", 5), "0.0005"), (b"\x3c\x00" + struct.pack("<iI", 0, 12345), "1.2345"),
            (b"\x3d\x00" + dt, "1900-01-01 00:00:01"), (b"\x3a\x00" + struct.pack("<HH", 1, 1), "1900-01-02 00:01:00"),
            (b"\x24\x00" + b"\x01\x00\x00\x00\x02\x00\x03\x00" + b"\x04" * 8, "00000001-0002-0003-0404-040404040404"),
            (b"\x6c\x02\x05\x02\x00" + struct.pack("<I", 12345), "-123.45"),
            (b"\xa5\x02\x05\x00\x00\xff", b"\x00\xff"), (b"\xa7\x07\x19\x04\xd0\x00\x00\x05\x00\xc6", u"\u0416"),
            (b"\x28\x00\x01\x00\x00", "0001-01-02"), (b"\x29\x01\x01" + struct.pack("<I", 15)[:3], "00:00:01.5"),
            (b"\x99\x00\x01\xff", "01ff")):
            self.assertEqual(_tds._decode_variant(body), expected)


class LoginTranscriptTest(unittest.TestCase):
    """connect() of the clients: what is sent, that a refusal is an error and that the socket is not left open then"""

    def _connect(self, module, inbound, **kwargs):
        sock, addresses = FakeSocket(inbound), []

        def create_connection(address, timeout=None):
            addresses.append(address)
            return sock

        saved = socket.create_connection
        socket.create_connection = create_connection
        try:
            connection, error = module.connect(connect_timeout=7, **kwargs), None
        except dbwire.Error as ex:
            connection, error = None, ex
        finally:
            socket.create_connection = saved

        self.assertEqual(sock.closed, error is not None)
        return sock, addresses, connection, error

    def test_mysql(self):
        packet = lambda payload, seq: struct.pack("<I", len(payload))[:3] + struct.pack("<B", seq) + payload
        sha1, sha256 = lambda _: hashlib.sha1(_).digest(), lambda _: hashlib.sha256(_).digest()
        xor = lambda a, b: bytes(bytearray(x ^ y for x, y in zip(bytearray(a), bytearray(b))))
        native = lambda salt: xor(sha1(b"secret"), sha1(salt + sha1(sha1(b"secret"))))
        sha2 = lambda salt: xor(sha256(b"secret"), sha256(sha256(sha256(b"secret")) + salt))
        salt, other = b"12345678123456789012", b"abcdefghijklmnopqrst"
        ok, err = b"\x00\x00\x00\x02\x00\x00\x00", b"\xff" + struct.pack("<H", 1045) + b"#28000Access denied"
        caps = _mysql._CLIENT_PROTOCOL_41 | _mysql._CLIENT_SECURE_CONNECTION | _mysql._CLIENT_PLUGIN_AUTH | _mysql._CLIENT_CONNECT_WITH_DB
        ready = packet(ok, 1) * 2       # SET NAMES and SET autocommit

        for plugin, token, exchange, expected in (
            (b"mysql_native_password", native(salt), packet(ok, 2), []),
            (b"caching_sha2_password", sha2(salt), packet(b"\x01\x03", 2) + packet(ok, 3), []),                                                # cached by the server
            (b"caching_sha2_password", sha2(salt), packet(b"\xfemysql_native_password\x00" + other + b"\x00", 2) + packet(ok, 4), [native(other)]),
            (b"mysql_native_password", native(salt), packet(b"\xfecaching_sha2_password\x00" + other + b"\x00", 2) + packet(b"\x01\x03", 4) + packet(ok, 5), [sha2(other)]),
        ):
            handshake = _mysql_handshake(caps).replace(b"mysql_native_password", plugin)
            sock, addresses, _, error = self._connect(_mysql, packet(handshake, 0) + exchange + ready, host="h", port="3307", user="admin", password="secret", database="shop")
            self.assertIsNone(error)
            self.assertEqual(addresses, [("h", 3307)])
            packets = _mysql_packets(sock.sent)
            self.assertEqual(packets[0][32:], b"admin\x00" + struct.pack("<B", len(token)) + token + b"shop\x00" + plugin + b"\x00")
            self.assertEqual(packets[1:-2], expected)
            if expected:
                self.assertEqual(bytearray(sock.sent)[4 + len(packets[0]) + 3], 3)      # sequence number

        for exchange in (packet(err, 2), packet(b"\xfesha256_password\x00" + other, 2), packet(b"\x01\x05", 2), packet(b"\x07", 2), packet(b"\x01\x04", 2) + packet(err, 4)):
            _, _, _, error = self._connect(_mysql, packet(_mysql_handshake(caps), 0) + exchange + ready, user="admin", password="secret")
            self.assertIsNotNone(error, exchange)
        _, addresses, _, error = self._connect(_mysql, packet(b"\xff" + struct.pack("<H", 1130) + b"Host is not allowed", 0))
        self.assertEqual(addresses, [("localhost", 3306)])
        self.assertIn("Host is not allowed", str(error))
        _, _, _, error = self._connect(_mysql, packet(_mysql_handshake(caps & ~_mysql._CLIENT_CONNECT_WITH_DB), 0) + packet(ok, 2) + ready, database="shop")
        self.assertIsInstance(error, dbwire.OperationalError)      # Note: otherwise queries would be run without the database

    def test_postgres(self):
        accepted = _pg(b"R", struct.pack("!I", 0)) + _pg(b"S", b"a\x00b\x00") + _pg(b"Z", b"I")
        sock, addresses, _, error = self._connect(_postgres, accepted, user="admin", database="shop")
        self.assertIsNone(error)
        self.assertEqual(addresses, [("localhost", 5432)])
        self.assertEqual(bytes(sock.sent[4:]), struct.pack("!I", 196608) + b"user\x00admin\x00database\x00shop\x00client_encoding\x00UTF8\x00\x00")
        self.assertEqual(struct.unpack("!I", bytes(sock.sent[:4]))[0], len(sock.sent))
        self.assertIn(b"database\x00admin\x00", bytes(self._connect(_postgres, accepted, user="admin")[0].sent))

        refusal = _pg(b"E", b"C53300\x00Mtoo many connections\x00\x00")
        for inbound in (refusal, _pg(b"R", struct.pack("!I", 0)) + refusal, _pg(b"R", struct.pack("!I", 7)), _pg(b"Z", b"I"), b""):
            self.assertIsInstance(self._connect(_postgres, inbound)[3], dbwire.Error)

    def test_tds(self):
        packet = lambda _: struct.pack(">BBHHBB", 4, 1, len(_) + 8, 0, 0, 0) + _
        prelogin = lambda encryption: packet(b"\x00" + struct.pack(">HH", 11, 6) + b"\x01" + struct.pack(">HH", 17, 1) + b"\xff" + b"\x10\x00\x00\x00\x00\x00" + encryption)
        done = b"\xfd" + struct.pack("<HHq", 0, 0, 0)
        accepted = packet(b"\xad" + struct.pack("<H", 4) + b"\x01\x74\x00\x00" + done)
        message = u"Login failed".encode("utf-16-le")
        refused = packet(b"\xaa" + struct.pack("<HiBBH", len(message) + 8, 18456, 1, 14, 12) + message + done)

        sock, addresses, _, error = self._connect(_tds, prelogin(b"\x02") + accepted, user="sa", password=u"p\u0107", database="shop")
        self.assertIsNone(error)
        self.assertEqual(addresses, [("localhost", 1433)])
        login = bytes(sock.sent[8 + 18:])
        self.assertEqual(bytes(sock.sent[8:8 + 18]), b"\x00\x00\x0b\x00\x06\x01\x00\x11\x00\x01\xff\x11\x00\x00\x00\x00\x00\x02")
        self.assertEqual(struct.unpack(">BB", login[:2]), (0x10, 1))
        login = login[8:]
        self.assertEqual(struct.unpack("<II", login[:8]), (len(login), 0x74000004))

        def field(index):
            offset, count = struct.unpack("<HH", login[36 + index * 4:36 + index * 4 + 4])
            return login[offset:offset + 2 * count]

        self.assertEqual([field(_).decode("utf-16-le") for _ in (1, 6, 8)], ["sa", "dbwire", "shop"])
        swapped = bytearray(_ ^ 0xa5 for _ in bytearray(field(2)))
        self.assertEqual(bytes(bytearray(((_ << 4) & 0xff) | (_ >> 4) for _ in swapped)), b"p\x00\x07\x01")

        self.assertIn("encryption", str(self._connect(_tds, prelogin(b"\x03") + accepted)[3]))
        error = self._connect(_tds, prelogin(b"\x02") + refused)[3]
        self.assertIsInstance(error, dbwire.OperationalError)
        self.assertIn("Login failed", str(error))

    def test_tds_code_pages(self):
        for sort_id, codec in ((30, "cp437"), (41, "cp850"), (49, "cp850"), (55, "cp850"), (52, "cp1252"), (183, "cp1252"), (80, "cp1250"), (105, "cp1251"), (113, "cp1253"), (129, "cp1254"), (137, "cp1255"), (145, "cp1256"), (153, "cp1257"), (1, "cp1252")):
            self.assertEqual(_tds._collation_codec(struct.pack("<IB", 0x409, sort_id)), codec)
        self.assertEqual(_tds._collation_codec(b""), "cp1252")


class StaleResultTest(unittest.TestCase):
    """A response that cannot be read to its end leaves its remainder on the socket - the adapter must not
    keep using that connection, or the next query returns the previous one's rows."""

    def _connector(self, error):
        from lib.utils.dbwire import Connector

        class Cursor(object):
            def execute(self, query):
                raise error

        class Connection(object):
            def commit(self):
                pass

        connector = Connector("mysql")
        connector.cursor, connector.connector = Cursor(), Connection()
        return connector

    def test_unusable_connection_is_reported_for_a_reconnect(self):
        from lib.core.exception import SqlmapConnectionException

        for error in (dbwire.InterfaceError("malformed server response"), connection_lost(socket.error("reset"))):
            self.assertRaises(SqlmapConnectionException, self._connector(error).execute, "SELECT 1")

    def test_malformed_handshake_is_a_connection_error(self):
        from lib.core.data import conf
        from lib.core.exception import SqlmapConnectionException
        from lib.utils.dbwire import Connector

        options = dict((_, conf.get(_)) for _ in ("hostname", "port", "dbmsUser", "dbmsPass", "dbmsDb"))
        conf.update({"hostname": "h", "port": 1, "dbmsUser": "u", "dbmsPass": "p", "dbmsDb": "d"})

        try:
            for module, reply in (("postgres", _pg(b"R", b"\x00")), ("monetdb", b"\x35\x00salt:x:9:SHA1:LIT:shake_128:")):
                connector = Connector(module)
                original = connector._driver.socket.create_connection
                connector._driver.socket.create_connection = lambda *args, **kwargs: FakeSocket(reply)
                try:
                    self.assertRaises(SqlmapConnectionException, connector.connect)
                finally:
                    connector._driver.socket.create_connection = original
        finally:
            conf.update(options)

    def test_firebird_number_of_columns_is_bounded(self):
        connection = _firebird.Connection(_firebird._Wire(FakeSocket()), b"db", "u", "p")
        self.assertRaises(dbwire.InterfaceError, connection._parse_describe, 1, b"\x04\x07\x04\x00\xff\xff\xff\x7f")

    def test_server_reported_error_keeps_the_connection(self):
        self._connector(dbwire.ProgrammingError("(remote) no such table")).execute("SELECT 1")

    def test_clickhouse_error_midway_is_not_streamed_as_a_row(self):
        """Streamed, an error hit after the first block arrives (status line already 200) as a final 'row'."""

        self.assertIn("wait_end_of_query=1", _clickhouse.Connection("h", 8123, "u", "p", "db", 1)._url)

    def test_firebird_status_vector_skips_unknown_arguments(self):
        """isc_arg_warning (and any other tag) carries one int; leaving it unread shifts the whole stream."""

        wire = _firebird._Wire(FakeSocket(struct.pack(">7i", 1, 335544434, 18, 4, 0, 77, 0)))  # 4 would be read as a tag
        _firebird._check_status(wire)
        self.assertEqual(wire.recv_int(), 77)

    def test_firebird_error_after_some_of_the_rows(self):
        """Server sends the good rows first (e.g. SELECT 1/(id-2) FROM ...), then op_response with an error."""

        column = _firebird._Column()
        column.name, column.sqltype, column.subtype, column.scale, column.length = "x", _firebird._SQL_LONG, 0, 0, 4
        rows = struct.pack(">3i", 66, 0, 1) + b"\0\0\0\0" + struct.pack(">i", -1)
        error = struct.pack(">11i", 9, 0, 0, 0, 0, 1, 335544321, 1, 335544778, 0, 77)
        wire = _firebird._Wire(FakeSocket(rows + error))
        self.assertRaises(dbwire.DataError, _firebird.Connection(wire, b"db", "u", "p")._fetch, 1, [column])
        self.assertEqual(wire.recv_int(), 77)   # whole response is consumed


class DecoderFixTest(unittest.TestCase):
    def test_tds_datetime_is_rounded_like_the_server(self):
        """DATETIME counts 1/300 s: .678 is stored as tick 203 and shown by the server as .677, not .676667."""

        days = (__import__("datetime").date(2024, 1, 2) - __import__("datetime").date(1900, 1, 1)).days
        for ticks, expected in ((11045 * 300 + 203, "03:04:05.677000"), (86399 * 300 + 299, "23:59:59.997000"), (11045 * 300 + 1, "03:04:05.003000")):
            self.assertEqual(_tds._decode_datetime(struct.pack("<iI", days, ticks)), "2024-01-02 %s" % expected)

    def test_tds_login_lengths_are_utf16_code_units(self):
        """A non-BMP character is two UTF-16 units - counted as one, the password got cut short."""

        sock = FakeSocket()
        try:
            _tds._login7(sock, u"u", u"p\U0001f600", None)
        except dbwire.Error:
            pass  # no server reply in the transcript, only the sent LOGIN7 matters
        self.assertEqual(struct.unpack("<H", bytes(sock.sent[8 + 36 + 8 + 2:8 + 36 + 8 + 4]))[0], 3)

    def test_hostile_values_stay_inside_the_dbapi_hierarchy(self):
        """An out-of-range date (timedelta) or odd bytea hex (Python 2 TypeError) escaped as a raw exception."""

        def overflow(*args):
            _tds._decode_datetime(struct.pack("<iI", 0x7fffffff, 0))

        for module, cls, name in ((_tds, _tds.Connection, "_parse_tokens"), (_sybase, _sybase.Connection, "_read_response")):
            connection = cls.__new__(cls)
            connection._sock, connection._chunk, connection._codec = FakeSocket(), 4096, "utf-8"
            owner = module if name == "_parse_tokens" else connection
            self.addCleanup(setattr, owner, name, getattr(owner, name))
            setattr(owner, name, overflow)
            self.assertRaises(dbwire.InterfaceError, connection._query, "SELECT 1")
        self.assertEqual(_postgres._decode_bytea(b"\\xzz"), u"\\xzz")

    def test_cubrid_collections_and_zero_dates(self):
        ints = b"\x08" + struct.pack(">i", 3) + b"".join(struct.pack(">ii", 4, _) for _ in (1, 2, 3))
        self.assertEqual(_cubrid._decode_collection(_cubrid._Reader(ints)), "{1, 2, 3}")
        strings = b"\x02" + struct.pack(">ii", 2, -1) + struct.pack(">i", 2) + b"a\x00"
        self.assertEqual(_cubrid._decode_collection(_cubrid._Reader(strings)), "{NULL, 'a'}")
        self.assertEqual(_cubrid._decode_value(_cubrid._Reader(struct.pack(">3h", 0, 0, 0)), _cubrid._T_DATE, 6), "0000-00-00")

    def test_monetdb_keeps_one_result_set(self):
        """'SELECT 1, 'x'; SELECT 2' used to come back as one list mixing both result sets' rows."""

        description, rows = _monetdb._parse_result(u'&1 0 1 2 1\n% a,\tb # name\n[ 1,\t"x"\t]\n&1 1 1 1 1\n% c # name\n[ 2\t]\n')
        self.assertEqual(([_[0] for _ in description], rows), (["c"], [("2",)]))


class HelperTest(unittest.TestCase):
    def test_socket_failure_maps_into_the_dbapi_hierarchy(self):
        """Callers of a PEP 249 driver only catch Error and its subclasses."""

        self.assertIsInstance(connection_lost(socket.error("boom")), dbwire.OperationalError)
        self.assertIsInstance(connection_lost(socket.error("boom")), dbwire.Error)

    def test_http_origin_brackets_a_literal_ipv6_host(self):
        self.assertEqual(http_origin("10.0.0.5", 8123), "http://10.0.0.5:8123")
        self.assertEqual(http_origin("::1", 8123), "http://[::1]:8123")
        self.assertEqual(http_origin("[fe80::1]", 8123), "http://[fe80::1]:8123")
        self.assertEqual(http_origin(None, 8123), "http://localhost:8123")

    def test_recvn_reads_exactly_n_bytes_across_chunks(self):
        """Shared by every socket module: a framed protocol has no notion of a short read."""

        sock = FakeSocket(b"ABCDEFGH")
        original = sock.recv
        sock.recv = lambda _count: original(3)          # dribble the stream 3 bytes at a time
        self.assertEqual(recvn(sock, 8), b"ABCDEFGH")
        self.assertRaises(dbwire.InterfaceError, recvn, FakeSocket(b"AB"), 4)

    def test_every_module_exposes_the_dbapi_surface(self):
        for name in ("postgres", "mysql", "tds", "sybase", "firebird", "cubrid", "monetdb", "clickhouse", "presto"):
            module = __import__("extra.dbwire.%s" % name, fromlist=["connect"])
            self.assertTrue(callable(getattr(module, "connect", None)), name)


class TestNativeConnectorErrors(unittest.TestCase):
    def test_mysql_data_and_integrity_errors(self):
        # (remote) errors like duplicate entry must be reported, instead of being handled as a broken connection
        import plugins.dbms.mysql.connector as module

        class _Cursor(object):
            def execute(self, query):
                raise self.error("foobar")

        class _Connection(object):
            def commit(self):
                raise dbwire.ProgrammingError("foobar")

        saved = getattr(module, "pymysql", None)
        module.pymysql = dbwire
        try:
            connector = module.Connector()
            connector.cursor, connector.connector = _Cursor(), _Connection()
            for error in (dbwire.OperationalError, dbwire.ProgrammingError, dbwire.DataError, dbwire.IntegrityError):
                connector.cursor.error = error
                self.assertFalse(connector.execute("INSERT INTO foo VALUES (1)"))

            connector.cursor.execute = lambda query: None   # Note: error of the following statement
            self.assertFalse(connector.execute("INSERT INTO foo VALUES (1); INSERT INTO bar VALUES (1)"))
        finally:
            if saved is None:
                del module.pymysql
            else:
                module.pymysql = saved
class TestNativeConnectorsRemoteErrors(unittest.TestCase):
    def test_data_and_integrity_errors(self):
        # (remote) errors like duplicate key must be reported, instead of crashing or being handled as a broken connection
        import importlib

        class _Cursor(object):
            def execute(self, query, *args):
                raise self.error("foobar")

        class _Connection(object):
            def commit(self):
                pass

        for name, driver in (("cratedb", "psycopg2"), ("db2", "ibm_db_dbi"), ("firebird", "firebirdsql"), ("informix", "ibm_db_dbi"), ("monetdb", "pymonetdb"), ("mssqlserver", "pymssql"), ("sybase", "pymssql"), ("vertica", "vertica_python")):
            module = importlib.import_module("plugins.dbms.%s.connector" % name)
            missing = object()
            saved = getattr(module, driver, missing)
            setattr(module, driver, dbwire)
            try:
                connector = module.Connector()
                connector.cursor, connector.connector = _Cursor(), _Connection()
                for error in (dbwire.OperationalError, dbwire.DataError, dbwire.IntegrityError):
                    connector.cursor.error = error
                    self.assertFalse(connector.execute("INSERT INTO foo VALUES (1)"), name)
            finally:
                if saved is missing:
                    delattr(module, driver)
                else:
                    setattr(module, driver, saved)

    def test_sqlite_integrity_error(self):
        import sqlite3

        from plugins.dbms.sqlite.connector import Connector

        connector = Connector()
        connector._Connector__sqlite = sqlite3
        connector.connector = sqlite3.connect(":memory:")
        connector.cursor = connector.connector.cursor()
        connector.execute("CREATE TABLE foo(id INTEGER PRIMARY KEY)")
        for _ in range(2):
            connector.execute("INSERT INTO foo VALUES (1)")
        connector.connector.close()

    def test_connect_errors_of_drivers(self):
        # errors which are not derived from DB-API's one (e.g. pymysql without 'cryptography', localized message of a server in psycopg2)
        import importlib

        from lib.core.data import conf
        from lib.core.exception import SqlmapConnectionException

        self.addCleanup(setattr, conf, "timeout", conf.timeout)
        conf.timeout = 7.0

        for name, driver, error in (("mysql", "pymysql", RuntimeError("'cryptography' package is required")), ("cratedb", "psycopg2", UnicodeDecodeError("utf8", b"\xe9", 0, 1, "foobar")), ("postgresql", "psycopg2", UnicodeDecodeError("utf8", b"\xe9", 0, 1, "foobar"))):
            module = importlib.import_module("plugins.dbms.%s.connector" % name)

            class _Driver(object):
                OperationalError, InternalError, ProgrammingError = dbwire.OperationalError, dbwire.InternalError, dbwire.ProgrammingError

                @staticmethod
                def connect(**kwargs):
                    self.assertEqual(kwargs.get("connect_timeout"), 7)     # Note: driver would otherwise wait forever for a silent service
                    raise error

            missing = object()
            saved = getattr(module, driver, missing)
            setattr(module, driver, _Driver)
            try:
                connector = module.Connector()
                connector.initConnection = lambda: None
                connector.hostname = connector.port = connector.user = connector.password = connector.db = None
                self.assertRaises(SqlmapConnectionException, connector.connect)
            finally:
                if saved is missing:
                    delattr(module, driver)
                else:
                    setattr(module, driver, saved)


if __name__ == "__main__":
    unittest.main()
