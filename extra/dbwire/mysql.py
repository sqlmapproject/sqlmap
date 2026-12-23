#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

"""
Minimal pure-python MySQL client/server protocol client (stdlib only).

Covers the whole MySQL-wire family (MySQL, MariaDB, TiDB, Aurora-MySQL, Percona, ...). Auth:
mysql_native_password and caching_sha2_password (fast path, and the full path over a plaintext connection
by RSA-OAEP encrypting the password with the server's public key - see _rsa_encrypt()).
"""

import base64
import binascii
import hashlib
import os
import socket
import struct

from extra.dbwire import DatabaseError
from extra.dbwire import InterfaceError
from extra.dbwire import NotSupportedError
from extra.dbwire import OperationalError
from extra.dbwire import connection_lost
from extra.dbwire import handshake_done
from extra.dbwire import keepalive
from extra.dbwire import recvn
from extra.dbwire import ProgrammingError

# capability flags
_CLIENT_LONG_PASSWORD = 0x00000001
_CLIENT_LONG_FLAG = 0x00000004
_CLIENT_CONNECT_WITH_DB = 0x00000008
_CLIENT_PROTOCOL_41 = 0x00000200
_CLIENT_TRANSACTIONS = 0x00002000
_CLIENT_SECURE_CONNECTION = 0x00008000
_CLIENT_MULTI_STATEMENTS = 0x00010000
_CLIENT_MULTI_RESULTS = 0x00020000
_CLIENT_PLUGIN_AUTH = 0x00080000
_SERVER_MORE_RESULTS_EXISTS = 0x0008

_MAX_PACKET = 0x1000000
_MAX_MESSAGE_LENGTH = 0x40000000  # cap on a (re-assembled) payload, to bound a hostile/corrupt stream
_BINARY_CHARSET = 63              # collation id 63 == 'binary'
# field types for which charset==63 genuinely denotes raw bytes (BLOB/BINARY/VARBINARY/GEOMETRY family).
# Numeric & temporal columns ALSO report charset 63 in the text protocol, but carry their ASCII text form -
# they must be decoded, not returned as bytes (else -d hexifies e.g. the int 12345 to '3132333435').
_BINARY_TYPES = frozenset((15, 249, 250, 251, 252, 253, 254, 255))  # VARCHAR,*BLOB,VAR_STRING,STRING,GEOMETRY
_TYPE_BIT = 16  # BIT reports charset 63 but is decoded to a big-endian integer (matches SQLAlchemy/mysql-connector)

def _xor(a, b):
    if str is bytes:  # Python 2
        return b"".join(chr(ord(x) ^ ord(y)) for x, y in zip(a, b))
    return bytes(x ^ y for x, y in zip(a, b))

def _u8(data, off):
    return struct.unpack("<B", data[off:off + 1])[0]

def _u16(data, off):
    return struct.unpack("<H", data[off:off + 2])[0]

def _cstring(data, off):
    # NUL-terminated string, tolerant of a missing terminator (returns the remainder)
    end = data.find(b"\x00", off)
    if end == -1:
        return data[off:], len(data)
    return data[off:end], end + 1

def _read_packet(sock):
    header = recvn(sock, 4)
    length = struct.unpack("<I", header[0:3] + b"\x00")[0]
    seq = _u8(header, 3)
    payload = recvn(sock, length)
    total = length
    while length == 0xffffff:  # payload continues in the next packet
        header = recvn(sock, 4)
        length = struct.unpack("<I", header[0:3] + b"\x00")[0]
        total += length
        if total > _MAX_MESSAGE_LENGTH:
            raise InterfaceError("backend message too large (%d bytes)" % total)
        payload += recvn(sock, length)
    return seq, payload

def _send_packet(sock, seq, payload):
    while True:  # split payloads >= 16 MB into 0xffffff-sized packets (with a trailing short packet)
        chunk = payload[:0xffffff]
        try:
            sock.sendall(struct.pack("<I", len(chunk))[0:3] + struct.pack("<B", seq & 0xff) + chunk)
        except (socket.error, OSError) as ex:
            raise connection_lost(ex)
        seq = (seq + 1) & 0xff
        payload = payload[0xffffff:]
        if len(chunk) < 0xffffff:
            break

def _lenc_int(data, off):
    first = _u8(data, off)
    if first < 0xfb:
        return first, off + 1
    elif first == 0xfb:
        return None, off + 1  # NULL (in a row)
    elif first == 0xfc:
        return struct.unpack("<H", data[off + 1:off + 3])[0], off + 3
    elif first == 0xfd:
        return struct.unpack("<I", data[off + 1:off + 4] + b"\x00")[0], off + 4
    else:  # 0xfe
        return struct.unpack("<Q", data[off + 1:off + 9])[0], off + 9

def _lenc_str(data, off):
    length, off = _lenc_int(data, off)
    if length is None:
        return None, off
    if off + length > len(data):
        raise InterfaceError("length-encoded string overruns packet")
    return data[off:off + length], off + length

def _err_message(payload):
    # ERR packet: 0xff, Int2 code, (if PROTOCOL_41) '#' + 5-byte SQLSTATE, then message
    off = 3
    if payload[3:4] == b"#":
        off = 9
    return payload[off:].decode("utf-8", "replace")

def _bit_int(value):
    n = 0  # BIT arrives as a big-endian byte string
    for b in bytearray(value):
        n = (n << 8) | b
    return n

def _scramble_native(password, salt):
    if not password:
        return b""
    stage1 = hashlib.sha1(password.encode("utf-8")).digest()
    stage2 = hashlib.sha1(stage1).digest()
    return _xor(stage1, hashlib.sha1(salt + stage2).digest())

def _scramble_sha2(password, salt):
    if not password:
        return b""
    d1 = hashlib.sha256(password.encode("utf-8")).digest()
    d2 = hashlib.sha256(hashlib.sha256(d1).digest() + salt).digest()
    return _xor(d1, d2)

class Cursor(object):
    def __init__(self, connection):
        self.connection = connection
        self.description = None
        self.rowcount = -1
        self._rows = []
        self._pos = 0

    def execute(self, query, params=None):
        if params is not None:
            raise NotSupportedError("parameter binding is not supported; pass a fully-formed query string")
        self.description, self.rowcount, self._rows, self._pos = None, -1, [], 0
        self.description, self._rows, self.rowcount = self.connection._query(query)
        return self

    def fetchall(self):
        retVal = self._rows[self._pos:]
        self._pos = len(self._rows)
        return retVal

    def fetchone(self):
        if self._pos >= len(self._rows):
            return None
        retVal = self._rows[self._pos]
        self._pos += 1
        return retVal

    def close(self):
        self._rows = []

class Connection(object):
    def __init__(self, sock):
        self._sock = sock

    def cursor(self):
        return Cursor(self)

    def commit(self):
        pass  # autocommit is enabled right after connect(), matching sqlmap's autonomous-statement model

    def rollback(self):
        pass

    def close(self):
        try:
            _send_packet(self._sock, 0, b"\x01")  # COM_QUIT
        except Exception:
            pass
        try:
            self._sock.close()
        except Exception:
            pass

    def _query(self, query):
        _send_packet(self._sock, 0, b"\x03" + query.encode("utf-8"))  # COM_QUERY
        try:
            return self._read_query_response()
        except (struct.error, IndexError, ValueError) as ex:
            raise InterfaceError("malformed server response: %s" % ex)

    def _read_query_response(self):
        # a CALL answers with one result set per SELECT in the procedure plus a closing OK, chained by the
        # SERVER_MORE_RESULTS_EXISTS status flag (CLIENT_MULTI_RESULTS); all of it has to be read off the wire
        # or the next query desyncs. The first result set wins, like a DB-API cursor before nextset().
        retVal = None
        while True:
            result, status = self._read_result()
            if retVal is None or (retVal[0] is None and result[0] is not None):
                retVal = result
            if not status & _SERVER_MORE_RESULTS_EXISTS:
                return retVal

    def _read_result(self):
        seq, payload = _read_packet(self._sock)
        first = _u8(payload, 0)

        if first == 0xff:  # ERR
            raise ProgrammingError("(remote) %s" % _err_message(payload))
        if first == 0x00 or (first == 0xfe and len(payload) < 9):  # OK packet (no result set)
            affected, off = _lenc_int(payload, 1)
            _, off = _lenc_int(payload, off)            # last insert id
            return (None, [], (affected if affected is not None else -1)), (_u16(payload, off) if off + 2 <= len(payload) else 0)
        if first == 0xfb:  # LOCAL INFILE request
            raise NotSupportedError("LOCAL INFILE is not supported")

        column_count, _ = _lenc_int(payload, 0)
        description, binary = [], []
        for _ in range(column_count):
            _, cpay = _read_packet(self._sock)
            off = 0
            for _ in range(4):  # catalog, schema, table, org_table
                _, off = _lenc_str(cpay, off)
            name, off = _lenc_str(cpay, off)          # name
            _, off = _lenc_str(cpay, off)             # org_name
            _, off = _lenc_int(cpay, off)             # length of the fixed-length block (0x0c)
            charset = struct.unpack("<H", cpay[off:off + 2])[0]
            col_type = _u8(cpay, off + 6)             # fixed block: charset(2) column_length(4) type(1) flags(2) ...
            description.append((name.decode("utf-8", "replace"), col_type, None, None, None, None, None))
            binary.append(charset == _BINARY_CHARSET and col_type in _BINARY_TYPES)

        _read_packet(self._sock)  # EOF after the column definitions

        rows = []
        while True:
            _, payload = _read_packet(self._sock)
            if _u8(payload, 0) == 0xfe and len(payload) < 9:  # EOF -> end of rows
                status = _u16(payload, 3) if len(payload) >= 5 else 0
                break
            if _u8(payload, 0) == 0xff:
                raise ProgrammingError("(remote) %s" % _err_message(payload))
            off, row = 0, []
            for i in range(column_count):
                value, off = _lenc_str(payload, off)
                if value is None:
                    row.append(None)
                elif description[i][1] == _TYPE_BIT:
                    row.append(str(_bit_int(value)))  # big-endian integer, e.g. b'\x2a' -> '42'
                elif binary[i]:
                    row.append(value)  # keep binary/BLOB columns as raw bytes (sqlmap hex-encodes them)
                else:
                    row.append(value.decode("utf-8", "replace"))
            rows.append(tuple(row))
        return (description, rows, len(rows)), status

def _der(data, off):
    # one DER TLV: (tag, value, offset after it)
    tag, length = _u8(data, off), _u8(data, off + 1)
    off += 2
    if length & 0x80:
        size = length & 0x7f
        length = int(binascii.hexlify(data[off:off + size]), 16)
        off += size
    return tag, data[off:off + length], off + length

def _rsa_encrypt(pem, message):
    """
    RSAES-OAEP (SHA-1/MGF1-SHA-1, as the server's RSA_PKCS1_OAEP_PADDING expects) with the PEM public key
    the server sent - just modular exponentiation, so caching_sha2_password full auth needs no TLS library
    """

    der = base64.b64decode(b"".join(_ for _ in pem.strip().splitlines() if not _.startswith(b"-----")))
    _, key, _ = _der(der, 0)
    tag, value, off = _der(key, 0)
    if tag == 0x30:                                     # SubjectPublicKeyInfo: AlgorithmIdentifier, BIT STRING
        _, bits, _ = _der(key, off)
        _, key, _ = _der(bits, 1)                       # skip the unused-bits byte -> PKCS#1 RSAPublicKey
        tag, value, off = _der(key, 0)
    n, e = int(binascii.hexlify(value), 16), int(binascii.hexlify(_der(key, off)[1]), 16)

    k, hlen = (n.bit_length() + 7) // 8, 20
    if len(message) > k - 2 * hlen - 2:
        raise InterfaceError("password too long for the server's RSA key")

    def mgf1(seed, length):
        return b"".join(hashlib.sha1(seed + struct.pack(">I", i)).digest() for i in range(length // hlen + 1))[:length]

    db = hashlib.sha1(b"").digest() + b"\x00" * (k - len(message) - 2 * hlen - 2) + b"\x01" + message
    seed = os.urandom(hlen)
    masked = _xor(db, mgf1(seed, k - hlen - 1))
    em = b"\x00" + _xor(seed, mgf1(masked, hlen)) + masked
    return binascii.unhexlify("%0*x" % (2 * k, pow(int(binascii.hexlify(em), 16), e, n)))

def _finish_auth(sock, password, plugin, salt):
    # read the auth result, handling AuthSwitchRequest (0xfe) and AuthMoreData (0x01) for caching_sha2
    while True:
        seq, payload = _read_packet(sock)
        marker = _u8(payload, 0)
        if marker == 0x00:  # OK
            return
        if marker == 0xff:  # ERR
            raise OperationalError("(remote) %s" % _err_message(payload))
        if marker == 0xfe:  # AuthSwitchRequest: <plugin name>\x00<salt>
            plugin, off = _cstring(payload, 1)
            plugin = plugin.decode("ascii", "replace")
            salt = payload[off:].rstrip(b"\x00")
            if plugin == "mysql_native_password":
                data = _scramble_native(password, salt)
            elif plugin == "caching_sha2_password":
                data = _scramble_sha2(password, salt)
            else:
                raise NotSupportedError("unsupported authentication plugin '%s'" % plugin)
            _send_packet(sock, seq + 1, data)
        elif marker == 0x01:  # AuthMoreData (caching_sha2)
            status = _u8(payload, 1)
            if status == 0x03:  # fast auth success -> OK packet follows
                continue
            elif status == 0x04:  # full auth required (cold server-side cache): ask for the server's RSA public key
                _send_packet(sock, seq + 1, b"\x02")
                seq, payload = _read_packet(sock)
                if _u8(payload, 0) == 0xff:
                    raise OperationalError("(remote) %s" % _err_message(payload))
                secret = password.encode("utf-8") + b"\x00"
                _send_packet(sock, seq + 1, _rsa_encrypt(payload[1:], _xor(secret, salt * (len(secret) // len(salt) + 1))))
            else:
                raise OperationalError("unexpected caching_sha2 auth status %d" % status)
        else:
            raise InterfaceError("unexpected authentication response 0x%02x" % marker)

def connect(host=None, port=3306, user=None, password=None, database=None, connect_timeout=None, **kwargs):
    try:
        sock = socket.create_connection((host or "localhost", int(port or 3306)), timeout=connect_timeout)
        keepalive(sock)
    except (socket.error, socket.timeout) as ex:
        raise OperationalError("could not connect to '%s:%s' (%s)" % (host, port, ex))

    try:
        seq, payload = _read_packet(sock)
        if _u8(payload, 0) == 0xff:
            raise OperationalError("(remote) %s" % _err_message(payload))

        off = 1                                         # protocol version (10)
        _, off = _cstring(payload, off)                 # server version
        off += 4                                        # connection id
        salt = payload[off:off + 8]; off += 8 + 1       # auth-plugin-data part 1 (+ filler)
        server_caps = _u16(payload, off); off += 2      # capability flags (lower)
        off += 1                                        # character set
        off += 2                                        # status flags
        server_caps |= _u16(payload, off) << 16; off += 2   # capability flags (upper)
        auth_data_len = _u8(payload, off); off += 1
        off += 10                                       # reserved
        salt += payload[off:off + max(13, auth_data_len - 8) - 1]  # part 2 (drop trailing NUL)
        off += max(13, auth_data_len - 8)
        plugin = "mysql_native_password"
        if off < len(payload):
            name, _ = _cstring(payload, off)
            plugin = name.decode("ascii", "replace") or plugin

        if plugin == "caching_sha2_password":
            auth_response = _scramble_sha2(password or "", salt)
        else:
            plugin = "mysql_native_password"
            auth_response = _scramble_native(password or "", salt)

        # capabilities are NEGOTIATED: each side advertises what it can do and only the intersection is in
        # play. Sending a fixed set makes the client claim features a proxy/fork/older server never offered,
        # which is how a handshake ends up desynchronized rather than cleanly refused.
        if not (server_caps & _CLIENT_PROTOCOL_41):
            raise OperationalError("server does not support the 4.1 protocol, which this client requires")
        wanted = (_CLIENT_LONG_PASSWORD | _CLIENT_LONG_FLAG | _CLIENT_PROTOCOL_41 |
                  _CLIENT_TRANSACTIONS | _CLIENT_SECURE_CONNECTION | _CLIENT_MULTI_STATEMENTS | _CLIENT_MULTI_RESULTS | _CLIENT_PLUGIN_AUTH)
        if database:
            wanted |= _CLIENT_CONNECT_WITH_DB
        flags = wanted & server_caps
        flags |= _CLIENT_PROTOCOL_41 | _CLIENT_SECURE_CONNECTION     # mandatory for the packets built below
        if database and not (flags & _CLIENT_CONNECT_WITH_DB):
            raise OperationalError("server does not support selecting a database during the handshake")
        if not (flags & _CLIENT_PLUGIN_AUTH):
            plugin = None       # pre-4.1.1 style: no trailing plugin name in the handshake response
        response = struct.pack("<I", flags) + struct.pack("<I", _MAX_PACKET) + struct.pack("<B", 45) + (b"\x00" * 23)
        response += (user or "").encode("utf-8") + b"\x00"
        response += struct.pack("<B", len(auth_response)) + auth_response
        if database:
            response += database.encode("utf-8") + b"\x00"
        if plugin:
            response += plugin.encode("ascii") + b"\x00"
        _send_packet(sock, seq + 1, response)

        _finish_auth(sock, password or "", plugin or "mysql_native_password", salt)
        handshake_done(sock)
    except (DatabaseError, InterfaceError):
        _safe_close(sock)
        raise
    except Exception as ex:
        _safe_close(sock)
        raise OperationalError("handshake failed (%s)" % ex)

    connection = Connection(sock)
    # SET NAMES: reset collation_connection to the server's default (the fixed handshake collation 45 =
    # utf8mb4_general_ci otherwise clashes with MySQL 8's utf8mb4_0900_ai_ci columns -> 'illegal mix of
    # collations' 1271 in a UNION/CONCAT); results stay utf8mb4 so the utf-8 decode is unchanged. autocommit=1
    # so DML persists even if the server default is autocommit=0. Best-effort (one-time, at connect) - but the
    # charset has to land on *something*, else rows decode as utf-8 that never was: pre-5.5.3 servers have no
    # utf8mb4, and 'utf8' (3-byte) is the fallback every 4.1+ server does have.
    for alternatives in (("SET NAMES utf8mb4", "SET NAMES utf8"), ("SET autocommit=1",)):
        for setup in alternatives:
            try:
                connection._query(setup)
                break
            except Exception:
                pass
    return connection

def _safe_close(sock):
    try:
        sock.close()
    except Exception:
        pass
