# Copyright 2026 Thales
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#  https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Minimal TLS ClientHello and DNS A-record parsers used by the SNI sniffer.

Both parsers are deliberately small, defensive against truncated input, and
have no runtime dependencies beyond the standard library. They are pure
functions: no I/O, no shared state. Fixture-byte tests live in
tests/test_tls_dns_parsers.py.
"""

from __future__ import annotations

import socket
import struct

TLS_RECORD_HANDSHAKE = 0x16
TLS_HANDSHAKE_CLIENT_HELLO = 0x01
EXTENSION_SERVER_NAME = 0x0000
SNI_NAME_TYPE_HOST = 0x00

DNS_TYPE_A = 1
DNS_CLASS_IN = 1
DNS_HEADER_LEN = 12
DNS_MAX_POINTER_HOPS = 10


def parse_client_hello(payload: bytes) -> str | None:
    """Return the SNI hostname from a TLS ClientHello, or None if absent.

    `payload` is the TCP payload of a packet whose first byte is the TLS
    record type. Returns None on wrong record type, a missing server_name
    extension, or truncation before server_name is complete.

    The record, handshake and extension lengths are the *declared* lengths.
    A large ClientHello (e.g. one with an X25519MLKEM768 key share, about
    1.2 KB) spans several TCP segments, so only the first segment is seen
    here. The extensions that are present are walked and SNI is returned as
    soon as the server_name extension is complete; server_name normally
    precedes key_share. A later, cut-off extension does not invalidate it.
    (Full TCP reassembly is not done, so a client that puts server_name after
    a large extension that is cut off is still missed.)
    """
    try:
        if len(payload) < 5 or payload[0] != TLS_RECORD_HANDSHAKE:
            return None
        record_len = struct.unpack(">H", payload[3:5])[0]
        body = payload[5:5 + record_len]
        if len(body) < 4 or body[0] != TLS_HANDSHAKE_CLIENT_HELLO:
            return None

        handshake_len = (body[1] << 16) | (body[2] << 8) | body[3]
        hs = body[4:4 + handshake_len]
        if len(hs) < 2 + 32 + 1:
            return None

        # client_version (2) + random (32)
        off = 2 + 32

        # session_id
        sid_len = hs[off]
        off += 1 + sid_len
        if off + 2 > len(hs):
            return None

        # cipher_suites
        cs_len = struct.unpack(">H", hs[off:off + 2])[0]
        off += 2 + cs_len
        if off + 1 > len(hs):
            return None

        # compression_methods
        cm_len = hs[off]
        off += 1 + cm_len
        if off + 2 > len(hs):
            return None

        # extensions: walk what was captured, up to the declared length
        ext_total = struct.unpack(">H", hs[off:off + 2])[0]
        off += 2
        end = min(off + ext_total, len(hs))

        while off + 4 <= end:
            ext_type, ext_len = struct.unpack(">HH", hs[off:off + 4])
            off += 4
            if off + ext_len > end:
                # This extension is cut off; nothing after it can be read.
                return None
            if ext_type == EXTENSION_SERVER_NAME:
                return _parse_sni_extension(hs[off:off + ext_len])
            off += ext_len
    except (IndexError, struct.error):
        return None
    return None


def _parse_sni_extension(data: bytes) -> str | None:
    if len(data) < 2:
        return None
    list_len = struct.unpack(">H", data[0:2])[0]
    if 2 + list_len > len(data):
        return None
    off = 2
    end = 2 + list_len
    while off + 3 <= end:
        name_type = data[off]
        name_len = struct.unpack(">H", data[off + 1:off + 3])[0]
        off += 3
        if off + name_len > end:
            return None
        if name_type == SNI_NAME_TYPE_HOST:
            try:
                return data[off:off + name_len].decode("idna")
            except (UnicodeError, UnicodeDecodeError):
                try:
                    return data[off:off + name_len].decode("ascii")
                except UnicodeDecodeError:
                    return None
        off += name_len
    return None


def parse_dns_response(payload: bytes) -> tuple[str, list[str]] | None:
    """Return (qname, [ipv4, ...]) from a DNS response UDP payload.

    Returns None if the packet is not a response, is truncated, or has no
    answer records. Non-A answer records are skipped.
    """
    try:
        if len(payload) < DNS_HEADER_LEN:
            return None
        flags = struct.unpack(">H", payload[2:4])[0]
        if (flags & 0x8000) == 0:  # QR bit must be 1 (response)
            return None
        qdcount, ancount = struct.unpack(">HH", payload[4:8])
        if qdcount == 0 or ancount == 0:
            return None

        off = DNS_HEADER_LEN
        qname, off = _read_name(payload, off)
        if qname is None:
            return None
        # qtype (2) + qclass (2)
        off += 4

        # Subsequent questions, if any
        for _ in range(qdcount - 1):
            _, off = _read_name(payload, off)
            if off is None:
                return None
            off += 4

        ips: list[str] = []
        for _ in range(ancount):
            _, off = _read_name(payload, off)
            if off is None or off + 10 > len(payload):
                return None
            atype, aclass, _ttl, rdlength = struct.unpack(
                ">HHIH", payload[off:off + 10]
            )
            off += 10
            if off + rdlength > len(payload):
                return None
            if atype == DNS_TYPE_A and aclass == DNS_CLASS_IN and rdlength == 4:
                ips.append(socket.inet_ntoa(payload[off:off + 4]))
            off += rdlength

        return (qname, ips)
    except (IndexError, struct.error):
        return None


def _read_name(payload: bytes, off: int) -> tuple[str | None, int | None]:
    """Decode a DNS name, returning (name, offset_after_name).

    Handles compression pointers (RFC 1035 §4.1.4). Caps pointer hops to
    avoid loops. Returns (None, None) on malformed input.
    """
    labels: list[str] = []
    hops = 0
    cursor = off
    after_name_off: int | None = None

    while True:
        if cursor >= len(payload):
            return None, None
        length = payload[cursor]
        if length == 0:
            cursor += 1
            if after_name_off is None:
                after_name_off = cursor
            return ".".join(labels), after_name_off
        if (length & 0xC0) == 0xC0:
            if cursor + 1 >= len(payload):
                return None, None
            ptr = ((length & 0x3F) << 8) | payload[cursor + 1]
            if after_name_off is None:
                after_name_off = cursor + 2
            hops += 1
            if hops > DNS_MAX_POINTER_HOPS:
                return None, None
            cursor = ptr
            continue
        if length & 0xC0:
            return None, None
        cursor += 1
        if cursor + length > len(payload):
            return None, None
        try:
            labels.append(payload[cursor:cursor + length].decode("ascii"))
        except UnicodeDecodeError:
            return None, None
        cursor += length
