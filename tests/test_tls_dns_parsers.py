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

"""Fixture-byte tests for the TLS ClientHello and DNS parsers."""

from __future__ import annotations

import struct

import pytest

from shadowai_watch.discovery.tls_dns_parsers import (
    parse_client_hello,
    parse_dns_response,
)


def _build_client_hello(sni: bytes | None) -> bytes:
    """Build a minimal but valid TLS 1.2 ClientHello with optional SNI extension."""
    # Extensions section
    ext_section = b""
    if sni is not None:
        host_entry = b"\x00" + struct.pack(">H", len(sni)) + sni
        sni_list = struct.pack(">H", len(host_entry)) + host_entry
        ext_section += struct.pack(">HH", 0x0000, len(sni_list)) + sni_list

    # Handshake body
    body = b"\x03\x03"              # client_version = TLS 1.2
    body += b"\x00" * 32            # random
    body += b"\x00"                 # session_id length = 0
    body += struct.pack(">H", 2) + b"\x13\x01"  # cipher_suites: 1 entry
    body += b"\x01\x00"             # compression_methods: 1 entry (null)
    body += struct.pack(">H", len(ext_section)) + ext_section

    # Handshake header: type(1) + length(3)
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body

    # Record header: type(1) + version(2) + length(2)
    return b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs


class TestParseClientHello:
    def test_extracts_sni(self):
        payload = _build_client_hello(b"api.anthropic.com")
        assert parse_client_hello(payload) == "api.anthropic.com"

    def test_no_sni_extension(self):
        payload = _build_client_hello(None)
        assert parse_client_hello(payload) is None

    def test_empty_payload(self):
        assert parse_client_hello(b"") is None

    def test_wrong_record_type(self):
        # Application data record (0x17), not handshake
        payload = b"\x17\x03\x03\x00\x05hello"
        assert parse_client_hello(payload) is None

    def test_truncated_record(self):
        full = _build_client_hello(b"api.openai.com")
        assert parse_client_hello(full[:20]) is None

    def test_truncated_extension_list(self):
        full = _build_client_hello(b"api.openai.com")
        # Lop off the last 5 bytes of the SNI extension
        assert parse_client_hello(full[:-5]) is None

    def test_idna_hostname(self):
        # punycode for "münchen.example" host label
        payload = _build_client_hello(b"xn--mnchen-3ya.example")
        result = parse_client_hello(payload)
        assert result == "münchen.example"


def _build_dns_response(qname: str, ips: list[str], extra_cname: bool = False) -> bytes:
    """Build a DNS response packet with one question and len(ips) A-records."""
    header = struct.pack(
        ">HHHHHH",
        0x1234,                    # txn id
        0x8180,                    # flags: response, recursion available
        1,                          # qdcount
        len(ips) + (1 if extra_cname else 0),
        0,                          # nscount
        0,                          # arcount
    )

    def encode_name(name: str) -> bytes:
        out = b""
        for label in name.split("."):
            out += bytes([len(label)]) + label.encode("ascii")
        return out + b"\x00"

    qname_enc = encode_name(qname)
    question = qname_enc + struct.pack(">HH", 1, 1)  # type A, class IN

    answers = b""
    if extra_cname:
        target = b"\x05alias\x07example\x00"
        rdata = target
        answers += b"\xc0\x0c"  # pointer to qname at offset 12
        answers += struct.pack(">HHIH", 5, 1, 60, len(rdata)) + rdata  # CNAME

    for ip in ips:
        octets = bytes(int(o) for o in ip.split("."))
        answers += b"\xc0\x0c"  # pointer to qname at offset 12
        answers += struct.pack(">HHIH", 1, 1, 60, 4) + octets

    return header + question + answers


class TestParseDnsResponse:
    def test_single_a_record(self):
        pkt = _build_dns_response("api.openai.com", ["1.2.3.4"])
        result = parse_dns_response(pkt)
        assert result == ("api.openai.com", ["1.2.3.4"])

    def test_multiple_a_records(self):
        pkt = _build_dns_response("api.anthropic.com", ["1.1.1.1", "2.2.2.2", "3.3.3.3"])
        result = parse_dns_response(pkt)
        assert result is not None
        qname, ips = result
        assert qname == "api.anthropic.com"
        assert ips == ["1.1.1.1", "2.2.2.2", "3.3.3.3"]

    def test_cname_then_a(self):
        # CNAME records should be skipped; only A records returned
        pkt = _build_dns_response("api.openai.com", ["9.9.9.9"], extra_cname=True)
        result = parse_dns_response(pkt)
        assert result is not None
        qname, ips = result
        assert qname == "api.openai.com"
        assert ips == ["9.9.9.9"]

    def test_query_not_response(self):
        # Build a packet with QR=0 (query)
        pkt = struct.pack(
            ">HHHHHH",
            0x1234, 0x0100, 1, 0, 0, 0,
        ) + b"\x03foo\x03bar\x00" + struct.pack(">HH", 1, 1)
        assert parse_dns_response(pkt) is None

    def test_truncated(self):
        pkt = _build_dns_response("api.openai.com", ["1.2.3.4"])
        assert parse_dns_response(pkt[:15]) is None

    def test_empty(self):
        assert parse_dns_response(b"") is None

    def test_no_answers(self):
        header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 0, 0, 0)
        question = b"\x03foo\x03bar\x00" + struct.pack(">HH", 1, 1)
        assert parse_dns_response(header + question) is None
