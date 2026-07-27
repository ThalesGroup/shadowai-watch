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

"""Tests for the SNI sniffer backend.

Most tests inject synthetic Ethernet/IP frames directly into
`SniSniffer._handle_packet`, bypassing the AF_PACKET socket. The live
socket path is exercised only when CAP_NET_RAW is present.
"""

from __future__ import annotations

import os
import socket
import struct
from unittest.mock import patch

import pytest

from shadowai_watch.discovery.vendors import KnownVendor, VendorStore
from shadowai_watch.discovery.sni_sniffer import SniSniffer
from shadowai_watch.models import ProcessInfo


def _build_client_hello_payload(sni: bytes) -> bytes:
    host_entry = b"\x00" + struct.pack(">H", len(sni)) + sni
    sni_list = struct.pack(">H", len(host_entry)) + host_entry
    ext = struct.pack(">HH", 0x0000, len(sni_list)) + sni_list
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00"
    body += struct.pack(">H", 2) + b"\x13\x01"
    body += b"\x01\x00"
    body += struct.pack(">H", len(ext)) + ext
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs


def _build_tcp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    # Ethernet header (14B): dst, src, ethertype IPv4
    eth = b"\xff" * 6 + b"\x00" * 6 + b"\x08\x00"
    # IPv4 header (20B, no options)
    ihl_ver = (4 << 4) | 5
    total_len = 20 + 20 + len(payload)
    ip = struct.pack(
        ">BBHHHBBH4s4s",
        ihl_ver,
        0,
        total_len,
        0, 0, 64, 6, 0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    # TCP header (20B, data offset = 5)
    tcp = struct.pack(
        ">HHIIBBHHH",
        src_port,
        dst_port,
        0, 0,
        (5 << 4),
        0, 0, 0, 0,
    )
    return eth + ip + tcp + payload


def _build_udp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    eth = b"\xff" * 6 + b"\x00" * 6 + b"\x08\x00"
    ihl_ver = (4 << 4) | 5
    total_len = 20 + 8 + len(payload)
    ip = struct.pack(
        ">BBHHHBBH4s4s",
        ihl_ver,
        0,
        total_len,
        0, 0, 64, 17, 0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    udp = struct.pack(">HHHH", src_port, dst_port, 8 + len(payload), 0)
    return eth + ip + udp + payload


@pytest.fixture
def store(tmp_path):
    s = VendorStore(tmp_path / "known.jsonl", tmp_path / "ignored.jsonl")
    s.load()
    return s


class TestPacketHandling:
    def test_dns_response_populates_cache(self, store):
        from tests.test_tls_dns_parsers import _build_dns_response

        sniffer = SniSniffer(store)
        dns_pkt = _build_dns_response("api.example.com", ["1.2.3.4"])
        pkt = _build_udp_packet("8.8.8.8", "10.0.0.1", 53, 33333, dns_pkt)
        sniffer._handle_packet(pkt)
        assert sniffer._lookup_dns_cache("1.2.3.4") == "api.example.com"

    def test_tls_clienthello_with_allow_match_fires_callback(self, store, monkeypatch):
        from shadowai_watch.models import ConnectionInfo

        store.add_known(KnownVendor(name="custom", domain_pattern="api.custom.ai"))

        fake_conn = ConnectionInfo(
            local_ip="10.0.0.1",
            local_port=51234,
            remote_ip="1.2.3.4",
            remote_port=443,
            inode=999,
            uid=1000,
            state="ESTABLISHED",
        )
        fake_proc = ProcessInfo(
            pid=42, ppid=1, uid=1000, comm="myproc",
            cmdline=["myproc"], exe_path="/usr/bin/myproc", cwd="/",
            start_time=100,
        )

        monkeypatch.setattr(
            "shadowai_watch.discovery.sni_sniffer.get_all_connections",
            lambda: [fake_conn],
        )
        monkeypatch.setattr(
            "shadowai_watch.discovery.sni_sniffer.find_all_pids_by_inodes",
            lambda inodes: {999: 42},
        )
        monkeypatch.setattr(
            "shadowai_watch.discovery.sni_sniffer.read_cmdline",
            lambda pid: ["myproc"],
        )
        monkeypatch.setattr(
            "shadowai_watch.discovery.sni_sniffer.walk_to_root_agent",
            lambda pid: pid,
        )
        monkeypatch.setattr(
            "shadowai_watch.discovery.sni_sniffer.read_process_info",
            lambda pid: fake_proc,
        )

        captured: list[tuple] = []
        sniffer = SniSniffer(store)
        sniffer._callback = lambda *args: captured.append(args)

        ch = _build_client_hello_payload(b"api.custom.ai")
        pkt = _build_tcp_packet("10.0.0.1", "1.2.3.4", 51234, 443, ch)
        sniffer._handle_packet(pkt)

        assert len(captured) == 1
        proc, provider, domain = captured[0]
        assert proc.pid == 42
        assert provider == "custom"
        assert domain == "api.custom.ai"

    def test_ignored_suppresses(self, store, monkeypatch):
        from shadowai_watch.discovery.vendors import IgnoredVendor

        store.add_known(KnownVendor(name="x", domain_pattern="*.evil.com"))
        store.add_ignored(IgnoredVendor(domain_pattern="*.evil.com"))

        captured: list = []
        sniffer = SniSniffer(store)
        sniffer._callback = lambda *args: captured.append(args)
        ch = _build_client_hello_payload(b"api.evil.com")
        pkt = _build_tcp_packet("10.0.0.1", "1.2.3.4", 51234, 443, ch)
        sniffer._handle_packet(pkt)
        assert captured == []

    def test_unmatched_domain_no_callback(self, store):
        # store has no entries → nothing matches → no callback
        captured: list = []
        sniffer = SniSniffer(store)
        sniffer._callback = lambda *args: captured.append(args)
        ch = _build_client_hello_payload(b"api.unknown.com")
        pkt = _build_tcp_packet("10.0.0.1", "1.2.3.4", 51234, 443, ch)
        sniffer._handle_packet(pkt)
        assert captured == []

    def test_dedup_repeats(self, store, monkeypatch):
        from shadowai_watch.models import ConnectionInfo

        store.add_known(KnownVendor(name="x", domain_pattern="api.x.ai"))

        monkeypatch.setattr(
            "shadowai_watch.discovery.sni_sniffer.get_all_connections",
            lambda: [
                ConnectionInfo(
                    local_ip="10.0.0.1", local_port=51234,
                    remote_ip="1.2.3.4", remote_port=443,
                    inode=999, uid=1000, state="ESTABLISHED",
                )
            ],
        )
        monkeypatch.setattr(
            "shadowai_watch.discovery.sni_sniffer.find_all_pids_by_inodes",
            lambda inodes: {999: 42},
        )
        monkeypatch.setattr(
            "shadowai_watch.discovery.sni_sniffer.read_cmdline",
            lambda pid: ["myproc"],
        )
        monkeypatch.setattr(
            "shadowai_watch.discovery.sni_sniffer.walk_to_root_agent",
            lambda pid: pid,
        )
        proc = ProcessInfo(
            pid=42, ppid=1, uid=1000, comm="myproc",
            cmdline=["myproc"], exe_path="/x", cwd="/",
            start_time=100,
        )
        monkeypatch.setattr(
            "shadowai_watch.discovery.sni_sniffer.read_process_info",
            lambda pid: proc,
        )

        captured: list = []
        sniffer = SniSniffer(store)
        sniffer._callback = lambda *args: captured.append(args)
        ch = _build_client_hello_payload(b"api.x.ai")
        pkt = _build_tcp_packet("10.0.0.1", "1.2.3.4", 51234, 443, ch)
        sniffer._handle_packet(pkt)
        sniffer._handle_packet(pkt)
        assert len(captured) == 1

    def test_dns_cache_evicts_when_full(self, store):
        sniffer = SniSniffer(store)
        # Pretend the cache is one-past-cap full, then trigger a write
        sniffer._DNS_CACHE_MAX = 4
        for i in range(5):
            sniffer._observed_dns[f"10.0.0.{i}"] = (f"name{i}", float(i))
        from tests.test_tls_dns_parsers import _build_dns_response

        dns_pkt = _build_dns_response("late.example.com", ["192.168.1.1"])
        pkt = _build_udp_packet("8.8.8.8", "10.0.0.99", 53, 33333, dns_pkt)
        sniffer._handle_packet(pkt)
        assert len(sniffer._observed_dns) <= sniffer._DNS_CACHE_MAX
        assert "192.168.1.1" in sniffer._observed_dns

    def test_ignores_non_443_tcp(self, store):
        store.add_known(KnownVendor(name="x", domain_pattern="api.x.ai"))
        captured: list = []
        sniffer = SniSniffer(store)
        sniffer._callback = lambda *args: captured.append(args)
        ch = _build_client_hello_payload(b"api.x.ai")
        pkt = _build_tcp_packet("10.0.0.1", "1.2.3.4", 51234, 8443, ch)
        sniffer._handle_packet(pkt)
        assert captured == []


class TestAvailability:
    def test_is_available_returns_bool(self, store):
        sniffer = SniSniffer(store)
        result = sniffer.is_available()
        assert isinstance(result, bool)


@pytest.mark.skipif(
    os.geteuid() != 0, reason="AF_PACKET socket requires CAP_NET_RAW (root)"
)
class TestLiveSocket:
    def test_start_and_stop(self, store):
        sniffer = SniSniffer(store)
        assert sniffer.is_available()
        sniffer.start(lambda *args: None)
        sniffer.stop()
