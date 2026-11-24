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

"""ClientHello reassembly across TCP segments (Chromium PQ ClientHellos)."""

from __future__ import annotations

import pytest

from shadowai_watch.discovery.tls_dns_parsers import parse_client_hello
from shadowai_watch.discovery.tls_reassembly import (
    TCP_FIN,
    TCP_RST,
    ClientHelloReassembler,
    declared_record_len,
    is_client_hello_start,
)
from tests.test_tls_dns_parsers import _build_client_hello, _pq_tail_exts

KEY = ("192.0.2.10", 51234, "1.2.3.4", 443)
ISN = 1_000_000


class FakeClock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def _pq_hello_sni_last() -> bytes:
    """Chromium-style: server_name after the ML-KEM key share."""
    return _build_client_hello(b"api.anthropic.com", _pq_tail_exts(), sni_first=False)


def _segments(data: bytes, sizes: list[int]) -> list[tuple[int, bytes]]:
    out, off = [], 0
    for n in sizes:
        out.append((ISN + off, data[off:off + n]))
        off += n
    if off < len(data):
        out.append((ISN + off, data[off:]))
    return out


def _run(reasm, segs, order=None):
    order = order if order is not None else range(len(segs))
    first_seq, first = segs[0]
    assert is_client_hello_start(first)
    reasm.start(KEY, first_seq, first)
    result = None
    for i in order:
        if i == 0:
            continue
        seq, data = segs[i]
        r = reasm.feed(KEY, seq, 0, data)
        if r is not None:
            result = r
    return result


class TestReassembly:
    def test_first_segment_alone_misses_sni(self):
        hello = _pq_hello_sni_last()
        assert len(hello) > 1400 and declared_record_len(hello) == len(hello)
        assert parse_client_hello(hello[:1400]) is None

    @pytest.mark.parametrize("sizes", [[1400], [1448], [700, 700], [1000, 400, 200]])
    def test_split_hello_reassembles(self, sizes):
        hello = _pq_hello_sni_last()
        r = ClientHelloReassembler()
        out = _run(r, _segments(hello, sizes))
        assert out == hello
        assert parse_client_hello(out) == "api.anthropic.com"
        assert r.flow_count == 0 and r.stats["completed"] == 1

    def test_out_of_order_segments(self):
        hello = _pq_hello_sni_last()
        segs = _segments(hello, [600, 600, 400])  # 4 segments
        out = _run(ClientHelloReassembler(), segs, order=[0, 3, 2, 1])
        assert out == hello

    def test_retransmitted_and_overlapping_segments(self):
        hello = _pq_hello_sni_last()
        r = ClientHelloReassembler()
        r.start(KEY, ISN, hello[:1000])
        assert r.feed(KEY, ISN + 500, 0, hello[500:1000]) is None   # pure retransmit
        assert r.feed(KEY, ISN + 900, 0, hello[900:1500]) is None   # overlap
        assert r.feed(KEY, ISN + 1500, 0, hello[1500:]) == hello

    def test_missing_segment_never_completes_then_expires(self):
        hello = _pq_hello_sni_last()
        clock = FakeClock()
        r = ClientHelloReassembler(timeout=5.0, clock=clock)
        segs = _segments(hello, [600, 600, 400])
        r.start(KEY, *segs[0])
        assert r.feed(KEY, *segs[2][:1], 0, segs[2][1]) is None    # segment 1 missing
        assert r.feed(KEY, segs[3][0], 0, segs[3][1]) is None
        assert r.flow_count == 1
        clock.t += 5.1
        assert r.expire() == 1
        assert r.flow_count == 0 and r.buffered_bytes == 0
        assert r.pop_abandoned() == [KEY]
        assert r.stats["expired"] == 1

    def test_timeout_sweeps_on_later_traffic(self):
        hello = _pq_hello_sni_last()
        clock = FakeClock()
        r = ClientHelloReassembler(timeout=2.0, clock=clock)
        r.start(KEY, ISN, hello[:1400])
        clock.t += 3
        other = ("192.0.2.10", 40000, "1.2.3.4", 443)
        r.start(other, 5, hello[:1400])          # any call sweeps stale flows
        assert not r.has_flow(KEY) and r.has_flow(other)

    def test_flow_cap_evicts_oldest_and_bounds_memory(self):
        hello = _pq_hello_sni_last()
        r = ClientHelloReassembler(max_flows=8, max_bytes=4096)
        for port in range(1000, 1100):
            r.start(("192.0.2.10", port, "1.2.3.4", 443), ISN, hello[:1400])
        assert r.flow_count == 8
        assert r.stats["evicted"] == 92
        assert r.buffered_bytes <= 8 * 4096
        assert not r.has_flow(("192.0.2.10", 1000, "1.2.3.4", 443))
        assert r.has_flow(("192.0.2.10", 1099, "1.2.3.4", 443))
        # The abandoned-key list is bounded too (2 x max_flows), newest kept.
        abandoned = r.pop_abandoned()
        assert len(abandoned) == 16
        assert abandoned[-1] == ("192.0.2.10", 1091, "1.2.3.4", 443)

    def test_byte_cap_truncates_oversized_declared_length(self):
        hello = _pq_hello_sni_last()
        r = ClientHelloReassembler(max_bytes=1500)
        r.start(KEY, ISN, hello[:1400])
        out = r.feed(KEY, ISN + 1400, 0, hello[1400:])
        assert out == hello[:1500]
        assert r.stats["truncated"] == 1

    def test_out_of_order_queue_respects_byte_cap(self):
        hello = _pq_hello_sni_last()
        r = ClientHelloReassembler(max_bytes=1600)
        r.start(KEY, ISN, hello[:1000])
        # A gap segment that would exceed the cap is dropped, not queued.
        assert r.feed(KEY, ISN + 1100, 0, b"x" * 700) is None
        assert r.stats["dropped_segments"] == 1
        assert r.buffered_bytes <= 1600

    @pytest.mark.parametrize("flag", [TCP_FIN, TCP_RST])
    def test_fin_or_rst_drops_flow(self, flag):
        hello = _pq_hello_sni_last()
        r = ClientHelloReassembler()
        r.start(KEY, ISN, hello[:1400])
        assert r.feed(KEY, ISN + 1400, flag, b"") is None
        assert not r.has_flow(KEY)
        assert r.pop_abandoned() == [KEY]

    def test_sequence_wraparound(self):
        hello = _pq_hello_sni_last()
        r = ClientHelloReassembler()
        isn = 0xFFFFFFFF - 700
        r.start(KEY, isn, hello[:1400])
        assert r.feed(KEY, (isn + 1400) & 0xFFFFFFFF, 0, hello[1400:]) == hello

    def test_segment_far_outside_window_ignored(self):
        hello = _pq_hello_sni_last()
        r = ClientHelloReassembler()
        r.start(KEY, ISN, hello[:1400])
        assert r.feed(KEY, ISN + 10_000_000, 0, b"junk") is None
        assert r.feed(KEY, ISN + 1400, 0, hello[1400:]) == hello

    def test_unknown_flow_is_ignored(self):
        assert ClientHelloReassembler().feed(KEY, ISN, 0, b"data") is None


class TestSnifferIntegration:
    """The sniffer buffers a split ClientHello and discovers on completion."""

    @staticmethod
    def _tcp(src_port, seq, flags, payload):
        import socket
        import struct

        eth = b"\xff" * 6 + b"\x00" * 6 + b"\x08\x00"
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 0, 0, 64, 6, 0,
                         socket.inet_aton("192.0.2.10"), socket.inet_aton("1.2.3.4"))
        tcp = struct.pack(">HHIIBBHHH", src_port, 443, seq, 0, 5 << 4, flags, 0, 0, 0)
        return eth + ip + tcp + payload

    def _sniffer(self, tmp_path):
        from shadowai_watch.discovery.sni_sniffer import SniSniffer
        from shadowai_watch.discovery.vendors import VendorStore

        store = VendorStore(tmp_path / "k.jsonl", tmp_path / "i.jsonl")
        store.load()
        s = SniSniffer(store)
        s.connects = []
        s._on_tls_connect = lambda *a: s.connects.append(a)
        return s

    def test_split_hello_discovered_after_second_segment(self, tmp_path):
        s = self._sniffer(tmp_path)
        hello = _pq_hello_sni_last()
        s._handle_packet(self._tcp(51234, ISN, 0x18, hello[:1400]))
        assert s.connects == []                     # buffered, no early guess
        s._handle_packet(self._tcp(51234, ISN + 1400, 0x18, hello[1400:]))
        assert s.connects == [("192.0.2.10", 51234, "1.2.3.4", "api.anthropic.com")]
        assert s._reasm.flow_count == 0

    def test_single_segment_hello_still_immediate(self, tmp_path):
        s = self._sniffer(tmp_path)
        hello = _build_client_hello(b"api.openai.com")
        s._handle_packet(self._tcp(40000, ISN, 0x18, hello))
        assert s.connects == [("192.0.2.10", 40000, "1.2.3.4", "api.openai.com")]
        assert s._reasm.flow_count == 0

    def test_abandoned_flow_falls_back_to_dns_cache(self, tmp_path):
        s = self._sniffer(tmp_path)
        s._observed_dns["1.2.3.4"] = ("api.anthropic.com", 0.0)
        hello = _pq_hello_sni_last()
        s._handle_packet(self._tcp(51234, ISN, 0x18, hello[:1400]))
        assert s.connects == []
        s._handle_packet(self._tcp(51234, ISN + 1400, TCP_RST, b""))  # never completes
        assert s.connects == [("192.0.2.10", 51234, "1.2.3.4", "api.anthropic.com")]
