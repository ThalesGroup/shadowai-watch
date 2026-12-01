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

"""Bounded reassembly of TLS ClientHellos that span TCP segments.

A post-quantum ClientHello (X25519MLKEM768 key share) is 1.5-2 KB, so it
spans two or more TCP segments. Chromium also randomises extension order per
connection, so in about half of its ClientHellos `server_name` sits after the
large key share, beyond the first segment. The sniffer therefore buffers the
first client->server bytes of such a flow until the length declared in the
TLS record header has arrived, then parses the whole record.

Memory is bounded regardless of traffic: at most `max_flows` flows, each
holding at most `max_bytes` (in-order data plus queued out-of-order
segments); a flow is dropped when complete, on FIN/RST, after `timeout`
seconds, or when it is the oldest and a new flow needs its slot.

Pure (no I/O); the clock is injectable for tests.
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass, field
from typing import Callable

TLS_RECORD_HANDSHAKE = 0x16
TLS_HANDSHAKE_CLIENT_HELLO = 0x01
TLS_RECORD_HEADER = 5
TLS_MAX_RECORD = TLS_RECORD_HEADER + (1 << 14)  # 16,389 bytes

TCP_FIN = 0x01
TCP_RST = 0x04

FlowKey = tuple  # (src_ip, src_port, dst_ip, dst_port)


@dataclass
class _Flow:
    isn: int                 # TCP seq of the first ClientHello byte
    need: int                # bytes to collect (record length, capped)
    started: float
    buf: bytearray = field(default_factory=bytearray)
    pending: dict[int, bytes] = field(default_factory=dict)  # offset -> data
    pending_bytes: int = 0


def is_client_hello_start(payload: bytes) -> bool:
    """True if `payload` begins a TLS handshake record holding a ClientHello."""
    return (
        len(payload) >= 6
        and payload[0] == TLS_RECORD_HANDSHAKE
        and payload[1] == 0x03
        and payload[5] == TLS_HANDSHAKE_CLIENT_HELLO
    )


def declared_record_len(payload: bytes) -> int:
    return TLS_RECORD_HEADER + struct.unpack(">H", payload[3:5])[0]


class ClientHelloReassembler:
    def __init__(
        self,
        *,
        max_flows: int = 256,
        max_bytes: int = 16 * 1024,
        timeout: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.max_flows = max_flows
        self.max_bytes = max_bytes
        self.timeout = timeout
        self._clock = clock
        self._flows: dict[FlowKey, _Flow] = {}
        # Flows given up on before the ClientHello completed (expired,
        # evicted, closed); the caller can still fall back for them.
        self._abandoned: list[FlowKey] = []
        self._last_sweep = clock()
        self.stats = {
            "started": 0, "completed": 0, "truncated": 0, "expired": 0,
            "evicted": 0, "closed": 0, "dropped_segments": 0,
        }

    # -- public ---------------------------------------------------------------

    @property
    def flow_count(self) -> int:
        return len(self._flows)

    @property
    def buffered_bytes(self) -> int:
        return sum(len(f.buf) + f.pending_bytes for f in self._flows.values())

    def start(self, key: FlowKey, seq: int, payload: bytes) -> None:
        """Begin buffering a flow whose first segment `payload` (at TCP `seq`)
        starts a ClientHello that is longer than the segment."""
        self._maybe_sweep()
        if key in self._flows:
            del self._flows[key]
        while len(self._flows) >= self.max_flows:
            oldest = next(iter(self._flows))
            del self._flows[oldest]
            self._abandon(oldest)
            self.stats["evicted"] += 1
        need = min(declared_record_len(payload), TLS_MAX_RECORD, self.max_bytes)
        flow = _Flow(isn=seq, need=need, started=self._clock())
        flow.buf += payload[:need]
        self._flows[key] = flow
        self.stats["started"] += 1

    def feed(self, key: FlowKey, seq: int, flags: int, payload: bytes) -> bytes | None:
        """Add a segment of a buffered flow. Returns the ClientHello bytes once
        complete (possibly truncated to `max_bytes`), else None."""
        self._maybe_sweep()
        flow = self._flows.get(key)
        if flow is None:
            return None
        if flags & (TCP_FIN | TCP_RST):
            del self._flows[key]
            self._abandon(key)
            self.stats["closed"] += 1
            return None
        if not payload:
            return None
        off = (seq - flow.isn) & 0xFFFFFFFF
        if off >= self.max_bytes:          # far outside the window / stale
            self.stats["dropped_segments"] += 1
            return None
        end = len(flow.buf)
        if off > end:                      # gap: queue it, within the byte cap
            if off in flow.pending:
                return None
            room = self.max_bytes - len(flow.buf) - flow.pending_bytes
            if len(payload) > room:
                self.stats["dropped_segments"] += 1
                return None
            flow.pending[off] = payload
            flow.pending_bytes += len(payload)
            return None
        self._append(flow, off, payload)
        while flow.pending:                # drain queued segments now in order
            nxt = min(flow.pending)
            if nxt > len(flow.buf):
                break
            data = flow.pending.pop(nxt)
            flow.pending_bytes -= len(data)
            self._append(flow, nxt, data)
        if len(flow.buf) >= flow.need:
            del self._flows[key]
            self.stats["completed"] += 1
            if flow.need < declared_record_len(flow.buf):
                self.stats["truncated"] += 1
            return bytes(flow.buf[:flow.need])
        return None

    def has_flow(self, key: FlowKey) -> bool:
        return key in self._flows

    def drop(self, key: FlowKey) -> None:
        if self._flows.pop(key, None) is not None:
            self._abandon(key)
            self.stats["closed"] += 1

    def pop_abandoned(self) -> list[FlowKey]:
        """Return and clear the keys of flows dropped before completion."""
        out, self._abandoned = self._abandoned, []
        return out

    def expire(self) -> int:
        """Drop flows older than `timeout`; returns how many were dropped."""
        now = self._clock()
        self._last_sweep = now
        old = [k for k, f in self._flows.items() if now - f.started >= self.timeout]
        for k in old:
            del self._flows[k]
            self._abandon(k)
        self.stats["expired"] += len(old)
        return len(old)

    # -- internals ------------------------------------------------------------

    def _abandon(self, key: FlowKey) -> None:
        self._abandoned.append(key)
        if len(self._abandoned) > 2 * self.max_flows:   # caller not draining
            del self._abandoned[: len(self._abandoned) - 2 * self.max_flows]

    def _append(self, flow: _Flow, off: int, data: bytes) -> None:
        end = len(flow.buf)
        if off + len(data) <= end:         # pure retransmission
            return
        flow.buf += data[end - off:]
        if len(flow.buf) > flow.need:
            del flow.buf[flow.need:]

    def _maybe_sweep(self) -> None:
        if self._clock() - self._last_sweep >= min(1.0, self.timeout):
            self.expire()
